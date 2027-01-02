#!/usr/bin/env -S python3 -I
"""Make and check the closed networks that runs on an egress lane use.

usage: egress_lanes.py apply | check [--json] | remove

What a lane has to guarantee is said in .docs/system_overview/egress_lanes.md,
section 4. Two walls keep it on a host with Docker:

  the network  One Docker network for each endpoint. It has no way out, and
               Docker lets no container on it reach another. Lanes with the same
               endpoint share it.
  the rules    Two nftables tables for all lanes, before the rules of everybody
               else. They let a run reach only its endpoint, keep every other
               program away from there, and limit what the service there can
               reach. A unit loads them before Docker and Nomad start, and
               nftables.service, which empties all tables of the host, brings
               them back in the same step.

  apply   Bring the host to what the settings say. Safe to repeat. A network
          that a run still uses is not changed.
  check   Say whether everything is in place. Changes nothing. With --json it
          says so in the form that ES reads, for each endpoint. ES asks over a
          socket, and systemd starts this command for each question.
  remove  Take the networks, the rules and the units away. The settings stay.

The settings are in /etc/execution-substrate/egress-lanes.json:

  {"schema": {"name": "execution-substrate.egress-lanes", "version": "v1"},
   "services": [
     {"account": "mags",
      "endpoints": [{"address": "10.231.0.1", "port": 8080, "subnet": "10.231.0.0/24"}],
      "local_ports": [8200, 8445]}]}

A service runs as its own account. It listens at its endpoints. Besides that it
can reach the name resolvers of the host, port 443 of public addresses, and its
local_ports at 127.0.0.1.

Exit status: 0 on success, 1 when something failed or is not as it should be,
2 on usage.
"""
from __future__ import annotations

import argparse
import contextlib
import dataclasses
import fcntl
import functools
import glob
import ipaddress
import json
import os
import pwd
import re
import stat
import subprocess
import sys

SCHEMA = {"name": "execution-substrate.egress-lanes", "version": "v1"}
STATE_SCHEMA = {"name": "execution-substrate.egress-lanes-state", "version": "v1"}
LABEL = "execution-substrate.egress-lanes"
# So each line about a refused packet begins in the log of the kernel.
REFUSED = "egress lane refused: "
HOST_UNIT = "nftables.service"
# Where a service at an endpoint must not go: every address that is not public.
NOT_PUBLIC_V4 = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4",
)
# In IPv6 all public addresses are in one range. These parts of it are not.
PUBLIC_V6 = "2000::/3"
NOT_PUBLIC_V6 = ("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20")
PRIVATE = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


@dataclasses.dataclass(frozen=True)
class Layout:
    """Everything the tool touches on a host. Tests use other places."""

    settings: str = "/etc/execution-substrate/egress-lanes.json"
    rules: str = "/etc/execution-substrate/egress-lanes.nft"
    with_host: str = "/etc/execution-substrate/egress-lanes-with-host.nft"
    closed: str = "/etc/execution-substrate/egress-lanes-closed.nft"
    closed_with_host: str = "/etc/execution-substrate/egress-lanes-closed-with-host.nft"
    host_rules: str = "/etc/nftables.conf"
    unit: str = "execution-substrate-egress-lanes.service"
    # ES asks at the socket, and systemd starts the other unit for each question.
    ask_unit: str = "execution-substrate-egress-lanes-state.socket"
    answer_unit: str = "execution-substrate-egress-lanes-state@.service"
    socket: str = "/run/execution-substrate-egress-lanes.sock"
    tool: str = "/usr/local/libexec/execution-substrate/egress_lanes.py"
    es_unit: str = "es.service"
    dropin: str = "nftables.service.d/execution-substrate-egress-lanes.conf"
    unit_dir: str = "/etc/systemd/system"
    resolvers: str = "/etc/resolv.conf"
    subuid: str = "/etc/subuid"
    kernel: str = "/proc/sys/net"
    lock: str = "/run/execution-substrate-egress-lanes.lock"
    table: str = "es_egress_lanes"
    # A bridge is this and the address of its endpoint in hexadecimal. The kernel
    # allows 15 characters.
    bridge: str = "esl"
    network: str = "egress-lane-"
    nft: str = "/usr/sbin/nft"
    docker: str = "/usr/bin/docker"
    systemctl: str = "/usr/bin/systemctl"
    busctl: str = "/usr/bin/busctl"
    unshare: str = "/usr/bin/unshare"
    ip: str = "/usr/sbin/ip"
    # The user that runs the tool and owns what it writes.
    uid: int = 0


class Failure(Exception):
    """What is wrong and what to do about it, in one line."""


@dataclasses.dataclass(frozen=True)
class Endpoint:
    address: ipaddress.IPv4Address
    port: int
    subnet: ipaddress.IPv4Network


@dataclasses.dataclass(frozen=True)
class Service:
    account: str
    uid: int
    endpoints: tuple[Endpoint, ...]
    local_ports: tuple[int, ...]


def run(argv: list[str], ok: tuple[int, ...] = (0,)) -> subprocess.CompletedProcess:
    done = subprocess.run(
        argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"},
    )
    if done.returncode not in ok:
        reason = (done.stderr.strip() or done.stdout.strip() or f"exit status {done.returncode}").splitlines()[0]
        raise Failure(f"{' '.join(argv[:3])}: {reason}")
    return done


# --- the settings ---


def fields(where: str, value: object, *names: str) -> list:
    if not isinstance(value, dict) or sorted(value) != sorted(names):
        raise Failure(f"{where} must have exactly these fields: {', '.join(names)}")
    return [value[name] for name in names]


def ports(where: str, values: object) -> tuple[int, ...]:
    if not isinstance(values, list) or any(type(v) is not int or not 1 <= v <= 65535 for v in values):
        raise Failure(f"{where} must be a list of port numbers")
    return tuple(sorted(set(values)))


def read_endpoint(where: str, value: object) -> Endpoint:
    address, port, subnet = fields(where, value, "address", "port", "subnet")
    try:
        found = Endpoint(ipaddress.IPv4Address(address), ports(where + ".port", [port])[0], ipaddress.IPv4Network(subnet))
    except (ValueError, TypeError) as e:
        raise Failure(f"{where}: {e}") from None
    if not isinstance(address, str) or not isinstance(subnet, str):
        raise Failure(f"{where}: address and subnet must be text")
    if not any(found.subnet.subnet_of(n) for n in PRIVATE) or not 16 <= found.subnet.prefixlen <= 29:
        raise Failure(f"{where}.subnet must be a private network from /16 to /29")
    if found.address not in found.subnet or found.address in (found.subnet[0], found.subnet[-1]):
        raise Failure(f"{where}.address must be an address of a host in {found.subnet}")
    return found


def user_numbers(L: Layout) -> list[tuple[str, range]]:
    """Who can take which further user numbers."""
    with contextlib.suppress(FileNotFoundError), open(L.subuid, encoding="utf-8") as f:
        try:
            lines = [line.strip().split(":") for line in f if line.strip()]
            return [(name, range(int(first), int(first) + int(count))) for name, first, count in lines]
        except ValueError:
            raise Failure(f"{L.subuid} has a line that is not name:number:count; repair it") from None
    return []


def parse(L: Layout, text: str) -> tuple[Service, ...]:
    try:
        schema, listed = fields("the settings", json.loads(text), "schema", "services")
    except json.JSONDecodeError as e:
        raise Failure(f"the settings are not JSON: {e}") from None
    if schema != SCHEMA:
        raise Failure(f"schema must be {json.dumps(SCHEMA)}")
    if not isinstance(listed, list) or not listed:
        raise Failure("services must name at least one service")
    others = user_numbers(L)
    services = []
    for i, value in enumerate(listed):
        where = f"services[{i}]"
        account, endpoints, local = fields(where, value, "account", "endpoints", "local_ports")
        try:
            uid = pwd.getpwnam(account).pw_uid
        except (KeyError, TypeError, ValueError):
            raise Failure(f"{where}.account: there is no account {account!r}; create it first") from None
        if uid == 0:
            raise Failure(f"{where}.account must not be root, which no rule can hold")
        for name, numbers in others:
            if name in (account, str(uid)):
                raise Failure(f"{where}.account can take other user numbers, which no rule holds; take its line out of {L.subuid}")
            if uid in numbers:
                raise Failure(f"{where}.account has the number {uid}, which {name} can take by its line in {L.subuid}; give the service another account")
        if not isinstance(endpoints, list) or not endpoints:
            raise Failure(f"{where}.endpoints must name at least one endpoint")
        services.append(Service(
            account, uid, tuple(read_endpoint(f"{where}.endpoints[{j}]", e) for j, e in enumerate(endpoints)),
            ports(where + ".local_ports", local),
        ))
    if len({s.uid for s in services}) != len(services):
        raise Failure("two services have the same account; the rules could not tell them apart")
    subnets = [e.subnet for s in services for e in s.endpoints]
    for i, one in enumerate(subnets):
        if any(one.overlaps(other) for other in subnets[:i]):
            raise Failure(f"the subnet {one} overlaps another one; each endpoint needs its own")
    return tuple(services)


def read_trusted(L: Layout, path: str) -> str:
    """Reads a file that nobody but root can have written or put there."""
    place = path
    while True:
        try:
            info = os.lstat(place)
        except FileNotFoundError:
            raise Failure(f"{place} does not exist") from None
        if stat.S_ISLNK(info.st_mode) or info.st_uid not in (0, L.uid) or (
            info.st_mode & 0o022 and not (stat.S_ISDIR(info.st_mode) and info.st_mode & stat.S_ISVTX)
        ):
            raise Failure(f"{place} must belong to root, be no link, and be writable by nobody else")
        if place == "/":
            break
        place = os.path.dirname(place)
    with open(path, encoding="utf-8") as f:
        return f.read()


# --- the network ---


def bridge_name(L: Layout, endpoint: Endpoint) -> str:
    return f"{L.bridge}{int(endpoint.address):08x}"


def network_name(L: Layout, endpoint: Endpoint) -> str:
    return f"{L.network}{endpoint.address}"


def network_options(L: Layout, endpoint: Endpoint) -> dict[str, str]:
    return {
        "com.docker.network.bridge.enable_icc": "false",
        "com.docker.network.bridge.name": bridge_name(L, endpoint),
    }


def networks(L: Layout, *names: str) -> list[dict]:
    """The networks with these names, or all that this tool made."""
    if not names:
        names = tuple(run([L.docker, "network", "ls", "-q", "--filter", f"label={LABEL}={L.network}"]).stdout.split())
        if not names:
            return []
    done = run([L.docker, "network", "inspect", *names], ok=(0, 1))
    if done.returncode and "not found" not in done.stderr:
        raise Failure(f"Docker does not answer: {done.stderr.strip().splitlines()[0]}")
    return json.loads(done.stdout or "[]")


def docker_problem(L: Layout) -> str:
    version = run([L.docker, "version", "--format", "{{.Server.Version}}"]).stdout.strip()
    # CVE-2024-29018. Older releases were repaired too, but not all of them.
    major = version.partition(".")[0]
    if major.isdecimal() and int(major) >= 26:
        return ""
    return f"Docker {version} can look up a name outside a closed network; install version 26 or newer"


def kernel_problem(L: Layout) -> str:
    """Finds what the kernel would do with a connection before a rule sees it."""
    def value(name: str) -> str:
        with contextlib.suppress(FileNotFoundError), open(f"{L.kernel}/{name}", encoding="utf-8") as f:
            return f.read().strip()
        return "0"

    if int(value("ipv4/tcp_fastopen")) & 2:
        return "a server can get data before its answer opens the connection; set net.ipv4.tcp_fastopen to 1"
    # The other side of a connection can name further addresses, and the kernel
    # connects there by itself. Such a connection belongs to no account.
    if value("mptcp/enabled") != "0" and (
        value("mptcp/pm_type") != "0" or "add_addr_accepted 0" not in run([L.ip, "mptcp", "limits", "show"]).stdout
    ):
        return "the host connects to addresses that the other side of an MPTCP connection names; set net.mptcp.enabled to 0"
    return ""


def network_problem(L: Layout, endpoint: Endpoint) -> str:
    name = network_name(L, endpoint)
    found = networks(L, name)
    if not found:
        return f"the network {name} is missing"
    one = found[0]
    ranges = one["IPAM"]["Config"]
    if not (
        one["Driver"] == "bridge" and one["Internal"] and not one["EnableIPv6"]
        and one["Options"] == network_options(L, endpoint) and one["Labels"] == {LABEL: L.network}
        and [(r.get("Subnet"), r.get("Gateway")) for r in ranges] == [(str(endpoint.subnet), str(endpoint.address))]
    ):
        return f"the network {name} differs from the settings"
    if not os.path.isdir(f"/sys/class/net/{bridge_name(L, endpoint)}"):
        return f"the bridge of the network {name} is missing; restart Docker"
    return ""


def make_network(L: Layout, endpoint: Endpoint) -> None:
    options = [part for item in network_options(L, endpoint).items() for part in ("--opt", "=".join(item))]
    run([L.docker, "network", "create", "--driver", "bridge", "--internal", "--ipv6=false",
         "--subnet", str(endpoint.subnet), "--gateway", str(endpoint.address), "--label", f"{LABEL}={L.network}",
         *options, network_name(L, endpoint)])


def remove_network(L: Layout, name: str) -> None:
    try:
        run([L.docker, "network", "rm", name])
    except Failure as e:
        raise Failure(f"the network {name} cannot be removed, probably because a run uses it; wait for its end ({e})") from None


# --- the rules ---


def resolvers(L: Layout) -> list[str]:
    try:
        with open(L.resolvers, encoding="utf-8") as f:
            named = [line.split()[1] for line in f if line.startswith("nameserver") and len(line.split()) > 1]
        return sorted({str(ipaddress.ip_address(name)) for name in named})
    except (OSError, ValueError) as e:
        raise Failure(f"{L.resolvers} names no resolver that a rule can use: {e}") from None


def refuse(run: str) -> list[str]:
    """Drops what a run sends, and keeps a record of it for the host."""
    return [f'{run} limit rate 10/minute burst 20 packets log prefix "{REFUSED}"', f"{run} counter drop"]


def twice(hook: str, rules: list[str]) -> list[str]:
    """The chain for a hook, and the same chain once more right behind it.

    While the kernel loads the rules, the old chains and the new ones stand side
    by side, the new ones in front, and all at once the new rules count in place
    of the old ones. A packet can pass the new chain before that moment and come
    to the place of the old one after the kernel has taken that out, and then
    neither drops it. The second new chain is behind both, so its rules count by
    then."""
    lines = []
    for name, priority in ((hook, 20), (f"{hook}_again", 19)):
        lines += [f"\tchain {name} {{", f"\t\ttype filter hook {hook} priority filter - {priority}; policy accept;"]
        lines += [*(f"\t\t{rule}" for rule in rules), "\t}"]
    return lines


def rules_text(L: Layout, services: tuple[Service, ...]) -> str:
    # Each value that is dropped has a rule of its own. A rule for a set of them
    # can miss one in the moment in which the kernel goes over to new rules.
    endpoints = [e for s in services for e in s.endpoints]
    bridges = [f'"{bridge_name(L, e)}"' for e in endpoints]
    # The answer with which the service opens a connection to its endpoint gives
    # the connection a mark, the number of the service's account. Without it, only
    # the first packet of a run comes in, and a refusal goes out, which holds no
    # data. So nobody else who listens there gets or sends anything. The mark
    # decides, and not the account again, because the kernel names none for what
    # is left to send after the service closed its end. But it opens nothing: an
    # older connection with the same ports can have left it. With such ports, a
    # connection that somebody else got while these rules were away goes on.
    incoming, outgoing = [], []
    for s in services:
        for e in s.endpoints:
            to = f'iifname "{bridge_name(L, e)}" ip saddr {e.subnet} ip daddr {e.address} tcp dport {e.port}'
            incoming += [f"{to} tcp flags & (fin | syn | rst | ack) == syn accept", f"{to} ct mark {s.uid} accept"]
            of = f"ip saddr {e.address} tcp sport {e.port}"
            outgoing += [
                f"{of} tcp flags & (syn | ack) == (syn | ack) meta skuid {s.uid} ct mark set {s.uid} accept",
                f"{of} tcp flags rst accept",
                f"{of} tcp flags & syn == 0 ct mark {s.uid} accept",
                f"{of} drop",
            ]
    lines = [
        "# Written by scripts/egress_lanes.sh from its settings. Change those, then run it again.",
        "# What a lane guarantees: .docs/system_overview/egress_lanes.md, section 4.",
        f"table inet {L.table}", f"delete table inet {L.table}",
        f"table bridge {L.table}", f"delete table bridge {L.table}",
        "", f"table inet {L.table} {{",
        *twice("input", [
            *incoming,
            *(rule for bridge in bridges for rule in refuse(f"iifname {bridge}")),
            # Also from the host itself, whose programs are no runs.
            *(f"ip daddr {e.address} tcp dport {e.port} drop" for e in endpoints),
        ]),
        *twice("forward", [
            *(rule for bridge in bridges for rule in refuse(f"iifname {bridge}")),
            *(f"oifname {bridge} drop" for bridge in bridges),
        ]),
        *twice("output", [*outgoing, *(f"meta skuid {s.uid} goto service_{s.uid}" for s in services)]),
    ]
    for s in services:
        # The first packet of a TCP connection decides who opened it, and gives the
        # connection the mark of the service: its answer to a program of the host, or
        # its own first packet to where it may go. Without the mark nothing more goes
        # out. So a connection that began without these rules carries nothing, even
        # when the kernel has lost its list of connections and takes the wrong side
        # for the one that began. What the service sends first has to begin the
        # connection, too: an answer to port 443 of another machine looks like a
        # packet to a server there. The kernel knows a UDP one by its addresses and
        # ports, so it can be another program's, and has to fit the list each time.
        ours = f"ct direction original ct mark set {s.uid} accept"
        answers = '\t\toifname "lo" tcp flags & '
        lines += [
            f"\tchain service_{s.uid} {{",
            f"{answers}(syn | ack) == (syn | ack) ct direction reply ct mark set {s.uid} accept",
            f"{answers}syn == 0 ct direction reply ct mark {s.uid} accept",
            f"\t\ttcp flags & (syn | ack) != syn ct mark != {s.uid} drop",
        ]
        for resolver in resolvers(L):
            family = "ip6" if ":" in resolver else "ip"
            lines.append(f"\t\t{family} daddr {resolver} meta l4proto {{ tcp, udp }} th dport 53 {ours}")
        if s.local_ports:
            lines.append(f"\t\tip daddr 127.0.0.1 tcp dport {{ {', '.join(map(str, s.local_ports))} }} {ours}")
        lines += [
            *(f"\t\tip daddr {network} drop" for network in NOT_PUBLIC_V4),
            f"\t\tip6 daddr != {PUBLIC_V6} drop",
            *(f"\t\tip6 daddr {network} drop" for network in NOT_PUBLIC_V6),
            f"\t\ttcp dport 443 {ours}",
            "\t\tdrop",
            "\t}",
        ]
    lines += [
        "}", "", f"table bridge {L.table} {{",
        *twice("forward", [rule for bridge in bridges for rule in refuse(f"meta ibrname {bridge}")]),
        "}", "",
    ]
    return "\n".join(lines)


def closed_text(L: Layout, services: tuple[Service, ...]) -> str:
    """What holds when the rules of the lanes do not load: no run and no service reaches anything."""
    lanes = f'"{L.bridge}*"'
    return "\n".join([
        "# Written by scripts/egress_lanes.sh. It closes every lane when the rules of the lanes do not load.",
        f"table inet {L.table}", f"delete table inet {L.table}",
        f"table bridge {L.table}", f"delete table bridge {L.table}",
        "", f"table inet {L.table} {{",
        *twice("input", [f"iifname {lanes} drop"]),
        *twice("forward", [f"iifname {lanes} drop", f"oifname {lanes} drop"]),
        *twice("output", [*(f"ip saddr {e.address} drop" for s in services for e in s.endpoints), *(f"meta skuid {s.uid} drop" for s in services)]),
        "}", "", f"table bridge {L.table} {{",
        *twice("forward", [f"meta ibrname {lanes} drop"]),
        "}", "",
    ])


LIST = 'for family in inet bridge; do "$1" -s list table "$family" "$2" || exit; done'


def rules_problem(L: Layout, services: tuple[Service, ...]) -> str:
    """Compares what the kernel holds with what it makes of the rules."""
    text = rules_text(L, services)
    closed = (L.closed, closed_text(L, services)), (L.closed_with_host, with_host_text(L, L.closed))
    for path, wanted in ((L.rules, text), (L.with_host, with_host_text(L, L.rules)), *closed):
        try:
            with open(path, encoding="utf-8") as f:
                if f.read() != wanted:
                    return f"{path} differs from the settings"
        except FileNotFoundError:
            return f"{path} is missing"
    held = run(["/bin/sh", "-c", LIST, "sh", L.nft, L.table], ok=(0, 1))
    # In a network namespace of its own, which ends with the command.
    wanted = run([L.unshare, "--net", "/bin/sh", "-c", f'"$1" -f "$3" && {LIST}', "sh", L.nft, L.table, L.rules])
    return "" if held.stdout == wanted.stdout else "the kernel does not hold the rules of the lanes"


def words(argv: list[str]) -> str:
    """A command as systemd reads it."""
    return " ".join(f"'{part}'" if " " in part else part for part in argv)


def unit_text(L: Layout) -> str:
    return f"""# Written by scripts/egress_lanes.sh.
[Unit]
Description=Rules around the closed networks of agent runs
DefaultDependencies=no
Wants=network-pre.target
After=nftables.service
Before=network-pre.target docker.service nomad.service shutdown.target
Conflicts=shutdown.target
RequiresMountsFor={os.path.dirname(L.rules)}

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={words(lanes_commands(L)["ExecStart"])}

[Install]
WantedBy=sysinit.target
"""


def es_account(L: Layout) -> str:
    """Who may ask. A unit without an account, and one that is not there, mean root."""
    return unit_state(L, L.es_unit).get("User") or "root"


def account_problem(L: Layout, services: tuple[Service, ...]) -> str:
    name = es_account(L)
    try:
        uid = pwd.getpwnam(name).pw_uid
    except KeyError:
        uid = int(name) if name.isdigit() else None
    for s in services:
        if s.uid == uid:
            return f"{s.account} is also the account of {L.es_unit}, which the rules would cut off; give the service an account of its own"
    return ""


def ask_text(L: Layout) -> str:
    return f"""# Written by scripts/egress_lanes.sh.
[Unit]
Description=Where ES asks whether the closed networks of agent runs are in place

[Socket]
ListenStream={L.socket}
SocketUser={es_account(L)}
SocketMode=0600
Accept=yes
# Many questions in a short time must not end the socket for good.
TriggerLimitIntervalSec=0

[Install]
WantedBy=sockets.target
"""


def answer_text(L: Layout) -> str:
    return f"""# Written by scripts/egress_lanes.sh.
[Unit]
Description=Says whether the closed networks of agent runs are in place
CollectMode=inactive-or-failed

[Service]
ExecStart={" ".join(answer_commands(L)["ExecStart"])}
SuccessExitStatus=1
StandardInput=null
StandardOutput=socket
StandardError=journal
RuntimeMaxSec=60
"""


def with_host_text(L: Layout, rules: str) -> str:
    # Without the empty line, a file that ends in the middle of a line breaks the next.
    return f"""# Written by scripts/egress_lanes.sh. The kernel takes both files or neither.
include "{L.host_rules}"

include "{rules}"
"""


def lanes_commands(L: Layout) -> dict[str, list[str]]:
    """What the unit of the lanes does. When their rules do not load, it closes the lanes, and fails."""
    return {"ExecStart": ["/bin/sh", "-c", f"{L.nft} -f {L.rules} || {{ {L.nft} -f {L.closed}; exit 1; }}"]}


def host_commands(L: Layout) -> dict[str, list[str]]:
    """What nftables.service does on a host with lanes, in place of its own commands."""
    return {
        # A fault in the rules of the lanes must not leave the host without its own,
        # and no lane open. Without the file of the host, neither command does anything.
        "ExecStart": ["/bin/sh", "-c", f"{L.nft} -f {L.with_host} || {L.nft} -f {L.closed_with_host}"],
        "ExecReload": [L.nft, "-f", L.with_host],
        "ExecStop": [L.nft, f'flush ruleset; include "{L.rules}"'],
    }


def answer_commands(L: Layout) -> dict[str, list[str]]:
    """What the unit does that systemd starts for a question."""
    return {"ExecStart": ["/usr/bin/python3", "-I", "-B", L.tool, "check", "--json"]}


def dropin_text(L: Layout) -> str:
    lines = [
        "# Written by scripts/egress_lanes.sh.",
        "# nftables.service empties the tables of everybody when it starts, reloads or",
        "# stops. These commands bring the rules of the lanes back in the same step.",
        "[Service]",
    ]
    for name, argv in host_commands(L).items():
        lines += [f"{name}=", f"{name}=" + words(argv)]
    return "\n".join(lines) + "\n"


def systemd(L: Layout, *call: str):
    """What systemd answers, as data: as the text of systemctl show, two different commands can look the same."""
    return json.loads(run([L.busctl, "--json=short", *call]).stdout)["data"]


@functools.cache
def unit_folders(L: Layout) -> tuple[str, ...]:
    """Where systemd looks for units. The first one wins."""
    return tuple(systemd(L, "get-property", "org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager", "UnitPath"))


def first_of(L: Layout, name: str) -> str:
    """The file or link with this name that counts for systemd, or nothing."""
    return next((f"{place}/{name}" for place in unit_folders(L) if os.path.lexists(f"{place}/{name}")), "")


def files_of_unit(L: Layout, unit: str) -> tuple[str, list[str]]:
    """The file of a unit, or nothing, and all that adds to it. systemd may not have read that yet."""
    name, _, kind = unit.rpartition(".")
    stem, at, _ = name.partition("@")
    names = [unit, kind, *(f"{stem[:dash.end()]}{end}.{kind}" for dash in re.finditer("-", stem) for end in sorted({"", at}))]
    folders = [name + more for name in names for more in (".d/*.conf", ".wants/*", ".requires/*", ".upholds/*")]
    found = [path for place in unit_folders(L) for folder in folders for path in sorted(glob.glob(f"{glob.escape(place)}/{folder}"))]
    # A link gives the unit a second name, and what adds to that one adds to the unit.
    links = [path for place in unit_folders(L) for path in sorted(glob.glob(f"{glob.escape(place)}/*.{kind}")) if os.path.islink(path)]
    found += [path for path in links if os.path.basename(os.readlink(path)) == unit != os.path.basename(path)]
    return first_of(L, unit), found


def host_problem(L: Layout) -> str:
    """Says what somebody else has made of the units, so that this tool cannot give them their commands."""
    own = {"", *(f"{L.unit_dir}/{name}" for name in (L.unit, L.ask_unit, L.answer_unit, L.dropin))}
    host, additions = files_of_unit(L, HOST_UNIT)
    changes = [(HOST_UNIT, path) for path in additions]
    for unit in (L.unit, L.ask_unit, L.answer_unit):
        file, additions = files_of_unit(L, unit)
        changes += [(unit, path) for path in (file, *additions)]
    for unit, path in changes:
        if path not in own:
            return f"{path} changes {unit}; delete it"
    if not host:
        return ""
    if problem := systemd_problem(L, HOST_UNIT, LoadState="loaded"):
        return problem
    with open(host, encoding="utf-8") as f:
        found = sorted(line.strip() for line in f if line.strip().startswith("Exec"))
    known = [f"ExecReload={L.nft} -f {L.host_rules}", f"ExecStart={L.nft} -f {L.host_rules}", f"ExecStop={L.nft} flush ruleset"]
    return "" if found == known else f"{host} has other commands than on Ubuntu, which are the only ones this tool can replace; put those back"


def together_problem(L: Layout, path: str) -> str:
    """Says why nftables.service cannot load the rules of the host and of the lanes in one step."""
    tried = run([L.nft, "-c", "-f", path], ok=(0, 1)) if files_of_unit(L, HOST_UNIT)[0] else None
    if not tried or not tried.returncode:
        return ""
    reason = next((line for line in tried.stderr.splitlines() if "Error:" in line), "nft gives no reason")
    return f"the rules in {L.host_rules} and those of the lanes do not load together; repair the file that nft names ({reason})"


def unit_files(L: Layout) -> dict[str, str]:
    return {L.unit: unit_text(L), L.ask_unit: ask_text(L), L.answer_unit: answer_text(L), L.dropin: dropin_text(L)}


def own_text() -> str:
    with open(__file__, encoding="utf-8") as f:
        return f.read()


def unit_problem(L: Layout) -> str:
    for name, text in unit_files(L).items():
        try:
            with open(f"{L.unit_dir}/{name}", encoding="utf-8") as f:
                if f.read() != text:
                    return f"{name} differs from what this tool writes"
        except FileNotFoundError:
            return f"{name} is missing"
    try:
        if read_trusted(L, L.tool) != own_text():
            return f"{L.tool} is another version of this tool"
    except Failure as e:
        return str(e)
    # systemd calls a unit enabled, too, whose link is gone since it looked, or
    # that only another target wants.
    for target, unit in (("sysinit", L.unit), ("sockets", L.ask_unit)):
        link = f"{target}.target.wants/{unit}"
        if not os.path.lexists(f"{L.unit_dir}/{link}"):
            return f"{L.unit_dir}/{link} is missing, so the next start of the host does not start {unit}; run apply"
        found = first_of(L, link)
        if os.path.realpath(found) != os.path.realpath(f"{L.unit_dir}/{unit}"):
            return f"{found} keeps the next start of the host from starting {unit}; delete it and run apply"
    host = files_of_unit(L, HOST_UNIT)[0]
    # A unit for each question has to have a name of its own. The one asked about here never runs.
    answer = L.answer_unit.replace("@", "@check")
    on = {"UnitFileState": "enabled", "ActiveState": "active"}

    def problem(unit: str, file: str, commands: dict[str, list[str]], dropins: tuple[str, ...] = (), **more) -> str:
        return systemd_problem(
            L, unit, commands, Names=[unit], FragmentPath=file, DropInPaths=list(dropins), NeedDaemonReload=False, **more)

    return (
        problem(L.unit, f"{L.unit_dir}/{L.unit}", lanes_commands(L), LoadState="loaded", **on)
        or problem(HOST_UNIT, host, host_commands(L) if host else {}, (f"{L.unit_dir}/{L.dropin}",) if host else ())
        or problem(L.ask_unit, f"{L.unit_dir}/{L.ask_unit}", {}, LoadState="loaded", **on,
                   Listen=[["Stream", L.socket]], SocketUser=es_account(L), SocketMode=0o600)
        or problem(answer, f"{L.unit_dir}/{L.answer_unit}", answer_commands(L), LoadState="loaded")
    )


def unit_state(L: Layout, unit: str) -> dict:
    """What systemd knows of a unit. It loads the unit for the answer."""
    place = "/org/freedesktop/systemd1/unit/" + re.sub("[^A-Za-z0-9]", lambda c: f"_{ord(c[0]):02x}", unit)
    answer = systemd(L, "call", "org.freedesktop.systemd1", place, "org.freedesktop.DBus.Properties", "GetAll", "s", "")
    return {name: value["data"] for name, value in answer[0].items()}


def systemd_problem(L: Layout, unit: str, commands: dict[str, list[str]] | None = None, **wanted) -> str:
    """Says what systemd has for a unit that is not as it has to be. The first fault says best what to do."""
    state = unit_state(L, unit)
    repairs = {
        "LoadState": f"repair what systemctl status {unit} names", "Names": "delete the other names",
        "UnitFileState": "run apply", "ActiveState": "run apply",
    }
    for name, value in wanted.items():
        if state.get(name) != value:
            return f"systemd has {name}={json.dumps(state.get(name))} for {unit} in place of {json.dumps(value)}; {repairs.get(name, 'run systemctl daemon-reload')}"
    if commands is None:
        return ""
    # Each kind of command that systemd knows, also those that this tool gives to
    # no unit. systemd has each one twice: with a mark for a failure that does
    # not count, and as Exec...Ex with a list of such marks.
    found = {name: [command[:3] for command in value] for name, value in state.items() if name.startswith("Exec") and isinstance(value, list) and value}
    known = {kind + form: [[argv[0], argv, marks]] for kind, argv in commands.items() for form, marks in (("", False), ("Ex", []))}
    return "" if found == known else f"systemd has other commands for {unit} than this tool gives it; run systemctl daemon-reload"


def write_file(path: str, text: str, accept=lambda path: None) -> None:
    with open(path + ".new", "w", encoding="utf-8") as f:
        os.fchmod(f.fileno(), 0o644)
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    accept(path + ".new")
    os.rename(path + ".new", path)
    folder = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(folder)
    finally:
        os.close(folder)


def write_rules(L: Layout, rules: str, closed: str) -> None:
    """Changes no file to one that nft does not take."""
    for path, text, with_host in ((L.rules, rules, L.with_host), (L.closed, closed, L.closed_with_host)):
        write_file(path, text, lambda new: run([L.nft, "-c", "-f", new]))
        write_file(with_host, with_host_text(L, path))


# --- the commands ---


def shared_problems(L: Layout, services: tuple[Service, ...]) -> list[str]:
    """What is wrong for every lane."""
    found = [
        docker_problem(L), kernel_problem(L), host_problem(L) or unit_problem(L), account_problem(L, services),
        rules_problem(L, services) or together_problem(L, L.with_host),
    ]
    names = {network_name(L, e) for s in services for e in s.endpoints}
    found += [f"the network {n['Name']} is not in the settings" for n in networks(L) if n["Name"] not in names]
    return [problem for problem in found if problem]


def check(L: Layout) -> None:
    services = parse(L, read_trusted(L, L.settings))
    found = shared_problems(L, services) + [problem for s in services for e in s.endpoints if (problem := network_problem(L, e))]
    for problem in found:
        print(f"problem: {problem}")
    if found:
        raise Failure("the lanes are not in place; run apply")
    for s in services:
        for e in s.endpoints:
            print(f"ready: {e.address}:{e.port} on {network_name(L, e)} for {s.account}")


def say_json(endpoints: list[dict], problem: str = "") -> None:
    print(json.dumps({"schema": STATE_SCHEMA, "endpoints": endpoints, "problem": problem}))


def check_json(L: Layout) -> bool:
    """Returns whether a lane is not in place."""
    services = parse(L, read_trusted(L, L.settings))
    shared = "; ".join(shared_problems(L, services))
    endpoints = []
    for e in (e for s in services for e in s.endpoints):
        problem = shared or network_problem(L, e)
        endpoints.append({"address": f"{e.address}:{e.port}", "network": network_name(L, e), "ready": not problem, "problem": problem})
    say_json(endpoints)
    return not all(e["ready"] for e in endpoints)


def apply(L: Layout) -> None:
    services = parse(L, read_trusted(L, L.settings))
    endpoints = {network_name(L, e): e for s in services for e in s.endpoints}
    text = rules_text(L, services)
    if problem := docker_problem(L) or kernel_problem(L) or host_problem(L) or account_problem(L, services):
        raise Failure(problem)
    # The rules come first, and the new ones cover the networks to come. A
    # network that goes loses its runs before it loses its rules.
    for found in networks(L):
        if found["Name"] not in endpoints or network_problem(L, endpoints[found["Name"]]):
            remove_network(L, found["Name"])
    write_rules(L, text, closed_text(L, services))
    if problem := together_problem(L, L.with_host):
        raise Failure(problem)
    for path in (L.tool, f"{L.unit_dir}/{L.dropin}"):
        os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
    write_file(L.tool, own_text())
    for name, content in unit_files(L).items():
        write_file(f"{L.unit_dir}/{name}", content)
    run([L.systemctl, "daemon-reload"])
    run([L.systemctl, "enable", "--quiet", L.unit, L.ask_unit])
    run([L.systemctl, "restart", L.unit, L.ask_unit])
    for name, endpoint in endpoints.items():
        if not networks(L, name):
            make_network(L, endpoint)
    check(L)


def remove(L: Layout) -> None:
    for found in networks(L):
        remove_network(L, found["Name"])
    for unit in (L.ask_unit, L.unit):
        if os.path.exists(f"{L.unit_dir}/{unit}"):
            run([L.systemctl, "disable", "--now", "--quiet", unit])
    # The files of the rules go last: until then nftables.service needs them.
    for path in (*(f"{L.unit_dir}/{name}" for name in (L.dropin, L.unit, L.ask_unit, L.answer_unit)), L.tool):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
    with contextlib.suppress(OSError):  # others may have settings there too
        os.rmdir(os.path.dirname(f"{L.unit_dir}/{L.dropin}"))
    run([L.systemctl, "daemon-reload"])
    for path in (L.with_host, L.closed_with_host, L.closed, L.rules):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
    for family in ("inet", "bridge"):
        run([L.nft, f"table {family} {L.table}; delete table {family} {L.table}"])
    print("removed: the networks, the rules and the units")


def lock(L: Layout, how: int) -> None:
    """Keeps other runs of this tool out until this one ends."""
    file = os.open(L.lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    info = os.fstat(file)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != L.uid or info.st_mode & 0o077:
        raise Failure(f"another account could hold {L.lock}; delete it once no other run of this tool is going")
    try:
        fcntl.flock(file, how | fcntl.LOCK_NB)
    except BlockingIOError:
        raise Failure("another run of this tool is not done; wait for it") from None


def main(argv: list[str], L: Layout = Layout()) -> int:
    parser = argparse.ArgumentParser(prog="egress_lanes.sh", description="The closed networks of agent runs.")
    parser.add_argument("command", choices=("apply", "check", "remove"))
    parser.add_argument("--json", action="store_true", help="with check: say it in the form that ES reads")
    args = parser.parse_args(argv)
    if args.json and args.command != "check":
        parser.error("--json goes only with check")
    command = {"apply": apply, "check": check_json if args.json else check, "remove": remove}[args.command]
    if os.geteuid() != L.uid:
        print("egress_lanes: run it with sudo", file=sys.stderr)
        return 1
    try:
        # Two runs can be checked at the same time, but nothing may change then.
        lock(L, fcntl.LOCK_SH if args.command == "check" else fcntl.LOCK_EX)
        return int(bool(command(L)))
    except (Failure, OSError, subprocess.TimeoutExpired) as e:
        if args.json:
            say_json([], str(e))
        print(f"egress_lanes: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
