# Egress Lanes on a Host

This page says how `scripts/egress_lanes.sh` keeps what
`.docs/system_overview/egress_lanes.md`, section 4, asks of a runtime, items 1
to 6, on a Linux host with Docker. That page is the contract; this one names
the products. ES does not use the lanes yet (WI-4d), and the tool is not part of
the setup of the Remote Alpha box yet (WI-4e).

## 1. Two walls

**The network.** For each endpoint there is one Docker network without a way
out. The endpoint is the host's own address on it. Lanes with the same endpoint
share the network. Docker lets no run on it connect to another one, and answers
no lookup of a name outside it.

That alone is not enough. On such a network a run reaches every port that the
host serves at the endpoint's address, and every program of the host reaches the
endpoint.

**The rules.** Two nftables tables, both called `es_egress_lanes`, come before
the rules of Docker. The one of the family `bridge` keeps the runs of a network
apart, and the one of the family `inet` does the rest. A packet that they drop is
gone, whatever other rules say. They keep these, also without Docker's own walls:

- From the bridge of an endpoint, only connections to that endpoint come in.
  Every other IP packet that arrives there is dropped, and none is forwarded
  from or to it. The host still answers ARP, so a run can find out which
  addresses the host has.
- Nothing connects to an endpoint from anywhere else, a program of the host
  included, and root too.
- No frame passes from one run to another.
- A connection to an endpoint opens only with an answer from the account of its
  service, and only a connection that opened so carries anything, in either
  direction. So no other program can wait there in its place, for example while
  the service is down, and collect what the runs send. All it can do is keep the
  service from starting, by listening there first. While nobody listens, a run
  is refused at once. What goes on from a time without these rules is in
  section 5.
  The service has to open that address itself, as its account, and so any other
  port where it answers. A socket that root opened for it, such as one of a
  systemd socket unit, answers nobody. While its queue of new connections is
  full, further ones wait.
- The account of the service opens connections only to the host's name
  resolvers, to port 443 of public addresses, and to the ports at `127.0.0.1`
  that its settings name. No address counts as public there that is in a range
  which IANA's registries of special addresses call not globally reachable.
  Besides the runs, only programs of the host get answers from the service, on
  TCP connections that they opened. A TCP connection that began without these
  rules carries nothing more from the service, but for the one case in section 5.
  And what a program of the service handed to the kernel before it closed its end
  is still sent, also while the lanes are closed (section 3), because the kernel
  then knows no account for it.

What a run sends to anything but its endpoint leaves a record on the host: a
line that begins with `egress lane refused:` in the log of the kernel
(`journalctl -k`), with the sender and where it wanted to go, and a count in the
rule that dropped it (`nft list ruleset`). For each endpoint and each of the
three places where such rules stand, the log takes 20 lines at once and then 10
a minute, so that a run cannot fill it. The count has every packet, and it
begins anew when the rules are loaded. While the lanes are closed (section 3),
neither is kept. A try to reach another run shows as the question for its
hardware address. But most tries leave nothing, because they never get to the
host: a run has no route out of its network, so its own kernel refuses an
address elsewhere, and Docker answers what it looks up. Only the run itself can
report those. A program that binds its socket to the network interface gets
around that refusal, and then its try leaves a record too.

`TestEgressLanesHoldAsRoot` tries this with real connections, with both walls
and with the rules alone, and `TestEgressLanesKnowWhoOpenedAConnectionAsRoot`
with connections that began without the rules. They do not try a socket that
root opened, a full queue of the service, or what the host answers by ARP. The
same tries on the Remote Alpha box, against everything that it serves, come with
WI-4e.

A table can drop what another one accepts, but not the other way round. A host
firewall that drops what comes in from unknown bridges has to let these bridges
through, and may leave the decision to these tables.

## 2. Settings

`/etc/execution-substrate/egress-lanes.json` belongs to root:

```json
{
  "schema": {"name": "execution-substrate.egress-lanes", "version": "v1"},
  "services": [
    {
      "account": "mags",
      "endpoints": [{"address": "10.231.0.1", "port": 8080, "subnet": "10.231.0.0/24"}],
      "local_ports": [8200, 8445]
    }
  ]
}
```

- `account` is the user that the service runs as. It has to exist, cannot be
  root, and runs nothing else, because the rules know the service by it. For the
  same reason it has no line in `/etc/subuid`, and the unit of the service sets
  `NoNewPrivileges=yes`: no program that the service starts may become another
  user. Nor may another account become this one, so no line there holds its
  number.
  It cannot be the account of `es.service` either, which the rules would cut
  off. The tool does not look for other programs of the account, such as
  somebody's login: they lose their connections too.
- `endpoints` are the addresses where the service listens for runs. Each has a
  private network of its own, from `/16` to `/29`, which nothing else on the
  host or around it uses.
- `local_ports` are the ports at `127.0.0.1` that the service may reach, such as
  the one of ES where it asks about a run and the one of its secret store.

## 3. Commands

- `apply` brings the host to the settings and can be repeated. It loads the
  rules first and makes the networks after them. It changes no network that a
  run uses: it says so and stops, and the old rules stay in force.
- `check` changes nothing. It compares the rules in the kernel with what the
  kernel makes of the settings, and each network with its settings. More than
  one can run at the same time. While one runs, `apply` and `remove` stop
  before they change anything. Only root can open the lock for that,
  `/run/execution-substrate-egress-lanes.lock`.
- `check --json` says the same in the form of section 4.
- `remove` takes the networks, the rules and the units away again.

The unit `execution-substrate-egress-lanes.service` loads the rules when the
host starts, before Docker and Nomad.

`nftables.service` empties every table of the host when it starts, reloads or
stops. So `apply` gives that unit an addition with other commands. Each of them
brings the rules of the lanes back in the same step in which it empties the
tables, and the kernel takes such a step as a whole or not at all. But a packet
can be on its way through the rules at that moment. So two things hold for them:

- No rule that drops something looks it up in a list, because in that moment
  the kernel can miss what is on a list.
- The chain for each hook (input, forward, output) stands there twice, one
  right behind the other. In that moment the kernel has the old chains beside
  the new ones. A packet can pass a new chain before its rules count, and come
  to the place of the old one after the kernel has taken that out. The second
  new chain then drops it. Otherwise the second one finds nothing to drop.

`TestEgressLanesHoldWhileNftablesLoadsAsRoot` sends packets and begins
connections as fast as it can while these commands run again and again, also
with another program's long rules in between, and nothing gets through.

- `apply` and `check` refuse a host where `nftables.service` has other commands
  than on Ubuntu, or where the rules in `/etc/nftables.conf` and those of the
  lanes do not load together.
- They also refuse one where others have changed that unit or one of the tool's own
  three, because another command, such as an `ExecStopPost`, could take the rules
  away. In systemd's folders nobody else may have a file that adds to one of the
  four or to every service, a link that gives one of them another unit to start
  with it, or a link that gives it a second name, whether systemd has read it yet
  or not. The links by which a start of the host starts the unit of the lanes and
  the socket of section 4 have to be there. And systemd has to show for each unit
  that it has loaded the files that are there, without a fault and not as masked,
  with no second name, and with exactly the commands that `apply` gives it, for the
  unit of the lanes and the socket that they are active, and for the socket that
  it is open to the right account alone. In the host's own file for
  `nftables.service` they compare nothing but the commands. The unit that answers
  at the socket gets a new name for each question, which nobody knows before. They
  do not look for a file that adds to one such name.
- They do not see what other units say about these, such as a `Conflicts=`
  that stops one of them, or which units a start of the host runs.
- When the rules of the lanes do not load at a start of `nftables.service` or of
  the unit of the lanes, others take their place that close every lane: no run
  reaches anything, its endpoint included, and no service does either. That
  lasts until the right ones load, for example by `apply`, and `check` says so.
  `nftables.service` loads those in `/etc/nftables.conf` with them, so that the
  host is not without its own.
- When `/etc/nftables.conf` itself is missing or has a mistake, a start fails as
  it would without the lanes, and the host has none of its own rules until
  somebody repairs that file and starts the unit again. The rules of the lanes stay, and
  after a start of the host their own unit loads them. `check` names the line.

## 4. How ES asks

ES has to know before each run whether its lane is in place (`egress_lanes.md`,
section 4, item 7). Only root can compare the rules, and ES may run as another
account. So `apply` sets up the socket
`/run/execution-substrate-egress-lanes.sock`. Besides root, only the account of
`es.service` can open it. For each connection systemd starts a
`check --json` of its own as root, which reads nothing from the connection,
writes one JSON object and ends:

```json
{
  "schema": {"name": "execution-substrate.egress-lanes-state", "version": "v1"},
  "endpoints": [
    {"address": "10.231.0.1:8080", "network": "egress-lane-10.231.0.1", "ready": true, "problem": ""}
  ],
  "problem": ""
}
```

- `endpoints` has each endpoint of the settings. `network` is the Docker network
  of its lanes, so nobody else has to know how the tool names one.
- `ready` is `true` only when the rules, the units and that network are in place.
  Otherwise `problem` says in one line what is wrong. A fault of one network
  leaves the other endpoints ready. Every other fault leaves none ready.
- When there is nothing to compare, `endpoints` is empty and the outer `problem`
  says why: the settings cannot be read, or `apply` or `remove` is at work.
- No answer, another form of answer, and an endpoint that is not in it all mean
  that the lane is not in place.
- Whoever asks sends nothing. With bytes that nobody has read, the connection can
  end with an error after the answer.

The program behind the socket is a copy of the tool that belongs to root,
`/usr/local/libexec/execution-substrate/egress_lanes.py`. `apply` writes it, and
`check` says when it differs from the tool that runs.

## 5. What it relies on

- A run has neither `NET_ADMIN` nor `NET_RAW`. ES gives neither to any run. With
  `NET_ADMIN` a run could take the address of another run on its network. What
  it can reach would stay the same.
- Docker is version 26 or newer. Some older releases ask the host's resolver for
  a run on a closed network (CVE-2024-29018). No rule here can see that, because
  Docker itself asks. `apply` and `check` refuse an older one.
- `nftables.service` empties the tables of Docker too. They come back only when
  Docker starts again. Until then the rules of the lanes hold alone, `check` does
  not say so, and `apply` can make no network.
- Two settings of the kernel are as Linux ships them, because what they open
  passes no rule. `apply` and `check` refuse a host where one of them differs.
  TCP Fast Open is off for servers (`net.ipv4.tcp_fastopen`). With it, the first
  bytes of a run could arrive before any answer leaves. And the host takes no
  further addresses from the other side of an MPTCP connection (`ip mptcp
  limits`, `add_addr_accepted 0`). With them, the kernel connects to an address
  that the other side names, also for the service.
- No other tool of the host changes the mark (`ct mark`) of a connection to an
  endpoint or of a service. The rules know by it which ones began as they allow.
  Where the mark is lost, the connection carries nothing more from the service.
- `/etc/subuid` is where the host keeps who may take which user numbers. The
  tool does not see those that come from a directory (`subid` in
  `/etc/nsswitch.conf`).
- The host's resolvers are those in `/etc/resolv.conf` at the time of `apply`.
  When they change, the service cannot ask the new ones until `apply` runs
  again, and `check` says that the rules differ.
- Who is root on the host can take everything here away, for example with
  `nft flush ruleset`, and with `nft -f /etc/nftables.conf`, because that file
  begins with the same command. After a change of it, `systemctl reload nftables`
  loads it together with the rules of the lanes. `check` finds rules that are
  missing. It is the check that the contract asks for before each run (section 4,
  item 7).
- systemd answers over the system bus (`busctl`). Without that, `apply` changes
  nothing and `check` does not say "ready".
- The service starts after the first `apply`. While the rules are missing, a run
  can connect to another program that listens in the place of the service. That
  connection goes on once the rules are there when its addresses and ports are
  those of an earlier connection to the service. One of the service can go on in
  the same way, and the others from that time carry nothing more from it. So when
  the rules were missing, end the runs, and start the service again.
