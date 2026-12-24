"""Updates of a Remote Alpha host that must not interrupt a run.

This file is the implementation behind scripts/remote_alpha_host_updates.sh.
It moves the host to the Nomad release that scripts/70_linux_setup.sh pins,
and it gives the restarts that updates need a planned time, the update window.

  check            (read-only) what is installed, what waits for the window,
                   what no automatic update covers, and whether the last
                   window ran
  upgrade-nomad    move Nomad to the pinned release, keep a backup, prove
                   that ES's jobs can still be placed, and put everything
                   back when any step fails
  rollback-nomad   put the backup of an upgrade-nomad back
  install-window   install the weekly update window: Ubuntu's daily security
                   updates stay on, but no longer restart the services ES
                   needs; the window does
  remove-window    remove what install-window installed
  run-window       what the window's timer runs: install the container
                   runtime updates that the daily run holds back, and restart
                   containerd, Docker and Nomad when they still run files that
                   an update replaced

upgrade-nomad, rollback-nomad and run-window stop ES first, so that no new
run starts, and refuse to go on while a run is unfinished. They note on disk
what they stop, so that the next window can finish what one of them could not.
They never restart Vault, which seals when it stops, nor SPIRE.

Contract: .docs/system_overview/remote_supported_host_alpha.md, section
"Host Updates".
"""

import argparse
import contextlib
import datetime
import fcntl
import filecmp
import hashlib
import json
import os
import pwd
import re
import shutil
import signal
import stat
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
# The release pin, its download and Nomad's unit have one definition, a marked
# block of the setup script in the same clone.
SETUP_SCRIPT = os.path.join(os.path.dirname(HERE), "70_linux_setup.sh")
NOMAD_ACL_TOOL = os.path.join(HERE, "nomad_acl.py")

NOMAD_ADDR = "https://127.0.0.1:4646"
NOMAD_CONFIG_DIR = "/etc/nomad.d"
NOMAD_CACERT = NOMAD_CONFIG_DIR + "/tls/ca.pem"
NOMAD_DATA_DIR = "/opt/nomad/data"
# Nomad runs as root, so only root may change these. Their modes are the ones
# scripts/70_linux_setup.sh gives them.
NOMAD_DATA_FOLDERS = ((os.path.dirname(NOMAD_DATA_DIR), 0o755), (NOMAD_DATA_DIR, 0o700))
# What Nomad keeps about its jobs, tokens and node. The rest of the data
# folder is the allocations' own folders, which an upgrade does not change.
NOMAD_STATE = ("server", "client")
NOMAD_NAMESPACE = "es-submit-v1"
ES_CONFIG_DIR = "/etc/execution-substrate"
ES_CONFIG = ES_CONFIG_DIR + "/es.json"
HEALTHCHECK_ENV = ES_CONFIG_DIR + "/healthcheck.env"
TOKENS = ES_CONFIG_DIR + "/nomad-acl"
BACKUPS = "/var/backups/execution-substrate-nomad-upgrade"
# Every Remote Alpha tool that writes ES's config or restarts ES holds it.
LOCK = "/run/execution-substrate-remote-alpha-user-identity.lock"
# apt and dpkg hold it while they work. A program that holds it for a dpkg it
# starts tells that dpkg so in DPKG_FRONTEND_LOCKED.
DPKG_LOCK = "/var/lib/dpkg/lock-frontend"
WAIT_SECONDS = 120

# The window restarts these, in this order, and only when they run files that
# an update replaced.
RESTARTED = ("containerd", "docker", "nomad")
# needrestart leaves these alone: the window's, ES and the services it needs.
KEPT_RUNNING = RESTARTED + ("es", "ags", "ars", "egs", "vault", "spire-server", "spire-agent")
# Ubuntu's packages that restart containerd or Docker when they are upgraded.
HELD_PACKAGES = ("containerd", "docker.io")
# Packages from other repositories than Ubuntu's: no automatic update takes them.
UNCOVERED_PACKAGES = ("containerd.io", "docker-ce", "vault")

LIBEXEC = "/usr/local/libexec/execution-substrate"
WINDOW = "execution-substrate-update-window"
WINDOW_RECORD = "/var/lib/" + WINDOW + "/last-success"
# What a run of this tool stopped and has not brought back yet.
UNFINISHED = "/var/lib/" + WINDOW + "/unfinished"
# A file that put writes has this after its name until it is whole. A run that
# is killed leaves it.
NEW = ".execution-substrate-new"
# When the window's timer last ran, which systemd keeps after its removal.
WINDOW_TIMER_STAMP = "/var/lib/systemd/timers/stamp-" + WINDOW + ".timer"
WINDOW_OVERDUE_DAYS = 8
# apt touches it after each daily run that succeeded.
DAILY_STAMP = "/var/lib/apt/periodic/upgrade-stamp"
DAILY_OVERDUE_DAYS = 3
DAILY_HOLD = "/etc/apt/execution-substrate-daily-hold.conf"
MANAGED = "Managed by scripts/remote_alpha_host_updates.sh install-window (Execution Substrate)."

NEEDRESTART_CONF = f"""# {MANAGED}
# Ubuntu's needrestart restarts services after each daily update. These it
# leaves running: the update window restarts the ones that need it.
foreach my $unit (qw({' '.join(KEPT_RUNNING)})) {{
    $nrconf{{override_rc}}->{{qr(^\\Q$unit\\E\\.service$)}} = 0;
}}
"""
APT_CONF = f"""// {MANAGED}
APT::Periodic::Enable "1";
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade::Automatic-Reboot "false";
"""
DAILY_HOLD_CONF = f"""// {MANAGED}
// Only the daily run reads this file (APT_CONFIG in its unit). These packages
// restart the container runtime when they are upgraded; the update window
// installs them.
Unattended-Upgrade::Package-Blacklist {{ {' '.join(f'"^{re.escape(name)}$";' for name in HELD_PACKAGES)} }};
"""
DAILY_DROP_IN = f"""# {MANAGED}
[Service]
Environment=APT_CONFIG={DAILY_HOLD}
"""
WINDOW_SERVICE = f"""# {MANAGED}
[Unit]
Description=Execution Substrate update window: restarts that updates need
Wants=network-online.target
After=network-online.target containerd.service docker.service nomad.service es.service

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I -B {LIBEXEC}/remote_alpha_host_updates.py run-window
StateDirectory={WINDOW}
# Longer than the time limits of all its steps together.
TimeoutStartSec=2h
TimeoutStopSec=5min
"""
# The second time is a retry: a window that finds nothing to do changes nothing.
WINDOW_TIMER = f"""# {MANAGED}
[Unit]
Description=Execution Substrate update window, Sundays 04:00 and 05:00

[Timer]
OnCalendar=Sun *-*-* 04,05:00:00
Persistent=true

[Install]
WantedBy=timers.target
"""


class Refusal(Exception):
    """Nothing was changed, apart from the services in STOPPED."""


class Unknown(Refusal):
    """Docker or Nomad, named by service, did not say whether a run is in
    progress."""

    def __init__(self, service, problem):
        super().__init__(f"it is unknown whether a run is finished, because {service} did not say: {problem}")
        self.service = service


class NotBack(Refusal):
    """What this run stopped before it changed anything was started again, but
    not all of it runs, or ES is not ready."""


class Failed(Exception):
    """Something was changed; the message says what state it left."""


HOST_ROOT = "/"
# The services this run has stopped or restarted. A run that fails says of each
# how it is now.
STOPPED = []


def host(path):
    """A host path; the tests put a stand-in host under --host-root."""
    return path if HOST_ROOT == "/" else os.path.join(HOST_ROOT, path.lstrip("/"))


def say(text, stream=sys.stdout):
    try:
        print(text, file=stream, flush=True)
    except OSError:
        # The terminal is gone. The work, or putting it back, goes on, and
        # what is left to say goes nowhere.
        nowhere = os.open(os.devnull, os.O_WRONLY)
        os.dup2(nowhere, stream.fileno())
        os.close(nowhere)


def run(*args, timeout=120, env=None, check=True):
    """Run a program of the host and return its result. It gets no input (the
    nomad CLI would send any as a request), and a timeout ends its whole
    process group."""
    argv = [host(args[0]), *args[1:]]
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, errors="replace", cwd="/", start_new_session=True,
                            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8", "HOME": "/root", **(env or {})})
    try:
        output, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
        raise Failed(f"{' '.join(args[:3])} did not finish within {timeout} s") from None
    if check and proc.returncode != 0:
        raise Failed(f"{' '.join(args[:3])} failed: {output.strip()[-600:]}")
    return subprocess.CompletedProcess(args, proc.returncode, output)


def systemctl(*args, check=True):
    return run("/usr/bin/systemctl", *args, timeout=300, check=check).stdout.strip()


def unit(name, prop):
    return systemctl("show", f"{name}.service", "-p", prop, "--value")


def active(name):
    return unit(name, "ActiveState") == "active"


def stopped(name):
    """Whether a service is down and stays down. One that systemd is about to
    start again is neither this nor active."""
    return unit(name, "ActiveState") in ("inactive", "failed", "")


def read(path):
    with open(host(path), encoding="utf-8") as handle:
        return handle.read()


def sync_folder(folder):
    """Put a folder's names on the disk."""
    fd = os.open(folder, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def put(path, data, mode):
    """Write a file under a temporary name, then rename it into place. It is on
    the disk when this returns. A write that fails leaves nothing behind."""
    target = host(path)
    os.makedirs(os.path.dirname(target), mode=0o755, exist_ok=True)
    clear(target + NEW)
    try:
        # Only root can read it until it has its mode: it can be a key. O_EXCL
        # refuses a file or a link that someone puts there in the meantime.
        with open(os.open(target + NEW, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as handle:
            handle.write(data)
            os.fchmod(handle.fileno(), mode)
            handle.flush()
            os.fsync(handle.fileno())
        os.rename(target + NEW, target)
    except BaseException:
        # The first error is the one to report.
        with contextlib.suppress(OSError):
            clear(target + NEW)
        raise
    sync_folder(os.path.dirname(target))


def clear(target):
    """Remove whatever is at a path of this process, a folder too."""
    if os.path.isdir(target) and not os.path.islink(target):
        shutil.rmtree(target)
    elif os.path.lexists(target):
        os.unlink(target)


def remove(path):
    """Remove a file, and what a killed run of put left beside it."""
    clear(host(path) + NEW)
    if os.path.lexists(host(path)):
        os.unlink(host(path))
        sync_folder(os.path.dirname(host(path)))


def copy(source, target):
    """Copy a file, a link or a folder with owners and modes, over what is
    there."""
    if os.path.isdir(source) and not os.path.islink(source):
        os.makedirs(target, exist_ok=True)
        for name in os.listdir(source):
            copy(f"{source}/{name}", f"{target}/{name}")
        shutil.copystat(source, target)
    else:
        if os.path.lexists(target):
            os.unlink(target)
        shutil.copy2(source, target, follow_symlinks=False)
    st = os.lstat(source)
    os.chown(target, st.st_uid, st.st_gid, follow_symlinks=False)


def acls(path):
    """The names of the ACLs on a file or folder. macOS, where the tests also
    run, keeps none there."""
    if not hasattr(os, "listxattr"):
        return []
    return [name for name in os.listxattr(path, follow_symlinks=False) if name.startswith("system.posix_acl_")]


def take_folder(path, mode):
    """Make a folder root's, with a mode and no ACL. The owner comes first,
    because an owner can set an ACL again, and never through a link."""
    fd = os.open(host(path), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fchown(fd, os.geteuid(), os.getegid())
        for name in acls(host(path)):
            os.removexattr(host(path), name)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def shown(path):
    """A path for the output. Whoever could write in a folder chose the names
    there, and one with a newline, say, could forge a line."""
    return path if path.isascii() and path.isprintable() else ascii(path)


def take_back(path):
    """Make a folder and everything in it root's, with no write for anyone
    else and no ACL. A file is written new, so that a handle someone opened
    before does not reach it. Anything else goes: the setup makes only files
    and folders there."""
    st = os.lstat(host(path))
    mode = stat.S_IMODE(st.st_mode) & 0o755
    if stat.S_ISDIR(st.st_mode):
        take_folder(path, mode)
        for name in os.listdir(host(path)):
            if name.endswith(NEW):
                clear(f"{host(path)}/{name}")
        for name in sorted(os.listdir(host(path))):
            take_back(f"{path}/{name}")
    elif stat.S_ISREG(st.st_mode):
        with open(host(path), "rb") as handle:
            put(path, handle.read(), mode)
    else:
        remove(path)


def roots_alone(path):
    """Whether only root can change what is at a path."""
    st = os.lstat(host(path))
    return st.st_uid == os.geteuid() and (stat.S_ISLNK(st.st_mode) or not st.st_mode & 0o022 and not acls(host(path)))


def below(path):
    """A path and everything below it."""
    yield path
    if os.path.isdir(host(path)) and not os.path.islink(host(path)):
        for name in sorted(os.listdir(host(path))):
            yield from below(f"{path}/{name}")


def odd_entry(top, use, everything=False):
    """What is wrong when something else than a folder is where one belongs
    or, with everything, something else than files and folders is in it; None
    if all is well."""
    for path in below(top) if everything else (top,):
        mode = os.lstat(host(path)).st_mode if os.path.lexists(host(path)) else stat.S_IFDIR
        if path == top and not stat.S_ISDIR(mode):
            return f"{path} is not a folder, {use}; put a folder there"
        if not stat.S_ISDIR(mode) and not stat.S_ISREG(mode):
            return f"{shown(path)} is not a file or a folder, {use}; remove it, or put a file there"
    return None


def nomads_odd_entry():
    """odd_entry of each place that Nomad's configuration and state have."""
    folders = [path for path, _ in NOMAD_DATA_FOLDERS] + [f"{NOMAD_DATA_DIR}/{name}" for name in NOMAD_STATE]
    problems = [odd_entry(path, "and Nomad uses it as root", everything=path == NOMAD_CONFIG_DIR) for path in (NOMAD_CONFIG_DIR, *folders)]
    return next(filter(None, problems), None)


def not_roots_alone(top, use, everything=False):
    """What is wrong when someone other than root can change a folder, or
    everything in it, with the command that ends it; None if only root can."""
    if not os.path.lexists(host(top)):
        return None
    found = [path for path in (below(top) if everything else (top,)) if not roots_alone(path)]
    if not found:
        return None
    deep = " -R" if everything else ""
    acl = f" && sudo setfacl{deep} -b {top}" if any(acls(host(path)) for path in found) else ""
    more = f" and {len(found) - 5} more" if len(found) > 5 else ""
    return f"someone other than root can change {', '.join(shown(path) for path in found[:5])}{more}, {use}: " \
           f"sudo chown{deep} root:root {top} && sudo chmod{deep} go-w {top}{acl}"


def window_folder_problem():
    """What is wrong with a folder on the way to the window's root-run files,
    or None. Whoever can write in one can replace what is below it."""
    use = "and the window runs a program from below it as root"
    for path in (os.path.dirname(os.path.dirname(LIBEXEC)), os.path.dirname(LIBEXEC), LIBEXEC):
        if problem := odd_entry(path, use) or not_roots_alone(path, use):
            return problem
    return None


def take_lock():
    """Keep the other Remote Alpha tools that restart ES out until this
    process ends."""
    try:
        fd = os.open(host(LOCK), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError as exc:
        raise Refusal(f"cannot open {LOCK}: {exc.strerror}") from None
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077:
        raise Refusal(f"{LOCK} is not a file that only root can open, so another account could hold it; "
                      "remove it once no Remote Alpha tool runs")
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise Refusal("another run of this tool, of the user identity helper (scripts/remote_alpha_user_identity.sh), of the "
                      "ES upgrade (scripts/remote_alpha_upgrade_es.sh), of the AGS upgrade (scripts/remote_alpha_upgrade_ags.sh), "
                      "of the signing key rotation (scripts/remote_alpha_rotate_signing_keys.sh) or of the recovery reissue, or a "
                      f"shell opened at step 6 of the user identity runbook (Network access), holds {LOCK}. Run this again once it "
                      f"has finished (fuser -v {LOCK} lists each process that has it open)") from None


def hold_dpkg():
    """Keep apt and dpkg out until this process ends, so that the purge of
    Nomad's package cannot meet a daily update halfway."""
    fd = os.open(host(DPKG_LOCK), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    try:
        fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (BlockingIOError, PermissionError):
        raise Refusal("apt or dpkg is at work on this host, most likely the daily update; run this again once it has "
                      f"finished (fuser -v {DPKG_LOCK} lists each process that has it open)") from None


# What runs, and whether it is well.

def package_version(name):
    """The installed version of a package, or None."""
    result = run("/usr/bin/dpkg-query", "-W", "-f", "${db:Status-Status} ${Version}", name, check=False)
    status, _, version = result.stdout.strip().partition(" ")
    return version if result.returncode == 0 and status == "installed" else None


def replaced_files(name):
    """The files the service's main process still runs although an update
    replaced them: its program, and the code it has mapped."""
    pid = unit(name, "MainPID")
    if pid in ("", "0"):
        return []
    found = set()
    program = os.readlink(host(f"/proc/{pid}/exe"))
    if program.endswith(" (deleted)"):
        found.add(program)
    for line in read(f"/proc/{pid}/maps").splitlines():
        fields = line.split(None, 5)
        if len(fields) == 6 and "x" in fields[1] and fields[5].endswith(" (deleted)") \
                and not fields[5].startswith("/memfd:"):
            found.add(fields[5])
    return sorted(path.removesuffix(" (deleted)") for path in found)


def nomad_program():
    """The program nomad.service starts, or None without the unit."""
    match = re.search(r"path=(\S+) ;", unit("nomad", "ExecStart"))
    return match.group(1) if match else None


def nomad_version(program):
    try:
        output = run(program, "version").stdout
    except OSError as exc:
        raise Failed(f"{program} does not run: {exc.strerror}") from None
    match = re.match(r"Nomad v(\d+)\.(\d+)\.(\d+)\s", output)
    if not match:
        raise Refusal(f"{program} version answers {output[:80]!r}")
    return tuple(int(part) for part in match.groups())


def dotted(version):
    return ".".join(str(part) for part in version)


def has_tokens():
    return os.path.exists(host(TOKENS + "/observer-token"))


def running_containers():
    """The names of Docker's running containers. The daemon is asked at its
    socket: the docker command refuses to speak to a daemon of another
    version, and after an update the two can differ until the window."""
    output = run("/usr/bin/curl", "-q", "--noproxy", "*", "-sS", "--fail", "-m", "30", "--unix-socket", "/run/docker.sock",
                 "http://localhost/containers/json").stdout
    try:
        return [container["Names"][0].lstrip("/") for container in json.loads(output)]
    except (ValueError, KeyError, TypeError, IndexError):
        raise Failed(f"its list of containers is {output.strip()[:200]!r}") from None


def running_allocations():
    """ES's allocations that Nomad has not finished. A host whose ES never got
    its token has none, and a Nomad that is down is not asked."""
    if not has_tokens() or not active("nomad"):
        return []
    # Just after its start Nomad denies everything for a moment, and a window
    # that has started it asks at once.
    deadline = time.monotonic() + min(WAIT_SECONDS, 10)
    while True:
        output = run(nomad_program(), "operator", "api", "-X", "GET", f"/v1/allocations?namespace={NOMAD_NAMESPACE}",
                     env={"NOMAD_ADDR": NOMAD_ADDR, "NOMAD_CACERT": NOMAD_CACERT,
                          "NOMAD_TOKEN": read(TOKENS + "/observer-token").strip()}).stdout
        if output.strip() != "Permission denied" or time.monotonic() >= deadline:
            break
        time.sleep(1)
    try:
        return [f"{allocation['ID'][:8]} ({allocation['ClientStatus']})" for allocation in json.loads(output)
                if allocation["ClientStatus"] not in ("complete", "failed", "lost")]
    except (ValueError, KeyError, TypeError):
        raise Failed(f"its list of ES's allocations is {output.strip()[:200]!r}") from None


def refuse_unfinished_runs():
    """Refuse while there is something that a restart of Docker or Nomad could
    cut off."""
    found = []
    for service, kind, running in (("Docker", "container", running_containers), ("Nomad", "allocation", running_allocations)):
        try:
            found += [f"{kind} {name}" for name in running()]
        except (Failed, OSError) as exc:
            raise Unknown(service, exc) from None
    if found:
        raise Refusal("a run is not finished: " + ", ".join(found))


def unfinished_work():
    """The note of an earlier run that did not bring back what it stopped, or
    None."""
    if not os.path.lexists(host(UNFINISHED)):
        return None
    try:
        note = json.loads(read(UNFINISHED))
        return {"command": note["command"], "since": note["since"], "es": note["es"],
                "running": [name for name in RESTARTED if name in note["running"]], "earlier": note.get("earlier")}
    except (OSError, ValueError, KeyError, TypeError):
        raise Refusal(f"{UNFINISHED}, the note of a run that did not end, is damaged, so it does not say what that run stopped. "
                      f"Start each of {', '.join((*RESTARTED, 'es'))} that should run, then remove the note") from None


def stop_es(command):
    """Stop ES, so that no new run starts, and return how it ran: "ready",
    "running" or, if it did not, "". Refuse while a run is unfinished. What ran
    is noted on disk first, for a run that is killed. From here on signals do
    not end this program: what it started it finishes or puts back, and every
    step has a time limit."""
    refuse_unfinished_runs()
    was = "" if stopped("es") else "running" if es_problem() else "ready"
    for signum in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(signum, signal.SIG_IGN)
    earlier = unfinished_work()
    if earlier:
        was = "ready" if "ready" in (was, earlier["es"]) else was or earlier["es"]
        earlier["earlier"] = None  # this one knows what the one before it did
    running = [name for name in RESTARTED if active(name) or earlier and name in earlier["running"]]
    write_note({"command": command, "since": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
                "es": was, "running": running, "earlier": earlier})
    try:
        stop("es")
        refuse_unfinished_runs()
    except Exception as exc:
        bring_back(exc, was)
        raise
    return was


def write_note(note):
    put(UNFINISHED, json.dumps(note).encode(), 0o600)


def bring_back(reason, es, *names):
    """Start again what this run stopped before it changed anything, for the
    reason that ends it. What an earlier run left to do is still to do, so its
    note comes back."""
    problems = []
    for name in names:
        try:
            systemctl("start", name)
        except Failed as exc:
            problems.append(str(exc))
    try:
        start_es(es)
    except Failed as exc:
        problems.append(str(exc))
    problems = problems or [f"{name} did not keep running" for name in names if not active(name)]
    if problems:
        raise NotBack("; then ".join([str(reason), *problems]))
    if earlier := unfinished_work()["earlier"]:
        write_note(earlier)
    else:
        remove(UNFINISHED)


def stop(*names):
    for name in names:
        if stopped(name):
            continue
        STOPPED.append(name)
        systemctl("stop", name)
        if not stopped(name):
            raise Failed(f"{name} did not stop")


def es_problem():
    """Why ES does not answer /health as ready, or None. ES answers 200 also
    while it is not ready."""
    try:
        http = json.loads(read(ES_CONFIG))["http"]
        url = f"https://{http['bind_address']}:{http['port']}/health"
        settings = dict(line.split("=", 1) for line in read(HEALTHCHECK_ENV).splitlines() if "=" in line)
        ca, cert, key = (settings[name].strip("\"'") for name in ("CA_CERT", "OPERATOR_CERT", "OPERATOR_KEY"))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return f"it is unknown whether ES is ready: {ES_CONFIG} and {HEALTHCHECK_ENV} do not say how to ask it ({exc!r})"
    result = run("/usr/bin/curl", "-q", "--noproxy", "*", "--proto", "=https", "-sS", "-m", "10", "-w", "\\n%{http_code}\\n",
                 "--cacert", ca, "--cert", cert, "--key", key, url, check=False)
    body, _, code = result.stdout.rstrip("\n").rpartition("\n")
    try:
        answer = json.loads(body)
        if result.returncode == 0 and code == "200" and answer["status"] == "healthy" and answer["ready"] is True:
            return None
    except (ValueError, KeyError, TypeError):
        pass
    return f"ES is not ready: {' '.join(result.stdout.split())[:300]}"


def start_es(was="ready"):
    """Start ES if it ran, and wait until it is ready if it was."""
    if was:
        systemctl("start", "es")
    if was == "ready":
        wait_for_es()


def wait_for_es():
    deadline = time.monotonic() + WAIT_SECONDS
    while (problem := es_problem()) is not None:
        if time.monotonic() >= deadline:
            raise Failed(f"{problem} (after {WAIT_SECONDS} s)")
        time.sleep(1)
    say("ES is ready")


def how_to_start(name):
    """While an upgrade is cut off, only its rollback is right: a start by
    hand could give one Nomad the state of another."""
    return "" if cut_off_upgrades() else f"; start it with: sudo systemctl start {name}"


def what_is_down(names):
    """What is wrong with services that must run, one line for each. A host
    can be without some, but not without those that ES's jobs run on."""
    problems = []
    for name in names:
        if unit(name, "LoadState") == "not-found":
            if name in RESTARTED:
                problems.append(f"this host has no {name}.service")
        elif (state := unit(name, "ActiveState")) != "active":
            problems.append(f"{name} is {state}{how_to_start(name)}")
        elif name == "es":
            problems += filter(None, [es_problem(), None if has_tokens() else "ES has no Nomad token on this host, so it cannot submit a job: "
                                                                              "scripts/nomad_acl_setup.sh makes it"])
    return problems


def nomad_acl(command, *args):
    """Run a check of scripts/internal/nomad_acl.py with ES's token files, and
    return what it says."""
    name = unit("es", "User") or "root"
    try:
        account = pwd.getpwnam(name)
    except KeyError:
        raise Refusal(f"es.service runs as the account {name}, which does not exist") from None
    # The setup gives the observer token to the operator who ran it, or to
    # OBSERVER_USER, so any owner is right here.
    observer = os.lstat(host(TOKENS + "/observer-token"))
    output = run("/usr/bin/python3", "-I", "-B", NOMAD_ACL_TOOL, command, "--addr", NOMAD_ADDR, "--ca-file", NOMAD_CACERT,
                 "--es-token-file", TOKENS + "/es-token", "--es-token-owner", f"{account.pw_uid}:{account.pw_gid}",
                 "--observer-token-file", TOKENS + "/observer-token", "--observer-token-owner", f"{observer.st_uid}:{observer.st_gid}", *args,
                 timeout=WAIT_SECONDS + 60).stdout
    return output.strip()


def prove_placement(since, seconds=WAIT_SECONDS):
    """ES's job shapes can be placed on Nomad's node, which has registered
    again since the Unix time since, its last start; 0 is any time. Return
    what the proof says."""
    if has_tokens():
        return nomad_acl("placement", "--es-config", ES_CONFIG, "--fresh-after", str(since), "--wait-seconds", str(seconds))
    return "no ES token on this host, so no plan of ES's jobs was made"


def prove_access_control():
    """Access control in Nomad is as nomad_acl_setup.sh made it."""
    if has_tokens():
        say(nomad_acl("check", "--management-token-file", TOKENS + "/management-token"))


# Nomad's release.

def release_block(command):
    """Run a command with the setup script's nomad_release block defined."""
    try:
        with open(SETUP_SCRIPT, encoding="utf-8") as handle:
            text = handle.read()
        block = text[text.index("# BEGIN nomad_release "):text.index("# END nomad_release\n")]
    except (OSError, ValueError):
        raise Refusal(f"{SETUP_SCRIPT} with its nomad_release block is not here; run this from the clone") from None
    return run("/usr/bin/bash", "-euo", "pipefail", "-c", f"{block}\n{command}", timeout=900).stdout


def pinned_release():
    version, program, unit_path = release_block('echo "$NOMAD_RELEASE" "$NOMAD_BINARY" "$NOMAD_UNIT_PATH"').split()
    return {"version": tuple(int(part) for part in version.split(".")), "program": program, "unit": unit_path,
            "unit_text": release_block("nomad_service_unit")}


def cut_off_upgrades():
    """Backups of an upgrade-nomad that wrote neither its end nor a rollback."""
    folder = host(BACKUPS)
    names = sorted(os.listdir(folder)) if os.path.isdir(folder) else []
    return [f"{BACKUPS}/{name}" for name in names
            if os.path.exists(f"{folder}/{name}/manifest.json") and not os.path.exists(f"{folder}/{name}/result")]


def nomad_moves(pin):
    """Whether the host differs from the pinned release, and how it is now."""
    program = nomad_program()
    if program is None:
        raise Refusal("this host has no nomad.service")
    now = {"version": nomad_version(program), "program": program, "unit": unit("nomad", "FragmentPath"),
           "package": package_version("nomad")}
    same = (now["version"], now["program"], now["unit"], now["package"]) == (pin["version"], pin["program"], pin["unit"], None) \
        and read(now["unit"]) == pin["unit_text"]
    return not same, now


def start_nomad():
    """Start Nomad with the unit that is on the disk now, and return the Unix
    time just before."""
    systemctl("daemon-reload")
    systemctl("reenable", "nomad")
    since = int(time.time())
    systemctl("start", "nomad")
    return since


def contents(backup):
    """What each entry of a backup is: a file by its SHA-256, a link by its
    target. The manifest and the result are not part of it, nor is the folder
    new, which the upgrade empties."""
    found = {}
    for part in ("nomad", "nomad.service", "nomad.d", "state"):
        if not os.path.lexists(host(f"{backup}/{part}")):
            continue
        for path in below(f"{backup}/{part}"):
            name = path.removeprefix(backup + "/")
            if os.path.islink(host(path)):
                found[name] = "link to " + os.readlink(host(path))
            elif os.path.isdir(host(path)):
                found[name] = "folder"
            else:
                with open(host(path), "rb") as handle:
                    found[name] = hashlib.sha256(handle.read()).hexdigest()
    return found


def finish_backup(backup, manifest):
    """Write the manifest, which makes the backup complete, once everything
    else in it is on the disk."""
    manifest = {**manifest, "contents": contents(backup)}
    os.sync()
    put(f"{backup}/manifest.json", json.dumps(manifest, indent=2).encode(), 0o600)


def read_backup(backup):
    """The manifest of a complete backup that is still as it was written."""
    if os.path.dirname(backup) != BACKUPS or not os.path.exists(host(f"{backup}/manifest.json")):
        raise Refusal(f"{backup} is not a complete backup in {BACKUPS}")
    try:
        manifest = json.loads(read(f"{backup}/manifest.json"))
        want = {**manifest["contents"]}
        _ = manifest["from"], manifest["to"], manifest["es"]
    except (ValueError, KeyError, TypeError):
        want = {}
    found = contents(backup)
    different = sorted(name for name in {**want, **found} if want.get(name) != found.get(name))
    if different or not want:
        problem = f"its manifest does not match {', '.join(shown(name) for name in different[:5])}" if want \
            else "its manifest.json does not say what it should hold"
        raise Refusal(f"{backup} is damaged, so it cannot be put back: {problem}. Use another backup, and move this one out of "
                      f"{BACKUPS} once Nomad runs as it should")
    return manifest


def put_nomad_back(backup, es):
    """restore_nomad; if that fails, the message says how to repeat it."""
    try:
        return restore_nomad(backup, read_backup(backup), es)
    except (Refusal, Failed, OSError) as exc:
        raise Failed(f"putting the Nomad of {backup} back failed: {exc}. Repeat it: rollback-nomad --backup-dir {backup}") from None


def restore_nomad(backup, manifest, es):
    """Put the backup's Nomad back: its program, unit, configuration and
    state, and start ES if it ran at the backup or, as es says, just now.
    Nothing this needs comes from the network. A Nomad that came from
    HashiCorp's package runs as before, but dpkg no longer lists it.

    Return what is wrong with the host once that Nomad runs again. Another
    rollback would not mend it, so the backup then counts as put back."""
    was, new = manifest["from"], manifest["to"]
    say(f"putting Nomad {dotted(was['version'])} back from {backup}")
    # From here until the end the backup counts as one that must be put back.
    remove(f"{backup}/result")
    stop("es", "nomad")
    # The disk may be full, and the release that the upgrade fetched is of no
    # use now.
    clear(host(f"{backup}/new"))
    name_what_others_could_change()
    for path, mode in NOMAD_DATA_FOLDERS:
        take_folder(path, mode)
    for name in NOMAD_STATE:
        folder = host(f"{NOMAD_DATA_DIR}/{name}")
        if os.path.lexists(folder):
            shutil.rmtree(folder)
        copy(host(f"{backup}/state/{name}"), folder)
    put_configuration(backup)
    # The old ones are there before the new ones go, so that nomad.service is
    # without its program for as short as possible. One that is still there
    # needs no second copy.
    for key, name in (("program", "nomad"), ("unit", "nomad.service")):
        source = host(f"{backup}/{name}")
        if not os.path.isfile(host(was[key])) or not filecmp.cmp(source, host(was[key]), shallow=False):
            with open(source, "rb") as handle:
                put(was[key], handle.read(), stat.S_IMODE(os.stat(source).st_mode) & 0o755)
    for key in ("unit", "program"):
        if new[key] != was[key]:
            remove(new[key])
    added = [shown(path) for path in below(NOMAD_CONFIG_DIR) if not os.path.lexists(host(f"{backup}/nomad.d{path.removeprefix(NOMAD_CONFIG_DIR)}"))]
    hint = f"; {', '.join(added)} came after this backup, and Nomad {dotted(was['version'])} may not understand it" if added else ""
    for path in added:
        say(f"{path} came after this backup, and it stays")
    try:
        since = start_nomad()
    except Failed as exc:
        raise Failed(f"{exc}{hint}") from None
    problems = []
    try:
        say(prove_placement(since))
    except (Refusal, Failed) as exc:
        problems.append(f"ES's jobs cannot be placed on it: {exc}")
        made = os.stat(host(f"{backup}/manifest.json")).st_mtime
        if any(os.path.exists(host(f"{TOKENS}/{name}")) and os.stat(host(f"{TOKENS}/{name}")).st_mtime > made for name in ("es-token", "observer-token")):
            problems.append("Nomad's tokens were made after this backup, so it does not know them: make new ones with "
                            "scripts/nomad_acl_setup.sh rotate, with the ES_USER and OBSERVER_USER of this host, and restart ES")
    if not active("nomad"):
        raise Failed("; ".join([f"Nomad did not keep running{hint}", *problems]))
    if es or manifest["es"]:
        try:
            start_es()
        except Failed as exc:
            problems.append(str(exc))
        if not active("nomad"):
            problems.append("Nomad did not keep running")
    return problems


def finish(backup, result, problems=()):
    """Write how an upgrade ended, once what it changed is on the disk."""
    os.sync()
    put(f"{backup}/result", (result + "\n").encode(), 0o600)
    if not problems:
        remove(UNFINISHED)


def name_what_others_could_change():
    """Name each path of Nomad's that is not root's alone, before it is taken
    back, so that the operator can check what it holds, and each that goes."""
    for path in (*below(NOMAD_CONFIG_DIR), *(path for path, _ in NOMAD_DATA_FOLDERS)):
        if not os.path.lexists(host(path)):
            continue
        st = os.lstat(host(path))
        if path.startswith(NOMAD_CONFIG_DIR) and not stat.S_ISREG(st.st_mode) and not stat.S_ISDIR(st.st_mode):
            say(f"{shown(path)} is not a file or a folder, and Nomad uses it as root; it is removed")
        elif not roots_alone(path):
            say(f"someone other than root could change {shown(path)} (uid {st.st_uid}, gid {st.st_gid}, mode {stat.S_IMODE(st.st_mode):04o}), "
                f"which Nomad uses as root; it is root's now, so check what it holds")


def put_configuration(backup):
    """Make Nomad's configuration root's, and write each of its files as the
    backup holds it. Nomad's TLS files stay as they are, because ES is pinned
    to them; one that is missing comes from the backup. Files that the backup
    does not have stay, too."""
    os.makedirs(host(NOMAD_CONFIG_DIR), mode=0o755, exist_ok=True)
    take_back(NOMAD_CONFIG_DIR)
    for source in below(f"{backup}/nomad.d"):
        path = NOMAD_CONFIG_DIR + source.removeprefix(f"{backup}/nomad.d")
        if NEW in path:
            continue  # what a killed run of put had left
        mode = stat.S_IMODE(os.stat(host(source)).st_mode) & 0o755
        if os.path.isdir(host(source)):
            os.makedirs(host(path), mode=mode, exist_ok=True)
        elif not (path.startswith(os.path.dirname(NOMAD_CACERT) + "/") and os.path.exists(host(path))):
            with open(host(source), "rb") as handle:
                put(path, handle.read(), mode)


def install_nomad(backup, pin, now):
    """Replace Nomad, which is stopped, with the release in the backup's
    folder new."""
    name_what_others_could_change()
    with open(host(f"{backup}/new/nomad"), "rb") as handle:
        put(pin["program"], handle.read(), 0o755)
    put(pin["unit"], pin["unit_text"].encode(), 0o644)
    if now["package"]:
        # Purging takes the package's program, unit and account, and the
        # configuration files it brought, so those come back from the backup.
        # A package only removed would delete them at a later purge.
        run("/usr/bin/dpkg", "--purge", "nomad", timeout=300, env={"DPKG_FRONTEND_LOCKED": "1"})
    for path, mode in NOMAD_DATA_FOLDERS:
        take_folder(path, mode)
    put_configuration(backup)
    for key in ("program", "unit"):
        if now[key] != pin[key]:
            remove(now[key])


def cmd_upgrade_nomad(_args):
    take_lock()
    pin = pinned_release()
    # First, because it can have left nomad.service without its program.
    if cut_off_upgrades():
        raise Refusal("an earlier upgrade was cut off; run rollback-nomad --backup-dir " + cut_off_upgrades()[0])
    needed, now = nomad_moves(pin)
    if not needed:
        say(f"nothing to do: Nomad {dotted(pin['version'])} from its pinned release is installed")
        return
    was, to = dotted(now["version"]), dotted(pin["version"])
    if now["version"] > pin["version"]:
        raise Refusal(f"Nomad {was} is newer than the pinned {to}, and Nomad's state cannot go back to an older version")
    if not active("nomad") or not active("docker"):
        raise Refusal("Nomad and Docker must run before the upgrade, so that a fault it causes can be told from an older one")
    if not stopped("es") and (problem := es_problem()):
        raise Refusal(problem)
    if problem := nomads_odd_entry():
        raise Refusal(problem)
    refuse_unfinished_runs()
    try:
        say(prove_placement(0, seconds=10))
        prove_access_control()
    except Failed as exc:
        raise Refusal(f"Nomad {was} does not pass the proof that Nomad {to} must pass after the upgrade: {exc}") from None
    if now["package"]:
        hold_dpkg()

    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = f"{BACKUPS}/{stamp}-{was}-to-{to}"
    for folder in (BACKUPS, backup, f"{backup}/new", f"{backup}/state"):
        os.makedirs(host(folder), mode=0o700, exist_ok=folder == BACKUPS)
    es = None
    complete = False
    # Until ES stops, each of these ends the upgrade as Ctrl-C does, which
    # removes the unfinished backup. Under nohup, SIGHUP stays ignored.
    for signum in (signal.SIGTERM, signal.SIGHUP):
        if signal.getsignal(signum) != signal.SIG_IGN:
            signal.signal(signum, signal.default_int_handler)
    try:
        release_block(f"nomad_release_fetch '{host(backup)}/new'")
        fetched = nomad_version(f"{backup}/new/nomad")
        if fetched != pin["version"]:
            raise Refusal(f"the pinned archive holds Nomad {dotted(fetched)}")
        say(run(f"{backup}/new/nomad", "config", "validate", NOMAD_CONFIG_DIR).stdout.strip())
        copy(host(now["program"]), host(f"{backup}/nomad"))
        copy(host(now["unit"]), host(f"{backup}/nomad.service"))
        copy(host(NOMAD_CONFIG_DIR), host(f"{backup}/nomad.d"))
        say(f"moving Nomad {was} to {to}; backup in {backup}")
        es = stop_es("upgrade-nomad")
        stop("nomad")
        for name in NOMAD_STATE:
            copy(host(f"{NOMAD_DATA_DIR}/{name}"), host(f"{backup}/state/{name}"))
        finish_backup(backup, {"from": now, "to": pin, "es": bool(es)})
        complete = True
        install_nomad(backup, pin, now)
        say(prove_placement(start_nomad()))
        prove_access_control()
        start_es(es)
        if not active("nomad"):
            raise Failed("Nomad did not keep running")
    except BaseException as exc:
        if complete:
            say(f"the upgrade failed: {exc}", sys.stderr)
            problems = put_nomad_back(backup, es)
            finish(backup, f"put back: {exc}", problems)
            raise Failed("; ".join([f"Nomad {to} did not pass, and Nomad {was} is back", *problems])) from None
        shutil.rmtree(host(backup))
        reason = str(exc) or type(exc).__name__
        if es is not None:
            say(f"the upgrade stops before it changes Nomad: {reason}", sys.stderr)
            bring_back(reason, es, "nomad")
        raise Refusal(reason) from None
    shutil.rmtree(host(f"{backup}/new"))
    finish(backup, "upgraded")
    say(f"Nomad {to} runs. To go back, which forgets every job and token since: rollback-nomad --backup-dir {backup}")


def cmd_rollback_nomad(args):
    take_lock()
    backup = os.path.normpath(args.backup_dir)
    manifest = read_backup(backup)
    if problem := nomads_odd_entry():
        raise Refusal(problem)
    try:
        es = stop_es("rollback-nomad")
    except Unknown as exc:
        way = "stop it and run this again: sudo systemctl stop nomad" if exc.service == "Nomad" \
            else "restart it, which can end a run, and run this again: sudo systemctl restart docker"
        raise Refusal(f"{exc}. If {exc.service} does not answer, {way}") from None
    problems = put_nomad_back(backup, es)
    finish(backup, "put back by rollback-nomad", problems)
    if problems:
        raise Failed("; ".join([f"Nomad {dotted(manifest['from']['version'])} is back", *problems]))
    say("the rollback is complete")


# The update window.

def window_files():
    def own(name):
        with open(os.path.join(HERE, name), "rb") as handle:
            return handle.read()

    return {
        "/etc/needrestart/conf.d/execution-substrate.conf": NEEDRESTART_CONF.encode(),
        "/etc/apt/apt.conf.d/52execution-substrate-updates": APT_CONF.encode(),
        DAILY_HOLD: DAILY_HOLD_CONF.encode(),
        "/etc/systemd/system/apt-daily-upgrade.service.d/execution-substrate.conf": DAILY_DROP_IN.encode(),
        f"{LIBEXEC}/remote_alpha_host_updates.py": own("remote_alpha_host_updates.py"),
        f"{LIBEXEC}/nomad_acl.py": own("nomad_acl.py"),
        f"/etc/systemd/system/{WINDOW}.service": WINDOW_SERVICE.encode(),
        f"/etc/systemd/system/{WINDOW}.timer": WINDOW_TIMER.encode(),
    }


def daily_updates_off():
    """What keeps apt's daily security updates from running, or None. Another
    file of apt's configuration can override the window's."""
    settings = {name.lower(): value for name, value
                in re.findall(r'^APT::Periodic::([\w-]+) "(.*)";$', run("/usr/bin/apt-config", "dump").stdout, re.M | re.I)}
    off = [f'APT::Periodic::{name} is "0"' for name, default in (("Enable", "1"), ("Update-Package-Lists", "0"), ("Unattended-Upgrade", "0"))
           if settings.get(name.lower(), default) == "0"]
    off += [f"{timer} is not active" for timer in ("apt-daily.timer", "apt-daily-upgrade.timer")
            if systemctl("show", timer, "-p", "ActiveState", "--value") != "active"]
    return "the daily security updates are off: " + ", ".join(off) if off else None


def cmd_install_window(_args):
    take_lock()
    missing = [name for name in ("needrestart", "unattended-upgrades") if package_version(name) is None]
    if missing:
        raise Refusal(f"install {' and '.join(missing)} first: sudo apt-get install -y {' '.join(missing)}")
    if problem := window_folder_problem():
        raise Refusal(problem)
    if systemctl("show", f"{WINDOW}.timer", "-p", "ActiveState", "--value") != "active":
        # With an old time, systemd would run the window at once, to catch up.
        remove(WINDOW_TIMER_STAMP)
    for path, data in window_files().items():
        put(path, data, 0o644)
    systemctl("daemon-reload")
    systemctl("enable", "--now", f"{WINDOW}.timer")
    say(f"the update window is installed; next: {systemctl('show', WINDOW + '.timer', '-p', 'NextElapseUSecRealtime', '--value')}")
    if problem := daily_updates_off():
        say(f"attention: {problem}", sys.stderr)


def cmd_remove_window(_args):
    take_lock()
    systemctl("disable", "--now", f"{WINDOW}.timer", check=False)
    for path in (*window_files(), WINDOW_TIMER_STAMP):
        remove(path)
    systemctl("daemon-reload")
    say("the update window is removed; updates restart services at any time again")


def held_updates():
    """The held packages that unattended-upgrade would install now. It takes
    security updates alone, so apt's newer version is not enough. It is asked
    only if there is one, because that takes it a while."""
    installed = [name for name in HELD_PACKAGES if package_version(name)]
    if not installed:
        return []
    output = run("/usr/bin/apt-get", "-s", "install", "--only-upgrade", *installed).stdout
    if not any(line.startswith("Inst ") and line.split()[1] in installed for line in output.splitlines()):
        return []
    output = run("/usr/bin/unattended-upgrade", "--dry-run", "-v", timeout=900).stdout
    if match := re.search(r"^Packages that will be upgraded:(.*)$", output, re.M):
        return [name for name in installed if name in match.group(1).split()]
    if "No packages found that can be upgraded unattended" in output:
        return []
    raise Failed(f"unattended-upgrade --dry-run does not say what it would install: {output.strip()[-300:]}")


def cmd_run_window(_args):
    take_lock()
    if cut_off_upgrades():
        raise Refusal("an upgrade was cut off; run rollback-nomad --backup-dir " + cut_off_upgrades()[0])
    earlier = unfinished_work()
    es = earlier["es"] if earlier else ""
    done = []
    try:
        if earlier:
            done.append(f"finished the {earlier['command']} of {earlier['since']}")
            say(f"{earlier['command']} of {earlier['since']} did not bring back what it stopped; starting what is down")
            for name in earlier["running"]:
                systemctl("start", name)
        updates = held_updates()
        since = 0
        if updates or any(replaced_files(name) for name in (*RESTARTED, "es")):
            es = stop_es("run-window")
            if updates:
                say(f"installing the security updates that the daily run holds back, of {', '.join(updates)}")
                say(run("/usr/bin/unattended-upgrade", "-v", timeout=1800).stdout.strip())
                done.append("ran unattended-upgrade")
            for name in RESTARTED:
                if files := replaced_files(name):
                    say(f"restarting {name}, which runs files that an update replaced: {', '.join(files)}")
                    since = int(time.time()) if name == "nomad" else since
                    STOPPED.append(name)
                    systemctl("restart", name)
                    done.append(f"restarted {name}")
            if es:
                done.append("restarted es")
        if not stopped("nomad"):
            say(prove_placement(since))
    except NotBack:
        raise
    except Exception as exc:
        try:
            start_es(es)
        except Failed as problem:
            raise Failed(f"{exc}; then {problem}") from None
        raise
    did = ", ".join(done) or "nothing to do"
    start_es(es and "running")
    if es or not stopped("es"):
        wait_for_es()
    # Also a service that was down before the window: a success says that ES
    # can take runs.
    if problems := what_is_down((*RESTARTED, "es")):
        raise Failed(f"{did}, but {'; '.join(problems)}")
    remove(UNFINISHED)
    record = f"{datetime.datetime.now().astimezone().isoformat(timespec='seconds')} {did}"
    put(WINDOW_RECORD, (record + "\n").encode(), 0o644)
    say(record)


# The report.

def cmd_check(_args):
    """Report each part on its own: one that cannot be looked at says so, and
    the others are still reported."""
    attention = []

    def line(good, text):
        say(f"{'ok       ' if good else 'attention'}  {text}")
        if not good:
            attention.append(text)

    for part in (check_unfinished, check_services, check_nomad, check_folders, check_window, check_replaced, check_packages, check_reboot):
        try:
            for good, text in part():
                line(good, text)
        except (Refusal, Failed, OSError, ValueError) as exc:
            line(False, str(exc))
    return 1 if attention else 0


def check_unfinished():
    backups = cut_off_upgrades()
    for backup in backups:
        yield False, f"an upgrade or its rollback was cut off, or one runs now: rollback-nomad --backup-dir {backup}"
    if earlier := unfinished_work():
        yield False, f"{earlier['command']} of {earlier['since']} did not bring back what it stopped, or its proof failed: " \
            f"{'that rollback' if backups else 'run-window'} finishes it"


def check_services():
    problems = what_is_down(KEPT_RUNNING)
    for problem in problems:
        yield False, problem
    if not problems:
        here = [name for name in KEPT_RUNNING if unit(name, "LoadState") != "not-found"]
        yield True, f"running: {', '.join(here)}" + ("; ES is ready" if "es" in here else "")
    if not stopped("nomad"):
        try:
            yield True, prove_placement(0, seconds=10)
        except (Refusal, Failed) as exc:
            yield False, f"ES's jobs cannot be placed: {exc}"


def check_nomad():
    program = nomad_program()
    if not program:
        return
    version = dotted(nomad_version(program))
    if not os.path.exists(SETUP_SCRIPT):
        yield True, f"Nomad {version} ({program})"
        return
    pin = pinned_release()
    needed, _ = nomad_moves(pin)
    yield not needed, f"Nomad {version} ({program})" + (f"; upgrade-nomad moves it to the pinned {dotted(pin['version'])}" if needed else ", the pinned version, program and unit")


def check_folders():
    """Whether only root can change what Nomad and the window use as root."""
    problems = [nomads_odd_entry(), window_folder_problem()]
    for path in (NOMAD_CONFIG_DIR, *(path for path, _ in NOMAD_DATA_FOLDERS)):
        problems.append(not_roots_alone(path, "which Nomad uses as root", everything=path == NOMAD_CONFIG_DIR))
    for problem in filter(None, problems):
        yield False, problem


def check_window():
    different = [path for path, data in window_files().items()
                 if not os.path.exists(host(path)) or open(host(path), "rb").read() != data]
    timer = systemctl("show", f"{WINDOW}.timer", "-p", "ActiveState", "--value")
    if different or timer != "active":
        yield False, "the update window is not installed as this version installs it: run install-window (" \
            + ", ".join(different or [f"its timer is {timer or 'missing'}"]) + ")"
    else:
        for what, stamp, days, service in (("daily security updates", DAILY_STAMP, DAILY_OVERDUE_DAYS, "apt-daily-upgrade"),
                                           ("update window", WINDOW_RECORD, WINDOW_OVERDUE_DAYS, WINDOW)):
            done = os.path.exists(host(stamp))
            since = os.stat(host(stamp if done else f"/etc/systemd/system/{WINDOW}.timer")).st_mtime
            when = datetime.datetime.fromtimestamp(since).astimezone().isoformat(timespec="minutes")
            good = time.time() - since < days * 86400
            yield good, f"{what}: " + (f"last succeeded {when}" if done else f"none succeeded since the window was installed at {when}") \
                + ("" if good else f"; overdue, see journalctl -u {service}")
    if problem := daily_updates_off():
        yield False, problem


def check_replaced():
    for name in KEPT_RUNNING:
        if files := replaced_files(name):
            waits = name in (*RESTARTED, "es")
            yield waits, f"{name} runs files that an update replaced ({', '.join(files)}); " \
                + ("the next window restarts it" if waits else "restart it by hand" + (" and unseal it" if name == "vault" else ""))


def check_packages():
    for name in UNCOVERED_PACKAGES:
        if installed := package_version(name):
            candidate = re.search(r"Candidate: (\S+)", run("/usr/bin/apt-cache", "policy", name).stdout)
            newest = candidate.group(1) if candidate else "unknown"
            yield newest == installed, f"{name} {installed} is not Ubuntu's, so no automatic update covers it (its repository offers {newest})"


def check_reboot():
    if os.path.exists(host("/run/reboot-required")):
        yield False, "an update waits for a reboot of the host; Vault is sealed after one"


def say_what_runs():
    """After a run that failed: how each service it stopped is now."""
    for name in dict.fromkeys(STOPPED):
        problem = None
        try:
            state = unit(name, "ActiveState")
            if name == "es" and state == "active":
                problem = es_problem()
        except (Refusal, Failed, OSError) as exc:
            state = f"in an unknown state ({exc})"
        if state == "active":
            now = "it runs again" + (f", but {problem}" if problem else " and is ready" if name == "es" else "")
        else:
            now = f"it is {state}{how_to_start(name)}"
        say(f"host updates: this run stopped {name}: {now}", sys.stderr)


def main(argv):
    global HOST_ROOT
    parser = argparse.ArgumentParser(prog="remote_alpha_host_updates.sh", description=__doc__, allow_abbrev=False,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--host-root", default="/", help=argparse.SUPPRESS)  # the tests' stand-in host
    commands = parser.add_subparsers(dest="command", required=True)
    for name, function in (("check", cmd_check), ("upgrade-nomad", cmd_upgrade_nomad), ("rollback-nomad", cmd_rollback_nomad),
                           ("install-window", cmd_install_window), ("remove-window", cmd_remove_window),
                           ("run-window", cmd_run_window)):
        command = commands.add_parser(name, allow_abbrev=False)
        command.set_defaults(function=function)
        if name == "rollback-nomad":
            command.add_argument("--backup-dir", required=True)
    args = parser.parse_args(argv)
    HOST_ROOT = "/" if os.path.realpath(args.host_root) == "/" else os.path.realpath(args.host_root)
    if HOST_ROOT == "/" and os.geteuid() != 0:
        print("host updates: run this as root (sudo)", file=sys.stderr)
        return 1
    os.umask(0o022)
    for path in (SETUP_SCRIPT, NOMAD_ACL_TOOL):
        st = os.lstat(path) if os.path.lexists(path) else None
        if st and (not stat.S_ISREG(st.st_mode) or st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022):
            say(f"host updates: refused, nothing was changed: someone other than root can change {path}", sys.stderr)
            return 1
    try:
        return args.function(args) or 0
    except Refusal as exc:
        say(f"host updates: refused, nothing was changed{' but the services below' if STOPPED else ''}: {exc}", sys.stderr)
    except (Failed, OSError) as exc:
        say(f"host updates: failed: {exc}", sys.stderr)
    say_what_runs()
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
