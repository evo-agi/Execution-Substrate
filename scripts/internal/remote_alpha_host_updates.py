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
run starts, and refuse to go on while a run is unfinished. They never restart
Vault, which seals when it stops, nor SPIRE.

Contract: .docs/system_overview/remote_supported_host_alpha.md, section
"Host Updates".
"""

import argparse
import datetime
import fcntl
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
TimeoutStartSec=45min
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
    """Nothing was changed."""


class Failed(Exception):
    """Something was changed; the message says what state it left."""


HOST_ROOT = "/"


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


def read(path):
    with open(host(path), encoding="utf-8") as handle:
        return handle.read()


def put(path, data, mode):
    """Write a file under a temporary name, then rename it into place."""
    target = host(path)
    os.makedirs(os.path.dirname(target), mode=0o755, exist_ok=True)
    temporary = target + ".execution-substrate-new"
    if os.path.lexists(temporary):
        os.unlink(temporary)
    with open(temporary, "xb") as handle:
        handle.write(data)
        os.fchmod(handle.fileno(), mode)
        handle.flush()
        os.fsync(handle.fileno())
    os.rename(temporary, target)


def remove(path):
    if os.path.lexists(host(path)):
        os.unlink(host(path))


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
    output = run(program, "version").stdout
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
        raise Refusal(f"Docker did not list its containers: {output.strip()[:200]}") from None


def unfinished_runs():
    """Everything a restart of Docker or Nomad could cut off: running
    containers, and ES's allocations that Nomad has not finished. A host
    whose ES never got its token has none of those."""
    found = [f"container {name}" for name in running_containers()]
    if has_tokens() and active("nomad"):
        output = run(nomad_program(), "operator", "api", "-X", "GET", f"/v1/allocations?namespace={NOMAD_NAMESPACE}",
                     env={"NOMAD_ADDR": NOMAD_ADDR, "NOMAD_CACERT": NOMAD_CACERT,
                          "NOMAD_TOKEN": read(TOKENS + "/observer-token").strip()}).stdout
        try:
            allocations = json.loads(output)
            found += [f"allocation {allocation['ID'][:8]} ({allocation['ClientStatus']})" for allocation in allocations
                      if allocation["ClientStatus"] not in ("complete", "failed", "lost")]
        except (ValueError, KeyError, TypeError):
            raise Refusal(f"Nomad did not list ES's allocations: {output.strip()[:200]}") from None
    return found


def refuse_unfinished_runs():
    try:
        found = unfinished_runs()
    except Failed as exc:
        raise Refusal(f"it is unknown whether a run is finished: {exc}") from None
    if found:
        raise Refusal("a run is not finished: " + ", ".join(found))


def stop_es():
    """Stop ES, so that no new run starts, and return whether it ran. Refuse
    while a run is unfinished. From here on signals do not end this program:
    what it started it finishes or puts back, and every step has a time
    limit."""
    refuse_unfinished_runs()
    ran = active("es")
    for signum in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(signum, signal.SIG_IGN)
    if ran:
        try:
            stop("es")
            refuse_unfinished_runs()
        except Exception:
            systemctl("start", "es")
            raise
    return ran


def stop(*names):
    for name in names:
        if unit(name, "LoadState") == "not-found":
            continue  # a host that has no ES yet
        systemctl("stop", name)
        if unit(name, "ActiveState") not in ("inactive", "failed"):
            raise Failed(f"{name} did not stop")


def es_problem():
    """Why ES does not answer /health as ready, or None. ES answers 200 also
    while it is not ready."""
    http = json.loads(read(ES_CONFIG))["http"]
    settings = dict(line.split("=", 1) for line in read(HEALTHCHECK_ENV).splitlines() if "=" in line)
    ca, cert, key = (settings[name].strip("\"'") for name in ("CA_CERT", "OPERATOR_CERT", "OPERATOR_KEY"))
    result = run("/usr/bin/curl", "-q", "--noproxy", "*", "--proto", "=https", "-sS", "-m", "10", "-w", "\\n%{http_code}\\n",
                 "--cacert", ca, "--cert", cert, "--key", key, f"https://{http['bind_address']}:{http['port']}/health", check=False)
    body, _, code = result.stdout.rstrip("\n").rpartition("\n")
    try:
        answer = json.loads(body)
        if result.returncode == 0 and code == "200" and answer["status"] == "healthy" and answer["ready"] is True:
            return None
    except (ValueError, KeyError, TypeError):
        pass
    return f"ES is not ready: {' '.join(result.stdout.split())[:300]}"


def start_es():
    systemctl("start", "es")
    deadline = time.monotonic() + WAIT_SECONDS
    while (problem := es_problem()) is not None:
        if time.monotonic() >= deadline:
            raise Failed(f"{problem} ({WAIT_SECONDS} s after its start)")
        time.sleep(1)
    say("ES is ready")


def nomad_acl(command, *args):
    """Run a check of scripts/internal/nomad_acl.py with ES's token files."""
    account = pwd.getpwnam(unit("es", "User") or "root")
    output = run("/usr/bin/python3", "-I", "-B", NOMAD_ACL_TOOL, command, "--addr", NOMAD_ADDR, "--ca-file", NOMAD_CACERT,
                 "--es-token-file", TOKENS + "/es-token", "--es-token-owner", f"{account.pw_uid}:{account.pw_gid}",
                 "--observer-token-file", TOKENS + "/observer-token", "--observer-token-owner", "0:0", *args,
                 timeout=WAIT_SECONDS + 60).stdout
    say(output.strip())


def prove_placement(since):
    """After a start of Nomad or Docker at the Unix time since: Nomad's node
    is back and ES's job shapes can be placed on it."""
    if has_tokens():
        nomad_acl("placement", "--es-config", ES_CONFIG, "--fresh-after", str(since), "--wait-seconds", str(WAIT_SECONDS))
    else:
        say("no ES token on this host, so no plan of ES's jobs was made")


# Nomad's release.

def release_block(command):
    """Run a command with the setup script's nomad_release block defined."""
    try:
        with open(SETUP_SCRIPT, encoding="utf-8") as handle:
            text = handle.read()
        block = text[text.index("# BEGIN nomad_release "):text.index("# END nomad_release\n")]
    except (OSError, ValueError):
        raise Refusal(f"{SETUP_SCRIPT} with its nomad_release block is not here; run this from the clone") from None
    return run("/usr/bin/bash", "-c", f"set -euo pipefail\n{block}\n{command}", timeout=900).stdout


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
    since = int(time.time())
    systemctl("daemon-reload")
    systemctl("reenable", "nomad")
    systemctl("start", "nomad")
    prove_placement(since)


def restore_nomad(backup, es=False):
    """Put the backup's Nomad back: its program, unit, configuration and
    state, and start ES if it ran at the backup or, as es says, just now.
    Nothing this needs comes from the network. A Nomad that came from
    HashiCorp's package runs as before, but dpkg no longer lists it."""
    manifest = json.loads(read(f"{backup}/manifest.json"))
    was, new = manifest["from"], manifest["to"]
    say(f"putting Nomad {dotted(was['version'])} back from {backup}")
    stop("es", "nomad")
    for name in NOMAD_STATE:
        folder = host(f"{NOMAD_DATA_DIR}/{name}")
        if os.path.lexists(folder):
            shutil.rmtree(folder)
        copy(host(f"{backup}/state/{name}"), folder)
    copy(host(f"{backup}/nomad.d"), host(NOMAD_CONFIG_DIR))
    for key, name in (("program", "nomad"), ("unit", "nomad.service")):
        if new[key] != was[key]:
            remove(new[key])
        copy(host(f"{backup}/{name}"), host(was[key]))
    start_nomad()
    if es or manifest["es"]:
        start_es()


def finish(backup, result):
    put(f"{backup}/result", (result + "\n").encode(), 0o600)


def install_nomad(backup, pin, now):
    """Replace Nomad, which is stopped, with the release in the backup's
    folder new."""
    with open(host(f"{backup}/new/nomad"), "rb") as handle:
        put(pin["program"], handle.read(), 0o755)
    put(pin["unit"], pin["unit_text"].encode(), 0o644)
    if now["package"]:
        # Purging takes the package's program, unit and account, and the
        # configuration files it brought, so those come back from the backup.
        # A package only removed would delete them at a later purge.
        run("/usr/bin/dpkg", "--purge", "nomad", timeout=300, env={"DPKG_FRONTEND_LOCKED": "1"})
        copy(host(f"{backup}/nomad.d"), host(NOMAD_CONFIG_DIR))
    for key in ("program", "unit"):
        if now[key] != pin[key]:
            remove(now[key])


def cmd_upgrade_nomad(_args):
    take_lock()
    pin = pinned_release()
    needed, now = nomad_moves(pin)
    if not needed:
        say(f"nothing to do: Nomad {dotted(pin['version'])} from its pinned release is installed")
        return
    was, to = dotted(now["version"]), dotted(pin["version"])
    if now["version"] > pin["version"]:
        raise Refusal(f"Nomad {was} is newer than the pinned {to}, and Nomad's state cannot go back to an older version")
    if cut_off_upgrades():
        raise Refusal("an earlier upgrade was cut off; run rollback-nomad --backup-dir " + cut_off_upgrades()[0])
    if not active("nomad") or not active("docker"):
        raise Refusal("Nomad and Docker must run before the upgrade, so that a fault it causes can be told from an older one")
    ran = active("es")
    if ran and es_problem():
        raise Refusal(es_problem())
    refuse_unfinished_runs()
    if now["package"]:
        hold_dpkg()

    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = f"{BACKUPS}/{stamp}-{was}-to-{to}"
    for folder in (BACKUPS, backup, f"{backup}/new", f"{backup}/state"):
        os.makedirs(host(folder), mode=0o700, exist_ok=folder == BACKUPS)
    es = None
    complete = False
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
        es = stop_es()
        stop("nomad")
        for name in NOMAD_STATE:
            copy(host(f"{NOMAD_DATA_DIR}/{name}"), host(f"{backup}/state/{name}"))
        put(f"{backup}/manifest.json", json.dumps({"from": now, "to": pin, "es": es}, indent=2).encode(), 0o600)
        complete = True
        install_nomad(backup, pin, now)
        start_nomad()
        if has_tokens():
            nomad_acl("check", "--management-token-file", TOKENS + "/management-token")
        if es:
            start_es()
    except BaseException as exc:
        if complete:
            say(f"the upgrade failed: {exc}", sys.stderr)
            try:
                restore_nomad(backup)
            except (Refusal, Failed, OSError) as problem:
                raise Failed(f"putting Nomad {was} back failed: {problem}. Its backup is {backup}; repeat this with "
                             f"rollback-nomad --backup-dir {backup}") from None
            finish(backup, f"put back: {exc}")
            raise Failed(f"Nomad {to} did not pass, and Nomad {was} is back") from None
        if es is not None:
            say(f"the upgrade stops before it changes Nomad: {exc}", sys.stderr)
            systemctl("start", "nomad")
            if es:
                start_es()
        shutil.rmtree(host(backup))
        reason = str(exc) or type(exc).__name__
        if ran and not active("es"):
            raise Failed(f"Nomad was not changed, but ES is stopped: {reason}") from None
        raise Refusal(reason) from None
    shutil.rmtree(host(f"{backup}/new"))
    finish(backup, "upgraded")
    say(f"Nomad {to} runs. To go back, which forgets every job since: rollback-nomad --backup-dir {backup}")


def cmd_rollback_nomad(args):
    take_lock()
    backup = os.path.normpath(args.backup_dir)
    if os.path.dirname(backup) != BACKUPS or not os.path.exists(host(f"{backup}/manifest.json")):
        raise Refusal(f"{args.backup_dir} is not a complete backup in {BACKUPS}")
    restore_nomad(backup, stop_es())
    finish(backup, "put back by rollback-nomad")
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
    missing = [name for name in ("needrestart", "unattended-upgrades") if package_version(name) is None]
    if missing:
        raise Refusal(f"install {' and '.join(missing)} first: sudo apt-get install -y {' '.join(missing)}")
    for path, data in window_files().items():
        put(path, data, 0o644)
    systemctl("daemon-reload")
    systemctl("enable", "--now", f"{WINDOW}.timer")
    say(f"the update window is installed; next: {systemctl('show', WINDOW + '.timer', '-p', 'NextElapseUSecRealtime', '--value')}")
    if problem := daily_updates_off():
        say(f"attention: {problem}", sys.stderr)


def cmd_remove_window(_args):
    systemctl("disable", "--now", f"{WINDOW}.timer", check=False)
    for path in window_files():
        remove(path)
    systemctl("daemon-reload")
    say("the update window is removed; updates restart services at any time again")


def held_updates():
    """The held packages apt knows a newer version of. The daily run's own
    rules then decide whether that version is a security update."""
    installed = [name for name in HELD_PACKAGES if package_version(name)]
    if not installed:
        return []
    output = run("/usr/bin/apt-get", "-s", "install", "--only-upgrade", *installed).stdout
    return [line.split()[1] for line in output.splitlines() if line.startswith("Inst ") and line.split()[1] in installed]


def cmd_run_window(_args):
    take_lock()
    updates = held_updates()
    done = []
    if updates or any(replaced_files(name) for name in (*RESTARTED, "es")):
        well = active("es") and es_problem() is None
        es = stop_es()
        try:
            since = 0
            if updates:
                say(f"installing the security updates that the daily run holds back, of {', '.join(updates)}")
                say(run("/usr/bin/unattended-upgrade", "-v", timeout=1800).stdout.strip())
                done.append("ran unattended-upgrade")
            for name in RESTARTED:
                if files := replaced_files(name):
                    say(f"restarting {name}, which runs files that an update replaced: {', '.join(files)}")
                    since = int(time.time()) if name == "nomad" else 0
                    systemctl("restart", name)
                    done.append(f"restarted {name}")
            if active("nomad"):
                prove_placement(since)
            if es:
                done.append("restarted es")
        except Exception as exc:
            say(f"the window stops: {exc}", sys.stderr)
            raise
        finally:
            if well:
                start_es()
            elif es:
                systemctl("start", "es")
    record = f"{datetime.datetime.now().astimezone().isoformat(timespec='seconds')} {', '.join(done) or 'nothing to do'}"
    put(WINDOW_RECORD, (record + "\n").encode(), 0o644)
    say(record)


# The report.

def cmd_check(_args):
    attention = []

    def line(good, text):
        say(f"{'ok       ' if good else 'attention'}  {text}")
        if not good:
            attention.append(text)

    program = nomad_program()
    if program:
        version = dotted(nomad_version(program))
        if os.path.exists(SETUP_SCRIPT):
            pin = pinned_release()
            needed, _ = nomad_moves(pin)
            line(not needed, f"Nomad {version} ({program})" + (f"; upgrade-nomad moves it to the pinned {dotted(pin['version'])}" if needed else ", the pinned release"))
        else:
            line(True, f"Nomad {version} ({program})")
    for backup in cut_off_upgrades():
        line(False, f"an upgrade was cut off: rollback-nomad --backup-dir {backup}")

    different = [path for path, data in window_files().items()
                 if not os.path.exists(host(path)) or open(host(path), "rb").read() != data]
    timer = systemctl("show", f"{WINDOW}.timer", "-p", "ActiveState", "--value")
    if different or timer != "active":
        line(False, "the update window is not installed as this version installs it: run install-window ("
             + ", ".join(different or [f"its timer is {timer or 'missing'}"]) + ")")
    else:
        for what, stamp, days, service in (("daily security updates", DAILY_STAMP, DAILY_OVERDUE_DAYS, "apt-daily-upgrade"),
                                           ("update window", WINDOW_RECORD, WINDOW_OVERDUE_DAYS, WINDOW)):
            done = os.path.exists(host(stamp))
            since = os.stat(host(stamp if done else f"/etc/systemd/system/{WINDOW}.timer")).st_mtime
            when = datetime.datetime.fromtimestamp(since).astimezone().isoformat(timespec="minutes")
            good = time.time() - since < days * 86400
            line(good, f"{what}: " + (f"last succeeded {when}" if done else f"none succeeded since the window was installed at {when}")
                 + ("" if good else f"; overdue, see journalctl -u {service}"))
    if problem := daily_updates_off():
        line(False, problem)
    for name in KEPT_RUNNING:
        if files := replaced_files(name):
            waits = name in (*RESTARTED, "es")
            line(waits, f"{name} runs files that an update replaced ({', '.join(files)}); "
                 + ("the next window restarts it" if waits else "restart it by hand" + (" and unseal it" if name == "vault" else "")))
    for name in UNCOVERED_PACKAGES:
        installed = package_version(name)
        if installed:
            candidate = re.search(r"Candidate: (\S+)", run("/usr/bin/apt-cache", "policy", name).stdout)
            newest = candidate.group(1) if candidate else "unknown"
            line(newest == installed, f"{name} {installed} is not Ubuntu's, so no automatic update covers it (its repository offers {newest})")
    if os.path.exists(host("/run/reboot-required")):
        line(False, "an update waits for a reboot of the host; Vault is sealed after one")
    return 1 if attention else 0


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
        say(f"host updates: refused, nothing was changed: {exc}", sys.stderr)
    except (Failed, OSError) as exc:
        say(f"host updates: failed: {exc}", sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
