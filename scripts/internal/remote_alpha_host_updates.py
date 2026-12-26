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

All this is for one layout of Nomad's files, the one that the setup script
makes. Every command but check and remove-window refuses a host that differs
from it before it changes anything (layout_problems).

Contract: .docs/system_overview/remote_supported_host_alpha.md, section
"Host Updates".
"""

import argparse
import contextlib
import datetime
import errno
import fcntl
import filecmp
import hashlib
import json
import math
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
# Where the setup script puts Nomad's program and unit, and the unit's first
# line. A test holds the three to the script.
NOMAD_PROGRAM = "/usr/local/bin/nomad"
UNIT_FOLDER = "/etc/systemd/system"
NOMAD_UNIT = UNIT_FOLDER + "/nomad.service"
NOMAD_UNIT_MARK = "# Managed by Execution Substrate scripts/70_linux_setup.sh.\n"
# Nomad uses what is in its folder bin. The setup makes none, but another
# package can.
NETWORK_PLUGINS = "/opt/cni"
# The files that a backup holds, beside Nomad's state.
NOMAD_FILES = (NOMAD_PROGRAM, NOMAD_UNIT, NOMAD_CONFIG_DIR + "/nomad.hcl")
# What Nomad keeps about its jobs, tokens and node. The rest of the data
# folder is the allocations' own folders, which an upgrade does not change.
NOMAD_STATE = ("server", "client")
NOMAD_NAMESPACE = "es-submit-v1"
ES_CONFIG_DIR = "/etc/execution-substrate"
ES_CONFIG = ES_CONFIG_DIR + "/es.json"
HEALTHCHECK_ENV = ES_CONFIG_DIR + "/healthcheck.env"
TOKENS = ES_CONFIG_DIR + "/nomad-acl"
BACKUPS = "/var/backups/execution-substrate-nomad-upgrade"
# <time>-<from>-to-<to>
BACKUP_NAME = r"\d{8}T\d{6}Z-\d+\.\d+\.\d+-to-\d+\.\d+\.\d+"
# Every Remote Alpha tool that writes ES's config or restarts ES holds it.
LOCK = "/run/execution-substrate-remote-alpha-user-identity.lock"
# dpkg's journal. It is empty unless dpkg works, or was cut off.
DPKG_JOURNAL = "/var/lib/dpkg/updates"
WAIT_SECONDS = 120
# Another upgrade in the same second has the backup folder's name. Wait for
# the next second and try again this many times before refusing.
BACKUP_TRIES = 3
# Nomad looks at Docker every 30 seconds. After this time it has looked again.
LOOKED_AGAIN_SECONDS = 120

# The window restarts these, in this order, and only when they run files that
# an update replaced.
RESTARTED = ("containerd", "docker", "nomad")
# needrestart leaves these alone: the window's, ES and the services it needs.
KEPT_RUNNING = RESTARTED + ("es", "ags", "ars", "egs", "vault", "spire-server", "spire-agent")
# Ubuntu's packages that restart containerd or Docker when they are upgraded.
HELD_PACKAGES = ("containerd", "docker.io")
# Packages from other repositories than Ubuntu's: no automatic update takes them.
UNCOVERED_PACKAGES = ("containerd.io", "docker-ce", "vault")

# linux/fs.h, on amd64 and arm64.
FS_IOC_GETFLAGS = 0x80086601

LIBEXEC = "/usr/local/libexec/execution-substrate"
# The names that the setup and Nomad itself make in Nomad's folders. In its
# configuration's folder Nomad reads the files that end in .hcl or .json, and
# the setup makes one of them. lost+found is there when a folder is a disk of
# its own.
NOMAD_NAMES = {
    NOMAD_CONFIG_DIR: r"nomad\.hcl|(?!.*\.(hcl|json)$).*",
    os.path.dirname(NOMAD_DATA_DIR): r"data|alloc_mounts|lost\+found",
    NOMAD_DATA_DIR: r"server|client|alloc|alloc_mounts|checkpoint-signature|execution-substrate-restart-pending|lost\+found",
    BACKUPS: BACKUP_NAME,
}
WINDOW = "execution-substrate-update-window"
WINDOW_UNIT = f"{UNIT_FOLDER}/{WINDOW}"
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
# The unit makes no folder: run-window makes the one it writes to, after it has
# looked at the host.
WINDOW_SERVICE = f"""# {MANAGED}
[Unit]
Description=Execution Substrate update window: restarts that updates need
Wants=network-online.target
After=network-online.target containerd.service docker.service nomad.service es.service

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I -B {LIBEXEC}/remote_alpha_host_updates.py run-window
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
    nomad CLI would send any as a request), and a timeout or an interrupt ends
    its whole process group."""
    argv = [host(args[0]), *args[1:]]
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, errors="replace", cwd="/", start_new_session=True,
                            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8", "HOME": "/root", **(env or {})})
    try:
        output, _ = proc.communicate(timeout=timeout)
    except BaseException as exc:  # also an interrupt, which must not leave a download at work
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
        if isinstance(exc, subprocess.TimeoutExpired):
            raise Failed(f"{' '.join(args[:3])} did not finish within {timeout} s") from None
        raise
    if check and proc.returncode != 0:
        raise Failed(f"{' '.join(args[:3])} failed: {output.strip()[-600:]}")
    return subprocess.CompletedProcess(args, proc.returncode, output)


def systemctl(*args, check=True):
    return run("/usr/bin/systemctl", *args, timeout=300, check=check).stdout.strip()


def start(name, how="start"):
    """Start or restart a service, also one that failed again and again just
    now. systemd counts those starts and soon refuses one more, but this one
    comes after a repair."""
    systemctl("reset-failed", name, check=False)
    if name == "nomad":
        wait_for_nomad_start_second()
    systemctl(how, name)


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


def contents_of(path):
    with open(host(path), "rb") as handle:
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
        remove_tree(target)
    elif os.path.lexists(target):
        os.unlink(target)


def remove_tree(target):
    """Remove a folder and what is below it without one Python call for each
    level."""
    top = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        names = os.listdir(top)
    except BaseException:
        os.close(top)
        raise
    stack = [[top, None, None, names]]
    try:
        while stack:
            frame = stack[-1]
            fd = frame[0]
            if not frame[3]:
                stack.pop()
                os.close(fd)
                if frame[1] is None:
                    os.rmdir(target)
                else:
                    os.rmdir(frame[2], dir_fd=frame[1])
                continue
            name = frame[3].pop()
            if stat.S_ISDIR(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
                child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
                try:
                    names = os.listdir(child)
                except BaseException:
                    os.close(child)
                    raise
                stack.append([child, fd, name, names])
            else:
                os.unlink(name, dir_fd=fd)
    except BaseException:
        for frame in stack:
            with contextlib.suppress(OSError):
                os.close(frame[0])
        raise


def copy_tree(source, target):
    """Copy a folder and what is below it without one Python call for each
    level."""
    pending = [(source, target, False)]
    while pending:
        source, target, stats = pending.pop()
        if stats:
            shutil.copystat(source, target)
            continue
        with os.scandir(source) as entries:
            children = list(entries)
        os.makedirs(target)
        pending.append((source, target, True))
        for entry in children:
            target_name = f"{target}/{entry.name}"
            if entry.is_dir():
                pending.append((entry.path, target_name, False))
            else:
                shutil.copy2(entry.path, target_name)


def remove(path):
    """Remove a file, and what a killed run of put left beside it."""
    clear(host(path) + NEW)
    if os.path.lexists(host(path)):
        os.unlink(host(path))
        sync_folder(os.path.dirname(host(path)))


def acls(path):
    """The names of the ACLs on a file or folder. macOS, where the tests also
    run, keeps none there."""
    if not hasattr(os, "listxattr"):
        return []
    return [name for name in os.listxattr(path, follow_symlinks=False) if name.startswith("system.posix_acl_")]


def shown(path):
    """A path for the output. Whoever could write in a folder chose the names
    there, and one with a newline, say, could forge a line."""
    text = path if path.isascii() and path.isprintable() else ascii(path)
    return text if len(text) <= 200 else text[:200]


def roots_alone(path, st):
    """Whether only root can change a file or folder, of which this is the
    lstat or, for a folder, the stat of its entry "."."""
    return st.st_uid == os.geteuid() and not st.st_mode & 0o022 and not acls(host(path))


def below(path):
    """A path and everything below it."""
    pending = [path]
    while pending:
        path = pending.pop()
        yield path
        if os.path.isdir(host(path)) and not os.path.islink(host(path)):
            pending.extend(f"{path}/{name}" for name in reversed(names_in(path)))


def names_in(folder):
    try:
        return sorted(os.listdir(host(folder)))
    except (FileNotFoundError, NotADirectoryError):
        return []  # a Nomad that runs can remove a folder at any time


def mount_points():
    """Where the host has something mounted."""
    try:
        # The kernel writes a carriage return in a name as it is. Without
        # newline, Python would end a line there too.
        with open(host("/proc/self/mountinfo"), encoding="utf-8", errors="surrogateescape", newline="\n") as handle:
            fields = [line.split(" ")[4] for line in handle]
    except FileNotFoundError:
        return set()  # macOS, where the tests also run, has no such file
    return {re.sub(r"\\([0-7]{3})", lambda found: chr(int(found.group(1), 8)), field) for field in fields}


def locked(path):
    """Whether a file or folder has the attribute immutable or append-only
    (chattr +i, +a), which stops root too."""
    try:
        fd = os.open(host(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            flags = fcntl.ioctl(fd, FS_IOC_GETFLAGS, bytes(8))
        finally:
            os.close(fd)
    except OSError:
        return False  # it is gone, or its file system has no attributes
    return bool(int.from_bytes(flags[:4], sys.byteorder) & 0x30)


def above(path):
    """The folders above a path, from / on."""
    parts = path.split("/")
    return ["/", *("/".join(parts[:count]) for count in range(2, len(parts)))]


# The layout.

def entry_problem(path, *kinds, mounts=()):
    """What is wrong with a path that the setup makes as one of these kinds,
    file or folder, for root alone, or None. Nothing there is right too: a
    service that misses it does not run, and a rollback makes it again. A
    folder is judged by its name first, so that nobody else can put something
    else there, and then from inside, by its entry ".", as its user finds it."""
    name = shown(path)
    try:
        st = inside = os.lstat(host(path))
        if stat.S_ISDIR(st.st_mode):
            try:
                inside = os.stat(os.path.join(host(path), "."))
            except FileNotFoundError:  # The folder is there, so this is not "nothing there".
                return f"{name} cannot be entered; repair or end what mounts a file system there"
        kind = "folder" if stat.S_ISDIR(st.st_mode) else "file" if stat.S_ISREG(st.st_mode) else "link" if stat.S_ISLNK(st.st_mode) else "special file"
        if kind not in kinds:
            return f"{name} is a {kind}; put the {' or '.join(kinds)} itself there"
        for look in (st, inside):
            if not roots_alone(path, look):
                return f"someone other than root can change {name} (uid {look.st_uid}, gid {look.st_gid}, mode {stat.S_IMODE(look.st_mode):04o}" \
                    f"{', with an ACL' if acls(host(path)) else ''}); make it root's alone, or set the host up again if you do not trust that someone"
        if locked(path):
            return f"{name} is immutable or append-only; end that with chattr -i -a"
        if path in mounts:
            return f"{name} is a mount point; unmount it, and put what it holds there"
        if kind == "folder" and os.statvfs(host(path)).f_flag & os.ST_RDONLY:
            return f"{name} is read-only; mount it so that root can write there"
    except (FileNotFoundError, NotADirectoryError):
        pass
    except OSError as exc:
        if exc.errno == errno.ENAMETOOLONG:
            raise OSError(exc.errno, exc.strerror, shown(path)) from None
        raise
    return None


def root_wrote(path):
    """Whether only root can have written a file, or put it there."""
    return not any(entry_problem(folder, "folder") for folder in above(path)) and not entry_problem(path, "file")


def unit_folders():
    """Where systemd looks for units and their settings, from the folder that
    counts most to the one that counts least."""
    folders = systemctl("show", "-p", "UnitPath", "--value").split()
    if UNIT_FOLDER not in folders:
        raise Failed(f"systemd does not say where it looks for units: {' '.join(folders)[:200]!r}")
    return folders


def unit_settings(name, folders):
    """The folders on the disk that hold settings for a unit. Each has the name
    of the unit, another name of it (a link), a beginning of one that ends in a
    dash, or only the kind, and .d at its end. What systemd says of a unit
    (DropInPaths) is not enough: it leaves out what it has not read yet, and
    has nothing on a unit that is gone."""
    links = [(entry, os.path.basename(os.readlink(host(f"{folder}/{entry}")))) for folder in folders for entry in names_in(folder)
             if os.path.islink(host(f"{folder}/{entry}"))]
    names = [name]
    for known in names:  # it grows: a link can lead to a link
        names += [entry for entry, target in links if target == known and entry not in names]
    kind = name.rpartition(".")[2]
    beginnings = [entry[:dash.end()] + "." + kind for entry in names for dash in re.finditer("-", entry)]
    return [path for folder in folders for entry in (*names, *beginnings, kind) if os.path.lexists(host(path := f"{folder}/{entry}.d"))]


def listed(answer):
    """The paths in a list that systemctl show prints. It puts one with a space
    or another odd character in quotes, with escapes as in C, and also a
    backslash before a dollar sign and a backquote."""
    def meant(escape):
        return escape[1] if escape[1] in "$`" else escape[0].encode().decode("unicode_escape")

    return [re.sub(r"\\([0-7]{3}|.)", meant, quoted) or plain for quoted, plain in re.findall(r'"((?:[^"\\]|\\.)*)"|(\S+)', answer)]


def unit_problems(folders):
    """What differs from the setup's nomad.service, on the disk and as systemd
    has it."""
    if package_version("nomad"):
        yield "HashiCorp's package nomad is installed, which gives Nomad's folders to another account and restarts Nomad at any time; " \
            "set the host up again without it"
    settings = listed(unit("nomad", "DropInPaths"))
    settings += [folder for folder in unit_settings("nomad.service", folders) if not any(path.startswith(folder + "/") for path in settings)]
    if settings:
        yield f"nomad.service has settings beside its unit, and the setup makes none; move them away, then run systemctl daemon-reload: " \
            + " ".join(map(shown, settings))
    state = unit("nomad", "LoadState")
    if state == "not-found":
        return
    if state == "masked":
        yield "nomad.service is masked; end that with systemctl unmask nomad"
        return
    if (path := unit("nomad", "FragmentPath")) != NOMAD_UNIT:
        yield f"nomad.service is {shown(path) or 'nowhere'}, not {NOMAD_UNIT}"
    elif os.path.isfile(host(NOMAD_UNIT)) and not contents_of(NOMAD_UNIT).startswith(NOMAD_UNIT_MARK.encode()):
        yield f"{NOMAD_UNIT} is not the one that the setup writes"
    program = re.search(r"path=(\S+) ;", unit("nomad", "ExecStart"))
    if not program or program.group(1) != NOMAD_PROGRAM:
        yield f"nomad.service starts {shown(program.group(1)) if program else 'no program'}, not {NOMAD_PROGRAM}"


def layout_problems():
    """Each thing in which this host differs from the layout that the setup
    makes: real files and folders, for root alone, that root can replace, and
    none that neither the setup nor Nomad makes. The rest of this file relies
    on it."""
    systemds = unit_folders()
    yield from unit_problems(systemds)
    files = (*NOMAD_FILES, *window_files(), WINDOW_RECORD, UNFINISHED)
    within = (NOMAD_DATA_DIR, BACKUPS, *systemds)
    folders = dict.fromkeys(folder for path in (*files, NOMAD_CACERT, *(folder + "/." for folder in within)) for folder in above(path))
    for folder in folders:
        if problem := entry_problem(folder, "folder"):
            yield problem
    # What is read, copied, replaced or run.
    entries = [*files]
    for folder in (NETWORK_PLUGINS, LIBEXEC):
        entries += below(folder)
    # An operator can have given the window's units settings of their own.
    window = (WINDOW + ".service", WINDOW + ".timer")
    for name in window:
        for folder in unit_settings(name, systemds):
            entries += below(folder)
        for path in listed(systemctl("show", name, "-p", "DropInPaths", "--value")):
            if not os.path.lexists(host(path)):
                yield f"systemd still uses {shown(path)}, which is gone; end that with systemctl daemon-reload"
    for path in (f"{folder}/{name}" for folder in systemds[:systemds.index(UNIT_FOLDER)] for name in ("nomad.service", *window)):
        if os.path.lexists(host(path)):
            yield f"{path} takes the place of the one in {UNIT_FOLDER}; move it away, then run systemctl daemon-reload"
    for folder, names in NOMAD_NAMES.items():
        for name in names_in(folder):
            path = f"{folder}/{name}"
            if not re.fullmatch(names, name, re.S):
                yield f"{shown(path)} is nothing that the setup or Nomad makes; move it away"
            elif folder in (NOMAD_CONFIG_DIR, BACKUPS) or name in NOMAD_STATE:
                entries += below(path)
            else:
                entries.append(path)
    mounts = mount_points()
    for path in dict.fromkeys(entries):
        kinds = ("file",) if path in files else ("file", "folder")
        if path not in folders and (problem := entry_problem(path, *kinds, mounts=mounts)):
            yield problem


def refuse_another_layout():
    problems = list(layout_problems())
    if problems:
        more = f"; and {len(problems) - 5} more, which check names" if len(problems) > 5 else ""
        raise Refusal("this host does not have the layout that scripts/70_linux_setup.sh makes, the only one that this tool works on "
                      f"(section \"Host Updates\" of the contract says what to do): {'; '.join(problems[:5])}{more}")


def take_user_identity_lock():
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
                      "ES upgrade (scripts/remote_alpha_upgrade_es.sh), of the service upgrade (scripts/remote_alpha_upgrade_service.sh), "
                      "of the signing key rotation (scripts/remote_alpha_rotate_signing_keys.sh), of the ES config/TLS preparation "
                      "(scripts/remote_alpha_prepare_es_config_tls.sh), of the ARS or EGS hardening "
                      "(scripts/remote_alpha_harden_ars_service.sh, scripts/remote_alpha_harden_egs_service.sh) or of the recovery reissue, or a "
                      f"shell opened at step 6 of the user identity runbook (Network access), holds {LOCK}. Run this again once it "
                      f"has finished (fuser -v {LOCK} lists each process that has it open)") from None


def dpkg_problem():
    """What is wrong when dpkg was cut off, in a window say, or None. apt looks
    at the same folder, and refuses all work until dpkg has finished."""
    if os.path.isdir(host(DPKG_JOURNAL)) and any(name.isdigit() for name in os.listdir(host(DPKG_JOURNAL))):
        return "dpkg was cut off, or works now, so apt and the daily security updates may refuse to run: sudo dpkg --configure -a finishes its work"
    return None


# What runs, and whether it is well.

def package_version(name):
    """The version of a package that is on the host, also of one that dpkg has
    not finished to install, or None."""
    result = run("/usr/bin/dpkg-query", "-W", "-f", "${db:Status-Status} ${Version}", name, check=False)
    status, _, version = result.stdout.strip().partition(" ")
    return version if result.returncode == 0 and status not in ("not-installed", "config-files") else None


def program_of(pid):
    """The program that a process runs. The kernel adds " (deleted)" once
    another file, or none, is in its place."""
    return os.readlink(host(f"/proc/{pid}/exe"))


def replaced_files(name):
    """The files the service's main process still runs although an update
    replaced them: its program, and the code it has mapped."""
    pid = unit(name, "MainPID")
    if pid in ("", "0"):
        return []
    found = set()
    program = program_of(pid)
    if program.endswith(" (deleted)"):
        found.add(program)
    for line in read(f"/proc/{pid}/maps").splitlines():
        fields = line.split(None, 5)
        if len(fields) == 6 and "x" in fields[1] and fields[5].endswith(" (deleted)") \
                and not fields[5].startswith("/memfd:"):
            found.add(fields[5])
    return sorted(path.removesuffix(" (deleted)") for path in found)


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
        output = run(NOMAD_PROGRAM, "operator", "api", "-X", "GET", f"/v1/allocations?namespace={NOMAD_NAMESPACE}",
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
        return {"command": str(note["command"]), "since": str(note["since"]), "es": note["es"],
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
            start(name)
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
        start("es")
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


def started(name):
    """When the service's main process started, in seconds of the clock that
    time.monotonic reads; 0 if it never did."""
    return int(unit(name, "ExecMainStartTimestampMonotonic") or 0) / 1e6


def docker_is_new_to_nomad():
    """Whether containerd or Docker started after Nomad did, and so lately
    that what Nomad says of Docker may still be about the one before."""
    latest = max(started("containerd"), started("docker"))
    return not stopped("nomad") and latest > started("nomad") and time.monotonic() - latest < LOOKED_AGAIN_SECONDS


class UnknownStartTime(Exception):
    """Nomad runs, and systemd does not say when it started."""


def nomad_start_seconds():
    """Unix seconds when the Nomad that runs started, or None if it does not
    run. Raise UnknownStartTime if it runs and systemd gives no usable time.
    systemd reports a wall-clock time. If the clock was set back between
    Nomad's start and a change of its files, that change can carry a time
    before the start and is missed until Nomad starts again; a clock set
    forward in between can make a file look newer. A file in the same second
    as the start counts as newer, because a change just before or just after
    the start in that second cannot be told apart."""
    if not active("nomad"):
        return None
    stamp = systemctl("show", "nomad.service", "-p", "ExecMainStartTimestamp", "--timestamp=unix", "--value").removeprefix("@")
    try:
        value = float(stamp)
    except ValueError:
        raise UnknownStartTime() from None
    if not math.isfinite(value):
        raise UnknownStartTime()
    # The tool already asks systemd for the unix form, in seconds; a value
    # large enough to be microseconds is still the same instant.
    if value > 1e12:
        value /= 1_000_000
    if value <= 0:
        raise UnknownStartTime()
    return int(value)


def nomad_config_paths():
    """The files and folder that Nomad reads its configuration from: its
    configuration files, its folder, its unit and its drop-ins."""
    paths = [f"{NOMAD_CONFIG_DIR}/{name}" for name in names_in(NOMAD_CONFIG_DIR) if name.endswith((".hcl", ".json"))]
    paths.append(NOMAD_CONFIG_DIR)
    if fragment := unit("nomad", "FragmentPath"):
        paths.append(fragment)
    paths += listed(unit("nomad", "DropInPaths"))
    return list(dict.fromkeys(paths))


def nomad_unread_files():
    """The files that Nomad reads, and its folder, whose content or entry
    changed at or after the start of the Nomad that runs; empty if Nomad does
    not run. Raise UnknownStartTime if it runs and systemd gives no time."""
    if (start := nomad_start_seconds()) is None:
        return []
    changed = []
    for path in nomad_config_paths():
        try:
            st = os.stat(host(path))
        except (FileNotFoundError, NotADirectoryError):
            continue
        if int(st.st_mtime) >= start or int(st.st_ctime) >= start:
            changed.append(path)
    return changed


NOMAD_RESTART_ADVICE = "restart Nomad once no run is in progress, and see that it comes up: sudo systemctl restart nomad"


def nomad_unread_message(paths):
    return f"Nomad has not read its configuration since it changed: {', '.join(map(shown, paths))}; {NOMAD_RESTART_ADVICE}"


def nomad_unknown_start_message():
    return f"cannot tell whether Nomad has read its configuration, because systemd does not say when Nomad started; {NOMAD_RESTART_ADVICE}"


def nomad_unread_problem():
    """What check says about Nomad's configuration, or None: the files that
    changed after it started, or that systemd does not say when it started."""
    try:
        changed = nomad_unread_files()
    except UnknownStartTime:
        return nomad_unknown_start_message()
    return nomad_unread_message(changed) if changed else None


def wait_for_nomad_start_second():
    """Wait until the second after the last change to what Nomad reads has
    begun, so that a Nomad started now does not count its own files as changed
    after it started. At most about one second; no wait when they are older."""
    latest = 0
    for path in nomad_config_paths():
        try:
            st = os.stat(host(path))
        except (FileNotFoundError, NotADirectoryError):
            continue
        latest = max(latest, int(st.st_mtime), int(st.st_ctime))
    delay = latest + 1 - time.time()
    if delay > 0:
        time.sleep(min(delay + 0.005, 1.0))


def window_restarts_nomad(updates=()):
    """Whether run-window would restart Nomad in this window: Nomad itself,
    containerd or Docker runs files that an update replaced, or the window
    installs updates of containerd or Docker, which start them again and make
    Nomad look at them again. A restart of Nomad would load configuration
    that changed since Nomad started, and if that configuration stops Nomad
    from starting, the rollback uses the same configuration; a window that
    leaves Nomad alone only prints the line."""
    return bool(updates) or bool(replaced_files("nomad")) or docker_is_new_to_nomad() \
        or any(replaced_files(name) for name in ("containerd", "docker"))


def prove_nomad(version):
    """The Nomad that runs has this version, is the program that its unit
    starts, and keeps its state where a backup takes it from."""
    pid = unit("nomad", "MainPID")
    if pid in ("", "0"):
        raise Failed("Nomad did not keep running")
    if problem := other_nomad_runs():
        raise Failed(problem)
    if (found := nomad_version(NOMAD_PROGRAM)) != version:
        raise Failed(f"Nomad {dotted(found)} runs, not {dotted(version)}")
    if problem := state_problem(pid):
        raise Failed(problem)


def other_nomad_runs():
    """What is wrong when the Nomad that runs is another program than the one
    that its next start runs, or None. The other one can be a newer version,
    which changes the state for good, and only an upgrade makes a backup."""
    pid = unit("nomad", "MainPID")
    if pid in ("", "0") or not active("nomad") or (runs := program_of(pid)) == NOMAD_PROGRAM:
        return None
    if runs != f"{NOMAD_PROGRAM} (deleted)":
        return f"nomad.service starts {NOMAD_PROGRAM}, but the program that runs is {shown(runs)}"
    return f"someone replaced {NOMAD_PROGRAM} while Nomad runs, and a restart would give its state to the new one without a backup. Once no run is " \
           f"in progress, put the old one back: sudo cp --remove-destination /proc/{pid}/exe {NOMAD_PROGRAM} && sudo systemctl restart nomad"


def state_problem(pid):
    """What is wrong when Nomad, which runs as this process, does not keep its
    state below NOMAD_DATA_DIR, or None. It has files of both parts open."""
    files = set()
    for name in os.listdir(host(f"/proc/{pid}/fd")):
        with contextlib.suppress(FileNotFoundError):  # closed since
            files.add(os.readlink(host(f"/proc/{pid}/fd/{name}")))
    for name in NOMAD_STATE:
        folder = f"{NOMAD_DATA_DIR}/{name}"
        if not any(path.startswith(folder + "/") for path in files):
            return f"Nomad keeps no state in {folder}, the place that a backup takes it from and a rollback puts it back: " \
                   f"its configuration must say data_dir = \"{NOMAD_DATA_DIR}\", with the server and the client enabled"
    return None


def prove_placement(seconds=WAIT_SECONDS):
    """ES's job shapes can be placed on Nomad's node, which has registered
    again since Nomad's last start. That can take a while, so a Nomad that has
    just started gets WAIT_SECONDS from its start. Return what the proof says."""
    if has_tokens():
        seconds = min(WAIT_SECONDS, max(seconds, int(started("nomad") + WAIT_SECONDS - time.monotonic())))
        since = systemctl("show", "nomad.service", "-p", "ExecMainStartTimestamp", "--timestamp=unix", "--value").removeprefix("@")
        return nomad_acl("placement", "--es-config", ES_CONFIG, "--fresh-after", since or "0", "--wait-seconds", str(seconds))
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
    return {"version": tuple(int(part) for part in release_block('echo "$NOMAD_RELEASE"').strip().split(".")),
            "unit": release_block("nomad_service_unit").encode()}


def backups():
    """The backups that this tool made, the oldest first. layout_problems names
    whatever else is there."""
    return [f"{BACKUPS}/{name}" for name in names_in(BACKUPS) if re.fullmatch(BACKUP_NAME, name)]


def cut_off_upgrades():
    """Backups of an upgrade-nomad that wrote neither its end nor a rollback."""
    return [backup for backup in backups() if "manifest.json" in names_in(backup) and "result" not in names_in(backup)]


def leftover_allocations(manifest):
    """The allocation folders that jobs made after the upgrade, which the
    older Nomad does not know."""
    recorded = manifest.get("alloc")
    if not isinstance(recorded, list):
        return []
    folder = NOMAD_DATA_DIR + "/alloc"
    leftovers = []
    for name in names_in(folder):
        path = f"{folder}/{name}"
        if name not in recorded and os.path.isdir(host(path)) and not os.path.islink(host(path)):
            leftovers.append(path)
    return leftovers


def say_leftover_allocations(manifest):
    if not isinstance(manifest.get("alloc"), list):
        say(f"the rollback cannot tell which folders in {NOMAD_DATA_DIR}/alloc are new, because the backup has no list of them")
        return
    leftovers = leftover_allocations(manifest)
    for path in leftovers[:10]:
        say(f"the rollback left {shown(path)}; only root can open it, and its secrets folder stays mounted until the next reboot")
    if len(leftovers) > 10:
        say(f"and {len(leftovers) - 10} more allocation folders that the rollback left in {NOMAD_DATA_DIR}/alloc")


def forget_unfinished_backups():
    """Remove what a killed upgrade-nomad left of a backup that it had not
    finished. Without its manifest nothing uses it, and Nomad had not been
    changed yet."""
    for backup in backups():
        if not {"manifest.json", "result"} & set(names_in(backup)):
            say(f"removing {backup}, which a run that was cut off had not finished")
            clear(host(backup))


def start_nomad(version):
    """Start Nomad with the unit that is on the disk now, and require that it
    is this version."""
    systemctl("daemon-reload")
    systemctl("reenable", "nomad")
    start("nomad")
    prove_nomad(version)


def contents(backup):
    """What a backup holds: each file by its SHA-256, and each folder."""
    return {path.removeprefix(backup + "/"): "folder" if os.path.isdir(host(path)) else hashlib.sha256(contents_of(path)).hexdigest()
            for part in ("files", "state") for path in below(f"{backup}/{part}") if os.path.lexists(host(path))}


def finish_backup(backup, manifest):
    """Write the manifest, which makes the backup complete, once everything
    else in it is on the disk."""
    manifest = {**manifest, "contents": contents(backup)}
    os.sync()
    put(f"{backup}/manifest.json", json.dumps(manifest, indent=2).encode(), 0o600)


def read_backup(backup):
    """The manifest of a complete backup that is still as it was written."""
    if backup not in backups() or "manifest.json" not in names_in(backup):
        raise Refusal(f"{shown(backup)} is not a complete backup in {BACKUPS}")
    try:
        manifest = json.loads(contents_of(f"{backup}/manifest.json"))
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
    """Put the backup's Nomad back: its program, unit, nomad.hcl and state, and
    start ES if it ran at the backup or, as es says, just now. Nothing this
    needs comes from the network.

    Return what is wrong with the host once that Nomad runs again. Another
    rollback would not mend it, so the backup then counts as put back."""
    say(f"putting Nomad {dotted(manifest['from'])} back from {backup}")
    # From here until the end the backup counts as one that must be put back.
    remove(f"{backup}/result")
    stop("es", "nomad")
    # The disk may be full, and the release that the upgrade fetched is of no
    # use now.
    clear(host(f"{backup}/new"))
    for path in NOMAD_FILES:
        # What a run left that was killed while it wrote this file.
        clear(host(path) + NEW)
    os.makedirs(host(NOMAD_DATA_DIR), mode=0o700, exist_ok=True)
    for name in NOMAD_STATE:
        clear(host(f"{NOMAD_DATA_DIR}/{name}"))
        copy_tree(host(f"{backup}/state/{name}"), host(f"{NOMAD_DATA_DIR}/{name}"))
    for path in NOMAD_FILES:
        saved = f"{backup}/files/{os.path.basename(path)}"
        # One that is still there needs no second copy on a full disk.
        if not os.path.isfile(host(path)) or not filecmp.cmp(host(saved), host(path), shallow=False):
            put(path, contents_of(saved), stat.S_IMODE(os.stat(host(saved)).st_mode))
    start_nomad(tuple(manifest["from"]))
    problems = []
    try:
        say(prove_placement())
    except (Refusal, Failed) as exc:
        problems.append(f"ES's jobs cannot be placed on it: {exc}")
        made = os.stat(host(f"{backup}/manifest.json")).st_mtime
        if any(os.path.exists(host(f"{TOKENS}/{name}")) and os.stat(host(f"{TOKENS}/{name}")).st_mtime > made for name in ("es-token", "observer-token")):
            problems.append("Nomad's tokens were made after this backup, so it does not know them: make new ones with "
                            "scripts/nomad_acl_setup.sh rotate, with the ES_USER and OBSERVER_USER of this host, and restart ES")
    if not active("nomad"):
        raise Failed("; ".join(["Nomad did not keep running", *problems]))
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


def new_backup_folder(was, to):
    """Make a new backup folder for an upgrade, named by the second and the two
    versions. Another upgrade in the same second can have made the folder
    first; then wait for a new second and try again a few times. A folder in
    the way stays as it is."""
    os.makedirs(host(BACKUPS), mode=0o700, exist_ok=True)
    for attempt in range(1, BACKUP_TRIES + 1):
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup = f"{BACKUPS}/{stamp}-{was}-to-{to}"
        try:
            os.makedirs(host(backup), mode=0o700)
        except FileExistsError:
            if attempt == BACKUP_TRIES:
                raise Refusal(f"{shown(backup)} is in the way; move it away and run the upgrade again") from None
            time.sleep(1)
            continue
        for folder in (f"{backup}/new", f"{backup}/files", f"{backup}/state"):
            os.makedirs(host(folder), mode=0o700)
        return backup


def cmd_upgrade_nomad(_args):
    take_user_identity_lock()
    refuse_another_layout()
    pin = pinned_release()
    if cut_off_upgrades():
        raise Refusal("an earlier upgrade was cut off; run rollback-nomad --backup-dir " + cut_off_upgrades()[0])
    forget_unfinished_backups()
    if unit("nomad", "LoadState") == "not-found":
        raise Refusal("this host has no nomad.service")
    if problem := other_nomad_runs():
        raise Refusal(problem)
    if problem := nomad_unread_problem():
        raise Refusal(problem)
    now = nomad_version(NOMAD_PROGRAM)
    was, to = dotted(now), dotted(pin["version"])
    if (now, contents_of(NOMAD_UNIT)) == (pin["version"], pin["unit"]):
        say(f"nothing to do: Nomad {to} from its pinned release is installed")
        return
    if now > pin["version"]:
        raise Refusal(f"Nomad {was} is newer than the pinned {to}, and Nomad's state cannot go back to an older version")
    if not active("nomad") or not active("docker"):
        raise Refusal("Nomad and Docker must run before the upgrade, so that a fault it causes can be told from an older one")
    es_ran = not stopped("es")
    if es_ran and (problem := es_problem()):
        raise Refusal(problem)
    refuse_unfinished_runs()
    try:
        prove_nomad(now)
        say(prove_placement(seconds=10))
        prove_access_control()
    except Failed as exc:
        raise Refusal(f"Nomad {was} does not pass the proof that Nomad {to} must pass after the upgrade: {exc}") from None

    backup = new_backup_folder(was, to)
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
        say(f"moving Nomad {was} to {to}; backup in {backup}")
        # The download took a while. ES itself must still say it is ready,
        # whatever the note of an earlier run says.
        asks_es = not stopped("es") or es_ran
        if not asks_es and (earlier := unfinished_work()):
            asks_es = bool(earlier["es"])
        if asks_es and (problem := es_problem()):
            raise Refusal(problem)
        if problem := nomad_unread_problem():
            raise Refusal(problem)
        es = stop_es("upgrade-nomad")
        if asks_es and es != "ready":
            raise Refusal(f"ES was {'not ready' if es else 'down'} just before the upgrade, so it could not say whether the new Nomad works")
        prove_nomad(now)
        stop("nomad")
        # Nothing changes any more, so what is copied is what was looked at.
        refuse_another_layout()
        # A rollback names allocation folders that jobs add after this backup.
        alloc = names_in(NOMAD_DATA_DIR + "/alloc")
        for path in NOMAD_FILES:
            shutil.copy2(host(path), host(f"{backup}/files/"))
        for name in NOMAD_STATE:
            copy_tree(host(f"{NOMAD_DATA_DIR}/{name}"), host(f"{backup}/state/{name}"))
        finish_backup(backup, {"from": now, "to": pin["version"], "es": bool(es), "alloc": alloc})
        complete = True
        put(NOMAD_PROGRAM, contents_of(f"{backup}/new/nomad"), 0o755)
        put(NOMAD_UNIT, pin["unit"], 0o644)
        start_nomad(pin["version"])
        say(prove_placement())
        prove_access_control()
        if not active("nomad"):
            raise Failed("Nomad did not keep running")
        refuse_another_layout()
        start_es(es)
        if not active("nomad"):
            raise Failed("Nomad did not keep running")
    except BaseException as exc:
        if complete:
            say(f"the upgrade failed: {exc}", sys.stderr)
            problems = put_nomad_back(backup, es)
            finish(backup, f"put back: {exc}", problems)
            say_leftover_allocations(read_backup(backup))
            raise Failed("; ".join([f"Nomad {to} did not pass, and Nomad {was} is back", *problems])) from None
        remove_tree(host(backup))
        reason = str(exc) or type(exc).__name__
        if es is not None:
            say(f"the upgrade stops before it changes Nomad: {reason}", sys.stderr)
            bring_back(reason, es, *(name for name in STOPPED if name != "es"))
        raise Refusal(reason) from None
    try:
        finish(backup, "passed")
        remove_tree(host(f"{backup}/new"))
        finish(backup, "upgraded")
    except OSError as exc:
        raise Failed(f"Nomad {to} passed, but the end of the upgrade failed: {exc}") from None
    say(f"Nomad {to} runs. To go back, which forgets every job and token since: rollback-nomad --backup-dir {backup}")


def cmd_rollback_nomad(args):
    take_user_identity_lock()
    refuse_another_layout()
    backup = os.path.normpath(args.backup_dir)
    manifest = read_backup(backup)
    try:
        es = stop_es("rollback-nomad")
    except Unknown as exc:
        way = "stop it and run this again: sudo systemctl stop nomad" if exc.service == "Nomad" \
            else "restart it, which can end a run, and run this again: sudo systemctl restart docker"
        raise Refusal(f"{exc}. If {exc.service} does not answer, {way}") from None
    problems = put_nomad_back(backup, es)
    finish(backup, "put back by rollback-nomad", problems)
    if problems:
        say_leftover_allocations(manifest)
        raise Failed("; ".join([f"Nomad {dotted(manifest['from'])} is back", *problems]))
    say("the rollback is complete")
    say_leftover_allocations(manifest)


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
        WINDOW_UNIT + ".service": WINDOW_SERVICE.encode(),
        WINDOW_UNIT + ".timer": WINDOW_TIMER.encode(),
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
    take_user_identity_lock()
    missing = [name for name in ("needrestart", "unattended-upgrades") if package_version(name) is None]
    if missing:
        raise Refusal(f"install {' and '.join(missing)} first: sudo apt-get install -y {' '.join(missing)}")
    refuse_another_layout()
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
    take_user_identity_lock()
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
    take_user_identity_lock()
    refuse_another_layout()
    if cut_off_upgrades():
        raise Refusal("an upgrade was cut off; run rollback-nomad --backup-dir " + cut_off_upgrades()[0])
    if problem := other_nomad_runs():
        raise Refusal(problem)
    forget_unfinished_backups()
    earlier = unfinished_work()
    es = earlier["es"] if earlier else ""
    done = []
    try:
        if earlier:
            done.append(f"finished the {earlier['command']} of {earlier['since']}")
            say(f"{earlier['command']} of {earlier['since']} did not bring back what it stopped; starting what is down")
            for name in earlier["running"]:
                start(name)
        updates = held_updates()
        if problem := nomad_unread_problem():
            if window_restarts_nomad(updates):
                raise Refusal(problem)
            say(problem)
        if updates or docker_is_new_to_nomad() or any(replaced_files(name) for name in (*RESTARTED, "es")):
            es = stop_es("run-window")
            if updates:
                say(f"installing the security updates that the daily run holds back, of {', '.join(updates)}")
                say(run("/usr/bin/unattended-upgrade", "-v", timeout=1800).stdout.strip())
                done.append("ran unattended-upgrade")
            for name in RESTARTED:
                if files := replaced_files(name):
                    say(f"restarting {name}, which runs files that an update replaced: {', '.join(files)}")
                elif name == "nomad" and docker_is_new_to_nomad():
                    say("restarting nomad, so that it looks at the containerd and the Docker that run now")
                else:
                    continue
                STOPPED.append(name)
                start(name, "restart")
                done.append(f"restarted {name}")
            if es:
                done.append("restarted es")
        if not stopped("nomad"):
            say(prove_placement())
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

    for part in (check_layout, check_unfinished, check_services, check_nomad, check_nomad_config, check_window, check_replaced, check_packages, check_reboot):
        try:
            for good, text in part():
                line(good, text)
        except (Refusal, Failed, OSError, ValueError) as exc:
            line(False, str(exc))
    return 1 if attention else 0


def check_layout():
    for problem in layout_problems():
        yield False, problem


def check_unfinished():
    backups = cut_off_upgrades()
    for backup in backups:
        yield False, f"an upgrade or its rollback was cut off, or one runs now: rollback-nomad --backup-dir {backup}"
    if not root_wrote(UNFINISHED):
        yield False, f"{UNFINISHED}, the note of a run that did not end, is not read, because someone other than root could write it"
    elif earlier := unfinished_work():
        yield False, f"{shown(earlier['command'])} of {shown(earlier['since'])} did not bring back what it stopped, or its proof failed: " \
            f"{'that rollback' if backups else 'run-window'} finishes it"


def check_services():
    problems = what_is_down(KEPT_RUNNING)
    for problem in problems:
        yield False, problem
    if not problems:
        here = [name for name in KEPT_RUNNING if unit(name, "LoadState") != "not-found"]
        yield True, f"running: {', '.join(here)}" + ("; ES is ready" if "es" in here else "")
    if active("nomad"):
        try:
            yield True, prove_placement(seconds=10)
        except (Refusal, Failed) as exc:
            yield False, f"ES's jobs cannot be placed: {exc}"


def check_nomad():
    """Whether Nomad is the pinned release, and keeps its state where a backup
    looks. This runs its program, so not on a host with another layout."""
    if unit("nomad", "LoadState") == "not-found" or any(layout_problems()):
        return
    if problem := other_nomad_runs():
        yield False, problem
        return
    version = dotted(nomad_version(NOMAD_PROGRAM))
    pid = unit("nomad", "MainPID")
    if pid not in ("", "0") and (problem := state_problem(pid)):
        yield False, problem
    if not os.path.exists(SETUP_SCRIPT):
        yield True, f"Nomad {version}"
        return
    pin = pinned_release()
    if (version, contents_of(NOMAD_UNIT)) == (dotted(pin["version"]), pin["unit"]):
        yield True, f"Nomad {version}, the pinned version and unit"
    else:
        yield False, f"Nomad {version}; upgrade-nomad moves it to the pinned {dotted(pin['version'])} and its unit"


def check_nomad_config():
    """Whether the Nomad that runs started before its configuration and unit
    last changed, and whether systemd says when it started."""
    if problem := nomad_unread_problem():
        yield False, problem


def check_window():
    different = [path for path, data in window_files().items()
                 if not os.path.isfile(host(path)) or contents_of(path) != data]
    # Of files that nobody told it about, systemd still uses the ones before.
    different = different or [f"systemd has not read {name} since it changed"
                              for name in ("apt-daily-upgrade.service", f"{WINDOW}.service", f"{WINDOW}.timer")
                              if systemctl("show", name, "-p", "NeedDaemonReload", "--value") == "yes"]
    timer = systemctl("show", f"{WINDOW}.timer", "-p", "ActiveState", "--value")
    if different or timer != "active":
        yield False, "the update window is not installed as this version installs it: run install-window (" \
            + ", ".join(different or [f"its timer is {timer or 'missing'}"]) + ")"
    else:
        for what, stamp, days, service in (("daily security updates", DAILY_STAMP, DAILY_OVERDUE_DAYS, "apt-daily-upgrade"),
                                           ("update window", WINDOW_RECORD, WINDOW_OVERDUE_DAYS, WINDOW)):
            if not root_wrote(stamp):
                yield False, f"{what}: someone other than root could write {stamp}, which says when they last succeeded"
                continue
            done = os.path.exists(host(stamp))
            since = os.stat(host(stamp if done else WINDOW_UNIT + ".timer")).st_mtime
            when = datetime.datetime.fromtimestamp(since).astimezone().isoformat(timespec="minutes")
            good = time.time() - since < days * 86400
            yield good, f"{what}: " + (f"last succeeded {when}" if done else f"none succeeded since the window was installed at {when}") \
                + ("" if good else f"; overdue, see journalctl -u {service}")
    if problem := daily_updates_off():
        yield False, problem


def check_replaced():
    for name in KEPT_RUNNING:
        if name == "nomad" and other_nomad_runs():
            continue  # the window refuses this one, and check_nomad says what to do
        if files := replaced_files(name):
            waits = name in (*RESTARTED, "es")
            yield waits, f"{name} runs files that an update replaced ({', '.join(files)}); " \
                + ("the next window restarts it" if waits else "restart it by hand" + (" and unseal it" if name == "vault" else ""))


def check_packages():
    if problem := dpkg_problem():
        yield False, problem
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
