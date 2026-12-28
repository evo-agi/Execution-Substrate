"""What a restart of the host makes of a service that a tool has set up.

The AGS, ARS and EGS hardening helpers run on the host as one file each, so each
carries a copy of everything below this text; TestRemoteAlphaNextStartCopiesMatch
keeps the copies the same."""
import json
import os
import re
import shlex
import subprocess
import sys

# The disk that the host starts from, with nothing mounted over it but /usr,
# and with nothing in the folders that a restart empties. systemd reads its
# unit files before it mounts anything else. There, first the files that $@
# names, then what systemd would load and start. It refuses to say that to
# root, so it runs as nobody, who can read every file here and write none.
NEXT_START = r"""
set -e
PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t tmpfs none /run
mkdir /run/root
mount --bind / /run/root
cd /run/root
if mountpoint -q /usr; then mount --bind /usr usr; fi
mount -t proc none proc
mount --rbind /sys sys
for folder in dev run tmp; do mount -t tmpfs -o mode=1777 none "$folder"; done
mknod -m 666 dev/null c 1 3
mknod -m 666 dev/urandom c 1 9
exec chroot . sh -c '
for file; do stat -L -c %d:%i -- "$file" 2>/dev/null || echo gone; done
exec setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs --inh-caps=-all,+dac_read_search --ambient-caps=-all,+dac_read_search \
  env -i "PATH=$PATH" SYSTEMD_LOG_TARGET=console XDG_RUNTIME_DIR=/run timeout 60 /usr/lib/systemd/systemd --test --system
' sh "$@"
"""


def answer(*command):
    run = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8", errors="replace")
    if run.returncode:
        raise OSError(f"{command[0]} failed: {(run.stderr.strip() or 'it does not say why').splitlines()[-1]}")
    return run.stdout, run.stderr


def now(unit):
    """What systemd has loaded for the unit."""
    settings = ("FragmentPath", "DropInPaths", "NeedDaemonReload", "ExecStartEx")
    shown = answer("systemctl", "show", *(f"--property={setting}" for setting in settings), "--", unit)[0]
    says = [line.partition("=")[::2] for line in shown.splitlines()]
    if sorted(name for name, _ in says) != sorted(settings):
        raise OSError(f"systemctl does not say what {unit} is made of")
    says = dict(says)
    says["files"] = [path for path in (says["FragmentPath"], *shlex.split(says["DropInPaths"])) if path]
    return says


def next_start(files):
    """What each file is after a restart of the host, the units that systemd
    loads then, each with its lines, the units that it starts, and the first
    ring of units that each wait for the next one, or ""."""
    shown, log = answer("unshare", "--mount", "--propagation", "private", "sh", "-c", NEXT_START, "sh", *files)
    lines = shown.split("\n")
    units, starts, unit = {}, set(), []
    for line in lines[len(files):]:
        name = re.fullmatch(r"\t*-> Unit (\S+):", line)
        job = re.fullmatch(r"\t*Action: (\S+) -> start", line)
        if name:
            unit = units[name[1]] = []
        elif job:
            starts.add(job[1])
        else:
            unit.append(line.strip().partition(": ")[::2])
    ring = next((line for line in log.splitlines() if "ordering cycle" in line), "")
    return lines[: len(files)], units, starts, ring


def values(lines, *names):
    return [value for name, value in lines if name in names]


def file_problem(unit, says, there, units):
    """Why the unit is made of other files after a restart, or ""."""
    if says["NeedDaemonReload"] != "no":
        return f"the files of {unit} have changed since systemd loaded them; run systemctl daemon-reload"
    if not says["FragmentPath"]:
        return f"systemd has no unit file for {unit}; put it back"
    for path in says["files"]:
        if there[path] != "{0.st_dev}:{0.st_ino}".format(os.stat(path)):
            return gone(path)
    if unit not in units:
        # Nothing that starts with the host asks for it.
        return ""
    found = values(units[unit], "Fragment Path", "DropIn Path")
    if found != says["files"]:
        less = shlex.join(path for path in says["files"] if path not in found)
        more = shlex.join(path for path in found if path not in says["files"])
        change = " and ".join(filter(None, (less and f"without {less}", more and f"with {more}"))) or "in another order"
        return (
            f"after a restart of the host systemd loads {unit} {change}; look for a link, a mask or a file that is only under /run, and take it away or "
            "put it in /etc/systemd/system"
        )
    return ""


def gone(path):
    return (
        f"{shlex.quote(path)} is not the same file after a restart of the host, because it, or a folder or a link on the way to it, is only under "
        "/run or /tmp, or on something that is mounted; put the file itself there, on the disk that the host starts from"
    )


def start_problem(unit, program, config, says, there, units, starts, ring):
    """Why a restart of the host does not start the unit with the program and
    the config, and only that one, or ""."""
    for path in (program, config):
        if there[path] != "{0.st_dev}:{0.st_ino}".format(os.stat(path)):
            return gone(path)
    commands = [f"{{ path={program} ; argv[]={program} {flag}{config} ; flags= ; " for flag in ("-config ", "--config ", "-config=", "--config=")]
    if not says["ExecStartEx"].startswith(tuple(commands)):
        return f"{unit} does not start exactly {shlex.quote(program)} -config {shlex.quote(config)}; make that its only ExecStart= line"
    if ring:
        return f"the units of this host wait for each other in a ring, and systemd leaves one of them out to start the host: {ring}; take one of them out of it"
    if unit not in starts:
        return f"a restart of the host does not start {unit}; let a target that starts with the host want it, such as multi-user.target"
    # The start of the host loads these too: what a timer, a socket or a path
    # here starts later, and what follows when a unit ends.
    names = [unit, *sorted(starts)]
    for name in names:
        lines = units.get(name, [])
        same = [command for command in values(lines, "Command Line") if {program, config}.issubset(re.split(r"[^\w./-]+", command))]
        if bool(same) != (name == unit):
            if name == unit:
                return f"systemd does not say what {unit} runs after a restart of the host"
            return (
                f"{shlex.quote(name)} starts with the host too, and runs the same program with the same config file as {unit}; run systemctl disable "
                f"--now {shlex.quote(name)}"
            )
        asks = values(lines, "Requires", "Requisite", "Wants", "BindsTo", "Upholds", "Triggers", "OnSuccess", "OnFailure")
        names += dict.fromkeys(other for other in (ask.split(" ")[0] for ask in asks) if other not in names)
    return ""


def account_problem(unit, says):
    """Why the unit's program does not run as the unit's account, or ""."""
    flags = re.findall(r" ; flags=([^;]*) ; ", says["ExecStartEx"])
    if len(flags) == 1 and not re.search("privileged|no-setuid|ambient", flags[0]):
        return ""
    return f"{unit} has a + or a ! before its program, which then does not run as the account of {unit}, or not exactly one program; take the sign out"


def next_start_problems(own, program, config, *others):
    """For each service, why a restart of the host changes what the tool has
    seen of it, or "". The tool has set up its own service. Of the others it
    says only which account they have, so one that does not start with the host
    is no problem."""
    names = [own, *others]
    try:
        says = {name: now(f"{name}.service") for name in names}
        files = list(dict.fromkeys([program, config, *(path for name in names for path in says[name]["files"])]))
        after, units, starts, ring = next_start(files)
        there = dict(zip(files, after))
        return [
            file_problem(f"{own}.service", says[own], there, units)
            or start_problem(f"{own}.service", program, config, says[own], there, units, starts, ring),
            *(file_problem(f"{name}.service", says[name], there, units) or account_problem(f"{name}.service", says[name]) for name in others),
        ]
    except (OSError, ValueError) as exc:
        return [f"cannot find out what a restart of the host makes of {', '.join(names)}: {exc}; repair that"]


problems = next_start_problems(*sys.argv[1:])
for problem in dict.fromkeys(filter(None, problems)):
    print(f"{problem}, and run this tool again", file=sys.stderr)
sys.exit(any(problems))
