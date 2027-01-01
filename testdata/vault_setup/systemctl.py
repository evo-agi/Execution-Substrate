#!/usr/bin/python3 -I
# Stands in for systemctl. It knows vault.service, reads the unit's files, names
# and drop-ins only at daemon-reload, as systemd does, and starts and stops the
# real Vault. Its state is unit.json beside it.
#
# Files beside it: while one named broken is there, it fails, and while one
# named nostart is there, a start does. While one named hold is there, it makes
# one named held, and waits. To one named waiting it adds a line with the
# signals that waited when it was started.
#
# In unit.json, unknown_settings are names in a drop-in that this systemd does
# not know, and silent are names that it shows without a value. With notify, a
# start waits until the program says that it is ready, and fails when it ends
# before, as systemd does with Type=notify. others has what it shows of other
# units, by unit and setting. The folder cgroups stands in for /sys/fs/cgroup.
import datetime
import json
import os
import pwd
import re
import resource
import signal
import socket
import subprocess
import sys
import time

FOLDER = os.path.dirname(os.path.abspath(__file__))


def running(pid):
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii") as handle:
            return handle.read().rsplit(")", 1)[1].split()[0] != "Z"
    except (FileNotFoundError, ProcessLookupError):  # it ended before the open, or after it
        return False


def now():
    return f"{datetime.datetime.now(datetime.timezone.utc):%a %Y-%m-%d %H:%M:%S.%f} UTC"


def names_now(unit):
    """The unit's name, and those of links to it in the folders in which
    systemd looks. The first file with a name counts."""
    first = {}
    for folder in unit["searched"]:
        for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
            first.setdefault(name, os.path.join(folder, name))
    names = ["vault.service"]
    for name in names:  # which grows
        names += [other for other, path in first.items() if other.endswith(".service") and other not in names
                  and os.path.islink(path) and os.path.basename(os.readlink(path)) == name]
    return names, first.get("vault.service", "")


def dropin_folders(unit):
    """Where the unit's drop-ins can be, the ones that count first."""
    found = []
    for name in unit["names"]:
        alike = [name[:end.end()] + ".service" for end in re.finditer("-", name)]
        found += [f"{folder}/{each}.d" for folder in unit["searched"] for each in (name, *reversed(alike))]
    found += [f"{folder}/service.d" for folder in unit["searched"]]
    return [folder for folder in found if os.path.isdir(folder)]


def dropins_now(folders):
    first = {}
    for folder in folders:
        for name in os.listdir(folder) if os.path.isdir(folder) else []:
            if name.endswith(".conf"):
                first.setdefault(name, os.path.join(os.path.realpath(folder), name))
    return [first[name] for name in sorted(first)]


def written(paths):
    """When each of the files was written. Go would round the numbers."""
    return [str(os.stat(path).st_mtime_ns) if os.path.exists(path) else "" for path in paths]


def main(action, unit):
    if os.path.exists(os.path.join(FOLDER, "broken")):
        sys.exit("the stand-in for systemctl is broken")
    while os.path.exists(os.path.join(FOLDER, "hold")):
        open(os.path.join(FOLDER, "held"), "w").close()
        time.sleep(0.05)
    active = running(unit["pid"])
    if action == "daemon-reload":
        unit["loaded"] = now()
        unit["names"], unit["file"] = names_now(unit)
        unit["folders"] = dropin_folders(unit)
        unit["dropins"] = dropins_now(unit["folders"])
        unit["written"] = written([unit["file"], *unit["dropins"]])
        text = ""
        for path in unit["dropins"]:
            with open(path, encoding="ascii") as handle:
                text += handle.read()
        unit["exec"] = (re.findall(r"^ExecStart=(.+)$", text, re.MULTILINE) or [unit["package_exec"]])[-1]
        unit["variables"] = dict(re.findall(r"^Environment=(\w+)=(.*)$", text, re.MULTILINE))
        unit["settings"] = {name.replace("Sec", "USec"): value for name, value in re.findall(r"^(\w+)=([\w:]+)$", text, re.MULTILINE)
                            if name not in unit["unknown_settings"]}
    elif action == "show" and "--" in sys.argv:
        shown = unit.get("others", {}).get(sys.argv[-1], {})
        print(*((shown.get(name, "") if "--value" in sys.argv else f"{name}={shown.get(name, '')}")
                for option, name in zip(sys.argv, sys.argv[1:]) if option == "-p"), sep="\n")
    elif action == "show":
        # systemd looks again for drop-ins only in the folders that it knows.
        read = [unit["dropins"], unit["written"]] == [dropins_now(unit["folders"]), written([unit["file"], *unit["dropins"]])]
        shown = {
            "UnitPath": " ".join(unit["searched"]),
            "UnitsLoadTimestamp": unit["loaded"],
            "UnitsLoadStartTimestamp": unit["booted"],
        } if "vault.service" not in sys.argv else {
            "LoadState": "loaded" if unit["installed"] else "not-found",
            "ActiveState": "active" if active else "inactive",
            "UnitFileState": "enabled" if unit["enabled"] else "disabled",
            "User": unit["user"],
            "MainPID": unit["pid"] if active else 0,
            "Names": " ".join(unit["names"]),
            "FragmentPath": os.path.realpath(unit["file"]) if os.path.islink(unit["file"]) else unit["file"],
            "DropInPaths": " ".join(unit["dropins"]),
            "NeedDaemonReload": "no" if read else "yes",
            "ExecMainStartTimestamp": unit["started"],
            # Without the drop-in, these are systemd's own values.
            "LimitCORE": "infinity", "MemorySwapMax": "infinity", "LogRateLimitIntervalUSec": "0", "LogRateLimitBurst": "0",
            **unit["settings"],
            "ExecStart": f"{{ path={unit['exec'].split()[0]} ; argv[]={unit['exec']} ; ignore_errors=no ; pid=0 }}",
        }
        for name in sys.argv[-1].removeprefix("--property=").split(","):
            print(f"{name}={'' if name in unit['silent'] else shown[name]}")
    elif action in ("enable", "disable"):
        unit["enabled"] = action == "enable"
    elif action == "stop":
        if active:
            os.kill(unit["pid"], signal.SIGINT)
        while running(unit["pid"]):
            time.sleep(0.02)
    elif action == "start" and os.path.exists(os.path.join(FOLDER, "nostart")):
        sys.exit("the unit does not start")
    elif action == "start":
        account = pwd.getpwnam(unit["user"])
        rights = {"user": account.pw_uid, "group": account.pw_gid, "extra_groups": []} if os.geteuid() == 0 else {}
        if not active:
            ready = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            ready.bind("")  # the kernel gives it a name
            ready.settimeout(0.1)
            unit["started"] = now()
            core = unit["settings"].get("LimitCORE", "infinity").split(":")
            resource.setrlimit(resource.RLIMIT_CORE, [resource.RLIM_INFINITY if limit == "infinity" else int(limit) for limit in (core[0], core[-1])])
            with open("/proc/self/cgroup", encoding="ascii") as handle:
                group = FOLDER + "/cgroups" + "".join(re.findall(r"^0::(.*)$", handle.read(), re.MULTILINE))
            os.makedirs(group, exist_ok=True)
            with open(group + "/memory.swap.max", "w", encoding="ascii") as handle:
                print(unit["settings"].get("MemorySwapMax", "infinity").replace("infinity", "max"), file=handle)
            with open(os.path.join(FOLDER, "journal"), "ab") as journal:
                # At its end Vault writes a list of its threads to TMPDIR. The
                # package's unit gives it a /tmp of its own.
                unit["pid"] = subprocess.Popen(unit["exec"].split(), stdin=subprocess.DEVNULL, stdout=journal, stderr=journal,
                                               cwd="/", start_new_session=True, **rights, env={
                                                   **unit["variables"], "PATH": "/usr/bin:/bin", "TMPDIR": "/nonexistent",
                                                   "NOTIFY_SOCKET": "@" + ready.getsockname()[1:].decode("ascii")}).pid
            while unit["notify"]:
                if not running(unit["pid"]):
                    sys.exit("the program ended before it was ready")
                try:
                    if b"READY=1" in ready.recv(4096):
                        break
                except TimeoutError:
                    pass
    elif action != "reset-failed":
        sys.exit(f"the stand-in for systemctl does not know {action}")


if os.path.exists(os.path.join(FOLDER, "waiting")):
    with open(os.path.join(FOLDER, "waiting"), "a", encoding="ascii") as waiting:
        print(*sorted(each.name for each in signal.pthread_sigmask(signal.SIG_BLOCK, [])), file=waiting)
# A test in the background can have SIGINT ignored, and what the script starts
# has signals that wait. Vault would inherit both. systemd starts every program
# with the signals as usual.
for each in signal.pthread_sigmask(signal.SIG_BLOCK, []):
    signal.signal(each, signal.SIG_IGN)  # forgets one that has come
signal.pthread_sigmask(signal.SIG_SETMASK, [])
for each in (signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGHUP):
    signal.signal(each, signal.SIG_DFL)
with open(os.path.join(FOLDER, "unit.json"), encoding="ascii") as state:
    known = json.load(state)
main(sys.argv[1], known)
with open(os.path.join(FOLDER, "unit.json"), "w", encoding="ascii") as state:
    json.dump(known, state)
