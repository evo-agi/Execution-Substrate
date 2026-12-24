#!/usr/bin/python3 -I
# Stands in for systemctl. It knows one unit, reads the unit's drop-in only at
# daemon-reload, as systemd does, and starts and stops the real Vault. Its
# state is unit.json beside it. While a file named broken is there too, it
# fails. While one named hold is there, it makes one named held, and waits. In
# unit.json, override_exec and override_settings are what another
# drop-in says, and with notify a start waits until the program says that it is
# ready, and fails when it ends before, as systemd does with Type=notify.
import datetime
import json
import os
import pwd
import re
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
    except FileNotFoundError:
        return False


def main(action, unit):
    if os.path.exists(os.path.join(FOLDER, "broken")):
        sys.exit("the stand-in for systemctl is broken")
    while os.path.exists(os.path.join(FOLDER, "hold")):
        open(os.path.join(FOLDER, "held"), "w").close()
        time.sleep(0.05)
    active = running(unit["pid"])
    if action == "daemon-reload":
        text = ""
        if os.path.exists(unit["dropin"]):
            with open(unit["dropin"], encoding="ascii") as handle:
                text = handle.read()
        unit["exec"] = (re.findall(r"^ExecStart=(.+)$", text, re.MULTILINE) or [unit["package_exec"]])[-1]
        if unit["override_exec"]:
            unit["exec"] = unit["override_exec"]
        settings = dict(re.findall(r"^(\w+)=(\w+)$", text, re.MULTILINE))
        unit["settings"] = {name.replace("Sec", "USec"): value for name, value in settings.items()} | (unit["override_settings"] or {})
    elif action == "show":
        shown = {
            "LoadState": "loaded" if unit["installed"] else "not-found",
            "ActiveState": "active" if active else "inactive",
            "UnitFileState": "enabled" if unit["enabled"] else "disabled",
            "User": unit["user"],
            "MainPID": unit["pid"] if active else 0,
            "ExecMainStartTimestamp": unit["started"],
            # Without the drop-in, these are systemd's own values.
            "LimitCORE": "infinity", "MemorySwapMax": "infinity", "LogRateLimitIntervalUSec": "0", "LogRateLimitBurst": "0",
            **unit["settings"],
            "ExecStart": f"{{ path={unit['exec'].split()[0]} ; argv[]={unit['exec']} ; ignore_errors=no ; pid=0 }}",
        }
        for name in sys.argv[-1].removeprefix("--property=").split(","):
            print(f"{name}={shown[name]}")
    elif action in ("enable", "disable"):
        unit["enabled"] = action == "enable"
    elif action == "stop":
        if active:
            os.kill(unit["pid"], signal.SIGINT)
        while running(unit["pid"]):
            time.sleep(0.02)
    elif action == "start":
        account = pwd.getpwnam(unit["user"])
        rights = {"user": account.pw_uid, "group": account.pw_gid, "extra_groups": []} if os.geteuid() == 0 else {}
        if not active:
            ready = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            ready.bind("")  # the kernel gives it a name
            ready.settimeout(0.1)
            now = datetime.datetime.now(datetime.timezone.utc)
            unit["started"] = f"{now:%a %Y-%m-%d %H:%M:%S.%f} UTC"
            with open(os.path.join(FOLDER, "journal"), "ab") as journal:
                # At its end Vault writes a list of its threads to TMPDIR. The
                # package's unit gives it a /tmp of its own.
                unit["pid"] = subprocess.Popen(unit["exec"].split(), stdin=subprocess.DEVNULL, stdout=journal, stderr=journal,
                                               cwd="/", start_new_session=True, **rights, env={
                                                   "PATH": "/usr/bin:/bin", "TMPDIR": "/nonexistent",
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


with open(os.path.join(FOLDER, "unit.json"), encoding="ascii") as state:
    known = json.load(state)
main(sys.argv[1], known)
with open(os.path.join(FOLDER, "unit.json"), "w", encoding="ascii") as state:
    json.dump(known, state)
