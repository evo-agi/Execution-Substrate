#!/usr/bin/python3 -I
# Stands in for systemctl. It knows one unit, reads the unit's drop-in only at
# daemon-reload, as systemd does, and starts and stops the real Vault. Its
# state is unit.json beside it.
import json
import os
import pwd
import re
import signal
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
    active = running(unit["pid"])
    if action == "daemon-reload":
        text = ""
        if os.path.exists(unit["dropin"]):
            with open(unit["dropin"], encoding="ascii") as handle:
                text = handle.read()
        unit["exec"] = (re.findall(r"^ExecStart=(.+)$", text, re.MULTILINE) or [unit["package_exec"]])[-1]
        if unit["override_exec"]:
            unit["exec"] = unit["override_exec"]
    elif action == "show":
        shown = {
            "LoadState": "loaded" if unit["installed"] else "not-found",
            "ActiveState": "active" if active else "inactive",
            "UnitFileState": "enabled" if unit["enabled"] else "disabled",
            "User": unit["user"],
            "ExecStart": f"{{ path={unit['exec'].split()[0]} ; argv[]={unit['exec']} ; ignore_errors=no ; pid=0 }}",
        }
        for name in sys.argv[-1].removeprefix("--property=").split(","):
            print(f"{name}={shown[name]}")
    elif action == "enable":
        unit["enabled"] = True
    elif action == "stop":
        if active:
            os.kill(unit["pid"], signal.SIGINT)
        while running(unit["pid"]):
            time.sleep(0.02)
    elif action == "start":
        account = pwd.getpwnam(unit["user"])
        rights = {"user": account.pw_uid, "group": account.pw_gid, "extra_groups": []} if os.geteuid() == 0 else {}
        if not active:
            with open(os.path.join(FOLDER, "journal"), "ab") as journal:
                unit["pid"] = subprocess.Popen(unit["exec"].split(), stdin=subprocess.DEVNULL, stdout=journal, stderr=journal,
                                               cwd="/", env={"PATH": "/usr/bin:/bin"}, start_new_session=True, **rights).pid
    elif action != "reset-failed":
        sys.exit(f"the stand-in for systemctl does not know {action}")


with open(os.path.join(FOLDER, "unit.json"), encoding="ascii") as state:
    known = json.load(state)
main(sys.argv[1], known)
with open(os.path.join(FOLDER, "unit.json"), "w", encoding="ascii") as state:
    json.dump(known, state)
