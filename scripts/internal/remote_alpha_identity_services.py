"""SPIRE on the Remote Alpha box, on or off as one.

Run through scripts/remote_alpha_identity_services.sh as root on the box.
Modes:

  status         read-only report: is each of the services on, off or neither
  off [--apply]  take the SPIRE agent and server out of what es.service
                 requires, then stop and disable the bundle refresh timer, the
                 SPIRE agent and the SPIRE server
  on [--apply]   enable and start them again; an agent whose identity expired
                 in the meantime gets a new one, as `remote_alpha_spire_agent.sh
                 recover` does it

off and on only check and print their plan unless --apply is given. Both may
run again after a failure: they do what is still missing. Neither touches the
data or the configuration of SPIRE, other than what recover does, or Vault.

No ES run has a workload identity, so nothing on the box uses these services.
"Off" is what systemd calls disabled and inactive, with no SPIRE program left
outside its units. A service that is stopped but still enabled, or that failed,
is not off: something else stopped it.
The contract is in .docs/system_overview/remote_supported_host_alpha.md,
section "Remote SPIRE Off And On".
"""

from __future__ import annotations

import argparse
import dataclasses
import fcntl
import importlib.util
import json
import os
import signal
import stat
import sys


def load_spire_helper():
    """The SPIRE agent helper next to this file. Its command runner, report,
    lock and recover are used here as they are."""
    path = os.path.join(os.path.dirname(os.path.realpath(__file__)), "remote_alpha_spire_agent.py")
    spec = importlib.util.spec_from_file_location("remote_alpha_spire_agent", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


spire = load_spire_helper()
Refusal, Failure, CommandError = spire.Refusal, spire.Failure, spire.CommandError

SCHEMA_VERSION = "execution-substrate.remote-alpha.identity-services.v1"
PUBLIC_SCRIPT = spire.SWITCH_SCRIPT

# A unit that has one of these keys for another unit stops with it or starts
# it, and systemd shows the tie from the other unit's side under the name on the
# right. After= only orders the two, but it goes too: it names a unit that is
# off.
UNIT_TIES = {
    "Requires": "RequiredBy", "Requisite": "RequisiteOf", "BindsTo": "BoundBy", "PartOf": "ConsistsOf",
    "Upholds": "UpheldBy", "Wants": "WantedBy", "StopPropagatedFrom": "PropagatesStopTo",
}
UNIT_DEPENDENCY_KEYS = (*UNIT_TIES, "After")
# TriggeredBy: a path, socket or timer unit that starts it. The last two: a
# unit that starts it when that unit ends.
UNIT_REVERSE_PROPERTIES = (*UNIT_TIES.values(), "TriggeredBy", "OnSuccessOf", "OnFailureOf")
# Starting one of two units that conflict stops the other.
UNIT_CONFLICT_PROPERTIES = ("Conflicts", "ConflictedBy")


@dataclasses.dataclass(frozen=True)
class Layout(spire.Layout):
    """Everything this helper touches on the box. Defaults are the box values."""

    # recover starts these after the agent. ES no longer needs the agent.
    dependent_units: tuple = ()
    es_unit: str = "es.service"
    es_config: str = "/etc/execution-substrate/es.json"
    # Vault does not depend on SPIRE; off checks that it kept running.
    vault_unit: str = "vault.service"
    config_lock_path: str = "/run/execution-substrate-remote-alpha-user-identity.lock"
    docker_bin: str = "/usr/bin/docker"
    backup_root: str = "/var/backups/execution-substrate-identity-services"
    unit_stop_timeout_seconds: int = 60

    def units(self) -> tuple:
        """In the order off stops them. on starts the timer last."""
        return (self.refresh_unit_name + ".timer", self.agent_unit, self.server_unit)


def main_pids(r) -> dict:
    """The main process of ES and of Vault, before the first step."""
    return {unit: main_pid(r, unit) for unit in (r.L.es_unit, r.L.vault_unit)}


def require_kept_running(r, pids: dict) -> None:
    """Neither off nor on may stop ES or Vault, by whatever way: reading a unit
    file alone can do it, and so can a third unit."""
    for unit, pid in pids.items():
        if pid in ("", "0"):
            continue  # it did not run before either
        # A stop may wait for other units, and the process may take its time.
        if not spire.wait_for(lambda: not r.unit_props(unit, ["Job"]).get("Job"), r.L.unit_stop_timeout_seconds, r.L.poll_interval_seconds):
            raise Failure(f"systemd still has a job for {unit}, which may stop it; look at it with systemctl list-jobs")
        if main_pid(r, unit) != pid:
            raise Failure(f"{unit} stopped or restarted during these steps; look at it with systemctl status {unit}")


def report_kept_running(rep, pids: dict) -> None:
    for unit, pid in pids.items():
        rep.check(unit, "ok", "was not running before" if pid in ("", "0") else "kept running")


def read_unit_files(r, rep) -> None:
    """Have systemd read every unit file. systemctl enable and disable do that
    too, so a tie in a file that systemd has not read yet, such as a new
    drop-in, would take effect only after this helper had looked for ties."""
    r.run([r.L.systemctl_bin, "daemon-reload"], timeout=120)
    rep.check("unit files", "ok", "systemd has read them again")


def unit_state(r, unit: str) -> str:
    return spire.spire_unit_state(r.unit_props(unit, list(spire.SPIRE_UNIT_PROPERTIES)))


def main_pid(r, unit: str) -> str:
    return r.unit(unit).get("MainPID", "")


def take_config_lock(L: Layout):
    """The lock that everything holds while it changes es.json, the ES upgrade
    included, so that no restore puts the es.json of an older ES back while
    off is at work. Opened as the ES upgrade opens it."""
    path = L.config_lock_path
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
    st = os.fstat(fd)
    if st.st_uid != os.geteuid() or not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) & 0o077:
        os.close(fd)
        raise Refusal(f"the lock file {path} is {spire.describe(st)}; it must be a file of root that no one else can open")
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise Refusal("the user identity helper (scripts/remote_alpha_user_identity.sh), the ES upgrade (scripts/remote_alpha_upgrade_es.sh), "
                      "the service upgrade (scripts/remote_alpha_upgrade_service.sh), the signing key rotation "
                      "(scripts/remote_alpha_rotate_signing_keys.sh), the host updates (scripts/remote_alpha_host_updates.sh), the ES config/TLS "
                      "preparation (scripts/remote_alpha_prepare_es_config_tls.sh), the ARS or EGS hardening "
                      "(scripts/remote_alpha_harden_ars_service.sh, scripts/remote_alpha_harden_egs_service.sh) or the recovery reissue, "
                      "or a shell opened at step 6 of the user identity runbook (Network access), "
                      f"holds {path}; run this again once it has finished (fuser -v {path} lists each process that has it open)") from None
    return fd


def survey(r, rep) -> dict:
    """The state of each unit. Refuses a SPIRE that systemd does not control,
    because stopping and starting the units would leave it as it is."""
    _, units, strays = spire.read_spire_state(r)
    for unit, state in units.items():
        rep.check(unit, "info", state)
    if strays:
        raise Refusal(f"{spire.spire_stray_text(strays)}, then run this again")
    for unit, state in units.items():
        if state.endswith(" without a unit file"):
            raise Refusal(f"{unit} is {state}; run sudo systemctl {'reset-failed' if state.startswith('failed') else 'stop'} {unit}, then run this again")
    return units


def require_state(r, wanted: tuple) -> None:
    state, units, strays = spire.read_spire_state(r)
    if state not in wanted:
        raise Failure("SPIRE is not " + wanted[0] + " after these steps: " + (spire.spire_stray_text(strays) if strays else ", ".join(f"{unit} is {said}" for unit, said in units.items())))


# --- the running ES ---
# Whether es.json says what the running ES does. The SPIRE switch
# (scripts/internal/remote_alpha_identity_services.py) and the runtime security
# boundary checker
# (scripts/internal/remote_alpha_runtime_security_boundary_check.sh) carry this
# block word for word, and a test holds them together.
ES_START_PROPERTIES = ("MainPID", "ExecMainStartTimestamp")


def es_may_predate_its_config(props, changed):
    """Whether an ES runs that may have started before its configuration last
    changed, at the time changed (its st_ctime), and so still does what the
    file said before. props are ES_START_PROPERTIES as `systemctl show
    --timestamp=unix` prints them: the second of the start, cut off, so a start
    in the second of the change counts as earlier."""
    start = props.get("ExecMainStartTimestamp", "")
    after = start.startswith("@") and start[1:].isdigit() and int(start[1:]) >= changed
    return props.get("MainPID") != "0" and not after


# --- end of the running ES ---


# --------------------------------------------------------------------------
# What must hold before the services go off


def es_uses_spire(L: Layout) -> bool:
    """Whether ES's configuration names the SPIRE agent's socket, which only
    an ES that gives its runs an identity has."""
    read = spire.read_regular_file(L.es_config)
    if read is None:
        raise Refusal(f"{L.es_config} is not there, so this helper cannot tell whether ES uses SPIRE")
    try:
        execution = json.loads(read[0])["execution"]
        return "spire_workload_api_socket_path" in execution
    except (ValueError, KeyError, TypeError, RecursionError):
        raise Refusal(f"{L.es_config} is not an ES configuration") from None


def es_is_older_than_its_config(r) -> bool:
    L = r.L
    out = r.text([L.systemctl_bin, "show", L.es_unit, "--property=" + ",".join(ES_START_PROPERTIES), "--timestamp=unix"])
    props = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    return es_may_predate_its_config(props, os.stat(L.es_config).st_ctime)


def running_containers(r) -> list[str]:
    return r.text([r.L.docker_bin, "ps", "--quiet", "--no-trunc"]).split()


def container_mounts(r, container: str) -> list[str]:
    """The host paths a container has, none for one that ended meanwhile."""
    try:
        return r.text([r.L.docker_bin, "inspect", "--format", "{{range .Mounts}}{{println .Source}}{{end}}", container]).splitlines()
    except CommandError:
        if container in running_containers(r):
            raise
        return []


def spire_folders(L: Layout) -> tuple:
    return (os.path.dirname(L.agent_socket), os.path.dirname(L.server_socket), "/run/spire")


def has_spire_folder(L: Layout, mounts: list[str]) -> bool:
    """Whether one of the paths lies in a SPIRE folder or holds one."""
    folders = {os.path.realpath(f) + "/" for f in spire_folders(L)}
    paths = [os.path.realpath(m).rstrip("/") + "/" for m in mounts if m]
    return any(p.startswith(f) or f.startswith(p) for p in paths for f in folders)


def require_no_user(r, rep) -> None:
    """Nothing on the box asks SPIRE for an identity: the running ES has a
    configuration that names no SPIRE socket, and no container of an older ES
    still has it."""
    L = r.L
    if es_uses_spire(L):
        raise Refusal(f"{L.es_config} names the SPIRE agent's socket, so ES's runs still use it; upgrade ES first with scripts/remote_alpha_upgrade_es.sh")
    if es_is_older_than_its_config(r):
        raise Refusal(f"{L.es_unit} may have started before {L.es_config} last changed, so its runs may still use SPIRE; finish the ES binary deployment, which restarts ES, or restart it if it is up to date")
    rep.check("ES configuration", "ok", f"{L.es_config} names no SPIRE socket")

    ids = running_containers(r)
    users = [container[:12] for container in ids if has_spire_folder(L, container_mounts(r, container))]
    if users:
        raise Refusal(f"container{'s' if len(users) > 1 else ''} {', '.join(users)} still ha{'ve' if len(users) > 1 else 's'} SPIRE's folder mounted; wait until the run{'s' if len(users) > 1 else ''} of the older ES end{'' if len(users) > 1 else 's'}")
    rep.check("running containers", "ok", f"none of {len(ids)} has SPIRE's folder mounted")


# --------------------------------------------------------------------------
# es.service no longer requires the SPIRE agent


def ties(r) -> list[tuple[str, str, str]]:
    """(unit, one of the services, systemd's name for the tie) for every unit
    that is not one of the services and stops with one or starts one. The
    target that starts the service at boot is its enabled state, not a user."""
    services = r.L.units()
    found = []
    for service in services:
        props = r.unit_props(service, list(UNIT_REVERSE_PROPERTIES))
        for key in UNIT_REVERSE_PROPERTIES:
            for unit in props.get(key, "").split():
                if unit not in services and not (key == "WantedBy" and unit.endswith(".target")):
                    found.append((unit, service, key))
    return found


def goes_on(line: str) -> bool:
    """Whether systemd joins the line with the next one."""
    return (len(line) - len(line.rstrip("\\"))) % 2 == 1


def settings(text: str):
    """(its lines, what systemd reads) for each setting of a unit file. A line
    that ends in a backslash goes on in the next one. Comments are left out
    wherever they stand, as systemd does it, and come alone."""
    lines, joined = [], ""
    for line in text.split("\n"):
        if line.lstrip()[:1] in ("#", ";"):
            if lines:
                lines.append(line)
            else:
                yield [line], ""
            continue
        lines.append(line)
        if goes_on(line):
            joined += line[:-1] + " "
            continue
        yield lines, joined + line
        lines, joined = [], ""
    if lines:
        yield lines, joined


def without_services(text: str, L: Layout, path: str) -> tuple[str, set]:
    """A unit file's text without the services in its [Unit] dependencies, and
    the (key, service) pairs that went. Refuses a file that names SPIRE in any
    other setting, in whatever spelling, such as a wait for the agent's socket:
    the unit may not start again without SPIRE."""
    services = L.units()
    # systemd ends a line at each of these two as well.
    if any(end in text for end in "\r\0") and "spire" in text.lower():
        raise Refusal(f"{path} has other line ends than newlines, which this helper does not edit; take them out (cat -v {path} shows them)")
    kept, gone, section = [], set(), ""
    for lines, setting in settings(text):
        stripped = setting.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped
        key, _, value = setting.partition("=")
        key, words = key.strip(), value.split()
        named = {(key, word) for word in words if word in services}
        if section == "[Unit]" and key in UNIT_DEPENDENCY_KEYS and named:
            if len(lines) > 1:
                raise Refusal(f"{path} breaks its {key}= over several lines, which this helper does not edit; put it on one line")
            gone |= named
            words = [word for word in words if word not in services]
            lines = [f"{key}={' '.join(words)}"] if words else []
            if any(goes_on(line) for line in lines):
                raise Refusal(f"{path} has a backslash at the end of its {key}=, which would join it to the next line once the services are out; take the backslash out")
        # What is left of it. systemd skips the sections that start with X-.
        if not section.startswith("[X-") and any("spire" in word.lower() for word in words):
            raise Refusal(f"{path} names SPIRE in its {key}=, so its unit may not start again without SPIRE; take that out by hand")
        kept += lines
    return "\n".join(kept), gone


@dataclasses.dataclass
class UnitFile:
    path: str
    old: bytes
    new: bytes
    gone: set
    st: os.stat_result


def es_unit_edits(r) -> list[UnitFile]:
    L = r.L
    props = r.unit_props(L.es_unit, ["FragmentPath", "DropInPaths"])
    edits = []
    for path in [props.get("FragmentPath", "")] + props.get("DropInPaths", "").split():
        if not path:
            continue
        read = spire.read_regular_file(path, 1 << 16)
        if read is None:
            raise Refusal(f"{path} of {L.es_unit} is not there")
        data, st = read
        try:
            text, gone = without_services(data.decode("utf-8"), L, path)
        except UnicodeDecodeError:
            raise Refusal(f"{path} is not UTF-8 text") from None
        if not gone:
            continue
        if not path.startswith(L.systemd_unit_dir + "/"):
            raise Refusal(f"{path} is not in {L.systemd_unit_dir}, so this helper does not edit it")
        edits.append(UnitFile(path, data, text.encode("utf-8"), gone, st))
    return edits


def new_backup_dir(r) -> str:
    """A fresh folder only root can open for the files off is about to edit."""
    root = r.L.backup_root
    try:
        os.mkdir(root, 0o700)
    except FileExistsError:
        pass
    st = os.lstat(root)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077:
        raise Failure(f"{root} is {spire.describe(st)}; it must be a folder of root that no one else can open")
    path = os.path.join(root, spire.stamp_utc())
    os.mkdir(path, 0o700)
    return path


def es_unit_as_read(r) -> dict:
    """What systemd has read about ES's unit, the services left out."""
    props = r.unit_props(r.L.es_unit, ["LoadState", *UNIT_DEPENDENCY_KEYS])
    return {key: sorted(set(value.split()) - set(r.L.units())) for key, value in props.items()}


def edit_es_unit(r, rep, edits: list[UnitFile]) -> None:
    """Write the edits, have systemd read them, and check that ES is free of
    the services and otherwise the same. Puts the old files back when it is
    not."""
    L = r.L
    before = es_unit_as_read(r)
    backup = new_backup_dir(r)
    for edit in edits:
        spire.create_exclusive(os.path.join(backup, os.path.basename(edit.path)), edit.old, 0o600, os.geteuid(), os.getegid())
    try:
        for edit in edits:
            spire.atomic_write(edit.path, edit.new, stat.S_IMODE(edit.st.st_mode), edit.st.st_uid, edit.st.st_gid)
        r.run([L.systemctl_bin, "daemon-reload"], timeout=120)
        left = ties(r)
        if left:
            raise Failure(f"{left[0][0]} still needs {left[0][1]} after the edit")
        for key, value in es_unit_as_read(r).items():
            if value != before.get(key):
                raise Failure(f"the edit changed the {key}= of {L.es_unit} from {' '.join(before.get(key, [])) or 'nothing'} to {' '.join(value) or 'nothing'}")
    except (CommandError, Failure, OSError):
        with spire.signals_deferred():
            for edit in edits:
                spire.atomic_write(edit.path, edit.old, stat.S_IMODE(edit.st.st_mode), edit.st.st_uid, edit.st.st_gid)
            r.run([L.systemctl_bin, "daemon-reload"], timeout=120)
            rep.action(f"put {', '.join(e.path for e in edits)} back as before")
        raise
    rep.action(f"{L.es_unit} no longer needs these services; the file{'s' if len(edits) > 1 else ''} from before {'are' if len(edits) > 1 else 'is'} in {backup}")


# --------------------------------------------------------------------------
# Modes


def mode_status(r, rep) -> None:
    L = r.L
    state, units, strays = spire.read_spire_state(r)
    for unit, said in units.items():
        rep.check(unit, "info" if said == "absent" else "ok" if said in ("on", "off") and len(set(units.values()) - {"absent"}) == 1 else "attention", said)
    if strays:
        rep.check("SPIRE programs", "attention", spire.spire_stray_text(strays))
    for unit, service in dict.fromkeys((unit, service) for unit, service, _ in ties(r)):
        rep.check(unit, "info", f"needs {service}")
    try:
        uses, unread = es_uses_spire(L), ""
    except Refusal as exc:
        uses, unread = False, str(exc)
    if strays:
        rep.result, rep.message = "attention", "neither all on nor all off: " + spire.spire_stray_text(strays)
    elif state == "mixed":
        rep.result, rep.message = "attention", f"neither all on nor all off; run sudo {PUBLIC_SCRIPT} off or on"
    elif state == "on" and spire.open_socket_text(r):
        rep.result, rep.message = "attention", spire.open_socket_text(r)
    elif state == "on":
        rep.result = "on"
        if unread or uses:
            rep.message = unread or "ES's runs use them"
        elif es_is_older_than_its_config(r):
            rep.message = f"{L.es_unit} may have started before {L.es_config} last changed, so its runs may still use them"
        else:
            rep.message = "no ES run uses them"
    elif uses:
        rep.result, rep.message = "attention", f"{L.es_config} names the SPIRE agent's socket, so every run of this ES fails without SPIRE; " + (
            f"run sudo {PUBLIC_SCRIPT} on --apply" if state == "off" else "upgrade ES with scripts/remote_alpha_upgrade_es.sh")
    elif state == "off":
        rep.result, rep.message = "off", f"switched off on purpose; sudo {PUBLIC_SCRIPT} on --apply switches them on" + (f"; {unread}" if unread else "")
    else:
        rep.result, rep.message = "absent", "this host has no SPIRE"


def switch_off(r, rep, unit: str) -> None:
    L = r.L
    r.run([L.systemctl_bin, "disable", "--now", unit], timeout=120)
    if r.unit(unit).get("ActiveState") == "failed":
        # A unit that had failed before keeps that state until it is cleared.
        r.run([L.systemctl_bin, "reset-failed", unit])
    if not spire.wait_for(lambda: unit_state(r, unit) == "off", L.unit_stop_timeout_seconds, L.poll_interval_seconds):
        raise Failure(f"{unit} is {unit_state(r, unit)} after systemctl disable --now")
    rep.action(f"stopped and disabled {unit}")


def mode_off(r, rep, apply: bool) -> None:
    L = r.L
    if apply:
        pids = main_pids(r)
        read_unit_files(r, rep)
        require_kept_running(r, pids)
    loaded = r.unit(L.es_unit).get("LoadState")
    if loaded != "loaded":
        raise Refusal(f"systemd says {loaded} for {L.es_unit}, so ES cannot start again; repair its unit file first (systemctl status {L.es_unit})")
    todo = [unit for unit, state in survey(r, rep).items() if state not in ("off", "absent")]
    require_no_user(r, rep)
    edits = es_unit_edits(r)
    gone = {(UNIT_TIES.get(key), service) for edit in edits for key, service in edit.gone}
    left = []
    for unit, service, name in ties(r):
        if unit != L.es_unit:
            raise Refusal(f"{unit} needs {service}; this helper only takes {L.es_unit} off it")
        if (name, service) not in gone:
            left.append((service, name))
    # An off that ended before systemd read the edited file leaves such a tie,
    # until --apply has systemd read it.
    unread = bool(left) and r.unit_props(L.es_unit, ["NeedDaemonReload"]).get("NeedDaemonReload") == "yes"
    if left and not unread:
        raise Refusal(f"{L.es_unit} is in {left[0][1]}= of {left[0][0]}, and no line of its unit file that this helper can edit says so; take it out by hand (systemctl cat {L.es_unit} shows its files)")
    if not todo and not edits and not unread:
        rep.result, rep.message = "off", "nothing to change"
        return
    rep.planned("have systemd read every unit file again")
    for edit in edits:
        rep.planned(f"take {', '.join(L.units()[1:])} out of the [Unit] dependencies in {edit.path}, keep the old file in a new folder under {L.backup_root}, and have systemd read it (ES keeps running)")
    for unit in todo:
        rep.planned(f"stop and disable {unit}")
    if not apply:
        rep.result, rep.message = "planned", "no changes made; rerun with --apply"
        return
    if edits:
        edit_es_unit(r, rep, edits)
    for unit in todo:
        switch_off(r, rep, unit)
    require_kept_running(r, pids)
    report_kept_running(rep, pids)
    require_state(r, ("off", "absent"))
    rep.result, rep.message = "off", f"their data and configuration are untouched; sudo {PUBLIC_SCRIPT} on --apply switches them on"


def switch_on(r, rep, unit: str) -> None:
    L = r.L
    r.run([L.systemctl_bin, "enable", "--now", unit], timeout=120)
    if not spire.wait_for(lambda: unit_state(r, unit) == "on", L.dependent_unit_timeout_seconds, L.poll_interval_seconds):
        raise Failure(f"{unit} is {unit_state(r, unit)} after systemctl enable --now")
    rep.action(f"enabled and started {unit}")


def mode_on(r, rep, apply: bool) -> None:
    L = r.L
    timer, agent, server = L.units()
    if apply:
        pids = main_pids(r)
        read_unit_files(r, rep)
        require_kept_running(r, pids)
    states = survey(r, rep)
    for unit in (server, agent):
        if states[unit] == "absent":
            raise Refusal(f"{unit} is not on this host")
    todo = [unit for unit in (server, agent, timer) if states[unit] not in ("on", "absent")]
    if agent not in todo and spire.open_socket_text(r):
        raise Refusal(spire.open_socket_text(r))
    if not todo:
        rep.result, rep.message = "on", "nothing to change"
        return
    for unit in todo:
        props = r.unit_props(unit, list(UNIT_CONFLICT_PROPERTIES))
        for other in " ".join(props.values()).split():
            if r.unit_props(other, ["ActiveState"]).get("ActiveState") not in ("inactive", "failed"):
                raise Refusal(f"{unit} and {other} exclude each other, so starting {unit} would stop {other}; take that Conflicts= out by hand (systemctl cat {unit} {other} shows their files)")
    rep.planned("have systemd read every unit file again")
    for unit in todo:
        rep.planned(f"enable and start {unit}" + (", with a new identity if the old one has expired" if unit == agent else ""))
    if not apply:
        rep.result, rep.message = "planned", "no changes made; rerun with --apply"
        return
    if server in todo:
        spire.remove_left_socket(r, rep, server, L.server_socket)
        switch_on(r, rep, server)
    spire.require_server(r, rep)
    if agent in todo:
        local = spire.read_local_agent(r)
        if local["state"] == "valid":
            spire.remove_left_socket(r, rep, agent, L.agent_socket)
            switch_on(r, rep, agent)
            spire.verify_after_start(r, rep, expect_agent_id=local["agent_id"], dependents_before={})
        else:
            spire.mode_recover(r, rep, True, False)
            switch_on(r, rep, agent)
    if timer in todo:
        switch_on(r, rep, timer)
    require_kept_running(r, pids)
    report_kept_running(rep, pids)
    require_state(r, ("on",))
    if spire.open_socket_text(r):
        raise Failure(spire.open_socket_text(r))
    rep.result = "on"


# --------------------------------------------------------------------------
# Entry point


class Report(spire.Report):
    def document(self) -> dict:
        doc = super().document()
        doc["schema_version"] = SCHEMA_VERSION
        return doc

    def render_text(self) -> str:
        first, _, rest = super().render_text().partition("\n")
        return f"SPIRE {self.mode} ({SCHEMA_VERSION})\n{rest}"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=PUBLIC_SCRIPT, description="Switch SPIRE on the Remote Alpha box off or on as one. Run with sudo.")
    parser.add_argument("mode", choices=("status", "off", "on"))
    parser.add_argument("--apply", action="store_true", help="off/on: make the changes (default: check and print the plan)")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    return parser


def require_commands(L: Layout, mode: str) -> None:
    names = {"status": ("systemctl_bin",), "off": ("systemctl_bin", "docker_bin"), "on": ("systemctl_bin",)}[mode]
    for path in [getattr(L, name) for name in names]:
        if not os.path.isabs(path) or not os.access(path, os.X_OK):
            raise Refusal(f"required command {path} is missing or not executable")
    if mode == "on":
        spire.require_commands(L)


def main(argv: list[str], layout: Layout) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code not in (0, None) else 0
    if args.apply and args.mode == "status":
        parser.print_usage(sys.stderr)
        print(f"{PUBLIC_SCRIPT}: --apply is only for off and on", file=sys.stderr)
        return 2
    if os.geteuid() != layout.required_euid:
        print(f"{PUBLIC_SCRIPT}: this helper must run as root; use: sudo {PUBLIC_SCRIPT} <mode>", file=sys.stderr)
        return 2
    os.umask(0o077)
    rep = Report(args.mode, args.apply)
    runner = spire.Runner(layout, rep)
    code, lock_fds = 0, []
    try:
        try:
            for sig in spire._STOP_SIGNALS:
                signal.signal(sig, spire._stop_on_signal)
            require_commands(layout, args.mode)
            if args.mode == "status":
                mode_status(runner, rep)
                code = 1 if rep.result == "attention" else 0
            else:
                # The SPIRE agent helper's lock: neither runs while the other does.
                lock_fds.append(spire.take_lock(layout))
                if args.mode == "off":
                    # Held from the first read of es.json to the end.
                    lock_fds.append(take_config_lock(layout))
                (mode_off if args.mode == "off" else mode_on)(runner, rep, args.apply)
        except Refusal as exc:
            changed = "; the changes above were made" if rep.actions else "; nothing was changed"
            rep.result, rep.message, code = "refused", f"{exc}{changed}", 1
        except (Failure, CommandError, OSError) as exc:
            text = f"{exc.strerror}: {exc.filename}" if isinstance(exc, OSError) else str(exc)
            rep.result, rep.message, code = "failed", text, 1
    except spire.Interrupted as exc:
        rep.result, rep.message, code = "failed", str(exc), 1
    finally:
        for sig in spire._STOP_SIGNALS:
            signal.signal(sig, signal.SIG_IGN)
        for fd in lock_fds:
            os.close(fd)
    sys.stdout.write(json.dumps(rep.document(), indent=2, sort_keys=True) + "\n" if args.json else rep.render_text())
    sys.stdout.flush()
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], Layout()))
