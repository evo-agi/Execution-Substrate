"""SPIRE and Vault on the Remote Alpha box, on or off as one.

Run through scripts/remote_alpha_identity_services.sh as root on the box.
Modes:

  status         read-only report: is each of the services on, off or neither
  off [--apply]  take the SPIRE agent and server out of what es.service
                 requires, then stop and disable the bundle refresh timer, the
                 SPIRE agent, the SPIRE server and Vault
  on [--apply]   enable and start them again; an agent whose identity expired
                 in the meantime gets a new one, as `remote_alpha_spire_agent.sh
                 recover` does it

off and on only check and print their plan unless --apply is given. Both may
run again after a failure: they do what is still missing. Neither touches the
data or the configuration of SPIRE or Vault, other than what recover does.

No ES run has a workload identity, so nothing on the box uses these services.
"Off" is what systemd calls disabled and inactive. A service that is stopped
but still enabled, or that failed, is not off: something stopped it.
The contract is in .docs/system_overview/remote_supported_host_alpha.md,
section "Remote SPIRE And Vault Off And On".
"""

from __future__ import annotations

import argparse
import dataclasses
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

# A unit that has one of these keys for another unit stops with it, or
# starts it. After= only orders the two, but it goes too: it names a unit that
# is off.
UNIT_DEPENDENCY_KEYS = ("Requires", "Requisite", "BindsTo", "PartOf", "Upholds", "Wants", "After")
# The same from the other unit's side, without After=.
UNIT_REVERSE_PROPERTIES = ("RequiredBy", "RequisiteOf", "BoundBy", "ConsistsOf", "UpheldBy", "WantedBy")


@dataclasses.dataclass(frozen=True)
class Layout(spire.Layout):
    """Everything this helper touches on the box. Defaults are the box values."""

    # recover starts these after the agent. ES no longer needs the agent.
    dependent_units: tuple = ()
    vault_unit: str = "vault.service"
    es_unit: str = "es.service"
    es_config: str = "/etc/execution-substrate/es.json"
    docker_bin: str = "/usr/bin/docker"
    backup_root: str = "/var/backups/execution-substrate-identity-services"
    unit_stop_timeout_seconds: int = 60

    def units(self) -> tuple:
        """In the order off stops them. on goes the other way."""
        return (self.refresh_unit_name + ".timer", self.agent_unit, self.server_unit, self.vault_unit)


def unit_state(r, unit: str) -> str:
    """on, off, absent, or what systemd says when it is none of them."""
    props = r.unit_props(unit, ["LoadState", "ActiveState", "UnitFileState"])
    active, enabled = props.get("ActiveState", ""), props.get("UnitFileState", "")
    if props.get("LoadState") == "not-found":
        return "absent"
    if (active, enabled) == ("active", "enabled"):
        return "on"
    if (active, enabled) == ("inactive", "disabled"):
        return "off"
    return f"{active or 'unknown'} and {enabled or 'unknown'}"


def main_pid(r, unit: str) -> str:
    return r.unit(unit).get("MainPID", "")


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


def require_no_user(r, rep) -> None:
    """Nothing on the box asks SPIRE for an identity: ES's configuration
    names no SPIRE socket, and no container of an older ES still has it."""
    L = r.L
    if es_uses_spire(L):
        raise Refusal(f"{L.es_config} names the SPIRE agent's socket, so ES's runs still use it; upgrade ES first with scripts/remote_alpha_upgrade_es.sh")
    rep.check("ES configuration", "ok", f"{L.es_config} names no SPIRE socket")

    ids = r.text([L.docker_bin, "ps", "--quiet", "--no-trunc"]).split()
    folders = {os.path.dirname(L.agent_socket), os.path.dirname(L.server_socket), "/run/spire"}
    users = []
    for container in ids:
        mounts = r.text([L.docker_bin, "inspect", "--format", "{{range .Mounts}}{{println .Source}}{{end}}", container])
        if any(m == f or m.startswith(f + "/") for m in mounts.splitlines() for f in folders):
            users.append(container[:12])
    if users:
        raise Refusal(f"container{'s' if len(users) > 1 else ''} {', '.join(users)} still ha{'ve' if len(users) > 1 else 's'} SPIRE's folder mounted; wait until the run{'s' if len(users) > 1 else ''} of the older ES end{'' if len(users) > 1 else 's'}")
    rep.check("running containers", "ok", f"none of {len(ids)} has SPIRE's folder mounted")


# --------------------------------------------------------------------------
# es.service no longer requires the SPIRE agent


def other_units_that_need(r) -> list[tuple[str, str]]:
    """(unit, one of the services) for every unit that is not one of the
    services and stops with one or starts one. The target that starts the
    service at boot is its enabled state, not a user."""
    services = r.L.units()
    needs = []
    for service in services:
        props = r.unit_props(service, list(UNIT_REVERSE_PROPERTIES))
        for key in UNIT_REVERSE_PROPERTIES:
            for unit in props.get(key, "").split():
                if unit not in services and not (key == "WantedBy" and unit.endswith(".target")) and (unit, service) not in needs:
                    needs.append((unit, service))
    return needs


def without_services(text: str, services: tuple, path: str) -> str:
    """A unit file's text without the services in its [Unit] dependencies."""
    lines, section = [], ""
    for line in text.split("\n"):
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped
        key, sep, value = line.partition("=")
        words = value.split()
        if section == "[Unit]" and sep and key.strip() in UNIT_DEPENDENCY_KEYS and any(s in words for s in services):
            if words[-1] == "\\":
                raise Refusal(f"{path} breaks its {key.strip()}= over two lines, which this helper does not edit; put it on one line")
            words = [w for w in words if w not in services]
            if not words:
                continue
            line = f"{key.strip()}={' '.join(words)}"
        lines.append(line)
    return "\n".join(lines)


@dataclasses.dataclass
class UnitFile:
    path: str
    old: bytes
    new: bytes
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
            new = without_services(data.decode("utf-8"), L.units(), path).encode("utf-8")
        except UnicodeDecodeError:
            raise Refusal(f"{path} is not UTF-8 text") from None
        if new == data:
            continue
        if not path.startswith(L.systemd_unit_dir + "/"):
            raise Refusal(f"{path} is not in {L.systemd_unit_dir}, so this helper does not edit it")
        edits.append(UnitFile(path, data, new, st))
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


def edit_es_unit(r, rep, edits: list[UnitFile]) -> None:
    """Write the edits, have systemd read them, and check that ES is free of
    the services. Puts the old files back when it is not."""
    L = r.L
    backup = new_backup_dir(r)
    for edit in edits:
        spire.create_exclusive(os.path.join(backup, os.path.basename(edit.path)), edit.old, 0o600, os.geteuid(), os.getegid())
    try:
        for edit in edits:
            spire.atomic_write(edit.path, edit.new, stat.S_IMODE(edit.st.st_mode), edit.st.st_uid, edit.st.st_gid)
        r.run([L.systemctl_bin, "daemon-reload"], timeout=120)
        left = other_units_that_need(r)
        if left:
            raise Failure(f"{left[0][0]} still needs {left[0][1]} after the edit")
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
    states = {unit: unit_state(r, unit) for unit in r.L.units()}
    present = {unit: state for unit, state in states.items() if state != "absent"}
    kinds = set(present.values())
    for unit, state in states.items():
        rep.check(unit, "ok" if state in ("on", "off") and len(kinds) == 1 else "info" if state == "absent" else "attention", state)
    for unit, service in other_units_that_need(r):
        rep.check(unit, "info", f"needs {service}")
    if kinds == {"off"}:
        rep.result, rep.message = "off", f"switched off on purpose; sudo {PUBLIC_SCRIPT} on --apply switches them on"
    elif kinds == {"on"}:
        rep.result = "on"
        try:
            rep.message = "ES's runs use them" if es_uses_spire(r.L) else "no ES run uses them"
        except Refusal as exc:
            rep.message = str(exc)
    elif not present:
        rep.result, rep.message = "absent", "this host has neither SPIRE nor Vault"
    else:
        rep.result, rep.message = "attention", f"neither all on nor all off; run sudo {PUBLIC_SCRIPT} off or on"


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
    todo = []
    for unit in L.units():
        state = unit_state(r, unit)
        rep.check(unit, "info", state)
        if state not in ("off", "absent"):
            todo.append(unit)
    require_no_user(r, rep)
    edits = es_unit_edits(r)
    strangers = [need for need in other_units_that_need(r) if need[0] != L.es_unit]
    if strangers:
        raise Refusal(f"{strangers[0][0]} needs {strangers[0][1]}; this helper only takes {L.es_unit} off it")
    if not todo and not edits:
        rep.result, rep.message = "off", "nothing to change"
        return
    for edit in edits:
        rep.planned(f"take {', '.join(L.units()[1:])} out of the [Unit] dependencies in {edit.path}, keep the old file in a new folder under {L.backup_root}, and have systemd read it (ES keeps running)")
    for unit in todo:
        rep.planned(f"stop and disable {unit}")
    if not apply:
        rep.result, rep.message = "planned", "no changes made; rerun with --apply"
        return
    es_pid = main_pid(r, L.es_unit)
    if edits:
        edit_es_unit(r, rep, edits)
    for unit in todo:
        switch_off(r, rep, unit)
    if main_pid(r, L.es_unit) != es_pid:
        raise Failure(f"{L.es_unit} stopped or restarted during these steps; look at it with systemctl status {L.es_unit}")
    rep.check(L.es_unit, "ok", "kept running" if es_pid not in ("", "0") else "was not running before either")
    rep.result, rep.message = "off", f"their data and configuration are untouched; sudo {PUBLIC_SCRIPT} on --apply switches them on"


def switch_on(r, rep, unit: str) -> None:
    L = r.L
    r.run([L.systemctl_bin, "enable", "--now", unit], timeout=120)
    if not spire.wait_for(lambda: unit_state(r, unit) == "on", L.dependent_unit_timeout_seconds, L.poll_interval_seconds):
        raise Failure(f"{unit} is {unit_state(r, unit)} after systemctl enable --now")
    rep.action(f"enabled and started {unit}")


def mode_on(r, rep, apply: bool) -> None:
    L = r.L
    timer, agent, server, vault = L.units()
    states = {unit: unit_state(r, unit) for unit in L.units()}
    for unit, state in states.items():
        rep.check(unit, "info", state)
    for unit in (server, agent, vault):
        if states[unit] == "absent":
            raise Refusal(f"{unit} is not on this host")
    todo = [unit for unit in (server, agent, timer, vault) if states[unit] not in ("on", "absent")]
    if not todo:
        rep.result, rep.message = "on", "nothing to change"
        return
    for unit in todo:
        rep.planned(f"enable and start {unit}" + (", with a new identity if the old one has expired" if unit == agent else ""))
    if not apply:
        rep.result, rep.message = "planned", "no changes made; rerun with --apply"
        return
    if server in todo:
        switch_on(r, rep, server)
    spire.require_server(r, rep)
    if agent in todo:
        local = spire.read_local_agent(r)
        if local["state"] == "valid":
            switch_on(r, rep, agent)
            spire.verify_after_start(r, rep, expect_agent_id=local["agent_id"], dependents_before={})
        else:
            spire.mode_recover(r, rep, True, False)
            switch_on(r, rep, agent)
    for unit in (timer, vault):
        if unit in todo:
            switch_on(r, rep, unit)
    rep.result = "on"
    rep.message = "Vault starts sealed: unseal it with scripts/remote_alpha_operator.sh recovery-session vault-unseal-existing" if vault in todo else ""


# --------------------------------------------------------------------------
# Entry point


class Report(spire.Report):
    def document(self) -> dict:
        doc = super().document()
        doc["schema_version"] = SCHEMA_VERSION
        return doc

    def render_text(self) -> str:
        first, _, rest = super().render_text().partition("\n")
        return f"SPIRE and Vault {self.mode} ({SCHEMA_VERSION})\n{rest}"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=PUBLIC_SCRIPT, description="Switch SPIRE and Vault on the Remote Alpha box off or on as one. Run with sudo.")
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
    code, lock_fd = 0, None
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
                lock_fd = spire.take_lock(layout)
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
        if lock_fd is not None:
            os.close(lock_fd)
    sys.stdout.write(json.dumps(rep.document(), indent=2, sort_keys=True) + "\n" if args.json else rep.render_text())
    sys.stdout.flush()
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], Layout()))
