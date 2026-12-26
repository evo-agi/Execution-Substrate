#!/usr/bin/env -S python3 -I
"""Remote Alpha service upgrade: move the box's ARS, AGS or EGS to a named
commit.

This file is the implementation behind scripts/remote_alpha_upgrade_service.sh.
Each run replaces one service's binary (--service ars, ags or egs) with a
build of a named commit made on the box, and changes that service's config
and unit only where that build would not start without it:

  ARS, AGS  since ES PR #38 an allowlist entry must have two path segments,
            so the entry "operator" (every operator identity) becomes
            "operator/local", the one operator identity the Remote Alpha box
            issues (the identity ES already allows). An older build accepts
            the new entry too.
  ARS       since ES PR #117 ARS needs storage.runtime_dir, a folder of its
            own that only a reboot clears. ars.json gets "/run/ars", and the
            unit a drop-in that makes systemd create that folder. An older
            ARS refuses the new field and a newer one refuses a config
            without it, so ARS starts only once the config and the binary are
            both new, or both old again.
  EGS       nothing but the binary. After the restart the new EGS must
            answer the trust route that ES needs since ES PR #109.

  build     (unprivileged) build the service and its config checker from this
            clean checkout of the named commit into a new payload folder,
            with provenance (provenance.json)
  check     (root, read-only) verify the payload and the host and print
            every change apply would make: the binary (from which commit to
            which), the config, the drop-in, and the verdict of the payload's
            config checker on the config apply would write; refuse anything
            this upgrade was not written for
  apply     (root) check; back up the binary, the config and the drop-in;
            write what changes; restart the service and check that it runs,
            answers /health as ready (asked as ES asks it, or for AGS, which
            no service asks, with the operator's certificate) and sees the
            files written, and that every service that asks it and was ready
            before is ready again (one that systemd left down is started,
            once); on any failure or interrupting signal, put the backup back
            as rollback does, keeping a copy in the backup folder of any file
            something else changed since apply wrote it and naming any it
            cannot copy
  rollback  (root) put back what a backup's apply changed, and nothing else,
            and restart the service, or remove the folder an apply stopped
            before it changed anything. Each copy is written next to its file
            before the first file changes, and ARS is stopped before that
            too, and again once its binary is back. After a failed sync, or
            one that ARS did not end, which ARS records until the host
            reboots, systemd does not start ARS until then, and no service
            is checked, upgraded or rolled back. rollback
            records its start (rollback-started.json) before it changes
            anything and its end, with the same ID, in rollback.json, and it
            refuses a backup when a file that apply changed, or AGS's config
            in any case, is neither what it wrote nor what it replaced

apply and rollback hold the user identity helper's lock
(/run/execution-substrate-remote-alpha-user-identity.lock) for their whole
run, from before their first read of the service's config: that helper, the
ES upgrade, the signing key rotation, the ES config/TLS preparation, the ARS
and EGS hardening and the recovery reissue write a service config too and
take the same lock, so none of them writes a config between this run's read
and write of it, and no rollback of this run puts back a config another
wrote since (a rollback refuses then). While another run
holds it, apply and rollback refuse and change nothing.

The payload is read once, verified (root:root, not writable by group or
others, every SHA-256 as provenance.json says, the service binary's own Go
build info naming a clean build of the commit), and installed from those
bytes. The config apply would write is checked by the payload's config
checker, which calls the service's own config.Load and Config.CheckTrustedPaths,
the same startup check of its trusted paths; it runs as the service's
account, so no code of the payload runs as root, from a new root:<service>
0750 folder under /run (a memory file system on the box) that is removed at
once: ags.json and egs.json hold a private signing key, so no copy of a
config is written to disk but the backup. The check refuses a folder above a
trusted path that another account can change, with the service's words,
before anything is stopped or changed.

Everything refuses what it does not recognise rather than guess.
"""

import argparse
import ctypes
import dataclasses
import errno
import fcntl
import grp
import hashlib
import json
import os
import pwd
import re
import secrets
import selectors
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time

BACKUP_MANIFEST = "manifest.json"
SUMMARY = "summary.json"
ROLLBACK_RECORD = "rollback.json"
ROLLBACK_STARTED = "rollback-started.json"
# An apply builds its backup under this prefix and renames it to its final
# name once every copy and the manifest are on disk. Nothing is written
# before that rename, so a folder still named this way holds nothing that
# was applied.
INCOMPLETE_PREFIX = ".incomplete-"

CONFIG_DIR = "/etc/execution-substrate"
CONFIG_MODE = 0o640
CONFIG_MAX_BYTES = 1 << 20
BINARY_DIR = "/usr/local/lib/execution-substrate/bin"
BINARY_MODE = 0o755
BINARY_MAX_BYTES = 256 << 20
DROP_IN_MODE = 0o644
ES_CONFIG = CONFIG_DIR + "/es.json"
HEALTHCHECK_ENV = CONFIG_DIR + "/healthcheck.env"
# Where check and apply put the config the payload's checker judges: a new
# folder under /run, removed at once.
CHECK_PARENT = "/run"
# The checker itself runs from the file system the service runs from: /run
# may not allow running programs (Ubuntu mounts it noexec).
CHECKER_PARENT = os.path.dirname(BINARY_DIR)
HEALTH_WAIT_SECONDS = 60
SYSTEMCTL = "/usr/bin/systemctl"
CURL = "/usr/bin/curl"
# Where the kernel shows each process's own root folder and mounts.
PROC = "/proc"
CHILD_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
# More than a program this upgrade runs prints: a service's answer, through
# curl, is the longest, and a trust model is no longer than egs.json.
OUTPUT_MAX_BYTES = 4 << 20

SUPPORTED_GO_VERSION = "go1.26.12"
PROVENANCE = "provenance.json"
HEX = set("0123456789abcdef")


# The labels messages use for the box's services.
LABELS = {"ars": "ARS", "ags": "AGS", "egs": "EGS", "es": "ES"}


@dataclasses.dataclass(frozen=True)
class Service:
    """One service this upgrade moves. Its unit, the account and group it
    runs as (scripts/internal/remote_alpha_harden_<name>_service.sh sets
    them), its binary, its config and its config checker all carry its
    name."""
    name: str
    # The services that ask this one, or read its answer when they start.
    # One that was ready before the upgrade must be ready after it, and after
    # a rollback of it.
    dependents: tuple = ()
    # Its name in es.json's dependencies. The upgrade asks it as ES does:
    # on the box ARS and EGS each take callers of a CA of their own only,
    # which did not issue the operator's certificate, and their certificates
    # name them, not an address. "" for AGS, which ES never asks and which
    # takes the operator's certificate.
    dependency: str = ""
    # Whether its config lists the callers it allows.
    allowlist: bool = True
    # The folder storage.runtime_dir names, which systemd makes through this
    # upgrade's drop-in; "" for a service without one.
    runtime_dir: str = ""
    # Whether it must answer the v2 trust-model route after the restart.
    trust_model: bool = False
    # Whether an older build can refuse, at its start, what another tool
    # writes into its config: an AGS from before the user identity helper
    # refuses the binding its allow writes.
    older_can_refuse_config: bool = False

    @property
    def label(self):
        return LABELS[self.name]

    @property
    def schema(self):
        return f"execution-substrate.remote-alpha.{self.name}-upgrade.v1"

    @property
    def backup_schema(self):
        return f"execution-substrate.remote-alpha.{self.name}-upgrade-backup.v1"

    @property
    def payload_schema(self):
        return f"execution-substrate.remote-alpha.{self.name}-upgrade-payload.v1"

    @property
    def backup_root(self):
        return f"/var/backups/execution-substrate-{self.name}-upgrade"

    @property
    def temp_mark(self):
        """Every temporary file this upgrade writes next to a file it
        replaces is named ".<name><temp_mark><random>"."""
        return f".{self.name}-upgrade."

    @property
    def check_prefix(self):
        return f"execution-substrate-{self.name}-upgrade-check."

    @property
    def binary(self):
        return f"{BINARY_DIR}/{self.name}"

    @property
    def package(self):
        return f"execution-substrate/cmd/{self.name}"

    @property
    def config_name(self):
        return f"{self.name}.json"

    @property
    def config(self):
        return f"{CONFIG_DIR}/{self.config_name}"

    @property
    def checker(self):
        return f"{self.name}configcheck"

    @property
    def drop_in_dir(self):
        return f"/etc/systemd/system/{self.name}.service.d"

    @property
    def drop_in(self):
        """The unit's drop-in this upgrade writes, a file of its own: the
        hardening step writes 10-account.conf there again when it runs
        again. None for a service without a runtime folder."""
        return self.drop_in_dir + "/20-runtime-directory.conf" if self.runtime_dir else None

    @property
    def drop_in_settings(self):
        """What the drop-in sets: systemd makes the folder, for the
        account the unit runs as and closed to every other, before it starts
        the service, and keeps it until the host reboots."""
        return (("RuntimeDirectory", os.path.basename(self.runtime_dir)), ("RuntimeDirectoryMode", "0700"),
                ("RuntimeDirectoryPreserve", "yes"))

    @property
    def drop_in_data(self):
        return ("[Service]\n" + "".join(f"{key}={value}\n" for key, value in self.drop_in_settings)).encode()

    @property
    def hold(self):
        """The drop-in that keeps systemd from starting the unit until the
        host reboots, when /run is empty again."""
        return f"/run/systemd/system/{self.name}.service.d/90-reboot-first.conf"

    @property
    def hold_data(self):
        """systemd refuses the start, and with it that of each unit that
        requires this one, while the file this asks for is missing or, as
        here, there: the drop-in itself."""
        return (f"# A sync of {self.label}'s storage may have failed, and this build of {self.label} would write "
                "again\n# before the host reboots. The service upgrade wrote this file, and the reboot removes it.\n"
                f"[Unit]\nAssertPathExists=!{self.hold}\n").encode()

    @property
    def files_text(self):
        """The files a backup of this service lists, for messages."""
        if self.drop_in is None:
            return f"the binary and {self.config_name}"
        return f"the binary, {self.config_name} and {os.path.basename(self.drop_in)}"

    @property
    def payload(self):
        """The payload: each file, the package it is built from, and whether
        apply installs it. provenance.json names them all with their
        SHA-256. The binary must also name the commit in its own Go build
        info; the config checker is a program the upgrade runs, as the
        service's account, not something it installs."""
        return ((self.name, f"./cmd/{self.name}", True),
                (self.checker, f"./scripts/internal/{self.checker}", False))


# No service's /health or start depends on AGS, so AGS has no dependents.
SERVICES = {service.name: service for service in (
    Service("ars", dependents=("ags", "es"), dependency="artifact_registry", runtime_dir="/run/ars"),
    Service("ags", older_can_refuse_config=True),
    Service("egs", dependents=("es",), dependency="execution_governance", allowlist=False, trust_model=True),
)}
# The one whose record of a sync that failed or did not end every run reads.
ARS = SERVICES["ars"]
# The service this run is for: --service, set once by main.
SERVICE = None


def choose_service(name):
    global SERVICE
    SERVICE = SERVICES[name]


# ARS's record of its syncs, in its runtime folder: this many spaces while no
# sync is under way and none has failed since the host started. ARS builds
# since ES PR #227 name each sync there under this key while it runs, and an
# ARS that is killed in one leaves the name (ars/store/durable.go; a test
# holds the two together).
RUNTIME_RECORD = "ars-sync-state"
RUNTIME_RECORD_BYTES = 4096
SYNC_UNDER_WAY = "sync_under_way"
# How long a sync may take before it counts as one that did not end.
SYNC_WAIT_SECONDS = 30
# The markers of a failed sync that ARS also leaves, in its storage root and
# in its index's folder. They outlast ARS and its runtime folder, and a reboot
# too, so each names the boot it was left in (ars/store/durable.go; the same
# test holds the two together).
FAILED_SYNC_MARKER = ".ars-sync-failed"
# The mark ARS keeps in its storage root while it runs, and its key for the
# record the mark goes with. An ARS that ends in order removes the mark; one
# that is killed leaves it (ars/store/durable.go, the same test).
RUN_MARK = ".ars-running"
RUN_MARK_RECORD = "runtime_record"
BOOT_ID_PATH = "/proc/sys/kernel/random/boot_id"
BOOT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")

# The trust route ES reads (egs/contract/nonced_trust_model.go; a test holds
# the two together).
TRUST_MODEL_PATH = "/v2/trust-model"
TRUST_MODEL_NONCE_PARAMETER = "nonce"
TRUST_MODEL_NONCE_BYTES = 32
TRUST_MODEL_FORMAT = "execution-substrate.egs-trust-model/v2"

# The allowlist entries this upgrade moves, and to what. A test keeps the
# targets two-segment prefixes that the services' config.Load accepts.
ALLOWLIST_MOVES = {"operator": "operator/local"}


class Refusal(Exception):
    """Nothing was changed."""


class Failed(Exception):
    """Something was changed; the message says what state it left."""


class Interrupted(Exception):
    pass


# The host root and test hooks.

HOST_ROOT = "/"


def set_host_root(value):
    """A --host-root that is the folder / is the host itself, whatever its
    spelling (//, /., /etc/..) and also through a bind mount of / at another
    path (the same device and inode as /), so it never turns the test hooks
    on over the host's own files."""
    global HOST_ROOT
    try:
        same = os.path.samefile(value, "/")
    except OSError:
        same = False
    HOST_ROOT = "/" if same or os.path.realpath(value) == "/" else value


def host(path):
    """A host path, under --host-root when the tests set one. A path already
    under the test host root is returned as it is, so a test config may name
    files there that its config checker, which runs outside this process,
    reads at the same path."""
    if HOST_ROOT == "/":
        return path
    root = HOST_ROOT.rstrip("/")
    if path == root or path.startswith(root + "/"):
        return path
    return os.path.join(HOST_ROOT, path.lstrip("/"))


def test_mode():
    """Under a test --host-root, the user running the tests stands in for
    root and for every service account unless a test names other IDs."""
    return HOST_ROOT != "/"


def test_env(name):
    if not test_mode():
        return None
    return os.environ.get("SERVICE_UPGRADE_TEST_" + name) or None


def root_uid():
    if test_mode():
        value = test_env("ROOT_UID")
        return int(value) if value else os.getuid()
    return 0


def root_gid():
    if test_mode():
        value = test_env("ROOT_GID")
        return int(value) if value else os.getgid()
    return 0


def group_id(name):
    if test_mode():
        value = test_env("GID_" + name.upper())
        return int(value) if value else os.getgid()
    try:
        return grp.getgrnam(name).gr_gid
    except KeyError:
        raise Refusal(f"group {name} does not exist")


def program(name, default):
    return test_env(name) or default


def wait_seconds(seconds):
    value = test_env("WAIT_SECONDS")
    return int(value) if value else seconds


def test_point(name):
    """Under a test host root, end the process at a named point
    (SERVICE_UPGRADE_TEST_KILL_AT), fail there as a full disk would
    (SERVICE_UPGRADE_TEST_FAIL_AT), or wait there, the first time, while the
    file SERVICE_UPGRADE_TEST_PAUSE_MARKER, which it makes, exists
    (SERVICE_UPGRADE_TEST_PAUSE_AT), so a test can change the host as someone
    else would while the upgrade runs. Outside the tests it does nothing."""
    if test_env("KILL_AT") == name:
        os.kill(os.getpid(), signal.SIGKILL)
    if test_env("FAIL_AT") == name:
        raise OSError(errno.ENOSPC, "No space left on device")
    if test_env("PAUSE_AT") == name:
        marker = test_env("PAUSE_MARKER")
        os.close(os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600))
        deadline = time.monotonic() + 120
        while os.path.lexists(marker):
            if time.monotonic() > deadline:
                raise OSError(errno.ETIMEDOUT, f"the test did not remove {marker}")
            time.sleep(0.02)
        del os.environ["SERVICE_UPGRADE_TEST_PAUSE_AT"]


def temp_suffix():
    return test_env("TEMP_SUFFIX") or secrets.token_hex(8)


# Signals. While check, apply or rollback runs, SIGTERM, SIGHUP, SIGINT and
# SIGQUIT are only recorded. check, and apply before it changes anything, end
# at the next step, with the config check's folders removed; from then on
# apply turns the first one into a rollback; a rollback never stops for one.

INTERRUPT_SIGNALS = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT, signal.SIGQUIT)
SIGNALS = {"received": [], "armed": False}


def record_signal(signum, _frame):
    SIGNALS["received"].append(signal.Signals(signum).name)


def catch_signals():
    for signum in INTERRUPT_SIGNALS:
        signal.signal(signum, record_signal)


def check_stop():
    if SIGNALS["armed"] and SIGNALS["received"]:
        raise Interrupted(f"{SIGNALS['received'][0]} received")


# Strict JSON. A service reads its config with Go's encoding/json, which matches a
# field name in any letter case and lets a later key win; Python's json
# matches names exactly. A config that both read differently is refused.

def strict_object(pairs):
    seen = {}
    out = {}
    for key, value in pairs:
        if not key.isascii():
            raise ValueError(f"the key {key!r} is not ASCII")
        folded = key.lower()
        if folded in seen:
            if seen[folded] == key:
                raise ValueError(f"the key {key!r} appears twice")
            raise ValueError(f"the keys {seen[folded]!r} and {key!r} differ only in letter case, which {SERVICE.label} "
                             "reads as one")
        seen[folded] = key
        out[key] = value
    return out


def refuse_constant(name):
    raise ValueError(f"{name} is not JSON")


def finite_number(text):
    value = float(text)
    if value in (float("inf"), float("-inf")):
        raise ValueError(f"the number {text[:40]} is too large for {SERVICE.label} to read")
    return value


def has_lone_surrogate(doc):
    """Whether a string in doc holds a UTF-16 surrogate that pairs with
    nothing, from an escape such as \\ud800. Go's encoding/json reads one as
    U+FFFD, Python keeps it and cannot write it back as UTF-8. Keys are
    ASCII already (strict_object)."""
    stack = [doc]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, str):
            try:
                item.encode("utf-8")
            except UnicodeEncodeError:
                return True
    return False


def parse_strict(data, what):
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise Refusal(f"{what} is not UTF-8") from None
    try:
        doc = json.loads(text, object_pairs_hook=strict_object, parse_constant=refuse_constant,
                         parse_float=finite_number)
    except RecursionError:
        raise Refusal(f"{what} is nested too deeply") from None
    except ValueError as exc:
        raise Refusal(f"{what} is not JSON that {SERVICE.label} and this upgrade read the same way: {exc}") from None
    if not isinstance(doc, dict):
        raise Refusal(f"{what} is not a JSON object")
    if has_lone_surrogate(doc):
        raise Refusal(f"{what} is not JSON that {SERVICE.label} and this upgrade read the same way: a string holds "
                      f"a \\u escape of half a UTF-16 surrogate pair, which {SERVICE.label} reads as U+FFFD")
    return doc


def render_json(doc):
    return (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


# Files.

def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def mode_text(st):
    return format(stat.S_IMODE(st.st_mode), "04o")


def read_open_file(fd, path, limit):
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise Refusal(f"{path} is not a regular file")
    if st.st_size > limit:
        raise Refusal(f"{path} is larger than {limit} bytes")
    chunks, total = [], 0
    while True:
        chunk = os.read(fd, 1 << 20)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise Refusal(f"{path} is larger than {limit} bytes")
        chunks.append(chunk)
    return b"".join(chunks), st


def read_regular_file(path, limit=CONFIG_MAX_BYTES, dir_fd=None, shown=None):
    """(data, stat) of a regular file, opened without following a link."""
    shown = shown or path
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise Refusal(f"{shown} is a symbolic link") from None
        raise Refusal(f"cannot open {shown}: {exc.strerror}") from None
    try:
        return read_open_file(fd, shown, limit)
    finally:
        os.close(fd)


def limit_of(path):
    return BINARY_MAX_BYTES if path == SERVICE.binary else CONFIG_MAX_BYTES


def write_all(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def sync_dir(path=None, dir_fd=None):
    fd = dir_fd if dir_fd is not None else os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        if dir_fd is None:
            os.close(fd)


def write_new_file(path, data, mode=0o600, gid=None):
    """A new file of mode, refusing anything already at path; root's, with
    the group gid when one is given (and this run is root's)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        if gid is not None and os.geteuid() == 0:
            os.fchown(fd, root_uid(), gid)
        os.fchmod(fd, mode)
        write_all(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def write_beside(dir_fd, name, data, uid, gid, mode):
    """Write data, with this owner and mode, to a new synced file next to name
    in the folder dir_fd, and return the new file's name. Nothing at that name
    is followed, and on any failure no new file stays."""
    tmp = f".{name}{SERVICE.temp_mark}{temp_suffix()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
    try:
        try:
            write_all(fd, data)
            test_point("beside-written:" + name)
            if os.geteuid() == 0:
                os.fchown(fd, uid, gid)
            os.fchmod(fd, mode)
            os.fsync(fd)
        finally:
            os.close(fd)
    except BaseException:
        remove_beside(dir_fd, tmp)
        raise
    return tmp


def remove_beside(dir_fd, tmp):
    """Remove a file write_beside made, unless it was renamed since. One that
    stays is named by check."""
    try:
        os.unlink(tmp, dir_fd=dir_fd)
    except OSError:
        pass


def rename_beside(dir_fd, tmp, name):
    """Put the file write_beside made in name's place, on disk too."""
    os.rename(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    os.fsync(dir_fd)


def replace_file(dir_fd, name, data, uid, gid, mode, point=None):
    """Replace name in the folder dir_fd with data, owner and mode in one
    rename. The new file is created next to the old one under a name of its
    own, synced, and renamed over it; nothing at either name is followed,
    and the new file is removed on any failure before the rename."""
    tmp = write_beside(dir_fd, name, data, uid, gid, mode)
    try:
        if point:
            test_point(point)
        rename_beside(dir_fd, tmp, name)
    finally:
        remove_beside(dir_fd, tmp)


def open_dir(path):
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)


def replace_host_file(path, data, uid, gid, mode, point=None):
    parent, name = os.path.split(host(path))
    dir_fd = open_dir(parent)
    try:
        replace_file(dir_fd, name, data, uid, gid, mode, point)
    finally:
        os.close(dir_fd)


def write_record(folder, name, doc):
    """A 0600 JSON record in a backup folder, written in one rename."""
    test_point("write-" + name)
    data = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()
    dir_fd = open_dir(folder)
    try:
        replace_file(dir_fd, name, data, os.geteuid(), os.getegid(), 0o600)
    finally:
        os.close(dir_fd)


def folder_chain_problems(path):
    """Why someone other than root could replace a folder from the host
    root down to path, or anything in it: each must be a folder, not a
    link, that root owns and that neither its group nor others can write.
    A folder is judged by its name first, so that no other account can put
    something else there, and then from inside, by its entry ".", as its
    user finds it."""
    problems = []
    parts = [p for p in path.strip("/").split("/") if p]
    for i in range(len(parts) + 1):
        shown = "/" + "/".join(parts[:i])
        try:
            st = inside = os.lstat(host(shown))
            if stat.S_ISDIR(st.st_mode):
                inside = os.stat(os.path.join(host(shown), "."))
        except OSError as exc:
            problems.append(f"{shown}: {exc.strerror}")
            break
        if not stat.S_ISDIR(st.st_mode):
            problems.append(f"{shown} is not a folder")
            break
        for look in (st, inside):
            if look.st_uid != root_uid():
                problems.append(f"the folder {shown} does not belong to root")
            if stat.S_IMODE(look.st_mode) & 0o022:
                problems.append(f"the folder {shown} is writable by its group or others ({mode_text(look)})")
    return list(dict.fromkeys(problems))


def leftover_temp_files(dir_fd, folder):
    """([temporary files a stopped upgrade left in a folder], [folders there
    named like one]). An upgrade writes only files, so a folder with such a
    name is someone else's."""
    try:
        names = os.listdir(dir_fd)
    except OSError:
        return [], []
    files, folders = [], []
    for name in sorted(names):
        if not (name.startswith(".") and SERVICE.temp_mark in name):
            continue
        try:
            is_folder = stat.S_ISDIR(os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode)
        except FileNotFoundError:
            continue
        (folders if is_folder else files).append(os.path.join(folder, name))
    return files, folders


def remove_temp_files(dir_fd, names):
    """Remove the temporary files named; (removed, folders left in place).
    A name that is a folder by now is left: no upgrade made it."""
    removed, kept = [], []
    for path in names:
        name = os.path.basename(path)
        if not (name.startswith(".") and SERVICE.temp_mark in name):
            continue
        try:
            st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if stat.S_ISDIR(st.st_mode):
            kept.append(path)
            continue
        os.unlink(name, dir_fd=dir_fd)
        removed.append(path)
    if removed:
        os.fsync(dir_fd)
    return removed, kept


# Commands.

def kill_group(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        pass
    try:
        proc.communicate(timeout=5)
    except Exception:  # noqa: BLE001 - reaping only
        pass


def read_output(proc, timeout):
    """(stdout, stderr) of proc, once it has ended. A service that answers
    without end must not take the host's memory, so more than OUTPUT_MAX_BYTES
    is refused."""
    deadline = time.monotonic() + timeout
    found = {proc.stdout: bytearray(), proc.stderr: bytearray()}
    with selectors.DefaultSelector() as pipes:
        for pipe in found:
            pipes.register(pipe, selectors.EVENT_READ)
        while pipes.get_map():
            left = deadline - time.monotonic()
            if left <= 0:
                raise subprocess.TimeoutExpired(proc.args, timeout)
            for key, _ in pipes.select(left):
                data = os.read(key.fd, 1 << 16)
                found[key.fileobj] += data
                if not data:
                    pipes.unregister(key.fileobj)
            if sum(len(data) for data in found.values()) > OUTPUT_MAX_BYTES:
                raise Refusal(f"{os.path.basename(proc.args[0])} printed more than {OUTPUT_MAX_BYTES} bytes")
    proc.wait(timeout=max(0, deadline - time.monotonic()))
    for pipe in found:
        pipe.close()
    return bytes(found[proc.stdout]), bytes(found[proc.stderr])


def run(args, timeout=60, env=None, cwd=None, account=None, umask=-1):
    """Run a command with no input and a fixed environment, in a process
    group of its own, and kill the whole group if it outlives the timeout or
    prints too much. account: (uid, gid) to run it as, with no other groups.
    umask: the child's, when not -1."""
    as_account = {} if account is None else {"user": account[0], "group": account[1], "extra_groups": []}
    try:
        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dict(env or CHILD_ENV),
                                cwd=cwd or "/", start_new_session=True, close_fds=True, umask=umask, **as_account)
    except OSError as exc:
        raise Refusal(f"cannot run {args[0]}: {exc.strerror}") from None
    try:
        out, err = read_output(proc, timeout)
    except subprocess.TimeoutExpired:
        kill_group(proc)
        raise Refusal(f"{' '.join(os.path.basename(a) if i == 0 else a for i, a in enumerate(args[:3]))} "
                      f"did not finish within {timeout} s") from None
    except BaseException:
        kill_group(proc)
        raise
    return subprocess.CompletedProcess(args, proc.returncode, out, err)


def systemctl(*args, check=True):
    proc = run([program("SYSTEMCTL", SYSTEMCTL), *args], timeout=120)
    if check and proc.returncode != 0:
        raise Refusal(f"systemctl {' '.join(args)} failed: {proc.stderr.decode(errors='replace').strip()[:300]}")
    return proc.stdout.decode(errors="replace")


def restart_service():
    """Restart the service. A restart, never a start: start does nothing to a
    unit that something else started, and such a process may have read the
    files before they were written. systemd refuses to start a unit that
    started too often within its start limit, as a build that ends at each
    start soon does, and how often that is depends on the unit's settings. So
    systemd forgets the earlier starts first."""
    systemctl("reset-failed", SERVICE.name, check=False)
    systemctl("restart", SERVICE.name)


def unit_active(name):
    out = systemctl("is-active", name, check=False).split()
    return out[0] if out else "unknown"


def unit_properties(*names):
    """{property: value} of the service's unit, as systemd has it loaded."""
    out = systemctl("show", f"{SERVICE.name}.service", *(word for name in names for word in ("-p", name)))
    found = {}
    for line in out.splitlines():
        name, equals, value = line.partition("=")
        if equals:
            found[name] = value
    return found


def drop_in_setting_problems():
    """Why systemd would not start the service with exactly the runtime
    folder the drop-in asks for: another drop-in or the unit itself may set
    the same names."""
    found = unit_properties(*(name for name, _ in SERVICE.drop_in_settings))
    wrong = [f"{name}={found.get(name, '?')}" for name, value in SERVICE.drop_in_settings if found.get(name) != value]
    if wrong:
        want = ", ".join(f"{name}={value}" for name, value in SERVICE.drop_in_settings)
        return [f"systemd has {', '.join(wrong)} for {SERVICE.name}.service, not {want}: find what else sets it with "
                f"`systemctl cat {SERVICE.name}.service`"]
    return []


def unit_problems():
    """Why apply cannot give the service its runtime folder through the
    drop-in: the unit on disk is not the one systemd has loaded (apply's
    daemon-reload would load whatever else changed there), or something else
    sets a runtime folder already."""
    if not SERVICE.drop_in:
        return []
    found = unit_properties("NeedDaemonReload", "RuntimeDirectory")
    if found.get("NeedDaemonReload") != "no":
        return [f"{SERVICE.name}.service or a drop-in of it changed on disk after systemd loaded it: look at it with "
                f"`systemctl cat {SERVICE.name}.service`, then run systemctl daemon-reload"]
    if os.path.lexists(host(SERVICE.drop_in)):
        # A build that keeps the record may have run with this unit.
        more = (f", take it out, run systemctl daemon-reload, and reboot the host, since a stop of {SERVICE.label} may "
                f"have removed {SERVICE.runtime_dir}, and the record of a failed sync with it") \
            if record_goes_with_service() else ""
        return [problem + more for problem in drop_in_setting_problems()]
    if found.get("RuntimeDirectory") != "":
        return [f"{SERVICE.name}.service already has RuntimeDirectory={found.get('RuntimeDirectory', '?')} without "
                f"{SERVICE.drop_in}: take it out of the unit or the drop-in that sets it (`systemctl cat "
                f"{SERVICE.name}.service`), then run systemctl daemon-reload"]
    return []


def record_goes_with_service():
    """What systemd has for RuntimeDirectoryPreserve when it removes the
    service's runtime folder, and the record there, with the service, or
    None."""
    found = unit_properties("RuntimeDirectory", "RuntimeDirectoryPreserve")
    if found.get("RuntimeDirectory") == "" or found.get("RuntimeDirectoryPreserve") == "yes":
        return None
    return found.get("RuntimeDirectoryPreserve", "?")


def lost_record_problems():
    """Why a rollback must not stop ARS yet: systemd would remove its runtime
    folder with it, and there the record of a sync that fails as late as that
    stop. The rollback itself notices that the record went away, but when a
    SIGKILL ends it during the stop, nothing would tell the next run.

    Taking the setting out does not bring back a record that an earlier stop
    took with it, and ARS leaves no marker (left_marker) of a sync that it was
    killed in, so only a reboot makes sure."""
    preserve = record_goes_with_service() if SERVICE.runtime_dir else None
    if preserve is None:
        return []
    return [f"systemd has RuntimeDirectoryPreserve={preserve} for {SERVICE.name}.service, so it would remove "
            f"{SERVICE.runtime_dir}, and the record of a failed sync with it, when the rollback stops {SERVICE.label}: "
            f"find what sets that with `systemctl cat {SERVICE.name}.service`, take it out, run systemctl "
            f"daemon-reload, reboot the host, since a stop of {SERVICE.label} may have removed such a record already, "
            "and roll back again"]


def load_drop_in():
    """Have systemd read the drop-in just written, and require the settings
    it asks for to be the ones in effect."""
    systemctl("daemon-reload")
    problems = drop_in_setting_problems()
    if problems:
        raise Refusal("; ".join(problems))


def exec_start_problems():
    """Why the unit does not start the binary this upgrade replaces with the
    config it reads: exactly one ExecStart, whose program (systemd's path=,
    what it runs) is the binary and whose argv is the binary and -config
    <path> (or --config, or either with =). systemctl show prints each
    command as { path=<program> ; argv[]=<words> ; ... }; with systemd's @
    prefix argv[0] is only the name the program is given, so argv alone does
    not say what runs."""
    out = systemctl("show", f"{SERVICE.name}.service", "-p", "ExecStart")
    lines = [line[len("ExecStart="):] for line in out.splitlines() if line.startswith("ExecStart=")]
    commands = [line for line in lines if line.strip()]
    if len(commands) != 1:
        return [f"{SERVICE.name}.service has {len(commands)} ExecStart commands, not one"]
    text = commands[0]
    path, argv = "?", []
    if text.startswith("{ path="):
        path_end = text.find(" ; ")
        if path_end > 0:
            path = text[len("{ path="):path_end]
            rest = text[path_end + len(" ; "):]
            if rest.startswith("argv[]="):
                argv_end = rest.find(" ;")
                if argv_end > 0:
                    argv = rest[len("argv[]="):argv_end].split()
    allowed = [[SERVICE.binary, flag, SERVICE.config] for flag in ("-config", "--config")] + \
        [[SERVICE.binary, f"{flag}={SERVICE.config}"] for flag in ("-config", "--config")]
    if path != SERVICE.binary or argv not in allowed:
        return [f"{SERVICE.name}.service does not start {SERVICE.binary} with -config {SERVICE.config} (its ExecStart runs {path} "
                f"as {' '.join(argv) or '?'})"]
    return []


def main_pid():
    """The unit's main process ID, or None (systemd shows MainPID=0 for a
    unit without one)."""
    out = systemctl("show", f"{SERVICE.name}.service", "-p", "MainPID")
    for line in out.splitlines():
        if line.startswith("MainPID="):
            value = line[len("MainPID="):].strip()
            if value.isascii() and value.isdigit() and int(value) > 0:
                return int(value)
    return None


class ProcessGone(Exception):
    """The process whose view of the files was to be read is gone."""


def stat_as_seen(pid, path):
    """os.lstat of path as the process pid sees it: from its own root folder
    and through its own mounts (/proc/<pid>/root), one name at a time and
    without following a symbolic link, since a link there would be read
    against this process's root folder, not the service's."""
    root = f"{program('PROC', PROC)}/{pid}/root"
    try:
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError as exc:
        raise ProcessGone(f"cannot open {root}: {exc.strerror}") from None
    try:
        # A test host root is named by its real path: links above it are
        # the test machine's (/var on macOS), not the service's.
        names = [name for name in (os.path.realpath(HOST_ROOT).rstrip("/") + path).split("/") if name]
        for i, name in enumerate(names):
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISLNK(st.st_mode):
                raise Failed(f"/{'/'.join(names[:i + 1])} is a symbolic link there")
            if i == len(names) - 1:
                return st
            next_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = next_fd
    finally:
        os.close(fd)
    raise Failed(f"{path} is not a file path")


def view_problems(written=None, writer="the upgrade wrote", running_only=False):
    """Why the service's running process may read another binary or config than the
    host has at their paths. The ExecStart rule pins the command line only:
    a unit's own root folder or mounts (RootDirectory=, RootImage=,
    BindPaths=, TemporaryFileSystem= and the like) can put another file
    under the same name for that service alone, and then it keeps running
    what the upgrade replaced. So each path, as the main process sees it,
    must be the very file the host has there: the same device and inode.
    written maps a path to the bytes the upgrade wrote: the host's file must
    still hold them once the unit has restarted, since a command that runs
    at the unit's start could have changed it. Each path is tried three
    times, a restart by systemd in between taken into account. running_only
    (a rollback): a unit that shows no main process, or whose process is
    gone, on every try is not compared, since whether it runs and answers
    is the health check's to judge; another file seen on an earlier try is
    still named, and the bytes are still compared."""
    problems = []
    for path in (SERVICE.binary, SERVICE.config):
        problem = None
        for attempt in range(3):
            if attempt:
                time.sleep(0.2)
            try:
                pid = main_pid()
                if pid is None:
                    if not running_only:
                        problem = f"{SERVICE.name}.service has no main process, so the files it reads cannot be compared"
                    continue
                seen = stat_as_seen(pid, path)
                mine = os.stat(host(path), follow_symlinks=False)
            except ProcessGone as exc:
                if not running_only:
                    problem = f"cannot see {path} as {SERVICE.name} sees it: {exc}"
                continue
            except (OSError, Failed, Refusal) as exc:
                problem = f"cannot see {path} as {SERVICE.name} sees it: {exc}"
                continue
            if (seen.st_dev, seen.st_ino) == (mine.st_dev, mine.st_ino):
                problem = None
                break
            problem = (f"{SERVICE.name} sees another file at {path} than the host has there: its unit gives it a root folder "
                       f"or mounts of its own, so the upgrade cannot change what it runs or reads")
        if problem is None and written is not None and path in written:
            try:
                now, _ = read_regular_file(host(path), limit_of(path), shown=path)
            except (Refusal, OSError) as exc:
                now, problem = None, str(exc)
            if now is not None and now != written[path]:
                problem = (f"{path} no longer holds what {writer} after {SERVICE.name} restarted: something that runs when "
                           f"the unit starts changed it")
        if problem is not None:
            problems.append(problem)
    return problems


# Health: a service's /health at the address its config names, and the trust
# model an EGS serves.

@dataclasses.dataclass(frozen=True)
class Caller:
    """Who asks a service: the certificate and key it shows, the CA that must
    have issued the service's certificate, and the name that certificate must
    hold; "" for the address asked."""
    ca: str
    cert: str
    key: str
    server_name: str = ""


def operator_caller():
    """The operator, as the healthcheck runbook's step 4 asks AGS and ES."""
    data, _ = read_regular_file(host(HEALTHCHECK_ENV), shown=HEALTHCHECK_ENV)
    env = {}
    for line in data.decode(errors="replace").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, _, value = line.partition("=")
            env[key.strip()] = value.strip().strip("\"'")
    for key in ("CA_CERT", "OPERATOR_CERT", "OPERATOR_KEY"):
        if not env.get(key):
            raise Refusal(f"healthcheck.env has no {key}")
    return Caller(env["CA_CERT"], env["OPERATOR_CERT"], env["OPERATOR_KEY"])


def es_caller():
    """ES, as es.json has it ask the service this run upgrades."""
    dependencies = read_json_object(ES_CONFIG).get("dependencies")
    settings = dependencies.get(SERVICE.dependency) if isinstance(dependencies, dict) else None
    where = f"es.json's dependencies.{SERVICE.dependency}"
    if not isinstance(settings, dict):
        raise Refusal(f"es.json has no dependencies.{SERVICE.dependency}, which says how ES asks {SERVICE.label}")
    values = []
    for key in ("root_ca_file", "client_cert_file", "client_key_file"):
        value = settings.get(key)
        if not isinstance(value, str) or not value.startswith("/"):
            raise Refusal(f"{where} has no {key} with an absolute path")
        values.append(value)
    name = settings.get("server_name")
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?", name):
        raise Refusal(f"{where} has no server_name that is a host name")
    return Caller(*values, server_name=name)


def service_caller():
    """Who asks the service this run upgrades."""
    return es_caller() if SERVICE.dependency else operator_caller()


def caller_file_problems():
    """Problems of the files that name the certificates root asks a service with:
    another account must not be able to change them."""
    problems = []
    for path in (HEALTHCHECK_ENV, ES_CONFIG) if SERVICE.dependency else (HEALTHCHECK_ENV,):
        try:
            _, st = read_regular_file(host(path), shown=path)
        except Refusal as exc:
            problems.append(str(exc))
            continue
        if st.st_uid != root_uid() or stat.S_IMODE(st.st_mode) & 0o022 or st.st_nlink != 1:
            problems.append(f"{path} is not a file root owns with one link that neither its group nor others can write")
    return problems


def read_json_object(path):
    data, _ = read_regular_file(host(path), shown=path)
    try:
        doc = json.loads(data)
    except (ValueError, RecursionError) as exc:
        raise Refusal(f"{path} is not JSON: {exc}") from None
    if not isinstance(doc, dict):
        raise Refusal(f"{path} is not a JSON object")
    return doc


def service_address(doc, config_name):
    http = doc.get("http") if isinstance(doc.get("http"), dict) else {}
    address, port = http.get("bind_address"), http.get("port")
    if not isinstance(address, str) or not address or ":" in address or not isinstance(port, int) \
            or isinstance(port, bool) or not 0 < port < 65536:
        raise Refusal(f"{config_name} has no http.bind_address (an address without a port) and http.port")
    return address, port


def https_get(caller, address, port, path):
    """(HTTP status, body) of a GET as the caller, or (None, the error)."""
    named = ["--connect-to", f"{caller.server_name}:{port}:{address}:{port}"] if caller.server_name else []
    # -q first: root's ~/.curlrc is not read.
    argv = [program("CURL", CURL), "-q", "--noproxy", "*", "--proto", "=https", "-sS", "-m", "10",
            "-w", "\n%{http_code}", "--cacert", caller.ca, "--cert", caller.cert, "--key", caller.key, *named,
            f"https://{caller.server_name or address}:{port}{path}"]
    try:
        proc = run(argv, timeout=15)
    except Refusal as exc:
        return None, str(exc)
    if proc.returncode != 0:
        return None, proc.stderr.decode(errors="replace").strip()[:200]
    body, _, code = proc.stdout.decode(errors="replace").rpartition("\n")
    return code.strip(), body


def health(caller, doc, config_name):
    """The service's answer to /health: "ready", what it answered instead (the
    HTTP status, or a 200 that is not ready), or "error: " and why there is no
    answer that can be read. The services
    answer /health with 200 also while they are not ready (handleHealth in
    each one's api/server.go), so a 200 alone is not enough: ready is HTTP
    200 with "status": "healthy" and "ready": true, the rule ES applies to a
    dependency's /health itself (checkReady in es/admission/service.go)."""
    address, port = service_address(doc, config_name)
    url = f"https://{address}:{port}/health"
    code, body = https_get(caller, address, port, "/health")
    if code is None:
        return url, "error: " + body
    if code != "200":
        return url, code
    try:
        answer = json.loads(body)
        text = json.dumps(answer, sort_keys=True, separators=(",", ":"))[:400]
    except ValueError:
        answer = None
    except RecursionError:
        return url, "error: the answer cannot be read, it is nested too deeply"
    if not isinstance(answer, dict):
        return url, "200, not ready: the answer is not a JSON object"
    if answer.get("status") == "healthy" and answer.get("ready") is True:
        return url, "ready"
    return url, "200, not ready: " + text


def up(doc):
    """Whether the service is active and answers /health as ready, and what was
    seen."""
    state = unit_active(SERVICE.name)
    url, answer = health(service_caller(), doc, SERVICE.config_name)
    return state == "active" and answer == "ready", {"unit": state, "health": {url: answer}}


def dependents():
    """{name: {"ready", "unit", "health"}} of the services that ask this
    one, each asked by the operator at the address its own config names. One
    whose config or answer cannot be read is not ready, and health says
    why."""
    seen = {}
    for name in SERVICE.dependents:
        config = f"{CONFIG_DIR}/{name}.json"
        state = unit_active(name)
        try:
            url, answer = health(operator_caller(), read_json_object(config), f"{name}.json")
        except (Refusal, OSError) as exc:
            url, answer = config, f"error: {exc}"
        seen[name] = {"ready": state == "active" and answer == "ready", "unit": state, "health": {url: answer}}
    return seen


def cannot_be_asked(name, state):
    """What is wrong when a dependent runs and its answer cannot be read, or
    None: this upgrade cannot tell whether such a one is ready."""
    for url, answer in state["health"].items():
        if state["unit"] == "active" and answer.startswith("error: "):
            return (f"{LABELS[name]} runs, but whether it is ready cannot be read ({url}: "
                    f"{answer.removeprefix('error: ')})")
    return None


def unasked_problems(seen):
    """The dependents of which check and apply cannot tell whether they are
    ready. One that is not is not required after the restart, so apply could
    leave a ready one down and not say so."""
    found = [(name, cannot_be_asked(name, state)) for name, state in seen.items()]
    return [f"{problem}, so this upgrade could leave it down without saying so: mend that, or, if it has only just "
            f"started, run this again in a minute, or stop it first with `systemctl stop {name}`"
            for name, problem in found if problem]


def ready_dependents(seen):
    return [name for name, state in seen.items() if state["ready"]]


def say_what_was_down(seen, before):
    """After a run that succeeded: name each dependent that is not ready, or
    of which that cannot be read. The run did not require it. One whose unit
    ran before and is not active now is named so, with its state."""
    ran = running_dependents(before.get("dependents", {}))
    for name, state in seen.get("dependents", {}).items():
        if state["ready"]:
            continue
        problem = cannot_be_asked(name, state)
        if problem:
            say(problem, sys.stderr)
            continue
        if name in ran and state["unit"] != "active":
            say(f"{LABELS[name]} ran before and does not run now ({state['unit']})", sys.stderr)
        else:
            say(f"{LABELS[name]} is not ready. It was not ready before either, so this run did not wait for it",
                sys.stderr)


def start_dependent(name):
    """Start a service that systemd left down, and forget how often it
    started: an ES that ends at each start while ARS or EGS is away can reach
    systemd's start limit, and a restart of ARS or EGS then does not start it
    again. The wait sees whether it came up."""
    systemctl("reset-failed", name, check=False)
    systemctl("--no-block", "start", name, check=False)


def is_down(state):
    return state["unit"] in ("inactive", "failed")


def running_dependents(seen):
    return [name for name, state in seen.items() if not is_down(state)]


def wait_until_up(doc, needed, ran=()):
    """Wait until the service is ready, each dependent in needed is too, and
    each in ran at least runs: (whether that is so, what was seen, why not).
    Such a dependent that is down once the service is ready is started, once."""
    deadline = time.monotonic() + wait_seconds(HEALTH_WAIT_SECONDS)
    started = []
    while True:
        check_stop()
        ok, seen = up(doc)
        missing = [] if ok else [f"{SERVICE.label} does not run and answer /health as ready after the restart"]
        if ok and SERVICE.dependents:
            seen["dependents"] = dependents()
            for name, state in seen["dependents"].items():
                if name in needed and not state["ready"]:
                    missing.append(cannot_be_asked(name, state) or f"{LABELS[name]} was ready before and is not now")
                elif name in ran and is_down(state):
                    missing.append(f"{LABELS[name]} ran before and does not now")
                else:
                    continue
                if is_down(state) and name not in started:
                    start_dependent(name)
                    started.append(name)
        if started:
            seen["started"] = started
        if not missing or time.monotonic() >= deadline:
            return not missing, seen, "; ".join(missing)
        time.sleep(1)


TRUST_LISTS = (("signer_policy", "allowed_signers"), ("signer_policy", "revoked_signers"),
               ("artifact_policy", "revoked_artifacts"))


def trust_lists(trust):
    """{list name: its entries, trimmed and sorted} of a runtime_trust
    object. A list that is missing or null is empty, as EGS reads it."""
    return {name: sorted(entry.strip() for entry in ((trust or {}).get(policy) or {}).get(name) or [])
            for policy, name in TRUST_LISTS}


def trust_model_seen(doc):
    """What the running EGS answers on the v2 trust-model route, which ES
    reads for every admission and an EGS built before it does not have: a
    trust model for the nonce of this request, with the sequence and the
    lists of egs.json, under its signer's key ID. Raises Refusal for anything
    else. ES verifies the signature; this upgrade does not."""
    nonce = secrets.token_urlsafe(TRUST_MODEL_NONCE_BYTES)
    code, body = https_get(service_caller(), *service_address(doc, SERVICE.config_name),
                           f"{TRUST_MODEL_PATH}?{TRUST_MODEL_NONCE_PARAMETER}={nonce}")
    if code != "200":
        raise Refusal(f"{SERVICE.label} does not give ES the trust model of {TRUST_MODEL_PATH} ({code or body})")
    try:
        answer = json.loads(body)
        model = answer["trust_model"]
        seen = {"format": model["format"], "nonce": model["nonce"], "sequence": model["sequence"],
                "key_id": answer["key_id"], **trust_lists(model["runtime_trust"])}
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise Refusal(f"{SERVICE.label} answers {TRUST_MODEL_PATH} with something that is not a trust model "
                      f"({type(exc).__name__}: {exc})") from None
    want = {"format": TRUST_MODEL_FORMAT, "nonce": nonce, "sequence": doc["publication"]["update_revision"],
            "key_id": doc["signer"]["key_id"].strip(), **trust_lists(doc.get("runtime_trust"))}
    wrong = [name for name in want if seen[name] != want[name]]
    if wrong:
        raise Refusal(f"{SERVICE.label} answers {TRUST_MODEL_PATH} with another {', '.join(wrong)} than "
                      f"{SERVICE.config_name} and the request have")
    return {name: seen[name] for name in ("format", "sequence", "key_id")}


# Go build info, read from the binary without running it: the go build info
# block below.

def valid_commit(commit):
    return isinstance(commit, str) and len(commit) == 40 and set(commit) <= HEX


# The payload.

def owned_by_root(st):
    return st.st_uid == root_uid() and st.st_gid == root_gid()


def parent_chain_problems(path):
    """Why someone other than root could replace a folder above path: each
    folder from / down to path's parent must belong to root and be writable
    by neither its group nor others, unless it has the sticky bit (as /tmp
    has)."""
    problems = []
    parts = [p for p in os.path.realpath(path).strip("/").split("/") if p]
    for i in range(len(parts)):
        shown = "/" + "/".join(parts[:i])
        try:
            st = os.lstat(shown)
        except OSError as exc:
            problems.append(f"{shown}: {exc.strerror}")
            break
        mode = stat.S_IMODE(st.st_mode)
        if st.st_uid not in (0, root_uid()):
            problems.append(f"the folder {shown} does not belong to root")
        if mode & 0o022 and not mode & stat.S_ISVTX:
            problems.append(f"the folder {shown} is writable by its group or others ({mode:04o}) without the sticky bit")
    return problems


def load_payload(payload_dir, commit):
    """Read and verify a build's payload once. Returns (provenance, {name:
    bytes}): the bytes that are checked are the bytes that are installed.

    The folder and its files must be root:root and not writable by group or
    others, in folders only root can change, so no other account can change
    them after the check. Every file's SHA-256 must match provenance.json,
    which must name the commit and the supported Go, and the binary apply
    installs must name the commit and its own package in its own Go build
    info, as a clean build."""
    if not valid_commit(commit):
        raise Refusal("the commit must be a full lower-case 40-character SHA-1")
    if not os.path.isabs(payload_dir) or os.path.realpath(payload_dir) != os.path.normpath(payload_dir):
        raise Refusal(f"the payload folder {payload_dir} must be an absolute path without symbolic links")
    problems = parent_chain_problems(payload_dir)
    if problems:
        raise Refusal("someone other than root can replace the payload folder: " + "; ".join(problems))
    try:
        dir_fd = open_dir(payload_dir)
    except OSError as exc:
        raise Refusal(f"cannot open the payload folder {payload_dir}: {exc.strerror}") from None
    try:
        st = os.fstat(dir_fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_mode & 0o022 or not owned_by_root(st):
            raise Refusal("the payload folder must be a folder that root owns (root:root) and group and others "
                          "cannot write")
        names = sorted(os.listdir(dir_fd))
        expected = sorted([PROVENANCE] + [name for name, _, _ in SERVICE.payload])
        if names != expected:
            raise Refusal(f"the payload folder holds {names}, not exactly {expected}")
        blobs = {}
        for name in [PROVENANCE] + [name for name, _, _ in SERVICE.payload]:
            blob, fst = read_regular_file(name, BINARY_MAX_BYTES, dir_fd=dir_fd, shown=os.path.join(payload_dir, name))
            if fst.st_mode & 0o022 or not owned_by_root(fst) or fst.st_nlink != 1:
                raise Refusal(f"the payload file {name} must be root:root with one link and not writable by group "
                              "or others")
            blobs[name] = blob
    finally:
        os.close(dir_fd)
    prov = parse_strict(blobs.pop(PROVENANCE), "provenance.json")
    if sorted(prov) != sorted(("schema", "commit", "go_version", "vcs_modified", "sha256", "built_at")) \
            or prov["schema"] != SERVICE.payload_schema:
        raise Refusal("provenance.json is not one of this upgrade's builds")
    if prov["commit"] != commit:
        raise Refusal(f"the payload was built from {prov['commit']!r}, not the named commit {commit!r}")
    if prov["go_version"] != SUPPORTED_GO_VERSION or prov["vcs_modified"] is not False:
        raise Refusal(f"the payload was not built with {SUPPORTED_GO_VERSION} from a clean checkout")
    sums = prov["sha256"]
    if not isinstance(sums, dict) or sorted(sums) != sorted(name for name, _, _ in SERVICE.payload):
        raise Refusal("provenance.json does not list the SHA-256 of exactly the payload's files")
    for name, package, installed in SERVICE.payload:
        if sha256_hex(blobs[name]) != sums[name]:
            raise Refusal(f"the payload file {name} does not match its provenance")
        if not installed:
            continue
        stamp = build_stamp(blobs[name], f"the payload file {name}")
        want = "execution-substrate/" + package[2:]
        if stamp != {"go_version": SUPPORTED_GO_VERSION, "main": want, "revision": commit, "modified": "false"}:
            raise Refusal(f"the payload file {name} is not, by its own Go build info, a clean {SUPPORTED_GO_VERSION} "
                          f"build of {want} at {commit}: Go {stamp['go_version']!r}, package {stamp['main']!r}, "
                          f"vcs.revision {stamp['revision']!r}, vcs.modified {stamp['modified']!r}")
        problem = build_settings_problem(blobs[name], f"the payload file {name}")
        if problem:
            raise Refusal(problem)
    return prov, blobs


# The config.

def migrate_config(doc):
    """(new doc, [changes]): the config as a build of the named commit needs
    it; the doc itself when it needs no change. Nothing else changes, and the
    key order is kept."""
    changes = []
    if SERVICE.allowlist:
        doc, more = migrate_allowlist(doc)
        changes += more
    if SERVICE.runtime_dir:
        doc, more = add_runtime_dir(doc)
        changes += more
    return doc, changes


def add_runtime_dir(doc):
    """(new doc, [changes]): the config with storage.runtime_dir, the folder
    the drop-in makes systemd create."""
    storage = doc.get("storage")
    if not isinstance(storage, dict):
        raise Refusal(f"{SERVICE.config_name} has no storage object")
    # Go would read a key of another letter case as this field.
    present = [key for key in storage if key.lower() == "runtime_dir"]
    if not present:
        return dict(doc, storage=dict(storage, runtime_dir=SERVICE.runtime_dir)), \
            [f"storage.runtime_dir: {SERVICE.runtime_dir!r} is added"]
    if present != ["runtime_dir"] or storage["runtime_dir"] != SERVICE.runtime_dir:
        raise Refusal(f"{SERVICE.config_name} has storage.{present[0]} {storage[present[0]]!r}, and this upgrade sets "
                      f"storage.runtime_dir to {SERVICE.runtime_dir!r} only: take it out of {SERVICE.config_name} by "
                      "hand, or set it to that")
    return doc, []


def migrate_allowlist(doc):
    """(new doc, [changes]): the config with each allowlist entry this upgrade
    moves replaced by its target, once; the doc itself when nothing moves."""
    auth = doc.get("authorization")
    prefixes = auth.get("allowed_spiffe_path_prefixes") if isinstance(auth, dict) else None
    if not isinstance(prefixes, list) or not all(isinstance(p, str) for p in prefixes):
        raise Refusal(f"{SERVICE.config_name} has no authorization.allowed_spiffe_path_prefixes list of strings")
    # An entry is dropped when an earlier entry already holds its value and a
    # move made one of the two; the first stays. Repeats that no move takes
    # part in stay as they are: the service accepts them, and they are not this
    # upgrade's to change.
    moved, by_move, changes = [], [], []
    for prefix in prefixes:
        target = ALLOWLIST_MOVES.get(prefix, prefix)
        if target != prefix:
            changes.append(f"authorization.allowed_spiffe_path_prefixes: {prefix!r} becomes {target!r}")
        if target in moved and (target != prefix or any(by_move[i] for i, kept in enumerate(moved) if kept == target)):
            changes.append(f"authorization.allowed_spiffe_path_prefixes: the second {target!r} is dropped")
            continue
        moved.append(target)
        by_move.append(target != prefix)
    if not changes:
        return doc, []
    new_auth = {key: (moved if key == "allowed_spiffe_path_prefixes" else value) for key, value in auth.items()}
    return {key: (new_auth if key == "authorization" else value) for key, value in doc.items()}, changes


def user_id(name):
    """An account's uid. Under a test host root, the uid a test names for it
    (SERVICE_UPGRADE_TEST_UID_<NAME>), or None, where the user running the tests
    stands in for every account."""
    if test_mode():
        value = test_env("UID_" + name.upper())
        return int(value) if value else None
    try:
        return pwd.getpwnam(name).pw_uid
    except KeyError:
        raise Refusal(f"the account {name} does not exist") from None


def checker_account():
    """(uid, gid) of the service's account, which the payload's config checker
    runs as (no code of the payload, which an unprivileged account builds,
    runs as root), or None under a test host root that names no uid for it."""
    uid = user_id(SERVICE.name)
    if uid is None:
        return None
    if uid == 0:
        raise Refusal(f"the account {SERVICE.name} is root")
    return uid, group_id(SERVICE.name)


def new_check_folder(parent, gid, folders):
    """Make a new root:<service> 0750 folder under parent for one config check,
    noting it in folders before anything else can fail: {folder: a descriptor
    of it that holds a lock on it, by which another run tells it from one
    that a stopped run left, or None}."""
    folder = os.path.join(host(parent), SERVICE.check_prefix + secrets.token_hex(8))
    os.mkdir(folder, 0o700)
    folders[folder] = None
    dir_fd = folders[folder] = open_dir(folder)
    fcntl.flock(dir_fd, fcntl.LOCK_EX)
    if os.geteuid() == 0:
        os.fchown(dir_fd, root_uid(), gid)
    os.fchmod(dir_fd, 0o750)
    return folder


def left_check_folder_problems():
    """The folders of config checks that were not removed: their run was
    stopped, or could not remove them. One holds a copy of the config."""
    problems = []
    for parent in (CHECK_PARENT, CHECKER_PARENT):
        for name in sorted(os.listdir(host(parent))):
            if not name.startswith(SERVICE.check_prefix):
                continue
            path = os.path.join(parent, name)
            try:
                dir_fd = open_dir(host(path))
            except FileNotFoundError:
                continue
            except OSError:
                dir_fd = None
            if dir_fd is not None:
                try:
                    fcntl.flock(dir_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    continue
                finally:
                    os.close(dir_fd)
            problems.append(f"{path} was left by a config check of this upgrade and may hold a copy of "
                            f"{SERVICE.config_name}: remove it with `rm -r {path}`")
    return problems


def checker_config(candidate):
    """The config bytes the checker judges. Under a test host root, an
    absolute path that names no file of its own on this machine is a path of
    the test host, so the checker sees it under HOST_ROOT as the upgrade
    does; on the host the bytes are unchanged."""
    if not test_mode():
        return candidate
    try:
        doc = json.loads(candidate)
    except ValueError:
        return candidate
    changed = [False]

    def mapped(value):
        if isinstance(value, dict):
            return {key: mapped(child) for key, child in value.items()}
        if isinstance(value, list):
            return [mapped(child) for child in value]
        if isinstance(value, str) and value.startswith("/"):
            root = HOST_ROOT.rstrip("/")
            if value != root and not value.startswith(root + "/") and not os.path.lexists(value):
                changed[0] = True
                return host(value)
        return value

    result = mapped(doc)
    return json.dumps(result, indent=2, ensure_ascii=False).encode() + b"\n" if changed[0] else candidate


def config_checks(checker_blob, candidate, live_path):
    """The payload's config checker's verdicts on the config apply would
    write and on the live one: {"candidate": (accepted, text), "live":
    (accepted, text)}. The checker runs as the service's account with no
    other groups, as the service itself will: it reads each config through
    its group, as the service does, and can write nothing here. Each goes
    into a new root:<service> 0750 folder, removed at once: the candidate
    (0640 root:<service>), which may hold the service's private key, under
    /run, a memory file system; the checker (0750 root:<service>) under
    /usr/local/lib/execution-substrate, on the file system the service
    itself runs from, since /run may not allow running programs."""
    account = checker_account()
    gid = group_id(SERVICE.name)
    folders = {}
    try:
        checker = os.path.join(new_check_folder(CHECKER_PARENT, gid, folders), SERVICE.checker)
        write_new_file(checker, checker_blob, 0o750, gid)
        config = os.path.join(new_check_folder(CHECK_PARENT, gid, folders), SERVICE.config_name)
        write_new_file(config, checker_config(candidate), 0o640, gid)
        test_point("config-check-written")
        verdicts = {}
        for key, path in (("candidate", config), ("live", host(live_path))):
            env = None
            if key == "candidate" and SERVICE.runtime_dir:
                # systemd makes the runtime folder through this upgrade's
                # drop-in, so the config apply would write may name it before
                # it is there; the live config is judged as ARS starts. An
                # older checker ignores this and calls only config.Load.
                env = dict(CHILD_ENV, ARS_CONFIG_CHECK_RUNTIME_DIR_MADE="1")
            proc = run([checker, path], timeout=30, account=account, env=env)
            text = (proc.stdout + proc.stderr).decode(errors="replace").strip()
            for folder in folders:
                text = text.replace(folder, "<check folder>")
            verdicts[key] = (proc.returncode == 0, text)
        return verdicts
    finally:
        # One that cannot be removed is named by left_check_folder_problems.
        for folder, dir_fd in folders.items():
            try:
                test_point("config-check-cleanup")
                shutil.rmtree(folder, ignore_errors=True)
            except OSError:
                pass
            if dir_fd is not None:
                os.close(dir_fd)


# ARS's runtime folder.

def account_uid(service):
    """The uid of a service's account; under a test host root that names none
    for it, the user running the tests."""
    uid = user_id(service.name)
    return os.getuid() if uid is None else uid


def open_runtime_dir():
    """A descriptor of ARS's runtime folder, or None when it is not there
    (systemd makes it when a unit with the drop-in starts)."""
    try:
        return open_dir(host(ARS.runtime_dir))
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise Refusal(f"{ARS.runtime_dir} is not a folder this upgrade can use ({exc.strerror}): find out what "
                      "made it, and remove it") from None


def runtime_record():
    """(state, bytes, file) of ARS's record in its runtime folder. "blank": no
    sync is under way and none has failed since the host started. "none": the
    record, or the folder, is not there, or the record is empty, as before a
    build that keeps one first runs. "under way": it names a sync that is.
    "changing": ARS is writing it. "failed": anything else, since ARS stops
    its writes for that too. file tells the file that holds the record from
    any other, and is None for "none".

    ARS overwrites the record in place, so one read can hold the start of a
    sync's name and the end of the failure ARS writes over it, and look like
    the name of another sync. So the record is read twice, and it counts as
    "changing" unless both reads give the same."""
    try:
        dir_fd = open_runtime_dir()
    except Refusal:
        # Not a folder, so not one a build that keeps the record ran with.
        return "none", b"", None
    if dir_fd is None:
        return "none", b"", None
    reads = []
    try:
        for _ in range(2):
            os.stat(RUNTIME_RECORD, dir_fd=dir_fd, follow_symlinks=False)
            data, st = read_regular_file(RUNTIME_RECORD, RUNTIME_RECORD_BYTES, dir_fd=dir_fd,
                                         shown=f"{ARS.runtime_dir}/{RUNTIME_RECORD}")
            reads.append((data, (st.st_dev, st.st_ino)))
    except FileNotFoundError:
        return "none", b"", None
    except Refusal:
        return "failed", b"", "not a record"
    finally:
        os.close(dir_fd)
    data, file = reads[0]
    if not data:
        return "none", data, None
    if reads[1] != reads[0]:
        return "changing", data, file
    if data == b" " * RUNTIME_RECORD_BYTES:
        return "blank", data, file
    if len(data) != RUNTIME_RECORD_BYTES:
        return "failed", data, file
    try:
        doc = json.loads(data)
    except (ValueError, RecursionError):
        return "changing", data, file
    return "under way" if isinstance(doc, dict) and doc.get(SYNC_UNDER_WAY) else "failed", data, file


# The folders marker_folders found at the run's first look, None before it.
MARKERS = {"folders": None}


def marker_folders():
    """The folders ARS leaves a marker of a failed sync in: its storage root
    and its index's folder. A run goes by what ars.json says at its first look:
    whatever stands there later, a rollback still finds the marker."""
    if MARKERS["folders"] is None:
        MARKERS["folders"] = read_marker_folders()
    return MARKERS["folders"]


def read_marker_folders():
    """marker_folders, from ars.json as it is now. None without one, since no
    ARS starts then."""
    if not os.path.lexists(host(ARS.config)):
        return []
    try:
        storage = parse_strict(read_regular_file(host(ARS.config), shown=ARS.config)[0], ARS.config).get("storage")
    except Refusal:
        storage = None
    paths = [storage.get(key) for key in ("root_dir", "index_file")] if isinstance(storage, dict) else [None]
    if not all(isinstance(path, str) and path.startswith("/") and "\0" not in path for path in paths):
        raise Refusal(f"{ARS.config} does not say, as this upgrade reads it, where {ARS.label} keeps its blobs and its "
                      "index (storage.root_dir and storage.index_file, each a full path), so a marker of a failed "
                      "sync there would go unseen: mend that file first")
    root, index = paths
    # ARS cleans both paths the same way, without looking at links.
    return list(dict.fromkeys((os.path.normpath(root), os.path.normpath(os.path.dirname(index)))))


def ars_read_problem(path, st):
    """Why ARS's user may not read path (its stat is st), by the owner, group
    and mode of the file and the search permission of the folders from /
    down to its folder, or None. An access control list that the script sees
    or cannot read there counts as not readable, so the check never errs
    towards letting the mark count."""
    try:
        uid, gid = account_uid(ARS), group_id(ARS.name)
    except Refusal:
        return "ARS's user may not read it"
    if not (sys.platform.startswith("linux") or sys.platform == "darwin"):
        return "ARS's user may not read it"

    def allows(info, owner, group, other):
        mode = stat.S_IMODE(info.st_mode)
        if info.st_uid == uid:
            return bool(mode & owner)
        if info.st_gid == gid:
            return bool(mode & group)
        return bool(mode & other)

    if not allows(st, 0o400, 0o040, 0o004):
        return "ARS's user may not read it"
    judged = [(host(path), st)]
    parts = [part for part in path.strip("/").split("/") if part]
    for i in range(len(parts)):
        shown = "/" + "/".join(parts[:i])
        try:
            folder = os.lstat(host(shown))
        except OSError:
            return "ARS's user may not read it"
        if not stat.S_ISDIR(folder.st_mode) or not allows(folder, 0o100, 0o010, 0o001):
            return "ARS's user may not read it"
        judged.append((host(shown), folder))
    for actual, info in judged:
        if build_acl_problem(actual, info, uid, any_list=True):
            return "ARS's user may not read it"
    return None


def left_behind(path, empty="unknown"):
    """(when, content) of a file that ARS leaves in its storage and names the
    host's boot in. when is "none" without the file, "earlier boot", "this
    boot", or "unknown", and empty for a file without a byte. As in ARS, a file
    counts as unknown when it or the host names no boot, and when an account
    other than root and ARS's own could have written it."""
    return left_behind_reason(path, empty)[:2]


def left_behind_reason(path, empty="unknown", as_ars=False):
    """(when, content, why) of left_behind. As ARS reads it when as_ars is
    set, a file that ARS's user may not read is unknown, with why saying so,
    and a boot_id that is there and not text is unknown, with why saying that
    it is not text; otherwise why is ""."""
    try:
        with open(host(BOOT_ID_PATH), encoding="ascii") as handle:
            boot = handle.read().strip()
    except (OSError, ValueError):
        boot = ""
    try:
        os.lstat(host(path))
        try:
            data, st = read_regular_file(host(path), shown=path)
        except Refusal:
            # ARS may remove the file after the look above; one gone at open
            # is none, like one lstat does not find.
            os.lstat(host(path))
            raise
        if st.st_uid not in (root_uid(), account_uid(ARS)) or stat.S_IMODE(st.st_mode) & 0o022:
            return "unknown", {}, ""
        if as_ars:
            problem = ars_read_problem(path, st)
            if problem:
                return "unknown", {}, problem
        if not data:
            return empty, {}, ""
        content = parse_strict(data, path)
    except (FileNotFoundError, NotADirectoryError):
        return "none", {}, ""
    except (OSError, Refusal):
        return "unknown", {}, ""
    left_in = content.get("boot_id")
    if as_ars and left_in is not None and not isinstance(left_in, str):
        return "unknown", {}, "its boot_id is not text"
    if not (BOOT_ID.fullmatch(boot) and isinstance(left_in, str) and BOOT_ID.fullmatch(left_in)):
        return "unknown", content, ""
    return ("this boot" if left_in == boot else "earlier boot"), content, ""


def left_marker():
    """What is wrong when ARS left a marker of a sync that failed since the
    host started, or None. An ARS that starts after such a sync writes nothing
    and leaves its new record empty: when systemd removed the record with the
    earlier ARS, only the markers tell.

    A marker from an earlier boot says nothing about this one: the next ARS
    that knows markers removes it."""
    for folder in marker_folders():
        path = os.path.join(folder, FAILED_SYNC_MARKER)
        when, _ = left_behind(path)
        if when == "this boot":
            return f"{ARS.label} recorded a failed sync in {path} and must not write again before the host reboots"
        if when == "unknown":
            return (f"{path} is {ARS.label}'s marker of a failed sync and does not tell in which boot of the host that "
                    f"was, so {ARS.label} must not write again before the host reboots and that file is removed after "
                    "it")
    return None


def run_mark():
    """(path, when, content, why) of ARS's run mark, or None without an
    ars.json. As ARS reads the mark, a mark that ARS's user may not read is
    unknown, with why saying so.

    ARS renames a mark into place whole, so only a power cut leaves an empty
    one, and the host has booted since: as in ARS, it counts as none."""
    folders = marker_folders()
    if not folders:
        return None
    path = os.path.join(folders[0], RUN_MARK)
    return (path, *left_behind_reason(path, empty="none", as_ars=True))


def lost_record(mark, state):
    """What is wrong when an ARS that did not end in order left its run mark
    (mark, from run_mark) and its record is gone (state, from runtime_record),
    or None. Only the record knew whether ARS was killed in a sync, and a sync
    that ARS was killed in leaves no marker (left_marker), so one may have
    failed unseen.

    mark must be the older look of the two. ARS writes the mark once its record
    is there, so an ARS that starts between the looks shows no mark yet.

    As in ARS, a mark that names no record, or that ARS may not have written,
    counts whatever the record holds."""
    if mark is None:
        path, when, content, why = None, "none", {}, ""
    else:
        path, when, content, why = mark
    record = f"{ARS.runtime_dir}/{RUNTIME_RECORD}"
    named = content.get(RUN_MARK_RECORD)
    if not isinstance(named, str):
        named = ""
    if when == "none" or named and (when == "earlier boot" or state != "none" and named == record):
        return None
    if when == "unknown" or not named:
        because = f", because {why}" if why else ""
        return (f"{ARS.label} may not have ended in order, and {path}, which it leaves then, does not tell in which "
                f"boot of the host that was or where its record of its syncs is{because}, so a sync may have failed "
                f"unseen, and {ARS.label} must not write again before the host reboots and that file is removed after "
                "it")
    if named != record:
        return (f"{path} says that {ARS.label} keeps its record of its syncs in {named}, not in {record}, so a sync may "
                f"have failed unseen, and {ARS.label} must not write again before storage.runtime_dir in {ARS.config} "
                f"is {ARS.runtime_dir} and the host reboots")
    return (f"{ARS.label} did not end in order ({path} is there), and {record} is gone, so a sync may have failed "
            f"unseen, and {ARS.label} must not write again before the host reboots")


def failed_sync(kept=None):
    """What is wrong when a sync of ARS failed since the host started, or did
    not end, or None: ARS must not write again before the host reboots, and an
    older ARS, which does not read the record, would. A run for another
    service could start that one, through ES, which requires ARS.

    While ARS runs, its record names a sync for as long as that sync takes. So
    a record that names one is read again until it is blank or names another,
    which ARS writes only once the first has succeeded. A sync that ARS was
    killed in, or that hangs, stays there.

    ARS only ever overwrites the record, so a record that goes away, or that
    another file replaces, took what it said with it, and does not say that a
    sync ended well. kept is the file that held the record before ARS was
    stopped: with RuntimeDirectoryPreserve=no systemd removes it with ARS.

    A rollback may have kept ARS stopped (hold_until_reboot) for a record that
    is gone since, ARS may have left markers beside one (left_marker), and an
    ARS that was killed leaves its run mark (lost_record)."""
    deadline = time.monotonic() + wait_seconds(SYNC_WAIT_SECONDS)
    first = None
    while True:
        check_stop()
        mark = run_mark()
        test_point("run-mark-read")
        state, data, file = runtime_record()
        test_point("record-read")
        if state == "failed":
            return (f"{ARS.label} recorded a failed sync in {ARS.runtime_dir}/{RUNTIME_RECORD} and must not write "
                    "again before the host reboots")
        if kept not in (None, file):
            return (f"{ARS.runtime_dir}/{RUNTIME_RECORD} went away or was replaced, so a sync of {ARS.label} may have "
                    f"failed unseen, and {ARS.label} must not write again before the host reboots")
        if state in ("none", "blank") or (state == "under way" and first not in (None, data)):
            if os.path.lexists(host(ARS.hold)):
                return (f"a rollback keeps {ARS.label} stopped ({ARS.hold}), since a sync of it may have failed, and "
                        f"{ARS.label} must not write again before the host reboots")
            return left_marker() or lost_record(mark, state)
        if time.monotonic() >= deadline:
            return (f"{ARS.label} did not end the sync that {ARS.runtime_dir}/{RUNTIME_RECORD} names, so it may have "
                    f"failed, and {ARS.label} must not write again before the host reboots")
        if state == "under way":
            first = data
        kept = file
        test_point("sync-under-way")
        time.sleep(0.01)


def failed_sync_problems():
    try:
        marker_folders()
    except Refusal as exc:
        return [str(exc)]
    found = failed_sync()
    return [found + ": reboot the host first"] if found else []


def runtime_dir_problems(running=False):
    """Why the service's runtime folder is not one systemd made for it:
    before the restart it may be missing, or left by an earlier run; once
    the service runs (running) it must be there with the service's record, and
    the service's storage must hold its run mark. A build without one would
    leave nothing behind when it is killed in a sync and systemd removes the
    record, and no later rollback could tell."""
    if not SERVICE.runtime_dir:
        return []
    try:
        dir_fd = open_runtime_dir()
    except Refusal as exc:
        return [str(exc)]
    if dir_fd is None:
        return [f"{SERVICE.runtime_dir} is not there although {SERVICE.label} runs"] if running else []
    try:
        st = os.fstat(dir_fd)
        if st.st_uid != account_uid(SERVICE) or st.st_gid != group_id(SERVICE.name) or stat.S_IMODE(st.st_mode) != 0o700:
            return [f"{SERVICE.runtime_dir} is not a folder {SERVICE.name}:{SERVICE.name} 0700 (it is uid {st.st_uid}, "
                    f"gid {st.st_gid}, {mode_text(st)}): find out what made it, and remove it"]
        if running and RUNTIME_RECORD not in os.listdir(dir_fd):
            return [f"{SERVICE.runtime_dir} holds no {RUNTIME_RECORD} although {SERVICE.label} runs"]
    finally:
        os.close(dir_fd)
    if running and run_mark()[1] in ("none", "earlier boot"):
        return [f"{SERVICE.label} runs without a run mark ({RUN_MARK} in its storage.root_dir)"]
    return []


# Inspection.

def read_host_file(path, uid, gid, mode, limit):
    """(data, record, problems) of a file that must be uid:gid with mode
    and one link."""
    data, st = read_regular_file(host(path), limit, shown=path)
    record = {"path": path, "sha256": sha256_hex(data), "size": len(data), "uid": st.st_uid, "gid": st.st_gid,
              "mode": mode_text(st)}
    problems = []
    if st.st_uid != uid or st.st_gid != gid or stat.S_IMODE(st.st_mode) != mode or st.st_nlink != 1:
        owner = "root:" + (SERVICE.name if path == SERVICE.config else "root")
        problems.append(f"{path} is not a file {owner} {mode:04o} with one link (it is uid {st.st_uid}, gid "
                        f"{st.st_gid}, {mode_text(st)}, {st.st_nlink} link(s))")
    return data, record, problems


def host_files():
    """((path, uid, gid, mode)) of the files this upgrade writes: the binary,
    the config and, for a service with a runtime folder, the drop-in, the one
    file that may be missing before."""
    files = ((SERVICE.binary, root_uid(), root_gid(), BINARY_MODE),
             (SERVICE.config, root_uid(), group_id(SERVICE.name), CONFIG_MODE))
    if SERVICE.drop_in:
        files += ((SERVICE.drop_in, root_uid(), root_gid(), DROP_IN_MODE),)
    return files


def host_bytes(path):
    """What the host has at path now: its bytes, or None for a drop-in that
    is not there."""
    if path == SERVICE.drop_in and not os.path.lexists(host(path)):
        return None
    data, _ = read_regular_file(host(path), limit_of(path), shown=path)
    return data


def digest_of(data):
    """The SHA-256 of a file's bytes, or None for a file that is not there."""
    return None if data is None else sha256_hex(data)


def inspect(mode, payload_dir, commit):
    """Read everything check and apply look at. Returns (report, state):
    the report holds no private key; state holds the bytes apply works
    from."""
    report = {"schema": SERVICE.schema, "host_root": HOST_ROOT, "mode": mode, "commit": commit, "payload": payload_dir}
    test_point("inspect-reading")
    problems = folder_chain_problems(CONFIG_DIR) + folder_chain_problems(BINARY_DIR) + \
        folder_chain_problems(CHECK_PARENT)
    if SERVICE.drop_in:
        problems += folder_chain_problems(SERVICE.drop_in_dir)
    state = {"data": {}, "files": {}}
    try:
        prov, blobs = load_payload(payload_dir, commit)
        report["payload_sha256"] = prov["sha256"]
        state["blobs"] = blobs
    except Refusal as exc:
        problems.append(str(exc))
        blobs = None
    for path, uid, gid, file_mode in host_files():
        if path == SERVICE.drop_in and not os.path.lexists(host(path)):
            state["data"][path] = None
            state["files"][path] = {"path": path, "sha256": None, "size": None, "uid": uid, "gid": gid,
                                    "mode": f"{file_mode:04o}"}
            continue
        try:
            data, record, more = read_host_file(path, uid, gid, file_mode, limit_of(path))
            state["data"][path], state["files"][path] = data, record
            problems += more
        except Refusal as exc:
            problems.append(str(exc))
    doc = None
    if SERVICE.config in state["data"]:
        try:
            doc = parse_strict(state["data"][SERVICE.config], SERVICE.config)
        except Refusal as exc:
            problems.append(str(exc))
    installed = None
    if SERVICE.binary in state["data"]:
        try:
            installed = build_stamp(state["data"][SERVICE.binary], SERVICE.binary)
            report["installed"] = dict(installed, sha256=state["files"][SERVICE.binary]["sha256"])
            if installed["main"] != SERVICE.package:
                problems.append(f"{SERVICE.binary} is a build of {installed['main']!r}, not of {SERVICE.package}")
            if installed["modified"] != "false":
                problems.append(f"{SERVICE.binary} is a build of a modified checkout of {installed['revision']!r}; "
                                "this upgrade replaces only a clean build")
        except Refusal as exc:
            problems.append(str(exc))
    problems += caller_file_problems()
    drop_in = state["data"].get(SERVICE.drop_in) if SERVICE.drop_in else None
    if drop_in is not None and drop_in != SERVICE.drop_in_data:
        problems.append(f"{SERVICE.drop_in} holds something else than this upgrade writes there: move what it sets to a "
                        "drop-in of another name")
    try:
        problems += exec_start_problems()
        problems += unit_problems()
    except Refusal as exc:
        problems.append(str(exc))
    problems += runtime_dir_problems() + failed_sync_problems()
    # While another apply or rollback holds the lock, its own backup and
    # temporary files are work in progress: they are judged, and their
    # rollback offered, only once it has ended.
    try:
        held = lock_problems()
        problems += held or unfinished_problems()
    except Refusal as exc:
        held = []
        problems.append(str(exc))
    try:
        leftovers = [] if held else find_leftovers()
    except (Refusal, OSError) as exc:
        problems.append(f"cannot look for files a stopped upgrade left: {exc}")
        leftovers = []
    for _, paths, folders in leftovers:
        for path in paths:
            problems.append(f"{path} was left by an upgrade that was stopped while it wrote files; "
                            "`rollback` of that upgrade's backup removes it")
        for path in folders:
            problems.append(f"{path} is a folder named like an upgrade's temporary file; no upgrade makes "
                            "folders, so `rollback` leaves it: find out who made it, then remove it by hand")
    changes = []
    if doc is not None:
        try:
            new_doc, config_changes = migrate_config(doc)
            candidate = render_json(new_doc) if config_changes else state["data"][SERVICE.config]
            state["candidate"] = candidate
            changes += config_changes
        except (Refusal, ValueError) as exc:
            problems.append(str(exc))
            candidate = None
        if candidate is not None and blobs is not None:
            try:
                verdicts = config_checks(blobs[SERVICE.checker], candidate, SERVICE.config)
            except (Refusal, OSError) as exc:
                problems.append(f"the payload's {SERVICE.checker} could not judge {SERVICE.config_name}: {exc}")
            else:
                report[SERVICE.checker] = {key: {"accepted": ok, "output": text} for key, (ok, text) in verdicts.items()}
                if not verdicts["candidate"][0]:
                    problems.append(f"{SERVICE.label} at the payload's commit would refuse the {SERVICE.config_name} apply "
                                    "would write: " + verdicts["candidate"][1])
        try:
            ok, report["before"] = up(doc)
        except Refusal as exc:
            ok = False
            problems.append(str(exc))
        if not ok:
            problems.append(f"{SERVICE.label} must run and answer /health as ready before the upgrade")
        else:
            problems += view_problems()
            if SERVICE.dependents:
                report["before"]["dependents"] = dependents()
                problems += unasked_problems(report["before"]["dependents"])
    if blobs is not None and SERVICE.binary in state["files"]:
        if sha256_hex(blobs[SERVICE.name]) != state["files"][SERVICE.binary]["sha256"]:
            changes.insert(0, f"{SERVICE.binary}: the build of {installed['revision'] if installed else '?'} "
                              f"becomes the payload's build of {commit}")
    if SERVICE.drop_in and drop_in is None:
        changes.append(f"{SERVICE.drop_in}: is added ("
                       + ", ".join(f"{name}={value}" for name, value in SERVICE.drop_in_settings) + ")")
    try:
        problems += left_check_folder_problems()
    except OSError as exc:
        problems.append(f"cannot look for folders a config check left: {exc}")
    check_stop()
    report["problems"] = problems
    if not problems:
        report["changes"] = changes
    return report, state


# Backups.

# The lock apply and rollback hold on the backup root for their whole run.
LOCK = {"fd": None}
LOCK_WAIT_SECONDS = 3


def take_lock(root):
    """Hold an exclusive lock on the backup root folder root for the rest
    of this run, so that no second apply or rollback runs at the same time.
    The lock ends with the process, also on a SIGKILL. A check, which takes
    the lock for a moment only, is waited for a few seconds."""
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    deadline = time.monotonic() + LOCK_WAIT_SECONDS
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if time.monotonic() >= deadline:
                os.close(fd)
                raise Refusal(f"another apply or rollback is running: it holds the lock on {SERVICE.backup_root}; "
                              "nothing was changed") from None
            time.sleep(0.1)
        except OSError as exc:
            os.close(fd)
            raise Refusal(f"cannot lock {SERVICE.backup_root}: {exc.strerror}; nothing was changed") from None
    LOCK["fd"] = fd
    test_point("locked")


# The user identity helper's lock (scripts/remote_alpha_user_identity.sh),
# which apply and rollback hold for their whole run (see the top of this
# file). Kept open until the process ends, also on a SIGKILL.
USER_IDENTITY_LOCK = "/run/execution-substrate-remote-alpha-user-identity.lock"
USER_IDENTITY_LOCK_FD = {"fd": None}


def take_user_identity_lock():
    """Hold the user identity helper's lock for the rest of this run, or
    refuse while another run holds it. Opened as the helper opens it."""
    path = host(USER_IDENTITY_LOCK)
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
    except OSError as exc:
        raise Refusal(f"cannot open the user identity helper's lock file {USER_IDENTITY_LOCK}: {exc.strerror}; "
                      "nothing was changed") from None
    st = os.fstat(fd)
    if st.st_uid != os.geteuid() or not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise Refusal(f"the lock file {USER_IDENTITY_LOCK} is not a regular file owned by this user; "
                      "nothing was changed")
    if stat.S_IMODE(st.st_mode) & 0o077:
        # flock needs only a descriptor open for reading, so an account
        # that can open the file can hold the lock and keep every tool that
        # takes it out.
        os.close(fd)
        raise Refusal(f"the lock file {USER_IDENTITY_LOCK} can be opened by other accounts "
                      f"(mode {stat.S_IMODE(st.st_mode):04o}), and any of them could hold it and keep this upgrade, "
                      "the user identity helper, the ES upgrade, the signing key rotation, the ES config/TLS "
                      "preparation, the ARS and EGS hardening and the recovery reissue out; nothing was changed. "
                      f"Once none of them runs (fuser -v {USER_IDENTITY_LOCK} lists each process that has it open), "
                      "remove it and run this again: the next run makes it 0600")
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise Refusal(f"another apply or rollback of this upgrade, a run of the user identity helper "
                      f"(scripts/remote_alpha_user_identity.sh), of the ES upgrade (scripts/remote_alpha_upgrade_es.sh), "
                      f"of the signing key rotation (scripts/remote_alpha_rotate_signing_keys.sh), of the host updates "
                      f"(scripts/remote_alpha_host_updates.sh), of the ES "
                      f"config/TLS preparation (scripts/remote_alpha_prepare_es_config_tls.sh), of the ARS or EGS "
                      f"hardening (scripts/remote_alpha_harden_ars_service.sh, "
                      f"scripts/remote_alpha_harden_egs_service.sh) or of the recovery "
                      f"reissue, or a shell opened at step 6 of the user identity runbook (Network access), holds "
                      f"{USER_IDENTITY_LOCK}; nothing was changed. Run this again once it has finished "
                      f"(fuser -v {USER_IDENTITY_LOCK} lists each process that has it open)") from None
    except OSError as exc:
        os.close(fd)
        raise Refusal(f"cannot lock {USER_IDENTITY_LOCK}: {exc.strerror}; nothing was changed") from None
    USER_IDENTITY_LOCK_FD["fd"] = fd
    test_point("user-identity-locked")


def lock_problems():
    """check: an apply or rollback that holds the lock now. Nothing when
    this run holds it, or when there is no backup root yet."""
    if LOCK["fd"] is not None:
        return []
    try:
        fd = os.open(host(SERVICE.backup_root), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return []
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        return [f"an apply or rollback is running now (it holds the lock on {SERVICE.backup_root}); its backup and "
                "temporary files are not judged while it runs: run check again once it has ended"]
    except OSError as exc:
        return [f"cannot lock {SERVICE.backup_root}: {exc.strerror}"]
    finally:
        os.close(fd)
    return []


def backup_root_ready():
    root = host(SERVICE.backup_root)
    parent_problems = folder_chain_problems(os.path.dirname(SERVICE.backup_root))
    if parent_problems:
        raise Refusal("; ".join(parent_problems))
    try:
        os.mkdir(root, 0o700)
    except FileExistsError:
        pass
    st = os.lstat(root)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != root_uid():
        raise Refusal(f"{SERVICE.backup_root} must be a folder root owns")
    os.chmod(root, 0o700)
    return root


def copy_name(path):
    return os.path.basename(path)


def manifest_keys():
    """The backup manifest's fields. ready_dependents names the services that
    ask this one and were ready before the upgrade, for a rollback that starts
    when they are not any more. A service nothing asks has no such field."""
    return ("schema", "commit", "files") + (("ready_dependents",) if SERVICE.dependents else ())


def make_backup(state, new_data, commit, ready):
    """Copy the files apply may write, as inspect read them, into a new 0700
    folder with a manifest of their bytes, owners and modes, of the bytes
    apply will write, and of the dependents that are ready; a drop-in that is
    not there has no copy. The folder
    gets its final name only once all of it is on disk and every file still
    holds what inspect read. The copy of the config may hold the service's
    private key, so the copies are 0600 and the folder is root's alone."""
    root = backup_root_ready()
    name = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + commit[:12]
    incomplete = os.path.join(root, INCOMPLETE_PREFIX + name)
    final = os.path.join(root, name)
    os.mkdir(incomplete, 0o700)
    try:
        os.chmod(incomplete, 0o700)
        entries = []
        for path, _, _, _ in host_files():
            copy = None if state["data"][path] is None else copy_name(path)
            if copy is not None:
                write_new_file(os.path.join(incomplete, copy), state["data"][path])
            entries.append(dict(state["files"][path], copy=copy, new_sha256=sha256_hex(new_data[path])))
        manifest = {"schema": SERVICE.backup_schema, "commit": commit, "files": entries}
        if SERVICE.dependents:
            manifest["ready_dependents"] = ready
        write_new_file(os.path.join(incomplete, BACKUP_MANIFEST),
                       (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode())
        sync_dir(incomplete)
        test_point("backup-copied")
        for path, _, _, _ in host_files():
            if digest_of(host_bytes(path)) != state["files"][path]["sha256"]:
                raise Refusal(f"{path} changed while apply ran")
        check_stop()
        test_point("backup-written")
        os.rename(incomplete, final)
        sync_dir(root)
    except BaseException:
        shutil.rmtree(incomplete, ignore_errors=True)
        raise
    return final


def exact_keys(doc, keys, what):
    if not isinstance(doc, dict) or sorted(doc) != sorted(keys):
        raise Refusal(f"{what} does not have exactly the fields {sorted(keys)}")


def is_hex(value, length):
    return isinstance(value, str) and len(value) == length and set(value) <= HEX


def is_count(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def read_backup(backup_dir):
    """A backup of this upgrade, with every field and copy checked before
    anything is restored: ([(entry, copy)] for the files host_files names, in
    that order, the dependents that were ready before the upgrade). The copy
    is None for a drop-in that was not there."""
    try:
        st = os.lstat(backup_dir)
    except OSError as exc:
        raise Refusal(f"cannot read {backup_dir}: {exc.strerror}") from None
    if not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o700 or st.st_uid != root_uid():
        raise Refusal("the backup folder must be a 0700 folder root owns")
    data, _ = read_regular_file(os.path.join(backup_dir, BACKUP_MANIFEST))
    manifest = parse_strict(data, "the backup manifest")
    if not isinstance(manifest, dict) or manifest.get("schema") != SERVICE.backup_schema:
        raise Refusal("the backup manifest is not one of this upgrade")
    exact_keys(manifest, manifest_keys(), "the backup manifest")
    if not valid_commit(manifest["commit"]):
        raise Refusal("the backup manifest is not one of this upgrade")
    ready = manifest.get("ready_dependents", [])
    if not isinstance(ready, list) or ready != [name for name in SERVICE.dependents if name in ready]:
        raise Refusal(f"the backup manifest's ready_dependents is not a list of {', '.join(SERVICE.dependents)} in order")
    files = manifest["files"]
    expected = host_files()
    if not isinstance(files, list) or len(files) != len(expected):
        raise Refusal(f"the backup manifest does not list {SERVICE.files_text}")
    entries = []
    for entry, (path, uid, gid, mode) in zip(files, expected):
        exact_keys(entry, ("path", "copy", "sha256", "new_sha256", "size", "uid", "gid", "mode"),
                   f"the backup manifest's entry for {path}")
        absent = path == SERVICE.drop_in and entry["copy"] is None
        if entry["path"] != path or not (absent or entry["copy"] == copy_name(path)):
            raise Refusal(f"the backup manifest does not list {SERVICE.files_text} in order")
        known = entry["sha256"] is None and entry["size"] is None if absent else \
            is_hex(entry["sha256"], 64) and is_count(entry["size"])
        if not known or not is_hex(entry["new_sha256"], 64):
            raise Refusal(f"the backup manifest's entry for {path} has no SHA-256 or size")
        if entry["uid"] != uid or entry["gid"] != gid or entry["mode"] != f"{mode:04o}":
            raise Refusal(f"the backup manifest gives {path} another owner or mode than this upgrade restores "
                          f"({uid}:{gid} {mode:04o})")
        if absent:
            entries.append((entry, None))
            continue
        copy, _ = read_regular_file(os.path.join(backup_dir, entry["copy"]), limit_of(path))
        if sha256_hex(copy) != entry["sha256"] or len(copy) != entry["size"]:
            raise Refusal(f"the backup copy of {path} does not match its manifest")
        entries.append((entry, copy))
    return entries, ready


def changed_entries(entries):
    """The entries of the files apply changed or was to change. A rollback
    puts back no other: a revocation written into egs.json after an upgrade
    that left it alone stays."""
    return [(entry, copy) for entry, copy in entries if entry["sha256"] != entry["new_sha256"]]


def stale_entries(entries):
    """[(entry, why)] for the files that changed since the apply that made
    the backup: a rollback restores a backup only over the files that apply
    wrote, or over its own copies. So no rollback puts back a config that
    another tool changed since: the user identity helper's allow, for one,
    which a rollback would otherwise undo while the user CA it installed
    stays trusted. A file apply left alone may change, but not a config the
    older build may then refuse."""
    judged = [entry for entry, _ in changed_entries(entries)]
    if SERVICE.older_can_refuse_config:
        judged = [entry for entry, _ in entries if entry in judged or entry["path"] == SERVICE.config]
    problems = []
    for entry in judged:
        try:
            now = digest_of(host_bytes(entry["path"]))
        except Refusal as exc:
            problems.append((entry, str(exc)))
            continue
        if now not in (entry["sha256"], entry["new_sha256"]):
            problems.append((entry, f"{entry['path']} is neither what this backup's apply wrote nor what it replaced"))
    return problems


def stale_problems(entries):
    return [problem for _, problem in stale_entries(entries)]


def later_changed_backup(name, paths, current_path=None):
    """The latest finished backup later than name whose apply changed one of
    paths, or None."""
    wanted = set(paths)
    current = backup_order(name, current_path)
    later = None
    for other_name, other_path in backup_entries():
        order = backup_order(other_name, other_path)
        if order <= current:
            continue
        shown = os.path.join(SERVICE.backup_root, other_name)
        try:
            result, unfinished = last_outcome(other_path, shown)
            if result is None or unfinished or result in ("rolled_back", "rolled_back_unhealthy", "rolled_back_reboot"):
                continue
            other_entries, _ = read_backup(other_path)
        except (Refusal, OSError):
            continue
        changed = {entry["path"] for entry, _ in changed_entries(other_entries)}
        if not (changed & wanted):
            continue
        if later is None or order > later[0]:
            later = (order, other_name, other_path)
    return None if later is None else (later[1], later[2])


def later_backup_guidance(name, paths, current_path=None):
    later = later_changed_backup(name, paths, current_path)
    if later is None:
        return None
    shown = os.path.join(SERVICE.backup_root, later[0])
    return (f"a later backup of this service recorded one of these files as changed, so roll it back first: "
            f"{shown}; `rollback --service {SERVICE.name} --backup-dir {shown}`")


def backup_entries():
    """The folders under the backup root, or [] when there is none."""
    root = host(SERVICE.backup_root)
    try:
        names = sorted(os.listdir(root))
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise Refusal(f"cannot list {SERVICE.backup_root}: {exc.strerror}") from None
    return [(name, os.path.join(root, name)) for name in names]


def recorded(path, name, shown):
    """The record name in the backup folder path, or None."""
    if not os.path.lexists(os.path.join(path, name)):
        return None
    data, _ = read_regular_file(os.path.join(path, name), shown=os.path.join(shown, name))
    return parse_strict(data, os.path.join(shown, name))


def last_outcome(path, shown):
    """(the result the last apply or rollback recorded in the backup folder
    path, whether a rollback started there and recorded no end)."""
    started = recorded(path, ROLLBACK_STARTED, shown)
    rollback = recorded(path, ROLLBACK_RECORD, shown)
    summary = recorded(path, SUMMARY, shown)
    unfinished = started is not None and (rollback is None or rollback.get("rollback_id") != started.get("rollback_id"))
    latest = rollback if rollback is not None else summary
    return (latest or {}).get("result"), unfinished


def backup_order(name, path=None):
    """The name a backup folder sorts by: its UTC time and commit, without
    the .incomplete- prefix of a backup still being made. A later backup
    made in the same second is ordered by when its manifest or folder was
    written."""
    base = name.removeprefix(INCOMPLETE_PREFIX)
    stamp = base.partition("-")[0]
    if path is None:
        path = host(os.path.join(SERVICE.backup_root, name))
    try:
        modified = os.lstat(os.path.join(path, BACKUP_MANIFEST)).st_mtime_ns
    except OSError:
        try:
            modified = os.lstat(path).st_mtime_ns
        except OSError:
            modified = 0
    return stamp, modified, base


def unfinished_problems(skip=None, later_than=None):
    """An apply or rollback that a SIGKILL, a crash or a lost record left
    without an end, or a rollback that could not put everything back. skip
    names the backup folder a rollback was given, which it may finish;
    later_than names it too, so only backups later than that one are
    named: a rollback puts newer files back before older ones."""
    problems = []
    for name, path in backup_entries():
        if name == skip:
            continue
        if later_than is not None and backup_order(name, path) <= backup_order(later_than):
            continue
        shown = os.path.join(SERVICE.backup_root, name)
        if name.startswith(INCOMPLETE_PREFIX):
            problems.append(f"{shown} is the backup of an apply that stopped before it changed anything; "
                            f"`rollback --service {SERVICE.name} --backup-dir {shown}` removes it")
            continue
        if not os.path.lexists(os.path.join(path, SUMMARY)) and not os.path.lexists(os.path.join(path, ROLLBACK_RECORD)):
            problems.append(f"an upgrade did not finish (it was stopped, or its summary could not be written): its "
                            f"backup is {shown}; " + rollback_advice(path, shown, "puts that backup back"))
            continue
        try:
            result, unfinished = last_outcome(path, shown)
        except Refusal as exc:
            problems.append(f"cannot read the records of {shown}: {exc}")
            continue
        if unfinished:
            problems.append(f"a rollback of {shown} did not finish (it was stopped, or its record could not be "
                            f"written); " + rollback_advice(path, shown, "finishes it"))
        elif result == "rollback_failed":
            problems.append(f"the last rollback of {shown} could not put everything back (rollback_failed); "
                            + rollback_advice(path, shown, "tries again", or_settle=True))
    return problems


def refuse_unfinished_others(name):
    """Refuse a rollback of backup folder name while a later backup folder
    of this service is unfinished: that one is rolled back first."""
    others = unfinished_problems(name, later_than=name)
    if others:
        raise Refusal("another backup of this service is unfinished, so roll it back first: " + "; ".join(others) +
                      "; nothing was changed")


def by_hand(shown):
    """What to do about a file that apply changed and something else since."""
    return (f"note what changed in each such file since, put the backup's copy (in {shown}) back by hand, or remove "
            "the file where the backup has none, roll back again, and then make that change again")


def rollback_advice(path, shown, does, or_settle=False):
    """What check says to do about a backup whose apply or rollback did not
    finish, or whose last rollback ended rollback_failed. The backup and the
    files are read the way a rollback reads them, so the advice does not
    offer a rollback that refuses that backup."""
    settle = f"once the host is settled by hand, move {shown} out of {SERVICE.backup_root}"
    try:
        stale = stale_entries(read_backup(path)[0])
    except Refusal as exc:
        return f"a rollback cannot read that backup ({exc}); {settle}"
    rollback = f"`rollback --service {SERVICE.name} --backup-dir {shown}` {does}" + (f", or, {settle}" if or_settle else "")
    if stale:
        guidance = later_backup_guidance(os.path.basename(os.path.normpath(path)),
                                         [entry["path"] for entry, _ in stale], path)
        if guidance:
            return f"{'; '.join(problem for _, problem in stale)}, so a rollback refuses it: {guidance}; {rollback}"
        return f"{'; '.join(problem for _, problem in stale)}, so a rollback refuses it: {by_hand(shown)}; {rollback}"
    return rollback


def find_leftovers():
    """[(folder, [temporary files a stopped upgrade left there], [folders
    there named like one])] for each folder this upgrade writes a file in."""
    found = []
    for folder in (CONFIG_DIR, BINARY_DIR) + ((SERVICE.drop_in_dir,) if SERVICE.drop_in else ()):
        dir_fd = open_dir(host(folder))
        try:
            paths, folders = leftover_temp_files(dir_fd, folder)
        finally:
            os.close(dir_fd)
        if paths or folders:
            found.append((folder, paths, folders))
    return found


def remove_leftovers(report, leftovers):
    """Remove the temporary files a stopped upgrade left. Folders named like
    one are left in place and named in the report."""
    removed, kept = [], []
    test_point("removing-leftovers")
    for folder, paths, folders in leftovers:
        kept += folders
        if not paths:
            continue
        dir_fd = open_dir(host(folder))
        try:
            done, left = remove_temp_files(dir_fd, paths)
        finally:
            os.close(dir_fd)
        removed += done
        kept += left
    report["removed"] = removed
    if kept:
        report["folders_left_in_place"] = kept


# Output.

OUTPUT = {"lost": False}


def say(text, stream=None):
    """Print, and never raise: a terminal that hung up must not stop apply or
    its rollback."""
    try:
        print(text, file=stream or sys.stdout, flush=True)
    except (OSError, ValueError):
        OUTPUT["lost"] = True
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, 1)
            os.dup2(devnull, 2)
            os.close(devnull)
        except OSError:
            pass


def require_root():
    if not test_mode() and os.geteuid() != 0:
        raise Refusal("run it as root")


# The checkout. check, apply and rollback run this file as root, so nobody
# but root may be able to change it, and build runs it as the user who
# builds, so nobody but that user and root may. The wrapper,
# scripts/remote_alpha_upgrade_service.sh, checks that before any of this file
# runs, which is the check that counts: a check in this file is gone once
# someone replaces the file. This one is the second line, for this file
# started on its own, and it covers the whole scripts folder.

SCRIPTS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def checkout_owner():
    """The uid that alone, with root, may be able to change the checkout:
    root for check, apply and rollback on a host, the user who builds for
    build. Under a test --host-root the guard runs only when a test names
    the uid in SERVICE_UPGRADE_TEST_CHECKOUT_OWNER, and None means it does not
    run."""
    if not test_mode():
        return os.geteuid()
    value = test_env("CHECKOUT_OWNER")
    return int(value) if value else None


def checkout_problems(scripts_dir, owner):
    """Why someone other than root and owner could change the code this
    upgrade runs, or [] when nobody else can. Every folder from / down to
    scripts_dir must belong to root or owner and be writable by neither its
    group nor others, unless it has the sticky bit (as /tmp has).
    Everything under scripts_dir must belong to owner, be a folder or a
    regular file, and be writable by neither its group nor others. No
    symbolic link counts: one could point anywhere."""
    problems = []
    real = os.path.realpath(scripts_dir)
    if real != scripts_dir:
        return [f"{scripts_dir} is reached through a symbolic link ({real})"]
    path = real
    while True:
        parent = os.path.dirname(path)
        if parent == path:
            break
        path = parent
        try:
            st = os.lstat(path)
        except OSError as exc:
            problems.append(f"{path}: {exc.strerror}")
            continue
        mode = stat.S_IMODE(st.st_mode)
        if not stat.S_ISDIR(st.st_mode):
            problems.append(f"{path} is not a folder")
            continue
        if st.st_uid not in (0, owner):
            problems.append(f"{path} belongs to uid {st.st_uid}")
        if mode & 0o022 and not mode & stat.S_ISVTX:
            problems.append(f"{path} is writable by its group or others ({mode:04o}) without the sticky bit")

    def entry(path):
        try:
            st = os.lstat(path)
        except OSError as exc:
            problems.append(f"{path}: {exc.strerror}")
            return
        mode = stat.S_IMODE(st.st_mode)
        if stat.S_ISLNK(st.st_mode):
            problems.append(f"{path} is a symbolic link")
            return
        if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
            problems.append(f"{path} is neither a folder nor a regular file")
            return
        if st.st_uid != owner:
            problems.append(f"{path} belongs to uid {st.st_uid}")
        if mode & 0o022:
            problems.append(f"{path} is writable by its group or others ({mode:04o})")

    entry(real)

    def walk_error(exc):
        problems.append(f"{exc.filename}: {exc.strerror}")

    for top, dirs, files in os.walk(real, onerror=walk_error):
        dirs.sort()
        for name in sorted(dirs) + sorted(files):
            entry(os.path.join(top, name))
    return problems


def require_checkout_only_owner_can_change():
    owner = checkout_owner()
    if owner is None:
        return
    problems = checkout_problems(SCRIPTS_DIR, owner)
    if problems:
        who = "root" if owner == 0 else f"root and uid {owner}"
        shown = "; ".join(problems[:20])
        more = f" (and {len(problems) - 20} more)" if len(problems) > 20 else ""
        fix = ("hand the clone to root first (chown -R root:root and chmod -R go-w), in folders that only root can "
               "change" if owner == 0 else
               f"run chmod -R go-w on the clone and keep it in folders that only root and uid {owner} can change")
        raise Refusal(f"someone other than {who} can change the code this upgrade runs: {shown}{more}; {fix}; "
                      "nothing was changed")


# The steps. apply stops at the first failed step and rolls back; a
# rollback records how each step went and goes on where that is safe.

def take_step(steps, name, action, best_effort):
    try:
        action()
    except Exception as exc:  # noqa: BLE001 - recorded; apply re-raises
        steps.append({"step": name, "result": "failed", "error": str(exc)})
        if best_effort:
            return False
        raise
    steps.append({"step": name, "result": "done"})
    if not best_effort:
        check_stop()
    return True


def remove_host_file(path):
    parent, name = os.path.split(host(path))
    dir_fd = open_dir(parent)
    try:
        try:
            os.unlink(name, dir_fd=dir_fd)
        except FileNotFoundError:
            pass
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def holds_copy(entry, copy):
    """Whether the host has the file as the backup does: the same bytes,
    owner and mode, or no file where there was none."""
    if copy is None:
        return not os.path.lexists(host(entry["path"]))
    try:
        data, _, problems = read_host_file(entry["path"], entry["uid"], entry["gid"], int(entry["mode"], 8),
                                           limit_of(entry["path"]))
    except Refusal:
        return False
    return data == copy and not problems


def write_copies(entries):
    """Write each copy that is not in place yet next to the file it will
    replace, so that a full disk stops a rollback before it changes anything:
    {path: the new file's name}. When one cannot be written, none stays."""
    new = {}
    try:
        for entry, copy in entries:
            path = entry["path"]
            if copy is None or holds_copy(entry, copy):
                continue
            parent, name = os.path.split(host(path))
            try:
                dir_fd = open_dir(parent)
                try:
                    new[path] = write_beside(dir_fd, name, copy, entry["uid"], entry["gid"], int(entry["mode"], 8))
                finally:
                    os.close(dir_fd)
                test_point("copy-written:" + name)
            except OSError as exc:
                raise Failed(f"cannot write the backup's copy of {path} next to it: {exc}") from None
    except BaseException:
        remove_copies(new)
        raise
    return new


def remove_copies(new):
    """Remove the files write_copies made that are not in place."""
    for path, tmp in new.items():
        try:
            dir_fd = open_dir(os.path.dirname(host(path)))
        except OSError:
            continue
        try:
            remove_beside(dir_fd, tmp)
        finally:
            os.close(dir_fd)


def replaced_copy_name(path):
    """The name in the backup folder of a copy of path, kept before apply's
    rollback puts the file back over something else that changed it."""
    stem, extension = os.path.splitext(os.path.basename(path))
    return f"{stem}.replaced-apply{extension}"


def keep_changed_file(report, entry, expected, backed_up, backup_dir, note):
    """Before apply's own rollback puts back the file entry names, keep in
    backup_dir a copy of what the path holds now when it differs from what
    apply wrote and from what the backup holds (None where it had no file),
    or name in report and note a file that is gone or cannot be read.
    Returns whether a copy was kept."""
    path = entry["path"]

    def unkept(problem):
        report.setdefault("replaced_files_kept", []).append(
            {"path": path, "copy": None, "problem": problem})
        note(f"{path} changed after apply wrote it and could not be copied ({problem}); "
             "the rollback replaces it")

    try:
        try:
            os.lstat(host(path))
        except FileNotFoundError:
            if backed_up is None:
                return False
            report.setdefault("replaced_files_kept", []).append(
                {"path": path, "copy": None, "problem": "it was gone"})
            note(f"{path} was gone when the rollback put it back")
            return False
        data, _ = read_regular_file(host(path), limit_of(path), shown=path)
    except (Refusal, OSError) as exc:
        unkept(str(exc))
        return False
    if data == expected or data == backed_up:
        return False
    kept = os.path.join(backup_dir, replaced_copy_name(path))
    try:
        write_new_file(kept, data)
        sync_dir(backup_dir)
    except OSError as exc:
        raise Failed(f"cannot keep the changed {path} in {kept}: {exc.strerror or exc}") from None
    report.setdefault("replaced_files_kept", []).append({"path": path, "copy": kept})
    note(f"{path} changed after apply wrote it; kept its copy as {kept}")
    return True


def restore_file(entry, copy, tmp):
    """Put a file back: rename tmp, the file write_copies made, over it. Without
    one the file holds its copy already, and its folder is synced, since the
    run that put it there may have ended before that."""
    path = entry["path"]
    if copy is None:
        remove_host_file(path)
        test_point("restored-" + os.path.basename(path))
        if os.path.lexists(host(path)):
            raise Failed(f"{path} is there again after its removal")
        return
    dir_fd = open_dir(os.path.dirname(host(path)))
    try:
        if tmp is None:
            os.fsync(dir_fd)
        else:
            rename_beside(dir_fd, tmp, os.path.basename(path))
    finally:
        os.close(dir_fd)
    test_point("restored-" + os.path.basename(path))
    if not holds_copy(entry, copy):
        raise Failed(f"{path} does not match its backup after the restore")


def hold_until_reboot():
    """Have systemd refuse to start the service until the host reboots,
    whoever asks: an operator, another tool, or ES, which requires ARS. A
    start that was asked for before systemd read that still goes on, and so
    do its restarts, so stop the service again."""
    parent = os.path.dirname(SERVICE.hold)
    os.makedirs(host(parent), 0o755, exist_ok=True)
    replace_host_file(SERVICE.hold, SERVICE.hold_data, root_uid(), root_gid(), DROP_IN_MODE)
    systemctl("daemon-reload")
    if SERVICE.hold not in unit_properties("DropInPaths").get("DropInPaths", "").split():
        raise Refusal(f"systemd did not read {SERVICE.hold}")
    systemctl("stop", SERVICE.name)


def stop_and_read_record(report, steps, step):
    """Stop ARS, and say whether its files can go back. An older ARS does not
    read its record of a sync that failed or did not end, and a sync can fail
    as late as ARS's own stop, or the stop can kill ARS in one. So the record
    is read once ARS is stopped, or did not stop in time, and until then no
    older build is there that could start. After such a sync systemd starts
    none afterwards either."""
    _, _, kept = runtime_record()
    stopped = take_step(steps, step, lambda: systemctl("stop", SERVICE.name), True)
    return hold_after_failed_sync(report, steps, kept) and stopped


def hold_after_failed_sync(report, steps, kept=None):
    """Read ARS's record, and after a sync that failed, or may have, keep ARS
    stopped until the host reboots. That does not wait for the rollback's
    other steps to work: ARS can end after a stop that failed, and when
    systemd removes the record with it, only the drop-in tells a later run
    that the host has to reboot first. Returns whether that worked, or was not
    needed."""
    if "failed_sync" in report:
        return True
    note_failed_sync(report, kept)
    return "failed_sync" not in report or take_step(steps, f"keep {SERVICE.name} stopped until the host reboots",
                                                    hold_until_reboot, True)


def restore_files(report, steps, entries, keep_changed=None):
    """Put the files (entries with their copies) back in their order: (whether
    each step worked, whether the service can be restarted). All copies are
    written, and ARS is stopped, before the first file changes. A file that
    did not go back stops the ones after it: most builds do not start with
    another build's config, so the service is restarted only when the binary
    and the config are both back. Until then AGS and EGS run on with what
    they started with.

    Someone else can start ARS between its stop and the moment its binary is
    back, and a sync of that newer build can fail. So ARS is stopped and its
    record read again right then. From there on the record is final: the newer
    build is gone, and an older one that does not read the record does not
    start either while the newer build's config is there. keep_changed, when
    given, is called with each entry before its file goes back (apply's own
    rollback uses it to keep or name what something else changed since apply
    wrote)."""
    new = {}

    def write():
        new.update(write_copies(entries))

    if not take_step(steps, "write the backup's copies next to the files", write, True):
        return False, False
    worked = True
    try:
        test_point("copies-written")
        if SERVICE.runtime_dir and not stop_and_read_record(report, steps, f"stop {SERVICE.name}"):
            return False, False
        for entry, copy in entries:
            def put_back(e=entry, c=copy):
                if keep_changed is not None:
                    keep_changed(e)
                restore_file(e, c, new.get(e["path"]))
            worked &= take_step(steps, f"{'remove' if copy is None else 'restore'} {entry['path']}",
                                put_back, True)
            if not holds_copy(entry, copy):
                break
            if (SERVICE.runtime_dir and entry["path"] == SERVICE.binary and "failed_sync" not in report
                    and not stop_and_read_record(report, steps, f"stop {SERVICE.name} again")):
                return False, False
    finally:
        remove_copies(new)
    return worked, all(holds_copy(entry, copy) for entry, copy in entries if entry["path"] != SERVICE.drop_in)


def restore(report, doc, entries, leftovers, needed, keep_changed=None):
    """Put the files (entries with their copies) back, restart the service, and wait
    for it, for each dependent in needed, and for one that ran before to run
    again: ARS's stop here stops ES too. The result says what state the host
    is in, and is rolled_back only when every step worked and they do. After
    a failed sync ARS stays stopped until the host reboots
    (rolled_back_reboot). As after apply's restart, the service must see the
    host's files and each file put back must still hold its copy; otherwise
    the result is rollback_failed."""
    steps = report.setdefault("rollback_steps", [])
    worked = True
    if leftovers:
        worked &= take_step(steps, "remove the temporary files a stopped upgrade left",
                            lambda: remove_leftovers(report, leftovers), True)
    if keep_changed is None:
        files_back, restart = restore_files(report, steps, entries)
    else:
        files_back, restart = restore_files(report, steps, entries, keep_changed)
    worked &= files_back
    if restart:
        if any(entry["path"] == SERVICE.drop_in for entry, _ in entries):
            worked &= take_step(steps, "systemctl daemon-reload", lambda: systemctl("daemon-reload"), True)
        if "failed_sync" not in report:
            restarted = take_step(steps, f"restart {SERVICE.name}", restart_service, True)
    if not worked or not restart:
        if SERVICE.runtime_dir and not restart:
            hold_after_failed_sync(report, steps)
        failures = [step["error"] for step in steps if step["result"] == "failed"]
        if not restart:
            done = [step["step"] for step in steps if step["result"] == "done"]
            stops = [step["result"] for step in steps if step["step"].startswith(f"stop {SERVICE.name}")]
            if any(step.startswith(f"keep {SERVICE.name} ") for step in done):
                failures.append(f"{SERVICE.name} stays stopped until the host reboots ({SERVICE.hold})")
            else:
                failures.append(f"{SERVICE.name} " + ("is left stopped" if stops[-1:] == ["done"] else "was not restarted"))
        report["result"] = "rollback_failed"
        report["rollback_failure"] = "; ".join(failures)
        note_failed_sync(report)
        return
    if "failed_sync" in report:
        report["result"] = "rolled_back_reboot"
        return
    if not restarted:
        report["restart_failure"] = steps[-1]["error"]
    try:
        ok, report["after_rollback"], missing = wait_until_up(doc, needed, ran_before(report))
        if missing:
            report["after_rollback_missing"] = missing
    except Exception as exc:  # noqa: BLE001 - recorded in the result
        ok = False
        report["after_rollback_error"] = str(exc)
    # The build put back may keep the record too, and may just have made one.
    note_failed_sync(report)
    try:
        problems = view_problems({entry["path"]: copy for entry, copy in entries},
                                 "the rollback put back",
                                 running_only=True)
    except Exception as exc:  # noqa: BLE001 - recorded in the result
        problems = [f"cannot compare the files {SERVICE.label} sees after the restart: {exc}"]
    if problems:
        report["result"] = "rollback_failed"
        report["rollback_failure"] = "; ".join(problems)
        return
    report["result"] = "rolled_back" if ok and restarted and "failed_sync" not in report else "rolled_back_unhealthy"


def note_failed_sync(report, kept=None):
    """Put what failed_sync finds into the report. What an earlier look found
    stays: a later one may no longer see it."""
    if "failed_sync" not in report:
        found = failed_sync(kept)
        if found:
            report["failed_sync"] = found


def ran_before(report):
    """The dependents that ran when this run started."""
    return running_dependents(report.get("before", {}).get("dependents", {}))


def restart_advice(names):
    """The commands that start the service, and the dependents in names,
    whatever systemd did with them."""
    text = (f"run `systemctl reset-failed {' '.join([SERVICE.name] + names)}`, then `systemctl restart "
            f"{SERVICE.name}`")
    if names:
        text += f", then `systemctl start {' '.join(names)}`"
    return text + "; if one stays down, `journalctl -u <its name>` says why"


def outcome_text(report, backup_dir, needed):
    """The end of the last line after a rollback: the result and, unless it is
    rolled_back, what is wrong and what to do next."""
    if report["result"] == "rolled_back":
        return "result rolled_back"
    wrong = [report[key] for key in ("rollback_failure", "restart_failure", "after_rollback_missing",
                                     "after_rollback_error", "failed_sync") if report.get(key)]
    if report["result"] == "rolled_back_reboot":
        wrong.append(f"{SERVICE.name} stays stopped until then ({SERVICE.hold})")
    todo = ["reboot the host now"] if "failed_sync" in report else []
    if report["result"] == "rollback_failed":
        shown = os.path.join(SERVICE.backup_root, os.path.basename(os.path.normpath(backup_dir)))
        todo.append(rollback_advice(backup_dir, shown, "tries again", or_settle=True))
    elif not todo:
        ran = ran_before(report)
        todo.append(restart_advice([name for name in SERVICE.dependents if name in needed or name in ran]))
    return f"result {report['result']}: {'; '.join(wrong)}: {', then '.join(todo)}"


# The commands.

def finish(report, backup_dir, record_name):
    """Print the report, then write it into the backup folder. A record that
    cannot be written is said on its own line and fails the run, but it
    never hides the report or calls a changed host unchanged."""
    report["output_lost"] = OUTPUT["lost"]
    report["signals_received"] = list(SIGNALS["received"])
    say(json.dumps(report, indent=2, sort_keys=True))
    path = os.path.join(backup_dir, record_name)
    try:
        write_record(backup_dir, record_name, report)
    except OSError as exc:
        return (f"the result is {report['result']}, but {path} could not be written: {exc.strerror or exc}; "
                f"until the report above is saved there (root's, mode 0600), check names this backup as unfinished")
    return None


def cmd_check(args):
    catch_signals()
    SIGNALS["armed"] = True
    report, _ = inspect("check", args.payload, args.commit)
    if not report["problems"]:
        report["result"] = "ready" if report["changes"] else "nothing to do"
    say(json.dumps(report, indent=2, sort_keys=True))
    if report["problems"]:
        raise Refusal(f"{len(report['problems'])} problem(s); nothing was changed")


def cmd_apply(args):
    catch_signals()
    SIGNALS["armed"] = True
    events = []

    def log(message):
        events.append({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": message})
        say(message, sys.stderr)

    take_user_identity_lock()
    report, state = inspect("apply", args.payload, args.commit)
    report["events"] = events
    if report["problems"]:
        say(json.dumps(report, indent=2, sort_keys=True))
        raise Refusal(f"{len(report['problems'])} problem(s); nothing was changed")
    if not report["changes"]:
        report["result"] = "nothing to do"
        say(json.dumps(report, indent=2, sort_keys=True))
        return
    # From here on this run holds the lock (the backup root is made, when it
    # is missing, to hold it). A run that started or ended since inspect
    # left records or changed files: the records are read again here, and
    # each file is checked again before it is copied and before it is
    # written.
    test_point("inspected")
    take_lock(backup_root_ready())
    late = unfinished_problems()
    if late:
        raise Refusal("; ".join(late) + "; nothing was changed")
    new_data = {SERVICE.binary: state["blobs"][SERVICE.name], SERVICE.config: state["candidate"]}
    if SERVICE.drop_in:
        new_data[SERVICE.drop_in] = SERVICE.drop_in_data
    needed = ready_dependents(report["before"].get("dependents", {}))
    try:
        check_stop()
        backup_dir = make_backup(state, new_data, args.commit, needed)
    except Interrupted as exc:
        raise Refusal(f"{exc} before any change; nothing was changed") from None
    except (Refusal, OSError) as exc:
        raise Refusal(f"{exc}; nothing was changed") from None
    report["backup_dir"] = backup_dir
    log("backup written to " + backup_dir)

    # From here on, any failure or interrupting signal puts the backup back.
    steps = report["steps"] = []
    written = []
    failure = None
    doc = parse_strict(state["candidate"], SERVICE.config)
    try:
        # The drop-in first, which every build runs with, then the config,
        # then the binary. An older AGS accepts the moved allowlist entry, so
        # a stop between the last two leaves an AGS that starts. An older ARS
        # refuses storage.runtime_dir and a newer one needs it, so no order
        # does that for ARS: a rollback settles it.
        for path, uid, gid, file_mode in reversed(host_files()):
            if new_data[path] == state["data"][path]:
                continue
            if digest_of(host_bytes(path)) != state["files"][path]["sha256"]:
                raise Refusal(f"{path} changed while apply ran")
            written.append(path)
            replace_host_file(path, new_data[path], uid, gid, file_mode, point="temp-written:" + os.path.basename(path))
            after, _ = read_regular_file(host(path), limit_of(path), shown=path)
            if after != new_data[path]:
                raise Refusal(f"{path} does not hold what apply wrote after the write")
            log(f"{path} written")
            check_stop()
            if path == SERVICE.drop_in:
                take_step(steps, "systemctl daemon-reload", load_drop_in, False)
        take_step(steps, f"restart {SERVICE.name}", restart_service, False)
        log(f"{SERVICE.name} restarted")
        ok, report["after"], missing = wait_until_up(doc, needed)
        if not ok:
            raise Refusal(missing)
        if SERVICE.trust_model:
            report["after"]["trust_model"] = trust_model_seen(doc)
        views = view_problems(new_data) + runtime_dir_problems(running=True)
        if views:
            raise Refusal("; ".join(views))
        report["result"] = "upgraded"
    except (Exception, Interrupted) as exc:  # noqa: BLE001 - every failure after the backup rolls back
        failure = exc
    SIGNALS["armed"] = False

    if failure is not None:
        log(f"apply failed: {failure}; rolling back")
        report["failure"] = str(failure)

        def keep_changed(entry):
            keep_changed_file(report, entry, new_data[entry["path"]], state["data"][entry["path"]], backup_dir, log)

        try:
            entries = [(dict(state["files"][path], new_sha256=sha256_hex(new_data[path])), state["data"][path])
                       for path, _, _, _ in host_files() if path in written]
            restore(report, parse_strict(state["data"][SERVICE.config], SERVICE.config), entries, find_leftovers(),
                    needed, keep_changed)
        except Exception as exc:  # noqa: BLE001 - recorded in the result
            report["result"] = "rollback_failed"
            report["rollback_failure"] = str(exc)
        problem = finish(report, backup_dir, SUMMARY)
        tail = problem if problem else f"summary {os.path.join(backup_dir, SUMMARY)}"
        raise Failed(f"apply failed: {failure}; {outcome_text(report, backup_dir, needed)}; {tail}")
    problem = finish(report, backup_dir, SUMMARY)
    if problem:
        raise Failed(problem)
    log("summary written to " + os.path.join(backup_dir, SUMMARY))
    say_what_was_down(report["after"], report.get("before", {}))


def cmd_rollback(args):
    catch_signals()
    backup_dir = args.backup_dir
    root = host(SERVICE.backup_root)
    parent, name = os.path.split(os.path.normpath(backup_dir))
    hidden = name.startswith(".") and not name.startswith(INCOMPLETE_PREFIX)
    if os.path.realpath(parent) != os.path.realpath(root) or not name or hidden:
        raise Refusal(f"{backup_dir} is not a folder directly under {SERVICE.backup_root}")
    take_user_identity_lock()

    def lock_root():
        st = os.lstat(root)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != root_uid():
            raise Refusal(f"{SERVICE.backup_root} must be a folder root owns")
        take_lock(root)
        refuse_unfinished_others(name)

    if name.startswith(INCOMPLETE_PREFIX):
        st = os.lstat(backup_dir)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != root_uid():
            raise Refusal(f"{backup_dir} is not a folder root owns")
        lock_root()
        shutil.rmtree(backup_dir)
        sync_dir(root)
        say(json.dumps({"schema": SERVICE.schema, "mode": "rollback", "backup_dir": backup_dir,
                        "result": "removed_incomplete_backup"}, indent=2, sort_keys=True))
        return
    lock_root()
    entries, ready = read_backup(backup_dir)
    stale = stale_entries(entries)
    problems = [problem for _, problem in stale]
    entries = changed_entries(entries)
    if problems:
        guidance = later_backup_guidance(name, [entry["path"] for entry, _ in stale], backup_dir)
        if guidance:
            raise Refusal("; ".join(problems) + "; " + guidance)
        result, unfinished = last_outcome(backup_dir, backup_dir)
        if not os.path.lexists(os.path.join(backup_dir, SUMMARY)) and \
                not os.path.lexists(os.path.join(backup_dir, ROLLBACK_RECORD)):
            raise Refusal("; ".join(problems) + "; an upgrade of this backup did not finish and a file changed "
                          f"since: {by_hand(backup_dir)}")
        if unfinished:
            raise Refusal("; ".join(problems) + "; a rollback of this backup did not finish and a file changed "
                          f"since: {by_hand(backup_dir)}")
        if result == "rollback_failed":
            raise Refusal("; ".join(problems) + "; the last rollback of this backup could not put everything back "
                          f"and a file changed since: {by_hand(backup_dir)}")
        raise Refusal("; ".join(problems) + "; a rollback puts a backup back only over the files its apply "
                      "replaced or wrote, so this one is not put back: it is not the latest upgrade's backup, or "
                      "a file was changed after that upgrade (the user identity helper's allow, the signing key "
                      "rotation or a hand edit); " + by_hand(backup_dir))
    result, unfinished = last_outcome(backup_dir, backup_dir)
    if result in ("rolled_back", "rolled_back_unhealthy", "rolled_back_reboot") and not unfinished:
        hint = ""
        failed = failed_sync()
        if failed:
            hint = f"; {failed}: reboot the host now"
        elif result != "rolled_back":
            names = " or ".join([SERVICE.label] + [LABELS[name] for name in ready])
            hint = f"; if {names} is still down, {restart_advice(ready)}"
        raise Refusal(f"{backup_dir} was rolled back already (result {result}): its files are back, so nothing was "
                      f"changed{hint}")
    # After a failed sync the reboot is the one next step.
    problems = failed_sync_problems() or lost_record_problems()
    if problems:
        raise Refusal("; ".join(problems) + "; nothing was changed")
    copies = {entry["path"]: copy for entry, copy in entries}
    # For the address the service answers at, which no upgrade changes.
    doc = parse_strict(host_bytes(SERVICE.config), SERVICE.config)
    rollback_id = secrets.token_hex(8)
    report = {"schema": SERVICE.schema, "mode": "rollback", "backup_dir": backup_dir, "rollback_id": rollback_id}
    if SERVICE.binary in copies:
        try:
            report["restoring"] = build_stamp(copies[SERVICE.binary], f"the backup copy of {SERVICE.binary}")
        except Refusal as exc:
            report["restoring"] = str(exc)
    if SERVICE.dependents:
        report["before"] = {"dependents": dependents()}
        now = ready_dependents(report["before"]["dependents"])
        # Those that were ready before the upgrade too: one of them may be
        # down because the upgrade was stopped halfway.
        ready = [name for name in SERVICE.dependents if name in ready or name in now]
    say(f"rollback: putting back {', '.join(copies)} from {backup_dir}", sys.stderr)
    # Written before anything changes, so that check names a rollback that a
    # SIGKILL or a crash stops, and ended by rollback.json with the same ID.
    write_record(backup_dir, ROLLBACK_STARTED, {"schema": SERVICE.schema, "rollback_id": rollback_id,
                                                "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    try:
        restore(report, doc, entries, find_leftovers(), ready)
    except Exception as exc:  # noqa: BLE001 - recorded in the result
        report["result"] = "rollback_failed"
        report["rollback_failure"] = str(exc)
    problem = finish(report, backup_dir, ROLLBACK_RECORD)
    if report["result"] != "rolled_back":
        raise Failed(f"rollback {outcome_text(report, backup_dir, ready)}" + (f"; {problem}" if problem else ""))
    if problem:
        raise Failed(problem)
    say_what_was_down(report["after_rollback"], report.get("before", {}))


# The build.

# --- go build info ---
# Go build info, read from a binary without running it: the Go version, the
# main package and the build settings, as `go version -m` prints them. The
# service upgrade (scripts/internal/remote_alpha_upgrade_service.py), the ES upgrade
# (scripts/internal/remote_alpha_upgrade_es.py) and the ES binary deployment's
# build (scripts/internal/remote_alpha_deploy_es_binaries_build.py) carry this
# block word for word, and a test holds them together. It raises the
# carrier's Refusal.
GO_BUILDINFO_MAGIC = b"\xff Go buildinf:"


def go_uvarint_string(data):
    """(string, rest) of a Go uvarint-length-prefixed string."""
    length = shift = i = 0
    while True:
        if i >= len(data) or shift > 63:
            raise Refusal("the Go build info is truncated")
        byte = data[i]
        i += 1
        length |= (byte & 0x7F) << shift
        if byte < 0x80:
            break
        shift += 7
    if i + length > len(data):
        raise Refusal("the Go build info is truncated")
    return data[i:i + length], data[i + length:]


def go_build_info(blob):
    """(Go version, main package path, {build setting: value}) from a 64-bit
    little-endian ELF Go binary's .go.buildinfo section: what `go version
    -m` reads, read here without running anything. A test keeps the two in
    agreement. Build info that repeats a build setting is refused: go never
    writes one twice, and only one of the two values would be checked."""
    if blob[:6] != b"\x7fELF\x02\x01" or len(blob) < 64:
        raise Refusal("not a 64-bit little-endian ELF file")
    (shoff,) = struct.unpack_from("<Q", blob, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", blob, 0x3A)
    if shentsize != 64 or shstrndx >= shnum or shoff + shnum * 64 > len(blob):
        raise Refusal("the ELF section headers are malformed")

    def section(index):
        name, _, _, _, offset, size = struct.unpack_from("<IIQQQQ", blob, shoff + index * 64)
        return name, offset, size

    def contents(offset, size):
        if offset + size > len(blob):
            raise Refusal("an ELF section lies outside the file")
        return blob[offset:offset + size]

    _, names_at, names_size = section(shstrndx)
    names = contents(names_at, names_size)
    data = None
    for index in range(shnum):
        name, offset, size = section(index)
        if name >= len(names):
            raise Refusal("an ELF section name lies outside its table")
        end = names.find(b"\0", name)
        if end >= 0 and names[name:end] == b".go.buildinfo":
            if data is not None:
                raise Refusal("the binary has two .go.buildinfo sections")
            data = contents(offset, size)
    if data is None or len(data) < 32 or data[:14] != GO_BUILDINFO_MAGIC or not data[15] & 2:
        raise Refusal("the binary carries no Go build info in the inline format of Go 1.18 and later")
    version, rest = go_uvarint_string(data[32:])
    modinfo, _ = go_uvarint_string(rest)
    if len(modinfo) >= 33 and modinfo[-17] == ord("\n"):
        modinfo = modinfo[16:-16]
    try:
        version = version.decode("utf-8")
        lines = modinfo.decode("utf-8").splitlines()
        main = next((line.split("\t")[1] for line in lines if line.startswith("path\t")), None)
        pairs = [line[len("build\t"):].partition("=")[::2] for line in lines if line.startswith("build\t")]
        settings = dict(pairs)
    except (UnicodeDecodeError, IndexError):
        raise Refusal("the Go build info is not readable") from None
    if len(settings) != len(pairs):
        raise Refusal("the Go build info repeats a build setting")
    return version, main, settings


def build_stamp(blob, what):
    """What a binary's own build info says: Go version, main package,
    vcs.revision and vcs.modified."""
    try:
        version, main, settings = go_build_info(blob)
    except Refusal as exc:
        raise Refusal(f"{what}: {exc}") from None
    return {"go_version": version, "main": main, "revision": settings.get("vcs.revision"),
            "modified": settings.get("vcs.modified")}


# The build settings that `go build -trimpath -buildvcs=true`, with the
# build's fixed environment, writes into each binary's build info: every one
# of them, each with this value (None: any value; vcs.revision is held to the
# commit by the stamp), and no other. Any other setting or value, among them
# DefaultGODEBUG, GOEXPERIMENT, -tags, -gcflags or another GOAMD64, would
# change what runs while the stamp still named a clean build of the commit,
# so the builds refuse it, and the upgrades' check and apply refuse a binary
# whose build info records it. Only what the build info records is seen:
# under -trimpath go leaves -ldflags out of it, and it never records
# -overlay or -toolexec, so a binary made elsewhere with any of those passes
# (TestBuildSettingsCheckSeesOnlyWhatTheBuildInfoRecords shows it). The
# builds keep them out of their own binaries by running go with a fixed
# command line and environment.
PAYLOAD_BUILD_SETTINGS = {"-buildmode": "exe", "-compiler": "gc", "-trimpath": "true", "CGO_ENABLED": "0",
                          "GOARCH": "amd64", "GOOS": "linux", "GOAMD64": "v1", "vcs": "git", "vcs.revision": None,
                          "vcs.time": None, "vcs.modified": "false"}


def build_settings_problem(blob, what):
    """Why a binary's build settings are not exactly the ones the remote alpha
    build writes, or None."""
    try:
        _, _, settings = go_build_info(blob)
    except Refusal as exc:
        raise Refusal(f"{what}: {exc}") from None
    other = sorted(f"{key}={value}" for key, value in settings.items()
                   if key not in PAYLOAD_BUILD_SETTINGS or PAYLOAD_BUILD_SETTINGS[key] not in (None, value))
    missing = sorted(key for key in PAYLOAD_BUILD_SETTINGS if key not in settings)
    if not other and not missing:
        return None
    parts = ([f"it carries {', '.join(other)}"] if other else []) + ([f"it lacks {', '.join(missing)}"] if missing else [])
    return f"{what} does not carry exactly the Go build settings the remote alpha build writes: " + "; ".join(parts)
# --- end of go build info ---


# --- build inputs ---
# The build is hermetic by construction (check 4 of the AGS upgrade, U93-1
# and U93-2): go and git work only in a new folder of the build's own, the
# build root, which tempfile.mkdtemp makes in the temporary folder (mode
# 0700, made by that call alone); build refuses a root that carries an
# access control list, so that no account but the builder and root can
# reach anything in it. In the root go gets a new Go cache, module cache,
# GOPATH, HOME and TMPDIR, so no cache of the caller's is used, and git a
# new clone of the commit: git init with no template (so no hook), a git
# config that build writes itself, and git fetch of the commit by its id,
# at depth 1, from the checkout, whose pack transfer hashes every object it
# receives. So the clone holds exactly the commit's files, whatever the
# checkout's objects, refs, worktree and attributes hold. Depth 1 gives the
# clone a shallow file of its own, so that a shallow checkout builds as a
# full one does: go's VCS stamp reads only the commit itself, and without
# the shallow file go's git log fails on the parents a shallow checkout
# lacks. The modules go needs come
# through go's own module download: GOPROXY is the caller's module download
# cache as a file:// proxy, then https://proxy.golang.org (no direct, so no
# version control program runs), and go checks every module's go.mod and
# files against the commit's go.sum (GOFLAGS=-mod=readonly, GOSUMDB=off),
# so that cache only supplies bytes the commit pins. Before go builds,
# build runs go telemetry off with go build's environment, which turns go's
# telemetry off in the root's HOME: go build then writes no counter file and
# starts no telemetry process (go starts that in a session of its own and
# does not wait for it, so the timeout's kill would not reach it, and it
# would write in the root while the build removes it). The binaries are
# built into the root and checked there, and the bytes checked are the
# bytes that write_payload writes into the payload folder.
#
# What still comes from outside the root, which build therefore judges:
# the go program and everything in GOROOT; the folders of BUILD_PATH and
# the git there; the temporary folder the root goes into; the checkout's
# .git and everything in it, whose config must include no other file
# (include, includeIf) and which must name no object store elsewhere
# (alternates, commondir); the folder the payload folder goes into; and
# the commit, by its id. For each, only the builder and root may be able to
# change it: every folder from / down to it must be the builder's or root's
# and writable by neither its group nor others (a folder above it may be,
# when it has the sticky bit, as /tmp has, and so may the temporary folder
# and the folder the payload folder goes into themselves), and so must
# everything in GOROOT and the checkout's .git, with no symbolic link
# there. No access control list may let another account write either: on
# Linux no folder may carry a default ACL, which what is made in it takes
# whatever the umask (an ACL of a file or folder itself is held to its
# group's mode bits, which are judged), and on macOS no entry may let an
# account other than the builder and root write, judged from the list's
# text and from its rights bits, since acl_to_text does not print the
# generic rights the kernel honours. A folder that does not exist yet must
# be one that no other account can make first.
# The rest is the system: git's own programs where git is installed (git
# --exec-path), the shared libraries and the dynamic loader, which build
# does not judge.
#
# What git reads. Every git that build runs (config, rev-parse and ls-tree
# in the checkout; init, fetch with the upload-pack it starts, checkout,
# rev-parse and ls-tree in the clone) and every git that go runs (status,
# log, config, for-each-ref and cat-file in the clone, for the VCS stamp
# and the main module's version) gets HOME set to the root's own empty
# folder and BUILD_GIT_ENV: no system or global git config and no system
# attributes, no replace objects, no optional locks or prompts, and
# core.fsmonitor, hooks and automatic maintenance off at the command scope,
# which no config overrides. So no git here starts maintenance, which git
# 2.47 and later leave running in the background, writing in the clone
# while the root is removed (the fetch also passes --no-auto-gc). In the
# checkout no git reads a worktree file, so none of its attributes or
# filters runs.
#
# What go compiles. build compares the clone's files with the tree of the
# commit itself, by their git blob hashes and modes, after the checkout and
# again after go builds: every file of the commit must be there with its
# content and its executable bit, and nothing else. It also refuses a
# checkout whose tracked files differ from the commit, compared the same
# way, so that what is built is what the caller sees (untracked and ignored
# files do not matter, since the clone does not hold them). go's builds run
# with umask 077. Other files of the commit that a carrier hands on with
# the binaries (files) come from the clone too, each read once and compared
# with the commit's tree by its git blob hash and mode before the clone's
# last comparison, so they are the commit's by construction and never the
# caller's worktree copies. The service upgrade (scripts/internal/remote_alpha_upgrade_service.py),
# the ES upgrade (scripts/internal/remote_alpha_upgrade_es.py) and the ES
# binary deployment's build
# (scripts/internal/remote_alpha_deploy_es_binaries_build.py) carry this
# block word for word, and a test holds them together. hermetic_build runs
# every build, and go_build is the one place where the remote alpha scripts
# run go build (a test refuses one elsewhere). The block raises the
# carrier's Refusal and reads its SUPPORTED_GO_VERSION.
BUILD_PATH = "/usr/bin:/bin"
BUILD_UMASK = 0o077
BUILD_INPUTS_SHOWN = 20
BUILD_GIT_ENV = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_ATTR_NOSYSTEM": "1",
                 "GIT_NO_REPLACE_OBJECTS": "1", "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0",
                 "GIT_CONFIG_COUNT": "4", "GIT_CONFIG_KEY_0": "core.fsmonitor", "GIT_CONFIG_VALUE_0": "false",
                 "GIT_CONFIG_KEY_1": "core.hooksPath", "GIT_CONFIG_VALUE_1": "/dev/null",
                 "GIT_CONFIG_KEY_2": "maintenance.auto", "GIT_CONFIG_VALUE_2": "false",
                 "GIT_CONFIG_KEY_3": "gc.auto", "GIT_CONFIG_VALUE_3": "0"}
# What build reads of the caller's environment: go env gets these and the
# fixed settings below to name GOROOT and the caller's module cache, and
# TMPDIR names the temporary folder the root goes into. With the caller's
# HOME, go's telemetry acts there for go env, outside the root, as for any
# go command of the caller's: its counter files, and the upload process go
# starts unless the caller's mode is off. go build gets none
# of them: only the fixed settings, the root's folders, GOPROXY and
# BUILD_GIT_ENV, so no GOFLAGS, GOPROXY, GOINSECURE or GONOSUMDB of the
# caller's shapes what is built, and PATH is BUILD_PATH. GOWORK=off: without
# it go would also use a go.work file in any folder above the clone, and its
# godebug and replace lines would change the binaries while their build
# info still named a clean build of the commit. GOENV=off: without it go
# would read a go env file ($HOME/.config/go/env), which can set GOPROXY,
# GONOSUMDB, GOEXPERIMENT, GOAMD64 and the like.
BUILD_ENV_KEPT = ("HOME", "GOPATH", "GOMODCACHE", "TMPDIR")
BUILD_ENV_FIXED = {"PATH": BUILD_PATH, "GOTOOLCHAIN": "local", "CGO_ENABLED": "0", "GOOS": "linux",
                   "GOARCH": "amd64", "GOFLAGS": "-mod=readonly", "GOWORK": "off", "GOENV": "off", "GOSUMDB": "off",
                   "LC_ALL": "C"}
BUILD_MODULE_PROXY = "https://proxy.golang.org"
BUILD_ROOT_FOLDERS = ("home", "tmp", "gocache", "gomodcache", "gopath", "out")
BUILD_CLONE_CONFIG = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
# The rights of a macOS access control list entry that change a file, or
# what a folder holds.
BUILD_ACL_WRITE_RIGHTS = frozenset(("write", "append", "add_file", "add_subdirectory", "delete", "delete_child",
                                    "writeattr", "writeextattr", "writesecurity", "chown"))
# Every rights word acl_to_text writes, those that write, those that read
# or look, and synchronize, which does neither; and list, search, add_file
# and add_subdirectory, older names of the bits it writes as read, execute,
# write and append.
BUILD_ACL_RIGHTS = BUILD_ACL_WRITE_RIGHTS | frozenset(("read", "execute", "list", "search", "readattr", "readextattr",
                                                       "readsecurity", "synchronize"))
# The rights bits acl_to_text names (Apple's kauth.h: bits 1 to 13, read to
# chown, and bit 20, synchronize). The kernel also honours generic rights
# (bits 21 to 24), which acl_to_text does not print, and generic write and
# generic all grant every right that writes: so an entry whose rights hold
# any other bit is one build cannot read, whatever its text says.
BUILD_ACL_NAMED_BITS = 0x00103FFE
# The kauth_filesec that acl_copy_ext_native writes: a magic number, the
# owner's and the group's guids, the entry count and the list's flags (44
# bytes), then 24 bytes for each entry: its guid, flags and rights.
BUILD_ACL_FILESEC_MAGIC = 0x012CC16D
# The inheritance flags acl_to_text writes after allow or deny.
BUILD_ACL_FLAGS = frozenset(("inherited", "file_inherit", "directory_inherit", "limit_inherit", "only_inherit"))
BUILD_DARWIN_LIBC = {}


def darwin_acl(path):
    """The extended access control list of path on macOS, read once, as
    (its text as acl_to_text writes it, its bytes as acl_copy_ext_native
    writes them), or ("", b"") when it has none."""
    if not BUILD_DARWIN_LIBC:
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        libc.acl_get_link_np.restype = ctypes.c_void_p
        libc.acl_get_link_np.argtypes = (ctypes.c_char_p, ctypes.c_int)
        libc.acl_to_text.restype = ctypes.c_void_p
        libc.acl_to_text.argtypes = (ctypes.c_void_p, ctypes.c_void_p)
        libc.acl_size.restype = ctypes.c_ssize_t
        libc.acl_size.argtypes = (ctypes.c_void_p,)
        libc.acl_copy_ext_native.restype = ctypes.c_ssize_t
        libc.acl_copy_ext_native.argtypes = (ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ssize_t)
        libc.acl_free.argtypes = (ctypes.c_void_p,)
        BUILD_DARWIN_LIBC["libc"] = libc
    libc = BUILD_DARWIN_LIBC["libc"]
    acl = libc.acl_get_link_np(os.fsencode(path), 0x100)  # ACL_TYPE_EXTENDED
    if not acl:
        err = ctypes.get_errno()
        if err == errno.ENOENT:
            return "", b""
        raise OSError(err, os.strerror(err), path)
    try:
        size = libc.acl_size(acl)
        buf = ctypes.create_string_buffer(max(size, 0))
        size = libc.acl_copy_ext_native(buf, acl, size) if size >= 0 else size
        if size < 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), path)
        text = libc.acl_to_text(acl, None)
        if not text:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), path)
        try:
            return ctypes.string_at(text).decode("utf-8", "replace"), buf.raw[:size]
        finally:
            libc.acl_free(text)
    finally:
        libc.acl_free(acl)


def darwin_acl_bits_problem(ext):
    """Why the macOS access control list ext, the bytes acl_copy_ext_native
    writes (BUILD_ACL_FILESEC_MAGIC's layout, in host order), is not in that
    form or holds an entry with a rights bit acl_to_text does not name, or
    None."""
    count = struct.unpack_from("=I", ext, 36)[0] if len(ext) >= 44 else -1
    if count < 0 or struct.unpack_from("=I", ext, 0)[0] != BUILD_ACL_FILESEC_MAGIC or len(ext) != 44 + 24 * count:
        return f"its access control list is not in the form build reads ({len(ext)} bytes)"
    for i in range(count):
        rights = struct.unpack_from("=I", ext, 44 + 24 * i + 20)[0]
        if rights & ~BUILD_ACL_NAMED_BITS:
            return f"an entry of its access control list holds rights build cannot read ({rights:#010x})"
    return None


def darwin_acl_write_problem(text, builder):
    """Why the macOS access control list text lets an account other than
    builder and root write, or None. A text that is not empty starts with
    the line acl_to_text writes first, !#acl 1, and each entry after it
    reads tag:uuid:name:id:allow|deny[,flags]:rights, the flags being how
    the entry is inherited and the rights words of BUILD_ACL_RIGHTS; it is
    read from its end, since a name may hold a colon. What does not read so
    is refused, an unknown or empty rights word too. An entry for others to
    inherit counts as their own: what is made in the folder takes it."""
    lines = text.splitlines()
    if lines and lines[0] != "!#acl 1":
        return f"its access control list is not in the form build reads ({lines[0]})"
    for line in lines[1:]:
        if not line.strip():
            continue
        fields = line.split(":")
        kind = fields[-2].split(",") if len(fields) >= 6 else [""]
        rights = set(fields[-1].split(","))
        if kind[0] not in ("allow", "deny") or not set(kind[1:]) <= BUILD_ACL_FLAGS or not rights <= BUILD_ACL_RIGHTS:
            return f"its access control list holds an entry build cannot read ({line})"
        if kind[0] != "allow" or not rights & BUILD_ACL_WRITE_RIGHTS:
            continue
        if fields[0] == "user" and fields[-3] in ("0", str(builder)):
            continue
        return f"an entry of its access control list lets another account write ({line})"
    return None


def build_acl_problem(path, st, builder, any_list=False):
    """Why an access control list of path (st: its lstat) could let an
    account other than builder and root change it or what is made in it, or
    None. any_list: any access control list at all."""
    if stat.S_ISLNK(st.st_mode):
        return None
    try:
        if sys.platform.startswith("linux"):
            names = ["system.posix_acl_default"] if stat.S_ISDIR(st.st_mode) else []
            if any_list:
                names.insert(0, "system.posix_acl_access")
            for name in names:
                try:
                    os.getxattr(path, name, follow_symlinks=False)
                except OSError as exc:
                    if exc.errno in (errno.ENODATA, errno.ENOTSUP):
                        continue
                    raise
                if name == "system.posix_acl_default":
                    return f"{path} carries a default access control list, which what is made in it takes"
                return f"{path} carries an access control list"
        elif sys.platform == "darwin":
            text, ext = darwin_acl(path)
            if text and any_list:
                return f"{path} carries an access control list"
            problem = (darwin_acl_bits_problem(ext) or darwin_acl_write_problem(text, builder)) if text else None
            if problem:
                return f"{path}: {problem}"
    except OSError as exc:
        return f"{path}: its access control list cannot be read ({exc.strerror})"
    return None



# A macOS volume mounted with ownership ignored (MNT_IGNORE_OWNERSHIP of
# statfs's f_flags, Finder's "Ignore ownership on this volume", mount's
# noowners, hdiutil's -owners off) reports every file to an account other
# than root as owned by that account (xnu bsd/vfs/kpi_vfs.c,
# vnode_attr_handle_uid_and_gid: uid 99 becomes the caller's uid), so the
# owner check passes there for every account, and every account may change
# what it holds (RT95-4 of the red-team of PR 95). build_path_problems
# refuses a folder or file on such a volume. statfs is read through
# libSystem with the layout of xnu's bsd/sys/mount.h for 64-bit inodes
# (__DARWIN_STRUCT_STATFS64; the symbol statfs$INODE64 on x86_64, statfs on
# arm64): f_bsize at byte 0, f_flags at 64, f_fstypename (16 bytes) at 72,
# f_mntonname (MAXPATHLEN, 1024 bytes) at 88, 2168 bytes in all. A layout
# that does not read so is refused, as is a statfs that fails.
BUILD_STATFS_SIZE = 2168
BUILD_STATFS_FLAGS_AT = 64
BUILD_STATFS_FSTYPENAME_AT = 72
BUILD_STATFS_MNTONNAME_AT = 88
BUILD_MNT_IGNORE_OWNERSHIP = 0x00200000
BUILD_DARWIN_STATFS = {}


def statfs_fields(raw):
    """(f_flags, f_mntonname) of raw, a macOS struct statfs as
    BUILD_STATFS_SIZE bytes in host order; raises ValueError when raw does
    not read as that layout."""
    if len(raw) != BUILD_STATFS_SIZE:
        raise ValueError(f"{len(raw)} bytes")
    bsize = struct.unpack_from("=I", raw, 0)[0]
    flags = struct.unpack_from("=I", raw, BUILD_STATFS_FLAGS_AT)[0]
    fstype = raw[BUILD_STATFS_FSTYPENAME_AT:BUILD_STATFS_MNTONNAME_AT]
    mnt = raw[BUILD_STATFS_MNTONNAME_AT:BUILD_STATFS_MNTONNAME_AT + 1024]
    name = fstype.split(b"\0", 1)[0]
    if (not bsize or b"\0" not in fstype or not name or not all(c.isalnum() or c in "_-" for c in name.decode("ascii", "replace"))
            or b"\0" not in mnt or not mnt.startswith(b"/")):
        raise ValueError(f"f_bsize {bsize}, f_fstypename {fstype!r}, f_mntonname {mnt[:64]!r}")
    return flags, os.fsdecode(mnt.split(b"\0", 1)[0])


def darwin_statfs(path):
    """(f_flags, f_mntonname) of the volume that holds path, by statfs on
    macOS (statfs_fields)."""
    if not BUILD_DARWIN_STATFS:
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        call = getattr(libc, "statfs$INODE64" if os.uname().machine == "x86_64" else "statfs")
        call.restype = ctypes.c_int
        call.argtypes = (ctypes.c_char_p, ctypes.c_char_p)
        BUILD_DARWIN_STATFS["statfs"] = call
    buf = ctypes.create_string_buffer(BUILD_STATFS_SIZE)
    if BUILD_DARWIN_STATFS["statfs"](os.fsencode(path), buf) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), path)
    return statfs_fields(buf.raw)


# How build_path_problems reads a volume's flags: statfs on macOS; no other
# system ignores ownership so.
BUILD_VOLUME_FLAGS = darwin_statfs if sys.platform == "darwin" else None


def build_volume_problem(path):
    """Why the volume that holds path (a folder or regular file, not a link)
    lets every account own what it holds, or None (BUILD_VOLUME_FLAGS)."""
    try:
        flags, mnt = BUILD_VOLUME_FLAGS(path)
    except OSError as exc:
        return f"{path}: whether its volume ignores ownership cannot be read ({exc.strerror})"
    except ValueError as exc:
        return f"{path}: whether its volume ignores ownership cannot be read (statfs does not read as build reads it: {exc})"
    if flags & BUILD_MNT_IGNORE_OWNERSHIP:
        return (f"{path} lies on a volume that ignores ownership (mounted on {mnt}), where every account "
                f"sees itself as the owner of every file")
    return None

def build_path_problems(path, builder, kind="folder", walk=False, sticky_ok=False):
    """Why an account other than builder and root could change path (a
    folder, or with kind "file" a regular file), or []. walk: everything in
    the folder too. sticky_ok: the folder itself may be writable by others
    when it has the sticky bit.

    The path is followed one name at a time, as the kernel follows it: each
    symbolic link on the way is read and its target followed from the folder
    that holds the link (from / when the target is absolute), and ".." goes
    up from the folder reached so far, which after a link is where the link
    led. Every folder and link reached is judged, so a link in the middle of
    a path, and the folder that holds it, are judged too, however many links
    the path passes through (RT95-1 of the red-team of PR 95). A folder is
    judged by its name first, so that no other account can put something else
    there, and then from inside, by its entry ".", as the build finds it. On
    macOS a folder or file on a volume that ignores ownership is refused
    (build_volume_problem, RT95-4)."""
    if not isinstance(path, str) or not os.path.isabs(path):
        return [f"{path!r} is not an absolute path"]
    problems = []
    judged = set()
    volumes = set()

    def judge(shown, st, sticky):
        look = (shown, sticky, st.st_dev, st.st_ino)
        if look in judged:
            return
        judged.add(look)
        # Once for each volume reached, by its first folder or file: a
        # link lies on the volume of the folder that holds it.
        if BUILD_VOLUME_FLAGS and not stat.S_ISLNK(st.st_mode) and st.st_dev not in volumes:
            volumes.add(st.st_dev)
            volume = build_volume_problem(shown)
            if volume:
                problems.append(volume)
        if st.st_uid not in (0, builder):
            problems.append(f"{shown} belongs to uid {st.st_uid}")
        mode = stat.S_IMODE(st.st_mode)
        if not stat.S_ISLNK(st.st_mode) and mode & 0o022 and not (sticky and mode & stat.S_ISVTX):
            problems.append(f"{shown} is writable by its group or others ({mode:04o})")
        acl = build_acl_problem(shown, st, builder)
        if acl:
            problems.append(acl)

    def found():
        return list(dict.fromkeys(problems))

    names = [name for name in path.split("/") if name]
    real = "/"
    links = 0
    try:
        judge("/", os.lstat("/"), True)
        while names:
            name = names.pop(0)
            if name == ".":
                continue
            if name == "..":
                real = os.path.dirname(real)
                continue
            shown = os.path.join(real, name)
            try:
                st = os.lstat(shown)
            except FileNotFoundError:
                # Not there yet: judged below by the folder it would go in.
                names.insert(0, name)
                break
            if stat.S_ISLNK(st.st_mode):
                judge(shown, st, False)
                links += 1
                if links > 40:
                    return found() + [f"{path}: too many symbolic links on the way"]
                target = os.readlink(shown)
                if target.startswith("/"):
                    real = "/"
                names = [part for part in target.split("/") if part] + names
            elif stat.S_ISDIR(st.st_mode):
                judge(shown, st, True)
                judge(shown, os.stat(os.path.join(shown, ".")), True)
                real = shown
            elif names:
                return found() + [f"{shown} is not a folder"]
            else:
                real = shown
        if names:
            if kind == "file":
                return found() + [f"{path} does not exist"]
            mode = stat.S_IMODE(os.stat(os.path.join(real, ".")).st_mode)
            if mode & 0o022 and mode & stat.S_ISVTX:
                problems.append(f"{path} does not exist, and another account could make it first in {real}")
            return found()
        st = inside = os.lstat(real)
        if stat.S_ISDIR(st.st_mode):
            inside = os.stat(os.path.join(real, "."))
    except OSError as exc:
        return found() + [f"{exc.filename or path}: {exc.strerror}"]
    # Where the path leads, judged as the path itself.
    if kind == "file":
        if not stat.S_ISREG(st.st_mode):
            problems.append(f"{real} is not a regular file")
        judge(real, st, False)
    elif not stat.S_ISDIR(st.st_mode):
        return found() + [f"{real} is not a folder"]
    else:
        judge(real, st, sticky_ok)
        judge(real, inside, sticky_ok)
    if walk:
        def walk_error(exc):
            problems.append(f"{exc.filename}: {exc.strerror}")

        for top, dirs, files in os.walk(real, onerror=walk_error):
            for name in dirs + files:
                entry = os.path.join(top, name)
                try:
                    st = inside = os.lstat(entry)
                    if stat.S_ISDIR(st.st_mode):
                        inside = os.stat(os.path.join(entry, "."))
                except OSError as exc:
                    problems.append(f"{entry}: {exc.strerror}")
                    continue
                if stat.S_ISLNK(st.st_mode):
                    problems.append(f"{entry} is a symbolic link")
                elif not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
                    problems.append(f"{entry} is neither a folder nor a regular file")
                else:
                    judge(entry, st, False)
                    judge(entry, inside, False)
    return found()


def build_input_problems(builder, goroot, tmpdir, checkout, out_dir):
    """Why an account other than builder and root could change what the
    build takes from outside its root, or the payload folder before root
    takes it, or []. goroot: GOROOT, as go env names it; tmpdir: the
    temporary folder the root goes into; checkout: the checkout whose commit
    is built; out_dir: the payload folder."""
    if not isinstance(goroot, str):
        return ["go env did not name GOROOT"]
    problems = [f"GOROOT: {p}" for p in build_path_problems(goroot, builder, walk=True)]
    for folder in BUILD_PATH.split(os.pathsep):
        problems += [f"PATH: {p}" for p in build_path_problems(folder, builder)]
    git = shutil.which("git", path=BUILD_PATH)
    if git is None:
        problems.append(f"PATH: there is no git in {BUILD_PATH}")
    else:
        problems += [f"git: {p}" for p in build_path_problems(git, builder, kind="file")]
    problems += [f"the temporary folder: {p}" for p in build_path_problems(tmpdir, builder, sticky_ok=True)]
    dot_git = os.path.join(checkout, ".git")
    if not os.path.isdir(dot_git) or os.path.islink(dot_git):
        problems.append(f"the checkout: {dot_git} is not a folder")
    else:
        problems += [f"the checkout: {p}" for p in build_path_problems(dot_git, builder, walk=True)]
    for name in ("objects/info/alternates", "commondir"):
        if os.path.lexists(os.path.join(dot_git, name)):
            problems.append(f"the checkout: {os.path.join(dot_git, name)} names a folder of another repository")
    problems += [f"the payload folder: {p}"
                 for p in build_path_problems(os.path.dirname(out_dir), builder, sticky_ok=True)]
    return problems


def build_inputs_refusal(problems):
    shown = "; ".join(problems[:BUILD_INPUTS_SHOWN])
    more = f" (and {len(problems) - BUILD_INPUTS_SHOWN} more)" if len(problems) > BUILD_INPUTS_SHOWN else ""
    return ("an account other than the builder and root could change what go builds from: " + shown + more +
            "; make each folder named here the builder's or root's, not writable by its group or others and with "
            "no access control list that lets another account write (setfacl -k takes a default one off on "
            "Linux, chmod -N every one on macOS), or point TMPDIR at another folder; nothing was built")


def build_git_env(home):
    """The environment build runs git with: BUILD_GIT_ENV and home as
    HOME."""
    return dict(BUILD_GIT_ENV, PATH=BUILD_PATH, LC_ALL="C", HOME=home)


def build_run(args, env, cwd, timeout=300):
    """Run a program of the build with no input and return its
    CompletedProcess; raises the carrier's Refusal when it does not start or
    finish."""
    try:
        return subprocess.run(args, env=env, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=timeout, close_fds=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refusal(f"{os.path.basename(args[0])} {args[1]} did not run: {exc}") from None


def build_git(args, env, cwd):
    """Run git with args in cwd and return what it printed; raises the
    carrier's Refusal when it fails."""
    proc = build_run([shutil.which("git", path=BUILD_PATH) or "git"] + args, env, cwd)
    if proc.returncode != 0:
        raise Refusal(f"git {args[0]} in {cwd} failed: {proc.stderr.decode(errors='replace').strip()[:300]}")
    return proc.stdout.decode(errors="replace")


def checkout_config_problems(checkout, env):
    """Why the git config of the checkout names another file, or []."""
    config = os.path.join(checkout, ".git", "config")
    proc = build_run([shutil.which("git", path=BUILD_PATH) or "git", "config", "--file", config, "--no-includes",
                      "--name-only", "--list"], env, checkout)
    if proc.returncode != 0:
        return [f"the checkout: git cannot read {config}: {proc.stderr.decode(errors='replace').strip()[:200]}"]
    names = sorted({name for name in proc.stdout.decode(errors="replace").splitlines()
                    if name.lower().startswith(("include.", "includeif."))})
    if names:
        return [f"the checkout: {config} includes other files ({', '.join(names)})"]
    return []


def go_build(go, env, repo, out, package):
    """Build package of the clone at repo into out, with -trimpath and the
    VCS stamp, go's environment env and umask BUILD_UMASK, in a process
    group of its own that is killed if go outlives 15 minutes. Raises the
    carrier's Refusal when go does not start or fails, with the first 400
    characters of what go said other than its "go: downloading" lines: a
    new module cache gives one for each module, and the cause follows
    them."""
    try:
        proc = subprocess.Popen([go, "build", "-trimpath", "-buildvcs=true", "-o", out, package], env=env, cwd=repo,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True, close_fds=True, umask=BUILD_UMASK)
    except OSError as exc:
        raise Refusal(f"go build {package} did not start: {exc.strerror}") from None
    try:
        _, err = proc.communicate(timeout=900)
    except BaseException as exc:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        proc.wait()
        if isinstance(exc, subprocess.TimeoutExpired):
            raise Refusal(f"go build {package} did not finish within 900 s") from None
        raise
    if proc.returncode != 0:
        said = "\n".join(line for line in err.decode(errors="replace").splitlines()
                         if not line.startswith("go: downloading "))
        raise Refusal(f"go build {package} failed: {said.strip()[:400]}")


def blob_problem(path, mode, oid):
    """Why the file at path is not the blob oid with git mode mode, or
    None. It opens nothing but a regular file, and follows no link."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    except FileNotFoundError:
        return "is missing"
    except OSError:
        return "differs from the commit"
    try:
        st = os.fstat(fd)
        if mode not in (b"100644", b"100755") or not stat.S_ISREG(st.st_mode) or \
                bool(st.st_mode & stat.S_IXUSR) != (mode == b"100755"):
            return "differs from the commit"
        handle = os.fdopen(fd, "rb")
        fd = None
    finally:
        if fd is not None:
            os.close(fd)
    with handle:
        data = handle.read()
    digest = hashlib.new("sha1" if len(oid) == 40 else "sha256", b"blob %d\0" % len(data) + data)
    return None if digest.hexdigest() == oid else "differs from the commit"


def clone_tree_problems(repo, git_env, tracked_only=False):
    """Why the files of the clone at repo are not exactly the tree of its
    HEAD commit, or []. Compared here by git blob hashes and modes, not
    asked of git status. tracked_only: only whether each file of the commit
    is there as the commit has it (a checkout's untracked and ignored files
    do not matter); a submodule or a link of the commit is left to the
    clone's comparison."""
    proc = build_run([shutil.which("git", path=BUILD_PATH) or "git", "ls-tree", "-r", "-z", "--full-tree", "HEAD"],
                     git_env, repo)
    if proc.returncode != 0:
        return [f"git ls-tree failed: {proc.stderr.decode(errors='replace').strip()[:200]}"]
    want = {}
    for record in proc.stdout.split(b"\0"):
        if record:
            meta, _, name = record.partition(b"\t")
            fields = meta.split(b" ")
            if len(fields) != 3 or not name:
                return [f"git ls-tree printed {record[:200]!r}"]
            want[name] = (fields[0], fields[2].decode("ascii", "replace"))
    top = os.fsencode(repo)
    problems = []
    if tracked_only:
        for rel, (mode, oid) in want.items():
            if mode in (b"100644", b"100755"):
                problem = blob_problem(os.path.join(top, rel), mode, oid)
                if problem:
                    problems.append(f"{os.fsdecode(rel)} {problem}")
        return problems
    seen = set()
    for folder, dirs, files in os.walk(top):
        if folder == top:
            dirs[:] = [name for name in dirs if name != b".git"]
            files = [name for name in files if name != b".git"]
        for name in dirs + files:
            path = os.path.join(folder, name)
            rel = os.path.relpath(path, top)
            if stat.S_ISDIR(os.lstat(path).st_mode):
                continue
            if rel not in want:
                problems.append(f"{os.fsdecode(rel)} is not in the commit")
                continue
            seen.add(rel)
            problem = blob_problem(path, *want[rel])
            if problem:
                problems.append(f"{os.fsdecode(rel)} {problem}")
    for rel, (mode, _) in want.items():
        if rel not in seen:
            what = "is a submodule, which build does not take" if mode == b"160000" else "is missing"
            problems.append(f"{os.fsdecode(rel)} {what}")
    return problems


def clone_tree_refusal(problems, after=False):
    shown = "; ".join(problems[:BUILD_INPUTS_SHOWN])
    more = f" (and {len(problems) - BUILD_INPUTS_SHOWN} more)" if len(problems) > BUILD_INPUTS_SHOWN else ""
    if after:
        return "the build's clone changed while go built: " + shown + more
    return "the build's clone of the commit is not the commit: " + shown + more + "; nothing was built"


def checkout_changes_refusal(problems, commit):
    shown = "; ".join(problems[:BUILD_INPUTS_SHOWN])
    more = f" (and {len(problems) - BUILD_INPUTS_SHOWN} more)" if len(problems) > BUILD_INPUTS_SHOWN else ""
    return (f"the checkout changes files of commit {commit}, which is what the build builds: " + shown + more +
            "; commit or stash the changes; nothing was built")


def clone_files(clone, git_env, names):
    """The bytes and git mode of each path of names in the build's clone,
    {name: (bytes, b"100644" or b"100755")}, each read once and compared with
    the clone's commit by its git blob hash and mode; it follows no link."""
    git = shutil.which("git", path=BUILD_PATH) or "git"
    proc = build_run([git, "ls-tree", "-z", "--full-tree", "HEAD", "--"] + list(names), git_env, clone)
    if proc.returncode != 0:
        raise Refusal(f"git ls-tree failed: {proc.stderr.decode(errors='replace').strip()[:200]}")
    want = {}
    for record in proc.stdout.split(b"\0"):
        if record:
            meta, _, name = record.partition(b"\t")
            fields = meta.split(b" ")
            if len(fields) == 3:
                want[os.fsdecode(name)] = (fields[0], fields[2].decode("ascii", "replace"))
    copies = {}
    for name in names:
        mode, oid = want.get(name, (None, None))
        if mode not in (b"100644", b"100755"):
            raise Refusal(f"{name} is not a file of the commit")
        try:
            fd = os.open(os.path.join(clone, name), os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0) |
                         getattr(os, "O_CLOEXEC", 0))
        except OSError as exc:
            raise Refusal(f"the build's clone: {name}: {exc.strerror}") from None
        with os.fdopen(fd, "rb") as handle:
            st = os.fstat(handle.fileno())
            data = handle.read()
        digest = hashlib.new("sha1" if len(oid) == 40 else "sha256", b"blob %d\0" % len(data) + data).hexdigest()
        if not stat.S_ISREG(st.st_mode) or digest != oid or bool(st.st_mode & stat.S_IXUSR) != (mode == b"100755"):
            raise Refusal(clone_tree_refusal([f"{name} differs from the commit"], after=True))
        copies[name] = (data, mode)
    return copies


def remove_build_root(root):
    """Remove the build root, where go makes the module cache read-only."""
    for top, dirs, _ in os.walk(root):
        for name in dirs:
            path = os.path.join(top, name)
            try:
                if not os.path.islink(path):
                    os.chmod(path, 0o700)
            except OSError:
                pass
    shutil.rmtree(root, ignore_errors=True)


def hermetic_build(go, checkout, commit, out_dir, packages, check_binary, files=()):
    """Build each (name, package) of packages, a main package of commit as
    the checkout at checkout holds it, with the go program go, in a new
    build root, and return ({name: the binary's bytes}, the Go version,
    clone_files of files). out_dir: the payload folder the carrier makes
    next; check_binary(name, data) raises the carrier's Refusal for a binary
    it does not take; files: other paths of the commit the carrier hands on,
    taken from the build's clone (clone_files)."""
    builder = os.geteuid()
    problems = [f"the go program: {p}" for p in build_path_problems(go, builder, kind="file")]
    if problems:
        raise Refusal(build_inputs_refusal(problems))
    caller = {key: os.environ[key] for key in BUILD_ENV_KEPT if key in os.environ}
    probe = dict(caller, **BUILD_ENV_FIXED)
    proc = build_run([go, "env", "GOVERSION"], probe, checkout)
    version = proc.stdout.decode(errors="replace").strip()
    if proc.returncode != 0 or version != SUPPORTED_GO_VERSION:
        found = version or proc.stderr.decode(errors="replace").strip()[:200]
        raise Refusal(f"the build needs {SUPPORTED_GO_VERSION}, found {found!r}")
    proc = build_run([go, "env", "-json", "GOROOT", "GOMODCACHE"], probe, checkout)
    try:
        go_env = json.loads(proc.stdout.decode()) if proc.returncode == 0 else None
    except ValueError:
        go_env = None
    if not isinstance(go_env, dict) or not all(isinstance(go_env.get(key), str) for key in ("GOROOT", "GOMODCACHE")):
        raise Refusal(build_inputs_refusal(["go env did not name GOROOT and GOMODCACHE"]))
    tmpdir = caller.get("TMPDIR") or "/tmp"
    problems = build_input_problems(builder, go_env["GOROOT"], tmpdir, checkout, out_dir)
    if problems:
        raise Refusal(build_inputs_refusal(problems))
    root = tempfile.mkdtemp(prefix="remote-alpha-build-", dir=tmpdir)
    try:
        st = os.lstat(root)
        if st.st_uid != builder or stat.S_IMODE(st.st_mode) != 0o700:
            problems.append(f"the build root: {root} is not the builder's alone ({stat.S_IMODE(st.st_mode):04o}, "
                            f"uid {st.st_uid})")
        acl = build_acl_problem(root, st, builder, any_list=True)
        if acl:
            problems.append(f"the build root: {acl}")
        if problems:
            raise Refusal(build_inputs_refusal(problems))
        folders = {name: os.path.join(root, name) for name in BUILD_ROOT_FOLDERS}
        for path in folders.values():
            os.mkdir(path, 0o700)
        clone = os.path.join(root, "clone")
        git_env = build_git_env(folders["home"])
        problems = checkout_config_problems(checkout, git_env)
        if problems:
            raise Refusal(build_inputs_refusal(problems))
        head = build_git(["rev-parse", "--verify", "HEAD"], git_env, checkout).strip()
        if head != commit:
            raise Refusal(f"the checkout is at {head or '?'}, not {commit}")
        problems = clone_tree_problems(checkout, git_env, tracked_only=True)
        if problems:
            raise Refusal(checkout_changes_refusal(problems, commit))
        build_git(["init", "--quiet", "--template=", clone], git_env, root)
        with open(os.path.join(clone, ".git", "config"), "w", encoding="utf-8") as handle:
            handle.write(BUILD_CLONE_CONFIG)
        build_git(["fetch", "--quiet", "--no-tags", "--no-auto-gc", "--depth=1", checkout, commit], git_env, clone)
        build_git(["checkout", "--quiet", "--detach", commit], git_env, clone)
        head = build_git(["rev-parse", "--verify", "HEAD"], git_env, clone).strip()
        if head != commit:
            raise Refusal(f"the build's clone is at {head or '?'}, not {commit}")
        problems = clone_tree_problems(clone, git_env)
        if problems:
            raise Refusal(clone_tree_refusal(problems))
        proxy = BUILD_MODULE_PROXY
        seed = os.path.join(go_env["GOMODCACHE"], "cache", "download")
        if os.path.isabs(seed) and os.path.isdir(seed) and all(c.isalnum() or c in "/._-+~@" for c in seed):
            proxy = "file://" + seed + "," + proxy
        env = dict(BUILD_ENV_FIXED, HOME=folders["home"], TMPDIR=folders["tmp"], GOCACHE=folders["gocache"],
                   GOMODCACHE=folders["gomodcache"], GOPATH=folders["gopath"], GOPROXY=proxy, **BUILD_GIT_ENV)
        proc = build_run([go, "telemetry", "off"], env, folders["home"])
        if proc.returncode != 0:
            raise Refusal(f"go telemetry off failed: {proc.stderr.decode(errors='replace').strip()[:400]}")
        blobs = {}
        for name, package in packages:
            out = os.path.join(folders["out"], name)
            go_build(go, env, clone, out, package)
            with open(out, "rb") as handle:
                blobs[name] = handle.read()
            check_binary(name, blobs[name])
        copies = clone_files(clone, git_env, files) if files else {}
        problems = clone_tree_problems(clone, git_env)
        if problems:
            raise Refusal(clone_tree_refusal(problems, after=True))
        return blobs, version, copies
    finally:
        remove_build_root(root)


def write_payload(out_dir, blobs):
    """Make the payload folder out_dir and write each binary of blobs into
    it, mode 0755; return their SHA-256s."""
    os.mkdir(out_dir, 0o755)
    sums = {}
    for name, data in blobs.items():
        fd = os.open(os.path.join(out_dir, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o755)
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), 0o755)
            handle.write(data)
        sums[name] = hashlib.sha256(data).hexdigest()
    return sums
# --- end of build inputs ---


def check_payload_binary(name, blob, commit):
    """Refuse a binary of the payload whose own build info does not name a
    clean build of its package at commit with the supported Go, or
    carries build settings other than the build's (the go build info
    block)."""
    package = {entry[0]: entry[1] for entry in SERVICE.payload}[name]
    stamp = build_stamp(blob, name)
    want = {"go_version": SUPPORTED_GO_VERSION, "main": "execution-substrate/" + package[2:],
            "revision": commit, "modified": "false"}
    if stamp != want:
        raise Refusal(f"{name} does not carry the commit as a clean build: {stamp}")
    problem = build_settings_problem(blob, name)
    if problem:
        raise Refusal(problem)


def cmd_build(args):
    """Build the payload of the commit of this checkout (unprivileged), in a
    new build root (the build inputs block)."""
    repo = os.path.dirname(SCRIPTS_DIR)
    out_dir = os.path.abspath(args.out)
    if out_dir == repo or out_dir.startswith(repo + os.sep):
        raise Refusal("the payload folder must be outside the checkout")
    if not valid_commit(args.commit):
        raise Refusal("the commit must be a full lower-case 40-character SHA-1")
    if os.path.lexists(out_dir):
        raise Refusal(f"the payload folder {out_dir} already exists (File exists); name a new one")
    blobs, version, _ = hermetic_build(args.go, repo, args.commit, out_dir, [(name, package) for name, package, _ in SERVICE.payload],
                                    lambda name, blob: check_payload_binary(name, blob, args.commit))
    sums = write_payload(out_dir, blobs)
    prov = {"schema": SERVICE.payload_schema, "commit": args.commit, "go_version": version, "vcs_modified": False,
            "sha256": sums, "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    write_new_file(os.path.join(out_dir, PROVENANCE), (json.dumps(prov, indent=2, sort_keys=True) + "\n").encode(),
                   0o644)
    say(json.dumps(prov, indent=2, sort_keys=True))


def service_argument(parser):
    parser.add_argument("--service", required=True, choices=sorted(SERVICES), help="the service to upgrade")


def main(argv):
    parser = argparse.ArgumentParser(prog="remote_alpha_upgrade_service.sh")
    parser.add_argument("--host-root", default="/", help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="command", required=True)
    for name, func in (("check", cmd_check), ("apply", cmd_apply)):
        sp = sub.add_parser(name)
        service_argument(sp)
        sp.add_argument("--payload", required=True)
        sp.add_argument("--commit", required=True)
        sp.set_defaults(func=func)
    rb = sub.add_parser("rollback")
    service_argument(rb)
    rb.add_argument("--backup-dir", required=True)
    rb.set_defaults(func=cmd_rollback)
    bd = sub.add_parser("build")
    service_argument(bd)
    bd.add_argument("--out", required=True)
    bd.add_argument("--commit", required=True)
    bd.add_argument("--go", default="/usr/local/go/bin/go")
    bd.set_defaults(func=cmd_build)
    args = parser.parse_args(argv)
    choose_service(args.service)
    if not os.path.isabs(args.host_root):
        print(f"remote alpha {SERVICE.label} upgrade refused: --host-root must be absolute", file=sys.stderr)
        return 2
    set_host_root(args.host_root)
    try:
        if args.command != "build":
            require_root()
        require_checkout_only_owner_can_change()
        args.func(args)
    except Refusal as exc:
        say(f"remote alpha {SERVICE.label} upgrade refused: {exc}", sys.stderr)
        return 1
    except Interrupted as exc:
        say(f"remote alpha {SERVICE.label} upgrade refused: {exc} before any change; nothing was changed", sys.stderr)
        return 1
    except Failed as exc:
        say(f"remote alpha {SERVICE.label} upgrade: {exc}", sys.stderr)
        return 1
    except OSError as exc:
        say(f"remote alpha {SERVICE.label} upgrade stopped: {exc}", sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
