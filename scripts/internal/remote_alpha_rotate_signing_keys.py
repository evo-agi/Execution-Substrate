#!/usr/bin/env -S python3 -I
"""Remote Alpha signing key rotation: give the box's AGS and EGS new keys.

This file is the implementation behind scripts/remote_alpha_rotate_signing_keys.sh.
AGS seals artifact evidence with its signer key and EGS signs the runtime
trust policy with its own; ES verifies both with the public keys in its
verification group (.docs/system_overview/configuration.md, "Signing keys").
This rotation replaces both keys on one host, in ags.json, egs.json and
es.json together, and retires ARS's index, whose every record is sealed with
a key the rotation retires:

  check     (root, read-only) read the configs, ARS's index, the units and
            the backups; check that the configs agree with each other, that
            each unit starts with its config, that ARS, EGS, AGS and ES run
            and answer, that the secret store signs with the new keys, and
            that no earlier rotation was left half done; and print every
            change apply would make
  apply     (root) check; back the three configs up; write AGS's and EGS's
            new signers, each the newest key the secret store has for it,
            EGS's allow list (the new AGS key ID instead of the old one, the
            old one revoked, the publication revision one higher), ES's four
            verification keys and every workload grant's signer key ID; stop
            ES, AGS and ARS; move ARS's index into the backup and give ARS an
            empty one; restart ARS, EGS, AGS and ES, and check that all
            four run and answer; on any failure or interrupting signal, put
            the backup back and restart them again
  rollback  (root) put a backup back and start the services again, or
            remove the folder an apply stopped before it changed anything;
            it records its start (rollback-started.json) before it changes
            anything and its end, with the same ID, in rollback.json, and it
            refuses a backup whose files a rollback already put back

apply and rollback also hold the user identity helper's lock
(/run/execution-substrate-remote-alpha-user-identity.lock) for their whole
run, from before their first read of a config: that helper, the ES upgrade,
the service upgrade, the ES config/TLS preparation, the ARS and EGS
hardening and the recovery reissue write a service config too and take the
same lock, so none of them writes a config between this run's read and write
of it, and no rollback of theirs or of this run puts back a config the other
wrote. While another run holds it, apply and rollback refuse and
change nothing.

This rotation makes no key and never sees a private one. The keys are made
inside the secret store, by `scripts/vault_setup.sh configure
--new-signing-key ags --new-signing-key egs`, which writes their names and
public halves, the oldest first, into
/etc/execution-substrate/secret-store/ags.json and egs.json. The rotation
moves each service from the key its config names to the last one there, and
refuses when that is the key in use. The key ID that ES and EGS know a key by
is the role, a hyphen, and the first 16 hex digits of the SHA-256 of the
public key. The old key stays in the store, so a rollback can sign with it.
AGS and EGS listen only once the store has signed with the key their config
names, so both answering after the restart shows that the new keys work. A
store that is sealed or does not take their login would show only then, with
the services stopped. So check and apply have `scripts/vault_setup.sh check
--newest-signing-keys` try both keys first, as the users and the groups that
the units name, and with all that the services ask for when they start.
The keys that it tried are those that apply writes: both read the same files,
and the rotation refuses when they changed meanwhile. When the services do not
come back after a rollback, the store is asked about its newest keys again, and
the message says what it says.

After `scripts/vault_setup.sh init` has made a new store, AGS and EGS name keys
that it does not have. They cannot sign any more, and after a restart they,
and ES, do not even start. `check --new-store` and `apply --new-store` are for
such a host: they take a key in use that is not among those of the store, and
services that do not run or answer before. All else is the same, so ES no
longer accepts what the earlier keys sign, also when somebody has a copy of
one. A rollback puts configs back that only the earlier store fits.

A host set up before the secret store has its keys in ags.json and egs.json
themselves (signer.private_key_hex, and no secret_store). The rotation moves
such a host to the store: it takes the newest key there and adds the way to
the store. The binaries that read the new configs refuse the old ones and the
other way around, so they have to be in place before apply, which restarts the
services (.docs/system_overview/remote_supported_host_alpha.md, "Remote
Signing Key Rotation"). The backup of that one rotation holds the old private
keys.

ES starts listening only after it has fetched EGS's trust policy and
verified it with verification.trust_model (es/app/app.go, Start), so ES
answering after the restart shows that the new EGS key and ES agree. ES
refuses evidence sealed with the old AGS key from then on. Those artifacts
are published again from their sources through AGS when they are still
needed, never re-signed: ARS keeps one record per artifact digest
(.docs/system_overview/contracts.md, section 6), and the index this rotation
moves into the backup is what lets ARS take the new record.

Everything refuses what it does not recognise rather than guess.
"""

import argparse
import errno
import fcntl
import grp
import hashlib
import json
import os
import pwd
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time

SCHEMA = "execution-substrate.remote-alpha.signing-key-rotation.v1"
BACKUP_SCHEMA = "execution-substrate.remote-alpha.signing-key-rotation-backup.v1"
BACKUP_ROOT = "/var/backups/execution-substrate-signing-keys"
BACKUP_MANIFEST = "manifest.json"
INDEX_MANIFEST = "ars-index.manifest.json"
INDEX_COPY = "ars-index.json"
SUMMARY = "summary.json"
ROLLBACK_RECORD = "rollback.json"
ROLLBACK_STARTED = "rollback-started.json"
# Before a rollback replaces ARS's index, the index it replaces is kept in
# the backup folder under this name, with the rollback's ID (or "apply" for
# apply's own rollback), so no rollback destroys the only copy of a record.
INDEX_REPLACED = "ars-index.replaced-{}.json"
# An apply builds its backup under this prefix and renames it to its final
# name once every copy and the manifest are on disk. No config is written
# before that rename, so a folder still named this way holds nothing that
# was applied.
INCOMPLETE_PREFIX = ".incomplete-"
# Every temporary file this rotation writes next to a file it replaces is
# named ".<name><TEMP_MARK><random>".
TEMP_MARK = ".signing-key-rotation."

CONFIG_DIR = "/etc/execution-substrate"
# Each config the rotation writes, with the group its service reads it as.
# The Remote Alpha services keep them root:<service> 0640.
CONFIGS = (
    ("egs", CONFIG_DIR + "/egs.json", "egs"),
    ("ags", CONFIG_DIR + "/ags.json", "ags"),
    ("es", CONFIG_DIR + "/es.json", "es"),
)
# What scripts/vault_setup.sh wrote for each service that signs: the way to
# the secret store and the service's signing keys, the newest last. Read,
# never written.
STORE_SETTINGS = (("ags", CONFIG_DIR + "/secret-store/ags.json"), ("egs", CONFIG_DIR + "/secret-store/egs.json"))
# ARS's config, read for its index and its address, never written.
ARS_CONFIG = CONFIG_DIR + "/ars.json"
# The highest publication.update_revision EGS signs (2^53-1).
MAX_UPDATE_REVISION = 9007199254740991
CONFIG_MODE = 0o640
CONFIG_MAX_BYTES = 1 << 20
INDEX_MAX_BYTES = 64 << 20
EMPTY_INDEX = b"{}\n"
HEALTHCHECK_ENV = CONFIG_DIR + "/healthcheck.env"
UNITS = ("ars", "egs", "ags", "es")
BINARY_DIR = "/usr/local/lib/execution-substrate/bin"
HEALTH_WAIT_SECONDS = 60
LISTEN_WAIT_SECONDS = 60
SYSTEMCTL = "/usr/bin/systemctl"
STORE_TRY_SECONDS = 180
# Where the kernel shows each process's own root folder and mounts.
PROC = "/proc"
CURL = "/usr/bin/curl"
CHILD_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}

HEX = set("0123456789abcdef")

# The JSON field names of the objects the rotation reads and writes. A test
# compares each list with the Go type the services decode into
# (agsconfig.SignerConfig, egsconfig.SignerConfig, esconfig.VerificationConfig,
# esconfig.SignerVerifierConfig, egscontract.SignerPolicy), so a field added
# there fails the test until the rotation knows it.
SIGNER_FIELDS = ("algorithm", "key_id", "key_name", "public_key_hex")
# The signer of a service whose key is still in its config.
KEY_IN_CONFIG_FIELDS = ("algorithm", "key_id", "private_key_hex", "public_key_hex")
VERIFIER_FIELDS = ("algorithm", "key_id", "public_key_hex")
# The fields of a file in STORE_SETTINGS and of each key there. A test has the
# rotation read what vault_setup.sh writes.
STORE_SETTINGS_FIELDS = ("secret_store", "signing_keys")
STORE_KEY_FIELDS = ("name", "public_key_hex")
SIGNER_POLICY_FIELDS = ("allowed_signers", "revoked_signers")
VERIFICATION_FROM = (
    ("trust_model", "egs"),
    ("provenance", "ags"),
    ("derivation_attestation", "ags"),
    ("workload_identity_binding", "ags"),
)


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
    """A host path, under --host-root when the tests set one."""
    if HOST_ROOT == "/":
        return path
    return os.path.join(HOST_ROOT, path.lstrip("/"))


def test_mode():
    """Under a test --host-root, the user running the tests stands in for
    root and for every service account unless a test names other IDs."""
    return HOST_ROOT != "/"


def test_env(name):
    if not test_mode():
        return None
    return os.environ.get("SIGNING_KEY_ROTATION_TEST_" + name) or None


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


def user_id(name):
    if test_mode():
        value = test_env("UID_" + name.upper())
        return int(value) if value else os.getuid()
    try:
        return pwd.getpwnam(name).pw_uid
    except KeyError:
        raise Refusal(f"user {name} does not exist")


def program(name, default):
    return test_env(name) or default


def wait_seconds(seconds):
    value = test_env("WAIT_SECONDS")
    return int(value) if value else seconds


def test_point(name):
    """Under a test host root, end the process at a named point
    (SIGNING_KEY_ROTATION_TEST_KILL_AT), fail there as a full disk would
    (SIGNING_KEY_ROTATION_TEST_FAIL_AT), or wait there while the file
    SIGNING_KEY_ROTATION_TEST_PAUSE_MARKER, which it makes, exists
    (SIGNING_KEY_ROTATION_TEST_PAUSE_AT), so a test can change the host as
    someone else would while the rotation runs. Outside the tests it does
    nothing."""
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


def temp_suffix():
    return test_env("TEMP_SUFFIX") or secrets.token_hex(8)


# Signals. While apply or rollback runs, SIGTERM, SIGHUP, SIGINT and SIGQUIT
# are only recorded. apply turns the first one into a rollback at the next
# step; a rollback never stops for one.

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


# Strict JSON. The services read their configs with Go's encoding/json, which
# matches a field name in any letter case and lets a later key win; Python's
# json matches names exactly. A config that both read differently is refused.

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
            raise ValueError(f"the keys {seen[folded]!r} and {key!r} differ only in letter case, which the services read as one")
        seen[folded] = key
        out[key] = value
    return out


def refuse_constant(name):
    raise ValueError(f"{name} is not JSON")


def finite_number(text):
    value = float(text)
    if value in (float("inf"), float("-inf")):
        raise ValueError(f"the number {text[:40]} is too large for the services to read")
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
        raise Refusal(f"{what} is not JSON that every service reads the same way: {exc}") from None
    if not isinstance(doc, dict):
        raise Refusal(f"{what} is not a JSON object")
    if has_lone_surrogate(doc):
        raise Refusal(f"{what} is not JSON that every service reads the same way: a string holds a \\u escape "
                      "of half a UTF-16 surrogate pair, which the services read as U+FFFD")
    return doc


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


def write_new_file(path, data):
    """A new 0600 file, refusing anything already at path."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        write_all(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def replace_file(dir_fd, name, data, uid, gid, mode, point=None):
    """Replace name in the folder dir_fd with data, owner and mode in one
    rename. The new file is created next to the old one under a name of its
    own, synced, and renamed over it; nothing at either name is followed,
    and the new file is removed on any failure before the rename."""
    tmp = f".{name}{TEMP_MARK}{temp_suffix()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
    renamed = False
    try:
        try:
            write_all(fd, data)
            if os.geteuid() == 0:
                os.fchown(fd, uid, gid)
            os.fchmod(fd, mode)
            os.fsync(fd)
        finally:
            os.close(fd)
        if point:
            test_point(point)
        os.rename(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        renamed = True
        os.fsync(dir_fd)
    finally:
        if not renamed:
            try:
                os.unlink(tmp, dir_fd=dir_fd)
            except OSError:
                pass


def open_dir(path):
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)


def replace_config(path, data, uid, gid, mode, point=None):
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


def render_json(doc):
    return (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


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
    """([temporary files a stopped rotation left in a folder], [folders
    there named like one]). A rotation writes only files, so a folder with
    such a name is someone else's: ARS's account owns the folder that holds
    the index and can make one there."""
    try:
        names = os.listdir(dir_fd)
    except OSError:
        return [], []
    files, folders = [], []
    for name in sorted(names):
        if not (name.startswith(".") and TEMP_MARK in name):
            continue
        try:
            is_folder = stat.S_ISDIR(os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode)
        except FileNotFoundError:
            continue
        (folders if is_folder else files).append(os.path.join(folder, name))
    return files, folders


def remove_temp_files(dir_fd, names):
    """Remove the temporary files named; (removed, folders left in place).
    A name that is a folder by now is left: no rotation made it."""
    removed, kept = [], []
    for path in names:
        name = os.path.basename(path)
        if not (name.startswith(".") and TEMP_MARK in name):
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


def run(args, data=None, timeout=60):
    """Run a command with bytes in and out and a fixed environment, in a
    process group of its own, and kill the whole group if it outlives the
    timeout."""
    try:
        proc = subprocess.Popen(args, stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dict(CHILD_ENV),
                                start_new_session=True, close_fds=True)
    except OSError as exc:
        raise Refusal(f"cannot run {args[0]}: {exc.strerror}") from None
    try:
        out, err = proc.communicate(data, timeout=timeout)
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


def unit_account(unit):
    """The user that unit's service runs as, and the group if the unit names
    one, as vault_setup.sh takes them."""
    lines = systemctl("show", f"{unit}.service", "-p", "User,Group").splitlines()
    named = dict(line.split("=", 1) for line in lines if "=" in line)
    return (named.get("User") or "root") + (f":{named['Group']}" if named.get("Group") else "")


STORE_NOT_ASKED = "could not ask the secret store whether AGS and EGS can sign with their newest keys: "


def store_fault():
    """Why AGS or EGS could not sign with the newest key of each, in the words
    of vault_setup.sh, or ''. A Refusal says why nobody knows."""
    script = program("VAULT_SETUP", None if test_mode() else os.path.join(SCRIPTS_DIR, "vault_setup.sh"))
    if script is None:
        raise Refusal("a test has to name what stands in for scripts/vault_setup.sh")
    accounts = [word for role, _ in STORE_SETTINGS for word in ("--account", f"{role}={unit_account(role)}")]
    proc = run([script, "check", "--newest-signing-keys", *accounts], timeout=STORE_TRY_SECONDS)
    if proc.returncode == 0:
        return ""
    said = (proc.stdout + proc.stderr).decode(errors="replace").splitlines()
    failed = [line.removeprefix("[fail] ") for line in said if line.startswith("[fail] ")]
    if failed:
        return "; ".join(failed)[:1000]
    ended = [line for line in said if line.startswith("vault setup: ")]
    raise Refusal(("; ".join(ended) or f"scripts/vault_setup.sh ended with status {proc.returncode}")[:1000])


def units_active():
    out = systemctl("is-active", *UNITS, check=False).split()
    return dict(zip(UNITS, out + ["unknown"] * (len(UNITS) - len(out))))


def exec_start_problems(unit):
    """Why unit does not start its binary with the config this rotation
    writes or reads: exactly one ExecStart, whose program (systemd's path=,
    what it runs) is the binary and whose argv is the binary and -config
    <path> (or --config, or either with =). systemctl show prints each
    command as { path=<program> ; argv[]=<words> ; ... }; with systemd's @
    prefix argv[0] is only the name the program is given, so argv alone does
    not say what runs."""
    binary = f"{BINARY_DIR}/{unit}"
    config = f"{CONFIG_DIR}/{unit}.json"
    out = systemctl("show", f"{unit}.service", "-p", "ExecStart")
    lines = [line[len("ExecStart="):] for line in out.splitlines() if line.startswith("ExecStart=")]
    commands = [line for line in lines if line.strip()]
    if len(commands) != 1:
        return [f"{unit}.service has {len(commands)} ExecStart commands, not one"]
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
    allowed = [[binary, flag, config] for flag in ("-config", "--config")] + \
        [[binary, f"{flag}={config}"] for flag in ("-config", "--config")]
    if path != binary or argv not in allowed:
        return [f"{unit}.service does not start {binary} with -config {config} (its ExecStart runs {path} "
                f"as {' '.join(argv) or '?'})"]
    return []


def main_pid(unit):
    """The unit's main process ID, or None (systemd shows MainPID=0 for a
    unit without one)."""
    out = systemctl("show", f"{unit}.service", "-p", "MainPID")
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


def view_problems(unit, paths, written=None, writer="the rotation wrote", running_only=False):
    """Why the unit's running process may read other files at paths than
    the host has there (red-team RT10-4). The ExecStart rule pins the
    command line only: a unit's own root folder or mounts (RootDirectory=,
    RootImage=, BindPaths=, TemporaryFileSystem= and the like) can put
    another file under the same name for that service alone, and then the
    service keeps the key the rotation retired. So each path, as the main
    process sees it, must be the very file the host has there: the same
    device and inode. written maps a path to the bytes the rotation wrote:
    the host's file must still hold them once the unit has restarted, since
    a command that runs at the unit's start could have changed it. Each
    path is tried three times, a restart by systemd in between taken into
    account. running_only (a rollback): a unit that shows no main process,
    or whose process is gone, on every try is not compared, since whether
    the services run and answer is the health check's to judge (a rollback
    that puts back configs the installed binaries refuse ends
    rolled_back_unhealthy); another file seen on an earlier try is still
    named, and the bytes are still compared."""
    problems = []
    for path in paths:
        problem = None
        for attempt in range(3):
            if attempt:
                time.sleep(0.2)
            try:
                pid = main_pid(unit)
                if pid is None:
                    if not running_only:
                        problem = f"{unit}.service has no main process, so the files it reads cannot be compared"
                    continue
                seen = stat_as_seen(pid, path)
                mine = os.stat(host(path), follow_symlinks=False)
            except ProcessGone as exc:
                if not running_only:
                    problem = f"cannot see {path} as {unit} sees it: {exc}"
                continue
            except (OSError, Failed, Refusal) as exc:
                problem = f"cannot see {path} as {unit} sees it: {exc}"
                continue
            if (seen.st_dev, seen.st_ino) == (mine.st_dev, mine.st_ino):
                problem = None
                break
            problem = (f"{unit} sees another file at {path} than the host has there: its unit gives it a root folder "
                       f"or mounts of its own, so the rotation cannot change what it reads")
        if problem is None and written is not None and path in written:
            try:
                now, _ = read_regular_file(host(path), shown=path)
            except (Refusal, OSError) as exc:
                now, problem = None, str(exc)
            if now is not None and now != written[path]:
                problem = (f"{path} no longer holds what {writer} after {unit} restarted: something that runs when "
                           f"the unit starts changed it")
        if problem is not None:
            problems.append(problem)
    return problems


def services_view_problems(index_path, written=None, writer="the rotation wrote", running_only=False):
    """view_problems for every unit's config, and for ARS also its index."""
    problems = []
    for unit in UNITS:
        paths = [f"{CONFIG_DIR}/{unit}.json"] + ([index_path] if unit == "ars" and index_path else [])
        problems += view_problems(unit, paths, written, writer, running_only)
    return problems


def healthcheck_env():
    data, _ = read_regular_file(host(HEALTHCHECK_ENV), shown=HEALTHCHECK_ENV)
    env = {}
    for line in data.decode(errors="replace").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, _, value = line.partition("=")
            env[key.strip()] = value.strip().strip("\"'")
    for key in ("CA_CERT", "OPERATOR_CERT", "OPERATOR_KEY"):
        if not env.get(key):
            raise Refusal(f"healthcheck.env has no {key}")
    return env


def http_address(name, doc):
    http = doc.get("http") if isinstance(doc.get("http"), dict) else {}
    address, port = http.get("bind_address"), http.get("port")
    if not isinstance(address, str) or not address or ":" in address or not isinstance(port, int) \
            or isinstance(port, bool) or not 0 < port < 65536:
        raise Refusal(f"{name}.json has no http.bind_address (an address without a port) and http.port")
    return address, port


def health_urls(docs):
    """ES's health and contract endpoints and AGS's health endpoint, at the
    addresses their configs name (the healthcheck runbook's step 4)."""
    urls = []
    for name, suffixes in (("es", ("/health", "/v1/executions:contract")), ("ags", ("/health",))):
        address, port = http_address(name, docs[name])
        urls += [f"https://{address}:{port}{suffix}" for suffix in suffixes]
    return urls


def ready_answer(body, code):
    """What an answer to /health means: "ready", or what was answered
    instead. ES and AGS answer /health with 200 also while they are not
    ready (handleHealth in es/api/server.go and ags/api/server.go), so a 200
    alone is not enough: ready is HTTP 200 with "status": "healthy" and
    "ready": true, the rule ES applies to a dependency's /health itself
    (checkReady in es/admission/service.go)."""
    if code != "200":
        return code
    try:
        doc = json.loads(body)
    except ValueError:
        doc = None
    if not isinstance(doc, dict):
        return "200, not ready: the answer is not a JSON object"
    if doc.get("status") == "healthy" and doc.get("ready") is True:
        return "ready"
    return "200, not ready: " + json.dumps(doc, sort_keys=True, separators=(",", ":"))[:400]


def health(docs):
    """Each endpoint's answer: "ready" or what the /health endpoints answered
    instead, and the contract's HTTP status."""
    env = healthcheck_env()
    result = {}
    for url in health_urls(docs):
        is_health = url.endswith("/health")
        # -q first: root's ~/.curlrc is not read.
        proc = run([program("CURL", CURL), "-q", "--noproxy", "*", "--proto", "=https", "-sS", "-m", "10",
                    *(("-w", "\n%{http_code}") if is_health else ("-o", "/dev/null", "-w", "%{http_code}")),
                    "--cacert", env["CA_CERT"], "--cert", env["OPERATOR_CERT"], "--key", env["OPERATOR_KEY"], url],
                   timeout=15)
        out = proc.stdout.decode(errors="replace")
        if proc.returncode != 0:
            result[url] = "error: " + proc.stderr.decode(errors="replace").strip()[:200]
        elif is_health:
            body, _, code = out.rpartition("\n")
            result[url] = ready_answer(body, code.strip())
        else:
            result[url] = out.strip()
    return result


def listening(address, port):
    try:
        with socket.create_connection((address, port), timeout=2):
            return True
    except OSError:
        return False


def all_up(docs):
    """Whether ARS, EGS, AGS and ES are active, ARS and EGS accept
    connections, ES's and AGS's /health answer ready and ES's contract
    200."""
    active = units_active()
    accepting = {name: listening(*http_address(name, docs[name])) for name in ("ars", "egs")}
    answers = health(docs)
    ok = all(state == "active" for state in active.values()) and all(accepting.values()) \
        and all(answer == ("ready" if url.endswith("/health") else "200") for url, answer in answers.items())
    return ok, {"units": active, "accepting_connections": accepting, "health": answers}


def wait_until_up(docs):
    deadline = time.monotonic() + wait_seconds(HEALTH_WAIT_SECONDS)
    while True:
        check_stop()
        ok, seen = all_up(docs)
        if ok or time.monotonic() >= deadline:
            return ok, seen
        time.sleep(1)


def wait_listening(name, docs):
    address, port = http_address(name, docs[name])
    seconds = wait_seconds(LISTEN_WAIT_SECONDS)
    deadline = time.monotonic() + seconds
    while not listening(address, port):
        check_stop()
        if time.monotonic() >= deadline:
            raise Refusal(f"{name.upper()} does not accept connections on {address}:{port} within {seconds} s")
        time.sleep(0.2)


# Keys.

def key_id(role, public):
    return f"{role}-{sha256_hex(public)[:16]}"


def new_signer(role, path, doc, new_store):
    """The newest key that the secret store has for role, as the signer object
    AGS and EGS take, the way to the store, and whether the key in use is of
    another store. path is what vault_setup.sh wrote about the store, and doc
    is the service's config, whose key must be an earlier one there or be in
    the config itself. With new_store it can also be of another store."""
    problems = folder_chain_problems(os.path.dirname(path))
    data, st = read_regular_file(host(path), shown=path)
    if st.st_uid != root_uid() or stat.S_IMODE(st.st_mode) & 0o022 or st.st_nlink != 1:
        problems.append(f"{path} is not a file root owns with one link that neither its group nor others can write")
    if problems:
        raise Refusal("; ".join(problems))
    settings = parse_strict(data, path)
    configure = "scripts/vault_setup.sh configure"
    if "unfinished_signing_key" in settings:
        raise Refusal(f"{path} names a signing key that is not finished: run `{configure}` once")
    if sorted(settings) != sorted(STORE_SETTINGS_FIELDS):
        raise Refusal(f"{path} has the fields {sorted(settings)}, not exactly {list(STORE_SETTINGS_FIELDS)}")
    keys = settings["signing_keys"]
    if not isinstance(keys, list) or not keys or not all(
            isinstance(key, dict) and sorted(key) == sorted(STORE_KEY_FIELDS) and isinstance(key["name"], str)
            and key["name"] and is_hex(key["public_key_hex"], 64) for key in keys):
        raise Refusal(f"{path} signing_keys is not a list of keys, each with exactly {list(STORE_KEY_FIELDS)}")
    signer, elsewhere = doc["signer"], False
    if not key_in_config(doc):
        names = [key["name"] for key in keys if key["public_key_hex"] == signer["public_key_hex"]]
        if not names:
            if not new_store:
                raise Refusal(f"{role}.json signs with {signer['key_name']}, which is not among the keys in {path}. None "
                              f"there has its public key {signer['public_key_hex']}. When `scripts/vault_setup.sh init` has "
                              "made a new store since that key was made, run this again with --new-store")
            elsewhere = True
        elif doc.get("secret_store") != settings["secret_store"]:
            raise Refusal(f"{role}.json secret_store is not the one in {path}, so the keys there may be another store's")
        elif signer["key_name"] not in names:
            raise Refusal(f"{role}.json calls its key {signer['key_name']}, and {path} calls it {names[0]}")
        elif signer["public_key_hex"] == keys[-1]["public_key_hex"]:
            raise Refusal(f"{role}.json signs with {signer['key_name']}, the newest key in {path}: make the next one "
                          f"with `{configure} --new-signing-key {role}`")
    public = keys[-1]["public_key_hex"]
    return {"algorithm": "ed25519", "key_id": key_id(role, bytes.fromhex(public)), "key_name": keys[-1]["name"],
            "public_key_hex": public}, settings["secret_store"], elsewhere


def new_signers(docs, new_store):
    """What new_signer says for AGS and EGS: the signers and the ways to the
    store by role, the roles whose key in use is of another store, and the
    problems."""
    new, stores, elsewhere, problems = {}, {}, [], []
    for role, path in STORE_SETTINGS:
        try:
            new[role], stores[role], other = new_signer(role, path, docs[role], new_store)
            elsewhere += [role] if other else []
        except Refusal as exc:
            problems.append(str(exc))
    return new, stores, elsewhere, problems


def public_part(signer):
    return {"algorithm": signer["algorithm"], "key_id": signer["key_id"], "public_key_hex": signer["public_key_hex"]}


# The configs.

def is_hex(value, length):
    return isinstance(value, str) and len(value) == length and set(value) <= HEX


def key_in_config(doc):
    """Whether a service's private key is in its config."""
    return "private_key_hex" in doc["signer"]


def key_shown(signer):
    """What a report may say of a signer: everything but a private key."""
    return {field: signer[field] for field in SIGNER_FIELDS if field in signer}


def signer_problems(name, doc):
    signer = doc.get("signer")
    if not isinstance(signer, dict):
        return [f"{name}.json has no signer object"]
    if key_in_config(doc):
        if sorted(signer) != sorted(KEY_IN_CONFIG_FIELDS) or "secret_store" in doc:
            return [f"{name}.json has its signing key in the file, and other fields than {list(KEY_IN_CONFIG_FIELDS)} "
                    "in its signer or a secret_store beside it"]
    elif sorted(signer) != sorted(SIGNER_FIELDS):
        return [f"{name}.json signer has the fields {sorted(signer)}, not exactly {list(SIGNER_FIELDS)}"]
    problems = []
    if signer["algorithm"] != "ed25519":
        problems.append(f"{name}.json signer.algorithm is not ed25519")
    if not isinstance(signer["key_id"], str) or not signer["key_id"]:
        problems.append(f"{name}.json has no signer.key_id")
    if not key_in_config(doc) and (not isinstance(signer["key_name"], str) or not signer["key_name"]):
        problems.append(f"{name}.json has no signer.key_name")
    if not is_hex(signer["public_key_hex"], 64):
        problems.append(f"{name}.json signer.public_key_hex is not a 32-byte key in lower-case hex")
    return problems


def grant_rules(es_doc):
    """The workload grant rules of es.json, or [] when it has none."""
    policy = es_doc.get("admission_policy")
    if policy is None:
        return []
    if not isinstance(policy, dict):
        raise Refusal("es.json admission_policy is not an object")
    grants = policy.get("workload_grants")
    if grants is None:
        return []
    rules = grants.get("rules") if isinstance(grants, dict) else None
    if not isinstance(rules, list) or not all(isinstance(rule, dict) for rule in rules):
        raise Refusal("es.json admission_policy.workload_grants.rules is not a list of rules")
    return rules


def consistency_problems(docs):
    """Whether the three configs agree: ES trusts exactly the EGS key and
    the AGS key in exactly its four verification entries, EGS allows the AGS
    key, and every grant names it."""
    problems = signer_problems("ags", docs["ags"]) + signer_problems("egs", docs["egs"])
    if problems:
        return problems
    signers = {"ags": docs["ags"]["signer"], "egs": docs["egs"]["signer"]}
    if signers["ags"]["public_key_hex"] == signers["egs"]["public_key_hex"]:
        problems.append("AGS and EGS sign with the same key")
    verification = docs["es"].get("verification")
    if not isinstance(verification, dict):
        return problems + ["es.json has no verification object"]
    entries = [entry for entry, _ in VERIFICATION_FROM]
    if sorted(verification) != sorted(entries):
        problems.append(f"es.json verification has the entries {sorted(verification)}, not exactly {entries}")
    for entry, role in VERIFICATION_FROM:
        if verification.get(entry) != public_part(signers[role]):
            problems.append(f"es.json verification.{entry} is not {role.upper()}'s signer key")
    runtime_trust = docs["egs"].get("runtime_trust")
    policy = runtime_trust.get("signer_policy") if isinstance(runtime_trust, dict) else None
    if not isinstance(policy, dict):
        problems.append("egs.json has no runtime_trust.signer_policy")
    else:
        if not set(policy) <= set(SIGNER_POLICY_FIELDS):
            problems.append(f"egs.json runtime_trust.signer_policy has fields other than {list(SIGNER_POLICY_FIELDS)}")
        allowed, revoked = policy.get("allowed_signers"), policy.get("revoked_signers", [])
        if not isinstance(allowed, list) or not all(isinstance(s, str) for s in allowed):
            problems.append("egs.json runtime_trust.signer_policy.allowed_signers is not a list of key IDs")
        elif signers["ags"]["key_id"] not in allowed:
            problems.append("egs.json does not allow AGS's signer key ID")
        if not isinstance(revoked, list) or not all(isinstance(s, str) for s in revoked):
            problems.append("egs.json runtime_trust.signer_policy.revoked_signers is not a list of key IDs")
    publication = docs["egs"].get("publication")
    if not isinstance(publication, dict) or not isinstance(publication.get("update_revision"), int) \
            or isinstance(publication.get("update_revision"), bool) or publication["update_revision"] < 1:
        problems.append("egs.json has no positive publication.update_revision")
    elif publication["update_revision"] > MAX_UPDATE_REVISION - 2:
        # The rotation writes one above it and a rollback two above it
        # (egs_rollback_copy), each a value EGS must still sign.
        problems.append(f"egs.json publication.update_revision is above {MAX_UPDATE_REVISION - 2}, "
                        "so the rotation and a rollback of it have no higher value EGS signs")
    try:
        rules = grant_rules(docs["es"])
    except Refusal as exc:
        return problems + [str(exc)]
    for rule in rules:
        if rule.get("signer_key_id") != signers["ags"]["key_id"]:
            problems.append(f"es.json workload grant {rule.get('id')!r} names a signer other than AGS's key")
    return problems


def planned_changes(docs, index, new, elsewhere):
    """What apply changes on a host that inspect accepts. elsewhere names the
    roles whose key in use is of another secret store."""
    old_ags_id = docs["ags"]["signer"]["key_id"]
    revision = docs["egs"]["publication"]["update_revision"]

    def in_use(role):
        if key_in_config(docs[role]):
            return "the one in the file, and the secret_store that has it"
        return docs[role]["signer"]["key_name"] + (" of another secret store" if role in elsewhere else "")

    changes = [
        *[f"{role}.json signer: the {role.upper()} key {new[role]['key_name']} instead of {in_use(role)}"
          for role in ("ags", "egs")],
        f"egs.json runtime_trust.signer_policy.allowed_signers: the new AGS key ID instead of {old_ags_id}",
        f"egs.json runtime_trust.signer_policy.revoked_signers: add {old_ags_id}",
        f"egs.json publication.update_revision: {revision} to {revision + 1}",
        *[f"es.json verification.{entry}: the new {role.upper()} public key" for entry, role in VERIFICATION_FROM],
    ]
    rules = grant_rules(docs["es"])
    if rules:
        changes.append(f"es.json admission_policy.workload_grants: the new AGS key ID in {len(rules)} rule(s)")
    count = "its records" if index.get("entries") is None else f"its {index['entries']} record(s)"
    changes.append(f"ARS index {index['path']}: {count}, each sealed with a key this rotation retires, move into the "
                   "backup, and ARS starts again on an empty index")
    if elsewhere:
        changes.append("a rollback puts back keys that the present secret store does not have: the services then run "
                       "again only once the store that has them is back")
    return changes


def rotate(docs, ags_new, egs_new, stores):
    """The three configs with the new keys, from configs that
    consistency_problems accepts."""
    old_ags_id = docs["ags"]["signer"]["key_id"]
    ags = json.loads(json.dumps(docs["ags"]))
    egs = json.loads(json.dumps(docs["egs"]))
    es = json.loads(json.dumps(docs["es"]))
    ags["signer"] = dict(ags_new)
    egs["signer"] = dict(egs_new)
    ags["secret_store"], egs["secret_store"] = stores["ags"], stores["egs"]
    policy = egs["runtime_trust"]["signer_policy"]
    policy["allowed_signers"] = [ags_new["key_id"] if s == old_ags_id else s for s in policy["allowed_signers"]]
    revoked = list(policy.get("revoked_signers", []))
    if old_ags_id not in revoked:
        revoked.append(old_ags_id)
    policy["revoked_signers"] = revoked
    egs["publication"]["update_revision"] += 1
    news = {"ags": ags_new, "egs": egs_new}
    for entry, role in VERIFICATION_FROM:
        es["verification"][entry] = public_part(news[role])
    for rule in grant_rules(es):
        rule["signer_key_id"] = ags_new["key_id"]
    return {"ags": ags, "egs": egs, "es": es}


# ARS's index. ARS's account owns the folder that holds it, so every step
# opens one folder at a time from the host root without following a link and
# works inside that folder.

def index_path(ars_doc):
    storage = ars_doc.get("storage")
    path = storage.get("index_file") if isinstance(storage, dict) else None
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//") \
            or os.path.normpath(path) != path or path == "/":
        raise Refusal("ars.json storage.index_file is not an absolute path in normal form")
    return path


def open_index_folder(path):
    """(fd of the folder that holds the index, problems): every folder above
    it belongs to root and is writable by neither its group nor others, and
    the folder itself belongs to root or ARS's account, with the same rule."""
    parts = path.strip("/").split("/")[:-1]
    problems = []
    fd = os.open(HOST_ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    shown = ""
    try:
        for i, part in enumerate(parts):
            shown += "/" + part
            try:
                next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            except OSError as exc:
                reason = "is a symbolic link or not a folder" if exc.errno in (errno.ELOOP, errno.ENOTDIR) else exc.strerror
                raise Refusal(f"the folder {shown} {reason}") from None
            os.close(fd)
            fd = next_fd
            st = os.fstat(fd)
            owners = (root_uid(), user_id("ars")) if i == len(parts) - 1 else (root_uid(),)
            if st.st_uid not in owners:
                problems.append(f"the folder {shown} belongs to uid {st.st_uid}")
            if stat.S_IMODE(st.st_mode) & 0o022:
                problems.append(f"the folder {shown} is writable by its group or others ({mode_text(st)})")
    except BaseException:
        os.close(fd)
        raise
    return fd, problems


def read_index(dir_fd, path):
    data, st = read_regular_file(os.path.basename(path), INDEX_MAX_BYTES, dir_fd=dir_fd, shown=path)
    problems = []
    if st.st_nlink != 1:
        problems.append(f"{path} has {st.st_nlink} links")
    if st.st_uid not in (root_uid(), user_id("ars")) or st.st_gid not in (root_gid(), group_id("ars")):
        problems.append(f"{path} belongs to {st.st_uid}:{st.st_gid}, not ARS's account or root")
    if stat.S_IMODE(st.st_mode) & 0o022:
        problems.append(f"{path} is writable by its group or others ({mode_text(st)})")
    return data, st, problems


def count_records(data):
    """How many records the index holds, or None when it is not a JSON
    object (ARS writes one object keyed by artifact digest)."""
    try:
        doc = json.loads(data)
    except (ValueError, RecursionError, MemoryError):
        return None
    return len(doc) if isinstance(doc, dict) else None


def index_records(data, shown):
    """The index as {artifact digest: record}. ARS writes it as one JSON
    object keyed by artifact digest and never changes a record it holds."""
    try:
        doc = json.loads(data)
    except (ValueError, RecursionError, MemoryError):
        doc = None
    if not isinstance(doc, dict):
        raise Failed(f"{shown} is not a JSON object of records")
    return doc


def live_index_records(path):
    """ARS's index as it is on disk now, read as inspect reads it."""
    dir_fd, problems = open_index_folder(path)
    try:
        data, _, more = read_index(dir_fd, path)
    finally:
        os.close(dir_fd)
    if problems or more:
        raise Failed("; ".join(problems + more))
    return index_records(data, path)


def index_after_restart_problem(path, copy, want):
    """Read ARS's index once more after the restarts (red-team RT19-1). An
    ARS that something else started between the stop and the restart holds
    the index it read then, and writes its whole index from memory on every
    registration, so a publish that reached it before the restart stopped it
    puts that index back on disk. want "gone": after apply, no record of the
    retired index (copy) may be in it; a record of the same artifact
    published again since differs from the retired one. want "kept": after
    a rollback, every record of the copy put back must be in it, unchanged.
    Returns a problem, or None."""
    copy_records = index_records(copy, "the index copy in the backup")
    live = live_index_records(path)
    if want == "gone":
        back = [key for key, record in copy_records.items() if live.get(key) == record]
        if back:
            return (f"{path} holds {len(back)} record(s) of the retired index again after the restart: something "
                    f"started ARS during the rotation, and it wrote the index it had read back to disk")
        return None
    missing = [key for key, record in copy_records.items() if live.get(key) != record]
    if missing:
        return (f"{path} lacks {len(missing)} record(s) of the copy put back after the restart: something started "
                f"ARS during the rollback, and it wrote the index it had read over the copy")
    return None


def index_state(ars_doc):
    """ARS's index as inspect sees it: (record, problems, (temporary files
    a stopped rotation left beside it, folders there named like one))."""
    record = {"path": None, "entries": None}
    try:
        path = index_path(ars_doc)
        record["path"] = path
        dir_fd, problems = open_index_folder(path)
    except Refusal as exc:
        return record, [str(exc)], ([], [])
    try:
        try:
            data, st, more = read_index(dir_fd, path)
        except Refusal as exc:
            return record, problems + [str(exc)], ([], [])
        record.update(entries=count_records(data), sha256=sha256_hex(data), size=len(data), uid=st.st_uid,
                      gid=st.st_gid, mode=mode_text(st))
        if record["entries"] is None:
            # The rotation reads the records again after the restarts.
            more = more + [f"{path} is not a JSON object of records, as ARS writes it"]
        prefix = "." + os.path.basename(path) + TEMP_MARK
        files, folders = leftover_temp_files(dir_fd, os.path.dirname(path))
        leftovers = ([p for p in files if os.path.basename(p).startswith(prefix)],
                     [p for p in folders if os.path.basename(p).startswith(prefix)])
        return record, problems + more, leftovers
    finally:
        os.close(dir_fd)


# Inspection.

def read_config(name, path, group):
    """(doc, data, record, problems) of a config that must be root:<group>
    0640 with one link, read strictly."""
    data, st = read_regular_file(host(path), shown=path)
    record = {"path": path, "sha256": sha256_hex(data), "size": len(data), "uid": st.st_uid, "gid": st.st_gid,
              "mode": mode_text(st)}
    problems = []
    if st.st_uid != root_uid() or st.st_gid != group_id(group) or stat.S_IMODE(st.st_mode) != CONFIG_MODE \
            or st.st_nlink != 1:
        problems.append(f"{path} is not root:{group} {CONFIG_MODE:04o} with one link")
    return parse_strict(data, path), data, record, problems


def healthcheck_env_problems():
    try:
        _, st = read_regular_file(host(HEALTHCHECK_ENV), shown=HEALTHCHECK_ENV)
    except Refusal as exc:
        return [str(exc)]
    if st.st_uid != root_uid() or stat.S_IMODE(st.st_mode) & 0o022 or st.st_nlink != 1:
        return [f"{HEALTHCHECK_ENV} is not a file root owns with one link that neither its group nor others can write"]
    return []


def backup_entries():
    """The folders under the backup root, or [] when there is none."""
    root = host(BACKUP_ROOT)
    try:
        names = sorted(os.listdir(root))
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise Refusal(f"cannot list {BACKUP_ROOT}: {exc.strerror}") from None
    return [(name, os.path.join(root, name)) for name in names]


def keys_before(path, shown):
    """The public keys of AGS and EGS, by role, from before the rotation with
    the backup folder path: ES trusted exactly these (consistency_problems).
    Its es.json has no private key, so it stays when the operator deletes the
    copies that have one. Damage must not pass for another key, so it has to
    be the copy that the manifest describes."""
    source = f"{shown}/es.json"
    data, _ = read_regular_file(os.path.join(path, "es.json"), shown=source)
    try:
        described = [entry["sha256"] for entry in recorded(path, BACKUP_MANIFEST, shown)["files"] if entry["copy"] == "es.json"]
    except (KeyError, TypeError):
        described = []
    if described != [sha256_hex(data)]:
        raise Refusal(f"{source} is not the copy that {BACKUP_MANIFEST} there describes")
    try:
        keys = {role: parse_strict(data, source)["verification"][entry]["public_key_hex"] for entry, role in VERIFICATION_FROM}
    except (KeyError, TypeError):
        keys = {}
    if not keys or not all(is_hex(key, 64) for key in keys.values()):
        raise Refusal(f"{source} does not name the keys of AGS and EGS")
    return keys


def given_up_problems(new):
    """Keys that a service would get and that an earlier rotation took from
    it, as each backup says. That is so after a way back to an earlier store.
    EGS keeps no list of the EGS keys that are given up, and its list of AGS
    keys has IDs, which can have been given by hand."""
    problems, again = [], {}
    for name, path in backup_entries():
        if name.startswith(INCOMPLETE_PREFIX) or not has_end(path):
            continue  # refused already (unfinished_problems)
        shown = os.path.join(BACKUP_ROOT, name)
        try:
            before = keys_before(path, shown)
        except Refusal as exc:
            problems.append(f"cannot tell which keys the rotation with the backup {shown} took from AGS and EGS: {exc}; put "
                            f"that right. If nobody can, move {shown} out of {BACKUP_ROOT}, and see for yourself that "
                            "neither service gets such a key again: no check can refuse it then")
            continue
        for role, signer in new.items():
            if before[role] == signer["public_key_hex"]:
                again.setdefault(role, shown)
    return problems + [f"{role}.json would get {new[role]['key_name']} again, the key that the rotation with the backup "
                       f"{shown} replaced: make another with `scripts/vault_setup.sh configure --new-signing-key {role}`"
                       for role, shown in again.items()]


def has_end(path):
    """Whether an apply or a rollback recorded its end in the backup folder path."""
    return any(os.path.lexists(os.path.join(path, name)) for name in (SUMMARY, ROLLBACK_RECORD))


def recorded(path, name, shown):
    """The record name in the backup folder path, or None."""
    if not os.path.lexists(os.path.join(path, name)):
        return None
    data, _ = read_regular_file(os.path.join(path, name), shown=os.path.join(shown, name))
    return parse_strict(data, os.path.join(shown, name))


# What apply and rollback can record as their result.
ENDS = ("rotated", "rolled_back", "rolled_back_unhealthy", "rollback_failed")


def last_outcome(path, shown):
    """(the result the last apply or rollback recorded in the backup folder
    path, whether a rollback started there and recorded no end). A rollback
    writes rollback-started.json before it changes anything and
    rollback.json, with the same rollback_id, when it ends; rollback.json is
    later than summary.json."""
    started = recorded(path, ROLLBACK_STARTED, shown)
    rollback = recorded(path, ROLLBACK_RECORD, shown)
    summary = recorded(path, SUMMARY, shown)
    unfinished = started is not None and (rollback is None or rollback.get("rollback_id") != started.get("rollback_id"))
    latest = rollback if rollback is not None else summary
    return (latest or {}).get("result"), unfinished


def unfinished_problems():
    """A rotation or rollback that a SIGKILL, a crash or a lost record left
    without an end, or a rollback that could not put everything back: a
    backup that is still being built, that has no summary.json and no
    rollback.json, whose rollback started and recorded no end, or whose
    last result is rollback_failed."""
    problems = []
    for name, path in backup_entries():
        shown = os.path.join(BACKUP_ROOT, name)
        if name.startswith(INCOMPLETE_PREFIX):
            problems.append(f"{shown} is the backup of an apply that stopped before it changed anything; "
                            f"`rollback --backup-dir {shown}` removes it")
            continue
        if not has_end(path):
            problems.append(f"a rotation did not finish (it was stopped, or its summary could not be written): its "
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
        elif result not in ENDS:
            problems.append(f"the last record of {shown} does not say how its rotation or rollback ended; put that file "
                            f"right, or, once the host is settled by hand, move {shown} out of {BACKUP_ROOT}")
    return problems


def rollback_advice(path, shown, does, or_settle=False):
    """What check says to do about a backup whose rotation or rollback did
    not finish, or whose last rollback ended rollback_failed: run
    `rollback --backup-dir`, which does what does says there. The backup and
    the configs are read the way a rollback reads them, so the advice does
    not offer a rollback that refuses that backup for what it holds or for a
    config that changed since: a unit that wrote a third content into its
    config when the rotation or a rollback restarted it, or a hand edit
    (Sonnet re-check 23 of ES PR #76, O23-2, for a failed rollback;
    re-check 24, Opus O24-2 and Sonnet O24-1, for the two that did not
    finish). Only a failed rollback's advice offers to settle the host by
    hand instead (or_settle); a backup a rollback cannot read leaves only
    that."""
    settle = f"once the host is settled by hand, move {shown} out of {BACKUP_ROOT}"
    try:
        stale = stale_problems(read_backup(path)[0])
    except Refusal as exc:
        return f"a rollback cannot read that backup ({exc}); {settle}"
    rollback = f"`rollback --backup-dir {shown}` {does}" + (f", or, {settle}" if or_settle else "")
    if stale:
        return (f"{'; '.join(stale)}, so a rollback refuses it until the backup's copy of each such "
                f"config (in {shown}) is put back by hand; then {rollback}")
    return rollback


def inspect(mode, new_store):
    """Read everything check and apply look at. Returns (report, state):
    state holds the documents and bytes apply works from. new_store says that
    the operator knows that the keys in use are of an earlier secret store."""
    report = {"schema": SCHEMA, "host_root": HOST_ROOT, "mode": mode, "new_store": new_store}
    test_point("inspect-reading")
    problems = folder_chain_problems(CONFIG_DIR)
    docs, data, files, new, stores, elsewhere = {}, {}, {}, {}, {}, []
    for name, path, group in CONFIGS + (("ars", ARS_CONFIG, "ars"),):
        try:
            docs[name], data[name], files[name], more = read_config(name, path, group)
            problems += more
        except Refusal as exc:
            problems.append(str(exc))
    report["files"] = files
    problems += healthcheck_env_problems()
    for unit in UNITS:
        try:
            problems += exec_start_problems(unit)
        except Refusal as exc:
            problems.append(str(exc))
    # While another apply or rollback holds the lock, its own backup and
    # temporary files are work in progress: they are judged, and their
    # rollback offered, only once it has ended (a rollback now would be
    # refused on the lock anyway).
    try:
        held = lock_problems()
        problems += held or unfinished_problems()
    except Refusal as exc:
        held = []
        problems.append(str(exc))
    index = {"path": None, "entries": None}
    try:
        leftovers = [] if held else find_leftovers(docs.get("ars"))
    except (Refusal, OSError) as exc:
        problems.append(f"cannot look for files a stopped rotation left: {exc}")
        leftovers = []
    for _, _, paths, folders in leftovers:
        for path in paths:
            problems.append(f"{path} was left by a rotation that was stopped while it wrote files; "
                            "`rollback` of that rotation's backup removes it")
        for path in folders:
            problems.append(f"{path} is a folder named like a rotation's temporary file; no rotation makes "
                            "folders, so `rollback` leaves it: find out who made it, then remove it by hand")
    if "ars" in docs:
        index, more, _ = index_state(docs["ars"])
        problems += more
    report["ars_index"] = index
    report["ars_index_entries"] = index.get("entries")
    if len(docs) == 4:
        consistency = consistency_problems(docs)
        problems += consistency
        if not consistency:
            report["current"] = {role: key_shown(docs[role]["signer"]) for role in ("ags", "egs")}
            found = new_signers(docs, new_store)
            new, stores, elsewhere, more = found
            problems += more
            report["new"] = new
            if not more:
                try:
                    problems += given_up_problems(new)
                except Refusal as exc:
                    problems.append(str(exc))
                try:
                    fault = store_fault()
                    if fault:
                        problems.append(f"AGS and EGS could not sign with their new keys, so they would not start: {fault}")
                except Refusal as exc:
                    problems.append(STORE_NOT_ASKED + str(exc))
                if new_signers(docs, new_store) != found:
                    problems.append("what vault_setup.sh wrote about the secret store changed while the keys were "
                                    "tried, so it may have signed with other keys than these: run this again")
            if new_store and not elsewhere:
                problems.append("neither AGS nor EGS signs with a key of another secret store: leave out --new-store")
            if "ags" in new and new["ags"]["key_id"] in docs["egs"]["runtime_trust"]["signer_policy"].get("revoked_signers", []):
                problems.append(f"egs.json revokes {new['ags']['key_id']}, the key that AGS would get: make another with "
                                "`scripts/vault_setup.sh configure --new-signing-key ags`")
            report["workload_grant_rules"] = len(grant_rules(docs["es"]))
        try:
            ok, report["before"] = all_up(docs)
        except Refusal as exc:
            ok = False
            problems.append(str(exc))
        if new_store:
            # Without a store that has their keys, AGS and EGS cannot answer
            # ready, and once restarted they do not run, nor does ES.
            problems += services_view_problems(index.get("path"), running_only=True)
        elif not ok:
            problems.append("ARS, EGS, AGS and ES must all run, ARS and EGS accept connections, ES's and AGS's "
                            "/health answer ready and ES's contract 200, before the rotation")
        else:
            problems += services_view_problems(index.get("path"))
    report["problems"] = problems
    if not problems:
        report["changes"] = planned_changes(docs, index, new, elsewhere)
    return report, {"docs": docs, "data": data, "files": files, "index": index, "new": new, "stores": stores}


# Backups.

# The lock apply and rollback hold on the backup root for their whole run.
LOCK = {"fd": None}
LOCK_WAIT_SECONDS = 3


def take_lock(root):
    """Hold an exclusive lock on the backup root folder root for the rest
    of this run, so that no second apply or rollback runs at the same time
    (red-team RT10-5, Sonnet O-S2): each rechecks a config before it writes
    it, but a rollback puts its copies back without asking what another run
    wrote since. The lock ends with the process, also on a SIGKILL. A check,
    which takes the lock for a moment only, is waited for a few seconds."""
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    deadline = time.monotonic() + LOCK_WAIT_SECONDS
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if time.monotonic() >= deadline:
                os.close(fd)
                raise Refusal(f"another apply or rollback is running: it holds the lock on {BACKUP_ROOT}; "
                              "nothing was changed") from None
            time.sleep(0.1)
        except OSError as exc:
            os.close(fd)
            raise Refusal(f"cannot lock {BACKUP_ROOT}: {exc.strerror}; nothing was changed") from None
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
                      f"(mode {stat.S_IMODE(st.st_mode):04o}), and any of them could hold it and keep this rotation, "
                      "the user identity helper, the ES upgrade, the service upgrade, the ES config/TLS preparation, the "
                      "ARS and EGS hardening and the recovery reissue out; "
                      f"nothing was changed. Once none of them runs (fuser -v {USER_IDENTITY_LOCK} lists each process "
                      "that has it open), remove it and run this again: the next run makes it 0600")
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise Refusal(f"another apply or rollback of this rotation, a run of the user identity helper "
                      f"(scripts/remote_alpha_user_identity.sh), of the ES upgrade (scripts/remote_alpha_upgrade_es.sh), "
                      f"of the service upgrade (scripts/remote_alpha_upgrade_service.sh), of the host updates "
                      f"(scripts/remote_alpha_host_updates.sh), of the ES config/TLS preparation "
                      f"(scripts/remote_alpha_prepare_es_config_tls.sh), of the ARS or EGS hardening "
                      f"(scripts/remote_alpha_harden_ars_service.sh, scripts/remote_alpha_harden_egs_service.sh) "
                      f"or of the recovery reissue, or a shell "
                      f"opened at step 6 of the user identity runbook (Network access), holds {USER_IDENTITY_LOCK}; "
                      f"nothing was changed. Run this again once it has finished (fuser -v {USER_IDENTITY_LOCK} lists "
                      "each process that has it open)") from None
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
        fd = os.open(host(BACKUP_ROOT), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return []
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        return [f"an apply or rollback is running now (it holds the lock on {BACKUP_ROOT}); its backup and "
                "temporary files are not judged while it runs: run check again once it has ended"]
    except OSError as exc:
        return [f"cannot lock {BACKUP_ROOT}: {exc.strerror}"]
    finally:
        os.close(fd)
    return []


def backup_root_ready():
    root = host(BACKUP_ROOT)
    parent_problems = folder_chain_problems(os.path.dirname(BACKUP_ROOT))
    if parent_problems:
        raise Refusal("; ".join(parent_problems))
    try:
        os.mkdir(root, 0o700)
    except FileExistsError:
        pass
    st = os.lstat(root)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != root_uid():
        raise Refusal(f"{BACKUP_ROOT} must be a folder root owns")
    os.chmod(root, 0o700)
    return root


def make_backup(state, rotated_data, ags_new):
    """Copy the three configs, as inspect read them, into a new 0700 folder
    with a manifest of their bytes, owners and modes and of the bytes apply
    will write. The folder gets its final name only once all of it is on
    disk and every config still holds what inspect read."""
    root = backup_root_ready()
    # The key of an apply that put everything back is the next apply's new key
    # again, so its backup can have this second's name: wait for the next one.
    while True:
        name = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + ags_new["key_id"]
        final = os.path.join(root, name)
        if not os.path.lexists(final):
            break
        check_stop()
        time.sleep(0.05)
    incomplete = os.path.join(root, INCOMPLETE_PREFIX + name)
    os.mkdir(incomplete, 0o700)
    try:
        os.chmod(incomplete, 0o700)
        entries = []
        for config, path, _ in CONFIGS:
            data = state["data"][config]
            write_new_file(os.path.join(incomplete, f"{config}.json"), data)
            entries.append(dict(state["files"][config], copy=f"{config}.json",
                                rotated_sha256=sha256_hex(rotated_data[config])))
        manifest = {"schema": BACKUP_SCHEMA, "files": entries}
        write_new_file(os.path.join(incomplete, BACKUP_MANIFEST),
                       (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode())
        sync_dir(incomplete)
        test_point("backup-copied")
        for config, path, _ in CONFIGS:
            now, _ = read_regular_file(host(path), shown=path)
            if sha256_hex(now) != state["files"][config]["sha256"]:
                raise Refusal(f"{path} changed while apply ran")
        check_stop()
        test_point("backup-written")
        os.rename(incomplete, final)
        sync_dir(root)
    except BaseException:
        shutil.rmtree(incomplete, ignore_errors=True)
        raise
    return final


def backup_index(backup_dir, dir_fd, path):
    """Copy ARS's index into the backup with a manifest of its own, written
    last: an index manifest on disk means the copy is complete."""
    data, st, problems = read_index(dir_fd, path)
    if problems:
        raise Refusal("; ".join(problems))
    write_new_file(os.path.join(backup_dir, INDEX_COPY), data)
    record = {"schema": BACKUP_SCHEMA, "path": path, "copy": INDEX_COPY, "sha256": sha256_hex(data),
              "size": len(data), "uid": st.st_uid, "gid": st.st_gid, "mode": mode_text(st)}
    write_record(backup_dir, INDEX_MANIFEST, record)
    return record


def exact_keys(doc, keys, what):
    if not isinstance(doc, dict) or sorted(doc) != sorted(keys):
        raise Refusal(f"{what} does not have exactly the fields {sorted(keys)}")


def is_count(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def read_backup(backup_dir):
    """A backup of this rotation, with every field and copy checked before
    anything is restored: (entries with their copies, index record and copy
    or None)."""
    try:
        st = os.lstat(backup_dir)
    except OSError as exc:
        raise Refusal(f"cannot read {backup_dir}: {exc.strerror}") from None
    if not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o700 or st.st_uid != root_uid():
        raise Refusal("the backup folder must be a 0700 folder root owns")
    data, _ = read_regular_file(os.path.join(backup_dir, BACKUP_MANIFEST))
    manifest = parse_strict(data, "the backup manifest")
    exact_keys(manifest, ("schema", "files"), "the backup manifest")
    if manifest["schema"] != BACKUP_SCHEMA:
        raise Refusal("the backup manifest is not one of this rotation")
    files = manifest["files"]
    if not isinstance(files, list) or len(files) != len(CONFIGS):
        raise Refusal("the backup manifest does not list the three configs")
    entries = []
    for entry, (config, path, group) in zip(files, CONFIGS):
        exact_keys(entry, ("path", "copy", "sha256", "rotated_sha256", "size", "uid", "gid", "mode"),
                   f"the backup manifest's entry for {path}")
        if entry["path"] != path or entry["copy"] != f"{config}.json":
            raise Refusal("the backup manifest does not list the three configs in order")
        if not is_hex(entry["sha256"], 64) or not is_hex(entry["rotated_sha256"], 64) or not is_count(entry["size"]):
            raise Refusal(f"the backup manifest's entry for {path} has no SHA-256 or size")
        if entry["uid"] != root_uid() or entry["gid"] != group_id(group) or entry["mode"] != f"{CONFIG_MODE:04o}":
            raise Refusal(f"the backup manifest gives {path} an owner or mode other than root:{group} {CONFIG_MODE:04o}")
        copy, _ = read_regular_file(os.path.join(backup_dir, entry["copy"]))
        if sha256_hex(copy) != entry["sha256"] or len(copy) != entry["size"]:
            raise Refusal(f"the backup copy of {path} does not match its manifest")
        if config == "egs":
            copy, doc = egs_rollback_copy(copy, f"the backup copy of {path}")
        else:
            doc = parse_strict(copy, f"the backup copy of {path}")
        entries.append((entry, copy, doc))
    index = None
    if os.path.lexists(os.path.join(backup_dir, INDEX_MANIFEST)):
        data, _ = read_regular_file(os.path.join(backup_dir, INDEX_MANIFEST))
        record = parse_strict(data, "the index manifest")
        exact_keys(record, ("schema", "path", "copy", "sha256", "size", "uid", "gid", "mode"), "the index manifest")
        if record["schema"] != BACKUP_SCHEMA or record["copy"] != INDEX_COPY or not isinstance(record["path"], str):
            raise Refusal("the index manifest is not one of this rotation")
        if not is_hex(record["sha256"], 64) or not is_count(record["size"]):
            raise Refusal("the index manifest has no SHA-256 or size")
        mode = record["mode"]
        if record["uid"] not in (root_uid(), user_id("ars")) or record["gid"] not in (root_gid(), group_id("ars")) \
                or not (isinstance(mode, str) and len(mode) == 4 and set(mode) <= set("01234567")) \
                or int(mode, 8) & 0o7022:
            raise Refusal("the index manifest gives the index an owner or mode this rotation does not restore")
        copy, _ = read_regular_file(os.path.join(backup_dir, INDEX_COPY), INDEX_MAX_BYTES)
        if sha256_hex(copy) != record["sha256"] or len(copy) != record["size"]:
            raise Refusal("the backup copy of ARS's index does not match its manifest")
        index = (record, copy)
    return entries, index


def egs_rollback_copy(copy, shown):
    """The egs.json a rollback puts back, and its document: the backup's
    copy with publication.update_revision two above the copy's, one above
    the revision the rotation wrote. ES keeps the highest revision it has
    seen as its trust floor, in its installation database, and refuses
    trust under a lower one and does not start under it
    (.docs/system_overview/contracts.md, section 8, "Trust floor"), so the
    old keys and lists go back under a revision ES has not seen."""
    doc = parse_strict(copy, shown)
    publication = doc.get("publication")
    revision = publication.get("update_revision") if isinstance(publication, dict) else None
    if not isinstance(revision, int) or isinstance(revision, bool) or not 1 <= revision <= MAX_UPDATE_REVISION - 2:
        raise Refusal(f"{shown} has no publication.update_revision from 1 to {MAX_UPDATE_REVISION - 2}, "
                      "so a rollback cannot put its lists back above the revision the rotation wrote")
    publication["update_revision"] = revision + 2
    return render_json(doc), doc


def stale_problems(entries):
    """Configs that changed since the rotation that made the backup: a
    rollback restores a backup only over the configs it replaced, or over
    its own copies, egs.json's under its raised revision."""
    problems = []
    for entry, copy, _ in entries:
        try:
            now, _ = read_regular_file(host(entry["path"]), shown=entry["path"])
        except Refusal as exc:
            problems.append(str(exc))
            continue
        if sha256_hex(now) not in (entry["sha256"], entry["rotated_sha256"], sha256_hex(copy)):
            problems.append(f"{entry['path']} is neither the config this backup's rotation wrote nor the one it replaced")
    return problems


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
# but root may be able to change it (red-team RT60-2). The wrapper,
# scripts/remote_alpha_rotate_signing_keys.sh, checks that before any of
# this file runs, which is the check that counts: a check in this file is
# gone once someone replaces the file. This one is the second line, for this
# file started on its own, and it covers the whole scripts folder.

SCRIPTS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def checkout_owner():
    """The uid that alone may be able to change the checkout: root on a host.
    Under a test --host-root the guard runs only when a test names the uid in
    SIGNING_KEY_ROTATION_TEST_CHECKOUT_OWNER, and None means it does not run."""
    if not test_mode():
        return 0
    value = test_env("CHECKOUT_OWNER")
    return int(value) if value else None


def checkout_problems(scripts_dir, owner):
    """Why someone other than owner could change the code this rotation runs
    as root, or [] when nobody else can. Every folder from / down to
    scripts_dir must belong to root or owner and be writable by neither its
    group nor others, unless it has the sticky bit (as /tmp has). Everything
    under scripts_dir must belong to owner, be a folder or a regular file,
    and be writable by neither its group nor others. No symbolic link
    counts: one could point anywhere."""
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


def require_root_only_checkout():
    owner = checkout_owner()
    if owner is None:
        return
    problems = checkout_problems(SCRIPTS_DIR, owner)
    if problems:
        who = "root" if owner == 0 else f"uid {owner}"
        shown = "; ".join(problems[:20])
        more = f" (and {len(problems) - 20} more)" if len(problems) > 20 else ""
        raise Refusal(f"someone other than {who} can change the code this rotation runs as root: {shown}{more}; "
                      "hand the clone to root first (chown -R root:root and chmod -R go-w), in folders that only "
                      "root can change; nothing was changed")


# The service steps. apply stops at the first failed step and rolls back; a
# rollback tries every step and records how each one went.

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


def stop_services(steps, best_effort):
    """Stop ES, then AGS, then ARS. Returns whether every stop worked."""
    ok = True
    for unit in ("es", "ags", "ars"):
        ok &= take_step(steps, f"stop {unit}", lambda unit=unit: systemctl("stop", unit), best_effort)
    return ok


def restart(unit):
    """Restart unit, also when systemd refuses further starts of it because
    it failed too often in a short time: a service whose key the secret store
    does not have ends at every start."""
    systemctl("reset-failed", unit, check=False)
    systemctl("restart", unit)


def start_services(steps, docs, best_effort):
    """Restart ARS on its index, EGS on its key, then AGS, then ES, which
    fetches EGS's trust policy when it starts, so EGS must already accept
    connections. Each is a restart, never a start: start does nothing to a
    unit that something else started after the stop, and such a process
    may have read the files before they were written (red-team RT10-7). A
    restart gives a process that read them after. Returns whether every
    step worked."""
    ok = True
    ok &= take_step(steps, "restart ars", lambda: restart("ars"), best_effort)
    ok &= take_step(steps, "wait for ars", lambda: wait_listening("ars", docs), best_effort)
    ok &= take_step(steps, "restart egs", lambda: restart("egs"), best_effort)
    ok &= take_step(steps, "wait for egs", lambda: wait_listening("egs", docs), best_effort)
    ok &= take_step(steps, "restart ags", lambda: restart("ags"), best_effort)
    ok &= take_step(steps, "restart es", lambda: restart("es"), best_effort)
    return ok


def require_ars_stopped():
    state = units_active()["ars"]
    if state not in ("inactive", "failed"):
        raise Refusal(f"ars is {state} after systemctl stop ars")


def restore(report, docs, configs, index, leftovers, keep):
    """Put configs (entries with their copies) and the index (record and
    copy, or None) back, restart the services, and wait for them. keep is
    (backup folder, name) for a copy of the index the restore replaces.
    Every step is tried; the result says what state the host is in, and is
    rolled_back only when every step worked and the services answer. As
    after apply's restarts, each unit that runs must see the host's files,
    each config put back must still hold its copy, and the index must still
    hold every record of its copy; otherwise the result is rollback_failed."""
    steps = report.setdefault("rollback_steps", [])
    services_ok = stop_services(steps, True)
    restored_ok = True
    if leftovers:
        restored_ok &= take_step(steps, "remove the temporary files a stopped rotation left",
                                 lambda: remove_leftovers(report, leftovers), True)
    for entry, copy, _ in configs:
        restored_ok &= take_step(steps, f"restore {entry['path']}", lambda e=entry, c=copy: restore_config(e, c), True)
    if index is not None:
        def put_index_back():
            kept = restore_index(*index, keep)
            if kept is not None:
                report["replaced_index_kept"] = kept
        restored_ok &= take_step(steps, f"restore {index[0]['path']}", put_index_back, True)
    services_ok &= start_services(steps, docs, True)
    if not restored_ok:
        report["result"] = "rollback_failed"
        return
    try:
        ok, report["after_rollback"] = wait_until_up(docs)
    except Exception as exc:  # noqa: BLE001 - recorded in the result
        ok = False
        report["after_rollback_error"] = str(exc)
    # As apply does after its restarts: each restarted unit must see the
    # host's files, and each config put back must still hold the backup's
    # bytes (a command a unit runs when it starts could rewrite it).
    try:
        problems = services_view_problems(index[0]["path"] if index is not None else None,
                                          {entry["path"]: copy for entry, copy, _ in configs}, "the rollback put back",
                                          running_only=True)
    except Exception as exc:  # noqa: BLE001 - recorded in the result
        problems = [f"cannot compare the files the services see after the restart: {exc}"]
    if index is not None:
        try:
            problem = index_after_restart_problem(index[0]["path"], index[1], "kept")
        except Exception as exc:  # noqa: BLE001 - recorded in the result
            problem = f"{index[0]['path']} cannot be read after the restart: {exc}"
        if problem is not None:
            kept = report.get("replaced_index_kept")
            problems.append(problem + f"; the copy put back is {os.path.join(keep[0], INDEX_COPY)}"
                            + (f", and the index it replaced is kept as {kept}" if kept else ""))
    if problems:
        report["result"] = "rollback_failed"
        report["rollback_failure"] = "; ".join(problems)
        return
    report["result"] = "rolled_back" if ok and services_ok else "rolled_back_unhealthy"
    if report["result"] == "rolled_back_unhealthy":
        # AGS and EGS do not start while the store is sealed, whichever keys
        # their configs name.
        try:
            fault = store_fault()
            report["store_fault"] = fault and f"the secret store does not sign with the newest keys of AGS and EGS: {fault}"
        except Exception as exc:  # noqa: BLE001 - recorded in the result
            report["store_fault"] = STORE_NOT_ASKED + str(exc)


def result_text(report):
    fault = report.get("store_fault")
    return f"result {report['result']}" + (f"; {fault}" if fault else "")


def restore_config(entry, copy):
    replace_config(entry["path"], copy, entry["uid"], entry["gid"], int(entry["mode"], 8))
    test_point("restored-" + os.path.basename(entry["path"]))
    after, _ = read_regular_file(host(entry["path"]), shown=entry["path"])
    if sha256_hex(after) != sha256_hex(copy):
        raise Failed(f"{entry['path']} does not match its backup after the restore")


def restore_index(record, copy, keep):
    """Put the index copy back. The index it replaces, when it differs, is
    first kept in the backup folder (keep: folder and name), so a rollback
    never destroys the only copy of a record ARS took since (red-team
    RT10-3). Returns the kept copy's path, or None."""
    require_ars_stopped()
    dir_fd, problems = open_index_folder(record["path"])
    kept = None
    try:
        if problems:
            raise Failed("; ".join(problems))
        name = os.path.basename(record["path"])
        try:
            os.lstat(name, dir_fd=dir_fd)
            current, _ = read_regular_file(name, INDEX_MAX_BYTES, dir_fd=dir_fd, shown=record["path"])
        except FileNotFoundError:
            current = None
        if current is not None and current != copy:
            folder, keep_name = keep
            write_new_file(os.path.join(folder, keep_name), current)
            sync_dir(folder)
            kept = os.path.join(folder, keep_name)
        test_point("index-replaced-kept")
        replace_file(dir_fd, name, copy, record["uid"], record["gid"], int(record["mode"], 8))
        test_point("restored-index")
        after, _ = read_regular_file(name, INDEX_MAX_BYTES, dir_fd=dir_fd, shown=record["path"])
        if after != copy:
            raise Failed(f"{record['path']} does not match its backup after the restore")
    finally:
        os.close(dir_fd)
    return kept


def remove_leftovers(report, leftovers):
    """Remove the temporary files a stopped rotation left. Folders named
    like one are left in place and named in the report (check names them
    too): no rotation made them, and the files restored do not depend on
    them, so they do not fail the rollback."""
    removed, kept = [], []
    for folder, index_file, paths, folders in leftovers:
        kept += folders
        if not paths:
            continue
        if index_file is None:
            dir_fd = open_dir(host(folder))
        else:
            dir_fd, _ = open_index_folder(index_file)
        try:
            done, left = remove_temp_files(dir_fd, paths)
        finally:
            os.close(dir_fd)
        removed += done
        kept += left
    report["removed"] = removed
    if kept:
        report["folders_left_in_place"] = kept


def find_leftovers(ars_doc):
    """[(folder, the index it holds or None, [temporary files a stopped
    rotation left there], [folders there named like one])] for the config
    folder and the index folder."""
    found = []
    dir_fd = open_dir(host(CONFIG_DIR))
    try:
        paths, folders = leftover_temp_files(dir_fd, CONFIG_DIR)
    finally:
        os.close(dir_fd)
    if paths or folders:
        found.append((CONFIG_DIR, None, paths, folders))
    if ars_doc is not None:
        record, _, (paths, folders) = index_state(ars_doc)
        if paths or folders:
            found.append((os.path.dirname(record["path"]), record["path"], paths, folders))
    return found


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
    report, _ = inspect("check", args.new_store)
    if not report["problems"]:
        report["result"] = "ready"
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
    report, state = inspect("apply", args.new_store)
    report["events"] = events
    if report["problems"]:
        say(json.dumps(report, indent=2, sort_keys=True))
        raise Refusal(f"{len(report['problems'])} problem(s); nothing was changed")
    # From here on this run holds the lock (the backup root is made, when it
    # is missing, to hold it). A run that started or ended since inspect
    # left records or changed configs: the records are read again here, and
    # each config is checked again before it is copied and before it is
    # written.
    test_point("inspected")
    take_lock(backup_root_ready())
    late = unfinished_problems()
    if late:
        raise Refusal("; ".join(late) + "; nothing was changed")
    docs = state["docs"]
    try:
        check_stop()
        ags_new = state["new"]["ags"]
        rotated = rotate(docs, ags_new, state["new"]["egs"], state["stores"])
        rotated["ars"] = docs["ars"]
        data = {name: render_json(rotated[name]) for name, _, _ in CONFIGS}
        check_stop()
        backup_dir = make_backup(state, data, ags_new)
    except Interrupted as exc:
        raise Refusal(f"{exc} before any change; nothing was changed") from None
    except (Refusal, OSError, ValueError) as exc:
        # ValueError: a config that cannot be written back as it was read,
        # which the strict reader should already have refused in check.
        raise Refusal(f"{exc}; nothing was changed") from None
    report["backup_dir"] = backup_dir
    log("backup written to " + backup_dir)

    # From here on, any failure or interrupting signal puts the backup back.
    steps = report["steps"] = []
    written, index_backup = [], {}
    failure = None
    try:
        for name, path, group in CONFIGS:
            now, _ = read_regular_file(host(path), shown=path)
            if sha256_hex(now) != state["files"][name]["sha256"]:
                raise Refusal(f"{path} changed while apply ran")
            written.append(name)
            replace_config(path, data[name], root_uid(), group_id(group), CONFIG_MODE, point="config-temp-written:" + name)
            after, _ = read_regular_file(host(path), shown=path)
            if after != data[name]:
                raise Refusal(f"{path} does not hold the rotated config after the write")
            log(f"{path} written")
            check_stop()
        stop_services(steps, False)
        require_ars_stopped()
        index_file = state["index"]["path"]
        dir_fd, problems = open_index_folder(index_file)
        try:
            if problems:
                raise Refusal("; ".join(problems))
            index_backup["record"] = backup_index(backup_dir, dir_fd, index_file)
            replace_file(dir_fd, os.path.basename(index_file), EMPTY_INDEX, index_backup["record"]["uid"],
                         index_backup["record"]["gid"], int(index_backup["record"]["mode"], 8), point="index-temp-written")
        finally:
            os.close(dir_fd)
        log(f"ARS index moved into the backup; {index_file} is empty")
        check_stop()
        start_services(steps, rotated, False)
        log("ars, egs, ags and es restarted")
        ok, report["after"] = wait_until_up(rotated)
        if not ok:
            raise Refusal("ARS, EGS, AGS and ES do not all run and answer after the restart")
        views = services_view_problems(index_file, {path: data[name] for name, path, _ in CONFIGS})
        if views:
            raise Refusal("; ".join(views))
        retired, _ = read_regular_file(os.path.join(backup_dir, INDEX_COPY), INDEX_MAX_BYTES)
        problem = index_after_restart_problem(index_file, retired, "gone")
        if problem is not None:
            raise Refusal(problem)
        report["result"] = "rotated"
    except (Exception, Interrupted) as exc:  # noqa: BLE001 - every failure after the backup rolls back
        failure = exc
    SIGNALS["armed"] = False

    if failure is not None:
        log(f"apply failed: {failure}; rolling back")
        report["failure"] = str(failure)
        try:
            configs = []
            for name, path, group in CONFIGS:
                if name in written:
                    copy, doc = state["data"][name], docs[name]
                    if name == "egs":
                        copy, doc = egs_rollback_copy(copy, path)
                    configs.append((dict(state["files"][name], rotated_sha256=sha256_hex(data[name])), copy, doc))
            index = None
            if "record" in index_backup:
                record = index_backup["record"]
                copy, _ = read_regular_file(os.path.join(backup_dir, INDEX_COPY), INDEX_MAX_BYTES)
                index = ({k: record[k] for k in ("path", "uid", "gid", "mode")}, copy)
            restore(report, docs, configs, index, find_leftovers(docs["ars"]), (backup_dir, INDEX_REPLACED.format("apply")))
        except Exception as exc:  # noqa: BLE001 - recorded in the result
            report["result"] = "rollback_failed"
            report["rollback_failure"] = str(exc)
        problem = finish(report, backup_dir, SUMMARY)
        tail = f"; {problem}" if problem else f"; summary {os.path.join(backup_dir, SUMMARY)}"
        raise Failed(f"apply failed: {failure}; {result_text(report)}{tail}")
    problem = finish(report, backup_dir, SUMMARY)
    if problem:
        raise Failed(problem)
    log("summary written to " + os.path.join(backup_dir, SUMMARY))


def cmd_rollback(args):
    catch_signals()
    backup_dir = args.backup_dir
    root = host(BACKUP_ROOT)
    parent, name = os.path.split(os.path.normpath(backup_dir))
    if os.path.realpath(parent) != os.path.realpath(root) or not name or name.startswith(".") and not name.startswith(INCOMPLETE_PREFIX):
        raise Refusal(f"{backup_dir} is not a folder directly under {BACKUP_ROOT}")
    take_user_identity_lock()

    def lock_root():
        st = os.lstat(root)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != root_uid():
            raise Refusal(f"{BACKUP_ROOT} must be a folder root owns")
        take_lock(root)

    if name.startswith(INCOMPLETE_PREFIX):
        st = os.lstat(backup_dir)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != root_uid():
            raise Refusal(f"{backup_dir} is not a folder root owns")
        lock_root()
        shutil.rmtree(backup_dir)
        sync_dir(root)
        say(json.dumps({"schema": SCHEMA, "mode": "rollback", "backup_dir": backup_dir,
                        "result": "removed_incomplete_backup"}, indent=2, sort_keys=True))
        return
    lock_root()
    entries, index = read_backup(backup_dir)
    problems = stale_problems(entries)
    if problems:
        result, unfinished = last_outcome(backup_dir, backup_dir)
        # The refusal names the backup's state in the order check does
        # (unfinished_problems), so the two tell the same story: a rotation
        # that did not finish (no summary.json and no rollback.json, even if
        # its own rollback was stopped too), then a rollback that did not
        # finish, then a failed one. Each says to put the backup's copy back
        # by hand first, as check does (Opus re-check 27 of ES PR #88, R27-1
        # and O27-1; re-check 24, Sonnet O24-1).
        if not has_end(backup_dir):
            # A config changed after the rotation that made this backup was
            # stopped: a unit wrote it when the rotation restarted it, or a
            # hand edit.
            raise Refusal("; ".join(problems) + "; a rotation of this backup did not finish and a config changed "
                          f"since: put the backup's copy of each such config (in {backup_dir}) back by hand, then "
                          "roll back again")
        if unfinished:
            # A config changed after a rollback of this backup was stopped,
            # even after an earlier one that failed.
            raise Refusal("; ".join(problems) + "; a rollback of this backup did not finish and a config changed "
                          f"since: put the backup's copy of each such config (in {backup_dir}) back by hand, then "
                          "roll back again")
        if result == "rollback_failed":
            # A config changed after this backup's own rollback failed: a
            # unit wrote it when that rollback restarted it, or a hand edit.
            raise Refusal("; ".join(problems) + "; the last rollback of this backup could not put everything back "
                          f"and a config changed since: put the backup's copy of each such config (in {backup_dir}) "
                          "back by hand, then roll back again")
        raise Refusal("; ".join(problems) + "; a rollback puts a backup back only over the configs its rotation "
                      "replaced or wrote, so this one is not put back: it is not the latest rotation's backup, or "
                      "a config was changed after that rotation")
    result, unfinished = last_outcome(backup_dir, backup_dir)
    # Both results mean every file is back; only a rollback_failed one, or
    # one that did not finish, has something left to put back.
    if result in ("rolled_back", "rolled_back_unhealthy") and not unfinished:
        hint = "" if result == "rolled_back" else (
            "; the services did not all start or answer then: start the ones that do not run"
            " (systemctl restart ars, then egs, ags and es) and run check")
        raise Refusal(f"{backup_dir} was rolled back already (result {result}): its files are back, and putting its "
                      f"index back again would drop the records ARS took since, so nothing was changed{hint}")
    current_docs = {}
    for config, path, group in CONFIGS + (("ars", ARS_CONFIG, "ars"),):
        data, _ = read_regular_file(host(path), shown=path)
        current_docs[config] = parse_strict(data, path)
    if index is not None and index[0]["path"] != index_path(current_docs["ars"]):
        raise Refusal("the index manifest names another index than ars.json does")
    backup_docs = {entry["path"]: doc for entry, _, doc in entries}
    restoring = {role: (backup_docs[f"{CONFIG_DIR}/{role}.json"].get("signer") or {}).get("key_id") for role in ("ags", "egs")}
    current = {role: (current_docs[role].get("signer") or {}).get("key_id") for role in ("ags", "egs")}
    say(f"rollback: putting back AGS key {restoring['ags']} and EGS key {restoring['egs']} from {backup_dir} "
        f"(now {current['ags']} and {current['egs']})", sys.stderr)
    rollback_id = secrets.token_hex(8)
    report = {"schema": SCHEMA, "mode": "rollback", "backup_dir": backup_dir, "restoring": restoring, "replacing": current,
              "rollback_id": rollback_id}
    docs = {name: backup_docs[path] for name, path, _ in CONFIGS}
    docs["ars"] = current_docs["ars"]
    # Written before anything changes, so that check names a rollback that a
    # SIGKILL or a crash stops, and ended by rollback.json with the same ID.
    write_record(backup_dir, ROLLBACK_STARTED, {"schema": SCHEMA, "rollback_id": rollback_id,
                                                "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    try:
        restore(report, docs, entries, index, find_leftovers(current_docs["ars"]),
                (backup_dir, INDEX_REPLACED.format(rollback_id)))
    except Exception as exc:  # noqa: BLE001 - recorded in the result
        report["result"] = "rollback_failed"
        report["rollback_failure"] = str(exc)
    problem = finish(report, backup_dir, ROLLBACK_RECORD)
    if report["result"] != "rolled_back":
        raise Failed(f"rollback {result_text(report)}" + (f"; {problem}" if problem else ""))
    if problem:
        raise Failed(problem)


def main(argv):
    parser = argparse.ArgumentParser(prog="remote_alpha_rotate_signing_keys.py")
    parser.add_argument("--host-root", default="/", help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="command", required=True)
    for command, func in (("check", cmd_check), ("apply", cmd_apply)):
        parser_of_command = sub.add_parser(command)
        parser_of_command.add_argument("--new-store", action="store_true",
                                       help="the keys in use are of an earlier secret store than the present one")
        parser_of_command.set_defaults(func=func)
    rb = sub.add_parser("rollback")
    rb.add_argument("--backup-dir", required=True)
    rb.set_defaults(func=cmd_rollback)
    args = parser.parse_args(argv)
    if not os.path.isabs(args.host_root):
        print("remote alpha signing key rotation refused: --host-root must be absolute", file=sys.stderr)
        return 2
    set_host_root(args.host_root)
    try:
        require_root()
        require_root_only_checkout()
        args.func(args)
    except Refusal as exc:
        say(f"remote alpha signing key rotation refused: {exc}", sys.stderr)
        return 1
    except Failed as exc:
        say(f"remote alpha signing key rotation: {exc}", sys.stderr)
        return 1
    except OSError as exc:
        say(f"remote alpha signing key rotation stopped: {exc}", sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
