#!/usr/bin/env -S python3 -I
"""Remote Alpha ES upgrade: move the box's ES to a named commit and put
Nomad's API behind HTTPS.

This file is the implementation behind scripts/remote_alpha_upgrade_es.sh.
It takes the box from where the upgrade of ES PR #54 left it, ES built from
16cbf739 and Nomad enforcing ACLs on plain HTTP (the shape "locked-http"), to
the named commit with Nomad serving its API and RPC only over TLS 1.3 (the
shape "https"), part 2b of the Nomad lock. check and apply first read the
host's shape from nomad.hcl, Nomad's TLS directory, es.json and the installed
ES binaries. On "locked-http" check reports every change apply would make. On
"https" for the named commit there is nothing to do: both exit 0 and change
nothing. Any other shape is refused, naming what each part looks like. The
host steps:

  build           (unprivileged) build es, es-runtime-support and the
                  config check helper from this clean checkout, with
                  provenance
  check           (root, read-only) verify the payload and the host and
                  print every change apply would make; refuse anything
                  this upgrade was not written for
  apply           (root) check, back up, stop ES, issue Nomad's TLS
                  material, restart Nomad on HTTPS, provision its ACLs
                  again, migrate es.json, install the binaries, start ES
                  and verify; on any failure, put the backup back
  rollback        (root) put a backup back and start Nomad and ES; refuse,
                  before anything stops, a backup whose es.json would leave
                  ES trusting a CA without its namespace binding or would
                  admit a user name again, or that holds a client CA file
  drop-retired-profile
                  (root) back up the installed es.json and take the runtime
                  profile current ES no longer has out of it, with the
                  workload grants for that profile and nothing else
  narrow-config   (root) before an older ES comes back: put a changed copy of
                  the installed es.json in its place, and only if all that
                  the copy does is take out callers, workload grants, egress
                  lanes or the agent runtime profile; refuse any other
                  difference and name it
  put-back-state  (root) put a copy of ES's installation database in place of
                  the one in use, for the ES that is installed now: with ES
                  stopped, have that ES apply the restore rule to the copy
                  first, and put nothing in place when it does not or when a
                  floor it is given is below one this host has used

and the host-independent pieces they are built on:

  migrate-config  turn an es.json that reaches Nomad over plain HTTP into
                  the one current ES needs: add the Nomad TLS keys and
                  today's workload grants, and take the retired runtime
                  profile out
  provision-key   create the retained-result key file, or accept an
                  existing one that already meets ES's rules (check and
                  apply use it to verify the key the first upgrade made)
  backup          copy named files, with owner, mode and SHA-256, into a
                  new root-only backup directory
  restore         put every file of such a backup back exactly, with the
                  same refusal as rollback

apply, rollback, restore, drop-retired-profile, narrow-config and
put-back-state hold the user identity helper's lock from their first read of
es.json to their last write, and refuse while another run holds it.

Everything refuses what it does not recognise rather than guess. Nothing
prints key or token material.
"""

import argparse
import base64
import contextlib
import ctypes
import errno
import fcntl
import grp
import hashlib
import json
import os
import pwd
import re
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time

# The retained-result key: exactly 32 raw bytes (an HMAC-SHA-256 key), a
# regular file with one link, owned by the user ES runs as, mode 0400 or
# 0600, in a directory owned by that user or root that is not group- or
# world-writable. ES checks this when it starts
# (es/admission/result_auth.go); provision-key checks it first so that a
# bad key is refused before ES is stopped.
RETAINED_RESULT_KEY_BYTES = 32
RETAINED_RESULT_KEY_MODES = (0o400, 0o600)


class Refusal(Exception):
    """A condition the upgrade will not proceed past."""


def clean_absolute(path):
    return (
        isinstance(path, str)
        and path.startswith("/")
        and not path.startswith("//")
        and os.path.normpath(path) == path
        and path.strip() == path
        and "\x00" not in path
        and os.path.dirname(path) != "/"
    )


def leaf_paths(value, prefix=""):
    """Every key path of a JSON document, with list positions as [].

    Values are not returned, so the result is safe to print."""
    paths = set()
    if isinstance(value, dict):
        for key, child in value.items():
            path = f"{prefix}.{key}" if prefix else key
            child_paths = leaf_paths(child, path)
            paths |= child_paths or {path}
    elif isinstance(value, list):
        for child in value:
            paths |= leaf_paths(child, prefix + "[]") or {prefix + "[]"}
    return paths


def insert_after(mapping, after_key, key, value):
    """A copy of mapping with key inserted just after after_key."""
    if after_key not in mapping:
        raise Refusal(f"expected key {after_key!r} is missing")
    out = {}
    for existing, existing_value in mapping.items():
        out[existing] = existing_value
        if existing == after_key:
            out[key] = value
    return out


# Nomad's HTTPS identity on the box: what scripts/70_linux_setup.sh issues
# and what ES then trusts. A test keeps the TLS paths and the server name
# equal to the setup's.
NOMAD_PORT = 4646
NOMAD_TLS_DIR = "/etc/nomad.d/tls"
NOMAD_CA_FILE = NOMAD_TLS_DIR + "/ca.pem"
NOMAD_CERT_FILE = NOMAD_TLS_DIR + "/server.pem"
NOMAD_KEY_FILE = NOMAD_TLS_DIR + "/server-key.pem"
NOMAD_SERVER_NAME = "server.global.nomad"
NOMAD_TLS_KEYS = ("server_name", "root_ca_file", "server_spki_sha256")
SPKI_CHARS = set("0123456789abcdef")


def nomad_port():
    """Nomad's HTTP(S) port: 4646, or a free one the real-Nomad test sets
    under a test host root."""
    if HOST_ROOT != "/" and os.environ.get("ES_UPGRADE_TEST_NOMAD_PORT"):
        return int(os.environ["ES_UPGRADE_TEST_NOMAD_PORT"])
    return NOMAD_PORT


def nomad_http_addr():
    return f"http://127.0.0.1:{nomad_port()}"


def nomad_https_addr():
    return f"https://127.0.0.1:{nomad_port()}"


def valid_spki(value):
    return isinstance(value, str) and len(value) == 64 and set(value) <= SPKI_CHARS


def migrate_config(doc, spki_sha256, expected_source_paths=None):
    """Return (new_doc, changes) for an es.json document.

    The box's es.json reaches Nomad at its plain-HTTP address. The migrated
    one reaches it at the HTTPS address, trusting only Nomad's CA for
    Nomad's server name, and pins spki_sha256, the SHA-256 of the server
    certificate's public key. When expected_source_paths is given, the
    input's key paths, the retired runtime profile's aside, must equal it
    exactly, so an es.json with any key this upgrade was not written for is
    refused.

    A document that already reaches Nomad over HTTPS is never changed: it is
    returned as it is when it carries exactly the values above and today's
    workload grants, and refused otherwise. The ES that reads such a document
    enforces grants, so a grant added there would give a caller a network it
    does not have."""
    if not isinstance(doc, dict):
        raise Refusal("es.json is not a JSON object")
    if not valid_spki(spki_sha256):
        raise Refusal("the pin must be the lowercase hex SHA-256 of Nomad's server public key (64 characters)")
    nomad = doc.get("nomad")
    if not isinstance(nomad, dict) or not nomad.get("base_url"):
        raise Refusal("es.json has no nomad.base_url: this upgrade is for a submit-enabled ES")

    target = {"base_url": nomad_https_addr(), "server_name": NOMAD_SERVER_NAME,
              "root_ca_file": NOMAD_CA_FILE, "server_spki_sha256": spki_sha256}
    if any(key in nomad for key in NOMAD_TLS_KEYS):
        if not all(nomad.get(key) == value for key, value in target.items()):
            raise Refusal(
                "es.json already has Nomad TLS settings with other values; "
                "it was changed by something other than this upgrade"
            )
        if drop_retired_runtime_profile(doc)[1]:
            raise Refusal(f"es.json still has the retired runtime profile {RETIRED_RUNTIME_PROFILE}; "
                          "drop-retired-profile takes it out")
        if "admission_policy" not in doc:
            raise Refusal(
                "es.json already reaches Nomad over HTTPS and has no workload grants, and this upgrade writes them only "
                "when it moves es.json to HTTPS; the owner adds one by hand for a run that should have the network"
            )
        return add_workload_grants(doc)
    if nomad["base_url"] != nomad_http_addr():
        raise Refusal(f"es.json's nomad.base_url is {nomad['base_url']!r}, not {nomad_http_addr()!r}")

    new_doc, retired_changes = drop_retired_runtime_profile(doc)
    if expected_source_paths is not None:
        found = leaf_paths(new_doc)
        expected = set(expected_source_paths)
        if found != expected:
            raise Refusal(
                "es.json's keys differ from the build this upgrade was written for: "
                f"unexpected {sorted(found - expected)}, missing {sorted(expected - found)}"
            )

    new_nomad = dict(nomad, base_url=target["base_url"])
    after = "base_url"
    for key in NOMAD_TLS_KEYS:
        new_nomad = insert_after(new_nomad, after, key, target[key])
        after = key
    new_doc, grant_changes = add_workload_grants(dict(new_doc, nomad=new_nomad))
    return new_doc, ["nomad.base_url", *[f"nomad.{key}" for key in NOMAD_TLS_KEYS], *retired_changes, *grant_changes]


# The runtime profile ES had for a retired agent, Codex, and the execution
# config it read. Current ES refuses an es.json that still has the config
# block or a workload grant for the profile, so the migration takes both out,
# and drop-retired-profile does it on a box that is already on HTTPS.
RETIRED_RUNTIME_PROFILE = "control-plane-normal-shell/v1"


def drop_retired_runtime_profile(doc):
    """Return (new_doc, changes): doc without the retired runtime profile's
    config and without the workload grants for it. The config of any other
    profile stays; ES's own config check judges it. A runtime_profiles
    that then holds no profile goes too."""
    changes = []
    execution = doc.get("execution")
    profiles = execution.get("runtime_profiles") if isinstance(execution, dict) else None
    if isinstance(profiles, dict) and "control_plane_normal_shell" in profiles:
        kept = {name: config for name, config in profiles.items() if name != "control_plane_normal_shell"}
        execution = dict(execution, runtime_profiles=kept)
        if not kept:
            del execution["runtime_profiles"]
        doc = dict(doc, execution=execution)
        changes.append("execution.runtime_profiles.control_plane_normal_shell (removed)")
    policy = doc.get("admission_policy")
    grants = policy.get("workload_grants") if isinstance(policy, dict) else None
    rules = grants.get("rules") if isinstance(grants, dict) else None
    if isinstance(rules, list):
        kept = [rule for rule in rules if not (isinstance(rule, dict) and rule.get("runtime_profile") == RETIRED_RUNTIME_PROFILE)]
        if len(kept) != len(rules):
            doc = dict(doc, admission_policy=dict(policy, workload_grants=dict(grants, rules=kept)))
            changes.append("admission_policy.workload_grants.rules (grants for the retired profile removed)")
    return doc, changes


# Today's workload grants (.docs/execution_lifecycle/contracts.md, section
# 5B). Current ES admits a run that requests the network only with a grant
# that names its publisher and its caller, and no setting turns grants off,
# so the upgrade writes the grants that keep the box's flows as they are: for
# each <prefix> in ES's allowlist, the publisher
# spiffe://execution.internal/<prefix> may run its own static-script runs
# that request the network, called by that same principal, on ES's default
# runtime profile, through the only lane before egress lanes land. A user caller
# (a prefix whose first segment is "user", in any letter case, so that a
# look-alike is not granted either) gets no grant here: the owner
# writes a rule naming the user when a user should have the network. They
# are the rules scripts/72_supported_local_setup.sh writes; a test keeps the
# two equal.
WORKLOAD_GRANT_LANE = "unrestricted"


def today_workload_grants(doc):
    """The workload grants for es.json: one exact grant per allowlist entry
    that is not a user, with that principal as both publisher and caller,
    sealed with the key ES verifies artifact evidence with. ES's own config
    check refuses what it would not run, and check runs it on the migrated
    es.json before apply changes anything."""
    authorization = doc.get("authorization") if isinstance(doc.get("authorization"), dict) else {}
    prefixes = authorization.get("allowed_spiffe_path_prefixes")
    if not isinstance(prefixes, list) or not prefixes or not all(isinstance(p, str) and p for p in prefixes):
        raise Refusal("es.json's authorization.allowed_spiffe_path_prefixes is not a list of caller paths")
    verification = doc.get("verification") if isinstance(doc.get("verification"), dict) else {}
    provenance = verification.get("provenance") if isinstance(verification.get("provenance"), dict) else {}
    key_id = provenance.get("key_id")
    if not isinstance(key_id, str) or not key_id:
        raise Refusal("es.json has no verification.provenance.key_id")
    return {
        "egress_lanes": [{"name": WORKLOAD_GRANT_LANE, "reaches_workload_vault": True}],
        "rules": [
            {
                "id": f"{prefix.replace('/', '-')}-default",
                "publisher_principal": f"spiffe://execution.internal/{prefix}",
                "caller_principal": f"spiffe://execution.internal/{prefix}",
                "signer_key_id": key_id,
                "artifact_type": "static-script",
                "runtime_profile": "static-script/default",
                "egress_lane": WORKLOAD_GRANT_LANE,
            }
            for prefix in prefixes if prefix.split("/", 1)[0].casefold() != "user"
        ],
    }


def add_workload_grants(doc):
    """Return (new_doc, changes): doc with today's workload grants as its
    admission_policy. A document that already carries exactly them is
    returned unchanged; one with any other admission_policy is refused."""
    grants = today_workload_grants(doc)
    if "admission_policy" not in doc:
        return insert_after(doc, "workload_vault_auth", "admission_policy", {"workload_grants": grants}), \
            ["admission_policy.workload_grants"]
    policy = doc["admission_policy"]
    if policy == {"workload_grants": grants}:
        return doc, []
    raise Refusal(
        "es.json already has an admission_policy other than the workload grants this upgrade writes; "
        "it was changed by something other than this upgrade"
    )


def render_json(doc):
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def check_key_parent(parent_fd, owner_uid):
    st = os.fstat(parent_fd)
    if not stat.S_ISDIR(st.st_mode):
        raise Refusal("the key's parent is not a directory")
    if st.st_uid not in (owner_uid, 0):
        raise Refusal("the key's parent directory must be owned by ES's user or root")
    if st.st_mode & 0o022:
        raise Refusal("the key's parent directory must not be group- or world-writable")


def check_key_stat(st, owner_uid):
    if not stat.S_ISREG(st.st_mode):
        raise Refusal("the key path is not a regular file")
    if st.st_nlink != 1:
        raise Refusal("the key file must have exactly one link")
    if st.st_uid != owner_uid:
        raise Refusal("the key file must be owned by ES's user")
    if stat.S_IMODE(st.st_mode) not in RETAINED_RESULT_KEY_MODES:
        raise Refusal("the key file's mode must be 0400 or 0600")
    if st.st_size != RETAINED_RESULT_KEY_BYTES:
        raise Refusal("the key file must hold exactly 32 bytes")


def provision_key(key_file, owner_uid, owner_gid, create_parent=True, dry_run=False):
    """Create the retained-result key, or accept an existing valid one.

    Returns "created", "exists" or (dry_run) "would create". The parent
    directory is created root:root 0755 when missing and create_parent is
    true. The key is written with O_EXCL and O_NOFOLLOW from os.urandom and
    then given to owner_uid with mode 0400. The key is never printed."""
    if not clean_absolute(key_file):
        raise Refusal("the key file must be a clean absolute path with a non-root parent")
    parent, name = os.path.split(key_file)
    try:
        parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        if not create_parent:
            raise Refusal("the key's parent directory does not exist")
        if dry_run:
            return "would create"
        grand = os.path.dirname(parent)
        if not os.path.isdir(grand) or os.path.islink(grand):
            raise Refusal("the key directory's parent does not exist")
        os.mkdir(parent, 0o755)
        os.chown(parent, 0, 0) if os.geteuid() == 0 else None
        os.chmod(parent, 0o755)
        parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise Refusal("the key's parent is a symbolic link or not a directory")
        raise
    try:
        check_key_parent(parent_fd, owner_uid)
        try:
            st = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            st = None
        if st is not None:
            check_key_stat(st, owner_uid)
            return "exists"
        if dry_run:
            return "would create"
        fd = os.open(
            name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o400,
            dir_fd=parent_fd,
        )
        try:
            data = os.urandom(RETAINED_RESULT_KEY_BYTES)
            written = os.write(fd, data)
            if written != RETAINED_RESULT_KEY_BYTES:
                raise Refusal("short write of the key file")
            os.fchown(fd, owner_uid, owner_gid)
            os.fchmod(fd, 0o400)
            os.fsync(fd)
            check_key_stat(os.fstat(fd), owner_uid)
        finally:
            os.close(fd)
        os.fsync(parent_fd)
        return "created"
    finally:
        os.close(parent_fd)


BACKUP_MANIFEST = "manifest.json"
# v2: the backups of this upgrade. A v1 backup, of ES PR #54's upgrade,
# also holds directory owners and modes that this restore does not put
# back, so it is refused here; the script at 16cbf739 restores it.
BACKUP_SCHEMA = "execution-substrate.remote-alpha.es-upgrade-backup.v2"


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def read_regular_file(path):
    """(data, stat) of a regular file, opened without following a link."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise Refusal(f"{path} is a symbolic link")
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Refusal(f"{path} is not a regular file")
        chunks = []
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks), st
    finally:
        os.close(fd)


def atomic_replace(path, data, uid, gid, mode):
    """Replace path with data, owner and mode in one rename.

    The new file is written next to the old one, synced, and renamed over
    it; the directory is synced after. A symbolic link at path is
    replaced, never followed."""
    parent, name = os.path.split(path)
    tmp = os.path.join(parent, f".{name}.es-upgrade.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        if os.geteuid() == 0:
            os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        os.unlink(tmp)
        raise
    os.close(fd)
    try:
        os.rename(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise
    dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def file_record(path):
    try:
        data, st = read_regular_file(path)
    except FileNotFoundError:
        return {"path": path, "exists": False}, None
    return {
        "path": path,
        "exists": True,
        "sha256": sha256_bytes(data),
        "size": len(data),
        "mode": format(stat.S_IMODE(st.st_mode), "04o"),
        "uid": st.st_uid,
        "gid": st.st_gid,
    }, data


def backup_files(backup_dir, paths):
    """Copy each path into a new backup directory and write its manifest.

    The directory must not exist yet; it is created 0700. A path that does
    not exist is recorded as absent. Returns the manifest."""
    if len(set(paths)) != len(paths) or not all(clean_absolute(p) for p in paths):
        raise Refusal("backup paths must be distinct clean absolute paths")
    os.mkdir(backup_dir, 0o700)
    os.chmod(backup_dir, 0o700)
    files_dir = os.path.join(backup_dir, "files")
    os.mkdir(files_dir, 0o700)
    entries = []
    for index, path in enumerate(paths):
        record, data = file_record(path)
        if data is not None:
            copy = f"{index:02d}-{os.path.basename(path)}"
            fd = os.open(os.path.join(files_dir, copy), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            record["copy"] = copy
        entries.append(record)
    manifest = {"schema": BACKUP_SCHEMA, "files": entries}
    fd = os.open(os.path.join(backup_dir, BACKUP_MANIFEST), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(manifest, indent=2) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    return manifest


def load_backup(backup_dir):
    st = os.lstat(backup_dir)
    if not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o700 or st.st_uid != os.geteuid():
        raise Refusal("the backup directory must be a 0700 directory owned by the user running the restore")
    data, _ = read_regular_file(os.path.join(backup_dir, BACKUP_MANIFEST))
    manifest = json.loads(data)
    if manifest.get("schema") != BACKUP_SCHEMA:
        raise Refusal("the backup manifest has an unknown schema")
    for entry in manifest["files"]:
        if not entry["exists"]:
            continue
        copy, _ = read_regular_file(os.path.join(backup_dir, "files", entry["copy"]))
        if sha256_bytes(copy) != entry["sha256"] or len(copy) != entry["size"]:
            raise Refusal(f"the backup copy of {entry['path']} does not match its manifest")
    return manifest


def restore_files(backup_dir):
    """Put every backed-up file back with its bytes, owner and mode.

    The whole backup is verified before anything is written. Files that
    were absent at backup time are left as they are and reported. Every
    other file is tried: a failure is recorded with its path and error, and
    the next file follows."""
    manifest = load_backup(backup_dir)
    restored, left, failed = [], [], []
    for entry in manifest["files"]:
        if not entry["exists"]:
            left.append(entry["path"])
            continue
        try:
            try:
                current, _ = file_record(entry["path"])
            except Refusal:
                current = {}  # a link or a non-file now stands there: replace it
            same = all(current.get(k) == entry[k] for k in ("exists", "sha256", "mode", "uid", "gid"))
            if not same:
                copy, _ = read_regular_file(os.path.join(backup_dir, "files", entry["copy"]))
                atomic_replace(entry["path"], copy, entry["uid"], entry["gid"], int(entry["mode"], 8))
            after, _ = file_record(entry["path"])
            if any(after.get(k) != entry[k] for k in ("sha256", "mode", "uid", "gid")):
                raise Refusal(f"{entry['path']} does not match its backup after the restore")
        except Exception as exc:  # noqa: BLE001 - every file is tried and recorded
            failed.append({"path": entry["path"], "error": str(exc)})
            continue
        restored.append({"path": entry["path"], "changed": not same})
    result = {"restored": restored, "absent_at_backup": left}
    if failed:
        result["failed"] = failed
    return result


def restore_failed_message(failed):
    """One line naming the files that are not back: at most five, then how
    many others there are."""
    shown = ", ".join(item["path"] for item in failed[:5])
    others = len(failed) - 5
    more = f" and {others} others" if others > 0 else ""
    return f"restore failed: {len(failed)} path(s) not back: {shown}{more}"


def empty_restore_result():
    return {"restored": [], "absent_at_backup": [], "removed": []}


# A service config binds a path namespace to one client CA
# (security.namespace_issuers); the CA itself sits in the client CA file the
# config names (tls.client_ca_file). The user identity helper
# (scripts/remote_alpha_user_identity.sh) binds "user" to its CA in AGS and ES.
# A config put back from before that binding, beside a client CA file that
# still holds the CA, lets the CA vouch for any caller, the operator included;
# a config put back from before a revocation admits the revoked name again.
# restore and rollback refuse both before anything stops. They never put a
# client CA file back: what it holds is the helper's to change.
USER_NAMESPACE = "user"
USER_CA_CERT = "/etc/execution-substrate/user-ca/ca-cert.pem"
USER_IDENTITY_WAY = ("revoke every user name and then run revoke --name <the last one> --remove-ca --apply with "
                     "scripts/remote_alpha_user_identity.sh (see the user identity runbook), then run this again")
# The helper, the recovery reissue of the Remote Alpha Linux recovery
# runbook, the signing key rotation (scripts/remote_alpha_rotate_signing_keys.sh),
# the service upgrade (scripts/remote_alpha_upgrade_service.sh), the ES
# config/TLS preparation (scripts/remote_alpha_prepare_es_config_tls.sh) and
# the ARS and EGS hardening (scripts/remote_alpha_harden_ars_service.sh,
# scripts/remote_alpha_harden_egs_service.sh) change the service configs and
# the client CA files only while they hold this lock. restore, rollback and
# apply hold it from their first read of those files to their last write, so
# none of the others' changes lands in between.
USER_IDENTITY_LOCK = "/run/execution-substrate-remote-alpha-user-identity.lock"

# Go's encoding/json matches a key to a struct field without regard to case,
# folding Unicode too ("ſ" matches "s", the Kelvin sign "k"), lets the last
# of repeated keys win and merges a repeated object into the first, and
# replaces bytes that are not UTF-8. Every real field name is lower-case
# ASCII, so a config is read only when no such rule can apply: strict UTF-8
# JSON, no repeated key anywhere, only lower-case ASCII keys on the objects
# read here. Any other config is refused, never read a second way, and so
# is one nested too deeply for Python's reader or whose tls.client_ca_file
# is not a clean absolute path.
_GO_FIELD_KEY = re.compile(r"\A[a-z0-9_]+\Z")


def _unique_keys(pairs):
    seen = set()
    for key, _ in pairs:
        if key in seen:
            raise ValueError(f"the key {key!r} is repeated")
        seen.add(key)
    return dict(pairs)


def _no_constant(name):
    raise ValueError(f"{name} is not JSON")


def trust_view(data):
    """(bindings, allowlist, client CA file) of a service config, read as
    ES and AGS read it. Raises ValueError for a config that Go's
    encoding/json could read otherwise than this does."""
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_keys, parse_constant=_no_constant)
        # A lone surrogate escape, which Go reads as U+FFFD.
        json.dumps(doc, ensure_ascii=False).encode("utf-8")
    except RecursionError:
        # Go reads up to 10,000 levels of nesting; Python's reader can stop sooner.
        raise ValueError("it is nested too deeply to read") from None
    if not isinstance(doc, dict):
        raise ValueError("it is not a JSON object")

    def section(key):
        value = doc.get(key)
        if value is not None and not isinstance(value, dict):
            raise ValueError(f"{key} is not an object")
        return value or {}

    issuers = section("security").get("namespace_issuers") or []
    prefixes = section("authorization").get("allowed_spiffe_path_prefixes") or []
    if not isinstance(issuers, list) or not all(isinstance(i, dict) for i in issuers):
        raise ValueError("security.namespace_issuers is not a list of objects")
    if not isinstance(prefixes, list) or not all(isinstance(p, str) for p in prefixes):
        raise ValueError("authorization.allowed_spiffe_path_prefixes is not a list of strings")
    for where, obj in [("the top level", doc), ("tls", section("tls")), ("security", section("security")),
                       ("authorization", section("authorization"))] + \
            [(f"security.namespace_issuers[{i}]", item) for i, item in enumerate(issuers)]:
        odd = sorted(k for k in obj if not _GO_FIELD_KEY.match(k))
        if odd:
            raise ValueError(f"it has the key {odd[0]!r} in {where}; only lower-case ASCII keys are read")
    bindings = set()
    for item in issuers:
        prefix, sha = item.get("path_prefix"), item.get("issuer_certificate_sha256")
        if not isinstance(prefix, str) or not isinstance(sha, str):
            raise ValueError("a namespace_issuers entry lacks a string path_prefix or issuer_certificate_sha256")
        bindings.add((prefix, sha))
    client_ca = section("tls").get("client_ca_file")
    if client_ca is not None and not isinstance(client_ca, str):
        raise ValueError("tls.client_ca_file is not a string")
    # ES and AGS open a relative path from their own working directory, which
    # is not this tool's: only a clean absolute path names one file for both.
    if client_ca and not (client_ca.startswith("/") and not client_ca.startswith("//") and "\x00" not in client_ca
                          and os.path.normpath(client_ca) == client_ca):
        raise ValueError(f"tls.client_ca_file {client_ca!r} is not a clean absolute path")
    return bindings, list(prefixes), client_ca


def pem_certificate_sha256s(data):
    """SHA-256 of the DER of every certificate block, as ES's binding names it."""
    out, rest = set(), data.decode("ascii", "replace")
    while "-----BEGIN CERTIFICATE-----" in rest:
        rest = rest.split("-----BEGIN CERTIFICATE-----", 1)[1]
        body, _, rest = rest.partition("-----END CERTIFICATE-----")
        out.add(sha256_bytes(base64.b64decode("".join(body.split()), validate=True)))
    return out


def under(path, namespace):
    return path == namespace or path.startswith(namespace + "/")


def take_user_identity_lock():
    """Hold the user identity helper's lock until this process ends, or
    refuse while another run holds it. Opened as the helper opens it."""
    path = host(USER_IDENTITY_LOCK)
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
    except OSError as exc:
        raise Refusal(f"cannot open the user identity helper's lock file {USER_IDENTITY_LOCK} ({exc.strerror}); "
                      "nothing was changed")
    st = os.fstat(fd)
    if st.st_uid != os.geteuid() or not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise Refusal(f"the lock file {USER_IDENTITY_LOCK} is not a regular file owned by this user; nothing was changed")
    if stat.S_IMODE(st.st_mode) & 0o077:
        # flock needs only a descriptor open for reading, so an account
        # that can open the file can hold the lock and keep every tool that
        # takes it out.
        os.close(fd)
        raise Refusal(f"the lock file {USER_IDENTITY_LOCK} can be opened by other accounts "
                      f"(mode {stat.S_IMODE(st.st_mode):04o}), and any of them could hold it and keep the ES upgrade, "
                      "the user identity helper, the signing key rotation, the service upgrade, the ES config/TLS "
                      "preparation, the ARS and EGS hardening and the recovery reissue out; nothing was changed. "
                      f"Once none of them runs (fuser -v {USER_IDENTITY_LOCK} lists each "
                      "process that has it open), remove it and run this again: the next run makes it 0600")
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise Refusal(f"another apply, rollback, restore, drop-retired-profile, narrow-config or put-back-state of "
                      f"this upgrade, a run of the user identity helper "
                      f"(scripts/remote_alpha_user_identity.sh), of the signing key rotation "
                      f"(scripts/remote_alpha_rotate_signing_keys.sh), of the service upgrade "
                      f"(scripts/remote_alpha_upgrade_service.sh), of the host updates "
                      f"(scripts/remote_alpha_host_updates.sh), of the ES config/TLS preparation "
                      f"(scripts/remote_alpha_prepare_es_config_tls.sh), of the ARS or EGS hardening "
                      f"(scripts/remote_alpha_harden_ars_service.sh, scripts/remote_alpha_harden_egs_service.sh) "
                      f"or of the recovery reissue, or a shell "
                      f"opened at step 6 of the user identity runbook (Network access), holds {USER_IDENTITY_LOCK}; "
                      f"nothing was changed. Run this again once it has finished (fuser -v {USER_IDENTITY_LOCK} lists "
                      "each process that has it open)")
    return fd


def refuse_split_trust(manifest, backup_dir):
    """Refuse a restore that would put back a client CA file a service config
    names, or after which a client CA file would hold a CA that a service
    config binds now, or the user CA, while the restored config does not bind
    it so, or after which a config would allow a path below a bound namespace
    (user included) that it no longer allows. Reads only; raises Refusal."""
    restored = {e["path"]: os.path.join(backup_dir, "files", e["copy"]) for e in manifest["files"] if e["exists"]}

    def now_bytes(path):
        try:
            return read_regular_file(path)[0]
        except FileNotFoundError:
            return None

    try:
        user_cas = pem_certificate_sha256s(now_bytes(host(USER_CA_CERT)) or b"")
        if len(user_cas) > 1:
            raise ValueError("it holds more than one certificate")
    except (ValueError, OSError) as exc:
        raise Refusal(f"cannot read the user CA certificate {USER_CA_CERT} ({exc}); nothing was changed")
    user_sha = next(iter(user_cas), None)

    def identities(path):
        """The path, and the file or directory entry it names now through any
        other name."""
        out = {os.path.normpath(path)}
        for probe, key in ((path, "file"), (os.path.dirname(path), "dir")):
            try:
                st = os.stat(probe)
            except OSError:
                continue
            out.add((key, st.st_dev, st.st_ino) + ((os.path.basename(path),) if key == "dir" else ()))
        return out

    restored_ids = {path: identities(path) for path in restored}
    views = {}
    for config in (host(ES_CONFIG), host(AGS_CONFIG)):
        current = now_bytes(config)
        try:
            now = trust_view(current) if current is not None else (set(), [], None)
        except ValueError as exc:
            raise Refusal(f"{config} cannot be read for its namespace bindings ({exc}); nothing was changed. Fix it by "
                          "hand and run this again")
        copies = [path for path, ids in restored_ids.items() if ids & identities(config)]
        if len(copies) > 1:
            raise Refusal(f"this backup holds {config} more than once ({', '.join(sorted(copies))}); nothing was changed")
        after = None
        if copies:
            try:
                after = trust_view(read_regular_file(restored[copies[0]])[0])
            except ValueError as exc:
                raise Refusal(f"the backup's {config} cannot be read for its namespace bindings ({exc}); nothing was "
                              "changed")
        views[config] = (now, after)

    named = {}
    for config, (now, after) in views.items():
        for view in (now, after):
            if view and view[2]:
                for identity in identities(host(view[2])):
                    named[identity] = config
    for path, ids in sorted(restored_ids.items()):
        for identity in sorted(ids & set(named), key=repr):
            raise Refusal(f"this backup holds {path}, the client CA file {named[identity]} names, and this tool does "
                          "not put a client CA file back (the user identity helper changes what it holds); nothing "
                          "was changed")

    for config, (now, after) in sorted(views.items()):
        if after is None:
            continue
        bound_now, allowed_now, _ = now
        bound_after, allowed_after, client_ca = after
        if client_ca:
            ca_path = host(client_ca)
            try:
                cas = pem_certificate_sha256s(now_bytes(ca_path) or b"")
            except (ValueError, OSError, Refusal) as exc:
                raise Refusal(f"cannot read the certificates in {ca_path} ({exc}); nothing was changed")
            required = {(prefix, sha) for prefix, sha in bound_now if sha in cas}
            if user_sha in cas:
                required.add((USER_NAMESPACE, user_sha))
            for prefix, sha in sorted(required - bound_after):
                raise Refusal(f"after this restore {ca_path} would still hold the CA {sha[:16]}... while {config} would "
                              f"not bind {prefix} to it, so that CA could vouch for any caller, the operator included; "
                              f"nothing was changed. To put this backup back, first {USER_IDENTITY_WAY}")
        namespaces = {USER_NAMESPACE} | {prefix for prefix, _ in bound_now}
        for entry in allowed_after:
            if entry not in allowed_now and any(under(entry, ns) for ns in namespaces):
                raise Refusal(f"this restore would put {entry} back into the allowlist of {config}, which no longer lists "
                              "it (a revoked name would be admitted again); nothing was changed. The backup is older than "
                              "that change and cannot be put back as it is")


def cmd_backup(args):
    manifest = backup_files(args.backup_dir, args.path)
    print(json.dumps({"backup_dir": args.backup_dir, "files": len(manifest["files"])}))


def cmd_restore(args):
    take_user_identity_lock()
    refuse_split_trust(load_backup(args.backup_dir), args.backup_dir)
    result = restore_files(args.backup_dir)
    print(json.dumps(result))
    if result.get("failed"):
        raise Refusal(restore_failed_message(result["failed"]))


def cmd_migrate_config(args):
    with open(args.input, encoding="utf-8") as handle:
        doc = json.load(handle)
    expected = None
    if args.expected_paths:
        with open(args.expected_paths, encoding="utf-8") as handle:
            expected = [line.strip() for line in handle if line.strip()]
    new_doc, changes = migrate_config(doc, args.spki_sha256, expected)
    if args.output:
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(render_json(new_doc))
    print(json.dumps({"changes": changes}))


def cmd_provision_key(args):
    result = provision_key(args.key_file, args.owner_uid, args.owner_gid, dry_run=args.dry_run)
    print(json.dumps({"key_file": args.key_file, "result": result}))




# ---------------------------------------------------------------------------
# The Remote Alpha host. The paths and values below are the box's as the
# read-only preflight of 2026-11-24 read them (project files
# es-box-upgrade/01-preflight/) and as the upgrade of ES PR #54 and the
# host-network repair of that day left them (es-box-upgrade/08-box-run-report.md,
# 09-nomad-network/). check refuses a host that differs from them.
# ---------------------------------------------------------------------------

ES_CONFIG = "/etc/execution-substrate/es.json"
ES_CONFIG_MODE = 0o640  # root:es
AGS_CONFIG = "/etc/execution-substrate/ags.json"
EGS_CONFIG = "/etc/execution-substrate/egs.json"
ES_BINARY = "/usr/local/lib/execution-substrate/bin/es"
RUNTIME_SUPPORT = "/usr/local/bin/es-runtime-support"
BINARY_MODE = 0o755  # root:root
ES_EXEC_START = f"argv[]={ES_BINARY} -config {ES_CONFIG} ;"
HEALTHCHECK_ENV = "/etc/execution-substrate/healthcheck.env"
NOMAD_DIR = "/etc/nomad.d"
NOMAD_HCL = "/etc/nomad.d/nomad.hcl"
NOMAD_CONFIG_MODE = 0o640  # root:root, as scripts/70_linux_setup.sh writes nomad.hcl
# Nomad runs as root, so only root may change what it reads or keeps (audit
# INF-16). ES PR #54's upgrade made these directories root:root with these
# modes. Nomad's TLS directory goes in the first, root:root 0755 as the
# setup makes it, and holds exactly the setup's three files.
NOMAD_DIRS = ((NOMAD_DIR, 0o755), ("/opt/nomad", 0o755), ("/opt/nomad/data", 0o700))
NOMAD_TLS_DIR_MODE = 0o755
NOMAD_TLS_FILES = ("ca.pem", "server-key.pem", "server.pem")
NOMAD_ACL_DIR = "/etc/execution-substrate/nomad-acl"
ES_TOKEN_FILE = NOMAD_ACL_DIR + "/es-token"
# The healthcheck runbook runs its checks with sudo, so the read-only
# observer token is root's. Pass the same OBSERVER_USER to any later
# `nomad_acl_setup.sh check` or `rotate` on this host.
OBSERVER_USER = "root"
KEY_FILE = "/etc/execution-substrate/retained-result-auth/es.key"
STORE_ID = "remote-alpha"
KEY_ID = "k1"
BACKUP_ROOT = "/var/backups/execution-substrate-es-upgrade"
ES_USER = "es"
SERVICES = ("ars", "ags", "egs", "es", "vault", "spire-server", "spire-agent", "nomad", "docker")
PAYLOAD_FILES = ("es", "es-runtime-support", "esconfigcheck")
PAYLOAD_PACKAGES = {"es": "./cmd/es", "es-runtime-support": "./cmd/es-runtime-support",
                    "esconfigcheck": "./scripts/internal/esconfigcheck"}
# The binaries apply installs. Each must name the commit in its own Go build
# info, not only in provenance.json. esconfigcheck is a checker the upgrade
# runs, not something it installs.
STAMPED_PAYLOAD_FILES = ("es", "es-runtime-support")
SUPPORTED_GO_VERSION = "go1.26.12"
SUMMARY_SCHEMA = "execution-substrate.remote-alpha.es-upgrade-summary.v2"
LEADER_WAIT_SECONDS = 90
PLACEMENT_WAIT_SECONDS = 120
ES_WAIT_SECONDS = 60
# Docker labels every container of a Nomad allocation with the allocation's
# ID, so running allocations show without a Nomad token.
NOMAD_ALLOC_LABEL = "com.hashicorp.nomad.alloc_id"
# check runs the new ES's config loader on the migrated es.json before the
# server key exists; any well-formed pin stands in for it there.
PLACEHOLDER_PIN = "0" * 64

# The ES build that ES PR #54's upgrade installed: the box's es and
# es-runtime-support name it in their Go build info.
BOX_ES_COMMIT = "16cbf739eea8c6a673aef8048aefb69cebd5121b"

# The key paths of the box's es.json: those the preflight read (ES build
# 74748063) and the four that ES PR #54's upgrade added, without the five of
# the retired runtime profile, which this upgrade takes out. Any other set is
# refused.
START_ES_PATHS = (
    "authorization.allowed_spiffe_path_prefixes[]",
    *[f"dependencies.{dep}.{field}" for dep in ("artifact_registry", "execution_governance")
      for field in ("base_url", "client_cert_file", "client_key_file", "root_ca_file", "server_name", "timeout_seconds")],
    "execution.base_image",
    "execution.results_root_dir",
    *[f"execution.retained_result_auth.{field}" for field in ("key_file", "key_id", "store_id")],
    "execution.runtime_support_binary",
    "execution.spire_workload_api_socket_path",
    "execution.staging_root_dir",
    *[f"http.{field}" for field in ("bind_address", "port", "read_timeout_seconds", "shutdown_timeout_seconds", "write_timeout_seconds")],
    "nomad.base_url",
    "nomad.datacenter",
    "nomad.timeout_seconds",
    "nomad.token_file",
    "runtime_config.workload_zone_vault_config_ref.digest",
    "security.bootstrap_issuer_common_name",
    "tls.cert_file",
    "tls.client_ca_file",
    "tls.key_file",
    *[f"verification.{part}.{field}" for part in ("derivation_attestation", "provenance", "trust_model", "workload_identity_binding")
      for field in ("algorithm", "key_id", "public_key_hex")],
    "workload_vault_auth.default_mode",
)

# SHA-256 of the box's nomad.hcl before ES PR #54's lock (529 bytes, Remote
# Alpha 0.7's one-host config, as the preflight read it) and after the lock
# and the host-network repair (1126 bytes): the file this upgrade starts from.
NOMAD_HCL_PRELOCK_SHA256 = "5d5e106c1eb0ec8ba74efed66272051bba0a61adac4fead2e6021b6f9b7d96b8"
NOMAD_HCL_LOCKED_SHA256 = "ea33305501c6f9cfc24fb00c678042580ed7d84ab6867f49c27a335d131d5163"

# What this upgrade appends to that nomad.hcl: the tls block of the supported
# config, scripts/70_linux_setup.sh, at its NOMAD_TLS_DIR. A test keeps the
# two equal.
NOMAD_TLS_BLOCK = f"""
# HTTPS and RPC over TLS 1.3 only, with the certificate this script issues.
# Clients authenticate with ACL tokens, not certificates.
tls {{
  http = true
  rpc  = true

  ca_file   = "{NOMAD_CA_FILE}"
  cert_file = "{NOMAD_CERT_FILE}"
  key_file  = "{NOMAD_KEY_FILE}"

  verify_server_hostname = true
  verify_https_client    = false
  tls_min_version        = "tls13"
}}
"""
# The paths apply creates. Its backup names those it created, and a restore
# removes them; it removes nothing else.
CREATED_BY_APPLY = (NOMAD_TLS_DIR,)
# `nomad config validate` warns, and still exits 0, when it cannot read the
# TLS files a config names, and when a config has no TLS at all.
NOMAD_VALIDATE_REFUSED = ("Error when parsing TLS configuration", "mTLS is not configured")

SCRIPTS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SETUP_SCRIPT = os.path.join(SCRIPTS_DIR, "70_linux_setup.sh")
ACL_SETUP_SCRIPT = os.path.join(SCRIPTS_DIR, "nomad_acl_setup.sh")
TLS_IDENTITY_TOOL = os.path.join(SCRIPTS_DIR, "internal", "nomad_tls_identity.py")

HOST_ROOT = "/"


def host(path):
    """A host path, under --host-root when the tests set one."""
    if HOST_ROOT == "/":
        return path
    return os.path.join(HOST_ROOT, path.lstrip("/"))


def as_root():
    return os.geteuid() == 0


def test_mode():
    """Under a test --host-root, the user running the tests stands in for
    root and for every account the host has."""
    return HOST_ROOT != "/"


def root_ids():
    return (os.getuid(), os.getgid()) if test_mode() else (0, 0)


def user_ids(name):
    if test_mode():
        return os.getuid(), os.getgid()
    try:
        entry = pwd.getpwnam(name)
    except KeyError:
        raise Refusal(f"user {name} does not exist")
    return entry.pw_uid, entry.pw_gid


def group_id(name):
    if test_mode():
        return os.getgid()
    try:
        return grp.getgrnam(name).gr_gid
    except KeyError:
        raise Refusal(f"group {name} does not exist")


def group_alive(pgid):
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def stop_process_group(proc):
    """End every process of a command's own process group and wait until
    none is left: SIGTERM, then SIGKILL after five seconds."""
    for signum in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, signum)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            proc.poll()
            if proc.returncode is not None and not group_alive(proc.pid):
                return
            time.sleep(0.05)
    proc.poll()
    if proc.returncode is None or group_alive(proc.pid):
        raise Refusal(f"{proc.args[0]} and its children did not stop")


class Completed:
    def __init__(self, args, returncode, stdout, stderr):
        self.args, self.returncode, self.stdout, self.stderr = args, returncode, stdout, stderr


def run(args, env=None, timeout=120, check=False, cwd=None, umask=-1, errors=None):
    """Run a command in a process group of its own. When it times out, or a
    signal arrives before or while it starts, interrupts the wait, or arrives
    while descendants left after a normal exit are ended, the whole group is
    ended and drained before the exception goes on, so no descendant keeps
    changing the host during a rollback. umask: the child's, when not -1.
    errors: what to do with output that is not UTF-8, as open() has it."""
    proc = None
    drained = False
    try:
        try:
            with hold_interrupts():
                proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, text=True, errors=errors, env=env, cwd=cwd,
                                        start_new_session=True, umask=umask)
            stdout, stderr = proc.communicate(timeout=timeout)
            if group_alive(proc.pid):
                stop_process_group(proc)
            drained = True
            if check and proc.returncode != 0:
                raise Refusal(f"{' '.join(args[:3])} failed: {(stderr or stdout).strip()[:400]}")
            return Completed(args, proc.returncode, stdout, stderr)
        except BaseException as exc:
            if proc is not None and not drained:
                stop_process_group(proc)
                drained = True
            if isinstance(exc, subprocess.TimeoutExpired):
                raise Refusal(f"{' '.join(args[:3])} did not finish within {timeout} s") from None
            raise
    except Interrupted:
        if proc is not None and not drained:
            stop_process_group(proc)
            drained = True
        raise


def stop_service(name):
    """systemctl stop, then proof that the unit is no longer running."""
    run(["systemctl", "stop", name], timeout=120, check=True)
    state = run(["systemctl", "is-active", name]).stdout.strip()
    if state not in ("inactive", "failed"):
        raise Refusal(f"{name} is {state!r} after systemctl stop")


def write_new_file(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())


def curl_status(url, extra=(), timeout=10):
    proc = run(["curl", "--noproxy", "*", "-sS", "-m", str(timeout), "-o", "/dev/null", "-w", "%{http_code}", *extra, url],
               timeout=timeout + 5)
    return proc.stdout.strip() if proc.returncode == 0 else f"error: {(proc.stderr or '').strip()[:200]}"


def curl_json(url, extra=(), timeout=10):
    proc = run(["curl", "--noproxy", "*", "-sS", "-m", str(timeout), "-w", "\n%{http_code}", *extra, url], timeout=timeout + 5)
    if proc.returncode != 0:
        return None, f"error: {(proc.stderr or '').strip()[:200]}"
    body, _, code = proc.stdout.rpartition("\n")
    try:
        return json.loads(body), code
    except ValueError:
        return None, code


def healthcheck_env():
    data, _ = read_regular_file(host(HEALTHCHECK_ENV))
    env = {}
    for line in data.decode().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, _, value = line.partition("=")
            env[key.strip()] = value.strip().strip("\"'")
    for key in ("CA_CERT", "OPERATOR_CERT", "OPERATOR_KEY"):
        if not env.get(key):
            raise Refusal(f"healthcheck.env has no {key}")
    return env


def health_urls():
    """The healthcheck runbook's step 4: ES's health and contract endpoints
    and AGS's health endpoint, at the addresses their configs name."""
    urls = []
    for path, suffixes in ((ES_CONFIG, ("/health", "/v1/executions:contract")), (AGS_CONFIG, ("/health",))):
        data, _ = read_regular_file(host(path))
        http = json.loads(data).get("http") or {}
        address, port = http.get("bind_address"), http.get("port")
        if not isinstance(address, str) or not address or ":" in address or not isinstance(port, int):
            raise Refusal(f"{path} has no IPv4 http.bind_address and http.port")
        urls += [f"https://{address}:{port}{suffix}" for suffix in suffixes]
    return urls


def ready_answer(url, extra=()):
    """ES's or AGS's answer to /health: "ready", or what it answered
    instead. ES and AGS answer /health with 200 also while they are not
    ready (handleHealth in es/api/server.go and ags/api/server.go), so a 200
    alone is not enough: ready is HTTP 200 with "status": "healthy" and
    "ready": true, the rule ES applies to a dependency's /health itself
    (checkReady in es/admission/service.go)."""
    doc, code = curl_json(url, extra)
    if code != "200":
        return code
    if not isinstance(doc, dict):
        return "200, not ready: the answer is not a JSON object"
    if doc.get("status") == "healthy" and doc.get("ready") is True:
        return "ready"
    return "200, not ready: " + json.dumps(doc, sort_keys=True, separators=(",", ":"))[:400]


def service_health():
    """Each endpoint's answer: "ready" or what the /health endpoints answered
    instead, and the contract's HTTP status."""
    env = healthcheck_env()
    tls = ["--cacert", env["CA_CERT"], "--cert", env["OPERATOR_CERT"], "--key", env["OPERATOR_KEY"]]
    return {url: ready_answer(url, tls) if url.endswith("/health") else curl_status(url, tls) for url in health_urls()}


NOT_READY = "ES's and AGS's /health do not both answer ready, or ES's contract does not answer 200"


def healthy(result):
    """Whether ES's and AGS's /health answer ready and ES's contract 200."""
    return bool(result) and all(answer == ("ready" if url.endswith("/health") else "200") for url, answer in result.items())


def services_answer():
    """The state of each service that got an answer, and why there are fewer
    answers than services: None when every service has one. When systemd can't
    be reached, is-active prints nothing on its standard output and ends with
    1, and its exit code isn't 0 either when a service isn't active."""
    proc = run(["systemctl", "is-active", *SERVICES])
    states = proc.stdout.split()
    if len(states) == len(SERVICES):
        return dict(zip(SERVICES, states)), None
    why = (proc.stderr or "").strip()[:200] or f"exit code {proc.returncode} and no message"
    return dict(zip(SERVICES, states)), f"systemctl is-active answered for {len(states)} of {len(SERVICES)} services: {why}"


def services_active():
    return services_answer()[0]


def es_unit_problems():
    proc = run(["systemctl", "show", "es.service", "-p", "User", "-p", "ExecStart"])
    props = dict(line.split("=", 1) for line in proc.stdout.splitlines() if "=" in line)
    problems = []
    if props.get("User") != ES_USER:
        problems.append(f"es.service runs as {props.get('User')!r}, not {ES_USER}")
    if ES_EXEC_START not in props.get("ExecStart", ""):
        problems.append(f"es.service does not start {ES_BINARY} with {ES_CONFIG}")
    return problems


def wait_seconds(seconds):
    """The host's wait, or a short one the tests set under a test host root."""
    if test_mode() and os.environ.get("ES_UPGRADE_TEST_WAIT_SECONDS"):
        return int(os.environ["ES_UPGRADE_TEST_WAIT_SECONDS"])
    return seconds


def wait_for(predicate, seconds, step=2):
    seconds = wait_seconds(seconds)
    step = min(step, max(seconds, 0.1))
    deadline = time.monotonic() + seconds
    while True:
        result = predicate()
        if result or time.monotonic() >= deadline:
            return result
        time.sleep(step)


def nomad_curl_args(addr):
    """curl's options for Nomad at addr: over HTTPS, TLS 1.3 only, trusting
    only Nomad's CA."""
    if addr.startswith("https://"):
        return ["--proto", "=https", "--tlsv1.3", "--cacert", host(NOMAD_CA_FILE), "--capath", "/dev/null"]
    return ["--proto", "=http"]


def anonymous_nomad_problems():
    """What two requests without a token over HTTPS show against the lock.
    Nomad must refuse an anonymous job list, so it enforces its ACLs. That
    list asks only about the namespace default, so Nomad must also answer 404
    for its anonymous ACL policy: such a policy would give requests without a
    token capabilities in whatever namespace it names, ES's among them. ES
    makes the same policy request before each submit, and so does
    nomad_acl_state_check in scripts/internal/nomad_acl.sh. Both requests
    only read."""
    addr = nomad_https_addr()
    problems = []
    code = curl_status(addr + "/v1/jobs", nomad_curl_args(addr), timeout=5)
    if code != "403":
        problems.append(f"Nomad answers an anonymous job list over HTTPS with {code}, not 403")
    code = curl_status(addr + "/v1/acl/policy/anonymous", nomad_curl_args(addr), timeout=5)
    if code != "404":
        problems.append(f"Nomad answers a request without a token for its anonymous ACL policy over HTTPS with {code}, not 404")
    return problems


def nomad_leader_named(addr):
    doc, code = curl_json(addr + "/v1/status/leader", nomad_curl_args(addr), timeout=5)
    return code == "200" and isinstance(doc, str) and doc != ""


def valid_commit(commit):
    return isinstance(commit, str) and len(commit) == 40 and set(commit) <= set("0123456789abcdef")


def check_build_stamp(name, blob, commit):
    """Refuse a binary whose own build info does not name a clean build of
    commit's package with the supported Go, or carries build settings other
    than the build's (the go build info block)."""
    stamp = build_stamp(blob, f"the payload file {name}")
    if stamp["go_version"] != SUPPORTED_GO_VERSION or stamp["revision"] != commit or stamp["modified"] != "false" or \
            stamp["main"] != "execution-substrate/" + PAYLOAD_PACKAGES[name][2:]:
        raise Refusal(f"the payload file {name} is not, by its own Go build info, a clean {SUPPORTED_GO_VERSION} build of "
                      f"{PAYLOAD_PACKAGES[name]} at {commit}: Go {stamp['go_version']!r}, main {stamp['main']!r}, "
                      f"vcs.revision {stamp['revision']!r}, vcs.modified {stamp['modified']!r}")
    problem = build_settings_problem(blob, f"the payload file {name}")
    if problem:
        raise Refusal(problem)


def owned_by_root(st):
    uid, gid = root_ids()
    return st.st_uid == uid and st.st_gid == gid


def load_payload(payload_dir, commit):
    """Verify a build's payload and copy nothing. Returns the provenance.

    The directory and its files must be root:root and not writable by group
    or others, so no other account can change them after the check. Every
    file's SHA-256 must match provenance.json, which must name the commit,
    and each installed binary must name it in its own Go build info. The
    directory is judged by its name and then from inside, by its entry ".",
    as build_path_problems judges a folder."""
    if not valid_commit(commit):
        raise Refusal("the commit must be a full lower-case 40-character SHA-1")
    st = inside = os.lstat(payload_dir)
    if stat.S_ISDIR(st.st_mode):
        inside = os.stat(os.path.join(payload_dir, "."))
    if any(not stat.S_ISDIR(look.st_mode) or look.st_mode & 0o022 or not owned_by_root(look) for look in (st, inside)):
        raise Refusal("the payload directory must be a directory that root owns (root:root) and group and others cannot write")
    data, pst = read_regular_file(os.path.join(payload_dir, "provenance.json"))
    if pst.st_mode & 0o022 or not owned_by_root(pst):
        raise Refusal("provenance.json must be root:root and not writable by group or others")
    prov = json.loads(data)
    if prov.get("commit") != commit:
        raise Refusal(f"the payload was built from {prov.get('commit')!r}, not the named commit {commit!r}")
    if prov.get("go_version") != SUPPORTED_GO_VERSION or prov.get("vcs_modified") is not False:
        raise Refusal("the payload was not built with the supported Go toolchain from a clean checkout")
    for name in PAYLOAD_FILES:
        blob, fst = read_regular_file(os.path.join(payload_dir, name))
        if fst.st_mode & 0o022 or not owned_by_root(fst):
            raise Refusal(f"the payload file {name} must be root:root and not writable by group or others")
        if sha256_bytes(blob) != prov.get("sha256", {}).get(name):
            raise Refusal(f"the payload file {name} does not match its provenance")
        if name in STAMPED_PAYLOAD_FILES:
            check_build_stamp(name, blob, commit)
    return prov


def stage_payload(payload_dir, prov, stage_dir):
    """Copy the verified payload into a root-only directory, and require each
    copy to have the SHA-256 that load_payload verified, build info included."""
    os.mkdir(stage_dir, 0o700)
    for name in PAYLOAD_FILES:
        blob, _ = read_regular_file(os.path.join(payload_dir, name))
        if sha256_bytes(blob) != prov["sha256"][name]:
            raise Refusal(f"the payload file {name} changed while it was copied")
        fd = os.open(os.path.join(stage_dir, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700)
        with os.fdopen(fd, "wb") as handle:
            handle.write(blob)
    return stage_dir


def esconfigcheck(helper, doc):
    tmpdir = tempfile.mkdtemp(prefix="es-upgrade-config-")
    try:
        path = os.path.join(tmpdir, "es.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(render_json(doc))
        proc = run([helper, path], timeout=30)
        return proc.returncode == 0, (proc.stdout + proc.stderr).strip()
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def retained_result_auth():
    return {"store_id": STORE_ID, "key_id": KEY_ID, "key_file": KEY_FILE}


def other_nomad_configs():
    """Files besides nomad.hcl that `nomad agent -config /etc/nomad.d` loads."""
    return sorted(name for name in os.listdir(host(NOMAD_DIR))
                  if name != "nomad.hcl" and name.endswith((".hcl", ".json")))


def owner_mode(st):
    return {"uid": st.st_uid, "gid": st.st_gid, "mode": format(stat.S_IMODE(st.st_mode), "04o")}


def setup_tls_functions():
    """The nomad_tls functions of scripts/70_linux_setup.sh, which issue and
    check Nomad's TLS material on every supported host."""
    data, _ = read_regular_file(SETUP_SCRIPT)
    text = data.decode("utf-8")
    begin = text.find("\n# BEGIN nomad_tls")
    end = text.find("\n# END nomad_tls\n", begin + 1)
    if begin < 0 or end < 0:
        raise Refusal("scripts/70_linux_setup.sh has no nomad_tls functions")
    return text[begin + 1:end + 1]


def nomad_tls(function, *args):
    """Run one of the setup's nomad_tls functions as the user running this
    script: root on the host, so the material is root's."""
    script = "set -euo pipefail\n" + setup_tls_functions() + '"$@"\n'
    return run(["bash", "-c", script, "nomad-tls", function, *args], timeout=120)


def server_spki_sha256():
    """The pin: the SHA-256 of the public key in Nomad's server certificate."""
    proc = nomad_tls("nomad_tls_spki_sha256", host(NOMAD_CERT_FILE))
    pin = proc.stdout.strip()
    if proc.returncode != 0 or not valid_spki(pin):
        raise Refusal(f"cannot read the public key of {NOMAD_CERT_FILE}: {proc.stderr.strip()[:200]}")
    return pin


# The host's shape. Each part of the host this upgrade changes is read on its
# own and reports (shape, state): shape is "locked-http" (where ES PR #54's
# upgrade left it), "https" (where this upgrade leaves it) or None, and state
# says what was found. The host has a shape only when every part agrees.

def nomad_hcl_shape(text):
    digest = sha256_bytes(text)
    if digest == NOMAD_HCL_LOCKED_SHA256:
        return "locked-http", "locked-http (ES PR #54's lock, plain HTTP)"
    if digest == NOMAD_HCL_PRELOCK_SHA256:
        return None, "pre-lock (Remote Alpha 0.7's config: ES PR #54's upgrade has not run)"
    block = NOMAD_TLS_BLOCK.encode()
    if text.endswith(block) and sha256_bytes(text[:-len(block)]) == NOMAD_HCL_LOCKED_SHA256:
        return "https", "https (the lock and the supported config's tls block)"
    return None, f"unknown (SHA-256 {digest})"


def tls_dir_shape():
    path = host(NOMAD_TLS_DIR)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return "locked-http", "absent"
    if not stat.S_ISDIR(st.st_mode):
        return None, "present, but not a directory"
    if not owned_by_root(st) or stat.S_IMODE(st.st_mode) != NOMAD_TLS_DIR_MODE:
        return None, f"present, but not root:root {NOMAD_TLS_DIR_MODE:04o} ({owner_mode(st)})"
    names = tuple(sorted(os.listdir(path)))
    if names != NOMAD_TLS_FILES:
        return None, f"present, but holds {list(names)}, not exactly {list(NOMAD_TLS_FILES)}"
    if nomad_tls("nomad_tls_material_ok", path).returncode != 0:
        return None, "present, but its material fails the setup's nomad_tls_material_ok"
    return "https", "https (root's material that passes the setup's nomad_tls_material_ok)"


def es_config_shape(doc, pin):
    """pin is the live server certificate's key SHA-256, or None if there is
    no valid certificate."""
    if not isinstance(doc, dict) or not isinstance(doc.get("nomad"), dict):
        return None, "unknown (no nomad block)"
    nomad = doc["nomad"]
    execution = doc.get("execution") if isinstance(doc.get("execution"), dict) else {}
    if nomad.get("token_file") != ES_TOKEN_FILE or execution.get("retained_result_auth") != retained_result_auth():
        return None, "unknown (nomad.token_file or execution.retained_result_auth is not what ES PR #54's upgrade set)"
    clean, retired = drop_retired_runtime_profile(doc)
    if not all(key in nomad for key in NOMAD_TLS_KEYS):
        problem = es_config_key_problem(clean, START_ES_PATHS)
        if problem:
            return None, problem
        if nomad.get("base_url") == nomad_http_addr():
            return "locked-http", f"locked-http (Nomad at {nomad_http_addr()})"
        return None, f"unknown (nomad.base_url {nomad.get('base_url')!r})"
    if retired:
        # Where an upgrade before the profile was retired left the box,
        # whatever grants the owner has written since. Current ES refuses the
        # file.
        return None, (f"https with the retired runtime profile {RETIRED_RUNTIME_PROFILE} (where an earlier upgrade left it; "
                      "drop-retired-profile takes it out)")
    problem = es_config_key_problem({key: value for key, value in clean.items() if key != "admission_policy"},
                                    [*START_ES_PATHS, *[f"nomad.{key}" for key in NOMAD_TLS_KEYS]])
    if problem:
        return None, problem
    if "admission_policy" not in doc:
        # An upgrade before workload grants (ES PR #60's) wrote none. That is
        # not this upgrade's end state, and this upgrade starts only from
        # locked-http; a grant here is the owner's to write.
        return None, ("https without workload grants (this upgrade starts from locked-http; "
                      "the ES binary deployment moves ES from here)")
    try:
        migrate_config(doc, nomad.get("server_spki_sha256"))
    except Refusal as exc:
        return None, f"unknown ({exc})"
    if pin != nomad["server_spki_sha256"]:
        return None, "https keys, but nomad.server_spki_sha256 is not the key of the server certificate on disk"
    return "https", f"https (Nomad at {nomad_https_addr()}, its server key pinned)"


def es_config_key_problem(doc, expected_paths):
    """What differs between doc's key paths and the expected ones, or None."""
    found, expected = leaf_paths(doc), set(expected_paths)
    if found == expected:
        return None
    return f"unknown (keys: unexpected {sorted(found - expected)}, missing {sorted(expected - found)})"


def binaries_shape(commit, prov):
    revisions = {}
    for name, path in (("es", ES_BINARY), ("es-runtime-support", RUNTIME_SUPPORT)):
        try:
            blob, _ = read_regular_file(host(path))
            _, _, settings = go_build_info(blob)
        except (Refusal, OSError) as exc:
            return None, f"unknown ({name}: {exc})"
        revision = settings.get("vcs.revision")
        if settings.get("vcs.modified") != "false":
            return None, f"unknown ({name} is a build of a modified checkout of {revision})"
        if revision == commit and (prov is None or sha256_bytes(blob) != prov["sha256"].get(name)):
            return None, f"unknown ({name} names {commit} but is not the verified payload's build)"
        revisions[name] = revision
    found = set(revisions.values())
    if found == {BOX_ES_COMMIT}:
        return "locked-http", f"locked-http (builds of {BOX_ES_COMMIT})"
    if found == {commit}:
        return "https", f"https (the payload's builds of {commit})"
    return None, "unknown (" + ", ".join(f"{name} built from {rev}" for name, rev in revisions.items()) + ")"


SHAPE_PARTS = ("nomad.hcl", "Nomad's TLS directory", "es.json", "the ES binaries")


def host_shape(commit, prov):
    """(shape or None, {part: state}, pin or None). Reads only."""
    def guarded(read):
        try:
            return read()
        except (Refusal, OSError, ValueError, UnicodeDecodeError) as exc:
            return None, f"unreadable ({exc})"

    found = {}
    found["nomad.hcl"] = guarded(lambda: nomad_hcl_shape(read_regular_file(host(NOMAD_HCL))[0]))
    found["Nomad's TLS directory"] = guarded(tls_dir_shape)
    pin = None
    if found["Nomad's TLS directory"][0] == "https":
        try:
            pin = server_spki_sha256()
        except Refusal as exc:
            found["Nomad's TLS directory"] = (None, f"present, but {exc}")
    found["es.json"] = guarded(lambda: es_config_shape(json.loads(read_regular_file(host(ES_CONFIG))[0]), pin))
    found["the ES binaries"] = guarded(lambda: binaries_shape(commit, prov))
    shapes = {shape for shape, _ in found.values()}
    shape = shapes.pop() if len(shapes) == 1 else None
    return shape, {part: found[part][1] for part in SHAPE_PARTS}, pin


def describe_parts(parts):
    return "; ".join(f"{part}: {state}" for part, state in parts.items())


def inspect_host(payload_dir, commit):
    """Everything check reports. Reads only; returns (report, blockers)."""
    blockers = []
    report = {"schema": SUMMARY_SCHEMA, "commit": commit, "host_root": HOST_ROOT}

    def block(scope, message):
        blockers.append({"scope": scope, "summary": message})

    if HOST_ROOT == "/" and not as_root():
        block("privilege", "run as root (sudo -n)")
    if commit == BOX_ES_COMMIT:
        block("commit", f"{BOX_ES_COMMIT} is the build ES PR #54's upgrade installed; name the commit to move to")

    try:
        prov = load_payload(payload_dir, commit)
        report["payload"] = {"commit": prov["commit"], "go_version": prov["go_version"], "sha256": prov["sha256"]}
    except (Refusal, OSError, ValueError) as exc:
        prov = None
        block("payload", str(exc))

    shape, parts, pin = host_shape(commit, prov)
    report["shape"] = shape or "unknown"
    report["parts"] = parts
    if shape is None:
        block("shape", "the host is in no shape this upgrade knows; it takes locked-http to https: " + describe_parts(parts))

    active = services_active()
    report["services"] = active
    if len(active) != len(SERVICES) or any(state != "active" for state in active.values()):
        block("services", "not every service is active")
    for problem in es_unit_problems():
        block("es_unit", problem)
    try:
        report["health"] = service_health()
        if not healthy(report["health"]):
            block("health", f"{NOT_READY} (healthcheck runbook step 4)")
    except (Refusal, OSError, ValueError) as exc:
        block("health", str(exc))

    try:
        _, st = read_regular_file(host(ES_CONFIG))
        report["es_config"] = owner_mode(st)
        if (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (root_ids()[0], group_id(ES_USER), ES_CONFIG_MODE):
            block("es_config", "es.json is not root:es 0640")
    except (Refusal, OSError) as exc:
        block("es_config", str(exc))
    try:
        _, st = read_regular_file(host(NOMAD_HCL))
        report["nomad_hcl"] = owner_mode(st)
        if not owned_by_root(st) or stat.S_IMODE(st.st_mode) != NOMAD_CONFIG_MODE:
            block("nomad_hcl", "nomad.hcl is not root:root 0640")
        others = other_nomad_configs()
        if others:
            block("nomad_hcl", f"Nomad would also load {others} from {NOMAD_DIR}")
    except (Refusal, OSError) as exc:
        block("nomad_hcl", str(exc))
    for path, mode in NOMAD_DIRS:
        try:
            st = os.lstat(host(path))
            if not stat.S_ISDIR(st.st_mode) or not owned_by_root(st) or stat.S_IMODE(st.st_mode) != mode:
                block("nomad_dirs", f"{path} is not a root:root {mode:04o} directory")
        except OSError as exc:
            block("nomad_dirs", str(exc))

    if shape == "locked-http":
        inspect_start(report, block, payload_dir, prov)
    elif shape == "https":
        inspect_migrated(report, block)
    report["blockers"] = blockers
    return report, blockers


def acl_files():
    """(file, owner uid, mode) of each token file nomad_acl_setup.sh made.
    The management token is root's; under a test host root it is the test
    user's, or root's when the real script runs through sudo."""
    management_uid = 0 if not test_mode() or acl_setup_sudo() else os.getuid()
    return (("management-token", management_uid, 0o600), ("es-token", user_ids(ES_USER)[0], 0o400),
            ("observer-token", user_ids(OBSERVER_USER)[0], 0o400))


def inspect_start(report, block, payload_dir, prov):
    """The checks of a locked-http host, which apply will change."""
    try:
        data, _ = read_regular_file(host(ES_CONFIG))
        migrated, changes = migrate_config(json.loads(data), PLACEHOLDER_PIN, START_ES_PATHS)
        report.setdefault("es_config", {})["changes"] = changes
        if prov is not None:
            ok, out = esconfigcheck(os.path.join(payload_dir, "esconfigcheck"), migrated)
            report["es_config"]["new_es_accepts_migrated_config"] = ok
            if not ok:
                block("es_config", f"the new ES refuses the migrated config: {out[:300]}")
    except (Refusal, OSError, ValueError) as exc:
        block("es_config", str(exc))

    for name, uid, mode in acl_files():
        path = f"{NOMAD_ACL_DIR}/{name}"
        try:
            st = os.lstat(host(path))
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != uid or stat.S_IMODE(st.st_mode) != mode:
                block("nomad_acl", f"{path} is not a {mode:04o} file of uid {uid} with one link, as provision left it")
        except OSError as exc:
            block("nomad_acl", f"{path}: {exc.strerror}")
    try:
        uid, gid = user_ids(ES_USER)
        report["retained_result_key"] = provision_key(host(KEY_FILE), uid, gid, create_parent=False, dry_run=True)
        if report["retained_result_key"] != "exists":
            block("retained_result_key", "the retained-result key ES PR #54's upgrade made is missing")
    except (Refusal, OSError) as exc:
        block("retained_result_key", str(exc))

    if shutil.which("openssl") is None:
        block("tools", "openssl is not installed; the setup's nomad_tls functions need it")
    try:
        setup_tls_functions()
    except (Refusal, OSError, UnicodeDecodeError) as exc:
        block("tools", str(exc))

    if not nomad_leader_named(nomad_http_addr()):
        block("nomad", f"Nomad has no named leader at {nomad_http_addr()}")
    proc = run(["docker", "ps", "--quiet", "--no-trunc", "--filter", f"label={NOMAD_ALLOC_LABEL}"], timeout=30)
    if proc.returncode != 0:
        block("nomad", f"cannot list the containers of Nomad's allocations: {proc.stderr.strip()[:200]}")
    else:
        running = proc.stdout.split()
        report["nomad_allocation_containers"] = len(running)
        if running:
            block("nomad", f"{len(running)} container(s) of Nomad allocations are running; wait until they finish")

    report["changes"] = [
        f"issue Nomad's TLS material into {NOMAD_TLS_DIR} with the setup's nomad_tls_issue",
        "append the supported config's tls block to nomad.hcl and restart Nomad on HTTPS",
        "provision Nomad's ACLs again (the observer policy gains list-jobs) and check placement",
        "es.json: " + ", ".join(report.get("es_config", {}).get("changes", [])),
        f"install es and es-runtime-support built from {report['commit']}",
    ]


def inspect_migrated(report, block):
    """The read-only proof that an https host runs as this upgrade leaves it."""
    report["changes"] = []
    if not nomad_leader_named(nomad_https_addr()):
        block("nomad", f"Nomad has no named leader at {nomad_https_addr()}")
    ok, out = tls_identity_check()
    report["nomad_tls_identity"] = out
    if not ok:
        block("nomad", f"ES's Nomad TLS settings do not hold against the running Nomad: {out}")
    for problem in anonymous_nomad_problems():
        block("nomad", problem)


def write_summary(path, report):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(report, indent=2, sort_keys=True) + "\n")


def backup_root_ready():
    root = host(BACKUP_ROOT)
    try:
        os.mkdir(root, 0o700)
    except FileExistsError:
        pass
    st = os.lstat(root)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != root_ids()[0]:
        raise Refusal(f"{BACKUP_ROOT} must be a directory root owns")
    os.chmod(root, 0o700)
    return root


CREATED_MANIFEST = "created.json"


def backup_host(backup_dir):
    """Back up every file apply changes, and name every path it creates."""
    manifest = backup_files(backup_dir, [host(p) for p in (ES_CONFIG, ES_BINARY, RUNTIME_SUPPORT, NOMAD_HCL)])
    for path in CREATED_BY_APPLY:
        if os.path.lexists(host(path)):
            raise Refusal(f"{path} exists already")
    write_new_file(os.path.join(backup_dir, CREATED_MANIFEST), json.dumps(list(CREATED_BY_APPLY), indent=2) + "\n")
    return manifest


def load_created(backup_dir):
    try:
        data, _ = read_regular_file(os.path.join(backup_dir, CREATED_MANIFEST))
    except FileNotFoundError:
        raise Refusal(f"the backup has no {CREATED_MANIFEST}, so apply did not write it; restore puts its files back")
    created = json.loads(data)
    if not isinstance(created, list) or not set(created) <= set(CREATED_BY_APPLY):
        raise Refusal(f"the backup's {CREATED_MANIFEST} names paths that apply does not create")
    return created


def remove_created(created):
    """Remove every path apply created. The folder has the last word on each:
    a path it still lists, or a folder that can't be read or lists nothing, is a
    failed removal: the folder is there and holds at least nomad.hcl, which the
    restore has just put back."""
    removed, failed = [], []
    for path in created:
        folder, name = os.path.split(host(path))
        try:
            try:
                st = os.lstat(host(path))
            except FileNotFoundError:
                st = None
            if st is not None:
                if stat.S_ISDIR(st.st_mode):
                    shutil.rmtree(host(path))
                else:
                    os.unlink(host(path))
            folder_fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(folder_fd)  # so that a power cut can't bring it back
            finally:
                os.close(folder_fd)
            names = os.listdir(folder)
            if not names:  # a failed read can look like an empty folder
                raise Refusal("its folder lists nothing, not even nomad.hcl")
            if name in names:
                raise Refusal("removed, although its folder still lists it" if st else
                              "no such file, although its folder lists it")
        except Exception as exc:  # noqa: BLE001 - every path is tried and recorded
            failed.append({"path": path, "error": str(exc)})
            continue
        if st is not None:
            removed.append(path)
    return {"removed": removed, "failed": failed}


def acl_setup_sudo():
    return test_mode() and os.environ.get("ES_UPGRADE_TEST_ACL_SUDO") == "1"


def acl_setup(action, **extra_env):
    """Run scripts/nomad_acl_setup.sh from this checkout against Nomad's
    HTTPS address, trusting only Nomad's CA."""
    settings = dict(NOMAD_ADDR=nomad_https_addr(), NOMAD_CACERT=host(NOMAD_CA_FILE), NOMAD_ACL_DIR=host(NOMAD_ACL_DIR),
                    ES_USER=ES_USER, OBSERVER_USER=OBSERVER_USER, NOMAD_USER="root", **extra_env)
    if acl_setup_sudo():
        # The real script, as root, against a real Nomad that the test runs
        # as its own user, who also stands in for ES and the observer.
        name = pwd.getpwuid(os.getuid()).pw_name
        settings.update(ES_USER=name, OBSERVER_USER=name, NOMAD_USER=name)
        argv = ["sudo", "-n", "env", *[f"{key}={value}" for key, value in settings.items()], "bash", ACL_SETUP_SCRIPT, action]
        proc = run(argv, timeout=300)
    else:
        override = os.environ.get("ES_UPGRADE_TEST_ACL_SETUP") if test_mode() else None
        argv = [override, action] if override else ["bash", ACL_SETUP_SCRIPT, action]
        proc = run(argv, env=dict(os.environ, **settings), timeout=300)
    if proc.returncode != 0:
        raise Refusal(f"nomad_acl_setup.sh {action} failed: {(proc.stderr or proc.stdout).strip()[:400]}")
    return proc


def validate_nomad_hcl(text):
    """nomad config validate on text, its TLS paths read through a test host
    root (on the host they are the same). validate only warns, and exits 0,
    about TLS files it cannot read, so that warning is refused here."""
    view = text.replace(f'"{NOMAD_TLS_DIR}/', f'"{host(NOMAD_TLS_DIR)}/') if test_mode() else text
    tmpdir = tempfile.mkdtemp(prefix="es-upgrade-nomad-")
    try:
        with open(os.path.join(tmpdir, "nomad.hcl"), "w", encoding="utf-8") as handle:
            handle.write(view)
        proc = run(["nomad", "config", "validate", tmpdir], timeout=60, check=True)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    for line in (proc.stdout + proc.stderr).splitlines():
        if any(refused in line for refused in NOMAD_VALIDATE_REFUSED):
            raise Refusal(f"nomad config validate: {line.strip()[:300]}")


def apply_nomad_tls(log):
    """Issue Nomad's TLS material, restart Nomad on HTTPS, provision its ACLs
    again and prove that it places ES's jobs. Returns the server key's pin."""
    text, _ = read_regular_file(host(NOMAD_HCL))
    if sha256_bytes(text) != NOMAD_HCL_LOCKED_SHA256:
        raise Refusal("nomad.hcl changed after check")
    proc = nomad_tls("nomad_tls_issue", host(NOMAD_TLS_DIR))
    if proc.returncode != 0:
        raise Refusal(f"nomad_tls_issue failed: {proc.stderr.strip()[:300]}")
    shape, state = tls_dir_shape()
    if shape != "https":
        raise Refusal(f"Nomad's new TLS directory is {state}")
    pin = server_spki_sha256()
    log(f"Nomad's TLS material issued in {NOMAD_TLS_DIR}; server key SHA-256 {pin}")
    new_text = text + NOMAD_TLS_BLOCK.encode()
    validate_nomad_hcl(new_text.decode("utf-8"))
    log("nomad.hcl with the tls block validated")
    stop_service("nomad")
    log("nomad stopped")
    ruid, rgid = root_ids()
    atomic_replace(host(NOMAD_HCL), new_text, ruid, rgid, NOMAD_CONFIG_MODE)
    log("tls block added to nomad.hcl")
    started_at = int(time.time())
    run(["systemctl", "start", "nomad"], timeout=120, check=True)
    if not wait_for(lambda: nomad_leader_named(nomad_https_addr()), LEADER_WAIT_SECONDS):
        raise Refusal(f"Nomad named no leader at {nomad_https_addr()} within {LEADER_WAIT_SECONDS} s of its start")
    log("nomad started on HTTPS with a named leader")
    acl_setup("provision")
    log("nomad ACLs provisioned again (nomad_acl_setup.sh provision, which ends with its check)")
    # Every check above passes on a Nomad that can place nothing: prove that
    # the restarted node has a host-mode network and that ES's job shapes plan.
    acl_setup("placement", ES_CONFIG=host(ES_CONFIG), NOMAD_STARTED_AT=str(started_at),
              NOMAD_PLACEMENT_WAIT_SECONDS=str(PLACEMENT_WAIT_SECONDS))
    log("nomad can place ES's jobs (nomad_acl_setup.sh placement)")
    return pin


def install_es(stage_dir, migrated, log):
    uid, gid = user_ids(ES_USER)
    if provision_key(host(KEY_FILE), uid, gid, create_parent=False, dry_run=True) != "exists":
        raise Refusal("the retained-result key ES PR #54's upgrade made is missing")
    _, tst = read_regular_file(host(ES_TOKEN_FILE))
    if tst.st_uid != uid or stat.S_IMODE(tst.st_mode) not in (0o400, 0o600):
        raise Refusal("the ES Nomad token file is not ES's own 0400/0600 file")
    ok, out = esconfigcheck(os.path.join(stage_dir, "esconfigcheck"), migrated)
    if not ok:
        raise Refusal(f"the new ES refuses the migrated config: {out[:300]}")
    ruid, rgid = root_ids()
    atomic_replace(host(ES_CONFIG), render_json(migrated).encode(), ruid, group_id(ES_USER), ES_CONFIG_MODE)
    log("es.json migrated")
    for name, dest in (("es", ES_BINARY), ("es-runtime-support", RUNTIME_SUPPORT)):
        blob, _ = read_regular_file(os.path.join(stage_dir, name))
        atomic_replace(host(dest), blob, ruid, rgid, BINARY_MODE)
    log("es and es-runtime-support installed")


def tls_identity_check():
    """(ok, line) of nomad_tls_identity.py check, which makes ES's own TLS
    checks against the running Nomad with the installed es.json. Its CA path
    is read through a test host root (on the host it is the same)."""
    try:
        data, _ = read_regular_file(host(ES_CONFIG))
        doc = json.loads(data)
        nomad = doc.get("nomad") if isinstance(doc, dict) else None
        if not isinstance(nomad, dict):
            return False, "es.json has no nomad block"
    except (Refusal, OSError, ValueError) as exc:
        return False, str(exc)
    if test_mode() and isinstance(nomad.get("root_ca_file"), str):
        nomad["root_ca_file"] = host(nomad["root_ca_file"])
    override = os.environ.get("ES_UPGRADE_TEST_TLS_IDENTITY") if test_mode() else None
    tmpdir = tempfile.mkdtemp(prefix="es-upgrade-identity-")
    try:
        path = os.path.join(tmpdir, "es.json")
        write_new_file(path, render_json(doc))
        argv = [override] if override else [sys.executable, "-I", TLS_IDENTITY_TOOL]
        proc = run([*argv, "check", path, nomad_https_addr()], timeout=30)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    return proc.returncode == 0, ((proc.stdout if proc.returncode == 0 else proc.stderr) or "").strip()[:300]


def verify_after(log):
    if not wait_for(lambda: services_active().get("es") == "active" and healthy(service_health()), ES_WAIT_SECONDS):
        raise Refusal(f"ES did not come back healthy: {services_active().get('es')}, {service_health()}")
    log("ES's and AGS's /health answer ready and ES's contract 200")
    ok, out = tls_identity_check()
    if not ok:
        raise Refusal(f"ES's Nomad TLS settings do not hold against the running Nomad: {out}")
    log(out)
    problems = anonymous_nomad_problems()
    if problems:
        raise Refusal("; ".join(problems))
    acl_setup("check")
    log("Nomad refuses an anonymous job list and holds no anonymous policy over HTTPS; nomad_acl_setup.sh check passed")


def live_nomad_addr():
    """Nomad's address under the nomad.hcl on disk."""
    try:
        text, _ = read_regular_file(host(NOMAD_HCL))
    except (Refusal, OSError):
        return nomad_http_addr()
    return nomad_https_addr() if text.endswith(NOMAD_TLS_BLOCK.encode()) else nomad_http_addr()


class RestoreFailed(Refusal):
    """A restore that did not finish; result holds what it did before."""

    def __init__(self, message, result):
        super().__init__(message)
        self.result = result


def restore_host(backup_dir, log):
    """Put back every file the backup holds and remove every path apply
    created, then start Nomad and ES. Nomad's ACL policies stay as provision
    last wrote them: the observer policy keeps list-jobs, a read."""
    # The whole backup is verified before a service is touched.
    load_backup(backup_dir)
    created = load_created(backup_dir)
    result = empty_restore_result()
    # Nothing is put back under a running service: if either will not stop,
    # the restore stops here and reports it.
    stop_service("es")
    stop_service("nomad")
    log("es and nomad stopped for the restore")
    files = restore_files(backup_dir)
    removed = remove_created(created)
    result["restored"] = files["restored"]
    result["absent_at_backup"] = files["absent_at_backup"]
    result["removed"] = removed["removed"]
    failed = list(files.get("failed", [])) + list(removed.get("failed", []))
    if failed:
        result["failed"] = failed
    if failed:
        # Old and new files side by side must not start, and a host with a
        # failed removal is not left running either.
        log(f"restore from {backup_dir} is incomplete: {len(failed)} path(s) not back; es and nomad stay stopped")
        raise RestoreFailed(restore_failed_message(failed), result)
    log(f"files restored from {backup_dir}; removed {result['removed']}")
    try:
        run(["systemctl", "start", "nomad"], timeout=120, check=True)
        addr = live_nomad_addr()
        leader = bool(wait_for(lambda: nomad_leader_named(addr), LEADER_WAIT_SECONDS))
        run(["systemctl", "start", "es"], timeout=120, check=True)
    except Exception as exc:  # noqa: BLE001 - reported with what was put back
        raise RestoreFailed(str(exc), result) from None
    log("nomad and es started")
    # ES's /health does not ask Nomad, so a Nomad without a leader fails
    # the restore here rather than passing unseen.
    if not leader:
        raise RestoreFailed(f"Nomad named no leader at {addr} within {LEADER_WAIT_SECONDS} s of the restore", result)
    log(f"nomad has a named leader at {addr}")
    return result


def host_state():
    """The services, the health answers and an active Nomad without a leader,
    each read once and without waiting. A read that fails, or that has no
    answer for some services, is named in "error"; what could be read is still
    reported."""
    state, errors = {}, []
    for name, read in (("services", services_answer), ("health", lambda: (service_health(), None))):
        try:
            state[name], problem = read()
        except Exception as exc:  # noqa: BLE001 - reported, never raised
            problem = exc
        if problem is not None:
            errors.append(f"{name}: {problem}")
    # Nomad can stay active without a leader, for example on a full disk, and
    # no health answer shows it. Named only when there is none, so the report
    # of a good state stays as it was.
    if state.get("services", {}).get("nomad") == "active":
        try:
            addr = live_nomad_addr()
            if not nomad_leader_named(addr):
                state["nomad_leader"] = f"none at {addr}"
        except Exception as exc:  # noqa: BLE001 - reported, never raised
            errors.append(f"nomad: {exc}")
    if errors:
        state["error"] = "; ".join(errors)
    return state


def state_problem(state):
    """Why a state that host_state read is not one check would accept, or
    None. It judges only what the report shows. ES's /health asks neither
    Nomad nor Docker, so a stopped service counts by itself."""
    if "error" in state:
        return f"the host's state could not be read in full ({state['error']})"
    stopped = [name for name in SERVICES if state["services"].get(name) != "active"]
    if stopped:
        return f"not every service is active ({', '.join(stopped)})"
    if not healthy(state["health"]):
        return NOT_READY
    if "nomad_leader" in state:
        return "Nomad is active but names no leader"
    return None


def health_after_restore():
    """Wait until ES and AGS are ready, then look at the host once more. That
    last look, the one the report shows, decides: a service can stop right
    after its ready answer. A wait that ends with an exception counts as a
    state that could not be read."""
    waited = None
    try:
        wait_for(lambda: healthy(service_health()), ES_WAIT_SECONDS)
    except Exception as exc:  # noqa: BLE001 - reported, never raised
        waited = exc
    state = host_state()
    if waited is not None:
        state.setdefault("error", f"health: {waited}")
    return state_problem(state) is None, state


class Interrupted(Exception):
    """SIGTERM, SIGHUP or SIGINT arrived during apply or put-back-state."""


INTERRUPT_SIGNALS = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)


def ignore_interrupts():
    for signum in INTERRUPT_SIGNALS:
        signal.signal(signum, signal.SIG_IGN)


HELD_INTERRUPTS = None


@contextlib.contextmanager
def hold_interrupts():
    """Record the first interrupt signal and set any later one aside while a
    command is being started, then raise Interrupted once the command exists
    or could not start. Signal dispositions stay as they are inside, so a
    child forked there starts with the same signal settings as before."""
    global HELD_INTERRUPTS
    HELD_INTERRUPTS = 0
    try:
        yield
    finally:
        signum = HELD_INTERRUPTS
        if signum:
            ignore_interrupts()
        HELD_INTERRUPTS = None
        if signum:
            raise Interrupted(f"signal {signum}")


def raise_interrupted(signum, _frame):
    # The first signal ends the forward path. Any later one is ignored from
    # this point, so it cannot break off the drain of a command or the
    # rollback.
    global HELD_INTERRUPTS
    if HELD_INTERRUPTS is not None:
        if HELD_INTERRUPTS == 0:
            HELD_INTERRUPTS = signum
        return
    ignore_interrupts()
    raise Interrupted(f"signal {signum}")


OUTPUT = {"lost": False}


def say(text, stream=None):
    """Print, and never raise. A terminal that hung up (EIO) or a pipe whose
    reader went away (EPIPE) must not stop apply or its rollback: the first
    failed write sends the standard output and error to /dev/null, and the
    events stay in the summary."""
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


def cmd_check(args):
    report, blockers = inspect_host(args.payload, args.commit)
    report["mode"] = "check"
    if not blockers:
        report["result"] = "nothing to do" if report["shape"] == "https" else "ready"
    say(json.dumps(report, indent=2, sort_keys=True))
    if blockers:
        raise Refusal(f"{len(blockers)} blocker(s); nothing was changed")


def report_and_record(report, summary_path):
    """Print the report, then write it to summary.json. In this order, because
    a full or read-only disk, which can be what broke the run, must not keep
    the report from being seen. Returns where the report is, for the last line,
    and whether the summary was written."""
    report["output_lost"] = OUTPUT["lost"]
    say(json.dumps(report, indent=2, sort_keys=True))
    report["output_lost"] = OUTPUT["lost"]
    try:
        write_summary(summary_path, report)
    except OSError as exc:
        return f"summary.json could not be written ({exc}); keep the report above, it is the only copy", False
    return f"summary {summary_path}", True


def cmd_apply(args):
    events = []

    def log(message):
        events.append({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": message})
        say(message)

    # Held from the first read of es.json to the summary, so no allow or
    # revoke changes es.json, ags.json or a client CA file under apply or its
    # own rollback.
    take_user_identity_lock()
    report, blockers = inspect_host(args.payload, args.commit)
    report["mode"] = "apply"
    report["events"] = events
    if blockers:
        say(json.dumps(report, indent=2, sort_keys=True))
        raise Refusal(f"{len(blockers)} blocker(s); nothing was changed")
    if report["shape"] == "https":
        # Already applied for this commit, and verified in place: no backup,
        # and no service is touched.
        report["result"] = "nothing to do"
        say(json.dumps(report, indent=2, sort_keys=True))
        return
    prov = load_payload(args.payload, args.commit)
    backup_dir = os.path.join(backup_root_ready(),
                              time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + args.commit[:12])
    backup_host(backup_dir)
    report["backup_dir"] = backup_dir
    summary_path = os.path.join(backup_dir, "summary.json")
    log("backup written to " + backup_dir)
    stage_dir = stage_payload(args.payload, prov, os.path.join(backup_dir, "payload"))
    data, _ = read_regular_file(host(ES_CONFIG))
    config = json.loads(data)

    # From here on, any failure or interruption puts the backup back. The
    # handler raises once at most (it sets every signal aside first), and the
    # outer try catches the one case the inner except cannot: that first
    # signal landing while another failure is being caught.
    failure = None
    for signum in INTERRUPT_SIGNALS:
        signal.signal(signum, raise_interrupted)
    try:
        try:
            stop_service("es")
            log("es stopped")
            pin = apply_nomad_tls(log)
            migrated, _ = migrate_config(config, pin, START_ES_PATHS)
            install_es(stage_dir, migrated, log)
            run(["systemctl", "start", "es"], timeout=120, check=True)
            log("es started")
            verify_after(log)
            report["result"] = "applied"
            ignore_interrupts()
        except BaseException as exc:  # noqa: BLE001 - every failure after the backup rolls back
            failure = exc
            ignore_interrupts()
    except Interrupted as exc:
        failure = failure if failure is not None else exc
    if failure is not None:
        log(f"apply failed: {failure!r}; rolling back")
        report["failure"] = repr(failure)
        try:
            report["rollback"] = restore_host(backup_dir, log)
        except RestoreFailed as rexc:
            report["result"] = "rollback_failed"
            report["rollback"] = rexc.result
            report["rollback_failure"] = repr(rexc)
            report["after_rollback"] = host_state()
        except Exception as rexc:  # noqa: BLE001
            report["result"] = "rollback_failed"
            report["rollback"] = empty_restore_result()
            report["rollback_failure"] = repr(rexc)
            report["after_rollback"] = host_state()
        else:
            ok, report["after_rollback"] = health_after_restore()
            report["result"] = "rolled_back" if ok else "rolled_back_unhealthy"
            if not ok:
                report["after_rollback_problem"] = state_problem(report["after_rollback"])
        where, _ = report_and_record(report, summary_path)
        raise Refusal(f"apply failed; result {report['result']}; {where}")
    report["after"] = host_state()
    problem = state_problem(report["after"])
    if problem is not None:
        # In place, but not a good end, also for a reader of the file alone.
        report["result"] = "applied_unhealthy"
        report["after_problem"] = problem
    where, recorded = report_and_record(report, summary_path)
    if problem is not None:
        raise Refusal(f"the upgrade is in place, but {problem}, after it; {where}")
    if not recorded:
        raise Refusal(f"apply finished with result {report['result']}; {where}")
    log("summary written to " + summary_path)


def cmd_rollback(args):
    # A terminal that hangs up must not break off a restore halfway.
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    # Held to the end, so no allow or revoke lands between the check below and
    # the restore's writes.
    take_user_identity_lock()
    # Before any service stops: the backup's es.json must not split the user
    # CA from its binding or admit a revoked name (apply's own rollback
    # cannot: apply refuses a box with a binding, holds the lock from its first
    # read, and its backup is its own).
    refuse_split_trust(load_backup(args.backup_dir), args.backup_dir)
    try:
        result = restore_host(args.backup_dir, say)
    except RestoreFailed as exc:
        say(json.dumps({"restored": exc.result, "after": host_state()}, indent=2, sort_keys=True))
        raise Refusal(str(exc)) from None
    except Exception as exc:  # noqa: BLE001
        say(json.dumps({"restored": empty_restore_result(), "after": host_state()}, indent=2, sort_keys=True))
        raise Refusal(str(exc)) from None
    ok, after = health_after_restore()
    say(json.dumps({"restored": result, "after": after}, indent=2, sort_keys=True))
    if not ok:
        raise Refusal(f"{state_problem(after)}, after the rollback")


def cmd_drop_retired_profile(args):
    """Take the retired runtime profile, and nothing else, out of the installed
    es.json. The running ES keeps the config it started with: this restarts
    nothing."""
    if not args.dry_run:
        take_user_identity_lock()
    path = host(ES_CONFIG)
    data, st = read_config(ES_CONFIG, path)
    new_doc, changes = drop_retired_runtime_profile(json.loads(data))
    report = {"changes": changes}
    if changes and not args.dry_run:
        report["backup_dir"] = os.path.join(backup_root_ready(),
                                            time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-drop-retired-profile")
        backup_files(report["backup_dir"], [path])
        atomic_replace(path, render_json(new_doc).encode(), st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode))
    say(json.dumps(report))


# What a changed es.json may take out of the installed one, and nothing else
# may differ: an entry of one of these lists, or this whole block. ES refuses
# whatever they do not allow (.docs/execution_lifecycle/contracts.md, section
# 5B, for the grants), so without one of them a caller or a run gets less. Any
# other setting can be a limit, a key or an address, so leaving it out, adding
# it or changing it is refused, and so is one that this tool does not know.
NARROWING_LISTS = {
    ("authorization", "allowed_spiffe_path_prefixes"): ("caller", None),
    ("admission_policy", "workload_grants", "rules"): ("workload grant", "id"),
    ("admission_policy", "workload_grants", "egress_lanes"): ("egress lane", "name"),
}
NARROWING_BLOCK = ("execution", "runtime_profiles", "agent")
_ABSENT = object()


def _go_keys(pairs):
    for key, _ in pairs:
        if not _GO_FIELD_KEY.match(key):
            raise ValueError(f"it has the key {key!r}; only lower-case ASCII keys are read")
    return dict(pairs)


def read_config(shown, path):
    """(bytes, stat) of a config that Go reads as json.loads does. trust_view
    looks only at the keys of the parts that it returns."""
    try:
        data, st = read_regular_file(path)
        trust_view(data)
        json.loads(data, object_pairs_hook=_go_keys)
    except (OSError, ValueError, Refusal) as exc:
        raise Refusal(f"cannot read {shown} ({exc}); nothing was changed")
    return data, st


def canonical_json(value):
    """One text for equal JSON values. Python's == takes 1, 1.0 and true for
    the same."""
    return json.dumps(value, sort_keys=True)


def entries_more(these, those):
    """The entries of these that those does not have, or not as often."""
    left, more = [canonical_json(entry) for entry in those or []], []
    for entry in these or []:
        if canonical_json(entry) in left:
            left.remove(canonical_json(entry))
        else:
            more.append(entry)
    return more


def config_differences(now, then, path=()):
    """(taken, other): what then, a changed copy of the es.json now, takes out
    as the tables above allow, as (name, path, value), and the name of every
    other difference."""
    if now is not _ABSENT and then is not _ABSENT and canonical_json(now) == canonical_json(then):
        return [], []
    name = ".".join(path)
    # Go reads null as the setting left out.
    before, after = (None if value is _ABSENT else value for value in (now, then))
    if path in NARROWING_LISTS and all(value is None or isinstance(value, list) for value in (before, after)):
        what, label = NARROWING_LISTS[path]

        def named(entry):
            return f"the {what} {entry[label]!r}" if isinstance(entry, dict) and label in entry else f"the {what} {entry!r}"

        return ([(named(entry), name, entry) for entry in entries_more(before, after)],
                [f"{named(entry)} (es.json does not have it exactly so, or not as often)" for entry in entries_more(after, before)])
    if path == NARROWING_BLOCK and after is None:
        return ([] if before is None else [(name, name, before)]), []
    leads_to_one = any(len(path) < len(known) and known[:len(path)] == path for known in (*NARROWING_LISTS, NARROWING_BLOCK))
    if all(isinstance(value, dict) or value is None and leads_to_one for value in (before, after)):
        taken, other = [], []
        for key in sorted({*(before or {}), *(after or {})}):
            more_taken, more_other = config_differences((before or {}).get(key, _ABSENT), (after or {}).get(key, _ABSENT),
                                                        path + (key,))
            taken += more_taken
            other += more_other
        return taken, other
    how = "es.json does not have it" if now is _ABSENT else "left out" if then is _ABSENT else "changed"
    return [], [f"{name} ({how})"]


def unused_name(before, after=""):
    """before, the UTC time and after, as a path that nothing has. An older ES
    names one setting at a time, so a second run can come within the second."""
    while True:
        path = f"{before}{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}{after}"
        if not os.path.lexists(path):
            return path
        time.sleep(0.1)


def cmd_narrow_config(args):
    """Put a changed copy of the installed es.json in its place when all it
    does is take callers, workload grants, egress lanes or the agent runtime
    profile out. The comparison is with the file as it is now, so a copy from
    before the owner limited something is refused. This restarts nothing."""
    if not args.dry_run:
        take_user_identity_lock()
    path = host(ES_CONFIG)
    now, st = read_config(ES_CONFIG, path)
    then, source_st = read_config(args.source, args.source)
    if os.path.samestat(st, source_st):
        raise Refusal(f"{args.source} is {ES_CONFIG} itself, so there is nothing to compare it with; change a copy of it; "
                      "nothing was changed")
    try:
        taken, other = config_differences(json.loads(now), json.loads(then))
    except RecursionError:
        raise Refusal(f"{args.source} is nested too deeply to compare; nothing was changed")
    if other:
        raise Refusal(f"{args.source} differs from {ES_CONFIG} in more than what may be taken out: {', '.join(other)}; "
                      "nothing was changed. Only a whole caller, workload grant or egress lane, or the whole agent "
                      "runtime profile, may go. If the older ES does not start on such a file, keep the newer ES")
    report = {"changes": [f"{name} (taken out)" for name, _, _ in taken]}
    if taken and not args.dry_run:
        report["backup_dir"] = unused_name(backup_root_ready() + "/", "-narrow-config")
        # What was taken out, and not the older es.json: no one can put that
        # back by mistake.
        os.mkdir(report["backup_dir"], 0o700)
        with open(os.path.join(report["backup_dir"], "taken-out.json"), "x", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(render_json([{"from": where, "value": value} for _, where, value in taken]))
            handle.flush()
            os.fsync(handle.fileno())
        atomic_replace(path, then, st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode))
    say(json.dumps(report))


# ES's installation database (es/controlstate) and the files that SQLite can
# leave beside it.
STATE_DATABASE = "es-state.sqlite3"
STATE_FILES = tuple(STATE_DATABASE + end for end in ("", "-journal", "-wal", "-shm"))


# SQLite acts on what the files beside a database say, and ES's user can write
# those. So this runs as that user, and root never opens a database.
# It prints the trust floor, and the floor of the owner policy with its digest,
# which is 0 in a database that never had a policy.
READ_FLOORS = """
import contextlib, sqlite3, sys
try:
    with contextlib.closing(sqlite3.connect(sys.argv[1])) as database:
        trust = int(database.execute("SELECT value FROM es_floor WHERE name = 'egs_trust_sequence'").fetchone()[0])
        policy = database.execute("SELECT value, hex(digest) FROM es_floor WHERE name = 'owner_policy_revision'").fetchone()
        print(trust, int(policy[0]) if policy else 0, "sha256:" + policy[1].lower() if policy else "sha256:")
except (sqlite3.Error, TypeError, ValueError) as exc:
    sys.exit(str(exc))
"""


def copy_state_for_es(source, folder, uid, gid):
    """Copy the installation database in source into the new folder and give it
    to ES's user. That user can own source, so this follows no link, and takes
    no file that the owner of source does not own (a hard link to one)."""
    os.mkdir(folder, 0o700)
    source_fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        owner = os.fstat(source_fd).st_uid
        for name in STATE_FILES:
            path = os.path.join(source, name)
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=source_fd)
            except FileNotFoundError:
                if name == STATE_DATABASE:
                    raise Refusal(f"{source} has no {STATE_DATABASE}; nothing was changed")
                continue
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise Refusal(f"{path} is not a regular file; nothing was changed")
                if owner not in (root_ids()[0], st.st_uid):
                    raise Refusal(f"{path} does not belong to the owner of its folder; nothing was changed")
                with open(fd, "rb", closefd=False) as handle, open(os.path.join(folder, name), "xb") as out:
                    os.fchmod(out.fileno(), 0o600)
                    shutil.copyfileobj(handle, out)
                    out.flush()
                    os.fsync(out.fileno())
            finally:
                os.close(fd)
    finally:
        os.close(source_fd)
    # The folder last: once ES's user has it, that user can put a link in it.
    for path in (*(entry.path for entry in os.scandir(folder)), folder):
        os.chown(path, uid, gid, follow_symlinks=False)


# ES's user can read the environment of its own programs, and enter the folder
# that they stand in. So they get neither from root.
ES_USER_ENVIRONMENT = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"}


# A session keyring goes along to every program that a process starts, also
# past a change of the account, and who has it can use the keys in it. So this
# joins a new, empty one while it is still root, and then becomes its arguments.
# A system-call filter around the command can answer for the kernel. What isn't
# a keyring's number is refused. In general the command can't notice a filter
# that reports success for a call that was not made. Only whoever starts the
# command can set one.
IN_NEW_SESSION_KEYRING = """
import ctypes, os, sys
system = os.uname()
KEYCTL = {("Linux", "x86_64"): 250, ("Linux", "aarch64"): 219}[system.sysname, system.machine]
JOIN_SESSION_KEYRING = 1
libc = ctypes.CDLL(None, use_errno=True)
ring = libc.syscall(ctypes.c_long(KEYCTL), ctypes.c_long(JOIN_SESSION_KEYRING), None)
if ring <= 0:
    sys.exit("cannot join a new session keyring: " + (os.strerror(ctypes.get_errno()) if ring else "the answer is 0, which is no keyring's number"))
os.execvp(sys.argv[1], sys.argv[1:])
"""


# The last step before a program of ES's user. It looks whether the process has
# that user's rights and no others, and then becomes its arguments.
ONLY_ES_USER = """
import os, pwd, sys
uid, gid = int(sys.argv[1]), int(sys.argv[2])
groups = os.getgrouplist(pwd.getpwuid(uid).pw_name, gid)
want = {"Uid:": {str(uid)}, "Gid:": {str(gid)}, "Groups:": set(map(str, groups)),
        **dict.fromkeys(("CapInh:", "CapPrm:", "CapEff:", "CapAmb:"), {"0" * 16})}
with open("/proc/self/status") as status:
    has = {name: set(values) for name, *values in map(str.split, status) if name in want}
if has != want:
    sys.exit("not exactly ES's user, but " + ", ".join(" ".join([name, *sorted(has[name])]) for name in want if has[name] != want[name]))
os.execv(sys.argv[3], sys.argv[3:])
"""


def run_as_es(uid, gid, step, args, timeout):
    """Run a program as ES's user. What it says can come out of a file that
    this user wrote: show it with !r or as JSON. step names it in a refusal."""
    account = [] if test_mode() else [sys.executable, "-I", "-c", IN_NEW_SESSION_KEYRING, shutil.which("setpriv") or "setpriv",
                                      f"--reuid={uid}", f"--regid={gid}", "--init-groups", "--inh-caps=-all", "--",
                                      sys.executable, "-I", "-c", ONLY_ES_USER, str(uid), str(gid)]
    try:
        return run([*account, *args], env=ES_USER_ENVIRONMENT, cwd="/", timeout=timeout, errors="backslashreplace")
    except Refusal as exc:
        raise Refusal(f"{step}: {exc}; nothing was changed")


def floors_in(source, folder, uid, gid):
    """What READ_FLOORS reads from the installation database in source. SQLite
    may have to take an unfinished write back first, so it reads a copy."""
    copy_state_for_es(source, folder, uid, gid)
    done = run_as_es(uid, gid, "reading the floors",
                     [sys.executable, "-I", "-c", READ_FLOORS, os.path.join(folder, STATE_DATABASE)], 120)
    if done.returncode != 0:
        raise ValueError(repr(done.stderr.strip()[-400:]))
    found = re.fullmatch(r"([0-9]+) ([0-9]+) (sha256:[0-9a-f]*)\n", done.stdout)
    if not found:
        raise ValueError(repr(done.stdout[-400:]))
    return int(found[1]), int(found[2]), found[3]


def restore_rule_arguments(args, config):
    """ES's command that applies the restore rule, without ES itself. An ES from
    before the owner policy has it under another name, and knows no policy."""
    egs = str(args.highest_egs_revision)
    if args.highest_policy_revision is None:
        return ["state", "restore", "-config", config, "-trust-floor", egs]
    return ["state", "mark-restored", "-config", config, "-highest-egs-revision", egs,
            "-highest-policy-revision", str(args.highest_policy_revision),
            *([] if args.policy_digest is None else ["-policy-digest", args.policy_digest])]


def refuse_shared_parents(folder):
    """Root works beside folder by name, so nobody else may be able to swap
    what stands there. ES accepts a parent of its own user's; this doesn't."""
    while folder != "/":
        folder = os.path.dirname(folder)
        st = os.lstat(folder)
        if (not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, root_ids()[0])
                or st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX):
            raise Refusal(f"{folder}, above state.dir, must be a folder of root's that no one else can write: "
                          "root works in it here; nothing was changed")


def refuse_running_es():
    state = run(["systemctl", "is-active", "es"]).stdout.strip()
    if state not in ("inactive", "failed"):
        raise Refusal(f"es.service is {state!r}: stop it first; nothing was changed")


def cmd_put_back_state(args):
    """Put a copy of the installation database in place of the one in state.dir,
    for the ES that is installed now. That ES applies the restore rule to the
    copy before the copy gets the folder's name, so ES can't start on a database
    that was put back without it. The database that was in use stays beside it.
    This starts nothing."""
    if args.policy_digest is not None and args.highest_policy_revision is None:
        raise Refusal("--policy-digest is the digest of a revision: give --highest-policy-revision too; nothing was changed")
    take_user_identity_lock()
    for signum in INTERRUPT_SIGNALS:
        signal.signal(signum, raise_interrupted)
    try:
        put_back_state(args)
    except Interrupted as exc:
        # put_back_state ignores signals from the first rename on.
        raise Refusal(f"{exc} ended the command; nothing was changed")


def put_back_state(args):
    doc = json.loads(read_config(ES_CONFIG, host(ES_CONFIG))[0])
    state_dir = doc["state"].get("dir") if isinstance(doc.get("state"), dict) else None
    if not isinstance(state_dir, str) or not clean_absolute(state_dir):
        raise Refusal(f"{ES_CONFIG} does not set state.dir to a clean absolute path; nothing was changed")
    publication = json.loads(read_config(EGS_CONFIG, host(EGS_CONFIG))[0]).get("publication")
    revision = publication.get("update_revision") if isinstance(publication, dict) else None
    if type(revision) is not int:
        raise Refusal(f"{EGS_CONFIG} has no whole number in publication.update_revision; nothing was changed")
    folder, uid, gid = host(state_dir), *user_ids(ES_USER)
    stage = None
    try:
        refuse_running_es()
        refuse_shared_parents(folder)
        for path in (folder, args.source):
            if not stat.S_ISDIR(os.lstat(path).st_mode):
                raise Refusal(f"{path} is not a folder; nothing was changed")
        if os.path.samefile(folder, args.source):
            raise Refusal(f"{args.source} is state.dir itself; nothing was changed")
        # Beside state.dir, so that one rename moves the folder.
        stage = tempfile.mkdtemp(prefix=f"{os.path.basename(folder)}.putting-back-", dir=os.path.dirname(folder))
        os.chown(stage, root_ids()[0], gid)
        os.chmod(stage, 0o750)
        try:
            trust, policy, digest = floors_in(folder, os.path.join(stage, "in-use"), uid, gid)
        except ValueError as exc:
            raise Refusal(f"cannot read the floors of the database in {state_dir} ({exc}); nothing was changed")
        for value, where in ((trust, f"the trust floor of the database in {state_dir}"),
                             (revision, f"publication.update_revision in {EGS_CONFIG}")):
            if args.highest_egs_revision < value:
                raise Refusal(f"--highest-egs-revision {args.highest_egs_revision} is below {value}, {where}: give the highest "
                              "publication.update_revision that EGS ever had on this host; nothing was changed")
        if args.highest_policy_revision is not None:
            had = f"revision {policy} of the owner policy, which the database in {state_dir} has had"
            if args.highest_policy_revision < policy:
                raise Refusal(f"--highest-policy-revision {args.highest_policy_revision} is below {had}: give the newest "
                              "revision that this host ever had; nothing was changed")
            if args.highest_policy_revision == policy > 0 and args.policy_digest not in (None, digest):
                raise Refusal(f"--policy-digest {args.policy_digest} is not {digest}, the digest of {had}: "
                              "give the digest from your record; nothing was changed")
        new, config = os.path.join(stage, "state"), os.path.join(stage, "es.json")
        copy_state_for_es(args.source, new, uid, gid)
        doc["state"]["dir"] = new
        write_new_file(config, render_json(doc))
        os.chown(config, root_ids()[0], gid)
        os.chmod(config, ES_CONFIG_MODE)
        done = run_as_es(uid, gid, "applying the restore rule", [host(ES_BINARY), *restore_rule_arguments(args, config)], 600)
        if done.returncode != 0:
            hint = ("" if args.highest_policy_revision is not None else
                    "an ES that has the owner policy needs --highest-policy-revision and --policy-digest too; ")
            raise Refusal(f"the installed ES did not apply the restore rule to a copy of {args.source}: "
                          f"{(done.stderr or done.stdout).strip()[:400]!r}; {hint}nothing was changed")
        kept = unused_name(f"{folder}.replaced-")
        refuse_running_es()
        # A signal between the two renames would leave no folder in place.
        ignore_interrupts()
        os.rename(folder, kept)
        try:
            os.rename(new, folder)
        except OSError as exc:
            try:
                os.rename(kept, folder)
            except OSError:
                raise Refusal(f"{state_dir} is missing now ({exc}), and ES does not start without it: rename {kept} to {folder}")
            raise
    except OSError as exc:
        raise Refusal(f"cannot put {args.source} in the place of {state_dir} ({exc}); nothing was changed")
    finally:
        ignore_interrupts()
        if stage is not None:
            # ES's user can put folders in there, more inside each other than
            # rmtree can follow. They stay then.
            with contextlib.suppress(RecursionError):
                shutil.rmtree(stage, ignore_errors=True)
    dir_fd = os.open(os.path.dirname(folder), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    say(json.dumps({"state_dir": folder, "replaced": kept, "es": done.stdout.strip()}))


def source_argument(text):
    """A path without the slashes at its end: behind one, the system follows a
    link."""
    while text.endswith(("/", "/.")) and text != "/":
        text = text[:-1]
    return text


def revision_argument(text):
    if not re.fullmatch("0|[1-9][0-9]{0,18}", text, re.ASCII):
        raise argparse.ArgumentTypeError(f"{text!r} is not a whole number from 0")
    return int(text)


def digest_argument(text):
    if not re.fullmatch("sha256:[0-9a-f]{64}", text, re.ASCII):
        raise argparse.ArgumentTypeError(f"{text!r} is not sha256: and 64 lower-case hexadecimal digits")
    return text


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


def cmd_build(args):
    """Build the payload of the commit of this checkout (unprivileged), in a
    new build root (the build inputs block)."""
    repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    out_dir = os.path.abspath(args.out)
    if out_dir == repo or out_dir.startswith(repo + os.sep):
        raise Refusal("the payload directory must be outside the checkout")
    if not valid_commit(args.commit):
        raise Refusal("the commit must be a full lower-case 40-character SHA-1")
    if os.path.lexists(out_dir):
        raise Refusal(f"the payload directory {out_dir} already exists (File exists); name a new one")
    # Every binary of the payload, the checker too, is a clean build of the
    # commit with exactly the build's settings (R93-3 of the AGS upgrade's
    # audits).
    blobs, version, _ = hermetic_build(args.go, repo, args.commit, out_dir,
                                    [(name, PAYLOAD_PACKAGES[name]) for name in PAYLOAD_FILES],
                                    lambda name, blob: check_build_stamp(name, blob, args.commit))
    sums = write_payload(out_dir, blobs)
    prov = {"commit": args.commit, "go_version": version, "vcs_modified": False, "sha256": sums,
            "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    with open(os.path.join(out_dir, "provenance.json"), "x", encoding="utf-8") as handle:
        handle.write(json.dumps(prov, indent=2, sort_keys=True) + "\n")
    say(json.dumps(prov, indent=2, sort_keys=True))


def main(argv):
    parser = argparse.ArgumentParser(prog="remote_alpha_upgrade_es.py")
    parser.add_argument("--host-root", default="/", help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="command", required=True)

    mc = sub.add_parser("migrate-config")
    mc.add_argument("--input", required=True)
    mc.add_argument("--output")
    mc.add_argument("--expected-paths")
    mc.add_argument("--spki-sha256", required=True)
    mc.set_defaults(func=cmd_migrate_config)

    pk = sub.add_parser("provision-key")
    pk.add_argument("--key-file", required=True)
    pk.add_argument("--owner-uid", type=int, required=True)
    pk.add_argument("--owner-gid", type=int, required=True)
    pk.add_argument("--dry-run", action="store_true")
    pk.set_defaults(func=cmd_provision_key)

    bk = sub.add_parser("backup")
    bk.add_argument("--backup-dir", required=True)
    bk.add_argument("--path", action="append", required=True)
    bk.set_defaults(func=cmd_backup)

    rs = sub.add_parser("restore")
    rs.add_argument("--backup-dir", required=True)
    rs.set_defaults(func=cmd_restore)

    for name, func in (("check", cmd_check), ("apply", cmd_apply)):
        sp = sub.add_parser(name)
        sp.add_argument("--payload", required=True)
        sp.add_argument("--commit", required=True)
        sp.set_defaults(func=func)

    rb = sub.add_parser("rollback")
    rb.add_argument("--backup-dir", required=True)
    rb.set_defaults(func=cmd_rollback)

    dp = sub.add_parser("drop-retired-profile")
    dp.add_argument("--dry-run", action="store_true")
    dp.set_defaults(func=cmd_drop_retired_profile)

    nc = sub.add_parser("narrow-config")
    nc.add_argument("--from", dest="source", type=source_argument, required=True)
    nc.add_argument("--dry-run", action="store_true")
    nc.set_defaults(func=cmd_narrow_config)

    ps = sub.add_parser("put-back-state")
    ps.add_argument("--from", dest="source", type=source_argument, required=True)
    ps.add_argument("--highest-egs-revision", type=revision_argument, required=True)
    ps.add_argument("--highest-policy-revision", type=revision_argument)
    ps.add_argument("--policy-digest", type=digest_argument)
    ps.set_defaults(func=cmd_put_back_state)

    bd = sub.add_parser("build")
    bd.add_argument("--out", required=True)
    bd.add_argument("--commit", required=True)
    bd.add_argument("--go", default="/usr/local/go/bin/go")
    bd.set_defaults(func=cmd_build)

    args = parser.parse_args(argv)
    global HOST_ROOT
    if args.host_root != "/" and not os.path.isabs(args.host_root):
        print("remote alpha ES upgrade refused: --host-root must be absolute", file=sys.stderr)
        return 2
    HOST_ROOT = args.host_root
    try:
        args.func(args)
    except Refusal as exc:
        say(f"remote alpha ES upgrade refused: {exc}", sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
