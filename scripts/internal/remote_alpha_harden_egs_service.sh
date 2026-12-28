if [[ -z "${REPO_ROOT:-}" ]]; then
  REMOTE_ALPHA_EGS_HARDENING_HELPER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  REPO_ROOT="$(cd "${REMOTE_ALPHA_EGS_HARDENING_HELPER_DIR}/../.." && pwd)"
fi

remote_alpha_egs_hardening_summary_schema_version="execution-substrate.remote-alpha.egs-service-hardening-summary.v2"

# Copy of remote_alpha_prepare_output_dir from scripts/internal/remote_alpha_output_dir.sh,
# which explains it; TestRemoteAlphaOutputDirCopiesMatch keeps the two identical.
remote_alpha_prepare_output_dir() {
  python3 -I - "$1" <<'REMOTE_ALPHA_OUTPUT_DIR_PY'
import os
import stat
import sys

if not sys.argv[1]:
    sys.exit("remote alpha output folder: no folder given")
if ".." in sys.argv[1].split("/"):
    sys.exit(f"remote alpha output folder: {sys.argv[1]} has a '..' component; refusing to check a path that is not canonical")
# The path is checked as given, never normalized: dropping "link/.." would
# check another folder than the one a later write through the link reaches.
parts = [part for part in os.path.join(os.getcwd(), sys.argv[1]).split("/") if part not in ("", ".")]
trusted = {0, os.geteuid()}
if os.environ.get("SUDO_UID", "").isdigit():
    trusted.add(int(os.environ["SUDO_UID"]))
# O_PATH reads a folder's owner and mode without read permission on it, so a
# folder that root keeps private still passes and sudo can hand it over.
flags = getattr(os, "O_PATH", os.O_RDONLY) | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
shown = "/"
fd = os.open("/", flags)
try:
    for index in range(len(parts) + 1):
        info = os.fstat(fd)
        last = index == len(parts)
        if info.st_uid not in trusted:
            sys.exit(
                f"remote alpha output folder: {shown} belongs to uid {info.st_uid}, not to root, "
                "the user running this step or the user who ran sudo; refusing to write under it"
            )
        if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH) and (
            last or info.st_uid != 0 or not info.st_mode & stat.S_ISVTX
        ):
            sys.exit(f"remote alpha output folder: {shown} can be written by its group or others; refusing to write under it")
        if last:
            break
        shown = "/" + "/".join(parts[: index + 1])
        try:
            next_fd = os.open(parts[index], flags, dir_fd=fd)
        except FileNotFoundError:
            try:
                os.mkdir(parts[index], 0o755, dir_fd=fd)
            except FileExistsError:
                pass
            next_fd = os.open(parts[index], flags, dir_fd=fd)
        os.close(fd)
        fd = next_fd
except OSError as exc:
    sys.exit(f"remote alpha output folder: {shown} is not a directory or is a symbolic link ({exc.strerror})")
finally:
    os.close(fd)
REMOTE_ALPHA_OUTPUT_DIR_PY
}

# Removes the summary of an earlier run, so that a run that stops early leaves
# none behind. It takes a file for one by its schema_version, whose last part
# may differ. Any other file stays, because --summary-path can name a config by
# mistake.
remote_alpha_remove_earlier_summary() {
  python3 -I - "$1" "${2%.v*}.v" <<'REMOTE_ALPHA_EARLIER_SUMMARY_PY'
import json
import os
import stat
import sys

path, schema = sys.argv[1:]
try:
    earlier = None
    if stat.S_ISREG(os.lstat(path).st_mode):
        with open(path, "rb") as file:
            earlier = json.load(file)
except FileNotFoundError:
    sys.exit()
except (ValueError, RecursionError):
    pass
except OSError as exc:
    sys.exit(f"cannot read {path}: {exc.strerror}; nothing was changed")
version = earlier.get("schema_version") if isinstance(earlier, dict) else None
if not isinstance(version, str) or not version.startswith(schema):
    sys.exit(f"{path} is not a summary of this tool, so it stays and nothing was changed; give another --summary-path, or move that file away")
try:
    os.unlink(path)
except OSError as exc:
    sys.exit(f"cannot remove {path}, the summary of an earlier run: {exc.strerror}; nothing was changed; give another --summary-path")
REMOTE_ALPHA_EARLIER_SUMMARY_PY
}

# Saves the summary of this run, readable for every account. What lies at the
# path by now was made during the run, so it stays: --summary-path can name the
# drop-in by mistake.
remote_alpha_save_summary() {
  python3 -I - "$1" "$2" <<'REMOTE_ALPHA_SAVE_SUMMARY_PY'
import os
import sys

source, path = sys.argv[1:]
with open(source, "rb") as file:
    summary = file.read()
try:
    with open(path, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)) as file:
        os.fchmod(file.fileno(), 0o644)
        file.write(summary)
except OSError as exc:
    sys.exit(f"cannot make {path} for the summary of this run: {exc.strerror}; run this tool again with another --summary-path")
REMOTE_ALPHA_SAVE_SUMMARY_PY
}

# Copy of remote_alpha_take_user_identity_lock from
# scripts/internal/remote_alpha_user_identity_lock.sh, which explains it;
# TestRemoteAlphaUserIdentityLockCopiesMatch keeps the two identical.
remote_alpha_take_user_identity_lock() {
  # Judged before the open below, which would follow a link, make the file it
  # names, and wait at a named pipe.
  if [[ -L "$1" || (-e "$1" && ! -f "$1") ]]; then
    echo "remote alpha user identity lock: the lock file $1 is not a regular file owned by this user; nothing was changed" >&2
    return 1
  fi
  if ! (umask 077 && : >>"$1") || ! exec 9<>"$1"; then
    echo "remote alpha user identity lock: cannot open the lock file $1; nothing was changed" >&2
    return 1
  fi
  python3 -I - "$1" <<'REMOTE_ALPHA_USER_IDENTITY_LOCK_PY'
import fcntl
import os
import stat
import sys

path = sys.argv[1]
info = os.fstat(9)
mode = stat.S_IMODE(info.st_mode)
if info.st_uid != os.geteuid():
    sys.exit(f"remote alpha user identity lock: the lock file {path} is not a regular file owned by this user; nothing was changed")
if mode & 0o077:
    # flock needs only a descriptor open for reading, so an account that can
    # open the file can hold the lock and keep every tool that takes it out.
    sys.exit(
        f"remote alpha user identity lock: the lock file {path} can be opened by other accounts (mode {mode:04o}), "
        "and any of them could hold it and keep this step, the user identity helper, the ES upgrade, the service upgrade, "
        "the signing key rotation, the host updates, the ES config/TLS preparation, the ARS and EGS hardening and the recovery reissue "
        f"out; nothing was changed. Once none of them runs (fuser -v {path} lists each process that has it open), "
        "remove it and run this again: the next run makes it 0600"
    )
try:
    fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit(
        "remote alpha user identity lock: another run of this step, a run of the user identity helper "
        "(scripts/remote_alpha_user_identity.sh), of the ES upgrade (scripts/remote_alpha_upgrade_es.sh), of the "
        "service upgrade (scripts/remote_alpha_upgrade_service.sh), of the signing key rotation "
        "(scripts/remote_alpha_rotate_signing_keys.sh), of the host updates (scripts/remote_alpha_host_updates.sh), "
        "of the ES config/TLS preparation "
        "(scripts/remote_alpha_prepare_es_config_tls.sh), of the ARS or EGS hardening "
        "(scripts/remote_alpha_harden_ars_service.sh, scripts/remote_alpha_harden_egs_service.sh) or of the recovery "
        f"reissue, or a shell opened at step 6 of the user identity runbook (Network access), holds {path}; nothing was "
        f"changed. Run this again once it has finished (fuser -v {path} lists each process that has it open)"
    )
REMOTE_ALPHA_USER_IDENTITY_LOCK_PY
}

# Copy of remote_alpha_write_service_file from
# scripts/internal/remote_alpha_service_file.sh, which explains it;
# TestRemoteAlphaServiceFileCopiesMatch keeps the two identical.
remote_alpha_write_service_file() {
  local group_id
  group_id="$(getent group "$2" | cut -d: -f3)" || group_id=""
  # The program below takes standard input, so the content moves to
  # descriptor 3 first.
  python3 -I - "$1" "${group_id}" 3<&0 <<'REMOTE_ALPHA_SERVICE_FILE_PY'
import contextlib
import os
import sys

path, group_id = sys.argv[1:3]
if not group_id.isdigit():
    sys.exit(f"remote alpha service file: the group for {path} does not exist or has no numeric ID; the file was not changed")
try:
    with open(3, "rb") as source:
        content = source.read()
except OSError as exc:
    sys.exit(f"remote alpha service file: cannot read what to write to {path}: {exc.strerror}; the file was not changed")
if not content:
    sys.exit(f"remote alpha service file: there is nothing to write to {path}; the file was not changed")
folder, name = os.path.split(path)
new_name = f".{name}.{os.urandom(8).hex()}.tmp"
try:
    folder_fd = os.open(folder, os.O_RDONLY)
    new_fd = os.open(new_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=folder_fd)
    try:
        with os.fdopen(new_fd, "wb") as new_file:
            os.fchown(new_fd, -1, int(group_id))
            os.fchmod(new_fd, 0o640)
            new_file.write(content)
            new_file.flush()
            os.fsync(new_fd)
        os.replace(new_name, name, src_dir_fd=folder_fd, dst_dir_fd=folder_fd)
    except BaseException:
        # A signal can arrive just after the new file took FILE's name.
        with contextlib.suppress(FileNotFoundError):
            os.unlink(new_name, dir_fd=folder_fd)
        raise
except OSError as exc:
    sys.exit(f"remote alpha service file: cannot write {path}: {exc.strerror}; the file was not changed")
try:
    os.fsync(folder_fd)
except OSError as exc:
    sys.exit(f"remote alpha service file: {path} was replaced, but its folder cannot be synced to disk: {exc.strerror}; a power cut may bring the old file back, so check the disk and run this again")
REMOTE_ALPHA_SERVICE_FILE_PY
}

remote_alpha_egs_hardening_init_expected_slice_inputs() {
  remote_alpha_egs_hardening_expected_service_name="${remote_alpha_egs_hardening_expected_service_name:-egs}"
  remote_alpha_egs_hardening_expected_service_user="${remote_alpha_egs_hardening_expected_service_user:-egs}"
  remote_alpha_egs_hardening_expected_service_group="${remote_alpha_egs_hardening_expected_service_group:-egs}"
  remote_alpha_egs_hardening_expected_binary_path="${remote_alpha_egs_hardening_expected_binary_path:-/usr/local/lib/execution-substrate/bin/egs}"
  remote_alpha_egs_hardening_expected_config_path="${remote_alpha_egs_hardening_expected_config_path:-/etc/execution-substrate/egs.json}"
  remote_alpha_egs_hardening_expected_healthcheck_env_path="${remote_alpha_egs_hardening_expected_healthcheck_env_path:-/etc/execution-substrate/healthcheck.env}"
  remote_alpha_egs_hardening_expected_user_identity_lock_path="${remote_alpha_egs_hardening_expected_user_identity_lock_path:-/run/execution-substrate-remote-alpha-user-identity.lock}"
  remote_alpha_egs_hardening_expected_service_unit_path="${remote_alpha_egs_hardening_expected_service_unit_path:-/etc/systemd/system/egs.service}"
  remote_alpha_egs_hardening_expected_service_dropin_dir="${remote_alpha_egs_hardening_expected_service_dropin_dir:-/etc/systemd/system/egs.service.d}"
  remote_alpha_egs_hardening_expected_service_dropin_path="${remote_alpha_egs_hardening_expected_service_dropin_path:-/etc/systemd/system/egs.service.d/10-account.conf}"
  remote_alpha_egs_hardening_expected_tls_dir="${remote_alpha_egs_hardening_expected_tls_dir:-/etc/execution-substrate/egs-tls}"
  remote_alpha_egs_hardening_expected_shared_tls_dir="${remote_alpha_egs_hardening_expected_shared_tls_dir:-/etc/execution-substrate/tls}"
  remote_alpha_egs_hardening_expected_ags_config_path="${remote_alpha_egs_hardening_expected_ags_config_path:-/etc/execution-substrate/ags.json}"
  remote_alpha_egs_hardening_expected_es_config_path="${remote_alpha_egs_hardening_expected_es_config_path:-/etc/execution-substrate/es.json}"
  remote_alpha_egs_hardening_expected_bind_address="${remote_alpha_egs_hardening_expected_bind_address:-127.0.0.1}"
  remote_alpha_egs_hardening_expected_port="${remote_alpha_egs_hardening_expected_port:-8443}"
}

remote_alpha_egs_hardening_defaults() {
  remote_alpha_egs_hardening_init_expected_slice_inputs
  REMOTE_ALPHA_SERVICE_NAME="${remote_alpha_egs_hardening_expected_service_name}"
  REMOTE_ALPHA_SERVICE_USER="${remote_alpha_egs_hardening_expected_service_user}"
  REMOTE_ALPHA_SERVICE_GROUP="${remote_alpha_egs_hardening_expected_service_group}"
  REMOTE_ALPHA_BINARY_PATH="${remote_alpha_egs_hardening_expected_binary_path}"
  REMOTE_ALPHA_CONFIG_PATH="${remote_alpha_egs_hardening_expected_config_path}"
  REMOTE_ALPHA_HEALTHCHECK_ENV_PATH="${remote_alpha_egs_hardening_expected_healthcheck_env_path}"
  REMOTE_ALPHA_SERVICE_UNIT_PATH="${remote_alpha_egs_hardening_expected_service_unit_path}"
  REMOTE_ALPHA_SERVICE_DROPIN_DIR="${remote_alpha_egs_hardening_expected_service_dropin_dir}"
  REMOTE_ALPHA_SERVICE_DROPIN_PATH="${remote_alpha_egs_hardening_expected_service_dropin_path}"
  REMOTE_ALPHA_TLS_DIR="${remote_alpha_egs_hardening_expected_tls_dir}"
  REMOTE_ALPHA_TLS_CERT_PATH="${REMOTE_ALPHA_TLS_DIR}/egs-server-cert.pem"
  REMOTE_ALPHA_TLS_KEY_PATH="${REMOTE_ALPHA_TLS_DIR}/egs-server-key.pem"
  REMOTE_ALPHA_TLS_CLIENT_CA_PATH="${REMOTE_ALPHA_TLS_DIR}/runtime-ca.pem"
  REMOTE_ALPHA_AGS_CONFIG_PATH="${remote_alpha_egs_hardening_expected_ags_config_path}"
  REMOTE_ALPHA_ES_CONFIG_PATH="${remote_alpha_egs_hardening_expected_es_config_path}"
  REMOTE_ALPHA_SUMMARY_PATH="${REMOTE_ALPHA_SUMMARY_PATH:-/var/tmp/execution-substrate-remote-alpha/egs-service-hardening-summary.json}"
  REMOTE_ALPHA_SUMMARY_DIR="$(dirname "${REMOTE_ALPHA_SUMMARY_PATH}")"
}

remote_alpha_egs_hardening_reject_slice_override_env() {
  local name=$1
  local expected=$2
  local actual=""

  actual="$(printenv "${name}" 2>/dev/null || true)"
  if [[ -z "${actual}" ]]; then
    return 0
  fi
  if [[ "${actual}" != "${expected}" ]]; then
    printf 'remote alpha EGS hardening does not accept %s: it always uses %q (got %q)\n' "${name}" "${expected}" "${actual}" >&2
    return 1
  fi
  return 0
}

remote_alpha_egs_hardening_require_pinned_slice_inputs() {
  remote_alpha_egs_hardening_init_expected_slice_inputs
  remote_alpha_egs_hardening_reject_slice_override_env "REMOTE_ALPHA_SERVICE_NAME" "${remote_alpha_egs_hardening_expected_service_name}" || return 1
  remote_alpha_egs_hardening_reject_slice_override_env "REMOTE_ALPHA_SERVICE_USER" "${remote_alpha_egs_hardening_expected_service_user}" || return 1
  remote_alpha_egs_hardening_reject_slice_override_env "REMOTE_ALPHA_SERVICE_GROUP" "${remote_alpha_egs_hardening_expected_service_group}" || return 1
  remote_alpha_egs_hardening_reject_slice_override_env "REMOTE_ALPHA_BINARY_PATH" "${remote_alpha_egs_hardening_expected_binary_path}" || return 1
  remote_alpha_egs_hardening_reject_slice_override_env "REMOTE_ALPHA_CONFIG_PATH" "${remote_alpha_egs_hardening_expected_config_path}" || return 1
  remote_alpha_egs_hardening_reject_slice_override_env "REMOTE_ALPHA_HEALTHCHECK_ENV_PATH" "${remote_alpha_egs_hardening_expected_healthcheck_env_path}" || return 1
  remote_alpha_egs_hardening_reject_slice_override_env "REMOTE_ALPHA_SERVICE_UNIT_PATH" "${remote_alpha_egs_hardening_expected_service_unit_path}" || return 1
  remote_alpha_egs_hardening_reject_slice_override_env "REMOTE_ALPHA_SERVICE_DROPIN_DIR" "${remote_alpha_egs_hardening_expected_service_dropin_dir}" || return 1
  remote_alpha_egs_hardening_reject_slice_override_env "REMOTE_ALPHA_SERVICE_DROPIN_PATH" "${remote_alpha_egs_hardening_expected_service_dropin_path}" || return 1
}

remote_alpha_egs_hardening_usage() {
  cat <<'EOF'
Usage:
  sudo scripts/remote_alpha_harden_egs_service.sh

Optional flags:
  --summary-path </path/to/egs-service-hardening-summary.json>
  --help
EOF
}

remote_alpha_egs_hardening_parse_args() {
  REMOTE_ALPHA_EGS_HARDENING_SHOW_HELP="false"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --service-name)
        echo "remote alpha EGS hardening does not accept --service-name: it always uses the value in this repository" >&2
        return 2
        ;;
      --service-user)
        echo "remote alpha EGS hardening does not accept --service-user: it always uses the value in this repository" >&2
        return 2
        ;;
      --service-group)
        echo "remote alpha EGS hardening does not accept --service-group: it always uses the value in this repository" >&2
        return 2
        ;;
      --binary-path)
        echo "remote alpha EGS hardening does not accept --binary-path: it always uses the value in this repository" >&2
        return 2
        ;;
      --config-path)
        echo "remote alpha EGS hardening does not accept --config-path: it always uses the value in this repository" >&2
        return 2
        ;;
      --healthcheck-env-path)
        echo "remote alpha EGS hardening does not accept --healthcheck-env-path: it always uses the value in this repository" >&2
        return 2
        ;;
      --service-unit-path)
        echo "remote alpha EGS hardening does not accept --service-unit-path: it always uses the value in this repository" >&2
        return 2
        ;;
      --service-dropin-dir)
        echo "remote alpha EGS hardening does not accept --service-dropin-dir: it always uses the value in this repository" >&2
        return 2
        ;;
      --service-dropin-path)
        echo "remote alpha EGS hardening does not accept --service-dropin-path: it always uses the value in this repository" >&2
        return 2
        ;;
      --summary-path)
        REMOTE_ALPHA_SUMMARY_PATH="$2"
        REMOTE_ALPHA_SUMMARY_DIR="$(dirname "${REMOTE_ALPHA_SUMMARY_PATH}")"
        shift 2
        ;;
      --help|-h)
        remote_alpha_egs_hardening_usage
        REMOTE_ALPHA_EGS_HARDENING_SHOW_HELP="true"
        return 0
        ;;
      *)
        echo "unknown argument: $1" >&2
        remote_alpha_egs_hardening_usage >&2
        return 2
        ;;
    esac
  done
}

remote_alpha_egs_hardening_require_root() {
  if [[ "$(id -u)" != "0" ]]; then
    echo "remote alpha EGS hardening must run as root; use sudo scripts/remote_alpha_harden_egs_service.sh" >&2
    return 1
  fi
}

remote_alpha_egs_hardening_require_command() {
  local name=$1
  if ! command -v "${name}" >/dev/null 2>&1; then
    echo "${name} is required" >&2
    return 1
  fi
}

remote_alpha_egs_hardening_json_field() {
  local json_path=$1
  local dotted_path=$2

  python3 -I - "${json_path}" "${dotted_path}" <<'PY'
import json
import sys

payload = json.load(open(sys.argv[1], encoding="utf-8"))
value = payload
for part in sys.argv[2].split("."):
    if isinstance(value, dict):
        value = value.get(part)
    else:
        value = None
        break
if value is None:
    sys.exit(f"remote alpha EGS hardening: {sys.argv[1]} has no {sys.argv[2]}")
if isinstance(value, bool):
    print("true" if value else "false")
elif isinstance(value, (dict, list)):
    print(json.dumps(value, sort_keys=True))
else:
    print(value)
PY
}

remote_alpha_egs_hardening_systemctl_state() {
  local mode=$1
  local service_name=$2
  local unit_name="${service_name}"

  if [[ "${unit_name}" != *.service ]]; then
    unit_name="${unit_name}.service"
  fi

  if command -v systemctl >/dev/null 2>&1 && systemctl "${mode}" --quiet "${unit_name}" >/dev/null 2>&1; then
    printf 'true'
  else
    printf 'false'
  fi
}

remote_alpha_egs_hardening_passwordless_sudo_for_ds() {
  local override_value="${REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS:-}"

  if [[ -n "${override_value}" ]]; then
    printf '%s' "${override_value}"
    return 0
  fi

  if [[ "$(id -u)" != "0" ]]; then
    printf 'unknown'
    return 0
  fi
  if ! command -v sudo >/dev/null 2>&1; then
    printf 'unknown'
    return 0
  fi

  if sudo -u ds -H sh -lc 'sudo -n true >/dev/null 2>&1'; then
    printf 'true'
  else
    printf 'false'
  fi
}

remote_alpha_egs_hardening_ds_not_in_docker_group() {
  local groups=""

  if groups="$(id -nG ds 2>/dev/null)"; then
    if printf '%s\n' "${groups}" | tr ' ' '\n' | grep -qx 'docker'; then
      printf 'false'
    else
      printf 'true'
    fi
    return 0
  fi

  printf 'unknown'
}

remote_alpha_egs_hardening_service_account_meta() {
  python3 -I - "${REMOTE_ALPHA_SERVICE_USER}" "${REMOTE_ALPHA_SERVICE_GROUP}" <<'PY'
import json
import subprocess
import sys

user = sys.argv[1]
expected_group = sys.argv[2]

result = {
    "status": "fail",
    "error": "",
    "user": user,
    "uid": "",
    "expected_primary_group": expected_group,
    "primary_group": "",
    "group_names": [],
    "supplementary_groups": [],
    "group_gid": "",
    "group_entry_members": [],
    "primary_group_users": [],
    "group_members": [],
    "unexpected_group_members": [],
    "narrow_dedicated_account": False,
}


def run_id(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["id", *args],
        check=False,
        capture_output=True,
        text=True,
    )


uid_proc = run_id("-u", user)
if uid_proc.returncode != 0:
    result["error"] = f"EGS service user {user} does not exist"
    print(json.dumps(result, sort_keys=True))
    sys.exit(0)
result["uid"] = uid_proc.stdout.strip()

primary_group_proc = run_id("-gn", user)
if primary_group_proc.returncode != 0:
    result["error"] = f"failed to read primary group for EGS service user {user}"
    print(json.dumps(result, sort_keys=True))
    sys.exit(0)
result["primary_group"] = primary_group_proc.stdout.strip()

group_names_proc = run_id("-nG", user)
if group_names_proc.returncode != 0:
    result["error"] = f"failed to read group list for EGS service user {user}"
    print(json.dumps(result, sort_keys=True))
    sys.exit(0)

group_names = []
for item in group_names_proc.stdout.split():
    if item and item not in group_names:
        group_names.append(item)
result["group_names"] = group_names
result["supplementary_groups"] = [group for group in group_names if group != result["primary_group"]]

if result["primary_group"] != expected_group:
    result["error"] = f"existing EGS service user {user} does not use primary group {expected_group}"
    print(json.dumps(result, sort_keys=True))
    sys.exit(0)

if expected_group not in group_names:
    result["error"] = f"existing EGS service user {user} is missing expected group {expected_group} in id -nG output"
    print(json.dumps(result, sort_keys=True))
    sys.exit(0)

if result["supplementary_groups"]:
    joined = ", ".join(result["supplementary_groups"])
    result["error"] = (
        f"existing EGS service user {user} is broader than this slice allows; "
        f"supplementary groups present: {joined}"
    )
    print(json.dumps(result, sort_keys=True))
    sys.exit(0)

group_proc = subprocess.run(
    ["getent", "group", expected_group],
    check=False,
    capture_output=True,
    text=True,
)
if group_proc.returncode != 0:
    result["error"] = f"failed to read EGS service group entry for {expected_group}"
    print(json.dumps(result, sort_keys=True))
    sys.exit(0)

group_line = ""
for raw in group_proc.stdout.splitlines():
    line = raw.strip()
    if line:
        group_line = line
        break

group_fields = group_line.split(":")
if len(group_fields) < 4:
    result["error"] = f"failed to parse EGS service group entry for {expected_group}"
    print(json.dumps(result, sort_keys=True))
    sys.exit(0)

result["group_gid"] = group_fields[2].strip()
group_entry_members = []
for member in group_fields[3].split(","):
    member = member.strip()
    if member and member not in group_entry_members:
        group_entry_members.append(member)
result["group_entry_members"] = group_entry_members

passwd_proc = subprocess.run(
    ["getent", "passwd"],
    check=False,
    capture_output=True,
    text=True,
)
if passwd_proc.returncode != 0:
    result["error"] = f"failed to enumerate passwd entries while checking EGS group {expected_group}"
    print(json.dumps(result, sort_keys=True))
    sys.exit(0)

primary_group_users = []
for raw in passwd_proc.stdout.splitlines():
    line = raw.strip()
    if not line:
        continue
    fields = line.split(":")
    if len(fields) < 4:
        continue
    member_name = fields[0].strip()
    member_gid = fields[3].strip()
    if member_name and member_gid == result["group_gid"] and member_name not in primary_group_users:
        primary_group_users.append(member_name)
result["primary_group_users"] = primary_group_users

group_members = []
for member in primary_group_users + group_entry_members:
    if member and member not in group_members:
        group_members.append(member)
result["group_members"] = group_members
result["unexpected_group_members"] = [member for member in group_members if member != user]

if user not in group_members:
    result["error"] = (
        f"failed to prove EGS service group {expected_group} membership for {user}; "
        "group enumeration did not include the service user"
    )
    print(json.dumps(result, sort_keys=True))
    sys.exit(0)

if result["unexpected_group_members"]:
    joined = ", ".join(result["unexpected_group_members"])
    result["error"] = (
        f"existing EGS service group {expected_group} is broader than this slice allows; "
        f"unexpected group members present: {joined}"
    )
    print(json.dumps(result, sort_keys=True))
    sys.exit(0)

result["narrow_dedicated_account"] = True
result["status"] = "pass"
print(json.dumps(result, sort_keys=True))
PY
}

remote_alpha_egs_hardening_runtime_meta() {
  python3 -I - "${REMOTE_ALPHA_CONFIG_PATH}" "${REMOTE_ALPHA_BINARY_PATH}" <<'PY'
import json
import ssl
import sys
from pathlib import Path

config_path = Path(sys.argv[1])
binary_path = sys.argv[2]

result = {
    "status": "fail",
    "error": "",
    "binary_path": binary_path,
    "config_path": str(config_path),
    "bind_address": "",
    "port": 0,
    "health_url": "",
    "health_probe_url": "",
    "health_probe_resolve": "",
    "tls": {
        "cert_file": "",
        "key_file": "",
        "client_ca_file": "",
    },
    "signer": {
        "material_location": str(config_path),
    },
    "runtime_trust": {
        "material_location": str(config_path),
    },
    "publication": {
        "material_location": str(config_path),
    },
    "local_state_paths": [],
    "log_sink": "journald",
    "dependencies": {
        "ags": False,
        "ars": False,
        "es": False,
    },
}

try:
    payload = json.loads(config_path.read_text(encoding="utf-8"))
except FileNotFoundError:
    result["error"] = "EGS config file does not exist"
    print(json.dumps(result, sort_keys=True))
    sys.exit(0)
except Exception as exc:
    result["error"] = f"read or decode EGS config: {exc}"
    print(json.dumps(result, sort_keys=True))
    sys.exit(0)

http = payload.get("http") or {}
tls = payload.get("tls") or {}
result["bind_address"] = str(http.get("bind_address") or "").strip()
result["port"] = int(http.get("port") or 0)
if result["bind_address"] and result["port"] > 0:
    result["health_url"] = f"https://{result['bind_address']}:{result['port']}/health"

result["tls"]["cert_file"] = str(tls.get("cert_file") or "").strip()
result["tls"]["key_file"] = str(tls.get("key_file") or "").strip()
result["tls"]["client_ca_file"] = str(tls.get("client_ca_file") or "").strip()

probe_host = result["bind_address"]
try:
    cert_info = ssl._ssl._test_decode_cert(result["tls"]["cert_file"])
except Exception:
    cert_info = {}

subject_alt_names = cert_info.get("subjectAltName") or []
dns_names = [value for kind, value in subject_alt_names if kind == "DNS"]
ip_names = [value for kind, value in subject_alt_names if kind == "IP Address"]

if result["bind_address"] in ip_names:
    probe_host = result["bind_address"]
elif dns_names:
    probe_host = dns_names[0]
    if result["bind_address"] and result["port"] > 0 and probe_host != result["bind_address"]:
        result["health_probe_resolve"] = f"{probe_host}:{result['port']}:{result['bind_address']}"
elif ip_names:
    probe_host = ip_names[0]

if probe_host and result["port"] > 0:
    result["health_probe_url"] = f"https://{probe_host}:{result['port']}/health"

required_paths = [
    result["binary_path"],
    result["config_path"],
    result["tls"]["cert_file"],
    result["tls"]["key_file"],
    result["tls"]["client_ca_file"],
]
missing = [value for value in required_paths if not str(value).strip()]
if missing:
    result["error"] = "EGS runtime metadata is missing required file paths"
    print(json.dumps(result, sort_keys=True))
    sys.exit(0)

result["status"] = "pass"
print(json.dumps(result, sort_keys=True))
PY
}

remote_alpha_egs_hardening_assert_runtime_shape() {
  local runtime_meta_path=$1
  local bind_address port cert_file key_file ca_file

  bind_address="$(remote_alpha_egs_hardening_json_field "${runtime_meta_path}" "bind_address" 2>/dev/null || true)"
  port="$(remote_alpha_egs_hardening_json_field "${runtime_meta_path}" "port" 2>/dev/null || true)"
  cert_file="$(remote_alpha_egs_hardening_json_field "${runtime_meta_path}" "tls.cert_file" 2>/dev/null || true)"
  key_file="$(remote_alpha_egs_hardening_json_field "${runtime_meta_path}" "tls.key_file" 2>/dev/null || true)"
  ca_file="$(remote_alpha_egs_hardening_json_field "${runtime_meta_path}" "tls.client_ca_file" 2>/dev/null || true)"

  if [[ "${bind_address}" != "${remote_alpha_egs_hardening_expected_bind_address}" ]]; then
    echo "remote alpha EGS hardening expected bind_address ${remote_alpha_egs_hardening_expected_bind_address}, got ${bind_address}" >&2
    return 1
  fi
  if [[ "${port}" != "${remote_alpha_egs_hardening_expected_port}" ]]; then
    echo "remote alpha EGS hardening expected port ${remote_alpha_egs_hardening_expected_port}, got ${port}" >&2
    return 1
  fi

  case "${cert_file}" in
    "${remote_alpha_egs_hardening_expected_shared_tls_dir}/egs-server-cert.pem"|\
    "${remote_alpha_egs_hardening_expected_tls_dir}/egs-server-cert.pem")
      ;;
    *)
      echo "remote alpha EGS hardening expected egs server cert under ${remote_alpha_egs_hardening_expected_shared_tls_dir} or ${remote_alpha_egs_hardening_expected_tls_dir}, got ${cert_file}" >&2
      return 1
      ;;
  esac
  case "${key_file}" in
    "${remote_alpha_egs_hardening_expected_shared_tls_dir}/egs-server-key.pem"|\
    "${remote_alpha_egs_hardening_expected_tls_dir}/egs-server-key.pem")
      ;;
    *)
      echo "remote alpha EGS hardening expected egs server key under ${remote_alpha_egs_hardening_expected_shared_tls_dir} or ${remote_alpha_egs_hardening_expected_tls_dir}, got ${key_file}" >&2
      return 1
      ;;
  esac
  case "${ca_file}" in
    "${remote_alpha_egs_hardening_expected_shared_tls_dir}/runtime-ca.pem"|\
    "${remote_alpha_egs_hardening_expected_tls_dir}/runtime-ca.pem")
      ;;
    *)
      echo "remote alpha EGS hardening expected egs client CA / runtime root CA under ${remote_alpha_egs_hardening_expected_shared_tls_dir} or ${remote_alpha_egs_hardening_expected_tls_dir}, got ${ca_file}" >&2
      return 1
      ;;
  esac
}

remote_alpha_egs_hardening_ags_runtime_meta() {
  python3 -I - "${REMOTE_ALPHA_AGS_CONFIG_PATH}" <<'PY'
import json
import sys
from pathlib import Path

config_path = Path(sys.argv[1])
result = {
    "status": "fail",
    "error": "",
    "config_path": str(config_path),
    "health_url": "",
    "publish_url": "",
}

try:
    payload = json.loads(config_path.read_text(encoding="utf-8"))
except FileNotFoundError:
    result["error"] = "AGS config file does not exist"
    print(json.dumps(result, sort_keys=True))
    sys.exit(0)
except Exception as exc:
    result["error"] = f"read or decode AGS config: {exc}"
    print(json.dumps(result, sort_keys=True))
    sys.exit(0)

http = payload.get("http") or {}
bind_address = str(http.get("bind_address") or "").strip()
port = int(http.get("port") or 0)
if bind_address and port > 0:
    result["health_url"] = f"https://{bind_address}:{port}/health"
    result["publish_url"] = f"https://{bind_address}:{port}/v1/artifacts:publish"

if not result["health_url"] or not result["publish_url"]:
    result["error"] = "AGS runtime metadata is missing health or publish URL inputs"
    print(json.dumps(result, sort_keys=True))
    sys.exit(0)

result["status"] = "pass"
print(json.dumps(result, sort_keys=True))
PY
}

remote_alpha_egs_hardening_es_runtime_meta() {
  python3 -I - "${REMOTE_ALPHA_ES_CONFIG_PATH}" <<'PY'
import json
import sys
from pathlib import Path

config_path = Path(sys.argv[1])
result = {
    "status": "fail",
    "error": "",
    "config_path": str(config_path),
    "health_url": "",
    "contract_url": "",
}

try:
    payload = json.loads(config_path.read_text(encoding="utf-8"))
except FileNotFoundError:
    result["error"] = "ES config file does not exist"
    print(json.dumps(result, sort_keys=True))
    sys.exit(0)
except Exception as exc:
    result["error"] = f"read or decode ES config: {exc}"
    print(json.dumps(result, sort_keys=True))
    sys.exit(0)

http = payload.get("http") or {}
bind_address = str(http.get("bind_address") or "").strip()
port = int(http.get("port") or 0)
if bind_address and port > 0:
    base_url = f"https://{bind_address}:{port}"
    result["health_url"] = base_url + "/health"
    result["contract_url"] = base_url + "/v1/executions:contract"

if not result["health_url"] or not result["contract_url"]:
    result["error"] = "ES runtime metadata is missing health or contract URL inputs"
    print(json.dumps(result, sort_keys=True))
    sys.exit(0)

result["status"] = "pass"
print(json.dumps(result, sort_keys=True))
PY
}

remote_alpha_egs_hardening_health_env_meta() {
  python3 -I - "${REMOTE_ALPHA_HEALTHCHECK_ENV_PATH}" <<'PY'
import json
import pathlib
import sys

env_path = pathlib.Path(sys.argv[1])
result = {
    "status": "fail",
    "error": "",
    "ca_cert": "",
    "operator_cert": "",
    "operator_key": "",
}

try:
    lines = env_path.read_text(encoding="utf-8").splitlines()
except FileNotFoundError:
    result["error"] = "healthcheck env file does not exist"
    print(json.dumps(result, sort_keys=True))
    sys.exit(0)
except Exception as exc:
    result["error"] = f"read healthcheck env: {exc}"
    print(json.dumps(result, sort_keys=True))
    sys.exit(0)

values = {}
for raw in lines:
    line = raw.strip()
    if not line or line.startswith("#") or "=" not in line:
        continue
    key, value = line.split("=", 1)
    values[key.strip()] = value.strip()

result["ca_cert"] = values.get("CA_CERT", "")
result["operator_cert"] = values.get("OPERATOR_CERT", "")
result["operator_key"] = values.get("OPERATOR_KEY", "")

if not result["ca_cert"] or not result["operator_cert"] or not result["operator_key"]:
    result["error"] = "healthcheck env is missing CA_CERT, OPERATOR_CERT, or OPERATOR_KEY"
    print(json.dumps(result, sort_keys=True))
    sys.exit(0)

result["status"] = "pass"
print(json.dumps(result, sort_keys=True))
PY
}

remote_alpha_egs_hardening_verify_file_exists() {
  local label=$1
  local path=$2

  if [[ ! -e "${path}" ]]; then
    echo "${label} does not exist: ${path}" >&2
    return 1
  fi
}

remote_alpha_egs_hardening_verify_runtime_paths() {
  local runtime_meta_path=$1
  local health_env_meta_path=$2
  local ags_runtime_meta_path=$3
  local es_runtime_meta_path=$4
  local paths=()
  local value=""

  for field in \
    "binary_path" \
    "config_path" \
    "tls.cert_file" \
    "tls.key_file" \
    "tls.client_ca_file"; do
    value="$(remote_alpha_egs_hardening_json_field "${runtime_meta_path}" "${field}")" || return 1
    [[ -n "${value}" ]] || continue
    paths+=("${field}:${value}")
  done

  value="$(remote_alpha_egs_hardening_json_field "${ags_runtime_meta_path}" "config_path")" || return 1
  if [[ -n "${value}" ]]; then
    paths+=("ags.config_path:${value}")
  fi
  value="$(remote_alpha_egs_hardening_json_field "${es_runtime_meta_path}" "config_path")" || return 1
  if [[ -n "${value}" ]]; then
    paths+=("es.config_path:${value}")
  fi

  for field in "ca_cert" "operator_cert" "operator_key"; do
    value="$(remote_alpha_egs_hardening_json_field "${health_env_meta_path}" "${field}")" || return 1
    [[ -n "${value}" ]] || continue
    paths+=("${field}:${value}")
  done

  local entry=""
  local label=""
  local path=""
  for entry in "${paths[@]}"; do
    label="${entry%%:*}"
    path="${entry#*:}"
    remote_alpha_egs_hardening_verify_file_exists "${label}" "${path}" || return 1
  done
}

remote_alpha_egs_hardening_assert_unit_execstart() {
  local exec_start=""

  if ! exec_start="$(systemctl show "${REMOTE_ALPHA_SERVICE_NAME}.service" -p ExecStart 2>/dev/null)" || [[ -z "${exec_start}" ]]; then
    echo "failed to read ExecStart for ${REMOTE_ALPHA_SERVICE_NAME}.service" >&2
    return 1
  fi
  if [[ "${exec_start}" != *"${REMOTE_ALPHA_BINARY_PATH}"* ]]; then
    echo "egs.service ExecStart does not contain expected binary path ${REMOTE_ALPHA_BINARY_PATH}" >&2
    return 1
  fi
  if [[ "${exec_start}" != *"${REMOTE_ALPHA_CONFIG_PATH}"* ]]; then
    echo "egs.service ExecStart does not contain expected config path ${REMOTE_ALPHA_CONFIG_PATH}" >&2
    return 1
  fi
}

remote_alpha_egs_hardening_ensure_group() {
  if getent group "${REMOTE_ALPHA_SERVICE_GROUP}" >/dev/null 2>&1; then
    return 0
  fi
  groupadd --system "${REMOTE_ALPHA_SERVICE_GROUP}"
}

remote_alpha_egs_hardening_ensure_user() {
  if id -u "${REMOTE_ALPHA_SERVICE_USER}" >/dev/null 2>&1; then
    local account_meta_path=""
    local account_status=""
    local account_error=""

    account_meta_path="$(mktemp)" || return 1
    remote_alpha_egs_hardening_service_account_meta >"${account_meta_path}"
    account_status="$(remote_alpha_egs_hardening_json_field "${account_meta_path}" "status" 2>/dev/null || true)"
    if [[ "${account_status}" != "pass" ]]; then
      account_error="$(remote_alpha_egs_hardening_json_field "${account_meta_path}" "error" 2>/dev/null || true)"
      rm -f -- "${account_meta_path}"
      if [[ -z "${account_error}" ]]; then
        account_error="existing EGS service user ${REMOTE_ALPHA_SERVICE_USER} is not acceptably narrow for this slice"
      fi
      echo "${account_error}" >&2
      return 1
    fi
    rm -f -- "${account_meta_path}"
    return 0
  fi

  local nologin_path=""
  nologin_path="$(command -v nologin 2>/dev/null || true)"
  if [[ -z "${nologin_path}" ]]; then
    nologin_path="/usr/sbin/nologin"
  fi

  useradd \
    --system \
    --gid "${REMOTE_ALPHA_SERVICE_GROUP}" \
    --home-dir /nonexistent \
    --no-create-home \
    --shell "${nologin_path}" \
    "${REMOTE_ALPHA_SERVICE_USER}"
}

remote_alpha_egs_hardening_prepare_tls_material() {
  local runtime_meta_path=$1
  local cert_source key_source ca_source

  cert_source="$(remote_alpha_egs_hardening_json_field "${runtime_meta_path}" "tls.cert_file")" || return 1
  key_source="$(remote_alpha_egs_hardening_json_field "${runtime_meta_path}" "tls.key_file")" || return 1
  ca_source="$(remote_alpha_egs_hardening_json_field "${runtime_meta_path}" "tls.client_ca_file")" || return 1

  # The folder gets its group and mode before any file goes into it.
  mkdir -p -- "${REMOTE_ALPHA_TLS_DIR}" || return 1
  chown root:"${REMOTE_ALPHA_SERVICE_GROUP}" "${REMOTE_ALPHA_TLS_DIR}" || return 1
  chmod 0710 "${REMOTE_ALPHA_TLS_DIR}" || return 1

  # On a later run each source is the destination itself: it is then written
  # again with the same content.
  remote_alpha_write_service_file "${REMOTE_ALPHA_TLS_CERT_PATH}" "${REMOTE_ALPHA_SERVICE_GROUP}" <"${cert_source}" || return 1
  remote_alpha_write_service_file "${REMOTE_ALPHA_TLS_KEY_PATH}" "${REMOTE_ALPHA_SERVICE_GROUP}" <"${key_source}" || return 1
  remote_alpha_write_service_file "${REMOTE_ALPHA_TLS_CLIENT_CA_PATH}" "${REMOTE_ALPHA_SERVICE_GROUP}" <"${ca_source}" || return 1
}

remote_alpha_egs_hardening_rewrite_config() {
  local rendered

  # The whole new config comes first, so a render that fails changes nothing.
  rendered="$(python3 -I - "${REMOTE_ALPHA_CONFIG_PATH}" "${REMOTE_ALPHA_TLS_CERT_PATH}" "${REMOTE_ALPHA_TLS_KEY_PATH}" "${REMOTE_ALPHA_TLS_CLIENT_CA_PATH}" <<'PY'
import json
import sys

config_path = sys.argv[1]
cert_path = sys.argv[2]
key_path = sys.argv[3]
ca_path = sys.argv[4]

with open(config_path, encoding="utf-8") as f:
    payload = json.load(f)

payload.setdefault("tls", {})
payload["tls"]["cert_file"] = cert_path
payload["tls"]["key_file"] = key_path
payload["tls"]["client_ca_file"] = ca_path

print(json.dumps(payload, indent=2, sort_keys=True))
PY
)" || return 1

  remote_alpha_write_service_file "${REMOTE_ALPHA_CONFIG_PATH}" "${REMOTE_ALPHA_SERVICE_GROUP}" <<<"${rendered}" || return 1
}

remote_alpha_egs_hardening_dropin_content() {
  cat <<EOF
[Service]
User=${REMOTE_ALPHA_SERVICE_USER}
Group=${REMOTE_ALPHA_SERVICE_GROUP}
UMask=0027
EOF
}

# See unit_file_problem below.
remote_alpha_egs_hardening_refuse_foreign_unit_files() {
  local unit="${REMOTE_ALPHA_SERVICE_NAME}.service" shown="" searched=""

  if ! shown="$(systemctl show "${unit}" -p Names -p FragmentPath -p DropInPaths)" ||
    ! searched="$(systemctl show -p UnitPath --value)"; then
    echo "cannot ask systemd for the files of ${unit}; ${unit} was not restarted" >&2
    return 1
  fi
  python3 -I - "${unit}" "${shown}" "${searched}" "${REMOTE_ALPHA_SERVICE_DROPIN_DIR}" <<'REMOTE_ALPHA_UNIT_FILES_PY'
import errno
import os
import re
import shlex
import stat as statmod
import sys


def shell_word(path):
    # Nothing in a file's name reaches the terminal as it is.
    if path.isprintable():
        return shlex.quote(path)
    return "$'" + "".join(chr(byte) if 32 <= byte < 127 and byte not in b"\\'" else f"\\x{byte:02x}" for byte in os.fsencode(path)) + "'"


def foreign_on_the_way(path):
    """The first folder, link or file from / to path that another account than
    root can change, or "", and the last link before it, or "". Nothing at path
    is right too."""
    names = [name for name in path.split("/") if name]
    at, sticky, link, links = "/", "", "", 0
    while True:
        try:
            info = os.lstat(at)
        except (FileNotFoundError, NotADirectoryError):
            return sticky, link
        kind = statmod.S_IFMT(info.st_mode)
        # A link has no mode of its own, and /dev/null stands for no file.
        writable = info.st_mode & 0o022 and kind not in (statmod.S_IFLNK, statmod.S_IFCHR)
        # What root has in a sticky folder is safe there, a new name is not.
        sticky = at if writable and info.st_mode & statmod.S_ISVTX and names else ""
        # Root in production; the test user in tests.
        if info.st_uid not in (0, os.geteuid()) or writable and not sticky:
            return at, link
        if kind == statmod.S_IFLNK:
            link = at
            links += 1
            if links > 40:
                raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), path)
            target = os.readlink(at)
            names = [name for name in target.split("/") if name] + names
            at = "/" if target.startswith("/") else os.path.dirname(at)
            continue
        if not names:
            return "", link
        # No link is left in at, so a ".." leads to the folder above it.
        at = os.path.normpath(os.path.join(at, names.pop(0)))


def foreign_dropin(folder):
    """The folder of drop-ins, or the first entry in it, that is a link or that
    another account than root can change, or ""."""
    def foreign(path):
        info = os.lstat(path)
        return statmod.S_ISLNK(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022

    try:
        if foreign(folder):
            return folder
        entries = sorted(os.listdir(folder))
    except (FileNotFoundError, NotADirectoryError):
        return ""
    return next((path for path in (os.path.join(folder, name) for name in entries) if foreign(path)), "")


def unit_names(names, searched):
    """The names of the unit, with those that it gets at systemd's next reload,
    and a@.service for a@b.service, whose files it takes too. A link from one
    unit's name to another gives both names to one unit."""
    links = set()
    for folder in searched:
        try:
            entries = os.listdir(folder)
        except (FileNotFoundError, NotADirectoryError):
            continue
        for entry in entries:
            path = os.path.join(folder, entry)
            if os.path.islink(path):
                links.add((entry, os.path.basename(os.path.normpath(os.readlink(path)))))
    names = list(names)
    instances = {".service", *(name.partition("@")[2] for name in names if "@" in name)}
    for name in names:
        start, sign, _ = name.partition("@")
        others = {f"{start}@{instance}" for instance in instances if sign}.union(*(pair for pair in links if name in pair))
        names += sorted(other for other in others.difference(names) if other.endswith(".service"))
    return names


def link_over_another_name(unit, searched):
    """The unit's file when it is a link that does not keep the unit's name on
    the way to its end, or "". An instance can have the template's file."""
    start, sign, _ = unit.partition("@")
    own = (unit, f"{start}@.service") if sign else (unit,)
    first = path = next((path for name in own for path in (f"{folder}/{name}" for folder in searched) if os.path.lexists(path)), "")
    for _ in range(41):
        if not os.path.islink(path):
            return ""
        folder, name = os.path.split(os.readlink(path))
        if name not in own:
            return first
        path = os.path.join(os.path.realpath(os.path.join(os.path.dirname(path), folder)), name)
    raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), first)


def more_than_wanted_by(path):
    """The first line below [Install] in a unit file or a drop-in that is not
    WantedBy= with names of targets only, or ""."""
    try:
        with open(path, "rb") as file:
            # systemd ends a line at each of these.
            lines = re.split(rb"[\n\r\0]", file.read())
    except (FileNotFoundError, NotADirectoryError):
        return ""
    install = False
    for line in lines:
        line = line.strip(b" \t")
        if not install:
            # systemd drops a byte order mark, and joins a line that ends in a
            # backslash with the next one, which can be empty.
            install = line.strip(b" \t\\\xef\xbb\xbf") == b"[Install]"
        elif re.fullmatch(rb"\[[\w .-]+\]", line):
            install = line == b"[Install]"
        elif line and line[:1] not in (b"#", b";"):
            setting, _, targets = line.partition(b"=")
            if setting.strip() != b"WantedBy" or not all(re.fullmatch(rb"[\w:.@%-]+\.target", target) for target in targets.split()):
                return os.fsdecode(line)
    return ""


def foreign_unit_file(unit, shown, searched, own_folder, or_remove_it, enables):
    says = dict(line.split("=", 1) for line in shown.split("\n") if "=" in line)
    # systemctl shows a list as words of a shell.
    names, dropins, searched = shlex.split(says.get("Names", "")), shlex.split(says.get("DropInPaths", "")), shlex.split(searched)
    if not names or not searched or "FragmentPath" not in says:
        return f"systemd does not say which files {unit} is made of"
    # This comes first, because the advice for anything else on the way to the
    # file would change the link, and systemctl disable needs it as it was.
    link = link_over_another_name(unit, searched) if enables else ""
    if link:
        return (
            f"{shell_word(link)} is a link that does not keep the name {unit} on the way to its file, so systemctl enable can enable another "
            f"unit instead, and can have done so before; read the file that it leads to, run systemctl disable {unit} while the link is "
            "there, then put the file itself in its place, and run this tool again"
        )
    names = unit_names(names, searched)
    # systemd loads a file that is new there with its next reload.
    files = [says["FragmentPath"], *(f"{folder}/{name}" for folder in searched for name in names)]
    # A drop-in for a-.service is one for a-b.service too, and one in service.d
    # for every service; a-b@c.service also has those for a-@c.service.
    for name in list(names):
        start, sign, instance = name.partition("@")
        beginnings = [start[: at + 1] for at, letter in enumerate(start) if letter == "-"]
        names += [f"{beginning}.service" for beginning in beginnings]
        names += [f"{beginning}@{instance}" for beginning in beginnings if sign]
    names.append("service")
    folders = [own_folder, *map(os.path.dirname, dropins), *(f"{folder}/{name}.d" for folder in searched for name in names)]
    # Each entry in these is another unit, which systemd starts with this one.
    starts = [f"{folder}/{name}.{kind}" for folder in searched for name in names for kind in ("wants", "requires", "upholds")]
    for path in dict.fromkeys((*files, *map(os.path.dirname, folders), *starts)):
        found, link = foreign_on_the_way(path)
        if not found:
            continue
        why = f"{shell_word(found)} belongs to another account than root, or can be written by others, and systemd "
        if statmod.S_ISREG(os.lstat(found).st_mode):
            return (
                f"{why}runs what it says as root; read it, then replace it with a new file of root's that says only what you "
                "want, and run this tool again"
            )
        why += f"looks there for what {unit} runs"
        # Behind a link can be a folder that is not root's to take, such as a
        # home, but not when it is above or below one of systemd's own folders.
        if link and not any(os.path.commonpath((folder, found)) in (folder, found) for folder in searched):
            return (
                f"{why}, because the link {shell_word(link)} leads there; read what it leads to, then replace the link with a new "
                "file or folder of root's that has only what you want, and run this tool again"
            )
        return f"{why}; look for what root did not put there, then make it root's, so that only root can write it, and run this tool again"
    for folder in dict.fromkeys(folders):
        found = foreign_dropin(folder)
        if not found:
            continue
        why = f"{shell_word(found)} is a link, belongs to another account than root, or can be written by others, and systemd runs what "
        if found == folder:
            return f"{why}the files in it say as root; read them, then make it a folder of root's that only root can write, and run this tool again"
        return f"{why}it says as root; read it, then replace it with a new file of root's that says only what you want{or_remove_it}, and run this tool again"
    if enables:
        entries = [os.path.join(folder, name) for folder in folders if os.path.isdir(folder) for name in sorted(os.listdir(folder))]
        for path in dict.fromkeys((*files, *(entry for entry in entries if entry.endswith(".conf")))):
            line = more_than_wanted_by(path)
            if line:
                return (
                    f"{shell_word(path)} says {shell_word(line)} below [Install], and this tool enables {unit} only when nothing but "
                    "WantedBy= with targets is there; take that line out, and run this tool again"
                )
    return ""


def unit_file_problem(unit, shown, searched, own_folder, or_remove_it="", enables=False):
    """What is wrong with the files that make up the unit, or "".

    systemd runs as root what the unit file and the drop-ins say, and looks for
    them in several folders. While these files and folders, and what is above
    them, are root's alone, nobody else can change them later in the run.

    shown is what systemctl show prints for Names, FragmentPath and DropInPaths
    of the unit, and searched for the UnitPath of systemd itself. own_folder is
    where the tool writes its drop-in.

    enables says that the tool enables the unit. systemctl enable does what the
    unit's files say below [Install]. Alias= gives the unit another name there,
    for which systemd takes files too, and RequiredBy= makes another unit need
    it. A start with a target changes nothing in what the tool has looked at.
    When a link leads to the unit file over another name, systemctl enable can
    enable the unit of that name instead."""
    try:
        return foreign_unit_file(unit, shown, searched, own_folder, or_remove_it, enables)
    except OSError as exc:
        return f"cannot look at {shell_word(exc.filename)}: {exc.strerror}"
    except ValueError as exc:
        return f"cannot read what systemd says about {unit}: {exc}"


problem = unit_file_problem(*sys.argv[1:], or_remove_it=", or remove it", enables=True)
if problem:
    print(f"{problem}; {sys.argv[1]} was not restarted", file=sys.stderr)
    sys.exit(1)
REMOTE_ALPHA_UNIT_FILES_PY
}

# A second unit for the same service has nothing of what this tool sets, and at
# the next boot it can be the one that gets the port.
remote_alpha_egs_hardening_refuse_second_unit() {
  python3 -I - "${REMOTE_ALPHA_SERVICE_NAME}.service" "${REMOTE_ALPHA_BINARY_PATH}" "${REMOTE_ALPHA_CONFIG_PATH}" <<'REMOTE_ALPHA_SECOND_UNIT_PY'
import re
import shlex
import subprocess
import sys

unit, *same = sys.argv[1:]


def show(name, *settings):
    asked = [word for setting in settings for word in ("-p", setting)]
    shown = subprocess.run(["systemctl", "show", *asked, "--value", "--", name], stdout=subprocess.PIPE, encoding="utf-8", errors="replace")
    if shown.returncode:
        sys.exit(f"cannot ask systemd about {shlex.quote(name)}; {unit} was not restarted")
    return shown.stdout


# The host starts the target, and with it the unit, which this tool enables.
# Then come all that a unit here asks for, triggers, or starts when it ends.
names = ["default.target", unit]
for name in names:
    # Whole words, because a longer path is another program or another file.
    if name != unit and {*same}.issubset(re.split(r"[^\w./-]+", show(name, "ExecStart"))):
        name = shlex.quote(name)
        sys.exit(
            f"{name} starts with the host too, and runs the same program with the same config file as {unit}, but without what this tool "
            f"sets; run systemctl disable --now {name}, and run this tool again; {unit} was not restarted"
        )
    # systemctl shows a list as words of a shell.
    asks = shlex.split(show(name, "Requires", "Requisite", "Wants", "BindsTo", "Upholds", "Triggers", "OnSuccess", "OnFailure"))
    names += dict.fromkeys(other for other in asks if other not in names)
REMOTE_ALPHA_SECOND_UNIT_PY
}

# What systemd shows now holds for this start of the host. This looks at what
# the next start makes of the services, and fails when that is something else.
remote_alpha_egs_hardening_check_next_start() {
  python3 -I - "${REMOTE_ALPHA_SERVICE_NAME}" "${REMOTE_ALPHA_BINARY_PATH}" "${REMOTE_ALPHA_CONFIG_PATH}" ags ars es <<'REMOTE_ALPHA_NEXT_START_PY'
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
REMOTE_ALPHA_NEXT_START_PY
}

# systemd takes the service's account from this file, so the file gets its name
# only when it is whole and on disk. It holds no secret, and every account may
# read it.
remote_alpha_egs_hardening_write_dropin() {
  local dropin_group="root" dropin=""

  dropin="$(remote_alpha_egs_hardening_dropin_content)" || return 1
  install -d -m 0755 "${REMOTE_ALPHA_SERVICE_DROPIN_DIR}" || return 1
  remote_alpha_write_service_file "${REMOTE_ALPHA_SERVICE_DROPIN_PATH}" "${dropin_group}" <<<"${dropin}" || return 1
  chmod 0644 "${REMOTE_ALPHA_SERVICE_DROPIN_PATH}" || return 1
}

# systemd can take a setting from another file too, so this compares what it
# would use for the service with the drop-in's line of each named setting.
remote_alpha_egs_hardening_dropin_gives() {
  local shown="" name="" setting=""

  shown="$(systemctl show "${REMOTE_ALPHA_SERVICE_NAME}.service" -p User -p Group -p UMask)" || return 1
  for name in "$@"; do
    setting="$(grep "^${name}=" "${REMOTE_ALPHA_SERVICE_DROPIN_PATH}")" || return 1
    grep -Fqx -- "${setting}" <<<"${shown}" || return 1
  done
}

# What the drop-in file has now. Only the file that write_dropin wrote passes,
# whole, with nothing added, and with its owner and mode. The AGS, ARS and EGS
# hardening carry the same program; TestRemoteAlphaHardeningProgramCopiesMatch
# keeps the three identical.
remote_alpha_egs_hardening_dropin_meta() {
  python3 -I - "${REMOTE_ALPHA_SERVICE_DROPIN_PATH}" "$(remote_alpha_egs_hardening_dropin_content)" \
    "$(stat -c '%U:%G %a' "${REMOTE_ALPHA_SERVICE_DROPIN_PATH}" 2>/dev/null || true)" <<'PY'
import json
import pathlib
import sys

path, written, stat_output = sys.argv[1:]
owner, _, mode = stat_output.partition(" ")
mode = mode.zfill(4) if mode else ""
try:
    content = pathlib.Path(path).read_bytes()
except OSError:
    content = b""
settings = dict(
    line.split("=", 1)
    for line in content.decode("utf-8", errors="replace").splitlines()
    if "=" in line
)
print(json.dumps({
    "path": path,
    "owner": owner,
    "mode": mode,
    "user": settings.get("User", ""),
    "group": settings.get("Group", ""),
    "umask": settings.get("UMask", ""),
    "status": "pass" if (content, owner, mode) == (f"{written}\n".encode(), "root:root", "0644") else "fail",
}, sort_keys=True))
PY
}

# The account of the service's main process, as user:group. The unit says only
# which account systemd would use.
remote_alpha_egs_hardening_process_account() {
  local pid=""

  pid="$(systemctl show "${REMOTE_ALPHA_SERVICE_NAME}.service" -p MainPID --value)" || return 1
  stat -c '%U:%G' "/proc/${pid:-0}" 2>/dev/null
}

remote_alpha_egs_hardening_service_meta() {
  local service_name=$1
  local unit_name="${service_name}"
  local shown=""
  if [[ "${unit_name}" != *.service ]]; then
    unit_name="${unit_name}.service"
  fi

  # A read that fails gives no account, so that it never looks like a service
  # that runs as root by default.
  shown="$(systemctl show "${unit_name}" -p User -p Group -p ExecStart -p FragmentPath -p ActiveState -p SubState 2>/dev/null)" || shown=""

  python3 -I - "${service_name}" \
    "${shown}" \
    "$(remote_alpha_egs_hardening_systemctl_state is-enabled "${unit_name}")" <<'PY'
import json
import sys

service_name = sys.argv[1]
show_output = sys.argv[2]
enabled = sys.argv[3].strip() == "true"

values = {
    "service": service_name,
    "user": "",
    "group": "",
    "exec_start": "",
    "fragment_path": "",
    "active": False,
    "enabled": enabled,
    "sub_state": "",
    "effective_user": "",
    "effective_group": "",
}

for raw in show_output.splitlines():
    if "=" not in raw:
        continue
    key, value = raw.split("=", 1)
    key = key.strip()
    value = value.strip()
    if key == "User":
        values["user"] = value
        values["effective_user"] = value or "root(default)"
    elif key == "Group":
        values["group"] = value
        values["effective_group"] = value or "root(default)"
    elif key == "ExecStart":
        values["exec_start"] = value
    elif key == "FragmentPath":
        values["fragment_path"] = value
    elif key == "ActiveState":
        values["active"] = value == "active"
    elif key == "SubState":
        values["sub_state"] = value

print(json.dumps(values, sort_keys=True))
PY
}

remote_alpha_egs_hardening_health_probe_meta() {
  local url=$1
  local resolve=$2
  local health_env_meta_path=$3
  local response_path=$4
  local error_path=$5
  local dependency_field=$6
  local ca_cert operator_cert operator_key
  local -a curl_args=()

  ca_cert="$(remote_alpha_egs_hardening_json_field "${health_env_meta_path}" "ca_cert")"
  operator_cert="$(remote_alpha_egs_hardening_json_field "${health_env_meta_path}" "operator_cert")"
  operator_key="$(remote_alpha_egs_hardening_json_field "${health_env_meta_path}" "operator_key")"

  if [[ -n "${resolve}" ]]; then
    curl_args+=(--resolve "${resolve}")
  fi

  if [[ ${#curl_args[@]} -gt 0 ]]; then
    if ! curl --fail-with-body --silent --show-error --connect-timeout 5 --max-time 20 \
      --cacert "${ca_cert}" \
      --cert "${operator_cert}" \
      --key "${operator_key}" \
      --write-out $'\n%{http_code}' \
      "${curl_args[@]}" \
      "${url}" >"${response_path}" 2>"${error_path}"; then
      python3 -I - "${url}" "${response_path}" "${error_path}" <<'PY'
import json
import pathlib
import sys

response = pathlib.Path(sys.argv[2])
raw = response.read_bytes() if response.exists() else b""
_, _, code_bytes = raw.rpartition(b"\n")
try:
    code = code_bytes.strip().decode("ascii")
except UnicodeDecodeError:
    code = ""
if len(code) != 3 or not code.isdigit() or code == "000" or code == "200":
    code = ""
error = f"HTTP {code}" if code else pathlib.Path(sys.argv[3]).read_text(encoding="utf-8", errors="replace").strip()
print(json.dumps({
    "status": "fail",
    "url": sys.argv[1],
    "error": error,
}, sort_keys=True))
PY
      return 1
    fi
  elif ! curl --fail-with-body --silent --show-error --connect-timeout 5 --max-time 20 \
    --cacert "${ca_cert}" \
    --cert "${operator_cert}" \
    --key "${operator_key}" \
    --write-out $'\n%{http_code}' \
    "${url}" >"${response_path}" 2>"${error_path}"; then
    python3 -I - "${url}" "${response_path}" "${error_path}" <<'PY'
import json
import pathlib
import sys

response = pathlib.Path(sys.argv[2])
raw = response.read_bytes() if response.exists() else b""
_, _, code_bytes = raw.rpartition(b"\n")
try:
    code = code_bytes.strip().decode("ascii")
except UnicodeDecodeError:
    code = ""
if len(code) != 3 or not code.isdigit() or code == "000" or code == "200":
    code = ""
error = f"HTTP {code}" if code else pathlib.Path(sys.argv[3]).read_text(encoding="utf-8", errors="replace").strip()
print(json.dumps({
    "status": "fail",
    "url": sys.argv[1],
    "error": error,
}, sort_keys=True))
PY
    return 1
  fi

  python3 -I - "${url}" "${response_path}" "${dependency_field}" <<'PY' || return 1
import json
import pathlib
import sys


# The summary takes only text from an answer, so that no answer can break it.
def text(value):
    return value if isinstance(value, str) else ""


raw = pathlib.Path(sys.argv[2]).read_bytes()
body_bytes, _, code_bytes = raw.rpartition(b"\n")
try:
    code = code_bytes.strip().decode("ascii")
except UnicodeDecodeError:
    code = ""
if len(code) != 3 or not code.isdigit() or code == "000":
    code = ""
if code != "200":
    print(json.dumps({
        "status": "fail",
        "url": sys.argv[1],
        "error": f"HTTP {code or 'status missing'}",
    }, sort_keys=True))
    raise SystemExit(1)
try:
    body = body_bytes.decode("utf-8")
except UnicodeDecodeError:
    print(json.dumps({
        "status": "fail",
        "url": sys.argv[1],
        "error": "HTTP 200 answer is not valid UTF-8",
    }, sort_keys=True))
    raise SystemExit(1)
try:
    payload = json.loads(body)
except (ValueError, RecursionError):
    payload = None
if not isinstance(payload, dict):
    payload = {}
dependencies = payload.get("additional_properties")
dependencies = dependencies.get("dependencies") if isinstance(dependencies, dict) else None
if not isinstance(dependencies, dict):
    dependencies = {}
dependency_field = sys.argv[3].strip()
result = {
    "status": "pass" if payload.get("ready") is True and payload.get("status") == "healthy" else "fail",
    "url": sys.argv[1],
    "ready": payload.get("ready") is True,
    "service": text(payload.get("service")),
}
if dependency_field:
    result[f"dependency_{dependency_field}"] = text(dependencies.get(dependency_field))
print(json.dumps(result, sort_keys=True))
PY
  return 0
}

remote_alpha_egs_hardening_write_publish_request() {
  local request_path=$1

  python3 -I - "${request_path}" <<'PY'
import base64
import hashlib
import json
import pathlib
import sys

payload = b'#!/bin/sh\necho remote-alpha-egs-posture-publish-probe-host-local\n'
build_log = b'remote-alpha-egs-posture-publish-probe-host-local\n'

intent = {
    "kind": "remote-alpha-egs-posture-publish-probe-host-local",
    "entrypoint": "./entrypoint",
    "args": [],
    "scope": "remote-host-local-operator",
}
derivation = {
    "kind": "static-script",
    "platform": "docker",
    "constraints_profile": "bounded-default",
}

def labeled_digest_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()

def labeled_digest_json(value) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return labeled_digest_bytes(encoded)

request = {
    "artifact_payload_b64": base64.b64encode(payload).decode("ascii"),
    "artifact": {
        "artifact_type": "static-script",
        "intent_digest": labeled_digest_json(intent),
    },
    "publication": {
        "policy_decisions": [{"rule": "allow", "result": "applied"}],
        "build_log_digest": labeled_digest_bytes(build_log),
    },
    "admission": {
        "runtime": {
            "environment_variables": [],
            "required_capabilities": [],
        },
        "access": {
            "network_access": False,
        },
        "derivation": {
            "derivation_spec_digest": labeled_digest_json(derivation),
            "output_id": "runtime",
        },
        "workload": {
            "target_platform": "docker",
        },
    },
}

pathlib.Path(sys.argv[1]).write_text(json.dumps(request, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
}

remote_alpha_egs_hardening_publish_probe_meta() {
  local ags_runtime_meta_path=$1
  local health_env_meta_path=$2
  local response_path=$3
  local error_path=$4
  local request_path=$5
  local url ca_cert operator_cert operator_key

  url="$(remote_alpha_egs_hardening_json_field "${ags_runtime_meta_path}" "publish_url")"
  ca_cert="$(remote_alpha_egs_hardening_json_field "${health_env_meta_path}" "ca_cert")"
  operator_cert="$(remote_alpha_egs_hardening_json_field "${health_env_meta_path}" "operator_cert")"
  operator_key="$(remote_alpha_egs_hardening_json_field "${health_env_meta_path}" "operator_key")"

  remote_alpha_egs_hardening_write_publish_request "${request_path}"

  if curl --fail-with-body --silent --show-error --connect-timeout 5 --max-time 20 \
    --cacert "${ca_cert}" \
    --cert "${operator_cert}" \
    --key "${operator_key}" \
    --header "content-type: application/json" \
    --data "@${request_path}" \
    "${url}" >"${response_path}" 2>"${error_path}"; then
    python3 -I - "${url}" "${response_path}" <<'PY'
import json
import pathlib
import sys


# The summary takes only text from an answer, so that no answer can break it.
def text(value):
    return value if isinstance(value, str) else ""


# An answer of another form fails this check, and must not end the program: the
# summary has to say what failed.
try:
    payload = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
except (ValueError, RecursionError):
    payload = None
error = ""
if not isinstance(payload, dict):
    payload = {}
    error = "the answer is not a JSON object"
published = payload.get("published") is True
status = "pass" if published else "fail"
print(json.dumps({
    "status": status,
    "url": sys.argv[1],
    "published": published,
    "artifact_digest": text(payload.get("artifact_digest")),
    **({"error": error} if error else {}),
}, sort_keys=True))
PY
    return 0
  fi

  python3 -I - "${url}" "${error_path}" <<'PY'
import json
import pathlib
import sys

print(json.dumps({
    "status": "fail",
    "url": sys.argv[1],
    "error": pathlib.Path(sys.argv[2]).read_text(encoding="utf-8", errors="replace").strip(),
}, sort_keys=True))
PY
  return 1
}

remote_alpha_egs_hardening_contract_probe_meta() {
  local es_runtime_meta_path=$1
  local health_env_meta_path=$2
  local response_path=$3
  local error_path=$4
  local url ca_cert operator_cert operator_key

  url="$(remote_alpha_egs_hardening_json_field "${es_runtime_meta_path}" "contract_url")"
  ca_cert="$(remote_alpha_egs_hardening_json_field "${health_env_meta_path}" "ca_cert")"
  operator_cert="$(remote_alpha_egs_hardening_json_field "${health_env_meta_path}" "operator_cert")"
  operator_key="$(remote_alpha_egs_hardening_json_field "${health_env_meta_path}" "operator_key")"

  if ! curl --fail-with-body --silent --show-error --connect-timeout 5 --max-time 20 \
    --cacert "${ca_cert}" \
    --cert "${operator_cert}" \
    --key "${operator_key}" \
    "${url}" >"${response_path}" 2>"${error_path}"; then
    python3 -I - "${url}" "${error_path}" <<'PY'
import json
import pathlib
import sys

print(json.dumps({
    "status": "fail",
    "url": sys.argv[1],
    "error": pathlib.Path(sys.argv[2]).read_text(encoding="utf-8", errors="replace").strip(),
}, sort_keys=True))
PY
    return 1
  fi

  python3 -I - "${url}" "${response_path}" <<'PY'
import json
import pathlib
import sys


# The summary takes only text from an answer, so that no answer can break it.
def text(value):
    return value if isinstance(value, str) else ""


# An answer of another form fails this check, and must not end the program: the
# summary has to say what failed.
try:
    payload = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
except (ValueError, RecursionError):
    payload = None
status = "pass"
error = ""
if not isinstance(payload, dict):
    payload = {}
    error = "the answer is not a JSON object"
governed = payload.get("governed_execution")
if not isinstance(governed, dict):
    governed = {}
if payload.get("schema_version") != "execution-substrate.producer-contract/v1":
    status = "fail"
if payload.get("service") != "execution":
    status = "fail"
if governed.get("contract") != "governed-execution-producer/v1":
    status = "fail"
if governed.get("enabled") is not True:
    status = "fail"
print(json.dumps({
    "status": status,
    "url": sys.argv[1],
    "schema_version": text(payload.get("schema_version")),
    "service": text(payload.get("service")),
    "governed_execution_contract": text(governed.get("contract")),
    "governed_execution_enabled": governed.get("enabled") is True,
    **({"error": error} if error else {}),
}, sort_keys=True))
PY
  return 0
}

remote_alpha_egs_hardening_ownership_meta() {
  local runtime_meta_path=$1
  local config_path tls_dir
  config_path="$(remote_alpha_egs_hardening_json_field "${runtime_meta_path}" "config_path")"
  tls_dir="${REMOTE_ALPHA_TLS_DIR}"

  python3 -I - \
    "${config_path}" "root:${REMOTE_ALPHA_SERVICE_GROUP}" "0640" "$(stat -c '%U:%G %a %n' "${config_path}" 2>/dev/null || true)" \
    "${tls_dir}" "root:${REMOTE_ALPHA_SERVICE_GROUP}" "0710" "$(stat -c '%U:%G %a %n' "${tls_dir}" 2>/dev/null || true)" \
    "${REMOTE_ALPHA_TLS_CERT_PATH}" "root:${REMOTE_ALPHA_SERVICE_GROUP}" "0640" "$(stat -c '%U:%G %a %n' "${REMOTE_ALPHA_TLS_CERT_PATH}" 2>/dev/null || true)" \
    "${REMOTE_ALPHA_TLS_KEY_PATH}" "root:${REMOTE_ALPHA_SERVICE_GROUP}" "0640" "$(stat -c '%U:%G %a %n' "${REMOTE_ALPHA_TLS_KEY_PATH}" 2>/dev/null || true)" \
    "${REMOTE_ALPHA_TLS_CLIENT_CA_PATH}" "root:${REMOTE_ALPHA_SERVICE_GROUP}" "0640" "$(stat -c '%U:%G %a %n' "${REMOTE_ALPHA_TLS_CLIENT_CA_PATH}" 2>/dev/null || true)" <<'PY'
import json
import sys

def normalize_mode(mode: str) -> str:
    mode = (mode or "").strip()
    if not mode:
        return ""
    return mode.zfill(4)

items = []
overall_ok = True
args = sys.argv[1:]
for i in range(0, len(args), 4):
    path = args[i]
    expected_owner = args[i + 1]
    expected_mode = normalize_mode(args[i + 2])
    stat_output = args[i + 3].strip()
    actual_owner = ""
    actual_mode = ""
    if stat_output:
        parts = stat_output.split()
        if len(parts) >= 2:
            actual_owner = parts[0]
            actual_mode = normalize_mode(parts[1])
    status = "pass" if actual_owner == expected_owner and actual_mode == expected_mode else "fail"
    if status != "pass":
        overall_ok = False
    items.append({
        "path": path,
        "expected_owner": expected_owner,
        "expected_mode": expected_mode,
        "actual_owner": actual_owner,
        "actual_mode": actual_mode,
        "status": status,
    })

print(json.dumps({
    "status": "pass" if overall_ok else "fail",
    "items": items,
}, sort_keys=True))
PY
}

remote_alpha_egs_hardening_write_summary() {
  local summary_path=$1
  local runtime_meta_path=$2
  local egs_meta_path=$3
  local ags_meta_path=$4
  local ars_meta_path=$5
  local es_meta_path=$6
  local egs_health_meta_path=$7
  local ags_health_meta_path=$8
  local ags_publish_meta_path=$9
  local es_health_meta_path=${10}
  local es_contract_meta_path=${11}
  local ownership_meta_path=${12}
  local service_account_meta_path=${13}
  local ds_not_in_docker_group=${14}
  local passwordless_sudo_for_ds=${15}
  local process_account=${16}
  local dropin_meta_path=${17}
  local same_after_host_restart=${18}
  local overall_ok=${19}

  python3 -I - "${summary_path}" \
    "${runtime_meta_path}" \
    "${egs_meta_path}" \
    "${ags_meta_path}" \
    "${ars_meta_path}" \
    "${es_meta_path}" \
    "${egs_health_meta_path}" \
    "${ags_health_meta_path}" \
    "${ags_publish_meta_path}" \
    "${es_health_meta_path}" \
    "${es_contract_meta_path}" \
    "${ownership_meta_path}" \
    "${service_account_meta_path}" \
    "${ds_not_in_docker_group}" \
    "${passwordless_sudo_for_ds}" \
    "${remote_alpha_egs_hardening_summary_schema_version}" \
    "${process_account}" \
    "${dropin_meta_path}" \
    "${same_after_host_restart}" \
    "${overall_ok}" <<'PY'
import ipaddress
import json
import pathlib
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

summary_path = pathlib.Path(sys.argv[1])
runtime = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
egs_meta = json.loads(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8"))
ags_meta = json.loads(pathlib.Path(sys.argv[4]).read_text(encoding="utf-8"))
ars_meta = json.loads(pathlib.Path(sys.argv[5]).read_text(encoding="utf-8"))
es_meta = json.loads(pathlib.Path(sys.argv[6]).read_text(encoding="utf-8"))
egs_health = json.loads(pathlib.Path(sys.argv[7]).read_text(encoding="utf-8"))
ags_health = json.loads(pathlib.Path(sys.argv[8]).read_text(encoding="utf-8"))
ags_publish = json.loads(pathlib.Path(sys.argv[9]).read_text(encoding="utf-8"))
es_health = json.loads(pathlib.Path(sys.argv[10]).read_text(encoding="utf-8"))
es_contract = json.loads(pathlib.Path(sys.argv[11]).read_text(encoding="utf-8"))
ownership = json.loads(pathlib.Path(sys.argv[12]).read_text(encoding="utf-8"))
service_account = json.loads(pathlib.Path(sys.argv[13]).read_text(encoding="utf-8"))
ds_not_in_docker_group = sys.argv[14]
passwordless_sudo_for_ds = sys.argv[15]
schema_version = sys.argv[16]
process_user, _, process_group = sys.argv[17].partition(":")
dropin = json.loads(pathlib.Path(sys.argv[18]).read_text(encoding="utf-8"))
same_after_host_restart = sys.argv[19] == "true"
overall_ok = sys.argv[20] == "true"


def url_host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").strip()
    except Exception:
        return ""


def is_loopback_host(host: str) -> bool:
    normalized = (host or "").strip().lower()
    if not normalized:
        return True
    if normalized == "localhost" or normalized.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


direct_https_urls = {
    "ags_health": ags_health.get("url", ""),
    "ags_publish": ags_publish.get("url", ""),
    "es_health": es_health.get("url", ""),
    "es_contract": es_contract.get("url", ""),
}
direct_https_hosts = {name: url_host(url) for name, url in direct_https_urls.items()}
direct_https_probe_statuses = {
    "ags_health": ags_health.get("status", ""),
    "ags_publish": ags_publish.get("status", ""),
    "es_health": es_health.get("status", ""),
    "es_contract": es_contract.get("status", ""),
}
direct_https_inferred = all(
    str(url).startswith("https://") for url in direct_https_urls.values()
) and all(
    not is_loopback_host(host) for host in direct_https_hosts.values()
) and all(
    status == "pass" for status in direct_https_probe_statuses.values()
)

if service_account.get("status") == "pass" and service_account.get("narrow_dedicated_account") is True:
    shared_unix_account_model = {
        "status": "derived",
        "value": False,
        "basis": "derived from validation.service_account_narrowness",
        "primary_group": service_account.get("primary_group", ""),
        "supplementary_groups": service_account.get("supplementary_groups") or [],
        "group_members": service_account.get("group_members") or [],
        "unexpected_group_members": service_account.get("unexpected_group_members") or [],
    }
else:
    shared_unix_account_model = {
        "status": "not_proven",
        "value": None,
        "basis": "service-account narrowness was not proved by validation.service_account_narrowness",
        "primary_group": service_account.get("primary_group", ""),
        "supplementary_groups": service_account.get("supplementary_groups") or [],
        "group_members": service_account.get("group_members") or [],
        "unexpected_group_members": service_account.get("unexpected_group_members") or [],
    }

# What the files have, and not what this helper set, in the order of the
# ownership check.
config_file, tls_directory, *tls_files = [
    {"path": item["path"], "owner": item["actual_owner"], "mode": item["actual_mode"]}
    for item in ownership["items"]
]

summary = {
    "schema_version": schema_version,
    "checked_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    "slice": {
        "name": "remote-alpha-egs-service-hardening",
        "classification": "hardening_slice",
        "not_a_new_happy_path_proof": True,
    },
    "service": {
        "name": "egs",
        "user": process_user,
        "group": process_group,
        "binary_path": runtime["binary_path"],
        "config_path": runtime["config_path"],
        "health_url": runtime["health_url"],
        "active": egs_meta["active"],
        "enabled": egs_meta["enabled"],
        "same_after_host_restart": same_after_host_restart,
        "fragment_path": egs_meta["fragment_path"],
        "exec_start": egs_meta["exec_start"],
    },
    "dependencies": {
        "server_tls": runtime["tls"],
        "signer": runtime["signer"],
        "runtime_trust": runtime["runtime_trust"],
        "publication": runtime["publication"],
        "local_state_paths": runtime["local_state_paths"],
        "log_sink": runtime["log_sink"],
        "runtime_dependency_on_ags": runtime["dependencies"]["ags"],
        "runtime_dependency_on_ars": runtime["dependencies"]["ars"],
        "runtime_dependency_on_es": runtime["dependencies"]["es"],
        "es_runtime_dependency_preserved": True,
    },
    "ownership_model": {
        "account": {
            "user": egs_meta["effective_user"],
            "group": egs_meta["effective_group"],
            "primary_group": service_account.get("primary_group", ""),
            "supplementary_groups": service_account.get("supplementary_groups") or [],
            "group_members": service_account.get("group_members") or [],
            "narrow_dedicated_account": service_account.get("narrow_dedicated_account") is True,
        },
        "config_file": config_file,
        "tls_directory": tls_directory,
        "tls_files": tls_files,
        "runtime_state": {
            "required": False,
            "paths": runtime["local_state_paths"],
        },
        "systemd_dropin": {
            "path": dropin["path"],
            "owner": dropin["owner"],
            "mode": dropin["mode"],
            "user": dropin["user"],
            "group": dropin["group"],
            "umask": dropin["umask"],
        },
    },
    "validation": {
        "local_egs_health": egs_health,
        "local_ags_health": ags_health,
        "local_ags_publish_probe": ags_publish,
        "local_es_health": es_health,
        "local_es_contract_probe": es_contract,
        "service_account_narrowness": service_account,
        "ownership": ownership,
        "systemd_dropin": dropin,
        "ags_service_posture": ags_meta,
        "ars_service_posture": ars_meta,
        "es_service_posture": es_meta,
    },
    "preserved_remote_path": {
        "egs_loopback_only": runtime["bind_address"] == "127.0.0.1",
        "direct_https_mtls": {
            "status": "inferred" if direct_https_inferred else "not_proven",
            "value": True if direct_https_inferred else None,
            "basis": "derived from current AGS/ES HTTPS endpoint config plus host-local HTTPS+mTLS probes; not a Mac-side reachability proof",
            "host_local_only": True,
            "urls": direct_https_urls,
            "hosts": direct_https_hosts,
            "probe_statuses": direct_https_probe_statuses,
        },
        "no_bridge": {
            "status": "operator_assertion",
            "value": True,
            "basis": "accepted Remote Supported-Host Alpha posture; this host-local EGS helper does not validate transport topology directly",
        },
        "no_shared_filesystem": {
            "status": "operator_assertion",
            "value": True,
            "basis": "accepted Remote Supported-Host Alpha posture; this host-local EGS helper does not validate Mac/remote filesystem separation directly",
        },
        "ags_health_path": ags_health.get("url", ""),
        "ags_publish_path": ags_publish.get("url", ""),
        "es_health_path": es_health.get("url", ""),
        "es_contract_path": es_contract.get("url", ""),
        "ags_posture_preserved": ags_meta.get("effective_user") == "ags" and ags_meta.get("effective_group") == "ags",
        "ars_posture_preserved": ars_meta.get("effective_user") == "ars" and ars_meta.get("effective_group") == "ars",
    },
    "security": {
        "ds_not_in_docker_group": ds_not_in_docker_group,
        "passwordless_sudo_for_ds": passwordless_sudo_for_ds,
        "secret_material_in_summary": False,
        "shared_unix_account_model_introduced": shared_unix_account_model,
    },
    "not_claimed": {
        "es_de_root": "not_claimed",
        "es_public_contract_changes": "not_claimed",
        "spire_selector_model_changes": "not_claimed",
        "new_remote_happy_path_proof": "not_claimed",
    },
    "result": {
        "status": "pass" if overall_ok else "fail",
        "ok": overall_ok,
    },
}

summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
}

remote_alpha_egs_hardening_main() {
  local source_runtime_meta_path runtime_meta_path ags_runtime_meta_path es_runtime_meta_path health_env_meta_path
  local egs_meta_path ags_meta_path ars_meta_path es_meta_path
  local egs_health_result_path egs_health_error_path
  local ags_health_result_path ags_health_error_path
  local ags_publish_result_path ags_publish_error_path ags_publish_request_path
  local es_health_result_path es_health_error_path
  local es_contract_result_path es_contract_error_path
  local ownership_meta_path
  local service_account_meta_path
  local tmpdir=""
  local tmpdir_literal=""
  local ds_not_in_docker_group=""
  local passwordless_sudo_for_ds=""
  local process_account=""
  local overall_ok=true
  local same_after_host_restart=true

  # Nobody else can write to what this makes, whatever the caller's umask.
  umask g-w,o-w

  remote_alpha_egs_hardening_require_pinned_slice_inputs || return 1
  remote_alpha_egs_hardening_defaults
  remote_alpha_egs_hardening_parse_args "$@" || return $?
  if [[ "${REMOTE_ALPHA_EGS_HARDENING_SHOW_HELP}" == "true" ]]; then
    return 0
  fi
  remote_alpha_egs_hardening_require_root || return 1

  remote_alpha_egs_hardening_require_command python3 || return 1
  # Before the first read of a config, and held until this process ends, so
  # each curl below has a time limit: a service that never answers must not
  # keep the other tools out.
  remote_alpha_take_user_identity_lock "${remote_alpha_egs_hardening_expected_user_identity_lock_path}" || return 1
  remote_alpha_prepare_output_dir "$(dirname "${REMOTE_ALPHA_SUMMARY_PATH}")" || return 1
  remote_alpha_remove_earlier_summary "${REMOTE_ALPHA_SUMMARY_PATH}" "${remote_alpha_egs_hardening_summary_schema_version}" || return 1
  remote_alpha_egs_hardening_require_command curl || return 1
  remote_alpha_egs_hardening_require_command systemctl || return 1
  remote_alpha_egs_hardening_require_command getent || return 1
  remote_alpha_egs_hardening_require_command groupadd || return 1
  remote_alpha_egs_hardening_require_command useradd || return 1
  remote_alpha_egs_hardening_require_command chown || return 1
  remote_alpha_egs_hardening_require_command chmod || return 1
  remote_alpha_egs_hardening_require_command mkdir || return 1
  remote_alpha_egs_hardening_require_command install || return 1
  remote_alpha_egs_hardening_require_command stat || return 1
  remote_alpha_egs_hardening_require_command find || return 1

  tmpdir="$(mktemp -d)"
  printf -v tmpdir_literal '%q' "${tmpdir}"
  # The exit status tells how the run went, not whether this cleanup worked.
  trap "rm -rf -- ${tmpdir_literal} || echo 'cannot remove the temporary folder '${tmpdir_literal}', remove it by hand' >&2" EXIT

  source_runtime_meta_path="${tmpdir}/source-runtime.json"
  runtime_meta_path="${tmpdir}/runtime.json"
  ags_runtime_meta_path="${tmpdir}/ags-runtime.json"
  es_runtime_meta_path="${tmpdir}/es-runtime.json"
  health_env_meta_path="${tmpdir}/health-env.json"
  egs_meta_path="${tmpdir}/egs-service.json"
  ags_meta_path="${tmpdir}/ags-service.json"
  ars_meta_path="${tmpdir}/ars-service.json"
  es_meta_path="${tmpdir}/es-service.json"
  egs_health_result_path="${tmpdir}/egs-health-response.json"
  egs_health_error_path="${tmpdir}/egs-health-error.txt"
  ags_health_result_path="${tmpdir}/ags-health-response.json"
  ags_health_error_path="${tmpdir}/ags-health-error.txt"
  ags_publish_result_path="${tmpdir}/ags-publish-response.json"
  ags_publish_error_path="${tmpdir}/ags-publish-error.txt"
  ags_publish_request_path="${tmpdir}/ags-publish-request.json"
  es_health_result_path="${tmpdir}/es-health-response.json"
  es_health_error_path="${tmpdir}/es-health-error.txt"
  es_contract_result_path="${tmpdir}/es-contract-response.json"
  es_contract_error_path="${tmpdir}/es-contract-error.txt"
  ownership_meta_path="${tmpdir}/ownership.json"

  remote_alpha_egs_hardening_runtime_meta >"${source_runtime_meta_path}"
  if [[ "$(remote_alpha_egs_hardening_json_field "${source_runtime_meta_path}" "status" 2>/dev/null || true)" != "pass" ]]; then
    cat "${source_runtime_meta_path}" >&2
    return 1
  fi

  remote_alpha_egs_hardening_assert_runtime_shape "${source_runtime_meta_path}" || return 1

  remote_alpha_egs_hardening_ags_runtime_meta >"${ags_runtime_meta_path}"
  if [[ "$(remote_alpha_egs_hardening_json_field "${ags_runtime_meta_path}" "status" 2>/dev/null || true)" != "pass" ]]; then
    cat "${ags_runtime_meta_path}" >&2
    return 1
  fi

  remote_alpha_egs_hardening_es_runtime_meta >"${es_runtime_meta_path}"
  if [[ "$(remote_alpha_egs_hardening_json_field "${es_runtime_meta_path}" "status" 2>/dev/null || true)" != "pass" ]]; then
    cat "${es_runtime_meta_path}" >&2
    return 1
  fi

  remote_alpha_egs_hardening_health_env_meta >"${health_env_meta_path}"
  if [[ "$(remote_alpha_egs_hardening_json_field "${health_env_meta_path}" "status" 2>/dev/null || true)" != "pass" ]]; then
    cat "${health_env_meta_path}" >&2
    return 1
  fi

  remote_alpha_egs_hardening_verify_runtime_paths "${source_runtime_meta_path}" "${health_env_meta_path}" "${ags_runtime_meta_path}" "${es_runtime_meta_path}" || return 1
  remote_alpha_egs_hardening_assert_unit_execstart || return 1

  # Before the first change.
  remote_alpha_egs_hardening_refuse_foreign_unit_files || return 1
  remote_alpha_egs_hardening_refuse_second_unit || return 1

  remote_alpha_egs_hardening_ensure_group || return 1
  remote_alpha_egs_hardening_ensure_user || return 1
  service_account_meta_path="${tmpdir}/service-account.json"
  remote_alpha_egs_hardening_service_account_meta >"${service_account_meta_path}"
  if [[ "$(remote_alpha_egs_hardening_json_field "${service_account_meta_path}" "status" 2>/dev/null || true)" != "pass" ]]; then
    cat "${service_account_meta_path}" >&2
    return 1
  fi
  remote_alpha_egs_hardening_prepare_tls_material "${source_runtime_meta_path}" || return 1
  remote_alpha_egs_hardening_rewrite_config || return 1

  remote_alpha_egs_hardening_runtime_meta >"${runtime_meta_path}"
  if [[ "$(remote_alpha_egs_hardening_json_field "${runtime_meta_path}" "status" 2>/dev/null || true)" != "pass" ]]; then
    cat "${runtime_meta_path}" >&2
    return 1
  fi

  if [[ "$(remote_alpha_egs_hardening_json_field "${runtime_meta_path}" "tls.cert_file" 2>/dev/null || true)" != "${REMOTE_ALPHA_TLS_CERT_PATH}" ]]; then
    echo "EGS config did not switch to dedicated cert path ${REMOTE_ALPHA_TLS_CERT_PATH}" >&2
    return 1
  fi
  if [[ "$(remote_alpha_egs_hardening_json_field "${runtime_meta_path}" "tls.key_file" 2>/dev/null || true)" != "${REMOTE_ALPHA_TLS_KEY_PATH}" ]]; then
    echo "EGS config did not switch to dedicated key path ${REMOTE_ALPHA_TLS_KEY_PATH}" >&2
    return 1
  fi
  if [[ "$(remote_alpha_egs_hardening_json_field "${runtime_meta_path}" "tls.client_ca_file" 2>/dev/null || true)" != "${REMOTE_ALPHA_TLS_CLIENT_CA_PATH}" ]]; then
    echo "EGS config did not switch to dedicated client CA path ${REMOTE_ALPHA_TLS_CLIENT_CA_PATH}" >&2
    return 1
  fi

  if ! remote_alpha_egs_hardening_write_dropin; then
    echo "cannot write ${REMOTE_ALPHA_SERVICE_DROPIN_PATH}; ${REMOTE_ALPHA_SERVICE_NAME}.service was not restarted" >&2
    return 1
  fi

  if ! systemctl daemon-reload; then
    echo "systemd cannot load ${REMOTE_ALPHA_SERVICE_DROPIN_PATH}; ${REMOTE_ALPHA_SERVICE_NAME}.service was not restarted" >&2
    return 1
  fi
  if ! remote_alpha_egs_hardening_dropin_gives User Group; then
    echo "systemd does not take the account of ${REMOTE_ALPHA_SERVICE_NAME}.service from ${REMOTE_ALPHA_SERVICE_DROPIN_PATH}, find the file that overrides it with: systemctl cat ${REMOTE_ALPHA_SERVICE_NAME}.service, then run this tool again; ${REMOTE_ALPHA_SERVICE_NAME}.service was not restarted" >&2
    return 1
  fi
  # systemd knows only now of what changed on disk since its last reload.
  remote_alpha_egs_hardening_refuse_foreign_unit_files || return 1
  remote_alpha_egs_hardening_refuse_second_unit || return 1
  if ! systemctl enable "${REMOTE_ALPHA_SERVICE_NAME}.service" >/dev/null 2>&1; then
    echo "systemd cannot enable ${REMOTE_ALPHA_SERVICE_NAME}.service, read why with: systemctl enable ${REMOTE_ALPHA_SERVICE_NAME}.service, then run this tool again; ${REMOTE_ALPHA_SERVICE_NAME}.service was not restarted" >&2
    return 1
  fi
  # The service starts with the host only now.
  if ! remote_alpha_egs_hardening_check_next_start; then
    echo "${REMOTE_ALPHA_SERVICE_NAME}.service was not restarted" >&2
    return 1
  fi
  systemctl restart "${REMOTE_ALPHA_SERVICE_NAME}.service" || overall_ok=false

  remote_alpha_egs_hardening_service_meta "${REMOTE_ALPHA_SERVICE_NAME}" >"${egs_meta_path}"
  remote_alpha_egs_hardening_service_meta "ags" >"${ags_meta_path}"
  remote_alpha_egs_hardening_service_meta "ars" >"${ars_meta_path}"
  remote_alpha_egs_hardening_service_meta "es" >"${es_meta_path}"

  if [[ "$(remote_alpha_egs_hardening_json_field "${egs_meta_path}" "effective_user" 2>/dev/null || true)" != "${REMOTE_ALPHA_SERVICE_USER}" ]]; then
    overall_ok=false
  fi
  if [[ "$(remote_alpha_egs_hardening_json_field "${egs_meta_path}" "effective_group" 2>/dev/null || true)" != "${REMOTE_ALPHA_SERVICE_GROUP}" ]]; then
    overall_ok=false
  fi
  if [[ "$(remote_alpha_egs_hardening_json_field "${egs_meta_path}" "active" 2>/dev/null || true)" != "true" ]]; then
    overall_ok=false
  fi
  if [[ "$(remote_alpha_egs_hardening_json_field "${egs_meta_path}" "enabled" 2>/dev/null || true)" != "true" ]]; then
    overall_ok=false
  fi
  if [[ "$(remote_alpha_egs_hardening_json_field "${ags_meta_path}" "effective_user" 2>/dev/null || true)" != "ags" ]]; then
    overall_ok=false
  fi
  if [[ "$(remote_alpha_egs_hardening_json_field "${ags_meta_path}" "effective_group" 2>/dev/null || true)" != "ags" ]]; then
    overall_ok=false
  fi
  if [[ "$(remote_alpha_egs_hardening_json_field "${ars_meta_path}" "effective_user" 2>/dev/null || true)" != "ars" ]]; then
    overall_ok=false
  fi
  if [[ "$(remote_alpha_egs_hardening_json_field "${ars_meta_path}" "effective_group" 2>/dev/null || true)" != "ars" ]]; then
    overall_ok=false
  fi
  if [[ "$(remote_alpha_egs_hardening_json_field "${es_meta_path}" "effective_user" 2>/dev/null || true)" != "es" ]]; then
    overall_ok=false
  fi
  if [[ "$(remote_alpha_egs_hardening_json_field "${es_meta_path}" "effective_group" 2>/dev/null || true)" != "es" ]]; then
    overall_ok=false
  fi

  remote_alpha_egs_hardening_health_probe_meta \
    "$(remote_alpha_egs_hardening_json_field "${runtime_meta_path}" "health_probe_url" 2>/dev/null || true)" \
    "$(remote_alpha_egs_hardening_json_field "${runtime_meta_path}" "health_probe_resolve" 2>/dev/null || true)" \
    "${health_env_meta_path}" \
    "${egs_health_result_path}" \
    "${egs_health_error_path}" \
    "" >"${tmpdir}/egs-health-meta.json" || overall_ok=false

  remote_alpha_egs_hardening_health_probe_meta \
    "$(remote_alpha_egs_hardening_json_field "${ags_runtime_meta_path}" "health_url" 2>/dev/null || true)" \
    "" \
    "${health_env_meta_path}" \
    "${ags_health_result_path}" \
    "${ags_health_error_path}" \
    "artifact_registry" >"${tmpdir}/ags-health-meta.json" || overall_ok=false

  remote_alpha_egs_hardening_publish_probe_meta \
    "${ags_runtime_meta_path}" \
    "${health_env_meta_path}" \
    "${ags_publish_result_path}" \
    "${ags_publish_error_path}" \
    "${ags_publish_request_path}" >"${tmpdir}/ags-publish-meta.json" || overall_ok=false

  remote_alpha_egs_hardening_health_probe_meta \
    "$(remote_alpha_egs_hardening_json_field "${es_runtime_meta_path}" "health_url" 2>/dev/null || true)" \
    "" \
    "${health_env_meta_path}" \
    "${es_health_result_path}" \
    "${es_health_error_path}" \
    "artifact_registry" >"${tmpdir}/es-health-meta.json" || overall_ok=false

  remote_alpha_egs_hardening_contract_probe_meta \
    "${es_runtime_meta_path}" \
    "${health_env_meta_path}" \
    "${es_contract_result_path}" \
    "${es_contract_error_path}" >"${tmpdir}/es-contract-meta.json" || overall_ok=false

  if [[ "$(remote_alpha_egs_hardening_json_field "${tmpdir}/egs-health-meta.json" "status" 2>/dev/null || true)" != "pass" ]]; then
    overall_ok=false
  fi
  if [[ "$(remote_alpha_egs_hardening_json_field "${tmpdir}/ags-health-meta.json" "status" 2>/dev/null || true)" != "pass" ]]; then
    overall_ok=false
  fi
  if [[ "$(remote_alpha_egs_hardening_json_field "${tmpdir}/ags-publish-meta.json" "status" 2>/dev/null || true)" != "pass" ]]; then
    overall_ok=false
  fi
  if [[ "$(remote_alpha_egs_hardening_json_field "${tmpdir}/es-health-meta.json" "status" 2>/dev/null || true)" != "pass" ]]; then
    overall_ok=false
  fi
  if [[ "$(remote_alpha_egs_hardening_json_field "${tmpdir}/es-contract-meta.json" "status" 2>/dev/null || true)" != "pass" ]]; then
    overall_ok=false
  fi

  remote_alpha_egs_hardening_ownership_meta "${runtime_meta_path}" >"${ownership_meta_path}"
  if [[ "$(remote_alpha_egs_hardening_json_field "${ownership_meta_path}" "status" 2>/dev/null || true)" != "pass" ]]; then
    overall_ok=false
  fi

  # After the probes, because a service that answers has its final account.
  process_account="$(remote_alpha_egs_hardening_process_account)" || true
  if [[ "${process_account}" != "${REMOTE_ALPHA_SERVICE_USER}:${REMOTE_ALPHA_SERVICE_GROUP}" ]]; then
    echo "the main process of ${REMOTE_ALPHA_SERVICE_NAME}.service runs as ${process_account:-no account}, not as ${REMOTE_ALPHA_SERVICE_USER}:${REMOTE_ALPHA_SERVICE_GROUP}; read its unit with: systemctl cat ${REMOTE_ALPHA_SERVICE_NAME}.service" >&2
    overall_ok=false
  fi
  if ! remote_alpha_egs_hardening_dropin_gives UMask; then
    echo "systemd does not take the umask of ${REMOTE_ALPHA_SERVICE_NAME}.service from ${REMOTE_ALPHA_SERVICE_DROPIN_PATH}, find the file that overrides it with: systemctl cat ${REMOTE_ALPHA_SERVICE_NAME}.service" >&2
    overall_ok=false
  fi

  if ! remote_alpha_egs_hardening_check_next_start; then
    same_after_host_restart=false
    overall_ok=false
  fi

  remote_alpha_egs_hardening_dropin_meta >"${tmpdir}/dropin.json"
  if [[ "$(remote_alpha_egs_hardening_json_field "${tmpdir}/dropin.json" "status" 2>/dev/null || true)" != "pass" ]]; then
    echo "${REMOTE_ALPHA_SERVICE_DROPIN_PATH} is not as this tool wrote it; find out what changed it and run this tool again" >&2
    overall_ok=false
  fi

  ds_not_in_docker_group="$(remote_alpha_egs_hardening_ds_not_in_docker_group)"
  passwordless_sudo_for_ds="$(remote_alpha_egs_hardening_passwordless_sudo_for_ds)"
  if [[ "${ds_not_in_docker_group}" != "true" ]]; then
    overall_ok=false
  fi
  if [[ "${passwordless_sudo_for_ds}" != "false" ]]; then
    overall_ok=false
  fi

  remote_alpha_prepare_output_dir "$(dirname "${REMOTE_ALPHA_SUMMARY_PATH}")" || return 1
  remote_alpha_egs_hardening_write_summary \
    "${tmpdir}/summary.json" \
    "${runtime_meta_path}" \
    "${egs_meta_path}" \
    "${ags_meta_path}" \
    "${ars_meta_path}" \
    "${es_meta_path}" \
    "${tmpdir}/egs-health-meta.json" \
    "${tmpdir}/ags-health-meta.json" \
    "${tmpdir}/ags-publish-meta.json" \
    "${tmpdir}/es-health-meta.json" \
    "${tmpdir}/es-contract-meta.json" \
    "${ownership_meta_path}" \
    "${service_account_meta_path}" \
    "${ds_not_in_docker_group}" \
    "${passwordless_sudo_for_ds}" \
    "${process_account}" \
    "${tmpdir}/dropin.json" \
    "${same_after_host_restart}" \
    "${overall_ok}" || return 1
  remote_alpha_save_summary "${tmpdir}/summary.json" "${REMOTE_ALPHA_SUMMARY_PATH}" || return 1

  if [[ "${overall_ok}" != "true" ]]; then
    echo "remote alpha EGS hardening finished with validation failures; see ${REMOTE_ALPHA_SUMMARY_PATH}" >&2
    return 1
  fi

  printf '%s\n' "${REMOTE_ALPHA_SUMMARY_PATH}"
}
