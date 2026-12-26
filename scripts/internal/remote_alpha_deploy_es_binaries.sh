#!/usr/bin/env bash
set -euo pipefail

if [[ -z "${REPO_ROOT:-}" ]]; then
  REMOTE_ALPHA_DEPLOY_ES_BINARIES_HELPER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  REPO_ROOT="$(cd "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_HELPER_DIR}/../.." && pwd)"
fi

remote_alpha_deploy_es_binaries_summary_schema_version="execution-substrate.remote-alpha.es-binary-deployment-summary.v1"
remote_alpha_deploy_es_binaries_stage_schema_version="execution-substrate.remote-alpha.es-binary-deployment-stage-provenance.v1"
remote_alpha_deploy_es_binaries_remote_stage_root_default="/var/tmp/execution-substrate-remote-alpha/helper-staging"
remote_alpha_deploy_es_binaries_remote_summary_path_default="/var/tmp/execution-substrate-remote-alpha/es-binary-deployment-summary.json"
remote_alpha_deploy_es_binaries_backup_root_dir_default="/var/tmp/execution-substrate-remote-alpha"
# The longest apply waits for ES to answer /health as ready (run_apply). A
# test may set remote_alpha_deploy_es_binaries_health_wait_seconds to a
# shorter wait, never to a longer one, and
# remote_alpha_deploy_es_binaries_proc_root to a stand-in for /proc.
remote_alpha_deploy_es_binaries_health_wait_seconds_limit=60
remote_alpha_deploy_es_binaries_default_output_dir="${REPO_ROOT}/.out/remote-alpha-m75q"
# Name in the run's artifact folder of the answer an interactive batch leaves
# about the root-owned staging folder.
remote_alpha_deploy_es_binaries_stage_staging_answer_file="staging-answer"
# What an interactive batch exits with when sudo refuses it, before it has
# changed anything. The helper that a batch runs never exits with it.
remote_alpha_deploy_es_binaries_stage_sudo_refused_status=77

REMOTE_ALPHA_DEPLOY_ES_BINARIES_KEEP_STAGING_ON_FAILURE="false"
REMOTE_ALPHA_DEPLOY_ES_BINARIES_SHOW_HELP="false"
REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGING_OCCURRED="false"
REMOTE_ALPHA_DEPLOY_ES_BINARIES_CHECKER_RAN="false"
REMOTE_ALPHA_DEPLOY_ES_BINARIES_APPLY_RAN="false"
REMOTE_ALPHA_DEPLOY_ES_BINARIES_TRANSIENT_STAGING_REMOVED="false"
REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGING_RETAINED_FOR_DIAGNOSTICS="false"
REMOTE_ALPHA_DEPLOY_ES_BINARIES_REMOTE_UPLOAD_PREPARED="false"
# Set once the noninteractive sudo check passed, or the interactive run
# reached its first host step: before that it has made no folder on the host.
REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGE_REMOTE_ROOTS_TOUCHED="false"
REMOTE_ALPHA_DEPLOY_ES_BINARIES_REMOTE_CLEANUP_COMPLETED="false"
# Set once the interactive cleanup batch has run, so the exit handler does
# not try the same folders again and report a second time.
REMOTE_ALPHA_DEPLOY_ES_BINARIES_REMOTE_CLEANUP_ATTEMPTED="false"
# Set when apply ran but its summary, in the run's artifact folder, could not
# be fetched: the cleanup then keeps that folder, the summary's only copy.
REMOTE_ALPHA_DEPLOY_ES_BINARIES_KEEP_REMOTE_ARTIFACT_ROOT="false"
REMOTE_ALPHA_DEPLOY_ES_BINARIES_CHECKER_EXIT_CODE=""
REMOTE_ALPHA_DEPLOY_ES_BINARIES_APPLY_EXIT_CODE=""
REMOTE_ALPHA_DEPLOY_ES_BINARIES_SUDO_UNAVAILABLE="false"
REMOTE_ALPHA_DEPLOY_ES_BINARIES_WRAPPER_TOOLING_ERROR="false"
REMOTE_ALPHA_DEPLOY_ES_BINARIES_FAILURE_CLASSIFICATION=""
REMOTE_ALPHA_DEPLOY_ES_BINARIES_BLOCKER_DETAIL=""

REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_LOCAL_FILE_META_PATH=""
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_STAGE_STAT_META_PATH=""
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_CHECK_VALIDATION_META_PATH=""
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_GIT_COMMIT=""
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_UPLOAD_ROOT=""
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_ARTIFACT_ROOT=""
REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGE_REMOTE_STAGING_ROOT=""
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_STAGED_WRAPPER_PATH=""
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_STAGED_INTERNAL_PATH=""
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_APPLY_STDOUT_ARTIFACT_PATH=""
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_STAGE_STAT_ARTIFACT_PATH=""
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_CHECK_OUTPUT_ARTIFACT_PATH=""
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_CHECK_PERMIT_PATH=""
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_APPLY_PERMIT_PATH=""
# The stage step's local upload tree, which the build writes from its clone
# of the commit (stage_main sets it).
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_LOCAL_UPLOAD_DIR=""
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_LOCAL_TMP_DIR=""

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

remote_alpha_deploy_es_binaries_init_expected_slice_inputs() {
  remote_alpha_deploy_es_binaries_expected_service_name="${remote_alpha_deploy_es_binaries_expected_service_name:-es}"
  remote_alpha_deploy_es_binaries_expected_binary_path="${remote_alpha_deploy_es_binaries_expected_binary_path:-/usr/local/lib/execution-substrate/bin/es}"
  remote_alpha_deploy_es_binaries_expected_runtime_support_path="${remote_alpha_deploy_es_binaries_expected_runtime_support_path:-/usr/local/bin/es-runtime-support}"
  remote_alpha_deploy_es_binaries_expected_config_path="${remote_alpha_deploy_es_binaries_expected_config_path:-/etc/execution-substrate/es.json}"
  remote_alpha_deploy_es_binaries_expected_healthcheck_env_path="${remote_alpha_deploy_es_binaries_expected_healthcheck_env_path:-/etc/execution-substrate/healthcheck.env}"
  remote_alpha_deploy_es_binaries_expected_service_unit_path="${remote_alpha_deploy_es_binaries_expected_service_unit_path:-/etc/systemd/system/es.service}"
}

remote_alpha_deploy_es_binaries_defaults() {
  remote_alpha_deploy_es_binaries_init_expected_slice_inputs
  REMOTE_ALPHA_OPERATION_MODE="check_only"
  REMOTE_ALPHA_SERVICE_NAME="${remote_alpha_deploy_es_binaries_expected_service_name}"
  REMOTE_ALPHA_BINARY_PATH="${remote_alpha_deploy_es_binaries_expected_binary_path}"
  REMOTE_ALPHA_RUNTIME_SUPPORT_PATH="${remote_alpha_deploy_es_binaries_expected_runtime_support_path}"
  REMOTE_ALPHA_CONFIG_PATH="${remote_alpha_deploy_es_binaries_expected_config_path}"
  REMOTE_ALPHA_HEALTHCHECK_ENV_PATH="${remote_alpha_deploy_es_binaries_expected_healthcheck_env_path}"
  REMOTE_ALPHA_SERVICE_UNIT_PATH="${remote_alpha_deploy_es_binaries_expected_service_unit_path}"
  REMOTE_ALPHA_SUMMARY_PATH="${REMOTE_ALPHA_SUMMARY_PATH:-${remote_alpha_deploy_es_binaries_remote_summary_path_default}}"
  REMOTE_ALPHA_SUMMARY_DIR="$(dirname "${REMOTE_ALPHA_SUMMARY_PATH}")"
  remote_alpha_deploy_es_binaries_backup_root_dir="${REMOTE_ALPHA_TEST_BACKUP_ROOT:-${remote_alpha_deploy_es_binaries_backup_root_dir_default}}"
  remote_alpha_deploy_es_binaries_health_wait_seconds="${remote_alpha_deploy_es_binaries_health_wait_seconds:-${remote_alpha_deploy_es_binaries_health_wait_seconds_limit}}"
  remote_alpha_deploy_es_binaries_proc_root="${remote_alpha_deploy_es_binaries_proc_root:-/proc}"
}

remote_alpha_deploy_es_binaries_require_health_wait() {
  local seconds="${remote_alpha_deploy_es_binaries_health_wait_seconds}"
  # Taken only when the arithmetic says it is in range, so an arithmetic
  # error refuses it; the C locale keeps [0-9] to ASCII digits.
  if ! { (LC_ALL=C; [[ "${seconds}" =~ ^[0-9]{1,3}$ ]]) && (( 10#${seconds} <= remote_alpha_deploy_es_binaries_health_wait_seconds_limit )); }; then
    printf 'remote alpha ES binary deployment: the health wait must be a whole number of seconds from 0 to %s, not %q\n' \
      "${remote_alpha_deploy_es_binaries_health_wait_seconds_limit}" "${seconds}" >&2
    return 1
  fi
}

remote_alpha_deploy_es_binaries_usage() {
  cat <<'EOF'
Usage:
  scripts/remote_alpha_deploy_es_binaries.sh --ssh-target <user@host>
  scripts/remote_alpha_deploy_es_binaries.sh --ssh-target <user@host> --apply
  sudo scripts/remote_alpha_deploy_es_binaries.sh
  sudo scripts/remote_alpha_deploy_es_binaries.sh --apply

Repo-side staged wrapper flags:
  --ssh-target <user@host>
  --check-only
  --dry-run
  --apply
  --run-id <timestamp-or-id>
  --output-dir </path/to/output-dir>
  --check-output </path/to/es-binary-deployment-check-only.json>
  --apply-summary-output </path/to/es-binary-deployment-apply-summary.json>
  --helper-staging-record-output </path/to/es-binary-deployment-helper-staging-record.json>
  --provenance-output </path/to/es-binary-deployment-helper-staging-record.json>
  --remote-summary-path </remote/path/to/es-binary-deployment-summary.json>
  --interactive-sudo
  --keep-staging-on-failure

Host-local helper flags:
  --check-only
  --dry-run
  --apply
  --summary-path </path/to/es-binary-deployment-summary.json>
  --help

Default behavior is non-mutating check-only for the sealed ES binary parity
deployment slice only.
EOF
}

remote_alpha_deploy_es_binaries_reject_slice_override_env() {
  local name=$1
  local expected=$2
  local actual=""

  actual="$(printenv "${name}" 2>/dev/null || true)"
  if [[ -z "${actual}" ]]; then
    return 0
  fi
  if [[ "${actual}" != "${expected}" ]]; then
    printf 'remote alpha ES binary deployment does not accept %s: it always uses %q (got %q)\n' "${name}" "${expected}" "${actual}" >&2
    return 1
  fi
  return 0
}

remote_alpha_deploy_es_binaries_require_pinned_slice_inputs() {
  remote_alpha_deploy_es_binaries_init_expected_slice_inputs
  remote_alpha_deploy_es_binaries_reject_slice_override_env "REMOTE_ALPHA_SERVICE_NAME" "${remote_alpha_deploy_es_binaries_expected_service_name}" || return 1
  remote_alpha_deploy_es_binaries_reject_slice_override_env "REMOTE_ALPHA_BINARY_PATH" "${remote_alpha_deploy_es_binaries_expected_binary_path}" || return 1
  remote_alpha_deploy_es_binaries_reject_slice_override_env "REMOTE_ALPHA_RUNTIME_SUPPORT_PATH" "${remote_alpha_deploy_es_binaries_expected_runtime_support_path}" || return 1
  remote_alpha_deploy_es_binaries_reject_slice_override_env "REMOTE_ALPHA_CONFIG_PATH" "${remote_alpha_deploy_es_binaries_expected_config_path}" || return 1
  remote_alpha_deploy_es_binaries_reject_slice_override_env "REMOTE_ALPHA_HEALTHCHECK_ENV_PATH" "${remote_alpha_deploy_es_binaries_expected_healthcheck_env_path}" || return 1
  remote_alpha_deploy_es_binaries_reject_slice_override_env "REMOTE_ALPHA_SERVICE_UNIT_PATH" "${remote_alpha_deploy_es_binaries_expected_service_unit_path}" || return 1
}

remote_alpha_deploy_es_binaries_has_ssh_target() {
  local arg
  for arg in "$@"; do
    if [[ "${arg}" == "--ssh-target" ]]; then
      return 0
    fi
  done
  return 1
}

remote_alpha_deploy_es_binaries_require_root() {
  if [[ "$(id -u)" != "0" ]]; then
    echo "remote alpha ES binary deployment helper must run as root; use sudo scripts/remote_alpha_deploy_es_binaries.sh" >&2
    return 1
  fi
}

remote_alpha_deploy_es_binaries_require_command() {
  local name=$1
  if ! command -v "${name}" >/dev/null 2>&1; then
    echo "${name} is required" >&2
    return 1
  fi
}

remote_alpha_deploy_es_binaries_json_field() {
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
    sys.exit(1)
if isinstance(value, bool):
    print("true" if value else "false")
elif isinstance(value, (dict, list)):
    print(json.dumps(value, sort_keys=True))
else:
    print(value)
PY
}

remote_alpha_deploy_es_binaries_parse_host_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --service-name)
        echo "remote alpha ES binary deployment does not accept --service-name: it always uses the value in this repository" >&2
        return 2
        ;;
      --binary-path)
        echo "remote alpha ES binary deployment does not accept --binary-path: it always uses the value in this repository" >&2
        return 2
        ;;
      --runtime-support-path)
        echo "remote alpha ES binary deployment does not accept --runtime-support-path: it always uses the value in this repository" >&2
        return 2
        ;;
      --config-path)
        echo "remote alpha ES binary deployment does not accept --config-path: it always uses the value in this repository" >&2
        return 2
        ;;
      --healthcheck-env-path)
        echo "remote alpha ES binary deployment does not accept --healthcheck-env-path: it always uses the value in this repository" >&2
        return 2
        ;;
      --service-unit-path)
        echo "remote alpha ES binary deployment does not accept --service-unit-path: it always uses the value in this repository" >&2
        return 2
        ;;
      --check-only|--dry-run)
        REMOTE_ALPHA_OPERATION_MODE="check_only"
        shift
        ;;
      --apply)
        REMOTE_ALPHA_OPERATION_MODE="apply"
        shift
        ;;
      --summary-path)
        REMOTE_ALPHA_SUMMARY_PATH="$2"
        REMOTE_ALPHA_SUMMARY_DIR="$(dirname "${REMOTE_ALPHA_SUMMARY_PATH}")"
        shift 2
        ;;
      --helper-started-permit)
        if [[ -z "${2:-}" ]]; then
          echo "--helper-started-permit needs a path" >&2
          return 2
        fi
        shift 2
        ;;
      --help|-h)
        REMOTE_ALPHA_DEPLOY_ES_BINARIES_SHOW_HELP="true"
        remote_alpha_deploy_es_binaries_usage
        return 0
        ;;
      *)
        echo "unknown argument: $1" >&2
        remote_alpha_deploy_es_binaries_usage >&2
        return 2
        ;;
    esac
  done
}

remote_alpha_deploy_es_binaries_python() {
  python3 -I - \
    "${remote_alpha_deploy_es_binaries_summary_schema_version}" \
    "${REMOTE_ALPHA_OPERATION_MODE}" \
    "${REMOTE_ALPHA_SUMMARY_PATH}" \
    "${REMOTE_ALPHA_SERVICE_NAME}" \
    "${REMOTE_ALPHA_BINARY_PATH}" \
    "${REMOTE_ALPHA_RUNTIME_SUPPORT_PATH}" \
    "${REMOTE_ALPHA_CONFIG_PATH}" \
    "${REMOTE_ALPHA_HEALTHCHECK_ENV_PATH}" \
    "${REMOTE_ALPHA_SERVICE_UNIT_PATH}" \
    "${remote_alpha_deploy_es_binaries_backup_root_dir}" \
    "${REPO_ROOT}" \
    "$((10#${remote_alpha_deploy_es_binaries_health_wait_seconds}))" \
    "${remote_alpha_deploy_es_binaries_proc_root}" <<'PY'
import contextlib
import fcntl
import grp
import hashlib
import json
import os
import pathlib
import pwd
import secrets
import shutil
import signal
import stat as statmod
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

SCHEMA_VERSION = sys.argv[1]
MODE = sys.argv[2]
SUMMARY_PATH = sys.argv[3]
SERVICE_NAME = sys.argv[4]
BINARY_PATH = sys.argv[5]
RUNTIME_SUPPORT_PATH = sys.argv[6]
CONFIG_PATH = sys.argv[7]
HEALTHCHECK_ENV_PATH = sys.argv[8]
SERVICE_UNIT_PATH = sys.argv[9]
BACKUP_ROOT_DIR = sys.argv[10]
REPO_ROOT = pathlib.Path(sys.argv[11])
# Apply probes ES's /health until ES answers it as ready, for at most this
# many seconds, one try a second. After a deployment, systemctl restart returns
# once ES's process has started, which is before ES listens, so one probe at
# once finds nothing listening (box run 58: "Failed to connect ... after
# 0 ms" on a healthy deployment). Each curl gets PROBE_TIMEOUT_SECONDS, so a
# connection that hangs does not hold apply.
HEALTH_WAIT_SECONDS = int(sys.argv[12])
HEALTH_RETRY_SECONDS = 1
PROBE_TIMEOUT_SECONDS = 10
PROC_ROOT = sys.argv[13]
CURRENT_SUPPORTED_SERVICE_IDENTITY = ("es", "es")
# The pinned slice inputs, so that a test that gives the host's paths a
# folder of its own is not mistaken for an account that cannot be used. On
# the box these are the values the host-local helper always uses.
PINNED_SLICE_PATHS = {
    "SERVICE_NAME": "es",
    "BINARY_PATH": "/usr/local/lib/execution-substrate/bin/es",
    "RUNTIME_SUPPORT_PATH": "/usr/local/bin/es-runtime-support",
    "CONFIG_PATH": "/etc/execution-substrate/es.json",
    "HEALTHCHECK_ENV_PATH": "/etc/execution-substrate/healthcheck.env",
    "SERVICE_UNIT_PATH": "/etc/systemd/system/es.service",
    "PROC_ROOT": "/proc",
}
TEST_MODE = any(
    value != PINNED_SLICE_PATHS[name]
    for name, value in (
        ("SERVICE_NAME", SERVICE_NAME),
        ("BINARY_PATH", BINARY_PATH),
        ("RUNTIME_SUPPORT_PATH", RUNTIME_SUPPORT_PATH),
        ("CONFIG_PATH", CONFIG_PATH),
        ("HEALTHCHECK_ENV_PATH", HEALTHCHECK_ENV_PATH),
        ("SERVICE_UNIT_PATH", SERVICE_UNIT_PATH),
        ("PROC_ROOT", PROC_ROOT),
    )
)
# The config checks the payload carries, built from the same tree as the
# binaries, and the config each one judges. The new ES refuses an es.json
# that the running one accepted, such as one that still verifies with the
# repository's published keys (.docs/system_overview/contracts.md, section
# 3B); the new AGS and EGS refuse the same of ags.json and egs.json. So apply
# installs nothing, and restarts nothing, until all three pass.
CONFIG_CHECKS = (
    ("es", "esconfigcheck", CONFIG_PATH),
    ("ags", "agsconfigcheck", os.path.join(os.path.dirname(CONFIG_PATH), "ags.json")),
    ("egs", "egsconfigcheck", os.path.join(os.path.dirname(CONFIG_PATH), "egs.json")),
)


class AccountRefusal(Exception):
    """The config check cannot run as the account its service runs as."""


def test_env(name):
    if not TEST_MODE:
        return None
    return os.environ.get("ES_DEPLOY_TEST_" + name) or None


def user_id(name):
    """The uid of a service's account, or None under a test host that names
    none for it, where the user running the tests stands in for every
    account."""
    if TEST_MODE:
        value = test_env("UID_" + name.upper())
        if value == "missing":
            raise AccountRefusal(f"the account {name} does not exist")
        return int(value) if value else None
    try:
        return pwd.getpwnam(name).pw_uid
    except KeyError:
        raise AccountRefusal(f"the account {name} does not exist") from None


def group_id(name):
    """The gid of a service's group, or the test user's group under a test
    host that names none for it."""
    if TEST_MODE:
        value = test_env("GID_" + name.upper())
        if value == "missing":
            raise AccountRefusal(f"the group {name} does not exist")
        return int(value) if value else os.getgid()
    try:
        return grp.getgrnam(name).gr_gid
    except KeyError:
        raise AccountRefusal(f"the group {name} does not exist") from None


def checker_account(service):
    """(uid, gid) of the account the service runs as, which its config check
    runs as with no other groups, or None under a test host that names no
    uid for it."""
    uid = user_id(service)
    if uid is None:
        return None
    if uid == 0:
        raise AccountRefusal(f"the account {service} is root")
    return uid, group_id(service)


def checker_parent():
    """The folder the config checks run from: /usr/local/lib/execution-substrate
    on the host, on the file system ES runs from, since /run may not allow
    running programs (Ubuntu mounts it noexec). A test gives it a folder of
    its own."""
    if TEST_MODE:
        override = test_env("CHECKER_PARENT")
        if override:
            return override
    return os.path.dirname(os.path.dirname(BINARY_PATH))


def check_prefix(service):
    return f"execution-substrate-{service}-deployment-check."


def root_uid():
    if TEST_MODE:
        value = test_env("ROOT_UID")
        return int(value) if value else os.getuid()
    return 0


def open_dir(path):
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)


def new_check_folder(parent, gid, folders, prefix):
    """Make a new root:<service> 0750 folder under parent for one config
    check, noting it in folders before anything else can fail."""
    folder = os.path.join(parent, prefix + secrets.token_hex(8))
    os.mkdir(folder, 0o700)
    try:
        dir_fd = open_dir(folder)
    except BaseException:
        shutil.rmtree(folder, ignore_errors=True)
        raise
    folders[folder] = dir_fd
    fcntl.flock(dir_fd, fcntl.LOCK_EX)
    if os.geteuid() == 0:
        os.fchown(dir_fd, root_uid(), gid)
    os.fchmod(dir_fd, 0o750)
    return folder


def write_checker_file(path, data, gid):
    """Write the verified checker bytes into path as root:<service> 0750."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        if os.geteuid() == 0:
            os.fchown(fd, root_uid(), gid)
        os.fchmod(fd, 0o750)
        os.fsync(fd)
    finally:
        os.close(fd)


def left_check_folder_problems():
    """The folders of config checks that were not removed: their run was
    stopped, or could not remove them."""
    parent = checker_parent()
    prefixes = {check_prefix(service): service for service, _checker, _config in CONFIG_CHECKS}
    try:
        names = sorted(os.listdir(parent))
    except FileNotFoundError:
        return []
    problems = []
    for name in names:
        service = next((s for prefix, s in prefixes.items() if name.startswith(prefix)), None)
        if service is None:
            continue
        path = os.path.join(parent, name)
        try:
            dir_fd = open_dir(path)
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
        problems.append(f"{path} was left by a config check of this deployment and may hold a copy of "
                        f"{service}configcheck: remove it with `rm -r {path}`")
    return problems


class Interrupted(Exception):
    pass


INTERRUPT_SIGNALS = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT, signal.SIGQUIT)


@contextlib.contextmanager
def config_check_interrupts():
    previous = {signum: signal.getsignal(signum) for signum in INTERRUPT_SIGNALS}
    stopped = False

    def handler(signum, _frame):
        for one in INTERRUPT_SIGNALS:
            signal.signal(one, signal.SIG_IGN)
        raise Interrupted(f"signal {signal.Signals(signum).name}")

    for signum in INTERRUPT_SIGNALS:
        signal.signal(signum, handler)
    try:
        yield
    except Interrupted:
        stopped = True
        raise
    finally:
        if not stopped:
            for signum, previous_handler in previous.items():
                signal.signal(signum, previous_handler)


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def make_status(classification, summary, **kwargs):
    payload = {"classification": classification, "summary": summary}
    payload.update(kwargs)
    return payload


def run_command(args, env=None, cwd=None):
    return subprocess.run(args, capture_output=True, text=True, env=env, cwd=cwd)


def mode_string(mode_bits):
    return format(mode_bits & 0o7777, "04o")


def sha256_file(path):
    data = pathlib.Path(path).read_bytes()
    return hashlib.sha256(data).hexdigest()


def stat_path(path):
    rendered = os.fspath(path)
    try:
        info = os.lstat(rendered)
    except FileNotFoundError:
        return {
            "path": rendered,
            "exists": False,
            "uid": None,
            "gid": None,
            "owner": "",
            "group": "",
            "mode": "",
            "mode_bits": 0,
            "size": 0,
            "file_type": "",
            "error": "not found",
        }
    mode_bits = statmod.S_IMODE(info.st_mode)
    if statmod.S_ISDIR(info.st_mode):
        file_type = "directory"
    elif statmod.S_ISREG(info.st_mode):
        file_type = "regular file"
    elif statmod.S_ISLNK(info.st_mode):
        file_type = "symbolic link"
    else:
        file_type = "other"
    owner = ""
    group = ""
    try:
        import pwd
        owner = pwd.getpwuid(info.st_uid).pw_name
    except Exception:  # noqa: BLE001
        owner = str(info.st_uid)
    try:
        import grp
        group = grp.getgrgid(info.st_gid).gr_name
    except Exception:  # noqa: BLE001
        group = str(info.st_gid)
    return {
        "path": rendered,
        "exists": True,
        "uid": info.st_uid,
        "gid": info.st_gid,
        "owner": owner,
        "group": group,
        "mode": mode_string(mode_bits),
        "mode_bits": mode_bits,
        "size": info.st_size,
        "file_type": file_type,
    }


def service_identity_is_accepted(effective_user, effective_group):
    return (effective_user, effective_group) == CURRENT_SUPPORTED_SERVICE_IDENTITY


def exec_start_problem(commands):
    """Why the unit does not start exactly the pinned binary with the pinned
    config, or None: one ExecStart, whose program (systemd's path=, what it
    runs) is the binary and whose argv is the binary and -config <path> (or
    --config, or either with =). systemctl show prints each command as
    { path=<program> ; argv[]=<words> ; ... }; with systemd's @ prefix argv[0]
    is only the name the program is given. A second -config, or a path that
    only contains the pinned one, would have ES read a config the checks
    above never judged. The signing key rotation applies the same rule
    (scripts/internal/remote_alpha_rotate_signing_keys.py,
    exec_start_problems)."""
    if len(commands) != 1:
        return f"service has {len(commands)} ExecStart commands, not one"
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
    allowed = [[BINARY_PATH, flag, CONFIG_PATH] for flag in ("-config", "--config")] + \
        [[BINARY_PATH, f"{flag}={CONFIG_PATH}"] for flag in ("-config", "--config")]
    if path != BINARY_PATH or argv not in allowed:
        return ("service ExecStart does not match the pinned binary/config path: it runs "
                f"{path} as {' '.join(argv) or '?'}, not {BINARY_PATH} with -config {CONFIG_PATH}")
    return None


def parse_systemctl_show():
    unit_name = SERVICE_NAME if SERVICE_NAME.endswith(".service") else SERVICE_NAME + ".service"
    proc = run_command(
        [
            "systemctl",
            "show",
            unit_name,
            "--property=ExecStart,User,Group,ActiveState,SubState,MainPID,FragmentPath,DropInPaths",
            "--no-pager",
        ]
    )
    fields = {
        "exec_start": "",
        "user": "",
        "group": "",
        "active_state": "",
        "sub_state": "",
        "main_pid": "",
        "fragment_path": "",
        "drop_in_paths": "",
        "effective_user": "root(default)",
        "effective_group": "root(default)",
    }
    if proc.returncode != 0:
        return make_status(
            "blocker",
            f"failed to inspect {unit_name} through systemctl show: {proc.stderr.strip() or proc.stdout.strip()}",
            **fields,
        )
    exec_starts = []
    for raw in proc.stdout.splitlines():
        key, _, value = raw.partition("=")
        value = value.strip()
        if key == "ExecStart":
            if value:
                exec_starts.append(value)
            fields["exec_start"] = "\n".join(exec_starts)
        elif key == "User":
            fields["user"] = value
            fields["effective_user"] = value or "root(default)"
        elif key == "Group":
            fields["group"] = value
            fields["effective_group"] = value or "root(default)"
        elif key == "ActiveState":
            fields["active_state"] = value
        elif key == "SubState":
            fields["sub_state"] = value
        elif key == "MainPID":
            fields["main_pid"] = value
        elif key == "FragmentPath":
            fields["fragment_path"] = value
        elif key == "DropInPaths":
            fields["drop_in_paths"] = value
    blockers = []
    if fields["fragment_path"] and fields["fragment_path"] != SERVICE_UNIT_PATH:
        blockers.append(f"service fragment path mismatch: {fields['fragment_path']}")
    problem = exec_start_problem(exec_starts)
    if problem:
        blockers.append(problem)
    if not service_identity_is_accepted(fields["effective_user"], fields["effective_group"]):
        blockers.append(
            "service identity is not the current supported binary-deployment posture: "
            f"expected es:es, got {fields['effective_user']}:{fields['effective_group']}"
        )
    if fields["active_state"] != "active" or fields["sub_state"] != "running":
        blockers.append(
            f"service is not active/running: {fields['active_state'] or 'unknown'}/{fields['sub_state'] or 'unknown'}"
        )
    if blockers:
        return make_status("blocker", blockers[0], blockers=blockers, **fields)
    return make_status(
        "pass",
        "es.service matches the pinned binary slice posture and preserves the current supported es:es service identity",
        blockers=[],
        **fields,
    )


def running_binary_status(main_pid, payload_sha256):
    """Whether es.service's main process runs the payload's es. /proc leads to
    the program the process started from, also once another file has taken
    its path, so this tells an ES that was never restarted onto the
    installed binary."""
    fields = {"main_pid": main_pid, "sha256": ""}
    try:
        fields["sha256"] = sha256_file(os.path.join(PROC_ROOT, main_pid, "exe"))
    except OSError as exc:
        return make_status(
            "blocker",
            f"could not read the binary of es.service's main process {main_pid or '(none)'} ({exc.strerror}): "
            "see systemctl status es.service, then run apply again",
            **fields,
        )
    if fields["sha256"] != payload_sha256:
        return make_status(
            "blocker",
            "es.service still runs another binary than the payload's es: restart es.service, then run apply again",
            **fields,
        )
    return make_status("pass", "es.service runs the payload's es", **fields)


def load_healthcheck_env():
    values = {}
    try:
        lines = pathlib.Path(HEALTHCHECK_ENV_PATH).read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return make_status("blocker", "healthcheck env file does not exist", path=HEALTHCHECK_ENV_PATH, values={})
    except Exception as exc:  # noqa: BLE001
        return make_status("blocker", f"failed to read healthcheck env file: {exc}", path=HEALTHCHECK_ENV_PATH, values={})
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    missing = [key for key in ("CA_CERT", "OPERATOR_CERT", "OPERATOR_KEY") if not values.get(key)]
    if missing:
        return make_status(
            "blocker",
            "healthcheck env is missing required validation inputs: " + ", ".join(missing),
            path=HEALTHCHECK_ENV_PATH,
            values=values,
        )
    return make_status("pass", "healthcheck env contains the required validation inputs", path=HEALTHCHECK_ENV_PATH, values=values)


def load_runtime_config():
    try:
        payload = json.loads(pathlib.Path(CONFIG_PATH).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return make_status("blocker", "ES config file does not exist", path=CONFIG_PATH, runtime={})
    except Exception as exc:  # noqa: BLE001
        return make_status("blocker", f"failed to read ES config: {exc}", path=CONFIG_PATH, runtime={})

    http = payload.get("http") or {}
    bind_address = str(http.get("bind_address") or "").strip()
    try:
        port = int(http.get("port") or 0)
    except Exception:  # noqa: BLE001
        port = 0
    runtime = {
        "bind_address": bind_address,
        "port": port,
        "health_url": f"https://{bind_address}:{port}/health" if bind_address and port > 0 else "",
        "contract_url": f"https://{bind_address}:{port}/v1/executions:contract" if bind_address and port > 0 else "",
    }
    if not bind_address or port <= 0:
        return make_status("blocker", "ES config is missing http.bind_address or http.port", path=CONFIG_PATH, runtime=runtime)
    return make_status("pass", "ES config contains the runtime probe endpoints for this slice", path=CONFIG_PATH, runtime=runtime)


def curl_command(env_values, *options):
    """curl with the operator's certificate, for one of ES's own URLs: -q
    first, so root's ~/.curlrc is not read; no proxy; HTTPS only; at most
    PROBE_TIMEOUT_SECONDS. The URL goes last, after options."""
    return [
        "curl",
        "-q",
        "--noproxy",
        "*",
        "--proto",
        "=https",
        "-sS",
        "-m",
        str(PROBE_TIMEOUT_SECONDS),
        "--cacert",
        env_values["CA_CERT"],
        "--cert",
        env_values["OPERATOR_CERT"],
        "--key",
        env_values["OPERATOR_KEY"],
        *options,
    ]


def run_curl(args):
    """curl's (exit status, stdout, stderr); a curl that outlives its own
    time limit is ended and reads as a failed probe."""
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=PROBE_TIMEOUT_SECONDS + 5)
    except subprocess.TimeoutExpired:
        return None, "", f"curl did not return within {PROBE_TIMEOUT_SECONDS + 5}s"
    return proc.returncode, proc.stdout, proc.stderr


def curl_probe(url, env_values):
    code, out, err = run_curl(curl_command(env_values, "-f", url))
    if code != 0:
        return make_status("blocker", f"curl probe failed for {url}: {err.strip() or out.strip()}", url=url)
    return make_status("pass", f"curl probe passed for {url}", url=url, response=out.strip())


def health_try(url, env_values):
    """One probe of ES's /health: (ready, what ES answered or why there is no
    answer). ES is ready when /health answers 200 with "status": "healthy"
    and "ready": true, the rule ES applies to a dependency's /health itself
    (checkReady in es/admission/service.go). ES answers /health with 200 also
    while it is not ready (handleHealth in es/api/server.go), so a 200
    alone is not enough."""
    code, out, err = run_curl(curl_command(env_values, "-w", "\n%{http_code}", url))
    if code != 0:
        return False, (err.strip() or out.strip() or f"curl exit status {code}")[:300]
    body, _, http_code = out.rpartition("\n")
    if http_code != "200":
        return False, f"HTTP {http_code or 'status missing'}: {body.strip()[:300]}"
    try:
        answer = json.loads(body)
    except ValueError:
        return False, f"HTTP 200 with an answer that is not JSON: {body.strip()[:300]}"
    if not isinstance(answer, dict) or answer.get("status") != "healthy" or answer.get("ready") is not True:
        return False, f"HTTP 200 but not ready: {body.strip()[:300]}"
    return True, body.strip()


def wait_for_health(url, env_values):
    """Probe ES's /health until ES answers it as ready or HEALTH_WAIT_SECONDS
    have passed; a try that starts at or after the deadline is the last. A
    pass or a blocker that records the tries and the seconds waited."""
    started = time.monotonic()
    deadline = started + HEALTH_WAIT_SECONDS
    tries = 0
    while True:
        tries += 1
        ready, seen = health_try(url, env_values)
        waited = round(time.monotonic() - started, 1)
        fields = {"url": url, "tries": tries, "waited_seconds": waited, "wait_limit_seconds": HEALTH_WAIT_SECONDS}
        counted = f"{tries} {'try' if tries == 1 else 'tries'}"
        if ready:
            return make_status("pass", f"ES answered {url} as ready after {counted} in {waited}s", response=seen, **fields)
        if time.monotonic() >= deadline:
            return make_status(
                "blocker",
                f"ES did not answer {url} as ready within {HEALTH_WAIT_SECONDS}s ({counted}); last: {seen}",
                last_answer=seen,
                **fields,
            )
        time.sleep(min(HEALTH_RETRY_SECONDS, max(deadline - time.monotonic(), 0)))


def expected_installed_owner():
    try:
        import pwd
        return pwd.getpwuid(os.geteuid()).pw_name
    except Exception:  # noqa: BLE001
        return str(os.geteuid())


def expected_installed_group():
    try:
        import grp
        return grp.getgrgid(os.getegid()).gr_name
    except Exception:  # noqa: BLE001
        return str(os.getegid())


def file_payload_status(path, expected_mode, expected_owner=None, expected_group=None):
    meta = stat_path(path)
    payload = {
        "path": os.fspath(path),
        "exists": meta["exists"],
        "owner": meta["owner"],
        "group": meta["group"],
        "mode": meta["mode"],
        "size": meta["size"],
        "sha256": "",
    }
    if not meta["exists"]:
        return make_status("blocker", f"path does not exist: {path}", **payload)
    if meta["file_type"] != "regular file":
        return make_status("blocker", f"path is not a regular file: {path}", **payload)
    payload["sha256"] = sha256_file(path)
    differences = []
    if expected_owner is not None and meta["owner"] != expected_owner:
        differences.append(f"owner differs from expected {expected_owner} (found {meta['owner']})")
    if expected_group is not None and meta["group"] != expected_group:
        differences.append(f"group differs from expected {expected_group} (found {meta['group']})")
    if meta["mode"] != expected_mode:
        differences.append(f"mode differs from expected {expected_mode}")
    if differences:
        return make_status("warning", f"path {'; '.join(differences)}: {path}", **payload)
    return make_status("pass", f"file metadata captured for {path}", **payload)


def load_staged_payload(repo_root):
    payload_dir = repo_root / "payload"
    es_path = payload_dir / "es"
    runtime_path = payload_dir / "es-runtime-support"
    provenance_path = payload_dir / "build-provenance.json"
    if not es_path.exists() or not runtime_path.exists():
        return None, make_status("blocker", "staged payload binaries are missing from the sealed helper payload directory; "
                                 "root on the box builds nothing: build the payload with the stage step, which builds "
                                 "it unprivileged, from a new clone of the commit in a build root of its own")
    missing = [checker for _service, checker, _config in CONFIG_CHECKS if not (payload_dir / checker).exists()]
    if missing:
        return None, make_status("blocker", "staged payload config checks are missing from the sealed helper payload directory: " + ", ".join(missing))
    provenance = {}
    if provenance_path.exists():
        try:
            provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            return None, make_status("blocker", f"staged build provenance is malformed: {exc}")
    sums = provenance.get("sha256") if isinstance(provenance, dict) else None
    if not isinstance(sums, dict):
        return None, make_status(
            "blocker", "staged build provenance has no SHA-256 record for the payload's config checks")
    config_checks = {}
    for _service, checker, _config in CONFIG_CHECKS:
        try:
            blob = (payload_dir / checker).read_bytes()
        except OSError as exc:
            return None, make_status("blocker", f"staged payload config check {checker} could not be read: {exc}")
        if sums.get(checker) != hashlib.sha256(blob).hexdigest():
            return None, make_status("blocker", f"the payload file {checker} does not match its build-provenance.json SHA-256")
        config_checks[checker] = blob
    return {
        "es_path": es_path,
        "runtime_path": runtime_path,
        "config_checks": config_checks,
        "provenance": provenance,
    }, make_status("pass", "loaded staged linux/amd64 payload binaries")


def discover_payload():
    """The staged payload. Root on the box never builds one: the stage step
    builds it unprivileged, in the hermetic build of the build inputs block
    (scripts/internal/remote_alpha_deploy_es_binaries_build.py)."""
    return load_staged_payload(REPO_ROOT)


def run_config_checks(payload):
    """Run each config check of the payload on the config it judges, as the
    service's account with no other groups, with an environment of its own.
    Each program is written into a new root:<service> 0750 folder under
    checker_parent() and started there, and the folder is removed at once,
    also when the check fails, times out or a signal stops this tool. A
    config the new binary would refuse, a check that cannot run, and an
    account that is missing, root or cannot be used are blockers."""
    results = {}
    with config_check_interrupts():
        for service, checker, config_path in CONFIG_CHECKS:
            fields = {"config_path": config_path, "checker": checker}
            if payload is None:
                results[service] = make_status("not_observed", "no payload, so the config check did not run", **fields)
                continue
            try:
                account = checker_account(service)
                gid = group_id(service)
            except AccountRefusal as exc:
                results[service] = make_status("blocker", f"the config check {checker} could not run: {exc}", **fields)
                continue
            as_account = {} if account is None else {"user": account[0], "group": account[1], "extra_groups": []}
            folders = {}
            try:
                blob = payload["config_checks"][checker]
                if not isinstance(blob, (bytes, bytearray)):
                    blob = pathlib.Path(blob).read_bytes()
                folder = new_check_folder(checker_parent(), gid, folders, check_prefix(service))
                checker_path = os.path.join(folder, checker)
                write_checker_file(checker_path, bytes(blob), gid)
                proc = subprocess.run([checker_path, config_path], capture_output=True, text=True,
                                      env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=60, check=False, **as_account)
            except subprocess.TimeoutExpired:
                results[service] = make_status(
                    "blocker",
                    f"the config check {checker} did not finish within 60 s; check that {config_path} is readable "
                    "and that the check finishes, then run again",
                    **fields,
                )
                continue
            except (OSError, subprocess.SubprocessError) as exc:
                results[service] = make_status(
                    "blocker",
                    f"the config check {checker} could not run: {exc}; check that {checker_parent()} is a root-owned "
                    "folder that allows programs to run (not mounted noexec), then run again",
                    **fields,
                )
                continue
            finally:
                for one, dir_fd in folders.items():
                    try:
                        shutil.rmtree(one, ignore_errors=True)
                    except OSError:
                        pass
                    if dir_fd is not None:
                        try:
                            os.close(dir_fd)
                        except OSError:
                            pass
            if proc.returncode == 0:
                results[service] = make_status("pass", f"the new {service} accepts {config_path}", **fields)
                continue
            if proc.returncode < 0:
                # A check that a signal ended gave no verdict on the config.
                results[service] = make_status(
                    "blocker",
                    f"the config check {checker} was ended by signal {-proc.returncode}, so nothing is installed",
                    exit_status=proc.returncode,
                    **fields,
                )
                continue
            reason = (proc.stderr.strip() or proc.stdout.strip() or f"exit status {proc.returncode}")[:600]
            for one in folders:
                reason = reason.replace(one, "<check folder>")
            results[service] = make_status(
                "blocker",
                f"the new {service} would refuse {config_path}, so nothing is installed: {reason}",
                exit_status=proc.returncode,
                **fields,
            )
    return results


def compute_check_summary():
    payload, payload_status = discover_payload()
    config_check_status = run_config_checks(payload)
    try:
        left_check_folders = left_check_folder_problems()
    except OSError as exc:
        left_check_folders = [f"cannot look for folders a config check left: {exc}"]
    service_status = parse_systemctl_show()
    runtime_config_status = load_runtime_config()
    health_env_status = load_healthcheck_env()
    expected_owner = expected_installed_owner()
    expected_group = expected_installed_group()
    binary_status = file_payload_status(BINARY_PATH, "0755", expected_owner, expected_group)
    runtime_status = file_payload_status(RUNTIME_SUPPORT_PATH, "0755", expected_owner, expected_group)
    local_binary_status = None
    local_runtime_status = None
    deployment_needed = False
    warnings = []
    blockers = []
    build_provenance = {}

    if payload is None:
        blockers.append({"scope": "local_payload", "summary": payload_status["summary"]})
        local_binary_status = make_status("blocker", "local es payload is unavailable", path="")
        local_runtime_status = make_status("blocker", "local runtime-support payload is unavailable", path="")
    else:
        build_provenance = payload.get("provenance", {})
        local_binary_status = file_payload_status(payload["es_path"], "0755")
        local_runtime_status = file_payload_status(payload["runtime_path"], "0755")
        if local_binary_status["classification"] == "blocker":
            blockers.append({"scope": "local_es_payload", "summary": local_binary_status["summary"]})
        if local_runtime_status["classification"] == "blocker":
            blockers.append({"scope": "local_runtime_support_payload", "summary": local_runtime_status["summary"]})

    for scope, status in [
        ("service_posture", service_status),
        ("runtime_config", runtime_config_status),
        ("healthcheck_env", health_env_status),
        ("live_es_binary", binary_status),
        ("live_runtime_support_binary", runtime_status),
    ] + [(f"{service}_config_check", config_check_status[service]) for service, _checker, _config in CONFIG_CHECKS]:
        if status["classification"] == "blocker":
            blockers.append({"scope": scope, "summary": status["summary"]})
    for problem in left_check_folders:
        blockers.append({"scope": "config_check_folders", "summary": problem})

    if payload is not None and binary_status["classification"] != "blocker" and runtime_status["classification"] != "blocker":
        hash_mismatch = (
            local_binary_status.get("sha256") != binary_status.get("sha256")
            or local_runtime_status.get("sha256") != runtime_status.get("sha256")
        )
        metadata_differences = []
        for label, status in [("es", binary_status), ("es-runtime-support", runtime_status)]:
            if status["classification"] == "warning":
                metadata_differences.append(
                    f"{label}: {status['summary']} (owner {status['owner']}, group {status['group']}, mode {status['mode']})"
                )
        deployment_needed = hash_mismatch or bool(metadata_differences)
        if deployment_needed:
            if metadata_differences:
                detail = "; ".join(metadata_differences)
                summary = (
                    "live ES/runtime-helper does not match the expected installed binary state "
                    f"(repo-owned linux/amd64 payload, owner {expected_owner}, group {expected_group}, mode 0755) "
                    f"and binary deployment is needed: {detail}"
                )
            else:
                summary = "live ES/runtime-helper hashes differ from the current repo-owned linux/amd64 payload and binary deployment is needed"
            warnings.append({"scope": "deployment_needed", "summary": summary})

    dirty_worktree = bool(build_provenance.get("dirty_worktree"))
    if dirty_worktree:
        warnings.append(
            {
                "scope": "dirty_worktree",
                "summary": "local build provenance shows a dirty-worktree snapshot was used to produce the candidate payload",
            }
        )

    plan = {
        "deployment_needed": deployment_needed,
        "apply_ready": not blockers,
        "restart_required_in_apply_mode": deployment_needed,
        "service_identity_matches_current_supported_posture": service_status.get("effective_user") == "es"
        and service_status.get("effective_group") == "es",
        "target_paths": [BINARY_PATH, RUNTIME_SUPPORT_PATH],
        "backup_parent_dir": BACKUP_ROOT_DIR,
        "blockers": blockers,
        "warnings": warnings,
    }

    overall = "blocker" if blockers else ("warning" if warnings else "pass")
    summary = {
        "schema_version": SCHEMA_VERSION,
        "mode": {
            "name": "check_only",
            "non_mutating": True,
            "explicit_apply_required": True,
        },
        "proof": {
            "check_only_is_not_proof": True,
            "host_mutation_performed": False,
        },
        "service": {
            "name": SERVICE_NAME,
            "binary_path": BINARY_PATH,
            "runtime_support_path": RUNTIME_SUPPORT_PATH,
            "config_path": CONFIG_PATH,
            "healthcheck_env_path": HEALTHCHECK_ENV_PATH,
            "service_unit_path": SERVICE_UNIT_PATH,
        },
        "build_provenance": build_provenance,
        "local_artifacts": {
            "es": local_binary_status,
            "runtime_support": local_runtime_status,
        },
        "live_targets": {
            "es": binary_status,
            "runtime_support": runtime_status,
            "config": {
                "path": CONFIG_PATH,
                "sha256": sha256_file(CONFIG_PATH) if pathlib.Path(CONFIG_PATH).exists() else "",
            },
        },
        "validation": {
            "es_service_posture": service_status,
            "runtime_config": runtime_config_status,
            "healthcheck_env": health_env_status,
            "config_checks": config_check_status,
        },
        "plan": plan,
        "blockers": blockers,
        "warnings": warnings,
        "not_claimed": {
            "service_user_change": True,
            "staging_or_results_ownership_change": True,
            "config_or_tls_rewrite": True,
            "governed_proof": True,
            "nomad_task_user_model_change": True,
            "runtime_helper_design_change": True,
            "vault_runtime_handoff_change": True,
        },
        "result": {
            "status": overall,
            "ok": not blockers,
            "non_mutating": True,
        },
        "overall_classification": overall,
    }
    return summary, payload


def write_json(path, payload):
    """Writes a report (the apply summary, the pre-apply snapshot; neither
    is secret) as mode 0644 whatever root's umask, so the SSH user the
    staged wrapper runs as can fetch the summary from its own 0700 artifact
    folder. O_NOFOLLOW refuses a symbolic link at path. A hard link there
    is a regular file, so the write goes into the file it links to and
    fchmod makes that file 0644; only root and the user who ran sudo can
    make one, since the folder passed remote_alpha_prepare_output_dir."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        os.fchmod(handle.fileno(), 0o644)
        handle.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")


def install_binary(source_path, dest_path):
    dest = pathlib.Path(dest_path)
    temp_fd, temp_name = tempfile.mkstemp(prefix=f".{dest.name}.codex-", dir=os.fspath(dest.parent))
    os.close(temp_fd)
    temp_path = pathlib.Path(temp_name)
    shutil.copyfile(os.fspath(source_path), os.fspath(temp_path))
    os.chmod(os.fspath(temp_path), 0o755)
    try:
        os.chown(os.fspath(temp_path), 0, 0)
    except PermissionError:
        if os.geteuid() == 0:
            raise
    os.replace(os.fspath(temp_path), os.fspath(dest))


def create_backup(summary):
    backup_dir = pathlib.Path(BACKUP_ROOT_DIR) / ("es-binary-deployment-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    backup_dir.mkdir(parents=True, exist_ok=False)
    pre_apply = {
        "created_at": utc_now(),
        "service": summary["validation"]["es_service_posture"],
        "live_targets": summary["live_targets"],
        "config_sha256": summary["live_targets"]["config"]["sha256"],
    }
    shutil.copyfile(BINARY_PATH, backup_dir / "es.pre-apply")
    shutil.copyfile(RUNTIME_SUPPORT_PATH, backup_dir / "es-runtime-support.pre-apply")
    write_json(backup_dir / "pre-apply-snapshot.json", pre_apply)
    return {
        "status": "created",
        "path": os.fspath(backup_dir),
        "pre_apply_snapshot": os.fspath(backup_dir / "pre-apply-snapshot.json"),
        "pre_apply_es_binary_copy": os.fspath(backup_dir / "es.pre-apply"),
        "pre_apply_runtime_support_copy": os.fspath(backup_dir / "es-runtime-support.pre-apply"),
        "rollback_notes": [
            f"Install {backup_dir / 'es.pre-apply'} back to {BINARY_PATH} as root:root mode 0755.",
            f"Install {backup_dir / 'es-runtime-support.pre-apply'} back to {RUNTIME_SUPPORT_PATH} as root:root mode 0755.",
            f"Restart {SERVICE_NAME if SERVICE_NAME.endswith('.service') else SERVICE_NAME + '.service'} once after restoring the old binaries.",
        ],
    }


def run_apply():
    check_summary, payload = compute_check_summary()
    deployment_needed = check_summary["plan"]["deployment_needed"]
    backup = {"status": "not_created", "path": "", "rollback_notes": []}

    summary = json.loads(json.dumps(check_summary))
    summary["mode"] = {
        "name": "apply",
        "non_mutating": False,
        "explicit_apply_required": True,
    }
    summary["proof"] = {
        "check_only_is_not_proof": False,
        "host_mutation_performed": False,
    }

    if check_summary["blockers"]:
        summary["result"] = {
            "status": "blocker",
            "ok": False,
            "non_mutating": True,
        }
        summary["overall_classification"] = "blocker"
        summary["backup"] = backup
        return summary

    if deployment_needed:
        backup = create_backup(check_summary)
        install_binary(payload["es_path"], BINARY_PATH)
        install_binary(payload["runtime_path"], RUNTIME_SUPPORT_PATH)
        unit_name = SERVICE_NAME if SERVICE_NAME.endswith(".service") else SERVICE_NAME + ".service"
        restart_proc = run_command(["systemctl", "restart", unit_name])
        if restart_proc.returncode != 0:
            summary["blockers"] = summary.get("blockers", []) + [
                {"scope": "service_restart", "summary": restart_proc.stderr.strip() or restart_proc.stdout.strip() or "systemctl restart failed"}
            ]
            summary["backup"] = backup
            summary["proof"]["host_mutation_performed"] = True
            summary["result"] = {"status": "blocker", "ok": False, "non_mutating": False}
            summary["overall_classification"] = "blocker"
            return summary

    # Apply reports pass only for an ES it has seen ready on the payload's
    # binary, also when the binaries were in place already and it changed and
    # restarted nothing: the apply that installed them may have ended before
    # ES ran them. A probe that cannot run is a blocker, never a pass. The
    # contract is probed once ES answers /health as ready, and the unit is
    # read after that wait, not in the second of the restart.
    runtime_config_status = load_runtime_config()
    health_env = load_healthcheck_env()
    if health_env["classification"] != "pass":
        not_probed = f"ES could not be probed: {health_env['summary']}"
        health_status = make_status("blocker", not_probed)
        contract_status = make_status("blocker", not_probed)
    elif runtime_config_status["classification"] != "pass":
        not_probed = f"ES could not be probed: {runtime_config_status['summary']}"
        health_status = make_status("blocker", not_probed)
        contract_status = make_status("blocker", not_probed)
    else:
        health_status = wait_for_health(runtime_config_status["runtime"]["health_url"], health_env["values"])
        if health_status["classification"] == "pass":
            contract_status = curl_probe(runtime_config_status["runtime"]["contract_url"], health_env["values"])
        else:
            contract_status = make_status("blocker", "contract probe skipped because ES did not answer /health as ready")
    service_status = parse_systemctl_show()

    live_es = file_payload_status(BINARY_PATH, "0755")
    live_runtime = file_payload_status(RUNTIME_SUPPORT_PATH, "0755")
    payload_es_sha256 = check_summary["local_artifacts"]["es"].get("sha256")
    running_es = running_binary_status(service_status["main_pid"], payload_es_sha256)

    post_blockers = []
    for scope, status in [
        ("service_posture", service_status),
        ("health", health_status),
        ("contract", contract_status),
        ("live_es_binary", live_es),
        ("live_runtime_support_binary", live_runtime),
        ("running_es_binary", running_es),
    ]:
        if status["classification"] == "blocker":
            post_blockers.append({"scope": scope, "summary": status["summary"]})
    if live_es.get("sha256") != payload_es_sha256:
        post_blockers.append({"scope": "live_es_binary", "summary": "live es binary hash does not match the deployed payload"})
    if live_runtime.get("sha256") != check_summary["local_artifacts"]["runtime_support"].get("sha256"):
        post_blockers.append({"scope": "live_runtime_support_binary", "summary": "live runtime-support hash does not match the deployed payload"})

    summary["proof"]["host_mutation_performed"] = deployment_needed
    summary["backup"] = backup
    summary["changed_paths"] = [BINARY_PATH, RUNTIME_SUPPORT_PATH] if deployment_needed else []
    summary["live_targets"]["es"] = live_es
    summary["live_targets"]["runtime_support"] = live_runtime
    summary["post_apply_validation"] = {
        "es_service_posture": service_status,
        "runtime_config": runtime_config_status,
        "health": health_status,
        "contract": contract_status,
        "running_es_binary": running_es,
    }
    summary["blockers"] = post_blockers
    summary["result"] = {
        "status": "blocker" if post_blockers else "pass",
        "ok": not post_blockers,
        "non_mutating": not deployment_needed,
    }
    summary["overall_classification"] = "blocker" if post_blockers else "pass"
    return summary


def main():
    try:
        if MODE == "check_only":
            summary, _payload = compute_check_summary()
            print(json.dumps(summary, indent=2, sort_keys=True))
            raise SystemExit(1 if summary["overall_classification"] == "blocker" else 0)
        summary = run_apply()
        pathlib.Path(SUMMARY_PATH).parent.mkdir(parents=True, exist_ok=True)
        try:
            write_json(SUMMARY_PATH, summary)
        except OSError as exc:
            # The summary is the one record of the backup, so its path goes to
            # the operator here instead.
            backup = (summary.get("backup") or {}).get("path") or "none"
            sys.stderr.write(
                f"remote alpha ES binary deployment: could not write the apply summary {SUMMARY_PATH} ({exc.strerror}); "
                f"apply ended as {summary['overall_classification']} and its backup is {backup}\n"
            )
            raise SystemExit(1)
        # Last on stdout, and only now: the wrapper takes the file at this path
        # for this run's summary when apply names it.
        print(SUMMARY_PATH)
        raise SystemExit(1 if summary["overall_classification"] == "blocker" else 0)
    except Interrupted as exc:
        sys.stderr.write(
            f"remote alpha ES binary deployment refused: {exc} before any change; nothing was changed\n")
        raise SystemExit(1)


main()
PY
}

remote_alpha_deploy_es_binaries_take_start_permit() {
  local permit_path=""
  local have_permit="false"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --helper-started-permit)
        if [[ -z "${2:-}" ]]; then
          echo "--helper-started-permit needs a path" >&2
          return 2
        fi
        permit_path="$2"
        have_permit="true"
        shift 2
        ;;
      *)
        shift
        ;;
    esac
  done
  if [[ "${have_permit}" == "true" ]]; then
    rmdir -- "${permit_path}" || return 1
  fi
}

remote_alpha_deploy_es_binaries_host_main() {
  remote_alpha_deploy_es_binaries_take_start_permit "$@" || return $?
  remote_alpha_deploy_es_binaries_require_pinned_slice_inputs || return 1
  remote_alpha_deploy_es_binaries_defaults
  remote_alpha_deploy_es_binaries_parse_host_args "$@" || return $?
  if [[ "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_SHOW_HELP}" == "true" ]]; then
    return 0
  fi

  remote_alpha_deploy_es_binaries_require_root || return 1
  remote_alpha_deploy_es_binaries_require_health_wait || return 1
  remote_alpha_deploy_es_binaries_require_command python3 || return 1
  remote_alpha_prepare_output_dir "$(dirname "${REMOTE_ALPHA_SUMMARY_PATH}")" || return 1
  # Only apply writes backups; check-only must leave the backup root alone.
  if [[ "${REMOTE_ALPHA_OPERATION_MODE}" == "apply" ]]; then
    remote_alpha_prepare_output_dir "${remote_alpha_deploy_es_binaries_backup_root_dir}" || return 1
  fi
  remote_alpha_deploy_es_binaries_python
}

remote_alpha_deploy_es_binaries_stage_defaults() {
  remote_alpha_deploy_es_binaries_init_expected_slice_inputs
  REMOTE_ALPHA_OPERATION_MODE="check_only"
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$$"
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_OUTPUT_DIR=""
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_CHECK_OUTPUT_PATH=""
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_APPLY_SUMMARY_OUTPUT_PATH=""
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_PROVENANCE_OUTPUT_PATH=""
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_STAGE_ROOT="${remote_alpha_deploy_es_binaries_remote_stage_root_default}"
  # Empty means the run's artifact folder (stage_main).
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_SUMMARY_PATH=""
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_BIN="${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_BIN:-ssh}"
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SCP_BIN="${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SCP_BIN:-scp}"
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE="${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE:-noninteractive}"
}

remote_alpha_deploy_es_binaries_stage_validate_sudo_mode() {
  case "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE}" in
    noninteractive|interactive)
      ;;
    *)
      echo "unsupported sudo mode: ${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE}" >&2
      return 1
      ;;
  esac
}

remote_alpha_deploy_es_binaries_stage_parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --ssh-target)
        if [[ -z "${2:-}" || "${2:-}" == -* ]]; then
          echo "--ssh-target needs a user and host" >&2
          return 2
        fi
        REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET="$2"
        shift 2
        ;;
      --check-only|--dry-run)
        REMOTE_ALPHA_OPERATION_MODE="check_only"
        shift
        ;;
      --apply)
        REMOTE_ALPHA_OPERATION_MODE="apply"
        shift
        ;;
      --run-id)
        REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_RUN_ID="$2"
        shift 2
        ;;
      --output-dir)
        REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_OUTPUT_DIR="$2"
        shift 2
        ;;
      --check-output)
        REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_CHECK_OUTPUT_PATH="$2"
        shift 2
        ;;
      --apply-summary-output)
        REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_APPLY_SUMMARY_OUTPUT_PATH="$2"
        shift 2
        ;;
      --helper-staging-record-output|--provenance-output)
        REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_PROVENANCE_OUTPUT_PATH="$2"
        shift 2
        ;;
      --remote-summary-path)
        REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_SUMMARY_PATH="$2"
        shift 2
        ;;
      --interactive-sudo)
        REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE="interactive"
        shift
        ;;
      --keep-staging-on-failure)
        REMOTE_ALPHA_DEPLOY_ES_BINARIES_KEEP_STAGING_ON_FAILURE="true"
        shift
        ;;
      --help|-h)
        REMOTE_ALPHA_DEPLOY_ES_BINARIES_SHOW_HELP="true"
        remote_alpha_deploy_es_binaries_usage
        return 0
        ;;
      *)
        echo "unknown argument: $1" >&2
        remote_alpha_deploy_es_binaries_usage >&2
        return 2
        ;;
    esac
  done

  remote_alpha_deploy_es_binaries_stage_validate_sudo_mode || return 1
  if [[ -z "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET:-}" ]]; then
    echo "--ssh-target is required" >&2
    return 2
  fi
}

remote_alpha_deploy_es_binaries_stage_finalize_paths() {
  if [[ -z "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_OUTPUT_DIR}" ]]; then
    REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_OUTPUT_DIR="${remote_alpha_deploy_es_binaries_default_output_dir}"
  fi
  if [[ -z "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_CHECK_OUTPUT_PATH}" ]]; then
    REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_CHECK_OUTPUT_PATH="${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_OUTPUT_DIR}/es-binary-deployment-check-only.json"
  fi
  if [[ -z "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_APPLY_SUMMARY_OUTPUT_PATH}" ]]; then
    REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_APPLY_SUMMARY_OUTPUT_PATH="${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_OUTPUT_DIR}/es-binary-deployment-apply-summary.json"
  fi
  if [[ -z "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_PROVENANCE_OUTPUT_PATH}" ]]; then
    REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_PROVENANCE_OUTPUT_PATH="${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_OUTPUT_DIR}/es-binary-deployment-helper-staging-record.json"
  fi
}

remote_alpha_deploy_es_binaries_stage_ensure_parent_dir() {
  local path=$1
  mkdir -p "$(dirname "${path}")"
}

remote_alpha_deploy_es_binaries_stage_required_upload_paths() {
  printf '%s\n' \
    "scripts/remote_alpha_deploy_es_binaries.sh" \
    "scripts/internal/remote_alpha_deploy_es_binaries.sh" \
    "payload/es" \
    "payload/es-runtime-support" \
    "payload/esconfigcheck" \
    "payload/agsconfigcheck" \
    "payload/egsconfigcheck" \
    "payload/build-provenance.json"
}

remote_alpha_deploy_es_binaries_stage_git_commit() {
  if command -v git >/dev/null 2>&1; then
    git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || true
    return 0
  fi
  printf '\n'
}

remote_alpha_deploy_es_binaries_stage_git_status_short() {
  if command -v git >/dev/null 2>&1; then
    git -C "${REPO_ROOT}" status --short 2>/dev/null || true
    return 0
  fi
  printf '\n'
}

remote_alpha_deploy_es_binaries_stage_make_local_payload_tree() {
  local payload_dir=$1
  shift
  # Any further arguments go to the build (the upload tree passes --scripts).
  # Called as `if ! remote_alpha_deploy_es_binaries_stage_make_local_upload_tree`,
  # where Bash ignores set -e: each step returns on failure itself, and the
  # last step's status is the function's.
  #
  # The deployment stages commit HEAD of this clone. The payload is built by
  # this clone's scripts/internal/remote_alpha_deploy_es_binaries_build.py,
  # whose build is the AGS and ES upgrades' hermetic build (their shared
  # build inputs block): go and git work only in a new build root of its own,
  # with a new clone of the commit and new Go folders, modules come only as
  # the commit's go.sum pins them, and it refuses this clone when its tracked
  # files are not the commit's, or when another account could change its
  # .git, the Go toolchain, the temporary folder or the payload folder's
  # place. Untracked and ignored files (the default output folder .out among
  # them) never reach go. Every binary's build info must be a clean build of
  # the commit with exactly the build's settings. It makes payload_dir
  # itself, which must not exist yet, and writes build-provenance.json there.
  # With --scripts the build also writes the deployment's two scripts, which
  # root runs on the box, and scripts/internal/remote_alpha_output_dir.sh,
  # whose function the batches that check the host's artifact folder run
  # (root's install among them), from its clone of the commit into scripts/
  # next to payload_dir, so that root receives the commit's scripts and
  # output folder check, never this clone's worktree copies (RT95-2 of the
  # red-team of PR 95, C95-1 of its rechecks).
  local go_program commit
  go_program="$(command -v go)" || return 1
  commit="$(remote_alpha_deploy_es_binaries_stage_git_commit)" || return 1
  if (LC_ALL=C; [[ ! "${commit}" =~ ^[0-9a-f]{40}$ ]]); then
    echo "remote alpha ES binary deployment refused: ${REPO_ROOT} is not a git clone with a commit to deploy" >&2
    return 1
  fi
  # The staging record names this commit, the one handed to the build: HEAD
  # is read once, since a second read after the build could name a commit
  # other than the one built (S95-4 of the audit of PR 95).
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_GIT_COMMIT="${commit}"
  python3 -I -B "${REPO_ROOT}/scripts/internal/remote_alpha_deploy_es_binaries_build.py" build \
    --out "${payload_dir}" --commit "${commit}" --go "${go_program}" "$@" >/dev/null
}

remote_alpha_deploy_es_binaries_stage_make_local_upload_tree() {
  local upload_dir=$1

  # Called as `if ! ...`, where Bash ignores set -e: each step returns on
  # failure itself, and the payload step's status is the function's. The
  # build writes both the payload and the deployment's scripts (--scripts),
  # all from its own clone of the commit; nothing is copied from this
  # clone's worktree. The upload folder is the payload folder's place,
  # which the build refuses when its group or others may write it, so it is
  # made 0700 whatever the caller's umask (S95-1 of the audit of PR 95).
  mkdir -m 0700 "${upload_dir}" || return 1
  remote_alpha_deploy_es_binaries_stage_make_local_payload_tree "${upload_dir}/payload" --scripts
}

remote_alpha_deploy_es_binaries_stage_validate_local_upload_tree() {
  local upload_dir=$1
  local -a missing=()
  local relative_path

  while IFS= read -r relative_path; do
    if [[ -z "${relative_path}" ]]; then
      continue
    fi
    if [[ ! -f "${upload_dir}/${relative_path}" ]]; then
      missing+=("${relative_path}")
    fi
  done < <(remote_alpha_deploy_es_binaries_stage_required_upload_paths)

  if (( ${#missing[@]} == 0 )); then
    return 0
  fi

  local joined_missing
  joined_missing="$(IFS=', '; printf '%s' "${missing[*]}")"
  printf 'local staged ES binary deployment upload tree is missing required files: %s\n' "${joined_missing}" >&2
  return 1
}

remote_alpha_deploy_es_binaries_stage_local_file_meta() {
  local output_path=$1
  shift

  python3 -I - "$output_path" "$@" <<'PY'
import hashlib
import json
import pathlib
import sys

output_path = pathlib.Path(sys.argv[1])
files = []
for raw_path in sys.argv[2:]:
    path = pathlib.Path(raw_path)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    files.append({"path": str(path), "sha256": digest})

output_path.write_text(json.dumps(files, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
}

remote_alpha_deploy_es_binaries_stage_ssh() {
  "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_BIN}" "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET}" "$@"
}

remote_alpha_deploy_es_binaries_stage_ssh_with_tty() {
  "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_BIN}" -tt "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET}" "$@"
}

remote_alpha_deploy_es_binaries_stage_build_remote_bash_command() {
  local script=$1
  shift

  python3 -I - "${script}" "$@" <<'PY'
import shlex
import sys

parts = ["/bin/bash", "-c", sys.argv[1], "remote-alpha-stage", *sys.argv[2:]]
print(" ".join(shlex.quote(part) for part in parts))
PY
}

remote_alpha_deploy_es_binaries_stage_build_remote_batch_command() {
  python3 -I - "$@" <<'PY'
import shlex
import sys

parts = ["/bin/bash", "-s", "--", *sys.argv[1:]]
print(" ".join(shlex.quote(part) for part in parts))
PY
}

remote_alpha_deploy_es_binaries_stage_run_remote_batch() {
  local script=$1
  shift
  local remote_command

  remote_command="$(remote_alpha_deploy_es_binaries_stage_build_remote_batch_command "$@")" || return 1
  remote_alpha_deploy_es_binaries_stage_ssh "${remote_command}" <<<"${script}"
}

remote_alpha_deploy_es_binaries_stage_run_remote_batch_with_tty() {
  local script=$1
  shift
  local remote_command

  remote_command="$(remote_alpha_deploy_es_binaries_stage_build_remote_bash_command "${script}" "$@")"
  remote_alpha_deploy_es_binaries_stage_ssh_with_tty "${remote_command}"
}

remote_alpha_deploy_es_binaries_stage_scp() {
  "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SCP_BIN}" "$@"
}

remote_alpha_deploy_es_binaries_stage_note_blocker() {
  local message=$1
  if [[ -z "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_BLOCKER_DETAIL}" ]]; then
    REMOTE_ALPHA_DEPLOY_ES_BINARIES_BLOCKER_DETAIL="${message}"
  fi
}

remote_alpha_deploy_es_binaries_stage_note_sudo_unavailable() {
  local message=$1
  REMOTE_ALPHA_DEPLOY_ES_BINARIES_SUDO_UNAVAILABLE="true"
  REMOTE_ALPHA_DEPLOY_ES_BINARIES_FAILURE_CLASSIFICATION="sudo_unavailable"
  remote_alpha_deploy_es_binaries_stage_note_blocker "${message}"
}

remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error() {
  local message=$1
  REMOTE_ALPHA_DEPLOY_ES_BINARIES_WRAPPER_TOOLING_ERROR="true"
  if [[ "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_FAILURE_CLASSIFICATION}" != "sudo_unavailable" ]]; then
    REMOTE_ALPHA_DEPLOY_ES_BINARIES_FAILURE_CLASSIFICATION="wrapper_tooling_error"
  fi
  remote_alpha_deploy_es_binaries_stage_note_blocker "${message}"
}

remote_alpha_deploy_es_binaries_stage_noninteractive_sudo_preflight() {
  remote_alpha_deploy_es_binaries_stage_run_remote_batch \
    'set -euo pipefail
sudo -n true >/dev/null 2>&1'
}

# The upload and artifact folders sit in /tmp under names others can guess, so
# each is made fresh and private (mkdir without -p fails if anyone planted it
# first) before root copies helpers out of it or the Mac trusts what it holds.
remote_alpha_deploy_es_binaries_stage_remote_prepare_upload_root() {
  remote_alpha_deploy_es_binaries_stage_run_remote_batch \
    'set -euo pipefail
upload_root=$1
rm -rf -- "${upload_root}"
mkdir -m 0700 -- "${upload_root}"
mkdir -p -- "${upload_root}/scripts/internal" "${upload_root}/payload"' \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_UPLOAD_ROOT}"
}

# The artifact folder gets one permit for each run of the helper. A batch
# passes the permit to the helper, which takes it away as it starts; when a
# batch fails (stage_helper_start_state) a permit still there shows that the
# helper did not start, and the wrapper takes it away so a late batch cannot
# start it later.
remote_alpha_deploy_es_binaries_stage_remote_prepare_artifact_root() {
  set -- "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_ARTIFACT_ROOT}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_CHECK_PERMIT_PATH}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_APPLY_PERMIT_PATH}"
  remote_alpha_deploy_es_binaries_stage_run_remote_batch \
    'set -euo pipefail
rm -rf -- "$1"
mkdir -m 0700 -- "$@"' \
    "$@"
}

# Prints scripts/internal/remote_alpha_output_dir.sh followed by BODY, so a
# remote batch can check the host's artifact folder before root stages into it.
# The file is the build's copy from its clone of the commit, in the upload
# tree, never this clone's worktree copy: root runs its function on the box
# (C95-1 and S95-5 of the rechecks of PR 95).
remote_alpha_deploy_es_binaries_stage_remote_batch_with_output_dir_check() {
  local body=$1
  local definition

  if [[ -z "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_LOCAL_UPLOAD_DIR}" ]]; then
    echo "remote alpha ES binary deployment: no upload tree holds the commit's remote_alpha_output_dir.sh" >&2
    return 1
  fi
  definition="$(cat -- "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_LOCAL_UPLOAD_DIR}/scripts/internal/remote_alpha_output_dir.sh")" || return 1
  printf '%s\n%s\n' "${definition}" "${body}"
}

remote_alpha_deploy_es_binaries_stage_fetch_remote_file() {
  local remote_path=$1
  local local_path=$2
  remote_alpha_deploy_es_binaries_stage_scp "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET}:${remote_path}" "${local_path}"
}

remote_alpha_deploy_es_binaries_stage_upload_remote_tree() {
  local upload_dir=$1
  local relative_path

  while IFS= read -r relative_path; do
    if [[ -z "${relative_path}" ]]; then
      continue
    fi
    remote_alpha_deploy_es_binaries_stage_scp \
      "${upload_dir}/${relative_path}" \
      "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET}:${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_UPLOAD_ROOT}/${relative_path}" || return 1
  done < <(remote_alpha_deploy_es_binaries_stage_required_upload_paths)
}

# Whether a file is on the host, asked as the SSH user: present (a regular
# file), empty (a regular file without content), absent (its folder can be
# searched and nothing is there), or unknown (anything else, the host not
# answering included).
remote_alpha_deploy_es_binaries_stage_remote_file_state() {
  local remote_path=$1
  local status=0
  remote_alpha_deploy_es_binaries_stage_run_remote_batch \
    'path=$1
folder=$(dirname -- "${path}")
if [[ -f "${path}" && ! -L "${path}" ]]; then
  if [[ -s "${path}" ]]; then
    exit 0
  fi
  exit 5
fi
if [[ ! -e "${path}" && ! -L "${path}" && -d "${folder}" && -x "${folder}" ]]; then
  exit 3
fi
exit 4' \
    "${remote_path}" >/dev/null 2>&1 || status=$?
  case "${status}" in
    0) printf 'present\n' ;;
    3) printf 'absent\n' ;;
    5) printf 'empty\n' ;;
    *) printf 'unknown\n' ;;
  esac
}

# Whether a batch that ended with BATCH_STATUS started root's helper:
# started, not_started, or unknown (the host does not show it). The helper
# removes the empty folder PERMIT_PATH as it starts (an interactive batch
# removes it right before it starts the helper). After a failed batch this
# removes it too. Only one can, so once this says not_started, a batch that
# still runs on the host after its connection broke cannot start the helper
# any more, and neither can it once the cleanup has removed the artifact folder.
remote_alpha_deploy_es_binaries_stage_helper_start_state() {
  local batch_status=$1
  local permit_path=$2
  local status=0
  if [[ "${batch_status}" == "0" ]]; then
    printf 'started\n'
    return 0
  fi
  remote_alpha_deploy_es_binaries_stage_run_remote_batch \
    'path=$1
folder=$(dirname -- "${path}")
if rmdir -- "${path}"; then
  exit 3
fi
if [[ ! -e "${path}" && ! -L "${path}" && -d "${folder}" && -x "${folder}" ]]; then
  exit 0
fi
exit 4' \
    "${permit_path}" >/dev/null 2>&1 || status=$?
  case "${status}" in
    0) printf 'started\n' ;;
    3) printf 'not_started\n' ;;
    *)
      if [[ "${batch_status}" == "${remote_alpha_deploy_es_binaries_stage_sudo_refused_status}" ]]; then
        printf 'not_started\n'
      else
        printf 'unknown\n'
      fi
      ;;
  esac
}

# Called right before apply may start. Until something shows otherwise, the
# run counts as an apply: the other way round, the record could hide a
# deployment. And the cleanup keeps the artifact folder that may hold the
# apply summary, which is apply's record of its backup and rollback notes.
remote_alpha_deploy_es_binaries_stage_expect_apply() {
  REMOTE_ALPHA_DEPLOY_ES_BINARIES_APPLY_RAN="true"
  if [[ "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_SUMMARY_PATH}" == "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_ARTIFACT_ROOT}/"* ]]; then
    REMOTE_ALPHA_DEPLOY_ES_BINARIES_KEEP_REMOTE_ARTIFACT_ROOT="true"
  fi
}

# Whether apply may still run on the host, without --interactive-sudo, and
# need the programs in root's staging folder. Only an exit status below 128
# shows that it ended: with 255 or a signal (128 and up) ssh ended without it,
# and there is no status yet when this script is stopped while apply runs.
remote_alpha_deploy_es_binaries_stage_apply_may_still_run() {
  if [[ "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE}" == "interactive" ]]; then
    return 1
  fi
  if [[ "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_APPLY_RAN}" != "true" ]]; then
    return 1
  fi
  local code="${REMOTE_ALPHA_DEPLOY_ES_BINARIES_APPLY_EXIT_CODE}"
  if (LC_ALL=C; [[ "${code}" =~ ^[0-9]{1,3}$ ]]) && (( 10#${code} < 128 )); then
    return 1
  fi
  return 0
}

# Fetches the summary of this run's apply, which apply names last on stdout
# once it has written it. Returns 2 when apply ended without naming it: a file
# at its path is then cut short or, with --remote-summary-path, an earlier
# run's. Returns 3 when that cannot be seen: apply's stdout cannot be fetched,
# or the connection broke (ssh's exit status 255) or a signal ended ssh (128
# and up), and apply may still run.
remote_alpha_deploy_es_binaries_stage_fetch_apply_summary() {
  local local_stdout=$1
  remote_alpha_deploy_es_binaries_stage_fetch_remote_file \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_APPLY_STDOUT_ARTIFACT_PATH}" "${local_stdout}" || return 3
  if [[ "$(tail -n 1 -- "${local_stdout}")" != "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_SUMMARY_PATH}" ]]; then
    if ((REMOTE_ALPHA_DEPLOY_ES_BINARIES_APPLY_EXIT_CODE >= 128)); then
      return 3
    fi
    return 2
  fi
  remote_alpha_deploy_es_binaries_stage_fetch_remote_file \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_SUMMARY_PATH}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_APPLY_SUMMARY_OUTPUT_PATH}" || return 1
}

# After apply ran and remote_alpha_deploy_es_binaries_stage_fetch_apply_summary
# ended with FETCH_STATUS: the summary is the apply's record of its backup and
# rollback notes, so the cleanup keeps the artifact folder that may hold it,
# unless the host shows that apply wrote none. The operator is told which of
# the four it is.
remote_alpha_deploy_es_binaries_stage_note_unfetched_summary() {
  local fetch_status=$1
  local path="${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_SUMMARY_PATH}"
  local state
  state="$(remote_alpha_deploy_es_binaries_stage_remote_file_state "${path}")"
  if [[ "${fetch_status}" == "3" ]]; then
    state="unknown"
  elif [[ "${fetch_status}" == "2" && ( "${state}" == "present" || "${state}" == "empty" ) ]]; then
    state="unnamed"
  fi
  case "${state}" in
    unnamed)
      echo "remote alpha ES binary deployment: apply did not report that it wrote its summary, so none was saved; the file at ${path} on the host is incomplete or an earlier run's: read apply's error output above" >&2
      remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "remote ES binary deployment apply did not report that it wrote its summary; the file at ${path} on the host is incomplete or an earlier run's"
      ;;
    present | empty)
      echo "remote alpha ES binary deployment: could not fetch the apply summary; it stays on the host at ${path}: copy it from there" >&2
      remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "could not fetch remote ES binary deployment apply summary ${path}; it stays on the host"
      ;;
    absent)
      REMOTE_ALPHA_DEPLOY_ES_BINARIES_KEEP_REMOTE_ARTIFACT_ROOT="false"
      echo "remote alpha ES binary deployment: apply wrote no summary at ${path}; read apply's error output above" >&2
      remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "remote ES binary deployment apply wrote no summary at ${path}"
      ;;
    *)
      echo "remote alpha ES binary deployment: could not fetch the apply summary or see whether apply wrote it; if it did, it stays on the host at ${path}: look there; a file there can be an earlier run's" >&2
      remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "could not fetch remote ES binary deployment apply summary ${path}; if apply wrote it, it stays on the host; a file there can be an earlier run's"
      ;;
  esac
}

# The artifact folder the cleanup removes: none while it may hold an apply
# summary that could not be fetched.
remote_alpha_deploy_es_binaries_stage_artifact_root_to_remove() {
  if [[ "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_KEEP_REMOTE_ARTIFACT_ROOT}" == "true" ]]; then
    printf '\n'
    return 0
  fi
  printf '%s\n' "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_ARTIFACT_ROOT}"
}

remote_alpha_deploy_es_binaries_stage_note_cleanup_could_not_run() {
  local staging_root="${REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGE_REMOTE_STAGING_ROOT}"
  local upload_root="${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_UPLOAD_ROOT}"
  local artifact_root
  artifact_root="$(remote_alpha_deploy_es_binaries_stage_artifact_root_to_remove)"
  local paths="" path
  for path in "${staging_root}" "${upload_root}" "${artifact_root}"; do
    if [[ -z "${path}" ]]; then
      continue
    fi
    if [[ -z "${paths}" ]]; then
      paths="${path}"
    else
      paths="${paths}, ${path}"
    fi
  done
  if [[ -z "${paths}" ]]; then
    return 0
  fi
  printf 'remote alpha ES binary deployment: cleanup could not run; these folders may be left on %s: %s\n' \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET}" "${paths}" >&2
}

remote_alpha_deploy_es_binaries_stage_remove_remote_user_owned_roots() {
  local artifact_root answer_path
  artifact_root="$(remote_alpha_deploy_es_binaries_stage_artifact_root_to_remove)"
  if [[ -z "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_UPLOAD_ROOT}" && -z "${artifact_root}" ]]; then
    return 0
  fi
  answer_path="${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_ARTIFACT_ROOT}/${remote_alpha_deploy_es_binaries_stage_staging_answer_file}"
  remote_alpha_deploy_es_binaries_stage_run_remote_batch \
    'set -euo pipefail
upload_root=$1
artifact_root=$2
staging_root=$3
host=$4
answer_path=$5
answer_exists=0
answer=""
if [[ -e "${answer_path}" || -L "${answer_path}" ]]; then
  answer_exists=1
  if [[ -f "${answer_path}" && ! -L "${answer_path}" ]]; then
    answer="$(cat -- "${answer_path}" 2>/dev/null || true)"
  fi
fi
left=0
if [[ -n "${upload_root}" ]]; then
  rm -rf -- "${upload_root}" || true
fi
if [[ -n "${artifact_root}" ]]; then
  rm -rf -- "${artifact_root}" || true
fi
for path in "${upload_root}" "${artifact_root}"; do
  if [[ -e "${path}" || -L "${path}" ]]; then
    printf "remote alpha ES binary deployment: cleanup left %s on %s\n" "${path}" "${host}" >&2
    left=1
  fi
done
# The interactive batch removes the root-owned staging folder itself, in
# its EXIT trap. This batch has no sudo, so walk from / to its parent: a
# parent the user can see but not search means we cannot tell, and a
# missing parent means the folder is gone. When the walk cannot tell, the
# answer an interactive batch left is used: gone, left, or none; no answer
# at all means no interactive batch reached staging.
if [[ -n "${staging_root}" ]]; then
  parent=$(dirname -- "${staging_root}")
  rest="${parent#/}"
  prefix=""
  missing=0
  blocked=0
  while [[ -n "${rest}" ]]; do
    part="${rest%%/*}"
    if [[ "${rest}" == */* ]]; then
      rest="${rest#*/}"
    else
      rest=""
    fi
    prefix="${prefix}/${part}"
    if [[ ! -e "${prefix}" && ! -L "${prefix}" ]]; then
      missing=1
      break
    fi
    if [[ ! -x "${prefix}" ]]; then
      blocked=1
      break
    fi
  done
  if [[ "${missing}" == "0" && "${blocked}" == "0" ]]; then
    if [[ -e "${staging_root}" || -L "${staging_root}" ]]; then
      printf "remote alpha ES binary deployment: cleanup left %s on %s\n" "${staging_root}" "${host}" >&2
      left=1
    fi
  elif [[ "${blocked}" == "1" ]]; then
    if [[ "${answer_exists}" == "0" || "${answer}" == "gone" ]]; then
      :
    elif [[ "${answer}" == "left" ]]; then
      printf "remote alpha ES binary deployment: cleanup left %s on %s\n" "${staging_root}" "${host}" >&2
      left=1
    else
      printf "remote alpha ES binary deployment: cleanup cannot tell whether %s is gone on %s\n" "${staging_root}" "${host}" >&2
      left=1
    fi
  fi
fi
if [[ "${left}" != "0" ]]; then
  exit 3
fi' \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_UPLOAD_ROOT}" \
    "${artifact_root}" \
    "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGE_REMOTE_STAGING_ROOT}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET}" \
    "${answer_path}"
}

# Prints the lines with which a remote batch fills root's staging folder from
# the upload folder and then removes the upload folder. SUDO_CMD is sudo with
# its options. Root copies from inside the upload folder
# (remote_alpha_enter_run_folder). The copying is a job of its own that the
# batch waits for: a hang-up ends only the batch's own shell, whose clean-up
# must wait for that job too before it looks. The status of the wait ends a
# batch whose copy failed; Bash 3.2 goes on after a failed ( ... ).
remote_alpha_deploy_es_binaries_stage_staging_lines() {
  local sudo_cmd=$1
  cat <<EOF
(
remote_alpha_enter_run_folder "\${upload_root}"
${sudo_cmd} rm -rf -- "\${staging_root}"
${sudo_cmd} install -d -m 0755 -o root -g root "\${staging_root}"
${sudo_cmd} install -d -m 0755 -o root -g root "\${staging_root}/scripts"
${sudo_cmd} install -d -m 0755 -o root -g root "\${staging_root}/scripts/internal"
${sudo_cmd} install -d -m 0755 -o root -g root "\${staging_root}/payload"
${sudo_cmd} install -m 0755 -o root -g root "./scripts/remote_alpha_deploy_es_binaries.sh" "\${staging_root}/scripts/remote_alpha_deploy_es_binaries.sh"
${sudo_cmd} install -m 0644 -o root -g root "./scripts/internal/remote_alpha_deploy_es_binaries.sh" "\${staging_root}/scripts/internal/remote_alpha_deploy_es_binaries.sh"
${sudo_cmd} install -m 0755 -o root -g root "./payload/es" "\${staging_root}/payload/es"
${sudo_cmd} install -m 0755 -o root -g root "./payload/es-runtime-support" "\${staging_root}/payload/es-runtime-support"
${sudo_cmd} install -m 0755 -o root -g root "./payload/esconfigcheck" "\${staging_root}/payload/esconfigcheck"
${sudo_cmd} install -m 0755 -o root -g root "./payload/agsconfigcheck" "\${staging_root}/payload/agsconfigcheck"
${sudo_cmd} install -m 0755 -o root -g root "./payload/egsconfigcheck" "\${staging_root}/payload/egsconfigcheck"
${sudo_cmd} install -m 0644 -o root -g root "./payload/build-provenance.json" "\${staging_root}/payload/build-provenance.json"
) &
wait "\$!"
rm -rf -- "\${upload_root}"
EOF
}

remote_alpha_deploy_es_binaries_stage_remote_install_staged_tree() {
  local sudo_cmd body script
  if [[ "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE}" == "interactive" ]]; then
    sudo_cmd="sudo"
  else
    sudo_cmd="sudo -n"
  fi
  body="$(cat <<EOF
set -euo pipefail
upload_root=\$1
staging_root=\$2

remote_alpha_prepare_output_dir_as_root "\$(dirname "\${staging_root}")" ${sudo_cmd#sudo}
$(remote_alpha_deploy_es_binaries_stage_staging_lines "${sudo_cmd}")
EOF
)"
  script="$(remote_alpha_deploy_es_binaries_stage_remote_batch_with_output_dir_check "${body}")" || return 1

  remote_alpha_deploy_es_binaries_stage_run_remote_batch "${script}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_UPLOAD_ROOT}" \
    "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGE_REMOTE_STAGING_ROOT}"
}

remote_alpha_deploy_es_binaries_stage_run_interactive_check_sequence() {
  local body script status=0
  body="$(cat <<EOF
set -euo pipefail
upload_root=\$1
staging_root=\$2
staged_wrapper=\$3
stage_stat_path="./\${4##*/}"
check_output="./\${5##*/}"
check_permit="./\${6##*/}"
answer_path="./${remote_alpha_deploy_es_binaries_stage_staging_answer_file}"

# Before sudo asks for the password: the connection can break while it waits.
remote_alpha_enter_run_folder "\$(dirname "\$6")"
sudo -v || exit ${remote_alpha_deploy_es_binaries_stage_sudo_refused_status}
remote_alpha_prepare_output_dir_as_root "\$(dirname "\${staging_root}")"
cleanup() {
  local staging_check_status=0
  # After a hang-up the staging job may still run.
  wait || true
  sudo rm -rf -- "\${staging_root}" || true
  staging_check='if [[ -e "\$1" || -L "\$1" ]]; then exit 10; fi; exit 20'
  sudo /bin/bash -c "\${staging_check}" remote-alpha-stage-staging-check "\${staging_root}" || staging_check_status=\$?
  if [[ "\${staging_check_status}" == "20" ]]; then
    { printf 'gone\n' >&9; } 2>/dev/null || true
  elif [[ "\${staging_check_status}" == "10" ]]; then
    { printf 'left\n' >&9; } 2>/dev/null || true
  fi
  return 0
}
exec 9>"\${answer_path}"
trap cleanup EXIT
$(remote_alpha_deploy_es_binaries_stage_staging_lines "sudo")

for path in \
  "\${staging_root}" \
  "\${staging_root}/scripts" \
  "\${staging_root}/scripts/internal" \
  "\${staging_root}/payload" \
  "\${staging_root}/scripts/remote_alpha_deploy_es_binaries.sh" \
  "\${staging_root}/scripts/internal/remote_alpha_deploy_es_binaries.sh" \
  "\${staging_root}/payload/es" \
  "\${staging_root}/payload/es-runtime-support" \
  "\${staging_root}/payload/esconfigcheck" \
  "\${staging_root}/payload/agsconfigcheck" \
  "\${staging_root}/payload/egsconfigcheck" \
  "\${staging_root}/payload/build-provenance.json"
do
  owner=\$(sudo stat -c '%U' "\${path}")
  group=\$(sudo stat -c '%G' "\${path}")
  mode=\$(sudo stat -c '%a' "\${path}")
  display_path="\${path}"
  if [[ -n "\${FAKE_REMOTE_ROOT:-}" && "\${display_path}" == "\${FAKE_REMOTE_ROOT}"* ]]; then
    display_path="\${display_path#\${FAKE_REMOTE_ROOT}}"
  fi
  printf '%s\t%s\t%s\t%s\n' "\${owner}" "\${group}" "\${mode}" "\${display_path}"
done >"\${stage_stat_path}"

rmdir -- "\${check_permit}"
set +e
sudo "\${staged_wrapper}" --check-only >"\${check_output}"
status=\$?
set -e
exit "\${status}"
EOF
)"
  script="$(remote_alpha_deploy_es_binaries_stage_remote_batch_with_output_dir_check "${body}")" || return 1
  # Not set +e and back: set -e before the return would end the whole run
  # on a failed batch, even where the caller turned it off.
  remote_alpha_deploy_es_binaries_stage_run_remote_batch_with_tty "${script}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_UPLOAD_ROOT}" \
    "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGE_REMOTE_STAGING_ROOT}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_STAGED_WRAPPER_PATH}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_STAGE_STAT_ARTIFACT_PATH}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_CHECK_OUTPUT_ARTIFACT_PATH}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_CHECK_PERMIT_PATH}" || status=$?
  return "${status}"
}

# Records what the interactive check batch, which ended with BATCH_STATUS, did
# on the host, and fetches its listing and its report. The batch asks for the
# password, stages and checks, and stops at the first step that fails, so its
# exit status 0 shows that it did all three. After any other end, what it
# left on the host shows how far it got: it writes the listing once every
# file is staged, and the report is the check's. A batch whose connection
# broke, which is ssh's exit status 255, may still run, and so may one whose
# ssh a signal ended (128 and up). What the host does not show stays unknown.
# Fails when the run cannot go on to judge the report.
remote_alpha_deploy_es_binaries_stage_record_interactive_check() {
  local batch_status=$1
  local stage_stat_path=$2
  local ended="the interactive check batch ended with exit status ${batch_status}"
  local start_state report_state="present"

  start_state="$(remote_alpha_deploy_es_binaries_stage_helper_start_state "${batch_status}" "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_CHECK_PERMIT_PATH}")"
  if [[ "${start_state}" == "not_started" ]]; then
    REMOTE_ALPHA_DEPLOY_ES_BINARIES_CHECKER_RAN="false"
    if [[ "${batch_status}" == "${remote_alpha_deploy_es_binaries_stage_sudo_refused_status}" ]]; then
      REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGING_OCCURRED="false"
      remote_alpha_deploy_es_binaries_stage_note_sudo_unavailable "interactive sudo was refused for root-owned staged ES binary deployment execution"
      return 1
    fi
    case "$(remote_alpha_deploy_es_binaries_stage_remote_file_state "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_STAGE_STAT_ARTIFACT_PATH}")" in
      present | empty) REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGING_OCCURRED="true" ;;
      absent)
        # A batch that may still run may still stage the rest.
        if ((batch_status < 128)); then
          REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGING_OCCURRED="false"
        fi
        ;;
    esac
    remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "${ended} before the check-only helper started"
    return 1
  fi

  if remote_alpha_deploy_es_binaries_stage_fetch_remote_file \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_STAGE_STAT_ARTIFACT_PATH}" \
    "${stage_stat_path}"; then
    REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGING_OCCURRED="true"
    remote_alpha_deploy_es_binaries_stage_validate_stage_stat "${stage_stat_path}" "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_STAGE_STAT_META_PATH}" ||
      remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "staged ES binary deployment helper tree failed root-owned or non-writable validation; ${ended}"
  else
    if [[ "${start_state}" == "started" ]]; then
      REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGING_OCCURRED="true"
    fi
    remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "could not fetch remote staged ES binary deployment helper ownership evidence; ${ended}"
  fi

  # Also after a bad listing: the check ran before the listing could be judged.
  if ! remote_alpha_deploy_es_binaries_stage_fetch_remote_file \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_CHECK_OUTPUT_ARTIFACT_PATH}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_CHECK_OUTPUT_PATH}"; then
    report_state="$(remote_alpha_deploy_es_binaries_stage_remote_file_state "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_CHECK_OUTPUT_ARTIFACT_PATH}")"
    remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "staged ES binary deployment helper did not produce fetchable check-only JSON output; ${ended}"
  elif [[ ! -s "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_CHECK_OUTPUT_PATH}" ]]; then
    report_state="empty"
    remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "staged ES binary deployment helper left an empty check-only report; ${ended}"
  fi
  # Without either proof the check stays unknown: the batch gave up its
  # permit, and nothing shows whether sudo refused the helper or the helper
  # ended before it wrote a report.
  if [[ "${batch_status}" == "0" || "${report_state}" == "present" ]]; then
    REMOTE_ALPHA_DEPLOY_ES_BINARIES_CHECKER_RAN="true"
    REMOTE_ALPHA_DEPLOY_ES_BINARIES_CHECKER_EXIT_CODE="${batch_status}"
  fi
  [[ "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_WRAPPER_TOOLING_ERROR}" != "true" ]]
}

remote_alpha_deploy_es_binaries_stage_validate_stage_stat() {
  local stat_path=$1
  local output_path=$2

  python3 -I - "$stat_path" "$output_path" "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGE_REMOTE_STAGING_ROOT}" <<'PY'
import json
import pathlib
import sys

stat_path = pathlib.Path(sys.argv[1])
output_path = pathlib.Path(sys.argv[2])
staging_root = sys.argv[3]

items = []
errors = []
for raw_line in stat_path.read_text(encoding="utf-8").splitlines():
    if not raw_line.strip():
        continue
    parts = raw_line.split("\t", 3)
    if len(parts) != 4:
        parts = raw_line.split("\\t", 3)
    if len(parts) != 4:
        errors.append(f"unexpected staged helper stat line: {raw_line}")
        continue
    owner, group, mode, path = parts
    mode_text = mode.zfill(4)
    mode_value = int(mode_text, 8)
    root_owned = owner == "root"
    not_group_or_other_writable = (mode_value & 0o022) == 0
    inside_staging_root = path == staging_root or path.startswith(staging_root + "/")
    items.append(
        {
            "path": path,
            "owner": owner,
            "group": group,
            "mode": mode_text,
            "root_owned": root_owned,
            "not_group_or_other_writable": not_group_or_other_writable,
            "inside_staging_root": inside_staging_root,
        }
    )
    if not root_owned:
        errors.append(f"path is not root-owned: {path}")
    if not not_group_or_other_writable:
        errors.append(f"path is group-writable or world-writable: {path}")
    if not inside_staging_root:
        errors.append(f"path is outside the staged helper root: {path}")

if len(items) != 12:
    errors.append(f"expected 12 staged helper paths, found {len(items)}")

payload = {
    "staged_root": staging_root,
    "items": items,
    "validation_errors": errors,
    "root_owned_before_execution": not errors and len(items) == 12,
}
output_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

if errors:
    raise SystemExit(1)
PY
}

remote_alpha_deploy_es_binaries_stage_run_remote_check_only() {
  local output_path=$1
  local script
  script="$(cat <<EOF
set -euo pipefail
staged_wrapper=\$1
permit_path=\$2
sudo -n true || exit ${remote_alpha_deploy_es_binaries_stage_sudo_refused_status}
status=0
sudo -n "\${staged_wrapper}" --check-only --helper-started-permit "\${permit_path}" || status=\$?
exit "\${status}"
EOF
)"
  remote_alpha_deploy_es_binaries_stage_run_remote_batch "${script}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_STAGED_WRAPPER_PATH}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_CHECK_PERMIT_PATH}" >"${output_path}"
}

remote_alpha_deploy_es_binaries_stage_validate_check_report() {
  local report_path=$1
  local meta_path=$2

  python3 -I - "$report_path" "$meta_path" "${remote_alpha_deploy_es_binaries_summary_schema_version}" <<'PY'
import json
import pathlib
import sys

report_path = pathlib.Path(sys.argv[1])
meta_path = pathlib.Path(sys.argv[2])
expected_schema = sys.argv[3]
payload = {"valid_json": False, "accepted_evidence": False}

def write_meta(value):
    meta_path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")

try:
    report = json.loads(report_path.read_text(encoding="utf-8"))
except Exception as exc:  # noqa: BLE001
    payload["error"] = f"malformed check-only JSON: {exc}"
    write_meta(payload)
    raise SystemExit(1)

errors = []
if report.get("schema_version") != expected_schema:
    errors.append(f"unexpected schema_version: {report.get('schema_version')!r}")
mode = report.get("mode") or {}
proof = report.get("proof") or {}
plan = report.get("plan") or {}
if mode.get("name") != "check_only":
    errors.append("mode.name must be check_only")
if mode.get("non_mutating") is not True:
    errors.append("mode.non_mutating must be true")
if proof.get("host_mutation_performed") is not False:
    errors.append("proof.host_mutation_performed must be false")
if proof.get("check_only_is_not_proof") is not True:
    errors.append("proof.check_only_is_not_proof must be true")

payload.update(
    {
        "valid_json": True,
        "schema_version": report.get("schema_version"),
        "overall_classification": report.get("overall_classification"),
        "deployment_needed": plan.get("deployment_needed"),
        "apply_ready": plan.get("apply_ready"),
        "warning_count": len(report.get("warnings") or []),
        "blocker_count": len(report.get("blockers") or []),
        "expected_exit_code": 1 if report.get("overall_classification") == "blocker" else 0,
    }
)

if errors:
    payload["errors"] = errors
    write_meta(payload)
    raise SystemExit(1)

payload["accepted_evidence"] = True
payload["errors"] = []
write_meta(payload)
PY
}

remote_alpha_deploy_es_binaries_stage_run_remote_apply() {
  local script
  script="$(cat <<EOF
set -euo pipefail
staged_wrapper=\$1
summary_path=\$2
apply_stdout=\$3
permit_path=\$4
sudo -n true || exit ${remote_alpha_deploy_es_binaries_stage_sudo_refused_status}
status=0
sudo -n "\${staged_wrapper}" --apply --summary-path "\${summary_path}" --helper-started-permit "\${permit_path}" >"\${apply_stdout}" || status=\$?
if [[ "\${status}" == "1" && -e "\${permit_path}" && ! -s "\${apply_stdout}" ]]; then
  exit ${remote_alpha_deploy_es_binaries_stage_sudo_refused_status}
fi
exit "\${status}"
EOF
)"
  remote_alpha_deploy_es_binaries_stage_run_remote_batch "${script}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_STAGED_WRAPPER_PATH}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_SUMMARY_PATH}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_APPLY_STDOUT_ARTIFACT_PATH}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_APPLY_PERMIT_PATH}"
}

remote_alpha_deploy_es_binaries_stage_run_interactive_apply_sequence() {
  local body script status=0
  body="$(cat <<EOF
set -euo pipefail
upload_root=\$1
staging_root=\$2
staged_wrapper=\$3
summary_path=\$4
apply_permit="./\${5##*/}"
apply_stdout="./\${6##*/}"
answer_path="./${remote_alpha_deploy_es_binaries_stage_staging_answer_file}"

# Before sudo asks for the password: the connection can break while it waits.
remote_alpha_enter_run_folder "\$(dirname "\$5")"
sudo -v || exit ${remote_alpha_deploy_es_binaries_stage_sudo_refused_status}
remote_alpha_prepare_output_dir_as_root "\$(dirname "\${staging_root}")"
cleanup() {
  local staging_check_status=0
  # After a hang-up the staging job may still run.
  wait || true
  sudo rm -rf -- "\${staging_root}" || true
  staging_check='if [[ -e "\$1" || -L "\$1" ]]; then exit 10; fi; exit 20'
  sudo /bin/bash -c "\${staging_check}" remote-alpha-stage-staging-check "\${staging_root}" || staging_check_status=\$?
  if [[ "\${staging_check_status}" == "20" ]]; then
    { printf 'gone\n' >&9; } 2>/dev/null || true
  elif [[ "\${staging_check_status}" == "10" ]]; then
    { printf 'left\n' >&9; } 2>/dev/null || true
  fi
  return 0
}
exec 9>"\${answer_path}"
trap cleanup EXIT
$(remote_alpha_deploy_es_binaries_stage_staging_lines "sudo")

rmdir -- "\${apply_permit}"
sudo "\${staged_wrapper}" --apply --summary-path "\${summary_path}" >"\${apply_stdout}"
EOF
)"
  script="$(remote_alpha_deploy_es_binaries_stage_remote_batch_with_output_dir_check "${body}")" || return 1
  # Not set +e and back: set -e before the return would end the whole run
  # on a failed batch, even where the caller turned it off.
  remote_alpha_deploy_es_binaries_stage_run_remote_batch_with_tty "${script}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_UPLOAD_ROOT}" \
    "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGE_REMOTE_STAGING_ROOT}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_STAGED_WRAPPER_PATH}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_SUMMARY_PATH}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_APPLY_PERMIT_PATH}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_APPLY_STDOUT_ARTIFACT_PATH}" || status=$?
  return "${status}"
}

remote_alpha_deploy_es_binaries_stage_remote_cleanup() {
  if [[ "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGE_REMOTE_ROOTS_TOUCHED}" != "true" ]]; then
    return 0
  fi
  if [[ "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_REMOTE_UPLOAD_PREPARED}" != "true" && "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGING_OCCURRED}" != "true" && -z "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_ARTIFACT_ROOT}" ]]; then
    return 0
  fi
  local body script artifact_root leave_for_apply="false"
  if remote_alpha_deploy_es_binaries_stage_apply_may_still_run; then
    leave_for_apply="true"
  fi
  artifact_root="$(remote_alpha_deploy_es_binaries_stage_artifact_root_to_remove)"
  # Root removes the staging folder only through an artifact folder that
  # passes the same check as staging did.
  body="$(cat <<EOF
set -euo pipefail
staging_root=\$1
upload_root=\$2
artifact_root=\$3
host=\$4
leave_for_apply=\$5
left=0
if [[ -n "\${staging_root}" ]]; then
  if [[ "\${leave_for_apply}" == "true" ]]; then
    printf 'remote alpha ES binary deployment: cleanup left %s on %s because apply may still run\n' "\${staging_root}" "\${host}" >&2
    left=1
  elif remote_alpha_prepare_output_dir_as_root "\$(dirname "\${staging_root}")" -n; then
    sudo -n rm -rf -- "\${staging_root}" || true
  fi
fi
rm -rf -- "\${upload_root}" || true
if [[ -n "\${artifact_root}" ]]; then
  rm -rf -- "\${artifact_root}" || true
fi
if [[ -n "\${staging_root}" && "\${leave_for_apply}" != "true" ]]; then
  staging_check_status=0
  sudo -n /bin/bash -c 'if [[ -e "\$1" || -L "\$1" ]]; then exit 10; fi; exit 20' remote-alpha-cleanup "\${staging_root}" || staging_check_status=\$?
  if [[ "\${staging_check_status}" == "10" ]]; then
    printf 'remote alpha ES binary deployment: cleanup left %s on %s\n' "\${staging_root}" "\${host}" >&2
    left=1
  elif [[ "\${staging_check_status}" != "20" ]]; then
    printf 'remote alpha ES binary deployment: cleanup cannot tell whether %s is gone on %s\n' "\${staging_root}" "\${host}" >&2
    left=1
  fi
fi
for path in "\${upload_root}" "\${artifact_root}"; do
  if [[ -e "\${path}" || -L "\${path}" ]]; then
    printf 'remote alpha ES binary deployment: cleanup left %s on %s\n' "\${path}" "\${host}" >&2
    left=1
  fi
done
if [[ "\${left}" != "0" ]]; then
  exit 3
fi
EOF
)"
  script="$(remote_alpha_deploy_es_binaries_stage_remote_batch_with_output_dir_check "${body}")" || return 1
  remote_alpha_deploy_es_binaries_stage_run_remote_batch "${script}" \
    "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGE_REMOTE_STAGING_ROOT}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_UPLOAD_ROOT}" \
    "${artifact_root}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET}" \
    "${leave_for_apply}"
}

remote_alpha_deploy_es_binaries_stage_visible_cleanup_if_needed() {
  if [[ "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE}" != "interactive" ]]; then
    return 0
  fi
  local status=0
  remote_alpha_deploy_es_binaries_stage_remove_remote_user_owned_roots || status=$?
  REMOTE_ALPHA_DEPLOY_ES_BINARIES_REMOTE_CLEANUP_ATTEMPTED="true"
  if [[ "${status}" == "3" ]]; then
    return 0
  fi
  if [[ "${status}" != "0" ]]; then
    remote_alpha_deploy_es_binaries_stage_note_cleanup_could_not_run
    remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "could not remove remote transient upload or artifact roots after interactive staged ES binary deployment execution"
    return 1
  fi
  REMOTE_ALPHA_DEPLOY_ES_BINARIES_REMOTE_CLEANUP_COMPLETED="true"
  if [[ "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_KEEP_REMOTE_ARTIFACT_ROOT}" != "true" ]]; then
    REMOTE_ALPHA_DEPLOY_ES_BINARIES_TRANSIENT_STAGING_REMOVED="true"
  fi
  return 0
}

remote_alpha_deploy_es_binaries_stage_write_provenance() {
  python3 -I - \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_PROVENANCE_OUTPUT_PATH}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_LOCAL_FILE_META_PATH}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_STAGE_STAT_META_PATH}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_CHECK_VALIDATION_META_PATH}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_CHECK_OUTPUT_PATH}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_APPLY_SUMMARY_OUTPUT_PATH}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_RUN_ID}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_GIT_COMMIT}" \
    "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_CHECKER_EXIT_CODE}" \
    "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_APPLY_EXIT_CODE}" \
    "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGE_REMOTE_STAGING_ROOT}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_STAGED_WRAPPER_PATH}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_STAGED_INTERNAL_PATH}" \
    "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGING_OCCURRED}" \
    "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGING_RETAINED_FOR_DIAGNOSTICS}" \
    "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_TRANSIENT_STAGING_REMOVED}" \
    "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_CHECKER_RAN}" \
    "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_APPLY_RAN}" \
    "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_SUDO_UNAVAILABLE}" \
    "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_WRAPPER_TOOLING_ERROR}" \
    "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_FAILURE_CLASSIFICATION}" \
    "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_BLOCKER_DETAIL}" \
    "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE}" \
    "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_REMOTE_CLEANUP_COMPLETED}" \
    "${remote_alpha_deploy_es_binaries_stage_schema_version}" <<'PY'
import json
import os
import pathlib
import sys
import tempfile

(
    output_path,
    local_file_meta_path,
    stage_stat_meta_path,
    check_validation_meta_path,
    check_output_path,
    apply_summary_output_path,
    run_id,
    ssh_target,
    git_commit,
    checker_exit_code,
    apply_exit_code,
    remote_staged_path,
    staged_wrapper_path,
    staged_internal_path,
    staging_occurred,
    staging_retained_for_diagnostics,
    transient_staging_removed,
    checker_ran,
    apply_ran,
    sudo_unavailable,
    wrapper_tooling_error,
    failure_classification,
    blocker_detail,
    sudo_mode,
    remote_cleanup_completed,
    schema_version,
) = sys.argv[1:]

def load_json(path: str):
    p = pathlib.Path(path)
    if not p.exists():
        return None
    return json.loads(p.read_text(encoding="utf-8"))

temp_path = None
try:
    # What the host did not show is null, neither true nor false.
    shown = {"true": True, "false": False, "unknown": None}
    output_path = pathlib.Path(output_path)
    payload = {
        "schema_version": schema_version,
        "run_id": run_id,
        "ssh_target": ssh_target,
        "git_commit": git_commit,
        "local_git_commit": git_commit,
        "local_files": load_json(local_file_meta_path) or [],
        "remote_staged_path": remote_staged_path,
        "remote_staging": load_json(stage_stat_meta_path) or {},
        "checker": load_json(check_validation_meta_path) or {},
        "checker_exit_code": int(checker_exit_code) if checker_exit_code else None,
        "apply_exit_code": int(apply_exit_code) if apply_exit_code else None,
        "checker_ran": shown[checker_ran],
        "apply_ran": apply_ran == "true",
        "staging_occurred": shown[staging_occurred],
        "staging_retained_for_diagnostics": staging_retained_for_diagnostics == "true",
        "transient_staging_removed": transient_staging_removed == "true",
        "sudo_unavailable": sudo_unavailable == "true",
        "wrapper_tooling_error": wrapper_tooling_error == "true",
        "failure_classification": failure_classification or None,
        "sudo_or_preflight_blocker": blocker_detail or None,
        "sudo_mode": sudo_mode,
        "remote_cleanup_completed": remote_cleanup_completed == "true",
        "local_outputs": {
            "check_output_path": pathlib.Path(check_output_path).name,
            "apply_summary_output_path": pathlib.Path(apply_summary_output_path).name,
            "helper_staging_record_output_path": pathlib.Path(output_path).name,
        },
        "staged_files": [
            {
                "local_path": "scripts/remote_alpha_deploy_es_binaries.sh",
                "remote_path": staged_wrapper_path,
            },
            {
                "local_path": "scripts/internal/remote_alpha_deploy_es_binaries.sh",
                "remote_path": staged_internal_path,
            },
            {
                "local_path": "payload/es",
                "remote_path": remote_staged_path + "/payload/es",
            },
            {
                "local_path": "payload/es-runtime-support",
                "remote_path": remote_staged_path + "/payload/es-runtime-support",
            },
            {
                "local_path": "payload/esconfigcheck",
                "remote_path": remote_staged_path + "/payload/esconfigcheck",
            },
            {
                "local_path": "payload/agsconfigcheck",
                "remote_path": remote_staged_path + "/payload/agsconfigcheck",
            },
            {
                "local_path": "payload/egsconfigcheck",
                "remote_path": remote_staged_path + "/payload/egsconfigcheck",
            },
        ],
    }
    data = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    umask = os.umask(0)
    os.umask(umask)
    temp_fd, temp_name = tempfile.mkstemp(prefix=f".{output_path.name}.", dir=os.fspath(output_path.parent))
    temp_path = pathlib.Path(temp_name)
    try:
        with os.fdopen(temp_fd, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), 0o666 & ~umask)
            handle.write(data)
        os.replace(os.fspath(temp_path), os.fspath(output_path))
        temp_path = None
    finally:
        if temp_path is not None:
            try:
                temp_path.unlink()
            except OSError:
                pass
except Exception as exc:
    reason = getattr(exc, "strerror", None) or str(exc) or exc.__class__.__name__
    reason = " ".join(str(reason).splitlines())
    sys.stderr.write(
        f"remote alpha ES binary deployment: could not write the helper staging record {output_path} ({reason})\n"
    )
    raise SystemExit(1)
PY
}

remote_alpha_deploy_es_binaries_stage_finalize_on_exit() {
  if [[ "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_KEEP_STAGING_ON_FAILURE}" == "true" && "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_WRAPPER_TOOLING_ERROR}" == "true" ]]; then
    # An interactive batch removes its staging folder itself as it ends; the
    # option then keeps only the upload and artifact folders.
    if [[ "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE}" != "interactive" ]]; then
      REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGING_RETAINED_FOR_DIAGNOSTICS="true"
    fi
  else
    local cleanup_status=0
    if [[ "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE}" == "interactive" ]]; then
      # Without sudo this only looks whether the staging folder is gone: the
      # interactive batch removes it, and one whose connection broke may
      # still run and make it again. So transient_staging_removed stays as
      # it is.
      if [[ "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_REMOTE_CLEANUP_ATTEMPTED}" != "true" ]]; then
        remote_alpha_deploy_es_binaries_stage_remove_remote_user_owned_roots || cleanup_status=$?
        if [[ "${cleanup_status}" != "0" && "${cleanup_status}" != "3" ]]; then
          remote_alpha_deploy_es_binaries_stage_note_cleanup_could_not_run
        fi
        if [[ "${cleanup_status}" == "0" ]]; then
          REMOTE_ALPHA_DEPLOY_ES_BINARIES_REMOTE_CLEANUP_COMPLETED="true"
        fi
      fi
    else
      remote_alpha_deploy_es_binaries_stage_remote_cleanup || cleanup_status=$?
      if [[ "${cleanup_status}" != "0" && "${cleanup_status}" != "3" ]]; then
        remote_alpha_deploy_es_binaries_stage_note_cleanup_could_not_run
      fi
      if [[ "${cleanup_status}" == "0" ]]; then
        REMOTE_ALPHA_DEPLOY_ES_BINARIES_REMOTE_CLEANUP_COMPLETED="true"
        if [[ "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_KEEP_REMOTE_ARTIFACT_ROOT}" != "true" ]]; then
          REMOTE_ALPHA_DEPLOY_ES_BINARIES_TRANSIENT_STAGING_REMOVED="true"
        fi
      fi
    fi
  fi
  if [[ -n "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_PROVENANCE_OUTPUT_PATH:-}" ]]; then
    local record_status=0
    remote_alpha_deploy_es_binaries_stage_write_provenance >/dev/null || record_status=$?
    if [[ "${record_status}" != "0" ]]; then
      return 1
    fi
  fi
}

remote_alpha_deploy_es_binaries_stage_exit_trap() {
  local exit_status=$?
  local record_status=0
  remote_alpha_deploy_es_binaries_stage_finalize_on_exit || record_status=$?
  if [[ -n "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_LOCAL_TMP_DIR}" ]]; then
    rm -rf -- "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_LOCAL_TMP_DIR}" || true
  fi
  if [[ "${record_status}" != "0" && "${exit_status}" == "0" ]]; then
    exit 1
  fi
}

remote_alpha_deploy_es_binaries_stage_main() {
  remote_alpha_deploy_es_binaries_require_pinned_slice_inputs || return 1
  remote_alpha_deploy_es_binaries_stage_defaults
  remote_alpha_deploy_es_binaries_stage_parse_args "$@" || return $?
  if [[ "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_SHOW_HELP}" == "true" ]]; then
    return 0
  fi
  remote_alpha_deploy_es_binaries_stage_finalize_paths

  # An output folder can be used again: an earlier run's record, and with
  # --apply an earlier apply's summary, must not stay in it when this run
  # stops, wherever that is.
  rm -f -- "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_PROVENANCE_OUTPUT_PATH}" || return 1
  if [[ "${REMOTE_ALPHA_OPERATION_MODE}" == "apply" ]]; then
    rm -f -- "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_APPLY_SUMMARY_OUTPUT_PATH}" || return 1
  fi

  remote_alpha_deploy_es_binaries_require_command python3 || return 1
  remote_alpha_deploy_es_binaries_require_command ssh || return 1
  remote_alpha_deploy_es_binaries_require_command scp || return 1
  remote_alpha_deploy_es_binaries_require_command git || return 1
  # Only where go is: the build judges the go program before it runs it, and
  # refuses a Go other than the one it supports itself (RT95-3 of the
  # red-team of PR 95: a version probe here ran the caller's go first).
  remote_alpha_deploy_es_binaries_require_command go || return 1

  remote_alpha_deploy_es_binaries_stage_ensure_parent_dir "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_CHECK_OUTPUT_PATH}"
  remote_alpha_deploy_es_binaries_stage_ensure_parent_dir "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_APPLY_SUMMARY_OUTPUT_PATH}"
  remote_alpha_deploy_es_binaries_stage_ensure_parent_dir "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_PROVENANCE_OUTPUT_PATH}"

  local tmpdir local_upload_dir stage_stat_path batch_status=0
  tmpdir="$(mktemp -d)"
  local_upload_dir="${tmpdir}/upload"
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_LOCAL_UPLOAD_DIR="${local_upload_dir}"
  stage_stat_path="${tmpdir}/stage-stat.txt"
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_LOCAL_FILE_META_PATH="${tmpdir}/local-files.json"
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_STAGE_STAT_META_PATH="${tmpdir}/stage-stat.json"
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_CHECK_VALIDATION_META_PATH="${tmpdir}/check-validation.json"
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_LOCAL_TMP_DIR="${tmpdir}"
  trap remote_alpha_deploy_es_binaries_stage_exit_trap EXIT

  if ! remote_alpha_deploy_es_binaries_stage_make_local_upload_tree "${local_upload_dir}"; then
    remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "could not assemble the local ES binary deployment upload tree"
    return 1
  fi
  remote_alpha_deploy_es_binaries_stage_validate_local_upload_tree "${local_upload_dir}" || {
    remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "local ES binary deployment upload tree was missing required staged files"
    return 1
  }
  local helper_paths=(
    "${local_upload_dir}/scripts/remote_alpha_deploy_es_binaries.sh"
    "${local_upload_dir}/scripts/internal/remote_alpha_deploy_es_binaries.sh"
    "${local_upload_dir}/payload/es"
    "${local_upload_dir}/payload/es-runtime-support"
    "${local_upload_dir}/payload/esconfigcheck"
    "${local_upload_dir}/payload/agsconfigcheck"
    "${local_upload_dir}/payload/egsconfigcheck"
    "${local_upload_dir}/payload/build-provenance.json"
  )
  remote_alpha_deploy_es_binaries_stage_local_file_meta "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_LOCAL_FILE_META_PATH}" "${helper_paths[@]}"

  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_UPLOAD_ROOT="/tmp/execution-substrate-es-binary-deployment-upload-${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_RUN_ID}"
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_ARTIFACT_ROOT="/tmp/execution-substrate-es-binary-deployment-artifacts-${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_RUN_ID}"
  REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGE_REMOTE_STAGING_ROOT="${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_STAGE_ROOT}/${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_RUN_ID}"
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_STAGED_WRAPPER_PATH="${REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGE_REMOTE_STAGING_ROOT}/scripts/remote_alpha_deploy_es_binaries.sh"
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_STAGED_INTERNAL_PATH="${REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGE_REMOTE_STAGING_ROOT}/scripts/internal/remote_alpha_deploy_es_binaries.sh"
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_APPLY_STDOUT_ARTIFACT_PATH="${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_ARTIFACT_ROOT}/es-binary-deployment-apply-stdout.txt"
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_STAGE_STAT_ARTIFACT_PATH="${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_ARTIFACT_ROOT}/stage-stat.txt"
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_CHECK_OUTPUT_ARTIFACT_PATH="${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_ARTIFACT_ROOT}/es-binary-deployment-check-only.json"
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_CHECK_PERMIT_PATH="${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_ARTIFACT_ROOT}/check-permit"
  REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_APPLY_PERMIT_PATH="${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_ARTIFACT_ROOT}/apply-permit"
  # Root writes the apply summary into the run's artifact folder unless
  # --remote-summary-path names another file: the SSH user made that folder
  # 0700, and root writes the summary 0644 (write_json), so the SSH user can
  # read it. It cannot fetch the host-local
  # default in /var/tmp/execution-substrate-remote-alpha where that folder is
  # 0750 and the SSH user is not in its group (box run 58).
  if [[ -z "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_SUMMARY_PATH}" ]]; then
    REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_SUMMARY_PATH="${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_ARTIFACT_ROOT}/es-binary-deployment-summary.json"
  fi

  if [[ "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE}" != "interactive" ]]; then
    remote_alpha_deploy_es_binaries_stage_noninteractive_sudo_preflight || {
      remote_alpha_deploy_es_binaries_stage_note_sudo_unavailable "noninteractive sudo preflight failed for root-owned staged ES binary deployment execution"
      return 1
    }
  fi
  REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGE_REMOTE_ROOTS_TOUCHED="true"

  remote_alpha_deploy_es_binaries_stage_remote_prepare_upload_root || {
    remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "could not prepare remote upload root for staged ES binary deployment helper tree"
    return 1
  }
  REMOTE_ALPHA_DEPLOY_ES_BINARIES_REMOTE_UPLOAD_PREPARED="true"
  remote_alpha_deploy_es_binaries_stage_remote_prepare_artifact_root || {
    remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "could not prepare remote artifact root for staged ES binary deployment helper tree"
    return 1
  }
  remote_alpha_deploy_es_binaries_stage_upload_remote_tree "${local_upload_dir}" || {
    remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "could not copy staged ES binary deployment helper tree to remote upload root"
    return 1
  }

  if [[ "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE}" == "interactive" ]]; then
    REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGING_OCCURRED="unknown"
    REMOTE_ALPHA_DEPLOY_ES_BINARIES_CHECKER_RAN="unknown"
    remote_alpha_deploy_es_binaries_stage_run_interactive_check_sequence || batch_status=$?
    remote_alpha_deploy_es_binaries_stage_record_interactive_check "${batch_status}" "${stage_stat_path}" || return 1
  else
    remote_alpha_deploy_es_binaries_stage_remote_install_staged_tree || {
      remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "could not install staged ES binary deployment helper tree as root-owned remote staging"
      return 1
    }
    REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGING_OCCURRED="true"
    remote_alpha_deploy_es_binaries_stage_run_remote_batch \
      'set -euo pipefail
staging_root=$1
for path in \
  "${staging_root}" \
  "${staging_root}/scripts" \
  "${staging_root}/scripts/internal" \
  "${staging_root}/payload" \
  "${staging_root}/scripts/remote_alpha_deploy_es_binaries.sh" \
  "${staging_root}/scripts/internal/remote_alpha_deploy_es_binaries.sh" \
  "${staging_root}/payload/es" \
  "${staging_root}/payload/es-runtime-support" \
  "${staging_root}/payload/esconfigcheck" \
  "${staging_root}/payload/agsconfigcheck" \
  "${staging_root}/payload/egsconfigcheck" \
  "${staging_root}/payload/build-provenance.json"
do
  owner=$(sudo -n stat -c "%U" "${path}")
  group=$(sudo -n stat -c "%G" "${path}")
  mode=$(sudo -n stat -c "%a" "${path}")
  printf "%s\t%s\t%s\t%s\n" "${owner}" "${group}" "${mode}" "${path}"
done' \
      "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGE_REMOTE_STAGING_ROOT}" >"${stage_stat_path}" || {
      remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "could not verify remote staged ES binary deployment helper ownership and mode"
      return 1
    }
    remote_alpha_deploy_es_binaries_stage_validate_stage_stat "${stage_stat_path}" "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_STAGE_STAT_META_PATH}" || {
      remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "staged ES binary deployment helper tree failed root-owned or non-writable validation"
      return 1
    }
    set +e
    remote_alpha_deploy_es_binaries_stage_run_remote_check_only "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_CHECK_OUTPUT_PATH}"
    REMOTE_ALPHA_DEPLOY_ES_BINARIES_CHECKER_EXIT_CODE=$?
    set -e
    if [[ "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_CHECKER_EXIT_CODE}" != "0" ]]; then
      local check_start_state="started"
      if [[ ! -s "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_CHECK_OUTPUT_PATH}" ]]; then
        check_start_state="$(
          remote_alpha_deploy_es_binaries_stage_helper_start_state \
            "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_CHECKER_EXIT_CODE}" \
            "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_CHECK_PERMIT_PATH}"
        )"
      fi
      if [[ "${check_start_state}" == "not_started" ]]; then
        local check_batch_status="${REMOTE_ALPHA_DEPLOY_ES_BINARIES_CHECKER_EXIT_CODE}"
        REMOTE_ALPHA_DEPLOY_ES_BINARIES_CHECKER_EXIT_CODE=""
        if [[ "${check_batch_status}" == "${remote_alpha_deploy_es_binaries_stage_sudo_refused_status}" ||
          "${check_batch_status}" == "1" ]]; then
          remote_alpha_deploy_es_binaries_stage_note_sudo_unavailable "noninteractive sudo was refused for root-owned staged ES binary deployment execution"
        else
          remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error \
            "the check-only batch ended with exit status ${check_batch_status} before the check-only helper started"
        fi
        return 1
      fi
    fi
    REMOTE_ALPHA_DEPLOY_ES_BINARIES_CHECKER_RAN="true"
  fi

  [[ -s "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_CHECK_OUTPUT_PATH}" ]] || {
    remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "staged ES binary deployment helper did not produce local check-only JSON output"
    return 1
  }
  remote_alpha_deploy_es_binaries_stage_validate_check_report "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_CHECK_OUTPUT_PATH}" "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_CHECK_VALIDATION_META_PATH}" || {
    remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "staged ES binary deployment check-only output was malformed or violated the non-mutating helper contract"
    return 1
  }

  local overall
  overall="$(remote_alpha_deploy_es_binaries_json_field "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_CHECK_OUTPUT_PATH}" "overall_classification" 2>/dev/null || true)"
  if [[ -z "${overall}" ]]; then
    remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "staged ES binary deployment helper exit code did not match the validated overall classification"
    return 1
  fi
  if [[ "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_CHECKER_EXIT_CODE}" != "$(remote_alpha_deploy_es_binaries_json_field "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_CHECK_VALIDATION_META_PATH}" "expected_exit_code")" ]]; then
    remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "the check-only helper ended with exit status ${REMOTE_ALPHA_DEPLOY_ES_BINARIES_CHECKER_EXIT_CODE}, which does not fit the classification of its report, ${overall}"
    return 1
  fi
  if [[ "${overall}" == "blocker" ]]; then
    printf 'remote alpha ES binary deployment: check-only result is %s; report: %s\n' \
      "${overall}" "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_CHECK_OUTPUT_PATH}" >&2
    return 1
  fi
  if [[ "${REMOTE_ALPHA_OPERATION_MODE}" != "apply" ]]; then
    remote_alpha_deploy_es_binaries_stage_visible_cleanup_if_needed || return 1
    return 0
  fi

  # Apply runs also when the binaries are in place already: it then changes
  # nothing and reports whether ES runs them and is ready.
  if [[ "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE}" == "interactive" ]]; then
    remote_alpha_deploy_es_binaries_stage_remote_prepare_upload_root || {
      remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "could not prepare remote upload root for interactive ES binary deployment apply staging"
      return 1
    }
    remote_alpha_deploy_es_binaries_stage_upload_remote_tree "${local_upload_dir}" || {
      remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "could not copy staged ES binary deployment helper tree for interactive apply"
      return 1
    }
    remote_alpha_deploy_es_binaries_stage_expect_apply
    batch_status=0
    remote_alpha_deploy_es_binaries_stage_run_interactive_apply_sequence || batch_status=$?
    if [[ "$(remote_alpha_deploy_es_binaries_stage_helper_start_state "${batch_status}" "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_APPLY_PERMIT_PATH}")" == "not_started" ]]; then
      REMOTE_ALPHA_DEPLOY_ES_BINARIES_APPLY_RAN="false"
      REMOTE_ALPHA_DEPLOY_ES_BINARIES_KEEP_REMOTE_ARTIFACT_ROOT="false"
      if [[ "${batch_status}" == "${remote_alpha_deploy_es_binaries_stage_sudo_refused_status}" ]]; then
        remote_alpha_deploy_es_binaries_stage_note_sudo_unavailable "interactive sudo was refused before ES binary deployment apply started"
      else
        remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error "the interactive apply batch ended with exit status ${batch_status} before ES binary deployment apply started"
      fi
      echo "remote alpha ES binary deployment: the interactive apply batch ended with exit status ${batch_status} before apply started; nothing was deployed" >&2
      return 1
    fi
    REMOTE_ALPHA_DEPLOY_ES_BINARIES_APPLY_EXIT_CODE="${batch_status}"
  else
    remote_alpha_deploy_es_binaries_stage_expect_apply
    set +e
    remote_alpha_deploy_es_binaries_stage_run_remote_apply
    REMOTE_ALPHA_DEPLOY_ES_BINARIES_APPLY_EXIT_CODE=$?
    set -e
    if [[ "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_APPLY_EXIT_CODE}" != "0" ]]; then
      local apply_start_state
      apply_start_state="$(
        remote_alpha_deploy_es_binaries_stage_helper_start_state \
          "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_APPLY_EXIT_CODE}" \
          "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_APPLY_PERMIT_PATH}"
      )"
      local apply_stdout_state="absent"
      if [[ "${apply_start_state}" == "not_started" ]]; then
        apply_stdout_state="$(
          remote_alpha_deploy_es_binaries_stage_remote_file_state \
            "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_APPLY_STDOUT_ARTIFACT_PATH}"
        )"
      fi
      if [[ "${apply_start_state}" == "not_started" && "${apply_stdout_state}" == "present" ]]; then
        apply_start_state="started"
      fi
      if [[ "${apply_start_state}" == "not_started" ]]; then
        local apply_batch_status="${REMOTE_ALPHA_DEPLOY_ES_BINARIES_APPLY_EXIT_CODE}"
        REMOTE_ALPHA_DEPLOY_ES_BINARIES_APPLY_EXIT_CODE=""
        REMOTE_ALPHA_DEPLOY_ES_BINARIES_APPLY_RAN="false"
        REMOTE_ALPHA_DEPLOY_ES_BINARIES_KEEP_REMOTE_ARTIFACT_ROOT="false"
        if [[ "${apply_batch_status}" == "${remote_alpha_deploy_es_binaries_stage_sudo_refused_status}" ]]; then
          remote_alpha_deploy_es_binaries_stage_note_sudo_unavailable "noninteractive sudo was refused before ES binary deployment apply started"
        else
          remote_alpha_deploy_es_binaries_stage_note_wrapper_tooling_error \
            "the apply batch ended with exit status ${apply_batch_status} before ES binary deployment apply started"
        fi
        echo "remote alpha ES binary deployment: the apply batch ended with exit status ${apply_batch_status} before apply started; nothing was deployed" >&2
        return 1
      fi
    fi
  fi

  remote_alpha_deploy_es_binaries_stage_fetch_apply_summary "${tmpdir}/apply-stdout.txt" || {
    remote_alpha_deploy_es_binaries_stage_note_unfetched_summary "$?"
    return 1
  }
  REMOTE_ALPHA_DEPLOY_ES_BINARIES_KEEP_REMOTE_ARTIFACT_ROOT="false"
  if [[ "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_APPLY_EXIT_CODE}" != "0" ]]; then
    local apply_result apply_summary_path="${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_APPLY_SUMMARY_OUTPUT_PATH}"
    apply_result="$(
      remote_alpha_deploy_es_binaries_json_field "${apply_summary_path}" "overall_classification" 2>/dev/null || true
    )"
    if [[ -z "${apply_result}" ]]; then
      apply_result="$(
        remote_alpha_deploy_es_binaries_json_field "${apply_summary_path}" "result.status" 2>/dev/null || true
      )"
    fi
    if [[ -z "${apply_result}" && "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_APPLY_EXIT_CODE}" == "1" ]]; then
      apply_result="blocker"
    fi
    printf 'remote alpha ES binary deployment: apply result is %s; report: %s\n' \
      "${apply_result:-unknown}" "${apply_summary_path}" >&2
    remote_alpha_deploy_es_binaries_stage_visible_cleanup_if_needed || true
    return 1
  fi
  remote_alpha_deploy_es_binaries_stage_visible_cleanup_if_needed || return 1
}

remote_alpha_deploy_es_binaries_main() {
  if remote_alpha_deploy_es_binaries_has_ssh_target "$@"; then
    remote_alpha_deploy_es_binaries_stage_main "$@"
    return $?
  fi
  remote_alpha_deploy_es_binaries_host_main "$@"
}
