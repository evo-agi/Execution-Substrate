#!/usr/bin/env bash
set -euo pipefail
set +x
umask 077

CONFIRMATION_PHRASE="RESET DISPOSABLE REMOTE ALPHA VAULT"
DEFAULT_SERVICE_NAME="vault"
# A copy the operator keeps in their own home on the host; dry-run only
# reports whether it is there. This helper runs there over SSH as that
# operator, so $HOME is that home.
REMOTE_HEALTH_CHECK_PATH="${HOME:-}/es-service-bringup-check/10_health_check.sh"
VAULT_WORKLOAD_AUTH_SUMMARY_PATH="/var/tmp/execution-substrate-remote-alpha/vault-workload-auth-summary.json"

MODE="dry-run"
POST_UNSEAL_CHECK="false"
SERVICE_NAME="${REMOTE_ALPHA_VAULT_SERVICE_NAME:-${DEFAULT_SERVICE_NAME}}"
VAULT_CONFIG_PATH="${REMOTE_ALPHA_VAULT_CONFIG_PATH:-}"
VAULT_RAFT_PATH="${VAULT_RAFT_PATH:-}"
VAULT_ADDR_OVERRIDE="${VAULT_ADDR:-}"
VAULT_CACERT_OVERRIDE="${VAULT_CACERT:-}"
WORKLOAD_AUTH_CHECKER="${REMOTE_ALPHA_WORKLOAD_AUTH_CHECKER:-}"
# Set once per run by require_safe_workload_auth_checker, before anything changes.
RESOLVED_WORKLOAD_AUTH_CHECKER=""
# Set by run_execute_reset before it starts the new Vault, for stop_started_vault.
RAFT_BACKUP_PATH=""
# systemd stops a Vault that this helper started after so many seconds, unless
# the helper has called that off; see start_vault. Vault gets 90 seconds to
# start (systemd's default) and 60 to answer.
VAULT_GUARD_SECONDS=180
# The clock for that: the seconds since the host has started.
VAULT_GUARD_CLOCK=/proc/uptime
# Set by resolve_vault_unit: the name of the service that does it.
VAULT_GUARD=""
# Where the kernel shows the control groups, in which systemd keeps the processes
# of each unit.
VAULT_CONTROL_GROUPS=/sys/fs/cgroup
# A program that root runs to stop Vault: in start_vault, in its guard and in
# stop_started_vault. Its arguments are the unit and the folder of the control
# groups. When the names of the unit are changed while Vault runs, systemd can lose
# Vault: it says that the unit has stopped, but the process runs on. That process
# must not end, because systemd (255.4) can end with it. So it is suspended, and
# then it answers nobody. To freeze its control group would not last: systemd thaws
# the group at the next start of the unit.
# A process stays in the group with the name that systemd started it under. That
# group is in a slice, which may be in other slices, and may have groups of its own.
# When the unit has another name by now, systemd may still know the group. Only what
# was there before the stop is suspended, not a Vault that somebody has just started.
# The program prints the processes that it has suspended, and "again" when Vault was
# started again. It fails when the stop has failed. It has no ${...}, which systemd
# would replace in the command of a service.
VAULT_STOP='
  unit=$1 groups=$2 group=
  [ "$(systemctl show "$unit" --property=Id --value)" != "$unit" ] || group=$(systemctl show "$unit" --property=ControlGroup --value)
  look() {
    for slice in "$1"/*.slice; do [ ! -d "$slice" ] || look "$slice"; done
    [ ! -d "$1/$unit" ] || find "$1/$unit" -name cgroup.procs -exec cat {} +
  }
  processes() {
    {
      look "$groups"
      case "$group" in */*.service) find "$groups$group" -name cgroup.procs -exec cat {} + ;; esac
    } 2>/dev/null | sort -un
  }
  before=" $(echo $(processes)) " left=
  systemctl stop "$unit" || [ "$(systemctl show "$unit" --property=ActiveState,Job --value)" = inactive ] || exit 1
  for process in $(processes); do
    case "$before" in
      *" $process "*) kill -STOP "$process" && left="$left $process" ;;
      *) left="$left again" ;;
    esac
  done
  echo $left
'
# What a run of this helper locks, so that there is one at a time on the host.
# Every account can read it, and it is there wherever systemd runs.
VAULT_RUN_LOCK=/run/systemd/system
# Set by require_this_hosts_vault: the address where it found this host's Vault.
VAULT_FOUND=""
# Set by wait_for_vault_status, for the certificate check of vault_cli.
VAULT_SERVER_NAME=""
# Set by wait_for_vault_status, for require_checked_vault: systemd's name of this
# start of the Vault unit.
VAULT_INVOCATION=""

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

info() {
  printf '[INFO] %s\n' "$*"
}

warn() {
  printf '[WARN] %s\n' "$*" >&2
}

die() {
  printf '[ERROR] %s\n' "$*" >&2
  exit 1
}

usage() {
  cat <<'EOF'
Usage:
  remote_alpha_reset_disposable_vault.sh [--dry-run]
  remote_alpha_reset_disposable_vault.sh --unseal-only [--post-unseal-check]
  remote_alpha_reset_disposable_vault.sh --execute-reset [--post-unseal-check]

Options:
  --dry-run
      Read-only checks only. This is the default.
  --execute-reset
      Destructively move the configured Vault raft storage aside, reinitialize
      the disposable Remote Alpha Vault, and prompt for interactive unseal.
  --unseal-only
      Start/reach the existing Vault service and run interactive unseal only.
      This mode does not move raft storage and does not run vault operator init.
  --post-unseal-check
      After unseal, run the repo-supported Vault workload-auth checker with
      sudo in the operator's interactive terminal.
  --service-name <name>
      Vault systemd service name. Defaults to vault.
  --vault-config-path <path>
      Vault config path. Defaults to the -config path from systemd ExecStart.
  --vault-raft-path <path>
      Vault raft storage path. Overrides config parsing.
  --vault-addr <url>
      Vault CLI address. Defaults to VAULT_ADDR, config api_addr, or listener.
      Must start with https://.
  --vault-cacert <path>
      Vault CLI CA path. Defaults to VAULT_CACERT or config listener CA.
      Vault's certificate is always checked with it: without a CA file you can
      read, --execute-reset and --unseal-only refuse, and --dry-run does not
      ask Vault for its status.
      Of your other Vault settings the CLI gets only VAULT_CLIENT_CERT and
      VAULT_CLIENT_KEY.
  --workload-auth-checker <path>
      Repo-supported workload-auth checker path for --post-unseal-check.
      Defaults to the one in the checkout that holds this helper. Refused
      unless only root and you can change its scripts folder.
  --help

This helper is for disposable Remote Alpha infrastructure only. It does not run
the full CP/ES proof and it must not be used as production Vault lifecycle
automation.
EOF
}

confirm() {
  local prompt=$1
  local answer
  printf '%s\n' "${prompt}" >&2
  printf 'Type exactly: %s\n' "${CONFIRMATION_PHRASE}" >&2
  printf '> ' >&2
  IFS= read -r answer
  [[ "${answer}" == "${CONFIRMATION_PHRASE}" ]] || die "confirmation phrase did not match; no changes made"
}

require_tty() {
  [[ -t 0 ]] || die "--execute-reset requires interactive stdin"
  [[ -t 1 ]] || die "--execute-reset requires interactive stdout"
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || die "$1 is required"
}

unit_name() {
  if [[ "${SERVICE_NAME}" == *.service ]]; then
    printf '%s' "${SERVICE_NAME}"
  else
    printf '%s.service' "${SERVICE_NAME}"
  fi
}

systemctl_property() {
  local prop=$1
  local unit=${2:-$(unit_name)}
  systemctl show "${unit}" --property="${prop}" --value --no-pager 2>/dev/null || true
}

# Ask systemd for its own name of the Vault unit, and use only that one from then
# on. The operator may have given an alias. That can be removed, or name another
# unit, while the guard of start_vault waits, and the guard would then end while
# Vault runs, or stop the other unit. A pattern is a name for some commands of
# systemctl and not for others. Do this before anything changes. Each unit has a
# guard of its own, so that a run for another unit does not take it back.
resolve_vault_unit() {
  local id
  [[ "${SERVICE_NAME}" != *[*?[]* ]] || die "$(unit_name) is a pattern, so nothing was changed; give the name of this host's Vault unit with --service-name <name>"
  id="$(systemctl_property Id)"
  [[ -n "${id}" ]] || die "systemd does not answer about $(unit_name), so nothing was changed; run this helper again"
  SERVICE_NAME="${id}"
  VAULT_GUARD="remote-alpha-vault-reset-guard-${id}"
  # systemd also gives a name to a unit that it does not know, as after a typing error.
  [[ "$(systemctl_property LoadState) $(systemctl_property ActiveState)" != "not-found inactive" ]] || die "systemd knows no unit $(unit_name), so nothing was changed; give the name of this host's Vault unit with --service-name <name>"
  require_startable_vault_unit "so nothing was changed"
}

# Go on only when systemd has loaded the Vault unit, because it can start no other,
# and when the name in use is still systemd's own. The argument says what became of
# the host.
require_startable_vault_unit() {
  local state id
  state="$(systemctl_property LoadState)"
  id="$(systemctl_property Id)"
  [[ -n "${state}" && -n "${id}" ]] || die "systemd does not answer about $(unit_name), $1; run this helper again"
  [[ "${state}" == "loaded" ]] || die "systemd cannot start $(unit_name) (its load state is ${state}), $1; repair the unit, which is shown by: systemctl status $(unit_name)"
  [[ "${id}" == "$(unit_name)" ]] || die "$(unit_name) is now another name of ${id}, $1; run this helper again"
}

service_user_group() {
  local user group
  user="$(systemctl_property User)"
  group="$(systemctl_property Group)"
  [[ -n "${user}" ]] || user="root"
  [[ -n "${group}" ]] || group="${user}"
  printf '%s:%s' "${user}" "${group}"
}

execstart_config_path() {
  local exec_start
  exec_start="$(systemctl_property ExecStart)"
  python3 -I - "${exec_start}" <<'PY'
import re
import sys

value = sys.argv[1]
match = re.search(r"-config(?:=|\s+)([^\s;]+)", value)
if match:
    print(match.group(1))
PY
}

read_config_content() {
  local allow_interactive_sudo=$1
  [[ -n "${VAULT_CONFIG_PATH}" ]] || return 1

  if [[ -r "${VAULT_CONFIG_PATH}" ]]; then
    cat -- "${VAULT_CONFIG_PATH}"
    return 0
  fi

  if [[ "${allow_interactive_sudo}" == "yes" ]]; then
    sudo cat -- "${VAULT_CONFIG_PATH}"
    return 0
  fi

  if command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
    sudo -n cat -- "${VAULT_CONFIG_PATH}"
    return 0
  fi

  return 1
}

parse_config_field() {
  local field=$1
  local raw
  raw="$(cat)"
  FIELD="${field}" RAW_CONFIG="${raw}" python3 -I <<'PY'
import os
import re

field = os.environ["FIELD"]
raw = os.environ["RAW_CONFIG"]

def emit(value: str) -> None:
    if value:
        print(value)

if field == "raft_path":
    for kind in ("raft", "file"):
        match = re.search(r"storage\s+\"" + re.escape(kind) + r"\"\s*\{(?P<body>.*?)\n\s*\}", raw, re.S)
        if not match:
            continue
        path = re.search(r"(?:^|\n)\s*path\s*=\s*\"([^\"]+)\"", match.group("body"))
        if path:
            emit(path.group(1).strip())
            break
elif field == "api_addr":
    match = re.search(r"(?:^|\n)\s*api_addr\s*=\s*\"([^\"]+)\"", raw)
    if match:
        emit(match.group(1).strip())
elif field == "listener_addr":
    match = re.search(r"listener\s+\"tcp\"\s*\{(?P<body>.*?)\n\s*\}", raw, re.S)
    if match:
        addr = re.search(r"(?:^|\n)\s*address\s*=\s*\"([^\"]+)\"", match.group("body"))
        tls_disable = re.search(r"(?:^|\n)\s*tls_disable\s*=\s*(true|1)", match.group("body"))
        if addr:
            host_port = addr.group(1).strip()
            scheme = "http" if tls_disable else "https"
            if host_port.startswith("0.0.0.0:"):
                host_port = "127.0.0.1:" + host_port.split(":", 1)[1]
            emit(f"{scheme}://{host_port}")
elif field == "tls_client_ca_file":
    match = re.search(r"listener\s+\"tcp\"\s*\{(?P<body>.*?)\n\s*\}", raw, re.S)
    if match:
        for key in ("tls_client_ca_file", "tls_ca_file"):
            item = re.search(r"(?:^|\n)\s*" + key + r"\s*=\s*\"([^\"]+)\"", match.group("body"))
            if item:
                emit(item.group(1).strip())
                break
PY
}

config_field_from_file() {
  local allow_interactive_sudo=$1
  local field=$2
  if [[ "${allow_interactive_sudo}" == "yes" ]]; then
    read_config_content "${allow_interactive_sudo}" | parse_config_field "${field}"
  else
    read_config_content "${allow_interactive_sudo}" 2>/dev/null | parse_config_field "${field}"
  fi
}

ensure_config_path() {
  if [[ -z "${VAULT_CONFIG_PATH}" ]]; then
    VAULT_CONFIG_PATH="$(execstart_config_path)"
  fi
}

detect_raft_path() {
  local allow_interactive_sudo=$1
  local parsed=""

  if [[ -n "${VAULT_RAFT_PATH}" ]]; then
    printf '%s' "${VAULT_RAFT_PATH}"
    return 0
  fi

  ensure_config_path
  if [[ -n "${VAULT_CONFIG_PATH}" ]]; then
    parsed="$(config_field_from_file "${allow_interactive_sudo}" raft_path || true)"
    if [[ -n "${parsed}" ]]; then
      VAULT_RAFT_PATH="${parsed}"
      printf '%s' "${VAULT_RAFT_PATH}"
      return 0
    fi
  fi

  parsed="$(detect_single_raft_directory_candidate || true)"
  if [[ -n "${parsed}" ]]; then
    VAULT_RAFT_PATH="${parsed}"
    printf '%s' "${VAULT_RAFT_PATH}"
    return 0
  fi

  return 1
}

detect_single_raft_directory_candidate() {
  local root candidate found=""
  local count=0
  for root in /opt/vault /var/lib/vault /srv/vault; do
    [[ -d "${root}" ]] || continue
    while IFS= read -r candidate; do
      [[ -n "${candidate}" ]] || continue
      found="${candidate}"
      count=$((count + 1))
    done < <(find "${root}" -maxdepth 2 -type d -name raft 2>/dev/null | sort)
  done

  if [[ "${count}" -eq 1 ]]; then
    printf '%s' "${found}"
  elif [[ "${count}" -gt 1 ]]; then
    warn "multiple raft directory candidates found; supply --vault-raft-path explicitly"
  fi
}

detect_vault_addr() {
  local allow_interactive_sudo=$1
  local parsed=""
  local listener=""
  local summary_addr=""

  if [[ -n "${VAULT_ADDR_OVERRIDE}" ]]; then
    printf '%s' "${VAULT_ADDR_OVERRIDE}"
    return 0
  fi

  ensure_config_path
  if [[ -n "${VAULT_CONFIG_PATH}" ]]; then
    parsed="$(config_field_from_file "${allow_interactive_sudo}" api_addr || true)"
    listener="$(config_field_from_file "${allow_interactive_sudo}" listener_addr || true)"
    if [[ -n "${parsed}" ]]; then
      printf '%s' "${parsed}"
      return 0
    fi
    if [[ -n "${listener}" ]]; then
      printf '%s' "${listener}"
      return 0
    fi
  fi

  summary_addr="$(summary_field vault.address || true)"
  if [[ -n "${summary_addr}" ]]; then
    printf '%s' "${summary_addr}"
    return 0
  fi

  printf '%s' "https://127.0.0.1:8200"
}

detect_vault_cacert() {
  local allow_interactive_sudo=$1
  local parsed=""

  if [[ -n "${VAULT_CACERT_OVERRIDE}" ]]; then
    printf '%s' "${VAULT_CACERT_OVERRIDE}"
    return 0
  fi

  ensure_config_path
  if [[ -n "${VAULT_CONFIG_PATH}" ]]; then
    parsed="$(config_field_from_file "${allow_interactive_sudo}" tls_client_ca_file || true)"
    if [[ -n "${parsed}" ]]; then
      printf '%s' "${parsed}"
      return 0
    fi
  fi
}

validate_raft_path() {
  local path=$1
  [[ -n "${path}" ]] || die "VAULT_RAFT_PATH is empty"
  [[ "${path}" == /* ]] || die "VAULT_RAFT_PATH must be absolute: ${path}"
  [[ "${path}" != *$'\n'* ]] || die "VAULT_RAFT_PATH must not contain newlines"
  [[ "${path}" != *".."* ]] || die "VAULT_RAFT_PATH must not contain '..'"

  local trimmed="${path%/}"
  case "${trimmed}" in
    ""|"/"|"/var"|"/var/lib"|"/opt"|"/home"|"/etc"|"/usr"|"/tmp")
      die "refusing broad Vault raft path: ${path}"
      ;;
  esac
}

# The Vault account may write the directory that holds the raft directory
# (it owns /opt/vault on the box), and it may be able to replace the config
# that names the raft path. So the reset only moves a raft directory that is
# a real directory already belonging to the Vault account: moving and
# recreating it then gives that account nothing it did not own before.
require_vault_owned_raft_dir() {
  local path=$1
  local vault_user=$2
  local owner=""

  if sudo test -L "${path}"; then
    die "Vault raft path is a symbolic link: ${path}"
  fi
  sudo test -d "${path}" || die "Vault raft path is not an existing directory: ${path}"
  owner="$(sudo stat -c '%U' -- "${path}")"
  [[ "${owner}" == "${vault_user}" ]] || die "Vault raft path ${path} belongs to ${owner}, not to the Vault service user ${vault_user}; refusing to move it"
}

# Stops Vault, moves the raft directory aside and creates an empty one for the
# Vault account. The Vault account can choose the raft path and owns the
# directories below /opt/vault, so it can change any name in that path, not
# only the last one (audit 03 of PR #49, A03-1). Root therefore never acts on
# the path by name: one step reaches the raft directory's parent from / without
# following a link, moves the entry only if it is still a directory of the
# Vault account, creates the new one in the same parent and hands it over
# through its own descriptor, which a hard link cannot stand in for. The reset
# also refuses to continue while a process still runs as the Vault account.
replace_raft_directory() {
  local vault_user=$1
  local vault_group=$2
  local backup_path=$3

  info "Stopping $(unit_name)"
  sudo systemctl stop "$(unit_name)"
  if [[ "${vault_user}" != "root" ]] && sudo pgrep -u "${vault_user}" >/dev/null 2>&1; then
    die "processes still run as ${vault_user} after $(unit_name) stopped; nothing was moved and Vault stays stopped. List them with: pgrep -a -u ${vault_user}"
  fi
  # Whatever answers now is not the Vault of this host, and it would get the init.
  if [[ -n "$(vault_status_json || true)" ]]; then
    die "another Vault answers at ${VAULT_ADDR} while $(unit_name) is stopped; nothing was moved and $(unit_name) stays stopped; give the address of this host's Vault with --vault-addr https://<host>:<port>"
  fi
  # systemd knows the unit from memory while Vault runs. Once it has stopped, systemd
  # may read the unit's file again, which can be gone, masked or broken by now, or
  # have another name and this one as a link.
  require_startable_vault_unit "so nothing was moved and Vault stays stopped"
  info "Moving ${VAULT_RAFT_PATH} to ${backup_path} and recreating it for ${vault_user}:${vault_group}"
  # Every step works through a descriptor of the raft directory's parent,
  # reached from / without following a link, so no name the Vault account
  # can change (the raft entry, or a directory above it that it owns) can
  # point root anywhere else.
  local status=0
  sudo python3 -I - "${VAULT_RAFT_PATH}" "${backup_path##*/}" "${vault_user}" "${vault_group}" <<'PY' || status=$?
import grp
import os
import pwd
import stat
import sys

path, backup_name, user, group = sys.argv[1:5]
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def stop(code, message):
    print(f"[ERROR] {message}", file=sys.stderr)
    sys.exit(code)


uid = int(user) if user.isdigit() else pwd.getpwnam(user).pw_uid
gid = int(group) if group.isdigit() else grp.getgrnam(group).gr_gid
parts = [part for part in path.split("/") if part]
if not parts or any(part in (".", "..") for part in parts) or "/" in backup_name or backup_name in ("", ".", ".."):
    stop(2, f"refusing raft path {path}; nothing was moved and Vault stays stopped")
parent_fd = os.open("/", DIR_FLAGS)
for index, part in enumerate(parts[:-1]):
    try:
        next_fd = os.open(part, DIR_FLAGS, dir_fd=parent_fd)
    except OSError as exc:
        shown = "/" + "/".join(parts[: index + 1])
        stop(2, f"{shown} is not a directory or is a symbolic link ({exc.strerror}); nothing was moved and Vault stays stopped")
    os.close(parent_fd)
    parent_fd = next_fd
name = parts[-1]
try:
    info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
except OSError as exc:
    stop(2, f"{path} cannot be read ({exc.strerror}); nothing was moved and Vault stays stopped")
if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid:
    stop(2, f"{path} is no longer a directory of the Vault service user; nothing was moved and Vault stays stopped")
try:
    os.rename(name, backup_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
except OSError as exc:
    stop(2, f"{path} could not be moved to {backup_name} ({exc.strerror}); nothing was moved and Vault stays stopped")


def recreate():
    try:
        os.mkdir(name, 0o700, dir_fd=parent_fd)
    except FileExistsError:
        stop(3, f"something created {path} after the move")
    try:
        new_fd = os.open(name, DIR_FLAGS, dir_fd=parent_fd)
    except OSError:
        stop(3, f"something replaced {path} after the move")
    new_info = os.fstat(new_fd)
    if new_info.st_uid != os.geteuid() or os.listdir(new_fd):
        stop(3, f"something replaced {path} after the move")
    os.fchown(new_fd, uid, gid)
    os.fchmod(new_fd, 0o700)


# The old directory has moved, so every failure from here on exits with 3.
try:
    recreate()
except SystemExit:
    raise
except BaseException as exc:
    stop(3, f"{path} was not recreated after the move ({exc})")
PY
  case "${status}" in
    0) ;;
    3) die "${VAULT_RAFT_PATH} was not recreated after the move; the old data is in ${backup_path} and Vault stays stopped" ;;
    *) die "the raft directory was not replaced (exit ${status}); nothing was moved and Vault stays stopped" ;;
  esac
}

# The workload-auth checker that --post-unseal-check runs with sudo: the one
# named by --workload-auth-checker (or REMOTE_ALPHA_WORKLOAD_AUTH_CHECKER),
# else the one in the checkout that holds this helper. It is never looked for
# anywhere else. A helper staged on its own, or read from standard input, has
# no checkout and so no default. This prints the path resolved to an
# absolute path with no "..", "." or symbolic link. A run calls it once,
# through require_safe_workload_auth_checker before anything changes, and
# sudo runs that resolved path, so no step of the name as given (a folder
# another account owns, the working folder, a link) can change what sudo runs.
detect_workload_auth_checker() {
  local source="${BASH_SOURCE[0]:-}" candidate
  if [[ -n "${WORKLOAD_AUTH_CHECKER}" ]]; then
    candidate="${WORKLOAD_AUTH_CHECKER}"
  else
    [[ -f "${source}" ]] || return 0
    candidate="$(dirname -- "${source}")/remote_alpha_vault_workload_auth_check.sh"
  fi
  python3 -I -c 'import os, sys; sys.stdout.write(os.path.realpath(sys.argv[1]))' "${candidate}"
}

# Print why someone other than root and this user could change the code sudo
# would run for the checker, one reason per line, and exit 1; print nothing
# and exit 0 when nobody else can. The checker sources files from the
# scripts folder that holds it, so the whole folder counts, as in the root
# helpers' checkout check (checkout_problems in
# scripts/internal/remote_alpha_upgrade_service.py): every folder from / down to
# it belongs to root or this user and is writable by neither its group nor
# others unless it has the sticky bit (as /tmp has); everything in it belongs
# to root or this user, is a folder or a regular file, and is writable by
# neither its group nor others. No symbolic link counts.
workload_auth_checker_problems() {
  python3 -I - "$1" <<'WORKLOAD_AUTH_CHECKER_PY'
import os
import stat
import sys

checker = os.path.abspath(sys.argv[1])
trusted = (0, os.geteuid())
problems = []
scripts_dir = os.path.dirname(checker)
real = os.path.realpath(checker)
if real != checker:
    problems.append(f"{checker} is reached through a symbolic link ({real})")
elif os.path.basename(scripts_dir) != "scripts":
    problems.append(f"{checker} is not in a checkout's scripts folder, whose files it sources")
else:
    path = scripts_dir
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
        if st.st_uid not in trusted:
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
        if st.st_uid not in trusted:
            problems.append(f"{path} belongs to uid {st.st_uid}")
        if mode & 0o022:
            problems.append(f"{path} is writable by its group or others ({mode:04o})")

    entry(scripts_dir)

    def walk_error(exc):
        problems.append(f"{exc.filename}: {exc.strerror}")

    for top, dirs, files in os.walk(scripts_dir, onerror=walk_error):
        dirs.sort()
        for name in sorted(dirs) + sorted(files):
            entry(os.path.join(top, name))
    if not problems and not (os.path.isfile(checker) and os.access(checker, os.X_OK)):
        problems.append(f"{checker} is not an executable file")
for problem in problems:
    print(problem)
sys.exit(1 if problems else 0)
WORKLOAD_AUTH_CHECKER_PY
}

# Dry-run: say which checker --post-unseal-check would run, and whether it
# would be refused.
report_workload_auth_checker() {
  local checker problems
  checker="$(detect_workload_auth_checker)"
  if [[ -z "${checker}" ]]; then
    warn "Workload-auth checker: none (this helper is not in an ES checkout and --workload-auth-checker was not given)"
  elif [[ ! -e "${checker}" ]]; then
    warn "Workload-auth checker not found at ${checker}"
  elif problems="$(workload_auth_checker_problems "${checker}")"; then
    info "Workload-auth checker: ${checker}"
  else
    warn "Workload-auth checker ${checker} would be refused: $(printf '%s' "${problems}" | head -n 5 | paste -sd ';' -)"
  fi
}

# Stop unless the resolved checker exists and nobody but root and this user
# can change it.
require_workload_auth_checker_custody() {
  local checker=$1 problems
  [[ -e "${checker}" ]] || die "--post-unseal-check: no workload-auth checker at ${checker}; pass --workload-auth-checker <checkout>/scripts/remote_alpha_vault_workload_auth_check.sh"
  if ! problems="$(workload_auth_checker_problems "${checker}")"; then
    die "--post-unseal-check: refusing to run ${checker} with sudo, someone other than root and $(id -un) can change it ($(printf '%s' "${problems}" | head -n 5 | paste -sd ';' -)); take group and other write off every file and folder in the checkout, and keep it in folders only root and you can change"
  fi
}

# Resolve the checker --post-unseal-check may run with sudo, check it, keep
# the resolved path for this run in RESOLVED_WORKLOAD_AUTH_CHECKER and print
# it; or stop. main calls this once, before anything changes.
require_safe_workload_auth_checker() {
  local checker
  checker="$(detect_workload_auth_checker)"
  [[ -n "${checker}" ]] || die "--post-unseal-check: this helper is not in an ES checkout; pass --workload-auth-checker <checkout>/scripts/remote_alpha_vault_workload_auth_check.sh"
  require_workload_auth_checker_custody "${checker}"
  RESOLVED_WORKLOAD_AUTH_CHECKER="${checker}"
  printf '%s' "${checker}"
}

summary_field() {
  local dotted_path=$1
  [[ -r "${VAULT_WORKLOAD_AUTH_SUMMARY_PATH}" ]] || return 1
  # The summary can name the Vault address, so it counts only when its folder
  # passes the check its writers run, which keeps other accounts from planting it.
  remote_alpha_prepare_output_dir "$(dirname "${VAULT_WORKLOAD_AUTH_SUMMARY_PATH}")" || return 1
  python3 -I - "${VAULT_WORKLOAD_AUTH_SUMMARY_PATH}" "${dotted_path}" <<'PY'
import json
import sys

path = sys.argv[1]
dotted_path = sys.argv[2]
with open(path, encoding="utf-8") as handle:
    value = json.load(handle)
for part in dotted_path.split("."):
    if isinstance(value, dict):
        value = value.get(part)
    else:
        value = None
        break
if value is None:
    sys.exit(1)
if isinstance(value, bool):
    print("true" if value else "false")
else:
    print(value)
PY
}

# Print why the Vault CLI could not check Vault's certificate with this address
# and this CA file, and what to do about it, and exit 1; print nothing and exit
# 0 when it can.
vault_certificate_check_problem() {
  local addr=$1
  local cacert=$2
  if [[ "${addr}" != https://* ]]; then
    printf '%s' "the Vault address ${addr} does not start with https://, so Vault's certificate cannot be checked and nothing was sent to it; run remote_alpha_reset_disposable_vault.sh on the host with --vault-addr https://<host>:<port>"
  elif [[ -z "${cacert}" ]]; then
    printf '%s' "found no CA file to check Vault's certificate with, so nothing was sent to Vault; run remote_alpha_reset_disposable_vault.sh on the host with --vault-cacert <file>"
  elif [[ ! -f "${cacert}" || ! -r "${cacert}" ]]; then
    printf '%s' "$(id -un) cannot read a CA file at ${cacert} to check Vault's certificate with, so nothing was sent to Vault; run remote_alpha_reset_disposable_vault.sh on the host with --vault-cacert <file>"
  else
    return 0
  fi
  return 1
}

# Choose the address and the CA file for every later vault_cli, or stop.
vault_env_prefix() {
  local addr=$1
  local cacert=$2
  local problem
  problem="$(vault_certificate_check_problem "${addr}" "${cacert}")" || die "${problem}"
  VAULT_ADDR="${addr}"
  VAULT_CACERT="${cacert}"
}

# Run the Vault CLI with the settings listed here and no others: an empty
# environment, and a home folder that does not exist. Then nothing but
# VAULT_ADDR and VAULT_CACERT decides where the CLI connects and which
# certificate it accepts. The helper needs no token, so the one in
# ~/.vault-token stays at home too.
vault_cli() {
  local settings=(
    "PATH=${PATH}"
    "HOME=/nonexistent"
    "TERM=${TERM:-dumb}"
    "VAULT_ADDR=${VAULT_ADDR}"
    "VAULT_CACERT=${VAULT_CACERT}"
  )
  # The operator's own certificate, for a Vault that asks for one.
  [[ -z "${VAULT_CLIENT_CERT:-}" ]] || settings+=("VAULT_CLIENT_CERT=${VAULT_CLIENT_CERT}")
  [[ -z "${VAULT_CLIENT_KEY:-}" ]] || settings+=("VAULT_CLIENT_KEY=${VAULT_CLIENT_KEY}")
  # The CLI's own limit is 60 seconds, too long for one look of many.
  [[ "$1" != status ]] || settings+=("VAULT_CLIENT_TIMEOUT=5s")
  [[ -z "${VAULT_SERVER_NAME}" ]] || settings+=("VAULT_TLS_SERVER_NAME=${VAULT_SERVER_NAME}")
  env -i "${settings[@]}" vault "$@"
}

vault_status_json() {
  set +e
  vault_cli status -format=json 2>/dev/null
  local rc=$?
  set -e
  return "${rc}"
}

vault_status_field() {
  local field=$1
  local raw
  raw="$(cat)"
  STATUS_FIELD="${field}" STATUS_JSON="${raw}" python3 -I <<'PY'
import json
import os
import sys

field = os.environ["STATUS_FIELD"]
try:
    payload = json.loads(os.environ["STATUS_JSON"])
except Exception:
    sys.exit(1)
value = payload.get(field)
if isinstance(value, bool):
    print("true" if value else "false")
elif value is not None:
    print(value)
else:
    sys.exit(1)
PY
}

print_last_summary_status() {
  local checked_at summary_initialized summary_sealed summary_status
  checked_at="$(summary_field checked_at || true)"
  summary_initialized="$(summary_field vault.initialized || true)"
  summary_sealed="$(summary_field vault.sealed || true)"
  summary_status="$(summary_field vault.health_http_status || true)"
  if [[ -n "${checked_at}${summary_initialized}${summary_sealed}${summary_status}" ]]; then
    warn "Latest workload-auth summary observed checked_at=${checked_at:-unknown} initialized=${summary_initialized:-unknown} sealed=${summary_sealed:-unknown} health_http_status=${summary_status:-unknown}; this is evidence only and may be stale"
  fi
}

print_vault_status() {
  local status_json initialized sealed
  status_json="$(vault_status_json || true)"
  if [[ -z "${status_json}" ]]; then
    warn "Vault status is unavailable from the CLI at ${VAULT_ADDR}"
    print_last_summary_status
    return 1
  fi
  initialized="$(printf '%s' "${status_json}" | vault_status_field initialized || true)"
  sealed="$(printf '%s' "${status_json}" | vault_status_field sealed || true)"
  info "Vault initialized=${initialized:-unknown} sealed=${sealed:-unknown}"
}

dry_run() {
  local id active fragment dropins identity raft_path addr cacert problem
  # The operator may take the name of the unit from here, so show no alias.
  id="$(systemctl_property Id)"
  [[ -z "${id}" || "${SERVICE_NAME}" == *[*?[]* ]] || SERVICE_NAME="${id}"
  ensure_config_path
  active="$(systemctl_property ActiveState)"
  fragment="$(systemctl_property FragmentPath)"
  dropins="$(systemctl_property DropInPaths)"
  identity="$(service_user_group)"
  raft_path="$(detect_raft_path no || true)"
  addr="$(detect_vault_addr no)"
  cacert="$(detect_vault_cacert no || true)"

  info "Mode: dry-run"
  info "Vault unit: $(unit_name)"
  info "Vault service state: ${active:-unknown}"
  info "Vault service user/group: ${identity}"
  info "Vault unit path: ${fragment:-unknown}"
  info "Vault drop-ins: ${dropins:-none}"
  info "Vault config path: ${VAULT_CONFIG_PATH:-unknown}"
  if [[ -n "${raft_path}" ]]; then
    validate_raft_path "${raft_path}"
    info "Vault raft path detected: ${raft_path}"
  else
    warn "Vault raft path was not config-detected without interactive sudo; --execute-reset will re-check with sudo, or supply --vault-raft-path"
    if [[ -d /opt/vault/raft ]]; then
      warn "Candidate raft path exists: /opt/vault/raft"
    fi
  fi
  info "Vault CLI address: ${addr}"
  if [[ -n "${cacert}" ]]; then
    info "Vault CLI CA path: ${cacert}"
  fi
  if problem="$(vault_certificate_check_problem "${addr}" "${cacert}")"; then
    vault_env_prefix "${addr}" "${cacert}"
    print_vault_status || true
  else
    warn "Vault status not checked: ${problem}"
    print_last_summary_status
  fi
  report_workload_auth_checker
  if [[ -e "${REMOTE_HEALTH_CHECK_PATH}" ]]; then
    info "Health-check path present: ${REMOTE_HEALTH_CHECK_PATH}"
  else
    warn "Health-check path missing: ${REMOTE_HEALTH_CHECK_PATH}"
  fi
  info "Dry-run complete; no host mutation was performed."
}

# Wait until this host's Vault answers, for 60 seconds.
wait_for_vault_status() {
  local deadline=$((SECONDS + 60))
  while VAULT_INVOCATION="$(systemctl_property InvocationID)"; [[ -z "$(vault_status_json || true)" ]]; do
    ((SECONDS < deadline)) || die "Vault CLI did not become reachable at ${VAULT_ADDR}; if Vault runs there, check that its certificate names that address and was signed by the CA in ${VAULT_CACERT}, or give the right one with --vault-cacert <file>"
    sleep 2
  done
  require_this_hosts_vault
  # The name may have a second address, where another Vault answers. So the CLI
  # gets the one that was looked at, and the name only to check the certificate.
  VAULT_ADDR="${VAULT_FOUND% *}"
  VAULT_SERVER_NAME="${VAULT_FOUND#* }"
}

# Go on only when this host's Vault answers at VAULT_ADDR, and keep what
# vault_is_this_hosts prints in VAULT_FOUND.
require_this_hosts_vault() {
  local status=0
  VAULT_FOUND="$(vault_is_this_hosts)" || status=$?
  [[ "${status}" != 0 ]] || return 0
  [[ "$(systemctl_property ActiveState)" == "active" ]] || die "$(unit_name) has stopped again; run this helper again"
  [[ "${status}" == 3 ]] || die "could not find out whether the Vault that answers at ${VAULT_ADDR} is $(unit_name) of this host; run this helper again"
  die "the Vault that answers at ${VAULT_ADDR} is not $(unit_name) of this host; give the address of this host's Vault with --vault-addr https://<host>:<port>"
}

# Go on only when the Vault that wait_for_vault_status has looked at has run ever
# since: while its process runs, no other process can listen at the address.
require_checked_vault() {
  [[ -n "${VAULT_INVOCATION}" && "$(systemctl_property ActiveState) $(systemctl_property InvocationID)" == "active ${VAULT_INVOCATION}" ]] || die "$(unit_name) has stopped or was started again $1"
}

# Unseal Vault with the key that the CLI asks for. The operator may have waited
# for long before that, and may wait again before typing the key.
unseal_vault() {
  local status=0
  require_checked_vault "since it was checked, so the key was not asked for; run --unseal-only"
  {
    vault_cli operator unseal
  } || status=$?
  require_checked_vault "while the key was asked for, so another process may have the key; look at: systemctl status $(unit_name)"
  return "${status}"
}

# Go on only when the checked Vault says that it is unsealed. Right after the
# unseal it may be too busy to answer a look within its 5 seconds, so look again
# for 60 seconds.
require_unsealed_vault() {
  local deadline=$((SECONDS + 60))
  local status_json sealed
  while status_json="$(vault_status_json || true)"; [[ -z "${status_json}" ]]; do
    ((SECONDS < deadline)) || die "Vault status was unavailable after unseal"
    sleep 2
  done
  require_checked_vault "before it said that it is unsealed; run --unseal-only"
  sealed="$(printf '%s' "${status_json}" | vault_status_field sealed || true)"
  [[ "${sealed}" == "false" ]] || die "Vault still reports sealed=${sealed:-unknown}"
  info "Vault sealed=false verified."
}

# Whether the process of the Vault unit answers at VAULT_ADDR. A Vault
# elsewhere whose certificate comes from the same CA passes the certificate
# check. So this connects to the address and looks in the kernel's tables for
# the other end of the connection: the unit's process must hold it. Print that
# address with the IP address in place of the name, and then the name. Exit 3
# when another process holds it, and 1 when that cannot be said: when no process
# has taken the connection, as while Vault is too busy, or when the look itself
# failed, as sudo does when it gets no password.
vault_is_this_hosts() {
  sudo python3 -I - "${VAULT_ADDR}" "$(systemctl_property MainPID)" <<'PY'
import ipaddress
import os
import socket
import sys
import time
from urllib.parse import urlsplit

url, pid = urlsplit(sys.argv[1]), sys.argv[2]


def endpoint(address, port):
    address = ipaddress.ip_address(address)
    return getattr(address, "ipv4_mapped", None) or address, port


def table_endpoint(text):
    # The kernel writes an address as 32-bit words in the byte order of the CPU.
    words, port = text.split(":")
    raw = b"".join(int(words[i:i + 8], 16).to_bytes(4, sys.byteorder) for i in range(0, len(words), 8))
    return endpoint(raw, int(port, 16))


def sockets_of_unit():
    held = set()
    for fd in os.listdir(f"/proc/{pid}/fd"):
        try:
            held.add(os.readlink(f"/proc/{pid}/fd/{fd}"))
        except FileNotFoundError:
            pass
    return held


def other_ends(here, there):
    # A host without IPv6 has no second table.
    for table in filter(os.path.exists, ("/proc/net/tcp", "/proc/net/tcp6")):
        with open(table, encoding="ascii") as lines:
            next(lines)
            for line in lines:
                fields = line.split()
                # A firewall may show Vault another address of the caller, but the same port.
                if table_endpoint(fields[1]) == there and table_endpoint(fields[2])[1] == here[1]:
                    yield f"socket:[{fields[9]}]", fields[3]


try:
    with socket.create_connection((url.hostname, url.port or 443), timeout=5) as connection:
        here, there = (endpoint(name[0].partition("%")[0], name[1]) for name in (connection.getsockname(), connection.getpeername()))
        # The process has the connection only once it has accepted it.
        for _ in range(50):
            ends = dict(other_ends(here, there))
            if sockets_of_unit().intersection(ends):
                shown = f"[{there[0]}]" if there[0].version == 6 else there[0]
                print(f"https://{shown}:{there[1]} {url.hostname}")
                sys.exit(0)
            time.sleep(0.1)
        # Until a process takes it, the other end is established (01), or waits for
        # room (03), and has no socket. After a process has closed it, the state is another.
        if ends.get("socket:[0]") in ("01", "03"):
            sys.exit("[ERROR] no process has taken the connection within 5 seconds")
except OSError as err:
    sys.exit(f"[ERROR] {err}")
sys.exit(3)
PY
}

# Let no other run of this helper begin before this one has ended. One that still
# waits, for example behind a connection that hangs, could stop Vault when another
# has already ended well, or take back what stops the other's new Vault. The
# kernel holds the lock until this process and its children have ended, however
# they end, also while they are suspended.
take_run_lock() {
  { exec 9<"${VAULT_RUN_LOCK}"; } 2>/dev/null || die "cannot open ${VAULT_RUN_LOCK}, so nothing was changed; run this on the host whose systemd runs $(unit_name)"
  python3 -I - "${VAULT_RUN_LOCK}" <<'PY' || exit 1
import fcntl
import sys

try:
    fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit(f"[ERROR] another run of this helper has not ended, so nothing was changed; end it first, its process is shown by: sudo fuser -v {sys.argv[1]}")
PY
}

# Start Vault and wait until it answers. Anyone who reaches a Vault that is
# not initialized can initialize it. So until keep_vault says that this one is,
# it does not outlive this helper: whatever ends the helper, stop_started_vault
# stops Vault again. A helper that was killed or suspended cannot do that, nor
# one that lost its terminal where sudo wants a password. Then systemd does it,
# with a service that is there before the start, the guard. It is no timer,
# because systemd counts the time of one set with --on-active from zero again when
# it reloads. It is told when to stop Vault, not how long to wait, because it may
# be restarted: needrestart does that after an update of a library, and systemd
# when it was killed. For systemd some signals mean an orderly end, so they are
# named, and there is no limit to how often. systemctl isolate leaves it alone,
# whatever the target, because it has no default dependencies either. It asks again
# when the stop fails, as it does while systemd re-executes itself. But a stop
# also fails, every time, once the unit was removed. So the guard ends when systemd
# says that Vault does not run and has no job, such as a start that still waits.
# Otherwise it would stop a Vault that is installed much later. systemd says the
# same about an alias that was removed while Vault runs, so the guard gets
# systemd's own name of the unit; see resolve_vault_unit. It also says so when it
# has lost Vault; see VAULT_STOP.
start_vault() {
  trap stop_started_vault EXIT HUP INT QUIT TERM
  info "Starting $(unit_name)"
  # All in one sudo, which may ask for a password each time: nothing comes
  # between the guard and the start, not even Ctrl-Z, nor between the guard that
  # an earlier run may have left and this one. If its time is over all the same,
  # Vault is stopped here, whatever has become of the helper.
  sudo bash -c '
    guard=$1 seconds=$2 unit=$3 clock=$4 stop=$5 groups=$6
    trap "" HUP INT QUIT TERM TSTP
    systemctl stop "${guard}" 2>/dev/null
    IFS=. read -r now _ <"${clock}" || exit
    systemd-run --quiet --collect --property=Restart=on-failure --property=StartLimitIntervalSec=0 \
      --property="RestartForceExitStatus=SIGHUP SIGINT SIGPIPE SIGTERM" --property=IgnoreOnIsolate=yes \
      --property=DefaultDependencies=no --unit="${guard}" \
      sh -c "while IFS=. read -r now rest <\"\$3\" && [ \"\$now\" -lt \"\$1\" ]; do sleep 1; done; until sh -c \"\$4\" sh \"\$2\" \"\$5\"; do sleep 1; done" \
      sh "$((now + seconds))" "${unit}" "${clock}" "${stop}" "${groups}" || exit
    trap - HUP INT QUIT TERM
    # sudo may have waited long for the password, and the name changed meanwhile.
    id=$(systemctl show "${unit}" --property=Id --value)
    case "${id}" in
      "${unit}") ;;
      "") echo "[ERROR] systemd does not answer about ${unit}, so it was not started" >&2; exit 1 ;;
      *) echo "[ERROR] ${unit} is now another name of ${id}, so it was not started" >&2; exit 1 ;;
    esac
    systemctl start "${unit}" || exit
    systemctl is-active --quiet "${guard}" && exit
    sh -c "${stop}" sh "${unit}" "${groups}" >/dev/null
    echo "[ERROR] ${unit} took more than ${seconds} seconds to start" >&2
    exit 1
  ' bash "${VAULT_GUARD}" "${VAULT_GUARD_SECONDS}" "$(unit_name)" "${VAULT_GUARD_CLOCK}" "${VAULT_STOP}" "${VAULT_CONTROL_GROUPS}"
  wait_for_vault_status
}

# Whether systemd says that the guard is gone. A guard that is being restarted is
# inactive for a moment too, but systemd still has a job for it.
vault_guard_is_gone() {
  [[ "$(systemctl_property ActiveState,Job "${VAULT_GUARD}")" == "inactive" ]]
}

# Vault is initialized, so it may outlive this helper: take back the guard of
# this run, or of an earlier one that ended early. Warn, or die, as the argument
# says, when Vault does not stay up all the same: the guard may have told systemd
# to stop it just before.
keep_vault() {
  local report=$1
  trap - EXIT HUP INT QUIT TERM
  vault_guard_is_gone || sudo systemctl stop "${VAULT_GUARD}" || true
  if ! vault_guard_is_gone; then
    "${report}" "systemd may stop $(unit_name) within ${VAULT_GUARD_SECONDS} seconds; call that off with: sudo systemctl stop ${VAULT_GUARD}, then run --unseal-only"
  elif [[ "$(systemctl_property ActiveState)" != "active" ]]; then
    "${report}" "$(unit_name) does not stay up, probably because ${VAULT_GUARD} has stopped it; run --unseal-only"
  fi
}

# The trap of start_vault for the end of this helper and for every signal that
# ends it. The signals need it themselves: a signal that only ends the helper
# can also end an EXIT trap that has just begun.
stop_started_vault() {
  # Another Ctrl-C must not end the stop, nor a message that nobody can read.
  trap '' HUP INT QUIT TERM PIPE
  trap - EXIT
  # Taken before anything is said: in the bash of macOS, a message that nobody
  # could read comes out again in the next $(...).
  local unit left old_data="${RAFT_BACKUP_PATH:+; the old data is in ${RAFT_BACKUP_PATH}}"
  unit="$(unit_name)"
  # sudo may ask for a password now, so say first what it is for.
  warn "Stopping ${unit} again: it may not be initialized, and then anyone who reaches it can initialize it" || true
  left="$(sudo sh -c "${VAULT_STOP}" sh "${unit}" "${VAULT_CONTROL_GROUPS}")" && [[ "${left}" != *again* ]] || die "${unit} may still run${old_data}; stop it with: sudo systemctl stop ${unit}"
  # Nothing is left for the guard.
  sudo systemctl stop "${VAULT_GUARD}" 2>/dev/null || true
  [[ -z "${left}" ]] || die "systemd did not stop process ${left} of ${unit}, so it was suspended and answers nobody${old_data}; do not kill it; run this, also with a new name of the unit, and then restart the host: sudo systemctl disable ${unit}"
  die "${unit} was stopped again${old_data:+${old_data}; run --execute-reset again}"
}

run_post_unseal_check_if_requested() {
  local checker
  if [[ "${POST_UNSEAL_CHECK}" == "true" ]]; then
    # The path main resolved and checked before anything changed, checked
    # again but never resolved again: sudo runs the file that was validated.
    checker="${RESOLVED_WORKLOAD_AUTH_CHECKER}"
    [[ -n "${checker}" ]] || die "--post-unseal-check: the workload-auth checker was not checked before the reset; run the helper itself with --post-unseal-check"
    require_workload_auth_checker_custody "${checker}"
    info "Running repo-supported workload-auth checker with sudo: ${checker}"
    sudo "${checker}"
  else
    info "Post-unseal workload-auth checker skipped; rerun with --post-unseal-check if desired."
  fi
}

run_unseal_only() {
  local active addr cacert status_json initialized sealed
  require_tty
  require_command systemctl
  require_command systemd-run
  require_command vault
  require_command python3
  require_command sudo
  take_run_lock
  resolve_vault_unit

  ensure_config_path
  addr="$(detect_vault_addr yes)"
  cacert="$(detect_vault_cacert yes || true)"
  vault_env_prefix "${addr}" "${cacert}"

  info "Mode: unseal-only"
  info "Vault unit: $(unit_name)"
  info "Vault config path: ${VAULT_CONFIG_PATH:-unknown}"
  info "Vault CLI address: ${VAULT_ADDR}"
  active="$(systemctl_property ActiveState)"
  if [[ "${active}" != "active" ]]; then
    info "$(unit_name) must be started: its current state is ${active:-unknown}"
    start_vault
  else
    info "$(unit_name) is already active"
    wait_for_vault_status
  fi

  status_json="$(vault_status_json || true)"
  [[ -n "${status_json}" ]] || die "Vault status was unavailable before unseal"
  initialized="$(printf '%s' "${status_json}" | vault_status_field initialized || true)"
  sealed="$(printf '%s' "${status_json}" | vault_status_field sealed || true)"
  info "Vault initialized=${initialized:-unknown} sealed=${sealed:-unknown}"
  [[ "${initialized}" == "true" ]] || die "Vault is not initialized, and anyone who reaches it can initialize it; run --execute-reset, or stop Vault with: sudo systemctl stop $(unit_name)"
  keep_vault die

  if [[ "${sealed}" == "false" ]]; then
    info "Vault already reports sealed=false; no unseal prompt needed."
  else
    warn "The next command prompts for the existing unseal key interactively."
    warn "Do not pass the unseal key as a command-line argument, paste it into chat, or store it in shell history."
    printf 'Press Enter to run vault operator unseal interactively, or Ctrl-C to stop. ' >&2
    IFS= read -r _
    unseal_vault
  fi

  require_unsealed_vault

  run_post_unseal_check_if_requested
  print_mac_refresh_command
}

run_execute_reset() {
  local identity vault_user vault_group raft_path backup_path timestamp addr cacert
  require_tty
  require_command systemctl
  require_command systemd-run
  require_command vault
  require_command python3
  require_command sudo
  require_command pgrep
  take_run_lock
  resolve_vault_unit

  ensure_config_path
  [[ -n "${VAULT_CONFIG_PATH}" ]] || die "could not detect Vault config path from systemd; supply --vault-config-path"

  identity="$(service_user_group)"
  vault_user="${identity%%:*}"
  vault_group="${identity#*:}"
  raft_path="$(detect_raft_path yes || true)"
  [[ -n "${raft_path}" ]] || die "could not detect Vault raft path; supply --vault-raft-path"
  validate_raft_path "${raft_path}"
  VAULT_RAFT_PATH="${raft_path}"
  require_vault_owned_raft_dir "${VAULT_RAFT_PATH}" "${vault_user}"

  addr="$(detect_vault_addr yes)"
  cacert="$(detect_vault_cacert yes || true)"
  vault_env_prefix "${addr}" "${cacert}"
  # Nothing answers at a wrong address or with a wrong CA file, or another Vault
  # does. Say so before anything changes: after the move, this host would be left
  # without a Vault.
  if [[ "$(systemctl_property ActiveState)" == "active" ]]; then
    [[ -n "$(vault_status_json || true)" ]] || die "$(unit_name) runs, but the Vault CLI gets no answer at ${VAULT_ADDR} with the CA in ${VAULT_CACERT}, so nothing was changed; give the right CA file with --vault-cacert <file>, or if Vault hangs, stop it first with: sudo systemctl stop $(unit_name)"
    require_this_hosts_vault
  fi

  warn "DESTRUCTIVE DISPOSABLE REMOTE ALPHA VAULT RESET"
  warn "This will stop $(unit_name), move the existing Vault raft storage aside, and initialize a new Vault."
  warn "All existing Vault data in this disposable Alpha storage will become unavailable unless restored from the timestamped backup."
  warn "Codex must not run this mode. Only the operator should run it in an interactive SSH terminal."
  info "Vault unit: $(unit_name)"
  info "Vault service user/group: ${vault_user}:${vault_group}"
  info "Vault config path: ${VAULT_CONFIG_PATH}"
  info "Vault raft path to move: ${VAULT_RAFT_PATH}"
  confirm "Confirm destructive reset for disposable Remote Alpha Vault."

  # From here to the init nothing waits for the operator, so the new Vault is
  # not left open to others in the meantime.
  warn "The reset now runs through to vault operator init, which prints the new unseal key and root token to this terminal."
  warn "Do not redirect, tee, screenshot, paste into chat, or store this output anywhere except your private password manager."
  printf 'Press Enter to run the reset and vault operator init, or Ctrl-C to stop with no changes. ' >&2
  IFS= read -r _

  [[ -d "${VAULT_RAFT_PATH}" ]] || die "Vault raft path is not an existing directory: ${VAULT_RAFT_PATH}"
  timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
  backup_path="${VAULT_RAFT_PATH}.remote-alpha-reset-backup-${timestamp}"
  [[ ! -e "${backup_path}" ]] || die "backup path already exists: ${backup_path}"

  replace_raft_directory "${vault_user}" "${vault_group}" "${backup_path}"
  RAFT_BACKUP_PATH="${backup_path}"
  start_vault
  vault_cli operator init -key-shares=1 -key-threshold=1
  # The new key is on the screen now, so the operator stores it first.
  keep_vault warn

  warn "Store the newly printed unseal key and root token in your private password manager now."
  warn "Do not put either value in repo files, .out, logs, support bundles, retained bundles, shell history, or prompts."
  printf 'Press Enter after the secret material has been stored privately. ' >&2
  IFS= read -r _
  keep_vault die

  warn "The next command prompts for the unseal key interactively. Do not pass the key as a command-line argument."
  printf 'Press Enter to run vault operator unseal interactively. ' >&2
  IFS= read -r _
  unseal_vault

  require_unsealed_vault
  info "Old raft storage backup: ${backup_path}"

  run_post_unseal_check_if_requested

  print_mac_refresh_command
}

print_mac_refresh_command() {
  cat <<'EOF'

After this script completes, run these commands on the Mac:

cd "$HOME/Repositories/Infrastructure Manager"
PYTHONPATH=src python3 -m infra_manager.cli remote-alpha-live-refresh \
  --profile-dir ".out/remote-alpha-m75q" \
  --ssh-alias host_to_remote_linux_m75q
EOF
}

main() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --dry-run)
        MODE="dry-run"
        shift
        ;;
      --execute-reset)
        MODE="execute-reset"
        shift
        ;;
      --unseal-only)
        MODE="unseal-only"
        shift
        ;;
      --post-unseal-check)
        POST_UNSEAL_CHECK="true"
        shift
        ;;
      --service-name)
        SERVICE_NAME="$2"
        shift 2
        ;;
      --vault-config-path)
        VAULT_CONFIG_PATH="$2"
        shift 2
        ;;
      --vault-raft-path)
        VAULT_RAFT_PATH="$2"
        shift 2
        ;;
      --vault-addr)
        VAULT_ADDR_OVERRIDE="$2"
        shift 2
        ;;
      --vault-cacert)
        VAULT_CACERT_OVERRIDE="$2"
        shift 2
        ;;
      --workload-auth-checker)
        WORKLOAD_AUTH_CHECKER="$2"
        shift 2
        ;;
      --help|-h)
        usage
        exit 0
        ;;
      *)
        usage >&2
        die "unknown argument: $1"
        ;;
    esac
  done

  # Refuse an unsafe checker before anything changes, not after the unseal.
  if [[ "${POST_UNSEAL_CHECK}" == "true" ]]; then
    require_safe_workload_auth_checker >/dev/null
  fi

  case "${MODE}" in
    dry-run)
      dry_run
      ;;
    unseal-only)
      run_unseal_only
      ;;
    execute-reset)
      run_execute_reset
      ;;
    *)
      die "unknown mode: ${MODE}"
      ;;
  esac
}

# The tests source this file to call its functions. Run as a file, or read
# from standard input, it runs main.
if [[ "${BASH_SOURCE[0]:-$0}" == "$0" ]]; then
  main "$@"
fi
