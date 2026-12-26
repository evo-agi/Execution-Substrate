# shellcheck shell=bash
#
# Remote Alpha host firewall.
#
# Owns two nftables tables on the Remote Alpha host, "inet es_host_firewall"
# and "bridge es_host_firewall", and nothing else:
#
#   - workload containers reach the internet, the listed DNS resolvers and
#     Vault on the Docker bridge address, and nothing private: not the home
#     LAN, not the box's other services, not each other;
#   - from the LAN, the box accepts SSH from SSH_SOURCES, the ES and AGS
#     listener ports from SERVICE_CALLERS, DHCP replies and basic ICMP, and
#     drops everything else, for IPv4 and IPv6.
#
# It also owns one sshd drop-in (SSHD_DROP_IN): password login only from
# SSH_PASSWORD_SOURCES, no keyboard-interactive login, no X11 forwarding.
# The drop-in is applied, confirmed and rolled back together with the rules.
#
# Contract: .docs/system_overview/remote_supported_host_alpha.md, section
# "Remote Alpha Host Firewall". Entry point: scripts/remote_alpha_host_firewall.sh.
# Rendering, validation and probes live in remote_alpha_host_firewall.py next
# to this file.

remote_alpha_host_firewall_schema_version="execution-substrate.remote-alpha.host-firewall.v1"

# ===========================================================================
# Settings
#
# The values below are the built-in defaults. On a host, set its own values
# in the settings file (default /etc/execution-substrate/host-firewall/
# settings.env), one NAME="value" line per setting, with the names below
# without the REMOTE_ALPHA_HOST_FIREWALL_ prefix, for example:
#
#   SERVICE_CALLERS="10.0.0.20/32"
#
# A non-empty environment variable of the full name wins over the file, and
# the file wins over the defaults. Addresses and networks are separated by
# spaces. The script refuses a value it cannot validate; it never guesses
# one. The script reads the settings file and never writes it.
# ===========================================================================

# Names the settings file may set. Paths stay environment-only (tests).
remote_alpha_host_firewall_file_settings="SSH_SOURCES SSH_PASSWORD_SOURCES SSH_PORT SERVICE_CALLERS SERVICE_PORTS VAULT_ADDRESS VAULT_PORT CONTAINER_DNS_SERVERS CONTAINER_INTERFACES ACCEPT_BLOCKED_LISTENERS ROLLBACK_SECONDS PROBE_IMAGE PROBE_LAN_ADDRESS PROBE_LAN_GATEWAY PROBE_DNS_NAME PROBE_INTERNET_PORT"

remote_alpha_host_firewall_defaults() {
  # Who may open SSH to the box. No default: every LAN has its own range, so
  # set it in the settings file. The whole home LAN subnet (for example
  # 10.0.0.0/24 fe80::/10) means a new DHCP address on the operator's Mac
  # never locks the box out, and sshd's own key-only authentication protects
  # the login; a single address is narrower.
  : "${REMOTE_ALPHA_HOST_FIREWALL_SSH_SOURCES:=}"
  : "${REMOTE_ALPHA_HOST_FIREWALL_SSH_PORT:=22}"

  # Who may log in over SSH with a password (sshd "Match Address"); each
  # entry must lie inside SSH_SOURCES. Keys keep working from every
  # SSH_SOURCES address. Empty: passwords from nowhere, keys only.
  : "${REMOTE_ALPHA_HOST_FIREWALL_SSH_PASSWORD_SOURCES:=}"

  # Who may reach the ES (8445) and AGS (8444) listeners from the LAN. No
  # default: set it in the settings file to the operator Mac's address (a
  # DHCP reservation keeps it fixed), for example 10.0.0.20/32; add a
  # device by adding its address. Setting the whole LAN subnet is the
  # explicit "mTLS only" fallback.
  : "${REMOTE_ALPHA_HOST_FIREWALL_SERVICE_CALLERS:=}"
  : "${REMOTE_ALPHA_HOST_FIREWALL_SERVICE_PORTS:=8444 8445}"

  # The one service on the box that containers may reach: the workload-zone
  # Vault listener on the Docker bridge address.
  : "${REMOTE_ALPHA_HOST_FIREWALL_VAULT_ADDRESS:=172.17.0.1}"
  : "${REMOTE_ALPHA_HOST_FIREWALL_VAULT_PORT:=8200}"

  # Resolvers containers may query on port 53 even when they sit in a private
  # range. "auto" picks them the way Docker does for its default bridge
  # (daemon.json "dns", else resolv.conf without loopback, else
  # systemd-resolved's upstream list) and prints the result.
  : "${REMOTE_ALPHA_HOST_FIREWALL_CONTAINER_DNS_SERVERS:=auto}"

  # Interfaces whose traffic counts as container traffic. A trailing "*"
  # matches a prefix: "br-*" covers user-defined Docker networks.
  : "${REMOTE_ALPHA_HOST_FIREWALL_CONTAINER_INTERFACES:=docker0 br-* nomad}"

  # Listening sockets that the firewall makes unreachable from the LAN and
  # that an operator has checked nobody needs, as tcp/PORT or udp/PORT.
  # --apply refuses while an unlisted one exists.
  : "${REMOTE_ALPHA_HOST_FIREWALL_ACCEPT_BLOCKED_LISTENERS:=}"

  # Seconds after --apply at which the previous rules come back unless
  # --confirm ran from a new SSH connection.
  : "${REMOTE_ALPHA_HOST_FIREWALL_ROLLBACK_SECONDS:=180}"

  # Probe settings (--probe only). PROBE_IMAGE must already exist locally and
  # contain "sleep"; nothing is pulled. PROBE_LAN_ADDRESS "auto" uses the
  # source address of the default IPv4 route, the box's LAN address on Wi-Fi
  # or cable alike. PROBE_LAN_GATEWAY "auto" uses the default IPv4 gateway;
  # "-" skips that probe.
  : "${REMOTE_ALPHA_HOST_FIREWALL_PROBE_IMAGE:=}"
  : "${REMOTE_ALPHA_HOST_FIREWALL_PROBE_LAN_ADDRESS:=auto}"
  : "${REMOTE_ALPHA_HOST_FIREWALL_PROBE_LAN_GATEWAY:=auto}"
  : "${REMOTE_ALPHA_HOST_FIREWALL_PROBE_DNS_NAME:=github.com}"
  : "${REMOTE_ALPHA_HOST_FIREWALL_PROBE_INTERNET_PORT:=443}"

  # Paths. Changing them is for tests. SETTINGS_FILE is resolved earlier, in
  # remote_alpha_host_firewall_load_settings_file.
  : "${REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR:=/etc/execution-substrate/host-firewall}"
  : "${REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH:=/etc/systemd/system/es-host-firewall.service}"
  # The records of an apply that awaits --confirm. On disk, not under /run,
  # so that an apply cut short by a reboot (which also ends the rollback
  # timer) stays visible and blocks the next --apply until --rollback.
  : "${REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR:=/var/lib/es-host-firewall}"
  # The seconds since the host has started, the clock of the rollback timer.
  : "${REMOTE_ALPHA_HOST_FIREWALL_CLOCK:=/proc/uptime}"
  : "${REMOTE_ALPHA_HOST_FIREWALL_LOCK:=/run/es-host-firewall.lock}"
  : "${REMOTE_ALPHA_HOST_FIREWALL_DOCKER_DAEMON_JSON:=/etc/docker/daemon.json}"
  : "${REMOTE_ALPHA_HOST_FIREWALL_RESOLV_CONF:=/etc/resolv.conf}"
  : "${REMOTE_ALPHA_HOST_FIREWALL_SYSTEMD_RESOLV_CONF:=/run/systemd/resolve/resolv.conf}"
  : "${REMOTE_ALPHA_HOST_FIREWALL_NFTABLES_CONF:=/etc/nftables.conf}"
  : "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_CONFIG:=/etc/ssh/sshd_config}"
  : "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN:=/etc/ssh/sshd_config.d/00-execution-substrate-host-access.conf}"
  : "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_SERVICE:=ssh.service}"
  # Set to 1 only when confirming at the box's own console, where no SSH
  # connection can prove that SSH still works.
  : "${REMOTE_ALPHA_HOST_FIREWALL_CONFIRM_WITHOUT_NEW_SSH:=0}"

  export REMOTE_ALPHA_HOST_FIREWALL_SSH_SOURCES REMOTE_ALPHA_HOST_FIREWALL_SSH_PORT \
    REMOTE_ALPHA_HOST_FIREWALL_SSH_PASSWORD_SOURCES \
    REMOTE_ALPHA_HOST_FIREWALL_SERVICE_CALLERS REMOTE_ALPHA_HOST_FIREWALL_SERVICE_PORTS \
    REMOTE_ALPHA_HOST_FIREWALL_VAULT_ADDRESS REMOTE_ALPHA_HOST_FIREWALL_VAULT_PORT \
    REMOTE_ALPHA_HOST_FIREWALL_CONTAINER_DNS_SERVERS REMOTE_ALPHA_HOST_FIREWALL_CONTAINER_INTERFACES \
    REMOTE_ALPHA_HOST_FIREWALL_ACCEPT_BLOCKED_LISTENERS \
    REMOTE_ALPHA_HOST_FIREWALL_DOCKER_DAEMON_JSON REMOTE_ALPHA_HOST_FIREWALL_RESOLV_CONF \
    REMOTE_ALPHA_HOST_FIREWALL_SYSTEMD_RESOLV_CONF
}

# ===========================================================================
# End of settings
# ===========================================================================

remote_alpha_host_firewall_settings_file_state="not read"

# Read the settings file into REMOTE_ALPHA_HOST_FIREWALL_* variables, unless
# the environment already holds a non-empty value. The file is parsed, never
# sourced: only known names, one NAME=value or NAME="value" per line, no
# quotes, $, backquotes or backslashes inside values. Run as root, the file
# must belong to root and not be writable by group or others.
remote_alpha_host_firewall_load_settings_file() {
  local path line name value var lineno=0 count=0 overridden="" seen=" " owner_mode
  # Every regular expression below matches in the C locale, where [A-Z_] is
  # ASCII only; elsewhere the C library's collation lets other letters in.
  local LC_ALL=C
  : "${REMOTE_ALPHA_HOST_FIREWALL_SETTINGS_FILE:=${REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR:-/etc/execution-substrate/host-firewall}/settings.env}"
  export REMOTE_ALPHA_HOST_FIREWALL_SETTINGS_FILE
  path="${REMOTE_ALPHA_HOST_FIREWALL_SETTINGS_FILE}"
  if [[ ! "${path}" =~ ^/[A-Za-z0-9_./-]+$ || "${path}" == *"/../"* || "${path}" == */.. ]]; then
    remote_alpha_host_firewall_die "${path} is not a plain absolute path"
    return 1
  fi
  if [[ ! -e "${path}" && ! -L "${path}" ]]; then
    remote_alpha_host_firewall_settings_file_state="${path} (absent: built-in defaults and environment only)"
    return 0
  fi
  if [[ -L "${path}" || ! -f "${path}" ]]; then
    remote_alpha_host_firewall_die "settings file ${path} is not a regular file"
    return 1
  fi
  if [[ "$(id -u)" == "0" ]]; then
    owner_mode=$(stat -c '%u %a' "${path}") || return 1
    if [[ "${owner_mode%% *}" != "0" ]] || (( 8#${owner_mode##* } & 8#022 )); then
      remote_alpha_host_firewall_die "settings file ${path} must belong to root and not be writable by group or others (sudo chown root:root and chmod 0644 it)"
      return 1
    fi
  fi
  if [[ ! -r "${path}" ]]; then
    remote_alpha_host_firewall_die "settings file ${path} is not readable"
    return 1
  fi
  while IFS= read -r line || [[ -n "${line}" ]]; do
    lineno=$((lineno + 1))
    if [[ "${line}" =~ ^[[:space:]]*(#.*)?$ ]]; then
      continue
    fi
    if [[ ! "${line}" =~ ^([A-Z_]+)=(.*)$ ]]; then
      remote_alpha_host_firewall_die "${path}:${lineno}: expected NAME=\"value\""
      return 1
    fi
    name="${BASH_REMATCH[1]}"
    value="${BASH_REMATCH[2]}"
    if [[ "${value}" =~ ^\"([^\"]*)\"$ ]]; then
      value="${BASH_REMATCH[1]}"
    fi
    if [[ "${value}" == *[\"\'\$\`\\]* || "${value}" == *$'\r'* ]]; then
      remote_alpha_host_firewall_die "${path}:${lineno}: ${name}: quotes inside the value, \$, backquotes and backslashes are not allowed"
      return 1
    fi
    if [[ " ${remote_alpha_host_firewall_file_settings} " != *" ${name} "* ]]; then
      remote_alpha_host_firewall_die "${path}:${lineno}: unknown setting ${name} (allowed: ${remote_alpha_host_firewall_file_settings})"
      return 1
    fi
    if [[ "${seen}" == *" ${name} "* ]]; then
      remote_alpha_host_firewall_die "${path}:${lineno}: ${name} is set twice"
      return 1
    fi
    seen+="${name} "
    count=$((count + 1))
    var="REMOTE_ALPHA_HOST_FIREWALL_${name}"
    if [[ -n "${!var:-}" ]]; then
      overridden+=" ${name}"
      continue
    fi
    printf -v "${var}" '%s' "${value}"
    export "${var?}"
  done <"${path}"
  remote_alpha_host_firewall_settings_file_state="${path} (${count} settings"
  if [[ -n "${overridden}" ]]; then
    remote_alpha_host_firewall_settings_file_state+="; overridden by the environment:${overridden}"
  fi
  remote_alpha_host_firewall_settings_file_state+=")"
}

remote_alpha_host_firewall_table="es_host_firewall"
remote_alpha_host_firewall_unit="es-host-firewall.service"
remote_alpha_host_firewall_rollback_unit="es-host-firewall-rollback"

remote_alpha_host_firewall_usage() {
  cat <<'EOF'
Usage:
  sudo scripts/remote_alpha_host_firewall.sh [--plan]
  sudo scripts/remote_alpha_host_firewall.sh --apply
  sudo scripts/remote_alpha_host_firewall.sh --confirm
  sudo scripts/remote_alpha_host_firewall.sh --status
  sudo scripts/remote_alpha_host_firewall.sh --probe
  sudo scripts/remote_alpha_host_firewall.sh --rollback
  scripts/remote_alpha_host_firewall.sh --render
  scripts/remote_alpha_host_firewall.sh --help

Modes:
  --plan      Default. Read-only: show the settings, host facts, inbound SSH
              connections, listening sockets and what the firewall does to
              each, the rendered ruleset and sshd drop-in, what sshd -T says
              the drop-in does, which source address Vault sees for the
              box's own connections, and every check --apply makes.
  --apply     Run the checks, arm a rollback timer, then load the ruleset,
              install the sshd drop-in, check it with sshd -T and reload
              sshd (existing sessions stay). The previous rules and drop-in
              come back after ROLLBACK_SECONDS unless --confirm runs from an
              SSH connection opened after --apply. The checks refuse, among
              others, an open SSH connection from outside SSH_SOURCES, a
              bridge that is not a container interface, a container
              interface with a global or unique-local IPv6 address, and an
              earlier --apply that was never confirmed or rolled back.
  --confirm   From a new SSH connection from SSH_SOURCES (loopback does not
              count): install the ruleset and the es-host-firewall.service
              unit so the rules load at every boot, keep the sshd drop-in,
              then cancel the rollback timer.
  --status    Read-only: report whether both tables are loaded at all,
              whether the installed rules are loaded and unchanged (an
              empty installed file counts as not installed), whether the
              sshd drop-in matches the settings and sshd -T agrees, the unit
              state, a pending rollback, whether every bridge is still a
              container interface and no container interface has IPv6, the
              source Vault sees for the box and the counters. Exit 0 only
              when both tables are loaded, the installed rules are not empty
              and unchanged, and both host checks pass.
  --probe     Start two short-lived containers from PROBE_IMAGE and check
              from inside one of them that Vault, DNS and the internet work
              and that the box's LAN services (at PROBE_LAN_ADDRESS, by
              default the source address of the default IPv4 route), the LAN
              gateway and the other container are unreachable; check that
              Vault sees the box's own connections from the bridge address.
              Checks the drop counters moved.
  --rollback  Remove both tables, the unit, the sshd drop-in, the
              installed files and the records of an earlier --apply in
              RUN_DIR (the settings file stays).
  --render    Print the ruleset for the current settings and exit.

Settings:
  The host's settings file, /etc/execution-substrate/host-firewall/settings.env
  by default, one NAME="value" line per setting (names as in the settings
  block of scripts/internal/remote_alpha_host_firewall.sh, without the
  REMOTE_ALPHA_HOST_FIREWALL_ prefix). A non-empty environment variable
  REMOTE_ALPHA_HOST_FIREWALL_<NAME> wins over the file; the file wins over
  the built-in defaults. SSH_SOURCES and SERVICE_CALLERS have no default
  and must be set. To let another device reach ES and AGS, add its address
  to SERVICE_CALLERS in the file, then run --plan, --apply and --confirm.

Scope:
  Changes only the nftables tables inet and bridge es_host_firewall, the
  files it installs under /etc/execution-substrate/host-firewall (it reads
  the settings file there and never writes it), the unit
  /etc/systemd/system/es-host-firewall.service, the sshd drop-in
  /etc/ssh/sshd_config.d/00-execution-substrate-host-access.conf (password
  login only from SSH_PASSWORD_SOURCES, no keyboard-interactive login, no X11
  forwarding), the records of an --apply in RUN_DIR (/var/lib/es-host-firewall
  by default; they survive a reboot, so --status and --apply can tell an
  apply that was never confirmed) and a transient es-host-firewall-rollback
  service, which is the rollback timer. One --apply, --confirm or --rollback
  runs at a time (/run/es-host-firewall.lock). It reloads
  sshd and does not touch Docker's, ufw's or any other rules, other sshd
  files, Vault, Nomad or ES. One chain in table inet es_host_firewall keeps
  the source address of the box's own connections to Vault (Docker's
  masquerade rule would otherwise rewrite it to the LAN address). It reads
  no secrets; the source check opens a TCP connection to Vault and sends
  nothing.

Non-claims:
  Not egress lanes (a container still reaches the whole internet), not a
  per-run network grant, not Docker or Nomad hardening, not a full sshd
  hardening (root login, forwarding and accounts are unchanged).
EOF
}

remote_alpha_host_firewall_internal_dir() {
  cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P
}

remote_alpha_host_firewall_py() {
  python3 -I -B "$(remote_alpha_host_firewall_internal_dir)/remote_alpha_host_firewall.py" "$@"
}

# Prints an error. Callers return their own status after it.
remote_alpha_host_firewall_die() {
  printf 'error: %s\n' "$*" >&2
}

remote_alpha_host_firewall_require_root() {
  if [[ "$(id -u)" != "0" ]]; then
    remote_alpha_host_firewall_die "this mode must run as root (sudo)"
    return 1
  fi
}

remote_alpha_host_firewall_require_commands() {
  local name
  for name in "$@"; do
    if ! command -v "${name}" >/dev/null 2>&1; then
      remote_alpha_host_firewall_die "${name} is required"
      return 1
    fi
  done
}

remote_alpha_host_firewall_validate_numbers() {
  # The value is taken only when the arithmetic says it is in range, so an
  # arithmetic error refuses it. 10# reads a leading 0 as decimal, not octal,
  # and the C locale keeps [0-9] to ASCII digits. Later steps get the value
  # as a plain decimal number.
  if ! { (LC_ALL=C; [[ "${REMOTE_ALPHA_HOST_FIREWALL_ROLLBACK_SECONDS}" =~ ^[0-9]{2,4}$ ]]) \
    && (( 10#${REMOTE_ALPHA_HOST_FIREWALL_ROLLBACK_SECONDS} >= 60 && 10#${REMOTE_ALPHA_HOST_FIREWALL_ROLLBACK_SECONDS} <= 1800 )); }; then
    remote_alpha_host_firewall_die "REMOTE_ALPHA_HOST_FIREWALL_ROLLBACK_SECONDS must be 60 to 1800"
    return 1
  fi
  REMOTE_ALPHA_HOST_FIREWALL_ROLLBACK_SECONDS=$((10#${REMOTE_ALPHA_HOST_FIREWALL_ROLLBACK_SECONDS}))
  local path
  for path in "${REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR}" "${REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH}" "${REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR}" \
    "${REMOTE_ALPHA_HOST_FIREWALL_CLOCK}" "${REMOTE_ALPHA_HOST_FIREWALL_LOCK}" "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_CONFIG}" "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}"; do
    if (LC_ALL=C; [[ ! "${path}" =~ ^/[A-Za-z0-9_./-]+$ || "${path}" == *"/../"* || "${path}" == */.. ]]); then
      remote_alpha_host_firewall_die "${path} is not a plain absolute path"
      return 1
    fi
  done
  if [[ "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}" != *.conf ]]; then
    remote_alpha_host_firewall_die "REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN must end in .conf"
    return 1
  fi
  if (LC_ALL=C; [[ ! "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_SERVICE}" =~ ^[A-Za-z0-9@_.-]+\.service$ ]]); then
    remote_alpha_host_firewall_die "REMOTE_ALPHA_HOST_FIREWALL_SSHD_SERVICE must be a unit name ending in .service"
    return 1
  fi
}

remote_alpha_host_firewall_ruleset_path() {
  printf '%s/es-host-firewall.nft\n' "${REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR}"
}

remote_alpha_host_firewall_listing_path() {
  printf '%s/es-host-firewall.listing\n' "${REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR}"
}

# Prints the kernel's stateless listing of both tables (empty when absent).
remote_alpha_host_firewall_live_listing() {
  local family
  for family in inet bridge; do
    if nft list table "${family}" "${remote_alpha_host_firewall_table}" >/dev/null 2>&1; then
      nft -s list table "${family}" "${remote_alpha_host_firewall_table}"
    fi
  done
}

# One --apply, --confirm or --rollback at a time: a second --apply would write the
# records of the first again when the rules of that one are loaded, and they would
# then "restore" these rules. The kernel holds the lock until this process and its
# children have ended. Only root can open the file, so nobody else can hold it.
remote_alpha_host_firewall_lock() {
  if ! { (umask 077 && : >>"${REMOTE_ALPHA_HOST_FIREWALL_LOCK}") && exec 9>>"${REMOTE_ALPHA_HOST_FIREWALL_LOCK}"; }; then
    remote_alpha_host_firewall_die "cannot open ${REMOTE_ALPHA_HOST_FIREWALL_LOCK}; nothing was changed"
    return 1
  fi
  python3 -I -B - "${REMOTE_ALPHA_HOST_FIREWALL_LOCK}" <<'PY'
import fcntl
import sys

try:
    fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit(f"error: another --apply, --confirm or --rollback has not ended, so nothing was changed; its process is shown by: sudo fuser -v {sys.argv[1]}")
PY
}

# The whole seconds since the host has started.
remote_alpha_host_firewall_uptime() {
  local now rest
  IFS=. read -r now rest <"${REMOTE_ALPHA_HOST_FIREWALL_CLOCK}" && printf '%s\n' "${now}"
}

# What systemd says about the transient service that rolls back, see
# remote_alpha_host_firewall_apply: "gone", or "pending" when it waits, rolls back
# right now or is being restarted (then it is inactive for a moment too, but has a
# job). Nothing when systemd does not answer, as while it re-executes itself.
remote_alpha_host_firewall_rollback_state() {
  local state
  state=$(systemctl show -p ActiveState,Job --value "${remote_alpha_host_firewall_rollback_unit}.service" 2>/dev/null) || return 0
  case "${state}" in
    "") ;;
    inactive | failed) printf 'gone\n' ;;
    *) printf 'pending\n' ;;
  esac
}

# Asks until systemd answers, ten times in all.
remote_alpha_host_firewall_rollback_pending() {
  local tries state
  for tries in 1 2 3 4 5 6 7 8 9 10; do
    state=$(remote_alpha_host_firewall_rollback_state)
    [[ -z "${state}" ]] || break
    [[ "${tries}" == 10 ]] || sleep 1
  done
  [[ "${state}" == "pending" ]]
}

# Runs a command until it succeeds, ten times in all: systemctl fails while systemd
# re-executes itself.
remote_alpha_host_firewall_ten_times() {
  local tries
  for tries in 1 2 3 4 5 6 7 8 9 10; do
    if "$@"; then return 0; fi
    [[ "${tries}" == 10 ]] || sleep 1
  done
  return 1
}

# Stops the rollback service; a rollback that has begun runs to its end first.
# Fails unless systemd says that the service is gone.
remote_alpha_host_firewall_stop_rollback() {
  remote_alpha_host_firewall_ten_times remote_alpha_host_firewall_stop_rollback_once
}

remote_alpha_host_firewall_stop_rollback_once() {
  systemctl stop "${remote_alpha_host_firewall_rollback_unit}.service" >/dev/null 2>&1 || true
  [[ "$(remote_alpha_host_firewall_rollback_state)" == "gone" ]]
}

# Runs rollback.sh now and says how that went, for the end of an error message.
remote_alpha_host_firewall_restore() {
  if /bin/sh "${REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR}/rollback.sh" >&2; then
    printf 'restored the state from before --apply'
  else
    printf 'could not restore all of the state from before --apply, so run --rollback'
  fi
}

# Ends an --apply that has failed for the reason $1: stops the rollback service,
# or the next --apply would be refused, and goes back to the state from before. $2
# says that nothing was changed, when that is so.
remote_alpha_host_firewall_undo_apply() {
  local reason=$1 unchanged=${2:-} note=""
  remote_alpha_host_firewall_stop_rollback \
    || note=". systemd does not say that the rollback timer is stopped: it may restore that state once more, see --status"
  if [[ -n "${unchanged}" ]]; then
    rm -f "$(remote_alpha_host_firewall_unconfirmed_marker)"
    remote_alpha_host_firewall_die "${reason}; ${unchanged}${note}"
  else
    remote_alpha_host_firewall_die "${reason}; $(remote_alpha_host_firewall_restore)${note}"
  fi
}

# --apply writes this marker before it arms the timer; --confirm, rollback.sh
# (the timer, or a failed apply undoing itself) and --rollback remove it, the last
# two only once sshd has reloaded.
remote_alpha_host_firewall_unconfirmed_marker() {
  printf '%s/unconfirmed\n' "${REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR}"
}

# rollback.sh writes this one first and removes it last: while the timer is pending
# and it is there, the time of the rollback is over and --confirm comes too late.
remote_alpha_host_firewall_begun_marker() {
  printf '%s/rollback-begun\n' "${REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR}"
}
remote_alpha_host_firewall_begun="the rollback of the last --apply has begun and has not finished yet; when it fails, systemd runs it again after 5 seconds (see: sudo journalctl -u ${remote_alpha_host_firewall_rollback_unit}). Wait for its end, or run --rollback"

# An apply that was neither confirmed nor rolled back and whose timer is
# gone: a reboot inside the confirm window, or a rollback that could not finish.
# The sshd drop-in may then be the unconfirmed one.
remote_alpha_host_firewall_unconfirmed_leftover() {
  [[ -f "$(remote_alpha_host_firewall_unconfirmed_marker)" ]] && ! remote_alpha_host_firewall_rollback_pending
}

remote_alpha_host_firewall_ssh_connections() {
  ss -H -t -n state established 2>/dev/null || true
}

remote_alpha_host_firewall_print_host_facts() {
  printf '== host facts ==\n'
  printf 'interfaces with IPv4 addresses:\n'
  ip -o -4 addr show 2>/dev/null | remote_alpha_host_firewall_py bridge-check || true
  printf 'default IPv4 route: %s\n' "$(ip -4 route show default 2>/dev/null | head -n 1)"
  if systemctl is-enabled --quiet nftables.service 2>/dev/null; then
    printf 'nftables.service: enabled'
    if grep -Eq '^[[:space:]]*flush[[:space:]]+ruleset' "${REMOTE_ALPHA_HOST_FIREWALL_NFTABLES_CONF}" 2>/dev/null; then
      printf ' and %s flushes the whole ruleset: restarting nftables.service would also drop these rules and Docker'"'"'s; --status reports it\n' "${REMOTE_ALPHA_HOST_FIREWALL_NFTABLES_CONF}"
    else
      printf '\n'
    fi
  else
    printf 'nftables.service: not enabled\n'
  fi
  if command -v ufw >/dev/null 2>&1; then
    printf 'ufw: %s\n' "$(ufw status 2>/dev/null | head -n 1)"
  else
    printf 'ufw: not installed\n'
  fi
  if command -v iptables >/dev/null 2>&1; then
    printf 'iptables: %s\n' "$(iptables -V 2>/dev/null)"
  fi
  # br_netfilter may be a module or built in; its sysctl files exist only
  # while it is active.
  if [[ -r /proc/sys/net/bridge/bridge-nf-call-iptables ]]; then
    printf 'br_netfilter: active (bridged traffic also passes the inet rules: iptables %s, ip6tables %s)\n' \
      "$(cat /proc/sys/net/bridge/bridge-nf-call-iptables 2>/dev/null)" "$(cat /proc/sys/net/bridge/bridge-nf-call-ip6tables 2>/dev/null)"
  else
    printf 'br_netfilter: not active (the bridge table alone isolates containers at layer 2)\n'
  fi
  printf 'bridges:\n'
  ip -o link show type bridge 2>/dev/null | remote_alpha_host_firewall_py bridges || true
  if nft list table inet "${remote_alpha_host_firewall_table}" >/dev/null 2>&1; then
    printf 'table inet %s: loaded\n' "${remote_alpha_host_firewall_table}"
  else
    printf 'table inet %s: not loaded\n' "${remote_alpha_host_firewall_table}"
  fi
  if [[ -f "${REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH}" ]]; then
    printf 'unit %s: installed, %s\n' "${remote_alpha_host_firewall_unit}" "$(systemctl is-enabled "${remote_alpha_host_firewall_unit}" 2>/dev/null || true)"
  else
    printf 'unit %s: not installed\n' "${remote_alpha_host_firewall_unit}"
  fi
  if remote_alpha_host_firewall_rollback_pending; then
    if [[ -f "$(remote_alpha_host_firewall_begun_marker)" ]]; then
      printf 'rollback timer: OVER, %s\n' "${remote_alpha_host_firewall_begun}"
    else
      printf 'rollback timer: PENDING (an earlier --apply awaits --confirm)\n'
    fi
  elif remote_alpha_host_firewall_unconfirmed_leftover; then
    printf 'rollback timer: GONE, but an earlier --apply was never confirmed or rolled back (a reboot inside the confirm window?)\n'
  else
    printf 'rollback timer: none\n'
  fi
  remote_alpha_host_firewall_py host-vault-source || true
}

# Runs every check that --apply needs. Prints a line per check. Writes the
# rendered ruleset to "$1". Returns 0 only when every check passed.
remote_alpha_host_firewall_sshd_managed_marker="# Managed by Execution-Substrate scripts/remote_alpha_host_firewall.sh."

# Check what sshd would do with the configuration CONFIG: it must be valid,
# and sshd -T must agree with every expected (address, password) pair from
# the settings, with keyboard-interactive login and X11 forwarding off.
remote_alpha_host_firewall_sshd_check() {
  local config=$1
  local failed=0 address expected output password kbd x11 err expectations
  err=$(mktemp)
  if ! sshd -t -f "${config}" >/dev/null 2>"${err}"; then
    printf 'sshd -t (configuration valid): FAIL\n'
    sed 's/^/  /' "${err}"
    rm -f "${err}"
    return 1
  fi
  rm -f "${err}"
  printf 'sshd -t (configuration valid): pass\n'
  if ! expectations=$(remote_alpha_host_firewall_py sshd-expectations); then
    return 1
  fi
  while read -r address expected; do
    [[ -n "${address}" ]] || continue
    output=$(sshd -T -f "${config}" -C "user=es-host-firewall-check,host=es-host-firewall-check,addr=${address}" 2>/dev/null) || output=""
    password=$(awk '$1 == "passwordauthentication" {print $2}' <<<"${output}")
    kbd=$(awk '$1 == "kbdinteractiveauthentication" {print $2}' <<<"${output}")
    x11=$(awk '$1 == "x11forwarding" {print $2}' <<<"${output}")
    if [[ "${password}" == "${expected}" && "${kbd}" == "no" && "${x11}" == "no" ]]; then
      printf '  pass  from %-28s password %s, keyboard-interactive no, X11 no\n' "${address}" "${expected}"
    else
      printf '  FAIL  from %-28s want password %s, keyboard-interactive no, X11 no; sshd -T says password %s, keyboard-interactive %s, X11 %s\n' \
        "${address}" "${expected}" "${password:-?}" "${kbd:-?}" "${x11:-?}"
      failed=1
    fi
  done <<<"${expectations}"
  return "${failed}"
}

# Uncommented Match blocks elsewhere in sshd's configuration could grant
# passwords to other addresses; the script cannot reason about them.
remote_alpha_host_firewall_sshd_other_matches() {
  local file
  for file in "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_CONFIG}" "$(dirname "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}")"/*.conf; do
    [[ -f "${file}" && "${file}" != "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}" ]] || continue
    grep -HnEi '^[[:space:]]*Match[[:space:]]' "${file}" 2>/dev/null || true
  done
}

# An sshd that does not run reads its configuration when it starts. Asks up to
# ten times: systemctl fails while systemd re-executes itself, and "reload" does
# nothing, without an error, while sshd is only starting. Fails when sshd may go on
# with the configuration that it has read.
remote_alpha_host_firewall_sshd_reload() {
  remote_alpha_host_firewall_ten_times remote_alpha_host_firewall_sshd_reload_once
}

remote_alpha_host_firewall_sshd_reload_once() {
  local state
  state=$(systemctl show -p ActiveState --value "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_SERVICE}" 2>/dev/null) || return 1
  case "${state}" in
    inactive | failed) return 0 ;;
    active | reloading) systemctl reload "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_SERVICE}" ;;
    *) return 1 ;;
  esac
}

# The sshd part of the checks: render the drop-in to SSHD_CANDIDATE and
# evaluate it the way it will sit, before everything else sshd reads.
remote_alpha_host_firewall_sshd_checks() {
  local sshd_candidate=$1
  local failed=0 simulated others drop_in_dir
  if ! remote_alpha_host_firewall_py render-sshd >"${sshd_candidate}"; then
    printf 'sshd drop-in render: FAIL\n'
    return 1
  fi
  drop_in_dir=$(dirname "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}")
  if grep -Eq "^[[:space:]]*Include[[:space:]]+${drop_in_dir}/\*\.conf([[:space:]]|$)" "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_CONFIG}" 2>/dev/null; then
    printf '%s includes %s/*.conf: pass\n' "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_CONFIG}" "${drop_in_dir}"
  else
    printf '%s includes %s/*.conf: FAIL (the drop-in would not be read)\n' "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_CONFIG}" "${drop_in_dir}"
    failed=1
  fi
  others=$(remote_alpha_host_firewall_sshd_other_matches)
  if [[ -z "${others}" ]]; then
    printf 'no other Match blocks in the sshd configuration: pass\n'
  else
    printf 'no other Match blocks in the sshd configuration: FAIL (review them; they could grant passwords elsewhere)\n'
    printf '%s\n' "${others}" | sed 's/^/  /'
    failed=1
  fi
  if [[ -e "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}" ]] \
    && [[ "$(head -n 1 "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}" 2>/dev/null)" != "${remote_alpha_host_firewall_sshd_managed_marker}" ]]; then
    printf '%s is not managed by this script: FAIL (move it away first)\n' "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}"
    failed=1
  fi
  simulated="${sshd_candidate%.conf}-simulated.conf"
  printf 'Include %s\nInclude %s\n' "${sshd_candidate}" "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_CONFIG}" >"${simulated}"
  printf 'sshd with the new drop-in first (as installed):\n'
  if ! remote_alpha_host_firewall_sshd_check "${simulated}" >"${simulated}.out"; then
    failed=1
  fi
  sed 's/^/  /' "${simulated}.out"
  rm -f "${simulated}" "${simulated}.out"
  return "${failed}"
}

remote_alpha_host_firewall_checks() {
  local candidate=$1
  local failed=0 ephemeral_low

  printf '== checks ==\n'
  if ! remote_alpha_host_firewall_py render >"${candidate}"; then
    printf 'render: FAIL\n'
    return 1
  fi
  printf 'render: pass (sha256 %s)\n' "$(sha256sum "${candidate}" | awk '{print $1}')"

  if nft -c -f "${candidate}" >/dev/null 2>"${candidate}.nft-check"; then
    printf 'nft -c (kernel accepts the ruleset): pass\n'
  else
    printf 'nft -c (kernel accepts the ruleset): FAIL\n'
    sed 's/^/  /' "${candidate}.nft-check"
    failed=1
  fi
  rm -f "${candidate}.nft-check"

  if ip -o -4 addr show 2>/dev/null | remote_alpha_host_firewall_py bridge-check >/dev/null; then
    printf 'the Vault address is on a container interface: pass\n'
  else
    printf 'the Vault address is on a container interface: FAIL (see host facts)\n'
    failed=1
  fi

  if ip -o link show type bridge 2>/dev/null | remote_alpha_host_firewall_py bridges >/dev/null; then
    printf 'every bridge is a container interface: pass\n'
  else
    printf 'every bridge is a container interface: FAIL (see host facts)\n'
    failed=1
  fi

  if ip -o -6 addr show scope global 2>/dev/null | remote_alpha_host_firewall_py container-ipv6 >"${candidate}.ipv6"; then
    printf 'no container interface has IPv6: pass\n'
  else
    printf 'no container interface has IPv6: FAIL\n'
    cat "${candidate}.ipv6"
    failed=1
  fi
  rm -f "${candidate}.ipv6"

  printf 'inbound SSH connections:\n'
  if remote_alpha_host_firewall_ssh_connections | remote_alpha_host_firewall_py ssh-peers; then
    printf 'current SSH peers stay allowed: pass\n'
  else
    printf 'current SSH peers stay allowed: FAIL\n'
    failed=1
  fi

  ephemeral_low=$(awk '{print $1}' /proc/sys/net/ipv4/ip_local_port_range 2>/dev/null || echo 32768)
  printf 'listening sockets and what the firewall does to them:\n'
  if ss -H -l -n -t -u -p 2>/dev/null | remote_alpha_host_firewall_py listeners "${ephemeral_low}"; then
    printf 'every newly blocked listener is accepted: pass\n'
  else
    printf 'every newly blocked listener is accepted: FAIL\n'
    failed=1
  fi

  printf 'sshd drop-in %s:\n' "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}"
  if ! remote_alpha_host_firewall_sshd_checks "$(dirname "${candidate}")/candidate-sshd.conf"; then
    failed=1
  fi

  if remote_alpha_host_firewall_rollback_pending; then
    if [[ -f "$(remote_alpha_host_firewall_begun_marker)" ]]; then
      printf 'no earlier apply awaiting confirm: FAIL (%s)\n' "${remote_alpha_host_firewall_begun}"
    else
      printf 'no earlier apply awaiting confirm: FAIL (run --confirm or --rollback first)\n'
    fi
    failed=1
  elif remote_alpha_host_firewall_unconfirmed_leftover; then
    printf 'no earlier apply awaiting confirm: FAIL (an earlier --apply was never confirmed and its rollback timer is gone, a reboot inside the confirm window or a rollback that could not finish?; its sshd drop-in may still be installed. Run --rollback first, then --apply again)\n'
    failed=1
  else
    printf 'no earlier apply awaiting confirm: pass\n'
  fi
  return "${failed}"
}

remote_alpha_host_firewall_plan() {
  local work candidate status=0
  remote_alpha_host_firewall_require_root || return 1
  remote_alpha_host_firewall_require_commands nft ip ss systemctl python3 sha256sum sshd || return 1
  work=$(mktemp -d)
  candidate="${work}/candidate.nft"

  printf 'Remote Alpha host firewall: plan (read-only; nothing is changed)\n'
  printf '== settings ==\n'
  printf 'settings file: %s\n' "${remote_alpha_host_firewall_settings_file_state}"
  remote_alpha_host_firewall_py describe || { rm -rf "${work}"; return 2; }
  remote_alpha_host_firewall_print_host_facts
  remote_alpha_host_firewall_checks "${candidate}" || status=1
  if [[ -s "${candidate}" ]]; then
    printf '== ruleset ==\n'
    cat "${candidate}"
  fi
  if [[ -s "${work}/candidate-sshd.conf" ]]; then
    printf '== sshd drop-in %s ==\n' "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}"
    cat "${work}/candidate-sshd.conf"
  fi
  if [[ "${status}" -eq 0 ]]; then
    printf 'RESULT: ready to apply\n'
  else
    printf 'RESULT: NOT ready to apply (see the FAIL lines)\n'
  fi
  rm -rf "${work}"
  return "${status}"
}

# Write RUN_DIR/rollback.sh: it restores the rules loaded before --apply
# and the sshd drop-in as it was before --apply, then reloads sshd. Tool
# paths are resolved now, so the transient service does not depend on its
# PATH. Without the reload sshd goes on with the unconfirmed drop-in, so the
# script asks up to ten times, as remote_alpha_host_firewall_sshd_reload does.
# When a step has failed, the script does the others all the same, but it fails, so
# that systemd runs it again, and leaves its records, so that --status shows it.
remote_alpha_host_firewall_write_rollback_script() {
  local run_dir=$1
  local nft_path systemctl_path cp_path rm_path sleep_path drop_in service
  nft_path=$(command -v nft)
  systemctl_path=$(command -v systemctl)
  cp_path=$(command -v cp)
  rm_path=$(command -v rm)
  sleep_path=$(command -v sleep)
  drop_in="${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}"
  service="${REMOTE_ALPHA_HOST_FIREWALL_SSHD_SERVICE}"
  {
    printf '#!/bin/sh\n'
    printf '# Restores the state from before es-host-firewall --apply.\n'
    # Not ":", with which sh would end here when the file cannot be written.
    printf "true >'%s'\n" "$(remote_alpha_host_firewall_begun_marker)"
    printf 'failed=\n'
    printf "'%s' -f '%s' || failed=\"\$failed rules\"\n" "${nft_path}" "${run_dir}/rollback.nft"
    if [[ -f "${run_dir}/sshd-previous.conf" ]]; then
      printf "'%s' -p '%s' '%s' || failed=\"\$failed sshd-drop-in\"\n" "${cp_path}" "${run_dir}/sshd-previous.conf" "${drop_in}"
    else
      printf "'%s' -f '%s' || failed=\"\$failed sshd-drop-in\"\n" "${rm_path}" "${drop_in}"
    fi
    printf 'tries=1\n'
    printf "until state=\$('%s' show -p ActiveState --value '%s') && case \"\$state\" in inactive | failed) ;; active | reloading) '%s' reload '%s' ;; *) false ;; esac; do\n" \
      "${systemctl_path}" "${service}" "${systemctl_path}" "${service}"
    printf "  [ \"\$tries\" -lt 10 ] || { failed=\"\$failed sshd-reload\"; break; }\n  tries=\$((tries + 1)); '%s' 1\ndone\n" "${sleep_path}"
    printf '[ -z "$failed" ] || { echo "error: the rollback of es-host-firewall could not finish:$failed" >&2; exit 1; }\n'
    printf "'%s' -f '%s' '%s'\n" "${rm_path}" "$(remote_alpha_host_firewall_begun_marker)" "$(remote_alpha_host_firewall_unconfirmed_marker)"
  } >"${run_dir}/rollback.sh"
  chmod 0700 "${run_dir}/rollback.sh"
}

remote_alpha_host_firewall_apply() {
  local run_dir candidate rollback applied peers at work sshd_candidate now deadline
  remote_alpha_host_firewall_require_root || return 1
  remote_alpha_host_firewall_require_commands nft ip ss systemctl systemd-run python3 sha256sum install sshd sync sleep || return 1
  remote_alpha_host_firewall_lock || return 1
  run_dir="${REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR}"
  candidate="${run_dir}/candidate.nft"
  sshd_candidate="${run_dir}/candidate-sshd.conf"
  rollback="${run_dir}/rollback.nft"
  applied="${run_dir}/applied.listing"
  peers="${run_dir}/ssh-peers-at-apply"

  printf 'Remote Alpha host firewall: apply\n'
  printf 'settings file: %s\n' "${remote_alpha_host_firewall_settings_file_state}"
  remote_alpha_host_firewall_py describe || return 2
  work=$(mktemp -d)
  if ! remote_alpha_host_firewall_checks "${work}/candidate.nft"; then
    rm -rf "${work}"
    printf 'RESULT: not applied; nothing was changed\n'
    return 1
  fi
  # Only now, with no apply pending, replace the records of an earlier one.
  install -d -m 0700 -o root -g root "${run_dir}"
  rm -f "${candidate}" "${sshd_candidate}" "${rollback}" "${applied}" "${peers}" \
    "${run_dir}/rollback.sh" "${run_dir}/sshd-previous.conf" "$(remote_alpha_host_firewall_begun_marker)" "$(remote_alpha_host_firewall_unconfirmed_marker)"
  mv "${work}/candidate.nft" "${candidate}"
  mv "${work}/candidate-sshd.conf" "${sshd_candidate}"
  rm -rf "${work}"

  # The rollback file restores exactly what is loaded now: the current
  # tables if they exist, otherwise no tables.
  {
    printf 'table inet %s\ndelete table inet %s\n' "${remote_alpha_host_firewall_table}" "${remote_alpha_host_firewall_table}"
    printf 'table bridge %s\ndelete table bridge %s\n' "${remote_alpha_host_firewall_table}" "${remote_alpha_host_firewall_table}"
    remote_alpha_host_firewall_live_listing
  } >"${rollback}"
  chmod 0600 "${rollback}" "${candidate}" "${sshd_candidate}"
  if ! nft -c -f "${rollback}" >/dev/null 2>&1; then
    remote_alpha_host_firewall_die "the rollback file for the current rules does not load; nothing was changed"
    return 1
  fi
  if [[ -f "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}" ]]; then
    cp -p "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}" "${run_dir}/sshd-previous.conf"
  fi
  remote_alpha_host_firewall_write_rollback_script "${run_dir}"

  remote_alpha_host_firewall_ssh_connections | remote_alpha_host_firewall_py ssh-peer-list >"${peers}"

  if ! now=$(remote_alpha_host_firewall_uptime); then
    remote_alpha_host_firewall_die "cannot read ${REMOTE_ALPHA_HOST_FIREWALL_CLOCK}; nothing was changed"
    return 1
  fi
  deadline=$((now + REMOTE_ALPHA_HOST_FIREWALL_ROLLBACK_SECONDS))
  # The marker outlives a reboot that also ends the timer (see
  # remote_alpha_host_firewall_unconfirmed_leftover).
  date -u +%Y-%m-%dT%H:%M:%SZ >"$(remote_alpha_host_firewall_unconfirmed_marker)"
  # Arm the rollback before loading, so a lockout can never outlive the timer.
  # The timer is a small service that waits, not a timer of systemd: systemd
  # counts the time of one set with --on-active from zero again when it reloads. The
  # service is told when to roll back, not how long to wait, because it may be
  # restarted: needrestart does that after an update of a library, and systemd when
  # it was killed or has failed, which a rollback that could not finish does too. For
  # systemd some signals mean an orderly end, so they are named, and there is no
  # limit to how often. systemctl isolate leaves the service alone, also with
  # emergency.target, which would end it through its default dependencies. A stop
  # ends the wait. When the rollback has begun, a stop waits for its end.
  systemctl reset-failed "${remote_alpha_host_firewall_rollback_unit}.service" >/dev/null 2>&1 || true
  if ! systemd-run --quiet --collect --property=Restart=on-failure --property=RestartSec=5 --property=StartLimitIntervalSec=0 \
    --property="RestartForceExitStatus=SIGHUP SIGINT SIGPIPE SIGTERM" --property=IgnoreOnIsolate=yes --property=DefaultDependencies=no \
    --unit="${remote_alpha_host_firewall_rollback_unit}" --description="Roll back an unconfirmed es-host-firewall apply" \
    /bin/sh -c 'while IFS=. read -r now rest <"$3" && [ "$now" -lt "$1" ]; do "$4" 1; done; trap "" TERM; exec /bin/sh "$2"' \
    sh "${deadline}" "${run_dir}/rollback.sh" "${REMOTE_ALPHA_HOST_FIREWALL_CLOCK}" "$(command -v sleep)"; then
    remote_alpha_host_firewall_undo_apply "could not arm the rollback timer" "nothing was changed"
    return 1
  fi
  if ! remote_alpha_host_firewall_rollback_pending; then
    remote_alpha_host_firewall_undo_apply "the rollback timer is not active after arming it" "nothing was changed"
    return 1
  fi

  if ! nft -f "${candidate}"; then
    remote_alpha_host_firewall_undo_apply "nft refused the ruleset" "the transaction changed nothing"
    return 1
  fi
  remote_alpha_host_firewall_live_listing >"${applied}"

  # The sshd drop-in: install, check what sshd would now do, then reload.
  # Existing SSH sessions are not affected by a reload.
  if ! remote_alpha_host_firewall_install_file "${sshd_candidate}" "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}"; then
    remote_alpha_host_firewall_undo_apply "could not install the sshd drop-in"
    return 1
  fi
  printf 'sshd with the drop-in installed:\n'
  if ! remote_alpha_host_firewall_sshd_check "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_CONFIG}" >"${run_dir}/sshd-check.out"; then
    sed 's/^/  /' "${run_dir}/sshd-check.out"
    remote_alpha_host_firewall_undo_apply "sshd does not do what the drop-in says"
    return 1
  fi
  sed 's/^/  /' "${run_dir}/sshd-check.out"
  rm -f "${run_dir}/sshd-check.out"
  if ! remote_alpha_host_firewall_sshd_reload; then
    remote_alpha_host_firewall_undo_apply "sshd did not reload"
    return 1
  fi
  # A step above can last longer than the rollback timer. Then the rollback is over,
  # and nothing would take back what came after it.
  if ! remote_alpha_host_firewall_rollback_pending || ! now=$(remote_alpha_host_firewall_uptime) || ((now >= deadline)); then
    remote_alpha_host_firewall_undo_apply "the rollback timer ended before --apply did"
    return 1
  fi
  at=$(date -u -d "+$((deadline - now)) seconds" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo "in $((deadline - now)) s")
  printf 'Loaded tables inet and bridge %s and installed the sshd drop-in.\n' "${remote_alpha_host_firewall_table}"
  printf 'ROLLBACK at %s unless confirmed. Open a NEW SSH connection to the box and run --confirm with the same settings.\n' "${at}"
  printf 'RESULT: applied, awaiting confirm\n'
}

# Puts a whole file in place or none of it: the new content is flushed to
# disk before the rename and the directory after it. Without the flushes a
# crash or power cut soon after can leave the renamed file present but empty
# (the rename can reach the disk before the data), and the boot unit would
# then load an empty ruleset.
remote_alpha_host_firewall_install_file() {
  local source=$1 target=$2
  local tmp
  tmp=$(mktemp "${target}.XXXXXX") || return 1
  if ! {
    cat "${source}" >"${tmp}" \
      && chmod 0644 "${tmp}" \
      && chown root:root "${tmp}" \
      && sync "${tmp}" \
      && mv -f "${tmp}" "${target}"
  }; then
    rm -f "${tmp}"
    return 1
  fi
  sync "$(dirname "${target}")"
}

remote_alpha_host_firewall_confirm() {
  local run_dir candidate rollback applied peers rendered work ruleset_path listing_path backup_dir nft_path sshd_candidate
  remote_alpha_host_firewall_require_root || return 1
  remote_alpha_host_firewall_require_commands nft ss systemctl python3 install sshd sync || return 1
  remote_alpha_host_firewall_lock || return 1
  run_dir="${REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR}"
  candidate="${run_dir}/candidate.nft"
  sshd_candidate="${run_dir}/candidate-sshd.conf"
  rollback="${run_dir}/rollback.nft"
  applied="${run_dir}/applied.listing"
  peers="${run_dir}/ssh-peers-at-apply"
  ruleset_path=$(remote_alpha_host_firewall_ruleset_path)
  listing_path=$(remote_alpha_host_firewall_listing_path)

  printf 'Remote Alpha host firewall: confirm\n'
  if ! remote_alpha_host_firewall_rollback_pending; then
    remote_alpha_host_firewall_die "no apply is awaiting confirm (no waiting rollback timer); nothing was changed"
    return 1
  fi
  if [[ -f "$(remote_alpha_host_firewall_begun_marker)" ]]; then
    remote_alpha_host_firewall_die "too late, nothing was installed: ${remote_alpha_host_firewall_begun}"
    return 1
  fi
  if [[ ! -f "${candidate}" || ! -f "${rollback}" || ! -f "${applied}" || ! -f "${peers}" \
    || ! -f "${sshd_candidate}" || ! -f "${run_dir}/rollback.sh" ]]; then
    remote_alpha_host_firewall_die "the apply records under ${run_dir} are missing; nothing was changed"
    return 1
  fi
  work=$(mktemp -d)
  rendered="${work}/rendered.nft"
  if ! remote_alpha_host_firewall_py render >"${rendered}" || ! cmp -s "${rendered}" "${candidate}" \
    || ! remote_alpha_host_firewall_py render-sshd >"${rendered}.sshd" || ! cmp -s "${rendered}.sshd" "${sshd_candidate}"; then
    rm -rf "${work}"
    remote_alpha_host_firewall_die "the current settings do not render the applied ruleset; confirm with the same settings as --apply. Nothing was changed"
    return 1
  fi
  if [[ "${REMOTE_ALPHA_HOST_FIREWALL_CONFIRM_WITHOUT_NEW_SSH}" == "1" ]]; then
    printf 'new SSH connection check: skipped (REMOTE_ALPHA_HOST_FIREWALL_CONFIRM_WITHOUT_NEW_SSH=1)\n'
  elif ! remote_alpha_host_firewall_ssh_connections | remote_alpha_host_firewall_py new-ssh-peer "${peers}"; then
    rm -rf "${work}"
    remote_alpha_host_firewall_die "confirm needs an SSH connection opened after --apply, to prove SSH still works; nothing was changed"
    return 1
  fi

  # Stop the timer first, so it cannot fire half way through the install.
  # From here on a failure restores the previous rules itself.
  if ! remote_alpha_host_firewall_stop_rollback; then
    rm -rf "${work}"
    if remote_alpha_host_firewall_rollback_pending; then
      remote_alpha_host_firewall_die "could not stop the rollback timer; it will restore the previous rules. Nothing was installed"
    else
      remote_alpha_host_firewall_die "systemd does not say whether the rollback timer is stopped, so the previous rules may come back or not. Nothing was installed; look at --status"
    fi
    return 1
  fi
  if ! remote_alpha_host_firewall_live_listing | cmp -s - "${applied}"; then
    rm -rf "${work}"
    remote_alpha_host_firewall_die "the loaded tables changed since --apply (or the rollback already ran); $(remote_alpha_host_firewall_restore). Nothing was installed"
    return 1
  fi
  if ! cmp -s "${sshd_candidate}" "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}" \
    || ! remote_alpha_host_firewall_sshd_check "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_CONFIG}" >"${work}/sshd-check.out"; then
    sed 's/^/  /' "${work}/sshd-check.out" 2>/dev/null || true
    rm -rf "${work}"
    remote_alpha_host_firewall_die "the sshd drop-in changed since --apply or sshd no longer does what it says; $(remote_alpha_host_firewall_restore). Nothing was installed"
    return 1
  fi

  backup_dir="${work}/previous"
  mkdir -p "${backup_dir}"
  if [[ -f "${ruleset_path}" ]]; then cp -p "${ruleset_path}" "${backup_dir}/ruleset"; fi
  if [[ -f "${listing_path}" ]]; then cp -p "${listing_path}" "${backup_dir}/listing"; fi
  if [[ -f "${REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH}" ]]; then cp -p "${REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH}" "${backup_dir}/unit"; fi

  nft_path=$(command -v nft)
  if ! {
    install -d -m 0755 -o root -g root "${REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR}" \
      && remote_alpha_host_firewall_install_file "${candidate}" "${ruleset_path}" \
      && remote_alpha_host_firewall_py render-unit "${ruleset_path}" "${nft_path}" >"${work}/unit" \
      && remote_alpha_host_firewall_install_file "${work}/unit" "${REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH}" \
      && systemctl daemon-reload \
      && systemctl enable --quiet "${remote_alpha_host_firewall_unit}" \
      && systemctl restart "${remote_alpha_host_firewall_unit}" \
      && remote_alpha_host_firewall_live_listing | cmp -s - "${applied}" \
      && remote_alpha_host_firewall_install_file "${applied}" "${listing_path}"
  }; then
    printf 'install failed; restoring the previous files\n' >&2
    if [[ -f "${backup_dir}/ruleset" ]]; then cp -p "${backup_dir}/ruleset" "${ruleset_path}"; else rm -f "${ruleset_path}"; fi
    if [[ -f "${backup_dir}/listing" ]]; then cp -p "${backup_dir}/listing" "${listing_path}"; else rm -f "${listing_path}"; fi
    if [[ -f "${backup_dir}/unit" ]]; then
      cp -p "${backup_dir}/unit" "${REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH}"
    else
      systemctl disable --quiet "${remote_alpha_host_firewall_unit}" >/dev/null 2>&1 || true
      rm -f "${REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH}"
    fi
    systemctl daemon-reload >/dev/null 2>&1 || true
    rm -rf "${work}"
    remote_alpha_host_firewall_die "the installation failed; $(remote_alpha_host_firewall_restore)"
    return 1
  fi

  rm -f "${candidate}" "${sshd_candidate}" "${rollback}" "${applied}" "${peers}" \
    "${run_dir}/rollback.sh" "${run_dir}/sshd-previous.conf" "$(remote_alpha_host_firewall_unconfirmed_marker)"
  rm -rf "${work}"
  printf 'Installed %s and %s (enabled); the sshd drop-in %s stays. Rollback timer cancelled.\n' \
    "${ruleset_path}" "${REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH}" "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}"
  printf 'RESULT: confirmed\n'
}

remote_alpha_host_firewall_status() {
  local ruleset_path listing_path status=0 work family missing=""
  remote_alpha_host_firewall_require_root || return 1
  remote_alpha_host_firewall_require_commands nft ip systemctl python3 sshd || return 1
  ruleset_path=$(remote_alpha_host_firewall_ruleset_path)
  listing_path=$(remote_alpha_host_firewall_listing_path)
  printf 'Remote Alpha host firewall: status (read-only)\n'
  printf 'settings file: %s\n' "${remote_alpha_host_firewall_settings_file_state}"
  if remote_alpha_host_firewall_rollback_pending; then
    if [[ -f "$(remote_alpha_host_firewall_begun_marker)" ]]; then
      printf 'rollback timer: OVER, %s\n' "${remote_alpha_host_firewall_begun}"
      status=1
    else
      printf 'rollback timer: PENDING (an apply awaits --confirm)\n'
      status=3
    fi
  elif remote_alpha_host_firewall_unconfirmed_leftover; then
    printf 'unconfirmed apply: an --apply of %s was never confirmed or rolled back and its rollback timer is gone (a reboot inside the confirm window, or a rollback that could not finish?). Its sshd drop-in may still be installed; run --rollback, then --apply again\n' \
      "$(cat "$(remote_alpha_host_firewall_unconfirmed_marker)" 2>/dev/null)"
    status=1
  fi
  # The tables themselves, whatever the files say: an empty listing would
  # otherwise match an empty set of loaded tables.
  for family in inet bridge; do
    nft list table "${family}" "${remote_alpha_host_firewall_table}" >/dev/null 2>&1 \
      || missing="${missing}${missing:+, }table ${family} ${remote_alpha_host_firewall_table}"
  done
  if [[ -n "${missing}" ]]; then
    printf 'loaded tables: MISSING (%s not loaded); the firewall is not in force\n' "${missing}"
    [[ "${status}" -eq 0 ]] && status=1
  fi
  if [[ ! -f "${ruleset_path}" || ! -f "${listing_path}" ]]; then
    printf 'installed ruleset: none\n'
    [[ "${status}" -eq 0 ]] && status=1
  elif [[ ! -s "${ruleset_path}" || ! -s "${listing_path}" ]]; then
    printf 'installed ruleset: EMPTY (%s or %s has no content, for example after a crash during an install); run --plan, --apply and --confirm again\n' \
      "${ruleset_path}" "${listing_path}"
    [[ "${status}" -eq 0 ]] && status=1
  else
    printf 'installed ruleset: %s (sha256 %s)\n' "${ruleset_path}" "$(sha256sum "${ruleset_path}" | awk '{print $1}')"
    if [[ -z "${missing}" ]]; then
      if remote_alpha_host_firewall_live_listing | cmp -s - "${listing_path}"; then
        printf 'loaded tables: match the installed ruleset\n'
      else
        printf 'loaded tables: DIFFER from the installed ruleset (edited or replaced)\n'
        [[ "${status}" -eq 0 ]] && status=1
      fi
    fi
    work=$(mktemp -d)
    if remote_alpha_host_firewall_py render >"${work}/rendered.nft" 2>/dev/null && cmp -s "${work}/rendered.nft" "${ruleset_path}"; then
      printf 'current settings: render the installed ruleset\n'
    else
      printf 'current settings: do not render the installed ruleset (settings or host resolvers changed; --plan shows the new one)\n'
    fi
    rm -rf "${work}"
  fi
  if [[ ! -f "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}" ]]; then
    printf 'sshd drop-in %s: none\n' "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}"
    [[ "${status}" -eq 0 ]] && status=1
  else
    work=$(mktemp -d)
    if remote_alpha_host_firewall_py render-sshd >"${work}/sshd.conf" 2>/dev/null && cmp -s "${work}/sshd.conf" "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}"; then
      printf 'sshd drop-in %s: matches the current settings\n' "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}"
    else
      printf 'sshd drop-in %s: DIFFERS from the current settings (edited, or settings changed; --plan shows the new one)\n' "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}"
      [[ "${status}" -eq 0 ]] && status=1
    fi
    rm -rf "${work}"
    printf 'sshd as configured now:\n'
    work=$(mktemp)
    if remote_alpha_host_firewall_sshd_check "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_CONFIG}" >"${work}"; then
      sed 's/^/  /' "${work}"
    else
      sed 's/^/  /' "${work}"
      [[ "${status}" -eq 0 ]] && status=1
    fi
    rm -f "${work}"
  fi
  if systemctl is-enabled --quiet "${remote_alpha_host_firewall_unit}" 2>/dev/null; then
    printf 'unit %s: enabled\n' "${remote_alpha_host_firewall_unit}"
  else
    printf 'unit %s: NOT enabled\n' "${remote_alpha_host_firewall_unit}"
    [[ "${status}" -eq 0 ]] && status=1
  fi
  if systemctl is-enabled --quiet nftables.service 2>/dev/null \
    && grep -Eq '^[[:space:]]*flush[[:space:]]+ruleset' "${REMOTE_ALPHA_HOST_FIREWALL_NFTABLES_CONF}" 2>/dev/null; then
    printf 'warning: nftables.service is enabled and flushes the whole ruleset when restarted\n'
  fi
  # Two checks of --apply that a later change on the host can break: a
  # bridge that is not a container interface loses every frame between its
  # ports, and a container network given IPv6 reaches the LAN's IPv6 hosts.
  work=$(mktemp)
  if ip -o link show type bridge 2>/dev/null | remote_alpha_host_firewall_py bridges >"${work}"; then
    printf 'every bridge is a container interface: pass\n'
  else
    printf 'every bridge is a container interface: FAIL\n'
    cat "${work}"
    [[ "${status}" -eq 0 ]] && status=1
  fi
  if ip -o -6 addr show scope global 2>/dev/null | remote_alpha_host_firewall_py container-ipv6 >"${work}"; then
    printf 'no container interface has IPv6: pass\n'
  else
    printf 'no container interface has IPv6: FAIL\n'
    cat "${work}"
    [[ "${status}" -eq 0 ]] && status=1
  fi
  rm -f "${work}"
  remote_alpha_host_firewall_py host-vault-source || true
  if nft list table inet "${remote_alpha_host_firewall_table}" >/dev/null 2>&1; then
    printf 'counters:\n'
    nft list counters table inet "${remote_alpha_host_firewall_table}" 2>/dev/null | awk '/counter /{name=$2} /packets/{print "  " name " " $0}' | sed 's/[[:space:]]\+/ /g'
    nft list counters table bridge "${remote_alpha_host_firewall_table}" 2>/dev/null | awk '/counter /{name=$2} /packets/{print "  " name " " $0}' | sed 's/[[:space:]]\+/ /g'
  fi
  case "${status}" in
    0) printf 'RESULT: installed and unchanged\n' ;;
    3) printf 'RESULT: apply awaiting confirm\n' ;;
    *) printf 'RESULT: not installed, changed, or a host check failed\n' ;;
  esac
  return "${status}"
}

remote_alpha_host_firewall_rollback() {
  local ruleset_path listing_path work marker applied_at="" reload="" failed=""
  remote_alpha_host_firewall_require_root || return 1
  remote_alpha_host_firewall_require_commands nft systemctl || return 1
  remote_alpha_host_firewall_lock || return 1
  ruleset_path=$(remote_alpha_host_firewall_ruleset_path)
  listing_path=$(remote_alpha_host_firewall_listing_path)
  printf 'Remote Alpha host firewall: rollback (remove)\n'
  remote_alpha_host_firewall_stop_rollback \
    || printf 'warning: systemd does not say that the rollback timer is stopped\n' >&2
  if [[ -f "${REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH}" ]]; then
    remote_alpha_host_firewall_ten_times systemctl disable --quiet "${remote_alpha_host_firewall_unit}" 2>/dev/null \
      || printf 'warning: systemd did not disable %s; the rest is removed all the same\n' "${remote_alpha_host_firewall_unit}" >&2
    rm -f "${REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH}"
    remote_alpha_host_firewall_ten_times systemctl daemon-reload 2>/dev/null \
      || printf 'warning: systemd has not read that %s is gone; run: sudo systemctl daemon-reload\n' "${remote_alpha_host_firewall_unit}" >&2
    systemctl reset-failed "${remote_alpha_host_firewall_unit}" >/dev/null 2>&1 || true
  fi
  work=$(mktemp -d)
  printf 'table inet %s\ndelete table inet %s\ntable bridge %s\ndelete table bridge %s\n' \
    "${remote_alpha_host_firewall_table}" "${remote_alpha_host_firewall_table}" \
    "${remote_alpha_host_firewall_table}" "${remote_alpha_host_firewall_table}" >"${work}/remove.nft"
  if ! nft -f "${work}/remove.nft"; then
    rm -rf "${work}"
    remote_alpha_host_firewall_die "nft could not remove the tables"
    return 1
  fi
  rm -rf "${work}"
  if [[ -f "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}" ]]; then
    if [[ "$(head -n 1 "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}")" == "${remote_alpha_host_firewall_sshd_managed_marker}" ]]; then
      rm -f "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}"
      reload=1
    else
      printf 'warning: %s is not managed by this script; left in place\n' "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}" >&2
    fi
  fi
  # With the marker sshd may still follow a drop-in whose file is gone: a rollback
  # that could not finish. When sshd does not reload now, the marker stays, or comes,
  # so that --status shows it and the next --rollback asks sshd again.
  marker=$(remote_alpha_host_firewall_unconfirmed_marker)
  if [[ -f "${marker}" ]]; then
    reload=1
    applied_at=$(cat "${marker}")
  fi
  if [[ -n "${reload}" ]] && ! remote_alpha_host_firewall_sshd_reload; then failed=1; fi
  rm -f "${ruleset_path}" "${listing_path}"
  rmdir "${REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR}" 2>/dev/null || true
  rm -rf "${REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR}"
  if [[ -n "${failed}" ]]; then
    mkdir -m 0700 "${REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR}"
    printf '%s\n' "${applied_at:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}" >"${marker}"
  fi
  if [[ -n "$(remote_alpha_host_firewall_live_listing)" ]]; then
    remote_alpha_host_firewall_die "the tables are still loaded after removal"
    return 1
  fi
  if [[ -n "${failed}" ]]; then
    remote_alpha_host_firewall_die "sshd did not reload, so it may still follow the removed drop-in; run --rollback again. Everything else is removed"
    return 1
  fi
  printf 'RESULT: removed (tables, unit, sshd drop-in, installed files and apply records; the settings file is kept)\n'
}

remote_alpha_host_firewall_counter_value() {
  local family=$1 name=$2
  nft list counter "${family}" "${remote_alpha_host_firewall_table}" "${name}" 2>/dev/null \
    | awk '/packets/{for (i = 1; i <= NF; i++) if ($i == "packets") {print $(i + 1); exit}}'
}

# Print the box's LAN address for --probe: PROBE_LAN_ADDRESS, or for "auto"
# the source address the kernel picks for the default IPv4 route (asked for
# 192.0.2.1, a documentation address; "ip route get" sends nothing). That is
# the address LAN devices reach the box at, whichever link carries it.
remote_alpha_host_firewall_probe_lan_address() {
  local address="${REMOTE_ALPHA_HOST_FIREWALL_PROBE_LAN_ADDRESS}"
  if [[ "${address}" == "auto" ]]; then
    address=$(ip -4 route get 192.0.2.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}')
    if [[ -z "${address}" ]]; then
      remote_alpha_host_firewall_die "PROBE_LAN_ADDRESS auto: the box has no default IPv4 route; set PROBE_LAN_ADDRESS to the box's LAN address in the settings file"
      return 1
    fi
  fi
  printf '%s\n' "${address}"
}

remote_alpha_host_firewall_probe() {
  local image lan_address gateway work label a b pid_a ip_b status=0 before after name family host_source
  local a_literal b_literal work_literal
  remote_alpha_host_firewall_require_root || return 1
  remote_alpha_host_firewall_require_commands nft ip docker nsenter python3 || return 1
  image="${REMOTE_ALPHA_HOST_FIREWALL_PROBE_IMAGE}"
  if (LC_ALL=C; [[ -z "${image}" || ! "${image}" =~ ^[A-Za-z0-9][A-Za-z0-9._/:@-]*$ ]]); then
    remote_alpha_host_firewall_die "REMOTE_ALPHA_HOST_FIREWALL_PROBE_IMAGE must name a local image that contains sleep"
    return 1
  fi
  if ! docker image inspect "${image}" >/dev/null 2>&1; then
    remote_alpha_host_firewall_die "image ${image} is not present locally; the probe never pulls"
    return 1
  fi
  if ! nft list table inet "${remote_alpha_host_firewall_table}" >/dev/null 2>&1; then
    remote_alpha_host_firewall_die "table inet ${remote_alpha_host_firewall_table} is not loaded; nothing to probe"
    return 1
  fi
  lan_address=$(remote_alpha_host_firewall_probe_lan_address) || return 1
  gateway="${REMOTE_ALPHA_HOST_FIREWALL_PROBE_LAN_GATEWAY}"
  if [[ "${gateway}" == "auto" ]]; then
    gateway=$(ip -4 route show default 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "via") {print $(i + 1); exit}}')
    [[ -n "${gateway}" ]] || gateway="-"
  fi

  label="es-host-firewall-probe-$$"
  a="${label}-a"
  b="${label}-b"
  work=$(mktemp -d)
  printf -v a_literal '%q' "${a}"
  printf -v b_literal '%q' "${b}"
  printf -v work_literal '%q' "${work}"
  # shellcheck disable=SC2064
  trap "docker rm -f ${a_literal} ${b_literal} >/dev/null 2>&1 || true; rm -rf -- ${work_literal}; trap - RETURN" RETURN

  for name in "${a}" "${b}"; do
    if ! docker run -d --rm --pull=never --network bridge --name "${name}" \
      --label es-host-firewall-probe=1 --entrypoint sleep "${image}" 300 >/dev/null; then
      remote_alpha_host_firewall_die "could not start probe container ${name}"
      return 1
    fi
  done
  pid_a=$(docker inspect -f '{{.State.Pid}}' "${a}")
  ip_b=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${b}")
  if (LC_ALL=C; [[ ! "${pid_a}" =~ ^[0-9]+$ || "${pid_a}" == "0" || -z "${ip_b}" ]]); then
    remote_alpha_host_firewall_die "could not read the probe containers' PID and address"
    return 1
  fi

  if ! remote_alpha_host_firewall_py probe-plan "${lan_address}" "${gateway}" "${ip_b}" \
    "/proc/${pid_a}/root/etc/resolv.conf" "${REMOTE_ALPHA_HOST_FIREWALL_PROBE_DNS_NAME}" \
    "${REMOTE_ALPHA_HOST_FIREWALL_PROBE_INTERNET_PORT}" >"${work}/plan.json"; then
    return 1
  fi

  declare -A before_counts=()
  for name in container_to_host container_to_private; do
    before_counts["inet:${name}"]=$(remote_alpha_host_firewall_counter_value inet "${name}")
  done
  before_counts["bridge:container_to_container"]=$(remote_alpha_host_firewall_counter_value bridge container_to_container)

  printf 'Remote Alpha host firewall: probe from container %s (image %s), box LAN address %s\n' "${a}" "${image}" "${lan_address}"
  if ! nsenter -t "${pid_a}" -n python3 -I -B "$(remote_alpha_host_firewall_internal_dir)/remote_alpha_host_firewall.py" probe "${work}/plan.json"; then
    status=1
  fi

  printf 'from the box itself:\n'
  if host_source=$(remote_alpha_host_firewall_py host-vault-source); then
    printf '  PASS %s\n' "${host_source}"
  else
    printf '  FAIL %s\n' "${host_source}"
    status=1
  fi

  printf 'drop counters that must have moved:\n'
  for key in "inet:container_to_host" "inet:container_to_private" "bridge:container_to_container"; do
    family=${key%%:*}
    name=${key#*:}
    if [[ "${name}" == "container_to_private" && "${gateway}" == "-" ]]; then
      continue
    fi
    before=${before_counts[${key}]:-0}
    after=$(remote_alpha_host_firewall_counter_value "${family}" "${name}")
    if (LC_ALL=C; [[ -n "${after}" && "${after}" =~ ^[0-9]+$ && "${after}" -gt "${before:-0}" ]]); then
      printf '  PASS %s %s: %s -> %s\n' "${family}" "${name}" "${before}" "${after}"
    else
      printf '  FAIL %s %s: %s -> %s\n' "${family}" "${name}" "${before}" "${after:-?}"
      status=1
    fi
  done
  if [[ "${status}" -eq 0 ]]; then
    printf 'RESULT: probe passed\n'
  else
    printf 'RESULT: probe FAILED\n'
  fi
  return "${status}"
}

remote_alpha_host_firewall_main() {
  local mode="plan"
  if [[ $# -gt 1 ]]; then
    remote_alpha_host_firewall_die "give at most one mode; see --help"
    return 2
  fi
  case "${1:-}" in
    ""|--plan) mode="plan" ;;
    --apply) mode="apply" ;;
    --confirm) mode="confirm" ;;
    --status) mode="status" ;;
    --probe) mode="probe" ;;
    --rollback) mode="rollback" ;;
    --render) mode="render" ;;
    --help|-h)
      remote_alpha_host_firewall_usage
      return 0
      ;;
    *)
      remote_alpha_host_firewall_die "unknown argument: $1; settings are environment variables, see --help"
      return 2
      ;;
  esac
  remote_alpha_host_firewall_load_settings_file || return 2
  remote_alpha_host_firewall_defaults
  remote_alpha_host_firewall_validate_numbers || return 2
  remote_alpha_host_firewall_require_commands python3 || return 1
  case "${mode}" in
    render) remote_alpha_host_firewall_py render ;;
    plan) remote_alpha_host_firewall_plan ;;
    apply) remote_alpha_host_firewall_apply ;;
    confirm) remote_alpha_host_firewall_confirm ;;
    status) remote_alpha_host_firewall_status ;;
    probe) remote_alpha_host_firewall_probe ;;
    rollback) remote_alpha_host_firewall_rollback ;;
  esac
}
