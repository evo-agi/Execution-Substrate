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
  : "${REMOTE_ALPHA_HOST_FIREWALL_DOCKER_DAEMON_JSON:=/etc/docker/daemon.json}"
  : "${REMOTE_ALPHA_HOST_FIREWALL_RESOLV_CONF:=/etc/resolv.conf}"
  : "${REMOTE_ALPHA_HOST_FIREWALL_SYSTEMD_RESOLV_CONF:=/run/systemd/resolve/resolv.conf}"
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
# Where rollback.sh keeps the old rules while the tables above get them back.
remote_alpha_host_firewall_copy_table="es_host_firewall_copy"
remote_alpha_host_firewall_unit="es-host-firewall.service"
remote_alpha_host_firewall_rollback_unit="es-host-firewall-rollback"
# Ubuntu's unit that loads /etc/nftables.conf.
remote_alpha_host_firewall_nftables_service="nftables.service"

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
              whether they are as the last --confirm left them (an empty
              installed file counts as not installed), whether nft accepts
              the installed rules, whether the tables have a chain, set or
              counter that the rules lack, whether the sshd drop-in matches
              the settings and sshd -T agrees, whether the unit is enabled
              for every boot and active, whether it follows
              nftables.service, a pending rollback, whether every bridge is
              still a container interface and no container interface has
              IPv6, the source Vault sees for the box and the counters. Exit
              0 only when both tables are loaded and as the last --confirm
              left them, nothing else is in them, nft accepts the installed
              rules, the drop-in and sshd -T are as the settings say, the
              unit is enabled for every boot and active and follows
              nftables.service, no apply is pending, and both host checks
              pass. The page names what it does not look at.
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
  Changes only the nftables tables inet and bridge es_host_firewall (and
  es_host_firewall_copy while an --apply is undone), the files it installs
  under /etc/execution-substrate/host-firewall (it reads the settings file
  there and never writes it), the unit
  /etc/systemd/system/es-host-firewall.service, the sshd drop-in
  /etc/ssh/sshd_config.d/00-execution-substrate-host-access.conf (password
  login only from SSH_PASSWORD_SOURCES, no keyboard-interactive login, no X11
  forwarding), the records of an --apply in RUN_DIR (/var/lib/es-host-firewall
  by default; they survive a reboot, so --status and --apply can tell an
  apply that was never confirmed) and a transient es-host-firewall-rollback
  timer. It reloads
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
    "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_CONFIG}" "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}"; do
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

# Prints the kernel's stateless listing of both tables (empty when absent), or
# of the two with another name.
remote_alpha_host_firewall_live_listing() {
  local table=${1:-${remote_alpha_host_firewall_table}} family
  for family in inet bridge; do
    if nft list table "${family}" "${table}" >/dev/null 2>&1; then
      nft -s list table "${family}" "${table}" || return 1
    fi
  done
}

# Prints what makes nft remove both tables named TABLE. An absent one is made
# first, because nft refuses to delete what is not there.
remote_alpha_host_firewall_removal() {
  printf 'table inet %s\ndelete table inet %s\ntable bridge %s\ndelete table bridge %s\n' "$1" "$1" "$1" "$1"
}

# Whether the loaded tables have only what RULESET names, each chain in its
# place. What an interrupted rollback.sh left of its copy counts as loaded too.
remote_alpha_host_firewall_objects_check() {
  local ruleset=$1 others
  if others=$({
    remote_alpha_host_firewall_live_listing
    remote_alpha_host_firewall_live_listing "${remote_alpha_host_firewall_copy_table}"
  } | remote_alpha_host_firewall_py objects "${ruleset}"); then
    printf 'every loaded chain, set and counter is one of the ruleset: pass\n'
    return 0
  fi
  printf 'every loaded chain, set and counter is one of the ruleset: FAIL (--apply cannot take these away; run --rollback, then --apply)\n%s\n' "${others}"
  return 1
}

# One property of the unit as systemd has it loaded.
remote_alpha_host_firewall_unit_property() {
  systemctl show -p "$1" --value "${remote_alpha_host_firewall_unit}" 2>/dev/null
}

# Whether nft accepts a ruleset on a host without tables, as the unit finds it
# after a boot: nft is asked in a network namespace of its own.
remote_alpha_host_firewall_loads_alone() {
  unshare --net nft -c -f "$1" >/dev/null 2>&1
}

# Prints what keeps the unit from loading the installed rules at its next start
# and returns 1. What it does not see stands on the page, under known limits.
remote_alpha_host_firewall_unit_start_check() {
  local unit=${remote_alpha_host_firewall_unit} state ruleset_path
  state=$(remote_alpha_host_firewall_unit_property LoadState)
  ruleset_path=$(remote_alpha_host_firewall_ruleset_path)
  if [[ "${state}" == "not-found" ]]; then
    printf '%s is not installed\n' "${unit}"
  elif [[ "${state}" != "loaded" ]]; then
    printf 'systemd calls %s "%s"\n' "${unit}" "${state}"
  elif [[ ! -s "${ruleset_path}" ]]; then
    printf '%s is missing or empty\n' "${ruleset_path}"
  elif ! remote_alpha_host_firewall_loads_alone "${ruleset_path}"; then
    printf 'nft refuses %s\n' "${ruleset_path}"
  else
    return 0
  fi
  return 1
}

# Whether an --apply waits for --confirm and its tables are still as it loaded
# them. --confirm takes no others.
remote_alpha_host_firewall_applied_waits() {
  remote_alpha_host_firewall_rollback_pending \
    && remote_alpha_host_firewall_live_listing | cmp -s - "${REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR}/applied.listing"
}

# What to run to put the rules and the unit in place.
remote_alpha_host_firewall_install_step() {
  if remote_alpha_host_firewall_applied_waits; then
    printf -- '--confirm\n'
  elif remote_alpha_host_firewall_rollback_pending; then
    printf -- '--confirm, which puts back what was there before --apply, then --plan, --apply and --confirm\n'
  elif remote_alpha_host_firewall_unconfirmed_leftover; then
    printf -- '--rollback, --plan, --apply and --confirm\n'
  else
    printf -- '--plan, --apply and --confirm\n'
  fi
}

# What to run to have the unit load the installed rules. While an --apply waits
# with its tables loaded, a start would put the earlier ones in their place.
remote_alpha_host_firewall_start_step() {
  if ! remote_alpha_host_firewall_unit_start_check >/dev/null; then
    remote_alpha_host_firewall_install_step
  elif remote_alpha_host_firewall_applied_waits; then
    printf -- '--confirm\n'
  else
    printf 'systemctl restart %s\n' "${remote_alpha_host_firewall_unit}"
  fi
}

# Prints what a restart of nftables.service does, which an update of its package
# causes when it runs, and whether this firewall is set up to load its rules
# again. Returns 0 only when it is: systemd passes a restart or a reload on to a
# unit that is active and names that service in these properties, and to no other.
remote_alpha_host_firewall_nftables_service_effect() {
  local unit=${remote_alpha_host_firewall_unit} service=${remote_alpha_host_firewall_nftables_service} why="" step property
  if why=$(remote_alpha_host_firewall_unit_start_check); then
    for property in PartOf ReloadPropagatedFrom; do
      if [[ " $(remote_alpha_host_firewall_unit_property "${property}") " != *" ${service} "* ]]; then
        why="${unit} does not follow that service, like the unit of an earlier version"
      fi
    done
  fi
  step=$(remote_alpha_host_firewall_install_step)
  if [[ -z "${why}" && "$(remote_alpha_host_firewall_unit_property ActiveState)" != "active" ]]; then
    why="${unit} is not active"
    step=$(remote_alpha_host_firewall_start_step)
  fi
  printf 'its restart empties the tables of every program, and so does its reload when its file begins with "flush ruleset"; '
  if [[ -n "${why}" ]]; then
    printf 'do not count on this firewall to come back, because %s: run %s\n' "${why}" "${step}"
    return 1
  fi
  printf '%s is set up to load its installed ruleset again: it follows that service and is active, and nft accepts %s. Docker loads its rules only when it is restarted\n' \
    "${unit}" "$(remote_alpha_host_firewall_ruleset_path)"
}

# A rollback is pending while its transient timer waits to fire. An elapsed
# or missing timer is not pending.
remote_alpha_host_firewall_rollback_pending() {
  [[ "$(systemctl show -p SubState --value "${remote_alpha_host_firewall_rollback_unit}.timer" 2>/dev/null)" == "waiting" ]]
}

# --apply writes this marker before it arms the timer; --confirm, rollback.sh
# (the timer, or a failed apply undoing itself) and --rollback remove it.
remote_alpha_host_firewall_unconfirmed_marker() {
  printf '%s/unconfirmed\n' "${REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR}"
}

# An apply that was neither confirmed nor rolled back and whose timer is
# gone: a reboot inside the confirm window. The sshd drop-in may then be the
# unconfirmed one.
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
  printf 'nftables.service: %s\n' "$(remote_alpha_host_firewall_nftables_service_effect)"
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
    printf 'unit %s: installed, %s, %s\n' "${remote_alpha_host_firewall_unit}" "$(systemctl is-enabled "${remote_alpha_host_firewall_unit}" 2>/dev/null || true)" \
      "$(remote_alpha_host_firewall_unit_property ActiveState)"
  else
    printf 'unit %s: not installed\n' "${remote_alpha_host_firewall_unit}"
  fi
  if remote_alpha_host_firewall_rollback_pending; then
    printf 'rollback timer: PENDING (an earlier --apply awaits --confirm)\n'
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

remote_alpha_host_firewall_sshd_reload() {
  if systemctl is-active --quiet "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_SERVICE}" 2>/dev/null; then
    systemctl reload "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_SERVICE}"
  fi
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

  if ! remote_alpha_host_firewall_objects_check "${candidate}"; then
    failed=1
  fi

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
    printf 'no earlier apply awaiting confirm: FAIL (run --confirm or --rollback first)\n'
    failed=1
  elif remote_alpha_host_firewall_unconfirmed_leftover; then
    printf 'no earlier apply awaiting confirm: FAIL (an earlier --apply was never confirmed and its rollback timer is gone, a reboot inside the confirm window?; its sshd drop-in may still be installed. Run --rollback first, then --apply again)\n'
    failed=1
  else
    printf 'no earlier apply awaiting confirm: pass\n'
  fi
  return "${failed}"
}

remote_alpha_host_firewall_plan() {
  local work candidate status=0
  remote_alpha_host_firewall_require_root || return 1
  remote_alpha_host_firewall_require_commands nft ip ss systemctl python3 sha256sum sshd unshare || return 1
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
# paths are resolved now, so the transient timer unit does not depend on
# its PATH.
remote_alpha_host_firewall_write_rollback_script() {
  local run_dir=$1
  local nft_path systemctl_path cp_path rm_path drop_in service
  nft_path=$(command -v nft)
  systemctl_path=$(command -v systemctl)
  cp_path=$(command -v cp)
  rm_path=$(command -v rm)
  drop_in="${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}"
  service="${REMOTE_ALPHA_HOST_FIREWALL_SSHD_SERVICE}"
  {
    printf '#!/bin/sh\n'
    printf '# Restores the state from before es-host-firewall --apply, unless that was\n'
    printf '# confirmed or undone already. Run it only with the lock turn.lock.\n'
    printf "[ -e '%s' ] || exit 0\n" "$(remote_alpha_host_firewall_unconfirmed_marker)"
    printf '# A copy of the old rules refuses what they refuse while the tables are made anew.\n'
    printf "'%s' -f '%s'\n" "${nft_path}" "${run_dir}/rollback-copy.nft"
    printf "'%s' -f '%s'\n" "${nft_path}" "${run_dir}/rollback.nft"
    printf "'%s' -f '%s'\n" "${nft_path}" "${run_dir}/rollback-copy-off.nft"
    if [[ -f "${run_dir}/sshd-previous.conf" ]]; then
      printf "'%s' -p '%s' '%s'\n" "${cp_path}" "${run_dir}/sshd-previous.conf" "${drop_in}"
    else
      printf "'%s' -f '%s'\n" "${rm_path}" "${drop_in}"
    fi
    printf "if '%s' is-active --quiet '%s'; then '%s' reload '%s'; fi\n" "${systemctl_path}" "${service}" "${systemctl_path}" "${service}"
    printf "'%s' -f '%s'\n" "${rm_path}" "$(remote_alpha_host_firewall_unconfirmed_marker)"
  } >"${run_dir}/rollback.sh"
  chmod 0700 "${run_dir}/rollback.sh"
}

# Waits for the one that now ends or undoes an --apply, and holds the lock until
# this program ends. Whoever comes second finds the marker gone.
remote_alpha_host_firewall_take_turn() {
  exec 9<"${REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR}/turn.lock" && flock -w 60 9
}

# Undoes an --apply that fails, unless the undo step of its timer did it.
remote_alpha_host_firewall_undo_apply() {
  systemctl stop "${remote_alpha_host_firewall_rollback_unit}.timer" >/dev/null 2>&1 || true
  remote_alpha_host_firewall_take_turn || true
  /bin/sh "${REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR}/rollback.sh" || true
}

remote_alpha_host_firewall_apply() {
  local run_dir candidate rollback applied peers at work sshd_candidate
  remote_alpha_host_firewall_require_root || return 1
  remote_alpha_host_firewall_require_commands nft ip ss systemctl systemd-run python3 sha256sum install sshd sync unshare flock || return 1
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
  rm -f "${candidate}" "${sshd_candidate}" "${rollback}" "${run_dir}/rollback-copy.nft" "${run_dir}/rollback-copy-off.nft" \
    "${applied}" "${peers}" "${run_dir}/rollback.sh" "${run_dir}/sshd-previous.conf" "$(remote_alpha_host_firewall_unconfirmed_marker)"
  mv "${work}/candidate.nft" "${candidate}"
  mv "${work}/candidate-sshd.conf" "${sshd_candidate}"
  rm -rf "${work}"

  # The rollback file restores exactly what is loaded now: the current tables
  # if they exist, otherwise no tables. It makes them anew, and its lists are
  # empty for a moment, so a copy of them stands beside it until it is done.
  {
    remote_alpha_host_firewall_removal "${remote_alpha_host_firewall_table}"
    remote_alpha_host_firewall_live_listing
  } >"${rollback}"
  {
    remote_alpha_host_firewall_removal "${remote_alpha_host_firewall_copy_table}"
    remote_alpha_host_firewall_live_listing | sed "s/^\\(table [a-z]* \\)${remote_alpha_host_firewall_table} {\$/\\1${remote_alpha_host_firewall_copy_table} {/"
  } >"${run_dir}/rollback-copy.nft"
  remote_alpha_host_firewall_removal "${remote_alpha_host_firewall_copy_table}" >"${run_dir}/rollback-copy-off.nft"
  chmod 0600 "${rollback}" "${run_dir}/rollback-copy.nft" "${run_dir}/rollback-copy-off.nft" "${candidate}" "${sshd_candidate}"
  if ! nft -c -f "${rollback}" >/dev/null 2>&1 || ! nft -c -f "${run_dir}/rollback-copy.nft" >/dev/null 2>&1; then
    remote_alpha_host_firewall_die "the rollback file for the current rules does not load; nothing was changed"
    return 1
  fi
  if [[ -f "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}" ]]; then
    cp -p "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}" "${run_dir}/sshd-previous.conf"
  fi
  remote_alpha_host_firewall_write_rollback_script "${run_dir}"

  remote_alpha_host_firewall_ssh_connections | remote_alpha_host_firewall_py ssh-peer-list >"${peers}"

  # The marker outlives a reboot that also ends the timer (see
  # remote_alpha_host_firewall_unconfirmed_leftover). Without it or the lock the
  # undo step would do nothing.
  if ! { : >"${run_dir}/turn.lock" && date -u +%Y-%m-%dT%H:%M:%SZ >"$(remote_alpha_host_firewall_unconfirmed_marker)"; }; then
    remote_alpha_host_firewall_die "could not write under ${run_dir}; nothing was changed"
    return 1
  fi
  # Arm the rollback before loading, so a lockout can never outlive the timer.
  systemctl reset-failed "${remote_alpha_host_firewall_rollback_unit}.service" "${remote_alpha_host_firewall_rollback_unit}.timer" >/dev/null 2>&1 || true
  if ! systemd-run --quiet --collect --unit="${remote_alpha_host_firewall_rollback_unit}" \
    --description="Roll back an unconfirmed es-host-firewall apply" \
    --on-active="${REMOTE_ALPHA_HOST_FIREWALL_ROLLBACK_SECONDS}s" \
    --timer-property=AccuracySec=1s \
    "$(command -v flock)" "${run_dir}/turn.lock" /bin/sh "${run_dir}/rollback.sh"; then
    rm -f "$(remote_alpha_host_firewall_unconfirmed_marker)"
    remote_alpha_host_firewall_die "could not arm the rollback timer; nothing was changed"
    return 1
  fi
  if ! remote_alpha_host_firewall_rollback_pending; then
    rm -f "$(remote_alpha_host_firewall_unconfirmed_marker)"
    remote_alpha_host_firewall_die "the rollback timer is not active after arming it; nothing was changed"
    return 1
  fi

  if ! nft -f "${candidate}"; then
    systemctl stop "${remote_alpha_host_firewall_rollback_unit}.timer" >/dev/null 2>&1 || true
    rm -f "$(remote_alpha_host_firewall_unconfirmed_marker)"
    remote_alpha_host_firewall_die "nft refused the ruleset; the transaction changed nothing"
    return 1
  fi
  # The timer can run out between two looks at the tables.
  if ! remote_alpha_host_firewall_live_listing >"${applied}"; then
    remote_alpha_host_firewall_undo_apply
    remote_alpha_host_firewall_die "the loaded tables went away before --apply ended, as when the rollback timer runs out; restored the state from before --apply. Run --apply again"
    return 1
  fi

  # The sshd drop-in: install, check what sshd would now do, then reload.
  # Existing SSH sessions are not affected by a reload.
  if ! remote_alpha_host_firewall_install_file "${sshd_candidate}" "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}"; then
    remote_alpha_host_firewall_undo_apply
    remote_alpha_host_firewall_die "could not install the sshd drop-in; restored the state from before --apply"
    return 1
  fi
  printf 'sshd with the drop-in installed:\n'
  if ! remote_alpha_host_firewall_sshd_check "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_CONFIG}" >"${run_dir}/sshd-check.out"; then
    sed 's/^/  /' "${run_dir}/sshd-check.out"
    remote_alpha_host_firewall_undo_apply
    remote_alpha_host_firewall_die "sshd does not do what the drop-in says; restored the state from before --apply"
    return 1
  fi
  sed 's/^/  /' "${run_dir}/sshd-check.out"
  rm -f "${run_dir}/sshd-check.out"
  if ! remote_alpha_host_firewall_sshd_reload; then
    remote_alpha_host_firewall_undo_apply
    remote_alpha_host_firewall_die "sshd did not reload; restored the state from before --apply"
    return 1
  fi
  if ! remote_alpha_host_firewall_rollback_pending; then
    # The undo step came before the last changes: undo those, too.
    remote_alpha_host_firewall_take_turn || true
    date -u +%Y-%m-%dT%H:%M:%SZ >"$(remote_alpha_host_firewall_unconfirmed_marker)"
    remote_alpha_host_firewall_undo_apply
    remote_alpha_host_firewall_die "the rollback timer ran out before --apply ended; restored the state from before --apply. Run --apply again"
    return 1
  fi
  at=$(date -u -d "+${REMOTE_ALPHA_HOST_FIREWALL_ROLLBACK_SECONDS} seconds" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo "in ${REMOTE_ALPHA_HOST_FIREWALL_ROLLBACK_SECONDS} s")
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
  remote_alpha_host_firewall_require_commands nft ss systemctl python3 install sshd sync flock || return 1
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
  if [[ ! -f "${candidate}" || ! -f "${rollback}" || ! -f "${applied}" || ! -f "${peers}" \
    || ! -f "${sshd_candidate}" || ! -f "${run_dir}/rollback.sh" || ! -f "${run_dir}/turn.lock" ]]; then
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

  # Stop the timer first, so it cannot fire half way through the install. Its
  # undo step may have started just before: then wait for it, and nothing is left
  # to confirm. From here on a failure restores the previous rules itself.
  systemctl stop "${remote_alpha_host_firewall_rollback_unit}.timer" >/dev/null 2>&1 || true
  if remote_alpha_host_firewall_rollback_pending; then
    rm -rf "${work}"
    remote_alpha_host_firewall_die "could not stop the rollback timer; it will restore the previous rules. Nothing was installed"
    return 1
  fi
  if ! remote_alpha_host_firewall_take_turn; then
    rm -rf "${work}"
    remote_alpha_host_firewall_die "the undo step of --apply or another run of this script has not ended after 60 seconds (see systemctl status ${remote_alpha_host_firewall_rollback_unit}.service); nothing was installed"
    return 1
  fi
  if [[ ! -f "$(remote_alpha_host_firewall_unconfirmed_marker)" ]]; then
    rm -rf "${work}"
    remote_alpha_host_firewall_die "the rollback timer has just undone --apply, or another run of this script has ended it; nothing was installed. Run --status"
    return 1
  fi
  if ! remote_alpha_host_firewall_live_listing | cmp -s - "${applied}"; then
    /bin/sh "${run_dir}/rollback.sh" || true
    rm -rf "${work}"
    remote_alpha_host_firewall_die "the loaded tables changed since --apply; restored the state from before --apply. Nothing was installed"
    return 1
  fi
  if ! cmp -s "${sshd_candidate}" "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}" \
    || ! remote_alpha_host_firewall_sshd_check "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_CONFIG}" >"${work}/sshd-check.out"; then
    sed 's/^/  /' "${work}/sshd-check.out" 2>/dev/null || true
    /bin/sh "${run_dir}/rollback.sh" || true
    rm -rf "${work}"
    remote_alpha_host_firewall_die "the sshd drop-in changed since --apply or sshd no longer does what it says; restored the state from before --apply. Nothing was installed"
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
    printf 'install failed; restoring the previous files and the state from before --apply\n' >&2
    if [[ -f "${backup_dir}/ruleset" ]]; then cp -p "${backup_dir}/ruleset" "${ruleset_path}"; else rm -f "${ruleset_path}"; fi
    if [[ -f "${backup_dir}/listing" ]]; then cp -p "${backup_dir}/listing" "${listing_path}"; else rm -f "${listing_path}"; fi
    if [[ -f "${backup_dir}/unit" ]]; then
      cp -p "${backup_dir}/unit" "${REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH}"
    else
      systemctl disable --quiet "${remote_alpha_host_firewall_unit}" >/dev/null 2>&1 || true
      rm -f "${REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH}"
    fi
    systemctl daemon-reload >/dev/null 2>&1 || true
    /bin/sh "${run_dir}/rollback.sh" || printf 'error: could not restore the state from before --apply\n' >&2
    rm -rf "${work}"
    return 1
  fi

  rm -f "${candidate}" "${sshd_candidate}" "${rollback}" "${run_dir}/rollback-copy.nft" "${run_dir}/rollback-copy-off.nft" \
    "${applied}" "${peers}" "${run_dir}/rollback.sh" "${run_dir}/sshd-previous.conf" "$(remote_alpha_host_firewall_unconfirmed_marker)"
  rm -rf "${work}"
  printf 'Installed %s and %s (enabled); the sshd drop-in %s stays. Rollback timer cancelled.\n' \
    "${ruleset_path}" "${REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH}" "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}"
  printf 'RESULT: confirmed\n'
}

remote_alpha_host_firewall_status() {
  local ruleset_path listing_path status=0 work state family missing=""
  remote_alpha_host_firewall_require_root || return 1
  remote_alpha_host_firewall_require_commands nft ip systemctl python3 sshd unshare || return 1
  ruleset_path=$(remote_alpha_host_firewall_ruleset_path)
  listing_path=$(remote_alpha_host_firewall_listing_path)
  printf 'Remote Alpha host firewall: status (read-only)\n'
  printf 'settings file: %s\n' "${remote_alpha_host_firewall_settings_file_state}"
  if remote_alpha_host_firewall_rollback_pending; then
    printf 'rollback timer: PENDING (an apply awaits --confirm)\n'
    status=3
  elif remote_alpha_host_firewall_unconfirmed_leftover; then
    printf 'unconfirmed apply: an --apply of %s was never confirmed or rolled back and its rollback timer is gone (a reboot inside the confirm window?). Its sshd drop-in may still be installed; run --rollback, then --apply again\n' \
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
    printf 'loaded tables: MISSING (%s not loaded); the firewall is not in force; run %s\n' "${missing}" "$(remote_alpha_host_firewall_start_step)"
    [[ "${status}" -eq 0 ]] && status=1
  fi
  if [[ ! -f "${ruleset_path}" || ! -f "${listing_path}" ]]; then
    printf 'installed ruleset: none\n'
    [[ "${status}" -eq 0 ]] && status=1
  elif [[ ! -s "${ruleset_path}" || ! -s "${listing_path}" ]]; then
    printf 'installed ruleset: EMPTY (%s or %s has no content, for example after a crash during an install); run %s\n' \
      "${ruleset_path}" "${listing_path}" "$(remote_alpha_host_firewall_install_step)"
    [[ "${status}" -eq 0 ]] && status=1
  else
    printf 'installed ruleset: %s (sha256 %s)\n' "${ruleset_path}" "$(sha256sum "${ruleset_path}" | awk '{print $1}')"
    if remote_alpha_host_firewall_loads_alone "${ruleset_path}"; then
      printf 'nft accepts the installed ruleset: pass\n'
    else
      printf 'nft accepts the installed ruleset: FAIL (a start of the unit now would not load it); run %s\n' "$(remote_alpha_host_firewall_install_step)"
      [[ "${status}" -eq 0 ]] && status=1
    fi
    if [[ -z "${missing}" ]]; then
      if remote_alpha_host_firewall_live_listing | cmp -s - "${listing_path}"; then
        printf 'loaded tables: as the last --confirm left them\n'
      else
        printf 'loaded tables: DIFFER from what the last --confirm left (edited, replaced, or an --apply waits)\n'
        [[ "${status}" -eq 0 ]] && status=1
      fi
    fi
    if ! remote_alpha_host_firewall_objects_check "${ruleset_path}"; then
      [[ "${status}" -eq 0 ]] && status=1
    fi
    work=$(mktemp -d)
    if remote_alpha_host_firewall_py render >"${work}/rendered.nft" 2>/dev/null && cmp -s "${work}/rendered.nft" "${ruleset_path}"; then
      printf 'current settings: render the installed ruleset\n'
    else
      printf 'current settings: do not render the installed ruleset (settings or host resolvers changed, this script is newer than the last --confirm, or the file was edited; --plan shows the new one)\n'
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
  # A unit that is enabled only until the next boot has another word here, and so
  # has one that nothing starts.
  state=$(systemctl is-enabled "${remote_alpha_host_firewall_unit}" 2>/dev/null || true)
  if [[ "${state}" == "enabled" ]]; then
    state=$(remote_alpha_host_firewall_unit_property ActiveState)
    if [[ "${state}" == "active" ]]; then
      printf 'unit %s: enabled, active\n' "${remote_alpha_host_firewall_unit}"
    else
      printf 'unit %s: enabled, but NOT active (%s); run %s\n' "${remote_alpha_host_firewall_unit}" "${state}" "$(remote_alpha_host_firewall_start_step)"
      [[ "${status}" -eq 0 ]] && status=1
    fi
  else
    printf 'unit %s: NOT enabled for every boot (systemd calls it "%s"); run %s\n' "${remote_alpha_host_firewall_unit}" "${state:-not-found}" "$(remote_alpha_host_firewall_install_step)"
    [[ "${status}" -eq 0 ]] && status=1
  fi
  if state=$(remote_alpha_host_firewall_nftables_service_effect); then
    printf 'nftables.service: %s\n' "${state}"
  else
    printf 'nftables.service: WARNING: %s\n' "${state}"
    [[ "${status}" -eq 0 ]] && status=1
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
    0) printf 'RESULT: installed, and the loaded tables are unchanged\n' ;;
    3) printf 'RESULT: apply awaiting confirm\n' ;;
    *) printf 'RESULT: not installed, changed, or a host check failed\n' ;;
  esac
  return "${status}"
}

remote_alpha_host_firewall_rollback() {
  local ruleset_path listing_path work
  remote_alpha_host_firewall_require_root || return 1
  remote_alpha_host_firewall_require_commands nft systemctl flock || return 1
  ruleset_path=$(remote_alpha_host_firewall_ruleset_path)
  listing_path=$(remote_alpha_host_firewall_listing_path)
  printf 'Remote Alpha host firewall: rollback (remove)\n'
  systemctl stop "${remote_alpha_host_firewall_rollback_unit}.timer" >/dev/null 2>&1 || true
  if [[ -f "${REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR}/turn.lock" ]] && ! remote_alpha_host_firewall_take_turn; then
    remote_alpha_host_firewall_die "the undo step of --apply or another run of this script has not ended after 60 seconds (see systemctl status ${remote_alpha_host_firewall_rollback_unit}.service); nothing was removed"
    return 1
  fi
  if [[ -f "${REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH}" ]]; then
    systemctl disable --quiet "${remote_alpha_host_firewall_unit}" >/dev/null 2>&1 || true
    rm -f "${REMOTE_ALPHA_HOST_FIREWALL_UNIT_PATH}"
    systemctl daemon-reload
    systemctl reset-failed "${remote_alpha_host_firewall_unit}" >/dev/null 2>&1 || true
  fi
  work=$(mktemp -d)
  {
    remote_alpha_host_firewall_removal "${remote_alpha_host_firewall_table}"
    remote_alpha_host_firewall_removal "${remote_alpha_host_firewall_copy_table}"
  } >"${work}/remove.nft"
  if ! nft -f "${work}/remove.nft"; then
    rm -rf "${work}"
    remote_alpha_host_firewall_die "nft could not remove the tables"
    return 1
  fi
  rm -rf "${work}"
  if [[ -f "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}" ]]; then
    if [[ "$(head -n 1 "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}")" == "${remote_alpha_host_firewall_sshd_managed_marker}" ]]; then
      rm -f "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}"
      remote_alpha_host_firewall_sshd_reload || printf 'warning: sshd did not reload; it reads the configuration again at its next start\n' >&2
    else
      printf 'warning: %s is not managed by this script; left in place\n' "${REMOTE_ALPHA_HOST_FIREWALL_SSHD_DROP_IN}" >&2
    fi
  fi
  rm -f "${ruleset_path}" "${listing_path}"
  rmdir "${REMOTE_ALPHA_HOST_FIREWALL_STATE_DIR}" 2>/dev/null || true
  rm -rf "${REMOTE_ALPHA_HOST_FIREWALL_RUN_DIR}"
  if [[ -n "$(remote_alpha_host_firewall_live_listing)" ]]; then
    remote_alpha_host_firewall_die "the tables are still loaded after removal"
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
