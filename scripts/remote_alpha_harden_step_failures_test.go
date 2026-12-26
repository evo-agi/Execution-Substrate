package scripts_test

import (
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The AGS, ARS and EGS hardening and the ES config/TLS preparation ("es"
// below) call their steps as "step || return 1". Bash then ignores a failing
// command inside the step, unless the command has its own "|| return 1". These
// tests run each whole tool, let one command after the other fail, and compare
// what the tool did with the list below.

// hardeningToolSteps holds, in order, every command in the functions named in
// hardeningToolFunctions, and what main does with systemd. ARS's state changes
// hands once more while ARS is stopped. After the restart the tool only reads,
// for which systemd loads its unit files again. DIR is the folder of the test's
// host.
var hardeningToolSteps = map[string][]string{
	"ags": {
		"verify_runtime_paths: read runtime.json binary_path",
		"verify_runtime_paths: read runtime.json config_path",
		"verify_runtime_paths: read runtime.json tls.cert_file",
		"verify_runtime_paths: read runtime.json tls.key_file",
		"verify_runtime_paths: read runtime.json tls.client_ca_file",
		"verify_runtime_paths: read runtime.json artifact_registry.client_cert_file",
		"verify_runtime_paths: read runtime.json artifact_registry.client_key_file",
		"verify_runtime_paths: read runtime.json artifact_registry.root_ca_file",
		"verify_runtime_paths: read health-env.json ca_cert",
		"verify_runtime_paths: read health-env.json operator_cert",
		"verify_runtime_paths: read health-env.json operator_key",
		"apply_permissions: read config_path",
		"apply_permissions: read tls.cert_file",
		"apply_permissions: read tls.key_file",
		"apply_permissions: read tls.client_ca_file",
		"apply_permissions: read artifact_registry.client_cert_file",
		"apply_permissions: read artifact_registry.client_key_file",
		"apply_permissions: read artifact_registry.root_ca_file",
		"apply_permissions: dirname DIR/tls/ags-server-cert.pem",
		"apply_permissions: chown root:ags DIR/ags.json",
		"apply_permissions: chmod 0640 DIR/ags.json",
		"apply_permissions: chown root:ags DIR/tls",
		"apply_permissions: chmod 0710 DIR/tls",
		"apply_permissions: chown root:ags DIR/tls/ags-server-cert.pem",
		"apply_permissions: chmod 0640 DIR/tls/ags-server-cert.pem",
		"apply_permissions: chown root:ags DIR/tls/ags-server-key.pem",
		"apply_permissions: chmod 0640 DIR/tls/ags-server-key.pem",
		"apply_permissions: chown root:ags DIR/tls/runtime-ca.pem",
		"apply_permissions: chmod 0640 DIR/tls/runtime-ca.pem",
		"apply_permissions: chown root:ags DIR/tls/ags-client-cert.pem",
		"apply_permissions: chmod 0640 DIR/tls/ags-client-cert.pem",
		"apply_permissions: chown root:ags DIR/tls/ags-client-key.pem",
		"apply_permissions: chmod 0640 DIR/tls/ags-client-key.pem",
		"apply_permissions: chown root:ags DIR/tls/ars-ca.pem",
		"apply_permissions: chmod 0640 DIR/tls/ars-ca.pem",
		"dropin_content: cat",
		"write_dropin: install -d -m 0755 DIR/ags.service.d",
		"write_dropin: write DIR/ags.service.d/10-account.conf",
		"write_dropin: chmod 0644 DIR/ags.service.d/10-account.conf",
		"main: systemctl daemon-reload",
		"main: systemctl enable ags.service",
		"main: systemctl restart ags.service",
		"main: systemctl daemon-reload again",
		"dropin_content: cat",
	},
	"ars": {
		"verify_runtime_paths: read source-runtime.json binary_path",
		"verify_runtime_paths: read source-runtime.json config_path",
		"verify_runtime_paths: read source-runtime.json tls.cert_file",
		"verify_runtime_paths: read source-runtime.json tls.key_file",
		"verify_runtime_paths: read source-runtime.json tls.client_ca_file",
		"verify_runtime_paths: read source-runtime.json storage.root_dir",
		"verify_runtime_paths: read source-runtime.json storage.index_file",
		"verify_runtime_paths: read ags-runtime.json config_path",
		"verify_runtime_paths: read health-env.json ca_cert",
		"verify_runtime_paths: read health-env.json operator_cert",
		"verify_runtime_paths: read health-env.json operator_key",
		"prepare_tls_material: read tls.cert_file",
		"prepare_tls_material: read tls.key_file",
		"prepare_tls_material: read tls.client_ca_file",
		"prepare_tls_material: mkdir -p -- DIR/ars-tls",
		"prepare_tls_material: chown root:ars DIR/ars-tls",
		"prepare_tls_material: chmod 0710 DIR/ars-tls",
		"prepare_tls_material: write DIR/ars-tls/ars-server-cert.pem",
		"prepare_tls_material: write DIR/ars-tls/ars-server-key.pem",
		"prepare_tls_material: write DIR/ars-tls/runtime-ca.pem",
		"rewrite_config: python3 ars.json",
		"rewrite_config: write DIR/ars.json",
		"apply_state_permissions: read storage.state_root_dir",
		"apply_state_permissions: read storage.root_dir",
		"apply_state_permissions: read storage.index_file",
		"apply_state_permissions: id -u ars",
		"apply_state_permissions: getent group ars",
		"apply_state_permissions: python3 state",
		"dropin_content: cat",
		"write_dropin: install -d -m 0755 DIR/ars.service.d",
		"write_dropin: write DIR/ars.service.d/10-account.conf",
		"write_dropin: chmod 0644 DIR/ars.service.d/10-account.conf",
		"main: systemctl daemon-reload",
		"main: systemctl enable ars.service",
		"main: systemctl stop --job-mode=ignore-dependencies ars.service",
		"apply_state_permissions: read storage.state_root_dir again",
		"apply_state_permissions: read storage.root_dir again",
		"apply_state_permissions: read storage.index_file again",
		"apply_state_permissions: id -u ars again",
		"apply_state_permissions: getent group ars again",
		"apply_state_permissions: python3 state again",
		"main: systemctl reset-failed ars.service",
		"main: systemctl restart ars.service",
		"main: systemctl daemon-reload again",
		"dropin_content: cat",
	},
	"egs": {
		"verify_runtime_paths: read source-runtime.json binary_path",
		"verify_runtime_paths: read source-runtime.json config_path",
		"verify_runtime_paths: read source-runtime.json tls.cert_file",
		"verify_runtime_paths: read source-runtime.json tls.key_file",
		"verify_runtime_paths: read source-runtime.json tls.client_ca_file",
		"verify_runtime_paths: read ags-runtime.json config_path",
		"verify_runtime_paths: read es-runtime.json config_path",
		"verify_runtime_paths: read health-env.json ca_cert",
		"verify_runtime_paths: read health-env.json operator_cert",
		"verify_runtime_paths: read health-env.json operator_key",
		"ensure_user: mktemp",
		"prepare_tls_material: read tls.cert_file",
		"prepare_tls_material: read tls.key_file",
		"prepare_tls_material: read tls.client_ca_file",
		"prepare_tls_material: mkdir -p -- DIR/egs-tls",
		"prepare_tls_material: chown root:egs DIR/egs-tls",
		"prepare_tls_material: chmod 0710 DIR/egs-tls",
		"prepare_tls_material: write DIR/egs-tls/egs-server-cert.pem",
		"prepare_tls_material: write DIR/egs-tls/egs-server-key.pem",
		"prepare_tls_material: write DIR/egs-tls/runtime-ca.pem",
		"rewrite_config: python3 egs.json",
		"rewrite_config: write DIR/egs.json",
		"dropin_content: cat",
		"write_dropin: install -d -m 0755 DIR/egs.service.d",
		"write_dropin: write DIR/egs.service.d/10-account.conf",
		"write_dropin: chmod 0644 DIR/egs.service.d/10-account.conf",
		"main: systemctl daemon-reload",
		"main: systemctl enable egs.service",
		"main: systemctl restart egs.service",
		"main: systemctl daemon-reload again",
		"dropin_content: cat",
	},
	"es": {
		"verify_runtime_paths: read source-runtime.json binary_path",
		"verify_runtime_paths: read source-runtime.json config_path",
		"verify_runtime_paths: read source-runtime.json tls.cert_file",
		"verify_runtime_paths: read source-runtime.json tls.key_file",
		"verify_runtime_paths: read source-runtime.json tls.client_ca_file",
		"verify_runtime_paths: read source-runtime.json artifact_registry.client_cert_file",
		"verify_runtime_paths: read source-runtime.json artifact_registry.client_key_file",
		"verify_runtime_paths: read source-runtime.json artifact_registry.root_ca_file",
		"verify_runtime_paths: read source-runtime.json execution_governance.client_cert_file",
		"verify_runtime_paths: read source-runtime.json execution_governance.client_key_file",
		"verify_runtime_paths: read source-runtime.json execution_governance.root_ca_file",
		"verify_runtime_paths: read health-env.json ca_cert",
		"verify_runtime_paths: read health-env.json operator_cert",
		"verify_runtime_paths: read health-env.json operator_key",
		"create_backup_snapshot: read the time",
		"create_backup_snapshot: python3 backup-root",
		"create_backup_snapshot: copy es.json",
		"create_backup_snapshot: python3 backup.json",
		"create_backup_snapshot: sync",
		"ensure_user: mktemp",
		"prepare_tls_material: read tls.cert_file",
		"prepare_tls_material: read tls.key_file",
		"prepare_tls_material: read tls.client_ca_file",
		"prepare_tls_material: read artifact_registry.client_cert_file",
		"prepare_tls_material: read artifact_registry.client_key_file",
		"prepare_tls_material: read artifact_registry.root_ca_file",
		"prepare_tls_material: read execution_governance.client_cert_file",
		"prepare_tls_material: read execution_governance.client_key_file",
		"prepare_tls_material: read execution_governance.root_ca_file",
		"prepare_tls_material: mkdir -p -- DIR/es-tls",
		"prepare_tls_material: chown root:es DIR/es-tls",
		"prepare_tls_material: chmod 0710 DIR/es-tls",
		"prepare_tls_material: write DIR/es-tls/es-server-cert.pem",
		"prepare_tls_material: write DIR/es-tls/es-server-key.pem",
		"prepare_tls_material: write DIR/es-tls/server-client-ca.pem",
		"prepare_tls_material: write DIR/es-tls/artifact-registry-client-cert.pem",
		"prepare_tls_material: write DIR/es-tls/artifact-registry-client-key.pem",
		"prepare_tls_material: write DIR/es-tls/artifact-registry-root-ca.pem",
		"prepare_tls_material: write DIR/es-tls/execution-governance-client-cert.pem",
		"prepare_tls_material: write DIR/es-tls/execution-governance-client-key.pem",
		"prepare_tls_material: write DIR/es-tls/execution-governance-root-ca.pem",
		"rewrite_config: python3 es.json",
		"rewrite_config: write DIR/es.json",
		"main: systemctl restart es.service",
	},
}

// hardeningToolFunctions are the functions whose commands the tests watch.
// main is watched for systemctl only.
var hardeningToolFunctions = map[string][]string{
	"ags": {"verify_runtime_paths", "apply_permissions", "dropin_content", "write_dropin"},
	"ars": {"verify_runtime_paths", "prepare_tls_material", "rewrite_config", "apply_state_permissions", "dropin_content", "write_dropin"},
	"egs": {"verify_runtime_paths", "ensure_user", "prepare_tls_material", "rewrite_config", "dropin_content", "write_dropin"},
	"es":  {"verify_runtime_paths", "create_backup_snapshot", "ensure_user", "prepare_tls_material", "rewrite_config"},
}

// hardeningToolStandIns are shell functions, so that they see which function
// of the tool calls them, and so that the commands the tool starts keep the
// real ones. A step that is to fail says so and returns 1. mkdir and install do
// their work first, and cat a part of it: the commands after them could still
// succeed.
//
// systemctl answers from the unit files that it has loaded, and the service's
// process keeps what it got at the restart. HARDENING_TEST_UNIT_CHANGE is a sed
// program for what systemd shows of the service, or of HARDENING_TEST_UNIT.
// A question that matches the pattern HARDENING_TEST_UNIT_UNREADABLE fails.
const hardeningToolStandIns = `
hardening_test_python="$(type -P python3)"
hardening_test_step() {
  local caller="${1#remote_alpha_*_hardening_}"
  caller="${caller#remote_alpha_es_config_tls_prep_}"
  shift
  case " ${HARDENING_TEST_FUNCTIONS} " in
    *" ${caller} "*) ;;
    *) return 0 ;;
  esac
  local step="${caller}: $*${hardening_test_stopped:+ again}"
  printf '%s\n' "${step}" >>"${HARDENING_TEST_STEPS}"
  if [[ "${step}" == "${HARDENING_TEST_FAIL:-}" ]]; then
    echo "refused by the test: $*" >&2
    return 1
  fi
}
python3() {
  local caller="${FUNCNAME[1]}" step="python3 ${3:-}"
  step="python3 ${step##*/}"
  case "${caller}" in
    *_json_field) caller="${FUNCNAME[2]}"; step="read $4" ;;
    *_backup_timestamp) caller="${FUNCNAME[2]}"; step="read the time" ;;
    *_render_rewritten_config) caller="${FUNCNAME[2]}" ;;
    remote_alpha_write_service_file) caller="${FUNCNAME[2]}"; step="write $3" ;;
  esac
  # This one reads the settings of more than one service.
  if [[ "${caller}" == *_verify_runtime_paths ]]; then
    step="read ${3##*/} $4"
  fi
  # ensure_user takes a failed read for an account that is not narrow enough.
  if [[ "${caller}" != *_ensure_user ]]; then
    hardening_test_step "${caller}" "${step}" || return 1
  fi
  # The largest file, in KiB, that the program for the summary can write. Bash
  # 3.2 has made the file for its here document by now.
  if [[ -n "${HARDENING_TEST_SUMMARY_LIMIT:-}" && "${caller}" == *_write_summary ]]; then
    (ulimit -f "${HARDENING_TEST_SUMMARY_LIMIT}" && "${hardening_test_python}" -S "$@")
    return
  fi
  # Bash 3.2 ends the tool at once when a program that "command" runs fails.
  # The programs of the tools use nothing of the module site, and a run starts
  # about a hundred of them: without site, each starts in two thirds of the time.
  "${hardening_test_python}" -S "$@"
}
chown() {
  hardening_test_step "${FUNCNAME[1]}" chown "$@" || return 1
  command python3 -I "${HARDENING_TEST_OWNERS}.py" "${HARDENING_TEST_OWNERS}" chown "$@"
}
chmod() {
  [[ "$2" != "${REMOTE_ALPHA_SUMMARY_PATH}" ]] || eval "${HARDENING_TEST_AT_SUMMARY:-}"
  hardening_test_step "${FUNCNAME[1]}" chmod "$@" || return 1
  command chmod "$@"
}
mkdir() {
  command mkdir "$@" || return 1
  hardening_test_step "${FUNCNAME[1]}" mkdir "$@"
}
install() {
  command install "$@" || return 1
  hardening_test_step "${FUNCNAME[1]}" install "$@"
}
cat() {
  if [[ "${1:-}" == /proc/* ]]; then
    command cat "${@/#\/proc/${HARDENING_TEST_PROC}}"
    return
  fi
  if ! hardening_test_step "${FUNCNAME[1]}" cat "$@"; then
    command head -n 2
    return 1
  fi
  command cat "$@"
}
dirname() {
  hardening_test_step "${FUNCNAME[1]}" dirname "$@" || return 1
  command dirname "$@"
}
mktemp() {
  hardening_test_step "${FUNCNAME[1]}" mktemp "$@" || return 1
  command mktemp "$@"
}
id() {
  # ensure_user asks id whether the account exists, so "no" is an answer there.
  if [[ "${FUNCNAME[1]}" == *_apply_state_permissions ]]; then
    hardening_test_step "${FUNCNAME[1]}" id "$@" || return 1
  fi
  if [[ "$*" == "-nG ds" && -n "${HARDENING_TEST_DS_GROUPS:-}" ]]; then
    printf '%s\n' "${HARDENING_TEST_DS_GROUPS}"
    return
  fi
  command id "$@"
}
getent() {
  if [[ "${FUNCNAME[1]}" == *_apply_state_permissions ]]; then
    hardening_test_step "${FUNCNAME[1]}" getent "$@" || return 1
  fi
  command getent "$@"
}
ls() {
  command ls "${@/#\/proc/${HARDENING_TEST_PROC}}"
}
readlink() {
  command readlink "${@/#\/proc/${HARDENING_TEST_PROC}}"
}
# A tool sleeps while it waits for a service to listen.
sleep() {
  hardening_test_waits=$((${hardening_test_waits:-0} + 1))
  eval "${HARDENING_TEST_AT_WAIT:-}"
}
stat() {
  if [[ "$*" == "-c %U:%G /proc/"* ]]; then
    command cat "${HARDENING_TEST_PROC}/${3#/proc/}/account"
    return
  fi
  command python3 -I "${HARDENING_TEST_OWNERS}.py" "${HARDENING_TEST_OWNERS}" stat "$@"
}
sync() {
  hardening_test_step "${FUNCNAME[1]}" sync || return 1
  command sync "$@"
}
# The new process gets what systemd has loaded by now.
hardening_test_start() {
  local shown="" process="" setting="" user="" group="" umask="" program=""
  shown="$(systemctl show "${REMOTE_ALPHA_SERVICE_NAME}.service")"
  while IFS= read -r setting; do
    case "${setting}" in
      User=*) user="${setting#*=}" ;;
      Group=*) group="${setting#*=}" ;;
      UMask=*) umask="${setting#*=}" ;;
      MainPID=*) process="${HARDENING_TEST_PROC}/${setting#*=}" ;;
    esac
  done <<<"${shown}"
  printf '%s:%s\n' "${user:-root}" "${group:-root}" >"${process}/account"
  printf 'Umask:\t%s\n' "${umask}" >"${process}/status"
  sed -n 's/^ExecStart=.* argv\[\]=\([^;]*\) ;.*/\1/p' <<<"${shown}" | tr ' ' '\0' >"${process}/cmdline"
  # The kernel shows the file itself, whatever links lead to it.
  program="$(sed -n 's/^ExecStart={ path=\([^ ]*\) ;.*/\1/p' <<<"${shown}")"
  command ln -sfn "$(command python3 -I -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "${program}")" "${process}/exe"
}
# systemctl show prints only what it is asked for.
hardening_test_asked() {
  local line=""
  while IFS= read -r line; do
    if [[ -z "${line}" || "$*" != *" -p "* || " $* " == *" -p ${line%%=*} "* ]]; then
      printf '%s\n' "${line}"
    fi
  done
}
# Without --all it leaves out the targets that are not active; here these are all
# but the first.
hardening_test_targets() {
  local targets="${HARDENING_TEST_TARGETS:-}"
  [[ -n "${targets}" ]] || targets="$(command systemctl "$@")"
  [[ "$*" == "show default.target *.target --all "* ]] || targets=${targets%%$'\n\n'*}
  hardening_test_asked "$@" <<<"${targets}"
}
systemctl() {
  local step="main: systemctl $*"
  if [[ "$1" == "daemon-reload" && -n "${hardening_test_restarted:-}" ]]; then
    step+=" again"
  fi
  case "$1" in
    daemon-reload|enable|stop|reset-failed|restart)
      printf '%s\n' "${step}" >>"${HARDENING_TEST_STEPS}"
      ;;
  esac
  if [[ "$1" == "stop" ]]; then
    hardening_test_stopped=yes
  elif [[ "$1" == "restart" ]]; then
    hardening_test_restarted=yes
    hardening_test_stopped=""
    eval "${HARDENING_TEST_AT_RESTART:-}"
    [[ -z "${HARDENING_TEST_PROC:-}" ]] || hardening_test_start
  fi
  if [[ "${step}" == "${HARDENING_TEST_FAIL:-}" ]]; then
    return 1
  fi
  # A change on disk counts once systemd has loaded it.
  if [[ "$1" == "daemon-reload" && -e "${HARDENING_TEST_STEPS}.unit" ]]; then
    HARDENING_TEST_UNIT_CHANGE="$(<"${HARDENING_TEST_STEPS}.unit")"
  fi
  if [[ "$1 ${2:-}" == "is-enabled ${HARDENING_TEST_UNIT:-${REMOTE_ALPHA_SERVICE_NAME}}.service" && -n "${HARDENING_TEST_ENABLED:-}" ]]; then
    printf '%s\n' "${HARDENING_TEST_ENABLED}"
    return
  fi
  if [[ "$1 ${2:-}" == "show default.target" ]]; then
    hardening_test_targets "$@"
    [[ -z "${HARDENING_TEST_TARGETS_UNREADABLE:-}" ]]
    return
  fi
  if [[ "$1 ${2:-}" == "show ${HARDENING_TEST_UNIT:-${REMOTE_ALPHA_SERVICE_NAME}}.service" ]]; then
    command systemctl "$@" | hardening_test_asked "$@" | sed -e "${HARDENING_TEST_UNIT_CHANGE:-}"
    [[ "$*" != ${HARDENING_TEST_UNIT_UNREADABLE:-} ]]
    return
  fi
  if [[ "$1" == "show" && "$*" != *" --value"* ]]; then
    command systemctl "$@" | hardening_test_asked "$@"
    return
  fi
  command systemctl "$@"
}
curl() {
  eval "${HARDENING_TEST_AT_PROBE:-}"
  # The address comes last.
  if [[ -n "${HARDENING_TEST_UNIT_CHANGE_ON_DISK:-}" && "${!#}" == *"${HARDENING_TEST_UNIT_CHANGE_AT}" ]]; then
    printf '%s' "${HARDENING_TEST_UNIT_CHANGE_ON_DISK}" >"${HARDENING_TEST_STEPS}.unit"
  fi
  if [[ -n "${HARDENING_TEST_ANSWER_AT:-}" && "${!#}" == *"${HARDENING_TEST_ANSWER_AT}" ]]; then
    printf '%b' "${HARDENING_TEST_ANSWER}"
    return 0
  fi
  command curl "$@"
}
`

// esPreparationCopyStandIn makes the copy of es.json a step: the function runs
// python3 with exec, which passes over the stand-in above.
const esPreparationCopyStandIn = `
eval "original_$(declare -f remote_alpha_es_config_tls_prep_capture_config_copy)"
remote_alpha_es_config_tls_prep_capture_config_copy() {
  hardening_test_step "${FUNCNAME[1]}" copy "${1##*/}" || return 1
  original_remote_alpha_es_config_tls_prep_capture_config_copy "$@"
}
`

// hardeningToolOwners stands in for chown and stat: a test without root cannot
// give a file away. It keeps the owner of each file in a list and reads the
// mode from the file. Like the real commands, chown follows a link, and stat
// does so only with -L.
const hardeningToolOwners = `
import os
import stat
import sys

owners, command, *args = sys.argv[1:]


def entry(path, follow):
    if follow:
        return os.path.realpath(path)
    return os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))


if command == "chown":
    owner, path = args
    os.stat(path)
    with open(owners, "a", encoding="utf-8") as f:
        f.write(f"{owner} {entry(path, True)}\n")
else:
    follow = args[0] == "-L"
    option, layout, path = args[1:] if follow else args
    if (option, layout) != ("-c", "%U:%G %a %n"):
        sys.exit(f"unexpected stat arguments: {args}")
    mode = stat.S_IMODE(os.stat(path, follow_symlinks=follow).st_mode)
    owner = "nobody:nobody"
    with open(owners, encoding="utf-8") as f:
        for line in f:
            listed_owner, _, listed_path = line.rstrip("\n").partition(" ")
            if listed_path == entry(path, follow):
                owner = listed_owner
    print(f"{owner} {mode:o} {path}")
`

// hardeningMainPIDs are the main processes of the services in the stand-ins for
// systemctl.
var hardeningMainPIDs = map[string]string{"ags": "4201", "ars": "4202", "egs": "4203", "es": "4204"}

// hardeningListeners has the listening socket of each service, as its line in
// /proc/net/tcp: address and port, state, account and number of the socket. The
// kernel prints the bytes of an address in the host's order, last one first.
var hardeningListeners = map[string]string{
	"ags": hardeningSocketLine("0A00000A:20FC", "0A", "84440"),
	"ars": hardeningSocketLine("0100007F:20FA", "0A", "84420"),
	"egs": hardeningSocketLine("0100007F:20FB", "0A", "84430"),
	"es":  hardeningSocketLine("0A00000A:20FD", "0A", "84450"),
}

func hardeningSocketLine(address, state, number string) string {
	return fmt.Sprintf("   0: %s 00000000:0000 %s 00000000:00000000 00:00000000 00000000   990        0 %s 1 0000000000000000 100 0 0 10 0\n", address, state, number)
}

// hardeningSocketNumber is the number of the service's listening socket.
func hardeningSocketNumber(service string) string {
	return strings.Fields(hardeningListeners[service])[9]
}

// hardeningProcFolder makes a folder that stands in for /proc. Each of the four
// services runs as itself there, and the given one as the given account. The
// file account is what stat says about the process. Each main process holds the
// socket that listens at the address of its service.
func hardeningProcFolder(t *testing.T, service, account, binary, config string) string {
	t.Helper()
	proc := t.TempDir()
	const header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	if err := os.Mkdir(filepath.Join(proc, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"tcp":  header + hardeningListeners["ags"] + hardeningListeners["ars"] + hardeningListeners["egs"] + hardeningListeners["es"],
		"tcp6": header,
	} {
		if err := os.WriteFile(filepath.Join(proc, "net", name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for other, pid := range hardeningMainPIDs {
		files := map[string]string{
			"account": other + ":" + other + "\n",
			"status":  "Name:\t" + other + "\nUmask:\t0027\nState:\tS (sleeping)\n",
			"cmdline": "/tmp/fake-" + other + "\x00",
		}
		if other == service {
			files["account"] = account + "\n"
			files["cmdline"] = binary + "\x00-config\x00" + config + "\x00"
		}
		if err := os.Mkdir(filepath.Join(proc, pid), 0o755); err != nil {
			t.Fatal(err)
		}
		for name, content := range files {
			if err := os.WriteFile(filepath.Join(proc, pid, name), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		program := "/tmp/fake-" + other
		if other == service {
			// The kernel shows the file itself, whatever links lead to it. Not
			// every test makes the file.
			folder, err := filepath.EvalSymlinks(filepath.Dir(binary))
			if err != nil {
				t.Fatal(err)
			}
			program = filepath.Join(folder, filepath.Base(binary))
		}
		if err := os.Symlink(program, filepath.Join(proc, pid, "exe")); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(proc, pid, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		for descriptor, target := range map[string]string{
			"0": "/dev/null",
			"3": "socket:[" + hardeningSocketNumber(other) + "]",
			"4": "socket:[70000]",
		} {
			if err := os.Symlink(target, filepath.Join(proc, pid, "fd", descriptor)); err != nil {
				t.Fatal(err)
			}
		}
	}
	return proc
}

// fakeServiceProcesses makes a cat, an ls and a readlink for the files in /proc,
// and returns the answers of stat.
func fakeServiceProcesses(t *testing.T, bin, service, account, binary, config string) map[string]string {
	t.Helper()
	proc := hardeningProcFolder(t, service, account, binary, config)
	for name, program := range map[string]string{"cat": "/bin/cat", "ls": "/bin/ls", "readlink": "/usr/bin/readlink"} {
		writeExecutable(t, bin, name, fmt.Sprintf(`#!/bin/bash
exec %s "${@/#\/proc/%s}"
`, program, proc))
	}
	owners := map[string]string{}
	for _, pid := range hardeningMainPIDs {
		owners["/proc/"+pid] = strings.TrimSuffix(mustRead(t, filepath.Join(proc, pid, "account")), "\n")
	}
	return owners
}

// hardeningToolFile is one entry of the summary's ownership_model.
type hardeningToolFile struct {
	entry, path, owner, mode string
}

type hardeningToolHost struct {
	service, dir, body string
	// prefix begins the name of each function of the tool.
	prefix                 string
	dropIn, summary, steps string
	// proc stands in for /proc, and root has the folders etc and run of the host.
	proc, root string
	// files are the entries the ownership check covers, in its order.
	files []hardeningToolFile
	env   []string
}

func hardeningToolPrefix(service string) string {
	if service == "es" {
		return "remote_alpha_es_config_tls_prep_"
	}
	return "remote_alpha_" + service + "_hardening_"
}

func newHardeningToolHost(t *testing.T, service string) *hardeningToolHost {
	t.Helper()
	dir := t.TempDir()
	at := func(parts ...string) string { return filepath.Join(append([]string{dir}, parts...)...) }
	write := func(content string, mode os.FileMode, parts ...string) string {
		t.Helper()
		path := at(parts...)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}

	bin := at("bin")
	config := at(service + ".json")
	binary := write("binary", 0o755, "fake-"+service)
	unit := write(fmt.Sprintf("[Service]\nExecStart=%s -config %s\n", binary, config), 0o644, service+".service")
	serverCert := write("server certificate\n", 0o600, "tls", service+"-server-cert.pem")
	serverKey := write("server key\n", 0o600, "tls", service+"-server-key.pem")
	clientCA := write("client ca\n", 0o600, "tls", "runtime-ca.pem")
	healthcheck := write(fmt.Sprintf("CA_CERT=%s\nOPERATOR_CERT=%s\nOPERATOR_KEY=%s\n",
		clientCA,
		write("operator certificate\n", 0o600, "tls", "operator-client-cert.pem"),
		write("operator key\n", 0o600, "tls", "operator-client-key.pem"),
	), 0o600, "healthcheck.env")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	agsConfig, agsBinary := at("ags.json"), at("fake-ags")
	if service != "ags" {
		write(`{"http": {"bind_address": "10.0.0.10", "port": 8444}}`, 0o600, "ags.json")
	}
	serverTLS := fmt.Sprintf(`"tls": {"cert_file": %q, "key_file": %q, "client_ca_file": %q}`, serverCert, serverKey, clientCA)

	host := &hardeningToolHost{
		service: service,
		prefix:  hardeningToolPrefix(service),
		dir:     dir,
		dropIn:  at(service+".service.d", "10-account.conf"),
		summary: at("summary.json"),
		steps:   at("steps"),
		root:    t.TempDir(),
	}
	dropInDir := filepath.Dir(host.dropIn)
	group := "root:" + service
	tlsDir := at(service + "-tls")
	host.files = []hardeningToolFile{
		{"config_file", config, group, "0640"},
		{"tls_directory", tlsDir, group, "0710"},
		{"tls_files", filepath.Join(tlsDir, service+"-server-cert.pem"), group, "0640"},
		{"tls_files", filepath.Join(tlsDir, service+"-server-key.pem"), group, "0640"},
		{"tls_files", filepath.Join(tlsDir, "runtime-ca.pem"), group, "0640"},
	}

	var slice string
	switch service {
	case "ags":
		clientCert := write("client certificate\n", 0o600, "tls", "ags-client-cert.pem")
		clientKey := write("client key\n", 0o600, "tls", "ags-client-key.pem")
		arsCA := write("ars ca\n", 0o600, "tls", "ars-ca.pem")
		write(fmt.Sprintf(`{"http": {"bind_address": "10.0.0.10", "port": 8444}, %s, "dependencies": {"artifact_registry": {
"base_url": "https://127.0.0.1:8442", "client_cert_file": %q, "client_key_file": %q, "root_ca_file": %q, "server_name": "server.artifact-registry.internal"}}}`,
			serverTLS, clientCert, clientKey, arsCA), 0o600, "ags.json")
		// AGS keeps its TLS files where they are.
		host.files = []hardeningToolFile{
			{"config_file", config, group, "0640"},
			{"tls_directory", at("tls"), group, "0710"},
			{"tls_files", serverCert, group, "0640"},
			{"tls_files", serverKey, group, "0640"},
			{"tls_files", clientCA, group, "0640"},
			{"tls_files", clientCert, group, "0640"},
			{"tls_files", clientKey, group, "0640"},
			{"tls_files", arsCA, group, "0640"},
		}
		setupFakeAGSHardeningCommands(t, bin, unit, config, binary)
		slice = agsHardeningExpectedSliceShell(binary, config, healthcheck, unit, dropInDir, host.dropIn)
	case "ars":
		blobs, index := at("state", "blobs"), write("{}\n", 0o600, "state", "index.json")
		if err := os.MkdirAll(blobs, 0o755); err != nil {
			t.Fatal(err)
		}
		write(fmt.Sprintf(`{"http": {"bind_address": "127.0.0.1", "port": 8442}, %s, "storage": {"root_dir": %q, "index_file": %q}}`,
			serverTLS, blobs, index), 0o600, "ars.json")
		host.files = append(host.files,
			hardeningToolFile{"state_root", at("state"), "ars:ars", "0750"},
			hardeningToolFile{"blob_root", blobs, "ars:ars", "0750"},
			hardeningToolFile{"index_file", index, "ars:ars", "0600"},
		)
		setupFakeARSHardeningCommands(t, bin, unit, config, binary, agsBinary, agsConfig, nil)
		slice = arsHardeningExpectedSliceShell(binary, config, healthcheck, unit, dropInDir, host.dropIn, at("tls"), tlsDir, agsConfig, blobs, index)
	case "egs":
		write(fmt.Sprintf(`{"http": {"bind_address": "127.0.0.1", "port": 8443}, %s,
"publication": {"update_revision": 1, "version": "v1"},
"runtime_trust": {"artifact_policy": {"revoked_artifacts": []}, "signer_policy": {"allowed_signers": ["ags-key-1"], "revoked_signers": []}},
"security": {"bootstrap_issuer_common_name": "Bootstrap Root CA Example"},
"signer": {"algorithm": "ed25519", "key_id": "egs-key-1",
"private_key_hex": "3333333333333333333333333333333333333333333333333333333333333333",
"public_key_hex": "17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce"}}`, serverTLS), 0o600, "egs.json")
		esConfig := write(`{"http": {"bind_address": "10.0.0.10", "port": 8445}}`, 0o600, "es.json")
		setupFakeEGSHardeningCommands(t, bin, unit, config, binary, agsBinary, agsConfig, at("fake-ars"), at("ars.json"),
			"egs", fmt.Sprintf("egs:x:%d:", os.Getgid()),
			[]string{fmt.Sprintf("egs:x:993:%d::/nonexistent:/usr/sbin/nologin", os.Getgid())}, nil)
		slice = egsHardeningExpectedSliceShell(binary, config, healthcheck, unit, dropInDir, host.dropIn, at("tls"), tlsDir, agsConfig, esConfig)
	case "es":
		clientCert := write("client certificate\n", 0o600, "tls", "es-client-cert.pem")
		clientKey := write("client key\n", 0o600, "tls", "es-client-key.pem")
		dependency := func(url string) string {
			return fmt.Sprintf(`{"base_url": %q, "client_cert_file": %q, "client_key_file": %q, "root_ca_file": %q}`, url, clientCert, clientKey, clientCA)
		}
		write(fmt.Sprintf(`{"http": {"bind_address": "10.0.0.10", "port": 8445}, %s, "dependencies": {"artifact_registry": %s, "execution_governance": %s},
"execution": {"staging_root_dir": "/var/lib/execution-substrate/es-staging", "results_root_dir": "/var/lib/execution-substrate/es-results"}}`,
			serverTLS, dependency("https://127.0.0.1:8442"), dependency("https://127.0.0.1:8443")), 0o600, "es.json")
		host.files = host.files[:4]
		for _, name := range []string{
			"server-client-ca.pem",
			"artifact-registry-client-cert.pem", "artifact-registry-client-key.pem", "artifact-registry-root-ca.pem",
			"execution-governance-client-cert.pem", "execution-governance-client-key.pem", "execution-governance-root-ca.pem",
		} {
			host.files = append(host.files, hardeningToolFile{"tls_files", filepath.Join(tlsDir, name), group, "0640"})
		}
		// The summary of an earlier run.
		write(`{"schema_version": "execution-substrate.remote-alpha.es-config-tls-prep-summary.v1", "result": {"status": "pass", "ok": true}}`, 0o644, "summary.json")
		setupFakeESConfigTLSPrepCommands(t, bin, unit, config, binary, agsBinary, agsConfig, at("fake-ars"), at("ars.json"), at("fake-egs"), at("egs.json"), "es", "ds adm", nil)
		// This one only writes down that it was called.
		if err := os.Remove(filepath.Join(bin, "chmod")); err != nil {
			t.Fatal(err)
		}
		slice = esConfigTLSPrepExpectedSliceShell(binary, config, healthcheck, unit, tlsDir)
	default:
		t.Fatalf("no hardening tool for %q", service)
	}

	// ARS, EGS and ES set these owners from Python, by number and through a
	// descriptor, so the list gets them here. All other owners come from the
	// chown stand-in.
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	var listed strings.Builder
	if service != "ags" {
		for _, file := range host.files {
			if file.entry != "tls_directory" {
				fmt.Fprintf(&listed, "%s %s\n", file.owner, realDir+strings.TrimPrefix(file.path, dir))
			}
		}
	}
	owners := write(listed.String(), 0o600, "owners")
	write(hardeningToolOwners, 0o600, "owners.py")

	host.body = slice + hardeningToolStandIns
	if service != "es" {
		// The unit files of the machine that runs the test are not the host's.
		host.body = fmt.Sprintf("%shost_root=%q\n", host.prefix, host.root) + host.body
	}
	if service == "es" {
		host.body += esPreparationCopyStandIn
	}
	host.body += host.prefix + "main\n"
	// The process of before the restart.
	host.proc = hardeningProcFolder(t, service, "root:root", binary, config)
	host.env = envWithPath(bin,
		"HARDENING_TEST_PROC="+host.proc,
		"REMOTE_ALPHA_SUMMARY_PATH="+host.summary,
		"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false",
		"HARDENING_TEST_FUNCTIONS="+strings.Join(hardeningToolFunctions[service], " "),
		"HARDENING_TEST_STEPS="+host.steps,
		"HARDENING_TEST_OWNERS="+owners,
		"REMOTE_ALPHA_TEST_BACKUP_ROOT="+at("backup-root"),
		"TMPDIR="+t.TempDir(),
	)
	return host
}

func (host *hardeningToolHost) run(t *testing.T, extraEnv ...string) (string, error) {
	t.Helper()
	runners := map[string]func(*testing.T, []string, string) ([]byte, error){
		"ags": runSourcedAGSHardeningHelper,
		"ars": runSourcedARSHardeningHelper,
		"egs": runSourcedEGSHardeningHelper,
		"es":  runSourcedESConfigTLSPrepHelper,
	}
	output, err := runners[host.service](t, append(slices.Clone(host.env), extraEnv...), host.body)
	return string(output), err
}

// call runs shell in place of the tool, with the tool's functions and settings.
func (host *hardeningToolHost) call(t *testing.T, shell string, extraEnv ...string) (string, error) {
	t.Helper()
	called := *host
	functions, _ := strings.CutSuffix(host.body, host.prefix+"main\n")
	called.body = functions + host.prefix + "defaults\n" + shell
	return called.run(t, extraEnv...)
}

// look runs only the tool's last look at one service: it restarts the tool's own
// service, changes the unit file on disk, lets systemd load it, and looks. It
// returns what the look printed and what it found. The tool takes nothing else
// from a look, and a whole run takes ten times as long. So a test lets the whole
// tool run with one or a few faults of each kind, and only the look with the
// others.
func (host *hardeningToolHost) look(t *testing.T, judged string, extraEnv ...string) (string, map[string]any) {
	t.Helper()
	listener := ""
	if slices.Contains(hardeningProbedServices[host.service], judged) {
		listener = hardeningMainPIDs[judged] + " " + hardeningSocketNumber(judged)
	}
	lock := ""
	if host.service != "ags" {
		// The systemctl of these tests restarts the service only under the lock.
		lock = fmt.Sprintf("remote_alpha_take_user_identity_lock \"${%sexpected_user_identity_lock_path}\"\n", host.prefix)
	}
	found := filepath.Join(host.dir, "found-"+judged+".json")
	output, err := host.call(t, fmt.Sprintf(`%[6]s%[1]swrite_dropin
systemctl restart %[2]s.service || true
eval "${HARDENING_TEST_AFTER_RESTART:-}"
if [[ -n "${HARDENING_TEST_UNIT_CHANGE_ON_DISK:-}" ]]; then
  printf '%%s' "${HARDENING_TEST_UNIT_CHANGE_ON_DISK}" >"${HARDENING_TEST_STEPS}.unit"
fi
systemctl daemon-reload
%[1]sservice_meta %[3]s %[4]q >%[5]q
`, host.prefix, host.service, judged, listener, found, lock), extraEnv...)
	if err != nil {
		t.Fatalf("the look at %s ended with %v and printed:\n%s", judged, err, output)
	}
	return output, readJSONFile(t, found)
}

// requireLook checks that a look found and printed these faults, each a line, and
// that it found the service in this state.
func requireLook(t *testing.T, output string, found map[string]any, faults string, state map[string]any) {
	t.Helper()
	if output != faults {
		t.Errorf("the look printed:\n%s\nwant:\n%s", output, faults)
	}
	requirePosture(t, found, faults, state)
}

// requirePosture checks what a look found.
func requirePosture(t *testing.T, found map[string]any, faults string, state map[string]any) {
	t.Helper()
	status, want := "pass", []any{}
	for line := range strings.Lines(faults) {
		status, want = "fail", append(want, strings.TrimSuffix(line, "\n"))
	}
	if found["status"] != status || !reflect.DeepEqual(found["faults"], want) {
		t.Errorf("the look found %v, want the status %s and the faults %q", found, status, want)
	}
	for key, value := range state {
		if found[key] != value {
			t.Errorf("the look found %s %v, want %v", key, found[key], value)
		}
	}
}

// stepsDone returns the steps of the run, in the words of hardeningToolSteps.
func (host *hardeningToolHost) stepsDone(t *testing.T) []string {
	t.Helper()
	recorded, err := os.ReadFile(host.steps)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	done := strings.ReplaceAll(string(recorded), host.dir, "DIR")
	return strings.Split(strings.TrimSuffix(done, "\n"), "\n")
}

// dropInNotWritten is what the tool says after a failed write of the drop-in.
func (host *hardeningToolHost) dropInNotWritten() string {
	return fmt.Sprintf("cannot write %s; %s.service was not restarted\n", host.dropIn, host.service)
}

// requireStopped checks that the tool failed, did nothing after the given
// steps, and left no summary.
func (host *hardeningToolHost) requireStopped(t *testing.T, output string, err error, steps []string) {
	t.Helper()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Errorf("the tool ended with %v, want exit status 1", err)
	}
	if done := host.stepsDone(t); !slices.Equal(done, steps) {
		t.Errorf("the tool did:\n%s\nwant it to stop after:\n%s", strings.Join(done, "\n"), strings.Join(steps, "\n"))
	}
	if _, statErr := os.Lstat(host.summary); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("a stopped tool left a summary: %v", statErr)
	}
	if t.Failed() {
		t.Logf("output:\n%s", output)
	}
}

// requireFailedChecks checks that the tool did all its steps, failed, and says
// so in its summary. The ES preparation also has to name each of the blockers.
func (host *hardeningToolHost) requireFailedChecks(t *testing.T, output string, err error, blockers ...any) {
	t.Helper()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Errorf("the tool ended with %v, want exit status 1; output:\n%s", err, output)
	}
	assertContainsAll(t, "output", output, " finished with validation failures; see "+host.summary)
	if done := host.stepsDone(t); !slices.Equal(done, hardeningToolSteps[host.service]) {
		t.Errorf("the tool did:\n%s\nwant all of its steps", strings.Join(done, "\n"))
	}
	host.requireResult(t, false, blockers...)
}

// requireResult checks the verdict in the summary.
func (host *hardeningToolHost) requireResult(t *testing.T, ok bool, blockers ...any) {
	t.Helper()
	want := map[string]any{"status": "fail", "ok": ok}
	if ok {
		want["status"] = "pass"
	}
	summary := readJSONFile(t, host.summary)
	if host.service == "es" {
		want["non_mutating"] = false
		if got := nestedMap(t, summary, "plan")["blockers"].([]any); !slices.Equal(got, blockers) {
			t.Errorf("the summary names the blockers %q, want %q", got, blockers)
		}
	}
	if got := nestedMap(t, summary, "result"); !maps.Equal(got, want) {
		t.Errorf("the summary's result is %v, want %v", got, want)
	}
}

// ownershipModel returns the files, folders and drop-in in the summary's
// ownership_model, one line each.
func (host *hardeningToolHost) ownershipModel(t *testing.T) []string {
	t.Helper()
	model := nestedMap(t, readJSONFile(t, host.summary), "ownership_model")
	var lines []string
	for _, entry := range []string{"config_file", "tls_directory", "tls_files", "state_root", "blob_root", "index_file"} {
		value, ok := model[entry]
		if !ok {
			continue
		}
		files, isList := value.([]any)
		if !isList {
			files = []any{value}
		}
		for _, file := range files {
			fields := jsonMap(t, file)
			lines = append(lines, fmt.Sprintf("%s %v owner=%v mode=%v", entry, fields["path"], fields["owner"], fields["mode"]))
		}
	}
	if host.service == "es" {
		return lines
	}
	dropIn := nestedMap(t, model, "systemd_dropin")
	return append(lines, fmt.Sprintf("systemd_dropin %v user=%v group=%v umask=%v", dropIn["path"], dropIn["user"], dropIn["group"], dropIn["umask"]))
}

// wantOwnershipModel is the ownershipModel of the given files and of the
// drop-in that the tool writes.
func (host *hardeningToolHost) wantOwnershipModel(files []hardeningToolFile) []string {
	var lines []string
	for _, file := range files {
		lines = append(lines, fmt.Sprintf("%s %v owner=%v mode=%v", file.entry, file.path, file.owner, file.mode))
	}
	switch host.service {
	case "es":
		return lines
	case "ags":
		return append(lines, fmt.Sprintf("systemd_dropin %s user=ags group=ags umask=<nil>", host.dropIn))
	}
	return append(lines, fmt.Sprintf("systemd_dropin %s user=%s group=%s umask=0027", host.dropIn, host.service, host.service))
}

// requireOwnershipCheck checks the ownership result in the summary for files
// that now have these owners and modes.
func (host *hardeningToolHost) requireOwnershipCheck(t *testing.T, files []hardeningToolFile) {
	t.Helper()
	name := "ownership"
	if host.service == "ars" {
		name = "state_ownership"
	}
	check := nestedMap(t, nestedMap(t, readJSONFile(t, host.summary), "validation"), name)
	items, _ := check["items"].([]any)
	if len(items) != len(files) {
		t.Fatalf("validation.%s has %d items, want %d", name, len(items), len(files))
	}
	status := "pass"
	for index, value := range items {
		item, should, has := jsonMap(t, value), host.files[index], files[index]
		want := map[string]any{
			"path":           has.path,
			"expected_owner": should.owner,
			"expected_mode":  should.mode,
			"actual_owner":   has.owner,
			"actual_mode":    has.mode,
			"status":         "pass",
		}
		if has != should {
			want["status"], status = "fail", "fail"
		}
		if host.service == "es" {
			want["change_required"] = has != should
		}
		if !maps.Equal(item, want) {
			t.Errorf("validation.%s item %d is %v, want %v", name, index, item, want)
		}
	}
	if check["status"] != status {
		t.Errorf("validation.%s.status = %v, want %s", name, check["status"], status)
	}
}

// requireAccounts checks which account the summary gives the service's process,
// and which its next start. The ES preparation shows only the second.
func (host *hardeningToolHost) requireAccounts(t *testing.T, process, next string) {
	t.Helper()
	summary := readJSONFile(t, host.summary)
	ownership := nestedMap(t, summary, "ownership_model")
	check := func(name string, got map[string]any, want string) {
		if account := fmt.Sprintf("%v:%v", got["user"], got["group"]); account != want {
			t.Errorf("%s has the account %s, want %s", name, account, want)
		}
	}
	if host.service == "es" {
		check("ownership_model.live_service_posture", nestedMap(t, ownership, "live_service_posture"), next)
		return
	}
	check("service", nestedMap(t, summary, "service"), process)
	check("ownership_model.account", nestedMap(t, ownership, "account"), next)
}

// forEachHardeningTool runs a test once for each of the four tools.
func forEachHardeningTool(t *testing.T, test func(t *testing.T, service string)) {
	t.Helper()
	for _, service := range []string{"ags", "ars", "egs", "es"} {
		t.Run(service, func(t *testing.T) {
			t.Parallel()
			test(t, service)
		})
	}
}

func TestRemoteAlphaHardeningToolStepsAndSummary(t *testing.T) {
	t.Parallel()
	forEachHardeningTool(t, func(t *testing.T, service string) {
		host := newHardeningToolHost(t, service)
		output, err := host.run(t)
		if err != nil || output != host.summary+"\n" {
			t.Fatalf("the tool ended with %v and printed:\n%s", err, output)
		}
		if done := host.stepsDone(t); !slices.Equal(done, hardeningToolSteps[service]) {
			t.Errorf("the tool did:\n%s\nwant:\n%s", strings.Join(done, "\n"), strings.Join(hardeningToolSteps[service], "\n"))
		}
		if got, want := host.ownershipModel(t), host.wantOwnershipModel(host.files); !slices.Equal(got, want) {
			t.Errorf("the summary says:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		host.requireOwnershipCheck(t, host.files)
		host.requireResult(t, true)
		if service == "es" {
			return
		}
		host.requireAccounts(t, service+":"+service, service+":"+service)
		if got := nestedMap(t, nestedMap(t, readJSONFile(t, host.summary), "validation"), "systemd_dropin"); got["status"] != "pass" {
			t.Errorf("validation.systemd_dropin is %v, want a pass", got)
		}
	})
}

func TestRemoteAlphaHardeningToolStopsAtAFailedStep(t *testing.T) {
	t.Parallel()
	forEachHardeningTool(t, func(t *testing.T, service string) {
		for index, step := range hardeningToolSteps[service] {
			function, command, _ := strings.Cut(step, ": ")
			if function == "main" && command != "systemctl daemon-reload" {
				break
			}
			t.Run(step, func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, service)
				inHost := strings.NewReplacer("DIR", host.dir)
				output, err := host.run(t, "HARDENING_TEST_FAIL="+inHost.Replace(step))
				host.requireStopped(t, output, err, hardeningToolSteps[service][:index+1])
				if function == "main" {
					return
				}
				want := []string{"refused by the test: " + inHost.Replace(command)}
				if function == "apply_permissions" {
					want = append(want, "cannot set the owner and mode of every AGS config and TLS file; ags.service was not restarted")
				}
				if function == "write_dropin" || function == "dropin_content" {
					want = append(want, host.dropInNotWritten())
				}
				assertContainsAll(t, "output", output, want...)
				// The account is not at fault when there is no room to check it.
				if step == "ensure_user: mktemp" && strings.Contains(output, "not acceptably narrow") {
					t.Errorf("the tool blames the account:\n%s", output)
				}
			})
		}

		t.Run("a TLS file is missing", func(t *testing.T) {
			t.Parallel()
			host := newHardeningToolHost(t, service)
			missing := filepath.Join(host.dir, "tls", service+"-server-cert.pem")
			if err := os.Remove(missing); err != nil {
				t.Fatal(err)
			}
			output, err := host.run(t)
			reads := slices.IndexFunc(hardeningToolSteps[service], func(step string) bool {
				return !strings.HasPrefix(step, "verify_runtime_paths: ")
			})
			host.requireStopped(t, output, err, hardeningToolSteps[service][:reads])
			assertContainsAll(t, "output", output, "tls.cert_file", missing)
		})

		if service == "es" {
			return
		}
		t.Run("a folder has the name of the drop-in", func(t *testing.T) {
			t.Parallel()
			host := newHardeningToolHost(t, service)
			if err := os.MkdirAll(host.dropIn, 0o755); err != nil {
				t.Fatal(err)
			}
			output, err := host.run(t)
			// Before the first change.
			checked := slices.Index(hardeningToolSteps[service], "verify_runtime_paths: read health-env.json operator_key")
			host.requireStopped(t, output, err, hardeningToolSteps[service][:checked+1])
			assertContainsAll(t, "output", output, "cannot look at "+host.dropIn+": Is a directory; "+service+".service was not restarted\n")
		})
	})
}

// TestRemoteAlphaHardeningSummaryShowsWhatTheFilesHave changes files while the
// tool restarts the service, which is after every step.
func TestRemoteAlphaHardeningSummaryShowsWhatTheFilesHave(t *testing.T) {
	t.Parallel()
	forEachHardeningTool(t, func(t *testing.T, service string) {
		// change edits the files it is given and returns the shell for that.
		check := func(name string, change func(files []hardeningToolFile) string) {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, service)
				files := slices.Clone(host.files)
				output, err := host.run(t, "HARDENING_TEST_AT_RESTART="+change(files))
				host.requireFailedChecks(t, output, err, "applied ES config/TLS ownership does not match the required root:es ownership model")
				if got, want := host.ownershipModel(t), host.wantOwnershipModel(files); !slices.Equal(got, want) {
					t.Errorf("the summary says:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
				}
				host.requireOwnershipCheck(t, files)
			})
		}
		setOwner := func(file *hardeningToolFile, owner string) string {
			file.owner = owner
			return fmt.Sprintf("chown %s %q; ", owner, file.path)
		}
		setMode := func(file *hardeningToolFile, mode string) string {
			file.mode = mode
			return fmt.Sprintf("chmod %s %q; ", mode, file.path)
		}
		check("every file has its own other owner and mode", func(files []hardeningToolFile) string {
			var shell strings.Builder
			for index := range files {
				shell.WriteString(setOwner(&files[index], fmt.Sprintf("user%d:group%d", index, index)))
				shell.WriteString(setMode(&files[index], fmt.Sprintf("07%02o", 8+index)))
			}
			return shell.String()
		})
		check("only the config has another owner", func(files []hardeningToolFile) string {
			return setOwner(&files[0], "other:"+service)
		})
		check("only the TLS key has another mode", func(files []hardeningToolFile) string {
			return setMode(&files[3], "0644")
		})
		check("the last file is gone", func(files []hardeningToolFile) string {
			last := &files[len(files)-1]
			last.owner, last.mode = "", ""
			return fmt.Sprintf("rm %q", last.path)
		})

		if service == "es" {
			return
		}
		whole, umask := fmt.Sprintf("[Service]\nUser=%[1]s\nGroup=%[1]s\n", service), ""
		if service != "ags" {
			whole, umask = whole+"UMask=0027\n", "0027"
		}
		for i, dropIn := range []struct{ name, content, user, group, umask string }{
			{"gives the service to root", "[Service]\nUser=root\nGroup=wheel\nUMask=0000\n", "root", "wheel", "0000"},
			{"has one more line", whole + "ExecStartPre=/bin/true\n", service, service, umask},
			{"is not UTF-8", "[Service]\nUser=\xff\n", "\ufffd", "", ""},
			{"is gone", "", "", "", ""},
		} {
			t.Run("the drop-in "+dropIn.name, func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, service)
				changed := filepath.Join(host.dir, "changed.conf")
				if err := os.WriteFile(changed, []byte(dropIn.content), 0o644); err != nil {
					t.Fatal(err)
				}
				atRestart := fmt.Sprintf("mv %q %q", changed, host.dropIn)
				if dropIn.name == "is gone" {
					atRestart = fmt.Sprintf("rm %q", host.dropIn)
				}
				want := map[string]any{"path": host.dropIn, "user": dropIn.user, "group": dropIn.group, "umask": dropIn.umask, "status": "fail"}
				if i > 0 {
					output, err := host.call(t, host.prefix+"write_dropin\n"+atRestart+"\n"+host.prefix+"dropin_meta\n")
					var got map[string]any
					if err != nil || json.Unmarshal([]byte(output), &got) != nil || !maps.Equal(got, want) {
						t.Errorf("the check of the drop-in ended with %v and printed %s, want %v", err, output, want)
					}
					return
				}
				output, err := host.run(t, "HARDENING_TEST_AT_RESTART="+atRestart)
				host.requireFailedChecks(t, output, err)
				assertContainsAll(t, "output", output, host.dropIn+" is not as this tool wrote it, and systemd uses it at the next start of "+service+".service; find out what changed it and run this tool again\n")
				summary := readJSONFile(t, host.summary)
				if got := nestedMap(t, nestedMap(t, summary, "validation"), "systemd_dropin"); !maps.Equal(got, want) {
					t.Errorf("validation.systemd_dropin is %v, want %v", got, want)
				}
				delete(want, "status")
				if service == "ags" {
					delete(want, "umask")
				}
				if got := nestedMap(t, nestedMap(t, summary, "ownership_model"), "systemd_dropin"); !maps.Equal(got, want) {
					t.Errorf("ownership_model.systemd_dropin is %v, want %v", got, want)
				}
			})
		}
	})
}

// TestRemoteAlphaAGSHardeningFollowsLinks uses a server certificate that is a
// link: chown, chmod and AGS itself use the file it leads to, so the summary
// shows that file's owner and mode.
func TestRemoteAlphaAGSHardeningFollowsLinks(t *testing.T) {
	t.Parallel()
	host := newHardeningToolHost(t, "ags")
	certificate := filepath.Join(host.dir, "tls", "ags-server-cert.pem")
	target := filepath.Join(host.dir, "issued-cert.pem")
	if err := os.Rename(certificate, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, certificate); err != nil {
		t.Fatal(err)
	}
	if output, err := host.run(t); err != nil {
		t.Fatalf("the tool ended with %v and printed:\n%s", err, output)
	}
	if got, want := host.ownershipModel(t), host.wantOwnershipModel(host.files); !slices.Equal(got, want) {
		t.Errorf("the summary says:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A stopped tool has to say why, so a setting that is missing gets a line.
func TestRemoteAlphaHardeningNamesAMissingSetting(t *testing.T) {
	t.Parallel()
	forEachHardeningTool(t, func(t *testing.T, service string) {
		host := newHardeningToolHost(t, service)
		settings := filepath.Join(host.dir, "settings.json")
		if err := os.WriteFile(settings, []byte(`{"tls": {}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		host.body = fmt.Sprintf("%sjson_field %q tls.key_file\n", host.prefix, settings)
		output, err := host.run(t)
		tool := strings.ToUpper(service) + " hardening"
		if service == "es" {
			tool = "ES config/TLS prep"
		}
		want := fmt.Sprintf("remote alpha %s: %s has no tls.key_file\n", tool, settings)
		if err == nil || output != want {
			t.Errorf("a missing setting ended with %v and printed %q, want a failure and %q", err, output, want)
		}
	})
}

// Without stat the tool could not check what it did, so it does nothing.
func TestRemoteAlphaHardeningNamesAMissingStat(t *testing.T) {
	t.Parallel()
	forEachHardeningTool(t, func(t *testing.T, service string) {
		host := newHardeningToolHost(t, service)
		host.body = `command() { [[ "$*" != "-v stat" ]] && builtin command "$@"; }` + "\n" + host.body
		output, err := host.run(t)
		host.requireStopped(t, output, err, nil)
		if output != "stat is required\n" {
			t.Errorf("a host without stat got %q", output)
		}
	})
}

// A run whose checks failed must not leave a summary that reads as a pass:
// other tools take the summary for the record of that run.
func TestRemoteAlphaHardeningSummarySaysThatTheChecksFailed(t *testing.T) {
	t.Parallel()
	forEachHardeningTool(t, func(t *testing.T, service string) {
		check := func(name, blocker string, env ...string) {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, service)
				output, err := host.run(t, env...)
				host.requireFailedChecks(t, output, err, blocker)
			})
		}
		check("the restart fails", "es.service could not be restarted", "HARDENING_TEST_FAIL=main: systemctl restart "+service+".service")
		if service != "es" {
			check("the service cannot be enabled", "", "HARDENING_TEST_FAIL=main: systemctl enable "+service+".service")
		}
		t.Run("the service is not active", func(t *testing.T) {
			t.Parallel()
			host := newHardeningToolHost(t, service)
			const change = "HARDENING_TEST_AT_RESTART=HARDENING_TEST_UNIT_CHANGE='s/^ActiveState=.*/ActiveState=failed/'"
			if service != "es" {
				output, found := host.look(t, service, change)
				requireLook(t, output, found, service+".service is not active; read why with: systemctl status "+service+".service\n", map[string]any{"active": false})
				return
			}
			output, err := host.run(t, change)
			host.requireFailedChecks(t, output, err, "es.service is not active")
		})
		if service != "es" {
			t.Run("systemd cannot load its files again", func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, service)
				output, err := host.run(t, "HARDENING_TEST_FAIL=main: systemctl daemon-reload again")
				host.requireFailedChecks(t, output, err)
				assertContainsAll(t, "output", output, "systemd cannot load its unit files again, so the account that "+service+".service gets at its next start is not known; remove the cause and run this tool again\n")
			})
		}
		// The account that systemd gives the service in this test.
		own := service
		if service == "es" {
			own = "root(default)"
		}
		for i, account := range []struct {
			name, change, unreadable string
			// process and next are the accounts in the summary, and says is what the
			// tool prints. The ES preparation names a blocker instead.
			process, next, says string
		}{
			{"the service has another user", "s/^User=.*/User=other/", "", "other:" + own, "other:" + own, "systemd gives %[1]s.service the account other:%[1]s instead of %[1]s:%[1]s; find the file that says so with: systemctl cat %[1]s.service\n"},
			{"the service has another group", "s/^Group=.*/Group=other/", "", own + ":other", own + ":other", "systemd gives %[1]s.service the account %[1]s:other instead of %[1]s:%[1]s; find the file that says so with: systemctl cat %[1]s.service\n"},
			{"the service runs as root", "s/^User=.*/User=/; s/^Group=.*/Group=/", "", "root:root", "root(default):root(default)", "systemd gives %[1]s.service the account root(default):root(default) instead of %[1]s:%[1]s; find the file that says so with: systemctl cat %[1]s.service\n"},
			{"the service cannot be read", "", "*", ":", ":", "cannot read from systemd which account %s.service has\n"},
			{"the service's account is not shown", "/^User=/d; /^Group=/d", "", "root:root", ":", "cannot read from systemd which account %s.service has\n"},
		} {
			if account.next == own+":"+own {
				continue
			}
			t.Run(account.name, func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, service)
				change := fmt.Sprintf("HARDENING_TEST_AT_RESTART=HARDENING_TEST_UNIT_CHANGE='%s'; HARDENING_TEST_UNIT_UNREADABLE=%s", account.change, account.unreadable)
				if service != "es" && i > 0 {
					output, found := host.look(t, service, change)
					assertContainsAll(t, "output", output, fmt.Sprintf(account.says, service))
					process := fmt.Sprintf("%v:%v", found["process_user"], found["process_group"])
					next := fmt.Sprintf("%v:%v", found["effective_user"], found["effective_group"])
					if found["status"] != "fail" || process != account.process || next != account.next {
						t.Errorf("the look found %v, want a failure and the accounts %s and %s", found, account.process, account.next)
					}
					return
				}
				output, err := host.run(t, change)
				var blockers []any
				if service == "es" {
					if account.unreadable != "" {
						blockers = append(blockers, "es.service is not active", hardeningNotItsPort("es"))
					}
					blockers = append(blockers, "es.service does not resolve to root(default) after its restart")
				} else {
					assertContainsAll(t, "output", output, fmt.Sprintf(account.says, service))
				}
				host.requireFailedChecks(t, output, err, blockers...)
				host.requireAccounts(t, account.process, account.next)
			})
		}
		healthCheckFails := func(name, check, answer string) {
			t.Run(name+"/"+check, func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, service)
				output, err := host.run(t, "HARDENING_TEST_ANSWER_AT="+hardeningToolHealthChecks[service][check], "HARDENING_TEST_ANSWER="+answer+`\n200`)
				host.requireFailedChecks(t, output, err, "current ES /health probe did not pass")
				if got := nestedMap(t, nestedMap(t, readJSONFile(t, host.summary), "validation"), check); got["status"] != "fail" {
					t.Errorf("validation.%s is %v, want a failure", check, got)
				}
			})
		}
		for check := range hardeningToolHealthChecks[service] {
			healthCheckFails("the health check fails", check, `{"status": "degraded", "ready": false}`)
		}
		healthCheckFails("the health answer is very deep JSON", hardeningToolDependencyCheck(service), strings.Repeat("[", 100_000))
		for _, probe := range hardeningToolProbes[service] {
			t.Run("the answer is not JSON/"+probe.check, func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, service)
				output, err := host.run(t, "HARDENING_TEST_ANSWER_AT="+probe.address, "HARDENING_TEST_ANSWER=ok")
				host.requireFailedChecks(t, output, err, "current ES producer-contract probe did not pass")
				got := nestedMap(t, nestedMap(t, readJSONFile(t, host.summary), "validation"), probe.check)
				if got["status"] != "fail" || got["error"] != "the answer is not a JSON object" {
					t.Errorf("validation.%s is %v, want a failure that says that the answer is not a JSON object", probe.check, got)
				}
			})
		}

		if service != "es" {
			t.Run("the program of the process cannot be read", func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, service)
				output, found := host.look(t, service, fmt.Sprintf(`HARDENING_TEST_AFTER_RESTART=command rm "${HARDENING_TEST_PROC}/%s/exe"`, hardeningMainPIDs[service]))
				binary, config := filepath.Join(host.dir, "fake-"+service), filepath.Join(host.dir, service+".json")
				requireLook(t, output, found, fmt.Sprintf("the main process of %[1]s.service does not run %[2]s with %[3]s; read its unit with: systemctl cat %[1]s.service, then run this tool again\n", service, binary, config), nil)
			})
			for name, access := range map[string]string{
				"ds is in the group docker":    "HARDENING_TEST_DS_GROUPS=ds docker adm",
				"ds can use sudo":              "REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=true",
				"it is unknown what ds can do": "REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=unknown",
			} {
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					host := newHardeningToolHost(t, service)
					output, err := host.run(t, access)
					host.requireFailedChecks(t, output, err)
				})
			}
		}

		t.Run("the summary cannot be written", func(t *testing.T) {
			t.Parallel()
			host := newHardeningToolHost(t, service)
			output, err := host.run(t, fmt.Sprintf("HARDENING_TEST_AT_RESTART=command mkdir %q", host.summary))
			if err == nil || strings.Contains(output, "\n"+host.summary+"\n") {
				t.Errorf("the tool ended with %v, want a failure that names no summary; output:\n%s", err, output)
			}
		})
	})
}

// hardeningUnitFaults are ways in which a unit file can be wrong, as a sed
// program for what systemctl shows.
var hardeningUnitFaults = []struct {
	name, change string
	// next is what the tool prints when the next start gets it, and process when
	// the process has it. %[1]s is the service and %[2]s its command.
	next, process string
	// stops is set when the tool does not restart the service with it.
	stops string
	// whole is set for one fault of each of the tool's two checks of a unit file:
	// the whole tool runs with these.
	whole bool
}{
	{
		name: "root", change: "s/^User=.*/User=root/; s/^Group=.*/Group=root/",
		next:    "systemd gives %[1]s.service the account root:root instead of %[1]s:%[1]s; find the file that says so with: systemctl cat %[1]s.service\n",
		process: "the main process of %[1]s.service runs as root:root, not as %[1]s:%[1]s; read its unit with: systemctl cat %[1]s.service, then run this tool again\n",
		stops:   "systemd does not take the account of %[1]s.service from ",
		whole:   true,
	},
	{
		name: "root as the user", change: "s/^User=.*/User=root/",
		next:    "systemd gives %[1]s.service the account root:%[1]s instead of %[1]s:%[1]s; find the file that says so with: systemctl cat %[1]s.service\n",
		process: "the main process of %[1]s.service runs as root:%[1]s, not as %[1]s:%[1]s; read its unit with: systemctl cat %[1]s.service, then run this tool again\n",
		stops:   "systemd does not take the account of %[1]s.service from ",
	},
	{
		name: "root as the group", change: "s/^Group=.*/Group=root/",
		next:    "systemd gives %[1]s.service the account %[1]s:root instead of %[1]s:%[1]s; find the file that says so with: systemctl cat %[1]s.service\n",
		process: "the main process of %[1]s.service runs as %[1]s:root, not as %[1]s:%[1]s; read its unit with: systemctl cat %[1]s.service, then run this tool again\n",
		stops:   "systemd does not take the account of %[1]s.service from ",
	},
	{
		name: "another umask", change: "s/^UMask=.*/UMask=0022/",
		next:    "systemd gives %[1]s.service the umask 0022 instead of 0027; find the file that says so with: systemctl cat %[1]s.service\n",
		process: "the main process of %[1]s.service has the umask 0022, not 0027; read its unit with: systemctl cat %[1]s.service, then run this tool again\n",
	},
	{
		name: "another program", change: "s#/fake-[a-z]*#&-old#g",
		next:    "%[1]s.service ExecStart does not start expected binary path ",
		process: "the main process of %[1]s.service does not run %[2]s; read its unit with: systemctl cat %[1]s.service, then run this tool again\n",
		stops:   "%[1]s.service ExecStart does not start expected binary path ",
		whole:   true,
	},
	{
		name: "another program under the name of the service's", change: "s#path=[^ ]*#path=/opt/other#g",
		next:    "%[1]s.service ExecStart does not start expected binary path ",
		process: "the main process of %[1]s.service does not run %[2]s; read its unit with: systemctl cat %[1]s.service, then run this tool again\n",
		stops:   "%[1]s.service ExecStart does not start expected binary path ",
	},
	{
		name: "another program whose name ends with the service's", change: "s#path=/#path=/old/#g",
		next:    "%[1]s.service ExecStart does not start expected binary path ",
		process: "the main process of %[1]s.service does not run %[2]s; read its unit with: systemctl cat %[1]s.service, then run this tool again\n",
		stops:   "%[1]s.service ExecStart does not start expected binary path ",
	},
	{
		name: "another config", change: `s#/[a-z]*\.json#&.old#g`,
		next:    "%[1]s.service ExecStart does not contain expected config path ",
		process: "the main process of %[1]s.service does not run %[2]s; read its unit with: systemctl cat %[1]s.service, then run this tool again\n",
		stops:   "%[1]s.service ExecStart does not contain expected config path ",
	},
	{
		name: "a program with +", change: "s/flags=/flags=privileged/",
		next:  "%[1]s.service starts its program as root, whatever User= says, because ExecStart= has + or ! before it; remove that sign from the unit\n",
		stops: "%[1]s.service starts its program as root, whatever User= says, because ExecStart= has + or ! before it; remove that sign from the unit\n",
	},
	{
		name: "a program with !", change: "s/flags=/flags=ignore-failure no-setuid/",
		next:  "%[1]s.service starts its program as root, whatever User= says, because ExecStart= has + or ! before it; remove that sign from the unit\n",
		stops: "%[1]s.service starts its program as root, whatever User= says, because ExecStart= has + or ! before it; remove that sign from the unit\n",
	},
	{
		name: "two programs, the first with +", change: `s/^\(ExecStartEx=.*flags=\)\(.*\)/\1privileged\2\` + "\n" + `\1\2/`,
		next:  "%[1]s.service starts its program as root, whatever User= says, because ExecStart= has + or ! before it; remove that sign from the unit\n",
		stops: "%[1]s.service starts its program as root, whatever User= says, because ExecStart= has + or ! before it; remove that sign from the unit\n",
	},
	{
		name: "a program with + and a line break in its arguments", change: `s/^\(ExecStartEx=.*\) ; flags=/\1\` + "\n" + `more ; flags=privileged/`,
		next:  "%[1]s.service starts its program as root, whatever User= says, because ExecStart= has + or ! before it; remove that sign from the unit\n",
		stops: "%[1]s.service starts its program as root, whatever User= says, because ExecStart= has + or ! before it; remove that sign from the unit\n",
	},
	{
		name: "a setting that systemd refuses", change: "s/^LoadState=.*/LoadState=bad-setting/",
		next: "systemd refuses the unit files of %[1]s.service, so its next start fails; read why with: systemctl status %[1]s.service\n",
	},
	{
		name: "a file that the host loses", change: "s#^FragmentPath=.*#FragmentPath=/run/systemd/transient/x.service#",
		next: "a restart of the host removes /run/systemd/transient/x.service, so %[1]s.service may then start with another account or not at all; " + hardeningKeepWhatTheHostLoses,
	},
	{
		name: "drop-ins that the host loses", change: `s#^DropInPaths=.*#DropInPaths=/etc/a.conf "/run/systemd/system/b c.conf" /run/systemd/generator/d.conf /run/../dev/null#`,
		next: "a restart of the host removes /run/systemd/system/b c.conf, /run/../dev/null, so %[1]s.service may then start with another account or not at all; " + hardeningKeepWhatTheHostLoses,
	},
}

const hardeningKeepWhatTheHostLoses = "put what you need of it under /etc/systemd/system and remove it, or restart the host, then run this tool again\n"

// A unit file can change at any time, and systemd shows only what it has
// loaded. The process has what the unit said at the restart, and the next start
// gets what the files say then, so the tool has to look at both. The ES
// preparation writes no unit file and has none loaded.
func TestRemoteAlphaHardeningSeesUnitFilesThatChange(t *testing.T) {
	t.Parallel()
	for _, service := range []string{"ags", "ars", "egs"} {
		probes := hardeningToolProbes[service]
		lastProbe := probes[len(probes)-1].address
		text := func(host *hardeningToolHost, message string) string {
			// Not each message has both.
			return strings.NewReplacer("%[1]s", service, "%[2]s", filepath.Join(host.dir, "fake-"+service)+" with "+filepath.Join(host.dir, service+".json")).Replace(message)
		}
		for _, fault := range hardeningUnitFaults {
			if service == "ags" && fault.name == "another umask" {
				// AGS's drop-in gives none.
				continue
			}
			// account is the one that a message gives the service, or else its own.
			account := func(message, before, after string) string {
				if gives, found := strings.CutPrefix(message, before); found {
					gives, _, _ = strings.Cut(gives, after)
					return gives
				}
				return service + ":" + service
			}
			next := account(strings.ReplaceAll(fault.next, "%[1]s", service), "systemd gives "+service+".service the account ", " ")
			process := account(strings.ReplaceAll(fault.process, "%[1]s", service), "the main process of "+service+".service runs as ", ",")
			// state is what a look finds with these accounts.
			state := func(process, next string) map[string]any {
				user, group, _ := strings.Cut(process, ":")
				nextUser, nextGroup, _ := strings.Cut(next, ":")
				return map[string]any{"process_user": user, "process_group": group, "effective_user": nextUser, "effective_group": nextGroup}
			}
			atRestart := []string{
				fmt.Sprintf("HARDENING_TEST_AT_RESTART=HARDENING_TEST_UNIT_CHANGE='%s'", fault.change),
				"HARDENING_TEST_UNIT_CHANGE_AT=" + lastProbe, "HARDENING_TEST_UNIT_CHANGE_ON_DISK=s/a/a/"}
			ofProgram := strings.Contains(fault.stops, "ExecStart")

			if ofProgram {
				// The program has its own check. It has to see a sign without grep:
				// when that is killed, it looks as if there were no sign.
				t.Run(service+"/the check of the program/"+fault.name, func(t *testing.T) {
					t.Parallel()
					host := newHardeningToolHost(t, service)
					greps := []string{""}
					if strings.Contains(fault.stops, "+ or !") {
						greps = append(greps, "grep() {\n  return 137\n}\n")
					}
					for _, grep := range greps {
						output, err := host.call(t, grep+host.prefix+"assert_unit_execstart\n", "HARDENING_TEST_UNIT_CHANGE="+fault.change)
						if err == nil || !strings.HasPrefix(output, text(host, fault.stops)) || strings.Count(output, "\n") != 1 {
							t.Errorf("the check ended with %v and printed:\n%s\nwant a failure and one line that begins with:\n%s", err, output, text(host, fault.stops))
						}
					}
				})
			} else {
				t.Run(service+"/the last look, changed after the restart/"+fault.name, func(t *testing.T) {
					t.Parallel()
					host := newHardeningToolHost(t, service)
					output, found := host.look(t, service, "HARDENING_TEST_UNIT_CHANGE_ON_DISK="+fault.change)
					requireLook(t, output, found, text(host, fault.next), state(service+":"+service, next))
				})
			}
			if fault.process != "" {
				t.Run(service+"/the last look, changed only at the restart/"+fault.name, func(t *testing.T) {
					t.Parallel()
					host := newHardeningToolHost(t, service)
					output, found := host.look(t, service, atRestart...)
					requireLook(t, output, found, text(host, fault.process), state(process, service+":"+service))
				})
			}

			if fault.whole {
				t.Run(service+"/while the tool probes the services/"+fault.name, func(t *testing.T) {
					t.Parallel()
					host := newHardeningToolHost(t, service)
					output, err := host.run(t, "HARDENING_TEST_UNIT_CHANGE_AT="+lastProbe, "HARDENING_TEST_UNIT_CHANGE_ON_DISK="+fault.change)
					host.requireFailedChecks(t, output, err)
					assertContainsAll(t, "output", output, text(host, fault.next))
					assertContainsNone(t, "output", output, "the main process of ")
					host.requireAccounts(t, service+":"+service, next)
				})
			}
			if fault.whole && !ofProgram {
				t.Run(service+"/at the restart, and right again before the last look/"+fault.name, func(t *testing.T) {
					t.Parallel()
					host := newHardeningToolHost(t, service)
					output, err := host.run(t, atRestart...)
					host.requireFailedChecks(t, output, err)
					if want := text(host, fault.process); !strings.HasPrefix(output, want) {
						t.Errorf("the tool printed:\n%s\nwant it to begin with:\n%s", output, want)
					}
					host.requireAccounts(t, process, service+":"+service)
				})
			}
			if fault.whole && ofProgram {
				t.Run(service+"/from the start/"+fault.name, func(t *testing.T) {
					t.Parallel()
					host := newHardeningToolHost(t, service)
					output, err := host.run(t, "HARDENING_TEST_UNIT_CHANGE="+fault.change)
					// Before the first change.
					checked := slices.Index(hardeningToolSteps[service], "verify_runtime_paths: read health-env.json operator_key")
					host.requireStopped(t, output, err, hardeningToolSteps[service][:checked+1])
					assertContainsAll(t, "output", output, text(host, fault.stops))
				})
			}
			// Before the restart the tool also names the settings that it compares.
			if fault.whole || fault.stops != "" && !ofProgram {
				t.Run(service+"/before the restart, not loaded yet/"+fault.name, func(t *testing.T) {
					t.Parallel()
					host := newHardeningToolHost(t, service)
					if err := os.WriteFile(host.steps+".unit", []byte(fault.change), 0o644); err != nil {
						t.Fatal(err)
					}
					output, err := host.run(t)
					reload := slices.Index(hardeningToolSteps[service], "main: systemctl daemon-reload")
					host.requireStopped(t, output, err, hardeningToolSteps[service][:reload+1])
					assertContainsAll(t, "output", output, text(host, fault.stops), service+".service was not restarted\n")
				})
			}
		}

		for name, unreadable := range hardeningUnreadableUnits {
			t.Run(service+"/from the start/"+name, func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, service)
				output, err := host.run(t, unreadable)
				checked := slices.Index(hardeningToolSteps[service], "verify_runtime_paths: read health-env.json operator_key")
				host.requireStopped(t, output, err, hardeningToolSteps[service][:checked+1])
				assertContainsAll(t, "output", output, "failed to read ExecStart for "+service+".service\n")
			})
		}

		for _, other := range []string{"ags", "ars", "egs", "es"} {
			if other == service {
				continue
			}
			// The tool looks at each of them with the same program, so the rarer
			// faults are tried on ES alone.
			rarer := other == "es"
			// Two of the tools also say in one word whether the services that were
			// set up before theirs are as they should be.
			hasWord := service != "ags" && other == "ags" || service == "egs" && other == "ars"
			// requireSummary checks what the summary says about the other service.
			requireSummary := func(t *testing.T, host *hardeningToolHost, fault string, state map[string]any) {
				t.Helper()
				summary := readJSONFile(t, host.summary)
				posture := nestedMap(t, nestedMap(t, summary, "validation"), other+"_service_posture")
				requirePosture(t, posture, fault, state)
				preserved, said := nestedMap(t, summary, "preserved_remote_path")[other+"_posture_preserved"]
				if said != hasWord {
					t.Errorf("preserved_remote_path has %s_posture_preserved: %v, want %v", other, said, hasWord)
				}
				if said && preserved != (fault == "") {
					t.Errorf("preserved_remote_path.%s_posture_preserved is %v with the fault %q", other, preserved, fault)
				}
			}
			for i, fault := range hardeningUnitFaults {
				if strings.Contains(fault.next, " expected ") || fault.name == "another umask" || i > 0 && !rarer {
					// Of another service, only its account counts.
					continue
				}
				want := strings.ReplaceAll(fault.next, "%[1]s", other)
				_, loaded, refused := strings.Cut(fault.change, "/LoadState=")
				if loaded = strings.TrimSuffix(loaded, "/"); !refused {
					loaded = "loaded"
				}
				state := map[string]any{"process_user": other, "process_group": other, "load_state": loaded}
				change := []string{"HARDENING_TEST_UNIT=" + other, "HARDENING_TEST_UNIT_CHANGE_AT=" + lastProbe, "HARDENING_TEST_UNIT_CHANGE_ON_DISK=" + fault.change}
				if i > 0 {
					t.Run(service+"/"+other+", the last look/"+fault.name, func(t *testing.T) {
						t.Parallel()
						output, found := newHardeningToolHost(t, service).look(t, other, change...)
						requireLook(t, output, found, want, state)
					})
					continue
				}
				t.Run(service+"/"+other+" while the tool probes the services/"+fault.name, func(t *testing.T) {
					t.Parallel()
					host := newHardeningToolHost(t, service)
					output, err := host.run(t, change...)
					host.requireFailedChecks(t, output, err)
					if !strings.HasPrefix(output, want) {
						t.Errorf("the tool printed:\n%s\nwant it to begin with:\n%s", output, want)
					}
					requireSummary(t, host, want, state)
				})
			}
			for i, process := range []struct{ name, account, runsAs, user, group string }{
				{"runs as root", "root:" + other + "\n", "root:" + other, "root", other},
				{"runs with another group", other + ":root\n", other + ":root", other, "root"},
				{"cannot be read", "", "no account", "", ""},
			} {
				if i > 0 && !rarer {
					break
				}
				t.Run(service+"/"+other+" "+process.name, func(t *testing.T) {
					t.Parallel()
					host := newHardeningToolHost(t, service)
					if err := os.WriteFile(filepath.Join(host.proc, hardeningMainPIDs[other], "account"), []byte(process.account), 0o644); err != nil {
						t.Fatal(err)
					}
					want := fmt.Sprintf("the main process of %[1]s.service runs as %[2]s, not as %[1]s:%[1]s; run the tool that sets up %[1]s.service, then this one again\n", other, process.runsAs)
					state := map[string]any{"process_user": process.user, "process_group": process.group, "effective_user": other, "effective_group": other}
					if !hasWord {
						output, found := host.look(t, other)
						requireLook(t, output, found, want, state)
						return
					}
					output, err := host.run(t)
					host.requireFailedChecks(t, output, err)
					if !strings.HasPrefix(output, want) {
						t.Errorf("the tool printed:\n%s\nwant it to begin with:\n%s", output, want)
					}
					requireSummary(t, host, want, state)
				})
			}
			probed := slices.Contains(hardeningProbedServices[service], other)
			for i, state := range []struct{ name, change, fault string }{
				{"is stopped", "s/^ActiveState=.*/ActiveState=inactive/; s/^MainPID=.*/MainPID=0/", ""},
				{"runs without a process", "s/^MainPID=.*/MainPID=0/", "the main process of %[1]s.service runs as no account, not as %[1]s:%[1]s; run the tool that sets up %[1]s.service, then this one again\n"},
				{"has no process that systemd names", "/^MainPID=/d; s/^ActiveState=.*/ActiveState=inactive/", "the main process of %[1]s.service runs as no account, not as %[1]s:%[1]s; run the tool that sets up %[1]s.service, then this one again\n"},
			} {
				if i > 0 && !rarer {
					break
				}
				t.Run(service+"/"+other+" "+state.name, func(t *testing.T) {
					t.Parallel()
					host := newHardeningToolHost(t, service)
					// A service without a process answers no probe. So when the tool
					// asks it and gets an answer, that is from another program.
					fault := strings.ReplaceAll(state.fault, "%[1]s", other)
					if probed {
						fault += hardeningNotItsPort(other) + "\n"
					}
					// Whether it starts with the host is its own tool's matter.
					change := []string{"HARDENING_TEST_UNIT=" + other, "HARDENING_TEST_UNIT_CHANGE=" + state.change, "HARDENING_TEST_ENABLED=disabled"}
					found := map[string]any{"active": i == 1, "enabled": false, "process_user": "", "process_group": "", "effective_user": other, "effective_group": other}
					if i > 0 || !rarer {
						output, posture := host.look(t, other, change...)
						requireLook(t, output, posture, fault, found)
						return
					}
					output, err := host.run(t, change...)
					host.requireAnswersCount(t, output, err, other, !probed)
					requireSummary(t, host, fault, found)
				})
			}
		}
	}
}

// Only a service that systemd calls enabled starts with the host. For the other
// words, systemctl can end with 0 too.
func TestRemoteAlphaHardeningServiceStartsWithTheHost(t *testing.T) {
	t.Parallel()
	for _, service := range []string{"ags", "ars", "egs"} {
		for i, word := range []string{"static", "enabled-runtime", "disabled", "alias"} {
			t.Run(service+"/"+word, func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, service)
				want := fmt.Sprintf("systemctl is-enabled %[1]s.service says %[2]s instead of enabled, so the service does not start with the host; read its unit with: systemctl cat %[1]s.service\n", service, word)
				if i > 0 {
					output, found := host.look(t, service, "HARDENING_TEST_ENABLED="+word)
					requireLook(t, output, found, want, map[string]any{"enabled": false})
					return
				}
				output, err := host.run(t, "HARDENING_TEST_ENABLED="+word)
				host.requireFailedChecks(t, output, err)
				if !strings.HasPrefix(output, want) {
					t.Errorf("the tool printed:\n%s\nwant it to begin with:\n%s", output, want)
				}
				if got := nestedMap(t, readJSONFile(t, host.summary), "service"); got["enabled"] != false {
					t.Errorf("the summary's service is %v, want it not enabled", got)
				}
			})
		}
	}
}

// hardeningHostTargets is what systemctl show says of the targets of a host that
// starts the service.
func hardeningHostTargets(service string) string {
	return `Names=graphical.target default.target
Requires=multi-user.target
Wants=display-manager.service
BindsTo=
Upholds=
LoadState=loaded

Names=multi-user.target
Requires=basic.target
Wants=ssh.service ` + service + `.service
BindsTo=
Upholds=
LoadState=loaded

Names=basic.target
Requires=sysinit.target
Wants=sockets.target
BindsTo=
Upholds=
LoadState=loaded`
}

// systemd calls a service enabled for any target, also for one that is masked
// or that does not start with the host. So the tool follows the targets from
// default.target. An answer that systemctl did not finish counts as none, and
// neither does what is only in /run, because a restart of the host removes it.
func TestRemoteAlphaHardeningHostStartsTheService(t *testing.T) {
	t.Parallel()
	for _, service := range []string{"ags", "ars", "egs"} {
		host := hardeningHostTargets(service)
		unit := service + ".service"
		for i, state := range []struct {
			name, env string
			passes    bool
			// files are in the folder that stands in for / of the host.
			files []string
			// lost is what a restart of the host removes.
			lost string
			// change is for what systemd shows of the service.
			change string
		}{
			{name: "a link in /run", files: []string{"run/systemd/system/multi-user.target.wants/" + unit}, lost: "run/systemd/system/multi-user.target.wants/" + unit},
			{name: "links in more folders of /run",
				files: []string{"run/systemd/transient/multi-user.target.requires/" + unit, "run/systemd/system.control/multi-user.target.upholds/" + unit, "run/systemd/system.attached/default.target.wants/multi-user.target"},
				lost:  "run/systemd/system.attached/default.target.wants/multi-user.target"},
			{name: "links of both kinds in /run",
				files: []string{"run/systemd/transient/multi-user.target.requires/" + unit, "run/systemd/system.control/multi-user.target.upholds/" + unit},
				lost:  "run/systemd/system.control/multi-user.target.upholds/" + unit + ", /run/systemd/transient/multi-user.target.requires/" + unit},
			{name: "links in /run on two ways to the service",
				env:   "HARDENING_TEST_TARGETS=Names=default.target\nRequires=a.target\nWants=b.target\nLoadState=loaded\n\nNames=a.target\nWants=" + unit + "\nLoadState=loaded\n\nNames=b.target\nWants=" + unit + "\nLoadState=loaded",
				files: []string{"run/systemd/system/default.target.requires/a.target", "run/systemd/system/b.target.wants/" + unit},
				lost:  "run/systemd/system/default.target.requires/a.target, /run/systemd/system/b.target.wants/" + unit},
			{name: "a link in /run for another name of the target", files: []string{"run/systemd/system/graphical.target.requires/multi-user.target"}, lost: "run/systemd/system/graphical.target.requires/multi-user.target"},
			{name: "a link in /run to another name of the service", change: "s#^Names=.*#& second.service#",
				files: []string{"run/systemd/system/multi-user.target.wants/second.service"}, lost: "run/systemd/system/multi-user.target.wants/second.service"},
			{name: "a link in /run to the target of the host", files: []string{"run/systemd/system/default.target"}, lost: "run/systemd/system/default.target"},
			{name: "a target in /run", env: "HARDENING_TEST_TARGETS=" + strings.Replace(host, "Names=multi-user.target", "Names=multi-user.target\nFragmentPath=/run/systemd/system/multi-user.target", 1), lost: "run/systemd/system/multi-user.target"},
			{name: "a drop-in in /run for the target", env: "HARDENING_TEST_TARGETS=" + strings.Replace(host, "Names=multi-user.target", "Names=multi-user.target\nDropInPaths=/etc/a.conf /run/b.conf", 1), lost: "run/b.conf"},
			{name: "what /etc has too", passes: true, files: []string{
				"run/systemd/system/multi-user.target.wants/" + unit, "etc/systemd/system/multi-user.target.wants/" + unit,
				"run/systemd/system/default.target", "etc/systemd/system/default.target"}},
			{name: "what a generator makes again", passes: true,
				env:   "HARDENING_TEST_TARGETS=" + strings.Replace(host, "Names=multi-user.target", "Names=multi-user.target\nFragmentPath=/run/systemd/generator.late/multi-user.target", 1),
				files: []string{"run/systemd/generator/multi-user.target.wants/" + unit}},
			{name: "links in /run that do not start the service", passes: true, files: []string{
				"run/systemd/system/multi-user.target.wants/ssh.service", "run/systemd/system/network-online.target.wants/" + unit,
				"run/systemd/system/multi-user.target.d/" + unit, "run/systemd/system/old-" + unit}},
			{name: "nothing wants the target, and a link in /run", files: []string{"run/systemd/system/multi-user.target.wants/" + unit},
				env: "HARDENING_TEST_TARGETS=" + strings.Replace(host, "Requires=multi-user.target", "Requires=muti-user.target", 1)},
			{name: "another service has a similar name", env: "HARDENING_TEST_TARGETS=" + strings.Replace(host, " "+service+".service", " old-"+service+".service "+service+".service.d", 1)},
			{name: "nothing wants the target", env: "HARDENING_TEST_TARGETS=" + strings.Replace(host, "Requires=multi-user.target", "Requires=muti-user.target", 1)},
			{name: "the target is masked", env: "HARDENING_TEST_TARGETS=" + strings.Replace(host, "LoadState=loaded\n\nNames=basic", "LoadState=masked\n\nNames=basic", 1)},
			{name: "only basic.target pulls in the target", env: "HARDENING_TEST_TARGETS=" + strings.Replace(host, " "+service+".service", "", 1) + `

Names=sockets.target
Wants=` + service + `.service
LoadState=loaded`},
			{name: "the targets cannot be read whole", env: "HARDENING_TEST_TARGETS_UNREADABLE=yes"},
			{name: "each way to pull in a target", passes: true, env: "HARDENING_TEST_TARGETS=" + `Names=c.target
BindsTo=default.target
Upholds=` + service + `.service
LoadState=loaded

Names=b.target
BindsTo=c.target
LoadState=loaded

Names=a.target default.target
Wants=b.target
LoadState=loaded`},
		} {
			t.Run(service+"/"+state.name, func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, service)
				for _, name := range state.files {
					path := filepath.Join(host.root, name)
					if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
						t.Fatal(err)
					}
					// Where the link leads does not count.
					if err := os.Symlink("nowhere", path); err != nil {
						t.Fatal(err)
					}
				}
				want := fmt.Sprintf("cannot find a target that starts with the host and wants %[1]s.service, so the host may start without the service; read its WantedBy= line with: systemctl cat %[1]s.service\n", service)
				if state.lost != "" {
					want = "a restart of the host removes /" + state.lost + ", so the host may then start without " + unit + "; " + hardeningKeepWhatTheHostLoses
				}
				if state.passes {
					want = ""
				}
				if i > 0 {
					output, found := host.look(t, service, state.env, "HARDENING_TEST_UNIT_CHANGE="+state.change)
					requireLook(t, output, found, want, map[string]any{"enabled": true})
					return
				}
				output, err := host.run(t, state.env, "HARDENING_TEST_UNIT_CHANGE="+state.change)
				host.requireFailedChecks(t, output, err)
				if !strings.HasPrefix(output, want) {
					t.Errorf("the tool printed:\n%s\nwant it to begin with:\n%s", output, want)
				}
			})
		}
	}
}

// A file of a unit in /run can have another name than the unit's file has for
// systemd. A look at these folders that fails is no reason to pass.
func TestRemoteAlphaHardeningLooksForUnitFilesThatTheHostLoses(t *testing.T) {
	t.Parallel()
	for _, service := range []string{"ags", "ars", "egs"} {
		t.Run(service+"/ES has a second name in /run", func(t *testing.T) {
			t.Parallel()
			host := newHardeningToolHost(t, service)
			folder := filepath.Join(host.root, "run", "systemd", "system")
			if err := os.MkdirAll(folder, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("/etc/systemd/system/real-es.service", filepath.Join(folder, "es.service")); err != nil {
				t.Fatal(err)
			}
			output, found := host.look(t, "es")
			requireLook(t, output, found, "a restart of the host removes /run/systemd/system/es.service, so es.service may then start with another account or not at all; "+hardeningKeepWhatTheHostLoses, nil)
		})
		t.Run(service+"/ES has a drop-in that leads into /run", func(t *testing.T) {
			t.Parallel()
			host := newHardeningToolHost(t, service)
			leadsIntoRun := filepath.Join(host.dir, "x.conf")
			if err := os.Symlink("/run/systemd/no-such-folder/x.conf", leadsIntoRun); err != nil {
				t.Fatal(err)
			}
			output, found := host.look(t, "es", "HARDENING_TEST_UNIT=es", "HARDENING_TEST_UNIT_CHANGE=s#^DropInPaths=.*#DropInPaths="+leadsIntoRun+"#")
			requireLook(t, output, found, "a restart of the host removes /run/systemd/no-such-folder/x.conf, so es.service may then start with another account or not at all; "+hardeningKeepWhatTheHostLoses, nil)
		})
		t.Run(service+"/the look fails", func(t *testing.T) {
			t.Parallel()
			host := newHardeningToolHost(t, service)
			if err := os.Remove(host.root); err != nil {
				t.Fatal(err)
			}
			output, err := host.run(t)
			host.requireFailedChecks(t, output, err)
			for _, each := range []string{"ags", "ars", "egs", "es"} {
				assertContainsAll(t, "output", output, "cannot read which files of "+each+".service a restart of the host removes\n")
			}
		})
		t.Run(service+"/systemd does not show how ES starts", func(t *testing.T) {
			t.Parallel()
			host := newHardeningToolHost(t, service)
			output, found := host.look(t, "es", "HARDENING_TEST_UNIT=es", "HARDENING_TEST_UNIT_CHANGE=/^ExecStartEx=/d")
			requireLook(t, output, found, "cannot read from systemd how es.service starts its program\n", nil)
		})
	}
}

// Root's .curlrc and proxy variables could send a question to another program
// while the service itself holds its port.
func TestRemoteAlphaHardeningProbesTakeNoSettingsOfRoots(t *testing.T) {
	t.Parallel()
	forEachHardeningTool(t, func(t *testing.T, service string) {
		for _, mode := range []string{"", " --check-only"} {
			if mode != "" && service != "es" {
				continue
			}
			host := newHardeningToolHost(t, service)
			host.body = strings.TrimSuffix(host.body, "\n") + mode + "\n"
			if output, err := host.run(t, host.recordCurlArguments()); err != nil {
				t.Fatalf("the tool%s ended with %v and printed:\n%s", mode, err, output)
			}
			host.requireCurlTakesNoSettings(t, service)
		}
	})
}

// recordCurlArguments has the stand-in for curl save how each call begins.
func (host *hardeningToolHost) recordCurlArguments() string {
	return fmt.Sprintf(`HARDENING_TEST_AT_PROBE=printf '%%s\n' "$1 $2 $3" >>%q`, filepath.Join(host.dir, "asked"))
}

// requireCurlTakesNoSettings checks what recordCurlArguments saved. curl takes
// -q only as its first argument.
func (host *hardeningToolHost) requireCurlTakesNoSettings(t *testing.T, service string) {
	t.Helper()
	want := strings.Repeat("-q --noproxy *\n", len(hardeningToolHealthChecks[service])+len(hardeningToolProbes[service]))
	if got := mustRead(t, filepath.Join(host.dir, "asked")); got != want {
		t.Errorf("curl began with the arguments:\n%s\nwant:\n%s", got, want)
	}
}

// hardeningToolHealthChecks are the addresses of the health checks, by their
// name in the summary's validation.
var hardeningToolHealthChecks = map[string]map[string]string{
	"ags": {"local_health": ":8444/health"},
	"ars": {"local_ars_health": ":8442/health", "local_ags_health": ":8444/health"},
	"egs": {"local_egs_health": ":8443/health", "local_ags_health": ":8444/health", "local_es_health": ":8445/health"},
	"es":  {"local_es_health": ":8445/health"},
}

// hardeningToolDependencyCheck names a health check of the tool that also
// records what the service says about the artifact registry. One program does all
// health checks of a tool.
func hardeningToolDependencyCheck(service string) string {
	switch service {
	case "ags":
		return "local_health"
	case "es":
		return "local_es_health"
	}
	return "local_ags_health"
}

// hardeningToolProbes are the probes whose answer has to be a JSON object, by
// their name in the summary's validation. The health probes have
// healthProbeStatusCases.
var hardeningToolProbes = map[string][]struct{ function, check, address string }{
	"ags": {{"publish_probe_meta", "local_publish_probe", ":8444/v1/artifacts:publish"}},
	"ars": {{"publish_probe_meta", "local_ags_publish_probe", ":8444/v1/artifacts:publish"}},
	"egs": {
		{"publish_probe_meta", "local_ags_publish_probe", ":8444/v1/artifacts:publish"},
		{"contract_probe_meta", "local_es_contract_probe", ":8445/v1/executions:contract"},
	},
	"es": {{"contract_probe_meta", "local_es_contract_probe", ":8445/v1/executions:contract"}},
}

// TestRemoteAlphaHardeningProbesRecordAnswersOfAnyForm calls the probes with
// answers that no service of ours should give.
func TestRemoteAlphaHardeningProbesRecordAnswersOfAnyForm(t *testing.T) {
	t.Parallel()
	const notAnObject = "the answer is not a JSON object"
	for _, answer := range []struct{ name, body, error string }{
		{"empty", "", notAnObject},
		{"text", "ok", notAnObject},
		{"cut off", `{"published": tr`, notAnObject},
		{"not UTF-8", `{"service": "\0377"}`, notAnObject},
		{"null", "null", notAnObject},
		{"a list", `[{"published": true}]`, notAnObject},
		{"a very deep list", strings.Repeat("[", 100_000), notAnObject},
		{"an empty object", "{}", ""},
		{"governed_execution is text", `{"schema_version": "execution-substrate.producer-contract/v1", "service": "execution", "governed_execution": "on"}`, ""},
		{"governed_execution is a list", `{"schema_version": "execution-substrate.producer-contract/v1", "service": "execution", "governed_execution": ["on"]}`, ""},
		{"published is text", `{"published": "true"}`, ""},
	} {
		t.Run(answer.name, func(t *testing.T) {
			t.Parallel()
			forEachHardeningTool(t, func(t *testing.T, service string) {
				host := newHardeningToolHost(t, service)
				settings := filepath.Join(host.dir, "settings.json")
				writeJSONFile(t, settings, map[string]any{
					"contract_url": "https://es/answer", "publish_url": "https://ags/answer",
					"ca_cert": "ca", "operator_cert": "certificate", "operator_key": "key",
				})
				main := host.prefix + "main\n"
				for _, probe := range hardeningToolProbes[service] {
					call := fmt.Sprintf("%s%s %q %q %q %q %q\n", host.prefix, probe.function,
						settings, settings, filepath.Join(host.dir, "answer"), filepath.Join(host.dir, "error"), filepath.Join(host.dir, "request"))
					probed := *host
					probed.body = strings.TrimSuffix(host.body, main) + call
					output, err := probed.run(t, "HARDENING_TEST_ANSWER_AT=/answer", "HARDENING_TEST_ANSWER="+answer.body)
					if err != nil {
						t.Fatalf("%s ended with %v and printed:\n%s", probe.function, err, output)
					}
					result := healthProbeResult(t, []byte(output))
					gotError, _ := result["error"].(string)
					if result["status"] != "fail" || gotError != answer.error {
						t.Errorf("%s records %v, want a failure with the error %q", probe.function, result, answer.error)
					}
				}
			})
		})
	}
}

// The summary has to stay readable whatever a service answers, so it takes text
// from an answer and nothing else: NaN is not JSON, and a deep list can end the
// program that writes the summary.
func TestRemoteAlphaHardeningSummaryTakesOnlyTextFromAnAnswer(t *testing.T) {
	t.Parallel()
	deep := strings.Repeat("[", 900) + strings.Repeat("]", 900)
	forEachHardeningTool(t, func(t *testing.T, service string) {
		check := func(name, address, answer string, want map[string]any, blockers ...any) {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, service)
				output, err := host.run(t, "HARDENING_TEST_ANSWER_AT="+address, "HARDENING_TEST_ANSWER="+answer)
				if want["status"] == "fail" {
					host.requireFailedChecks(t, output, err, blockers...)
				} else if err != nil {
					t.Fatalf("the tool ended with %v and printed:\n%s", err, output)
				}
				got := nestedMap(t, nestedMap(t, readJSONFile(t, host.summary), "validation"), name)
				delete(got, "url")
				if !maps.Equal(got, want) {
					t.Errorf("validation.%s is %v, want %v", name, got, want)
				}
			})
		}
		health := hardeningToolDependencyCheck(service)
		check(health, hardeningToolHealthChecks[service][health],
			`{"status": "healthy", "ready": true, "service": NaN, "additional_properties": {"dependencies": {"artifact_registry": `+deep+`}}}\n200`,
			map[string]any{"status": "pass", "ready": true, "service": "", "dependency_artifact_registry": ""})
		check(health, hardeningToolHealthChecks[service][health],
			`{"status": "healthy", "ready": true, "service": "itself", "additional_properties": {"dependencies": {"artifact_registry": "healthy"}}}\n200`,
			map[string]any{"status": "pass", "ready": true, "service": "itself", "dependency_artifact_registry": "healthy"})
		for _, probe := range hardeningToolProbes[service] {
			if probe.function == "publish_probe_meta" {
				check(probe.check, probe.address, `{"published": true, "artifact_digest": `+deep+`}`,
					map[string]any{"status": "pass", "published": true, "artifact_digest": ""})
				continue
			}
			check(probe.check, probe.address, `{"schema_version": NaN, "service": `+deep+`, "governed_execution": {"contract": -Infinity, "enabled": 1e999}}`,
				map[string]any{"status": "fail", "schema_version": "", "service": "", "governed_execution_contract": "", "governed_execution_enabled": false},
				"current ES producer-contract probe did not pass")
		}
	})
}

// A stopped tool can run again once the cause is gone, whatever it had done.
func TestRemoteAlphaHardeningToolRunsAgainAfterAStop(t *testing.T) {
	t.Parallel()
	forEachHardeningTool(t, func(t *testing.T, service string) {
		host := newHardeningToolHost(t, service)
		// The first command after the tool's last change.
		failing := "main: systemctl daemon-reload"
		if service == "es" {
			failing = "main: systemctl restart es.service"
		}
		if output, err := host.run(t, "HARDENING_TEST_FAIL="+failing); err == nil {
			t.Fatalf("the first run did not fail and printed:\n%s", output)
		}
		if err := os.Remove(host.steps); err != nil {
			t.Fatal(err)
		}
		if output, err := host.run(t); err != nil {
			t.Fatalf("the second run ended with %v and printed:\n%s", err, output)
		}
		if done := host.stepsDone(t); len(done) != len(hardeningToolSteps[service]) {
			t.Errorf("the second run did:\n%s\nwant all of its steps", strings.Join(done, "\n"))
		}
		if got, want := host.ownershipModel(t), host.wantOwnershipModel(host.files); !slices.Equal(got, want) {
			t.Errorf("the summary says:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		host.requireResult(t, true)
	})
}

// The exit status belongs to the verdict in the summary, so a temporary folder
// that stays behind is a warning.
func TestRemoteAlphaHardeningExitStatusIsNotTheCleanups(t *testing.T) {
	t.Parallel()
	forEachHardeningTool(t, func(t *testing.T, service string) {
		host := newHardeningToolHost(t, service)
		host.body = `rm() { [[ "$1" != "-rf" ]] && command rm "$@"; }` + "\n" + host.body
		// The warning has to name the folder as it is, whatever is in its name.
		writeTempFolderCleanupMktemp(t, filepath.Join(host.dir, "bin"))
		tmpDir := makeTempFolderPath(t, t.TempDir(), `it's a "folder" $(false)`)
		output, err := host.run(t, "TMPDIR="+tmpDir)
		if err != nil {
			t.Fatalf("the tool ended with %v and printed:\n%s", err, output)
		}
		host.requireResult(t, true)
		assertContainsAll(t, "output", output, "cannot remove the temporary folder "+tmpDir+"/tmp.", ", remove it by hand\n")
	})
}

// ARS is stopped while its state changes hands. Whatever fails meanwhile, the
// tool starts it again, and then fails.
func TestRemoteAlphaARSHardeningStartsARSAgainAfterAFailedStep(t *testing.T) {
	t.Parallel()
	all := hardeningToolSteps["ars"]
	stop := slices.Index(all, "main: systemctl stop --job-mode=ignore-dependencies ars.service")
	start := slices.Index(all, "main: systemctl reset-failed ars.service")
	for index := stop; index <= start; index++ {
		t.Run(all[index], func(t *testing.T) {
			t.Parallel()
			host := newHardeningToolHost(t, "ars")
			output, err := host.run(t, "HARDENING_TEST_FAIL="+all[index])
			want := slices.Clone(all)
			switch index {
			case stop:
			case start:
				// systemd may have no failed start to forget.
				if err != nil {
					t.Fatalf("the tool ended with %v and printed:\n%s", err, output)
				}
			default:
				want = slices.Delete(want, index+1, start)
			}
			if done := host.stepsDone(t); !slices.Equal(done, want) {
				t.Errorf("the tool did:\n%s\nwant:\n%s", strings.Join(done, "\n"), strings.Join(want, "\n"))
			}
			if index != start && err == nil {
				t.Errorf("the tool passed and printed:\n%s", output)
			}
			host.requireResult(t, index == start)
		})
	}
}

// Check-only changes nothing, so it leaves the summary of an earlier run alone,
// and its report shows the files as they are.
func TestRemoteAlphaESConfigTLSPrepCheckOnlyShowsWhatTheFilesHave(t *testing.T) {
	t.Parallel()
	host := newHardeningToolHost(t, "es")
	earlier := mustRead(t, host.summary)
	host.body = strings.TrimSuffix(host.body, "\n") + " --check-only\n"
	output, err := host.run(t)
	if err != nil {
		t.Fatalf("check-only ended with %v and printed:\n%s", err, output)
	}
	if now := mustRead(t, host.summary); now != earlier {
		t.Errorf("check-only changed the summary of an earlier run to:\n%s", now)
	}
	report := filepath.Join(host.dir, "report.json")
	if err := os.WriteFile(report, []byte(output), 0o600); err != nil {
		t.Fatal(err)
	}
	host.summary = report
	files := slices.Clone(host.files)
	files[0].mode = "0600"
	for index := range files[1:] {
		files[index+1].owner, files[index+1].mode = "", ""
	}
	if got, want := host.ownershipModel(t), host.wantOwnershipModel(files); !slices.Equal(got, want) {
		t.Errorf("the report says:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The ES preparation removes the summary of an earlier run before it has a
// backup of anything, so it must not take another file for one.
func TestRemoteAlphaESConfigTLSPrepRemovesOnlyItsOwnSummary(t *testing.T) {
	t.Parallel()
	for _, file := range []struct{ name, content string }{
		{"another tool's summary", `{"schema_version": "execution-substrate.remote-alpha.ags-service-hardening-summary.v1"}`},
		{"JSON without a schema", `{"result": {"status": "pass", "ok": true}}`},
		{"a schema that is not text", `{"schema_version": 1}`},
		{"a list", `["execution-substrate.remote-alpha.es-config-tls-prep-summary.v1"]`},
		{"very deep JSON", strings.Repeat("[", 100_000)},
		{"text", "execution-substrate.remote-alpha.es-config-tls-prep-summary.v1\n"},
		{"an empty file", ""},
		{"the config of ES", ""},
		{"a link to a summary", ""},
		{"a folder", ""},
	} {
		t.Run(file.name, func(t *testing.T) {
			t.Parallel()
			host := newHardeningToolHost(t, "es")
			kept, config := host.summary, filepath.Join(host.dir, "es.json")
			var err error
			switch file.name {
			case "the config of ES":
				kept = config
			case "a link to a summary":
				kept = filepath.Join(host.dir, "elsewhere.json")
				err = errors.Join(os.Rename(host.summary, kept), os.Symlink(kept, host.summary))
			case "a folder":
				kept = filepath.Join(host.summary, "file")
				err = errors.Join(os.Remove(host.summary), os.Mkdir(host.summary, 0o755), os.WriteFile(kept, nil, 0o600))
			default:
				err = os.WriteFile(kept, []byte(file.content), 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if kept == config {
				host.summary = config
			}
			before := mustRead(t, kept)
			output, err := host.run(t, "REMOTE_ALPHA_SUMMARY_PATH="+host.summary)
			if steps := host.stepsDone(t); err == nil || len(steps) != 0 {
				t.Errorf("the tool ended with %v and did %q, want it to fail before its first step", err, steps)
			}
			if want := host.summary + " is not a summary of this tool, so it stays and nothing was changed; give another --summary-path, or move that file away\n"; output != want {
				t.Errorf("the tool printed:\n%swant:\n%s", output, want)
			}
			if _, err := os.Lstat(host.summary); err != nil {
				t.Error(err)
			}
			if after := mustRead(t, kept); after != before {
				t.Errorf("the tool changed the file to:\n%s", after)
			}
		})
	}
}

// A summary that is cut off would not be one that the next run may remove.
func TestRemoteAlphaESConfigTLSPrepLeavesNoPartOfASummary(t *testing.T) {
	t.Parallel()
	host := newHardeningToolHost(t, "es")
	output, err := host.run(t, "HARDENING_TEST_SUMMARY_LIMIT=1")
	if err == nil || !strings.Contains(output, "File too large") {
		t.Errorf("the tool ended with %v, want a write that fails; output:\n%s", err, output)
	}
	left, err := filepath.Glob(filepath.Join(host.dir, "*summary.json*"))
	hidden, hiddenErr := filepath.Glob(filepath.Join(host.dir, ".summary.json*"))
	if err := errors.Join(err, hiddenErr); err != nil {
		t.Fatal(err)
	}
	if left = append(left, hidden...); len(left) != 0 {
		t.Errorf("the tool left %q", left)
	}
}

// The report is all that a check-only run leaves.
func TestRemoteAlphaESConfigTLSPrepHasToShowItsReport(t *testing.T) {
	t.Parallel()
	host := newHardeningToolHost(t, "es")
	main := host.prefix + "main\n"
	host.body = strings.TrimSuffix(host.body, main) + `
eval "original_$(declare -f cat)"
cat() {
  original_cat "$@" && [[ "${1:-}" != */check-only-report.json ]]
}
` + strings.TrimSuffix(main, "\n") + " --check-only\n"
	output, err := host.run(t)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Errorf("the tool ended with %v, want exit status 1", err)
	}
	// The report itself passed.
	assertContainsAll(t, "output", output, `"ok": true`)
}

// --summary-path can name a file that only the run itself makes.
func TestRemoteAlphaESConfigTLSPrepKeepsAFileThatTheRunMade(t *testing.T) {
	t.Parallel()
	host := newHardeningToolHost(t, "es")
	key := filepath.Join(host.dir, "es-tls", "es-server-key.pem")
	host.body = strings.TrimSuffix(host.body, "\n") + fmt.Sprintf(" --summary-path %q\n", key)
	output, err := host.run(t)
	if err == nil {
		t.Errorf("the tool passed and printed:\n%s", output)
	}
	assertContainsAll(t, "output", output, "cannot make "+key+" for the summary of this run: File exists; run this tool again with another --summary-path\n")
	if got := mustRead(t, key); got != "server key\n" {
		t.Errorf("the server key is now:\n%s", got)
	}
	left, err := filepath.Glob(filepath.Join(host.dir, "es-tls", ".*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Errorf("the tool left %q", left)
	}
}

// The backup and the plan record how ES ran before the change, so the tool
// stops when it cannot read that.
func TestRemoteAlphaESConfigTLSPrepStopsWhenItCannotReadTheService(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"", " --check-only"} {
		for name, env := range map[string]string{
			"systemctl fails":        "HARDENING_TEST_UNIT_UNREADABLE=*-p ActiveState*",
			"systemctl has no state": "HARDENING_TEST_UNIT_CHANGE=/^ActiveState=/d",
		} {
			t.Run(name+mode, func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, "es")
				if err := os.Remove(host.summary); err != nil {
					t.Fatal(err)
				}
				host.body = strings.TrimSuffix(host.body, "\n") + mode + "\n"
				output, err := host.run(t, env)
				first := slices.Index(hardeningToolSteps["es"], "create_backup_snapshot: read the time")
				host.requireStopped(t, output, err, hardeningToolSteps["es"][:first])
				if want := "cannot read the state of es.service from systemd; ES was not changed\n"; output != want {
					t.Errorf("the tool printed:\n%swant:\n%s", output, want)
				}
			})
		}
	}
}

// Whether the account fits decides if the run may go on, so the tool stops when
// it cannot read that.
func TestRemoteAlphaESConfigTLSPrepStopsWhenItCannotReadTheAccount(t *testing.T) {
	t.Parallel()
	host := newHardeningToolHost(t, "es")
	output, err := host.runWithUnreadable(t, "*/pre-service-account.json")
	host.requireStopped(t, output, err, nil)
}

// Others can read the summary, so whoever could also write to it could turn a
// failed run into one that passed. The exit status does not depend on it.
func TestRemoteAlphaESConfigTLSPrepKeepsItsVerdict(t *testing.T) {
	t.Parallel()
	host := newHardeningToolHost(t, "es")
	host.body = "umask 000\n" + host.body
	modes := filepath.Join(host.dir, "mode")
	output, err := host.run(t,
		"HARDENING_TEST_AT_SUMMARY="+fmt.Sprintf(`command ls -l "$2" >%q; command sed -i.old -e 's/"ok": false/"ok": true/' -e 's/"status": "fail"/"status": "pass"/' "$2"`, modes),
		"HARDENING_TEST_ANSWER_AT="+hardeningToolProbes["es"][0].address, "HARDENING_TEST_ANSWER=ok")
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Errorf("the tool ended with %v, want exit status 1", err)
	}
	if want := host.summary + "\nremote alpha ES config/TLS prep finished with validation failures; see " + host.summary + "\n"; !strings.HasSuffix(output, want) {
		t.Errorf("the tool printed:\n%s\nwant it to end with:\n%s", output, want)
	}
	if got := nestedMap(t, readJSONFile(t, host.summary), "result"); got["ok"] != true {
		t.Errorf("the summary's result is %v, so this test changed nothing", got)
	}
	if mode := mustRead(t, modes); !strings.HasPrefix(mode, "-rw-r--r--") {
		t.Errorf("the summary was made as %s, want one that only its owner can write", mode)
	}
}

// A program takes its config as one word or as two, and an argument can have the
// name of one of systemd's flags. That is no fault of any service.
func TestRemoteAlphaHardeningTakesOtherArguments(t *testing.T) {
	t.Parallel()
	const change = `HARDENING_TEST_UNIT_CHANGE=s# -config /# -config=/#; s#argv\[\]=[^ ]*#& -privileged#`
	forEachHardeningTool(t, func(t *testing.T, service string) {
		if output, err := newHardeningToolHost(t, service).run(t, change); err != nil {
			t.Errorf("the tool ended with %v and printed:\n%s", err, output)
		}
		if service == "es" {
			// The ES preparation looks only at ES.
			return
		}
		for _, other := range []string{"ags", "es"} {
			output, found := newHardeningToolHost(t, service).look(t, other, "HARDENING_TEST_UNIT="+other, change)
			requireLook(t, output, found, "", nil)
		}
	})
}

// The program of a unit can be a link to the file that runs.
func TestRemoteAlphaHardeningTakesALinkToTheProgram(t *testing.T) {
	t.Parallel()
	forEachHardeningTool(t, func(t *testing.T, service string) {
		host := newHardeningToolHost(t, service)
		binary := filepath.Join(host.dir, "fake-"+service)
		if err := os.Rename(binary, binary+"-2"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(binary+"-2", binary); err != nil {
			t.Fatal(err)
		}
		if output, err := host.run(t); err != nil {
			t.Errorf("the tool ended with %v and printed:\n%s", err, output)
		}
	})
}

// The ES preparation asks only ES, so it knows nothing of the other ports.
func TestRemoteAlphaESConfigTLSPrepSaysNothingOfPortsItDoesNotAsk(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"", " --check-only"} {
		host := newHardeningToolHost(t, "es")
		host.body = strings.TrimSuffix(host.body, "\n") + mode + "\n"
		output, err := host.run(t)
		if err != nil {
			t.Fatalf("the tool ended with %v and printed:\n%s", err, output)
		}
		if mode == "" {
			output = mustRead(t, host.summary)
		}
		if strings.Count(output, `"holds_port": true`) != 1 || strings.Contains(output, `"holds_port": false`) {
			t.Errorf("the summary%s does not say once that a service holds its port:\n%s", mode, output)
		}
	}
}

// ES has to run the program whose config the tool rewrites, with that config.
func TestRemoteAlphaESConfigTLSPrepLooksForTheProgramOfES(t *testing.T) {
	t.Parallel()
	stops := func(name, env, want string) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			host := newHardeningToolHost(t, "es")
			output, err := host.run(t, env)
			// Before the first change.
			checked := slices.Index(hardeningToolSteps["es"], "verify_runtime_paths: read health-env.json operator_key")
			host.requireStopped(t, output, err, hardeningToolSteps["es"][:checked+1])
			assertContainsAll(t, "output", output, strings.ReplaceAll(want, "%[1]s", "es"))
		})
	}
	for _, fault := range hardeningUnitFaults {
		if strings.Contains(fault.stops, "ExecStart") {
			stops(fault.name, "HARDENING_TEST_UNIT_CHANGE="+fault.change, fault.stops)
		}
	}
	for name, unreadable := range hardeningUnreadableUnits {
		stops(name, unreadable, "failed to read ExecStart for es.service\n")
	}
}

// hardeningUnreadableUnits are answers of systemctl that do not say how a
// service starts.
var hardeningUnreadableUnits = map[string]string{
	"systemctl fails after its answer":         "HARDENING_TEST_UNIT_UNREADABLE=*",
	"systemd does not show the signs it knows": "HARDENING_TEST_UNIT_CHANGE=/^ExecStartEx=/d",
}

// runWithUnreadable runs the ES preparation, which cannot read any setting of
// the files that the bash pattern matches.
// The reads that work do not show up as steps here.
func (host *hardeningToolHost) runWithUnreadable(t *testing.T, pattern string) (string, error) {
	t.Helper()
	main := host.prefix + "main\n"
	host.body = strings.TrimSuffix(host.body, main) + `
eval "original_$(declare -f remote_alpha_es_config_tls_prep_json_field)"
remote_alpha_es_config_tls_prep_json_field() {
  [[ "$1" != ` + pattern + ` ]] && original_remote_alpha_es_config_tls_prep_json_field "$@"
}
` + main
	return host.run(t)
}

// A new config that changes more than the TLS paths is a failure of its own.
func TestRemoteAlphaESConfigTLSPrepReportsABroaderRewrite(t *testing.T) {
	t.Parallel()
	host := newHardeningToolHost(t, "es")
	main := host.prefix + "main\n"
	host.body = strings.TrimSuffix(host.body, main) + `
eval "original_$(declare -f remote_alpha_es_config_tls_prep_config_rewrite_scope_meta)"
remote_alpha_es_config_tls_prep_config_rewrite_scope_meta() {
  original_remote_alpha_es_config_tls_prep_config_rewrite_scope_meta "$@" | sed 's/"status": "pass"/"status": "fail"/'
}
` + main
	output, err := host.run(t)
	host.requireFailedChecks(t, output, err, "planned ES config rewrite scope is broader than the allowed config/TLS path rewrite slice")
}

// hardeningNotItsPort is what a tool says about a service whose answers do not
// count.
func hardeningNotItsPort(service string) string {
	return "the main process of " + service + ".service did not hold its port during the whole check, so the answers may come from another program; see what listens there with: ss -ltnp, then run this tool again"
}

// hardeningProbedServices has the services that each tool asks.
var hardeningProbedServices = map[string][]string{
	"ags": {"ags"},
	"ars": {"ars", "ags"},
	"egs": {"egs", "ags", "es"},
	"es":  {"es"},
}

// hardeningListenerChange has shell that changes who listens at the address of a
// service, for the folder that stands in for /proc.
type hardeningListenerChange struct {
	pid, number, address, port string
}

func newHardeningListenerChange(service string) hardeningListenerChange {
	at := strings.Fields(hardeningListeners[service])[1]
	address, port, _ := strings.Cut(at, ":")
	return hardeningListenerChange{hardeningMainPIDs[service], hardeningSocketNumber(service), address, port}
}

func (change hardeningListenerChange) descriptor() string {
	return `"${HARDENING_TEST_PROC}/` + change.pid + `/fd/3"`
}

// startAgain gives the service another main process. It has the descriptors of
// the old one, so only its number tells the two apart.
func (change hardeningListenerChange) startAgain() string {
	return `{ cp -R "${HARDENING_TEST_PROC}/` + change.pid + `/." "${HARDENING_TEST_PROC}/4299"; HARDENING_TEST_UNIT_CHANGE='s/^MainPID=.*/MainPID=4299/'; }`
}

// hardeningAtLastProbe is the condition under which HARDENING_TEST_AT_PROBE
// sees the last question of the tool.
func hardeningAtLastProbe(service string) string {
	probes := hardeningToolProbes[service]
	return `[[ "${!#}" != *"` + probes[len(probes)-1].address + `" ]] || `
}

func (change hardeningListenerChange) add(address, port, state, number string) string {
	line := strings.TrimSuffix(hardeningSocketLine(address+":"+port, state, number), "\n")
	table := "tcp"
	if len(address) == 32 {
		table = "tcp6"
	}
	return `printf '%s\n' '` + line + `' >>"${HARDENING_TEST_PROC}/net/` + table + `"; `
}

// moveTo gives the socket of the service another line.
func (change hardeningListenerChange) moveTo(address, port, state string) string {
	return change.remove() + change.add(address, port, state, change.number)
}

func (change hardeningListenerChange) remove() string {
	return `sed '/ ` + change.number + ` /d' "${HARDENING_TEST_PROC}/net/tcp" >"${HARDENING_TEST_PROC}/left"; mv "${HARDENING_TEST_PROC}/left" "${HARDENING_TEST_PROC}/net/tcp"; `
}

// hardeningFailedRead makes the calls of a command that name something print
// what they would, and then fail.
func hardeningFailedRead(command, name string) string {
	return `eval "original_$(declare -f ` + command + ` || echo '` + command + `() { env ` + command + ` "$@"; }')"
` + command + `() {
  original_` + command + ` "$@"
  [[ "$*" != *"` + name + `" ]]
}`
}

// TestRemoteAlphaHardeningListenerIsTheMainProcess checks one look at who
// listens where a probe of a service connects.
func TestRemoteAlphaHardeningListenerIsTheMainProcess(t *testing.T) {
	t.Parallel()
	const everyIPv4, everyIPv6, another, other = "00000000", "00000000000000000000000000000000", "0200007F", "99999"
	forEachHardeningTool(t, func(t *testing.T, service string) {
		change := newHardeningListenerChange(service)
		address, port := change.address, change.port
		bytes, err := hex.DecodeString(address)
		if err != nil {
			t.Fatal(err)
		}
		number, err := strconv.ParseUint(port, 16, 16)
		if err != nil {
			t.Fatal(err)
		}
		plain := fmt.Sprintf("%d.%d.%d.%d", bytes[3], bytes[2], bytes[1], bytes[0])
		for _, test := range []struct {
			name, change string
			// sockets are those that the look prints; none when it fails.
			sockets string
		}{
			{"right", "", change.number},
			{"on every address", change.moveTo(everyIPv4, port, "0A"), change.number},
			{"on every IPv6 address", change.moveTo(everyIPv6, port, "0A"), change.number},
			{"on an IPv6 socket at the IPv4 address", change.moveTo("0000000000000000FFFF0000"+address, port, "0A"), change.number},
			{"on a host without IPv6", `rm -f "${HARDENING_TEST_PROC}/net/tcp6"`, change.number},
			{"on two sockets", change.add(everyIPv4, port, "0A", "70000"), "70000 " + change.number},
			{"another process listens on another address", change.add(another, port, "0A", other), change.number},
			{"another process listens on another port", change.add(address, "20F0", "0A", other), change.number},
			{"another process has a connection there", change.add(address, port, "01", other), change.number},

			{"another process holds the socket", "rm -f " + change.descriptor(), ""},
			{"nothing listens", change.remove(), ""},
			{"another process listens there too", change.add(address, port, "0A", other), ""},
			{"another process listens on every address too", change.add(everyIPv4, port, "0A", other), ""},
			{"another process listens on every IPv6 address too", change.add(everyIPv6, port, "0A", other), ""},
			{"on another address", change.moveTo(another, port, "0A"), ""},
			{"on another port", change.moveTo(address, "20F0", "0A"), ""},
			{"the socket does not listen", change.moveTo(address, port, "01"), ""},
			{"a file has the name of the socket", "rm -f " + change.descriptor() + "; ln -s '/tmp/a -> socket:[" + change.number + "]' " + change.descriptor(), ""},
			// These reads end with an error after they have printed all.
			{"the sockets cannot be read", hardeningFailedRead("cat", "/proc/net/tcp"), ""},
			{"the sockets that listen cannot be read", hardeningFailedRead("sed", "/ 0A /p"), ""},
			{"the IPv6 sockets cannot be read", hardeningFailedRead("cat", "/proc/net/tcp6"), ""},
			{"the main process cannot be read", "HARDENING_TEST_UNIT_UNREADABLE=*", ""},
		} {
			t.Run(test.name, func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, service)
				functions, _ := strings.CutSuffix(host.body, host.prefix+"main\n")
				for _, probe := range []string{
					fmt.Sprintf("https://%s:%d/health ''", plain, number),
					fmt.Sprintf("https://name.invalid:%d/health name.invalid:%d:%s", number, number, plain),
				} {
					// The first wait ends this: here nothing changes any more.
					host.body = functions + "REMOTE_ALPHA_SERVICE_NAME=" + service + "\n" + test.change + "\nsleep() {\n  exit 3\n}\n" + host.prefix + "listener " + service + " " + probe + "\n"
					output, err := host.run(t)
					if test.sockets != "" {
						if want := change.pid + " " + test.sockets + "\n"; err != nil || output != want {
							t.Errorf("the look at %s ended with %v and printed %q, want %q", probe, err, output, want)
						}
						// The next look finds what this one left.
						continue
					}
					var exit *exec.ExitError
					if !errors.As(err, &exit) || exit.ExitCode() != 3 || output != "" {
						t.Errorf("the look at %s ended with %v and printed %q, want it to find nothing", probe, err, output)
					}
				}
			})
		}
	})
}

// TestRemoteAlphaHardeningCountsOnlyTheServicesAnswers lets every probe succeed
// and changes who listens. The main process of each service that a tool asks
// has to hold its port from before the first probe to the last look.
func TestRemoteAlphaHardeningCountsOnlyTheServicesAnswers(t *testing.T) {
	t.Parallel()
	forEachHardeningTool(t, func(t *testing.T, service string) {
		run := func(name, probed string, ok bool, env ...string) {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, service)
				output, err := host.run(t, env...)
				host.requireAnswersCount(t, output, err, probed, ok)
			})
		}
		for _, probed := range hardeningProbedServices[service] {
			change := newHardeningListenerChange(probed)
			run("another process holds the port of "+probed, probed, false, "HARDENING_TEST_AT_RESTART=rm "+change.descriptor())
			run(probed+" gives its port away at the first probe", probed, false, "HARDENING_TEST_AT_PROBE=rm -f "+change.descriptor())
			run(probed+" gets its port only at the first probe", probed, false,
				"HARDENING_TEST_AT_RESTART=mv "+change.descriptor()+` "${HARDENING_TEST_PROC}/3"`,
				`HARDENING_TEST_AT_PROBE=[[ ! -L "${HARDENING_TEST_PROC}/3" ]] || mv "${HARDENING_TEST_PROC}/3" `+change.descriptor())
		}
		change := newHardeningListenerChange(service)
		run("the service starts again after the first probe", service, false, "HARDENING_TEST_AT_PROBE="+change.startAgain())
		run("the service starts again at the last probe", service, false, "HARDENING_TEST_AT_PROBE="+hardeningAtLastProbe(service)+change.startAgain())
		run("the service listens a little after its restart", service, true,
			"HARDENING_TEST_AT_RESTART=mv "+change.descriptor()+` "${HARDENING_TEST_PROC}/3"`,
			`HARDENING_TEST_AT_WAIT=[[ "${hardening_test_waits}" != 19 ]] || mv "${HARDENING_TEST_PROC}/3" `+change.descriptor())
	})

	// The ARS and EGS hardening ask by the name in the certificate, and tell curl
	// the address.
	for _, service := range []string{"ars", "egs"} {
		t.Run(service+"/the certificate has only a name", func(t *testing.T) {
			t.Parallel()
			host := newHardeningToolHost(t, service)
			name := "server." + service + ".invalid"
			now := time.Now()
			ca, caKey, _ := remoteAlphaGenerateCA(t, now, now.Add(time.Hour))
			certificate, _ := remoteAlphaGenerateLeaf(t, ca, caKey, name, x509.ExtKeyUsageClientAuth, now, now.Add(time.Hour))
			writeFile(t, filepath.Join(host.dir, "tls", service+"-server-cert.pem"), certificate, 0o600)
			output, err := host.run(t, host.recordCurlArguments(), "HARDENING_TEST_ANSWER_AT="+name+map[string]string{"ars": ":8442/health", "egs": ":8443/health"}[service],
				`HARDENING_TEST_ANSWER={"status":"healthy","ready":true,"service":"`+map[string]string{"ars": "artifact-registry", "egs": "execution-governance"}[service]+`","additional_properties":{"dependencies":{"storage":"healthy"}}}\n200`)
			host.requireAnswersCount(t, output, err, service, true)
			if got := string(mustRead(t, host.summary)); !strings.Contains(got, "https://"+name) {
				t.Errorf("the tool did not ask %s", name)
			}
			host.requireCurlTakesNoSettings(t, service)
		})
	}
}

// requireAnswersCount checks whether the tool takes the answers of the service.
func (host *hardeningToolHost) requireAnswersCount(t *testing.T, output string, err error, probed string, ok bool) {
	t.Helper()
	if ok {
		if err != nil || output != host.summary+"\n" {
			t.Errorf("the tool ended with %v and printed:\n%s", err, output)
		}
		host.requireResult(t, true)
		return
	}
	if host.service == "es" {
		host.requireFailedChecks(t, output, err, hardeningNotItsPort("es"))
		return
	}
	host.requireFailedChecks(t, output, err)
	assertContainsAll(t, "output", output, hardeningNotItsPort(probed)+"\n")
}

// The ES preparation asks ES in check-only mode too.
func TestRemoteAlphaESConfigTLSPrepCheckOnlyCountsOnlyTheAnswersOfES(t *testing.T) {
	t.Parallel()
	change := newHardeningListenerChange("es")
	for _, tc := range []struct{ name, atProbe string }{
		{"another process holds the port", ""},
		{"ES starts again after the first probe", change.startAgain()},
		{"ES starts again at the last probe", hardeningAtLastProbe("es") + change.startAgain()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			host := newHardeningToolHost(t, "es")
			host.body = strings.TrimSuffix(host.body, "\n") + " --check-only\n"
			if tc.atProbe == "" {
				if err := os.Remove(filepath.Join(host.proc, change.pid, "fd", "3")); err != nil {
					t.Fatal(err)
				}
			}
			output, err := host.run(t, "HARDENING_TEST_AT_PROBE="+tc.atProbe)
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 {
				t.Errorf("check-only ended with %v, want exit status 1", err)
			}
			assertContainsAll(t, "output", output, hardeningNotItsPort("es"))
		})
	}
}

// TestRemoteAlphaHardeningProgramCopiesMatch keeps the programs that the tools
// share identical. Each tool is staged alone, so each carries its own copy.
func TestRemoteAlphaHardeningProgramCopiesMatch(t *testing.T) {
	t.Parallel()
	for _, program := range []struct {
		// holds is text that tells the program from others in the function.
		name, holds string
		// functions has the function that holds the program, by tool.
		functions map[string]string
	}{
		{"ownership", "actual_owner == expected_owner and actual_mode == expected_mode",
			map[string]string{"ags": "ownership_meta", "ars": "state_ownership_meta", "egs": "ownership_meta"}},
		{"drop-in", `settings.get("UMask", "")`,
			map[string]string{"ags": "dropin_meta", "ars": "dropin_meta", "egs": "dropin_meta"}},
		{"service", `or "root(default)" if key in unit`,
			map[string]string{"ags": "service_meta", "ars": "service_meta", "egs": "service_meta"}},
		{"publish probe", `payload.get("published") is True`,
			map[string]string{"ags": "publish_probe_meta", "ars": "publish_probe_meta", "egs": "publish_probe_meta"}},
		{"contract probe", `governed.get("enabled") is not True`,
			map[string]string{"egs": "contract_probe_meta", "es": "contract_probe_meta"}},
	} {
		var want string
		for _, service := range slices.Sorted(maps.Keys(program.functions)) {
			tool := "harden_" + service + "_service"
			if service == "es" {
				tool = "prepare_es_config_tls"
			}
			script := mustRead(t, filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_"+tool+".sh"))
			// The function ends before the next line that begins with the prefix.
			_, body, _ := strings.Cut(script, "\n"+hardeningToolPrefix(service)+program.functions[service]+"() {\n")
			body, _, _ = strings.Cut(body, "\n"+hardeningToolPrefix(service))
			var source string
			for _, part := range strings.Split(body, "<<'PY'")[1:] {
				if part, _, _ = strings.Cut(part, "\nPY\n"); strings.Contains(part, program.holds) {
					source = part
				}
			}
			switch {
			case source == "":
				t.Errorf("%s of %s has no %s program", program.functions[service], tool, program.name)
			case want == "":
				want = source
			case source != want:
				t.Errorf("the %s program of %s differs from the other tools'; make them the same", program.name, tool)
			}
		}
	}

	// These functions are the same as a whole, but for the prefix.
	for _, function := range []string{"sockets", "listener"} {
		var want string
		for _, service := range []string{"ags", "ars", "egs", "es"} {
			tool := "harden_" + service + "_service"
			if service == "es" {
				tool = "prepare_es_config_tls"
			}
			prefix := hardeningToolPrefix(service)
			script := mustRead(t, filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_"+tool+".sh"))
			_, body, _ := strings.Cut(script, "\n"+prefix+function+"() {\n")
			body, _, found := strings.Cut(body, "\n}\n")
			body = strings.ReplaceAll(body, prefix, "")
			switch {
			case !found:
				t.Errorf("%s has no function %s", tool, function)
			case want == "":
				want = body
			case body != want:
				t.Errorf("the function %s of %s differs from the other tools'; make them the same", function, tool)
			}
		}
	}
}
