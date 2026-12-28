package scripts_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The AGS, ARS and EGS hardening and the ES config/TLS preparation ("es"
// below) call their steps as "step || return 1". Bash then ignores a failing
// command inside the step, unless the command has its own "|| return 1". These
// tests run each whole tool, let one command after the other fail, and compare
// what the tool did with the list below.

// hardeningToolSteps holds, in order, every command in the functions named in
// hardeningToolFunctions, and what main does with systemd. ARS's state changes
// hands once more while ARS is stopped. After the restart the tool only reads.
// DIR is the folder of the test's host.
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
		"check_next_start: python3 ags",
		"main: systemctl restart ags.service",
		"check_next_start: python3 ags",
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
		"check_next_start: python3 ars",
		"main: systemctl stop --job-mode=ignore-dependencies ars.service",
		"apply_state_permissions: read storage.state_root_dir again",
		"apply_state_permissions: read storage.root_dir again",
		"apply_state_permissions: read storage.index_file again",
		"apply_state_permissions: id -u ars again",
		"apply_state_permissions: getent group ars again",
		"apply_state_permissions: python3 state again",
		"main: systemctl reset-failed ars.service",
		"main: systemctl restart ars.service",
		"check_next_start: python3 ars",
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
		"check_next_start: python3 egs",
		"main: systemctl restart egs.service",
		"check_next_start: python3 egs",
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
	"ags": {"verify_runtime_paths", "apply_permissions", "dropin_content", "write_dropin", "check_next_start"},
	"ars": {"verify_runtime_paths", "prepare_tls_material", "rewrite_config", "apply_state_permissions", "dropin_content", "write_dropin", "check_next_start"},
	"egs": {"verify_runtime_paths", "ensure_user", "prepare_tls_material", "rewrite_config", "dropin_content", "write_dropin", "check_next_start"},
	"es":  {"verify_runtime_paths", "create_backup_snapshot", "ensure_user", "prepare_tls_material", "rewrite_config"},
}

// hardeningToolStandIns are shell functions, so that they see which function
// of the tool calls them, and so that the commands the tool starts keep the
// real ones. A step that is to fail says so and returns 1. mkdir and install do
// their work first, and cat a part of it: the commands after them could still
// succeed.
//
// The service's process keeps the account that it got at the restart.
// HARDENING_TEST_UNIT_CHANGE is a sed program for what systemd shows of the
// service, or of HARDENING_TEST_UNIT. A question that matches the pattern
// HARDENING_TEST_UNIT_UNREADABLE fails.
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
  local caller="${FUNCNAME[1]}" step="${3:-}"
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
stat() {
  if [[ "$*" == "-c %U:%G /proc/` + serviceDropinPID + `" ]]; then
    command cat "${HARDENING_TEST_PROCESS}"
    return
  fi
  command python3 -I "${HARDENING_TEST_OWNERS}.py" "${HARDENING_TEST_OWNERS}" stat "$@"
}
sync() {
  hardening_test_step "${FUNCNAME[1]}" sync || return 1
  command sync "$@"
}
# The new process gets the account that systemd shows by now.
hardening_test_start() {
  local setting="" user="" group=""
  while IFS= read -r setting; do
    case "${setting}" in
      User=*) user="${setting#*=}" ;;
      Group=*) group="${setting#*=}" ;;
    esac
  done <<<"$(systemctl show "${REMOTE_ALPHA_SERVICE_NAME}.service" -p User -p Group)"
  printf '%s:%s\n' "${user:-root}" "${group:-root}" >"${HARDENING_TEST_PROCESS}"
}
# systemctl show prints only what it is asked for.
hardening_test_asked() {
  local line=""
  while IFS= read -r line; do
    if [[ "$*" == *" --value"* || " $* " == *" -p ${line%%=*} "* ]]; then
      printf '%s\n' "${line}"
    fi
  done
}
systemctl() {
  local step="main: systemctl $*"
  case "$1" in
    daemon-reload|enable|stop|reset-failed|restart)
      printf '%s\n' "${step}" >>"${HARDENING_TEST_STEPS}"
      ;;
  esac
  if [[ "$1" == "stop" ]]; then
    hardening_test_stopped=yes
  elif [[ "$1" == "restart" ]]; then
    hardening_test_stopped=""
    eval "${HARDENING_TEST_AT_RESTART:-}"
    hardening_test_start
  fi
  if [[ "${step}" == "${HARDENING_TEST_FAIL:-}" ]]; then
    return 1
  fi
  if [[ "$1" == "is-enabled" && -n "${HARDENING_TEST_DISABLED:-}" ]]; then
    return 1
  fi
  if [[ "$1 ${2:-}" == "show ${HARDENING_TEST_UNIT:-${REMOTE_ALPHA_SERVICE_NAME}}.service" ]]; then
    command systemctl "$@" | hardening_test_asked "$@" | sed -e "${HARDENING_TEST_UNIT_CHANGE:-}"
    [[ "$*" != ${HARDENING_TEST_UNIT_UNREADABLE:-} ]]
    return
  fi
  command systemctl "$@"
}
curl() {
  eval "${HARDENING_TEST_AT_PROBE:-}"
  # The address comes last.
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
    if option != "-c" or layout not in ("%U:%G %a %n", "%U:%G %a"):
        sys.exit(f"unexpected stat arguments: {args}")
    mode = stat.S_IMODE(os.stat(path, follow_symlinks=follow).st_mode)
    owner = "nobody:nobody"
    with open(owners, encoding="utf-8") as f:
        for line in f:
            listed_owner, _, listed_path = line.rstrip("\n").partition(" ")
            if listed_path == entry(path, follow):
                owner = listed_owner
    print(f"{owner} {mode:o}", *[path] * layout.endswith("%n"))
`

// hardeningToolFile is one entry of the summary's ownership_model.
type hardeningToolFile struct {
	entry, path, owner, mode string
}

type hardeningToolHost struct {
	service, dir, body string
	// prefix begins the name of each function of the tool.
	prefix                 string
	dropIn, summary, steps string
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
	// descriptor, and each tool that of its drop-in, so the list gets them here.
	// All other owners come from the chown stand-in.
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
	fmt.Fprintf(&listed, "root:root %s\n", realDir+strings.TrimPrefix(host.dropIn, dir))
	owners := write(listed.String(), 0o600, "owners")
	write(hardeningToolOwners, 0o600, "owners.py")

	host.body = slice + hardeningToolStandIns
	if service == "es" {
		host.body += esPreparationCopyStandIn
	}
	host.body += host.prefix + "main\n"
	host.env = envWithPath(bin,
		"HARDENING_TEST_PROCESS="+write("root:root\n", 0o644, "process"),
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
	return append(lines, fmt.Sprintf("systemd_dropin %v owner=%v mode=%v user=%v group=%v umask=%v", dropIn["path"], dropIn["owner"], dropIn["mode"], dropIn["user"], dropIn["group"], dropIn["umask"]))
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
		return append(lines, fmt.Sprintf("systemd_dropin %s owner=root:root mode=0644 user=ags group=ags umask=<nil>", host.dropIn))
	}
	return append(lines, fmt.Sprintf("systemd_dropin %s owner=root:root mode=0644 user=%s group=%s umask=0027", host.dropIn, host.service, host.service))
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
// and which one systemd shows for the service. The ES preparation has only the
// second.
func (host *hardeningToolHost) requireAccounts(t *testing.T, process, shown string) {
	t.Helper()
	summary := readJSONFile(t, host.summary)
	ownership := nestedMap(t, summary, "ownership_model")
	check := func(name string, got map[string]any, want string) {
		if account := fmt.Sprintf("%v:%v", got["user"], got["group"]); account != want {
			t.Errorf("%s has the account %s, want %s", name, account, want)
		}
	}
	if host.service == "es" {
		check("ownership_model.live_service_posture", nestedMap(t, ownership, "live_service_posture"), shown)
		// The words of the unit, where root by default is no account.
		check("validation.es_service_posture", nestedMap(t, nestedMap(t, summary, "validation"), "es_service_posture"), strings.ReplaceAll(shown, "root(default)", ""))
		return
	}
	check("service", nestedMap(t, summary, "service"), process)
	check("ownership_model.account", nestedMap(t, ownership, "account"), shown)
}

// forEachHardeningTool runs a test once for each of the four tools.
// requireSameAfterHostRestart compares what the summary says of the next start.
func (host *hardeningToolHost) requireSameAfterHostRestart(t *testing.T, want bool) {
	t.Helper()
	if got := nestedMap(t, readJSONFile(t, host.summary), "service")["same_after_host_restart"]; got != want {
		t.Errorf("the summary's service.same_after_host_restart is %v, want %v", got, want)
	}
}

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
		host.requireSameAfterHostRestart(t, true)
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
			if function == "main" && (strings.HasPrefix(command, "systemctl stop ") || strings.HasPrefix(command, "systemctl restart ")) {
				break
			}
			t.Run(step, func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, service)
				inHost := strings.NewReplacer("DIR", host.dir)
				output, err := host.run(t, "HARDENING_TEST_FAIL="+inHost.Replace(step))
				host.requireStopped(t, output, err, hardeningToolSteps[service][:index+1])
				want := []string{"refused by the test: " + inHost.Replace(command)}
				if function == "check_next_start" {
					want = append(want, service+".service was not restarted\n")
				}
				if function == "main" {
					want = []string{service + ".service was not restarted\n"}
				}
				if strings.HasPrefix(command, "systemctl enable ") {
					want = append(want, "systemd cannot enable "+service+".service, read why with: systemctl enable "+service+".service, then run this tool again; ")
				}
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

		t.Run("the unit's command cannot be read", func(t *testing.T) {
			t.Parallel()
			host := newHardeningToolHost(t, service)
			output, err := host.run(t, "HARDENING_TEST_UNIT_UNREADABLE=* -p ExecStart")
			// Before the first change.
			checked := slices.Index(hardeningToolSteps[service], "verify_runtime_paths: read health-env.json operator_key")
			host.requireStopped(t, output, err, hardeningToolSteps[service][:checked+1])
			want := "failed to read ExecStart for " + service + ".service\n"
			assertContainsAll(t, "output", output, want)

			output, err = host.call(t, host.prefix+"assert_unit_execstart\n", "HARDENING_TEST_UNIT_CHANGE=/^ExecStart=/d")
			if err == nil || output != want {
				t.Errorf("without a command the check ended with %v and printed:\n%s", err, output)
			}
		})

		if service == "es" {
			return
		}
		for name, change := range map[string]struct{ env, want string }{
			"a restart of the host does not start the service": {
				"FAKE_NEXT_START_WITHOUT=" + service, "a restart of the host does not start " + service + ".service; ",
			},
			"a restart of the host gives ES another drop-in": {
				"FAKE_NEXT_START_MORE=DropIn Path: /x.conf", "after a restart of the host systemd loads es.service with /x.conf; ",
			},
			"a restart of the host starts another unit with the same program": {
				"FAKE_NEXT_START_MORE=-> Unit x.service:\nCommand Line: PROGRAM -config CONFIG\nAction: x.service -> start",
				"x.service starts with the host too, and runs the same program with the same config file as " + service + ".service; ",
			},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, service)
				own := strings.NewReplacer("PROGRAM", filepath.Join(host.dir, "fake-"+service), "CONFIG", filepath.Join(host.dir, service+".json"))
				output, err := host.run(t, own.Replace(change.env))
				steps := hardeningToolSteps[service]
				host.requireStopped(t, output, err, steps[:slices.Index(steps, "check_next_start: python3 "+service)+1])
				assertContainsAll(t, "output", output, change.want, service+".service was not restarted\n")
			})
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
		for i, dropIn := range []struct{ name, content, owner, mode, user, group, umask string }{
			{"gives the service to root", "[Service]\nUser=root\nGroup=wheel\nUMask=0000\n", "ds:wheel", "0600", "root", "wheel", "0000"},
			{"has one more line", whole + "ExecStartPre=/bin/true\n", "root:root", "0644", service, service, umask},
			{"is not UTF-8", "[Service]\nUser=\xff\n", "root:root", "0644", "\ufffd", "", ""},
			{"has another owner", whole, "ds:root", "0644", service, service, umask},
			{"has another group", whole, "root:ds", "0644", service, service, umask},
			{"can be written by everyone", whole, "root:root", "0666", service, service, umask},
			{"is gone", "", "", "", "", "", ""},
		} {
			t.Run("the drop-in "+dropIn.name, func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, service)
				changed := filepath.Join(host.dir, "changed.conf")
				if err := os.WriteFile(changed, []byte(dropIn.content), 0o644); err != nil {
					t.Fatal(err)
				}
				atRestart := fmt.Sprintf("mv %[1]q %[2]q; chown %[3]s %[2]q; chmod %[4]s %[2]q", changed, host.dropIn, dropIn.owner, dropIn.mode)
				if dropIn.name == "is gone" {
					atRestart = fmt.Sprintf("rm %q", host.dropIn)
				}
				want := map[string]any{"path": host.dropIn, "owner": dropIn.owner, "mode": dropIn.mode, "user": dropIn.user, "group": dropIn.group, "umask": dropIn.umask, "status": "fail"}
				// Only the check of the drop-in notices one more line, so the whole
				// tool has to fail for it.
				if i > 1 {
					output, err := host.call(t, host.prefix+"write_dropin\nchange_dropin() { "+atRestart+"; }\nchange_dropin\n"+host.prefix+"dropin_meta\n")
					var got map[string]any
					if err != nil || json.Unmarshal([]byte(output), &got) != nil || !maps.Equal(got, want) {
						t.Errorf("the check of the drop-in ended with %v and printed %s, want %v", err, output, want)
					}
					return
				}
				output, err := host.run(t, "HARDENING_TEST_AT_RESTART="+atRestart)
				host.requireFailedChecks(t, output, err)
				assertContainsAll(t, "output", output, host.dropIn+" is not as this tool wrote it; find out what changed it and run this tool again\n")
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
		t.Run("the service is not active", func(t *testing.T) {
			t.Parallel()
			host := newHardeningToolHost(t, service)
			output, err := host.run(t, "HARDENING_TEST_AT_RESTART=HARDENING_TEST_UNIT_CHANGE='s/^ActiveState=.*/ActiveState=failed/'")
			host.requireFailedChecks(t, output, err, "es.service is not active")
			if got := nestedMap(t, readJSONFile(t, host.summary), "service"); got["active"] != false {
				t.Errorf("the summary says that the service is active: %v", got)
			}
		})
		// The account that systemd gives the service in this test.
		own := service
		if service == "es" {
			own = "root(default)"
		}
		for _, account := range []struct {
			name, change, unreadable string
			// process and shown are the accounts in the summary.
			process, shown string
		}{
			{"the service has another user", "s/^User=.*/User=other/", "", "other:" + own, "other:" + own},
			{"the service has another group", "s/^Group=.*/Group=other/", "", own + ":other", own + ":other"},
			{"the service runs as root", "s/^User=.*/User=/; s/^Group=.*/Group=/", "", "root:root", "root(default):root(default)"},
			{"the service cannot be read", "", "*", ":", ":"},
			{"the service's account is not shown", "/^User=/d; /^Group=/d", "", "root:root", ":"},
		} {
			if account.shown == own+":"+own {
				continue
			}
			t.Run(account.name, func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, service)
				output, err := host.run(t, fmt.Sprintf("HARDENING_TEST_AT_RESTART=HARDENING_TEST_UNIT_CHANGE='%s'; HARDENING_TEST_UNIT_UNREADABLE=%s", account.change, account.unreadable))
				var blockers []any
				if account.unreadable != "" {
					blockers = append(blockers, "es.service is not active")
				}
				host.requireFailedChecks(t, output, err, append(blockers, "es.service does not resolve to root(default) after its restart")...)
				host.requireAccounts(t, account.process, account.shown)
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
			check("the service does not start with the host", "", "HARDENING_TEST_DISABLED=yes")
			t.Run("only the process has another account", func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, service)
				output, err := host.run(t, fmt.Sprintf("HARDENING_TEST_AT_PROBE=echo root:%s >%q", service, filepath.Join(host.dir, "process")))
				host.requireFailedChecks(t, output, err)
				host.requireAccounts(t, "root:"+service, service+":"+service)
			})
			if service != "ags" {
				check("the service has another umask", "", "HARDENING_TEST_AT_RESTART=HARDENING_TEST_UNIT_CHANGE='s/^UMask=.*/UMask=0022/'")
			}
			for _, other := range []string{"ags", "ars", "egs", "es"} {
				for field, setting := range map[string]string{"user": "User", "group": "Group"} {
					if other == service {
						continue
					}
					t.Run(other+" has another "+field, func(t *testing.T) {
						t.Parallel()
						host := newHardeningToolHost(t, service)
						output, err := host.run(t, "HARDENING_TEST_UNIT="+other, fmt.Sprintf("HARDENING_TEST_UNIT_CHANGE=s/^%[1]s=.*/%[1]s=other/", setting))
						host.requireFailedChecks(t, output, err)
						summary := readJSONFile(t, host.summary)
						posture := nestedMap(t, nestedMap(t, summary, "validation"), other+"_service_posture")
						if posture[field] != "other" || posture["effective_"+field] != "other" {
							t.Errorf("the summary shows %s with the %s %v, want other: %v", other, field, posture[field], posture)
						}
						preserved := nestedMap(t, summary, "preserved_remote_path")
						for _, named := range []string{"ags", "ars"} {
							if got, ok := preserved[named+"_posture_preserved"]; ok && got != (named != other) {
								t.Errorf("the summary's %s_posture_preserved is %v", named, got)
							}
						}
					})
				}
			}
			t.Run("another start of the host would differ by now", func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, service)
				output, err := host.run(t, "HARDENING_TEST_AT_RESTART=HARDENING_TEST_FAIL='check_next_start: python3 "+service+"'")
				host.requireFailedChecks(t, output, err)
				host.requireSameAfterHostRestart(t, false)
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

func TestRemoteAlphaESConfigTLSPrepCheckOnlyFailsWithItsReport(t *testing.T) {
	t.Parallel()
	for name, row := range map[string]struct {
		blocker string
		env     []string
	}{
		"the probe fails": {
			"current ES producer-contract probe did not pass",
			[]string{"HARDENING_TEST_ANSWER_AT=" + hardeningToolProbes["es"][0].address, "HARDENING_TEST_ANSWER=ok"},
		},
		"ES has another user": {
			"es.service does not currently resolve to root(default), so this slice would not preserve the required live service posture",
			[]string{"HARDENING_TEST_UNIT_CHANGE=s/^User=.*/User=other/"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			host := newHardeningToolHost(t, "es")
			host.body = strings.TrimSuffix(host.body, "\n") + " --check-only\n"
			output, err := host.run(t, row.env...)
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 {
				t.Errorf("check-only ended with %v, want exit status 1", err)
			}
			var report struct {
				Plan   struct{ Blockers []string }
				Result struct{ OK bool }
			}
			if err := json.Unmarshal([]byte(output), &report); err != nil {
				t.Fatalf("check-only printed no report: %v\n%s", err, output)
			}
			if want := []string{row.blocker}; report.Result.OK || !slices.Equal(report.Plan.Blockers, want) {
				t.Errorf("the report has result.ok %v and the blockers %q, want false and %q", report.Result.OK, report.Plan.Blockers, want)
			}
		})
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

// A summary that is cut off would tell half of what was checked, and the ES
// preparation would not take it for one that the next run may remove.
func TestRemoteAlphaHardeningLeavesNoPartOfASummary(t *testing.T) {
	t.Parallel()
	forEachHardeningTool(t, func(t *testing.T, service string) {
		host := newHardeningToolHost(t, service)
		output, err := host.run(t, "HARDENING_TEST_SUMMARY_LIMIT=1")
		if err == nil || !strings.Contains(output, "File too large") || strings.Contains(output, "\n"+host.summary+"\n") {
			t.Errorf("the tool ended with %v, want a write that fails and no summary; output:\n%s", err, output)
		}
		left, err := filepath.Glob(filepath.Join(host.dir, "*summary.json*"))
		hidden, hiddenErr := filepath.Glob(filepath.Join(host.dir, ".summary.json*"))
		if err := errors.Join(err, hiddenErr); err != nil {
			t.Fatal(err)
		}
		if left = append(left, hidden...); len(left) != 0 {
			t.Errorf("the tool left %q", left)
		}
	})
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

// ES must not start with a config that changes more than the TLS paths.
func TestRemoteAlphaESConfigTLSPrepStopsAtABroaderRewrite(t *testing.T) {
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
	steps := hardeningToolSteps["es"]
	host.requireStopped(t, output, err, steps[:len(steps)-1])
	assertContainsAll(t, "output", output, `"status": "fail"`,
		"the new "+filepath.Join(host.dir, "es.json")+" changes more than TLS paths, put the old one back from the backup in "+filepath.Join(host.dir, "backup-root")+"; es.service was not restarted\n")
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
		{"service", `value or "root(default)"`,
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
}
