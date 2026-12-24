package scripts_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
)

func runEGSHardeningRulesShell(t *testing.T, env []string, body string) (string, int) {
	t.Helper()
	script := "set -euo pipefail\n" + body + "\n"
	cmd := exec.Command("/bin/bash", "-c", script)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = env
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	err := cmd.Run()
	code := 0
	if err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("run shell: %v", err)
		}
		code = exitErr.ExitCode()
	}
	return output.String(), code
}

func runEGSHardeningRulesHelper(t *testing.T, env []string, body string) (string, int) {
	t.Helper()
	helperPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_harden_egs_service.sh")
	full := fmt.Sprintf("source %q\n%s\n", helperPath, body)
	return runEGSHardeningRulesShell(t, env, full)
}

func parseEGSHardeningRulesJSON(t *testing.T, output string) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(output)), &payload); err != nil {
		t.Fatalf("output is not a JSON object: %v\n%s", err, output)
	}
	return payload
}

func requireEGSHardeningRulesEqual(t *testing.T, label string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s = %#v, want %#v", label, got, want)
	}
}

func requireEGSHardeningRulesContains(t *testing.T, label, text, want string) {
	t.Helper()
	if !strings.Contains(text, want) {
		t.Fatalf("%s = %q, want it to contain %q", label, text, want)
	}
}

func readEGSHardeningRulesLog(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func readEGSHardeningRulesTextIfExists(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func writeEGSHardeningRulesCert(t *testing.T, path string, dnsNames, ipAddrs []string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate certificate key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<60))
	if err != nil {
		t.Fatalf("certificate serial: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "egs-hardening-rules"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
	}
	for _, ip := range ipAddrs {
		template.IPAddresses = append(template.IPAddresses, net.ParseIP(ip))
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write certificate %s: %v", path, err)
	}
}

func writeEGSHardeningRulesStat(t *testing.T, dir string, ownerships map[string]string) {
	t.Helper()
	script := fmt.Sprintf(`#!/bin/sh
if [ "$1" != "-c" ]; then
  echo "unexpected stat args: $*" >&2
  exit 1
fi
shift 2
for path in "$@"; do
  case "$path" in
%s
    *)
      echo "unknown stat path: $path" >&2
      exit 1
      ;;
  esac
done
`, formatFakeStatCases(ownerships))
	writeExecutable(t, dir, "stat", script)
}

func writeEGSHardeningRulesID(t *testing.T, dir, dsGroups string) {
	t.Helper()
	writeExecutable(t, dir, "id", fmt.Sprintf(`#!/bin/sh
if [ "$1" = "-u" ] && [ $# -eq 1 ]; then
  echo 0
  exit 0
fi
if [ "$1" = "-u" ] && [ "$2" = "egs" ]; then
  echo 993
  exit 0
fi
if [ "$1" = "-gn" ] && [ "$2" = "egs" ]; then
  echo egs
  exit 0
fi
if [ "$1" = "-nG" ] && [ "$2" = "egs" ]; then
  echo egs
  exit 0
fi
if [ "$1" = "-nG" ] && [ "$2" = "ds" ]; then
  echo %q
  exit 0
fi
exec /usr/bin/id "$@"
`, dsGroups))
}

func TestRemoteAlphaEGSHardeningRulesDefaultsPinSliceInputs(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	env := envWithPath(tmpDir)
	expectedInputs := []string{
		"egs",
		"egs",
		"egs",
		"/usr/local/lib/execution-substrate/bin/egs",
		"/etc/execution-substrate/egs.json",
		"/etc/execution-substrate/healthcheck.env",
		"/etc/systemd/system/egs.service",
		"/etc/systemd/system/egs.service.d",
		"/etc/systemd/system/egs.service.d/10-account.conf",
		"/etc/execution-substrate/egs-tls",
		"/etc/execution-substrate/tls",
		"/etc/execution-substrate/ags.json",
		"/etc/execution-substrate/es.json",
		"127.0.0.1",
		"8443",
	}
	body := strings.Join([]string{
		"unset remote_alpha_egs_hardening_expected_service_name",
		"unset remote_alpha_egs_hardening_expected_service_user",
		"unset remote_alpha_egs_hardening_expected_service_group",
		"unset remote_alpha_egs_hardening_expected_binary_path",
		"unset remote_alpha_egs_hardening_expected_config_path",
		"unset remote_alpha_egs_hardening_expected_healthcheck_env_path",
		"unset remote_alpha_egs_hardening_expected_service_unit_path",
		"unset remote_alpha_egs_hardening_expected_service_dropin_dir",
		"unset remote_alpha_egs_hardening_expected_service_dropin_path",
		"unset remote_alpha_egs_hardening_expected_tls_dir",
		"unset remote_alpha_egs_hardening_expected_shared_tls_dir",
		"unset remote_alpha_egs_hardening_expected_ags_config_path",
		"unset remote_alpha_egs_hardening_expected_es_config_path",
		"unset remote_alpha_egs_hardening_expected_bind_address",
		"unset remote_alpha_egs_hardening_expected_port",
		"remote_alpha_egs_hardening_init_expected_slice_inputs",
		`printf '%s\n' \`,
		`  "${remote_alpha_egs_hardening_expected_service_name}" \`,
		`  "${remote_alpha_egs_hardening_expected_service_user}" \`,
		`  "${remote_alpha_egs_hardening_expected_service_group}" \`,
		`  "${remote_alpha_egs_hardening_expected_binary_path}" \`,
		`  "${remote_alpha_egs_hardening_expected_config_path}" \`,
		`  "${remote_alpha_egs_hardening_expected_healthcheck_env_path}" \`,
		`  "${remote_alpha_egs_hardening_expected_service_unit_path}" \`,
		`  "${remote_alpha_egs_hardening_expected_service_dropin_dir}" \`,
		`  "${remote_alpha_egs_hardening_expected_service_dropin_path}" \`,
		`  "${remote_alpha_egs_hardening_expected_tls_dir}" \`,
		`  "${remote_alpha_egs_hardening_expected_shared_tls_dir}" \`,
		`  "${remote_alpha_egs_hardening_expected_ags_config_path}" \`,
		`  "${remote_alpha_egs_hardening_expected_es_config_path}" \`,
		`  "${remote_alpha_egs_hardening_expected_bind_address}" \`,
		`  "${remote_alpha_egs_hardening_expected_port}"`,
	}, "\n")
	output, code := runEGSHardeningRulesHelper(t, env, body)
	if code != 0 {
		t.Fatalf("init_expected_slice_inputs exited %d:\n%s", code, output)
	}
	requireEGSHardeningRulesEqual(t, "expected slice inputs", strings.Split(strings.TrimSuffix(output, "\n"), "\n"), expectedInputs)

	expectedDefaults := []string{
		"egs",
		"egs",
		"egs",
		"/usr/local/lib/execution-substrate/bin/egs",
		"/etc/execution-substrate/egs.json",
		"/etc/execution-substrate/healthcheck.env",
		"/etc/systemd/system/egs.service",
		"/etc/systemd/system/egs.service.d",
		"/etc/systemd/system/egs.service.d/10-account.conf",
		"/etc/execution-substrate/egs-tls",
		"/etc/execution-substrate/egs-tls/egs-server-cert.pem",
		"/etc/execution-substrate/egs-tls/egs-server-key.pem",
		"/etc/execution-substrate/egs-tls/runtime-ca.pem",
		"/etc/execution-substrate/ags.json",
		"/etc/execution-substrate/es.json",
		"/var/tmp/execution-substrate-remote-alpha/egs-service-hardening-summary.json",
		"/var/tmp/execution-substrate-remote-alpha",
	}
	body = strings.Join([]string{
		"unset REMOTE_ALPHA_SUMMARY_PATH",
		"remote_alpha_egs_hardening_defaults",
		`printf '%s\n' \`,
		`  "${REMOTE_ALPHA_SERVICE_NAME}" \`,
		`  "${REMOTE_ALPHA_SERVICE_USER}" \`,
		`  "${REMOTE_ALPHA_SERVICE_GROUP}" \`,
		`  "${REMOTE_ALPHA_BINARY_PATH}" \`,
		`  "${REMOTE_ALPHA_CONFIG_PATH}" \`,
		`  "${REMOTE_ALPHA_HEALTHCHECK_ENV_PATH}" \`,
		`  "${REMOTE_ALPHA_SERVICE_UNIT_PATH}" \`,
		`  "${REMOTE_ALPHA_SERVICE_DROPIN_DIR}" \`,
		`  "${REMOTE_ALPHA_SERVICE_DROPIN_PATH}" \`,
		`  "${REMOTE_ALPHA_TLS_DIR}" \`,
		`  "${REMOTE_ALPHA_TLS_CERT_PATH}" \`,
		`  "${REMOTE_ALPHA_TLS_KEY_PATH}" \`,
		`  "${REMOTE_ALPHA_TLS_CLIENT_CA_PATH}" \`,
		`  "${REMOTE_ALPHA_AGS_CONFIG_PATH}" \`,
		`  "${REMOTE_ALPHA_ES_CONFIG_PATH}" \`,
		`  "${REMOTE_ALPHA_SUMMARY_PATH}" \`,
		`  "${REMOTE_ALPHA_SUMMARY_DIR}"`,
	}, "\n")
	output, code = runEGSHardeningRulesHelper(t, env, body)
	if code != 0 {
		t.Fatalf("defaults exited %d:\n%s", code, output)
	}
	requireEGSHardeningRulesEqual(t, "defaults", strings.Split(strings.TrimSuffix(output, "\n"), "\n"), expectedDefaults)
}

func TestRemoteAlphaEGSHardeningRulesAcceptsPinnedEnvValues(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		env  string
	}{
		{"service name", "REMOTE_ALPHA_SERVICE_NAME=egs"},
		{"service user", "REMOTE_ALPHA_SERVICE_USER=egs"},
		{"service group", "REMOTE_ALPHA_SERVICE_GROUP=egs"},
		{"binary path", "REMOTE_ALPHA_BINARY_PATH=/usr/local/lib/execution-substrate/bin/egs"},
		{"config path", "REMOTE_ALPHA_CONFIG_PATH=/etc/execution-substrate/egs.json"},
		{"healthcheck env path", "REMOTE_ALPHA_HEALTHCHECK_ENV_PATH=/etc/execution-substrate/healthcheck.env"},
		{"service unit path", "REMOTE_ALPHA_SERVICE_UNIT_PATH=/etc/systemd/system/egs.service"},
		{"service dropin dir", "REMOTE_ALPHA_SERVICE_DROPIN_DIR=/etc/systemd/system/egs.service.d"},
		{"service dropin path", "REMOTE_ALPHA_SERVICE_DROPIN_PATH=/etc/systemd/system/egs.service.d/10-account.conf"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			env := envWithPath(t.TempDir(), tc.env)
			output, code := runEGSHardeningRulesHelper(t, env, "remote_alpha_egs_hardening_require_pinned_slice_inputs")
			if code != 0 || output != "" {
				t.Fatalf("pinned value %s: exit %d, output %q; want exit 0 and no output", tc.env, code, output)
			}
		})
	}
}

func TestRemoteAlphaEGSHardeningRulesParseArgsUsageAndExitCodes(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	env := envWithPath(tmpDir)

	helpOutput, helpCode := runEGSHardeningRulesHelper(t, env, strings.Join([]string{
		"remote_alpha_egs_hardening_parse_args --help",
		`printf 'SHOW_HELP=%s\n' "${REMOTE_ALPHA_EGS_HARDENING_SHOW_HELP}"`,
	}, "\n"))
	if helpCode != 0 {
		t.Fatalf("--help exited %d:\n%s", helpCode, helpOutput)
	}
	for _, want := range []string{
		"Usage:",
		"sudo scripts/remote_alpha_harden_egs_service.sh",
		"--summary-path </path/to/egs-service-hardening-summary.json>",
		"--help",
		"SHOW_HELP=true",
	} {
		requireEGSHardeningRulesContains(t, "help output", helpOutput, want)
	}

	summaryPath := filepath.Join(t.TempDir(), "egs-rules-summary.json")
	pathOutput, pathCode := runEGSHardeningRulesHelper(t, env, strings.Join([]string{
		fmt.Sprintf("remote_alpha_egs_hardening_parse_args --summary-path %q", summaryPath),
		`printf '%s\n' "${REMOTE_ALPHA_SUMMARY_PATH}"`,
		`printf '%s\n' "${REMOTE_ALPHA_SUMMARY_DIR}"`,
	}, "\n"))
	if pathCode != 0 {
		t.Fatalf("--summary-path exited %d:\n%s", pathCode, pathOutput)
	}
	requireEGSHardeningRulesEqual(t, "--summary-path values", strings.Split(strings.TrimSuffix(pathOutput, "\n"), "\n"),
		[]string{summaryPath, filepath.Dir(summaryPath)})

	refused := []struct {
		name string
		args string
		want string
	}{
		{"service name", "--service-name es", "--service-name"},
		{"service user", "--service-user root", "--service-user"},
		{"service group", "--service-group root", "--service-group"},
		{"binary path", "--binary-path /tmp/other", "--binary-path"},
		{"config path", "--config-path /tmp/other.json", "--config-path"},
		{"healthcheck env path", "--healthcheck-env-path /tmp/other.env", "--healthcheck-env-path"},
		{"service unit path", "--service-unit-path /tmp/other.service", "--service-unit-path"},
		{"service dropin dir", "--service-dropin-dir /tmp/other.d", "--service-dropin-dir"},
		{"service dropin path", "--service-dropin-path /tmp/other.d/x.conf", "--service-dropin-path"},
		{"unknown argument", "--no-such-option", "unknown argument: --no-such-option"},
	}
	for _, tc := range refused {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			output, code := runEGSHardeningRulesHelper(t, envWithPath(t.TempDir()), "remote_alpha_egs_hardening_parse_args "+tc.args)
			if code != 2 {
				t.Fatalf("%s exited %d, want 2:\n%s", tc.args, code, output)
			}
			requireEGSHardeningRulesContains(t, "refusal output", output, tc.want)
		})
	}
}

func TestRemoteAlphaEGSHardeningRulesJSONFieldTypes(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	jsonPath := filepath.Join(tmpDir, "values.json")
	payload := map[string]any{
		"text":   "hello",
		"yes":    true,
		"no":     false,
		"nested": map[string]any{"value": 7},
		"list":   []any{"a", "b"},
	}
	writeJSONFile(t, jsonPath, payload)
	env := envWithPath(tmpDir)
	cases := []struct {
		name     string
		path     string
		wantCode int
		wantOut  string
	}{
		{"string", "text", 0, "hello\n"},
		{"bool true", "yes", 0, "true\n"},
		{"bool false", "no", 0, "false\n"},
		{"nested", "nested.value", 0, "7\n"},
		{"object", "nested", 0, `{"value": 7}` + "\n"},
		{"list", "list", 0, `["a", "b"]` + "\n"},
		{"missing", "missing.path", 1, fmt.Sprintf("remote alpha EGS hardening: %s has no missing.path\n", jsonPath)},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			body := fmt.Sprintf("remote_alpha_egs_hardening_json_field %q %q", jsonPath, tc.path)
			output, code := runEGSHardeningRulesHelper(t, env, body)
			if code != tc.wantCode || output != tc.wantOut {
				t.Fatalf("%s: exit %d, output %q; want exit %d, output %q", tc.path, code, output, tc.wantCode, tc.wantOut)
			}
		})
	}
}

func TestRemoteAlphaEGSHardeningRulesSystemctlState(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		service     string
		enabledExit int
		wantOutput  string
	}{
		{"bare name enabled", "egs", 0, "true"},
		{"suffixed name enabled", "egs.service", 0, "true"},
		{"bare name disabled", "egs", 1, "false"},
		{"suffixed name disabled", "egs.service", 1, "false"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tmpDir := t.TempDir()
			fakeBin := filepath.Join(tmpDir, "bin")
			if err := os.Mkdir(fakeBin, 0o755); err != nil {
				t.Fatalf("mkdir fake bin: %v", err)
			}
			logPath := filepath.Join(tmpDir, "systemctl.log")
			writeExecutable(t, fakeBin, "systemctl", fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$*" >> %q
if [ "$1" = "is-enabled" ]; then
  exit %d
fi
exit 1
`, logPath, tc.enabledExit))
			env := envWithPath(fakeBin)
			body := fmt.Sprintf("remote_alpha_egs_hardening_systemctl_state is-enabled %q", tc.service)
			output, code := runEGSHardeningRulesHelper(t, env, body)
			if code != 0 || output != tc.wantOutput {
				t.Fatalf("exit %d, output %q; want exit 0, output %q", code, output, tc.wantOutput)
			}
			requireEGSHardeningRulesEqual(t, "systemctl log", readEGSHardeningRulesLog(t, logPath),
				"is-enabled --quiet egs.service\n")
		})
	}
}

func TestRemoteAlphaEGSHardeningRulesServiceMeta(t *testing.T) {
	t.Parallel()

	writeFake := func(t *testing.T, dir string) string {
		t.Helper()
		logPath := filepath.Join(dir, "systemctl.log")
		writeExecutable(t, dir, "systemctl", fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$*" >> %q
case "$1" in
  show)
    shift
    service="$1"
    shift
    if [ "$service" != "egs.service" ]; then
      exit 1
    fi
    want_user=0
    want_group=0
    want_exec=0
    want_fragment=0
    want_active=0
    want_substate=0
    while [ $# -gt 0 ]; do
      if [ "$1" = "-p" ]; then
        shift
        case "$1" in
          User) want_user=1 ;;
          Group) want_group=1 ;;
          ExecStart) want_exec=1 ;;
          FragmentPath) want_fragment=1 ;;
          ActiveState) want_active=1 ;;
          SubState) want_substate=1 ;;
        esac
      fi
      shift
    done
    if [ "$want_user" = 1 ] && [ -n "${FAKE_USER:-}" ]; then
      printf 'User=%%s\n' "$FAKE_USER"
    fi
    if [ "$want_group" = 1 ] && [ -n "${FAKE_GROUP:-}" ]; then
      printf 'Group=%%s\n' "$FAKE_GROUP"
    fi
    if [ "$want_exec" = 1 ] && [ -n "${FAKE_EXEC_START:-}" ]; then
      printf 'ExecStart=%%s\n' "$FAKE_EXEC_START"
    fi
    if [ "$want_fragment" = 1 ] && [ -n "${FAKE_FRAGMENT:-}" ]; then
      printf 'FragmentPath=%%s\n' "$FAKE_FRAGMENT"
    fi
    if [ "$want_active" = 1 ] && [ -n "${FAKE_ACTIVE_STATE:-}" ]; then
      printf 'ActiveState=%%s\n' "$FAKE_ACTIVE_STATE"
    fi
    if [ "$want_substate" = 1 ] && [ -n "${FAKE_SUB_STATE:-}" ]; then
      printf 'SubState=%%s\n' "$FAKE_SUB_STATE"
    fi
    exit 0
    ;;
  is-enabled)
    exit "${FAKE_IS_ENABLED_EXIT:-1}"
    ;;
esac
exit 1
`, logPath))
		return logPath
	}

	cases := []struct {
		name               string
		env                []string
		wantUser           string
		wantGroup          string
		wantActive         any
		wantEnabled        any
		wantEffectiveUser  string
		wantEffectiveGroup string
	}{
		{
			name: "active enabled with distinct account",
			env: []string{
				"FAKE_USER=svc-user",
				"FAKE_GROUP=svc-group",
				"FAKE_EXEC_START=/opt/egs -config /etc/egs.json",
				"FAKE_FRAGMENT=/etc/systemd/system/egs.service",
				"FAKE_ACTIVE_STATE=active",
				"FAKE_SUB_STATE=running",
				"FAKE_IS_ENABLED_EXIT=0",
			},
			wantUser:           "svc-user",
			wantGroup:          "svc-group",
			wantActive:         true,
			wantEnabled:        true,
			wantEffectiveUser:  "svc-user",
			wantEffectiveGroup: "svc-group",
		},
		{
			name: "inactive disabled without account fields",
			env: []string{
				"FAKE_ACTIVE_STATE=inactive",
				"FAKE_SUB_STATE=dead",
				"FAKE_IS_ENABLED_EXIT=1",
			},
			wantUser:           "",
			wantGroup:          "",
			wantActive:         false,
			wantEnabled:        false,
			wantEffectiveUser:  "root(default)",
			wantEffectiveGroup: "root(default)",
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tmpDir := t.TempDir()
			fakeBin := filepath.Join(tmpDir, "bin")
			if err := os.Mkdir(fakeBin, 0o755); err != nil {
				t.Fatalf("mkdir fake bin: %v", err)
			}
			logPath := writeFake(t, fakeBin)
			env := envWithPath(fakeBin, tc.env...)
			output, code := runEGSHardeningRulesHelper(t, env, "remote_alpha_egs_hardening_service_meta egs")
			if code != 0 {
				t.Fatalf("service_meta exited %d:\n%s", code, output)
			}
			payload := parseEGSHardeningRulesJSON(t, output)
			requireEGSHardeningRulesEqual(t, "user", payload["user"], tc.wantUser)
			requireEGSHardeningRulesEqual(t, "group", payload["group"], tc.wantGroup)
			requireEGSHardeningRulesEqual(t, "active", payload["active"], tc.wantActive)
			requireEGSHardeningRulesEqual(t, "enabled", payload["enabled"], tc.wantEnabled)
			requireEGSHardeningRulesEqual(t, "effective_user", payload["effective_user"], tc.wantEffectiveUser)
			requireEGSHardeningRulesEqual(t, "effective_group", payload["effective_group"], tc.wantEffectiveGroup)
			lines := strings.Split(strings.TrimSuffix(readEGSHardeningRulesLog(t, logPath), "\n"), "\n")
			requireEGSHardeningRulesEqual(t, "systemctl show arguments", lines[0],
				"show egs.service -p User -p Group -p ExecStart -p FragmentPath -p ActiveState -p SubState")
			requireEGSHardeningRulesEqual(t, "systemctl is-enabled arguments", lines[1], "is-enabled --quiet egs.service")
			if tc.wantUser == "" {
				requireEGSHardeningRulesEqual(t, "fragment_path", payload["fragment_path"], "")
				requireEGSHardeningRulesEqual(t, "exec_start", payload["exec_start"], "")
				requireEGSHardeningRulesEqual(t, "sub_state", payload["sub_state"], "dead")
			}
		})
	}
}

func TestRemoteAlphaEGSHardeningRulesRuntimeMeta(t *testing.T) {
	t.Parallel()

	type certCase struct {
		name       string
		bind       string
		port       any
		dnsNames   []string
		ipAddrs    []string
		dropKey    bool
		missingCfg bool
		invalidCfg bool
		wantStatus string
		wantError  string
		check      func(t *testing.T, payload map[string]any, paths map[string]string)
	}
	cases := []certCase{
		{
			name:       "full metadata defaults",
			bind:       "127.0.0.1",
			port:       8443,
			wantStatus: "pass",
			check: func(t *testing.T, payload map[string]any, paths map[string]string) {
				t.Helper()
				requireEGSHardeningRulesEqual(t, "bind_address", payload["bind_address"], "127.0.0.1")
				requireEGSHardeningRulesEqual(t, "port", payload["port"], float64(8443))
				requireEGSHardeningRulesEqual(t, "health_url", payload["health_url"], "https://127.0.0.1:8443/health")
				requireEGSHardeningRulesEqual(t, "health_probe_url", payload["health_probe_url"], "https://127.0.0.1:8443/health")
				requireEGSHardeningRulesEqual(t, "health_probe_resolve", payload["health_probe_resolve"], "")
				tls := jsonMap(t, payload["tls"])
				requireEGSHardeningRulesEqual(t, "tls.cert_file", tls["cert_file"], paths["cert"])
				requireEGSHardeningRulesEqual(t, "tls.key_file", tls["key_file"], paths["key"])
				requireEGSHardeningRulesEqual(t, "tls.client_ca_file", tls["client_ca_file"], paths["ca"])
				for _, key := range []string{"signer", "runtime_trust", "publication"} {
					entry := jsonMap(t, payload[key])
					requireEGSHardeningRulesEqual(t, key+".material_location", entry["material_location"], paths["config"])
				}
				requireEGSHardeningRulesEqual(t, "local_state_paths", payload["local_state_paths"], []any{})
				requireEGSHardeningRulesEqual(t, "log_sink", payload["log_sink"], "journald")
				deps := jsonMap(t, payload["dependencies"])
				requireEGSHardeningRulesEqual(t, "dependencies", deps, map[string]any{"ags": false, "ars": false, "es": false})
				requireEGSHardeningRulesEqual(t, "error", payload["error"], "")
			},
		},
		{
			name:       "dns subject alternative name sets probe resolve",
			bind:       "127.0.0.1",
			port:       8443,
			dnsNames:   []string{"egs.example.test", "alt.example.test"},
			wantStatus: "pass",
			check: func(t *testing.T, payload map[string]any, paths map[string]string) {
				t.Helper()
				requireEGSHardeningRulesEqual(t, "health_probe_url", payload["health_probe_url"], "https://egs.example.test:8443/health")
				requireEGSHardeningRulesEqual(t, "health_probe_resolve", payload["health_probe_resolve"], "egs.example.test:8443:127.0.0.1")
			},
		},
		{
			name:       "ip subject alternative name matching bind stays direct",
			bind:       "127.0.0.1",
			port:       8443,
			dnsNames:   []string{"egs.example.test"},
			ipAddrs:    []string{"127.0.0.1"},
			wantStatus: "pass",
			check: func(t *testing.T, payload map[string]any, paths map[string]string) {
				t.Helper()
				requireEGSHardeningRulesEqual(t, "health_probe_url", payload["health_probe_url"], "https://127.0.0.1:8443/health")
				requireEGSHardeningRulesEqual(t, "health_probe_resolve", payload["health_probe_resolve"], "")
			},
		},
		{
			name:       "localhost probe host equal bind has no resolve",
			bind:       "localhost",
			port:       8443,
			dnsNames:   []string{"localhost"},
			wantStatus: "pass",
			check: func(t *testing.T, payload map[string]any, paths map[string]string) {
				t.Helper()
				requireEGSHardeningRulesEqual(t, "health_url", payload["health_url"], "https://localhost:8443/health")
				requireEGSHardeningRulesEqual(t, "health_probe_url", payload["health_probe_url"], "https://localhost:8443/health")
				requireEGSHardeningRulesEqual(t, "health_probe_resolve", payload["health_probe_resolve"], "")
			},
		},
		{
			name:       "ip only certificate falls back to its address",
			bind:       "127.0.0.1",
			port:       8443,
			ipAddrs:    []string{"10.0.0.10"},
			wantStatus: "pass",
			check: func(t *testing.T, payload map[string]any, paths map[string]string) {
				t.Helper()
				requireEGSHardeningRulesEqual(t, "health_probe_url", payload["health_probe_url"], "https://10.0.0.10:8443/health")
				requireEGSHardeningRulesEqual(t, "health_probe_resolve", payload["health_probe_resolve"], "")
			},
		},
		{
			name:       "missing port leaves probe urls empty",
			bind:       "127.0.0.1",
			port:       nil,
			wantStatus: "pass",
			check: func(t *testing.T, payload map[string]any, paths map[string]string) {
				t.Helper()
				requireEGSHardeningRulesEqual(t, "port", payload["port"], float64(0))
				requireEGSHardeningRulesEqual(t, "health_url", payload["health_url"], "")
				requireEGSHardeningRulesEqual(t, "health_probe_url", payload["health_probe_url"], "")
			},
		},
		{
			name:       "missing tls key path is refused",
			bind:       "127.0.0.1",
			port:       8443,
			dropKey:    true,
			wantStatus: "fail",
			wantError:  "non-empty",
		},
		{
			name:       "missing config file is refused",
			missingCfg: true,
			wantStatus: "fail",
			wantError:  "EGS config file does not exist",
		},
		{
			name:       "invalid config json is refused",
			invalidCfg: true,
			bind:       "127.0.0.1",
			port:       8443,
			wantStatus: "fail",
			wantError:  "read or decode EGS config",
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tmpDir := t.TempDir()
			certPath := filepath.Join(tmpDir, "egs-server-cert.pem")
			keyPath := filepath.Join(tmpDir, "egs-server-key.pem")
			caPath := filepath.Join(tmpDir, "runtime-ca.pem")
			configPath := filepath.Join(tmpDir, "egs.json")
			writeEGSHardeningRulesCert(t, certPath, tc.dnsNames, tc.ipAddrs)
			if err := os.WriteFile(keyPath, []byte("not a certificate\n"), 0o600); err != nil {
				t.Fatalf("write key: %v", err)
			}
			if err := os.WriteFile(caPath, []byte("not a certificate\n"), 0o600); err != nil {
				t.Fatalf("write ca: %v", err)
			}
			if !tc.missingCfg {
				if tc.invalidCfg {
					if err := os.WriteFile(configPath, []byte("{"), 0o600); err != nil {
						t.Fatalf("write invalid config: %v", err)
					}
				} else {
					tls := map[string]any{
						"cert_file":      certPath,
						"key_file":       keyPath,
						"client_ca_file": caPath,
					}
					if tc.dropKey {
						delete(tls, "key_file")
					}
					http := map[string]any{"bind_address": tc.bind}
					if tc.port != nil {
						http["port"] = tc.port
					}
					writeJSONFile(t, configPath, map[string]any{"http": http, "tls": tls})
				}
			}
			env := envWithPath(tmpDir,
				"REMOTE_ALPHA_CONFIG_PATH="+configPath,
				"REMOTE_ALPHA_BINARY_PATH=/usr/local/lib/execution-substrate/bin/egs",
			)
			output, code := runEGSHardeningRulesHelper(t, env, "remote_alpha_egs_hardening_runtime_meta")
			if code != 0 {
				t.Fatalf("runtime_meta exited %d:\n%s", code, output)
			}
			payload := parseEGSHardeningRulesJSON(t, output)
			requireEGSHardeningRulesEqual(t, "status", payload["status"], tc.wantStatus)
			if tc.wantError != "" {
				value, _ := payload["error"].(string)
				if tc.wantError == "non-empty" {
					if value == "" {
						t.Fatalf("error is empty: %v", payload)
					}
				} else {
					requireEGSHardeningRulesContains(t, "error", value, tc.wantError)
				}
			}
			if tc.check != nil {
				paths := map[string]string{"cert": certPath, "key": keyPath, "ca": caPath, "config": configPath}
				tc.check(t, payload, paths)
			}
		})
	}
}

func TestRemoteAlphaEGSHardeningRulesRuntimeShape(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		bind     string
		port     int
		certKind string
		keyKind  string
		caKind   string
		wantCode int
	}{
		{"shared tls accepted", "127.0.0.1", 8443, "shared", "shared", "shared", 0},
		{"dedicated tls accepted", "127.0.0.1", 8443, "dedicated", "dedicated", "dedicated", 0},
		{"wrong bind refused", "10.0.0.10", 8443, "shared", "shared", "shared", 1},
		{"wrong port refused", "127.0.0.1", 8444, "shared", "shared", "shared", 1},
		{"wrong cert path refused", "127.0.0.1", 8443, "other", "shared", "shared", 1},
		{"wrong key path refused", "127.0.0.1", 8443, "shared", "other", "shared", 1},
		{"wrong ca path refused", "127.0.0.1", 8443, "shared", "shared", "other", 1},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tmpDir := t.TempDir()
			sharedTLSDir := filepath.Join(tmpDir, "tls")
			dedicatedTLSDir := filepath.Join(tmpDir, "egs-tls")
			if err := os.MkdirAll(sharedTLSDir, 0o755); err != nil {
				t.Fatalf("mkdir shared tls: %v", err)
			}
			pick := func(kind, name string) string {
				switch kind {
				case "shared":
					return filepath.Join(sharedTLSDir, name)
				case "dedicated":
					return filepath.Join(dedicatedTLSDir, name)
				default:
					return filepath.Join(tmpDir, "other-"+name)
				}
			}
			binaryPath := filepath.Join(tmpDir, "egs")
			configPath := filepath.Join(tmpDir, "egs.json")
			healthcheckEnvPath := filepath.Join(tmpDir, "healthcheck.env")
			unitPath := filepath.Join(tmpDir, "egs.service")
			dropInDir := filepath.Join(tmpDir, "egs.service.d")
			dropInPath := filepath.Join(dropInDir, "10-account.conf")
			agsConfigPath := filepath.Join(tmpDir, "ags.json")
			esConfigPath := filepath.Join(tmpDir, "es.json")
			expected := egsHardeningExpectedSliceShell(binaryPath, configPath, healthcheckEnvPath, unitPath,
				dropInDir, dropInPath, sharedTLSDir, dedicatedTLSDir, agsConfigPath, esConfigPath)
			env := envWithPath(tmpDir)
			metaPath := filepath.Join(tmpDir, "shape.json")
			writeJSONFile(t, metaPath, map[string]any{
				"bind_address": tc.bind,
				"port":         tc.port,
				"tls": map[string]any{
					"cert_file":      pick(tc.certKind, "egs-server-cert.pem"),
					"key_file":       pick(tc.keyKind, "egs-server-key.pem"),
					"client_ca_file": pick(tc.caKind, "runtime-ca.pem"),
				},
			})
			body := expected + fmt.Sprintf("remote_alpha_egs_hardening_assert_runtime_shape %q\n", metaPath)
			output, code := runEGSHardeningRulesHelper(t, env, body)
			if tc.wantCode == 0 && code != 0 {
				t.Fatalf("exit %d:\n%s", code, output)
			}
			if tc.wantCode != 0 && code == 0 {
				t.Fatalf("expected refusal, got exit 0:\n%s", output)
			}
		})
	}
}

func TestRemoteAlphaEGSHardeningRulesServiceMetaConfigsAndHealthEnv(t *testing.T) {
	t.Parallel()

	t.Run("AGS runtime metadata", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name        string
			config      any
			missing     bool
			wantStatus  string
			wantHealth  string
			wantPublish string
			wantError   string
		}{
			{
				name:        "valid",
				config:      map[string]any{"http": map[string]any{"bind_address": "10.0.0.10", "port": 8444}},
				wantStatus:  "pass",
				wantHealth:  "https://10.0.0.10:8444/health",
				wantPublish: "https://10.0.0.10:8444/v1/artifacts:publish",
			},
			{
				name:       "missing port",
				config:     map[string]any{"http": map[string]any{"bind_address": "10.0.0.10"}},
				wantStatus: "fail",
			},
			{
				name:       "missing config",
				missing:    true,
				wantStatus: "fail",
				wantError:  "AGS config file does not exist",
			},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				tmpDir := t.TempDir()
				configPath := filepath.Join(tmpDir, "ags.json")
				if !tc.missing {
					writeJSONFile(t, configPath, tc.config)
				}
				env := envWithPath(tmpDir, "REMOTE_ALPHA_AGS_CONFIG_PATH="+configPath)
				output, code := runEGSHardeningRulesHelper(t, env, "remote_alpha_egs_hardening_ags_runtime_meta")
				if code != 0 {
					t.Fatalf("exit %d:\n%s", code, output)
				}
				payload := parseEGSHardeningRulesJSON(t, output)
				requireEGSHardeningRulesEqual(t, "status", payload["status"], tc.wantStatus)
				if tc.wantStatus != "pass" {
					value, _ := payload["error"].(string)
					if value == "" {
						t.Fatalf("error is empty: %v", payload)
					}
					if tc.wantError != "" {
						requireEGSHardeningRulesEqual(t, "error", payload["error"], tc.wantError)
					}
					return
				}
				requireEGSHardeningRulesEqual(t, "health_url", payload["health_url"], tc.wantHealth)
				requireEGSHardeningRulesEqual(t, "publish_url", payload["publish_url"], tc.wantPublish)
			})
		}
	})

	t.Run("ES runtime metadata", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name         string
			config       any
			missing      bool
			wantStatus   string
			wantHealth   string
			wantContract string
		}{
			{
				name:         "valid",
				config:       map[string]any{"http": map[string]any{"bind_address": "10.0.0.10", "port": 8445}},
				wantStatus:   "pass",
				wantHealth:   "https://10.0.0.10:8445/health",
				wantContract: "https://10.0.0.10:8445/v1/executions:contract",
			},
			{
				name:       "missing port",
				config:     map[string]any{"http": map[string]any{"bind_address": "10.0.0.10"}},
				wantStatus: "fail",
			},
			{
				name:       "missing config",
				missing:    true,
				wantStatus: "fail",
			},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				tmpDir := t.TempDir()
				configPath := filepath.Join(tmpDir, "es.json")
				if !tc.missing {
					writeJSONFile(t, configPath, tc.config)
				}
				env := envWithPath(tmpDir, "REMOTE_ALPHA_ES_CONFIG_PATH="+configPath)
				output, code := runEGSHardeningRulesHelper(t, env, "remote_alpha_egs_hardening_es_runtime_meta")
				if code != 0 {
					t.Fatalf("exit %d:\n%s", code, output)
				}
				payload := parseEGSHardeningRulesJSON(t, output)
				requireEGSHardeningRulesEqual(t, "status", payload["status"], tc.wantStatus)
				if tc.wantStatus != "pass" {
					value, _ := payload["error"].(string)
					if value == "" {
						t.Fatalf("error is empty: %v", payload)
					}
					return
				}
				requireEGSHardeningRulesEqual(t, "health_url", payload["health_url"], tc.wantHealth)
				requireEGSHardeningRulesEqual(t, "contract_url", payload["contract_url"], tc.wantContract)
			})
		}
	})

	t.Run("healthcheck env metadata", func(t *testing.T) {
		t.Parallel()

		valid := strings.Join([]string{
			"# a comment",
			"",
			"CA_CERT = /tmp/ca=x.pem",
			"OPERATOR_CERT = /tmp/operator-cert.pem",
			"OPERATOR_KEY = /tmp/operator-key.pem",
			"",
		}, "\n")
		cases := []struct {
			name       string
			content    string
			missing    bool
			wantStatus string
			wantCA     string
			wantCert   string
			wantKey    string
		}{
			{
				name:       "valid with comments spaces and equals",
				content:    valid,
				wantStatus: "pass",
				wantCA:     "/tmp/ca=x.pem",
				wantCert:   "/tmp/operator-cert.pem",
				wantKey:    "/tmp/operator-key.pem",
			},
			{
				name:       "missing ca",
				content:    "OPERATOR_CERT=/tmp/operator-cert.pem\nOPERATOR_KEY=/tmp/operator-key.pem\n",
				wantStatus: "fail",
			},
			{
				name:       "missing operator cert",
				content:    "CA_CERT=/tmp/ca.pem\nOPERATOR_KEY=/tmp/operator-key.pem\n",
				wantStatus: "fail",
			},
			{
				name:       "missing operator key",
				content:    "CA_CERT=/tmp/ca.pem\nOPERATOR_CERT=/tmp/operator-cert.pem\n",
				wantStatus: "fail",
			},
			{
				name:       "missing file",
				missing:    true,
				wantStatus: "fail",
			},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				tmpDir := t.TempDir()
				envPath := filepath.Join(tmpDir, "healthcheck.env")
				if !tc.missing {
					if err := os.WriteFile(envPath, []byte(tc.content), 0o600); err != nil {
						t.Fatalf("write health env: %v", err)
					}
				}
				env := envWithPath(tmpDir, "REMOTE_ALPHA_HEALTHCHECK_ENV_PATH="+envPath)
				output, code := runEGSHardeningRulesHelper(t, env, "remote_alpha_egs_hardening_health_env_meta")
				if code != 0 {
					t.Fatalf("exit %d:\n%s", code, output)
				}
				payload := parseEGSHardeningRulesJSON(t, output)
				requireEGSHardeningRulesEqual(t, "status", payload["status"], tc.wantStatus)
				if tc.wantStatus != "pass" {
					value, _ := payload["error"].(string)
					if value == "" {
						t.Fatalf("error is empty: %v", payload)
					}
					return
				}
				requireEGSHardeningRulesEqual(t, "ca_cert", payload["ca_cert"], tc.wantCA)
				requireEGSHardeningRulesEqual(t, "operator_cert", payload["operator_cert"], tc.wantCert)
				requireEGSHardeningRulesEqual(t, "operator_key", payload["operator_key"], tc.wantKey)
			})
		}
	})
}

func TestRemoteAlphaEGSHardeningRulesVerifyRuntimePaths(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	existing := map[string]string{}
	for _, name := range []string{
		"binary", "config", "cert", "key", "ca", "ags-config", "es-config",
		"health-ca", "health-cert", "health-key",
	} {
		path := filepath.Join(tmpDir, name)
		if err := os.WriteFile(path, []byte(name), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		existing[name] = path
	}
	runtimeMetaPath := filepath.Join(tmpDir, "runtime.json")
	agsMetaPath := filepath.Join(tmpDir, "ags.json")
	esMetaPath := filepath.Join(tmpDir, "es.json")
	healthMetaPath := filepath.Join(tmpDir, "health.json")
	write := func(t *testing.T, missing string) {
		t.Helper()
		pick := func(name string) string {
			if name == missing {
				return filepath.Join(tmpDir, "missing-"+name)
			}
			return existing[name]
		}
		writeJSONFile(t, runtimeMetaPath, map[string]any{
			"binary_path": pick("binary"),
			"config_path": pick("config"),
			"tls": map[string]any{
				"cert_file":      pick("cert"),
				"key_file":       pick("key"),
				"client_ca_file": pick("ca"),
			},
		})
		writeJSONFile(t, agsMetaPath, map[string]any{"config_path": pick("ags-config")})
		writeJSONFile(t, esMetaPath, map[string]any{"config_path": pick("es-config")})
		writeJSONFile(t, healthMetaPath, map[string]any{
			"ca_cert":       pick("health-ca"),
			"operator_cert": pick("health-cert"),
			"operator_key":  pick("health-key"),
		})
	}
	env := envWithPath(tmpDir)
	body := fmt.Sprintf(`remote_alpha_egs_hardening_verify_runtime_paths %q %q %q %q`,
		runtimeMetaPath, healthMetaPath, agsMetaPath, esMetaPath)
	write(t, "")
	output, code := runEGSHardeningRulesHelper(t, env, body)
	if code != 0 {
		t.Fatalf("all paths present exited %d:\n%s", code, output)
	}
	for _, missing := range []string{
		"binary", "config", "cert", "key", "ca", "ags-config", "es-config",
		"health-ca", "health-cert", "health-key",
	} {
		missing := missing
		t.Run("missing "+missing, func(t *testing.T) {
			write(t, missing)
			output, code := runEGSHardeningRulesHelper(t, env, body)
			if code == 0 {
				t.Fatalf("missing %s was accepted:\n%s", missing, output)
			}
			requireEGSHardeningRulesContains(t, "missing path output", output, filepath.Join(tmpDir, "missing-"+missing))
		})
	}
}

func TestRemoteAlphaEGSHardeningRulesUnitExecStart(t *testing.T) {
	t.Parallel()

	const binaryPath = "/opt/egs/bin/egs"
	const configPath = "/etc/egs.json"
	cases := []struct {
		name        string
		execStart   string
		wantCode    int
		wantMessage string
	}{
		{"valid", "/opt/egs/bin/egs -config /etc/egs.json", 0, ""},
		{"empty", "", 1, "failed to read ExecStart"},
		{"wrong binary", "/opt/other/bin/egs -config /etc/egs.json", 1, "does not contain expected binary path"},
		{"wrong config", "/opt/egs/bin/egs -config /etc/other.json", 1, "does not contain expected config path"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tmpDir := t.TempDir()
			fakeBin := filepath.Join(tmpDir, "bin")
			if err := os.Mkdir(fakeBin, 0o755); err != nil {
				t.Fatalf("mkdir fake bin: %v", err)
			}
			logPath := filepath.Join(tmpDir, "systemctl.log")
			writeExecutable(t, fakeBin, "systemctl", fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$*" >> %q
if [ "$1" != "show" ]; then
  exit 1
fi
if [ "$2" != "egs.service" ]; then
  exit 1
fi
if [ "$3" != "-p" ] || [ "$4" != "ExecStart" ]; then
  exit 1
fi
if [ -n "${FAKE_EXEC_START:-}" ]; then
  printf 'ExecStart=%%s\n' "$FAKE_EXEC_START"
fi
`, logPath))
			env := envWithPath(fakeBin,
				"FAKE_EXEC_START="+tc.execStart,
				"REMOTE_ALPHA_SERVICE_NAME=egs",
				"REMOTE_ALPHA_BINARY_PATH="+binaryPath,
				"REMOTE_ALPHA_CONFIG_PATH="+configPath,
			)
			output, code := runEGSHardeningRulesHelper(t, env, "remote_alpha_egs_hardening_assert_unit_execstart")
			if code != tc.wantCode {
				t.Fatalf("exit %d, want %d:\n%s", code, tc.wantCode, output)
			}
			if tc.wantMessage != "" {
				requireEGSHardeningRulesContains(t, "unit refusal", output, tc.wantMessage)
			}
			requireEGSHardeningRulesEqual(t, "systemctl log", readEGSHardeningRulesLog(t, logPath),
				"show egs.service -p ExecStart\n")
		})
	}
}

func TestRemoteAlphaEGSHardeningRulesEnsureGroupAndUser(t *testing.T) {
	t.Parallel()

	t.Run("group already exists does not call groupadd", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		logPath := filepath.Join(tmpDir, "groupadd.log")
		writeExecutable(t, fakeBin, "getent", "#!/bin/sh\nexit 0\n")
		writeExecutable(t, fakeBin, "groupadd", fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$*\" >> %q\nexit 0\n", logPath))
		env := envWithPath(fakeBin, "REMOTE_ALPHA_SERVICE_GROUP=egs")
		output, code := runEGSHardeningRulesHelper(t, env, "remote_alpha_egs_hardening_ensure_group")
		if code != 0 || output != "" {
			t.Fatalf("exit %d, output %q; want success and no output", code, output)
		}
		requireEGSHardeningRulesEqual(t, "groupadd calls", readEGSHardeningRulesLog(t, logPath), "")
	})

	t.Run("missing group calls groupadd --system", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		logPath := filepath.Join(tmpDir, "groupadd.log")
		writeExecutable(t, fakeBin, "getent", "#!/bin/sh\nexit 2\n")
		writeExecutable(t, fakeBin, "groupadd", fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$*\" >> %q\nexit 0\n", logPath))
		env := envWithPath(fakeBin, "REMOTE_ALPHA_SERVICE_GROUP=egs")
		output, code := runEGSHardeningRulesHelper(t, env, "remote_alpha_egs_hardening_ensure_group")
		if code != 0 {
			t.Fatalf("exit %d:\n%s", code, output)
		}
		requireEGSHardeningRulesEqual(t, "groupadd calls", readEGSHardeningRulesLog(t, logPath), "--system egs\n")
	})

	t.Run("groupadd failure is returned", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		writeExecutable(t, fakeBin, "getent", "#!/bin/sh\nexit 2\n")
		writeExecutable(t, fakeBin, "groupadd", "#!/bin/sh\nexit 1\n")
		env := envWithPath(fakeBin, "REMOTE_ALPHA_SERVICE_GROUP=egs")
		output, code := runEGSHardeningRulesHelper(t, env, "remote_alpha_egs_hardening_ensure_group")
		if code == 0 {
			t.Fatalf("groupadd failure was accepted:\n%s", output)
		}
	})

	writeUserFixture := func(t *testing.T, tmpDir string, userExists bool, groups string, useraddExit int) (string, string, string) {
		t.Helper()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		useraddLog := filepath.Join(tmpDir, "useradd.log")
		mktempDir := filepath.Join(tmpDir, "mktemp")
		mktempArgsLog := filepath.Join(tmpDir, "mktemp.args")
		mktempPathLog := filepath.Join(tmpDir, "mktemp.paths")
		if err := os.Mkdir(mktempDir, 0o700); err != nil {
			t.Fatalf("mkdir mktemp: %v", err)
		}
		exists := "0"
		if userExists {
			exists = "1"
		}
		writeExecutable(t, fakeBin, "id", fmt.Sprintf(`#!/bin/sh
if [ "$1" = "-u" ] && [ $# -eq 1 ]; then
  echo 0
  exit 0
fi
if [ "$1" = "-u" ] && [ "$2" = "egs" ]; then
  if [ %q = "1" ]; then
    echo 993
    exit 0
  fi
  exit 1
fi
if [ "$1" = "-gn" ] && [ "$2" = "egs" ]; then
  echo egs
  exit 0
fi
if [ "$1" = "-nG" ] && [ "$2" = "egs" ]; then
  echo %q
  exit 0
fi
exec /usr/bin/id "$@"
`, exists, groups))
		writeExecutable(t, fakeBin, "getent", fmt.Sprintf(`#!/bin/sh
if [ "$1" = "group" ] && [ "$2" = "egs" ]; then
  printf 'egs:x:993:\n'
  exit 0
fi
if [ "$1" = "passwd" ] && [ $# -eq 1 ]; then
  printf '%%s\n' 'egs:x:993:993::/nonexistent:/usr/sbin/nologin'
  printf '%%s\n' 'alice:x:1000:1000::/home/alice:/bin/zsh'
  exit 0
fi
exit 2
`))
		writeExecutable(t, fakeBin, "mktemp", fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$*" >> %q
path=%q
printf '%%s\n' "$path" >> %q
case " $* " in
  *" -d "*)
    mkdir "$path" || exit 1
    ;;
  *)
    : > "$path" || exit 1
    ;;
esac
printf '%%s\n' "$path"
`, mktempArgsLog, mktempDir+"/tmp.$$", mktempPathLog))
		writeExecutable(t, fakeBin, "useradd", fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$*" >> %q
exit %d
`, useraddLog, useraddExit))
		return fakeBin, useraddLog, mktempDir
	}
	tmpNamePattern := regexp.MustCompile(`^tmp\.[0-9]+$`)
	requireMktempUse := func(t *testing.T, tmpDir, mktempDir string) {
		t.Helper()
		args := strings.TrimSpace(readEGSHardeningRulesLog(t, filepath.Join(tmpDir, "mktemp.args")))
		requireEGSHardeningRulesEqual(t, "mktemp arguments", args, "")
		rawPaths := strings.TrimSpace(readEGSHardeningRulesLog(t, filepath.Join(tmpDir, "mktemp.paths")))
		paths := strings.Split(rawPaths, "\n")
		requireEGSHardeningRulesEqual(t, "mktemp path count", len(paths), 1)
		requireEGSHardeningRulesEqual(t, "mktemp folder", filepath.Dir(paths[0]), mktempDir)
		if !tmpNamePattern.MatchString(filepath.Base(paths[0])) {
			t.Fatalf("mktemp name %q does not match %s", filepath.Base(paths[0]), tmpNamePattern.String())
		}
	}

	t.Run("existing narrow user does not call useradd and removes temp file", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		fakeBin, useraddLog, mktempDir := writeUserFixture(t, tmpDir, true, "egs", 0)
		env := envWithPath(fakeBin,
			"FAKE_MKTEMP_DIR="+mktempDir,
			"REMOTE_ALPHA_SERVICE_USER=egs",
			"REMOTE_ALPHA_SERVICE_GROUP=egs",
		)
		output, code := runEGSHardeningRulesHelper(t, env, "remote_alpha_egs_hardening_ensure_user")
		if code != 0 {
			t.Fatalf("exit %d:\n%s", code, output)
		}
		requireEGSHardeningRulesEqual(t, "useradd calls", readEGSHardeningRulesLog(t, useraddLog), "")
		requireMktempUse(t, tmpDir, mktempDir)
		entries, err := os.ReadDir(mktempDir)
		if err != nil {
			t.Fatalf("read mktemp dir: %v", err)
		}
		requireEGSHardeningRulesEqual(t, "leftover temp files", len(entries), 0)
	})

	t.Run("existing broad user is refused and removes temp file", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		fakeBin, useraddLog, mktempDir := writeUserFixture(t, tmpDir, true, "egs docker", 0)
		env := envWithPath(fakeBin,
			"REMOTE_ALPHA_SERVICE_USER=egs",
			"REMOTE_ALPHA_SERVICE_GROUP=egs",
		)
		output, code := runEGSHardeningRulesHelper(t, env, "remote_alpha_egs_hardening_ensure_user")
		if code == 0 {
			t.Fatalf("broad existing user was accepted:\n%s", output)
		}
		requireEGSHardeningRulesContains(t, "broad account refusal", output, "supplementary groups present: docker")
		requireEGSHardeningRulesEqual(t, "useradd calls", readEGSHardeningRulesLog(t, useraddLog), "")
		requireMktempUse(t, tmpDir, mktempDir)
		entries, err := os.ReadDir(mktempDir)
		if err != nil {
			t.Fatalf("read mktemp dir: %v", err)
		}
		requireEGSHardeningRulesEqual(t, "leftover temp files", len(entries), 0)
	})

	t.Run("new user uses nologin from PATH and exact useradd flags", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		fakeBin, useraddLog, _ := writeUserFixture(t, tmpDir, false, "egs", 0)
		writeExecutable(t, fakeBin, "nologin", "#!/bin/sh\nexit 1\n")
		env := envWithPath(fakeBin,
			"REMOTE_ALPHA_SERVICE_USER=egs",
			"REMOTE_ALPHA_SERVICE_GROUP=egs",
		)
		output, code := runEGSHardeningRulesHelper(t, env, "remote_alpha_egs_hardening_ensure_user")
		if code != 0 {
			t.Fatalf("exit %d:\n%s", code, output)
		}
		want := "--system --gid egs --home-dir /nonexistent --no-create-home --shell " +
			filepath.Join(fakeBin, "nologin") + " egs\n"
		requireEGSHardeningRulesEqual(t, "useradd calls", readEGSHardeningRulesLog(t, useraddLog), want)
	})

	t.Run("new user fallback shell is /usr/sbin/nologin", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		fakeBin, useraddLog, _ := writeUserFixture(t, tmpDir, false, "egs", 0)
		env := []string{
			"PATH=" + fakeBin,
			"HOME=" + tmpDir,
			"LC_ALL=C",
			"REPO_ROOT=" + executionSubstrateRepoRoot,
			"REMOTE_ALPHA_SERVICE_USER=egs",
			"REMOTE_ALPHA_SERVICE_GROUP=egs",
			"FAKE_MKTEMP_DIR=" + tmpDir,
		}
		output, code := runEGSHardeningRulesHelper(t, env, "remote_alpha_egs_hardening_ensure_user")
		if code != 0 {
			t.Fatalf("exit %d:\n%s", code, output)
		}
		want := "--system --gid egs --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin egs\n"
		requireEGSHardeningRulesEqual(t, "useradd calls", readEGSHardeningRulesLog(t, useraddLog), want)
	})

	t.Run("useradd failure is returned", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		fakeBin, _, _ := writeUserFixture(t, tmpDir, false, "egs", 1)
		env := envWithPath(fakeBin,
			"REMOTE_ALPHA_SERVICE_USER=egs",
			"REMOTE_ALPHA_SERVICE_GROUP=egs",
		)
		output, code := runEGSHardeningRulesHelper(t, env, "remote_alpha_egs_hardening_ensure_user")
		if code == 0 {
			t.Fatalf("useradd failure was accepted:\n%s", output)
		}
	})
}

func TestRemoteAlphaEGSHardeningRulesPrepareTLSRewriteConfigAndDropin(t *testing.T) {
	t.Parallel()

	t.Run("prepare TLS copies exact bytes sets modes and ownership", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		chownLog := filepath.Join(tmpDir, "chown.log")
		writeExecutable(t, fakeBin, "chown", fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$*\" >> %q\nexit 0\n", chownLog))
		serviceFileGetent(t, fakeBin, "egs", os.Getgid())
		sourceCert := filepath.Join(tmpDir, "source-cert.pem")
		sourceKey := filepath.Join(tmpDir, "source-key.pem")
		sourceCA := filepath.Join(tmpDir, "source-ca.pem")
		if err := os.WriteFile(sourceCert, []byte("CERTIFICATE-BODY\n"), 0o600); err != nil {
			t.Fatalf("write source cert: %v", err)
		}
		if err := os.WriteFile(sourceKey, []byte("PRIVATE-KEY-BODY\n"), 0o600); err != nil {
			t.Fatalf("write source key: %v", err)
		}
		if err := os.WriteFile(sourceCA, []byte("CA-BODY\n"), 0o600); err != nil {
			t.Fatalf("write source ca: %v", err)
		}
		metaPath := filepath.Join(tmpDir, "runtime.json")
		writeJSONFile(t, metaPath, map[string]any{
			"tls": map[string]any{
				"cert_file":      sourceCert,
				"key_file":       sourceKey,
				"client_ca_file": sourceCA,
			},
		})
		tlsDir := filepath.Join(tmpDir, "egs-tls")
		if err := os.Mkdir(tlsDir, 0o755); err != nil {
			t.Fatalf("mkdir tls dir: %v", err)
		}
		certPath := filepath.Join(tlsDir, "egs-server-cert.pem")
		keyPath := filepath.Join(tlsDir, "egs-server-key.pem")
		caPath := filepath.Join(tlsDir, "runtime-ca.pem")
		env := envWithPath(fakeBin,
			"REMOTE_ALPHA_SERVICE_GROUP=egs",
			"REMOTE_ALPHA_TLS_DIR="+tlsDir,
			"REMOTE_ALPHA_TLS_CERT_PATH="+certPath,
			"REMOTE_ALPHA_TLS_KEY_PATH="+keyPath,
			"REMOTE_ALPHA_TLS_CLIENT_CA_PATH="+caPath,
		)
		body := fmt.Sprintf("umask 0077\nremote_alpha_egs_hardening_prepare_tls_material %q", metaPath)
		output, code := runEGSHardeningRulesHelper(t, env, body)
		if code != 0 || output != "" {
			t.Fatalf("exit %d, output %q", code, output)
		}
		requireEGSHardeningRulesEqual(t, "cert body", mustRead(t, certPath), "CERTIFICATE-BODY\n")
		requireEGSHardeningRulesEqual(t, "key body", mustRead(t, keyPath), "PRIVATE-KEY-BODY\n")
		requireEGSHardeningRulesEqual(t, "ca body", mustRead(t, caPath), "CA-BODY\n")
		for _, item := range []struct {
			path string
			mode os.FileMode
		}{
			{tlsDir, 0o710},
			{certPath, 0o640},
			{keyPath, 0o640},
			{caPath, 0o640},
		} {
			got := rootPathStat(t, item.path)
			requireEGSHardeningRulesEqual(t, "mode of "+item.path, got.mode, item.mode)
			requireEGSHardeningRulesEqual(t, "owner of "+item.path, got.uid, os.Geteuid())
			if item.path != tlsDir {
				requireEGSHardeningRulesEqual(t, "group of "+item.path, got.gid, os.Getgid())
			}
		}
		wantChown := []string{
			"root:egs " + tlsDir,
		}
		lines := strings.Split(strings.TrimSuffix(readEGSHardeningRulesLog(t, chownLog), "\n"), "\n")
		sort.Strings(lines)
		sort.Strings(wantChown)
		requireEGSHardeningRulesEqual(t, "chown calls", lines, wantChown)
		requireFolderHolds(t, tlsDir, "egs-server-cert.pem", "egs-server-key.pem", "runtime-ca.pem")
	})

	t.Run("rewrite config keeps other fields and sets dedicated tls paths", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		chownLog := filepath.Join(tmpDir, "chown.log")
		writeExecutable(t, fakeBin, "chown", fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$*\" >> %q\nexit 0\n", chownLog))
		serviceFileGetent(t, fakeBin, "egs", os.Getgid())
		configPath := filepath.Join(tmpDir, "egs.json")
		writeJSONFile(t, configPath, map[string]any{
			"custom_keep": "keep-me",
			"tls": map[string]any{
				"cert_file":      "/old/cert.pem",
				"key_file":       "/old/key.pem",
				"client_ca_file": "/old/ca.pem",
				"min_version":    "1.3",
			},
		})
		certPath := filepath.Join(tmpDir, "egs-tls", "egs-server-cert.pem")
		keyPath := filepath.Join(tmpDir, "egs-tls", "egs-server-key.pem")
		caPath := filepath.Join(tmpDir, "egs-tls", "runtime-ca.pem")
		env := envWithPath(fakeBin,
			"REMOTE_ALPHA_SERVICE_GROUP=egs",
			"REMOTE_ALPHA_CONFIG_PATH="+configPath,
			"REMOTE_ALPHA_TLS_CERT_PATH="+certPath,
			"REMOTE_ALPHA_TLS_KEY_PATH="+keyPath,
			"REMOTE_ALPHA_TLS_CLIENT_CA_PATH="+caPath,
		)
		output, code := runEGSHardeningRulesHelper(t, env, "umask 0077\nremote_alpha_egs_hardening_rewrite_config")
		if code != 0 || output != "" {
			t.Fatalf("exit %d, output %q", code, output)
		}
		config := readJSONFile(t, configPath)
		requireEGSHardeningRulesEqual(t, "custom_keep", config["custom_keep"], "keep-me")
		tls := jsonMap(t, config["tls"])
		requireEGSHardeningRulesEqual(t, "tls.cert_file", tls["cert_file"], certPath)
		requireEGSHardeningRulesEqual(t, "tls.key_file", tls["key_file"], keyPath)
		requireEGSHardeningRulesEqual(t, "tls.client_ca_file", tls["client_ca_file"], caPath)
		requireEGSHardeningRulesEqual(t, "tls.min_version", tls["min_version"], "1.3")
		got := rootPathStat(t, configPath)
		requireEGSHardeningRulesEqual(t, "config mode", got.mode, os.FileMode(0o640))
		requireEGSHardeningRulesEqual(t, "config owner", got.uid, os.Geteuid())
		requireEGSHardeningRulesEqual(t, "config group", got.gid, os.Getgid())
		left, err := filepath.Glob(filepath.Join(tmpDir, ".egs.json.*.tmp"))
		if err != nil {
			t.Fatalf("glob config temp: %v", err)
		}
		requireEGSHardeningRulesEqual(t, "leftover config temp files", len(left), 0)
		requireEGSHardeningRulesEqual(t, "chown calls", readEGSHardeningRulesLog(t, chownLog), "")
	})

	t.Run("write dropin writes exact content and mode into existing dir", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		dropInDir := filepath.Join(tmpDir, "egs.service.d")
		if err := os.Mkdir(dropInDir, 0o755); err != nil {
			t.Fatalf("mkdir dropin dir: %v", err)
		}
		dropInPath := filepath.Join(dropInDir, "10-account.conf")
		env := envWithPath(tmpDir,
			"REMOTE_ALPHA_SERVICE_DROPIN_DIR="+dropInDir,
			"REMOTE_ALPHA_SERVICE_DROPIN_PATH="+dropInPath,
			"REMOTE_ALPHA_SERVICE_USER=egs",
			"REMOTE_ALPHA_SERVICE_GROUP=egs",
		)
		output, code := runEGSHardeningRulesHelper(t, env, "umask 0077\nremote_alpha_egs_hardening_write_dropin")
		if code != 0 || output != "" {
			t.Fatalf("exit %d, output %q", code, output)
		}
		want := "[Service]\nUser=egs\nGroup=egs\nUMask=0027\n"
		requireEGSHardeningRulesEqual(t, "dropin content", mustRead(t, dropInPath), want)
		info, err := os.Stat(dropInPath)
		if err != nil {
			t.Fatalf("stat dropin: %v", err)
		}
		requireEGSHardeningRulesEqual(t, "dropin mode", info.Mode().Perm(), os.FileMode(0o644))
	})
}

func writeEGSHardeningRulesHealthCurl(t *testing.T, dir string) {
	t.Helper()
	writeExecutable(t, dir, "curl", `#!/bin/bash
printf '%s\0' "$@" > "$FAKE_CURL_ARGS_FILE"
status="${FAKE_CURL_STATUS:-200}"
if [ -n "${FAKE_CURL_BODY_FILE:-}" ]; then
  cat "$FAKE_CURL_BODY_FILE"
fi
wformat=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "--write-out" ]; then
    wformat="$arg"
    prev=""
    continue
  fi
  if [ "$arg" = "--write-out" ]; then
    prev="--write-out"
  fi
done
if [ -n "$wformat" ] && [ "${FAKE_CURL_OMIT_WRITE_OUT:-}" != "1" ]; then
  http_code='%{http_code}'
  printf '%s' "${wformat//"$http_code"/$status}"
fi
if [ -n "${FAKE_CURL_ERROR_FILE:-}" ]; then
  cat "$FAKE_CURL_ERROR_FILE" >&2
  exit "${FAKE_CURL_EXIT:-22}"
fi
`)
}

func writeEGSHardeningRulesSimpleCurl(t *testing.T, dir string) {
	t.Helper()
	writeExecutable(t, dir, "curl", `#!/bin/bash
printf '%s\0' "$@" > "$FAKE_CURL_ARGS_FILE"
if [ -n "${FAKE_CURL_RESPONSE_FILE:-}" ]; then
  cat "$FAKE_CURL_RESPONSE_FILE"
fi
if [ -n "${FAKE_CURL_ERROR_FILE:-}" ]; then
  cat "$FAKE_CURL_ERROR_FILE" >&2
fi
exit "${FAKE_CURL_EXIT:-0}"
`)
}

func readEGSHardeningRulesCurlArgs(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read curl args %s: %v", path, err)
	}
	parts := strings.Split(string(data), "\x00")
	if len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	return parts
}

func TestRemoteAlphaEGSHardeningRulesHealthProbeTLSArgsAndRules(t *testing.T) {
	t.Parallel()

	writeFixture := func(t *testing.T) (string, string, string, string, string) {
		t.Helper()
		tmpDir := t.TempDir()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		writeEGSHardeningRulesHealthCurl(t, fakeBin)
		healthMetaPath := filepath.Join(tmpDir, "health-env.json")
		writeJSONFile(t, healthMetaPath, map[string]any{
			"ca_cert":       "/certs/ca.pem",
			"operator_cert": "/certs/operator.pem",
			"operator_key":  "/certs/operator.key",
		})
		bodyPath := filepath.Join(tmpDir, "body.txt")
		errorPath := filepath.Join(tmpDir, "curl-error.txt")
		return tmpDir, fakeBin, healthMetaPath, bodyPath, errorPath
	}
	run := func(t *testing.T, tmpDir, fakeBin, healthMetaPath, body, status, resolve string, extraEnv ...string) (string, int, string, string, string, string) {
		t.Helper()
		bodyPath := filepath.Join(tmpDir, "body.txt")
		if err := os.WriteFile(bodyPath, []byte(body), 0o600); err != nil {
			t.Fatalf("write body: %v", err)
		}
		argsPath := filepath.Join(tmpDir, "args.bin")
		responsePath := filepath.Join(tmpDir, "response.txt")
		errorPath := filepath.Join(tmpDir, "curl-error.txt")
		env := envWithPath(fakeBin,
			"FAKE_CURL_ARGS_FILE="+argsPath,
			"FAKE_CURL_BODY_FILE="+bodyPath,
			"FAKE_CURL_STATUS="+status,
		)
		env = append(env, extraEnv...)
		bodyCall := fmt.Sprintf(`remote_alpha_egs_hardening_health_probe_meta %q %q %q %q %q %q`,
			"https://127.0.0.1:8443/health", resolve, healthMetaPath, responsePath, errorPath, "artifact_registry")
		output, code := runEGSHardeningRulesHelper(t, env, bodyCall)
		return output, code, argsPath, responsePath, errorPath, readEGSHardeningRulesTextIfExists(t, responsePath)
	}

	t.Run("with resolve uses exact mTLS curl arguments and reports dependency", func(t *testing.T) {
		t.Parallel()

		tmpDir, fakeBin, healthMetaPath, _, _ := writeFixture(t)
		body := `{"service":"execution-governance","status":"healthy","ready":true,"additional_properties":{"dependencies":{"artifact_registry":"healthy"}}}`
		const resolve = "egs.example.test:8443:127.0.0.1"
		output, code, argsPath, responsePath, _, _ := run(t, tmpDir, fakeBin, healthMetaPath, body, "200", resolve)
		if code != 0 {
			t.Fatalf("exit %d:\n%s", code, output)
		}
		payload := parseEGSHardeningRulesJSON(t, output)
		requireEGSHardeningRulesEqual(t, "status", payload["status"], "pass")
		requireEGSHardeningRulesEqual(t, "url", payload["url"], "https://127.0.0.1:8443/health")
		requireEGSHardeningRulesEqual(t, "ready", payload["ready"], true)
		requireEGSHardeningRulesEqual(t, "service", payload["service"], "execution-governance")
		requireEGSHardeningRulesEqual(t, "dependency_artifact_registry", payload["dependency_artifact_registry"], "healthy")
		wantArgs := []string{
			"--fail-with-body",
			"--silent",
			"--show-error",
			"--connect-timeout",
			"5",
			"--max-time",
			"20",
			"--cacert",
			"/certs/ca.pem",
			"--cert",
			"/certs/operator.pem",
			"--key",
			"/certs/operator.key",
			"--write-out",
			"\n%{http_code}",
			"--resolve",
			resolve,
			"https://127.0.0.1:8443/health",
		}
		requireEGSHardeningRulesEqual(t, "curl arguments", readEGSHardeningRulesCurlArgs(t, argsPath), wantArgs)
		requireEGSHardeningRulesEqual(t, "raw response body", mustRead(t, responsePath), body+"\n200")
	})

	t.Run("without resolve omits --resolve", func(t *testing.T) {
		t.Parallel()

		tmpDir, fakeBin, healthMetaPath, _, _ := writeFixture(t)
		body := `{"status":"healthy","ready":true}`
		output, code, argsPath, _, _, _ := run(t, tmpDir, fakeBin, healthMetaPath, body, "200", "")
		if code != 0 {
			t.Fatalf("exit %d:\n%s", code, output)
		}
		payload := parseEGSHardeningRulesJSON(t, output)
		requireEGSHardeningRulesEqual(t, "status", payload["status"], "pass")
		wantArgs := []string{
			"--fail-with-body",
			"--silent",
			"--show-error",
			"--connect-timeout",
			"5",
			"--max-time",
			"20",
			"--cacert",
			"/certs/ca.pem",
			"--cert",
			"/certs/operator.pem",
			"--key",
			"/certs/operator.key",
			"--write-out",
			"\n%{http_code}",
			"https://127.0.0.1:8443/health",
		}
		requireEGSHardeningRulesEqual(t, "curl arguments", readEGSHardeningRulesCurlArgs(t, argsPath), wantArgs)
	})

	t.Run("indented multiline ready body is accepted", func(t *testing.T) {
		t.Parallel()

		tmpDir, fakeBin, healthMetaPath, _, _ := writeFixture(t)
		body := indentedJSON(t, esHealthBody(true))
		output, code, _, _, _, _ := run(t, tmpDir, fakeBin, healthMetaPath, body, "200", "")
		if code != 0 {
			t.Fatalf("exit %d:\n%s", code, output)
		}
		payload := parseEGSHardeningRulesJSON(t, output)
		requireEGSHardeningRulesEqual(t, "status", payload["status"], "pass")
		requireEGSHardeningRulesEqual(t, "dependency_artifact_registry", payload["dependency_artifact_registry"], "healthy")
	})

	notReady := []struct {
		name string
		body string
	}{
		{"ready as number one", `{"status":"healthy","ready":1}`},
		{"unhealthy with ready true", `{"status":"unhealthy","ready":true}`},
		{"status uppercase", `{"status":"Healthy","ready":true}`},
		{"status with trailing space", `{"status":"healthy ","ready":true}`},
		{"json null", `null`},
	}
	for _, tc := range notReady {
		tc := tc
		t.Run("not ready/"+tc.name, func(t *testing.T) {
			t.Parallel()

			tmpDir, fakeBin, healthMetaPath, _, _ := writeFixture(t)
			output, code, _, _, _, _ := run(t, tmpDir, fakeBin, healthMetaPath, tc.body, "200", "")
			if code != 0 {
				t.Fatalf("exit %d:\n%s", code, output)
			}
			payload := parseEGSHardeningRulesJSON(t, output)
			requireEGSHardeningRulesEqual(t, "status", payload["status"], "fail")
		})
	}

	t.Run("missing status code reports status missing", func(t *testing.T) {
		t.Parallel()

		tmpDir, fakeBin, healthMetaPath, _, _ := writeFixture(t)
		body := `{"status":"healthy","ready":true}`
		output, code, _, _, _, _ := run(t, tmpDir, fakeBin, healthMetaPath, body, "200", "", "FAKE_CURL_OMIT_WRITE_OUT=1")
		if code != 1 {
			t.Fatalf("exit %d, want 1:\n%s", code, output)
		}
		payload := parseEGSHardeningRulesJSON(t, output)
		requireEGSHardeningRulesEqual(t, "status", payload["status"], "fail")
		value, _ := payload["error"].(string)
		requireEGSHardeningRulesContains(t, "error", value, "status missing")
	})

	t.Run("status 000 with exit zero is not HTTP 200", func(t *testing.T) {
		t.Parallel()

		tmpDir, fakeBin, healthMetaPath, _, _ := writeFixture(t)
		body := `{"status":"healthy","ready":true}`
		output, code, _, _, _, _ := run(t, tmpDir, fakeBin, healthMetaPath, body, "000", "")
		if code != 1 {
			t.Fatalf("exit %d, want 1:\n%s", code, output)
		}
		payload := parseEGSHardeningRulesJSON(t, output)
		requireEGSHardeningRulesEqual(t, "status", payload["status"], "fail")
		value, _ := payload["error"].(string)
		requireEGSHardeningRulesContains(t, "error", value, "status missing")
	})

	t.Run("failure branch reports HTTP code over curl error", func(t *testing.T) {
		t.Parallel()

		tmpDir, fakeBin, healthMetaPath, _, _ := writeFixture(t)
		body := `{"status":"healthy","ready":true}`
		errorSource := filepath.Join(tmpDir, "curl-error-source.txt")
		if err := os.WriteFile(errorSource, []byte("curl: (22) The requested URL returned error: 503\n"), 0o600); err != nil {
			t.Fatalf("write curl error: %v", err)
		}
		output, code, _, _, _, _ := run(t, tmpDir, fakeBin, healthMetaPath, body, "503", "",
			"FAKE_CURL_ERROR_FILE="+errorSource, "FAKE_CURL_EXIT=22")
		if code != 1 {
			t.Fatalf("exit %d, want 1:\n%s", code, output)
		}
		payload := parseEGSHardeningRulesJSON(t, output)
		requireEGSHardeningRulesEqual(t, "status", payload["status"], "fail")
		requireEGSHardeningRulesEqual(t, "error", payload["error"], "HTTP 503")
	})

	t.Run("failure branch with status 000 reports curl error", func(t *testing.T) {
		t.Parallel()

		tmpDir, fakeBin, healthMetaPath, _, _ := writeFixture(t)
		errorSource := filepath.Join(tmpDir, "curl-error-source.txt")
		if err := os.WriteFile(errorSource, []byte("curl: (7) failed to connect\n"), 0o600); err != nil {
			t.Fatalf("write curl error: %v", err)
		}
		output, code, _, _, _, _ := run(t, tmpDir, fakeBin, healthMetaPath, "", "000", "",
			"FAKE_CURL_ERROR_FILE="+errorSource, "FAKE_CURL_EXIT=22")
		if code != 1 {
			t.Fatalf("exit %d, want 1:\n%s", code, output)
		}
		payload := parseEGSHardeningRulesJSON(t, output)
		requireEGSHardeningRulesEqual(t, "status", payload["status"], "fail")
		requireEGSHardeningRulesEqual(t, "error", payload["error"], "curl: (7) failed to connect")
	})

	t.Run("plain branch failure reports HTTP code over curl error", func(t *testing.T) {
		t.Parallel()

		tmpDir, fakeBin, healthMetaPath, _, _ := writeFixture(t)
		body := `{"status":"healthy","ready":true}`
		errorSource := filepath.Join(tmpDir, "curl-error-source.txt")
		if err := os.WriteFile(errorSource, []byte("curl: (22) The requested URL returned error: 503\n"), 0o600); err != nil {
			t.Fatalf("write curl error: %v", err)
		}
		output, code, _, _, _, _ := run(t, tmpDir, fakeBin, healthMetaPath, body, "503", "",
			"FAKE_CURL_ERROR_FILE="+errorSource, "FAKE_CURL_EXIT=22")
		if code != 1 {
			t.Fatalf("exit %d, want 1:\n%s", code, output)
		}
		payload := parseEGSHardeningRulesJSON(t, output)
		requireEGSHardeningRulesEqual(t, "status", payload["status"], "fail")
		requireEGSHardeningRulesEqual(t, "error", payload["error"], "HTTP 503")
	})

	t.Run("missing dependency is reported empty", func(t *testing.T) {
		t.Parallel()

		tmpDir, fakeBin, healthMetaPath, _, _ := writeFixture(t)
		body := `{"status":"healthy","ready":true,"service":"execution-governance"}`
		output, code, _, _, _, _ := run(t, tmpDir, fakeBin, healthMetaPath, body, "200", "")
		if code != 0 {
			t.Fatalf("exit %d, want 0:\n%s", code, output)
		}
		payload := parseEGSHardeningRulesJSON(t, output)
		requireEGSHardeningRulesEqual(t, "status", payload["status"], "pass")
		requireEGSHardeningRulesEqual(t, "ready", payload["ready"], true)
		requireEGSHardeningRulesEqual(t, "service", payload["service"], "execution-governance")
		requireEGSHardeningRulesEqual(t, "dependency_artifact_registry", payload["dependency_artifact_registry"], "")
	})
}

func EGSHardeningRulesDigestBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func EGSHardeningRulesDigestJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal digest value: %v", err)
	}
	return EGSHardeningRulesDigestBytes(data)
}

func TestRemoteAlphaEGSHardeningRulesWritePublishRequest(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	requestPath := filepath.Join(tmpDir, "request.json")
	env := envWithPath(tmpDir)
	body := fmt.Sprintf("remote_alpha_egs_hardening_write_publish_request %q", requestPath)
	output, code := runEGSHardeningRulesHelper(t, env, body)
	if code != 0 || output != "" {
		t.Fatalf("exit %d, output %q", code, output)
	}
	request := readJSONFile(t, requestPath)
	payloadBytes := []byte("#!/bin/sh\necho remote-alpha-egs-posture-publish-probe-host-local\n")
	buildLog := []byte("remote-alpha-egs-posture-publish-probe-host-local\n")
	intent := map[string]any{
		"kind":       "remote-alpha-egs-posture-publish-probe-host-local",
		"entrypoint": "./entrypoint",
		"args":       []any{},
		"scope":      "remote-host-local-operator",
	}
	derivation := map[string]any{
		"kind":                "static-script",
		"platform":            "docker",
		"constraints_profile": "bounded-default",
	}
	want := map[string]any{
		"artifact_payload_b64": base64.StdEncoding.EncodeToString(payloadBytes),
		"artifact": map[string]any{
			"artifact_type": "static-script",
			"intent_digest": EGSHardeningRulesDigestJSON(t, intent),
		},
		"publication": map[string]any{
			"policy_decisions": []any{map[string]any{"rule": "allow", "result": "applied"}},
			"build_log_digest": EGSHardeningRulesDigestBytes(buildLog),
		},
		"admission": map[string]any{
			"runtime": map[string]any{
				"environment_variables": []any{},
				"required_capabilities": []any{},
			},
			"access": map[string]any{
				"network_access": false,
			},
			"derivation": map[string]any{
				"derivation_spec_digest": EGSHardeningRulesDigestJSON(t, derivation),
				"output_id":              "runtime",
			},
			"workload": map[string]any{
				"target_platform": "docker",
			},
		},
	}
	requireEGSHardeningRulesEqual(t, "publish request", request, want)
}

type EGSHardeningRulesProbeResult struct {
	Payload      map[string]any
	Code         int
	Args         []string
	ResponsePath string
	ResponseText string
	RequestPath  string
	Output       string
}

func runEGSHardeningRulesPublishProbe(t *testing.T, responseBody string, exitCode int, errorText string) EGSHardeningRulesProbeResult {
	t.Helper()
	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.Mkdir(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	writeEGSHardeningRulesSimpleCurl(t, fakeBin)
	healthMetaPath := filepath.Join(tmpDir, "health-env.json")
	writeJSONFile(t, healthMetaPath, map[string]any{
		"ca_cert":       "/certs/ca.pem",
		"operator_cert": "/certs/operator.pem",
		"operator_key":  "/certs/operator.key",
	})
	agsMetaPath := filepath.Join(tmpDir, "ags.json")
	writeJSONFile(t, agsMetaPath, map[string]any{
		"publish_url": "https://10.0.0.10:8444/v1/artifacts:publish",
	})
	responsePath := filepath.Join(tmpDir, "response.json")
	errorPath := filepath.Join(tmpDir, "error.txt")
	requestPath := filepath.Join(tmpDir, "request.json")
	responseFile := filepath.Join(tmpDir, "response-source.json")
	errorFile := filepath.Join(tmpDir, "error-source.txt")
	argsPath := filepath.Join(tmpDir, "args.bin")
	if err := os.WriteFile(responseFile, []byte(responseBody), 0o600); err != nil {
		t.Fatalf("write response source: %v", err)
	}
	if err := os.WriteFile(errorFile, []byte(errorText), 0o600); err != nil {
		t.Fatalf("write error source: %v", err)
	}
	env := envWithPath(fakeBin,
		"FAKE_CURL_ARGS_FILE="+argsPath,
		"FAKE_CURL_RESPONSE_FILE="+responseFile,
		"FAKE_CURL_ERROR_FILE="+errorFile,
		"FAKE_CURL_EXIT="+fmt.Sprint(exitCode),
	)
	body := fmt.Sprintf(`remote_alpha_egs_hardening_publish_probe_meta %q %q %q %q %q`,
		agsMetaPath, healthMetaPath, responsePath, errorPath, requestPath)
	output, code := runEGSHardeningRulesHelper(t, env, body)
	result := EGSHardeningRulesProbeResult{
		Code:         code,
		ResponsePath: responsePath,
		ResponseText: readEGSHardeningRulesTextIfExists(t, responsePath),
		RequestPath:  requestPath,
		Output:       output,
	}
	if args, err := os.ReadFile(argsPath); err == nil {
		parts := strings.Split(string(args), "\x00")
		if len(parts) > 0 && parts[len(parts)-1] == "" {
			parts = parts[:len(parts)-1]
		}
		result.Args = parts
	} else {
		t.Fatalf("read curl args: %v", err)
	}
	if strings.TrimSpace(output) != "" {
		result.Payload = parseEGSHardeningRulesJSON(t, output)
	}
	return result
}

func runEGSHardeningRulesContractProbe(t *testing.T, responseBody string, exitCode int, errorText string) EGSHardeningRulesProbeResult {
	t.Helper()
	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.Mkdir(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	writeEGSHardeningRulesSimpleCurl(t, fakeBin)
	healthMetaPath := filepath.Join(tmpDir, "health-env.json")
	writeJSONFile(t, healthMetaPath, map[string]any{
		"ca_cert":       "/certs/ca.pem",
		"operator_cert": "/certs/operator.pem",
		"operator_key":  "/certs/operator.key",
	})
	esMetaPath := filepath.Join(tmpDir, "es.json")
	writeJSONFile(t, esMetaPath, map[string]any{
		"contract_url": "https://10.0.0.10:8445/v1/executions:contract",
	})
	responsePath := filepath.Join(tmpDir, "response.json")
	errorPath := filepath.Join(tmpDir, "error.txt")
	responseFile := filepath.Join(tmpDir, "response-source.json")
	errorFile := filepath.Join(tmpDir, "error-source.txt")
	argsPath := filepath.Join(tmpDir, "args.bin")
	if err := os.WriteFile(responseFile, []byte(responseBody), 0o600); err != nil {
		t.Fatalf("write response source: %v", err)
	}
	if err := os.WriteFile(errorFile, []byte(errorText), 0o600); err != nil {
		t.Fatalf("write error source: %v", err)
	}
	env := envWithPath(fakeBin,
		"FAKE_CURL_ARGS_FILE="+argsPath,
		"FAKE_CURL_RESPONSE_FILE="+responseFile,
		"FAKE_CURL_ERROR_FILE="+errorFile,
		"FAKE_CURL_EXIT="+fmt.Sprint(exitCode),
	)
	body := fmt.Sprintf(`remote_alpha_egs_hardening_contract_probe_meta %q %q %q %q`,
		esMetaPath, healthMetaPath, responsePath, errorPath)
	output, code := runEGSHardeningRulesHelper(t, env, body)
	result := EGSHardeningRulesProbeResult{
		Code:         code,
		ResponsePath: responsePath,
		ResponseText: readEGSHardeningRulesTextIfExists(t, responsePath),
		Output:       output,
	}
	if args, err := os.ReadFile(argsPath); err == nil {
		parts := strings.Split(string(args), "\x00")
		if len(parts) > 0 && parts[len(parts)-1] == "" {
			parts = parts[:len(parts)-1]
		}
		result.Args = parts
	} else {
		t.Fatalf("read curl args: %v", err)
	}
	if strings.TrimSpace(output) != "" {
		result.Payload = parseEGSHardeningRulesJSON(t, output)
	}
	return result
}

func TestRemoteAlphaEGSHardeningRulesPublishProbe(t *testing.T) {
	t.Parallel()

	const publishURL = "https://10.0.0.10:8444/v1/artifacts:publish"
	validBody := `{"published":true,"artifact_digest":"sha256:egs-rules"}`
	result := runEGSHardeningRulesPublishProbe(t, validBody, 0, "")
	if result.Code != 0 {
		t.Fatalf("exit %d:\n%s", result.Code, result.Output)
	}
	requireEGSHardeningRulesEqual(t, "status", result.Payload["status"], "pass")
	requireEGSHardeningRulesEqual(t, "url", result.Payload["url"], publishURL)
	requireEGSHardeningRulesEqual(t, "published", result.Payload["published"], true)
	requireEGSHardeningRulesEqual(t, "artifact_digest", result.Payload["artifact_digest"], "sha256:egs-rules")
	request := readJSONFile(t, result.RequestPath)
	if value, _ := request["artifact_payload_b64"].(string); value == "" {
		t.Fatalf("request was not written: %v", request)
	}
	wantArgs := []string{
		"--fail-with-body",
		"--silent",
		"--show-error",
		"--connect-timeout",
		"5",
		"--max-time",
		"20",
		"--cacert",
		"/certs/ca.pem",
		"--cert",
		"/certs/operator.pem",
		"--key",
		"/certs/operator.key",
		"--header",
		"content-type: application/json",
		"--data",
		"@" + result.RequestPath,
		publishURL,
	}
	requireEGSHardeningRulesEqual(t, "curl arguments", result.Args, wantArgs)
	requireEGSHardeningRulesEqual(t, "raw response body", result.ResponseText, validBody)

	t.Run("published false reports fail", func(t *testing.T) {
		t.Parallel()

		failed := runEGSHardeningRulesPublishProbe(t, `{"published":false,"artifact_digest":""}`, 0, "")
		if failed.Code != 0 {
			t.Fatalf("exit %d:\n%s", failed.Code, failed.Output)
		}
		requireEGSHardeningRulesEqual(t, "status", failed.Payload["status"], "fail")
		requireEGSHardeningRulesEqual(t, "published", failed.Payload["published"], false)
	})

	t.Run("published number one is not true", func(t *testing.T) {
		t.Parallel()

		failed := runEGSHardeningRulesPublishProbe(t, `{"published":1,"artifact_digest":"sha256:x"}`, 0, "")
		if failed.Code != 0 {
			t.Fatalf("exit %d:\n%s", failed.Code, failed.Output)
		}
		requireEGSHardeningRulesEqual(t, "status", failed.Payload["status"], "fail")
		requireEGSHardeningRulesEqual(t, "published", failed.Payload["published"], false)
	})

	t.Run("curl error refuses and does not leak response body", func(t *testing.T) {
		t.Parallel()

		failed := runEGSHardeningRulesPublishProbe(t, `{"secret":"do-not-leak"}`, 22, "publish TLS error")
		if failed.Code != 1 {
			t.Fatalf("exit %d, want 1:\n%s", failed.Code, failed.Output)
		}
		requireEGSHardeningRulesEqual(t, "status", failed.Payload["status"], "fail")
		requireEGSHardeningRulesEqual(t, "error", failed.Payload["error"], "publish TLS error")
		requireEGSHardeningRulesEqual(t, "response body presence", strings.Contains(failed.Output, "do-not-leak"), false)
	})
}

func TestRemoteAlphaEGSHardeningRulesContractProbe(t *testing.T) {
	t.Parallel()

	const contractURL = "https://10.0.0.10:8445/v1/executions:contract"
	validBody := `{"schema_version":"execution-substrate.producer-contract/v1",` +
		`"service":"execution","governed_execution":{"contract":"governed-execution-producer/v1","enabled":true}}`
	result := runEGSHardeningRulesContractProbe(t, validBody, 0, "")
	if result.Code != 0 {
		t.Fatalf("exit %d:\n%s", result.Code, result.Output)
	}
	requireEGSHardeningRulesEqual(t, "status", result.Payload["status"], "pass")
	requireEGSHardeningRulesEqual(t, "url", result.Payload["url"], contractURL)
	requireEGSHardeningRulesEqual(t, "schema_version", result.Payload["schema_version"], "execution-substrate.producer-contract/v1")
	requireEGSHardeningRulesEqual(t, "service", result.Payload["service"], "execution")
	requireEGSHardeningRulesEqual(t, "governed_execution_contract", result.Payload["governed_execution_contract"], "governed-execution-producer/v1")
	requireEGSHardeningRulesEqual(t, "governed_execution_enabled", result.Payload["governed_execution_enabled"], true)
	wantArgs := []string{
		"--fail-with-body",
		"--silent",
		"--show-error",
		"--connect-timeout",
		"5",
		"--max-time",
		"20",
		"--cacert",
		"/certs/ca.pem",
		"--cert",
		"/certs/operator.pem",
		"--key",
		"/certs/operator.key",
		contractURL,
	}
	requireEGSHardeningRulesEqual(t, "curl arguments", result.Args, wantArgs)
	requireEGSHardeningRulesEqual(t, "raw response body", result.ResponseText, validBody)

	failures := []struct {
		name string
		body string
	}{
		{
			name: "missing governed execution",
			body: `{"schema_version":"execution-substrate.producer-contract/v1","service":"execution"}`,
		},
		{
			name: "wrong schema version",
			body: `{"schema_version":"other","service":"execution","governed_execution":{"contract":"governed-execution-producer/v1","enabled":true}}`,
		},
		{
			name: "wrong service",
			body: `{"schema_version":"execution-substrate.producer-contract/v1",` +
				`"service":"other","governed_execution":{"contract":"governed-execution-producer/v1","enabled":true}}`,
		},
		{
			name: "wrong governed contract",
			body: `{"schema_version":"execution-substrate.producer-contract/v1","service":"execution","governed_execution":{"contract":"other","enabled":true}}`,
		},
		{
			name: "enabled false",
			body: `{"schema_version":"execution-substrate.producer-contract/v1",` +
				`"service":"execution","governed_execution":{"contract":"governed-execution-producer/v1","enabled":false}}`,
		},
		{
			name: "enabled string",
			body: `{"schema_version":"execution-substrate.producer-contract/v1",` +
				`"service":"execution","governed_execution":{"contract":"governed-execution-producer/v1","enabled":"true"}}`,
		},
		{
			name: "enabled number one",
			body: `{"schema_version":"execution-substrate.producer-contract/v1",` +
				`"service":"execution","governed_execution":{"contract":"governed-execution-producer/v1","enabled":1}}`,
		},
	}
	for _, tc := range failures {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			failed := runEGSHardeningRulesContractProbe(t, tc.body, 0, "")
			if failed.Code != 0 {
				t.Fatalf("exit %d:\n%s", failed.Code, failed.Output)
			}
			requireEGSHardeningRulesEqual(t, "status", failed.Payload["status"], "fail")
		})
	}

	t.Run("curl error refuses and does not leak response body", func(t *testing.T) {
		t.Parallel()

		failed := runEGSHardeningRulesContractProbe(t, `{"secret":"do-not-leak"}`, 22, "contract TLS error")
		if failed.Code != 1 {
			t.Fatalf("exit %d, want 1:\n%s", failed.Code, failed.Output)
		}
		requireEGSHardeningRulesEqual(t, "status", failed.Payload["status"], "fail")
		requireEGSHardeningRulesEqual(t, "error", failed.Payload["error"], "contract TLS error")
		requireEGSHardeningRulesEqual(t, "response body presence", strings.Contains(failed.Output, "do-not-leak"), false)
	})
}

func TestRemoteAlphaEGSHardeningRulesOwnershipValidation(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		mutate   func(ownerships map[string]string, paths []string)
		wantPass bool
	}{
		{
			name:     "all expected",
			mutate:   func(map[string]string, []string) {},
			wantPass: true,
		},
		{
			name: "wrong user for every path",
			mutate: func(ownerships map[string]string, paths []string) {
				ownerships[paths[0]] = "alice:egs 640 " + paths[0]
				ownerships[paths[1]] = "alice:egs 710 " + paths[1]
				ownerships[paths[2]] = "alice:egs 640 " + paths[2]
				ownerships[paths[3]] = "alice:egs 640 " + paths[3]
				ownerships[paths[4]] = "alice:egs 640 " + paths[4]
			},
			wantPass: false,
		},
		{
			name: "wrong group for every path",
			mutate: func(ownerships map[string]string, paths []string) {
				ownerships[paths[0]] = "root:other 640 " + paths[0]
				ownerships[paths[1]] = "root:other 710 " + paths[1]
				ownerships[paths[2]] = "root:other 640 " + paths[2]
				ownerships[paths[3]] = "root:other 640 " + paths[3]
				ownerships[paths[4]] = "root:other 640 " + paths[4]
			},
			wantPass: false,
		},
		{
			name: "wrong mode for every path",
			mutate: func(ownerships map[string]string, paths []string) {
				ownerships[paths[0]] = "root:egs 646 " + paths[0]
				ownerships[paths[1]] = "root:egs 716 " + paths[1]
				ownerships[paths[2]] = "root:egs 646 " + paths[2]
				ownerships[paths[3]] = "root:egs 646 " + paths[3]
				ownerships[paths[4]] = "root:egs 646 " + paths[4]
			},
			wantPass: false,
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tmpDir := t.TempDir()
			fakeBin := filepath.Join(tmpDir, "bin")
			if err := os.Mkdir(fakeBin, 0o755); err != nil {
				t.Fatalf("mkdir fake bin: %v", err)
			}
			configPath := filepath.Join(tmpDir, "egs.json")
			tlsDir := filepath.Join(tmpDir, "egs-tls")
			certPath := filepath.Join(tlsDir, "egs-server-cert.pem")
			keyPath := filepath.Join(tlsDir, "egs-server-key.pem")
			caPath := filepath.Join(tlsDir, "runtime-ca.pem")
			metaPath := filepath.Join(tmpDir, "runtime.json")
			writeJSONFile(t, metaPath, map[string]any{"config_path": configPath})
			paths := []string{configPath, tlsDir, certPath, keyPath, caPath}
			ownerships := map[string]string{
				configPath: "root:egs 640 " + configPath,
				tlsDir:     "root:egs 710 " + tlsDir,
				certPath:   "root:egs 640 " + certPath,
				keyPath:    "root:egs 640 " + keyPath,
				caPath:     "root:egs 640 " + caPath,
			}
			tc.mutate(ownerships, paths)
			writeEGSHardeningRulesStat(t, fakeBin, ownerships)
			env := envWithPath(fakeBin,
				"REMOTE_ALPHA_SERVICE_GROUP=egs",
				"REMOTE_ALPHA_TLS_DIR="+tlsDir,
				"REMOTE_ALPHA_TLS_CERT_PATH="+certPath,
				"REMOTE_ALPHA_TLS_KEY_PATH="+keyPath,
				"REMOTE_ALPHA_TLS_CLIENT_CA_PATH="+caPath,
			)
			body := fmt.Sprintf("remote_alpha_egs_hardening_ownership_meta %q", metaPath)
			output, code := runEGSHardeningRulesHelper(t, env, body)
			if code != 0 {
				t.Fatalf("ownership_meta exited %d:\n%s", code, output)
			}
			payload := parseEGSHardeningRulesJSON(t, output)
			if tc.wantPass {
				requireEGSHardeningRulesEqual(t, "status", payload["status"], "pass")
				items := payload["items"].([]any)
				requireEGSHardeningRulesEqual(t, "items count", len(items), 5)
				for index, raw := range items {
					item := jsonMap(t, raw)
					requireEGSHardeningRulesEqual(t, "item path", item["path"], paths[index])
					requireEGSHardeningRulesEqual(t, "item status", item["status"], "pass")
				}
				return
			}
			requireEGSHardeningRulesEqual(t, "status", payload["status"], "fail")
			items := payload["items"].([]any)
			requireEGSHardeningRulesEqual(t, "items count", len(items), 5)
			for index, raw := range items {
				item := jsonMap(t, raw)
				requireEGSHardeningRulesEqual(t, "item path", item["path"], paths[index])
				requireEGSHardeningRulesEqual(t, "failing item status", item["status"], "fail")
			}
		})
	}
}

type EGSHardeningRulesSummaryFixture struct {
	Dir                   string
	SummaryPath           string
	Runtime               map[string]any
	EGS                   map[string]any
	AGS                   map[string]any
	ARS                   map[string]any
	ES                    map[string]any
	EGSHealth             map[string]any
	AGSHealth             map[string]any
	AGSPublish            map[string]any
	ESHealth              map[string]any
	ESContract            map[string]any
	Ownership             map[string]any
	ServiceAccount        map[string]any
	DSNotInDockerGroup    string
	PasswordlessSudoForDS string
	ServiceUser           string
	ServiceGroup          string
	DropInPath            string
	SchemaVersion         string
	OverallOK             string
}

func newEGSHardeningRulesSummaryFixture(t *testing.T) *EGSHardeningRulesSummaryFixture {
	t.Helper()
	dir := t.TempDir()
	return &EGSHardeningRulesSummaryFixture{
		Dir:         dir,
		SummaryPath: filepath.Join(dir, "summary", "nested", "egs-service-hardening-summary.json"),
		Runtime: map[string]any{
			"binary_path":          "/opt/egs/bin/egs",
			"config_path":          "/etc/execution-substrate/egs.json",
			"bind_address":         "127.0.0.1",
			"port":                 8443,
			"health_url":           "https://127.0.0.1:8443/health",
			"health_probe_url":     "https://127.0.0.1:8443/health",
			"health_probe_resolve": "",
			"tls": map[string]any{
				"cert_file":      "/etc/execution-substrate/egs-tls/egs-server-cert.pem",
				"key_file":       "/etc/execution-substrate/egs-tls/egs-server-key.pem",
				"client_ca_file": "/etc/execution-substrate/egs-tls/runtime-ca.pem",
			},
			"signer":            map[string]any{"material_location": "/etc/execution-substrate/egs.json"},
			"runtime_trust":     map[string]any{"material_location": "/etc/execution-substrate/egs.json"},
			"publication":       map[string]any{"material_location": "/etc/execution-substrate/egs.json"},
			"local_state_paths": []any{},
			"log_sink":          "journald",
			"dependencies": map[string]any{
				"ags": false,
				"ars": false,
				"es":  false,
			},
		},
		EGS: map[string]any{
			"active":          true,
			"enabled":         true,
			"fragment_path":   "/etc/systemd/system/egs.service",
			"exec_start":      "/opt/egs/bin/egs -config /etc/execution-substrate/egs.json",
			"effective_user":  "egs",
			"effective_group": "egs",
			"sub_state":       "running",
		},
		AGS: map[string]any{
			"active":          true,
			"enabled":         true,
			"fragment_path":   "/etc/systemd/system/ags.service",
			"exec_start":      "/opt/ags/bin/ags -config /etc/execution-substrate/ags.json",
			"effective_user":  "ags",
			"effective_group": "ags",
			"sub_state":       "running",
		},
		ARS: map[string]any{
			"active":          true,
			"enabled":         true,
			"fragment_path":   "/etc/systemd/system/ars.service",
			"exec_start":      "/opt/ars/bin/ars -config /etc/execution-substrate/ars.json",
			"effective_user":  "ars",
			"effective_group": "ars",
			"sub_state":       "running",
		},
		ES: map[string]any{
			"active":          true,
			"enabled":         true,
			"fragment_path":   "/etc/systemd/system/es.service",
			"exec_start":      "/opt/es/bin/es -config /etc/execution-substrate/es.json",
			"effective_user":  "es",
			"effective_group": "es",
			"sub_state":       "running",
		},
		EGSHealth: map[string]any{
			"status":  "pass",
			"url":     "https://127.0.0.1:8443/health",
			"ready":   true,
			"service": "execution-governance",
		},
		AGSHealth: map[string]any{
			"status":                       "pass",
			"url":                          "https://10.0.0.10:8444/health",
			"ready":                        true,
			"service":                      "artifact-governance",
			"dependency_artifact_registry": "healthy",
		},
		AGSPublish: map[string]any{
			"status":          "pass",
			"url":             "https://10.0.0.10:8444/v1/artifacts:publish",
			"published":       true,
			"artifact_digest": "sha256:egs-rules",
		},
		ESHealth: map[string]any{
			"status":                       "pass",
			"url":                          "https://10.0.0.10:8445/health",
			"ready":                        true,
			"service":                      "execution",
			"dependency_artifact_registry": "healthy",
		},
		ESContract: map[string]any{
			"status":                      "pass",
			"url":                         "https://10.0.0.10:8445/v1/executions:contract",
			"schema_version":              "execution-substrate.producer-contract/v1",
			"service":                     "execution",
			"governed_execution_contract": "governed-execution-producer/v1",
			"governed_execution_enabled":  true,
		},
		Ownership: map[string]any{"status": "pass", "items": []any{
			map[string]any{
				"path": "/etc/execution-substrate/egs.json", "expected_owner": "root:egs-group",
				"expected_mode": "0640", "actual_owner": "root:egs-group", "actual_mode": "0640", "status": "pass",
			},
			map[string]any{
				"path": "/etc/execution-substrate/egs-tls", "expected_owner": "root:egs-group",
				"expected_mode": "0710", "actual_owner": "root:egs-group", "actual_mode": "0710", "status": "pass",
			},
			map[string]any{
				"path": "/etc/execution-substrate/egs-tls/egs-server-cert.pem", "expected_owner": "root:egs-group",
				"expected_mode": "0640", "actual_owner": "root:egs-group", "actual_mode": "0640", "status": "pass",
			},
			map[string]any{
				"path": "/etc/execution-substrate/egs-tls/egs-server-key.pem", "expected_owner": "root:egs-group",
				"expected_mode": "0640", "actual_owner": "root:egs-group", "actual_mode": "0640", "status": "pass",
			},
			map[string]any{
				"path": "/etc/execution-substrate/egs-tls/runtime-ca.pem", "expected_owner": "root:egs-group",
				"expected_mode": "0640", "actual_owner": "root:egs-group", "actual_mode": "0640", "status": "pass",
			},
		}},
		ServiceAccount: map[string]any{
			"status":                   "pass",
			"primary_group":            "egs-group",
			"supplementary_groups":     []any{},
			"group_members":            []any{"egs-user"},
			"unexpected_group_members": []any{},
			"narrow_dedicated_account": true,
		},
		DSNotInDockerGroup:    "true",
		PasswordlessSudoForDS: "false",
		ServiceUser:           "egs-user",
		ServiceGroup:          "egs-group",
		DropInPath:            filepath.Join(dir, "egs.service.d", "10-account.conf"),
		SchemaVersion:         "execution-substrate.remote-alpha.egs-service-hardening-summary.v2",
		OverallOK:             "true",
	}
}

type egsHardeningRulesWriteSummaryCall struct {
	SummaryPath           string
	RuntimePath           string
	EGSPath               string
	AGSPath               string
	ARSPath               string
	ESPath                string
	EGSHealthPath         string
	AGSHealthPath         string
	AGSPublishPath        string
	ESHealthPath          string
	ESContractPath        string
	OwnershipPath         string
	ServiceAccountPath    string
	DSNotInDockerGroup    string
	PasswordlessSudoForDS string
	OverallOK             string
}

func (call *egsHardeningRulesWriteSummaryCall) command() string {
	arguments := []string{
		call.SummaryPath,
		call.RuntimePath,
		call.EGSPath,
		call.AGSPath,
		call.ARSPath,
		call.ESPath,
		call.EGSHealthPath,
		call.AGSHealthPath,
		call.AGSPublishPath,
		call.ESHealthPath,
		call.ESContractPath,
		call.OwnershipPath,
		call.ServiceAccountPath,
		call.DSNotInDockerGroup,
		call.PasswordlessSudoForDS,
		call.OverallOK,
	}
	lines := []string{"remote_alpha_egs_hardening_write_summary \\"}
	for index, argument := range arguments {
		suffix := " \\"
		if index == len(arguments)-1 {
			suffix = ""
		}
		lines = append(lines, fmt.Sprintf("  %q%s", argument, suffix))
	}
	return strings.Join(lines, "\n")
}

func (f *EGSHardeningRulesSummaryFixture) writeEGSHardeningRulesSummaryFixture(t *testing.T) (map[string]any, string, string, int) {
	t.Helper()
	names := []string{
		"runtime.json",
		"egs.json",
		"ags.json",
		"ars.json",
		"es.json",
		"egs-health.json",
		"ags-health.json",
		"ags-publish.json",
		"es-health.json",
		"es-contract.json",
		"ownership.json",
		"service-account.json",
	}
	payloads := []any{
		f.Runtime,
		f.EGS,
		f.AGS,
		f.ARS,
		f.ES,
		f.EGSHealth,
		f.AGSHealth,
		f.AGSPublish,
		f.ESHealth,
		f.ESContract,
		f.Ownership,
		f.ServiceAccount,
	}
	paths := make([]string, 0, len(names))
	for index, name := range names {
		path := filepath.Join(f.Dir, name)
		writeJSONFile(t, path, payloads[index])
		paths = append(paths, path)
	}
	if err := os.MkdirAll(filepath.Dir(f.DropInPath), 0o755); err != nil {
		t.Fatalf("mkdir drop-in dir: %v", err)
	}
	if err := os.WriteFile(f.DropInPath, []byte("[Service]\nUser=egs-user\nGroup=egs-group\nUMask=0027\n"), 0o644); err != nil {
		t.Fatalf("write drop-in: %v", err)
	}
	call := &egsHardeningRulesWriteSummaryCall{
		SummaryPath:           f.SummaryPath,
		RuntimePath:           paths[0],
		EGSPath:               paths[1],
		AGSPath:               paths[2],
		ARSPath:               paths[3],
		ESPath:                paths[4],
		EGSHealthPath:         paths[5],
		AGSHealthPath:         paths[6],
		AGSPublishPath:        paths[7],
		ESHealthPath:          paths[8],
		ESContractPath:        paths[9],
		OwnershipPath:         paths[10],
		ServiceAccountPath:    paths[11],
		DSNotInDockerGroup:    f.DSNotInDockerGroup,
		PasswordlessSudoForDS: f.PasswordlessSudoForDS,
		OverallOK:             f.OverallOK,
	}
	helperPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_harden_egs_service.sh")
	body := fmt.Sprintf("source %q\n%s", helperPath, call.command())
	env := envWithPath(f.Dir,
		"REMOTE_ALPHA_SERVICE_USER="+f.ServiceUser,
		"REMOTE_ALPHA_SERVICE_GROUP="+f.ServiceGroup,
		"REMOTE_ALPHA_SERVICE_DROPIN_PATH="+f.DropInPath,
	)
	output, code := runEGSHardeningRulesShell(t, env, body)
	if code != 0 {
		return nil, "", output, code
	}
	payload := readJSONFile(t, f.SummaryPath)
	raw := mustRead(t, f.SummaryPath)
	return payload, raw, output, code
}

func TestRemoteAlphaEGSHardeningRulesWriteSummaryReportsAllFields(t *testing.T) {
	t.Parallel()

	fixture := newEGSHardeningRulesSummaryFixture(t)
	summary, raw, output, code := fixture.writeEGSHardeningRulesSummaryFixture(t)
	if code != 0 {
		t.Fatalf("write_summary exited %d:\n%s", code, output)
	}
	wantRaw, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		t.Fatalf("marshal summary for raw bytes: %v", err)
	}
	if raw != string(wantRaw)+"\n" {
		t.Fatalf("summary raw bytes differ:\n got: %q\nwant: %q", raw, string(wantRaw)+"\n")
	}
	requireEGSHardeningRulesEqual(t, "schema_version", summary["schema_version"], fixture.SchemaVersion)
	checkedAt, _ := summary["checked_at"].(string)
	parsedTime, err := time.Parse(time.RFC3339, checkedAt)
	if err != nil || !strings.HasSuffix(checkedAt, "Z") {
		t.Fatalf("checked_at %q is not a UTC RFC3339 timestamp: %v", checkedAt, err)
	}
	if _, offset := parsedTime.Zone(); offset != 0 {
		t.Fatalf("checked_at %q has non-zero UTC offset %d", checkedAt, offset)
	}
	slice := jsonMap(t, summary["slice"])
	requireEGSHardeningRulesEqual(t, "slice", slice, map[string]any{
		"name":                       "remote-alpha-egs-service-hardening",
		"classification":             "hardening_slice",
		"not_a_new_happy_path_proof": true,
	})
	service := jsonMap(t, summary["service"])
	requireEGSHardeningRulesEqual(t, "service", service, map[string]any{
		"name":          "egs",
		"user":          "egs-user",
		"group":         "egs-group",
		"binary_path":   "/opt/egs/bin/egs",
		"config_path":   "/etc/execution-substrate/egs.json",
		"health_url":    "https://127.0.0.1:8443/health",
		"active":        true,
		"enabled":       true,
		"fragment_path": "/etc/systemd/system/egs.service",
		"exec_start":    "/opt/egs/bin/egs -config /etc/execution-substrate/egs.json",
	})
	dependencies := jsonMap(t, summary["dependencies"])
	requireEGSHardeningRulesEqual(t, "server_tls", dependencies["server_tls"], fixture.Runtime["tls"])
	requireEGSHardeningRulesEqual(t, "signer", dependencies["signer"], fixture.Runtime["signer"])
	requireEGSHardeningRulesEqual(t, "runtime_trust", dependencies["runtime_trust"], fixture.Runtime["runtime_trust"])
	requireEGSHardeningRulesEqual(t, "publication", dependencies["publication"], fixture.Runtime["publication"])
	requireEGSHardeningRulesEqual(t, "local_state_paths", dependencies["local_state_paths"], []any{})
	requireEGSHardeningRulesEqual(t, "log_sink", dependencies["log_sink"], "journald")
	requireEGSHardeningRulesEqual(t, "ags dependency", dependencies["runtime_dependency_on_ags"], false)
	requireEGSHardeningRulesEqual(t, "ars dependency", dependencies["runtime_dependency_on_ars"], false)
	requireEGSHardeningRulesEqual(t, "es dependency", dependencies["runtime_dependency_on_es"], false)
	requireEGSHardeningRulesEqual(t, "es_runtime_dependency_preserved", dependencies["es_runtime_dependency_preserved"], true)
	ownership := jsonMap(t, summary["ownership_model"])
	requireEGSHardeningRulesEqual(t, "ownership account", jsonMap(t, ownership["account"]), map[string]any{
		"user":                     "egs-user",
		"group":                    "egs-group",
		"primary_group":            "egs-group",
		"supplementary_groups":     []any{},
		"group_members":            []any{"egs-user"},
		"narrow_dedicated_account": true,
	})
	requireEGSHardeningRulesEqual(t, "config file ownership", jsonMap(t, ownership["config_file"]), map[string]any{
		"path":  "/etc/execution-substrate/egs.json",
		"owner": "root:egs-group",
		"mode":  "0640",
	})
	requireEGSHardeningRulesEqual(t, "tls directory ownership", jsonMap(t, ownership["tls_directory"]), map[string]any{
		"path":  "/etc/execution-substrate/egs-tls",
		"owner": "root:egs-group",
		"mode":  "0710",
	})
	requireEGSHardeningRulesEqual(t, "tls files ownership", ownership["tls_files"], []any{
		map[string]any{
			"path":  "/etc/execution-substrate/egs-tls/egs-server-cert.pem",
			"owner": "root:egs-group",
			"mode":  "0640",
		},
		map[string]any{
			"path":  "/etc/execution-substrate/egs-tls/egs-server-key.pem",
			"owner": "root:egs-group",
			"mode":  "0640",
		},
		map[string]any{
			"path":  "/etc/execution-substrate/egs-tls/runtime-ca.pem",
			"owner": "root:egs-group",
			"mode":  "0640",
		},
	})
	requireEGSHardeningRulesEqual(t, "runtime state ownership", jsonMap(t, ownership["runtime_state"]), map[string]any{
		"required": false,
		"paths":    []any{},
	})
	requireEGSHardeningRulesEqual(t, "systemd dropin ownership", jsonMap(t, ownership["systemd_dropin"]), map[string]any{
		"path":  fixture.DropInPath,
		"user":  "egs-user",
		"group": "egs-group",
		"umask": "0027",
	})
	validation := jsonMap(t, summary["validation"])
	requireEGSHardeningRulesEqual(t, "egs health", validation["local_egs_health"], fixture.EGSHealth)
	requireEGSHardeningRulesEqual(t, "ags health", validation["local_ags_health"], fixture.AGSHealth)
	requireEGSHardeningRulesEqual(t, "ags publish", validation["local_ags_publish_probe"], fixture.AGSPublish)
	requireEGSHardeningRulesEqual(t, "es health", validation["local_es_health"], fixture.ESHealth)
	requireEGSHardeningRulesEqual(t, "es contract", validation["local_es_contract_probe"], fixture.ESContract)
	requireEGSHardeningRulesEqual(t, "service account narrowness", validation["service_account_narrowness"], fixture.ServiceAccount)
	requireEGSHardeningRulesEqual(t, "ownership validation", validation["ownership"], fixture.Ownership)
	requireEGSHardeningRulesEqual(t, "ags posture", validation["ags_service_posture"], fixture.AGS)
	requireEGSHardeningRulesEqual(t, "ars posture", validation["ars_service_posture"], fixture.ARS)
	requireEGSHardeningRulesEqual(t, "es posture", validation["es_service_posture"], fixture.ES)
	preserved := jsonMap(t, summary["preserved_remote_path"])
	requireEGSHardeningRulesEqual(t, "egs_loopback_only", preserved["egs_loopback_only"], true)
	direct := jsonMap(t, preserved["direct_https_mtls"])
	requireEGSHardeningRulesEqual(t, "direct https status", direct["status"], "inferred")
	requireEGSHardeningRulesEqual(t, "direct https value", direct["value"], true)
	requireEGSHardeningRulesEqual(t, "direct https host_local_only", direct["host_local_only"], true)
	requireEGSHardeningRulesEqual(t, "direct https urls", direct["urls"], map[string]any{
		"ags_health":  "https://10.0.0.10:8444/health",
		"ags_publish": "https://10.0.0.10:8444/v1/artifacts:publish",
		"es_health":   "https://10.0.0.10:8445/health",
		"es_contract": "https://10.0.0.10:8445/v1/executions:contract",
	})
	requireEGSHardeningRulesEqual(t, "direct https hosts", direct["hosts"], map[string]any{
		"ags_health":  "10.0.0.10",
		"ags_publish": "10.0.0.10",
		"es_health":   "10.0.0.10",
		"es_contract": "10.0.0.10",
	})
	requireEGSHardeningRulesEqual(t, "direct https probe statuses", direct["probe_statuses"], map[string]any{
		"ags_health":  "pass",
		"ags_publish": "pass",
		"es_health":   "pass",
		"es_contract": "pass",
	})
	requireEGSHardeningRulesEqual(t, "ags health path", preserved["ags_health_path"], "https://10.0.0.10:8444/health")
	requireEGSHardeningRulesEqual(t, "ags publish path", preserved["ags_publish_path"], "https://10.0.0.10:8444/v1/artifacts:publish")
	requireEGSHardeningRulesEqual(t, "es health path", preserved["es_health_path"], "https://10.0.0.10:8445/health")
	requireEGSHardeningRulesEqual(t, "es contract path", preserved["es_contract_path"], "https://10.0.0.10:8445/v1/executions:contract")
	requireEGSHardeningRulesEqual(t, "ags posture preserved", preserved["ags_posture_preserved"], true)
	requireEGSHardeningRulesEqual(t, "ars posture preserved", preserved["ars_posture_preserved"], true)
	requireEGSHardeningRulesEqual(t, "no bridge status", jsonMap(t, preserved["no_bridge"])["status"], "operator_assertion")
	requireEGSHardeningRulesEqual(t, "no bridge value", jsonMap(t, preserved["no_bridge"])["value"], true)
	requireEGSHardeningRulesEqual(t, "no shared fs status", jsonMap(t, preserved["no_shared_filesystem"])["status"], "operator_assertion")
	requireEGSHardeningRulesEqual(t, "no shared fs value", jsonMap(t, preserved["no_shared_filesystem"])["value"], true)
	security := jsonMap(t, summary["security"])
	requireEGSHardeningRulesEqual(t, "ds_not_in_docker_group", security["ds_not_in_docker_group"], "true")
	requireEGSHardeningRulesEqual(t, "passwordless_sudo_for_ds", security["passwordless_sudo_for_ds"], "false")
	requireEGSHardeningRulesEqual(t, "secret_material_in_summary", security["secret_material_in_summary"], false)
	shared := jsonMap(t, security["shared_unix_account_model_introduced"])
	requireEGSHardeningRulesEqual(t, "shared status", shared["status"], "derived")
	requireEGSHardeningRulesEqual(t, "shared value", shared["value"], false)
	requireEGSHardeningRulesEqual(t, "shared primary_group", shared["primary_group"], "egs-group")
	requireEGSHardeningRulesEqual(t, "shared supplementary_groups", shared["supplementary_groups"], []any{})
	requireEGSHardeningRulesEqual(t, "shared group_members", shared["group_members"], []any{"egs-user"})
	requireEGSHardeningRulesEqual(t, "shared unexpected_group_members", shared["unexpected_group_members"], []any{})
	notClaimed := jsonMap(t, summary["not_claimed"])
	requireEGSHardeningRulesEqual(t, "not_claimed", notClaimed, map[string]any{
		"es_de_root":                   "not_claimed",
		"es_public_contract_changes":   "not_claimed",
		"spire_selector_model_changes": "not_claimed",
		"new_remote_happy_path_proof":  "not_claimed",
	})
	requireEGSHardeningRulesEqual(t, "result", jsonMap(t, summary["result"]), map[string]any{
		"status": "pass",
		"ok":     true,
	})
	if strings.Contains(raw, "private_key_hex") {
		t.Fatalf("summary records private_key_hex:\n%s", raw)
	}
}

func TestRemoteAlphaEGSHardeningRulesWriteSummaryDoesNotInferUnprovenDirectHTTPS(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		change func(*EGSHardeningRulesSummaryFixture)
		check  func(*testing.T, map[string]any)
	}{
		{
			name: "http url",
			change: func(f *EGSHardeningRulesSummaryFixture) {
				f.AGSPublish["url"] = "http://10.0.0.10:8444/v1/artifacts:publish"
			},
		},
		{
			name: "loopback host",
			change: func(f *EGSHardeningRulesSummaryFixture) {
				f.AGSHealth["url"] = "https://127.0.0.1:8444/health"
			},
		},
		{
			name: "localhost suffix host",
			change: func(f *EGSHardeningRulesSummaryFixture) {
				f.AGSHealth["url"] = "https://egs.localhost:8444/health"
			},
		},
		{
			name: "empty host",
			change: func(f *EGSHardeningRulesSummaryFixture) {
				f.AGSHealth["url"] = "https:///health"
			},
		},
		{
			name: "failed probe status",
			change: func(f *EGSHardeningRulesSummaryFixture) {
				f.ESContract["status"] = "fail"
			},
		},
		{
			name: "ags publish status is its own",
			change: func(f *EGSHardeningRulesSummaryFixture) {
				f.AGSPublish["status"] = "fail"
			},
			check: func(t *testing.T, payload map[string]any) {
				t.Helper()
				preserved := jsonMap(t, payload["preserved_remote_path"])
				direct := jsonMap(t, preserved["direct_https_mtls"])
				statuses := jsonMap(t, direct["probe_statuses"])
				requireEGSHardeningRulesEqual(t, "ags_publish probe status", statuses["ags_publish"], "fail")
				requireEGSHardeningRulesEqual(t, "ags_health probe status", statuses["ags_health"], "pass")
			},
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fixture := newEGSHardeningRulesSummaryFixture(t)
			tc.change(fixture)
			summary, _, output, code := fixture.writeEGSHardeningRulesSummaryFixture(t)
			if code != 0 {
				t.Fatalf("write_summary exited %d:\n%s", code, output)
			}
			preserved := jsonMap(t, summary["preserved_remote_path"])
			direct := jsonMap(t, preserved["direct_https_mtls"])
			requireEGSHardeningRulesEqual(t, "status", direct["status"], "not_proven")
			requireEGSHardeningRulesEqual(t, "value", direct["value"], nil)
			if tc.check != nil {
				tc.check(t, summary)
			}
		})
	}
}

func TestRemoteAlphaEGSHardeningRulesWriteSummarySharedAccountModel(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		account map[string]any
	}{
		{
			name: "narrow not proved",
			account: map[string]any{
				"status":                   "fail",
				"primary_group":            "grp-x",
				"supplementary_groups":     []any{"sup-a"},
				"group_members":            []any{"egs", "extra"},
				"unexpected_group_members": []any{"extra"},
				"narrow_dedicated_account": true,
			},
		},
		{
			name: "narrow flag false",
			account: map[string]any{
				"status":                   "pass",
				"primary_group":            "grp-x",
				"supplementary_groups":     []any{},
				"group_members":            []any{"egs"},
				"unexpected_group_members": []any{},
				"narrow_dedicated_account": false,
			},
		},
		{
			name: "narrow flag string true",
			account: map[string]any{
				"status":                   "pass",
				"primary_group":            "grp-x",
				"supplementary_groups":     []any{},
				"group_members":            []any{"egs"},
				"unexpected_group_members": []any{},
				"narrow_dedicated_account": "true",
			},
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fixture := newEGSHardeningRulesSummaryFixture(t)
			fixture.ServiceAccount = tc.account
			summary, _, output, code := fixture.writeEGSHardeningRulesSummaryFixture(t)
			if code != 0 {
				t.Fatalf("write_summary exited %d:\n%s", code, output)
			}
			security := jsonMap(t, summary["security"])
			shared := jsonMap(t, security["shared_unix_account_model_introduced"])
			requireEGSHardeningRulesEqual(t, "status", shared["status"], "not_proven")
			requireEGSHardeningRulesEqual(t, "value", shared["value"], nil)
			requireEGSHardeningRulesEqual(t, "primary_group", shared["primary_group"], "grp-x")
			requireEGSHardeningRulesEqual(t, "supplementary_groups", shared["supplementary_groups"], tc.account["supplementary_groups"])
			requireEGSHardeningRulesEqual(t, "group_members", shared["group_members"], tc.account["group_members"])
			requireEGSHardeningRulesEqual(t, "unexpected_group_members",
				shared["unexpected_group_members"], tc.account["unexpected_group_members"])
		})
	}
}

func TestRemoteAlphaEGSHardeningRulesWriteSummaryLoopbackAndPostureFacts(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		change func(*EGSHardeningRulesSummaryFixture)
		check  func(*testing.T, map[string]any)
	}{
		{
			name: "bind address not loopback",
			change: func(f *EGSHardeningRulesSummaryFixture) {
				f.Runtime["bind_address"] = "10.0.0.10"
			},
			check: func(t *testing.T, payload map[string]any) {
				t.Helper()
				requireEGSHardeningRulesEqual(t, "egs_loopback_only",
					jsonMap(t, payload["preserved_remote_path"])["egs_loopback_only"], false)
			},
		},
		{
			name: "ags group not preserved",
			change: func(f *EGSHardeningRulesSummaryFixture) {
				f.AGS["effective_group"] = "not-ags"
			},
			check: func(t *testing.T, payload map[string]any) {
				t.Helper()
				preserved := jsonMap(t, payload["preserved_remote_path"])
				requireEGSHardeningRulesEqual(t, "ags_posture_preserved", preserved["ags_posture_preserved"], false)
				requireEGSHardeningRulesEqual(t, "ars_posture_preserved", preserved["ars_posture_preserved"], true)
			},
		},
		{
			name: "ars user not preserved",
			change: func(f *EGSHardeningRulesSummaryFixture) {
				f.ARS["effective_user"] = "not-ars"
			},
			check: func(t *testing.T, payload map[string]any) {
				t.Helper()
				preserved := jsonMap(t, payload["preserved_remote_path"])
				requireEGSHardeningRulesEqual(t, "ags_posture_preserved", preserved["ags_posture_preserved"], true)
				requireEGSHardeningRulesEqual(t, "ars_posture_preserved", preserved["ars_posture_preserved"], false)
			},
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fixture := newEGSHardeningRulesSummaryFixture(t)
			tc.change(fixture)
			summary, _, output, code := fixture.writeEGSHardeningRulesSummaryFixture(t)
			if code != 0 {
				t.Fatalf("write_summary exited %d:\n%s", code, output)
			}
			tc.check(t, summary)
		})
	}
}

var EGSHardeningRulesCurlURLs = map[string]string{
	"https://127.0.0.1:8443/health":                 "egs-health",
	"https://10.0.0.10:8444/health":                 "ags-health",
	"https://10.0.0.10:8444/v1/artifacts:publish":   "ags-publish",
	"https://10.0.0.10:8445/health":                 "es-health",
	"https://10.0.0.10:8445/v1/executions:contract": "es-contract",
}

type EGSHardeningRulesMainFixture struct {
	TmpDir             string
	FakeBin            string
	LogDir             string
	ChownLog           string
	GroupAddLog        string
	UserAddLog         string
	SystemctlLog       string
	CurlDir            string
	EGSBinaryPath      string
	AGSBinaryPath      string
	ARSBinaryPath      string
	SourceTLSDir       string
	DedicatedTLSDir    string
	EGSConfigPath      string
	AGSConfigPath      string
	ARSConfigPath      string
	ESConfigPath       string
	HealthCheckEnvPath string
	UnitPath           string
	DropInDir          string
	DropInPath         string
	SummaryPath        string
	TmpScratchDir      string
	Ownerships         map[string]string
	Show               map[string]map[string]string
	Enabled            map[string]bool
	EnableExit         int
	RestartExit        int
	DaemonReloadExit   int
}

func newEGSHardeningRulesMainFixture(t *testing.T) *EGSHardeningRulesMainFixture {
	t.Helper()
	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.Mkdir(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	logDir := filepath.Join(tmpDir, "logs")
	if err := os.Mkdir(logDir, 0o755); err != nil {
		t.Fatalf("mkdir logs: %v", err)
	}
	curlDir := filepath.Join(tmpDir, "curl")
	if err := os.Mkdir(curlDir, 0o755); err != nil {
		t.Fatalf("mkdir curl: %v", err)
	}
	egsBinaryPath := filepath.Join(tmpDir, "fake-egs")
	agsBinaryPath := filepath.Join(tmpDir, "fake-ags")
	arsBinaryPath := filepath.Join(tmpDir, "fake-ars")
	for _, path := range []string{egsBinaryPath, agsBinaryPath, arsBinaryPath} {
		if err := os.WriteFile(path, []byte("binary"), 0o755); err != nil {
			t.Fatalf("write binary %s: %v", path, err)
		}
	}
	sourceTLSDir := filepath.Join(tmpDir, "tls")
	if err := os.Mkdir(sourceTLSDir, 0o755); err != nil {
		t.Fatalf("mkdir source tls: %v", err)
	}
	tlsBodies := map[string]string{
		"egs-server-cert.pem":            "CERT-PEM-BODY\n",
		"egs-server-key.pem":             "KEY-PEM-BODY-SECRET\n",
		"runtime-ca.pem":                 "CA-PEM-BODY\n",
		"combined-service-ca-bundle.pem": "COMBINED-CA-BODY\n",
		"operator-client-cert.pem":       "OPERATOR-CERT-BODY\n",
		"operator-client-key.pem":        "OPERATOR-KEY-SECRET\n",
	}
	for name, body := range tlsBodies {
		if err := os.WriteFile(filepath.Join(sourceTLSDir, name), []byte(body), 0o600); err != nil {
			t.Fatalf("write source tls %s: %v", name, err)
		}
	}
	dedicatedTLSDir := filepath.Join(tmpDir, "egs-tls")
	if err := os.Mkdir(dedicatedTLSDir, 0o755); err != nil {
		t.Fatalf("mkdir dedicated tls: %v", err)
	}
	dropInDir := filepath.Join(tmpDir, "egs.service.d")
	if err := os.Mkdir(dropInDir, 0o755); err != nil {
		t.Fatalf("mkdir dropin dir: %v", err)
	}
	dropInPath := filepath.Join(dropInDir, "10-account.conf")
	tmpScratchDir := filepath.Join(tmpDir, "tmp")
	if err := os.Mkdir(tmpScratchDir, 0o700); err != nil {
		t.Fatalf("mkdir tmp scratch: %v", err)
	}
	egsConfigPath := filepath.Join(tmpDir, "egs.json")
	egsConfig := map[string]any{
		"http":        map[string]any{"bind_address": "127.0.0.1", "port": 8443},
		"publication": map[string]any{"update_revision": 1, "version": "v1"},
		"runtime_trust": map[string]any{
			"artifact_policy": map[string]any{"revoked_artifacts": []any{}},
			"signer_policy": map[string]any{
				"allowed_signers": []any{"ags-key-1"},
				"revoked_signers": []any{},
			},
		},
		"security": map[string]any{"bootstrap_issuer_common_name": "Bootstrap Root CA Example"},
		"signer": map[string]any{
			"algorithm":       "ed25519",
			"key_id":          "egs-key-1",
			"private_key_hex": "SECRET-PRIVATE-KEY-HEX",
			"public_key_hex":  "17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce",
		},
		"tls": map[string]any{
			"cert_file":      filepath.Join(sourceTLSDir, "egs-server-cert.pem"),
			"key_file":       filepath.Join(sourceTLSDir, "egs-server-key.pem"),
			"client_ca_file": filepath.Join(sourceTLSDir, "runtime-ca.pem"),
			"min_version":    "1.3",
		},
		"custom_keep": "keep-me",
	}
	writeJSONFile(t, egsConfigPath, egsConfig)
	agsConfigPath := filepath.Join(tmpDir, "ags.json")
	writeJSONFile(t, agsConfigPath, map[string]any{
		"http": map[string]any{"bind_address": "10.0.0.10", "port": 8444},
	})
	arsConfigPath := filepath.Join(tmpDir, "ars.json")
	writeJSONFile(t, arsConfigPath, map[string]any{
		"http": map[string]any{"bind_address": "127.0.0.1", "port": 8442},
	})
	esConfigPath := filepath.Join(tmpDir, "es.json")
	writeJSONFile(t, esConfigPath, map[string]any{
		"http": map[string]any{"bind_address": "10.0.0.10", "port": 8445},
	})
	healthCheckEnvPath := filepath.Join(tmpDir, "healthcheck.env")
	healthEnv := strings.Join([]string{
		"CA_CERT=" + filepath.Join(sourceTLSDir, "combined-service-ca-bundle.pem"),
		"OPERATOR_CERT=" + filepath.Join(sourceTLSDir, "operator-client-cert.pem"),
		"OPERATOR_KEY=" + filepath.Join(sourceTLSDir, "operator-client-key.pem"),
		"",
	}, "\n")
	if err := os.WriteFile(healthCheckEnvPath, []byte(healthEnv), 0o600); err != nil {
		t.Fatalf("write health env: %v", err)
	}
	unitPath := filepath.Join(tmpDir, "egs.service")
	unit := fmt.Sprintf("[Unit]\nDescription=Execution Substrate Execution Governance Service\n\n[Service]\nExecStart=%s -config %s\n",
		egsBinaryPath, egsConfigPath)
	if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil {
		t.Fatalf("write unit: %v", err)
	}
	summaryPath := filepath.Join(tmpDir, "artifacts", "egs-service-hardening-summary.json")
	certPath := filepath.Join(dedicatedTLSDir, "egs-server-cert.pem")
	keyPath := filepath.Join(dedicatedTLSDir, "egs-server-key.pem")
	caPath := filepath.Join(dedicatedTLSDir, "runtime-ca.pem")
	ownerships := map[string]string{
		egsConfigPath:   "root:egs 640 " + egsConfigPath,
		dedicatedTLSDir: "root:egs 710 " + dedicatedTLSDir,
		certPath:        "root:egs 640 " + certPath,
		keyPath:         "root:egs 640 " + keyPath,
		caPath:          "root:egs 640 " + caPath,
	}
	fixture := &EGSHardeningRulesMainFixture{
		TmpDir:             tmpDir,
		FakeBin:            fakeBin,
		LogDir:             logDir,
		ChownLog:           filepath.Join(logDir, "chown.log"),
		GroupAddLog:        filepath.Join(logDir, "groupadd.log"),
		UserAddLog:         filepath.Join(logDir, "useradd.log"),
		SystemctlLog:       filepath.Join(logDir, "systemctl.log"),
		CurlDir:            curlDir,
		EGSBinaryPath:      egsBinaryPath,
		AGSBinaryPath:      agsBinaryPath,
		ARSBinaryPath:      arsBinaryPath,
		SourceTLSDir:       sourceTLSDir,
		DedicatedTLSDir:    dedicatedTLSDir,
		EGSConfigPath:      egsConfigPath,
		AGSConfigPath:      agsConfigPath,
		ARSConfigPath:      arsConfigPath,
		ESConfigPath:       esConfigPath,
		HealthCheckEnvPath: healthCheckEnvPath,
		UnitPath:           unitPath,
		DropInDir:          dropInDir,
		DropInPath:         dropInPath,
		SummaryPath:        summaryPath,
		TmpScratchDir:      tmpScratchDir,
		Ownerships:         ownerships,
		Show: map[string]map[string]string{
			"egs.service": {
				"User":         "egs",
				"Group":        "egs",
				"ExecStart":    egsBinaryPath + " -config " + egsConfigPath,
				"FragmentPath": unitPath,
				"ActiveState":  "active",
				"SubState":     "running",
			},
			"ags.service": {
				"User":         "ags",
				"Group":        "ags",
				"ExecStart":    agsBinaryPath + " -config " + agsConfigPath,
				"FragmentPath": "/etc/systemd/system/ags.service",
				"ActiveState":  "active",
				"SubState":     "running",
			},
			"ars.service": {
				"User":         "ars",
				"Group":        "ars",
				"ExecStart":    arsBinaryPath + " -config " + arsConfigPath,
				"FragmentPath": "/etc/systemd/system/ars.service",
				"ActiveState":  "active",
				"SubState":     "running",
			},
			"es.service": {
				"User":         "es",
				"Group":        "es",
				"ExecStart":    "/tmp/fake-es",
				"FragmentPath": "/etc/systemd/system/es.service",
				"ActiveState":  "active",
				"SubState":     "running",
			},
		},
		Enabled: map[string]bool{
			"egs.service": true,
			"ags.service": true,
			"ars.service": true,
			"es.service":  true,
		},
	}
	setupFakeEGSHardeningCommands(
		t,
		fakeBin,
		unitPath,
		egsConfigPath,
		egsBinaryPath,
		agsBinaryPath,
		agsConfigPath,
		arsBinaryPath,
		arsConfigPath,
		"egs",
		fmt.Sprintf("egs:x:%d:", os.Getgid()),
		[]string{
			fmt.Sprintf("egs:x:993:%d::/nonexistent:/usr/sbin/nologin", os.Getgid()),
			fmt.Sprintf("alice:x:1000:%d::/home/alice:/bin/zsh", os.Getgid()+1),
		},
		ownerships,
	)
	writeExecutable(t, fakeBin, "chown", fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$*\" >> %q\nexit 0\n", fixture.ChownLog))
	writeExecutable(t, fakeBin, "groupadd", fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$*\" >> %q\nexit 0\n", fixture.GroupAddLog))
	writeExecutable(t, fakeBin, "useradd", fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$*\" >> %q\nexit 0\n", fixture.UserAddLog))
	writeExecutable(t, fakeBin, "mktemp", fmt.Sprintf(`#!/bin/sh
if [ "$1" = "-d" ]; then
  dir=%q
  mkdir "$dir"
  printf '%%s\n' "$dir"
  exit 0
fi
file=%q
: > "$file"
printf '%%s\n' "$file"
`, filepath.Join(tmpScratchDir, "dir.$$"), filepath.Join(tmpScratchDir, "file.$$")))
	writeEGSHardeningRulesID(t, fakeBin, "ds adm wheel")
	fixture.installEGSHardeningRulesSystemctl(t)
	egsHealthBody := `{"status":"healthy","ready":true,"service":"execution-governance",` +
		`"additional_properties":{"readiness":{"signer":"initialized","trust_model":"loaded"}}}`
	fixture.setEGSHardeningRulesCurlResponse(t, "https://127.0.0.1:8443/health", egsHealthBody, "200")
	fixture.setEGSHardeningRulesCurlResponse(t, "https://10.0.0.10:8444/health",
		`{"status":"healthy","ready":true,"service":"artifact-governance","additional_properties":{"dependencies":{"artifact_registry":"healthy"}}}`, "200")
	fixture.setEGSHardeningRulesCurlResponse(t, "https://10.0.0.10:8444/v1/artifacts:publish",
		`{"published":true,"artifact_digest":"sha256:egs-posture-test-artifact"}`, "200")
	fixture.setEGSHardeningRulesCurlResponse(t, "https://10.0.0.10:8445/health",
		`{"status":"healthy","ready":true,"service":"execution","additional_properties":{"dependencies":{"artifact_registry":"healthy"}}}`, "200")
	contractBody := `{"schema_version":"execution-substrate.producer-contract/v1",` +
		`"service":"execution","governed_execution":{"contract":"governed-execution-producer/v1","enabled":true}}`
	fixture.setEGSHardeningRulesCurlResponse(t, "https://10.0.0.10:8445/v1/executions:contract", contractBody, "200")
	fixture.installEGSHardeningRulesCurl(t)
	return fixture
}

func (f *EGSHardeningRulesMainFixture) installEGSHardeningRulesSystemctl(t *testing.T) {
	t.Helper()
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	fmt.Fprintf(&b, "printf '%%s\\n' \"$*\" >> %q\n", f.SystemctlLog)
	b.WriteString("case \"$1\" in\n")
	fmt.Fprintf(&b, "  daemon-reload)\n    exit %d\n    ;;\n", f.DaemonReloadExit)
	fmt.Fprintf(&b, "  enable)\n    exit %d\n    ;;\n", f.EnableExit)
	fmt.Fprintf(&b, "  restart)\n    exit %d\n    ;;\n", f.RestartExit)
	b.WriteString("  is-active)\n    exit 0\n    ;;\n")
	b.WriteString("  is-enabled)\n    case \"$3\" in\n")
	units := make([]string, 0, len(f.Enabled))
	for unit := range f.Enabled {
		units = append(units, unit)
	}
	sort.Strings(units)
	for _, unit := range units {
		code := 1
		if f.Enabled[unit] {
			code = 0
		}
		fmt.Fprintf(&b, "      %q)\n        exit %d\n        ;;\n", unit, code)
	}
	b.WriteString("      *)\n        exit 1\n        ;;\n    esac\n    ;;\n")
	b.WriteString("  show)\n    case \"$2\" in\n")
	showUnits := make([]string, 0, len(f.Show))
	for unit := range f.Show {
		showUnits = append(showUnits, unit)
	}
	sort.Strings(showUnits)
	fields := []string{"User", "Group", "ExecStart", "FragmentPath", "ActiveState", "SubState"}
	for _, unit := range showUnits {
		fmt.Fprintf(&b, "      %q)\n", unit)
		for _, field := range fields {
			value := f.Show[unit][field]
			if value == "" {
				continue
			}
			fmt.Fprintf(&b, "        printf '%s=%%s\\n' %q\n", field, value)
		}
		b.WriteString("        exit 0\n        ;;\n")
	}
	b.WriteString("      *)\n        exit 1\n        ;;\n    esac\n    ;;\n")
	b.WriteString("esac\nexit 1\n")
	writeExecutable(t, f.FakeBin, "systemctl", b.String())
}

func (f *EGSHardeningRulesMainFixture) setEGSHardeningRulesCurlResponse(t *testing.T, url, body, status string) {
	t.Helper()
	key, ok := EGSHardeningRulesCurlURLs[url]
	if !ok {
		t.Fatalf("unknown curl url %s", url)
	}
	if err := os.WriteFile(filepath.Join(f.CurlDir, key+".body"), []byte(body), 0o600); err != nil {
		t.Fatalf("write curl body %s: %v", key, err)
	}
	if err := os.WriteFile(filepath.Join(f.CurlDir, key+".status"), []byte(status), 0o600); err != nil {
		t.Fatalf("write curl status %s: %v", key, err)
	}
}

func (f *EGSHardeningRulesMainFixture) installEGSHardeningRulesCurl(t *testing.T) {
	t.Helper()
	var b strings.Builder
	b.WriteString("#!/bin/bash\n")
	b.WriteString("url=\"\"\n")
	b.WriteString("wformat=\"\"\n")
	b.WriteString("prev=\"\"\n")
	b.WriteString("for arg in \"$@\"; do\n")
	b.WriteString("  if [ \"$prev\" = \"--write-out\" ]; then\n")
	b.WriteString("    wformat=\"$arg\"\n")
	b.WriteString("    prev=\"\"\n")
	b.WriteString("    continue\n")
	b.WriteString("  fi\n")
	b.WriteString("  if [ \"$arg\" = \"--write-out\" ]; then\n")
	b.WriteString("    prev=\"--write-out\"\n")
	b.WriteString("  fi\n")
	b.WriteString("  case \"$arg\" in\n")
	b.WriteString("    http://*|https://*)\n")
	b.WriteString("      url=\"$arg\"\n")
	b.WriteString("      ;;\n")
	b.WriteString("  esac\n")
	b.WriteString("done\n")
	b.WriteString("status=\"\"\n")
	b.WriteString("case \"$url\" in\n")
	urls := make([]string, 0, len(EGSHardeningRulesCurlURLs))
	for url := range EGSHardeningRulesCurlURLs {
		urls = append(urls, url)
	}
	sort.Strings(urls)
	for _, url := range urls {
		key := EGSHardeningRulesCurlURLs[url]
		fmt.Fprintf(&b, "  %q)\n", url)
		fmt.Fprintf(&b, "    cat %q\n", filepath.Join(f.CurlDir, key+".body"))
		fmt.Fprintf(&b, "    status=\"$(cat %q)\"\n", filepath.Join(f.CurlDir, key+".status"))
		b.WriteString("    ;;\n")
	}
	b.WriteString("  *)\n    echo \"unexpected curl url: $url\" >&2\n    exit 1\n    ;;\n")
	b.WriteString("esac\n")
	b.WriteString("if [ -n \"$wformat\" ]; then\n")
	b.WriteString("  http_code='%{http_code}'\n")
	b.WriteString("  printf '%s' \"${wformat//\"$http_code\"/$status}\"\n")
	b.WriteString("fi\n")
	writeExecutable(t, f.FakeBin, "curl", b.String())
}

func runEGSHardeningRulesMain(t *testing.T, f *EGSHardeningRulesMainFixture, extraEnv ...string) (string, int) {
	t.Helper()
	envArgs := []string{
		"REMOTE_ALPHA_SUMMARY_PATH=" + f.SummaryPath,
		"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false",
		"TMPDIR=" + f.TmpScratchDir,
	}
	envArgs = append(envArgs, extraEnv...)
	env := envWithPath(f.FakeBin, envArgs...)
	body := "umask 0077\n" + egsHardeningExpectedSliceShell(
		f.EGSBinaryPath,
		f.EGSConfigPath,
		f.HealthCheckEnvPath,
		f.UnitPath,
		f.DropInDir,
		f.DropInPath,
		f.SourceTLSDir,
		f.DedicatedTLSDir,
		f.AGSConfigPath,
		f.ESConfigPath,
	) + "remote_alpha_egs_hardening_main\n"
	return runEGSHardeningRulesHelper(t, env, body)
}

func requireEGSHardeningRulesNoHostChange(t *testing.T, f *EGSHardeningRulesMainFixture, beforeConfig []byte) {
	t.Helper()
	current, err := os.ReadFile(f.EGSConfigPath)
	if beforeConfig == nil {
		if !os.IsNotExist(err) {
			t.Fatalf("config was created during refusal: %v %q", err, string(current))
		}
	} else if err != nil || string(current) != string(beforeConfig) {
		t.Fatalf("config changed during refusal: %v\n%s", err, string(current))
	}
	if _, err := os.Stat(f.DropInPath); !os.IsNotExist(err) {
		t.Fatalf("dropin was written during refusal: %v", err)
	}
	entries, err := os.ReadDir(f.DedicatedTLSDir)
	if err != nil {
		t.Fatalf("read dedicated tls dir: %v", err)
	}
	requireEGSHardeningRulesEqual(t, "dedicated tls entries", len(entries), 0)
	if _, err := os.Stat(f.SummaryPath); !os.IsNotExist(err) {
		t.Fatalf("summary was written during refusal: %v", err)
	}
	for _, label := range []string{"chown", "groupadd", "useradd"} {
		var logPath string
		switch label {
		case "chown":
			logPath = f.ChownLog
		case "groupadd":
			logPath = f.GroupAddLog
		default:
			logPath = f.UserAddLog
		}
		requireEGSHardeningRulesEqual(t, label+" calls", readEGSHardeningRulesLog(t, logPath), "")
	}
	systemctlLog := readEGSHardeningRulesLog(t, f.SystemctlLog)
	for _, forbidden := range []string{"daemon-reload", "enable ", "restart "} {
		requireEGSHardeningRulesEqual(t, "systemctl log mentions "+forbidden,
			strings.Contains(systemctlLog, forbidden), false)
	}
	scratch, err := os.ReadDir(f.TmpScratchDir)
	if err != nil {
		t.Fatalf("read tmp scratch: %v", err)
	}
	requireEGSHardeningRulesEqual(t, "scratch entries", len(scratch), 0)
}

func requireEGSHardeningRulesSummaryFailure(t *testing.T, f *EGSHardeningRulesMainFixture, output string, code int) map[string]any {
	t.Helper()
	if code == 0 {
		t.Fatalf("expected failure, got exit 0:\n%s", output)
	}
	if _, err := os.Stat(f.SummaryPath); err != nil {
		t.Fatalf("summary was not written on validation failure: %v\n%s", err, output)
	}
	requireEGSHardeningRulesContains(t, "failure output", output, "validation failures")
	requireEGSHardeningRulesContains(t, "failure output", output, f.SummaryPath)
	return readJSONFile(t, f.SummaryPath)
}

func TestRemoteAlphaEGSHardeningRulesMainAppliesHardening(t *testing.T) {
	t.Parallel()

	fixture := newEGSHardeningRulesMainFixture(t)
	output, code := runEGSHardeningRulesMain(t, fixture)
	if code != 0 {
		t.Fatalf("main exited %d:\n%s", code, output)
	}
	requireEGSHardeningRulesEqual(t, "success output", output, fixture.SummaryPath+"\n")
	requireEGSHardeningRulesEqual(t, "dropin content", mustRead(t, fixture.DropInPath),
		"[Service]\nUser=egs\nGroup=egs\nUMask=0027\n")
	dropInInfo, err := os.Stat(fixture.DropInPath)
	if err != nil {
		t.Fatalf("stat dropin: %v", err)
	}
	requireEGSHardeningRulesEqual(t, "dropin mode", dropInInfo.Mode().Perm(), os.FileMode(0o644))
	certPath := filepath.Join(fixture.DedicatedTLSDir, "egs-server-cert.pem")
	keyPath := filepath.Join(fixture.DedicatedTLSDir, "egs-server-key.pem")
	caPath := filepath.Join(fixture.DedicatedTLSDir, "runtime-ca.pem")
	requireEGSHardeningRulesEqual(t, "certificate copy", mustRead(t, certPath), "CERT-PEM-BODY\n")
	requireEGSHardeningRulesEqual(t, "key copy", mustRead(t, keyPath), "KEY-PEM-BODY-SECRET\n")
	requireEGSHardeningRulesEqual(t, "ca copy", mustRead(t, caPath), "CA-PEM-BODY\n")
	for _, item := range []struct {
		path string
		mode os.FileMode
	}{
		{fixture.DedicatedTLSDir, 0o710},
		{certPath, 0o640},
		{keyPath, 0o640},
		{caPath, 0o640},
		{fixture.EGSConfigPath, 0o640},
	} {
		got := rootPathStat(t, item.path)
		requireEGSHardeningRulesEqual(t, "mode of "+item.path, got.mode, item.mode)
		requireEGSHardeningRulesEqual(t, "owner of "+item.path, got.uid, os.Geteuid())
		if item.path != fixture.DedicatedTLSDir {
			requireEGSHardeningRulesEqual(t, "group of "+item.path, got.gid, os.Getgid())
		}
	}
	left, err := filepath.Glob(filepath.Join(fixture.TmpDir, ".egs.json.*.tmp"))
	if err != nil {
		t.Fatalf("glob config temp: %v", err)
	}
	requireEGSHardeningRulesEqual(t, "leftover config temp files", len(left), 0)
	config := readJSONFile(t, fixture.EGSConfigPath)
	requireEGSHardeningRulesEqual(t, "custom_keep", config["custom_keep"], "keep-me")
	tls := jsonMap(t, config["tls"])
	requireEGSHardeningRulesEqual(t, "tls.min_version", tls["min_version"], "1.3")
	requireEGSHardeningRulesEqual(t, "tls.cert_file", tls["cert_file"], certPath)
	requireEGSHardeningRulesEqual(t, "tls.key_file", tls["key_file"], keyPath)
	requireEGSHardeningRulesEqual(t, "tls.client_ca_file", tls["client_ca_file"], caPath)
	wantChown := []string{
		"root:egs " + fixture.DedicatedTLSDir,
	}
	chownLines := strings.Split(strings.TrimSuffix(readEGSHardeningRulesLog(t, fixture.ChownLog), "\n"), "\n")
	sort.Strings(chownLines)
	sort.Strings(wantChown)
	requireEGSHardeningRulesEqual(t, "chown calls", chownLines, wantChown)
	scratchEntries, err := os.ReadDir(fixture.TmpScratchDir)
	if err != nil {
		t.Fatalf("read tmp scratch: %v", err)
	}
	requireEGSHardeningRulesEqual(t, "scratch entries", len(scratchEntries), 0)
	systemctlLog := readEGSHardeningRulesLog(t, fixture.SystemctlLog)
	logLines := strings.Split(strings.TrimSuffix(systemctlLog, "\n"), "\n")
	requireEGSHardeningRulesEqual(t, "daemon-reload count", strings.Count(systemctlLog, "daemon-reload\n"), 1)
	requireEGSHardeningRulesEqual(t, "enable count", strings.Count(systemctlLog, "enable egs.service\n"), 1)
	requireEGSHardeningRulesEqual(t, "restart count", strings.Count(systemctlLog, "restart egs.service\n"), 1)
	requireEGSHardeningRulesEqual(t, "no double suffix", strings.Contains(systemctlLog, "egs.service.service"), false)
	daemonIndex := -1
	enableIndex := -1
	restartIndex := -1
	for index, line := range logLines {
		switch line {
		case "daemon-reload":
			daemonIndex = index
		case "enable egs.service":
			enableIndex = index
		case "restart egs.service":
			restartIndex = index
		}
	}
	if daemonIndex < 0 || enableIndex < 0 || restartIndex < 0 || daemonIndex >= enableIndex || enableIndex >= restartIndex {
		t.Fatalf("systemctl order daemon=%d enable=%d restart=%d:\n%s",
			daemonIndex, enableIndex, restartIndex, systemctlLog)
	}
	summaryInfo, err := os.Stat(fixture.SummaryPath)
	if err != nil {
		t.Fatalf("stat summary: %v", err)
	}
	requireEGSHardeningRulesEqual(t, "summary mode", summaryInfo.Mode().Perm(), os.FileMode(0o644))
	summary := readJSONFile(t, fixture.SummaryPath)
	raw := mustRead(t, fixture.SummaryPath)
	requireEGSHardeningRulesEqual(t, "schema_version", summary["schema_version"],
		"execution-substrate.remote-alpha.egs-service-hardening-summary.v2")
	checkedAt, _ := summary["checked_at"].(string)
	parsed, err := time.Parse(time.RFC3339, checkedAt)
	if err != nil || !strings.HasSuffix(checkedAt, "Z") {
		t.Fatalf("checked_at %q is not UTC RFC3339: %v", checkedAt, err)
	}
	if _, offset := parsed.Zone(); offset != 0 {
		t.Fatalf("checked_at %q has non-zero UTC offset %d", checkedAt, offset)
	}
	service := jsonMap(t, summary["service"])
	requireEGSHardeningRulesEqual(t, "service user", service["user"], "egs")
	requireEGSHardeningRulesEqual(t, "service group", service["group"], "egs")
	requireEGSHardeningRulesEqual(t, "service health_url", service["health_url"], "https://127.0.0.1:8443/health")
	requireEGSHardeningRulesEqual(t, "service active", service["active"], true)
	requireEGSHardeningRulesEqual(t, "service enabled", service["enabled"], true)
	requireEGSHardeningRulesEqual(t, "service fragment_path", service["fragment_path"], fixture.UnitPath)
	requireEGSHardeningRulesEqual(t, "service exec_start", service["exec_start"],
		fixture.EGSBinaryPath+" -config "+fixture.EGSConfigPath)
	dependencies := jsonMap(t, summary["dependencies"])
	requireEGSHardeningRulesEqual(t, "dependencies server_tls", dependencies["server_tls"], map[string]any{
		"cert_file":      certPath,
		"key_file":       keyPath,
		"client_ca_file": caPath,
	})
	for _, key := range []string{"signer", "runtime_trust", "publication"} {
		entry := jsonMap(t, dependencies[key])
		requireEGSHardeningRulesEqual(t, key+" material_location", entry["material_location"], fixture.EGSConfigPath)
	}
	requireEGSHardeningRulesEqual(t, "local_state_paths", dependencies["local_state_paths"], []any{})
	requireEGSHardeningRulesEqual(t, "log_sink", dependencies["log_sink"], "journald")
	requireEGSHardeningRulesEqual(t, "es_runtime_dependency_preserved", dependencies["es_runtime_dependency_preserved"], true)
	requireEGSHardeningRulesEqual(t, "runtime_dependency_on_ags", dependencies["runtime_dependency_on_ags"], false)
	requireEGSHardeningRulesEqual(t, "runtime_dependency_on_ars", dependencies["runtime_dependency_on_ars"], false)
	requireEGSHardeningRulesEqual(t, "runtime_dependency_on_es", dependencies["runtime_dependency_on_es"], false)
	ownership := jsonMap(t, summary["ownership_model"])
	requireEGSHardeningRulesEqual(t, "config ownership", jsonMap(t, ownership["config_file"]), map[string]any{
		"path":  fixture.EGSConfigPath,
		"owner": "root:egs",
		"mode":  "0640",
	})
	requireEGSHardeningRulesEqual(t, "tls directory ownership", jsonMap(t, ownership["tls_directory"]), map[string]any{
		"path":  fixture.DedicatedTLSDir,
		"owner": "root:egs",
		"mode":  "0710",
	})
	requireEGSHardeningRulesEqual(t, "tls files ownership", ownership["tls_files"], []any{
		map[string]any{"path": certPath, "owner": "root:egs", "mode": "0640"},
		map[string]any{"path": keyPath, "owner": "root:egs", "mode": "0640"},
		map[string]any{"path": caPath, "owner": "root:egs", "mode": "0640"},
	})
	requireEGSHardeningRulesEqual(t, "dropin ownership", jsonMap(t, ownership["systemd_dropin"]), map[string]any{
		"path":  fixture.DropInPath,
		"user":  "egs",
		"group": "egs",
		"umask": "0027",
	})
	validation := jsonMap(t, summary["validation"])
	for _, key := range []string{
		"local_egs_health",
		"local_ags_health",
		"local_ags_publish_probe",
		"local_es_health",
		"local_es_contract_probe",
	} {
		entry := jsonMap(t, validation[key])
		requireEGSHardeningRulesEqual(t, key+" status", entry["status"], "pass")
	}
	requireEGSHardeningRulesEqual(t, "ownership validation", jsonMap(t, validation["ownership"])["status"], "pass")
	requireEGSHardeningRulesEqual(t, "account narrowness", jsonMap(t, validation["service_account_narrowness"])["status"], "pass")
	preserved := jsonMap(t, summary["preserved_remote_path"])
	requireEGSHardeningRulesEqual(t, "egs_loopback_only", preserved["egs_loopback_only"], true)
	direct := jsonMap(t, preserved["direct_https_mtls"])
	requireEGSHardeningRulesEqual(t, "direct https status", direct["status"], "inferred")
	requireEGSHardeningRulesEqual(t, "direct https value", direct["value"], true)
	requireEGSHardeningRulesEqual(t, "direct https hosts", direct["hosts"], map[string]any{
		"ags_health":  "10.0.0.10",
		"ags_publish": "10.0.0.10",
		"es_health":   "10.0.0.10",
		"es_contract": "10.0.0.10",
	})
	requireEGSHardeningRulesEqual(t, "ags posture preserved", preserved["ags_posture_preserved"], true)
	requireEGSHardeningRulesEqual(t, "ars posture preserved", preserved["ars_posture_preserved"], true)
	security := jsonMap(t, summary["security"])
	requireEGSHardeningRulesEqual(t, "ds_not_in_docker_group", security["ds_not_in_docker_group"], "true")
	requireEGSHardeningRulesEqual(t, "passwordless_sudo_for_ds", security["passwordless_sudo_for_ds"], "false")
	requireEGSHardeningRulesEqual(t, "secret_material_in_summary", security["secret_material_in_summary"], false)
	shared := jsonMap(t, security["shared_unix_account_model_introduced"])
	requireEGSHardeningRulesEqual(t, "shared account status", shared["status"], "derived")
	requireEGSHardeningRulesEqual(t, "shared account value", shared["value"], false)
	notClaimed := jsonMap(t, summary["not_claimed"])
	requireEGSHardeningRulesEqual(t, "not_claimed", notClaimed, map[string]any{
		"es_de_root":                   "not_claimed",
		"es_public_contract_changes":   "not_claimed",
		"spire_selector_model_changes": "not_claimed",
		"new_remote_happy_path_proof":  "not_claimed",
	})
	for _, secret := range []string{"KEY-PEM-BODY-SECRET", "SECRET-PRIVATE-KEY-HEX", "OPERATOR-KEY-SECRET"} {
		requireEGSHardeningRulesEqual(t, "summary contains "+secret, strings.Contains(raw, secret), false)
	}
}

func TestRemoteAlphaEGSHardeningRulesMainRefusesBeforeHostChanges(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		setup       func(t *testing.T, f *EGSHardeningRulesMainFixture)
		wantSnippet string
	}{
		{
			name: "missing source config",
			setup: func(t *testing.T, f *EGSHardeningRulesMainFixture) {
				t.Helper()
				if err := os.Remove(f.EGSConfigPath); err != nil {
					t.Fatalf("remove config: %v", err)
				}
			},
			wantSnippet: "EGS config file does not exist",
		},
		{
			name: "invalid source config",
			setup: func(t *testing.T, f *EGSHardeningRulesMainFixture) {
				t.Helper()
				if err := os.WriteFile(f.EGSConfigPath, []byte("{"), 0o600); err != nil {
					t.Fatalf("write invalid config: %v", err)
				}
			},
			wantSnippet: "read or decode EGS config",
		},
		{
			name: "missing source tls file",
			setup: func(t *testing.T, f *EGSHardeningRulesMainFixture) {
				t.Helper()
				if err := os.Remove(filepath.Join(f.SourceTLSDir, "egs-server-cert.pem")); err != nil {
					t.Fatalf("remove source cert: %v", err)
				}
			},
			wantSnippet: "tls.cert_file does not exist",
		},
		{
			name: "wrong unit execstart",
			setup: func(t *testing.T, f *EGSHardeningRulesMainFixture) {
				t.Helper()
				f.Show["egs.service"]["ExecStart"] = f.EGSBinaryPath + " -config /etc/wrong-egs.json"
				f.installEGSHardeningRulesSystemctl(t)
			},
			wantSnippet: "does not contain expected config path",
		},
		{
			name: "invalid ags config",
			setup: func(t *testing.T, f *EGSHardeningRulesMainFixture) {
				t.Helper()
				if err := os.WriteFile(f.AGSConfigPath, []byte("{"), 0o600); err != nil {
					t.Fatalf("write invalid ags config: %v", err)
				}
			},
			wantSnippet: "read or decode AGS config",
		},
		{
			name: "invalid es config",
			setup: func(t *testing.T, f *EGSHardeningRulesMainFixture) {
				t.Helper()
				if err := os.WriteFile(f.ESConfigPath, []byte("{"), 0o600); err != nil {
					t.Fatalf("write invalid es config: %v", err)
				}
			},
			wantSnippet: "read or decode ES config",
		},
		{
			name: "missing health env key",
			setup: func(t *testing.T, f *EGSHardeningRulesMainFixture) {
				t.Helper()
				content := "CA_CERT=/tmp/ca.pem\nOPERATOR_CERT=/tmp/operator.pem\n"
				if err := os.WriteFile(f.HealthCheckEnvPath, []byte(content), 0o600); err != nil {
					t.Fatalf("write health env: %v", err)
				}
			},
			wantSnippet: "healthcheck env is missing",
		},
		{
			name: "missing health runtime file",
			setup: func(t *testing.T, f *EGSHardeningRulesMainFixture) {
				t.Helper()
				content := "CA_CERT=" + filepath.Join(f.SourceTLSDir, "combined-service-ca-bundle.pem") + "\n" +
					"OPERATOR_CERT=" + filepath.Join(f.SourceTLSDir, "operator-client-cert.pem") + "\n" +
					"OPERATOR_KEY=" + filepath.Join(f.SourceTLSDir, "missing-operator.key") + "\n"
				if err := os.WriteFile(f.HealthCheckEnvPath, []byte(content), 0o600); err != nil {
					t.Fatalf("write health env: %v", err)
				}
			},
			wantSnippet: "missing-operator.key",
		},
		{
			name: "wrong bind address",
			setup: func(t *testing.T, f *EGSHardeningRulesMainFixture) {
				t.Helper()
				config := readJSONFile(t, f.EGSConfigPath)
				http := jsonMap(t, config["http"])
				http["bind_address"] = "10.0.0.10"
				writeJSONFile(t, f.EGSConfigPath, config)
			},
			wantSnippet: "expected bind_address",
		},
		{
			name: "wrong port",
			setup: func(t *testing.T, f *EGSHardeningRulesMainFixture) {
				t.Helper()
				config := readJSONFile(t, f.EGSConfigPath)
				http := jsonMap(t, config["http"])
				http["port"] = 8444
				writeJSONFile(t, f.EGSConfigPath, config)
			},
			wantSnippet: "expected port",
		},
		{
			name: "wrong source cert path",
			setup: func(t *testing.T, f *EGSHardeningRulesMainFixture) {
				t.Helper()
				config := readJSONFile(t, f.EGSConfigPath)
				tls := jsonMap(t, config["tls"])
				tls["cert_file"] = filepath.Join(f.SourceTLSDir, "other-cert.pem")
				writeJSONFile(t, f.EGSConfigPath, config)
			},
			wantSnippet: "expected egs server cert",
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fixture := newEGSHardeningRulesMainFixture(t)
			tc.setup(t, fixture)
			before, err := os.ReadFile(fixture.EGSConfigPath)
			if os.IsNotExist(err) {
				before = nil
			} else if err != nil {
				t.Fatalf("read config before run: %v", err)
			}
			output, code := runEGSHardeningRulesMain(t, fixture)
			if code == 0 {
				t.Fatalf("expected refusal, got exit 0:\n%s", output)
			}
			requireEGSHardeningRulesContains(t, "refusal output", output, tc.wantSnippet)
			requireEGSHardeningRulesNoHostChange(t, fixture, before)
		})
	}
}

func TestRemoteAlphaEGSHardeningRulesMainStopsWhenCreatedAccountStillFails(t *testing.T) {
	t.Parallel()

	fixture := newEGSHardeningRulesMainFixture(t)
	writeExecutable(t, fixture.FakeBin, "id", `#!/bin/sh
if [ "$1" = "-u" ] && [ $# -eq 1 ]; then
  echo 0
  exit 0
fi
if [ "$1" = "-u" ] && [ "$2" = "egs" ]; then
  exit 1
fi
exit 1
`)
	before := []byte(mustRead(t, fixture.EGSConfigPath))
	output, code := runEGSHardeningRulesMain(t, fixture)
	if code == 0 {
		t.Fatalf("main succeeded although the EGS account does not exist:\n%s", output)
	}
	requireEGSHardeningRulesContains(t, "account refusal", output, "EGS service user egs does not exist")
	requireEGSHardeningRulesContains(t, "useradd call", readEGSHardeningRulesLog(t, fixture.UserAddLog), "--gid egs")
	requireEGSHardeningRulesNoHostChangeAfterUserCreation(t, fixture, before)
}

func requireEGSHardeningRulesNoHostChangeAfterUserCreation(t *testing.T, f *EGSHardeningRulesMainFixture, beforeConfig []byte) {
	t.Helper()
	if got := mustRead(t, f.EGSConfigPath); got != string(beforeConfig) {
		t.Fatalf("config changed after account check: %s", got)
	}
	if _, err := os.Stat(f.DropInPath); !os.IsNotExist(err) {
		t.Fatalf("dropin was written after account check: %v", err)
	}
	entries, err := os.ReadDir(f.DedicatedTLSDir)
	if err != nil {
		t.Fatalf("read dedicated tls dir: %v", err)
	}
	requireEGSHardeningRulesEqual(t, "dedicated tls entries", len(entries), 0)
	if _, err := os.Stat(f.SummaryPath); !os.IsNotExist(err) {
		t.Fatalf("summary was written after account check: %v", err)
	}
	requireEGSHardeningRulesEqual(t, "chown calls", readEGSHardeningRulesLog(t, f.ChownLog), "")
	systemctlLog := readEGSHardeningRulesLog(t, f.SystemctlLog)
	for _, forbidden := range []string{"daemon-reload", "enable ", "restart "} {
		requireEGSHardeningRulesEqual(t, "systemctl log mentions "+forbidden,
			strings.Contains(systemctlLog, forbidden), false)
	}
	scratch, err := os.ReadDir(f.TmpScratchDir)
	if err != nil {
		t.Fatalf("read tmp scratch: %v", err)
	}
	requireEGSHardeningRulesEqual(t, "scratch entries", len(scratch), 0)
}

func writeEGSHardeningRulesWrongRewritePython(t *testing.T, fakeBin string) {
	t.Helper()
	realPython, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("find python3: %v", err)
	}
	writeExecutable(t, fakeBin, "python3", fmt.Sprintf(`#!/bin/bash
if [ "$1" = "-I" ] && [ "$2" = "-" ] && [ "$#" -eq 6 ]; then
  case "${EGSHARDENING_RULES_WRONG_FIELD:-}" in
    cert)
      exec %q -I - "$3" "${3}.wrong-cert" "$5" "$6"
      ;;
    key)
      exec %q -I - "$3" "$4" "${3}.wrong-key" "$6"
      ;;
    ca)
      exec %q -I - "$3" "$4" "$5" "${3}.wrong-ca"
      ;;
  esac
fi
exec %q "$@"
`, realPython, realPython, realPython, realPython))
}

func TestRemoteAlphaEGSHardeningRulesMainRefusesConfigNotSwitchedToDedicatedTLS(t *testing.T) {
	t.Parallel()

	for _, field := range []string{"cert", "key", "ca"} {
		field := field
		t.Run(field, func(t *testing.T) {
			t.Parallel()

			fixture := newEGSHardeningRulesMainFixture(t)
			writeEGSHardeningRulesWrongRewritePython(t, fixture.FakeBin)
			output, code := runEGSHardeningRulesMain(t, fixture, "EGSHARDENING_RULES_WRONG_FIELD="+field)
			if code == 0 {
				t.Fatalf("wrong %s path in rewritten config was accepted:\n%s", field, output)
			}
			requireEGSHardeningRulesContains(t, "config switch refusal", output, "EGS config did not switch")
			if _, err := os.Stat(fixture.DropInPath); !os.IsNotExist(err) {
				t.Fatalf("dropin was written before refusal: %v", err)
			}
			if _, err := os.Stat(fixture.SummaryPath); !os.IsNotExist(err) {
				t.Fatalf("summary was written before refusal: %v", err)
			}
			systemctlLog := readEGSHardeningRulesLog(t, fixture.SystemctlLog)
			for _, forbidden := range []string{"daemon-reload", "enable ", "restart "} {
				requireEGSHardeningRulesEqual(t, "systemctl log mentions "+forbidden,
					strings.Contains(systemctlLog, forbidden), false)
			}
		})
	}
}

func TestRemoteAlphaEGSHardeningRulesMainRecordsSystemctlFailures(t *testing.T) {
	t.Parallel()

	t.Run("enable failure still writes summary and fails", func(t *testing.T) {
		t.Parallel()

		fixture := newEGSHardeningRulesMainFixture(t)
		fixture.EnableExit = 1
		fixture.installEGSHardeningRulesSystemctl(t)
		output, code := runEGSHardeningRulesMainWithValidationStubs(t, fixture)
		requireEGSHardeningRulesSummaryFailure(t, fixture, output, code)
	})

	t.Run("restart failure still writes summary and fails", func(t *testing.T) {
		t.Parallel()

		fixture := newEGSHardeningRulesMainFixture(t)
		fixture.RestartExit = 1
		fixture.installEGSHardeningRulesSystemctl(t)
		output, code := runEGSHardeningRulesMainWithValidationStubs(t, fixture)
		requireEGSHardeningRulesSummaryFailure(t, fixture, output, code)
	})

	t.Run("daemon-reload failure stops before enable and restart", func(t *testing.T) {
		t.Parallel()

		fixture := newEGSHardeningRulesMainFixture(t)
		fixture.DaemonReloadExit = 1
		fixture.installEGSHardeningRulesSystemctl(t)
		output, code := runEGSHardeningRulesMainWithValidationStubs(t, fixture)
		if code == 0 {
			t.Fatalf("daemon-reload failure was accepted:\n%s", output)
		}
		systemctlLog := readEGSHardeningRulesLog(t, fixture.SystemctlLog)
		requireEGSHardeningRulesContains(t, "systemctl log", systemctlLog, "daemon-reload\n")
		requireEGSHardeningRulesEqual(t, "enable called after failed daemon-reload",
			strings.Contains(systemctlLog, "enable egs.service"), false)
		requireEGSHardeningRulesEqual(t, "restart called after failed daemon-reload",
			strings.Contains(systemctlLog, "restart egs.service"), false)
		if _, err := os.Stat(fixture.SummaryPath); !os.IsNotExist(err) {
			t.Fatalf("summary was written after daemon-reload failure: %v", err)
		}
	})
}

func runEGSHardeningRulesMainWithValidationStubs(t *testing.T, f *EGSHardeningRulesMainFixture, extraEnv ...string) (string, int) {
	t.Helper()
	certPath := filepath.Join(f.DedicatedTLSDir, "egs-server-cert.pem")
	keyPath := filepath.Join(f.DedicatedTLSDir, "egs-server-key.pem")
	caPath := filepath.Join(f.DedicatedTLSDir, "runtime-ca.pem")
	runtimeMeta, err := json.Marshal(map[string]any{
		"status":               "pass",
		"error":                "",
		"binary_path":          f.EGSBinaryPath,
		"config_path":          f.EGSConfigPath,
		"bind_address":         "127.0.0.1",
		"port":                 8443,
		"health_url":           "https://127.0.0.1:8443/health",
		"health_probe_url":     "https://127.0.0.1:8443/health",
		"health_probe_resolve": "",
		"tls": map[string]any{
			"cert_file":      certPath,
			"key_file":       keyPath,
			"client_ca_file": caPath,
		},
		"signer":            map[string]any{"material_location": f.EGSConfigPath},
		"runtime_trust":     map[string]any{"material_location": f.EGSConfigPath},
		"publication":       map[string]any{"material_location": f.EGSConfigPath},
		"local_state_paths": []any{},
		"log_sink":          "journald",
		"dependencies":      map[string]any{"ags": false, "ars": false, "es": false},
	})
	if err != nil {
		t.Fatalf("marshal runtime meta: %v", err)
	}
	agsMeta, err := json.Marshal(map[string]any{
		"status":      "pass",
		"health_url":  "https://10.0.0.10:8444/health",
		"publish_url": "https://10.0.0.10:8444/v1/artifacts:publish",
	})
	if err != nil {
		t.Fatalf("marshal ags meta: %v", err)
	}
	esMeta, err := json.Marshal(map[string]any{
		"status":       "pass",
		"health_url":   "https://10.0.0.10:8445/health",
		"contract_url": "https://10.0.0.10:8445/v1/executions:contract",
	})
	if err != nil {
		t.Fatalf("marshal es meta: %v", err)
	}
	healthEnvMeta, err := json.Marshal(map[string]any{
		"status":        "pass",
		"ca_cert":       "/tmp/ca.pem",
		"operator_cert": "/tmp/operator.pem",
		"operator_key":  "/tmp/operator.key",
	})
	if err != nil {
		t.Fatalf("marshal health env meta: %v", err)
	}
	serviceAccountMeta, err := json.Marshal(map[string]any{
		"status":                   "pass",
		"primary_group":            "egs",
		"supplementary_groups":     []any{},
		"group_members":            []any{"egs"},
		"unexpected_group_members": []any{},
		"narrow_dedicated_account": true,
	})
	if err != nil {
		t.Fatalf("marshal service account meta: %v", err)
	}
	serviceMetaJSON := func(service, unit string) string {
		show := f.Show[unit]
		user := show["User"]
		group := show["Group"]
		effectiveUser := "root(default)"
		if user != "" {
			effectiveUser = user
		}
		effectiveGroup := "root(default)"
		if group != "" {
			effectiveGroup = group
		}
		data, err := json.Marshal(map[string]any{
			"service":         service,
			"user":            user,
			"group":           group,
			"exec_start":      show["ExecStart"],
			"fragment_path":   show["FragmentPath"],
			"active":          show["ActiveState"] == "active",
			"enabled":         f.Enabled[unit],
			"sub_state":       show["SubState"],
			"effective_user":  effectiveUser,
			"effective_group": effectiveGroup,
		})
		if err != nil {
			t.Fatalf("marshal service meta %s: %v", unit, err)
		}
		return string(data)
	}
	egsMeta := serviceMetaJSON("egs", "egs.service")
	agsServiceMeta := serviceMetaJSON("ags", "ags.service")
	arsServiceMeta := serviceMetaJSON("ars", "ars.service")
	esServiceMeta := serviceMetaJSON("es", "es.service")
	ownershipItem := func(path, owner, mode string) map[string]any {
		return map[string]any{
			"path":           path,
			"expected_owner": owner,
			"expected_mode":  mode,
			"actual_owner":   owner,
			"actual_mode":    mode,
			"status":         "pass",
		}
	}
	ownershipItemsPass := []any{
		ownershipItem(f.EGSConfigPath, "root:egs", "0640"),
		ownershipItem(f.DedicatedTLSDir, "root:egs", "0710"),
		ownershipItem(certPath, "root:egs", "0640"),
		ownershipItem(keyPath, "root:egs", "0640"),
		ownershipItem(caPath, "root:egs", "0640"),
	}
	ownershipItemsFail := []any{
		ownershipItem(f.EGSConfigPath, "root:egs", "0640"),
		ownershipItem(f.DedicatedTLSDir, "root:egs", "0710"),
		ownershipItem(certPath, "root:egs", "0640"),
		ownershipItem(keyPath, "root:egs", "0640"),
		ownershipItem(caPath, "root:egs", "0640"),
	}
	failedConfig := ownershipItemsFail[0].(map[string]any)
	failedConfig["actual_owner"] = "root:other"
	failedConfig["status"] = "fail"
	ownershipPass, err := json.Marshal(map[string]any{"status": "pass", "items": ownershipItemsPass})
	if err != nil {
		t.Fatalf("marshal ownership pass: %v", err)
	}
	ownershipFail, err := json.Marshal(map[string]any{"status": "fail", "items": ownershipItemsFail})
	if err != nil {
		t.Fatalf("marshal ownership fail: %v", err)
	}
	overrides := strings.Join([]string{
		fmt.Sprintf(`remote_alpha_egs_hardening_json_field() {
  local content
  content="$(<"$1")"
  local key="${2##*.}"
  if [[ "$content" =~ \"$key\"[[:space:]]*:[[:space:]]*\"([^\"]*)\" ]]; then
    printf '%%s\n' "${BASH_REMATCH[1]}"
    return 0
  fi
  if [[ "$content" =~ \"$key\"[[:space:]]*:[[:space:]]*(true|false) ]]; then
    printf '%%s\n' "${BASH_REMATCH[1]}"
    return 0
  fi
  if [[ "$content" =~ \"$key\"[[:space:]]*:[[:space:]]*(-?[0-9]+) ]]; then
    printf '%%s\n' "${BASH_REMATCH[1]}"
    return 0
  fi
  return 1
}`),
		fmt.Sprintf("remote_alpha_egs_hardening_runtime_meta() {\n  printf '%%s\\n' %q\n}", string(runtimeMeta)),
		fmt.Sprintf("remote_alpha_egs_hardening_ags_runtime_meta() {\n  printf '%%s\\n' %q\n}", string(agsMeta)),
		fmt.Sprintf("remote_alpha_egs_hardening_es_runtime_meta() {\n  printf '%%s\\n' %q\n}", string(esMeta)),
		fmt.Sprintf("remote_alpha_egs_hardening_health_env_meta() {\n  printf '%%s\\n' %q\n}", string(healthEnvMeta)),
		fmt.Sprintf("remote_alpha_egs_hardening_service_account_meta() {\n  printf '%%s\\n' %q\n}", string(serviceAccountMeta)),
		fmt.Sprintf(`remote_alpha_egs_hardening_service_meta() {
  case "$1" in
    egs)
      printf '%%s\n' %q
      ;;
    ags)
      printf '%%s\n' %q
      ;;
    ars)
      printf '%%s\n' %q
      ;;
    es)
      printf '%%s\n' %q
      ;;
  esac
}`, egsMeta, agsServiceMeta, arsServiceMeta, esServiceMeta),
		"remote_alpha_egs_hardening_assert_runtime_shape() {\n  return 0\n}",
		"remote_alpha_egs_hardening_verify_runtime_paths() {\n  return 0\n}",
		"remote_alpha_egs_hardening_assert_unit_execstart() {\n  return 0\n}",
		"remote_alpha_egs_hardening_ensure_group() {\n  return 0\n}",
		"remote_alpha_egs_hardening_ensure_user() {\n  return 0\n}",
		"remote_alpha_egs_hardening_prepare_tls_material() {\n  return 0\n}",
		"remote_alpha_egs_hardening_rewrite_config() {\n  return 0\n}",
		fmt.Sprintf(`remote_alpha_egs_hardening_write_dropin() {
  mkdir -p "$REMOTE_ALPHA_SERVICE_DROPIN_DIR" || return 1
  dropin_user="$REMOTE_ALPHA_SERVICE_USER"
  dropin_group="$REMOTE_ALPHA_SERVICE_GROUP"
  printf '[Service]\nUser=%%s\nGroup=%%s\nUMask=0027\n' "$dropin_user" "$dropin_group" > "$REMOTE_ALPHA_SERVICE_DROPIN_PATH" || return 1
}`),
		"remote_alpha_prepare_output_dir() {\n  return 0\n}",
		`remote_alpha_egs_hardening_health_probe_meta() {
  local status=pass
  if [ "$1" = "${FAKE_FAIL_URL:-}" ]; then
    status=fail
  fi
  printf '{"status":"%s","url":"%s"}\n' "$status" "$1"
  return 0
}`,
		`remote_alpha_egs_hardening_publish_probe_meta() {
  local status=pass
  if [ "${FAKE_FAIL_PROBE:-}" = "ags_publish" ]; then
    status=fail
  fi
  printf '{"status":"%s"}\n' "$status"
  return 0
}`,
		`remote_alpha_egs_hardening_contract_probe_meta() {
  local status=pass
  if [ "${FAKE_FAIL_PROBE:-}" = "es_contract" ]; then
    status=fail
  fi
  printf '{"status":"%s"}\n' "$status"
  return 0
}`,
		fmt.Sprintf(`remote_alpha_egs_hardening_ownership_meta() {
  if [ "${FAKE_FAIL_OWNERSHIP:-}" = "1" ]; then
    printf '%%s\n' %s
  else
    printf '%%s\n' %s
  fi
  return 0
}`, AGSHardeningRulesShellQuote(string(ownershipFail)), AGSHardeningRulesShellQuote(string(ownershipPass))),
	}, "\n")
	envArgs := []string{
		"REMOTE_ALPHA_SUMMARY_PATH=" + f.SummaryPath,
		"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false",
		"TMPDIR=" + f.TmpScratchDir,
	}
	envArgs = append(envArgs, extraEnv...)
	env := envWithPath(f.FakeBin, envArgs...)
	body := overrides + "\n" + "umask 0077\n" + egsHardeningExpectedSliceShell(
		f.EGSBinaryPath,
		f.EGSConfigPath,
		f.HealthCheckEnvPath,
		f.UnitPath,
		f.DropInDir,
		f.DropInPath,
		f.SourceTLSDir,
		f.DedicatedTLSDir,
		f.AGSConfigPath,
		f.ESConfigPath,
	) + "remote_alpha_egs_hardening_main\n"
	return runEGSHardeningRulesHelper(t, env, body)
}

func TestRemoteAlphaEGSHardeningRulesMainReportsValidationFailures(t *testing.T) {
	t.Parallel()

	postureCases := []struct {
		name   string
		mutate func(t *testing.T, f *EGSHardeningRulesMainFixture)
		check  func(t *testing.T, summary map[string]any)
	}{
		{
			name: "egs effective user",
			mutate: func(t *testing.T, f *EGSHardeningRulesMainFixture) {
				t.Helper()
				f.Show["egs.service"]["User"] = "egs-wrong"
			},
		},
		{
			name: "egs effective group",
			mutate: func(t *testing.T, f *EGSHardeningRulesMainFixture) {
				t.Helper()
				f.Show["egs.service"]["Group"] = "egs-wrong"
			},
		},
		{
			name: "egs active false",
			mutate: func(t *testing.T, f *EGSHardeningRulesMainFixture) {
				t.Helper()
				f.Show["egs.service"]["ActiveState"] = "inactive"
			},
			check: func(t *testing.T, summary map[string]any) {
				t.Helper()
				requireEGSHardeningRulesEqual(t, "service active", jsonMap(t, summary["service"])["active"], false)
			},
		},
		{
			name: "egs enabled false",
			mutate: func(t *testing.T, f *EGSHardeningRulesMainFixture) {
				t.Helper()
				f.Enabled["egs.service"] = false
			},
			check: func(t *testing.T, summary map[string]any) {
				t.Helper()
				requireEGSHardeningRulesEqual(t, "service enabled", jsonMap(t, summary["service"])["enabled"], false)
			},
		},
		{
			name: "ags effective user",
			mutate: func(t *testing.T, f *EGSHardeningRulesMainFixture) {
				t.Helper()
				f.Show["ags.service"]["User"] = "ags-wrong"
			},
			check: func(t *testing.T, summary map[string]any) {
				t.Helper()
				validation := jsonMap(t, summary["validation"])
				requireEGSHardeningRulesEqual(t, "ags effective user",
					jsonMap(t, validation["ags_service_posture"])["effective_user"], "ags-wrong")
			},
		},
		{
			name: "ags effective group",
			mutate: func(t *testing.T, f *EGSHardeningRulesMainFixture) {
				t.Helper()
				f.Show["ags.service"]["Group"] = "ags-wrong"
			},
			check: func(t *testing.T, summary map[string]any) {
				t.Helper()
				validation := jsonMap(t, summary["validation"])
				requireEGSHardeningRulesEqual(t, "ags effective group",
					jsonMap(t, validation["ags_service_posture"])["effective_group"], "ags-wrong")
			},
		},
		{
			name: "ars effective user",
			mutate: func(t *testing.T, f *EGSHardeningRulesMainFixture) {
				t.Helper()
				f.Show["ars.service"]["User"] = "ars-wrong"
			},
			check: func(t *testing.T, summary map[string]any) {
				t.Helper()
				validation := jsonMap(t, summary["validation"])
				requireEGSHardeningRulesEqual(t, "ars effective user",
					jsonMap(t, validation["ars_service_posture"])["effective_user"], "ars-wrong")
			},
		},
		{
			name: "ars effective group",
			mutate: func(t *testing.T, f *EGSHardeningRulesMainFixture) {
				t.Helper()
				f.Show["ars.service"]["Group"] = "ars-wrong"
			},
			check: func(t *testing.T, summary map[string]any) {
				t.Helper()
				validation := jsonMap(t, summary["validation"])
				requireEGSHardeningRulesEqual(t, "ars effective group",
					jsonMap(t, validation["ars_service_posture"])["effective_group"], "ars-wrong")
			},
		},
		{
			name: "es effective user",
			mutate: func(t *testing.T, f *EGSHardeningRulesMainFixture) {
				t.Helper()
				f.Show["es.service"]["User"] = "es-wrong"
			},
			check: func(t *testing.T, summary map[string]any) {
				t.Helper()
				validation := jsonMap(t, summary["validation"])
				requireEGSHardeningRulesEqual(t, "es effective user",
					jsonMap(t, validation["es_service_posture"])["effective_user"], "es-wrong")
			},
		},
		{
			name: "es effective group",
			mutate: func(t *testing.T, f *EGSHardeningRulesMainFixture) {
				t.Helper()
				f.Show["es.service"]["Group"] = "es-wrong"
			},
			check: func(t *testing.T, summary map[string]any) {
				t.Helper()
				validation := jsonMap(t, summary["validation"])
				requireEGSHardeningRulesEqual(t, "es effective group",
					jsonMap(t, validation["es_service_posture"])["effective_group"], "es-wrong")
			},
		},
	}
	for _, tc := range postureCases {
		tc := tc
		t.Run("posture/"+tc.name, func(t *testing.T) {
			t.Parallel()

			fixture := newEGSHardeningRulesMainFixture(t)
			tc.mutate(t, fixture)
			fixture.installEGSHardeningRulesSystemctl(t)
			output, code := runEGSHardeningRulesMainWithValidationStubs(t, fixture)
			summary := requireEGSHardeningRulesSummaryFailure(t, fixture, output, code)
			if tc.check != nil {
				tc.check(t, summary)
			}
		})
	}

	probeCases := []struct {
		name   string
		mutate func(t *testing.T, f *EGSHardeningRulesMainFixture)
		extra  []string
		check  func(t *testing.T, summary map[string]any)
	}{
		{
			name:  "egs health not ready",
			extra: []string{"FAKE_FAIL_URL=https://127.0.0.1:8443/health"},
			check: func(t *testing.T, summary map[string]any) {
				t.Helper()
				validation := jsonMap(t, summary["validation"])
				requireEGSHardeningRulesEqual(t, "egs health status",
					jsonMap(t, validation["local_egs_health"])["status"], "fail")
			},
		},
		{
			name:  "ags health not ready",
			extra: []string{"FAKE_FAIL_URL=https://10.0.0.10:8444/health"},
			check: func(t *testing.T, summary map[string]any) {
				t.Helper()
				validation := jsonMap(t, summary["validation"])
				requireEGSHardeningRulesEqual(t, "ags health status",
					jsonMap(t, validation["local_ags_health"])["status"], "fail")
			},
		},
		{
			name:  "ags publish not published",
			extra: []string{"FAKE_FAIL_PROBE=ags_publish"},
			check: func(t *testing.T, summary map[string]any) {
				t.Helper()
				validation := jsonMap(t, summary["validation"])
				requireEGSHardeningRulesEqual(t, "ags publish status",
					jsonMap(t, validation["local_ags_publish_probe"])["status"], "fail")
			},
		},
		{
			name:  "es health not ready",
			extra: []string{"FAKE_FAIL_URL=https://10.0.0.10:8445/health"},
			check: func(t *testing.T, summary map[string]any) {
				t.Helper()
				validation := jsonMap(t, summary["validation"])
				requireEGSHardeningRulesEqual(t, "es health status",
					jsonMap(t, validation["local_es_health"])["status"], "fail")
			},
		},
		{
			name:  "es contract mismatch",
			extra: []string{"FAKE_FAIL_PROBE=es_contract"},
			check: func(t *testing.T, summary map[string]any) {
				t.Helper()
				validation := jsonMap(t, summary["validation"])
				requireEGSHardeningRulesEqual(t, "es contract status",
					jsonMap(t, validation["local_es_contract_probe"])["status"], "fail")
			},
		},
		{
			name:  "ownership mismatch",
			extra: []string{"FAKE_FAIL_OWNERSHIP=1"},
			check: func(t *testing.T, summary map[string]any) {
				t.Helper()
				validation := jsonMap(t, summary["validation"])
				requireEGSHardeningRulesEqual(t, "ownership status",
					jsonMap(t, validation["ownership"])["status"], "fail")
			},
		},
		{
			name: "ds in docker group",
			mutate: func(t *testing.T, f *EGSHardeningRulesMainFixture) {
				t.Helper()
				writeEGSHardeningRulesID(t, f.FakeBin, "ds docker")
			},
			check: func(t *testing.T, summary map[string]any) {
				t.Helper()
				security := jsonMap(t, summary["security"])
				requireEGSHardeningRulesEqual(t, "ds_not_in_docker_group", security["ds_not_in_docker_group"], "false")
			},
		},
		{
			name:  "passwordless sudo for ds",
			extra: []string{"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=true"},
			check: func(t *testing.T, summary map[string]any) {
				t.Helper()
				security := jsonMap(t, summary["security"])
				requireEGSHardeningRulesEqual(t, "passwordless_sudo_for_ds", security["passwordless_sudo_for_ds"], "true")
			},
		},
	}
	for _, tc := range probeCases {
		tc := tc
		t.Run("probe/"+tc.name, func(t *testing.T) {
			t.Parallel()

			fixture := newEGSHardeningRulesMainFixture(t)
			if tc.mutate != nil {
				tc.mutate(t, fixture)
			}
			output, code := runEGSHardeningRulesMainWithValidationStubs(t, fixture, tc.extra...)
			summary := requireEGSHardeningRulesSummaryFailure(t, fixture, output, code)
			tc.check(t, summary)
		})
	}
}

func TestRemoteAlphaEGSHardeningRulesMainRequiresCommands(t *testing.T) {
	t.Parallel()

	required := []string{"python3", "curl", "systemctl", "getent", "groupadd", "useradd", "chown", "chmod", "mkdir", "stat"}
	realPython, pythonErr := exec.LookPath("python3")
	realDirname, dirnameErr := exec.LookPath("dirname")
	realPrintenv, printenvErr := exec.LookPath("printenv")
	for _, target := range required {
		target := target
		t.Run(target, func(t *testing.T) {
			t.Parallel()

			if pythonErr != nil || dirnameErr != nil || printenvErr != nil {
				t.Fatalf("look up stand-ins: python=%v dirname=%v printenv=%v", pythonErr, dirnameErr, printenvErr)
			}
			tmpDir := t.TempDir()
			fakeBin := filepath.Join(tmpDir, "bin")
			if err := os.Mkdir(fakeBin, 0o755); err != nil {
				t.Fatalf("mkdir fake bin: %v", err)
			}
			writeExecutable(t, fakeBin, "id", "#!/bin/sh\nif [ \"$1\" = \"-u\" ]; then\n  echo 0\n  exit 0\nfi\nexit 1\n")
			writeExecutable(t, fakeBin, "dirname", fmt.Sprintf("#!/bin/sh\nexec %q \"$@\"\n", realDirname))
			writeExecutable(t, fakeBin, "printenv", fmt.Sprintf("#!/bin/sh\nexec %q \"$@\"\n", realPrintenv))
			for _, name := range required {
				if name == target {
					continue
				}
				if name == "python3" {
					writeExecutable(t, fakeBin, "python3", fmt.Sprintf("#!/bin/sh\nexec %q \"$@\"\n", realPython))
					continue
				}
				writeExecutable(t, fakeBin, name, "#!/bin/sh\nexit 0\n")
			}
			summaryPath := filepath.Join(tmpDir, "artifacts", "summary.json")
			env := []string{
				"PATH=" + fakeBin,
				"HOME=" + tmpDir,
				"LC_ALL=C",
				"REPO_ROOT=" + executionSubstrateRepoRoot,
				"TMPDIR=" + tmpDir,
				"REMOTE_ALPHA_SUMMARY_PATH=" + summaryPath,
				"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false",
			}
			body := "remote_alpha_prepare_output_dir() {\n  return 0\n}\n" + egsHardeningExpectedSliceShell(
				filepath.Join(tmpDir, "egs"),
				filepath.Join(tmpDir, "egs.json"),
				filepath.Join(tmpDir, "healthcheck.env"),
				filepath.Join(tmpDir, "egs.service"),
				filepath.Join(tmpDir, "egs.service.d"),
				filepath.Join(tmpDir, "egs.service.d", "10-account.conf"),
				filepath.Join(tmpDir, "tls"),
				filepath.Join(tmpDir, "egs-tls"),
				filepath.Join(tmpDir, "ags.json"),
				filepath.Join(tmpDir, "es.json"),
			) + "remote_alpha_egs_hardening_main\n"
			output, code := runEGSHardeningRulesHelper(t, env, body)
			if code == 0 {
				t.Fatalf("missing %s was accepted:\n%s", target, output)
			}
			requireEGSHardeningRulesEqual(t, "missing command refusal", strings.TrimSpace(output), target+" is required")
		})
	}
}

func TestRemoteAlphaEGSHardeningRulesPasswordlessSudoProbe(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.Mkdir(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	writeExecutable(t, fakeBin, "id", `#!/bin/sh
if [ "$1" = "-u" ] && [ $# -eq 1 ]; then
  if [ -n "${FAKE_ID_NONROOT:-}" ]; then
    echo 1000
  else
    echo 0
  fi
  exit 0
fi
exit 1
`)
	sudoLog := filepath.Join(tmpDir, "sudo.log")
	writeExecutable(t, fakeBin, "sudo", fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$*" >> %q
exit "${FAKE_SUDO_EXIT:-0}"
`, sudoLog))
	cases := []struct {
		name        string
		env         []string
		wantOutput  string
		wantSudoLog string
	}{
		{
			name:        "root successful probe",
			env:         []string{"FAKE_SUDO_EXIT=0", "REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS="},
			wantOutput:  "true",
			wantSudoLog: "-u ds -H sh -lc sudo -n true >/dev/null 2>&1\n",
		},
		{
			name:        "root failing probe",
			env:         []string{"FAKE_SUDO_EXIT=1", "REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS="},
			wantOutput:  "false",
			wantSudoLog: "-u ds -H sh -lc sudo -n true >/dev/null 2>&1\n",
		},
		{
			name:        "nonroot unknown without sudo call",
			env:         []string{"FAKE_ID_NONROOT=1", "REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS="},
			wantOutput:  "unknown",
			wantSudoLog: "",
		},
		{
			name:        "override wins",
			env:         []string{"FAKE_ID_NONROOT=1", "REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=override-value"},
			wantOutput:  "override-value",
			wantSudoLog: "",
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			if err := os.Remove(sudoLog); err != nil && !os.IsNotExist(err) {
				t.Fatalf("clear sudo log: %v", err)
			}
			env := envWithPath(fakeBin, tc.env...)
			output, code := runEGSHardeningRulesHelper(t, env, "remote_alpha_egs_hardening_passwordless_sudo_for_ds")
			if code != 0 || output != tc.wantOutput {
				t.Fatalf("exit %d, output %q; want exit 0, output %q", code, output, tc.wantOutput)
			}
			requireEGSHardeningRulesEqual(t, "sudo log", readEGSHardeningRulesLog(t, sudoLog), tc.wantSudoLog)
		})
	}

	t.Run("root without sudo reports unknown", func(t *testing.T) {
		rawBin := filepath.Join(tmpDir, "no-sudo-bin")
		if err := os.Mkdir(rawBin, 0o755); err != nil {
			t.Fatalf("mkdir no sudo bin: %v", err)
		}
		writeExecutable(t, rawBin, "id", "#!/bin/sh\nif [ \"$1\" = \"-u\" ]; then\n  echo 0\n  exit 0\nfi\nexit 1\n")
		env := []string{
			"PATH=" + rawBin,
			"HOME=" + tmpDir,
			"LC_ALL=C",
			"REPO_ROOT=" + executionSubstrateRepoRoot,
			"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=",
		}
		output, code := runEGSHardeningRulesHelper(t, env, "remote_alpha_egs_hardening_passwordless_sudo_for_ds")
		if code != 0 || output != "unknown" {
			t.Fatalf("exit %d, output %q; want exit 0, output %q", code, output, "unknown")
		}
	})
}

func TestRemoteAlphaEGSHardeningRulesDSNotInDockerGroup(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		groups   string
		exitCode int
		want     string
	}{
		{"not in docker group", "ds adm wheel", 0, "true"},
		{"in docker group", "ds docker", 0, "false"},
		{"docker prefix is not docker", "ds dockerx", 0, "true"},
		{"id failure is unknown", "", 1, "unknown"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tmpDir := t.TempDir()
			fakeBin := filepath.Join(tmpDir, "bin")
			if err := os.Mkdir(fakeBin, 0o755); err != nil {
				t.Fatalf("mkdir fake bin: %v", err)
			}
			logPath := filepath.Join(tmpDir, "id.log")
			writeExecutable(t, fakeBin, "id", fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$*" >> %q
if [ %d -ne 0 ]; then
  exit %d
fi
printf '%%s\n' %q
`, logPath, tc.exitCode, tc.exitCode, tc.groups))
			env := envWithPath(fakeBin)
			output, code := runEGSHardeningRulesHelper(t, env, "remote_alpha_egs_hardening_ds_not_in_docker_group")
			if code != 0 || output != tc.want {
				t.Fatalf("exit %d, output %q; want exit 0, output %q", code, output, tc.want)
			}
			requireEGSHardeningRulesEqual(t, "id log", readEGSHardeningRulesLog(t, logPath), "-nG ds\n")
		})
	}
}

func TestRemoteAlphaEGSHardeningRulesServiceAccountMetaRefusals(t *testing.T) {
	t.Parallel()

	writeFixture := func(t *testing.T) (string, []string) {
		t.Helper()
		tmpDir := t.TempDir()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		writeExecutable(t, fakeBin, "id", `#!/bin/sh
if [ "$1" = "-u" ] && [ "$2" = "egs" ]; then
  echo 993
  exit 0
fi
if [ "$1" = "-gn" ] && [ "$2" = "egs" ]; then
  echo "${FAKE_ACCOUNT_PRIMARY_GROUP:-egs}"
  exit 0
fi
if [ "$1" = "-nG" ] && [ "$2" = "egs" ]; then
  printf '%s\n' "${FAKE_ACCOUNT_GROUPS:-egs}"
  exit 0
fi
exit 1
`)
		writeExecutable(t, fakeBin, "getent", `#!/bin/sh
if [ "$1" = "group" ] && [ "$2" = "egs" ]; then
  printf '%s\n' "${FAKE_ACCOUNT_GROUP_ENTRY}"
  exit 0
fi
if [ "$1" = "passwd" ] && [ $# -eq 1 ]; then
  printf '%s\n' "${FAKE_ACCOUNT_PASSWD}"
  exit 0
fi
exit 2
`)
		return fakeBin, []string{"REMOTE_ALPHA_SERVICE_USER=egs", "REMOTE_ALPHA_SERVICE_GROUP=egs"}
	}
	validPasswd := "egs:x:993:993::/nonexistent:/usr/sbin/nologin\nalice:x:1000:1000::/home/alice:/bin/zsh"
	cases := []struct {
		name       string
		groups     string
		groupEntry string
		passwd     string
		wantStatus string
		wantError  string
		wantUnexp  []string
	}{
		{
			name:       "valid narrow account",
			groups:     "egs",
			groupEntry: "egs:x:993:",
			passwd:     validPasswd,
			wantStatus: "pass",
			wantUnexp:  []string{},
		},
		{
			name:       "malformed group entry refused",
			groups:     "egs",
			groupEntry: "egs:x:993",
			passwd:     validPasswd,
			wantStatus: "fail",
			wantError:  "non-empty",
			wantUnexp:  []string{},
		},
		{
			name:       "group entry members split and reported",
			groups:     "egs",
			groupEntry: "egs:x:993:egs,intruder",
			passwd:     "egs:x:993:993::/nonexistent:/usr/sbin/nologin",
			wantStatus: "fail",
			wantUnexp:  []string{"intruder"},
		},
		{
			name:       "malformed passwd line skipped",
			groups:     "egs",
			groupEntry: "egs:x:993:",
			passwd:     "broken\negs:x:993:993::/nonexistent:/usr/sbin/nologin",
			wantStatus: "pass",
			wantUnexp:  []string{},
		},
		{
			name:       "missing group membership proof refused",
			groups:     "egs",
			groupEntry: "egs:x:993:",
			passwd:     "alice:x:1000:1000::/home/alice:/bin/zsh",
			wantStatus: "fail",
			wantError:  "failed to prove",
			wantUnexp:  []string{},
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fakeBin, baseEnv := writeFixture(t)
			env := envWithPath(fakeBin,
				append(baseEnv,
					"FAKE_ACCOUNT_GROUPS="+tc.groups,
					"FAKE_ACCOUNT_GROUP_ENTRY="+tc.groupEntry,
					"FAKE_ACCOUNT_PASSWD="+tc.passwd,
				)...,
			)
			output, code := runEGSHardeningRulesHelper(t, env, "remote_alpha_egs_hardening_service_account_meta")
			if code != 0 {
				t.Fatalf("exit %d:\n%s", code, output)
			}
			payload := parseEGSHardeningRulesJSON(t, output)
			requireEGSHardeningRulesEqual(t, "status", payload["status"], tc.wantStatus)
			if tc.wantStatus == "pass" {
				requireEGSHardeningRulesEqual(t, "narrow_dedicated_account", payload["narrow_dedicated_account"], true)
				requireEGSHardeningRulesEqual(t, "error", payload["error"], "")
			} else {
				requireEGSHardeningRulesEqual(t, "narrow_dedicated_account", payload["narrow_dedicated_account"], false)
				value, _ := payload["error"].(string)
				if tc.wantError == "non-empty" {
					if value == "" {
						t.Fatalf("error is empty: %v", payload)
					}
				} else {
					requireEGSHardeningRulesContains(t, "error", value, tc.wantError)
				}
			}
			unexpected := jsonStringSlice(t, payload["unexpected_group_members"])
			requireEGSHardeningRulesEqual(t, "unexpected_group_members", unexpected, tc.wantUnexp)
		})
	}
}

func writeHardeningRulesFileWithGroup(t *testing.T, path, content string, mode os.FileMode, gid int) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chown(path, -1, gid); err != nil {
		t.Fatalf("chown group %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func snapshotEGSHardeningRulesFileStates(t *testing.T, paths ...string) map[string]rootPathState {
	t.Helper()
	states := make(map[string]rootPathState, len(paths))
	for _, path := range paths {
		states[path] = rootPathStat(t, path)
	}
	return states
}

func writeHardeningRulesWriteFailPython(t *testing.T, dir, target string, gid int) {
	t.Helper()
	realPython, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("find python3: %v", err)
	}
	standin := filepath.Join(t.TempDir(), "fail-replace.py")
	source := `import errno
import os
import sys

program = sys.stdin.read()
target, gid = sys.argv[1:3]
sys.argv = ["-", target, gid]


def replace(*args, **kwargs):
    raise OSError(errno.EIO, "simulated write failure")


os.replace = replace
exec(compile(program, "<program>", "exec"), {"__name__": "__main__"})
`
	if err := os.WriteFile(standin, []byte(source), 0o600); err != nil {
		t.Fatalf("write python stand-in: %v", err)
	}
	wrapper := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "-I" ] && [ "$2" = "-" ] && [ "$#" -eq 4 ] && [ "$3" = %q ] && [ "$4" = "%d" ]; then
  exec %q -I %q "$3" "$4"
fi
exec %q "$@"
`, target, gid, realPython, standin, realPython)
	writeExecutable(t, dir, "python3", wrapper)
}

func TestRemoteAlphaEGSHardeningRulesUnknownGroupStopsAndKeepsOldFiles(t *testing.T) {
	t.Parallel()
	for _, step := range []string{"prepare tls", "rewrite config"} {
		step := step
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			fakeBin := filepath.Join(tmpDir, "bin")
			if err := os.Mkdir(fakeBin, 0o755); err != nil {
				t.Fatalf("mkdir fake bin: %v", err)
			}
			writeExecutable(t, fakeBin, "getent", "#!/bin/sh\nexit 2\n")
			writeExecutable(t, fakeBin, "chown", "#!/bin/sh\nexit 0\n")
			writeExecutable(t, fakeBin, "chmod", "#!/bin/sh\nexit 0\n")
			tlsDir := filepath.Join(tmpDir, "egs-tls")
			if err := os.Mkdir(tlsDir, 0o710); err != nil {
				t.Fatalf("mkdir tls dir: %v", err)
			}
			configPath := filepath.Join(tmpDir, "egs.json")
			certPath := filepath.Join(tlsDir, "egs-server-cert.pem")
			keyPath := filepath.Join(tlsDir, "egs-server-key.pem")
			caPath := filepath.Join(tlsDir, "runtime-ca.pem")
			writeJSONFile(t, configPath, map[string]any{
				"custom_keep": "old-keep",
				"tls": map[string]any{
					"cert_file":      certPath,
					"key_file":       keyPath,
					"client_ca_file": caPath,
				},
			})
			writeHardeningRulesFileWithGroup(t, certPath, "OLD-CERT\n", 0o640, os.Getgid())
			writeHardeningRulesFileWithGroup(t, keyPath, "OLD-KEY\n", 0o640, os.Getgid())
			writeHardeningRulesFileWithGroup(t, caPath, "OLD-CA\n", 0o640, os.Getgid())
			sourceDir := filepath.Join(tmpDir, "source")
			if err := os.Mkdir(sourceDir, 0o755); err != nil {
				t.Fatalf("mkdir source dir: %v", err)
			}
			certSource := filepath.Join(sourceDir, "egs-server-cert.pem")
			keySource := filepath.Join(sourceDir, "egs-server-key.pem")
			caSource := filepath.Join(sourceDir, "runtime-ca.pem")
			writeHardeningRulesFileWithGroup(t, certSource, "NEW-CERT\n", 0o600, os.Getgid())
			writeHardeningRulesFileWithGroup(t, keySource, "NEW-KEY\n", 0o600, os.Getgid())
			writeHardeningRulesFileWithGroup(t, caSource, "NEW-CA\n", 0o600, os.Getgid())
			metaPath := filepath.Join(tmpDir, "runtime.json")
			writeJSONFile(t, metaPath, map[string]any{
				"tls": map[string]any{
					"cert_file":      certSource,
					"key_file":       keySource,
					"client_ca_file": caSource,
				},
			})
			paths := []string{configPath, certPath, keyPath, caPath}
			before := snapshotEGSHardeningRulesFileStates(t, paths...)
			env := envWithPath(fakeBin,
				"REMOTE_ALPHA_SERVICE_GROUP=egs",
				"REMOTE_ALPHA_TLS_DIR="+tlsDir,
				"REMOTE_ALPHA_TLS_CERT_PATH="+certPath,
				"REMOTE_ALPHA_TLS_KEY_PATH="+keyPath,
				"REMOTE_ALPHA_TLS_CLIENT_CA_PATH="+caPath,
				"REMOTE_ALPHA_CONFIG_PATH="+configPath,
				"TMPDIR="+tmpDir,
			)
			var body string
			var target string
			if step == "prepare tls" {
				target = certPath
				body = fmt.Sprintf("umask 0077\nremote_alpha_egs_hardening_prepare_tls_material %q", metaPath)
			} else {
				target = configPath
				body = "umask 0077\nremote_alpha_egs_hardening_rewrite_config"
			}
			output, code := runEGSHardeningRulesHelper(t, env, body)
			if code != 1 {
				t.Fatalf("exit %d, want 1:\n%s", code, output)
			}
			phrase := "remote alpha service file: the group for " + target +
				" does not exist or has no numeric ID; the file was not changed"
			if got := strings.Count(output, phrase); got != 1 {
				t.Fatalf("refusal %q found %d times, want once:\n%s", phrase, got, output)
			}
			if strings.Contains(output, "Traceback") {
				t.Fatalf("refusal printed a Python traceback:\n%s", output)
			}
			if after := snapshotEGSHardeningRulesFileStates(t, paths...); !reflect.DeepEqual(after, before) {
				t.Fatalf("old files changed:\nbefore: %#v\nafter: %#v", before, after)
			}
			for _, dir := range []string{tmpDir, tlsDir} {
				left, err := filepath.Glob(filepath.Join(dir, ".*.tmp"))
				if err != nil {
					t.Fatalf("glob %s: %v", dir, err)
				}
				requireEGSHardeningRulesEqual(t, "temp files left in "+dir, len(left), 0)
			}
		})
	}
}

func TestRemoteAlphaEGSHardeningRulesMainStopsWhenFileWriteFails(t *testing.T) {
	t.Parallel()
	rows := []struct {
		name      string
		target    func(certPath, keyPath, caPath, configPath string) string
		rewritten func(certPath, keyPath, caPath string) []string
	}{
		{"tls cert", func(certPath, _, _, _ string) string { return certPath },
			func(string, string, string) []string { return nil }},
		{"tls key", func(_, keyPath, _, _ string) string { return keyPath },
			func(certPath, _, _ string) []string { return []string{certPath} }},
		{"tls ca", func(_, _, caPath, _ string) string { return caPath },
			func(certPath, keyPath, _ string) []string { return []string{certPath, keyPath} }},
		{"config", func(_, _, _, configPath string) string { return configPath },
			func(certPath, keyPath, caPath string) []string { return []string{certPath, keyPath, caPath} }},
	}
	for _, row := range rows {
		row := row
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			fixture := newEGSHardeningRulesMainFixture(t)
			certPath := filepath.Join(fixture.DedicatedTLSDir, "egs-server-cert.pem")
			keyPath := filepath.Join(fixture.DedicatedTLSDir, "egs-server-key.pem")
			caPath := filepath.Join(fixture.DedicatedTLSDir, "runtime-ca.pem")
			writeHardeningRulesFileWithGroup(t, certPath, "OLD-CERT\n", 0o640, os.Getgid())
			writeHardeningRulesFileWithGroup(t, keyPath, "OLD-KEY\n", 0o640, os.Getgid())
			writeHardeningRulesFileWithGroup(t, caPath, "OLD-CA\n", 0o640, os.Getgid())
			target := row.target(certPath, keyPath, caPath, fixture.EGSConfigPath)
			writeHardeningRulesWriteFailPython(t, fixture.FakeBin, target, os.Getgid())
			paths := []string{fixture.EGSConfigPath, certPath, keyPath, caPath}
			want := snapshotEGSHardeningRulesFileStates(t, paths...)
			newBodies := map[string]string{
				certPath: "CERT-PEM-BODY\n",
				keyPath:  "KEY-PEM-BODY-SECRET\n",
				caPath:   "CA-PEM-BODY\n",
			}
			for _, path := range row.rewritten(certPath, keyPath, caPath) {
				state := want[path]
				state.bytes = newBodies[path]
				want[path] = state
			}
			output, code := runEGSHardeningRulesMain(t, fixture)
			if code != 1 {
				t.Fatalf("main exited %d, want 1:\n%s", code, output)
			}
			phrase := "remote alpha service file: cannot write " + target + ":"
			if got := strings.Count(output, phrase); got != 1 {
				t.Fatalf("refusal %q found %d times, want once:\n%s", phrase, got, output)
			}
			if got := strings.Count(output, "the file was not changed"); got != 1 {
				t.Fatalf("file-not-changed refusal found %d times, want once:\n%s", got, output)
			}
			if lines := strings.Split(strings.TrimSpace(output), "\n"); len(lines) != 1 {
				t.Fatalf("main output has %d lines, want only the write refusal:\n%s", len(lines), output)
			}
			if strings.Contains(output, "Traceback") {
				t.Fatalf("refusal printed a Python traceback:\n%s", output)
			}
			if after := snapshotEGSHardeningRulesFileStates(t, paths...); !reflect.DeepEqual(after, want) {
				t.Fatalf("files after failed write:\nwant: %#v\ngot:  %#v", want, after)
			}
			if _, err := os.Stat(fixture.DropInPath); err == nil {
				t.Fatalf("drop-in was written after the failed file write")
			} else if !os.IsNotExist(err) {
				t.Fatalf("stat drop-in: %v", err)
			}
			if _, err := os.Stat(fixture.SummaryPath); err == nil {
				t.Fatalf("summary was written after the failed file write")
			} else if !os.IsNotExist(err) {
				t.Fatalf("stat summary: %v", err)
			}
			systemctlLog := readEGSHardeningRulesLog(t, fixture.SystemctlLog)
			for _, forbidden := range []string{"daemon-reload", "enable ", "restart "} {
				requireEGSHardeningRulesEqual(t, "systemctl log mentions "+forbidden,
					strings.Contains(systemctlLog, forbidden), false)
			}
			scratch, err := os.ReadDir(fixture.TmpScratchDir)
			if err != nil {
				t.Fatalf("read tmp scratch: %v", err)
			}
			requireEGSHardeningRulesEqual(t, "scratch entries", len(scratch), 0)
			for _, dir := range []string{fixture.TmpDir, fixture.DedicatedTLSDir} {
				left, err := filepath.Glob(filepath.Join(dir, ".*.tmp"))
				if err != nil {
					t.Fatalf("glob %s: %v", dir, err)
				}
				requireEGSHardeningRulesEqual(t, "temp files left in "+dir, len(left), 0)
			}
		})
	}
}

func TestRemoteAlphaEGSHardeningRulesLockRefusalChangesNothing(t *testing.T) {
	t.Parallel()
	fixture := newEGSHardeningRulesMainFixture(t)
	beforeConfig, err := os.ReadFile(fixture.EGSConfigPath)
	if err != nil {
		t.Fatalf("read config before run: %v", err)
	}
	lock := serviceConfigLockPath(fixture.EGSConfigPath)
	holdServiceConfigLock(t, lock, syscall.LOCK_EX)
	output, code := runEGSHardeningRulesMain(t, fixture)
	if code != 1 {
		t.Fatalf("main exited %d, want 1:\n%s", code, output)
	}
	requireEGSHardeningRulesEqual(t, "lock refusal", output, serviceConfigLockBusy(lock))
	requireEGSHardeningRulesNoHostChange(t, fixture, beforeConfig)
	summaryDir := filepath.Dir(fixture.SummaryPath)
	if _, err := os.Stat(summaryDir); err == nil {
		t.Fatalf("summary folder %s was created while the lock was held", summaryDir)
	} else if !os.IsNotExist(err) {
		t.Fatalf("stat summary folder: %v", err)
	}
}

func TestRemoteAlphaEGSHardeningRulesSliceOverrideRefusalStopsBeforeHostChanges(t *testing.T) {
	t.Parallel()
	rows := []struct {
		name     string
		env      string
		wantUse  string
		gotValue bool
		value    string
	}{
		{"service user", "REMOTE_ALPHA_SERVICE_USER", "egs", false, "root"},
		{"service group", "REMOTE_ALPHA_SERVICE_GROUP", "egs", false, "root"},
		{
			"binary path",
			"REMOTE_ALPHA_BINARY_PATH",
			"",
			true,
			"",
		},
		{"config path", "REMOTE_ALPHA_CONFIG_PATH", "", true, ""},
	}
	for _, row := range rows {
		row := row
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			fixture := newEGSHardeningRulesMainFixture(t)
			value := row.value
			if row.gotValue {
				value = filepath.Join(fixture.TmpDir, "other")
			}
			wantUse := row.wantUse
			if wantUse == "" {
				if row.env == "REMOTE_ALPHA_BINARY_PATH" {
					wantUse = fixture.EGSBinaryPath
				} else {
					wantUse = fixture.EGSConfigPath
				}
			}
			beforeConfig := mustRead(t, fixture.EGSConfigPath)
			env := envWithPath(fixture.FakeBin,
				"REMOTE_ALPHA_SUMMARY_PATH="+fixture.SummaryPath,
				"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false",
				"TMPDIR="+fixture.TmpScratchDir,
				row.env+"="+value,
			)
			body := "exec 2>&1\numask 0077\n" + egsHardeningExpectedSliceShell(
				fixture.EGSBinaryPath,
				fixture.EGSConfigPath,
				fixture.HealthCheckEnvPath,
				fixture.UnitPath,
				fixture.DropInDir,
				fixture.DropInPath,
				fixture.SourceTLSDir,
				fixture.DedicatedTLSDir,
				fixture.AGSConfigPath,
				fixture.ESConfigPath,
			) + "code=0\nremote_alpha_egs_hardening_main || code=$?\nprintf 'EXIT=%s\\n' \"${code}\"\n"
			output, code := runEGSHardeningRulesHelper(t, env, body)
			if code != 0 {
				t.Fatalf("shell exited %d, want 0:\n%s", code, output)
			}
			want := fmt.Sprintf(
				"remote alpha EGS hardening does not accept %s: it always uses %s (got %s)\nEXIT=1\n",
				row.env, wantUse, value)
			requireEGSHardeningRulesEqual(t, "refusal output", output, want)
			requireEGSHardeningRulesNoHostChange(t, fixture, []byte(beforeConfig))
			summaryDir := filepath.Dir(fixture.SummaryPath)
			if _, err := os.Stat(summaryDir); err == nil {
				t.Fatalf("summary folder %s was made during refusal:\n%s", summaryDir, output)
			} else if !os.IsNotExist(err) {
				t.Fatalf("stat summary folder: %v", err)
			}
			lock := serviceConfigLockPath(fixture.EGSConfigPath)
			if _, err := os.Lstat(lock); err == nil {
				t.Fatalf("lock file %s was made during refusal:\n%s", lock, output)
			} else if !os.IsNotExist(err) {
				t.Fatalf("lstat lock file: %v", err)
			}
		})
	}
}

func TestRemoteAlphaEGSHardeningRulesMainStopsWhenDropinCannotBeWritten(t *testing.T) {
	t.Parallel()
	fixture := newEGSHardeningRulesMainFixture(t)
	if err := os.RemoveAll(fixture.DropInDir); err != nil {
		t.Fatalf("remove dropin dir: %v", err)
	}
	if err := os.WriteFile(fixture.DropInDir, []byte("not a directory\n"), 0o600); err != nil {
		t.Fatalf("write file at dropin dir: %v", err)
	}
	output, code := runEGSHardeningRulesMain(t, fixture)
	if code == 0 {
		t.Fatalf("main succeeded although the drop-in cannot be written:\n%s", output)
	}
	if !strings.Contains(output, fixture.DropInDir) {
		t.Fatalf("drop-in refusal output %q does not name %s", output, fixture.DropInDir)
	}
	if got := mustRead(t, fixture.DropInDir); got != "not a directory\n" {
		t.Fatalf("file at dropin dir changed to %q", got)
	}
	if _, err := os.Stat(fixture.DropInPath); err == nil {
		t.Fatalf("drop-in was written although its folder is a file")
	} else if !os.IsNotExist(err) && !errors.Is(err, syscall.ENOTDIR) {
		t.Fatalf("stat dropin: %v", err)
	}
	if _, err := os.Stat(fixture.SummaryPath); err == nil {
		t.Fatalf("summary was written after the drop-in write failure")
	} else if !os.IsNotExist(err) {
		t.Fatalf("stat summary: %v", err)
	}
	systemctlLog := readEGSHardeningRulesLog(t, fixture.SystemctlLog)
	for _, forbidden := range []string{"daemon-reload", "enable ", "restart "} {
		requireEGSHardeningRulesEqual(t, "systemctl log mentions "+forbidden,
			strings.Contains(systemctlLog, forbidden), false)
	}
	scratch, err := os.ReadDir(fixture.TmpScratchDir)
	if err != nil {
		t.Fatalf("read tmp scratch: %v", err)
	}
	requireEGSHardeningRulesEqual(t, "scratch entries", len(scratch), 0)
}

func TestRemoteAlphaEGSHardeningRulesAccountSecondLookFailures(t *testing.T) {
	t.Parallel()
	requireStopped := func(t *testing.T, f *EGSHardeningRulesMainFixture, beforeConfig string) {
		t.Helper()
		if got := mustRead(t, f.EGSConfigPath); got != beforeConfig {
			t.Fatalf("config changed:\n%s", got)
		}
		entries, err := os.ReadDir(f.DedicatedTLSDir)
		if err != nil {
			t.Fatalf("read dedicated tls dir: %v", err)
		}
		requireEGSHardeningRulesEqual(t, "dedicated tls entries", len(entries), 0)
		if _, err := os.Stat(f.DropInPath); err == nil {
			t.Fatalf("drop-in was written during refusal")
		} else if !os.IsNotExist(err) {
			t.Fatalf("stat drop-in: %v", err)
		}
		if _, err := os.Stat(f.SummaryPath); err == nil {
			t.Fatalf("summary was written during refusal")
		} else if !os.IsNotExist(err) {
			t.Fatalf("stat summary: %v", err)
		}
		systemctlLog := readEGSHardeningRulesLog(t, f.SystemctlLog)
		for _, forbidden := range []string{"daemon-reload", "enable ", "restart "} {
			requireEGSHardeningRulesEqual(t, "systemctl log mentions "+forbidden,
				strings.Contains(systemctlLog, forbidden), false)
		}
		scratch, err := os.ReadDir(f.TmpScratchDir)
		if err != nil {
			t.Fatalf("read tmp scratch: %v", err)
		}
		requireEGSHardeningRulesEqual(t, "scratch entries", len(scratch), 0)
	}

	t.Run("group creation fails and the second look has group without user", func(t *testing.T) {
		t.Parallel()
		fixture := newEGSHardeningRulesMainFixture(t)
		getentSeen := filepath.Join(fixture.TmpDir, "getent-group-seen")
		getentScript := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "group" ] && [ "$2" = "egs" ]; then
  if [ -f %q ]; then
    printf 'egs:x:%%d:\n' %d
    exit 0
  fi
  : > %q
  exit 2
fi
if [ "$1" = "passwd" ] && [ $# -eq 1 ]; then
  printf '%%s\n' 'egs:x:993:%d::/nonexistent:/usr/sbin/nologin'
  exit 0
fi
exit 2
`, getentSeen, os.Getgid(), getentSeen, os.Getgid())
		writeExecutable(t, fixture.FakeBin, "getent", getentScript)
		writeExecutable(t, fixture.FakeBin, "groupadd", "#!/bin/sh\nprintf 'GROUPADD-FAILED\\n' >&2\nexit 1\n")
		writeExecutable(t, fixture.FakeBin, "id", `#!/bin/sh
if [ "$1" = "-u" ] && [ $# -eq 1 ]; then
  echo 0
  exit 0
fi
if [ "$1" = "-u" ] && [ "$2" = "egs" ]; then
  exit 1
fi
if [ "$1" = "-gn" ] && [ "$2" = "egs" ]; then
  echo egs
  exit 0
fi
if [ "$1" = "-nG" ] && [ "$2" = "egs" ]; then
  echo egs
  exit 0
fi
if [ "$1" = "-nG" ] && [ "$2" = "ds" ]; then
  echo "ds adm wheel"
  exit 0
fi
exec /usr/bin/id "$@"
`)
		writeExecutable(t, fixture.FakeBin, "useradd", fmt.Sprintf(
			"#!/bin/sh\nprintf '%%s\\n' \"$*\" >> %q\nexit 0\n", fixture.UserAddLog))
		beforeConfig := mustRead(t, fixture.EGSConfigPath)
		output, code := runEGSHardeningRulesMain(t, fixture)
		if code != 1 {
			t.Fatalf("main exited %d, want 1:\n%s", code, output)
		}
		requireEGSHardeningRulesEqual(t, "refusal output", output, "GROUPADD-FAILED\n")
		requireEGSHardeningRulesEqual(t, "useradd calls", readEGSHardeningRulesLog(t, fixture.UserAddLog), "")
		requireStopped(t, fixture, beforeConfig)
	})

	t.Run("user creation fails and the second look has user without group", func(t *testing.T) {
		t.Parallel()
		fixture := newEGSHardeningRulesMainFixture(t)
		groupSeen := filepath.Join(fixture.TmpDir, "getent-group-seen")
		getentScript := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "group" ] && [ "$2" = "egs" ]; then
  if [ -f %q ]; then
    exit 2
  fi
  : > %q
  printf 'egs:x:%%d:\n' %d
  exit 0
fi
if [ "$1" = "passwd" ] && [ $# -eq 1 ]; then
  printf '%%s\n' 'egs:x:993:%d::/nonexistent:/usr/sbin/nologin'
  exit 0
fi
exit 2
`, groupSeen, groupSeen, os.Getgid(), os.Getgid())
		writeExecutable(t, fixture.FakeBin, "getent", getentScript)
		idSeen := filepath.Join(fixture.TmpDir, "id-seen")
		writeExecutable(t, fixture.FakeBin, "id", fmt.Sprintf(`#!/bin/sh
if [ "$1" = "-u" ] && [ $# -eq 1 ]; then
  echo 0
  exit 0
fi
if [ "$1" = "-u" ] && [ "$2" = "egs" ]; then
  if [ -f %q ]; then
    echo 993
    exit 0
  fi
  : > %q
  exit 1
fi
if [ "$1" = "-gn" ] && [ "$2" = "egs" ]; then
  echo egs
  exit 0
fi
if [ "$1" = "-nG" ] && [ "$2" = "egs" ]; then
  echo egs
  exit 0
fi
if [ "$1" = "-nG" ] && [ "$2" = "ds" ]; then
  echo "ds adm wheel"
  exit 0
fi
exec /usr/bin/id "$@"
`, idSeen, idSeen))
		writeExecutable(t, fixture.FakeBin, "useradd", fmt.Sprintf(
			"#!/bin/sh\nprintf '%%s\\n' \"$*\" >> %q\nprintf 'USERADD-FAILED\\n' >&2\nexit 1\n",
			fixture.UserAddLog))
		beforeConfig := mustRead(t, fixture.EGSConfigPath)
		output, code := runEGSHardeningRulesMain(t, fixture)
		if code != 1 {
			t.Fatalf("main exited %d, want 1:\n%s", code, output)
		}
		requireEGSHardeningRulesEqual(t, "refusal output", output, "USERADD-FAILED\n")
		requireStopped(t, fixture, beforeConfig)
	})
}
