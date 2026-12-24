package scripts_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const ESConfigTLSPrepRulesValidContractJSON = `{"schema_version":"execution-substrate.producer-contract/v1",` +
	`"service":"execution","governed_execution":` +
	`{"contract":"governed-execution-producer/v1","enabled":true}}`

const ESConfigTLSPrepRulesWrongServiceContractJSON = `{"schema_version":"execution-substrate.producer-contract/v1",` +
	`"service":"other","governed_execution":` +
	`{"contract":"governed-execution-producer/v1","enabled":true}}`

// ESConfigTLSPrepRulesEnv returns a clean environment for the ES config/TLS
// preparation helper tests: REMOTE_ALPHA_* variables inherited from the
// caller do not decide the slice's fixed inputs, and PATH starts with fakeBin.
func ESConfigTLSPrepRulesEnv(t *testing.T, fakeBin string, extra ...string) []string {
	t.Helper()
	values := map[string]string{}
	for _, entry := range os.Environ() {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if strings.HasPrefix(key, "REMOTE_ALPHA_") || key == "SUDO_UID" {
			continue
		}
		values[key] = value
	}
	values["PATH"] = fakeBin + string(os.PathListSeparator) + values["PATH"]
	values["REPO_ROOT"] = executionSubstrateRepoRoot
	for _, entry := range extra {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			t.Fatalf("environment entry %q has no =", entry)
		}
		values[key] = value
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	env := make([]string, 0, len(keys))
	for _, key := range keys {
		env = append(env, key+"="+values[key])
	}
	return env
}

// ESConfigTLSPrepRulesRun sources the helper, runs shellBody, and returns
// stdout, stderr and the exit code separately.
func ESConfigTLSPrepRulesRun(t *testing.T, env []string, shellBody string) (string, string, int) {
	t.Helper()
	if !slices.ContainsFunc(env, func(entry string) bool {
		return strings.HasPrefix(entry, "REMOTE_ALPHA_TEST_BACKUP_ROOT=")
	}) {
		env = append(slices.Clip(env), "REMOTE_ALPHA_TEST_BACKUP_ROOT="+filepath.Join(t.TempDir(), "backup-root"))
	}
	helperPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_prepare_es_config_tls.sh")
	script := fmt.Sprintf("set -euo pipefail\nsource %q\n%s\n", helperPath, shellBody)
	cmd := exec.Command("/bin/bash", "-c", script)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = env
	var stdout strings.Builder
	var stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return stdout.String(), stderr.String(), 0
	}
	exitErr, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("run helper: %v", err)
	}
	return stdout.String(), stderr.String(), exitErr.ExitCode()
}

func ESConfigTLSPrepRulesJSON(t *testing.T, text string) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(text)), &payload); err != nil {
		t.Fatalf("parse JSON output: %v\n%s", err, text)
	}
	return payload
}

func ESConfigTLSPrepRulesShellValue(value string) string {
	return fmt.Sprintf("%q", value)
}

// ESConfigTLSPrepRulesPathAssignments writes the shell variables for the
// dedicated ES TLS directory, its nine cert/key files, config path, group and
// user used by direct helper tests.
func ESConfigTLSPrepRulesPathAssignments(tlsDir, configPath, group, user string) string {
	cert := filepath.Join(tlsDir, "es-server-cert.pem")
	key := filepath.Join(tlsDir, "es-server-key.pem")
	serverCA := filepath.Join(tlsDir, "server-client-ca.pem")
	arsCert := filepath.Join(tlsDir, "artifact-registry-client-cert.pem")
	arsKey := filepath.Join(tlsDir, "artifact-registry-client-key.pem")
	arsCA := filepath.Join(tlsDir, "artifact-registry-root-ca.pem")
	egsCert := filepath.Join(tlsDir, "execution-governance-client-cert.pem")
	egsKey := filepath.Join(tlsDir, "execution-governance-client-key.pem")
	egsCA := filepath.Join(tlsDir, "execution-governance-root-ca.pem")
	lines := []string{
		"REMOTE_ALPHA_TLS_DIR=" + ESConfigTLSPrepRulesShellValue(tlsDir),
		"REMOTE_ALPHA_CONFIG_PATH=" + ESConfigTLSPrepRulesShellValue(configPath),
		"REMOTE_ALPHA_PREP_USER=" + ESConfigTLSPrepRulesShellValue(user),
		"REMOTE_ALPHA_PREP_GROUP=" + ESConfigTLSPrepRulesShellValue(group),
		"REMOTE_ALPHA_SERVER_CERT_PATH=" + ESConfigTLSPrepRulesShellValue(cert),
		"REMOTE_ALPHA_SERVER_KEY_PATH=" + ESConfigTLSPrepRulesShellValue(key),
		"REMOTE_ALPHA_SERVER_CLIENT_CA_PATH=" + ESConfigTLSPrepRulesShellValue(serverCA),
		"REMOTE_ALPHA_ARTIFACT_REGISTRY_CLIENT_CERT_PATH=" + ESConfigTLSPrepRulesShellValue(arsCert),
		"REMOTE_ALPHA_ARTIFACT_REGISTRY_CLIENT_KEY_PATH=" + ESConfigTLSPrepRulesShellValue(arsKey),
		"REMOTE_ALPHA_ARTIFACT_REGISTRY_ROOT_CA_PATH=" + ESConfigTLSPrepRulesShellValue(arsCA),
		"REMOTE_ALPHA_EXECUTION_GOVERNANCE_CLIENT_CERT_PATH=" + ESConfigTLSPrepRulesShellValue(egsCert),
		"REMOTE_ALPHA_EXECUTION_GOVERNANCE_CLIENT_KEY_PATH=" + ESConfigTLSPrepRulesShellValue(egsKey),
		"REMOTE_ALPHA_EXECUTION_GOVERNANCE_ROOT_CA_PATH=" + ESConfigTLSPrepRulesShellValue(egsCA),
	}
	return strings.Join(lines, "\n")
}

func ESConfigTLSPrepRulesTLSFiles(tlsDir string) []string {
	return []string{
		filepath.Join(tlsDir, "es-server-cert.pem"),
		filepath.Join(tlsDir, "es-server-key.pem"),
		filepath.Join(tlsDir, "server-client-ca.pem"),
		filepath.Join(tlsDir, "artifact-registry-client-cert.pem"),
		filepath.Join(tlsDir, "artifact-registry-client-key.pem"),
		filepath.Join(tlsDir, "artifact-registry-root-ca.pem"),
		filepath.Join(tlsDir, "execution-governance-client-cert.pem"),
		filepath.Join(tlsDir, "execution-governance-client-key.pem"),
		filepath.Join(tlsDir, "execution-governance-root-ca.pem"),
	}
}

func ESConfigTLSPrepRulesWriteLoggingOwnershipCommands(t *testing.T, fakeBin, logPath string) {
	t.Helper()
	for _, name := range []string{"chown", "chmod"} {
		script := fmt.Sprintf(`#!/bin/sh
printf '%%s' %[1]q >> %[2]q
for arg in "$@"; do
  printf ' %%s' "$arg" >> %[2]q
done
printf '\n' >> %[2]q
exit 0
`, name, logPath)
		writeExecutable(t, fakeBin, name, script)
	}
}

func ESConfigTLSPrepRulesWriteMktempStandIn(t *testing.T, fakeBin, dir string) {
	t.Helper()
	realMktemp, err := exec.LookPath("mktemp")
	if err != nil {
		t.Fatalf("find mktemp: %v", err)
	}
	template := filepath.Join(dir, "tmp.XXXXXXXXXX")
	script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "-d" ]; then
  exec %q -d %q
fi
exec %q %q
`, realMktemp, template, realMktemp, template)
	writeExecutable(t, fakeBin, "mktemp", script)
}

func TestRemoteAlphaESConfigTLSPrepRulesDefaults(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	env := ESConfigTLSPrepRulesEnv(t, tmpDir, "REMOTE_ALPHA_TEST_BACKUP_ROOT=")
	body := `remote_alpha_es_config_tls_prep_defaults
printf '%s\n' "$REMOTE_ALPHA_OPERATION_MODE"
printf '%s\n' "$REMOTE_ALPHA_SERVICE_NAME"
printf '%s\n' "$REMOTE_ALPHA_PREP_USER"
printf '%s\n' "$REMOTE_ALPHA_PREP_GROUP"
printf '%s\n' "$REMOTE_ALPHA_BINARY_PATH"
printf '%s\n' "$REMOTE_ALPHA_CONFIG_PATH"
printf '%s\n' "$REMOTE_ALPHA_HEALTHCHECK_ENV_PATH"
printf '%s\n' "$REMOTE_ALPHA_SERVICE_UNIT_PATH"
printf '%s\n' "$REMOTE_ALPHA_TLS_DIR"
printf '%s\n' "$REMOTE_ALPHA_SERVER_CERT_PATH"
printf '%s\n' "$REMOTE_ALPHA_SERVER_KEY_PATH"
printf '%s\n' "$REMOTE_ALPHA_SERVER_CLIENT_CA_PATH"
printf '%s\n' "$REMOTE_ALPHA_ARTIFACT_REGISTRY_CLIENT_CERT_PATH"
printf '%s\n' "$REMOTE_ALPHA_ARTIFACT_REGISTRY_CLIENT_KEY_PATH"
printf '%s\n' "$REMOTE_ALPHA_ARTIFACT_REGISTRY_ROOT_CA_PATH"
printf '%s\n' "$REMOTE_ALPHA_EXECUTION_GOVERNANCE_CLIENT_CERT_PATH"
printf '%s\n' "$REMOTE_ALPHA_EXECUTION_GOVERNANCE_CLIENT_KEY_PATH"
printf '%s\n' "$REMOTE_ALPHA_EXECUTION_GOVERNANCE_ROOT_CA_PATH"
printf '%s\n' "$REMOTE_ALPHA_SUMMARY_PATH"
printf '%s\n' "$remote_alpha_es_config_tls_prep_backup_root_dir"
remote_alpha_es_config_tls_prep_require_pinned_slice_inputs
printf 'pinned-ok\n'`
	stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
	if code != 0 || stderr != "" {
		t.Fatalf("defaults exited %d, stderr %q\n%s", code, stderr, stdout)
	}
	defaults := []string{
		"apply",
		"es",
		"es",
		"es",
		"/usr/local/lib/execution-substrate/bin/es",
		"/etc/execution-substrate/es.json",
		"/etc/execution-substrate/healthcheck.env",
		"/etc/systemd/system/es.service",
		"/etc/execution-substrate/es-tls",
	}
	tlsDir := "/etc/execution-substrate/es-tls"
	defaults = append(defaults,
		filepath.Join(tlsDir, "es-server-cert.pem"),
		filepath.Join(tlsDir, "es-server-key.pem"),
		filepath.Join(tlsDir, "server-client-ca.pem"),
		filepath.Join(tlsDir, "artifact-registry-client-cert.pem"),
		filepath.Join(tlsDir, "artifact-registry-client-key.pem"),
		filepath.Join(tlsDir, "artifact-registry-root-ca.pem"),
		filepath.Join(tlsDir, "execution-governance-client-cert.pem"),
		filepath.Join(tlsDir, "execution-governance-client-key.pem"),
		filepath.Join(tlsDir, "execution-governance-root-ca.pem"),
		"/var/tmp/execution-substrate-remote-alpha/es-config-tls-prep-summary.json",
		"/var/tmp/execution-substrate-remote-alpha",
		"pinned-ok",
	)
	if got := strings.Split(strings.TrimSpace(stdout), "\n"); !slices.Equal(got, defaults) {
		t.Fatalf("defaults:\n got %q\nwant %q", got, defaults)
	}

	expectedEnv := []string{
		"REMOTE_ALPHA_SERVICE_NAME=es",
		"REMOTE_ALPHA_PREP_USER=es",
		"REMOTE_ALPHA_PREP_GROUP=es",
		"REMOTE_ALPHA_BINARY_PATH=/usr/local/lib/execution-substrate/bin/es",
		"REMOTE_ALPHA_CONFIG_PATH=/etc/execution-substrate/es.json",
		"REMOTE_ALPHA_HEALTHCHECK_ENV_PATH=/etc/execution-substrate/healthcheck.env",
		"REMOTE_ALPHA_SERVICE_UNIT_PATH=/etc/systemd/system/es.service",
	}
	env = ESConfigTLSPrepRulesEnv(t, tmpDir, expectedEnv...)
	stdout, stderr, code = ESConfigTLSPrepRulesRun(t, env, `remote_alpha_es_config_tls_prep_require_pinned_slice_inputs
printf 'pinned-ok\n'`)
	if code != 0 || stdout != "pinned-ok\n" || stderr != "" {
		t.Fatalf("matching pinned env exited %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestRemoteAlphaESConfigTLSPrepRulesUsageAndHelp(t *testing.T) {
	t.Parallel()

	helpBody := `remote_alpha_es_config_tls_prep_defaults
remote_alpha_es_config_tls_prep_parse_args %s
printf 'SHOW_HELP=%%s\n' "$REMOTE_ALPHA_ES_CONFIG_TLS_PREP_SHOW_HELP"
printf 'MODE=%%s\n' "$REMOTE_ALPHA_OPERATION_MODE"`
	for _, flag := range []string{"--help", "-h"} {
		flag := flag
		t.Run(flag, func(t *testing.T) {
			t.Parallel()
			env := ESConfigTLSPrepRulesEnv(t, t.TempDir())
			stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, fmt.Sprintf(helpBody, flag))
			if code != 0 || stderr != "" {
				t.Fatalf("%s exited %d, stderr %q, stdout %q", flag, code, stderr, stdout)
			}
			for _, want := range []string{
				"Usage:",
				"sudo scripts/remote_alpha_prepare_es_config_tls.sh\n",
				"sudo scripts/remote_alpha_prepare_es_config_tls.sh --check-only\n",
				"  --check-only\n",
				"  --dry-run\n",
				"  --summary-path </path/to/es-config-tls-prep-summary.json>\n",
				"  --help\n",
				"SHOW_HELP=true",
			} {
				if !strings.Contains(stdout, want) {
					t.Fatalf("usage for %s missing %q:\n%s", flag, want, stdout)
				}
			}
		})
	}

	t.Run("help flag from environment is cleared", func(t *testing.T) {
		t.Parallel()
		env := ESConfigTLSPrepRulesEnv(t, t.TempDir(), "REMOTE_ALPHA_ES_CONFIG_TLS_PREP_SHOW_HELP=true")
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, `remote_alpha_es_config_tls_prep_defaults
remote_alpha_es_config_tls_prep_parse_args
printf '%s' "$REMOTE_ALPHA_ES_CONFIG_TLS_PREP_SHOW_HELP"`)
		if code != 0 || stderr != "" || stdout != "false" {
			t.Fatalf("inherited help flag: exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	})

	t.Run("summary path and dry run", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		summaryPath := filepath.Join(tmpDir, "reports", "custom-summary.json")
		body := fmt.Sprintf(`remote_alpha_es_config_tls_prep_defaults
remote_alpha_es_config_tls_prep_parse_args --summary-path %q --dry-run
printf 'SUMMARY_PATH=%%s\n' "$REMOTE_ALPHA_SUMMARY_PATH"
printf 'SUMMARY_DIR=%%s\n' "$REMOTE_ALPHA_SUMMARY_DIR"
printf 'MODE=%%s\n' "$REMOTE_ALPHA_OPERATION_MODE"`, summaryPath)
		env := ESConfigTLSPrepRulesEnv(t, tmpDir)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
		if code != 0 || stderr != "" {
			t.Fatalf("summary path and dry run: exit %d, stderr %q\n%s", code, stderr, stdout)
		}
		lines := strings.Split(strings.TrimSpace(stdout), "\n")
		want := []string{
			"SUMMARY_PATH=" + summaryPath,
			"SUMMARY_DIR=" + filepath.Dir(summaryPath),
			"MODE=check_only",
		}
		if !slices.Equal(lines, want) {
			t.Fatalf("summary path and dry run:\n got %q\nwant %q", lines, want)
		}
	})

	t.Run("unknown argument exits two with usage", func(t *testing.T) {
		t.Parallel()
		env := ESConfigTLSPrepRulesEnv(t, t.TempDir())
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, `remote_alpha_es_config_tls_prep_defaults
remote_alpha_es_config_tls_prep_parse_args --no-such-option`)
		if code != 2 || stdout != "" {
			t.Fatalf("unknown argument: exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
		if !strings.Contains(stderr, "--no-such-option") || !strings.Contains(stderr, "Usage:") {
			t.Fatalf("unknown argument refusal did not name the argument and usage: %q", stderr)
		}
	})

	t.Run("main help exits before host checks", func(t *testing.T) {
		t.Parallel()
		fakeBin := t.TempDir()
		writeExecutable(t, fakeBin, "id", `#!/bin/sh
if [ "$1" = "-u" ] && [ $# -eq 1 ]; then
  echo 1000
  exit 0
fi
exec /usr/bin/id "$@"
`)
		env := ESConfigTLSPrepRulesEnv(t, fakeBin, "REMOTE_ALPHA_TEST_BACKUP_ROOT=")
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, "remote_alpha_es_config_tls_prep_main --help")
		if code != 0 || !strings.HasPrefix(stdout, "Usage:") || stderr != "" {
			t.Fatalf("main --help exited %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	})
}

type ESConfigTLSPrepRulesRefusalRow struct {
	name       string
	mainArgs   string
	env        string
	wantOutput string
	wantCode   int
}

func TestRemoteAlphaESConfigTLSPrepRulesRefusesMutableInputsBeforeHostChanges(t *testing.T) {
	t.Parallel()

	rows := []ESConfigTLSPrepRulesRefusalRow{
		{name: "service name flag", mainArgs: "--service-name other", wantOutput: "--service-name", wantCode: 2},
		{name: "prep user flag", mainArgs: "--prep-user root", wantOutput: "--prep-user", wantCode: 2},
		{name: "prep group flag", mainArgs: "--prep-group root", wantOutput: "--prep-group", wantCode: 2},
		{name: "binary path flag", mainArgs: "--binary-path /tmp/es", wantOutput: "--binary-path", wantCode: 2},
		{name: "config path flag", mainArgs: "--config-path /tmp/es.json", wantOutput: "--config-path", wantCode: 2},
		{name: "healthcheck env flag", mainArgs: "--healthcheck-env-path /tmp/h.env", wantOutput: "--healthcheck-env-path", wantCode: 2},
		{name: "service unit flag", mainArgs: "--service-unit-path /tmp/es.service", wantOutput: "--service-unit-path", wantCode: 2},
		{name: "service alias flag", mainArgs: "--service other", wantOutput: "unknown argument: --service", wantCode: 2},
		{name: "service name env", env: "REMOTE_ALPHA_SERVICE_NAME=other", wantOutput: "REMOTE_ALPHA_SERVICE_NAME", wantCode: 1},
		{name: "prep user env", env: "REMOTE_ALPHA_PREP_USER=root", wantOutput: "REMOTE_ALPHA_PREP_USER", wantCode: 1},
		{name: "prep group env", env: "REMOTE_ALPHA_PREP_GROUP=root", wantOutput: "REMOTE_ALPHA_PREP_GROUP", wantCode: 1},
		{name: "binary path env", env: "REMOTE_ALPHA_BINARY_PATH=/tmp/es", wantOutput: "REMOTE_ALPHA_BINARY_PATH", wantCode: 1},
		{name: "config path env", env: "REMOTE_ALPHA_CONFIG_PATH=/tmp/es.json", wantOutput: "REMOTE_ALPHA_CONFIG_PATH", wantCode: 1},
		{name: "healthcheck env env", env: "REMOTE_ALPHA_HEALTHCHECK_ENV_PATH=/tmp/h.env", wantOutput: "REMOTE_ALPHA_HEALTHCHECK_ENV_PATH", wantCode: 1},
		{name: "service unit env", env: "REMOTE_ALPHA_SERVICE_UNIT_PATH=/tmp/es.service", wantOutput: "REMOTE_ALPHA_SERVICE_UNIT_PATH", wantCode: 1},
	}
	for _, row := range rows {
		row := row
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			fakeBin := filepath.Join(tmpDir, "bin")
			if err := os.Mkdir(fakeBin, 0o755); err != nil {
				t.Fatalf("mkdir fake bin: %v", err)
			}
			writeExecutable(t, fakeBin, "id", `#!/bin/sh
if [ "$1" = "-u" ] && [ $# -eq 1 ]; then
  echo 0
  exit 0
fi
exec /usr/bin/id "$@"
`)
			proceededDir := filepath.Join(tmpDir, "proceeded")
			summaryPath := filepath.Join(proceededDir, "summary.json")
			env := ESConfigTLSPrepRulesEnv(t, fakeBin, "REMOTE_ALPHA_SUMMARY_PATH="+summaryPath)
			if row.env != "" {
				env = append(env, row.env)
			}
			slice := esConfigTLSPrepExpectedSliceShell(
				filepath.Join(tmpDir, "es"),
				filepath.Join(tmpDir, "es.json"),
				filepath.Join(tmpDir, "healthcheck.env"),
				filepath.Join(tmpDir, "es.service"),
				filepath.Join(tmpDir, "es-tls"),
			)
			body := slice + "\nremote_alpha_es_config_tls_prep_main " + row.mainArgs
			if row.mainArgs == "" {
				body = slice + "\nremote_alpha_es_config_tls_prep_main"
			}
			stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
			combined := stdout + stderr
			if code == 0 {
				t.Fatalf("%s was accepted:\n%s", row.name, combined)
			}
			if code != row.wantCode {
				t.Fatalf("%s exited %d, want %d: %s", row.name, code, row.wantCode, combined)
			}
			if !strings.Contains(combined, row.wantOutput) {
				t.Fatalf("%s refusal %q does not name %q", row.name, combined, row.wantOutput)
			}
			if row.mainArgs != "--service other" {
				if stdout != "" || strings.Count(stderr, "\n") != 1 {
					t.Fatalf("%s was not refused by its own check: stdout %q stderr %q", row.name, stdout, stderr)
				}
			}
			if _, err := os.Stat(proceededDir); !os.IsNotExist(err) {
				t.Fatalf("%s was refused only after the summary output folder was prepared: %v", row.name, err)
			}
		})
	}
}

func TestRemoteAlphaESConfigTLSPrepRulesMainRefusesNonRootBeforeOutputDir(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.Mkdir(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	writeExecutable(t, fakeBin, "id", `#!/bin/sh
if [ "$1" = "-u" ] && [ $# -eq 1 ]; then
  echo 1000
  exit 0
fi
exec /usr/bin/id "$@"
`)
	proceededDir := filepath.Join(tmpDir, "proceeded")
	summaryPath := filepath.Join(proceededDir, "summary.json")
	env := ESConfigTLSPrepRulesEnv(t, fakeBin, "REMOTE_ALPHA_SUMMARY_PATH="+summaryPath)
	body := esConfigTLSPrepExpectedSliceShell(
		filepath.Join(tmpDir, "es"),
		filepath.Join(tmpDir, "es.json"),
		filepath.Join(tmpDir, "healthcheck.env"),
		filepath.Join(tmpDir, "es.service"),
		filepath.Join(tmpDir, "es-tls"),
	) + "\nremote_alpha_es_config_tls_prep_main"
	stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
	if code == 0 {
		t.Fatalf("non-root run succeeded:\n%s%s", stdout, stderr)
	}
	want := "remote alpha ES config/TLS prep must run as root; use sudo scripts/remote_alpha_prepare_es_config_tls.sh\n"
	if stdout != "" || stderr != want {
		t.Fatalf("non-root refusal stdout %q stderr %q, want %q", stdout, stderr, want)
	}
	if _, err := os.Stat(proceededDir); !os.IsNotExist(err) {
		t.Fatalf("non-root run prepared the summary output folder: %v", err)
	}
}

func TestRemoteAlphaESConfigTLSPrepRulesRequiresCommands(t *testing.T) {
	t.Parallel()

	t.Run("require command direct", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		writeExecutable(t, fakeBin, "present-command", "#!/bin/sh\nexit 0\n")
		env := ESConfigTLSPrepRulesEnv(t, fakeBin, "PATH="+fakeBin)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, "remote_alpha_es_config_tls_prep_require_command present-command")
		if code != 0 || stdout != "" || stderr != "" {
			t.Fatalf("present command refused: exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
		stdout, stderr, code = ESConfigTLSPrepRulesRun(t, env, "remote_alpha_es_config_tls_prep_require_command missing-command")
		if code == 0 {
			t.Fatalf("missing command accepted:\n%s%s", stdout, stderr)
		}
		if !strings.Contains(stderr, "missing-command is required") {
			t.Fatalf("missing command refusal did not name missing-command: %q", stderr)
		}
	})

	required := []string{"python3", "curl", "systemctl", "getent", "stat", "groupadd", "useradd", "chown", "chmod"}
	for _, item := range required {
		item := item
		t.Run(item, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			realTmp := filepath.Join(tmpDir, "tmp")
			if err := os.Mkdir(realTmp, 0o755); err != nil {
				t.Fatalf("mkdir tmp: %v", err)
			}
			fakeBin := filepath.Join(tmpDir, "bin")
			if err := os.Mkdir(fakeBin, 0o755); err != nil {
				t.Fatalf("mkdir fake bin: %v", err)
			}
			writeExecutable(t, fakeBin, "id", `#!/bin/sh
if [ "$1" = "-u" ] && [ $# -eq 1 ]; then
  echo 0
  exit 0
fi
exit 1
`)
			for _, name := range required {
				if name == item {
					continue
				}
				writeExecutable(t, fakeBin, name, "#!/bin/sh\nexit 0\n")
			}
			for _, name := range []string{"dirname", "mktemp", "rm"} {
				realTool, err := exec.LookPath(name)
				if err != nil {
					t.Fatalf("find %s: %v", name, err)
				}
				if err := os.Symlink(realTool, filepath.Join(fakeBin, name)); err != nil {
					t.Fatalf("symlink %s: %v", name, err)
				}
			}
			configPath := filepath.Join(tmpDir, "missing-es.json")
			summaryPath := filepath.Join(tmpDir, "summary.json")
			env := ESConfigTLSPrepRulesEnv(t, fakeBin,
				"PATH="+fakeBin,
				"TMPDIR="+realTmp,
				"REMOTE_ALPHA_SUMMARY_PATH="+summaryPath,
			)
			body := esConfigTLSPrepExpectedSliceShell(
				filepath.Join(tmpDir, "es"),
				configPath,
				filepath.Join(tmpDir, "healthcheck.env"),
				filepath.Join(tmpDir, "es.service"),
				filepath.Join(tmpDir, "es-tls"),
			) + "remote_alpha_es_config_tls_prep_main"
			stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
			combined := stdout + stderr
			if code == 0 {
				t.Fatalf("missing %s accepted:\n%s", item, combined)
			}
			want := item + " is required\n"
			if stdout != "" || stderr != want {
				t.Fatalf("missing %s refusal stdout %q stderr %q, want %q", item, stdout, stderr, want)
			}
		})
	}

	t.Run("check-only does not require mutation commands", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		writeExecutable(t, fakeBin, "id", `#!/bin/sh
if [ "$1" = "-u" ] && [ $# -eq 1 ]; then
  echo 0
  exit 0
fi
exit 1
`)
		for _, name := range []string{"python3", "curl", "systemctl", "getent", "stat"} {
			if name == "python3" {
				realPython, err := exec.LookPath("python3")
				if err != nil {
					t.Fatalf("find python3: %v", err)
				}
				writeExecutable(t, fakeBin, "python3", fmt.Sprintf("#!/bin/sh\nexec %q \"$@\"\n", realPython))
				continue
			}
			writeExecutable(t, fakeBin, name, "#!/bin/sh\nexit 0\n")
		}
		for _, name := range []string{"cat", "dirname", "mktemp", "rm"} {
			realTool, err := exec.LookPath(name)
			if err != nil {
				t.Fatalf("find %s: %v", name, err)
			}
			if err := os.Symlink(realTool, filepath.Join(fakeBin, name)); err != nil {
				t.Fatalf("symlink %s: %v", name, err)
			}
		}
		configPath := filepath.Join(tmpDir, "missing-es.json")
		summaryPath := filepath.Join(tmpDir, "summary.json")
		env := ESConfigTLSPrepRulesEnv(t, fakeBin,
			"PATH="+fakeBin,
			"TMPDIR="+tmpDir,
			"REMOTE_ALPHA_SUMMARY_PATH="+summaryPath,
		)
		body := esConfigTLSPrepExpectedSliceShell(
			filepath.Join(tmpDir, "es"),
			configPath,
			filepath.Join(tmpDir, "healthcheck.env"),
			filepath.Join(tmpDir, "es.service"),
			filepath.Join(tmpDir, "es-tls"),
		) + "remote_alpha_es_config_tls_prep_main --check-only"
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
		combined := stdout + stderr
		if code == 0 {
			t.Fatalf("check-only with missing config succeeded:\n%s", combined)
		}
		if strings.Contains(combined, "is required") {
			t.Fatalf("check-only required a command it does not use: %q", combined)
		}
		if !strings.Contains(combined, "ES config file does not exist") {
			t.Fatalf("check-only missing config error was not reached: %q", combined)
		}
	})
}

func TestRemoteAlphaESConfigTLSPrepRulesTemporaryDirectoryCleaned(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.Mkdir(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	writeExecutable(t, fakeBin, "id", `#!/bin/sh
if [ "$1" = "-u" ] && [ $# -eq 1 ]; then
  echo 0
  exit 0
fi
exit 1
`)
	for _, name := range []string{"python3", "curl", "systemctl", "getent", "stat"} {
		if name == "python3" {
			realPython, err := exec.LookPath("python3")
			if err != nil {
				t.Fatalf("find python3: %v", err)
			}
			writeExecutable(t, fakeBin, "python3", fmt.Sprintf("#!/bin/sh\nexec %q \"$@\"\n", realPython))
			continue
		}
		writeExecutable(t, fakeBin, name, "#!/bin/sh\nexit 0\n")
	}
	for _, name := range []string{"cat", "dirname", "rm"} {
		realTool, err := exec.LookPath(name)
		if err != nil {
			t.Fatalf("find %s: %v", name, err)
		}
		if err := os.Symlink(realTool, filepath.Join(fakeBin, name)); err != nil {
			t.Fatalf("symlink %s: %v", name, err)
		}
	}
	sandbox := filepath.Join(tmpDir, "sandbox")
	if err := os.Mkdir(sandbox, 0o755); err != nil {
		t.Fatalf("mkdir sandbox: %v", err)
	}
	ESConfigTLSPrepRulesWriteMktempStandIn(t, fakeBin, sandbox)
	summaryPath := filepath.Join(tmpDir, "summary.json")
	env := ESConfigTLSPrepRulesEnv(t, fakeBin,
		"PATH="+fakeBin,
		"TMPDIR="+sandbox,
		"REMOTE_ALPHA_SUMMARY_PATH="+summaryPath,
	)
	body := esConfigTLSPrepExpectedSliceShell(
		filepath.Join(tmpDir, "es"),
		filepath.Join(tmpDir, "missing-es.json"),
		filepath.Join(tmpDir, "healthcheck.env"),
		filepath.Join(tmpDir, "es.service"),
		filepath.Join(tmpDir, "es-tls"),
	) + "remote_alpha_es_config_tls_prep_main --check-only"
	stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
	if code == 0 {
		t.Fatalf("missing config run succeeded:\n%s%s", stdout, stderr)
	}
	entries, err := os.ReadDir(sandbox)
	if err != nil {
		t.Fatalf("read sandbox: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("helper left temporary files behind: %v", entries)
	}
}

func ESConfigTLSPrepRulesInstallAccountMetaStandIns(t *testing.T, fakeBin string) {
	t.Helper()
	writeExecutable(t, fakeBin, "id", `#!/bin/sh
log="${FAKE_ID_LOG:-}"
if [ -n "$log" ]; then
  printf 'id' >> "$log"
  for arg in "$@"; do
    printf ' %s' "$arg" >> "$log"
  done
  printf '\n' >> "$log"
fi
if [ "$1" = "-u" ] && [ $# -eq 2 ]; then
  printf '%s' "${FAKE_ID_UID_OUT:-}"
  exit "${FAKE_ID_UID_RC:-0}"
fi
if [ "$1" = "-gn" ] && [ $# -eq 2 ]; then
  printf '%s' "${FAKE_ID_GN_OUT:-}"
  exit "${FAKE_ID_GN_RC:-0}"
fi
if [ "$1" = "-nG" ] && [ $# -eq 2 ]; then
  printf '%s' "${FAKE_ID_NG_OUT:-}"
  exit "${FAKE_ID_NG_RC:-0}"
fi
exit 127
`)
	writeExecutable(t, fakeBin, "getent", `#!/bin/sh
if [ "$1" = "group" ] && [ $# -eq 2 ]; then
  printf '%s' "${FAKE_GETENT_GROUP_OUT:-}"
  exit "${FAKE_GETENT_GROUP_RC:-0}"
fi
if [ "$1" = "passwd" ] && [ $# -eq 1 ]; then
  printf '%s' "${FAKE_GETENT_PASSWD_OUT:-}"
  exit "${FAKE_GETENT_PASSWD_RC:-0}"
fi
exit 2
`)
}

func ESConfigTLSPrepRulesAccountOverrides() map[string]string {
	return map[string]string{
		"FAKE_GETENT_GROUP_RC":          "0",
		"FAKE_GETENT_GROUP_OUT":         "es:x:994:\n",
		"FAKE_GETENT_PASSWD_RC":         "0",
		"FAKE_GETENT_PASSWD_OUT":        "root:x:0:0:root:/root:/bin/bash\nes:x:994:994::/nonexistent:/usr/sbin/nologin\n",
		"FAKE_ID_UID_RC":                "0",
		"FAKE_ID_UID_OUT":               "994",
		"FAKE_ID_GN_RC":                 "0",
		"FAKE_ID_GN_OUT":                "es",
		"FAKE_ID_NG_RC":                 "0",
		"FAKE_ID_NG_OUT":                "es",
		"REMOTE_ALPHA_TEST_BACKUP_ROOT": "",
	}
}

func ESConfigTLSPrepRulesServiceAccountMeta(t *testing.T, overrides map[string]string) (map[string]any, string, int) {
	t.Helper()
	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.Mkdir(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	ESConfigTLSPrepRulesInstallAccountMetaStandIns(t, fakeBin)
	values := ESConfigTLSPrepRulesAccountOverrides()
	for key, value := range overrides {
		values[key] = value
	}
	extra := []string{"PATH=" + fakeBin + string(os.PathListSeparator) + os.Getenv("PATH")}
	for key, value := range values {
		extra = append(extra, key+"="+value)
	}
	env := ESConfigTLSPrepRulesEnv(t, fakeBin, extra...)
	body := "remote_alpha_es_config_tls_prep_defaults\nremote_alpha_es_config_tls_prep_service_account_meta"
	stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
	combined := stdout + stderr
	if code != 0 {
		t.Fatalf("service_account_meta exited %d:\n%s", code, combined)
	}
	return ESConfigTLSPrepRulesJSON(t, stdout), combined, code
}

func TestRemoteAlphaESConfigTLSPrepRulesServiceAccountNarrowness(t *testing.T) {
	t.Parallel()

	t.Run("narrow existing account passes", func(t *testing.T) {
		t.Parallel()
		payload, _, _ := ESConfigTLSPrepRulesServiceAccountMeta(t, nil)
		if got := payload["status"]; got != "pass" {
			t.Fatalf("narrow account status %v: %v", got, payload)
		}
		for _, key := range []string{"apply_ready", "narrow_dedicated_account", "user_exists", "group_exists"} {
			if got := payload[key]; got != true {
				t.Fatalf("narrow account %s = %v, want true: %v", key, got, payload)
			}
		}
		if got := payload["blocker"]; got != false {
			t.Fatalf("narrow account blocker = %v, want false", got)
		}
		if got := payload["primary_group"]; got != "es" {
			t.Fatalf("narrow account primary_group = %v, want es", got)
		}
		if got := payload["group_gid"]; got != "994" {
			t.Fatalf("narrow account group_gid = %v, want 994", got)
		}
		if got := jsonStringSlice(t, payload["supplementary_groups"]); len(got) != 0 {
			t.Fatalf("narrow account supplementary_groups = %v, want none", got)
		}
		if got := jsonStringSlice(t, payload["unexpected_group_members"]); len(got) != 0 {
			t.Fatalf("narrow account unexpected_group_members = %v, want none", got)
		}
		if got := jsonStringSlice(t, payload["group_members"]); !slices.Equal(got, []string{"es"}) {
			t.Fatalf("narrow account group_members = %v, want [es]", got)
		}
	})

	t.Run("both account entries missing is create-ready", func(t *testing.T) {
		t.Parallel()
		payload, _, _ := ESConfigTLSPrepRulesServiceAccountMeta(t, map[string]string{
			"FAKE_GETENT_GROUP_RC":  "2",
			"FAKE_GETENT_GROUP_OUT": "",
			"FAKE_ID_UID_RC":        "1",
			"FAKE_ID_UID_OUT":       "",
		})
		if got := payload["status"]; got != "missing" {
			t.Fatalf("missing account status %v, want missing: %v", got, payload)
		}
		for _, key := range []string{"would_create_user", "would_create_group", "apply_ready"} {
			if got := payload[key]; got != true {
				t.Fatalf("missing account %s = %v, want true: %v", key, got, payload)
			}
		}
		if got := payload["narrow_dedicated_account"]; got != false {
			t.Fatalf("missing account narrow_dedicated_account = %v, want false", got)
		}
		if got := payload["blocker"]; got != false {
			t.Fatalf("missing account blocker = %v, want false", got)
		}
	})

	t.Run("existing group with missing user creates only user", func(t *testing.T) {
		t.Parallel()
		payload, _, _ := ESConfigTLSPrepRulesServiceAccountMeta(t, map[string]string{
			"FAKE_ID_UID_RC":  "1",
			"FAKE_ID_UID_OUT": "",
		})
		if got := payload["status"]; got != "missing" {
			t.Fatalf("status %v, want missing: %v", got, payload)
		}
		if got := payload["would_create_user"]; got != true {
			t.Fatalf("would_create_user = %v, want true", got)
		}
		if got := payload["would_create_group"]; got != false {
			t.Fatalf("would_create_group = %v, want false", got)
		}
		if got := payload["apply_ready"]; got != true {
			t.Fatalf("apply_ready = %v, want true", got)
		}
	})

	t.Run("existing user without group is a blocker", func(t *testing.T) {
		t.Parallel()
		payload, combined, _ := ESConfigTLSPrepRulesServiceAccountMeta(t, map[string]string{
			"FAKE_GETENT_GROUP_RC":  "2",
			"FAKE_GETENT_GROUP_OUT": "",
		})
		if got := payload["status"]; got != "fail" {
			t.Fatalf("status %v, want fail: %v\n%s", got, payload, combined)
		}
		if got := payload["blocker"]; got != true {
			t.Fatalf("blocker = %v, want true", got)
		}
		if got := payload["apply_ready"]; got != false {
			t.Fatalf("apply_ready = %v, want false", got)
		}
		errorText, _ := payload["error"].(string)
		if !strings.Contains(errorText, "es") {
			t.Fatalf("error %q does not name the missing group", errorText)
		}
	})

	t.Run("malformed group entry fails closed", func(t *testing.T) {
		t.Parallel()
		payload, combined, _ := ESConfigTLSPrepRulesServiceAccountMeta(t, map[string]string{
			"FAKE_GETENT_GROUP_OUT": "es:x:994\n",
		})
		if got := payload["status"]; got != "fail" {
			t.Fatalf("status %v, want fail: %v\n%s", got, payload, combined)
		}
		if got := payload["blocker"]; got != true {
			t.Fatalf("malformed group entry blocker = %v, want true", got)
		}
		errorText, _ := payload["error"].(string)
		if !strings.Contains(errorText, "failed to parse ES prep group entry") {
			t.Fatalf("malformed group entry error %q does not name the parse failure", errorText)
		}
	})

	t.Run("passwd enumeration failure fails closed", func(t *testing.T) {
		t.Parallel()
		payload, combined, _ := ESConfigTLSPrepRulesServiceAccountMeta(t, map[string]string{
			"FAKE_GETENT_PASSWD_RC":  "2",
			"FAKE_GETENT_PASSWD_OUT": "",
		})
		if got := payload["status"]; got != "fail" {
			t.Fatalf("status %v, want fail: %v\n%s", got, payload, combined)
		}
		if got := payload["blocker"]; got != true {
			t.Fatalf("passwd failure blocker = %v, want true", got)
		}
		errorText, _ := payload["error"].(string)
		if !strings.Contains(errorText, "passwd") {
			t.Fatalf("error %q does not name passwd enumeration", errorText)
		}
	})

	t.Run("malformed passwd line is skipped", func(t *testing.T) {
		t.Parallel()
		payload, combined, _ := ESConfigTLSPrepRulesServiceAccountMeta(t, map[string]string{
			"FAKE_GETENT_PASSWD_OUT": "broken:x\nroot:x:0:0:root:/root:/bin/bash\nes:x:994:994::/nonexistent:/usr/sbin/nologin\n",
		})
		if got := payload["status"]; got != "pass" {
			t.Fatalf("status %v, want pass: %v\n%s", got, payload, combined)
		}
	})

	t.Run("unexpected group entry member blocks", func(t *testing.T) {
		t.Parallel()
		payload, combined, _ := ESConfigTLSPrepRulesServiceAccountMeta(t, map[string]string{
			"FAKE_GETENT_GROUP_OUT": "es:x:994:intruder\n",
		})
		if got := payload["status"]; got != "fail" {
			t.Fatalf("status %v, want fail: %v\n%s", got, payload, combined)
		}
		if got := payload["blocker"]; got != true {
			t.Fatalf("broad group blocker = %v, want true", got)
		}
		if got := jsonStringSlice(t, payload["unexpected_group_members"]); !slices.Equal(got, []string{"intruder"}) {
			t.Fatalf("unexpected_group_members = %v, want [intruder]", got)
		}
		errorText, _ := payload["error"].(string)
		if !strings.Contains(errorText, "intruder") {
			t.Fatalf("error %q does not name unexpected group member", errorText)
		}
	})

	t.Run("group entry members split on comma and deduplicated", func(t *testing.T) {
		t.Parallel()
		payload, combined, _ := ESConfigTLSPrepRulesServiceAccountMeta(t, map[string]string{
			"FAKE_GETENT_GROUP_OUT":  "es:x:994:es,es\n",
			"FAKE_GETENT_PASSWD_OUT": "root:x:0:0:root:/root:/bin/bash\n",
		})
		if got := payload["status"]; got != "pass" {
			t.Fatalf("status %v, want pass: %v\n%s", got, payload, combined)
		}
		if got := jsonStringSlice(t, payload["group_entry_members"]); !slices.Equal(got, []string{"es"}) {
			t.Fatalf("group_entry_members = %v, want [es]", got)
		}
		if got := jsonStringSlice(t, payload["primary_group_users"]); len(got) != 0 {
			t.Fatalf("primary_group_users = %v, want none", got)
		}
	})

	t.Run("group entry members are trimmed", func(t *testing.T) {
		t.Parallel()
		payload, combined, _ := ESConfigTLSPrepRulesServiceAccountMeta(t, map[string]string{
			"FAKE_GETENT_GROUP_OUT":  "es:x:994: es , es \n",
			"FAKE_GETENT_PASSWD_OUT": "root:x:0:0:root:/root:/bin/bash\n",
		})
		if got := payload["status"]; got != "pass" {
			t.Fatalf("status %v, want pass: %v\n%s", got, payload, combined)
		}
		if got := jsonStringSlice(t, payload["group_entry_members"]); !slices.Equal(got, []string{"es"}) {
			t.Fatalf("group_entry_members = %v, want [es]", got)
		}
	})

	t.Run("group names from id -nG are deduplicated", func(t *testing.T) {
		t.Parallel()
		payload, combined, _ := ESConfigTLSPrepRulesServiceAccountMeta(t, map[string]string{
			"FAKE_ID_NG_OUT": "es es",
		})
		if got := payload["status"]; got != "pass" {
			t.Fatalf("status %v, want pass: %v\n%s", got, payload, combined)
		}
		if got := jsonStringSlice(t, payload["group_names"]); !slices.Equal(got, []string{"es"}) {
			t.Fatalf("group_names = %v, want [es]", got)
		}
		if got := jsonStringSlice(t, payload["supplementary_groups"]); len(got) != 0 {
			t.Fatalf("supplementary_groups = %v, want none", got)
		}
	})

	t.Run("duplicate passwd entries are deduplicated", func(t *testing.T) {
		t.Parallel()
		payload, combined, _ := ESConfigTLSPrepRulesServiceAccountMeta(t, map[string]string{
			"FAKE_GETENT_PASSWD_OUT": "root:x:0:0:root:/root:/bin/bash\nes:x:994:994::/nonexistent:/usr/sbin/nologin\nes:x:994:994::/nonexistent:/usr/sbin/nologin\n",
		})
		if got := payload["status"]; got != "pass" {
			t.Fatalf("status %v, want pass: %v\n%s", got, payload, combined)
		}
		if got := jsonStringSlice(t, payload["primary_group_users"]); !slices.Equal(got, []string{"es"}) {
			t.Fatalf("primary_group_users = %v, want [es]", got)
		}
	})

	t.Run("wrong primary group fails", func(t *testing.T) {
		t.Parallel()
		payload, combined, _ := ESConfigTLSPrepRulesServiceAccountMeta(t, map[string]string{
			"FAKE_ID_GN_OUT": "users",
			"FAKE_ID_NG_OUT": "es",
		})
		if got := payload["status"]; got != "fail" {
			t.Fatalf("status %v, want fail: %v\n%s", got, payload, combined)
		}
		if got := payload["blocker"]; got != true {
			t.Fatalf("primary group blocker = %v, want true", got)
		}
		errorText, _ := payload["error"].(string)
		if !strings.Contains(errorText, "primary group") {
			t.Fatalf("error %q does not name primary group", errorText)
		}
	})

	t.Run("missing expected group in id -nG fails", func(t *testing.T) {
		t.Parallel()
		payload, combined, _ := ESConfigTLSPrepRulesServiceAccountMeta(t, map[string]string{
			"FAKE_ID_NG_OUT": "users",
		})
		if got := payload["status"]; got != "fail" {
			t.Fatalf("status %v, want fail: %v\n%s", got, payload, combined)
		}
		if got := payload["blocker"]; got != true {
			t.Fatalf("missing group blocker = %v, want true", got)
		}
		errorText, _ := payload["error"].(string)
		if !strings.Contains(errorText, "id -nG") {
			t.Fatalf("error %q does not name id -nG output", errorText)
		}
	})

	t.Run("primary group read failure blocks", func(t *testing.T) {
		t.Parallel()
		payload, combined, _ := ESConfigTLSPrepRulesServiceAccountMeta(t, map[string]string{
			"FAKE_ID_GN_RC":  "1",
			"FAKE_ID_GN_OUT": "",
		})
		if got := payload["status"]; got != "fail" {
			t.Fatalf("status %v, want fail: %v\n%s", got, payload, combined)
		}
		if got := payload["blocker"]; got != true {
			t.Fatalf("primary group read failure blocker = %v, want true", got)
		}
		errorText, _ := payload["error"].(string)
		if !strings.Contains(errorText, "failed to read primary group") {
			t.Fatalf("error %q does not name primary group read failure", errorText)
		}
	})

	t.Run("group list read failure blocks", func(t *testing.T) {
		t.Parallel()
		payload, combined, _ := ESConfigTLSPrepRulesServiceAccountMeta(t, map[string]string{
			"FAKE_ID_NG_RC":  "1",
			"FAKE_ID_NG_OUT": "",
		})
		if got := payload["status"]; got != "fail" {
			t.Fatalf("status %v, want fail: %v\n%s", got, payload, combined)
		}
		if got := payload["blocker"]; got != true {
			t.Fatalf("group list read failure blocker = %v, want true", got)
		}
		errorText, _ := payload["error"].(string)
		if !strings.Contains(errorText, "group list") {
			t.Fatalf("error %q does not name group list read failure", errorText)
		}
	})

	t.Run("supplementary group blocks", func(t *testing.T) {
		t.Parallel()
		payload, combined, _ := ESConfigTLSPrepRulesServiceAccountMeta(t, map[string]string{
			"FAKE_ID_NG_OUT": "es docker",
		})
		if got := payload["status"]; got != "fail" {
			t.Fatalf("status %v, want fail: %v\n%s", got, payload, combined)
		}
		if got := payload["blocker"]; got != true {
			t.Fatalf("supplementary group blocker = %v, want true", got)
		}
		if got := jsonStringSlice(t, payload["supplementary_groups"]); !slices.Equal(got, []string{"docker"}) {
			t.Fatalf("supplementary_groups = %v, want [docker]", got)
		}
		errorText, _ := payload["error"].(string)
		if !strings.Contains(errorText, "docker") {
			t.Fatalf("error %q does not name supplementary group", errorText)
		}
	})

	t.Run("unproved group membership blocks", func(t *testing.T) {
		t.Parallel()
		payload, combined, _ := ESConfigTLSPrepRulesServiceAccountMeta(t, map[string]string{
			"FAKE_GETENT_PASSWD_OUT": "root:x:0:0:root:/root:/bin/bash\n",
		})
		if got := payload["status"]; got != "fail" {
			t.Fatalf("status %v, want fail: %v\n%s", got, payload, combined)
		}
		if got := payload["blocker"]; got != true {
			t.Fatalf("membership blocker = %v, want true", got)
		}
		errorText, _ := payload["error"].(string)
		if !strings.Contains(errorText, "membership") {
			t.Fatalf("error %q does not name membership proof", errorText)
		}
	})
}

func ESConfigTLSPrepRulesCloneMap(t *testing.T, value map[string]any) map[string]any {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal map: %v", err)
	}
	var cloned map[string]any
	if err := json.Unmarshal(data, &cloned); err != nil {
		t.Fatalf("unmarshal map: %v", err)
	}
	return cloned
}

func ESConfigTLSPrepRulesRuntimeConfig() map[string]any {
	return map[string]any{
		"authorization": map[string]any{
			"allowed_spiffe_path_prefixes": []any{"operator/local"},
		},
		"dependencies": map[string]any{
			"artifact_registry": map[string]any{
				"base_url":         "https://127.0.0.1:8442",
				"client_cert_file": "/srv/es/source/ars-cert.pem",
				"client_key_file":  "/srv/es/source/ars-key.pem",
				"root_ca_file":     "/srv/es/source/ars-ca.pem",
				"server_name":      "server.artifact-registry.internal",
				"timeout_seconds":  5,
			},
			"execution_governance": map[string]any{
				"base_url":         "https://127.0.0.1:8443",
				"client_cert_file": "/srv/es/source/egs-cert.pem",
				"client_key_file":  "/srv/es/source/egs-key.pem",
				"root_ca_file":     "/srv/es/source/egs-ca.pem",
				"server_name":      "server.execution-governance.internal",
				"timeout_seconds":  5,
			},
		},
		"execution": map[string]any{
			"results_root_dir":               "/var/lib/es/results",
			"spire_workload_api_socket_path": "/run/spire/agent.sock",
			"staging_root_dir":               "/var/lib/es/staging",
		},
		"http": map[string]any{
			"bind_address": "10.0.0.10",
			"port":         8445,
		},
		"tls": map[string]any{
			"cert_file":      "/srv/es/source/es-server-cert.pem",
			"client_ca_file": "/srv/es/source/server-client-ca.pem",
			"key_file":       "/srv/es/source/es-server-key.pem",
		},
	}
}

func ESConfigTLSPrepRulesRunRuntimeMeta(t *testing.T, config map[string]any) (map[string]any, string, int) {
	t.Helper()
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "es.json")
	writeJSONFile(t, configPath, config)
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.Mkdir(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	env := ESConfigTLSPrepRulesEnv(t, fakeBin, "REMOTE_ALPHA_TEST_BACKUP_ROOT=")
	body := fmt.Sprintf(`remote_alpha_es_config_tls_prep_defaults
remote_alpha_es_config_tls_prep_runtime_meta %q %q`, configPath, configPath)
	stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
	return ESConfigTLSPrepRulesJSON(t, stdout), stdout + stderr, code
}

func TestRemoteAlphaESConfigTLSPrepRulesRuntimeMetadata(t *testing.T) {
	t.Parallel()

	t.Run("valid config maps every dependency path", func(t *testing.T) {
		t.Parallel()
		payload, combined, code := ESConfigTLSPrepRulesRunRuntimeMeta(t, ESConfigTLSPrepRulesRuntimeConfig())
		if code != 0 {
			t.Fatalf("runtime_meta exited %d:\n%s", code, combined)
		}
		if got := payload["status"]; got != "pass" {
			t.Fatalf("runtime_meta status = %v: %v", got, payload)
		}
		if got := payload["log_sink"]; got != "journald/stdout" {
			t.Fatalf("runtime_meta log_sink = %v, want journald/stdout", got)
		}
		if got := payload["health_url"]; got != "https://10.0.0.10:8445/health" {
			t.Fatalf("runtime_meta health_url = %v", got)
		}
		if got := payload["contract_url"]; got != "https://10.0.0.10:8445/v1/executions:contract" {
			t.Fatalf("runtime_meta contract_url = %v", got)
		}
		tls := jsonMap(t, payload["tls"])
		wantTLS := map[string]string{
			"cert_file":      "/srv/es/source/es-server-cert.pem",
			"key_file":       "/srv/es/source/es-server-key.pem",
			"client_ca_file": "/srv/es/source/server-client-ca.pem",
		}
		for key, want := range wantTLS {
			if got := tls[key]; got != want {
				t.Fatalf("runtime_meta tls.%s = %v, want %s", key, got, want)
			}
		}
		wantDeps := map[string]map[string]string{
			"artifact_registry": {
				"base_url":         "https://127.0.0.1:8442",
				"client_cert_file": "/srv/es/source/ars-cert.pem",
				"client_key_file":  "/srv/es/source/ars-key.pem",
				"root_ca_file":     "/srv/es/source/ars-ca.pem",
			},
			"execution_governance": {
				"base_url":         "https://127.0.0.1:8443",
				"client_cert_file": "/srv/es/source/egs-cert.pem",
				"client_key_file":  "/srv/es/source/egs-key.pem",
				"root_ca_file":     "/srv/es/source/egs-ca.pem",
			},
		}
		for name, fields := range wantDeps {
			got := jsonMap(t, payload[name])
			for key, want := range fields {
				if got[key] != want {
					t.Fatalf("runtime_meta %s.%s = %v, want %s", name, key, got[key], want)
				}
			}
		}
		localState := jsonMap(t, payload["local_state_paths"])
		if got := localState["staging_root_dir"]; got != "/var/lib/es/staging" {
			t.Fatalf("staging_root_dir = %v", got)
		}
		if got := localState["results_root_dir"]; got != "/var/lib/es/results" {
			t.Fatalf("results_root_dir = %v", got)
		}
		if got := localState["spire_workload_api_socket_path"]; got != "/run/spire/agent.sock" {
			t.Fatalf("spire socket path = %v", got)
		}
	})

	t.Run("missing config file reports missing", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		configPath := filepath.Join(tmpDir, "missing.json")
		env := ESConfigTLSPrepRulesEnv(t, fakeBin, "REMOTE_ALPHA_TEST_BACKUP_ROOT=")
		body := fmt.Sprintf("remote_alpha_es_config_tls_prep_defaults\nremote_alpha_es_config_tls_prep_runtime_meta %q %q", configPath, configPath)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
		if code != 0 {
			t.Fatalf("missing config runtime_meta exited %d: %q", code, stderr)
		}
		payload := ESConfigTLSPrepRulesJSON(t, stdout)
		if got := payload["status"]; got != "fail" {
			t.Fatalf("missing config status = %v, want fail", got)
		}
		errorText, _ := payload["error"].(string)
		if !strings.Contains(errorText, "does not exist") {
			t.Fatalf("missing config error %q does not say the file does not exist", errorText)
		}
	})

	t.Run("invalid JSON reports failure", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		configPath := filepath.Join(tmpDir, "es.json")
		if err := os.WriteFile(configPath, []byte("{"), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		env := ESConfigTLSPrepRulesEnv(t, fakeBin, "REMOTE_ALPHA_TEST_BACKUP_ROOT=")
		body := fmt.Sprintf("remote_alpha_es_config_tls_prep_defaults\nremote_alpha_es_config_tls_prep_runtime_meta %q %q", configPath, configPath)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
		if code != 0 {
			t.Fatalf("invalid JSON runtime_meta exited %d: %q", code, stderr)
		}
		payload := ESConfigTLSPrepRulesJSON(t, stdout)
		if got := payload["status"]; got != "fail" {
			t.Fatalf("invalid JSON status = %v, want fail", got)
		}
		errorText, _ := payload["error"].(string)
		if !strings.Contains(errorText, "decode") {
			t.Fatalf("invalid JSON error %q does not say decode", errorText)
		}
	})

	clearCases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"tls cert_file", func(cfg map[string]any) {
			delete(jsonMap(t, cfg["tls"]), "cert_file")
		}},
		{"tls key_file", func(cfg map[string]any) {
			delete(jsonMap(t, cfg["tls"]), "key_file")
		}},
		{"tls client_ca_file", func(cfg map[string]any) {
			delete(jsonMap(t, cfg["tls"]), "client_ca_file")
		}},
		{"artifact_registry base_url", func(cfg map[string]any) {
			delete(jsonMap(t, jsonMap(t, cfg["dependencies"])["artifact_registry"]), "base_url")
		}},
		{"artifact_registry client_cert_file", func(cfg map[string]any) {
			delete(jsonMap(t, jsonMap(t, cfg["dependencies"])["artifact_registry"]), "client_cert_file")
		}},
		{"artifact_registry client_key_file", func(cfg map[string]any) {
			delete(jsonMap(t, jsonMap(t, cfg["dependencies"])["artifact_registry"]), "client_key_file")
		}},
		{"artifact_registry root_ca_file", func(cfg map[string]any) {
			delete(jsonMap(t, jsonMap(t, cfg["dependencies"])["artifact_registry"]), "root_ca_file")
		}},
		{"execution_governance base_url", func(cfg map[string]any) {
			delete(jsonMap(t, jsonMap(t, cfg["dependencies"])["execution_governance"]), "base_url")
		}},
		{"execution_governance client_cert_file", func(cfg map[string]any) {
			delete(jsonMap(t, jsonMap(t, cfg["dependencies"])["execution_governance"]), "client_cert_file")
		}},
		{"execution_governance client_key_file", func(cfg map[string]any) {
			delete(jsonMap(t, jsonMap(t, cfg["dependencies"])["execution_governance"]), "client_key_file")
		}},
		{"execution_governance root_ca_file", func(cfg map[string]any) {
			delete(jsonMap(t, jsonMap(t, cfg["dependencies"])["execution_governance"]), "root_ca_file")
		}},
		{"http bind_address", func(cfg map[string]any) {
			delete(jsonMap(t, cfg["http"]), "bind_address")
		}},
		{"http port", func(cfg map[string]any) {
			delete(jsonMap(t, cfg["http"]), "port")
		}},
		{"http non-numeric port", func(cfg map[string]any) {
			jsonMap(t, cfg["http"])["port"] = "not-a-port"
		}},
	}
	for _, item := range clearCases {
		item := item
		t.Run("missing "+item.name, func(t *testing.T) {
			t.Parallel()
			cfg := ESConfigTLSPrepRulesCloneMap(t, ESConfigTLSPrepRulesRuntimeConfig())
			item.mutate(cfg)
			payload, combined, code := ESConfigTLSPrepRulesRunRuntimeMeta(t, cfg)
			if code != 0 {
				t.Fatalf("config without %s runtime_meta exited %d:\n%s", item.name, code, combined)
			}
			if got := payload["status"]; got != "fail" {
				t.Fatalf("config without %s status = %v, want fail: %v\n%s", item.name, got, payload, combined)
			}
			errorText, _ := payload["error"].(string)
			if errorText == "" {
				t.Fatalf("config without %s had empty error", item.name)
			}
			if strings.HasPrefix(item.name, "http ") {
				if got := payload["health_url"]; got != "" {
					t.Fatalf("config without %s produced health_url %v", item.name, got)
				}
			}
		})
	}
}

func TestRemoteAlphaESConfigTLSPrepRulesHealthcheckEnvMetadata(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, fileContent *string, asDirectory bool) (map[string]any, string, int) {
		t.Helper()
		tmpDir := t.TempDir()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		envPath := filepath.Join(tmpDir, "healthcheck.env")
		if asDirectory {
			if err := os.Mkdir(envPath, 0o755); err != nil {
				t.Fatalf("mkdir env path: %v", err)
			}
		} else if fileContent != nil {
			if err := os.WriteFile(envPath, []byte(*fileContent), 0o600); err != nil {
				t.Fatalf("write env file: %v", err)
			}
		}
		env := ESConfigTLSPrepRulesEnv(t, fakeBin, "REMOTE_ALPHA_TEST_BACKUP_ROOT=")
		body := fmt.Sprintf("REMOTE_ALPHA_HEALTHCHECK_ENV_PATH=%q\nremote_alpha_es_config_tls_prep_health_env_meta", envPath)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
		combined := stdout + stderr
		if code != 0 {
			return nil, combined, code
		}
		return ESConfigTLSPrepRulesJSON(t, stdout), combined, code
	}

	t.Run("comments blanks stray lines and spaces are parsed", func(t *testing.T) {
		t.Parallel()
		content := "# healthcheck env\n\n  CA_CERT = /tmp/ca.pem \nOPERATOR_CERT=/tmp/op.pem\nstray line without equals\n OPERATOR_KEY = /tmp/op.key \n"
		payload, combined, code := run(t, &content, false)
		if code != 0 {
			t.Fatalf("health env metadata exited %d: %s", code, combined)
		}
		if got := payload["status"]; got != "pass" {
			t.Fatalf("health env status = %v: %v", got, payload)
		}
		if got := payload["ca_cert"]; got != "/tmp/ca.pem" {
			t.Fatalf("ca_cert = %v, want /tmp/ca.pem", got)
		}
		if got := payload["operator_cert"]; got != "/tmp/op.pem" {
			t.Fatalf("operator_cert = %v, want /tmp/op.pem", got)
		}
		if got := payload["operator_key"]; got != "/tmp/op.key" {
			t.Fatalf("operator_key = %v, want /tmp/op.key", got)
		}
	})

	t.Run("missing file reports missing", func(t *testing.T) {
		t.Parallel()
		payload, combined, code := run(t, nil, false)
		if code != 0 {
			t.Fatalf("missing health env metadata exited %d: %s", code, combined)
		}
		if got := payload["status"]; got != "fail" {
			t.Fatalf("missing health env status = %v, want fail", got)
		}
		errorText, _ := payload["error"].(string)
		if !strings.Contains(errorText, "does not exist") {
			t.Fatalf("missing health env error %q does not say does not exist", errorText)
		}
	})

	t.Run("directory path reports read failure", func(t *testing.T) {
		t.Parallel()
		payload, combined, code := run(t, nil, true)
		if code != 0 {
			t.Fatalf("directory health env metadata exited %d: %s", code, combined)
		}
		if got := payload["status"]; got != "fail" {
			t.Fatalf("directory health env status = %v, want fail", got)
		}
		errorText, _ := payload["error"].(string)
		if !strings.Contains(errorText, "read healthcheck env") {
			t.Fatalf("directory health env error %q does not say read failure", errorText)
		}
	})

	missingCases := []struct {
		name    string
		content string
	}{
		{"CA_CERT", "OPERATOR_CERT=/tmp/op.pem\nOPERATOR_KEY=/tmp/op.key\n"},
		{"OPERATOR_CERT", "CA_CERT=/tmp/ca.pem\nOPERATOR_KEY=/tmp/op.key\n"},
		{"OPERATOR_KEY", "CA_CERT=/tmp/ca.pem\nOPERATOR_CERT=/tmp/op.pem\n"},
	}
	for _, item := range missingCases {
		item := item
		t.Run("missing "+item.name, func(t *testing.T) {
			t.Parallel()
			content := item.content
			payload, combined, code := run(t, &content, false)
			if code != 0 {
				t.Fatalf("missing %s metadata exited %d: %s", item.name, code, combined)
			}
			if got := payload["status"]; got != "fail" {
				t.Fatalf("missing %s status = %v, want fail: %v", item.name, got, payload)
			}
			errorText, _ := payload["error"].(string)
			if !strings.Contains(errorText, "CA_CERT") || !strings.Contains(errorText, "OPERATOR_CERT") || !strings.Contains(errorText, "OPERATOR_KEY") {
				t.Fatalf("missing %s error %q does not name required keys", item.name, errorText)
			}
		})
	}
}

func TestRemoteAlphaESConfigTLSPrepRulesRuntimePathsMustExist(t *testing.T) {
	t.Parallel()

	type ESConfigTLSPrepRulesRuntimePathsCase struct {
		name       string
		meta       string
		field      string
		healthFlag bool
	}
	runtimeFields := []string{
		"binary_path",
		"config_path",
		"tls.cert_file",
		"tls.key_file",
		"tls.client_ca_file",
		"artifact_registry.client_cert_file",
		"artifact_registry.client_key_file",
		"artifact_registry.root_ca_file",
		"execution_governance.client_cert_file",
		"execution_governance.client_key_file",
		"execution_governance.root_ca_file",
	}
	healthFields := []string{"ca_cert", "operator_cert", "operator_key"}

	writePaths := func(t *testing.T) (string, string) {
		t.Helper()
		tmpDir := t.TempDir()
		sourceDir := filepath.Join(tmpDir, "src")
		if err := os.Mkdir(sourceDir, 0o755); err != nil {
			t.Fatalf("mkdir source: %v", err)
		}
		pathFor := func(name string) string {
			return filepath.Join(sourceDir, name+".pem")
		}
		for _, field := range runtimeFields {
			filePath := pathFor(strings.ReplaceAll(field, ".", "-"))
			if err := os.WriteFile(filePath, []byte(field+"\n"), 0o644); err != nil {
				t.Fatalf("write %s: %v", field, err)
			}
		}
		for _, field := range healthFields {
			filePath := pathFor(field)
			if err := os.WriteFile(filePath, []byte(field+"\n"), 0o644); err != nil {
				t.Fatalf("write %s: %v", field, err)
			}
		}
		runtimeMeta := map[string]any{
			"binary_path": filepath.Join(sourceDir, "binary_path.pem"),
			"config_path": filepath.Join(sourceDir, "config_path.pem"),
			"tls": map[string]any{
				"cert_file":      filepath.Join(sourceDir, "tls-cert_file.pem"),
				"key_file":       filepath.Join(sourceDir, "tls-key_file.pem"),
				"client_ca_file": filepath.Join(sourceDir, "tls-client_ca_file.pem"),
			},
			"artifact_registry": map[string]any{
				"client_cert_file": filepath.Join(sourceDir, "artifact_registry-client_cert_file.pem"),
				"client_key_file":  filepath.Join(sourceDir, "artifact_registry-client_key_file.pem"),
				"root_ca_file":     filepath.Join(sourceDir, "artifact_registry-root_ca_file.pem"),
			},
			"execution_governance": map[string]any{
				"client_cert_file": filepath.Join(sourceDir, "execution_governance-client_cert_file.pem"),
				"client_key_file":  filepath.Join(sourceDir, "execution_governance-client_key_file.pem"),
				"root_ca_file":     filepath.Join(sourceDir, "execution_governance-root_ca_file.pem"),
			},
		}
		healthMeta := map[string]any{
			"ca_cert":       filepath.Join(sourceDir, "ca_cert.pem"),
			"operator_cert": filepath.Join(sourceDir, "operator_cert.pem"),
			"operator_key":  filepath.Join(sourceDir, "operator_key.pem"),
		}
		runtimeMetaPath := filepath.Join(tmpDir, "runtime.json")
		healthMetaPath := filepath.Join(tmpDir, "health.json")
		writeJSONFile(t, runtimeMetaPath, runtimeMeta)
		writeJSONFile(t, healthMetaPath, healthMeta)
		return runtimeMetaPath, healthMetaPath
	}

	run := func(t *testing.T, runtimeMetaPath, healthMetaPath string) (string, int) {
		t.Helper()
		env := ESConfigTLSPrepRulesEnv(t, t.TempDir(), "REMOTE_ALPHA_TEST_BACKUP_ROOT=")
		body := fmt.Sprintf("remote_alpha_es_config_tls_prep_verify_runtime_paths %q %q", runtimeMetaPath, healthMetaPath)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
		return stdout + stderr, code
	}

	t.Run("all present passes", func(t *testing.T) {
		t.Parallel()
		runtimeMetaPath, healthMetaPath := writePaths(t)
		output, code := run(t, runtimeMetaPath, healthMetaPath)
		if code != 0 || output != "" {
			t.Fatalf("existing paths refused: exit %d, output %q", code, output)
		}
	})

	selectedRuntimeFields := map[string]bool{
		"tls.cert_file":                         true,
		"tls.key_file":                          true,
		"artifact_registry.root_ca_file":        true,
		"execution_governance.client_cert_file": true,
	}
	var cases []ESConfigTLSPrepRulesRuntimePathsCase
	for _, field := range runtimeFields {
		if !selectedRuntimeFields[field] {
			continue
		}
		cases = append(cases, ESConfigTLSPrepRulesRuntimePathsCase{name: field, meta: "runtime", field: field})
	}
	for _, field := range healthFields {
		cases = append(cases, ESConfigTLSPrepRulesRuntimePathsCase{name: field, meta: "health", field: field, healthFlag: true})
	}
	for _, item := range cases {
		item := item
		t.Run("missing "+item.name, func(t *testing.T) {
			t.Parallel()
			runtimeMetaPath, healthMetaPath := writePaths(t)
			metaPath := runtimeMetaPath
			if item.healthFlag {
				metaPath = healthMetaPath
			}
			payload := readJSONFile(t, metaPath)
			missingPath := filepath.Join(filepath.Dir(metaPath), "missing-"+strings.ReplaceAll(item.field, ".", "-"))
			parts := strings.Split(item.field, ".")
			current := payload
			for len(parts) > 1 {
				current = jsonMap(t, current[parts[0]])
				parts = parts[1:]
			}
			current[parts[0]] = missingPath
			writeJSONFile(t, metaPath, payload)
			output, code := run(t, runtimeMetaPath, healthMetaPath)
			if code == 0 {
				t.Fatalf("missing %s path was accepted:\n%s", item.name, output)
			}
			if !strings.Contains(output, item.field) || !strings.Contains(output, missingPath) {
				t.Fatalf("missing %s refusal %q does not name %s and %s", item.name, output, item.field, missingPath)
			}
		})
	}
}

func TestRemoteAlphaESConfigTLSPrepRulesUnitExecStart(t *testing.T) {
	t.Parallel()

	binaryPath := "/usr/local/lib/execution-substrate/bin/es"
	configPath := "/etc/execution-substrate/es.json"
	cases := []struct {
		name      string
		execStart string
		wantCode  int
		wantIn    string
		notIn     string
	}{
		{
			name:      "valid",
			execStart: fmt.Sprintf("ExecStart={ path=%s ; argv[]=%s -config %s }", binaryPath, binaryPath, configPath),
			wantCode:  0,
		},
		{
			name:      "missing binary",
			execStart: fmt.Sprintf("ExecStart={ argv[]=es -config %s }", configPath),
			wantCode:  1,
			wantIn:    binaryPath,
		},
		{
			name:      "missing config",
			execStart: fmt.Sprintf("ExecStart={ path=%s ; argv[]=%s -config /tmp/other.json }", binaryPath, binaryPath),
			wantCode:  1,
			wantIn:    configPath,
		},
		{
			name:      "empty",
			execStart: "",
			wantCode:  1,
			wantIn:    "failed to read ExecStart",
			notIn:     binaryPath,
		},
	}
	for _, item := range cases {
		item := item
		t.Run(item.name, func(t *testing.T) {
			t.Parallel()
			fakeBin := t.TempDir()
			writeExecutable(t, fakeBin, "systemctl", `#!/bin/sh
printf '%s\n' "${FAKE_EXEC_START:-}"
`)
			env := ESConfigTLSPrepRulesEnv(t, fakeBin,
				"REMOTE_ALPHA_TEST_BACKUP_ROOT=",
				"FAKE_EXEC_START="+item.execStart,
			)
			body := fmt.Sprintf(`REMOTE_ALPHA_SERVICE_NAME=es
REMOTE_ALPHA_BINARY_PATH=%q
REMOTE_ALPHA_CONFIG_PATH=%q
remote_alpha_es_config_tls_prep_assert_unit_execstart`, binaryPath, configPath)
			stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
			combined := stdout + stderr
			if code != item.wantCode {
				t.Fatalf("assert_unit_execstart exit %d, want %d:\n%s", code, item.wantCode, combined)
			}
			if item.wantIn != "" && !strings.Contains(combined, item.wantIn) {
				t.Fatalf("error %q does not name %q", combined, item.wantIn)
			}
			if item.notIn != "" && strings.Contains(combined, item.notIn) {
				t.Fatalf("error %q mentions %q", combined, item.notIn)
			}
		})
	}
}

func TestRemoteAlphaESConfigTLSPrepRulesDedicatedRuntimePathCheck(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, mutate func(map[string]any)) (string, int) {
		t.Helper()
		tmpDir := t.TempDir()
		tlsDir := filepath.Join(tmpDir, "es-tls")
		configPath := filepath.Join(tmpDir, "es.json")
		files := ESConfigTLSPrepRulesTLSFiles(tlsDir)
		runtimeMeta := map[string]any{
			"tls": map[string]any{
				"cert_file":      files[0],
				"key_file":       files[1],
				"client_ca_file": files[2],
			},
			"artifact_registry": map[string]any{
				"client_cert_file": files[3],
				"client_key_file":  files[4],
				"root_ca_file":     files[5],
			},
			"execution_governance": map[string]any{
				"client_cert_file": files[6],
				"client_key_file":  files[7],
				"root_ca_file":     files[8],
			},
		}
		if mutate != nil {
			mutate(runtimeMeta)
		}
		metaPath := filepath.Join(tmpDir, "runtime.json")
		writeJSONFile(t, metaPath, runtimeMeta)
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		env := ESConfigTLSPrepRulesEnv(t, fakeBin, "REMOTE_ALPHA_TEST_BACKUP_ROOT=")
		body := ESConfigTLSPrepRulesPathAssignments(tlsDir, configPath, "es", "es") +
			fmt.Sprintf("\nremote_alpha_es_config_tls_prep_assert_dedicated_runtime_paths %q", metaPath)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
		return stdout + stderr, code
	}
	setWrong := func(group, field, value string) func(map[string]any) {
		return func(runtimeMeta map[string]any) {
			section := runtimeMeta[group].(map[string]any)
			section[field] = value
		}
	}

	t.Run("valid dedicated paths pass", func(t *testing.T) {
		t.Parallel()
		output, code := run(t, nil)
		if code != 0 || output != "" {
			t.Fatalf("valid dedicated paths refused: exit %d, output %q", code, output)
		}
	})

	rows := []struct {
		name  string
		group string
		field string
		want  string
	}{
		{"tls cert", "tls", "cert_file", "es-server-cert.pem"},
		{"tls key", "tls", "key_file", "es-server-key.pem"},
		{"tls client ca", "tls", "client_ca_file", "server-client-ca.pem"},
		{"ARS client cert", "artifact_registry", "client_cert_file", "artifact-registry-client-cert.pem"},
		{"ARS client key", "artifact_registry", "client_key_file", "artifact-registry-client-key.pem"},
		{"ARS root ca", "artifact_registry", "root_ca_file", "artifact-registry-root-ca.pem"},
		{"EGS client cert", "execution_governance", "client_cert_file", "execution-governance-client-cert.pem"},
		{"EGS client key", "execution_governance", "client_key_file", "execution-governance-client-key.pem"},
		{"EGS root ca", "execution_governance", "root_ca_file", "execution-governance-root-ca.pem"},
	}
	for _, item := range rows {
		item := item
		t.Run("wrong "+item.name, func(t *testing.T) {
			t.Parallel()
			output, code := run(t, setWrong(item.group, item.field, "/wrong/"+item.want))
			if code == 0 {
				t.Fatalf("wrong %s path was accepted: %q", item.name, output)
			}
			if !strings.Contains(output, item.want) {
				t.Fatalf("wrong %s error %q does not name expected path %s", item.name, output, item.want)
			}
		})
	}
}

func TestRemoteAlphaESConfigTLSPrepRulesEnsureGroupAndUser(t *testing.T) {
	t.Parallel()

	t.Run("existing group does not call groupadd", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		ESConfigTLSPrepRulesInstallAccountMetaStandIns(t, fakeBin)
		logPath := filepath.Join(tmpDir, "groupadd.log")
		writeExecutable(t, fakeBin, "groupadd", fmt.Sprintf(`#!/bin/sh
printf 'groupadd %%s\n' "$*" >> %q
exit 0
`, logPath))
		env := ESConfigTLSPrepRulesEnv(t, fakeBin, "REMOTE_ALPHA_TEST_BACKUP_ROOT=")
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, "REMOTE_ALPHA_PREP_GROUP=es\nremote_alpha_es_config_tls_prep_ensure_group")
		if code != 0 || stdout != "" || stderr != "" {
			t.Fatalf("ensure_group existing group: exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
		if got := readIfExists(logPath); got != "<missing>" {
			t.Fatalf("existing group was created anyway: %s", got)
		}
	})

	t.Run("missing group creates system group", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		ESConfigTLSPrepRulesInstallAccountMetaStandIns(t, fakeBin)
		logPath := filepath.Join(tmpDir, "groupadd.log")
		writeExecutable(t, fakeBin, "groupadd", fmt.Sprintf(`#!/bin/sh
printf 'groupadd %%s\n' "$*" >> %q
exit 0
`, logPath))
		env := ESConfigTLSPrepRulesEnv(t, fakeBin,
			"REMOTE_ALPHA_TEST_BACKUP_ROOT=",
			"FAKE_GETENT_GROUP_RC=2",
			"FAKE_GETENT_GROUP_OUT=",
		)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, "REMOTE_ALPHA_PREP_GROUP=es\nremote_alpha_es_config_tls_prep_ensure_group")
		if code != 0 {
			t.Fatalf("ensure_group missing group exited %d: %s%s", code, stdout, stderr)
		}
		if got := strings.TrimSpace(mustRead(t, logPath)); got != "groupadd --system es" {
			t.Fatalf("groupadd call = %q, want groupadd --system es", got)
		}
	})

	t.Run("existing narrow user does not call useradd and cleans temp file", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		sandbox := filepath.Join(tmpDir, "tmp")
		if err := os.Mkdir(sandbox, 0o755); err != nil {
			t.Fatalf("mkdir sandbox: %v", err)
		}
		ESConfigTLSPrepRulesInstallAccountMetaStandIns(t, fakeBin)
		ESConfigTLSPrepRulesWriteMktempStandIn(t, fakeBin, sandbox)
		logPath := filepath.Join(tmpDir, "useradd.log")
		writeExecutable(t, fakeBin, "useradd", fmt.Sprintf(`#!/bin/sh
printf 'useradd %%s\n' "$*" >> %q
exit 0
`, logPath))
		env := ESConfigTLSPrepRulesEnv(t, fakeBin,
			"REMOTE_ALPHA_TEST_BACKUP_ROOT=",
			"TMPDIR="+sandbox,
			"FAKE_GETENT_GROUP_RC=0",
			"FAKE_GETENT_GROUP_OUT=es:x:994:\n",
			"FAKE_GETENT_PASSWD_RC=0",
			"FAKE_GETENT_PASSWD_OUT=root:x:0:0:root:/root:/bin/bash\nes:x:994:994::/nonexistent:/usr/sbin/nologin\n",
			"FAKE_ID_UID_RC=0",
			"FAKE_ID_UID_OUT=994",
			"FAKE_ID_GN_RC=0",
			"FAKE_ID_GN_OUT=es",
			"FAKE_ID_NG_RC=0",
			"FAKE_ID_NG_OUT=es",
		)
		body := `REMOTE_ALPHA_PREP_USER=es
REMOTE_ALPHA_PREP_GROUP=es
remote_alpha_es_config_tls_prep_ensure_user`
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
		if code != 0 {
			t.Fatalf("ensure_user existing narrow exited %d: %s%s", code, stdout, stderr)
		}
		if got := readIfExists(logPath); got != "<missing>" {
			t.Fatalf("existing user was created anyway: %s", got)
		}
		entries, err := os.ReadDir(sandbox)
		if err != nil {
			t.Fatalf("read sandbox: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("ensure_user left temp files behind: %v", entries)
		}
	})

	t.Run("existing broad user fails and cleans temp file", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		sandbox := filepath.Join(tmpDir, "tmp")
		if err := os.Mkdir(sandbox, 0o755); err != nil {
			t.Fatalf("mkdir sandbox: %v", err)
		}
		ESConfigTLSPrepRulesInstallAccountMetaStandIns(t, fakeBin)
		ESConfigTLSPrepRulesWriteMktempStandIn(t, fakeBin, sandbox)
		writeExecutable(t, fakeBin, "useradd", "#!/bin/sh\nexit 0\n")
		env := ESConfigTLSPrepRulesEnv(t, fakeBin,
			"REMOTE_ALPHA_TEST_BACKUP_ROOT=",
			"TMPDIR="+sandbox,
			"FAKE_GETENT_GROUP_RC=0",
			"FAKE_GETENT_GROUP_OUT=es:x:994:\n",
			"FAKE_GETENT_PASSWD_RC=0",
			"FAKE_GETENT_PASSWD_OUT=root:x:0:0:root:/root:/bin/bash\nes:x:994:994::/nonexistent:/usr/sbin/nologin\n",
			"FAKE_ID_UID_RC=0",
			"FAKE_ID_UID_OUT=994",
			"FAKE_ID_GN_RC=0",
			"FAKE_ID_GN_OUT=es",
			"FAKE_ID_NG_RC=0",
			"FAKE_ID_NG_OUT=es docker",
		)
		body := `REMOTE_ALPHA_PREP_USER=es
REMOTE_ALPHA_PREP_GROUP=es
remote_alpha_es_config_tls_prep_ensure_user`
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
		combined := stdout + stderr
		if code == 0 {
			t.Fatalf("broad existing user was accepted:\n%s", combined)
		}
		if !strings.Contains(combined, "supplementary groups present: docker") {
			t.Fatalf("broad existing user refusal %q does not name docker supplementary group", combined)
		}
		entries, err := os.ReadDir(sandbox)
		if err != nil {
			t.Fatalf("read sandbox: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("ensure_user failure left temp files behind: %v", entries)
		}
	})

	t.Run("new user uses found nologin and narrow arguments", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		ESConfigTLSPrepRulesInstallAccountMetaStandIns(t, fakeBin)
		writeExecutable(t, fakeBin, "nologin", "#!/bin/sh\nexit 1\n")
		logPath := filepath.Join(tmpDir, "useradd.log")
		writeExecutable(t, fakeBin, "useradd", fmt.Sprintf(`#!/bin/sh
printf 'useradd %%s\n' "$*" >> %q
exit 0
`, logPath))
		env := ESConfigTLSPrepRulesEnv(t, fakeBin,
			"REMOTE_ALPHA_TEST_BACKUP_ROOT=",
			"FAKE_ID_UID_RC=1",
			"FAKE_ID_UID_OUT=",
		)
		body := `REMOTE_ALPHA_PREP_USER=es
REMOTE_ALPHA_PREP_GROUP=es
remote_alpha_es_config_tls_prep_ensure_user`
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
		if code != 0 {
			t.Fatalf("ensure_user new user exited %d: %s%s", code, stdout, stderr)
		}
		want := fmt.Sprintf("useradd --system --gid es --home-dir /nonexistent --no-create-home --shell %s es", filepath.Join(fakeBin, "nologin"))
		if got := strings.TrimSpace(mustRead(t, logPath)); got != want {
			t.Fatalf("useradd call = %q, want %q", got, want)
		}
	})

	t.Run("new user falls back to usr sbin nologin", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		writeExecutable(t, fakeBin, "id", `#!/bin/sh
exit 1
`)
		logPath := filepath.Join(tmpDir, "useradd.log")
		writeExecutable(t, fakeBin, "useradd", fmt.Sprintf(`#!/bin/sh
printf 'useradd %%s\n' "$*" >> %q
exit 0
`, logPath))
		env := ESConfigTLSPrepRulesEnv(t, fakeBin,
			"PATH="+fakeBin,
			"REMOTE_ALPHA_TEST_BACKUP_ROOT=",
		)
		body := `REMOTE_ALPHA_PREP_USER=es
REMOTE_ALPHA_PREP_GROUP=es
remote_alpha_es_config_tls_prep_ensure_user`
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
		if code != 0 {
			t.Fatalf("ensure_user fallback exited %d: %s%s", code, stdout, stderr)
		}
		want := "useradd --system --gid es --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin es"
		if got := strings.TrimSpace(mustRead(t, logPath)); got != want {
			t.Fatalf("useradd fallback call = %q, want %q", got, want)
		}
	})
}

func ESConfigTLSPrepRulesSHA256(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func ESConfigTLSPrepRulesOwnerGroup(t *testing.T, path string) (string, string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("stat %s: unexpected stat type %T", path, info.Sys())
	}
	current, err := user.Current()
	if err != nil {
		t.Fatalf("current user: %v", err)
	}
	ownerName := current.Username
	if found, err := user.LookupId(strconv.FormatUint(uint64(stat.Uid), 10)); err == nil {
		ownerName = found.Username
	}
	groupName := strconv.FormatUint(uint64(stat.Gid), 10)
	if found, err := user.LookupGroupId(strconv.FormatUint(uint64(stat.Gid), 10)); err == nil {
		groupName = found.Name
	}
	return ownerName, groupName
}

func TestRemoteAlphaESConfigTLSPrepRulesBackupSnapshot(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	sourceDir := filepath.Join(tmpDir, "source-tls")
	if err := os.Mkdir(sourceDir, 0o755); err != nil {
		t.Fatalf("mkdir source tls: %v", err)
	}
	sourceFields := []string{
		"tls.cert_file",
		"tls.key_file",
		"tls.client_ca_file",
		"artifact_registry.client_cert_file",
		"artifact_registry.client_key_file",
		"artifact_registry.root_ca_file",
		"execution_governance.client_cert_file",
		"execution_governance.client_key_file",
		"execution_governance.root_ca_file",
	}
	sourcePaths := map[string]string{}
	modes := []os.FileMode{0o640, 0o600, 0o640, 0o600, 0o640, 0o600, 0o640, 0o600, 0o640}
	for index, field := range sourceFields {
		path := filepath.Join(sourceDir, strings.ReplaceAll(field, ".", "_")+".pem")
		content := fmt.Sprintf("content-%d-%s\n", index, field)
		if err := os.WriteFile(path, []byte(content), modes[index]); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		if err := os.Chmod(path, modes[index]); err != nil {
			t.Fatalf("chmod %s: %v", path, err)
		}
		sourcePaths[field] = path
	}
	runtimeMeta := map[string]any{
		"tls": map[string]any{
			"cert_file":      sourcePaths["tls.cert_file"],
			"key_file":       sourcePaths["tls.key_file"],
			"client_ca_file": sourcePaths["tls.client_ca_file"],
		},
		"artifact_registry": map[string]any{
			"client_cert_file": sourcePaths["artifact_registry.client_cert_file"],
			"client_key_file":  sourcePaths["artifact_registry.client_key_file"],
			"root_ca_file":     sourcePaths["artifact_registry.root_ca_file"],
		},
		"execution_governance": map[string]any{
			"client_cert_file": sourcePaths["execution_governance.client_cert_file"],
			"client_key_file":  sourcePaths["execution_governance.client_key_file"],
			"root_ca_file":     sourcePaths["execution_governance.root_ca_file"],
		},
	}
	runtimeMetaPath := filepath.Join(tmpDir, "source-runtime.json")
	writeJSONFile(t, runtimeMetaPath, runtimeMeta)
	configPath := filepath.Join(tmpDir, "es.json")
	originalConfig := []byte("{\r\n  \"tls\": {\"cert_file\": \"old\"}\r\n}\r\n")
	if err := os.WriteFile(configPath, originalConfig, 0o600); err != nil {
		t.Fatalf("write source config: %v", err)
	}
	preAccountPath := filepath.Join(tmpDir, "pre-account.json")
	writeJSONFile(t, preAccountPath, map[string]any{
		"status":                   "present",
		"user_exists":              true,
		"group_exists":             false,
		"would_create_user":        false,
		"would_create_group":       true,
		"narrow_dedicated_account": true,
	})
	preServicePath := filepath.Join(tmpDir, "pre-service.json")
	writeJSONFile(t, preServicePath, map[string]any{
		"service":         "es",
		"user":            "svc-user",
		"group":           "svc-group",
		"effective_user":  "eu",
		"effective_group": "eg",
		"active_state":    "active",
		"sub_state":       "running",
	})
	backupRoot := filepath.Join(tmpDir, "backups")
	tlsDir := filepath.Join(tmpDir, "es-tls")
	timestamp := "20260425T121314Z"

	run := func(t *testing.T, backupMetaPath string) map[string]any {
		t.Helper()
		env := ESConfigTLSPrepRulesEnv(t, t.TempDir(), "REMOTE_ALPHA_TEST_BACKUP_ROOT=")
		body := fmt.Sprintf(`REMOTE_ALPHA_PREP_USER=prepuser
REMOTE_ALPHA_PREP_GROUP=prepgroup
REMOTE_ALPHA_CONFIG_PATH=%q
REMOTE_ALPHA_TLS_DIR=%q
remote_alpha_es_config_tls_prep_backup_root_dir=%q
REMOTE_ALPHA_TEST_BACKUP_TIMESTAMP=%q
remote_alpha_es_config_tls_prep_create_backup_snapshot %q %q %q %q %q`,
			configPath, tlsDir, backupRoot, timestamp, backupMetaPath, runtimeMetaPath,
			configPath, preAccountPath, preServicePath)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
		if code != 0 {
			t.Fatalf("create_backup_snapshot exited %d: %s%s", code, stdout, stderr)
		}
		return readJSONFile(t, backupMetaPath)
	}

	firstMetaPath := filepath.Join(tmpDir, "backup-meta-later.json")
	backup := run(t, firstMetaPath)
	backupPath, _ := backup["path"].(string)
	if backupPath == "" || !strings.HasPrefix(backupPath, backupRoot+string(os.PathSeparator)) {
		t.Fatalf("backup path %q not under %q", backupPath, backupRoot)
	}
	if got := backup["status"]; got != "created" {
		t.Fatalf("backup status = %v, want created", got)
	}
	if got := backup["created"]; got != true {
		t.Fatalf("backup created = %v, want true", got)
	}
	if got := backup["parent_dir"]; got != backupRoot {
		t.Fatalf("backup parent_dir = %v, want %q", got, backupRoot)
	}
	if !strings.HasPrefix(filepath.Base(backupPath), "es-config-tls-prep-"+timestamp+"-") {
		t.Fatalf("backup folder %q does not carry the timestamp prefix", backupPath)
	}
	configCopyPath := filepath.Join(backupPath, "es.json")
	manifestPath := filepath.Join(backupPath, "pre-apply-snapshot.json")
	if got := backup["pre_apply_config_copy"]; got != configCopyPath {
		t.Fatalf("pre_apply_config_copy = %v, want %q", got, configCopyPath)
	}
	if got := backup["snapshot_manifest_path"]; got != manifestPath {
		t.Fatalf("snapshot_manifest_path = %v, want %q", got, manifestPath)
	}
	if got := backup["pre_apply_config_path"]; got != configPath {
		t.Fatalf("pre_apply_config_path = %v, want %q", got, configPath)
	}
	copied, err := os.ReadFile(configCopyPath)
	if err != nil {
		t.Fatalf("read backup config copy: %v", err)
	}
	if string(copied) != string(originalConfig) {
		t.Fatalf("backup config copy bytes changed:\n got %q\nwant %q", copied, originalConfig)
	}
	manifest := readJSONFile(t, manifestPath)
	if got := manifest["status"]; got != "created" {
		t.Fatalf("snapshot manifest status = %v, want created: %v", got, manifest)
	}
	if got := manifest["path"]; got != backupPath {
		t.Fatalf("snapshot manifest path = %v, want %q", got, backupPath)
	}
	entries, ok := backup["pre_apply_source_tls"].([]any)
	if !ok || len(entries) != len(sourceFields) {
		t.Fatalf("pre_apply_source_tls = %T %v, want %d entries", backup["pre_apply_source_tls"], backup["pre_apply_source_tls"], len(sourceFields))
	}
	for index, field := range sourceFields {
		entry := jsonMap(t, entries[index])
		wantField := field
		if strings.HasPrefix(field, "artifact_registry.") || strings.HasPrefix(field, "execution_governance.") {
			wantField = "dependencies." + field
		}
		if got := entry["field"]; got != wantField {
			t.Fatalf("pre_apply_source_tls[%d].field = %v, want %s", index, got, wantField)
		}
		path := sourcePaths[field]
		if got := entry["path"]; got != path {
			t.Fatalf("pre_apply_source_tls[%s].path = %v, want %s", field, got, path)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if got := entry["mode"]; got != fmt.Sprintf("%04o", info.Mode().Perm()) {
			t.Fatalf("pre_apply_source_tls[%s].mode = %v", field, got)
		}
		if got := entry["size_bytes"]; got != float64(len(fmt.Sprintf("content-%d-%s\n", index, field))) {
			t.Fatalf("pre_apply_source_tls[%s].size_bytes = %v", field, got)
		}
		if got := entry["sha256"]; got != ESConfigTLSPrepRulesSHA256(t, path) {
			t.Fatalf("pre_apply_source_tls[%s].sha256 = %v, want file content hash", field, got)
		}
		wantOwner, wantGroup := ESConfigTLSPrepRulesOwnerGroup(t, path)
		if got := entry["owner"]; got != wantOwner {
			t.Fatalf("pre_apply_source_tls[%s].owner = %v, want %s", field, got, wantOwner)
		}
		if got := entry["group"]; got != wantGroup {
			t.Fatalf("pre_apply_source_tls[%s].group = %v, want %s", field, got, wantGroup)
		}
	}
	preAccount := jsonMap(t, backup["pre_apply_prep_account"])
	wantAccount := map[string]any{
		"user":               "prepuser",
		"group":              "prepgroup",
		"status":             "present",
		"user_exists":        true,
		"group_exists":       false,
		"would_create_user":  false,
		"would_create_group": true,
	}
	for key, want := range wantAccount {
		if got := preAccount[key]; got != want {
			t.Fatalf("pre_apply_prep_account.%s = %v, want %v", key, got, want)
		}
	}
	preService := jsonMap(t, backup["pre_apply_service"])
	wantService := map[string]any{
		"name":            "es",
		"user":            "svc-user",
		"group":           "svc-group",
		"effective_user":  "eu",
		"effective_group": "eg",
		"active_state":    "active",
		"sub_state":       "running",
	}
	for key, want := range wantService {
		if got := preService[key]; got != want {
			t.Fatalf("pre_apply_service.%s = %v, want %v", key, got, want)
		}
	}
	notes := jsonStringSlice(t, backup["rollback_notes"])
	joinedNotes := strings.Join(notes, "\n")
	for _, want := range []string{
		"Restore " + configPath + " from " + configCopyPath + " before restarting es.service.",
		"Use " + manifestPath,
		"verify the pre-apply source TLS paths",
		tlsDir,
		"Keep es.service User=/Group= unchanged during rollback; this slice does not de-root ES.",
		"pre-existing",
		"prepuser:prepgroup",
	} {
		if !strings.Contains(joinedNotes, want) {
			t.Fatalf("rollback notes missing %q:\n%s", want, joinedNotes)
		}
	}
	if strings.Contains(joinedNotes, "absent before apply") {
		t.Fatalf("rollback notes called a pre-existing account absent:\n%s", joinedNotes)
	}

	secondMetaPath := filepath.Join(tmpDir, "backup-meta-second.json")
	second := run(t, secondMetaPath)
	secondPath, _ := second["path"].(string)
	if secondPath == "" || secondPath == backupPath {
		t.Fatalf("second backup into an existing backup root failed or reused %q (got %q)", backupPath, secondPath)
	}
	secondManifest := readJSONFile(t, filepath.Join(secondPath, "pre-apply-snapshot.json"))
	if got := secondManifest["path"]; got != secondPath {
		t.Fatalf("second snapshot manifest path = %v, want %q", got, secondPath)
	}
}

func TestRemoteAlphaESConfigTLSPrepRulesBackupTimestamp(t *testing.T) {
	t.Parallel()

	env := ESConfigTLSPrepRulesEnv(t, t.TempDir(),
		"REMOTE_ALPHA_TEST_BACKUP_ROOT=",
		"TZ=Etc/GMT-12",
	)
	stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, "remote_alpha_es_config_tls_prep_backup_timestamp")
	if code != 0 || stderr != "" {
		t.Fatalf("backup_timestamp exited %d, stderr %q, stdout %q", code, stderr, stdout)
	}
	value := strings.TrimSpace(stdout)
	pattern := regexp.MustCompile(`^\d{8}T\d{6}Z$`)
	if !pattern.MatchString(value) {
		t.Fatalf("default backup timestamp %q is not YYYYMMDDTHHMMSSZ", value)
	}
	parsed, err := time.Parse("20060102T150405Z", value)
	if err != nil {
		t.Fatalf("parse default backup timestamp %q: %v", value, err)
	}
	if delta := time.Since(parsed); delta < -2*time.Minute || delta > 2*time.Minute {
		t.Fatalf("default backup timestamp %q is not UTC now (delta %v)", value, delta)
	}
}

func TestRemoteAlphaESConfigTLSPrepRulesPrepareTLSMaterial(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	sourceDir := filepath.Join(tmpDir, "source")
	if err := os.Mkdir(sourceDir, 0o755); err != nil {
		t.Fatalf("mkdir source: %v", err)
	}
	pairs := []struct {
		field       string
		destEnvPath string
		destName    string
	}{
		{"tls.cert_file", "server-cert", "es-server-cert.pem"},
		{"tls.key_file", "server-key", "es-server-key.pem"},
		{"tls.client_ca_file", "server-client-ca", "server-client-ca.pem"},
		{"artifact_registry.client_cert_file", "ars-client-cert", "artifact-registry-client-cert.pem"},
		{"artifact_registry.client_key_file", "ars-client-key", "artifact-registry-client-key.pem"},
		{"artifact_registry.root_ca_file", "ars-root-ca", "artifact-registry-root-ca.pem"},
		{"execution_governance.client_cert_file", "egs-client-cert", "execution-governance-client-cert.pem"},
		{"execution_governance.client_key_file", "egs-client-key", "execution-governance-client-key.pem"},
		{"execution_governance.root_ca_file", "egs-root-ca", "execution-governance-root-ca.pem"},
	}
	sourcePaths := map[string]string{}
	for _, pair := range pairs {
		path := filepath.Join(sourceDir, pair.destEnvPath+".src")
		if err := os.WriteFile(path, []byte("source:"+pair.field+"\n"), 0o600); err != nil {
			t.Fatalf("write source %s: %v", pair.field, err)
		}
		sourcePaths[pair.field] = path
	}
	runtimeMeta := map[string]any{
		"tls": map[string]any{
			"cert_file":      sourcePaths["tls.cert_file"],
			"key_file":       sourcePaths["tls.key_file"],
			"client_ca_file": sourcePaths["tls.client_ca_file"],
		},
		"artifact_registry": map[string]any{
			"client_cert_file": sourcePaths["artifact_registry.client_cert_file"],
			"client_key_file":  sourcePaths["artifact_registry.client_key_file"],
			"root_ca_file":     sourcePaths["artifact_registry.root_ca_file"],
		},
		"execution_governance": map[string]any{
			"client_cert_file": sourcePaths["execution_governance.client_cert_file"],
			"client_key_file":  sourcePaths["execution_governance.client_key_file"],
			"root_ca_file":     sourcePaths["execution_governance.root_ca_file"],
		},
	}
	runtimeMetaPath := filepath.Join(tmpDir, "runtime.json")
	writeJSONFile(t, runtimeMetaPath, runtimeMeta)
	tlsDir := filepath.Join(tmpDir, "missing-parent", "nested", "es-tls")
	configPath := filepath.Join(tmpDir, "es.json")
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.Mkdir(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	logPath := filepath.Join(tmpDir, "ownership.log")
	ESConfigTLSPrepRulesWriteLoggingOwnershipCommands(t, fakeBin, logPath)
	expectedGID := os.Getgid()
	getentScript := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "group" ] && [ "$2" = "es" ]; then
  echo 'es:x:%d:'
  exit 0
fi
exit 2
`, expectedGID)
	writeExecutable(t, fakeBin, "getent", getentScript)
	env := ESConfigTLSPrepRulesEnv(t, fakeBin, "REMOTE_ALPHA_TEST_BACKUP_ROOT=")
	body := ESConfigTLSPrepRulesPathAssignments(tlsDir, configPath, "es", "es") +
		fmt.Sprintf("\nremote_alpha_es_config_tls_prep_prepare_tls_material %q", runtimeMetaPath)
	stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
	if code != 0 {
		t.Fatalf("prepare_tls_material exited %d: %s%s", code, stdout, stderr)
	}
	destPaths := ESConfigTLSPrepRulesTLSFiles(tlsDir)
	byDest := map[string]string{}
	for index, pair := range pairs {
		dest := destPaths[index]
		if !strings.HasSuffix(dest, pair.destName) {
			t.Fatalf("dest path %q does not end with %q", dest, pair.destName)
		}
		byDest[pair.field] = dest
		want, err := os.ReadFile(sourcePaths[pair.field])
		if err != nil {
			t.Fatalf("read source %s: %v", pair.field, err)
		}
		got, err := os.ReadFile(dest)
		if err != nil {
			t.Fatalf("read dest %s: %v", dest, err)
		}
		if string(got) != string(want) {
			t.Fatalf("dest %s content = %q, want source %s content %q", dest, got, pair.field, want)
		}
		state := rootPathStat(t, dest)
		if state.mode != 0o640 || state.gid != expectedGID {
			t.Fatalf("dest %s mode %04o gid %d, want 0640 and gid %d", dest, state.mode, state.gid, expectedGID)
		}
	}
	expectedCalls := []string{
		"chown root:es " + tlsDir,
		"chmod 0710 " + tlsDir,
	}
	if got := strings.Split(strings.TrimSpace(mustRead(t, logPath)), "\n"); !slices.Equal(got, expectedCalls) {
		t.Fatalf("TLS material ownership calls:\n got %q\nwant %q", got, expectedCalls)
	}

	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatalf("clear ownership log: %v", err)
	}
	for _, pair := range pairs {
		path := sourcePaths[pair.field]
		if err := os.WriteFile(path, []byte("updated:"+pair.field+"\n"), 0o600); err != nil {
			t.Fatalf("update source %s: %v", pair.field, err)
		}
	}
	stdout, stderr, code = ESConfigTLSPrepRulesRun(t, env, body)
	if code != 0 {
		t.Fatalf("prepare_tls_material reuse exited %d: %s%s", code, stdout, stderr)
	}
	for _, pair := range pairs {
		dest := byDest[pair.field]
		got, err := os.ReadFile(dest)
		if err != nil {
			t.Fatalf("read reused dest %s: %v", dest, err)
		}
		if string(got) != "updated:"+pair.field+"\n" {
			t.Fatalf("reused dest %s content = %q, want updated source", dest, got)
		}
		state := rootPathStat(t, dest)
		if state.mode != 0o640 || state.gid != expectedGID {
			t.Fatalf("reused dest %s mode %04o gid %d, want 0640 and gid %d", dest, state.mode, state.gid, expectedGID)
		}
	}
	if got := strings.Split(strings.TrimSpace(mustRead(t, logPath)), "\n"); !slices.Equal(got, expectedCalls) {
		t.Fatalf("TLS material reuse ownership calls:\n got %q\nwant %q", got, expectedCalls)
	}
}

func ESConfigTLSPrepRulesRenderSourceConfig() map[string]any {
	return map[string]any{
		"authorization": map[string]any{
			"allowed_spiffe_path_prefixes": []any{"operator/local"},
		},
		"dependencies": map[string]any{
			"artifact_registry": map[string]any{
				"base_url":         "https://127.0.0.1:8442",
				"client_cert_file": "/etc/old/ars-cert.pem",
				"client_key_file":  "/etc/old/ars-key.pem",
				"root_ca_file":     "/etc/old/ars-ca.pem",
				"server_name":      "server.artifact-registry.internal",
				"timeout_seconds":  5,
			},
			"execution_governance": map[string]any{
				"base_url":         "https://127.0.0.1:8443",
				"client_cert_file": "/etc/old/egs-cert.pem",
				"client_key_file":  "/etc/old/egs-key.pem",
				"root_ca_file":     "/etc/old/egs-ca.pem",
				"server_name":      "server.execution-governance.internal",
				"timeout_seconds":  5,
			},
		},
		"execution": map[string]any{
			"base_image":                     "alpine:3.20",
			"results_root_dir":               "/var/lib/es/results",
			"spire_workload_api_socket_path": "/run/spire/agent.sock",
			"staging_root_dir":               "/var/lib/es/staging",
		},
		"http": map[string]any{
			"bind_address": "10.0.0.10",
			"port":         8445,
		},
		"other": "keep-me",
		"tls": map[string]any{
			"cert_file":      "/etc/old/es-server-cert.pem",
			"client_ca_file": "/etc/old/server-client-ca.pem",
			"key_file":       "/etc/old/es-server-key.pem",
			"min_version":    "TLS1.3",
			"server_name":    "es.internal",
		},
	}
}

func TestRemoteAlphaESConfigTLSPrepRulesRenderAndRewriteConfig(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	tlsDir := filepath.Join(tmpDir, "es-tls")
	configPath := filepath.Join(tmpDir, "es.json")
	writeJSONFile(t, configPath, ESConfigTLSPrepRulesRenderSourceConfig())
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.Mkdir(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	logPath := filepath.Join(tmpDir, "ownership.log")
	ESConfigTLSPrepRulesWriteLoggingOwnershipCommands(t, fakeBin, logPath)
	expectedGID := os.Getgid()
	writeExecutable(t, fakeBin, "getent", fmt.Sprintf(`#!/bin/sh
if [ "$1" = "group" ] && [ "$2" = "es" ]; then
  echo 'es:x:%d:'
  exit 0
fi
exit 2
`, expectedGID))
	env := ESConfigTLSPrepRulesEnv(t, fakeBin, "REMOTE_ALPHA_TEST_BACKUP_ROOT=")
	destPaths := ESConfigTLSPrepRulesTLSFiles(tlsDir)
	sourceConfig := mustRead(t, configPath)

	body := ESConfigTLSPrepRulesPathAssignments(tlsDir, configPath, "es", "es") +
		fmt.Sprintf("\nremote_alpha_es_config_tls_prep_render_rewritten_config %q", configPath)
	stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
	if code != 0 {
		t.Fatalf("render_rewritten_config exited %d: %s%s", code, stdout, stderr)
	}
	if got := mustRead(t, configPath); got != sourceConfig {
		t.Fatalf("render_rewritten_config changed its source config:\n got %q\nwant %q", got, sourceConfig)
	}
	renderedText := strings.TrimSpace(stdout) + "\n"
	rendered := ESConfigTLSPrepRulesJSON(t, stdout)
	tls := jsonMap(t, rendered["tls"])
	if got := tls["cert_file"]; got != destPaths[0] {
		t.Fatalf("rendered tls.cert_file = %v, want %s", got, destPaths[0])
	}
	if got := tls["key_file"]; got != destPaths[1] {
		t.Fatalf("rendered tls.key_file = %v, want %s", got, destPaths[1])
	}
	if got := tls["client_ca_file"]; got != destPaths[2] {
		t.Fatalf("rendered tls.client_ca_file = %v, want %s", got, destPaths[2])
	}
	if got := tls["min_version"]; got != "TLS1.3" {
		t.Fatalf("rendered tls.min_version = %v, want TLS1.3", got)
	}
	if got := tls["server_name"]; got != "es.internal" {
		t.Fatalf("rendered tls.server_name = %v, want es.internal", got)
	}
	deps := jsonMap(t, rendered["dependencies"])
	ars := jsonMap(t, deps["artifact_registry"])
	if got := ars["client_cert_file"]; got != destPaths[3] {
		t.Fatalf("rendered ARS client_cert_file = %v, want %s", got, destPaths[3])
	}
	if got := ars["client_key_file"]; got != destPaths[4] {
		t.Fatalf("rendered ARS client_key_file = %v, want %s", got, destPaths[4])
	}
	if got := ars["root_ca_file"]; got != destPaths[5] {
		t.Fatalf("rendered ARS root_ca_file = %v, want %s", got, destPaths[5])
	}
	if got := ars["server_name"]; got != "server.artifact-registry.internal" {
		t.Fatalf("rendered ARS server_name = %v", got)
	}
	if got := ars["timeout_seconds"]; got != float64(5) {
		t.Fatalf("rendered ARS timeout_seconds = %v", got)
	}
	egs := jsonMap(t, deps["execution_governance"])
	if got := egs["client_cert_file"]; got != destPaths[6] {
		t.Fatalf("rendered EGS client_cert_file = %v, want %s", got, destPaths[6])
	}
	if got := egs["client_key_file"]; got != destPaths[7] {
		t.Fatalf("rendered EGS client_key_file = %v, want %s", got, destPaths[7])
	}
	if got := egs["root_ca_file"]; got != destPaths[8] {
		t.Fatalf("rendered EGS root_ca_file = %v, want %s", got, destPaths[8])
	}
	if got := egs["server_name"]; got != "server.execution-governance.internal" {
		t.Fatalf("rendered EGS server_name = %v", got)
	}
	if got := rendered["other"]; got != "keep-me" {
		t.Fatalf("rendered other = %v, want keep-me", got)
	}
	auth := jsonMap(t, rendered["authorization"])
	if got := jsonStringSlice(t, auth["allowed_spiffe_path_prefixes"]); !slices.Equal(got, []string{"operator/local"}) {
		t.Fatalf("rendered authorization list = %v", got)
	}

	if err := os.Remove(logPath); err != nil && !os.IsNotExist(err) {
		t.Fatalf("remove ownership log: %v", err)
	}
	body = ESConfigTLSPrepRulesPathAssignments(tlsDir, configPath, "es", "es") +
		"\nremote_alpha_es_config_tls_prep_rewrite_config"
	stdout, stderr, code = ESConfigTLSPrepRulesRun(t, env, body)
	if code != 0 {
		t.Fatalf("rewrite_config exited %d: %s%s", code, stdout, stderr)
	}
	if got := mustRead(t, configPath); got != renderedText {
		t.Fatalf("rewritten config = %q, want whole rendered config %q", got, renderedText)
	}
	configState := rootPathStat(t, configPath)
	if configState.mode != 0o640 || configState.gid != expectedGID {
		t.Fatalf("rewritten config mode %04o gid %d, want 0640 and gid %d", configState.mode, configState.gid, expectedGID)
	}
	rewritten := readJSONFile(t, configPath)
	rewrittenTLS := jsonMap(t, rewritten["tls"])
	if got := rewrittenTLS["cert_file"]; got != destPaths[0] {
		t.Fatalf("rewritten tls.cert_file = %v, want %s", got, destPaths[0])
	}
	if got := rewrittenTLS["min_version"]; got != "TLS1.3" {
		t.Fatalf("rewritten tls.min_version = %v, want TLS1.3", got)
	}
	if got := rewritten["other"]; got != "keep-me" {
		t.Fatalf("rewritten other = %v, want keep-me", got)
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatalf("config rewrite ran chown or chmod: %v", err)
	}
	if _, err := os.Stat(configPath + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("config rewrite left temp file %s behind: %v", configPath+".tmp", err)
	}

	invalidConfig := "{"
	if err := os.WriteFile(configPath, []byte(invalidConfig), 0o600); err != nil {
		t.Fatalf("write invalid config: %v", err)
	}
	renderBody := ESConfigTLSPrepRulesPathAssignments(tlsDir, configPath, "es", "es") +
		fmt.Sprintf("\nremote_alpha_es_config_tls_prep_render_rewritten_config %q", configPath)
	stdout, stderr, code = ESConfigTLSPrepRulesRun(t, env, renderBody)
	if code == 0 || stdout != "" {
		t.Fatalf("render of invalid config exited %d with stdout %q, want refusal and no output: %s", code, stdout, stderr)
	}
	if got := mustRead(t, configPath); got != invalidConfig {
		t.Fatalf("failed render changed its source config to %q", got)
	}
	stdout, stderr, code = ESConfigTLSPrepRulesRun(t, env, body)
	if code == 0 {
		t.Fatalf("rewrite of invalid config succeeded:\n%s%s", stdout, stderr)
	}
	if got := mustRead(t, configPath); got != invalidConfig {
		t.Fatalf("failed rewrite changed config to %q", got)
	}
}

func ESConfigTLSPrepRulesAllowedPaths() []string {
	return []string{
		"dependencies.artifact_registry.client_cert_file",
		"dependencies.artifact_registry.client_key_file",
		"dependencies.artifact_registry.root_ca_file",
		"dependencies.execution_governance.client_cert_file",
		"dependencies.execution_governance.client_key_file",
		"dependencies.execution_governance.root_ca_file",
		"tls.cert_file",
		"tls.client_ca_file",
		"tls.key_file",
	}
}

func TestRemoteAlphaESConfigTLSPrepRulesConfigRewriteScope(t *testing.T) {
	t.Parallel()

	baseConfig := func() map[string]any {
		return map[string]any{
			"authorization": map[string]any{
				"allowed_spiffe_path_prefixes": []any{"operator/local"},
			},
			"dependencies": map[string]any{
				"artifact_registry": map[string]any{
					"base_url":         "https://127.0.0.1:8442",
					"client_cert_file": "/etc/old/ars-cert.pem",
					"client_key_file":  "/etc/old/ars-key.pem",
					"root_ca_file":     "/etc/old/ars-ca.pem",
				},
				"execution_governance": map[string]any{
					"base_url":         "https://127.0.0.1:8443",
					"client_cert_file": "/etc/old/egs-cert.pem",
					"client_key_file":  "/etc/old/egs-key.pem",
					"root_ca_file":     "/etc/old/egs-ca.pem",
				},
			},
			"execution": map[string]any{
				"results_root_dir":               "/var/lib/es/results",
				"spire_workload_api_socket_path": "/run/spire/agent.sock",
				"staging_root_dir":               "/var/lib/es/staging",
			},
			"http": map[string]any{
				"bind_address": "10.0.0.10",
				"port":         8445,
			},
			"nomad": map[string]any{
				"datacenter":      "dc1",
				"timeout_seconds": 5,
			},
			"tls": map[string]any{
				"cert_file":      "/etc/old/es-server-cert.pem",
				"client_ca_file": "/etc/old/server-client-ca.pem",
				"key_file":       "/etc/old/es-server-key.pem",
			},
		}
	}
	changeAllowed := func(cfg map[string]any, suffix string) map[string]any {
		tls := jsonMap(t, cfg["tls"])
		tls["cert_file"] = "/etc/execution-substrate/es-tls/es-server-cert.pem" + suffix
		tls["key_file"] = "/etc/execution-substrate/es-tls/es-server-key.pem" + suffix
		tls["client_ca_file"] = "/etc/execution-substrate/es-tls/server-client-ca.pem" + suffix
		deps := jsonMap(t, cfg["dependencies"])
		ars := jsonMap(t, deps["artifact_registry"])
		ars["client_cert_file"] = "/etc/execution-substrate/es-tls/ars-cert.pem" + suffix
		ars["client_key_file"] = "/etc/execution-substrate/es-tls/ars-key.pem" + suffix
		ars["root_ca_file"] = "/etc/execution-substrate/es-tls/ars-ca.pem" + suffix
		egs := jsonMap(t, deps["execution_governance"])
		egs["client_cert_file"] = "/etc/execution-substrate/es-tls/egs-cert.pem" + suffix
		egs["client_key_file"] = "/etc/execution-substrate/es-tls/egs-key.pem" + suffix
		egs["root_ca_file"] = "/etc/execution-substrate/es-tls/egs-ca.pem" + suffix
		return cfg
	}

	run := func(t *testing.T, before, after map[string]any) (map[string]any, string, int) {
		t.Helper()
		tmpDir := t.TempDir()
		beforePath := filepath.Join(tmpDir, "before.json")
		afterPath := filepath.Join(tmpDir, "after.json")
		writeJSONFile(t, beforePath, before)
		writeJSONFile(t, afterPath, after)
		env := ESConfigTLSPrepRulesEnv(t, filepath.Join(tmpDir, "bin"), "REMOTE_ALPHA_TEST_BACKUP_ROOT=")
		body := fmt.Sprintf("remote_alpha_es_config_tls_prep_config_rewrite_scope_meta %q %q", beforePath, afterPath)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
		combined := stdout + stderr
		if code != 0 {
			return nil, combined, code
		}
		return ESConfigTLSPrepRulesJSON(t, stdout), combined, code
	}

	t.Run("only allowed path changes pass", func(t *testing.T) {
		t.Parallel()
		before := baseConfig()
		after := changeAllowed(ESConfigTLSPrepRulesCloneMap(t, baseConfig()), "")
		payload, combined, code := run(t, before, after)
		if code != 0 {
			t.Fatalf("scope meta exited %d: %s", code, combined)
		}
		if got := payload["status"]; got != "pass" {
			t.Fatalf("scope status = %v, want pass: %v", got, payload)
		}
		if got := jsonStringSlice(t, payload["unexpected_paths"]); len(got) != 0 {
			t.Fatalf("unexpected_paths = %v, want none", got)
		}
		if got := jsonStringSlice(t, payload["changed_paths"]); !slices.Equal(got, ESConfigTLSPrepRulesAllowedPaths()) {
			t.Fatalf("changed_paths = %v, want allowed paths", got)
		}
		if got := jsonStringSlice(t, payload["allowed_paths"]); !slices.Equal(got, ESConfigTLSPrepRulesAllowedPaths()) {
			t.Fatalf("allowed_paths = %v", got)
		}
		tracked := jsonMap(t, payload["tracked_state_paths"])
		for _, path := range []string{
			"execution.staging_root_dir",
			"execution.results_root_dir",
			"execution.spire_workload_api_socket_path",
		} {
			entry, ok := tracked[path].(map[string]any)
			if !ok {
				t.Fatalf("tracked_state_paths missing %s: %v", path, tracked)
			}
			if got := entry["unchanged"]; got != true {
				t.Fatalf("tracked state %s unchanged = %v, want true", path, got)
			}
			if entry["before"] != entry["after"] {
				t.Fatalf("tracked state %s before %v != after %v", path, entry["before"], entry["after"])
			}
		}
	})

	t.Run("extra http field change fails", func(t *testing.T) {
		t.Parallel()
		after := changeAllowed(ESConfigTLSPrepRulesCloneMap(t, baseConfig()), "")
		jsonMap(t, after["http"])["port"] = 9999
		payload, combined, _ := run(t, baseConfig(), after)
		if combined == "" {
			t.Fatal("expected scope output")
		}
		if got := payload["status"]; got != "fail" {
			t.Fatalf("http.port change status = %v, want fail: %v", got, payload)
		}
		if got := jsonStringSlice(t, payload["unexpected_paths"]); !slices.Equal(got, []string{"http.port"}) {
			t.Fatalf("unexpected_paths = %v, want [http.port]", got)
		}
	})

	trackedCases := []struct {
		name   string
		path   string
		before any
		new    any
	}{
		{"staging root", "execution.staging_root_dir", "/var/lib/es/staging", "/var/lib/es/staging2"},
		{"results root", "execution.results_root_dir", "/var/lib/es/results", "/var/lib/es/results2"},
		{"spire socket", "execution.spire_workload_api_socket_path", "/run/spire/agent.sock", "/run/spire/agent2.sock"},
	}
	for _, item := range trackedCases {
		item := item
		t.Run("changed tracked state "+item.name, func(t *testing.T) {
			t.Parallel()
			before := baseConfig()
			after := changeAllowed(ESConfigTLSPrepRulesCloneMap(t, baseConfig()), "")
			parts := strings.Split(item.path, ".")
			jsonMap(t, after[parts[0]])[parts[1]] = item.new
			payload, combined, _ := run(t, before, after)
			if combined == "" {
				t.Fatal("expected scope output")
			}
			if got := payload["status"]; got != "fail" {
				t.Fatalf("tracked change status = %v, want fail: %v", got, payload)
			}
			if got := jsonStringSlice(t, payload["unexpected_paths"]); !slices.Equal(got, []string{item.path}) {
				t.Fatalf("unexpected_paths = %v, want [%s]", got, item.path)
			}
			if got := jsonStringSlice(t, payload["changed_paths"]); !slices.Contains(got, item.path) {
				t.Fatalf("changed_paths = %v, want %s", got, item.path)
			}
			entry := jsonMap(t, jsonMap(t, payload["tracked_state_paths"])[item.path])
			if entry["before"] != item.before {
				t.Fatalf("tracked entry before = %v, want %v", entry["before"], item.before)
			}
			if entry["after"] != item.new {
				t.Fatalf("tracked entry after = %v, want %v", entry["after"], item.new)
			}
			if entry["unchanged"] != false {
				t.Fatalf("tracked entry unchanged = %v, want false", entry["unchanged"])
			}
		})
	}

	t.Run("added key fails", func(t *testing.T) {
		t.Parallel()
		after := changeAllowed(ESConfigTLSPrepRulesCloneMap(t, baseConfig()), "")
		after["added"] = map[string]any{"nested": 1}
		payload, combined, _ := run(t, baseConfig(), after)
		if combined == "" {
			t.Fatal("expected scope output")
		}
		if got := payload["status"]; got != "fail" {
			t.Fatalf("added key status = %v, want fail: %v", got, payload)
		}
		if got := jsonStringSlice(t, payload["unexpected_paths"]); !slices.Equal(got, []string{"added"}) {
			t.Fatalf("unexpected_paths = %v, want [added]", got)
		}
	})

	t.Run("removed key fails", func(t *testing.T) {
		t.Parallel()
		before := baseConfig()
		before["removed"] = 1
		after := changeAllowed(ESConfigTLSPrepRulesCloneMap(t, baseConfig()), "")
		payload, combined, _ := run(t, before, after)
		if combined == "" {
			t.Fatal("expected scope output")
		}
		if got := payload["status"]; got != "fail" {
			t.Fatalf("removed key status = %v, want fail: %v", got, payload)
		}
		if got := jsonStringSlice(t, payload["unexpected_paths"]); !slices.Equal(got, []string{"removed"}) {
			t.Fatalf("unexpected_paths = %v, want [removed]", got)
		}
	})

	t.Run("changed list fails", func(t *testing.T) {
		t.Parallel()
		after := changeAllowed(ESConfigTLSPrepRulesCloneMap(t, baseConfig()), "")
		jsonMap(t, after["authorization"])["allowed_spiffe_path_prefixes"] = []any{"operator/local", "operator/admin"}
		payload, _, _ := run(t, baseConfig(), after)
		if got := payload["status"]; got != "fail" {
			t.Fatalf("list change status = %v, want fail: %v", got, payload)
		}
		if got := jsonStringSlice(t, payload["unexpected_paths"]); !slices.Equal(got, []string{"authorization.allowed_spiffe_path_prefixes"}) {
			t.Fatalf("unexpected_paths = %v", got)
		}
	})

	t.Run("changed scalar fails", func(t *testing.T) {
		t.Parallel()
		after := changeAllowed(ESConfigTLSPrepRulesCloneMap(t, baseConfig()), "")
		jsonMap(t, after["nomad"])["timeout_seconds"] = 6
		payload, _, _ := run(t, baseConfig(), after)
		if got := payload["status"]; got != "fail" {
			t.Fatalf("scalar change status = %v, want fail: %v", got, payload)
		}
		if got := jsonStringSlice(t, payload["unexpected_paths"]); !slices.Equal(got, []string{"nomad.timeout_seconds"}) {
			t.Fatalf("unexpected_paths = %v", got)
		}
	})
}

func ESConfigTLSPrepRulesOwnershipMap(tlsDir, configPath string) map[string]map[string]string {
	result := map[string]map[string]string{
		configPath: {"user": "root", "group": "es", "mode": "640"},
		tlsDir:     {"user": "root", "group": "es", "mode": "710"},
	}
	for _, path := range ESConfigTLSPrepRulesTLSFiles(tlsDir) {
		result[path] = map[string]string{"user": "root", "group": "es", "mode": "640"}
	}
	return result
}

func TestRemoteAlphaESConfigTLSPrepRulesOwnershipValidation(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, modeArg string, mutate func(map[string]map[string]string)) (map[string]any, string, string, string, int) {
		t.Helper()
		tmpDir := t.TempDir()
		tlsDir := filepath.Join(tmpDir, "es-tls")
		configPath := filepath.Join(tmpDir, "es.json")
		runtimeMetaPath := filepath.Join(tmpDir, "runtime.json")
		writeJSONFile(t, runtimeMetaPath, map[string]any{"config_path": configPath})
		ownerships := ESConfigTLSPrepRulesOwnershipMap(tlsDir, configPath)
		if mutate != nil {
			mutate(ownerships)
		}
		statMapPath := filepath.Join(tmpDir, "stat-map.json")
		writeJSONFile(t, statMapPath, ownerships)
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		statScript := `#!/usr/bin/env python3
import json
import os
import sys

args = sys.argv[1:]
if len(args) < 3 or args[0] != "-c":
    sys.exit(1)
fmt = args[1]
data = json.load(open(os.environ["FAKE_STAT_MAP"], encoding="utf-8"))
for path in args[2:]:
    if path not in data:
        print("unknown stat path: " + path, file=sys.stderr)
        sys.exit(1)
    record = data[path]
    output = fmt.replace("%U", record["user"])
    output = output.replace("%G", record["group"])
    output = output.replace("%a", record["mode"])
    output = output.replace("%n", path)
    print(output)
`
		writeExecutable(t, fakeBin, "stat", statScript)
		env := ESConfigTLSPrepRulesEnv(t, fakeBin,
			"REMOTE_ALPHA_TEST_BACKUP_ROOT=",
			"FAKE_STAT_MAP="+statMapPath,
		)
		call := fmt.Sprintf("remote_alpha_es_config_tls_prep_ownership_meta %q", runtimeMetaPath)
		if modeArg != "" {
			call += " " + modeArg
		}
		body := ESConfigTLSPrepRulesPathAssignments(tlsDir, configPath, "es", "es") + "\n" + call
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
		combined := stdout + stderr
		if code != 0 {
			return nil, tlsDir, configPath, combined, code
		}
		return ESConfigTLSPrepRulesJSON(t, stdout), tlsDir, configPath, combined, code
	}

	t.Run("validate default reports matching items as pass", func(t *testing.T) {
		t.Parallel()
		payload, tlsDir, configPath, combined, code := run(t, "", nil)
		if code != 0 {
			t.Fatalf("ownership meta exited %d: %s", code, combined)
		}
		if got := payload["status"]; got != "pass" {
			t.Fatalf("ownership status = %v, want pass: %v", got, payload)
		}
		if got := payload["inspection_mode"]; got != "validate" {
			t.Fatalf("inspection_mode = %v, want validate", got)
		}
		items, ok := payload["items"].([]any)
		if !ok {
			t.Fatalf("items type %T", payload["items"])
		}
		expected := ESConfigTLSPrepRulesOwnershipMap(tlsDir, configPath)
		if len(items) != len(expected) {
			t.Fatalf("items length = %d, want %d: %v", len(items), len(expected), items)
		}
		byPath := map[string]map[string]any{}
		for _, raw := range items {
			item := jsonMap(t, raw)
			path, _ := item["path"].(string)
			byPath[path] = item
		}
		for path := range expected {
			item, ok := byPath[path]
			if !ok {
				t.Fatalf("ownership result missing path %s", path)
			}
			if got := item["expected_owner"]; got != "root:es" {
				t.Fatalf("%s expected_owner = %v, want root:es", path, got)
			}
			wantMode := "0640"
			if path == tlsDir {
				wantMode = "0710"
			}
			if got := item["expected_mode"]; got != wantMode {
				t.Fatalf("%s expected_mode = %v, want %s", path, got, wantMode)
			}
			if got := item["actual_owner"]; got != "root:es" {
				t.Fatalf("%s actual_owner = %v, want root:es", path, got)
			}
			if got := item["actual_mode"]; got != wantMode {
				t.Fatalf("%s actual_mode = %v, want %s", path, got, wantMode)
			}
			if got := item["change_required"]; got != false {
				t.Fatalf("%s change_required = %v, want false", path, got)
			}
			if got := item["status"]; got != "pass" {
				t.Fatalf("%s item status = %v, want pass", path, got)
			}
		}
	})

	t.Run("validate mismatch another user fails", func(t *testing.T) {
		t.Parallel()
		payload, _, _, combined, code := run(t, "validate", func(ownerships map[string]map[string]string) {
			for path, record := range ownerships {
				if filepath.Base(path) == "es.json" {
					record["user"] = "other"
				}
			}
		})
		if code != 0 {
			t.Fatalf("ownership meta exited %d: %s", code, combined)
		}
		if got := payload["status"]; got != "fail" {
			t.Fatalf("another user status = %v, want fail: %v", got, payload)
		}
		item := ESConfigTLSPrepRulesOwnershipItem(t, payload, "es.json")
		if got := item["actual_owner"]; got != "other:es" {
			t.Fatalf("actual_owner = %v, want other:es", got)
		}
		if got := item["status"]; got != "fail" {
			t.Fatalf("item status = %v, want fail", got)
		}
		if got := item["change_required"]; got != true {
			t.Fatalf("change_required = %v, want true", got)
		}
	})

	t.Run("validate mismatch another group fails", func(t *testing.T) {
		t.Parallel()
		payload, _, _, combined, code := run(t, "validate", func(ownerships map[string]map[string]string) {
			for path, record := range ownerships {
				if filepath.Base(path) == "es.json" {
					record["group"] = "other"
				}
			}
		})
		if code != 0 {
			t.Fatalf("ownership meta exited %d: %s", code, combined)
		}
		if got := payload["status"]; got != "fail" {
			t.Fatalf("another group status = %v, want fail: %v", got, payload)
		}
		item := ESConfigTLSPrepRulesOwnershipItem(t, payload, "es.json")
		if got := item["actual_owner"]; got != "root:other" {
			t.Fatalf("actual_owner = %v, want root:other", got)
		}
		if got := item["status"]; got != "fail" {
			t.Fatalf("item status = %v, want fail", got)
		}
	})

	t.Run("validate mismatch mode fails", func(t *testing.T) {
		t.Parallel()
		payload, _, _, combined, code := run(t, "validate", func(ownerships map[string]map[string]string) {
			for path, record := range ownerships {
				if filepath.Base(path) == "es.json" {
					record["mode"] = "644"
				}
			}
		})
		if code != 0 {
			t.Fatalf("ownership meta exited %d: %s", code, combined)
		}
		if got := payload["status"]; got != "fail" {
			t.Fatalf("wrong mode status = %v, want fail: %v", got, payload)
		}
		item := ESConfigTLSPrepRulesOwnershipItem(t, payload, "es.json")
		if got := item["actual_mode"]; got != "0644" {
			t.Fatalf("actual_mode = %v, want 0644", got)
		}
		if got := item["change_required"]; got != true {
			t.Fatalf("change_required = %v, want true", got)
		}
	})

	t.Run("inspect matching reports matches", func(t *testing.T) {
		t.Parallel()
		payload, _, _, combined, code := run(t, "inspect", nil)
		if code != 0 {
			t.Fatalf("ownership inspect exited %d: %s", code, combined)
		}
		if got := payload["status"]; got != "pass" {
			t.Fatalf("inspect matching status = %v, want pass: %v", got, payload)
		}
		if got := payload["inspection_mode"]; got != "inspect" {
			t.Fatalf("inspection_mode = %v, want inspect", got)
		}
		for _, raw := range payload["items"].([]any) {
			item := jsonMap(t, raw)
			if got := item["status"]; got != "matches" {
				t.Fatalf("inspect item status = %v, want matches", got)
			}
			if got := item["change_required"]; got != false {
				t.Fatalf("inspect change_required = %v, want false", got)
			}
		}
	})

	t.Run("inspect mismatch reports needs_change", func(t *testing.T) {
		t.Parallel()
		payload, _, _, combined, code := run(t, "inspect", func(ownerships map[string]map[string]string) {
			for path, record := range ownerships {
				if filepath.Base(path) == "es.json" {
					record["mode"] = "644"
				}
			}
		})
		if code != 0 {
			t.Fatalf("ownership inspect exited %d: %s", code, combined)
		}
		if got := payload["status"]; got != "needs_change" {
			t.Fatalf("inspect mismatch status = %v, want needs_change: %v", got, payload)
		}
		item := ESConfigTLSPrepRulesOwnershipItem(t, payload, "es.json")
		if got := item["status"]; got != "needs_change" {
			t.Fatalf("inspect mismatch item status = %v, want needs_change", got)
		}
		if got := item["change_required"]; got != true {
			t.Fatalf("inspect mismatch change_required = %v, want true", got)
		}
	})
}

func ESConfigTLSPrepRulesOwnershipItem(t *testing.T, payload map[string]any, baseName string) map[string]any {
	t.Helper()
	items, ok := payload["items"].([]any)
	if !ok {
		t.Fatalf("items type %T", payload["items"])
	}
	for _, raw := range items {
		item := jsonMap(t, raw)
		if path, _ := item["path"].(string); filepath.Base(path) == baseName {
			return item
		}
	}
	t.Fatalf("ownership items missing %s: %v", baseName, items)
	return nil
}

func ESConfigTLSPrepRulesWriteSystemctlStandIn(t *testing.T, fakeBin string) {
	t.Helper()
	script := `#!/usr/bin/env python3
import json
import os
import sys

args = sys.argv[1:]
if not args:
    sys.exit(1)
log = os.environ.get("FAKE_SYSTEMCTL_LOG", "")
if log:
    with open(log, "a", encoding="utf-8") as handle:
        handle.write(" ".join(args) + "\n")
if args[0] == "show":
    if len(args) < 2:
        sys.exit(1)
    unit = args[1]
    props = json.load(open(os.environ["FAKE_SYSTEMCTL_PROPS"], encoding="utf-8"))
    if unit not in props:
        sys.exit(1)
    wanted = []
    index = 2
    while index < len(args):
        if args[index] == "-p" and index + 1 < len(args):
            wanted.append(args[index + 1])
            index += 2
        else:
            index += 1
    for key in wanted:
        if key in props[unit]:
            print(key + "=" + props[unit][key])
    sys.exit(0)
if args[0] == "is-enabled":
    sys.exit(int(os.environ.get("FAKE_SYSTEMCTL_ENABLED_RC", "0")))
sys.exit(1)
`
	writeExecutable(t, fakeBin, "systemctl", script)
}

func TestRemoteAlphaESConfigTLSPrepRulesServicePostureParsed(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, serviceName string, props map[string]map[string]string, enabledRC int) (map[string]any, string, int) {
		t.Helper()
		tmpDir := t.TempDir()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		ESConfigTLSPrepRulesWriteSystemctlStandIn(t, fakeBin)
		propsPath := filepath.Join(tmpDir, "systemctl-props.json")
		writeJSONFile(t, propsPath, props)
		logPath := filepath.Join(tmpDir, "systemctl.log")
		env := ESConfigTLSPrepRulesEnv(t, fakeBin,
			"REMOTE_ALPHA_TEST_BACKUP_ROOT=",
			"FAKE_SYSTEMCTL_PROPS="+propsPath,
			"FAKE_SYSTEMCTL_LOG="+logPath,
			"FAKE_SYSTEMCTL_ENABLED_RC="+strconv.Itoa(enabledRC),
		)
		body := fmt.Sprintf("remote_alpha_es_config_tls_prep_service_meta %q", serviceName)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
		combined := stdout + stderr
		if code != 0 {
			return nil, combined, code
		}
		return ESConfigTLSPrepRulesJSON(t, stdout), combined, code
	}

	t.Run("default service identity defaults to root", func(t *testing.T) {
		t.Parallel()
		execStart := "ExecStart={ path=/usr/local/lib/execution-substrate/bin/es ; argv[]=es -config /etc/execution-substrate/es.json }"
		props := map[string]map[string]string{
			"es.service": {
				"User":         "",
				"Group":        "",
				"ExecStart":    execStart,
				"FragmentPath": "/etc/systemd/system/es.service",
				"ActiveState":  "active",
				"SubState":     "running",
			},
		}
		payload, combined, code := run(t, "es", props, 0)
		if code != 0 {
			t.Fatalf("service_meta exited %d: %s", code, combined)
		}
		if got := payload["service"]; got != "es" {
			t.Fatalf("service = %v", got)
		}
		if got := payload["effective_user"]; got != "root(default)" {
			t.Fatalf("effective_user = %v, want root(default)", got)
		}
		if got := payload["effective_group"]; got != "root(default)" {
			t.Fatalf("effective_group = %v, want root(default)", got)
		}
		if got := payload["active"]; got != true {
			t.Fatalf("active = %v, want true", got)
		}
		if got := payload["enabled"]; got != true {
			t.Fatalf("enabled = %v, want true", got)
		}
		if got := payload["active_state"]; got != "active" {
			t.Fatalf("active_state = %v, want active", got)
		}
		if got := payload["sub_state"]; got != "running" {
			t.Fatalf("sub_state = %v, want running", got)
		}
		if got := payload["fragment_path"]; got != "/etc/systemd/system/es.service" {
			t.Fatalf("fragment_path = %v", got)
		}
		if got := payload["exec_start"]; got != execStart {
			t.Fatalf("exec_start = %v, want %q", got, execStart)
		}
	})

	t.Run("explicit user group and inactive state are reported", func(t *testing.T) {
		t.Parallel()
		execStart := "ExecStart={ path=/usr/local/lib/execution-substrate/bin/ags ; argv[]=ags -config /etc/ags.json }"
		props := map[string]map[string]string{
			"ags.service": {
				"User":         "ags",
				"Group":        "ags",
				"ExecStart":    execStart,
				"FragmentPath": "/etc/systemd/system/ags.service",
				"ActiveState":  "inactive",
				"SubState":     "dead",
			},
		}
		payload, combined, code := run(t, "ags", props, 1)
		if code != 0 {
			t.Fatalf("service_meta exited %d: %s", code, combined)
		}
		if got := payload["user"]; got != "ags" {
			t.Fatalf("user = %v, want ags", got)
		}
		if got := payload["group"]; got != "ags" {
			t.Fatalf("group = %v, want ags", got)
		}
		if got := payload["effective_user"]; got != "ags" {
			t.Fatalf("effective_user = %v, want ags", got)
		}
		if got := payload["effective_group"]; got != "ags" {
			t.Fatalf("effective_group = %v, want ags", got)
		}
		if got := payload["active"]; got != false {
			t.Fatalf("inactive service active = %v, want false", got)
		}
		if got := payload["enabled"]; got != false {
			t.Fatalf("disabled service enabled = %v, want false", got)
		}
		if got := payload["active_state"]; got != "inactive" {
			t.Fatalf("active_state = %v, want inactive", got)
		}
		if got := payload["sub_state"]; got != "dead" {
			t.Fatalf("sub_state = %v, want dead", got)
		}
		if got := payload["fragment_path"]; got != "/etc/systemd/system/ags.service" {
			t.Fatalf("fragment_path = %v", got)
		}
		if got := payload["exec_start"]; got != execStart {
			t.Fatalf("exec_start = %v, want %q", got, execStart)
		}
	})

	t.Run("systemctl asks for all service properties with .service suffix", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		ESConfigTLSPrepRulesWriteSystemctlStandIn(t, fakeBin)
		propsPath := filepath.Join(tmpDir, "systemctl-props.json")
		writeJSONFile(t, propsPath, map[string]map[string]string{
			"es.service": {
				"User":         "",
				"Group":        "",
				"ExecStart":    "ExecStart=es -config /etc/es.json",
				"FragmentPath": "/etc/systemd/system/es.service",
				"ActiveState":  "active",
				"SubState":     "running",
			},
		})
		logPath := filepath.Join(tmpDir, "systemctl.log")
		env := ESConfigTLSPrepRulesEnv(t, fakeBin,
			"REMOTE_ALPHA_TEST_BACKUP_ROOT=",
			"FAKE_SYSTEMCTL_PROPS="+propsPath,
			"FAKE_SYSTEMCTL_LOG="+logPath,
		)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, "remote_alpha_es_config_tls_prep_service_meta es")
		if code != 0 {
			t.Fatalf("service_meta exited %d: %s%s", code, stdout, stderr)
		}
		logText := mustRead(t, logPath)
		wantShow := "show es.service -p User -p Group -p ExecStart -p FragmentPath -p ActiveState -p SubState"
		if !strings.Contains(logText, wantShow+"\n") {
			t.Fatalf("systemctl show call missing %q:\n%s", wantShow, logText)
		}
		if !strings.Contains(logText, "is-enabled --quiet es.service\n") {
			t.Fatalf("systemctl is-enabled call missing:\n%s", logText)
		}
	})
}

func ESConfigTLSPrepRulesWriteCurlStandIn(t *testing.T, fakeBin string) {
	t.Helper()
	script := `#!/bin/bash
log="${FAKE_CURL_LOG:-}"
if [ -n "$log" ]; then
  printf 'curl %s\n' "$*" >> "$log"
fi
args=("$@")
wformat=""
url=""
show_error="false"
fail_with_body="false"
index=0
while [ "$index" -lt "${#args[@]}" ]; do
  arg="${args[$index]}"
  case "$arg" in
    --write-out)
      index=$((index + 1))
      wformat="${args[$index]}"
      ;;
    --cacert|--cert|--key)
      index=$((index + 1))
      ;;
    --show-error)
      show_error="true"
      ;;
    --fail-with-body)
      fail_with_body="true"
      ;;
    --silent)
      ;;
    http://*|https://*)
      url="$arg"
      ;;
  esac
  index=$((index + 1))
done
status="${FAKE_CURL_STATUS:-200}"
body="${FAKE_CURL_BODY-}"
printf '%s' "$body"
if [ -n "$wformat" ]; then
  http_code='%{http_code}'
  printf '%s' "${wformat//"$http_code"/$status}"
fi
if [ "$fail_with_body" = "true" ] && [ "$status" != "000" ] && [ "$status" -ge 400 ]; then
  if [ "$show_error" = "true" ]; then
    printf '%s\n' "${FAKE_CURL_ERROR:-curl: (22) The requested URL returned error: $status}" >&2
  fi
  exit 22
fi
if [ -n "${FAKE_CURL_EXIT:-}" ]; then
  if [ "$show_error" = "true" ]; then
    printf '%s\n' "${FAKE_CURL_ERROR:-curl: (18) transfer closed}" >&2
  fi
  exit "${FAKE_CURL_EXIT}"
fi
exit 0
`
	writeExecutable(t, fakeBin, "curl", script)
}

func ESConfigTLSPrepRulesCallWithRC(t *testing.T, env []string, call string) (map[string]any, string, int) {
	t.Helper()
	body := fmt.Sprintf("rc=0\n%s || rc=$?\nprintf '\\n__ES_CONFIG_TLS_PREP_RULES_RC__=%%s\\n' \"$rc\"", call)
	stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
	combined := stdout + stderr
	if code != 0 {
		t.Fatalf("shell wrapper exited %d: %s", code, combined)
	}
	marker := "__ES_CONFIG_TLS_PREP_RULES_RC__="
	index := strings.LastIndex(stdout, marker)
	if index < 0 {
		t.Fatalf("function call produced no status marker: %q", combined)
	}
	jsonPart := strings.TrimSpace(stdout[:index])
	rc, err := strconv.Atoi(strings.TrimSpace(stdout[index+len(marker):]))
	if err != nil {
		t.Fatalf("parse function status %q: %v", stdout[index+len(marker):], err)
	}
	payload := ESConfigTLSPrepRulesJSON(t, jsonPart)
	return payload, combined, rc
}

func ESConfigTLSPrepRulesHealthEnvMetaPath(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "health-env-meta.json")
	writeJSONFile(t, path, map[string]any{
		"ca_cert":       filepath.Join(dir, "ca.pem"),
		"operator_cert": filepath.Join(dir, "operator.pem"),
		"operator_key":  filepath.Join(dir, "operator.key"),
	})
	return path
}

func TestRemoteAlphaESConfigTLSPrepRulesHealthProbe(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, curlEnv map[string]string, body string, dependencyField string) (map[string]any, string, string, int) {
		t.Helper()
		tmpDir := t.TempDir()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		ESConfigTLSPrepRulesWriteCurlStandIn(t, fakeBin)
		logPath := filepath.Join(tmpDir, "curl.log")
		healthMeta := ESConfigTLSPrepRulesHealthEnvMetaPath(t, tmpDir)
		extra := []string{
			"REMOTE_ALPHA_TEST_BACKUP_ROOT=",
			"FAKE_CURL_LOG=" + logPath,
		}
		for key, value := range curlEnv {
			extra = append(extra, key+"="+value)
		}
		env := ESConfigTLSPrepRulesEnv(t, fakeBin, extra...)
		call := fmt.Sprintf("remote_alpha_es_config_tls_prep_health_probe_meta %q %q %q %q %q",
			"https://10.0.0.10:8445/health", healthMeta,
			filepath.Join(tmpDir, "response"), filepath.Join(tmpDir, "error"), dependencyField)
		payload, combined, rc := ESConfigTLSPrepRulesCallWithRC(t, env, call)
		return payload, mustRead(t, logPath), combined, rc
	}

	t.Run("ready multiline answer reports all fields and uses health certs", func(t *testing.T) {
		t.Parallel()
		body := `{
  "status": "healthy",
  "ready": true,
  "service": "execution",
  "additional_properties": {"dependencies": {"artifact_registry": "healthy"}}
}`
		payload, logText, combined, rc := run(t, map[string]string{
			"FAKE_CURL_STATUS": "200",
			"FAKE_CURL_BODY":   body,
		}, body, "artifact_registry")
		if rc != 0 {
			t.Fatalf("health probe rc = %d: %s", rc, combined)
		}
		if got := payload["status"]; got != "pass" {
			t.Fatalf("health probe status = %v, want pass: %v", got, payload)
		}
		if got := payload["url"]; got != "https://10.0.0.10:8445/health" {
			t.Fatalf("health probe url = %v", got)
		}
		if got := payload["ready"]; got != true {
			t.Fatalf("health probe ready = %v, want true", got)
		}
		if got := payload["service"]; got != "execution" {
			t.Fatalf("health probe service = %v, want execution", got)
		}
		if got := payload["dependency_artifact_registry"]; got != "healthy" {
			t.Fatalf("health probe dependency = %v, want healthy", got)
		}
		dir := filepath.Dir(logText)
		_ = dir
		for _, want := range []string{
			"--cacert", "--cert", "--key",
			"--connect-timeout 5", "--max-time 20",
			"https://10.0.0.10:8445/health",
			"ca.pem", "operator.pem", "operator.key",
		} {
			if !strings.Contains(logText, want) {
				t.Fatalf("health probe curl call missing %q:\n%s", want, logText)
			}
		}
	})

	t.Run("transport failure reports curl error", func(t *testing.T) {
		t.Parallel()
		payload, _, combined, rc := run(t, map[string]string{
			"FAKE_CURL_STATUS": "000",
			"FAKE_CURL_EXIT":   "18",
			"FAKE_CURL_ERROR":  "curl: (18) transfer closed",
		}, "", "artifact_registry")
		if rc == 0 {
			t.Fatalf("transport failure returned success: %s", combined)
		}
		if got := payload["status"]; got != "fail" {
			t.Fatalf("transport failure status = %v, want fail", got)
		}
		errorText, _ := payload["error"].(string)
		if !strings.Contains(errorText, "curl: (18) transfer closed") {
			t.Fatalf("transport failure error = %q, want curl error", errorText)
		}
	})

	t.Run("HTTP 503 multiline body reports HTTP status", func(t *testing.T) {
		t.Parallel()
		body := "{\n  \"status\": \"healthy\",\n  \"ready\": true\n}"
		payload, _, _, rc := run(t, map[string]string{
			"FAKE_CURL_STATUS": "503",
			"FAKE_CURL_BODY":   body,
		}, body, "artifact_registry")
		if rc == 0 {
			t.Fatal("HTTP 503 returned success")
		}
		if got := payload["status"]; got != "fail" {
			t.Fatalf("HTTP 503 status = %v, want fail", got)
		}
		errorText, _ := payload["error"].(string)
		if !strings.Contains(errorText, "HTTP 503") {
			t.Fatalf("HTTP 503 error = %q, want HTTP 503", errorText)
		}
	})

	t.Run("000 status is treated as missing", func(t *testing.T) {
		t.Parallel()
		body := `{"status":"healthy","ready":true}`
		payload, _, _, rc := run(t, map[string]string{
			"FAKE_CURL_STATUS": "000",
			"FAKE_CURL_BODY":   body,
		}, body, "artifact_registry")
		if rc == 0 {
			t.Fatal("HTTP 000 returned success")
		}
		if got := payload["status"]; got != "fail" {
			t.Fatalf("HTTP 000 status = %v, want fail", got)
		}
		errorText, _ := payload["error"].(string)
		if !strings.Contains(errorText, "status missing") {
			t.Fatalf("HTTP 000 error = %q, want status missing", errorText)
		}
	})

	t.Run("JSON null fails without crashing", func(t *testing.T) {
		t.Parallel()
		payload, _, combined, rc := run(t, map[string]string{
			"FAKE_CURL_STATUS": "200",
			"FAKE_CURL_BODY":   "null",
		}, "null", "artifact_registry")
		if rc != 0 {
			t.Fatalf("JSON null probe rc = %d: %s", rc, combined)
		}
		if got := payload["status"]; got != "fail" {
			t.Fatalf("JSON null status = %v, want fail", got)
		}
		if got := payload["ready"]; got != false {
			t.Fatalf("JSON null ready = %v, want false", got)
		}
	})

	t.Run("ready answer without additional properties passes", func(t *testing.T) {
		t.Parallel()
		body := `{"status":"healthy","ready":true}`
		payload, _, combined, rc := run(t, map[string]string{
			"FAKE_CURL_STATUS": "200",
			"FAKE_CURL_BODY":   body,
		}, body, "artifact_registry")
		if rc != 0 {
			t.Fatalf("minimal ready probe rc = %d: %s", rc, combined)
		}
		if got := payload["status"]; got != "pass" {
			t.Fatalf("minimal ready status = %v, want pass: %v", got, payload)
		}
		if got := payload["dependency_artifact_registry"]; got != "" {
			t.Fatalf("minimal ready dependency = %v, want empty", got)
		}
	})

	t.Run("ready number one is not boolean true", func(t *testing.T) {
		t.Parallel()
		body := `{"status":"healthy","ready":1}`
		payload, _, _, rc := run(t, map[string]string{
			"FAKE_CURL_STATUS": "200",
			"FAKE_CURL_BODY":   body,
		}, body, "artifact_registry")
		if rc != 0 {
			t.Fatalf("ready number probe rc = %d", rc)
		}
		if got := payload["status"]; got != "fail" {
			t.Fatalf("ready number status = %v, want fail", got)
		}
	})

	t.Run("ready string reports boolean ready false", func(t *testing.T) {
		t.Parallel()
		body := `{"status":"healthy","ready":"true","service":"execution"}`
		payload, _, _, rc := run(t, map[string]string{
			"FAKE_CURL_STATUS": "200",
			"FAKE_CURL_BODY":   body,
		}, body, "artifact_registry")
		if rc != 0 {
			t.Fatalf("ready string probe rc = %d", rc)
		}
		if got := payload["status"]; got != "fail" {
			t.Fatalf("ready string status = %v, want fail", got)
		}
		if got := payload["ready"]; got != false {
			t.Fatalf("ready string ready = %v, want false", got)
		}
	})
}

func TestRemoteAlphaESConfigTLSPrepRulesContractProbe(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, curlEnv map[string]string, body string) (map[string]any, string, int) {
		t.Helper()
		tmpDir := t.TempDir()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		ESConfigTLSPrepRulesWriteCurlStandIn(t, fakeBin)
		logPath := filepath.Join(tmpDir, "curl.log")
		healthMeta := ESConfigTLSPrepRulesHealthEnvMetaPath(t, tmpDir)
		runtimeMeta := filepath.Join(tmpDir, "runtime.json")
		writeJSONFile(t, runtimeMeta, map[string]any{
			"contract_url": "https://10.0.0.10:8445/v1/executions:contract",
		})
		extra := []string{
			"REMOTE_ALPHA_TEST_BACKUP_ROOT=",
			"FAKE_CURL_LOG=" + logPath,
		}
		for key, value := range curlEnv {
			extra = append(extra, key+"="+value)
		}
		env := ESConfigTLSPrepRulesEnv(t, fakeBin, extra...)
		call := fmt.Sprintf("remote_alpha_es_config_tls_prep_contract_probe_meta %q %q %q %q",
			runtimeMeta, healthMeta, filepath.Join(tmpDir, "response"), filepath.Join(tmpDir, "error"))
		payload, _, rc := ESConfigTLSPrepRulesCallWithRC(t, env, call)
		return payload, mustRead(t, logPath), rc
	}

	validBody := ESConfigTLSPrepRulesValidContractJSON
	validPayload := func(t *testing.T) map[string]any {
		t.Helper()
		return map[string]any{
			"schema_version": "execution-substrate.producer-contract/v1",
			"service":        "execution",
			"governed_execution": map[string]any{
				"contract": "governed-execution-producer/v1",
				"enabled":  true,
			},
		}
	}

	t.Run("valid contract reports fields and uses health certs", func(t *testing.T) {
		t.Parallel()
		payload, logText, rc := run(t, map[string]string{
			"FAKE_CURL_STATUS": "200",
			"FAKE_CURL_BODY":   validBody,
		}, validBody)
		if rc != 0 {
			t.Fatalf("contract probe rc = %d", rc)
		}
		if got := payload["status"]; got != "pass" {
			t.Fatalf("contract status = %v, want pass: %v", got, payload)
		}
		if got := payload["url"]; got != "https://10.0.0.10:8445/v1/executions:contract" {
			t.Fatalf("contract url = %v", got)
		}
		if got := payload["schema_version"]; got != "execution-substrate.producer-contract/v1" {
			t.Fatalf("contract schema_version = %v", got)
		}
		if got := payload["service"]; got != "execution" {
			t.Fatalf("contract service = %v", got)
		}
		if got := payload["governed_execution_contract"]; got != "governed-execution-producer/v1" {
			t.Fatalf("contract governed_execution_contract = %v", got)
		}
		if got := payload["governed_execution_enabled"]; got != true {
			t.Fatalf("contract governed_execution_enabled = %v, want true", got)
		}
		for _, want := range []string{
			"--cacert", "--cert", "--key",
			"--connect-timeout 5", "--max-time 20",
			"https://10.0.0.10:8445/v1/executions:contract",
			"ca.pem", "operator.pem", "operator.key",
		} {
			if !strings.Contains(logText, want) {
				t.Fatalf("contract probe curl call missing %q:\n%s", want, logText)
			}
		}
	})

	invalidCases := []struct {
		name string
		body map[string]any
	}{
		{"schema version", func() map[string]any {
			payload := validPayload(t)
			payload["schema_version"] = "wrong/v1"
			return payload
		}()},
		{"service name", func() map[string]any {
			payload := validPayload(t)
			payload["service"] = "other"
			return payload
		}()},
		{"governed contract", func() map[string]any {
			payload := validPayload(t)
			jsonMap(t, payload["governed_execution"])["contract"] = "other/v1"
			return payload
		}()},
		{"governed disabled", func() map[string]any {
			payload := validPayload(t)
			jsonMap(t, payload["governed_execution"])["enabled"] = false
			return payload
		}()},
		{"governed enabled missing", func() map[string]any {
			payload := validPayload(t)
			delete(jsonMap(t, payload["governed_execution"]), "enabled")
			return payload
		}()},
		{"governed enabled string", func() map[string]any {
			payload := validPayload(t)
			jsonMap(t, payload["governed_execution"])["enabled"] = "true"
			return payload
		}()},
		{"governed section missing", func() map[string]any {
			payload := validPayload(t)
			delete(payload, "governed_execution")
			return payload
		}()},
	}
	for _, item := range invalidCases {
		item := item
		t.Run(item.name, func(t *testing.T) {
			t.Parallel()
			data, err := json.Marshal(item.body)
			if err != nil {
				t.Fatalf("marshal contract body: %v", err)
			}
			body := string(data)
			payload, _, rc := run(t, map[string]string{
				"FAKE_CURL_STATUS": "200",
				"FAKE_CURL_BODY":   body,
			}, body)
			if rc != 0 {
				t.Fatalf("contract probe rc = %d for %s", rc, item.name)
			}
			if got := payload["status"]; got != "fail" {
				t.Fatalf("%s status = %v, want fail: %v", item.name, got, payload)
			}
			if item.name == "governed enabled missing" {
				if value, exists := payload["governed_execution_enabled"]; !exists || value != nil {
					t.Fatalf("missing enabled reported %v (exists=%v), want null", value, exists)
				}
			}
		})
	}

	t.Run("transport failure reports curl error", func(t *testing.T) {
		t.Parallel()
		payload, _, rc := run(t, map[string]string{
			"FAKE_CURL_STATUS": "000",
			"FAKE_CURL_EXIT":   "7",
			"FAKE_CURL_ERROR":  "curl: (7) connection refused",
		}, "")
		if rc == 0 {
			t.Fatal("contract transport failure returned success")
		}
		if got := payload["status"]; got != "fail" {
			t.Fatalf("contract transport status = %v, want fail", got)
		}
		errorText, _ := payload["error"].(string)
		if !strings.Contains(errorText, "curl: (7) connection refused") {
			t.Fatalf("contract transport error = %q", errorText)
		}
	})
}

type ESConfigTLSPrepRulesSummaryFixture struct {
	Dir                   string
	Paths                 map[string]string
	Meta                  map[string]map[string]any
	SummaryPath           string
	OperationMode         string
	PlannedSummaryPath    string
	HealthcheckEnvPath    string
	ServiceUnitPath       string
	BackupMetaArg         string
	BackupParentDir       string
	DSNotInDockerGroup    string
	PasswordlessSudoForDS string
	PrepUser              string
	PrepGroup             string
	RuntimeConfigPath     string
	RuntimeTLSFiles       []string
	RuntimeTLSDir         string
	SourceTLSFiles        []string
	RestartResult         string
}

func ESConfigTLSPrepRulesSummaryRuntimeMeta(tlsBase, configPath, healthURL, contractURL string) map[string]any {
	files := []string{
		"es-server-cert.pem",
		"es-server-key.pem",
		"server-client-ca.pem",
		"artifact-registry-client-cert.pem",
		"artifact-registry-client-key.pem",
		"artifact-registry-root-ca.pem",
		"execution-governance-client-cert.pem",
		"execution-governance-client-key.pem",
		"execution-governance-root-ca.pem",
	}
	paths := make([]string, len(files))
	for index, name := range files {
		paths[index] = filepath.Join(tlsBase, name)
	}
	return map[string]any{
		"binary_path": "/usr/local/lib/execution-substrate/bin/es",
		"config_path": configPath,
		"tls": map[string]any{
			"cert_file":      paths[0],
			"key_file":       paths[1],
			"client_ca_file": paths[2],
		},
		"artifact_registry": map[string]any{
			"base_url":         "https://127.0.0.1:8442",
			"client_cert_file": paths[3],
			"client_key_file":  paths[4],
			"root_ca_file":     paths[5],
		},
		"execution_governance": map[string]any{
			"base_url":         "https://127.0.0.1:8443",
			"client_cert_file": paths[6],
			"client_key_file":  paths[7],
			"root_ca_file":     paths[8],
		},
		"local_state_paths": map[string]any{
			"staging_root_dir":               "/var/lib/es/staging",
			"results_root_dir":               "/var/lib/es/results",
			"spire_workload_api_socket_path": "/run/spire/agent.sock",
		},
		"log_sink":     "journald/stdout",
		"health_url":   healthURL,
		"contract_url": contractURL,
	}
}

func ESConfigTLSPrepRulesSummaryServiceMeta(service, user, group, activeState, subState, fragment, execStart string) map[string]any {
	effectiveUser := "root(default)"
	effectiveGroup := "root(default)"
	if user != "" {
		effectiveUser = user
	}
	if group != "" {
		effectiveGroup = group
	}
	return map[string]any{
		"service":         service,
		"user":            user,
		"group":           group,
		"exec_start":      execStart,
		"fragment_path":   fragment,
		"active":          activeState == "active",
		"active_state":    activeState,
		"enabled":         true,
		"sub_state":       subState,
		"effective_user":  effectiveUser,
		"effective_group": effectiveGroup,
	}
}

func ESConfigTLSPrepRulesNewSummaryFixture(t *testing.T) *ESConfigTLSPrepRulesSummaryFixture {
	t.Helper()
	dir := t.TempDir()
	keys := []string{
		"source_runtime",
		"runtime",
		"health_env",
		"es",
		"ags",
		"ars",
		"egs",
		"es_health",
		"es_contract",
		"ownership",
		"service_account",
		"pre_service_account",
		"rewrite_scope",
		"pre_es",
		"backup",
	}
	paths := map[string]string{}
	for _, key := range keys {
		paths[key] = filepath.Join(dir, key+".json")
	}
	configPath := "/etc/execution-substrate/es.json"
	tlsDir := "/etc/execution-substrate/es-tls"
	sourceTLSBase := "/srv/es/source"
	healthURL := "https://10.0.0.10:8445/health"
	contractURL := "https://10.0.0.10:8445/v1/executions:contract"
	runtime := ESConfigTLSPrepRulesSummaryRuntimeMeta(tlsDir, configPath, healthURL, contractURL)
	sourceRuntime := ESConfigTLSPrepRulesSummaryRuntimeMeta(sourceTLSBase, configPath, healthURL, contractURL)
	sourceFiles := make([]string, 0, 9)
	tlsFiles := []string{
		filepath.Join(tlsDir, "es-server-cert.pem"),
		filepath.Join(tlsDir, "es-server-key.pem"),
		filepath.Join(tlsDir, "server-client-ca.pem"),
		filepath.Join(tlsDir, "artifact-registry-client-cert.pem"),
		filepath.Join(tlsDir, "artifact-registry-client-key.pem"),
		filepath.Join(tlsDir, "artifact-registry-root-ca.pem"),
		filepath.Join(tlsDir, "execution-governance-client-cert.pem"),
		filepath.Join(tlsDir, "execution-governance-client-key.pem"),
		filepath.Join(tlsDir, "execution-governance-root-ca.pem"),
	}
	sourceFiles = append(sourceFiles,
		filepath.Join(sourceTLSBase, "es-server-cert.pem"),
		filepath.Join(sourceTLSBase, "es-server-key.pem"),
		filepath.Join(sourceTLSBase, "server-client-ca.pem"),
		filepath.Join(sourceTLSBase, "artifact-registry-client-cert.pem"),
		filepath.Join(sourceTLSBase, "artifact-registry-client-key.pem"),
		filepath.Join(sourceTLSBase, "artifact-registry-root-ca.pem"),
		filepath.Join(sourceTLSBase, "execution-governance-client-cert.pem"),
		filepath.Join(sourceTLSBase, "execution-governance-client-key.pem"),
		filepath.Join(sourceTLSBase, "execution-governance-root-ca.pem"),
	)
	ownershipItems := []any{}
	addItem := func(path, mode string) {
		ownershipItems = append(ownershipItems, map[string]any{
			"path":            path,
			"expected_owner":  "root:es",
			"expected_mode":   mode,
			"actual_owner":    "root:es",
			"actual_mode":     mode,
			"change_required": false,
			"status":          "pass",
		})
	}
	addItem(configPath, "0640")
	addItem(tlsDir, "0710")
	for _, path := range tlsFiles {
		addItem(path, "0640")
	}
	ownership := map[string]any{
		"status":          "pass",
		"inspection_mode": "validate",
		"items":           ownershipItems,
	}
	serviceAccount := map[string]any{
		"status":                   "pass",
		"error":                    "",
		"user":                     "es",
		"uid":                      "994",
		"user_exists":              true,
		"group_exists":             true,
		"would_create_user":        false,
		"would_create_group":       false,
		"apply_ready":              true,
		"blocker":                  false,
		"expected_primary_group":   "es",
		"primary_group":            "es",
		"group_names":              []any{"es"},
		"supplementary_groups":     []any{},
		"group_gid":                "994",
		"group_entry_members":      []any{},
		"primary_group_users":      []any{"es"},
		"group_members":            []any{"es"},
		"unexpected_group_members": []any{},
		"narrow_dedicated_account": true,
	}
	preServiceAccount := map[string]any{
		"status":                   "missing",
		"error":                    "",
		"user":                     "es",
		"uid":                      "",
		"user_exists":              false,
		"group_exists":             false,
		"would_create_user":        true,
		"would_create_group":       true,
		"apply_ready":              true,
		"blocker":                  false,
		"primary_group":            "",
		"supplementary_groups":     []any{},
		"narrow_dedicated_account": false,
	}
	rewriteScope := map[string]any{
		"status":           "pass",
		"allowed_paths":    ESConfigTLSPrepRulesAnySlice(ESConfigTLSPrepRulesAllowedPaths()),
		"changed_paths":    ESConfigTLSPrepRulesAnySlice(ESConfigTLSPrepRulesAllowedPaths()),
		"unexpected_paths": []any{},
		"tracked_state_paths": map[string]any{
			"execution.staging_root_dir": map[string]any{
				"before":    "/var/lib/es/staging",
				"after":     "/var/lib/es/staging",
				"unchanged": true,
			},
			"execution.results_root_dir": map[string]any{
				"before":    "/var/lib/es/results",
				"after":     "/var/lib/es/results",
				"unchanged": true,
			},
			"execution.spire_workload_api_socket_path": map[string]any{
				"before":    "/run/spire/agent.sock",
				"after":     "/run/spire/agent.sock",
				"unchanged": true,
			},
		},
	}
	esMeta := ESConfigTLSPrepRulesSummaryServiceMeta(
		"es", "", "", "active", "running", "/etc/systemd/system/es.service",
		"ExecStart={ path=/usr/local/lib/execution-substrate/bin/es ; argv[]=es }",
	)
	preESMeta := ESConfigTLSPrepRulesSummaryServiceMeta(
		"es", "pre-user", "pre-group", "active", "running", "/pre/es.service", "pre-exec",
	)
	preESMeta["effective_user"] = "root(default)"
	preESMeta["effective_group"] = "root(default)"
	agsMeta := ESConfigTLSPrepRulesSummaryServiceMeta(
		"ags", "ags", "ags", "active", "running", "/etc/systemd/system/ags.service", "ags-exec",
	)
	arsMeta := ESConfigTLSPrepRulesSummaryServiceMeta(
		"ars", "ars", "ars", "active", "running", "/etc/systemd/system/ars.service", "ars-exec",
	)
	egsMeta := ESConfigTLSPrepRulesSummaryServiceMeta(
		"egs", "egs", "egs", "active", "running", "/etc/systemd/system/egs.service", "egs-exec",
	)
	healthEnv := map[string]any{
		"status":        "pass",
		"error":         "",
		"ca_cert":       "/etc/execution-substrate/health-ca.pem",
		"operator_cert": "/etc/execution-substrate/operator-cert.pem",
		"operator_key":  "/etc/execution-substrate/operator-key.pem",
	}
	esHealth := map[string]any{
		"status":                       "pass",
		"url":                          healthURL,
		"ready":                        true,
		"service":                      "execution",
		"dependency_artifact_registry": "healthy",
	}
	esContract := map[string]any{
		"status":                      "pass",
		"url":                         contractURL,
		"schema_version":              "execution-substrate.producer-contract/v1",
		"service":                     "execution",
		"governed_execution_contract": "governed-execution-producer/v1",
		"governed_execution_enabled":  true,
	}
	backupPath := "/var/tmp/execution-substrate-remote-alpha/es-config-tls-prep-20260425T121314Z-abc"
	backup := map[string]any{
		"status":                 "created",
		"created":                true,
		"parent_dir":             "/var/tmp/execution-substrate-remote-alpha",
		"path":                   backupPath,
		"pre_apply_config_path":  configPath,
		"pre_apply_config_copy":  backupPath + "/es.json",
		"snapshot_manifest_path": backupPath + "/pre-apply-snapshot.json",
		"pre_apply_source_tls":   []any{},
		"pre_apply_prep_account": map[string]any{
			"user":               "es",
			"group":              "es",
			"status":             "missing",
			"user_exists":        false,
			"group_exists":       false,
			"would_create_user":  true,
			"would_create_group": true,
		},
		"pre_apply_service": map[string]any{
			"name":            "es",
			"user":            "pre-user",
			"group":           "pre-group",
			"effective_user":  "root(default)",
			"effective_group": "root(default)",
			"active_state":    "active",
			"sub_state":       "running",
		},
		"rollback_notes": []any{"Restore " + configPath, "Restart es.service."},
	}
	meta := map[string]map[string]any{
		"source_runtime":      sourceRuntime,
		"runtime":             runtime,
		"health_env":          healthEnv,
		"es":                  esMeta,
		"ags":                 agsMeta,
		"ars":                 arsMeta,
		"egs":                 egsMeta,
		"es_health":           esHealth,
		"es_contract":         esContract,
		"ownership":           ownership,
		"service_account":     serviceAccount,
		"pre_service_account": preServiceAccount,
		"rewrite_scope":       rewriteScope,
		"pre_es":              preESMeta,
		"backup":              backup,
	}
	summaryPath := filepath.Join(dir, "summary.json")
	for key := range meta {
		writeJSONFile(t, paths[key], meta[key])
	}
	return &ESConfigTLSPrepRulesSummaryFixture{
		Dir:                   dir,
		Paths:                 paths,
		Meta:                  meta,
		SummaryPath:           summaryPath,
		OperationMode:         "apply",
		PlannedSummaryPath:    summaryPath,
		HealthcheckEnvPath:    "/etc/execution-substrate/healthcheck.env",
		ServiceUnitPath:       "/etc/systemd/system/es.service",
		BackupMetaArg:         paths["backup"],
		BackupParentDir:       "/var/tmp/execution-substrate-remote-alpha",
		DSNotInDockerGroup:    "true",
		PasswordlessSudoForDS: "false",
		PrepUser:              "es",
		PrepGroup:             "es",
		RuntimeConfigPath:     configPath,
		RuntimeTLSFiles:       tlsFiles,
		RuntimeTLSDir:         tlsDir,
		SourceTLSFiles:        sourceFiles,
		RestartResult:         "done",
	}
}

func ESConfigTLSPrepRulesAnySlice(values []string) []any {
	result := make([]any, len(values))
	for index, value := range values {
		result[index] = value
	}
	return result
}

type esConfigTLSPrepRulesWriteSummaryCall struct {
	SummaryPath           string
	SourceRuntimePath     string
	RuntimePath           string
	HealthEnvPath         string
	ESPath                string
	AGSPath               string
	ARSPath               string
	EGSPath               string
	ESHealthPath          string
	ESContractPath        string
	OwnershipPath         string
	ServiceAccountPath    string
	PreServiceAccountPath string
	RewriteScopePath      string
	DSNotInDockerGroup    string
	PasswordlessSudoForDS string
	OperationMode         string
	PlannedSummaryPath    string
	HealthcheckEnvPath    string
	ServiceUnitPath       string
	PreESPath             string
	BackupMetaPath        string
	BackupParentDir       string
	PrepUser              string
	PrepGroup             string
	RestartResult         string
}

func (call *esConfigTLSPrepRulesWriteSummaryCall) command() string {
	arguments := []string{
		call.SummaryPath,
		call.SourceRuntimePath,
		call.RuntimePath,
		call.HealthEnvPath,
		call.ESPath,
		call.AGSPath,
		call.ARSPath,
		call.EGSPath,
		call.ESHealthPath,
		call.ESContractPath,
		call.OwnershipPath,
		call.ServiceAccountPath,
		call.PreServiceAccountPath,
		call.RewriteScopePath,
		call.DSNotInDockerGroup,
		call.PasswordlessSudoForDS,
		call.OperationMode,
		call.PlannedSummaryPath,
		call.HealthcheckEnvPath,
		call.ServiceUnitPath,
		call.PreESPath,
		call.BackupMetaPath,
		call.BackupParentDir,
		call.RestartResult,
	}
	quoted := make([]string, len(arguments))
	for index, argument := range arguments {
		quoted[index] = fmt.Sprintf("%q", argument)
	}
	return fmt.Sprintf("REMOTE_ALPHA_PREP_USER=%q\nREMOTE_ALPHA_PREP_GROUP=%q\nremote_alpha_es_config_tls_prep_write_summary \\\n  %s",
		call.PrepUser, call.PrepGroup, strings.Join(quoted, " \\\n  "))
}

func ESConfigTLSPrepRulesRunSummary(t *testing.T, fixture *ESConfigTLSPrepRulesSummaryFixture) map[string]any {
	t.Helper()
	for key, value := range fixture.Meta {
		writeJSONFile(t, fixture.Paths[key], value)
	}
	call := &esConfigTLSPrepRulesWriteSummaryCall{
		SummaryPath:           fixture.SummaryPath,
		SourceRuntimePath:     fixture.Paths["source_runtime"],
		RuntimePath:           fixture.Paths["runtime"],
		HealthEnvPath:         fixture.Paths["health_env"],
		ESPath:                fixture.Paths["es"],
		AGSPath:               fixture.Paths["ags"],
		ARSPath:               fixture.Paths["ars"],
		EGSPath:               fixture.Paths["egs"],
		ESHealthPath:          fixture.Paths["es_health"],
		ESContractPath:        fixture.Paths["es_contract"],
		OwnershipPath:         fixture.Paths["ownership"],
		ServiceAccountPath:    fixture.Paths["service_account"],
		PreServiceAccountPath: fixture.Paths["pre_service_account"],
		RewriteScopePath:      fixture.Paths["rewrite_scope"],
		DSNotInDockerGroup:    fixture.DSNotInDockerGroup,
		PasswordlessSudoForDS: fixture.PasswordlessSudoForDS,
		OperationMode:         fixture.OperationMode,
		PlannedSummaryPath:    fixture.PlannedSummaryPath,
		HealthcheckEnvPath:    fixture.HealthcheckEnvPath,
		ServiceUnitPath:       fixture.ServiceUnitPath,
		PreESPath:             fixture.Paths["pre_es"],
		BackupMetaPath:        fixture.BackupMetaArg,
		BackupParentDir:       fixture.BackupParentDir,
		PrepUser:              fixture.PrepUser,
		PrepGroup:             fixture.PrepGroup,
		RestartResult:         fixture.RestartResult,
	}
	env := ESConfigTLSPrepRulesEnv(t, t.TempDir(), "REMOTE_ALPHA_TEST_BACKUP_ROOT=")
	stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, call.command())
	if code != 0 {
		t.Fatalf("write_summary exited %d: %s%s", code, stdout, stderr)
	}
	return readJSONFile(t, fixture.SummaryPath)
}

func TestRemoteAlphaESConfigTLSPrepRulesSummaryApplyReport(t *testing.T) {
	t.Parallel()

	t.Run("apply summary reports complete bounded posture", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewSummaryFixture(t)
		summary := ESConfigTLSPrepRulesRunSummary(t, fixture)
		if got := summary["schema_version"]; got != "execution-substrate.remote-alpha.es-config-tls-prep-summary.v1" {
			t.Fatalf("schema_version = %v", got)
		}
		checkedAt, _ := summary["checked_at"].(string)
		if !strings.HasSuffix(checkedAt, "Z") {
			t.Fatalf("checked_at %q does not end with Z", checkedAt)
		}
		if _, err := time.Parse(time.RFC3339, checkedAt); err != nil {
			t.Fatalf("checked_at %q is not RFC3339: %v", checkedAt, err)
		}
		mode := jsonMap(t, summary["mode"])
		if got := mode["name"]; got != "apply" {
			t.Fatalf("mode.name = %v", got)
		}
		if got := mode["non_mutating"]; got != false {
			t.Fatalf("mode.non_mutating = %v, want false", got)
		}
		if got := mode["output"]; got != "summary_file" {
			t.Fatalf("mode.output = %v, want summary_file", got)
		}
		slice := jsonMap(t, summary["slice"])
		if got := slice["classification"]; got != "ownership_prep_slice" {
			t.Fatalf("slice.classification = %v", got)
		}
		if got := slice["not_a_new_happy_path_proof"]; got != true {
			t.Fatalf("slice.not_a_new_happy_path_proof = %v", got)
		}
		edge, _ := slice["temporary_compatibility_edge"].(string)
		if !strings.Contains(edge, "root(default)") || !strings.Contains(edge, "root:es") {
			t.Fatalf("slice.temporary_compatibility_edge = %q", edge)
		}
		service := jsonMap(t, summary["service"])
		if got := service["name"]; got != "es" {
			t.Fatalf("service.name = %v", got)
		}
		for key, want := range map[string]any{
			"live_user":     "root(default)",
			"live_group":    "root(default)",
			"binary_path":   "/usr/local/lib/execution-substrate/bin/es",
			"config_path":   fixture.RuntimeConfigPath,
			"health_url":    "https://10.0.0.10:8445/health",
			"contract_url":  "https://10.0.0.10:8445/v1/executions:contract",
			"active":        true,
			"enabled":       true,
			"fragment_path": "/etc/systemd/system/es.service",
			"exec_start":    fixture.Meta["es"]["exec_start"],
		} {
			if got := service[key]; got != want {
				t.Fatalf("service.%s = %v, want %v", key, got, want)
			}
		}
		plan := jsonMap(t, summary["plan"])
		pathsRead := jsonStringSlice(t, plan["paths_read"])
		seenRead := map[string]bool{}
		for _, path := range pathsRead {
			if seenRead[path] {
				t.Fatalf("plan.paths_read repeats %q: %v", path, pathsRead)
			}
			seenRead[path] = true
		}
		expectedRead := []string{
			"/usr/local/lib/execution-substrate/bin/es",
			fixture.RuntimeConfigPath,
			fixture.HealthcheckEnvPath,
			"/etc/execution-substrate/health-ca.pem",
			"/etc/execution-substrate/operator-cert.pem",
			"/etc/execution-substrate/operator-key.pem",
			fixture.ServiceUnitPath,
			fixture.RuntimeTLSDir,
		}
		expectedRead = append(expectedRead, fixture.SourceTLSFiles...)
		expectedRead = append(expectedRead, fixture.RuntimeTLSFiles...)
		for _, path := range expectedRead {
			if !seenRead[path] {
				t.Fatalf("plan.paths_read missing %q: %v", path, pathsRead)
			}
		}
		pathsWritten := jsonStringSlice(t, plan["paths_written"])
		seenWritten := map[string]bool{}
		for _, path := range pathsWritten {
			if seenWritten[path] {
				t.Fatalf("plan.paths_written repeats %q: %v", path, pathsWritten)
			}
			seenWritten[path] = true
		}
		for _, path := range append([]string{
			fixture.RuntimeConfigPath,
			fixture.RuntimeTLSDir,
			fixture.SummaryPath,
		}, fixture.RuntimeTLSFiles...) {
			if !seenWritten[path] {
				t.Fatalf("plan.paths_written missing %q: %v", path, pathsWritten)
			}
		}
		ownershipChanges, ok := plan["ownership_changes"].([]any)
		if !ok || len(ownershipChanges) != 11 {
			t.Fatalf("plan.ownership_changes = %T %v, want 11 items", plan["ownership_changes"], plan["ownership_changes"])
		}
		foundDirChange := false
		for _, raw := range ownershipChanges {
			change := jsonMap(t, raw)
			if change["path"] != fixture.RuntimeTLSDir {
				continue
			}
			foundDirChange = true
			for key, want := range map[string]any{
				"current_owner":   "root:es",
				"current_mode":    "0710",
				"planned_owner":   "root:es",
				"planned_mode":    "0710",
				"change_required": false,
				"status":          "pass",
			} {
				if got := change[key]; got != want {
					t.Fatalf("plan ownership change %s = %v, want %v", key, got, want)
				}
			}
		}
		if !foundDirChange {
			t.Fatalf("plan.ownership_changes missing TLS dir: %v", ownershipChanges)
		}
		prepAccount := jsonMap(t, plan["prep_account"])
		for key, want := range map[string]any{
			"user":               "es",
			"group":              "es",
			"user_exists":        false,
			"group_exists":       false,
			"exists":             false,
			"would_create_user":  true,
			"would_create_group": true,
			"status":             "missing",
			"apply_ready":        true,
			"blocker":            false,
		} {
			if got := prepAccount[key]; got != want {
				t.Fatalf("plan.prep_account.%s = %v, want %v", key, got, want)
			}
		}
		for key, want := range map[string]any{
			"service_identity_would_remain_root_default": true,
			"restart_required_in_apply_mode":             true,
		} {
			if got := plan[key]; got != want {
				t.Fatalf("plan.%s = %v, want %v", key, got, want)
			}
		}
		if got := jsonStringSlice(t, plan["warnings"]); len(got) != 0 {
			t.Fatalf("plan.warnings = %v, want none", got)
		}
		if got := jsonStringSlice(t, plan["blockers"]); len(got) != 0 {
			t.Fatalf("plan.blockers = %v, want none", got)
		}
		backup := jsonMap(t, summary["backup"])
		if got := backup["status"]; got != "created" {
			t.Fatalf("backup.status = %v", got)
		}
		if got := backup["created"]; got != true {
			t.Fatalf("backup.created = %v", got)
		}
		if got := backup["parent_dir"]; got != fixture.BackupParentDir {
			t.Fatalf("backup.parent_dir = %v", got)
		}
		if got := backup["path"]; got != fixture.Meta["backup"]["path"] {
			t.Fatalf("backup.path = %v", got)
		}
		deps := jsonMap(t, summary["dependencies"])
		for _, name := range []string{"server_tls", "artifact_registry", "execution_governance", "local_state_paths"} {
			runtimeMap := fixture.Meta["runtime"]
			wantKey := name
			if name == "server_tls" {
				wantKey = "tls"
			}
			want := jsonMap(t, runtimeMap[wantKey])
			got := jsonMap(t, deps[name])
			for key, value := range want {
				if got[key] != value {
					t.Fatalf("dependencies.%s.%s = %v, want %v", name, key, got[key], value)
				}
			}
		}
		if got := deps["log_sink"]; got != "journald/stdout" {
			t.Fatalf("dependencies.log_sink = %v", got)
		}
		ownershipModel := jsonMap(t, summary["ownership_model"])
		modelPrep := jsonMap(t, ownershipModel["prep_account"])
		for key, want := range map[string]any{
			"user":                     "es",
			"group":                    "es",
			"primary_group":            "es",
			"supplementary_groups":     []any{},
			"narrow_dedicated_account": true,
		} {
			if key == "supplementary_groups" {
				if got := jsonStringSlice(t, modelPrep[key]); len(got) != 0 {
					t.Fatalf("ownership_model.prep_account.supplementary_groups = %v", got)
				}
				continue
			}
			if got := modelPrep[key]; got != want {
				t.Fatalf("ownership_model.prep_account.%s = %v, want %v", key, got, want)
			}
		}
		configFile := jsonMap(t, ownershipModel["config_file"])
		for key, want := range map[string]any{
			"path":  fixture.RuntimeConfigPath,
			"owner": "root:es",
			"mode":  "0640",
		} {
			if got := configFile[key]; got != want {
				t.Fatalf("ownership_model.config_file.%s = %v, want %v", key, got, want)
			}
		}
		tlsDirectory := jsonMap(t, ownershipModel["tls_directory"])
		for key, want := range map[string]any{
			"path":  fixture.RuntimeTLSDir,
			"owner": "root:es",
			"mode":  "0710",
		} {
			if got := tlsDirectory[key]; got != want {
				t.Fatalf("ownership_model.tls_directory.%s = %v, want %v", key, got, want)
			}
		}
		tlsFiles, ok := ownershipModel["tls_files"].([]any)
		if !ok || len(tlsFiles) != len(fixture.RuntimeTLSFiles) {
			t.Fatalf("ownership_model.tls_files = %T %v", ownershipModel["tls_files"], ownershipModel["tls_files"])
		}
		for index, raw := range tlsFiles {
			entry := jsonMap(t, raw)
			if got := entry["path"]; got != fixture.RuntimeTLSFiles[index] {
				t.Fatalf("ownership_model.tls_files[%d].path = %v", index, got)
			}
			if got := entry["owner"]; got != "root:es" {
				t.Fatalf("ownership_model.tls_files[%d].owner = %v", index, got)
			}
			if got := entry["mode"]; got != "0640" {
				t.Fatalf("ownership_model.tls_files[%d].mode = %v", index, got)
			}
		}
		livePosture := jsonMap(t, ownershipModel["live_service_posture"])
		if got := livePosture["user"]; got != "root(default)" {
			t.Fatalf("live_service_posture.user = %v", got)
		}
		if got := livePosture["group"]; got != "root(default)" {
			t.Fatalf("live_service_posture.group = %v", got)
		}
		if got := livePosture["unchanged_root_default"]; got != true {
			t.Fatalf("live_service_posture.unchanged_root_default = %v", got)
		}
		writable := jsonMap(t, ownershipModel["writable_state"])
		if got := writable["changed"]; got != false {
			t.Fatalf("ownership_model.writable_state.changed = %v", got)
		}
		writablePaths := jsonMap(t, writable["paths"])
		for key, want := range jsonMap(t, fixture.Meta["runtime"]["local_state_paths"]) {
			if writablePaths[key] != want {
				t.Fatalf("writable_state.paths.%s = %v, want %v", key, writablePaths[key], want)
			}
		}
		validation := jsonMap(t, summary["validation"])
		healthRecord := jsonMap(t, validation["local_es_health"])
		if got := healthRecord["status"]; got != "pass" {
			t.Fatalf("validation.local_es_health.status = %v", got)
		}
		if got := healthRecord["ready"]; got != true {
			t.Fatalf("validation.local_es_health.ready = %v, want true", got)
		}
		if got := healthRecord["url"]; got != "https://10.0.0.10:8445/health" {
			t.Fatalf("validation.local_es_health.url = %v", got)
		}
		contractRecord := jsonMap(t, validation["local_es_contract_probe"])
		if got := contractRecord["status"]; got != "pass" {
			t.Fatalf("validation.local_es_contract_probe.status = %v", got)
		}
		if got := contractRecord["schema_version"]; got != "execution-substrate.producer-contract/v1" {
			t.Fatalf("validation.local_es_contract_probe.schema_version = %v", got)
		}
		if got := contractRecord["url"]; got != "https://10.0.0.10:8445/v1/executions:contract" {
			t.Fatalf("validation.local_es_contract_probe.url = %v", got)
		}
		narrowness := jsonMap(t, validation["prep_account_narrowness"])
		if got := narrowness["status"]; got != "pass" {
			t.Fatalf("validation.prep_account_narrowness.status = %v, want post-apply pass", got)
		}
		if got := narrowness["narrow_dedicated_account"]; got != true {
			t.Fatalf("validation.prep_account_narrowness.narrow_dedicated_account = %v", got)
		}
		ownershipRecord := jsonMap(t, validation["ownership"])
		if got := ownershipRecord["status"]; got != "pass" {
			t.Fatalf("validation.ownership.status = %v", got)
		}
		if got := ownershipRecord["inspection_mode"]; got != "validate" {
			t.Fatalf("validation.ownership.inspection_mode = %v, want validate", got)
		}
		scopeRecord := jsonMap(t, validation["config_rewrite_scope"])
		if got := scopeRecord["status"]; got != "pass" {
			t.Fatalf("validation.config_rewrite_scope.status = %v", got)
		}
		if got := jsonStringSlice(t, scopeRecord["unexpected_paths"]); len(got) != 0 {
			t.Fatalf("validation.config_rewrite_scope.unexpected_paths = %v", got)
		}
		tracked := jsonMap(t, scopeRecord["tracked_state_paths"])
		if len(tracked) != 3 {
			t.Fatalf("validation.config_rewrite_scope.tracked_state_paths = %v", tracked)
		}
		esPosture := jsonMap(t, validation["es_service_posture"])
		if got := esPosture["user"]; got != "" {
			t.Fatalf("validation.es_service_posture.user = %v, want post-apply empty default", got)
		}
		if got := esPosture["exec_start"]; got != fixture.Meta["es"]["exec_start"] {
			t.Fatalf("validation.es_service_posture.exec_start = %v, want post-apply meta", got)
		}
		for _, name := range []string{"ags", "ars", "egs"} {
			posture := jsonMap(t, validation[name+"_service_posture"])
			if got := posture["effective_user"]; got != name {
				t.Fatalf("validation.%s_service_posture.effective_user = %v, want %s", name, got, name)
			}
		}
		preserved := jsonMap(t, summary["preserved_remote_path"])
		direct := jsonMap(t, preserved["direct_https_mtls"])
		if got := direct["status"]; got != "inferred" {
			t.Fatalf("direct_https_mtls.status = %v", got)
		}
		if got := direct["value"]; got != true {
			t.Fatalf("direct_https_mtls.value = %v", got)
		}
		if got := direct["host_local_only"]; got != true {
			t.Fatalf("direct_https_mtls.host_local_only = %v", got)
		}
		urls := jsonMap(t, direct["urls"])
		if got := urls["es_health"]; got != "https://10.0.0.10:8445/health" {
			t.Fatalf("direct_https_mtls.urls.es_health = %v", got)
		}
		if got := urls["es_contract"]; got != "https://10.0.0.10:8445/v1/executions:contract" {
			t.Fatalf("direct_https_mtls.urls.es_contract = %v", got)
		}
		hosts := jsonMap(t, direct["hosts"])
		if got := hosts["es_health"]; got != "10.0.0.10" {
			t.Fatalf("direct_https_mtls.hosts.es_health = %v", got)
		}
		probeStatuses := jsonMap(t, direct["probe_statuses"])
		if got := probeStatuses["es_health"]; got != "pass" {
			t.Fatalf("direct_https_mtls.probe_statuses.es_health = %v", got)
		}
		if got := probeStatuses["es_contract"]; got != "pass" {
			t.Fatalf("direct_https_mtls.probe_statuses.es_contract = %v", got)
		}
		for _, name := range []string{"no_bridge", "no_shared_filesystem"} {
			record := jsonMap(t, preserved[name])
			if got := record["status"]; got != "operator_assertion" {
				t.Fatalf("preserved_remote_path.%s.status = %v", name, got)
			}
			if got := record["value"]; got != true {
				t.Fatalf("preserved_remote_path.%s.value = %v, want true", name, got)
			}
			if basis, _ := record["basis"].(string); basis == "" {
				t.Fatalf("preserved_remote_path.%s.basis empty", name)
			}
		}
		if got := preserved["es_health_path"]; got != "https://10.0.0.10:8445/health" {
			t.Fatalf("preserved_remote_path.es_health_path = %v", got)
		}
		if got := preserved["es_contract_path"]; got != "https://10.0.0.10:8445/v1/executions:contract" {
			t.Fatalf("preserved_remote_path.es_contract_path = %v", got)
		}
		security := jsonMap(t, summary["security"])
		if got := security["ds_not_in_docker_group"]; got != "true" {
			t.Fatalf("security.ds_not_in_docker_group = %v", got)
		}
		if got := security["passwordless_sudo_for_ds"]; got != "false" {
			t.Fatalf("security.passwordless_sudo_for_ds = %v", got)
		}
		if got := security["secret_material_in_summary"]; got != false {
			t.Fatalf("security.secret_material_in_summary = %v, want false", got)
		}
		sharedAccount := jsonMap(t, security["shared_unix_account_model_introduced"])
		if got := sharedAccount["status"]; got != "derived" {
			t.Fatalf("shared_unix_account_model_introduced.status = %v", got)
		}
		if got := sharedAccount["value"]; got != false {
			t.Fatalf("shared_unix_account_model_introduced.value = %v", got)
		}
		if basis, _ := sharedAccount["basis"].(string); basis == "" {
			t.Fatal("shared_unix_account_model_introduced.basis empty")
		}
		notClaimed := jsonMap(t, summary["not_claimed"])
		for _, key := range []string{
			"es_de_root",
			"es_public_contract_changes",
			"spire_selector_model_changes",
			"spire_socket_traversal_changes",
			"nomad_task_user_model_changes",
			"vault_runtime_helper_changes",
			"staging_or_results_ownership_changes",
			"new_remote_happy_path_proof",
		} {
			if got := notClaimed[key]; got != "not_claimed" {
				t.Fatalf("not_claimed.%s = %v, want not_claimed", key, got)
			}
		}
		result := jsonMap(t, summary["result"])
		if got := result["status"]; got != "pass" {
			t.Fatalf("result.status = %v", got)
		}
		if got := result["ok"]; got != true {
			t.Fatalf("result.ok = %v", got)
		}
		if got := result["non_mutating"]; got != false {
			t.Fatalf("result.non_mutating = %v, want false", got)
		}
	})

	t.Run("check-only summary reports default backup and warnings", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewSummaryFixture(t)
		fixture.OperationMode = "check_only"
		fixture.BackupMetaArg = ""
		fixture.DSNotInDockerGroup = "false"
		fixture.PasswordlessSudoForDS = "true"
		summary := ESConfigTLSPrepRulesRunSummary(t, fixture)
		mode := jsonMap(t, summary["mode"])
		if got := mode["name"]; got != "check_only" {
			t.Fatalf("check_only mode.name = %v", got)
		}
		if got := mode["non_mutating"]; got != true {
			t.Fatalf("check_only mode.non_mutating = %v", got)
		}
		if got := mode["output"]; got != "stdout_json" {
			t.Fatalf("check_only mode.output = %v", got)
		}
		warnings := jsonStringSlice(t, jsonMap(t, summary["plan"])["warnings"])
		if len(warnings) != 2 {
			t.Fatalf("check_only plan.warnings = %v, want 2", warnings)
		}
		if !strings.Contains(strings.Join(warnings, "\n"), "ds_not_in_docker_group") {
			t.Fatalf("warnings missing ds_not_in_docker_group: %v", warnings)
		}
		if !strings.Contains(strings.Join(warnings, "\n"), "passwordless_sudo_for_ds") {
			t.Fatalf("warnings missing passwordless_sudo_for_ds: %v", warnings)
		}
		backup := jsonMap(t, summary["backup"])
		if got := backup["status"]; got != "not_run" {
			t.Fatalf("check_only backup.status = %v, want not_run", got)
		}
		if got := backup["created"]; got != false {
			t.Fatalf("check_only backup.created = %v, want false", got)
		}
		if got := backup["parent_dir"]; got != fixture.BackupParentDir {
			t.Fatalf("check_only backup.parent_dir = %v", got)
		}
		if got := backup["path"]; got != "" {
			t.Fatalf("check_only backup.path = %v, want empty", got)
		}
		preAccount := jsonMap(t, backup["pre_apply_prep_account"])
		for key, want := range map[string]any{
			"user":               "es",
			"group":              "es",
			"status":             "missing",
			"user_exists":        false,
			"group_exists":       false,
			"would_create_user":  true,
			"would_create_group": true,
		} {
			if got := preAccount[key]; got != want {
				t.Fatalf("check_only backup.pre_apply_prep_account.%s = %v, want %v", key, got, want)
			}
		}
		preService := jsonMap(t, backup["pre_apply_service"])
		for key, want := range map[string]any{
			"name":            "es",
			"user":            "pre-user",
			"group":           "pre-group",
			"effective_user":  "root(default)",
			"effective_group": "root(default)",
			"active_state":    "active",
			"sub_state":       "running",
		} {
			if got := preService[key]; got != want {
				t.Fatalf("check_only backup.pre_apply_service.%s = %v, want %v", key, got, want)
			}
		}
		if got := jsonStringSlice(t, backup["rollback_notes"]); len(got) != 0 {
			t.Fatalf("check_only backup.rollback_notes = %v, want empty", got)
		}
		result := jsonMap(t, summary["result"])
		if got := result["status"]; got != "warn" {
			t.Fatalf("check_only result.status = %v, want warn", got)
		}
		if got := result["ok"]; got != true {
			t.Fatalf("check_only result.ok = %v, want true with warnings only", got)
		}
		if got := result["non_mutating"]; got != true {
			t.Fatalf("check_only result.non_mutating = %v, want true", got)
		}
	})

	t.Run("warnings for each host posture do not fail the slice", func(t *testing.T) {
		t.Parallel()
		for _, item := range []struct {
			name string
			ds   string
			sudo string
			want string
		}{
			{"ds docker group", "false", "false", "ds_not_in_docker_group"},
			{"passwordless sudo", "true", "true", "passwordless_sudo_for_ds"},
		} {
			item := item
			t.Run(item.name, func(t *testing.T) {
				t.Parallel()
				fixture := ESConfigTLSPrepRulesNewSummaryFixture(t)
				fixture.DSNotInDockerGroup = item.ds
				fixture.PasswordlessSudoForDS = item.sudo
				summary := ESConfigTLSPrepRulesRunSummary(t, fixture)
				warnings := jsonStringSlice(t, jsonMap(t, summary["plan"])["warnings"])
				if len(warnings) != 1 || !strings.Contains(warnings[0], item.want) {
					t.Fatalf("warnings = %v, want one naming %s", warnings, item.want)
				}
				result := jsonMap(t, summary["result"])
				if got := result["status"]; got != "warn" {
					t.Fatalf("result.status = %v, want warn", got)
				}
				if got := result["ok"]; got != true {
					t.Fatalf("result.ok = %v, want true", got)
				}
			})
		}
	})
}

func TestRemoteAlphaESConfigTLSPrepRulesSummaryWarningsAndBlockers(t *testing.T) {
	t.Parallel()

	t.Run("prep account blocker fails with its error", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewSummaryFixture(t)
		fixture.Meta["pre_service_account"]["blocker"] = true
		fixture.Meta["pre_service_account"]["status"] = "pass"
		fixture.Meta["pre_service_account"]["error"] = "custom prep blocker"
		summary := ESConfigTLSPrepRulesRunSummary(t, fixture)
		blockers := jsonStringSlice(t, jsonMap(t, summary["plan"])["blockers"])
		if len(blockers) != 1 || !strings.Contains(blockers[0], "custom prep blocker") {
			t.Fatalf("blockers = %v, want custom prep blocker", blockers)
		}
		result := jsonMap(t, summary["result"])
		if got := result["status"]; got != "fail" {
			t.Fatalf("result.status = %v, want fail", got)
		}
		if got := result["ok"]; got != false {
			t.Fatalf("result.ok = %v, want false", got)
		}
	})

	t.Run("prep account failed status fails with its error", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewSummaryFixture(t)
		fixture.Meta["pre_service_account"]["blocker"] = false
		fixture.Meta["pre_service_account"]["status"] = "fail"
		fixture.Meta["pre_service_account"]["error"] = "custom status failure"
		summary := ESConfigTLSPrepRulesRunSummary(t, fixture)
		blockers := jsonStringSlice(t, jsonMap(t, summary["plan"])["blockers"])
		if len(blockers) != 1 || !strings.Contains(blockers[0], "custom status failure") {
			t.Fatalf("blockers = %v, want custom status failure", blockers)
		}
		if got := jsonMap(t, summary["result"])["status"]; got != "fail" {
			t.Fatalf("result.status = %v, want fail", got)
		}
	})

	t.Run("failed rewrite scope fails", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewSummaryFixture(t)
		fixture.Meta["rewrite_scope"]["status"] = "fail"
		summary := ESConfigTLSPrepRulesRunSummary(t, fixture)
		blockers := jsonStringSlice(t, jsonMap(t, summary["plan"])["blockers"])
		if len(blockers) != 1 || !strings.Contains(blockers[0], "rewrite scope") {
			t.Fatalf("blockers = %v, want rewrite scope blocker", blockers)
		}
		if got := jsonMap(t, summary["result"])["status"]; got != "fail" {
			t.Fatalf("result.status = %v, want fail", got)
		}
	})

	t.Run("failed apply ownership fails", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewSummaryFixture(t)
		fixture.Meta["ownership"]["status"] = "fail"
		summary := ESConfigTLSPrepRulesRunSummary(t, fixture)
		blockers := jsonStringSlice(t, jsonMap(t, summary["plan"])["blockers"])
		if len(blockers) != 1 || !strings.Contains(blockers[0], "ownership") {
			t.Fatalf("blockers = %v, want ownership blocker", blockers)
		}
		if got := jsonMap(t, summary["result"])["status"]; got != "fail" {
			t.Fatalf("result.status = %v, want fail", got)
		}
	})

	t.Run("check-only ownership mismatch is not a blocker", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewSummaryFixture(t)
		fixture.Meta["ownership"]["status"] = "needs_change"
		fixture.Meta["ownership"]["inspection_mode"] = "inspect"
		fixture.OperationMode = "check_only"
		fixture.BackupMetaArg = ""
		summary := ESConfigTLSPrepRulesRunSummary(t, fixture)
		blockers := jsonStringSlice(t, jsonMap(t, summary["plan"])["blockers"])
		if len(blockers) != 0 {
			t.Fatalf("check-only plan.blockers = %v, want none", blockers)
		}
		result := jsonMap(t, summary["result"])
		if got := result["status"]; got != "pass" {
			t.Fatalf("check-only result.status = %v, want pass", got)
		}
		if got := result["ok"]; got != true {
			t.Fatalf("check-only result.ok = %v, want true", got)
		}
	})

	t.Run("pre-apply service user not root fails", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewSummaryFixture(t)
		fixture.Meta["pre_es"]["effective_user"] = "es"
		summary := ESConfigTLSPrepRulesRunSummary(t, fixture)
		plan := jsonMap(t, summary["plan"])
		if got := plan["service_identity_would_remain_root_default"]; got != false {
			t.Fatalf("service_identity_would_remain_root_default = %v, want false", got)
		}
		blockers := jsonStringSlice(t, plan["blockers"])
		if len(blockers) != 1 || !strings.Contains(blockers[0], "es.service") {
			t.Fatalf("blockers = %v, want es.service identity blocker", blockers)
		}
	})

	t.Run("pre-apply service group not root fails", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewSummaryFixture(t)
		fixture.Meta["pre_es"]["effective_group"] = "es"
		summary := ESConfigTLSPrepRulesRunSummary(t, fixture)
		plan := jsonMap(t, summary["plan"])
		if got := plan["service_identity_would_remain_root_default"]; got != false {
			t.Fatalf("service_identity_would_remain_root_default = %v, want false", got)
		}
		blockers := jsonStringSlice(t, plan["blockers"])
		if len(blockers) != 1 || !strings.Contains(blockers[0], "es.service") {
			t.Fatalf("blockers = %v, want es.service identity blocker", blockers)
		}
	})

	t.Run("failed health probe fails", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewSummaryFixture(t)
		fixture.Meta["es_health"]["status"] = "fail"
		summary := ESConfigTLSPrepRulesRunSummary(t, fixture)
		blockers := jsonStringSlice(t, jsonMap(t, summary["plan"])["blockers"])
		if len(blockers) != 1 || !strings.Contains(blockers[0], "/health") {
			t.Fatalf("blockers = %v, want /health blocker", blockers)
		}
		if got := jsonMap(t, summary["result"])["status"]; got != "fail" {
			t.Fatalf("result.status = %v, want fail", got)
		}
	})

	t.Run("failed contract probe fails", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewSummaryFixture(t)
		fixture.Meta["es_contract"]["status"] = "fail"
		summary := ESConfigTLSPrepRulesRunSummary(t, fixture)
		blockers := jsonStringSlice(t, jsonMap(t, summary["plan"])["blockers"])
		if len(blockers) != 1 || !strings.Contains(blockers[0], "producer-contract") {
			t.Fatalf("blockers = %v, want producer-contract blocker", blockers)
		}
		if got := jsonMap(t, summary["result"])["status"]; got != "fail" {
			t.Fatalf("result.status = %v, want fail", got)
		}
	})

	t.Run("blockers win over warnings", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewSummaryFixture(t)
		fixture.Meta["rewrite_scope"]["status"] = "fail"
		fixture.DSNotInDockerGroup = "false"
		summary := ESConfigTLSPrepRulesRunSummary(t, fixture)
		warnings := jsonStringSlice(t, jsonMap(t, summary["plan"])["warnings"])
		if len(warnings) != 1 {
			t.Fatalf("warnings = %v, want one", warnings)
		}
		result := jsonMap(t, summary["result"])
		if got := result["status"]; got != "fail" {
			t.Fatalf("result.status = %v, want fail", got)
		}
		if got := result["ok"]; got != false {
			t.Fatalf("result.ok = %v, want false", got)
		}
	})

	t.Run("post service identity field not root marks posture changed", func(t *testing.T) {
		t.Parallel()
		for _, item := range []struct {
			name  string
			field string
		}{
			{"user", "effective_user"},
			{"group", "effective_group"},
		} {
			item := item
			t.Run(item.name, func(t *testing.T) {
				t.Parallel()
				fixture := ESConfigTLSPrepRulesNewSummaryFixture(t)
				fixture.Meta["es"][item.field] = "es"
				summary := ESConfigTLSPrepRulesRunSummary(t, fixture)
				posture := jsonMap(t, jsonMap(t, summary["ownership_model"])["live_service_posture"])
				if got := posture["unchanged_root_default"]; got != false {
					t.Fatalf("live_service_posture.unchanged_root_default = %v, want false", got)
				}
			})
		}
	})

	t.Run("plan prep account exists follows narrowness proof", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewSummaryFixture(t)
		fixture.Meta["pre_service_account"]["user_exists"] = false
		fixture.Meta["pre_service_account"]["group_exists"] = false
		fixture.Meta["pre_service_account"]["status"] = "missing"
		fixture.Meta["pre_service_account"]["narrow_dedicated_account"] = true
		summary := ESConfigTLSPrepRulesRunSummary(t, fixture)
		planPrep := jsonMap(t, jsonMap(t, summary["plan"])["prep_account"])
		if got := planPrep["exists"]; got != true {
			t.Fatalf("plan.prep_account.exists = %v, want true", got)
		}
		if got := planPrep["user_exists"]; got != false {
			t.Fatalf("plan.prep_account.user_exists = %v, want false", got)
		}
	})

	t.Run("summary keeps prep user and group separate", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewSummaryFixture(t)
		fixture.PrepUser = "esuser"
		fixture.PrepGroup = "esgroup"
		summary := ESConfigTLSPrepRulesRunSummary(t, fixture)
		planPrep := jsonMap(t, jsonMap(t, summary["plan"])["prep_account"])
		if got := planPrep["user"]; got != "esuser" {
			t.Fatalf("plan.prep_account.user = %v, want esuser", got)
		}
		if got := planPrep["group"]; got != "esgroup" {
			t.Fatalf("plan.prep_account.group = %v, want esgroup", got)
		}
		model := jsonMap(t, summary["ownership_model"])
		modelPrep := jsonMap(t, model["prep_account"])
		if got := modelPrep["user"]; got != "esuser" {
			t.Fatalf("ownership_model.prep_account.user = %v, want esuser", got)
		}
		if got := modelPrep["group"]; got != "esgroup" {
			t.Fatalf("ownership_model.prep_account.group = %v, want esgroup", got)
		}
		if got := jsonMap(t, model["config_file"])["owner"]; got != "root:es" {
			t.Fatalf("ownership_model.config_file.owner = %v, want root:es", got)
		}
		if got := jsonMap(t, model["tls_directory"])["owner"]; got != "root:es" {
			t.Fatalf("ownership_model.tls_directory.owner = %v, want root:es", got)
		}
		for index, raw := range model["tls_files"].([]any) {
			if got := jsonMap(t, raw)["owner"]; got != "root:es" {
				t.Fatalf("ownership_model.tls_files[%d].owner = %v, want root:es", index, got)
			}
		}
	})

	t.Run("ownership live service user and group are separate", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewSummaryFixture(t)
		fixture.Meta["es"]["effective_user"] = "eu-post"
		fixture.Meta["es"]["effective_group"] = "eg-post"
		summary := ESConfigTLSPrepRulesRunSummary(t, fixture)
		posture := jsonMap(t, jsonMap(t, summary["ownership_model"])["live_service_posture"])
		if got := posture["user"]; got != "eu-post" {
			t.Fatalf("live_service_posture.user = %v, want eu-post", got)
		}
		if got := posture["group"]; got != "eg-post" {
			t.Fatalf("live_service_posture.group = %v, want eg-post", got)
		}
	})
}

func TestRemoteAlphaESConfigTLSPrepRulesSummaryPreservedPathAndSecurity(t *testing.T) {
	t.Parallel()

	inferenceCases := []struct {
		name           string
		healthURL      string
		contractURL    string
		healthStatus   string
		contractStatus string
	}{
		{"non-https health url", "http://10.0.0.10:8445/health", "https://10.0.0.10:8445/v1/executions:contract", "pass", "pass"},
		{"localhost", "https://localhost:8445/health", "https://localhost:8445/v1/executions:contract", "pass", "pass"},
		{"subdomain localhost", "https://es.localhost:8445/health", "https://es.localhost:8445/v1/executions:contract", "pass", "pass"},
		{"ipv4 loopback", "https://127.0.0.1:8445/health", "https://127.0.0.1:8445/v1/executions:contract", "pass", "pass"},
		{"ipv6 loopback", "https://[::1]:8445/health", "https://[::1]:8445/v1/executions:contract", "pass", "pass"},
		{"malformed url without host", "https:///health", "https:///v1/executions:contract", "pass", "pass"},
		{"failed health probe", "https://10.0.0.10:8445/health", "https://10.0.0.10:8445/v1/executions:contract", "fail", "pass"},
		{"failed contract probe", "https://10.0.0.10:8445/health", "https://10.0.0.10:8445/v1/executions:contract", "pass", "fail"},
	}
	for _, item := range inferenceCases {
		item := item
		t.Run("not inferred for "+item.name, func(t *testing.T) {
			t.Parallel()
			fixture := ESConfigTLSPrepRulesNewSummaryFixture(t)
			fixture.Meta["es_health"]["url"] = item.healthURL
			fixture.Meta["es_health"]["status"] = item.healthStatus
			fixture.Meta["es_contract"]["url"] = item.contractURL
			fixture.Meta["es_contract"]["status"] = item.contractStatus
			summary := ESConfigTLSPrepRulesRunSummary(t, fixture)
			direct := jsonMap(t, jsonMap(t, summary["preserved_remote_path"])["direct_https_mtls"])
			if got := direct["status"]; got != "not_proven" {
				t.Fatalf("direct_https_mtls.status = %v, want not_proven: %v", got, direct)
			}
			if got := direct["value"]; got != nil {
				t.Fatalf("direct_https_mtls.value = %v, want null", got)
			}
			urls := jsonMap(t, direct["urls"])
			if got := urls["es_health"]; got != item.healthURL {
				t.Fatalf("direct_https_mtls.urls.es_health = %v, want %s", got, item.healthURL)
			}
			if got := urls["es_contract"]; got != item.contractURL {
				t.Fatalf("direct_https_mtls.urls.es_contract = %v, want %s", got, item.contractURL)
			}
			statuses := jsonMap(t, direct["probe_statuses"])
			if got := statuses["es_health"]; got != item.healthStatus {
				t.Fatalf("probe_statuses.es_health = %v, want %s", got, item.healthStatus)
			}
			if got := statuses["es_contract"]; got != item.contractStatus {
				t.Fatalf("probe_statuses.es_contract = %v, want %s", got, item.contractStatus)
			}
		})
	}

	sharedCases := []struct {
		name          string
		status        string
		narrow        bool
		supplementary []string
		wantStatus    string
		wantValue     any
	}{
		{"passing status without narrow proof", "pass", false, nil, "not_proven", nil},
		{"failing status with narrow flag", "fail", true, nil, "not_proven", nil},
		{"passing narrow account", "pass", true, []string{"docker"}, "derived", false},
	}
	for _, item := range sharedCases {
		item := item
		t.Run("shared account model "+item.name, func(t *testing.T) {
			t.Parallel()
			fixture := ESConfigTLSPrepRulesNewSummaryFixture(t)
			fixture.Meta["service_account"]["status"] = item.status
			fixture.Meta["service_account"]["narrow_dedicated_account"] = item.narrow
			fixture.Meta["service_account"]["primary_group"] = "es"
			if item.supplementary != nil {
				fixture.Meta["service_account"]["supplementary_groups"] = ESConfigTLSPrepRulesAnySlice(item.supplementary)
			} else {
				fixture.Meta["service_account"]["supplementary_groups"] = []any{}
			}
			summary := ESConfigTLSPrepRulesRunSummary(t, fixture)
			model := jsonMap(t, jsonMap(t, summary["security"])["shared_unix_account_model_introduced"])
			if got := model["status"]; got != item.wantStatus {
				t.Fatalf("shared model status = %v, want %s: %v", got, item.wantStatus, model)
			}
			if got := model["value"]; got != item.wantValue {
				t.Fatalf("shared model value = %v, want %v", got, item.wantValue)
			}
			if basis, _ := model["basis"].(string); basis == "" {
				t.Fatal("shared model basis empty")
			}
			if got := model["primary_group"]; got != "es" {
				t.Fatalf("shared model primary_group = %v, want es", got)
			}
			gotSupp := jsonStringSlice(t, model["supplementary_groups"])
			if item.supplementary != nil {
				if !slices.Equal(gotSupp, item.supplementary) {
					t.Fatalf("shared model supplementary_groups = %v, want %v", gotSupp, item.supplementary)
				}
			} else if len(gotSupp) != 0 {
				t.Fatalf("shared model supplementary_groups = %v, want none", gotSupp)
			}
		})
	}
}

type ESConfigTLSPrepRulesApplyOptions struct {
	AdjustOwnership func(map[string]string)
	ESGroups        string
	DSGroups        string
}

type ESConfigTLSPrepRulesApplyFixture struct {
	TmpDir             string
	FakeBin            string
	SourceTLSDir       string
	ESBinaryPath       string
	AGSBinaryPath      string
	ARSBinaryPath      string
	EGSBinPath         string
	AGSConfigPath      string
	ARSConfigPath      string
	EGSConfigPath      string
	ESConfigPath       string
	HealthcheckEnvPath string
	UnitPath           string
	DedicatedTLSDir    string
	SummaryPath        string
	BackupRoot         string
	BackupSentinelPath string
	BackupPathFile     string
	MutationLogPath    string
	BackupTimestamp    string
	OriginalConfig     string
	Ownerships         map[string]string
}

func ESConfigTLSPrepRulesNewApplyFixture(t *testing.T, options *ESConfigTLSPrepRulesApplyOptions) *ESConfigTLSPrepRulesApplyFixture {
	t.Helper()
	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.Mkdir(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	writeBinary := func(name string) string {
		path := filepath.Join(tmpDir, name)
		if err := os.WriteFile(path, []byte("binary"), 0o755); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return path
	}
	esBinaryPath := writeBinary("fake-es")
	agsBinaryPath := writeBinary("fake-ags")
	arsBinaryPath := writeBinary("fake-ars")
	egsBinaryPath := writeBinary("fake-egs")
	sourceTLSDir := filepath.Join(tmpDir, "tls")
	if err := os.Mkdir(sourceTLSDir, 0o755); err != nil {
		t.Fatalf("mkdir source tls: %v", err)
	}
	for _, name := range []string{
		"es-server-cert.pem",
		"es-server-key.pem",
		"es-client-cert.pem",
		"es-client-key.pem",
		"runtime-ca.pem",
		"combined-service-ca-bundle.pem",
		"operator-client-cert.pem",
		"operator-client-key.pem",
	} {
		if err := os.WriteFile(filepath.Join(sourceTLSDir, name), []byte(name+"\n"), 0o600); err != nil {
			t.Fatalf("write tls file %s: %v", name, err)
		}
	}
	esConfigPath := filepath.Join(tmpDir, "es.json")
	originalConfig := fmt.Sprintf(`{
  "authorization": {"allowed_spiffe_path_prefixes": ["operator/local"]},
  "dependencies": {
    "artifact_registry": {
      "base_url": "https://127.0.0.1:8442",
      "client_cert_file": %q,
      "client_key_file": %q,
      "root_ca_file": %q,
      "server_name": "server.artifact-registry.internal",
      "timeout_seconds": 5
    },
    "execution_governance": {
      "base_url": "https://127.0.0.1:8443",
      "client_cert_file": %q,
      "client_key_file": %q,
      "root_ca_file": %q,
      "server_name": "server.execution-governance.internal",
      "timeout_seconds": 5
    }
  },
  "execution": {
    "results_root_dir": "/var/lib/execution-substrate/es-results",
    "spire_workload_api_socket_path": "/run/spire/sockets/agent.sock",
    "staging_root_dir": "/var/lib/execution-substrate/es-staging"
  },
  "http": {"bind_address": "10.0.0.10", "port": 8445},
  "tls": {
    "cert_file": %q,
    "client_ca_file": %q,
    "key_file": %q,
    "min_version": "TLS1.3"
  }
}
`,
		filepath.Join(sourceTLSDir, "es-client-cert.pem"),
		filepath.Join(sourceTLSDir, "es-client-key.pem"),
		filepath.Join(sourceTLSDir, "runtime-ca.pem"),
		filepath.Join(sourceTLSDir, "es-client-cert.pem"),
		filepath.Join(sourceTLSDir, "es-client-key.pem"),
		filepath.Join(sourceTLSDir, "runtime-ca.pem"),
		filepath.Join(sourceTLSDir, "es-server-cert.pem"),
		filepath.Join(sourceTLSDir, "runtime-ca.pem"),
		filepath.Join(sourceTLSDir, "es-server-key.pem"),
	)
	if err := os.WriteFile(esConfigPath, []byte(originalConfig), 0o600); err != nil {
		t.Fatalf("write es config: %v", err)
	}
	writeConfig := func(name string, port int) string {
		path := filepath.Join(tmpDir, name)
		content := fmt.Sprintf(`{"http":{"bind_address":"127.0.0.1","port":%d}}`, port)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return path
	}
	agsConfigPath := writeConfig("ags.json", 8444)
	arsConfigPath := writeConfig("ars.json", 8442)
	egsConfigPath := writeConfig("egs.json", 8443)
	healthcheckEnvPath := filepath.Join(tmpDir, "healthcheck.env")
	healthContent := strings.Join([]string{
		"CA_CERT=" + filepath.Join(sourceTLSDir, "combined-service-ca-bundle.pem"),
		"OPERATOR_CERT=" + filepath.Join(sourceTLSDir, "operator-client-cert.pem"),
		"OPERATOR_KEY=" + filepath.Join(sourceTLSDir, "operator-client-key.pem"),
		"",
	}, "\n")
	if err := os.WriteFile(healthcheckEnvPath, []byte(healthContent), 0o600); err != nil {
		t.Fatalf("write healthcheck env: %v", err)
	}
	unitPath := filepath.Join(tmpDir, "es.service")
	unitContent := fmt.Sprintf("[Service]\nExecStart=%s -config %s\n", esBinaryPath, esConfigPath)
	if err := os.WriteFile(unitPath, []byte(unitContent), 0o644); err != nil {
		t.Fatalf("write unit: %v", err)
	}
	dedicatedTLSDir := filepath.Join(tmpDir, "es-tls")
	ownerships := map[string]string{
		esConfigPath:    fmt.Sprintf("root:es 640 %s", esConfigPath),
		dedicatedTLSDir: fmt.Sprintf("root:es 710 %s", dedicatedTLSDir),
	}
	for _, path := range ESConfigTLSPrepRulesTLSFiles(dedicatedTLSDir) {
		ownerships[path] = fmt.Sprintf("root:es 640 %s", path)
	}
	esGroups := "es"
	dsGroups := "ds adm wheel"
	if options != nil {
		if options.ESGroups != "" {
			esGroups = options.ESGroups
		}
		if options.DSGroups != "" {
			dsGroups = options.DSGroups
		}
		if options.AdjustOwnership != nil {
			options.AdjustOwnership(ownerships)
		}
	}
	setupFakeESConfigTLSPrepCommands(t, fakeBin, unitPath, esConfigPath, esBinaryPath,
		agsBinaryPath, agsConfigPath, arsBinaryPath, arsConfigPath, egsBinaryPath, egsConfigPath,
		esGroups, dsGroups, ownerships)
	return &ESConfigTLSPrepRulesApplyFixture{
		TmpDir:             tmpDir,
		FakeBin:            fakeBin,
		SourceTLSDir:       sourceTLSDir,
		ESBinaryPath:       esBinaryPath,
		AGSBinaryPath:      agsBinaryPath,
		ARSBinaryPath:      arsBinaryPath,
		EGSBinPath:         egsBinaryPath,
		AGSConfigPath:      agsConfigPath,
		ARSConfigPath:      arsConfigPath,
		EGSConfigPath:      egsConfigPath,
		ESConfigPath:       esConfigPath,
		HealthcheckEnvPath: healthcheckEnvPath,
		UnitPath:           unitPath,
		DedicatedTLSDir:    dedicatedTLSDir,
		SummaryPath:        filepath.Join(tmpDir, "es-config-tls-prep-summary.json"),
		BackupRoot:         filepath.Join(tmpDir, "backup-root"),
		BackupSentinelPath: filepath.Join(tmpDir, "backup-snapshot.ready"),
		BackupPathFile:     filepath.Join(tmpDir, "backup-path.txt"),
		MutationLogPath:    filepath.Join(tmpDir, "mutation.log"),
		BackupTimestamp:    "20260425T121314Z",
		OriginalConfig:     originalConfig,
		Ownerships:         ownerships,
	}
}

func ESConfigTLSPrepRulesApplyEnv(t *testing.T, fixture *ESConfigTLSPrepRulesApplyFixture, extra ...string) []string {
	t.Helper()
	base := []string{
		"REMOTE_ALPHA_SUMMARY_PATH=" + fixture.SummaryPath,
		"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false",
		"REMOTE_ALPHA_TEST_BACKUP_ROOT=" + fixture.BackupRoot,
		"REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH=" + fixture.BackupSentinelPath,
		"REMOTE_ALPHA_TEST_BACKUP_PATH_FILE=" + fixture.BackupPathFile,
		"REMOTE_ALPHA_TEST_BACKUP_TIMESTAMP=" + fixture.BackupTimestamp,
		"REMOTE_ALPHA_TEST_MUTATION_LOG_PATH=" + fixture.MutationLogPath,
	}
	return ESConfigTLSPrepRulesEnv(t, fixture.FakeBin, append(base, extra...)...)
}

func ESConfigTLSPrepRulesApplyShell(fixture *ESConfigTLSPrepRulesApplyFixture, args string, prefix string) string {
	body := esConfigTLSPrepExpectedSliceShell(
		fixture.ESBinaryPath,
		fixture.ESConfigPath,
		fixture.HealthcheckEnvPath,
		fixture.UnitPath,
		fixture.DedicatedTLSDir,
	)
	if prefix != "" {
		body += "\n" + prefix
	}
	body += "\nremote_alpha_es_config_tls_prep_main"
	if args != "" {
		body += " " + args
	}
	return body
}

func ESConfigTLSPrepRulesWriteDualCurlStandIn(t *testing.T, fakeBin string) {
	t.Helper()
	script := `#!/bin/bash
log="${FAKE_CURL_LOG:-}"
if [ -n "$log" ]; then
  printf 'curl %s\n' "$*" >> "$log"
fi
args=("$@")
wformat=""
url=""
show_error="false"
fail_with_body="false"
index=0
while [ "$index" -lt "${#args[@]}" ]; do
  arg="${args[$index]}"
  case "$arg" in
    --write-out)
      index=$((index + 1))
      wformat="${args[$index]}"
      ;;
    --cacert|--cert|--key)
      index=$((index + 1))
      ;;
    --show-error)
      show_error="true"
      ;;
    --fail-with-body)
      fail_with_body="true"
      ;;
    --silent)
      ;;
    http://*|https://*)
      url="$arg"
      ;;
  esac
  index=$((index + 1))
done
case "$url" in
  *"/health")
    status="${FAKE_HEALTH_STATUS:-200}"
    body="${FAKE_HEALTH_BODY:-}"
    error_text="${FAKE_HEALTH_ERROR:-curl: (22) The requested URL returned error: $status}"
    exit_code="${FAKE_HEALTH_EXIT:-0}"
    ;;
  *":contract")
    status="${FAKE_CONTRACT_STATUS:-200}"
    body="${FAKE_CONTRACT_BODY:-}"
    error_text="${FAKE_CONTRACT_ERROR:-curl: (22) The requested URL returned error: $status}"
    exit_code="${FAKE_CONTRACT_EXIT:-0}"
    ;;
  *)
    echo "unexpected curl url: $url" >&2
    exit 1
    ;;
esac
printf '%s' "$body"
if [ -n "$wformat" ]; then
  http_code='%{http_code}'
  printf '%s' "${wformat//"$http_code"/$status}"
fi
if [ "$fail_with_body" = "true" ] && [ "$status" != "000" ] && [ "$status" -ge 400 ]; then
  if [ "$show_error" = "true" ]; then
    printf '%s\n' "$error_text" >&2
  fi
  exit 22
fi
if [ "$exit_code" != "0" ]; then
  if [ "$show_error" = "true" ]; then
    printf '%s\n' "$error_text" >&2
  fi
  exit "$exit_code"
fi
exit 0
`
	writeExecutable(t, fakeBin, "curl", script)
}

func ESConfigTLSPrepRulesWritePostSystemctlStandIn(t *testing.T, fixture *ESConfigTLSPrepRulesApplyFixture) {
	t.Helper()
	script := `#!/bin/bash
if [ -n "${FAKE_MUTATION_LOG:-}" ]; then
  printf 'systemctl %s\n' "$*" >> "${FAKE_MUTATION_LOG}"
elif [ -n "${REMOTE_ALPHA_TEST_MUTATION_LOG_PATH:-}" ]; then
  printf 'systemctl %s\n' "$*" >> "${REMOTE_ALPHA_TEST_MUTATION_LOG_PATH}"
fi
if [ "${1:-}" = "restart" ]; then
  if [ "${FAKE_RESTART_RC:-0}" != "0" ]; then
    exit "${FAKE_RESTART_RC}"
  fi
  if [ -n "${FAKE_SYSTEMCTL_MARKER:-}" ]; then
    : > "${FAKE_SYSTEMCTL_MARKER}"
  fi
  exit 0
fi
if [ "${1:-}" = "is-enabled" ]; then
  exit 0
fi
if [ "${1:-}" = "show" ]; then
  service="${2:-}"
  es_user=""
  es_group=""
  es_active_state="active"
  if [ -n "${FAKE_SYSTEMCTL_MARKER:-}" ] && [ -f "${FAKE_SYSTEMCTL_MARKER}" ]; then
    es_user="${FAKE_POST_USER:-}"
    es_group="${FAKE_POST_GROUP:-}"
    es_active_state="${FAKE_POST_ACTIVE_STATE:-active}"
  fi
  case "$service" in
    es.service)
      printf 'User=%s\nGroup=%s\n' "$es_user" "$es_group"
      printf 'ExecStart={ path=%s ; argv[]=%s -config %s }\n' @ES_BIN@ @ES_BIN@ @ES_CONFIG@
      printf 'FragmentPath=%s\n' @UNIT@
      printf 'ActiveState=%s\nSubState=running\n' "$es_active_state"
      ;;
    ags.service)
      printf 'User=ags\nGroup=ags\n'
      printf 'ExecStart={ path=%s ; argv[]=%s -config %s }\n' @AGS_BIN@ @AGS_BIN@ @AGS_CONFIG@
      printf 'FragmentPath=/etc/systemd/system/ags.service\nActiveState=active\nSubState=running\n'
      ;;
    ars.service)
      printf 'User=ars\nGroup=ars\n'
      printf 'ExecStart={ path=%s ; argv[]=%s -config %s }\n' @ARS_BIN@ @ARS_BIN@ @ARS_CONFIG@
      printf 'FragmentPath=/etc/systemd/system/ars.service\nActiveState=active\nSubState=running\n'
      ;;
    egs.service)
      printf 'User=egs\nGroup=egs\n'
      printf 'ExecStart={ path=%s ; argv[]=%s -config %s }\n' @EGS_BIN@ @EGS_BIN@ @EGS_CONFIG@
      printf 'FragmentPath=/etc/systemd/system/egs.service\nActiveState=active\nSubState=running\n'
      ;;
    *)
      exit 1
      ;;
  esac
  exit 0
fi
exit 1
`
	replacements := []string{
		"@ES_BIN@", ESConfigTLSPrepRulesShellValue(fixture.ESBinaryPath),
		"@ES_CONFIG@", ESConfigTLSPrepRulesShellValue(fixture.ESConfigPath),
		"@UNIT@", ESConfigTLSPrepRulesShellValue(fixture.UnitPath),
		"@AGS_BIN@", ESConfigTLSPrepRulesShellValue(fixture.AGSBinaryPath),
		"@AGS_CONFIG@", ESConfigTLSPrepRulesShellValue(fixture.AGSConfigPath),
		"@ARS_BIN@", ESConfigTLSPrepRulesShellValue(fixture.ARSBinaryPath),
		"@ARS_CONFIG@", ESConfigTLSPrepRulesShellValue(fixture.ARSConfigPath),
		"@EGS_BIN@", ESConfigTLSPrepRulesShellValue(fixture.EGSBinPath),
		"@EGS_CONFIG@", ESConfigTLSPrepRulesShellValue(fixture.EGSConfigPath),
	}
	script = strings.NewReplacer(replacements...).Replace(script)
	writeExecutable(t, fixture.FakeBin, "systemctl", script)
}

func ESConfigTLSPrepRulesAssertConfigUnchanged(t *testing.T, fixture *ESConfigTLSPrepRulesApplyFixture) {
	t.Helper()
	if got := mustRead(t, fixture.ESConfigPath); got != fixture.OriginalConfig {
		t.Fatalf("ES config changed despite failed apply:\n%s", got)
	}
}

func ESConfigTLSPrepRulesAssertNoRestart(t *testing.T, fixture *ESConfigTLSPrepRulesApplyFixture) {
	t.Helper()
	logText := readIfExists(fixture.MutationLogPath)
	if strings.Contains(logText, "restart") {
		t.Fatalf("apply restarted ES despite an earlier failure:\n%s", logText)
	}
}

func TestRemoteAlphaESConfigTLSPrepRulesApplySuccessSummaryAndRestart(t *testing.T) {
	t.Parallel()

	fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
	realChmod, err := exec.LookPath("chmod")
	if err != nil {
		t.Fatalf("find chmod: %v", err)
	}
	writeExecutable(t, fixture.FakeBin, "chmod", fmt.Sprintf("#!/bin/sh\nexec %q \"$@\"\n", realChmod))
	stateFile := filepath.Join(fixture.TmpDir, "prep-state.txt")
	if err := os.WriteFile(stateFile, []byte("missing"), 0o600); err != nil {
		t.Fatalf("write prep state: %v", err)
	}
	env := ESConfigTLSPrepRulesApplyEnv(t, fixture, "REMOTE_ALPHA_TEST_PREP_ACCOUNT_STATE_FILE="+stateFile)
	body := ESConfigTLSPrepRulesApplyShell(fixture, "", "umask 077")
	stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
	if code != 0 {
		t.Fatalf("apply exited %d: %s%s", code, stdout, stderr)
	}
	if got := strings.TrimSpace(stdout); got != fixture.SummaryPath {
		t.Fatalf("apply stdout = %q, want summary path %q", got, fixture.SummaryPath)
	}
	if _, err := os.Stat(fixture.BackupSentinelPath); err != nil {
		t.Fatalf("backup sentinel missing: %v", err)
	}
	backupPath := strings.TrimSpace(mustRead(t, fixture.BackupPathFile))
	if backupPath == "" || !strings.HasPrefix(backupPath, fixture.BackupRoot+string(os.PathSeparator)) {
		t.Fatalf("backup path file %q not under %q", backupPath, fixture.BackupRoot)
	}
	summary := readJSONFile(t, fixture.SummaryPath)
	mode := jsonMap(t, summary["mode"])
	if got := mode["name"]; got != "apply" {
		t.Fatalf("mode.name = %v, want apply", got)
	}
	if got := mode["non_mutating"]; got != false {
		t.Fatalf("mode.non_mutating = %v, want false", got)
	}
	if got := mode["output"]; got != "summary_file" {
		t.Fatalf("mode.output = %v, want summary_file", got)
	}
	result := jsonMap(t, summary["result"])
	if got := result["status"]; got != "pass" {
		t.Fatalf("result.status = %v, want pass", got)
	}
	if got := result["ok"]; got != true {
		t.Fatalf("result.ok = %v, want true", got)
	}
	if got := result["non_mutating"]; got != false {
		t.Fatalf("result.non_mutating = %v, want false", got)
	}
	planPrep := jsonMap(t, jsonMap(t, summary["plan"])["prep_account"])
	for key, want := range map[string]any{
		"user":               "es",
		"group":              "es",
		"user_exists":        false,
		"group_exists":       false,
		"exists":             false,
		"would_create_user":  true,
		"would_create_group": true,
		"status":             "missing",
		"apply_ready":        true,
		"blocker":            false,
	} {
		if got := planPrep[key]; got != want {
			t.Fatalf("plan.prep_account.%s = %v, want %v", key, got, want)
		}
	}
	validation := jsonMap(t, summary["validation"])
	narrowness := jsonMap(t, validation["prep_account_narrowness"])
	if got := narrowness["status"]; got != "pass" {
		t.Fatalf("validation.prep_account_narrowness.status = %v, want post-apply pass", got)
	}
	if got := narrowness["narrow_dedicated_account"]; got != true {
		t.Fatalf("validation.prep_account_narrowness.narrow_dedicated_account = %v", got)
	}
	if got := narrowness["user_exists"]; got != true {
		t.Fatalf("validation.prep_account_narrowness.user_exists = %v, want post-apply true", got)
	}
	backup := jsonMap(t, summary["backup"])
	if got := backup["status"]; got != "created" {
		t.Fatalf("backup.status = %v, want created", got)
	}
	if got := backup["path"]; got != backupPath {
		t.Fatalf("backup.path = %v, want %q", got, backupPath)
	}
	preAccount := jsonMap(t, backup["pre_apply_prep_account"])
	for key, want := range map[string]any{
		"user_exists":        false,
		"group_exists":       false,
		"status":             "missing",
		"would_create_user":  true,
		"would_create_group": true,
	} {
		if got := preAccount[key]; got != want {
			t.Fatalf("backup.pre_apply_prep_account.%s = %v, want %v", key, got, want)
		}
	}
	preService := jsonMap(t, backup["pre_apply_service"])
	if got := preService["name"]; got != "es" {
		t.Fatalf("backup.pre_apply_service.name = %v, want es", got)
	}
	healthRecord := jsonMap(t, validation["local_es_health"])
	if got := healthRecord["status"]; got != "pass" {
		t.Fatalf("validation.local_es_health.status = %v", got)
	}
	if got := healthRecord["ready"]; got != true {
		t.Fatalf("validation.local_es_health.ready = %v, want true", got)
	}
	if got := healthRecord["url"]; got != "https://10.0.0.10:8445/health" {
		t.Fatalf("validation.local_es_health.url = %v", got)
	}
	contractRecord := jsonMap(t, validation["local_es_contract_probe"])
	if got := contractRecord["status"]; got != "pass" {
		t.Fatalf("validation.local_es_contract_probe.status = %v", got)
	}
	if got := contractRecord["schema_version"]; got != "execution-substrate.producer-contract/v1" {
		t.Fatalf("validation.local_es_contract_probe.schema_version = %v", got)
	}
	if got := contractRecord["url"]; got != "https://10.0.0.10:8445/v1/executions:contract" {
		t.Fatalf("validation.local_es_contract_probe.url = %v", got)
	}
	ownership := jsonMap(t, validation["ownership"])
	if got := ownership["status"]; got != "pass" {
		t.Fatalf("validation.ownership.status = %v", got)
	}
	if got := ownership["inspection_mode"]; got != "validate" {
		t.Fatalf("validation.ownership.inspection_mode = %v, want validate", got)
	}
	for _, raw := range ownership["items"].([]any) {
		item := jsonMap(t, raw)
		if got := item["status"]; got != "pass" {
			t.Fatalf("validation.ownership item status = %v, want pass: %v", got, item)
		}
	}
	for _, name := range []string{"ags", "ars", "egs"} {
		posture := jsonMap(t, validation[name+"_service_posture"])
		if got := posture["effective_user"]; got != name {
			t.Fatalf("validation.%s_service_posture.effective_user = %v, want %s", name, got, name)
		}
	}
	info, err := os.Stat(fixture.SummaryPath)
	if err != nil {
		t.Fatalf("stat summary: %v", err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("summary mode = %04o, want 0644", info.Mode().Perm())
	}
	mutationLog := mustRead(t, fixture.MutationLogPath)
	for _, want := range []string{"groupadd", "useradd", "systemctl restart"} {
		if !strings.Contains(mutationLog, want) {
			t.Fatalf("mutation log missing %q:\n%s", want, mutationLog)
		}
	}
	groupIndex := strings.Index(mutationLog, "groupadd")
	userIndex := strings.Index(mutationLog, "useradd")
	restartIndex := strings.Index(mutationLog, "systemctl restart")
	if !(groupIndex >= 0 && groupIndex < userIndex && userIndex < restartIndex) {
		t.Fatalf("mutation order wrong (groupadd %d, useradd %d, restart %d):\n%s",
			groupIndex, userIndex, restartIndex, mutationLog)
	}
	rewritten := readJSONFile(t, fixture.ESConfigPath)
	if got := jsonMap(t, rewritten["tls"])["cert_file"]; got != filepath.Join(fixture.DedicatedTLSDir, "es-server-cert.pem") {
		t.Fatalf("rewritten tls.cert_file = %v", got)
	}
}

func TestRemoteAlphaESConfigTLSPrepRulesCheckOnlySummaryAndProbeFailures(t *testing.T) {
	t.Parallel()

	probeFailures := []struct {
		name         string
		env          []string
		wantStatus   string
		wantBlocker  string
		wantContract string
	}{
		{
			name: "health probe failure",
			env: []string{
				"FAKE_HEALTH_STATUS=503",
				"FAKE_HEALTH_BODY={}",
				"FAKE_CONTRACT_STATUS=200",
				"FAKE_CONTRACT_BODY=" + ESConfigTLSPrepRulesValidContractJSON,
			},
			wantStatus:   "fail",
			wantBlocker:  "/health",
			wantContract: "pass",
		},
		{
			name: "contract probe failure",
			env: []string{
				"FAKE_HEALTH_STATUS=200",
				"FAKE_HEALTH_BODY={\"status\":\"healthy\",\"ready\":true,\"service\":\"execution\"}",
				"FAKE_CONTRACT_STATUS=503",
				"FAKE_CONTRACT_BODY={}",
			},
			wantStatus:   "pass",
			wantBlocker:  "producer-contract",
			wantContract: "fail",
		},
	}
	for _, item := range probeFailures {
		item := item
		t.Run("check-only reports "+item.name, func(t *testing.T) {
			t.Parallel()
			fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
			ESConfigTLSPrepRulesWriteDualCurlStandIn(t, fixture.FakeBin)
			env := ESConfigTLSPrepRulesApplyEnv(t, fixture, item.env...)
			stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "--check-only", ""))
			if code == 0 {
				t.Fatalf("check-only %s exited 0:\n%s%s", item.name, stdout, stderr)
			}
			report := ESConfigTLSPrepRulesJSON(t, stdout)
			if _, err := os.Stat(fixture.SummaryPath); !os.IsNotExist(err) {
				t.Fatalf("check-only probe failure wrote apply summary: %v", err)
			}
			blockers := jsonStringSlice(t, jsonMap(t, report["plan"])["blockers"])
			if len(blockers) == 0 || !strings.Contains(strings.Join(blockers, "\n"), item.wantBlocker) {
				t.Fatalf("check-only blockers = %v, want %s", blockers, item.wantBlocker)
			}
			result := jsonMap(t, report["result"])
			if got := result["status"]; got != "fail" {
				t.Fatalf("check-only result.status = %v, want fail", got)
			}
			if got := result["ok"]; got != false {
				t.Fatalf("check-only result.ok = %v, want false", got)
			}
			mode := jsonMap(t, report["mode"])
			if got := mode["name"]; got != "check_only" {
				t.Fatalf("check-only mode.name = %v", got)
			}
			if got := mode["non_mutating"]; got != true {
				t.Fatalf("check-only mode.non_mutating = %v", got)
			}
			if got := mode["output"]; got != "stdout_json" {
				t.Fatalf("check-only mode.output = %v", got)
			}
			if got := result["non_mutating"]; got != true {
				t.Fatalf("check-only result.non_mutating = %v, want true", got)
			}
			validation := jsonMap(t, report["validation"])
			healthRecord := jsonMap(t, validation["local_es_health"])
			contractRecord := jsonMap(t, validation["local_es_contract_probe"])
			if item.wantStatus == "pass" {
				if healthRecord["status"] != "pass" {
					t.Fatalf("check-only health status = %v, want pass", healthRecord["status"])
				}
				if healthRecord["ready"] != true {
					t.Fatalf("check-only health ready = %v, want true", healthRecord["ready"])
				}
				if healthRecord["url"] != "https://10.0.0.10:8445/health" {
					t.Fatalf("check-only health url = %v", healthRecord["url"])
				}
			} else {
				if healthRecord["status"] != "fail" {
					t.Fatalf("check-only health status = %v, want fail", healthRecord["status"])
				}
				if healthRecord["url"] != "https://10.0.0.10:8445/health" {
					t.Fatalf("check-only health url = %v", healthRecord["url"])
				}
			}
			if contractRecord["status"] != item.wantContract {
				t.Fatalf("check-only contract status = %v, want %s", contractRecord["status"], item.wantContract)
			}
			if item.wantContract == "pass" && contractRecord["schema_version"] != "execution-substrate.producer-contract/v1" {
				t.Fatalf("check-only contract schema_version = %v", contractRecord["schema_version"])
			}
			if contractRecord["url"] != "https://10.0.0.10:8445/v1/executions:contract" {
				t.Fatalf("check-only contract url = %v", contractRecord["url"])
			}
			for _, name := range []string{"ags", "ars", "egs"} {
				posture := jsonMap(t, validation[name+"_service_posture"])
				if got := posture["effective_user"]; got != name {
					t.Fatalf("check-only %s posture effective_user = %v, want %s", name, got, name)
				}
			}
			ownership := jsonMap(t, validation["ownership"])
			if got := ownership["inspection_mode"]; got != "inspect" {
				t.Fatalf("check-only ownership inspection_mode = %v, want inspect", got)
			}
			for _, raw := range ownership["items"].([]any) {
				entry := jsonMap(t, raw)
				if got := entry["status"]; got != "matches" {
					t.Fatalf("check-only ownership item status = %v, want matches: %v", got, entry)
				}
			}
		})
	}
}

func TestRemoteAlphaESConfigTLSPrepRulesApplyPostCheckFailures(t *testing.T) {
	t.Parallel()

	type ESConfigTLSPrepRulesPostCase struct {
		name  string
		env   []string
		setup func(t *testing.T, fixture *ESConfigTLSPrepRulesApplyFixture)
		check func(t *testing.T, summary map[string]any, combined string)
	}
	cases := []ESConfigTLSPrepRulesPostCase{
		{
			name: "service user not root after restart",
			env:  []string{"FAKE_POST_USER=es"},
			setup: func(t *testing.T, fixture *ESConfigTLSPrepRulesApplyFixture) {
				ESConfigTLSPrepRulesWritePostSystemctlStandIn(t, fixture)
			},
			check: func(t *testing.T, summary map[string]any, combined string) {
				posture := jsonMap(t, jsonMap(t, summary["validation"])["es_service_posture"])
				if got := posture["effective_user"]; got != "es" {
					t.Fatalf("validation.es_service_posture.effective_user = %v, want es", got)
				}
			},
		},
		{
			name: "service group not root after restart",
			env:  []string{"FAKE_POST_GROUP=es"},
			setup: func(t *testing.T, fixture *ESConfigTLSPrepRulesApplyFixture) {
				ESConfigTLSPrepRulesWritePostSystemctlStandIn(t, fixture)
			},
			check: func(t *testing.T, summary map[string]any, combined string) {
				posture := jsonMap(t, jsonMap(t, summary["validation"])["es_service_posture"])
				if got := posture["effective_group"]; got != "es" {
					t.Fatalf("validation.es_service_posture.effective_group = %v, want es", got)
				}
			},
		},
		{
			name: "service inactive after restart",
			env:  []string{"FAKE_POST_ACTIVE_STATE=inactive"},
			setup: func(t *testing.T, fixture *ESConfigTLSPrepRulesApplyFixture) {
				ESConfigTLSPrepRulesWritePostSystemctlStandIn(t, fixture)
			},
			check: func(t *testing.T, summary map[string]any, combined string) {
				posture := jsonMap(t, jsonMap(t, summary["validation"])["es_service_posture"])
				if got := posture["active"]; got != false {
					t.Fatalf("validation.es_service_posture.active = %v, want false", got)
				}
			},
		},
		{
			name: "restart failure",
			env:  []string{"FAKE_RESTART_RC=1"},
			setup: func(t *testing.T, fixture *ESConfigTLSPrepRulesApplyFixture) {
				ESConfigTLSPrepRulesWritePostSystemctlStandIn(t, fixture)
			},
			check: func(t *testing.T, summary map[string]any, combined string) {
				if !strings.Contains(combined, "validation failures") {
					t.Fatalf("restart failure output does not report validation failures: %q", combined)
				}
			},
		},
		{
			name: "health probe not ready",
			env: []string{
				"FAKE_HEALTH_STATUS=200",
				"FAKE_HEALTH_BODY={\"status\":\"unhealthy\",\"ready\":false}",
				"FAKE_CONTRACT_STATUS=200",
				"FAKE_CONTRACT_BODY=" + ESConfigTLSPrepRulesValidContractJSON,
			},
			setup: func(t *testing.T, fixture *ESConfigTLSPrepRulesApplyFixture) {
				ESConfigTLSPrepRulesWriteDualCurlStandIn(t, fixture.FakeBin)
			},
			check: func(t *testing.T, summary map[string]any, combined string) {
				if got := jsonMap(t, jsonMap(t, summary["validation"])["local_es_health"])["status"]; got != "fail" {
					t.Fatalf("validation.local_es_health.status = %v, want fail", got)
				}
			},
		},
		{
			name: "contract probe failed",
			env: []string{
				"FAKE_HEALTH_STATUS=200",
				"FAKE_HEALTH_BODY={\"status\":\"healthy\",\"ready\":true,\"service\":\"execution\"}",
				"FAKE_CONTRACT_STATUS=200",
				"FAKE_CONTRACT_BODY=" + ESConfigTLSPrepRulesWrongServiceContractJSON,
			},
			setup: func(t *testing.T, fixture *ESConfigTLSPrepRulesApplyFixture) {
				ESConfigTLSPrepRulesWriteDualCurlStandIn(t, fixture.FakeBin)
			},
			check: func(t *testing.T, summary map[string]any, combined string) {
				if got := jsonMap(t, jsonMap(t, summary["validation"])["local_es_contract_probe"])["status"]; got != "fail" {
					t.Fatalf("validation.local_es_contract_probe.status = %v, want fail", got)
				}
			},
		},
		{
			name: "ownership mismatch after apply",
			setup: func(t *testing.T, fixture *ESConfigTLSPrepRulesApplyFixture) {
				value := fmt.Sprintf("root:es 644 %s", fixture.ESConfigPath)
				script := fmt.Sprintf(`#!/bin/sh
if [ "$1" != "-c" ]; then
  exit 1
fi
shift 2
for path in "$@"; do
  if [ "$path" = %q ]; then
    echo %q
  else
    exit 1
  fi
done
`, fixture.ESConfigPath, value)
				writeExecutable(t, fixture.FakeBin, "stat", script)
			},
			check: func(t *testing.T, summary map[string]any, combined string) {
				if got := jsonMap(t, jsonMap(t, summary["validation"])["ownership"])["status"]; got != "fail" {
					t.Fatalf("validation.ownership.status = %v, want fail", got)
				}
			},
		},
	}
	for _, item := range cases {
		item := item
		t.Run(item.name, func(t *testing.T) {
			t.Parallel()
			fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
			if item.setup != nil {
				item.setup(t, fixture)
			}
			marker := ""
			extra := append([]string{}, item.env...)
			if strings.HasPrefix(item.name, "service ") || item.name == "restart failure" {
				marker = filepath.Join(fixture.TmpDir, "post-restart.marker")
				extra = append(extra, "FAKE_SYSTEMCTL_MARKER="+marker)
			}
			env := ESConfigTLSPrepRulesApplyEnv(t, fixture, extra...)
			stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", ""))
			combined := stdout + stderr
			if code == 0 {
				t.Fatalf("%s apply exited 0:\n%s", item.name, combined)
			}
			lines := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
			if got := lines[len(lines)-1]; got != fixture.SummaryPath {
				t.Fatalf("%s stdout last line = %q, want summary path %q\nstdout=%q", item.name, got, fixture.SummaryPath, stdout)
			}
			summary := readJSONFile(t, fixture.SummaryPath)
			item.check(t, summary, combined)
			result := jsonMap(t, summary["result"])
			if item.name == "restart failure" || strings.HasPrefix(item.name, "service ") {
				return
			}
			if got := result["status"]; got != "fail" {
				t.Fatalf("%s result.status = %v, want fail", item.name, got)
			}
			if got := result["ok"]; got != false {
				t.Fatalf("%s result.ok = %v, want false", item.name, got)
			}
		})
	}
}

func TestRemoteAlphaESConfigTLSPrepRulesApplyEarlyRefusalsAndFailureStops(t *testing.T) {
	t.Parallel()

	t.Run("missing source config field refuses before changes", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
		config := readJSONFile(t, fixture.ESConfigPath)
		delete(jsonMap(t, config["tls"]), "cert_file")
		writeJSONFile(t, fixture.ESConfigPath, config)
		modifiedConfig := mustRead(t, fixture.ESConfigPath)
		env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", ""))
		if code == 0 {
			t.Fatalf("missing source TLS cert applied:\n%s%s", stdout, stderr)
		}
		if !strings.Contains(stderr, "ES runtime metadata is missing required health, contract, TLS, or dependency inputs") {
			t.Fatalf("missing source config field refusal %q does not name the missing runtime input", stderr)
		}
		if strings.Contains(stderr, "Traceback") {
			t.Fatalf("missing source config field failure went past its refusal:\n%s", stderr)
		}
		if _, err := os.Stat(fixture.BackupSentinelPath); !os.IsNotExist(err) {
			t.Fatalf("backup was created for invalid source config: %v", err)
		}
		if got := mustRead(t, fixture.ESConfigPath); got != modifiedConfig {
			t.Fatalf("ES config changed despite failed apply:\n%s", got)
		}
		ESConfigTLSPrepRulesAssertNoRestart(t, fixture)
	})

	t.Run("missing healthcheck env key refuses before changes", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
		content := strings.Join([]string{
			"CA_CERT=" + filepath.Join(fixture.SourceTLSDir, "combined-service-ca-bundle.pem"),
			"OPERATOR_CERT=" + filepath.Join(fixture.SourceTLSDir, "operator-client-cert.pem"),
			"",
		}, "\n")
		if err := os.WriteFile(fixture.HealthcheckEnvPath, []byte(content), 0o600); err != nil {
			t.Fatalf("write health env: %v", err)
		}
		env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", ""))
		if code == 0 {
			t.Fatalf("missing healthcheck key applied:\n%s%s", stdout, stderr)
		}
		if !strings.Contains(stderr, "healthcheck env is missing CA_CERT, OPERATOR_CERT, or OPERATOR_KEY") {
			t.Fatalf("missing healthcheck key refusal %q does not name the missing key", stderr)
		}
		if _, err := os.Stat(fixture.BackupSentinelPath); !os.IsNotExist(err) {
			t.Fatalf("backup was created for invalid healthcheck env: %v", err)
		}
		ESConfigTLSPrepRulesAssertConfigUnchanged(t, fixture)
		ESConfigTLSPrepRulesAssertNoRestart(t, fixture)
	})

	t.Run("missing source TLS file refuses before changes", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
		if err := os.Remove(filepath.Join(fixture.SourceTLSDir, "es-server-key.pem")); err != nil {
			t.Fatalf("remove source key: %v", err)
		}
		env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", ""))
		if code == 0 {
			t.Fatalf("missing source TLS file applied:\n%s%s", stdout, stderr)
		}
		missingKey := filepath.Join(fixture.SourceTLSDir, "es-server-key.pem")
		if !strings.Contains(stderr, "tls.key_file does not exist: "+missingKey+"\n") {
			t.Fatalf("missing source TLS refusal %q does not name %s", stderr, missingKey)
		}
		if strings.Contains(stderr, "Traceback") {
			t.Fatalf("missing source TLS failure went past its refusal:\n%s", stderr)
		}
		if _, err := os.Stat(fixture.BackupSentinelPath); !os.IsNotExist(err) {
			t.Fatalf("backup was created with missing source TLS file: %v", err)
		}
		ESConfigTLSPrepRulesAssertConfigUnchanged(t, fixture)
		ESConfigTLSPrepRulesAssertNoRestart(t, fixture)
	})

	t.Run("source config copy failure stops before backup", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
		realPython, err := exec.LookPath("python3")
		if err != nil {
			t.Fatalf("find python3: %v", err)
		}
		script := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -eq 4 ] && [ "$3" = %q ]; then
  case "${4:-}" in
    */source-es-config.json)
      echo "source config copy failure injected" >&2
      exit 1
      ;;
  esac
fi
exec %q "$@"
`, fixture.ESConfigPath, realPython)
		writeExecutable(t, fixture.FakeBin, "python3", script)
		env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", ""))
		if code == 0 {
			t.Fatalf("apply with failing source config copy succeeded:\n%s%s", stdout, stderr)
		}
		if stdout != "" || stderr != "source config copy failure injected\n" {
			t.Fatalf("source config copy failure stdout %q stderr %q, want only the injected refusal", stdout, stderr)
		}
		ESConfigTLSPrepRulesAssertConfigUnchanged(t, fixture)
		if _, err := os.Stat(fixture.BackupSentinelPath); !os.IsNotExist(err) {
			t.Fatalf("apply backed up despite failed source config copy: %v", err)
		}
		if _, err := os.Stat(fixture.DedicatedTLSDir); !os.IsNotExist(err) {
			t.Fatalf("apply made the TLS folder despite failed source config copy: %v", err)
		}
		ESConfigTLSPrepRulesAssertNoRestart(t, fixture)
	})

	t.Run("planned config missing runtime input stops before backup", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
		prefix := `eval "$(declare -f remote_alpha_es_config_tls_prep_render_rewritten_config | ` +
			`sed '1s/remote_alpha_es_config_tls_prep_render_rewritten_config/real_render_rewritten_config/')"
remote_alpha_es_config_tls_prep_render_rewritten_config() {
  real_render_rewritten_config "$@" | sed 's/"bind_address": "10.0.0.10"/"bind_address": ""/'
}
`
		env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", prefix))
		if code == 0 {
			t.Fatalf("apply with an incomplete planned config succeeded:\n%s%s", stdout, stderr)
		}
		if !strings.Contains(stderr, "ES runtime metadata is missing required health, contract, TLS, or dependency inputs") {
			t.Fatalf("planned config refusal %q does not name the missing runtime input", stderr)
		}
		if strings.Contains(stderr, "Traceback") {
			t.Fatalf("planned config failure went past its refusal:\n%s", stderr)
		}
		ESConfigTLSPrepRulesAssertConfigUnchanged(t, fixture)
		if _, err := os.Stat(fixture.BackupSentinelPath); !os.IsNotExist(err) {
			t.Fatalf("apply backed up despite incomplete planned config: %v", err)
		}
		if _, err := os.Stat(fixture.DedicatedTLSDir); !os.IsNotExist(err) {
			t.Fatalf("apply made the TLS folder despite incomplete planned config: %v", err)
		}
		ESConfigTLSPrepRulesAssertNoRestart(t, fixture)
	})

	t.Run("wrong unit ExecStart refuses before changes", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
		script := mustRead(t, filepath.Join(fixture.FakeBin, "systemctl"))
		wrongConfig := filepath.Join(fixture.TmpDir, "wrong-es.json")
		updated := strings.ReplaceAll(script, fixture.ESConfigPath, wrongConfig)
		if updated == script {
			t.Fatal("fake systemctl script did not contain the ES config path")
		}
		writeExecutable(t, fixture.FakeBin, "systemctl", updated)
		env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", ""))
		if code == 0 {
			t.Fatalf("wrong unit ExecStart applied:\n%s%s", stdout, stderr)
		}
		if _, err := os.Stat(fixture.BackupSentinelPath); !os.IsNotExist(err) {
			t.Fatalf("backup was created with wrong unit ExecStart: %v", err)
		}
		ESConfigTLSPrepRulesAssertConfigUnchanged(t, fixture)
		ESConfigTLSPrepRulesAssertNoRestart(t, fixture)
	})

	t.Run("broad pre-existing prep account refuses before backup", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewApplyFixture(t, &ESConfigTLSPrepRulesApplyOptions{ESGroups: "es docker"})
		env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", ""))
		if code == 0 {
			t.Fatalf("broad prep account applied:\n%s%s", stdout, stderr)
		}
		if !strings.Contains(stdout+stderr, "docker") {
			t.Fatalf("broad prep account refusal did not name docker: %q", stdout+stderr)
		}
		if _, err := os.Stat(fixture.BackupSentinelPath); !os.IsNotExist(err) {
			t.Fatalf("backup was created for broad prep account: %v", err)
		}
		ESConfigTLSPrepRulesAssertConfigUnchanged(t, fixture)
		ESConfigTLSPrepRulesAssertNoRestart(t, fixture)
	})

	t.Run("backup creation failure stops before changes", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
		if err := os.WriteFile(fixture.BackupRoot, []byte("not a folder\n"), 0o600); err != nil {
			t.Fatalf("write file at backup root: %v", err)
		}
		env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", ""))
		if code == 0 {
			t.Fatalf("apply with a file at its backup root succeeded:\n%s%s", stdout, stderr)
		}
		if !strings.Contains(stderr, "is not a directory or is a symbolic link") {
			t.Fatalf("apply failure did not name the backup root refusal: %q", stderr)
		}
		if strings.Contains(stderr, "Traceback") {
			t.Fatalf("apply failure went past the backup root refusal:\n%s", stderr)
		}
		ESConfigTLSPrepRulesAssertConfigUnchanged(t, fixture)
		ESConfigTLSPrepRulesAssertNoRestart(t, fixture)
		if _, err := os.Stat(fixture.DedicatedTLSDir); !os.IsNotExist(err) {
			t.Fatalf("apply created the dedicated TLS folder despite failed backup: %v", err)
		}
	})

	t.Run("group-writable summary folder refuses before changes", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
		shared := filepath.Join(fixture.TmpDir, "shared-summary")
		if err := os.Mkdir(shared, 0o700); err != nil {
			t.Fatalf("mkdir shared summary folder: %v", err)
		}
		if err := os.Chmod(shared, 0o770); err != nil {
			t.Fatalf("chmod shared summary folder: %v", err)
		}
		fixture.SummaryPath = filepath.Join(shared, "summary.json")
		env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", ""))
		if code == 0 {
			t.Fatalf("apply wrote its summary inside a group-writable folder:\n%s%s", stdout, stderr)
		}
		if !strings.Contains(stderr, "can be written by its group or others") {
			t.Fatalf("apply failure %q does not name the group-writable folder", stderr)
		}
		ESConfigTLSPrepRulesAssertConfigUnchanged(t, fixture)
		ESConfigTLSPrepRulesAssertNoRestart(t, fixture)
		if _, err := os.Stat(fixture.SummaryPath); !os.IsNotExist(err) {
			t.Fatalf("refused apply wrote its summary: %v", err)
		}
		if _, err := os.Stat(fixture.BackupSentinelPath); !os.IsNotExist(err) {
			t.Fatalf("refused apply backed up: %v", err)
		}
		if _, err := os.Stat(fixture.DedicatedTLSDir); !os.IsNotExist(err) {
			t.Fatalf("refused apply created the TLS folder: %v", err)
		}
	})

	t.Run("TLS folder chmod failure stops before rewrite", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
		writeExecutable(t, fixture.FakeBin, "chmod", "#!/bin/sh\necho 'chmod failure injected' >&2\nexit 1\n")
		env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", ""))
		if code == 0 {
			t.Fatalf("apply with failing chmod succeeded:\n%s%s", stdout, stderr)
		}
		if !strings.Contains(stderr, "chmod failure injected\n") {
			t.Fatalf("apply failure did not name the injected chmod failure: %q", stderr)
		}
		ESConfigTLSPrepRulesAssertConfigUnchanged(t, fixture)
		ESConfigTLSPrepRulesAssertNoRestart(t, fixture)
	})

	t.Run("config write failure stops before restart", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
		prefix := fmt.Sprintf(`eval "$(declare -f remote_alpha_write_service_file | sed '1s/remote_alpha_write_service_file/real_remote_alpha_write_service_file/')"
remote_alpha_write_service_file() {
  if [ "$1" = %q ]; then
    echo "config write failure injected" >&2
    return 1
  fi
  real_remote_alpha_write_service_file "$@"
}
`, fixture.ESConfigPath)
		env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", prefix))
		if code == 0 {
			t.Fatalf("apply with failing config write succeeded:\n%s%s", stdout, stderr)
		}
		if stdout != "" || stderr != "config write failure injected\n" {
			t.Fatalf("config write failure stdout %q stderr %q, want only the injected refusal", stdout, stderr)
		}
		ESConfigTLSPrepRulesAssertConfigUnchanged(t, fixture)
		ESConfigTLSPrepRulesAssertNoRestart(t, fixture)
	})

	t.Run("post-account narrowness failure stops before rewrite", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewApplyFixture(t, &ESConfigTLSPrepRulesApplyOptions{ESGroups: "es docker"})
		stateFile := filepath.Join(fixture.TmpDir, "prep-state.txt")
		if err := os.WriteFile(stateFile, []byte("missing"), 0o600); err != nil {
			t.Fatalf("write prep state: %v", err)
		}
		env := ESConfigTLSPrepRulesApplyEnv(t, fixture, "REMOTE_ALPHA_TEST_PREP_ACCOUNT_STATE_FILE="+stateFile)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", ""))
		if code == 0 {
			t.Fatalf("apply with broad post-apply account succeeded:\n%s%s", stdout, stderr)
		}
		if !strings.Contains(stdout+stderr, "docker") {
			t.Fatalf("post-account refusal did not name docker: %q", stdout+stderr)
		}
		if !strings.Contains(stdout+stderr, "supplementary groups present: docker") {
			t.Fatalf("post-account refusal was not the narrowness refusal: %q", stdout+stderr)
		}
		ESConfigTLSPrepRulesAssertConfigUnchanged(t, fixture)
		ESConfigTLSPrepRulesAssertNoRestart(t, fixture)
	})

	t.Run("groupadd failure stops before useradd and rewrite", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
		writeExecutable(t, fixture.FakeBin, "groupadd", "#!/bin/sh\nexit 1\n")
		stateFile := filepath.Join(fixture.TmpDir, "prep-state.txt")
		if err := os.WriteFile(stateFile, []byte("missing"), 0o600); err != nil {
			t.Fatalf("write prep state: %v", err)
		}
		env := ESConfigTLSPrepRulesApplyEnv(t, fixture, "REMOTE_ALPHA_TEST_PREP_ACCOUNT_STATE_FILE="+stateFile)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", ""))
		if code == 0 {
			t.Fatalf("apply with failing groupadd succeeded:\n%s%s", stdout, stderr)
		}
		if logText := readIfExists(fixture.MutationLogPath); strings.Contains(logText, "useradd") {
			t.Fatalf("apply ran useradd after groupadd failed:\n%s", logText)
		}
		ESConfigTLSPrepRulesAssertConfigUnchanged(t, fixture)
		ESConfigTLSPrepRulesAssertNoRestart(t, fixture)
	})

	t.Run("useradd failure stops before rewrite", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
		writeExecutable(t, fixture.FakeBin, "useradd", "#!/bin/sh\necho 'useradd failure injected' >&2\nexit 1\n")
		stateFile := filepath.Join(fixture.TmpDir, "prep-state.txt")
		if err := os.WriteFile(stateFile, []byte("missing"), 0o600); err != nil {
			t.Fatalf("write prep state: %v", err)
		}
		env := ESConfigTLSPrepRulesApplyEnv(t, fixture, "REMOTE_ALPHA_TEST_PREP_ACCOUNT_STATE_FILE="+stateFile)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", ""))
		if code == 0 {
			t.Fatalf("apply with failing useradd succeeded:\n%s%s", stdout, stderr)
		}
		if stdout != "" || stderr != "useradd failure injected\n" {
			t.Fatalf("useradd failure stdout %q stderr %q, want only the injected refusal", stdout, stderr)
		}
		ESConfigTLSPrepRulesAssertConfigUnchanged(t, fixture)
		ESConfigTLSPrepRulesAssertNoRestart(t, fixture)
	})

	t.Run("summary write failure prints no summary path", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
		if err := os.Mkdir(fixture.SummaryPath, 0o755); err != nil {
			t.Fatalf("mkdir summary path: %v", err)
		}
		env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", ""))
		if code == 0 {
			t.Fatalf("apply wrote its summary to a folder:\n%s%s", stdout, stderr)
		}
		if stdout != "" {
			t.Fatalf("failed summary write printed %q, want no summary path", stdout)
		}
		found := false
		for _, line := range strings.Split(stderr, "\n") {
			if strings.Contains(line, fixture.SummaryPath) && strings.Contains(strings.ToLower(line), "is a directory") {
				found = true
			}
		}
		if !found {
			t.Fatalf("summary write failure did not name the folder: %q", stderr)
		}
	})
}

func TestRemoteAlphaESConfigTLSPrepRulesAccountAnswerFailureStops(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		line       int
		targetCall int
		answer     string
	}{
		{"pre account answer is not JSON", 2117, 1, "not json\n"},
		{"pre account answer has no status", 2117, 1, "{\"user\":\"es\"}\n"},
		{"post account answer is not JSON", 2201, 3, "not json\n"},
		{"post account answer has no status", 2201, 3, "{\"user\":\"es\"}\n"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
			realPython, err := exec.LookPath("python3")
			if err != nil {
				t.Fatalf("find python3: %v", err)
			}
			badAnswer := filepath.Join(fixture.TmpDir, "bad-answer.txt")
			if err := os.WriteFile(badAnswer, []byte(tc.answer), 0o600); err != nil {
				t.Fatalf("write bad account answer: %v", err)
			}
			countFile := filepath.Join(fixture.TmpDir, "account-calls.txt")
			script := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -eq 4 ] && [ "$1" = "-I" ] && [ "$2" = "-" ] && [ "$3" = "es" ] && [ "$4" = "es" ]; then
  count=0
  if [ -f %q ]; then
    count="$(cat %q)"
  fi
  count=$((count + 1))
  printf '%%s' "$count" > %q
  if [ "$count" -eq %d ]; then
    cat %q
    echo "account answer failure injected" >&2
    exit 7
  fi
fi
exec %q "$@"
`, countFile, countFile, countFile, tc.targetCall, badAnswer, realPython)
			writeExecutable(t, fixture.FakeBin, "python3", script)
			env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
			stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", ""))
			if code != 7 || stdout != "" || stderr != "account answer failure injected\n" {
				t.Fatalf("apply exited %d stdout %q stderr %q, want exit 7 and only the injected refusal",
					code, stdout, stderr)
			}
			ESConfigTLSPrepRulesAssertConfigUnchanged(t, fixture)
			if _, err := os.Stat(fixture.DedicatedTLSDir); !os.IsNotExist(err) {
				t.Fatalf("failed account answer made the TLS folder: %v", err)
			}
			if _, err := os.Stat(fixture.SummaryPath); !os.IsNotExist(err) {
				t.Fatalf("failed account answer wrote a summary: %v", err)
			}
			ESConfigTLSPrepRulesAssertNoRestart(t, fixture)
			sentinelExists := true
			if _, err := os.Stat(fixture.BackupSentinelPath); os.IsNotExist(err) {
				sentinelExists = false
			} else if err != nil {
				t.Fatalf("stat backup sentinel: %v", err)
			}
			if tc.line == 2117 && sentinelExists {
				t.Fatal("pre-account failure created a backup")
			}
			if tc.line == 2201 && !sentinelExists {
				t.Fatal("post-account failure happened before the backup")
			}
		})
	}
}

func ESConfigTLSPrepRulesWriteOldTLSState(t *testing.T, fixture *ESConfigTLSPrepRulesApplyFixture) map[string]rootPathState {
	t.Helper()
	if err := os.MkdirAll(fixture.DedicatedTLSDir, 0o755); err != nil {
		t.Fatalf("mkdir dedicated TLS folder: %v", err)
	}
	states := map[string]rootPathState{}
	for index, path := range ESConfigTLSPrepRulesTLSFiles(fixture.DedicatedTLSDir) {
		content := fmt.Sprintf("old-tls-%d-%s\n", index, filepath.Base(path))
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write old TLS file %s: %v", path, err)
		}
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatalf("chmod old TLS file %s: %v", path, err)
		}
		states[path] = rootPathStat(t, path)
	}
	return states
}

func ESConfigTLSPrepRulesAssertStateUnchanged(t *testing.T, states map[string]rootPathState) {
	t.Helper()
	for path, want := range states {
		if got := rootPathStat(t, path); got != want {
			t.Fatalf("%s changed: got %+v, want %+v", path, got, want)
		}
	}
}

func TestRemoteAlphaESConfigTLSPrepRulesTLSFileWriteFailuresStopBeforeConfig(t *testing.T) {
	t.Parallel()

	targets := ESConfigTLSPrepRulesTLSFiles(filepath.Join("tls-dir"))
	for _, targetName := range targets {
		targetName := targetName
		t.Run("cannot write "+filepath.Base(targetName), func(t *testing.T) {
			t.Parallel()
			fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
			target := filepath.Join(fixture.DedicatedTLSDir, filepath.Base(targetName))
			if err := os.MkdirAll(target, 0o755); err != nil {
				t.Fatalf("mkdir folder at TLS target %s: %v", target, err)
			}
			env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
			stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", ""))
			if code == 0 {
				t.Fatalf("apply wrote a TLS file over a folder:\n%s%s", stdout, stderr)
			}
			wantRefusal := "remote alpha service file: cannot write " + target
			if !strings.Contains(stderr, wantRefusal) {
				t.Fatalf("TLS write refusal %q does not name %q", stderr, wantRefusal)
			}
			if !strings.Contains(stderr, "; the file was not changed\n") {
				t.Fatalf("TLS write refusal does not say the file was not changed: %q", stderr)
			}
			ESConfigTLSPrepRulesAssertConfigUnchanged(t, fixture)
			ESConfigTLSPrepRulesAssertNoRestart(t, fixture)
		})
	}
}

func TestRemoteAlphaESConfigTLSPrepRulesRenderFailureChangesNothing(t *testing.T) {
	t.Parallel()

	fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
	oldTLS := ESConfigTLSPrepRulesWriteOldTLSState(t, fixture)
	configBefore := rootPathStat(t, fixture.ESConfigPath)
	realPython, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("find python3: %v", err)
	}
	script := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
if [ "${1:-}" = "-I" ] && [ "${2:-}" = "-" ] && [ "${3:-}" = %q ] && [ "$#" -eq 12 ]; then
  echo "render failure injected" >&2
  exit 1
fi
exec %q "$@"
`, fixture.ESConfigPath, realPython)
	writeExecutable(t, fixture.FakeBin, "python3", script)
	env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
	stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", "umask 022"))
	if code == 0 {
		t.Fatalf("apply with failing render succeeded:\n%s%s", stdout, stderr)
	}
	if stdout != "" || stderr != "render failure injected\n" {
		t.Fatalf("render failure stdout %q stderr %q, want only the injected refusal", stdout, stderr)
	}
	if got := rootPathStat(t, fixture.ESConfigPath); got != configBefore {
		t.Fatalf("failed render changed es.json: got %+v, want %+v", got, configBefore)
	}
	ESConfigTLSPrepRulesAssertStateUnchanged(t, oldTLS)
	if _, err := os.Stat(fixture.BackupSentinelPath); !os.IsNotExist(err) {
		t.Fatalf("failed render created a backup: %v", err)
	}
	ESConfigTLSPrepRulesAssertNoRestart(t, fixture)
}

func TestRemoteAlphaESConfigTLSPrepRulesTemporaryConfigCopiesArePrivateFromCreation(t *testing.T) {
	t.Parallel()

	fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
	realPython, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("find python3: %v", err)
	}
	probeDir := filepath.Join(fixture.TmpDir, "probe")
	if err := os.Mkdir(probeDir, 0o755); err != nil {
		t.Fatalf("mkdir probe folder: %v", err)
	}
	logPath := filepath.Join(probeDir, "modes.log")
	copyProbe := filepath.Join(probeDir, "copy_probe.py")
	copySource := `import os
import pathlib
import stat
import sys

log = os.environ["ES_CONFIG_TLS_PREP_RULES_PROBE_LOG"]
real_open = pathlib.Path.open


def traced_open(self, *args, **kwargs):
    opened = real_open(self, *args, **kwargs)
    if self.name == "source-es-config.json":
        info = os.fstat(opened.fileno())
        if stat.S_ISREG(info.st_mode):
            mode = stat.S_IMODE(info.st_mode)
            with open(log, "a", encoding="utf-8") as out:
                out.write(f"copy {self.name} {mode:04o}\n")
    return opened


pathlib.Path.open = traced_open
sys.argv = ["-"] + sys.argv[1:]
exec(compile(sys.stdin.read(), "<program>", "exec"), {"__name__": "__main__"})
`
	if err := os.WriteFile(copyProbe, []byte(copySource), 0o600); err != nil {
		t.Fatalf("write copy probe: %v", err)
	}
	renderProbe := filepath.Join(probeDir, "render_probe.py")
	renderSource := `import os
import stat
import sys

log = os.environ["ES_CONFIG_TLS_PREP_RULES_PROBE_LOG"]
info = os.fstat(1)
if stat.S_ISREG(info.st_mode):
    mode = stat.S_IMODE(info.st_mode)
    with open(log, "a", encoding="utf-8") as out:
        out.write(f"render {mode:04o}\n")
sys.argv = ["-"] + sys.argv[1:]
exec(compile(sys.stdin.read(), "<program>", "exec"), {"__name__": "__main__"})
`
	if err := os.WriteFile(renderProbe, []byte(renderSource), 0o600); err != nil {
		t.Fatalf("write render probe: %v", err)
	}
	script := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
real=%q
config=%q
if [ "${1:-}" = "-I" ] && [ "${2:-}" = "-" ]; then
  if [ "${3:-}" = "$config" ] && [ "$#" -eq 4 ]; then
    case "${4:-}" in
      */source-es-config.json)
        shift 2
        exec "$real" -I %q "$@"
        ;;
    esac
  fi
  if [ "${3:-}" = "$config" ] && [ "$#" -eq 12 ]; then
    shift 2
    exec "$real" -I %q "$@"
  fi
fi
exec "$real" "$@"
`, realPython, fixture.ESConfigPath, copyProbe, renderProbe)
	writeExecutable(t, fixture.FakeBin, "python3", script)
	env := ESConfigTLSPrepRulesApplyEnv(t, fixture, "ES_CONFIG_TLS_PREP_RULES_PROBE_LOG="+logPath)
	stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", "umask 022"))
	if code != 0 {
		t.Fatalf("apply with creation probes exited %d:\n%s%s", code, stdout, stderr)
	}
	logText := mustRead(t, logPath)
	copyLine := "copy source-es-config.json 0600\n"
	renderLine := "render 0600\n"
	if got := strings.Count(logText, copyLine); got != 1 {
		t.Fatalf("source config copy creation modes logged %d times, want once:\n%s", got, logText)
	}
	if got := strings.Count(logText, renderLine); got != 1 {
		t.Fatalf("planned config creation mode logged %d times, want once:\n%s", got, logText)
	}
	if strings.Index(logText, copyLine) > strings.Index(logText, renderLine) {
		t.Fatalf("planned config was made before the source config copy:\n%s", logText)
	}
}

func TestRemoteAlphaESConfigTLSPrepRulesLockRefusalAndCheckOnly(t *testing.T) {
	t.Parallel()

	t.Run("apply refuses a held lock and changes nothing", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
		oldTLS := ESConfigTLSPrepRulesWriteOldTLSState(t, fixture)
		configBefore := rootPathStat(t, fixture.ESConfigPath)
		lock := serviceConfigLockPath(fixture.ESConfigPath)
		release := holdServiceConfigLock(t, lock, syscall.LOCK_EX)
		defer release()
		env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", ""))
		if code == 0 {
			t.Fatalf("apply with held lock succeeded:\n%s%s", stdout, stderr)
		}
		if stdout != "" || stderr != serviceConfigLockBusy(lock) {
			t.Fatalf("apply with held lock printed stdout %q stderr %q, want %q", stdout, stderr, serviceConfigLockBusy(lock))
		}
		if got := rootPathStat(t, fixture.ESConfigPath); got != configBefore {
			t.Fatalf("apply with held lock changed es.json: got %+v, want %+v", got, configBefore)
		}
		ESConfigTLSPrepRulesAssertStateUnchanged(t, oldTLS)
		for _, path := range []string{fixture.SummaryPath, fixture.BackupRoot, fixture.MutationLogPath} {
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("apply with held lock created %s: %v", path, err)
			}
		}
		ESConfigTLSPrepRulesAssertNoRestart(t, fixture)
	})

	t.Run("check-only succeeds while the lock is held and takes no lock", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
		lock := serviceConfigLockPath(fixture.ESConfigPath)
		release := holdServiceConfigLock(t, lock, syscall.LOCK_EX)
		defer release()
		before := rootPathStat(t, fixture.ESConfigPath)
		env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "--check-only", ""))
		if code != 0 {
			t.Fatalf("check-only with held lock exited %d:\n%s%s", code, stdout, stderr)
		}
		report := ESConfigTLSPrepRulesJSON(t, stdout)
		if got := jsonMap(t, report["result"])["ok"]; got != true {
			t.Fatalf("check-only result.ok = %v, want true", got)
		}
		if got := jsonMap(t, report["mode"])["non_mutating"]; got != true {
			t.Fatalf("check-only mode.non_mutating = %v, want true", got)
		}
		if got := rootPathStat(t, fixture.ESConfigPath); got != before {
			t.Fatalf("check-only changed es.json: got %+v, want %+v", got, before)
		}
		for _, path := range []string{fixture.SummaryPath, fixture.DedicatedTLSDir, fixture.BackupRoot, fixture.MutationLogPath} {
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("check-only created %s: %v", path, err)
			}
		}
		if !serviceConfigLockIsHeld(t, lock) {
			t.Fatal("check-only released the lock held by another program")
		}
	})

	t.Run("check-only does not make a lock file", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
		lock := serviceConfigLockPath(fixture.ESConfigPath)
		env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "--check-only", ""))
		if code != 0 {
			t.Fatalf("check-only exited %d:\n%s%s", code, stdout, stderr)
		}
		if _, err := os.Stat(lock); !os.IsNotExist(err) {
			t.Fatalf("check-only made lock file %s: %v", lock, err)
		}
	})
}

func TestRemoteAlphaESConfigTLSPrepRulesBackupOnDiskBeforeFirstChange(t *testing.T) {
	t.Parallel()

	fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
	realPython, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("find python3: %v", err)
	}
	orderLog := filepath.Join(fixture.TmpDir, "order.log")
	syncScript := fmt.Sprintf(`#!/bin/sh
if [ -n "${REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH:-}" ] && [ -e "${REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH}" ]; then
  echo 'backup marked ready before sync' >&2
  exit 97
fi
printf 'sync\n' >> %q
exit 0
`, orderLog)
	writeExecutable(t, fixture.FakeBin, "sync", syncScript)
	pythonScript := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "-I" ] && [ "$2" = "-" ] && [ "$#" -eq 4 ]; then
  case "${4:-}" in
    ''|*[!0-9]*) ;;
    *)
      if [ ! -f "${REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH:-}" ]; then
        echo 'service file written before backup on disk' >&2
        exit 97
      fi
      printf 'write %%s\n' "$3" >> %q
      ;;
  esac
fi
exec %q "$@"
`, orderLog, realPython)
	writeExecutable(t, fixture.FakeBin, "python3", pythonScript)
	env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
	stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", ""))
	if code != 0 {
		t.Fatalf("apply with backup ordering probes exited %d:\n%s%s", code, stdout, stderr)
	}
	order := mustRead(t, orderLog)
	if !strings.HasPrefix(order, "sync\n") {
		t.Fatalf("first change came before the backup sync:\n%s", order)
	}
	if !strings.Contains(order, "write "+fixture.ESConfigPath+"\n") {
		t.Fatalf("config write is missing from the change order:\n%s", order)
	}
	for _, path := range ESConfigTLSPrepRulesTLSFiles(fixture.DedicatedTLSDir) {
		if !strings.Contains(order, "write "+path+"\n") {
			t.Fatalf("TLS write %s is missing from the change order:\n%s", path, order)
		}
	}
	if _, err := os.Stat(fixture.BackupSentinelPath); err != nil {
		t.Fatalf("backup sentinel missing: %v", err)
	}
}

func TestRemoteAlphaESConfigTLSPrepRulesBackupStepFailuresLeaveHostAsBefore(t *testing.T) {
	t.Parallel()

	for _, step := range []struct {
		name   string
		kind   string
		refuse string
		also   string
	}{
		{"backup folder cannot be made", "folder", "backup folder failure injected", "failed to create ES config/TLS prep backup directory\n"},
		{"config copy fails", "copy", "backup copy failure injected", ""},
		{"snapshot manifest fails", "manifest", "backup manifest failure injected", ""},
		{"sync fails", "sync", "backup sync failure injected", "cannot be synced to disk; es.json and the TLS files were not changed\n"},
	} {
		step := step
		t.Run(step.name, func(t *testing.T) {
			t.Parallel()
			fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
			oldTLS := ESConfigTLSPrepRulesWriteOldTLSState(t, fixture)
			configBefore := rootPathStat(t, fixture.ESConfigPath)
			realPython, err := exec.LookPath("python3")
			if err != nil {
				t.Fatalf("find python3: %v", err)
			}
			if step.kind == "sync" {
				writeExecutable(t, fixture.FakeBin, "sync", fmt.Sprintf("#!/bin/sh\necho %q >&2\nexit 1\n", step.refuse))
			} else {
				script := ""
				switch step.kind {
				case "folder":
					script = fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -eq 4 ] && [ "$3" = %q ]; then
  echo %q >&2
  exit 1
fi
exec %q "$@"
`, fixture.BackupRoot, step.refuse, realPython)
				case "copy":
					script = fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -eq 4 ] && [ "$3" = %q ]; then
  case "${4:-}" in
    */es.json)
      if [ "${4:-}" != "$3" ]; then
        echo %q >&2
        exit 1
      fi
      ;;
  esac
fi
exec %q "$@"
`, fixture.ESConfigPath, step.refuse, realPython)
				case "manifest":
					script = fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
case "${4:-}" in
  */pre-apply-snapshot.json)
    echo %q >&2
    exit 1
    ;;
esac
exec %q "$@"
`, step.refuse, realPython)
				}
				writeExecutable(t, fixture.FakeBin, "python3", script)
			}
			env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
			stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", ""))
			if code == 0 {
				t.Fatalf("apply with failing backup step succeeded:\n%s%s", stdout, stderr)
			}
			if !strings.Contains(stderr, step.refuse+"\n") {
				t.Fatalf("apply failure did not name %q: %q", step.refuse, stderr)
			}
			if step.also != "" && !strings.Contains(stderr, step.also) {
				t.Fatalf("apply failure %q does not also say %q", stderr, step.also)
			}
			if strings.Contains(stderr, "Traceback") {
				t.Fatalf("apply failure went past the injected backup step:\n%s", stderr)
			}
			if strings.Contains(stderr, "ran before backup snapshot marker") {
				t.Fatalf("apply failure went past the injected backup step:\n%s", stderr)
			}
			if got := rootPathStat(t, fixture.ESConfigPath); got != configBefore {
				t.Fatalf("failed backup step changed es.json: got %+v, want %+v", got, configBefore)
			}
			ESConfigTLSPrepRulesAssertStateUnchanged(t, oldTLS)
			if _, err := os.Stat(fixture.BackupSentinelPath); !os.IsNotExist(err) {
				t.Fatalf("failed backup step wrote its sentinel: %v", err)
			}
			if got := readIfExists(fixture.MutationLogPath); got != "<missing>" {
				t.Fatalf("failed backup step ran a mutation: %q", got)
			}
			ESConfigTLSPrepRulesAssertNoRestart(t, fixture)
		})
	}
}

func TestRemoteAlphaESConfigTLSPrepRulesApplyCheckStops(t *testing.T) {
	t.Parallel()

	t.Run("planned config with another TLS path stops before backup", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
		expectedCert := filepath.Join(fixture.DedicatedTLSDir, "es-server-cert.pem")
		prefix := fmt.Sprintf(`eval "$(declare -f remote_alpha_es_config_tls_prep_render_rewritten_config | `+
			`sed '1s/remote_alpha_es_config_tls_prep_render_rewritten_config/real_render_rewritten_config/')"
remote_alpha_es_config_tls_prep_render_rewritten_config() {
  real_render_rewritten_config "$@" | sed 's|%s|/wrong/es-server-cert.pem|g'
}
`, expectedCert)
		env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", prefix))
		if code == 0 {
			t.Fatalf("apply with another planned TLS path succeeded:\n%s%s", stdout, stderr)
		}
		wantRefusal := "ES config did not switch to dedicated server cert path " + expectedCert
		if !strings.Contains(stderr, wantRefusal) {
			t.Fatalf("apply failure %q does not name %q", stderr, wantRefusal)
		}
		ESConfigTLSPrepRulesAssertConfigUnchanged(t, fixture)
		if _, err := os.Stat(fixture.BackupSentinelPath); !os.IsNotExist(err) {
			t.Fatalf("apply backed up before refusing the planned TLS path: %v", err)
		}
		if _, err := os.Stat(fixture.DedicatedTLSDir); !os.IsNotExist(err) {
			t.Fatalf("apply wrote TLS files before refusing the planned TLS path: %v", err)
		}
		ESConfigTLSPrepRulesAssertNoRestart(t, fixture)
	})

	t.Run("rewritten config with another TLS path stops before restart", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
		expectedCert := filepath.Join(fixture.DedicatedTLSDir, "es-server-cert.pem")
		prefix := fmt.Sprintf(`eval "$(declare -f remote_alpha_es_config_tls_prep_rewrite_config | `+
			`sed '1s/remote_alpha_es_config_tls_prep_rewrite_config/real_rewrite_config/')"
remote_alpha_es_config_tls_prep_rewrite_config() {
  real_rewrite_config "$@" || return 1
  python3 -I - "${REMOTE_ALPHA_CONFIG_PATH}" %q <<'PY'
import pathlib
import sys

config = pathlib.Path(sys.argv[1])
config.write_text(config.read_text(encoding="utf-8").replace(sys.argv[2], "/wrong/es-server-cert.pem"), encoding="utf-8")
PY
}
`, expectedCert)
		env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", prefix))
		if code == 0 {
			t.Fatalf("apply with another rewritten TLS path succeeded:\n%s%s", stdout, stderr)
		}
		wantRefusal := "ES config did not switch to dedicated server cert path " + expectedCert
		if !strings.Contains(stderr, wantRefusal) {
			t.Fatalf("apply failure %q does not name %q", stderr, wantRefusal)
		}
		if _, err := os.Stat(fixture.SummaryPath); !os.IsNotExist(err) {
			t.Fatalf("apply wrote a summary after refusing the rewritten TLS path: %v", err)
		}
		ESConfigTLSPrepRulesAssertNoRestart(t, fixture)
	})

	t.Run("rewritten config outside rewrite scope fails the run", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
		prefix := fmt.Sprintf(`eval "$(declare -f remote_alpha_es_config_tls_prep_rewrite_config | ` +
			`sed '1s/remote_alpha_es_config_tls_prep_rewrite_config/real_rewrite_config/')"
remote_alpha_es_config_tls_prep_rewrite_config() {
  real_rewrite_config "$@" || return 1
  python3 -I - "${REMOTE_ALPHA_CONFIG_PATH}" <<'PY'
import json
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
payload = json.loads(path.read_text(encoding="utf-8"))
payload["unexpected"] = True
path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
}
`)
		env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", prefix))
		if code == 0 {
			t.Fatalf("apply with an out-of-scope rewrite succeeded:\n%s%s", stdout, stderr)
		}
		if !strings.Contains(stderr, "finished with validation failures; see "+fixture.SummaryPath+"\n") {
			t.Fatalf("apply failure did not name the validation failure: %q", stderr)
		}
		lines := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
		if got := lines[len(lines)-1]; got != fixture.SummaryPath {
			t.Fatalf("apply stdout last line = %q, want summary path %q", got, fixture.SummaryPath)
		}
		summary := readJSONFile(t, fixture.SummaryPath)
		validation := jsonMap(t, summary["validation"])
		scope := jsonMap(t, validation["config_rewrite_scope"])
		if got := scope["status"]; got != "fail" {
			t.Fatalf("validation.config_rewrite_scope.status = %v, want fail", got)
		}
		if got := jsonStringSlice(t, scope["unexpected_paths"]); !slices.Equal(got, []string{"unexpected"}) {
			t.Fatalf("validation.config_rewrite_scope.unexpected_paths = %v, want [unexpected]", got)
		}
		if got := jsonMap(t, summary["result"])["ok"]; got != false {
			t.Fatalf("summary result.ok = %v, want false", got)
		}
		if logText := readIfExists(fixture.MutationLogPath); !strings.Contains(logText, "systemctl restart") {
			t.Fatalf("out-of-scope rewrite did not reach the restart: %q", logText)
		}
	})

	t.Run("rewritten config that is not JSON stops before restart", func(t *testing.T) {
		t.Parallel()
		fixture := ESConfigTLSPrepRulesNewApplyFixture(t, nil)
		prefix := `eval "$(declare -f remote_alpha_es_config_tls_prep_rewrite_config | ` +
			`sed '1s/remote_alpha_es_config_tls_prep_rewrite_config/real_rewrite_config/')"
remote_alpha_es_config_tls_prep_rewrite_config() {
  real_rewrite_config "$@" || return 1
  printf '{' > "${REMOTE_ALPHA_CONFIG_PATH}"
}
`
		env := ESConfigTLSPrepRulesApplyEnv(t, fixture)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, ESConfigTLSPrepRulesApplyShell(fixture, "", prefix))
		if code == 0 {
			t.Fatalf("apply with a non-JSON rewritten config succeeded:\n%s%s", stdout, stderr)
		}
		if !strings.Contains(stderr, "read or decode ES config") {
			t.Fatalf("non-JSON rewritten config refusal %q does not name the config read failure", stderr)
		}
		if _, err := os.Stat(fixture.SummaryPath); !os.IsNotExist(err) {
			t.Fatalf("apply wrote a summary after refusing the rewritten config: %v", err)
		}
		ESConfigTLSPrepRulesAssertNoRestart(t, fixture)
	})
}

func TestRemoteAlphaESConfigTLSPrepRulesHostPostureObservations(t *testing.T) {
	t.Parallel()

	t.Run("passwordless sudo override wins", func(t *testing.T) {
		t.Parallel()
		fakeBin := t.TempDir()
		env := ESConfigTLSPrepRulesEnv(t, fakeBin,
			"REMOTE_ALPHA_TEST_BACKUP_ROOT=",
			"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=override-value",
		)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, "remote_alpha_es_config_tls_prep_passwordless_sudo_for_ds")
		if code != 0 || stderr != "" || stdout != "override-value" {
			t.Fatalf("passwordless override: exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	})

	t.Run("passwordless sudo unknown for non-root", func(t *testing.T) {
		t.Parallel()
		fakeBin := t.TempDir()
		writeExecutable(t, fakeBin, "id", `#!/bin/sh
if [ "$1" = "-u" ] && [ $# -eq 1 ]; then
  echo 1000
  exit 0
fi
exit 1
`)
		writeExecutable(t, fakeBin, "sudo", "#!/bin/sh\nexit 0\n")
		env := ESConfigTLSPrepRulesEnv(t, fakeBin, "REMOTE_ALPHA_TEST_BACKUP_ROOT=")
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, "remote_alpha_es_config_tls_prep_passwordless_sudo_for_ds")
		if code != 0 || stderr != "" || stdout != "unknown" {
			t.Fatalf("non-root passwordless probe: exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	})

	t.Run("passwordless sudo unknown without sudo command", func(t *testing.T) {
		t.Parallel()
		fakeBin := t.TempDir()
		writeExecutable(t, fakeBin, "id", `#!/bin/sh
if [ "$1" = "-u" ] && [ $# -eq 1 ]; then
  echo 0
  exit 0
fi
exit 1
`)
		env := ESConfigTLSPrepRulesEnv(t, fakeBin,
			"PATH="+fakeBin,
			"REMOTE_ALPHA_TEST_BACKUP_ROOT=",
		)
		stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, "remote_alpha_es_config_tls_prep_passwordless_sudo_for_ds")
		if code != 0 || stderr != "" || stdout != "unknown" {
			t.Fatalf("no sudo command probe: exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	})

	for _, item := range []struct {
		name   string
		sudoRC int
		want   string
	}{
		{"passwordless sudo true", 0, "true"},
		{"passwordless sudo false", 1, "false"},
	} {
		item := item
		t.Run(item.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			fakeBin := filepath.Join(tmpDir, "bin")
			if err := os.Mkdir(fakeBin, 0o755); err != nil {
				t.Fatalf("mkdir fake bin: %v", err)
			}
			writeExecutable(t, fakeBin, "id", `#!/bin/sh
if [ "$1" = "-u" ] && [ $# -eq 1 ]; then
  echo 0
  exit 0
fi
exit 1
`)
			logPath := filepath.Join(tmpDir, "sudo.log")
			writeExecutable(t, fakeBin, "sudo", fmt.Sprintf(`#!/bin/sh
printf 'sudo %%s\n' "$*" >> %q
exit %d
`, logPath, item.sudoRC))
			env := ESConfigTLSPrepRulesEnv(t, fakeBin, "REMOTE_ALPHA_TEST_BACKUP_ROOT=")
			stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, "remote_alpha_es_config_tls_prep_passwordless_sudo_for_ds")
			if code != 0 || stderr != "" || stdout != item.want {
				t.Fatalf("root passwordless probe: exit %d, stdout %q, stderr %q", code, stdout, stderr)
			}
			logText := mustRead(t, logPath)
			if !strings.Contains(logText, "-u ds -H sh -lc") || !strings.Contains(logText, "sudo -n true") {
				t.Fatalf("passwordless sudo probe did not test ds non-interactive sudo: %q", logText)
			}
		})
	}

	for _, item := range []struct {
		name   string
		groups string
		idRC   int
		want   string
	}{
		{"ds not in docker group", "ds adm wheel", 0, "true"},
		{"ds in docker group", "ds adm docker", 0, "false"},
		{"group named dockerroot does not count", "ds dockerroot", 0, "true"},
		{"group list read failure is unknown", "", 1, "unknown"},
	} {
		item := item
		t.Run(item.name, func(t *testing.T) {
			t.Parallel()
			fakeBin := t.TempDir()
			writeExecutable(t, fakeBin, "id", fmt.Sprintf(`#!/bin/sh
if [ "$1" = "-nG" ] && [ $# -eq 2 ]; then
  printf '%%s\n' %q
  exit %d
fi
exit 1
`, item.groups, item.idRC))
			env := ESConfigTLSPrepRulesEnv(t, fakeBin, "REMOTE_ALPHA_TEST_BACKUP_ROOT=")
			stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, "remote_alpha_es_config_tls_prep_ds_not_in_docker_group")
			if code != 0 || stderr != "" || stdout != item.want {
				t.Fatalf("docker group probe: exit %d, stdout %q, stderr %q", code, stdout, stderr)
			}
		})
	}
}

func TestRemoteAlphaESConfigTLSPrepRulesJSONField(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	jsonPath := filepath.Join(tmpDir, "payload.json")
	writeJSONFile(t, jsonPath, map[string]any{
		"null":  nil,
		"false": false,
		"true":  true,
		"text":  "hello",
		"dict":  map[string]any{"z": 1, "a": 2},
		"list":  []any{"b", "a"},
	})
	cases := []struct {
		name     string
		path     string
		wantOut  string
		wantFail bool
	}{
		{"missing path fails", "missing", "", true},
		{"null value fails", "null", "", true},
		{"false prints false", "false", "false", false},
		{"true prints true", "true", "true", false},
		{"text prints text", "text", "hello", false},
		{"path through a scalar fails", "text.x", "", true},
		{"nested dotted path", "dict.a", "2", false},
		{"dict prints sorted JSON", "dict", `{"a": 2, "z": 1}`, false},
		{"list prints JSON", "list", `["b", "a"]`, false},
	}
	for _, item := range cases {
		item := item
		t.Run(item.name, func(t *testing.T) {
			t.Parallel()
			env := ESConfigTLSPrepRulesEnv(t, t.TempDir(), "REMOTE_ALPHA_TEST_BACKUP_ROOT=")
			body := fmt.Sprintf("remote_alpha_es_config_tls_prep_json_field %q %q", jsonPath, item.path)
			stdout, stderr, code := ESConfigTLSPrepRulesRun(t, env, body)
			if item.wantFail {
				if code == 0 || stdout != "" {
					t.Fatalf("json_field %s: exit %d, stdout %q, stderr %q", item.path, code, stdout, stderr)
				}
				return
			}
			if code != 0 || strings.TrimSpace(stdout) != item.wantOut {
				t.Fatalf("json_field %s: exit %d, stdout %q, want %q, stderr %q",
					item.path, code, stdout, item.wantOut, stderr)
			}
		})
	}
}
