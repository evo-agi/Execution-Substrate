package scripts_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// DeployESRulesApplyRun is what one apply of the host helper did.
type DeployESRulesApplyRun struct {
	fixture     esBinaryDeploymentFixture
	fakeBin     string
	tmpDir      string
	summaryPath string
	backupRoot  string
	calls       []string
	summary     map[string]any
	output      []byte
	err         error
}

// DeployESRulesRunApply runs apply on a new fixture after prepare has changed
// its fake commands or fixture. envExtra is added to the environment.
func DeployESRulesRunApply(
	t *testing.T,
	waitSeconds string,
	prepare func(t *testing.T, fakeBin string, f esBinaryDeploymentFixture, tmpDir string) []string,
) DeployESRulesApplyRun {
	t.Helper()
	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatal(err)
	}
	fixture := setupESBinaryDeploymentFixture(t, tmpDir)
	setupFakeESBinaryDeploymentCommands(t, fakeBin, fixture)
	callLog := filepath.Join(tmpDir, "calls.log")
	summaryPath := filepath.Join(tmpDir, "apply-summary.json")
	backupRoot := filepath.Join(tmpDir, "backup-root")
	shellBody := esBinaryDeploymentExpectedSliceShell(fixture)
	if waitSeconds != "" {
		shellBody += "remote_alpha_deploy_es_binaries_health_wait_seconds=" + waitSeconds + "\n"
	}
	shellBody += fmt.Sprintf("remote_alpha_deploy_es_binaries_main --apply --summary-path %q\n", summaryPath)
	env := []string{
		"REMOTE_ALPHA_TEST_MUTATION_LOG_PATH=" + fixture.MutationLogPath,
		"REMOTE_ALPHA_TEST_BACKUP_ROOT=" + backupRoot,
		"REMOTE_ALPHA_TEST_CALL_LOG=" + callLog,
	}
	if prepare != nil {
		env = append(env, prepare(t, fakeBin, fixture, tmpDir)...)
	}
	output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(fakeBin, env...), shellBody)
	run := DeployESRulesApplyRun{
		fixture:     fixture,
		fakeBin:     fakeBin,
		tmpDir:      tmpDir,
		summaryPath: summaryPath,
		backupRoot:  backupRoot,
		output:      output,
		err:         err,
	}
	if data, readErr := os.ReadFile(callLog); readErr == nil && strings.TrimSpace(string(data)) != "" {
		run.calls = strings.Split(strings.TrimSpace(string(data)), "\n")
	}
	if info, statErr := os.Lstat(summaryPath); statErr == nil && info.Mode().IsRegular() {
		data, readErr := os.ReadFile(summaryPath)
		if readErr != nil {
			t.Fatal(readErr)
		}
		run.summary = parseESBinaryDeploymentOutput(t, data)
	}
	return run
}

// DeployESRulesCheckRun is what one check-only run of the host helper did.
type DeployESRulesCheckRun struct {
	fixture esBinaryDeploymentFixture
	fakeBin string
	output  []byte
	err     error
	payload map[string]any
}

// DeployESRulesRunCheckOnly runs check-only on a new fixture after mutate has
// changed its fixture or fake commands.
func DeployESRulesRunCheckOnly(t *testing.T, mutate func(t *testing.T, fakeBin string, f esBinaryDeploymentFixture), envExtra ...string) DeployESRulesCheckRun {
	t.Helper()
	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatal(err)
	}
	fixture := setupESBinaryDeploymentFixture(t, tmpDir)
	setupFakeESBinaryDeploymentCommands(t, fakeBin, fixture)
	if mutate != nil {
		mutate(t, fakeBin, fixture)
	}
	summaryPath := filepath.Join(tmpDir, "check-summary.json")
	shellBody := esBinaryDeploymentExpectedSliceShell(fixture) + fmt.Sprintf("remote_alpha_deploy_es_binaries_main --summary-path %q\n", summaryPath)
	output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(fakeBin, envExtra...), shellBody)
	run := DeployESRulesCheckRun{fixture: fixture, fakeBin: fakeBin, output: output, err: err}
	if err := json.Unmarshal(output, &run.payload); err != nil {
		run.payload = nil
	}
	return run
}

// DeployESRulesBlockerFor returns the blocker of payload with scope.
func DeployESRulesBlockerFor(t *testing.T, payload map[string]any, scope string) map[string]any {
	t.Helper()
	blockers, _ := payload["blockers"].([]any)
	for _, raw := range blockers {
		blocker, ok := raw.(map[string]any)
		if ok && blocker["scope"] == scope {
			return blocker
		}
	}
	t.Fatalf("payload has no %s blocker: %v", scope, payload["blockers"])
	return nil
}

// DeployESRulesStageShell builds the sourced shell body of a stage run with
// a stand-in payload tree.
func DeployESRulesStageShell(runID, outputDir, extraArgs, shellBefore string) string {
	return shellBefore + fmt.Sprintf(`
remote_alpha_deploy_es_binaries_stage_make_local_payload_tree() {
  local payload_dir=$1
`+esBinaryStageFakeScripts+`  mkdir -p "$payload_dir"
  for name in es es-runtime-support esconfigcheck agsconfigcheck egsconfigcheck; do
    printf '%%s\n' "$name" > "$payload_dir/$name"
    chmod 0755 "$payload_dir/$name"
  done
  printf '{}\n' > "$payload_dir/build-provenance.json"
}
remote_alpha_deploy_es_binaries_stage_main --ssh-target ds@m75q-test --run-id %s --output-dir %q %s
`, runID, outputDir, extraArgs)
}

// DeployESRulesReadJSONMap reads a JSON object file into a map.
func DeployESRulesReadJSONMap(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var payload map[string]any
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatalf("decode %s: %v\n%s", path, err, data)
	}
	return payload
}

func TestRemoteAlphaESBinaryDeploymentDeployESRulesHostDefaultsAndOverrides(t *testing.T) {
	t.Parallel()
	body := `
remote_alpha_deploy_es_binaries_defaults
printf 'mode=%s\n' "${REMOTE_ALPHA_OPERATION_MODE}"
printf 'service=%s\n' "${REMOTE_ALPHA_SERVICE_NAME}"
printf 'binary=%s\n' "${REMOTE_ALPHA_BINARY_PATH}"
printf 'runtime=%s\n' "${REMOTE_ALPHA_RUNTIME_SUPPORT_PATH}"
printf 'config=%s\n' "${REMOTE_ALPHA_CONFIG_PATH}"
printf 'health_env=%s\n' "${REMOTE_ALPHA_HEALTHCHECK_ENV_PATH}"
printf 'unit=%s\n' "${REMOTE_ALPHA_SERVICE_UNIT_PATH}"
printf 'summary=%s\n' "${REMOTE_ALPHA_SUMMARY_PATH}"
printf 'dir=%s\n' "${REMOTE_ALPHA_SUMMARY_DIR}"
printf 'backup=%s\n' "${remote_alpha_deploy_es_binaries_backup_root_dir}"
printf 'wait=%s\n' "${remote_alpha_deploy_es_binaries_health_wait_seconds}"
`
	output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(t.TempDir(),
		"REMOTE_ALPHA_SUMMARY_PATH=",
		"REMOTE_ALPHA_TEST_BACKUP_ROOT=",
		"remote_alpha_deploy_es_binaries_health_wait_seconds=",
	), body)
	if err != nil {
		t.Fatalf("defaults failed: %v\n%s", err, output)
	}
	want := strings.Join([]string{
		"mode=check_only",
		"service=es",
		"binary=/usr/local/lib/execution-substrate/bin/es",
		"runtime=/usr/local/bin/es-runtime-support",
		"config=/etc/execution-substrate/es.json",
		"health_env=/etc/execution-substrate/healthcheck.env",
		"unit=/etc/systemd/system/es.service",
		"summary=/var/tmp/execution-substrate-remote-alpha/es-binary-deployment-summary.json",
		"dir=/var/tmp/execution-substrate-remote-alpha",
		"backup=/var/tmp/execution-substrate-remote-alpha",
		"wait=60",
	}, "\n") + "\n"
	if string(output) != want {
		t.Fatalf("defaults are\n%s\nwant\n%s", output, want)
	}
	overrideBody := `
REMOTE_ALPHA_SUMMARY_PATH=/tmp/own-summary.json
REMOTE_ALPHA_TEST_BACKUP_ROOT=/tmp/own-backup
remote_alpha_deploy_es_binaries_health_wait_seconds=17
remote_alpha_deploy_es_binaries_expected_service_name=node.service
remote_alpha_deploy_es_binaries_expected_binary_path=/tmp/es
remote_alpha_deploy_es_binaries_expected_runtime_support_path=/tmp/runtime
remote_alpha_deploy_es_binaries_expected_config_path=/tmp/es.json
remote_alpha_deploy_es_binaries_expected_healthcheck_env_path=/tmp/healthcheck.env
remote_alpha_deploy_es_binaries_expected_service_unit_path=/tmp/es.service
remote_alpha_deploy_es_binaries_defaults
printf 'mode=%s\n' "${REMOTE_ALPHA_OPERATION_MODE}"
printf 'service=%s\n' "${REMOTE_ALPHA_SERVICE_NAME}"
printf 'binary=%s\n' "${REMOTE_ALPHA_BINARY_PATH}"
printf 'runtime=%s\n' "${REMOTE_ALPHA_RUNTIME_SUPPORT_PATH}"
printf 'config=%s\n' "${REMOTE_ALPHA_CONFIG_PATH}"
printf 'health_env=%s\n' "${REMOTE_ALPHA_HEALTHCHECK_ENV_PATH}"
printf 'unit=%s\n' "${REMOTE_ALPHA_SERVICE_UNIT_PATH}"
printf 'summary=%s\n' "${REMOTE_ALPHA_SUMMARY_PATH}"
printf 'dir=%s\n' "${REMOTE_ALPHA_SUMMARY_DIR}"
printf 'backup=%s\n' "${remote_alpha_deploy_es_binaries_backup_root_dir}"
printf 'wait=%s\n' "${remote_alpha_deploy_es_binaries_health_wait_seconds}"
`
	output, err = runSourcedESBinaryDeploymentHelper(t, envWithPath(t.TempDir()), overrideBody)
	if err != nil {
		t.Fatalf("defaults with overrides failed: %v\n%s", err, output)
	}
	want = strings.Join([]string{
		"mode=check_only",
		"service=node.service",
		"binary=/tmp/es",
		"runtime=/tmp/runtime",
		"config=/tmp/es.json",
		"health_env=/tmp/healthcheck.env",
		"unit=/tmp/es.service",
		"summary=/tmp/own-summary.json",
		"dir=/tmp",
		"backup=/tmp/own-backup",
		"wait=17",
	}, "\n") + "\n"
	if string(output) != want {
		t.Fatalf("defaults with overrides are\n%s\nwant\n%s", output, want)
	}
}

func TestRemoteAlphaESBinaryDeploymentDeployESRulesHostHealthWaitRejectsZeroPaddedFourDigits(t *testing.T) {
	t.Parallel()
	body := `
remote_alpha_deploy_es_binaries_health_wait_seconds=0000
if remote_alpha_deploy_es_binaries_require_health_wait; then
  printf 'accepted\n'
else
  status=$?
  printf 'refused:%s\n' "${status}"
fi
`
	stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, envWithPath(t.TempDir()), body)
	if err != nil {
		t.Fatalf("health wait check failed: %v\nstdout=%q\nstderr=%q", err, stdout, stderr)
	}
	if string(stdout) != "refused:1\n" {
		t.Fatalf("zero-padded four digit health wait printed %q, want refused:1", stdout)
	}
	if !strings.Contains(string(stderr), "remote alpha ES binary deployment: the health wait must be a whole number of seconds from 0 to 60") {
		t.Fatalf("zero-padded health wait stderr is %q", stderr)
	}
}

func TestRemoteAlphaESBinaryDeploymentDeployESRulesHostRefusesANonRootRun(t *testing.T) {
	t.Parallel()
	fakeBin := t.TempDir()
	writeExecutable(t, fakeBin, "id", `#!/bin/sh
if [ "$1" = "-u" ] && [ $# -eq 1 ]; then
  echo 1000
  exit 0
fi
exec /usr/bin/id "$@"
`)
	summaryDir := filepath.Join(t.TempDir(), "summary-dir")
	summaryPath := filepath.Join(summaryDir, "summary.json")
	body := fmt.Sprintf(`
remote_alpha_deploy_es_binaries_main --summary-path %q
`, summaryPath)
	output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(fakeBin), body)
	if err == nil {
		t.Fatalf("a non-root host run passed:\n%s", output)
	}
	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 1 {
		t.Fatalf("a non-root host run exited with %v:\n%s", err, output)
	}
	if !strings.Contains(string(output), "must run as root; use sudo scripts/remote_alpha_deploy_es_binaries.sh") {
		t.Fatalf("a non-root host run did not say why:\n%s", output)
	}
	if strings.Contains(string(output), "overall_classification") {
		t.Fatalf("a non-root host run went on to the helper:\n%s", output)
	}
	if _, err := os.Stat(summaryPath); !os.IsNotExist(err) {
		t.Fatalf("a non-root host run made the summary: %v", err)
	}
	if _, err := os.Stat(summaryDir); !os.IsNotExist(err) {
		t.Fatalf("a non-root host run made the summary folder: %v", err)
	}
}

func TestRemoteAlphaESBinaryDeploymentDeployESRulesHostArgumentModesAndSummaryDir(t *testing.T) {
	t.Parallel()
	stderrPath := filepath.Join(t.TempDir(), "parse-stderr.txt")
	body := fmt.Sprintf(`REPO_ROOT=/tmp/own-root
remote_alpha_deploy_es_binaries_defaults
printf 'default=%%s\n' "${REMOTE_ALPHA_OPERATION_MODE}"
remote_alpha_deploy_es_binaries_defaults
remote_alpha_deploy_es_binaries_parse_host_args --check-only
printf 'check-only=%%s\n' "${REMOTE_ALPHA_OPERATION_MODE}"
remote_alpha_deploy_es_binaries_defaults
remote_alpha_deploy_es_binaries_parse_host_args --dry-run
printf 'dry-run=%%s\n' "${REMOTE_ALPHA_OPERATION_MODE}"
remote_alpha_deploy_es_binaries_defaults
remote_alpha_deploy_es_binaries_parse_host_args --apply
printf 'apply=%%s\n' "${REMOTE_ALPHA_OPERATION_MODE}"
remote_alpha_deploy_es_binaries_defaults
remote_alpha_deploy_es_binaries_parse_host_args --summary-path /tmp/own-dir/summary.json
printf 'summary=%%s\n' "${REMOTE_ALPHA_SUMMARY_PATH}"
printf 'dir=%%s\n' "${REMOTE_ALPHA_SUMMARY_DIR}"
if remote_alpha_deploy_es_binaries_parse_host_args --no-such-option 2>%q; then
  printf 'unknown=accepted\n'
else
  status=$?
  printf 'unknown=refused:%%s\n' "${status}"
fi
`, stderrPath)
	stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, envWithPath(t.TempDir(), "REPO_ROOT=/tmp/own-root"), body)
	if err != nil {
		t.Fatalf("host parse failed: %v\nstdout=%q\nstderr=%q", err, stdout, stderr)
	}
	want := strings.Join([]string{
		"default=check_only",
		"check-only=check_only",
		"dry-run=check_only",
		"apply=apply",
		"summary=/tmp/own-dir/summary.json",
		"dir=/tmp/own-dir",
		"unknown=refused:2",
	}, "\n") + "\n"
	if string(stdout) != want {
		t.Fatalf("host parse gave\n%s\nwant\n%s", stdout, want)
	}
	if got := string(stderr); got != "" {
		t.Fatalf("host parse wrote stderr %q", got)
	}
	if !strings.Contains(readIfExists(stderrPath), "unknown argument: --no-such-option") {
		t.Fatalf("host unknown argument stderr is %q", readIfExists(stderrPath))
	}
	missingBody := `
if remote_alpha_deploy_es_binaries_require_command deploy-es-rules-no-such-command; then
  printf 'accepted\n'
else
  printf 'refused\n'
fi
`
	output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(t.TempDir(),
		"PATH=/nonexistent-deploy-es-rules",
		"REPO_ROOT="+executionSubstrateRepoRoot,
	), missingBody)
	if err != nil {
		t.Fatalf("require command could not be observed: %v\n%s", err, output)
	}
	if string(output) != "deploy-es-rules-no-such-command is required\nrefused\n" {
		t.Fatalf("require command output is %q", output)
	}
}
func TestRemoteAlphaESBinaryDeploymentDeployESRulesStageArgumentRefusalsAndDefaults(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		env       string
		body      string
		wantCode  int
		wantError string
	}{
		{
			name:      "no ssh target",
			body:      "remote_alpha_deploy_es_binaries_stage_main --run-id no-target --output-dir %s",
			wantCode:  2,
			wantError: "--ssh-target is required",
		},
		{
			name:      "unknown flag",
			body:      "remote_alpha_deploy_es_binaries_stage_main --ssh-target ds@m75q-test --no-such-option",
			wantCode:  2,
			wantError: "unknown argument: --no-such-option",
		},
		{
			name:      "unsupported sudo mode",
			env:       "REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE=bogus",
			body:      "remote_alpha_deploy_es_binaries_stage_main --ssh-target ds@m75q-test --output-dir %s",
			wantCode:  1,
			wantError: "unsupported sudo mode: bogus",
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmp := t.TempDir()
			fakeBin := filepath.Join(tmp, "bin")
			if err := os.MkdirAll(fakeBin, 0o755); err != nil {
				t.Fatal(err)
			}
			calls := filepath.Join(tmp, "calls.log")
			for _, name := range []string{"ssh", "scp", "go"} {
				writeExecutable(t, fakeBin, name, fmt.Sprintf("#!/bin/sh\nprintf '%%s %%s\\n' %q \"$*\" >> %q\nexit 1\n", name, calls))
			}
			body := tc.body
			if strings.Contains(body, "%s") {
				body = fmt.Sprintf(body, filepath.Join(tmp, "output"))
			}
			env := envWithPath(fakeBin)
			if tc.env != "" {
				env = envWithPath(fakeBin, tc.env)
			}
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, env, "REPO_ROOT="+tmp+"\n"+body)
			if err == nil {
				t.Fatalf("stage passed:\nstdout=%q\nstderr=%q", stdout, stderr)
			}
			exitErr, ok := err.(*exec.ExitError)
			if !ok || exitErr.ExitCode() != tc.wantCode {
				t.Fatalf("stage exited with %v, want %d:\nstdout=%q\nstderr=%q", err, tc.wantCode, stdout, stderr)
			}
			if !strings.Contains(string(stderr), tc.wantError) {
				t.Fatalf("stage stderr %q does not name %q", stderr, tc.wantError)
			}
			if got := readIfExists(calls); got != "<missing>" {
				t.Fatalf("a stage refusal ran a tool: %q", got)
			}
			for _, made := range []string{filepath.Join(tmp, "output"), filepath.Join(tmp, ".out")} {
				if _, statErr := os.Stat(made); !os.IsNotExist(statErr) {
					t.Fatalf("a stage refusal made %s: %v", made, statErr)
				}
			}
		})
	}
	t.Run("missing python3", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		fakeBin := filepath.Join(tmp, "bin")
		if err := os.MkdirAll(fakeBin, 0o755); err != nil {
			t.Fatal(err)
		}
		log := filepath.Join(tmp, "tools.log")
		for _, name := range []string{"ssh", "scp", "git", "go"} {
			writeExecutable(t, fakeBin, name, fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' %q >> %q\nexit 1\n", name, log))
		}
		writeExecutable(t, fakeBin, "date", "#!/bin/sh\necho 20261224T000000Z\n")
		writeExecutable(t, fakeBin, "printenv", "#!/bin/sh\nexit 1\n")
		writeExecutable(t, fakeBin, "mkdir", "#!/bin/sh\nexec /bin/mkdir \"$@\"\n")
		writeExecutable(t, fakeBin, "rm", "#!/bin/sh\nexec /bin/rm \"$@\"\n")
		writeExecutable(t, fakeBin, "dirname", "#!/bin/sh\nexec /usr/bin/dirname \"$@\"\n")
		outputDir := filepath.Join(tmp, "output")
		body := fmt.Sprintf(`remote_alpha_deploy_es_binaries_stage_main --ssh-target ds@m75q-test --run-id no-python --output-dir %q
`, outputDir)
		_, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, envWithPath(fakeBin,
			"PATH="+fakeBin,
			"REPO_ROOT="+tmp,
		), body)
		if err == nil {
			t.Fatalf("stage passed without python3:\nstderr=%q", stderr)
		}
		if !strings.Contains(string(stderr), "python3 is required") {
			t.Fatalf("stage without python3 stderr is %q", stderr)
		}
		if got := readIfExists(log); got != "<missing>" {
			t.Fatalf("stage ran a tool before refusing missing python3: %q", got)
		}
		if _, statErr := os.Stat(outputDir); !os.IsNotExist(statErr) {
			t.Fatalf("stage without python3 made the output folder: %v", statErr)
		}
	})
	output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(t.TempDir()), `
REPO_ROOT=/tmp/own-root
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE=interactive
remote_alpha_deploy_es_binaries_stage_defaults
remote_alpha_deploy_es_binaries_stage_parse_args --ssh-target ds@m75q-test --dry-run
printf 'mode=%s\n' "${REMOTE_ALPHA_OPERATION_MODE}"
printf 'sudo=%s\n' "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE}"
remote_alpha_deploy_es_binaries_stage_defaults
remote_alpha_deploy_es_binaries_stage_parse_args --ssh-target ds@m75q-test --check-only
printf 'check-only=%s\n' "${REMOTE_ALPHA_OPERATION_MODE}"
remote_alpha_deploy_es_binaries_stage_defaults
remote_alpha_deploy_es_binaries_stage_parse_args --ssh-target ds@m75q-test --apply
printf 'apply=%s\n' "${REMOTE_ALPHA_OPERATION_MODE}"
`)
	if err != nil {
		t.Fatalf("stage parse failed: %v\n%s", err, output)
	}
	if want := "mode=check_only\nsudo=interactive\ncheck-only=check_only\napply=apply\n"; string(output) != want {
		t.Fatalf("stage parse gave %q, want %q", output, want)
	}
	output, err = runSourcedESBinaryDeploymentHelper(t, envWithPath(t.TempDir(), "REPO_ROOT=/tmp/own-root"), `
REPO_ROOT=/tmp/own-root
remote_alpha_deploy_es_binaries_stage_defaults
remote_alpha_deploy_es_binaries_stage_finalize_paths
printf 'output=%s\n' "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_OUTPUT_DIR}"
printf 'check=%s\n' "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_CHECK_OUTPUT_PATH}"
printf 'apply=%s\n' "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_APPLY_SUMMARY_OUTPUT_PATH}"
printf 'record=%s\n' "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_PROVENANCE_OUTPUT_PATH}"
remote_alpha_deploy_es_binaries_stage_defaults
remote_alpha_deploy_es_binaries_stage_parse_args --ssh-target ds@m75q-test --provenance-output /tmp/own-record.json
remote_alpha_deploy_es_binaries_stage_finalize_paths
printf 'alias=%s\n' "${REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_PROVENANCE_OUTPUT_PATH}"
`)
	if err != nil {
		t.Fatalf("stage finalize paths failed: %v\n%s", err, output)
	}
	want := strings.Join([]string{
		"output=/tmp/own-root/.out/remote-alpha-m75q",
		"check=/tmp/own-root/.out/remote-alpha-m75q/es-binary-deployment-check-only.json",
		"apply=/tmp/own-root/.out/remote-alpha-m75q/es-binary-deployment-apply-summary.json",
		"record=/tmp/own-root/.out/remote-alpha-m75q/es-binary-deployment-helper-staging-record.json",
		"alias=/tmp/own-record.json",
	}, "\n") + "\n"
	if string(output) != want {
		t.Fatalf("stage default paths are\n%s\nwant\n%s", output, want)
	}
}

func TestRemoteAlphaESBinaryDeploymentDeployESRulesServicePostureChecksUnitIdentityAndState(t *testing.T) {
	t.Parallel()
	show := func(t *testing.T, fakeBin string, f esBinaryDeploymentFixture, lines []string) {
		t.Helper()
		log := filepath.Join(filepath.Dir(fakeBin), "systemctl.log")
		script := "#!/bin/sh\nprintf 'systemctl %s\\n' \"$*\" >> " + fmt.Sprintf("%q", log) + "\n"
		script += "cat <<'EOF'\n" + strings.Join(lines, "\n") + "\nEOF\nexit 0\n"
		writeExecutable(t, fakeBin, "systemctl", script)
	}
	execStart := func(f esBinaryDeploymentFixture) string {
		return "ExecStart={ path=" + f.LiveESBinaryPath +
			" ; argv[]=" + f.LiveESBinaryPath + " -config " + f.ConfigPath +
			" ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
	}
	for _, tc := range []struct {
		name     string
		lines    func(f esBinaryDeploymentFixture) []string
		blocked  bool
		wantList []string
		wantUnit string
	}{
		{
			name: "the pinned unit",
			lines: func(f esBinaryDeploymentFixture) []string {
				return []string{execStart(f), "User=es", "Group=es", "ActiveState=active", "SubState=running", "FragmentPath=" + f.ServiceUnitPath, "DropInPaths="}
			},
			wantUnit: "show es.service --property=ExecStart,User,Group,ActiveState,SubState,MainPID,FragmentPath,DropInPaths --no-pager",
		},
		{
			name: "fragment, user and active state alone",
			lines: func(f esBinaryDeploymentFixture) []string {
				return []string{
					execStart(f),
					"User=root",
					"Group=es",
					"ActiveState=inactive",
					"SubState=running",
					"FragmentPath=/etc/systemd/system/other.service",
					"DropInPaths=",
				}
			},
			blocked: true,
			wantList: []string{
				"service fragment path mismatch: /etc/systemd/system/other.service",
				"expected es:es, got root:es",
				"service is not active/running: inactive/running",
			},
		},
		{
			name: "group and substate alone",
			lines: func(f esBinaryDeploymentFixture) []string {
				return []string{execStart(f), "User=es", "Group=root", "ActiveState=active", "SubState=dead", "FragmentPath=" + f.ServiceUnitPath, "DropInPaths="}
			},
			blocked: true,
			wantList: []string{
				"expected es:es, got es:root",
				"service is not active/running: active/dead",
			},
		},
		{
			name: "empty user and group",
			lines: func(f esBinaryDeploymentFixture) []string {
				return []string{execStart(f), "User=", "Group=", "ActiveState=active", "SubState=running", "FragmentPath=" + f.ServiceUnitPath, "DropInPaths="}
			},
			blocked:  true,
			wantList: []string{"expected es:es, got root(default):root(default)"},
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			run := DeployESRulesRunCheckOnly(t, func(t *testing.T, fakeBin string, f esBinaryDeploymentFixture) {
				show(t, fakeBin, f, tc.lines(f))
			})
			posture := nestedMap(t, nestedMap(t, run.payload, "validation"), "es_service_posture")
			joined := fmt.Sprint(posture["blockers"])
			if tc.blocked {
				if run.err == nil || posture["classification"] != "blocker" {
					t.Fatalf("posture was not a blocker: err=%v posture=%v\n%s", run.err, posture, run.output)
				}
				for _, want := range tc.wantList {
					if !strings.Contains(joined, want) {
						t.Fatalf("service posture blockers %q do not contain %q", joined, want)
					}
				}
				blocker := DeployESRulesBlockerFor(t, run.payload, "service_posture")
				if !strings.Contains(fmt.Sprint(blocker["summary"]), tc.wantList[0]) {
					t.Fatalf("service posture blocker is %v, want %q", blocker, tc.wantList[0])
				}
			} else {
				if run.err != nil || posture["classification"] != "pass" {
					t.Fatalf("posture did not pass: err=%v posture=%v\n%s", run.err, posture, run.output)
				}
			}
			if tc.blocked && nestedMap(t, run.payload, "plan")["service_identity_matches_current_supported_posture"] != false {
				t.Fatalf("plan claims the service identity match for %s: %v", tc.name, run.payload["plan"])
			}
			if tc.wantUnit != "" {
				logPath := filepath.Join(filepath.Dir(run.fakeBin), "systemctl.log")
				if got := readIfExists(logPath); !strings.Contains(got, tc.wantUnit) {
					t.Fatalf("systemctl show ran as %q, want %q", got, tc.wantUnit)
				}
			}
		})
	}
	t.Run("systemctl show failure", func(t *testing.T) {
		t.Parallel()
		run := DeployESRulesRunCheckOnly(t, func(t *testing.T, fakeBin string, _ esBinaryDeploymentFixture) {
			writeExecutable(t, fakeBin, "systemctl", "#!/bin/sh\necho 'Unit es.service could not be found.' >&2\nexit 1\n")
		})
		posture := nestedMap(t, nestedMap(t, run.payload, "validation"), "es_service_posture")
		if run.err == nil || posture["classification"] != "blocker" {
			t.Fatalf("systemctl show failure did not block: %v %v\n%s", run.err, posture, run.output)
		}
		if !strings.Contains(fmt.Sprint(posture["summary"]), "failed to inspect es.service through systemctl show") {
			t.Fatalf("systemctl show failure summary is %v", posture)
		}
	})
}
func TestRemoteAlphaESBinaryDeploymentDeployESRulesCheckOnlyReportsInputProblems(t *testing.T) {
	t.Parallel()
	t.Run("missing paths and payload", func(t *testing.T) {
		t.Parallel()
		run := DeployESRulesRunCheckOnly(t, func(t *testing.T, _ string, f esBinaryDeploymentFixture) {
			for _, path := range []string{f.LiveESBinaryPath, f.LiveRuntimePath, f.ConfigPath, f.HealthEnvPath, filepath.Join(f.PayloadDir, "es-runtime-support")} {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
		})
		if run.err == nil || run.payload == nil {
			t.Fatalf("check-only with missing paths did not report a blocker: %v\n%s", run.err, run.output)
		}
		for scope, want := range map[string]string{
			"local_payload":               "staged payload binaries are missing from the sealed helper payload directory",
			"runtime_config":              "ES config file does not exist",
			"healthcheck_env":             "healthcheck env file does not exist",
			"live_es_binary":              "path does not exist",
			"live_runtime_support_binary": "path does not exist",
		} {
			blocker := DeployESRulesBlockerFor(t, run.payload, scope)
			if !strings.Contains(fmt.Sprint(blocker["summary"]), want) {
				t.Fatalf("%s blocker is %v, want %q", scope, blocker, want)
			}
		}
		checks := nestedMap(t, nestedMap(t, run.payload, "validation"), "config_checks")
		for _, service := range []string{"es", "ags", "egs"} {
			if nestedMap(t, checks, service)["classification"] != "not_observed" {
				t.Fatalf("config check of %s without payload is %v", service, nestedMap(t, checks, service))
			}
		}
		blockers, _ := run.payload["blockers"].([]any)
		if len(blockers) != 5 {
			t.Fatalf("missing paths and payload gave %d blockers, want 5: %v", len(blockers), blockers)
		}
	})
	t.Run("wrong type files", func(t *testing.T) {
		t.Parallel()
		run := DeployESRulesRunCheckOnly(t, func(t *testing.T, _ string, f esBinaryDeploymentFixture) {
			for _, path := range []string{
				filepath.Join(f.PayloadDir, "es"),
				filepath.Join(f.PayloadDir, "es-runtime-support"),
			} {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			data, err := os.ReadFile(f.LiveESBinaryPath)
			if err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(filepath.Dir(f.LiveESBinaryPath), "es-target")
			if err := os.WriteFile(target, data, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(f.LiveESBinaryPath); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, f.LiveESBinaryPath); err != nil {
				t.Fatal(err)
			}
		})
		for scope := range map[string]bool{
			"local_es_payload":              true,
			"local_runtime_support_payload": true,
			"live_es_binary":                true,
		} {
			blocker := DeployESRulesBlockerFor(t, run.payload, scope)
			if !strings.Contains(fmt.Sprint(blocker["summary"]), "path is not a regular file") {
				t.Fatalf("%s blocker is %v, want not a regular file", scope, blocker)
			}
		}
		if nestedMap(t, run.payload, "plan")["deployment_needed"] != false {
			t.Fatalf("deployment_needed is true with unreadable live targets: %v", run.payload["plan"])
		}
	})
	t.Run("live mode warning and identical payloads", func(t *testing.T) {
		t.Parallel()
		run := DeployESRulesRunCheckOnly(t, func(t *testing.T, _ string, f esBinaryDeploymentFixture) {
			if err := os.WriteFile(filepath.Join(f.PayloadDir, "es"), []byte("old es live binary\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(f.PayloadDir, "es-runtime-support"), []byte("old runtime live binary\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(f.LiveESBinaryPath, 0o644); err != nil {
				t.Fatal(err)
			}
		})
		if run.err != nil {
			t.Fatalf("check-only with a mode warning failed: %v\n%s", run.err, run.output)
		}
		live := nestedMap(t, nestedMap(t, run.payload, "live_targets"), "es")
		local := nestedMap(t, nestedMap(t, run.payload, "local_artifacts"), "es")
		if live["classification"] != "warning" || live["mode"] != "0644" || local["classification"] != "pass" {
			t.Fatalf("live %v local %v, want a 0644 warning on live only", live, local)
		}
		if nestedMap(t, run.payload, "plan")["deployment_needed"] != false {
			t.Fatalf("identical payloads still need deployment: %v", run.payload["plan"])
		}
		if run.payload["overall_classification"] != "warning" {
			t.Fatalf("dirty worktree check-only is %v, want warning", run.payload["overall_classification"])
		}
		found := false
		for _, raw := range run.payload["warnings"].([]any) {
			warning := raw.(map[string]any)
			if warning["scope"] == "dirty_worktree" {
				found = true
			}
		}
		if !found {
			t.Fatalf("dirty worktree warning is absent: %v", run.payload["warnings"])
		}
	})
	t.Run("config without port and health env without operator key", func(t *testing.T) {
		t.Parallel()
		run := DeployESRulesRunCheckOnly(t, func(t *testing.T, _ string, f esBinaryDeploymentFixture) {
			if err := os.WriteFile(f.ConfigPath, []byte(`{"http":{"bind_address":"127.0.0.1"}}`), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f.HealthEnvPath, []byte("CA_CERT=/tmp/ca.pem\nOPERATOR_CERT=/tmp/op.pem\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		})
		config := DeployESRulesBlockerFor(t, run.payload, "runtime_config")
		if !strings.Contains(fmt.Sprint(config["summary"]), "missing http.bind_address or http.port") {
			t.Fatalf("runtime config blocker is %v", config)
		}
		status := nestedMap(t, nestedMap(t, run.payload, "validation"), "runtime_config")
		runtime := nestedMap(t, status, "runtime")
		if runtime["health_url"] != "" || runtime["contract_url"] != "" {
			t.Fatalf("config without a port still has probe urls: %v", runtime)
		}
		health := DeployESRulesBlockerFor(t, run.payload, "healthcheck_env")
		if !strings.Contains(fmt.Sprint(health["summary"]), "OPERATOR_KEY") {
			t.Fatalf("health env blocker is %v, want OPERATOR_KEY", health)
		}
	})
	t.Run("malformed config and health env folder", func(t *testing.T) {
		t.Parallel()
		run := DeployESRulesRunCheckOnly(t, func(t *testing.T, _ string, f esBinaryDeploymentFixture) {
			if err := os.WriteFile(f.ConfigPath, []byte("{"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(f.HealthEnvPath); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(f.HealthEnvPath, 0o700); err != nil {
				t.Fatal(err)
			}
		})
		config := DeployESRulesBlockerFor(t, run.payload, "runtime_config")
		if !strings.Contains(fmt.Sprint(config["summary"]), "failed to read ES config") {
			t.Fatalf("malformed config blocker is %v", config)
		}
		health := DeployESRulesBlockerFor(t, run.payload, "healthcheck_env")
		if !strings.Contains(fmt.Sprint(health["summary"]), "failed to read healthcheck env file") {
			t.Fatalf("health env folder blocker is %v", health)
		}
	})
	t.Run("health env parsing and config check answers", func(t *testing.T) {
		t.Parallel()
		run := DeployESRulesRunCheckOnly(t, func(t *testing.T, _ string, f esBinaryDeploymentFixture) {
			text := "# NOTE=x\n\nCA_CERT = /tmp/ca.pem\nOPERATOR_CERT= /tmp/op.pem\nOPERATOR_KEY\t= /tmp/op.key\n"
			if err := os.WriteFile(f.HealthEnvPath, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			esScript := "#!/bin/sh\necho 'refused on stdout'\nexit 3\n"
			if err := os.WriteFile(filepath.Join(f.PayloadDir, "esconfigcheck"), []byte(esScript), 0o755); err != nil {
				t.Fatal(err)
			}
			agsScript := "#!/bin/sh\nexit 7\n"
			if err := os.WriteFile(filepath.Join(f.PayloadDir, "agsconfigcheck"), []byte(agsScript), 0o755); err != nil {
				t.Fatal(err)
			}
			egsScript := "#!/bin/sh\n" +
				"if [ \"$PATH\" != \"/usr/bin:/bin\" ]; then\n  echo bad-path >&2\n  exit 1\nfi\n" +
				"if [ \"$LC_ALL\" != \"C\" ]; then\n  echo bad-locale >&2\n  exit 1\nfi\n" +
				"exit 0\n"
			if err := os.WriteFile(filepath.Join(f.PayloadDir, "egsconfigcheck"), []byte(egsScript), 0o755); err != nil {
				t.Fatal(err)
			}
		})
		health := nestedMap(t, nestedMap(t, run.payload, "validation"), "healthcheck_env")
		if health["classification"] != "pass" {
			t.Fatalf("healthcheck env with comments and spacing is %v", health)
		}
		values := nestedMap(t, health, "values")
		if values["CA_CERT"] != "/tmp/ca.pem" || values["OPERATOR_CERT"] != "/tmp/op.pem" ||
			values["OPERATOR_KEY"] != "/tmp/op.key" || values["# NOTE"] != nil {
			t.Fatalf("healthcheck env values are %v", values)
		}
		checks := nestedMap(t, nestedMap(t, run.payload, "validation"), "config_checks")
		es := nestedMap(t, checks, "es")
		if es["classification"] != "blocker" || es["exit_status"] != float64(3) || !strings.Contains(fmt.Sprint(es["summary"]), "refused on stdout") {
			t.Fatalf("stdout config refusal is %v", es)
		}
		ags := nestedMap(t, checks, "ags")
		if ags["classification"] != "blocker" || ags["exit_status"] != float64(7) || !strings.Contains(fmt.Sprint(ags["summary"]), "exit status 7") {
			t.Fatalf("silent config refusal is %v", ags)
		}
		egs := nestedMap(t, checks, "egs")
		if egs["classification"] != "pass" {
			t.Fatalf("config check env is %v, want pass", egs)
		}
	})
	t.Run("payload runtime missing only", func(t *testing.T) {
		t.Parallel()
		run := DeployESRulesRunCheckOnly(t, func(t *testing.T, _ string, f esBinaryDeploymentFixture) {
			if err := os.Remove(filepath.Join(f.PayloadDir, "es-runtime-support")); err != nil {
				t.Fatal(err)
			}
		})
		blocker := DeployESRulesBlockerFor(t, run.payload, "local_payload")
		if !strings.Contains(fmt.Sprint(blocker["summary"]), "staged payload binaries are missing from the sealed helper payload directory") {
			t.Fatalf("one missing payload binary blocker is %v", blocker)
		}
		checks := nestedMap(t, nestedMap(t, run.payload, "validation"), "config_checks")
		if nestedMap(t, checks, "es")["classification"] != "not_observed" {
			t.Fatalf("config check without a payload is %v", nestedMap(t, checks, "es"))
		}
	})
	t.Run("runtime payload differs only", func(t *testing.T) {
		t.Parallel()
		run := DeployESRulesRunCheckOnly(t, func(t *testing.T, _ string, f esBinaryDeploymentFixture) {
			if err := os.WriteFile(filepath.Join(f.PayloadDir, "es"), []byte("old es live binary\n"), 0o755); err != nil {
				t.Fatal(err)
			}
		})
		if run.err != nil || nestedMap(t, run.payload, "plan")["deployment_needed"] != true {
			t.Fatalf("runtime-only difference is not deployment_needed: err=%v plan=%v", run.err, nestedMap(t, run.payload, "plan"))
		}
	})
}
func TestRemoteAlphaESBinaryDeploymentDeployESRulesCheckOnlySummaryNamesThePlan(t *testing.T) {
	t.Parallel()
	run := DeployESRulesRunCheckOnly(t, nil)
	if run.err != nil {
		t.Fatalf("check-only failed: %v\n%s", run.err, run.output)
	}
	payload := run.payload
	if payload["schema_version"] != "execution-substrate.remote-alpha.es-binary-deployment-summary.v1" {
		t.Fatalf("schema_version is %v", payload["schema_version"])
	}
	plan := nestedMap(t, payload, "plan")
	if plan["apply_ready"] != true || plan["restart_required_in_apply_mode"] != true {
		t.Fatalf("plan readiness is %v", plan)
	}
	if plan["service_identity_matches_current_supported_posture"] != true {
		t.Fatalf("plan service identity match is %v", plan["service_identity_matches_current_supported_posture"])
	}
	if plan["backup_parent_dir"] != "/var/tmp/execution-substrate-remote-alpha" {
		t.Fatalf("plan backup parent is %v", plan["backup_parent_dir"])
	}
	targets, _ := plan["target_paths"].([]any)
	if len(targets) != 2 || targets[0] != run.fixture.LiveESBinaryPath || targets[1] != run.fixture.LiveRuntimePath {
		t.Fatalf("plan target paths are %v", plan["target_paths"])
	}
	config := nestedMap(t, nestedMap(t, payload, "live_targets"), "config")
	if config["sha256"] != sha256File(t, run.fixture.ConfigPath) {
		t.Fatalf("live config sha256 is %v, want the config's hash", config["sha256"])
	}
	mode := nestedMap(t, payload, "mode")
	if mode["explicit_apply_required"] != true || mode["non_mutating"] != true {
		t.Fatalf("mode is %v", mode)
	}
	proof := nestedMap(t, payload, "proof")
	if proof["check_only_is_not_proof"] != true || proof["host_mutation_performed"] != false {
		t.Fatalf("proof is %v", proof)
	}
	result := nestedMap(t, payload, "result")
	if result["status"] != "warning" || result["ok"] != true || result["non_mutating"] != true {
		t.Fatalf("result is %v", result)
	}
	notClaimed := nestedMap(t, payload, "not_claimed")
	claimedKeys := []string{
		"service_user_change",
		"staging_or_results_ownership_change",
		"config_or_tls_rewrite",
		"governed_proof",
		"nomad_task_user_model_change",
		"runtime_helper_design_change",
		"vault_runtime_handoff_change",
	}
	for _, key := range claimedKeys {
		if notClaimed[key] != true {
			t.Fatalf("not_claimed.%s is %v, want true", key, notClaimed[key])
		}
	}
}

// DeployESRulesWriteCurl writes a curl stand-in into bin that answers health
// as ready and answers the contract with contractBody or, when contractFail
// is true, with curl's exit status 7.
func DeployESRulesWriteCurl(t *testing.T, bin string, contractBody string, contractFail bool) {
	t.Helper()
	fail := ""
	if contractFail {
		fail = "  echo 'contract refused' >&2\n  exit 7\n"
	}
	script := fmt.Sprintf(`#!/bin/sh
url=""
write_out=""
previous=""
for arg in "$@"; do
  if [ "$previous" = "-w" ]; then
    write_out="$arg"
  fi
  case "$arg" in
    https://*) url="$arg" ;;
  esac
  previous="$arg"
done
if [ -n "${REMOTE_ALPHA_TEST_CALL_LOG:-}" ]; then
  printf 'curl %%s\n' "$url" >> "${REMOTE_ALPHA_TEST_CALL_LOG}"
fi
case "$url" in
  https://127.0.0.1:8445/health)
    printf '%%s\n' '{"status":"healthy","ready":true}'
    if [ -n "$write_out" ]; then
      printf '\n200'
    fi
    ;;
  https://127.0.0.1:8445/v1/executions:contract)
%s    printf '%%s\n' %q
    ;;
  *)
    echo "unexpected curl url: $url" >&2
    exit 1
    ;;
esac
`, fail, contractBody)
	writeExecutable(t, bin, "curl", script)
}

func TestRemoteAlphaESBinaryDeploymentDeployESRulesApplyRestartFailureIsABlockerWithBackup(t *testing.T) {
	t.Parallel()
	run := DeployESRulesRunApply(t, "5", func(_ *testing.T, _ string, _ esBinaryDeploymentFixture, _ string) []string {
		return []string{"REMOTE_ALPHA_TEST_ON_RESTART=echo restart-out\necho restart-err >&2\nexit 1"}
	})
	if run.err == nil {
		t.Fatalf("apply passed although systemctl restart failed:\n%s", run.output)
	}
	if run.summary["overall_classification"] != "blocker" {
		t.Fatalf("restart failure classification is %v, want blocker", run.summary["overall_classification"])
	}
	result := nestedMap(t, run.summary, "result")
	if result["status"] != "blocker" || result["ok"] != false || result["non_mutating"] != false {
		t.Fatalf("restart failure result is %v", result)
	}
	proof := nestedMap(t, run.summary, "proof")
	if proof["host_mutation_performed"] != true {
		t.Fatalf("restart failure proof is %v, want host_mutation_performed true", proof)
	}
	blocker := DeployESRulesBlockerFor(t, run.summary, "service_restart")
	if blocker["summary"] != "restart-err" {
		t.Fatalf("restart failure blocker is %v, want stderr text", blocker)
	}
	if got := strings.Join(run.calls, "\n"); got != "systemctl show es.service\nsystemctl reset-failed es.service\nsystemctl restart es.service" {
		t.Fatalf("apply probed after a failed restart: calls %q", run.calls)
	}
	backup := nestedMap(t, run.summary, "backup")
	backupPath, _ := backup["path"].(string)
	if backup["status"] != "created" || backupPath == "" {
		t.Fatalf("restart failure summary has no created backup: %v", backup)
	}
	if got := readIfExists(filepath.Join(backupPath, "es.pre-apply")); got != "old es live binary\n" {
		t.Fatalf("es backup copy is %q", got)
	}
	if got := readIfExists(filepath.Join(backupPath, "es-runtime-support.pre-apply")); got != "old runtime live binary\n" {
		t.Fatalf("runtime support backup copy is %q", got)
	}
	if got := readIfExists(run.fixture.LiveESBinaryPath); got != "new es payload\n" {
		t.Fatalf("es binary was not installed before the restart: %q", got)
	}
	if got := readIfExists(run.fixture.LiveRuntimePath); got != "new runtime payload\n" {
		t.Fatalf("runtime support was not installed before the restart: %q", got)
	}
}

func seedESBinaryDeploymentStarts(t *testing.T, fakeBin, unit string, count int) {
	t.Helper()
	state := filepath.Join(fakeBin, "systemctl-state")
	if err := os.MkdirAll(state, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, unit+".starts"), []byte(fmt.Sprintf("%d\n", count)), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A unit that systemd counts at its start limit is restarted after the
// deployment forgets its earlier starts first.
func TestRemoteAlphaESBinaryDeploymentDeployESRulesApplyRestartsAfterFiveStarts(t *testing.T) {
	t.Parallel()
	run := DeployESRulesRunApply(t, "5", func(t *testing.T, fakeBin string, _ esBinaryDeploymentFixture, _ string) []string {
		seedESBinaryDeploymentStarts(t, fakeBin, "es.service", 5)
		return nil
	})
	if run.err != nil || run.summary["overall_classification"] != "pass" {
		t.Fatalf("apply after five starts: %v\n%s\nsummary=%v", run.err, run.output, run.summary)
	}
	wantCalls := "systemctl show es.service\nsystemctl reset-failed es.service\nsystemctl restart es.service\n" +
		"curl https://127.0.0.1:8445/health\n" +
		"curl https://127.0.0.1:8445/v1/executions:contract\n" +
		"systemctl show es.service"
	if got := strings.Join(run.calls, "\n"); got != wantCalls {
		t.Fatalf("apply called\n%s\nwant\n%s", got, wantCalls)
	}
}

// A reset-failed that fails is ignored and its output is not printed.
func TestRemoteAlphaESBinaryDeploymentDeployESRulesApplyIgnoresResetFailedFailure(t *testing.T) {
	t.Parallel()
	const sentinel = "reset-failed sentinel"
	run := DeployESRulesRunApply(t, "5", func(_ *testing.T, _ string, _ esBinaryDeploymentFixture, _ string) []string {
		return []string{"REMOTE_ALPHA_TEST_SYSTEMCTL_RESET_FAIL=1"}
	})
	if run.err != nil || run.summary["overall_classification"] != "pass" {
		t.Fatalf("apply with reset-failed failing: %v\n%s\nsummary=%v", run.err, run.output, run.summary)
	}
	if strings.Contains(string(run.output), sentinel) {
		t.Fatalf("apply printed reset-failed's own error:\n%s", run.output)
	}
	if summary := readIfExists(run.summaryPath); strings.Contains(summary, sentinel) {
		t.Fatalf("apply summary carries reset-failed's own error:\n%s", summary)
	}
	wantCalls := "systemctl show es.service\nsystemctl reset-failed es.service\nsystemctl restart es.service\n" +
		"curl https://127.0.0.1:8445/health\n" +
		"curl https://127.0.0.1:8445/v1/executions:contract\n" +
		"systemctl show es.service"
	if got := strings.Join(run.calls, "\n"); got != wantCalls {
		t.Fatalf("apply called\n%s\nwant\n%s", got, wantCalls)
	}
}

func TestRemoteAlphaESBinaryDeploymentDeployESRulesApplyCreatesBackupBeforeChangingABinary(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root can write into a read-only backup root")
	}
	run := DeployESRulesRunApply(t, "5", func(t *testing.T, _ string, _ esBinaryDeploymentFixture, tmpDir string) []string {
		backupRoot := filepath.Join(tmpDir, "backup-root")
		if err := os.Mkdir(backupRoot, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.Chmod(backupRoot, 0o755); err != nil {
				t.Errorf("restore backup root mode: %v", err)
			}
		})
		return nil
	})
	if run.err == nil {
		t.Fatalf("apply passed although its backup folder could not be made:\n%s", run.output)
	}
	if strings.Contains(string(run.output), "new es payload") {
		t.Fatalf("apply installed before its backup failed:\n%s", run.output)
	}
	if got := readIfExists(run.fixture.LiveESBinaryPath); got != "old es live binary\n" {
		t.Fatalf("es binary changed before the backup failed: %q", got)
	}
	if got := readIfExists(run.fixture.LiveRuntimePath); got != "old runtime live binary\n" {
		t.Fatalf("runtime support changed before the backup failed: %q", got)
	}
}

func TestRemoteAlphaESBinaryDeploymentDeployESRulesApplyWithoutDeploymentNeededChangesNothing(t *testing.T) {
	t.Parallel()
	run := DeployESRulesRunApply(t, "5", func(t *testing.T, _ string, f esBinaryDeploymentFixture, _ string) []string {
		if err := os.WriteFile(filepath.Join(f.PayloadDir, "es"), []byte("old es live binary\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(f.PayloadDir, "es-runtime-support"), []byte("old runtime live binary\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return nil
	})
	if run.err != nil {
		t.Fatalf("apply without a needed deployment failed: %v\n%s", run.err, run.output)
	}
	if run.summary["overall_classification"] != "pass" {
		t.Fatalf("apply without a needed deployment is %v", run.summary["overall_classification"])
	}
	result := nestedMap(t, run.summary, "result")
	if result["status"] != "pass" || result["ok"] != true || result["non_mutating"] != true {
		t.Fatalf("apply without a needed deployment result is %v", result)
	}
	proof := nestedMap(t, run.summary, "proof")
	if proof["host_mutation_performed"] != false || proof["check_only_is_not_proof"] != false {
		t.Fatalf("apply without a needed deployment proof is %v", proof)
	}
	backup := nestedMap(t, run.summary, "backup")
	if backup["status"] != "not_created" || backup["path"] != "" {
		t.Fatalf("apply without a needed deployment made a backup: %v", backup)
	}
	post := nestedMap(t, run.summary, "post_apply_validation")
	health := nestedMap(t, post, "health")
	if health["classification"] != "pass" || health["response"] != `{"status":"healthy","ready":true}` ||
		health["url"] != "https://127.0.0.1:8445/health" || health["tries"] != float64(1) ||
		health["wait_limit_seconds"] != float64(5) {
		t.Fatalf("health of an already installed ES is %v", health)
	}
	contract := nestedMap(t, post, "contract")
	if contract["classification"] != "pass" ||
		contract["summary"] != "curl probe passed for https://127.0.0.1:8445/v1/executions:contract" ||
		contract["response"] != `{"schema_version":"execution-substrate.producer-contract/v1"}` ||
		contract["url"] != "https://127.0.0.1:8445/v1/executions:contract" {
		t.Fatalf("contract of an already installed ES is %v", contract)
	}
	wantCalls := "systemctl show es.service\n" +
		"curl https://127.0.0.1:8445/health\n" +
		"curl https://127.0.0.1:8445/v1/executions:contract\n" +
		"systemctl show es.service"
	if got := strings.Join(run.calls, "\n"); got != wantCalls {
		t.Fatalf("apply without a needed deployment called %q, want %q", got, wantCalls)
	}
	if _, err := os.Stat(run.fixture.MutationLogPath); !os.IsNotExist(err) {
		t.Fatalf("apply without a needed deployment restarted the service: %v", err)
	}
	if entries, err := os.ReadDir(run.backupRoot); err == nil && len(entries) != 0 {
		t.Fatalf("apply without a needed deployment wrote a backup: %v", entries)
	} else if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestRemoteAlphaESBinaryDeploymentDeployESRulesApplyWritesModesAndPreApplySnapshot(t *testing.T) {
	t.Parallel()
	run := DeployESRulesRunApply(t, "5", nil)
	if run.err != nil || run.summary["overall_classification"] != "pass" {
		t.Fatalf("apply failed: %v\n%s\nsummary=%v", run.err, run.output, run.summary)
	}
	mode := nestedMap(t, run.summary, "mode")
	if mode["name"] != "apply" || mode["non_mutating"] != false || mode["explicit_apply_required"] != true {
		t.Fatalf("apply summary mode is %v", mode)
	}
	result := nestedMap(t, run.summary, "result")
	if result["status"] != "pass" || result["ok"] != true || result["non_mutating"] != false {
		t.Fatalf("apply summary result is %v", result)
	}
	for path, wantMode := range map[string]os.FileMode{
		run.fixture.LiveESBinaryPath: 0o755,
		run.fixture.LiveRuntimePath:  0o755,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != wantMode {
			t.Fatalf("%s is mode %04o, want %04o", path, info.Mode().Perm(), wantMode)
		}
	}
	backup := nestedMap(t, run.summary, "backup")
	backupPath, _ := backup["path"].(string)
	snapshot := DeployESRulesReadJSONMap(t, filepath.Join(backupPath, "pre-apply-snapshot.json"))
	if got, _ := snapshot["created_at"].(string); got == "" {
		t.Fatalf("pre-apply snapshot has no created_at: %v", snapshot)
	}
	service := nestedMap(t, snapshot, "service")
	if service["effective_user"] != "es" || service["effective_group"] != "es" {
		t.Fatalf("pre-apply snapshot service is %v", service)
	}
	if snapshot["config_sha256"] != sha256File(t, run.fixture.ConfigPath) {
		t.Fatalf("pre-apply snapshot config hash is %v", snapshot["config_sha256"])
	}
	liveTargets := nestedMap(t, snapshot, "live_targets")
	if nestedMap(t, liveTargets, "es")["sha256"] != sha256Hex([]byte("old es live binary\n")) {
		t.Fatalf("pre-apply snapshot es target is %v", liveTargets)
	}
	if nestedMap(t, liveTargets, "runtime_support")["sha256"] != sha256Hex([]byte("old runtime live binary\n")) {
		t.Fatalf("pre-apply snapshot runtime target is %v", liveTargets)
	}
	summaryLiveTargets := nestedMap(t, run.summary, "live_targets")
	for key, path := range map[string]string{"es": run.fixture.LiveESBinaryPath, "runtime_support": run.fixture.LiveRuntimePath} {
		target := nestedMap(t, summaryLiveTargets, key)
		if target["classification"] != "pass" || target["mode"] != "0755" || target["path"] != path {
			t.Fatalf("post-apply %s target is %v, want a 0755 pass at %s", key, target, path)
		}
	}
	contract := nestedMap(t, nestedMap(t, run.summary, "post_apply_validation"), "contract")
	if contract["classification"] != "pass" || contract["response"] != `{"schema_version":"execution-substrate.producer-contract/v1"}` {
		t.Fatalf("contract probe status is %v, want the raw body", contract)
	}
	notes, _ := backup["rollback_notes"].([]any)
	if len(notes) != 4 {
		t.Fatalf("rollback notes are %v", backup["rollback_notes"])
	}
	joined := fmt.Sprint(notes)
	wantNotes := []string{
		filepath.Join(backupPath, "es.pre-apply"),
		filepath.Join(backupPath, "es-runtime-support.pre-apply"),
		"put back the copy of the state.dir folder",
		"Run `systemctl reset-failed es.service`, then `systemctl restart es.service`, once after restoring the old binaries.",
	}
	for _, want := range wantNotes {
		if !strings.Contains(joined, want) {
			t.Fatalf("rollback notes %q do not contain %q", joined, want)
		}
	}
}

func TestRemoteAlphaESBinaryDeploymentDeployESRulesApplyContractProbeFailureIsABlocker(t *testing.T) {
	t.Parallel()
	const contractBody = `{"schema_version":"execution-substrate.producer-contract/v1","note":"raw"}`
	run := DeployESRulesRunApply(t, "5", func(t *testing.T, fakeBin string, _ esBinaryDeploymentFixture, _ string) []string {
		DeployESRulesWriteCurl(t, fakeBin, contractBody, true)
		return nil
	})
	if run.err == nil || run.summary["overall_classification"] != "blocker" {
		t.Fatalf("apply passed although the contract probe failed: %v\n%s\nsummary=%v", run.err, run.output, run.summary)
	}
	post := nestedMap(t, run.summary, "post_apply_validation")
	if nestedMap(t, post, "health")["classification"] != "pass" {
		t.Fatalf("health is not a pass: %v", post)
	}
	contract := nestedMap(t, post, "contract")
	if contract["classification"] != "blocker" {
		t.Fatalf("contract is not a blocker: %v", contract)
	}
	if !strings.Contains(fmt.Sprint(contract["summary"]), "curl probe failed for https://127.0.0.1:8445/v1/executions:contract: contract refused") {
		t.Fatalf("contract blocker is %v", contract)
	}
	DeployESRulesBlockerFor(t, run.summary, "contract")
	wantCalls := "systemctl show es.service\nsystemctl reset-failed es.service\nsystemctl restart es.service\n" +
		"curl https://127.0.0.1:8445/health\n" +
		"curl https://127.0.0.1:8445/v1/executions:contract\n" +
		"systemctl show es.service"
	if got := strings.Join(run.calls, "\n"); got != wantCalls {
		t.Fatalf("apply called %q", run.calls)
	}
}
func TestRemoteAlphaESBinaryDeploymentDeployESRulesApplyPostCheckBlocksAChangedBinary(t *testing.T) {
	t.Parallel()
	run := DeployESRulesRunApply(t, "5", func(_ *testing.T, _ string, f esBinaryDeploymentFixture, _ string) []string {
		script := fmt.Sprintf("printf 'tampered' >> %q\nprintf 'tampered' >> %q", f.LiveESBinaryPath, f.LiveRuntimePath)
		return []string{"REMOTE_ALPHA_TEST_ON_RESTART=" + script}
	})
	if run.err == nil || run.summary["overall_classification"] != "blocker" {
		t.Fatalf("apply passed although the installed binaries changed: %v\n%s\nsummary=%v", run.err, run.output, run.summary)
	}
	for scope, want := range map[string]string{
		"live_es_binary":              "live es binary hash does not match the deployed payload",
		"live_runtime_support_binary": "live runtime-support hash does not match the deployed payload",
	} {
		blocker := DeployESRulesBlockerFor(t, run.summary, scope)
		if blocker["summary"] != want {
			t.Fatalf("%s blocker is %v, want %q", scope, blocker, want)
		}
	}
	post := nestedMap(t, run.summary, "post_apply_validation")
	if nestedMap(t, post, "health")["classification"] != "pass" || nestedMap(t, post, "contract")["classification"] != "pass" {
		t.Fatalf("post-apply probes are not passes: %v", post)
	}
}
func TestRemoteAlphaESBinaryDeploymentDeployESRulesApplyPostServicePostureFailureIsABlocker(t *testing.T) {
	t.Parallel()
	run := DeployESRulesRunApply(t, "5", func(t *testing.T, fakeBin string, f esBinaryDeploymentFixture, _ string) []string {
		script := fmt.Sprintf(`#!/bin/sh
state=%q
if [ "$1" = "reset-failed" ]; then
  rm -f "$state/$2.starts"
  exit 0
fi
if [ "$1" = "restart" ]; then
  count=0
  if [ -f "$state/$2.starts" ]; then
    count=$(cat "$state/$2.starts")
  fi
  if [ "$count" -ge 5 ]; then
    echo "Job for $2 failed because start of the service was attempted too often." >&2
    exit 1
  fi
  echo $((count + 1)) > "$state/$2.starts"
  : > %q
  printf 'systemctl restart\n' >> %q
  exit 0
fi
if [ "$1" = "show" ]; then
  if [ -e %q ]; then
    state=inactive
    substate=dead
  else
    state=active
    substate=running
  fi
  printf '%%s\n' 'ExecStart={ path=%s ; argv[]=%s -config %s ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }'
  printf 'User=es\nGroup=es\nActiveState=%%s\nSubState=%%s\nFragmentPath=%s\nDropInPaths=\n' "$state" "$substate"
  exit 0
fi
exit 1
`, filepath.Join(fakeBin, "systemctl-state"), filepath.Join(filepath.Dir(fakeBin), "restarted"),
			f.MutationLogPath, filepath.Join(filepath.Dir(fakeBin), "restarted"),
			f.LiveESBinaryPath, f.LiveESBinaryPath, f.ConfigPath, f.ServiceUnitPath)
		writeExecutable(t, fakeBin, "systemctl", script)
		return nil
	})
	if run.err == nil || run.summary["overall_classification"] != "blocker" {
		t.Fatalf("apply passed although ES was inactive after restart: %v\n%s\nsummary=%v", run.err, run.output, run.summary)
	}
	post := nestedMap(t, run.summary, "post_apply_validation")
	posture := nestedMap(t, post, "es_service_posture")
	if posture["classification"] != "blocker" || posture["summary"] != "service is not active/running: inactive/dead" {
		t.Fatalf("post-apply service posture is %v", posture)
	}
	if nestedMap(t, post, "health")["classification"] != "pass" || nestedMap(t, post, "contract")["classification"] != "pass" {
		t.Fatalf("post-apply probes are not passes: %v", post)
	}
	blocker := DeployESRulesBlockerFor(t, run.summary, "service_posture")
	if blocker["summary"] != "service is not active/running: inactive/dead" {
		t.Fatalf("service_posture blocker is %v", blocker)
	}
}

// DeployESRulesUseDistinctStatGroup makes stat report group staff while the
// owner and the other fields stay those of the fast install metadata.
func DeployESRulesUseDistinctStatGroup(t *testing.T, h *fakeRemoteESBinaryDeploymentStageHarness) {
	t.Helper()
	fast := filepath.Join(h.remoteBin, "stat-fast")
	data, err := os.ReadFile(filepath.Join(h.remoteBin, "stat"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fast, data, 0o755); err != nil {
		t.Fatal(err)
	}
	script := `#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" = "-c" && "${2:-}" = "%U" ]]; then
  echo root
  exit 0
fi
if [[ "${1:-}" = "-c" && "${2:-}" = "%G" ]]; then
  echo staff
  exit 0
fi
exec "$(dirname "$0")/stat-fast" "$@"
`
	writeExecutable(t, h.remoteBin, "stat", script)
}

// DeployESRulesStageRoots returns the upload, artifact and staging roots of a
// stage run with runID.
func DeployESRulesStageRoots(runID string) (string, string, string) {
	upload := "/tmp/execution-substrate-es-binary-deployment-upload-" + runID
	artifact := "/tmp/execution-substrate-es-binary-deployment-artifacts-" + runID
	staging := remoteAlphaESBinaryDeploymentStageDefaultStagingRoot + "/" + runID
	return upload, artifact, staging
}

// DeployESRulesKeepSshStdoutOnRemoteFailure changes the fake ssh so that it
// still delivers the remote script's output when that script exits non-zero.
func DeployESRulesKeepSshStdoutOnRemoteFailure(t *testing.T, h *fakeRemoteESBinaryDeploymentStageHarness) {
	t.Helper()
	path := filepath.Join(h.localBin, "ssh")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	updated := strings.Replace(string(data), "set -euo pipefail", "set -uo pipefail", 1)
	if updated == string(data) {
		t.Fatal("fake ssh has no set -euo pipefail line")
	}
	if err := os.WriteFile(path, []byte(updated), 0o755); err != nil {
		t.Fatal(err)
	}
}

// DeployESRulesPinMktempDir makes the stage's mktemp -d create its folder
// under one test folder, and returns that folder.
func DeployESRulesPinMktempDir(t *testing.T, h *fakeRemoteESBinaryDeploymentStageHarness) string {
	t.Helper()
	base := t.TempDir()
	template := filepath.Join(base, "tmp.XXXXXX")
	script := fmt.Sprintf(`#!/bin/sh
if [ "${1:-}" = "-d" ]; then
  exec /usr/bin/mktemp -d %q
fi
exec /usr/bin/mktemp "$@"
`, template)
	writeExecutable(t, h.localBin, "mktemp", script)
	return base
}

// DeployESRulesUseFastRemoteInstallAndStat replaces the harness's python
// install and stat stand-ins with shell ones of the same behaviour, so each
// stage run does not start python for every installed path and stat call.
func DeployESRulesUseFastRemoteInstallAndStat(t *testing.T, h *fakeRemoteESBinaryDeploymentStageHarness) {
	t.Helper()
	metaPath := filepath.Join(t.TempDir(), "install-meta.tsv")
	installScript := `#!/usr/bin/env bash
set -euo pipefail
directory=false
mode="0755"
owner="root"
group="root"
args=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -d)
      directory=true
      shift
      ;;
    -m)
      mode="$2"
      shift 2
      ;;
    -o)
      owner="$2"
      shift 2
      ;;
    -g)
      group="$2"
      shift 2
      ;;
    *)
      args+=("$1")
      shift
      ;;
  esac
done
unmap_path() {
  printf '%s' "${1#"${FAKE_REMOTE_ROOT}"}"
}
set_meta() {
  printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" >> @META@
}
if [[ "$directory" == "true" ]]; then
  for dest in "${args[@]}"; do
    mkdir -p "$dest"
    chmod "$mode" "$dest"
    printf 'dir\t%s\t%s:%s\t%s\n' "$(unmap_path "$dest")" "$owner" "$group" "$mode" >> @LOG@
    set_meta "$dest" "$owner" "$group" "$mode"
  done
  exit 0
fi
if [[ "${#args[@]}" -ne 2 ]]; then
  exit 64
fi
src="${args[0]}"
dest="${args[1]}"
unmapped_src="$(unmap_path "$src")"
if [[ -n "${FAKE_REMOTE_INSTALL_FAIL_ON:-}" && "$unmapped_src" == *"${FAKE_REMOTE_INSTALL_FAIL_ON}" ]]; then
  echo "simulated install failure for ${unmapped_src}" >&2
  exit 88
fi
mkdir -p "$(dirname "$dest")"
cp "$src" "$dest"
chmod "$mode" "$dest"
printf 'file\t%s\t%s\t%s:%s\t%s\n' "$unmapped_src" "$(unmap_path "$dest")" "$owner" "$group" "$mode" >> @LOG@
set_meta "$dest" "$owner" "$group" "$mode"
`
	installScript = strings.ReplaceAll(installScript, "@META@", fmt.Sprintf("%q", metaPath))
	installScript = strings.ReplaceAll(installScript, "@LOG@", fmt.Sprintf("%q", h.installLogPath))
	writeExecutable(t, h.remoteBin, "install", installScript)
	statScript := `#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" != "-c" ]]; then
  exit 64
fi
format="$2"
shift 2
for raw_path in "$@"; do
  line="$(awk -F '\t' -v p="$raw_path" '$1 == p { print $2 "\t" $3 "\t" $4 }' @META@)"
  IFS=$'\t' read -r owner group mode <<<"$line"
  out="$format"
  out="${out//%U/$owner}"
  out="${out//%G/$group}"
  out="${out//%a/$mode}"
  out="${out//%n/${raw_path#"$FAKE_REMOTE_ROOT"}}"
  printf '%s\n' "$out"
done
`
	statScript = strings.ReplaceAll(statScript, "@META@", fmt.Sprintf("%q", metaPath))
	writeExecutable(t, h.remoteBin, "stat", statScript)
}

func TestRemoteAlphaESBinaryDeploymentDeployESRulesStageApplyWritesCustomOutputsAndFullRecord(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	checkReportPath := filepath.Join(tmpDir, "check-only-report.json")
	applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
	writeESBinaryDeploymentStageCheckOnlyReport(t, checkReportPath, goodESBinaryDeploymentStageCheckOnlyReport())
	writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
	h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkReportPath, applySummaryPath)
	DeployESRulesUseFastRemoteInstallAndStat(t, h)
	mktempBase := DeployESRulesPinMktempDir(t, h)
	outputDir := filepath.Join(tmpDir, "default-output")
	customDir := filepath.Join(tmpDir, "custom")
	checkOutput := filepath.Join(customDir, "check.json")
	applyOutput := filepath.Join(customDir, "apply.json")
	recordOutput := filepath.Join(customDir, "record.json")
	customSummary := "/var/tmp/execution-substrate-remote-alpha/rules-named-summary.json"
	const runID = "rules-record"
	const commit = "0123456789abcdef0123456789abcdef01234567"
	args := fmt.Sprintf("--apply --check-output %q --apply-summary-output %q --helper-staging-record-output %q --remote-summary-path %q",
		checkOutput, applyOutput, recordOutput, customSummary)
	shell := DeployESRulesStageShell(runID, outputDir, args, "REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_GIT_COMMIT="+commit+"\n")
	output, err := runSourcedESBinaryDeploymentHelper(t, h.env(), shell)
	if err != nil {
		t.Fatalf("stage apply failed: %v\n%s", err, output)
	}
	if got, want := readIfExists(checkOutput), readIfExists(checkReportPath); got != want {
		t.Fatalf("custom check output is %q, want %q", got, want)
	}
	if got, want := readIfExists(applyOutput), readIfExists(applySummaryPath); got != want {
		t.Fatalf("custom apply output is %q, want %q", got, want)
	}
	for _, defaultPath := range []string{
		filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageCheckOnlyArtifactName),
		filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageApplySummaryArtifactName),
		filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName),
	} {
		if _, statErr := os.Stat(defaultPath); !os.IsNotExist(statErr) {
			t.Fatalf("a default output file was written instead of a custom one: %s (%v)", defaultPath, statErr)
		}
	}
	uploadRoot, artifactRoot, stagingRoot := DeployESRulesStageRoots(runID)
	for _, root := range []string{uploadRoot, artifactRoot, stagingRoot} {
		if _, statErr := os.Stat(fakeRemotePath(h.remoteRoot, root)); !os.IsNotExist(statErr) {
			t.Fatalf("the host still holds %s: %v", root, statErr)
		}
	}
	if entries, err := os.ReadDir(mktempBase); err != nil || len(entries) != 0 {
		t.Fatalf("the stage left its local temporary files: %v %v", entries, err)
	}
	sudoLog := readIfExists(h.sudoLogPath)
	checkInvocation := ""
	for _, line := range strings.Split(strings.TrimSuffix(sudoLog, "\n"), "\n") {
		if line == "<missing>" || line == "" {
			continue
		}
		if !strings.HasPrefix(line, "-n ") {
			t.Fatalf("noninteractive stage ran a sudo command without -n: %q", line)
		}
		if strings.Contains(line, "/scripts/remote_alpha_deploy_es_binaries.sh") && strings.Contains(line, "--check-only") {
			checkInvocation = line
			if strings.Contains(line, "--apply") {
				t.Fatalf("the check-only helper invocation asks for apply: %q", line)
			}
		}
	}
	if checkInvocation == "" {
		t.Fatalf("the stage did not invoke the staged helper check-only through sudo -n: %q", sudoLog)
	}
	record := DeployESRulesReadJSONMap(t, recordOutput)
	wantRecord := map[string]any{
		"schema_version":                   "execution-substrate.remote-alpha.es-binary-deployment-stage-provenance.v1",
		"run_id":                           runID,
		"ssh_target":                       "ds@m75q-test",
		"git_commit":                       commit,
		"local_git_commit":                 commit,
		"remote_staged_path":               stagingRoot,
		"checker_ran":                      true,
		"apply_ran":                        true,
		"staging_occurred":                 true,
		"staging_retained_for_diagnostics": false,
		"transient_staging_removed":        true,
		"sudo_unavailable":                 false,
		"wrapper_tooling_error":            false,
		"failure_classification":           nil,
		"sudo_or_preflight_blocker":        nil,
		"sudo_mode":                        "noninteractive",
		"checker_exit_code":                float64(0),
		"apply_exit_code":                  float64(0),
	}
	for key, want := range wantRecord {
		if got := record[key]; got != want {
			t.Fatalf("staging record %s is %v, want %v", key, got, want)
		}
	}
	localOutputs := nestedMap(t, record, "local_outputs")
	wantOutputs := map[string]string{
		"check_output_path":                 filepath.Base(checkOutput),
		"apply_summary_output_path":         filepath.Base(applyOutput),
		"helper_staging_record_output_path": filepath.Base(recordOutput),
	}
	for key, want := range wantOutputs {
		if localOutputs[key] != want {
			t.Fatalf("staging record local_outputs.%s is %v, want %q", key, localOutputs[key], want)
		}
	}
	stagedFiles, _ := record["staged_files"].([]any)
	if len(stagedFiles) != 7 {
		t.Fatalf("staging record staged_files has %d entries, want 7: %v", len(stagedFiles), record["staged_files"])
	}
	wantStaged := map[string]string{
		"scripts/remote_alpha_deploy_es_binaries.sh":          stagingRoot + "/scripts/remote_alpha_deploy_es_binaries.sh",
		"scripts/internal/remote_alpha_deploy_es_binaries.sh": stagingRoot + "/scripts/internal/remote_alpha_deploy_es_binaries.sh",
		"payload/es":                 stagingRoot + "/payload/es",
		"payload/es-runtime-support": stagingRoot + "/payload/es-runtime-support",
		"payload/esconfigcheck":      stagingRoot + "/payload/esconfigcheck",
		"payload/agsconfigcheck":     stagingRoot + "/payload/agsconfigcheck",
		"payload/egsconfigcheck":     stagingRoot + "/payload/egsconfigcheck",
	}
	gotStaged := map[string]string{}
	for _, raw := range stagedFiles {
		entry := raw.(map[string]any)
		gotStaged[fmt.Sprint(entry["local_path"])] = fmt.Sprint(entry["remote_path"])
	}
	if fmt.Sprint(gotStaged) != fmt.Sprint(wantStaged) {
		t.Fatalf("staging record staged_files are %v, want %v", gotStaged, wantStaged)
	}
	checker := nestedMap(t, record, "checker")
	if checker["valid_json"] != true || checker["accepted_evidence"] != true {
		t.Fatalf("staging record checker is %v", checker)
	}
	if checker["schema_version"] != "execution-substrate.remote-alpha.es-binary-deployment-summary.v1" ||
		checker["overall_classification"] != "warning" || checker["deployment_needed"] != true ||
		checker["apply_ready"] != true || checker["warning_count"] != float64(1) ||
		checker["blocker_count"] != float64(0) || checker["expected_exit_code"] != float64(0) {
		t.Fatalf("staging record checker is %v", checker)
	}
	remoteStaging := nestedMap(t, record, "remote_staging")
	if remoteStaging["staged_root"] != stagingRoot || remoteStaging["root_owned_before_execution"] != true {
		t.Fatalf("staging record remote_staging is %v", remoteStaging)
	}
	errors, _ := remoteStaging["validation_errors"].([]any)
	if len(errors) != 0 {
		t.Fatalf("staging record remote_staging errors are %v", errors)
	}
	items, _ := remoteStaging["items"].([]any)
	if len(items) != 12 {
		t.Fatalf("staging record remote_staging has %d items, want 12", len(items))
	}
	wantModes := map[string]string{
		"":                 "0755",
		"scripts":          "0755",
		"scripts/internal": "0755",
		"payload":          "0755",
		"scripts/remote_alpha_deploy_es_binaries.sh":          "0755",
		"scripts/internal/remote_alpha_deploy_es_binaries.sh": "0644",
		"payload/es":                    "0755",
		"payload/es-runtime-support":    "0755",
		"payload/esconfigcheck":         "0755",
		"payload/agsconfigcheck":        "0755",
		"payload/egsconfigcheck":        "0755",
		"payload/build-provenance.json": "0644",
	}
	gotModes := map[string]string{}
	for _, raw := range items {
		item := raw.(map[string]any)
		path := fmt.Sprint(item["path"])
		if !strings.HasPrefix(path, stagingRoot) {
			t.Fatalf("staged item path is %q, outside %q", path, stagingRoot)
		}
		relative := strings.TrimPrefix(strings.TrimPrefix(path, stagingRoot), "/")
		gotModes[relative] = fmt.Sprint(item["mode"])
		if item["owner"] != "root" || item["group"] != "root" || item["root_owned"] != true ||
			item["not_group_or_other_writable"] != true || item["inside_staging_root"] != true {
			t.Fatalf("staged item %v is not root-owned and safe", item)
		}
	}
	if fmt.Sprint(gotModes) != fmt.Sprint(wantModes) {
		t.Fatalf("staged item modes are %v, want %v", gotModes, wantModes)
	}
}

func TestRemoteAlphaESBinaryDeploymentDeployESRulesStageFailureCleanupAndRecords(t *testing.T) {
	t.Parallel()
	t.Run("upload failure stops and cleans", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		checkPath := filepath.Join(tmpDir, "check.json")
		summaryPath := filepath.Join(tmpDir, "summary.json")
		writeESBinaryDeploymentStageCheckOnlyReport(t, checkPath, goodESBinaryDeploymentStageCheckOnlyReport())
		writeESBinaryDeploymentStageApplySummary(t, summaryPath)
		h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkPath, summaryPath)
		DeployESRulesUseFastRemoteInstallAndStat(t, h)
		outputDir := filepath.Join(tmpDir, "output")
		uploadLog := filepath.Join(tmpDir, "upload-tries.log")
		script := fmt.Sprintf(`#!/bin/sh
src=$1
dest=$2
printf '%%s\t%%s\n' "$src" "$dest" >> %q
case "$src" in
  */scripts/internal/remote_alpha_deploy_es_binaries.sh)
    echo "simulated upload failure" >&2
    exit 1
    ;;
esac
remote=${dest#*:}
mapped="${FAKE_REMOTE_ROOT}${remote}"
mkdir -p "$(dirname "$mapped")" || exit 1
cp "$src" "$mapped" || exit 1
`, uploadLog)
		writeExecutable(t, h.localBin, "scp", script)
		const runID = "rules-upload-fail"
		shell := DeployESRulesStageShell(runID, outputDir, "", "")
		output, err := runSourcedESBinaryDeploymentHelper(t, h.env(), shell)
		if err == nil {
			t.Fatalf("stage passed although an upload failed:\n%s", output)
		}
		record := DeployESRulesReadJSONMap(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
		if record["wrapper_tooling_error"] != true || record["failure_classification"] != "wrapper_tooling_error" ||
			record["staging_occurred"] != false || record["checker_ran"] != false || record["apply_ran"] != false {
			t.Fatalf("upload failure record is %v", record)
		}
		blocker, _ := record["sudo_or_preflight_blocker"].(string)
		if !strings.Contains(blocker, "could not copy staged ES binary deployment helper tree to remote upload root") {
			t.Fatalf("upload failure blocker is %q", blocker)
		}
		if lines := strings.Count(readIfExists(uploadLog), "\n"); lines != 2 {
			t.Fatalf("upload tried %d files after one failed, want 2:\n%s", lines, readIfExists(uploadLog))
		}
		for _, path := range []string{h.installLogPath, h.helperLogPath} {
			if got := readIfExists(path); got != "<missing>" {
				t.Fatalf("upload failure ran %s: %q", filepath.Base(path), got)
			}
		}
		uploadRoot, artifactRoot, stagingRoot := DeployESRulesStageRoots(runID)
		for _, root := range []string{uploadRoot, artifactRoot, stagingRoot} {
			if _, statErr := os.Stat(fakeRemotePath(h.remoteRoot, root)); !os.IsNotExist(statErr) {
				t.Fatalf("upload failure left %s on the host: %v", root, statErr)
			}
		}
	})
	for name, tc := range map[string]struct {
		planted int
		blocker string
		check   string
		stat    string
	}{
		"check report is no JSON": {planted: 2, blocker: "check-only output was malformed", check: "{not json\n"},
		"staged tree is not root's": {
			planted: 2, blocker: "failed root-owned or non-writable validation",
			stat: "#!/bin/sh\ncase \"$2\" in %a) echo 755 ;; *) echo ds ;; esac\n",
		},
		"staged tree can't be listed":   {planted: 2, blocker: "could not verify remote staged", stat: "#!/bin/sh\nexit 1\n"},
		"upload folder can't be made":   {planted: 0, blocker: "could not prepare remote upload root for staged"},
		"artifact folder can't be made": {planted: 1, blocker: "could not prepare remote artifact root for staged"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			checkPath := filepath.Join(tmpDir, "check.json")
			summaryPath := filepath.Join(tmpDir, "summary.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkPath, goodESBinaryDeploymentStageCheckOnlyReport())
			writeESBinaryDeploymentStageApplySummary(t, summaryPath)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkPath, summaryPath)
			DeployESRulesUseFastRemoteInstallAndStat(t, h)
			outputDir := filepath.Join(tmpDir, "output")
			runID := fmt.Sprintf("rules-planted-%d", tc.planted)
			uploadRoot, artifactRoot, _ := DeployESRulesStageRoots(runID)
			if tc.planted < 2 {
				closed := filepath.Join(fakeRemotePath(h.remoteRoot, []string{uploadRoot, artifactRoot}[tc.planted]), "closed")
				if err := errors.Join(os.MkdirAll(filepath.Join(closed, "folder"), 0o700), os.Chmod(closed, 0o500)); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })
			}
			if tc.check != "" {
				writeFile(t, checkPath, []byte(tc.check), 0o600)
			}
			if tc.stat != "" {
				writeExecutable(t, h.remoteBin, "stat", tc.stat)
			}
			output, err := runSourcedESBinaryDeploymentHelper(t, h.env(), DeployESRulesStageShell(runID, outputDir, "", ""))
			if err == nil {
				t.Fatalf("stage passed although a step on the host failed:\n%s", output)
			}
			record := DeployESRulesReadJSONMap(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			blocker, _ := record["sudo_or_preflight_blocker"].(string)
			if record["wrapper_tooling_error"] != true || record["checker_ran"] != (tc.check != "") || record["apply_ran"] != false || !strings.Contains(blocker, tc.blocker) {
				t.Fatalf("record is %v", record)
			}
		})
	}
	t.Run("blocker detail keeps the first message", func(t *testing.T) {
		t.Parallel()
		body := `
remote_alpha_deploy_es_binaries_stage_note_blocker "first"
remote_alpha_deploy_es_binaries_stage_note_blocker "second"
printf '%s\n' "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_BLOCKER_DETAIL}"
`
		output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(t.TempDir()), body)
		if err != nil {
			t.Fatalf("blocker detail check failed: %v\n%s", err, output)
		}
		if string(output) != "first\n" {
			t.Fatalf("blocker detail is %q, want the first message", output)
		}
	})
	t.Run("keep staging on failure", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		checkPath := filepath.Join(tmpDir, "check.json")
		summaryPath := filepath.Join(tmpDir, "summary.json")
		writeESBinaryDeploymentStageCheckOnlyReport(t, checkPath, goodESBinaryDeploymentStageCheckOnlyReport())
		writeESBinaryDeploymentStageApplySummary(t, summaryPath)
		h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkPath, summaryPath)
		DeployESRulesUseFastRemoteInstallAndStat(t, h)
		outputDir := filepath.Join(tmpDir, "output")
		const runID = "rules-keep-fail"
		shell := DeployESRulesStageShell(runID, outputDir, "--keep-staging-on-failure", "")
		output, err := runSourcedESBinaryDeploymentHelper(t, h.env("FAKE_REMOTE_INSTALL_FAIL_ON=/scripts/remote_alpha_deploy_es_binaries.sh"), shell)
		if err == nil {
			t.Fatalf("stage passed although installing the staged tree failed:\n%s", output)
		}
		record := DeployESRulesReadJSONMap(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
		if record["wrapper_tooling_error"] != true || record["staging_retained_for_diagnostics"] != true ||
			record["transient_staging_removed"] != false || record["staging_occurred"] != false ||
			record["checker_ran"] != false || record["apply_ran"] != false {
			t.Fatalf("keep-staging failure record is %v", record)
		}
		uploadRoot, artifactRoot, stagingRoot := DeployESRulesStageRoots(runID)
		for _, root := range []string{uploadRoot, artifactRoot, stagingRoot} {
			if _, statErr := os.Stat(fakeRemotePath(h.remoteRoot, root)); statErr != nil {
				t.Fatalf("keep-staging failure removed %s: %v", root, statErr)
			}
		}
	})
}

func TestRemoteAlphaESBinaryDeploymentDeployESRulesStageApplyExitAndCheckBlockerStatus(t *testing.T) {
	t.Parallel()
	t.Run("check blocker stops apply and is recorded", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		checkPath := filepath.Join(tmpDir, "check.json")
		summaryPath := filepath.Join(tmpDir, "summary-template.json")
		report := goodESBinaryDeploymentStageCheckOnlyReport()
		report["overall_classification"] = "blocker"
		report["blockers"] = []any{map[string]any{"scope": "service_posture", "summary": "blocked"}}
		report["warnings"] = []any{}
		writeESBinaryDeploymentStageCheckOnlyReport(t, checkPath, report)
		writeESBinaryDeploymentStageApplySummary(t, summaryPath)
		h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkPath, summaryPath)
		DeployESRulesUseFastRemoteInstallAndStat(t, h)
		DeployESRulesKeepSshStdoutOnRemoteFailure(t, h)
		outputDir := filepath.Join(tmpDir, "output")
		const runID = "rules-check-blocker"
		shell := DeployESRulesStageShell(runID, outputDir, "--apply", "")
		output, err := runSourcedESBinaryDeploymentHelper(t, h.env("FAKE_REMOTE_CHECK_ONLY_EXIT=1"), shell)
		if err == nil {
			t.Fatalf("stage passed on a blocker check report:\n%s", output)
		}
		record := DeployESRulesReadJSONMap(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
		if record["checker_ran"] != true || record["checker_exit_code"] != float64(1) ||
			record["apply_ran"] != false || record["apply_exit_code"] != nil ||
			record["wrapper_tooling_error"] != false || record["failure_classification"] != nil ||
			record["staging_occurred"] != true {
			t.Fatalf("check blocker record is %v", record)
		}
		helperLog := readIfExists(h.helperLogPath)
		if strings.Contains(helperLog, "apply\t") || !strings.Contains(helperLog, "check_only\t") {
			t.Fatalf("check blocker helper calls are %q", helperLog)
		}
		if _, statErr := os.Stat(filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageApplySummaryArtifactName)); !os.IsNotExist(statErr) {
			t.Fatalf("check blocker fetched an apply summary: %v", statErr)
		}
		if got, want := readIfExists(filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageCheckOnlyArtifactName)), readIfExists(checkPath); got != want {
			t.Fatalf("check blocker output is %q, want %q", got, want)
		}
		uploadRoot, artifactRoot, stagingRoot := DeployESRulesStageRoots(runID)
		for _, root := range []string{uploadRoot, artifactRoot, stagingRoot} {
			if _, statErr := os.Stat(fakeRemotePath(h.remoteRoot, root)); !os.IsNotExist(statErr) {
				t.Fatalf("check blocker left %s on the host: %v", root, statErr)
			}
		}
	})
	t.Run("empty check output", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		checkPath := filepath.Join(tmpDir, "check.json")
		summaryPath := filepath.Join(tmpDir, "summary-template.json")
		if err := os.WriteFile(checkPath, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		writeESBinaryDeploymentStageApplySummary(t, summaryPath)
		h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkPath, summaryPath)
		DeployESRulesUseFastRemoteInstallAndStat(t, h)
		outputDir := filepath.Join(tmpDir, "output")
		const runID = "rules-check-empty"
		shell := DeployESRulesStageShell(runID, outputDir, "", "")
		output, err := runSourcedESBinaryDeploymentHelper(t, h.env(), shell)
		if err == nil {
			t.Fatalf("stage passed although the check output was empty:\n%s", output)
		}
		record := DeployESRulesReadJSONMap(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
		blocker, _ := record["sudo_or_preflight_blocker"].(string)
		if record["wrapper_tooling_error"] != true || record["failure_classification"] != "wrapper_tooling_error" ||
			record["checker_ran"] != true || record["apply_ran"] != false ||
			!strings.Contains(blocker, "did not produce local check-only JSON output") {
			t.Fatalf("empty check output record is %v", record)
		}
	})
	t.Run("apply requested without deployment needed", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		checkPath := filepath.Join(tmpDir, "check.json")
		summaryPath := filepath.Join(tmpDir, "summary-template.json")
		report := goodESBinaryDeploymentStageCheckOnlyReport()
		report["plan"].(map[string]any)["deployment_needed"] = false
		writeESBinaryDeploymentStageCheckOnlyReport(t, checkPath, report)
		writeESBinaryDeploymentStageApplySummary(t, summaryPath)
		h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkPath, summaryPath)
		DeployESRulesUseFastRemoteInstallAndStat(t, h)
		outputDir := filepath.Join(tmpDir, "output")
		const runID = "rules-not-needed"
		shell := DeployESRulesStageShell(runID, outputDir, "--apply", "")
		output, err := runSourcedESBinaryDeploymentHelper(t, h.env(), shell)
		if err != nil {
			t.Fatalf("stage apply without a needed deployment failed: %v\n%s", err, output)
		}
		record := DeployESRulesReadJSONMap(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
		if record["checker_ran"] != true || record["apply_ran"] != true || record["apply_exit_code"] != float64(0) ||
			record["checker_exit_code"] != float64(0) || record["failure_classification"] != nil ||
			record["wrapper_tooling_error"] != false || record["transient_staging_removed"] != true {
			t.Fatalf("not-needed apply record is %v", record)
		}
		if helperLog := readIfExists(h.helperLogPath); !strings.Contains(helperLog, "check_only\t") || !strings.Contains(helperLog, "apply\t") {
			t.Fatalf("not-needed apply helper calls are %q", helperLog)
		}
		if got, want := readIfExists(filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageApplySummaryArtifactName)), readIfExists(summaryPath); got != want {
			t.Fatalf("not-needed apply summary is %q, want %q", got, want)
		}
		uploadRoot, artifactRoot, stagingRoot := DeployESRulesStageRoots(runID)
		for _, root := range []string{uploadRoot, artifactRoot, stagingRoot} {
			if _, statErr := os.Stat(fakeRemotePath(h.remoteRoot, root)); !os.IsNotExist(statErr) {
				t.Fatalf("not-needed apply left %s on the host: %v", root, statErr)
			}
		}
	})
	t.Run("interactive cleanup failure after apply", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		checkPath := filepath.Join(tmpDir, "check.json")
		summaryPath := filepath.Join(tmpDir, "summary-template.json")
		writeESBinaryDeploymentStageCheckOnlyReport(t, checkPath, goodESBinaryDeploymentStageCheckOnlyReport())
		writeESBinaryDeploymentStageApplySummary(t, summaryPath)
		h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkPath, summaryPath)
		DeployESRulesUseFastRemoteInstallAndStat(t, h)
		outputDir := filepath.Join(tmpDir, "output")
		const runID = "rules-int-cleanup-fail"
		shellBefore := `remote_alpha_deploy_es_binaries_stage_run_remote_batch_with_tty() {
  local script=$1
  shift
  remote_alpha_deploy_es_binaries_stage_run_remote_batch "${script}" "$@"
}
`
		shell := DeployESRulesStageShell(runID, outputDir, "--apply --interactive-sudo", shellBefore)
		output, err := runSourcedESBinaryDeploymentHelper(t, h.env("FAKE_SSH_FAIL_ON_SCRIPT=artifact_root=$2"), shell)
		if err == nil {
			t.Fatalf("stage passed although interactive cleanup failed:\n%s", output)
		}
		record := DeployESRulesReadJSONMap(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
		blocker, _ := record["sudo_or_preflight_blocker"].(string)
		if record["apply_ran"] != true || record["apply_exit_code"] != float64(0) ||
			record["wrapper_tooling_error"] != true || record["failure_classification"] != "wrapper_tooling_error" ||
			!strings.Contains(blocker, "could not remove remote transient upload or artifact roots after interactive staged ES binary deployment execution") {
			t.Fatalf("interactive cleanup failure record is %v", record)
		}
	})
	t.Run("interactive cleanup failure after check-only", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		checkPath := filepath.Join(tmpDir, "check.json")
		summaryPath := filepath.Join(tmpDir, "summary-template.json")
		writeESBinaryDeploymentStageCheckOnlyReport(t, checkPath, goodESBinaryDeploymentStageCheckOnlyReport())
		writeESBinaryDeploymentStageApplySummary(t, summaryPath)
		h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkPath, summaryPath)
		DeployESRulesUseFastRemoteInstallAndStat(t, h)
		outputDir := filepath.Join(tmpDir, "output")
		const runID = "rules-int-cleanup-fail-check"
		shellBefore := `remote_alpha_deploy_es_binaries_stage_run_remote_batch_with_tty() {
  local script=$1
  shift
  remote_alpha_deploy_es_binaries_stage_run_remote_batch "${script}" "$@"
}
`
		shell := DeployESRulesStageShell(runID, outputDir, "--interactive-sudo", shellBefore)
		output, err := runSourcedESBinaryDeploymentHelper(t, h.env("FAKE_SSH_FAIL_ON_SCRIPT=artifact_root=$2"), shell)
		if err == nil {
			t.Fatalf("check-only stage passed although interactive cleanup failed:\n%s", output)
		}
		if !strings.Contains(string(output), "cleanup could not run") {
			t.Fatalf("check-only cleanup failure output does not name the cleanup:\n%s", output)
		}
		record := DeployESRulesReadJSONMap(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
		blocker, _ := record["sudo_or_preflight_blocker"].(string)
		if record["checker_ran"] != true || record["apply_ran"] != false ||
			record["wrapper_tooling_error"] != true || record["failure_classification"] != "wrapper_tooling_error" ||
			!strings.Contains(blocker, "could not remove remote transient upload or artifact roots after interactive staged ES binary deployment execution") {
			t.Fatalf("check-only cleanup failure record is %v", record)
		}
	})
}

func TestRemoteAlphaESBinaryDeploymentDeployESRulesStageCheckReportValidationRules(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		raw        string
		mutate     func(map[string]any)
		accepted   bool
		wantErrors []string
		check      func(t *testing.T, meta map[string]any)
	}{
		{
			name:     "accepted warning report",
			accepted: true,
			check: func(t *testing.T, meta map[string]any) {
				t.Helper()
				if meta["valid_json"] != true || meta["accepted_evidence"] != true ||
					meta["overall_classification"] != "warning" || meta["deployment_needed"] != true ||
					meta["apply_ready"] != true || meta["warning_count"] != float64(1) ||
					meta["blocker_count"] != float64(0) || meta["expected_exit_code"] != float64(0) {
					t.Fatalf("accepted warning meta is %v", meta)
				}
			},
		},
		{
			name: "accepted blocker report",
			mutate: func(report map[string]any) {
				report["overall_classification"] = "blocker"
				report["warnings"] = []any{}
				report["blockers"] = []any{map[string]any{"scope": "service_posture", "summary": "blocked"}}
			},
			accepted: true,
			check: func(t *testing.T, meta map[string]any) {
				t.Helper()
				if meta["accepted_evidence"] != true || meta["overall_classification"] != "blocker" ||
					meta["warning_count"] != float64(0) || meta["blocker_count"] != float64(1) ||
					meta["expected_exit_code"] != float64(1) {
					t.Fatalf("accepted blocker meta is %v", meta)
				}
			},
		},
		{
			name:       "malformed JSON",
			raw:        "not json",
			wantErrors: []string{"malformed check-only JSON"},
		},
		{
			name: "wrong schema version",
			mutate: func(report map[string]any) {
				report["schema_version"] = "other"
			},
			wantErrors: []string{"unexpected schema_version"},
		},
		{
			name: "mode name apply",
			mutate: func(report map[string]any) {
				report["mode"].(map[string]any)["name"] = "apply"
			},
			wantErrors: []string{"mode.name must be check_only"},
		},
		{
			name: "mode non_mutating false",
			mutate: func(report map[string]any) {
				report["mode"].(map[string]any)["non_mutating"] = false
			},
			wantErrors: []string{"mode.non_mutating must be true"},
		},
		{
			name: "proof host_mutation_performed true",
			mutate: func(report map[string]any) {
				report["proof"].(map[string]any)["host_mutation_performed"] = true
			},
			wantErrors: []string{"proof.host_mutation_performed must be false"},
		},
		{
			name: "proof check_only_is_not_proof false",
			mutate: func(report map[string]any) {
				report["proof"].(map[string]any)["check_only_is_not_proof"] = false
			},
			wantErrors: []string{"proof.check_only_is_not_proof must be true"},
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmp := t.TempDir()
			reportText := tc.raw
			if reportText == "" {
				report := goodESBinaryDeploymentStageCheckOnlyReport()
				if tc.mutate != nil {
					tc.mutate(report)
				}
				data, err := json.MarshalIndent(report, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				reportText = string(data) + "\n"
			}
			reportPath := filepath.Join(tmp, "report.json")
			metaPath := filepath.Join(tmp, "meta.json")
			if err := os.WriteFile(reportPath, []byte(reportText), 0o644); err != nil {
				t.Fatal(err)
			}
			body := fmt.Sprintf(`
if remote_alpha_deploy_es_binaries_stage_validate_check_report %q %q; then
  printf 'accepted\n'
else
  printf 'refused\n'
fi
`, reportPath, metaPath)
			output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(t.TempDir()), body)
			if err != nil {
				t.Fatalf("validate check report failed to run: %v\n%s", err, output)
			}
			wantOutput := "refused\n"
			if tc.accepted {
				wantOutput = "accepted\n"
			}
			if string(output) != wantOutput {
				t.Fatalf("validate check report printed %q, want %q", output, wantOutput)
			}
			meta := DeployESRulesReadJSONMap(t, metaPath)
			if tc.accepted {
				if tc.check != nil {
					tc.check(t, meta)
				}
				return
			}
			if meta["accepted_evidence"] != false {
				t.Fatalf("refused report was accepted: %v", meta)
			}
			if tc.raw != "" {
				if meta["valid_json"] != false {
					t.Fatalf("malformed report is marked valid JSON: %v", meta)
				}
				errorText, _ := meta["error"].(string)
				if !strings.Contains(errorText, tc.wantErrors[0]) {
					t.Fatalf("malformed report error is %q, want %q", errorText, tc.wantErrors[0])
				}
				return
			}
			errors, _ := meta["errors"].([]any)
			joined := fmt.Sprint(errors)
			for _, want := range tc.wantErrors {
				if !strings.Contains(joined, want) {
					t.Fatalf("report errors %q do not contain %q", joined, want)
				}
			}
		})
	}
}

func TestRemoteAlphaESBinaryDeploymentDeployESRulesStageStatValidationChecksOwnershipModeAndRoot(t *testing.T) {
	t.Parallel()
	const stagingRoot = "/var/tmp/execution-substrate-remote-alpha/helper-staging/rules-stat"
	paths := []string{
		stagingRoot,
		stagingRoot + "/scripts",
		stagingRoot + "/scripts/internal",
		stagingRoot + "/payload",
		stagingRoot + "/scripts/remote_alpha_deploy_es_binaries.sh",
		stagingRoot + "/scripts/internal/remote_alpha_deploy_es_binaries.sh",
		stagingRoot + "/payload/es",
		stagingRoot + "/payload/es-runtime-support",
		stagingRoot + "/payload/esconfigcheck",
		stagingRoot + "/payload/agsconfigcheck",
		stagingRoot + "/payload/egsconfigcheck",
		stagingRoot + "/payload/build-provenance.json",
	}
	lines := func(owner string, mode string, extraPath string, sep string) []string {
		items := append([]string{}, paths...)
		if extraPath != "" {
			items = append(items, extraPath)
		}
		out := make([]string, 0, len(items))
		for _, path := range items {
			cleanMode := mode
			if path == stagingRoot || path == stagingRoot+"/scripts" || path == stagingRoot+"/scripts/internal" || path == stagingRoot+"/payload" {
				cleanMode = "0755"
			}
			if strings.HasSuffix(path, ".json") || strings.HasSuffix(path, "/internal/remote_alpha_deploy_es_binaries.sh") {
				cleanMode = "0644"
			}
			out = append(out, strings.Join([]string{owner, "root", cleanMode, path}, sep))
		}
		return out
	}
	for _, tc := range []struct {
		name       string
		lines      []string
		accepted   bool
		wantErrors []string
		wantRoot   bool
		check      func(t *testing.T, meta map[string]any)
	}{
		{
			name:     "valid tree",
			lines:    lines("root", "0755", "", "\t"),
			accepted: true,
			wantRoot: true,
			check: func(t *testing.T, meta map[string]any) {
				t.Helper()
				items := meta["items"].([]any)
				first := items[0].(map[string]any)
				if first["mode"] != "0755" || first["owner"] != "root" {
					t.Fatalf("valid first item is %v", first)
				}
			},
		},
		{
			name:     "escaped tab separators",
			lines:    lines("root", "0755", "", `\t`),
			accepted: true,
			wantRoot: true,
		},
		{
			name:     "blank lines skipped",
			lines:    append([]string{""}, append(lines("root", "0755", "", "\t"), "")...),
			accepted: true,
			wantRoot: true,
		},
		{
			name:       "another owner",
			lines:      lines("es", "0755", "", "\t"),
			wantErrors: []string{"path is not root-owned"},
			wantRoot:   false,
		},
		{
			name:       "group write alone",
			lines:      []string{"root\troot\t0775\t" + stagingRoot, "root\troot\t0755\t" + stagingRoot + "/file"},
			wantErrors: []string{"path is group-writable or world-writable"},
			wantRoot:   false,
		},
		{
			name:       "other write alone",
			lines:      []string{"root\troot\t0757\t" + stagingRoot, "root\troot\t0755\t" + stagingRoot + "/file"},
			wantErrors: []string{"path is group-writable or world-writable"},
			wantRoot:   false,
		},
		{
			name: "path outside staging root",
			lines: []string{
				"root\troot\t0755\t" + stagingRoot,
				"root\troot\t0755\t/tmp/elsewhere",
			},
			wantErrors: []string{"path is outside the staged helper root"},
			wantRoot:   false,
		},
		{
			name:       "sibling prefix path",
			lines:      append(lines("root", "0755", "", "\t")[0:11], "root\troot\t0755\t"+stagingRoot+"-other/file"),
			wantErrors: []string{"path is outside the staged helper root"},
			wantRoot:   false,
		},
		{
			name:       "eleven paths",
			lines:      lines("root", "0755", "", "\t")[0:11],
			wantErrors: []string{"expected 12 staged helper paths, found 11"},
			wantRoot:   false,
		},
		{
			name:       "thirteen paths",
			lines:      lines("root", "0755", stagingRoot+"/payload/extra", "\t"),
			wantErrors: []string{"expected 12 staged helper paths, found 13"},
			wantRoot:   false,
		},
		{
			name:       "malformed line",
			lines:      []string{"onlytwo", "root\troot\t0755\t" + stagingRoot},
			wantErrors: []string{"unexpected staged helper stat line: onlytwo"},
			wantRoot:   false,
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmp := t.TempDir()
			statPath := filepath.Join(tmp, "stage-stat.txt")
			outputPath := filepath.Join(tmp, "stage-stat.json")
			data := strings.Join(tc.lines, "\n") + "\n"
			if err := os.WriteFile(statPath, []byte(data), 0o644); err != nil {
				t.Fatal(err)
			}
			body := fmt.Sprintf(`
REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGE_REMOTE_STAGING_ROOT=%q
if remote_alpha_deploy_es_binaries_stage_validate_stage_stat %q %q; then
  printf 'accepted\n'
else
  printf 'refused\n'
fi
`, stagingRoot, statPath, outputPath)
			output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(t.TempDir()), body)
			if err != nil {
				t.Fatalf("validate stage stat failed to run: %v\n%s", err, output)
			}
			wantOutput := "refused\n"
			if tc.accepted {
				wantOutput = "accepted\n"
			}
			if string(output) != wantOutput {
				t.Fatalf("validate stage stat printed %q, want %q", output, wantOutput)
			}
			meta := DeployESRulesReadJSONMap(t, outputPath)
			if meta["root_owned_before_execution"] != tc.wantRoot {
				t.Fatalf("root_owned_before_execution is %v, want %v: %v", meta["root_owned_before_execution"], tc.wantRoot, meta)
			}
			errors, _ := meta["validation_errors"].([]any)
			joined := fmt.Sprint(errors)
			for _, want := range tc.wantErrors {
				if !strings.Contains(joined, want) {
					t.Fatalf("validation errors %q do not contain %q", joined, want)
				}
			}
			if tc.accepted && len(errors) != 0 {
				t.Fatalf("accepted stat has validation errors: %v", errors)
			}
			if tc.check != nil {
				tc.check(t, meta)
			}
		})
	}
}

func TestRemoteAlphaESBinaryDeploymentDeployESRulesStagePrepareRemoteRootsFreshAndPrivate(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	h := setupFakeRemoteESBinaryDeploymentStageHarness(t, filepath.Join(tmpDir, "unused-check.json"), filepath.Join(tmpDir, "unused-summary.json"))
	DeployESRulesUseFastRemoteInstallAndStat(t, h)
	const uploadRoot = "/tmp/execution-substrate-es-binary-deployment-upload-rules-roots"
	const artifactRoot = "/tmp/execution-substrate-es-binary-deployment-artifacts-rules-roots"
	for _, root := range []string{uploadRoot, artifactRoot} {
		path := fakeRemotePath(h.remoteRoot, root)
		if err := os.MkdirAll(path, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, "planted"), []byte("planted\n"), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	body := fmt.Sprintf(`
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_BIN=ssh
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET=ds@m75q-test
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE=noninteractive
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_UPLOAD_ROOT=%s
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_ARTIFACT_ROOT=%s
remote_alpha_deploy_es_binaries_stage_remote_prepare_upload_root
remote_alpha_deploy_es_binaries_stage_remote_prepare_artifact_root
`, uploadRoot, artifactRoot)
	output, err := runSourcedESBinaryDeploymentHelper(t, h.env(), body)
	if err != nil {
		t.Fatalf("preparing remote roots failed: %v\n%s", err, output)
	}
	for _, root := range []string{uploadRoot, artifactRoot} {
		path := fakeRemotePath(h.remoteRoot, root)
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o700 || !info.IsDir() {
			t.Fatalf("remote root %s is %v, want a 0700 folder", root, info.Mode())
		}
		if got := readIfExists(filepath.Join(path, "planted")); got != "<missing>" {
			t.Fatalf("remote root %s kept a planted file: %q", root, got)
		}
	}
	uploadHost := fakeRemotePath(h.remoteRoot, uploadRoot)
	for _, sub := range []string{"scripts", "scripts/internal", "payload"} {
		info, err := os.Lstat(filepath.Join(uploadHost, sub))
		if err != nil || !info.IsDir() {
			t.Fatalf("upload root lacks folder %s: %v %v", sub, info, err)
		}
	}
	if entries, err := os.ReadDir(fakeRemotePath(h.remoteRoot, artifactRoot)); err != nil || len(entries) != 0 {
		t.Fatalf("artifact root is not fresh: %v %v", entries, err)
	}
}

func TestRemoteAlphaESBinaryDeploymentDeployESRulesStageTtyTransportUsesTtyAndQuotedCommand(t *testing.T) {
	t.Parallel()
	fakeBin := t.TempDir()
	argsLog := filepath.Join(t.TempDir(), "ssh-args.log")
	writeExecutable(t, fakeBin, "ssh", fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$@" > %q
if [ "$1" = "-tt" ]; then
  /bin/sh -c "$3"
fi
exit 0
`, argsLog))
	body := `
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_BIN=ssh
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET=ds@m75q-test
remote_alpha_deploy_es_binaries_stage_run_remote_batch_with_tty 'echo "$1"' 'a b'
`
	output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(fakeBin), body)
	if err != nil {
		t.Fatalf("tty batch failed: %v\n%s", err, output)
	}
	if string(output) != "a b\n" {
		t.Fatalf("tty batch ran the command as %q, want %q", output, "a b\n")
	}
	lines := strings.Split(strings.TrimSuffix(readIfExists(argsLog), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("ssh received %d arguments, want 3: %q", len(lines), lines)
	}
	if lines[0] != "-tt" || lines[1] != "ds@m75q-test" {
		t.Fatalf("ssh tty arguments are %q", lines[:2])
	}
	if !strings.HasPrefix(lines[2], "/bin/bash -c ") || !strings.Contains(lines[2], "remote-alpha-stage") {
		t.Fatalf("ssh tty command is %q", lines[2])
	}
}

func TestRemoteAlphaESBinaryDeploymentDeployESRulesStageInteractiveApplySequenceKeepsRemoteFailure(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	fakeBin := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatal(err)
	}
	calls := filepath.Join(tmp, "ssh-args.log")
	writeExecutable(t, fakeBin, "ssh", fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$*\" >> %q\nexit 1\n", calls))
	body := fmt.Sprintf(`
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_BIN=ssh
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET=ds@m75q-test
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_LOCAL_UPLOAD_DIR=%q
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_UPLOAD_ROOT=/tmp/es-rules-int-upload
REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGE_REMOTE_STAGING_ROOT=/var/tmp/es-rules-int
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_STAGED_WRAPPER_PATH=/var/tmp/es-rules-int/scripts/remote_alpha_deploy_es_binaries.sh
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_SUMMARY_PATH=/tmp/es-rules-int-summary.json
if remote_alpha_deploy_es_binaries_stage_run_interactive_apply_sequence; then
  printf 'accepted\n'
else
  status=$?
  printf 'refused:%%s\n' "${status}"
fi
`, executionSubstrateRepoRoot)
	output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(fakeBin), body)
	if err != nil {
		t.Fatalf("interactive apply sequence check failed: %v\n%s", err, output)
	}
	if string(output) != "refused:1\n" {
		t.Fatalf("interactive apply sequence returned %q, want refused:1", output)
	}
	if !strings.Contains(readIfExists(calls), "-tt ds@m75q-test") {
		t.Fatalf("interactive apply sequence did not use a tty: %q", readIfExists(calls))
	}
}

func TestRemoteAlphaESBinaryDeploymentDeployESRulesStageNoninteractiveSudoPreflightUsesDashN(t *testing.T) {
	t.Parallel()
	fakeBin := t.TempDir()
	sudoLog := filepath.Join(t.TempDir(), "sudo.log")
	writeExecutable(t, fakeBin, "sudo", fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$*\" >> %q\nexit 1\n", sudoLog))
	writeExecutable(t, fakeBin, "ssh", `#!/bin/sh
shift
eval "set -- $*"
exec "$@"
`)
	body := `
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_BIN=ssh
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET=ds@m75q-test
if remote_alpha_deploy_es_binaries_stage_noninteractive_sudo_preflight; then
  printf 'accepted\n'
else
  status=$?
  printf 'refused:%s\n' "${status}"
fi
`
	output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(fakeBin), body)
	if err != nil {
		t.Fatalf("preflight check failed: %v\n%s", err, output)
	}
	if string(output) != "refused:1\n" {
		t.Fatalf("noninteractive sudo preflight returned %q, want refused:1", output)
	}
	if got := readIfExists(sudoLog); got != "-n true\n" {
		t.Fatalf("noninteractive sudo preflight ran sudo as %q, want -n true", got)
	}
}
func TestRemoteAlphaESBinaryDeploymentDeployESRulesStageInteractiveApplySudoAndExitStatus(t *testing.T) {
	t.Parallel()
	shellBefore := `remote_alpha_deploy_es_binaries_stage_run_remote_batch_with_tty() {
  local script=$1
  shift
  remote_alpha_deploy_es_binaries_stage_run_remote_batch "${script}" "$@"
}
`
	tmpDir := t.TempDir()
	checkPath := filepath.Join(tmpDir, "check.json")
	summaryPath := filepath.Join(tmpDir, "summary-template.json")
	writeESBinaryDeploymentStageCheckOnlyReport(t, checkPath, goodESBinaryDeploymentStageCheckOnlyReport())
	writeESBinaryDeploymentStageApplySummary(t, summaryPath)
	h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkPath, summaryPath)
	DeployESRulesUseFastRemoteInstallAndStat(t, h)
	DeployESRulesUseDistinctStatGroup(t, h)
	outputDir := filepath.Join(tmpDir, "output")
	const runID = "rules-interactive-apply"
	shell := DeployESRulesStageShell(runID, outputDir, "--apply --interactive-sudo", shellBefore)
	output, err := runSourcedESBinaryDeploymentHelper(t, h.env(), shell)
	if err != nil {
		t.Fatalf("interactive apply failed: %v\n%s", err, output)
	}
	record := DeployESRulesReadJSONMap(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
	if record["checker_ran"] != true || record["apply_ran"] != true || record["staging_occurred"] != true ||
		record["apply_exit_code"] != float64(0) || record["checker_exit_code"] != float64(0) ||
		record["sudo_mode"] != "interactive" || record["wrapper_tooling_error"] != false ||
		record["failure_classification"] != nil || record["transient_staging_removed"] != true {
		t.Fatalf("interactive apply record is %v", record)
	}
	if got, want := readIfExists(filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageApplySummaryArtifactName)), readIfExists(summaryPath); got != want {
		t.Fatalf("interactive apply summary is %q, want %q", got, want)
	}
	sudoLog := readIfExists(h.sudoLogPath)
	if !strings.Contains(sudoLog, "-v\n") {
		t.Fatalf("interactive apply did not refresh sudo credentials: %q", sudoLog)
	}
	for _, line := range strings.Split(strings.TrimSuffix(sudoLog, "\n"), "\n") {
		if strings.HasPrefix(line, "-n ") {
			t.Fatalf("interactive apply ran a noninteractive sudo command: %q", line)
		}
	}
	wantModes := map[string]string{
		"":                 "0755",
		"scripts":          "0755",
		"scripts/internal": "0755",
		"payload":          "0755",
		"scripts/remote_alpha_deploy_es_binaries.sh":          "0755",
		"scripts/internal/remote_alpha_deploy_es_binaries.sh": "0644",
		"payload/es":                    "0755",
		"payload/es-runtime-support":    "0755",
		"payload/esconfigcheck":         "0755",
		"payload/agsconfigcheck":        "0755",
		"payload/egsconfigcheck":        "0755",
		"payload/build-provenance.json": "0644",
	}
	_, _, stagingRoot := DeployESRulesStageRoots(runID)
	installLines := strings.Split(strings.TrimSpace(readIfExists(h.installLogPath)), "\n")
	if len(installLines) != 24 {
		t.Fatalf("interactive apply and check installed %d entries, want 24: %q", len(installLines), installLines)
	}
	for _, line := range installLines {
		parts := strings.Split(line, "\t")
		var dest, meta, mode string
		switch {
		case strings.HasPrefix(line, "dir\t") && len(parts) == 4:
			dest, meta, mode = parts[1], parts[2], parts[3]
		case strings.HasPrefix(line, "file\t") && len(parts) == 5:
			dest, meta, mode = parts[2], parts[3], parts[4]
		default:
			t.Fatalf("unexpected install log line %q", line)
		}
		if !strings.HasPrefix(dest, stagingRoot) {
			t.Fatalf("installed path %q is outside %q", dest, stagingRoot)
		}
		relative := strings.TrimPrefix(strings.TrimPrefix(dest, stagingRoot), "/")
		if wantModes[relative] != mode || meta != "root:root" {
			t.Fatalf("interactive install made %s %s mode %s, want root:root mode %s", dest, meta, mode, wantModes[relative])
		}
	}
	remoteStaging := nestedMap(t, record, "remote_staging")
	items, _ := remoteStaging["items"].([]any)
	if len(items) != 12 || remoteStaging["root_owned_before_execution"] != true {
		t.Fatalf("interactive remote_staging record is %v", remoteStaging)
	}
	for _, raw := range items {
		item := raw.(map[string]any)
		path := fmt.Sprint(item["path"])
		relative := strings.TrimPrefix(strings.TrimPrefix(path, stagingRoot), "/")
		if item["owner"] != "root" || item["group"] != "staff" || item["root_owned"] != true ||
			item["not_group_or_other_writable"] != true || item["inside_staging_root"] != true ||
			fmt.Sprint(item["mode"]) != wantModes[relative] {
			t.Fatalf("interactive staged item is not safe: %v", item)
		}
	}
	uploadRoot, artifactRoot, stagingRootRemote := DeployESRulesStageRoots(runID)
	for _, root := range []string{uploadRoot, artifactRoot, stagingRootRemote} {
		if _, statErr := os.Stat(fakeRemotePath(h.remoteRoot, root)); !os.IsNotExist(statErr) {
			t.Fatalf("interactive apply left %s on the host: %v", root, statErr)
		}
	}
}
func TestRemoteAlphaESBinaryDeploymentDeployESRulesStageValidateLocalUploadTreeRequiresRegularFiles(t *testing.T) {
	t.Parallel()
	required := []string{
		"scripts/remote_alpha_deploy_es_binaries.sh",
		"scripts/internal/remote_alpha_deploy_es_binaries.sh",
		"payload/es",
		"payload/es-runtime-support",
		"payload/esconfigcheck",
		"payload/agsconfigcheck",
		"payload/egsconfigcheck",
		"payload/build-provenance.json",
	}
	for _, tc := range []struct {
		name     string
		prepare  func(t *testing.T, upload string)
		accepted bool
	}{
		{
			name:     "complete regular files",
			accepted: true,
		},
		{
			name: "a required path is a folder",
			prepare: func(t *testing.T, upload string) {
				if err := os.Remove(filepath.Join(upload, "payload", "es")); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(filepath.Join(upload, "payload", "es"), 0o755); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			upload := t.TempDir()
			for _, relative := range required {
				path := filepath.Join(upload, filepath.FromSlash(relative))
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(relative+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if tc.prepare != nil {
				tc.prepare(t, upload)
			}
			body := fmt.Sprintf(`
if remote_alpha_deploy_es_binaries_stage_validate_local_upload_tree %q; then
  printf 'accepted\n'
else
  printf 'refused\n'
fi
`, upload)
			output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(t.TempDir()), body)
			if err != nil {
				t.Fatalf("validate local upload tree failed to run: %v\n%s", err, output)
			}
			wantSuffix := "refused\n"
			if tc.accepted {
				if string(output) != "accepted\n" {
					t.Fatalf("validate local upload tree printed %q, want accepted", output)
				}
				return
			}
			if !strings.HasSuffix(string(output), wantSuffix) {
				t.Fatalf("validate local upload tree printed %q, want a refusal", output)
			}
		})
	}
}

func TestRemoteAlphaESBinaryDeploymentDeployESRulesStageVisibleCleanupFailureIsWrapperError(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	h := setupFakeRemoteESBinaryDeploymentStageHarness(t, filepath.Join(tmpDir, "unused-check.json"), filepath.Join(tmpDir, "unused-summary.json"))
	DeployESRulesUseFastRemoteInstallAndStat(t, h)
	body := `
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_BIN=ssh
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET=ds@m75q-test
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_UPLOAD_ROOT=/tmp/execution-substrate-es-binary-deployment-upload-rules-cleanup
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_ARTIFACT_ROOT=/tmp/execution-substrate-es-binary-deployment-artifacts-rules-cleanup
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE=interactive
REMOTE_ALPHA_DEPLOY_ES_BINARIES_KEEP_REMOTE_ARTIFACT_ROOT=false
if remote_alpha_deploy_es_binaries_stage_visible_cleanup_if_needed; then
  printf 'ok\n'
else
  printf 'failed\n'
fi
printf 'wrapper=%s classification=%s cleanup=%s staging=%s\n' "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_WRAPPER_TOOLING_ERROR}" \
  "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_FAILURE_CLASSIFICATION}" \
  "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_REMOTE_CLEANUP_COMPLETED}" \
  "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_TRANSIENT_STAGING_REMOVED}"
printf 'blocker=%s\n' "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_BLOCKER_DETAIL}"
`
	output, err := runSourcedESBinaryDeploymentHelper(t, h.env("FAKE_SSH_FAIL_ON_SCRIPT=artifact_root=$2"), body)
	if err != nil {
		t.Fatalf("visible cleanup failure could not be observed: %v\n%s", err, output)
	}
	text := string(output)
	if !strings.Contains(text, "failed\n") {
		t.Fatalf("visible cleanup failure returned success: %q", output)
	}
	if !strings.Contains(text, "wrapper=true classification=wrapper_tooling_error cleanup=false staging=false\n") {
		t.Fatalf("visible cleanup failure was not recorded: %q", output)
	}
	if !strings.Contains(text, "blocker=could not remove remote transient upload or artifact roots after interactive staged ES binary deployment execution\n") {
		t.Fatalf("visible cleanup failure blocker is %q", output)
	}
}
