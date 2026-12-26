package scripts_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type esBinaryDeploymentFixture struct {
	RepoRoot         string
	PayloadDir       string
	LiveESBinaryPath string
	LiveRuntimePath  string
	ConfigPath       string
	HealthEnvPath    string
	ServiceUnitPath  string
	MutationLogPath  string
	FakeBin          string
	// ProcRoot stands in for /proc. ProcExePath is the exe link of the fake
	// es.service's main process there; it leads to LiveESBinaryPath, as for
	// an ES that runs whatever that file holds.
	ProcRoot    string
	ProcExePath string
	// ConfigCheckLog holds one line per run of a payload config check:
	// its name and the config it judged.
	ConfigCheckLog string
	// CheckerParent is where the deployment writes each config check's
	// program before it starts it. It lies outside tmpDir and is 0755, so a
	// test may make tmpDir a 0750 folder of another group.
	CheckerParent string
}

// esBinaryDeploymentConfigChecks are the payload's config checks and the
// configs they judge, next to es.json.
var esBinaryDeploymentConfigChecks = []struct{ checker, config string }{
	{"esconfigcheck", "es.json"},
	{"agsconfigcheck", "ags.json"},
	{"egsconfigcheck", "egs.json"},
}

func runSourcedESBinaryDeploymentHelper(t *testing.T, env []string, shellBody string) ([]byte, error) {
	t.Helper()
	helperPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_deploy_es_binaries.sh")
	script := fmt.Sprintf("set -euo pipefail\nsource %q\n%s\n", helperPath, shellBody)
	cmd := exec.Command("/bin/bash", "-c", script)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = env
	return cmd.CombinedOutput()
}

func runSourcedESBinaryDeploymentHelperStreams(t *testing.T, env []string, shellBody string) ([]byte, []byte, error) {
	t.Helper()
	helperPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_deploy_es_binaries.sh")
	script := fmt.Sprintf("set -euo pipefail\nsource %q\n%s\n", helperPath, shellBody)
	cmd := exec.Command("/bin/bash", "-c", script)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

// esBinaryStageFakeScripts is shell for a stand-in of
// remote_alpha_deploy_es_binaries_stage_make_local_payload_tree, after its
// `local payload_dir=$1`. The real build writes the deployment's two scripts
// and remote_alpha_output_dir.sh next to the payload folder from its own
// clone of the commit, and only when the upload tree asks with --scripts
// (RT95-2 of the red-team of PR 95, C95-1 of its rechecks); the stand-in
// copies this checkout's, also only on --scripts, so a stage that drops the
// flag stops at its missing scripts. It holds no percent sign, so it may
// join a format string.
const esBinaryStageFakeScripts = `  if [ "${2:-}" = "--scripts" ]; then
    mkdir -p "$(dirname "$payload_dir")/scripts/internal"
    cp "${REPO_ROOT}/scripts/remote_alpha_deploy_es_binaries.sh" "$(dirname "$payload_dir")/scripts/remote_alpha_deploy_es_binaries.sh"
    cp "${REPO_ROOT}/scripts/internal/remote_alpha_deploy_es_binaries.sh" "$(dirname "$payload_dir")/scripts/internal/remote_alpha_deploy_es_binaries.sh"
    cp "${REPO_ROOT}/scripts/internal/remote_alpha_output_dir.sh" "$(dirname "$payload_dir")/scripts/internal/remote_alpha_output_dir.sh"
  fi
`

func esBinaryDeploymentExpectedSliceShell(f esBinaryDeploymentFixture) string {
	return fmt.Sprintf(`
export REPO_ROOT=%q
export ES_DEPLOY_TEST_CHECKER_PARENT=%q
remote_alpha_deploy_es_binaries_expected_binary_path=%q
remote_alpha_deploy_es_binaries_expected_runtime_support_path=%q
remote_alpha_deploy_es_binaries_expected_config_path=%q
remote_alpha_deploy_es_binaries_expected_healthcheck_env_path=%q
remote_alpha_deploy_es_binaries_expected_service_unit_path=%q
remote_alpha_deploy_es_binaries_proc_root=%q
`, f.RepoRoot, f.CheckerParent, f.LiveESBinaryPath, f.LiveRuntimePath, f.ConfigPath, f.HealthEnvPath, f.ServiceUnitPath, f.ProcRoot)
}

func setupESBinaryDeploymentFixture(t *testing.T, tmpDir string) esBinaryDeploymentFixture {
	t.Helper()

	repoRoot := filepath.Join(tmpDir, "repo")
	payloadDir := filepath.Join(repoRoot, "payload")
	liveES := filepath.Join(tmpDir, "live", "bin", "es")
	liveRuntime := filepath.Join(tmpDir, "live", "bin", "es-runtime-support")
	configPath := filepath.Join(tmpDir, "config", "es.json")
	healthEnvPath := filepath.Join(tmpDir, "config", "healthcheck.env")
	serviceUnitPath := filepath.Join(tmpDir, "systemd", "es.service")
	mutationLogPath := filepath.Join(tmpDir, "mutations.log")
	procRoot := filepath.Join(tmpDir, "proc")
	procExePath := filepath.Join(procRoot, "4242", "exe")

	for _, dir := range []string{
		payloadDir,
		filepath.Dir(liveES),
		filepath.Dir(configPath),
		filepath.Dir(serviceUnitPath),
		filepath.Dir(procExePath),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	if err := os.WriteFile(filepath.Join(payloadDir, "es"), []byte("new es payload\n"), 0o755); err != nil {
		t.Fatalf("write payload es: %v", err)
	}
	if err := os.WriteFile(filepath.Join(payloadDir, "es-runtime-support"), []byte("new runtime payload\n"), 0o755); err != nil {
		t.Fatalf("write payload runtime support: %v", err)
	}
	// The fake config checks log each run, and refuse a config next to which
	// a test put <config>.refuse, as the real ones refuse a config their
	// service would not start with.
	configCheckLog := filepath.Join(tmpDir, "config-checks.log")
	for _, c := range esBinaryDeploymentConfigChecks {
		service := strings.TrimSuffix(c.config, ".json")
		script := fmt.Sprintf(`#!/bin/sh
printf '%%s %%s\n' %q "$1" >> %q
if [ -e "$1.refuse" ]; then
  echo "%s config refused: decode config: the test refuses it" >&2
  exit 1
fi
echo "%s config accepted"
`, c.checker, configCheckLog, service, service)
		if err := os.WriteFile(filepath.Join(payloadDir, c.checker), []byte(script), 0o755); err != nil {
			t.Fatalf("write payload %s: %v", c.checker, err)
		}
	}
	buildProvenance := map[string]any{
		"source_kind":      "staged_payload",
		"git_commit":       "002b4d8c2f2484bb5d2b2dcc12134c8a145bc7bd",
		"dirty_worktree":   true,
		"git_status_short": []string{" M scripts/internal/remote_alpha_deploy_es_binaries.sh"},
	}
	buildProvenanceBytes, err := json.MarshalIndent(buildProvenance, "", "  ")
	if err != nil {
		t.Fatalf("marshal build provenance: %v", err)
	}
	if err := os.WriteFile(filepath.Join(payloadDir, "build-provenance.json"), append(buildProvenanceBytes, '\n'), 0o644); err != nil {
		t.Fatalf("write build provenance: %v", err)
	}
	checkerParent, err := os.MkdirTemp("/tmp", "es-binary-deployment-checkers-")
	if err != nil {
		t.Fatalf("mkdir checker parent: %v", err)
	}
	if err := os.Chmod(checkerParent, 0o755); err != nil {
		t.Fatalf("chmod checker parent: %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(checkerParent); err != nil {
			t.Errorf("remove the checker parent %s: %v", checkerParent, err)
		}
	})

	if err := os.WriteFile(liveES, []byte("old es live binary\n"), 0o755); err != nil {
		t.Fatalf("write live es: %v", err)
	}
	if err := os.Symlink(liveES, procExePath); err != nil {
		t.Fatalf("link the main process's exe: %v", err)
	}
	if err := os.WriteFile(liveRuntime, []byte("old runtime live binary\n"), 0o755); err != nil {
		t.Fatalf("write live runtime support: %v", err)
	}

	configPayload := map[string]any{
		"http": map[string]any{
			"bind_address": "127.0.0.1",
			"port":         8445,
		},
	}
	configBytes, err := json.MarshalIndent(configPayload, "", "  ")
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if err := os.WriteFile(configPath, append(configBytes, '\n'), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	healthEnv := "CA_CERT=/tmp/ca.pem\nOPERATOR_CERT=/tmp/op.pem\nOPERATOR_KEY=/tmp/op.key\n"
	if err := os.WriteFile(healthEnvPath, []byte(healthEnv), 0o600); err != nil {
		t.Fatalf("write health env: %v", err)
	}
	if err := os.WriteFile(serviceUnitPath, []byte("[Service]\nExecStart=/placeholder\n"), 0o644); err != nil {
		t.Fatalf("write service unit: %v", err)
	}

	fixture := esBinaryDeploymentFixture{
		RepoRoot:         repoRoot,
		PayloadDir:       payloadDir,
		LiveESBinaryPath: liveES,
		LiveRuntimePath:  liveRuntime,
		ConfigPath:       configPath,
		HealthEnvPath:    healthEnvPath,
		ServiceUnitPath:  serviceUnitPath,
		MutationLogPath:  mutationLogPath,
		FakeBin:          filepath.Join(tmpDir, "bin"),
		ProcRoot:         procRoot,
		ProcExePath:      procExePath,
		ConfigCheckLog:   configCheckLog,
		CheckerParent:    checkerParent,
	}
	rewriteESBinaryDeploymentProvenance(t, fixture)
	return fixture
}

// rewriteESBinaryDeploymentProvenance records the SHA-256 of every payload
// file in build-provenance.json, as the build does after it writes them.
func rewriteESBinaryDeploymentProvenance(t *testing.T, fixture esBinaryDeploymentFixture) {
	t.Helper()
	path := filepath.Join(fixture.PayloadDir, "build-provenance.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var prov map[string]any
	if err := json.Unmarshal(data, &prov); err != nil {
		t.Fatal(err)
	}
	sums := map[string]string{}
	for _, name := range []string{"es", "es-runtime-support", "esconfigcheck", "agsconfigcheck", "egsconfigcheck"} {
		blob, err := os.ReadFile(filepath.Join(fixture.PayloadDir, name))
		if err != nil {
			t.Fatal(err)
		}
		sums[name] = sha256Hex(blob)
	}
	prov["sha256"] = sums
	out, err := json.MarshalIndent(prov, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// requireConfigChecksRan fails unless each payload config check ran exactly
// once, on the config next to es.json that it judges.
func requireConfigChecksRan(t *testing.T, f esBinaryDeploymentFixture) {
	t.Helper()
	var want []string
	for _, c := range esBinaryDeploymentConfigChecks {
		want = append(want, c.checker+" "+filepath.Join(filepath.Dir(f.ConfigPath), c.config))
	}
	if got := strings.TrimSpace(readIfExists(f.ConfigCheckLog)); got != strings.Join(want, "\n") {
		t.Fatalf("config checks ran as\n%s\nwant\n%s", got, strings.Join(want, "\n"))
	}
}

func setupFakeESBinaryDeploymentCommands(t *testing.T, dir string, fixture esBinaryDeploymentFixture) {
	t.Helper()

	writeExecutable(t, dir, "id", `#!/bin/sh
if [ "$1" = "-u" ] && [ $# -eq 1 ]; then
  echo 0
  exit 0
fi
exec /usr/bin/id "$@"
`)

	// REMOTE_ALPHA_TEST_CALL_LOG, when set, gets one line per systemctl
	// restart or show and per curl, in order; REMOTE_ALPHA_TEST_ON_RESTART
	// is shell the restart runs, a change of the host as ES comes back.
	// REMOTE_ALPHA_TEST_SYSTEMCTL_SUB_STATE_AFTER_PROBES is the SubState of
	// each show after the first probe in that log. As systemctl does, show
	// prints only the properties it is asked for.
	writeExecutable(t, dir, "systemctl", fmt.Sprintf(`#!/bin/sh
if [ -n "${REMOTE_ALPHA_TEST_CALL_LOG:-}" ]; then
  printf 'systemctl %%s\n' "$1" >> "${REMOTE_ALPHA_TEST_CALL_LOG}"
fi
case "$1" in
  restart)
    if [ -n "${REMOTE_ALPHA_TEST_MUTATION_LOG_PATH:-}" ]; then
      printf '%%s\n' "systemctl restart" >> "${REMOTE_ALPHA_TEST_MUTATION_LOG_PATH}"
    fi
    if [ -n "${REMOTE_ALPHA_TEST_ON_RESTART:-}" ]; then
      /bin/sh -c "${REMOTE_ALPHA_TEST_ON_RESTART}" || exit 1
    fi
    exit 0
    ;;
  show)
    user="${REMOTE_ALPHA_TEST_SYSTEMCTL_USER:-es}"
    group="${REMOTE_ALPHA_TEST_SYSTEMCTL_GROUP:-es}"
    sub_state="${REMOTE_ALPHA_TEST_SYSTEMCTL_SUB_STATE:-running}"
    if [ -n "${REMOTE_ALPHA_TEST_SYSTEMCTL_SUB_STATE_AFTER_PROBES:-}" ] && grep -q '^curl ' "${REMOTE_ALPHA_TEST_CALL_LOG}"; then
      sub_state="${REMOTE_ALPHA_TEST_SYSTEMCTL_SUB_STATE_AFTER_PROBES}"
    fi
    asked=""
    for arg in "$@"; do
      case "$arg" in
        --property=*) asked=",${arg#--property=}," ;;
      esac
    done
    {
      if [ -n "${REMOTE_ALPHA_TEST_SYSTEMCTL_EXEC_START:-}" ]; then
        printf '%%s\n' "${REMOTE_ALPHA_TEST_SYSTEMCTL_EXEC_START}"
      else
        echo "ExecStart={ path=%s ; argv[]=%s -config %s ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
      fi
      cat <<EOF
User=$user
Group=$group
ActiveState=%s
SubState=$sub_state
MainPID=${REMOTE_ALPHA_TEST_SYSTEMCTL_MAIN_PID:-4242}
FragmentPath=%s
DropInPaths=
EOF
    } | while IFS= read -r line; do
      case "$asked" in
        *",${line%%%%=*},"*) printf '%%s\n' "$line" ;;
      esac
    done
    exit 0
    ;;
esac
exit 1
`, fixture.LiveESBinaryPath, fixture.LiveESBinaryPath, fixture.ConfigPath, "${REMOTE_ALPHA_TEST_SYSTEMCTL_ACTIVE_STATE:-active}", fixture.ServiceUnitPath))

	// The fake curl answers /health as a ready ES does, unless
	// REMOTE_ALPHA_TEST_HEALTH_FAILURES names how many of the first tries
	// fail, and REMOTE_ALPHA_TEST_HEALTH_FAILURE how: refused (nothing
	// listens, curl's exit status 7), not_ready (200 with ready false, as ES
	// answers before it is ready), http_503 (a ready answer with status
	// 503), http_204 (a ready answer with status 204), not_json,
	// json_array (an empty JSON array), ready_not_healthy (ready true with
	// status unhealthy), ready_not_boolean (ready "true"), ready_one (ready
	// 1) or status_upper_case (status "HEALTHY"). It counts the tries in the
	// call log. With -w it prints the HTTP status after the answer, as curl does.
	// REMOTE_ALPHA_TEST_CURL_ARGS_LOG, when set, gets each call's arguments,
	// each ended by a unit separator (\037), the call by a record separator
	// (\036). REMOTE_ALPHA_TEST_CONTRACT_FAILURE=true fails the contract probe.
	writeExecutable(t, dir, "curl", `#!/bin/sh
url=""
write_out=""
previous=""
for arg in "$@"; do
  if [ "$previous" = "-w" ]; then
    write_out="$arg"
  fi
  case "$arg" in
    http://*|https://*)
      url="$arg"
      ;;
  esac
  previous="$arg"
done
if [ -n "${REMOTE_ALPHA_TEST_CALL_LOG:-}" ]; then
  printf 'curl %s\n' "$url" >> "${REMOTE_ALPHA_TEST_CALL_LOG}"
fi
if [ -n "${REMOTE_ALPHA_TEST_CURL_ARGS_LOG:-}" ]; then
  for arg in "$@"; do
    printf '%s\037' "$arg"
  done >> "${REMOTE_ALPHA_TEST_CURL_ARGS_LOG}"
  printf '\036' >> "${REMOTE_ALPHA_TEST_CURL_ARGS_LOG}"
fi
code=200
case "$url" in
  https://127.0.0.1:8445/health)
    body='{"status":"healthy","ready":true}'
    failures="${REMOTE_ALPHA_TEST_HEALTH_FAILURES:-0}"
    if [ "$failures" -gt 0 ] && [ "$(grep -c ' https://127.0.0.1:8445/health$' "${REMOTE_ALPHA_TEST_CALL_LOG}")" -le "$failures" ]; then
      case "${REMOTE_ALPHA_TEST_HEALTH_FAILURE:-}" in
        refused)
          echo "curl: (7) Failed to connect to 127.0.0.1 port 8445 after 0 ms: Couldn't connect to server" >&2
          exit 7
          ;;
        not_ready)
          body='{"status":"unhealthy","ready":false}'
          ;;
        http_503)
          code=503
          ;;
        http_204)
          code=204
          ;;
        not_json)
          body='starting'
          ;;
        json_array)
          body='[]'
          ;;
        ready_not_healthy)
          body='{"status":"unhealthy","ready":true}'
          ;;
        ready_not_boolean)
          body='{"status":"healthy","ready":"true"}'
          ;;
        ready_one)
          body='{"status":"healthy","ready":1}'
          ;;
        status_upper_case)
          body='{"status":"HEALTHY","ready":true}'
          ;;
        *)
          echo "unknown health failure: ${REMOTE_ALPHA_TEST_HEALTH_FAILURE:-}" >&2
          exit 1
          ;;
      esac
    fi
    ;;
  https://127.0.0.1:8445/v1/executions:contract)
    if [ "${REMOTE_ALPHA_TEST_CONTRACT_FAILURE:-}" = "true" ]; then
      echo "curl: (22) The requested URL returned error: 403" >&2
      exit 22
    fi
    body='{"schema_version":"execution-substrate.producer-contract/v1"}'
    ;;
  *)
    echo "unexpected curl url: $url" >&2
    exit 1
    ;;
esac
printf '%s\n' "$body"
if [ -n "$write_out" ]; then
  printf '\n%s' "$code"
fi
`)
}

func parseESBinaryDeploymentOutput(t *testing.T, output []byte) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(output, &payload); err != nil {
		t.Fatalf("decode binary deployment helper output: %v\noutput=%s", err, string(output))
	}
	return payload
}

const esBinaryDeploymentStatWrapper = `import os
import sys

target = os.environ.get("ES_DEPLOY_TEST_STAT_PATH", "")
field = os.environ.get("ES_DEPLOY_TEST_STAT_FIELD", "")
value = int(os.environ.get("ES_DEPLOY_TEST_STAT_VALUE", "0"))

def changed(st):
    values = list(st)
    if field == "uid":
        values[4] = value
    elif field == "gid":
        values[5] = value
    elif field == "mode":
        values[0] = (st.st_mode & ~0o7777) | value
    return os.stat_result(tuple(values))

real_lstat = os.lstat
real_stat = os.stat

def lstat(path, *args, **kwargs):
    st = real_lstat(path, *args, **kwargs)
    if target and os.fsdecode(path) == target:
        return changed(st)
    return st

def stat(path, *args, **kwargs):
    st = real_stat(path, *args, **kwargs)
    if target and os.fsdecode(path) == target:
        return changed(st)
    return st

os.lstat = lstat
os.stat = stat
if os.environ.get("ES_DEPLOY_TEST_HIDE_IDENTITY_NAMES") == "true":
    import grp
    import pwd
    current_uid = os.geteuid()
    current_gid = os.getegid()
    real_getpwuid = pwd.getpwuid
    real_getgrgid = grp.getgrgid
    def getpwuid(uid, *args, **kwargs):
        if uid == current_uid:
            raise KeyError(uid)
        return real_getpwuid(uid, *args, **kwargs)
    def getgrgid(gid, *args, **kwargs):
        if gid == current_gid:
            raise KeyError(gid)
        return real_getgrgid(gid, *args, **kwargs)
    pwd.getpwuid = getpwuid
    grp.getgrgid = getgrgid
sys.argv = ["-"] + sys.argv[1:]
exec(compile(sys.stdin.read(), "<es-binary-deployment>", "exec"), {"__name__": "__main__"})
`

func addESBinaryDeploymentPythonStatWrapper(t *testing.T, fakeBin string) {
	t.Helper()
	realPython, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(t.TempDir(), "stat-wrapper.py")
	if err := os.WriteFile(wrapper, []byte(esBinaryDeploymentStatWrapper), 0o600); err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "-I" ] && [ "$2" = "-" ] && [ "$3" = "execution-substrate.remote-alpha.es-binary-deployment-summary.v1" ]; then
  shift 2
  exec %q -I %q "$@"
fi
exec %q "$@"
`, realPython, wrapper, realPython)
	writeExecutable(t, fakeBin, "python3", script)
}

func esBinaryDeploymentStatOverride(path, field string, value int) []string {
	return []string{
		"ES_DEPLOY_TEST_STAT_PATH=" + path,
		"ES_DEPLOY_TEST_STAT_FIELD=" + field,
		"ES_DEPLOY_TEST_STAT_VALUE=" + fmt.Sprint(value),
	}
}

func TestRemoteAlphaESBinaryDeploymentStageSudoUnavailableIsStructured(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}

	sshLogPath := filepath.Join(tmpDir, "ssh.log")
	scpLogPath := filepath.Join(tmpDir, "scp.log")
	writeExecutable(t, fakeBin, "ssh", fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$*" >> %q
exit 1
`, sshLogPath))
	writeExecutable(t, fakeBin, "scp", fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$*" >> %q
exit 0
`, scpLogPath))
	writeExecutable(t, fakeBin, "go", `#!/bin/sh
if [ "$1" = "version" ]; then
  echo "go version go1.26.12 linux/amd64"
  exit 0
fi
exit 0
`)

	outputDir := filepath.Join(tmpDir, "output")
	shellBody := fmt.Sprintf(`
remote_alpha_deploy_es_binaries_stage_make_local_payload_tree() {
  local payload_dir=$1
`+esBinaryStageFakeScripts+`  mkdir -p "$payload_dir"
  printf 'es\n' > "$payload_dir/es"
  printf 'runtime\n' > "$payload_dir/es-runtime-support"
  printf 'check\n' > "$payload_dir/esconfigcheck"
  printf 'check\n' > "$payload_dir/agsconfigcheck"
  printf 'check\n' > "$payload_dir/egsconfigcheck"
  printf '{}\n' > "$payload_dir/build-provenance.json"
}
remote_alpha_deploy_es_binaries_stage_main --ssh-target fake-target --run-id sudo-unavailable --output-dir %q
`, outputDir)
	output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(fakeBin), shellBody)
	if err == nil {
		t.Fatalf("expected noninteractive sudo preflight failure\noutput=%q", output)
	}

	if _, err := os.Stat(scpLogPath); !os.IsNotExist(err) {
		t.Fatalf("scp should not run when sudo preflight fails: %v", err)
	}
	provenance := readJSONFile(t, filepath.Join(outputDir, "es-binary-deployment-helper-staging-record.json"))
	if got := provenance["staging_occurred"]; got != false {
		t.Fatalf("expected staging_occurred=false, got %v", got)
	}
	if got := provenance["checker_ran"]; got != false {
		t.Fatalf("expected checker_ran=false, got %v", got)
	}
	if got := provenance["sudo_unavailable"]; got != true {
		t.Fatalf("expected sudo_unavailable=true, got %v", got)
	}
	if got := provenance["wrapper_tooling_error"]; got != false {
		t.Fatalf("expected wrapper_tooling_error=false, got %v", got)
	}
	if got := provenance["failure_classification"]; got != "sudo_unavailable" {
		t.Fatalf("expected failure_classification=sudo_unavailable, got %v", got)
	}
	if got := provenance["sudo_or_preflight_blocker"]; got == "" {
		t.Fatalf("expected sudo_or_preflight_blocker to be recorded, got %v", got)
	}
}

func TestRemoteAlphaESBinaryDeploymentCheckOnlyIsDefaultAndNonMutating(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	fixture := setupESBinaryDeploymentFixture(t, tmpDir)
	setupFakeESBinaryDeploymentCommands(t, fakeBin, fixture)

	// No mode flag, so the default mode runs. The summary path is in the
	// test's folder: the default one under /var/tmp is shared by every user
	// of the machine, and a folder a normal user's run left there made the
	// same test fail as root (re-check 23, O23-1).
	summaryPath := filepath.Join(tmpDir, "summary", "es-binary-deployment-summary.json")
	shellBody := esBinaryDeploymentExpectedSliceShell(fixture) + fmt.Sprintf(`
remote_alpha_deploy_es_binaries_main --summary-path %q
`, summaryPath)
	output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(fakeBin), shellBody)
	if err != nil {
		t.Fatalf("helper failed: %v\noutput=%s", err, string(output))
	}
	// Check-only prints its summary and writes no file.
	if _, err := os.Stat(summaryPath); !os.IsNotExist(err) {
		t.Fatalf("check-only wrote %s (stat: %v)", summaryPath, err)
	}

	payload := parseESBinaryDeploymentOutput(t, output)
	mode := nestedMap(t, payload, "mode")
	proof := nestedMap(t, payload, "proof")
	plan := nestedMap(t, payload, "plan")
	if mode["name"] != "check_only" || mode["non_mutating"] != true {
		t.Fatalf("unexpected mode payload: %+v", mode)
	}
	if proof["host_mutation_performed"] != false {
		t.Fatalf("expected host_mutation_performed=false, got %+v", proof)
	}
	if plan["deployment_needed"] != true {
		t.Fatalf("expected deployment_needed=true, got %v", plan["deployment_needed"])
	}
	if payload["overall_classification"] != "warning" {
		t.Fatalf("expected warning classification, got %v", payload["overall_classification"])
	}
	if got := nestedMap(t, payload, "validation")["es_service_posture"]; got == nil {
		t.Fatalf("expected service posture validation, got nil")
	}
	if got := nestedMap(t, payload, "not_claimed")["service_user_change"]; got != true {
		t.Fatalf("expected not_claimed.service_user_change=true, got %v", got)
	}
	if _, err := os.Stat(fixture.MutationLogPath); !os.IsNotExist(err) {
		t.Fatalf("mutation log should not exist in check-only mode")
	}
	requireConfigChecksRan(t, fixture)
	checks := nestedMap(t, nestedMap(t, payload, "validation"), "config_checks")
	for _, service := range []string{"es", "ags", "egs"} {
		if got := nestedMap(t, checks, service)["classification"]; got != "pass" {
			t.Fatalf("config check of %s: %v", service, nestedMap(t, checks, service))
		}
	}
}

func TestRemoteAlphaESBinaryDeploymentCountsWrongInstalledMetadataAsDeploymentNeeded(t *testing.T) {
	t.Parallel()

	const (
		wrongUID = 2147483000
		wrongGID = 2147483000
	)
	for _, tc := range []struct {
		name      string
		targetKey string
		field     string
		wantFound string
		oldBytes  bool
	}{
		{name: "wrong owner of es", targetKey: "es", field: "owner", wantFound: fmt.Sprint(wrongUID)},
		{name: "wrong group of es", targetKey: "es", field: "group", wantFound: fmt.Sprint(wrongGID)},
		{name: "wrong mode of es", targetKey: "es", field: "mode", wantFound: "0644"},
		{name: "wrong mode of es and old bytes", targetKey: "es", field: "mode", wantFound: "0644", oldBytes: true},
		{name: "wrong owner of es-runtime-support", targetKey: "runtime_support", field: "owner", wantFound: fmt.Sprint(wrongUID)},
		{name: "wrong group of es-runtime-support", targetKey: "runtime_support", field: "group", wantFound: fmt.Sprint(wrongGID)},
		{name: "wrong mode of es-runtime-support", targetKey: "runtime_support", field: "mode", wantFound: "0644"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			var targetPath string
			payload := runESBinaryDeploymentCheckOnlyWith(t, func(f esBinaryDeploymentFixture) []string {
				if !tc.oldBytes {
					putESBinaryDeploymentPayloadInPlace(t, f)
				}
				if err := os.Chmod(f.LiveESBinaryPath, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(f.LiveRuntimePath, 0o755); err != nil {
					t.Fatal(err)
				}
				targetPath = f.LiveESBinaryPath
				if tc.targetKey == "runtime_support" {
					targetPath = f.LiveRuntimePath
				}
				switch tc.field {
				case "mode":
					if err := os.Chmod(targetPath, 0o644); err != nil {
						t.Fatal(err)
					}
					return nil
				case "owner":
					addESBinaryDeploymentPythonStatWrapper(t, f.FakeBin)
					return esBinaryDeploymentStatOverride(targetPath, "uid", wrongUID)
				case "group":
					addESBinaryDeploymentPythonStatWrapper(t, f.FakeBin)
					return esBinaryDeploymentStatOverride(targetPath, "gid", wrongGID)
				}
				t.Fatalf("unexpected metadata field %q", tc.field)
				return nil
			})

			plan := nestedMap(t, payload, "plan")
			if plan["deployment_needed"] != true {
				t.Fatalf("expected deployment_needed=true for %s, got %v", tc.name, plan["deployment_needed"])
			}
			if plan["restart_required_in_apply_mode"] != true {
				t.Fatalf("expected restart_required_in_apply_mode=true for %s, got %v", tc.name, plan["restart_required_in_apply_mode"])
			}

			liveTargets := nestedMap(t, payload, "live_targets")
			live := nestedMap(t, liveTargets, tc.targetKey)
			if live["classification"] != "warning" {
				t.Fatalf("%s live target is not a warning: %v", tc.targetKey, live)
			}
			liveSummary := fmt.Sprint(live["summary"])
			wantLiveFound := tc.wantFound
			if tc.field == "mode" {
				wantLiveFound = "0755"
			}
			for _, part := range []string{targetPath, tc.field, wantLiveFound} {
				if !strings.Contains(liveSummary, part) {
					t.Fatalf("%s live target summary %q does not name %q", tc.targetKey, liveSummary, part)
				}
			}
			otherKey := "es"
			if tc.targetKey == "es" {
				otherKey = "runtime_support"
			}
			if other := nestedMap(t, liveTargets, otherKey); other["classification"] != "pass" {
				t.Fatalf("%s live target should still pass, got %v", otherKey, other)
			}

			foundWarning := false
			for _, raw := range payload["warnings"].([]any) {
				warning := raw.(map[string]any)
				if warning["scope"] != "deployment_needed" {
					continue
				}
				text := fmt.Sprint(warning["summary"])
				if strings.Contains(text, targetPath) && strings.Contains(text, tc.field) && strings.Contains(text, tc.wantFound) {
					foundWarning = true
				}
			}
			if !foundWarning {
				t.Fatalf("no deployment_needed warning names %s %s %s in %v", tc.targetKey, tc.field, tc.wantFound, payload["warnings"])
			}
		})
	}
}

func TestRemoteAlphaESBinaryDeploymentApplyInstallsBothBinariesForWrongInstalledMetadata(t *testing.T) {
	t.Parallel()

	const (
		wrongUID = 2147483000
		wrongGID = 2147483000
	)
	for _, tc := range []struct {
		name      string
		targetKey string
		field     string
	}{
		{name: "wrong mode of es", targetKey: "es", field: "mode"},
		{name: "wrong owner of es-runtime-support", targetKey: "runtime_support", field: "owner"},
		{name: "wrong group of es", targetKey: "es", field: "group"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			var beforeES, beforeRuntime os.FileInfo
			run := runESBinaryDeploymentApplyWith(t, esBinaryDeploymentApplyOptions{
				waitSeconds: "5",
				prepare: func(f esBinaryDeploymentFixture) []string {
					putESBinaryDeploymentPayloadInPlace(t, f)
					if err := os.Chmod(f.LiveESBinaryPath, 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.Chmod(f.LiveRuntimePath, 0o755); err != nil {
						t.Fatal(err)
					}
					var err error
					beforeES, err = os.Stat(f.LiveESBinaryPath)
					if err != nil {
						t.Fatal(err)
					}
					beforeRuntime, err = os.Stat(f.LiveRuntimePath)
					if err != nil {
						t.Fatal(err)
					}
					targetPath := f.LiveESBinaryPath
					if tc.targetKey == "runtime_support" {
						targetPath = f.LiveRuntimePath
					}
					switch tc.field {
					case "mode":
						if err := os.Chmod(targetPath, 0o644); err != nil {
							t.Fatal(err)
						}
						return nil
					case "owner":
						addESBinaryDeploymentPythonStatWrapper(t, f.FakeBin)
						return esBinaryDeploymentStatOverride(targetPath, "uid", wrongUID)
					case "group":
						addESBinaryDeploymentPythonStatWrapper(t, f.FakeBin)
						return esBinaryDeploymentStatOverride(targetPath, "gid", wrongGID)
					}
					t.Fatalf("unexpected metadata field %q", tc.field)
					return nil
				},
			})
			if run.err != nil || run.summary["overall_classification"] != "pass" {
				t.Fatalf("apply failed for %s: %v\n%s\nsummary=%v", tc.name, run.err, run.output, run.summary)
			}

			plan := nestedMap(t, run.summary, "plan")
			if plan["deployment_needed"] != true || plan["restart_required_in_apply_mode"] != true {
				t.Fatalf("apply plan for %s does not record the deployment and restart: %v", tc.name, plan)
			}
			if backup := nestedMap(t, run.summary, "backup"); backup["status"] != "created" {
				t.Fatalf("apply made no backup for %s: %v", tc.name, backup)
			}
			if changed, ok := run.summary["changed_paths"].([]any); !ok || len(changed) != 2 {
				t.Fatalf("apply changed_paths for %s = %v, want both binaries", tc.name, run.summary["changed_paths"])
			}
			if nestedMap(t, run.summary, "proof")["host_mutation_performed"] != true {
				t.Fatalf("apply proof for %s does not record the mutation", tc.name)
			}
			if nestedMap(t, run.summary, "result")["non_mutating"] != false {
				t.Fatalf("apply result for %s is recorded as non-mutating", tc.name)
			}
			if got := strings.Count(readIfExists(run.fixture.MutationLogPath), "systemctl restart"); got != 1 {
				t.Fatalf("apply for %s restarted ES %d times, want once", tc.name, got)
			}
			afterES, err := os.Stat(run.fixture.LiveESBinaryPath)
			if err != nil {
				t.Fatal(err)
			}
			afterRuntime, err := os.Stat(run.fixture.LiveRuntimePath)
			if err != nil {
				t.Fatal(err)
			}
			if os.SameFile(beforeES, afterES) || os.SameFile(beforeRuntime, afterRuntime) {
				t.Fatalf("apply for %s did not install both binaries again", tc.name)
			}
			for _, path := range []string{run.fixture.LiveESBinaryPath, run.fixture.LiveRuntimePath} {
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				if info.Mode().Perm() != 0o755 {
					t.Fatalf("apply left %s mode %04o, want 0755", path, info.Mode().Perm())
				}
			}
		})
	}
}

func TestRemoteAlphaESBinaryDeploymentWithNothingToDoDoesNotRequireRestart(t *testing.T) {
	t.Parallel()

	t.Run("check-only", func(t *testing.T) {
		payload := runESBinaryDeploymentCheckOnlyWith(t, func(f esBinaryDeploymentFixture) []string {
			putESBinaryDeploymentPayloadInPlace(t, f)
			if err := os.Chmod(f.LiveESBinaryPath, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(f.LiveRuntimePath, 0o755); err != nil {
				t.Fatal(err)
			}
			return nil
		})
		plan := nestedMap(t, payload, "plan")
		if plan["deployment_needed"] != false {
			t.Fatalf("expected deployment_needed=false, got %v", plan["deployment_needed"])
		}
		if plan["restart_required_in_apply_mode"] != false {
			t.Fatalf("expected restart_required_in_apply_mode=false, got %v", plan["restart_required_in_apply_mode"])
		}
		liveTargets := nestedMap(t, payload, "live_targets")
		for _, key := range []string{"es", "runtime_support"} {
			if status := nestedMap(t, liveTargets, key); status["classification"] != "pass" {
				t.Fatalf("%s live target should pass with nothing to do: %v", key, status)
			}
		}
		localArtifacts := nestedMap(t, payload, "local_artifacts")
		for _, key := range []string{"es", "runtime_support"} {
			if status := nestedMap(t, localArtifacts, key); status["classification"] != "pass" {
				t.Fatalf("%s local artifact should pass with nothing to do: %v", key, status)
			}
		}
		for _, raw := range payload["warnings"].([]any) {
			if raw.(map[string]any)["scope"] == "deployment_needed" {
				t.Fatalf("nothing to deploy, but warnings hold %v", raw)
			}
		}
	})

	t.Run("apply", func(t *testing.T) {
		run := runESBinaryDeploymentApplyWith(t, esBinaryDeploymentApplyOptions{
			waitSeconds: "5",
			prepare: func(f esBinaryDeploymentFixture) []string {
				putESBinaryDeploymentPayloadInPlace(t, f)
				if err := os.Chmod(f.LiveESBinaryPath, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(f.LiveRuntimePath, 0o755); err != nil {
					t.Fatal(err)
				}
				return nil
			},
		})
		if run.err != nil || run.summary["overall_classification"] != "pass" {
			t.Fatalf("in-place apply failed: %v\n%s\nsummary=%v", run.err, run.output, run.summary)
		}
		plan := nestedMap(t, run.summary, "plan")
		if plan["deployment_needed"] != false || plan["restart_required_in_apply_mode"] != false {
			t.Fatalf("in-place apply plan records a deployment or restart: %v", plan)
		}
		if backup := nestedMap(t, run.summary, "backup"); backup["status"] != "not_created" {
			t.Fatalf("in-place apply made a backup: %v", backup)
		}
		if changed, ok := run.summary["changed_paths"].([]any); !ok || len(changed) != 0 {
			t.Fatalf("in-place apply changed_paths = %v, want none", run.summary["changed_paths"])
		}
		if nestedMap(t, run.summary, "proof")["host_mutation_performed"] != false {
			t.Fatalf("in-place apply proof claims a mutation")
		}
		if nestedMap(t, run.summary, "result")["non_mutating"] != true {
			t.Fatalf("in-place apply result is not non-mutating")
		}
		if slices.Contains(run.calls, "systemctl restart") {
			t.Fatalf("in-place apply restarted ES: %q", run.calls)
		}
		if got := readIfExists(run.fixture.MutationLogPath); got != "<missing>" {
			t.Fatalf("in-place apply recorded a mutation: %q", got)
		}
	})

	t.Run("check-only with missing account names", func(t *testing.T) {
		payload := runESBinaryDeploymentCheckOnlyWith(t, func(f esBinaryDeploymentFixture) []string {
			putESBinaryDeploymentPayloadInPlace(t, f)
			if err := os.Chmod(f.LiveESBinaryPath, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(f.LiveRuntimePath, 0o755); err != nil {
				t.Fatal(err)
			}
			addESBinaryDeploymentPythonStatWrapper(t, f.FakeBin)
			return []string{"ES_DEPLOY_TEST_HIDE_IDENTITY_NAMES=true"}
		})
		plan := nestedMap(t, payload, "plan")
		if plan["deployment_needed"] != false || plan["restart_required_in_apply_mode"] != false {
			t.Fatalf("plan with numeric account names records a deployment or restart: %v", plan)
		}
		liveTargets := nestedMap(t, payload, "live_targets")
		wantOwner := fmt.Sprint(os.Geteuid())
		wantGroup := fmt.Sprint(os.Getegid())
		for _, key := range []string{"es", "runtime_support"} {
			status := nestedMap(t, liveTargets, key)
			if status["classification"] != "pass" || status["owner"] != wantOwner || status["group"] != wantGroup {
				t.Fatalf("%s live target with numeric account names is %v, want pass owner %s group %s", key, status, wantOwner, wantGroup)
			}
		}
	})
}

func TestRemoteAlphaESBinaryDeploymentRejectsSliceOverrideEnv(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		env      string
		wantLine string
	}{
		{
			name:     "service name",
			env:      "REMOTE_ALPHA_SERVICE_NAME=other",
			wantLine: "remote alpha ES binary deployment does not accept REMOTE_ALPHA_SERVICE_NAME: it always uses es (got other)",
		},
		{
			name:     "binary path",
			env:      "REMOTE_ALPHA_BINARY_PATH=/tmp/not-es",
			wantLine: "remote alpha ES binary deployment does not accept REMOTE_ALPHA_BINARY_PATH: it always uses /usr/local/lib/execution-substrate/bin/es (got /tmp/not-es)",
		},
		{
			name:     "runtime support path",
			env:      "REMOTE_ALPHA_RUNTIME_SUPPORT_PATH=/tmp/not-es-runtime-support",
			wantLine: "remote alpha ES binary deployment does not accept REMOTE_ALPHA_RUNTIME_SUPPORT_PATH: it always uses /usr/local/bin/es-runtime-support (got /tmp/not-es-runtime-support)",
		},
		{
			name:     "config path",
			env:      "REMOTE_ALPHA_CONFIG_PATH=/tmp/not-es.json",
			wantLine: "remote alpha ES binary deployment does not accept REMOTE_ALPHA_CONFIG_PATH: it always uses /etc/execution-substrate/es.json (got /tmp/not-es.json)",
		},
		{
			name:     "healthcheck env path",
			env:      "REMOTE_ALPHA_HEALTHCHECK_ENV_PATH=/tmp/not-healthcheck.env",
			wantLine: "remote alpha ES binary deployment does not accept REMOTE_ALPHA_HEALTHCHECK_ENV_PATH: it always uses /etc/execution-substrate/healthcheck.env (got /tmp/not-healthcheck.env)",
		},
		{
			name:     "service unit path",
			env:      "REMOTE_ALPHA_SERVICE_UNIT_PATH=/tmp/not-es.service",
			wantLine: "remote alpha ES binary deployment does not accept REMOTE_ALPHA_SERVICE_UNIT_PATH: it always uses /etc/systemd/system/es.service (got /tmp/not-es.service)",
		},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(
				t,
				envWithPath(t.TempDir(), tc.env),
				"remote_alpha_deploy_es_binaries_main --help",
			)
			if err == nil {
				t.Fatalf("expected slice override rejection for %s, got success\nstdout=%q\nstderr=%q", tc.name, stdout, stderr)
			}
			exitErr, ok := err.(*exec.ExitError)
			if !ok || exitErr.ExitCode() != 1 {
				t.Fatalf("expected exit status 1 for %s, got %v\nstdout=%q\nstderr=%q", tc.name, err, stdout, stderr)
			}
			if len(stdout) != 0 {
				t.Fatalf("expected no stdout for %s, got %q", tc.name, stdout)
			}
			if got := string(stderr); got != tc.wantLine+"\n" {
				t.Fatalf("expected stderr line %q, got %q", tc.wantLine+"\n", got)
			}
		})
	}
}

func TestRemoteAlphaESBinaryDeploymentRejectsSliceOverrideFlags(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		body     string
		snippet  string
		wantLine string
	}{
		{
			name:     "service name",
			body:     "remote_alpha_deploy_es_binaries_host_main --service-name other",
			snippet:  "--service-name",
			wantLine: "remote alpha ES binary deployment does not accept --service-name: it always uses the value in this repository",
		},
		{
			name:    "binary path",
			body:    "remote_alpha_deploy_es_binaries_host_main --binary-path /tmp/not-es",
			snippet: "--binary-path",
		},
		{
			name:    "runtime support path",
			body:    "remote_alpha_deploy_es_binaries_host_main --runtime-support-path /tmp/not-es-runtime-support",
			snippet: "--runtime-support-path",
		},
		{
			name:    "config path",
			body:    "remote_alpha_deploy_es_binaries_host_main --config-path /tmp/not-es.json",
			snippet: "--config-path",
		},
		{
			name:    "healthcheck env path",
			body:    "remote_alpha_deploy_es_binaries_host_main --healthcheck-env-path /tmp/not-healthcheck.env",
			snippet: "--healthcheck-env-path",
		},
		{
			name:    "service unit path",
			body:    "remote_alpha_deploy_es_binaries_host_main --service-unit-path /tmp/not-es.service",
			snippet: "--service-unit-path",
		},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			output, err := runSourcedESBinaryDeploymentHelper(
				t,
				envWithPath(t.TempDir()),
				tc.body,
			)
			if err == nil {
				t.Fatalf("expected slice flag rejection for %s, got success\n%s", tc.name, output)
			}
			if !strings.Contains(string(output), tc.snippet) {
				t.Fatalf("expected output to mention %q, got %q", tc.snippet, output)
			}
			if tc.wantLine != "" {
				if got := strings.TrimSpace(string(output)); got != tc.wantLine {
					t.Fatalf("expected output line %q, got %q", tc.wantLine, got)
				}
			}
		})
	}
}

func TestRemoteAlphaESBinaryDeploymentApplyReplacesOnlyPinnedBinariesAndRestartsOnce(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	fixture := setupESBinaryDeploymentFixture(t, tmpDir)
	setupFakeESBinaryDeploymentCommands(t, fakeBin, fixture)

	originalConfigBytes, err := os.ReadFile(fixture.ConfigPath)
	if err != nil {
		t.Fatalf("read original config: %v", err)
	}
	originalServiceUnitBytes, err := os.ReadFile(fixture.ServiceUnitPath)
	if err != nil {
		t.Fatalf("read original service unit: %v", err)
	}

	summaryPath := filepath.Join(tmpDir, "apply-summary.json")
	shellBody := esBinaryDeploymentExpectedSliceShell(fixture) + fmt.Sprintf(`
remote_alpha_deploy_es_binaries_main --apply --summary-path %q
`, summaryPath)
	output, err := runSourcedESBinaryDeploymentHelper(
		t,
		envWithPath(
			fakeBin,
			"REMOTE_ALPHA_TEST_MUTATION_LOG_PATH="+fixture.MutationLogPath,
			"REMOTE_ALPHA_TEST_BACKUP_ROOT="+filepath.Join(tmpDir, "backup-root"),
		),
		shellBody,
	)
	if err != nil {
		t.Fatalf("apply helper failed: %v\noutput=%s", err, string(output))
	}

	summaryBytes, err := os.ReadFile(summaryPath)
	if err != nil {
		t.Fatalf("read apply summary: %v", err)
	}
	payload := parseESBinaryDeploymentOutput(t, summaryBytes)
	if payload["overall_classification"] != "pass" {
		t.Fatalf("expected overall pass, got %v\noutput=%s", payload["overall_classification"], string(summaryBytes))
	}
	proof := nestedMap(t, payload, "proof")
	if proof["host_mutation_performed"] != true {
		t.Fatalf("expected host mutation performed, got %+v", proof)
	}
	if changed, ok := payload["changed_paths"].([]any); !ok || len(changed) != 2 {
		t.Fatalf("expected exactly 2 changed paths, got %T %+v", payload["changed_paths"], payload["changed_paths"])
	}
	backup := nestedMap(t, payload, "backup")
	backupPath, _ := backup["path"].(string)
	if backupPath == "" {
		t.Fatalf("expected backup path, got %+v", backup)
	}
	if _, err := os.Stat(filepath.Join(backupPath, "es.pre-apply")); err != nil {
		t.Fatalf("expected pre-apply es backup: %v", err)
	}
	if _, err := os.Stat(filepath.Join(backupPath, "es-runtime-support.pre-apply")); err != nil {
		t.Fatalf("expected pre-apply runtime-support backup: %v", err)
	}
	rollbackNotes, ok := backup["rollback_notes"].([]any)
	if !ok || len(rollbackNotes) == 0 {
		t.Fatalf("expected rollback notes, got %+v", backup["rollback_notes"])
	}

	liveESBytes, err := os.ReadFile(fixture.LiveESBinaryPath)
	if err != nil {
		t.Fatalf("read live es after apply: %v", err)
	}
	if string(liveESBytes) != "new es payload\n" {
		t.Fatalf("unexpected live es content after apply: %q", string(liveESBytes))
	}
	liveRuntimeBytes, err := os.ReadFile(fixture.LiveRuntimePath)
	if err != nil {
		t.Fatalf("read live runtime support after apply: %v", err)
	}
	if string(liveRuntimeBytes) != "new runtime payload\n" {
		t.Fatalf("unexpected live runtime support content after apply: %q", string(liveRuntimeBytes))
	}

	configBytes, err := os.ReadFile(fixture.ConfigPath)
	if err != nil {
		t.Fatalf("read config after apply: %v", err)
	}
	if string(configBytes) != string(originalConfigBytes) {
		t.Fatalf("config changed unexpectedly during binary apply")
	}
	serviceUnitBytes, err := os.ReadFile(fixture.ServiceUnitPath)
	if err != nil {
		t.Fatalf("read service unit after apply: %v", err)
	}
	if string(serviceUnitBytes) != string(originalServiceUnitBytes) {
		t.Fatalf("service unit changed unexpectedly during binary apply")
	}

	postApply := nestedMap(t, payload, "post_apply_validation")
	posture := nestedMap(t, postApply, "es_service_posture")
	if posture["effective_user"] != "es" || posture["effective_group"] != "es" {
		t.Fatalf("expected es:es posture after apply, got %+v", posture)
	}
	if nestedMap(t, postApply, "health")["classification"] != "pass" {
		t.Fatalf("expected health validation pass, got %+v", nestedMap(t, postApply, "health"))
	}
	if nestedMap(t, postApply, "contract")["classification"] != "pass" {
		t.Fatalf("expected contract validation pass, got %+v", nestedMap(t, postApply, "contract"))
	}

	mutationLogBytes, err := os.ReadFile(fixture.MutationLogPath)
	if err != nil {
		t.Fatalf("read mutation log: %v", err)
	}
	if got := strings.Count(string(mutationLogBytes), "systemctl restart"); got != 1 {
		t.Fatalf("expected exactly one restart, got %d in %q", got, string(mutationLogBytes))
	}
	requireConfigChecksRan(t, fixture)
}

func TestRemoteAlphaESBinaryDeploymentApplyPreservesAcceptedCurrentESServiceUserPosture(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	fixture := setupESBinaryDeploymentFixture(t, tmpDir)
	setupFakeESBinaryDeploymentCommands(t, fakeBin, fixture)

	summaryPath := filepath.Join(tmpDir, "apply-summary.json")
	shellBody := esBinaryDeploymentExpectedSliceShell(fixture) + fmt.Sprintf(`
remote_alpha_deploy_es_binaries_main --apply --summary-path %q
`, summaryPath)
	output, err := runSourcedESBinaryDeploymentHelper(
		t,
		envWithPath(
			fakeBin,
			"REMOTE_ALPHA_TEST_MUTATION_LOG_PATH="+fixture.MutationLogPath,
			"REMOTE_ALPHA_TEST_BACKUP_ROOT="+filepath.Join(tmpDir, "backup-root"),
			"REMOTE_ALPHA_TEST_SYSTEMCTL_USER=es",
			"REMOTE_ALPHA_TEST_SYSTEMCTL_GROUP=es",
		),
		shellBody,
	)
	if err != nil {
		t.Fatalf("apply helper failed: %v\noutput=%s", err, string(output))
	}

	summaryBytes, err := os.ReadFile(summaryPath)
	if err != nil {
		t.Fatalf("read apply summary: %v", err)
	}
	payload := parseESBinaryDeploymentOutput(t, summaryBytes)
	if payload["overall_classification"] != "pass" {
		t.Fatalf("expected overall pass, got %v\noutput=%s", payload["overall_classification"], string(summaryBytes))
	}
	postApply := nestedMap(t, payload, "post_apply_validation")
	posture := nestedMap(t, postApply, "es_service_posture")
	if posture["effective_user"] != "es" || posture["effective_group"] != "es" {
		t.Fatalf("expected es:es posture after apply, got %+v", posture)
	}

	mutationLogBytes, err := os.ReadFile(fixture.MutationLogPath)
	if err != nil {
		t.Fatalf("read mutation log: %v", err)
	}
	if got := strings.Count(string(mutationLogBytes), "systemctl restart"); got != 1 {
		t.Fatalf("expected exactly one restart, got %d in %q", got, string(mutationLogBytes))
	}
}

// esBinaryDeploymentApplyRun is what one apply did: its fixture, its summary
// path and backup root, its summary (nil when it wrote none), the call log of
// systemctl and curl in order, and the helper's output and error.
type esBinaryDeploymentApplyRun struct {
	fixture     esBinaryDeploymentFixture
	summaryPath string
	backupRoot  string
	summary     map[string]any
	calls       []string
	output      []byte
	err         error
}

// runESBinaryDeploymentApply runs apply on a new fixture with the fake
// commands and the environment prepare returns for it. waitSeconds, when not
// empty, is shell for the health wait the test sets; empty leaves the
// tool's own default.
func runESBinaryDeploymentApply(t *testing.T, waitSeconds string, prepare func(f esBinaryDeploymentFixture) []string) esBinaryDeploymentApplyRun {
	t.Helper()
	return runESBinaryDeploymentApplyWith(t, esBinaryDeploymentApplyOptions{waitSeconds: waitSeconds, prepare: prepare})
}

type esBinaryDeploymentApplyOptions struct {
	// shell runs before apply, in apply's shell (umask 0077, say).
	shell       string
	waitSeconds string
	prepare     func(f esBinaryDeploymentFixture) []string
	// beforeRun gets the summary path before apply runs.
	beforeRun func(summaryPath string)
	// summaryFolder, when not empty, is the folder under the run's
	// temporary folder that holds the summary; apply's check makes it. When
	// empty, the summary sits in the temporary folder itself.
	summaryFolder string
	// plant gets the summary's folder and the backup root before apply
	// runs, before the check makes either.
	plant func(summaryFolder, backupRoot string)
}

func runESBinaryDeploymentApplyWith(t *testing.T, o esBinaryDeploymentApplyOptions) esBinaryDeploymentApplyRun {
	t.Helper()
	waitSeconds, prepare := o.waitSeconds, o.prepare
	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatal(err)
	}
	fixture := setupESBinaryDeploymentFixture(t, tmpDir)
	setupFakeESBinaryDeploymentCommands(t, fakeBin, fixture)
	callLog := filepath.Join(tmpDir, "calls.log")
	summaryPath := filepath.Join(tmpDir, o.summaryFolder, "apply-summary.json")
	backupRoot := filepath.Join(tmpDir, "backup-root")
	shellBody := o.shell + esBinaryDeploymentExpectedSliceShell(fixture)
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
		env = append(env, prepare(fixture)...)
	}
	if o.beforeRun != nil {
		o.beforeRun(summaryPath)
	}
	if o.plant != nil {
		o.plant(filepath.Dir(summaryPath), backupRoot)
	}
	output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(fakeBin, env...), shellBody)
	run := esBinaryDeploymentApplyRun{fixture: fixture, summaryPath: summaryPath, backupRoot: backupRoot, output: output, err: err}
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
	// The wrapper on another machine saves the summary only when apply names
	// it last on stdout, so apply does that for one it wrote and no other.
	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	wrote, named := run.summary != nil, slices.Contains(lines, summaryPath)
	if named != wrote || named && lines[len(lines)-1] != summaryPath {
		t.Errorf("apply wrote a summary: %v, but its output names %s: %v, and ends with %q", wrote, summaryPath, named, lines[len(lines)-1])
	}
	return run
}

const (
	esBinaryDeploymentHealthCall   = "curl https://127.0.0.1:8445/health"
	esBinaryDeploymentContractCall = "curl https://127.0.0.1:8445/v1/executions:contract"
)

// esBinaryDeploymentApplyCalls is the call log of an apply whose ES answers
// /health as ready at try healthTries: check reads the unit, apply restarts
// ES, probes /health until ES is ready, then the contract, and reads the
// unit after that wait.
func esBinaryDeploymentApplyCalls(healthTries int) []string {
	calls := []string{"systemctl show", "systemctl restart"}
	for i := 0; i < healthTries; i++ {
		calls = append(calls, esBinaryDeploymentHealthCall)
	}
	return append(calls, esBinaryDeploymentContractCall, "systemctl show")
}

// Box run 58: systemctl restart returns before ES listens, so the one probe
// apply made at once found nothing listening and a healthy deployment ended
// as a blocker. Apply now probes /health once a second until ES answers it
// as ready: 200 with "status": "healthy" and "ready": true, ES's own rule
// for a dependency's /health. A 200 that says ready false, another status,
// an answer that is not JSON and a refused connection each mean try again.
// The contract is probed once, after /health, and the unit is read after
// the wait.
func TestRemoteAlphaESBinaryDeploymentApplyWaitsForESToAnswerHealthAsReady(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		failure  string
		failures int
		// wait is the wait the test sets; empty leaves the tool's 60 s.
		wait  string
		limit float64
	}{
		{name: "ready at once", wait: "30", limit: 30},
		{name: "ready at once with the tool's own wait", limit: 60},
		{name: "nothing listens for two tries", failure: "refused", failures: 2, wait: "30", limit: 30},
		{name: "answers 200 but not ready for two tries", failure: "not_ready", failures: 2, wait: "30", limit: 30},
		{name: "answers 503 for two tries", failure: "http_503", failures: 2, wait: "30", limit: 30},
		{name: "answers 204 for two tries", failure: "http_204", failures: 2, wait: "30", limit: 30},
		{name: "answers without JSON for two tries", failure: "not_json", failures: 2, wait: "30", limit: 30},
		{name: "answers a JSON array for two tries", failure: "json_array", failures: 2, wait: "30", limit: 30},
		{name: "answers ready but not healthy for two tries", failure: "ready_not_healthy", failures: 2, wait: "30", limit: 30},
		{name: "answers ready as a string for two tries", failure: "ready_not_boolean", failures: 2, wait: "30", limit: 30},
		{name: "answers ready as 1 for two tries", failure: "ready_one", failures: 2, wait: "30", limit: 30},
		{name: "answers HEALTHY in upper case for two tries", failure: "status_upper_case", failures: 2, wait: "30", limit: 30},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			argsLog := filepath.Join(t.TempDir(), "curl-args.log")
			run := runESBinaryDeploymentApply(t, tc.wait, func(esBinaryDeploymentFixture) []string {
				return []string{
					"REMOTE_ALPHA_TEST_HEALTH_FAILURE=" + tc.failure,
					fmt.Sprintf("REMOTE_ALPHA_TEST_HEALTH_FAILURES=%d", tc.failures),
					"REMOTE_ALPHA_TEST_CURL_ARGS_LOG=" + argsLog,
				}
			})
			if run.err != nil {
				t.Fatalf("apply failed: %v\n%s\ncalls=%q", run.err, run.output, run.calls)
			}
			if run.summary["overall_classification"] != "pass" {
				t.Fatalf("apply did not pass: %v", run.summary)
			}
			if want := esBinaryDeploymentApplyCalls(tc.failures + 1); strings.Join(run.calls, "\n") != strings.Join(want, "\n") {
				t.Fatalf("apply called\n%s\nwant\n%s", strings.Join(run.calls, "\n"), strings.Join(want, "\n"))
			}
			postApply := nestedMap(t, run.summary, "post_apply_validation")
			health := nestedMap(t, postApply, "health")
			if health["classification"] != "pass" || health["tries"] != float64(tc.failures+1) || health["wait_limit_seconds"] != tc.limit {
				t.Fatalf("health is not a pass after %d tries with the %v s limit: %v", tc.failures+1, tc.limit, health)
			}
			// A pause of a second follows each try that was not ready, and
			// no try lasts longer than curl's 10 s limit plus the 5 s after
			// it.
			if waited, ok := health["waited_seconds"].(float64); !ok || waited < float64(tc.failures) || waited > float64(tc.failures)+15 {
				t.Fatalf("health records %v waited seconds, want %d to %d: %v", health["waited_seconds"], tc.failures, tc.failures+15, health)
			}
			if health["response"] != `{"status":"healthy","ready":true}` {
				t.Fatalf("health does not record ES's ready answer: %v", health)
			}
			if contract := nestedMap(t, postApply, "contract"); contract["classification"] != "pass" {
				t.Fatalf("the contract probe did not pass: %v", contract)
			}
			// Each probe: -q first, so root's ~/.curlrc is not read; no
			// proxy; HTTPS only; a 10-second limit; the operator's
			// certificate from healthcheck.env. /health is read with its
			// HTTP status, the contract with -f.
			common := "-q --noproxy * --proto =https -sS -m 10 --cacert /tmp/ca.pem --cert /tmp/op.pem --key /tmp/op.key "
			var want []string
			for i := 0; i <= tc.failures; i++ {
				want = append(want, common+"-w \n%{http_code} https://127.0.0.1:8445/health")
			}
			want = append(want, common+"-f https://127.0.0.1:8445/v1/executions:contract")
			var got []string
			for _, record := range strings.Split(strings.TrimSuffix(readIfExists(argsLog), "\x1e"), "\x1e") {
				got = append(got, strings.Join(strings.Split(strings.TrimSuffix(record, "\x1f"), "\x1f"), " "))
			}
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Fatalf("curl ran as\n%q\nwant\n%q", got, want)
			}
		})
	}
}

// When ES does not answer /health as ready within the wait, apply is a
// blocker that says so with the last answer; it does not probe the
// contract, and the binaries it installed stay installed (the deployment
// has no automatic rollback; the summary carries the backup and the
// rollback notes).
func TestRemoteAlphaESBinaryDeploymentApplyIsABlockerWhenESIsNotReadyInTime(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		failure string
		last    string
	}{
		{failure: "refused", last: "curl: (7) Failed to connect to 127.0.0.1 port 8445"},
		{failure: "not_ready", last: `HTTP 200 but not ready: {"status":"unhealthy","ready":false}`},
		{failure: "http_503", last: `HTTP 503: {"status":"healthy","ready":true}`},
		{failure: "http_204", last: `HTTP 204: {"status":"healthy","ready":true}`},
		{failure: "not_json", last: "HTTP 200 with an answer that is not JSON: starting"},
		{failure: "json_array", last: "HTTP 200 but not ready: []"},
		{failure: "ready_not_healthy", last: `HTTP 200 but not ready: {"status":"unhealthy","ready":true}`},
		{failure: "ready_not_boolean", last: `HTTP 200 but not ready: {"status":"healthy","ready":"true"}`},
		{failure: "ready_one", last: `HTTP 200 but not ready: {"status":"healthy","ready":1}`},
		{failure: "status_upper_case", last: `HTTP 200 but not ready: {"status":"HEALTHY","ready":true}`},
	} {
		tc := tc
		t.Run(tc.failure, func(t *testing.T) {
			t.Parallel()
			run := runESBinaryDeploymentApply(t, "2", func(esBinaryDeploymentFixture) []string {
				return []string{"REMOTE_ALPHA_TEST_HEALTH_FAILURE=" + tc.failure, "REMOTE_ALPHA_TEST_HEALTH_FAILURES=1000"}
			})
			if run.err == nil {
				t.Fatalf("apply passed with an ES that never got ready:\n%s", run.output)
			}
			if run.summary["overall_classification"] != "blocker" {
				t.Fatalf("apply is not a blocker: %v", run.summary)
			}
			postApply := nestedMap(t, run.summary, "post_apply_validation")
			health := nestedMap(t, postApply, "health")
			summary, _ := health["summary"].(string)
			last, _ := health["last_answer"].(string)
			tries, _ := health["tries"].(float64)
			if health["classification"] != "blocker" ||
				!strings.HasPrefix(summary, "ES did not answer https://127.0.0.1:8445/health as ready within 2s (") ||
				!strings.HasSuffix(summary, "; last: "+last) || !strings.HasPrefix(last, tc.last) || tries < 2 || tries > 3 {
				t.Fatalf("health does not say ES was not ready within 2 s after two or three tries a second apart, with the last answer %q: %v", tc.last, health)
			}
			// The last try starts at or after the 2 s and lasts at most 15 s.
			if waited, ok := health["waited_seconds"].(float64); !ok || waited < 2 || waited > 17 || health["wait_limit_seconds"] != float64(2) {
				t.Fatalf("health records %v waited seconds of a 2 s wait, want 2 to 17: %v", health["waited_seconds"], health)
			}
			contract := nestedMap(t, postApply, "contract")
			if contract["classification"] != "blocker" || contract["summary"] != "contract probe skipped because ES did not answer /health as ready" {
				t.Fatalf("the contract is not a skipped blocker: %v", contract)
			}
			for _, call := range run.calls {
				if call == esBinaryDeploymentContractCall {
					t.Fatalf("apply probed the contract of an ES that was not ready: %q", run.calls)
				}
			}
			scopes := map[string]bool{}
			for _, raw := range run.summary["blockers"].([]any) {
				scopes[fmt.Sprint(raw.(map[string]any)["scope"])] = true
			}
			if len(scopes) != 2 || !scopes["health"] || !scopes["contract"] {
				t.Fatalf("the blockers are not health and contract: %v", run.summary["blockers"])
			}
			if live, _ := os.ReadFile(run.fixture.LiveESBinaryPath); string(live) != "new es payload\n" {
				t.Fatalf("the new es binary is not installed: %q", live)
			}
			if got := strings.Count(readIfExists(run.fixture.MutationLogPath), "systemctl restart"); got != 1 {
				t.Fatalf("expected exactly one restart, got %d", got)
			}
			if backup := nestedMap(t, run.summary, "backup"); backup["path"] == "" || backup["path"] == nil {
				t.Fatalf("the blocker's summary has no backup path: %v", backup)
			}
		})
	}
}

// ES has restarted, so when apply cannot probe it (healthcheck.env or the
// probe address in es.json gone by then), health and contract are blockers,
// never a pass that was not observed.
func TestRemoteAlphaESBinaryDeploymentApplyThatCannotProbeTheRestartedESIsABlocker(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		onRestart func(f esBinaryDeploymentFixture) string
		want      string
	}{
		{"healthcheck.env removed", func(f esBinaryDeploymentFixture) string {
			return fmt.Sprintf("rm -f %q", f.HealthEnvPath)
		}, "ES could not be probed: healthcheck env file does not exist"},
		{"es.json without its address", func(f esBinaryDeploymentFixture) string {
			return fmt.Sprintf("printf '{}\\n' > %q", f.ConfigPath)
		}, "ES could not be probed: ES config is missing http.bind_address or http.port"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			run := runESBinaryDeploymentApply(t, "", func(f esBinaryDeploymentFixture) []string {
				return []string{"REMOTE_ALPHA_TEST_ON_RESTART=" + tc.onRestart(f)}
			})
			if run.err == nil || run.summary["overall_classification"] != "blocker" {
				t.Fatalf("apply did not end as a blocker: %v\n%s\nsummary=%v", run.err, run.output, run.summary)
			}
			postApply := nestedMap(t, run.summary, "post_apply_validation")
			for _, probe := range []string{"health", "contract"} {
				if status := nestedMap(t, postApply, probe); status["classification"] != "blocker" || status["summary"] != tc.want {
					t.Fatalf("%s is not the blocker %q: %v", probe, tc.want, status)
				}
			}
			if want := []string{"systemctl show", "systemctl restart", "systemctl show"}; strings.Join(run.calls, "\n") != strings.Join(want, "\n") {
				t.Fatalf("apply called %q, want %q", run.calls, want)
			}
		})
	}
}

// The staged wrapper fetches the summary as the SSH user from its own 0700
// artifact folder, so root writes it 0644 whatever root's umask (a
// CIS-style UMASK 027 would leave it 0640 root:root, which that user cannot
// read).
func TestRemoteAlphaESBinaryDeploymentApplyWritesTheSummaryReadableWhateverTheUmask(t *testing.T) {
	t.Parallel()
	for _, umask := range []string{"0022", "0027", "0077"} {
		umask := umask
		t.Run(umask, func(t *testing.T) {
			t.Parallel()
			run := runESBinaryDeploymentApplyWith(t, esBinaryDeploymentApplyOptions{shell: "umask " + umask + "\n", waitSeconds: "5"})
			if run.err != nil || run.summary["overall_classification"] != "pass" {
				t.Fatalf("apply failed: %v\n%s\nsummary=%v", run.err, run.output, run.summary)
			}
			info, err := os.Lstat(run.summaryPath)
			if err != nil {
				t.Fatal(err)
			}
			if mode := info.Mode().Perm(); mode != 0o644 {
				t.Fatalf("the summary is mode %04o under umask %s, want 0644", mode, umask)
			}
		})
	}
}

// A rerun replaces the summary an earlier run left at the same path, also
// one longer than the new one.
func TestRemoteAlphaESBinaryDeploymentApplyReplacesAnEarlierSummary(t *testing.T) {
	t.Parallel()
	run := runESBinaryDeploymentApplyWith(t, esBinaryDeploymentApplyOptions{waitSeconds: "5", beforeRun: func(summaryPath string) {
		if err := os.WriteFile(summaryPath, []byte(strings.Repeat("earlier summary\n", 4096)), 0o600); err != nil {
			t.Fatal(err)
		}
	}})
	if run.err != nil || run.summary["overall_classification"] != "pass" {
		t.Fatalf("apply did not replace the earlier summary with its own: %v\n%s\nsummary=%v", run.err, run.output, run.summary)
	}
	if info, err := os.Lstat(run.summaryPath); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("the replaced summary is not mode 0644: %v %v", info, err)
	}
}

// Root never writes the summary through a symbolic link someone left at its
// path: the write is refused, the link's target is left as it was, and the
// operator still gets the backup path, which the summary would have held.
func TestRemoteAlphaESBinaryDeploymentApplyDoesNotWriteTheSummaryThroughASymbolicLink(t *testing.T) {
	t.Parallel()
	victim := filepath.Join(t.TempDir(), "victim")
	run := runESBinaryDeploymentApplyWith(t, esBinaryDeploymentApplyOptions{waitSeconds: "5", beforeRun: func(summaryPath string) {
		if err := os.WriteFile(victim, []byte("victim\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victim, summaryPath); err != nil {
			t.Fatal(err)
		}
	}})
	if run.err == nil {
		t.Fatalf("apply passed with a symbolic link at its summary path:\n%s", run.output)
	}
	want := "remote alpha ES binary deployment: could not write the apply summary " + run.summaryPath + " (Too many levels of symbolic links); apply ended as pass and its backup is "
	if !strings.Contains(string(run.output), want) {
		t.Fatalf("apply did not say why it wrote no summary, with the backup path:\n%s\nwant %q", run.output, want)
	}
	backup := strings.TrimSpace(strings.SplitN(string(run.output[strings.Index(string(run.output), want)+len(want):]), "\n", 2)[0])
	if info, err := os.Stat(filepath.Join(backup, "es.pre-apply")); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("the backup path %q it gave holds no es.pre-apply: %v", backup, err)
	}
	info, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(victim); string(data) != "victim\n" || info.Mode().Perm() != 0o600 {
		t.Fatalf("the link's target changed: %q mode %04o", data, info.Mode().Perm())
	}
}

// A hard link at the summary path is not refused, as the docs say:
// O_NOFOLLOW refuses only a symbolic link, so root writes the summary into
// the file the link names and makes that file 0644. Only root and the user
// who ran sudo can make one in a folder that passed
// remote_alpha_prepare_output_dir. A write that also refuses a hard link,
// such as an exclusive temporary file renamed into place, fails here and
// must change that docs sentence with it.
func TestRemoteAlphaESBinaryDeploymentApplyWritesTheSummaryThroughAHardLink(t *testing.T) {
	t.Parallel()
	linked := filepath.Join(t.TempDir(), "linked")
	run := runESBinaryDeploymentApplyWith(t, esBinaryDeploymentApplyOptions{waitSeconds: "5", beforeRun: func(summaryPath string) {
		if err := os.WriteFile(linked, []byte("linked\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(linked, summaryPath); err != nil {
			t.Fatal(err)
		}
	}})
	if run.err != nil || run.summary["overall_classification"] != "pass" {
		t.Fatalf("apply did not write its summary through a hard link: %v\n%s\nsummary=%v", run.err, run.output, run.summary)
	}
	summaryInfo, err := os.Lstat(run.summaryPath)
	if err != nil {
		t.Fatal(err)
	}
	linkedInfo, err := os.Stat(linked)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(summaryInfo, linkedInfo) {
		t.Fatalf("the summary path is no longer the hard-linked file: %v %v", summaryInfo, linkedInfo)
	}
	var linkedSummary map[string]any
	if data, err := os.ReadFile(linked); err != nil || json.Unmarshal(data, &linkedSummary) != nil || linkedSummary["overall_classification"] != "pass" {
		t.Fatalf("the hard-linked file does not hold the summary: %v %q", err, data)
	}
	if mode := linkedInfo.Mode().Perm(); mode != 0o644 {
		t.Fatalf("the hard-linked file is mode %04o, want 0644", mode)
	}
}

// Apply checks the summary's folder and the backup root with
// remote_alpha_prepare_output_dir before it runs anything: a folder planted as
// a symbolic link to another folder is refused before apply reads the unit,
// so nothing is backed up, installed, restarted or written, in the link's
// target or anywhere else. TestRemoteAlphaOutputDirCallsCheckTheFoldersTheyWrite
// pins only each call's text and count; this test fails when a call moves
// after apply's first write (#120 check 03, mutant K6).
func TestRemoteAlphaESBinaryDeploymentApplyChecksItsFoldersBeforeItWrites(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		// summaryFolder is the run's summary folder (see
		// esBinaryDeploymentApplyOptions).
		summaryFolder string
		// planted picks the folder that becomes the link.
		planted func(summaryFolder, backupRoot string) string
	}{
		{name: "the summary's folder", summaryFolder: "summary", planted: func(summaryFolder, _ string) string { return summaryFolder }},
		{name: "the backup root", planted: func(_, backupRoot string) string { return backupRoot }},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			victim := t.TempDir()
			var link string
			run := runESBinaryDeploymentApplyWith(t, esBinaryDeploymentApplyOptions{waitSeconds: "5", summaryFolder: tc.summaryFolder, plant: func(summaryFolder, backupRoot string) {
				link = tc.planted(summaryFolder, backupRoot)
				if err := os.Symlink(victim, link); err != nil {
					t.Fatal(err)
				}
			}})
			if run.err == nil {
				t.Fatalf("apply passed with %s planted as a symbolic link:\n%s", link, run.output)
			}
			want := "remote alpha output folder: " + link + " is not a directory or is a symbolic link"
			if !strings.Contains(string(run.output), want) {
				t.Fatalf("apply did not refuse the planted folder:\n%s\nwant %q", run.output, want)
			}
			requireEmptyDir(t, victim)
			if len(run.calls) != 0 {
				t.Fatalf("apply ran before it refused the planted folder: %q", run.calls)
			}
			if got := readIfExists(run.fixture.ConfigCheckLog); got != "<missing>" {
				t.Fatalf("a payload config check ran before apply refused the planted folder: %q", got)
			}
			for path, want := range map[string]string{
				run.fixture.LiveESBinaryPath: "old es live binary\n",
				run.fixture.LiveRuntimePath:  "old runtime live binary\n",
			} {
				if got := readIfExists(path); got != want {
					t.Fatalf("%s changed: %q, want %q", path, got, want)
				}
			}
			if run.summary != nil {
				t.Fatalf("apply wrote a summary: %v", run.summary)
			}
			if entries, err := os.ReadDir(run.backupRoot); err == nil && len(entries) != 0 {
				t.Fatalf("apply wrote a backup: %v", entries)
			} else if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
		})
	}
}

// The health wait a test may set is a whole number of seconds up to the
// tool's own 60: anything else is refused before apply installs or
// restarts anything.
func TestRemoteAlphaESBinaryDeploymentRefusesAHealthWaitOverItsLimit(t *testing.T) {
	t.Parallel()
	for _, value := range []string{"61", "1000", "abc", "-1", "1.5", "' 5'"} {
		value := value
		t.Run(value, func(t *testing.T) {
			t.Parallel()
			run := runESBinaryDeploymentApply(t, value, nil)
			if run.err == nil || !strings.Contains(string(run.output), "remote alpha ES binary deployment: the health wait must be a whole number of seconds from 0 to 60") {
				t.Fatalf("apply did not refuse the health wait %s: %v\n%s", value, run.err, run.output)
			}
			if run.summary != nil || len(run.calls) != 0 {
				t.Fatalf("apply went ahead: summary=%v calls=%q", run.summary, run.calls)
			}
			if live, _ := os.ReadFile(run.fixture.LiveESBinaryPath); string(live) != "old es live binary\n" {
				t.Fatalf("apply installed the es binary: %q", live)
			}
		})
	}
	run := runESBinaryDeploymentApply(t, "60", nil)
	if run.err != nil || nestedMap(t, nestedMap(t, run.summary, "post_apply_validation"), "health")["wait_limit_seconds"] != float64(60) {
		t.Fatalf("apply refused or ignored the health wait 60: %v\n%s\nsummary=%v", run.err, run.output, run.summary)
	}
}

// The documented operator surface is the wrapper, run as a program
// (`scripts/remote_alpha_deploy_es_binaries.sh --ssh-target <user@host>`):
// box run 58's first kit stopped with exit status 126 because git tracked
// it as 100644. Its internal script is a library the wrapper sources.
func TestRemoteAlphaESBinaryDeploymentWrapperRunsAsAProgram(t *testing.T) {
	t.Parallel()
	wrapper := repoPath("scripts/remote_alpha_deploy_es_binaries.sh")
	cmd := exec.Command(wrapper, "--help")
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	output, err := cmd.CombinedOutput()
	if _, exited := err.(*exec.ExitError); err != nil && !exited {
		t.Fatalf("the wrapper does not run as a program: %v", err)
	}
	if !strings.Contains(string(output), "Usage:\n  scripts/remote_alpha_deploy_es_binaries.sh --ssh-target <user@host>\n") {
		t.Fatalf("the wrapper did not print its usage: %v\n%s", err, output)
	}
}

func TestRemoteAlphaESBinaryDeploymentBlocksWhenServicePostureIsNotAccepted(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	fixture := setupESBinaryDeploymentFixture(t, tmpDir)
	setupFakeESBinaryDeploymentCommands(t, fakeBin, fixture)

	// The summary path is in the test's folder, as in
	// TestRemoteAlphaESBinaryDeploymentCheckOnlyIsDefaultAndNonMutating: the
	// default one under /var/tmp is shared by every user of the machine, and
	// a folder a normal user's run left there made this test pass as root
	// for that folder's refusal, not the posture's (re-check 24, O24-1).
	summaryPath := filepath.Join(tmpDir, "summary", "es-binary-deployment-summary.json")
	shellBody := esBinaryDeploymentExpectedSliceShell(fixture) + fmt.Sprintf(`
remote_alpha_deploy_es_binaries_main --summary-path %q
`, summaryPath)
	output, err := runSourcedESBinaryDeploymentHelper(
		t,
		envWithPath(
			fakeBin,
			"REMOTE_ALPHA_TEST_SYSTEMCTL_ACTIVE_STATE=active",
			"REMOTE_ALPHA_TEST_SYSTEMCTL_SUB_STATE=running",
			"REMOTE_ALPHA_TEST_SYSTEMCTL_USER=root",
			"REMOTE_ALPHA_TEST_SYSTEMCTL_GROUP=root",
		),
		shellBody,
	)
	if err == nil {
		t.Fatalf("expected helper to fail when service posture is not the current supported es:es posture, output=%s", string(output))
	}
	// It fails for the posture, and for nothing else.
	const want = "service identity is not the current supported binary-deployment posture: expected es:es, got root:root"
	payload := parseESBinaryDeploymentOutput(t, output)
	blockers, _ := payload["blockers"].([]any)
	if len(blockers) != 1 {
		t.Fatalf("expected the service posture as the only blocker, got %v\noutput=%s", payload["blockers"], output)
	}
	blocker, _ := blockers[0].(map[string]any)
	if blocker["scope"] != "service_posture" || blocker["summary"] != want {
		t.Fatalf("expected the blocker %q, got %v", want, blocker)
	}
	if _, err := os.Stat(summaryPath); !os.IsNotExist(err) {
		t.Fatalf("check-only wrote %s (stat: %v)", summaryPath, err)
	}
}

// TestRemoteAlphaESBinaryDeploymentStopsOnAConfigTheNewBinariesRefuse: the
// ES, AGS and EGS of the payload's tree refuse a config the running ones
// accepted, such as one still on the repository's published signing keys
// (.docs/system_overview/contracts.md, section 3B). When any of the three
// config checks refuses its config, check-only names it as a blocker, and
// apply installs nothing and restarts nothing. A payload without its config
// checks is refused the same way.
func TestRemoteAlphaESBinaryDeploymentStopsOnAConfigTheNewBinariesRefuse(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		setup func(t *testing.T, f esBinaryDeploymentFixture)
		scope string
		want  string
	}{}
	for _, c := range esBinaryDeploymentConfigChecks {
		c := c
		service := strings.TrimSuffix(c.config, ".json")
		cases = append(cases, struct {
			name  string
			setup func(t *testing.T, f esBinaryDeploymentFixture)
			scope string
			want  string
		}{"the new " + service + " refuses " + c.config, func(t *testing.T, f esBinaryDeploymentFixture) {
			if err := os.WriteFile(filepath.Join(filepath.Dir(f.ConfigPath), c.config+".refuse"), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}, service + "_config_check", "the new " + service + " would refuse " + string(filepath.Separator) + filepath.Join("config", c.config) +
			", so nothing is installed: " + service + " config refused: decode config: the test refuses it"})
	}
	cases = append(cases, struct {
		name  string
		setup func(t *testing.T, f esBinaryDeploymentFixture)
		scope string
		want  string
	}{"the payload has no AGS config check", func(t *testing.T, f esBinaryDeploymentFixture) {
		if err := os.Remove(filepath.Join(f.PayloadDir, "agsconfigcheck")); err != nil {
			t.Fatal(err)
		}
	}, "local_payload", "staged payload config checks are missing from the sealed helper payload directory: agsconfigcheck"})

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, mode := range []string{"check-only", "apply"} {
				tmpDir := t.TempDir()
				fakeBin := filepath.Join(tmpDir, "bin")
				if err := os.MkdirAll(fakeBin, 0o755); err != nil {
					t.Fatal(err)
				}
				fixture := setupESBinaryDeploymentFixture(t, tmpDir)
				setupFakeESBinaryDeploymentCommands(t, fakeBin, fixture)
				tc.setup(t, fixture)
				// Both modes get a summary path in the test's folder: the
				// default one is under /var/tmp, which macOS reaches through
				// a symbolic link that the output folder check refuses.
				summaryPath := filepath.Join(tmpDir, "apply-summary.json")
				args := fmt.Sprintf("--summary-path %q", summaryPath)
				if mode == "apply" {
					args = "--apply " + args
				}
				output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(fakeBin,
					"REMOTE_ALPHA_TEST_MUTATION_LOG_PATH="+fixture.MutationLogPath,
					"REMOTE_ALPHA_TEST_BACKUP_ROOT="+filepath.Join(tmpDir, "backup-root"),
				), esBinaryDeploymentExpectedSliceShell(fixture)+"remote_alpha_deploy_es_binaries_main "+args+"\n")
				if err == nil {
					t.Fatalf("%s passed with a config the new binaries refuse:\n%s", mode, output)
				}
				report := output
				if mode == "apply" {
					if report, err = os.ReadFile(summaryPath); err != nil {
						t.Fatalf("apply wrote no summary: %v\n%s", err, output)
					}
				}
				payload := parseESBinaryDeploymentOutput(t, report)
				found := false
				for _, raw := range payload["blockers"].([]any) {
					blocker := raw.(map[string]any)
					summary := strings.Replace(fmt.Sprint(blocker["summary"]), tmpDir, "", 1)
					if blocker["scope"] == tc.scope && strings.Contains(summary, tc.want) {
						found = true
					}
				}
				if !found {
					t.Fatalf("%s: no %s blocker saying %q in %v", mode, tc.scope, tc.want, payload["blockers"])
				}
				if live, _ := os.ReadFile(fixture.LiveESBinaryPath); string(live) != "old es live binary\n" {
					t.Fatalf("%s installed the es binary: %q", mode, live)
				}
				if live, _ := os.ReadFile(fixture.LiveRuntimePath); string(live) != "old runtime live binary\n" {
					t.Fatalf("%s installed the runtime support binary: %q", mode, live)
				}
				if _, err := os.Stat(fixture.MutationLogPath); !os.IsNotExist(err) {
					t.Fatalf("%s restarted the service: %s", mode, readIfExists(fixture.MutationLogPath))
				}
				if backups, _ := filepath.Glob(filepath.Join(tmpDir, "backup-root", "es-binary-deployment-*")); len(backups) != 0 {
					t.Fatalf("%s made a backup: %v", mode, backups)
				}
			}
		})
	}
}

// runESBinaryDeploymentCheckOnly runs the deployment in check-only mode
// after mutate has changed the fixture, and returns its report.
func runESBinaryDeploymentCheckOnly(t *testing.T, mutate func(t *testing.T, f esBinaryDeploymentFixture), extraEnv ...string) map[string]any {
	t.Helper()
	return runESBinaryDeploymentCheckOnlyWith(t, func(f esBinaryDeploymentFixture) []string {
		mutate(t, f)
		return extraEnv
	})
}

// runESBinaryDeploymentCheckOnlyWith is runESBinaryDeploymentCheckOnly with
// an environment that may name the fixture's paths.
func runESBinaryDeploymentCheckOnlyWith(t *testing.T, prepare func(f esBinaryDeploymentFixture) []string) map[string]any {
	t.Helper()
	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatal(err)
	}
	fixture := setupESBinaryDeploymentFixture(t, tmpDir)
	setupFakeESBinaryDeploymentCommands(t, fakeBin, fixture)
	extraEnv := prepare(fixture)
	summaryPath := filepath.Join(tmpDir, "check-summary.json")
	output, _ := runSourcedESBinaryDeploymentHelper(t, envWithPath(fakeBin, extraEnv...),
		esBinaryDeploymentExpectedSliceShell(fixture)+fmt.Sprintf("remote_alpha_deploy_es_binaries_main --summary-path %q\n", summaryPath))
	return parseESBinaryDeploymentOutput(t, output)
}

// A staged config check that is there but cannot start is a blocker, not a
// pass (Sonnet shadow audit D08; a check missing from the payload is
// another branch, tested above), and the blocker says what to do next.
func TestRemoteAlphaESBinaryDeploymentConfigCheckThatCannotRunIsABlocker(t *testing.T) {
	t.Parallel()
	payload := runESBinaryDeploymentCheckOnly(t, func(t *testing.T, f esBinaryDeploymentFixture) {
		script := []byte("not a program the kernel can start\n")
		if err := os.WriteFile(filepath.Join(f.PayloadDir, "agsconfigcheck"), script, 0o755); err != nil {
			t.Fatal(err)
		}
		rewriteESBinaryDeploymentProvenance(t, f)
	})
	ags := nestedMap(t, nestedMap(t, nestedMap(t, payload, "validation"), "config_checks"), "ags")
	summary := fmt.Sprint(ags["summary"])
	if ags["classification"] != "blocker" ||
		!strings.Contains(summary, "the config check agsconfigcheck could not run") ||
		!strings.Contains(summary, "then run again") {
		t.Fatalf("a config check that cannot start is not a blocker that says what to do next: %v", ags)
	}
}

// The staged config checks run with an environment of their own, not the
// caller's (Sonnet shadow audit D05): a check that fails when a variable of
// the caller is set must still pass.
func TestRemoteAlphaESBinaryDeploymentConfigChecksDoNotSeeTheCallersEnvironment(t *testing.T) {
	t.Parallel()
	payload := runESBinaryDeploymentCheckOnly(t, func(t *testing.T, f esBinaryDeploymentFixture) {
		script := "#!/bin/sh\nif [ -n \"${DEPLOYMENT_TEST_CALLER_VARIABLE:-}\" ]; then echo \"saw the caller's environment\" >&2; exit 1; fi\nexit 0\n"
		if err := os.WriteFile(filepath.Join(f.PayloadDir, "esconfigcheck"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		rewriteESBinaryDeploymentProvenance(t, f)
	}, "DEPLOYMENT_TEST_CALLER_VARIABLE=1")
	es := nestedMap(t, nestedMap(t, nestedMap(t, payload, "validation"), "config_checks"), "es")
	if es["classification"] != "pass" {
		t.Fatalf("the config check saw the caller's environment: %v", es)
	}
}

// A staged config check that a signal ends gave no verdict: a blocker that
// says so, not a pass and not a refusal of the config (red-team RT10-9 D09
// and its note on the wording).
func TestRemoteAlphaESBinaryDeploymentConfigCheckEndedByASignalIsABlocker(t *testing.T) {
	t.Parallel()
	payload := runESBinaryDeploymentCheckOnly(t, func(t *testing.T, f esBinaryDeploymentFixture) {
		if err := os.WriteFile(filepath.Join(f.PayloadDir, "egsconfigcheck"), []byte("#!/bin/sh\nkill -9 $$\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		rewriteESBinaryDeploymentProvenance(t, f)
	})
	egs := nestedMap(t, nestedMap(t, nestedMap(t, payload, "validation"), "config_checks"), "egs")
	if egs["classification"] != "blocker" || !strings.Contains(fmt.Sprint(egs["summary"]), "the config check egsconfigcheck was ended by signal 9, so nothing is installed") {
		t.Fatalf("a config check ended by a signal: %v", egs)
	}
}

// The unit must start exactly the pinned binary with the pinned config, or
// the config checks judge a file ES does not read (red-team RT10-8): a
// second -config, a config path that only contains the pinned one, systemd's
// @ prefix running another program, two ExecStart lines, and a line not in
// systemctl show's form are each a service_posture blocker. The forms ES
// reads the same way pass.
func TestRemoteAlphaESBinaryDeploymentRequiresTheExactExecStart(t *testing.T) {
	t.Parallel()
	show := func(path, argv string) string {
		return "ExecStart={ path=" + path + " ; argv[]=" + argv + " ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
	}
	posture := func(t *testing.T, line func(f esBinaryDeploymentFixture) string) map[string]any {
		t.Helper()
		payload := runESBinaryDeploymentCheckOnlyWith(t, func(f esBinaryDeploymentFixture) []string {
			return []string{"REMOTE_ALPHA_TEST_SYSTEMCTL_EXEC_START=" + line(f)}
		})
		return nestedMap(t, nestedMap(t, payload, "validation"), "es_service_posture")
	}
	for _, tc := range []struct {
		name    string
		line    func(f esBinaryDeploymentFixture) string
		refused bool
	}{
		{"the pinned binary and config", func(f esBinaryDeploymentFixture) string {
			return show(f.LiveESBinaryPath, f.LiveESBinaryPath+" -config "+f.ConfigPath)
		}, false},
		{"--config=", func(f esBinaryDeploymentFixture) string {
			return show(f.LiveESBinaryPath, f.LiveESBinaryPath+" --config="+f.ConfigPath)
		}, false},
		{"a second -config", func(f esBinaryDeploymentFixture) string {
			return show(f.LiveESBinaryPath, f.LiveESBinaryPath+" -config "+f.ConfigPath+" -config /nonexistent/second.json")
		}, true},
		{"a config path that contains the pinned one", func(f esBinaryDeploymentFixture) string {
			return show(f.LiveESBinaryPath, f.LiveESBinaryPath+" -config "+f.ConfigPath+".d/es.json")
		}, true},
		{"another program under the binary's name", func(f esBinaryDeploymentFixture) string {
			return show("/opt/other/es", f.LiveESBinaryPath+" -config "+f.ConfigPath)
		}, true},
		{"two ExecStart lines", func(f esBinaryDeploymentFixture) string {
			l := show(f.LiveESBinaryPath, f.LiveESBinaryPath+" -config "+f.ConfigPath)
			return l + "\n" + l
		}, true},
		{"a line not in systemctl show's form", func(f esBinaryDeploymentFixture) string {
			return "ExecStart=" + f.LiveESBinaryPath + " -config " + f.ConfigPath
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := posture(t, tc.line)
			blocked := got["classification"] == "blocker" && strings.Contains(fmt.Sprint(got["summary"]), "ExecStart")
			if blocked != tc.refused {
				t.Fatalf("service posture %v, want refused=%v", got, tc.refused)
			}
		})
	}
}

// Root on the box builds nothing (O93-4 of the AGS upgrade's audits): a
// helper run without a staged payload is the blocker local_payload, which
// names the stage step, even from a tree that holds cmd/es and
// cmd/es-runtime-support, from which the helper once built the payload as
// root with whatever go and environment root had. No go runs.
func TestRemoteAlphaESBinaryDeploymentWithoutAStagedPayloadBuildsNothing(t *testing.T) {
	t.Parallel()
	goRan := ""
	payload := runESBinaryDeploymentCheckOnlyWith(t, func(f esBinaryDeploymentFixture) []string {
		for _, name := range []string{"es", "es-runtime-support"} {
			if err := os.Remove(filepath.Join(f.PayloadDir, name)); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(f.RepoRoot, "cmd", name), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		goBin := filepath.Join(filepath.Dir(f.RepoRoot), "go-bin")
		if err := os.Mkdir(goBin, 0o755); err != nil {
			t.Fatal(err)
		}
		goRan = filepath.Join(filepath.Dir(f.RepoRoot), "go-ran")
		writeExecutable(t, goBin, "go", fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$*\" >> %q\necho 'go version go1.26.12 linux/amd64'\n", goRan))
		return []string{"PATH=" + goBin + string(os.PathListSeparator) + filepath.Join(filepath.Dir(f.RepoRoot), "bin") +
			string(os.PathListSeparator) + os.Getenv("PATH")}
	})
	found := false
	for _, raw := range payload["blockers"].([]any) {
		blocker := raw.(map[string]any)
		if blocker["scope"] == "local_payload" && strings.Contains(fmt.Sprint(blocker["summary"]),
			"staged payload binaries are missing from the sealed helper payload directory; root on the box builds nothing") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no local_payload blocker for the missing payload in %v", payload["blockers"])
	}
	if _, err := os.Lstat(goRan); !os.IsNotExist(err) {
		t.Fatalf("the helper ran go: %s", readIfExists(goRan))
	}
}
