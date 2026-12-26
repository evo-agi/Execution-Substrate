package scripts_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const tempFolderCleanupException = "scripts/internal/remote_alpha_normal_shell_runtime_image_check.sh"

type tempFolderCleanupResult struct {
	stdout   string
	stderr   string
	exitCode int
	checks   map[string]string
}

type tempFolderCleanupHelper struct {
	name  string
	setup func(t *testing.T) (func(*testing.T, string) tempFolderCleanupResult, func(*testing.T, tempFolderCleanupResult))
}

func runTempFolderCleanupCommand(t *testing.T, env []string, command string, args ...string) tempFolderCleanupResult {
	t.Helper()
	cmd := exec.Command(command, args...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	result := tempFolderCleanupResult{
		stdout: stdout.String(),
		stderr: stderr.String(),
		checks: map[string]string{},
	}
	if err == nil {
		return result
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("run %s %v: %v", command, args, err)
	}
	result.exitCode = exitErr.ExitCode()
	return result
}

func runTempFolderCleanupSourced(t *testing.T, env []string, helperPath, body string) tempFolderCleanupResult {
	t.Helper()
	script := fmt.Sprintf("set -euo pipefail\nsource %q\n%s\n", helperPath, body)
	return runTempFolderCleanupCommand(t, env, "/bin/bash", "-c", script)
}

func tempFolderCleanupEnv(base []string, values ...string) []string {
	keys := map[string]bool{}
	for _, entry := range values {
		key, _, _ := strings.Cut(entry, "=")
		keys[key] = true
	}
	env := make([]string, 0, len(base)+len(values))
	for _, entry := range base {
		key, _, _ := strings.Cut(entry, "=")
		if !keys[key] {
			env = append(env, entry)
		}
	}
	return append(env, values...)
}

func makeTempFolderPath(t *testing.T, parent, rawName string) string {
	t.Helper()
	full := parent + string(os.PathSeparator) + rawName
	if err := os.MkdirAll(full, 0o755); err != nil {
		t.Fatalf("make TMPDIR %q: %v", full, err)
	}
	return full
}

func requireTempFolderCleanupEmpty(t *testing.T, dir string) {
	t.Helper()
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("TMPDIR %q is gone: %v", dir, err)
	}
	if !info.IsDir() {
		t.Fatalf("TMPDIR %q is not a folder", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read TMPDIR %q: %v", dir, err)
	}
	if len(entries) == 0 {
		return
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	t.Fatalf("TMPDIR %q still holds %q", dir, names)
}

func shellErrorMarker(output string) string {
	for _, marker := range []string{
		"syntax error",
		"unexpected EOF",
		"unbound variable",
		"bad substitution",
		"command not found",
		"cannot remove",
		"No such file or directory",
		"missing operand",
	} {
		if strings.Contains(output, marker) {
			return marker
		}
	}
	return ""
}

func requireTempFolderCleanupNoShellError(t *testing.T, result tempFolderCleanupResult) {
	t.Helper()
	if marker := shellErrorMarker(result.stderr); marker != "" {
		t.Fatalf("stderr holds shell error %q:\n%s", marker, result.stderr)
	}
}

func requireTempFolderCleanupOrdinaryRun(t *testing.T, tmpDir string, result tempFolderCleanupResult) {
	t.Helper()
	requireTempFolderCleanupEmpty(t, tmpDir)
	requireTempFolderCleanupNoShellError(t, result)
}

// writeTempFolderCleanupMktemp puts a mktemp stand-in first on PATH. On
// macOS, mktemp -d without a template ignores TMPDIR and uses
// _CS_DARWIN_USER_TEMP_DIR; GNU mktemp, which the helpers meet on their
// Linux hosts, creates the folder in TMPDIR. The stand-in makes that call
// create its folder in TMPDIR as GNU mktemp does, so the weird TMPDIR
// reaches the helper's trap here.
func writeTempFolderCleanupMktemp(t *testing.T, fakeBin string) {
	t.Helper()
	realMktemp, err := exec.LookPath("mktemp")
	if err != nil {
		t.Fatalf("find mktemp: %v", err)
	}
	script := fmt.Sprintf(`#!/bin/sh
if [ "$#" -eq 1 ] && [ "$1" = "-d" ]; then
  exec %q -d "${TMPDIR:?}/tmp.XXXXXX"
fi
exec %q "$@"
`, realMktemp, realMktemp)
	writeExecutable(t, fakeBin, "mktemp", script)
}

func setupTempFolderCleanupAGS(t *testing.T) (func(*testing.T, string) tempFolderCleanupResult, func(*testing.T, tempFolderCleanupResult)) {
	t.Helper()
	base := t.TempDir()
	fakeBin := filepath.Join(base, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	writeTempFolderCleanupMktemp(t, fakeBin)
	binaryPath := filepath.Join(base, "ags")
	configPath := filepath.Join(base, "ags.json")
	healthEnvPath := filepath.Join(base, "healthcheck.env")
	unitPath := filepath.Join(base, "ags.service")
	dropInDir := filepath.Join(base, "ags.service.d")
	dropInPath := filepath.Join(dropInDir, "10-account.conf")
	summaryPath := filepath.Join(base, "summary.json")
	setupFakeAGSHardeningCommands(t, fakeBin, unitPath, configPath, binaryPath)
	body := agsHardeningExpectedSliceShell(binaryPath, configPath, healthEnvPath, unitPath, dropInDir, dropInPath)
	body += fmt.Sprintf("set +e\n(\n  set -e\n  remote_alpha_ags_hardening_main --summary-path %q\n)\nrc=$?\nexit \"$rc\"\n", summaryPath)
	run := func(t *testing.T, tmpDir string) tempFolderCleanupResult {
		t.Helper()
		env := tempFolderCleanupEnv(envWithPath(fakeBin, "REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false"), "TMPDIR="+tmpDir)
		return runTempFolderCleanupSourced(t, env, "scripts/internal/remote_alpha_harden_ags_service.sh", body)
	}
	verify := func(t *testing.T, result tempFolderCleanupResult) {
		t.Helper()
		if result.exitCode != 1 {
			t.Fatalf("exit code = %d, want 1\nstderr=%s", result.exitCode, result.stderr)
		}
		if !strings.Contains(result.stderr, "AGS config file does not exist") {
			t.Fatalf("the helper did not reach its refusal after the trap was set:\n%s", result.stderr)
		}
	}
	return run, verify
}

func setupTempFolderCleanupARS(t *testing.T) (func(*testing.T, string) tempFolderCleanupResult, func(*testing.T, tempFolderCleanupResult)) {
	t.Helper()
	base := t.TempDir()
	fakeBin := filepath.Join(base, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	writeTempFolderCleanupMktemp(t, fakeBin)
	binaryPath := filepath.Join(base, "ars")
	configPath := filepath.Join(base, "ars.json")
	healthEnvPath := filepath.Join(base, "healthcheck.env")
	unitPath := filepath.Join(base, "ars.service")
	dropInDir := filepath.Join(base, "ars.service.d")
	dropInPath := filepath.Join(dropInDir, "10-account.conf")
	sharedTLSDir := filepath.Join(base, "shared-tls")
	tlsDir := filepath.Join(base, "ars-tls")
	agsConfigPath := filepath.Join(base, "ags.json")
	storageRootDir := filepath.Join(base, "storage")
	indexFile := filepath.Join(base, "index.json")
	summaryPath := filepath.Join(base, "summary.json")
	setupFakeARSHardeningCommands(t, fakeBin, unitPath, configPath, binaryPath, binaryPath, agsConfigPath, map[string]string{})
	body := arsHardeningExpectedSliceShell(
		binaryPath, configPath, healthEnvPath, unitPath, dropInDir, dropInPath,
		sharedTLSDir, tlsDir, agsConfigPath, storageRootDir, indexFile,
	)
	body += fmt.Sprintf("set +e\n(\n  set -e\n  remote_alpha_ars_hardening_main --summary-path %q\n)\nrc=$?\nexit \"$rc\"\n", summaryPath)
	run := func(t *testing.T, tmpDir string) tempFolderCleanupResult {
		t.Helper()
		env := tempFolderCleanupEnv(envWithPath(fakeBin, "REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false"), "TMPDIR="+tmpDir)
		return runTempFolderCleanupSourced(t, env, "scripts/internal/remote_alpha_harden_ars_service.sh", body)
	}
	verify := func(t *testing.T, result tempFolderCleanupResult) {
		t.Helper()
		if result.exitCode != 1 {
			t.Fatalf("exit code = %d, want 1\nstderr=%s", result.exitCode, result.stderr)
		}
		if !strings.Contains(result.stderr, "ARS config file does not exist") {
			t.Fatalf("the helper did not reach its refusal after the trap was set:\n%s", result.stderr)
		}
	}
	return run, verify
}

func setupTempFolderCleanupEGS(t *testing.T) (func(*testing.T, string) tempFolderCleanupResult, func(*testing.T, tempFolderCleanupResult)) {
	t.Helper()
	base := t.TempDir()
	fakeBin := filepath.Join(base, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	writeTempFolderCleanupMktemp(t, fakeBin)
	binaryPath := filepath.Join(base, "egs")
	configPath := filepath.Join(base, "egs.json")
	healthEnvPath := filepath.Join(base, "healthcheck.env")
	unitPath := filepath.Join(base, "egs.service")
	dropInDir := filepath.Join(base, "egs.service.d")
	dropInPath := filepath.Join(dropInDir, "10-account.conf")
	sharedTLSDir := filepath.Join(base, "shared-tls")
	tlsDir := filepath.Join(base, "egs-tls")
	agsConfigPath := filepath.Join(base, "ags.json")
	esConfigPath := filepath.Join(base, "es.json")
	summaryPath := filepath.Join(base, "summary.json")
	setupFakeEGSHardeningCommands(
		t, fakeBin, unitPath, configPath, binaryPath, binaryPath, agsConfigPath,
		binaryPath, agsConfigPath, "egs", "egs:x:993:", nil, map[string]string{},
	)
	body := egsHardeningExpectedSliceShell(
		binaryPath, configPath, healthEnvPath, unitPath, dropInDir, dropInPath,
		sharedTLSDir, tlsDir, agsConfigPath, esConfigPath,
	)
	body += fmt.Sprintf("set +e\n(\n  set -e\n  remote_alpha_egs_hardening_main --summary-path %q\n)\nrc=$?\nexit \"$rc\"\n", summaryPath)
	run := func(t *testing.T, tmpDir string) tempFolderCleanupResult {
		t.Helper()
		env := tempFolderCleanupEnv(envWithPath(fakeBin, "REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false"), "TMPDIR="+tmpDir)
		return runTempFolderCleanupSourced(t, env, "scripts/internal/remote_alpha_harden_egs_service.sh", body)
	}
	verify := func(t *testing.T, result tempFolderCleanupResult) {
		t.Helper()
		if result.exitCode != 1 {
			t.Fatalf("exit code = %d, want 1\nstderr=%s", result.exitCode, result.stderr)
		}
		if !strings.Contains(result.stderr, "EGS config file does not exist") {
			t.Fatalf("the helper did not reach its refusal after the trap was set:\n%s", result.stderr)
		}
	}
	return run, verify
}

func setupTempFolderCleanupPrepareESConfigTLS(t *testing.T) (func(*testing.T, string) tempFolderCleanupResult, func(*testing.T, tempFolderCleanupResult)) {
	t.Helper()
	base := t.TempDir()
	fakeBin := filepath.Join(base, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	writeTempFolderCleanupMktemp(t, fakeBin)
	binaryPath := filepath.Join(base, "es")
	configPath := filepath.Join(base, "es.json")
	healthEnvPath := filepath.Join(base, "healthcheck.env")
	unitPath := filepath.Join(base, "es.service")
	agsBinaryPath := filepath.Join(base, "ags")
	agsConfigPath := filepath.Join(base, "ags.json")
	arsBinaryPath := filepath.Join(base, "ars")
	arsConfigPath := filepath.Join(base, "ars.json")
	egsBinaryPath := filepath.Join(base, "egs")
	egsConfigPath := filepath.Join(base, "egs.json")
	tlsDir := filepath.Join(base, "es-tls")
	summaryPath := filepath.Join(base, "summary.json")
	setupFakeESConfigTLSPrepCommands(
		t, fakeBin, unitPath, configPath, binaryPath, agsBinaryPath, agsConfigPath,
		arsBinaryPath, arsConfigPath, egsBinaryPath, egsConfigPath,
		"es", "ds adm wheel", map[string]string{},
	)
	body := esConfigTLSPrepExpectedSliceShell(binaryPath, configPath, healthEnvPath, unitPath, tlsDir)
	body += fmt.Sprintf("set +e\n(\n  set -e\n  remote_alpha_es_config_tls_prep_main --check-only --summary-path %q\n)\nrc=$?\nexit \"$rc\"\n", summaryPath)
	run := func(t *testing.T, tmpDir string) tempFolderCleanupResult {
		t.Helper()
		env := tempFolderCleanupEnv(envWithPath(fakeBin, "REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false"), "TMPDIR="+tmpDir)
		return runTempFolderCleanupSourced(t, env, "scripts/internal/remote_alpha_prepare_es_config_tls.sh", body)
	}
	verify := func(t *testing.T, result tempFolderCleanupResult) {
		t.Helper()
		if result.exitCode != 1 {
			t.Fatalf("exit code = %d, want 1\nstderr=%s", result.exitCode, result.stderr)
		}
		if !strings.Contains(result.stderr, "ES config file does not exist") {
			t.Fatalf("the helper did not reach its refusal after the trap was set:\n%s", result.stderr)
		}
	}
	return run, verify
}

func setupTempFolderCleanupDeployESBinaries(t *testing.T) (func(*testing.T, string) tempFolderCleanupResult, func(*testing.T, tempFolderCleanupResult)) {
	t.Helper()
	base := t.TempDir()
	fakeBin := filepath.Join(base, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	writeTempFolderCleanupMktemp(t, fakeBin)
	for _, name := range []string{"ssh", "scp", "git", "go"} {
		writeExecutable(t, fakeBin, name, "#!/bin/sh\nexit 0\n")
	}
	body := `remote_alpha_deploy_es_binaries_stage_make_local_upload_tree() {
  return 1
}
set +e
(
  set -e
  remote_alpha_deploy_es_binaries_stage_main --ssh-target fake-target --run-id cleanup-test --output-dir %q
)
rc=$?
exit "$rc"
`
	run := func(t *testing.T, tmpDir string) tempFolderCleanupResult {
		t.Helper()
		outputDir := filepath.Join(t.TempDir(), "output")
		rowBody := fmt.Sprintf(body, outputDir)
		env := tempFolderCleanupEnv(envWithPath(fakeBin), "TMPDIR="+tmpDir)
		result := runTempFolderCleanupSourced(t, env, "scripts/internal/remote_alpha_deploy_es_binaries.sh", rowBody)
		result.checks["staging_record"] = filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName)
		return result
	}
	verify := func(t *testing.T, result tempFolderCleanupResult) {
		t.Helper()
		if result.exitCode != 1 {
			t.Fatalf("exit code = %d, want 1\nstderr=%s", result.exitCode, result.stderr)
		}
		data, err := os.ReadFile(result.checks["staging_record"])
		if err != nil {
			t.Fatalf("the staging record was not written on the way out: %v", err)
		}
		var payload map[string]any
		if err := json.Unmarshal(data, &payload); err != nil {
			t.Fatalf("decode staging record: %v", err)
		}
		if payload["wrapper_tooling_error"] != true {
			t.Fatalf("staging record wrapper_tooling_error = %v, want true", payload["wrapper_tooling_error"])
		}
	}
	return run, verify
}

func setupTempFolderCleanupHostFirewallFakes(t *testing.T) string {
	t.Helper()
	fakeBin := t.TempDir()
	writeTempFolderCleanupMktemp(t, fakeBin)
	writeExecutable(t, fakeBin, "id", "#!/bin/sh\nif [ \"$1\" = \"-u\" ]; then echo 0; exit 0; fi\nexec /usr/bin/id \"$@\"\n")
	writeExecutable(t, fakeBin, "nft", "#!/bin/sh\nexit 0\n")
	writeExecutable(t, fakeBin, "ip", "#!/bin/sh\nexit 0\n")
	writeExecutable(t, fakeBin, "nsenter", "#!/bin/sh\nexit 0\n")
	writeExecutable(t, fakeBin, "docker", `#!/bin/sh
if [ -n "${TEMP_FOLDER_CLEANUP_DOCKER_LOG:-}" ]; then
  printf '%s\n' "$*" >> "${TEMP_FOLDER_CLEANUP_DOCKER_LOG}"
fi
case "$1" in
  image)
    exit 0
    ;;
  run)
    echo "fake docker: refusing probe container" >&2
    exit 1
    ;;
esac
exit 0
`)
	return fakeBin
}

func requireHostFirewallContainerRemoval(t *testing.T, logPath string) {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read docker log: %v", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 4 {
			continue
		}
		if fields[0] != "rm" || fields[1] != "-f" {
			continue
		}
		if !strings.HasPrefix(fields[2], "es-host-firewall-probe-") || !strings.HasSuffix(fields[2], "-a") {
			continue
		}
		if !strings.HasSuffix(fields[3], "-b") {
			continue
		}
		if strings.TrimSuffix(fields[2], "-a") != strings.TrimSuffix(fields[3], "-b") {
			continue
		}
		return
	}
	t.Fatalf("docker did not remove both probe containers:\n%s", data)
}

func setupTempFolderCleanupHostFirewall(t *testing.T) (func(*testing.T, string) tempFolderCleanupResult, func(*testing.T, tempFolderCleanupResult)) {
	t.Helper()
	fakeBin := setupTempFolderCleanupHostFirewallFakes(t)
	baseEnv := hostFirewallBaseEnv(t, fakeBin,
		"REMOTE_ALPHA_HOST_FIREWALL_PROBE_IMAGE=alpine:3.20",
		"REMOTE_ALPHA_HOST_FIREWALL_PROBE_LAN_ADDRESS=192.0.2.1",
		"REMOTE_ALPHA_HOST_FIREWALL_PROBE_LAN_GATEWAY=-",
	)
	run := func(t *testing.T, tmpDir string) tempFolderCleanupResult {
		t.Helper()
		logPath := filepath.Join(t.TempDir(), "docker.log")
		env := tempFolderCleanupEnv(baseEnv, "TMPDIR="+tmpDir, "TEMP_FOLDER_CLEANUP_DOCKER_LOG="+logPath)
		result := runTempFolderCleanupCommand(t, env, "/bin/bash", remoteAlphaHostFirewallScript(), "--probe")
		result.checks["docker_log"] = logPath
		return result
	}
	verify := func(t *testing.T, result tempFolderCleanupResult) {
		t.Helper()
		if result.exitCode != 1 {
			t.Fatalf("exit code = %d, want 1\nstderr=%s", result.exitCode, result.stderr)
		}
		if !strings.Contains(result.stderr, "could not start probe container ") {
			t.Fatalf("the probe did not reach its refusal after the trap was set:\n%s", result.stderr)
		}
		requireHostFirewallContainerRemoval(t, result.checks["docker_log"])
	}
	return run, verify
}

func setupTempFolderCleanupMigrateVaultServiceUser(t *testing.T) (func(*testing.T, string) tempFolderCleanupResult, func(*testing.T, tempFolderCleanupResult)) {
	t.Helper()
	base := t.TempDir()
	fakeBin := filepath.Join(base, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	writeTempFolderCleanupMktemp(t, fakeBin)
	fixture := setupVaultServiceUserMigrationFixture(t, base)
	mutationLog := filepath.Join(base, "mutations.log")
	setupFakeVaultServiceUserMigrationCommands(t, fakeBin, fakeVaultServiceUserAccount{
		Present:   true,
		UID:       os.Getuid(),
		GID:       os.Getgid(),
		GroupName: "vault",
	}, fixture, mutationLog)
	run := func(t *testing.T, tmpDir string) tempFolderCleanupResult {
		t.Helper()
		summaryPath := filepath.Join(t.TempDir(), "summary.json")
		artifactRoot := filepath.Join(t.TempDir(), "artifact-root")
		body := fmt.Sprintf("remote_alpha_migrate_vault_service_user_default_artifact_root=%q\n", artifactRoot)
		body += "set +e\n(\n  set -e\n"
		body += fmt.Sprintf(
			"  remote_alpha_migrate_vault_service_user_main --summary-path %q --es-config-path %q --healthcheck-env-path %q\n",
			summaryPath, fixture.ESConfigPath, fixture.HealthEnvPath,
		)
		body += ")\nrc=$?\nexit \"$rc\"\n"
		env := tempFolderCleanupEnv(envWithPath(fakeBin, "REMOTE_ALPHA_TEST_MUTATION_LOG_PATH="+mutationLog), "TMPDIR="+tmpDir)
		result := runTempFolderCleanupSourced(t, env, "scripts/internal/remote_alpha_migrate_vault_service_user.sh", body)
		result.checks["summary_path"] = summaryPath
		return result
	}
	verify := func(t *testing.T, result tempFolderCleanupResult) {
		t.Helper()
		if result.exitCode != 0 {
			t.Fatalf("exit code = %d, want 0\nstderr=%s", result.exitCode, result.stderr)
		}
		summaryPath := result.checks["summary_path"]
		if strings.TrimSpace(result.stdout) != summaryPath {
			t.Fatalf("stdout = %q, want %q", result.stdout, summaryPath)
		}
		if _, err := os.Stat(summaryPath); err != nil {
			t.Fatalf("summary was not written: %v", err)
		}
	}
	return run, verify
}

func setupTempFolderCleanupVaultWorkloadAuthCheck(t *testing.T) (func(*testing.T, string) tempFolderCleanupResult, func(*testing.T, tempFolderCleanupResult)) {
	t.Helper()
	base := t.TempDir()
	fakeBin := filepath.Join(base, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	writeTempFolderCleanupMktemp(t, fakeBin)
	jwt := buildJWT(t, "spiffe://execution.internal/workload", []string{"vault"})
	server, _, ca := startFakeVault(
		t, jwt, false, remoteAlphaDefaultProofReadPath,
		remoteAlphaDefaultProofRuntimeSecretPath, remoteAlphaDefaultProofRuntimeSecretField,
	)
	configPath := filepath.Join(base, "workload-zone-vault-config.json")
	writeWorkloadZoneConfig(t, configPath, server.URL, "jwt", "service_execution", "vault", ca)
	run := func(t *testing.T, tmpDir string) tempFolderCleanupResult {
		t.Helper()
		summaryPath := filepath.Join(t.TempDir(), "summary.json")
		body := workloadAuthStubShell + "\nset +e\n(\n  set -e\n"
		body += "  remote_alpha_vault_workload_auth_check_main\n"
		body += ")\nrc=$?\nexit \"$rc\"\n"
		env := tempFolderCleanupEnv(envWithPath(fakeBin,
			"REMOTE_ALPHA_VAULT_ADDRESS="+server.URL,
			"REMOTE_ALPHA_WORKLOAD_ZONE_CONFIG_PATH="+configPath,
			"REMOTE_ALPHA_SUMMARY_PATH="+summaryPath,
			"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false",
			"REMOTE_ALPHA_TEST_RAW_SPIRE_SOCKET_ACCESS_DS=false",
			"REMOTE_ALPHA_TEST_RAW_SPIRE_SOCKET_ACCESS_UID_10000=false",
			"STUB_JWT="+jwt,
			"STUB_LISTENER="+strings.TrimPrefix(server.URL, "https://"),
		), "TMPDIR="+tmpDir)
		result := runTempFolderCleanupSourced(t, env, "scripts/internal/remote_alpha_vault_workload_auth_check.sh", body)
		result.checks["summary_path"] = summaryPath
		return result
	}
	verify := func(t *testing.T, result tempFolderCleanupResult) {
		t.Helper()
		if result.exitCode != 0 {
			t.Fatalf("exit code = %d, want 0\nstderr=%s", result.exitCode, result.stderr)
		}
		summaryPath := result.checks["summary_path"]
		if !strings.Contains(result.stdout, "wrote "+summaryPath+"\n") {
			t.Fatalf("stdout does not name the summary %q:\n%s", summaryPath, result.stdout)
		}
		if _, err := os.Stat(summaryPath); err != nil {
			t.Fatalf("summary was not written: %v", err)
		}
	}
	return run, verify
}

func TestRemoteAlphaTempFolderCleanupForEveryHelper(t *testing.T) {
	t.Parallel()
	rows := []struct {
		name    string
		rawName string
	}{
		{"space", "tmp with space"},
		{"single_quote", "tmp'quote"},
		{"double_quote", `tmp"quote`},
		{"backslash", `tmp\backslash`},
		{"dollar_home", "tmp$HOME"},
		{"command_substitution", "tmp$(id)"},
		{"backtick", "tmp`id`"},
		{"asterisk", "tmp*glob"},
		{"semicolon", "tmp;separator"},
		{"line_break", "tmp\nline"},
	}
	helpers := []tempFolderCleanupHelper{
		{
			name:  "ags",
			setup: setupTempFolderCleanupAGS,
		},
		{
			name:  "ars",
			setup: setupTempFolderCleanupARS,
		},
		{
			name:  "egs",
			setup: setupTempFolderCleanupEGS,
		},
		{
			name:  "prepare_es_config_tls",
			setup: setupTempFolderCleanupPrepareESConfigTLS,
		},
		{
			name:  "deploy_es_binaries",
			setup: setupTempFolderCleanupDeployESBinaries,
		},
		{
			name:  "host_firewall",
			setup: setupTempFolderCleanupHostFirewall,
		},
		{
			name:  "migrate_vault_service_user",
			setup: setupTempFolderCleanupMigrateVaultServiceUser,
		},
		{
			name:  "vault_workload_auth_check",
			setup: setupTempFolderCleanupVaultWorkloadAuthCheck,
		},
	}
	for _, helper := range helpers {
		helper := helper
		t.Run(helper.name, func(t *testing.T) {
			t.Parallel()
			run, verify := helper.setup(t)
			ordinaryDir := makeTempFolderPath(t, t.TempDir(), "ordinary")
			baseline := run(t, ordinaryDir)
			requireTempFolderCleanupOrdinaryRun(t, ordinaryDir, baseline)
			verify(t, baseline)
			for _, row := range rows {
				row := row
				t.Run(row.name, func(t *testing.T) {
					parent := t.TempDir()
					dir := makeTempFolderPath(t, parent, row.rawName)
					canaryName := "sibling-canary"
					if row.name == "asterisk" {
						canaryName = "tmpCANARYglob"
					}
					canary := filepath.Join(parent, canaryName)
					if err := os.WriteFile(canary, []byte("keep\n"), 0o600); err != nil {
						t.Fatalf("write sibling canary: %v", err)
					}
					result := run(t, dir)
					requireTempFolderCleanupEmpty(t, dir)
					requireTempFolderCleanupNoShellError(t, result)
					if result.exitCode != baseline.exitCode {
						t.Fatalf("exit code = %d, want ordinary TMPDIR code %d\nstdout=%s\nstderr=%s", result.exitCode, baseline.exitCode, result.stdout, result.stderr)
					}
					verify(t, result)
					if _, err := os.Lstat(canary); err != nil {
						t.Fatalf("cleanup removed or changed a sibling of TMPDIR: %v", err)
					}
				})
			}
			t.Run("injection_markers", func(t *testing.T) {
				markerDir := t.TempDir()
				markerPath := filepath.Join(markerDir, "MARK")
				rawName := fmt.Sprintf("tmp$(touch %s) `touch %s`", markerPath, markerPath)
				dir := makeTempFolderPath(t, t.TempDir(), rawName)
				result := run(t, dir)
				if _, err := os.Lstat(markerPath); !os.IsNotExist(err) {
					t.Fatalf("cleanup ran the command substitution and made %s: %v", markerPath, err)
				}
				requireTempFolderCleanupEmpty(t, dir)
				requireTempFolderCleanupNoShellError(t, result)
				if result.exitCode != baseline.exitCode {
					t.Fatalf("exit code = %d, want ordinary TMPDIR code %d\nstdout=%s\nstderr=%s", result.exitCode, baseline.exitCode, result.stdout, result.stderr)
				}
				verify(t, result)
			})
		})
	}
}

func TestRemoteAlphaTempFolderCleanupHostFirewallClearsReturnTrap(t *testing.T) {
	t.Parallel()
	fakeBin := setupTempFolderCleanupHostFirewallFakes(t)
	baseEnv := hostFirewallBaseEnv(t, fakeBin,
		"REMOTE_ALPHA_HOST_FIREWALL_PROBE_IMAGE=alpine:3.20",
		"REMOTE_ALPHA_HOST_FIREWALL_PROBE_LAN_ADDRESS=192.0.2.1",
		"REMOTE_ALPHA_HOST_FIREWALL_PROBE_LAN_GATEWAY=-",
	)
	logPath := filepath.Join(t.TempDir(), "docker.log")
	tmpDir := makeTempFolderPath(t, t.TempDir(), "ordinary")
	env := tempFolderCleanupEnv(baseEnv, "TMPDIR="+tmpDir, "TEMP_FOLDER_CLEANUP_DOCKER_LOG="+logPath)
	body := `rc=0
remote_alpha_host_firewall_main --probe || rc=$?
if [[ -n "$(trap -p RETURN)" ]]; then
  echo "RETURN trap still set" >&2
  exit 3
fi
exit "$rc"
`
	result := runTempFolderCleanupSourced(t, env, "scripts/internal/remote_alpha_host_firewall.sh", body)
	if result.exitCode != 1 {
		t.Fatalf("exit code = %d, want 1\nstdout=%s\nstderr=%s", result.exitCode, result.stdout, result.stderr)
	}
	if strings.Contains(result.stderr, "RETURN trap still set") {
		t.Fatalf("the probe left its RETURN trap set:\n%s", result.stderr)
	}
	if !strings.Contains(result.stderr, "could not start probe container ") {
		t.Fatalf("the probe did not reach its refusal after the trap was set:\n%s", result.stderr)
	}
	requireTempFolderCleanupEmpty(t, tmpDir)
	requireHostFirewallContainerRemoval(t, logPath)
}

type tempFolderCleanupTrapEvent struct {
	pos   int
	quote byte
}

func trapActionAppend(builder *strings.Builder, quote byte, c byte) byte {
	builder.WriteByte(c)
	switch quote {
	case 0:
		if c == '\'' || c == '"' {
			return c
		}
	case '\'':
		if c == '\'' {
			return 0
		}
	case '"':
		if c == '"' {
			return 0
		}
	}
	return quote
}

func skipTrapExpansion(source string, i int) int {
	j := i + 1
	if j >= len(source) {
		return i
	}
	if source[j] == '{' {
		for j < len(source) {
			if source[j] == '}' {
				return j
			}
			j++
		}
		return len(source) - 1
	}
	if source[j] == '(' {
		depth := 0
		for j < len(source) {
			if source[j] == '(' {
				depth++
			}
			if source[j] == ')' {
				depth--
				if depth == 0 {
					return j
				}
			}
			j++
		}
		return len(source) - 1
	}
	nameStart := func(c byte) bool {
		return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	}
	nameContinue := func(c byte) bool {
		return nameStart(c) || c >= '0' && c <= '9'
	}
	if nameStart(source[j]) {
		j++
		for j < len(source) && nameContinue(source[j]) {
			j++
		}
		return j - 1
	}
	return i
}

func scanTrapActionWord(source string) ([]tempFolderCleanupTrapEvent, string) {
	var action strings.Builder
	var events []tempFolderCleanupTrapEvent
	srcQuote := byte(0)
	actQuote := byte(0)
	for i := 0; i < len(source); i++ {
		c := source[i]
		if srcQuote == 0 {
			if c == ' ' || c == '\t' || c == '\n' {
				break
			}
			if c == '\'' {
				srcQuote = '\''
				continue
			}
			if c == '"' {
				srcQuote = '"'
				continue
			}
			if c == '\\' {
				if i+1 < len(source) {
					i++
					actQuote = trapActionAppend(&action, actQuote, source[i])
				}
				continue
			}
			if c == '$' {
				events = append(events, tempFolderCleanupTrapEvent{pos: action.Len(), quote: actQuote})
				action.WriteByte(0x01)
				i = skipTrapExpansion(source, i)
				continue
			}
			actQuote = trapActionAppend(&action, actQuote, c)
			continue
		}
		if srcQuote == '\'' {
			if c == '\'' {
				srcQuote = 0
				continue
			}
			actQuote = trapActionAppend(&action, actQuote, c)
			continue
		}
		if c == '"' {
			srcQuote = 0
			continue
		}
		if c == '\\' && i+1 < len(source) {
			i++
			actQuote = trapActionAppend(&action, actQuote, source[i])
			continue
		}
		if c == '$' {
			events = append(events, tempFolderCleanupTrapEvent{pos: action.Len(), quote: actQuote})
			action.WriteByte(0x01)
			i = skipTrapExpansion(source, i)
			continue
		}
		actQuote = trapActionAppend(&action, actQuote, c)
	}
	return events, action.String()
}

func trapActionSegment(action string, pos int) string {
	isSeparator := func(c byte) bool {
		return c == ';' || c == '|' || c == '&' || c == '\n'
	}
	start := pos
	for start > 0 && !isSeparator(action[start-1]) {
		start--
	}
	end := pos
	for end < len(action) && !isSeparator(action[end]) {
		end++
	}
	return action[start:end]
}

func shellSegmentHasCommand(segment, name string) bool {
	fields := strings.FieldsFunc(segment, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_')
	})
	for _, field := range fields {
		if field == name {
			return true
		}
	}
	return false
}

func trapLinePastesQuotedVariableIntoRM(line string) bool {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "trap") {
		return false
	}
	rest := trimmed[len("trap"):]
	if rest == "" || rest[0] != ' ' && rest[0] != '\t' {
		return false
	}
	rest = strings.TrimLeft(rest, " \t")
	if rest == "" || rest[0] == '-' {
		return false
	}
	events, action := scanTrapActionWord(rest)
	for _, event := range events {
		if event.quote == 0 {
			continue
		}
		if shellSegmentHasCommand(trapActionSegment(action, event.pos), "rm") {
			return true
		}
	}
	return false
}

func TestRemoteAlphaTempFolderCleanupRefusesQuotedTrapVariableInRM(t *testing.T) {
	t.Parallel()
	patterns := []struct {
		name string
		line string
		want bool
	}{
		{"double trap single quotes", `  trap "rm -rf -- '${tmpdir}'" EXIT`, true},
		{"double trap two paths", `  trap "rm -rf -- '${tmpdir}' '${work}'" EXIT`, true},
		{
			"host firewall",
			`  trap "docker rm -f '${a}' '${b}' >/dev/null 2>&1 || true; rm -rf '${work}'; trap - RETURN" RETURN`,
			true,
		},
		{"single trap concatenated", `  trap 'rm -rf "'"${tmp_dir}"'"' EXIT`, true},
		{"deploy finalize", `  trap "finalize; rm -rf -- '${tmpdir}'" EXIT`, true},
		{"fixed literal", `  trap "rm -rf -- ${tmpdir_literal}" EXIT`, false},
		{"fixed host firewall", `  trap "docker rm -f ${a_literal} ${b_literal}; rm -rf -- ${work_literal}; trap - RETURN" RETURN`, false},
		{"deferred single quoted", `  trap 'rm -rf -- "${tmpdir:-}" 2>/dev/null || true' EXIT`, false},
		{"deferred two paths", `  trap 'rm -rf -- "${tmpdir:-}" "${work_dir:-}" 2>/dev/null || true' EXIT`, false},
		{"quoted variable outside rm", `  trap "echo '${label}'; rm -rf /tmp/only" EXIT`, false},
		{"not trap", `  echo "rm -rf '${tmpdir}'"`, false},
	}
	for _, pattern := range patterns {
		pattern := pattern
		t.Run(pattern.name, func(t *testing.T) {
			t.Parallel()
			if got := trapLinePastesQuotedVariableIntoRM(pattern.line); got != pattern.want {
				t.Fatalf("trapLinePastesQuotedVariableIntoRM(%q) = %v, want %v", pattern.line, got, pattern.want)
			}
		})
	}
}

func TestRemoteAlphaTempFolderCleanupScriptsHaveNoQuotedTrapVariableInRM(t *testing.T) {
	t.Parallel()
	root := executionSubstrateRepoRoot
	dirs := []string{
		filepath.Join(root, "scripts"),
		filepath.Join(root, "scripts", "internal"),
	}
	checked := 0
	exceptionOffends := false
	var offenders []string
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		for _, entry := range entries {
			if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".sh") {
				continue
			}
			path := filepath.Join(dir, entry.Name())
			rel, err := filepath.Rel(root, path)
			if err != nil {
				t.Fatalf("relative path of %s: %v", path, err)
			}
			rel = filepath.ToSlash(rel)
			checked++
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read %s: %v", path, err)
			}
			for index, line := range strings.Split(string(data), "\n") {
				if !trapLinePastesQuotedVariableIntoRM(line) {
					continue
				}
				if rel == tempFolderCleanupException {
					exceptionOffends = true
					continue
				}
				offenders = append(offenders, fmt.Sprintf("%s:%d: %s", rel, index+1, strings.TrimSpace(line)))
			}
		}
	}
	if checked < 70 {
		t.Fatalf("checked only %d scripts under scripts/ and scripts/internal/; the walk would check nothing", checked)
	}
	if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(tempFolderCleanupException))); err != nil {
		t.Fatalf("the exception %s is gone: remove it from this test: %v", tempFolderCleanupException, err)
	}
	if !exceptionOffends {
		t.Fatalf("the exception %s no longer has a trap line pasting a quoted variable into rm: remove it from this test", tempFolderCleanupException)
	}
	for _, offender := range offenders {
		t.Errorf("trap line pastes a quoted variable into rm; quote it with printf '%%q' and use the fixed path: %s", offender)
	}
}
