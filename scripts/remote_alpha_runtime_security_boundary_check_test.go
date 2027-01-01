package scripts_test

import (
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const defaultFakeNomadExecStart = "{ path=/usr/bin/nomad ; argv[]=/usr/bin/nomad agent -config=/etc/nomad.d ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"

func runRemoteRuntimeSecurityBoundaryCheckScript(t *testing.T, env []string, args ...string) ([]byte, error) {
	t.Helper()

	scriptPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_runtime_security_boundary_check.sh")
	cmdArgs := append([]string{scriptPath}, args...)
	cmd := exec.Command("/bin/bash", cmdArgs...)
	cmd.Dir = executionSubstrateRepoRoot
	// Other tests run a real SPIRE beside this one. env may name another folder.
	cmd.Env = append([]string{"REMOTE_ALPHA_RUNTIME_SECURITY_BOUNDARY_PROC_DIR=" + t.TempDir()}, env...)
	return cmd.CombinedOutput()
}

func runSourcedRuntimeSecurityBoundaryHelper(t *testing.T, env []string, shellBody string) ([]byte, error) {
	t.Helper()

	helperPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_runtime_security_boundary_check.sh")
	script := fmt.Sprintf("set -euo pipefail\nsource %q\n%s\n", helperPath, shellBody)
	cmd := exec.Command("/bin/bash", "-c", script)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = env
	return cmd.CombinedOutput()
}

// writeRuntimeSecurityBoundaryConfig writes the part of es.json that the
// checker reads. Only an ES older than the checker names a SPIRE socket.
func writeRuntimeSecurityBoundaryConfig(t *testing.T, path, runtimeSupportBinary, spireSocketPath string) {
	t.Helper()

	execution := map[string]any{"runtime_support_binary": runtimeSupportBinary}
	if spireSocketPath != "" {
		execution["spire_workload_api_socket_path"] = spireSocketPath
	}
	writeJSONFile(t, path, map[string]any{"execution": execution})
}

type runtimeSecuritySpireFixtureTest interface {
	Helper()
	Cleanup(func())
	Fatalf(string, ...any)
	Errorf(string, ...any)
}

type runtimeSecuritySpireFixture struct {
	dir        string
	socketPath string
}

func newRuntimeSecuritySpireFixture(t runtimeSecuritySpireFixtureTest) runtimeSecuritySpireFixture {
	t.Helper()

	fixtureDir, err := os.MkdirTemp("/tmp", "es-runtime-security-spire-")
	if err != nil {
		t.Fatalf("mkdir temp spire dir: %v", err)
		return runtimeSecuritySpireFixture{}
	}
	fixture := runtimeSecuritySpireFixture{
		dir:        fixtureDir,
		socketPath: filepath.Join(fixtureDir, "agent.sock"),
	}

	// Cleanup callbacks run last-in, first-out. Register directory removal
	// immediately, then listener closure below, so the listener always closes
	// and unlinks its socket before the exact invocation-owned directory is
	// removed.
	t.Cleanup(func() {
		removeRuntimeSecuritySpireFixtureDirectory(t, fixture.dir)
	})

	listener, err := net.Listen("unix", fixture.socketPath)
	if err != nil {
		t.Fatalf("listen on unix socket: %v", err)
		return runtimeSecuritySpireFixture{}
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close runtime-security SPIRE fixture listener: %v", err)
		}
		if _, err := os.Lstat(fixture.socketPath); err == nil {
			t.Errorf("runtime-security SPIRE fixture socket still exists after listener close: %q", fixture.socketPath)
		} else if !os.IsNotExist(err) {
			t.Errorf("verify runtime-security SPIRE fixture socket removal %q: %v", fixture.socketPath, err)
		}
	})

	return fixture
}

func removeRuntimeSecuritySpireFixtureDirectory(t runtimeSecuritySpireFixtureTest, fixtureDir string) {
	t.Helper()

	info, err := os.Lstat(fixtureDir)
	if err != nil {
		t.Errorf("lstat runtime-security SPIRE fixture directory %q: %v", fixtureDir, err)
		return
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		t.Errorf("runtime-security SPIRE fixture path is not a real directory: %q mode=%s", fixtureDir, info.Mode())
		return
	}
	// The path is a verified directory, so os.Remove uses directory-only
	// semantics and fails rather than deleting unexpected children.
	if err := os.Remove(fixtureDir); err != nil {
		t.Errorf("remove empty runtime-security SPIRE fixture directory %q: %v", fixtureDir, err)
		return
	}
	if _, err := os.Lstat(fixtureDir); err == nil {
		t.Errorf("runtime-security SPIRE fixture directory still exists after cleanup: %q", fixtureDir)
	} else if !os.IsNotExist(err) {
		t.Errorf("verify runtime-security SPIRE fixture directory removal %q: %v", fixtureDir, err)
	}
}

type runtimeSecuritySpireFixtureTestRecorder struct {
	cleanups []func()
	failures []string
}

func (r *runtimeSecuritySpireFixtureTestRecorder) Helper() {}

func (r *runtimeSecuritySpireFixtureTestRecorder) Cleanup(cleanup func()) {
	r.cleanups = append(r.cleanups, cleanup)
}

func (r *runtimeSecuritySpireFixtureTestRecorder) Fatalf(format string, args ...any) {
	for len(r.cleanups) > 0 {
		last := len(r.cleanups) - 1
		cleanup := r.cleanups[last]
		r.cleanups = r.cleanups[:last]
		cleanup()
	}
	panic(fmt.Sprintf(format, args...))
}

func (r *runtimeSecuritySpireFixtureTestRecorder) Errorf(format string, args ...any) {
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
}

func (r *runtimeSecuritySpireFixtureTestRecorder) runLastCleanup(t *testing.T) {
	t.Helper()

	if len(r.cleanups) == 0 {
		t.Fatal("runtime-security SPIRE fixture has no remaining cleanup callback")
	}
	last := len(r.cleanups) - 1
	cleanup := r.cleanups[last]
	r.cleanups = r.cleanups[:last]
	cleanup()
}

func TestRemoteAlphaRuntimeSecuritySpireFixtureCleanup(t *testing.T) {
	t.Run("listener closes before directory removal", func(t *testing.T) {
		recorder := &runtimeSecuritySpireFixtureTestRecorder{}
		fixture := newRuntimeSecuritySpireFixture(recorder)
		if len(recorder.cleanups) != 2 {
			t.Fatalf("cleanup callback count = %d, want 2", len(recorder.cleanups))
		}
		if !strings.HasPrefix(fixture.dir, "/tmp/es-runtime-security-spire-") {
			t.Fatalf("fixture directory %q does not use the exact short prefix", fixture.dir)
		}

		recorder.runLastCleanup(t)
		if len(recorder.failures) != 0 {
			t.Fatalf("listener cleanup failures: %v", recorder.failures)
		}
		if _, err := os.Lstat(fixture.socketPath); !os.IsNotExist(err) {
			t.Fatalf("fixture socket still exists after listener cleanup: %q err=%v", fixture.socketPath, err)
		}
		if info, err := os.Lstat(fixture.dir); err != nil || !info.IsDir() {
			t.Fatalf("fixture directory was removed before directory cleanup: %q info=%v err=%v", fixture.dir, info, err)
		}

		recorder.runLastCleanup(t)
		if len(recorder.failures) != 0 {
			t.Fatalf("directory cleanup failures: %v", recorder.failures)
		}
		if _, err := os.Lstat(fixture.dir); !os.IsNotExist(err) {
			t.Fatalf("fixture directory still exists after cleanup: %q err=%v", fixture.dir, err)
		}
	})

	for iteration := 0; iteration < 3; iteration++ {
		var fixture runtimeSecuritySpireFixture
		if ok := t.Run(fmt.Sprintf("repeated cleanup %d", iteration+1), func(t *testing.T) {
			fixture = newRuntimeSecuritySpireFixture(t)
			if _, err := os.Lstat(fixture.socketPath); err != nil {
				t.Fatalf("lstat live fixture socket: %v", err)
			}
		}); !ok {
			continue
		}
		if _, err := os.Lstat(fixture.dir); !os.IsNotExist(err) {
			t.Fatalf("repeated fixture directory still exists after subtest cleanup: %q err=%v", fixture.dir, err)
		}
	}

	t.Run("cleanup failure reaches the test reporter", func(t *testing.T) {
		fixtureDir := filepath.Join(t.TempDir(), "nonempty-fixture")
		if err := os.Mkdir(fixtureDir, 0o700); err != nil {
			t.Fatalf("mkdir nonempty fixture: %v", err)
		}
		if err := os.WriteFile(filepath.Join(fixtureDir, "unexpected-child"), []byte("synthetic\n"), 0o600); err != nil {
			t.Fatalf("write unexpected fixture child: %v", err)
		}
		recorder := &runtimeSecuritySpireFixtureTestRecorder{}
		removeRuntimeSecuritySpireFixtureDirectory(recorder, fixtureDir)
		if len(recorder.failures) != 1 || !strings.Contains(recorder.failures[0], "remove empty runtime-security SPIRE fixture directory") {
			t.Fatalf("cleanup failure was not reported through Errorf: %v", recorder.failures)
		}
		if _, err := os.Lstat(fixtureDir); err != nil {
			t.Fatalf("failed cleanup should leave the nonempty directory for owner-directed handling: %v", err)
		}
	})

	t.Run("single helper-owned creation expression", func(t *testing.T) {
		sourcePath := filepath.Join(testPackageDir, "remote_alpha_runtime_security_boundary_check_test.go")
		sourceBytes, err := os.ReadFile(sourcePath)
		if err != nil {
			t.Fatalf("read runtime-security fixture source: %v", err)
		}
		source := string(sourceBytes)
		creation := `os.MkdirTemp("/tmp", ` + `"es-runtime-security-spire-")`
		if got := strings.Count(source, creation); got != 1 {
			t.Fatalf("direct runtime-security SPIRE fixture creation expressions = %d, want 1", got)
		}
		helperStart := strings.Index(source, "func newRuntimeSecuritySpireFixture")
		if helperStart < 0 {
			t.Fatal("newRuntimeSecuritySpireFixture is missing")
		}
		helperEndOffset := strings.Index(source[helperStart:], "\nfunc removeRuntimeSecuritySpireFixtureDirectory")
		creationIndex := strings.Index(source, creation)
		if helperEndOffset < 0 || creationIndex < helperStart || creationIndex >= helperStart+helperEndOffset {
			t.Fatalf("the sole direct creation expression is not owned by newRuntimeSecuritySpireFixture")
		}
	})
}

func writeRuntimeSecurityBoundaryNomadRoleConfig(t *testing.T, path string, serverEnabled, clientEnabled bool) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir nomad config dir: %v", err)
	}
	content := fmt.Sprintf("server {\n  enabled = %t\n}\nclient {\n  enabled = %t\n}\n", serverEnabled, clientEnabled)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write nomad role config: %v", err)
	}
}

func setupFakeRuntimeSecurityBoundaryCommands(
	t *testing.T,
	dir string,
	mutationLogPath string,
	nomadExecStart string,
	withSystemctl bool,
	withSpireServer bool,
) {
	t.Helper()

	if withSystemctl {
		writeExecutable(t, dir, "systemctl", fmt.Sprintf(`#!/bin/sh
if [ "$1" = "show" ] && [ "$2" = "nomad" ]; then
  cat <<'EOF'
User=
Group=
FragmentPath=/etc/systemd/system/nomad.service
ExecStart=%s
EOF
  exit 0
fi
if [ "$1" = "show" ] && [ "$2" = "vault" ]; then
  cat <<'EOF'
User=vault
Group=vault
FragmentPath=/etc/systemd/system/vault.service
ExecStart={ path=/usr/bin/vault ; argv[]=/usr/bin/vault server -config=/etc/vault.d/vault.hcl ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }
EOF
  exit 0
fi
exit 1
`, nomadExecStart))
	}

	if withSpireServer {
		writeExecutable(t, dir, "spire-server", `#!/bin/sh
if [ "$1" = "entry" ] && [ "$2" = "show" ]; then
  cat <<'EOF'
Entry ID         : test-entry
SPIFFE ID        : spiffe://execution.internal/workload
Selector         : unix:uid:0
Selector         : unix:gid:0
EOF
  exit 0
fi
exit 1
`)
	}

	for _, name := range []string{"ssh", "chown", "chmod", "rm", "tar", "install", "mv"} {
		writeExecutable(t, dir, name, fmt.Sprintf(`#!/bin/sh
printf '%%s\n' %q >> %q
exit 97
`, name, mutationLogPath))
	}
}

func fakeUbuntuProCVEOutput(cveID, classification string) string {
	switch classification {
	case "fixed":
		return cveID + " is resolved\nNo affected packages remain"
	case "not_affected":
		return cveID + " does not affect your system\nnot affected"
	case "vulnerable":
		return cveID + " is not resolved\nPackages are still affected\nNo fix is available yet"
	default:
		return cveID + " status could not be determined"
	}
}

func setupFakeRuntimeSecurityBoundaryCVECommands(
	t *testing.T,
	dir string,
	mutationLogPath string,
	cve31431Classification string,
	cve31465Classification string,
	moduleLoaded bool,
	autoloadBlocked bool,
) {
	t.Helper()

	writeExecutable(t, dir, "pro", fmt.Sprintf(`#!/bin/sh
if [ "$1" = "fix" ] && [ "$2" = "CVE-2026-31431" ]; then
  cat <<'EOF'
%s
EOF
  exit 0
fi
if [ "$1" = "fix" ] && [ "$2" = "CVE-2026-31465" ]; then
  cat <<'EOF'
%s
EOF
  exit 0
fi
exit 1
`, fakeUbuntuProCVEOutput("CVE-2026-31431", cve31431Classification), fakeUbuntuProCVEOutput("CVE-2026-31465", cve31465Classification)))

	lsmodOutput := "Module                  Size  Used by\n"
	if moduleLoaded {
		lsmodOutput += "algif_aead             16384  0\n"
	}
	writeExecutable(t, dir, "lsmod", fmt.Sprintf(`#!/bin/sh
cat <<'EOF'
%s
EOF
`, strings.TrimRight(lsmodOutput, "\n")))

	writeExecutable(t, dir, "modinfo", `#!/bin/sh
if [ "$1" = "-F" ] && [ "$2" = "filename" ] && [ "$3" = "algif_aead" ]; then
  echo /lib/modules/fake/kernel/crypto/algif_aead.ko
  exit 0
fi
exit 1
`)

	showconfigOutput := ""
	dryRunOutput := "insmod /lib/modules/fake/kernel/crypto/algif_aead.ko\n"
	if autoloadBlocked {
		showconfigOutput = "blacklist algif_aead\ninstall algif_aead /bin/false\n"
		dryRunOutput = "install /bin/false\n"
	}
	writeExecutable(t, dir, "modprobe", fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--showconfig" ]; then
  cat <<'EOF'
%s
EOF
  exit 0
fi
if [ "$1" = "-n" ] && [ "$2" = "-v" ] && [ "$3" = "algif_aead" ]; then
  cat <<'EOF'
%s
EOF
  exit 0
fi
printf 'modprobe %%s\n' "$*" >> %q
exit 97
`, strings.TrimRight(showconfigOutput, "\n"), strings.TrimRight(dryRunOutput, "\n"), mutationLogPath))
}

type runtimeSecurityBoundaryFixtureResult struct {
	payload         map[string]any
	output          []byte
	err             error
	mutationLogPath string
}

func runRuntimeSecurityBoundaryCVEFixture(
	t *testing.T,
	cve31431Classification string,
	moduleLoaded bool,
	autoloadBlocked bool,
	args ...string,
) runtimeSecurityBoundaryFixtureResult {
	t.Helper()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}

	runtimeSupportPath := filepath.Join(tmpDir, "bin", "es-runtime-support")
	if err := os.WriteFile(runtimeSupportPath, []byte("runtime-support\n"), 0o755); err != nil {
		t.Fatalf("write runtime support binary: %v", err)
	}

	configPath := filepath.Join(tmpDir, "es.json")
	writeRuntimeSecurityBoundaryConfig(t, configPath, runtimeSupportPath, "")

	mutationLogPath := filepath.Join(tmpDir, "mutations.log")
	setupFakeRuntimeSecurityBoundaryCommands(t, fakeBin, mutationLogPath, defaultFakeNomadExecStart, true, true)
	setupFakeRuntimeSecurityBoundaryCVECommands(t, fakeBin, mutationLogPath, cve31431Classification, "not_affected", moduleLoaded, autoloadBlocked)
	writeExecutable(t, fakeBin, "uname", `#!/bin/sh
if [ "$1" = "-a" ]; then
  echo "Linux m75q-test 6.17.0-14-generic x86_64 GNU/Linux"
  exit 0
fi
if [ "$1" = "-r" ]; then
  echo "6.17.0-14-generic"
  exit 0
fi
exit 1
`)
	procModulesPath := filepath.Join(tmpDir, "proc_modules")
	procModulesText := ""
	if moduleLoaded {
		procModulesText = "algif_aead 16384 0 - Live 0x00000000\n"
	}
	if err := os.WriteFile(procModulesPath, []byte(procModulesText), 0o644); err != nil {
		t.Fatalf("write fake proc modules: %v", err)
	}

	baseArgs := []string{
		"--config-path", configPath,
	}
	baseArgs = append(baseArgs, args...)
	output, err := runRemoteRuntimeSecurityBoundaryCheckScript(
		t,
		envWithPath(fakeBin, "REMOTE_ALPHA_RUNTIME_SECURITY_BOUNDARY_PROC_MODULES_PATH="+procModulesPath),
		baseArgs...,
	)
	return runtimeSecurityBoundaryFixtureResult{
		payload:         parseRuntimeSecurityBoundaryOutput(t, output),
		output:          output,
		err:             err,
		mutationLogPath: mutationLogPath,
	}
}

func envWithExactPath(t *testing.T, path string, extra ...string) []string {
	t.Helper()

	values := map[string]string{}
	for _, entry := range os.Environ() {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		values[key] = value
	}
	values["PATH"] = path
	for _, entry := range extra {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		values[key] = value
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	env := make([]string, 0, len(keys))
	for _, key := range keys {
		env = append(env, key+"="+values[key])
	}
	return env
}

func parseRuntimeSecurityBoundaryOutput(t *testing.T, output []byte) map[string]any {
	t.Helper()

	var payload map[string]any
	if err := json.Unmarshal(output, &payload); err != nil {
		t.Fatalf("decode checker output: %v\noutput=%s", err, string(output))
	}
	return payload
}

func mustJSONMapField(t *testing.T, payload map[string]any, key string) map[string]any {
	t.Helper()

	value, ok := payload[key]
	if !ok {
		t.Fatalf("missing key %q", key)
	}
	result, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("key %q was %T, want map[string]any", key, value)
	}
	return result
}

func mustJSONArray(t *testing.T, payload map[string]any, key string) []any {
	t.Helper()

	value, ok := payload[key]
	if !ok {
		t.Fatalf("missing key %q", key)
	}
	result, ok := value.([]any)
	if !ok {
		t.Fatalf("key %q was %T, want []any", key, value)
	}
	return result
}

func arrayMapBySurface(t *testing.T, items []any) map[string]map[string]any {
	t.Helper()

	result := map[string]map[string]any{}
	for _, item := range items {
		entry, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("expected map entry, got %T", item)
		}
		name := fmt.Sprint(entry["surface"])
		result[name] = entry
	}
	return result
}

func TestRemoteAlphaRuntimeSecurityBoundaryCheckDefaultsToNonMutating(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}

	runtimeSupportPath := filepath.Join(tmpDir, "bin", "es-runtime-support")
	if err := os.WriteFile(runtimeSupportPath, []byte("runtime-support\n"), 0o755); err != nil {
		t.Fatalf("write runtime support binary: %v", err)
	}

	configPath := filepath.Join(tmpDir, "es.json")
	writeRuntimeSecurityBoundaryConfig(t, configPath, runtimeSupportPath, "")

	mutationLogPath := filepath.Join(tmpDir, "mutations.log")
	setupFakeRuntimeSecurityBoundaryCommands(t, fakeBin, mutationLogPath, defaultFakeNomadExecStart, true, true)
	setupFakeRuntimeSecurityBoundaryCVECommands(t, fakeBin, mutationLogPath, "fixed", "not_affected", false, false)

	output, _ := runRemoteRuntimeSecurityBoundaryCheckScript(t, envWithPath(fakeBin),
		"--config-path", configPath,
	)

	payload := parseRuntimeSecurityBoundaryOutput(t, output)
	if got := payload["mode"]; got != "check_only" {
		t.Fatalf("unexpected mode %v", got)
	}
	if got := payload["non_mutating"]; got != true {
		t.Fatalf("unexpected non_mutating %v", got)
	}
	if _, err := os.Stat(mutationLogPath); !os.IsNotExist(err) {
		t.Fatalf("mutation log should not exist, got %q", mutationLogPath)
	}
}

func TestRemoteAlphaRuntimeSecurityBoundaryCheckSchemaAndClassificationsAreStable(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}

	runtimeSupportPath := filepath.Join(tmpDir, "bin", "es-runtime-support")
	if err := os.WriteFile(runtimeSupportPath, []byte("runtime-support\n"), 0o755); err != nil {
		t.Fatalf("write runtime support binary: %v", err)
	}

	configPath := filepath.Join(tmpDir, "es.json")
	writeRuntimeSecurityBoundaryConfig(t, configPath, runtimeSupportPath, "")

	setupFakeRuntimeSecurityBoundaryCommands(t, fakeBin, filepath.Join(tmpDir, "mutations.log"), defaultFakeNomadExecStart, true, true)

	output, _ := runRemoteRuntimeSecurityBoundaryCheckScript(t, envWithPath(fakeBin),
		"--config-path", configPath,
	)
	payload := parseRuntimeSecurityBoundaryOutput(t, output)

	wantKeys := []string{
		"accepted_compatibility_edges",
		"blockers",
		"cve_readiness",
		"explicit_non_claims",
		"generated_at",
		"host",
		"least_privilege_findings",
		"mode",
		"non_authority_labels",
		"non_mutating",
		"not_evaluated",
		"redaction",
		"runtime_chain",
		"runtime_inventory",
		"schema",
		"surfaces",
	}
	gotKeys := make([]string, 0, len(payload))
	for key := range payload {
		gotKeys = append(gotKeys, key)
	}
	sort.Strings(gotKeys)
	if strings.Join(gotKeys, ",") != strings.Join(wantKeys, ",") {
		t.Fatalf("unexpected top-level keys %v want %v", gotKeys, wantKeys)
	}
	if got := payload["schema"]; got != "execution-substrate.remote-alpha.runtime-security-boundary-check.v1" {
		t.Fatalf("unexpected schema %v", got)
	}

	notEvaluated := arrayMapBySurface(t, mustJSONArray(t, payload, "not_evaluated"))
	for _, surfaceName := range []string{
		"nomad_server_privilege_posture",
		"nomad_client_privilege_posture",
	} {
		if _, ok := notEvaluated[surfaceName]; !ok {
			t.Fatalf("expected %s in not_evaluated list, got %v", surfaceName, notEvaluated)
		}
	}

	surfaces := mustJSONMapField(t, payload, "surfaces")
	runtimeInventory := mustJSONMapField(t, payload, "runtime_inventory")
	if got := runtimeInventory["classification"]; got != "runtime_inventory_evidence_only" {
		t.Fatalf("unexpected runtime inventory classification %v", got)
	}
	cveReadiness := mustJSONMapField(t, payload, "cve_readiness")
	if got := cveReadiness["classification"]; got != "cve_runtime_inventory_evidence_only" {
		t.Fatalf("unexpected cve readiness classification %v", got)
	}
	runtimeChain := mustJSONMapField(t, payload, "runtime_chain")
	if got := runtimeChain["classification"]; got != "runtime_chain_evidence_only" {
		t.Fatalf("unexpected runtime chain classification %v", got)
	}

	nomadServer := mustJSONMapField(t, surfaces, "nomad_server_privilege_posture")
	if got := nomadServer["classification"]; got != "not_evaluated" {
		t.Fatalf("unexpected nomad server classification %v", got)
	}
	if got := nomadServer["independently_evaluated"]; got != false {
		t.Fatalf("unexpected nomad server independently_evaluated %v", got)
	}
	if got := nomadServer["evaluation_source"]; got != "combined_nomad_systemd_unit" {
		t.Fatalf("unexpected nomad server evaluation_source %v", got)
	}

	nomadClient := mustJSONMapField(t, surfaces, "nomad_client_privilege_posture")
	if got := nomadClient["classification"]; got != "not_evaluated" {
		t.Fatalf("unexpected nomad client classification %v", got)
	}
	if got := nomadClient["independently_evaluated"]; got != false {
		t.Fatalf("unexpected nomad client independently_evaluated %v", got)
	}
	if got := nomadClient["evaluation_source"]; got != "combined_nomad_systemd_unit" {
		t.Fatalf("unexpected nomad client evaluation_source %v", got)
	}

	nomadRootDependency := mustJSONMapField(t, surfaces, "nomad_client_root_dependency")
	if got := nomadRootDependency["classification"]; got != "accepted_mvp_substrate_dependency" {
		t.Fatalf("unexpected nomad root dependency classification %v", got)
	}
	if got := nomadRootDependency["de_rooted"]; got != false {
		t.Fatalf("unexpected nomad de_rooted marker %v", got)
	}

	nomadTaskUser := mustJSONMapField(t, surfaces, "nomad_task_user_posture")
	if got := nomadTaskUser["classification"]; got != "accepted_compatibility_edge" {
		t.Fatalf("unexpected nomad task user classification %v", got)
	}
	if got := nomadTaskUser["task_user"]; got != "0:0" {
		t.Fatalf("unexpected nomad task user %v", got)
	}

	runtimeHelper := mustJSONMapField(t, surfaces, "runtime_helper_root_start_posture")
	if got := runtimeHelper["classification"]; got != "accepted_compatibility_edge" {
		t.Fatalf("unexpected runtime helper classification %v", got)
	}
	if got := runtimeHelper["root_start"]; got != true {
		t.Fatalf("unexpected runtime helper root_start %v", got)
	}

	spireTraversal := mustJSONMapField(t, surfaces, "spire_helper_private_socket_traversal")
	if got := spireTraversal["helper_private"]; got != true {
		t.Fatalf("unexpected helper_private %v", got)
	}
	if got := spireTraversal["raw_socket_visible_to_workloads"]; got != false {
		t.Fatalf("unexpected raw_socket_visible_to_workloads %v", got)
	}
	if len(arrayMapBySurface(t, mustJSONArray(t, payload, "accepted_compatibility_edges"))) != 3 || mustJSONMapField(t, payload, "redaction")["root_token_persisted"] != false || mustJSONMapField(t, payload, "host")["config_path"] != configPath {
		t.Fatalf("unexpected observed surface contract: edges=%v redaction=%v host=%v", payload["accepted_compatibility_edges"], payload["redaction"], payload["host"])
	}

	workloadIdentity := mustJSONMapField(t, surfaces, "workload_visible_identity_endpoint_contract")
	if got := workloadIdentity["endpoint_env_var"]; got != "EXEC_WORKLOAD_IDENTITY_ENDPOINT" {
		t.Fatalf("unexpected endpoint env var %v", got)
	}

	vaultBrokerage := mustJSONMapField(t, surfaces, "es_vault_token_brokerage")
	if got := vaultBrokerage["brokered_by_es"]; got != false {
		t.Fatalf("unexpected brokered_by_es %v", got)
	}

	supportArtifacts := mustJSONMapField(t, surfaces, "support_evidence_non_authoritative")
	if got := supportArtifacts["non_authoritative"]; got != true {
		t.Fatalf("unexpected non_authoritative %v", got)
	}

	labels := jsonStringSlice(t, payload["non_authority_labels"])
	if !slices.Contains(labels, "not_support_bundle_authority") {
		t.Fatalf("expected non_authority_labels to contain not_support_bundle_authority, got %v", labels)
	}
	nonClaims := jsonStringSlice(t, payload["explicit_non_claims"])
	for _, required := range []string{
		"not_full_es_runtime_deroot",
		"not_rootless_nomad_client",
		"not_governed_execution_proof",
		"not_service_health",
		"not_submit_readiness",
		"not_runtime_profile_readiness",
		"not_vault_production_ready",
		"not_workload_credential_success_proof",
		"not_support_bundle_authority",
		"not_cve_patch_authority",
		"not_kernel_patch",
		"not_production_safety_proof",
	} {
		if !slices.Contains(nonClaims, required) {
			t.Fatalf("expected explicit_non_claims to contain %q, got %v", required, nonClaims)
		}
	}
}

func TestRemoteAlphaRuntimeSecurityBoundaryCVE31431VulnerableWithoutMitigationBlocks(t *testing.T) {
	t.Parallel()

	result := runRuntimeSecurityBoundaryCVEFixture(t, "vulnerable", false, false)
	cveReadiness := mustJSONMapField(t, result.payload, "cve_readiness")
	cve31431 := mustJSONMapField(t, cveReadiness, "cve_2026_31431")
	if got := cve31431["classification"]; got != "vulnerable" {
		t.Fatalf("unexpected CVE-2026-31431 classification %v", got)
	}
	algif := mustJSONMapField(t, cveReadiness, "algif_aead")
	if got := algif["algif_aead_loaded"]; got != false {
		t.Fatalf("unexpected algif_aead_loaded %v", got)
	}
	if got := algif["algif_aead_autoload_blocked"]; got != false {
		t.Fatalf("unexpected algif_aead_autoload_blocked %v", got)
	}
	if got := algif["algif_aead_mitigation_verified"]; got != false {
		t.Fatalf("unexpected algif_aead_mitigation_verified %v", got)
	}

	surfaces := mustJSONMapField(t, result.payload, "surfaces")
	surface := mustJSONMapField(t, surfaces, "cve_2026_31431_readiness")
	if got := surface["classification"]; got != "blocker" {
		t.Fatalf("unexpected cve surface classification %v", got)
	}
	blockers := arrayMapBySurface(t, mustJSONArray(t, result.payload, "blockers"))
	if _, ok := blockers["cve_2026_31431_readiness"]; !ok {
		t.Fatalf("expected CVE-2026-31431 readiness blocker, got %v", blockers)
	}
}

func TestRemoteAlphaRuntimeSecurityBoundaryCVE31431MitigatedNotFixedBlocksWithoutRiskAcceptance(t *testing.T) {
	t.Parallel()

	result := runRuntimeSecurityBoundaryCVEFixture(t, "vulnerable", false, true)
	cveReadiness := mustJSONMapField(t, result.payload, "cve_readiness")
	cve31431 := mustJSONMapField(t, cveReadiness, "cve_2026_31431")
	if got := cve31431["classification"]; got != "mitigated_not_fixed" {
		t.Fatalf("unexpected CVE-2026-31431 classification %v", got)
	}
	if got := cve31431["vendor_package_classification"]; got != "vulnerable" {
		t.Fatalf("unexpected vendor_package_classification %v", got)
	}
	if got := cve31431["risk_accepted_for_internal_alpha"]; got != false {
		t.Fatalf("unexpected risk acceptance marker %v", got)
	}
	algif := mustJSONMapField(t, cveReadiness, "algif_aead")
	if got := algif["algif_aead_autoload_blocked"]; got != true {
		t.Fatalf("unexpected algif_aead_autoload_blocked %v", got)
	}
	if got := algif["algif_aead_mitigation_verified"]; got != true {
		t.Fatalf("unexpected algif_aead_mitigation_verified %v", got)
	}
	if got := fmt.Sprint(algif["algif_aead_blocking_policy_source"]); got == "" {
		t.Fatalf("expected algif blocking policy source, got %v", algif)
	}

	surfaces := mustJSONMapField(t, result.payload, "surfaces")
	surface := mustJSONMapField(t, surfaces, "cve_2026_31431_readiness")
	if got := surface["classification"]; got != "blocker" {
		t.Fatalf("unexpected cve surface classification %v", got)
	}
	blockers := arrayMapBySurface(t, mustJSONArray(t, result.payload, "blockers"))
	if _, ok := blockers["cve_2026_31431_readiness"]; !ok {
		t.Fatalf("expected mitigated_not_fixed to block without explicit risk acceptance, got %v", blockers)
	}
}

func TestRemoteAlphaRuntimeSecurityBoundaryCVE31431MitigatedNotFixedCanBeAcceptedForInternalAlpha(t *testing.T) {
	t.Parallel()

	result := runRuntimeSecurityBoundaryCVEFixture(
		t,
		"vulnerable",
		false,
		true,
		"--accept-cve-31431-mitigation-risk-for-internal-alpha",
	)
	cveReadiness := mustJSONMapField(t, result.payload, "cve_readiness")
	cve31431 := mustJSONMapField(t, cveReadiness, "cve_2026_31431")
	if got := cve31431["classification"]; got != "mitigated_not_fixed" {
		t.Fatalf("unexpected CVE-2026-31431 classification %v", got)
	}
	if got := cve31431["risk_accepted_for_internal_alpha"]; got != true {
		t.Fatalf("unexpected risk acceptance marker %v", got)
	}

	surfaces := mustJSONMapField(t, result.payload, "surfaces")
	surface := mustJSONMapField(t, surfaces, "cve_2026_31431_readiness")
	if got := surface["classification"]; got != "evidence_only" {
		t.Fatalf("unexpected cve surface classification %v", got)
	}
	blockers := arrayMapBySurface(t, mustJSONArray(t, result.payload, "blockers"))
	if _, ok := blockers["cve_2026_31431_readiness"]; ok {
		t.Fatalf("did not expect CVE-2026-31431 blocker with explicit bounded risk acceptance, got %v", blockers)
	}
}

func TestRemoteAlphaRuntimeSecurityBoundaryCVE31431UnprovedMitigationStaysVulnerable(t *testing.T) {
	t.Parallel()

	result := runRuntimeSecurityBoundaryCVEFixture(t, "vulnerable", false, false)
	cveReadiness := mustJSONMapField(t, result.payload, "cve_readiness")
	cve31431 := mustJSONMapField(t, cveReadiness, "cve_2026_31431")
	if got := cve31431["classification"]; got != "vulnerable" {
		t.Fatalf("unexpected CVE-2026-31431 classification %v", got)
	}
}

func TestRemoteAlphaRuntimeSecurityBoundaryCVE31431UnknownVendorStateBlocks(t *testing.T) {
	t.Parallel()

	result := runRuntimeSecurityBoundaryCVEFixture(t, "unknown", false, true)
	cveReadiness := mustJSONMapField(t, result.payload, "cve_readiness")
	cve31431 := mustJSONMapField(t, cveReadiness, "cve_2026_31431")
	if got := cve31431["classification"]; got != "unknown" {
		t.Fatalf("unexpected CVE-2026-31431 classification %v", got)
	}
	if got := cveReadiness["vendor_status_directly_observed"]; got != false {
		t.Fatalf("unexpected vendor_status_directly_observed %v", got)
	}

	blockers := arrayMapBySurface(t, mustJSONArray(t, result.payload, "blockers"))
	if _, ok := blockers["cve_2026_31431_readiness"]; !ok {
		t.Fatalf("expected unknown CVE-2026-31431 readiness blocker, got %v", blockers)
	}
}

func TestRemoteAlphaRuntimeSecurityBoundaryCheckCombinedSingleNodeNomadIsHonest(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}

	runtimeSupportPath := filepath.Join(tmpDir, "bin", "es-runtime-support")
	if err := os.WriteFile(runtimeSupportPath, []byte("runtime-support\n"), 0o755); err != nil {
		t.Fatalf("write runtime support binary: %v", err)
	}

	configPath := filepath.Join(tmpDir, "es.json")
	writeRuntimeSecurityBoundaryConfig(t, configPath, runtimeSupportPath, "")

	nomadConfigDir := filepath.Join(tmpDir, "nomad.d")
	nomadConfigPath := filepath.Join(nomadConfigDir, "roles.hcl")
	writeRuntimeSecurityBoundaryNomadRoleConfig(t, nomadConfigPath, true, true)

	nomadExecStart := fmt.Sprintf(
		"{ path=/usr/bin/nomad ; argv[]=/usr/bin/nomad agent -config=%s ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }",
		nomadConfigDir,
	)
	setupFakeRuntimeSecurityBoundaryCommands(t, fakeBin, filepath.Join(tmpDir, "mutations.log"), nomadExecStart, true, true)

	output, _ := runRemoteRuntimeSecurityBoundaryCheckScript(t, envWithPath(fakeBin),
		"--config-path", configPath,
	)
	payload := parseRuntimeSecurityBoundaryOutput(t, output)
	surfaces := mustJSONMapField(t, payload, "surfaces")

	for _, surfaceName := range []string{
		"nomad_server_privilege_posture",
		"nomad_client_privilege_posture",
	} {
		surface := mustJSONMapField(t, surfaces, surfaceName)
		if got := surface["classification"]; got != "blocker" {
			t.Fatalf("unexpected %s classification %v", surfaceName, got)
		}
		if got := surface["independently_evaluated"]; got != false {
			t.Fatalf("unexpected %s independently_evaluated %v", surfaceName, got)
		}
		if got := surface["evaluation_source"]; got != "combined_nomad_systemd_unit" {
			t.Fatalf("unexpected %s evaluation_source %v", surfaceName, got)
		}
		if got := surface["combined_single_node_service"]; got != true {
			t.Fatalf("unexpected %s combined_single_node_service %v", surfaceName, got)
		}
		if got := jsonStringSlice(t, surface["nomad_roles_detected"]); strings.Join(got, ",") != "server,client" {
			t.Fatalf("unexpected %s roles_detected %v", surfaceName, got)
		}
		roleEvidence := mustJSONMapField(t, surface, "role_evidence")
		localConfig := mustJSONMapField(t, roleEvidence, "local_config")
		if got := jsonStringSlice(t, localConfig["config_paths_read"]); len(got) != 1 || got[0] != nomadConfigPath {
			t.Fatalf("unexpected %s config_paths_read %v", surfaceName, got)
		}
	}

	nomadRootDependency := mustJSONMapField(t, surfaces, "nomad_client_root_dependency")
	if got := nomadRootDependency["de_rooted"]; got != false {
		t.Fatalf("unexpected nomad client root dependency de_rooted %v", got)
	}
	if got := nomadRootDependency["independently_evaluated"]; got != false {
		t.Fatalf("unexpected nomad client root dependency independently_evaluated %v", got)
	}
}

func TestRemoteAlphaRuntimeSecurityBoundaryCheckMissingToolsStayHonest(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}

	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("look up python3: %v", err)
	}
	writeExecutable(t, fakeBin, "python3", fmt.Sprintf("#!/bin/sh\nexec %q \"$@\"\n", pythonPath))

	runtimeSupportPath := filepath.Join(tmpDir, "es-runtime-support")
	if err := os.WriteFile(runtimeSupportPath, []byte("runtime-support\n"), 0o755); err != nil {
		t.Fatalf("write runtime support binary: %v", err)
	}
	configPath := filepath.Join(tmpDir, "es.json")
	writeRuntimeSecurityBoundaryConfig(t, configPath, runtimeSupportPath, "")

	output, _ := runRemoteRuntimeSecurityBoundaryCheckScript(t, envWithExactPath(t, fakeBin+string(os.PathListSeparator)+"/usr/bin"+string(os.PathListSeparator)+"/bin",
		"HOME="+os.Getenv("HOME"),
	), "--config-path", configPath)

	payload := parseRuntimeSecurityBoundaryOutput(t, output)
	notEvaluated := arrayMapBySurface(t, mustJSONArray(t, payload, "not_evaluated"))
	for _, surface := range []string{
		"nomad_server_privilege_posture",
		"nomad_client_privilege_posture",
		"vault_service_account_posture",
		"broad_root_selector_posture",
	} {
		if _, ok := notEvaluated[surface]; !ok {
			t.Fatalf("expected %s to be not_evaluated, got %v", surface, notEvaluated)
		}
	}

	blockers := arrayMapBySurface(t, mustJSONArray(t, payload, "blockers"))
	if _, ok := blockers["nomad_server_privilege_posture"]; !ok {
		t.Fatalf("expected nomad_server_privilege_posture blocker, got %v", blockers)
	}
	if _, ok := blockers["nomad_client_privilege_posture"]; !ok {
		t.Fatalf("expected nomad_client_privilege_posture blocker, got %v", blockers)
	}
}

// TestRemoteAlphaRuntimeSecurityBoundaryCheckRunIdentities: what the checker
// says of SPIRE, Vault and the runs, by what es.json names, by whether ES
// started since and by whether SPIRE runs, is switched off or neither. A Vault
// that is off is never a normal state: the checker has no words for it.
func TestRemoteAlphaRuntimeSecurityBoundaryCheckRunIdentities(t *testing.T) {
	t.Parallel()

	// box is what systemd says: LoadState, ActiveState, UnitFileState and
	// MainPID of SPIRE's units, and when ES started. Every process is a SPIRE
	// program.
	type box struct {
		timer, agent, server, esStart string
		processes                     map[int]string
		noProc                        bool
	}
	const (
		on      = "loaded active enabled 1234"
		off     = "loaded inactive disabled 0"
		stopped = "loaded inactive enabled 0"
		failed  = "loaded failed disabled 0"
		absent  = "not-found inactive  0"
		later   = "@9999999999"
	)
	allOff := box{timer: off, agent: off, server: off, esStart: later}
	allOn := box{timer: on, agent: on, server: on, esStart: later}
	surfacesOfRuns := []string{"spire_helper_private_socket_traversal", "workload_visible_identity_endpoint_contract", "workload_zone_handoff_posture"}
	run := func(t *testing.T, host box, writeConfig func(path string)) map[string]any {
		t.Helper()
		fakeBin, proc := t.TempDir(), t.TempDir()
		if host.noProc {
			proc = filepath.Join(proc, "missing")
		}
		for pid, program := range host.processes {
			spireProcess(t, proc, pid, "/usr/local/bin/"+program, "run")
		}
		if !host.noProc {
			// A program of another account only calls itself SPIRE.
			processOf(t, proc, 4300, "65534\t65534\t65534\t65534", "host", "spire-agent", "run")
		}
		writeExecutable(t, fakeBin, "systemctl", fmt.Sprintf(`#!/bin/sh
[ "$1" = show ] || exit 1
unit() {
  IFS=' '
  set -f
  printf 'LoadState=%%s\nActiveState=%%s\nUnitFileState=%%s\nMainPID=%%s\n' "${1%%%% *}" "$(echo "$1" | cut -d' ' -f2)" "$(echo "$1" | cut -d' ' -f3)" "${1##* }"
}
case "$2" in
  es.service)
    [ "$*" = "show es.service --property=MainPID,ExecMainStartTimestamp --timestamp=unix" ] || exit 1
    echo MainPID=77
    echo ExecMainStartTimestamp=%s ;;
  vault) echo User=vault ;;
  spire-server|spire-agent) echo User=spire ;;
  execution-substrate-spire-bundle-refresh.timer) unit '%s' ;;
  spire-agent.service) unit '%s' ;;
  spire-server.service) unit '%s' ;;
  *) echo User=root ;;
esac
`, host.esStart, host.timer, host.agent, host.server))
		// The server's socket is there only while the server runs.
		writeExecutable(t, fakeBin, "spire-server", fmt.Sprintf(`#!/bin/sh
[ %q = active ] || exit 1
printf 'Selector : unix:uid:0\nSelector : unix:gid:0\n'
`, strings.Fields(host.server)[1]))
		configPath := filepath.Join(t.TempDir(), "es.json")
		writeConfig(configPath)
		output, _ := runRemoteRuntimeSecurityBoundaryCheckScript(t, envWithPath(fakeBin, "REMOTE_ALPHA_RUNTIME_SECURITY_BOUNDARY_PROC_DIR="+proc), "--config-path", configPath)
		return parseRuntimeSecurityBoundaryOutput(t, output)
	}
	current := func(path string) {
		writeRuntimeSecurityBoundaryConfig(t, path, "/usr/local/bin/es-runtime-support", "")
	}
	// says checks one surface: its class, severity and words, and whether the
	// checker counts it as not evaluated.
	says := func(t *testing.T, payload map[string]any, surface, classification, severity, words string, evaluated bool) map[string]any {
		t.Helper()
		got := mustJSONMapField(t, mustJSONMapField(t, payload, "surfaces"), surface)
		if got["classification"] != classification || !strings.Contains(got["summary"].(string), words) {
			t.Errorf("%s: %v, want %s saying %q", surface, got, classification, words)
		}
		finding := arrayMapBySurface(t, mustJSONArray(t, payload, "least_privilege_findings"))[surface]
		if finding["severity"] != severity {
			t.Errorf("%s has severity %v, want %s", surface, finding["severity"], severity)
		}
		_, isEdge := arrayMapBySurface(t, mustJSONArray(t, payload, "accepted_compatibility_edges"))[surface]
		if isEdge != (classification == "accepted_compatibility_edge") {
			t.Errorf("%s: listed as a compatibility edge: %v", surface, isEdge)
		}
		_, notEvaluated := arrayMapBySurface(t, mustJSONArray(t, payload, "not_evaluated"))[surface]
		if notEvaluated == evaluated {
			t.Errorf("%s: not evaluated: %v", surface, notEvaluated)
		}
		return got
	}
	runsHaveNone := func(t *testing.T, payload map[string]any) {
		t.Helper()
		for surface, words := range map[string]string{
			surfacesOfRuns[0]: "No run has a workload identity, so no run gets the raw SPIRE socket and none starts the identity helper.",
			surfacesOfRuns[1]: "No run has a workload identity, so none gets an identity endpoint or a raw SPIRE socket.",
			surfacesOfRuns[2]: "No run logs in to Vault: ES hands no run a Vault address, role or login.",
		} {
			if got := says(t, payload, surface, "current_invariant", "info", words, true); got["runs_have_an_identity"] != false {
				t.Errorf("%s: %v", surface, got)
			}
		}
		if handoff := mustJSONMapField(t, mustJSONMapField(t, payload, "surfaces"), surfacesOfRuns[2]); handoff["workload_side_auth"] != false || handoff["es_brokers_vault_tokens"] != false {
			t.Errorf("Vault logins: %v", handoff)
		}
	}
	// inventory checks SPIRE's part of the inventory: its state, that of the
	// timer, the agent and the server, and the programs outside them.
	inventory := func(t *testing.T, payload map[string]any, state string, units [3]string, programs ...any) {
		t.Helper()
		want := map[string]any{
			"state":                  state,
			"units":                  map[string]any{identityServicesUnits[0]: units[0], identityServicesUnits[1]: units[1], identityServicesUnits[2]: units[2]},
			"programs_outside_units": append([]any{}, programs...),
		}
		if got := mustJSONMapField(t, mustJSONMapField(t, payload, "runtime_inventory"), "spire"); !reflect.DeepEqual(got, want) {
			t.Errorf("SPIRE is %v, want %v", got, want)
		}
	}
	const (
		rootSelectors = "The current broad root selector posture remains an Alpha-only compatibility edge."
		vaultOwned    = "Vault service posture is operator-owned"
	)

	t.Run("switched off", func(t *testing.T) {
		payload := run(t, allOff, current)
		runsHaveNone(t, payload)
		inventory(t, payload, "off", [3]string{"off", "off", "off"})
		got := says(t, payload, "broad_root_selector_posture", "evidence_only", "info", "SPIRE is switched off, so its broad root selectors give no process an identity.", true)
		if _, claims := got["selectors"]; claims || got["switched_off"] != true {
			t.Errorf("selectors of a server that does not run: %v", got)
		}
		if vault := says(t, payload, "vault_service_account_posture", "operator_owned_posture", "info", vaultOwned, true); strings.Contains(fmt.Sprint(vault), "switched") {
			t.Errorf("the checker calls Vault switched off: %v", vault)
		}
	})
	t.Run("switched on", func(t *testing.T) {
		host := allOn
		host.processes = map[int]string{1234: "spire-server"}
		payload := run(t, host, current)
		runsHaveNone(t, payload)
		inventory(t, payload, "on", [3]string{"on", "on", "on"})
		if got := says(t, payload, "broad_root_selector_posture", "accepted_compatibility_edge", "warning", rootSelectors, true); fmt.Sprint(got["selectors"]) != "[unix:gid:0 unix:uid:0]" || got["switched_off"] != false {
			t.Errorf("selectors: %v", got)
		}
		says(t, payload, "vault_service_account_posture", "operator_owned_posture", "info", vaultOwned, true)
	})
	for name, tc := range map[string]struct {
		change   func(host *box)
		state    string
		units    [3]string
		programs []any
		server   bool // it answers
	}{
		"all stopped by themselves":           {func(host *box) { host.timer, host.agent, host.server = stopped, stopped, stopped }, "mixed", [3]string{"inactive and enabled", "inactive and enabled", "inactive and enabled"}, nil, false},
		"all failed":                          {func(host *box) { host.timer, host.agent, host.server = failed, failed, failed }, "mixed", [3]string{"failed and disabled", "failed and disabled", "failed and disabled"}, nil, false},
		"only the server is off":              {func(host *box) { host.timer, host.agent = on, on }, "mixed", [3]string{"on", "on", "off"}, nil, false},
		"the agent starts at boot":            {func(host *box) { host.agent = stopped }, "mixed", [3]string{"off", "inactive and enabled", "off"}, nil, false},
		"the timer is on":                     {func(host *box) { host.timer = on }, "mixed", [3]string{"on", "off", "off"}, nil, false},
		"only the server is on":               {func(host *box) { host.server = on }, "mixed", [3]string{"off", "off", "on"}, nil, true},
		"an agent that systemd does not know": {func(host *box) { host.processes = map[int]string{42: "spire-agent"} }, "mixed", [3]string{"off", "off", "off"}, []any{map[string]any{"pid": "42", "program": "spire-agent"}}, false},
		"a server that runs without its unit": {func(host *box) { host.server = "not-found active  99" }, "mixed", [3]string{"off", "off", "active without a unit file"}, nil, true},
		"only the timer is there":             {func(host *box) { host.timer, host.agent, host.server = on, absent, absent }, "mixed", [3]string{"on", "absent", "absent"}, nil, false},
		"no SPIRE":                            {func(host *box) { host.timer, host.agent, host.server = absent, absent, absent }, "absent", [3]string{"absent", "absent", "absent"}, nil, false},
	} {
		t.Run("not switched off: "+name, func(t *testing.T) {
			host := allOff
			tc.change(&host)
			payload := run(t, host, current)
			inventory(t, payload, tc.state, tc.units, tc.programs...)
			if got := says(t, payload, "broad_root_selector_posture", "accepted_compatibility_edge", "warning", rootSelectors, tc.server); got["switched_off"] != false {
				t.Errorf("selectors: %v", got)
			}
			says(t, payload, "vault_service_account_posture", "operator_owned_posture", "info", vaultOwned, true)
		})
	}
	// The file says what the next ES does, not what the running one does.
	// A file moved into place keeps the time of its last edit, here 1970.
	for name, start := range map[string]string{"an ES from before the last change of es.json": "@100", "no start time": "", "a start time in words": "Wed 2026-12-23 20:00:00 UTC"} {
		t.Run(name, func(t *testing.T) {
			host := allOff
			host.esStart = "'" + start + "'"
			payload := run(t, host, func(path string) {
				current(path)
				if err := os.Chtimes(path, time.Unix(1, 0), time.Unix(1, 0)); err != nil {
					t.Fatal(err)
				}
			})
			for _, surface := range surfacesOfRuns {
				got := says(t, payload, surface, "current_invariant", "info", "Not evaluated: the running ES may still do what its configuration said before the last change.", false)
				if got["runs_have_an_identity"] != "unknown" || got["observation_reason"] != "es.service may have started before the ES configuration last changed" {
					t.Errorf("%s: %v", surface, got)
				}
			}
		})
	}
	t.Run("an older ES", func(t *testing.T) {
		fixture := newRuntimeSecuritySpireFixture(t)
		payload := run(t, allOn, func(path string) {
			writeRuntimeSecurityBoundaryConfig(t, path, "/usr/local/bin/es-runtime-support", fixture.socketPath)
		})
		for _, surface := range surfacesOfRuns {
			got := says(t, payload, surface, "accepted_compatibility_edge", "warning", "This ES is older than this checker; current ES gives no run an identity.", true)
			if got["runs_have_an_identity"] != true {
				t.Errorf("%s: %v", surface, got)
			}
		}
		socket := mustJSONMapField(t, mustJSONMapField(t, payload, "surfaces"), surfacesOfRuns[0])
		if socket["configured_host_socket_path"] != fixture.socketPath || socket["host_socket_exists"] != true || socket["host_socket_is_unix_socket"] != true {
			t.Errorf("the socket of an older ES: %v", socket)
		}
		if handoff := mustJSONMapField(t, mustJSONMapField(t, payload, "surfaces"), surfacesOfRuns[2]); handoff["workload_side_auth"] != true {
			t.Errorf("Vault logins of an older ES: %v", handoff)
		}
	})
	t.Run("a host without /proc", func(t *testing.T) {
		host := allOff
		host.noProc = true
		payload := run(t, host, current)
		if got := mustJSONMapField(t, mustJSONMapField(t, payload, "runtime_inventory"), "spire"); got["state"] != "unknown" {
			t.Errorf("SPIRE is %v", got)
		}
		says(t, payload, "broad_root_selector_posture", "accepted_compatibility_edge", "warning", rootSelectors, false)
	})
	for name, writeConfig := range map[string]func(path string){
		"no es.json":                   func(string) {},
		"an es.json without execution": func(path string) { writeJSONFile(t, path, map[string]any{}) },
	} {
		t.Run(name, func(t *testing.T) {
			payload := run(t, allOff, writeConfig)
			for _, surface := range surfacesOfRuns {
				if got := says(t, payload, surface, "current_invariant", "info", "Not evaluated: only the ES configuration says whether runs have a workload identity.", false); got["runs_have_an_identity"] != "unknown" {
					t.Errorf("%s: %v", surface, got)
				}
			}
		})
	}
}

func TestRemoteAlphaRuntimeSecurityBoundaryValidateSummaryRejectsSecretLikeMaterial(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	summaryPath := filepath.Join(tmpDir, "summary.json")
	secretSummary := `{"schema":"execution-substrate.remote-alpha.runtime-security-boundary-check.v1","jwt":"eyJhbGciOiJub25lIn0.eyJzdWIiOiJzcGlmZmU6Ly9leGVjdXRpb24uaW50ZXJuYWwvd29ya2xvYWQifQ.signature","token":"hvs.secretmaterial123456"}`
	if err := os.WriteFile(summaryPath, []byte(secretSummary), 0o600); err != nil {
		t.Fatalf("write summary: %v", err)
	}

	output, err := runSourcedRuntimeSecurityBoundaryHelper(t, os.Environ(), fmt.Sprintf(
		"remote_alpha_runtime_security_boundary_validate_summary_file %q",
		summaryPath,
	))
	if err == nil {
		t.Fatalf("expected validator to fail for secret-like material")
	}
	if !strings.Contains(string(output), "summary contains secret-like material") {
		t.Fatalf("unexpected validator output %q", output)
	}
}

// runtimeSecurityBoundaryKeyForms returns one made-up key for each form that
// Vault and the model providers give out.
func runtimeSecurityBoundaryKeyForms() []string {
	return []string{
		"hvs.made-up_key-0000",
		"hvb.made-up_key-0000",
		"hvr.made-up_key-0000",
		"s.made-up_key-0000",
		"b.made-up_key-0000",
		"r.made-up_key-0000",
		"sk-madeupkey00000000000",
		"sk-ant-api03-made-up_key",
		"sk-ant-admin01-made-up_key",
		"sk-proj-made-up_key-0000",
		"sk-svcacct-made-up_key-0000",
		"sk-admin-made-up_key-0000",
	}
}

func TestRemoteAlphaRuntimeSecurityBoundaryValidateSummaryAllowsWordsThatOnlyLookLikeKeys(t *testing.T) {
	t.Parallel()

	summaryPath := filepath.Join(t.TempDir(), "summary.json")
	summary := `{"notes":[
  "/usr/libexec/disk-health-check-for-the-build-host",
  "accept-mitigation-risk-for-the-internal-alpha-host",
  "first line\ntask-runner-for-the-nightly-build",
  "first line\r.containers-registries.conf",
  "containers.example-registry.internal",
  "hvs.short",
  "sk-learn-tools"
]}`
	if err := os.WriteFile(summaryPath, []byte(summary), 0o600); err != nil {
		t.Fatalf("write summary: %v", err)
	}
	output, err := runSourcedRuntimeSecurityBoundaryHelper(t, os.Environ(), fmt.Sprintf(
		"remote_alpha_runtime_security_boundary_validate_summary_file %q",
		summaryPath,
	))
	if err != nil {
		t.Fatalf("expected validator to allow ordinary words, got err=%v output=%s", err, output)
	}
}

func TestRemoteAlphaRuntimeSecurityBoundaryValidateSummaryRejectsLabeledSecretLikeMaterial(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		payload string
	}{
		{
			name:    "root token label",
			payload: `{"schema":"execution-substrate.remote-alpha.runtime-security-boundary-check.v1","root_token":"supersecretvalue1234"}`,
		},
		{
			name:    "unseal key label",
			payload: `{"schema":"execution-substrate.remote-alpha.runtime-security-boundary-check.v1","unseal_key":"supersecretvalue1234"}`,
		},
		{
			name:    "client token label",
			payload: `{"schema":"execution-substrate.remote-alpha.runtime-security-boundary-check.v1","client_token":"supersecretvalue1234"}`,
		},
		{
			name:    "raw secret payload label",
			payload: `{"schema":"execution-substrate.remote-alpha.runtime-security-boundary-check.v1","raw_secret_payload":"supersecretvalue1234"}`,
		},
		{
			name:    "codex credential label",
			payload: `{"schema":"execution-substrate.remote-alpha.runtime-security-boundary-check.v1","codex_credential":"supersecretvalue1234"}`,
		},
		{
			name:    "codex token label",
			payload: `{"schema":"execution-substrate.remote-alpha.runtime-security-boundary-check.v1","codex_token":"supersecretvalue1234"}`,
		},
		{
			name:    "codex api key label",
			payload: `{"schema":"execution-substrate.remote-alpha.runtime-security-boundary-check.v1","codex_api_key":"supersecretvalue1234"}`,
		},
		{name: "sk api key", payload: `{"schema":"execution-substrate.remote-alpha.runtime-security-boundary-check.v1","api_key":"sk-abcdefghijklmnopqrstuvwx"}`},
		{name: "PEM private key", payload: `{"schema":"execution-substrate.remote-alpha.runtime-security-boundary-check.v1","key":"-----BEGIN PRIVATE KEY-----\nsecret"}`},
		{name: "RSA private key", payload: `{"schema":"execution-substrate.remote-alpha.runtime-security-boundary-check.v1","key":"-----BEGIN RSA PRIVATE KEY-----\nsecret"}`},
		{name: "s token", payload: `{"schema":"execution-substrate.remote-alpha.runtime-security-boundary-check.v1","token":"s.secretmaterial123456"}`},
		{name: "b token", payload: `{"schema":"execution-substrate.remote-alpha.runtime-security-boundary-check.v1","token":"b.secretmaterial123456"}`},
		{name: "uppercase root token label", payload: `{"schema":"execution-substrate.remote-alpha.runtime-security-boundary-check.v1","ROOT_TOKEN":"supersecretvalue1234"}`},
		{name: "JWT-SVID", payload: `{"schema":"execution-substrate.remote-alpha.runtime-security-boundary-check.v1","jwt":"eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.signature"}`},
		{name: "hvs token", payload: `{"schema":"execution-substrate.remote-alpha.runtime-security-boundary-check.v1","token":"hvs.secretmaterial123456"}`},
	}
	for _, key := range runtimeSecurityBoundaryKeyForms() {
		tests = append(tests, struct{ name, payload string }{"key form " + key, fmt.Sprintf(`{"note":"%s"}`, key)})
		for _, before := range []string{`first line\n`, `first line\r`, `column\t`, `\u001b`, `\u00e9`, `KEY=`, `--key `} {
			tests = append(tests, struct{ name, payload string }{"key form " + key + " after " + before, fmt.Sprintf(`{"note":"%s%s"}`, before, key)})
		}
	}
	tests = append(tests, struct{ name, payload string }{"label in JSON inside a string", `{"note":"{\"root_token\":\"supersecretvalue1234\"}"}`})

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			tmpDir := t.TempDir()
			summaryPath := filepath.Join(tmpDir, "summary.json")
			if err := os.WriteFile(summaryPath, []byte(tt.payload), 0o600); err != nil {
				t.Fatalf("write summary: %v", err)
			}

			output, err := runSourcedRuntimeSecurityBoundaryHelper(t, os.Environ(), fmt.Sprintf(
				"remote_alpha_runtime_security_boundary_validate_summary_file %q",
				summaryPath,
			))
			if err == nil {
				t.Fatalf("expected validator to fail for labeled secret-like material")
			}
			if !strings.Contains(string(output), "summary contains secret-like material") {
				t.Fatalf("unexpected validator output %q", output)
			}
		})
	}
}

func TestRemoteAlphaRuntimeSecurityBoundaryValidateSummaryAllowsBooleanRedactionFlags(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	summaryPath := filepath.Join(tmpDir, "summary.json")
	safeSummary := `{
  "schema":"execution-substrate.remote-alpha.runtime-security-boundary-check.v1",
  "redaction":{
    "root_tokens_persisted":false,
    "unseal_keys_persisted":false,
    "raw_secret_payloads_persisted":false,
    "codex_credentials_persisted":false
  }
}`
	if err := os.WriteFile(summaryPath, []byte(safeSummary), 0o600); err != nil {
		t.Fatalf("write summary: %v", err)
	}

	output, err := runSourcedRuntimeSecurityBoundaryHelper(t, os.Environ(), fmt.Sprintf(
		"remote_alpha_runtime_security_boundary_validate_summary_file %q",
		summaryPath,
	))
	if err != nil {
		t.Fatalf("expected validator to allow boolean redaction flags, got err=%v output=%s", err, string(output))
	}
}

func TestRemoteAlphaRuntimeSecurityBoundaryValidateSummaryRejectsOverclaimText(t *testing.T) {
	t.Parallel()

	for _, phrase := range []string{"full ES/runtime de-root", "rootless Nomad client", "governed execution proof", "Vault production readiness", "workload credential success", "support-bundle authority", "kernel patch authority", "production safety proof", "GOVERNED EXECUTION PROOF"} {
		t.Run(phrase, func(t *testing.T) {
			t.Parallel()

			tmpDir := t.TempDir()
			summaryPath := filepath.Join(tmpDir, "summary.json")
			overclaimSummary := fmt.Sprintf(`{"schema":"execution-substrate.remote-alpha.runtime-security-boundary-check.v1","summary":"this check proves %s"}`, phrase)
			if err := os.WriteFile(summaryPath, []byte(overclaimSummary), 0o600); err != nil {
				t.Fatalf("write summary: %v", err)
			}
			output, err := runSourcedRuntimeSecurityBoundaryHelper(t, os.Environ(), fmt.Sprintf(
				"remote_alpha_runtime_security_boundary_validate_summary_file %q",
				summaryPath,
			))
			if err == nil || !strings.Contains(string(output), "summary contains overclaim text") {
				t.Fatalf("validator accepted overclaim text %q: err=%v output=%q", phrase, err, output)
			}
		})
	}
}

const runtimeSecurityBoundaryFakeCommand = `#!/bin/sh
n=${0##*/}; d=$FAKE_DATA_DIR
[ -z "${STANDIN_CALLED_LOG:-}" ] || printf '%s\n' "$n" >> "${STANDIN_CALLED_LOG}"
case "$n" in
systemctl) [ "$1" = show ] && [ -f "$d/systemctl/$2" ] && { cat "$d/systemctl/$2"; exit 0; }; exit 1;;
spire-server) [ "$1" = entry ] && [ "$2" = show ] && [ -f "$d/spire-selectors" ] && { cat "$d/spire-selectors"; exit 0; }; exit 1;;
pro) [ "$1" = fix ] && [ "$3" = --dry-run ] && [ -f "$d/pro/$2" ] && { cat "$d/pro/$2"; exit 0; }; exit 1;;
python3)
  modprobe_dirs="\"$d/etc/modprobe.d\", \"$d/lib/modprobe.d\", \"$d/usr/lib/modprobe.d\""
  sed -e "s|\"/etc/modprobe.d\", \"/lib/modprobe.d\", \"/usr/lib/modprobe.d\"|${modprobe_dirs}|" \
    -e "s|https://127.0.0.1:4646|https://127.0.0.1:${FAKE_NOMAD_PORT:-1}|" | exec __REAL_PYTHON__ "$@";;
dnf|yum) [ "$1" = updateinfo ] && [ "$2" = info ] && [ -f "$d/$n/$4" ] && { cat "$d/$n/$4"; exit "$(cat "$d/$n-rc" 2>/dev/null || echo 0)"; }; exit 1;;
lsmod) if [ -f "$d/lsmod" ]; then cat "$d/lsmod"; else echo Header; fi; exit 0;;
modinfo) [ -f "$d/modinfo" ] && { cat "$d/modinfo"; exit 0; }; exit 1;;
modprobe) [ "$1" = --showconfig ] && [ -f "$d/modprobe-showconfig" ] && { cat "$d/modprobe-showconfig"; exit 0; }
  [ "$1" = -n ] && [ "$3" = algif_aead ] && [ -f "$d/modprobe-dryrun" ] && { cat "$d/modprobe-dryrun"; exit 0; }; exit 1;;
uname) [ "$1" = -a ] && [ -f "$d/uname-a" ] && { cat "$d/uname-a"; exit 0; }
  [ "$1" = -r ] && [ -f "$d/uname-r" ] && { cat "$d/uname-r"; exit 0; }; exit 1;;
docker) if [ "$1" = version ]; then [ -f "$d/docker-version" ] && cat "$d/docker-version"; exit "$(cat "$d/docker-version-rc" 2>/dev/null || echo 0)"; fi
  if [ "$1" = info ]; then rc=$(cat "$d/docker-info-rc" 2>/dev/null || echo 0); [ -f "$d/docker-info" ] && cat "$d/docker-info"; [ "$rc" = 0 ] || echo fail >&2; exit "$rc"; fi; exit 1;;
ps) exit 0;;
*) exit 1;;
esac
`

type runtimeSecurityBoundaryFakeHost struct {
	binDir     string
	target     string
	pythonPath string
	sedPath    string
	mktempPath string
}

func newRuntimeSecurityBoundaryFakeHost(t *testing.T) runtimeSecurityBoundaryFakeHost {
	t.Helper()
	root := t.TempDir()
	target := filepath.Join(root, "fake-command")
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("look up python3: %v", err)
	}
	sedPath, err := exec.LookPath("sed")
	if err != nil {
		t.Fatalf("look up sed: %v", err)
	}
	mktempPath, err := exec.LookPath("mktemp")
	if err != nil {
		t.Fatalf("look up mktemp: %v", err)
	}
	fakeCommand := strings.Replace(runtimeSecurityBoundaryFakeCommand, "__REAL_PYTHON__", fmt.Sprintf("%q", pythonPath), 1)
	writeExecutable(t, root, "fake-command", fakeCommand)
	host := runtimeSecurityBoundaryFakeHost{
		binDir:     filepath.Join(root, "bin"),
		target:     target,
		pythonPath: target,
		sedPath:    sedPath,
		mktempPath: mktempPath,
	}
	if err := os.MkdirAll(host.binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"systemctl", "spire-server", "pro", "lsmod", "modinfo", "modprobe", "uname", "docker", "ps", "dnf", "yum"} {
		if err := os.Symlink(target, filepath.Join(host.binDir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(host.pythonPath, filepath.Join(host.binDir, "python3")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sedPath, filepath.Join(host.binDir, "sed")); err != nil {
		t.Fatal(err)
	}
	return host
}
func (h runtimeSecurityBoundaryFakeHost) binWithout(t *testing.T, omit ...string) string {
	dir := t.TempDir()
	links := map[string]string{
		"systemctl":    h.target,
		"spire-server": h.target,
		"pro":          h.target,
		"lsmod":        h.target,
		"modinfo":      h.target,
		"modprobe":     h.target,
		"uname":        h.target,
		"docker":       h.target,
		"ps":           h.target,
		"dnf":          h.target,
		"yum":          h.target,
		"python3":      h.pythonPath,
		"sed":          h.sedPath,
		"mktemp":       h.mktempPath,
		"cat":          "/bin/cat",
	}
	for _, name := range omit {
		delete(links, name)
	}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}
func writeRuntimeSecurityBoundaryTestFile(t *testing.T, dir, name, content string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write fake data %s: %v", name, err)
	}
}
func newRuntimeSecurityBoundaryFakeData(t *testing.T) string {
	dir := t.TempDir()
	writeRuntimeSecurityBoundaryTestFile(t, dir, "systemctl/nomad", "User=\nGroup=\nFragmentPath=/etc/systemd/system/nomad.service\nExecStart="+defaultFakeNomadExecStart+"\n")
	writeRuntimeSecurityBoundaryTestFile(t, dir, "uname-a", "Linux m75q-test 6.17.0-14-generic x86_64 GNU/Linux\n")
	writeRuntimeSecurityBoundaryTestFile(t, dir, "uname-r", "6.17.0-14-generic\n")
	return dir
}
func runRuntimeSecurityBoundaryFakeHost(t *testing.T, binDir, dataDir string, extraEnv []string, args ...string) ([]byte, error) {
	return runRemoteRuntimeSecurityBoundaryCheckScript(
		t,
		runtimeSecurityBoundaryFakeHostEnvironment(t, binDir, dataDir, extraEnv...),
		args...,
	)
}
func runRuntimeSecurityBoundaryFakePayload(t *testing.T, binDir, dataDir string, extraEnv []string, args ...string) map[string]any {
	output, err := runRuntimeSecurityBoundaryFakeHost(t, binDir, dataDir, extraEnv, args...)
	if err == nil {
		t.Fatal("expected checker to exit non-zero while blockers are present")
	}
	return parseRuntimeSecurityBoundaryOutput(t, output)
}
func writeRuntimeSecurityBoundaryStandardConfig(t *testing.T) (string, []string) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "es.json")
	writeRuntimeSecurityBoundaryConfig(t, configPath, filepath.Join(dir, "es-runtime-support"), "")
	return configPath, []string{"--config-path", configPath}
}
func TestRemoteAlphaRuntimeSecurityBoundaryRules(t *testing.T) {
	t.Parallel()
	host := newRuntimeSecurityBoundaryFakeHost(t)
	scriptPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_runtime_security_boundary_check.sh")
	runStreams := func(t *testing.T, env []string, args ...string) (string, string, int) {
		t.Helper()
		cmd := exec.Command("/bin/bash", append([]string{scriptPath}, args...)...)
		cmd.Dir = executionSubstrateRepoRoot
		cmd.Env = env
		var stdout, stderr strings.Builder
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		code := 0
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else if err != nil {
			t.Fatalf("run checker: %v", err)
		}
		return stdout.String(), stderr.String(), code
	}
	t.Run("unknown argument exits 2 on stderr with no output", func(t *testing.T) {
		t.Parallel()
		stdout, stderr, code := runStreams(t, envWithExactPath(t, "/usr/bin:/bin", "HOME="+t.TempDir()), "--no-such-option")
		if code != 2 || stdout != "" || !strings.Contains(stderr, "unknown argument: --no-such-option") || !strings.Contains(stderr, "Usage:") {
			t.Fatalf("unknown argument: code=%d stdout=%q stderr=%q; want exit 2, empty stdout, refusal and usage on stderr", code, stdout, stderr)
		}
	})
	t.Run("missing python3 refuses before running the checker", func(t *testing.T) {
		t.Parallel()
		emptyBin := t.TempDir()
		stdout, stderr, code := runStreams(t, []string{"PATH=" + emptyBin, "HOME=" + emptyBin})
		if code != 1 || stdout != "" || !strings.Contains(stderr, "python3 is required") {
			t.Fatalf("missing python3: code=%d stdout=%q stderr=%q; want exit 1 and python3 refusal", code, stdout, stderr)
		}
	})
	t.Run("summary path writes nested artifact with stdout JSON and mode 0644", func(t *testing.T) {
		t.Parallel()
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		summaryPath := filepath.Join(remoteAlphaOutputDirTempDir(t), "nested", "runtime-security-boundary-check.json")
		output, err := runRuntimeSecurityBoundaryFakeHost(t, host.binDir, dataDir, nil, append(args, "--summary-path", summaryPath)...)
		if err == nil || err.(*exec.ExitError).ExitCode() != 1 {
			t.Fatalf("checker exit = %v, want exit 1 with blockers", err)
		}
		artifact, readErr := os.ReadFile(summaryPath)
		if readErr != nil || string(artifact) != string(output) {
			t.Fatalf("summary artifact read err=%v artifact=%q stdout=%q", readErr, artifact, output)
		}
		if info, statErr := os.Stat(summaryPath); statErr != nil || info.Mode().Perm() != 0o644 {
			t.Fatalf("summary artifact mode err=%v info=%v, want 0644", statErr, info)
		}
	})
	for _, secret := range runtimeSecurityBoundaryKeyForms() {
		t.Run("summary validation failure does not print or install "+secret, func(t *testing.T) {
			t.Parallel()
			dataDir := newRuntimeSecurityBoundaryFakeData(t)
			configPath, _ := writeRuntimeSecurityBoundaryStandardConfig(t)
			writeRuntimeSecurityBoundaryConfig(t, configPath, secret, "")
			summaryPath := filepath.Join(remoteAlphaOutputDirTempDir(t), "summary.json")
			output, err := runRuntimeSecurityBoundaryFakeHost(t, host.binDir, dataDir, nil, "--config-path", configPath, "--summary-path", summaryPath)
			if err == nil || !strings.Contains(string(output), "summary contains secret-like material") || strings.Contains(string(output), secret) {
				t.Fatalf("validation failure output=%q err=%v", output, err)
			}
			if _, statErr := os.Lstat(summaryPath); !os.IsNotExist(statErr) {
				t.Fatalf("summary artifact should not exist after failed validation: %v", statErr)
			}
		})
	}
	t.Run("default config paths and environment overrides", func(t *testing.T) {
		t.Parallel()
		body := `remote_alpha_runtime_security_boundary_defaults
printf '%s' "$REMOTE_ALPHA_RUNTIME_SECURITY_BOUNDARY_CONFIG_PATH"`
		output, err := runSourcedRuntimeSecurityBoundaryHelper(t, []string{"PATH=/usr/bin:/bin"}, body)
		want := "/etc/execution-substrate/es.json"
		if err != nil || string(output) != want {
			t.Fatalf("defaults = %q err=%v, want %q", output, err, want)
		}
		override, err := runSourcedRuntimeSecurityBoundaryHelper(t, []string{"PATH=/usr/bin:/bin", "REMOTE_ALPHA_RUNTIME_SECURITY_BOUNDARY_CONFIG_PATH=/tmp/custom-es.json"}, body)
		wantOverride := "/tmp/custom-es.json"
		if err != nil || string(override) != wantOverride {
			t.Fatalf("overridden defaults = %q err=%v, want %q", override, err, wantOverride)
		}
	})
	t.Run("vendor evidence phrases classify CVE status", func(t *testing.T) {
		t.Parallel()
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		for _, tc := range []struct{ phrase, want string }{
			{"CVE-2026-31431 still affected", "vulnerable"},
			{"CVE-2026-31431 is not resolved", "vulnerable"},
			{"CVE-2026-31431 no fix is available yet", "vulnerable"},
			{"CVE-2026-31431 is resolved", "fixed"},
			{"CVE-2026-31431 no affected packages", "fixed"},
			{"CVE-2026-31431 already fixed", "fixed"},
			{"CVE-2026-31431 does not affect your system", "not_affected"},
			{"CVE-2026-31431 status\nnot affected", "not_affected"},
		} {
			writeRuntimeSecurityBoundaryTestFile(t, dataDir, "pro/CVE-2026-31431", tc.phrase+"\n")
			payload := runRuntimeSecurityBoundaryFakePayload(t, host.binDir, dataDir, nil, args...)
			cve := mustJSONMapField(t, mustJSONMapField(t, payload, "cve_readiness"), "cve_2026_31431")
			if cve["classification"] != tc.want || cve["vendor_status_directly_observed"] != true || len(jsonStringSlice(t, cve["summary_lines"])) != strings.Count(tc.phrase, "\n")+1 {
				t.Fatalf("%q: cve=%v, want %s directly observed with matching summary lines", tc.phrase, cve, tc.want)
			}
		}
	})
	t.Run("vendor evidence summary lines keep each phrase without the CVE number", func(t *testing.T) {
		t.Parallel()
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		for _, tc := range []struct {
			name, line, want string
		}{
			{"affected source package", "affected source package is listed", "unknown"},
			{"packages are still affected", "packages are still affected", "vulnerable"},
			{"no fix is available yet", "no fix is available yet", "vulnerable"},
			{"is not resolved", "is not resolved", "vulnerable"},
			{"is resolved", "is resolved", "fixed"},
			{"not affected", "not affected", "not_affected"},
		} {
			writeRuntimeSecurityBoundaryTestFile(t, dataDir, "pro/CVE-2026-31431", tc.line+"\n")
			payload := runRuntimeSecurityBoundaryFakePayload(t, host.binDir, dataDir, nil, args...)
			cve := mustJSONMapField(t, mustJSONMapField(t, payload, "cve_readiness"), "cve_2026_31431")
			lines := jsonStringSlice(t, cve["summary_lines"])
			if cve["classification"] != tc.want || len(lines) != 1 || lines[0] != tc.line {
				t.Fatalf("%s: cve=%v lines=%v, want classification=%s with exactly [%q]", tc.name, cve, lines, tc.want, tc.line)
			}
		}
	})
	t.Run("proc modules is authoritative and accepts hyphenated module names", func(t *testing.T) {
		t.Parallel()
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "pro/CVE-2026-31431", fakeUbuntuProCVEOutput("CVE-2026-31431", "vulnerable")+"\n")
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "proc_modules", "algif-aead 16384 0 - Live 0x00000000\n")
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "lsmod", "Module Size Used by\n")
		payload := runRuntimeSecurityBoundaryFakePayload(t, host.binDir, dataDir, nil, args...)
		algif := mustJSONMapField(t, mustJSONMapField(t, payload, "cve_readiness"), "algif_aead")
		if algif["algif_aead_loaded"] != true || algif["algif_aead_mitigation_verified"] != false || algif["algif_aead_loaded_evidence_source"] != filepath.Join(dataDir, "proc_modules") {
			t.Fatalf("algif=%v, want loaded from proc_modules with hyphen normalization", algif)
		}
	})
	t.Run("modprobe policy recognition rules", func(t *testing.T) {
		t.Parallel()
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "pro/CVE-2026-31431", fakeUbuntuProCVEOutput("CVE-2026-31431", "vulnerable")+"\n")
		for _, tc := range []struct {
			name, showconfig, dryrun string
			want                     bool
		}{
			{"blacklist only", "blacklist algif_aead\n", "insmod /x.ko\n", true},
			{"showconfig install only", "install algif_aead /bin/false\n", "insmod /x.ko\n", true},
			{"dryrun install only", "", "install /bin/false\n", true},
			{"dryrun true command", "", "install /bin/true\n", true},
			{"dryrun colon command", "", "install :\n", true},
			{"dryrun nonblocking install command", "", "install /bin/echo harmless\n", false},
			{"true command", "install algif_aead /usr/bin/true\n", "insmod /x.ko\n", true},
			{"colon command", "install algif_aead :\n", "insmod /x.ko\n", true},
			{"nonblocking install command", "install algif_aead /bin/echo harmless\n", "insmod /x.ko\n", false},
			{"commented policy", "# blacklist algif_aead\n# install algif_aead /bin/false\n", "insmod /x.ko\n# install /bin/false\n", false},
			{"inline comment after install", "install algif_aead /bin/false#comment\n", "insmod /x.ko\n", true},
		} {
			writeRuntimeSecurityBoundaryTestFile(t, dataDir, "modprobe-showconfig", tc.showconfig)
			writeRuntimeSecurityBoundaryTestFile(t, dataDir, "modprobe-dryrun", tc.dryrun)
			payload := runRuntimeSecurityBoundaryFakePayload(t, host.binDir, dataDir, nil, args...)
			algif := mustJSONMapField(t, mustJSONMapField(t, payload, "cve_readiness"), "algif_aead")
			if algif["algif_aead_autoload_blocked"] != tc.want || algif["algif_aead_mitigation_verified"] != tc.want {
				t.Fatalf("%s: algif=%v, want blocked=%v", tc.name, algif, tc.want)
			}
		}
	})
	t.Run("modprobe policy directory file is checked", func(t *testing.T) {
		t.Parallel()
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "pro/CVE-2026-31431", fakeUbuntuProCVEOutput("CVE-2026-31431", "vulnerable")+"\n")
		policyPath := filepath.Join(dataDir, "etc", "modprobe.d", "algif.conf")
		for _, tc := range []struct {
			name, command string
			want          bool
		}{
			{"nonblocking command does not block", "install algif_aead /bin/echo", false},
			{"false command blocks", "install algif_aead /bin/false", true},
		} {
			writeRuntimeSecurityBoundaryTestFile(t, dataDir, "etc/modprobe.d/algif.conf", tc.command+"\n")
			payload := runRuntimeSecurityBoundaryFakePayload(t, host.binDir, dataDir, nil, args...)
			algif := mustJSONMapField(t, mustJSONMapField(t, payload, "cve_readiness"), "algif_aead")
			sources := jsonStringSlice(t, algif["algif_aead_policy_checked_sources"])
			missingLib := filepath.Join(dataDir, "lib", "modprobe.d") + ":not_present"
			missingUsrLib := filepath.Join(dataDir, "usr", "lib", "modprobe.d") + ":not_present"
			if algif["algif_aead_autoload_blocked"] != tc.want ||
				len(sources) != 5 ||
				sources[0] != policyPath ||
				sources[1] != missingLib ||
				sources[2] != missingUsrLib {
				t.Fatalf(
					"%s: algif=%v sources=%v, want blocked=%v with the policy first and missing folders reported",
					tc.name,
					algif,
					sources,
					tc.want,
				)
			}
		}
	})
	t.Run("modprobe policy third folder counts when first two are missing", func(t *testing.T) {
		t.Parallel()
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "pro/CVE-2026-31431", fakeUbuntuProCVEOutput("CVE-2026-31431", "vulnerable")+"\n")
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "usr/lib/modprobe.d/algif.conf", "blacklist algif_aead\n")
		thirdPath := filepath.Join(dataDir, "usr", "lib", "modprobe.d", "algif.conf")
		payload := runRuntimeSecurityBoundaryFakePayload(t, host.binDir, dataDir, nil, args...)
		algif := mustJSONMapField(t, mustJSONMapField(t, payload, "cve_readiness"), "algif_aead")
		checked := jsonStringSlice(t, algif["algif_aead_policy_checked_sources"])
		missingEtc := filepath.Join(dataDir, "etc", "modprobe.d") + ":not_present"
		missingLib := filepath.Join(dataDir, "lib", "modprobe.d") + ":not_present"
		if algif["algif_aead_autoload_blocked"] != true ||
			algif["algif_aead_mitigation_verified"] != true ||
			!strings.HasPrefix(fmt.Sprint(algif["algif_aead_blocking_policy_source"]), thirdPath+":1:") ||
			len(checked) != 5 ||
			checked[0] != missingEtc ||
			checked[1] != missingLib ||
			checked[2] != thirdPath {
			t.Fatalf(
				"third folder policy: algif=%v checked=%v, want blocked from %q after missing first two folders",
				algif,
				checked,
				thirdPath,
			)
		}
	})
	t.Run("modprobe policy read failure continues to next file", func(t *testing.T) {
		t.Parallel()
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "pro/CVE-2026-31431", fakeUbuntuProCVEOutput("CVE-2026-31431", "vulnerable")+"\n")
		policyDir := filepath.Join(dataDir, "etc", "modprobe.d")
		unreadablePath := filepath.Join(policyDir, "00-unreadable.conf")
		if err := os.MkdirAll(unreadablePath, 0o755); err != nil {
			t.Fatalf("mkdir unreadable conf folder: %v", err)
		}
		nextPath := filepath.Join(policyDir, "zz-policy.conf")
		if err := os.WriteFile(nextPath, []byte("blacklist algif_aead\n"), 0o644); err != nil {
			t.Fatalf("write next conf: %v", err)
		}
		payload := runRuntimeSecurityBoundaryFakePayload(t, host.binDir, dataDir, nil, args...)
		algif := mustJSONMapField(t, mustJSONMapField(t, payload, "cve_readiness"), "algif_aead")
		checked := jsonStringSlice(t, algif["algif_aead_policy_checked_sources"])
		if algif["algif_aead_autoload_blocked"] != true ||
			!strings.HasPrefix(fmt.Sprint(algif["algif_aead_blocking_policy_source"]), nextPath+":1:") ||
			len(checked) < 2 ||
			checked[0] != unreadablePath ||
			checked[1] != nextPath {
			t.Fatalf(
				"unreadable conf: algif=%v checked=%v, want next file %q to block load",
				algif,
				checked,
				nextPath,
			)
		}
	})
	t.Run("modprobe policy ignores files not ending in conf", func(t *testing.T) {
		t.Parallel()
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "pro/CVE-2026-31431", fakeUbuntuProCVEOutput("CVE-2026-31431", "vulnerable")+"\n")
		ignoredPath := filepath.Join(dataDir, "etc", "modprobe.d", "algif.conf.disabled")
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "etc/modprobe.d/algif.conf.disabled", "blacklist algif_aead\n")
		payload := runRuntimeSecurityBoundaryFakePayload(t, host.binDir, dataDir, nil, args...)
		algif := mustJSONMapField(t, mustJSONMapField(t, payload, "cve_readiness"), "algif_aead")
		checked := jsonStringSlice(t, algif["algif_aead_policy_checked_sources"])
		for _, path := range checked {
			if path == ignoredPath {
				t.Fatalf("conf filter read %q: algif=%v checked=%v", ignoredPath, algif, checked)
			}
		}
		if algif["algif_aead_autoload_blocked"] != false || fmt.Sprint(algif["algif_aead_blocking_policy_source"]) != "" {
			t.Fatalf("non-conf file changed policy: algif=%v checked=%v, want not blocked", algif, checked)
		}
	})
	t.Run("mitigation requires the module to be not loaded", func(t *testing.T) {
		t.Parallel()
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "modprobe-showconfig", "blacklist algif_aead\n")
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "pro/CVE-2026-31431", fakeUbuntuProCVEOutput("CVE-2026-31431", "vulnerable")+"\n")
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "proc_modules", "algif_aead 16384 0 - Live 0x00000000\n")
		payload := runRuntimeSecurityBoundaryFakePayload(t, host.binDir, dataDir, nil, args...)
		readiness := mustJSONMapField(t, payload, "cve_readiness")
		algif := mustJSONMapField(t, readiness, "algif_aead")
		cve := mustJSONMapField(t, readiness, "cve_2026_31431")
		if algif["algif_aead_loaded"] != true || algif["algif_aead_autoload_blocked"] != true || algif["algif_aead_mitigation_verified"] != false || algif["algif_aead_module_present"] != false || algif["module_load_attempted"] != false || algif["module_unload_attempted"] != false || cve["classification"] != "vulnerable" {
			t.Fatalf("loaded module with blocking policy: algif=%v cve=%v", algif, cve)
		}
	})
	t.Run("CVE-2026-31465 FUSE path and runtime chain severity", func(t *testing.T) {
		t.Parallel()
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "pro/CVE-2026-31465", fakeUbuntuProCVEOutput("CVE-2026-31465", "vulnerable")+"\n")
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "docker-info", "StorageDriver=fuse-overlayfs\nCgroupDriver=cgroupfs\nDefaultRuntime=runc\nRuntimes={\"runc\":{},\"crun\":{}}\nSecurityOptions=[]\n")
		payload := runRuntimeSecurityBoundaryFakePayload(t, host.binDir, dataDir, nil, args...)
		surfaces := mustJSONMapField(t, payload, "surfaces")
		surface := mustJSONMapField(t, surfaces, "cve_2026_31465_readiness")
		findings := arrayMapBySurface(t, mustJSONArray(t, payload, "least_privilege_findings"))
		if surface["classification"] != "blocker" || findings["cve_2026_31465_readiness"]["severity"] != "blocker" || surface["classification_value"] != "vulnerable" || surface["fuse_fuse_overlayfs_in_actual_path"] != "yes" {
			t.Fatalf("CVE-2026-31465 FUSE surface=%v finding=%v, want blocker vulnerable yes", surface, findings["cve_2026_31465_readiness"])
		}
		if _, ok := arrayMapBySurface(t, mustJSONArray(t, payload, "blockers"))["cve_2026_31465_readiness"]; !ok {
			t.Fatal("vulnerable CVE-2026-31465 on FUSE path must be a blocker")
		}
		chain := mustJSONMapField(t, payload, "runtime_chain")
		chainSurface := mustJSONMapField(t, surfaces, "docker_nomad_runtime_storage_chain")
		if chain["docker_nomad_runtime_storage_chain"] != "partial" || chain["fuse_fuse_overlayfs_in_actual_path"] != "yes" || chain["podman_crun_in_actual_path"] != "yes" || chainSurface["classification"] != "not_evaluated" || findings["docker_nomad_runtime_storage_chain"]["severity"] != "blocker" || chainSurface["observation_status"] != "not_evaluated" {
			t.Fatalf("runtime chain=%v surface=%v finding=%v, want partial evidence with crun and FUSE and blocker not_evaluated", chain, chainSurface, findings["docker_nomad_runtime_storage_chain"])
		}
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "docker-info", "StorageDriver=overlay2\nCgroupDriver=cgroupfs\nDefaultRuntime=runc\nRuntimes={\"runc\":{}}\nSecurityOptions=[]\n")
		payload = runRuntimeSecurityBoundaryFakePayload(t, host.binDir, dataDir, nil, args...)
		surface = mustJSONMapField(t, mustJSONMapField(t, payload, "surfaces"), "cve_2026_31465_readiness")
		findings = arrayMapBySurface(t, mustJSONArray(t, payload, "least_privilege_findings"))
		if surface["classification"] != "evidence_only" || findings["cve_2026_31465_readiness"]["severity"] != "warning" || surface["classification_value"] != "vulnerable" || surface["fuse_fuse_overlayfs_in_actual_path"] != "no" {
			t.Fatalf("non-FUSE CVE-2026-31465 surface=%v finding=%v, want warning vulnerable no", surface, findings["cve_2026_31465_readiness"])
		}
		if _, ok := arrayMapBySurface(t, mustJSONArray(t, payload, "blockers"))["cve_2026_31465_readiness"]; ok {
			t.Fatal("non-FUSE vulnerable CVE-2026-31465 must not be a blocker")
		}
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "docker-info-rc", "1")
		payload = runRuntimeSecurityBoundaryFakePayload(t, host.binDir, dataDir, nil, args...)
		chain = mustJSONMapField(t, payload, "runtime_chain")
		docker := mustJSONMapField(t, chain, "docker")
		if docker["info_observed"] != false || fmt.Sprint(docker["info_error"]) == "" || chain["docker_nomad_runtime_storage_chain"] != "unknown" {
			t.Fatalf("failed docker info chain=%v docker=%v, want clean unobserved error", chain, docker)
		}
	})
	t.Run("ambiguous Nomad role configs are reported honestly", func(t *testing.T) {
		t.Parallel()
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		configPath, _ := writeRuntimeSecurityBoundaryStandardConfig(t)
		configDir := filepath.Join(t.TempDir(), "nomad.d")
		writeRuntimeSecurityBoundaryTestFile(t, configDir, "a.hcl", "server { enabled = true }\nserver { enabled = false }\nclient { enabled = true }\n")
		writeRuntimeSecurityBoundaryTestFile(t, configDir, "b.hcl", "client { enabled = false }\n")
		execStart := fmt.Sprintf("{ path=/usr/bin/nomad ; argv[]=/usr/bin/nomad agent -config %s ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }", configDir)
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "systemctl/nomad", "User=\nGroup=\nFragmentPath=/etc/systemd/system/nomad.service\nExecStart="+execStart+"\n")
		payload := runRuntimeSecurityBoundaryFakePayload(t, host.binDir, dataDir, nil, "--config-path", configPath)
		surfaces := mustJSONMapField(t, payload, "surfaces")
		for _, name := range []string{"nomad_server_privilege_posture", "nomad_client_privilege_posture"} {
			surface := mustJSONMapField(t, surfaces, name)
			local := mustJSONMapField(t, mustJSONMapField(t, surface, "role_evidence"), "local_config")
			if surface["classification"] != "not_evaluated" || surface["evaluation_source"] != "combined_nomad_systemd_unit" || len(jsonStringSlice(t, local["config_paths_read"])) != 2 || len(jsonStringSlice(t, surface["nomad_roles_detected"])) != 0 || strings.Join(jsonStringSlice(t, local["ambiguous_roles"]), ",") != "client,server" || len(jsonStringSlice(t, local["detected_roles"])) != 0 {
				t.Fatalf("%s=%v local=%v, want ambiguous roles with two configs read", name, surface, local)
			}
		}
	})
	t.Run("root-managed Vault service and default Nomad service user", func(t *testing.T) {
		t.Parallel()
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "systemctl/vault", "User=0\nGroup=0\nFragmentPath=/etc/systemd/system/vault.service\nExecStart={ path=/usr/bin/vault ; argv[]=/usr/bin/vault server -config=/etc/vault.d/vault.hcl ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n")
		payload := runRuntimeSecurityBoundaryFakePayload(t, host.binDir, dataDir, nil, args...)
		surfaces := mustJSONMapField(t, payload, "surfaces")
		vault := mustJSONMapField(t, surfaces, "vault_service_account_posture")
		findings := arrayMapBySurface(t, mustJSONArray(t, payload, "least_privilege_findings"))
		if vault["classification"] != "operator_owned_posture" || findings["vault_service_account_posture"]["severity"] != "warning" || vault["observation_status"] != "observed" || vault["root_managed"] != true || vault["user"] != "0" {
			t.Fatalf("vault surface=%v finding=%v, want root-managed warning for uid 0", vault, findings["vault_service_account_posture"])
		}
		nomad := mustJSONMapField(t, surfaces, "nomad_server_privilege_posture")
		if nomad["user"] != "root" || nomad["group"] != "root" || nomad["root_managed"] != true {
			t.Fatalf("nomad surface=%v, want blank systemd user defaulting to root", nomad)
		}
	})
	t.Run("unavailable config file stays not_evaluated with reasons", func(t *testing.T) {
		t.Parallel()
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		configPath := filepath.Join(t.TempDir(), "missing-es.json")
		payload := runRuntimeSecurityBoundaryFakePayload(t, host.binDir, dataDir, nil, "--config-path", configPath)
		surfaces := mustJSONMapField(t, payload, "surfaces")
		notEvaluated := arrayMapBySurface(t, mustJSONArray(t, payload, "not_evaluated"))
		for _, name := range []string{"runtime_helper_root_start_posture", "spire_helper_private_socket_traversal", "workload_visible_identity_endpoint_contract", "workload_zone_handoff_posture"} {
			surface := mustJSONMapField(t, surfaces, name)
			if surface["observation_status"] != "not_evaluated" || !strings.Contains(fmt.Sprint(surface["observation_reason"]), configPath+" does not exist") {
				t.Fatalf("%s=%v, want not_evaluated naming %q", name, surface, configPath)
			}
			if _, ok := notEvaluated[name]; !ok {
				t.Fatalf("%s missing from not_evaluated list: %v", name, notEvaluated)
			}
		}
	})
	t.Run("observer token file must be regular UUID without following symlinks", func(t *testing.T) {
		t.Parallel()
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		dir := t.TempDir()
		valid := filepath.Join(dir, "token")
		writeRuntimeSecurityBoundaryTestFile(t, dir, "token", "01234567-89ab-cdef-0123-456789abcdef\n")
		link := filepath.Join(dir, "token-link")
		if err := os.Symlink(valid, link); err != nil {
			t.Fatal(err)
		}
		writeRuntimeSecurityBoundaryTestFile(t, dir, "bad-token", "not-a-token\n")
		writeRuntimeSecurityBoundaryTestFile(t, dir, "upper-token", "01234567-89AB-CDEF-0123-456789ABCDEF\n")
		writeRuntimeSecurityBoundaryTestFile(t, dir, "extra-token", "01234567-89ab-cdef-0123-456789abcdef\nextra\n")
		writeRuntimeSecurityBoundaryTestFile(t, dir, "token-dir/child", "x\n")
		for _, tc := range []struct{ name, path, want string }{
			{"symlink", link, link},
			{"content", filepath.Join(dir, "bad-token"), "does not hold one token"},
			{"uppercase UUID", filepath.Join(dir, "upper-token"), "does not hold one token"},
			{"extra content", filepath.Join(dir, "extra-token"), "does not hold one token"},
			{"directory", filepath.Join(dir, "token-dir"), "not a regular file"},
		} {
			output, err := runRuntimeSecurityBoundaryFakeHost(t, host.binDir, dataDir, []string{"NOMAD_TOKEN_FILE=" + tc.path}, args...)
			if err == nil {
				t.Fatalf("%s: expected checker to exit non-zero", tc.name)
			}
			payload := parseRuntimeSecurityBoundaryOutput(t, output)
			nomad := mustJSONMapField(t, mustJSONMapField(t, payload, "runtime_chain"), "nomad")
			apiError := fmt.Sprint(nomad["api_error"])
			if !strings.Contains(apiError, tc.want) || strings.Contains(string(output), "01234567-89ab-cdef-0123-456789abcdef") || strings.Contains(string(output), "not-a-token") {
				t.Fatalf("%s: api_error=%q output=%q, want error containing %q without token text", tc.name, apiError, output, tc.want)
			}
		}
	})
	t.Run("SPIRE alpha-only selector requires both root uid and gid", func(t *testing.T) {
		t.Parallel()
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		for _, selectors := range []string{"Selector : unix:uid:0\n", "Selector : unix:gid:0\n"} {
			writeRuntimeSecurityBoundaryTestFile(t, dataDir, "spire-selectors", selectors)
			payload := runRuntimeSecurityBoundaryFakePayload(t, host.binDir, dataDir, nil, args...)
			if surface := mustJSONMapField(t, mustJSONMapField(t, payload, "surfaces"), "broad_root_selector_posture"); surface["alpha_only"] != false {
				t.Fatalf("%q: %v, want alpha_only=false", selectors, surface)
			}
		}
	})
	t.Run("host inventory observed and uname unavailable", func(t *testing.T) {
		t.Parallel()
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		observed := runRuntimeSecurityBoundaryFakePayload(t, host.binDir, dataDir, nil, args...)
		if surface := mustJSONMapField(t, mustJSONMapField(t, observed, "surfaces"), "host_runtime_inventory"); surface["observation_status"] != "observed" || !strings.Contains(fmt.Sprint(mustJSONMapField(t, observed, "runtime_inventory")["uname"]), "Linux") {
			t.Fatalf("host inventory=%v, want observed Linux uname", surface)
		}
		unavailable := runRuntimeSecurityBoundaryFakePayload(t, host.binDir, dataDir, []string{"PATH=" + host.binWithout(t, "uname")}, args...)
		if surface := mustJSONMapField(t, mustJSONMapField(t, unavailable, "surfaces"), "host_runtime_inventory"); surface["observation_status"] != "not_evaluated" || mustJSONMapField(t, unavailable, "runtime_inventory")["uname"] != "" {
			t.Fatalf("host inventory=%v, want not_evaluated with no uname", surface)
		}
	})
	t.Run("Docker service inventory observed and unavailable", func(t *testing.T) {
		t.Parallel()
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "systemctl/docker", "User=root\nGroup=docker\nFragmentPath=/etc/systemd/system/docker.service\nExecStart={ path=/usr/bin/dockerd ; argv[]=/usr/bin/dockerd ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n")
		observed := runRuntimeSecurityBoundaryFakePayload(t, host.binDir, dataDir, nil, args...)
		services := mustJSONMapField(t, mustJSONMapField(t, observed, "runtime_inventory"), "services")
		if docker := mustJSONMapField(t, services, "docker"); docker["observed"] != true || docker["user"] != "root" || docker["group"] != "docker" {
			t.Fatalf("docker service observed=%v, want observed root:docker", docker)
		}
		_ = os.Remove(filepath.Join(dataDir, "systemctl/docker"))
		unavailable := runRuntimeSecurityBoundaryFakePayload(t, host.binDir, dataDir, nil, args...)
		services = mustJSONMapField(t, mustJSONMapField(t, unavailable, "runtime_inventory"), "services")
		if docker := mustJSONMapField(t, services, "docker"); docker["observed"] != false || !strings.Contains(fmt.Sprint(docker["error"]), "systemctl show docker failed") {
			t.Fatalf("docker service unavailable=%v, want unobserved error", docker)
		}
	})
	t.Run("non-Linux host reports no CVE-2026-31431 blocker", func(t *testing.T) {
		t.Parallel()
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "uname-a", "Darwin m75q-test 24.0.0 arm64\n")
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "uname-r", "24.0.0\n")
		for _, class := range []string{"vulnerable", "unknown"} {
			writeRuntimeSecurityBoundaryTestFile(t, dataDir, "pro/CVE-2026-31431", fakeUbuntuProCVEOutput("CVE-2026-31431", class)+"\n")
			payload := runRuntimeSecurityBoundaryFakePayload(t, host.binDir, dataDir, nil, args...)
			surface := mustJSONMapField(t, mustJSONMapField(t, payload, "surfaces"), "cve_2026_31431_readiness")
			findings := arrayMapBySurface(t, mustJSONArray(t, payload, "least_privilege_findings"))
			_, blocked := arrayMapBySurface(t, mustJSONArray(t, payload, "blockers"))["cve_2026_31431_readiness"]
			if surface["classification"] != "evidence_only" ||
				surface["classification_value"] != class ||
				findings["cve_2026_31431_readiness"]["severity"] != "info" ||
				blocked {
				t.Fatalf(
					"non-Linux %s surface=%v finding=%v blocked=%v, want evidence_only info not blocked",
					class,
					surface,
					findings["cve_2026_31431_readiness"],
					blocked,
				)
			}
		}
	})
	t.Run("non-Linux mitigated host reports no blocker or warning", func(t *testing.T) {
		t.Parallel()
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "uname-a", "Darwin m75q-test 24.0.0 arm64\n")
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "uname-r", "24.0.0\n")
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "pro/CVE-2026-31431", fakeUbuntuProCVEOutput("CVE-2026-31431", "vulnerable")+"\n")
		writeRuntimeSecurityBoundaryTestFile(t, dataDir, "modprobe-showconfig", "blacklist algif_aead\n")
		payload := runRuntimeSecurityBoundaryFakePayload(t, host.binDir, dataDir, nil, args...)
		cve := mustJSONMapField(t, mustJSONMapField(t, payload, "cve_readiness"), "cve_2026_31431")
		surface := mustJSONMapField(t, mustJSONMapField(t, payload, "surfaces"), "cve_2026_31431_readiness")
		findings := arrayMapBySurface(t, mustJSONArray(t, payload, "least_privilege_findings"))
		_, blocked := arrayMapBySurface(t, mustJSONArray(t, payload, "blockers"))["cve_2026_31431_readiness"]
		if cve["classification"] != "mitigated_not_fixed" ||
			surface["classification"] != "evidence_only" ||
			surface["classification_value"] != "mitigated_not_fixed" ||
			findings["cve_2026_31431_readiness"]["severity"] != "info" ||
			blocked {
			t.Fatalf(
				"non-Linux mitigated cve=%v surface=%v finding=%v blocked=%v, want evidence_only info not blocked",
				cve,
				surface,
				findings["cve_2026_31431_readiness"],
				blocked,
			)
		}
	})
	for _, tc := range [][5]string{
		{"dnf not found", "dnf", "package not found\n", "0", "not_affected"},
		{"dnf fixed", "dnf", "No matching packages to update\n", "0", "not_affected"},
		{"dnf vulnerable", "dnf", "CVE-2026-31431 update available\n", "0", "vulnerable"},
		{"dnf tool failure", "dnf", "Error: metadata unavailable\n", "1", "unknown"},
		{"yum not found", "yum", "package not found\n", "0", "not_affected"},
		{"yum fixed", "yum", "No matching packages to update\n", "0", "not_affected"},
		{"yum vulnerable", "yum", "CVE-2026-31431 update available\n", "0", "vulnerable"},
		{"yum tool failure", "yum", "Error: metadata unavailable\n", "1", "unknown"},
	} {
		name, tool, output, rc, want := tc[0], tc[1], tc[2], tc[3], tc[4]
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dataDir := newRuntimeSecurityBoundaryFakeData(t)
			_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
			writeRuntimeSecurityBoundaryTestFile(t, dataDir, tool+"/CVE-2026-31431", output)
			writeRuntimeSecurityBoundaryTestFile(t, dataDir, tool+"-rc", rc)
			omit := []string{"pro"}
			if tool == "yum" {
				omit = append(omit, "dnf")
			}
			payload := runRuntimeSecurityBoundaryFakePayload(t, host.binDir, dataDir, []string{"PATH=" + host.binWithout(t, omit...)}, args...)
			cve := mustJSONMapField(t, mustJSONMapField(t, payload, "cve_readiness"), "cve_2026_31431")
			if cve["classification"] != want || cve["vendor_status_directly_observed"] != (want != "unknown") || cve["evidence_source"] != tool+"_updateinfo" || fmt.Sprint(cve["command"]) != tool+" updateinfo info --cve CVE-2026-31431" || fmt.Sprint(cve["returncode"]) != rc {
				t.Fatalf("%s: cve=%v, want %s directly_observed=%v rc=%s", name, cve, want, want != "unknown", rc)
			}
		})
	}
}
func startRuntimeSecurityBoundaryNomadServer(t *testing.T, handler http.Handler, mode string) (string, string) {
	server := httptest.NewUnstartedServer(handler)
	if mode == "tls12" {
		server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	}
	caPath := ""
	if mode == "http" {
		server.Start()
	} else {
		server.StartTLS()
		caPath = filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(server.Close)
	return caPath, fmt.Sprint(server.Listener.Addr().(*net.TCPAddr).Port)
}

type runtimeSecurityBoundaryNomadStandIn struct {
	mu       sync.Mutex
	requests []string
	respond  func(http.ResponseWriter, *http.Request)
}

func (s *runtimeSecurityBoundaryNomadStandIn) handler(writer http.ResponseWriter, request *http.Request) {
	s.mu.Lock()
	s.requests = append(s.requests, fmt.Sprintf("%s|%s|%s", request.URL.Path, request.URL.RawQuery, request.Header.Get("X-Nomad-Token")))
	s.mu.Unlock()
	if s.respond != nil {
		s.respond(writer, request)
		return
	}
	runtimeSecurityBoundaryNomadOK(writer, request.URL.Path)
}
func (s *runtimeSecurityBoundaryNomadStandIn) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	got := append([]string(nil), s.requests...)
	s.requests = nil
	return got
}
func runtimeSecurityBoundaryNomadOK(writer http.ResponseWriter, path string) {
	pad := strings.Repeat("x", 4096)
	body := map[string]string{"/v1/agent/self": fmt.Sprintf(`{"config":{"Datacenter":"dc1","Server":{"Enabled":true}},"member":{"name":"nomad-one","addr":"127.0.0.1"},"Pad":"%s"}`, pad), "/v1/nodes": fmt.Sprintf(`[{"ID":"node-1","Pad":"%s"}]`, pad), "/v1/node/node-1": fmt.Sprintf(`{"ID":"node-1","Name":"node-one","Status":"ready","Attributes":{"driver.docker":"1"},"Pad":"%s"}`, pad)}[path]
	if body == "" {
		writer.WriteHeader(http.StatusNotFound)
		return
	}
	fmt.Fprint(writer, body)
}
func TestRemoteAlphaRuntimeSecurityBoundaryNomadAPI(t *testing.T) {
	t.Parallel()
	host := newRuntimeSecurityBoundaryFakeHost(t)
	dataDir := newRuntimeSecurityBoundaryFakeData(t)
	_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
	token := "7a6b5c4d-3e2f-4a1b-9c8d-7e6f5a4b3c2d"
	tokenPath := filepath.Join(t.TempDir(), "observer-token")
	writeRuntimeSecurityBoundaryTestFile(t, filepath.Dir(tokenPath), filepath.Base(tokenPath), token+"\n")
	otherCA := repoPath("testdata/remote_alpha_es_tls_status/openssl3_public_cert.pem")
	wantRequests := "/v1/agent/self||" + token + "\n/v1/nodes||" + token + "\n/v1/node/node-1||" + token
	run := func(t *testing.T, caPath, port string, extraEnv ...string) ([]byte, map[string]any) {
		t.Helper()
		env := []string{
			"NOMAD_CACERT=" + caPath,
			"NOMAD_TOKEN_FILE=" + tokenPath,
			"FAKE_NOMAD_PORT=" + port,
			"HTTPS_PROXY=http://127.0.0.1:1",
			"https_proxy=http://127.0.0.1:1",
			"NO_PROXY=",
			"no_proxy=",
		}
		env = append(env, extraEnv...)
		output, err := runRuntimeSecurityBoundaryFakeHost(t, host.binDir, dataDir, env, args...)
		if err == nil {
			t.Fatal("expected checker to exit non-zero while blockers are present")
		}
		return output, parseRuntimeSecurityBoundaryOutput(t, output)
	}
	var secondHit atomic.Int32
	second := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) { secondHit.Add(1) }))
	t.Cleanup(second.Close)
	badJSON := func(path string) func(http.ResponseWriter, *http.Request) {
		return func(writer http.ResponseWriter, request *http.Request) {
			if request.URL.Path == path {
				fmt.Fprint(writer, "not json")
				return
			}
			runtimeSecurityBoundaryNomadOK(writer, request.URL.Path)
		}
	}
	slowAt := func(path string) func(http.ResponseWriter, *http.Request) {
		return func(writer http.ResponseWriter, request *http.Request) {
			if request.URL.Path == path {
				select {
				case <-time.After(10 * time.Second):
				case <-request.Context().Done():
					return
				}
			}
			runtimeSecurityBoundaryNomadOK(writer, request.URL.Path)
		}
	}
	statusError := func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusInternalServerError)
	}
	for _, tc := range []struct {
		name, mode string
		otherCA    bool
		respond    func(http.ResponseWriter, *http.Request)
		requests   int
		wantOK     bool
		wantError  string
	}{
		{"header endpoints TLS 1.3 large answer and token stripping", "tls13", false, nil, 3, true, ""},
		{"redirect to another address never contacts it", "tls13", false, func(writer http.ResponseWriter, request *http.Request) {
			http.Redirect(writer, request, second.URL+"/stolen", http.StatusFound)
		}, 1, false, "302"},
		{"TLS 1.2 only server is refused", "tls12", false, nil, 0, false, "protocol"},
		{"plain HTTP on the port is refused", "http", true, nil, 0, false, "wrong version"},
		{"certificate signed by another CA is refused", "tls13", true, nil, 0, false, "certificate"},
		{"agent self answer is not JSON", "tls13", false, badJSON("/v1/agent/self"), 1, false, "expecting"},
		{"nodes answer is not JSON", "tls13", false, badJSON("/v1/nodes"), 2, false, "expecting"},
		{"node detail answer is not JSON", "tls13", false, badJSON("/v1/node/node-1"), 3, false, "expecting"},
		{"status other than 200 is refused", "tls13", false, statusError, 1, false, "500"},
		{"slow agent answer hits the time limit", "tls13", false, slowAt("/v1/agent/self"), 1, false, "timed out"},
		{"slow nodes answer hits the time limit", "tls13", false, slowAt("/v1/nodes"), 2, false, "timed out"},
		{"slow node detail answer hits the time limit", "tls13", false, slowAt("/v1/node/node-1"), 3, false, "timed out"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			standIn := &runtimeSecurityBoundaryNomadStandIn{respond: tc.respond}
			caPath, port := startRuntimeSecurityBoundaryNomadServer(t, http.HandlerFunc(standIn.handler), tc.mode)
			if tc.otherCA {
				caPath = otherCA
			}
			output, payload := run(t, caPath, port)
			nomad := mustJSONMapField(t, mustJSONMapField(t, payload, "runtime_chain"), "nomad")
			got := standIn.take()
			apiError := fmt.Sprint(nomad["api_error"])
			if tc.wantOK {
				if strings.Join(got, "\n") != wantRequests ||
					nomad["agent_api_observed"] != true ||
					nomad["node_api_observed"] != true ||
					!strings.Contains(fmt.Sprint(nomad), "nomad-one") ||
					!strings.Contains(fmt.Sprint(nomad), "node-one") ||
					apiError != "" ||
					strings.Contains(string(output), token) {
					t.Fatalf("requests=%q nomad=%v, want three requests with header token only", got, nomad)
				}
				return
			}
			if len(got) != tc.requests || (tc.requests > 0 && !strings.HasSuffix(got[0], "|"+token)) || nomad["agent_api_observed"] != (tc.requests > 1) || nomad["node_api_observed"] != false || apiError == "" || !strings.Contains(strings.ToLower(apiError), tc.wantError) || strings.Contains(apiError, "nomad observer token file") || strings.Contains(apiError, "missing-ca.pem") || strings.Contains(apiError, "/etc/nomad.d/tls/ca.pem") || strings.Contains(string(output), token) || secondHit.Load() != 0 {
				t.Fatalf("%s: requests=%q agent_observed=%v node_observed=%v api_error=%q secondHit=%d, want %d request(s) refused with API error %q", tc.name, got, nomad["agent_api_observed"], nomad["node_api_observed"], apiError, secondHit.Load(), tc.requests, tc.wantError)
			}
		})
	}
	t.Run("NOMAD_ADDR is ignored and the usual address is asked", func(t *testing.T) {
		t.Parallel()
		standIn := &runtimeSecurityBoundaryNomadStandIn{}
		caPath, port := startRuntimeSecurityBoundaryNomadServer(t, http.HandlerFunc(standIn.handler), "tls13")
		closedListener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen for unused NOMAD_ADDR: %v", err)
		}
		unusedAddress := closedListener.Addr().String()
		if err := closedListener.Close(); err != nil {
			t.Fatalf("close unused NOMAD_ADDR listener: %v", err)
		}
		output, payload := run(t, caPath, port, "NOMAD_ADDR=https://"+unusedAddress)
		nomad := mustJSONMapField(t, mustJSONMapField(t, payload, "runtime_chain"), "nomad")
		got := standIn.take()
		apiError := fmt.Sprint(nomad["api_error"])
		if strings.Join(got, "\n") != wantRequests ||
			nomad["agent_api_observed"] != true ||
			nomad["node_api_observed"] != true ||
			apiError != "" ||
			!strings.Contains(fmt.Sprint(nomad), "nomad-one") ||
			!strings.Contains(fmt.Sprint(nomad), "node-one") ||
			strings.Contains(string(output), token) {
			t.Fatalf(
				"NOMAD_ADDR unused %s: requests=%q nomad=%v, want usual address asked with header token only",
				unusedAddress,
				got,
				nomad,
			)
		}
	})
}

func TestRemoteAlphaRuntimeSecurityBoundaryNomadObserverTokenNamedPipe(t *testing.T) {
	t.Parallel()
	host := newRuntimeSecurityBoundaryFakeHost(t)
	dataDir := newRuntimeSecurityBoundaryFakeData(t)
	_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
	fifoPath := filepath.Join(t.TempDir(), "observer-token")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo observer token: %v", err)
	}
	env := runtimeSecurityBoundaryFakeHostEnvironment(t, host.binDir, dataDir, "NOMAD_TOKEN_FILE="+fifoPath)
	cmd, done, stdout, stderr := startRuntimeSecurityBoundaryScript(t, env, args...)
	var runErr error
	select {
	case runErr = <-done:
	case <-time.After(60 * time.Second):
		if killErr := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); killErr != nil {
			t.Fatalf("kill stuck checker: %v", killErr)
		}
		t.Fatalf("checker did not refuse the named-pipe observer token file within 60 seconds")
	}
	if runErr == nil {
		t.Fatalf("checker exited 0 for a named-pipe observer token file: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	payload := parseRuntimeSecurityBoundaryOutput(t, []byte(stdout.String()))
	nomad := mustJSONMapField(t, mustJSONMapField(t, payload, "runtime_chain"), "nomad")
	apiError := fmt.Sprint(nomad["api_error"])
	runtimeInventory := mustJSONMapField(t, payload, "runtime_inventory")
	if !strings.Contains(apiError, "not a regular file") ||
		nomad["agent_api_observed"] != false ||
		nomad["node_api_observed"] != false ||
		!strings.Contains(fmt.Sprint(runtimeInventory["uname"]), "Linux") {
		t.Fatalf(
			"named-pipe observer token: api_error=%q agent_observed=%v node_observed=%v uname=%q, want refusal and check to continue",
			apiError,
			nomad["agent_api_observed"],
			nomad["node_api_observed"],
			runtimeInventory["uname"],
		)
	}
}

func runtimeSecurityBoundaryFakeHostEnvironment(t *testing.T, binDir, dataDir string, extraEnv ...string) []string {
	t.Helper()
	env := []string{
		"FAKE_DATA_DIR=" + dataDir,
		"REMOTE_ALPHA_RUNTIME_SECURITY_BOUNDARY_PROC_MODULES_PATH=" + filepath.Join(dataDir, "proc_modules"),
		"NOMAD_CACERT=" + filepath.Join(dataDir, "missing-ca.pem"),
	}
	env = append(env, extraEnv...)
	path := binDir + string(os.PathListSeparator) + "/usr/bin" + string(os.PathListSeparator) + "/bin"
	return envWithExactPath(t, path, env...)
}

func runRuntimeSecurityBoundaryStreams(t *testing.T, env []string, args ...string) (string, string, int) {
	t.Helper()
	return runRuntimeSecurityBoundaryStreamsInDir(t, executionSubstrateRepoRoot, env, args...)
}

func runRuntimeSecurityBoundaryStreamsInDir(t *testing.T, dir string, env []string, args ...string) (string, string, int) {
	t.Helper()
	scriptPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_runtime_security_boundary_check.sh")
	cmdArgs := append([]string{scriptPath}, args...)
	cmd := exec.Command("/bin/bash", cmdArgs...)
	cmd.Dir = dir
	cmd.Env = env
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	} else if err != nil {
		t.Fatalf("run checker: %v", err)
	}
	return stdout.String(), stderr.String(), code
}

func runRuntimeSecurityBoundaryFakeHostStreams(t *testing.T, binDir, dataDir string, extraEnv []string, args ...string) (string, string, int) {
	t.Helper()
	env := runtimeSecurityBoundaryFakeHostEnvironment(t, binDir, dataDir, extraEnv...)
	return runRuntimeSecurityBoundaryStreams(t, env, args...)
}

func runSourcedRuntimeSecurityBoundaryHelperStreams(t *testing.T, env []string, shellBody string) (string, string, int) {
	t.Helper()
	helperPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_runtime_security_boundary_check.sh")
	script := fmt.Sprintf("set -euo pipefail\nsource %q\n%s\n", helperPath, shellBody)
	cmd := exec.Command("/bin/bash", "-c", script)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = env
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	} else if err != nil {
		t.Fatalf("run sourced helper: %v", err)
	}
	return stdout.String(), stderr.String(), code
}

func requireRuntimeSecurityBoundaryRefusalLine(t *testing.T, stdout, stderr string, wants ...string) {
	t.Helper()
	if stdout != "" {
		t.Fatalf("refusal wrote to stdout: %q stderr=%q", stdout, stderr)
	}
	line := strings.TrimSuffix(stderr, "\n")
	if line == "" || strings.Contains(line, "\n") {
		t.Fatalf("refusal is not one line on stderr: %q", stderr)
	}
	for _, want := range wants {
		if count := strings.Count(line, want); count != 1 {
			t.Fatalf("refusal %q contains %q %d times, want once", line, want, count)
		}
	}
}

func requireRuntimeSecurityBoundaryEntries(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	got := make([]string, 0, len(entries))
	for _, entry := range entries {
		got = append(got, entry.Name())
	}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("%s holds %v, want %v", dir, got, want)
	}
}

func requireRuntimeSecurityBoundaryRegularFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != mode {
		t.Fatalf("%s mode = %v, want regular %v", path, info.Mode(), mode)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if string(data) != content {
		t.Fatalf("%s = %q, want %q", path, data, content)
	}
}

func waitRuntimeSecurityBoundaryMarker(t *testing.T, path string, done <-chan error) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		} else if !os.IsNotExist(err) {
			t.Fatalf("stat stand-in marker %s: %v", path, err)
		}
		select {
		case err := <-done:
			t.Fatalf("checker exited before the stand-in ran: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for stand-in marker %s", path)
		}
	}
}

func startRuntimeSecurityBoundaryScript(t *testing.T, env []string, args ...string) (*exec.Cmd, <-chan error, *strings.Builder, *strings.Builder) {
	t.Helper()
	scriptPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_runtime_security_boundary_check.sh")
	cmdArgs := append([]string{scriptPath}, args...)
	cmd := exec.Command("/bin/bash", cmdArgs...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start checker: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	})
	return cmd, done, &stdout, &stderr
}

func waitRuntimeSecurityBoundaryExit(t *testing.T, cmd *exec.Cmd, done <-chan error, wantNonzero bool) error {
	t.Helper()
	select {
	case err := <-done:
		if wantNonzero && err == nil {
			t.Fatalf("checker exited 0, want failure")
		}
		if !wantNonzero && err != nil {
			t.Fatalf("checker exited with error: %v", err)
		}
		return err
	case <-time.After(30 * time.Second):
		if killErr := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); killErr != nil {
			t.Fatalf("kill stuck checker: %v", killErr)
		}
		t.Fatalf("checker did not exit")
		return nil
	}
}

const runtimeSecurityBoundaryWaitingUname = `#!/bin/sh
case "$1" in
  -a)
    printf 'running\n' > "${STANDIN_READY}"
    read -r _ < "${STANDIN_FIFO}"
    echo "Linux m75q-test 6.17.0-14-generic x86_64 GNU/Linux"
    exit 0
    ;;
  -r)
    echo "6.17.0-14-generic"
    exit 0
    ;;
esac
exit 1
`

const runtimeSecurityBoundaryBlockingUname = `#!/bin/sh
case "$1" in
  -a)
    printf 'running\n' > "${STANDIN_READY}"
    exec sleep 300
    ;;
  -r)
    echo "6.17.0-14-generic"
    exit 0
    ;;
esac
exit 1
`

func installRuntimeSecurityBoundaryStandInUname(t *testing.T, host runtimeSecurityBoundaryFakeHost, script string) {
	t.Helper()
	if err := os.Remove(filepath.Join(host.binDir, "uname")); err != nil {
		t.Fatalf("remove fake uname: %v", err)
	}
	writeExecutable(t, host.binDir, "uname", script)
}

func releaseRuntimeSecurityBoundaryFIFO(t *testing.T, fifoPath string) {
	t.Helper()
	writer, err := os.OpenFile(fifoPath, os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("open stand-in pipe: %v", err)
	}
	if _, err := writer.WriteString("go\n"); err != nil {
		if closeErr := writer.Close(); closeErr != nil {
			t.Fatalf("close stand-in pipe after write failure: %v", closeErr)
		}
		t.Fatalf("release stand-in: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close stand-in pipe: %v", err)
	}
}

func TestRemoteAlphaRuntimeSecurityBoundaryWorkingFolderLifecycle(t *testing.T) {
	t.Parallel()
	t.Run("after blockers and without summary path", func(t *testing.T) {
		t.Parallel()
		host := newRuntimeSecurityBoundaryFakeHost(t)
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		tmpDir := filepath.Join(remoteAlphaOutputDirTempDir(t), "tmp")
		if err := os.Mkdir(tmpDir, 0o700); err != nil {
			t.Fatalf("mkdir tmp: %v", err)
		}
		stdout, stderr, code := runRuntimeSecurityBoundaryFakeHostStreams(
			t,
			host.binDir,
			dataDir,
			[]string{"TMPDIR=" + tmpDir},
			args...,
		)
		if code != 1 || stderr != "" {
			t.Fatalf("blockers code=%d stderr=%q, want exit 1 and empty stderr", code, stderr)
		}
		parseRuntimeSecurityBoundaryOutput(t, []byte(stdout))
		requireEmptyDir(t, tmpDir)
	})
	t.Run("after pass with summary path", func(t *testing.T) {
		t.Parallel()
		realPython, err := exec.LookPath("python3")
		if err != nil {
			t.Fatalf("look up python3: %v", err)
		}
		base := remoteAlphaOutputDirTempDir(t)
		tmpDir := filepath.Join(base, "tmp")
		if err := os.Mkdir(tmpDir, 0o700); err != nil {
			t.Fatalf("mkdir tmp: %v", err)
		}
		summaryParent := filepath.Join(base, "out")
		if err := os.Mkdir(summaryParent, 0o755); err != nil {
			t.Fatalf("mkdir output folder: %v", err)
		}
		summaryPath := filepath.Join(summaryParent, "summary.json")
		body := fmt.Sprintf(`real_python=%q
python3() {
  if [[ "$1" = "-I" && "$2" = "-" && "$3" = "execution-substrate.remote-alpha.runtime-security-boundary-check.v1" ]]; then
    /bin/cat >/dev/null
    printf '%%s\n' '{"schema":"execution-substrate.remote-alpha.runtime-security-boundary-check.v1","blockers":[],"not_evaluated":[]}' > "$5"
    return 0
  fi
  "$real_python" "$@"
}
(set -e; remote_alpha_runtime_security_boundary_main --summary-path "$SUMMARY_PATH")
`, realPython)
		env := envWithPath(
			t.TempDir(),
			"TMPDIR="+tmpDir,
			"SUMMARY_PATH="+summaryPath,
		)
		stdout, stderr, code := runSourcedRuntimeSecurityBoundaryHelperStreams(t, env, body)
		if code != 0 || stderr != "" {
			t.Fatalf("pass code=%d stderr=%q stdout=%q, want exit 0", code, stderr, stdout)
		}
		requireRuntimeSecurityBoundaryRegularFile(t, summaryPath, stdout, 0o644)
		requireRuntimeSecurityBoundaryEntries(t, summaryParent, "summary.json")
		requireEmptyDir(t, tmpDir)
	})
	t.Run("after refused summary", func(t *testing.T) {
		t.Parallel()
		host := newRuntimeSecurityBoundaryFakeHost(t)
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		configPath, _ := writeRuntimeSecurityBoundaryStandardConfig(t)
		secret := "sk-abcdefghijklmnopqrstuvwx"
		writeRuntimeSecurityBoundaryConfig(t, configPath, secret, "")
		base := remoteAlphaOutputDirTempDir(t)
		tmpDir := filepath.Join(base, "tmp")
		if err := os.Mkdir(tmpDir, 0o700); err != nil {
			t.Fatalf("mkdir tmp: %v", err)
		}
		summaryParent := filepath.Join(base, "out")
		if err := os.Mkdir(summaryParent, 0o755); err != nil {
			t.Fatalf("mkdir output folder: %v", err)
		}
		summaryPath := filepath.Join(summaryParent, "summary.json")
		stdout, stderr, code := runRuntimeSecurityBoundaryFakeHostStreams(
			t,
			host.binDir,
			dataDir,
			[]string{"TMPDIR=" + tmpDir},
			"--config-path", configPath,
			"--summary-path", summaryPath,
		)
		if code != 1 {
			t.Fatalf("refused summary code=%d stdout=%q stderr=%q, want exit 1", code, stdout, stderr)
		}
		requireRuntimeSecurityBoundaryRefusalLine(
			t,
			stdout,
			stderr,
			"summary contains secret-like material",
		)
		if strings.Contains(stdout+stderr, secret) {
			t.Fatalf("refused summary output leaked the secret: stdout=%q stderr=%q", stdout, stderr)
		}
		if _, err := os.Lstat(summaryPath); !os.IsNotExist(err) {
			t.Fatalf("refused summary left a file at %s: %v", summaryPath, err)
		}
		requireRuntimeSecurityBoundaryEntries(t, summaryParent)
		requireEmptyDir(t, tmpDir)
	})
	t.Run("after any other failure", func(t *testing.T) {
		t.Parallel()
		tmpDir := filepath.Join(remoteAlphaOutputDirTempDir(t), "tmp")
		if err := os.Mkdir(tmpDir, 0o700); err != nil {
			t.Fatalf("mkdir tmp: %v", err)
		}
		body := `python3() {
  /bin/cat >/dev/null
  return 1
}
(set -e; remote_alpha_runtime_security_boundary_main)
`
		env := []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "TMPDIR=" + tmpDir, "LC_ALL=C"}
		stdout, stderr, code := runSourcedRuntimeSecurityBoundaryHelperStreams(t, env, body)
		if code != 1 || stdout != "" {
			t.Fatalf("other failure code=%d stdout=%q stderr=%q, want exit 1 and empty stdout", code, stdout, stderr)
		}
		requireEmptyDir(t, tmpDir)
	})
	t.Run("TMPDIR with a space and a single quote", func(t *testing.T) {
		t.Parallel()
		host := newRuntimeSecurityBoundaryFakeHost(t)
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		base := remoteAlphaOutputDirTempDir(t)
		tmpDir := filepath.Join(base, "tmp dir's")
		if err := os.Mkdir(tmpDir, 0o700); err != nil {
			t.Fatalf("mkdir tmp: %v", err)
		}
		summaryParent := filepath.Join(base, "out dir's")
		if err := os.Mkdir(summaryParent, 0o755); err != nil {
			t.Fatalf("mkdir output folder: %v", err)
		}
		summaryPath := filepath.Join(summaryParent, "summary file.json")
		runArgs := append(append([]string{}, args...), "--summary-path", summaryPath)
		stdout, stderr, code := runRuntimeSecurityBoundaryFakeHostStreams(
			t,
			host.binDir,
			dataDir,
			[]string{"TMPDIR=" + tmpDir},
			runArgs...,
		)
		if code != 1 || stderr != "" {
			t.Fatalf("special TMPDIR code=%d stderr=%q, want exit 1 and empty stderr", code, stderr)
		}
		parseRuntimeSecurityBoundaryOutput(t, []byte(stdout))
		requireRuntimeSecurityBoundaryRegularFile(t, summaryPath, stdout, 0o644)
		requireRuntimeSecurityBoundaryEntries(t, summaryParent, "summary file.json")
		requireEmptyDir(t, tmpDir)
	})
	t.Run("without summary path in a group-writable working folder", func(t *testing.T) {
		t.Parallel()
		host := newRuntimeSecurityBoundaryFakeHost(t)
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		base := remoteAlphaOutputDirTempDir(t)
		tmpDir := filepath.Join(base, "tmp")
		if err := os.Mkdir(tmpDir, 0o700); err != nil {
			t.Fatalf("mkdir tmp: %v", err)
		}
		workDir := filepath.Join(base, "work")
		if err := os.Mkdir(workDir, 0o700); err != nil {
			t.Fatalf("mkdir working folder: %v", err)
		}
		if err := os.Chmod(workDir, 0o777); err != nil {
			t.Fatalf("chmod working folder: %v", err)
		}
		env := runtimeSecurityBoundaryFakeHostEnvironment(t, host.binDir, dataDir, "TMPDIR="+tmpDir)
		stdout, stderr, code := runRuntimeSecurityBoundaryStreamsInDir(t, workDir, env, args...)
		if code != 1 || stderr != "" {
			t.Fatalf("no summary path code=%d stderr=%q, want exit 1 with blockers only", code, stderr)
		}
		parseRuntimeSecurityBoundaryOutput(t, []byte(stdout))
		requireEmptyDir(t, tmpDir)
		requireEmptyDir(t, workDir)
	})
}

func TestRemoteAlphaRuntimeSecurityBoundaryWorkingFolderIsPrivateAndRemoved(t *testing.T) {
	t.Parallel()
	host := newRuntimeSecurityBoundaryFakeHost(t)
	dataDir := newRuntimeSecurityBoundaryFakeData(t)
	_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
	base := remoteAlphaOutputDirTempDir(t)
	tmpDir := filepath.Join(base, "tmp")
	if err := os.Mkdir(tmpDir, 0o700); err != nil {
		t.Fatalf("mkdir tmp: %v", err)
	}
	fifoPath := filepath.Join(base, "wait.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	readyPath := filepath.Join(base, "ready")
	catLogPath := filepath.Join(base, "cat.log")
	writeExecutable(t, host.binDir, "cat", fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$1\" >> %q\nexec /bin/cat \"$@\"\n", catLogPath))
	installRuntimeSecurityBoundaryStandInUname(t, host, runtimeSecurityBoundaryWaitingUname)
	env := runtimeSecurityBoundaryFakeHostEnvironment(
		t,
		host.binDir,
		dataDir,
		"TMPDIR="+tmpDir,
		"STANDIN_READY="+readyPath,
		"STANDIN_FIFO="+fifoPath,
	)
	cmd, done, _, stderr := startRuntimeSecurityBoundaryScript(t, env, args...)
	waitRuntimeSecurityBoundaryMarker(t, readyPath, done)
	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatalf("read TMPDIR: %v", err)
	}
	if len(entries) != 1 || !entries[0].IsDir() {
		t.Fatalf("TMPDIR holds %v, want one working folder", entries)
	}
	info, err := os.Lstat(filepath.Join(tmpDir, entries[0].Name()))
	if err != nil {
		t.Fatalf("lstat working folder: %v", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 {
		t.Fatalf("working folder %s mode = %v, want directory mode 0700", entries[0].Name(), info.Mode())
	}
	workingFolder := filepath.Join(tmpDir, entries[0].Name())
	releaseRuntimeSecurityBoundaryFIFO(t, fifoPath)
	waitRuntimeSecurityBoundaryExit(t, cmd, done, true)
	if stderr.String() != "" {
		t.Fatalf("checker stderr = %q, want empty", stderr.String())
	}
	requireEmptyDir(t, tmpDir)
	catLog, err := os.ReadFile(catLogPath)
	if err != nil {
		t.Fatalf("read cat log: %v", err)
	}
	if !strings.Contains(string(catLog), workingFolder+"/") {
		t.Fatalf("the summary was not printed from the private working folder %s: %s", workingFolder, catLog)
	}
}

func TestRemoteAlphaRuntimeSecurityBoundaryWorkingFolderRemovedOnSignal(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		signal syscall.Signal
	}{
		{name: "Ctrl-C", signal: syscall.SIGINT},
		{name: "SIGTERM", signal: syscall.SIGTERM},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			host := newRuntimeSecurityBoundaryFakeHost(t)
			dataDir := newRuntimeSecurityBoundaryFakeData(t)
			_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
			base := remoteAlphaOutputDirTempDir(t)
			tmpDir := filepath.Join(base, "tmp")
			if err := os.Mkdir(tmpDir, 0o700); err != nil {
				t.Fatalf("mkdir tmp: %v", err)
			}
			summaryParent := filepath.Join(base, "out")
			if err := os.Mkdir(summaryParent, 0o755); err != nil {
				t.Fatalf("mkdir output folder: %v", err)
			}
			summaryPath := filepath.Join(summaryParent, "summary.json")
			readyPath := filepath.Join(base, "ready")
			installRuntimeSecurityBoundaryStandInUname(t, host, runtimeSecurityBoundaryBlockingUname)
			env := runtimeSecurityBoundaryFakeHostEnvironment(
				t,
				host.binDir,
				dataDir,
				"TMPDIR="+tmpDir,
				"STANDIN_READY="+readyPath,
			)
			runArgs := append(append([]string{}, args...), "--summary-path", summaryPath)
			cmd, done, _, _ := startRuntimeSecurityBoundaryScript(t, env, runArgs...)
			waitRuntimeSecurityBoundaryMarker(t, readyPath, done)
			if err := syscall.Kill(-cmd.Process.Pid, tc.signal); err != nil {
				t.Fatalf("signal checker group: %v", err)
			}
			waitRuntimeSecurityBoundaryExit(t, cmd, done, true)
			requireEmptyDir(t, tmpDir)
			if _, err := os.Lstat(summaryPath); !os.IsNotExist(err) {
				t.Fatalf("signal left a summary at %s: %v", summaryPath, err)
			}
			requireRuntimeSecurityBoundaryEntries(t, summaryParent)
		})
	}
}

func TestRemoteAlphaRuntimeSecurityBoundarySummaryPathRefusedBeforeWork(t *testing.T) {
	t.Parallel()
	host := newRuntimeSecurityBoundaryFakeHost(t)
	dataDir := newRuntimeSecurityBoundaryFakeData(t)
	_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
	run := func(t *testing.T, summaryPath string) (string, string, int) {
		t.Helper()
		base := remoteAlphaOutputDirTempDir(t)
		tmpDir := filepath.Join(base, "tmp")
		if err := os.Mkdir(tmpDir, 0o700); err != nil {
			t.Fatalf("mkdir tmp: %v", err)
		}
		calledLog := filepath.Join(base, "called.log")
		runArgs := append(append([]string{}, args...), "--summary-path", summaryPath)
		stdout, stderr, code := runRuntimeSecurityBoundaryFakeHostStreams(
			t,
			host.binDir,
			dataDir,
			[]string{"TMPDIR=" + tmpDir, "STANDIN_CALLED_LOG=" + calledLog},
			runArgs...,
		)
		logData, err := os.ReadFile(calledLog)
		if err != nil && !os.IsNotExist(err) {
			t.Fatalf("read stand-in calls: %v", err)
		}
		if strings.Contains(string(logData), "uname") || strings.Contains(string(logData), "systemctl") {
			t.Fatalf("checker started its work before refusing %s: %s", summaryPath, logData)
		}
		requireEmptyDir(t, tmpDir)
		return stdout, stderr, code
	}
	t.Run("path in a group-writable folder", func(t *testing.T) {
		t.Parallel()
		base := remoteAlphaOutputDirTempDir(t)
		parent := filepath.Join(base, "group-writable")
		if err := os.Mkdir(parent, 0o700); err != nil {
			t.Fatalf("mkdir parent: %v", err)
		}
		if err := os.Chmod(parent, 0o770); err != nil {
			t.Fatalf("chmod parent: %v", err)
		}
		summaryPath := filepath.Join(parent, "summary.json")
		if err := os.WriteFile(summaryPath, []byte("older summary\n"), 0o600); err != nil {
			t.Fatalf("write old summary: %v", err)
		}
		stdout, stderr, code := run(t, summaryPath)
		if code != 1 {
			t.Fatalf("refusal code=%d stderr=%q, want exit 1", code, stderr)
		}
		requireRuntimeSecurityBoundaryRefusalLine(
			t,
			stdout,
			stderr,
			"remote alpha output folder: ",
			parent,
			"can be written by its group or others",
		)
		requireRuntimeSecurityBoundaryRegularFile(t, summaryPath, "older summary\n", 0o600)
		requireRuntimeSecurityBoundaryEntries(t, parent, "summary.json")
	})
	t.Run("path names a folder", func(t *testing.T) {
		t.Parallel()
		base := remoteAlphaOutputDirTempDir(t)
		parent := filepath.Join(base, "out")
		if err := os.Mkdir(parent, 0o755); err != nil {
			t.Fatalf("mkdir parent: %v", err)
		}
		summaryPath := filepath.Join(parent, "summary.json")
		if err := os.Mkdir(summaryPath, 0o755); err != nil {
			t.Fatalf("mkdir summary folder: %v", err)
		}
		if err := os.WriteFile(filepath.Join(summaryPath, "keep"), []byte("keep\n"), 0o600); err != nil {
			t.Fatalf("write sentinel: %v", err)
		}
		stdout, stderr, code := run(t, summaryPath)
		if code != 1 {
			t.Fatalf("refusal code=%d stderr=%q, want exit 1", code, stderr)
		}
		requireRuntimeSecurityBoundaryRefusalLine(
			t,
			stdout,
			stderr,
			"remote alpha summary path: ",
			summaryPath,
			"is a directory",
		)
		requireRuntimeSecurityBoundaryRegularFile(t, filepath.Join(summaryPath, "keep"), "keep\n", 0o600)
		requireRuntimeSecurityBoundaryEntries(t, summaryPath, "keep")
	})
	t.Run("path is a link to a file", func(t *testing.T) {
		t.Parallel()
		base := remoteAlphaOutputDirTempDir(t)
		parent := filepath.Join(base, "out")
		if err := os.Mkdir(parent, 0o755); err != nil {
			t.Fatalf("mkdir parent: %v", err)
		}
		victim := filepath.Join(base, "victim.json")
		if err := os.WriteFile(victim, []byte("victim\n"), 0o600); err != nil {
			t.Fatalf("write victim: %v", err)
		}
		summaryPath := filepath.Join(parent, "summary.json")
		if err := os.Symlink(victim, summaryPath); err != nil {
			t.Fatalf("symlink summary path: %v", err)
		}
		stdout, stderr, code := run(t, summaryPath)
		if code != 1 {
			t.Fatalf("refusal code=%d stderr=%q, want exit 1", code, stderr)
		}
		requireRuntimeSecurityBoundaryRefusalLine(
			t,
			stdout,
			stderr,
			"remote alpha summary path: ",
			summaryPath,
			"is a symbolic link",
		)
		requireRuntimeSecurityBoundaryRegularFile(t, victim, "victim\n", 0o600)
		target, err := os.Readlink(summaryPath)
		if err != nil || target != victim {
			t.Fatalf("summary link target = %q err=%v, want %q", target, err, victim)
		}
		requireRuntimeSecurityBoundaryEntries(t, parent, "summary.json")
	})
	t.Run("path is a link to a folder", func(t *testing.T) {
		t.Parallel()
		base := remoteAlphaOutputDirTempDir(t)
		parent := filepath.Join(base, "out")
		if err := os.Mkdir(parent, 0o755); err != nil {
			t.Fatalf("mkdir parent: %v", err)
		}
		victim := filepath.Join(base, "victim-dir")
		if err := os.Mkdir(victim, 0o755); err != nil {
			t.Fatalf("mkdir victim: %v", err)
		}
		if err := os.WriteFile(filepath.Join(victim, "keep"), []byte("keep\n"), 0o600); err != nil {
			t.Fatalf("write sentinel: %v", err)
		}
		summaryPath := filepath.Join(parent, "summary.json")
		if err := os.Symlink(victim, summaryPath); err != nil {
			t.Fatalf("symlink summary path: %v", err)
		}
		stdout, stderr, code := run(t, summaryPath)
		if code != 1 {
			t.Fatalf("refusal code=%d stderr=%q, want exit 1", code, stderr)
		}
		requireRuntimeSecurityBoundaryRefusalLine(
			t,
			stdout,
			stderr,
			"remote alpha summary path: ",
			summaryPath,
			"is a symbolic link",
		)
		requireRuntimeSecurityBoundaryRegularFile(t, filepath.Join(victim, "keep"), "keep\n", 0o600)
		requireRuntimeSecurityBoundaryEntries(t, victim, "keep")
		target, err := os.Readlink(summaryPath)
		if err != nil || target != victim {
			t.Fatalf("summary link target = %q err=%v, want %q", target, err, victim)
		}
		requireRuntimeSecurityBoundaryEntries(t, parent, "summary.json")
	})
	t.Run("path names a FIFO", func(t *testing.T) {
		t.Parallel()
		base := remoteAlphaOutputDirTempDir(t)
		parent := filepath.Join(base, "out")
		if err := os.Mkdir(parent, 0o755); err != nil {
			t.Fatalf("mkdir parent: %v", err)
		}
		summaryPath := filepath.Join(parent, "summary.json")
		if err := syscall.Mkfifo(summaryPath, 0o600); err != nil {
			t.Fatalf("mkfifo summary path: %v", err)
		}
		stdout, stderr, code := run(t, summaryPath)
		if code != 1 {
			t.Fatalf("refusal code=%d stderr=%q, want exit 1", code, stderr)
		}
		requireRuntimeSecurityBoundaryRefusalLine(
			t,
			stdout,
			stderr,
			"remote alpha summary path: ",
			summaryPath,
			"is not a regular file",
		)
		info, err := os.Lstat(summaryPath)
		if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
			t.Fatalf("summary FIFO changed: info=%v err=%v", info, err)
		}
		requireRuntimeSecurityBoundaryEntries(t, parent, "summary.json")
	})
}

func TestRemoteAlphaRuntimeSecurityBoundarySummaryPathRefusedBeforeWrite(t *testing.T) {
	t.Parallel()
	t.Run("path becomes a link to a file", func(t *testing.T) {
		t.Parallel()
		host := newRuntimeSecurityBoundaryFakeHost(t)
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		base := remoteAlphaOutputDirTempDir(t)
		tmpDir := filepath.Join(base, "tmp")
		if err := os.Mkdir(tmpDir, 0o700); err != nil {
			t.Fatalf("mkdir tmp: %v", err)
		}
		parent := filepath.Join(base, "out")
		if err := os.Mkdir(parent, 0o755); err != nil {
			t.Fatalf("mkdir parent: %v", err)
		}
		summaryPath := filepath.Join(parent, "summary.json")
		victim := filepath.Join(base, "victim.json")
		if err := os.WriteFile(victim, []byte("victim\n"), 0o600); err != nil {
			t.Fatalf("write victim: %v", err)
		}
		fifoPath := filepath.Join(base, "wait.fifo")
		if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		readyPath := filepath.Join(base, "ready")
		installRuntimeSecurityBoundaryStandInUname(t, host, runtimeSecurityBoundaryWaitingUname)
		env := runtimeSecurityBoundaryFakeHostEnvironment(
			t,
			host.binDir,
			dataDir,
			"TMPDIR="+tmpDir,
			"STANDIN_READY="+readyPath,
			"STANDIN_FIFO="+fifoPath,
		)
		runArgs := append(append([]string{}, args...), "--summary-path", summaryPath)
		cmd, done, stdout, stderr := startRuntimeSecurityBoundaryScript(t, env, runArgs...)
		waitRuntimeSecurityBoundaryMarker(t, readyPath, done)
		if err := os.Symlink(victim, summaryPath); err != nil {
			t.Fatalf("symlink summary path: %v", err)
		}
		releaseRuntimeSecurityBoundaryFIFO(t, fifoPath)
		waitRuntimeSecurityBoundaryExit(t, cmd, done, true)
		requireRuntimeSecurityBoundaryRefusalLine(
			t,
			stdout.String(),
			stderr.String(),
			"remote alpha summary path: ",
			summaryPath,
			"is a symbolic link",
		)
		requireRuntimeSecurityBoundaryRegularFile(t, victim, "victim\n", 0o600)
		target, err := os.Readlink(summaryPath)
		if err != nil || target != victim {
			t.Fatalf("summary link target = %q err=%v, want %q", target, err, victim)
		}
		requireRuntimeSecurityBoundaryEntries(t, parent, "summary.json")
		requireEmptyDir(t, tmpDir)
	})
	t.Run("folder becomes group-writable", func(t *testing.T) {
		t.Parallel()
		host := newRuntimeSecurityBoundaryFakeHost(t)
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		base := remoteAlphaOutputDirTempDir(t)
		tmpDir := filepath.Join(base, "tmp")
		if err := os.Mkdir(tmpDir, 0o700); err != nil {
			t.Fatalf("mkdir tmp: %v", err)
		}
		parent := filepath.Join(base, "out")
		if err := os.Mkdir(parent, 0o755); err != nil {
			t.Fatalf("mkdir parent: %v", err)
		}
		if err := os.Chmod(parent, 0o755); err != nil {
			t.Fatalf("chmod parent: %v", err)
		}
		summaryPath := filepath.Join(parent, "summary.json")
		if err := os.WriteFile(summaryPath, []byte("older summary\n"), 0o600); err != nil {
			t.Fatalf("write old summary: %v", err)
		}
		fifoPath := filepath.Join(base, "wait.fifo")
		if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		readyPath := filepath.Join(base, "ready")
		installRuntimeSecurityBoundaryStandInUname(t, host, runtimeSecurityBoundaryWaitingUname)
		env := runtimeSecurityBoundaryFakeHostEnvironment(
			t,
			host.binDir,
			dataDir,
			"TMPDIR="+tmpDir,
			"STANDIN_READY="+readyPath,
			"STANDIN_FIFO="+fifoPath,
		)
		runArgs := append(append([]string{}, args...), "--summary-path", summaryPath)
		cmd, done, stdout, stderr := startRuntimeSecurityBoundaryScript(t, env, runArgs...)
		waitRuntimeSecurityBoundaryMarker(t, readyPath, done)
		if err := os.Chmod(parent, 0o770); err != nil {
			t.Fatalf("chmod parent group-writable: %v", err)
		}
		t.Cleanup(func() {
			if err := os.Chmod(parent, 0o755); err != nil {
				t.Errorf("restore parent mode: %v", err)
			}
		})
		releaseRuntimeSecurityBoundaryFIFO(t, fifoPath)
		waitRuntimeSecurityBoundaryExit(t, cmd, done, true)
		requireRuntimeSecurityBoundaryRefusalLine(
			t,
			stdout.String(),
			stderr.String(),
			"remote alpha output folder: ",
			parent,
			"can be written by its group or others",
		)
		requireRuntimeSecurityBoundaryRegularFile(t, summaryPath, "older summary\n", 0o600)
		requireRuntimeSecurityBoundaryEntries(t, parent, "summary.json")
		requireEmptyDir(t, tmpDir)
	})
}

func TestRemoteAlphaRuntimeSecurityBoundarySummaryReplacement(t *testing.T) {
	t.Parallel()
	t.Run("older summary is replaced whole with blockers", func(t *testing.T) {
		t.Parallel()
		host := newRuntimeSecurityBoundaryFakeHost(t)
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		base := remoteAlphaOutputDirTempDir(t)
		tmpDir := filepath.Join(base, "tmp")
		if err := os.Mkdir(tmpDir, 0o700); err != nil {
			t.Fatalf("mkdir tmp: %v", err)
		}
		parent := filepath.Join(base, "out")
		if err := os.Mkdir(parent, 0o755); err != nil {
			t.Fatalf("mkdir parent: %v", err)
		}
		summaryPath := filepath.Join(parent, "summary.json")
		if err := os.WriteFile(summaryPath, []byte("older summary with other content\n"), 0o600); err != nil {
			t.Fatalf("write old summary: %v", err)
		}
		runArgs := append(append([]string{}, args...), "--summary-path", summaryPath)
		stdout, stderr, code := runRuntimeSecurityBoundaryFakeHostStreams(
			t,
			host.binDir,
			dataDir,
			[]string{"TMPDIR=" + tmpDir},
			runArgs...,
		)
		if code != 1 || stderr != "" {
			t.Fatalf("replacement code=%d stderr=%q, want exit 1 and empty stderr", code, stderr)
		}
		parseRuntimeSecurityBoundaryOutput(t, []byte(stdout))
		requireRuntimeSecurityBoundaryRegularFile(t, summaryPath, stdout, 0o644)
		requireRuntimeSecurityBoundaryEntries(t, parent, "summary.json")
		requireEmptyDir(t, tmpDir)
	})
	t.Run("older summary is untouched when secret refusal fails", func(t *testing.T) {
		t.Parallel()
		host := newRuntimeSecurityBoundaryFakeHost(t)
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		configPath, _ := writeRuntimeSecurityBoundaryStandardConfig(t)
		secret := "sk-abcdefghijklmnopqrstuvwx"
		writeRuntimeSecurityBoundaryConfig(t, configPath, secret, "")
		base := remoteAlphaOutputDirTempDir(t)
		tmpDir := filepath.Join(base, "tmp")
		if err := os.Mkdir(tmpDir, 0o700); err != nil {
			t.Fatalf("mkdir tmp: %v", err)
		}
		parent := filepath.Join(base, "out")
		if err := os.Mkdir(parent, 0o755); err != nil {
			t.Fatalf("mkdir parent: %v", err)
		}
		summaryPath := filepath.Join(parent, "summary.json")
		if err := os.WriteFile(summaryPath, []byte("older summary with other content\n"), 0o600); err != nil {
			t.Fatalf("write old summary: %v", err)
		}
		stdout, stderr, code := runRuntimeSecurityBoundaryFakeHostStreams(
			t,
			host.binDir,
			dataDir,
			[]string{"TMPDIR=" + tmpDir},
			"--config-path", configPath,
			"--summary-path", summaryPath,
		)
		if code != 1 {
			t.Fatalf("secret refusal code=%d stdout=%q stderr=%q, want exit 1", code, stdout, stderr)
		}
		requireRuntimeSecurityBoundaryRefusalLine(
			t,
			stdout,
			stderr,
			"summary contains secret-like material",
		)
		if strings.Contains(stdout+stderr, secret) {
			t.Fatalf("secret refusal output leaked the secret: stdout=%q stderr=%q", stdout, stderr)
		}
		requireRuntimeSecurityBoundaryRegularFile(t, summaryPath, "older summary with other content\n", 0o600)
		requireRuntimeSecurityBoundaryEntries(t, parent, "summary.json")
		requireEmptyDir(t, tmpDir)
	})
	t.Run("failed write leaves older summary untouched and no staging file", func(t *testing.T) {
		t.Parallel()
		host := newRuntimeSecurityBoundaryFakeHost(t)
		dataDir := newRuntimeSecurityBoundaryFakeData(t)
		_, args := writeRuntimeSecurityBoundaryStandardConfig(t)
		base := remoteAlphaOutputDirTempDir(t)
		tmpDir := filepath.Join(base, "tmp")
		if err := os.Mkdir(tmpDir, 0o700); err != nil {
			t.Fatalf("mkdir tmp: %v", err)
		}
		parent := filepath.Join(base, "out")
		if err := os.Mkdir(parent, 0o755); err != nil {
			t.Fatalf("mkdir parent: %v", err)
		}
		summaryPath := filepath.Join(parent, "summary.json")
		if err := os.WriteFile(summaryPath, []byte("older summary with other content\n"), 0o600); err != nil {
			t.Fatalf("write old summary: %v", err)
		}
		mvLogPath := filepath.Join(base, "mv.log")
		mvScript := fmt.Sprintf(
			"#!/bin/sh\n[ \"$1\" != \"-f\" ] || shift\nprintf '%%s|%%s\\n' \"$1\" \"$2\" > %q\nprintf 'mv failed\\n' >&2\nexit 1\n",
			mvLogPath,
		)
		writeExecutable(t, host.binDir, "mv", mvScript)
		runArgs := append(append([]string{}, args...), "--summary-path", summaryPath)
		stdout, stderr, code := runRuntimeSecurityBoundaryFakeHostStreams(
			t,
			host.binDir,
			dataDir,
			[]string{"TMPDIR=" + tmpDir},
			runArgs...,
		)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "mv failed") {
			t.Fatalf("failed write code=%d stdout=%q stderr=%q, want exit 1 and mv failure", code, stdout, stderr)
		}
		mvLog, err := os.ReadFile(mvLogPath)
		if err != nil {
			t.Fatalf("read mv log: %v", err)
		}
		fields := strings.Split(strings.TrimSpace(string(mvLog)), "|")
		if len(fields) != 2 || filepath.Dir(fields[0]) != parent || fields[1] != summaryPath {
			t.Fatalf("install moved arguments %q, want a staged file in %s moved onto %s", fields, parent, summaryPath)
		}
		requireRuntimeSecurityBoundaryRegularFile(t, summaryPath, "older summary with other content\n", 0o600)
		requireRuntimeSecurityBoundaryEntries(t, parent, "summary.json")
		requireEmptyDir(t, tmpDir)
	})
}
