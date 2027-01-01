//go:build linux

package app_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// This runs scripts/72_supported_local_setup.sh on Linux against a real Nomad.
// Setup starts no SPIRE, and no Vault but the services' secret store: no run
// has an identity.
func TestSupportedLocalSetupScriptPreparesAHost(t *testing.T) {
	for _, name := range []string{"go", "openssl", "python3", "curl", "vault"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("supported-local setup validation requires %s: %v", name, err)
		}
	}

	repoRoot := executionPlatformRepoRoot(t)
	rootDir := newSupportedLocalProofWorkspace(t)
	proofDir := filepath.Join(rootDir, "proof")
	resultAuthDir := filepath.Join(rootDir, "external-result-auth")
	if err := os.Mkdir(resultAuthDir, 0o700); err != nil {
		t.Fatalf("create synthetic external result-auth directory: %v", err)
	}
	resultAuthKey := filepath.Join(resultAuthDir, "key")
	if err := os.WriteFile(resultAuthKey, bytes.Repeat([]byte{0x53}, 32), 0o600); err != nil {
		t.Fatalf("write synthetic external result-auth key: %v", err)
	}
	// The install destination must differ from the build output
	// (<proof>/bin/es-runtime-support): install refuses to copy a file onto
	// itself, and setup only installs into an existing directory.
	runtimeSupportDir := filepath.Join(rootDir, "runtime-support")
	if err := os.Mkdir(runtimeSupportDir, 0o755); err != nil {
		t.Fatalf("mkdir runtime support install dir: %v", err)
	}
	runtimeSupportBinary := filepath.Join(runtimeSupportDir, "es-runtime-support")
	fakeBinDir := filepath.Join(rootDir, "fake-bin")
	if err := os.MkdirAll(fakeBinDir, 0o755); err != nil {
		t.Fatalf("mkdir fake bin dir: %v", err)
	}
	writeFakeCommand(t, filepath.Join(fakeBinDir, "docker"))

	// Setup refuses a Nomad that does not enforce ACLs, then runs
	// scripts/nomad_acl_setup.sh as root to bootstrap it and issue the ES and
	// observer tokens. This Nomad has ACLs on and nothing else yet. The token
	// directory and its root-owned files are removed through the same root
	// access setup used.
	requireNomadBinary(t)
	if os.Geteuid() != 0 {
		if output, err := exec.Command("sudo", "-n", "true").CombinedOutput(); err != nil {
			t.Skipf("supported-local setup provisions Nomad tokens as root and needs root or passwordless sudo: %v: %s", err, strings.TrimSpace(string(output)))
		}
	}
	nomad := startNomadHarnessWithOptions(t, newExecutionWorkspaceTempDir(t, "supported-local-nomad-"), nomadHarnessOptions{aclUnbootstrapped: true, leaderOnly: true})
	t.Cleanup(nomad.stop)
	nomadPort := strings.TrimPrefix(nomad.baseURL(), "https://127.0.0.1:")
	nomadACLDir := filepath.Join(rootDir, "nomad-acl")
	t.Cleanup(func() {
		remove := exec.Command("rm", "-rf", "--", nomadACLDir)
		if os.Geteuid() != 0 {
			remove = exec.Command("sudo", "-n", "rm", "-rf", "--", nomadACLDir)
		}
		if output, err := remove.CombinedOutput(); err != nil {
			t.Errorf("remove the Nomad token directory: %v: %s", err, output)
		}
	})
	writeFakeCommand(t, filepath.Join(fakeBinDir, "nomad"))

	// The test's Nomad runs as the test's user, not as root.
	nomadUser, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(filepath.Join(repoRoot, "scripts", "72_supported_local_setup.sh"), "setup")
	command.Dir = repoRoot
	command.Env = append(os.Environ(),
		"EXECUTION_SUBSTRATE_REPO_ROOT="+repoRoot,
		"PATH="+fakeBinDir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"SUPPORTED_LOCAL_PROOF_DIR="+proofDir,
		"SUPPORTED_LOCAL_PROOF_ID=validation-proof",
		"SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_STORE_ID=validation_store",
		"SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_KEY_ID=validation_key",
		"SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_KEY_FILE="+resultAuthKey,
		"SUPPORTED_LOCAL_RUNTIME_SUPPORT_BINARY="+runtimeSupportBinary,
		"SUPPORTED_LOCAL_NOMAD_PORT="+nomadPort,
		"SUPPORTED_LOCAL_NOMAD_CACERT="+nomad.tls.caFile,
		"SUPPORTED_LOCAL_NOMAD_USER="+nomadUser.Username,
		"SUPPORTED_LOCAL_NOMAD_ACL_DIR="+nomadACLDir,
	)
	// Setup starts the Vault that is the services' secret store in the
	// background and leaves it running. The cleanup is registered before setup
	// runs, so that a setup that fails after it started it does not leave it
	// holding its port for the next run. A process that setup never started has
	// no PID file.
	t.Cleanup(func() {
		stopProcessFromPIDFile(t, filepath.Join(proofDir, "secret-store.pid"))
	})
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("run supported-local setup: %v output=%s", err, string(output))
	}

	builtRuntimeSupport, err := os.ReadFile(filepath.Join(proofDir, "bin", "es-runtime-support"))
	if err != nil {
		t.Fatalf("read built es-runtime-support: %v", err)
	}
	installedRuntimeSupport, err := os.ReadFile(runtimeSupportBinary)
	if err != nil {
		t.Fatalf("read installed es-runtime-support: %v", err)
	}
	if len(builtRuntimeSupport) == 0 || !bytes.Equal(builtRuntimeSupport, installedRuntimeSupport) {
		t.Fatalf("installed es-runtime-support differs from the built binary")
	}
	if info, err := os.Stat(runtimeSupportBinary); err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("installed es-runtime-support mode: info=%v err=%v", info, err)
	}
	config, err := os.ReadFile(filepath.Join(proofDir, "es.json"))
	if err != nil {
		t.Fatalf("read es.json: %v", err)
	}
	if text := strings.ToLower(string(config)); strings.Contains(text, "spire") || strings.Contains(strings.ReplaceAll(text, "reaches_workload_vault", ""), "vault") {
		t.Fatal("es.json names SPIRE or a Vault")
	}
	for _, name := range []string{"managed-secrets.conf", "spire-server", "spire-agent", "vault", "vault-dev.pid"} {
		assertPathAbsent(t, filepath.Join(proofDir, name))
	}
	assertSupportedLocalNomadLock(t, proofDir, nomad, nomadACLDir)
}

func assertSupportedLocalNomadLock(t *testing.T, proofDir string, nomad *nomadHarness, aclDir string) {
	t.Helper()
	configBytes, err := os.ReadFile(filepath.Join(proofDir, "es.json"))
	if err != nil {
		t.Fatalf("read es config: %v", err)
	}
	var payload struct {
		Nomad struct {
			BaseURL          string `json:"base_url"`
			ServerName       string `json:"server_name"`
			RootCAFile       string `json:"root_ca_file"`
			ServerSPKISHA256 string `json:"server_spki_sha256"`
			TokenFile        string `json:"token_file"`
		} `json:"nomad"`
	}
	if err := json.Unmarshal(configBytes, &payload); err != nil {
		t.Fatalf("decode es config: %v", err)
	}
	if payload.Nomad.BaseURL != nomad.baseURL() || payload.Nomad.TokenFile != filepath.Join(aclDir, "es-token") ||
		payload.Nomad.ServerName != nomadTLSServerName || payload.Nomad.RootCAFile != nomad.tls.caFile ||
		payload.Nomad.ServerSPKISHA256 != nomad.tls.spkiSHA256 {
		t.Fatalf("es.json nomad block = %+v, want the test Nomad's CA and key pin %s", payload.Nomad, nomad.tls.spkiSHA256)
	}
	env, err := os.ReadFile(filepath.Join(proofDir, "env.sh"))
	if err != nil {
		t.Fatalf("read env.sh: %v", err)
	}
	observerTokenFile := filepath.Join(aclDir, "observer-token")
	if !strings.Contains(string(env), `export NOMAD_TOKEN_FILE="`+observerTokenFile+`"`) ||
		!strings.Contains(string(env), `export NOMAD_ADDR="`+nomad.baseURL()+`"`) ||
		!strings.Contains(string(env), `export NOMAD_CACERT="`+nomad.tls.caFile+`"`) {
		t.Fatalf("env.sh does not name the test Nomad and its observer token:\n%s", env)
	}
	observerToken := readNomadTokenFile(t, observerTokenFile)
	if status, body := nomadRawRequest(t, http.MethodGet, nomad.baseURL()+"/v1/nodes", observerToken, nil); status != http.StatusOK {
		t.Fatalf("observer token could not read nodes: HTTP %d %s", status, body)
	}
	if status, body := nomadRawRequest(t, http.MethodPost, nomad.baseURL()+"/v1/jobs?namespace="+nomadACLNamespace, observerToken, nomadACLProbeJob(t, "observer-submit", nomadACLNamespace)); status != http.StatusForbidden {
		t.Fatalf("observer token could submit: HTTP %d %s", status, body)
	}
	if status, body := nomadRawRequest(t, http.MethodGet, nomad.baseURL()+"/v1/nodes", "", nil); status != http.StatusForbidden {
		t.Fatalf("a request without a token could read nodes: HTTP %d %s", status, body)
	}
}

// newSupportedLocalProofWorkspace returns a fresh workspace for the proof
// directory and its sibling inputs. Supported-local setup refuses a proof path
// inside, or containing, the source tree
// (scripts/internal/supported_local_execution_roots.py clean_proof_path), so
// the workspace cannot live under the repository's .out tree.
func newSupportedLocalProofWorkspace(t *testing.T) string {
	t.Helper()

	dir, err := os.MkdirTemp("/tmp", "esls-")
	if err != nil {
		t.Fatalf("create supported-local proof workspace: %v", err)
	}
	if os.Getenv("EXECUTION_PLATFORM_KEEP_TEST_WORKSPACE") != "1" {
		t.Cleanup(func() {
			_ = os.RemoveAll(dir)
		})
	} else {
		t.Logf("keeping workspace temp dir: %s", dir)
	}
	return dir
}

func writeFakeCommand(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write fake command %s: %v", path, err)
	}
}

func stopProcessFromPIDFile(t *testing.T, pidPath string) {
	t.Helper()

	pidBytes, err := os.ReadFile(pidPath)
	if err != nil {
		if os.IsNotExist(err) {
			return
		}
		t.Fatalf("read pid file %s: %v", pidPath, err)
	}
	pidValue, err := strconv.Atoi(strings.TrimSpace(string(pidBytes)))
	if err != nil {
		t.Fatalf("parse pid file %s: %v", pidPath, err)
	}
	process, err := os.FindProcess(pidValue)
	if err != nil {
		t.Fatalf("find process %d: %v", pidValue, err)
	}
	_ = process.Kill()
}
