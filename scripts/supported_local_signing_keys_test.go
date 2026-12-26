package scripts_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// The supported-local renderer reads this install's AGS and EGS signing keys
// from the files generate_supported_local_signing_keys writes, and writes
// them into ags.json and egs.json. These tests hold its defenses around
// those keys (audit F3 of ES PR #75): it reads only a regular key file that
// only the setup user owns and can read, never through a link, in the format
// scripts/internal/signingkeygen writes, and it creates every config new.

// signingKeyRenderSetup is a proof root for the renderer with the inputs it
// needs besides the signing keys. The retained-result key file is only
// named, never opened, so it does not exist.
type signingKeyRenderSetup struct {
	proof   string
	authKey string
	aclDir  string
}

func newSigningKeyRenderSetup(t *testing.T) *signingKeyRenderSetup {
	t.Helper()
	workspace := t.TempDir()
	s := &signingKeyRenderSetup{
		proof:   filepath.Join(workspace, "proof"),
		authKey: filepath.Join(workspace, "auth", "key"),
		aclDir:  filepath.Join(workspace, "nomad-acl"),
	}
	for _, dir := range []string{s.proof, filepath.Join(s.proof, "tls", "vault-dev"), filepath.Join(s.proof, "ars-storage")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(s.proof, "tls", "vault-dev", "vault-ca.pem"), []byte("test CA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *signingKeyRenderSetup) signingDir() string { return filepath.Join(s.proof, "signing") }

func (s *signingKeyRenderSetup) keyFile(role string) string {
	return filepath.Join(s.signingDir(), role+"-signer.json")
}

// bash runs script after sourcing the setup script, at the repository root.
func (s *signingKeyRenderSetup) bash(script string, extraEnv ...string) (string, error) {
	command := exec.Command("/bin/bash", "-c", `source "$1"
`+script, "bash", repoPath("scripts/72_supported_local_setup.sh"))
	command.Dir = repoPath(".")
	command.Env = append(os.Environ(),
		"SUPPORTED_LOCAL_PROOF_DIR="+s.proof,
		"SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_STORE_ID=stable_store",
		"SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_KEY_ID=stable_key",
		"SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_KEY_FILE="+s.authKey,
		"SUPPORTED_LOCAL_NOMAD_ACL_DIR="+s.aclDir,
	)
	command.Env = append(command.Env, extraEnv...)
	output, err := command.CombinedOutput()
	return string(output), err
}

// render runs setup's renderer.
func (s *signingKeyRenderSetup) render() (string, error) {
	return s.bash(`SUPPORTED_LOCAL_NOMAD_SERVER_SPKI_SHA256="` + strings.Repeat("ab", 32) + `"
write_runtime_blob_and_configs "$SUPPORTED_LOCAL_PROOF_DIR" "https://127.0.0.1:18460" "jwt" "service_execution" "vault"`)
}

// refused renders and requires a refusal that says want and leaves no config.
func (s *signingKeyRenderSetup) refused(t *testing.T, want string) {
	t.Helper()
	output, err := s.render()
	if err == nil || !strings.Contains(output, want) {
		t.Fatalf("render: %v, output %q; want a refusal saying %q", err, output, want)
	}
	for _, name := range []string{"ars.json", "egs.json", "ags.json", "es.json"} {
		if _, err := os.Lstat(filepath.Join(s.proof, name)); !os.IsNotExist(err) {
			t.Fatalf("the refused render left %s: %v", name, err)
		}
	}
}

// writeSigner writes a key file as scripts/internal/signingkeygen does and
// returns its seed.
func writeSigner(t *testing.T, path, role string) string {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(public)
	data, err := json.Marshal(map[string]string{
		"algorithm":       "ed25519",
		"key_id":          role + "-" + hex.EncodeToString(sum[:8]),
		"private_key_hex": hex.EncodeToString(private.Seed()),
		"public_key_hex":  hex.EncodeToString(public),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(private.Seed())
}

func skipUnlessSupportedLocalHost(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("supported-local setup runs on Linux; a Mac runs it in its Lima guest")
	}
}

func TestSupportedLocalRendererKeepsTheSigningKeysPrivate(t *testing.T) {
	skipUnlessSupportedLocalHost(t)
	s := newSigningKeyRenderSetup(t)
	// Under a umask that takes nothing away, the folder and the files are
	// private all the same.
	if output, err := s.bash(`umask 000
generate_supported_local_signing_keys "$SUPPORTED_LOCAL_PROOF_DIR"`); err != nil {
		t.Fatalf("generate_supported_local_signing_keys: %v\n%s", err, output)
	}
	// The keys are in a folder only the setup user can enter, each in a file
	// only that user can read.
	if info, err := os.Lstat(s.signingDir()); err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("signing folder: %v %v, want a folder with mode 0700", info, err)
	}
	seeds := map[string]string{}
	original := map[string][]byte{}
	for _, role := range []string{"ags", "egs"} {
		info, err := os.Lstat(s.keyFile(role))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s key file: %v %v, want a regular file with mode 0600", role, info, err)
		}
		if st, ok := info.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
			t.Fatalf("%s key file is not owned by the setup user", role)
		}
		data, err := os.ReadFile(s.keyFile(role))
		if err != nil {
			t.Fatal(err)
		}
		var signer map[string]string
		if err := json.Unmarshal(data, &signer); err != nil {
			t.Fatal(err)
		}
		seeds[role], original[role] = signer["private_key_hex"], data
	}
	restore := func(role string) {
		t.Helper()
		if err := os.RemoveAll(s.keyFile(role)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(s.keyFile(role), original[role], 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("a key file other users can reach", func(t *testing.T) {
		for _, mode := range []os.FileMode{0o640, 0o604, 0o602, 0o660, 0o644} {
			if err := os.Chmod(s.keyFile("ags"), mode); err != nil {
				t.Fatal(err)
			}
			s.refused(t, "supported-local ags signing key must be a regular file that only this user can read")
		}
		restore("ags")
	})
	t.Run("a key file that is a link", func(t *testing.T) {
		real := filepath.Join(s.signingDir(), "egs-real.json")
		if err := os.Rename(s.keyFile("egs"), real); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, s.keyFile("egs")); err != nil {
			t.Fatal(err)
		}
		s.refused(t, "supported-local egs signing key cannot be opened without following a link")
		if err := os.Remove(real); err != nil {
			t.Fatal(err)
		}
		restore("egs")
	})
	t.Run("a key path that is not a file", func(t *testing.T) {
		if err := os.Remove(s.keyFile("ags")); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(s.keyFile("ags"), 0o700); err != nil {
			t.Fatal(err)
		}
		s.refused(t, "supported-local ags signing key must be a regular file that only this user can read")
		restore("ags")
	})
	t.Run("a key file in another format", func(t *testing.T) {
		var signer map[string]any
		if err := json.Unmarshal(original["ags"], &signer); err != nil {
			t.Fatal(err)
		}
		hexID := strings.TrimPrefix(signer["key_id"].(string), "ags-")
		// hexID is random and may contain no a-f letter, which upper-casing
		// leaves unchanged. Upper-case exactly one letter, replacing a digit
		// when there is none, so the letter's case is its only fault.
		upperID := "A" + hexID[1:]
		if i := strings.IndexAny(hexID, "abcdef"); i >= 0 {
			upperID = hexID[:i] + strings.ToUpper(hexID[i:i+1]) + hexID[i+1:]
		}
		for name, change := range map[string]func(map[string]any){
			"the published key ID":    func(m map[string]any) { m["key_id"] = "ags-key-1" },
			"an upper-case key ID":    func(m map[string]any) { m["key_id"] = "ags-" + upperID },
			"the other role's key ID": func(m map[string]any) { m["key_id"] = "egs-" + hexID },
			"a longer key ID":         func(m map[string]any) { m["key_id"] = "ags-" + hexID + "0" },
			"a 64-byte private key": func(m map[string]any) {
				m["private_key_hex"] = m["private_key_hex"].(string) + m["public_key_hex"].(string)
			},
			"another field":     func(m map[string]any) { m["comment"] = "x" },
			"another algorithm": func(m map[string]any) { m["algorithm"] = "ED25519" },
		} {
			changed := map[string]any{}
			for k, v := range signer {
				changed[k] = v
			}
			change(changed)
			data, err := json.Marshal(changed)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(s.keyFile("ags"), data, 0o600); err != nil {
				t.Fatal(err)
			}
			t.Log(name)
			s.refused(t, "supported-local ags signing key is not what scripts/internal/signingkeygen writes")
		}
		restore("ags")
	})
	t.Run("a config that is already there", func(t *testing.T) {
		target := filepath.Join(s.proof, "elsewhere.json")
		for _, plant := range []func(string) error{
			func(path string) error { return os.WriteFile(path, []byte("keep\n"), 0o600) },
			func(path string) error { return os.Symlink(target, path) },
		} {
			if err := plant(filepath.Join(s.proof, "es.json")); err != nil {
				t.Fatal(err)
			}
			if output, err := s.render(); err == nil {
				t.Fatalf("the renderer wrote over or through an existing es.json: %s", output)
			}
			if info, err := os.Lstat(filepath.Join(s.proof, "es.json")); err != nil {
				t.Fatal(err)
			} else if info.Mode().IsRegular() {
				if data, err := os.ReadFile(filepath.Join(s.proof, "es.json")); err != nil || string(data) != "keep\n" {
					t.Fatalf("the existing es.json changed: %q %v", data, err)
				}
			}
			if _, err := os.Lstat(target); !os.IsNotExist(err) {
				t.Fatalf("the renderer wrote through a link: %v", err)
			}
			// The configs before es.json were written; clear them for the
			// next render. The key files stay until every config is written.
			for _, name := range []string{"ars.json", "egs.json", "ags.json", "es.json"} {
				if err := os.Remove(filepath.Join(s.proof, name)); err != nil {
					t.Fatal(err)
				}
			}
			for _, role := range []string{"ags", "egs"} {
				if data, err := os.ReadFile(s.keyFile(role)); err != nil || string(data) != string(original[role]) {
					t.Fatalf("%s key file changed or is gone after a refused render: %v", role, err)
				}
			}
		}
	})

	// With the files as generate_supported_local_signing_keys left them, the
	// renderer writes every config 0600 with this run's keys and removes the
	// key files.
	if output, err := s.render(); err != nil {
		t.Fatalf("render: %v\n%s", err, output)
	}
	for _, name := range []string{"ars.json", "egs.json", "ags.json", "es.json"} {
		info, err := os.Lstat(filepath.Join(s.proof, name))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v, want a regular file with mode 0600", name, info, err)
		}
	}
	for _, role := range []string{"ags", "egs"} {
		var config struct {
			Signer map[string]string `json:"signer"`
		}
		data, err := os.ReadFile(filepath.Join(s.proof, role+".json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &config); err != nil {
			t.Fatal(err)
		}
		if config.Signer["private_key_hex"] != seeds[role] {
			t.Fatalf("%s.json does not sign with the key generate_supported_local_signing_keys made for this install", role)
		}
	}
	if _, err := os.Lstat(s.signingDir()); !os.IsNotExist(err) {
		t.Fatalf("the signing folder is still there after the render: %v", err)
	}
	// ARS records a failed sync in its runtime directory first and does not
	// start without one (.docs/system_overview/contracts.md, section 6): the
	// proof root keeps it at ars-runtime, which the renderer creates 0700.
	var arsConfig struct {
		Storage map[string]string `json:"storage"`
	}
	data, err := os.ReadFile(filepath.Join(s.proof, "ars.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &arsConfig); err != nil {
		t.Fatal(err)
	}
	runtimeDir := filepath.Join(s.proof, "ars-runtime")
	if arsConfig.Storage["runtime_dir"] != runtimeDir {
		t.Fatalf("ars.json storage.runtime_dir = %q, want %q", arsConfig.Storage["runtime_dir"], runtimeDir)
	}
	if info, err := os.Lstat(runtimeDir); err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("ARS runtime directory = %v (err=%v), want a directory of mode 0700", info, err)
	}
}

// TestSupportedLocalRendererWritesEachValueWhereItBelongs renders the
// configs with a value of its own in each setting. The renderer takes its 30
// values by position, so one that moved lands in another field. It also holds
// the callers setup allows: AGS and ES admit the operator and nobody else,
// and only the operator's own runs get a grant.
func TestSupportedLocalRendererWritesEachValueWhereItBelongs(t *testing.T) {
	skipUnlessSupportedLocalHost(t)
	s := newSigningKeyRenderSetup(t)
	if output, err := s.bash(`generate_supported_local_signing_keys "$SUPPORTED_LOCAL_PROOF_DIR"`); err != nil {
		t.Fatalf("generate_supported_local_signing_keys: %v\n%s", err, output)
	}
	pin := strings.Repeat("cd", 32)
	if output, err := s.bash(`SUPPORTED_LOCAL_NOMAD_SERVER_SPKI_SHA256="`+pin+`"
write_runtime_blob_and_configs "$SUPPORTED_LOCAL_PROOF_DIR" "https://vault.test:1" "test-mount" "test-role" "test-audience"`,
		"SUPPORTED_LOCAL_PORT_BASE=21000", "SUPPORTED_LOCAL_PROOF_ID=test-proof", "SUPPORTED_LOCAL_ES_STATE_PARENT=/test-state",
		"SUPPORTED_LOCAL_RUNTIME_SUPPORT_BINARY=/test-support", "SUPPORTED_LOCAL_NOMAD_PORT=21099", "SUPPORTED_LOCAL_NOMAD_CACERT=/test-nomad-ca.pem",
	); err != nil {
		t.Fatalf("render: %v\n%s", err, output)
	}
	values := map[string]any{}
	var walk func(path string, value any)
	walk = func(path string, value any) {
		if object, ok := value.(map[string]any); ok {
			for key, child := range object {
				walk(path+"."+key, child)
			}
			return
		}
		values[path] = value
	}
	for _, name := range []string{"ars", "egs", "ags", "es"} {
		data, err := os.ReadFile(filepath.Join(s.proof, name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var config map[string]any
		if err := json.Unmarshal(data, &config); err != nil {
			t.Fatal(err)
		}
		walk(name, config)
	}
	digestFile, err := os.ReadFile(filepath.Join(s.proof, "workload-zone-vault-config-digest.txt"))
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.TrimSpace(string(digestFile))
	const ars, egs = "https://127.0.0.1:21002", "https://127.0.0.1:21003"
	const arsHost, egsHost = "server.artifact-registry.internal", "server.execution-governance.internal"
	for path, want := range map[string]any{
		"ars.http.port": 21002.0, "egs.http.port": 21003.0, "ags.http.port": 21004.0, "es.http.port": 21005.0,
		"ars.storage.root_dir":                                    filepath.Join(s.proof, "ars-storage"),
		"ars.storage.index_file":                                  filepath.Join(s.proof, "artifact-index.json"),
		"ags.dependencies.artifact_registry.base_url":             ars,
		"ags.dependencies.artifact_registry.server_name":          arsHost,
		"es.dependencies.artifact_registry.base_url":              ars,
		"es.dependencies.artifact_registry.server_name":           arsHost,
		"es.dependencies.execution_governance.base_url":           egs,
		"es.dependencies.execution_governance.server_name":        egsHost,
		"es.execution.staging_root_dir":                           filepath.Join(s.proof, "es-staging"),
		"es.execution.results_root_dir":                           filepath.Join(s.proof, "es-results"),
		"es.execution.spire_workload_api_socket_path":             filepath.Join(s.proof, "spire-agent", "public", "api.sock"),
		"es.execution.runtime_support_binary":                     "/test-support",
		"es.execution.retained_result_auth.store_id":              "stable_store",
		"es.execution.retained_result_auth.key_id":                "stable_key",
		"es.execution.retained_result_auth.key_file":              s.authKey,
		"es.nomad.base_url":                                       "https://127.0.0.1:21099",
		"es.nomad.server_name":                                    "server.global.nomad",
		"es.nomad.root_ca_file":                                   "/test-nomad-ca.pem",
		"es.nomad.server_spki_sha256":                             pin,
		"es.nomad.token_file":                                     filepath.Join(s.aclDir, "es-token"),
		"es.state.dir":                                            "/test-state/test-proof/es-state",
		"es.runtime_config.workload_zone_vault_config_ref.digest": digest,
	} {
		if values[path] != want {
			t.Errorf("%s = %v, want %v", path, values[path], want)
		}
	}
	for _, path := range []string{"ags.authorization.allowed_spiffe_path_prefixes", "es.authorization.allowed_spiffe_path_prefixes"} {
		if got, err := json.Marshal(values[path]); err != nil || string(got) != `["operator/local"]` {
			t.Errorf("%s = %s (%v), want the operator alone", path, got, err)
		}
	}
	grants, err := json.Marshal(values["es.admission_policy.workload_grants.rules"])
	if err != nil {
		t.Fatal(err)
	}
	if want := `[{"artifact_type":"static-script","caller_principal":"spiffe://execution.internal/operator/local","egress_lane":"unrestricted","id":"operator-local-default","publisher_principal":"spiffe://execution.internal/operator/local","runtime_profile":"static-script/default","signer_key_id":"` + values["ags.signer.key_id"].(string) + `"}]`; string(grants) != want {
		t.Errorf("workload grants = %s, want %s", grants, want)
	}

	blob, err := os.ReadFile(filepath.Join(s.proof, "ars-storage", "sha256", digest[7:9], digest[9:11], digest))
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"vault_config":{"address":"https://vault.test:1","auth_mount":"test-mount","auth_role":"test-role","jwt_audience":"test-audience","ca_bundle_pem":"test CA\n"}}` + "\n"; string(blob) != want {
		t.Errorf("Vault config = %s, want %s", blob, want)
	}
}

// TestSupportedLocalRendererRefusesASigningKeyFileAnotherUserOwns needs a
// file owned by another account, so it runs as root: go.yml's step "Listed
// tests pass as root" runs it, and it skips itself elsewhere. It makes the
// key files itself, since the go command never runs as root there.
func TestSupportedLocalRendererRefusesASigningKeyFileAnotherUserOwns(t *testing.T) {
	skipUnlessSupportedLocalHost(t)
	if os.Geteuid() != 0 {
		t.Skip("needs root to make a key file another account owns")
	}
	s := newSigningKeyRenderSetup(t)
	if err := os.Mkdir(s.signingDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"ags", "egs"} {
		writeSigner(t, s.keyFile(role), role)
	}
	const nobody = 65534
	if err := os.Chown(s.keyFile("egs"), nobody, nobody); err != nil {
		t.Fatal(err)
	}
	s.refused(t, "supported-local egs signing key must be a regular file that only this user can read")
	if err := os.Chown(s.keyFile("egs"), 0, 0); err != nil {
		t.Fatal(err)
	}
	if output, err := s.render(); err != nil {
		t.Fatalf("render with the key files owned by root: %v\n%s", err, output)
	}
}
