package scripts_test

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	agsconfig "execution-substrate/ags/config"
	egsconfig "execution-substrate/egs/config"
	"execution-substrate/internal/secretstore"
	"execution-substrate/internal/secretstore/storeconfig"
	"execution-substrate/internal/testports"
)

// The supported-local setup gives a proof its own secret store, and its
// renderer writes into ags.json and egs.json how each service reaches it and
// which key is its own.

// signingKeyRenderSetup is a proof root for the renderer with the inputs it
// needs besides the secret store. The retained-result key file is only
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

func skipUnlessSupportedLocalHost(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("supported-local setup runs on Linux; a Mac runs it in its Lima guest")
	}
}

var renderedConfigs = []string{"ars.json", "egs.json", "ags.json", "es.json"}

func TestSupportedLocalSetupGivesAGSAndEGSTheirSecretStore(t *testing.T) {
	needsVaultOnLinux(t)
	s := newSigningKeyRenderSetup(t)
	const missing = "supported-local egs has no signing key in the secret store; start_supported_local_secret_store makes it"
	s.refused(t, strings.Replace(missing, "egs", "ags", 1))

	port := testports.Reserve(t, testports.Scripts)
	output, err := s.bash(`start_supported_local_secret_store "$SUPPORTED_LOCAL_PROOF_DIR"`, fmt.Sprintf("SUPPORTED_LOCAL_PORT_BASE=%d", port-6))
	if err != nil {
		t.Fatalf("start_supported_local_secret_store: %v\n%s", err, output)
	}
	stopProofStoreAtTheEnd(t, s.proof)

	settings := filepath.Join(s.proof, "secret-store", "egs.json")
	good, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	for name, damaged := range map[string]string{
		"not JSON":       "x",
		"a list":         "[]",
		"no key":         strings.Replace(string(good), `"signing_keys": [`, `"signing_keys": [], "other": [`, 1),
		"no store":       strings.Replace(string(good), `"secret_store"`, `"other"`, 1),
		"not hex digits": strings.Replace(string(good), `"public_key_hex": "`, `"public_key_hex": "x`, 1),
	} {
		if damaged == string(good) {
			t.Fatalf("%s: nothing is damaged", name)
		}
		if err := os.WriteFile(settings, []byte(damaged), 0o644); err != nil {
			t.Fatal(err)
		}
		s.refused(t, missing)
	}
	if err := os.WriteFile(settings, good, 0o644); err != nil {
		t.Fatal(err)
	}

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
			// next render.
			for _, name := range renderedConfigs {
				if err := os.Remove(filepath.Join(s.proof, name)); err != nil {
					t.Fatal(err)
				}
			}
		}
	})

	if output, err := s.render(); err != nil {
		t.Fatalf("render: %v\n%s", err, output)
	}
	for _, name := range renderedConfigs {
		info, err := os.Lstat(filepath.Join(s.proof, name))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v, want a regular file with mode 0600", name, info, err)
		}
	}
	// Each service takes its config, and signs with its own key through the
	// store that the config names.
	ags, err := agsconfig.Load(filepath.Join(s.proof, "ags.json"))
	if err != nil {
		t.Fatal(err)
	}
	egs, err := egsconfig.Load(filepath.Join(s.proof, "egs.json"))
	if err != nil {
		t.Fatal(err)
	}
	for service, config := range map[string]struct {
		store                        storeconfig.Config
		keyID, keyName, publicKeyHex string
	}{
		"ags": {ags.SecretStore, ags.Signer.KeyID, ags.Signer.KeyName, ags.Signer.PublicKeyHex},
		"egs": {egs.SecretStore, egs.Signer.KeyID, egs.Signer.KeyName, egs.Signer.PublicKeyHex},
	} {
		store, err := config.store.Open(service)
		if err != nil {
			t.Fatal(err)
		}
		public, err := hex.DecodeString(config.publicKeyHex)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := secretstore.NewSigner(store, config.keyName, public)
		if err != nil {
			t.Fatal(err)
		}
		if err := signer.Check(t.Context()); err != nil || config.keyName != service+"-signing-1" {
			t.Errorf("%s cannot sign with its key %s: %v", service, config.keyName, err)
		}
		// The same key ID as the key rotation of a host makes
		// (configuration.md, "Signing keys").
		if want := service + "-" + sha256Hex(public)[:16]; config.keyID != want {
			t.Errorf("%s calls its key %s, want %s", service, config.keyID, want)
		}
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
	// What supported_local_secret_store.py leaves for the renderer, with a
	// store and a key of its own for each service.
	agsKey, egsKey := strings.Repeat("a1", 32), strings.Repeat("e2", 32)
	for service, key := range map[string]string{"ags": agsKey, "egs": egsKey} {
		settings := filepath.Join(s.proof, "secret-store", service+".json")
		if err := os.MkdirAll(filepath.Dir(settings), 0o755); err != nil {
			t.Fatal(err)
		}
		text := `{"secret_store": {"type": "store-of-` + service + `"}, "signing_keys": [{"name": "key-of-` + service + `", "public_key_hex": "` + key + `"}]}`
		if err := os.WriteFile(settings, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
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
		"ars.storage.index_file":                                  filepath.Join(s.proof, "ars-index", "artifact-index.json"),
		"ags.dependencies.artifact_registry.base_url":             ars,
		"ags.dependencies.artifact_registry.server_name":          arsHost,
		"ags.secret_store.type":                                   "store-of-ags",
		"ags.signer.key_name":                                     "key-of-ags",
		"ags.signer.public_key_hex":                               agsKey,
		"egs.secret_store.type":                                   "store-of-egs",
		"egs.signer.key_name":                                     "key-of-egs",
		"egs.signer.public_key_hex":                               egsKey,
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
