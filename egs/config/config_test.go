package config

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"execution-substrate/egs/contract"
	"execution-substrate/internal/secretstore/storeconfig"
)

var testSecretStore = storeconfig.Config{Type: "vault", BaseURL: "https://127.0.0.1:8200", ServerName: "127.0.0.1", RootCAFile: "/etc/egs/store/vault-ca.pem", ClientCertFile: "/etc/egs/store/egs.pem", ClientKeyFile: "/etc/egs/store/egs-key.pem", Role: "egs", TimeoutSeconds: 9}

func testPublicKeyHex() string {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	return hex.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
}

func validTestConfig() Config {
	return Config{
		HTTP:         HTTPConfig{BindAddress: "127.0.0.1", Port: 8443, ReadTimeoutSeconds: 5, WriteTimeoutSeconds: 6, ShutdownTimeoutSeconds: 7},
		TLS:          TLSConfig{CertFile: "/etc/egs/tls/server.pem", KeyFile: "/etc/egs/tls/server-key.pem", ClientCAFile: "/etc/egs/tls/client-ca.pem"},
		Security:     SecurityConfig{BootstrapIssuerCommonName: "bootstrap-ca"},
		Signer:       SignerConfig{Algorithm: "ed25519", KeyID: "egs-key-1", KeyName: "egs-signing-1", PublicKeyHex: testPublicKeyHex()},
		SecretStore:  testSecretStore,
		RuntimeTrust: contract.RuntimeTrustPolicy{SignerPolicy: contract.SignerPolicy{AllowedSigners: []string{"ags-key-1"}, RevokedSigners: []string{"old-key"}}, ArtifactPolicy: contract.ArtifactPolicy{RevokedArtifacts: []string{"sha256:" + strings.Repeat("a", 64)}}},
		Publication:  contract.PublicationMetadata{Version: "v1", UpdateRevision: 1},
	}
}

func checkValidate(t *testing.T, name string, cfg Config, field string) {
	t.Helper()
	err := cfg.Validate()
	if field == "" {
		if err != nil {
			t.Errorf("%s: Validate() = %v, want nil", name, err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), field) {
		t.Errorf("%s: Validate() = %v, want a refusal naming %s", name, err, field)
	}
}

func TestValidateRequiresEachConfiguredField(t *testing.T) {
	for _, tc := range []struct {
		name  string
		set   func(*Config, string)
		field string
	}{
		{"http bind address", func(c *Config, v string) { c.HTTP.BindAddress = v }, "http.bind_address"},
		{"tls cert file", func(c *Config, v string) { c.TLS.CertFile = v }, "tls.cert_file"},
		{"tls key file", func(c *Config, v string) { c.TLS.KeyFile = v }, "tls.key_file"},
		{"tls client CA file", func(c *Config, v string) { c.TLS.ClientCAFile = v }, "tls.client_ca_file"},
		{"security bootstrap issuer", func(c *Config, v string) { c.Security.BootstrapIssuerCommonName = v }, "security.bootstrap_issuer_common_name"},
		{"signer key ID", func(c *Config, v string) { c.Signer.KeyID = v }, "signer.key_id"},
		{"signer key name", func(c *Config, v string) { c.Signer.KeyName = v }, "signer.key_name"},
		{"secret store", func(c *Config, v string) { c.SecretStore.Type = v }, "secret_store.type"},
		{"login key", func(c *Config, v string) { c.SecretStore.ClientKeyFile = v }, "secret_store.client_key_file"},
		{"signer public key", func(c *Config, v string) { c.Signer.PublicKeyHex = v }, "signer.public_key_hex"},
	} {
		for _, value := range []string{"", " \t"} {
			cfg := validTestConfig()
			tc.set(&cfg, value)
			checkValidate(t, tc.name+" "+value, cfg, tc.field)
		}
	}
}

func TestValidateHTTPBounds(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*HTTPConfig)
		field  string
	}{
		{"port 0 accepted", func(h *HTTPConfig) { h.Port = 0 }, ""},
		{"port 65535 accepted", func(h *HTTPConfig) { h.Port = 65535 }, ""},
		{"port -1 refused", func(h *HTTPConfig) { h.Port = -1 }, "http.port"},
		{"port 65536 refused", func(h *HTTPConfig) { h.Port = 65536 }, "http.port"},
		{"timeouts 1 accepted", func(h *HTTPConfig) { h.ReadTimeoutSeconds, h.WriteTimeoutSeconds, h.ShutdownTimeoutSeconds = 1, 1, 1 }, ""},
		{"read timeout 0 refused", func(h *HTTPConfig) { h.ReadTimeoutSeconds = 0 }, "http.read_timeout_seconds"},
		{"write timeout 0 refused", func(h *HTTPConfig) { h.WriteTimeoutSeconds = 0 }, "http.write_timeout_seconds"},
		{"shutdown timeout 0 refused", func(h *HTTPConfig) { h.ShutdownTimeoutSeconds = 0 }, "http.shutdown_timeout_seconds"},
		{"read timeout negative refused", func(h *HTTPConfig) { h.ReadTimeoutSeconds = -1 }, "http.read_timeout_seconds"},
	} {
		cfg := validTestConfig()
		tc.change(&cfg.HTTP)
		checkValidate(t, tc.name, cfg, tc.field)
	}
}

func TestValidateSignerRules(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*SignerConfig)
		field  string
	}{
		{"ed25519 accepted", func(s *SignerConfig) { s.Algorithm = "ed25519" }, ""},
		{"padded ed25519 accepted", func(s *SignerConfig) { s.Algorithm = " ed25519 " }, ""},
		{"empty algorithm refused", func(s *SignerConfig) { s.Algorithm = "" }, "signer.algorithm"},
		{"blank algorithm refused", func(s *SignerConfig) { s.Algorithm = " \t" }, "signer.algorithm"},
		{"another algorithm refused", func(s *SignerConfig) { s.Algorithm = "rsa" }, "signer.algorithm"},
		{"upper-case algorithm refused", func(s *SignerConfig) { s.Algorithm = "ED25519" }, "signer.algorithm"},
		{"a path as key name refused", func(s *SignerConfig) { s.KeyName = "../ags-signing-1" }, "signer.key_name"},
		{"public key of 31 bytes refused", func(s *SignerConfig) { s.PublicKeyHex = strings.Repeat("ab", 31) }, "signer.public_key_hex"},
		{"public key of 33 bytes refused", func(s *SignerConfig) { s.PublicKeyHex = strings.Repeat("ab", 33) }, "signer.public_key_hex"},
		{"invalid public key hex refused", func(s *SignerConfig) { s.PublicKeyHex = "zz" }, "signer.public_key_hex"},
		{"padded public key accepted", func(s *SignerConfig) { s.PublicKeyHex = " " + s.PublicKeyHex + " " }, ""},
	} {
		cfg := validTestConfig()
		tc.change(&cfg.Signer)
		checkValidate(t, tc.name, cfg, tc.field)
	}
}

func TestValidateChecksPublication(t *testing.T) {
	cfg := validTestConfig()
	cfg.Publication.Version = ""
	checkValidate(t, "publication version required", cfg, "publication.version")
}

func TestTimeoutMethodsUseTheirOwnSeconds(t *testing.T) {
	cfg := validTestConfig()
	if cfg.ReadTimeout() != 5*time.Second || cfg.WriteTimeout() != 6*time.Second || cfg.ShutdownTimeout() != 7*time.Second {
		t.Fatalf("timeouts = %v, %v, %v, want 5s, 6s, 7s", cfg.ReadTimeout(), cfg.WriteTimeout(), cfg.ShutdownTimeout())
	}
}

func TestLoadRejectsBlankPath(t *testing.T) {
	for _, path := range []string{"", " ", "\t\n"} {
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "config path is required") {
			t.Errorf("Load(%q) = %v, want config path is required", path, err)
		}
	}
}

func validJSONConfig() map[string]any {
	return map[string]any{
		"http":          map[string]any{"bind_address": "127.0.0.1", "port": 8443, "read_timeout_seconds": 11, "write_timeout_seconds": 22, "shutdown_timeout_seconds": 33},
		"tls":           map[string]any{"cert_file": "/etc/egs/tls/server.pem", "key_file": "/etc/egs/tls/server-key.pem", "client_ca_file": "/etc/egs/tls/client-ca.pem"},
		"security":      map[string]any{"bootstrap_issuer_common_name": "bootstrap-ca"},
		"signer":        map[string]any{"algorithm": "ed25519", "key_id": "egs-key-1", "key_name": "egs-signing-1", "public_key_hex": testPublicKeyHex()},
		"secret_store":  map[string]any{"type": "vault", "base_url": "https://127.0.0.1:8200", "server_name": "127.0.0.1", "root_ca_file": "/etc/egs/store/vault-ca.pem", "client_cert_file": "/etc/egs/store/egs.pem", "client_key_file": "/etc/egs/store/egs-key.pem", "role": "egs", "timeout_seconds": 9},
		"runtime_trust": map[string]any{"signer_policy": map[string]any{"allowed_signers": []string{"ags-key-1"}, "revoked_signers": []string{"old-key"}}, "artifact_policy": map[string]any{"revoked_artifacts": []string{"sha256:" + strings.Repeat("a", 64)}}},
		"publication":   map[string]any{"version": "v1", "update_revision": 1},
	}
}

func writeJSONConfig(t *testing.T, doc map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "egs.json")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadMapsEveryJSONField(t *testing.T) {
	cfg, err := Load(writeJSONConfig(t, validJSONConfig()))
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}
	want := validTestConfig()
	want.HTTP.ReadTimeoutSeconds, want.HTTP.WriteTimeoutSeconds, want.HTTP.ShutdownTimeoutSeconds = 11, 22, 33
	if !reflect.DeepEqual(cfg, want) {
		t.Fatalf("Load() = %+v, want %+v", cfg, want)
	}
}

// The key is in the secret store. A file that still holds one is refused, not
// read past.
func TestLoadRefusesAPrivateKey(t *testing.T) {
	doc := validJSONConfig()
	doc["signer"].(map[string]any)["private_key_hex"] = strings.Repeat("00", 32)
	if _, err := Load(writeJSONConfig(t, doc)); err == nil || !strings.Contains(err.Error(), `unknown field "private_key_hex"`) {
		t.Fatalf("Load() = %v, want the refusal of private_key_hex", err)
	}
}
