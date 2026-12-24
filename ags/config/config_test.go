package config

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"execution-substrate/internal/callerauth"
)

func testEd25519Key() ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func validTestConfig(t *testing.T) Config {
	t.Helper()
	key := testEd25519Key()
	return Config{
		HTTP:          HTTPConfig{BindAddress: "127.0.0.1", Port: 8444, ReadTimeoutSeconds: 5, WriteTimeoutSeconds: 5, ShutdownTimeoutSeconds: 5},
		TLS:           TLSConfig{CertFile: "/etc/ags/tls/server.pem", KeyFile: "/etc/ags/tls/server-key.pem", ClientCAFile: "/etc/ags/tls/client-ca.pem"},
		Security:      SecurityConfig{BootstrapIssuerCommonName: "bootstrap-ca"},
		Authorization: AuthorizationConfig{AllowedSPIFFEPathPrefixes: []string{"operator/local"}},
		Dependencies: DependenciesConfig{ArtifactRegistry: DependencyConfig{
			BaseURL:        "https://ars.internal:8443",
			ServerName:     "server.artifact-registry.internal",
			ClientCertFile: "/etc/ags/tls/client.pem",
			ClientKeyFile:  "/etc/ags/tls/client-key.pem",
			RootCAFile:     "/etc/ags/tls/runtime-ca.pem",
			TimeoutSeconds: 5,
		}},
		Signer: SignerConfig{
			Algorithm:     "ed25519",
			KeyID:         "ags-artifact-fact-signer",
			PrivateKeyHex: hex.EncodeToString(key.Seed()),
			PublicKeyHex:  hex.EncodeToString(key.Public().(ed25519.PublicKey)),
		},
	}
}

// The limit for the http timeouts has its test in internal/timeoutlimit.
func TestRegistryTimeoutIsAtMostOneHour(t *testing.T) {
	const field = "dependencies.artifact_registry.timeout_seconds"
	for seconds, want := range map[int]string{
		0:    field + " must be greater than 0",
		1:    "",
		3600: "",
		3601: field + " is 3601, above the limit of 3600: lower it",
	} {
		cfg := validTestConfig(t)
		cfg.Dependencies.ArtifactRegistry.TimeoutSeconds = seconds
		got := ""
		if err := cfg.Validate(); err != nil {
			got = err.Error()
		}
		if got != want {
			t.Errorf("%s = %d: %q, want %q", field, seconds, got, want)
		}
	}
}

// Validate refuses each missing or malformed setting, and admits its boundaries.
func TestValidateChecksEverySettingAndItsBoundaries(t *testing.T) {
	const blank = "   "
	for _, tc := range []struct {
		name string
		edit func(*Config)
		want string
	}{
		{"blank bind address", func(c *Config) { c.HTTP.BindAddress = blank }, "http.bind_address is required"},
		{"negative port", func(c *Config) { c.HTTP.Port = -1 }, "http.port must be between 0 and 65535"},
		{"port 0", func(c *Config) { c.HTTP.Port = 0 }, ""},
		{"port 65535", func(c *Config) { c.HTTP.Port = 65535 }, ""},
		{"port 65536", func(c *Config) { c.HTTP.Port = 65536 }, "http.port must be between 0 and 65535"},
		{"zero read timeout", func(c *Config) { c.HTTP.ReadTimeoutSeconds = 0 }, "http.read_timeout_seconds must be greater than 0"},
		{"zero write timeout", func(c *Config) { c.HTTP.WriteTimeoutSeconds = 0 }, "http.write_timeout_seconds must be greater than 0"},
		{"zero shutdown timeout", func(c *Config) { c.HTTP.ShutdownTimeoutSeconds = 0 }, "http.shutdown_timeout_seconds must be greater than 0"},
		{"one-second timeouts", func(c *Config) {
			c.HTTP.ReadTimeoutSeconds = 1
			c.HTTP.WriteTimeoutSeconds = 1
			c.HTTP.ShutdownTimeoutSeconds = 1
			c.Dependencies.ArtifactRegistry.TimeoutSeconds = 1
		}, ""},
		{"blank TLS cert", func(c *Config) { c.TLS.CertFile = blank }, "tls.cert_file is required"},
		{"blank TLS key", func(c *Config) { c.TLS.KeyFile = blank }, "tls.key_file is required"},
		{"blank TLS client CA", func(c *Config) { c.TLS.ClientCAFile = blank }, "tls.client_ca_file is required"},
		{"blank bootstrap issuer", func(c *Config) { c.Security.BootstrapIssuerCommonName = blank }, "security.bootstrap_issuer_common_name is required"},
		{"blank registry URL", func(c *Config) { c.Dependencies.ArtifactRegistry.BaseURL = blank }, "dependencies.artifact_registry.base_url is required"},
		{
			"http registry URL",
			func(c *Config) { c.Dependencies.ArtifactRegistry.BaseURL = "http://ars.internal:8443" },
			"dependencies.artifact_registry.base_url must be a valid absolute https URL",
		},
		{
			"registry URL without host",
			func(c *Config) { c.Dependencies.ArtifactRegistry.BaseURL = "https:///path" },
			"dependencies.artifact_registry.base_url must be a valid absolute https URL",
		},
		{
			"malformed registry URL",
			func(c *Config) { c.Dependencies.ArtifactRegistry.BaseURL = "https://%zz" },
			"dependencies.artifact_registry.base_url must be a valid absolute https URL",
		},
		{
			"blank registry server name",
			func(c *Config) { c.Dependencies.ArtifactRegistry.ServerName = blank },
			"dependencies.artifact_registry.server_name is required",
		},
		{
			"blank registry client cert",
			func(c *Config) { c.Dependencies.ArtifactRegistry.ClientCertFile = blank },
			"dependencies.artifact_registry.client_cert_file is required",
		},
		{
			"blank registry client key",
			func(c *Config) { c.Dependencies.ArtifactRegistry.ClientKeyFile = blank },
			"dependencies.artifact_registry.client_key_file is required",
		},
		{"blank registry root CA", func(c *Config) { c.Dependencies.ArtifactRegistry.RootCAFile = blank }, "dependencies.artifact_registry.root_ca_file is required"},
		{
			"zero registry timeout",
			func(c *Config) { c.Dependencies.ArtifactRegistry.TimeoutSeconds = 0 },
			"dependencies.artifact_registry.timeout_seconds must be greater than 0",
		},
		{"wrong signer algorithm", func(c *Config) { c.Signer.Algorithm = "ed448" }, "signer.algorithm must be ed25519"},
		{"upper-case signer algorithm", func(c *Config) { c.Signer.Algorithm = "ED25519" }, "signer.algorithm must be ed25519"},
		{"padded signer algorithm and keys", func(c *Config) {
			c.Signer.Algorithm = " ed25519 "
			c.Signer.PrivateKeyHex = " " + c.Signer.PrivateKeyHex + "\n"
			c.Signer.PublicKeyHex = "\t" + c.Signer.PublicKeyHex + " "
		}, ""},
		{"blank key id", func(c *Config) { c.Signer.KeyID = blank }, "signer.key_id is required"},
		{"blank private key", func(c *Config) { c.Signer.PrivateKeyHex = blank }, "signer.private_key_hex is required"},
		{"private key not hex", func(c *Config) { c.Signer.PrivateKeyHex = "zz" }, "signer.private_key_hex must be valid hex"},
		{
			"private key of 33 bytes",
			func(c *Config) { c.Signer.PrivateKeyHex = strings.Repeat("00", 33) },
			"signer.private_key_hex must be a 32-byte seed or 64-byte private key",
		},
		{"64-byte private key", func(c *Config) { c.Signer.PrivateKeyHex = hex.EncodeToString(testEd25519Key()) }, ""},
		{"blank public key", func(c *Config) { c.Signer.PublicKeyHex = blank }, "signer.public_key_hex is required"},
		{"public key not hex", func(c *Config) { c.Signer.PublicKeyHex = "zz" }, "signer.public_key_hex must be valid hex"},
		{
			"public key of 31 bytes",
			func(c *Config) { c.Signer.PublicKeyHex = strings.Repeat("ab", 31) },
			"signer.public_key_hex must be a 32-byte Ed25519 public key",
		},
		{
			"public key of 33 bytes",
			func(c *Config) { c.Signer.PublicKeyHex = strings.Repeat("ab", 33) },
			"signer.public_key_hex must be a 32-byte Ed25519 public key",
		},
		{
			"public key of small order",
			func(c *Config) { c.Signer.PublicKeyHex = strings.Repeat("00", ed25519.PublicKeySize) },
			"signer.public_key_hex is a key anyone can sign for",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validTestConfig(t)
			tc.edit(&cfg)
			err := cfg.Validate()
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Validate = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate = %v, want an error containing %q", err, tc.want)
			}
			t.Logf("Validate refused %s: %v", tc.name, err)
		})
	}
}

// Load refuses bad input and propagates validation.
func TestLoadChecksItsInputAndValidation(t *testing.T) {
	encoded, err := json.Marshal(validTestConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	invalid := validTestConfig(t)
	invalid.HTTP.Port = 70000
	invalidJSON, err := json.Marshal(invalid)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		path string
		want string
	}{
		{"empty path", "", "config path is required"},
		{"blank path", "   ", "config path is required"},
		{"missing file", filepath.Join(t.TempDir(), "missing.json"), "open config"},
		{"trailing data", write("trailing.json", append(append([]byte{}, encoded...), []byte("{}")...)), "trailing data"},
		{"invalid field", write("invalid.json", invalidJSON), "http.port must be between 0 and 65535"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Load(tc.path); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load = %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

// Load maps every JSON field from text, with distinct values, into its field.
func TestLoadMapsEveryJSONField(t *testing.T) {
	key := testEd25519Key()
	issuerDigest := strings.Repeat("ab", 32)
	text := fmt.Sprintf(`{
  "http": {
    "bind_address": "127.0.0.1",
    "port": 8444,
    "read_timeout_seconds": 5,
    "write_timeout_seconds": 6,
    "shutdown_timeout_seconds": 7
  },
  "tls": {
    "cert_file": "/etc/ags/tls/server.pem",
    "key_file": "/etc/ags/tls/server-key.pem",
    "client_ca_file": "/etc/ags/tls/client-ca.pem"
  },
  "security": {
    "bootstrap_issuer_common_name": "bootstrap-ca",
    "namespace_issuers": [
      {"path_prefix": "user", "issuer_certificate_sha256": %q}
    ]
  },
  "authorization": {
    "allowed_spiffe_path_prefixes": ["operator/local", "service/control-plane"]
  },
  "dependencies": {
    "artifact_registry": {
      "base_url": "https://ars.internal:8443",
      "server_name": "server.artifact-registry.internal",
      "client_cert_file": "/etc/ags/tls/client.pem",
      "client_key_file": "/etc/ags/tls/client-key.pem",
      "root_ca_file": "/etc/ags/tls/runtime-ca.pem",
      "timeout_seconds": 8
    }
  },
  "signer": {
    "algorithm": "ed25519",
    "key_id": "ags-artifact-fact-signer",
    "private_key_hex": %q,
    "public_key_hex": %q
  }
}`, issuerDigest, hex.EncodeToString(key.Seed()), hex.EncodeToString(key.Public().(ed25519.PublicKey)))
	path := filepath.Join(t.TempDir(), "ags.json")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load = %v", err)
	}
	want := Config{
		HTTP: HTTPConfig{
			BindAddress:            "127.0.0.1",
			Port:                   8444,
			ReadTimeoutSeconds:     5,
			WriteTimeoutSeconds:    6,
			ShutdownTimeoutSeconds: 7,
		},
		TLS: TLSConfig{
			CertFile:     "/etc/ags/tls/server.pem",
			KeyFile:      "/etc/ags/tls/server-key.pem",
			ClientCAFile: "/etc/ags/tls/client-ca.pem",
		},
		Security: SecurityConfig{
			BootstrapIssuerCommonName: "bootstrap-ca",
			NamespaceIssuers: []callerauth.NamespaceIssuerConfig{
				{PathPrefix: "user", IssuerCertificateSHA256: issuerDigest},
			},
		},
		Authorization: AuthorizationConfig{
			AllowedSPIFFEPathPrefixes: []string{"operator/local", "service/control-plane"},
		},
		Dependencies: DependenciesConfig{ArtifactRegistry: DependencyConfig{
			BaseURL:        "https://ars.internal:8443",
			ServerName:     "server.artifact-registry.internal",
			ClientCertFile: "/etc/ags/tls/client.pem",
			ClientKeyFile:  "/etc/ags/tls/client-key.pem",
			RootCAFile:     "/etc/ags/tls/runtime-ca.pem",
			TimeoutSeconds: 8,
		}},
		Signer: SignerConfig{
			Algorithm:     "ed25519",
			KeyID:         "ags-artifact-fact-signer",
			PrivateKeyHex: hex.EncodeToString(key.Seed()),
			PublicKeyHex:  hex.EncodeToString(key.Public().(ed25519.PublicKey)),
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Load = %+v, want %+v", got, want)
	}
}

// The configured timeouts are durations of seconds.
func TestTimeoutAccessorsAreSeconds(t *testing.T) {
	cfg := validTestConfig(t)
	cfg.HTTP.ReadTimeoutSeconds = 5
	cfg.HTTP.WriteTimeoutSeconds = 6
	cfg.HTTP.ShutdownTimeoutSeconds = 7
	if cfg.ReadTimeout() != 5*time.Second ||
		cfg.WriteTimeout() != 6*time.Second ||
		cfg.ShutdownTimeout() != 7*time.Second {
		t.Fatalf("timeouts = %v, %v, %v, want 5s, 6s, 7s",
			cfg.ReadTimeout(), cfg.WriteTimeout(), cfg.ShutdownTimeout())
	}
}

// security.namespace_issuers binds caller namespaces to client CAs; AGS
// refuses at startup any list the shared caller authentication rule refuses,
// and names the entry.
func TestSecurityNamespaceIssuersAreCheckedAtStartup(t *testing.T) {
	digestA := strings.Repeat("ab", 32)
	digestB := strings.Repeat("cd", 32)
	cfg := validTestConfig(t)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the test config is not valid: %v", err)
	}
	cfg.Security.NamespaceIssuers = []callerauth.NamespaceIssuerConfig{{PathPrefix: "user", IssuerCertificateSHA256: digestA}}
	path := filepath.Join(t.TempDir(), "ags.json")
	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"namespace_issuers":[{"path_prefix":"user","issuer_certificate_sha256":"`+digestA+`"}]`) {
		t.Fatalf("security.namespace_issuers is not spelled as documented: %s", encoded)
	}
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load refuses a valid namespace_issuers list: %v", err)
	}
	issuers, err := loaded.Security.ParsedNamespaceIssuers()
	if err != nil || len(issuers) != 1 || issuers[0].PathPrefix() != "user" || issuers[0].CASHA256() != digestA {
		t.Fatalf("ParsedNamespaceIssuers = %v, %v", issuers, err)
	}

	cfg.Security.NamespaceIssuers = nil
	if issuers, err := cfg.Security.ParsedNamespaceIssuers(); err != nil || len(issuers) != 0 {
		t.Fatalf("no namespace_issuers: %v, %v", issuers, err)
	}

	for _, tc := range []struct {
		name    string
		entries []callerauth.NamespaceIssuerConfig
		want    string
	}{
		{"empty path", []callerauth.NamespaceIssuerConfig{{PathPrefix: "", IssuerCertificateSHA256: digestA}}, "security.namespace_issuers[0]: path_prefix"},
		{"leading slash", []callerauth.NamespaceIssuerConfig{{PathPrefix: "user", IssuerCertificateSHA256: digestA}, {PathPrefix: "/operator", IssuerCertificateSHA256: digestB}}, "security.namespace_issuers[1]: path_prefix"},
		{"upper-case digest", []callerauth.NamespaceIssuerConfig{{PathPrefix: "user", IssuerCertificateSHA256: strings.ToUpper(digestA)}}, "security.namespace_issuers[0]: issuer_certificate_sha256"},
		{"short digest", []callerauth.NamespaceIssuerConfig{{PathPrefix: "user", IssuerCertificateSHA256: digestA[:62]}}, "security.namespace_issuers[0]: issuer_certificate_sha256"},
		{"one CA for two namespaces", []callerauth.NamespaceIssuerConfig{{PathPrefix: "user", IssuerCertificateSHA256: digestA}, {PathPrefix: "operator", IssuerCertificateSHA256: digestA}}, "security.namespace_issuers: entries 0 and 1 bind the same CA"},
		{"nested namespaces", []callerauth.NamespaceIssuerConfig{{PathPrefix: "user", IssuerCertificateSHA256: digestA}, {PathPrefix: "user/team", IssuerCertificateSHA256: digestB}}, "security.namespace_issuers: entries 0 and 1 bind overlapping namespaces"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validTestConfig(t)
			cfg.Security.NamespaceIssuers = tc.entries
			err := cfg.Validate()
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("Validate = %v, want an error starting %q", err, tc.want)
			}
		})
	}

	var raw map[string]any
	if err := json.Unmarshal(encoded, &raw); err != nil {
		t.Fatal(err)
	}
	raw["security"].(map[string]any)["namespace_issuers"] = []any{map[string]any{"path_prefix": "user", "issuer_certificate_sha256": digestA, "issuer": "x"}}
	extra, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, extra, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), `unknown field "issuer"`) {
		t.Fatalf("Load accepts an unknown field in a namespace_issuers entry: %v", err)
	}
}

// signer.public_key_hex must be a 32-byte Ed25519 public key; AGS refuses a
// 31-byte or 33-byte key and names the field.
func TestSignerConfigValidateRejectsWrongPublicKeyLength(t *testing.T) {
	const wantErr = "signer.public_key_hex must be a 32-byte Ed25519 public key"

	control := validTestConfig(t)
	if err := control.Validate(); err != nil {
		t.Fatalf("control: valid config rejected: %v", err)
	}

	key := control.Signer.PublicKeyHex
	for _, tt := range []struct {
		name         string
		publicKeyHex string
	}{
		{
			name:         "33-byte key",
			publicKeyHex: key + "00",
		},
		{
			name:         "31-byte key",
			publicKeyHex: key[:(ed25519.PublicKeySize-1)*2],
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validTestConfig(t)
			cfg.Signer.PublicKeyHex = tt.publicKeyHex
			err := cfg.Validate()
			if err == nil || err.Error() != wantErr {
				t.Fatalf("Validate() = %v, want %q", err, wantErr)
			}
		})
	}
}

// authorization.allowed_spiffe_path_prefixes is checked with the shared
// caller-allowlist rule, and each refused entry is named by its field and
// index.
func TestValidateRejectsAnEntryOfTheAuthorizationAllowlist(t *testing.T) {
	for _, tc := range []struct {
		name     string
		prefixes []string
		want     string
	}{
		{
			name:     "too broad prefix",
			prefixes: []string{"service"},
			want:     "authorization.allowed_spiffe_path_prefixes[0]: callerallowlist: a path prefix must have at least 2 path segments",
		},
		{
			name:     "prefix with a leading slash",
			prefixes: []string{"/operator/local"},
			want:     "authorization.allowed_spiffe_path_prefixes[0]: callerallowlist: a path prefix must be the path of a SPIFFE ID",
		},
		{
			name:     "workload prefix",
			prefixes: []string{"workload/codex-agent"},
			want:     `authorization.allowed_spiffe_path_prefixes[0]: callerallowlist: a path prefix must not start with the segment "workload"`,
		},
		{
			name:     "second entry is too broad",
			prefixes: []string{"operator/local", "service"},
			want:     "authorization.allowed_spiffe_path_prefixes[1]: callerallowlist: a path prefix must have at least 2 path segments",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validTestConfig(t)
			cfg.Authorization.AllowedSPIFFEPathPrefixes = tc.prefixes
			err := cfg.Validate()
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want an error starting %q", err, tc.want)
			}
			t.Logf("Validate refused the authorization allowlist: %v", err)
		})
	}
}

// A private key whose seed repeats one byte is refused beside a new public
// key, which the public key check accepts. A new pair is accepted as control.
func TestValidateRefusesAKnownPrivateKeyBesideANewPublicKey(t *testing.T) {
	control := validTestConfig(t)
	if err := control.Validate(); err != nil {
		t.Fatalf("control new key pair refused: %v", err)
	}
	for _, tc := range []struct {
		name     string
		seedByte string
		want     string
	}{
		{
			name:     "repeated 0x11 seed",
			seedByte: "11",
			want:     "signer.private_key_hex is a known key: its private seed is the byte 0x11 repeated",
		},
		{
			name:     "repeated 0x33 seed",
			seedByte: "33",
			want:     "signer.private_key_hex is a known key: its private seed is the byte 0x33 repeated",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validTestConfig(t)
			cfg.Signer.PrivateKeyHex = strings.Repeat(tc.seedByte, ed25519.SeedSize)
			cfg.Signer.PublicKeyHex = control.Signer.PublicKeyHex
			err := cfg.Validate()
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want an error starting %q", err, tc.want)
			}
			t.Logf("Validate refused the known private key: %v", err)
		})
	}
}
