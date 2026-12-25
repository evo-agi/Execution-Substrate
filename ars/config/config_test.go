package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func validTestConfig() Config {
	return Config{
		HTTP:          HTTPConfig{BindAddress: "127.0.0.1", Port: 8442, ReadTimeoutSeconds: 5, WriteTimeoutSeconds: 6, ShutdownTimeoutSeconds: 7},
		TLS:           TLSConfig{CertFile: "/etc/ars/tls/server.pem", KeyFile: "/etc/ars/tls/server-key.pem", ClientCAFile: "/etc/ars/tls/client-ca.pem"},
		Security:      SecurityConfig{BootstrapIssuerCommonName: "bootstrap-ca"},
		Authorization: AuthorizationConfig{AllowedSPIFFEPathPrefixes: []string{"operator/local", "service/execution"}},
		Storage:       StorageConfig{RootDir: "/var/lib/ars/blobs", IndexFile: "/var/lib/ars/index.json", RuntimeDir: "/run/ars"},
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
		{"storage root dir", func(c *Config, v string) { c.Storage.RootDir = v }, "storage.root_dir"},
		{"storage index file", func(c *Config, v string) { c.Storage.IndexFile = v }, "storage.index_file"},
		{"storage runtime dir", func(c *Config, v string) { c.Storage.RuntimeDir = v }, "storage.runtime_dir"},
	} {
		for _, value := range []string{"", " \t"} {
			cfg := validTestConfig()
			tc.set(&cfg, value)
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.field) {
				t.Errorf("%s %q: Validate() = %v, want a refusal naming %s", tc.name, value, err, tc.field)
			}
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
		err := cfg.Validate()
		if tc.field == "" {
			if err != nil {
				t.Errorf("%s: Validate() = %v, want nil", tc.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.field) {
			t.Errorf("%s: Validate() = %v, want a refusal naming %s", tc.name, err, tc.field)
		}
	}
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
		"http":          map[string]any{"bind_address": "127.0.0.1", "port": 8442, "read_timeout_seconds": 11, "write_timeout_seconds": 22, "shutdown_timeout_seconds": 33},
		"tls":           map[string]any{"cert_file": "/etc/ars/tls/server.pem", "key_file": "/etc/ars/tls/server-key.pem", "client_ca_file": "/etc/ars/tls/client-ca.pem"},
		"security":      map[string]any{"bootstrap_issuer_common_name": "bootstrap-ca"},
		"authorization": map[string]any{"allowed_spiffe_path_prefixes": []string{"operator/local", "service/execution"}},
		"storage":       map[string]any{"root_dir": "/var/lib/ars/blobs", "index_file": "/var/lib/ars/index.json", "runtime_dir": "/run/ars"},
	}
}

func writeJSONConfig(t *testing.T, doc map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ars.json")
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

func TestLoadRejectsUnknownAndWronglyTypedFields(t *testing.T) {
	unknown := validJSONConfig()
	unknown["extra"] = true
	if _, err := Load(writeJSONConfig(t, unknown)); err == nil || !strings.Contains(err.Error(), `unknown field "extra"`) {
		t.Errorf("Load with an unknown field = %v, want an unknown-field decode error", err)
	}
	wrongType := validJSONConfig()
	wrongType["http"].(map[string]any)["port"] = "8442"
	if _, err := Load(writeJSONConfig(t, wrongType)); err == nil || !strings.Contains(err.Error(), "decode config") || !strings.Contains(err.Error(), "cannot unmarshal") {
		t.Errorf("Load with a string port = %v, want a decode error", err)
	}
}

// Load reports the error of os.Open when the config path does not exist.
func TestLoadReportsAFailedOpen(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
	}{
		{"missing file", filepath.Join(t.TempDir(), "missing.json")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(tc.path)
			if err == nil || !strings.HasPrefix(err.Error(), "open config:") {
				t.Fatalf("Load(%q) = %v, want an error starting with open config:", tc.path, err)
			}
			t.Logf("Load refused a missing config: %v", err)
		})
	}
}

// Load refuses a second document and a single closing brace after the first
// document, while white space after it loads the config.
func TestLoadChecksForDataAfterTheDocument(t *testing.T) {
	complete, err := json.Marshal(validJSONConfig())
	if err != nil {
		t.Fatal(err)
	}
	want := validTestConfig()
	want.HTTP.ReadTimeoutSeconds, want.HTTP.WriteTimeoutSeconds, want.HTTP.ShutdownTimeoutSeconds = 11, 22, 33
	for _, tc := range []struct {
		name    string
		payload []byte
		wantErr string
	}{
		{
			name:    "second document",
			payload: append(append([]byte{}, complete...), []byte("{}")...),
			wantErr: "decode config: trailing data after first JSON document",
		},
		{
			name:    "single closing brace",
			payload: append(append([]byte{}, complete...), '}'),
			wantErr: "decode config: trailing data after first JSON document",
		},
		{
			name:    "white space only",
			payload: append(append([]byte{}, complete...), []byte(" \t\n\r")...),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ars.json")
			if err := os.WriteFile(path, tc.payload, 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := Load(path)
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("Load() = %v, want %q", err, tc.wantErr)
				}
				t.Logf("Load refused data after the document: %v", err)
				return
			}
			if err != nil {
				t.Fatalf("Load() with trailing white space = %v, want nil", err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("Load() with trailing white space = %+v, want %+v", got, want)
			}
		})
	}
}

// Load returns the refusal of Validate for a config that decodes and has one
// invalid setting.
func TestLoadReturnsTheValidationRefusal(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(map[string]any)
		want string
	}{
		{
			name: "empty storage root dir",
			edit: func(doc map[string]any) {
				doc["storage"].(map[string]any)["root_dir"] = ""
			},
			want: "storage.root_dir is required",
		},
		{
			name: "empty storage runtime dir",
			edit: func(doc map[string]any) {
				doc["storage"].(map[string]any)["runtime_dir"] = " \t"
			},
			want: "storage.runtime_dir is required",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := validJSONConfig()
			tc.edit(doc)
			_, err := Load(writeJSONConfig(t, doc))
			if err == nil || err.Error() != tc.want {
				t.Fatalf("Load() = %v, want %q", err, tc.want)
			}
			t.Logf("Load returned the validation refusal: %v", err)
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
			cfg := validTestConfig()
			cfg.Authorization.AllowedSPIFFEPathPrefixes = tc.prefixes
			err := cfg.Validate()
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want an error starting %q", err, tc.want)
			}
			t.Logf("Validate refused the authorization allowlist: %v", err)
		})
	}
}

// The refusal of an out-of-range http.port carries the whole bound message.
func TestValidatePortRefusalMessageIsExact(t *testing.T) {
	cfg := validTestConfig()
	cfg.HTTP.Port = 65536
	err := cfg.Validate()
	const want = "http.port must be between 0 and 65535"
	if err == nil || err.Error() != want {
		t.Fatalf("Validate() = %v, want %q", err, want)
	}
	t.Logf("Validate refused port 65536: %v", err)
}

// ARS's own start, CheckTrustedPaths, still needs storage.runtime_dir. The
// config check of the config a service upgrade would write accepts a missing
// one when the folder above it passes the rule, because the upgrade's
// drop-in makes it with systemd; a missing folder whose parent is writable by
// its group is still refused.
func TestCheckTrustedPathsWithRuntimeDirMadeAtStart(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"tls", "blobs", "run"} {
		if err := os.Mkdir(filepath.Join(base, dir), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(base, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"tls/server.pem", "tls/server-key.pem", "tls/client-ca.pem", "blobs/index.json"} {
		path := filepath.Join(base, name)
		if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := validTestConfig()
	cfg.TLS = TLSConfig{
		CertFile:     filepath.Join(base, "tls/server.pem"),
		KeyFile:      filepath.Join(base, "tls/server-key.pem"),
		ClientCAFile: filepath.Join(base, "tls/client-ca.pem"),
	}
	cfg.Storage = StorageConfig{
		RootDir:    filepath.Join(base, "blobs"),
		IndexFile:  filepath.Join(base, "blobs/index.json"),
		RuntimeDir: filepath.Join(base, "run/ars"),
	}
	if err := cfg.CheckTrustedPaths(); err == nil || !strings.Contains(err.Error(), "storage.runtime_dir") {
		t.Fatalf("CheckTrustedPaths with a missing runtime directory = %v, want a refusal naming it", err)
	}
	if err := cfg.CheckTrustedPathsWithRuntimeDirMadeAtStart(); err != nil {
		t.Fatalf("CheckTrustedPathsWithRuntimeDirMadeAtStart with a missing runtime directory = %v, want nil", err)
	}
	run := filepath.Join(base, "run")
	if err := os.Chmod(run, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := cfg.CheckTrustedPathsWithRuntimeDirMadeAtStart(); err == nil || !strings.Contains(err.Error(), run) ||
		!strings.Contains(err.Error(), "has mode 0775") {
		t.Fatalf("CheckTrustedPathsWithRuntimeDirMadeAtStart below a group-writable folder = %v, want a refusal naming %s", err, run)
	}
	if err := os.Chmod(run, 0o755); err != nil {
		t.Fatal(err)
	}
	runtimeDir := cfg.Storage.RuntimeDir
	if err := os.Mkdir(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(runtimeDir, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := cfg.CheckTrustedPathsWithRuntimeDirMadeAtStart(); err == nil || !strings.Contains(err.Error(), runtimeDir) ||
		!strings.Contains(err.Error(), "has mode 0775") {
		t.Fatalf("CheckTrustedPathsWithRuntimeDirMadeAtStart with a group-writable runtime directory = %v, want a refusal naming %s", err, runtimeDir)
	}
	if err := os.Chmod(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cfg.CheckTrustedPaths(); err != nil {
		t.Fatalf("CheckTrustedPaths with the runtime directory present = %v, want nil", err)
	}
	if err := cfg.CheckTrustedPathsWithRuntimeDirMadeAtStart(); err != nil {
		t.Fatalf("CheckTrustedPathsWithRuntimeDirMadeAtStart with the runtime directory present = %v, want nil", err)
	}
}
