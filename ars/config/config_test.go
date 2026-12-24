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
