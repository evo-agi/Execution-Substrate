package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"execution-substrate/internal/testutil"
)

const document = `{
  "http": {"bind_address": "127.0.0.1", "port": 9446, "read_timeout_seconds": 10, "write_timeout_seconds": 11, "shutdown_timeout_seconds": 12},
  "tls": {"cert_file": "/etc/mags/server.pem", "key_file": "/etc/mags/server.key", "client_ca_file": "/etc/mags/clients.pem"},
  "security": {"bootstrap_issuer_common_name": "bootstrap-ca"},
  "lanes": [
    {"name": "agents", "bind_address": "10.0.0.1", "port": 8080, "client_subnet": "10.0.0.0/24"},
    {"name": "research", "bind_address": "10.0.1.1", "port": 8080, "client_subnet": "10.0.1.0/24"}
  ],
  "state": {"dir": "/var/lib/mags/state", "max_bytes": 4294967296},
  "vendor_keys": {"dir": "/var/lib/mags/vendor-keys"}
}`

func load(t *testing.T, text string) (Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mags.json")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

func TestLoad(t *testing.T) {
	t.Parallel()

	cfg, err := load(t, document)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ReadTimeout() != 10*time.Second || cfg.WriteTimeout() != 11*time.Second || cfg.ShutdownTimeout() != 12*time.Second {
		t.Errorf("times %v, %v, %v", cfg.ReadTimeout(), cfg.WriteTimeout(), cfg.ShutdownTimeout())
	}
	if clients, err := cfg.Lanes[1].Clients(); err != nil || clients.String() != "10.0.1.0/24" {
		t.Errorf("clients %v, %v", clients, err)
	}
	// Every field of the document has a value, and none is lost.
	again, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var want, got any
	if json.Unmarshal([]byte(document), &want) != nil || json.Unmarshal(again, &got) != nil {
		t.Fatal("not JSON")
	}
	wantText, _ := json.Marshal(want)
	gotText, _ := json.Marshal(got)
	if string(wantText) != string(gotText) {
		t.Errorf("config %s, want %s", gotText, wantText)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing file is loaded")
	}
}

func TestWhatAConfigMustNotBe(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ old, new, want string }{
		{`"http"`, `"HTTP"`, `HTTP`},
		{`"state"`, `"vendor_url": "https://example.com", "state"`, `vendor_url`},
		{`"port": 9446`, `"port": 9446, "port": 9447`, `port`},
		{`"dir": "/var/lib/mags/state"`, `"Dir": "/var/lib/mags/state"`, `Dir`},
		{`vendor-keys"}
}`, `vendor-keys"}
} {}`, `trailing data`},
		{`"127.0.0.1"`, `" "`, "http.bind_address is required"},
		{`"/etc/mags/server.pem"`, `""`, "tls.cert_file is required"},
		{`"/etc/mags/server.key"`, `""`, "tls.key_file is required"},
		{`"/etc/mags/clients.pem"`, `""`, "tls.client_ca_file is required"},
		{`"bootstrap-ca"`, `""`, "security.bootstrap_issuer_common_name is required"},
		{`9446`, `65536`, "http.port must be"},
		{`9446`, `-1`, "http.port must be"},
		{`"read_timeout_seconds": 10`, `"read_timeout_seconds": 0`, "http.read_timeout_seconds must be"},
		{`"write_timeout_seconds": 11`, `"write_timeout_seconds": 0`, "http.write_timeout_seconds must be"},
		{`"shutdown_timeout_seconds": 12`, `"shutdown_timeout_seconds": 0`, "http.shutdown_timeout_seconds must be"},
		{`"research"`, `"Research"`, `lanes[1].name "Research"`},
		{`"research"`, `"agents"`, `both named "agents"`},
		{`"10.0.0.1"`, `"0.0.0.0"`, "lanes[0].bind_address"},
		{`"10.0.0.1"`, `"::"`, "lanes[0].bind_address"},
		{`"10.0.0.1"`, `""`, "lanes[0].bind_address"},
		{`"10.0.0.1"`, `"localhost"`, "lanes[0].bind_address"},
		{`"10.0.0.1", "port": 8080`, `"10.0.0.1", "port": 65536`, "lanes[0].port"},
		{`"10.0.0.1", "port": 8080`, `"10.0.0.1", "port": -1`, "lanes[0].port"},
		{`"10.0.0.0/24"`, `"10.0.0.1/24"`, "lanes[0].client_subnet"},
		{`"10.0.0.0/24"`, `"10.0.0.0"`, "lanes[0].client_subnet"},
		{`"10.0.0.0/24"`, `"0.0.0.0/0"`, "lanes[0].client_subnet"},
		{`"10.0.0.0/24"`, `"10.0.0.0/16"`, "overlap"},
		{`4294967296`, `0`, "state.max_bytes must be"},
		{`"/var/lib/mags/state"`, `""`, "state.dir"},
		{`"/var/lib/mags/state"`, `"state"`, "state.dir"},
		{`"/var/lib/mags/state"`, `"/"`, "state.dir"},
		{`"/var/lib/mags/state"`, `"/var/lib/mags/state/"`, "state.dir"},
		{`"/var/lib/mags/state"`, `"/var/lib/mags/../state"`, "state.dir"},
		{`"/var/lib/mags/vendor-keys"`, `""`, "vendor_keys.dir"},
		{`"/var/lib/mags/vendor-keys"`, `"/var/lib/mags/state"`, "outside each other"},
		{`"/var/lib/mags/vendor-keys"`, `"/var/lib/mags/state/keys"`, "outside each other"},
		{`"/var/lib/mags/vendor-keys"`, `"/var/lib/mags"`, "outside each other"},
	} {
		if !strings.Contains(document, test.old) {
			t.Fatalf("the document has no %s", test.old)
		}
		if _, err := load(t, strings.Replace(document, test.old, test.new, 1)); err == nil {
			t.Errorf("%s: loaded", test.new)
		} else if !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v, want %s", test.new, err, test.want)
		}
	}

	none := document[:strings.Index(document, `"lanes"`)] + `"lanes": [],` + document[strings.Index(document, `"state"`):]
	if _, err := load(t, none); err == nil || !strings.Contains(err.Error(), "at least one lane") {
		t.Errorf("no lanes: %v", err)
	}
	// Names that only begin alike are not inside each other.
	if _, err := load(t, strings.Replace(document, "/var/lib/mags/vendor-keys", "/var/lib/mags/state-keys", 1)); err != nil {
		t.Error(err)
	}
}

func TestTheTrustedPaths(t *testing.T) {
	t.Parallel()

	cfg, err := load(t, document)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, path := range cfg.TrustedPaths() {
		text := path.Name + " " + path.Value
		if path.Folder && path.MadeAtStart {
			text += " folder"
		}
		got = append(got, text)
	}
	want := []string{
		"tls.cert_file /etc/mags/server.pem", "tls.key_file /etc/mags/server.key", "tls.client_ca_file /etc/mags/clients.pem",
		"state.dir /var/lib/mags/state folder", "vendor_keys.dir /var/lib/mags/vendor-keys folder",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("paths %q", got)
	}
}

// The template of the repository is a config that MAGS takes.
func TestTheExampleConfig(t *testing.T) {
	t.Parallel()

	cfg, err := Load(testutil.Path(".examples/config/mags.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Lanes) != 1 || cfg.State.MaxBytes != 4<<30 {
		t.Errorf("config %+v", cfg)
	}
}
