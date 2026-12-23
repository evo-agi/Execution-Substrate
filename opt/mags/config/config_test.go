package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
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
	if _, err := Load(filepath.Join(t.TempDir(), "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing file: %v", err)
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
} {}`, `after top-level value`},
		{`"port": 9446`, `"port": "9446"`, `http.port`},
		{`"127.0.0.1"`, `" "`, `http.bind_address " " must be`},
		{`"127.0.0.1"`, `"localhost"`, `http.bind_address "localhost" must be`},
		{`"127.0.0.1"`, `"0.0.0.0"`, `http.bind_address "0.0.0.0" must be`},
		{`"127.0.0.1"`, `"::"`, `http.bind_address "::" must be`},
		{`"127.0.0.1"`, `"::ffff:0.0.0.0"`, `http.bind_address "::ffff:0.0.0.0" must be`},
		{`"127.0.0.1"`, `"10.0.1.1"`, "http.bind_address and lanes[1].bind_address are the same"},
		{`"127.0.0.1"`, `"::ffff:10.0.1.1"`, "http.bind_address and lanes[1].bind_address are the same"},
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
		{`"10.0.0.1"`, `"::ffff:0.0.0.0"`, "lanes[0].bind_address"},
		{`"10.0.0.1"`, `""`, "lanes[0].bind_address"},
		{`"10.0.0.1"`, `"localhost"`, "lanes[0].bind_address"},
		{`"10.0.0.1", "port": 8080`, `"10.0.0.1", "port": 65536`, "lanes[0].port"},
		{`"10.0.0.1", "port": 8080`, `"10.0.0.1", "port": -1`, "lanes[0].port"},
		{`"10.0.0.0/24"`, `"10.0.0.1/24"`, `lanes[0].client_subnet "10.0.0.1/24" must be`},
		{`"10.0.0.0/24"`, `"10.0.0.0"`, `lanes[0].client_subnet "10.0.0.0" must be`},
		{`"10.0.0.0/24"`, `"0.0.0.0/0"`, `lanes[0].client_subnet "0.0.0.0/0" must be`},
		{`"10.0.0.0/24"`, `"::ffff:10.0.0.0/120"`, `lanes[0].client_subnet "::ffff:10.0.0.0/120" must be`},
		{`"10.0.0.0/24"`, `"10.0.0.0/16"`, "overlap"},
		{`4294967296`, `0`, "state.max_bytes must be"},
		{`"/var/lib/mags/state"`, `""`, `state.dir "" must be`},
		{`"/var/lib/mags/state"`, `"state"`, `state.dir "state" must be`},
		{`"/var/lib/mags/state"`, `"/"`, `state.dir "/" must be`},
		{`"/var/lib/mags/state"`, `"/var/lib/mags/state/"`, `state.dir "/var/lib/mags/state/" must be`},
		{`"/var/lib/mags/state"`, `"/var/lib/mags/../state"`, `state.dir "/var/lib/mags/../state" must be`},
		{`"/var/lib/mags/vendor-keys"`, `""`, `vendor_keys.dir "" must be`},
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
	for _, limit := range [][2]string{{`9446`, `65535`}, {`"10.0.0.1", "port": 8080`, `"10.0.0.1", "port": 65535`}, {`4294967296`, `1`}} {
		if _, err := load(t, strings.Replace(document, limit[0], limit[1], 1)); err != nil {
			t.Error(err)
		}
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
	if len(cfg.Lanes) != 1 || cfg.Lanes[0].Port != 8080 || cfg.HTTP.Port != 8447 || cfg.State.MaxBytes != 4<<30 {
		t.Errorf("config %+v", cfg)
	}
}

// The settings page names every setting, and none that the code does not have.
func TestTheSettingsOnThePage(t *testing.T) {
	t.Parallel()

	const page = ".docs/system_overview/configuration.md"
	section := testutil.Section(t, testutil.Read(t, page), "\n## MAGS\n", "\n## Nomad")
	names := func(value any) []string {
		var names []string
		for _, field := range reflect.VisibleFields(reflect.TypeOf(value)) {
			names = append(names, field.Tag.Get("json"))
		}
		return names
	}
	bullet := regexp.MustCompile("(?m)^- `([a-z_]+)`")
	var groups []string
	for _, match := range bullet.FindAllStringSubmatch(testutil.Section(t, section, "### Required config groups", "### Required fields"), -1) {
		groups = append(groups, match[1])
	}
	if want := names(Config{}); !slices.Equal(groups, want) {
		t.Errorf("the page has the groups %q, and the code %q", groups, want)
	}
	var fields []string
	list := testutil.Section(t, section, "### Required fields", "Every field is required but")
	for line := range strings.Lines(list) {
		item, isItem := strings.CutPrefix(strings.TrimSpace(line), "- `")
		if !isItem {
			continue
		}
		for name := range strings.SplitSeq(strings.SplitN(item, ",", 2)[0], " and `") {
			fields = append(fields, strings.TrimSuffix(strings.TrimSpace(name), "`"))
		}
	}
	want := []string{"security.bootstrap_issuer_common_name"}
	want = append(want, names(LaneConfig{})...)
	for _, name := range names(StateConfig{}) {
		want = append(want, "state."+name)
	}
	want = append(want, "vendor_keys."+names(VendorKeysConfig{})[0])
	if !slices.Equal(fields, want) {
		t.Errorf("the page has the fields %q, and the code %q", fields, want)
	}
}
