package config

import (
	"encoding/json"
	"errors"
	"fmt"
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
  "run_lookup": {"url": "https://127.0.0.1:8445/v1/executions:lookup", "server_name": "platform.internal", "client_cert_file": "/etc/mags/client.pem", "client_key_file": "/etc/mags/client.key", "root_ca_file": "/etc/mags/platform.pem", "timeout_seconds": 5},
  "secret_store": {"type": "vault", "base_url": "https://127.0.0.1:8200", "server_name": "vault.internal", "root_ca_file": "/etc/mags/vault.pem", "client_cert_file": "/etc/mags/login.pem", "client_key_file": "/etc/mags/login.key", "role": "mags", "timeout_seconds": 6},
  "scopes": [
    {"name": "coding", "bind_address": "10.0.0.1", "port": 8080, "client_subnet": "10.0.0.0/24",
     "model_apis": [{"api": "anthropic-messages", "key_name": "agent-runs", "models": ["claude-sonnet-5-5", "claude-haiku-5-5"]}, {"api": "other-api", "key_name": "agent-runs", "models": ["claude-sonnet-5-5"]}],
     "max_run_spend_usd": "5.00", "max_answer_age_seconds": 0},
    {"name": "research", "bind_address": "10.0.1.1", "port": 8080, "client_subnet": "10.0.1.0/24",
     "model_apis": [{"api": "anthropic-messages", "key_name": "study", "models": ["claude-opus-5-6"]}], "max_run_spend_usd": "0.50"}
  ],
  "state": {"dir": "/var/lib/mags/state", "max_bytes": 4294967296}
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
	if cfg.RunLookup.Timeout() != 5*time.Second || cfg.Scopes[0].MaxAnswerAge() != 0 || cfg.Scopes[1].MaxAnswerAge() != 5*time.Minute {
		t.Errorf("times %v, %v, %v", cfg.RunLookup.Timeout(), cfg.Scopes[0].MaxAnswerAge(), cfg.Scopes[1].MaxAnswerAge())
	}
	if clients, err := cfg.Scopes[1].Clients(); err != nil || clients.String() != "10.0.1.0/24" {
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
		{`"state"`, `"vendor_keys": {"dir": "/var/lib/mags/keys"}, "state"`, `vendor_keys`},
		{`"key_name": "study"`, `"key_name": "study", "key_file": "/etc/mags/key"`, `key_file`},
		{`"port": 9446`, `"port": 9446, "port": 9447`, `port`},
		{`"dir": "/var/lib/mags/state"`, `"Dir": "/var/lib/mags/state"`, `Dir`},
		{`4294967296}
}`, `4294967296}
} {}`, `after top-level value`},
		{`"port": 9446`, `"port": "9446"`, `http.port`},
		{`"127.0.0.1"`, `" "`, `http.bind_address " " must be`},
		{`"127.0.0.1"`, `"localhost"`, `http.bind_address "localhost" must be`},
		{`"127.0.0.1"`, `"0.0.0.0"`, `http.bind_address "0.0.0.0" must be`},
		{`"127.0.0.1"`, `"::"`, `http.bind_address "::" must be`},
		{`"127.0.0.1"`, `"::ffff:0.0.0.0"`, `http.bind_address "::ffff:0.0.0.0" must be`},
		{`"10.0.0.1"`, `"0.0.0.0"`, `scopes[0].bind_address "0.0.0.0" must be`},
		{`"127.0.0.1"`, `"10.0.1.1"`, "http.bind_address and scopes[1].bind_address are the same"},
		{`"127.0.0.1"`, `"::ffff:10.0.1.1"`, "http.bind_address and scopes[1].bind_address are the same"},
		{`"/etc/mags/server.pem"`, `""`, "tls.cert_file is required"},
		{`"/etc/mags/server.key"`, `""`, "tls.key_file is required"},
		{`"/etc/mags/clients.pem"`, `""`, "tls.client_ca_file is required"},
		{`9446`, `65536`, "http.port must be"},
		{`9446`, `-1`, "http.port must be"},
		{`"port": 9446, `, ``, "http.port must be"},
		{`"read_timeout_seconds": 10`, `"read_timeout_seconds": 0`, "http.read_timeout_seconds must be"},
		{`"write_timeout_seconds": 11`, `"write_timeout_seconds": 0`, "http.write_timeout_seconds must be"},
		{`"shutdown_timeout_seconds": 12`, `"shutdown_timeout_seconds": 0`, "http.shutdown_timeout_seconds must be"},
		// So many seconds are 0 as a time.Duration.
		{`"read_timeout_seconds": 10`, `"read_timeout_seconds": 36028797018963968`, "http.read_timeout_seconds is 36028797018963968, above the limit of 3600"},
		{`"write_timeout_seconds": 11`, `"write_timeout_seconds": 3601`, "http.write_timeout_seconds is 3601, above the limit of 3600"},
		{`"shutdown_timeout_seconds": 12`, `"shutdown_timeout_seconds": 3601`, "http.shutdown_timeout_seconds is 3601, above the limit of 3600"},
		{`"https://127.0.0.1:8445/v1/executions:lookup"`, `"http://127.0.0.1:8445/v1/executions:lookup"`, "run_lookup.url must be an https address"},
		{`"server_name": "platform.internal", `, ``, "run_lookup.server_name is required"},
		{`"/etc/mags/client.pem"`, `"client.pem"`, "run_lookup.client_cert_file must be an absolute path"},
		{`"/etc/mags/client.key"`, `""`, "run_lookup.client_key_file must be an absolute path"},
		{`"/etc/mags/platform.pem"`, `""`, "run_lookup.root_ca_file must be an absolute path"},
		{`"timeout_seconds": 5`, `"timeout_seconds": 0`, "run_lookup.timeout_seconds must be"},
		{`"timeout_seconds": 5`, `"timeout_seconds": 61`, "run_lookup.timeout_seconds must be"},
		{`"vault"`, `"file"`, "secret_store.type must be"},
		{`"role": "mags", `, ``, "secret_store.role"},
		{`"research"`, `"Research"`, `scopes[1].name "Research"`},
		{`"research"`, `"coding"`, `both named "coding"`},
		{`"10.0.0.1"`, `"0.0.0.0"`, "scopes[0].bind_address"},
		{`"10.0.0.1"`, `"::"`, "scopes[0].bind_address"},
		{`"10.0.0.1"`, `"::ffff:0.0.0.0"`, "scopes[0].bind_address"},
		{`"10.0.0.1"`, `""`, "scopes[0].bind_address"},
		{`"10.0.0.1"`, `"localhost"`, "scopes[0].bind_address"},
		{`"10.0.0.1"`, `"10.0.1.1"`, "scopes[0].bind_address and scopes[1].bind_address are the same"},
		{`"10.0.0.1"`, `"::ffff:10.0.1.1"`, "scopes[0].bind_address and scopes[1].bind_address are the same"},
		{`"10.0.0.1", "port": 8080`, `"10.0.0.1", "port": 65536`, "scopes[0].port must be"},
		{`"10.0.0.1", "port": 8080`, `"10.0.0.1"`, "scopes[0].port"},
		{`"10.0.0.0/24"`, `"10.0.0.1/24"`, `scopes[0].client_subnet "10.0.0.1/24" must be`},
		{`"10.0.0.0/24"`, `"10.0.0.0"`, `scopes[0].client_subnet "10.0.0.0" must be`},
		{`"10.0.0.0/24"`, `"0.0.0.0/0"`, `scopes[0].client_subnet "0.0.0.0/0" must be`},
		{`"10.0.0.0/24"`, `"::ffff:10.0.0.0/120"`, `scopes[0].client_subnet "::ffff:10.0.0.0/120" must be`},
		{`"10.0.0.0/24"`, `"10.0.0.0/16"`, "overlap"},
		{`[{"api": "anthropic-messages", "key_name": "study", "models": ["claude-opus-5-6"]}]`, `[]`, "scopes[1].model_apis must name"},
		{`"other-api"`, `""`, "scopes[0].model_apis[1].api is required"},
		{`"other-api"`, `"anthropic-messages"`, `scopes[0].model_apis[1] names "anthropic-messages" a second time`},
		{`"study"`, `"../study"`, `scopes[1].model_apis[0].key_name "../study"`},
		{`"key_name": "study", `, ``, `scopes[1].model_apis[0].key_name ""`},
		{`["claude-opus-5-6"]`, `[]`, "scopes[1].model_apis[0].models must name"},
		{`["claude-opus-5-6"]`, `[""]`, `scopes[1].model_apis[0].models[0] ""`},
		{`"claude-haiku-5-5"`, `"claude-sonnet-5-5"`, `scopes[0].model_apis[0].models[1] "claude-sonnet-5-5"`},
		{`"0.50"`, `"0.5"`, `scopes[1]: max_run_spend_usd "0.5"`},
		{`"0.50"`, `"0.00"`, `scopes[1]: max_run_spend_usd "0.00"`},
		{`, "max_run_spend_usd": "0.50"`, ``, `scopes[1]: max_run_spend_usd ""`},
		{`"max_answer_age_seconds": 0`, `"max_answer_age_seconds": -1`, "scopes[0].max_answer_age_seconds must be"},
		{`"max_answer_age_seconds": 0`, `"max_answer_age_seconds": 604801`, "scopes[0].max_answer_age_seconds must be"},
		{`4294967296`, `0`, "state.max_bytes must be"},
		{`"/var/lib/mags/state"`, `""`, `state.dir "" must be`},
		{`"/var/lib/mags/state"`, `"state"`, `state.dir "state" must be`},
		{`"/var/lib/mags/state"`, `"/"`, `state.dir "/" must be`},
		{`"/var/lib/mags/state"`, `"/var/lib/mags/state/"`, `state.dir "/var/lib/mags/state/" must be`},
		{`"/var/lib/mags/state"`, `"/var/lib/mags/../state"`, `state.dir "/var/lib/mags/../state" must be`},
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

	none := document[:strings.Index(document, `"scopes"`)] + `"scopes": [],` + document[strings.Index(document, `"state"`):]
	if _, err := load(t, none); err == nil || !strings.Contains(err.Error(), "at least one scope") {
		t.Errorf("no scopes: %v", err)
	}
	for _, limit := range [][2]string{
		{`9446`, `65535`}, {`9446`, `1`}, {`"10.0.0.1", "port": 8080`, `"10.0.0.1", "port": 65535`}, {`4294967296`, `1`},
		{`"timeout_seconds": 5`, `"timeout_seconds": 1`}, {`"timeout_seconds": 5`, `"timeout_seconds": 60`},
		{`"max_answer_age_seconds": 0`, `"max_answer_age_seconds": 604800`},
	} {
		if _, err := load(t, strings.Replace(document, limit[0], limit[1], 1)); err != nil {
			t.Error(err)
		}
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
		if path.Folder {
			text += " folder"
		}
		if path.MadeAtStart {
			text += " made at start"
		}
		got = append(got, text)
	}
	want := []string{
		"tls.cert_file /etc/mags/server.pem", "tls.key_file /etc/mags/server.key", "tls.client_ca_file /etc/mags/clients.pem",
		"run_lookup.client_cert_file /etc/mags/client.pem", "run_lookup.client_key_file /etc/mags/client.key", "run_lookup.root_ca_file /etc/mags/platform.pem",
		"secret_store.root_ca_file /etc/mags/vault.pem", "secret_store.client_cert_file /etc/mags/login.pem", "secret_store.client_key_file /etc/mags/login.key",
		"state.dir /var/lib/mags/state folder",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("paths %q", got)
	}
}

// The template of the repository is a config that MAGS takes, and has every
// setting that the code has.
func TestTheExampleConfig(t *testing.T) {
	t.Parallel()

	cfg, err := Load(testutil.Path(".examples/config/mags.json"))
	if err != nil {
		t.Fatal(err)
	}
	var unset func(name string, value reflect.Value)
	unset = func(name string, value reflect.Value) {
		if value.IsZero() || value.Kind() == reflect.Slice && value.Len() == 0 {
			t.Errorf("the template does not set %s", name)
		}
		switch value.Kind() {
		case reflect.Struct:
			for _, field := range reflect.VisibleFields(value.Type()) {
				unset(name+"."+field.Name, value.FieldByIndex(field.Index))
			}
		case reflect.Slice:
			for i := range value.Len() {
				unset(fmt.Sprintf("%s[%d]", name, i), value.Index(i))
			}
		}
	}
	unset("Config", reflect.ValueOf(cfg))
}

// The groups that the contract page explains are those of the template.
func TestTheConfigOnTheContractPage(t *testing.T) {
	t.Parallel()

	const page = ".docs/system_overview/model_access_governance.md"
	var onPage, template map[string]any
	fence := testutil.Section(t, testutil.Read(t, page), "```json\n", "\n```\n")
	if err := json.Unmarshal([]byte(strings.TrimPrefix(fence, "```json\n")), &onPage); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(testutil.Read(t, ".examples/config/mags.json")), &template); err != nil {
		t.Fatal(err)
	}
	if len(onPage) != 2 || !reflect.DeepEqual(onPage["run_lookup"], template["run_lookup"]) || !reflect.DeepEqual(onPage["scopes"], template["scopes"]) {
		t.Errorf("%s has %v, and the template %v", page, onPage, template)
	}
}

// The settings page names every group, and none that the code does not have.
func TestTheSettingsOnThePage(t *testing.T) {
	t.Parallel()

	const page = ".docs/system_overview/configuration.md"
	section := testutil.Section(t, testutil.Read(t, page), "\n## MAGS\n", "\n## Nomad")
	var groups, want []string
	for _, match := range regexp.MustCompile("(?m)^- `([a-z_]+)`").FindAllStringSubmatch(testutil.Section(t, section, "### Required config groups", "### Required fields"), -1) {
		groups = append(groups, match[1])
	}
	for _, field := range reflect.VisibleFields(reflect.TypeFor[Config]()) {
		want = append(want, field.Tag.Get("json"))
	}
	if !slices.Equal(groups, want) {
		t.Errorf("the page has the groups %q, and the code %q", groups, want)
	}
	testutil.ContainsAll(t, page, testutil.Compact(section),
		"- every field of each scope but `max_answer_age_seconds`, which is 300 when it is left out",
	)
	if defaultMaxAnswerAgeSeconds != 300 {
		t.Errorf("the code takes %d seconds", defaultMaxAnswerAgeSeconds)
	}
}
