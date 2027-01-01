package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func validTestAddon() AddonConfig {
	return AddonConfig{
		Name:           "example",
		HealthURL:      "https://127.0.0.1:8447/health",
		SPIFFEID:       "spiffe://execution.internal/service/example",
		ClientCertFile: "/abs/path/tls/es-client-cert.pem",
		ClientKeyFile:  "/abs/path/tls/es-client-key.pem",
		RootCAFile:     "/abs/path/tls/runtime-ca.pem",
		TimeoutSeconds: 5,
	}
}

func TestAddonsValidateAcceptsOmittedEmptyAndGoodLists(t *testing.T) {
	if err := validTestConfig().Validate(); err != nil {
		t.Fatalf("config without addons: %v", err)
	}
	empty := validTestConfig()
	empty.Addons = []AddonConfig{}
	if err := empty.Validate(); err != nil {
		t.Fatalf("config with empty addons: %v", err)
	}
	raw, err := json.Marshal(empty)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Load(writeTempConfig(t, string(raw))); err != nil {
		t.Fatalf("Load with empty addons: %v", err)
	}
	loadedNull, err := Load(writeTempConfig(t, configJSONWithAddons(t, "null")))
	if err != nil || len(loadedNull.Addons) != 0 {
		t.Fatalf("Load with addons null: addons=%v err=%v", loadedNull.Addons, err)
	}

	first := validTestAddon()
	second := validTestAddon()
	second.Name = "example-two"
	second.SPIFFEID = "spiffe://execution.internal/service/example-two"
	both := validTestConfig()
	both.Addons = []AddonConfig{first, second}
	if err := both.Validate(); err != nil {
		t.Fatalf("config with two good addons: %v", err)
	}
	raw, err = json.Marshal(both)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(writeTempConfig(t, string(raw)))
	if err != nil {
		t.Fatalf("Load with two good addons: %v", err)
	}
	if len(loaded.Addons) != 2 || loaded.Addons[1].Name != "example-two" {
		t.Fatalf("loaded addons = %+v", loaded.Addons)
	}

	longName := validTestAddon()
	longName.Name = strings.Repeat("a", 63)
	long := validTestConfig()
	long.Addons = []AddonConfig{longName}
	if err := long.Validate(); err != nil {
		t.Fatalf("63-character addon name refused: %v", err)
	}

	for _, config := range []Config{
		func() Config { c := validSubmitTestConfig(); c.Addons = nil; return c }(),
		func() Config { c := validSubmitTestConfig(); c.Addons = []AddonConfig{}; return c }(),
		func() Config { c := validSubmitTestConfig(); c.Addons = []AddonConfig{first, second}; return c }(),
	} {
		if err := config.Validate(); err != nil {
			t.Fatalf("submit-configured config with addons: %v", err)
		}
	}
}

func TestAddonsValidateRefusesEachRuleAtItsField(t *testing.T) {
	allowPrefix := func(cfg *Config) {
		cfg.Authorization.AllowedSPIFFEPathPrefixes = []string{"service/example"}
	}
	tests := []struct {
		name string
		want string
		edit func(*Config)
	}{
		{"missing name", "addons[0].name is required", func(c *Config) { c.Addons[0].Name = "" }},
		{"64-character name", "addons[0].name must be 1 to 63 lower-case letters, digits and hyphens, with no hyphen at either end",
			func(c *Config) { c.Addons[0].Name = strings.Repeat("a", 64) }},
		{"upper-case name", "addons[0].name must be 1 to 63 lower-case letters, digits and hyphens, with no hyphen at either end",
			func(c *Config) { c.Addons[0].Name = "Example" }},
		{"leading hyphen name", "addons[0].name must be 1 to 63 lower-case letters, digits and hyphens, with no hyphen at either end",
			func(c *Config) { c.Addons[0].Name = "-example" }},
		{"trailing hyphen name", "addons[0].name must be 1 to 63 lower-case letters, digits and hyphens, with no hyphen at either end",
			func(c *Config) { c.Addons[0].Name = "example-" }},
		{"underscore name", "addons[0].name must be 1 to 63 lower-case letters, digits and hyphens, with no hyphen at either end",
			func(c *Config) { c.Addons[0].Name = "exam_ple" }},
		{"missing health url", "addons[0].health_url is required", func(c *Config) { c.Addons[0].HealthURL = "" }},
		{"plain http health url", "addons[0].health_url must be an absolute https URL with a host and a path other than /",
			func(c *Config) { c.Addons[0].HealthURL = "http://127.0.0.1:8447/health" }},
		{"health url without host", "addons[0].health_url must be an absolute https URL with a host and a path other than /",
			func(c *Config) { c.Addons[0].HealthURL = "https:///health" }},
		{"health url without path", "addons[0].health_url must be an absolute https URL with a host and a path other than /",
			func(c *Config) { c.Addons[0].HealthURL = "https://127.0.0.1:8447" }},
		{"health url root path", "addons[0].health_url must be an absolute https URL with a host and a path other than /",
			func(c *Config) { c.Addons[0].HealthURL = "https://127.0.0.1:8447/" }},
		{"health url with user", "addons[0].health_url must be an absolute https URL with a host and a path other than /",
			func(c *Config) { c.Addons[0].HealthURL = "https://user@127.0.0.1:8447/health" }},
		{"health url with query", "addons[0].health_url must be an absolute https URL with a host and a path other than /",
			func(c *Config) { c.Addons[0].HealthURL = "https://127.0.0.1:8447/health?x=1" }},
		{"health url with empty query", "addons[0].health_url must be an absolute https URL with a host and a path other than /",
			func(c *Config) { c.Addons[0].HealthURL = "https://127.0.0.1:8447/health?" }},
		{"health url with fragment", "addons[0].health_url must be an absolute https URL with a host and a path other than /",
			func(c *Config) { c.Addons[0].HealthURL = "https://127.0.0.1:8447/health#section" }},
		{"malformed health url", "addons[0].health_url must be an absolute https URL with a host and a path other than /",
			func(c *Config) { c.Addons[0].HealthURL = "https://127.0.0.1:8447/%zz" }},
		{"whitespace health url", "addons[0].health_url must be an absolute https URL with a host and a path other than /",
			func(c *Config) { c.Addons[0].HealthURL = "https://127.0.0.1:8447/health " }},
		{"missing spiffe id", "addons[0].spiffe_id is required", func(c *Config) { c.Addons[0].SPIFFEID = "" }},
		{"malformed spiffe id", "addons[0].spiffe_id must be a SPIFFE ID with a path in trust domain execution.internal",
			func(c *Config) { c.Addons[0].SPIFFEID = "example" }},
		{"other trust domain spiffe id", "addons[0].spiffe_id must be in trust domain execution.internal",
			func(c *Config) { c.Addons[0].SPIFFEID = "spiffe://other.example/service/example" }},
		{"workload spiffe id", "addons[0].spiffe_id must not be a workload identity",
			func(c *Config) { c.Addons[0].SPIFFEID = "spiffe://execution.internal/workload/example" }},
		{"spiffe id equal to allowed prefix", "addons[0].spiffe_id must not match authorization.allowed_spiffe_path_prefixes",
			func(c *Config) {
				allowPrefix(c)
				c.Addons[0].SPIFFEID = "spiffe://execution.internal/service/example"
			}},
		{"spiffe id below allowed prefix", "addons[0].spiffe_id must not match authorization.allowed_spiffe_path_prefixes",
			func(c *Config) {
				allowPrefix(c)
				c.Addons[0].SPIFFEID = "spiffe://execution.internal/service/example/child"
			}},
		{"missing client cert file", "addons[0].client_cert_file is required",
			func(c *Config) { c.Addons[0].ClientCertFile = "" }},
		{"whitespace client cert file", "addons[0].client_cert_file is required",
			func(c *Config) { c.Addons[0].ClientCertFile = " \t" }},
		{"missing client key file", "addons[0].client_key_file is required",
			func(c *Config) { c.Addons[0].ClientKeyFile = "" }},
		{"missing root CA file", "addons[0].root_ca_file is required",
			func(c *Config) { c.Addons[0].RootCAFile = "" }},
		{"zero timeout", "addons[0].timeout_seconds must be greater than 0",
			func(c *Config) { c.Addons[0].TimeoutSeconds = 0 }},
		{"negative timeout", "addons[0].timeout_seconds must be greater than 0",
			func(c *Config) { c.Addons[0].TimeoutSeconds = -1 }},
		{"timeout above one hour", "addons[0].timeout_seconds is 3601, above the limit of 3600: lower it",
			func(c *Config) { c.Addons[0].TimeoutSeconds = 3601 }},
		{"duplicate name", "addons[1].name must be unique: it duplicates addons[0].name",
			func(c *Config) {
				second := validTestAddon()
				second.SPIFFEID = "spiffe://execution.internal/service/example-two"
				c.Addons = append(c.Addons, second)
			}},
		{"duplicate spiffe id", "addons[1].spiffe_id must be unique: it duplicates addons[0].spiffe_id",
			func(c *Config) {
				second := validTestAddon()
				second.Name = "example-two"
				c.Addons = append(c.Addons, second)
			}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := validTestConfig()
			cfg.Addons = []AddonConfig{validTestAddon()}
			test.edit(&cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("Validate accepted %s", test.name)
			}
			t.Logf("%s: %v", test.name, err)
			if !strings.HasPrefix(err.Error(), test.want) {
				t.Fatalf("Validate() = %v, want an error starting %q", err, test.want)
			}
		})
	}
}

func TestAddonsValidateAcceptsIdentityOutsideAllowedPrefixWithSameLetters(t *testing.T) {
	cfg := validTestConfig()
	cfg.Authorization.AllowedSPIFFEPathPrefixes = []string{"service/example"}
	addon := validTestAddon()
	addon.SPIFFEID = "spiffe://execution.internal/service/example-two"
	cfg.Addons = []AddonConfig{addon}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("prefix-like identity service/example-two refused: %v", err)
	}
}

func TestAddonConfigValidateChecksOneEntry(t *testing.T) {
	if err := validTestAddon().Validate("addons[0]"); err != nil {
		t.Fatalf("valid entry refused: %v", err)
	}
	bad := validTestAddon()
	bad.Name = "Bad"
	err := bad.Validate("addons[0]")
	if err == nil {
		t.Fatal("AddonConfig.Validate accepted an invalid name")
	}
	t.Logf("invalid entry: %v", err)
	if !strings.HasPrefix(err.Error(), "addons[0].name must be 1 to 63") {
		t.Fatalf("AddonConfig.Validate = %v, want the name refusal", err)
	}
}

func addonJSONWithName(nameField string) string {
	return `{` + nameField +
		`,"health_url":"https://127.0.0.1:8447/health",` +
		`"spiffe_id":"spiffe://execution.internal/service/example",` +
		`"client_cert_file":"/abs/path/tls/es-client-cert.pem",` +
		`"client_key_file":"/abs/path/tls/es-client-key.pem",` +
		`"root_ca_file":"/abs/path/tls/runtime-ca.pem",` +
		`"timeout_seconds":5}`
}

func configJSONWithAddons(t *testing.T, addons string) string {
	t.Helper()
	raw := strings.Replace(validTestConfigJSON(), `"workload_vault_auth"`,
		`"addons": `+addons+`,`+"\n  \"workload_vault_auth\"", 1)
	if raw == validTestConfigJSON() {
		t.Fatal("test config has no workload_vault_auth key to insert addons before")
	}
	return raw
}

func TestAddonsLoadRefusesUnknownRepeatedAndMisCasedKeysInsideEntry(t *testing.T) {
	control := configJSONWithAddons(t, "["+addonJSONWithName(`"name":"example"`)+"]")
	cfg, err := Load(writeTempConfig(t, control))
	if err != nil || len(cfg.Addons) != 1 || cfg.Addons[0].Name != "example" {
		t.Fatalf("control exact addon entry: %+v, %v", cfg.Addons, err)
	}
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{"unknown key", configJSONWithAddons(t,
			"["+strings.TrimSuffix(addonJSONWithName(`"name":"example"`), "}")+`,"extra":true}]`),
			`decode config: json: unknown field "extra"`},
		{"repeated key", configJSONWithAddons(t,
			"["+addonJSONWithName(`"name":"example","name":"example"`)+"]"),
			`decode config: addons[0]: the key "name" appears more than once`},
		{"key in another case", configJSONWithAddons(t,
			"["+addonJSONWithName(`"Name":"example"`)+"]"),
			`decode config: addons[0]: the key "Name" must be spelled exactly "name"`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := Load(writeTempConfig(t, test.raw))
			if err == nil {
				t.Fatalf("Load accepted addon entry with %s", test.name)
			}
			t.Logf("%s: %v", test.name, err)
			if !strings.HasPrefix(err.Error(), test.want) {
				t.Fatalf("Load() = %v, want an error starting %q", err, test.want)
			}
		})
	}
}

func TestAddonsAreTrustedPathsAlsoWithoutSubmit(t *testing.T) {
	cfg := validTestConfig()
	if cfg.SubmitConfigured() {
		t.Fatal("control: prepare-only config must not submit")
	}
	first := validTestAddon()
	second := validTestAddon()
	second.Name = "example-two"
	second.SPIFFEID = "spiffe://execution.internal/service/example-two"
	second.ClientCertFile = "/srv/example-two/client.pem"
	second.ClientKeyFile = "/srv/example-two/client-key.pem"
	second.RootCAFile = "/srv/example-two/root-ca.pem"
	cfg.Addons = []AddonConfig{first, second}
	want := map[string]string{
		"addons[0].client_cert_file": first.ClientCertFile,
		"addons[0].client_key_file":  first.ClientKeyFile,
		"addons[0].root_ca_file":     first.RootCAFile,
		"addons[1].client_cert_file": second.ClientCertFile,
		"addons[1].client_key_file":  second.ClientKeyFile,
		"addons[1].root_ca_file":     second.RootCAFile,
	}
	got := map[string]string{}
	for _, path := range cfg.TrustedPaths() {
		got[path.Name] = path.Value
	}
	for name, value := range want {
		if got[name] != value {
			t.Errorf("TrustedPaths[%s] = %q, want %q", name, got[name], value)
		}
	}
	if len(cfg.TrustedPaths()) != 9+len(want) {
		t.Fatalf("TrustedPaths has %d entries, want the 9 shared ones and %d addon ones", len(cfg.TrustedPaths()), len(want))
	}
}
