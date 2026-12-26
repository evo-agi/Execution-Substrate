package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

var blankSubmitSettingCases = []struct {
	name  string
	field string
	set   func(*Config, string)
}{
	{"nomad.base_url", "nomad.base_url", func(c *Config, value string) { c.Nomad.BaseURL = value }},
	{"nomad.datacenter", "nomad.datacenter", func(c *Config, value string) { c.Nomad.Datacenter = value }},
	{"execution.staging_root_dir", "execution.staging_root_dir", func(c *Config, value string) { c.Execution.StagingRootDir = value }},
	{"execution.results_root_dir", "execution.results_root_dir", func(c *Config, value string) { c.Execution.ResultsRootDir = value }},
	{"execution.base_image", "execution.base_image", func(c *Config, value string) { c.Execution.BaseImage = value }},
	{"execution.runtime_support_binary", "execution.runtime_support_binary", func(c *Config, value string) { c.Execution.RuntimeSupportBinary = value }},
	{
		"execution.spire_workload_api_socket_path",
		"execution.spire_workload_api_socket_path",
		func(c *Config, value string) { c.Execution.SPIREWorkloadAPISocketPath = value },
	},
}

func TestBlankSubmitSettingAloneConfiguresSubmitAndIsRefused(t *testing.T) {
	const want = "nomad.base_url is required"
	for _, tc := range blankSubmitSettingCases {
		for _, value := range []struct {
			name string
			text string
		}{
			{"space", " "},
			{"tab and line break", "\t\n"},
		} {
			t.Run(tc.name+"/"+value.name, func(t *testing.T) {
				cfg := validTestConfig()
				tc.set(&cfg, value.text)
				if !cfg.SubmitConfigured() {
					t.Fatalf("SubmitConfigured() = false with %s = %q, want true", tc.field, value.text)
				}
				err := cfg.Validate()
				t.Logf("Validate() with %s = %q: %v", tc.field, value.text, err)
				if err == nil || err.Error() != want {
					t.Fatalf("Validate() with %s = %q = %v, want %q", tc.field, value.text, err, want)
				}
			})
		}
	}
}

func TestBlankSubmitSettingInCompleteSubmitConfigIsRefusedAsRequired(t *testing.T) {
	for _, tc := range blankSubmitSettingCases {
		for _, value := range []struct {
			name string
			text string
		}{
			{"space", " "},
			{"tab and line break", "\t\n"},
		} {
			t.Run(tc.name+"/"+value.name, func(t *testing.T) {
				cfg := validSubmitTestConfig()
				tc.set(&cfg, value.text)
				if !cfg.SubmitConfigured() {
					t.Fatalf("SubmitConfigured() = false with %s = %q, want true", tc.field, value.text)
				}
				err := cfg.Validate()
				t.Logf("Validate() with %s = %q: %v", tc.field, value.text, err)
				want := tc.field + " is required"
				if err == nil || err.Error() != want {
					t.Fatalf("Validate() with %s = %q = %v, want %q", tc.field, value.text, err, want)
				}
			})
		}
	}
}

func TestBlankSubmitSettingEmptyStringLeavesSubmitUnconfigured(t *testing.T) {
	t.Run("omitted nomad and execution", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "es.json")
		if err := os.WriteFile(path, []byte(validTestConfigJSON()), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatalf("Load() of a config without nomad and execution = %v, want nil", err)
		}
		if cfg.SubmitConfigured() {
			t.Fatal("SubmitConfigured() = true for a config without nomad and execution, want false")
		}
	})
	for _, tc := range blankSubmitSettingCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validTestConfig()
			tc.set(&cfg, "")
			if cfg.SubmitConfigured() {
				t.Fatalf("SubmitConfigured() = true with %s = \"\", want false", tc.field)
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate() with %s = \"\" = %v, want nil", tc.field, err)
			}
		})
	}
}

func TestBlankSubmitSettingThroughLoadIsRefused(t *testing.T) {
	cfg := validTestConfig()
	cfg.Nomad.BaseURL = " \t\n"
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "es.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Load(path)
	t.Logf("Load() with blank nomad.base_url: %v", err)
	const want = "nomad.base_url is required"
	if err == nil || err.Error() != want {
		t.Fatalf("Load() with blank nomad.base_url = %v, want %q", err, want)
	}
}

var submitSettingWhiteSpaceCases = []struct {
	field string
	value string
	set   func(*Config, string)
}{
	{"nomad.datacenter", "dc1", func(c *Config, value string) { c.Nomad.Datacenter = value }},
	{"execution.staging_root_dir", "/tmp/es-stage", func(c *Config, value string) { c.Execution.StagingRootDir = value }},
	{"execution.results_root_dir", "/tmp/es-results", func(c *Config, value string) { c.Execution.ResultsRootDir = value }},
	{"execution.base_image", "alpine:3.20", func(c *Config, value string) { c.Execution.BaseImage = value }},
	{
		"execution.runtime_support_binary",
		"/usr/local/bin/es-runtime-support",
		func(c *Config, value string) { c.Execution.RuntimeSupportBinary = value },
	},
	{
		"execution.spire_workload_api_socket_path",
		"/run/spire/sockets/agent.sock",
		func(c *Config, value string) { c.Execution.SPIREWorkloadAPISocketPath = value },
	},
}

func TestSubmitSettingRefusesWhiteSpaceAroundValue(t *testing.T) {
	for _, tc := range submitSettingWhiteSpaceCases {
		for _, variant := range []struct{ name, prefix, suffix string }{
			{"space in front", " ", ""},
			{"line break at end", "", "\n"},
			{"space in front and line break at end", " ", "\n"},
		} {
			value := variant.prefix + tc.value + variant.suffix
			want := tc.field + " must not have white space around the value"
			t.Run(tc.field+"/"+variant.name+"/Validate", func(t *testing.T) {
				cfg := validSubmitTestConfig()
				tc.set(&cfg, value)
				err := cfg.Validate()
				t.Logf("Validate() with %s = %q: %v", tc.field, value, err)
				if err == nil || err.Error() != want {
					t.Fatalf("Validate() with %s = %q = %v, want %q", tc.field, value, err, want)
				}
			})
			t.Run(tc.field+"/"+variant.name+"/Load", func(t *testing.T) {
				cfg := validSubmitTestConfig()
				tc.set(&cfg, value)
				raw, err := json.Marshal(cfg)
				if err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(t.TempDir(), "es.json")
				if err := os.WriteFile(path, raw, 0o600); err != nil {
					t.Fatal(err)
				}
				_, err = Load(path)
				t.Logf("Load() with %s = %q: %v", tc.field, value, err)
				if err == nil || err.Error() != want {
					t.Fatalf("Load() with %s = %q = %v, want %q", tc.field, value, err, want)
				}
			})
		}
	}
}
