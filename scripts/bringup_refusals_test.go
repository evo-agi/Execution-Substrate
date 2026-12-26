package scripts_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type bringupRunResult struct {
	stdout string
	stderr string
	err    error
}

func runBringupScript(t *testing.T, script string, args []string, env ...string) bringupRunResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	commandArgs := append([]string{"-c", script, "bringup-refusal-test"}, args...)
	command := exec.CommandContext(ctx, "bash", commandArgs...)
	command.Dir = executionSubstrateRepoRoot
	command.Env = append(os.Environ(), env...)
	command.WaitDelay = 5 * time.Second
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	if ctx.Err() != nil {
		t.Fatalf("bash timed out: %v\nstdout=%s\nstderr=%s", ctx.Err(), stdout.String(), stderr.String())
	}
	return bringupRunResult{stdout: stdout.String(), stderr: stderr.String(), err: err}
}

func runBringupFunction(t *testing.T, name string, args ...string) bringupRunResult {
	t.Helper()
	script := "source scripts/internal/bringup.sh\n" + name + " \"$@\"\n"
	return runBringupScript(t, script, args)
}

func runBringupExtractedFunction(t *testing.T, function string, name string, args ...string) bringupRunResult {
	t.Helper()
	script := function + "\n" + name + " \"$@\" || exit $?\n"
	return runBringupScript(t, script, args)
}

func requireBringupExitCode(t *testing.T, label string, err error, want int) {
	t.Helper()
	if want == 0 {
		if err != nil {
			t.Fatalf("%s failed: %v", label, err)
		}
		return
	}
	exitError, ok := err.(*exec.ExitError)
	if !ok || exitError.ExitCode() != want {
		t.Fatalf("%s failed with %v, want exit code %d", label, err, want)
	}
}

func requireBringupNoTraceback(t *testing.T, label string, result bringupRunResult) {
	t.Helper()
	output := result.stdout + result.stderr
	if strings.Contains(output, "Traceback") {
		t.Fatalf("%s printed a Python traceback:\n%s", label, output)
	}
}

func writeBringupTestFile(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
}

func bringupPlaceholderLine(line string, path string) string {
	return strings.ReplaceAll(line, "{path}", path)
}

type bringupFileRow struct {
	name     string
	content  []byte
	missing  bool
	args     func(path string) []string
	wantOut  string
	wantErr  string
	wantExit int
}

func runBringupFileRows(t *testing.T, function string, rows []bringupFileRow) {
	t.Helper()
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "config.json")
			if !row.missing {
				writeBringupTestFile(t, path, row.content)
			}
			args := []string{path}
			if row.args != nil {
				args = row.args(path)
			}
			result := runBringupFunction(t, function, args...)
			label := function + " " + row.name
			requireBringupExitCode(t, label, result.err, row.wantExit)
			requireBringupNoTraceback(t, label, result)
			if want := bringupPlaceholderLine(row.wantOut, path); strings.TrimSpace(result.stdout) != want {
				t.Fatalf("%s stdout = %q, want %q", label, result.stdout, want)
			}
			if want := bringupPlaceholderLine(row.wantErr, path); strings.TrimSpace(result.stderr) != want {
				t.Fatalf("%s stderr = %q, want %q", label, result.stderr, want)
			}
		})
	}
}

func goodBringupSubmitConfig(t *testing.T, root string) (string, map[string]string) {
	t.Helper()
	staging := filepath.Join(root, "staging")
	results := filepath.Join(root, "results")
	if err := os.MkdirAll(staging, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(results, 0o755); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(root, "nomad.token")
	writeBringupTestFile(t, tokenFile, []byte("token\n"))
	if err := os.Chmod(tokenFile, 0o600); err != nil {
		t.Fatal(err)
	}
	supportPath := filepath.Join(root, "es-runtime-support")
	writeBringupTestFile(t, supportPath, []byte("#!/bin/sh\n"))
	if err := os.Chmod(supportPath, 0o755); err != nil {
		t.Fatal(err)
	}
	socketDir, err := os.MkdirTemp("", "es-sock-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(socketDir)
	})
	socketPath := filepath.Join(socketDir, "spire.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = listener.Close()
	})
	fields := map[string]string{
		"base_url":                       "https://nomad.internal:4646",
		"datacenter":                     "dc1",
		"server_name":                    "nomad.internal",
		"root_ca_file":                   filepath.Join(root, "nomad-ca.pem"),
		"server_spki_sha256":             strings.Repeat("a", 64),
		"token_file":                     tokenFile,
		"staging_root_dir":               staging,
		"results_root_dir":               results,
		"base_image":                     "python:3.13-alpine",
		"runtime_support_binary":         supportPath,
		"spire_workload_api_socket_path": socketPath,
	}
	config := map[string]any{
		"nomad": map[string]any{
			"base_url":           fields["base_url"],
			"datacenter":         fields["datacenter"],
			"server_name":        fields["server_name"],
			"root_ca_file":       fields["root_ca_file"],
			"server_spki_sha256": fields["server_spki_sha256"],
			"token_file":         fields["token_file"],
		},
		"execution": map[string]any{
			"staging_root_dir":               fields["staging_root_dir"],
			"results_root_dir":               fields["results_root_dir"],
			"base_image":                     fields["base_image"],
			"runtime_support_binary":         fields["runtime_support_binary"],
			"spire_workload_api_socket_path": fields["spire_workload_api_socket_path"],
		},
		"unknown": map[string]any{"nested": []any{1, "two"}},
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(root, "es.json")
	writeBringupTestFile(t, configPath, encoded)
	return configPath, fields
}

func submitSummaryLine(fields map[string]string) string {
	return "es submit config: " +
		"base_url=" + fields["base_url"] + " " +
		"datacenter=" + fields["datacenter"] + " " +
		"token_file=" + fields["token_file"] + " " +
		"staging_root_dir=" + fields["staging_root_dir"] + " " +
		"results_root_dir=" + fields["results_root_dir"] + " " +
		"base_image=" + fields["base_image"] + " " +
		"runtime_support_binary=" + fields["runtime_support_binary"] + " " +
		"spire_workload_api_socket_path=" + fields["spire_workload_api_socket_path"] + " " +
		"ready=true"
}

func TestBringupConfigProgramsUseOneLineRefusals(t *testing.T) {
	const unrestrictedLine = "workload_egress_unrestricted=true (1 workload grant rule(s) give the egress lane " +
		"unrestricted: granted runs have no egress filter of their own until egress lanes land)"
	validSubmitObject := map[string]any{
		"nomad": map[string]any{
			"base_url":           "https://nomad.internal:4646",
			"datacenter":         "dc1",
			"server_name":        "nomad.internal",
			"root_ca_file":       "/etc/nomad.d/tls/ca.pem",
			"server_spki_sha256": strings.Repeat("a", 64),
			"token_file":         "/var/lib/es/token",
		},
		"execution": map[string]any{
			"staging_root_dir":               "/var/lib/es/staging",
			"results_root_dir":               "/var/lib/es/results",
			"base_image":                     "python:3.13-alpine",
			"runtime_support_binary":         "/usr/local/libexec/es-runtime-support",
			"spire_workload_api_socket_path": "/run/es/spire.sock",
		},
		"unknown": map[string]any{"ignored": true},
	}
	validSubmitJSON, err := json.Marshal(validSubmitObject)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("es_config_nomad_token_file", func(t *testing.T) {
		rows := []bringupFileRow{
			{name: "good", content: []byte(`{"nomad":{"token_file":"/var/lib/es/token"},"unknown":[1]}`),
				wantOut: "/var/lib/es/token"},
			{name: "missing file", missing: true, wantExit: 1,
				wantErr: "es config: {path} could not be read"},
			{name: "not UTF-8", content: []byte{0xff}, wantExit: 1,
				wantErr: "es config: {path} is not valid UTF-8"},
			{name: "not JSON", content: []byte("{bad"), wantExit: 1,
				wantErr: "es config: {path} is not valid JSON"},
			{name: "top level list", content: []byte("[]"), wantExit: 1,
				wantErr: "es config: {path} is not a JSON object"},
			{name: "nomad block list", content: []byte(`{"nomad":[1]}`), wantExit: 1,
				wantErr: "es config: nomad must be an object in {path}"},
			{name: "token file number", content: []byte(`{"nomad":{"token_file":5}}`), wantExit: 1,
				wantErr: "es config: nomad.token_file must be a clean absolute path"},
			{name: "missing nomad block", content: []byte("{}"), wantExit: 1,
				wantErr: "es config: nomad.token_file must be a clean absolute path"},
		}
		runBringupFileRows(t, "es_config_nomad_token_file", rows)
	})

	t.Run("runtime_profile_images_from_es_config", func(t *testing.T) {
		normalShell := `{"execution":{"runtime_profiles":{"control_plane_normal_shell":{"enabled":` +
			`true,"image":"example/image:tag"}}},"unknown":true}`
		rows := []bringupFileRow{
			{name: "good enabled with unknown field", content: []byte(normalShell),
				wantOut: "control_plane_normal_shell example/image:tag"},
			{name: "good config without execution", content: []byte(`{"unknown":true}`)},
			{name: "good disabled with unknown field",
				content: []byte(`{"execution":{"runtime_profiles":{"control_plane_normal_shell":` +
					`{"enabled":false}}},"unknown":true}`)},
			{name: "missing file", missing: true, wantExit: 1,
				wantErr: "runtime profile image: {path} could not be read"},
			{name: "not UTF-8", content: []byte{0xff}, wantExit: 1,
				wantErr: "runtime profile image: {path} is not valid UTF-8"},
			{name: "not JSON", content: []byte("{bad"), wantExit: 1,
				wantErr: "runtime profile image: {path} is not valid JSON"},
			{name: "top level list", content: []byte("[]"), wantExit: 1,
				wantErr: "runtime profile image: {path} is not a JSON object"},
			{name: "execution block list", content: []byte(`{"execution":[]}`), wantExit: 1,
				wantErr: "runtime profile image: execution must be an object in {path}"},
			{name: "runtime_profiles block number", content: []byte(`{"execution":{"runtime_profiles":5}}`),
				wantExit: 1,
				wantErr:  "runtime profile image: execution.runtime_profiles must be an object in {path}"},
			{name: "normal shell block list",
				content:  []byte(`{"execution":{"runtime_profiles":{"control_plane_normal_shell":[]}}}`),
				wantExit: 1,
				wantErr: "runtime profile image: execution.runtime_profiles.control_plane_normal_shell " +
					"must be an object in {path}"},
			{name: "agent block list",
				content:  []byte(`{"execution":{"runtime_profiles":{"agent":[]}}}`),
				wantExit: 1,
				wantErr:  "runtime profile image: execution.runtime_profiles.agent must be an object in {path}"},
			{name: "image number",
				content: []byte(`{"execution":{"runtime_profiles":{"control_plane_normal_shell":` +
					`{"enabled":true,"image":5}}}}`),
				wantExit: 1,
				wantErr:  "runtime profile image: missing execution.runtime_profiles.control_plane_normal_shell.image"},
		}
		runBringupFileRows(t, "runtime_profile_images_from_es_config", rows)
	})

	t.Run("workload_egress_line", func(t *testing.T) {
		good := `{"admission_policy":{"workload_grants":{"rules":[{"egress_lane":"unrestricted"}]}},` +
			`"unknown":true}`
		rows := []bringupFileRow{
			{name: "good with unknown field", content: []byte(good), wantOut: unrestrictedLine},
			{name: "good without admission policy", content: []byte(`{"unknown":true}`),
				wantOut: "workload_egress_unrestricted=false (no workload grant rule gives the egress lane unrestricted)"},
			{name: "missing file", missing: true, wantExit: 1,
				wantErr: "es config: {path} could not be read"},
			{name: "not UTF-8", content: []byte{0xff}, wantExit: 1,
				wantErr: "es config: {path} is not valid UTF-8"},
			{name: "not JSON", content: []byte("{bad"), wantExit: 1,
				wantErr: "es config: {path} is not valid JSON"},
			{name: "top level list", content: []byte("[]"), wantExit: 1,
				wantErr: "es config: {path} is not a JSON object"},
			{name: "admission_policy block list", content: []byte(`{"admission_policy":[]}`), wantExit: 1,
				wantErr: "es config: admission_policy must be an object in {path}"},
			{name: "workload_grants block number",
				content: []byte(`{"admission_policy":{"workload_grants":5}}`), wantExit: 1,
				wantErr: "es config: admission_policy.workload_grants must be an object in {path}"},
			{name: "rules not list",
				content: []byte(`{"admission_policy":{"workload_grants":{"rules":"x"}}}`), wantExit: 1,
				wantErr: "es config: admission_policy.workload_grants.rules must be a list"},
			{name: "rule entry number",
				content: []byte(`{"admission_policy":{"workload_grants":{"rules":[5]}}}`), wantExit: 1,
				wantErr: "es config: admission_policy.workload_grants.rules[0] must be an object in {path}"},
			{name: "egress_lane number",
				content:  []byte(`{"admission_policy":{"workload_grants":{"rules":[{"egress_lane":5}]}}}`),
				wantExit: 1,
				wantErr: "es config: admission_policy.workload_grants.rules[0].egress_lane " +
					"must be a string in {path}"},
		}
		runBringupFileRows(t, "workload_egress_line", rows)
	})

	t.Run("verify_es_submit_config_enabled", func(t *testing.T) {
		rows := []bringupFileRow{
			{name: "good with unknown field", content: validSubmitJSON},
			{name: "missing file", missing: true, wantExit: 1,
				wantErr: "ES submit config: {path} could not be read"},
			{name: "not UTF-8", content: []byte{0xff}, wantExit: 1,
				wantErr: "ES submit config: {path} is not valid UTF-8"},
			{name: "not JSON", content: []byte("{bad"), wantExit: 1,
				wantErr: "ES submit config: {path} is not valid JSON"},
			{name: "top level list", content: []byte("[]"), wantExit: 1,
				wantErr: "ES submit config: {path} is not a JSON object"},
			{name: "nomad block list", content: []byte(`{"nomad":[]}`), wantExit: 1,
				wantErr: "ES submit config is incomplete: missing nomad.base_url"},
			{name: "field number", content: []byte(`{"nomad":{"base_url":5}}`), wantExit: 1,
				wantErr: "ES submit config is incomplete: missing nomad.base_url"},
		}
		runBringupFileRows(t, "verify_es_submit_config_enabled", rows)
	})

	t.Run("es_submit_config_summary", func(t *testing.T) {
		root := t.TempDir()
		configPath, fields := goodBringupSubmitConfig(t, root)
		result := runBringupFunction(t, "es_submit_config_summary", configPath, "")
		requireBringupExitCode(t, "es_submit_config_summary good", result.err, 0)
		requireBringupNoTraceback(t, "es_submit_config_summary good", result)
		if got, want := strings.TrimSpace(result.stdout), submitSummaryLine(fields); got != want {
			t.Fatalf("es_submit_config_summary good stdout = %q, want %q", got, want)
		}
		if strings.TrimSpace(result.stderr) != "" {
			t.Fatalf("es_submit_config_summary good stderr = %q", result.stderr)
		}
		rows := []bringupFileRow{
			{name: "missing file", missing: true, wantExit: 1,
				args:    func(path string) []string { return []string{path, ""} },
				wantErr: "es submit config: {path} could not be read"},
			{name: "not UTF-8", content: []byte{0xff}, wantExit: 1,
				args:    func(path string) []string { return []string{path, ""} },
				wantErr: "es submit config: {path} is not valid UTF-8"},
			{name: "not JSON", content: []byte("{bad"), wantExit: 1,
				args:    func(path string) []string { return []string{path, ""} },
				wantErr: "es submit config: {path} is not valid JSON"},
			{name: "top level list", content: []byte("[]"), wantExit: 1,
				args:    func(path string) []string { return []string{path, ""} },
				wantErr: "es submit config: {path} is not a JSON object"},
			{name: "nomad block list", content: []byte(`{"nomad":[]}`), wantExit: 1,
				args:    func(path string) []string { return []string{path, ""} },
				wantErr: "es submit config: missing nomad.base_url"},
			{name: "field number", content: []byte(`{"nomad":{"base_url":5}}`), wantExit: 1,
				args:    func(path string) []string { return []string{path, ""} },
				wantErr: "es submit config: missing nomad.base_url"},
		}
		runBringupFileRows(t, "es_submit_config_summary", rows)
	})

	t.Run("workload_zone_vault_blob_digest", func(t *testing.T) {
		digest := "sha256:" + strings.Repeat("b", 64)
		good := `{"runtime_config":{"workload_zone_vault_config_ref":{"digest":"` + digest + `"}},` +
			`"unknown":true}`
		rows := []bringupFileRow{
			{name: "good with unknown field", content: []byte(good), wantOut: digest},
			{name: "missing digest", content: []byte("{}"), wantExit: 1,
				wantErr: "runtime_config.workload_zone_vault_config_ref.digest is required for " +
					"workload-zone Vault blob verification"},
			{name: "missing file", missing: true, wantExit: 1,
				wantErr: "es config: {path} could not be read"},
			{name: "not UTF-8", content: []byte{0xff}, wantExit: 1,
				wantErr: "es config: {path} is not valid UTF-8"},
			{name: "not JSON", content: []byte("{bad"), wantExit: 1,
				wantErr: "es config: {path} is not valid JSON"},
			{name: "top level list", content: []byte("[]"), wantExit: 1,
				wantErr: "es config: {path} is not a JSON object"},
			{name: "runtime_config block list", content: []byte(`{"runtime_config":[]}`), wantExit: 1,
				wantErr: "es config: runtime_config must be an object in {path}"},
			{name: "vault ref block list",
				content:  []byte(`{"runtime_config":{"workload_zone_vault_config_ref":[]}}`),
				wantExit: 1,
				wantErr:  "es config: runtime_config.workload_zone_vault_config_ref must be an object in {path}"},
			{name: "digest number",
				content:  []byte(`{"runtime_config":{"workload_zone_vault_config_ref":{"digest":5}}}`),
				wantExit: 1,
				wantErr: "es config: runtime_config.workload_zone_vault_config_ref.digest " +
					"must be a string in {path}"},
		}
		runBringupFileRows(t, "workload_zone_vault_blob_digest", rows)
	})

	t.Run("runtime_profile_image_gc_policy_summary", func(t *testing.T) {
		image := "example/image:tag"
		images := "control_plane_normal_shell " + image
		good := `{"config":{"Plugins":[{"Name":"docker","Config":{"gc":{"image":false}}}]},"unknown":true}`
		answer := "runtime profile image durability: nomad agent self answer"
		request := " (GET /v1/agent/self)"
		rows := []bringupFileRow{
			{name: "good with unknown field", content: []byte(good),
				args:    func(path string) []string { return []string{path, images} },
				wantOut: "runtime profile image durability: nomad docker plugin gc.image=false"},
			{name: "missing file", missing: true, wantExit: 1,
				args:    func(path string) []string { return []string{path, images} },
				wantErr: answer + " could not be read: {path}" + request},
			{name: "not UTF-8", content: []byte{0xff}, wantExit: 1,
				args:    func(path string) []string { return []string{path, images} },
				wantErr: answer + " is not valid UTF-8" + request},
			{name: "not JSON", content: []byte("{bad"), wantExit: 1,
				args:    func(path string) []string { return []string{path, images} },
				wantErr: answer + " is not valid JSON" + request},
			{name: "top level list", content: []byte("[]"), wantExit: 1,
				args:    func(path string) []string { return []string{path, images} },
				wantErr: answer + " is not a JSON object" + request},
			{name: "config block list", content: []byte(`{"config":[]}`), wantExit: 1,
				args:    func(path string) []string { return []string{path, images} },
				wantErr: answer + " config must be an object" + request},
			{name: "Plugins block number", content: []byte(`{"config":{"Plugins":5}}`), wantExit: 1,
				args:    func(path string) []string { return []string{path, images} },
				wantErr: answer + " config.Plugins must be a list" + request},
			{name: "Plugins entry number", content: []byte(`{"config":{"Plugins":[5]}}`), wantExit: 1,
				args:    func(path string) []string { return []string{path, images} },
				wantErr: answer + " config.Plugins[0] must be an object" + request},
			{name: "plugin Config block list",
				content:  []byte(`{"config":{"Plugins":[{"Name":"docker","Config":[]}]}}`),
				wantExit: 1,
				args:     func(path string) []string { return []string{path, images} },
				wantErr:  answer + " config.Plugins[0].Config must be an object" + request},
			{name: "plugin gc number",
				content:  []byte(`{"config":{"Plugins":[{"Name":"docker","Config":{"gc":5}}]}}`),
				wantExit: 1,
				args:     func(path string) []string { return []string{path, images} },
				wantErr:  answer + " config.Plugins[0].Config.gc must be an object or a one-element list" + request},
			{name: "missing gc image=false",
				content:  []byte(`{"config":{"Plugins":[{"Name":"docker","Config":{"gc":{"image":true}}}]}}`),
				wantExit: 1,
				args:     func(path string) []string { return []string{path, images} },
				wantErr: "runtime profile image durability: missing nomad docker plugin setting " +
					"gc.image = false for enabled runtime profile image(s): " + image},
			{name: "missing config",
				content:  []byte("{}"),
				wantExit: 1,
				args:     func(path string) []string { return []string{path, images} },
				wantErr: "runtime profile image durability: missing nomad docker plugin setting " +
					"gc.image = false for enabled runtime profile image(s): " + image},
		}
		runBringupFileRows(t, "runtime_profile_image_gc_policy_summary", rows)
	})

	t.Run("workload_zone_vault_blob_summary", func(t *testing.T) {
		digest := "sha256:" + strings.Repeat("c", 64)
		good := `{"vault_config":{"address":"https://vault.internal:8200","auth_mount":"jwt",` +
			`"auth_role":"service_execution","jwt_audience":"vault"},"unknown":true}`
		vaultPrefix := `{"vault_config":{"address":"https://vault.internal:8200","auth_mount":"jwt"`
		rows := []bringupFileRow{
			{name: "good with unknown field", content: []byte(good),
				args:    func(path string) []string { return []string{path, digest} },
				wantOut: "workload-zone vault blob: digest=" + digest + " vault_ca_bundle=absent ready=true"},
			{name: "missing file", missing: true, wantExit: 1,
				args:    func(path string) []string { return []string{path, digest} },
				wantErr: "workload-zone vault blob answer could not be read: {path}"},
			{name: "not UTF-8", content: []byte{0xff}, wantExit: 1,
				args:    func(path string) []string { return []string{path, digest} },
				wantErr: "workload-zone vault blob answer is not valid UTF-8"},
			{name: "not JSON", content: []byte("{bad"), wantExit: 1,
				args:    func(path string) []string { return []string{path, digest} },
				wantErr: "workload-zone vault blob answer is not valid JSON"},
			{name: "top level list", content: []byte("[]"), wantExit: 1,
				args:    func(path string) []string { return []string{path, digest} },
				wantErr: "workload-zone vault blob answer is not a JSON object"},
			{name: "vault_config block list", content: []byte(`{"vault_config":[]}`), wantExit: 1,
				args:    func(path string) []string { return []string{path, digest} },
				wantErr: "workload-zone vault blob has invalid vault_config"},
			{name: "missing vault_config", content: []byte("{}"), wantExit: 1,
				args:    func(path string) []string { return []string{path, digest} },
				wantErr: "workload-zone vault blob is missing vault_config"},
			{name: "address number", content: []byte(`{"vault_config":{"address":5}}`), wantExit: 1,
				args:    func(path string) []string { return []string{path, digest} },
				wantErr: "workload-zone vault blob has invalid vault_config.address"},
			{name: "auth_mount number",
				content:  []byte(`{"vault_config":{"address":"https://vault.internal:8200","auth_mount":5}}`),
				wantExit: 1,
				args:     func(path string) []string { return []string{path, digest} },
				wantErr:  "workload-zone vault blob has invalid vault_config.auth_mount"},
			{name: "auth_role number",
				content:  []byte(vaultPrefix + `,"auth_role":5,"jwt_audience":"vault"}}`),
				wantExit: 1,
				args:     func(path string) []string { return []string{path, digest} },
				wantErr:  "workload-zone vault blob has invalid vault_config.auth_role"},
			{name: "jwt_audience number",
				content:  []byte(vaultPrefix + `,"auth_role":"service_execution","jwt_audience":5}}`),
				wantExit: 1,
				args:     func(path string) []string { return []string{path, digest} },
				wantErr:  "workload-zone vault blob has invalid vault_config.jwt_audience"},
			{name: "missing auth_mount",
				content:  []byte(`{"vault_config":{"address":"https://vault.internal:8200"}}`),
				wantExit: 1,
				args:     func(path string) []string { return []string{path, digest} },
				wantErr:  "workload-zone vault blob is missing vault_config.auth_mount"},
			{name: "ca bundle number",
				content: []byte(vaultPrefix +
					`,"auth_role":"service_execution","jwt_audience":"vault","ca_bundle_pem":5}}`),
				wantExit: 1,
				args:     func(path string) []string { return []string{path, digest} },
				wantErr:  "workload-zone vault blob has invalid vault_config.ca_bundle_pem"},
		}
		runBringupFileRows(t, "workload_zone_vault_blob_summary", rows)
	})
}

type bringupNomadSummaryRow struct {
	name     string
	leader   string
	nodes    string
	agent    string
	token    string
	wantErr  string
	missing  string
	wantExit int
}

func TestBringupNomadReadySummaryRefusesDamagedAnswers(t *testing.T) {
	bringup := mustRead(t, repoPath("scripts/internal/bringup.sh"))
	function := NomadCheckTimeLimitFunction(t, bringup, "nomad_ready_summary")
	rows := []bringupNomadSummaryRow{
		{name: "leader not JSON", leader: "{bad", wantExit: 1,
			wantErr: "nomad: the leader answer could not be read (GET /v1/status/leader)"},
		{name: "leader not UTF-8", leader: string([]byte{0xff}), wantExit: 1,
			wantErr: "nomad: the leader answer could not be read (GET /v1/status/leader)"},
		{name: "leader missing file", missing: "leader", wantExit: 1,
			wantErr: "nomad: the leader answer could not be read (GET /v1/status/leader)"},
		{name: "agent not JSON", agent: "{bad", wantExit: 1,
			wantErr: "nomad: the agent answer could not be read (GET /v1/agent/self)"},
		{name: "agent not UTF-8", agent: string([]byte{0xff}), wantExit: 1,
			wantErr: "nomad: the agent answer could not be read (GET /v1/agent/self)"},
		{name: "agent top level list", agent: "[]", wantExit: 1,
			wantErr: "nomad: the agent answer is not a JSON object (GET /v1/agent/self)"},
		{name: "agent top level null", agent: "null", wantExit: 1,
			wantErr: "nomad: the agent answer is not a JSON object (GET /v1/agent/self)"},
		{name: "agent config list", agent: `{"config":[]}`, wantExit: 1,
			wantErr: "nomad: the agent config is not a JSON object (GET /v1/agent/self)"},
		{name: "agent config number", agent: `{"config":5}`, wantExit: 1,
			wantErr: "nomad: the agent config is not a JSON object (GET /v1/agent/self)"},
		{name: "agent config null", agent: `{"config":null}`, wantExit: 1,
			wantErr: "nomad: the agent config is not a JSON object (GET /v1/agent/self)"},
		{name: "agent config missing", agent: `{"stats":{}}`, wantExit: 1,
			wantErr: "nomad: the agent config is not a JSON object (GET /v1/agent/self)"},
		{name: "token file missing", missing: "token", wantExit: 1,
			wantErr: "nomad: the token file could not be read: {path}"},
		{name: "CA file missing", missing: "ca", wantExit: 1,
			wantErr: "nomad: could not read NOMAD_CACERT {path}"},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			root := t.TempDir()
			leader := filepath.Join(root, "leader.json")
			nodes := filepath.Join(root, "nodes.json")
			agent := filepath.Join(root, "agent.json")
			token := filepath.Join(root, "token")
			caFile := filepath.Join(root, "missing-ca.pem")
			writeBringupTestFile(t, leader, []byte(`"127.0.0.1:4647"`))
			writeBringupTestFile(t, nodes, []byte(NomadCheckTimeLimitNodesBody()))
			writeBringupTestFile(t, agent, []byte(NomadCheckTimeLimitAgent))
			writeBringupTestFile(t, token, []byte(NomadCheckTimeLimitToken+"\n"))
			if row.leader != "" {
				writeBringupTestFile(t, leader, []byte(row.leader))
			}
			if row.nodes != "" {
				writeBringupTestFile(t, nodes, []byte(row.nodes))
			}
			if row.agent != "" {
				writeBringupTestFile(t, agent, []byte(row.agent))
			}
			if row.token != "" {
				writeBringupTestFile(t, token, []byte(row.token))
			}
			missingPath := ""
			switch row.missing {
			case "leader":
				missingPath = leader
				if err := os.Remove(leader); err != nil {
					t.Fatal(err)
				}
			case "token":
				missingPath = token
				if err := os.Remove(token); err != nil {
					t.Fatal(err)
				}
			case "ca":
				missingPath = caFile
			}
			args := []string{
				"https://127.0.0.1:1",
				leader,
				nodes,
				agent,
				token,
				caFile,
			}
			result := runBringupExtractedFunction(t, function, "nomad_ready_summary", args...)
			label := "nomad_ready_summary " + row.name
			requireBringupExitCode(t, label, result.err, row.wantExit)
			requireBringupNoTraceback(t, label, result)
			want := bringupPlaceholderLine(row.wantErr, missingPath)
			if got := strings.TrimSpace(result.stderr); got != want {
				t.Fatalf("%s stderr = %q, want %q", label, got, want)
			}
			if strings.TrimSpace(result.stdout) != "" {
				t.Fatalf("%s stdout = %q", label, result.stdout)
			}
		})
	}
}

func runBringupReadySummaryFiles(
	t *testing.T,
	function string,
	address string,
	caFile string,
	files map[string][]byte,
) bringupRunResult {
	t.Helper()
	root := t.TempDir()
	leader := filepath.Join(root, "leader.json")
	nodes := filepath.Join(root, "nodes.json")
	agent := filepath.Join(root, "agent.json")
	token := filepath.Join(root, "token")
	contents := map[string][]byte{
		leader: []byte(`"127.0.0.1:4647"`),
		nodes:  []byte(NomadCheckTimeLimitNodesBody()),
		agent:  []byte(NomadCheckTimeLimitAgent),
		token:  []byte(NomadCheckTimeLimitToken + "\n"),
	}
	for path, content := range files {
		contents[path] = content
	}
	for path, content := range contents {
		writeBringupTestFile(t, path, content)
	}
	args := []string{address, leader, nodes, agent, token, caFile}
	return runBringupExtractedFunction(t, function, "nomad_ready_summary", args...)
}

func TestBringupNomadReadySummaryAcceptsGoodAnswer(t *testing.T) {
	bringup := mustRead(t, repoPath("scripts/internal/bringup.sh"))
	function := NomadCheckTimeLimitFunction(t, bringup, "nomad_ready_summary")
	server, caFile, _ := NomadCheckTimeLimitTLSStandIn(
		t,
		NomadCheckTimeLimitDetailRight,
		NomadCheckTimeLimitNodesBody(),
		NomadCheckTimeLimitReadyDetail,
	)
	result := runBringupReadySummaryFiles(t, function, server.URL, caFile, nil)
	requireBringupExitCode(t, "nomad_ready_summary good", result.err, 0)
	requireBringupNoTraceback(t, "nomad_ready_summary good", result)
	want := "nomad: leader=127.0.0.1:4647 mode=non-dev ready_nodes=1 schedulable_nodes=1 " +
		"fixture:cpu.totalcompute=4000"
	if got := strings.TrimSpace(result.stdout); got != want {
		t.Fatalf("nomad_ready_summary good stdout = %q, want %q", got, want)
	}
	if strings.TrimSpace(result.stderr) != "" {
		t.Fatalf("nomad_ready_summary good stderr = %q", result.stderr)
	}
}

func TestBringupNomadReadySummaryRefusesUnreadableCpuInfo(t *testing.T) {
	bringup := mustRead(t, repoPath("scripts/internal/bringup.sh"))
	function := NomadCheckTimeLimitFunction(t, bringup, "nomad_ready_summary")
	server, caFile, _ := NomadCheckTimeLimitTLSStandIn(
		t,
		NomadCheckTimeLimitDetailRight,
		NomadCheckTimeLimitNodesBody(),
		NomadCheckTimeLimitZeroCPUDetail,
	)
	root := t.TempDir()
	missing := filepath.Join(root, "missing-cpuinfo")
	directory := filepath.Join(root, "cpuinfo-directory")
	if err := os.Mkdir(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct{ name, path string }{
		{"missing", missing},
		{"cannot be read", directory},
	} {
		t.Run(row.name, func(t *testing.T) {
			replaced := strings.Replace(
				function,
				`pathlib.Path("/proc/cpuinfo")`,
				"pathlib.Path("+strconv.Quote(row.path)+")",
				1,
			)
			result := runBringupReadySummaryFiles(t, replaced, server.URL, caFile, nil)
			label := "nomad_ready_summary cpuinfo " + row.name
			requireBringupExitCode(t, label, result.err, 1)
			requireBringupNoTraceback(t, label, result)
			want := "nomad: /proc/cpuinfo could not be read"
			if got := strings.Count(result.stderr, want); got != 1 {
				t.Fatalf("%s printed %d copies of %q, want 1:\n%s", label, got, want, result.stderr)
			}
			if !strings.Contains(result.stderr, "fixture=cpu.totalcompute:0") {
				t.Fatalf("%s stderr lacks the cpu.totalcompute reason:\n%s", label, result.stderr)
			}
		})
	}
}

func TestBringupNomadReadySummaryHasOneWholeAnswerDeadline(t *testing.T) {
	bringup := mustRead(t, repoPath("scripts/internal/bringup.sh"))
	function := NomadCheckTimeLimitShorten(t, NomadCheckTimeLimitFunction(t, bringup, "nomad_ready_summary"))
	const limit = 2 * time.Second
	material := NomadCheckTimeLimitIssueTLSMaterial(t)
	payload := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" +
		"Content-Length: 2\r\nConnection: close\r\n\r\n{}")
	address := startBringupSlowTLSServer(t, material, payload, 100*time.Millisecond)
	start := time.Now()
	result := runBringupReadySummaryFiles(t, function, address, material.CAFile, nil)
	elapsed := time.Since(start)
	requireBringupExitCode(t, "nomad_ready_summary slow answer", result.err, 1)
	requireBringupNoTraceback(t, "nomad_ready_summary slow answer", result)
	if !strings.Contains(result.stderr, "fixture=detail-unavailable:timed out") {
		t.Fatalf("slow answer was not reported as timed out:\n%s", result.stderr)
	}
	if elapsed >= 3*limit {
		t.Fatalf("slow answer held the check for %s, want less than %s", elapsed, 3*limit)
	}
}

func startBringupSlowTLSServer(
	t *testing.T,
	material NomadCheckTimeLimitTLSMaterial,
	payload []byte,
	delay time.Duration,
) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsListener := tls.NewListener(listener, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{material.Certificate},
	})
	stop := make(chan struct{})
	var mu sync.Mutex
	var conns []net.Conn
	var wg sync.WaitGroup
	t.Cleanup(func() {
		close(stop)
		_ = tlsListener.Close()
		mu.Lock()
		for _, conn := range conns {
			_ = conn.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := tlsListener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			wg.Add(1)
			go func(client net.Conn) {
				defer wg.Done()
				defer client.Close()
				reader := bufio.NewReader(client)
				_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
				for {
					line, err := reader.ReadString('\n')
					if err != nil || line == "\r\n" || line == "\n" {
						break
					}
				}
				for _, b := range payload {
					if _, err := client.Write([]byte{b}); err != nil {
						return
					}
					timer := time.NewTimer(delay)
					select {
					case <-stop:
						timer.Stop()
						return
					case <-timer.C:
					}
				}
			}(conn)
		}
	}()
	return "https://" + listener.Addr().String()
}

func TestBringupNomadReadySummaryRefusesAnswerOver16MiB(t *testing.T) {
	bringup := mustRead(t, repoPath("scripts/internal/bringup.sh"))
	function := NomadCheckTimeLimitFunction(t, bringup, "nomad_ready_summary")
	const maxAnswerBytes = 16 * 1024 * 1024
	prefix := `{"Attributes":{"cpu.totalcompute":"4000"},` +
		`"Drivers":{"docker":{"Healthy":true,"HealthDescription":"Healthy"}},` +
		`"NodeResources":{"Networks":[{"Mode":"host"}]},"Padding":"`
	suffix := `"}`
	atLimit := []byte(prefix + strings.Repeat("a", maxAnswerBytes-len(prefix)-len(suffix)) + suffix)
	if len(atLimit) != maxAnswerBytes {
		t.Fatalf("at-limit fixture is %d bytes, want %d", len(atLimit), maxAnswerBytes)
	}
	rows := []struct {
		name     string
		total    int
		body     []byte
		wantExit int
		want     string
	}{
		{name: "exactly 16 MiB passes", total: maxAnswerBytes, body: atLimit, wantExit: 0,
			want: "nomad: leader=127.0.0.1:4647 mode=non-dev ready_nodes=1 schedulable_nodes=1 " +
				"fixture:cpu.totalcompute=4000"},
		{name: "more than 16 MiB is refused", total: maxAnswerBytes + 1, wantExit: 1,
			want: "fixture=detail-unavailable:answer is larger than 16 MiB"},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			material := NomadCheckTimeLimitIssueTLSMaterial(t)
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Length", strconv.Itoa(row.total))
				w.WriteHeader(http.StatusOK)
				if row.body != nil {
					_, _ = w.Write(row.body)
					return
				}
				chunk := bytes.Repeat([]byte(" "), 64*1024)
				remaining := row.total
				for remaining > 0 {
					size := len(chunk)
					if size > remaining {
						size = remaining
					}
					if _, err := w.Write(chunk[:size]); err != nil {
						return
					}
					remaining -= size
				}
			})
			server, recorder := NomadCheckTimeLimitTLSServer(
				t, material, tls.VersionTLS13, tls.VersionTLS13, handler,
			)
			result := runBringupReadySummaryFiles(t, function, server.URL, material.CAFile, nil)
			label := "nomad_ready_summary " + row.name
			requireBringupExitCode(t, label, result.err, row.wantExit)
			requireBringupNoTraceback(t, label, result)
			if !strings.Contains(result.stderr+result.stdout, row.want) {
				t.Fatalf("%s output lacks %q:\nstdout=%s\nstderr=%s",
					label, row.want, result.stdout, result.stderr)
			}
			requests := recorder.NomadCheckTimeLimitRequests()
			if len(requests) != 1 {
				t.Fatalf("%s made %d requests, want 1: %v", label, len(requests), requests)
			}
			if requests[0].Target != "/v1/node/node%2F1%3Fx%20y" {
				t.Fatalf("%s requested %q, want the escaped node detail path", label, requests[0].Target)
			}
		})
	}
}

func TestBringupRequireReadablePathRefusesFolder(t *testing.T) {
	root := t.TempDir()
	filePath := filepath.Join(root, "readable.txt")
	writeBringupTestFile(t, filePath, []byte("x"))
	folderPath := filepath.Join(root, "readable-folder")
	if err := os.Mkdir(folderPath, 0o755); err != nil {
		t.Fatal(err)
	}
	result := runBringupFunction(t, "require_readable_path", "test input", filePath)
	requireBringupExitCode(t, "require_readable_path file", result.err, 0)
	requireBringupNoTraceback(t, "require_readable_path file", result)
	if strings.TrimSpace(result.stdout+result.stderr) != "" {
		t.Fatalf("require_readable_path file output = %q", result.stdout+result.stderr)
	}
	result = runBringupFunction(t, "require_readable_path", "test input", folderPath)
	requireBringupExitCode(t, "require_readable_path folder", result.err, 1)
	requireBringupNoTraceback(t, "require_readable_path folder", result)
	want := "test input must point to a readable file: " + folderPath
	if got := strings.TrimSpace(result.stderr); got != want {
		t.Fatalf("require_readable_path folder stderr = %q, want %q", got, want)
	}
	if strings.TrimSpace(result.stdout) != "" {
		t.Fatalf("require_readable_path folder stdout = %q", result.stdout)
	}
}

func TestBringupHelperProgramsRefuseUnreadableInputs(t *testing.T) {
	root := t.TempDir()
	missing := filepath.Join(root, "missing")
	t.Run("health answer missing", func(t *testing.T) {
		result := runBringupFunction(t, "service_health_summary", missing, "es")
		requireBringupExitCode(t, "service_health_summary missing", result.err, 1)
		requireBringupNoTraceback(t, "service_health_summary missing", result)
		if got, want := strings.TrimSpace(result.stdout), "es: health answer could not be read"; got != want {
			t.Fatalf("service_health_summary missing stdout = %q, want %q", got, want)
		}
	})
	t.Run("health body tail missing", func(t *testing.T) {
		result := runBringupFunction(t, "service_health_body_tail", missing)
		requireBringupExitCode(t, "service_health_body_tail missing", result.err, 0)
		requireBringupNoTraceback(t, "service_health_body_tail missing", result)
		if strings.TrimSpace(result.stdout+result.stderr) != "" {
			t.Fatalf("service_health_body_tail missing output = %q", result.stdout+result.stderr)
		}
	})
	t.Run("curl answer file missing", func(t *testing.T) {
		result := runBringupFunction(t, "curl_tls_get_to_file_status", missing)
		requireBringupExitCode(t, "curl_tls_get_to_file_status missing", result.err, 1)
		requireBringupNoTraceback(t, "curl_tls_get_to_file_status missing", result)
		want := "bringup: the curl answer file could not be read: " + missing
		if got := strings.TrimSpace(result.stderr); got != want {
			t.Fatalf("curl_tls_get_to_file_status missing stderr = %q, want %q", got, want)
		}
	})
	t.Run("cpu total override damaged", func(t *testing.T) {
		bringupDir := t.TempDir()
		overridePath := filepath.Join(bringupDir, "nomad-client-overrides.hcl")
		writeBringupTestFile(t, overridePath, []byte{0xff})
		result := runBringupScript(t, "source scripts/internal/bringup.sh\n"+
			"nomad_cpu_total_compute_override_value\n", nil, "BRINGUP_DIR="+bringupDir)
		requireBringupExitCode(t, "nomad_cpu_total_compute_override_value damaged", result.err, 1)
		requireBringupNoTraceback(t, "nomad_cpu_total_compute_override_value damaged", result)
		want := "nomad: could not read the cpu_total_compute override file " + overridePath
		if got := strings.TrimSpace(result.stderr); got != want {
			t.Fatalf("nomad_cpu_total_compute_override_value stderr = %q, want %q", got, want)
		}
	})
	t.Run("cpu total override good", func(t *testing.T) {
		bringupDir := t.TempDir()
		overridePath := filepath.Join(bringupDir, "nomad-client-overrides.hcl")
		writeBringupTestFile(t, overridePath, []byte("cpu_total_compute = 4000\n"))
		result := runBringupScript(t, "source scripts/internal/bringup.sh\n"+
			"nomad_cpu_total_compute_override_value\n", nil, "BRINGUP_DIR="+bringupDir)
		requireBringupExitCode(t, "nomad_cpu_total_compute_override_value good", result.err, 0)
		requireBringupNoTraceback(t, "nomad_cpu_total_compute_override_value good", result)
		if got, want := strings.TrimSpace(result.stdout), "4000"; got != want {
			t.Fatalf("nomad_cpu_total_compute_override_value verbose stdout = %q, want %q", got, want)
		}
	})
}

func TestBringupDownWorksWithInvalidReadyTimeout(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	bringupDir := filepath.Join(root, "bringup")
	pidsDir := filepath.Join(bringupDir, "pids")
	if err := os.MkdirAll(pidsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(root, "commands.log")
	realTr, err := exec.LookPath("tr")
	if err != nil {
		t.Fatal(err)
	}
	realRm, err := exec.LookPath("rm")
	if err != nil {
		t.Fatal(err)
	}
	scripts := map[string]string{
		"docker":  "#!/bin/sh\nprintf 'docker %s\\n' \"$*\" >> \"${STUB_DOWN_LOG}\"\nexit 0\n",
		"pkill":   "#!/bin/sh\nprintf 'pkill %s\\n' \"$*\" >> \"${STUB_DOWN_LOG}\"\nexit 0\n",
		"python3": "#!/bin/sh\nprintf 'python3 %s\\n' \"$*\" >> \"${STUB_DOWN_LOG}\"\nprintf 'test-container\\n'\n",
		"sleep":   "#!/bin/sh\nprintf 'sleep %s\\n' \"$*\" >> \"${STUB_DOWN_LOG}\"\nexit 0\n",
		"tr":      "#!/bin/sh\nprintf 'tr %s\\n' \"$*\" >> \"${STUB_DOWN_LOG}\"\nexec \"" + realTr + "\" \"$@\"\n",
		"rm":      "#!/bin/sh\nprintf 'rm %s\\n' \"$*\" >> \"${STUB_DOWN_LOG}\"\nexec \"" + realRm + "\" \"$@\"\n",
	}
	for name, body := range scripts {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	child := exec.Command("sleep", "60")
	child.Dir = executionSubstrateRepoRoot
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	childDone := make(chan error, 1)
	go func() {
		childDone <- child.Wait()
	}()
	childFinished := false
	t.Cleanup(func() {
		if childFinished {
			return
		}
		if err := child.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Errorf("kill stand-in service: %v", err)
		}
		<-childDone
	})
	childPid := child.Process.Pid
	pidFile := filepath.Join(pidsDir, "es.pid")
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(childPid)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result := runBringupScript(t, "bash scripts/01_bringup.sh down", nil,
		"READY_TIMEOUT_SECONDS=0",
		"BRINGUP_DIR="+bringupDir,
		"STUB_DOWN_LOG="+logPath,
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
	)
	requireBringupExitCode(t, "01_bringup.sh down with READY_TIMEOUT_SECONDS=0", result.err, 0)
	requireBringupNoTraceback(t, "01_bringup.sh down", result)
	if strings.Contains(result.stderr, "READY_TIMEOUT_SECONDS must be") {
		t.Fatalf("01_bringup.sh down refused the timeout: %s", result.stderr)
	}
	for _, want := range []string{
		"==> stopping es (pid " + strconv.Itoa(childPid) + ")\n",
		"bring-up processes stopped\n",
	} {
		if !strings.Contains(result.stdout, want) {
			t.Errorf("down output lacks %q:\n%s", want, result.stdout)
		}
	}
	logBody, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"python3 ",
		"tr -d ",
		"docker stop test-container",
		"docker rm -f test-container",
		"pkill -TERM -P " + strconv.Itoa(childPid),
		"rm -f " + pidFile,
	} {
		if !strings.Contains(string(logBody), want) {
			t.Errorf("down work log lacks %q:\n%s", want, logBody)
		}
	}
	if _, err := os.Stat(pidFile); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("down did not remove the pid file: %v", err)
	}
	select {
	case err := <-childDone:
		childFinished = true
		if err == nil {
			t.Errorf("the service child ended without a signal: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("down did not stop the running service")
	}
}
