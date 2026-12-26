package scripts_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

// clientDiagnosticsRulesExpectedComponent is one component row of bundle.json that a test expects.
type clientDiagnosticsRulesExpectedComponent struct {
	name        string
	status      string
	criticality string
	detailRel   string
}

// clientDiagnosticsRulesBundle mirrors the bundle.json written by scripts/70_diagnostics.sh.
type clientDiagnosticsRulesBundle struct {
	Category              string                            `json:"category"`
	CategoryKey           string                            `json:"category_key"`
	RunID                 string                            `json:"run_id"`
	BundleStatus          string                            `json:"bundle_status"`
	BundleDir             string                            `json:"bundle_dir"`
	TroubleshootingMatrix string                            `json:"troubleshooting_matrix"`
	SummaryPath           string                            `json:"summary_path"`
	Components            []clientDiagnosticsRulesComponent `json:"components"`
}

type clientDiagnosticsRulesComponent struct {
	Name        string `json:"name"`
	Status      string `json:"status"`
	Criticality string `json:"criticality"`
	Detail      string `json:"detail"`
}

// clientDiagnosticsRulesStub holds the stand-in commands the diagnostics tests use: the
// package's stand-in curl, behind a wrapper that can record argv, answer a vault
// blob read, or fail a status/logs request, plus stand-in docker and date.
type clientDiagnosticsRulesStub struct {
	ws   clientStubWorkspace
	path string
}

func clientDiagnosticsRulesShellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func newDiagnosticsRulesStub(t *testing.T) clientDiagnosticsRulesStub {
	t.Helper()
	ws := newClientStubWorkspace(t)
	bin := filepath.Join(ws.dir, "rules-bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	stubCurl := clientDiagnosticsRulesShellQuote(filepath.Join(ws.bin, "curl"))
	agentSelfJSON := `{"config":{"DevMode":false,` +
		`"Client":{"Options":{"driver.allowlist":"docker"}},` +
		`"Plugins":[{"Name":"docker","Config":{"allow_privileged":false,` +
		`"allow_caps":["chown","dac_override","fowner","kill","setgid","setuid","setpcap"],` +
		`"gc":{"image":false}}}],"TLSConfig":{"EnableHTTP":true,"EnableRPC":true,` +
		`"TLSMinVersion":"tls13","VerifyServerHostname":true,"RPCUpgradeMode":false}},` +
		`"stats":{"serf":{"encrypted":"true"}}}` + "\n"
	agentSelfPath := clientDiagnosticsRulesWriteFile(t, filepath.Join(bin, "nomad-agent-self.json"), agentSelfJSON, 0o600)
	nodesPath := clientDiagnosticsRulesWriteFile(t, filepath.Join(bin, "nomad-nodes.json"), `[{"ID":"node-1","Name":"node-1","Status":"ready"}]`+"\n", 0o600)
	quotedAgentSelf := clientDiagnosticsRulesShellQuote(agentSelfPath)
	quotedNodes := clientDiagnosticsRulesShellQuote(nodesPath)
	curlScript := fmt.Sprintf(`#!/bin/sh
url=""
for arg in "$@"
do
  case "${arg}" in
    https://*)
      url="${arg}"
      ;;
  esac
done
if [ -n "${STUB_DIAGNOSTICS_ARGV_LOG:-}" ]
then
  {
    for arg in "$@"
    do
      printf '<%%s>' "${arg}"
    done
    printf '\n'
  } >> "${STUB_DIAGNOSTICS_ARGV_LOG}"
fi
if [ -n "${url}" ] && [ -n "${STUB_DIAGNOSTICS_BLOB_READY:-}" ]
then
  case "${url}" in
    https://*/v1/blobs/*)
      printf '{"vault_config":{"address":"https://vault.example:8200","auth_mount":"jwt","auth_role":"role","jwt_audience":"audience"}}\n200'
      exit 0
      ;;
  esac
fi
if [ -n "${url}" ] && [ -n "${STUB_DIAGNOSTICS_NOMAD_READY:-}" ]
then
  case "${url}" in
    */v1/status/leader)
      printf '"127.0.0.1:4647"'
      exit 0
      ;;
    */v1/acl/token/self)
      printf '{"AccessorID":"anonymous"}'
      exit 0
      ;;
    */v1/acl/policy/anonymous)
      printf '404'
      exit 0
      ;;
    */v1/agent/self)
      cat %s
      exit 0
      ;;
    */v1/nodes)
      cat %s
      exit 0
      ;;
  esac
fi
%s "$@"
stub_status=$?
for arg in "$@"
do
  case "${arg}" in
    https://*/v1/executions/*/status)
      if [ -n "${STUB_DIAGNOSTICS_FAIL_STATUS:-}" ]
      then
        printf 'curl: (7) Failed to connect to es.stub.test port 8445\n' >&2
        exit 7
      fi
      ;;
    https://*/v1/executions/*/logs)
      if [ -n "${STUB_DIAGNOSTICS_FAIL_LOGS:-}" ]
      then
        printf 'curl: (7) Failed to connect to es.stub.test port 8445\n' >&2
        exit 7
      fi
      ;;
  esac
done
exit "${stub_status}"
`, quotedAgentSelf, quotedNodes, stubCurl)
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte(curlScript), 0o700); err != nil {
		t.Fatal(err)
	}
	dockerScript := `#!/bin/sh
if [ -n "${STUB_DIAGNOSTICS_DOCKER_ARGS_LOG:-}" ]
then
  printf '%s\n' "$*" >> "${STUB_DIAGNOSTICS_DOCKER_ARGS_LOG}"
fi
if [ "$#" -ne 1 ] || [ "$1" != "info" ]
then
  printf 'docker stand-in: unexpected arguments: %s\n' "$*" >&2
  exit 2
fi
if [ -n "${STUB_DIAGNOSTICS_DOCKER_FAIL:-}" ]
then
  printf 'docker stand-in: daemon refused\n' >&2
  exit 1
fi
printf 'DOCKER-INFO-OK\n'
`
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(dockerScript), 0o700); err != nil {
		t.Fatal(err)
	}
	dateScript := `#!/bin/sh
if [ -n "${STUB_DIAGNOSTICS_DATE_FAIL:-}" ]
then
  printf 'date stand-in: refused\n' >&2
  exit 1
fi
if [ "$1" != "-u" ] || [ "$2" != "+%Y%m%dT%H%M%SZ" ]
then
  printf 'date stand-in: unexpected arguments: %s\n' "$*" >&2
  exit 2
fi
printf '20261224T000000Z\n'
`
	if err := os.WriteFile(filepath.Join(bin, "date"), []byte(dateScript), 0o700); err != nil {
		t.Fatal(err)
	}
	path := bin + string(os.PathListSeparator) + ws.bin + string(os.PathListSeparator) + os.Getenv("PATH")
	return clientDiagnosticsRulesStub{ws: ws, path: path}
}

func (s clientDiagnosticsRulesStub) clientDiagnosticsRulesEnv(extra map[string]string) map[string]string {
	values := map[string]string{}
	for name, value := range extra {
		values[name] = value
	}
	values["PATH"] = s.path
	return values
}

func (s clientDiagnosticsRulesStub) clientDiagnosticsRulesRun(t *testing.T, script string, args []string, extra map[string]string) clientScriptRun {
	t.Helper()
	return s.ws.run(t, "bash", script, args, s.clientDiagnosticsRulesEnv(extra))
}

func (s clientDiagnosticsRulesStub) clientDiagnosticsRulesCollect(
	t *testing.T,
	args []string,
	extra map[string]string,
) (clientScriptRun, string, clientDiagnosticsRulesBundle) {
	t.Helper()
	run := s.clientDiagnosticsRulesRun(t, "scripts/70_diagnostics.sh", args, extra)
	if run.exitCode != 0 {
		t.Fatalf("70_diagnostics exit %d, want 0:\n%s", run.exitCode, run.output)
	}
	bundleDir := clientDiagnosticsRulesOutputValue(t, run.output, "bundle_dir")
	bundle := clientDiagnosticsRulesReadBundle(t, bundleDir)
	return run, bundleDir, bundle
}

func (s clientDiagnosticsRulesStub) clientDiagnosticsRulesSummary(t *testing.T, arg string, extra map[string]string) clientScriptRun {
	t.Helper()
	args := []string{arg}
	return s.clientDiagnosticsRulesRun(t, "scripts/71_diagnostics_summary.sh", args, extra)
}

func clientDiagnosticsRulesOutputValue(t *testing.T, output string, key string) string {
	t.Helper()
	prefix := key + "="
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimPrefix(line, prefix)
		}
	}
	t.Fatalf("output lacks %s line:\n%s", key, output)
	return ""
}

func clientDiagnosticsRulesWriteFile(t *testing.T, path string, content string, mode os.FileMode) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func clientDiagnosticsRulesWriteJSON(t *testing.T, path string, value any) string {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return clientDiagnosticsRulesWriteFile(t, path, string(body)+"\n", 0o600)
}

func clientDiagnosticsRulesReadFile(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func clientDiagnosticsRulesReadBundle(t *testing.T, bundleDir string) clientDiagnosticsRulesBundle {
	t.Helper()
	var bundle clientDiagnosticsRulesBundle
	if err := json.Unmarshal([]byte(clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "bundle.json"))), &bundle); err != nil {
		t.Fatal(err)
	}
	return bundle
}

func clientDiagnosticsRulesWantComponents(t *testing.T, bundleDir string, bundle clientDiagnosticsRulesBundle, want []clientDiagnosticsRulesExpectedComponent) {
	t.Helper()
	if len(bundle.Components) != len(want) {
		t.Fatalf("components %+v, want %d rows", bundle.Components, len(want))
	}
	for index, expected := range want {
		got := bundle.Components[index]
		detail := ""
		if expected.detailRel != "" {
			detail = filepath.Join(bundleDir, expected.detailRel)
		}
		if got.Name != expected.name || got.Status != expected.status || got.Criticality != expected.criticality || got.Detail != detail {
			t.Errorf("component %d is %+v, want %+v detail %q", index, got, expected, detail)
		}
		if detail != "" {
			if _, err := os.Stat(detail); err != nil {
				t.Errorf("component %s detail %q: %v", got.Name, detail, err)
			}
		}
	}
}

func clientDiagnosticsRulesWantLines(t *testing.T, label string, got string, want []string) {
	t.Helper()
	gotLines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	if strings.Join(gotLines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("%s lines:\n  %s\nwant:\n  %s", label, strings.Join(gotLines, "\n  "), strings.Join(want, "\n  "))
	}
}

func clientDiagnosticsRulesMatrixPath() string {
	return repoPath(".runbooks/system/Governed Execution ES System Bring-Up.md")
}

func clientDiagnosticsRulesCopyLogs(t *testing.T, ws clientStubWorkspace) string {
	t.Helper()
	bringupDir := filepath.Join(ws.dir, "bringup")
	logsDir := filepath.Join(bringupDir, "logs")
	if err := os.MkdirAll(logsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, service := range []string{"ars", "egs", "ags", "es", "nomad"} {
		content := "LOG-" + service + "\n"
		clientDiagnosticsRulesWriteFile(t, filepath.Join(logsDir, service+".log"), content, 0o600)
	}
	return bringupDir
}

func TestDiagnosticsRulesCategoryBundlesHoldTheirOwnComponents(t *testing.T) {
	t.Parallel()
	matrix := clientDiagnosticsRulesMatrixPath()
	for _, tc := range []struct {
		name       string
		key        string
		category   string
		status     string
		components []clientDiagnosticsRulesExpectedComponent
		notes      []string
		checks     map[string][]string
		logs       []string
	}{
		{
			name:     "auth",
			key:      "auth",
			category: authCategory,
			status:   "complete",
			components: []clientDiagnosticsRulesExpectedComponent{
				{"log:ags", "collected", "optional", "logs/ags.log"},
				{"log:es", "collected", "optional", "logs/es.log"},
			},
			logs: []string{"ags", "es"},
		},
		{
			name:     "trust",
			key:      "trust",
			category: trustCategory,
			status:   "complete",
			components: []clientDiagnosticsRulesExpectedComponent{
				{"log:ags", "collected", "optional", "logs/ags.log"},
				{"log:egs", "collected", "optional", "logs/egs.log"},
				{"log:es", "collected", "optional", "logs/es.log"},
			},
			logs: []string{"ags", "egs", "es"},
		},
		{
			name:     "runtime-config",
			key:      "runtime-config",
			category: "runtime-config reference or blob failure",
			status:   "partial",
			components: []clientDiagnosticsRulesExpectedComponent{
				{"check:runtime-config-health", "failed", "critical", "checks/runtime-config-health-check.txt"},
				{"check:runtime-config-ref", "failed", "critical", "checks/runtime-config-ref.txt"},
				{"log:ars", "collected", "optional", "logs/ars.log"},
				{"log:es", "collected", "optional", "logs/es.log"},
			},
			checks: map[string][]string{
				"checks/runtime-config-health-check.txt": {"ARS_URL is required", "command_exit=1"},
				"checks/runtime-config-ref.txt":          {"ES_CONFIG is required", "command_exit=1"},
			},
			logs: []string{"ars", "es"},
		},
		{
			name:     "readiness",
			key:      "readiness",
			category: readinessCategory,
			status:   "partial",
			components: []clientDiagnosticsRulesExpectedComponent{
				{"check:bringup", "failed", "critical", "checks/bringup-check.txt"},
				{"log:ars", "collected", "optional", "logs/ars.log"},
				{"log:egs", "collected", "optional", "logs/egs.log"},
				{"log:ags", "collected", "optional", "logs/ags.log"},
				{"log:es", "collected", "optional", "logs/es.log"},
			},
			checks: map[string][]string{
				"checks/bringup-check.txt": {"ARS_URL is required", "command_exit=1"},
			},
			logs: []string{"ars", "egs", "ags", "es"},
		},
		{
			name:     "substrate",
			key:      "substrate",
			category: substrateCategory,
			status:   "partial",
			components: []clientDiagnosticsRulesExpectedComponent{
				{"check:full-health", "failed", "critical", "checks/full-health-check.txt"},
				{"check:es-submit-config", "failed", "critical", "checks/es-submit-config.txt"},
				{"check:nomad-readiness", "failed", "critical", "checks/nomad-readiness.txt"},
				{"check:docker-info", "collected", "critical", "checks/docker-info.txt"},
				{"log:nomad", "collected", "optional", "logs/nomad.log"},
				{"log:es", "collected", "optional", "logs/es.log"},
			},
			notes: []string{"note=Docker daemon logs are outside this repo and are not bundled here."},
			checks: map[string][]string{
				"checks/full-health-check.txt": {"ARS_URL is required", "command_exit=1"},
				"checks/es-submit-config.txt":  {"ES_CONFIG is required"},
				"checks/nomad-readiness.txt":   {"NOMAD_CACERT"},
				"checks/docker-info.txt":       {"DOCKER-INFO-OK"},
			},
			logs: []string{"nomad", "es"},
		},
		{
			name:     "execution",
			key:      "execution",
			category: "execution failure after successful submit",
			status:   "complete",
			components: []clientDiagnosticsRulesExpectedComponent{
				{"log:nomad", "collected", "optional", "logs/nomad.log"},
				{"log:es", "collected", "optional", "logs/es.log"},
			},
			notes: []string{"note=Add --run-id <run_id> to collect public ES status/logs output and retained staging inspection."},
			logs:  []string{"nomad", "es"},
		},
		{
			name:     "input",
			key:      "input",
			category: inputCategory,
			status:   "complete",
			components: []clientDiagnosticsRulesExpectedComponent{
				{"log:ags", "collected", "optional", "logs/ags.log"},
				{"log:es", "collected", "optional", "logs/es.log"},
			},
			logs: []string{"ags", "es"},
		},
		{
			name:     "policy",
			key:      "policy",
			category: policyRefusalCategory,
			status:   "complete",
			components: []clientDiagnosticsRulesExpectedComponent{
				{"log:es", "collected", "optional", "logs/es.log"},
			},
			notes: []string{"note=ES workload grant rules live in ES configuration at admission_policy.workload_grants; only the operator can add one."},
			logs:  []string{"es"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := newDiagnosticsRulesStub(t)
			bringupDir := clientDiagnosticsRulesCopyLogs(t, stub.ws)
			outputBase := filepath.Join(stub.ws.dir, "bundles")
			args := []string{"--category", tc.key, "--output-dir", outputBase}
			extra := map[string]string{
				"BRINGUP_DIR": bringupDir,
				"NOMAD_ADDR":  "https://nomad.stub.test:4646",
			}
			run, bundleDir, bundle := stub.clientDiagnosticsRulesCollect(t, args, extra)
			if base := filepath.Base(bundleDir); !strings.HasPrefix(base, tc.key+"-") {
				t.Errorf("bundle directory %q does not start with %s-", base, tc.key)
			}
			clientDiagnosticsRulesWantComponents(t, bundleDir, bundle, tc.components)
			summaryLines := []string{
				"bundle_dir=" + bundleDir,
				"troubleshooting_matrix=" + matrix,
				"category=" + tc.category,
				"category_key=" + tc.key,
				"category_bundle=" + tc.key,
			}
			summaryLines = append(summaryLines, tc.notes...)
			summaryLines = append(summaryLines, "bundle_status="+tc.status)
			clientDiagnosticsRulesWantLines(t, "summary.txt", clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "summary.txt")), summaryLines)
			if bundle.Category != tc.category || bundle.CategoryKey != tc.key || bundle.RunID != "" {
				t.Errorf("bundle.json fields category=%q key=%q run_id=%q", bundle.Category, bundle.CategoryKey, bundle.RunID)
			}
			if bundle.BundleStatus != tc.status || bundle.BundleDir != bundleDir || bundle.TroubleshootingMatrix != matrix {
				t.Errorf("bundle.json status=%q dir=%q matrix=%q", bundle.BundleStatus, bundle.BundleDir, bundle.TroubleshootingMatrix)
			}
			if bundle.SummaryPath != filepath.Join(bundleDir, "summary.txt") {
				t.Errorf("bundle.json summary_path %q", bundle.SummaryPath)
			}
			wantOutputLines := []string{
				"diagnostics bundle ready",
				"bundle_status=" + tc.status,
				"bundle_dir=" + bundleDir,
				"bundle_json=" + filepath.Join(bundleDir, "bundle.json"),
				"summary=" + filepath.Join(bundleDir, "summary.txt"),
				"troubleshooting_matrix=" + matrix,
				"summary_hint=scripts/71_diagnostics_summary.sh <bundle_dir|bundle.json>",
			}
			clientDiagnosticsRulesWantLines(t, "70_diagnostics output", run.output, wantOutputLines)
			for rel, substrings := range tc.checks {
				body := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, rel))
				for _, want := range substrings {
					if !strings.Contains(body, want) {
						t.Errorf("%s lacks %q:\n%s", rel, want, body)
					}
				}
			}
			logsDir := filepath.Join(bundleDir, "logs")
			entries, err := os.ReadDir(logsDir)
			if err != nil {
				t.Fatal(err)
			}
			var gotLogs []string
			for _, entry := range entries {
				gotLogs = append(gotLogs, strings.TrimSuffix(entry.Name(), ".log"))
			}
			sort.Strings(gotLogs)
			wantLogs := append([]string(nil), tc.logs...)
			sort.Strings(wantLogs)
			if strings.Join(gotLogs, ",") != strings.Join(wantLogs, ",") {
				t.Errorf("bundle logs %v, want %v", gotLogs, wantLogs)
			}
			for _, service := range tc.logs {
				content := clientDiagnosticsRulesReadFile(t, filepath.Join(logsDir, service+".log"))
				if content != "LOG-"+service+"\n" {
					t.Errorf("logs/%s.log content %q", service, content)
				}
			}
		})
	}
}

func TestDiagnosticsRulesFailedDockerInfoStillProducesBundle(t *testing.T) {
	t.Parallel()
	stub := newDiagnosticsRulesStub(t)
	bringupDir := clientDiagnosticsRulesCopyLogs(t, stub.ws)
	outputBase := filepath.Join(stub.ws.dir, "bundles")
	extra := map[string]string{
		"BRINGUP_DIR":                  bringupDir,
		"NOMAD_ADDR":                   "https://nomad.stub.test:4646",
		"STUB_DIAGNOSTICS_DOCKER_FAIL": "1",
	}
	run, bundleDir, bundle := stub.clientDiagnosticsRulesCollect(t, []string{"--category", "substrate", "--output-dir", outputBase}, extra)
	want := []clientDiagnosticsRulesExpectedComponent{
		{"check:full-health", "failed", "critical", "checks/full-health-check.txt"},
		{"check:es-submit-config", "failed", "critical", "checks/es-submit-config.txt"},
		{"check:nomad-readiness", "failed", "critical", "checks/nomad-readiness.txt"},
		{"check:docker-info", "failed", "critical", "checks/docker-info.txt"},
		{"log:nomad", "collected", "optional", "logs/nomad.log"},
		{"log:es", "collected", "optional", "logs/es.log"},
	}
	clientDiagnosticsRulesWantComponents(t, bundleDir, bundle, want)
	if body := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "checks/docker-info.txt")); !strings.Contains(body, "docker stand-in: daemon refused") {
		t.Errorf("docker-info check output lacks stand-in failure:\n%s", body)
	}
	if !strings.Contains(run.output, "bundle_status=partial") {
		t.Errorf("output lacks partial bundle status:\n%s", run.output)
	}
}

func TestDiagnosticsRulesReadinessBundleCanBeComplete(t *testing.T) {
	t.Parallel()
	stub := newDiagnosticsRulesStub(t)
	bringupDir := clientDiagnosticsRulesCopyLogs(t, stub.ws)
	configPath := clientDiagnosticsRulesWriteJSON(t, filepath.Join(stub.ws.dir, "es-health.json"), map[string]any{
		"runtime_config": map[string]any{
			"workload_zone_vault_config_ref": map[string]any{"digest": "sha256:4444444444444444444444444444444444444444444444444444444444444444"},
		},
	})
	outputBase := filepath.Join(stub.ws.dir, "bundles")
	extra := map[string]string{
		"BRINGUP_DIR":                 bringupDir,
		"BRINGUP_PROFILE":             "prepare-only",
		"ARS_URL":                     "https://ars.stub.test:8443",
		"EGS_URL":                     "https://egs.stub.test:8446",
		"ES_CONFIG":                   configPath,
		"STUB_DIAGNOSTICS_BLOB_READY": "1",
	}
	_, bundleDir, bundle := stub.clientDiagnosticsRulesCollect(t, []string{"--category", "readiness", "--output-dir", outputBase}, extra)
	want := []clientDiagnosticsRulesExpectedComponent{
		{"check:bringup", "collected", "critical", "checks/bringup-check.txt"},
		{"log:ars", "collected", "optional", "logs/ars.log"},
		{"log:egs", "collected", "optional", "logs/egs.log"},
		{"log:ags", "collected", "optional", "logs/ags.log"},
		{"log:es", "collected", "optional", "logs/es.log"},
	}
	clientDiagnosticsRulesWantComponents(t, bundleDir, bundle, want)
	if bundle.BundleStatus != "complete" {
		t.Errorf("readiness bundle status %q, want complete", bundle.BundleStatus)
	}
	check := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "checks/bringup-check.txt"))
	if !strings.Contains(check, "workload-zone vault blob:") || !strings.Contains(check, "ready=true") {
		t.Errorf("bringup check output lacks passing health lines:\n%s", check)
	}
}

func TestDiagnosticsRulesRuntimeConfigChecksReportTheirOutcomes(t *testing.T) {
	t.Parallel()
	t.Run("health_and_ref_collected", func(t *testing.T) {
		stub := newDiagnosticsRulesStub(t)
		bringupDir := clientDiagnosticsRulesCopyLogs(t, stub.ws)
		digest := "sha256:5555555555555555555555555555555555555555555555555555555555555555"
		configPath := clientDiagnosticsRulesWriteJSON(t, filepath.Join(stub.ws.dir, "es-runtime.json"), map[string]any{
			"runtime_config": map[string]any{
				"workload_zone_vault_config_ref": map[string]any{"digest": digest},
			},
		})
		extra := map[string]string{
			"BRINGUP_DIR":                 bringupDir,
			"ARS_URL":                     "https://ars.stub.test:8443",
			"EGS_URL":                     "https://egs.stub.test:8446",
			"ES_CONFIG":                   configPath,
			"NOMAD_ADDR":                  "https://nomad.stub.test:4646",
			"VERIFY_RUNTIME_CONFIG":       "0",
			"STUB_DIAGNOSTICS_BLOB_READY": "1",
		}
		args := []string{"--category", "runtime-config", "--output-dir", filepath.Join(stub.ws.dir, "bundles")}
		_, bundleDir, bundle := stub.clientDiagnosticsRulesCollect(t, args, extra)
		want := []clientDiagnosticsRulesExpectedComponent{
			{"check:runtime-config-health", "collected", "critical", "checks/runtime-config-health-check.txt"},
			{"check:runtime-config-ref", "collected", "critical", "checks/runtime-config-ref.txt"},
			{"log:ars", "collected", "optional", "logs/ars.log"},
			{"log:es", "collected", "optional", "logs/es.log"},
		}
		clientDiagnosticsRulesWantComponents(t, bundleDir, bundle, want)
		if bundle.BundleStatus != "complete" {
			t.Errorf("bundle status %q, want complete", bundle.BundleStatus)
		}
		health := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "checks/runtime-config-health-check.txt"))
		if !strings.Contains(health, "workload-zone vault blob:") {
			t.Errorf("health check output lacks blob readiness line:\n%s", health)
		}
		ref := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "checks/runtime-config-ref.txt"))
		if ref != "digest="+digest+"\n" {
			t.Errorf("runtime-config ref output %q, want digest line only", ref)
		}
	})
	t.Run("health_and_missing_digest_fail", func(t *testing.T) {
		stub := newDiagnosticsRulesStub(t)
		bringupDir := clientDiagnosticsRulesCopyLogs(t, stub.ws)
		configPath := clientDiagnosticsRulesWriteJSON(t, filepath.Join(stub.ws.dir, "es-nodigest.json"), map[string]any{
			"runtime_config": map[string]any{
				"workload_zone_vault_config_ref": map[string]any{},
			},
		})
		extra := map[string]string{
			"BRINGUP_DIR": bringupDir,
			"ES_CONFIG":   configPath,
		}
		args := []string{"--category", "runtime-config", "--output-dir", filepath.Join(stub.ws.dir, "bundles")}
		_, bundleDir, bundle := stub.clientDiagnosticsRulesCollect(t, args, extra)
		want := []clientDiagnosticsRulesExpectedComponent{
			{"check:runtime-config-health", "failed", "critical", "checks/runtime-config-health-check.txt"},
			{"check:runtime-config-ref", "failed", "critical", "checks/runtime-config-ref.txt"},
			{"log:ars", "collected", "optional", "logs/ars.log"},
			{"log:es", "collected", "optional", "logs/es.log"},
		}
		clientDiagnosticsRulesWantComponents(t, bundleDir, bundle, want)
		if bundle.BundleStatus != "partial" {
			t.Errorf("bundle status %q, want partial", bundle.BundleStatus)
		}
		health := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "checks/runtime-config-health-check.txt"))
		for _, text := range []string{"ARS_URL is required", "command_exit=1"} {
			if !strings.Contains(health, text) {
				t.Errorf("health failure output lacks %q:\n%s", text, health)
			}
		}
		ref := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "checks/runtime-config-ref.txt"))
		for _, text := range []string{"command_exit=1", "digest"} {
			if !strings.Contains(ref, text) {
				t.Errorf("failed ref output lacks %q:\n%s", text, ref)
			}
		}
	})
}

func TestDiagnosticsRulesRunBundleCollectsSignalsAndStaging(t *testing.T) {
	t.Parallel()
	stub := newDiagnosticsRulesStub(t)
	bringupDir := clientDiagnosticsRulesCopyLogs(t, stub.ws)
	stagingRoot := filepath.Join(stub.ws.dir, "es-stage")
	resultsRoot := filepath.Join(stub.ws.dir, "es-results")
	runID := "run-0123456789abcdef"
	runPath := filepath.Join(stagingRoot, runID)
	innerDir := filepath.Join(runPath, "b")
	if err := os.MkdirAll(innerDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(resultsRoot, runID), 0o700); err != nil {
		t.Fatal(err)
	}
	cTxt := clientDiagnosticsRulesWriteFile(t, filepath.Join(runPath, "c.txt"), "c\n", 0o600)
	aTxt := clientDiagnosticsRulesWriteFile(t, filepath.Join(runPath, "a.txt"), "a\n", 0o600)
	bInner := clientDiagnosticsRulesWriteFile(t, filepath.Join(innerDir, "inner.txt"), "inner\n", 0o600)
	resultFile := clientDiagnosticsRulesWriteFile(t, filepath.Join(resultsRoot, runID, "result.tar.gz"), "result\n", 0o600)
	esConfig := clientDiagnosticsRulesWriteJSON(t, filepath.Join(stub.ws.dir, "es-run.json"), map[string]any{
		"execution": map[string]any{
			"staging_root_dir": stagingRoot,
			"results_root_dir": resultsRoot,
		},
	})
	argvLog := filepath.Join(stub.ws.dir, "curl-argv.txt")
	resolve := "es.stub.test:8445:127.0.0.1"
	extra := map[string]string{
		"BRINGUP_DIR":               bringupDir,
		"ES_CONFIG":                 esConfig,
		"ES_RESOLVE":                resolve,
		"STUB_DIAGNOSTICS_ARGV_LOG": argvLog,
	}
	run, bundleDir, bundle := stub.clientDiagnosticsRulesCollect(t, []string{"--run-id", runID, "--output-dir", filepath.Join(stub.ws.dir, "bundles")}, extra)
	stub.ws.wantRequests(t, run, "GET /v1/executions/"+runID+"/status", "GET /v1/executions/"+runID+"/logs")
	stub.ws.wantRequestTimeLimits(t, run)
	want := []clientDiagnosticsRulesExpectedComponent{
		{"run:status", "collected", "critical", "run/status.json"},
		{"run:logs", "collected", "critical", "run/logs.txt"},
		{"run:staging", "collected", "optional", "run/staging-summary.txt"},
		{"run:staging-tree", "collected", "optional", "run/staging-tree.txt"},
		{"log:es", "collected", "optional", "logs/es.log"},
		{"log:nomad", "collected", "optional", "logs/nomad.log"},
	}
	clientDiagnosticsRulesWantComponents(t, bundleDir, bundle, want)
	if bundle.RunID != runID || bundle.BundleStatus != "complete" || bundle.Category != "" || bundle.CategoryKey != "" {
		t.Errorf("bundle.json fields %+v", bundle)
	}
	if bundle.BundleDir != bundleDir || bundle.SummaryPath != filepath.Join(bundleDir, "summary.txt") {
		t.Errorf("bundle.json paths %+v", bundle)
	}
	if bundle.TroubleshootingMatrix != clientDiagnosticsRulesMatrixPath() {
		t.Errorf("bundle.json paths %+v", bundle)
	}
	summaryLines := []string{
		"bundle_dir=" + bundleDir,
		"troubleshooting_matrix=" + clientDiagnosticsRulesMatrixPath(),
		"run_id=" + runID,
		"run_bundle=" + runID,
		"bundle_status=complete",
	}
	clientDiagnosticsRulesWantLines(t, "summary.txt", clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "summary.txt")), summaryLines)
	rawStatus := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "run/status.json"))
	if rawStatus != "{\"status\": \"terminal\", \"terminal\": true, \"exit_code\": 0}" {
		t.Errorf("run/status.json raw body %q", rawStatus)
	}
	if got := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "run/logs.txt")); got != "STUB-WORKLOAD-LOG\n" {
		t.Errorf("run/logs.txt raw body %q", got)
	}
	httpStatusPattern := regexp.MustCompile(`^[0-9]{3}$`)
	for _, rel := range []string{"run/status.http", "run/logs.http"} {
		body := strings.TrimSpace(clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, rel)))
		if body != "" && !httpStatusPattern.MatchString(body) {
			t.Errorf("%s holds %q, want a three-digit HTTP status", rel, body)
		}
	}
	stagingSummary := strings.Join([]string{
		"staging_root_dir=" + stagingRoot,
		"results_root_dir=" + resultsRoot,
		"run_path=" + runPath,
		"exists=true",
		"result_bundle=" + resultFile,
		"result_bundle_exists=true",
	}, "\n") + "\n"
	if got := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "run/staging-summary.txt")); got != stagingSummary {
		t.Errorf("staging-summary.txt:\n%s\nwant:\n%s", got, stagingSummary)
	}
	stagingTree := strings.Join([]string{runPath, aTxt, innerDir, bInner, cTxt}, "\n") + "\n"
	if got := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "run/staging-tree.txt")); got != stagingTree {
		t.Errorf("staging-tree.txt:\n%s\nwant:\n%s", got, stagingTree)
	}
	if got := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "logs/es.log")); got != "LOG-es\n" {
		t.Errorf("logs/es.log %q", got)
	}
	if got := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "logs/nomad.log")); got != "LOG-nomad\n" {
		t.Errorf("logs/nomad.log %q", got)
	}
	argv := clientDiagnosticsRulesReadFile(t, argvLog)
	statusLine := ""
	logsLine := ""
	for _, line := range strings.Split(argv, "\n") {
		if strings.Contains(line, "/v1/executions/"+runID+"/status") {
			statusLine = line
		}
		if strings.Contains(line, "/v1/executions/"+runID+"/logs") {
			logsLine = line
		}
	}
	for _, line := range []string{statusLine, logsLine} {
		if !strings.Contains(line, "<--resolve><"+resolve+">") {
			t.Errorf("request argv lacks ES_RESOLVE %q: %q", resolve, line)
		}
	}
	summary := stub.clientDiagnosticsRulesSummary(t, filepath.Join(bundleDir, "bundle.json"), nil)
	if summary.exitCode != 0 || len(summary.calls) != 0 {
		t.Fatalf("summary exit %d after requests %v:\n%s", summary.exitCode, stubCallPaths(summary.calls), summary.output)
	}
	for _, wantText := range []string{
		"Diagnostics bundle summary",
		"bundle_json=" + filepath.Join(bundleDir, "bundle.json"),
		"bundle_status=complete",
		"bundle_dir=" + bundleDir,
		"run_id=" + runID,
		"troubleshooting_matrix=" + clientDiagnosticsRulesMatrixPath(),
		"Collected signals:",
		"- run:status [collected] -> " + filepath.Join(bundleDir, "run/status.json"),
		"- run:staging-tree [collected] -> " + filepath.Join(bundleDir, "run/staging-tree.txt"),
	} {
		if !strings.Contains(summary.output, wantText) {
			t.Errorf("summary output lacks %q:\n%s", wantText, summary.output)
		}
	}
}

func TestDiagnosticsRulesRunBundleStagingVariants(t *testing.T) {
	t.Parallel()
	runID := "run-0123456789abcdef"
	t.Run("staging_without_results_root", func(t *testing.T) {
		stub := newDiagnosticsRulesStub(t)
		bringupDir := clientDiagnosticsRulesCopyLogs(t, stub.ws)
		stagingRoot := filepath.Join(stub.ws.dir, "es-stage")
		runPath := filepath.Join(stagingRoot, runID)
		if err := os.MkdirAll(runPath, 0o700); err != nil {
			t.Fatal(err)
		}
		entry := clientDiagnosticsRulesWriteFile(t, filepath.Join(runPath, "payload.bin"), "payload\n", 0o600)
		esConfig := clientDiagnosticsRulesWriteJSON(t, filepath.Join(stub.ws.dir, "es-run.json"), map[string]any{
			"execution": map[string]any{"staging_root_dir": stagingRoot},
		})
		extra := map[string]string{"BRINGUP_DIR": bringupDir, "ES_CONFIG": esConfig}
		_, bundleDir, bundle := stub.clientDiagnosticsRulesCollect(t, []string{"--run-id", runID, "--output-dir", filepath.Join(stub.ws.dir, "bundles")}, extra)
		want := []clientDiagnosticsRulesExpectedComponent{
			{"run:status", "collected", "critical", "run/status.json"},
			{"run:logs", "collected", "critical", "run/logs.txt"},
			{"run:staging", "collected", "optional", "run/staging-summary.txt"},
			{"run:staging-tree", "collected", "optional", "run/staging-tree.txt"},
			{"log:es", "collected", "optional", "logs/es.log"},
			{"log:nomad", "collected", "optional", "logs/nomad.log"},
		}
		clientDiagnosticsRulesWantComponents(t, bundleDir, bundle, want)
		stagingSummary := strings.Join([]string{
			"staging_root_dir=" + stagingRoot,
			"results_root_dir=",
			"run_path=" + runPath,
			"exists=true",
			"result_bundle=",
			"result_bundle_exists=false",
		}, "\n") + "\n"
		if got := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "run/staging-summary.txt")); got != stagingSummary {
			t.Errorf("staging-summary.txt:\n%s\nwant:\n%s", got, stagingSummary)
		}
		stagingTree := strings.Join([]string{runPath, entry}, "\n") + "\n"
		if got := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "run/staging-tree.txt")); got != stagingTree {
			t.Errorf("staging-tree.txt:\n%s\nwant:\n%s", got, stagingTree)
		}
	})
	t.Run("missing_staging_with_result_bundle", func(t *testing.T) {
		stub := newDiagnosticsRulesStub(t)
		bringupDir := clientDiagnosticsRulesCopyLogs(t, stub.ws)
		stagingRoot := filepath.Join(stub.ws.dir, "es-stage")
		resultsRoot := filepath.Join(stub.ws.dir, "es-results")
		if err := os.MkdirAll(stagingRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(resultsRoot, runID), 0o700); err != nil {
			t.Fatal(err)
		}
		resultFile := clientDiagnosticsRulesWriteFile(t, filepath.Join(resultsRoot, runID, "result.tar.gz"), "result\n", 0o600)
		esConfig := clientDiagnosticsRulesWriteJSON(t, filepath.Join(stub.ws.dir, "es-run.json"), map[string]any{
			"execution": map[string]any{
				"staging_root_dir": stagingRoot,
				"results_root_dir": resultsRoot,
			},
		})
		extra := map[string]string{"BRINGUP_DIR": bringupDir, "ES_CONFIG": esConfig}
		_, bundleDir, bundle := stub.clientDiagnosticsRulesCollect(t, []string{"--run-id", runID, "--output-dir", filepath.Join(stub.ws.dir, "bundles")}, extra)
		want := []clientDiagnosticsRulesExpectedComponent{
			{"run:status", "collected", "critical", "run/status.json"},
			{"run:logs", "collected", "critical", "run/logs.txt"},
			{"run:staging", "collected", "optional", "run/staging-summary.txt"},
			{"log:es", "collected", "optional", "logs/es.log"},
			{"log:nomad", "collected", "optional", "logs/nomad.log"},
		}
		clientDiagnosticsRulesWantComponents(t, bundleDir, bundle, want)
		stagingSummary := strings.Join([]string{
			"staging_root_dir=" + stagingRoot,
			"results_root_dir=" + resultsRoot,
			"run_path=" + filepath.Join(stagingRoot, runID),
			"exists=false",
			"result_bundle=" + resultFile,
			"result_bundle_exists=true",
		}, "\n") + "\n"
		if got := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "run/staging-summary.txt")); got != stagingSummary {
			t.Errorf("staging-summary.txt:\n%s\nwant:\n%s", got, stagingSummary)
		}
		if _, err := os.Stat(filepath.Join(bundleDir, "run/staging-tree.txt")); !os.IsNotExist(err) {
			t.Errorf("staging-tree.txt exists for a missing run staging, err %v", err)
		}
	})
	t.Run("missing_staging_root_setting", func(t *testing.T) {
		stub := newDiagnosticsRulesStub(t)
		bringupDir := clientDiagnosticsRulesCopyLogs(t, stub.ws)
		resultsRoot := filepath.Join(stub.ws.dir, "es-results")
		if err := os.MkdirAll(resultsRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		esConfig := clientDiagnosticsRulesWriteJSON(t, filepath.Join(stub.ws.dir, "es-run.json"), map[string]any{
			"execution": map[string]any{"results_root_dir": resultsRoot},
		})
		extra := map[string]string{"BRINGUP_DIR": bringupDir, "ES_CONFIG": esConfig}
		_, bundleDir, bundle := stub.clientDiagnosticsRulesCollect(t, []string{"--run-id", runID, "--output-dir", filepath.Join(stub.ws.dir, "bundles")}, extra)
		want := []clientDiagnosticsRulesExpectedComponent{
			{"run:status", "collected", "critical", "run/status.json"},
			{"run:logs", "collected", "critical", "run/logs.txt"},
			{"run:staging", "skipped", "optional", "run/staging-summary.txt"},
			{"log:es", "collected", "optional", "logs/es.log"},
			{"log:nomad", "collected", "optional", "logs/nomad.log"},
		}
		clientDiagnosticsRulesWantComponents(t, bundleDir, bundle, want)
		if bundle.BundleStatus != "complete" {
			t.Errorf("bundle status %q, want complete", bundle.BundleStatus)
		}
		body := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "run/staging-summary.txt"))
		if !strings.Contains(body, "command_exit=1") {
			t.Errorf("skipped staging summary lacks command_exit=1:\n%s", body)
		}
		if _, err := os.Stat(filepath.Join(bundleDir, "run/staging-tree.txt")); !os.IsNotExist(err) {
			t.Errorf("staging-tree.txt exists for skipped staging, err %v", err)
		}
	})
}

func TestDiagnosticsRulesRequestSettingsAreRequiredBeforeRequests(t *testing.T) {
	t.Parallel()
	runID := "run-0123456789abcdef"
	for _, tc := range []struct {
		name       string
		variable   string
		unreadable bool
	}{
		{name: "missing_es_url", variable: "ES_URL"},
		{name: "missing_ca_cert", variable: "CA_CERT"},
		{name: "missing_caller_cert", variable: "CALLER_CERT"},
		{name: "missing_caller_key", variable: "CALLER_KEY"},
		{name: "unreadable_ca_cert", variable: "CA_CERT", unreadable: true},
		{name: "unreadable_caller_cert", variable: "CALLER_CERT", unreadable: true},
		{name: "unreadable_caller_key", variable: "CALLER_KEY", unreadable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.unreadable && os.Geteuid() == 0 {
				t.Skip("unreadable file check needs a non-root test process")
			}
			stub := newDiagnosticsRulesStub(t)
			extra := map[string]string{
				"BRINGUP_DIR": filepath.Join(stub.ws.dir, "bringup"),
			}
			if tc.unreadable {
				path := clientDiagnosticsRulesWriteFile(t, filepath.Join(stub.ws.dir, "unreadable-"+tc.variable), "stand-in\n", 0o600)
				if err := os.Chmod(path, 0o000); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					_ = os.Chmod(path, 0o600)
				})
				extra[tc.variable] = path
			} else {
				extra[tc.variable] = ""
			}
			run, bundleDir, bundle := stub.clientDiagnosticsRulesCollect(t, []string{"--run-id", runID, "--output-dir", filepath.Join(stub.ws.dir, "bundles")}, extra)
			if len(run.calls) != 0 {
				t.Errorf("made requests %v before refusing", stubCallPaths(run.calls))
			}
			want := []clientDiagnosticsRulesExpectedComponent{
				{"run:status", "failed", "critical", "run/status.stderr"},
				{"run:logs", "failed", "critical", "run/logs.stderr"},
				{"run:staging", "skipped", "optional", "run/staging-summary.txt"},
				{"log:es", "skipped", "optional", "logs/es.log.missing"},
				{"log:nomad", "skipped", "optional", "logs/nomad.log.missing"},
			}
			clientDiagnosticsRulesWantComponents(t, bundleDir, bundle, want)
			if bundle.BundleStatus != "partial" {
				t.Errorf("bundle status %q, want partial", bundle.BundleStatus)
			}
			for _, rel := range []string{"run/status.stderr", "run/logs.stderr"} {
				body := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, rel))
				if !strings.Contains(body, tc.variable) {
					t.Errorf("%s lacks %s:\n%s", rel, tc.variable, body)
				}
			}
			for _, rel := range []string{"run/status.http", "run/logs.http"} {
				if _, err := os.Stat(filepath.Join(bundleDir, rel)); !os.IsNotExist(err) {
					t.Errorf("%s exists before any request, err %v", rel, err)
				}
			}
		})
	}
}

func TestDiagnosticsRulesBundleDoesNotCollectSecrets(t *testing.T) {
	t.Parallel()
	stub := newDiagnosticsRulesStub(t)
	bringupDir := clientDiagnosticsRulesCopyLogs(t, stub.ws)
	runID := "run-0123456789abcdef"
	const (
		configSecret  = "DIAGNOSTICS-RULES-SECRET-CONFIG"
		keySecret     = "DIAGNOSTICS-RULES-SECRET-KEY"
		certSecret    = "DIAGNOSTICS-RULES-SECRET-CERT"
		stagingSecret = "DIAGNOSTICS-RULES-SECRET-STAGING"
		resultSecret  = "DIAGNOSTICS-RULES-SECRET-RESULT"
	)
	if err := os.WriteFile(filepath.Join(stub.ws.dir, "caller-key.pem"), []byte(keySecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stub.ws.dir, "caller-cert.pem"), []byte(certSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stagingRoot := filepath.Join(stub.ws.dir, "es-stage")
	resultsRoot := filepath.Join(stub.ws.dir, "es-results")
	runPath := filepath.Join(stagingRoot, runID)
	if err := os.MkdirAll(runPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(resultsRoot, runID), 0o700); err != nil {
		t.Fatal(err)
	}
	clientDiagnosticsRulesWriteFile(t, filepath.Join(runPath, "secret.txt"), stagingSecret+"\n", 0o600)
	clientDiagnosticsRulesWriteFile(t, filepath.Join(resultsRoot, runID, "result.tar.gz"), resultSecret+"\n", 0o600)
	esConfig := clientDiagnosticsRulesWriteJSON(t, filepath.Join(stub.ws.dir, "es-secret.json"), map[string]any{
		"runtime_config": map[string]any{
			"workload_zone_vault_config_ref": map[string]any{
				"digest": "sha256:7777777777777777777777777777777777777777777777777777777777777777",
			},
		},
		"execution": map[string]any{
			"staging_root_dir": stagingRoot,
			"results_root_dir": resultsRoot,
		},
		"admission_policy": map[string]any{"workload_grants": map[string]any{"secret": configSecret}},
		"secret_field":     configSecret,
	})
	extra := map[string]string{
		"BRINGUP_DIR": bringupDir,
		"ES_CONFIG":   esConfig,
	}
	args := []string{"--category", "runtime-config", "--run-id", runID, "--output-dir", filepath.Join(stub.ws.dir, "bundles")}
	run, bundleDir, bundle := stub.clientDiagnosticsRulesCollect(t, args, extra)
	secrets := []string{configSecret, keySecret, certSecret, stagingSecret, resultSecret}
	if strings.Contains(run.output, configSecret) || strings.Contains(run.output, keySecret) || strings.Contains(run.output, certSecret) {
		t.Errorf("collector output leaked a secret:\n%s", run.output)
	}
	summary := stub.clientDiagnosticsRulesSummary(t, filepath.Join(bundleDir, "bundle.json"), nil)
	if summary.exitCode != 0 || len(summary.calls) != 0 {
		t.Fatalf("summary exit %d after requests %v:\n%s", summary.exitCode, stubCallPaths(summary.calls), summary.output)
	}
	for _, secret := range []string{configSecret, keySecret, certSecret, stagingSecret, resultSecret} {
		if strings.Contains(summary.output, secret) {
			t.Errorf("summary output leaked a secret %q:\n%s", secret, summary.output)
		}
	}
	err := filepath.WalkDir(bundleDir, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		body := clientDiagnosticsRulesReadFile(t, path)
		for _, secret := range secrets {
			if strings.Contains(body, secret) {
				t.Errorf("bundle file %s contains secret %q", path, secret)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if bundle.BundleStatus != "partial" {
		t.Errorf("bundle status %q, want partial", bundle.BundleStatus)
	}
	ref := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "checks/runtime-config-ref.txt"))
	if ref != "digest=sha256:7777777777777777777777777777777777777777777777777777777777777777\n" {
		t.Errorf("runtime-config ref output %q", ref)
	}
}

func TestDiagnosticsRulesLogsAreCopiedOrMarkedMissing(t *testing.T) {
	t.Parallel()
	stub := newDiagnosticsRulesStub(t)
	bringupDir := filepath.Join(stub.ws.dir, "bringup")
	logsDir := filepath.Join(bringupDir, "logs")
	if err := os.MkdirAll(logsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	clientDiagnosticsRulesWriteFile(t, filepath.Join(logsDir, "es.log"), "ES-BUNDLE-LOG\n", 0o600)
	if os.Geteuid() != 0 {
		agsPath := clientDiagnosticsRulesWriteFile(t, filepath.Join(logsDir, "ags.log"), "AGS-UNREADABLE\n", 0o600)
		if err := os.Chmod(agsPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = os.Chmod(agsPath, 0o600)
		})
	}
	args := []string{"--category", "trust", "--output-dir", filepath.Join(stub.ws.dir, "bundles")}
	_, bundleDir, bundle := stub.clientDiagnosticsRulesCollect(t, args, map[string]string{"BRINGUP_DIR": bringupDir})
	want := []clientDiagnosticsRulesExpectedComponent{
		{"log:ags", "skipped", "optional", "logs/ags.log.missing"},
		{"log:egs", "skipped", "optional", "logs/egs.log.missing"},
		{"log:es", "collected", "optional", "logs/es.log"},
	}
	clientDiagnosticsRulesWantComponents(t, bundleDir, bundle, want)
	if bundle.BundleStatus != "complete" {
		t.Errorf("bundle status %q, want complete", bundle.BundleStatus)
	}
	if got := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "logs/es.log")); got != "ES-BUNDLE-LOG\n" {
		t.Errorf("copied es.log content %q", got)
	}
	if _, err := os.Stat(filepath.Join(bundleDir, "logs/egs.log")); !os.IsNotExist(err) {
		t.Errorf("logs/egs.log exists for missing source, err %v", err)
	}
	egsMissing := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "logs/egs.log.missing"))
	if !strings.Contains(egsMissing, filepath.Join(logsDir, "egs.log")) {
		t.Errorf("missing marker lacks source path: %q", egsMissing)
	}
	agsMissing := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "logs/ags.log.missing"))
	if !strings.Contains(agsMissing, filepath.Join(logsDir, "ags.log")) {
		t.Errorf("missing log marker lacks source path: %q", agsMissing)
	}
}

func TestDiagnosticsRulesArgumentRefusalsWriteNothing(t *testing.T) {
	t.Parallel()
	stub := newDiagnosticsRulesStub(t)
	for _, tc := range []struct {
		name string
		args []string
		want []string
		help bool
	}{
		{name: "no_arguments", args: nil, want: []string{"either --category or --run-id is required", "Usage:"}},
		{name: "category_without_value", args: []string{"--category"}, want: []string{"--category requires a value", "Usage:"}},
		{name: "run_id_without_value", args: []string{"--run-id"}, want: []string{"--run-id requires a value", "Usage:"}},
		{name: "output_dir_without_value", args: []string{"--output-dir"}, want: []string{"--output-dir requires a value", "Usage:"}},
		{name: "unknown_option", args: []string{"--bogus"}, want: []string{"unknown argument: --bogus", "Usage:"}},
		{name: "unsupported_category", args: []string{"--category", "bogus"}, want: []string{"unsupported category: bogus", "Usage:"}},
		{
			name: "invalid_run_id",
			args: []string{"--run-id", "not-a-run-id"},
			want: []string{
				"diagnostics: failed",
				"failure category: invalid input",
				"RUN_ID must match run-<16 hex characters>: not-a-run-id",
			},
		},
		{name: "help_short", args: []string{"-h"}, want: []string{"Usage:", "scripts/70_diagnostics.sh"}, help: true},
		{name: "help_long", args: []string{"--help"}, want: []string{"Usage:", "scripts/70_diagnostics.sh"}, help: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := filepath.Join(t.TempDir(), "bundles")
			run := stub.clientDiagnosticsRulesRun(t, "scripts/70_diagnostics.sh", tc.args, map[string]string{"DIAGNOSTICS_OUTPUT_DIR": base})
			if tc.help {
				if run.exitCode != 0 {
					t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
				}
			} else if run.exitCode != 1 {
				t.Fatalf("exit code %d, want 1:\n%s", run.exitCode, run.output)
			}
			if len(run.calls) != 0 {
				t.Errorf("made requests %v for refused arguments", stubCallPaths(run.calls))
			}
			for _, want := range tc.want {
				if !strings.Contains(run.output, want) {
					t.Errorf("output lacks %q:\n%s", want, run.output)
				}
			}
			if _, err := os.Stat(base); !os.IsNotExist(err) {
				t.Errorf("output base %s was written for %s, err %v", base, tc.name, err)
			}
		})
	}
}

func TestDiagnosticsRulesOutputDirectoryDefaultsAndOverrides(t *testing.T) {
	t.Parallel()
	t.Run("env_and_flag_overrides", func(t *testing.T) {
		stub := newDiagnosticsRulesStub(t)
		envBase := filepath.Join(stub.ws.dir, "env-bundles")
		_, envBundleDir, _ := stub.clientDiagnosticsRulesCollect(t, []string{"--category", "input"}, map[string]string{"DIAGNOSTICS_OUTPUT_DIR": envBase})
		if filepath.Dir(envBundleDir) != envBase {
			t.Errorf("env override bundle parent %q, want %q", filepath.Dir(envBundleDir), envBase)
		}
		flagBase := filepath.Join(stub.ws.dir, "flag-bundles")
		flagArgs := []string{"--category", "input", "--output-dir", flagBase}
		_, flagBundleDir, _ := stub.clientDiagnosticsRulesCollect(t, flagArgs, map[string]string{"DIAGNOSTICS_OUTPUT_DIR": envBase})
		if filepath.Dir(flagBundleDir) != flagBase {
			t.Errorf("--output-dir bundle parent %q, want %q", filepath.Dir(flagBundleDir), flagBase)
		}
	})
	t.Run("two_runs_get_distinct_utf8_timestamped_bundles", func(t *testing.T) {
		stub := newDiagnosticsRulesStub(t)
		base := filepath.Join(stub.ws.dir, "bundles")
		args := []string{"--category", "input", "--output-dir", base}
		runOne, bundleOne, _ := stub.clientDiagnosticsRulesCollect(t, args, nil)
		runTwo, bundleTwo, _ := stub.clientDiagnosticsRulesCollect(t, args, nil)
		if bundleOne == bundleTwo {
			t.Errorf("two runs wrote the same bundle directory %q", bundleOne)
		}
		pattern := regexp.MustCompile(`^input-\d{8}T\d{6}Z-[A-Za-z0-9]{6}$`)
		for _, bundleDir := range []string{bundleOne, bundleTwo} {
			if !pattern.MatchString(filepath.Base(bundleDir)) {
				t.Errorf("bundle directory name %q does not match %s", filepath.Base(bundleDir), pattern)
			}
			oneDir := clientDiagnosticsRulesOutputValue(t, runOne.output, "bundle_dir")
			twoDir := clientDiagnosticsRulesOutputValue(t, runTwo.output, "bundle_dir")
			if oneDir == "" || twoDir == "" {
				t.Errorf("missing bundle_dir output")
			}
		}
	})
	t.Run("aborts_when_a_collection_step_fails", func(t *testing.T) {
		stub := newDiagnosticsRulesStub(t)
		base := filepath.Join(stub.ws.dir, "bundles")
		args := []string{"--category", "input", "--output-dir", base}
		extra := map[string]string{"STUB_DIAGNOSTICS_DATE_FAIL": "1"}
		run := stub.clientDiagnosticsRulesRun(t, "scripts/70_diagnostics.sh", args, extra)
		if run.exitCode == 0 {
			t.Errorf("exit code 0 after a failed step:\n%s", run.output)
		}
		if strings.Contains(run.output, "diagnostics bundle ready") {
			t.Errorf("reported a ready bundle after a failed step:\n%s", run.output)
		}
		if _, err := os.Stat(base); !os.IsNotExist(err) {
			t.Errorf("output base %s was written after a failed step, err %v", base, err)
		}
	})
	for _, category := range []string{"readiness", "runtime-config", "substrate"} {
		t.Run("writes_the_bundle_when_no_log_can_be_copied_after_the_checks_of_"+category, func(t *testing.T) {
			stub := newDiagnosticsRulesStub(t)
			writeExecutable(t, filepath.Join(stub.ws.dir, "rules-bin"), "cp", "#!/bin/sh\necho 'cp stand-in: no space left' >&2\nexit 1\n")
			args := []string{"--category", category, "--output-dir", filepath.Join(stub.ws.dir, "bundles")}
			extra := map[string]string{"BRINGUP_DIR": clientDiagnosticsRulesCopyLogs(t, stub.ws), "NOMAD_ADDR": "https://nomad.stub.test:4646"}
			run := stub.clientDiagnosticsRulesRun(t, "scripts/70_diagnostics.sh", args, extra)
			if run.exitCode != 0 || !strings.Contains(run.output, "diagnostics bundle ready") {
				t.Fatalf("exit code %d after a failed copy:\n%s", run.exitCode, run.output)
			}
			bundleDir := clientDiagnosticsRulesOutputValue(t, run.output, "bundle_dir")
			logs := 0
			for _, service := range []string{"ars", "egs", "ags", "es", "nomad"} {
				if !strings.Contains(readDiagnosticsBundleFile(t, bundleDir, "components.tsv"), "log:"+service+"\t") {
					continue
				}
				logs++
				if got := diagnosticsComponentStatus(t, bundleDir, "log:"+service); got != "failed" {
					t.Errorf("log:%s status %q, want failed", service, got)
				}
				note := readDiagnosticsBundleFile(t, bundleDir, "logs/"+service+".log.missing")
				if !strings.HasPrefix(note, "bring-up log could not be copied: ") {
					t.Errorf("logs/%s.log.missing is %q", service, note)
				}
			}
			if logs == 0 {
				t.Fatalf("the bundle of %s names no log:\n%s", category, run.output)
			}
		})
	}
	t.Run("refuses_output_base_that_is_a_file", func(t *testing.T) {
		stub := newDiagnosticsRulesStub(t)
		file := clientDiagnosticsRulesWriteFile(t, filepath.Join(stub.ws.dir, "not-a-dir"), "x\n", 0o600)
		run := stub.clientDiagnosticsRulesRun(t, "scripts/70_diagnostics.sh", []string{"--category", "input", "--output-dir", file}, nil)
		if run.exitCode == 0 {
			t.Errorf("exit code 0 when output base is a file:\n%s", run.output)
		}
		if strings.Contains(run.output, "diagnostics bundle ready") {
			t.Errorf("reported a ready bundle over a file:\n%s", run.output)
		}
	})
}

func TestDiagnosticsRulesOutputFolderTrustsSudoUserOwner(t *testing.T) {
	const python = `#!/bin/sh
PATH=${PATH#*:}
exec python3 -I -c '
import os, sys
code, folder, look = sys.stdin.read(), os.environ["FOLDER"], os.lstat
def with_owner(path, *rest, **more):
    info = look(path, *rest, **more)
    if os.fspath(path) == folder:
        values = list(info)
        values[4] = int(os.environ["OWNER"])
        return os.stat_result(tuple(values))
    return info
os.lstat = with_owner
exec(compile(code, "check", "exec"))
' "$3"
`
	dir := clientPrivateTempDir(t)
	bin := filepath.Join(dir, "bin")
	base := filepath.Join(dir, "base")
	if err := errors.Join(os.Mkdir(bin, 0o700), os.Mkdir(base, 0o700),
		os.WriteFile(filepath.Join(bin, "python3"), []byte(python), 0o700)); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("FOLDER", base)
	t.Setenv("OWNER", "65534")
	for _, tc := range []struct {
		name    string
		sudoUID string
		refused bool
	}{
		{name: "no SUDO_UID", refused: true},
		{name: "matching SUDO_UID", sudoUID: "65534"},
		{name: "non-numeric SUDO_UID", sudoUID: "not-a-number", refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SUDO_UID", tc.sudoUID)
			output, err := runClientFailuresFunction(t, "client_make_output_folder_or_die", "test", base, "run")
			if tc.refused {
				want := "is refused: " + base + " belongs to another account (uid 65534)"
				if err == nil || !strings.Contains(output, want) {
					t.Fatalf("output folder owner was accepted: %v\n%s", err, output)
				}
				return
			}
			if err != nil || filepath.Dir(output) != base {
				t.Fatalf("output folder was refused: %v\n%s", err, output)
			}
		})
	}
}

func TestDiagnosticsRulesSummaryRejectsBadUsageAndBrokenBundles(t *testing.T) {
	t.Parallel()
	stub := newDiagnosticsRulesStub(t)
	validDir := filepath.Join(stub.ws.dir, "valid-bundle")
	if err := os.Mkdir(validDir, 0o700); err != nil {
		t.Fatal(err)
	}
	clientDiagnosticsRulesWriteJSON(t, filepath.Join(validDir, "bundle.json"), map[string]any{"bundle_status": "complete"})
	t.Run("missing_bundle", func(t *testing.T) {
		missing := filepath.Join(stub.ws.dir, "no-such-bundle")
		run := stub.clientDiagnosticsRulesSummary(t, missing, nil)
		if run.exitCode != 1 {
			t.Fatalf("exit code %d, want 1:\n%s", run.exitCode, run.output)
		}
		if len(run.calls) != 0 {
			t.Errorf("summary made requests %v", stubCallPaths(run.calls))
		}
		for _, want := range []string{"bundle.json not found", "unable to read diagnostics bundle", "Usage:"} {
			if !strings.Contains(run.output, want) {
				t.Errorf("output lacks %q:\n%s", want, run.output)
			}
		}
		if strings.Contains(run.output, "Traceback") {
			t.Errorf("missing bundle printed a traceback:\n%s", run.output)
		}
	})
	t.Run("wrong_argument_count_and_help", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			args []string
			exit int
			want string
		}{
			{name: "no_args", args: nil, exit: 1, want: "Usage:"},
			{name: "two_args", args: []string{filepath.Join(validDir, "bundle.json"), "extra"}, exit: 1, want: "Usage:"},
			{name: "help_short", args: []string{"-h"}, exit: 0, want: "Usage:"},
			{name: "help_long", args: []string{"--help"}, exit: 0, want: "Usage:"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				run := stub.clientDiagnosticsRulesRun(t, "scripts/71_diagnostics_summary.sh", tc.args, nil)
				if run.exitCode != tc.exit {
					t.Fatalf("exit code %d, want %d:\n%s", run.exitCode, tc.exit, run.output)
				}
				if !strings.Contains(run.output, tc.want) {
					t.Errorf("output lacks %q:\n%s", tc.want, run.output)
				}
				if len(run.calls) != 0 {
					t.Errorf("summary made requests %v", stubCallPaths(run.calls))
				}
			})
		}
	})
	for _, tc := range []struct {
		name    string
		content string
	}{
		{name: "broken_json", content: "{not json\n"},
		{name: "json_list", content: "[]\n"},
		{name: "components_wrong_type", content: "{\"components\":\"oops\"}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(stub.ws.dir, tc.name)
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			path := clientDiagnosticsRulesWriteFile(t, filepath.Join(dir, "bundle.json"), tc.content, 0o600)
			run := stub.clientDiagnosticsRulesSummary(t, path, nil)
			if run.exitCode == 0 {
				t.Fatalf("exit code 0 for %s bundle.json:\n%s", tc.name, run.output)
			}
			if strings.Contains(run.output, "Diagnostics bundle summary") {
				t.Errorf("broken bundle printed a summary:\n%s", run.output)
			}
		})
	}
}

func TestDiagnosticsRulesSummaryRendersIncompleteBundleDefaults(t *testing.T) {
	t.Parallel()
	stub := newDiagnosticsRulesStub(t)
	t.Run("empty_object", func(t *testing.T) {
		dir := filepath.Join(stub.ws.dir, "empty-bundle")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		path := clientDiagnosticsRulesWriteJSON(t, filepath.Join(dir, "bundle.json"), map[string]any{})
		run := stub.clientDiagnosticsRulesSummary(t, path, nil)
		if run.exitCode != 0 || len(run.calls) != 0 {
			t.Fatalf("summary exit %d after requests %v:\n%s", run.exitCode, stubCallPaths(run.calls), run.output)
		}
		want := []string{
			"Diagnostics bundle summary",
			"bundle_json=" + path,
			"bundle_status=unknown",
			"bundle_dir=" + dir,
			"",
			"Use the troubleshooting matrix above as the source of truth for the next operator action.",
		}
		clientDiagnosticsRulesWantLines(t, "empty bundle summary", run.output, want)
	})
	t.Run("present_and_missing_fields", func(t *testing.T) {
		dir := filepath.Join(stub.ws.dir, "sparse-bundle")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		path := clientDiagnosticsRulesWriteJSON(t, filepath.Join(dir, "bundle.json"), map[string]any{
			"bundle_status": "   ",
			"bundle_dir":    "/custom/bundle",
			"category_key":  "input",
			"summary_path":  "/custom/summary.txt",
		})
		run := stub.clientDiagnosticsRulesSummary(t, path, nil)
		if run.exitCode != 0 || len(run.calls) != 0 {
			t.Fatalf("summary exit %d after requests %v:\n%s", run.exitCode, stubCallPaths(run.calls), run.output)
		}
		want := []string{
			"Diagnostics bundle summary",
			"bundle_json=" + path,
			"bundle_status=unknown",
			"bundle_dir=/custom/bundle",
			"",
			"Use the troubleshooting matrix above as the source of truth for the next operator action.",
		}
		clientDiagnosticsRulesWantLines(t, "sparse bundle summary", run.output, want)
	})
}

func TestDiagnosticsRulesSummaryClassifiesComponents(t *testing.T) {
	t.Parallel()
	stub := newDiagnosticsRulesStub(t)
	dir := filepath.Join(stub.ws.dir, "classified")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := clientDiagnosticsRulesWriteJSON(t, filepath.Join(dir, "bundle.json"), map[string]any{
		"bundle_status":          "partial",
		"bundle_dir":             "/custom/bundle",
		"category":               inputCategory,
		"category_key":           "input",
		"run_id":                 "run-0123456789abcdef",
		"troubleshooting_matrix": "/docs/matrix.md",
		"summary_path":           "/custom/bundle/summary.txt",
		"components": []map[string]any{
			{"name": "critical-failed", "status": "failed", "criticality": "critical", "detail": "d1"},
			{"name": "critical-collected", "status": "collected", "criticality": "critical"},
			{"name": "optional-skipped", "status": "skipped", "criticality": "optional", "detail": "d2"},
			{"name": "optional-collected", "status": "collected", "criticality": "optional"},
			{"name": "", "status": "", "criticality": "", "detail": ""},
		},
	})
	run := stub.clientDiagnosticsRulesSummary(t, path, nil)
	if run.exitCode != 0 || len(run.calls) != 0 {
		t.Fatalf("summary exit %d after requests %v:\n%s", run.exitCode, stubCallPaths(run.calls), run.output)
	}
	want := []string{
		"Diagnostics bundle summary",
		"bundle_json=" + path,
		"bundle_status=partial",
		"bundle_dir=/custom/bundle",
		"category=" + inputCategory,
		"run_id=run-0123456789abcdef",
		"troubleshooting_matrix=/docs/matrix.md",
		"",
		"Critical items needing attention:",
		"- critical-failed [failed] -> d1",
		"",
		"Collected signals:",
		"- critical-collected [collected]",
		"- optional-collected [collected]",
		"",
		"Optional items that were not collected:",
		"- optional-skipped [skipped] -> d2",
		"- unknown [unknown]",
		"",
		"Use the troubleshooting matrix above as the source of truth for the next operator action.",
	}
	clientDiagnosticsRulesWantLines(t, "classified summary", run.output, want)
	for _, name := range []string{"empty_sections_collected_only", "empty_sections_critical_only"} {
		t.Run(name, func(t *testing.T) {
			subDir := filepath.Join(stub.ws.dir, name)
			if err := os.Mkdir(subDir, 0o700); err != nil {
				t.Fatal(err)
			}
			var components []map[string]any
			var wantLines []string
			if name == "empty_sections_collected_only" {
				components = []map[string]any{{"name": "ok", "status": "collected", "criticality": "optional"}}
				wantLines = []string{
					"Diagnostics bundle summary",
					"bundle_json=" + filepath.Join(subDir, "bundle.json"),
					"bundle_status=complete",
					"bundle_dir=" + subDir,
					"",
					"Collected signals:",
					"- ok [collected]",
					"",
					"Use the troubleshooting matrix above as the source of truth for the next operator action.",
				}
			} else {
				components = []map[string]any{{"name": "bad", "status": "failed", "criticality": "critical"}}
				wantLines = []string{
					"Diagnostics bundle summary",
					"bundle_json=" + filepath.Join(subDir, "bundle.json"),
					"bundle_status=complete",
					"bundle_dir=" + subDir,
					"",
					"Critical items needing attention:",
					"- bad [failed]",
					"",
					"Use the troubleshooting matrix above as the source of truth for the next operator action.",
				}
			}
			subPath := clientDiagnosticsRulesWriteJSON(t, filepath.Join(subDir, "bundle.json"), map[string]any{
				"bundle_status": "complete",
				"bundle_dir":    subDir,
				"components":    components,
			})
			subRun := stub.clientDiagnosticsRulesSummary(t, subPath, nil)
			if subRun.exitCode != 0 || len(subRun.calls) != 0 {
				t.Fatalf("summary exit %d after requests %v:\n%s", subRun.exitCode, stubCallPaths(subRun.calls), subRun.output)
			}
			clientDiagnosticsRulesWantLines(t, name, subRun.output, wantLines)
		})
	}
}

func TestDiagnosticsRulesCombinedCategoryAndRunBundle(t *testing.T) {
	t.Parallel()
	stub := newDiagnosticsRulesStub(t)
	bringupDir := clientDiagnosticsRulesCopyLogs(t, stub.ws)
	runID := "run-0123456789abcdef"
	outputBase := filepath.Join(stub.ws.dir, "bundles")
	extra := map[string]string{"BRINGUP_DIR": bringupDir}
	run, bundleDir, bundle := stub.clientDiagnosticsRulesCollect(t, []string{"--category", "policy", "--run-id", runID, "--output-dir", outputBase}, extra)
	stub.ws.wantRequests(t, run, "GET /v1/executions/"+runID+"/status", "GET /v1/executions/"+runID+"/logs")
	if base := filepath.Base(bundleDir); !strings.HasPrefix(base, "policy-"+runID+"-") {
		t.Errorf("combined bundle directory %q lacks policy-run id prefix", base)
	}
	want := []clientDiagnosticsRulesExpectedComponent{
		{"log:es", "collected", "optional", "logs/es.log"},
		{"run:status", "collected", "critical", "run/status.json"},
		{"run:logs", "collected", "critical", "run/logs.txt"},
		{"run:staging", "skipped", "optional", "run/staging-summary.txt"},
		{"log:es", "collected", "optional", "logs/es.log"},
		{"log:nomad", "collected", "optional", "logs/nomad.log"},
	}
	clientDiagnosticsRulesWantComponents(t, bundleDir, bundle, want)
	if bundle.Category != policyRefusalCategory || bundle.CategoryKey != "policy" || bundle.RunID != runID || bundle.BundleStatus != "complete" {
		t.Errorf("combined bundle.json %+v", bundle)
	}
	summaryLines := []string{
		"bundle_dir=" + bundleDir,
		"troubleshooting_matrix=" + clientDiagnosticsRulesMatrixPath(),
		"category=" + policyRefusalCategory,
		"category_key=policy",
		"run_id=" + runID,
		"category_bundle=policy",
		"note=ES workload grant rules live in ES configuration at admission_policy.workload_grants; only the operator can add one.",
		"run_bundle=" + runID,
		"bundle_status=complete",
	}
	clientDiagnosticsRulesWantLines(t, "summary.txt", clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "summary.txt")), summaryLines)
}

func TestDiagnosticsRulesSubmitConfigCheckOutcomes(t *testing.T) {
	t.Parallel()
	t.Run("valid_config_collected", func(t *testing.T) {
		stub := newDiagnosticsRulesStub(t)
		bringupDir := clientDiagnosticsRulesCopyLogs(t, stub.ws)
		stagingRoot := filepath.Join(stub.ws.dir, "stage")
		resultsRoot := filepath.Join(stub.ws.dir, "results")
		if err := os.MkdirAll(stagingRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(resultsRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		tokenFile := clientDiagnosticsRulesWriteFile(t, filepath.Join(stub.ws.dir, "nomad-token"), "token\n", 0o600)
		socketDir, err := os.MkdirTemp("", "esdiag-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = os.RemoveAll(socketDir)
		})
		socketPath := filepath.Join(socketDir, "agent.sock")
		listener, err := net.Listen("unix", socketPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = listener.Close()
		})
		const secret = "DIAGNOSTICS-RULES-SUBMIT-SECRET"
		configPath := clientDiagnosticsRulesWriteJSON(t, filepath.Join(stub.ws.dir, "es-submit.json"), map[string]any{
			"nomad": map[string]any{
				"base_url":           "https://nomad.stub.test:4646",
				"server_name":        "nomad.stub.test",
				"root_ca_file":       filepath.Join(stub.ws.dir, "ca.pem"),
				"server_spki_sha256": "sha256:8888888888888888888888888888888888888888888888888888888888888888",
				"datacenter":         "dc1",
				"token_file":         tokenFile,
			},
			"execution": map[string]any{
				"staging_root_dir":               stagingRoot,
				"results_root_dir":               resultsRoot,
				"base_image":                     "example.invalid/es:test",
				"runtime_support_binary":         "/bin/true",
				"spire_workload_api_socket_path": socketPath,
			},
			"secret_field": secret,
		})
		extra := map[string]string{"BRINGUP_DIR": bringupDir, "NOMAD_ADDR": "https://nomad.stub.test:4646", "ES_CONFIG": configPath}
		args := []string{"--category", "substrate", "--output-dir", filepath.Join(stub.ws.dir, "bundles")}
		_, bundleDir, bundle := stub.clientDiagnosticsRulesCollect(t, args, extra)
		if len(bundle.Components) < 2 {
			t.Fatalf("substrate components %+v", bundle.Components)
		}
		component := bundle.Components[1]
		if component.Name != "check:es-submit-config" || component.Status != "collected" || component.Criticality != "critical" {
			t.Errorf("es-submit-config component %+v, want collected critical", component)
		}
		body := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "checks/es-submit-config.txt"))
		if !strings.Contains(body, "datacenter=dc1") || !strings.Contains(body, "ready=true") {
			t.Errorf("submit config output lacks summary fields:\n%s", body)
		}
		if strings.Contains(body, secret) {
			t.Errorf("submit config output leaked config secret:\n%s", body)
		}
	})
}

func TestDiagnosticsRulesFullHealthCheckUsesFullProfile(t *testing.T) {
	t.Parallel()
	t.Run("missing_nomad_ca_full_profile_stops_before_blob", func(t *testing.T) {
		stub := newDiagnosticsRulesStub(t)
		bringupDir := clientDiagnosticsRulesCopyLogs(t, stub.ws)
		stagingRoot := filepath.Join(stub.ws.dir, "stage")
		resultsRoot := filepath.Join(stub.ws.dir, "results")
		if err := os.MkdirAll(stagingRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(resultsRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		configPath := clientDiagnosticsRulesWriteJSON(t, filepath.Join(stub.ws.dir, "es.json"), map[string]any{
			"runtime_config": map[string]any{
				"workload_zone_vault_config_ref": map[string]any{"digest": "sha256:9999999999999999999999999999999999999999999999999999999999999999"},
			},
			"execution": map[string]any{"staging_root_dir": stagingRoot, "results_root_dir": resultsRoot},
		})
		extra := map[string]string{
			"BRINGUP_DIR":                 bringupDir,
			"ARS_URL":                     "https://ars.stub.test:8443",
			"EGS_URL":                     "https://egs.stub.test:8446",
			"ES_CONFIG":                   configPath,
			"NOMAD_ADDR":                  "https://nomad.stub.test:4646",
			"STUB_DIAGNOSTICS_BLOB_READY": "1",
		}
		_, bundleDir, _ := stub.clientDiagnosticsRulesCollect(t, []string{"--category", "substrate", "--output-dir", filepath.Join(stub.ws.dir, "bundles")}, extra)
		body := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "checks/full-health-check.txt"))
		if strings.Contains(body, "workload-zone vault blob") {
			t.Errorf("full health check reached vault blob without complete Nomad env:\n%s", body)
		}
	})
	t.Run("with_nomad_env_full_profile_checks_blob", func(t *testing.T) {
		stub := newDiagnosticsRulesStub(t)
		bringupDir := clientDiagnosticsRulesCopyLogs(t, stub.ws)
		stagingRoot := filepath.Join(stub.ws.dir, "stage")
		resultsRoot := filepath.Join(stub.ws.dir, "results")
		if err := os.MkdirAll(stagingRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(resultsRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		nomadCACert := clientDiagnosticsRulesWriteFile(t, filepath.Join(stub.ws.dir, "nomad-ca.pem"), "stand-in-ca\n", 0o600)
		tokenFile := clientDiagnosticsRulesWriteFile(t, filepath.Join(stub.ws.dir, "nomad-token"), "token\n", 0o600)
		configPath := clientDiagnosticsRulesWriteJSON(t, filepath.Join(stub.ws.dir, "es.json"), map[string]any{
			"runtime_config": map[string]any{
				"workload_zone_vault_config_ref": map[string]any{"digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
			},
			"execution": map[string]any{"staging_root_dir": stagingRoot, "results_root_dir": resultsRoot},
		})
		extra := map[string]string{
			"BRINGUP_DIR":      bringupDir,
			"ARS_URL":          "https://ars.stub.test:8443",
			"EGS_URL":          "https://egs.stub.test:8446",
			"ES_CONFIG":        configPath,
			"NOMAD_ADDR":       "https://nomad.stub.test:4646",
			"NOMAD_CACERT":     nomadCACert,
			"NOMAD_TOKEN_FILE": tokenFile,
		}
		_, bundleDir, _ := stub.clientDiagnosticsRulesCollect(t, []string{"--category", "substrate", "--output-dir", filepath.Join(stub.ws.dir, "bundles")}, extra)
		body := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "checks/full-health-check.txt"))
		if !strings.Contains(body, "workload-zone vault blob read failed") {
			t.Errorf("full health check did not verify the runtime-config blob:\n%s", body)
		}
		if strings.Contains(body, "prepare-ready: skipped (VERIFY_RUNTIME_CONFIG=0") {
			t.Errorf("full health check skipped runtime-config verification:\n%s", body)
		}
	})
}

func (s clientDiagnosticsRulesStub) clientDiagnosticsRulesRunScriptPath(
	t *testing.T,
	scriptPath string,
	args []string,
	extra map[string]string,
) clientScriptRun {
	t.Helper()
	if err := os.WriteFile(s.ws.log, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", append([]string{scriptPath}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = s.ws.env(s.clientDiagnosticsRulesEnv(extra))
	output, err := cmd.CombinedOutput()
	run := clientScriptRun{output: string(output)}
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run %s: %v", scriptPath, err)
		}
		run.exitCode = exitErr.ExitCode()
	}
	run.calls = readStubCurlCalls(t, s.ws.log)
	return run
}

type clientDiagnosticsRulesTLSFixture struct {
	url    string
	caPath string
	pin    string
}

func clientDiagnosticsRulesWritePEM(t *testing.T, path string, blockType string, der []byte, mode os.FileMode) {
	t.Helper()
	body := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	if err := os.WriteFile(path, body, mode); err != nil {
		t.Fatal(err)
	}
}

func newClientDiagnosticsRulesTLSFixture(t *testing.T) clientDiagnosticsRulesTLSFixture {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Diagnostics Rules CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	clientDiagnosticsRulesWritePEM(t, caPath, "CERTIFICATE", caDER, 0o600)
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "nomad.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"nomad.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	serverCert, err := x509.ParseCertificate(serverDER)
	if err != nil {
		t.Fatal(err)
	}
	serverKeyDER, err := x509.MarshalECPrivateKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(serverCert.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(spki)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: serverKeyDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsListener := tls.NewListener(listener, &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS13,
	})
	nodeDetail := `{"Attributes":{"cpu.totalcompute":"4000"},` +
		`"Drivers":{"docker":{"Healthy":true}},` +
		`"NodeResources":{"Networks":[{"Mode":"host"}]}}`
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/node/node-1" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(nodeDetail))
	})}
	go func() {
		_ = server.Serve(tlsListener)
	}()
	t.Cleanup(func() {
		_ = server.Close()
	})
	addr := listener.Addr().(*net.TCPAddr)
	return clientDiagnosticsRulesTLSFixture{
		url:    fmt.Sprintf("https://127.0.0.1:%d", addr.Port),
		caPath: caPath,
		pin:    hex.EncodeToString(sum[:]),
	}
}

func TestDiagnosticsRulesDefaultBringupDirIsRead(t *testing.T) {
	t.Parallel()
	stub := newDiagnosticsRulesStub(t)
	root := t.TempDir()
	scriptsLink := filepath.Join(root, "scripts")
	if err := os.Symlink(repoPath("scripts"), scriptsLink); err != nil {
		t.Fatal(err)
	}
	logsDir := filepath.Join(root, ".tmp", "bringup", "logs")
	if err := os.MkdirAll(logsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	clientDiagnosticsRulesWriteFile(t, filepath.Join(logsDir, "es.log"), "DEFAULT-BRINGUP-LOG\n", 0o600)
	args := []string{"--category", "policy", "--output-dir", filepath.Join(stub.ws.dir, "bundles")}
	scriptPath := filepath.Join(scriptsLink, "70_diagnostics.sh")
	run := stub.clientDiagnosticsRulesRunScriptPath(t, scriptPath, args, nil)
	if run.exitCode != 0 {
		t.Fatalf("70_diagnostics exit %d, want 0:\n%s", run.exitCode, run.output)
	}
	bundleDir := clientDiagnosticsRulesOutputValue(t, run.output, "bundle_dir")
	bundle := clientDiagnosticsRulesReadBundle(t, bundleDir)
	want := []clientDiagnosticsRulesExpectedComponent{
		{"log:es", "collected", "optional", "logs/es.log"},
	}
	clientDiagnosticsRulesWantComponents(t, bundleDir, bundle, want)
	body := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "logs/es.log"))
	if body != "DEFAULT-BRINGUP-LOG\n" {
		t.Errorf("copied default bring-up log %q", body)
	}
}

func TestDiagnosticsRulesSubstrateBundleCanBeComplete(t *testing.T) {
	t.Parallel()
	fixture := newClientDiagnosticsRulesTLSFixture(t)
	stub := newDiagnosticsRulesStub(t)
	bringupDir := clientDiagnosticsRulesCopyLogs(t, stub.ws)
	stagingRoot := filepath.Join(stub.ws.dir, "stage")
	resultsRoot := filepath.Join(stub.ws.dir, "results")
	if err := os.MkdirAll(stagingRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(resultsRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	tokenFile := clientDiagnosticsRulesWriteFile(t, filepath.Join(stub.ws.dir, "nomad-token"), "11111111-1111-1111-1111-111111111111\n", 0o600)
	socketDir, err := os.MkdirTemp("", "esdiag-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(socketDir)
	})
	socketPath := filepath.Join(socketDir, "agent.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = listener.Close()
	})
	configPath := clientDiagnosticsRulesWriteJSON(t, filepath.Join(stub.ws.dir, "es-substrate.json"), map[string]any{
		"nomad": map[string]any{
			"base_url":           fixture.url,
			"server_name":        "nomad.test",
			"root_ca_file":       fixture.caPath,
			"server_spki_sha256": fixture.pin,
			"datacenter":         "dc1",
			"token_file":         tokenFile,
		},
		"execution": map[string]any{
			"staging_root_dir":               stagingRoot,
			"results_root_dir":               resultsRoot,
			"base_image":                     "example.invalid/es:test",
			"runtime_support_binary":         "/bin/true",
			"spire_workload_api_socket_path": socketPath,
		},
		"runtime_config": map[string]any{
			"workload_zone_vault_config_ref": map[string]any{
				"digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			},
		},
	})
	extra := map[string]string{
		"BRINGUP_DIR":                  bringupDir,
		"ARS_URL":                      fixture.url,
		"EGS_URL":                      fixture.url,
		"AGS_URL":                      fixture.url,
		"ES_URL":                       fixture.url,
		"ES_CONFIG":                    configPath,
		"NOMAD_ADDR":                   fixture.url,
		"NOMAD_CACERT":                 fixture.caPath,
		"BRINGUP_PROFILE":              "prepare-only",
		"VERIFY_RUNTIME_CONFIG":        "0",
		"NOMAD_TOKEN_FILE":             tokenFile,
		"STUB_DIAGNOSTICS_BLOB_READY":  "1",
		"STUB_DIAGNOSTICS_NOMAD_READY": "1",
	}
	args := []string{"--category", "substrate", "--output-dir", filepath.Join(stub.ws.dir, "bundles")}
	_, bundleDir, bundle := stub.clientDiagnosticsRulesCollect(t, args, extra)
	want := []clientDiagnosticsRulesExpectedComponent{
		{"check:full-health", "collected", "critical", "checks/full-health-check.txt"},
		{"check:es-submit-config", "collected", "critical", "checks/es-submit-config.txt"},
		{"check:nomad-readiness", "collected", "critical", "checks/nomad-readiness.txt"},
		{"check:docker-info", "collected", "critical", "checks/docker-info.txt"},
		{"log:nomad", "collected", "optional", "logs/nomad.log"},
		{"log:es", "collected", "optional", "logs/es.log"},
	}
	clientDiagnosticsRulesWantComponents(t, bundleDir, bundle, want)
	if bundle.BundleStatus != "complete" {
		t.Errorf("bundle status %q, want complete", bundle.BundleStatus)
	}
	fullHealth := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "checks/full-health-check.txt"))
	for _, text := range []string{"workload-zone vault blob:", "submit-ready: true"} {
		if !strings.Contains(fullHealth, text) {
			t.Errorf("full health output lacks %q:\n%s", text, fullHealth)
		}
	}
	nomadReadiness := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "checks/nomad-readiness.txt"))
	for _, text := range []string{"mode=non-dev", "schedulable_nodes=1"} {
		if !strings.Contains(nomadReadiness, text) {
			t.Errorf("nomad readiness output lacks %q:\n%s", text, nomadReadiness)
		}
	}
	walked := filepath.WalkDir(bundleDir, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() {
			return walkErr
		}
		if strings.Contains(clientDiagnosticsRulesReadFile(t, path), "11111111-1111-1111-1111-111111111111") {
			t.Errorf("bundle file %s holds the Nomad token", path)
		}
		return nil
	})
	if walked != nil {
		t.Fatal(walked)
	}
	submitConfig := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, "checks/es-submit-config.txt"))
	if !strings.Contains(submitConfig, "ready=true") {
		t.Errorf("submit config output lacks ready=true:\n%s", submitConfig)
	}
}

func TestDiagnosticsRulesRunBundleReportsTemporaryFileFailure(t *testing.T) {
	t.Parallel()
	stub := newDiagnosticsRulesStub(t)
	runID := "run-0123456789abcdef"
	missingTMP := filepath.Join(stub.ws.dir, "missing-tmp")
	extra := map[string]string{
		"TMPDIR":      missingTMP,
		"BRINGUP_DIR": filepath.Join(stub.ws.dir, "bringup"),
	}
	args := []string{"--run-id", runID, "--output-dir", filepath.Join(stub.ws.dir, "bundles")}
	run, bundleDir, bundle := stub.clientDiagnosticsRulesCollect(t, args, extra)
	if len(run.calls) != 0 {
		t.Errorf("made requests %v before the status mktemp failure", stubCallPaths(run.calls))
	}
	message := "client_run_request: cannot create a temporary file in " + missingTMP
	if strings.Count(run.output, message) != 2 {
		t.Errorf("output lacks two mktemp refusals %q:\n%s", message, run.output)
	}
	want := []clientDiagnosticsRulesExpectedComponent{
		{"run:status", "failed", "critical", "run/status.stderr"},
		{"run:logs", "failed", "critical", "run/logs.stderr"},
		{"run:staging", "skipped", "optional", "run/staging-summary.txt"},
		{"log:es", "skipped", "optional", "logs/es.log.missing"},
		{"log:nomad", "skipped", "optional", "logs/nomad.log.missing"},
	}
	clientDiagnosticsRulesWantComponents(t, bundleDir, bundle, want)
	if bundle.BundleStatus != "partial" {
		t.Errorf("bundle status %q, want partial", bundle.BundleStatus)
	}
	for _, rel := range []string{"run/status.stderr", "run/logs.stderr"} {
		body := clientDiagnosticsRulesReadFile(t, filepath.Join(bundleDir, rel))
		if !strings.Contains(body, "curl_exit=125") {
			t.Errorf("%s lacks curl_exit=125:\n%s", rel, body)
		}
	}
	for _, rel := range []string{"run/status.http", "run/logs.http"} {
		if _, err := os.Stat(filepath.Join(bundleDir, rel)); !os.IsNotExist(err) {
			t.Errorf("%s exists after mktemp failure, err %v", rel, err)
		}
	}
	if _, err := os.Stat(missingTMP); !os.IsNotExist(err) {
		t.Errorf("missing TMPDIR %s was created, err %v", missingTMP, err)
	}
}
