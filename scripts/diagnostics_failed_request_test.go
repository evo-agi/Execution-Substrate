package scripts_test

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func diagnosticsBundleDirFromOutput(t *testing.T, output string) string {
	t.Helper()
	for _, line := range strings.Split(output, "\n") {
		if value, ok := strings.CutPrefix(line, "bundle_dir="); ok {
			return value
		}
	}
	t.Fatalf("output has no bundle_dir line:\n%s", output)
	return ""
}

func readDiagnosticsBundleFile(t *testing.T, bundleDir string, rel string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(bundleDir, rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(body)
}

func diagnosticsComponentStatus(t *testing.T, bundleDir string, name string) string {
	t.Helper()
	text := readDiagnosticsBundleFile(t, bundleDir, "components.tsv")
	for _, line := range strings.Split(text, "\n") {
		fields := strings.SplitN(line, "\t", 4)
		if len(fields) == 4 && fields[0] == name {
			return fields[1]
		}
	}
	t.Fatalf("bundle has no component %q:\n%s", name, text)
	return ""
}

func installDiagnosticsStandIns(t *testing.T, ws clientStubWorkspace) {
	t.Helper()
	writeExecutable(t, ws.bin, "docker",
		"#!/bin/sh\nprintf 'docker %s\\n' \"$*\" >> \"${STUB_DOCKER_LOG}\"\nprintf 'docker-stand-in %s\\n' \"$*\"\nexit 0\n")
	writeExecutable(t, ws.bin, "nomad",
		"#!/bin/sh\nprintf 'nomad %s\\n' \"$*\" >> \"${STUB_NOMAD_LOG}\"\nexit 0\n")
}

func writeDiagnosticsESConfig(t *testing.T, ws clientStubWorkspace, stagingDir string, resultsDir string) string {
	t.Helper()
	config := map[string]any{
		"execution": map[string]any{
			"staging_root_dir": stagingDir,
			"results_root_dir": resultsDir,
		},
	}
	body, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(ws.dir, "es-diagnostics.json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDiagnosticsFailedRequestsAreRecordedAndBundleIsWritten(t *testing.T) {
	ws := newClientStubWorkspace(t)
	installDiagnosticsStandIns(t, ws)
	bringupDir := filepath.Join(ws.dir, "bringup")
	logsDir := filepath.Join(bringupDir, "logs")
	if err := os.MkdirAll(logsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logsDir, "es.log"), []byte("ES-LOG\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logsDir, "nomad.log"), []byte("NOMAD-LOG\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runID := "run-0123456789abcdef"
	stagingRoot := filepath.Join(ws.dir, "staging")
	resultsRoot := filepath.Join(ws.dir, "results")
	if err := os.MkdirAll(stagingRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(resultsRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(stagingRoot, runID), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagingRoot, runID, "work.txt"), []byte("staged\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	esConfig := writeDiagnosticsESConfig(t, ws, stagingRoot, resultsRoot)
	curlWords := "curl: (7) Failed to connect to es.stub.test port 8445: Connection refused\n"
	outputBase := filepath.Join(ws.dir, "bundles")
	run := ws.run(t, "bash", "scripts/70_diagnostics.sh",
		[]string{"--run-id", runID, "--output-dir", outputBase},
		map[string]string{
			"BRINGUP_DIR":           bringupDir,
			"ES_CONFIG":             esConfig,
			"STUB_DOCKER_LOG":       filepath.Join(ws.dir, "docker.log"),
			"STUB_NOMAD_LOG":        filepath.Join(ws.dir, "nomad.log"),
			"STUB_STATUS_CURL_EXIT": "7",
			"STUB_STATUS_STDERR":    curlWords,
			"STUB_LOGS_CURL_EXIT":   "7",
			"STUB_LOGS_STDERR":      curlWords,
		})
	if run.exitCode != 0 {
		t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
	}
	wantOutput(t, run, "diagnostics bundle ready", "bundle_status=partial")
	bundleDir := diagnosticsBundleDirFromOutput(t, run.output)
	bundleJSON := readDiagnosticsBundleFile(t, bundleDir, "bundle.json")
	for _, want := range []string{
		`"bundle_status": "partial"`,
		`"name": "run:status"`,
		`"name": "run:logs"`,
		`"name": "run:staging"`,
		`"name": "log:es"`,
		`"name": "log:nomad"`,
	} {
		if !strings.Contains(bundleJSON, want) {
			t.Errorf("bundle.json lacks %q:\n%s", want, bundleJSON)
		}
	}
	for _, name := range []string{"run:status", "run:logs"} {
		if got := diagnosticsComponentStatus(t, bundleDir, name); got != "failed" {
			t.Errorf("%s status %q, want failed", name, got)
		}
	}
	if got := diagnosticsComponentStatus(t, bundleDir, "run:staging"); got != "collected" {
		t.Errorf("run:staging status %q, want collected", got)
	}
	for _, name := range []string{"log:es", "log:nomad"} {
		if got := diagnosticsComponentStatus(t, bundleDir, name); got != "collected" {
			t.Errorf("%s status %q, want collected", name, got)
		}
	}
	for _, rel := range []string{"run/status.stderr", "run/logs.stderr"} {
		if got := readDiagnosticsBundleFile(t, bundleDir, rel); got != curlWords+"curl_exit=7\n" {
			t.Errorf("%s is %q, want curl's words and curl_exit=7", rel, got)
		}
	}
	if got := readDiagnosticsBundleFile(t, bundleDir, "run/staging-summary.txt"); !strings.Contains(got, "exists=true") {
		t.Errorf("staging summary lacks the run folder:\n%s", got)
	}
	if got := readDiagnosticsBundleFile(t, bundleDir, "logs/es.log"); got != "ES-LOG\n" {
		t.Errorf("logs/es.log is %q, want the bring-up log", got)
	}
	if got := readDiagnosticsBundleFile(t, bundleDir, "logs/nomad.log"); got != "NOMAD-LOG\n" {
		t.Errorf("logs/nomad.log is %q, want the bring-up log", got)
	}
	wantNoLeftoverTempFiles(t, ws.dir)
}

func TestDiagnosticsRunRequestHTTPStatusesAreSaved(t *testing.T) {
	for _, tc := range []struct {
		name       string
		status     string
		statusBody string
		logs       string
		logsBody   string
	}{
		{
			name:       "200 and 404",
			status:     "200",
			statusBody: `{"status":"running","terminal":false}`,
			logs:       "404",
			logsBody:   `{"code":"logs_unavailable","message":"logs are gone"}`,
		},
		{
			name:       "404 and 500",
			status:     "404",
			statusBody: `{"code":"execution_not_found","message":"no run"}`,
			logs:       "500",
			logsBody:   `{"code":"internal","message":"logs failed"}`,
		},
		{
			name:       "500 and 200",
			status:     "500",
			statusBody: `{"code":"internal","message":"status failed"}`,
			logs:       "200",
			logsBody:   "WORKLOAD-LOG\n",
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			run := ws.run(t, "bash", "scripts/70_diagnostics.sh",
				[]string{"--run-id", "run-0123456789abcdef", "--output-dir", filepath.Join(ws.dir, "bundles")},
				map[string]string{
					"STUB_STATUS_STATUS": tc.status,
					"STUB_STATUS_BODY":   tc.statusBody,
					"STUB_LOGS_STATUS":   tc.logs,
					"STUB_LOGS_BODY":     tc.logsBody,
				})
			if run.exitCode != 0 {
				t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
			}
			wantStatus := "collected"
			if tc.status != "200" {
				wantStatus = "failed"
			}
			wantLogs := "collected"
			if tc.logs != "200" {
				wantLogs = "failed"
			}
			wantBundleStatus := "complete"
			if wantStatus != "collected" || wantLogs != "collected" {
				wantBundleStatus = "partial"
			}
			wantOutput(t, run, "diagnostics bundle ready", "bundle_status="+wantBundleStatus)
			bundleDir := diagnosticsBundleDirFromOutput(t, run.output)
			if got := readDiagnosticsBundleFile(t, bundleDir, "run/status.http"); got != tc.status+"\n" {
				t.Errorf("run/status.http is %q, want %q", got, tc.status+"\n")
			}
			if got := readDiagnosticsBundleFile(t, bundleDir, "run/logs.http"); got != tc.logs+"\n" {
				t.Errorf("run/logs.http is %q, want %q", got, tc.logs+"\n")
			}
			if got := readDiagnosticsBundleFile(t, bundleDir, "run/status.json"); got != tc.statusBody {
				t.Errorf("run/status.json is %q, want the raw answer %q", got, tc.statusBody)
			}
			if got := readDiagnosticsBundleFile(t, bundleDir, "run/logs.txt"); got != tc.logsBody {
				t.Errorf("run/logs.txt is %q, want the raw answer %q", got, tc.logsBody)
			}
			if got := diagnosticsComponentStatus(t, bundleDir, "run:status"); got != wantStatus {
				t.Errorf("run:status status %q, want %q", got, wantStatus)
			}
			if got := diagnosticsComponentStatus(t, bundleDir, "run:logs"); got != wantLogs {
				t.Errorf("run:logs status %q, want %q", got, wantLogs)
			}
			wantCalls := "GET /v1/executions/run-0123456789abcdef/status\nGET /v1/executions/run-0123456789abcdef/logs"
			if got := strings.Join(stubCallPaths(run.calls), "\n"); got != wantCalls {
				t.Errorf("requests were %q, want status then logs", got)
			}
		})
	}
}

func TestDiagnosticsMissingNomadAddressIsRecordedAndBundleIsWritten(t *testing.T) {
	ws := newClientStubWorkspace(t)
	installDiagnosticsStandIns(t, ws)
	bringupDir := filepath.Join(ws.dir, "bringup")
	logsDir := filepath.Join(bringupDir, "logs")
	if err := os.MkdirAll(logsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logsDir, "es.log"), []byte("ES-LOG\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logsDir, "nomad.log"), []byte("NOMAD-LOG\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	esConfig := writeDiagnosticsESConfig(t, ws, filepath.Join(ws.dir, "staging"), filepath.Join(ws.dir, "results"))
	outputBase := filepath.Join(ws.dir, "bundles")
	run := ws.run(t, "bash", "scripts/70_diagnostics.sh",
		[]string{"--category", "substrate", "--output-dir", outputBase},
		map[string]string{
			"BRINGUP_DIR":     bringupDir,
			"ES_CONFIG":       esConfig,
			"STUB_DOCKER_LOG": filepath.Join(ws.dir, "docker.log"),
			"STUB_NOMAD_LOG":  filepath.Join(ws.dir, "nomad.log"),
		})
	if run.exitCode != 0 {
		t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
	}
	wantOutput(t, run, "diagnostics bundle ready", "bundle_status=partial")
	bundleDir := diagnosticsBundleDirFromOutput(t, run.output)
	bundleJSON := readDiagnosticsBundleFile(t, bundleDir, "bundle.json")
	for _, want := range []string{
		`"bundle_status": "partial"`,
		`"category_key": "substrate"`,
		`"name": "check:nomad-readiness"`,
		`"name": "check:docker-info"`,
	} {
		if !strings.Contains(bundleJSON, want) {
			t.Errorf("bundle.json lacks %q:\n%s", want, bundleJSON)
		}
	}
	if got := diagnosticsComponentStatus(t, bundleDir, "check:nomad-readiness"); got != "failed" {
		t.Errorf("check:nomad-readiness status %q, want failed", got)
	}
	if got := diagnosticsComponentStatus(t, bundleDir, "check:docker-info"); got != "collected" {
		t.Errorf("check:docker-info status %q, want collected", got)
	}
	if got := readDiagnosticsBundleFile(t, bundleDir, "checks/nomad-readiness.txt"); got != "nomad: NOMAD_ADDR is not set\n" {
		t.Errorf("checks/nomad-readiness.txt is %q, want one line that NOMAD_ADDR is not set", got)
	}
	if got := readDiagnosticsBundleFile(t, bundleDir, "checks/docker-info.txt"); !strings.Contains(got, "docker-stand-in info") {
		t.Errorf("checks/docker-info.txt is %q, want the docker stand-in answer", got)
	}
	for _, name := range []string{"log:es", "log:nomad"} {
		if got := diagnosticsComponentStatus(t, bundleDir, name); got != "collected" {
			t.Errorf("%s status %q, want collected", name, got)
		}
	}
	wantNoLeftoverTempFiles(t, ws.dir)
}

func TestDiagnosticsUncopyableBringupLogDoesNotStopTheBundle(t *testing.T) {
	ws := newClientStubWorkspace(t)
	bringupDir := filepath.Join(ws.dir, "bringup")
	logsDir := filepath.Join(bringupDir, "logs")
	if err := os.MkdirAll(filepath.Join(logsDir, "es.log"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logsDir, "ags.log"), []byte("AGS-LOG\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := ws.run(t, "bash", "scripts/70_diagnostics.sh",
		[]string{"--category", "auth", "--output-dir", filepath.Join(ws.dir, "bundles")},
		map[string]string{"BRINGUP_DIR": bringupDir})
	if run.exitCode != 0 {
		t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
	}
	wantOutput(t, run, "diagnostics bundle ready", "bundle_status=complete")
	bundleDir := diagnosticsBundleDirFromOutput(t, run.output)
	if got := diagnosticsComponentStatus(t, bundleDir, "log:ags"); got != "collected" {
		t.Errorf("log:ags status %q, want collected", got)
	}
	if got := diagnosticsComponentStatus(t, bundleDir, "log:es"); got != "failed" {
		t.Errorf("log:es status %q, want failed", got)
	}
	if got := readDiagnosticsBundleFile(t, bundleDir, "logs/ags.log"); got != "AGS-LOG\n" {
		t.Errorf("logs/ags.log is %q, want the bring-up log", got)
	}
	want := "bring-up log could not be copied: " + filepath.Join(logsDir, "es.log") + "\n"
	if got := readDiagnosticsBundleFile(t, bundleDir, "logs/es.log.missing"); got != want {
		t.Errorf("logs/es.log.missing is %q, want %q", got, want)
	}
	wantNoLeftoverTempFiles(t, ws.dir)
}

func healthCheckFixture(t *testing.T, ws clientStubWorkspace) map[string]string {
	t.Helper()
	root := filepath.Join(ws.dir, "health-root")
	stagingRoot := filepath.Join(root, "staging")
	resultsRoot := filepath.Join(root, "results")
	if err := os.MkdirAll(stagingRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(resultsRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(root, "nomad-token")
	if err := os.WriteFile(tokenFile, []byte("00000000-0000-0000-0000-000000000000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tokenFile, 0o600); err != nil {
		t.Fatal(err)
	}
	nomadCA := filepath.Join(root, "nomad-ca.pem")
	if err := os.WriteFile(nomadCA, []byte("stand-in\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runtimeSupport := filepath.Join(root, "es-runtime-support")
	if err := os.WriteFile(runtimeSupport, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	socketDir, err := os.MkdirTemp("/tmp", "es-diagnostics-socket-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	socketPath := filepath.Join(socketDir, "spire.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	config := map[string]any{
		"nomad": map[string]any{
			"base_url":           "https://nomad.stub.test:4646",
			"server_name":        "nomad.stub.test",
			"root_ca_file":       nomadCA,
			"server_spki_sha256": "sha256:" + strings.Repeat("a", 64),
			"datacenter":         "dc1",
			"token_file":         tokenFile,
		},
		"execution": map[string]any{
			"staging_root_dir":               stagingRoot,
			"results_root_dir":               resultsRoot,
			"base_image":                     "execution-substrate/runtime:test",
			"runtime_support_binary":         runtimeSupport,
			"spire_workload_api_socket_path": socketPath,
		},
	}
	body, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	esConfig := filepath.Join(root, "es.json")
	if err := os.WriteFile(esConfig, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"ARS_URL":               "https://ars.stub.test:8443",
		"EGS_URL":               "https://egs.stub.test:8446",
		"ES_CONFIG":             esConfig,
		"VERIFY_RUNTIME_CONFIG": "0",
		"NOMAD_CACERT":          nomadCA,
		"NOMAD_TOKEN_FILE":      tokenFile,
		"BRINGUP_DIR":           filepath.Join(ws.dir, "bringup"),
		"STUB_DOCKER_LOG":       filepath.Join(ws.dir, "docker.log"),
		"STUB_NOMAD_LOG":        filepath.Join(ws.dir, "nomad.log"),
	}
}

func TestHealthCheckMissingNomadAddressIsRefusedBeforeAnyRequest(t *testing.T) {
	ws := newClientStubWorkspace(t)
	installDiagnosticsStandIns(t, ws)
	run := ws.run(t, "bash", "scripts/10_health_check.sh", nil, healthCheckFixture(t, ws))
	if run.exitCode == 0 {
		t.Fatalf("health check succeeded without NOMAD_ADDR:\n%s", run.output)
	}
	wantOutput(t, run, "NOMAD_ADDR is required")
	if got := strings.Count(run.output, "NOMAD_ADDR is required"); got != 1 {
		t.Errorf("NOMAD_ADDR line appears %d times, want 1:\n%s", got, run.output)
	}
	if len(run.calls) != 0 {
		t.Errorf("health check made %s before missing NOMAD_ADDR, want no requests", strings.Join(stubCallPaths(run.calls), ", "))
	}
}

func TestHealthCheckWithNomadAddressRunsTheNomadCheck(t *testing.T) {
	ws := newClientStubWorkspace(t)
	installDiagnosticsStandIns(t, ws)
	env := healthCheckFixture(t, ws)
	env["NOMAD_ADDR"] = "https://nomad.stub.test:4646"
	run := ws.run(t, "bash", "scripts/10_health_check.sh", nil, env)
	if run.exitCode == 0 {
		t.Fatalf("health check succeeded against an unreachable Nomad:\n%s", run.output)
	}
	want := "nomad: leader request failed for https://nomad.stub.test:4646/v1/status/leader"
	wantOutput(t, run, want)
	if strings.Contains(run.output, "NOMAD_ADDR is not set") {
		t.Errorf("health check called a set NOMAD_ADDR missing:\n%s", run.output)
	}
	paths := stubCallPaths(run.calls)
	wantPaths := []string{
		"GET /health",
		"GET /health",
		"GET /health",
		"GET /health",
		"GET /v1/status/leader",
	}
	if strings.Join(paths, "\n") != strings.Join(wantPaths, "\n") {
		t.Errorf("requests were %q, want %q", strings.Join(paths, "\n"), strings.Join(wantPaths, "\n"))
	}
	wantNoLeftoverTempFiles(t, ws.dir)
}

func runClientFailuresScript(t *testing.T, ws clientStubWorkspace, script string, extra map[string]string) clientScriptRun {
	t.Helper()
	path := filepath.Join(ws.dir, "client-failures-test.sh")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	return ws.run(t, "bash", path, nil, extra)
}

func TestClientFailuresRunRequestKeepsErrexitAndFillsStatusVariable(t *testing.T) {
	for _, tc := range []struct {
		name      string
		errexitOn bool
		fail      bool
		useIf     bool
	}{
		{name: "errexit on, request works", errexitOn: true, fail: false, useIf: false},
		{name: "errexit on, request fails", errexitOn: true, fail: true, useIf: true},
		{name: "errexit off, request works", errexitOn: false, fail: false, useIf: false},
		{name: "errexit off, request fails", errexitOn: false, fail: true, useIf: false},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			script := "set -euo pipefail\n" +
				"source scripts/internal/client_failures.sh\n"
			if !tc.errexitOn {
				script += "set +e\n"
			}
			script += "response_path=\"${TMPDIR}/client-test-response\"\n" +
				"stderr_path=\"${TMPDIR}/client-test-stderr\"\n" +
				"status_value=\"unchanged\"\n"
			call := "client_run_request GET \"${ES_URL}/v1/executions/run-0123456789abcdef/status\" \"\" " +
				"\"${response_path}\" \"\" \"${CALLER_CERT}\" \"${CALLER_KEY}\" \"${stderr_path}\" status_value"
			if tc.useIf {
				script += "if " + call + "; then\n  rc=0\nelse\n  rc=$?\nfi\n"
			} else {
				script += call + "\nrc=$?\n"
			}
			script += "case \"$-\" in\n  *e*) errexit_after=on ;;\n  *) errexit_after=off ;;\nesac\n" +
				"printf 'rc=%s\\n' \"${rc}\"\n" +
				"printf 'status=%s\\n' \"${status_value}\"\n" +
				"printf 'errexit_after=%s\\n' \"${errexit_after}\"\n"
			extra := map[string]string{}
			if tc.fail {
				curlWords := "curl: (7) Failed to connect to es.stub.test port 8445: Connection refused\n"
				extra["STUB_STATUS_CURL_EXIT"] = "7"
				extra["STUB_STATUS_STDERR"] = curlWords
			}
			run := runClientFailuresScript(t, ws, script, extra)
			if run.exitCode != 0 {
				t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
			}
			wantRC := "0"
			wantStatus := "200"
			if tc.fail {
				wantRC = "7"
				wantStatus = "unchanged"
			}
			wantErrexit := "off"
			if tc.errexitOn {
				wantErrexit = "on"
			}
			for _, want := range []string{
				"rc=" + wantRC,
				"status=" + wantStatus,
				"errexit_after=" + wantErrexit,
			} {
				if !strings.Contains(run.output, want+"\n") {
					t.Errorf("output lacks %q:\n%s", want, run.output)
				}
			}
			if got := strings.Join(stubCallPaths(run.calls), "\n"); got != "GET /v1/executions/run-0123456789abcdef/status" {
				t.Errorf("requests were %q, want one status request", got)
			}
			wantNoLeftoverTempFiles(t, ws.dir)
		})
	}
}

func TestClientFailuresRunRequestFillsStatusInAnyVariableName(t *testing.T) {
	for _, tc := range []struct {
		name    string
		initial string
	}{
		{name: "http_status", initial: "untouched"},
		{name: "status_var", initial: "untouched"},
		{name: "method", initial: "untouched"},
		{name: "url", initial: "untouched"},
		{name: "response_path", initial: "untouched"},
		{name: "fresh_status", initial: ""},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			script := "set -euo pipefail\n" +
				"source scripts/internal/client_failures.sh\n" +
				"http_response_out=\"${TMPDIR}/client-test-response\"\n" +
				"http_stderr_out=\"${TMPDIR}/client-test-stderr\"\n"
			if tc.initial != "" {
				script += fmt.Sprintf("%s=%q\n", tc.name, tc.initial)
			}
			script += fmt.Sprintf("client_run_request GET \"${ES_URL}/v1/executions/run-0123456789abcdef/status\" \"\" "+
				"\"${http_response_out}\" \"\" \"${CALLER_CERT}\" \"${CALLER_KEY}\" \"${http_stderr_out}\" %s\n", tc.name) +
				fmt.Sprintf("printf 'value=%%s\\n' \"${%s:-}\"\n", tc.name)
			run := runClientFailuresScript(t, ws, script, nil)
			if run.exitCode != 0 {
				t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
			}
			if got := run.output; got != "value=200\n" {
				t.Errorf("output %q, want value=200", got)
			}
			wantNoLeftoverTempFiles(t, ws.dir)
		})
	}
}

func TestClientFailuresRunRequestRefusesInvalidStatusNameBeforeRequest(t *testing.T) {
	for _, tc := range []struct {
		name   string
		setup  string
		target string
		want   string
	}{
		{
			name:   "empty",
			target: "",
			want:   "client_run_request: status variable name is invalid: <empty>",
		},
		{
			name:   "starts with a digit",
			target: "1status",
			want:   "client_run_request: status variable name is invalid: 1status",
		},
		{
			name:   "holds a dash",
			target: "status-name",
			want:   "client_run_request: status variable name is invalid: status-name",
		},
		{
			name:   "holds a space",
			target: "status name",
			want:   "client_run_request: status variable name is invalid: status name",
		},
		{
			name:   "holds a dot",
			target: "status.var",
			want:   "client_run_request: status variable name is invalid: status.var",
		},
		{
			name:   "is read-only",
			setup:  "readonly ro=\"held\"\n",
			target: "ro",
			want:   "client_run_request: status variable name is read-only: ro",
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			script := "set -euo pipefail\n" +
				"source scripts/internal/client_failures.sh\n" +
				"response_path=\"${TMPDIR}/client-test-response\"\n" +
				"stderr_path=\"${TMPDIR}/client-test-stderr\"\n" +
				tc.setup +
				fmt.Sprintf("if client_run_request GET \"${ES_URL}/v1/executions/run-0123456789abcdef/status\" \"\" "+
					"\"${response_path}\" \"\" \"${CALLER_CERT}\" \"${CALLER_KEY}\" \"${stderr_path}\" %q; then\n"+
					"  rc=0\nelse\n  rc=$?\nfi\n", tc.target) +
				"printf 'rc=%s\\n' \"${rc}\"\n"
			run := runClientFailuresScript(t, ws, script, nil)
			if run.exitCode != 0 {
				t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
			}
			if !strings.Contains(run.output, "rc=2\n") {
				t.Errorf("output lacks rc=2:\n%s", run.output)
			}
			var refusals []string
			for _, line := range strings.Split(run.output, "\n") {
				if strings.HasPrefix(line, "client_run_request:") {
					refusals = append(refusals, line)
				}
			}
			if len(refusals) != 1 || refusals[0] != tc.want {
				t.Fatalf("refusals %q, want one line %q\noutput:\n%s", refusals, tc.want, run.output)
			}
			if len(run.calls) != 0 {
				t.Errorf("made requests %v before refusing:\n%s", stubCallPaths(run.calls), run.output)
			}
		})
	}
}
