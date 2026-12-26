package scripts_test

import (
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// macOS ships GNU bash 3.2 as /bin/bash, and a caller's Mac runs the client
// helpers with it (backlog QA-5: scripts/internal/bringup.sh did not parse
// there, so every helper that sources it failed before doing anything).
// checkClientScriptsUnderBash parses every script a caller may run on a Mac
// and runs the client helpers against stand-in services, with a given bash.
// TestClientHelpersRunAgainstStandInServices runs it with the bash on PATH,
// on every runner; TestClientScriptsRunUnderTheBashOfMacOS, in
// client_scripts_macos_bash_darwin_test.go, which builds only on macOS, runs
// it with /bin/bash on the macOS runner of .github/workflows/go-macos.yml.

// macOSBashOnlyScripts are numbered scripts that run only on Linux, so bash
// 3.2 need not parse them.
var macOSBashOnlyScripts = map[string]string{
	"scripts/70_linux_setup.sh": "sets up a Linux host",
}

var sourcedInternalScript = regexp.MustCompile(`(?m)^\s*(?:source|\.) "(?:\$\{SCRIPT_DIR\}/internal|\$\(dirname "\$\{BASH_SOURCE\[0\]\}"\))/([a-z0-9_]+\.sh)"`)

// clientScriptsForMacOSBash lists, relative to the repository root, every
// numbered script that a caller may run on a Mac and every internal script
// that one of them sources, directly or through another internal script.
func clientScriptsForMacOSBash(t *testing.T) []string {
	t.Helper()
	numbered, err := filepath.Glob(repoPath("scripts/[0-9][0-9]_*.sh"))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	var queue []string
	for _, path := range numbered {
		rel := "scripts/" + filepath.Base(path)
		if _, linuxOnly := macOSBashOnlyScripts[rel]; linuxOnly {
			continue
		}
		seen[rel] = true
		queue = append(queue, rel)
	}
	for len(queue) > 0 {
		rel := queue[0]
		queue = queue[1:]
		body, err := os.ReadFile(repoPath(rel))
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range sourcedInternalScript.FindAllStringSubmatch(string(body), -1) {
			internal := "scripts/internal/" + match[1]
			if !seen[internal] {
				seen[internal] = true
				queue = append(queue, internal)
			}
		}
	}
	var scripts []string
	for rel := range seen {
		scripts = append(scripts, rel)
	}
	sort.Strings(scripts)
	// The list must not pass by finding too little: these are the helpers
	// that QA-5 found broken and the files they source.
	for _, want := range []string{
		"scripts/10_health_check.sh", "scripts/20_publish.sh", "scripts/60_execute_loop.sh", "scripts/70_diagnostics.sh",
		"scripts/internal/bringup.sh", "scripts/internal/client_failures.sh", "scripts/internal/control_plane.sh", "scripts/internal/nomad_acl.sh",
	} {
		if !seen[want] {
			t.Fatalf("client scripts %v lack %s", scripts, want)
		}
	}
	return scripts
}

func writeClientRequest(t *testing.T, ws clientStubWorkspace, name string, body string) string {
	t.Helper()
	path := filepath.Join(ws.dir, name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// wantRequests checks the requests a helper made, in order, and that each
// one presented the caller's certificate and key from CALLER_CERT and
// CALLER_KEY, as does every request line the helper printed.
func (ws clientStubWorkspace) wantRequests(t *testing.T, run clientScriptRun, want ...string) {
	t.Helper()
	if run.exitCode != 0 {
		t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
	}
	if got := stubCallPaths(run.calls); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("made requests\n  %s\nwant\n  %s\noutput:\n%s", strings.Join(got, "\n  "), strings.Join(want, "\n  "), run.output)
	}
	ws.wantCallerCredential(t, run.calls)
	credential := "--cert " + filepath.Join(ws.dir, "caller-cert.pem") + " --key " + filepath.Join(ws.dir, "caller-key.pem") + " "
	for _, line := range strings.Split(run.output, "\n") {
		if strings.HasPrefix(line, "+ curl ") && !strings.Contains(line, credential) {
			t.Errorf("printed request line does not name CALLER_CERT and CALLER_KEY: %s", line)
		}
	}
}

// printedRequestLines counts the request lines a helper printed.
func printedRequestLines(run clientScriptRun) int {
	count := 0
	for _, line := range strings.Split(run.output, "\n") {
		if strings.HasPrefix(line, "+ curl ") {
			count++
		}
	}
	return count
}

func (ws clientStubWorkspace) wantCallerCredential(t *testing.T, calls []stubCurlCall) {
	t.Helper()
	cert, key := filepath.Join(ws.dir, "caller-cert.pem"), filepath.Join(ws.dir, "caller-key.pem")
	for _, call := range calls {
		if call.Cert != cert || call.Key != key {
			t.Errorf("%s %s presented certificate %q and key %q, want CALLER_CERT %q and CALLER_KEY %q", call.Method, call.Path, call.Cert, call.Key, cert, key)
		}
	}
}

func (ws clientStubWorkspace) wantRequestTimeLimits(t *testing.T, run clientScriptRun) {
	t.Helper()
	if len(run.calls) == 0 {
		t.Fatalf("made no requests:\n%s", run.output)
	}
	for _, call := range run.calls {
		if call.FirstArg != "-q" {
			t.Errorf("%s %s passed first curl argument %q, want -q", call.Method, call.Path, call.FirstArg)
		}
		if call.ConnectTimeout != "10" || call.MaxTime != "300" {
			t.Errorf("%s %s passed --connect-timeout %q and --max-time %q, want 10 and 300", call.Method, call.Path, call.ConnectTimeout, call.MaxTime)
		}
	}
}

func wantOutput(t *testing.T, run clientScriptRun, want ...string) {
	t.Helper()
	for _, text := range want {
		if !strings.Contains(run.output, text) {
			t.Errorf("output lacks %q:\n%s", text, run.output)
		}
	}
}

// Every request through client_run_request passes both curl time limits
// named at the top of scripts/internal/client_failures.sh. The health check
// uses bringup's curl helper instead, so it is not part of this test.
func TestClientHelpersPassBothRequestTimeLimits(t *testing.T) {
	t.Run("20_publish", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		run := ws.run(t, "bash", "scripts/20_publish.sh", nil, map[string]string{"PUBLISH_JSON": writeClientRequest(t, ws, "publish.json", `{"artifact_type":"static-script"}`)})
		ws.wantRequests(t, run, "POST /v1/artifacts:publish")
		ws.wantRequestTimeLimits(t, run)
	})
	t.Run("30_prepare", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		run := ws.run(t, "bash", "scripts/30_prepare.sh", nil, map[string]string{"PREPARE_JSON": writeClientRequest(t, ws, "prepare.json", `{"invocation":{}}`)})
		ws.wantRequests(t, run, "POST /v1/executions:prepare")
		ws.wantRequestTimeLimits(t, run)
	})
	t.Run("40_submit", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		run := ws.run(t, "bash", "scripts/40_submit.sh", nil, map[string]string{"SUBMIT_JSON": writeClientRequest(t, ws, "submit.json", `{"invocation":{},"mode":"async"}`)})
		ws.wantRequests(t, run, "POST /v1/executions:submit")
		ws.wantRequestTimeLimits(t, run)
	})
	t.Run("50_lifecycle", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		run := ws.run(t, "bash", "scripts/50_lifecycle.sh", nil, map[string]string{"RUN_ID": "run-0123456789abcdef", "DO_CANCEL": "1"})
		ws.wantRequests(t, run, "GET /v1/executions/run-0123456789abcdef/status", "GET /v1/executions/run-0123456789abcdef/logs", "POST /v1/executions/run-0123456789abcdef:cancel")
		ws.wantRequestTimeLimits(t, run)
	})
	t.Run("60_execute_loop", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		run := ws.run(t, "bash", "scripts/60_execute_loop.sh",
			[]string{"--artifact-digest", stubRunDigest, executeLoopSpec(t, t.TempDir(), false)},
			map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": ""})
		ws.wantRequests(t, run, "POST /v1/executions:prepare", "POST /v1/executions:submit", "GET /v1/executions/run-0123456789abcdef/status", "GET /v1/executions/run-0123456789abcdef/logs")
		ws.wantRequestTimeLimits(t, run)
	})
	t.Run("70_diagnostics", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		run := ws.run(t, "bash", "scripts/70_diagnostics.sh", []string{"--run-id", "run-0123456789abcdef"}, nil)
		ws.wantRequests(t, run, "GET /v1/executions/run-0123456789abcdef/status", "GET /v1/executions/run-0123456789abcdef/logs")
		ws.wantRequestTimeLimits(t, run)
	})
}

// runClientHelpers runs each client helper with the given bash against the
// stand-in curl and checks what it asked and said.
func runClientHelpers(t *testing.T, bash string) {
	healthEnv := map[string]string{
		"BRINGUP_PROFILE":       "prepare-only",
		"VERIFY_RUNTIME_CONFIG": "0",
		"ARS_URL":               "https://ars.stub.test:8443",
		"EGS_URL":               "https://egs.stub.test:8446",
	}
	t.Run("10_health_check", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		run := ws.run(t, bash, "scripts/10_health_check.sh", nil, healthEnv)
		ws.wantRequests(t, run, "GET /health", "GET /health", "GET /health", "GET /health")
		wantOutput(t, run, "execution: status=ok ready=true", "submit-ready: skipped (BRINGUP_PROFILE=prepare-only)")
	})
	t.Run("10_health_check_refuses_other_health_answers", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			status     string
			setBody    bool
			body       string
			omitStatus bool
			curlExit   string
			curlStderr string
			bodyHex    string
		}{
			{name: "201 with a ready answer", status: "201"},
			{name: "302 with a ready answer", status: "302"},
			{name: "503 with a ready answer", status: "503"},
			{name: "200 not ready", status: "200", setBody: true, body: `{"status":"ok","ready":false}`},
			{name: "200 with an empty answer", status: "200", setBody: true, body: ""},
			{name: "200 with an answer that is not JSON", status: "200", setBody: true, body: "ok"},
			{name: "200 with a JSON list", status: "200", setBody: true, body: `[{"status":"ok","ready":true}]`},
			{name: "200 with ready as a string", status: "200", setBody: true, body: `{"status":"ok","ready":"true"}`},
			{name: "200 without a status", status: "200", setBody: true, body: "{\"status\":\"ok\",\n\"ready\":true}", omitStatus: true},
			{name: "200 with a ready answer that is not valid UTF-8", status: "200", bodyHex: hex.EncodeToString([]byte("{\"status\":\"ok\",\"ready\":true,\"service\":\"exec" + string([]byte{0xff}) + "\"}"))},
			{name: "curl fails", status: "200", curlExit: "7"},
			{name: "200 with a ready answer cut off by curl", status: "200", curlExit: "18", curlStderr: "curl: (18) transfer closed with 1 bytes remaining to read"},
		} {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				ws := newClientStubWorkspace(t)
				env := map[string]string{"STUB_HEALTH_STATUS": tc.status}
				if tc.setBody {
					if tc.body == "" {
						env["STUB_HEALTH_EMPTY_ANSWER"] = "1"
					} else {
						env["STUB_HEALTH_BODY"] = tc.body
					}
				}
				if tc.omitStatus {
					env["STUB_HEALTH_OMIT_STATUS"] = "1"
				}
				if tc.bodyHex != "" {
					env["STUB_HEALTH_BODY_HEX"] = tc.bodyHex
				}
				if tc.curlExit != "" {
					env["STUB_HEALTH_CURL_EXIT"] = tc.curlExit
				}
				if tc.curlStderr != "" {
					env["STUB_HEALTH_STDERR"] = tc.curlStderr
				}
				for name, value := range healthEnv {
					env[name] = value
				}
				run := ws.run(t, bash, "scripts/10_health_check.sh", nil, env)
				if run.exitCode == 0 {
					t.Fatalf("health check accepted %s:\n%s", tc.name, run.output)
				}
				if tc.status != "200" {
					wantOutput(t, run, "HTTP "+tc.status)
				}
				if tc.omitStatus {
					wantOutput(t, run, "status missing")
				}
				if tc.bodyHex != "" {
					wantOutput(t, run, "not valid UTF-8")
					if strings.Contains(run.output, "Traceback") {
						t.Fatalf("invalid UTF-8 printed a Python traceback:\n%s", run.output)
					}
				}
				if tc.curlExit != "" {
					wantOutput(t, run, "health request failed for")
					if tc.curlStderr != "" {
						wantOutput(t, run, tc.curlStderr)
					}
					if strings.Contains(run.output, "HTTP ") {
						t.Fatalf("transport failure named an HTTP status:\n%s", run.output)
					}
				}
			})
		}
	})
	t.Run("10_health_check_refuses_the_retired_names", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		env := map[string]string{
			"CALLER_CERT":   "",
			"CALLER_KEY":    "",
			"OPERATOR_CERT": filepath.Join(ws.dir, "caller-cert.pem"),
			"OPERATOR_KEY":  filepath.Join(ws.dir, "caller-key.pem"),
		}
		for name, value := range healthEnv {
			env[name] = value
		}
		run := ws.run(t, bash, "scripts/10_health_check.sh", nil, env)
		if run.exitCode == 0 || len(run.calls) != 0 {
			t.Fatalf("exit code %d after requests %v, want a refusal before any request:\n%s", run.exitCode, stubCallPaths(run.calls), run.output)
		}
		wantOutput(t, run, "service health verification requires CALLER_CERT/CALLER_KEY or ARS_READ_CERT/ARS_READ_KEY")
	})
	t.Run("20_publish", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		run := ws.run(t, bash, "scripts/20_publish.sh", nil, map[string]string{"PUBLISH_JSON": writeClientRequest(t, ws, "publish.json", `{"artifact_type":"static-script"}`)})
		ws.wantRequests(t, run, "POST /v1/artifacts:publish")
		wantOutput(t, run, "ARTIFACT_DIGEST="+stubPublishedDigest)
		if got := printedRequestLines(run); got != 1 {
			t.Errorf("printed %d request lines, want 1:\n%s", got, run.output)
		}
	})
	t.Run("20_publish_without_its_settings", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		run := ws.run(t, bash, "scripts/20_publish.sh", nil, map[string]string{"AGS_URL": "", "CALLER_CERT": "", "CALLER_KEY": ""})
		if run.exitCode == 0 || len(run.calls) != 0 {
			t.Fatalf("exit code %d after requests %v, want a refusal before any request:\n%s", run.exitCode, stubCallPaths(run.calls), run.output)
		}
		wantOutput(t, run, "publish: failed", "failure category: invalid input", "message: AGS_URL is required")
	})
	t.Run("30_prepare", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		run := ws.run(t, bash, "scripts/30_prepare.sh", nil, map[string]string{"PREPARE_JSON": writeClientRequest(t, ws, "prepare.json", `{"invocation":{}}`)})
		ws.wantRequests(t, run, "POST /v1/executions:prepare")
		wantOutput(t, run, "prepare: success")
		if got := printedRequestLines(run); got != 1 {
			t.Errorf("printed %d request lines, want 1:\n%s", got, run.output)
		}
	})
	t.Run("30_prepare_without_the_caller_key", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		run := ws.run(t, bash, "scripts/30_prepare.sh", nil, map[string]string{"PREPARE_JSON": writeClientRequest(t, ws, "prepare.json", `{"invocation":{}}`), "CALLER_KEY": ""})
		if run.exitCode == 0 || len(run.calls) != 0 {
			t.Fatalf("exit code %d after requests %v, want a refusal before any request:\n%s", run.exitCode, stubCallPaths(run.calls), run.output)
		}
		wantOutput(t, run, "prepare: failed", "message: CALLER_KEY is required")
	})
	t.Run("40_submit", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		run := ws.run(t, bash, "scripts/40_submit.sh", nil, map[string]string{"SUBMIT_JSON": writeClientRequest(t, ws, "submit.json", `{"invocation":{},"mode":"async"}`)})
		ws.wantRequests(t, run, "POST /v1/executions:submit")
		wantOutput(t, run, "RUN_ID=run-0123456789abcdef")
		if strings.Contains(run.output, interruptedSubmitMessage) {
			t.Errorf("successful submit reported an interrupted submit:\n%s", run.output)
		}
		if got := printedRequestLines(run); got != 1 {
			t.Errorf("printed %d request lines, want 1:\n%s", got, run.output)
		}
	})
	t.Run("50_lifecycle", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		run := ws.run(t, bash, "scripts/50_lifecycle.sh", nil, map[string]string{"RUN_ID": "run-0123456789abcdef"})
		ws.wantRequests(t, run, "GET /v1/executions/run-0123456789abcdef/status", "GET /v1/executions/run-0123456789abcdef/logs")
		wantOutput(t, run, "STUB-WORKLOAD-LOG", "lifecycle: execution completed successfully")
		if got := printedRequestLines(run); got != 2 {
			t.Errorf("printed %d request lines, want 2:\n%s", got, run.output)
		}
	})
	t.Run("50_lifecycle_with_cancel", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		run := ws.run(t, bash, "scripts/50_lifecycle.sh", nil, map[string]string{"RUN_ID": "run-0123456789abcdef", "DO_CANCEL": "1"})
		ws.wantRequests(t, run, "GET /v1/executions/run-0123456789abcdef/status", "GET /v1/executions/run-0123456789abcdef/logs", "POST /v1/executions/run-0123456789abcdef:cancel")
		wantOutput(t, run, "cancel_requested")
		if got := printedRequestLines(run); got != 3 {
			t.Errorf("printed %d request lines, want 3:\n%s", got, run.output)
		}
	})
	t.Run("bringup_credential_fallbacks", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		caller := filepath.Join(ws.dir, "caller-cert.pem") + "\n" + filepath.Join(ws.dir, "caller-key.pem")
		ars := filepath.Join(ws.dir, "ars-cert.pem") + "\n" + filepath.Join(ws.dir, "ars-key.pem")
		for _, name := range []string{"ars-cert.pem", "ars-key.pem"} {
			if err := os.WriteFile(filepath.Join(ws.dir, name), []byte("stand-in\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		arsEnv := map[string]string{"ARS_READ_CERT": filepath.Join(ws.dir, "ars-cert.pem"), "ARS_READ_KEY": filepath.Join(ws.dir, "ars-key.pem")}
		noCaller := map[string]string{"CALLER_CERT": "", "CALLER_KEY": ""}
		retiredOnly := map[string]string{"CALLER_CERT": "", "CALLER_KEY": "", "OPERATOR_CERT": filepath.Join(ws.dir, "caller-cert.pem"), "OPERATOR_KEY": filepath.Join(ws.dir, "caller-key.pem")}
		both := map[string]string{}
		for name, value := range arsEnv {
			both[name] = value
		}
		arsOnly := map[string]string{"CALLER_CERT": "", "CALLER_KEY": ""}
		for name, value := range arsEnv {
			arsOnly[name] = value
		}
		for _, tc := range []struct {
			function string
			env      map[string]string
			want     string
			refusal  string
		}{
			// Health checks prefer the caller's pair; ARS blob reads prefer the ARS read pair.
			{"resolve_health_check_credentials", nil, caller, ""},
			{"resolve_health_check_credentials", both, caller, ""},
			{"resolve_health_check_credentials", arsOnly, ars, ""},
			{"resolve_health_check_credentials", noCaller, "", "service health verification requires CALLER_CERT/CALLER_KEY or ARS_READ_CERT/ARS_READ_KEY"},
			{"resolve_health_check_credentials", retiredOnly, "", "service health verification requires CALLER_CERT/CALLER_KEY or ARS_READ_CERT/ARS_READ_KEY"},
			{"resolve_ars_read_credentials", nil, caller, ""},
			{"resolve_ars_read_credentials", both, ars, ""},
			{"resolve_ars_read_credentials", noCaller, "", "ARS blob readiness verification requires ARS_READ_CERT/ARS_READ_KEY or CALLER_CERT/CALLER_KEY"},
			{"resolve_ars_read_credentials", retiredOnly, "", "ARS blob readiness verification requires ARS_READ_CERT/ARS_READ_KEY or CALLER_CERT/CALLER_KEY"},
		} {
			cmd := exec.Command(bash, "-c", `source scripts/internal/bringup.sh && "$1"`, "bringup-test", tc.function)
			cmd.Dir = executionSubstrateRepoRoot
			cmd.Env = ws.env(tc.env)
			output, err := cmd.CombinedOutput()
			got := strings.TrimSpace(string(output))
			if tc.refusal == "" && (err != nil || got != tc.want) {
				t.Errorf("%s with %v: %q (err %v), want %q", tc.function, tc.env, got, err, tc.want)
			}
			if tc.refusal != "" && (err == nil || !strings.Contains(got, tc.refusal)) {
				t.Errorf("%s with %v: %q (err %v), want the refusal %q", tc.function, tc.env, got, err, tc.refusal)
			}
		}
	})
	t.Run("60_execute_loop", func(t *testing.T) {
		published, byDigest := runExecuteLoopPublishThenByDigest(t, bash, func(spec string) []string {
			return []string{"--artifact-digest", stubRunDigest, spec}
		})
		for _, run := range []clientScriptRun{published, byDigest} {
			for _, call := range run.calls {
				if !strings.HasSuffix(call.Cert, "caller-cert.pem") || !strings.HasSuffix(call.Key, "caller-key.pem") {
					t.Errorf("%s %s presented certificate %q and key %q, want CALLER_CERT and CALLER_KEY", call.Method, call.Path, call.Cert, call.Key)
				}
			}
		}
	})
	t.Run("70_diagnostics_and_71_summary", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		output := filepath.Join(ws.dir, "bundles")
		run := ws.run(t, bash, "scripts/70_diagnostics.sh", []string{"--category", "input", "--output-dir", output}, nil)
		if run.exitCode != 0 {
			t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
		}
		wantOutput(t, run, "diagnostics bundle ready", "bundle_status=complete")
		bundles, err := filepath.Glob(filepath.Join(output, "input-*"))
		if err != nil || len(bundles) != 1 {
			t.Fatalf("bundles %v (err %v), want one:\n%s", bundles, err, run.output)
		}
		summary := ws.run(t, bash, "scripts/71_diagnostics_summary.sh", []string{bundles[0]}, nil)
		if summary.exitCode != 0 || len(summary.calls) != 0 {
			t.Fatalf("summary exit code %d after requests %v:\n%s", summary.exitCode, stubCallPaths(summary.calls), summary.output)
		}
		wantOutput(t, summary, "invalid input")
	})
	t.Run("70_diagnostics_for_a_run", func(t *testing.T) {
		// Without --output-dir the bundle is made in $TMPDIR.
		ws := newClientStubWorkspace(t)
		run := ws.run(t, bash, "scripts/70_diagnostics.sh", []string{"--run-id", "run-0123456789abcdef"}, nil)
		ws.wantRequests(t, run, "GET /v1/executions/run-0123456789abcdef/status", "GET /v1/executions/run-0123456789abcdef/logs")
		wantOutput(t, run, "diagnostics bundle ready", "bundle_status=complete", "bundle_dir="+filepath.Join(ws.dir, "client-diagnostics-run-0123456789abcdef-"))
	})
}

// checkClientScriptsUnderBash parses, with bash, every script that
// clientScriptsForMacOSBash lists, then runs the client helpers with it.
func checkClientScriptsUnderBash(t *testing.T, bash string) {
	t.Run("parse", func(t *testing.T) {
		for _, rel := range clientScriptsForMacOSBash(t) {
			parse := exec.Command(bash, "-n", repoPath(rel))
			parse.Dir = executionSubstrateRepoRoot
			if output, err := parse.CombinedOutput(); err != nil {
				t.Errorf("%s -n %s: %v\n%s", bash, rel, err, output)
			}
		}
	})
	t.Run("run", func(t *testing.T) {
		runClientHelpers(t, bash)
	})
}

func TestClientHelpersRunAgainstStandInServices(t *testing.T) {
	checkClientScriptsUnderBash(t, "bash")
}

// The source lines that clientScriptsForMacOSBash follows, and the ones it
// does not.
func TestClientScriptListFollowsEachSourceForm(t *testing.T) {
	text := strings.Join([]string{
		`source "${SCRIPT_DIR}/internal/a.sh"`,
		`. "${SCRIPT_DIR}/internal/b_2.sh"`,
		`source "$(dirname "${BASH_SOURCE[0]}")/c.sh"`,
		`  source "${SCRIPT_DIR}/internal/d.sh"`,
		`# source "${SCRIPT_DIR}/internal/comment.sh"`,
		`source "$GUEST_REPO_ROOT/scripts/internal/guest.sh"`,
		`source "${PROOF_DIR}/env.sh"`,
		`echo source "${SCRIPT_DIR}/internal/echo.sh"`,
	}, "\n")
	var got []string
	for _, match := range sourcedInternalScript.FindAllStringSubmatch(text, -1) {
		got = append(got, match[1])
	}
	if want := "a.sh b_2.sh c.sh d.sh"; strings.Join(got, " ") != want {
		t.Fatalf("followed %v, want %s", got, want)
	}
}

// A heredoc inside a command substitution is parsed by GNU bash 3.2, which
// macOS ships as /bin/bash, as if its text were shell code: a quote without
// a partner ends the parse with a syntax error. Newer bash versions and a
// heredoc outside a command substitution accept the same text.
type hereDocQuoteProblem struct {
	line  int
	quote byte
}

type hereDocBodyLine struct {
	number int
	text   string
}

type pendingHereDoc struct {
	delimiter    string
	stripTabs    bool
	inCommandSub bool
	body         []hereDocBodyLine
}

type shellCommandSub struct {
	parenDepth int
	quotes     []byte
}

var hereDocOpener = regexp.MustCompile(`^<<(-?)[ \t]*(?:'([^']*)'|"([^"]*)"|\\([A-Za-z_][A-Za-z0-9_]*)|([A-Za-z_][A-Za-z0-9_]*))`)

func quoteProblemName(quote byte) string {
	switch quote {
	case '\'':
		return "single quote"
	case '"':
		return "double quote"
	case '`':
		return "backtick"
	}
	return string(quote)
}

func shellWordStartsComment(line string, index int) bool {
	if index == 0 {
		return true
	}
	return strings.ContainsRune(" \t;|&()<>", rune(line[index-1]))
}

func quoteProblemsInHereDocBody(body []hereDocBodyLine) []hereDocQuoteProblem {
	type openQuote struct {
		quote byte
		line  int
	}
	var open []openQuote
	for _, bodyLine := range body {
		line := bodyLine.text
		for i := 0; i < len(line); {
			c := line[i]
			top := byte(0)
			if len(open) > 0 {
				top = open[len(open)-1].quote
			}
			switch top {
			case '\'':
				if c == '\'' {
					open = open[:len(open)-1]
				}
				i++
			case '"':
				if c == '\\' {
					if i+1 < len(line) {
						i += 2
					} else {
						i++
					}
					continue
				}
				if c == '"' {
					open = open[:len(open)-1]
					i++
					continue
				}
				if c == '`' {
					open = append(open, openQuote{quote: c, line: bodyLine.number})
				}
				i++
			case '`':
				if c == '\\' {
					if i+1 < len(line) {
						i += 2
					} else {
						i++
					}
					continue
				}
				if c == '`' {
					open = open[:len(open)-1]
				}
				i++
			default:
				if c == '\\' {
					if i+1 < len(line) {
						i += 2
					} else {
						i++
					}
					continue
				}
				if c == '\'' || c == '"' || c == '`' {
					open = append(open, openQuote{quote: c, line: bodyLine.number})
				}
				i++
			}
		}
	}
	if len(open) == 0 {
		return nil
	}
	unmatched := open[len(open)-1]
	return []hereDocQuoteProblem{{line: unmatched.line, quote: unmatched.quote}}
}

// findHereDocQuoteProblems returns the unmatched quotes and backticks in the
// bodies of here-documents that start inside a $( ... ) command substitution.
// A here-document outside a command substitution is always accepted, and its
// body is not inspected.
func findHereDocQuoteProblems(source string) []hereDocQuoteProblem {
	lines := strings.Split(source, "\n")
	var problems []hereDocQuoteProblem
	var pending []*pendingHereDoc
	var quotes []byte
	var commandSubs []shellCommandSub
	for index := 0; index < len(lines); index++ {
		line := lines[index]
		lineNumber := index + 1
		if len(pending) > 0 {
			current := pending[0]
			delimiterLine := line
			if current.stripTabs {
				delimiterLine = strings.TrimLeft(delimiterLine, "\t")
			}
			if delimiterLine == current.delimiter {
				if current.inCommandSub {
					problems = append(problems, quoteProblemsInHereDocBody(current.body)...)
				}
				pending = pending[1:]
				continue
			}
			current.body = append(current.body, hereDocBodyLine{number: lineNumber, text: line})
			continue
		}
		var linePending []*pendingHereDoc
		for i := 0; i < len(line); {
			topQuote := byte(0)
			if len(quotes) > 0 {
				topQuote = quotes[len(quotes)-1]
			}
			c := line[i]
			switch topQuote {
			case '\'':
				if c == '\'' {
					quotes = quotes[:len(quotes)-1]
				}
				i++
				continue
			case '"':
				if c == '\\' {
					if i+1 < len(line) {
						i += 2
					} else {
						i++
					}
					continue
				}
				if c == '"' {
					quotes = quotes[:len(quotes)-1]
				} else if c == '`' {
					quotes = append(quotes, '`')
				} else if c == '$' && i+1 < len(line) && line[i+1] == '(' {
					saved := append([]byte(nil), quotes...)
					commandSubs = append(commandSubs, shellCommandSub{quotes: saved})
					quotes = nil
					i += 2
					continue
				}
				i++
				continue
			case '`':
				if c == '\\' {
					if i+1 < len(line) {
						i += 2
					} else {
						i++
					}
					continue
				}
				if c == '`' {
					quotes = quotes[:len(quotes)-1]
				}
				i++
				continue
			}
			if c == '\\' {
				if i+1 < len(line) {
					i += 2
				} else {
					i++
				}
				continue
			}
			if c == '#' && shellWordStartsComment(line, i) {
				break
			}
			if c == '\'' || c == '"' || c == '`' {
				quotes = append(quotes, c)
				i++
				continue
			}
			if c == '$' && i+1 < len(line) && line[i+1] == '(' {
				saved := append([]byte(nil), quotes...)
				commandSubs = append(commandSubs, shellCommandSub{quotes: saved})
				quotes = nil
				i += 2
				continue
			}
			if len(commandSubs) > 0 && c == '(' {
				commandSubs[len(commandSubs)-1].parenDepth++
				i++
				continue
			}
			if len(commandSubs) > 0 && c == ')' {
				if commandSubs[len(commandSubs)-1].parenDepth > 0 {
					commandSubs[len(commandSubs)-1].parenDepth--
					i++
					continue
				}
				quotes = commandSubs[len(commandSubs)-1].quotes
				commandSubs = commandSubs[:len(commandSubs)-1]
				i++
				continue
			}
			if c == '<' && i+1 < len(line) && line[i+1] == '<' && (i+2 >= len(line) || line[i+2] != '<') {
				if match := hereDocOpener.FindStringSubmatch(line[i:]); match != nil {
					delimiter := match[2] + match[3] + match[4] + match[5]
					linePending = append(linePending, &pendingHereDoc{
						delimiter:    delimiter,
						stripTabs:    match[1] == "-",
						inCommandSub: len(commandSubs) > 0,
					})
					i += len(match[0])
					continue
				}
			}
			i++
		}
		pending = append(pending, linePending...)
	}
	for _, current := range pending {
		if current.inCommandSub {
			problems = append(problems, quoteProblemsInHereDocBody(current.body)...)
		}
	}
	return problems
}

func TestClientScriptsHereDocsInCommandSubstitutionsHavePairedQuotes(t *testing.T) {
	for _, rel := range clientScriptsForMacOSBash(t) {
		for _, problem := range findHereDocQuoteProblems(mustRead(t, rel)) {
			t.Errorf("%s:%d: here-document inside $(...) has an unmatched %s", rel, problem.line, quoteProblemName(problem.quote))
		}
	}
	const heredocInside = "x=$(cat <<'EOF'\n%s\nEOF\n)\n"
	const heredocOutside = "cat <<'EOF'\n%s\nEOF\n"
	// Each text below was checked once with /bin/bash -n (GNU bash 3.2.57)
	// on macOS: unmatched single quotes, double quotes and backticks inside
	// such a here-document are refused there, and the good texts are accepted.
	for _, tc := range []struct {
		name string
		text string
		want []hereDocQuoteProblem
	}{
		{"paired single quotes", fmt.Sprintf(heredocInside, "a 'b' c"), nil},
		{"paired double quotes", fmt.Sprintf(heredocInside, `a "b" c`), nil},
		{"paired backticks", fmt.Sprintf(heredocInside, "a `b` c"), nil},
		{"apostrophe inside double quotes", fmt.Sprintf(heredocInside, `say "it's" now`), nil},
		{"double quote inside single quotes", fmt.Sprintf(heredocInside, `say 'a " b'`), nil},
		{"backtick inside single quotes", fmt.Sprintf(heredocInside, "a '`' b"), nil},
		{"escaped apostrophe", fmt.Sprintf(heredocInside, `it\'s fine`), nil},
		{"pair across body lines", fmt.Sprintf(heredocInside, "a '\nb' c"), nil},
		{"unmatched apostrophe outside", fmt.Sprintf(heredocOutside, "it's"), nil},
		{"unmatched double quote outside", fmt.Sprintf(heredocOutside, `say "hi`), nil},
		{"unmatched backtick outside", fmt.Sprintf(heredocOutside, "a `b"), nil},
		{"unmatched single quote", fmt.Sprintf(heredocInside, "it's"), []hereDocQuoteProblem{{line: 2, quote: '\''}}},
		{"unmatched double quote", fmt.Sprintf(heredocInside, `say "hi`), []hereDocQuoteProblem{{line: 2, quote: '"'}}},
		{"unmatched backtick", fmt.Sprintf(heredocInside, "a `b"), []hereDocQuoteProblem{{line: 2, quote: '`'}}},
		{"unmatched quote on later line", "x=$(cat <<'EOF'\nfirst\nit's\nEOF\n)\n", []hereDocQuoteProblem{{line: 3, quote: '\''}}},
		{"unmatched backtick inside double quotes", fmt.Sprintf(heredocInside, "say \"a ` b\""), []hereDocQuoteProblem{{line: 2, quote: '`'}}},
		{"unmatched quote in double-quoted command substitution", "x=\"$(cat <<'EOF'\nit's\nEOF\n)\"\n", []hereDocQuoteProblem{{line: 2, quote: '\''}}},
		{"paired quote in double-quoted command substitution", "x=\"$(cat <<'EOF'\na 'b' c\nEOF\n)\"\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := findHereDocQuoteProblems(tc.text)
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Fatalf("problems = %v, want %v", got, tc.want)
			}
		})
	}
}

// clientCurlCommand is one curl command start found in shell source.
type clientCurlCommand struct {
	line     int
	after    string
	lineText string
}

var (
	curlCommandWord    = regexp.MustCompile(`\bcurl\b`)
	curlAssignmentWord = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=.*$`)
	curlShellC         = regexp.MustCompile(`(?:^|\n|[\s;&|(])(?:/[^\s;&|(]+/)?(?:ba|da)?sh[ \t]+-c[ \t]+$`)
	curlPrefixWords    = map[string]bool{
		"if": true, "elif": true, "then": true, "else": true, "do": true,
		"while": true, "until": true, "!": true, "exec": true, "sudo": true,
		"time": true, "command": true, "builtin": true, "nohup": true,
		"env": true, "{": true, "}": true,
	}
)

type curlMasker struct {
	text string
	out  []byte
}

type curlHereDoc struct {
	delimiter string
	stripTabs bool
}

func (m *curlMasker) maskCode(i int, stopParen bool, depth int) int {
	var pending []curlHereDoc
	for i < len(m.text) {
		c := m.text[i]
		if c == '\r' {
			m.out[i] = ' '
			i++
			continue
		}
		if c == '\n' {
			m.out[i] = '\n'
			i++
			for _, doc := range pending {
				i = m.skipHereDoc(i, doc)
			}
			pending = nil
			continue
		}
		if c == '#' && (i == 0 || m.text[i-1] == '\n' || m.text[i-1] == '\r' ||
			shellWordStartsComment(m.text[:i], i)) {
			for i < len(m.text) && m.text[i] != '\n' {
				m.out[i] = ' '
				i++
			}
			continue
		}
		if c == '\'' {
			j := strings.IndexByte(m.text[i+1:], '\'')
			if j < 0 {
				j = len(m.text)
			} else {
				j = i + 1 + j
			}
			if curlShellC.MatchString(m.text[:i]) {
				m.out[i] = ';'
				bodyStart, bodyEnd := i+1, j
				subText := m.text[bodyStart:bodyEnd]
				sub := &curlMasker{text: subText, out: make([]byte, len(subText))}
				for k := range sub.out {
					sub.out[k] = ' '
				}
				sub.maskCode(0, false, 0)
				copy(m.out[bodyStart:bodyEnd], sub.out)
				if j < len(m.text) {
					m.out[j] = ';'
				}
				i = j + 1
				continue
			}
			for k := i; k <= j && k < len(m.text); k++ {
				if m.text[k] == '\n' {
					m.out[k] = '\n'
				} else {
					m.out[k] = ' '
				}
			}
			i = j + 1
			continue
		}
		if c == '"' {
			i = m.maskDoubleQuote(i)
			continue
		}
		if c == '`' {
			j := strings.IndexByte(m.text[i+1:], '`')
			end := len(m.text)
			if j >= 0 {
				end = i + 1 + j
			}
			for k := i; k <= end && k < len(m.text); k++ {
				if m.text[k] == '\n' {
					m.out[k] = '\n'
				} else {
					m.out[k] = ' '
				}
			}
			i = end + 1
			continue
		}
		if c == '<' && i+1 < len(m.text) && m.text[i+1] == '<' &&
			(i+2 >= len(m.text) || m.text[i+2] != '<') {
			if match := hereDocOpener.FindStringSubmatch(m.text[i:]); match != nil {
				delimiter := match[2] + match[3] + match[4] + match[5]
				if delimiter != "" {
					pending = append(pending, curlHereDoc{delimiter: delimiter, stripTabs: match[1] == "-"})
					for k := 0; k < len(match[0]); k++ {
						m.out[i+k] = ' '
					}
					i += len(match[0])
					continue
				}
			}
		}
		if stopParen {
			if c == '(' {
				depth++
				m.out[i] = '('
				i++
				continue
			}
			if c == ')' {
				if depth == 0 {
					m.out[i] = ' '
					return i + 1
				}
				depth--
				m.out[i] = ')'
				i++
				continue
			}
		}
		if c == '\\' {
			m.out[i] = ' '
			if i+1 < len(m.text) {
				if m.text[i+1] == '\n' {
					m.out[i+1] = '\n'
				} else {
					m.out[i+1] = ' '
				}
				i += 2
			} else {
				i++
			}
			continue
		}
		m.out[i] = c
		i++
	}
	return i
}

func (m *curlMasker) maskDoubleQuote(i int) int {
	m.out[i] = ' '
	i++
	for i < len(m.text) {
		c := m.text[i]
		if c == '"' {
			m.out[i] = ' '
			return i + 1
		}
		if c == '\\' {
			m.out[i] = ' '
			if i+1 < len(m.text) {
				if m.text[i+1] == '\n' {
					m.out[i+1] = '\n'
				} else {
					m.out[i+1] = ' '
				}
				i += 2
			} else {
				i++
			}
			continue
		}
		if c == '$' && i+1 < len(m.text) && m.text[i+1] == '(' {
			m.out[i] = ' '
			m.out[i+1] = '('
			i = m.maskCode(i+2, true, 0)
			continue
		}
		if c == '\n' {
			m.out[i] = '\n'
		} else {
			m.out[i] = ' '
		}
		i++
	}
	return i
}

func (m *curlMasker) skipHereDoc(i int, doc curlHereDoc) int {
	for i < len(m.text) {
		end := strings.IndexByte(m.text[i:], '\n')
		lineEnd := len(m.text)
		next := len(m.text)
		if end >= 0 {
			lineEnd = i + end
			next = lineEnd + 1
		}
		for k := i; k < lineEnd; k++ {
			m.out[k] = ' '
		}
		line := strings.TrimSuffix(m.text[i:lineEnd], "\r")
		if doc.stripTabs {
			line = strings.TrimLeft(line, "\t")
		}
		if next < len(m.text) {
			m.out[lineEnd] = '\n'
		}
		if line == doc.delimiter {
			return next
		}
		i = next
	}
	return i
}

func curlCommandAtStart(masked string, index int) bool {
	start := index
	for start > 0 {
		c := masked[start-1]
		if c == '\n' || c == ';' || c == '|' || c == '&' || c == '(' || c == ')' ||
			c == '{' || c == '}' || c == '<' || c == '>' {
			break
		}
		start--
	}
	segment := strings.TrimSpace(masked[start:index])
	if segment == "" {
		return true
	}
	for _, word := range strings.Fields(segment) {
		if curlPrefixWords[word] || curlAssignmentWord.MatchString(word) {
			continue
		}
		return false
	}
	return true
}

// clientCurlCommands returns each curl command start in shell source. It
// finds curl after operators, prefixes, parentheses and command
// substitutions, and leaves alone comments, messages, quoted strings and
// here-documents.
func clientCurlCommands(source string) []clientCurlCommand {
	masker := &curlMasker{text: source, out: make([]byte, len(source))}
	for i := range masker.out {
		if source[i] == '\n' {
			masker.out[i] = '\n'
		} else {
			masker.out[i] = ' '
		}
	}
	masker.maskCode(0, false, 0)
	masked := string(masker.out)
	lines := strings.Split(source, "\n")
	var commands []clientCurlCommand
	for _, loc := range curlCommandWord.FindAllStringIndex(masked, -1) {
		if !curlCommandAtStart(masked, loc[0]) {
			continue
		}
		line := 1 + strings.Count(masked[:loc[0]], "\n")
		after := source[loc[1]:]
		if cut := strings.IndexByte(after, '\n'); cut >= 0 {
			after = after[:cut]
		}
		lineText := ""
		if line <= len(lines) {
			lineText = lines[line-1]
		}
		commands = append(commands, clientCurlCommand{
			line:     line,
			after:    strings.TrimSpace(after),
			lineText: lineText,
		})
	}
	return commands
}

func TestClientCurlCommandSearchFindsAndLeavesAlone(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		text string
		want int
	}{
		{"line start", `curl --silent URL`, 1},
		{"assignment command substitution", `answer="$(curl --silent URL)"`, 1},
		{"pipe", `printf '{}' | curl --silent URL`, 1},
		{"and", `true && curl --silent URL`, 1},
		{"or", `true || curl --silent URL`, 1},
		{"semicolon", `true; curl --silent URL`, 1},
		{"subshell", `(curl --silent URL)`, 1},
		{"substitution", `$(curl --silent URL)`, 1},
		{"if and exec", "if ! exec curl --silent URL", 1},
		{"sh c string", `sh -c 'curl --silent URL'`, 1},
		{"quiet still command", `curl -q --silent URL`, 1},
		{"comment", `# curl --silent URL`, 0},
		{"comment after text", "true\n# curl --silent URL\n", 0},
		{"double quoted message", `echo "curl --silent URL"`, 0},
		{"message with apostrophe", `echo "the service's curl failed"`, 0},
		{"assigned message", `detail="curl failed"`, 0},
		{"single quoted print", `printf '+ curl --silent URL\n'`, 0},
		{"argument", `require_command curl`, 0},
		{"echo word", `echo curl --silent URL`, 0},
		{"here document", "cat <<'EOF'\ncurl --silent URL\nEOF\n", 0},
		{"unquoted here document", "cat <<EOF\ncurl --silent URL\nEOF\n", 0},
		{"here document inside substitution", "x=$(cat <<'EOF'\ncurl --silent URL\nEOF\n)\n", 0},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			if got := len(clientCurlCommands(tc.text)); got != tc.want {
				t.Errorf("found %d curl commands in %q, want %d", got, tc.text, tc.want)
			}
		})
	}
}

// The client scripts start every curl with -q as its first argument.
func TestClientScriptsStartEveryCurlWithQ(t *testing.T) {
	t.Parallel()
	sites := map[string]int{}
	for _, rel := range clientScriptsForMacOSBash(t) {
		body, err := os.ReadFile(repoPath(rel))
		if err != nil {
			t.Fatal(err)
		}
		for _, command := range clientCurlCommands(string(body)) {
			sites[rel]++
			if command.after == "" || !strings.HasPrefix(command.after, "-q") ||
				(len(command.after) > 2 && command.after[2] != ' ' &&
					command.after[2] != '\t' && command.after[2] != '\'' &&
					command.after[2] != '"') {
				t.Errorf("%s:%d starts curl without -q first: %s",
					rel, command.line, command.lineText)
			}
		}
	}
	for _, rel := range []string{
		"scripts/internal/client_failures.sh",
		"scripts/internal/bringup.sh",
		"scripts/internal/nomad_acl.sh",
		"scripts/72_supported_local_setup.sh",
		"scripts/73_supported_local_proof.sh",
	} {
		if sites[rel] == 0 {
			t.Errorf("%s has no curl command found by the scan", rel)
		}
	}
}
