package scripts_test

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Box runs 59 and 60 (2026-12-06, finding F3): scripts/60_execute_loop.sh
// always published its input spec first, so it could not run an artifact
// that was already published. With --artifact-digest it runs that artifact
// and publishes nothing. These tests run the loop against a stand-in curl
// that answers like AGS and ES and records every request, so they need no
// services and run on the macOS runner too.

// stubCurlProgram stands in for curl as the client helpers call it
// (client_run_request in scripts/internal/client_failures.sh, and
// curl_tls_get_to_file in scripts/internal/bringup.sh): it writes a canned
// answer to the --output file, or to stdout without one, prints the HTTP
// status for --write-out "%{http_code}", exits 22 on an error status with
// --fail-with-body, and appends each request, with its JSON body and the
// client certificate and key it names, to the file STUB_CURL_LOG names.
const stubCurlProgram = `#!/usr/bin/env python3
import json, os, shutil, sys, time

args = sys.argv[1:]
output = None
write_out = None
fail_with_body = False
method = "GET"
body = None
cert = None
key = None
connect_timeout = None
max_time = None
url = None
index = 0
while index < len(args):
    arg = args[index]
    if arg in ("--output", "--write-out", "-X", "--data", "--cacert", "--cert", "--key", "--resolve", "-H", "--connect-timeout", "--max-time"):
        value = args[index + 1]
        if arg == "--output":
            output = value
        elif arg == "--write-out":
            write_out = value
        elif arg == "-X":
            method = value
        elif arg == "--data":
            with open(value[1:], encoding="utf-8") as handle:
                body = json.load(handle)
        elif arg == "--cert":
            cert = value
        elif arg == "--key":
            key = value
        elif arg == "--connect-timeout":
            connect_timeout = value
        elif arg == "--max-time":
            max_time = value
        index += 2
        continue
    if arg == "--fail-with-body":
        fail_with_body = True
    elif not arg.startswith("-"):
        url = arg
    index += 1

path = "/" + url.split("://", 1)[1].split("/", 1)[1]
with open(os.environ["STUB_CURL_LOG"], "a", encoding="utf-8") as log:
    entry = {"method": method, "path": path, "body": body, "cert": cert, "key": key,
             "connect_timeout": connect_timeout, "max_time": max_time,
             "first_arg": args[0] if args else ""}
    log.write(json.dumps(entry) + "\n")

def wait_for_release(marker_env, release_env):
    marker = os.environ.get(marker_env)
    if not marker:
        return
    with open(marker, "w", encoding="utf-8") as handle:
        handle.write("request waiting\n")
    release = os.environ.get(release_env)
    deadline = time.monotonic() + 110
    while (not release or not os.path.exists(release)) and time.monotonic() < deadline:
        time.sleep(0.02)
    if not release or not os.path.exists(release):
        sys.stderr.write("stand-in curl timed out waiting for its release file\n")
        raise SystemExit(1)

if path == "/v1/artifacts:publish":
    wait_for_release("STUB_PUBLISH_WAIT_MARKER", "STUB_PUBLISH_WAIT_RELEASE")
if path == "/v1/executions:prepare":
    wait_for_release("STUB_PREPARE_WAIT_MARKER", "STUB_PREPARE_WAIT_RELEASE")
if path == "/v1/executions:submit":
    wait_for_release("STUB_SUBMIT_WAIT_MARKER", "STUB_SUBMIT_WAIT_RELEASE")
if path.endswith("/status"):
    wait_for_release("STUB_STATUS_WAIT_MARKER", "STUB_STATUS_WAIT_RELEASE")
if path.endswith("/logs"):
    wait_for_release("STUB_LOGS_WAIT_MARKER", "STUB_LOGS_WAIT_RELEASE")
if path.endswith("/result"):
    wait_for_release("STUB_RESULT_WAIT_MARKER", "STUB_RESULT_WAIT_RELEASE")

if path == "/v1/executions:submit" and os.environ.get("STUB_SUBMIT_HANG_MARKER"):
    with open(os.environ["STUB_SUBMIT_HANG_MARKER"], "w", encoding="utf-8") as marker:
        marker.write("submit request arrived\n")
    deadline = time.monotonic() + 110
    while time.monotonic() < deadline:
        time.sleep(1)
    sys.stderr.write("stand-in curl timed out holding the submit request\n")
    raise SystemExit(1)

if path == "/v1/executions:prepare" and os.environ.get("STUB_PREPARE_DELAY_MARKER"):
    with open(os.environ["STUB_PREPARE_DELAY_MARKER"], "w", encoding="utf-8") as marker:
        marker.write("prepare request arrived\n")
    time.sleep(2)

if path == "/v1/executions:submit" and os.environ.get("STUB_SUBMIT_DELAY_MARKER"):
    with open(os.environ["STUB_SUBMIT_DELAY_MARKER"], "w", encoding="utf-8") as marker:
        marker.write("submit request arrived\n")
    time.sleep(2)

if path.endswith("/status") and os.environ.get("STUB_STATUS_HANG_MARKER"):
    with open(os.environ["STUB_STATUS_HANG_MARKER"], "w", encoding="utf-8") as marker:
        marker.write("status request arrived\n")
    deadline = time.monotonic() + 110
    while time.monotonic() < deadline:
        time.sleep(1)
    sys.stderr.write("stand-in curl timed out holding the status request\n")
    raise SystemExit(1)

if path.endswith("/status") and os.environ.get("STUB_STATUS_REMOVE_TMPDIR"):
    shutil.rmtree(os.environ["STUB_STATUS_REMOVE_TMPDIR"], ignore_errors=True)

if path.endswith("/status") and os.environ.get("STUB_STATUS_CURL_EXIT"):
    if output is not None:
        with open(output, "wb"):
            pass
    detail = os.environ.get("STUB_STATUS_STDERR", "")
    if detail:
        sys.stderr.write(detail)
    raise SystemExit(int(os.environ["STUB_STATUS_CURL_EXIT"]))
if path.endswith("/logs") and os.environ.get("STUB_LOGS_CURL_EXIT"):
    if output is not None:
        with open(output, "wb"):
            pass
    detail = os.environ.get("STUB_LOGS_STDERR", "")
    if detail:
        sys.stderr.write(detail)
    raise SystemExit(int(os.environ["STUB_LOGS_CURL_EXIT"]))
if path.endswith(":cancel") and method == "POST" and os.environ.get("STUB_CANCEL_CURL_EXIT"):
    if output is not None:
        with open(output, "wb"):
            pass
    detail = os.environ.get("STUB_CANCEL_STDERR", "")
    if detail:
        sys.stderr.write(detail)
    raise SystemExit(int(os.environ["STUB_CANCEL_CURL_EXIT"]))

def requests_of(wanted):
    with open(os.environ["STUB_CURL_LOG"], encoding="utf-8") as log:
        return sum(1 for line in log if json.loads(line)["path"] == wanted)

if path == "/v1/executions:submit" and os.environ.get("STUB_SUBMIT_CURL_EXIT"):
    failure_body = os.environ.get("STUB_SUBMIT_FAILURE_BODY", "")
    if failure_body and output is not None:
        with open(output, "wb") as handle:
            handle.write(failure_body.encode("utf-8"))
    detail = os.environ.get("STUB_SUBMIT_STDERR", "")
    if detail:
        sys.stderr.write(detail)
    raise SystemExit(int(os.environ["STUB_SUBMIT_CURL_EXIT"]))
status, answer = 404, {"code": "not_found"}
if path == "/health":
    status = int(os.environ.get("STUB_HEALTH_STATUS", "200"))
    if os.environ.get("STUB_HEALTH_EMPTY_ANSWER") == "1":
        answer = b""
    elif "STUB_HEALTH_BODY_HEX" in os.environ:
        answer = bytes.fromhex(os.environ["STUB_HEALTH_BODY_HEX"])
    elif "STUB_HEALTH_BODY" in os.environ:
        answer = os.environ["STUB_HEALTH_BODY"].encode("utf-8")
    else:
        answer = json.dumps({"status": "ok", "ready": True}).encode("utf-8")
elif path == "/v1/artifacts:publish":
    if os.environ.get("STUB_PUBLISH_CURL_EXIT"):
        failure_body = os.environ.get("STUB_PUBLISH_FAILURE_BODY", "")
        if output is not None:
            with open(output, "wb") as handle:
                handle.write(failure_body.encode("utf-8"))
        detail = os.environ.get("STUB_PUBLISH_STDERR", "")
        if detail:
            sys.stderr.write(detail)
        raise SystemExit(int(os.environ["STUB_PUBLISH_CURL_EXIT"]))
    status, answer = 200, {"artifact_digest": os.environ["STUB_PUBLISHED_DIGEST"]}
elif path == "/v1/executions:prepare":
    if os.environ.get("STUB_PREPARE_CURL_EXIT"):
        failure_body = os.environ.get("STUB_PREPARE_FAILURE_BODY", "")
        if output is not None:
            with open(output, "wb") as handle:
                handle.write(failure_body.encode("utf-8"))
        detail = os.environ.get("STUB_PREPARE_STDERR", "")
        if detail:
            sys.stderr.write(detail)
        raise SystemExit(int(os.environ["STUB_PREPARE_CURL_EXIT"]))
    status, answer = 200, {"success": True}
elif path == "/v1/executions:submit":
    if os.environ.get("STUB_SUBMIT_STATUS"):
        status = int(os.environ["STUB_SUBMIT_STATUS"])
        answer = os.environ.get("STUB_SUBMIT_BODY", "")
    else:
        status, answer = 202, {"run_id": "run-0123456789abcdef", "status": "submitted"}
elif path.endswith("/status"):
    status, answer = 200, {"status": "terminal", "terminal": True, "exit_code": int(os.environ.get("STUB_EXIT_CODE", "0"))}
    ended = os.environ.get("STUB_ENDS_AFTER_RUNNING_LOGS") and requests_of(path[:-len("/status")] + "/logs") > 0
    if (os.environ.get("STUB_RUNNING_LOGS") or os.environ.get("STUB_RUNNING")) and not ended:
        status, answer = 200, {"status": "running", "terminal": False}
    if os.environ.get("STUB_STATUS_SUBMITTED_MARKER"):
        status, answer = 200, {"status": "submitted", "terminal": False}
    if os.environ.get("STUB_STATUS_STATUS"):
        status = int(os.environ["STUB_STATUS_STATUS"])
        answer = os.environ.get("STUB_STATUS_BODY", "")
elif path.endswith("/logs"):
    logs_requests = requests_of(path)
    refused_up_to = int(os.environ.get("STUB_LOGS_REFUSED_UP_TO", sys.maxsize))
    if os.environ.get("STUB_RUNNING_LOGS") and logs_requests == 1:
        status, answer = 200, os.environ["STUB_RUNNING_LOGS"]
    elif os.environ.get("STUB_LOGS_STATUS") and logs_requests <= refused_up_to:
        status = int(os.environ["STUB_LOGS_STATUS"])
        answer = os.environ.get("STUB_LOGS_BODY", "")
    else:
        status, answer = 200, "STUB-WORKLOAD-LOG\n"
elif path.endswith("/result") and os.environ.get("STUB_RESULT_CODE"):
    status, answer = 200, "STUB-RESULT\n"
    if requests_of(path) <= int(os.environ.get("STUB_RESULT_REFUSED_UP_TO", sys.maxsize)):
        status, answer = 409, {"success": False, "error": "refused by ES", "code": os.environ["STUB_RESULT_CODE"]}
elif path.endswith("/result"):
    status, answer = 200, "STUB-RESULT\n"
elif path.endswith(":cancel") and method == "POST":
    if os.environ.get("STUB_CANCEL_STATUS"):
        status = int(os.environ["STUB_CANCEL_STATUS"])
        answer = os.environ.get("STUB_CANCEL_BODY", "")
    else:
        status, answer = 200, {"status": "cancel_requested"}
if isinstance(answer, str):
    text = answer.encode("utf-8")
elif isinstance(answer, bytes):
    text = answer
else:
    text = json.dumps(answer).encode("utf-8")
if output is None:
    sys.stdout.buffer.write(text)
else:
    with open(output, "wb") as handle:
        handle.write(text)
if path == "/v1/executions:submit" and write_out is not None and os.environ.get("STUB_SUBMIT_BODY_WAIT_MARKER"):
    with open(os.environ["STUB_SUBMIT_BODY_WAIT_MARKER"], "w", encoding="utf-8") as marker:
        marker.write("body written\n")
    deadline = time.monotonic() + 110
    while time.monotonic() < deadline:
        time.sleep(0.05)
if write_out is not None and os.environ.get("STUB_HEALTH_OMIT_STATUS") != "1":
    sys.stdout.buffer.write(write_out.replace("%{http_code}", str(status)).encode("utf-8"))
if path == "/health" and os.environ.get("STUB_HEALTH_CURL_EXIT"):
    detail = os.environ.get("STUB_HEALTH_STDERR", "")
    if detail:
        sys.stderr.write(detail)
    raise SystemExit(int(os.environ["STUB_HEALTH_CURL_EXIT"]))
if fail_with_body and status >= 400:
    raise SystemExit(22)
if path.endswith("/status") and os.environ.get("STUB_STATUS_SUBMITTED_MARKER"):
    with open(os.environ["STUB_STATUS_SUBMITTED_MARKER"], "w", encoding="utf-8") as marker:
        marker.write("submitted status answered\n")
`

const (
	stubPublishedDigest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	// Every lower-case hex digit, so that the loop's digest check must
	// accept each of them.
	stubRunDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

type stubCurlCall struct {
	Method         string         `json:"method"`
	Path           string         `json:"path"`
	Body           map[string]any `json:"body"`
	Cert           string         `json:"cert"`
	Key            string         `json:"key"`
	ConnectTimeout string         `json:"connect_timeout"`
	MaxTime        string         `json:"max_time"`
	FirstArg       string         `json:"first_arg"`
}

type clientScriptRun struct {
	output   string
	exitCode int
	calls    []stubCurlCall
	workdirs []string
}

// clientStubWorkspace holds the stand-in curl, readable stand-ins for the
// CA bundle and the caller's certificate and key, and the request log.
type clientStubWorkspace struct {
	dir string
	bin string
	log string
}

func newClientStubWorkspace(t *testing.T) clientStubWorkspace {
	t.Helper()
	dir := clientPrivateTempDir(t)
	ws := clientStubWorkspace{dir: dir, bin: filepath.Join(dir, "bin"), log: filepath.Join(dir, "curl-requests.jsonl")}
	if err := os.Mkdir(ws.bin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws.bin, "curl"), []byte(stubCurlProgram), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ca.pem", "caller-cert.pem", "caller-key.pem"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("stand-in\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return ws
}

// env is the whole environment of a client helper: the stand-in curl ahead
// of the test's own PATH, the URLs, the CA bundle and the caller's
// credential, and extra. A name that extra sets to "" is left out.
func (ws clientStubWorkspace) env(extra map[string]string) []string {
	values := map[string]string{
		"PATH":                  ws.bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME":                  ws.dir,
		"TMPDIR":                ws.dir,
		"LANG":                  "C",
		"AGS_URL":               "https://ags.stub.test:8444",
		"ES_URL":                "https://es.stub.test:8445",
		"CA_CERT":               filepath.Join(ws.dir, "ca.pem"),
		"CALLER_CERT":           filepath.Join(ws.dir, "caller-cert.pem"),
		"CALLER_KEY":            filepath.Join(ws.dir, "caller-key.pem"),
		"STUB_CURL_LOG":         ws.log,
		"STUB_PUBLISHED_DIGEST": stubPublishedDigest,
	}
	for name, value := range extra {
		values[name] = value
	}
	var env []string
	for name, value := range values {
		if value == "" {
			continue
		}
		env = append(env, name+"="+value)
	}
	return env
}

// run starts a client helper with the given bash, at the repository root,
// and returns its combined output, exit code and the requests it made.
func (ws clientStubWorkspace) run(t *testing.T, bash string, script string, args []string, extra map[string]string) clientScriptRun {
	t.Helper()
	if err := os.WriteFile(ws.log, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bash, append([]string{repoPath(script)}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = ws.env(extra)
	output, err := cmd.CombinedOutput()
	run := clientScriptRun{output: string(output)}
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run %s: %v", script, err)
		}
		run.exitCode = exitErr.ExitCode()
	}
	run.calls = readStubCurlCalls(t, ws.log)
	if base, ok := extra["WORKDIR_BASE"]; ok {
		entries, err := os.ReadDir(base)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		for _, entry := range entries {
			run.workdirs = append(run.workdirs, filepath.Join(base, entry.Name()))
		}
	}
	return run
}

func readStubCurlCalls(t *testing.T, path string) []stubCurlCall {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var calls []stubCurlCall
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 1<<20), 1<<20)
	for scanner.Scan() {
		var call stubCurlCall
		if err := json.Unmarshal(scanner.Bytes(), &call); err != nil {
			t.Fatalf("stand-in curl log line %q: %v", scanner.Text(), err)
		}
		calls = append(calls, call)
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return calls
}

func stubCallPaths(calls []stubCurlCall) []string {
	var paths []string
	for _, call := range calls {
		paths = append(paths, call.Method+" "+call.Path)
	}
	return paths
}

// executeLoopSpec writes an input spec for the loop. A full spec has what a
// publish needs; a spec for a run by digest has only what that run reads.
func executeLoopSpec(t *testing.T, dir string, full bool) string {
	t.Helper()
	spec := map[string]any{
		"name": "digest-run",
		"derivation_spec": map[string]any{
			"platform": "docker",
			"kind":     "static-script",
			"metadata": map[string]any{"z": "last", "a": "first"},
		},
		"publish": map[string]any{
			"derivation": map[string]any{"output_id": "runtime"},
		},
		"prepare": map[string]any{"env": map[string]any{"APP_MODE": "test"}},
		"submit": map[string]any{
			"mode":            "async",
			"resources":       map[string]any{"cpu": 10, "memory_mb": 128},
			"timeout_seconds": 60,
		},
	}
	if full {
		if err := os.WriteFile(filepath.Join(dir, "artifact.tar.gz"), []byte("stand-in payload"), 0o600); err != nil {
			t.Fatal(err)
		}
		spec["payload_path"] = "./artifact.tar.gz"
		spec["intent"] = map[string]any{"kind": "static-script-smoke"}
		spec["build_log"] = map[string]any{"inline": "build log\n"}
		spec["publish"] = map[string]any{
			"artifact_type":     "static-script",
			"runtime_interface": map[string]any{"environment_variables": []any{"APP_MODE"}, "required_capabilities": []any{}},
			"provenance":        map[string]any{"policy_decisions": []any{map[string]any{"rule": "allow", "result": "applied"}}},
			"derivation":        map[string]any{"output_id": "runtime"},
			"access":            map[string]any{"network_access": false},
			"workload":          map[string]any{"target_platform": "docker"},
		}
	}
	body, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "input.json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

type executeLoopSummary struct {
	OK                   bool   `json:"ok"`
	FailedPhase          string `json:"failed_phase"`
	FailureCategory      string `json:"failure_category"`
	Message              string `json:"message"`
	ErrorCode            string `json:"error_code"`
	HTTPStatus           *int   `json:"http_status"`
	NextStep             string `json:"next_step"`
	ArtifactDigest       string `json:"artifact_digest"`
	IntentDigest         string `json:"intent_digest"`
	DerivationSpecDigest string `json:"derivation_spec_digest"`
	BuildLogDigest       string `json:"build_log_digest"`
	RunID                string `json:"run_id"`
	LogsAvailable        bool   `json:"logs_available"`
}

func readExecuteLoopSummary(t *testing.T, run clientScriptRun) executeLoopSummary {
	t.Helper()
	if len(run.workdirs) != 1 {
		t.Fatalf("expected one workdir, found %v; output:\n%s", run.workdirs, run.output)
	}
	body, err := os.ReadFile(filepath.Join(run.workdirs[0], "summary.json"))
	if err != nil {
		t.Fatalf("read summary: %v; output:\n%s", err, run.output)
	}
	var summary executeLoopSummary
	if err := json.Unmarshal(body, &summary); err != nil {
		t.Fatalf("decode summary %s: %v", body, err)
	}
	return summary
}

func invocationOf(t *testing.T, call stubCurlCall) map[string]any {
	t.Helper()
	invocation, ok := call.Body["invocation"].(map[string]any)
	if !ok {
		t.Fatalf("%s %s has no invocation: %v", call.Method, call.Path, call.Body)
	}
	return invocation
}

// runExecuteLoopPublishThenByDigest runs the loop once the usual way, with a
// full spec, and then by digest, with a spec that has only what a run by
// digest reads and with no AGS_URL. It checks both runs and returns them.
func runExecuteLoopPublishThenByDigest(t *testing.T, bash string, digestArgs func(spec string) []string) (clientScriptRun, clientScriptRun) {
	t.Helper()
	ws := newClientStubWorkspace(t)

	published := ws.run(t, bash, "scripts/60_execute_loop.sh", []string{executeLoopSpec(t, t.TempDir(), true)},
		map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "published")})
	if published.exitCode != 0 {
		t.Fatalf("published run failed with %d:\n%s", published.exitCode, published.output)
	}
	wantPublished := []string{
		"POST /v1/artifacts:publish",
		"POST /v1/executions:prepare",
		"POST /v1/executions:submit",
		"GET /v1/executions/run-0123456789abcdef/status",
		"GET /v1/executions/run-0123456789abcdef/logs",
	}
	if got := stubCallPaths(published.calls); strings.Join(got, "\n") != strings.Join(wantPublished, "\n") {
		t.Fatalf("published run made requests\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(wantPublished, "\n  "))
	}
	publishedDerivation := published.calls[0].Body["admission"].(map[string]any)["derivation"].(map[string]any)["derivation_spec_digest"]
	if got := invocationOf(t, published.calls[1])["artifact_digest"]; got != stubPublishedDigest {
		t.Fatalf("published run prepared artifact %v, want the digest AGS answered, %s", got, stubPublishedDigest)
	}
	publishedSummary := readExecuteLoopSummary(t, published)
	if !publishedSummary.OK || publishedSummary.ArtifactDigest != stubPublishedDigest || publishedSummary.IntentDigest == "" || publishedSummary.BuildLogDigest == "" {
		t.Fatalf("published run summary %+v", publishedSummary)
	}

	byDigest := ws.run(t, bash, "scripts/60_execute_loop.sh", digestArgs(executeLoopSpec(t, t.TempDir(), false)),
		map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "by-digest"), "AGS_URL": ""})
	if byDigest.exitCode != 0 {
		t.Fatalf("run by digest failed with %d:\n%s", byDigest.exitCode, byDigest.output)
	}
	want := wantPublished[1:]
	if got := stubCallPaths(byDigest.calls); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("run by digest made requests\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
	for _, call := range byDigest.calls[:2] {
		invocation := invocationOf(t, call)
		if invocation["artifact_digest"] != stubRunDigest {
			t.Errorf("%s names artifact %v, want %s", call.Path, invocation["artifact_digest"], stubRunDigest)
		}
		if invocation["derivation_spec_digest"] != publishedDerivation {
			t.Errorf("%s names derivation spec %v, want the published run's %v", call.Path, invocation["derivation_spec_digest"], publishedDerivation)
		}
		if invocation["output_id"] != "runtime" {
			t.Errorf("%s names output %v, want runtime", call.Path, invocation["output_id"])
		}
		if env, _ := invocation["env"].(map[string]any); env["APP_MODE"] != "test" {
			t.Errorf("%s env %v, want APP_MODE=test", call.Path, invocation["env"])
		}
	}
	if byDigest.calls[1].Body["mode"] != "async" || byDigest.calls[1].Body["timeout_seconds"] != float64(60) {
		t.Errorf("submit body %v lacks the spec's mode or timeout", byDigest.calls[1].Body)
	}
	summary := readExecuteLoopSummary(t, byDigest)
	if !summary.OK || summary.ArtifactDigest != stubRunDigest || summary.RunID != "run-0123456789abcdef" || !summary.LogsAvailable {
		t.Fatalf("run by digest summary %+v", summary)
	}
	if summary.IntentDigest != "" || summary.BuildLogDigest != "" || summary.DerivationSpecDigest != publishedDerivation {
		t.Fatalf("run by digest summary names publish inputs or another derivation spec: %+v", summary)
	}
	for _, name := range []string{"publish.json", "publish-response.json", "intent.json", "build.log", "computed-digests.json"} {
		if _, err := os.Stat(filepath.Join(byDigest.workdirs[0], name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("run by digest wrote %s (err %v)", name, err)
		}
	}
	if !strings.Contains(byDigest.output, "publish: skipped artifact_digest="+stubRunDigest) {
		t.Errorf("run by digest does not say it skipped publish:\n%s", byDigest.output)
	}
	return published, byDigest
}

func TestExecuteLoopRunsAPublishedArtifactByDigestWithoutPublishing(t *testing.T) {
	for name, digestArgs := range map[string]func(spec string) []string{
		"option before the spec": func(spec string) []string { return []string{"--artifact-digest", stubRunDigest, spec} },
		"option after the spec":  func(spec string) []string { return []string{spec, "--artifact-digest=" + stubRunDigest} },
		"spec after --":          func(spec string) []string { return []string{"--artifact-digest", stubRunDigest, "--", spec} },
	} {
		t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
			runExecuteLoopPublishThenByDigest(t, "bash", digestArgs)
		})
	}
}

// A mistyped option must stop the loop before any request: a run that went
// on to publish would register the payload under a new artifact.
func TestExecuteLoopRefusesABadArtifactDigestOptionBeforeAnyRequest(t *testing.T) {
	ws := newClientStubWorkspace(t)
	spec := executeLoopSpec(t, t.TempDir(), true)
	upper := "sha256:" + strings.Repeat("A", 64)
	short := "sha256:" + strings.Repeat("a", 63)
	long := "sha256:" + strings.Repeat("a", 65)
	prefixed := "xsha256:" + strings.Repeat("a", 64)
	nonHex := "sha256:" + strings.Repeat("a", 63) + "g"
	noColon := "sha256" + strings.Repeat("a", 64)
	otherAlgorithm := "sha512:" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"upper-case hex", []string{"--artifact-digest", upper, spec}, "--artifact-digest must be sha256: and 64 lower-case hex characters: " + upper},
		{"63 hex characters", []string{"--artifact-digest=" + short, spec}, "--artifact-digest must be sha256: and 64 lower-case hex characters: " + short},
		{"no label", []string{"--artifact-digest", strings.Repeat("a", 64), spec}, "--artifact-digest must be sha256: and 64 lower-case hex characters: " + strings.Repeat("a", 64)},
		{"empty value", []string{"--artifact-digest=", spec}, "--artifact-digest must be sha256: and 64 lower-case hex characters: "},
		{"65 hex characters", []string{"--artifact-digest", long, spec}, "--artifact-digest must be sha256: and 64 lower-case hex characters: " + long},
		{"text before the label", []string{"--artifact-digest", prefixed, spec}, "--artifact-digest must be sha256: and 64 lower-case hex characters: " + prefixed},
		{"a letter that is not hex", []string{"--artifact-digest", nonHex, spec}, "--artifact-digest must be sha256: and 64 lower-case hex characters: " + nonHex},
		{"no colon after the label", []string{"--artifact-digest", noColon, spec}, "--artifact-digest must be sha256: and 64 lower-case hex characters: " + noColon},
		{"another algorithm", []string{"--artifact-digest", otherAlgorithm, spec}, "--artifact-digest must be sha256: and 64 lower-case hex characters: " + otherAlgorithm},
		{"missing value", []string{spec, "--artifact-digest"}, "--artifact-digest needs the digest of a published artifact"},
		{"given twice", []string{"--artifact-digest", stubRunDigest, "--artifact-digest", stubRunDigest, spec}, "--artifact-digest is given more than once"},
		{"unknown option", []string{"--digest", stubRunDigest, spec}, "unknown option: --digest"},
		{"two spec paths", []string{spec, spec}, "expected one input spec path, got 2"},
		// "--" ends the options: every argument after it is a spec path.
		{"two spec paths after --", []string{"--artifact-digest", stubRunDigest, "--", spec, spec}, "expected one input spec path, got 2"},
		{"an option after -- is a spec path", []string{"--", "--artifact-digest", stubRunDigest}, "expected one input spec path, got 2"},
		{"-- after the spec also ends the options", []string{spec, "--", "--artifact-digest", stubRunDigest}, "expected one input spec path, got 3"},
		{"a triple dash is an unknown option", []string{"---", spec}, "unknown option: ---"},
	} {
		t.Run(strings.ReplaceAll(tc.name, " ", "_"), func(t *testing.T) {
			run := ws.run(t, "bash", "scripts/60_execute_loop.sh", tc.args, map[string]string{"WORKDIR_BASE": filepath.Join(t.TempDir(), "workdirs")})
			if run.exitCode != 1 {
				t.Fatalf("exit code %d, want 1:\n%s", run.exitCode, run.output)
			}
			if len(run.calls) != 0 {
				t.Fatalf("made requests %v before refusing:\n%s", stubCallPaths(run.calls), run.output)
			}
			if len(run.workdirs) != 0 {
				t.Fatalf("made workdirs %v before refusing", run.workdirs)
			}
			for _, want := range []string{"internal: failed", "failure category: invalid input", "message: " + tc.want, "Usage:"} {
				if !strings.Contains(run.output, want) {
					t.Errorf("output lacks %q:\n%s", want, run.output)
				}
			}
		})
	}
}

// The loop refuses a malformed --artifact-digest locally only so that it
// does not send ES what ES would refuse, and it uses the same shared rule
// for the digest in a publish answer. That rule must be ES admission's own
// pattern (es/admission/service.go labeledSHA256DigestPattern), in the C
// locale, where the pattern means what it means to Go's regexp
// (TestExecuteLoopRefusesANonASCIIDigestCharacterInAUTF8Locale). ES trims
// surrounding space before matching and the client does not, so the client
// is stricter only there.
func TestExecuteLoopChecksTheArtifactDigestWithESAdmissionsPattern(t *testing.T) {
	read := func(rel string) string {
		body, err := os.ReadFile(repoPath(rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	client := regexp.MustCompile(`(?m)^  \(LC_ALL=C; \[\[ "\$\{digest\}" =~ (\S+) \]\]\)$`).FindAllStringSubmatch(read("scripts/internal/client_failures.sh"), -1)
	es := regexp.MustCompile("(?m)^\\s*labeledSHA256DigestPattern\\s*=\\s*regexp\\.MustCompile\\(`([^`]+)`\\)$").FindAllStringSubmatch(read("es/admission/service.go"), -1)
	if len(client) != 1 || len(es) != 1 {
		t.Fatalf("found %d digest checks in scripts/internal/client_failures.sh and %d labeledSHA256DigestPattern in es/admission/service.go, want 1 and 1", len(client), len(es))
	}
	if client[0][1] != es[0][1] {
		t.Fatalf("scripts/internal/client_failures.sh checks artifact_digest with %q, ES admission with %q", client[0][1], es[0][1])
	}
}

// Check 03 of PR #119: ES matches the digest with Go's regexp, where
// [0-9a-f] is ASCII only, but bash's =~ hands the pattern to the C library,
// where a range follows the locale's collation order: under en_US.UTF-8 on
// glibc, [0-9a-f] also matches letters such as "á" and digits such as "٣".
// The loop must refuse such a digest before any request whatever the
// caller's locale, set through LC_ALL or through LANG.
func TestExecuteLoopRefusesANonASCIIDigestCharacterInAUTF8Locale(t *testing.T) {
	const locale = "en_US.UTF-8"
	// The rows mean something only if bash really runs in a multibyte locale
	// here: there "á" is one character, in the C locale it is two bytes.
	probe := exec.Command("bash", "-c", `printf %s "${#1}"`, "_", "\u00e1")
	probe.Dir = t.TempDir()
	probe.Env = []string{"LC_ALL=" + locale, "PATH=" + os.Getenv("PATH")}
	if out, err := probe.Output(); err != nil || string(out) != "1" {
		t.Fatalf("bash does not run in a multibyte %s locale here (length of one accented letter: %q, %v)", locale, out, err)
	}
	ws := newClientStubWorkspace(t)
	spec := executeLoopSpec(t, t.TempDir(), true)
	for _, variable := range []string{"LC_ALL", "LANG"} {
		for _, ch := range []string{"á", "ä", "٣", "０", "²"} {
			digest := "sha256:" + strings.Repeat("a", 63) + ch
			t.Run(variable+"_"+ch, func(t *testing.T) {
				run := ws.run(t, "bash", "scripts/60_execute_loop.sh", []string{"--artifact-digest", digest, spec}, map[string]string{"WORKDIR_BASE": filepath.Join(t.TempDir(), "workdirs"), variable: locale})
				if run.exitCode != 1 || len(run.calls) != 0 || len(run.workdirs) != 0 {
					t.Fatalf("exit %d, requests %v, workdirs %v; want exit 1, no request, no workdir:\n%s", run.exitCode, stubCallPaths(run.calls), run.workdirs, run.output)
				}
				for _, want := range []string{"failure category: invalid input", "message: --artifact-digest must be sha256: and 64 lower-case hex characters: " + digest} {
					if !strings.Contains(run.output, want) {
						t.Errorf("output lacks %q:\n%s", want, run.output)
					}
				}
			})
		}
	}
}

func TestExecuteLoopHelpPrintsTheUsageAndRunsNothing(t *testing.T) {
	ws := newClientStubWorkspace(t)
	spec := executeLoopSpec(t, t.TempDir(), true)
	for _, args := range [][]string{{"-h"}, {"--help"}, {"--artifact-digest", stubRunDigest, spec, "--help"}} {
		run := ws.run(t, "bash", "scripts/60_execute_loop.sh", args, map[string]string{"WORKDIR_BASE": filepath.Join(t.TempDir(), "workdirs")})
		if run.exitCode != 0 || len(run.calls) != 0 || len(run.workdirs) != 0 {
			t.Fatalf("%v: exit code %d, requests %v, workdirs %v; want 0 and none:\n%s", args, run.exitCode, stubCallPaths(run.calls), run.workdirs, run.output)
		}
		for _, want := range []string{"Usage:", "scripts/60_execute_loop.sh [--artifact-digest sha256:<64 hex>] /path/to/input.json", "AGS_URL        (not with --artifact-digest)"} {
			if !strings.Contains(run.output, want) {
				t.Errorf("%v: usage lacks %q:\n%s", args, want, run.output)
			}
		}
		// The usage wraps its text; compare it with the line breaks as spaces.
		const byDigest = "With --artifact-digest, it publishes nothing: it runs the artifact already published under that digest, and from the input spec it uses only name (for the work folder), derivation_spec, publish.derivation.output_id, prepare and submit."
		if flat := strings.Join(strings.Fields(run.output), " "); !strings.Contains(flat, byDigest) {
			t.Errorf("%v: usage lacks %q:\n%s", args, byDigest, run.output)
		}
		for _, wrong := range []string{"failure category: ", "setup: failed\n", "no run exists"} {
			if strings.Contains(run.output, wrong) {
				t.Errorf("%v: help output contains %q:\n%s", args, wrong, run.output)
			}
		}
	}
}
