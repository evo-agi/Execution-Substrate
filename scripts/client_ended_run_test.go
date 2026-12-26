package scripts_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	endedRunID                       = "run-0123456789abcdef"
	endedRunLogsGoneLine             = "logs: the run has ended and its logs are gone"
	endedRunLastLogsGoneLine         = "logs: the run has ended and its last logs are gone; logs.txt can be incomplete"
	endedRunResultUnavailableBody    = `{"success":false,"error":"execution result bundle is not available","code":"result_unavailable"}`
	endedRunResultBundle             = "STUB-RESULT-BUNDLE-SECOND\n"
	endedRunExecutionFailureCategory = "execution failure after successful submit"
	endedRunResultUnavailableAdvice  = "ES has no result to hand out for this run right now; the message says why. " +
		"Asking again for the result is safe and does not start a run. " +
		"If the message says that the result bundle is not readable or not available, " +
		"the operator should check ES's results folder (execution.results_root_dir) " +
		"and look in es.log for a line about this run_id."
)

const (
	acceptedRunAdviceSubstrate = "Re-run scripts/01_bringup.sh check, then verify Docker, " +
		"required runtime-profile images, Nomad leader/client readiness, and ES submit config."
	acceptedRunAdviceReadiness = "Re-run scripts/01_bringup.sh check and restore service health or prepare-ready state."
	acceptedRunAdviceInput     = "Check request JSON, env vars, readable file paths, and run_id values."
	acceptedRunAdviceForgotten = "Check the run_id, and ask with the caller identity that submitted the run: " +
		"ES gives every other caller this answer. If both are right, Nomad no longer shows the run, " +
		"and its workload may still be running: ask the operator to check that before you submit it as a new run."
)

var acceptedRunAdviceForbiddenWords = []string{
	"publish under",
	"publish the artifact",
	"publish again",
	"publish a ",
	"submit again",
	"retry submit",
	"resubmit",
	"before retrying",
	"change the payload",
	"change the script",
	"change the request",
	"change the artifact",
	"change the command",
}

func endedRunOutcomeNextStep(runID string) string {
	return "The run has ended. Do not submit it again. See how it ended with RUN_ID=" + runID + " scripts/50_lifecycle.sh."
}

func acceptedRunOutcomeNextStep(runID string) string {
	return "ES accepted the submit, so the run goes on. Do not submit it again. Follow it with RUN_ID=" + runID + " scripts/50_lifecycle.sh."
}

// An accepted run goes on, so no category's advice for it may tell the
// reader to publish, to submit, or to change the payload, the script or the
// request. The advice for a run that was not accepted keeps its text.
func TestAcceptedRunCategoryAdviceDoesNotAskForAnotherRequest(t *testing.T) {
	for _, category := range []string{
		authCategory,
		trustCategory,
		runtimeConfigCategory,
		readinessCategory,
		substrateCategory,
		endedRunExecutionFailureCategory,
		inputCategory,
		policyRefusalCategory,
	} {
		category := category
		causes := []string{""}
		if category == readinessCategory {
			causes = []string{"", "logs_unavailable", "result_unavailable"}
		}
		if category == endedRunExecutionFailureCategory {
			causes = []string{"", "exit_code_7", "execution_timeout"}
		}
		if category == inputCategory {
			causes = []string{"", "curl_certificate_verify", "curl_certificate_verify_60", "execution_not_found"}
		}
		for _, cause := range causes {
			cause := cause
			name := category
			if cause != "" {
				name = category + "/" + cause
			}
			t.Run(name, func(t *testing.T) {
				advice, err := runClientFailuresFunction(
					t,
					"client_next_step_for_category",
					category,
					"execution",
					cause,
					"false",
				)
				if err != nil {
					t.Fatalf("next step: %v %s", err, advice)
				}
				lower := strings.ToLower(advice)
				for _, wrong := range acceptedRunAdviceForbiddenWords {
					if strings.Contains(lower, wrong) {
						t.Errorf("advice for accepted run tells reader %q: %s", wrong, advice)
					}
				}
				if category == policyRefusalCategory && !strings.Contains(advice, "Only the operator can manage workload grants, so ask the operator.") {
					t.Errorf("advice for an accepted policy refusal names no clear owner: %s", advice)
				}
				if category == policyRefusalCategory && (strings.Contains(advice, "ask them") || strings.Contains(advice, "manage them")) {
					t.Errorf("advice for an accepted policy refusal still says them: %s", advice)
				}
				if !strings.Contains(advice, "scripts/70_diagnostics.sh ") {
					t.Errorf("advice lacks diagnostics command: %s", advice)
				}
			})
		}
	}
}

func outcomeNextStep(runID string, ended bool, advice string, categoryKey string) string {
	lead := acceptedRunOutcomeNextStep(runID)
	if ended {
		lead = endedRunOutcomeNextStep(runID)
	}
	if advice == "" {
		return lead
	}
	if categoryKey == "execution" {
		end := " Run scripts/70_diagnostics.sh --run-id <run_id> if you have the run_id, " +
			"or scripts/70_diagnostics.sh --category execution otherwise, to collect the bounded diagnostics bundle. " +
			"See \"" + repoPath(".runbooks/system/Governed Execution ES System Bring-Up.md") + "\" for the troubleshooting matrix."
		return lead + " " + advice + end
	}
	return lead + " " + advice + clientFailureAdviceEnd(categoryKey)
}

// endedRunCurlProgram stands in for curl for the ended-run rows. Each answer
// is a raw body, so the tests compare the bytes the script received and the
// bytes it wrote instead of encoding them with the script's own shape.
const endedRunCurlProgram = `#!/usr/bin/env python3
import json, os, sys, time

args = sys.argv[1:]
output = None
write_out = None
method = "GET"
body = None
url = None
index = 0
while index < len(args):
    arg = args[index]
    pair = (
        "--output", "--write-out", "-X", "--data", "--cacert", "--cert",
        "--key", "--resolve", "-H", "--connect-timeout", "--max-time",
    )
    if arg in pair:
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
        index += 2
        continue
    if not arg.startswith("-"):
        url = arg
    index += 1

path = "/" + url.split("://", 1)[1].split("/", 1)[1]
log_path = os.environ["STUB_CURL_LOG"]
with open(log_path, "a", encoding="utf-8") as log:
    log.write(json.dumps({"method": method, "path": path, "body": body}) + "\n")

def request_count(request_path):
    with open(log_path, encoding="utf-8") as log:
        return sum(1 for line in log if json.loads(line)["path"] == request_path)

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

if path.endswith("/status") and os.environ.get("STUB_STATUS_CURL_EXIT"):
    detail = os.environ.get("STUB_STATUS_STDERR", "")
    if detail:
        sys.stderr.write(detail)
    raise SystemExit(int(os.environ["STUB_STATUS_CURL_EXIT"]))
if path.endswith("/logs") and os.environ.get("STUB_LOGS_CURL_EXIT"):
    detail = os.environ.get("STUB_LOGS_STDERR", "")
    if detail:
        sys.stderr.write(detail)
    raise SystemExit(int(os.environ["STUB_LOGS_CURL_EXIT"]))

status = 404
answer = b'{"code":"not_found"}'
if path == "/v1/executions:prepare":
    status, answer = 200, b'{"success":true}'
elif path == "/v1/executions:submit":
    status, answer = 202, b'{"run_id":"run-0123456789abcdef","status":"submitted"}'
elif path == "/v1/artifacts:publish":
    status, answer = 200, b'{"artifact_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}'
elif path.endswith("/status"):
    mode = os.environ.get("STUB_STATUS_MODE", "terminal_zero")
    calls = request_count(path)
    terminal = False
    if mode == "running_then_terminal_zero" and calls == 1:
        status, answer = 200, b'{"status":"running","terminal":false}'
    elif mode == "running":
        status, answer = 200, b'{"status":"running","terminal":false}'
    elif mode == "submitted":
        status, answer = 200, b'{"status":"submitted","terminal":false}'
    elif mode == "terminal_nonzero":
        code = os.environ.get("STUB_EXIT_CODE", "7")
        status = 200
        answer = ("{\"status\":\"terminal\",\"terminal\":true,\"exit_code\":" + code + "}").encode("utf-8")
        terminal = True
    elif mode == "terminal_no_exit_code":
        status, answer = 200, b'{"status":"terminal","terminal":true}'
        terminal = True
    elif mode == "terminal_running":
        status, answer = 200, b'{"status":"running","terminal":true,"exit_code":0}'
        terminal = True
    elif mode == "terminal_submitted":
        status, answer = 200, b'{"status":"submitted","terminal":true,"exit_code":0}'
        terminal = True
    else:
        status, answer = 200, b'{"status":"terminal","terminal":true,"exit_code":0}'
        terminal = True
    ended_marker = os.environ.get("STUB_ENDED_AT_MARKER")
    if terminal and ended_marker and not os.path.exists(ended_marker):
        with open(ended_marker, "w", encoding="utf-8") as handle:
            handle.write(str(time.time()))
    if os.environ.get("STUB_STATUS_STATUS"):
        status = int(os.environ["STUB_STATUS_STATUS"])
        answer = os.environ.get("STUB_STATUS_BODY", "").encode("utf-8")
elif path.endswith("/logs"):
    mode = os.environ.get("STUB_LOGS_MODE", "ok")
    calls = request_count(path)
    if mode == "late":
        with open(os.environ["STUB_ENDED_AT_MARKER"], encoding="utf-8") as handle:
            ended = float(handle.read().strip())
        if time.time() - ended < float(os.environ.get("STUB_LOGS_DELAY_SECONDS", "5")):
            status = 409
            answer = b'{"success":false,"error":"execution logs are not available","code":"logs_unavailable"}'
        else:
            status, answer = 200, b'STUB-WORKLOAD-LOG-LATE\n'
    elif mode == "early_gone" and calls >= 2:
        status = 409
        answer = b'{"success":false,"error":"execution logs are not available","code":"logs_unavailable"}'
    elif mode == "gone":
        status = 409
        answer = b'{"success":false,"error":"execution logs are not available","code":"logs_unavailable"}'
    elif mode == "gone_other_code":
        status = 409
        answer = b'{"success":false,"error":"logs conflict with another code","code":"other_log_code"}'
    elif mode == "gone_no_code":
        status = 409
        answer = b'{"success":false,"error":"logs conflict without a code"}'
    elif mode == "not_found":
        status = 404
        answer = b'{"success":false,"error":"execution was not found","code":"execution_not_found"}'
    elif mode == "service_unavailable":
        status = 503
        answer = b'{"success":false,"error":"execution runtime is unavailable","code":"execution_runtime_unavailable"}'
    elif mode == "second" and calls == 1:
        status = 409
        answer = b'{"success":false,"error":"execution logs are not available","code":"logs_unavailable"}'
    elif mode == "second":
        status, answer = 200, b'STUB-WORKLOAD-LOG-SECOND\n'
    else:
        status, answer = 200, b'STUB-WORKLOAD-LOG\n'
    if os.environ.get("STUB_LOGS_STATUS"):
        status = int(os.environ["STUB_LOGS_STATUS"])
        answer = os.environ.get("STUB_LOGS_BODY", "").encode("utf-8")
elif path.endswith("/result"):
    mode = os.environ.get("STUB_RESULT_MODE", "ok")
    calls = request_count(path)
    if mode == "unavailable":
        status = 409
        answer = b'{"success":false,"error":"execution result bundle is not available","code":"result_unavailable"}'
    elif mode == "other_code":
        status = 409
        answer = b'{"success":false,"error":"result conflict with another code","code":"other_result_code"}'
    elif mode == "no_code":
        status = 409
        answer = b'{"success":false,"error":"result conflict without a code"}'
    elif mode == "not_found":
        status = 404
        answer = b'{"success":false,"error":"execution completed without a retained result bundle","code":"result_not_found"}'
    elif mode == "service_unavailable":
        status = 503
        answer = b'{"success":false,"error":"execution runtime is unavailable","code":"execution_runtime_unavailable"}'
    elif mode == "second" and calls == 1:
        status = 409
        answer = b'{"success":false,"error":"execution result bundle is not available","code":"result_unavailable"}'
    elif mode == "second":
        status, answer = 200, b'STUB-RESULT-BUNDLE-SECOND\n'
    else:
        status, answer = 200, b'STUB-RESULT-BUNDLE\n'

if output is None:
    sys.stdout.buffer.write(answer)
else:
    with open(output, "wb") as handle:
        handle.write(answer)
if write_out is not None:
    sys.stdout.buffer.write(write_out.replace("%{http_code}", str(status)).encode("utf-8"))
`

type endedRunScriptResult struct {
	stdout   string
	stderr   string
	combined string
	exitCode int
	calls    []stubCurlCall
	workdirs []string
}

type endedRunSummary struct {
	OK              bool   `json:"ok"`
	FailedPhase     string `json:"failed_phase"`
	FailureCategory string `json:"failure_category"`
	Message         string `json:"message"`
	ErrorCode       string `json:"error_code"`
	HTTPStatus      int    `json:"http_status"`
	NextStep        string `json:"next_step"`
	RunID           string `json:"run_id"`
	State           string `json:"state"`
	Terminal        bool   `json:"terminal"`
	ExitCode        *int   `json:"exit_code"`
	LogsAvailable   bool   `json:"logs_available"`
	ResultAvailable bool   `json:"result_available"`
	ResultBytes     int    `json:"result_bytes"`
}

func newEndedRunStubWorkspace(t *testing.T) clientStubWorkspace {
	t.Helper()
	ws := newClientStubWorkspace(t)
	if err := os.WriteFile(filepath.Join(ws.bin, "curl"), []byte(endedRunCurlProgram), 0o700); err != nil {
		t.Fatal(err)
	}
	return ws
}

// runEndedRunScript starts a client helper with a 60-second time limit, as
// every test that starts bash, Python or curl needs at least 60 seconds.
func (ws clientStubWorkspace) runEndedRunScript(
	t *testing.T,
	script string,
	args []string,
	extra map[string]string,
) endedRunScriptResult {
	t.Helper()
	if err := os.WriteFile(ws.log, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", append([]string{repoPath(script)}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = ws.env(extra)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	run := endedRunScriptResult{
		stdout:   stdout.String(),
		stderr:   stderr.String(),
		combined: stdout.String() + stderr.String(),
	}
	if ctx.Err() != nil {
		t.Fatalf("%s did not end within 60s (%v):\n%s", script, err, run.combined)
	}
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run %s: %v:\n%s", script, err, run.combined)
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

func endedRunSpec(t *testing.T, timeoutSeconds int) string {
	t.Helper()
	spec := map[string]any{
		"name": "ended-run",
		"derivation_spec": map[string]any{
			"platform": "docker",
			"kind":     "static-script",
			"metadata": map[string]any{"a": "first", "z": "last"},
		},
		"publish": map[string]any{
			"derivation": map[string]any{"output_id": "runtime"},
		},
		"prepare": map[string]any{"env": map[string]any{"APP_MODE": "test"}},
		"submit": map[string]any{
			"mode":            "async",
			"resources":       map[string]any{"cpu": 10, "memory_mb": 128},
			"timeout_seconds": timeoutSeconds,
		},
	}
	body, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "input.json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func endedRunLoopArgs(t *testing.T, timeoutSeconds int) []string {
	t.Helper()
	return []string{"--artifact-digest", stubRunDigest, endedRunSpec(t, timeoutSeconds)}
}

func requireEndedRunExit(t *testing.T, run endedRunScriptResult, want int) {
	t.Helper()
	if run.exitCode != want {
		t.Fatalf("exit code %d, want %d:\n%s", run.exitCode, want, run.combined)
	}
}

func requireEndedRunLines(t *testing.T, run endedRunScriptResult, wants ...string) {
	t.Helper()
	var missing []string
	for _, want := range wants {
		if !strings.Contains(run.combined, want+"\n") {
			missing = append(missing, want)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("output lacks %q:\n%s", missing, run.combined)
	}
}

func requireEndedRunStderrLineOnce(t *testing.T, run endedRunScriptResult, line string) {
	t.Helper()
	if got := strings.Count(run.stderr, line+"\n"); got != 1 {
		t.Fatalf("stderr has the line %q %d times, want 1:\n%s", line, got, run.combined)
	}
	if strings.Contains(run.stdout, line) {
		t.Fatalf("stdout contains the stderr line %q:\n%s", line, run.combined)
	}
}

func endedRunCallsTo(calls []stubCurlCall, path string) int {
	count := 0
	for _, call := range calls {
		if call.Path == path {
			count++
		}
	}
	return count
}

func readEndedRunSummary(t *testing.T, run endedRunScriptResult) (string, endedRunSummary) {
	t.Helper()
	if len(run.workdirs) != 1 {
		t.Fatalf("expected one workdir, found %v:\n%s", run.workdirs, run.combined)
	}
	body, err := os.ReadFile(filepath.Join(run.workdirs[0], "summary.json"))
	if err != nil {
		t.Fatalf("read summary: %v:\n%s", err, run.combined)
	}
	var summary endedRunSummary
	if err := json.Unmarshal(body, &summary); err != nil {
		t.Fatalf("decode summary %s: %v:\n%s", body, err, run.combined)
	}
	return string(body), summary
}

func TestLifecycleReportsEndedRunWhenLogsAreGone(t *testing.T) {
	for _, tc := range []struct {
		name       string
		statusMode string
		extraEnv   map[string]string
		wantExit   int
		wantLines  []string
	}{
		{
			name:       "exit 0",
			statusMode: "terminal_zero",
			wantExit:   0,
			wantLines:  []string{"lifecycle: execution completed successfully"},
		},
		{
			name:       "another exit code",
			statusMode: "terminal_nonzero",
			extraEnv:   map[string]string{"STUB_EXIT_CODE": "7"},
			wantExit:   1,
			wantLines: []string{
				"lifecycle: failed",
				"failure category: " + endedRunExecutionFailureCategory,
				"message: execution " + endedRunID + " reached terminal state with exit_code=7",
			},
		},
		{
			name:       "no exit code",
			statusMode: "terminal_no_exit_code",
			wantExit:   1,
			wantLines: []string{
				"lifecycle: failed",
				"failure category: " + endedRunExecutionFailureCategory,
				"message: execution " + endedRunID + " reached terminal state without an exit_code",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := newEndedRunStubWorkspace(t)
			env := map[string]string{
				"RUN_ID":           endedRunID,
				"STUB_STATUS_MODE": tc.statusMode,
				"STUB_LOGS_MODE":   "gone",
			}
			for name, value := range tc.extraEnv {
				env[name] = value
			}
			run := ws.runEndedRunScript(t, "scripts/50_lifecycle.sh", nil, env)
			requireEndedRunExit(t, run, tc.wantExit)
			requireEndedRunStderrLineOnce(t, run, endedRunLogsGoneLine)
			requireEndedRunLines(t, run, tc.wantLines...)
			if got := endedRunCallsTo(run.calls, "/v1/executions/"+endedRunID+"/logs"); got != 1 {
				t.Errorf("logs requests = %d, want 1:\n%s", got, run.combined)
			}
			if strings.Contains(run.stderr, "logs: failed") {
				t.Errorf("the gone logs answer was reported as a logs failure:\n%s", run.combined)
			}
		})
	}
}

func TestLifecycleWithoutWaitForTerminalAsksForLogsOnce(t *testing.T) {
	ws := newEndedRunStubWorkspace(t)
	run := ws.runEndedRunScript(t, "scripts/50_lifecycle.sh", nil, map[string]string{
		"RUN_ID":           endedRunID,
		"STUB_STATUS_MODE": "terminal_zero",
		"STUB_LOGS_MODE":   "second",
	})
	requireEndedRunExit(t, run, 0)
	requireEndedRunStderrLineOnce(t, run, endedRunLogsGoneLine)
	requireEndedRunLines(t, run, "lifecycle: execution completed successfully")
	logsPath := "/v1/executions/" + endedRunID + "/logs"
	if got := endedRunCallsTo(run.calls, logsPath); got != 1 {
		t.Errorf("logs requests = %d, want 1:\n%s", got, run.combined)
	}
}

func TestLifecycleWaitForTerminalAsksAgainForLogsThatCome(t *testing.T) {
	ws := newEndedRunStubWorkspace(t)
	run := ws.runEndedRunScript(t, "scripts/50_lifecycle.sh", nil, map[string]string{
		"RUN_ID":                endedRunID,
		"WAIT_FOR_TERMINAL":     "1",
		"POLL_INTERVAL_SECONDS": "1",
		"STUB_STATUS_MODE":      "terminal_zero",
		"STUB_LOGS_MODE":        "second",
	})
	requireEndedRunExit(t, run, 0)
	requireEndedRunLines(t, run, "STUB-WORKLOAD-LOG-SECOND", "lifecycle: execution completed successfully")
	logsPath := "/v1/executions/" + endedRunID + "/logs"
	if got := endedRunCallsTo(run.calls, logsPath); got != 2 {
		t.Errorf("logs requests = %d, want 2:\n%s", got, run.combined)
	}
	if strings.Contains(run.combined, endedRunLogsGoneLine) {
		t.Errorf("logs that arrived on the second request were called gone:\n%s", run.combined)
	}
}

func TestLifecycleWaitForTerminalEndsWhenLogsNeverCome(t *testing.T) {
	ws := newEndedRunStubWorkspace(t)
	run := ws.runEndedRunScript(t, "scripts/50_lifecycle.sh", nil, map[string]string{
		"RUN_ID":                endedRunID,
		"WAIT_FOR_TERMINAL":     "1",
		"POLL_INTERVAL_SECONDS": "1",
		"TIMEOUT_SECONDS":       "60",
		"STUB_STATUS_MODE":      "terminal_zero",
		"STUB_LOGS_MODE":        "gone",
	})
	requireEndedRunExit(t, run, 0)
	requireEndedRunStderrLineOnce(t, run, endedRunLogsGoneLine)
	requireEndedRunLines(t, run, "lifecycle: execution completed successfully")
	logsPath := "/v1/executions/" + endedRunID + "/logs"
	if got := endedRunCallsTo(run.calls, logsPath); got <= 1 {
		t.Errorf("logs requests = %d, want more than 1:\n%s", got, run.combined)
	}
}

func TestLifecycleWaitsTenSecondsForLateLogs(t *testing.T) {
	ws := newEndedRunStubWorkspace(t)
	run := ws.runEndedRunScript(t, "scripts/50_lifecycle.sh", nil, map[string]string{
		"RUN_ID":                  endedRunID,
		"WAIT_FOR_TERMINAL":       "1",
		"POLL_INTERVAL_SECONDS":   "1",
		"TIMEOUT_SECONDS":         "60",
		"STUB_STATUS_MODE":        "terminal_zero",
		"STUB_LOGS_MODE":          "late",
		"STUB_ENDED_AT_MARKER":    filepath.Join(ws.dir, "ended-at"),
		"STUB_LOGS_DELAY_SECONDS": "5",
	})
	requireEndedRunExit(t, run, 0)
	requireEndedRunLines(t, run, "STUB-WORKLOAD-LOG-LATE", "lifecycle: execution completed successfully")
	if strings.Contains(run.combined, endedRunLogsGoneLine) {
		t.Errorf("logs that came after five seconds were called gone:\n%s", run.combined)
	}
	logsPath := "/v1/executions/" + endedRunID + "/logs"
	if got := endedRunCallsTo(run.calls, logsPath); got <= 1 {
		t.Errorf("logs requests = %d, want more than 1:\n%s", got, run.combined)
	}
}

func TestLifecycleKeepsNotReadyAndOtherLogAnswers(t *testing.T) {
	for _, tc := range []struct {
		name       string
		statusMode string
		logsMode   string
		wantExit   int
		wantLines  []string
		wantNot    []string
	}{
		{
			name:       "not over yet",
			statusMode: "running",
			logsMode:   "gone",
			wantExit:   0,
			wantLines: []string{
				"logs: not ready yet (current execution status is running); retry later or set WAIT_FOR_TERMINAL=1",
			},
			wantNot: []string{endedRunLogsGoneLine},
		},
		{
			name:       "409 with another code",
			statusMode: "terminal_zero",
			logsMode:   "gone_other_code",
			wantExit:   22,
			wantLines: []string{
				"logs: failed",
				"failure category: " + inputCategory,
				"http status: 409",
				"service code: other_log_code",
				"message: logs conflict with another code",
			},
			wantNot: []string{endedRunLogsGoneLine, "lifecycle: execution completed successfully"},
		},
		{
			name:       "409 without a code",
			statusMode: "terminal_zero",
			logsMode:   "gone_no_code",
			wantExit:   22,
			wantLines: []string{
				"logs: failed",
				"failure category: " + inputCategory,
				"http status: 409",
				"message: logs conflict without a code",
			},
			wantNot: []string{endedRunLogsGoneLine, "service code:"},
		},
		{
			name:       "404",
			statusMode: "terminal_zero",
			logsMode:   "not_found",
			wantExit:   22,
			wantLines: []string{
				"logs: failed",
				"failure category: " + inputCategory,
				"http status: 404",
				"service code: execution_not_found",
				"message: execution was not found",
			},
			wantNot: []string{endedRunLogsGoneLine},
		},
		{
			name:       "503",
			statusMode: "terminal_zero",
			logsMode:   "service_unavailable",
			wantExit:   22,
			wantLines: []string{
				"logs: failed",
				"failure category: " + substrateCategory,
				"http status: 503",
				"service code: execution_runtime_unavailable",
				"message: execution runtime is unavailable",
			},
			wantNot: []string{endedRunLogsGoneLine},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := newEndedRunStubWorkspace(t)
			run := ws.runEndedRunScript(t, "scripts/50_lifecycle.sh", nil, map[string]string{
				"RUN_ID":           endedRunID,
				"STUB_STATUS_MODE": tc.statusMode,
				"STUB_LOGS_MODE":   tc.logsMode,
			})
			requireEndedRunExit(t, run, tc.wantExit)
			if !strings.Contains(run.combined, tc.wantLines[0]+"\n") {
				t.Fatalf("output lacks %q:\n%s", tc.wantLines[0], run.combined)
			}
			requireEndedRunLines(t, run, tc.wantLines...)
			for _, wrong := range tc.wantNot {
				if strings.Contains(run.combined, wrong) {
					t.Errorf("output contains %q:\n%s", wrong, run.combined)
				}
			}
		})
	}
}

func endedRunStderrNextStep(t *testing.T, stderr string) string {
	t.Helper()
	found := 0
	got := ""
	for _, line := range strings.Split(stderr, "\n") {
		if strings.HasPrefix(line, "next: ") {
			found++
			got = strings.TrimPrefix(line, "next: ")
		}
	}
	if found != 1 {
		t.Fatalf("stderr holds %d next lines, want 1:\n%s", found, stderr)
	}
	return got
}

// A failure of a status or logs request after ES accepted the submit starts
// its next step with the accepted-run sentence, or with the ended-run sentence
// once the run has ended, and then the category's repair advice without a
// retry instruction. The whole next step is compared, on stderr and in
// summary.json.
func TestExecuteLoopPostAcceptanceFailuresNameTheRun(t *testing.T) {
	const (
		status503Body  = `{"success":false,"error":"execution runtime is unavailable","code":"execution_runtime_unavailable"}`
		status404Body  = `{"success":false,"error":"execution was not found","code":"execution_not_found"}`
		logs503Body    = `{"success":false,"error":"execution runtime is unavailable","code":"execution_runtime_unavailable"}`
		logs404Body    = `{"success":false,"error":"execution was not found","code":"execution_not_found"}`
		logsConflict   = "logs conflict without a code"
		curlTimeout    = "curl: (28) Operation timed out after 1000 milliseconds\n"
		statusRawError = "internal server error"
	)
	for _, tc := range []struct {
		name         string
		env          map[string]string
		wantPhase    string
		wantCategory string
		wantNext     string
	}{
		{
			name:         "status 503 before the run ended",
			env:          map[string]string{"STUB_STATUS_STATUS": "503", "STUB_STATUS_BODY": status503Body},
			wantPhase:    "execution",
			wantCategory: substrateCategory,
			wantNext:     outcomeNextStep(endedRunID, false, acceptedRunAdviceSubstrate, "substrate"),
		},
		{
			name:         "status 404 before the run ended",
			env:          map[string]string{"STUB_STATUS_STATUS": "404", "STUB_STATUS_BODY": status404Body},
			wantPhase:    "execution",
			wantCategory: inputCategory,
			wantNext:     outcomeNextStep(endedRunID, false, acceptedRunAdviceForgotten, "input"),
		},
		{
			name: "status with no answer before the run ended",
			env: map[string]string{
				"STUB_STATUS_CURL_EXIT": "28",
				"STUB_STATUS_STDERR":    curlTimeout,
			},
			wantPhase:    "execution",
			wantCategory: readinessCategory,
			wantNext:     outcomeNextStep(endedRunID, false, acceptedRunAdviceReadiness, "readiness"),
		},
		{
			name:         "status 503 answer that is not JSON",
			env:          map[string]string{"STUB_STATUS_STATUS": "503", "STUB_STATUS_BODY": statusRawError},
			wantPhase:    "execution",
			wantCategory: substrateCategory,
			wantNext:     outcomeNextStep(endedRunID, false, acceptedRunAdviceSubstrate, "substrate"),
		},
		{
			name: "logs 503 while the run runs",
			env: map[string]string{
				"STUB_STATUS_MODE": "running",
				"STUB_LOGS_STATUS": "503",
				"STUB_LOGS_BODY":   logs503Body,
			},
			wantPhase:    "logs",
			wantCategory: substrateCategory,
			wantNext:     outcomeNextStep(endedRunID, false, acceptedRunAdviceSubstrate, "substrate"),
		},
		{
			name: "logs 404 while the run runs",
			env: map[string]string{
				"STUB_STATUS_MODE": "running",
				"STUB_LOGS_STATUS": "404",
				"STUB_LOGS_BODY":   logs404Body,
			},
			wantPhase:    "logs",
			wantCategory: inputCategory,
			wantNext:     outcomeNextStep(endedRunID, false, acceptedRunAdviceForgotten, "input"),
		},
		{
			name: "logs with no answer while the run runs",
			env: map[string]string{
				"STUB_STATUS_MODE":    "running",
				"STUB_LOGS_CURL_EXIT": "28",
				"STUB_LOGS_STDERR":    curlTimeout,
			},
			wantPhase:    "logs",
			wantCategory: readinessCategory,
			wantNext:     outcomeNextStep(endedRunID, false, acceptedRunAdviceReadiness, "readiness"),
		},
		{
			name: "logs 409 with an answer that is not JSON while the run runs",
			env: map[string]string{
				"STUB_STATUS_MODE": "running",
				"STUB_LOGS_STATUS": "409",
				"STUB_LOGS_BODY":   logsConflict,
			},
			wantPhase:    "logs",
			wantCategory: inputCategory,
			wantNext:     outcomeNextStep(endedRunID, false, acceptedRunAdviceInput, "input"),
		},
		{
			name: "logs 503 after the run ended",
			env: map[string]string{
				"STUB_STATUS_MODE": "terminal_zero",
				"STUB_LOGS_STATUS": "503",
				"STUB_LOGS_BODY":   logs503Body,
			},
			wantPhase:    "logs",
			wantCategory: substrateCategory,
			wantNext:     outcomeNextStep(endedRunID, true, acceptedRunAdviceSubstrate, "substrate"),
		},
		{
			name: "logs 404 after the run ended",
			env: map[string]string{
				"STUB_STATUS_MODE": "terminal_zero",
				"STUB_LOGS_STATUS": "404",
				"STUB_LOGS_BODY":   logs404Body,
			},
			wantPhase:    "logs",
			wantCategory: inputCategory,
			wantNext:     outcomeNextStep(endedRunID, true, acceptedRunAdviceInput, "input"),
		},
		{
			name: "logs with no answer after the run ended",
			env: map[string]string{
				"STUB_STATUS_MODE":    "terminal_zero",
				"STUB_LOGS_CURL_EXIT": "28",
				"STUB_LOGS_STDERR":    curlTimeout,
			},
			wantPhase:    "logs",
			wantCategory: readinessCategory,
			wantNext:     outcomeNextStep(endedRunID, true, acceptedRunAdviceReadiness, "readiness"),
		},
		{
			name: "logs 409 with an answer that is not JSON after the run ended",
			env: map[string]string{
				"STUB_STATUS_MODE": "terminal_zero",
				"STUB_LOGS_STATUS": "409",
				"STUB_LOGS_BODY":   logsConflict,
			},
			wantPhase:    "logs",
			wantCategory: inputCategory,
			wantNext:     outcomeNextStep(endedRunID, true, acceptedRunAdviceInput, "input"),
		},
		{
			name: "logs gone after the run ended still says the run ended",
			env: map[string]string{
				"STUB_STATUS_MODE":      "terminal_nonzero",
				"STUB_EXIT_CODE":        "7",
				"STUB_LOGS_MODE":        "gone",
				"POLL_INTERVAL_SECONDS": "1",
			},
			wantPhase:    "execution",
			wantCategory: endedRunExecutionFailureCategory,
			wantNext:     outcomeNextStep(endedRunID, true, executionOutcomeAdvice(), "execution"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := newEndedRunStubWorkspace(t)
			env := map[string]string{
				"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"),
				"AGS_URL":      "",
			}
			for name, value := range tc.env {
				env[name] = value
			}
			run := ws.runEndedRunScript(t, "scripts/60_execute_loop.sh", endedRunLoopArgs(t, 10), env)
			raw, summary := readEndedRunSummary(t, run)
			if summary.FailedPhase != tc.wantPhase ||
				summary.FailureCategory != tc.wantCategory ||
				summary.NextStep != tc.wantNext {
				t.Fatalf("summary %+v, want phase %q, category %q, next %q: %s", summary, tc.wantPhase, tc.wantCategory, tc.wantNext, raw)
			}
			if got := endedRunStderrNextStep(t, run.stderr); got != tc.wantNext {
				t.Errorf("stderr next step %q, want %q:\n%s", got, tc.wantNext, run.combined)
			}
			for _, wrong := range []string{"before retrying execution", "before retrying logs"} {
				if strings.Contains(summary.NextStep, wrong) || strings.Contains(run.stderr, wrong) {
					t.Errorf("next step contains %q:\n%s", wrong, run.combined)
				}
			}
		})
	}
}

func executionOutcomeAdvice() string {
	return "Inspect lifecycle status/logs for the run. Every post-claim outcome retains host staging under execution.staging_root_dir/<run_id>, " +
		"including successful, failed, canceled, lost, and ambiguous outcomes."
}

func TestExecuteLoopReportsEndedRunWhenLogsAreGone(t *testing.T) {
	for _, tc := range []struct {
		name         string
		statusMode   string
		extraEnv     map[string]string
		wantExit     int
		wantOK       bool
		wantPhase    string
		wantCode     string
		wantMessage  string
		wantExitCode *int
	}{
		{
			name:         "exit 0",
			statusMode:   "terminal_zero",
			wantExit:     0,
			wantOK:       true,
			wantMessage:  "execution completed successfully",
			wantExitCode: endedRunInt(0),
		},
		{
			name:         "another exit code",
			statusMode:   "terminal_nonzero",
			extraEnv:     map[string]string{"STUB_EXIT_CODE": "7"},
			wantExit:     1,
			wantPhase:    "execution",
			wantCode:     "execution_failed",
			wantMessage:  "terminal exit code is 7",
			wantExitCode: endedRunInt(7),
		},
		{
			name:         "no exit code",
			statusMode:   "terminal_no_exit_code",
			wantExit:     1,
			wantPhase:    "execution",
			wantCode:     "execution_failed",
			wantMessage:  "terminal execution did not report an exit code",
			wantExitCode: nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := newEndedRunStubWorkspace(t)
			env := map[string]string{
				"WORKDIR_BASE":          filepath.Join(ws.dir, "workdirs"),
				"AGS_URL":               "",
				"POLL_INTERVAL_SECONDS": "1",
				"STUB_STATUS_MODE":      tc.statusMode,
				"STUB_LOGS_MODE":        "gone",
			}
			for name, value := range tc.extraEnv {
				env[name] = value
			}
			run := ws.runEndedRunScript(t, "scripts/60_execute_loop.sh", endedRunLoopArgs(t, 1), env)
			requireEndedRunExit(t, run, tc.wantExit)
			requireEndedRunStderrLineOnce(t, run, endedRunLogsGoneLine)
			raw, summary := readEndedRunSummary(t, run)
			if !strings.Contains(raw, `"logs_available": false`) {
				t.Errorf("summary.json does not hold logs_available false: %s", raw)
			}
			if summary.OK != tc.wantOK ||
				summary.FailedPhase != tc.wantPhase ||
				summary.ErrorCode != tc.wantCode ||
				summary.Message != tc.wantMessage ||
				summary.Terminal != true ||
				summary.LogsAvailable {
				t.Fatalf("summary %+v, want ok %v, phase %q, code %q, message %q",
					summary, tc.wantOK, tc.wantPhase, tc.wantCode, tc.wantMessage)
			}
			if !endedRunSameExitCode(summary.ExitCode, tc.wantExitCode) {
				t.Errorf("summary exit_code = %v, want %v", summary.ExitCode, tc.wantExitCode)
			}
			logsPath := "/v1/executions/" + endedRunID + "/logs"
			if got := endedRunCallsTo(run.calls, logsPath); got < 2 {
				t.Errorf("logs requests = %d, want at least 2:\n%s", got, run.combined)
			}
			if tc.wantExit == 0 && !strings.Contains(run.stdout, "execution: success run_id="+endedRunID+" exit_code=0") {
				t.Errorf("stdout lacks the success line:\n%s", run.combined)
			}
			if tc.wantExit != 0 && strings.Contains(run.combined, "execution: success") {
				t.Errorf("failed exit code was reported as success:\n%s", run.combined)
			}
		})
	}
}

func TestExecuteLoopWaitsTenSecondsForLateLogs(t *testing.T) {
	ws := newEndedRunStubWorkspace(t)
	run := ws.runEndedRunScript(t, "scripts/60_execute_loop.sh", endedRunLoopArgs(t, 60), map[string]string{
		"WORKDIR_BASE":            filepath.Join(ws.dir, "workdirs"),
		"AGS_URL":                 "",
		"POLL_INTERVAL_SECONDS":   "1",
		"STUB_STATUS_MODE":        "terminal_zero",
		"STUB_LOGS_MODE":          "late",
		"STUB_ENDED_AT_MARKER":    filepath.Join(ws.dir, "ended-at"),
		"STUB_LOGS_DELAY_SECONDS": "5",
	})
	requireEndedRunExit(t, run, 0)
	requireEndedRunLines(t, run, "execution: success run_id="+endedRunID+" exit_code=0")
	if strings.Contains(run.combined, endedRunLogsGoneLine) || strings.Contains(run.combined, endedRunLastLogsGoneLine) {
		t.Errorf("logs that came after five seconds were called gone:\n%s", run.combined)
	}
	raw, summary := readEndedRunSummary(t, run)
	if !summary.OK || !summary.LogsAvailable || !strings.Contains(raw, `"logs_available": true`) {
		t.Fatalf("summary %+v does not hold logs_available true: %s", summary, raw)
	}
	body, err := os.ReadFile(filepath.Join(run.workdirs[0], "logs.txt"))
	if err != nil || string(body) != "STUB-WORKLOAD-LOG-LATE\n" {
		t.Errorf("logs.txt holds %q (%v), want the late logs", body, err)
	}
	logsPath := "/v1/executions/" + endedRunID + "/logs"
	if got := endedRunCallsTo(run.calls, logsPath); got <= 1 {
		t.Errorf("logs requests = %d, want more than 1:\n%s", got, run.combined)
	}
}

func TestExecuteLoopTerminalFlagEndsRunWithContradictoryStatus(t *testing.T) {
	for _, mode := range []string{"terminal_running", "terminal_submitted"} {
		t.Run(mode, func(t *testing.T) {
			ws := newEndedRunStubWorkspace(t)
			run := ws.runEndedRunScript(t, "scripts/60_execute_loop.sh", endedRunLoopArgs(t, 60), map[string]string{
				"WORKDIR_BASE":          filepath.Join(ws.dir, "workdirs"),
				"AGS_URL":               "",
				"POLL_INTERVAL_SECONDS": "1",
				"STUB_STATUS_MODE":      mode,
				"STUB_LOGS_MODE":        "ok",
			})
			requireEndedRunExit(t, run, 0)
			requireEndedRunLines(t, run, "execution: success run_id="+endedRunID+" exit_code=0")
			if got := endedRunCallsTo(run.calls, "/v1/executions/"+endedRunID+"/status"); got != 1 {
				t.Errorf("status requests = %d, want 1:\n%s", got, run.combined)
			}
			raw, summary := readEndedRunSummary(t, run)
			if !summary.OK || !summary.LogsAvailable || !strings.Contains(raw, `"logs_available": true`) {
				t.Fatalf("summary %+v does not hold ok and logs_available true: %s", summary, raw)
			}
		})
	}
}

func TestExecuteLoopKeepsEarlyLogsAndReportsLastLogsGone(t *testing.T) {
	args := endedRunLoopArgs(t, 60)
	logsPath := "/v1/executions/" + endedRunID + "/logs"
	readerWS := newEndedRunStubWorkspace(t)
	reader := readerWS.runEndedRunScript(t, "scripts/60_execute_loop.sh", args, map[string]string{
		"WORKDIR_BASE":          filepath.Join(readerWS.dir, "workdirs"),
		"AGS_URL":               "",
		"POLL_INTERVAL_SECONDS": "1",
		"STUB_STATUS_MODE":      "running_then_terminal_zero",
		"STUB_LOGS_MODE":        "early_gone",
	})
	requireEndedRunExit(t, reader, 0)
	requireEndedRunStderrLineOnce(t, reader, endedRunLastLogsGoneLine)
	requireEndedRunLines(t, reader, "execution: success run_id="+endedRunID+" exit_code=0")
	if strings.Contains(reader.combined, endedRunLogsGoneLine) {
		t.Errorf("the ended run's early logs were reported as all gone:\n%s", reader.combined)
	}
	raw, readerSummary := readEndedRunSummary(t, reader)
	if !readerSummary.OK || !readerSummary.LogsAvailable || !strings.Contains(raw, `"logs_available": true`) {
		t.Fatalf("reader summary %+v does not hold ok and logs_available true: %s", readerSummary, raw)
	}
	body, err := os.ReadFile(filepath.Join(reader.workdirs[0], "logs.txt"))
	if err != nil || string(body) != "STUB-WORKLOAD-LOG\n" {
		t.Errorf("logs.txt holds %q (%v), want the early logs", body, err)
	}
	if got := endedRunCallsTo(reader.calls, logsPath); got < 3 {
		t.Errorf("logs requests = %d, want at least 2 after the run ended:\n%s", got, reader.combined)
	}

	t.Run("without output reader", func(t *testing.T) {
		ws := newEndedRunStubWorkspace(t)
		closed := ws.runAfterClosingOutputPipeDuringRequest(t, "bash", "scripts/60_execute_loop.sh", args,
			map[string]string{
				"WORKDIR_BASE":          filepath.Join(ws.dir, "workdirs"),
				"AGS_URL":               "",
				"POLL_INTERVAL_SECONDS": "1",
				"STUB_STATUS_MODE":      "running_then_terminal_zero",
				"STUB_LOGS_MODE":        "early_gone",
			},
			"STUB_LOGS_WAIT_MARKER", "STUB_LOGS_WAIT_RELEASE")
		readerFields := executeLoopSummaryJSON(t, clientScriptRun{workdirs: reader.workdirs})
		closedFields := executeLoopSummaryJSON(t, closed)
		for _, field := range []string{
			"ok", "failed_phase", "failure_category", "message", "error_code",
			"http_status", "next_step", "logs_available", "terminal", "exit_code", "run_id",
		} {
			if !reflect.DeepEqual(closedFields[field], readerFields[field]) {
				t.Errorf("summary %s without a reader = %#v, with a reader = %#v", field, closedFields[field], readerFields[field])
			}
		}
		wantNoLeftoverTempFiles(t, ws.dir)
	})
}

func endedRunInt(value int) *int {
	return &value
}

func endedRunSameExitCode(got *int, want *int) bool {
	if got == nil || want == nil {
		return got == nil && want == nil
	}
	return *got == *want
}

func TestExecuteLoopLogsThatComeOnSecondRequest(t *testing.T) {
	ws := newEndedRunStubWorkspace(t)
	run := ws.runEndedRunScript(t, "scripts/60_execute_loop.sh", endedRunLoopArgs(t, 60), map[string]string{
		"WORKDIR_BASE":          filepath.Join(ws.dir, "workdirs"),
		"AGS_URL":               "",
		"POLL_INTERVAL_SECONDS": "1",
		"STUB_STATUS_MODE":      "terminal_zero",
		"STUB_LOGS_MODE":        "second",
	})
	requireEndedRunExit(t, run, 0)
	if strings.Contains(run.combined, endedRunLogsGoneLine) {
		t.Errorf("logs that arrived on the second request were called gone:\n%s", run.combined)
	}
	logsPath := "/v1/executions/" + endedRunID + "/logs"
	if got := endedRunCallsTo(run.calls, logsPath); got != 2 {
		t.Errorf("logs requests = %d, want 2:\n%s", got, run.combined)
	}
	raw, summary := readEndedRunSummary(t, run)
	if !strings.Contains(raw, `"logs_available": true`) || !summary.OK || !summary.LogsAvailable {
		t.Fatalf("summary %+v does not hold logs_available true: %s", summary, raw)
	}
	body, err := os.ReadFile(filepath.Join(run.workdirs[0], "logs.txt"))
	if err != nil || string(body) != "STUB-WORKLOAD-LOG-SECOND\n" {
		t.Errorf("logs.txt holds %q (%v), want the workload's second answer", body, err)
	}
}

func TestExecuteLoopReportsOtherLogAnswers(t *testing.T) {
	for _, tc := range []struct {
		name       string
		statusMode string
		logsMode   string
		wantCode   string
		wantMsg    string
	}{
		{
			name:       "409 with another code",
			statusMode: "terminal_zero",
			logsMode:   "gone_other_code",
			wantCode:   "other_log_code",
			wantMsg:    "logs conflict with another code",
		},
		{
			name:       "409 without a code",
			statusMode: "terminal_zero",
			logsMode:   "gone_no_code",
			wantCode:   "",
			wantMsg:    "logs conflict without a code",
		},
		{
			name:       "running 409 with another code",
			statusMode: "running",
			logsMode:   "gone_other_code",
			wantCode:   "other_log_code",
			wantMsg:    "logs conflict with another code",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := newEndedRunStubWorkspace(t)
			run := ws.runEndedRunScript(t, "scripts/60_execute_loop.sh", endedRunLoopArgs(t, 60), map[string]string{
				"WORKDIR_BASE":          filepath.Join(ws.dir, "workdirs"),
				"AGS_URL":               "",
				"POLL_INTERVAL_SECONDS": "1",
				"STUB_STATUS_MODE":      tc.statusMode,
				"STUB_LOGS_MODE":        tc.logsMode,
			})
			requireEndedRunExit(t, run, 1)
			if strings.Contains(run.combined, endedRunLogsGoneLine) {
				t.Errorf("another logs answer was called gone:\n%s", run.combined)
			}
			wants := []string{
				"logs: failed",
				"failure category: " + inputCategory,
				"http status: 409",
				"message: " + tc.wantMsg,
			}
			if tc.wantCode != "" {
				wants = append(wants, "service code: "+tc.wantCode)
			}
			requireEndedRunLines(t, run, wants...)
			raw, summary := readEndedRunSummary(t, run)
			if summary.FailedPhase != "logs" ||
				summary.FailureCategory != inputCategory ||
				summary.ErrorCode != tc.wantCode ||
				summary.HTTPStatus != 409 ||
				summary.Message != tc.wantMsg ||
				summary.LogsAvailable {
				t.Fatalf("summary %+v, want logs failure %s: %s", summary, tc.wantCode, raw)
			}
			if !strings.Contains(raw, `"logs_available": false`) {
				t.Errorf("summary.json does not hold logs_available false: %s", raw)
			}
			logsPath := "/v1/executions/" + endedRunID + "/logs"
			if got := endedRunCallsTo(run.calls, logsPath); got != 1 {
				t.Errorf("logs requests = %d, want 1:\n%s", got, run.combined)
			}
		})
	}
}

func TestExecuteLoopDoesNotCallRunningLogsGone(t *testing.T) {
	ws := newEndedRunStubWorkspace(t)
	run := ws.runEndedRunScript(t, "scripts/60_execute_loop.sh", endedRunLoopArgs(t, 60), map[string]string{
		"WORKDIR_BASE":          filepath.Join(ws.dir, "workdirs"),
		"AGS_URL":               "",
		"POLL_INTERVAL_SECONDS": "1",
		"STUB_STATUS_MODE":      "running_then_terminal_zero",
		"STUB_LOGS_MODE":        "second",
	})
	requireEndedRunExit(t, run, 0)
	if strings.Contains(run.combined, endedRunLogsGoneLine) {
		t.Errorf("running logs were called gone:\n%s", run.combined)
	}
	logsPath := "/v1/executions/" + endedRunID + "/logs"
	if got := endedRunCallsTo(run.calls, logsPath); got != 2 {
		t.Errorf("logs requests = %d, want 2:\n%s", got, run.combined)
	}
	raw, summary := readEndedRunSummary(t, run)
	if !strings.Contains(raw, `"logs_available": true`) || !summary.OK || !summary.LogsAvailable {
		t.Fatalf("summary %+v does not hold logs_available true: %s", summary, raw)
	}
}

func TestExecuteLoopStillTimesOutBeforeTheRunEnds(t *testing.T) {
	ws := newEndedRunStubWorkspace(t)
	run := ws.runEndedRunScript(t, "scripts/60_execute_loop.sh", endedRunLoopArgs(t, 1), map[string]string{
		"WORKDIR_BASE":          filepath.Join(ws.dir, "workdirs"),
		"AGS_URL":               "",
		"POLL_INTERVAL_SECONDS": "1",
		"STUB_STATUS_MODE":      "running",
		"STUB_LOGS_MODE":        "gone",
	})
	requireEndedRunExit(t, run, 1)
	if strings.Contains(run.combined, endedRunLogsGoneLine) {
		t.Errorf("a run not yet over was called ended:\n%s", run.combined)
	}
	requireEndedRunLines(t, run,
		"execution: failed",
		"failure category: "+endedRunExecutionFailureCategory,
		"message: execution status polling timed out",
	)
	raw, summary := readEndedRunSummary(t, run)
	if !strings.Contains(raw, `"error_code": "execution_timeout"`) ||
		summary.FailedPhase != "execution" ||
		summary.ErrorCode != "execution_timeout" ||
		summary.OK {
		t.Fatalf("summary %+v, want execution_timeout: %s", summary, raw)
	}
}

func TestExecuteLoopResultUnavailableRetriesThenSucceedsOrReportsReadiness(t *testing.T) {
	t.Run("result comes late", func(t *testing.T) {
		ws := newEndedRunStubWorkspace(t)
		run := ws.runEndedRunScript(t, "scripts/60_execute_loop.sh", endedRunLoopArgs(t, 60), map[string]string{
			"WORKDIR_BASE":          filepath.Join(ws.dir, "workdirs"),
			"AGS_URL":               "",
			"POLL_INTERVAL_SECONDS": "1",
			"FETCH_RESULT":          "1",
			"STUB_STATUS_MODE":      "terminal_zero",
			"STUB_LOGS_MODE":        "ok",
			"STUB_RESULT_MODE":      "second",
		})
		requireEndedRunExit(t, run, 0)
		requireEndedRunLines(t, run, "result: success bytes="+strconv.Itoa(len(endedRunResultBundle)))
		resultPath := "/v1/executions/" + endedRunID + "/result"
		if got := endedRunCallsTo(run.calls, resultPath); got != 2 {
			t.Errorf("result requests = %d, want 2:\n%s", got, run.combined)
		}
		raw, summary := readEndedRunSummary(t, run)
		if !strings.Contains(raw, `"result_available": true`) ||
			!strings.Contains(raw, `"result_bytes": `+strconv.Itoa(len(endedRunResultBundle))) ||
			!strings.Contains(raw, `"logs_available": true`) {
			t.Errorf("summary.json lacks the raw result keys: %s", raw)
		}
		if !summary.OK || !summary.ResultAvailable || summary.ResultBytes != len(endedRunResultBundle) {
			t.Fatalf("summary %+v, want result_available true and %d bytes", summary, len(endedRunResultBundle))
		}
		body, err := os.ReadFile(filepath.Join(run.workdirs[0], "result.tar.gz"))
		if err != nil || string(body) != endedRunResultBundle {
			t.Errorf("result.tar.gz holds %q (%v), want the raw late result", body, err)
		}
	})

	t.Run("result never comes", func(t *testing.T) {
		ws := newEndedRunStubWorkspace(t)
		run := ws.runEndedRunScript(t, "scripts/60_execute_loop.sh", endedRunLoopArgs(t, 60), map[string]string{
			"WORKDIR_BASE":          filepath.Join(ws.dir, "workdirs"),
			"AGS_URL":               "",
			"POLL_INTERVAL_SECONDS": "1",
			"FETCH_RESULT":          "1",
			"STUB_STATUS_MODE":      "terminal_zero",
			"STUB_LOGS_MODE":        "ok",
			"STUB_RESULT_MODE":      "unavailable",
		})
		requireEndedRunExit(t, run, 1)
		requireEndedRunLines(t, run,
			"result: failed",
			"failure category: "+readinessCategory,
			"http status: 409",
			"service code: result_unavailable",
			"message: execution result bundle is not available",
			"next: "+outcomeNextStep(endedRunID, true, endedRunResultUnavailableAdvice, "readiness"),
		)
		if strings.Contains(run.combined, "Check request JSON") {
			t.Errorf("result_unavailable advice mentions the request JSON:\n%s", run.combined)
		}
		raw, summary := readEndedRunSummary(t, run)
		if !strings.Contains(raw, `"result_available": false`) ||
			!strings.Contains(raw, `"failed_phase": "result"`) ||
			!strings.Contains(raw, `"error_code": "result_unavailable"`) {
			t.Errorf("summary.json lacks the raw result failure keys: %s", raw)
		}
		if summary.OK ||
			summary.FailedPhase != "result" ||
			summary.FailureCategory != readinessCategory ||
			summary.ErrorCode != "result_unavailable" ||
			summary.HTTPStatus != 409 ||
			summary.ResultAvailable ||
			summary.ResultBytes != 0 {
			t.Fatalf("summary %+v, want failed result with readiness category", summary)
		}
		resultPath := "/v1/executions/" + endedRunID + "/result"
		if got := endedRunCallsTo(run.calls, resultPath); got < 2 {
			t.Errorf("result requests = %d, want at least 2:\n%s", got, run.combined)
		}
		body, err := os.ReadFile(filepath.Join(run.workdirs[0], "result.tar.gz"))
		if err != nil || string(body) != endedRunResultUnavailableBody {
			t.Errorf("result.tar.gz holds %q (%v), want the raw unavailable body", body, err)
		}
	})
}

func TestExecuteLoopReportsOtherResultAnswers(t *testing.T) {
	for _, tc := range []struct {
		name       string
		resultMode string
		wantStatus int
		wantCode   string
		wantCat    string
		wantMsg    string
	}{
		{
			name:       "409 with another code",
			resultMode: "other_code",
			wantStatus: 409,
			wantCode:   "other_result_code",
			wantCat:    inputCategory,
			wantMsg:    "result conflict with another code",
		},
		{
			name:       "409 without a code",
			resultMode: "no_code",
			wantStatus: 409,
			wantCode:   "",
			wantCat:    inputCategory,
			wantMsg:    "result conflict without a code",
		},
		{
			name:       "404",
			resultMode: "not_found",
			wantStatus: 404,
			wantCode:   "result_not_found",
			wantCat:    inputCategory,
			wantMsg:    "execution completed without a retained result bundle",
		},
		{
			name:       "503",
			resultMode: "service_unavailable",
			wantStatus: 503,
			wantCode:   "execution_runtime_unavailable",
			wantCat:    substrateCategory,
			wantMsg:    "execution runtime is unavailable",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := newEndedRunStubWorkspace(t)
			run := ws.runEndedRunScript(t, "scripts/60_execute_loop.sh", endedRunLoopArgs(t, 60), map[string]string{
				"WORKDIR_BASE":          filepath.Join(ws.dir, "workdirs"),
				"AGS_URL":               "",
				"POLL_INTERVAL_SECONDS": "1",
				"FETCH_RESULT":          "1",
				"STUB_STATUS_MODE":      "terminal_zero",
				"STUB_LOGS_MODE":        "ok",
				"STUB_RESULT_MODE":      tc.resultMode,
			})
			requireEndedRunExit(t, run, 1)
			wants := []string{
				"result: failed",
				"failure category: " + tc.wantCat,
				"http status: " + strconv.Itoa(tc.wantStatus),
				"message: " + tc.wantMsg,
			}
			if tc.wantCode != "" {
				wants = append(wants, "service code: "+tc.wantCode)
			}
			requireEndedRunLines(t, run, wants...)
			raw, summary := readEndedRunSummary(t, run)
			if summary.FailedPhase != "result" ||
				summary.FailureCategory != tc.wantCat ||
				summary.ErrorCode != tc.wantCode ||
				summary.HTTPStatus != tc.wantStatus ||
				summary.Message != tc.wantMsg ||
				summary.ResultAvailable {
				t.Fatalf("summary %+v, want result failure %d %s: %s", summary, tc.wantStatus, tc.wantCat, raw)
			}
			advice := acceptedRunAdviceInput
			key := "input"
			if tc.wantCat == substrateCategory {
				advice = acceptedRunAdviceSubstrate
				key = "substrate"
			}
			wantNext := outcomeNextStep(endedRunID, true, advice, key)
			if summary.NextStep != wantNext || endedRunStderrNextStep(t, run.stderr) != wantNext {
				t.Errorf("next step summary %q, stderr %q, want %q:\n%s",
					summary.NextStep, endedRunStderrNextStep(t, run.stderr), wantNext, run.combined)
			}
			resultPath := "/v1/executions/" + endedRunID + "/result"
			if got := endedRunCallsTo(run.calls, resultPath); got != 1 {
				t.Errorf("result requests = %d, want 1:\n%s", got, run.combined)
			}
		})
	}
}

func TestResultUnavailableGetsReadinessCategoryAndItsOwnAdvice(t *testing.T) {
	category, err := runClientFailuresFunction(t, "client_category_for_http_failure",
		"result", "409", "result_unavailable", endedRunResultUnavailableBody)
	if err != nil {
		t.Fatalf("category: %v %s", err, category)
	}
	if category != readinessCategory {
		t.Fatalf("category %q, want %q", category, readinessCategory)
	}
	responsePath := writeClientFailureTextFile(t, "response.json", endedRunResultUnavailableBody)
	output, err := runClientFailuresFunction(t, "client_report_http_failure", "result", "409", responsePath)
	if err != nil {
		t.Fatalf("report: %v\n%s", err, output)
	}
	if !strings.Contains(output, "failure category: "+readinessCategory) {
		t.Errorf("output does not name the readiness category:\n%s", output)
	}
	next := clientFailureNextStep(t, output)
	if !strings.Contains(next, endedRunResultUnavailableAdvice) {
		t.Errorf("next step lacks the result_unavailable sentence: %s", next)
	}
	if !strings.Contains(next, clientFailureAdviceEnd("readiness")) {
		t.Errorf("next step lacks the readiness advice end: %s", next)
	}
	for _, wrong := range []string{"Check request JSON", "request JSON"} {
		if strings.Contains(next, wrong) {
			t.Errorf("next step mentions %q: %s", wrong, next)
		}
	}
	other, err := runClientFailuresFunction(t, "client_category_for_http_failure",
		"result", "409", "other_result_code", `{"code":"other_result_code"}`)
	if err != nil {
		t.Fatalf("other category: %v %s", err, other)
	}
	if other != inputCategory {
		t.Fatalf("other 409 category %q, want %q", other, inputCategory)
	}
}

func requireSettingRefusal(t *testing.T, run endedRunScriptResult, message string) {
	t.Helper()
	if run.exitCode != 1 {
		t.Fatalf("exit code %d, want 1:\n%s", run.exitCode, run.combined)
	}
	messageLines := 0
	for _, line := range strings.Split(run.combined, "\n") {
		if line == "message: "+message {
			messageLines++
		}
	}
	if messageLines != 1 {
		t.Fatalf("expected the message %q once, found it %d times:\n%s", message, messageLines, run.combined)
	}
	if !strings.Contains(run.combined, "failure category: "+inputCategory+"\n") {
		t.Fatalf("output does not name the %q category:\n%s", inputCategory, run.combined)
	}
	if len(run.calls) != 0 {
		t.Fatalf("the refused setting sent requests %v:\n%s", stubCallPaths(run.calls), run.combined)
	}
}

func requireSettingAccepted(t *testing.T, run endedRunScriptResult) {
	t.Helper()
	if run.exitCode != 0 {
		t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.combined)
	}
	if len(run.calls) == 0 {
		t.Fatalf("the accepted setting sent no requests:\n%s", run.combined)
	}
}

func TestExecuteLoopPollIntervalSettingValidation(t *testing.T) {
	for _, tc := range []struct {
		value    string
		accepted bool
	}{
		{"1.5", false},
		{"abc", false},
		{"0", false},
		{"-1", false},
		{"08", false},
		{"3601", false},
		{"3600", true},
	} {
		t.Run(tc.value, func(t *testing.T) {
			ws := newEndedRunStubWorkspace(t)
			run := ws.runEndedRunScript(t, "scripts/60_execute_loop.sh", endedRunLoopArgs(t, 60), map[string]string{
				"WORKDIR_BASE":          filepath.Join(ws.dir, "workdirs"),
				"AGS_URL":               "",
				"POLL_INTERVAL_SECONDS": tc.value,
				"STUB_STATUS_MODE":      "terminal_zero",
				"STUB_LOGS_MODE":        "ok",
			})
			if tc.accepted {
				requireSettingAccepted(t, run)
				return
			}
			requireSettingRefusal(t, run, "POLL_INTERVAL_SECONDS must be a whole number from 1 to 3600: "+tc.value)
		})
	}
}

func TestLifecyclePollIntervalSettingValidation(t *testing.T) {
	for _, tc := range []struct {
		value    string
		accepted bool
	}{
		{"1.5", false},
		{"abc", false},
		{"0", false},
		{"-1", false},
		{"08", false},
		{"3601", false},
		{"3600", true},
	} {
		t.Run(tc.value, func(t *testing.T) {
			ws := newEndedRunStubWorkspace(t)
			run := ws.runEndedRunScript(t, "scripts/50_lifecycle.sh", nil, map[string]string{
				"RUN_ID":                endedRunID,
				"POLL_INTERVAL_SECONDS": tc.value,
				"STUB_STATUS_MODE":      "terminal_zero",
				"STUB_LOGS_MODE":        "ok",
			})
			if tc.accepted {
				requireSettingAccepted(t, run)
				return
			}
			requireSettingRefusal(t, run, "POLL_INTERVAL_SECONDS must be a whole number from 1 to 3600: "+tc.value)
		})
	}
}

func TestLifecycleTimeoutSecondsSettingValidation(t *testing.T) {
	for _, tc := range []struct {
		value    string
		accepted bool
	}{
		{"1.5", false},
		{"abc", false},
		{"0", true},
		{"-1", false},
		{"08", false},
		{"604801", false},
		{"604800", true},
	} {
		t.Run(tc.value, func(t *testing.T) {
			ws := newEndedRunStubWorkspace(t)
			run := ws.runEndedRunScript(t, "scripts/50_lifecycle.sh", nil, map[string]string{
				"RUN_ID":           endedRunID,
				"TIMEOUT_SECONDS":  tc.value,
				"STUB_STATUS_MODE": "terminal_zero",
				"STUB_LOGS_MODE":   "ok",
			})
			if tc.accepted {
				requireSettingAccepted(t, run)
				return
			}
			requireSettingRefusal(t, run, "TIMEOUT_SECONDS must be a whole number from 0 to 604800: "+tc.value)
		})
	}
}

func TestEndedRunAdviceDocsCarryTheCorrectedRows(t *testing.T) {
	row := bringupMatrixRow(t, readinessCategory)
	for _, want := range []string{
		"has no logs because the run has not started yet or its logs are gone (`409 logs_unavailable`)",
		"has no result to hand out for a run right now (`409 result_unavailable`)",
		"For `409 result_unavailable`, " + endedRunResultUnavailableAdvice,
		"For `409 logs_unavailable`, the service is fine. " + logsUnavailableAdvice,
		"`es.log` has a line about the run ID only when ES could not store the result " +
			"(`es result retention failed run_id=...`).",
	} {
		if !strings.Contains(row, want) {
			t.Errorf("Bring-Up readiness row lacks %q", want)
		}
	}
	for _, wrong := range []string{
		"ask again once it runs",
		"No. Readiness must be restored first.",
		"es.log` holds the reason",
		"the operator can find the reason in `es.log`",
	} {
		if strings.Contains(row, wrong) {
			t.Errorf("Bring-Up readiness row still says %q", wrong)
		}
	}
	consumer := mustRead(t, ".docs/supported_local_cp_consumer_runbook.md")
	for _, want := range []string{
		"`result_unavailable` means " + endedRunResultUnavailableAdvice,
		"check ES's results folder (execution.results_root_dir) " +
			"and look in es.log for a line about this run_id",
	} {
		if !strings.Contains(consumer, want) {
			t.Errorf("supported-local CP consumer runbook lacks %q", want)
		}
	}
	contracts := mustRead(t, ".docs/execution_lifecycle/contracts.md")
	for _, want := range []string{
		"| Allocation or logs not ready, logs gone after the run ended, or the stdout record not readable | `409` | `logs_unavailable` |",
		"| Logs not ready, or logs gone after the run ended | `logs` | `409` | JSON | `logs_unavailable` |",
		"| Result not ready, not retained yet, or not readable or usable | `result` | `409` | JSON | `result_unavailable` |",
	} {
		if !strings.Contains(contracts, want) {
			t.Errorf("lifecycle contracts lack %q", want)
		}
	}
	for _, wrong := range []string{
		"es result unavailable run_id=",
		"Every `409 result_unavailable` answer records its run ID and reason in ES's log",
	} {
		if strings.Contains(contracts, wrong) {
			t.Errorf("lifecycle contracts still contains %q", wrong)
		}
	}
}
