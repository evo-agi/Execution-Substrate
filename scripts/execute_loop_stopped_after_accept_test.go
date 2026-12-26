package scripts_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// ES takes "timeout_seconds": null, but the loop cannot count with it. It ends
// after the accepted submit on an unbound variable, for which bash 3.2 gives
// the EXIT trap the status 0. The loop must not end with 0 all the same.
func TestExecuteLoopEndsWithAnErrorWhenTimeoutIsNull(t *testing.T) {
	t.Parallel()
	ws := newClientStubWorkspace(t)
	spec := executeLoopSpec(t, t.TempDir(), false)
	raw, err := os.ReadFile(spec)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	fields["submit"].(map[string]any)["timeout_seconds"] = nil
	if raw, err = json.Marshal(fields); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(spec, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	run := ws.run(t, "bash", "scripts/60_execute_loop.sh",
		[]string{"--artifact-digest", stubRunDigest, spec},
		map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": ""})
	if got, want := strings.Join(stubCallPaths(run.calls), "\n"), "POST /v1/executions:prepare\nPOST /v1/executions:submit"; got != want {
		t.Fatalf("requests\n  %s\nwant\n  %s\n%s", got, want, run.output)
	}
	summary := readExecuteLoopSummary(t, run)
	if run.exitCode != 1 || summary.OK {
		t.Errorf("exit code %d with summary %+v, want exit code 1 and ok false:\n%s", run.exitCode, summary, run.output)
	}
	if summary.Message != stoppedAfterAcceptedMessage || summary.NextStep != stoppedAfterAcceptedNextStep("run-0123456789abcdef") {
		t.Errorf("summary %+v, want message %q", summary, stoppedAfterAcceptedMessage)
	}
}

// Once ES has said that the run ended, a stopped loop must not say that it
// goes on, and never that the request is to be checked and sent again.
func TestExecuteLoopSignaledAfterTheRunEnded(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, before string }{
		{"before it waits for the logs", "LOGS_RETRY_DEADLINE="},
		{"while it records the failure", `NEXT_STEP="${next_step}"`},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ws := newClientStubWorkspace(t)
			run := submitSignalCase{before: tc.before, signal: syscall.SIGTERM}.run(t, ws, "scripts/60_execute_loop.sh",
				[]string{"--artifact-digest", stubRunDigest, executeLoopSpec(t, t.TempDir(), false)},
				map[string]string{
					"WORKDIR_BASE":       filepath.Join(ws.dir, "workdirs"),
					"AGS_URL":            "",
					"STUB_STATUS_STATUS": "200",
					"STUB_STATUS_BODY":   `{"run_id":"run-0123456789abcdef","status":"failed","terminal":true,"exit_code":7}`,
				})
			summary := readExecuteLoopSummary(t, run)
			if summary.OK || summary.FailedPhase != "execution" || summary.FailureCategory != endedRunExecutionFailureCategory {
				t.Errorf("summary %+v, want an execution failure", summary)
			}
			if want := "the run has ended, but the execution loop stopped before it reported how"; summary.Message != want {
				t.Errorf("message %q, want %q", summary.Message, want)
			}
			if want := "The run has ended. Do not submit it again. See how it ended with RUN_ID=run-0123456789abcdef scripts/50_lifecycle.sh."; summary.NextStep != want {
				t.Errorf("next step %q, want %q", summary.NextStep, want)
			}
		})
	}
}
