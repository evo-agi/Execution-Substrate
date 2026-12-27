package scripts_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestExecuteLoopScriptFetchesTheResultWhenAsked runs the loop with
// FETCH_RESULT=1 against the stand-in curl: it saves the result bundle's
// bytes, waits while ES still answers 409 result_unavailable, and fails the
// result phase on any other answer. Without FETCH_RESULT it never asks for the result.
func TestExecuteLoopScriptFetchesTheResultWhenAsked(t *testing.T) {
	const request = "GET /v1/executions/run-0123456789abcdef/result"
	const bundle = "stand-in result bundle\n"
	notReady := []any{409, map[string]any{"code": "result_unavailable", "message": "execution is not terminal"}}
	for _, test := range []struct {
		name      string
		fetch     string
		answers   []any
		requests  int
		available bool
		code      string
		message   string
	}{
		{"not asked for", "", []any{[]any{200, bundle}}, 0, false, "", ""},
		{"FETCH_RESULT is not 1", "0", []any{[]any{200, bundle}}, 0, false, "", ""},
		{"at once", "1", []any{[]any{200, bundle}}, 1, true, "", ""},
		{"after ES was not ready", "1", []any{notReady, []any{200, bundle}}, 2, true, "", ""},
		{"a 409 that is not about the result", "1", []any{[]any{409, map[string]any{"code": "mount_conflict", "message": "another conflict"}}, []any{200, bundle}}, 1, false, "mount_conflict", "another conflict"},
		{"no result kept", "1", []any{[]any{404, map[string]any{"code": "result_not_found", "message": "no result bundle"}}}, 1, false, "result_not_found", "no result bundle"},
		{"result store down", "1", []any{[]any{503, map[string]any{"code": "result_unavailable", "message": "the result store is down"}}}, 1, false, "result_unavailable", "the result store is down"},
		{"an answer ES does not give", "1", []any{[]any{302, ""}}, 1, false, "", "unexpected execution result response"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			answers, err := json.Marshal(test.answers)
			if err != nil {
				t.Fatal(err)
			}
			ws := newClientStubWorkspace(t)
			run := ws.run(t, "bash", "scripts/60_execute_loop.sh",
				[]string{"--artifact-digest", stubRunDigest, executeLoopSpec(t, ws.dir, false)},
				map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "work"), "FETCH_RESULT": test.fetch, "STUB_RESULT_ANSWERS": string(answers)})

			requests := 0
			for _, path := range stubCallPaths(run.calls) {
				if path == request {
					requests++
				}
			}
			if requests != test.requests {
				t.Errorf("the loop asked for the result %d times, want %d; requests %q", requests, test.requests, stubCallPaths(run.calls))
			}
			failed := test.code != "" || test.message != ""
			summary := readExecuteLoopSummary(t, run)
			if summary.OK == failed || (run.exitCode != 0) != failed {
				t.Fatalf("exit %d, summary %+v; want failed %v; output:\n%s", run.exitCode, summary, failed, run.output)
			}
			if want := filepath.Join(run.workdirs[0], "result.tar.gz"); summary.ResultPath != want {
				t.Errorf("result_path %q, want %q", summary.ResultPath, want)
			}
			bytes := 0
			if test.available {
				bytes = len(bundle)
				if saved, err := os.ReadFile(summary.ResultPath); err != nil || string(saved) != bundle {
					t.Errorf("the saved result is %q (%v), want %q", saved, err, bundle)
				}
			}
			if summary.ResultAvailable != test.available || summary.ResultBytes != bytes {
				t.Errorf("result_available %v and result_bytes %d, want %v and %d", summary.ResultAvailable, summary.ResultBytes, test.available, bytes)
			}
			if printed := slices.Contains(strings.Split(run.output, "\n"), "result: success bytes=23"); printed != test.available {
				t.Errorf("the loop prints the result line: %v, want %v; output:\n%s", printed, test.available, run.output)
			}
			if failed && (summary.FailedPhase != "result" || summary.ErrorCode != test.code || !strings.Contains(run.output, test.message)) {
				t.Errorf("summary %+v, want the result phase to fail with code %q and the output to say %q; output:\n%s", summary, test.code, test.message, run.output)
			}
		})
	}
}
