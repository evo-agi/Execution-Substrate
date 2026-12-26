package scripts_test

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
			if got := strings.Count(run.output, "execution: failed\n"); got != 1 {
				t.Errorf("%d execution failure reports for an ended run, want 1:\n%s", got, run.output)
			}
			if strings.Contains(run.output, "execution loop: stopped\n") {
				t.Errorf("an ended run report has the stopped heading:\n%s", run.output)
			}
		})
	}
}

// A signal that stops the loop during polling must leave the same failure
// report on stderr as in summary.json, exactly once, for every signal and at
// each point of the poll.
func TestExecuteLoopReportsWhenASignalStopsPolling(t *testing.T) {
	for _, stage := range []struct {
		name      string
		env       map[string]string
		markerEnv string
		before    string
		wantCalls string
	}{
		{
			name:      "status_request",
			markerEnv: "STUB_STATUS_WAIT_MARKER",
			wantCalls: "POST /v1/executions:prepare\nPOST /v1/executions:submit\nGET /v1/executions/run-0123456789abcdef/status",
		},
		{
			name: "logs_request",
			env: map[string]string{
				"STUB_STATUS_STATUS": "200",
				"STUB_STATUS_BODY":   `{"status":"running","terminal":false}`,
			},
			markerEnv: "STUB_LOGS_WAIT_MARKER",
			wantCalls: "POST /v1/executions:prepare\nPOST /v1/executions:submit\n" +
				"GET /v1/executions/run-0123456789abcdef/status\nGET /v1/executions/run-0123456789abcdef/logs",
		},
		{
			name: "wait_between_polls",
			env: map[string]string{
				"POLL_INTERVAL_SECONDS": "30",
				"STUB_STATUS_STATUS":    "200",
				"STUB_STATUS_BODY":      `{"status":"submitted","terminal":false}`,
			},
			before:    "sleep ",
			wantCalls: "POST /v1/executions:prepare\nPOST /v1/executions:submit\nGET /v1/executions/run-0123456789abcdef/status",
		},
	} {
		for _, signal := range []struct {
			name string
			sig  syscall.Signal
		}{
			{"SIGINT", syscall.SIGINT},
			{"SIGTERM", syscall.SIGTERM},
			{"SIGHUP", syscall.SIGHUP},
		} {
			stage, signal := stage, signal
			t.Run(stage.name+"_"+signal.name, func(t *testing.T) {
				t.Parallel()
				ws := newClientStubWorkspace(t)
				env := map[string]string{
					"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"),
					"AGS_URL":      "",
				}
				for name, value := range stage.env {
					env[name] = value
				}
				spec := executeLoopSpec(t, t.TempDir(), false)
				args := []string{"--artifact-digest", stubRunDigest, spec}
				var output string
				var workdirs []string
				var calls []stubCurlCall
				if stage.before != "" {
					run := ws.runSignalAtScriptCommand(t, "scripts/60_execute_loop.sh", args, env, stage.before, 0, signal.sig, false)
					output = run.output
					workdirs = run.workdirs
					calls = run.calls
				} else {
					run := ws.runUntilRequestAndInterrupt(t, "bash", "scripts/60_execute_loop.sh", args, env, stage.markerEnv, signal.sig, false, false)
					output = run.output
					workdirs = run.workdirs
					calls = run.calls
				}
				if got := strings.Join(stubCallPaths(calls), "\n"); got != stage.wantCalls {
					t.Fatalf("requests\n  %s\nwant\n  %s\n%s", got, stage.wantCalls, output)
				}
				summary := readExecuteLoopSummary(t, clientScriptRun{output: output, workdirs: workdirs})
				wantNext := stoppedAfterAcceptedNextStep("run-0123456789abcdef")
				if summary.OK ||
					summary.FailedPhase != "execution" ||
					summary.FailureCategory != endedRunExecutionFailureCategory ||
					summary.Message != stoppedAfterAcceptedMessage ||
					summary.NextStep != wantNext ||
					summary.RunID != "run-0123456789abcdef" {
					t.Fatalf("summary %+v, want a loop stopped after acceptance with next %q:\n%s", summary, wantNext, output)
				}
				if got := strings.Count(output, "execution loop: stopped\n"); got != 1 {
					t.Errorf("%d execution failure reports, want 1:\n%s", got, output)
				}
				if got := strings.Count(output, "failure category: "+endedRunExecutionFailureCategory+"\n"); got != 1 {
					t.Errorf("%d execution failure categories in output, want 1:\n%s", got, output)
				}
				for _, want := range []string{
					"message: " + stoppedAfterAcceptedMessage + "\n",
					"next: " + wantNext + "\n",
				} {
					if got := strings.Count(output, want); got != 1 {
						t.Errorf("output holds %q %d times, want 1:\n%s", want, got, output)
					}
				}
				for _, wrong := range []string{"submit: failed", interruptedSubmitMessage, "may have started this run", "Traceback"} {
					if strings.Contains(output, wrong) {
						t.Errorf("output contains %q:\n%s", wrong, output)
					}
				}
			})
		}
	}
}

func TestExecuteLoopStoppedBeforeSubmitReportsItsPhase(t *testing.T) {
	for _, phase := range []struct {
		name   string
		marker string
	}{
		{"publish", "STUB_PUBLISH_WAIT_MARKER"},
		{"prepare", "STUB_PREPARE_WAIT_MARKER"},
	} {
		phase := phase
		for _, signal := range []struct {
			name string
			sig  syscall.Signal
		}{
			{"SIGINT", syscall.SIGINT},
			{"SIGTERM", syscall.SIGTERM},
			{"SIGHUP", syscall.SIGHUP},
		} {
			phase, signal := phase, signal
			t.Run(phase.name+"_"+signal.name, func(t *testing.T) {
				t.Parallel()
				ws := newClientStubWorkspace(t)
				spec := executeLoopSpec(t, t.TempDir(), true)
				run := ws.runUntilRequestAndInterrupt(t, "bash", "scripts/60_execute_loop.sh",
					[]string{spec},
					map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs")},
					phase.marker, signal.sig, false, false)
				wantCalls := "POST /v1/artifacts:publish"
				if phase.name == "prepare" {
					wantCalls += "\nPOST /v1/executions:prepare"
				}
				if got := strings.Join(stubCallPaths(run.calls), "\n"); got != wantCalls {
					t.Fatalf("requests\n  %s\nwant\n  %s\n%s", got, wantCalls, run.output)
				}
				summary := readExecuteLoopSummary(t, run)
				wantMessage := stoppedBeforeSubmitMessage(phase.name)
				wantNext := stoppedBeforeSubmitNextStep()
				if summary.OK ||
					summary.FailedPhase != phase.name ||
					summary.FailureCategory != readinessCategory ||
					summary.Message != wantMessage ||
					summary.NextStep != wantNext ||
					summary.RunID != "" ||
					summary.ErrorCode != "" ||
					summary.HTTPStatus != nil {
					t.Fatalf("summary %+v, want a stop during %s with next %q:\n%s",
						summary, phase.name, wantNext, run.output)
				}
				heading := phase.name + ": failed\n"
				if got := strings.Count(run.output, heading); got != 1 {
					t.Errorf("%d stopped-during-%s reports, want 1:\n%s", got, phase.name, run.output)
				}
				for _, want := range []string{
					"failure category: " + readinessCategory + "\n",
					"message: " + wantMessage + "\n",
					"next: " + wantNext + "\n",
				} {
					if got := strings.Count(run.output, want); got != 1 {
						t.Errorf("output holds %q %d times, want 1:\n%s", want, got, run.output)
					}
				}
				for _, wrong := range []string{
					"execution loop failed",
					"failure category: " + inputCategory,
					"Check request JSON",
					"Publish under a new intent digest",
					"change the payload",
					"the operator",
					"execution: failed",
				} {
					if strings.Contains(run.output, wrong) {
						t.Errorf("stopped-during-%s output contains %q:\n%s", phase.name, wrong, run.output)
					}
				}
				wantNoLeftoverTempFiles(t, ws.dir)
			})
		}
	}
}

func TestExecuteLoopInputFailuresKeepTheInternalFailure(t *testing.T) {
	tracebackLine := regexp.MustCompile(`line [0-9]+, in <module>`)
	wantNext, err := runClientFailuresFunction(t, "client_next_step_for_category", inputCategory, "internal")
	if err != nil {
		t.Fatalf("expected internal next step: %v %s", err, wantNext)
	}
	for _, tc := range []struct {
		name       string
		change     func(t *testing.T, spec map[string]any)
		wantOutput func(t *testing.T, specPath string) string
	}{
		{
			name: "spec without intent",
			change: func(t *testing.T, spec map[string]any) {
				delete(spec, "intent")
			},
			wantOutput: func(t *testing.T, specPath string) string {
				return "input spec must contain intent\n"
			},
		},
		{
			name: "payload_path names no file",
			change: func(t *testing.T, spec map[string]any) {
				spec["payload_path"] = "./missing.tar.gz"
			},
			wantOutput: func(t *testing.T, specPath string) string {
				realDir, err := filepath.EvalSymlinks(filepath.Dir(specPath))
				if err != nil {
					t.Fatal(err)
				}
				return "payload_path must point to a file: " + filepath.Join(realDir, "missing.tar.gz") + "\n"
			},
		},
		{
			name: "spec without publish.derivation",
			change: func(t *testing.T, spec map[string]any) {
				publish, ok := spec["publish"].(map[string]any)
				if !ok {
					t.Fatal("full spec has no publish object")
				}
				delete(publish, "derivation")
			},
			wantOutput: func(t *testing.T, specPath string) string {
				return "Traceback (most recent call last):\n  File \"<stdin>\", line N, in <module>\nKeyError: 'derivation'\n"
			},
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			specPath := executeLoopSpec(t, t.TempDir(), true)
			body, err := os.ReadFile(specPath)
			if err != nil {
				t.Fatal(err)
			}
			var spec map[string]any
			if err := json.Unmarshal(body, &spec); err != nil {
				t.Fatal(err)
			}
			tc.change(t, spec)
			body, err = json.Marshal(spec)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(specPath, body, 0o600); err != nil {
				t.Fatal(err)
			}
			run := ws.run(t, "bash", "scripts/60_execute_loop.sh", []string{specPath},
				map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs")})
			if run.exitCode != 1 {
				t.Fatalf("exit code %d, want 1:\n%s", run.exitCode, run.output)
			}
			if len(run.calls) != 0 {
				t.Fatalf("made requests %v:\n%s", stubCallPaths(run.calls), run.output)
			}
			// The line number of a traceback moves with every change of the program.
			output := tracebackLine.ReplaceAllString(run.output, "line N, in <module>")
			if want := tc.wantOutput(t, specPath); output != want {
				t.Fatalf("output\n  %q\nwant\n  %q", output, want)
			}
			summary := readExecuteLoopSummary(t, run)
			if summary.OK ||
				summary.FailedPhase != "internal" ||
				summary.FailureCategory != inputCategory ||
				summary.Message != "execution loop failed" ||
				summary.ErrorCode != "" ||
				summary.HTTPStatus != nil ||
				summary.NextStep != wantNext ||
				summary.RunID != "" {
				t.Fatalf("summary %+v, want the internal invalid-input failure with next %q", summary, wantNext)
			}
		})
	}
	t.Run("refused output folder", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		base := filepath.Join(ws.dir, "refused-base")
		if err := os.Mkdir(base, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(base, 0o777); err != nil {
			t.Fatal(err)
		}
		realBase, err := filepath.EvalSymlinks(base)
		if err != nil {
			t.Fatal(err)
		}
		specPath := executeLoopSpec(t, t.TempDir(), false)
		run := ws.run(t, "bash", "scripts/60_execute_loop.sh",
			[]string{"--artifact-digest", stubRunDigest, specPath},
			map[string]string{"WORKDIR_BASE": base, "AGS_URL": ""})
		if run.exitCode != 1 {
			t.Fatalf("exit code %d, want 1:\n%s", run.exitCode, run.output)
		}
		if len(run.calls) != 0 {
			t.Fatalf("made requests %v:\n%s", stubCallPaths(run.calls), run.output)
		}
		wantOutput := "internal: failed\nfailure category: " + inputCategory + "\n" +
			"message: the output folder " + realBase + " is refused: " + realBase +
			" can be changed by every account\n" +
			"next: Run chmod go-w on the folder named last if it is yours, or name another output folder with WORKDIR_BASE, then retry.\n"
		if run.output != wantOutput {
			t.Fatalf("output\n  %q\nwant\n  %q", run.output, wantOutput)
		}
		if len(run.workdirs) != 0 {
			t.Fatalf("made workdirs %v after a refused output folder", run.workdirs)
		}
		if _, err := os.Stat(filepath.Join(base, "summary.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("refused output folder has a summary: %v", err)
		}
	})
}

func installFailingSummaryPython(t *testing.T, ws clientStubWorkspace) {
	t.Helper()
	realPython, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\n" +
		"for arg in \"$@\"; do\n" +
		"  case \"${arg}\" in\n" +
		"    */summary.json) exit 1 ;;\n" +
		"  esac\n" +
		"done\n" +
		"exec " + shellQuote(realPython) + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(ws.bin, "python3"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestExecuteLoopSaysInOneLineWhenItCannotWriteSummary(t *testing.T) {
	const summaryLine = "execution loop: could not write summary "
	t.Run("failure report", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		installFailingSummaryPython(t, ws)
		spec := executeLoopSpec(t, t.TempDir(), false)
		run := ws.run(t, "bash", "scripts/60_execute_loop.sh",
			[]string{"--artifact-digest", stubRunDigest, spec},
			map[string]string{
				"WORKDIR_BASE":       filepath.Join(ws.dir, "workdirs"),
				"AGS_URL":            "",
				"STUB_STATUS_STATUS": "503",
				"STUB_STATUS_BODY":   `{"code":"execution_runtime_unavailable","message":"unavailable"}`,
			})
		if run.exitCode != 1 {
			t.Fatalf("exit code %d, want 1:\n%s", run.exitCode, run.output)
		}
		if strings.Contains(run.output, "Traceback") {
			t.Fatalf("output holds a Python traceback:\n%s", run.output)
		}
		if got := strings.Count(run.output, summaryLine); got != 1 {
			t.Errorf("summary failure line appears %d times, want 1:\n%s", got, run.output)
		}
		reportIndex := strings.Index(run.output, "execution: failed\n")
		summaryIndex := strings.Index(run.output, summaryLine)
		if reportIndex < 0 || summaryIndex < 0 || summaryIndex < reportIndex {
			t.Errorf("report is not printed before the summary failure line:\n%s", run.output)
		}
	})
	t.Run("signal during poll", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		installFailingSummaryPython(t, ws)
		spec := executeLoopSpec(t, t.TempDir(), false)
		run := ws.runUntilRequestAndInterrupt(t, "bash", "scripts/60_execute_loop.sh",
			[]string{"--artifact-digest", stubRunDigest, spec},
			map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": ""},
			"STUB_STATUS_WAIT_MARKER", syscall.SIGTERM, false, false)
		if strings.Contains(run.output, "Traceback") {
			t.Fatalf("output holds a Python traceback:\n%s", run.output)
		}
		if got := strings.Count(run.output, summaryLine); got != 1 {
			t.Errorf("summary failure line appears %d times, want 1:\n%s", got, run.output)
		}
		reportIndex := strings.Index(run.output, "execution loop: stopped\n")
		summaryIndex := strings.Index(run.output, summaryLine)
		if reportIndex < 0 || summaryIndex < 0 || summaryIndex < reportIndex {
			t.Errorf("report is not printed before the summary failure line:\n%s", run.output)
		}
		if !strings.Contains(run.output, "message: "+stoppedAfterAcceptedMessage+"\n") {
			t.Errorf("output lacks the stopped-after-acceptance message:\n%s", run.output)
		}
	})
}

func installSummarySymlinkMktemp(t *testing.T, ws clientStubWorkspace, target string) {
	t.Helper()
	real, err := exec.LookPath("mktemp")
	if err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = \"-d\" ]; then\n" +
		"  out=\"$(" + shellQuote(real) + " \"$@\")\" || exit $?\n" +
		"  ln -s " + shellQuote(target) + " \"${out}/summary.json\" || exit $?\n" +
		"  printf '%s\\n' \"${out}\"\n" +
		"  exit 0\n" +
		"fi\n" +
		"exec " + shellQuote(real) + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(ws.bin, "mktemp"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestExecuteLoopWritesAndRenamesSummaryBesideItsPath(t *testing.T) {
	ws := newClientStubWorkspace(t)
	target := filepath.Join(ws.dir, "earlier-summary.txt")
	if err := os.WriteFile(target, []byte("earlier summary\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	installSummarySymlinkMktemp(t, ws, target)
	spec := executeLoopSpec(t, t.TempDir(), false)
	run := ws.run(t, "bash", "scripts/60_execute_loop.sh",
		[]string{"--artifact-digest", stubRunDigest, spec},
		map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": ""})
	if run.exitCode != 0 {
		t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
	}
	if summary := readExecuteLoopSummary(t, run); !summary.OK {
		t.Fatalf("summary %+v, want ok:\n%s", summary, run.output)
	}
	if got := mustRead(t, target); got != "earlier summary\n" {
		t.Errorf("summary write followed the planted link and wrote %q to %s", got, target)
	}
	info, err := os.Lstat(filepath.Join(run.workdirs[0], "summary.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		t.Errorf("summary.json is still a symbolic link")
	}
}

// A temporary folder that is gone after ES accepted the submit is not a
// temporary-file failure before a run exists: the loop exits 1, reports the
// run, and its advice does not say that no request was sent.
func TestExecuteLoopTemporaryFolderLossAfterAcceptExitsOneWithRunID(t *testing.T) {
	ws := newClientStubWorkspace(t)
	spec := executeLoopSpec(t, t.TempDir(), false)
	tmpdir := filepath.Join(ws.dir, "polling-tmp")
	if err := os.Mkdir(tmpdir, 0o700); err != nil {
		t.Fatal(err)
	}
	run := ws.run(t, "bash", "scripts/60_execute_loop.sh",
		[]string{"--artifact-digest", stubRunDigest, spec},
		map[string]string{
			"WORKDIR_BASE":                 filepath.Join(ws.dir, "workdirs"),
			"TMPDIR":                       tmpdir,
			"AGS_URL":                      "",
			"POLL_INTERVAL_SECONDS":        "1",
			"STUB_STATUS_SUBMITTED_MARKER": filepath.Join(ws.dir, "status-submitted"),
			"STUB_STATUS_REMOVE_TMPDIR":    tmpdir,
		})
	if run.exitCode != 1 {
		t.Fatalf("exit code %d, want 1:\n%s", run.exitCode, run.output)
	}
	if got := strings.Count(run.output, "failure category: "); got != 1 {
		t.Errorf("output holds %d failure reports, want 1:\n%s", got, run.output)
	}
	if !strings.Contains(run.output, "execution: failed\n") {
		t.Errorf("output lacks the execution failure report heading:\n%s", run.output)
	}
	for _, want := range []string{"failure category: " + temporaryFileCategory, "message: cannot create a temporary file", "run-0123456789abcdef"} {
		if !strings.Contains(run.output, want) {
			t.Errorf("report lacks %q:\n%s", want, run.output)
		}
	}
	if strings.Contains(run.output, "No request was sent.") {
		t.Errorf("failed polling an accepted run still says no request was sent:\n%s", run.output)
	}
	summary := readExecuteLoopSummary(t, run)
	wantNext := acceptedRunOutcomeNextStep("run-0123456789abcdef") + " " +
		"Free space in the temporary folder named in the message, or set TMPDIR to a writable folder with free space." +
		clientFailureAdviceEnd("input")
	if summary.OK ||
		summary.FailedPhase != "execution" ||
		summary.FailureCategory != temporaryFileCategory ||
		summary.ErrorCode != temporaryFileError ||
		summary.RunID != "run-0123456789abcdef" ||
		summary.NextStep != wantNext {
		t.Fatalf("summary %+v, want temporary-file failure after accept with run ID and next %q:\n%s", summary, wantNext, run.output)
	}
	body, err := os.ReadFile(filepath.Join(run.workdirs[0], "summary.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"run_id": "run-0123456789abcdef"`) {
		t.Errorf("summary.json lacks the run ID:\n%s", body)
	}
}
