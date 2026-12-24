package scripts_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A signal to the process group can end curl before it reaches the script,
// and it can arrive while the script works out what an answer means. These
// tests signal the script alone at a chosen moment after the stand-in curl
// has ended, so they need no luck with timing.

const (
	unhandledSubmitAnswerMessage = "interrupted before the answer to submit was handled"
	unhandledSubmitAnswerAdvice  = "The answer to submit was not handled, so ES may have started this run. Do not submit again yet: that can start a second run. Ask the operator to check Nomad for a new exec-run-... job first."
)

// installSignalingCommand puts a stand-in for command ahead of the real one.
// Its nth call after the submit request signals the script, which leads its
// process group, and then every call does what the real command does.
func installSignalingCommand(t *testing.T, ws clientStubWorkspace, command string, nth int, sig syscall.Signal) {
	t.Helper()
	real, err := exec.LookPath(command)
	if err != nil {
		t.Fatal(err)
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	calls := filepath.Join(ws.dir, "calls-after-submit")
	script := fmt.Sprintf(`#!/bin/sh
if grep -q '"/v1/executions:submit"' "${STUB_CURL_LOG}"; then
  printf x >> %[1]q
  if [ "$(($(wc -c < %[1]q)))" -eq %[2]d ]; then
    %[3]q -I -c 'import os; os.kill(os.getpgrp(), %[4]d)'
  fi
fi
exec %[5]q "$@"
`, calls, nth, python, int(sig), real)
	if err := os.WriteFile(filepath.Join(ws.bin, command), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}

// signalBeforeScriptCommand returns a BASH_ENV file with which bash signals
// the script just before the first command after the submit request whose text
// starts with prefix. It reaches the moments in which no other program runs.
func signalBeforeScriptCommand(t *testing.T, ws clientStubWorkspace, prefix string, sig syscall.Signal) string {
	t.Helper()
	path := filepath.Join(ws.dir, "signal-before-command.sh")
	script := fmt.Sprintf(`set -T
signal_before_command() {
  if [[ "$1" == "${STUB_SIGNAL_BEFORE}"* && ! -e %[1]q ]] && grep -q '"/v1/executions:submit"' "${STUB_CURL_LOG}"; then
    : > %[1]q
    kill -%[2]d "$$"
  fi
  return 0
}
trap 'signal_before_command "${BASH_COMMAND}"' DEBUG
`, filepath.Join(ws.dir, "signaled"), int(sig))
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// runUntilSignaled runs a client helper as the leader of its own process group
// and checks that sig, which a stand-in sends, ends it.
func (ws clientStubWorkspace) runUntilSignaled(t *testing.T, script string, args []string, extra map[string]string, sig syscall.Signal) clientScriptRun {
	t.Helper()
	if err := os.WriteFile(ws.log, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	const limit = 60 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", append([]string{repoPath(script)}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = ws.env(extra)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = limit
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("%s did not end within %s (%v):\n%s", script, limit, err, output)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("%s: %v; want termination by %s:\n%s", script, err, sig, output)
	}
	if status, ok := exitErr.Sys().(syscall.WaitStatus); !ok || !status.Signaled() || status.Signal() != sig {
		t.Fatalf("%s: %v; want termination by %s:\n%s", script, err, sig, output)
	}
	run := clientScriptRun{output: string(output), exitCode: exitErr.ExitCode(), calls: readStubCurlCalls(t, ws.log)}
	if base, ok := extra["WORKDIR_BASE"]; ok {
		entries, err := os.ReadDir(base)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			run.workdirs = append(run.workdirs, filepath.Join(base, entry.Name()))
		}
	}
	return run
}

// submitReport is a failure report as client_print_failure_report prints it,
// and the reason that summary.json holds for the same failure.
type submitReport struct {
	category string
	status   string
	code     string
	message  string
	next     string
}

func (want submitReport) lines() string {
	text := "submit: failed\nfailure category: " + want.category + "\n"
	if want.status != "" {
		text += "http status: " + want.status + "\n"
	}
	if want.code != "" {
		text += "service code: " + want.code + "\n"
	}
	return text + "message: " + want.message + "\nnext: " + want.next + "\n"
}

var submitReportStart = regexp.MustCompile(`(?m)^submit: failed$`)

// wantSubmitReport checks that the output holds want in full, and no other
// failure report. With cutShort the signal ended a first report before its
// last line, so want comes after it.
func wantSubmitReport(t *testing.T, run clientScriptRun, want submitReport, cutShort bool) {
	t.Helper()
	wantReports := 1
	if cutShort {
		wantReports = 2
	}
	if got := len(submitReportStart.FindAllString(run.output, -1)); got != wantReports {
		t.Errorf("%d failure reports, want %d:\n%s", got, wantReports, run.output)
	}
	if !strings.Contains(run.output, want.lines()) {
		t.Errorf("output lacks the report\n%s\ngot:\n%s", want.lines(), run.output)
	}
}

func noAnswerReport() submitReport {
	return submitReport{category: readinessCategory, message: interruptedSubmitMessage, next: interruptedSubmitNextStep()}
}

func unhandledAnswerReport(status string) submitReport {
	return submitReport{category: readinessCategory, status: status, message: unhandledSubmitAnswerMessage, next: unhandledSubmitAnswerAdvice + clientFailureAdviceEnd("readiness")}
}

type submitSignalCase struct {
	name string
	// The stand-in curl's end of the submit request.
	curl map[string]string
	// Either the nth call of command, or the first script command that
	// starts with before.
	command string
	nth     int
	before  string
	signal  syscall.Signal
	want    submitReport
	// The signal arrives while the script prints a report.
	cutShort bool
	// What the file at SUBMIT_RESPONSE must hold afterwards, when it is given.
	saved string
}

func (tc submitSignalCase) run(t *testing.T, ws clientStubWorkspace, script string, args []string, extra map[string]string) clientScriptRun {
	t.Helper()
	for name, value := range tc.curl {
		extra[name] = value
	}
	if tc.before != "" {
		extra["STUB_SIGNAL_BEFORE"] = tc.before
		extra["BASH_ENV"] = signalBeforeScriptCommand(t, ws, tc.before, tc.signal)
	} else {
		installSignalingCommand(t, ws, tc.command, tc.nth, tc.signal)
	}
	return ws.runUntilSignaled(t, script, args, extra, tc.signal)
}

func curlEnds(exit string) map[string]string {
	return map[string]string{"STUB_SUBMIT_CURL_EXIT": exit}
}

func curlAnswers(status string, body string) map[string]string {
	return map[string]string{"STUB_SUBMIT_STATUS": status, "STUB_SUBMIT_BODY": body}
}

const (
	unconfirmedSubmitBody = `{"code":"submission_failed","message":"not confirmed"}`
	refusedSubmitBody     = `{"code":"artifact_revoked","message":"revoked"}`
)

func unconfirmedSubmitReport() submitReport {
	return submitReport{category: substrateCategory, status: "503", code: "submission_failed", message: "not confirmed", next: submitMayHaveStartedAdvice + clientFailureAdviceEnd("substrate")}
}

func refusedSubmitReport() submitReport {
	return submitReport{category: trustCategory, status: "403", code: "artifact_revoked", message: "revoked", next: "Check the published artifact, aggregate evidence, and EGS trust inputs before retrying submit." + clientFailureAdviceEnd("trust")}
}

func missingRunIDReport() submitReport {
	return submitReport{category: readinessCategory, status: "202", code: "invalid_submit_response", message: "submit response omitted run_id", next: submitAnswerMissingRunID + clientFailureAdviceEnd("readiness")}
}

// Until the loop has recorded what became of submit, a signal must leave the
// advice that ES may have started the run. From then on it must leave exactly
// the recorded reason, once, in the summary and in the output.
func TestExecuteLoopSignaledWhileItHandlesTheEndOfSubmit(t *testing.T) {
	for _, tc := range []submitSignalCase{
		{name: "curl_ended_by_SIGTERM_first", curl: curlEnds("143"), command: "python3", nth: 1, signal: syscall.SIGTERM, want: noAnswerReport()},
		{name: "curl_ended_by_SIGTERM_first_later", curl: curlEnds("143"), command: "python3", nth: 2, signal: syscall.SIGTERM, want: noAnswerReport()},
		{name: "curl_ended_by_SIGINT_first", curl: curlEnds("130"), command: "python3", nth: 1, signal: syscall.SIGINT, want: noAnswerReport()},
		{name: "unconfirmed_answer_code", curl: curlAnswers("503", unconfirmedSubmitBody), command: "python3", nth: 1, signal: syscall.SIGTERM, want: unhandledAnswerReport("503")},
		{name: "unconfirmed_answer_body", curl: curlAnswers("503", unconfirmedSubmitBody), command: "python3", nth: 3, signal: syscall.SIGTERM, want: unhandledAnswerReport("503")},
		{name: "unconfirmed_answer_half_recorded", curl: curlAnswers("503", unconfirmedSubmitBody), before: `NEXT_STEP="${next_step}"`, signal: syscall.SIGTERM, want: unhandledAnswerReport("503")},
		{name: "unconfirmed_answer_recorded", curl: curlAnswers("503", unconfirmedSubmitBody), before: "client_print_failure_report ", signal: syscall.SIGTERM, want: unconfirmedSubmitReport()},
		{name: "unconfirmed_answer_half_printed", curl: curlAnswers("503", unconfirmedSubmitBody), before: "printf 'next: ", signal: syscall.SIGTERM, want: unconfirmedSubmitReport(), cutShort: true},
		{name: "unconfirmed_answer_reported", curl: curlAnswers("503", unconfirmedSubmitBody), command: "python3", nth: 4, signal: syscall.SIGTERM, want: unconfirmedSubmitReport()},
		{name: "refusal", curl: curlAnswers("403", refusedSubmitBody), command: "python3", nth: 1, signal: syscall.SIGTERM, want: unhandledAnswerReport("403")},
		{name: "refusal_recorded", curl: curlAnswers("403", refusedSubmitBody), before: "client_print_failure_report ", signal: syscall.SIGTERM, want: refusedSubmitReport()},
		{name: "refusal_reported", curl: curlAnswers("403", refusedSubmitBody), command: "python3", nth: 4, signal: syscall.SIGTERM, want: refusedSubmitReport()},
		{name: "accepted_run_id_not_read", curl: curlAnswers("202", `{"run_id":"run-0123456789abcdef"}`), command: "python3", nth: 1, signal: syscall.SIGTERM, want: unhandledAnswerReport("202")},
		{name: "accepted_without_run_id", curl: curlAnswers("202", `{}`), command: "tr", nth: 1, signal: syscall.SIGTERM, want: unhandledAnswerReport("202")},
		{name: "accepted_without_run_id_recorded", curl: curlAnswers("202", `{}`), before: "client_print_failure_report ", signal: syscall.SIGTERM, want: missingRunIDReport()},
		{
			name:   "curl_failure_recorded",
			curl:   curlEnds("52"),
			before: "client_print_failure_report ",
			signal: syscall.SIGTERM,
			want: submitReport{
				category: readinessCategory,
				message:  "curl failed for https://es.stub.test:8445/v1/executions:submit",
				next: interruptedSubmitNextStep() +
					" If this keeps happening, check that CALLER_CERT is valid and signed by the CA that the service trusts.",
			},
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ws := newClientStubWorkspace(t)
			run := tc.run(t, ws, "scripts/60_execute_loop.sh",
				[]string{"--artifact-digest", stubRunDigest, executeLoopSpec(t, t.TempDir(), false)},
				map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": ""})
			if got, want := strings.Join(stubCallPaths(run.calls), "\n"), "POST /v1/executions:prepare\nPOST /v1/executions:submit"; got != want {
				t.Fatalf("requests\n  %s\nwant\n  %s\n%s", got, want, run.output)
			}
			wantSubmitReport(t, run, tc.want, tc.cutShort)
			summary := readExecuteLoopSummary(t, run)
			wantCode := tc.want.code
			if tc.want.status == "" {
				wantCode = "curl_error"
			}
			gotStatus := ""
			if summary.HTTPStatus != nil {
				gotStatus = fmt.Sprint(*summary.HTTPStatus)
			}
			if summary.OK || summary.FailedPhase != "submit" || summary.FailureCategory != tc.want.category || summary.Message != tc.want.message || summary.NextStep != tc.want.next || summary.ErrorCode != wantCode || gotStatus != tc.want.status {
				t.Errorf("summary %+v with HTTP status %q, want failed submit, code %q and the reason of the report\n%s", summary, gotStatus, wantCode, tc.want.lines())
			}
		})
	}

	// Once the loop knows the run ID, a signal is no failure of submit.
	t.Run("run_id_known", func(t *testing.T) {
		t.Parallel()
		ws := newClientStubWorkspace(t)
		tc := submitSignalCase{curl: curlAnswers("202", `{"run_id":"run-0123456789abcdef"}`), command: "python3", nth: 2, signal: syscall.SIGTERM}
		run := tc.run(t, ws, "scripts/60_execute_loop.sh",
			[]string{"--artifact-digest", stubRunDigest, executeLoopSpec(t, t.TempDir(), false)},
			map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": ""})
		if !strings.Contains(run.output, "submit: accepted run_id=run-0123456789abcdef\n") || submitReportStart.MatchString(run.output) {
			t.Errorf("want an accepted submit without a failure report:\n%s", run.output)
		}
		if summary := readExecuteLoopSummary(t, run); summary.RunID != "run-0123456789abcdef" || summary.FailedPhase == "submit" {
			t.Errorf("summary %+v, want the run ID and no failed submit", summary)
		}
	})
}

func TestSubmitSignaledWhileItHandlesTheEndOfSubmit(t *testing.T) {
	for _, tc := range []submitSignalCase{
		{name: "curl_ended_by_SIGTERM_first", curl: curlEnds("143"), command: "python3", nth: 1, signal: syscall.SIGTERM, want: noAnswerReport()},
		{name: "curl_ended_by_SIGINT_first", curl: curlEnds("130"), command: "python3", nth: 2, signal: syscall.SIGINT, want: noAnswerReport()},
		{name: "unconfirmed_answer", curl: curlAnswers("503", unconfirmedSubmitBody), command: "python3", nth: 3, signal: syscall.SIGTERM, want: unhandledAnswerReport("503")},
		{name: "unconfirmed_answer_reported", curl: curlAnswers("503", unconfirmedSubmitBody), command: "python3", nth: 4, signal: syscall.SIGTERM, want: unconfirmedSubmitReport()},
		{name: "refusal_reported", curl: curlAnswers("403", refusedSubmitBody), command: "python3", nth: 4, signal: syscall.SIGTERM, want: refusedSubmitReport()},
		{name: "unconfirmed_answer_half_printed", curl: curlAnswers("503", unconfirmedSubmitBody), before: "printf 'next: ", signal: syscall.SIGTERM, want: unhandledAnswerReport("503"), cutShort: true},
		{
			name:   "accepted_not_saved_yet",
			curl:   curlAnswers("202", `{"run_id":"run-0123456789abcdef"}`),
			before: `[[ -d "${SUBMIT_RESPONSE}" ]]`,
			signal: syscall.SIGTERM,
			want:   unhandledAnswerReport("202"),
			saved:  `{"run_id":"run-0123456789abcdef"}`,
		},
		{name: "accepted_run_id_not_read", curl: curlAnswers("202", `{"run_id":"run-0123456789abcdef"}`), command: "python3", nth: 1, signal: syscall.SIGTERM, want: unhandledAnswerReport("202")},
		{name: "accepted_without_run_id", curl: curlAnswers("202", `{}`), before: "client_print_failure_report ", signal: syscall.SIGTERM, want: unhandledAnswerReport("202")},
		{name: "accepted_without_run_id_reported", curl: curlAnswers("202", `{}`), command: "python3", nth: 2, signal: syscall.SIGTERM, want: missingRunIDReport()},
		{
			name:   "accepted_not_said_yet",
			curl:   curlAnswers("202", `{"run_id":"run-0123456789abcdef"}`),
			before: `write_stdout_line "submit: accepted"`,
			signal: syscall.SIGTERM,
			want:   unhandledAnswerReport("202"),
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ws := newClientStubWorkspace(t)
			isolateMktemp(t, ws)
			responsePath := filepath.Join(ws.dir, "submit-response.json")
			run := tc.run(t, ws, "scripts/40_submit.sh", nil, map[string]string{
				"SUBMIT_JSON":     writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`),
				"SUBMIT_RESPONSE": responsePath,
			})
			wantSubmitReport(t, run, tc.want, tc.cutShort)
			if tc.saved != "" {
				saved, err := os.ReadFile(responsePath)
				if err != nil || strings.TrimSpace(string(saved)) != tc.saved {
					t.Errorf("SUBMIT_RESPONSE holds %q (%v), want the answer %s", saved, err, tc.saved)
				}
			}
			wantNoLeftoverTempFiles(t, ws.dir)
		})
	}

	// Once the script has said that ES accepted submit, a signal is no
	// failure of it.
	t.Run("accepted_said", func(t *testing.T) {
		t.Parallel()
		ws := newClientStubWorkspace(t)
		isolateMktemp(t, ws)
		tc := submitSignalCase{curl: curlAnswers("202", `{"run_id":"run-0123456789abcdef"}`), command: "python3", nth: 2, signal: syscall.SIGTERM}
		run := tc.run(t, ws, "scripts/40_submit.sh", nil,
			map[string]string{"SUBMIT_JSON": writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`)})
		if !strings.Contains(run.output, "submit: accepted\n") || submitReportStart.MatchString(run.output) {
			t.Errorf("want an accepted submit without a failure report:\n%s", run.output)
		}
		wantNoLeftoverTempFiles(t, ws.dir)
	})
}
