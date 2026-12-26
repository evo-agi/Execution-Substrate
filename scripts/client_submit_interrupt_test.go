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

// signalBeforeExitHandler returns a BASH_ENV file that wraps the script's
// EXIT trap so a signal goes to the script just before finalize runs. Bash 5
// does not run a DEBUG trap inside an EXIT trap, so the command-prefix
// stand-in cannot reach that moment there.
func signalBeforeExitHandler(t *testing.T, ws clientStubWorkspace, sig syscall.Signal) string {
	t.Helper()
	path := filepath.Join(ws.dir, "signal-before-exit-handler.sh")
	script := fmt.Sprintf(`signal_before_exit_handler() {
  : > %[1]q
  kill -%[2]d "$$"
  return "$1"
}
trap() {
  if [[ "$*" == "finalize EXIT" ]]; then
    builtin trap 'signal_before_exit_handler "$?"; finalize' EXIT
    return
  fi
  builtin trap "$@"
}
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
	// When it is not empty, the signal came after ES accepted the submit:
	// scripts/40_submit.sh prints this accepted-run follow-up, and
	// scripts/60_execute_loop.sh records a loop stopped after acceptance.
	acceptedRunID string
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
	unconfirmedSubmitBody         = `{"code":"submission_failed","message":"not confirmed"}`
	refusedSubmitBody             = `{"code":"artifact_revoked","message":"revoked"}`
	acceptedStatusErrorFieldsBody = `{"success":false,"error":"refused","code":"submission_failed",` +
		`"message":"not confirmed","run_id":"run-0123456789abcdef"}`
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
		{
			name:          "accepted_run_id_not_read",
			curl:          curlAnswers("202", `{"run_id":"run-0123456789abcdef"}`),
			command:       "python3",
			nth:           1,
			signal:        syscall.SIGTERM,
			acceptedRunID: "run-0123456789abcdef",
		},
		{
			name:          "accepted_status_202_with_error_fields",
			curl:          curlAnswers("202", acceptedStatusErrorFieldsBody),
			before:        "RUN_ID=",
			signal:        syscall.SIGTERM,
			acceptedRunID: "run-0123456789abcdef",
		},
		{
			name:          "run_id_recorded_before_submit_in_flight_false",
			curl:          curlAnswers("202", `{"run_id":"run-0123456789abcdef"}`),
			before:        `SUBMIT_IN_FLIGHT="false"`,
			signal:        syscall.SIGTERM,
			acceptedRunID: "run-0123456789abcdef",
		},
		{
			name:    "accepted_half_answer",
			curl:    curlAnswers("202", `{"run_id":"run-0123456789`),
			command: "python3",
			nth:     1,
			signal:  syscall.SIGTERM,
			want:    unhandledAnswerReport("202"),
		},
		{
			name:    "refusal_with_run_id_in_body",
			curl:    curlAnswers("503", `{"run_id":"run-0123456789abcdef","code":"submission_failed","message":"not confirmed"}`),
			command: "python3",
			nth:     1,
			signal:  syscall.SIGTERM,
			want:    unhandledAnswerReport("503"),
		},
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
			if tc.acceptedRunID != "" {
				if submitReportStart.MatchString(run.output) || strings.Contains(run.output, "may have started this run") {
					t.Errorf("accepted signal printed a failure report:\n%s", run.output)
				}
				wantReport := "execution loop: stopped\nfailure category: " + endedRunExecutionFailureCategory + "\nhttp status: 202\n" +
					"message: " + stoppedAfterAcceptedMessage + "\nnext: " + stoppedAfterAcceptedNextStep(tc.acceptedRunID) + "\n"
				if got := strings.Count(run.output, "execution loop: stopped\n"); got != 1 {
					t.Errorf("%d execution failure reports, want 1:\n%s", got, run.output)
				}
				if !strings.Contains(run.output, wantReport) {
					t.Errorf("output lacks the stopped-after-acceptance report\n%s\ngot:\n%s", wantReport, run.output)
				}
				summary := readExecuteLoopSummary(t, run)
				wantNext := stoppedAfterAcceptedNextStep(tc.acceptedRunID)
				if summary.OK ||
					summary.FailedPhase != "execution" ||
					summary.FailureCategory != endedRunExecutionFailureCategory ||
					summary.Message != stoppedAfterAcceptedMessage ||
					summary.NextStep != wantNext ||
					summary.RunID != tc.acceptedRunID ||
					summary.ErrorCode != "" ||
					summary.HTTPStatus == nil ||
					*summary.HTTPStatus != 202 {
					t.Errorf("summary %+v, want a loop stopped after acceptance with next %q", summary, wantNext)
				}
				return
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
			name:          "accepted_not_saved_yet",
			curl:          curlAnswers("202", `{"run_id":"run-0123456789abcdef"}`),
			before:        `[[ -d "${SUBMIT_RESPONSE}" ]]`,
			signal:        syscall.SIGTERM,
			acceptedRunID: "run-0123456789abcdef",
			saved:         `{"run_id":"run-0123456789abcdef"}`,
		},
		{
			name:          "accepted_run_id_not_read",
			curl:          curlAnswers("202", `{"run_id":"run-0123456789abcdef"}`),
			command:       "python3",
			nth:           1,
			signal:        syscall.SIGTERM,
			acceptedRunID: "run-0123456789abcdef",
			saved:         `{"run_id":"run-0123456789abcdef"}`,
		},
		{
			name:          "accepted_status_202_with_error_fields",
			curl:          curlAnswers("202", acceptedStatusErrorFieldsBody),
			before:        "run_id=",
			signal:        syscall.SIGTERM,
			acceptedRunID: "run-0123456789abcdef",
		},
		{
			name:    "accepted_half_answer",
			curl:    curlAnswers("202", `{"run_id":"run-0123456789`),
			command: "python3",
			nth:     1,
			signal:  syscall.SIGTERM,
			want:    unhandledAnswerReport("202"),
		},
		{
			name:    "refusal_with_run_id_in_body",
			curl:    curlAnswers("503", `{"run_id":"run-0123456789abcdef","code":"submission_failed","message":"not confirmed"}`),
			command: "python3",
			nth:     1,
			signal:  syscall.SIGTERM,
			want:    unhandledAnswerReport("503"),
		},
		{name: "accepted_without_run_id", curl: curlAnswers("202", `{}`), before: "client_print_failure_report ", signal: syscall.SIGTERM, want: unhandledAnswerReport("202")},
		{name: "accepted_without_run_id_reported", curl: curlAnswers("202", `{}`), command: "python3", nth: 2, signal: syscall.SIGTERM, want: missingRunIDReport()},
		{
			name:          "accepted_not_said_yet",
			curl:          curlAnswers("202", `{"run_id":"run-0123456789abcdef"}`),
			before:        `write_stdout_line "submit: accepted"`,
			signal:        syscall.SIGTERM,
			acceptedRunID: "run-0123456789abcdef",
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
			acceptedRunID := tc.acceptedRunID
			if acceptedRunID != "" {
				if submitReportStart.MatchString(run.output) {
					t.Errorf("accepted signal printed a failure report:\n%s", run.output)
				}
				wantLine := "submit: " + acceptedRunOutcomeNextStep(acceptedRunID)
				if got := strings.Count(run.output, wantLine+"\n"); got != 1 {
					t.Errorf("output holds the accepted follow-up %d times, want 1:\n%s", got, run.output)
				}
				for _, wrong := range []string{"may have started this run", "Do not submit again yet", interruptedSubmitMessage, unhandledSubmitAnswerMessage} {
					if strings.Contains(run.output, wrong) {
						t.Errorf("accepted signal output contains %q:\n%s", wrong, run.output)
					}
				}
			} else {
				wantSubmitReport(t, run, tc.want, tc.cutShort)
			}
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

func TestSubmitScriptsSendNoStatusRejectRunIDInESErrorAnswer(t *testing.T) {
	const runID = "run-0123456789abcdef"
	shortAcceptedBody := `{"run_id":"` + runID + `"}`
	acceptedBody := `{"success":true,"submitted":true,"run_id":"` + runID + `","status":"submitted"}`
	refusalBody := `{"success":false,"error":"execution submission failed","code":"submission_failed","message":"not confirmed","run_id":"` + runID + `"}`
	for _, tc := range []struct {
		name     string
		script   string
		status   string
		body     string
		accepted bool
	}{
		{"40_submit accepted short body", "scripts/40_submit.sh", "202", shortAcceptedBody, true},
		{"40_submit accepted ES answer", "scripts/40_submit.sh", "202", acceptedBody, true},
		{"40_submit refusal body with run_id", "scripts/40_submit.sh", "503", refusalBody, false},
		{"60_execute_loop accepted ES answer", "scripts/60_execute_loop.sh", "202", acceptedBody, true},
		{"60_execute_loop refusal body with run_id", "scripts/60_execute_loop.sh", "503", refusalBody, false},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ws := newClientStubWorkspace(t)
			isolateMktemp(t, ws)
			var args []string
			extra := map[string]string{
				"STUB_SUBMIT_STATUS": tc.status,
				"STUB_SUBMIT_BODY":   tc.body,
			}
			if tc.script == "scripts/40_submit.sh" {
				extra["SUBMIT_JSON"] = writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`)
			} else {
				args = []string{"--artifact-digest", stubRunDigest, executeLoopSpec(t, t.TempDir(), false)}
				extra["WORKDIR_BASE"] = filepath.Join(ws.dir, "workdirs")
				extra["AGS_URL"] = ""
			}
			run := ws.runUntilRequestAndInterrupt(t, "bash", tc.script, args, extra,
				"STUB_SUBMIT_BODY_WAIT_MARKER", syscall.SIGTERM, false, false)
			if tc.script == "scripts/40_submit.sh" {
				if got := strings.Join(stubCallPaths(run.calls), "\n"); got != "POST /v1/executions:submit" {
					t.Fatalf("requests\n  %s\nwant POST /v1/executions:submit\n%s", got, run.output)
				}
			} else {
				want := "POST /v1/executions:prepare\nPOST /v1/executions:submit"
				if got := strings.Join(stubCallPaths(run.calls), "\n"); got != want {
					t.Fatalf("requests\n  %s\nwant\n  %s\n%s", got, want, run.output)
				}
			}
			if tc.accepted {
				if tc.script == "scripts/40_submit.sh" {
					wantAcceptedRunFollowUp(t, run.output, runID)
				} else {
					summary := readExecuteLoopSummary(t, run)
					wantNext := stoppedAfterAcceptedNextStep(runID)
					if summary.OK ||
						summary.FailedPhase != "execution" ||
						summary.FailureCategory != endedRunExecutionFailureCategory ||
						summary.Message != stoppedAfterAcceptedMessage ||
						summary.NextStep != wantNext ||
						summary.RunID != runID ||
						summary.ErrorCode != "" ||
						summary.HTTPStatus != nil {
						t.Fatalf("summary %+v, want a loop stopped after acceptance with next %q:\n%s", summary, wantNext, run.output)
					}
					if got := strings.Count(run.output, "execution loop: stopped\n"); got != 1 {
						t.Errorf("%d stopped reports, want 1:\n%s", got, run.output)
					}
					for _, wrong := range []string{"submit: failed", interruptedSubmitMessage, "may have started this run"} {
						if strings.Contains(run.output, wrong) {
							t.Errorf("accepted output contains %q:\n%s", wrong, run.output)
						}
					}
				}
			} else {
				wantInterruptedSubmitOutput(t, run)
				if tc.script == "scripts/40_submit.sh" {
					if strings.Contains(run.output, "ES accepted the submit, so the run goes on") {
						t.Errorf("refusal body was called accepted:\n%s", run.output)
					}
				} else {
					summary := readExecuteLoopSummary(t, run)
					wantNext := interruptedSubmitNextStep()
					if summary.OK ||
						summary.FailedPhase != "submit" ||
						summary.FailureCategory != readinessCategory ||
						summary.Message != interruptedSubmitMessage ||
						summary.NextStep != wantNext ||
						summary.RunID != "" ||
						summary.ErrorCode != "curl_error" ||
						summary.HTTPStatus != nil {
						t.Fatalf("summary %+v, want an interrupted submit with next %q:\n%s", summary, wantNext, run.output)
					}
				}
				if got := strings.Count(run.output, "submit: failed\n"); got != 1 {
					t.Errorf("%d interrupted submit reports, want 1:\n%s", got, run.output)
				}
				if strings.Contains(run.output, "ES accepted the submit, so the run goes on") {
					t.Errorf("refusal body was called accepted:\n%s", run.output)
				}
			}
			wantNoLeftoverTempFiles(t, ws.dir)
		})
	}
}

type signaledScriptRun struct {
	output   string
	exitCode int
	signaled bool
	signal   syscall.Signal
	calls    []stubCurlCall
	workdirs []string
}

// waitPausedSignalProcess waits until path holds the paused stand-in's
// marker, sends sig to the script alone or to its whole process group,
// releases the stand-in, and returns what the script ended with.
func waitPausedSignalProcess(
	t *testing.T,
	ws clientStubWorkspace,
	cmd *exec.Cmd,
	pgid int,
	outputPath string,
	done <-chan error,
	marker string,
	what string,
	sig syscall.Signal,
	group bool,
	release func() error,
	extra map[string]string,
) signaledScriptRun {
	t.Helper()
	const limit = 60 * time.Second
	deadline := time.Now().Add(limit)
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			t.Fatalf("script ended before %s: %v", what, err)
		default:
		}
		if time.Now().After(deadline) {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			<-done
			t.Fatalf("script did not reach %s within %s", what, limit)
		}
		time.Sleep(10 * time.Millisecond)
	}
	var signalErr error
	if group {
		signalErr = syscall.Kill(-pgid, sig)
	} else {
		signalErr = syscall.Kill(cmd.Process.Pid, sig)
	}
	if signalErr != nil {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		<-done
		t.Fatalf("send %s to the script: %v", sig, signalErr)
	}
	if err := release(); err != nil {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		<-done
		t.Fatal(err)
	}
	var waitErr error
	timer := time.NewTimer(limit)
	select {
	case waitErr = <-done:
		timer.Stop()
	case <-timer.C:
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		<-done
		t.Fatalf("script did not end within %s after %s", limit, sig)
	}
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
	output, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	run := signaledScriptRun{output: string(output), calls: readStubCurlCalls(t, ws.log)}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(waitErr, &exitErr) {
			t.Fatalf("script after %s: %v", sig, waitErr)
		}
		status, ok := exitErr.Sys().(syscall.WaitStatus)
		if !ok {
			t.Fatalf("script after %s: wait status %T", sig, exitErr.Sys())
		}
		run.exitCode = exitErr.ExitCode()
		run.signaled = status.Signaled()
		run.signal = status.Signal()
	}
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

const pauseBeforeCommandHook = `set -T
exec 9<&3
exec 3<&-
pause_before_command() {
  if [[ "$1" == "${STUB_PAUSE_BEFORE}"* && ! -e "${STUB_PAUSE_MARKER}" ]]; then
    local seen=0
    if [[ -f "${STUB_PAUSE_COUNT}" ]]; then
      IFS= read -r seen < "${STUB_PAUSE_COUNT}"
    fi
    seen=$(( seen + 1 ))
    printf '%s\n' "${seen}" > "${STUB_PAUSE_COUNT}"
    local skip=${STUB_PAUSE_SKIP:-0}
    if (( seen <= skip )); then
      return 0
    fi
    : > "${STUB_PAUSE_MARKER}"
    local deadline=$(( SECONDS + 50 ))
    while [[ ! -e "${STUB_PAUSE_RELEASE}" ]] && (( SECONDS < deadline )); do
      read -t 1 -u 9 || true
    done
  fi
  return 0
}
trap 'pause_before_command "${BASH_COMMAND}"' DEBUG
`

func (ws clientStubWorkspace) runSignalAtScriptCommand(
	t *testing.T,
	script string,
	args []string,
	extra map[string]string,
	prefix string,
	skip int,
	sig syscall.Signal,
	group bool,
) signaledScriptRun {
	t.Helper()
	if err := os.WriteFile(ws.log, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	hook := filepath.Join(ws.dir, "pause-before-command.sh")
	if err := os.WriteFile(hook, []byte(pauseBeforeCommandHook), 0o600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(ws.dir, "pause-marker")
	releasePath := filepath.Join(ws.dir, "pause-release")
	countPath := filepath.Join(ws.dir, "pause-count")
	outputPath := filepath.Join(ws.dir, "helper-output.txt")
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	envExtra := map[string]string{}
	for name, value := range extra {
		envExtra[name] = value
	}
	envExtra["BASH_ENV"] = hook
	envExtra["STUB_PAUSE_BEFORE"] = prefix
	envExtra["STUB_PAUSE_SKIP"] = fmt.Sprintf("%d", skip)
	envExtra["STUB_PAUSE_MARKER"] = marker
	envExtra["STUB_PAUSE_RELEASE"] = releasePath
	envExtra["STUB_PAUSE_COUNT"] = countPath
	outputFile, err := os.Create(outputPath)
	if err != nil {
		readEnd.Close()
		writeEnd.Close()
		t.Fatal(err)
	}
	defer outputFile.Close()
	cmd := exec.Command("bash", append([]string{repoPath(script)}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = ws.env(envExtra)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout = outputFile
	cmd.Stderr = outputFile
	cmd.ExtraFiles = []*os.File{readEnd}
	if err := cmd.Start(); err != nil {
		readEnd.Close()
		writeEnd.Close()
		t.Fatal(err)
	}
	readEnd.Close()
	defer func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = writeEnd.Close()
	}()
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()
	release := func() error {
		if err := os.WriteFile(releasePath, []byte("release\n"), 0o600); err != nil {
			return err
		}
		return writeEnd.Close()
	}
	return waitPausedSignalProcess(
		t,
		ws,
		cmd,
		cmd.Process.Pid,
		outputPath,
		done,
		marker,
		"the paused command "+prefix,
		sig,
		group,
		release,
		extra,
	)
}

const waitingPythonProgram = `#!%s
import os
import signal
import sys
import time

signal.signal(signal.SIGINT, signal.SIG_DFL)
signal.signal(signal.SIGTERM, signal.SIG_DFL)
signal.signal(signal.SIGHUP, signal.SIG_DFL)
match = os.environ.get("STUB_PYTHON_WAIT_MATCH", "")
if match and any(match in arg for arg in sys.argv[1:]):
    with open(os.environ["STUB_PYTHON_WAIT_MARKER"], "w", encoding="utf-8") as handle:
        handle.write("waiting\n")
    release = os.environ["STUB_PYTHON_WAIT_RELEASE"]
    start = time.monotonic()
    while not os.path.exists(release) and time.monotonic() - start < 50:
        time.sleep(0.02)
os.execv(sys.executable, [sys.executable] + sys.argv[1:])
`

func installWaitingPython(t *testing.T, ws clientStubWorkspace, match string) (string, string) {
	t.Helper()
	realPython, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	program := fmt.Sprintf(waitingPythonProgram, realPython)
	if err := os.WriteFile(filepath.Join(ws.bin, "python3"), []byte(program), 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(ws.dir, "python-helper-marker")
	release := filepath.Join(ws.dir, "python-helper-release")
	return marker, release
}

func (ws clientStubWorkspace) runSignalAtPythonHelper(
	t *testing.T,
	script string,
	args []string,
	extra map[string]string,
	match string,
	sig syscall.Signal,
	group bool,
) signaledScriptRun {
	t.Helper()
	if err := os.WriteFile(ws.log, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	marker, releasePath := installWaitingPython(t, ws, match)
	outputPath := filepath.Join(ws.dir, "helper-output.txt")
	envExtra := map[string]string{}
	for name, value := range extra {
		envExtra[name] = value
	}
	envExtra["STUB_PYTHON_WAIT_MATCH"] = match
	envExtra["STUB_PYTHON_WAIT_MARKER"] = marker
	envExtra["STUB_PYTHON_WAIT_RELEASE"] = releasePath
	outputFile, err := os.Create(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	defer outputFile.Close()
	cmd := exec.Command("bash", append([]string{repoPath(script)}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = ws.env(envExtra)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout = outputFile
	cmd.Stderr = outputFile
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}()
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()
	release := func() error {
		return os.WriteFile(releasePath, []byte("release\n"), 0o600)
	}
	return waitPausedSignalProcess(
		t,
		ws,
		cmd,
		cmd.Process.Pid,
		outputPath,
		done,
		marker,
		"the waiting python helper for "+match,
		sig,
		group,
		release,
		extra,
	)
}

func TestSubmitSignalAfterAcceptedAlwaysEndsWithRunIDAndFollowUp(t *testing.T) {
	const runID = "run-0123456789abcdef"
	prefixes := []struct {
		name   string
		prefix string
		skip   int
	}{
		{"signal_trap", "trap 'trap - INT", 2},
		{"accepted_run_id", `ACCEPTED_RUN_ID="${run_id}"`, 0},
		{"submit_in_flight_false", `SUBMIT_IN_FLIGHT="false"`, 1},
		{"accepted_line", `write_stdout_line "submit: accepted"`, 0},
		{"payload", `write_stdout_payload "${tmp_response}"`, 0},
		{"blank_line", `write_stdout_line ""`, 0},
		{"run_id_line", `write_stdout_line "RUN_ID=${run_id}"`, 0},
		{"status_read", `submit_response_status=`, 0},
		{"status_line", `write_stdout_line "STATUS=${submit_response_status}"`, 0},
		{"note_line", `write_stdout_line "note: submit acceptance`, 0},
		{"save_check", `[[ "${submit_response_save_failed}" == "true" ]]`, 0},
		{"accepted_complete", `ACCEPTED_COMPLETE="true"`, 0},
	}
	for _, prefix := range prefixes {
		prefix := prefix
		for _, signal := range []struct {
			name string
			sig  syscall.Signal
		}{
			{"SIGINT", syscall.SIGINT},
			{"SIGTERM", syscall.SIGTERM},
			{"SIGHUP", syscall.SIGHUP},
		} {
			signal := signal
			for _, mode := range []struct {
				name  string
				group bool
			}{
				{"script_alone", false},
				{"process_group", true},
			} {
				mode := mode
				t.Run(prefix.name+"_"+signal.name+"_"+mode.name, func(t *testing.T) {
					t.Parallel()
					ws := newClientStubWorkspace(t)
					isolateMktemp(t, ws)
					run := ws.runSignalAtScriptCommand(
						t,
						"scripts/40_submit.sh",
						nil,
						map[string]string{
							"SUBMIT_JSON": writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`),
						},
						prefix.prefix,
						prefix.skip,
						signal.sig,
						mode.group,
					)
					if !run.signaled || run.signal != signal.sig {
						t.Fatalf("script did not end by %s: exit code %d signal %v\n%s",
							signal.sig, run.exitCode, run.signal, run.output)
					}
					wantLine := "submit: " + acceptedRunOutcomeNextStep(runID)
					if got := strings.Count(run.output, wantLine+"\n"); got != 1 {
						t.Errorf("output holds the accepted follow-up %d times, want 1:\n%s", got, run.output)
					}
					if !strings.Contains(run.output, "RUN_ID="+runID) {
						t.Errorf("output lacks RUN_ID=%s:\n%s", runID, run.output)
					}
					for _, wrong := range []string{"submit: failed", "may have started this run", "Do not submit again yet"} {
						if strings.Contains(run.output, wrong) {
							t.Errorf("accepted signal output contains %q:\n%s", wrong, run.output)
						}
					}
					wantNoLeftoverTempFiles(t, ws.dir)
				})
			}
		}
	}
}

func TestSubmitSignalWithResponseFolderReportsSaveFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		path func(t *testing.T, ws clientStubWorkspace) string
	}{
		{
			name: "existing directory",
			path: func(t *testing.T, ws clientStubWorkspace) string {
				path := filepath.Join(ws.dir, "response-directory")
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
				return path
			},
		},
		{
			name: "missing parent folder",
			path: func(t *testing.T, ws clientStubWorkspace) string {
				return filepath.Join(ws.dir, "missing-folder", "submit-response.json")
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			isolateMktemp(t, ws)
			responsePath := tc.path(t, ws)
			run := ws.runUntilRequestAndInterrupt(
				t,
				"bash",
				"scripts/40_submit.sh",
				nil,
				map[string]string{
					"SUBMIT_JSON":     writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`),
					"SUBMIT_RESPONSE": responsePath,
				},
				"STUB_SUBMIT_HANG_MARKER",
				syscall.SIGTERM,
				false,
				false,
			)
			complaint := "submit: could not save the response to " + responsePath
			nextIndex := strings.Index(run.output, "next: ")
			complaintIndex := strings.Index(run.output, complaint)
			if nextIndex < 0 || complaintIndex < 0 || complaintIndex < nextIndex {
				t.Fatalf("output lacks the failure report before the save complaint %q:\n%s", complaint, run.output)
			}
			if !strings.Contains(run.output, "submit: failed\n") {
				t.Errorf("output lacks the interrupted submit report:\n%s", run.output)
			}
			wantNoLeftoverTempFiles(t, ws.dir)
		})
	}
}

func TestSubmitSignalWithAcceptedAnswerReportsSaveFailure(t *testing.T) {
	ws := newClientStubWorkspace(t)
	isolateMktemp(t, ws)
	responseDir := filepath.Join(ws.dir, "response-directory")
	if err := os.Mkdir(responseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tc := submitSignalCase{
		curl:   curlAnswers("202", `{"run_id":"run-0123456789abcdef"}`),
		before: `[[ -d "${SUBMIT_RESPONSE}" ]]`,
		signal: syscall.SIGTERM,
	}
	run := tc.run(t, ws, "scripts/40_submit.sh", nil, map[string]string{
		"SUBMIT_JSON":     writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`),
		"SUBMIT_RESPONSE": responseDir,
	})
	wantFollowUp := "submit: " + acceptedRunOutcomeNextStep("run-0123456789abcdef")
	if got := strings.Count(run.output, wantFollowUp+"\n"); got != 1 {
		t.Errorf("output holds the accepted follow-up %d times, want 1:\n%s", got, run.output)
	}
	wantComplaint := "submit: could not save the response to " + responseDir +
		"; the run goes on. Follow it with RUN_ID=run-0123456789abcdef scripts/50_lifecycle.sh."
	if got := strings.Count(run.output, wantComplaint+"\n"); got != 1 {
		t.Errorf("output holds the save complaint %d times, want 1:\n%s", got, run.output)
	}
	if submitReportStart.MatchString(run.output) {
		t.Errorf("accepted signal printed a failure report:\n%s", run.output)
	}
	wantNoLeftoverTempFiles(t, ws.dir)
}

const waitingCatProgram = `#!%s
import os
import signal
import sys
import time

signal.signal(signal.SIGINT, signal.SIG_DFL)
signal.signal(signal.SIGTERM, signal.SIG_DFL)
signal.signal(signal.SIGHUP, signal.SIG_DFL)
if len(sys.argv) == 1 and os.environ.get("STUB_CAT_WAIT_MARKER"):
    with open(os.environ["STUB_CAT_WAIT_MARKER"], "w", encoding="utf-8") as handle:
        handle.write("waiting\n")
    release = os.environ["STUB_CAT_WAIT_RELEASE"]
    start = time.monotonic()
    while not os.path.exists(release) and time.monotonic() - start < 50:
        time.sleep(0.02)
    sys.stdout.buffer.write(sys.stdin.buffer.read())
    raise SystemExit(0)
os.execv(os.environ["STUB_REAL_CAT"], [os.environ["STUB_REAL_CAT"]] + sys.argv[1:])
`

func TestSubmitSignalDuringAcceptedOutputWithWaitingCat(t *testing.T) {
	const runID = "run-0123456789abcdef"
	for _, signal := range []struct {
		name string
		sig  syscall.Signal
	}{
		{"SIGINT", syscall.SIGINT},
		{"SIGTERM", syscall.SIGTERM},
		{"SIGHUP", syscall.SIGHUP},
	} {
		signal := signal
		for _, mode := range []struct {
			name  string
			group bool
		}{
			{"script_alone", false},
			{"process_group", true},
		} {
			mode := mode
			t.Run(signal.name+"_"+mode.name, func(t *testing.T) {
				t.Parallel()
				ws := newClientStubWorkspace(t)
				isolateMktemp(t, ws)
				realPython, err := exec.LookPath("python3")
				if err != nil {
					t.Fatal(err)
				}
				realCat, err := exec.LookPath("cat")
				if err != nil {
					t.Fatal(err)
				}
				program := fmt.Sprintf(waitingCatProgram, realPython)
				if err := os.WriteFile(filepath.Join(ws.bin, "cat"), []byte(program), 0o700); err != nil {
					t.Fatal(err)
				}
				marker := filepath.Join(ws.dir, "cat-marker")
				releasePath := filepath.Join(ws.dir, "cat-release")
				outputPath := filepath.Join(ws.dir, "helper-output.txt")
				outputFile, err := os.Create(outputPath)
				if err != nil {
					t.Fatal(err)
				}
				defer outputFile.Close()
				cmd := exec.Command("bash", repoPath("scripts/40_submit.sh"))
				cmd.Dir = executionSubstrateRepoRoot
				cmd.Env = ws.env(map[string]string{
					"SUBMIT_JSON":           writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`),
					"STUB_CAT_WAIT_MARKER":  marker,
					"STUB_CAT_WAIT_RELEASE": releasePath,
					"STUB_REAL_CAT":         realCat,
				})
				cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
				cmd.Stdout = outputFile
				cmd.Stderr = outputFile
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				defer func() {
					_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				}()
				done := make(chan error, 1)
				go func() {
					done <- cmd.Wait()
				}()
				release := func() error {
					return os.WriteFile(releasePath, []byte("release\n"), 0o600)
				}
				run := waitPausedSignalProcess(
					t,
					ws,
					cmd,
					cmd.Process.Pid,
					outputPath,
					done,
					marker,
					"the waiting cat",
					signal.sig,
					mode.group,
					release,
					nil,
				)
				if !run.signaled || run.signal != signal.sig {
					t.Fatalf("script did not end by %s: exit code %d signal %v\n%s",
						signal.sig, run.exitCode, run.signal, run.output)
				}
				wantLine := "submit: " + acceptedRunOutcomeNextStep(runID)
				if got := strings.Count(run.output, wantLine+"\n"); got != 1 {
					t.Errorf("output holds the accepted follow-up %d times, want 1:\n%s", got, run.output)
				}
				if !strings.Contains(run.output, "RUN_ID="+runID) {
					t.Errorf("output lacks RUN_ID=%s:\n%s", runID, run.output)
				}
				for _, wrong := range []string{"submit: failed", "may have started this run", "Do not submit again yet"} {
					if strings.Contains(run.output, wrong) {
						t.Errorf("accepted signal output contains %q:\n%s", wrong, run.output)
					}
				}
				wantNoLeftoverTempFiles(t, ws.dir)
			})
		}
	}
}

func TestExecuteLoopWritesSummaryWhenSignalHitsCommandSubstitution(t *testing.T) {
	places := []struct {
		name         string
		match        string
		env          map[string]string
		wantRunID    string
		wantPhase    string
		wantCategory string
		wantMessage  string
		wantNext     string
	}{
		{
			name:         "setup derivation digest",
			match:        "derivation-spec.json",
			env:          map[string]string{},
			wantRunID:    "",
			wantPhase:    "setup",
			wantCategory: readinessCategory,
			wantMessage:  stoppedBeforeSubmitMessage("setup"),
			wantNext:     stoppedBeforeSubmitNextStep(),
		},
		{
			name:         "status snapshot",
			match:        "status.json",
			env:          map[string]string{},
			wantRunID:    endedRunID,
			wantPhase:    "execution",
			wantCategory: endedRunExecutionFailureCategory,
			wantMessage:  stoppedAfterAcceptedMessage,
			wantNext:     acceptedRunOutcomeNextStep(endedRunID),
		},
		{
			name:  "logs error code after the run ended",
			match: "logs.response",
			env: map[string]string{
				"STUB_STATUS_MODE": "terminal_zero",
				"STUB_LOGS_STATUS": "409",
				"STUB_LOGS_BODY":   `{"code":"other_log_code","message":"conflict"}`,
			},
			wantRunID:    endedRunID,
			wantPhase:    "execution",
			wantCategory: endedRunExecutionFailureCategory,
			wantMessage:  "the run has ended, but the execution loop stopped before it reported how",
			wantNext:     endedRunOutcomeNextStep(endedRunID),
		},
	}
	for _, place := range places {
		place := place
		for _, signal := range []struct {
			name string
			sig  syscall.Signal
		}{
			{"SIGINT", syscall.SIGINT},
			{"SIGTERM", syscall.SIGTERM},
			{"SIGHUP", syscall.SIGHUP},
		} {
			signal := signal
			for _, mode := range []struct {
				name  string
				group bool
			}{
				{"script_alone", false},
				{"process_group", true},
			} {
				mode := mode
				t.Run(place.name+"_"+signal.name+"_"+mode.name, func(t *testing.T) {
					t.Parallel()
					ws := newClientStubWorkspace(t)
					isolateMktemp(t, ws)
					env := map[string]string{
						"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"),
						"AGS_URL":      "",
					}
					for name, value := range place.env {
						env[name] = value
					}
					spec := executeLoopSpec(t, t.TempDir(), false)
					run := ws.runSignalAtPythonHelper(
						t,
						"scripts/60_execute_loop.sh",
						[]string{"--artifact-digest", stubRunDigest, spec},
						env,
						place.match,
						signal.sig,
						mode.group,
					)
					if !run.signaled || run.signal != signal.sig {
						t.Fatalf("script did not end by %s: exit code %d signal %v\n%s",
							signal.sig, run.exitCode, run.signal, run.output)
					}
					if len(run.workdirs) != 1 {
						t.Fatalf("expected one workdir, found %v:\n%s", run.workdirs, run.output)
					}
					summary := readExecuteLoopSummary(t, clientScriptRun{
						output:   run.output,
						workdirs: run.workdirs,
					})
					if summary.OK ||
						summary.FailedPhase != place.wantPhase ||
						summary.FailureCategory != place.wantCategory ||
						summary.Message != place.wantMessage ||
						summary.RunID != place.wantRunID {
						t.Fatalf("summary %+v, want ok false, phase %q, category %q, message %q, run_id %q:\n%s",
							summary, place.wantPhase, place.wantCategory, place.wantMessage, place.wantRunID, run.output)
					}
					if place.wantNext != "" && summary.NextStep != place.wantNext {
						t.Fatalf("summary next_step %q, want %q:\n%s", summary.NextStep, place.wantNext, run.output)
					}
					wantNoLeftoverTempFiles(t, ws.dir)
				})
			}
		}
	}
}

// A signal just before the script's exit handler runs must not lose the
// summary that the recorded failure path wrote before its exit 1. The signal
// arrives when the wrapped EXIT trap starts, before finalize runs. The
// stand-in wraps `trap finalize EXIT` because bash 5 does not run a DEBUG trap
// inside an EXIT trap, so signalBeforeScriptCommand cannot reach that moment
// there.
func TestExecuteLoopWritesSummaryWhenSignalArrivesBeforeExitHandler(t *testing.T) {
	const statusNotFoundBody = `{"success":false,"error":"execution was not found","code":"execution_not_found"}`
	loop, err := os.ReadFile(repoPath("scripts/60_execute_loop.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(loop), "\ntrap finalize EXIT\n") {
		t.Fatal("the exit-handler stand-in wraps `trap finalize EXIT`, which the loop no longer sets")
	}
	for _, signal := range []struct {
		name string
		sig  syscall.Signal
	}{
		{"SIGINT", syscall.SIGINT},
		{"SIGTERM", syscall.SIGTERM},
		{"SIGHUP", syscall.SIGHUP},
	} {
		signal := signal
		t.Run(signal.name, func(t *testing.T) {
			t.Parallel()
			ws := newClientStubWorkspace(t)
			isolateMktemp(t, ws)
			spec := executeLoopSpec(t, t.TempDir(), false)
			extra := map[string]string{
				"WORKDIR_BASE":       filepath.Join(ws.dir, "workdirs"),
				"AGS_URL":            "",
				"STUB_STATUS_STATUS": "404",
				"STUB_STATUS_BODY":   statusNotFoundBody,
				"BASH_ENV":           signalBeforeExitHandler(t, ws, signal.sig),
			}
			run := ws.runUntilSignaled(
				t,
				"scripts/60_execute_loop.sh",
				[]string{"--artifact-digest", stubRunDigest, spec},
				extra,
				signal.sig,
			)
			if _, err := os.Stat(filepath.Join(ws.dir, "signaled")); err != nil {
				t.Fatalf("the signal was not sent before the exit handler: %v\n%s", err, run.output)
			}
			if run.exitCode == 0 {
				t.Fatalf("script ended with exit code 0 after %s:\n%s", signal.sig, run.output)
			}
			if !strings.Contains(run.output, "execution: failed\n") {
				t.Fatalf("output lacks the status failure report:\n%s", run.output)
			}
			if got := strings.Count(run.output, "failure category: "); got != 1 {
				t.Fatalf("output holds %d failure summaries, want 1:\n%s", got, run.output)
			}
			summary := readExecuteLoopSummary(t, run)
			wantNext := outcomeNextStep(endedRunID, false, acceptedRunAdviceForgotten, "input")
			if summary.OK ||
				summary.FailedPhase != "execution" ||
				summary.FailureCategory != inputCategory ||
				summary.ErrorCode != "execution_not_found" ||
				summary.Message != "execution was not found" ||
				summary.NextStep != wantNext {
				t.Fatalf("summary %+v, want the recorded status failure with next %q:\n%s",
					summary, wantNext, run.output)
			}
		})
	}
}
