package scripts_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"execution-substrate/internal/contracts/evidence"
)

// runClientFailuresFunction sources scripts/internal/client_failures.sh
// in a fresh bash and runs one of its functions with the given arguments.
// The script's own paths resolve from its location, so the command runs at
// the repository root only to match the other tests here.
func runClientFailuresFunction(t *testing.T, function string, args ...string) (string, error) {
	t.Helper()
	script := `source "$1" && shift && "$@"`
	cmd := exec.Command("bash", append([]string{"-c", script, "client-failures-test", repoPath("scripts/internal/client_failures.sh"), function}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	output, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(output)), err
}

const (
	policyRefusalCategory = "admission policy refusal"
	inputCategory         = "invalid input"
	readinessCategory     = "service health / readiness failure"
	trustCategory         = "trust / evidence / admission failure"
	substrateCategory     = "substrate failure (Docker / Nomad / runtime availability)"
	authCategory          = "caller authorization / credential failure"
	temporaryFileCategory = "local temporary file failure"
	temporaryFileExitCode = 125
	temporaryFileError    = "temporary_file_error"
)

const (
	submitMayHaveStartedAdvice = "ES may have started this run, because it could not confirm whether Nomad took the job. Do not submit again yet: that can start a second run. Ask the operator to check Nomad for a new exec-run-... job first."
	submitLostAnswerAdvice     = "No answer to submit arrived, so ES may have started this run. Do not submit again yet: that can start a second run. Ask the operator to check Nomad for a new exec-run-... job first."
)

const executionFailureCategory = "execution failure after successful submit"

const logsIncompleteAdvice = "ES cannot show that the run's log is complete, and asking again gives the same answer. To see what there is of it, request /v1/executions/<run_id>/logs?allow_incomplete=true; to get all of it, run the work again with less output, or write the output to /execution/run/result."

const logsUnavailableAdvice = "The run has not started yet or its logs are gone: check the run's status; if the run has not ended, ask again later, and if it has ended, the lifecycle helpers report that its logs are gone and how the run ended."

// clientFailureAdviceEnd is how every next step ends: with the diagnostics
// command of its category and the runbook that holds the failure matrix.
func clientFailureAdviceEnd(categoryKey string) string {
	return " Run scripts/70_diagnostics.sh --category " + categoryKey + " to collect the bounded diagnostics bundle. See \"" + repoPath(".runbooks/system/Governed Execution ES System Bring-Up.md") + "\" for the troubleshooting matrix."
}

func temporaryFileNextStep(phase string) string {
	return temporaryFileNextStepForAdvice(phase, phase)
}

func temporaryFileNextStepForAdvice(phase string, advicePhase string) string {
	return "No request was sent. Free space in the temporary folder named in the message, " +
		"or set TMPDIR to a writable folder with free space before retrying " + advicePhase + "." + clientFailureAdviceEnd("input")
}

func temporaryFileFailureReport(phase string, folder string) string {
	return temporaryFileFailureReportForAdvice(phase, phase, folder)
}

func temporaryFileFailureReportForAdvice(phase string, advicePhase string, folder string) string {
	return phase + ": failed\nfailure category: " + temporaryFileCategory + "\n" +
		"message: cannot create a temporary file in " + folder + "\n" +
		"next: " + temporaryFileNextStepForAdvice(phase, advicePhase) + "\n"
}

func bashPrintfQAll(t *testing.T, values ...string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	script := `for value in "$@"; do printf '%q\n' "$value"; done`
	command := exec.CommandContext(ctx, "bash", append([]string{"-c", script, "bash"}, values...)...)
	command.Dir = executionSubstrateRepoRoot
	output, err := command.Output()
	if err != nil {
		t.Fatalf("bash printf %%q: %v\n%s", err, output)
	}
	lines := strings.Split(strings.TrimSuffix(string(output), "\n"), "\n")
	if len(lines) != len(values) {
		t.Fatalf("bash printf %%q printed %d lines, want %d:\n%s", len(lines), len(values), output)
	}
	return lines
}

func clientRequestLine(t *testing.T, ws clientStubWorkspace, method string, url string, bodyPath string) string {
	t.Helper()
	cert := filepath.Join(ws.dir, "caller-cert.pem")
	key := filepath.Join(ws.dir, "caller-key.pem")
	values := []string{filepath.Join(ws.dir, "ca.pem"), cert, key, method}
	if bodyPath != "" {
		values = append(values, "Content-Type: application/json", bodyPath, url)
	} else {
		values = append(values, url)
	}
	quoted := bashPrintfQAll(t, values...)
	line := "+ curl --silent --show-error --cacert " + quoted[0] + " --cert " + quoted[1] + " --key " + quoted[2] + " -X " + quoted[3]
	index := 4
	if bodyPath != "" {
		line += " -H " + quoted[index] + " --data @" + quoted[index+1]
		index += 2
	}
	return line + " " + quoted[index] + "\n"
}

func installRefusingMktemp(t *testing.T, ws clientStubWorkspace) {
	t.Helper()
	script := "#!/bin/sh\nprintf 'stand-in mktemp: refused\\n' >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(ws.bin, "mktemp"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}

func temporaryFolderForTest(t *testing.T, ws clientStubWorkspace, unwritable bool) string {
	t.Helper()
	folder := filepath.Join(ws.dir, "missing-tmp")
	if !unwritable {
		return folder
	}
	folder = filepath.Join(ws.dir, "unwritable-tmp")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(folder, 0o700); err != nil {
			t.Errorf("restore mode of %s: %v", folder, err)
		}
	})
	if err := os.Chmod(folder, 0o500); err != nil {
		t.Fatal(err)
	}
	return folder
}

func writeClientFailureTextFile(t *testing.T, name string, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func clientFailureNextStep(t *testing.T, output string) string {
	t.Helper()
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(line, "next: ") {
			return strings.TrimPrefix(line, "next: ")
		}
	}
	t.Fatalf("no next line in output:\n%s", output)
	return ""
}

// Box run 60 (2026-12-06): ES refused a run that asked for the network
// with 403 network_access_not_granted, and the client filed it under the
// input category (then labelled "operator misuse / invalid input"), telling
// the caller to check its JSON and env vars. The refusal is ES admission
// policy: only the operator's workload grant changes it. ES's other admission policy reason codes are
// the same kind of refusal.
func TestAdmissionPolicyRefusalsGetTheirOwnCategory(t *testing.T) {
	for _, tc := range []struct {
		phase  string
		status string
		code   string
		want   string
	}{
		{"prepare", "403", "network_access_not_granted", policyRefusalCategory},
		{"submit", "403", "network_access_not_granted", policyRefusalCategory},
		{"prepare", "403", "destructive_shell_command_denied", policyRefusalCategory},
		{"submit", "403", "configured_static_script_content_denied", policyRefusalCategory},
		// Unchanged neighbours.
		{"prepare", "403", "signer_revoked", trustCategory},
		{"prepare", "403", "artifact_evidence_invalid", trustCategory},
		{"prepare", "400", "invalid_request", inputCategory},
		{"prepare", "403", "admission_policy_input_unavailable", inputCategory},
		// A registry conflict at publish (AGS 409 artifact_fact_conflict) is
		// about the request's artifact; an unavailable registry is readiness.
		{"publish", "409", "artifact_fact_conflict", inputCategory},
		{"publish", "503", "artifact_registry_unavailable", readinessCategory},
		// A request or payload larger than AGS, ARS or ES reads or stores
		// (413 request_too_large) is about the request; the 4xx fallback
		// files it so.
		{"publish", "413", "request_too_large", inputCategory},
		{"prepare", "413", "request_too_large", inputCategory},
		{"submit", "413", "request_too_large", inputCategory},
		// A run on agent/v1 that asks for more than its owner allows: the
		// caller asks for less.
		{"prepare", "403", "resource_limit_exceeded", inputCategory},
		{"submit", "403", "resource_limit_exceeded", inputCategory},
	} {
		got, err := runClientFailuresFunction(t, "client_category_for_http_failure", tc.phase, tc.status, tc.code, `{"code":"`+tc.code+`"}`)
		if err != nil {
			t.Fatalf("%s %s %s: %v %s", tc.phase, tc.status, tc.code, err, got)
		}
		if got != tc.want {
			t.Errorf("%s %s %s: category %q, want %q", tc.phase, tc.status, tc.code, got, tc.want)
		}
	}
}

// ES could not read artifact evidence or a payload from the artifact
// registry, or could not read the trust model: each is a service health /
// readiness failure, not trust or substrate trouble. A logs 409 keeps the
// readiness category, but tells the caller the run has not started yet or
// its logs are gone instead of sending them to restore service health.
func TestServiceReadAndLogsFailuresGetTheirRightAdvice(t *testing.T) {
	const (
		readinessRetry = "Re-run scripts/01_bringup.sh check and restore service health or prepare-ready state before retrying "
		trustRetry     = "Check the published artifact, aggregate evidence, and EGS trust inputs before retrying "
		inputRetry     = "Check request JSON, env vars, readable file paths, and run_id values before retrying "
	)
	logsAdvice := logsUnavailableAdvice + clientFailureAdviceEnd("readiness")
	forgottenAdvice := "Check the run_id, and ask with the caller identity that submitted the run: ES gives every other caller this answer. If both are right, Nomad no longer shows the run, and its workload may still be running: ask the operator to check that before you submit it as a new run." + clientFailureAdviceEnd("input")
	for _, tc := range []struct {
		name         string
		phase        string
		status       string
		code         string
		wantCategory string
		wantAdvice   string
		wantNot      string
	}{
		{"prepare artifact_evidence_unavailable", "prepare", "503", "artifact_evidence_unavailable", readinessCategory, readinessRetry + "prepare.", ""},
		{"submit artifact_evidence_unavailable", "submit", "503", "artifact_evidence_unavailable", readinessCategory, readinessRetry + "submit.", "may have started this run"},
		{"prepare payload_unavailable", "prepare", "503", "payload_unavailable", readinessCategory, readinessRetry + "prepare.", ""},
		{"submit payload_unavailable", "submit", "503", "payload_unavailable", readinessCategory, readinessRetry + "submit.", "may have started this run"},
		{"prepare trust_model_unavailable", "prepare", "503", "trust_model_unavailable", readinessCategory, readinessRetry + "prepare.", ""},
		{"submit trust_model_unavailable", "submit", "503", "trust_model_unavailable", readinessCategory, readinessRetry + "submit.", "may have started this run"},
		{"logs_unavailable", "logs", "409", "logs_unavailable", readinessCategory, logsAdvice, "restore service health"},
		{"status execution_not_found", "lifecycle", "404", "execution_not_found", inputCategory, forgottenAdvice, "request JSON"},
		{"logs execution_not_found", "logs", "404", "execution_not_found", inputCategory, forgottenAdvice, "request JSON"},
		// Unchanged neighbours: what the registry does not hold, or holds in
		// a form ES refuses, is still about the artifact, and a refused
		// request is about the request, not about CA_CERT.
		{"prepare artifact_evidence_not_found", "prepare", "404", "artifact_evidence_not_found", trustCategory, trustRetry + "prepare.", ""},
		{"prepare mount_artifact_invalid", "prepare", "409", "mount_artifact_invalid", trustCategory, trustRetry + "prepare.", ""},
		{"prepare invalid_request", "prepare", "400", "invalid_request", inputCategory, inputRetry + "prepare.", "CA_CERT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			responsePath := writeClientFailureTextFile(t, "response.json", `{"code":"`+tc.code+`","message":"`+tc.code+`"}`)
			output, err := runClientFailuresFunction(t, "client_report_http_failure", tc.phase, tc.status, responsePath)
			if err != nil {
				t.Fatalf("report: %v\n%s", err, output)
			}
			if !strings.Contains(output, "failure category: "+tc.wantCategory) {
				t.Errorf("output does not name category %q:\n%s", tc.wantCategory, output)
			}
			next := clientFailureNextStep(t, output)
			if !strings.Contains(next, tc.wantAdvice) {
				t.Errorf("next step lacks %q: %s", tc.wantAdvice, next)
			}
			if tc.wantNot != "" && strings.Contains(next, tc.wantNot) {
				t.Errorf("next step contains %q: %s", tc.wantNot, next)
			}
		})
	}

	for _, want := range []string{
		"ES could not read the artifact's payload or aggregate evidence from the artifact registry, or what it read does not match its digest (`503 payload_unavailable`, `503 artifact_evidence_unavailable`), got no trust model it accepts from EGS at prepare or submit (`503 trust_model_unavailable`), has no logs because the run has not started yet or its logs are gone (`409 logs_unavailable`), or has no result to hand out for a run right now (`409 result_unavailable`).",
		"; for `409 logs_unavailable`, the run's status from `scripts/50_lifecycle.sh`; for `409 result_unavailable`, the response message and `scripts/50_lifecycle.sh`, plus `es.log` when ES could not store the result.",
		"A `503 trust_model_unavailable` answer at submit has started nothing: ES sends the job to Nomad only after its last trust read succeeds. It can have staged the run's files by then: see the staging guidance below this table.",
		"For `409 logs_unavailable`, the service is fine. " + logsUnavailableAdvice,
	} {
		if row := bringupMatrixRow(t, readinessCategory); !strings.Contains(row, want) {
			t.Errorf("Bring-Up readiness row lacks %q", want)
		}
	}
	for _, want := range []string{
		"curl could not verify the service's certificate (exit `51`, `60` or `77`)",
		"check that `CA_CERT` is the CA that signed the service's certificate and that the URL's host name is one the certificate names; if both are right, the service's certificate is wrong, so tell the operator",
	} {
		if row := bringupMatrixRow(t, inputCategory); !strings.Contains(row, want) {
			t.Errorf("Bring-Up invalid input row lacks %q", want)
		}
	}
	if row := bringupMatrixRow(t, authCategory); !strings.Contains(row, "curl exit `35` or `58`, or exit `55` or `56` with a TLS alert about the certificate") {
		t.Errorf("Bring-Up auth row lacks the curl exits that keep the caller-certificate advice")
	}
}

// Logs or a result over an ES limit stay over it, so neither a retry nor a
// look at the service helps: the caller runs the work again with less output.
// Without the codes in the category list, the 4xx fallback would send the
// caller to check the request.
func TestOutputOverALimitSaysToRunAgainWithLess(t *testing.T) {
	const advice = "The run's output is over a limit of ES, so asking again gives the same answer: run it again with less output, as the message says. The files of a result that is too large are still in the host staging folder execution.staging_root_dir/<run_id>. "
	for _, tc := range []struct{ phase, code string }{{"logs", "logs_too_large"}, {"result", "result_too_large"}} {
		responsePath := writeClientFailureTextFile(t, "response.json", `{"code":"`+tc.code+`","message":"print less"}`)
		output, err := runClientFailuresFunction(t, "client_report_http_failure", tc.phase, "409", responsePath)
		if err != nil {
			t.Fatalf("report: %v\n%s", err, output)
		}
		if !strings.Contains(output, "failure category: execution failure after successful submit\n") || !strings.Contains(output, "message: print less\n") {
			t.Errorf("%s: output lacks the category or the message:\n%s", tc.code, output)
		}
		if next := clientFailureNextStep(t, output); !strings.HasPrefix(next, advice) {
			t.Errorf("%s: next step = %q, want it to start with %q", tc.code, next, advice)
		}
	}
	other, err := runClientFailuresFunction(t, "client_next_step_for_category", executionFailureCategory, "lifecycle")
	if err != nil {
		t.Fatalf("next step: %v %s", err, other)
	}
	if !strings.HasPrefix(other, "Inspect lifecycle status/logs for the run. ") {
		t.Errorf("next step of another execution failure = %q", other)
	}

	// The runbook's matrix names this category by its longer label.
	requireRunbookAdvice(t, "execution outcome after successful submit",
		[]string{
			"or ES refused to return its output because it is over a limit (`409 logs_too_large`, `409 result_too_large`)",
			"For `409 logs_too_large` and `409 result_too_large`, asking again gives the same answer: run it again with less output, as the message says; the files of a result that is too large are still in the retained staging.",
		},
		"operator misuse / invalid input |")
	requireRunbookAdvice(t, inputCategory,
		[]string{
			"or ES refused a run on `agent/v1` that asks for more time, CPU or memory than its owner allows (`403 resource_limit_exceeded`)",
			"For `resource_limit_exceeded`, ask for at most what its message says.",
		},
		"operator misuse / invalid input |")
}

// ES refuses the log of a run that has ended when parts of it are missing.
// Asking again does not bring them back, and the request is fine.
func TestIncompleteLogSaysHowToSeeWhatThereIs(t *testing.T) {
	responsePath := writeClientFailureTextFile(t, "response.json", `{"code":"logs_incomplete","message":"parts of the run's log are missing"}`)
	output, err := runClientFailuresFunction(t, "client_report_http_failure", "logs", "409", responsePath)
	if err != nil {
		t.Fatalf("report: %v\n%s", err, output)
	}
	if !strings.Contains(output, "failure category: "+executionFailureCategory+"\n") || !strings.Contains(output, "message: parts of the run's log are missing\n") {
		t.Errorf("output lacks the category or the message:\n%s", output)
	}
	if next := clientFailureNextStep(t, output); !strings.HasPrefix(next, logsIncompleteAdvice+" ") {
		t.Errorf("next step = %q, want it to start with %q", next, logsIncompleteAdvice)
	}
	requireRunbookAdvice(t, "execution outcome after successful submit",
		[]string{
			"or because it cannot show that the log is complete (`409 logs_incomplete`).",
			"For `409 logs_incomplete`, asking again gives the same answer too: to see what there is of the log, request `/v1/executions/<run_id>/logs?allow_incomplete=true`; to get all of it, run the work again with less output, or write the output to `/execution/run/result`.",
		},
		"operator misuse / invalid input |")
}

func TestAdmissionPolicyRefusalNamesTheOperatorsGrantAndItsDiagnostics(t *testing.T) {
	next, err := runClientFailuresFunction(t, "client_next_step_for_category", policyRefusalCategory, "prepare")
	if err != nil {
		t.Fatalf("next step: %v %s", err, next)
	}
	for _, want := range []string{
		"retrying prepare unchanged is refused again",
		"network_access_not_granted",
		"no workload grant in ES configuration (admission_policy.workload_grants) matches this run, or the one that matches grants no egress lane",
		// ES matches all five facts and needs an egress lane (audit 04 of
		// PR #98, F98-2), es/admission/workload_grants.go.
		"the artifact's publisher, your ES caller, the signer key ID, the artifact type and the runtime profile, and grant an egress lane",
		"Only the operator can add or change one",
		// Red-team of PR #98, RT98-1: a republish without network access
		// under the same intent digest conflicts, and the registered
		// artifact is the refused one, so the advice names the way out.
		"publish the artifact again without network access under a new intent digest and run that one",
		"under the same intent digest that publish is refused with artifact_fact_conflict",
		"the artifact ES just refused",
		"No grant gives a run on agent/v1 the network yet, so for such a run only publishing again helps.",
		"Run scripts/70_diagnostics.sh --category policy to collect the bounded diagnostics bundle.",
		"Governed Execution ES System Bring-Up.md",
	} {
		if !strings.Contains(next, want) {
			t.Errorf("next step lacks %q: %s", want, next)
		}
	}
	// Check 10 of PR #98, O10-1: the replaced sentence must not come back
	// beside the new one.
	for _, wrong := range []string{"Check request JSON", "01_bringup.sh check", "EGS trust inputs", "publish and run the artifact without network access"} {
		if strings.Contains(next, wrong) {
			t.Errorf("next step for a policy refusal must not say %q: %s", wrong, next)
		}
	}
	requireRunbookAdvice(t, policyRefusalCategory,
		[]string{
			"otherwise publish the artifact again without network access under a new intent digest, and run that one: under the same intent digest that publish is refused with `artifact_fact_conflict`",
			"No grant gives a run on `agent/v1` the network yet, so for such a run only publishing again helps.",
			// O09-2 and check 10's O10-3: what es.log shows for a refusal.
			"`es.log` shows only a `client_error` line for the prepare or submit, never the reason code.",
		},
		"publish and run the artifact without network access")
}

// Gap 8 (David, 2026-12-06): the client helpers call AGS and ES as the
// caller identity whose certificate and key CALLER_CERT and CALLER_KEY name,
// which may be a user's own and not the operator identity, so the auth
// advice and its matrix row name those two and the allow list that AGS and
// ES check.
func TestAuthAdviceNamesTheCallerCredentialAndTheAllowList(t *testing.T) {
	category, err := runClientFailuresFunction(t, "client_category_auth")
	if err != nil {
		t.Fatalf("category: %v %s", err, category)
	}
	next, err := runClientFailuresFunction(t, "client_next_step_for_category", category, "submit")
	if err != nil {
		t.Fatalf("next step: %v %s", err, next)
	}
	for _, want := range []string{
		"Verify CALLER_CERT and CALLER_KEY are your caller identity's certificate and key, and that AGS or ES allows that identity (authorization.allowed_spiffe_path_prefixes), then retry submit.",
		"Run scripts/70_diagnostics.sh --category auth to collect the bounded diagnostics bundle.",
		"Governed Execution ES System Bring-Up.md",
	} {
		if !strings.Contains(next, want) {
			t.Errorf("next step lacks %q: %s", want, next)
		}
	}
	if strings.Contains(next, "OPERATOR_") || strings.Contains(next, "operator identity") {
		t.Errorf("next step for an auth failure names the operator's credential: %s", next)
	}
	requireRunbookAdvice(t, category,
		[]string{"Verify that `CALLER_CERT` and `CALLER_KEY` are your caller identity's certificate and key, confirm the caller SPIFFE path is allowed by the current `authorization.allowed_spiffe_path_prefixes` in AGS or ES config"},
		"Verify `OPERATOR_CERT`")
}

// Gap 8: every helper ends its failure advice with this line, which no
// longer calls the matrix the operator's.
func TestTroubleshootingReferenceLineNamesTheBringUpMatrix(t *testing.T) {
	got, err := runClientFailuresFunction(t, "client_troubleshooting_reference")
	if err != nil {
		t.Fatalf("client_troubleshooting_reference: %v\n%s", err, got)
	}
	want := `See "` + repoPath(".runbooks/system/Governed Execution ES System Bring-Up.md") + `" for the troubleshooting matrix.`
	if got != want {
		t.Fatalf("reference line\n  %q\nwant\n  %q", got, want)
	}
}

// bringupMatrixRow returns the Bring-Up runbook's troubleshooting matrix
// row for a category: the one line that starts with "| <category> |".
func bringupMatrixRow(t *testing.T, category string) string {
	t.Helper()
	runbook, err := os.ReadFile(repoPath(".runbooks/system/Governed Execution ES System Bring-Up.md"))
	if err != nil {
		t.Fatalf("read runbook: %v", err)
	}
	var rows []string
	for _, line := range strings.Split(string(runbook), "\n") {
		if strings.HasPrefix(line, "| "+category+" |") {
			rows = append(rows, line)
		}
	}
	if len(rows) != 1 {
		t.Fatalf("expected one Bring-Up matrix row for %q, found %d", category, len(rows))
	}
	return rows[0]
}

// requireRunbookAdvice checks that the category's own row of the Bring-Up
// matrix gives the advice the helper gives, and that no line of the runbook
// still gives the advice it replaced (RT98-1; row scope: check 10, O10-2).
func requireRunbookAdvice(t *testing.T, category string, wants []string, replaced string) {
	t.Helper()
	row := bringupMatrixRow(t, category)
	for _, want := range wants {
		if !strings.Contains(row, want) {
			t.Errorf("Bring-Up matrix row %q lacks %q", category, want)
		}
	}
	runbook, err := os.ReadFile(repoPath(".runbooks/system/Governed Execution ES System Bring-Up.md"))
	if err != nil {
		t.Fatalf("read runbook: %v", err)
	}
	if strings.Contains(string(runbook), replaced) {
		t.Errorf("Bring-Up runbook still says %q", replaced)
	}
}

// Audit 04 of PR #98, N98-1: a registry conflict lands in the input
// category, whose next step says to retry; retrying the same publish is
// always refused, so the next step says what changes the outcome.
func TestInputNextStepSaysARegistryConflictIsRefusedAgain(t *testing.T) {
	next, err := runClientFailuresFunction(t, "client_next_step_for_category", inputCategory, "publish")
	if err != nil {
		t.Fatalf("next step: %v %s", err, next)
	}
	for _, want := range []string{
		"Check request JSON, env vars, readable file paths, and run_id values before retrying publish.",
		"For artifact_fact_conflict, retrying unchanged is refused again",
		// Red-team of PR #98, RT98-1: the registered artifact may be the one
		// ES refused, so it is no equal choice.
		"Publish under a new intent digest, or change the payload or the artifact type.",
		"Use the artifact already registered only if its signed claims are the ones you need; if ES refused it, publish under a new intent digest.",
	} {
		if !strings.Contains(next, want) {
			t.Errorf("next step lacks %q: %s", want, next)
		}
	}
	if strings.Contains(next, "or use the artifact already registered") {
		t.Errorf("next step offers the registered artifact as an equal choice: %s", next)
	}
	requireRunbookAdvice(t, inputCategory,
		[]string{"publish under a new intent digest, or change the payload or the artifact type. Use the artifact already registered only if its signed claims are the ones you need; if ES refused it, publish under a new intent digest."},
		"or use the artifact already registered")
}

// The conflict advice states the artifact digest rule of the current claims
// schema. Under v1 the digest left the publisher out, so another
// publisher's publication also held it; under v2 (F1) the digest names the
// publisher, so only your own earlier publication can. A schema change
// fails this test until the advice in scripts/internal/client_failures.sh
// and the Bring-Up runbook's input row says the new rule (red-team of
// PR #98, RT98-1: nothing else ties that text to the digest rule).
func TestConflictAdviceStatesTheArtifactDigestRuleOfTheClaimsSchema(t *testing.T) {
	rules := map[string]struct{ says, mustNotSay string }{
		"v2": {
			says:       "the digest comes from the payload, the artifact type, the intent digest and the publisher, so only your own earlier publication of the same artifact holds it",
			mustNotSay: "another publisher",
		},
	}
	rule, ok := rules[evidence.Version]
	if !ok {
		t.Fatalf("claims schema %s: the artifact_fact_conflict advice in scripts/internal/client_failures.sh and the Bring-Up runbook's input row state the digest rule of claims schema v2; make them state this schema's rule, then add it here", evidence.Version)
	}
	next, err := runClientFailuresFunction(t, "client_next_step_for_category", inputCategory, "publish")
	if err != nil {
		t.Fatalf("next step: %v %s", err, next)
	}
	row := bringupMatrixRow(t, inputCategory)
	for name, text := range map[string]string{"conflict advice": next, "Bring-Up matrix input row": row} {
		if !strings.Contains(text, rule.says) {
			t.Errorf("%s lacks %q: %s", name, rule.says, text)
		}
		if strings.Contains(text, rule.mustNotSay) {
			t.Errorf("%s still says %q: %s", name, rule.mustNotSay, text)
		}
	}
}

func TestAdmissionPolicyCategoryAcceptsItsAliasesAndLabel(t *testing.T) {
	for _, alias := range []string{"policy", "admission-policy", "admission_policy", "Admission Policy Refusal", " admission policy refusal "} {
		got, err := runClientFailuresFunction(t, "client_normalize_category", alias)
		if err != nil || got != policyRefusalCategory {
			t.Errorf("alias %q: %q %v", alias, got, err)
		}
		key, err := runClientFailuresFunction(t, "client_category_key", alias)
		if err != nil || key != "policy" {
			t.Errorf("alias %q: key %q %v", alias, key, err)
		}
	}
	// "admission" stays an alias of the trust category.
	if got, err := runClientFailuresFunction(t, "client_normalize_category", "admission"); err != nil || got != trustCategory {
		t.Errorf("alias admission: %q %v", got, err)
	}
}

// Gap 8: the input category's label is "invalid input"; the retired label
// "operator misuse / invalid input" is not an alias, since nothing keeps
// old names working (David, 2026-12-06).
func TestInputCategoryAcceptsItsAliasesAndLabel(t *testing.T) {
	for _, alias := range []string{"input", "invalid-input", "invalid_input", "misuse", "invalid input", "Invalid Input", " invalid input "} {
		got, err := runClientFailuresFunction(t, "client_normalize_category", alias)
		if err != nil || got != inputCategory {
			t.Errorf("alias %q: %q %v", alias, got, err)
		}
		key, err := runClientFailuresFunction(t, "client_category_key", alias)
		if err != nil || key != "input" {
			t.Errorf("alias %q: key %q %v", alias, key, err)
		}
	}
	if got, err := runClientFailuresFunction(t, "client_normalize_category", "operator misuse / invalid input"); err == nil {
		t.Errorf("the retired label still normalizes, to %q", got)
	}
}

// Audit 04 of PR #98, O98-2: the client lists ES's admission policy reason
// codes by hand, so a new ES policy refusal would fall to "invalid input"
// (F4 again) unless something ties the list to ES. This test
// collects the reason codes from both places that define them:
//
//   - ES's lifecycle contract, every "reason code `<code>`" it names
//     (.docs/execution_lifecycle/contracts.md), which includes
//     workload_identity_not_granted, the code WI-3 implements;
//   - es/admission, every string constant whose value ends in "_denied" or
//     "_not_granted", the naming of every policy denial code there.
//
// Every code ES defines must be in the contract, and the client must file
// every contract code under "admission policy refusal", except
// admission_policy_input_unavailable: ES failing closed when it cannot read
// a policy input is not a refusal of the run as requested, and the client
// files it under "invalid input" on purpose.
func TestEveryESAdmissionPolicyReasonCodeIsAnAdmissionPolicyRefusal(t *testing.T) {
	const inputUnavailable = "admission_policy_input_unavailable"

	contract, err := os.ReadFile(repoPath(".docs/execution_lifecycle/contracts.md"))
	if err != nil {
		t.Fatal(err)
	}
	contractCodes := map[string]bool{}
	for _, match := range regexp.MustCompile("reason code\\s+`([a-z_]+)`").FindAllStringSubmatch(string(contract), -1) {
		contractCodes[match[1]] = true
	}
	for _, known := range []string{"network_access_not_granted", "workload_identity_not_granted", "destructive_shell_command_denied", "configured_static_script_content_denied", inputUnavailable} {
		if !contractCodes[known] {
			t.Fatalf("the contract no longer names reason code %s the way this test reads it (\"reason code `%s`\"); collected %v", known, known, contractCodes)
		}
	}

	sources, err := filepath.Glob(repoPath("es/admission/*.go"))
	if err != nil || len(sources) == 0 {
		t.Fatalf("es/admission sources: %v %v", sources, err)
	}
	codeConstant := regexp.MustCompile(`=\s*"([a-z_]+_(?:denied|not_granted))"`)
	esCodes := map[string]bool{}
	for _, source := range sources {
		if strings.HasSuffix(source, "_test.go") {
			continue
		}
		data, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range codeConstant.FindAllStringSubmatch(string(data), -1) {
			esCodes[match[1]] = true
		}
	}
	if len(esCodes) < 3 {
		t.Fatalf("collected only %v from es/admission; the collector no longer finds ES's policy codes", esCodes)
	}
	for code := range esCodes {
		if !contractCodes[code] {
			t.Errorf("es/admission defines policy reason code %s, which ES's lifecycle contract does not name", code)
		}
	}

	codes := make([]string, 0, len(contractCodes))
	for code := range contractCodes {
		codes = append(codes, code)
	}
	sort.Strings(codes)
	for _, code := range codes {
		want := policyRefusalCategory
		if code == inputUnavailable {
			want = inputCategory
		}
		for _, phase := range []string{"prepare", "submit"} {
			got, err := runClientFailuresFunction(t, "client_category_for_http_failure", phase, "403", code, `{"code":"`+code+`"}`)
			if err != nil || got != want {
				t.Errorf("%s 403 %s: client files it under %q (%v), want %q", phase, code, got, err, want)
			}
		}
	}
}

func TestSubmitHTTPFailureAdviceSaysWhenTheRunMayHaveStarted(t *testing.T) {
	const genericSubstrateAdvice = "Re-run scripts/01_bringup.sh check, then verify Docker, required runtime-profile images, Nomad leader/client readiness, and ES submit config before retrying"

	for _, tc := range []struct {
		name         string
		phase        string
		status       string
		body         string
		wantCategory string
		wantAdvice   string
		mayStarted   bool
	}{
		{
			name:         "503 submission_failed",
			phase:        "submit",
			status:       "503",
			body:         `{"success":false,"error":"execution submission failed","code":"submission_failed"}`,
			wantCategory: substrateCategory,
			wantAdvice:   submitMayHaveStartedAdvice,
			mayStarted:   true,
		},
		{
			name:         "502 submission_failed",
			phase:        "submit",
			status:       "502",
			body:         `{"success":false,"error":"bad gateway","code":"submission_failed"}`,
			wantCategory: substrateCategory,
			wantAdvice:   submitMayHaveStartedAdvice,
			mayStarted:   true,
		},
		{
			name:         "504 submission_failed",
			phase:        "submit",
			status:       "504",
			body:         `{"success":false,"error":"gateway timeout","code":"submission_failed"}`,
			wantCategory: substrateCategory,
			wantAdvice:   submitMayHaveStartedAdvice,
			mayStarted:   true,
		},
		{
			name:         "500 submission_failed",
			phase:        "submit",
			status:       "500",
			body:         `{"success":false,"error":"derive execution host context failed","code":"submission_failed"}`,
			wantCategory: substrateCategory,
			wantAdvice:   genericSubstrateAdvice + " submit.",
		},
		{
			name:         "uncoded 502",
			phase:        "submit",
			status:       "502",
			body:         "<html>bad gateway</html>",
			wantCategory: substrateCategory,
			wantAdvice:   submitMayHaveStartedAdvice,
			mayStarted:   true,
		},
		{
			name:         "uncoded 500",
			phase:        "submit",
			status:       "500",
			body:         `{"success":false,"error":"no code"}`,
			wantCategory: substrateCategory,
			wantAdvice:   submitMayHaveStartedAdvice,
			mayStarted:   true,
		},
		{
			name:         "uncoded 520 from a proxy",
			phase:        "submit",
			status:       "520",
			body:         "",
			wantCategory: substrateCategory,
			wantAdvice:   submitMayHaveStartedAdvice,
			mayStarted:   true,
		},
		{
			name:         "502 with a JSON body that is no object",
			phase:        "submit",
			status:       "502",
			body:         `"bad gateway"`,
			wantCategory: substrateCategory,
			wantAdvice:   submitMayHaveStartedAdvice,
			mayStarted:   true,
		},
		{
			name:         "502 with a null code",
			phase:        "submit",
			status:       "502",
			body:         `{"code":null,"message":"bad gateway"}`,
			wantCategory: substrateCategory,
			wantAdvice:   submitMayHaveStartedAdvice,
			mayStarted:   true,
		},
		{
			name:         "uncoded 404",
			phase:        "submit",
			status:       "404",
			body:         "<html>not found</html>",
			wantCategory: inputCategory,
			wantAdvice:   "before retrying submit.",
		},
		{
			name:         "503 with another code",
			phase:        "submit",
			status:       "503",
			body:         `{"code":"execution_runtime_unavailable","error":"execution runtime unavailable"}`,
			wantCategory: substrateCategory,
			wantAdvice:   genericSubstrateAdvice + " submit.",
		},
		{
			name:         "prepare 503 submission_failed",
			phase:        "prepare",
			status:       "503",
			body:         `{"code":"submission_failed","error":"execution submission failed"}`,
			wantCategory: substrateCategory,
			wantAdvice:   genericSubstrateAdvice + " prepare.",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			responsePath := writeClientFailureTextFile(t, "response.json", tc.body)
			output, err := runClientFailuresFunction(t, "client_report_http_failure", tc.phase, tc.status, responsePath)
			if err != nil {
				t.Fatalf("report: %v\n%s", err, output)
			}
			if !strings.Contains(output, "failure category: "+tc.wantCategory) {
				t.Errorf("output does not name category %q:\n%s", tc.wantCategory, output)
			}
			next := clientFailureNextStep(t, output)
			if !strings.Contains(next, tc.wantAdvice) {
				t.Errorf("next step lacks %q: %s", tc.wantAdvice, next)
			}
			if tc.mayStarted {
				if strings.Contains(next, "before retrying submit") {
					t.Errorf("next step still offers an ordinary retry: %s", next)
				}
			} else if strings.Contains(next, "may have started this run") {
				t.Errorf("next step says the run may have started: %s", next)
			}
		})
	}
}

func TestSubmitTransportFailureAdviceSaysWhenTheRunMayHaveStarted(t *testing.T) {
	const (
		authRetryAdvice                = "Verify CALLER_CERT and CALLER_KEY are your caller identity's certificate and key, and that AGS or ES allows that identity (authorization.allowed_spiffe_path_prefixes), then retry submit."
		certificateVerifyAdvice        = "Check that CA_CERT is the CA that signed the service's certificate and that the URL's host name is one the certificate names; if both are right, the service's certificate is wrong, so tell the operator."
		certificateVerifyExpiredAdvice = certificateVerifyAdvice + " If curl names no reason, also check that your own CALLER_CERT has not expired."
		readinessRetryAdvice           = "Re-run scripts/01_bringup.sh check and restore service health or prepare-ready state before retrying submit."
	)

	for _, tc := range []struct {
		name         string
		phase        string
		curlExit     string
		detail       string
		wantCategory string
		wantAdvice   string
		mayStarted   bool
	}{
		{"never sent 5", "submit", "5", "curl: (5) Could not resolve proxy: proxy.stub.test", readinessCategory, readinessRetryAdvice, false},
		{"never sent 6", "submit", "6", "curl: (6) Could not resolve host: es.stub.test", readinessCategory, readinessRetryAdvice, false},
		{"never sent 7", "submit", "7", "curl: (7) Failed to connect to es.stub.test port 8445: Connection refused", readinessCategory, readinessRetryAdvice, false},
		{"never sent 35", "submit", "35", "curl: (35) SSL connect error", authCategory, authRetryAdvice, false},
		{"never sent 51", "submit", "51", "curl: (51) SSL: no alternative certificate subject name matches target hostname", inputCategory, certificateVerifyAdvice, false},
		{"never sent 58", "submit", "58", "curl: (58) could not load PEM client certificate", authCategory, authRetryAdvice, false},
		{"never sent 60", "submit", "60", "curl: (60) SSL certificate problem: unable to get local issuer certificate", inputCategory, certificateVerifyExpiredAdvice, false},
		{"never sent 77", "submit", "77", "curl: (77) error setting certificate verify locations", inputCategory, certificateVerifyAdvice, false},
		{"certificate alert on read", "submit", "56", "curl: (56) OpenSSL SSL_read: OpenSSL/3.0.2: error:0A000418:SSL routines::tlsv1 alert unknown ca", authCategory, authRetryAdvice, false},
		{"certificate alert on write", "submit", "55", "curl: (55) OpenSSL SSL_write: OpenSSL/3.0.2: error:0A000418:SSL routines::tlsv1 alert unknown ca", authCategory, authRetryAdvice, false},
		{"certificate unknown alert", "submit", "56", "curl: (56) OpenSSL SSL_read: error:0A000418:SSL routines::tlsv1 alert certificate unknown", authCategory, authRetryAdvice, false},
		{"certificate alert in BoringSSL's spelling", "submit", "56", "curl: (56) BoringSSL SSL_read: error:10000418:SSL routines:OPENSSL_internal:TLSV1_ALERT_UNKNOWN_CA", authCategory, authRetryAdvice, false},
		{"alert that is not about the certificate", "submit", "56", "curl: (56) OpenSSL SSL_read: OpenSSL/3.0.2: error:0A000438:SSL routines::tlsv1 alert internal error", readinessCategory, submitLostAnswerAdvice, true},
		{"certificate named without an alert", "submit", "56", "curl: (56) SSL read failed after the certificate was accepted", readinessCategory, submitLostAnswerAdvice, true},
		{"certificate alert text with another exit code", "submit", "52", "curl: (52) Empty reply after tlsv1 alert certificate unknown", readinessCategory, submitLostAnswerAdvice, true},
		{"bad record mac", "submit", "56", "curl: (56) OpenSSL SSL_read: error:0A000119:SSL routines::decryption failed or bad record mac", readinessCategory, submitLostAnswerAdvice, true},
		{"timeout", "submit", "28", "curl: (28) Operation timed out after 10000 milliseconds with 0 bytes received", readinessCategory, submitLostAnswerAdvice, true},
		{"empty reply", "submit", "52", "curl: (52) Empty reply from server", readinessCategory, submitLostAnswerAdvice, true},
		{"write failure", "submit", "55", "curl: (55) Failed sending HTTP request", readinessCategory, submitLostAnswerAdvice, true},
		{"read failure without a certificate alert", "submit", "56", "curl: (56) OpenSSL SSL_read: SSL_ERROR_SYSCALL, errno 0", readinessCategory, submitLostAnswerAdvice, true},
		{"connection reset", "submit", "56", "curl: (56) Recv failure: Connection reset by peer", readinessCategory, submitLostAnswerAdvice, true},
		{"prepare timeout", "prepare", "28", "curl: (28) Operation timed out after 10000 milliseconds with 0 bytes received", readinessCategory, "Re-run scripts/01_bringup.sh check and restore service health or prepare-ready state before retrying prepare.", false},
		{"prepare certificate verify", "prepare", "60", "curl: (60) SSL certificate problem: unable to get local issuer certificate", inputCategory, certificateVerifyExpiredAdvice + " Retry prepare once the certificate verifies." + clientFailureAdviceEnd("input"), false},
		{"prepare timeout in the TLS handshake", "prepare", "28", "curl: (28) SSL connection timeout", readinessCategory, "Re-run scripts/01_bringup.sh check and restore service health or prepare-ready state before retrying prepare.", false},
		{"empty stderr on certificate verify", "submit", "60", "", inputCategory, certificateVerifyExpiredAdvice, false},
		{"empty stderr on read failure", "submit", "56", "", readinessCategory, submitLostAnswerAdvice, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stderrPath := writeClientFailureTextFile(t, "curl.stderr", tc.detail+"\n")
			output, err := runClientFailuresFunction(t, "client_report_transport_failure", tc.phase, tc.curlExit, stderrPath, "https://es.stub.test:8445/v1/executions:submit")
			if err != nil {
				t.Fatalf("report: %v\n%s", err, output)
			}
			if !strings.Contains(output, "failure category: "+tc.wantCategory) {
				t.Errorf("output does not name category %q:\n%s", tc.wantCategory, output)
			}
			next := clientFailureNextStep(t, output)
			if !strings.Contains(next, tc.wantAdvice) {
				t.Errorf("next step lacks %q: %s", tc.wantAdvice, next)
			}
			if tc.wantCategory != authCategory && strings.Contains(next, "Verify CALLER_CERT and CALLER_KEY") {
				t.Errorf("next step still gives the caller-certificate advice: %s", next)
			}
			if tc.mayStarted {
				if strings.Contains(next, "before retrying submit") || strings.Contains(next, "then retry submit") {
					t.Errorf("next step still offers an ordinary retry: %s", next)
				}
			} else if strings.Contains(next, "may have started this run") {
				t.Errorf("next step says the run may have started: %s", next)
			}
		})
	}
}

func TestEveryCurlExitGetsTheCategoryOfItsExitAlone(t *testing.T) {
	stderrPath := writeClientFailureTextFile(t, "curl.stderr", "curl: SSL certificate problem, TLS, tls\n")
	const script = `source "$1" || exit 1
stderr_path=$2
for (( curl_exit = 1; curl_exit <= 255; curl_exit++ )); do
  client_category_for_transport_failure "${curl_exit}" "${stderr_path}" || exit 1
done`
	cmd := exec.Command("bash", "-c", script, "client-failures-test", repoPath("scripts/internal/client_failures.sh"), stderrPath)
	cmd.Dir = executionSubstrateRepoRoot
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("categories from one bash: %v\n%s", err, out)
	}
	lines := strings.Split(string(out), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) != 255 {
		t.Fatalf("bash printed %d answers, want 255:\n%s", len(lines), out)
	}
	for curlExit := 1; curlExit <= 255; curlExit++ {
		want := readinessCategory
		switch curlExit {
		case 35, 58:
			want = authCategory
		case 51, 60, 77:
			want = inputCategory
		case temporaryFileExitCode:
			want = temporaryFileCategory
		}
		if got := lines[curlExit-1]; got != want {
			t.Errorf("curl exit %d: category %q, want %q", curlExit, got, want)
		}
	}
}

func TestCurlExit60AdviceAlsoChecksCallerCertExpiry(t *testing.T) {
	const (
		certificateVerifyAdvice = "Check that CA_CERT is the CA that signed the service's certificate and that the URL's host name is one the certificate names; if both are right, the service's certificate is wrong, so tell the operator."
		expiredCallerAdvice     = "If curl names no reason, also check that your own CALLER_CERT has not expired."
	)
	for _, tc := range []struct {
		curlExit string
		want     bool
	}{
		{"51", false},
		{"60", true},
		{"77", false},
	} {
		t.Run("exit_"+tc.curlExit, func(t *testing.T) {
			stderrPath := writeClientFailureTextFile(t, "curl.stderr", "curl: ("+tc.curlExit+") SSL certificate problem\n")
			output, err := runClientFailuresFunction(t, "client_report_transport_failure", "submit", tc.curlExit, stderrPath, "https://es.stub.test:8445/v1/executions:submit")
			if err != nil {
				t.Fatalf("report: %v\n%s", err, output)
			}
			next := clientFailureNextStep(t, output)
			if !strings.Contains(next, certificateVerifyAdvice) {
				t.Errorf("next step lacks %q: %s", certificateVerifyAdvice, next)
			}
			if got := strings.Contains(next, expiredCallerAdvice); got != tc.want {
				t.Errorf("next step has expiry advice %t, want %t: %s", got, tc.want, next)
			}
		})
	}
	const rowSentence = "For exit `60`: If curl names no reason, also check that your own `CALLER_CERT` has not expired."
	if row := bringupMatrixRow(t, inputCategory); !strings.Contains(row, rowSentence) {
		t.Errorf("Bring-Up invalid input row lacks %q", rowSentence)
	}
}

func TestLogsUnavailableAdviceNeedsAReadableServiceCode(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"empty response", ""},
		{"response that cannot be parsed", "{"},
		{"response of the wrong type", `[]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			responsePath := writeClientFailureTextFile(t, "response.json", tc.body)
			output, err := runClientFailuresFunction(t, "client_report_http_failure", "logs", "409", responsePath)
			if err != nil {
				t.Fatalf("report: %v\n%s", err, output)
			}
			if !strings.Contains(output, "failure category: "+inputCategory) {
				t.Errorf("output does not name category %q:\n%s", inputCategory, output)
			}
			if next := clientFailureNextStep(t, output); strings.Contains(next, "The run has not started yet") {
				t.Errorf("next step uses the logs_unavailable advice without a service code: %s", next)
			}
		})
	}
}

// A run that has ended with its logs gone still reports how it ended: the
// lifecycle helper says the logs are gone and succeeds when the exit code is 0.
func TestLifecycleScriptReportsLogsThatAreNotThere(t *testing.T) {
	ws := newClientStubWorkspace(t)
	run := ws.run(t, "bash", "scripts/50_lifecycle.sh", nil, map[string]string{
		"RUN_ID":           "run-0123456789abcdef",
		"STUB_LOGS_STATUS": "409",
		"STUB_LOGS_BODY":   `{"success":false,"error":"execution logs are not available","code":"logs_unavailable"}`,
	})
	if run.exitCode != 0 {
		t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
	}
	for _, want := range []string{
		"logs: the run has ended and its logs are gone",
		"lifecycle: execution completed successfully",
	} {
		if !strings.Contains(run.output, want+"\n") {
			t.Errorf("output lacks the line %q:\n%s", want, run.output)
		}
	}
	if strings.Contains(run.output, "logs: failed") {
		t.Errorf("ended run with gone logs is reported as a failure:\n%s", run.output)
	}
}

func TestLifecycleAdviceUsesTheWordsOfAnAcceptedRun(t *testing.T) {
	requests := []struct {
		name      string
		env       map[string]string
		statusEnv string
		bodyEnv   string
	}{
		{"status", map[string]string{}, "STUB_STATUS_STATUS", "STUB_STATUS_BODY"},
		{"logs", map[string]string{}, "STUB_LOGS_STATUS", "STUB_LOGS_BODY"},
		{"cancel", map[string]string{"DO_CANCEL": "1"}, "STUB_CANCEL_STATUS", "STUB_CANCEL_BODY"},
	}
	answers := []struct {
		name   string
		status string
		body   string
	}{
		{"400", "400", `{"success":false,"error":"invalid request","code":"invalid_request"}`},
		{"401", "401", `{"success":false,"error":"caller not authorized","code":"caller_unauthenticated"}`},
		{"403", "403", `{"success":false,"error":"network access is not granted","code":"network_access_not_granted"}`},
		{"404", "404", `{"success":false,"error":"execution was not found","code":"execution_not_found"}`},
		{"409", "409", `{"success":false,"error":"conflict with another code","code":"other_code"}`},
		{"409 non-JSON", "409", "not json"},
		{"503", "503", `{"success":false,"error":"execution runtime is unavailable","code":"execution_runtime_unavailable"}`},
	}
	for _, request := range requests {
		request := request
		for _, answer := range answers {
			answer := answer
			t.Run(request.name+"_"+answer.name, func(t *testing.T) {
				ws := newClientStubWorkspace(t)
				env := map[string]string{"RUN_ID": "run-0123456789abcdef"}
				for name, value := range request.env {
					env[name] = value
				}
				env[request.statusEnv] = answer.status
				env[request.bodyEnv] = answer.body
				run := ws.run(t, "bash", "scripts/50_lifecycle.sh", nil, env)
				if run.exitCode != 22 {
					t.Fatalf("exit code %d, want 22:\n%s", run.exitCode, run.output)
				}
				statusPath := "GET /v1/executions/run-0123456789abcdef/status"
				logsPath := "GET /v1/executions/run-0123456789abcdef/logs"
				cancelPath := "POST /v1/executions/run-0123456789abcdef:cancel"
				wantCalls := statusPath
				if request.name == "logs" || request.name == "cancel" {
					wantCalls += "\n" + logsPath
				}
				if request.name == "cancel" {
					wantCalls += "\n" + cancelPath
				}
				if got := strings.Join(stubCallPaths(run.calls), "\n"); got != wantCalls {
					t.Fatalf("requests\n  %s\nwant\n  %s\n%s", got, wantCalls, run.output)
				}
				if !strings.Contains(run.output, "http status: "+answer.status+"\n") {
					t.Errorf("output does not name HTTP status %s:\n%s", answer.status, run.output)
				}
				if got := strings.Count(run.output, "failure category: "); got != 1 {
					t.Errorf("output holds %d failure reports, want 1:\n%s", got, run.output)
				}
				next := clientFailureNextStep(t, run.output)
				lower := strings.ToLower(run.output)
				for _, wrong := range acceptedRunAdviceForbiddenWords {
					if strings.Contains(lower, wrong) {
						t.Errorf("50_lifecycle advice tells reader %q:\n%s", wrong, run.output)
					}
				}
				if !strings.Contains(next, "scripts/70_diagnostics.sh --category ") {
					t.Errorf("lifecycle advice lacks its diagnostics command: %s", next)
				}
				if answer.status == "403" {
					if !strings.Contains(next, "Only the operator can manage workload grants, so ask the operator.") {
						t.Errorf("policy advice does not name the operator and workload grants: %s", next)
					}
				}
			})
		}
	}
}

// While a run goes on, only logs that are not there yet are worth asking for
// again. 50_lifecycle.sh reports every other refusal of ES and exits 22, and
// still sends a cancel that was asked for: a run could otherwise keep itself
// from being canceled with what it prints.
func TestLifecycleScriptReportsRefusedLogsOfARunThatGoesOn(t *testing.T) {
	const runPath = "/v1/executions/run-0123456789abcdef"
	refusal := func(code string) string {
		return `{"success":false,"error":"refused by ES","code":"` + code + `"}`
	}
	for _, tc := range []struct {
		name, status, body string
		wantExit           int
		wantOut            []string
	}{
		{"not there yet", "409", refusal("logs_unavailable"), 0, []string{
			"logs: not ready yet (current execution status is running); retry later or set WAIT_FOR_TERMINAL=1"}},
		{"too large", "409", refusal("logs_too_large"), 22, []string{
			"logs: failed", "failure category: " + executionFailureCategory, "http status: 409", "service code: logs_too_large", "message: refused by ES"}},
		// The run can end between the request for its status and this one.
		{"incomplete", "409", refusal("logs_incomplete"), 22, []string{
			"logs: failed", "failure category: " + executionFailureCategory, "http status: 409", "service code: logs_incomplete", "message: refused by ES"}},
		{"no code", "409", "", 22, []string{"logs: failed", "http status: 409"}},
		{"no runtime", "503", refusal("execution_runtime_unavailable"), 22, []string{
			"logs: failed", "failure category: " + substrateCategory, "http status: 503", "service code: execution_runtime_unavailable"}},
	} {
		for _, cancel := range []bool{false, true} {
			t.Run(tc.name+"/cancel="+strconv.FormatBool(cancel), func(t *testing.T) {
				ws := newClientStubWorkspace(t)
				env := map[string]string{
					"RUN_ID":           "run-0123456789abcdef",
					"STUB_RUNNING":     "1",
					"STUB_LOGS_STATUS": tc.status,
					"STUB_LOGS_BODY":   tc.body,
				}
				wantCalls := []string{"GET " + runPath + "/status", "GET " + runPath + "/logs"}
				if cancel {
					env["DO_CANCEL"] = "1"
					wantCalls = append(wantCalls, "POST "+runPath+":cancel")
				}
				run := ws.run(t, "bash", "scripts/50_lifecycle.sh", nil, env)
				if run.exitCode != tc.wantExit {
					t.Errorf("exit code %d, want %d:\n%s", run.exitCode, tc.wantExit, run.output)
				}
				if got := stubCallPaths(run.calls); strings.Join(got, "\n") != strings.Join(wantCalls, "\n") {
					t.Errorf("made requests %q, want %q", got, wantCalls)
				}
				for _, want := range tc.wantOut {
					if !strings.Contains(run.output, want+"\n") {
						t.Errorf("output lacks the line %q:\n%s", want, run.output)
					}
				}
				if tc.wantExit != 0 && strings.Contains(run.output, "not ready yet") {
					t.Errorf("output says to retry later:\n%s", run.output)
				}
				// The Revoke runbook tells the operator to look for this at the end.
				if cancel && !strings.HasSuffix(run.output, "{\n    \"status\": \"cancel_requested\"\n}\n") {
					t.Errorf("output does not end with the answer to the cancel:\n%s", run.output)
				}
			})
		}
	}
}

func TestLifecycleValidationAdviceDoesNotAskToPublish(t *testing.T) {
	ws := newClientStubWorkspace(t)
	run := ws.run(t, "bash", "scripts/50_lifecycle.sh", nil, map[string]string{"RUN_ID": "not-a-run-id"})
	if run.exitCode != 1 {
		t.Fatalf("exit code %d, want 1:\n%s", run.exitCode, run.output)
	}
	if len(run.calls) != 0 {
		t.Fatalf("made requests %v without a valid run ID:\n%s", stubCallPaths(run.calls), run.output)
	}
	next := clientFailureNextStep(t, run.output)
	lower := strings.ToLower(run.output)
	for _, wrong := range acceptedRunAdviceForbiddenWords {
		if strings.Contains(lower, wrong) {
			t.Errorf("50_lifecycle validation advice tells reader %q:\n%s", wrong, run.output)
		}
	}
	if !strings.Contains(next, "Check request JSON") {
		t.Errorf("validation advice does not name the input to check: %s", next)
	}
}

// Two exit codes come from the runtime supervisor and not from the workload:
// 123 for a run that came too late to start and 125 for a second start that it
// refused (es/runtimehelper). The run's log does not explain them, so the
// helpers do.
func TestHelpersExplainTheExitCodesOfAStartThatWasRefused(t *testing.T) {
	const (
		late      = "Unless the workload itself exits with 123, it never ran: a run may start only within an hour of its admission, and this one could start only later. Submit it as a new run."
		again     = "Unless the workload itself exits with 125, ES cannot tell how it ended: the runtime started the run a second time, and ES refused that start. Check what the workload did before you submit it as a new run."
		otherwise = "Inspect lifecycle status/logs for the run. Every post-claim outcome retains host staging under execution.staging_root_dir/<run_id>, including successful, failed, canceled, lost, and ambiguous outcomes."
	)
	adviceEnd := " Run scripts/70_diagnostics.sh --run-id <run_id> if you have the run_id"
	for exitCode, advice := range map[string]string{"123": late, "125": again, "7": otherwise, "12": otherwise} {
		t.Run(exitCode, func(t *testing.T) {
			// The loop names its run first. Where the advice itself says when to
			// submit the run anew, "Do not submit it again" is left out.
			lead := endedRunOutcomeNextStep("run-0123456789abcdef") + " "
			if advice != otherwise {
				lead = strings.Replace(lead, " Do not submit it again.", "", 1)
			}
			ws := newClientStubWorkspace(t)
			lifecycle := ws.run(t, "bash", "scripts/50_lifecycle.sh", nil, map[string]string{"RUN_ID": "run-0123456789abcdef", "STUB_EXIT_CODE": exitCode})
			loop := ws.run(t, "bash", "scripts/60_execute_loop.sh", []string{"--artifact-digest", stubRunDigest, executeLoopSpec(t, t.TempDir(), false)},
				map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": "", "STUB_EXIT_CODE": exitCode})
			for _, run := range []struct {
				clientScriptRun
				message string
				lead    string
			}{
				{lifecycle, "message: execution run-0123456789abcdef reached terminal state with exit_code=" + exitCode + "\n", ""},
				{loop, "message: terminal exit code is " + exitCode + "\n", lead},
			} {
				if run.exitCode != 1 || !strings.Contains(run.output, run.message) || !strings.Contains(run.output, "failure category: execution failure after successful submit\n") {
					t.Errorf("exit code %d, want 1, the execution category and %q:\n%s", run.exitCode, run.message, run.output)
				}
				if next := clientFailureNextStep(t, run.output); !strings.HasPrefix(next, run.lead+advice+adviceEnd) {
					t.Errorf("next step %q, want %q", next, run.lead+advice+adviceEnd)
				}
			}
		})
	}
}

// ES refuses the log of a run that failed when it cannot show that the log is
// complete, and always for a start that was refused, which leaves no record of
// its log. 50_lifecycle.sh still says how the run ended.
func TestLifecycleScriptExplainsHowARunEndedWhoseLogsAreRefused(t *testing.T) {
	for _, tc := range []struct {
		exitCode string
		wantExit int
		// wantNext is the start of each next step, in order.
		wantNext []string
	}{
		{"0", 22, []string{"ES cannot show that the run's log is complete"}},
		{"7", 1, []string{"ES cannot show that the run's log is complete", "Inspect lifecycle status/logs for the run."}},
		{"123", 1, []string{"ES cannot show that the run's log is complete", "Unless the workload itself exits with 123, it never ran"}},
		{"125", 1, []string{"ES cannot show that the run's log is complete", "Unless the workload itself exits with 125, ES cannot tell how it ended"}},
	} {
		t.Run(tc.exitCode, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			run := ws.run(t, "bash", "scripts/50_lifecycle.sh", nil, map[string]string{
				"RUN_ID":           "run-0123456789abcdef",
				"STUB_EXIT_CODE":   tc.exitCode,
				"STUB_LOGS_STATUS": "409",
				"STUB_LOGS_BODY":   `{"success":false,"error":"refused by ES","code":"logs_incomplete"}`,
			})
			if run.exitCode != tc.wantExit {
				t.Errorf("exit code %d, want %d", run.exitCode, tc.wantExit)
			}
			next := regexp.MustCompile(`(?m)^next: .*`).FindAllString(run.output, -1)
			if len(next) != len(tc.wantNext) {
				t.Fatalf("%d next steps, want %d:\n%s", len(next), len(tc.wantNext), run.output)
			}
			for i, want := range tc.wantNext {
				if !strings.HasPrefix(next[i], "next: "+want) {
					t.Errorf("next step %q, want %q", next[i], want)
				}
			}
			message := "message: execution run-0123456789abcdef reached terminal state with exit_code=" + tc.exitCode + "\n"
			if strings.Contains(run.output, message) != (tc.exitCode != "0") || strings.Contains(run.output, "completed successfully") {
				t.Errorf("output does not say how the run ended:\n%s", run.output)
			}
		})
	}
}

// ES reports a run as running also when it cannot know that the run ended. A
// caller who waited in vain must learn that, and that the workload may be done.
func TestHelpersSayWhyARunMayNeverBecomeTerminal(t *testing.T) {
	const advice = "The run may still be working: ask for its status again later. If that never changes, cancel the run: that stops it if it still works, and if it had ended before, ES then gives the exit code and the result it ended with. If its status is still running after that, the run may have ended without ES knowing, for example in a power cut: ask the operator to check for its container, and for its files under execution.staging_root_dir/<run_id>, before you submit it as a new run. Run scripts/70_diagnostics.sh --run-id <run_id> if you have the run_id"
	ws := newClientStubWorkspace(t)
	specPath := executeLoopSpec(t, t.TempDir(), false)
	spec, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatal(err)
	}
	// The loop waits for as long as the run may take.
	short := strings.Replace(string(spec), `"timeout_seconds":60`, `"timeout_seconds":1`, 1)
	if short == string(spec) {
		t.Fatalf("the input sets no timeout_seconds of 60: %s", spec)
	}
	if err := os.WriteFile(specPath, []byte(short), 0o600); err != nil {
		t.Fatal(err)
	}
	const running = "the workload runs"
	lifecycle := ws.run(t, "bash", "scripts/50_lifecycle.sh", nil,
		map[string]string{"RUN_ID": "run-0123456789abcdef", "WAIT_FOR_TERMINAL": "1", "TIMEOUT_SECONDS": "0", "STUB_RUNNING_LOGS": running})
	loop := ws.run(t, "bash", "scripts/60_execute_loop.sh", []string{"--artifact-digest", stubRunDigest, specPath},
		map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": "", "STUB_RUNNING_LOGS": running})
	for _, run := range []struct {
		clientScriptRun
		message string
		lead    string
	}{
		{lifecycle, "message: timed out waiting for execution run-0123456789abcdef to become terminal within 0s\n", ""},
		{loop, "message: execution status polling timed out\n", acceptedRunOutcomeNextStep("run-0123456789abcdef") + " "},
	} {
		if run.exitCode != 1 || !strings.Contains(run.output, run.message) || !strings.Contains(run.output, "failure category: execution failure after successful submit\n") {
			t.Errorf("exit code %d, want 1, the execution category and %q:\n%s", run.exitCode, run.message, run.output)
		}
		if next := clientFailureNextStep(t, run.output); !strings.HasPrefix(next, run.lead+advice) {
			t.Errorf("next step %q, want %q", next, run.lead+advice)
		}
	}
	if !strings.Contains(loop.output, "execution_timeout") {
		t.Errorf("the loop names no execution_timeout:\n%s", loop.output)
	}
}

// When the logs route refuses, the loop reports that refusal. It does not
// report logs.txt, which holds what the workload printed: a workload could
// otherwise put its own code and message where the loop names ES's.
func TestExecuteLoopReportsTheLogsRoutesOwnAnswer(t *testing.T) {
	const workloadText = `{"code":"artifact_revoked","message":"text the workload printed"}`
	for _, running := range []bool{false, true} {
		for _, tc := range []struct{ status, body, wantCategory, wantCode, wantMessage string }{
			{"404", `{"success":false,"error":"execution was not found","code":"execution_not_found"}`, inputCategory, "execution_not_found", "execution was not found"},
			{"503", `{"success":false,"error":"execution runtime is unavailable","code":"execution_runtime_unavailable"}`, substrateCategory, "execution_runtime_unavailable", "execution runtime is unavailable"},
			{"500", "internal server error", substrateCategory, "", "internal server error"},
			{"503", "", substrateCategory, "", "execution logs unavailable"},
		} {
			t.Run("running="+strconv.FormatBool(running)+"/"+tc.status+" "+tc.wantMessage, func(t *testing.T) {
				ws := newClientStubWorkspace(t)
				env := map[string]string{
					"WORKDIR_BASE":     filepath.Join(ws.dir, "workdirs"),
					"AGS_URL":          "",
					"STUB_LOGS_STATUS": tc.status,
					"STUB_LOGS_BODY":   tc.body,
				}
				if running {
					env["STUB_RUNNING_LOGS"] = workloadText
				}
				run := ws.run(t, "bash", "scripts/60_execute_loop.sh",
					[]string{"--artifact-digest", stubRunDigest, executeLoopSpec(t, t.TempDir(), false)}, env)
				if run.exitCode != 1 {
					t.Fatalf("exit code %d, want 1:\n%s", run.exitCode, run.output)
				}
				for _, want := range []string{"logs: failed", "http status: " + tc.status, "message: " + tc.wantMessage} {
					if !strings.Contains(run.output, want+"\n") {
						t.Errorf("output lacks the line %q:\n%s", want, run.output)
					}
				}
				if strings.Contains(run.output, "workload printed") {
					t.Errorf("the report shows the workload's output as the service's answer:\n%s", run.output)
				}
				summary := readExecuteLoopSummary(t, run)
				if summary.FailedPhase != "logs" || summary.FailureCategory != tc.wantCategory || summary.ErrorCode != tc.wantCode || summary.LogsAvailable != running {
					t.Errorf("summary %+v, want failed phase logs, category %q, code %q, logs available %v", summary, tc.wantCategory, tc.wantCode, running)
				}
				if running {
					logs, err := os.ReadFile(filepath.Join(run.workdirs[0], "logs.txt"))
					if err != nil || string(logs) != workloadText {
						t.Errorf("logs.txt holds %q (%v), want what the workload printed", logs, err)
					}
				}
			})
		}
	}
}

// A log that ES refuses as incomplete or too large stays refused, so the loop
// reports it at once, also when it has a part of the log from while the run went
// on. A run that failed is reported as that. When ES refuses the log while the
// run goes on, the loop waits for the end of the run.
func TestExecuteLoopNeverTakesPartOfALogForTheWholeLog(t *testing.T) {
	const firstPart = "the first lines\n"
	// what the loop gets when it asks for the log while the run goes on
	const (
		notAsked = iota
		part
		refused
	)
	for _, tc := range []struct {
		name, code, exitCode string
		whileRunning         int
		wantPhase, wantCode  string
		wantHTTPStatus       int
		wantOut              string
	}{
		{"incomplete", "logs_incomplete", "0", notAsked, "logs", "logs_incomplete", 409, logsIncompleteAdvice},
		{"incomplete after a part", "logs_incomplete", "0", part, "logs", "logs_incomplete", 409, logsIncompleteAdvice},
		{"too large after a part", "logs_too_large", "0", part, "logs", "logs_too_large", 409, "run it again with less output"},
		{"incomplete, failed run", "logs_incomplete", "3", notAsked, "execution", "execution_failed", 200, "terminal exit code is 3"},
		{"incomplete after a part, failed run", "logs_incomplete", "3", part, "execution", "execution_failed", 200, "terminal exit code is 3"},
		{"too large from the start", "logs_too_large", "0", refused, "logs", "logs_too_large", 409, "run it again with less output"},
		{"too large from the start, failed run", "logs_too_large", "3", refused, "execution", "execution_failed", 200, "terminal exit code is 3"},
		{"incomplete from the start, failed run", "logs_incomplete", "3", refused, "execution", "execution_failed", 200, "terminal exit code is 3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			env := map[string]string{
				"WORKDIR_BASE":     filepath.Join(ws.dir, "workdirs"),
				"AGS_URL":          "",
				"STUB_LOGS_STATUS": "409",
				"STUB_LOGS_BODY":   `{"success":false,"error":"refused by ES","code":"` + tc.code + `"}`,
				"STUB_EXIT_CODE":   tc.exitCode,
			}
			wantLogRequests := 1
			if tc.whileRunning != notAsked {
				env["STUB_RUNNING"] = "1"
				env["STUB_ENDS_AFTER_RUNNING_LOGS"] = "1"
				wantLogRequests = 2
			}
			if tc.whileRunning == part {
				env["STUB_RUNNING_LOGS"] = firstPart
			}
			run := ws.run(t, "bash", "scripts/60_execute_loop.sh",
				[]string{"--artifact-digest", stubRunDigest, executeLoopSpec(t, t.TempDir(), false)}, env)
			if run.exitCode != 1 {
				t.Fatalf("exit code %d, want 1:\n%s", run.exitCode, run.output)
			}
			if !strings.Contains(run.output, tc.wantOut) {
				t.Errorf("output lacks %q:\n%s", tc.wantOut, run.output)
			}
			if got := countStubRequests(run.calls, "/logs"); got != wantLogRequests {
				t.Errorf("%d requests for the log, want %d", got, wantLogRequests)
			}
			summary := readExecuteLoopSummary(t, run)
			if summary.OK || summary.FailedPhase != tc.wantPhase || summary.FailureCategory != executionFailureCategory || summary.ErrorCode != tc.wantCode || summary.HTTPStatus == nil || *summary.HTTPStatus != tc.wantHTTPStatus || summary.LogsAvailable != (tc.whileRunning == part) {
				t.Errorf("summary %+v, want failed phase %s, code %s, http status %d, logs available %v", summary, tc.wantPhase, tc.wantCode, tc.wantHTTPStatus, tc.whileRunning == part)
			}
		})
	}
}

// The log of a run that has just ended can be unavailable for a moment. The
// loop asks until it has the whole log, not only the part from before the end.
func TestExecuteLoopWaitsForTheWholeLog(t *testing.T) {
	ws := newClientStubWorkspace(t)
	run := ws.run(t, "bash", "scripts/60_execute_loop.sh",
		[]string{"--artifact-digest", stubRunDigest, executeLoopSpec(t, t.TempDir(), false)},
		map[string]string{
			"WORKDIR_BASE":                 filepath.Join(ws.dir, "workdirs"),
			"AGS_URL":                      "",
			"STUB_RUNNING_LOGS":            "the first lines\n",
			"STUB_ENDS_AFTER_RUNNING_LOGS": "1",
			"STUB_LOGS_STATUS":             "409",
			"STUB_LOGS_BODY":               `{"success":false,"error":"execution logs are not available","code":"logs_unavailable"}`,
			"STUB_LOGS_REFUSED_UP_TO":      "2",
		})
	if run.exitCode != 0 {
		t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
	}
	if got := countStubRequests(run.calls, "/logs"); got != 3 {
		t.Errorf("%d requests for the log, want 3", got)
	}
	logs, err := os.ReadFile(filepath.Join(run.workdirs[0], "logs.txt"))
	if err != nil || string(logs) != "STUB-WORKLOAD-LOG\n" {
		t.Errorf("logs.txt holds %q (%v), want the whole log", logs, err)
	}
	if summary := readExecuteLoopSummary(t, run); !summary.OK || !summary.LogsAvailable {
		t.Errorf("summary %+v, want ok with a log", summary)
	}
}

// A result that is too large stays too large, so the loop reports it at once.
// One that is not there yet is worth asking for again.
func TestExecuteLoopAsksAgainOnlyForAResultThatIsNotThereYet(t *testing.T) {
	for _, tc := range []struct {
		code, refusedUpTo            string
		wantExit, wantResultRequests int
	}{
		{"result_too_large", "1", 1, 1},
		{"result_unavailable", "1", 0, 2},
	} {
		t.Run(tc.code, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			run := ws.run(t, "bash", "scripts/60_execute_loop.sh",
				[]string{"--artifact-digest", stubRunDigest, executeLoopSpec(t, t.TempDir(), false)},
				map[string]string{
					"WORKDIR_BASE":              filepath.Join(ws.dir, "workdirs"),
					"AGS_URL":                   "",
					"FETCH_RESULT":              "1",
					"STUB_RESULT_CODE":          tc.code,
					"STUB_RESULT_REFUSED_UP_TO": tc.refusedUpTo,
				})
			if run.exitCode != tc.wantExit {
				t.Fatalf("exit code %d, want %d:\n%s", run.exitCode, tc.wantExit, run.output)
			}
			if got := countStubRequests(run.calls, "/result"); got != tc.wantResultRequests {
				t.Errorf("%d requests for the result, want %d", got, tc.wantResultRequests)
			}
			summary := readExecuteLoopSummary(t, run)
			if tc.wantExit == 0 {
				if !summary.OK || !strings.Contains(run.output, "result: success bytes=12\n") {
					t.Errorf("summary %+v, want ok with the result:\n%s", summary, run.output)
				}
				return
			}
			if summary.OK || summary.FailedPhase != "result" || summary.FailureCategory != executionFailureCategory || summary.ErrorCode != tc.code || summary.HTTPStatus == nil || *summary.HTTPStatus != 409 {
				t.Errorf("summary %+v, want failed phase result, code %s, http status 409", summary, tc.code)
			}
			if !strings.Contains(run.output, "run it again with less output") {
				t.Errorf("output does not say what helps:\n%s", run.output)
			}
		})
	}
}

func countStubRequests(calls []stubCurlCall, suffix string) int {
	count := 0
	for _, path := range stubCallPaths(calls) {
		if strings.HasSuffix(path, suffix) {
			count++
		}
	}
	return count
}

// A curl exit that is not on the list of "the request was never sent" says
// that the run may have started, also one that the client does not know. The
// exits here are a sample of those: curl's own, and the shell's for a curl
// that is missing or was stopped by a signal.
func TestSubmitTransportFailureMayHaveStartedUnlessTheRequestWasNeverSent(t *testing.T) {
	never := map[int]bool{5: true, 6: true, 7: true, 35: true, 51: true, 58: true, 60: true, 77: true}
	for _, exit := range []int{1, 2, 3, 4, 5, 6, 7, 8, 16, 18, 22, 23, 27, 28, 34, 35, 36, 43, 47, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 65, 77, 78, 80, 82, 83, 90, 91, 92, 95, 96, 126, 127, 130, 137, 143} {
		t.Run(strconv.Itoa(exit), func(t *testing.T) {
			stderrPath := writeClientFailureTextFile(t, "curl.stderr", "curl: failed\n")
			output, err := runClientFailuresFunction(t, "client_report_transport_failure", "submit", strconv.Itoa(exit), stderrPath, "https://es.stub.test:8445/v1/executions:submit")
			if err != nil {
				t.Fatalf("report: %v\n%s", err, output)
			}
			wantAdvice := submitLostAnswerAdvice
			if exit == 18 || exit == 23 {
				wantAdvice = "The answer to submit did not arrive in full or could not be saved, so ES may have started this run."
			}
			if got := strings.HasPrefix(clientFailureNextStep(t, output), wantAdvice); got == never[exit] {
				t.Errorf("curl exit %d: may have started = %t:\n%s", exit, got, output)
			}
		})
	}
}

func TestEveryUncodedServerErrorOnSubmitMayHaveStartedTheRun(t *testing.T) {
	for _, status := range []string{"500", "501", "502", "503", "504", "511", "530", "599"} {
		t.Run(status, func(t *testing.T) {
			responsePath := writeClientFailureTextFile(t, "response", "upstream error")
			output, err := runClientFailuresFunction(t, "client_report_http_failure", "submit", status, responsePath)
			if err != nil {
				t.Fatalf("report: %v\n%s", err, output)
			}
			if next := clientFailureNextStep(t, output); !strings.HasPrefix(next, submitMayHaveStartedAdvice) {
				t.Errorf("status %s: %s", status, next)
			}
		})
	}
}

func TestPhasesOtherThanSubmitKeepTheirFailureAdvice(t *testing.T) {
	for _, phase := range []string{"prepare", "publish", "status", "logs", "cancel", "lifecycle", "execution"} {
		t.Run(phase, func(t *testing.T) {
			responsePath := writeClientFailureTextFile(t, "response.json", `{"success":false,"error":"execution submission failed","code":"submission_failed"}`)
			output, err := runClientFailuresFunction(t, "client_report_http_failure", phase, "503", responsePath)
			if err != nil {
				t.Fatalf("http report: %v\n%s", err, output)
			}
			next := clientFailureNextStep(t, output)
			if strings.Contains(next, "may have started this run") {
				t.Errorf("http advice says the run may have started: %s", next)
			}
			if !strings.Contains(next, "before retrying "+phase+".") {
				t.Errorf("http advice no longer offers an ordinary retry: %s", next)
			}

			stderrPath := writeClientFailureTextFile(t, "curl.stderr", "curl: (28) Operation timed out after 1000 milliseconds\n")
			output, err = runClientFailuresFunction(t, "client_report_transport_failure", phase, "28", stderrPath, "https://es.stub.test:8445")
			if err != nil {
				t.Fatalf("transport report: %v\n%s", err, output)
			}
			next = clientFailureNextStep(t, output)
			if strings.Contains(next, "may have started this run") {
				t.Errorf("transport advice says the run may have started: %s", next)
			}
			if !strings.Contains(next, "before retrying "+phase+".") {
				t.Errorf("transport advice no longer offers an ordinary retry: %s", next)
			}
		})
	}
}

func TestSubmitScriptReportsAnUnconfirmedSubmissionMayHaveStartedARun(t *testing.T) {
	for _, tc := range []struct {
		name         string
		submitStatus string
		submitBody   string
		wantLines    []string
	}{
		{
			name:         "503 submission_failed",
			submitStatus: "503",
			submitBody:   `{"success":false,"error":"execution submission failed","code":"submission_failed"}`,
			wantLines:    []string{"http status: 503", "service code: submission_failed", "message: execution submission failed"},
		},
		{
			// The script stops at the first command that fails, so an
			// answer it cannot read must not make it stop before its advice.
			name:         "502 with a JSON body that is no object",
			submitStatus: "502",
			submitBody:   `"bad gateway"`,
			wantLines:    []string{"http status: 502", `message: "bad gateway"`},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			submitJSON := writeClientFailureTextFile(t, "submit.json", `{"invocation":{},"mode":"async"}`)
			run := ws.run(t, "bash", "scripts/40_submit.sh", nil, map[string]string{
				"SUBMIT_JSON":        submitJSON,
				"STUB_SUBMIT_STATUS": tc.submitStatus,
				"STUB_SUBMIT_BODY":   tc.submitBody,
			})
			if run.exitCode != 22 {
				t.Fatalf("exit code %d, want 22:\n%s", run.exitCode, run.output)
			}
			for _, want := range append([]string{
				"submit: failed",
				"failure category: " + substrateCategory,
				"next: " + submitMayHaveStartedAdvice + " Run scripts/70_diagnostics.sh --category substrate to collect the bounded diagnostics bundle. See \"" + repoPath(".runbooks/system/Governed Execution ES System Bring-Up.md") + "\" for the troubleshooting matrix.",
			}, tc.wantLines...) {
				if !strings.Contains(run.output, want+"\n") {
					t.Errorf("output lacks the line %q:\n%s", want, run.output)
				}
			}
			if strings.Contains(run.output, "before retrying submit") {
				t.Errorf("output still offers an ordinary submit retry:\n%s", run.output)
			}
		})
	}
}

func TestSubmitScriptReportsALostAnswerMayHaveStartedARun(t *testing.T) {
	for _, tc := range []struct{ name, exit, stderr, wantAdvice string }{
		{"timeout", "28", "curl: (28) Operation timed out", submitLostAnswerAdvice},
		{"certificate alert", "56", "curl: (56) OpenSSL SSL_read: error:0A000412:SSL routines::sslv3 alert bad certificate", "then retry submit."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			run := ws.run(t, "bash", "scripts/40_submit.sh", nil, map[string]string{
				"SUBMIT_JSON":           writeClientFailureTextFile(t, "submit.json", `{"invocation":{}}`),
				"STUB_SUBMIT_CURL_EXIT": tc.exit,
				"STUB_SUBMIT_STDERR":    tc.stderr + "\n",
			})
			if strconv.Itoa(run.exitCode) != tc.exit {
				t.Errorf("exit code %d, want %s", run.exitCode, tc.exit)
			}
			if next := clientFailureNextStep(t, run.output); !strings.Contains(next, tc.wantAdvice) {
				t.Errorf("next step lacks %q: %s", tc.wantAdvice, next)
			}
		})
	}
}

// The caller's curlrc must not repeat a submit. The real curl reads a
// curlrc with retry = 2 only when -q is missing, so the server counts one
// request.
func TestSubmitScriptIgnoresOperatorCurlrcRetryWithRealCurl(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int64
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		if _, err := w.Write([]byte(`{"success":false,"error":"busy","code":"submission_failed"}`)); err != nil {
			return
		}
	})}
	go func() {
		_ = server.Serve(listener)
	}()
	t.Cleanup(func() {
		_ = server.Close()
	})
	ws := newClientStubWorkspace(t)
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".curlrc"), []byte("retry = 2\nretry-delay = 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	const limit = 60 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", repoPath("scripts/40_submit.sh"))
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"TMPDIR=" + ws.dir,
		"LANG=C",
		"ES_URL=http://127.0.0.1:" + strconv.Itoa(port),
		"CA_CERT=" + filepath.Join(ws.dir, "ca.pem"),
		"CALLER_CERT=" + filepath.Join(ws.dir, "caller-cert.pem"),
		"CALLER_KEY=" + filepath.Join(ws.dir, "caller-key.pem"),
		"SUBMIT_JSON=" + writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`),
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = limit
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("submit helper did not end within %s (%v):\n%s", limit, err, output)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("submit helper: %v\n%s", err, output)
	}
	if exitErr.ExitCode() != 22 {
		t.Fatalf("exit code %d, want 22:\n%s", exitErr.ExitCode(), output)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("server received %d submit requests, want 1:\n%s", got, output)
	}
	if !strings.Contains(string(output), "http status: 503\n") {
		t.Errorf("output lacks the submit status:\n%s", output)
	}
}

// copySubmitScriptWithMaxTime copies the submit helper and the files it
// sources, with CLIENT_MAX_TIME_SECONDS lowered to maxTime, so the real
// curl test can wait for the request limit without waiting for the
// production limit.
func copySubmitScriptWithMaxTime(t *testing.T, maxTime string) string {
	t.Helper()
	root := t.TempDir()
	for _, rel := range []string{
		"scripts/40_submit.sh",
		"scripts/internal/bringup.sh",
		"scripts/internal/client_failures.sh",
		"scripts/internal/control_plane.sh",
		"scripts/internal/nomad_acl.sh",
	} {
		body, err := os.ReadFile(repoPath(rel))
		if err != nil {
			t.Fatal(err)
		}
		text := string(body)
		if rel == "scripts/internal/client_failures.sh" {
			setting := regexp.MustCompile(`(?m)^CLIENT_MAX_TIME_SECONDS=[0-9]+$`)
			if got := len(setting.FindAllString(text, -1)); got != 1 {
				t.Fatalf("%s sets CLIENT_MAX_TIME_SECONDS on its own line %d times, want 1", rel, got)
			}
			text = setting.ReplaceAllString(text, "CLIENT_MAX_TIME_SECONDS="+maxTime)
		}
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(root, "scripts/40_submit.sh")
}

// With the real curl, a service that accepts the connection and never
// answers must end the submit helper at the lowered request limit, with
// curl's timeout exit code and the report that says the run may have started.
func TestSubmitScriptStopsAtTheRequestMaxTimeWithRealCurl(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				<-done
			}(conn)
		}
	}()
	t.Cleanup(func() {
		close(done)
		listener.Close()
	})

	ws := newClientStubWorkspace(t)
	script := copySubmitScriptWithMaxTime(t, "1")
	port := listener.Addr().(*net.TCPAddr).Port
	// Bash, curl and Python can each take seconds to start on a busy machine.
	const limit = 60 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", script)
	cmd.Dir = ws.dir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + ws.dir,
		"TMPDIR=" + ws.dir,
		"LANG=C",
		"ES_URL=http://127.0.0.1:" + strconv.Itoa(port),
		"CA_CERT=" + filepath.Join(ws.dir, "ca.pem"),
		"CALLER_CERT=" + filepath.Join(ws.dir, "caller-cert.pem"),
		"CALLER_KEY=" + filepath.Join(ws.dir, "caller-key.pem"),
		"SUBMIT_JSON=" + writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`),
	}
	// On a timeout, end the whole process group: otherwise the curl child
	// keeps waiting and holds the output pipes open.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = limit
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("submit helper did not end within %s (%v):\n%s", limit, err, output)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("submit helper: %v\n%s", err, output)
	}
	if exitErr.ExitCode() != 28 {
		t.Fatalf("exit code %d, want 28:\n%s", exitErr.ExitCode(), output)
	}
	for _, want := range []string{
		"submit: failed\n",
		"failure category: " + readinessCategory + "\n",
		"message: curl: (28)",
		"next: " + submitLostAnswerAdvice,
		"curl stderr:\n",
	} {
		if !strings.Contains(string(output), want) {
			t.Errorf("output lacks %q:\n%s", want, output)
		}
	}
	if strings.Contains(string(output), interruptedSubmitMessage) {
		t.Errorf("timeout output reports an interrupted submit:\n%s", output)
	}
}

// runUntilRequestAndInterrupt starts a helper with the stand-in curl waiting
// on hangEnv's request, sends sig after the stand-in curl reports that the
// request arrived, and checks that the helper ends from that signal. With
// scriptOnly the signal goes to the script's process alone; the left-over
// curl is killed when the helper returns.
func (ws clientStubWorkspace) runUntilRequestAndInterrupt(t *testing.T, bash string, script string, args []string, extra map[string]string, hangEnv string, sig syscall.Signal, scriptOnly bool, expectLeftover bool) clientScriptRun {
	t.Helper()
	if err := os.WriteFile(ws.log, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(ws.dir, "request-arrived")
	if err := os.Remove(marker); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	envExtra := map[string]string{hangEnv: marker}
	for name, value := range extra {
		envExtra[name] = value
	}
	outputPath := filepath.Join(ws.dir, "helper-output.txt")
	outputFile, err := os.Create(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bash, append([]string{repoPath(script)}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = ws.env(envExtra)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout = outputFile
	cmd.Stderr = outputFile
	if err := cmd.Start(); err != nil {
		outputFile.Close()
		t.Fatalf("start %s: %v", script, err)
	}
	pgid := cmd.Process.Pid
	defer func() { _ = syscall.Kill(-pgid, syscall.SIGKILL) }()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	readOutput := func() string {
		outputFile.Close()
		output, err := os.ReadFile(outputPath)
		if err != nil {
			t.Fatalf("read %s output: %v", script, err)
		}
		return string(output)
	}

	const limit = 60 * time.Second
	deadline := time.Now().Add(limit)
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("%s ended before its request arrived: %v\n%s", script, err, readOutput())
		default:
		}
		if time.Now().After(deadline) {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			<-done
			t.Fatalf("%s: request did not arrive within %s:\n%s", script, limit, readOutput())
		}
		time.Sleep(20 * time.Millisecond)
	}
	var signalErr error
	if scriptOnly {
		signalErr = syscall.Kill(cmd.Process.Pid, sig)
	} else {
		signalErr = syscall.Kill(-pgid, sig)
	}
	if signalErr != nil {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		<-done
		t.Fatalf("send %s to %s: %v", sig, script, signalErr)
	}
	var waitErr error
	timer := time.NewTimer(limit)
	select {
	case waitErr = <-done:
		timer.Stop()
	case <-timer.C:
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		<-done
		t.Fatalf("%s did not end within %s after %s:\n%s", script, limit, sig, readOutput())
	}
	output := readOutput()
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		t.Fatalf("%s after %s: %v\n%s", script, sig, waitErr, output)
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != sig {
		t.Fatalf("%s after %s: exit code %d, wait status %v; want termination by %s:\n%s", script, sig, exitErr.ExitCode(), status, sig, output)
	}
	if expectLeftover {
		if err := syscall.Kill(-pgid, 0); err != nil {
			t.Fatalf("%s after %s: the left-over curl ended before cleanup: %v", script, sig, err)
		}
	}
	run := clientScriptRun{output: output, exitCode: exitErr.ExitCode()}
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

const interruptedSubmitMessage = "interrupted before an answer to submit arrived"

const stoppedAfterAcceptedMessage = "the execution loop stopped before it saw how the run ended"

func stoppedBeforeSubmitMessage(phase string) string {
	return "the execution loop was stopped during " + phase + "; nothing was submitted"
}

func stoppedBeforeSubmitNextStep() string {
	return "Because nothing was submitted, no run exists; the execution loop can be started again." + clientFailureAdviceEnd("readiness")
}

func stoppedAfterAcceptedNextStep(runID string) string {
	return "ES accepted the submit, so the run goes on. Do not submit it again. Follow it with RUN_ID=" + runID + " scripts/50_lifecycle.sh."
}

func interruptedSubmitNextStep() string {
	return submitLostAnswerAdvice + clientFailureAdviceEnd("readiness")
}

func wantInterruptedSubmitOutput(t *testing.T, run clientScriptRun) {
	t.Helper()
	wantNext := interruptedSubmitNextStep()
	for _, want := range []string{
		"submit: failed\n",
		"failure category: " + readinessCategory + "\n",
		"message: " + interruptedSubmitMessage + "\n",
		"next: " + wantNext + "\n",
	} {
		if !strings.Contains(run.output, want) {
			t.Errorf("output lacks %q:\n%s", want, run.output)
		}
	}
	for _, wrong := range []string{"failure category: " + inputCategory, "Check request JSON"} {
		if strings.Contains(run.output, wrong) {
			t.Errorf("output contains %q:\n%s", wrong, run.output)
		}
	}
}

func wantAcceptedRunFollowUp(t *testing.T, output string, runID string) {
	t.Helper()
	wantLine := "submit: " + acceptedRunOutcomeNextStep(runID)
	if got := strings.Count(output, wantLine+"\n"); got != 1 {
		t.Errorf("output holds the accepted follow-up %d times, want 1:\n%s", got, output)
	}
	for _, wrong := range []string{
		"submit: failed\n",
		interruptedSubmitMessage,
		unhandledSubmitAnswerMessage,
		"may have started this run",
		"Do not submit again yet",
	} {
		if strings.Contains(output, wrong) {
			t.Errorf("output contains %q after acceptance:\n%s", wrong, output)
		}
	}
}

func wantNoClientRequestStatusFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "client-run-request-status.") {
			t.Errorf("left temporary file %s", entry.Name())
		}
	}
}

func wantNoLeftoverTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "tmp.") ||
			strings.HasPrefix(entry.Name(), "client-run-request-status.") ||
			strings.HasPrefix(entry.Name(), "execution-substrate-client.") {
			t.Errorf("left temporary file %s", entry.Name())
		}
	}
}

func isolateMktemp(t *testing.T, ws clientStubWorkspace) {
	t.Helper()
	real, err := exec.LookPath("mktemp")
	if err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nif [ \"$#\" -gt 0 ]; then\n  exec " + real + " \"$@\"\nfi\nexec " + real + " \"" + filepath.Join(ws.dir, "tmp.XXXXXXXXXX") + "\"\n"
	if err := os.WriteFile(filepath.Join(ws.bin, "mktemp"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}

// installWaitingStatus installs an rm that waits when the client removes
// its fixed status file, and that also waits on its first armed call so a
// test can signal while the exit handler is still working. It writes
// STUB_STATUS_WAIT_MARKER when the status removal starts, and waits for
// STUB_STATUS_RELEASE when that is set, or for STUB_RM_RELEASE when the
// armed cleanup wait starts. STUB_STATUS_WAIT_SKIP skips that many status
// removals first; STUB_STATUS_EXIT_ZERO_ON_INT makes the status wait end
// successfully on SIGINT.
func installWaitingStatus(t *testing.T, ws clientStubWorkspace) {
	t.Helper()
	real, err := exec.LookPath("rm")
	if err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\n" +
		"status_match=0\n" +
		"for arg in \"$@\"; do\n" +
		"  case \"${arg}\" in\n" +
		"    */client-run-request-status) status_match=1 ;;\n" +
		"  esac\n" +
		"done\n" +
		"if [ \"${status_match}\" = 1 ] && [ -n \"${STUB_STATUS_WAIT_MARKER:-}\" ]; then\n" +
		"  count=\"${STUB_STATUS_WAIT_MARKER}.count\"\n" +
		"  seen=0\n" +
		"  if [ -f \"${count}\" ]; then seen=\"$(cat \"${count}\")\"; fi\n" +
		"  if [ \"${seen}\" -lt \"${STUB_STATUS_WAIT_SKIP:-0}\" ]; then\n" +
		"    printf '%s\\n' \"$((seen + 1))\" > \"${count}\"\n" +
		"    exec \"" + real + "\" \"$@\"\n" +
		"  fi\n" +
		"  if [ -n \"${STUB_STATUS_EXIT_ZERO_ON_INT:-}\" ]; then\n" +
		"    interrupted=0\n" +
		"    trap 'interrupted=1' INT\n" +
		"    : > \"${STUB_STATUS_WAIT_MARKER}\"\n" +
		"    deadline=$(( $(date +%s) + 110 ))\n" +
		"    while [ \"${interrupted}\" -eq 0 ] && [ \"$(date +%s)\" -lt \"${deadline}\" ]; do sleep 0.05; done\n" +
		"    if [ \"${interrupted}\" -eq 1 ]; then exit 0; fi\n" +
		"    printf 'stand-in rm timed out waiting for a signal\\n' >&2\n" +
		"    exit 1\n" +
		"  fi\n" +
		"  trap 'exit 130' INT\n" +
		"  trap 'exit 143' TERM\n" +
		"  trap 'exit 129' HUP\n" +
		"  : > \"${STUB_STATUS_WAIT_MARKER}\"\n" +
		"  deadline=$(( $(date +%s) + 110 ))\n" +
		"  if [ -n \"${STUB_STATUS_RELEASE:-}\" ]; then\n" +
		"    while [ ! -e \"${STUB_STATUS_RELEASE}\" ] && [ \"$(date +%s)\" -lt \"${deadline}\" ]; do sleep 0.05; done\n" +
		"    if [ ! -e \"${STUB_STATUS_RELEASE}\" ]; then\n" +
		"      printf 'stand-in rm timed out waiting for its release file\\n' >&2\n" +
		"      exit 1\n" +
		"    fi\n" +
		"  else\n" +
		"    while [ \"$(date +%s)\" -lt \"${deadline}\" ]; do sleep 1; done\n" +
		"    printf 'stand-in rm timed out\\n' >&2\n" +
		"    exit 1\n" +
		"  fi\n" +
		"fi\n" +
		"armed_match=1\n" +
		"if [ -n \"${STUB_RM_ARMED_CONTAINS:-}\" ]; then\n" +
		"  armed_match=0\n" +
		"  for arg in \"$@\"; do\n" +
		"    case \"${arg}\" in *\"${STUB_RM_ARMED_CONTAINS}\"*) armed_match=1 ;; esac\n" +
		"  done\n" +
		"fi\n" +
		"if [ \"${armed_match}\" = 1 ] && [ -n \"${STUB_RM_ARMED:-}\" ] && [ -e \"${STUB_RM_ARMED}\" ] &&\n" +
		"   [ -n \"${STUB_RM_WAIT_MARKER:-}\" ] && [ ! -e \"${STUB_RM_WAIT_MARKER}\" ]; then\n" +
		"  : > \"${STUB_RM_WAIT_MARKER}\"\n" +
		"  deadline=$(( $(date +%s) + 110 ))\n" +
		"  while [ -n \"${STUB_RM_RELEASE:-}\" ] && [ ! -e \"${STUB_RM_RELEASE}\" ] && [ \"$(date +%s)\" -lt \"${deadline}\" ]; do sleep 0.05; done\n" +
		"  if [ -n \"${STUB_RM_RELEASE:-}\" ] && [ ! -e \"${STUB_RM_RELEASE}\" ]; then\n" +
		"    printf 'stand-in rm timed out waiting for its release file\\n' >&2\n" +
		"    exit 1\n" +
		"  fi\n" +
		"fi\n" +
		"exec \"" + real + "\" \"$@\"\n"
	if err := os.WriteFile(filepath.Join(ws.bin, "rm"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}

// writePreTakenStatusFolderWrapper writes a sh wrapper that creates a
// directory matching the status-file prefix for its PID and then execs bash
// with the original arguments, keeping the same PID.
func writePreTakenStatusFolderWrapper(t *testing.T, ws clientStubWorkspace) string {
	t.Helper()
	path := filepath.Join(ws.dir, "pre-taken-status-folder.sh")
	script := "#!/bin/sh\nmkdir \"${TMPDIR}/client-run-request-status.$$.taken\"\nexec bash \"$@\"\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

// writePreTakenStatusFileWrapper writes a sh wrapper that creates a regular
// status file for its PID and then execs bash with the original arguments,
// keeping the same PID.
func writePreTakenStatusFileWrapper(t *testing.T, ws clientStubWorkspace) string {
	t.Helper()
	path := filepath.Join(ws.dir, "pre-taken-status-file.sh")
	script := "#!/bin/sh\n: > \"${TMPDIR}/client-run-request-status.$$.leftover\"\nexec bash \"$@\"\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func removeTakenStatusFolders(t *testing.T, ws clientStubWorkspace) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(ws.dir, "client-run-request-status.*.taken"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range matches {
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
	}
}

func wantInterruptedSubmitSummary(t *testing.T, run clientScriptRun) {
	t.Helper()
	summary := readExecuteLoopSummary(t, run)
	if summary.OK || summary.FailedPhase != "submit" || summary.FailureCategory != readinessCategory || summary.Message != interruptedSubmitMessage || summary.NextStep != interruptedSubmitNextStep() {
		t.Fatalf("summary %+v, want failed submit, category %q, message %q, next step %q", summary, readinessCategory, interruptedSubmitMessage, interruptedSubmitNextStep())
	}
}

type waitingStatusHelperCase struct {
	name                  string
	script                string
	args                  func(t *testing.T, ws clientStubWorkspace) []string
	extra                 func(t *testing.T, ws clientStubWorkspace) map[string]string
	wantCalls             string
	wantInterruptedSubmit bool
}

func waitingStatusHelperCases() []waitingStatusHelperCase {
	return []waitingStatusHelperCase{
		{
			name:   "20_publish",
			script: "scripts/20_publish.sh",
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"PUBLISH_JSON": writeClientRequest(t, ws, "publish.json", `{"artifact_type":"static-script"}`)}
			},
		},
		{
			name:   "30_prepare",
			script: "scripts/30_prepare.sh",
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"PREPARE_JSON": writeClientRequest(t, ws, "prepare.json", `{"invocation":{}}`)}
			},
		},
		{
			name:   "40_submit",
			script: "scripts/40_submit.sh",
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"SUBMIT_JSON": writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`)}
			},
		},
		{
			name:   "50_lifecycle",
			script: "scripts/50_lifecycle.sh",
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"RUN_ID": "run-0123456789abcdef"}
			},
		},
		{
			name:   "60_execute_loop",
			script: "scripts/60_execute_loop.sh",
			args: func(t *testing.T, ws clientStubWorkspace) []string {
				return []string{"--artifact-digest", stubRunDigest, executeLoopSpec(t, t.TempDir(), false)}
			},
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{
					"WORKDIR_BASE":          filepath.Join(ws.dir, "workdirs"),
					"AGS_URL":               "",
					"STUB_STATUS_WAIT_SKIP": "1",
				}
			},
			wantCalls:             "POST /v1/executions:prepare",
			wantInterruptedSubmit: true,
		},
		{
			name:   "70_diagnostics",
			script: "scripts/70_diagnostics.sh",
			args: func(t *testing.T, ws clientStubWorkspace) []string {
				return []string{"--run-id", "run-0123456789abcdef"}
			},
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{}
			},
		},
	}
}

func TestHelpersLeaveNoTemporaryFilesWhenSignalArrivesBeforeRequest(t *testing.T) {
	for _, hc := range waitingStatusHelperCases() {
		hc := hc
		for _, tc := range []struct {
			name   string
			signal syscall.Signal
		}{
			{"SIGINT", syscall.SIGINT},
			{"SIGTERM", syscall.SIGTERM},
			{"SIGHUP", syscall.SIGHUP},
		} {
			tc := tc
			t.Run(hc.name+"_closed_pipe_"+tc.name, func(t *testing.T) {
				t.Parallel()
				ws := newClientStubWorkspace(t)
				installWaitingStatus(t, ws)
				var args []string
				if hc.args != nil {
					args = hc.args(t, ws)
				}
				run := ws.runWithClosedOutputPipeAndSignal(t, "bash", hc.script, args, hc.extra(t, ws),
					"STUB_STATUS_WAIT_MARKER", 0, tc.signal, nil)
				if got := strings.Join(stubCallPaths(run.calls), "\n"); got != hc.wantCalls {
					t.Fatalf("requests\n  %s\nwant\n  %s", got, hc.wantCalls)
				}
				if hc.wantInterruptedSubmit {
					wantInterruptedSubmitSummary(t, run)
				}
				wantNoLeftoverTempFiles(t, ws.dir)
			})
		}
		t.Run(hc.name+"_reader_present", func(t *testing.T) {
			t.Parallel()
			ws := newClientStubWorkspace(t)
			installWaitingStatus(t, ws)
			var args []string
			if hc.args != nil {
				args = hc.args(t, ws)
			}
			run := ws.runUntilRequestAndInterrupt(t, "bash", hc.script, args, hc.extra(t, ws),
				"STUB_STATUS_WAIT_MARKER", syscall.SIGTERM, false, false)
			if got := strings.Join(stubCallPaths(run.calls), "\n"); got != hc.wantCalls {
				t.Fatalf("requests\n  %s\nwant\n  %s", got, hc.wantCalls)
			}
			if hc.wantInterruptedSubmit {
				wantInterruptedSubmitSummary(t, run)
			}
			wantNoLeftoverTempFiles(t, ws.dir)
		})
	}
}

func TestHelpersFinishCleanupWhenSecondSignalArrives(t *testing.T) {
	for _, hc := range waitingStatusHelperCases() {
		hc := hc
		t.Run(hc.name+"_SIGTERM_twice", func(t *testing.T) {
			t.Parallel()
			ws := newClientStubWorkspace(t)
			installWaitingStatus(t, ws)
			var args []string
			if hc.args != nil {
				args = hc.args(t, ws)
			}
			run := ws.runWithWaitingStatusAndTwoSignals(t, "bash", hc.script, args, hc.extra(t, ws),
				syscall.SIGTERM, syscall.SIGTERM)
			if got := strings.Join(stubCallPaths(run.calls), "\n"); got != hc.wantCalls {
				t.Fatalf("requests\n  %s\nwant\n  %s", got, hc.wantCalls)
			}
			if hc.wantInterruptedSubmit {
				wantInterruptedSubmitSummary(t, run)
			}
			wantNoLeftoverTempFiles(t, ws.dir)
		})
	}
	for _, hc := range waitingStatusHelperCases() {
		if hc.name != "40_submit" && hc.name != "60_execute_loop" {
			continue
		}
		hc := hc
		t.Run(hc.name+"_SIGINT_twice", func(t *testing.T) {
			t.Parallel()
			ws := newClientStubWorkspace(t)
			installWaitingStatus(t, ws)
			var args []string
			if hc.args != nil {
				args = hc.args(t, ws)
			}
			run := ws.runWithWaitingStatusAndTwoSignals(t, "bash", hc.script, args, hc.extra(t, ws),
				syscall.SIGINT, syscall.SIGINT)
			if got := strings.Join(stubCallPaths(run.calls), "\n"); got != hc.wantCalls {
				t.Fatalf("requests\n  %s\nwant\n  %s", got, hc.wantCalls)
			}
			if hc.wantInterruptedSubmit {
				wantInterruptedSubmitSummary(t, run)
			}
			wantNoLeftoverTempFiles(t, ws.dir)
		})
	}
}

func TestSubmitRemovesStatusTempFileBeforeRequest(t *testing.T) {
	t.Parallel()
	ws := newClientStubWorkspace(t)
	isolateMktemp(t, ws)
	run := ws.runWithClosedOutputPipeAndSignal(t, "bash", "scripts/40_submit.sh", nil,
		map[string]string{"SUBMIT_JSON": writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`)},
		"STUB_SUBMIT_HANG_MARKER", 0, syscall.SIGTERM, func(t *testing.T) {
			wantNoClientRequestStatusFiles(t, ws.dir)
		})
	if got := strings.Join(stubCallPaths(run.calls), "\n"); got != "POST /v1/executions:submit" {
		t.Fatalf("requests\n  %s\nwant POST /v1/executions:submit", got)
	}
	wantNoLeftoverTempFiles(t, ws.dir)
}

func TestClientHelpersRemoveOnlyOwnRequestStatusFiles(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		env      map[string]string
		wantExit int
	}{
		{"successful request", map[string]string{}, 0},
		{"failed request", map[string]string{"STUB_SUBMIT_CURL_EXIT": "28", "STUB_SUBMIT_STDERR": "curl: (28) Operation timed out\n"}, 28},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ws := newClientStubWorkspace(t)
			isolateMktemp(t, ws)
			wrapper := writePreTakenStatusFileWrapper(t, ws)
			const foreignName = "client-run-request-status.999999.foreign"
			foreignPath := filepath.Join(ws.dir, foreignName)
			if err := os.WriteFile(foreignPath, []byte("another run\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			extra := map[string]string{"SUBMIT_JSON": writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`)}
			for name, value := range tc.env {
				extra[name] = value
			}
			run := ws.run(t, wrapper, "scripts/40_submit.sh", nil, extra)
			if run.exitCode != tc.wantExit {
				t.Fatalf("exit code %d, want %d:\n%s", run.exitCode, tc.wantExit, run.output)
			}
			if got := strings.Join(stubCallPaths(run.calls), "\n"); got != "POST /v1/executions:submit" {
				t.Fatalf("requests\n  %s\nwant POST /v1/executions:submit", got)
			}
			entries, err := os.ReadDir(ws.dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), "tmp.") {
					t.Errorf("left temporary file %s", entry.Name())
				}
				if strings.HasPrefix(entry.Name(), "client-run-request-status.") && entry.Name() != foreignName {
					t.Errorf("left the script's own status file %s", entry.Name())
				}
			}
			content, err := os.ReadFile(foreignPath)
			if err != nil {
				t.Fatalf("another process's status file is gone: %v", err)
			}
			if string(content) != "another run\n" {
				t.Fatalf("another process's status file holds %q, want %q", content, "another run\n")
			}
		})
	}
}

func TestClientHelpersRemoveOwnTemporaryFilesWhenOutputReaderLeaves(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		script    string
		args      func(*testing.T, clientStubWorkspace) []string
		extra     func(*testing.T, clientStubWorkspace) map[string]string
		wantCalls string
	}{
		{
			name:   "20_publish",
			script: "scripts/20_publish.sh",
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"PUBLISH_JSON": writeClientRequest(t, ws, "publish.json", `{"artifact_type":"static-script"}`)}
			},
			wantCalls: "POST /v1/artifacts:publish",
		},
		{
			name:   "30_prepare",
			script: "scripts/30_prepare.sh",
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"PREPARE_JSON": writeClientRequest(t, ws, "prepare.json", `{"invocation":{}}`)}
			},
			wantCalls: "POST /v1/executions:prepare",
		},
		{
			name:   "50_lifecycle",
			script: "scripts/50_lifecycle.sh",
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"RUN_ID": "run-0123456789abcdef"}
			},
			wantCalls: "GET /v1/executions/run-0123456789abcdef/status",
		},
		{
			name:   "70_diagnostics",
			script: "scripts/70_diagnostics.sh",
			args: func(t *testing.T, ws clientStubWorkspace) []string {
				return []string{"--run-id", "run-0123456789abcdef", "--output-dir", filepath.Join(ws.dir, "bundles")}
			},
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{}
			},
			wantCalls: "GET /v1/executions/run-0123456789abcdef/status\nGET /v1/executions/run-0123456789abcdef/logs",
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ws := newClientStubWorkspace(t)
			isolateMktemp(t, ws)
			wrapper := writePreTakenStatusFileWrapper(t, ws)
			var args []string
			if tc.args != nil {
				args = tc.args(t, ws)
			}
			run := ws.runAfterClosingOutputPipeAfterFirstLine(t, wrapper, tc.script, args, tc.extra(t, ws))
			if got := strings.Join(stubCallPaths(run.calls), "\n"); got != tc.wantCalls {
				t.Fatalf("requests\n  %s\nwant\n  %s", got, tc.wantCalls)
			}
			wantNoLeftoverTempFiles(t, ws.dir)
		})
	}
}

func TestClientRunRequestEndsByHUPWhenStatusSetupWaits(t *testing.T) {
	ws := newClientStubWorkspace(t)
	installWaitingStatus(t, ws)
	if err := os.WriteFile(ws.log, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(ws.dir, "status-arrived")
	release := filepath.Join(ws.dir, "status-release")
	outputPath := filepath.Join(ws.dir, "helper-output.txt")
	outputFile, err := os.Create(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", repoPath("scripts/40_submit.sh"))
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = ws.env(map[string]string{
		"SUBMIT_JSON":             writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`),
		"STUB_STATUS_WAIT_MARKER": marker,
		"STUB_STATUS_RELEASE":     release,
	})
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout = outputFile
	cmd.Stderr = outputFile
	if err := cmd.Start(); err != nil {
		outputFile.Close()
		t.Fatalf("start submit helper: %v", err)
	}
	pgid := cmd.Process.Pid
	defer func() {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		_ = outputFile.Close()
	}()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	const limit = 60 * time.Second
	deadline := time.Now().Add(limit)
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("helper ended before status setup waited: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			<-done
			t.Fatalf("status setup did not arrive within %s", limit)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := syscall.Kill(cmd.Process.Pid, syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(release, nil, 0o600); err != nil {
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
		t.Fatalf("helper did not end within %s after SIGHUP", limit)
	}
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		t.Fatalf("helper after SIGHUP: %v", waitErr)
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGHUP {
		t.Fatalf("helper after SIGHUP: exit code %d, wait status %v; want termination by SIGHUP", exitErr.ExitCode(), status)
	}
	wantNoLeftoverTempFiles(t, ws.dir)
}

func TestHelpersIgnoreUnremovableStatusTempEntry(t *testing.T) {
	ws := newClientStubWorkspace(t)
	isolateMktemp(t, ws)
	wrapper := writePreTakenStatusFolderWrapper(t, ws)
	run := ws.run(t, wrapper, "scripts/40_submit.sh", nil,
		map[string]string{"SUBMIT_JSON": writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`)})
	if run.exitCode != 0 {
		t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
	}
	if got := strings.Join(stubCallPaths(run.calls), "\n"); got != "POST /v1/executions:submit" {
		t.Fatalf("requests\n  %s\nwant POST /v1/executions:submit", got)
	}
	for _, want := range []string{"submit: accepted\n", "RUN_ID=run-0123456789abcdef\n"} {
		if !strings.Contains(run.output, want) {
			t.Errorf("output lacks %q:\n%s", want, run.output)
		}
	}
	for _, wrong := range []string{"rm:", "is a directory", "client-run-request-status"} {
		if strings.Contains(strings.ToLower(run.output), strings.ToLower(wrong)) {
			t.Errorf("output contains %q:\n%s", wrong, run.output)
		}
	}
	removeTakenStatusFolders(t, ws)
	wantNoLeftoverTempFiles(t, ws.dir)

	ws60 := newClientStubWorkspace(t)
	isolateMktemp(t, ws60)
	wrapper60 := writePreTakenStatusFolderWrapper(t, ws60)
	spec := executeLoopSpec(t, t.TempDir(), false)
	run60 := ws60.run(t, wrapper60, "scripts/60_execute_loop.sh",
		[]string{"--artifact-digest", stubRunDigest, spec},
		map[string]string{
			"WORKDIR_BASE":       filepath.Join(ws60.dir, "workdirs"),
			"AGS_URL":            "",
			"STUB_SUBMIT_STATUS": "403",
			"STUB_SUBMIT_BODY":   `{"code":"network_access_not_granted","message":"refused"}`,
		})
	if run60.exitCode != 1 {
		t.Fatalf("exit code %d, want 1:\n%s", run60.exitCode, run60.output)
	}
	summary := readExecuteLoopSummary(t, run60)
	if summary.OK || summary.FailedPhase != "submit" || summary.FailureCategory != policyRefusalCategory || summary.Message != "refused" {
		t.Fatalf("summary %+v, want refused submit", summary)
	}
	for _, wrong := range []string{"rm:", "is a directory", "client-run-request-status"} {
		if strings.Contains(strings.ToLower(run60.output), strings.ToLower(wrong)) {
			t.Errorf("output contains %q:\n%s", wrong, run60.output)
		}
	}
	removeTakenStatusFolders(t, ws60)
	wantNoLeftoverTempFiles(t, ws60.dir)
}

// runWithClosedOutputPipeAndSignal starts a client helper with stdout and
// stderr on a pipe, waits for markerEnv's marker to appear, runs afterMarker
// if it is not nil, closes the reading end after delay, sends sig to the
// process group, and checks that the helper ends from that signal. No output
// is read after the pipe closes.
func (ws clientStubWorkspace) runWithClosedOutputPipeAndSignal(t *testing.T, bash string, script string, args []string, extra map[string]string, markerEnv string, delay time.Duration, sig syscall.Signal, afterMarker func(t *testing.T)) clientScriptRun {
	t.Helper()
	if err := os.WriteFile(ws.log, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(ws.dir, "request-arrived")
	if err := os.Remove(marker); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	envExtra := map[string]string{markerEnv: marker}
	for name, value := range extra {
		envExtra[name] = value
	}
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bash, append([]string{repoPath(script)}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = ws.env(envExtra)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout = writeEnd
	cmd.Stderr = writeEnd
	if err := cmd.Start(); err != nil {
		writeEnd.Close()
		readEnd.Close()
		t.Fatalf("start %s: %v", script, err)
	}
	pgid := cmd.Process.Pid
	defer func() {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		_ = readEnd.Close()
		_ = writeEnd.Close()
	}()
	writeEnd.Close()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	const limit = 60 * time.Second
	deadline := time.Now().Add(limit)
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("%s ended before its request arrived: %v", script, err)
		default:
		}
		if time.Now().After(deadline) {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			<-done
			t.Fatalf("%s: request did not arrive within %s", script, limit)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if afterMarker != nil {
		afterMarker(t)
	}
	if delay > 0 {
		time.Sleep(delay)
	}
	if err := readEnd.Close(); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(-pgid, sig); err != nil {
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
		t.Fatalf("%s did not end within %s after %s", script, limit, sig)
	}
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		t.Fatalf("%s after %s: %v", script, sig, waitErr)
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != sig {
		t.Fatalf("%s after %s: exit code %d, wait status %v; want termination by %s", script, sig, exitErr.ExitCode(), status, sig)
	}
	run := clientScriptRun{exitCode: exitErr.ExitCode()}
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

// runWithWaitingStatusAndTwoSignals starts a client helper with the waiting
// status and cleanup rm stand-ins, sends first after the status file removal starts, sends
// second while the exit handler is inside the waiting rm, and checks that the
// helper ends by one of those signals.
func (ws clientStubWorkspace) runWithWaitingStatusAndTwoSignals(
	t *testing.T,
	bash string,
	script string,
	args []string,
	extra map[string]string,
	first syscall.Signal,
	second syscall.Signal,
) clientScriptRun {
	t.Helper()
	if err := os.WriteFile(ws.log, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	statusMarker := filepath.Join(ws.dir, "status-arrived")
	rmMarker := filepath.Join(ws.dir, "rm-arrived")
	rmRelease := filepath.Join(ws.dir, "rm-release")
	for _, path := range []string{statusMarker, rmMarker, rmRelease, filepath.Join(ws.dir, "rm-armed")} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	envExtra := map[string]string{
		"STUB_STATUS_WAIT_MARKER": statusMarker,
		"STUB_RM_WAIT_MARKER":     rmMarker,
		"STUB_RM_RELEASE":         rmRelease,
		"STUB_RM_ARMED":           filepath.Join(ws.dir, "rm-armed"),
	}
	for name, value := range extra {
		envExtra[name] = value
	}
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bash, append([]string{repoPath(script)}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = ws.env(envExtra)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout = writeEnd
	cmd.Stderr = writeEnd
	if err := cmd.Start(); err != nil {
		writeEnd.Close()
		readEnd.Close()
		t.Fatalf("start %s: %v", script, err)
	}
	pgid := cmd.Process.Pid
	defer func() {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		_ = readEnd.Close()
		_ = writeEnd.Close()
	}()
	writeEnd.Close()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	const limit = 60 * time.Second
	waitFor := func(path string, what string) {
		t.Helper()
		deadline := time.Now().Add(limit)
		for {
			if _, err := os.Stat(path); err == nil {
				return
			}
			select {
			case err := <-done:
				t.Fatalf("%s ended before %s: %v", script, what, err)
			default:
			}
			if time.Now().After(deadline) {
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
				<-done
				t.Fatalf("%s: %s did not appear within %s", script, what, limit)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitFor(statusMarker, "the status file removal")
	if err := os.WriteFile(filepath.Join(ws.dir, "rm-armed"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := readEnd.Close(); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(-pgid, first); err != nil {
		t.Fatal(err)
	}
	waitFor(rmMarker, "the exit cleanup rm")
	if err := syscall.Kill(-pgid, second); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if err := os.WriteFile(rmRelease, nil, 0o600); err != nil {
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
		t.Fatalf("%s did not end within %s after two signals", script, limit)
	}
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		t.Fatalf("%s after two signals: %v", script, waitErr)
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || (status.Signal() != first && status.Signal() != second) {
		t.Fatalf("%s after %s and %s: exit code %d, wait status %v; want termination by one of them", script, first, second, exitErr.ExitCode(), status)
	}
	run := clientScriptRun{exitCode: exitErr.ExitCode()}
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

// runAfterClosingOutputPipeAfterFirstLine starts a client helper with its
// output on a pipe, reads one line, closes the reading end without sending
// a signal, and checks that the helper ends on its own within the limit.
func (ws clientStubWorkspace) runAfterClosingOutputPipeAfterFirstLine(t *testing.T, bash string, script string, args []string, extra map[string]string) clientScriptRun {
	t.Helper()
	if err := os.WriteFile(ws.log, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bash, append([]string{repoPath(script)}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = ws.env(extra)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout = writeEnd
	cmd.Stderr = writeEnd
	if err := cmd.Start(); err != nil {
		writeEnd.Close()
		readEnd.Close()
		t.Fatalf("start %s: %v", script, err)
	}
	pgid := cmd.Process.Pid
	defer func() {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		_ = readEnd.Close()
		_ = writeEnd.Close()
	}()
	writeEnd.Close()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	lineCh := make(chan error, 1)
	go func() {
		_, err := bufio.NewReader(readEnd).ReadString('\n')
		lineCh <- err
	}()
	const limit = 60 * time.Second
	select {
	case err := <-lineCh:
		if err != nil {
			t.Fatalf("%s ended before printing a line: %v", script, err)
		}
	case err := <-done:
		t.Fatalf("%s ended before printing a line: %v", script, err)
	case <-time.After(limit):
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		<-done
		t.Fatalf("%s did not print a line within %s", script, limit)
	}
	if err := readEnd.Close(); err != nil {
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
		t.Fatalf("%s did not end within %s after its output reader left", script, limit)
	}
	run := clientScriptRun{}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(waitErr, &exitErr) {
			t.Fatalf("%s after its output reader left: %v", script, waitErr)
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

// runAfterClosingOutputPipeDuringRequest starts a client helper with stdout
// and stderr on a pipe, waits for the stand-in curl to write markerEnv's
// marker while the request is waiting, closes the reading end without sending
// a signal, then writes releaseEnv's release file so the request can finish.
// It checks that the helper ends on its own within the limit.
func (ws clientStubWorkspace) runAfterClosingOutputPipeDuringRequest(t *testing.T, bash string, script string, args []string, extra map[string]string, markerEnv string, releaseEnv string) clientScriptRun {
	t.Helper()
	if err := os.WriteFile(ws.log, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(ws.dir, "request-waiting")
	release := filepath.Join(ws.dir, "request-release")
	for _, path := range []string{marker, release} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	envExtra := map[string]string{markerEnv: marker, releaseEnv: release}
	for name, value := range extra {
		envExtra[name] = value
	}
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bash, append([]string{repoPath(script)}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = ws.env(envExtra)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout = writeEnd
	cmd.Stderr = writeEnd
	if err := cmd.Start(); err != nil {
		writeEnd.Close()
		readEnd.Close()
		t.Fatalf("start %s: %v", script, err)
	}
	pgid := cmd.Process.Pid
	defer func() {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		_ = readEnd.Close()
		_ = writeEnd.Close()
	}()
	writeEnd.Close()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	const limit = 60 * time.Second
	deadline := time.Now().Add(limit)
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("%s ended before its request waited: %v", script, err)
		default:
		}
		if time.Now().After(deadline) {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			<-done
			t.Fatalf("%s: request did not wait within %s", script, limit)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := readEnd.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(release, []byte("release\n"), 0o600); err != nil {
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
		t.Fatalf("%s did not end within %s after its output reader left", script, limit)
	}
	run := clientScriptRun{}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(waitErr, &exitErr) {
			t.Fatalf("%s after its output reader left: %v", script, waitErr)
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

// runWithClosedOutputFromStart starts a client helper with stdout and stderr
// on a pipe whose reading end is closed before the helper starts.
func (ws clientStubWorkspace) runWithClosedOutputFromStart(t *testing.T, bash string, script string, args []string, extra map[string]string) clientScriptRun {
	t.Helper()
	if err := os.WriteFile(ws.log, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := readEnd.Close(); err != nil {
		writeEnd.Close()
		t.Fatal(err)
	}
	cmd := exec.Command(bash, append([]string{repoPath(script)}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = ws.env(extra)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout = writeEnd
	cmd.Stderr = writeEnd
	if err := cmd.Start(); err != nil {
		writeEnd.Close()
		t.Fatalf("start %s: %v", script, err)
	}
	pgid := cmd.Process.Pid
	if err := writeEnd.Close(); err != nil {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		t.Fatal(err)
	}
	defer func() {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	}()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	const limit = 60 * time.Second
	var waitErr error
	timer := time.NewTimer(limit)
	select {
	case waitErr = <-done:
		timer.Stop()
	case <-timer.C:
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		<-done
		t.Fatalf("%s did not end within %s after its output reader was gone", script, limit)
	}
	run := clientScriptRun{}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(waitErr, &exitErr) {
			t.Fatalf("%s: %v", script, waitErr)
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

// pauseBeforeScriptCommand returns a BASH_ENV file with which bash pauses
// the script just before the first command whose text starts with prefix,
// until the test writes the release file.
func pauseBeforeScriptCommand(t *testing.T, ws clientStubWorkspace, prefix string) string {
	t.Helper()
	entered := filepath.Join(ws.dir, "pause-entered")
	release := filepath.Join(ws.dir, "pause-release")
	script := fmt.Sprintf(`set -T
pause_before_command() {
  if [[ "$1" == "${STUB_PAUSE_BEFORE}"* && ! -e %[1]q ]]; then
    : > %[1]q
    start=$SECONDS
    while [ ! -e %[2]q ] && (( SECONDS - start < 110 )); do sleep 0.05; done
    if [ ! -e %[2]q ]; then
      printf 'stand-in bash pause timed out waiting for its release file\n' >&2
      exit 1
    fi
  fi
  return 0
}
trap 'pause_before_command "${BASH_COMMAND}"' DEBUG
`, entered, release)
	path := filepath.Join(ws.dir, "pause-before-command.sh")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// runAfterClosingOutputPipeBeforeCommand starts a client helper with its
// output on a pipe, pauses it just before the command whose text starts with
// prefix, closes the reading end, releases the command, and checks that the
// helper ends on its own within the limit.
func (ws clientStubWorkspace) runAfterClosingOutputPipeBeforeCommand(
	t *testing.T,
	bash string,
	script string,
	args []string,
	extra map[string]string,
	prefix string,
) clientScriptRun {
	t.Helper()
	if err := os.WriteFile(ws.log, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	entered := filepath.Join(ws.dir, "pause-entered")
	release := filepath.Join(ws.dir, "pause-release")
	for _, path := range []string{entered, release} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	envExtra := map[string]string{
		"STUB_PAUSE_BEFORE": prefix,
		"BASH_ENV":          pauseBeforeScriptCommand(t, ws, prefix),
	}
	for name, value := range extra {
		envExtra[name] = value
	}
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bash, append([]string{repoPath(script)}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = ws.env(envExtra)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout = writeEnd
	cmd.Stderr = writeEnd
	if err := cmd.Start(); err != nil {
		writeEnd.Close()
		readEnd.Close()
		t.Fatalf("start %s: %v", script, err)
	}
	pgid := cmd.Process.Pid
	defer func() {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		_ = readEnd.Close()
		_ = writeEnd.Close()
	}()
	writeEnd.Close()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	const limit = 60 * time.Second
	deadline := time.Now().Add(limit)
	for {
		if _, err := os.Stat(entered); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("%s ended before the paused command: %v", script, err)
		default:
		}
		if time.Now().After(deadline) {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			<-done
			t.Fatalf("%s did not reach command %q within %s", script, prefix, limit)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := readEnd.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(release, []byte("release\n"), 0o600); err != nil {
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
		t.Fatalf("%s did not end within %s after its output reader left", script, limit)
	}
	run := clientScriptRun{}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(waitErr, &exitErr) {
			t.Fatalf("%s after its output reader left: %v", script, waitErr)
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

func TestSubmitScriptsFinishCleanupWhenOutputPipeIsClosed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		signal syscall.Signal
	}{
		{"SIGINT", syscall.SIGINT},
		{"SIGTERM", syscall.SIGTERM},
		{"SIGHUP", syscall.SIGHUP},
	} {
		tc := tc
		t.Run("40_submit_"+tc.name, func(t *testing.T) {
			for try := 0; try < 6; try++ {
				try := try
				t.Run("try_"+strconv.Itoa(try), func(t *testing.T) {
					t.Parallel()
					ws := newClientStubWorkspace(t)
					isolateMktemp(t, ws)
					run := ws.runWithClosedOutputPipeAndSignal(t, "bash", "scripts/40_submit.sh", nil,
						map[string]string{"SUBMIT_JSON": writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`)},
						"STUB_SUBMIT_HANG_MARKER", 0, tc.signal, nil)
					if got := strings.Join(stubCallPaths(run.calls), "\n"); got != "POST /v1/executions:submit" {
						t.Fatalf("requests\n  %s\nwant POST /v1/executions:submit", got)
					}
					wantNoLeftoverTempFiles(t, ws.dir)
				})
			}
		})
		t.Run("60_execute_loop_"+tc.name, func(t *testing.T) {
			for try := 0; try < 6; try++ {
				try := try
				t.Run("try_"+strconv.Itoa(try), func(t *testing.T) {
					t.Parallel()
					ws := newClientStubWorkspace(t)
					isolateMktemp(t, ws)
					spec := executeLoopSpec(t, t.TempDir(), false)
					run := ws.runWithClosedOutputPipeAndSignal(t, "bash", "scripts/60_execute_loop.sh",
						[]string{"--artifact-digest", stubRunDigest, spec},
						map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": ""},
						"STUB_SUBMIT_HANG_MARKER", 0, tc.signal, nil)
					if got, want := strings.Join(stubCallPaths(run.calls), "\n"), "POST /v1/executions:prepare\nPOST /v1/executions:submit"; got != want {
						t.Fatalf("requests\n  %s\nwant\n  %s", got, want)
					}
					wantInterruptedSubmitSummary(t, run)
					wantNoLeftoverTempFiles(t, ws.dir)
				})
			}
		})
	}
}

func TestExecuteLoopWritesSummaryWhenSignalArrivesDuringStatusSleep(t *testing.T) {
	for try := 0; try < 6; try++ {
		try := try
		t.Run("try_"+strconv.Itoa(try), func(t *testing.T) {
			t.Parallel()
			ws := newClientStubWorkspace(t)
			isolateMktemp(t, ws)
			spec := executeLoopSpec(t, t.TempDir(), false)
			run := ws.runWithClosedOutputPipeAndSignal(t, "bash", "scripts/60_execute_loop.sh",
				[]string{"--artifact-digest", stubRunDigest, spec},
				map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": ""},
				"STUB_STATUS_SUBMITTED_MARKER", time.Second, syscall.SIGTERM, nil)
			if got, want := strings.Join(stubCallPaths(run.calls), "\n"), "POST /v1/executions:prepare\nPOST /v1/executions:submit\nGET /v1/executions/run-0123456789abcdef/status"; got != want {
				t.Fatalf("requests\n  %s\nwant\n  %s", got, want)
			}
			summary := readExecuteLoopSummary(t, run)
			if summary.Message == interruptedSubmitMessage || strings.Contains(summary.NextStep, "No answer to submit arrived") {
				t.Fatalf("summary during status sleep reports an interrupted submit: %+v", summary)
			}
			wantNoLeftoverTempFiles(t, ws.dir)
		})
	}
}

func TestExecuteLoopEndsWhenOutputReaderLeavesAfterFirstLine(t *testing.T) {
	ws := newClientStubWorkspace(t)
	isolateMktemp(t, ws)
	spec := executeLoopSpec(t, t.TempDir(), false)
	run := ws.runAfterClosingOutputPipeAfterFirstLine(t, "bash", "scripts/60_execute_loop.sh",
		[]string{"--artifact-digest", stubRunDigest, spec},
		map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": ""})
	if run.exitCode != 1 {
		t.Fatalf("exit code %d, want 1 without termination by SIGPIPE", run.exitCode)
	}
	summary := readExecuteLoopSummary(t, run)
	if summary.Message == interruptedSubmitMessage {
		t.Fatalf("summary after the reader left reports an interrupted submit: %+v", summary)
	}
	if summary.OK || !strings.Contains(summary.Message, "output could not be written") {
		t.Fatalf("summary %+v, want a failure saying the output could not be written", summary)
	}
	switch summary.FailedPhase {
	case "publish", "prepare", "submit", "execution", "result":
	default:
		t.Fatalf("summary %+v, want the phase the loop was in", summary)
	}
	if summary.FailureCategory == inputCategory || strings.Contains(summary.NextStep, "Check request JSON") {
		t.Fatalf("summary %+v files a closed output reader as invalid input", summary)
	}
	wantNoLeftoverTempFiles(t, ws.dir)
}

func executeLoopSummaryJSON(t *testing.T, run clientScriptRun) map[string]any {
	t.Helper()
	if len(run.workdirs) != 1 {
		t.Fatalf("expected one workdir, found %v", run.workdirs)
	}
	body, err := os.ReadFile(filepath.Join(run.workdirs[0], "summary.json"))
	if err != nil {
		t.Fatalf("read summary: %v", err)
	}
	var fields map[string]any
	if err := json.Unmarshal(body, &fields); err != nil {
		t.Fatalf("decode summary %s: %v", body, err)
	}
	return fields
}

func TestExecuteLoopWritesSameFailureSummaryWithoutOutputReader(t *testing.T) {
	for _, tc := range []struct {
		name       string
		env        map[string]string
		markerEnv  string
		releaseEnv string
		wantPhase  string
	}{
		{
			name:       "submit without an answer",
			env:        map[string]string{"STUB_SUBMIT_CURL_EXIT": "28", "STUB_SUBMIT_STDERR": "Operation timed out after 300 seconds\n"},
			markerEnv:  "STUB_SUBMIT_WAIT_MARKER",
			releaseEnv: "STUB_SUBMIT_WAIT_RELEASE",
			wantPhase:  "submit",
		},
		{
			name:       "submit refused with an HTTP error",
			env:        map[string]string{"STUB_SUBMIT_STATUS": "503", "STUB_SUBMIT_BODY": `{"success":false,"error":"execution submission failed","code":"submission_failed"}`},
			markerEnv:  "STUB_SUBMIT_WAIT_MARKER",
			releaseEnv: "STUB_SUBMIT_WAIT_RELEASE",
			wantPhase:  "submit",
		},
		{
			name:       "status refused with an HTTP error",
			env:        map[string]string{"STUB_STATUS_STATUS": "503", "STUB_STATUS_BODY": `{"success":false,"error":"execution status unavailable","code":"execution_runtime_unavailable"}`},
			markerEnv:  "STUB_STATUS_WAIT_MARKER",
			releaseEnv: "STUB_STATUS_WAIT_RELEASE",
			wantPhase:  "execution",
		},
		{
			name:       "submit answer refused by the script",
			env:        map[string]string{"STUB_SUBMIT_STATUS": "202", "STUB_SUBMIT_BODY": `{"status":"submitted"}`},
			markerEnv:  "STUB_SUBMIT_WAIT_MARKER",
			releaseEnv: "STUB_SUBMIT_WAIT_RELEASE",
			wantPhase:  "submit",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			isolateMktemp(t, ws)
			spec := executeLoopSpec(t, t.TempDir(), false)
			readerEnv := map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "reader-workdirs"), "AGS_URL": ""}
			closedEnv := map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "closed-workdirs"), "AGS_URL": ""}
			for name, value := range tc.env {
				readerEnv[name] = value
				closedEnv[name] = value
			}
			reader := ws.run(t, "bash", "scripts/60_execute_loop.sh",
				[]string{"--artifact-digest", stubRunDigest, spec}, readerEnv)
			closed := ws.runAfterClosingOutputPipeDuringRequest(t, "bash", "scripts/60_execute_loop.sh",
				[]string{"--artifact-digest", stubRunDigest, spec}, closedEnv, tc.markerEnv, tc.releaseEnv)
			if reader.exitCode != 1 || closed.exitCode != reader.exitCode {
				t.Fatalf("exit codes: with a reader %d, without one %d; want 1 and 1", reader.exitCode, closed.exitCode)
			}
			if got, want := strings.Join(stubCallPaths(closed.calls), "\n"), strings.Join(stubCallPaths(reader.calls), "\n"); got != want {
				t.Fatalf("requests without a reader\n  %s\nwith a reader\n  %s", got, want)
			}
			readerSummary := readExecuteLoopSummary(t, reader)
			closedSummary := readExecuteLoopSummary(t, closed)
			if readerSummary.FailedPhase != tc.wantPhase || closedSummary.FailedPhase != tc.wantPhase {
				t.Fatalf("failed phases: with a reader %q, without one %q; want %q", readerSummary.FailedPhase, closedSummary.FailedPhase, tc.wantPhase)
			}
			readerFields := executeLoopSummaryJSON(t, reader)
			closedFields := executeLoopSummaryJSON(t, closed)
			for _, field := range []string{"ok", "failed_phase", "failure_category", "message", "error_code", "http_status", "next_step"} {
				if !reflect.DeepEqual(closedFields[field], readerFields[field]) {
					t.Errorf("summary %s without a reader = %#v, with a reader = %#v", field, closedFields[field], readerFields[field])
				}
			}
			wantNoLeftoverTempFiles(t, ws.dir)
		})
	}
}

func TestExecuteLoopKeepsSummaryWithoutOutputReaderWhenLogsAreGone(t *testing.T) {
	for _, tc := range []struct {
		name           string
		exitCode       string
		wantReaderExit int
		wantOK         bool
		wantMessage    string
	}{
		{
			name:           "exit 0",
			wantReaderExit: 0,
			wantOK:         true,
			wantMessage:    "execution completed successfully",
		},
		{
			name:           "exit 7",
			exitCode:       "7",
			wantReaderExit: 1,
			wantOK:         false,
			wantMessage:    "terminal exit code is 7",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			isolateMktemp(t, ws)
			spec := executeLoopSpec(t, t.TempDir(), false)
			common := map[string]string{
				"AGS_URL":               "",
				"POLL_INTERVAL_SECONDS": "1",
				"STUB_LOGS_STATUS":      "409",
				"STUB_LOGS_BODY":        `{"success":false,"error":"execution logs are not available","code":"logs_unavailable"}`,
			}
			if tc.exitCode != "" {
				common["STUB_STATUS_STATUS"] = "200"
				common["STUB_STATUS_BODY"] = `{"status":"terminal","terminal":true,"exit_code":` + tc.exitCode + `}`
			}
			readerEnv := map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "reader-workdirs")}
			closedEnv := map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "closed-workdirs")}
			for name, value := range common {
				readerEnv[name] = value
				closedEnv[name] = value
			}
			args := []string{"--artifact-digest", stubRunDigest, spec}
			reader := ws.run(t, "bash", "scripts/60_execute_loop.sh", args, readerEnv)
			closed := ws.runAfterClosingOutputPipeDuringRequest(t, "bash", "scripts/60_execute_loop.sh", args, closedEnv,
				"STUB_STATUS_WAIT_MARKER", "STUB_STATUS_WAIT_RELEASE")
			if reader.exitCode != tc.wantReaderExit {
				t.Fatalf("reader exit code %d, want %d:\n%s", reader.exitCode, tc.wantReaderExit, reader.output)
			}
			readerSummary := readExecuteLoopSummary(t, reader)
			if readerSummary.OK != tc.wantOK || readerSummary.Message != tc.wantMessage {
				t.Fatalf("reader summary %+v, want ok %v and message %q", readerSummary, tc.wantOK, tc.wantMessage)
			}
			readerFields := executeLoopSummaryJSON(t, reader)
			closedFields := executeLoopSummaryJSON(t, closed)
			for _, field := range []string{"ok", "failed_phase", "failure_category", "message", "error_code", "http_status", "next_step"} {
				if !reflect.DeepEqual(closedFields[field], readerFields[field]) {
					t.Errorf("summary %s without a reader = %#v, with a reader = %#v", field, closedFields[field], readerFields[field])
				}
			}
			wantNoLeftoverTempFiles(t, ws.dir)
		})
	}
}

func TestExecuteLoopProgressOutputFailureKeepsThePhase(t *testing.T) {
	checkPhase := func(t *testing.T, run clientScriptRun, phase string) {
		t.Helper()
		if run.exitCode != 1 {
			t.Fatalf("exit code %d, want 1", run.exitCode)
		}
		summary := readExecuteLoopSummary(t, run)
		wantNext := "Restore the script's output reader and retry " + phase + "."
		if summary.OK ||
			summary.FailedPhase != phase ||
			summary.FailureCategory != "output write failure" ||
			summary.Message != "progress output could not be written" ||
			summary.NextStep != wantNext {
			t.Fatalf("summary %+v, want output write failure at phase %q with next step %q", summary, phase, wantNext)
		}
		for _, wrong := range []string{"ES accepted the submit", "run goes on", "Check request JSON"} {
			if strings.Contains(summary.NextStep, wrong) {
				t.Errorf("next step before submit contains %q: %s", wrong, summary.NextStep)
			}
		}
	}

	t.Run("reader gone before start", func(t *testing.T) {
		ws := newEndedRunStubWorkspace(t)
		spec := executeLoopSpec(t, t.TempDir(), false)
		run := ws.runWithClosedOutputFromStart(t, "bash", "scripts/60_execute_loop.sh",
			[]string{"--artifact-digest", stubRunDigest, spec},
			map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": ""})
		if len(run.calls) != 0 {
			t.Fatalf("requests %v, want none before the first progress line", stubCallPaths(run.calls))
		}
		checkPhase(t, run, "publish")
	})

	t.Run("reader gone before publish skipped", func(t *testing.T) {
		ws := newEndedRunStubWorkspace(t)
		spec := executeLoopSpec(t, t.TempDir(), false)
		run := ws.runAfterClosingOutputPipeBeforeCommand(t, "bash", "scripts/60_execute_loop.sh",
			[]string{"--artifact-digest", stubRunDigest, spec},
			map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": ""},
			`ARTIFACT_DIGEST="${`)
		if len(run.calls) != 0 {
			t.Fatalf("requests %v, want none before the publish skipped line", stubCallPaths(run.calls))
		}
		checkPhase(t, run, "publish")
	})

	t.Run("reader gone during publish request", func(t *testing.T) {
		ws := newEndedRunStubWorkspace(t)
		spec := executeLoopSpec(t, t.TempDir(), true)
		run := ws.runAfterClosingOutputPipeDuringRequest(t, "bash", "scripts/60_execute_loop.sh",
			[]string{spec},
			map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs")},
			"STUB_PUBLISH_WAIT_MARKER", "STUB_PUBLISH_WAIT_RELEASE")
		if got, want := strings.Join(stubCallPaths(run.calls), "\n"), "POST /v1/artifacts:publish"; got != want {
			t.Fatalf("requests\n  %s\nwant\n  %s", got, want)
		}
		checkPhase(t, run, "publish")
	})

	t.Run("reader gone during prepare request", func(t *testing.T) {
		ws := newEndedRunStubWorkspace(t)
		spec := executeLoopSpec(t, t.TempDir(), false)
		run := ws.runAfterClosingOutputPipeDuringRequest(t, "bash", "scripts/60_execute_loop.sh",
			[]string{"--artifact-digest", stubRunDigest, spec},
			map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": ""},
			"STUB_PREPARE_WAIT_MARKER", "STUB_PREPARE_WAIT_RELEASE")
		if got, want := strings.Join(stubCallPaths(run.calls), "\n"), "POST /v1/executions:prepare"; got != want {
			t.Fatalf("requests\n  %s\nwant\n  %s", got, want)
		}
		checkPhase(t, run, "prepare")
	})
}

func TestExecuteLoopReportsOutputFailureWhenSubmitIsAccepted(t *testing.T) {
	ws := newClientStubWorkspace(t)
	isolateMktemp(t, ws)
	spec := executeLoopSpec(t, t.TempDir(), false)
	run := ws.runAfterClosingOutputPipeDuringRequest(t, "/bin/bash", "scripts/60_execute_loop.sh",
		[]string{"--artifact-digest", stubRunDigest, spec},
		map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": ""},
		"STUB_SUBMIT_WAIT_MARKER", "STUB_SUBMIT_WAIT_RELEASE")
	if run.exitCode != 1 {
		t.Fatalf("exit code %d, want 1 without termination by SIGPIPE", run.exitCode)
	}
	if got, want := strings.Join(stubCallPaths(run.calls), "\n"), "POST /v1/executions:prepare\nPOST /v1/executions:submit"; got != want {
		t.Fatalf("requests\n  %s\nwant\n  %s", got, want)
	}
	summary := readExecuteLoopSummary(t, run)
	if summary.OK || summary.FailedPhase != "submit" || !strings.Contains(summary.Message, "output could not be written") {
		t.Fatalf("summary %+v, want failed submit saying the output could not be written", summary)
	}
	if summary.FailureCategory == inputCategory || strings.Contains(summary.NextStep, "Check request JSON") {
		t.Fatalf("summary %+v files a closed output reader as invalid input", summary)
	}
	if summary.RunID != "run-0123456789abcdef" {
		t.Fatalf("summary run_id %q, want run-0123456789abcdef", summary.RunID)
	}
	wantNext := stoppedAfterAcceptedNextStep("run-0123456789abcdef")
	if summary.NextStep != wantNext {
		t.Errorf("next step %q, want %q", summary.NextStep, wantNext)
	}
	wantNoLeftoverTempFiles(t, ws.dir)
}

func TestExecuteLoopWritesOKSummaryWhenOutputReaderLeavesAtTheEnd(t *testing.T) {
	ws := newClientStubWorkspace(t)
	isolateMktemp(t, ws)
	spec := executeLoopSpec(t, t.TempDir(), false)
	run := ws.runAfterClosingOutputPipeDuringRequest(t, "bash", "scripts/60_execute_loop.sh",
		[]string{"--artifact-digest", stubRunDigest, spec},
		map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": ""},
		"STUB_LOGS_WAIT_MARKER", "STUB_LOGS_WAIT_RELEASE")
	if run.exitCode != 1 {
		t.Fatalf("exit code %d, want 1 without termination by SIGPIPE", run.exitCode)
	}
	if got, want := strings.Join(stubCallPaths(run.calls), "\n"), "POST /v1/executions:prepare\nPOST /v1/executions:submit\nGET /v1/executions/run-0123456789abcdef/status\nGET /v1/executions/run-0123456789abcdef/logs"; got != want {
		t.Fatalf("requests\n  %s\nwant\n  %s", got, want)
	}
	summary := readExecuteLoopSummary(t, run)
	if !summary.OK || summary.FailedPhase != "" || summary.FailureCategory != "" || summary.Message != "execution completed successfully" {
		t.Fatalf("summary %+v, want ok true with no failure", summary)
	}
	if summary.RunID != "run-0123456789abcdef" {
		t.Fatalf("summary run_id %q, want run-0123456789abcdef", summary.RunID)
	}
	wantNoLeftoverTempFiles(t, ws.dir)
}

func TestSubmitEndsWhenOutputReaderLeavesAfterFirstLine(t *testing.T) {
	ws := newClientStubWorkspace(t)
	isolateMktemp(t, ws)
	run := ws.runAfterClosingOutputPipeAfterFirstLine(t, "bash", "scripts/40_submit.sh", nil,
		map[string]string{"SUBMIT_JSON": writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`)})
	if run.exitCode != 1 {
		t.Fatalf("exit code %d, want 1 without termination by SIGPIPE", run.exitCode)
	}
	if got := strings.Join(stubCallPaths(run.calls), "\n"); got != "POST /v1/executions:submit" {
		t.Fatalf("requests\n  %s\nwant POST /v1/executions:submit", got)
	}
	wantNoLeftoverTempFiles(t, ws.dir)
}

func TestSubmitScriptsReportAnInterruptedSubmit(t *testing.T) {
	for _, tc := range []struct {
		name   string
		signal syscall.Signal
	}{
		{"SIGINT", syscall.SIGINT},
		{"SIGTERM", syscall.SIGTERM},
	} {
		t.Run("40_submit_"+tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			isolateMktemp(t, ws)
			run := ws.runUntilRequestAndInterrupt(t, "bash", "scripts/40_submit.sh", nil,
				map[string]string{"SUBMIT_JSON": writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`)},
				"STUB_SUBMIT_HANG_MARKER", tc.signal, false, false)
			if got := strings.Join(stubCallPaths(run.calls), "\n"); got != "POST /v1/executions:submit" {
				t.Fatalf("requests\n  %s\nwant POST /v1/executions:submit\n%s", got, run.output)
			}
			wantInterruptedSubmitOutput(t, run)
			wantNoLeftoverTempFiles(t, ws.dir)
		})
		t.Run("60_execute_loop_"+tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			spec := executeLoopSpec(t, t.TempDir(), false)
			run := ws.runUntilRequestAndInterrupt(t, "bash", "scripts/60_execute_loop.sh",
				[]string{"--artifact-digest", stubRunDigest, spec},
				map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": ""},
				"STUB_SUBMIT_HANG_MARKER", tc.signal, false, false)
			if got, want := strings.Join(stubCallPaths(run.calls), "\n"), "POST /v1/executions:prepare\nPOST /v1/executions:submit"; got != want {
				t.Fatalf("requests\n  %s\nwant\n  %s\n%s", got, want, run.output)
			}
			wantInterruptedSubmitSummary(t, run)
			wantInterruptedSubmitOutput(t, run)
		})
	}
}

// SIGTERM sent to the script's process alone ends curl with the script; the
// SIGINT-alone cases are exercised with delayed answers below.
func TestSubmitScriptsReportAnInterruptedSubmitToScriptAlone(t *testing.T) {
	t.Run("40_submit_SIGTERM", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		isolateMktemp(t, ws)
		run := ws.runUntilRequestAndInterrupt(t, "bash", "scripts/40_submit.sh", nil,
			map[string]string{"SUBMIT_JSON": writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`)},
			"STUB_SUBMIT_HANG_MARKER", syscall.SIGTERM, true, false)
		if got := strings.Join(stubCallPaths(run.calls), "\n"); got != "POST /v1/executions:submit" {
			t.Fatalf("requests\n  %s\nwant POST /v1/executions:submit\n%s", got, run.output)
		}
		wantInterruptedSubmitOutput(t, run)
		wantNoLeftoverTempFiles(t, ws.dir)
	})
	t.Run("60_execute_loop_SIGTERM", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		spec := executeLoopSpec(t, t.TempDir(), false)
		run := ws.runUntilRequestAndInterrupt(t, "bash", "scripts/60_execute_loop.sh",
			[]string{"--artifact-digest", stubRunDigest, spec},
			map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": ""},
			"STUB_SUBMIT_HANG_MARKER", syscall.SIGTERM, true, false)
		if got, want := strings.Join(stubCallPaths(run.calls), "\n"), "POST /v1/executions:prepare\nPOST /v1/executions:submit"; got != want {
			t.Fatalf("requests\n  %s\nwant\n  %s\n%s", got, want, run.output)
		}
		wantInterruptedSubmitSummary(t, run)
		wantInterruptedSubmitOutput(t, run)
	})
}

func TestSubmitHelpersHonorSIGINTToScriptAloneDuringRequest(t *testing.T) {
	t.Run("60_execute_loop_prepare", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		spec := executeLoopSpec(t, t.TempDir(), false)
		run := ws.runUntilRequestAndInterrupt(t, "bash", "scripts/60_execute_loop.sh",
			[]string{"--artifact-digest", stubRunDigest, spec},
			map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": ""},
			"STUB_PREPARE_DELAY_MARKER", syscall.SIGINT, true, false)
		if got := strings.Join(stubCallPaths(run.calls), "\n"); got != "POST /v1/executions:prepare" {
			t.Fatalf("requests\n  %s\nwant only POST /v1/executions:prepare\n%s", got, run.output)
		}
		summary := readExecuteLoopSummary(t, run)
		if summary.OK ||
			summary.FailedPhase != "prepare" ||
			summary.FailureCategory != readinessCategory ||
			summary.Message != stoppedBeforeSubmitMessage("prepare") ||
			summary.NextStep != stoppedBeforeSubmitNextStep() ||
			summary.RunID != "" ||
			summary.ErrorCode != "" ||
			summary.HTTPStatus != nil ||
			strings.Contains(summary.NextStep, "ES accepted the submit") {
			t.Fatalf("summary %+v before the run ID is known does not match a stop during prepare", summary)
		}
		wantReport := "prepare: failed\nfailure category: " + readinessCategory + "\n" +
			"message: " + stoppedBeforeSubmitMessage("prepare") + "\nnext: " + stoppedBeforeSubmitNextStep() + "\n"
		if got := strings.Count(run.output, "prepare: failed\n"); got != 1 {
			t.Errorf("%d stopped-during-prepare reports, want 1:\n%s", got, run.output)
		}
		if !strings.Contains(run.output, wantReport) {
			t.Errorf("output lacks the stopped-during-prepare report\n%s\ngot:\n%s", wantReport, run.output)
		}
		for _, wrong := range []string{"execution loop failed", "Check request JSON", "Publish under a new intent digest", "the operator"} {
			if strings.Contains(run.output, wrong) {
				t.Errorf("stopped-during-prepare output contains %q:\n%s", wrong, run.output)
			}
		}
	})
	t.Run("40_submit_submit", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		isolateMktemp(t, ws)
		run := ws.runUntilRequestAndInterrupt(t, "bash", "scripts/40_submit.sh", nil,
			map[string]string{"SUBMIT_JSON": writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`)},
			"STUB_SUBMIT_DELAY_MARKER", syscall.SIGINT, true, false)
		if got := strings.Join(stubCallPaths(run.calls), "\n"); got != "POST /v1/executions:submit" {
			t.Fatalf("requests\n  %s\nwant POST /v1/executions:submit\n%s", got, run.output)
		}
		wantAcceptedRunFollowUp(t, run.output, "run-0123456789abcdef")
		wantNoLeftoverTempFiles(t, ws.dir)
	})
	t.Run("60_execute_loop_submit", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		spec := executeLoopSpec(t, t.TempDir(), false)
		run := ws.runUntilRequestAndInterrupt(t, "bash", "scripts/60_execute_loop.sh",
			[]string{"--artifact-digest", stubRunDigest, spec},
			map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": ""},
			"STUB_SUBMIT_DELAY_MARKER", syscall.SIGINT, true, false)
		wantRequests := "POST /v1/executions:prepare\nPOST /v1/executions:submit"
		if got := strings.Join(stubCallPaths(run.calls), "\n"); got != wantRequests {
			t.Fatalf("requests\n  %s\nwant\n  %s\n%s", got, wantRequests, run.output)
		}
		const runID = "run-0123456789abcdef"
		summary := readExecuteLoopSummary(t, run)
		wantNext := stoppedAfterAcceptedNextStep(runID)
		if summary.OK ||
			summary.FailedPhase != "execution" ||
			summary.FailureCategory != endedRunExecutionFailureCategory ||
			summary.Message != stoppedAfterAcceptedMessage ||
			summary.NextStep != wantNext ||
			summary.RunID != runID {
			t.Fatalf("summary %+v, want a loop stopped after acceptance with next %q:\n%s", summary, wantNext, run.output)
		}
		if summary.HTTPStatus != nil || summary.ErrorCode != "" {
			t.Errorf("summary %+v, want no HTTP status or error code from the interrupted submit", summary)
		}
		wantReport := "execution loop: stopped\nfailure category: " + endedRunExecutionFailureCategory + "\n" +
			"message: " + stoppedAfterAcceptedMessage + "\nnext: " + wantNext + "\n"
		if got := strings.Count(run.output, "execution loop: stopped\n"); got != 1 {
			t.Errorf("%d execution failure reports, want 1:\n%s", got, run.output)
		}
		if !strings.Contains(run.output, wantReport) {
			t.Errorf("output lacks the stopped-after-acceptance report\n%s\ngot:\n%s", wantReport, run.output)
		}
		for _, wrong := range []string{"submit: failed", interruptedSubmitMessage, "may have started this run", "Do not submit again yet"} {
			if strings.Contains(run.output, wrong) {
				t.Errorf("output contains %q after acceptance:\n%s", wrong, run.output)
			}
		}
	})
}

func TestSubmitHelpersTreatAnEmptyStatusAsAnUnconfirmedAnswer(t *testing.T) {
	const partialAnswerAdvice = "The answer to submit did not arrive in full or could not be saved, so ES may have started this run. Do not submit again yet: that can start a second run. Ask the operator to check Nomad for a new exec-run-... job first."
	wantNext := partialAnswerAdvice + clientFailureAdviceEnd("readiness")
	t.Run("40_submit", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		run := ws.run(t, "bash", "scripts/40_submit.sh", nil, map[string]string{
			"SUBMIT_JSON":           writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`),
			"STUB_SUBMIT_CURL_EXIT": "0",
		})
		if run.exitCode != 23 {
			t.Fatalf("exit code %d, want 23:\n%s", run.exitCode, run.output)
		}
		if got := strings.Join(stubCallPaths(run.calls), "\n"); got != "POST /v1/executions:submit" {
			t.Fatalf("requests\n  %s\nwant POST /v1/executions:submit\n%s", got, run.output)
		}
		if next := clientFailureNextStep(t, run.output); !strings.Contains(next, partialAnswerAdvice) || strings.Contains(next, "before retrying submit") {
			t.Fatalf("next step does not take the may-have-started path: %s", next)
		}
	})
	t.Run("60_execute_loop", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		spec := executeLoopSpec(t, t.TempDir(), false)
		run := ws.run(t, "bash", "scripts/60_execute_loop.sh",
			[]string{"--artifact-digest", stubRunDigest, spec},
			map[string]string{
				"WORKDIR_BASE":          filepath.Join(ws.dir, "workdirs"),
				"AGS_URL":               "",
				"STUB_SUBMIT_CURL_EXIT": "0",
			})
		if run.exitCode != 1 {
			t.Fatalf("exit code %d, want 1:\n%s", run.exitCode, run.output)
		}
		if got, want := strings.Join(stubCallPaths(run.calls), "\n"), "POST /v1/executions:prepare\nPOST /v1/executions:submit"; got != want {
			t.Fatalf("requests\n  %s\nwant\n  %s\n%s", got, want, run.output)
		}
		summary := readExecuteLoopSummary(t, run)
		if summary.OK || summary.FailedPhase != "submit" || summary.FailureCategory != readinessCategory || summary.NextStep != wantNext {
			t.Fatalf("summary %+v, want failed submit on the may-have-started path", summary)
		}
		if !strings.Contains(run.output, "next: "+wantNext+"\n") || strings.Contains(run.output, "before retrying submit") {
			t.Fatalf("output does not take the may-have-started path:\n%s", run.output)
		}
	})
}

func TestSubmitFailureBeforeAnAnswerKeepsAnOlderSavedAnswer(t *testing.T) {
	const olderAnswer = `{"run_id":"run-fedcba9876543210"}`
	t.Run("failed request", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		isolateMktemp(t, ws)
		responsePath := filepath.Join(ws.dir, "submit-response.json")
		if err := os.WriteFile(responsePath, []byte(olderAnswer), 0o600); err != nil {
			t.Fatal(err)
		}
		run := ws.run(t, "bash", "scripts/40_submit.sh", nil, map[string]string{
			"SUBMIT_JSON":           writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`),
			"SUBMIT_RESPONSE":       responsePath,
			"STUB_SUBMIT_CURL_EXIT": "52",
			"STUB_SUBMIT_STDERR":    "curl: (52) Empty reply from server\n",
		})
		if run.exitCode != 52 {
			t.Fatalf("exit code %d, want 52:\n%s", run.exitCode, run.output)
		}
		if got := mustRead(t, responsePath); got != olderAnswer {
			t.Errorf("saved answer is %q, want the older answer %q", got, olderAnswer)
		}
		unchanged := responsePath + " was not changed; it holds the answer to an earlier call"
		if got := strings.Count(run.output, unchanged+"\n"); got != 1 {
			t.Errorf("output has the unchanged-answer line %d times, want 1:\n%s", got, run.output)
		}
		if strings.Index(run.output, unchanged) < strings.Index(run.output, "next: ") {
			t.Errorf("unchanged-answer line is not after the failure report:\n%s", run.output)
		}
		wantNoLeftoverTempFiles(t, ws.dir)
	})
	t.Run("failed request without an older answer", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		isolateMktemp(t, ws)
		responsePath := filepath.Join(ws.dir, "submit-response.json")
		run := ws.run(t, "bash", "scripts/40_submit.sh", nil, map[string]string{
			"SUBMIT_JSON":           writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`),
			"SUBMIT_RESPONSE":       responsePath,
			"STUB_SUBMIT_CURL_EXIT": "52",
			"STUB_SUBMIT_STDERR":    "curl: (52) Empty reply from server\n",
		})
		if run.exitCode != 52 {
			t.Fatalf("exit code %d, want 52:\n%s", run.exitCode, run.output)
		}
		if _, err := os.Stat(responsePath); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("empty answer created %s (error %v)", responsePath, err)
		}
		if strings.Contains(run.output, "was not changed; it holds the answer to an earlier call") {
			t.Errorf("output names an unchanged older answer when there was none:\n%s", run.output)
		}
		wantNoLeftoverTempFiles(t, ws.dir)
	})
	t.Run("failed request with missing response folder", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		isolateMktemp(t, ws)
		responsePath := filepath.Join(ws.dir, "missing-folder", "submit-response.json")
		run := ws.run(t, "bash", "scripts/40_submit.sh", nil, map[string]string{
			"SUBMIT_JSON":           writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`),
			"SUBMIT_RESPONSE":       responsePath,
			"STUB_SUBMIT_CURL_EXIT": "52",
			"STUB_SUBMIT_STDERR":    "curl: (52) Empty reply from server\n",
		})
		if run.exitCode != 52 {
			t.Fatalf("exit code %d, want 52:\n%s", run.exitCode, run.output)
		}
		complaint := "submit: could not save the response to " + responsePath
		if !strings.Contains(run.output, complaint) {
			t.Errorf("output lacks the save complaint %q:\n%s", complaint, run.output)
		}
		if _, err := os.Stat(responsePath); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("empty answer created %s (error %v)", responsePath, err)
		}
		if strings.Contains(run.output, "was not changed; it holds the answer to an earlier call") {
			t.Errorf("output names an unchanged older answer when there was none:\n%s", run.output)
		}
		wantNoLeftoverTempFiles(t, ws.dir)
	})
	t.Run("exit handler", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		isolateMktemp(t, ws)
		responsePath := filepath.Join(ws.dir, "submit-response.json")
		if err := os.WriteFile(responsePath, []byte(olderAnswer), 0o600); err != nil {
			t.Fatal(err)
		}
		run := ws.runUntilRequestAndInterrupt(t, "bash", "scripts/40_submit.sh", nil, map[string]string{
			"SUBMIT_JSON":     writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`),
			"SUBMIT_RESPONSE": responsePath,
		}, "STUB_SUBMIT_HANG_MARKER", syscall.SIGTERM, false, false)
		if got := strings.Join(stubCallPaths(run.calls), "\n"); got != "POST /v1/executions:submit" {
			t.Fatalf("requests\n  %s\nwant POST /v1/executions:submit\n%s", got, run.output)
		}
		wantInterruptedSubmitOutput(t, run)
		if got := mustRead(t, responsePath); got != olderAnswer {
			t.Errorf("saved answer is %q, want the older answer %q", got, olderAnswer)
		}
		unchanged := responsePath + " was not changed; it holds the answer to an earlier call"
		if got := strings.Count(run.output, unchanged+"\n"); got != 1 {
			t.Errorf("output has the unchanged-answer line %d times, want 1:\n%s", got, run.output)
		}
		if strings.Index(run.output, unchanged) < strings.Index(run.output, "next: ") {
			t.Errorf("unchanged-answer line is not after the failure report:\n%s", run.output)
		}
		wantNoLeftoverTempFiles(t, ws.dir)
	})
}

func TestFailedRequestSavedAnswerRulesForPublishPrepareSubmit(t *testing.T) {
	const olderAnswer = `{"artifact_digest":"older"}`
	const partialAnswer = `{"part":"answer"}`
	targets := []struct {
		name        string
		script      string
		phase       string
		responseEnv string
		baseExtra   func(t *testing.T, ws clientStubWorkspace) map[string]string
		curlExitEnv string
		bodyEnv     string
		stderrEnv   string
	}{
		{
			name:        "20_publish",
			script:      "scripts/20_publish.sh",
			phase:       "publish",
			responseEnv: "PUBLISH_RESPONSE",
			baseExtra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"PUBLISH_JSON": writeClientRequest(t, ws, "publish.json", `{"artifact_type":"static-script"}`)}
			},
			curlExitEnv: "STUB_PUBLISH_CURL_EXIT",
			bodyEnv:     "STUB_PUBLISH_FAILURE_BODY",
			stderrEnv:   "STUB_PUBLISH_STDERR",
		},
		{
			name:        "30_prepare",
			script:      "scripts/30_prepare.sh",
			phase:       "prepare",
			responseEnv: "PREPARE_RESPONSE",
			baseExtra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"PREPARE_JSON": writeClientRequest(t, ws, "prepare.json", `{"invocation":{}}`)}
			},
			curlExitEnv: "STUB_PREPARE_CURL_EXIT",
			bodyEnv:     "STUB_PREPARE_FAILURE_BODY",
			stderrEnv:   "STUB_PREPARE_STDERR",
		},
		{
			name:        "40_submit",
			script:      "scripts/40_submit.sh",
			phase:       "submit",
			responseEnv: "SUBMIT_RESPONSE",
			baseExtra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"SUBMIT_JSON": writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`)}
			},
			curlExitEnv: "STUB_SUBMIT_CURL_EXIT",
			bodyEnv:     "STUB_SUBMIT_FAILURE_BODY",
			stderrEnv:   "STUB_SUBMIT_STDERR",
		},
	}
	for _, target := range targets {
		target := target
		t.Run(target.name, func(t *testing.T) {
			t.Run("empty answer keeps older answer and names it", func(t *testing.T) {
				ws := newClientStubWorkspace(t)
				isolateMktemp(t, ws)
				responsePath := filepath.Join(ws.dir, "response.json")
				if err := os.WriteFile(responsePath, []byte(olderAnswer), 0o600); err != nil {
					t.Fatal(err)
				}
				extra := target.baseExtra(t, ws)
				extra[target.responseEnv] = responsePath
				extra[target.curlExitEnv] = "52"
				extra[target.stderrEnv] = "curl: (52) Empty reply from server\n"
				run := ws.run(t, "bash", target.script, nil, extra)
				if run.exitCode != 52 {
					t.Fatalf("exit code %d, want 52:\n%s", run.exitCode, run.output)
				}
				if got := strings.Count(run.output, target.phase+": failed\n"); got != 1 {
					t.Errorf("output has the %s failure report %d times, want 1:\n%s", target.phase, got, run.output)
				}
				if got := mustRead(t, responsePath); got != olderAnswer {
					t.Errorf("saved answer is %q, want the older answer %q", got, olderAnswer)
				}
				unchanged := responsePath + " was not changed; it holds the answer to an earlier call"
				if got := strings.Count(run.output, unchanged+"\n"); got != 1 {
					t.Errorf("output has the unchanged-answer line %d times, want 1:\n%s", got, run.output)
				}
				if strings.Index(run.output, unchanged) < strings.Index(run.output, "next: ") {
					t.Errorf("unchanged-answer line is not after the failure report:\n%s", run.output)
				}
				if strings.Contains(run.output, target.phase+": could not save the response to ") {
					t.Errorf("output has a save failure for a kept answer:\n%s", run.output)
				}
				wantNoLeftoverTempFiles(t, ws.dir)
			})
			t.Run("empty answer without older answer creates no file", func(t *testing.T) {
				ws := newClientStubWorkspace(t)
				isolateMktemp(t, ws)
				responsePath := filepath.Join(ws.dir, "response.json")
				extra := target.baseExtra(t, ws)
				extra[target.responseEnv] = responsePath
				extra[target.curlExitEnv] = "52"
				extra[target.stderrEnv] = "curl: (52) Empty reply from server\n"
				run := ws.run(t, "bash", target.script, nil, extra)
				if run.exitCode != 52 {
					t.Fatalf("exit code %d, want 52:\n%s", run.exitCode, run.output)
				}
				if got := strings.Count(run.output, target.phase+": failed\n"); got != 1 {
					t.Errorf("output has the %s failure report %d times, want 1:\n%s", target.phase, got, run.output)
				}
				if _, err := os.Stat(responsePath); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("empty answer created %s (error %v)", responsePath, err)
				}
				if strings.Contains(run.output, "was not changed; it holds the answer to an earlier call") {
					t.Errorf("output names an unchanged answer when there was no file:\n%s", run.output)
				}
				if strings.Contains(run.output, target.phase+": could not save the response to ") {
					t.Errorf("output has a save failure for an absent file with a parent folder:\n%s", run.output)
				}
				wantNoLeftoverTempFiles(t, ws.dir)
			})
			t.Run("missing response folder reports one save failure", func(t *testing.T) {
				ws := newClientStubWorkspace(t)
				isolateMktemp(t, ws)
				responsePath := filepath.Join(ws.dir, "missing-folder", "response.json")
				extra := target.baseExtra(t, ws)
				extra[target.responseEnv] = responsePath
				extra[target.curlExitEnv] = "52"
				extra[target.stderrEnv] = "curl: (52) Empty reply from server\n"
				run := ws.run(t, "bash", target.script, nil, extra)
				if run.exitCode != 52 {
					t.Fatalf("exit code %d, want 52:\n%s", run.exitCode, run.output)
				}
				if got := strings.Count(run.output, target.phase+": failed\n"); got != 1 {
					t.Errorf("output has the %s failure report %d times, want 1:\n%s", target.phase, got, run.output)
				}
				complaint := target.phase + ": could not save the response to " + responsePath
				if got := strings.Count(run.output, complaint+"\n"); got != 1 {
					t.Errorf("output has the save complaint %d times, want 1:\n%s", got, run.output)
				}
				if strings.Contains(run.output, "was not changed; it holds the answer to an earlier call") {
					t.Errorf("output names an unchanged answer when there was no file:\n%s", run.output)
				}
				if _, err := os.Stat(responsePath); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("save failure created %s (error %v)", responsePath, err)
				}
				wantNoLeftoverTempFiles(t, ws.dir)
			})
			t.Run("folder in place of response file reports one save failure", func(t *testing.T) {
				ws := newClientStubWorkspace(t)
				isolateMktemp(t, ws)
				responsePath := filepath.Join(ws.dir, "response-folder")
				if err := os.Mkdir(responsePath, 0o700); err != nil {
					t.Fatal(err)
				}
				extra := target.baseExtra(t, ws)
				extra[target.responseEnv] = responsePath
				extra[target.curlExitEnv] = "52"
				extra[target.stderrEnv] = "curl: (52) Empty reply from server\n"
				run := ws.run(t, "bash", target.script, nil, extra)
				if run.exitCode != 52 {
					t.Fatalf("exit code %d, want 52:\n%s", run.exitCode, run.output)
				}
				if got := strings.Count(run.output, target.phase+": failed\n"); got != 1 {
					t.Errorf("output has the %s failure report %d times, want 1:\n%s", target.phase, got, run.output)
				}
				complaint := target.phase + ": could not save the response to " + responsePath
				if got := strings.Count(run.output, complaint+"\n"); got != 1 {
					t.Errorf("output has the save complaint %d times, want 1:\n%s", got, run.output)
				}
				if strings.Contains(run.output, "was not changed; it holds the answer to an earlier call") {
					t.Errorf("output names an unchanged answer for a folder:\n%s", run.output)
				}
				entries, err := os.ReadDir(responsePath)
				if err != nil || len(entries) != 0 {
					t.Errorf("save failure changed the folder: %v (%v)", entries, err)
				}
				wantNoLeftoverTempFiles(t, ws.dir)
			})
			t.Run("part of an answer is saved over the older answer", func(t *testing.T) {
				ws := newClientStubWorkspace(t)
				isolateMktemp(t, ws)
				responsePath := filepath.Join(ws.dir, "response.json")
				if err := os.WriteFile(responsePath, []byte(olderAnswer), 0o600); err != nil {
					t.Fatal(err)
				}
				extra := target.baseExtra(t, ws)
				extra[target.responseEnv] = responsePath
				extra[target.curlExitEnv] = "18"
				extra[target.bodyEnv] = partialAnswer
				extra[target.stderrEnv] = "curl: (18) transfer closed with outstanding read data remaining\n"
				run := ws.run(t, "bash", target.script, nil, extra)
				if run.exitCode != 18 {
					t.Fatalf("exit code %d, want 18:\n%s", run.exitCode, run.output)
				}
				if got := strings.Count(run.output, target.phase+": failed\n"); got != 1 {
					t.Errorf("output has the %s failure report %d times, want 1:\n%s", target.phase, got, run.output)
				}
				if got := mustRead(t, responsePath); got != partialAnswer {
					t.Errorf("saved answer is %q, want the partial answer %q", got, partialAnswer)
				}
				if strings.Contains(run.output, "was not changed; it holds the answer to an earlier call") {
					t.Errorf("output names an unchanged answer after a partial answer was saved:\n%s", run.output)
				}
				if strings.Contains(run.output, target.phase+": could not save the response to ") {
					t.Errorf("output has a save failure for a saved partial answer:\n%s", run.output)
				}
				wantNoLeftoverTempFiles(t, ws.dir)
			})
		})
	}
}

func TestMissingTemporaryFolderFailsBeforeSubmit(t *testing.T) {
	for _, tc := range []struct {
		name       string
		unwritable bool
		temporary  string
	}{
		{"missing TMPDIR", false, "missing-tmp"},
		{"unwritable TMPDIR", true, "unwritable-tmp"},
	} {
		t.Run("40_submit "+tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			isolateMktemp(t, ws)
			submitPath := writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`)
			tmpdir := temporaryFolderForTest(t, ws, tc.unwritable)
			run := ws.run(t, "bash", "scripts/40_submit.sh", nil, map[string]string{
				"SUBMIT_JSON": submitPath,
				"TMPDIR":      tmpdir,
			})
			if run.exitCode != temporaryFileExitCode {
				t.Fatalf("exit code %d, want %d:\n%s", run.exitCode, temporaryFileExitCode, run.output)
			}
			if len(run.calls) != 0 {
				t.Fatalf("made requests %v without a temporary folder:\n%s", stubCallPaths(run.calls), run.output)
			}
			want := temporaryFileFailureReport("submit", tmpdir)
			if run.output != want {
				t.Errorf("output\ngot:\n%s\nwant:\n%s", run.output, want)
			}
			for _, wrong := range []string{"No such file or directory", "Bad file descriptor", "mktemp:", "may have started this run", "01_bringup.sh check"} {
				if strings.Contains(run.output, wrong) {
					t.Errorf("output contains %q:\n%s", wrong, run.output)
				}
			}
			wantNoLeftoverTempFiles(t, ws.dir)
		})
		t.Run("60_execute_loop "+tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			spec := executeLoopSpec(t, t.TempDir(), false)
			tmpdir := temporaryFolderForTest(t, ws, tc.unwritable)
			run := ws.run(t, "bash", "scripts/60_execute_loop.sh",
				[]string{"--artifact-digest", stubRunDigest, spec},
				map[string]string{
					"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"),
					"AGS_URL":      "",
					"TMPDIR":       tmpdir,
				})
			if run.exitCode != temporaryFileExitCode || len(run.calls) != 0 {
				t.Fatalf("loop exit %d with requests %v, want exit %d and none:\n%s", run.exitCode, stubCallPaths(run.calls), temporaryFileExitCode, run.output)
			}
			if len(run.workdirs) != 1 {
				t.Fatalf("expected one workdir, found %v:\n%s", run.workdirs, run.output)
			}
			want := "workdir=" + run.workdirs[0] + "\n" +
				"publish: skipped artifact_digest=" + stubRunDigest + "\n" +
				"client_run_request: cannot create a temporary file in " + tmpdir + "\n" +
				temporaryFileFailureReport("prepare", tmpdir)
			if run.output != want {
				t.Errorf("output\ngot:\n%s\nwant:\n%s", run.output, want)
			}
			summary := readExecuteLoopSummary(t, run)
			if summary.OK ||
				summary.FailedPhase != "prepare" ||
				summary.FailureCategory != temporaryFileCategory ||
				summary.Message != "cannot create a temporary file in "+tmpdir ||
				summary.ErrorCode != temporaryFileError ||
				summary.HTTPStatus != nil ||
				summary.NextStep != temporaryFileNextStep("prepare") {
				t.Fatalf("summary %+v, want a temporary-file failure before prepare", summary)
			}
			for _, wrong := range []string{"may have started this run", "01_bringup.sh check"} {
				if strings.Contains(run.output, wrong) || strings.Contains(summary.NextStep, wrong) {
					t.Errorf("output or summary contains %q:\n%s", wrong, run.output)
				}
			}
			wantNoLeftoverTempFiles(t, ws.dir)
		})
	}

	const detail = "curl: (7) Failed to connect to es.stub.test port 8445: Connection refused"
	readinessNext := "Re-run scripts/01_bringup.sh check and restore service health or prepare-ready state before retrying submit." +
		clientFailureAdviceEnd("readiness")
	t.Run("40_submit real could not connect", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		submitPath := writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`)
		run := ws.run(t, "bash", "scripts/40_submit.sh", nil, map[string]string{
			"SUBMIT_JSON":           submitPath,
			"STUB_SUBMIT_CURL_EXIT": "7",
			"STUB_SUBMIT_STDERR":    detail + "\n",
		})
		if run.exitCode != 7 {
			t.Fatalf("exit code %d, want 7:\n%s", run.exitCode, run.output)
		}
		if len(run.calls) != 1 {
			t.Fatalf("made requests %v, want one submit request:\n%s", stubCallPaths(run.calls), run.output)
		}
		want := clientRequestLine(t, ws, "POST", "https://es.stub.test:8445/v1/executions:submit", submitPath) +
			"submit: failed\nfailure category: " + readinessCategory + "\nmessage: " + detail + "\nnext: " + readinessNext + "\ncurl stderr:\n" + detail + "\n"
		if run.output != want {
			t.Errorf("output\ngot:\n%s\nwant:\n%s", run.output, want)
		}
		wantNoLeftoverTempFiles(t, ws.dir)
	})
	t.Run("60_execute_loop real could not connect", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		spec := executeLoopSpec(t, t.TempDir(), false)
		run := ws.run(t, "bash", "scripts/60_execute_loop.sh",
			[]string{"--artifact-digest", stubRunDigest, spec},
			map[string]string{
				"WORKDIR_BASE":          filepath.Join(ws.dir, "workdirs"),
				"AGS_URL":               "",
				"STUB_SUBMIT_CURL_EXIT": "7",
				"STUB_SUBMIT_STDERR":    detail + "\n",
			})
		if run.exitCode != 1 {
			t.Fatalf("loop exit %d, want 1:\n%s", run.exitCode, run.output)
		}
		if got := strings.Join(stubCallPaths(run.calls), "\n"); got != "POST /v1/executions:prepare\nPOST /v1/executions:submit" {
			t.Fatalf("requests\n  %s\nwant prepare then submit\n%s", got, run.output)
		}
		if len(run.workdirs) != 1 {
			t.Fatalf("expected one workdir, found %v:\n%s", run.workdirs, run.output)
		}
		want := "workdir=" + run.workdirs[0] + "\n" +
			"publish: skipped artifact_digest=" + stubRunDigest + "\n" +
			"prepare: success\nsubmit: failed\nfailure category: " + readinessCategory + "\n" +
			"message: " + detail + "\nnext: " + readinessNext + "\ncurl stderr:\n" + detail + "\n"
		if run.output != want {
			t.Errorf("output\ngot:\n%s\nwant:\n%s", run.output, want)
		}
		summary := readExecuteLoopSummary(t, run)
		if summary.FailedPhase != "submit" ||
			summary.FailureCategory != readinessCategory ||
			summary.Message != detail ||
			summary.ErrorCode != "curl_error" ||
			summary.HTTPStatus != nil ||
			summary.NextStep != readinessNext {
			t.Fatalf("summary %+v, want the old curl connect failure", summary)
		}
		wantNoLeftoverTempFiles(t, ws.dir)
	})
}

func TestClientFailureTemporaryFileCreationInEveryHelper(t *testing.T) {
	for _, tc := range []struct {
		name        string
		script      string
		phase       string
		advicePhase string
		runKnown    bool
		args        func(*testing.T, clientStubWorkspace) []string
		extra       func(*testing.T, clientStubWorkspace) map[string]string
	}{
		{
			name:   "20_publish",
			script: "scripts/20_publish.sh",
			phase:  "publish",
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"PUBLISH_JSON": writeClientRequest(t, ws, "publish.json", `{"artifact_type":"static-script"}`)}
			},
		},
		{
			name:   "30_prepare",
			script: "scripts/30_prepare.sh",
			phase:  "prepare",
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"PREPARE_JSON": writeClientRequest(t, ws, "prepare.json", `{"invocation":{}}`)}
			},
		},
		{
			name:   "40_submit",
			script: "scripts/40_submit.sh",
			phase:  "submit",
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"SUBMIT_JSON": writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`)}
			},
		},
		{
			name:     "50_lifecycle",
			script:   "scripts/50_lifecycle.sh",
			phase:    "lifecycle",
			runKnown: true,
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"RUN_ID": "run-0123456789abcdef"}
			},
		},
		{
			name:        "60_execute_loop",
			script:      "scripts/60_execute_loop.sh",
			phase:       "internal",
			advicePhase: "setup",
			args: func(t *testing.T, ws clientStubWorkspace) []string {
				return []string{"--artifact-digest", stubRunDigest, executeLoopSpec(t, t.TempDir(), false)}
			},
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"AGS_URL": ""}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			installRefusingMktemp(t, ws)
			var args []string
			if tc.args != nil {
				args = tc.args(t, ws)
			}
			run := ws.run(t, "bash", tc.script, args, tc.extra(t, ws))
			advicePhase := tc.advicePhase
			if advicePhase == "" {
				advicePhase = tc.phase
			}
			want := temporaryFileFailureReportForAdvice(tc.phase, advicePhase, ws.dir)
			if tc.runKnown {
				want = strings.Replace(want, "next: No request was sent. ", "next: ", 1)
			}
			if run.exitCode != temporaryFileExitCode || run.output != want || len(run.calls) != 0 {
				t.Errorf("exit code %d after requests %v, want exit %d, no request, and:\n%s\ngot:\n%s",
					run.exitCode, stubCallPaths(run.calls), temporaryFileExitCode, want, run.output)
			}
			wantNoLeftoverTempFiles(t, ws.dir)
		})
	}
}

func TestClientFailureTemporaryStatusFileInEveryHelper(t *testing.T) {
	realMktemp, err := exec.LookPath("mktemp")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		script     string
		phase      string
		requestURL string
		bodyKey    string
		runKnown   bool
		extra      func(*testing.T, clientStubWorkspace) map[string]string
	}{
		{
			name:       "20_publish",
			script:     "scripts/20_publish.sh",
			phase:      "publish",
			requestURL: "https://ags.stub.test:8444/v1/artifacts:publish",
			bodyKey:    "publish.json",
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"PUBLISH_JSON": writeClientRequest(t, ws, "publish.json", `{"artifact_type":"static-script"}`)}
			},
		},
		{
			name:       "30_prepare",
			script:     "scripts/30_prepare.sh",
			phase:      "prepare",
			requestURL: "https://es.stub.test:8445/v1/executions:prepare",
			bodyKey:    "prepare.json",
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"PREPARE_JSON": writeClientRequest(t, ws, "prepare.json", `{"invocation":{}}`)}
			},
		},
		{
			name:     "50_lifecycle",
			script:   "scripts/50_lifecycle.sh",
			phase:    "lifecycle",
			runKnown: true,
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"RUN_ID": "run-0123456789abcdef"}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			script := "#!/bin/sh\n" +
				"if [ \"${1:-}\" = -d ]; then\n" +
				"  out=\"$(\"" + realMktemp + "\" \"$@\")\" || exit $?\n" +
				"  mkdir \"${out}/client-run-request-status\" || exit $?\n" +
				"  printf '%s\\n' \"${out}\"\n" +
				"  exit 0\n" +
				"fi\n" +
				"exec \"" + realMktemp + "\" \"$@\"\n"
			if err := os.WriteFile(filepath.Join(ws.bin, "mktemp"), []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			extra := tc.extra(t, ws)
			run := ws.run(t, "bash", tc.script, nil, extra)
			want := ""
			if tc.bodyKey != "" {
				want += clientRequestLine(t, ws, "POST", tc.requestURL, filepath.Join(ws.dir, tc.bodyKey))
			}
			want += "client_run_request: cannot create a temporary file in " + ws.dir + "\n" +
				temporaryFileFailureReport(tc.phase, ws.dir)
			if tc.runKnown {
				want = strings.Replace(want, "next: No request was sent. ", "next: ", 1)
			}
			if run.exitCode != temporaryFileExitCode || run.output != want || len(run.calls) != 0 {
				t.Errorf("exit code %d after requests %v, want exit %d, no request, and:\n%s\ngot:\n%s",
					run.exitCode, stubCallPaths(run.calls), temporaryFileExitCode, want, run.output)
			}
			wantNoLeftoverTempFiles(t, ws.dir)
		})
	}
}

func TestClientFailureTemporaryFileTransportClassification(t *testing.T) {
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing-tmp"))
	folder := os.Getenv("TMPDIR")
	stderrPath := writeClientFailureTextFile(t, "curl.stderr", "curl: (7) should not appear\n")
	output, err := runClientFailuresFunction(t, "client_report_transport_failure", "submit",
		strconv.Itoa(temporaryFileExitCode), stderrPath, "https://es.stub.test:8445/v1/executions:submit")
	if err != nil {
		t.Fatalf("report: %v\n%s", err, output)
	}
	want := "submit: failed\nfailure category: " + temporaryFileCategory + "\n" +
		"message: cannot create a temporary file in " + folder + "\n" +
		"next: " + temporaryFileNextStep("submit")
	if output != want {
		t.Errorf("report\ngot:\n%s\nwant:\n%s", output, want)
	}
	category, err := runClientFailuresFunction(t, "client_next_step_for_transport_failure", "submit",
		strconv.Itoa(temporaryFileExitCode), "failed", readinessCategory)
	if err != nil {
		t.Fatalf("next step: %v\n%s", err, category)
	}
	if category != temporaryFileNextStep("submit") {
		t.Errorf("next step %q, want %q", category, temporaryFileNextStep("submit"))
	}
	for _, wrong := range []string{
		"may have started this run", "01_bringup.sh check", "restore service health",
		"curl failed for", "should not appear", "curl stderr:",
	} {
		if strings.Contains(output, wrong) || strings.Contains(category, wrong) {
			t.Errorf("temporary-file failure says %q:\n%s\n%s", wrong, output, category)
		}
	}
	if out, err := runClientFailuresFunction(t, "client_transport_failure_may_have_started_submit", "submit",
		strconv.Itoa(temporaryFileExitCode), ""); err == nil || out != "" {
		t.Errorf("temporary-file failure may have started submit: %q (err %v)", out, err)
	}
	direct, err := runClientFailuresFunction(t, "client_report_temporary_file_failure", "submit")
	if err != nil {
		t.Fatalf("direct temporary-file report: %v\n%s", err, direct)
	}
	if wantDirect := strings.TrimSpace(temporaryFileFailureReport("submit", folder)); direct != wantDirect {
		t.Errorf("direct report\ngot:\n%s\nwant:\n%s", direct, wantDirect)
	}
	after, err := runClientFailuresFunction(t, "client_next_step_for_transport_failure_after_accept",
		"execution", strconv.Itoa(temporaryFileExitCode), temporaryFileCategory, "run-0123456789abcdef", "false")
	if err != nil {
		t.Fatalf("after-accept next step: %v\n%s", err, after)
	}
	wantAfter := "ES accepted the submit, so the run goes on. Do not submit it again. Follow it with RUN_ID=run-0123456789abcdef scripts/50_lifecycle.sh. " +
		"Free space in the temporary folder named in the message, or set TMPDIR to a writable folder with free space." +
		clientFailureAdviceEnd("input")
	if after != wantAfter || strings.Contains(after, "retry") {
		t.Errorf("after-accept next step\ngot:\n%s\nwant:\n%s", after, wantAfter)
	}
}

func TestClientFailureTemporaryFileCategoryAcceptsItsAliasesAndLabel(t *testing.T) {
	for _, alias := range []string{
		"temp-file", "temp_file", "temporary-file", "temporary_file",
		"local temporary file failure", "Local Temporary File Failure", " local temporary file failure ",
	} {
		got, err := runClientFailuresFunction(t, "client_normalize_category", alias)
		if err != nil || got != temporaryFileCategory {
			t.Errorf("alias %q: %q %v, want %q", alias, got, err, temporaryFileCategory)
		}
		key, err := runClientFailuresFunction(t, "client_category_key", alias)
		if err != nil || key != "input" {
			t.Errorf("alias %q: key %q %v, want input", alias, key, err)
		}
	}
}

func TestClientFailureTemporaryWorkFolder(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*testing.T, clientStubWorkspace) string
	}{
		{
			name: "TMPDIR below a file",
			setup: func(t *testing.T, ws clientStubWorkspace) string {
				blocked := filepath.Join(ws.dir, "not-a-dir")
				if err := os.WriteFile(blocked, []byte("blocked\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				return filepath.Join(blocked, "missing-tmp")
			},
		},
		{
			name: "unwritable TMPDIR",
			setup: func(t *testing.T, ws clientStubWorkspace) string {
				return temporaryFolderForTest(t, ws, true)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			spec := executeLoopSpec(t, t.TempDir(), false)
			tmpdir := tc.setup(t, ws)
			run := ws.run(t, "bash", "scripts/60_execute_loop.sh",
				[]string{"--artifact-digest", stubRunDigest, spec},
				map[string]string{
					"AGS_URL": "",
					"TMPDIR":  tmpdir,
				})
			want := temporaryFileFailureReportForAdvice("internal", "setup", tmpdir)
			if run.exitCode != temporaryFileExitCode || run.output != want || len(run.calls) != 0 {
				t.Errorf("exit code %d after requests %v, want exit %d, no request, and:\n%s\ngot:\n%s",
					run.exitCode, stubCallPaths(run.calls), temporaryFileExitCode, want, run.output)
			}
			wantNoLeftoverTempFiles(t, ws.dir)
		})
	}
}

func TestClientFailureTemporaryCancellationFileInLifecycle(t *testing.T) {
	realMktemp, err := exec.LookPath("mktemp")
	if err != nil {
		t.Fatal(err)
	}
	for _, failOn := range []int{6, 7} {
		t.Run("mktemp_call_"+strconv.Itoa(failOn), func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			countPath := filepath.Join(ws.dir, "mktemp-count")
			script := "#!/bin/sh\n" +
				"count=0\n" +
				"if [ -f \"${MKTEMP_COUNT}\" ]; then count=\"$(cat \"${MKTEMP_COUNT}\")\"; fi\n" +
				"count=$((count + 1))\n" +
				"printf '%s\\n' \"${count}\" > \"${MKTEMP_COUNT}\"\n" +
				"if [ \"${count}\" -ge " + strconv.Itoa(failOn) + " ]; then\n" +
				"  printf 'stand-in mktemp: refused\\n' >&2\n" +
				"  exit 1\n" +
				"fi\n" +
				"exec " + realMktemp + " \"$@\"\n"
			if err := os.WriteFile(filepath.Join(ws.bin, "mktemp"), []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			run := ws.run(t, "bash", "scripts/50_lifecycle.sh", nil, map[string]string{
				"RUN_ID":       "run-0123456789abcdef",
				"DO_CANCEL":    "1",
				"MKTEMP_COUNT": countPath,
			})
			if run.exitCode != temporaryFileExitCode {
				t.Fatalf("exit code %d, want %d:\n%s", run.exitCode, temporaryFileExitCode, run.output)
			}
			wantCalls := "GET /v1/executions/run-0123456789abcdef/status\nGET /v1/executions/run-0123456789abcdef/logs"
			if got := strings.Join(stubCallPaths(run.calls), "\n"); got != wantCalls {
				t.Fatalf("requests\n  %s\nwant status and logs only\n%s", got, run.output)
			}
			wantReport := strings.Replace(temporaryFileFailureReport("cancel", ws.dir), "next: No request was sent. ", "next: ", 1)
			if !strings.HasSuffix(run.output, wantReport) {
				t.Errorf("output does not end with the cancellation report:\n%s\nwant suffix:\n%s", run.output, wantReport)
			}
			wantNoLeftoverTempFiles(t, ws.dir)
		})
	}
}

// Each temporary file a caller with a run ID makes in 50_lifecycle.sh keeps
// its run-known advice, so none of them tells the caller that no request was
// sent.
func TestLifecycleTemporaryFileCreationNamesCallerRun(t *testing.T) {
	realMktemp, err := exec.LookPath("mktemp")
	if err != nil {
		t.Fatal(err)
	}
	for _, failOn := range []int{3, 4, 5} {
		t.Run("mktemp_call_"+strconv.Itoa(failOn), func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			countPath := filepath.Join(ws.dir, "mktemp-count")
			script := "#!/bin/sh\n" +
				"count=0\n" +
				"if [ -f \"${MKTEMP_COUNT}\" ]; then count=\"$(cat \"${MKTEMP_COUNT}\")\"; fi\n" +
				"count=$((count + 1))\n" +
				"printf '%s\\n' \"${count}\" > \"${MKTEMP_COUNT}\"\n" +
				"if [ \"${count}\" -ge " + strconv.Itoa(failOn) + " ]; then\n" +
				"  printf 'stand-in mktemp: refused\\n' >&2\n" +
				"  exit 1\n" +
				"fi\n" +
				"exec " + realMktemp + " \"$@\"\n"
			if err := os.WriteFile(filepath.Join(ws.bin, "mktemp"), []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			run := ws.run(t, "bash", "scripts/50_lifecycle.sh", nil, map[string]string{
				"RUN_ID":       "run-0123456789abcdef",
				"MKTEMP_COUNT": countPath,
			})
			if run.exitCode != temporaryFileExitCode {
				t.Fatalf("exit code %d, want %d:\n%s", run.exitCode, temporaryFileExitCode, run.output)
			}
			if len(run.calls) != 0 {
				t.Fatalf("made requests %v before the temporary file failed:\n%s", stubCallPaths(run.calls), run.output)
			}
			wantReport := strings.Replace(temporaryFileFailureReport("lifecycle", ws.dir), "next: No request was sent. ", "next: ", 1)
			if run.output != wantReport {
				t.Errorf("output\ngot:\n%s\nwant:\n%s", run.output, wantReport)
			}
		})
	}
}

func TestExecuteLoopWritesSummaryBeforeInterruptedSubmitReport(t *testing.T) {
	ws := newClientStubWorkspace(t)
	installWaitingStatus(t, ws)
	spec := executeLoopSpec(t, t.TempDir(), false)
	run := ws.runWithClosedOutputPipeAndSignal(t, "bash", "scripts/60_execute_loop.sh",
		[]string{"--artifact-digest", stubRunDigest, spec},
		map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": "", "STUB_STATUS_WAIT_SKIP": "1"},
		"STUB_STATUS_WAIT_MARKER", 0, syscall.SIGINT, nil)
	if got, want := strings.Join(stubCallPaths(run.calls), "\n"), "POST /v1/executions:prepare"; got != want {
		t.Fatalf("requests\n  %s\nwant\n  %s", got, want)
	}
	wantInterruptedSubmitSummary(t, run)
	wantNoLeftoverTempFiles(t, ws.dir)
}

func TestLifecycleInterruptLeavesNoTemporaryFiles(t *testing.T) {
	ws := newClientStubWorkspace(t)
	isolateMktemp(t, ws)
	run := ws.runUntilRequestAndInterrupt(t, "bash", "scripts/50_lifecycle.sh", nil,
		map[string]string{"RUN_ID": "run-0123456789abcdef"},
		"STUB_STATUS_HANG_MARKER", syscall.SIGINT, false, false)
	if got := strings.Join(stubCallPaths(run.calls), "\n"); got != "GET /v1/executions/run-0123456789abcdef/status" {
		t.Fatalf("requests\n  %s\nwant GET /v1/executions/run-0123456789abcdef/status\n%s", got, run.output)
	}
	wantNoLeftoverTempFiles(t, ws.dir)
}

func TestExecuteLoopInterruptAfterRunIDIsNotASubmitInterrupt(t *testing.T) {
	for _, tc := range []struct {
		name   string
		signal syscall.Signal
	}{
		{"SIGINT", syscall.SIGINT},
		{"SIGTERM", syscall.SIGTERM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			spec := executeLoopSpec(t, t.TempDir(), false)
			run := ws.runUntilRequestAndInterrupt(t, "bash", "scripts/60_execute_loop.sh",
				[]string{"--artifact-digest", stubRunDigest, spec},
				map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": ""},
				"STUB_STATUS_HANG_MARKER", tc.signal, false, false)
			if got, want := strings.Join(stubCallPaths(run.calls), "\n"), "POST /v1/executions:prepare\nPOST /v1/executions:submit\nGET /v1/executions/run-0123456789abcdef/status"; got != want {
				t.Fatalf("requests\n  %s\nwant\n  %s\n%s", got, want, run.output)
			}
			summary := readExecuteLoopSummary(t, run)
			if summary.Message == interruptedSubmitMessage || strings.Contains(summary.NextStep, "No answer to submit arrived") {
				t.Fatalf("summary after an interrupt once the run ID is known reports an interrupted submit: %+v", summary)
			}
			wantNext := stoppedAfterAcceptedNextStep("run-0123456789abcdef")
			if summary.OK ||
				summary.FailedPhase != "execution" ||
				summary.FailureCategory != endedRunExecutionFailureCategory ||
				summary.Message != stoppedAfterAcceptedMessage ||
				summary.NextStep != wantNext {
				t.Fatalf("summary %+v, want execution failure at phase execution with next step %q", summary, wantNext)
			}
			if strings.Contains(summary.NextStep, "Check request JSON") {
				t.Fatalf("summary after an interrupt once the run ID is known offers a request retry: %+v", summary)
			}
			if strings.Contains(run.output, interruptedSubmitMessage) || strings.Contains(run.output, "No answer to submit arrived") {
				t.Fatalf("output after an interrupt once the run ID is known reports an interrupted submit:\n%s", run.output)
			}
		})
	}
}

func TestExecuteLoopRecordsExecutionFailureWhenStatusIsNotJSONObject(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{"JSON array", "[]"},
		{"malformed JSON", "not json"},
		{"empty body", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			spec := executeLoopSpec(t, t.TempDir(), false)
			run := ws.run(t, "bash", "scripts/60_execute_loop.sh",
				[]string{"--artifact-digest", stubRunDigest, spec},
				map[string]string{
					"WORKDIR_BASE":       filepath.Join(ws.dir, "workdirs"),
					"AGS_URL":            "",
					"STUB_STATUS_STATUS": "200",
					"STUB_STATUS_BODY":   tc.body,
				})
			if run.exitCode != 1 {
				t.Fatalf("exit code %d, want 1:\n%s", run.exitCode, run.output)
			}
			if strings.Contains(run.output, "Traceback") {
				t.Fatalf("output holds a Python traceback:\n%s", run.output)
			}
			wantCalls := "POST /v1/executions:prepare\nPOST /v1/executions:submit\nGET /v1/executions/run-0123456789abcdef/status"
			if got := strings.Join(stubCallPaths(run.calls), "\n"); got != wantCalls {
				t.Fatalf("requests\n  %s\nwant\n  %s", got, wantCalls)
			}
			summary := readExecuteLoopSummary(t, run)
			wantNext := stoppedAfterAcceptedNextStep("run-0123456789abcdef")
			if summary.OK ||
				summary.FailedPhase != "execution" ||
				summary.FailureCategory != endedRunExecutionFailureCategory ||
				summary.Message != stoppedAfterAcceptedMessage ||
				summary.NextStep != wantNext {
				t.Fatalf("summary %+v, want execution failure with next step %q", summary, wantNext)
			}
			wantReport := "execution loop: stopped\nfailure category: " + endedRunExecutionFailureCategory + "\n" +
				"http status: 200\nmessage: " + stoppedAfterAcceptedMessage + "\nnext: " + wantNext + "\n"
			if got := strings.Count(run.output, "execution loop: stopped\n"); got != 1 {
				t.Errorf("%d execution failure reports, want 1:\n%s", got, run.output)
			}
			if !strings.Contains(run.output, wantReport) {
				t.Errorf("output lacks the unreadable-status report\n%s\ngot:\n%s", wantReport, run.output)
			}
			if strings.Contains(summary.NextStep, "Check request JSON") || strings.Contains(run.output, "Check request JSON") {
				t.Fatalf("summary or output offers a request retry:\n%s", run.output)
			}
		})
	}
}

func TestExecuteLoopReportsAnUnconfirmedSubmissionMayHaveStartedARun(t *testing.T) {
	for _, tc := range []struct {
		name          string
		submitStatus  string
		submitBody    string
		wantCategory  string
		wantErrorCode string
	}{
		{
			name:          "http 503 submission_failed",
			submitStatus:  "503",
			submitBody:    `{"success":false,"error":"execution submission failed","code":"submission_failed"}`,
			wantCategory:  substrateCategory,
			wantErrorCode: "submission_failed",
		},
		{
			name:          "202 without a run_id",
			submitStatus:  "202",
			submitBody:    `{"status":"submitted"}`,
			wantCategory:  readinessCategory,
			wantErrorCode: "invalid_submit_response",
		},
		{
			name:          "202 with an empty body",
			submitStatus:  "202",
			submitBody:    "",
			wantCategory:  readinessCategory,
			wantErrorCode: "invalid_submit_response",
		},
		{
			name:          "202 with a JSON body that is no object",
			submitStatus:  "202",
			submitBody:    "[]",
			wantCategory:  readinessCategory,
			wantErrorCode: "invalid_submit_response",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			spec := executeLoopSpec(t, t.TempDir(), false)
			run := ws.run(t, "bash", "scripts/60_execute_loop.sh",
				[]string{"--artifact-digest", stubRunDigest, spec},
				map[string]string{
					"WORKDIR_BASE":       filepath.Join(ws.dir, "workdirs"),
					"AGS_URL":            "",
					"STUB_SUBMIT_STATUS": tc.submitStatus,
					"STUB_SUBMIT_BODY":   tc.submitBody,
				})
			if run.exitCode != 1 {
				t.Fatalf("exit code %d, want 1:\n%s", run.exitCode, run.output)
			}
			if got, want := strings.Join(stubCallPaths(run.calls), "\n"), "POST /v1/executions:prepare\nPOST /v1/executions:submit"; got != want {
				t.Fatalf("requests\n  %s\nwant\n  %s", got, want)
			}
			wantNext := ""
			if tc.wantErrorCode == "invalid_submit_response" {
				wantNext = "ES accepted the submit, but its answer names no run_id that can be read, so ES may have started this run. Do not submit again yet: that can start a second run. Ask the operator to check Nomad for a new exec-run-... job first." + clientFailureAdviceEnd("readiness")
			} else {
				var err error
				wantNext, err = runClientFailuresFunction(t, "client_next_step_for_submit_ambiguity", tc.wantCategory)
				if err != nil {
					t.Fatalf("expected next step: %v %s", err, wantNext)
				}
			}
			if !strings.Contains(run.output, "next: "+wantNext+"\n") {
				t.Errorf("output lacks the next step %q:\n%s", wantNext, run.output)
			}
			summary := readExecuteLoopSummary(t, run)
			if summary.FailedPhase != "submit" || summary.FailureCategory != tc.wantCategory || summary.ErrorCode != tc.wantErrorCode || summary.NextStep != wantNext {
				t.Fatalf("summary %+v, want failed phase submit, category %q, code %q, next step %q", summary, tc.wantCategory, tc.wantErrorCode, wantNext)
			}
		})
	}
}

func TestExecuteLoopSubmitTransportErrorSaysWhenTheRunMayHaveStarted(t *testing.T) {
	for _, tc := range []struct {
		name         string
		curlExit     string
		stderr       string
		wantCategory string
		wantAdvice   string
	}{
		{"timeout", "28", "curl: (28) Operation timed out after 10000 milliseconds with 0 bytes received", readinessCategory, submitLostAnswerAdvice},
		{"certificate alert", "56", "curl: (56) OpenSSL SSL_read: error:0A000412:SSL routines::sslv3 alert bad certificate", authCategory, "then retry submit."},
		{"certificate verify", "60", "curl: (60) SSL certificate problem: unable to get local issuer certificate", inputCategory, "Check that CA_CERT is the CA that signed the service's certificate and that the URL's host name is one the certificate names; if both are right, the service's certificate is wrong, so tell the operator. If curl names no reason, also check that your own CALLER_CERT has not expired."},
		{"bad record mac", "56", "curl: (56) OpenSSL SSL_read: error:0A000119:SSL routines::decryption failed or bad record mac", readinessCategory, submitLostAnswerAdvice},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			spec := executeLoopSpec(t, t.TempDir(), false)
			run := ws.run(t, "bash", "scripts/60_execute_loop.sh",
				[]string{"--artifact-digest", stubRunDigest, spec},
				map[string]string{
					"WORKDIR_BASE":          filepath.Join(ws.dir, "workdirs"),
					"AGS_URL":               "",
					"STUB_SUBMIT_CURL_EXIT": tc.curlExit,
					"STUB_SUBMIT_STDERR":    tc.stderr + "\n",
				})
			if run.exitCode != 1 {
				t.Fatalf("exit code %d, want 1:\n%s", run.exitCode, run.output)
			}
			if got, want := strings.Join(stubCallPaths(run.calls), "\n"), "POST /v1/executions:prepare\nPOST /v1/executions:submit"; got != want {
				t.Fatalf("requests\n  %s\nwant\n  %s", got, want)
			}
			next := clientFailureNextStep(t, run.output)
			if !strings.Contains(next, tc.wantAdvice) {
				t.Errorf("next step lacks %q: %s", tc.wantAdvice, next)
			}
			summary := readExecuteLoopSummary(t, run)
			if summary.FailedPhase != "submit" || summary.FailureCategory != tc.wantCategory || summary.ErrorCode != "curl_error" || summary.NextStep != next {
				t.Fatalf("summary %+v, want failed phase submit, category %q, code curl_error, next step %q", summary, tc.wantCategory, next)
			}
		})
	}
}

func TestExecuteLoopTrustModelUnavailableSubmitIsAReadinessFailure(t *testing.T) {
	ws := newClientStubWorkspace(t)
	spec := executeLoopSpec(t, t.TempDir(), false)
	run := ws.run(t, "bash", "scripts/60_execute_loop.sh",
		[]string{"--artifact-digest", stubRunDigest, spec},
		map[string]string{
			"WORKDIR_BASE":       filepath.Join(ws.dir, "workdirs"),
			"AGS_URL":            "",
			"STUB_SUBMIT_STATUS": "503",
			"STUB_SUBMIT_BODY":   `{"success":false,"error":"trust model is unavailable","code":"trust_model_unavailable"}`,
		})
	if run.exitCode != 1 {
		t.Fatalf("exit code %d, want 1:\n%s", run.exitCode, run.output)
	}
	if got, want := strings.Join(stubCallPaths(run.calls), "\n"), "POST /v1/executions:prepare\nPOST /v1/executions:submit"; got != want {
		t.Fatalf("requests\n  %s\nwant\n  %s", got, want)
	}
	wantNext, err := runClientFailuresFunction(t, "client_next_step_for_category", readinessCategory, "submit")
	if err != nil {
		t.Fatalf("expected next step: %v %s", err, wantNext)
	}
	summary := readExecuteLoopSummary(t, run)
	if summary.FailedPhase != "submit" || summary.FailureCategory != readinessCategory || summary.ErrorCode != "trust_model_unavailable" || summary.NextStep != wantNext {
		t.Fatalf("summary %+v, want failed phase submit, category %q, code trust_model_unavailable, next step %q", summary, readinessCategory, wantNext)
	}
	if strings.Contains(run.output, "may have started this run") {
		t.Errorf("output says a trust-model refusal may have started the run:\n%s", run.output)
	}
}

// The helpers' advice after a submit that may have started a run comes with
// three categories, whose matrix rows say to retry. The runbook says before
// the matrix that this advice comes first, which job in Nomad is the run, and
// from when and for how long a missing job counts. The substrate row, which
// holds 503 submission_failed, points there.
func TestBringUpRunbookPutsTheMayHaveStartedAdviceBeforeTheMatrix(t *testing.T) {
	const whenItApplies = "If the `next:` line of `scripts/40_submit.sh` or `scripts/60_execute_loop.sh` says that ES may have started the run, follow it before the row of its category: do not submit again yet, because that can start a second run. As the operator, first look in Nomad, in the namespace `es-submit-v1`, for a new `exec-run-...` job. Both scripts say so after a `503 submission_failed`, after a `5xx` with a service code other than one ES sends before it hands the job to Nomad (`execution_runtime_unavailable`, `trust_model_unavailable`, `artifact_evidence_unavailable`, `workload_zone_vault_unavailable`, `payload_unavailable`, or `submission_failed`, sent as `500 submission_failed`), or with no service code, after a `2xx` other than `202`, after a `202` whose answer names no `run_id` of the form `run-` and 16 lower-case hex characters, and when no answer to the submit arrived or the answer did not arrive in full or could not be saved, unless curl's error shows that the request was not sent or that the service refused the certificate. Both also say so when they are stopped, for example with Ctrl-C, after they sent the submit and before they reported what became of it."
	const whatToLookFor = "The run is the job there that was submitted after the failed submit began, with that submit's artifact digest and with its caller as the run submitter. If you find it, do not submit again: the run ID is the job's name without `exec-`, and only the caller that submitted the run can follow it, with `scripts/50_lifecycle.sh`. If there is no such job, do not submit again at once: ES can still hand the run to Nomad, and Nomad can still record it, after the submit failed. Look again two minutes after the submit failed and, if ES or Nomad was slow, restarted or did not answer at any time since the submit, two minutes after both answer normally again. Submit again only if there is still no such job. If a second run must not happen, look once more an hour later first: a Nomad that answers reads while it commits slowly does not look slow. Look within 4 hours of the submit: after that Nomad can have dropped a run that has finished, so a missing job is no longer a reason to submit again. A host set up by `scripts/70_linux_setup.sh` keeps a finished run for 24 hours. Step 5 of [Governed Execution ES Revoke An Artifact Or Signer](Governed%20Execution%20ES%20Revoke%20An%20Artifact%20Or%20Signer.md#5-cancel-runs-that-must-not-finish) has a command that lists these jobs with their run ID, artifact digest and run submitter, but not when they were submitted: `nomad job status`, run with the same settings as that command, shows each job's submit date."
	runbook, err := os.ReadFile(repoPath(".runbooks/system/Governed Execution ES System Bring-Up.md"))
	if err != nil {
		t.Fatalf("read runbook: %v", err)
	}
	if advice := whenItApplies + "\n\n" + whatToLookFor; !strings.Contains(string(runbook), "\n\n"+advice+"\n\n| Failure class |") {
		t.Errorf("the Bring-Up runbook does not say this right before its matrix:\n%s", advice)
	}
	const wantRow = "and ES submit config before retrying. If the helper says that ES may have started the run, do not submit again yet: the two paragraphs above this table say what to do first."
	if row := bringupMatrixRow(t, substrateCategory); !strings.Contains(row, wantRow) {
		t.Errorf("Bring-Up matrix row %q lacks %q", substrateCategory, wantRow)
	}
}

func TestClientSubshellPrepareTrapsSignalsInASubshell(t *testing.T) {
	script := `source "$1"
value="$(client_subshell_prepare; trap -p HUP TERM INT)"
printf '%s\n' "${value}"
`
	cmd := exec.Command("bash", "-c", script, "client-subshell-test", repoPath("scripts/internal/client_failures.sh"))
	cmd.Dir = executionSubstrateRepoRoot
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("subshell guard: %v\n%s", err, output)
	}
	for _, want := range []string{
		"trap -- 'exit 129' SIGHUP",
		"trap -- 'exit 143' SIGTERM",
		"trap -- 'exit 130' SIGINT",
	} {
		if !strings.Contains(string(output), want) {
			t.Errorf("subshell traps lack %q:\n%s", want, output)
		}
	}
}

func TestClientRunRequestStatusNameValidationPreparesItsSubshell(t *testing.T) {
	ws := newClientStubWorkspace(t)
	trapLog := filepath.Join(ws.dir, "status-name-traps.txt")
	script := "set -euo pipefail\n" +
		"source scripts/internal/client_failures.sh\n" +
		"status_name_value=\"untouched\"\n" +
		"declare() {\n" +
		"  if [[ \"$1\" == \"-p\" ]]; then\n" +
		"    trap -p HUP TERM INT >> \"${STATUS_NAME_TRAP_LOG}\"\n" +
		"  fi\n" +
		"  builtin declare \"$@\"\n" +
		"}\n" +
		"client_run_request_status_name_is_valid status_name_value\n"
	run := runClientFailuresScript(t, ws, script, map[string]string{"STATUS_NAME_TRAP_LOG": trapLog})
	if run.exitCode != 0 {
		t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
	}
	body, err := os.ReadFile(trapLog)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"trap -- 'exit 129' SIGHUP",
		"trap -- 'exit 143' SIGTERM",
		"trap -- 'exit 130' SIGINT",
	} {
		if !strings.Contains(string(body), want) {
			t.Errorf("status name check subshell lacks %q:\n%s", want, body)
		}
	}
}

func TestClientRunRequestStatusNameChecksAndCallerLocal(t *testing.T) {
	t.Run("refusals", func(t *testing.T) {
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
				name:   "invalid",
				target: "status-name",
				want:   "client_run_request: status variable name is invalid: status-name",
			},
			{
				name:   "read-only",
				setup:  "readonly status_name_ro=\"held\"\n",
				target: "status_name_ro",
				want:   "client_run_request: status variable name is read-only: status_name_ro",
			},
		} {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				ws := newClientStubWorkspace(t)
				script := "set -euo pipefail\n" +
					"source scripts/internal/client_failures.sh\n" +
					tc.setup +
					fmt.Sprintf("if client_run_request_status_name_is_valid %q; then\n", tc.target) +
					"  rc=0\n" +
					"else\n" +
					"  rc=$?\n" +
					"fi\n" +
					"printf 'rc=%s\\n' \"${rc}\"\n"
				run := runClientFailuresScript(t, ws, script, nil)
				if run.exitCode != 0 {
					t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
				}
				if !strings.Contains(run.output, "rc=1\n") {
					t.Errorf("output lacks rc=1:\n%s", run.output)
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
			})
		}
	})

	t.Run("fills a local variable of the caller", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		script := "set -euo pipefail\n" +
			"source scripts/internal/client_failures.sh\n" +
			"fetch_status() {\n" +
			"  local status_name_value=\"untouched\"\n" +
			"  client_run_request GET \"${ES_URL}/v1/executions/run-0123456789abcdef/status\" \"\" " +
			"\"${TMPDIR}/status-response.json\" \"\" \"${CALLER_CERT}\" \"${CALLER_KEY}\" " +
			"\"${TMPDIR}/status-stderr\" status_name_value\n" +
			"  printf 'value=%s\\n' \"${status_name_value}\"\n" +
			"}\n" +
			"fetch_status\n"
		run := runClientFailuresScript(t, ws, script, nil)
		if run.exitCode != 0 {
			t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
		}
		if got := strings.TrimSpace(run.output); got != "value=200" {
			t.Errorf("output %q, want value=200", got)
		}
		if got, want := strings.Join(stubCallPaths(run.calls), "\n"), "GET /v1/executions/run-0123456789abcdef/status"; got != want {
			t.Fatalf("requests\n  %s\nwant\n  %s", got, want)
		}
	})
}

func TestClientScriptsGuardEveryCommandSubstitution(t *testing.T) {
	for _, rel := range []string{
		"scripts/40_submit.sh",
		"scripts/60_execute_loop.sh",
		"scripts/internal/client_failures.sh",
	} {
		body, err := os.ReadFile(repoPath(rel))
		if err != nil {
			t.Fatal(err)
		}
		if rel != "scripts/internal/client_failures.sh" &&
			!strings.Contains(string(body), `[[ "${BASH_SUBSHELL:-0}" != "0" ]]`) {
			t.Errorf("%s lacks the exit-handler subshell guard", rel)
		}
		for number, line := range strings.Split(string(body), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			if strings.HasPrefix(strings.TrimSpace(line), `SCRIPT_DIR="$(cd `) {
				continue
			}
			for index := 0; index < len(line); index++ {
				if !strings.HasPrefix(line[index:], "$(") {
					continue
				}
				rest := line[index+2:]
				if strings.HasPrefix(rest, "(") || strings.HasPrefix(rest, "client_subshell_prepare") {
					continue
				}
				t.Errorf("%s:%d has an unguarded command substitution: %s", rel, number+1, line)
				break
			}
		}
	}
}

// A lifecycle helper already has a run ID, so its temporary-file failure
// advice does not say that no request was sent, for status, logs or cancel.
func TestLifecycleTemporaryTransportFailureDoesNotSayNoRequestSent(t *testing.T) {
	for _, tc := range []struct {
		name  string
		phase string
		env   map[string]string
		calls string
	}{
		{
			name:  "status",
			phase: "lifecycle",
			env: map[string]string{
				"STUB_STATUS_CURL_EXIT": "125",
				"STUB_STATUS_STDERR":    "stand-in failure\n",
			},
			calls: "GET /v1/executions/run-0123456789abcdef/status",
		},
		{
			name:  "logs",
			phase: "logs",
			env: map[string]string{
				"STUB_LOGS_CURL_EXIT": "125",
				"STUB_LOGS_STDERR":    "stand-in failure\n",
			},
			calls: "GET /v1/executions/run-0123456789abcdef/status\nGET /v1/executions/run-0123456789abcdef/logs",
		},
		{
			name:  "cancel",
			phase: "cancel",
			env: map[string]string{
				"DO_CANCEL":             "1",
				"STUB_CANCEL_CURL_EXIT": "125",
				"STUB_CANCEL_STDERR":    "stand-in failure\n",
			},
			calls: "GET /v1/executions/run-0123456789abcdef/status\nGET /v1/executions/run-0123456789abcdef/logs\nPOST /v1/executions/run-0123456789abcdef:cancel",
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			env := map[string]string{"RUN_ID": "run-0123456789abcdef"}
			for name, value := range tc.env {
				env[name] = value
			}
			run := ws.run(t, "bash", "scripts/50_lifecycle.sh", nil, env)
			if run.exitCode != temporaryFileExitCode {
				t.Fatalf("exit code %d, want %d:\n%s", run.exitCode, temporaryFileExitCode, run.output)
			}
			if got := strings.Join(stubCallPaths(run.calls), "\n"); got != tc.calls {
				t.Errorf("requests\n  %s\nwant\n  %s\n%s", got, tc.calls, run.output)
			}
			for _, want := range []string{
				tc.phase + ": failed\n",
				"failure category: " + temporaryFileCategory + "\n",
				"message: cannot create a temporary file in " + ws.dir + "\n",
				"Free space in the temporary folder named in the message, or set TMPDIR to a writable folder with free space before retrying " + tc.phase + ".",
			} {
				if !strings.Contains(run.output, want) {
					t.Errorf("output lacks %q:\n%s", want, run.output)
				}
			}
			if strings.Contains(run.output, "No request was sent.") {
				t.Errorf("%s with a run ID says no request was sent:\n%s", tc.phase, run.output)
			}
		})
	}
}

func TestTemporaryFileTransportNextStepHonoursNoRetry(t *testing.T) {
	got, err := runClientFailuresFunction(t, "client_next_step_for_transport_failure",
		"execution", "125", "cannot create a temporary file", temporaryFileCategory, "false")
	if err != nil {
		t.Fatalf("next step: %v\n%s", err, got)
	}
	want := "Free space in the temporary folder named in the message, " +
		"or set TMPDIR to a writable folder with free space." + clientFailureAdviceEnd("input")
	if got != want {
		t.Errorf("next step\ngot:\n%s\nwant:\n%s", got, want)
	}
}
