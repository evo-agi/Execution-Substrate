package scripts_test

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func runClientFailuresRulesRawFunction(t *testing.T, function string, args ...string) (string, error) {
	t.Helper()
	script := `source "$1" && shift && "$@"`
	command := exec.Command("bash", append([]string{
		"-c", script, "client-failures-rules-test",
		repoPath("scripts/internal/client_failures.sh"), function,
	}, args...)...)
	command.Dir = executionSubstrateRepoRoot
	output, err := command.CombinedOutput()
	return string(output), err
}

func TestClientFailuresRulesCategoriesAliasesKeysAndDiagnostics(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		label   string
		key     string
		aliases []string
	}{
		{
			name:    "auth",
			label:   "caller authorization / credential failure",
			key:     "auth",
			aliases: []string{"auth", "authorization", "credential", "credentials"},
		},
		{
			name:    "trust",
			label:   "trust / evidence / admission failure",
			key:     "trust",
			aliases: []string{"trust", "evidence", "admission"},
		},
		{
			name:    "runtime-config",
			label:   "runtime-config reference or blob failure",
			key:     "runtime-config",
			aliases: []string{"runtime-config", "runtime_config", "config", "runtime"},
		},
		{
			name:    "readiness",
			label:   "service health / readiness failure",
			key:     "readiness",
			aliases: []string{"readiness", "health"},
		},
		{
			name:    "substrate",
			label:   "substrate failure (Docker / Nomad / runtime availability)",
			key:     "substrate",
			aliases: []string{"substrate", "runtime-availability", "runtime_availability"},
		},
		{
			name:    "execution",
			label:   "execution failure after successful submit",
			key:     "execution",
			aliases: []string{"execution", "lifecycle"},
		},
		{
			name:    "input",
			label:   "invalid input",
			key:     "input",
			aliases: []string{"input", "invalid-input", "invalid_input", "misuse"},
		},
		{
			name:    "policy",
			label:   "admission policy refusal",
			key:     "policy",
			aliases: []string{"policy", "admission-policy", "admission_policy"},
		},
		{
			name:    "temporary-file",
			label:   "local temporary file failure",
			key:     "input",
			aliases: []string{"temporary-file", "temporary_file", "temp-file", "temp_file"},
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cases := append([]string{}, tc.aliases...)
			cases = append(cases, strings.ToUpper(tc.label), " "+tc.label+" ")
			for _, alias := range cases {
				got, err := runClientFailuresFunction(t, "client_normalize_category", alias)
				if err != nil {
					t.Fatalf("normalize %q: %v\n%s", alias, err, got)
				}
				if got != tc.label {
					t.Errorf("normalize %q = %q, want %q", alias, got, tc.label)
				}
			}
			for _, alias := range tc.aliases {
				key, err := runClientFailuresFunction(t, "client_category_key", alias)
				if err != nil {
					t.Fatalf("category key %q: %v\n%s", alias, err, key)
				}
				if key != tc.key {
					t.Errorf("category key %q = %q, want %q", alias, key, tc.key)
				}
			}
			command, err := runClientFailuresFunction(t, "client_diagnostics_command_for_category", tc.label)
			if err != nil {
				t.Fatalf("diagnostics command: %v\n%s", err, command)
			}
			wantCommand := "scripts/70_diagnostics.sh --category " + tc.key
			if command != wantCommand {
				t.Errorf("diagnostics command = %q, want %q", command, wantCommand)
			}
			instruction, err := runClientFailuresFunction(t, "client_diagnostics_instruction_for_category", tc.label)
			if err != nil {
				t.Fatalf("diagnostics instruction: %v\n%s", err, instruction)
			}
			if tc.name == "execution" {
				for _, want := range []string{"scripts/70_diagnostics.sh --run-id <run_id>", "scripts/70_diagnostics.sh --category execution"} {
					if !strings.Contains(instruction, want) {
						t.Errorf("execution diagnostics instruction lacks %q: %s", want, instruction)
					}
				}
				return
			}
			wantInstruction := "Run " + wantCommand + " to collect the bounded diagnostics bundle."
			if instruction != wantInstruction {
				t.Errorf("diagnostics instruction = %q, want %q", instruction, wantInstruction)
			}
		})
	}
	for _, function := range []string{"client_normalize_category", "client_category_key", "client_diagnostics_command_for_category"} {
		output, err := runClientFailuresFunction(t, function, "no-such-category")
		if err == nil {
			t.Errorf("%s accepted an unknown category: %q", function, output)
		}
		if output != "" {
			t.Errorf("%s printed %q for an unknown category, want no output", function, output)
		}
	}
	output, err := runClientFailuresFunction(t, "client_diagnostics_instruction_for_category", "no-such-category")
	if err == nil || output != "" {
		t.Errorf("unknown diagnostics instruction: %q (error %v), want refusal with no output", output, err)
	}
}

func TestClientFailuresRulesNextStepAdviceEveryCategoryAndFallback(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		label  string
		key    string
		advice string
		retry  string
	}{
		{
			name:   "auth",
			label:  authCategory,
			key:    "auth",
			advice: "Verify CALLER_CERT and CALLER_KEY are your caller identity's certificate and key",
			retry:  ", then retry submit.",
		},
		{
			name:   "trust",
			label:  trustCategory,
			key:    "trust",
			advice: "Check the published artifact, aggregate evidence, and EGS trust inputs",
			retry:  "before retrying submit.",
		},
		{
			name:   "runtime-config",
			label:  "runtime-config reference or blob failure",
			key:    "runtime-config",
			advice: "ES_CONFIG.runtime_config.workload_zone_vault_config_ref.digest points at a readable ARS JSON blob",
		},
		{
			name:   "readiness",
			label:  readinessCategory,
			key:    "readiness",
			advice: "Re-run scripts/01_bringup.sh check and restore service health or prepare-ready state",
			retry:  "before retrying submit.",
		},
		{
			name:   "substrate",
			label:  substrateCategory,
			key:    "substrate",
			advice: "Re-run scripts/01_bringup.sh check, then verify Docker, required runtime-profile images, Nomad leader/client readiness, and ES submit config",
			retry:  "before retrying submit.",
		},
		{
			name:   "execution",
			label:  "execution failure after successful submit",
			key:    "execution",
			advice: "Inspect lifecycle status/logs for the run. Every post-claim outcome retains host staging under execution.staging_root_dir/<run_id>",
		},
		{
			name:   "input",
			label:  inputCategory,
			key:    "input",
			advice: "Check request JSON, env vars, readable file paths, and run_id values",
			retry:  "before retrying submit.",
		},
		{
			name:   "policy",
			label:  policyRefusalCategory,
			key:    "policy",
			advice: "ES admission policy does not permit this run as requested",
			retry:  "retrying submit unchanged is refused again",
		},
		{
			name:   "temporary-file",
			label:  temporaryFileCategory,
			key:    "input",
			advice: "No request was sent. Free space in the temporary folder named in the message",
			retry:  "before retrying submit.",
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			next, err := runClientFailuresFunction(t, "client_next_step_for_category", tc.label, "submit")
			if err != nil {
				t.Fatalf("next step: %v\n%s", err, next)
			}
			for _, want := range []string{
				tc.advice,
				"scripts/70_diagnostics.sh --category " + tc.key,
				"Governed Execution ES System Bring-Up.md",
			} {
				if !strings.Contains(next, want) {
					t.Errorf("next step lacks %q: %s", want, next)
				}
			}
			if tc.retry == "" && strings.Contains(next, "before retrying submit") {
				t.Errorf("execution advice asks to retry the request: %s", next)
			}
			if tc.retry != "" && !strings.Contains(next, tc.retry) {
				t.Errorf("next step lacks retry instruction %q: %s", tc.retry, next)
			}
		})
	}
	next, err := runClientFailuresFunction(t, "client_next_step_for_category", "no-such-category", "prepare")
	if err != nil {
		t.Fatalf("fallback advice: %v\n%s", err, next)
	}
	for _, want := range []string{"Inspect the response below", "retry", "Governed Execution ES System Bring-Up.md"} {
		if !strings.Contains(next, want) {
			t.Errorf("fallback advice lacks %q: %s", want, next)
		}
	}
	next, err = runClientFailuresFunction(t, "client_next_step_for_category", "no-such-category", "prepare", "", "false")
	if err != nil {
		t.Fatalf("fallback advice without retry: %v\n%s", err, next)
	}
	if !strings.Contains(next, "Inspect the response below") {
		t.Errorf("fallback advice without retry is missing its lead: %s", next)
	}
	if strings.Contains(next, "retry") {
		t.Errorf("fallback advice without retry still tells the caller to retry: %s", next)
	}
}

func TestClientFailuresRulesAfterAcceptAdviceKeepsLeadSuffixAndCause(t *testing.T) {
	t.Parallel()
	const callerAdvice = " If this keeps happening, check that CALLER_CERT is valid and signed by the CA that the service trusts."
	acceptedLead := "ES accepted the submit, so the run goes on. Do not submit it again. Follow it with RUN_ID=run-0123456789abcdef scripts/50_lifecycle.sh. "
	endedLead := "The run has ended. Do not submit it again. See how it ended with RUN_ID=run-0123456789abcdef scripts/50_lifecycle.sh. "
	readinessAdvice := "Re-run scripts/01_bringup.sh check and restore service health or prepare-ready state."
	next, err := runClientFailuresFunction(t, "client_next_step_for_transport_failure_after_accept",
		"execution", "52", readinessCategory, "run-0123456789abcdef", "false")
	if err != nil {
		t.Fatalf("accepted transport advice: %v\n%s", err, next)
	}
	if next != acceptedLead+readinessAdvice+clientFailureAdviceEnd("readiness")+callerAdvice {
		t.Errorf("accepted transport advice\ngot:\n%s\nwant:\n%s", next, acceptedLead+readinessAdvice+clientFailureAdviceEnd("readiness")+callerAdvice)
	}
	next, err = runClientFailuresFunction(t, "client_next_step_for_transport_failure_after_accept",
		"execution", "60", inputCategory, "run-0123456789abcdef", "true")
	if err != nil {
		t.Fatalf("ended certificate advice: %v\n%s", err, next)
	}
	for _, want := range []string{
		endedLead,
		"Check that CA_CERT is the CA that signed the service's certificate",
		"If curl names no reason, also check that your own CALLER_CERT has not expired.",
		"scripts/70_diagnostics.sh --category input",
	} {
		if !strings.Contains(next, want) {
			t.Errorf("ended certificate advice lacks %q: %s", want, next)
		}
	}
	if strings.Contains(next, "before retrying") {
		t.Errorf("ended run advice asks to retry: %s", next)
	}
	if strings.Contains(next, callerAdvice) {
		t.Errorf("curl exit 60 received the caller-certificate suffix: %s", next)
	}
	next, err = runClientFailuresFunction(t, "client_next_step_for_transport_failure_after_accept",
		"execution", "52", inputCategory, "run-0123456789abcdef", "false")
	if err != nil {
		t.Fatalf("accepted input advice: %v\n%s", err, next)
	}
	if !strings.HasPrefix(next, acceptedLead+"Check request JSON") {
		t.Errorf("accepted input advice got wrong lead or cause: %s", next)
	}
	if !strings.HasSuffix(next, callerAdvice) {
		t.Errorf("accepted input advice lacks the caller-certificate suffix: %s", next)
	}
	next, err = runClientFailuresFunction(t, "client_next_step_for_http_failure_after_accept",
		"submit", "409", "artifact_fact_conflict", inputCategory, "run-0123456789abcdef", "false")
	if err != nil {
		t.Fatalf("accepted HTTP advice: %v\n%s", err, next)
	}
	if !strings.HasPrefix(next, acceptedLead+"Check request JSON") {
		t.Errorf("accepted HTTP advice got wrong lead or category advice: %s", next)
	}
	if want := "scripts/70_diagnostics.sh --category input"; !strings.Contains(next, want) {
		t.Errorf("accepted HTTP advice lacks %q: %s", want, next)
	}
	for _, retry := range []string{"before retrying", "For artifact_fact_conflict"} {
		if strings.Contains(next, retry) {
			t.Errorf("accepted HTTP advice asks to retry after accept, with %q: %s", retry, next)
		}
	}
}

func TestClientFailuresRulesAcceptedFollowUpAndSaveFailureLines(t *testing.T) {
	t.Parallel()
	output, err := runClientFailuresFunction(t, "client_print_accepted_run_save_failure",
		"/tmp/submit-response.json", "run-0123456789abcdef")
	if err != nil {
		t.Fatalf("accepted save failure: %v\n%s", err, output)
	}
	for _, want := range []string{
		"submit: could not save the response to /tmp/submit-response.json",
		"the run goes on",
		"RUN_ID=run-0123456789abcdef",
		"scripts/50_lifecycle.sh",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("accepted save failure lacks %q: %s", want, output)
		}
	}
	output, err = runClientFailuresFunction(t, "client_print_submit_response_save_failure", "/tmp/submit-response.json")
	if err != nil {
		t.Fatalf("submit save failure: %v\n%s", err, output)
	}
	want := "submit: could not save the response to /tmp/submit-response.json"
	if output != want {
		t.Errorf("submit save failure = %q, want %q", output, want)
	}
	output, err = runClientFailuresFunction(t, "client_print_accepted_run_follow_up", "run-0123456789abcdef")
	if err != nil {
		t.Fatalf("accepted follow up: %v\n%s", err, output)
	}
	want = "submit: ES accepted the submit, so the run goes on. Do not submit it again. Follow it with RUN_ID=run-0123456789abcdef scripts/50_lifecycle.sh."
	if output != want {
		t.Errorf("accepted follow up = %q, want %q", output, want)
	}
}

func TestClientFailuresRulesInterruptedSubmitAdvice(t *testing.T) {
	t.Parallel()
	withStatus, err := runClientFailuresFunction(t, "client_interrupted_submit_message", "202")
	if err != nil {
		t.Fatalf("interrupted message with status: %v\n%s", err, withStatus)
	}
	withoutStatus, err := runClientFailuresFunction(t, "client_interrupted_submit_message", "")
	if err != nil {
		t.Fatalf("interrupted message without status: %v\n%s", err, withoutStatus)
	}
	if !strings.Contains(withStatus, "handled") {
		t.Errorf("interrupted message with an answer does not say it was unhandled: %s", withStatus)
	}
	if !strings.Contains(withoutStatus, "arrived") || strings.Contains(withoutStatus, "handled") {
		t.Errorf("interrupted message without an answer is wrong: %s", withoutStatus)
	}
	next, err := runClientFailuresFunction(t, "client_interrupted_submit_next_step", readinessCategory, "202")
	if err != nil {
		t.Fatalf("interrupted next step with status: %v\n%s", err, next)
	}
	for _, want := range []string{
		"The answer to submit was not handled, so ES may have started this run.",
		"Do not submit again yet",
		"Nomad for a new exec-run-... job first",
	} {
		if !strings.Contains(next, want) {
			t.Errorf("interrupted advice with an answer lacks %q: %s", want, next)
		}
	}
	next, err = runClientFailuresFunction(t, "client_interrupted_submit_next_step", readinessCategory, "")
	if err != nil {
		t.Fatalf("interrupted next step without status: %v\n%s", err, next)
	}
	if !strings.Contains(next, "No answer to submit arrived, so ES may have started this run.") {
		t.Errorf("interrupted advice without an answer lacks its lead: %s", next)
	}
}

func TestClientFailuresRulesResponseHelpersTrimAndFallback(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeClientFailuresRulesFile := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	trimmed, err := runClientFailuresRulesRawFunction(t, "client_trimmed_file", writeClientFailuresRulesFile("trim.txt", []byte("  hello world \n\n")))
	if err != nil || trimmed != "hello world\n" {
		t.Errorf("trimmed response = %q (error %v), want hello world with one newline", trimmed, err)
	}
	missing, err := runClientFailuresRulesRawFunction(t, "client_trimmed_file", filepath.Join(dir, "missing"))
	if err != nil || missing != "\n" {
		t.Errorf("missing trimmed response = %q (error %v), want one empty line", missing, err)
	}
	replaced, err := runClientFailuresRulesRawFunction(t, "client_trimmed_file", writeClientFailuresRulesFile("bad-utf8.txt", []byte{0xff, 'a'}))
	if err != nil || replaced != "\uFFFDa\n" {
		t.Errorf("invalid UTF-8 response = %q (error %v), want replacement character and a", replaced, err)
	}
	for _, tc := range []struct {
		name, body, want string
	}{
		{"padded code", `{"code":"  network_access_not_granted  "}`, "network_access_not_granted\n"},
		{"numeric code", `{"code":7}`, "7\n"},
		{"null code", `{"code":null}`, "\n"},
		{"missing code", `{}`, "\n"},
		{"invalid JSON", `{"code":`, "\n"},
		{"array body", `[]`, "\n"},
	} {
		path := writeClientFailuresRulesFile("code.json", []byte(tc.body))
		got, err := runClientFailuresRulesRawFunction(t, "client_response_error_code", path)
		if err != nil || got != tc.want {
			t.Errorf("%s: code = %q (error %v), want %q", tc.name, got, err, tc.want)
		}
	}
	code, err := runClientFailuresRulesRawFunction(t, "client_response_error_code", filepath.Join(dir, "missing-code"))
	if err != nil || code != "\n" {
		t.Errorf("missing code file = %q (error %v), want one empty line", code, err)
	}
	for _, tc := range []struct {
		name, body, want string
	}{
		{"message preferred", `{"message":"  boom  ","error":"other"}`, "boom\n"},
		{"error fallback", `{"error":" fallback "}`, "fallback\n"},
		{"empty message falls to error", `{"message":"","error":"fallback"}`, "fallback\n"},
		{"raw text trimmed", "  not json body \n", "not json body\n"},
		{"malformed JSON raw", "{cut", "{cut\n"},
		{"missing message and error", `{"code":"x"}`, "\n"},
		{"array body raw", "[]", "[]\n"},
	} {
		path := writeClientFailuresRulesFile("message.json", []byte(tc.body))
		got, err := runClientFailuresRulesRawFunction(t, "client_response_error_message", path)
		if err != nil || got != tc.want {
			t.Errorf("%s: message = %q (error %v), want %q", tc.name, got, err, tc.want)
		}
	}
	message, err := runClientFailuresRulesRawFunction(t, "client_response_error_message", filepath.Join(dir, "missing-message"))
	if err != nil || message != "\n" {
		t.Errorf("missing message file = %q (error %v), want one empty line", message, err)
	}
}

func TestClientFailuresRulesPublishAnswerDisplayEscapesControlClasses(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"C1 controls", `{"artifact_digest":"bad\u0085\u009f"}`, `bad\x85\x9f`},
		{"line separator", `{"artifact_digest":"bad\u2029"}`, `bad\u2029`},
		{"high surrogate boundary", `{"artifact_digest":"bad\udfff"}`, `bad\udfff`},
	} {
		path := writeClientFailureTextFile(t, "publish-answer.json", tc.body)
		got, err := runClientFailuresFunction(t, "client_publish_response_artifact_digest", path)
		if err == nil {
			t.Errorf("%s: unusable digest accepted: %q", tc.name, got)
			continue
		}
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
			t.Errorf("%s: exit error %v, want exit code 2", tc.name, err)
		}
		if got != tc.want {
			t.Errorf("%s: display = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestClientFailuresRulesPublishAnswerMissingAndValidDigests(t *testing.T) {
	t.Parallel()
	digest := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	valid := writeClientFailureTextFile(t, "valid.json", `{"artifact_digest":"`+digest+`"}`)
	got, err := runClientFailuresFunction(t, "client_publish_response_artifact_digest", valid)
	if err != nil || got != digest {
		t.Errorf("valid artifact digest = %q (error %v), want %q", got, err, digest)
	}
	for _, tc := range []struct {
		name string
		body string
		code int
	}{
		{"missing field", `{"status":"submitted"}`, 1},
		{"empty string", `{"artifact_digest":""}`, 1},
		{"null field", `{"artifact_digest":null}`, 1},
		{"JSON array", `[]`, 3},
		{"malformed JSON", `{"artifact_digest":`, 3},
	} {
		path := writeClientFailureTextFile(t, "missing.json", tc.body)
		got, err := runClientFailuresFunction(t, "client_publish_response_artifact_digest", path)
		if err == nil {
			t.Errorf("%s: unusable publish answer accepted: %q", tc.name, got)
			continue
		}
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != tc.code {
			t.Errorf("%s: exit error %v, want exit code %d", tc.name, err, tc.code)
		}
		if got != "" {
			t.Errorf("%s: missing or unusable publish answer printed %q, want no display", tc.name, got)
		}
	}
}

func TestClientFailuresRulesReportSectionsAndLocalAdvice(t *testing.T) {
	t.Parallel()
	empty := writeClientFailureTextFile(t, "empty", "")
	payload, err := runClientFailuresFunction(t, "client_print_payload", empty)
	if err != nil || payload != "(empty response)" {
		t.Errorf("empty payload = %q (error %v), want (empty response)", payload, err)
	}
	prettyPath := writeClientFailureTextFile(t, "pretty.json", `{"b":2,"a":1}`)
	pretty, err := runClientFailuresFunction(t, "client_print_payload", prettyPath)
	if err != nil {
		t.Fatalf("pretty payload: %v\n%s", err, pretty)
	}
	for _, want := range []string{"{\n", "\"b\": 2", "\"a\": 1", "\n}"} {
		if !strings.Contains(pretty, want) {
			t.Errorf("pretty payload lacks %q: %q", want, pretty)
		}
	}
	rawPath := writeClientFailureTextFile(t, "raw", "plain body\n")
	raw, err := runClientFailuresFunction(t, "client_print_payload", rawPath)
	if err != nil || raw != "plain body" {
		t.Errorf("raw payload = %q (error %v), want plain body", raw, err)
	}

	transport, err := runClientFailuresFunction(t, "client_report_transport_failure",
		"prepare", "28", empty, "https://es.stub.test:8445/v1/executions:prepare")
	if err != nil {
		t.Fatalf("transport report: %v\n%s", err, transport)
	}
	for _, want := range []string{
		"failure category: " + readinessCategory,
		"message: curl failed for https://es.stub.test:8445/v1/executions:prepare",
		"before retrying prepare.",
	} {
		if !strings.Contains(transport, want) {
			t.Errorf("transport report lacks %q:\n%s", want, transport)
		}
	}
	if strings.Contains(transport, "curl stderr:") {
		t.Errorf("transport report with empty stderr printed a curl stderr section:\n%s", transport)
	}

	httpReport, err := runClientFailuresFunction(t, "client_report_http_failure", "prepare", "502", empty)
	if err != nil {
		t.Fatalf("empty HTTP report: %v\n%s", err, httpReport)
	}
	for _, want := range []string{
		"prepare: failed\n",
		"failure category: " + readinessCategory + "\n",
		"http status: 502\n",
		"message: unexpected HTTP 502 response\n",
		"response:\n(empty response)",
	} {
		if !strings.Contains(httpReport, want) {
			t.Errorf("empty HTTP report lacks %q:\n%s", want, httpReport)
		}
	}
	if strings.Contains(httpReport, "service code:") {
		t.Errorf("empty HTTP report printed a service code line:\n%s", httpReport)
	}
	bodyPath := writeClientFailureTextFile(t, "body", "plain failure body")
	httpReport, err = runClientFailuresFunction(t, "client_report_http_failure", "prepare", "500", bodyPath)
	if err != nil {
		t.Fatalf("raw HTTP report: %v\n%s", err, httpReport)
	}
	if !strings.Contains(httpReport, "response:\nplain failure body") {
		t.Errorf("HTTP report did not print the raw response body:\n%s", httpReport)
	}

	custom, err := runClientFailuresFunction(t, "client_report_local_failure", "prepare", inputCategory, "boom", "custom next step")
	if err != nil {
		t.Fatalf("local failure: %v\n%s", err, custom)
	}
	if !strings.Contains(custom, "next: custom next step") {
		t.Errorf("local failure did not use its supplied next step:\n%s", custom)
	}
	if strings.Contains(custom, "scripts/70_diagnostics.sh") {
		t.Errorf("local failure replaced its supplied next step:\n%s", custom)
	}

	tempMessage, err := runClientFailuresFunction(t, "client_temporary_file_failure_message", "/custom/folder")
	if err != nil || tempMessage != "cannot create a temporary file in /custom/folder" {
		t.Errorf("temporary failure message = %q (error %v), want custom folder", tempMessage, err)
	}
	temporary, err := runClientFailuresFunction(t, "client_report_temporary_file_failure", "submit", "/custom/folder")
	if err != nil {
		t.Fatalf("temporary report: %v\n%s", err, temporary)
	}
	for _, want := range []string{
		"local temporary file failure",
		"message: cannot create a temporary file in /custom/folder\n",
		"before retrying submit.",
	} {
		if !strings.Contains(temporary, want) {
			t.Errorf("temporary report lacks %q:\n%s", want, temporary)
		}
	}
}

func TestClientFailuresRulesFailureReportOptionalFieldsAndFlag(t *testing.T) {
	t.Parallel()
	ws := newClientStubWorkspace(t)
	script := "source scripts/internal/client_failures.sh\n" +
		"client_print_failure_report \"alpha\" \"invalid input\" \"boom\" \"do next\"\n" +
		"printf 'flag=%s\\n' \"${CLIENT_FAILURE_REPORTED}\"\n"
	run := runClientFailuresScript(t, ws, script, nil)
	if run.exitCode != 0 {
		t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
	}
	for _, want := range []string{
		"alpha: failed\n",
		"failure category: invalid input\n",
		"message: boom\n",
		"next: do next\n",
		"flag=true\n",
	} {
		if !strings.Contains(run.output, want) {
			t.Errorf("failure report lacks %q:\n%s", want, run.output)
		}
	}
	for _, wrong := range []string{"http status:", "service code:"} {
		if strings.Contains(run.output, wrong) {
			t.Errorf("failure report with empty status and code printed %q:\n%s", wrong, run.output)
		}
	}
	script = "source scripts/internal/client_failures.sh\n" +
		"client_print_failure_report \"alpha\" \"invalid input\" \"boom\" \"do next\" \"503\" \"submission_failed\"\n"
	run = runClientFailuresScript(t, ws, script, nil)
	if run.exitCode != 0 {
		t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
	}
	for _, want := range []string{"http status: 503\n", "service code: submission_failed\n"} {
		if !strings.Contains(run.output, want) {
			t.Errorf("failure report with status and code lacks %q:\n%s", want, run.output)
		}
	}
}

func TestClientFailuresRulesTemporaryFileExitReport(t *testing.T) {
	t.Parallel()
	ws := newClientStubWorkspace(t)
	script := "source scripts/internal/client_failures.sh\n" +
		"client_exit_temporary_file_failure \"submit\" \"/custom/folder\"\n" +
		"printf 'after\\n'\n"
	run := runClientFailuresScript(t, ws, script, nil)
	if run.exitCode != temporaryFileExitCode {
		t.Fatalf("exit code %d, want %d:\n%s", run.exitCode, temporaryFileExitCode, run.output)
	}
	for _, want := range []string{
		"submit: failed\n",
		"failure category: " + temporaryFileCategory + "\n",
		"message: cannot create a temporary file in /custom/folder\n",
		"before retrying submit.",
	} {
		if !strings.Contains(run.output, want) {
			t.Errorf("temporary exit report lacks %q:\n%s", want, run.output)
		}
	}
	if strings.Contains(run.output, "after\n") {
		t.Errorf("temporary exit report did not end the script:\n%s", run.output)
	}
}

func TestClientFailuresRulesRequestLinePrintsResolveAndBodyOnlyWhenGiven(t *testing.T) {
	t.Parallel()
	ws := newClientStubWorkspace(t)
	url := "https://es.stub.test:8445/v1/executions:prepare"
	body := filepath.Join(ws.dir, "body.json")
	resolve := "es.stub.test:8445:127.0.0.1"
	script := "source scripts/internal/client_failures.sh\n" +
		"client_print_request_line POST \"${ES_URL}/v1/executions:prepare\" \"${BODY}\" \"${RESOLVE}\"\n"
	run := runClientFailuresScript(t, ws, script, map[string]string{"BODY": body, "RESOLVE": resolve})
	if run.exitCode != 0 {
		t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
	}
	for _, want := range []string{"--resolve", resolve, "--data @" + body, "Content-Type", "application/json", url} {
		if !strings.Contains(run.output, want) {
			t.Errorf("request line lacks %q: %s", want, run.output)
		}
	}
	script = "source scripts/internal/client_failures.sh\n" +
		"client_print_request_line GET \"${ES_URL}/v1/executions/run-0123456789abcdef/status\" \"\" \"\"\n"
	run = runClientFailuresScript(t, ws, script, nil)
	if run.exitCode != 0 {
		t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
	}
	for _, wrong := range []string{"--resolve", "--data"} {
		if strings.Contains(run.output, wrong) {
			t.Errorf("request line without resolve or body printed %q: %s", wrong, run.output)
		}
	}
}

func TestClientFailuresRulesCurlArgumentsAndMalformedHTTPStatus(t *testing.T) {
	t.Parallel()
	const standIn = `#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
with open(os.environ["CLIENT_FAILURES_RULES_ARGS"], "a", encoding="utf-8") as log:
    log.write(json.dumps(args) + "\n")
output = None
write_out = None
for index, arg in enumerate(args):
    if arg == "--output":
        output = args[index + 1]
    elif arg == "--write-out":
        write_out = args[index + 1]
if output is not None:
    with open(output, "wb") as handle:
        handle.write(b"stub answer")
if write_out is not None:
    http_code = os.environ.get("CLIENT_FAILURES_RULES_HTTP_CODE", "200")
    if http_code == "EMPTY_STATUS":
        http_code = ""
    sys.stdout.write(write_out.replace("%{http_code}", http_code))
leftover_path = os.environ.get("CLIENT_FAILURES_RULES_LEFTOVERS")
if leftover_path:
    leftovers = []
    for root, _, names in os.walk(os.environ["TMPDIR"]):
        for name in names:
            if name.startswith("client-run-request-status."):
                leftovers.append(os.path.join(root, name))
    with open(leftover_path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(leftovers) + ("\n" if leftovers else ""))
`
	readClientFailuresRulesArgs := func(t *testing.T, path string) []string {
		t.Helper()
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(string(body)), "\n")
		if len(lines) != 1 {
			t.Fatalf("curl stand-in logged %d calls, want 1:\n%s", len(lines), body)
		}
		var args []string
		if err := json.Unmarshal([]byte(lines[0]), &args); err != nil {
			t.Fatalf("decode curl args %q: %v", lines[0], err)
		}
		return args
	}
	hasClientFailuresRulesArgValue := func(args []string, flag string) (string, bool) {
		for index := 0; index+1 < len(args); index++ {
			if args[index] == flag {
				return args[index+1], true
			}
		}
		return "", false
	}
	hasClientFailuresRulesFlag := func(args []string, flag string) bool {
		for _, arg := range args {
			if arg == flag {
				return true
			}
		}
		return false
	}
	t.Run("GET without body or resolve", func(t *testing.T) {
		t.Parallel()
		ws := newClientStubWorkspace(t)
		if err := os.WriteFile(filepath.Join(ws.bin, "curl"), []byte(standIn), 0o700); err != nil {
			t.Fatal(err)
		}
		argsLog := filepath.Join(ws.dir, "curl-args.jsonl")
		response := filepath.Join(ws.dir, "response")
		stderr := filepath.Join(ws.dir, "stderr")
		leftovers := filepath.Join(ws.dir, "status-leftovers")
		script := "source scripts/internal/client_failures.sh\n" +
			"client_create_temporary_file \"prepare\" kept_file\n" +
			"status_value=untouched\n" +
			"client_run_request GET \"${ES_URL}/v1/executions/run-0123456789abcdef/status\" \"\" " +
			"\"${RESPONSE}\" \"\" \"${CALLER_CERT}\" \"${CALLER_KEY}\" \"${STDERR}\" status_value\n" +
			"printf 'status=%s\\n' \"${status_value}\"\n" +
			"if [[ -d \"${CLIENT_TEMPORARY_FOLDER}\" ]]\n" +
			"then\n" +
			"  printf 'folder=present\\n'\n" +
			"else\n" +
			"  printf 'folder=gone\\n'\n" +
			"fi\n" +
			"if [[ -e \"${CLIENT_TEMPORARY_FOLDER}/request.pid\" ]]\n" +
			"then\n" +
			"  printf 'pid_file=present\\n'\n" +
			"else\n" +
			"  printf 'pid_file=gone\\n'\n" +
			"fi\n" +
			"printf 'pid_var=%s\\n' \"${CLIENT_REQUEST_PID_FILE:-}\"\n" +
			"client_cleanup_request_status_files\n"
		run := runClientFailuresScript(t, ws, script, map[string]string{
			"CLIENT_FAILURES_RULES_ARGS":      argsLog,
			"CLIENT_FAILURES_RULES_LEFTOVERS": leftovers,
			"RESPONSE":                        response,
			"STDERR":                          stderr,
		})
		if run.exitCode != 0 {
			t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
		}
		for _, want := range []string{"status=200\n", "folder=present\n", "pid_file=gone\n", "pid_var=\n"} {
			if !strings.Contains(run.output, want) {
				t.Errorf("request output lacks %q:\n%s", want, run.output)
			}
		}
		leftBody, err := os.ReadFile(leftovers)
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(string(leftBody)) != "" {
			t.Errorf("status temp files remained while curl ran: %s", leftBody)
		}
		args := readClientFailuresRulesArgs(t, argsLog)
		for _, flag := range []string{"--silent", "--show-error"} {
			if !hasClientFailuresRulesFlag(args, flag) {
				t.Errorf("curl call lacks %s: %v", flag, args)
			}
		}
		for _, pair := range [][2]string{
			{"--cacert", filepath.Join(ws.dir, "ca.pem")},
			{"--connect-timeout", "10"},
			{"--max-time", "300"},
			{"--output", response},
			{"--write-out", "%{http_code}"},
			{"-X", "GET"},
		} {
			got, ok := hasClientFailuresRulesArgValue(args, pair[0])
			if !ok || got != pair[1] {
				t.Errorf("curl call %s = %q (present %t), want %q: %v", pair[0], got, ok, pair[1], args)
			}
		}
		for _, flag := range []string{"--resolve", "--data"} {
			if hasClientFailuresRulesFlag(args, flag) {
				t.Errorf("curl call without resolve or body holds %s: %v", flag, args)
			}
		}
	})
	t.Run("POST with body and resolve", func(t *testing.T) {
		t.Parallel()
		ws := newClientStubWorkspace(t)
		if err := os.WriteFile(filepath.Join(ws.bin, "curl"), []byte(standIn), 0o700); err != nil {
			t.Fatal(err)
		}
		argsLog := filepath.Join(ws.dir, "curl-args.jsonl")
		response := filepath.Join(ws.dir, "response")
		stderr := filepath.Join(ws.dir, "stderr")
		body := writeClientFailureTextFile(t, "request.json", `{}`)
		resolve := "es.stub.test:8445:127.0.0.1"
		script := "source scripts/internal/client_failures.sh\n" +
			"status_value=untouched\n" +
			"client_run_request POST \"${ES_URL}/v1/executions:prepare\" \"${BODY}\" " +
			"\"${RESPONSE}\" \"${RESOLVE}\" \"${CALLER_CERT}\" \"${CALLER_KEY}\" \"${STDERR}\" status_value\n" +
			"printf 'status=%s\\n' \"${status_value}\"\n"
		run := runClientFailuresScript(t, ws, script, map[string]string{
			"CLIENT_FAILURES_RULES_ARGS": argsLog,
			"BODY":                       body,
			"RESPONSE":                   response,
			"RESOLVE":                    resolve,
			"STDERR":                     stderr,
		})
		if run.exitCode != 0 {
			t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
		}
		if !strings.Contains(run.output, "status=200\n") {
			t.Errorf("request did not fill a valid status:\n%s", run.output)
		}
		args := readClientFailuresRulesArgs(t, argsLog)
		for _, pair := range [][2]string{
			{"--resolve", resolve},
			{"--data", "@" + body},
			{"-H", "Content-Type: application/json"},
			{"-X", "POST"},
		} {
			got, ok := hasClientFailuresRulesArgValue(args, pair[0])
			if !ok || got != pair[1] {
				t.Errorf("curl call %s = %q (present %t), want %q: %v", pair[0], got, ok, pair[1], args)
			}
		}
	})
	for _, tc := range []struct {
		name, code string
	}{
		{"empty status", "EMPTY_STATUS"},
		{"two-digit status", "20"},
		{"four-digit status", "2000"},
		{"non-digit status", "abc"},
	} {
		tc := tc
		t.Run("malformed HTTP status "+tc.name, func(t *testing.T) {
			t.Parallel()
			ws := newClientStubWorkspace(t)
			if err := os.WriteFile(filepath.Join(ws.bin, "curl"), []byte(standIn), 0o700); err != nil {
				t.Fatal(err)
			}
			argsLog := filepath.Join(ws.dir, "curl-args.jsonl")
			response := filepath.Join(ws.dir, "response")
			stderr := filepath.Join(ws.dir, "stderr")
			script := "source scripts/internal/client_failures.sh\n" +
				"status_value=untouched\n" +
				"if client_run_request GET \"${ES_URL}/v1/executions/run-0123456789abcdef/status\" \"\" " +
				"\"${RESPONSE}\" \"\" \"${CALLER_CERT}\" \"${CALLER_KEY}\" \"${STDERR}\" status_value\n" +
				"then\n" +
				"  rc=0\n" +
				"else\n" +
				"  rc=$?\n" +
				"fi\n" +
				"printf 'rc=%s status=%s\\n' \"${rc}\" \"${status_value}\"\n"
			run := runClientFailuresScript(t, ws, script, map[string]string{
				"CLIENT_FAILURES_RULES_ARGS":      argsLog,
				"CLIENT_FAILURES_RULES_HTTP_CODE": tc.code,
				"RESPONSE":                        response,
				"STDERR":                          stderr,
			})
			if run.exitCode != 0 {
				t.Fatalf("script exit code %d, want 0:\n%s", run.exitCode, run.output)
			}
			if !strings.Contains(run.output, "rc=23 status=untouched\n") {
				t.Errorf("malformed status did not return 23 without filling status:\n%s", run.output)
			}
		})
	}
}

func TestClientFailuresRulesStatusNameAllowsUpperCaseAndRefusesLeadingSymbols(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"HTTPStatus", "statusCode", "_status2", "S_"} {
		output, err := runClientFailuresFunction(t, "client_run_request_status_name_is_valid", name)
		if err != nil || output != "" {
			t.Errorf("valid status name %q refused: %q (error %v)", name, output, err)
		}
	}
	for _, name := range []string{"", "1status", "status-name", "-status", " status", "status ", "status.var"} {
		output, err := runClientFailuresFunction(t, "client_run_request_status_name_is_valid", name)
		if err == nil {
			t.Errorf("invalid status name %q accepted: %q", name, output)
		}
		if !strings.Contains(output, "client_run_request: status variable name is invalid:") {
			t.Errorf("invalid status name %q gave unexpected message: %q", name, output)
		}
	}
}

func TestClientFailuresRulesStopActiveRequestRespectsSubshellAndWaits(t *testing.T) {
	t.Parallel()
	ws := newClientStubWorkspace(t)
	marker := filepath.Join(ws.dir, "child-finished")
	ready := filepath.Join(ws.dir, "child-ready")
	pidFile := filepath.Join(ws.dir, "request.pid")
	script := "source scripts/internal/client_failures.sh\n" +
		"bash -c '\n" +
		"marker=\"$1\"\n" +
		"ready=\"$2\"\n" +
		"on_term() {\n" +
		"  sleep 0.5\n" +
		"  : > \"${marker}\"\n" +
		"  exit 0\n" +
		"}\n" +
		"trap on_term TERM\n" +
		"printf 'ready\\n' > \"${ready}\"\n" +
		"counter=0\n" +
		"while [ \"${counter}\" -lt 400 ]\n" +
		"do\n" +
		"  sleep 0.05\n" +
		"  counter=$(( counter + 1 ))\n" +
		"done\n" +
		"exit 1\n" +
		"' client-failures-rules-child \"${MARKER}\" \"${READY}\" &\n" +
		"child_pid=$!\n" +
		"ready_count=0\n" +
		"while [[ ! -e \"${READY}\" ]] && [ \"${ready_count}\" -lt 6000 ]\n" +
		"do\n" +
		"  sleep 0.01\n" +
		"  ready_count=$(( ready_count + 1 ))\n" +
		"done\n" +
		"if [[ ! -e \"${READY}\" ]]\n" +
		"then\n" +
		"  printf 'stop child did not become ready within 60 seconds\\n' >&2\n" +
		"  exit 3\n" +
		"fi\n" +
		"printf '%s\\n' \"${child_pid}\" > \"${PID_FILE}\"\n" +
		"CLIENT_REQUEST_PID_FILE=\"${PID_FILE}\"\n" +
		"( client_stop_active_request\n" +
		"if kill -0 \"${child_pid}\" 2>/dev/null\n" +
		"then\n" +
		"  printf 'subshell_child=alive\\n'\n" +
		"else\n" +
		"  printf 'subshell_child=dead\\n'\n" +
		"fi\n" +
		"if [[ -e \"${PID_FILE}\" ]]\n" +
		"then\n" +
		"  printf 'subshell_pid_file=present\\n'\n" +
		"else\n" +
		"  printf 'subshell_pid_file=gone\\n'\n" +
		"fi\n" +
		"printf 'subshell_var=%s\\n' \"${CLIENT_REQUEST_PID_FILE:-}\"\n" +
		")\n" +
		"client_stop_active_request\n" +
		"printf 'stop_rc=%s\\n' \"$?\"\n" +
		"if [[ -e \"${MARKER}\" ]]\n" +
		"then\n" +
		"  printf 'child_finished=yes\\n'\n" +
		"fi\n" +
		"if kill -0 \"${child_pid}\" 2>/dev/null\n" +
		"then\n" +
		"  printf 'parent_child=alive\\n'\n" +
		"else\n" +
		"  printf 'parent_child=stopped\\n'\n" +
		"fi\n" +
		"if [[ -e \"${PID_FILE}\" ]]\n" +
		"then\n" +
		"  printf 'parent_pid_file=present\\n'\n" +
		"else\n" +
		"  printf 'parent_pid_file=gone\\n'\n" +
		"fi\n" +
		"printf 'parent_var=%s\\n' \"${CLIENT_REQUEST_PID_FILE:-}\"\n" +
		"wait \"${child_pid}\" 2>/dev/null || true\n"
	run := runClientFailuresScript(t, ws, script, map[string]string{"MARKER": marker, "READY": ready, "PID_FILE": pidFile})
	if run.exitCode != 0 {
		t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
	}
	for _, want := range []string{
		"subshell_child=alive\n",
		"subshell_pid_file=present\n",
		"subshell_var=" + pidFile + "\n",
		"stop_rc=0\n",
		"child_finished=yes\n",
		"parent_child=stopped\n",
		"parent_pid_file=gone\n",
		"parent_var=\n",
	} {
		if !strings.Contains(run.output, want) {
			t.Errorf("stop active request output lacks %q:\n%s", want, run.output)
		}
	}
}

func TestClientFailuresRulesTemporaryFolderReuseAndSubshellCleanup(t *testing.T) {
	t.Parallel()
	ws := newClientStubWorkspace(t)
	script := "source scripts/internal/client_failures.sh\n" +
		"mkdir -p \"${TMPDIR}/own\"\n" +
		"CLIENT_TEMPORARY_FOLDER=\"${TMPDIR}/own\"\n" +
		"client_ensure_temporary_folder\n" +
		"printf 'ensure_same=%s\\n' \"${CLIENT_TEMPORARY_FOLDER}\"\n" +
		"( client_remove_temporary_folder\n" +
		"if [[ -d \"${TMPDIR}/own\" ]]\n" +
		"then\n" +
		"  printf 'subshell_folder=present\\n'\n" +
		"else\n" +
		"  printf 'subshell_folder=gone\\n'\n" +
		"fi\n" +
		"printf 'subshell_var=%s\\n' \"${CLIENT_TEMPORARY_FOLDER:-}\"\n" +
		")\n" +
		"if [[ -d \"${TMPDIR}/own\" ]]\n" +
		"then\n" +
		"  printf 'parent_after_subshell=present\\n'\n" +
		"else\n" +
		"  printf 'parent_after_subshell=gone\\n'\n" +
		"fi\n" +
		"client_remove_temporary_folder\n" +
		"if [[ -d \"${TMPDIR}/own\" ]]\n" +
		"then\n" +
		"  printf 'parent_folder=present\\n'\n" +
		"else\n" +
		"  printf 'parent_folder=gone\\n'\n" +
		"fi\n" +
		"printf 'parent_var=%s\\n' \"${CLIENT_TEMPORARY_FOLDER:-}\"\n"
	run := runClientFailuresScript(t, ws, script, nil)
	if run.exitCode != 0 {
		t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
	}
	for _, want := range []string{
		"ensure_same=" + filepath.Join(ws.dir, "own") + "\n",
		"subshell_folder=present\n",
		"subshell_var=" + filepath.Join(ws.dir, "own") + "\n",
		"parent_after_subshell=present\n",
		"parent_folder=gone\n",
		"parent_var=\n",
	} {
		if !strings.Contains(run.output, want) {
			t.Errorf("temporary folder output lacks %q:\n%s", want, run.output)
		}
	}
}

func TestClientFailuresRulesHTTPCategoryTableAndFallback(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		phase  string
		status string
		code   string
		body   string
		want   string
	}{
		{"401 is auth", "prepare", "401", "", "", authCategory},
		{"403 artifact_evidence_invalid is trust", "prepare", "403", "artifact_evidence_invalid", `{}`, trustCategory},
		{"403 signer_not_allowed is trust", "prepare", "403", "signer_not_allowed", `{}`, trustCategory},
		{"403 signer_revoked is trust", "prepare", "403", "signer_revoked", `{}`, trustCategory},
		{"403 artifact_revoked is trust", "prepare", "403", "artifact_revoked", `{}`, trustCategory},
		{"403 publish_forbidden is auth", "prepare", "403", "publish_forbidden", `{}`, authCategory},
		{"403 authenticated caller identity body is auth", "prepare", "403", "other_code", `{"message":"Authenticated caller identity required"}`, authCategory},
		{"403 bootstrap PKI body is auth", "prepare", "403", "other_code", `{"message":"Bootstrap PKI callers are not accepted"}`, authCategory},
		{"403 not authorized body is auth", "prepare", "403", "other_code", `{"message":"Caller not authorized for this operation"}`, authCategory},
		{"403 unrelated body falls to input", "prepare", "403", "other_code", `{"message":"something else"}`, inputCategory},
		{"invalid_request is input", "prepare", "503", "invalid_request", `{}`, inputCategory},
		{"invalid_run_id is input", "prepare", "503", "invalid_run_id", `{}`, inputCategory},
		{"unsupported_execution_mode is input", "prepare", "503", "unsupported_execution_mode", `{}`, inputCategory},
		{"unsupported_artifact_type is input", "prepare", "503", "unsupported_artifact_type", `{}`, inputCategory},
		{"unsupported_capabilities is input", "prepare", "503", "unsupported_capabilities", `{}`, inputCategory},
		{"mount_conflict is input", "prepare", "503", "mount_conflict", `{}`, inputCategory},
		{"execution_not_found is input", "prepare", "503", "execution_not_found", `{}`, inputCategory},
		{"artifact_fact_conflict is input", "prepare", "503", "artifact_fact_conflict", `{}`, inputCategory},
		{"artifact_evidence_not_found is trust", "prepare", "409", "artifact_evidence_not_found", `{}`, trustCategory},
		{"artifact_evidence_invalid code is trust", "prepare", "409", "artifact_evidence_invalid", `{}`, trustCategory},
		{"signer_not_allowed code is trust", "prepare", "409", "signer_not_allowed", `{}`, trustCategory},
		{"signer_revoked code is trust", "prepare", "409", "signer_revoked", `{}`, trustCategory},
		{"artifact_revoked code is trust", "prepare", "409", "artifact_revoked", `{}`, trustCategory},
		{"mount_artifact_invalid is trust", "prepare", "409", "mount_artifact_invalid", `{}`, trustCategory},
		{"network_access_not_granted is policy", "prepare", "409", "network_access_not_granted", `{}`, policyRefusalCategory},
		{"workload_identity_not_granted is policy", "prepare", "409", "workload_identity_not_granted", `{}`, policyRefusalCategory},
		{"destructive_shell_command_denied is policy", "prepare", "409", "destructive_shell_command_denied", `{}`, policyRefusalCategory},
		{"configured_static_script_content_denied is policy", "prepare", "409", "configured_static_script_content_denied", `{}`, policyRefusalCategory},
		{"workload_zone_vault_unavailable is runtime-config", "prepare", "409", "workload_zone_vault_unavailable", `{}`, "runtime-config reference or blob failure"},
		{"execution_runtime_unavailable is substrate", "prepare", "409", "execution_runtime_unavailable", `{}`, substrateCategory},
		{"submission_failed is substrate", "prepare", "409", "submission_failed", `{}`, substrateCategory},
		{"logs_unavailable is readiness", "prepare", "409", "logs_unavailable", `{}`, readinessCategory},
		{"result_unavailable is readiness", "prepare", "409", "result_unavailable", `{}`, readinessCategory},
		{"artifact_registry_unavailable is readiness", "prepare", "409", "artifact_registry_unavailable", `{}`, readinessCategory},
		{"publish_failed is readiness", "prepare", "409", "publish_failed", `{}`, readinessCategory},
		{"artifact_evidence_unavailable is readiness", "prepare", "409", "artifact_evidence_unavailable", `{}`, readinessCategory},
		{"payload_unavailable is readiness", "prepare", "409", "payload_unavailable", `{}`, readinessCategory},
		{"trust_model_unavailable is readiness", "prepare", "409", "trust_model_unavailable", `{}`, readinessCategory},
		{"uncoded 503 submit is substrate", "submit", "503", "", "", substrateCategory},
		{"uncoded 503 lifecycle is substrate", "lifecycle", "503", "", "", substrateCategory},
		{"uncoded 503 execution is substrate", "execution", "503", "", "", substrateCategory},
		{"uncoded 503 logs is substrate", "logs", "503", "", "", substrateCategory},
		{"uncoded 503 cancel is substrate", "cancel", "503", "", "", substrateCategory},
		{"uncoded 503 prepare is readiness", "prepare", "503", "", "", readinessCategory},
		{"uncoded 503 publish is readiness", "publish", "503", "", "", readinessCategory},
		{"uncoded 503 status is readiness", "status", "503", "", "", readinessCategory},
		{"uncoded 503 result is readiness", "result", "503", "", "", readinessCategory},
		{"uncoded 500 submit is substrate", "submit", "500", "", "", substrateCategory},
		{"uncoded 500 prepare is readiness", "prepare", "500", "", "", readinessCategory},
		{"uncoded 599 logs is substrate", "logs", "599", "", "", substrateCategory},
		{"uncoded 400 is input", "prepare", "400", "", "", inputCategory},
		{"uncoded 404 is input", "prepare", "404", "", "", inputCategory},
		{"uncoded 409 is input", "result", "409", "", "", inputCategory},
		{"uncoded 302 is readiness", "prepare", "302", "", "", readinessCategory},
		{"uncoded 204 is readiness", "submit", "204", "", "", readinessCategory},
		{"uncoded 200 is readiness", "submit", "200", "", "", readinessCategory},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := runClientFailuresFunction(t, "client_category_for_http_failure", tc.phase, tc.status, tc.code, tc.body)
			if err != nil {
				t.Fatalf("category: %v\n%s", err, got)
			}
			if got != tc.want {
				t.Errorf("%s %s %s = %q, want %q", tc.phase, tc.status, tc.code, got, tc.want)
			}
		})
	}
}

func TestClientFailuresRulesSubmit5xxBeforeNomadTable(t *testing.T) {
	t.Parallel()
	for _, code := range []string{
		"execution_runtime_unavailable",
		"trust_model_unavailable",
		"artifact_evidence_unavailable",
		"workload_zone_vault_unavailable",
		"payload_unavailable",
	} {
		output, err := runClientFailuresFunction(t, "client_http_failure_may_have_started_submit", "submit", "503", code)
		if err == nil {
			t.Errorf("submit 503 %s was treated as possibly started the run: %q", code, output)
		}
	}
	for _, tc := range []struct {
		name   string
		phase  string
		status string
		code   string
		may    bool
	}{
		{"unknown code 503", "submit", "503", "new_service_code", true},
		{"503 submission_failed", "submit", "503", "submission_failed", true},
		{"500 submission_failed", "submit", "500", "submission_failed", false},
		{"202", "submit", "202", "", false},
		{"200", "submit", "200", "", true},
		{"204", "submit", "204", "", true},
		{"uncoded 502", "submit", "502", "", true},
		{"uncoded 511", "submit", "511", "", true},
		{"uncoded 520", "submit", "520", "", true},
		{"uncoded 530", "submit", "530", "", true},
		{"uncoded 599", "submit", "599", "", true},
		{"404", "submit", "404", "", false},
		{"prepare 503 submission_failed", "prepare", "503", "submission_failed", false},
		{"prepare 503 unknown", "prepare", "503", "new_service_code", false},
		{"prepare 500", "prepare", "500", "", false},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := runClientFailuresFunction(t, "client_http_failure_may_have_started_submit", tc.phase, tc.status, tc.code)
			if tc.may {
				if err != nil {
					t.Errorf("may-have-started = false, want true (%v): %q", err, got)
				}
				return
			}
			if err == nil {
				t.Errorf("may-have-started = true, want false: %q", got)
			}
		})
	}
}

func TestClientFailuresRulesTransportSuffixAndCauseTable(t *testing.T) {
	t.Parallel()
	caller := "If this keeps happening, check that CALLER_CERT is valid and signed by the CA that the service trusts."
	for _, exit := range []string{"52", "55", "56"} {
		got, err := runClientFailuresFunction(t, "client_transport_failure_advice_suffix", exit)
		if err != nil || got != caller {
			t.Errorf("suffix for exit %s = %q (error %v), want caller certificate advice", exit, got, err)
		}
	}
	for _, exit := range []string{"0", "28", "51", "60", "77"} {
		got, err := runClientFailuresFunction(t, "client_transport_failure_advice_suffix", exit)
		if err != nil || got != "" {
			t.Errorf("suffix for exit %s = %q (error %v), want empty", exit, got, err)
		}
	}
	for _, tc := range []struct {
		exit, want string
	}{
		{"51", "curl_certificate_verify"},
		{"77", "curl_certificate_verify"},
		{"60", "curl_certificate_verify_60"},
		{"52", ""},
		{"28", ""},
		{"0", ""},
	} {
		got, err := runClientFailuresFunction(t, "client_transport_failure_certificate_verify_cause", tc.exit)
		if err != nil || got != tc.want {
			t.Errorf("certificate cause for exit %s = %q (error %v), want %q", tc.exit, got, err, tc.want)
		}
	}
}

func TestClientFailuresRulesValidationHelpersRefuseAndReport(t *testing.T) {
	t.Parallel()
	t.Run("required environment variable missing", func(t *testing.T) {
		t.Parallel()
		ws := newClientStubWorkspace(t)
		script := "source scripts/internal/client_failures.sh\n" +
			"client_require_env_or_die \"publish\" \"REQUIRED_SETTING\"\n" +
			"printf 'after=yes\\n'\n"
		run := runClientFailuresScript(t, ws, script, nil)
		if run.exitCode != 1 {
			t.Fatalf("exit code %d, want 1:\n%s", run.exitCode, run.output)
		}
		for _, want := range []string{
			"publish: failed\n",
			"failure category: " + inputCategory + "\n",
			"message: REQUIRED_SETTING is required\n",
			"before retrying publish.",
		} {
			if !strings.Contains(run.output, want) {
				t.Errorf("refusal lacks %q:\n%s", want, run.output)
			}
		}
		if strings.Contains(run.output, "after=yes") {
			t.Errorf("refusal did not stop the script:\n%s", run.output)
		}
	})
	t.Run("required environment variable present", func(t *testing.T) {
		t.Parallel()
		ws := newClientStubWorkspace(t)
		script := "source scripts/internal/client_failures.sh\n" +
			"client_require_env_or_die \"publish\" \"REQUIRED_SETTING\"\n" +
			"printf 'after=yes\\n'\n"
		run := runClientFailuresScript(t, ws, script, map[string]string{"REQUIRED_SETTING": "value"})
		if run.exitCode != 0 || strings.TrimSpace(run.output) != "after=yes" {
			t.Errorf("present setting exit %d output %q, want 0 and after=yes", run.exitCode, run.output)
		}
	})
	t.Run("readable file missing", func(t *testing.T) {
		t.Parallel()
		ws := newClientStubWorkspace(t)
		missing := filepath.Join(ws.dir, "missing-file")
		script := "source scripts/internal/client_failures.sh\n" +
			"client_require_readable_file_or_die \"publish\" \"CA_CERT\" \"${CHECK_PATH}\"\n" +
			"printf 'after=yes\\n'\n"
		run := runClientFailuresScript(t, ws, script, map[string]string{"CHECK_PATH": missing})
		if run.exitCode != 1 {
			t.Fatalf("exit code %d, want 1:\n%s", run.exitCode, run.output)
		}
		for _, want := range []string{
			"failure category: " + inputCategory + "\n",
			"message: CA_CERT must point to a readable file: " + missing + "\n",
		} {
			if !strings.Contains(run.output, want) {
				t.Errorf("readable refusal lacks %q:\n%s", want, run.output)
			}
		}
		if strings.Contains(run.output, "after=yes") {
			t.Errorf("readable refusal did not stop the script:\n%s", run.output)
		}
	})
	t.Run("readable file unreadable", func(t *testing.T) {
		t.Parallel()
		ws := newClientStubWorkspace(t)
		path := filepath.Join(ws.dir, "unreadable-file")
		if err := os.WriteFile(path, []byte("data"), 0o000); err != nil {
			t.Fatal(err)
		}
		script := "source scripts/internal/client_failures.sh\n" +
			"client_require_readable_file_or_die \"publish\" \"CALLER_KEY\" \"${CHECK_PATH}\"\n" +
			"printf 'after=yes\\n'\n"
		run := runClientFailuresScript(t, ws, script, map[string]string{"CHECK_PATH": path})
		if run.exitCode != 1 {
			t.Fatalf("exit code %d, want 1:\n%s", run.exitCode, run.output)
		}
		want := "message: CALLER_KEY must point to a readable file: " + path + "\n"
		if !strings.Contains(run.output, want) {
			t.Errorf("unreadable refusal lacks %q:\n%s", want, run.output)
		}
		if strings.Contains(run.output, "after=yes") {
			t.Errorf("unreadable refusal did not stop the script:\n%s", run.output)
		}
	})
	t.Run("readable file present", func(t *testing.T) {
		t.Parallel()
		ws := newClientStubWorkspace(t)
		path := filepath.Join(ws.dir, "readable-file")
		if err := os.WriteFile(path, []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
		script := "source scripts/internal/client_failures.sh\n" +
			"client_require_readable_file_or_die \"publish\" \"CA_CERT\" \"${CHECK_PATH}\"\n" +
			"printf 'after=yes\\n'\n"
		run := runClientFailuresScript(t, ws, script, map[string]string{"CHECK_PATH": path})
		if run.exitCode != 0 || strings.TrimSpace(run.output) != "after=yes" {
			t.Errorf("readable file exit %d output %q, want 0 and after=yes", run.exitCode, run.output)
		}
	})
	t.Run("JSON file missing is a readable file refusal", func(t *testing.T) {
		t.Parallel()
		ws := newClientStubWorkspace(t)
		missing := filepath.Join(ws.dir, "missing.json")
		script := "source scripts/internal/client_failures.sh\n" +
			"client_require_json_file_or_die \"publish\" \"PUBLISH_JSON\" \"${CHECK_PATH}\"\n" +
			"printf 'after=yes\\n'\n"
		run := runClientFailuresScript(t, ws, script, map[string]string{"CHECK_PATH": missing})
		if run.exitCode != 1 {
			t.Fatalf("exit code %d, want 1:\n%s", run.exitCode, run.output)
		}
		want := "message: PUBLISH_JSON must point to a readable file: " + missing + "\n"
		if !strings.Contains(run.output, want) {
			t.Errorf("missing JSON refusal lacks %q:\n%s", want, run.output)
		}
		if strings.Contains(run.output, "after=yes") {
			t.Errorf("missing JSON refusal did not stop the script:\n%s", run.output)
		}
	})
	t.Run("JSON file invalid", func(t *testing.T) {
		t.Parallel()
		ws := newClientStubWorkspace(t)
		path := filepath.Join(ws.dir, "invalid.json")
		if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		script := "source scripts/internal/client_failures.sh\n" +
			"client_require_json_file_or_die \"publish\" \"PUBLISH_JSON\" \"${CHECK_PATH}\"\n" +
			"printf 'after=yes\\n'\n"
		run := runClientFailuresScript(t, ws, script, map[string]string{"CHECK_PATH": path})
		if run.exitCode != 1 {
			t.Fatalf("exit code %d, want 1:\n%s", run.exitCode, run.output)
		}
		want := "message: PUBLISH_JSON must contain valid JSON: " + path + "\n"
		if !strings.Contains(run.output, want) {
			t.Errorf("invalid JSON refusal lacks %q:\n%s", want, run.output)
		}
		if strings.Contains(run.output, "after=yes") {
			t.Errorf("invalid JSON refusal did not stop the script:\n%s", run.output)
		}
	})
	t.Run("JSON file valid", func(t *testing.T) {
		t.Parallel()
		ws := newClientStubWorkspace(t)
		path := filepath.Join(ws.dir, "valid.json")
		if err := os.WriteFile(path, []byte(`{"ok":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		script := "source scripts/internal/client_failures.sh\n" +
			"client_require_json_file_or_die \"publish\" \"PUBLISH_JSON\" \"${CHECK_PATH}\"\n" +
			"printf 'after=yes\\n'\n"
		run := runClientFailuresScript(t, ws, script, map[string]string{"CHECK_PATH": path})
		if run.exitCode != 0 || strings.TrimSpace(run.output) != "after=yes" {
			t.Errorf("valid JSON exit %d output %q, want 0 and after=yes", run.exitCode, run.output)
		}
	})
	t.Run("run ID invalid", func(t *testing.T) {
		t.Parallel()
		ws := newClientStubWorkspace(t)
		script := "source scripts/internal/client_failures.sh\n" +
			"client_validate_run_id_or_die \"lifecycle\" \"bad-run-id\"\n" +
			"printf 'after=yes\\n'\n"
		run := runClientFailuresScript(t, ws, script, nil)
		if run.exitCode != 1 {
			t.Fatalf("exit code %d, want 1:\n%s", run.exitCode, run.output)
		}
		for _, want := range []string{
			"failure category: " + inputCategory + "\n",
			"message: RUN_ID must match run-<16 hex characters>: bad-run-id\n",
		} {
			if !strings.Contains(run.output, want) {
				t.Errorf("invalid run ID refusal lacks %q:\n%s", want, run.output)
			}
		}
		if strings.Contains(run.output, "after=yes") {
			t.Errorf("invalid run ID refusal did not stop the script:\n%s", run.output)
		}
	})
	t.Run("run ID valid", func(t *testing.T) {
		t.Parallel()
		ws := newClientStubWorkspace(t)
		script := "source scripts/internal/client_failures.sh\n" +
			"client_validate_run_id_or_die \"lifecycle\" \"run-0123456789abcdef\"\n" +
			"printf 'after=yes\\n'\n"
		run := runClientFailuresScript(t, ws, script, nil)
		if run.exitCode != 0 || strings.TrimSpace(run.output) != "after=yes" {
			t.Errorf("valid run ID exit %d output %q, want 0 and after=yes", run.exitCode, run.output)
		}
	})
}

func TestClientFailuresRulesOutputFolderIgnoresNonNumericSudoUID(t *testing.T) {
	t.Parallel()
	ws := newClientStubWorkspace(t)
	base := filepath.Join(ws.dir, "base")
	if err := os.Mkdir(base, 0o700); err != nil {
		t.Fatal(err)
	}
	script := "source scripts/internal/client_failures.sh\n" +
		"client_make_output_folder_or_die \"test\" \"${BASE_DIR}\" \"run\"\n"
	run := runClientFailuresScript(t, ws, script, map[string]string{
		"BASE_DIR": base,
		"SUDO_UID": "not-a-number",
	})
	if run.exitCode != 0 {
		t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
	}
	created := strings.TrimSpace(run.output)
	if !strings.HasPrefix(created, base+string(os.PathSeparator)+"run-") {
		t.Errorf("created folder %q is not under %s/run-", created, base)
	}
	if info, err := os.Stat(created); err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Errorf("created folder %q mode %v (%v), want 0700 directory", created, info, err)
	}
}

func TestClientFailuresRulesCleanupRemovesOwnFilesStopsChildAndKeepsForeign(t *testing.T) {
	t.Parallel()
	ws := newClientStubWorkspace(t)
	childScript := filepath.Join(ws.dir, "cleanup-child.sh")
	childBody := "#!/bin/sh\n" +
		"printf 'ready\\n' > \"$1\"\n" +
		"exec sleep 60\n"
	if err := os.WriteFile(childScript, []byte(childBody), 0o700); err != nil {
		t.Fatal(err)
	}
	ready := filepath.Join(ws.dir, "cleanup-ready")
	script := "source scripts/internal/client_failures.sh\n" +
		"mkdir -p \"${TMPDIR}/own\"\n" +
		"printf 'own\\n' > \"${TMPDIR}/own/file\"\n" +
		"CLIENT_TEMPORARY_FOLDER=\"${TMPDIR}/own\"\n" +
		"own_status=\"${TMPDIR}/client-run-request-status.$$.own\"\n" +
		"foreign_status=\"${TMPDIR}/client-run-request-status.999999.foreign\"\n" +
		"printf 'own\\n' > \"${own_status}\"\n" +
		"printf 'foreign\\n' > \"${foreign_status}\"\n" +
		"\"${CHILD_SCRIPT}\" \"${READY}\" >/dev/null 2>&1 &\n" +
		"child_pid=$!\n" +
		"ready_count=0\n" +
		"while [[ ! -e \"${READY}\" ]] && [ \"${ready_count}\" -lt 6000 ]\n" +
		"do\n" +
		"  sleep 0.01\n" +
		"  ready_count=$(( ready_count + 1 ))\n" +
		"done\n" +
		"if [[ ! -e \"${READY}\" ]]\n" +
		"then\n" +
		"  printf 'cleanup child did not become ready within 60 seconds\\n' >&2\n" +
		"  exit 3\n" +
		"fi\n" +
		"if ! kill -0 \"${child_pid}\" 2>/dev/null\n" +
		"then\n" +
		"  printf 'cleanup child exited before cleanup\\n' >&2\n" +
		"  exit 3\n" +
		"fi\n" +
		"printf '%s\\n' \"${child_pid}\" > \"${TMPDIR}/request.pid\"\n" +
		"CLIENT_REQUEST_PID_FILE=\"${TMPDIR}/request.pid\"\n" +
		"client_cleanup_request_status_files\n" +
		"if [[ -e \"${own_status}\" ]]\n" +
		"then\n" +
		"  printf 'own_status=present\\n'\n" +
		"else\n" +
		"  printf 'own_status=gone\\n'\n" +
		"fi\n" +
		"if [[ -e \"${foreign_status}\" ]]\n" +
		"then\n" +
		"  printf 'foreign_status=present\\n'\n" +
		"else\n" +
		"  printf 'foreign_status=gone\\n'\n" +
		"fi\n" +
		"if [[ -d \"${TMPDIR}/own\" ]]\n" +
		"then\n" +
		"  printf 'own_folder=present\\n'\n" +
		"else\n" +
		"  printf 'own_folder=gone\\n'\n" +
		"fi\n" +
		"printf 'temp_var=%s\\n' \"${CLIENT_TEMPORARY_FOLDER:-}\"\n" +
		"if kill -0 \"${child_pid}\" 2>/dev/null\n" +
		"then\n" +
		"  printf 'child=alive\\n'\n" +
		"else\n" +
		"  printf 'child=stopped\\n'\n" +
		"fi\n" +
		"if [[ -e \"${TMPDIR}/request.pid\" ]]\n" +
		"then\n" +
		"  printf 'pid_file=present\\n'\n" +
		"else\n" +
		"  printf 'pid_file=gone\\n'\n" +
		"fi\n" +
		"printf 'pid_var=%s\\n' \"${CLIENT_REQUEST_PID_FILE:-}\"\n" +
		"kill \"${child_pid}\" 2>/dev/null || true\n" +
		"wait \"${child_pid}\" 2>/dev/null || true\n"
	run := runClientFailuresScript(t, ws, script, map[string]string{"CHILD_SCRIPT": childScript, "READY": ready})
	if run.exitCode != 0 {
		t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
	}
	for _, want := range []string{
		"own_status=gone\n",
		"foreign_status=present\n",
		"own_folder=gone\n",
		"temp_var=\n",
		"child=stopped\n",
		"pid_file=gone\n",
		"pid_var=\n",
	} {
		if !strings.Contains(run.output, want) {
			t.Errorf("cleanup output lacks %q:\n%s", want, run.output)
		}
	}
}

func TestClientFailuresRulesTermDuringRequestEndsScript(t *testing.T) {
	t.Parallel()
	ws := newClientStubWorkspace(t)
	const standIn = `#!/usr/bin/env python3
import os, signal, sys, time
time.sleep(0.05)
os.kill(os.getppid(), signal.SIGTERM)
time.sleep(0.3)
args = sys.argv[1:]
output = None
write_out = None
for index, arg in enumerate(args):
    if arg == "--output":
        output = args[index + 1]
    elif arg == "--write-out":
        write_out = args[index + 1]
if output is not None:
    with open(output, "wb") as handle:
        handle.write(b"late answer")
if write_out is not None:
    sys.stdout.write(write_out.replace("%{http_code}", "200"))
`
	if err := os.WriteFile(filepath.Join(ws.bin, "curl"), []byte(standIn), 0o700); err != nil {
		t.Fatal(err)
	}
	script := "source scripts/internal/client_failures.sh\n" +
		"tmp=\"\"\n" +
		"trap 'client_cleanup_request_status_files' EXIT\n" +
		"client_create_temporary_file \"prepare\" tmp\n" +
		"status_value=untouched\n" +
		"client_run_request GET \"${ES_URL}/v1/executions/run-0123456789abcdef/status\" \"\" " +
		"\"${TMPDIR}/response\" \"\" \"${CALLER_CERT}\" \"${CALLER_KEY}\" \"${TMPDIR}/stderr\" status_value\n" +
		"printf 'continued=yes\\n'\n"
	run := runClientFailuresScript(t, ws, script, nil)
	if run.exitCode != -1 {
		t.Errorf("exit code %d, want -1 from termination by SIGTERM:\n%s", run.exitCode, run.output)
	}
	if strings.Contains(run.output, "continued=yes") {
		t.Errorf("script continued after SIGTERM while curl ran:\n%s", run.output)
	}
}

func TestClientFailuresRulesIntegerSettingRefusesWhitespaceAndSigns(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, value string }{
		{"leading space", " 5"},
		{"trailing space", "5 "},
		{"leading plus", "+5"},
		{"leading zero", "05"},
		{"double zero", "00"},
		{"exponent", "1e2"},
		{"trailing tab", "5\t"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ws := newClientStubWorkspace(t)
			script := "source scripts/internal/client_failures.sh\n" +
				"client_validate_integer_setting \"lifecycle\" \"POLL_INTERVAL_SECONDS\" \"${SETTING}\" 1 3600\n" +
				"printf 'after=yes\\n'\n"
			run := runClientFailuresScript(t, ws, script, map[string]string{"SETTING": tc.value})
			if run.exitCode != 1 {
				t.Fatalf("exit code %d, want 1:\n%s", run.exitCode, run.output)
			}
			for _, want := range []string{
				"failure category: " + inputCategory + "\n",
				"message: POLL_INTERVAL_SECONDS must be a whole number from 1 to 3600: " + tc.value + "\n",
			} {
				if !strings.Contains(run.output, want) {
					t.Errorf("integer refusal lacks %q:\n%s", want, run.output)
				}
			}
			if strings.Contains(run.output, "after=yes") {
				t.Errorf("integer refusal did not stop the script:\n%s", run.output)
			}
		})
	}
}

func TestClientFailuresRulesStopActiveRequestKillsChildThatIgnoresTerm(t *testing.T) {
	t.Parallel()
	ws := newClientStubWorkspace(t)
	childScript := filepath.Join(ws.dir, "ignore-term.py")
	childBody := "import signal\n" +
		"import sys\n" +
		"import time\n" +
		"def ignore(signum, frame):\n" +
		"    pass\n" +
		"signal.signal(signal.SIGTERM, ignore)\n" +
		"signal.signal(signal.SIGHUP, ignore)\n" +
		"with open(sys.argv[2], \"w\", encoding=\"utf-8\") as handle:\n" +
		"    handle.write(\"ready\\n\")\n" +
		"time.sleep(20.0)\n" +
		"with open(sys.argv[1], \"w\", encoding=\"utf-8\") as handle:\n" +
		"    handle.write(\"survived\\n\")\n"
	if err := os.WriteFile(childScript, []byte(childBody), 0o600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(ws.dir, "survived-marker")
	ready := filepath.Join(ws.dir, "ready-marker")
	pidFile := filepath.Join(ws.dir, "request.pid")
	script := "source scripts/internal/client_failures.sh\n" +
		"python3 \"${CHILD_SCRIPT}\" \"${MARKER}\" \"${READY}\" &\n" +
		"child_pid=$!\n" +
		"ready_count=0\n" +
		"while [[ ! -e \"${READY}\" ]] && [ \"${ready_count}\" -lt 6000 ]\n" +
		"do\n" +
		"  sleep 0.01\n" +
		"  ready_count=$(( ready_count + 1 ))\n" +
		"done\n" +
		"if [[ ! -e \"${READY}\" ]]\n" +
		"then\n" +
		"  printf 'kill child did not become ready within 60 seconds\\n' >&2\n" +
		"  exit 3\n" +
		"fi\n" +
		"printf '%s\\n' \"${child_pid}\" > \"${PID_FILE}\"\n" +
		"CLIENT_REQUEST_PID_FILE=\"${PID_FILE}\"\n" +
		"CLIENT_REQUEST_STOP_WAIT_TENTHS=1\n" +
		"client_stop_active_request\n" +
		"printf 'stop_rc=%s\\n' \"$?\"\n" +
		"if [[ -e \"${MARKER}\" ]]\n" +
		"then\n" +
		"  printf 'child_marker=present\\n'\n" +
		"else\n" +
		"  printf 'child_marker=absent\\n'\n" +
		"fi\n" +
		"if kill -0 \"${child_pid}\" 2>/dev/null\n" +
		"then\n" +
		"  printf 'child=alive\\n'\n" +
		"else\n" +
		"  printf 'child=stopped\\n'\n" +
		"fi\n" +
		"wait \"${child_pid}\" 2>/dev/null || true\n"
	run := runClientFailuresScript(t, ws, script, map[string]string{
		"CHILD_SCRIPT": childScript,
		"MARKER":       marker,
		"READY":        ready,
		"PID_FILE":     pidFile,
	})
	if run.exitCode != 0 {
		t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
	}
	if !strings.Contains(run.output, "child_marker=absent\n") {
		t.Errorf("child that ignored TERM survived long enough to write its marker:\n%s", run.output)
	}
	if !strings.Contains(run.output, "child=stopped\n") {
		t.Errorf("stop active request did not kill the child that ignored TERM:\n%s", run.output)
	}
}

func TestClientFailuresRulesRunRequestTemporaryFailureAndStalePID(t *testing.T) {
	t.Parallel()
	t.Run("status file failure names folder and removes own folder", func(t *testing.T) {
		t.Parallel()
		ws := newClientStubWorkspace(t)
		realMktemp, err := exec.LookPath("mktemp")
		if err != nil {
			t.Fatal(err)
		}
		mktempStandIn := "#!/bin/sh\n" +
			"if [ \"${1:-}\" = -d ]; then\n" +
			"  out=\"$(\"" + realMktemp + "\" \"$@\")\" || exit $?\n" +
			"  mkdir \"${out}/client-run-request-status\" || exit $?\n" +
			"  printf '%s\\n' \"${out}\"\n" +
			"  exit 0\n" +
			"fi\n" +
			"exec \"" + realMktemp + "\" \"$@\"\n"
		if err := os.WriteFile(filepath.Join(ws.bin, "mktemp"), []byte(mktempStandIn), 0o700); err != nil {
			t.Fatal(err)
		}
		script := "source scripts/internal/client_failures.sh\n" +
			"status_value=untouched\n" +
			"if client_run_request GET \"${ES_URL}/v1/executions/run-0123456789abcdef/status\" \"\" " +
			"\"${TMPDIR}/response\" \"\" \"${CALLER_CERT}\" \"${CALLER_KEY}\" \"${TMPDIR}/stderr\" status_value\n" +
			"then\n" +
			"  rc=0\n" +
			"else\n" +
			"  rc=$?\n" +
			"fi\n" +
			"printf 'rc=%s status=%s\\n' \"${rc}\" \"${status_value}\"\n" +
			"for entry in \"${TMPDIR}\"/execution-substrate-client.*\n" +
			"do\n" +
			"  if [[ -e \"${entry}\" ]]\n" +
			"  then\n" +
			"    printf 'leftover=%s\\n' \"${entry}\"\n" +
			"  fi\n" +
			"done\n"
		run := runClientFailuresScript(t, ws, script, nil)
		if run.exitCode != 0 {
			t.Fatalf("script exit code %d, want 0:\n%s", run.exitCode, run.output)
		}
		for _, want := range []string{
			"rc=125 status=untouched\n",
			"client_run_request: cannot create a temporary file in " + ws.dir + "\n",
		} {
			if !strings.Contains(run.output, want) {
				t.Errorf("status file failure output lacks %q:\n%s", want, run.output)
			}
		}
		if strings.Contains(run.output, "leftover=") {
			t.Errorf("status file failure left its temporary folder behind:\n%s", run.output)
		}
		if len(run.calls) != 0 {
			t.Errorf("request was sent after status file failure: %v", stubCallPaths(run.calls))
		}
	})
	t.Run("stale request pid file is removed before curl writes its own", func(t *testing.T) {
		t.Parallel()
		ws := newClientStubWorkspace(t)
		existing := filepath.Join(ws.dir, "existing-tmp")
		if err := os.Mkdir(existing, 0o700); err != nil {
			t.Fatal(err)
		}
		stalePID := filepath.Join(existing, "request.pid")
		if err := os.WriteFile(stalePID, []byte("999999\n"), 0o400); err != nil {
			t.Fatal(err)
		}
		script := "source scripts/internal/client_failures.sh\n" +
			"CLIENT_TEMPORARY_FOLDER=\"${TMPDIR}/existing-tmp\"\n" +
			"status_value=untouched\n" +
			"client_run_request GET \"${ES_URL}/v1/executions/run-0123456789abcdef/status\" \"\" " +
			"\"${TMPDIR}/response\" \"\" \"${CALLER_CERT}\" \"${CALLER_KEY}\" \"${TMPDIR}/stderr\" status_value\n" +
			"printf 'status=%s\\n' \"${status_value}\"\n" +
			"if [[ -e \"${CLIENT_TEMPORARY_FOLDER}/request.pid\" ]]\n" +
			"then\n" +
			"  printf 'pid_file=present\\n'\n" +
			"else\n" +
			"  printf 'pid_file=gone\\n'\n" +
			"fi\n" +
			"client_cleanup_request_status_files\n"
		run := runClientFailuresScript(t, ws, script, nil)
		if run.exitCode != 0 {
			t.Fatalf("script exit code %d, want 0:\n%s", run.exitCode, run.output)
		}
		for _, want := range []string{"status=200\n", "pid_file=gone\n"} {
			if !strings.Contains(run.output, want) {
				t.Errorf("stale pid request output lacks %q:\n%s", want, run.output)
			}
		}
	})
}

func TestClientFailuresRulesCreateTemporaryFileFillsNameAndExitsOnFailure(t *testing.T) {
	t.Parallel()
	t.Run("mktemp file failure reports and exits 125", func(t *testing.T) {
		t.Parallel()
		ws := newClientStubWorkspace(t)
		realMktemp, err := exec.LookPath("mktemp")
		if err != nil {
			t.Fatal(err)
		}
		mktempStandIn := "#!/bin/sh\n" +
			"case \"$1\" in\n" +
			"  -d)\n" +
			"    exec \"" + realMktemp + "\" \"$@\"\n" +
			"    ;;\n" +
			"esac\n" +
			"exit 1\n"
		if err := os.WriteFile(filepath.Join(ws.bin, "mktemp"), []byte(mktempStandIn), 0o700); err != nil {
			t.Fatal(err)
		}
		script := "source scripts/internal/client_failures.sh\n" +
			"trap 'client_cleanup_request_status_files' EXIT\n" +
			"created_file=\"\"\n" +
			"client_create_temporary_file \"prepare\" created_file\n" +
			"printf 'after=yes\\n'\n"
		run := runClientFailuresScript(t, ws, script, nil)
		if run.exitCode != temporaryFileExitCode {
			t.Fatalf("exit code %d, want %d:\n%s", run.exitCode, temporaryFileExitCode, run.output)
		}
		for _, want := range []string{
			"prepare: failed\n",
			"failure category: " + temporaryFileCategory + "\n",
			"message: cannot create a temporary file in " + ws.dir + "\n",
		} {
			if !strings.Contains(run.output, want) {
				t.Errorf("temporary file refusal lacks %q:\n%s", want, run.output)
			}
		}
		if strings.Contains(run.output, "after=yes") {
			t.Errorf("temporary file refusal did not end the script:\n%s", run.output)
		}
		wantNoLeftoverTempFiles(t, ws.dir)
	})
	t.Run("success fills the named variable with a file in the private folder", func(t *testing.T) {
		t.Parallel()
		ws := newClientStubWorkspace(t)
		script := "source scripts/internal/client_failures.sh\n" +
			"trap 'client_cleanup_request_status_files' EXIT\n" +
			"created_file=\"\"\n" +
			"client_create_temporary_file \"prepare\" created_file\n" +
			"printf 'created=%s\\n' \"${created_file}\"\n" +
			"if [[ -f \"${created_file}\" ]]\n" +
			"then\n" +
			"  printf 'file=present\\n'\n" +
			"else\n" +
			"  printf 'file=absent\\n'\n" +
			"fi\n"
		run := runClientFailuresScript(t, ws, script, nil)
		if run.exitCode != 0 {
			t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
		}
		if !strings.Contains(run.output, "file=present\n") {
			t.Errorf("temporary file was not created at the named variable:\n%s", run.output)
		}
		if !strings.Contains(run.output, "created="+ws.dir+string(os.PathSeparator)+"execution-substrate-client.") {
			t.Errorf("created path is not in this run's private folder:\n%s", run.output)
		}
	})
}

func TestClientFailuresRulesAdviceNeverNamesTheInternalPhase(t *testing.T) {
	t.Parallel()
	for _, category := range []string{
		authCategory,
		trustCategory,
		"runtime-config reference or blob failure",
		readinessCategory,
		substrateCategory,
		"execution failure after successful submit",
		inputCategory,
		policyRefusalCategory,
		temporaryFileCategory,
	} {
		next, err := runClientFailuresFunction(t, "client_next_step_for_category", category, "internal")
		if err != nil {
			t.Fatalf("next step for %s: %v %s", category, err, next)
		}
		if strings.Contains(strings.ToLower(next), "internal") {
			t.Errorf("advice for %s with phase internal names internal: %s", category, next)
		}
	}
}
