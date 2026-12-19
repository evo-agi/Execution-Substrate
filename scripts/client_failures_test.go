package scripts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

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
)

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
