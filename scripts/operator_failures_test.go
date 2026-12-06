package scripts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// runOperatorFailuresFunction sources scripts/internal/operator_failures.sh
// in a fresh bash and runs one of its functions with the given arguments.
// The script's own paths resolve from its location, so the command runs at
// the repository root only to match the other tests here.
func runOperatorFailuresFunction(t *testing.T, function string, args ...string) (string, error) {
	t.Helper()
	script := `source "$1" && shift && "$@"`
	cmd := exec.Command("bash", append([]string{"-c", script, "operator-failures-test", repoPath("scripts/internal/operator_failures.sh"), function}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	output, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(output)), err
}

const (
	policyRefusalCategory = "admission policy refusal"
	inputCategory         = "operator misuse / invalid input"
	readinessCategory     = "service health / readiness failure"
	trustCategory         = "trust / evidence / admission failure"
)

// Box run 60 (2026-12-06): ES refused a run that asked for the network
// with 403 network_access_not_granted, and the client filed it under
// "operator misuse / invalid input", telling the caller to check its JSON
// and env vars. The refusal is ES admission policy: only the host owner's
// workload grant changes it. ES's other admission policy reason codes are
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
	} {
		got, err := runOperatorFailuresFunction(t, "operator_category_for_http_failure", tc.phase, tc.status, tc.code, `{"code":"`+tc.code+`"}`)
		if err != nil {
			t.Fatalf("%s %s %s: %v %s", tc.phase, tc.status, tc.code, err, got)
		}
		if got != tc.want {
			t.Errorf("%s %s %s: category %q, want %q", tc.phase, tc.status, tc.code, got, tc.want)
		}
	}
}

func TestAdmissionPolicyRefusalNamesTheHostOwnersGrantAndItsDiagnostics(t *testing.T) {
	next, err := runOperatorFailuresFunction(t, "operator_next_step_for_category", policyRefusalCategory, "prepare")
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
		"Only the host owner can add or change one",
		"without network access",
		"Run scripts/70_diagnostics.sh --category policy to collect the bounded diagnostics bundle.",
		"Governed Execution ES System Bring-Up.md",
	} {
		if !strings.Contains(next, want) {
			t.Errorf("next step lacks %q: %s", want, next)
		}
	}
	for _, wrong := range []string{"Check request JSON", "01_bringup.sh check", "EGS trust inputs"} {
		if strings.Contains(next, wrong) {
			t.Errorf("next step for a policy refusal must not say %q: %s", wrong, next)
		}
	}
}

// Audit 04 of PR #98, N98-1: a registry conflict lands in the input
// category, whose next step says to retry; retrying the same publish is
// always refused, so the next step says what changes the outcome.
func TestInputNextStepSaysARegistryConflictIsRefusedAgain(t *testing.T) {
	next, err := runOperatorFailuresFunction(t, "operator_next_step_for_category", inputCategory, "publish")
	if err != nil {
		t.Fatalf("next step: %v %s", err, next)
	}
	for _, want := range []string{
		"Check request JSON, env vars, readable file paths, and run_id values before retrying publish.",
		"For artifact_fact_conflict, retrying unchanged is refused again",
		"change the payload, the artifact type or the intent digest, or use the artifact already registered",
	} {
		if !strings.Contains(next, want) {
			t.Errorf("next step lacks %q: %s", want, next)
		}
	}
}

func TestAdmissionPolicyCategoryAcceptsItsAliasesAndLabel(t *testing.T) {
	for _, alias := range []string{"policy", "admission-policy", "admission_policy", "Admission Policy Refusal", " admission policy refusal "} {
		got, err := runOperatorFailuresFunction(t, "operator_normalize_category", alias)
		if err != nil || got != policyRefusalCategory {
			t.Errorf("alias %q: %q %v", alias, got, err)
		}
		key, err := runOperatorFailuresFunction(t, "operator_category_key", alias)
		if err != nil || key != "policy" {
			t.Errorf("alias %q: key %q %v", alias, key, err)
		}
	}
	// "admission" stays an alias of the trust category.
	if got, err := runOperatorFailuresFunction(t, "operator_normalize_category", "admission"); err != nil || got != trustCategory {
		t.Errorf("alias admission: %q %v", got, err)
	}
}

// Audit 04 of PR #98, O98-2: the client lists ES's admission policy reason
// codes by hand, so a new ES policy refusal would fall to "operator misuse /
// invalid input" (F4 again) unless something ties the list to ES. This test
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
// files it under "operator misuse / invalid input" on purpose.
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
			got, err := runOperatorFailuresFunction(t, "operator_category_for_http_failure", phase, "403", code, `{"code":"`+code+`"}`)
			if err != nil || got != want {
				t.Errorf("%s 403 %s: client files it under %q (%v), want %q", phase, code, got, err, want)
			}
		}
	}
}
