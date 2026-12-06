package scripts_test

import (
	"os/exec"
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
		"workload grant naming the artifact's publisher and your ES caller",
		"only the host owner can add one (admission_policy.workload_grants)",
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
