package admission

import (
	"context"
	"strings"
	"testing"
)

// TestContentPoliciesCheckNoMoreThanTheDocsSay holds the two built-in content
// policies to what the docs say about them (.docs/execution_lifecycle/contracts.md,
// section 5): one knows two spellings of one command, the other compares exact
// text, both read only the top-level entrypoint, and neither is protection. A
// change that makes this test fail changes those words too, and
// policy_layer_docs_contract_test.go with them. Failures name a case by its
// label, never by its text.
func TestContentPoliciesCheckNoMoreThanTheDocsSay(t *testing.T) {
	selectedAllows := func(text string) bool {
		return selectedDestructiveShellCommandPolicy{}.Evaluate(context.Background(), newStaticScriptPolicyContext(text)).Allow
	}

	spellings := selectedDestructiveShellTokenSequences()
	if len(spellings) != 2 {
		t.Fatalf("the selected-pattern policy knows %d spellings, the docs say two", len(spellings))
	}
	command, target := spellings[0][0], spellings[0][2]
	for i, spelling := range spellings {
		if len(spelling) != 3 || spelling[0] != command || spelling[2] != target {
			t.Errorf("spelling %d is not a spelling of the same command", i)
		}
		if selectedAllows(strings.Join(spelling, " ")) {
			t.Errorf("spelling %d is allowed, the docs say it is refused", i)
		}
	}

	flags := spellings[0][1]
	for _, other := range []struct{ label, text string }{
		{"separate flags", strings.Join([]string{command, flags[:2], "-" + flags[2:], target}, " ")},
		{"end-of-options marker", strings.Join([]string{command, flags, "--", target}, " ")},
		{"program by its path", strings.Join([]string{"/bin/" + command, flags, target}, " ")},
	} {
		if !selectedAllows(other.text) {
			t.Errorf("%s: another spelling of the command is refused, the docs say it passes", other.label)
		}
	}

	marker := configuredPolicyFixtureMarker()
	literal := configuredStaticScriptLiteralDenyPolicyForTest(marker)
	if literal.Evaluate(context.Background(), newStaticScriptPolicyContext(marker)).Allow {
		t.Error("the configured literal is allowed, the docs say its exact text is refused")
	}
	for _, other := range []struct{ label, text string }{
		{"text the shell reads as the literal", marker[:1] + `""` + marker[1:]},
		{"the literal in other letter case", strings.ToLower(marker)},
	} {
		if other.text == marker {
			t.Fatalf("%s: the case is the literal itself", other.label)
		}
		if !literal.Evaluate(context.Background(), newStaticScriptPolicyContext(other.text)).Allow {
			t.Errorf("%s: other text is refused, the docs say the policy compares exact text", other.label)
		}
	}

	payload := buildAdmissionPolicyStaticScriptArchive(t, map[string][]byte{
		staticScriptEntrypointName: []byte(benignPolicyFixtureText()),
		"other.sh":                 []byte(selectedPatternFixtureText() + marker),
	})
	text, err := staticScriptPayloadTextForAdmissionPolicy(payload)
	if err != nil {
		t.Fatalf("read the policy text of a two-file package: %+v", err)
	}
	if text != benignPolicyFixtureText() {
		t.Error("the content policies read more than the top-level entrypoint, the docs say they read that one file")
	}
}
