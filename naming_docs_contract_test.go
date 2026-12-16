package executionsubstrate_test

import (
	"strings"
	"testing"
)

const namingRulesDoc = ".docs/system_overview/naming.md"

// namingRulesRequired lists the sentences of the naming rules that carry an
// owner decision: who chooses which names, the rule against names taken from
// tickets and reviews, and where the version rule and decided names live.
var namingRulesRequired = []string{
	"A product-facing name is a name that a user of ES or a reader of its docs meets: an API route, a request or response field, an error code, a schema or contract identifier, a configuration key, a Nomad job metadata key or a docs term.",
	"The owner agrees to each product-facing name before it is adopted.",
	"The author of the change brings the candidates, what each one costs and a recommendation, explained in plain words, and waits for agreement; answering an objection does not settle a new name.",
	"Work may go on in the meantime with the name kept easy to change.",
	"Every other name is the author's choice, made without the owner: everything under `scripts/` (script names, their options and flags, and their output), tests, test helpers and test files, and internal Go names.",
	"A test, test helper or test file is named after what it checks, and other code after what it does or holds, never after the ticket, task, tranche, workstream, review round, red-team pass, finding or pull request it came from:",
	"[`AGENTS.md`](../../AGENTS.md) section 8 states where a version may appear in a name and what the guards in `artifact_hygiene_test.go` check.",
	"A product-facing name the owner agreed to is recorded in the document that owns its contract, not on this page.",
	"The field that carries the keyed submit answer's schema waits on this choice.",
	"They are product-facing, so they keep their names until the owner answers.",
}

// TestNamingRulesDocsContract holds the naming rules page to its owner
// decisions, keeps AGENTS.md pointing at it, and keeps the page's example of
// a good test name a real test.
func TestNamingRulesDocsContract(t *testing.T) {
	rules := compactText(mustRead(t, namingRulesDoc))
	for _, sentence := range namingRulesRequired {
		if n := strings.Count(rules, sentence); n != 1 {
			t.Errorf("%s holds %q %d times, want once", namingRulesDoc, sentence, n)
		}
	}
	assertContainsAll(t, "AGENTS.md section 8", compactText(mustRead(t, "AGENTS.md")),
		"- follow the naming rules in `.docs/system_overview/naming.md` when you choose a name")
	assertContainsAll(t, "example test", mustRead(t, "scripts/remote_alpha_root_service_paths_test.go"),
		"func TestServiceFolderStepsChangeOwnersOnlyThroughDescriptors(t *testing.T) {")
}
