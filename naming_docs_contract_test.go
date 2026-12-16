package executionsubstrate_test

import (
	"strings"
	"testing"
)

const namingRulesDoc = ".docs/system_overview/naming.md"

// namingRulesText is the whole naming rules page, one heading or paragraph
// per entry, with its whitespace collapsed. Every rule on the page is an
// owner decision, so the test holds the page word for word: a change that
// adds, drops or rewords a rule fails here until the change updates this
// list too, which puts the edit in front of review.
var namingRulesText = []string{
	"# Naming Rules",
	"This page collects the rules for the names chosen in this repository: folders, files, Go names, tests, API routes and fields, error codes, schema identifiers, configuration keys and docs terms. Where another document states a rule in full, this page points to it.",
	"## 1. Who chooses a name",
	"The owner agrees to each product-facing name before it is adopted. A product-facing name is one that a user of ES or a reader of its docs meets, such as an API route, a request or response field, an error code, a schema or contract identifier, a configuration key, a Nomad job metadata key or a docs term; the owner has not yet confirmed which kinds of name this covers. The author of the change brings the candidates, what each one costs and a recommendation, explained in plain words, and waits for agreement; answering an objection does not settle a new name. Work may go on in the meantime with the name kept easy to change.",
	"These names are the author's choice, made without the owner: everything under `scripts/` (script names, their options and flags, and their output), tests, test helpers and test files, and internal Go names. A name of any other kind that is debated is settled with the owner too.",
	"## 2. Name a thing after what it does",
	"A test, test helper or test file is named after what it checks, and other code after what it does or holds, never after the ticket, task, tranche, workstream, review round, red-team pass, finding or pull request it came from: `TestServiceFolderStepsChangeOwnersOnlyThroughDescriptors`, not `TestRedTeamFixedStepsChangeOwnersOnlyThroughDescriptors`. A comment may still cite the finding or pull request that a check came from.",
	"## 3. Plain words",
	"A product-facing name says plainly what it names. Do not use a catch-all word such as `details`, which could mean a status, a timing, an image or anything else.",
	"## 4. Fields of an answer",
	"One fact goes in one field: an answer does not carry two fields that say the same thing. The keyed submit answer carries `submission_outcome` and no `submitted` or `status` field.",
	"A field lives inside the thing it describes. When the payload is that thing, its parts sit at the payload's top level. When the thing is only one part of the payload, it becomes a named object that holds its parts, even when it has only one or two of them, instead of fields that share a prefix: `\"run\": {\"id\": …, \"authority\": {…}}`, not `\"run_id\"` and `\"run_authority\"`.",
	"Every ES answer about a run is to carry the run as a `run` object. The keyed submit answer is the first to do so; the existing answers keep their shape until they are migrated (section 7).",
	"## 5. Versions in names",
	"[`AGENTS.md`](../../AGENTS.md) section 8 states where a version may appear in a name and what the guards in `artifact_hygiene_test.go` check. A message of the outside-observer protocol carries its version in its `version` field, not in its name ([outside-observer protocol](../execution_lifecycle/outside_observer_protocol.md)).",
	"## 6. Where decided names are recorded",
	"A product-facing name the owner agreed to is recorded in the document that owns its contract, not on this page. The names of the reliable keyed submit (answer fields, outcomes, error codes, schema identifiers and configuration keys) are in section 18 of [submit and recovery](../execution_lifecycle/submit_idempotency_correlation_and_recovery.md).",
	"## 7. Open naming questions",
	"- How ES names the JSON fields that carry a schema name. Today they are spelled `schema_version`, `schema` or `version`. Most of their values are full schema names such as `execution-substrate.reliable-submit-response/v1`; the outside-observer protocol puts a short message name in `schema` and a number in `version`. The candidates are `schema` with the full name, or `schema` with a separate `version` number, and none is chosen yet. Some of these fields sit inside signed or digested bytes, so a rename changes digests and needs a migration plan. The field that carries the keyed submit answer's schema waits on this choice.",
	"- Which existing names and answers must change to follow sections 3 and 4, and how. The unkeyed submit answer and the status answer, for example, carry `run_id` and `authority_handoff` at their top level instead of a `run` object. A review will list what moves.",
	"- Docs terms and identifiers named after a tranche, workstream or route ID: \"Tranche\", \"Workstream\", the Remote Alpha route IDs `P0c` to `P0v`, the status token `A2_AND_COMPOSITION_SOURCE_ACCEPTED_RUNTIME_GATES_OPEN`, and \"slice 0\" and \"slice 1\". These terms are product-facing, so they keep their names until the owner answers.",
	"- Whether some API routes should be a newer version of an existing resource rather than a route of their own, such as `/v1/executions:submit`.",
}

// TestNamingRulesDocsContract holds the naming rules page to the rules the
// owner agreed, keeps AGENTS.md pointing at it, and keeps the page's example
// of a good test name a real test.
func TestNamingRulesDocsContract(t *testing.T) {
	got := compactText(mustRead(t, namingRulesDoc))
	want := strings.Join(namingRulesText, " ")
	if got != want {
		i := 0
		for i < len(got) && i < len(want) && got[i] == want[i] {
			i++
		}
		t.Errorf("%s differs from the agreed naming rules at byte %d:\n got: %q\nwant: %q\nchange a rule only with the owner's agreement, and update namingRulesText in the same change", namingRulesDoc, i, got[i:min(len(got), i+120)], want[i:min(len(want), i+120)])
	}
	assertContainsAll(t, "AGENTS.md section 8", compactText(mustRead(t, "AGENTS.md")),
		"- follow the naming rules in `.docs/system_overview/naming.md` when you choose a name")
	assertContainsAll(t, "example test", mustRead(t, "scripts/remote_alpha_root_service_paths_test.go"),
		"func TestServiceFolderStepsChangeOwnersOnlyThroughDescriptors(t *testing.T) {")
}
