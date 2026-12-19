package executionsubstrate_test

import (
	"os"
	"strings"
	"testing"

	"execution-substrate/internal/testutil"
)

// readmeCGSRow is the CGS row of the README's Components table. CGS is
// retired, but its code is still in the repository, so the row stays and
// says both. The change that removes cgs/ and cmd/cgs drops the row, and
// TestReadmeCGSRowHoldsWhileCGSCodeIsHere fails until it does.
const readmeCGSRow = "| CGS (Credential Governance Service) | A separate, authorize-only policy service. " +
	"It is not on the path ES uses to run work today. " +
	"Its removal was [decided](.docs/standing_rules/workstream_decisions.md#workstream-d-decision-record) on 2026-11-27 and has not been done yet. |"

// cgsCodePaths are the folders that hold CGS's code: the service and its
// command.
var cgsCodePaths = []string{"cgs", "cmd/cgs"}

// TestReadmeCGSRowHoldsWhileCGSCodeIsHere pins the README's CGS row, and
// ties its "has not been done yet" to the code: the row is true only while
// cgs/ and cmd/cgs are still here. A line of the Components section with a
// "|" is a table row, with or without a leading "|", and it is a CGS row
// when its first cell names CGS, by its abbreviation or by its name, in any
// letter case.
func TestReadmeCGSRowHoldsWhileCGSCodeIsHere(t *testing.T) {
	components := docSection(t, mustRead(t, "README.md"), "\n## Components\n", "\n## Operator Quick Start\n")
	var rows []string
	for _, line := range strings.Split(components, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.Contains(trimmed, "|") {
			continue
		}
		firstCell := strings.ToLower(strings.SplitN(strings.TrimPrefix(trimmed, "|"), "|", 2)[0])
		if strings.Contains(firstCell, "cgs") || strings.Contains(firstCell, "credential governance") {
			rows = append(rows, line)
		}
	}
	if len(rows) != 1 || rows[0] != readmeCGSRow {
		t.Errorf("README.md Components table has CGS rows %q, want exactly %q", rows, readmeCGSRow)
	}

	for _, path := range cgsCodePaths {
		info, err := os.Stat(testutil.Path(path))
		if err != nil || !info.IsDir() {
			t.Errorf("README.md says CGS's removal has not been done yet, but %s/ is gone (%v): drop the CGS row from README.md and this test", path, err)
		}
	}
}

// TestCGSRetirementIsRecordedInPlansAndTheDecisionRecord pins where the
// repository records that CGS is retired: Workstream D in PLANS.md, the
// exit criterion that names CGS, and the Workstream D decision record, the
// record the README's CGS row links to. The text these sentences replaced,
// which gave CGS a future, must not come back beside them as it was; review
// catches a reworded copy.
func TestCGSRetirementIsRecordedInPlansAndTheDecisionRecord(t *testing.T) {
	plansRaw := mustRead(t, "PLANS.md")
	exitCriteria := compactDocSection(t, plansRaw, "## Reopened-Seam Exit Criteria", "## Document Scope And Current Implementation")
	workstreamD := compactDocSection(t, plansRaw, "### Workstream D - Policy And Authorization Reset", "### Workstream E - Lookup And Config Indirection Reset")
	recordD := workstreamRecord(t, "D")

	assertContainsAll(t, "PLANS exit criteria", exitCriteria,
		"- Policy and authorization ownership is clearly defined, and CGS, which is retired, has been removed.",
	)
	assertContainsAll(t, "PLANS Workstream D", workstreamD,
		"- Re-derive policy ownership across EGS and the services that remain. CGS is retired (Workstream D decision record), so no duty goes to it and its code is removed.",
		"- Reassess the remaining policy/trust ownership seams. The current `id.conf` policy model and authorize DTO are CGS's and go with it.",
		"- `cgs/api/`, `cgs/policy/`, `cgs/config/`, `cgs/app/` and `cmd/cgs`, to remove them",
		"- EGS no longer carries accidental compatibility behavior without documented ownership, and CGS is removed.",
		"- The current `id.conf` and authorize shape are removed with CGS. Until then they stay CGS v1 compatibility, as D1b and D1d keep them.",
	)
	assertContainsAll(t, "Workstream D decision record", recordD,
		"- CGS is retired: the project owner decided on 2026-11-27 to remove it.",
		"Its code (`cgs/`, `cmd/cgs`) is removed in a later change, and no new work gives CGS a duty.",
		"Until that removal the CGS v1 surface stays as it is, under the D1b and D1d rules below, which hold only until then.",
		"No CGS v2 or other versioned CGS contract will be built.",
	)

	// The replaced sentences are matched in lower case, so that one coming
	// back with a capital letter is found too.
	assertContainsNone(t, "PLANS exit criteria and Workstream D", strings.ToLower(exitCriteria+" "+workstreamD),
		"egs and cgs have clearly defined policy and authorization ownership",
		"re-derive policy ownership across egs and cgs.",
		"egs and cgs no longer carry accidental compatibility behavior",
		"are either intentionally retained, replaced, or explicitly downgraded",
		"reassess the current `id.conf` policy model, authorize dto",
	)
	// Workstream F names no CGS code among its targets, neither `cgs/` nor
	// `cmd/cgs`: no work on CGS is planned but its removal (Workstream D).
	workstreamF := compactDocSection(t, plansRaw, "### Workstream F - Runtime Identity Handoff Reset", "## Host And Runtime Boundary Rules")
	assertContainsNone(t, "PLANS Workstream F", workstreamF, "cgs/", "cmd/cgs")
	assertContainsNone(t, "Workstream D decision record", strings.ToLower(recordD),
		"long-term cgs authorize dto",
		"future cgs/egs versioned contracts",
		"long-term `id.conf`/policy-input model",
	)
}

// TestSystemOverviewKeepsNoCGSSeamOpen pins the system overview's side of
// the CGS retirement. The CGS sections of contracts.md and boundaries.md
// say CGS has no reopened seam and point to the Workstream D decision
// record. The reopened-seam entries that named the CGS authorize DTO, its
// policy-input shape or `id.conf` (contracts.md sections 9 and 12,
// boundaries.md sections 10 and 14, architecture.md sections 8 and 11) and
// boundaries.md's line that called `id.conf`'s long-term role reopened must
// not come back anywhere in those three files as they were, in any letter
// case or bullet style. Review catches a reworded copy.
func TestSystemOverviewKeepsNoCGSSeamOpen(t *testing.T) {
	contractsRaw := mustRead(t, ".docs/system_overview/contracts.md")
	boundariesRaw := mustRead(t, ".docs/system_overview/boundaries.md")
	architectureRaw := mustRead(t, ".docs/system_overview/architecture.md")
	cgsContract := compactDocSection(t, contractsRaw, "## 9. CGS Authorization Contract", "## 10. Runtime Identity Handoff Contract")
	cgsBoundary := compactDocSection(t, boundariesRaw, "## 10. CGS boundary", "## 11. Cross-cutting packages that are not service boundaries")
	const record = "[Workstream D decision record](../standing_rules/workstream_decisions.md#workstream-d-decision-record)"

	assertContainsAll(t, "contracts.md CGS reopened seams", compactDocSection(t, cgsContract, "### Reopened seams", ""),
		"### Reopened seams - None. CGS is retired ("+record+"), so its authorize DTO and `id.conf` policy-input model are not reopened: they go with CGS.",
	)
	assertContainsAll(t, "boundaries.md CGS temporary compatibility edges", cgsBoundary,
		"- `id.conf` remains active as the current explicit subject-policy grammar until it is removed with CGS, which is retired.",
	)
	assertContainsAll(t, "boundaries.md CGS reopened seams", compactDocSection(t, cgsBoundary, "**Reopened seams**", ""),
		"**Reopened seams** - None. CGS is retired ("+record+"): it is removed, not kept as a narrow compatibility boundary or made part of a redesigned policy/runtime identity split, and its authorize DTO and `id.conf` go with it.",
	)

	for _, doc := range []struct{ name, text string }{
		{"contracts.md", compactText(contractsRaw)},
		{"boundaries.md", compactText(boundariesRaw)},
		{"architecture.md", compactText(architectureRaw)},
	} {
		assertContainsNone(t, doc.name+" CGS seams", strings.ToLower(doc.text),
			"the cgs authorize dto and `id.conf` policy-input model are explicitly reopened",
			"the cgs authorize dto and `id.conf` policy-input model.",
			"the long-term authorize dto and policy-input model",
			"the role of `id.conf` as a continuing architecture-defining contract",
			"whether cgs remains a narrow compatibility boundary or becomes part of",
			"cgs authorize and policy-input shape",
			"the authorize and policy-input shape of cgs",
			"cgs currently exposes an authorize and policy-input shape",
			"even though its long-term role is reopened",
		)
	}
}
