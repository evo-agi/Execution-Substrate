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
// cgs/ and cmd/cgs are still here.
func TestReadmeCGSRowHoldsWhileCGSCodeIsHere(t *testing.T) {
	components := docSection(t, mustRead(t, "README.md"), "\n## Components\n", "\n## Operator Quick Start\n")
	var rows []string
	for _, line := range strings.Split(components, "\n") {
		firstCell := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "|"))
		if strings.HasPrefix(firstCell, "CGS") {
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
	)
	assertContainsNone(t, "Workstream D decision record", strings.ToLower(recordD),
		"long-term cgs authorize dto",
		"future cgs/egs versioned contracts",
		"long-term `id.conf`/policy-input model",
	)
}
