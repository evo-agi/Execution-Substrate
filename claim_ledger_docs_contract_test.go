package executionsubstrate_test

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// claimLedgerClaims is each claim of the ledger with its status. A public
// text takes its permission from the status, so a status changes only
// together with this list, on purpose.
var claimLedgerClaims = map[string]string{
	"A1": "say with qualifier", "A2": "can say now", "A3": "unproven", "A4": "unproven", "A6": "can say now",
	"B1": "show, then say", "B2": "can say now", "B3": "show, then say", "B4": "show, then say", "B5": "show, then say",
	"B6": "say with qualifier", "B8": "show, then say", "B9": "show, then say", "B10": "say with qualifier", "B11": "can say now",
	"C1": "can say now", "C2": "can say now", "C3": "can say now", "C4": "can say now", "C6": "can say now",
	"C7": "can say now", "C11": "say with qualifier",
	"D1": "say with qualifier", "D3": "can say now", "D4": "must not say",
	"F2": "say with qualifier", "F4": "can say now",
	"G1": "later", "G2": "later", "G12": "later",
}

// claimLedgerGaps is each gap of the ledger with the wording it blocks.
var claimLedgerGaps = map[string]string{
	"G-01": `"Production-ready"`,
	"G-02": `"Highly available", "multi-tenant"`,
	"G-03": `"Deploys to any remote host"`,
	"G-04": `"Works with your identity provider"`,
	"G-05": `"Exports to your observability tools"`,
	"G-06": `"Runs coding agents"`,
	"G-07": `"Least privilege", "sandbox"`,
	"G-08": `"Guaranteed stop"`,
	"G-11": "Any statement about the buyer, the market or how common the problem is",
	"G-12": "Showing or sharing an IM support bundle",
	"G-13": `"Keeps a record of every decision"`,
	"G-14": `"Limits where a workload can connect"`,
	"G-15": `"Each workload has its own identity and secrets"`,
	"G-16": `"Limits what an agent spends"`,
	"G-17": `"The owner writes and signs the admission rules"`,
	"G-18": `"You approve each package"`,
	"G-19": "Showing an IM readiness report as evidence for ES",
}

// claimLedgerSafeWording is the whole list of wording that anyone may copy
// into a page or a deck without its claim beside it, so each line has its
// limits in it. A new line needs a claim that supports it.
var claimLedgerSafeWording = []string{
	"Decide whose packages may run on your machine and who may start them. ES checks the exact package before it starts.",
	"If a check fails or cannot be made, the run does not start.",
	"A revoked package is refused from the next request on. Runs that already started have to be canceled.",
	"ES works with Nomad, Docker, SPIRE and Vault, and replaces none of them.",
	"A workload that uses Vault fetches its secrets itself. ES does not handle them. All workloads that get an identity share one today, so their secrets are not separated from each other.",
	"A cancel is a request. A later status shows what happened.",
	"Logs, results and reports are evidence. They decide nothing.",
	"ES works today on one Linux machine with Nomad and Docker. No real coding agent has been run through it yet.",
}

// ledgerTableHeaders are the header rows of the ledger's tables of claims and
// gaps and of its demo checklist.
var ledgerTableHeaders = []string{
	"| ID | Claim | Status | Say with it | Source |",
	"| ID | Blocks | Missing | What would close it |",
	"| Shown in the demo | Claims | Evidence collected | Qualifier said |",
}

var (
	ledgerTableRule  = regexp.MustCompile(`^\|(?: *:?-+:? *\|)+$`)
	ledgerGapMention = regexp.MustCompile(`G-\d+`)
)

// ledgerRows returns the cells of each row of the tables in a section, but
// not the header rows above. A row that GitHub would show and that has no
// known ID is returned too, so that a test can refuse it.
func ledgerRows(section string) [][]string {
	var rows [][]string
	for _, line := range strings.Split(section, "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, "|") || ledgerTableRule.MatchString(line) || slices.Contains(ledgerTableHeaders, line) {
			continue
		}
		cells := strings.Split(strings.TrimSuffix(strings.TrimPrefix(line, "|"), "|"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		rows = append(rows, cells)
	}
	return rows
}

func TestClaimLedgerStatusesAndGaps(t *testing.T) {
	ledger := mustRead(t, claimLedgerPath)
	firstBuyer := mustRead(t, firstBuyerPath)

	const claimsStart, safeStart, avoidStart = "\n## 3. Claims\n", "\n## 4. Wording that is safe to use\n", "\n## 5. Wording to avoid\n"
	claims := map[string]string{}
	for _, cells := range ledgerRows(docSection(t, ledger, claimsStart, safeStart)) {
		if len(cells) != 5 {
			t.Errorf("claim %s has %d cells, want ID, claim, status, qualifier and source", cells[0], len(cells))
			continue
		}
		id, status, qualifier, source := cells[0], strings.Trim(cells[2], "`"), cells[3], cells[4]
		if _, twice := claims[id]; twice {
			t.Errorf("claim %s is in the ledger twice", id)
		}
		claims[id] = status
		if cells[1] == "" || qualifier == "" {
			t.Errorf("claim %s has no text or nothing to say with it", id)
		}
		if source == "none" && status == "later" {
			continue
		}
		if !strings.Contains(source, "](") && !strings.HasPrefix(source, "IM `") {
			t.Errorf("claim %s (%s) names no source: %q", id, status, source)
		}
	}
	for id, status := range claims {
		if want, ok := claimLedgerClaims[id]; !ok || status != want {
			t.Errorf("claim %s has the status %q, want %q; a changed status changes what may be said in public", id, status, want)
		}
	}
	for id := range claimLedgerClaims {
		if _, ok := claims[id]; !ok {
			t.Errorf("claim %s is gone from the ledger", id)
		}
	}
	afterClaims := ledger[strings.Index(ledger, safeStart):]
	for _, status := range []string{"can say now", "say with qualifier", "show, then say", "later", "unproven", "must not say"} {
		if strings.Contains(afterClaims, "`"+status+"`") {
			t.Errorf("the ledger gives a status, `%s`, after its section of claims, where no test holds it", status)
		}
	}
	safe := compactText(strings.TrimPrefix(docSection(t, ledger, safeStart, avoidStart), safeStart))
	if want := "- " + strings.Join(claimLedgerSafeWording, " - "); safe != want {
		t.Errorf("wording that is safe to use:\n%s\nwant\n%s", safe, want)
	}

	gaps := map[string]string{}
	for _, cells := range ledgerRows(docSection(t, ledger, "\n## 6. Gaps\n", "\n## 7. Demo checklist\n")) {
		if len(cells) != 4 || cells[2] == "" || cells[3] == "" {
			t.Errorf("gap %s does not say what is missing and what would close it", cells[0])
			continue
		}
		gaps[cells[0]] = cells[1]
	}
	for id, blocks := range gaps {
		if want, ok := claimLedgerGaps[id]; !ok || blocks != want {
			t.Errorf("gap %s blocks %q, want %q; closing a gap allows a public claim", id, blocks, want)
		}
	}
	for id := range claimLedgerGaps {
		if _, ok := gaps[id]; !ok {
			t.Errorf("gap %s is gone from the ledger", id)
		}
	}
	for name, document := range map[string]string{claimLedgerPath: ledger, firstBuyerPath: firstBuyer} {
		for _, id := range ledgerGapMention.FindAllString(document, -1) {
			if _, ok := gaps[id]; !ok {
				t.Errorf("%s names the gap %s, which the ledger does not have", name, id)
			}
		}
	}

	// The demo checklist covers every claim that a demo has to show.
	var listed []string
	for _, cells := range ledgerRows(ledger[strings.Index(ledger, "\n## 7. Demo checklist\n"):]) {
		if len(cells) != 4 {
			t.Errorf("the demo checklist has a row of %d cells: %q", len(cells), cells)
			continue
		}
		listed = append(listed, strings.Split(strings.ReplaceAll(cells[1], " ", ""), ",")...)
	}
	for id, status := range claims {
		if status == "show, then say" && !slices.Contains(listed, id) {
			t.Errorf("the demo checklist has no line for claim %s, which a demo has to show", id)
		}
	}
	for _, id := range listed {
		if claims[id] == "" {
			t.Errorf("the demo checklist names claim %q, which the ledger does not have", id)
		}
	}
}

// TestNoPublicDocumentSaysOpenSource holds while the repository has no
// license: the words stand only in the ledger's row that warns against them.
// The change that adds a license takes that row and this test out.
func TestNoPublicDocumentSaysOpenSource(t *testing.T) {
	const row = "| Open source | The repository has no license file. | The source can be read on GitHub. |"
	if licenses, err := filepath.Glob("LICENSE*"); err != nil || len(licenses) > 0 {
		t.Fatalf("the repository has a license (%v, %v): say in the claim ledger what it allows, and take out this test", licenses, err)
	}
	for _, name := range []string{claimLedgerPath, firstBuyerPath, ".docs/mvp.md", "README.md"} {
		document := mustRead(t, name)
		if name == claimLedgerPath {
			if !strings.Contains(document, row) {
				t.Errorf("%s lacks the row %q", name, row)
			}
			document = strings.Replace(document, row, "", 1)
		}
		if found := openSource.FindString(document); found != "" {
			t.Errorf("%s says %q, but the repository has no license", name, found)
		}
	}
}

var openSource = regexp.MustCompile(`(?i)open[-\s]+sourced?\b|\bapache\b|\bMIT licen[sc]e|\bfree software\b`)
