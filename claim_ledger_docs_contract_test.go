package executionsubstrate_test

import (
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
	"G-12": "Showing an IM readiness report as evidence for ES",
	"G-13": `"Keeps a record of every decision"`,
	"G-14": `"Limits where a workload can connect"`,
	"G-15": `"Each workload has its own identity and secrets"`,
	"G-16": `"Limits what an agent spends"`,
	"G-17": `"The owner writes and signs the admission rules"`,
}

// ledgerRows returns the cells of each table row of a section whose first
// cell is an ID such as B1 or G-06.
func ledgerRows(section string) [][]string {
	var rows [][]string
	for _, line := range strings.Split(section, "\n") {
		cells := strings.Split(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(line), "|"), "|"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		if ledgerID.MatchString(cells[0]) {
			rows = append(rows, cells)
		}
	}
	return rows
}

var (
	ledgerID         = regexp.MustCompile(`^[A-G]-?\d+$`)
	ledgerGapMention = regexp.MustCompile(`G-\d+`)
)

func TestClaimLedgerStatusesAndGaps(t *testing.T) {
	ledger := mustRead(t, claimLedgerPath)
	firstBuyer := mustRead(t, firstBuyerPath)

	claims := map[string]string{}
	for _, cells := range ledgerRows(docSection(t, ledger, "\n## 3. Claims\n", "\n## 4. Wording that is safe to use\n")) {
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
	checklist := ledger[strings.Index(ledger, "\n## 7. Demo checklist\n"):]
	var listed []string
	for _, line := range strings.Split(checklist, "\n") {
		if cells := strings.Split(line, "|"); len(cells) == 6 {
			listed = append(listed, strings.Split(strings.ReplaceAll(cells[2], " ", ""), ",")...)
		}
	}
	for id, status := range claims {
		if status == "show, then say" && !slices.Contains(listed, id) {
			t.Errorf("the demo checklist has no line for claim %s, which a demo has to show", id)
		}
	}
	for _, id := range listed {
		if ledgerID.MatchString(id) && claims[id] == "" {
			t.Errorf("the demo checklist names claim %s, which the ledger does not have", id)
		}
	}
}
