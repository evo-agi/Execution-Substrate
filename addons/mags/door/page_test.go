package door

import (
	"strings"
	"testing"

	"execution-substrate/internal/testutil"
)

const page = ".docs/system_overview/model_access_governance.md"

// Every code of a refusal is on the contract page with its status, and the
// page has no other. The tests of the refusals check the same statuses.
func TestTheRefusalsOnTheContractPage(t *testing.T) {
	t.Parallel()

	section := testutil.Section(t, testutil.Read(t, page), "| Code | Status | When |", "\n\n")
	refusals := []struct{ code, status string }{
		{runIdentityRefused, "`403`"},
		{runLookupUnavailable, "`503`"},
		{modelNotAllowed, "`403`"},
		{vendorKeyUnavailable, "`403`, or `503` when it may work later"},
		{spendLimitReached, "`403`"},
		{requestNotSupported, "`400`"},
		{requestTooLarge, "`413`"},
		{tooManyRequests, "`429`"},
		{vendorUnreachable, "`502`"},
		{spendRecordUnavailable, "`503`, or `403` when it will not change"},
	}
	for _, refusal := range refusals {
		testutil.ContainsAll(t, page, section, "\n| `"+refusal.code+"` | "+refusal.status+" | ")
	}
	if got := strings.Count(section, "\n| `"); got != len(refusals) {
		t.Errorf("the page has %d codes, and the code %d", got, len(refusals))
	}
}

// TestDefaultLimits and TestWhichConnectionsAScopeTakes hold the code to the same values.
func TestTheLimitsOnTheContractPage(t *testing.T) {
	t.Parallel()

	testutil.ContainsAll(t, page, testutil.Read(t, page),
		"| Headers of a request | 32 KiB |",
		"| Time to send the headers | 10 seconds |",
		"| Body of a request | 8 MiB |",
		"| Time to send the body, from when MAGS has the run's ledger and has looked at the run again | 60 seconds |",
		"| Time for the run to take the next piece of an answer | 5 minutes |",
		"| One request from start to end | 1 hour, or until ES says that the run is not active, or until its `expires_at` |",
		"| Idle connection | 2 minutes |",
		"| Bodies that MAGS checks at the same time | 4 over all runs, and 1 for one run. More wait |",
		"| Connections at the same time for one scope | 64, of which one address has at most 16 |",
		"| Identities of one run that MAGS works for at the same time | 2 for each address that shows them |",
	)
}
