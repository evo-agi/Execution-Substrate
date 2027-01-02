package spend

import (
	"strings"
	"testing"
	"time"

	"execution-substrate/addons/mags/anthropicmessages"
	"execution-substrate/addons/mags/modelapi"
	"execution-substrate/internal/testutil"
)

const page = ".docs/system_overview/model_access_governance.md"

// The ledger on the contract page is one that MAGS reads, and its charge is
// what the price table makes of its counts.
func TestTheLedgerOnTheContractPage(t *testing.T) {
	t.Parallel()

	fence := testutil.Section(t, testutil.Read(t, page), "```jsonl\n", "\n```\n")
	_, ledger, _ := strings.Cut(fence+"\n", "\n")
	sums, whole, err := readLedger([]byte(ledger), "run-0123456789abcdef", "anthropic-coding")
	if err != nil {
		t.Fatal(err)
	}
	if len(whole) != len(ledger) || sums.requests != 2 || len(sums.open) != 0 {
		t.Fatalf("%d of %d bytes count, for %+v", len(whole), len(ledger), sums)
	}
	price, err := anthropicmessages.API{}.PriceOf(model, time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if want := price.Charge(modelapi.TokenCounts{Input: 12, CacheWrite5m: 15_020, Output: 640}); sums.spent != want {
		t.Errorf("charged %s, want %s", sums.spent, want)
	}
}

func TestTheLimitsOnTheContractPage(t *testing.T) {
	t.Parallel()

	testutil.ContainsAll(t, page, testutil.Read(t, page),
		"| Requests at the same time for one run | 8 |",
		"| Requests of one run with a line in its ledger, refused ones included | 10,000, then its budget ends |",
		"| One line of a ledger | 2 KiB |",
	)
	if MaxConcurrentRequests != 8 || MaxRequests != 10_000 || MaxLineBytes != 2<<10 {
		t.Errorf("the code has %d, %d and %d", MaxConcurrentRequests, MaxRequests, MaxLineBytes)
	}
}

// The page says how often MAGS looks at the room for a ledger by the sentence
// about the keys before it.
func TestTheLookOnTheContractPage(t *testing.T) {
	t.Parallel()

	testutil.ContainsAll(t, page, testutil.Compact(testutil.Read(t, page)),
		"keys at most once in 10 seconds. It looks at the room for a ledger as often,")
	if lookInterval != 10*time.Second {
		t.Errorf("the code looks every %s", lookInterval)
	}
}

// The settings page tells the owner how much room the ledgers need.
func TestTheRoomOnTheSettingsPage(t *testing.T) {
	t.Parallel()

	const page = ".docs/system_overview/configuration.md"
	testutil.ContainsAll(t, page, testutil.Compact(testutil.Read(t, page)),
		"A run may write a ledger of up to 40 MiB, so MAGS counts that much for each run whose `expires_at` has not passed.",
		"4 GiB is room for about 100 runs at the same time.",
		"Remove the file `<state.dir>/<run ID>.jsonl`",
	)
	if MaxLedgerBytes > 40<<20 || MaxLedgerBytes < 39<<20 {
		t.Errorf("the longest ledger of the code has %d bytes", MaxLedgerBytes)
	}
}
