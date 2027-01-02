package anthropicmessages

import (
	"math"
	"strings"
	"testing"
	"time"

	"execution-substrate/addons/mags/money"
	"execution-substrate/internal/testutil"
)

var testNow = time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC)

// The rows are held against the numbers of the vendor's pages, in US dollars
// for a million tokens.
func TestThePriceTableHoldsTheVendorsPrices(t *testing.T) {
	t.Parallel()

	type tier struct {
		above                                   int64
		input, write5m, write1h, cached, output float64
	}
	want := map[string][]tier{
		"claude-opus-5-6":   {{0, 4, 5, 8, 0.20, 20}},
		"claude-opus-5-5":   {{0, 4, 5, 8, 0.20, 20}},
		"claude-sonnet-5-6": {{0, 2, 2.50, 4, 0.10, 10}},
		"claude-sonnet-5-5": {{0, 2, 2.50, 4, 0.10, 10}},
		"claude-haiku-5-5":  {{0, 0.10, 0.125, 0.20, 0.01, 0.50}, {100_000, 0.50, 0.625, 1, 0.05, 2.50}},
	}
	toolTokens := map[string]int64{"claude-opus-5-6": 285, "claude-sonnet-5-6": 285, "claude-opus-5-5": 286, "claude-sonnet-5-5": 286, "claude-haiku-5-5": 286}
	if len(priceTable) != len(want) {
		t.Fatalf("the table has %d rows, want %d", len(priceTable), len(want))
	}
	for model, tiers := range want {
		row, err := api.PriceOf(model, testNow)
		if err != nil {
			t.Fatal(err)
		}
		if len(row.Tiers) != len(tiers) || row.ContextTokens != 1_000_000 || row.MaxOutputTokens != 128_000 || row.ToolPromptTokens != toolTokens[model] || row.AddedTokens != unpublishedPromptTokens {
			t.Errorf("%s: %+v", model, row)
			continue
		}
		for i, tier := range tiers {
			perMillion := func(price money.Amount) float64 { return float64(price) * 1e6 / 1e9 }
			got := row.Tiers[i]
			for _, price := range []struct {
				name string
				got  money.Amount
				want float64
			}{
				{"input", got.Prices.Input, tier.input}, {"5-minute write", got.Prices.CacheWrite5m, tier.write5m},
				{"1-hour write", got.Prices.CacheWrite1h, tier.write1h}, {"cache read", got.Prices.CacheRead, tier.cached},
				{"output", got.Prices.Output, tier.output},
			} {
				if math.Abs(perMillion(price.got)-price.want) > 1e-9 {
					t.Errorf("%s, tier %d, %s: %v, want %v", model, i, price.name, perMillion(price.got), price.want)
				}
			}
			if got.AbovePromptTokens != tier.above {
				t.Errorf("%s, tier %d starts above %d", model, i, got.AbovePromptTokens)
			}
		}
	}
}

func TestAPriceEndsWithItsRow(t *testing.T) {
	t.Parallel()

	end := time.Date(2027, time.April, 1, 0, 0, 0, 0, time.UTC)
	for _, row := range priceTable {
		if _, err := api.PriceOf(row.Model, end.Add(-time.Nanosecond)); err != nil {
			t.Errorf("%s before the end: %v", row.Model, err)
		}
		if _, err := api.PriceOf(row.Model, end); err == nil || !strings.Contains(err.Error(), "2027-04-01") {
			t.Errorf("%s at the end: %v", row.Model, err)
		}
	}
}

func TestTheUnpublishedPromptOnTheContractPage(t *testing.T) {
	t.Parallel()

	testutil.ContainsAll(t, page, testutil.Compact(testutil.Read(t, page)), "MAGS takes 4,096 tokens.")
	if unpublishedPromptTokens != 4_096 {
		t.Errorf("the code takes %d tokens", unpublishedPromptTokens)
	}
}
