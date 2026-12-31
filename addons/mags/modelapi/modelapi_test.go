package modelapi

import (
	"strings"
	"testing"
	"time"

	"execution-substrate/addons/mags/money"
)

var testNow = time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC)

// testTable has a model with one price for every length of a prompt, and one
// with two.
var testTable = []ModelPrice{
	{
		Model:         "large",
		Tiers:         []PriceTier{{Prices: TokenPrices{Input: 2_000, CacheWrite5m: 2_500, CacheWrite1h: 4_000, CacheRead: 100, Output: 10_000}}},
		ContextTokens: 1_000_000, MaxOutputTokens: 128_000, AddedTokens: 4_096, ToolPromptTokens: 286,
		ValidUntil: time.Date(2027, time.April, 1, 0, 0, 0, 0, time.UTC),
	},
	{
		Model: "small",
		Tiers: []PriceTier{
			{Prices: TokenPrices{Input: 100, CacheWrite5m: 125, CacheWrite1h: 200, CacheRead: 10, Output: 500}},
			{AbovePromptTokens: 100_000, Prices: TokenPrices{Input: 500, CacheWrite5m: 625, CacheWrite1h: 1_000, CacheRead: 50, Output: 2_500}},
		},
		ContextTokens: 1_000_000, MaxOutputTokens: 128_000, AddedTokens: 4_096, ToolPromptTokens: 286,
		ValidUntil: time.Date(2027, time.April, 1, 0, 0, 0, 0, time.UTC),
	},
}

func TestAPriceEndsWithItsRow(t *testing.T) {
	t.Parallel()

	end := time.Date(2027, time.April, 1, 0, 0, 0, 0, time.UTC)
	if row, err := PriceOf(testTable, "small", end.Add(-time.Nanosecond)); err != nil || row.Model != "small" {
		t.Errorf("before the end: %v", err)
	}
	if _, err := PriceOf(testTable, "small", end); err == nil || !strings.Contains(err.Error(), "2027-04-01") {
		t.Errorf("at the end: %v", err)
	}
	if _, err := PriceOf(testTable, "other", testNow); err == nil {
		t.Error("an unknown model has a price")
	}
}

func TestTheReservationIsTheMostARequestCanCost(t *testing.T) {
	t.Parallel()

	flat, tiered := testTable[0], testTable[1]
	plain := flat
	plain.Tiers = []PriceTier{{Prices: TokenPrices{Input: 3_000, Output: 10_000}}}
	for _, test := range []struct {
		name      string
		price     ModelPrice
		text      int64
		tools     bool
		maxOutput int64
		want      money.Amount
	}{
		{"text and output", flat, 1_000, false, 100, 5_096*2_500 + 100*10_000},
		{"a vendor without a price for the cache", plain, 1_000, false, 100, 5_096*3_000 + 100*10_000},
		{"tools", flat, 1_000, true, 100, 5_382*2_500 + 100*10_000},
		{"no output limit", flat, 1_000, false, 0, 5_096*2_500 + 128_000*10_000},
		{"more than the context", flat, 8 << 20, true, 100, 1_000_000*2_500 + 100*10_000},
		{"at the lower tier", tiered, 100_000 - 4_096, false, 100, 100_000*125 + 100*500},
		{"above the lower tier", tiered, 100_001 - 4_096, false, 100, 100_001*625 + 100*2_500},
	} {
		if got := test.price.Reservation(test.text, test.tools, test.maxOutput); got != test.want {
			t.Errorf("%s: %d, want %d", test.name, got, test.want)
		}
	}

	// No split of the same tokens costs more, but for a 1-hour cache write,
	// which the closed list does not let a request ask for.
	most := tiered.Reservation(200_000-4_096, false, 1_000)
	for _, tokens := range []TokenCounts{
		{Input: 200_000, Output: 1_000}, {CacheWrite5m: 200_000, Output: 1_000}, {CacheRead: 200_000, Output: 1_000},
		{Input: 100_000, Output: 1_000}, {Input: 1, CacheWrite5m: 199_999, Output: 1_000},
	} {
		if got := tiered.Charge(tokens); got > most {
			t.Errorf("%+v costs %d, more than the reservation %d", tokens, got, most)
		}
	}
}

func TestTheChargeUsesTheTierOfAllInputTogether(t *testing.T) {
	t.Parallel()

	tiered := testTable[1]
	low := TokenCounts{Input: 40_000, CacheWrite5m: 30_000, CacheWrite1h: 20_000, CacheRead: 10_000, Output: 7}
	if got, want := tiered.Charge(low), money.Amount(40_000*100+30_000*125+20_000*200+10_000*10+7*500); got != want {
		t.Errorf("at the limit: %d, want %d", got, want)
	}
	for _, more := range []func(*TokenCounts){
		func(c *TokenCounts) { c.Input++ }, func(c *TokenCounts) { c.CacheWrite5m++ },
		func(c *TokenCounts) { c.CacheWrite1h++ }, func(c *TokenCounts) { c.CacheRead++ },
	} {
		high := low
		more(&high)
		want := money.Amount(high.Input*500 + high.CacheWrite5m*625 + high.CacheWrite1h*1_000 + high.CacheRead*50 + high.Output*2_500)
		if got := tiered.Charge(high); got != want {
			t.Errorf("above the limit: %+v costs %d, want %d", high, got, want)
		}
	}
	output := low
	output.Output += 100_000
	if got, want := tiered.Charge(output), tiered.Charge(low)+100_000*500; got != want {
		t.Errorf("output counts for the tier: %d, want %d", got, want)
	}
}
