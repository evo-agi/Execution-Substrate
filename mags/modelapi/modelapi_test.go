package modelapi

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"execution-substrate/internal/testutil"
	"execution-substrate/mags/contract"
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
		row, err := PriceOf(AnthropicMessages, model, testNow)
		if err != nil {
			t.Fatal(err)
		}
		if len(row.Tiers) != len(tiers) || row.ContextTokens != 1_000_000 || row.MaxOutputTokens != 128_000 || row.ToolPromptTokens != toolTokens[model] {
			t.Errorf("%s: %+v", model, row)
			continue
		}
		for i, tier := range tiers {
			perMillion := func(price contract.Amount) float64 { return float64(price) * 1e6 / 1e9 }
			got := row.Tiers[i]
			for _, price := range []struct {
				name string
				got  contract.Amount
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
	if _, err := PriceOf(AnthropicMessages, "claude-opus-5-6", end.Add(-time.Nanosecond)); err != nil {
		t.Errorf("before the end: %v", err)
	}
	if _, err := PriceOf(AnthropicMessages, "claude-opus-5-6", end); err == nil || !strings.Contains(err.Error(), "2027-04-01") {
		t.Errorf("at the end: %v", err)
	}
	if _, err := PriceOf(AnthropicMessages, "claude-unknown", testNow); err == nil {
		t.Error("an unknown model has a price")
	}
	if _, err := PriceOf("other", "claude-opus-5-6", testNow); err == nil {
		t.Error("a model has a price at another model API")
	}
}

func TestTheReservationIsTheMostARequestCanCost(t *testing.T) {
	t.Parallel()

	sonnet, err := PriceOf(AnthropicMessages, "claude-sonnet-5-5", testNow)
	if err != nil {
		t.Fatal(err)
	}
	haiku, err := PriceOf(AnthropicMessages, "claude-haiku-5-5", testNow)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name      string
		price     ModelPrice
		text      int64
		tools     bool
		maxOutput int64
		want      contract.Amount
	}{
		{"text and output", sonnet, 1_000, false, 100, 5_096*2_500 + 100*10_000},
		{"tools", sonnet, 1_000, true, 100, 5_382*2_500 + 100*10_000},
		{"no output limit", sonnet, 1_000, false, 0, 5_096*2_500 + 128_000*10_000},
		{"more than the context", sonnet, 8 << 20, true, 100, 1_000_000*2_500 + 100*10_000},
		{"at the lower tier", haiku, 100_000 - 4_096, false, 100, 100_000*125 + 100*500},
		{"above the lower tier", haiku, 100_001 - 4_096, false, 100, 100_001*625 + 100*2_500},
	} {
		if got := test.price.Reservation(test.text, test.tools, test.maxOutput); got != test.want {
			t.Errorf("%s: %d, want %d", test.name, got, test.want)
		}
	}

	// No split of the same tokens costs more, but for a 1-hour cache write,
	// which the closed list does not let a request ask for.
	most := haiku.Reservation(200_000-UnpublishedPromptTokens, false, 1_000)
	for _, tokens := range []TokenCounts{
		{Input: 200_000, Output: 1_000}, {CacheWrite5m: 200_000, Output: 1_000}, {CacheRead: 200_000, Output: 1_000},
		{Input: 100_000, Output: 1_000}, {Input: 1, CacheWrite5m: 199_999, Output: 1_000},
	} {
		if got := haiku.Charge(tokens); got > most {
			t.Errorf("%+v costs %d, more than the reservation %d", tokens, got, most)
		}
	}
}

func TestTheChargeUsesTheTierOfAllInputTogether(t *testing.T) {
	t.Parallel()

	haiku, err := PriceOf(AnthropicMessages, "claude-haiku-5-5", testNow)
	if err != nil {
		t.Fatal(err)
	}
	low := TokenCounts{Input: 40_000, CacheWrite5m: 30_000, CacheWrite1h: 20_000, CacheRead: 10_000, Output: 7}
	if got, want := haiku.Charge(low), contract.Amount(40_000*100+30_000*125+20_000*200+10_000*10+7*500); got != want {
		t.Errorf("at the limit: %d, want %d", got, want)
	}
	for _, more := range []func(*TokenCounts){
		func(c *TokenCounts) { c.Input++ }, func(c *TokenCounts) { c.CacheWrite5m++ },
		func(c *TokenCounts) { c.CacheWrite1h++ }, func(c *TokenCounts) { c.CacheRead++ },
	} {
		high := low
		more(&high)
		want := contract.Amount(high.Input*500 + high.CacheWrite5m*625 + high.CacheWrite1h*1_000 + high.CacheRead*50 + high.Output*2_500)
		if got := haiku.Charge(high); got != want {
			t.Errorf("above the limit: %+v costs %d, want %d", high, got, want)
		}
	}
	output := low
	output.Output += 100_000
	if got, want := haiku.Charge(output), haiku.Charge(low)+100_000*500; got != want {
		t.Errorf("output counts for the tier: %d, want %d", got, want)
	}
}

func TestTheUnpublishedPromptOnTheContractPage(t *testing.T) {
	t.Parallel()

	const page = ".docs/system_overview/egress_lanes.md"
	testutil.ContainsAll(t, page, testutil.Compact(testutil.Read(t, page)), "MAGS takes 4,096 tokens.")
	if UnpublishedPromptTokens != 4_096 {
		t.Errorf("the code takes %d tokens", UnpublishedPromptTokens)
	}
}

// ES reads mags/contract and no other package of MAGS
// (service_layout_test.go). So a model or a price there would make ES depend
// on a list that goes out of date.
func TestTheContractWithESNamesNoModelAndNoPrice(t *testing.T) {
	t.Parallel()

	names := []string{"anthropic", "claude", "price"}
	names = append(names, Known...)
	for _, row := range priceTable {
		names = append(names, row.API, row.Model)
	}
	files, err := filepath.Glob(testutil.Path("mags/contract/*.go"))
	if err != nil {
		t.Fatal(err)
	}
	read := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		read++
		content, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range names {
			if strings.Contains(strings.ToLower(string(content)), name) {
				t.Errorf("%s names %q, which only MAGS may know: move it to mags/modelapi", file, name)
			}
		}
	}
	if read < 3 {
		t.Errorf("read %d files of mags/contract", read)
	}
}
