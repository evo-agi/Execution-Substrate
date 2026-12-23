package contract

import (
	"math"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC)

func testAllowance() Allowance {
	return Allowance{
		Schema:         AllowanceSchema,
		Run:            Run{ID: "run-0123456789abcdef", TokenDigest: "sha256:" + strings.Repeat("0a", 32)},
		Lane:           "agents",
		ModelAPIs:      []ModelAPIAccess{{API: AnthropicMessages, KeyName: "dev", Models: []string{"claude-sonnet-5-5", "claude-haiku-5-5"}}},
		MaxRunSpendUSD: "5.00",
		EndsAt:         "2026-12-23T13:00:00Z",
	}
}

func TestAnAllowanceHasOneEncoding(t *testing.T) {
	t.Parallel()

	want := testAllowance()
	encoded, err := want.Encode()
	if err != nil {
		t.Fatal(err)
	}
	const document = `{"schema":{"name":"execution-substrate.model-access-allowance","version":"v1"},` +
		`"run":{"id":"run-0123456789abcdef","token_digest":"sha256:0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"},` +
		`"lane":"agents","model_apis":[{"api":"anthropic-messages","key_name":"dev","models":["claude-sonnet-5-5","claude-haiku-5-5"]}],` +
		`"max_run_spend_usd":"5.00","ends_at":"2026-12-23T13:00:00Z"}`
	if string(encoded) != document {
		t.Fatalf("Encode = %s", encoded)
	}
	got, terms, err := DecodeAllowance(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if got.Run != want.Run || got.ModelAPIs[0].Models[1] != "claude-haiku-5-5" {
		t.Fatalf("DecodeAllowance = %+v", got)
	}
	if terms.MaxRunSpend != 5_000_000_000 || !terms.EndsAt.Equal(testNow.Add(time.Hour)) {
		t.Fatalf("terms = %+v", terms)
	}

	for name, other := range map[string]string{
		"space":             strings.Replace(document, `"lane":`, `"lane": `, 1),
		"line break at end": document + "\n",
		"second document":   document + document,
		"unknown field":     strings.Replace(document, `"lane":`, `"lanes":"x","lane":`, 1),
		"repeated key":      strings.Replace(document, `"lane":`, `"lane":"other","lane":`, 1),
		"other letter case": strings.Replace(document, `"lane":`, `"Lane":`, 1),
		"escaped letter":    strings.Replace(document, `"agents"`, `"\u0061gents"`, 1),
		"not JSON":          "x",
		"empty":             "",
	} {
		if _, _, err := DecodeAllowance([]byte(other)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAnAllowanceIsRefusedForEachBadValue(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(*Allowance){
		"schema name":         func(a *Allowance) { a.Schema.Name = "other" },
		"schema version":      func(a *Allowance) { a.Schema.Version = "v2" },
		"no run ID":           func(a *Allowance) { a.Run.ID = "" },
		"path as run ID":      func(a *Allowance) { a.Run.ID = "../0123456789abcdef" },
		"long run ID":         func(a *Allowance) { a.Run.ID += "0" },
		"line after run ID":   func(a *Allowance) { a.Run.ID += "\n" },
		"digest without name": func(a *Allowance) { a.Run.TokenDigest = strings.Repeat("0a", 32) },
		"short digest":        func(a *Allowance) { a.Run.TokenDigest = "sha256:0a" },
		"lane":                func(a *Allowance) { a.Lane = "Agents" },
		"no lane":             func(a *Allowance) { a.Lane = "" },
		"no model API":        func(a *Allowance) { a.ModelAPIs = nil },
		"unknown model API":   func(a *Allowance) { a.ModelAPIs[0].API = "other" },
		"model API twice":     func(a *Allowance) { a.ModelAPIs = append(a.ModelAPIs, a.ModelAPIs[0]) },
		"key name":            func(a *Allowance) { a.ModelAPIs[0].KeyName = "../dev" },
		"no model":            func(a *Allowance) { a.ModelAPIs[0].Models = nil },
		"empty model":         func(a *Allowance) { a.ModelAPIs[0].Models[1] = "" },
		"model twice":         func(a *Allowance) { a.ModelAPIs[0].Models[1] = a.ModelAPIs[0].Models[0] },
		"no cap":              func(a *Allowance) { a.MaxRunSpendUSD = "" },
		"no end":              func(a *Allowance) { a.EndsAt = "" },
		"end in another zone": func(a *Allowance) { a.EndsAt = "2026-12-23T13:00:00+01:00" },
		"end with a fraction": func(a *Allowance) { a.EndsAt = "2026-12-23T13:00:00.5Z" },
		"too long":            func(a *Allowance) { a.ModelAPIs[0].Models[0] = strings.Repeat("m", MaxAllowanceBytes) },
	} {
		allowance := testAllowance()
		change(&allowance)
		if encoded, err := allowance.Encode(); err == nil {
			t.Errorf("%s: accepted as %s", name, encoded)
		}
	}
}

func TestTheLongestAllowance(t *testing.T) {
	t.Parallel()

	allowance := testAllowance()
	room := MaxAllowanceBytes - len(allowance.canonical())
	allowance.ModelAPIs[0].Models[0] += strings.Repeat("m", room)
	encoded, err := allowance.Encode()
	if err != nil || len(encoded) != MaxAllowanceBytes {
		t.Fatalf("%d bytes, %v", len(encoded), err)
	}
	if _, _, err := DecodeAllowance(encoded); err != nil {
		t.Error(err)
	}
	allowance.ModelAPIs[0].Models[0] += "m"
	const want = "the allowance takes 16385 bytes, more than 16384: list fewer models"
	if _, err := allowance.Encode(); err == nil || err.Error() != want {
		t.Errorf("encoded: %v", err)
	}
	if _, _, err := DecodeAllowance(allowance.canonical()); err == nil || err.Error() != want {
		t.Errorf("decoded: %v", err)
	}
}

func TestAccessIsThatOfTheModelAPI(t *testing.T) {
	t.Parallel()

	allowance := testAllowance()
	if access, ok := allowance.Access(AnthropicMessages); !ok || access.KeyName != "dev" {
		t.Fatalf("Access = %+v, %v", access, ok)
	}
	if access, ok := allowance.Access("other"); ok || access.KeyName != "" {
		t.Fatalf("Access to another API = %+v, %v", access, ok)
	}
}

func TestNames(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"a", "0", "agents-2", strings.Repeat("a", 63)} {
		if !ValidName(name) {
			t.Errorf("%q is refused", name)
		}
	}
	for _, name := range []string{"", "-a", "A", "a_b", "a.b", "a/b", "..", "a\n", strings.Repeat("a", 64)} {
		if ValidName(name) {
			t.Errorf("%q is accepted", name)
		}
	}
}

func TestASpendCapHasOneSpelling(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]Amount{
		"0.01":       10_000_000,
		"5.00":       5_000_000_000,
		"1000000.00": 1_000_000_000_000_000,
	} {
		if got, err := ParseSpendCap(text); err != nil || got != want {
			t.Errorf("ParseSpendCap(%q) = %d, %v", text, got, err)
		}
	}
	for _, text := range []string{"", "5", "5.0", "5.000", "05.00", "+5.00", "-5.00", " 5.00", "5.00 ", "5,00", "0.00", "1000000.01", "99999999999999999999.00", "NaN", "1e2", ".50", "５.00"} {
		if got, err := ParseSpendCap(text); err == nil {
			t.Errorf("ParseSpendCap(%q) = %d", text, got)
		}
	}
}

func TestAnAmountHasOneSpelling(t *testing.T) {
	t.Parallel()

	for _, amount := range []Amount{0, 1, 999_999_999, 1_000_000_000, 1_234_567_890, 999_999_999_999_999_999} {
		text, err := amount.MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		var again Amount
		if err := again.UnmarshalText(text); err != nil || again != amount {
			t.Errorf("%d is written as %s and read as %d, %v", amount, text, again, err)
		}
	}
	if got := Amount(1_234_567_890).String(); got != "1.234567890" {
		t.Errorf("String = %s", got)
	}
	for _, text := range []string{"", "1", "1.0", "-1.000000000", "+1.000000000", "01.000000000", "1.0000000000", "1000000000.000000000", "1,000000000"} {
		var amount Amount
		if err := amount.UnmarshalText([]byte(text)); err == nil {
			t.Errorf("%q is read as %d", text, amount)
		}
	}
}

func TestARunTokenCarriesItsRunID(t *testing.T) {
	t.Parallel()

	const runID = "run-0123456789abcdef"
	token, err := NewRunToken(runID)
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewRunToken(runID)
	if err != nil {
		t.Fatal(err)
	}
	secret, ok := strings.CutPrefix(token, runID+".")
	if !ok || len(secret) != 43 || token == other {
		t.Fatalf("tokens %q and %q", token, other)
	}
	if got, ok := RunIDOfToken(token); !ok || got != runID {
		t.Fatalf("RunIDOfToken = %q, %v", got, ok)
	}
	if _, err := NewRunToken("other"); err == nil {
		t.Fatal("a token for a run without a valid ID")
	}
	for _, bad := range []string{"", runID, runID + ".", runID + "." + secret[1:], runID + "." + secret + "A", token + "\n", " " + token, "../" + token, "Bearer " + token} {
		if got, ok := RunIDOfToken(bad); ok {
			t.Errorf("%q names run %q", bad, got)
		}
	}
	if got := RunTokenDigest("abc"); got != "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Errorf("RunTokenDigest = %s", got)
	}
}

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
			perMillion := func(price Amount) float64 { return float64(price) * 1e6 / 1e9 }
			got := row.Tiers[i]
			for _, price := range []struct {
				name string
				got  Amount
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
		want      Amount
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
	if got, want := haiku.Charge(low), Amount(40_000*100+30_000*125+20_000*200+10_000*10+7*500); got != want {
		t.Errorf("at the limit: %d, want %d", got, want)
	}
	for _, more := range []func(*TokenCounts){
		func(c *TokenCounts) { c.Input++ }, func(c *TokenCounts) { c.CacheWrite5m++ },
		func(c *TokenCounts) { c.CacheWrite1h++ }, func(c *TokenCounts) { c.CacheRead++ },
	} {
		high := low
		more(&high)
		want := Amount(high.Input*500 + high.CacheWrite5m*625 + high.CacheWrite1h*1_000 + high.CacheRead*50 + high.Output*2_500)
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
