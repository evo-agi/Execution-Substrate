package contract

import (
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
		ModelAPIs:      []ModelAPIAccess{{API: "some-api", KeyName: "dev", Models: []string{"model-1", "model-2"}}},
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
		`"lane":"agents","model_apis":[{"api":"some-api","key_name":"dev","models":["model-1","model-2"]}],` +
		`"max_run_spend_usd":"5.00","ends_at":"2026-12-23T13:00:00Z"}`
	if string(encoded) != document {
		t.Fatalf("Encode = %s", encoded)
	}
	got, terms, err := DecodeAllowance(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if got.Run != want.Run || got.ModelAPIs[0].Models[1] != "model-2" {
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
		"model API":           func(a *Allowance) { a.ModelAPIs[0].API = "Some API" },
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
	if access, ok := allowance.Access("some-api"); !ok || access.KeyName != "dev" {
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
