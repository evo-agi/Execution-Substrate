package contract

import (
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC)

func testAllowance() Allowance {
	return Allowance{
		Schema:       AllowanceSchema,
		Run:          Run{ID: "run-0123456789abcdef", TokenDigest: "sha256:" + strings.Repeat("0a", 32)},
		Lane:         "agents",
		DoorSettings: []byte(`{"b":["x"],"a":1}`),
		EndsAt:       "2026-12-23T13:00:00Z",
	}
}

func TestAnAllowanceHasOneEncoding(t *testing.T) {
	t.Parallel()

	want := testAllowance()
	encoded, err := want.Encode()
	if err != nil {
		t.Fatal(err)
	}
	const document = `{"schema":{"name":"execution-substrate.run-allowance","version":"v1"},` +
		`"run":{"id":"run-0123456789abcdef","token_digest":"sha256:0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"},` +
		`"lane":"agents","door_settings":{"b":["x"],"a":1},"ends_at":"2026-12-23T13:00:00Z"}`
	if string(encoded) != document {
		t.Fatalf("Encode = %s", encoded)
	}
	got, endsAt, err := DecodeAllowance(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if got.Run != want.Run || got.Lane != want.Lane || string(got.DoorSettings) != string(want.DoorSettings) || !endsAt.Equal(testNow.Add(time.Hour)) {
		t.Fatalf("DecodeAllowance = %+v, %v", got, endsAt)
	}

	for name, other := range map[string]string{
		"space":             strings.Replace(document, `"lane":`, `"lane": `, 1),
		"space in settings": strings.Replace(document, `"b":`, `"b": `, 1),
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

// The owner writes the settings by hand, in any order and with any spaces. ES
// keeps the order, and what comes out has one encoding again.
func TestDoorSettingsPassAsTheOwnerWroteThem(t *testing.T) {
	t.Parallel()

	for written, want := range map[string]string{
		"{}":                                     `{}`,
		"\t{ \"b\" : 1.0,\r\n \"a\":[ true ] } ": `{"b":1.0,"a":[true]}`,
		`{"a":1,"a":2,"A":3}`:                    `{"a":1,"a":2,"A":3}`,
		`{"a":"<é&>"}`:                           `{"a":"\u003cé\u0026\u003e"}`,
	} {
		allowance := testAllowance()
		allowance.DoorSettings = []byte(written)
		encoded, err := allowance.Encode()
		if err != nil {
			t.Errorf("%s: %v", written, err)
			continue
		}
		if got, _, err := DecodeAllowance(encoded); err != nil || string(got.DoorSettings) != want {
			t.Errorf("%s: passed on as %s, %v", written, got.DoorSettings, err)
		}
	}
}

func TestAnAllowanceIsRefusedForEachBadValue(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(*Allowance){
		"schema name":             func(a *Allowance) { a.Schema.Name = "other" },
		"schema version":          func(a *Allowance) { a.Schema.Version = "v2" },
		"no run ID":               func(a *Allowance) { a.Run.ID = "" },
		"path as run ID":          func(a *Allowance) { a.Run.ID = "../0123456789abcdef" },
		"long run ID":             func(a *Allowance) { a.Run.ID += "0" },
		"line after run ID":       func(a *Allowance) { a.Run.ID += "\n" },
		"digest without name":     func(a *Allowance) { a.Run.TokenDigest = strings.Repeat("0a", 32) },
		"short digest":            func(a *Allowance) { a.Run.TokenDigest = "sha256:0a" },
		"lane":                    func(a *Allowance) { a.Lane = "Agents" },
		"no lane":                 func(a *Allowance) { a.Lane = "" },
		"no settings":             func(a *Allowance) { a.DoorSettings = nil },
		"null as settings":        func(a *Allowance) { a.DoorSettings = []byte("null") },
		"a list as settings":      func(a *Allowance) { a.DoorSettings = []byte("[]") },
		"settings that break off": func(a *Allowance) { a.DoorSettings = []byte(`{"a":1`) },
		"settings and more":       func(a *Allowance) { a.DoorSettings = []byte(`{} {}`) },
		"a space JSON lacks":      func(a *Allowance) { a.DoorSettings = []byte("\u00a0{}") },
		"no end":                  func(a *Allowance) { a.EndsAt = "" },
		"end in another zone":     func(a *Allowance) { a.EndsAt = "2026-12-23T13:00:00+01:00" },
		"end with a fraction":     func(a *Allowance) { a.EndsAt = "2026-12-23T13:00:00.5Z" },
		"too long":                func(a *Allowance) { a.DoorSettings = longSettings(MaxAllowanceBytes) },
	} {
		allowance := testAllowance()
		change(&allowance)
		if encoded, err := allowance.Encode(); err == nil {
			t.Errorf("%s: accepted as %s", name, encoded)
		}
	}
}

func longSettings(letters int) []byte { return []byte(`{"a":"` + strings.Repeat("x", letters) + `"}`) }

func TestTheLongestAllowance(t *testing.T) {
	t.Parallel()

	allowance := testAllowance()
	allowance.DoorSettings = longSettings(0)
	room := MaxAllowanceBytes - len(allowance.canonical())
	allowance.DoorSettings = longSettings(room)
	encoded, err := allowance.Encode()
	if err != nil || len(encoded) != MaxAllowanceBytes {
		t.Fatalf("%d bytes, %v", len(encoded), err)
	}
	if _, _, err := DecodeAllowance(encoded); err != nil {
		t.Error(err)
	}
	allowance.DoorSettings = longSettings(room + 1)
	const want = "the allowance takes 16385 bytes, more than 16384: shorten door_settings"
	if _, err := allowance.Encode(); err == nil || err.Error() != want {
		t.Errorf("encoded: %v", err)
	}
	if _, _, err := DecodeAllowance(allowance.canonical()); err == nil || err.Error() != want {
		t.Errorf("decoded: %v", err)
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
