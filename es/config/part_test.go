package config

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// compactTestConfigJSON is validTestConfigJSON with its keys sorted and no
// white space, so that a test can change one key or value by its text.
func compactTestConfigJSON(t *testing.T) string {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(validTestConfigJSON()), &doc); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestDecodePartReadsAPartAsLoadReadsIt(t *testing.T) {
	raw := compactTestConfigJSON(t)
	cfg, err := Load(writeTempConfig(t, raw))
	if err != nil {
		t.Fatalf("control: %v", err)
	}
	// Two keys on the paths and one inside a part, each with one letter
	// written as a JSON escape: encoding/json decodes them to ES's exact
	// spelling, and so must the key rules.
	escaped := raw
	for _, change := range [][2]string{
		{`"provenance":{"algorithm":"ed25519","key_id":`, `"\u0070rovenance":{"algorithm":"ed25519","\u006bey_id":`},
		{`"dependencies":{`, `"dependencie\u0073":{`},
	} {
		if strings.Count(escaped, change[0]) != 1 {
			t.Fatalf("control: %s occurs %d times", change[0], strings.Count(escaped, change[0]))
		}
		escaped = strings.Replace(escaped, change[0], change[1], 1)
	}
	if escaped == raw || strings.Count(escaped, `\u00`) != 3 {
		t.Fatal("control: the escaped document is not as this test expects")
	}
	for name, document := range map[string]string{"exact keys": raw, "keys spelled with an escape": escaped} {
		t.Run(name, func(t *testing.T) {
			provenance, err := DecodePart[SignerVerifierConfig]([]byte(document), "verification", "provenance")
			if err != nil || provenance != cfg.Verification.Provenance {
				t.Fatalf("provenance %+v, %v; Load read %+v", provenance, err, cfg.Verification.Provenance)
			}
			egs, err := DecodePart[DependencyConfig]([]byte(document), "dependencies", "execution_governance")
			if err != nil || egs != cfg.Dependencies.ExecutionGovernance {
				t.Fatalf("execution_governance %+v, %v; Load read %+v", egs, err, cfg.Dependencies.ExecutionGovernance)
			}
			verification, err := DecodePart[VerificationConfig]([]byte(document), "verification")
			if err != nil || !reflect.DeepEqual(verification, cfg.Verification) {
				t.Fatalf("verification %+v, %v; Load read %+v", verification, err, cfg.Verification)
			}
		})
	}
}

// TestDecodePartRefusesWhatLoadRefusesInThePart: each document is the valid
// test config with one change on the way to verification.provenance or
// inside it. Load refuses it, and DecodePart refuses it with the same
// message. Load's message for a value of the wrong type names the whole
// path, DecodePart's the part's own, so for those only the refusal is
// compared.
func TestDecodePartRefusesWhatLoadRefusesInThePart(t *testing.T) {
	raw := compactTestConfigJSON(t)
	provenance := `"provenance":{"algorithm":"ed25519","key_id":"test-key","public_key_hex":"` + testVerificationPublicKeyHex + `"}`
	if strings.Count(raw, provenance) != 1 || strings.Count(raw, `"verification":{`) != 1 {
		t.Fatal("control: the compact test config is not as this test expects")
	}
	kelvin := string(rune(0x212a))
	inProvenance := func(old, new string) string {
		return strings.Replace(raw, provenance, strings.Replace(provenance, old, new, 1), 1)
	}
	// asText returns a value's JSON as a string, and reshaped applies change
	// to the decoded document and encodes it again.
	asText := func(value any) any {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	reshaped := func(change func(doc, verification map[string]any)) string {
		var doc map[string]any
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatal(err)
		}
		change(doc, doc["verification"].(map[string]any))
		return asText(doc).(string)
	}
	if reshaped(func(_, _ map[string]any) {}) != raw {
		t.Fatal("control: the compact test config does not encode back to itself")
	}
	for _, tc := range []struct {
		name, document string
		sameMessage    bool
		absent         bool // the key is not ES's, so the part is absent
	}{
		{"Verification at the top level", strings.Replace(raw, `"verification":{`, `"Verification":{`, 1), true, false},
		{"verification.Provenance", strings.Replace(raw, `"provenance":{`, `"Provenance":{`, 1), true, false},
		{"verificatıon, with a dotless i, is not ES's key", strings.Replace(raw, `"verification":{`, `"verificat`+"ı"+`on":{`, 1), false, true},
		{"key_id with a Kelvin sign", inProvenance(`"key_id"`, `"`+kelvin+`ey_id"`), true, false},
		{"PUBLIC_KEY_HEX", inProvenance(`"public_key_hex"`, `"PUBLIC_KEY_HEX"`), true, false},
		{"verification twice", strings.Replace(raw, `"verification":{`, `"verification":{},"verification":{`, 1), true, false},
		{"provenance twice", strings.Replace(raw, `"verification":{`, `"verification":{"provenance":{},`, 1), true, false},
		{"key_id twice", inProvenance(`"key_id":`, `"key_id":"x","key_id":`), true, false},
		{"an unknown field in the part", inProvenance(`"algorithm"`, `"extra":1,"algorithm"`), true, false},
		{"a value of the wrong type", inProvenance(`"key_id":"test-key"`, `"key_id":5`), false, false},
		{"the part not an object", strings.Replace(raw, provenance, `"provenance":[]`, 1), false, false},
		{"verification not an object", strings.Replace(raw, `"verification":{`, `"verification":"x","zz":{`, 1), false, false},
		{"verification an array", strings.Replace(raw, `"verification":{`, `"verification":[],"zz":{`, 1), false, false},
		// Not an object, though it holds the object: an array of one, or a
		// string holding its JSON (audit 03 of #122, A03-3).
		{"the document an array of one object", "[" + raw + "]", false, false},
		{"the document a string holding its JSON", asText(raw).(string), false, false},
		{"verification an array of one object", reshaped(func(doc, verification map[string]any) { doc["verification"] = []any{verification} }), false, false},
		{"verification a string holding its JSON", reshaped(func(doc, verification map[string]any) { doc["verification"] = asText(verification) }), false, false},
		{"the part an array of one object", reshaped(func(_, verification map[string]any) {
			verification["provenance"] = []any{verification["provenance"]}
		}), false, false},
		{"the part a string holding its JSON", reshaped(func(_, verification map[string]any) {
			verification["provenance"] = asText(verification["provenance"])
		}), false, false},
		{"trailing data", raw + `{}`, true, false},
		{"not JSON", raw[:len(raw)-1], false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, loadErr := Load(writeTempConfig(t, tc.document))
			if loadErr == nil {
				t.Fatal("control: Load accepts the document")
			}
			part, err := DecodePart[SignerVerifierConfig]([]byte(tc.document), "verification", "provenance")
			if tc.absent {
				// A key that is not ES's leaves the part absent: Load's
				// refusal of it is not a key rule, and Validate refuses the
				// empty part. Both refuse the document.
				if err != nil || part != (SignerVerifierConfig{}) || part.Validate("verification.provenance") == nil {
					t.Fatalf("DecodePart read %+v, %v; want the empty part Validate refuses (Load: %v)", part, err, loadErr)
				}
				return
			}
			if err == nil {
				t.Fatalf("DecodePart read %+v; Load: %v", part, loadErr)
			}
			if !strings.HasPrefix(err.Error(), "decode config: ") || tc.sameMessage && err.Error() != loadErr.Error() {
				t.Fatalf("DecodePart: %v; Load: %v", err, loadErr)
			}
		})
	}
}

// TestDecodePartRefusesAKeyThatFoldsToESsKeyOnThePath: encoding/json and
// strings.EqualFold match the long s (U+017F) to s and the Kelvin sign
// (U+212A) to k, so to them "dependencieſ" names ES's dependencies. Load
// refuses it, and so must DecodePart, with Load's message: a case fold that
// knows only ASCII would let the key pass as one ES does not know.
func TestDecodePartRefusesAKeyThatFoldsToESsKeyOnThePath(t *testing.T) {
	raw := compactTestConfigJSON(t)
	if strings.Count(raw, `"dependencies":{`) != 1 || !strings.Contains(raw, `"execution_governance":{`) {
		t.Fatal("control: the compact test config is not as this test expects")
	}
	longS := string(rune(0x17f))
	for _, tc := range []struct{ name, document string }{
		{"dependencieſ, with a long s", strings.Replace(raw, `"dependencies":{`, `"dependencie`+longS+`":{`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, loadErr := Load(writeTempConfig(t, tc.document))
			if loadErr == nil {
				t.Fatal("control: Load accepts the document")
			}
			part, err := DecodePart[DependencyConfig]([]byte(tc.document), "dependencies", "execution_governance")
			if err == nil || err.Error() != loadErr.Error() {
				t.Fatalf("DecodePart: %+v, %v; Load: %v", part, err, loadErr)
			}
		})
	}
}

// TestDecodePartReadsThePartOfADocumentLoadRefusesElsewhere: a document
// written for an ES that knows other keys or requires other fields is
// refused by Load, but its part decodes as it does in a valid document.
func TestDecodePartReadsThePartOfADocumentLoadRefusesElsewhere(t *testing.T) {
	raw := compactTestConfigJSON(t)
	want, err := DecodePart[SignerVerifierConfig]([]byte(raw), "verification", "provenance")
	if err != nil {
		t.Fatal(err)
	}
	for name, document := range map[string]string{
		"an unknown top-level key":           strings.Replace(raw, `"verification":{`, `"a_key_another_es_knows":1,"verification":{`, 1),
		"HTTP at the top level":              strings.Replace(raw, `"http":{`, `"HTTP":{`, 1),
		"http twice":                         strings.Replace(raw, `"http":{`, `"http":{},"http":{`, 1),
		"no http.bind_address":               strings.Replace(raw, `"bind_address":"127.0.0.1",`, ``, 1),
		"trust_model twice":                  strings.Replace(raw, `"verification":{`, `"verification":{"trust_model":{},`, 1),
		"Trust_Model in verification":        strings.Replace(raw, `"trust_model":{`, `"Trust_Model":{`, 1),
		"an unknown field in trust_model":    strings.Replace(raw, `"trust_model":{`, `"trust_model":{"extra":1,`, 1),
		"an unknown key beside provenance":   strings.Replace(raw, `"verification":{`, `"verification":{"another_signer":{},`, 1),
		"Dependencies, off the path":         strings.Replace(raw, `"dependencies":{`, `"Dependencies":{`, 1),
		"dependencies twice, off the path":   strings.Replace(raw, `"dependencies":{`, `"dependencies":{},"dependencies":{`, 1),
		"a long s in a key off the path":     strings.Replace(raw, `"security":{`, `"`+string(rune(0x17f))+`ecurity":{`, 1),
		"a sibling key that differs in case": strings.Replace(raw, `"workload_identity_binding":{`, `"Workload_Identity_Binding":{`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if document == raw {
				t.Fatal("control: the change did not apply")
			}
			if _, err := Load(writeTempConfig(t, document)); err == nil {
				t.Fatal("control: Load accepts the document")
			}
			part, err := DecodePart[SignerVerifierConfig]([]byte(document), "verification", "provenance")
			if err != nil || part != want {
				t.Fatalf("DecodePart = %+v, %v; want %+v", part, err, want)
			}
		})
	}
}

func TestDecodePartAbsentAndNullParts(t *testing.T) {
	const provenance = `{"algorithm":"ed25519","key_id":"k","public_key_hex":"00"}`
	for name, document := range map[string]string{
		"null document":           `null`,
		"no verification":         `{"http":{}}`,
		"verification null":       `{"verification":null}`,
		"no provenance":           `{"verification":{"trust_model":{}}}`,
		"provenance null":         `{"verification":{"provenance":null}}`,
		"an empty provenance":     `{"verification":{"provenance":{}}}`,
		"white space around null": " \n{\"verification\":{\"provenance\": null }}\n",
		// A part at another nesting level is not the part (audit 02 of
		// #122, A02-3): it is read only at its own path.
		"provenance at the top level, no verification":         `{"provenance":` + provenance + `,"verification_moved":{"trust_model":{}}}`,
		"provenance at the top level beside verification":      `{"provenance":` + provenance + `,"verification":{"trust_model":{}}}`,
		"provenance in a sibling container":                    `{"dependencies":{"provenance":` + provenance + `},"verification":{"trust_model":{}}}`,
		"provenance one level down in a sibling":               `{"verification":{"trust_model":{"provenance":` + provenance + `}}}`,
		"provenance one level down in itself":                  `{"verification":{"provenance_moved":{"provenance":` + provenance + `}}}`,
		"verification one level down in a sibling":             `{"dependencies":{"verification":{"provenance":` + provenance + `}}}`,
		"provenance under verification's container at the top": `{"zz":{"verification":{"provenance":` + provenance + `}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			part, err := DecodePart[SignerVerifierConfig]([]byte(document), "verification", "provenance")
			if err != nil || part != (SignerVerifierConfig{}) {
				t.Fatalf("DecodePart = %+v, %v; want the zero value", part, err)
			}
		})
	}
}

func TestDecodePartReadsAPartBehindAPointer(t *testing.T) {
	document := []byte(`{"admission_policy":{"workload_grants":{"egress_lanes":[],"rules":[]}}}`)
	part, err := DecodePart[*WorkloadGrantsConfig](document, "admission_policy", "workload_grants")
	if err != nil || part == nil || len(part.EgressLanes) != 0 || len(part.Rules) != 0 {
		t.Fatalf("DecodePart = %+v, %v; want the empty workload grants part", part, err)
	}
}

func TestDecodePartRefusesAPathOrTypeOutsideConfig(t *testing.T) {
	document := []byte(compactTestConfigJSON(t))
	for name, call := range map[string]func() error{
		"no path": func() error { _, err := DecodePart[Config](document); return err },
		"a key Config does not have": func() error {
			_, err := DecodePart[SignerVerifierConfig](document, "verification", "signer")
			return err
		},
		"a key spelled in another case": func() error {
			_, err := DecodePart[SignerVerifierConfig](document, "verification", "Provenance")
			return err
		},
		"a path through a value that is not an object": func() error {
			_, err := DecodePart[string](document, "http", "port", "x")
			return err
		},
		"another type than Config's": func() error {
			_, err := DecodePart[DependencyConfig](document, "verification", "provenance")
			return err
		},
		"a pointer to Config's type": func() error {
			_, err := DecodePart[*SignerVerifierConfig](document, "verification", "provenance")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := call(); err == nil || !strings.HasPrefix(err.Error(), "decode config: ") {
				t.Fatalf("DecodePart: %v; want a refusal", err)
			}
		})
	}
	if _, err := DecodePart[SignerVerifierConfig](document, "verification", "Provenance"); err == nil || err.Error() != "decode config: verification.Provenance is not a part of ES's config" {
		t.Fatalf("message: %v", err)
	}
	if _, err := DecodePart[DependencyConfig](document, "verification", "provenance"); err == nil || err.Error() != "decode config: verification.provenance is a config.SignerVerifierConfig in ES's config, not a config.DependencyConfig" {
		t.Fatalf("message: %v", err)
	}
	if _, err := DecodePart[SignerVerifierConfig](document, "missing_section", "provenance"); err == nil || err.Error() != "decode config: missing_section is not a part of ES's config" {
		t.Fatalf("missing top-level key message: %v", err)
	}
}

func TestEd25519KeyIsTheKeyESVerifiesWith(t *testing.T) {
	key, err := hex.DecodeString(testVerificationPublicKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	keyID, publicKey, err := SignerVerifierConfig{Algorithm: "ed25519", KeyID: " test-key\t", PublicKeyHex: " " + testVerificationPublicKeyHex + "\n"}.Ed25519Key()
	if err != nil || keyID != "test-key" || !publicKey.Equal(ed25519.PublicKey(key)) {
		t.Fatalf("Ed25519Key = %q, %x, %v", keyID, []byte(publicKey), err)
	}
	if _, _, err := (SignerVerifierConfig{KeyID: "k", PublicKeyHex: "zz"}).Ed25519Key(); err == nil || !strings.HasPrefix(err.Error(), "decode k public key: ") {
		t.Fatalf("not hex: %v", err)
	}
}
