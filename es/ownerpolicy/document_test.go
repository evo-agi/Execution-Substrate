package ownerpolicy_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"

	"execution-substrate/es/ownerpolicy"
	"execution-substrate/es/ownerpolicy/ownerpolicytest"
)

func goodDocument(t *testing.T) ownerpolicy.Document {
	t.Helper()
	return ownerpolicytest.First(installation, ownerpolicytest.PermitEverything,
		ownerpolicytest.NewKey(t, "first", ownerpolicy.RoleEveryday), ownerpolicytest.NewKey(t, "second", ownerpolicy.RoleEveryday))
}

// A document has these bytes and no others: the owner's signature is over
// them, so a change of the encoding would void every signature.
func TestADocumentHasOneSpelling(t *testing.T) {
	key := func(name, role string, first byte) ownerpolicy.OwnerKey {
		// The generator of P-384 and its double.
		public := map[byte]string{
			1: "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEqofKIr6LBTeOscce8yCtdG4dO2KLp5uYWfdB4IJUKjhVAvJdv1UpbDpUXjhydgq3NhfeSpYmLG9dnpi/kpLcKfj0Hb0omhR86doxE7XwuMAKYLHOHX6BnXpDHXyQ6g5f",
			2: "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAECNmZBXuj0tlpJgBFxVuX8IkCWVmm9DTWUdIH0Z+5bp5P4Ohuvg5k+FuWqcdSld9hjoDx+lsbPO23v+jf/W26dLJ12HW8bMQ+kE5QXyVqtCVf/UPpTTniLWFQHnAKlA6A",
		}[first]
		return ownerpolicy.OwnerKey{Name: name, Role: role, Algorithm: "ecdsa-p384-sha384", PublicKey: public}
	}
	document := ownerpolicy.Document{
		Schema:       ownerpolicy.DocumentSchema{Name: "execution-substrate.owner-policy", Version: "v1"},
		Installation: strings.Repeat("a1", 32),
		Revision:     1,
		Previous:     "sha256:" + strings.Repeat("0", 64),
		OwnerKeys:    []ownerpolicy.OwnerKey{key("desk", "everyday", 1), key("safe", "spare", 2)},
		Rules:        "@id(\"a\")\npermit (principal, action == ES::Action::\"run\", resource)\nwhen { context.cpu_mhz < 3 && context.cpu_mhz > 1 };\n",
	}
	want := `{
  "schema": {
    "name": "execution-substrate.owner-policy",
    "version": "v1"
  },
  "installation": "` + strings.Repeat("a1", 32) + `",
  "revision": 1,
  "previous": "sha256:` + strings.Repeat("0", 64) + `",
  "owner_keys": [
    {
      "name": "desk",
      "role": "everyday",
      "algorithm": "ecdsa-p384-sha384",
      "public_key": "` + document.OwnerKeys[0].PublicKey + `"
    },
    {
      "name": "safe",
      "role": "spare",
      "algorithm": "ecdsa-p384-sha384",
      "public_key": "` + document.OwnerKeys[1].PublicKey + `"
    }
  ],
  "rules": "@id(\"a\")\npermit (principal, action == ES::Action::\"run\", resource)\nwhen { context.cpu_mhz < 3 && context.cpu_mhz > 1 };\n"
}
`
	encoded, err := document.Encode()
	if err != nil || string(encoded) != want {
		t.Fatalf("encoded (%v):\n%s\nwant:\n%s", err, encoded, want)
	}
	if read, err := ownerpolicy.Decode(encoded); err != nil || read.Rules != document.Rules || len(read.OwnerKeys) != 2 || read.OwnerKeys[1] != document.OwnerKeys[1] {
		t.Fatalf("read back %+v (%v)", read, err)
	}
	der, _ := base64.StdEncoding.DecodeString(document.OwnerKeys[0].PublicKey)
	if got := document.OwnerKeys[0].Fingerprint(); got != fmt.Sprintf("sha256:%x", sha256.Sum256(der)) {
		t.Fatalf("the fingerprint is %s", got)
	}

	other := strings.Replace
	const oneWay, none, version = "is not written the one way ES takes", "is not a policy document", "and this ES reads only"
	for name, c := range map[string]struct{ text, want string }{
		"a missing last line break": {strings.TrimSuffix(want, "\n"), oneWay},
		"a space more":              {want + " ", oneWay},
		"a second document":         {want + want, oneWay},
		"another indent":            {other(want, "  \"schema\"", "\t\"schema\"", 1), oneWay},
		"a key ES does not know":    {other(want, `"revision": 1,`, `"revision": 1,`+"\n"+`  "expires": 9,`, 1), none + `: json: unknown field "expires"`},
		"a key twice":               {other(want, `"revision": 1,`, `"revision": 2,`+"\n"+`  "revision": 1,`, 1), oneWay},
		"a key in another case":     {other(want, `"revision"`, `"Revision"`, 1), oneWay},
		"an escaped character":      {other(want, `cpu_mhz < 3`, `cpu_mhz \u003c 3`, 1), oneWay},
		"a missing key":             {other(want, "  \"revision\": 1,\n", "", 1), "the revision is 0"},
		"a fraction":                {other(want, `"revision": 1,`, `"revision": 1.0,`, 1), none},
		"a public key on two lines": {other(want, "MHYwEAYH", `MHYwEAYH\n`, 1), "the public key of owner key desk is not base64 on one line"},
		"a public key with padding": {other(want, `6g5f"`, `6g5f=="`, 1), "the public key of owner key desk is not base64 on one line"},
		"a key without algorithm":   {other(want, `      "algorithm": "ecdsa-p384-sha384",`+"\n", "", 1), `owner key desk has the algorithm ""`},
		"an algorithm of no key":    {other(want, "ecdsa-p384-sha384", "ecdsa-p256-sha256", 1), `owner key desk has the algorithm "ecdsa-p256-sha256", and this ES takes only ecdsa-p384-sha384`},
		"an algorithm in capitals":  {other(want, "ecdsa-p384-sha384", "ECDSA-P384-SHA384", 1), `owner key desk has the algorithm "ECDSA-P384-SHA384"`},
		"another schema version":    {other(want, `"v1"`, `"v2"`, 1), version},
		"another schema name":       {other(want, `owner-policy"`, `other"`, 1), version},
		"nothing":                   {"", none},
		"a list":                    {"[]", none},
	} {
		if _, err := ownerpolicy.Decode([]byte(c.text)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("Decode of %s: %v, want %q", name, err, c.want)
		}
	}
}

// Encode and Decode refuse a document whose fields do not hold.
func TestADocumentWithAWrongFieldIsRefused(t *testing.T) {
	keys := make([]ownerpolicytest.Key, ownerpolicy.MaxOwnerKeys+1)
	for i := range keys {
		keys[i] = ownerpolicytest.NewKey(t, fmt.Sprintf("key-%d", i), ownerpolicy.RoleEveryday)
	}
	for _, c := range []struct {
		want   string
		change func(*ownerpolicy.Document)
	}{
		{"a policy has the schema", func(d *ownerpolicy.Document) { d.Schema.Version = "v2" }},
		{"a policy has the schema", func(d *ownerpolicy.Document) { d.Schema.Name = "" }},
		{"is not an installation ID", func(d *ownerpolicy.Document) { d.Installation = "" }},
		{"is not an installation ID", func(d *ownerpolicy.Document) { d.Installation = d.Installation[:62] }},
		{"is not an installation ID", func(d *ownerpolicy.Document) { d.Installation = strings.ToUpper(d.Installation) }},
		{"is not an installation ID", func(d *ownerpolicy.Document) { d.Installation = strings.Repeat("0", 64) }},
		{"the revision is 0", func(d *ownerpolicy.Document) { d.Revision = 0 }},
		{"only revision 1 names no revision", func(d *ownerpolicy.Document) { d.Revision = 2 }},
		{"only revision 1 names no revision", func(d *ownerpolicy.Document) { d.Previous = "sha256:" + strings.Repeat("1", 64) }},
		{"is not sha256: and 64", func(d *ownerpolicy.Document) { d.Previous = strings.Repeat("0", 64) }},
		{"is not sha256: and 64", func(d *ownerpolicy.Document) { d.Previous = "sha256:0" }},
		{"is not sha256: and 64", func(d *ownerpolicy.Document) { d.Previous = "sha256:" + strings.Repeat("AB", 32) }},
		{"names 1 owner keys, and it needs 2 to 8", func(d *ownerpolicy.Document) { d.OwnerKeys = d.OwnerKeys[:1] }},
		{"names 9 owner keys, and it needs 2 to 8", func(d *ownerpolicy.Document) {
			d.OwnerKeys = nil
			for _, key := range keys {
				d.OwnerKeys = append(d.OwnerKeys, key.OwnerKey)
			}
		}},
		{"owner key 2 has the name", func(d *ownerpolicy.Document) { d.OwnerKeys[1].Name = "" }},
		{`owner key 2 has the name "with space": use at most 64 lowercase letters, digits, dots, dashes and underscores, starting with a letter or a digit`, func(d *ownerpolicy.Document) { d.OwnerKeys[1].Name = "with space" }},
		{"owner key 2 has the name", func(d *ownerpolicy.Document) { d.OwnerKeys[1].Name = "seconD" }},
		{"owner key 2 has the name", func(d *ownerpolicy.Document) { d.OwnerKeys[1].Name = "-second" }},
		{"owner key 2 has the name", func(d *ownerpolicy.Document) { d.OwnerKeys[1].Name = "second\n" }},
		{"owner key 2 has the name", func(d *ownerpolicy.Document) { d.OwnerKeys[1].Name = strings.Repeat("n", 65) }},
		{`owner key second has the role "new"`, func(d *ownerpolicy.Document) { d.OwnerKeys[1].Role = ownerpolicy.RoleNew }},
		{`owner key second has the role ""`, func(d *ownerpolicy.Document) { d.OwnerKeys[1].Role = "" }},
		{"have the same name or the same key", func(d *ownerpolicy.Document) { d.OwnerKeys[1].Name = "first" }},
		{"have the same name or the same key", func(d *ownerpolicy.Document) { d.OwnerKeys[1].PublicKey = d.OwnerKeys[0].PublicKey }},
		{"no owner key has the role everyday", func(d *ownerpolicy.Document) {
			d.OwnerKeys[0].Role, d.OwnerKeys[1].Role = ownerpolicy.RoleSpare, ownerpolicy.RoleSpare
		}},
		{`owner key second has the algorithm ""`, func(d *ownerpolicy.Document) { d.OwnerKeys[1].Algorithm = "" }},
		{"the public key of owner key second is not one of the algorithm ecdsa-p384-sha384", func(d *ownerpolicy.Document) { d.OwnerKeys[1].PublicKey = "" }},
		{"the public key of owner key second is not base64 on one line", func(d *ownerpolicy.Document) { d.OwnerKeys[1].PublicKey = "04ab*" }},
		{"and ES takes at most", func(d *ownerpolicy.Document) { d.Rules = strings.Repeat(" ", ownerpolicy.MaxDocumentBytes) }},
	} {
		document := goodDocument(t)
		c.change(&document)
		if encoded, err := document.Encode(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("Encode answered %v and %d bytes, want %q", err, len(encoded), c.want)
		}
	}
	document := goodDocument(t)
	encoded := ownerpolicytest.Encode(t, document)
	if _, err := ownerpolicy.Decode(bytes.Replace(encoded, []byte(`"everyday"`), []byte(`"owner"`), 1)); err == nil || !strings.Contains(err.Error(), "has the role") {
		t.Fatalf("Decode answered %v", err)
	}
	if _, err := ownerpolicy.Decode(append(encoded, bytes.Repeat([]byte(" "), ownerpolicy.MaxDocumentBytes)...)); err == nil || !strings.Contains(err.Error(), "ES takes at most") {
		t.Fatalf("Decode answered %v", err)
	}
	// The most keys, and the longest rules with every character escaped, fit.
	document.OwnerKeys = nil
	for _, key := range keys[:ownerpolicy.MaxOwnerKeys] {
		document.OwnerKeys = append(document.OwnerKeys, key.OwnerKey)
	}
	document.Rules = strings.Repeat("\n", ownerpolicy.MaxRulesBytes)
	if _, err := ownerpolicy.Decode(ownerpolicytest.Encode(t, document)); err != nil {
		t.Fatal(err)
	}
}

// The longest rules fit a document whatever they hold, and a document has its
// limit.
func TestADocumentHoldsTheLongestRules(t *testing.T) {
	document := goodDocument(t)
	document.OwnerKeys = nil
	for i := range ownerpolicy.MaxOwnerKeys {
		document.OwnerKeys = append(document.OwnerKeys, ownerpolicytest.NewKey(t, strings.Repeat("k", 63)+fmt.Sprint(i), ownerpolicy.RoleEveryday).OwnerKey)
	}
	document.Rules = strings.Repeat("\n", ownerpolicy.MaxRulesBytes)
	encoded, err := document.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ownerpolicy.Load(encoded); err != nil {
		t.Fatalf("the longest rules: %v", err)
	}
	document.Rules += strings.Repeat(" ", 327680-len(encoded))
	encoded, err = document.Encode()
	if err != nil || len(encoded) != 327680 {
		t.Fatalf("the longest document is %d bytes: %v", len(encoded), err)
	}
	if _, err := ownerpolicy.Decode(encoded); err != nil {
		t.Fatalf("the longest document: %v", err)
	}
	document.Rules += " "
	const want = "the policy is 327681 bytes long, and ES takes at most 327680"
	if _, err := document.Encode(); err == nil || err.Error() != want {
		t.Fatalf("a document over the limit was written: %v", err)
	}
	if _, err := ownerpolicy.Decode(append(encoded, ' ')); err == nil || err.Error() != want {
		t.Fatalf("a document over the limit was read: %v", err)
	}
	// An owner key of ML-DSA-87, the longest of ML-DSA, has 2,592 bytes and 22
	// around them. As many as a policy names fit beside the longest rules, so
	// that algorithm needs no other limit, here or in the installation database.
	document.Rules = strings.Repeat("\n", ownerpolicy.MaxRulesBytes)
	if encoded, err = document.Encode(); err != nil {
		t.Fatal(err)
	}
	longer := base64.StdEncoding.EncodedLen(2592+22) - len(document.OwnerKeys[0].PublicKey)
	if with := len(encoded) + ownerpolicy.MaxOwnerKeys*longer; with > ownerpolicy.MaxDocumentBytes {
		t.Fatalf("the longest rules with %d ML-DSA-87 keys are %d bytes, over the limit", ownerpolicy.MaxOwnerKeys, with)
	}
}

// spki returns the bytes of a public key as a PEM file has them.
func spki(t *testing.T, public any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// Only a key of an algorithm that ES takes becomes an owner key, and a policy
// that calls another key one of that algorithm is refused.
func TestAnOwnerKeyIsOneOfItsAlgorithm(t *testing.T) {
	ec := func(curve elliptic.Curve) *ecdsa.PublicKey {
		private, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return &private.PublicKey
	}
	edwards, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	modulus, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for name, public := range map[string]any{
		"P-256": ec(elliptic.P256()), "P-521": ec(elliptic.P521()), "Ed25519": edwards, "RSA": &modulus.PublicKey,
	} {
		if key, err := ownerpolicy.NewOwnerKey("k", ownerpolicy.RoleSpare, public); err == nil || err.Error() != "owner key k is not an ECDSA P-384 key, the one kind ES takes" {
			t.Fatalf("a key of %s became %+v (%v)", name, key, err)
		}
		document := goodDocument(t)
		document.OwnerKeys[1].PublicKey = base64.StdEncoding.EncodeToString(spki(t, public))
		const want = "the public key of owner key second is not one of the algorithm ecdsa-p384-sha384, which it names"
		if _, err := document.Encode(); err == nil || err.Error() != want {
			t.Fatalf("a policy that calls a key of %s one of P-384: %v, want %q", name, err, want)
		}
	}
	for name, public := range map[string]any{"nothing": nil, "no key": (*ecdsa.PublicKey)(nil), "a key by value": *ec(elliptic.P384())} {
		if key, err := ownerpolicy.NewOwnerKey("k", ownerpolicy.RoleSpare, public); err == nil || !strings.Contains(err.Error(), "is not an ECDSA P-384 key") {
			t.Fatalf("%s became %+v (%v)", name, key, err)
		}
	}
	off := &ecdsa.PublicKey{Curve: elliptic.P384(), X: big.NewInt(1), Y: big.NewInt(1)}
	if key, err := ownerpolicy.NewOwnerKey("k", ownerpolicy.RoleSpare, off); err == nil || !strings.HasPrefix(err.Error(), "owner key k: ") {
		t.Fatalf("a point off the curve became %+v (%v)", key, err)
	}
}

// A key has one spelling in a policy. Go reads some others as the same key: with
// two spellings one key could stand under two names, and the check that a policy
// names each key once would not see it.
func TestAnOwnerKeyHasOneSpelling(t *testing.T) {
	key := goodDocument(t).OwnerKeys[1]
	der, err := base64.StdEncoding.DecodeString(key.PublicKey)
	if err != nil || len(der) != 120 {
		t.Fatalf("the public key is %d bytes (%v)", len(der), err)
	}
	// 30 76 | 30 10 <two object IDs> | 03 62 00 04 <x> <y>
	changed := func(change func(b []byte) []byte) []byte { return change(bytes.Clone(der)) }
	const oneWay, kind = "is not written the one way ES takes: make the policy with es policy draft", "is not one of the algorithm"
	for name, c := range map[string]struct {
		der  []byte
		want string
		// same says that Go reads this spelling as the same key.
		same bool
	}{
		"a field more in the key":       {changed(func(b []byte) []byte { b[1] += 2; return append(b, 5, 0) }), oneWay, true},
		"a field more in the algorithm": {changed(func(b []byte) []byte { b[1], b[3] = b[1]+2, b[3]+2; return slices.Insert(b, 20, 5, 0) }), oneWay, true},
		"the point moved by five bits": {changed(func(b []byte) []byte {
			new(big.Int).Lsh(new(big.Int).SetBytes(b[23:]), 5).FillBytes(b[23:])
			b[22] = 5
			return b
		}), oneWay, true},
		"bytes after the key": {append(bytes.Clone(der), 5, 0), kind, false},
		"a byte less":         {der[:119], kind, false},
		"the point in its short form": {changed(func(b []byte) []byte {
			b[1], b[21], b[23] = b[1]-48, b[21]-48, 2+b[119]&1
			return b[:72]
		}), kind, false},
		"a point off the curve": {changed(func(b []byte) []byte { b[119] ^= 1; return b }), kind, false},
		"the point alone":       {der[23:], kind, false},
		"nothing":               {nil, kind, false},
	} {
		parsed, err := x509.ParsePKIXPublicKey(c.der)
		if public, ok := parsed.(*ecdsa.PublicKey); (err == nil && ok && bytes.Equal(spki(t, public), der)) != c.same {
			t.Fatalf("control: Go reads %s as %+v (%v)", name, parsed, err)
		}
		document := goodDocument(t)
		document.OwnerKeys[1].PublicKey = base64.StdEncoding.EncodeToString(c.der)
		if _, err := document.Encode(); err == nil || !strings.Contains(err.Error(), "the public key of owner key second "+c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	padded := base64.StdEncoding.EncodeToString(der[:119]) // "...=" after one byte less
	for name, text := range map[string]string{
		"a line break":                 key.PublicKey[:64] + "\n" + key.PublicKey[64:],
		"a line break at the end":      key.PublicKey + "\n",
		"a return":                     key.PublicKey + "\r",
		"no padding":                   strings.TrimRight(padded, "="),
		"bits that no byte takes":      padded[:len(padded)-2] + "/=",
		"hexadecimal":                  fmt.Sprintf("%x", der) + "=",
		"a space":                      " " + key.PublicKey,
		"the alphabet for a file name": "-_" + key.PublicKey[2:],
	} {
		document := goodDocument(t)
		document.OwnerKeys[1].PublicKey = text
		if _, err := document.Encode(); err == nil || err.Error() != "the public key of owner key second is not base64 on one line" {
			t.Errorf("%s: %v", name, err)
		}
	}
}
