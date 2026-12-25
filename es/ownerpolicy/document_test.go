package ownerpolicy_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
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
		// The generator of P-256 and its double.
		point := map[byte]string{
			1: "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
			2: "047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc4766997807775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1",
		}[first]
		return ownerpolicy.OwnerKey{Name: name, Role: role, PublicKey: point}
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
      "public_key": "` + document.OwnerKeys[0].PublicKey + `"
    },
    {
      "name": "safe",
      "role": "spare",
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
	point, _ := hex.DecodeString(document.OwnerKeys[0].PublicKey)
	if got := document.OwnerKeys[0].Fingerprint(); got != fmt.Sprintf("sha256:%x", sha256.Sum256(point)) {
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
		"a key in upper case":       {other(want, "046b17d1", "046B17D1", 1), "is not lowercase hexadecimal"},
		"a key with a digit more":   {other(want, `bf51f5"`, `bf51f50"`, 1), "is not lowercase hexadecimal"},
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
		{"is not lowercase hexadecimal", func(d *ownerpolicy.Document) { d.OwnerKeys[1].PublicKey = "" }},
		{"is not lowercase hexadecimal", func(d *ownerpolicy.Document) { d.OwnerKeys[1].PublicKey = "04AB" }},
		{"is not the 65-byte uncompressed point", func(d *ownerpolicy.Document) { d.OwnerKeys[1].PublicKey = "04" + strings.Repeat("11", 64) }},
		{"is not the 65-byte uncompressed point", func(d *ownerpolicy.Document) { d.OwnerKeys[1].PublicKey = "03" + d.OwnerKeys[1].PublicKey[2:66] }},
		{"is not the 65-byte uncompressed point", func(d *ownerpolicy.Document) { d.OwnerKeys[1].PublicKey = "00" }},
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
	document.Rules += strings.Repeat(" ", 278528-len(encoded))
	encoded, err = document.Encode()
	if err != nil || len(encoded) != 278528 {
		t.Fatalf("the longest document is %d bytes: %v", len(encoded), err)
	}
	if _, err := ownerpolicy.Decode(encoded); err != nil {
		t.Fatalf("the longest document: %v", err)
	}
	document.Rules += " "
	const want = "the policy is 278529 bytes long, and ES takes at most 278528"
	if _, err := document.Encode(); err == nil || err.Error() != want {
		t.Fatalf("a document over the limit was written: %v", err)
	}
	if _, err := ownerpolicy.Decode(append(encoded, ' ')); err == nil || err.Error() != want {
		t.Fatalf("a document over the limit was read: %v", err)
	}
}

// Only an ECDSA P-256 key becomes an owner key.
func TestNewOwnerKeyTakesOnlyP256(t *testing.T) {
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, public := range map[string]*ecdsa.PublicKey{"no key": nil, "a P-384 key": &other.PublicKey} {
		if key, err := ownerpolicy.NewOwnerKey("k", ownerpolicy.RoleSpare, public); err == nil || !strings.Contains(err.Error(), "is not an ECDSA P-256 key") {
			t.Fatalf("%s became %+v (%v)", name, key, err)
		}
	}
	off := &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}
	if key, err := ownerpolicy.NewOwnerKey("k", ownerpolicy.RoleSpare, off); err == nil || !strings.HasPrefix(err.Error(), "owner key k: ") {
		t.Fatalf("a point off the curve became %+v (%v)", key, err)
	}
}
