package ownerpolicy_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"hash"
	"strings"
	"testing"

	"execution-substrate/es/ownerpolicy"
	"execution-substrate/es/ownerpolicy/ownerpolicytest"
)

var installation = [32]byte{0xa1, 0x02, 31: 0x7f}

// owner is an installation's keys and chain: two everyday keys, a spare, and
// a second spare that no revision names yet.
type owner struct {
	first, second, spare, unnamed ownerpolicytest.Key
	chain                         *ownerpolicy.Chain
}

func newOwner(t *testing.T) *owner {
	t.Helper()
	o := &owner{
		first:   ownerpolicytest.NewKey(t, "first", ownerpolicy.RoleEveryday),
		second:  ownerpolicytest.NewKey(t, "second", ownerpolicy.RoleEveryday),
		spare:   ownerpolicytest.NewKey(t, "spare", ownerpolicy.RoleSpare),
		unnamed: ownerpolicytest.NewKey(t, "unnamed", ownerpolicy.RoleSpare),
		chain:   ownerpolicy.NewChain(installation),
	}
	document := o.revisionOne(t)
	if err := o.chain.Add(document, []ownerpolicy.Signature{
		o.first.Sign(t, document, ownerpolicy.RoleNew), o.second.Sign(t, document, ownerpolicy.RoleNew), o.spare.Sign(t, document, ownerpolicy.RoleNew),
	}); err != nil {
		t.Fatalf("revision 1: %v", err)
	}
	return o
}

func (o *owner) revisionOne(t *testing.T) []byte {
	t.Helper()
	return ownerpolicytest.Encode(t, ownerpolicytest.First(installation, ownerpolicytest.PermitEverything, o.first, o.second, o.spare))
}

// next returns the revision after the newest one, changed by change.
func (o *owner) next(t *testing.T, change func(*ownerpolicy.Document)) []byte {
	t.Helper()
	current, bytes, ok := o.chain.Current()
	if !ok {
		t.Fatal("the chain has no revision")
	}
	digest := ownerpolicy.Digest(bytes)
	current.Revision++
	current.Previous = "sha256:" + hex.EncodeToString(digest[:])
	current.OwnerKeys = append([]ownerpolicy.OwnerKey(nil), current.OwnerKeys...)
	change(&current)
	return ownerpolicytest.Encode(t, current)
}

func (o *owner) requireRefused(t *testing.T, document []byte, want string, signatures ...ownerpolicy.Signature) {
	t.Helper()
	before, beforeBytes, _ := o.chain.Current()
	if err := o.chain.Add(document, signatures); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("the chain answered %v, want %q", err, want)
	}
	if after, afterBytes, _ := o.chain.Current(); after.Revision != before.Revision || !bytes.Equal(afterBytes, beforeBytes) {
		t.Fatalf("a refused revision changed the chain from revision %d to %d", before.Revision, after.Revision)
	}
}

func newRules(d *ownerpolicy.Document) { d.Rules = ownerpolicytest.Rule("runs", "", "run") }

// Each key that revision 1 names has to sign it, as new.
func TestEveryKeyOfRevisionOneSignsIt(t *testing.T) {
	o := newOwner(t)
	document := o.revisionOne(t)
	o.chain = ownerpolicy.NewChain(installation)
	first, second, spare := o.first.Sign(t, document, ownerpolicy.RoleNew), o.second.Sign(t, document, ownerpolicy.RoleNew), o.spare.Sign(t, document, ownerpolicy.RoleNew)

	o.requireRefused(t, document, "adds 3 owner keys, and 0 of them signed it")
	o.requireRefused(t, document, "adds 3 owner keys, and 2 of them signed it", first, second)
	o.requireRefused(t, document, "signed twice", first, second, second)
	o.requireRefused(t, document, "may not sign revision 1", first, second, spare, o.unnamed.Sign(t, document, ownerpolicy.RoleNew))
	o.requireRefused(t, document, "may not sign revision 1", first, second, o.spare.Sign(t, document, ownerpolicy.RoleSpare))
	o.requireRefused(t, document, "may not sign revision 1", o.first.Sign(t, document, ownerpolicy.RoleEveryday), second, spare)
	if _, _, ok := o.chain.Current(); ok {
		t.Fatal("a refused revision 1 is in force")
	}
	if err := o.chain.Add(document, []ownerpolicy.Signature{spare, first, second}); err != nil {
		t.Fatal(err)
	}
	if current, held, ok := o.chain.Current(); !ok || current.Revision != 1 || !bytes.Equal(held, document) {
		t.Fatalf("the chain holds revision %d (%v)", current.Revision, ok)
	}
}

// One everyday key signs a change of the rules, more may, and a spare may not:
// a spare in use every day is one that can be lost every day.
func TestAnEverydayKeySignsAChangeOfTheRules(t *testing.T) {
	o := newOwner(t)
	document := o.next(t, newRules)
	everyday, spare := o.first.Sign(t, document, ownerpolicy.RoleEveryday), o.spare.Sign(t, document, ownerpolicy.RoleSpare)
	const rule = "keys with the role everyday sign it, at least one, and no other key"
	o.requireRefused(t, document, rule)
	o.requireRefused(t, document, rule, spare)
	o.requireRefused(t, document, rule, everyday, spare)
	o.requireRefused(t, document, "may not sign revision 2", o.spare.Sign(t, document, ownerpolicy.RoleEveryday))
	o.requireRefused(t, document, "may not sign revision 2", o.unnamed.Sign(t, document, ownerpolicy.RoleEveryday))
	o.requireRefused(t, document, "may not sign revision 2", o.first.Sign(t, document, ownerpolicy.RoleNew))
	o.requireRefused(t, document, "signed twice", everyday, everyday)
	if err := o.chain.Add(document, []ownerpolicy.Signature{everyday}); err != nil {
		t.Fatal(err)
	}
	document = o.next(t, func(d *ownerpolicy.Document) { d.Rules = "" })
	if err := o.chain.Add(document, []ownerpolicy.Signature{o.second.Sign(t, document, ownerpolicy.RoleEveryday), o.first.Sign(t, document, ownerpolicy.RoleEveryday)}); err != nil {
		t.Fatal(err)
	}
}

// A signature counts for one document, in one role, by one key.
func TestASignatureCountsForNothingElse(t *testing.T) {
	o := newOwner(t)
	document := o.next(t, newRules)
	good := o.first.Sign(t, document, ownerpolicy.RoleEveryday)
	const refused = "the signature of owner key first in the role everyday does not verify"

	other := good
	other.Signature = o.first.Sign(t, o.next(t, func(d *ownerpolicy.Document) { d.Rules = "" }), ownerpolicy.RoleEveryday).Signature
	o.requireRefused(t, document, refused, other)
	other.Signature = o.first.Sign(t, document, ownerpolicy.RoleNew).Signature
	o.requireRefused(t, document, refused, other)
	other.Signature = o.second.Sign(t, document, ownerpolicy.RoleEveryday).Signature
	o.requireRefused(t, document, refused, other)
	other.Signature = nil
	o.requireRefused(t, document, refused, other)
	other.Signature = append(bytes.Clone(good.Signature), make([]byte, ownerpolicy.MaxSignatureBytes)...)
	o.requireRefused(t, document, refused, other)
	flipped := bytes.Clone(good.Signature)
	flipped[len(flipped)-1] ^= 1
	other.Signature = flipped
	o.requireRefused(t, document, refused, other)
	// The bytes the signature covers are these and no others, and the hash is the
	// one that the algorithm names.
	digest := ownerpolicy.Digest(document)
	input := "Execution Substrate owner signature\ndocument: execution-substrate.owner-policy\nalgorithm: ecdsa-p384-sha384\nrole: everyday\ndigest: sha256:" + hex.EncodeToString(digest[:]) + "\n"
	if got := string(ownerpolicy.SigningInput(document, "ecdsa-p384-sha384", ownerpolicy.RoleEveryday)); got != input {
		t.Fatalf("the signing input is %q, want %q", got, input)
	}
	if got, want := string(ownerpolicy.SigningInput(document, "another", ownerpolicy.RoleEveryday)), strings.Replace(input, "ecdsa-p384-sha384", "another", 1); got != want {
		t.Fatalf("the signing input of another algorithm is %q, want %q", got, want)
	}
	sign := func(hash hash.Hash, input string) ownerpolicy.Signature {
		hash.Write([]byte(input))
		signature, err := ecdsa.SignASN1(rand.Reader, o.first.Private, hash.Sum(nil))
		if err != nil {
			t.Fatal(err)
		}
		return ownerpolicy.Signature{Role: good.Role, Key: good.Key, Signature: signature}
	}
	for name, wrong := range map[string]ownerpolicy.Signature{
		"over the SHA-256":         sign(sha256.New(), input),
		"over the SHA-512":         sign(sha512.New(), input),
		"for another algorithm":    sign(sha512.New384(), strings.Replace(input, "sha384", "sha512", 1)),
		"without an algorithm":     sign(sha512.New384(), strings.Replace(input, "algorithm: ecdsa-p384-sha384\n", "", 1)),
		"for another document":     sign(sha512.New384(), strings.Replace(input, "owner-policy", "other", 1)),
		"over the document itself": sign(sha512.New384(), string(document)),
	} {
		if err := o.chain.Add(document, []ownerpolicy.Signature{wrong}); err == nil || err.Error() != refused {
			t.Fatalf("a signature %s: %v, want %q", name, err, refused)
		}
	}
	if err := o.chain.Add(document, []ownerpolicy.Signature{sign(sha512.New384(), input)}); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// Two present keys sign a change of the owner keys, the spare among them if
// need be, and each new key signs too.
func TestTwoPresentKeysSignAChangeOfTheOwnerKeys(t *testing.T) {
	const two = "two different ones have to"
	t.Run("a new key", func(t *testing.T) {
		o := newOwner(t)
		document := o.next(t, func(d *ownerpolicy.Document) { d.OwnerKeys = append(d.OwnerKeys, o.unnamed.OwnerKey) })
		first, spare, added := o.first.Sign(t, document, ownerpolicy.RoleEveryday), o.spare.Sign(t, document, ownerpolicy.RoleSpare), o.unnamed.Sign(t, document, ownerpolicy.RoleNew)
		o.requireRefused(t, document, "adds 1 owner keys, and 0 of them signed it", first, spare)
		o.requireRefused(t, document, two, added)
		o.requireRefused(t, document, two, first, added)
		o.requireRefused(t, document, two, spare, added)
		o.requireRefused(t, document, "signed twice", first, first, added)
		o.requireRefused(t, document, "may not sign revision 2", first, added, o.unnamed.Sign(t, document, ownerpolicy.RoleSpare))
		o.requireRefused(t, document, "may not sign revision 2", first, added, o.second.Sign(t, document, ownerpolicy.RoleNew))
		// Three good signatures do not make up for one that does not verify.
		wrong := o.second.Sign(t, document, ownerpolicy.RoleEveryday)
		wrong.Signature = first.Signature
		o.requireRefused(t, document, "the signature of owner key second in the role everyday does not verify", first, spare, added, wrong)
		if err := o.chain.Add(document, []ownerpolicy.Signature{first, spare, added}); err != nil {
			t.Fatal(err)
		}
	})
	for name, change := range map[string]func(*ownerpolicy.Document){
		"a removed key": func(d *ownerpolicy.Document) { d.OwnerKeys = d.OwnerKeys[1:] },
		"another role":  func(d *ownerpolicy.Document) { d.OwnerKeys[2].Role = ownerpolicy.RoleEveryday },
		"another name":  func(d *ownerpolicy.Document) { d.OwnerKeys[2].Name = "renamed" },
		"another order": func(d *ownerpolicy.Document) { d.OwnerKeys[0], d.OwnerKeys[1] = d.OwnerKeys[1], d.OwnerKeys[0] },
	} {
		t.Run(name, func(t *testing.T) {
			o := newOwner(t)
			document := o.next(t, change)
			second, spare := o.second.Sign(t, document, ownerpolicy.RoleEveryday), o.spare.Sign(t, document, ownerpolicy.RoleSpare)
			o.requireRefused(t, document, two, second)
			o.requireRefused(t, document, two)
			if err := o.chain.Add(document, []ownerpolicy.Signature{second, spare}); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("the rules at once", func(t *testing.T) {
		o := newOwner(t)
		document := o.next(t, func(d *ownerpolicy.Document) { d.OwnerKeys = d.OwnerKeys[1:]; newRules(d) })
		o.requireRefused(t, document, "changes the owner keys and the rules at once", o.first.Sign(t, document, ownerpolicy.RoleEveryday), o.second.Sign(t, document, ownerpolicy.RoleEveryday))
	})
	t.Run("a removed key signs nothing afterwards", func(t *testing.T) {
		o := newOwner(t)
		document := o.next(t, func(d *ownerpolicy.Document) { d.OwnerKeys = d.OwnerKeys[1:] })
		if err := o.chain.Add(document, []ownerpolicy.Signature{o.first.Sign(t, document, ownerpolicy.RoleEveryday), o.second.Sign(t, document, ownerpolicy.RoleEveryday)}); err != nil {
			t.Fatal(err)
		}
		document = o.next(t, newRules)
		o.requireRefused(t, document, "may not sign revision 3", o.first.Sign(t, document, ownerpolicy.RoleEveryday))
	})
}

// A revision fits one place: this installation, after its newest revision.
func TestARevisionFitsOnePlaceInOneChain(t *testing.T) {
	o := newOwner(t)
	stale := o.next(t, newRules)
	for want, change := range map[string]func(*ownerpolicy.Document){
		"the policy is for installation b1":                        func(d *ownerpolicy.Document) { d.Installation = "b1" + d.Installation[2:] },
		"the policy is revision 3, and the next one here is 2":     func(d *ownerpolicy.Document) { d.Revision = 3 },
		"was not made from revision 1 as this installation has it": func(d *ownerpolicy.Document) { d.Previous = "sha256:" + strings.Repeat("ab", 32) },
	} {
		document := o.next(t, func(d *ownerpolicy.Document) { newRules(d); change(d) })
		o.requireRefused(t, document, want, o.first.Sign(t, document, ownerpolicy.RoleEveryday))
	}
	document := o.next(t, func(d *ownerpolicy.Document) { d.Rules = "" })
	if err := o.chain.Add(document, []ownerpolicy.Signature{o.first.Sign(t, document, ownerpolicy.RoleEveryday)}); err != nil {
		t.Fatal(err)
	}
	// What was the next revision once is not one now, however well signed.
	o.requireRefused(t, stale, "the policy is revision 2, and the next one here is 3", o.first.Sign(t, stale, ownerpolicy.RoleEveryday))
	o.requireRefused(t, []byte("{}"), "schema")
}

// Identify finds the key of a raw signature, as a signing tool writes one.
func TestIdentifyFindsTheKeyThatSigned(t *testing.T) {
	o := newOwner(t)
	document := o.next(t, func(d *ownerpolicy.Document) { d.OwnerKeys = append(d.OwnerKeys, o.unnamed.OwnerKey) })
	for _, c := range []struct {
		key  ownerpolicytest.Key
		role string
	}{{o.first, ownerpolicy.RoleEveryday}, {o.second, ownerpolicy.RoleEveryday}, {o.spare, ownerpolicy.RoleSpare}, {o.unnamed, ownerpolicy.RoleNew}} {
		want := c.key.Sign(t, document, c.role)
		got, err := o.chain.Identify(document, c.role, want.Signature)
		if err != nil || got.Role != want.Role || got.Key != want.Key || !bytes.Equal(got.Signature, want.Signature) {
			t.Fatalf("the signature of %s in the role %s: %+v %v", c.key.Name, c.role, got, err)
		}
	}
	for _, c := range []struct {
		key          ownerpolicytest.Key
		signed, role string
	}{
		{o.first, ownerpolicy.RoleEveryday, ownerpolicy.RoleSpare},
		{o.first, ownerpolicy.RoleSpare, ownerpolicy.RoleSpare},
		{o.first, ownerpolicy.RoleNew, ownerpolicy.RoleNew},
		{o.first, "owner", "owner"},
	} {
		if got, err := o.chain.Identify(document, c.role, c.key.Sign(t, document, c.signed).Signature); err == nil || !strings.Contains(err.Error(), "is of none of the keys that may sign revision 2 in that role") {
			t.Fatalf("%s's signature as %s, given as %s: %+v %v", c.key.Name, c.signed, c.role, got, err)
		}
	}
	if _, err := o.chain.Identify([]byte("{"), ownerpolicy.RoleNew, nil); err == nil || !strings.Contains(err.Error(), "the policy is not a policy document") {
		t.Fatalf("a document that is none was identified: %v", err)
	}
}

// The stored form of the signatures has one spelling, and the most signatures
// a revision can have fit it.
func TestSignaturesHaveOneStoredForm(t *testing.T) {
	most := make([]ownerpolicy.Signature, 2*ownerpolicy.MaxOwnerKeys)
	for i := range most {
		most[i] = ownerpolicy.Signature{Role: ownerpolicy.RoleEveryday, Key: "sha256:" + strings.Repeat("f", 64), Signature: bytes.Repeat([]byte{0xff}, ownerpolicy.MaxSignatureBytes)}
	}
	stored, err := ownerpolicy.EncodeSignatures(most)
	if err != nil {
		t.Fatal(err)
	}
	if read, err := ownerpolicy.DecodeSignatures(stored); err != nil || len(read) != len(most) || !bytes.Equal(read[1].Signature, most[1].Signature) {
		t.Fatalf("read back %d signatures (%v)", len(read), err)
	}
	for _, other := range []string{"", "{}", " " + string(stored), string(stored) + "\n", `[{"role":"new","key":"k","signature":"AA==","more":1}]`, `[{"Role":"new","key":"k","signature":"AA=="}]`} {
		if _, err := ownerpolicy.DecodeSignatures([]byte(other)); err == nil {
			t.Fatalf("another spelling was read: %q", other)
		}
	}
	// As many of ML-DSA-87, the longest of ML-DSA with 4,627 bytes, fit too, so
	// that algorithm needs no other limit in the installation database.
	for i := range most {
		most[i].Signature = bytes.Repeat([]byte{0xff}, 4627)
	}
	if stored, err = ownerpolicy.EncodeSignatures(most); err != nil {
		t.Fatal(err)
	}
	// The limit itself: a longer role fills what the signatures leave.
	most[0].Role += strings.Repeat("x", 131072-len(stored))
	if stored, err := ownerpolicy.EncodeSignatures(most); err != nil || len(stored) != 131072 {
		t.Fatalf("signatures of %d bytes: %v", len(stored), err)
	}
	most[0].Role += "x"
	if _, err := ownerpolicy.EncodeSignatures(most); err == nil || !strings.Contains(err.Error(), "are 131073 bytes long, and ES takes at most 131072") {
		t.Fatalf("signatures over the limit: %v", err)
	}
}

// Load gives the rules, revision and digest of a document, and refuses rules
// that ES cannot decide by.
func TestLoadCompilesTheRulesOfARevision(t *testing.T) {
	o := newOwner(t)
	document := o.next(t, newRules)
	policy, err := ownerpolicy.Load(document)
	if err != nil || policy.Revision != 2 || policy.Digest != ownerpolicy.Digest(document) || !bytes.Equal(policy.Document, document) || policy.Rules.Count() != 1 {
		t.Fatalf("load: %+v %v", policy, err)
	}
	if _, err := ownerpolicy.Load([]byte("{}")); err == nil {
		t.Fatal("a document that is none was loaded")
	}
	document = o.next(t, func(d *ownerpolicy.Document) { d.Rules = "permit (principal, action, resource);" })
	if policy, err := ownerpolicy.Load(document); err == nil || !strings.Contains(err.Error(), "revision 2 of the owner policy: rule 1") || policy.Rules != nil {
		t.Fatalf("load: %+v %v", policy, err)
	}
}
