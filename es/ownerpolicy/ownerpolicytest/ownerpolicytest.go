// Package ownerpolicytest signs owner policies with keys made for a test and
// installs them, as the owner does with es policy. It is test support: only
// test files of this module import it, and no command or service links it.
package ownerpolicytest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"strings"
	"testing"

	"execution-substrate/es/controlstate"
	"execution-substrate/es/ownerpolicy"
)

// PermitEverything are rules that permit whatever ES asks about.
const PermitEverything = `@id("everything")
permit (
  principal,
  action in [ES::Action::"run", ES::Action::"use_network", ES::Action::"mount"],
  resource
);
`

// Key is an owner key with its private half.
type Key struct {
	ownerpolicy.OwnerKey
	Private *ecdsa.PrivateKey
}

// NewKey makes an owner key.
func NewKey(t testing.TB, name, role string) Key {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("make owner key %s: %v", name, err)
	}
	key, err := ownerpolicy.NewOwnerKey(name, role, &private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return Key{OwnerKey: key, Private: private}
}

// Sign signs document in role.
func (k Key) Sign(t testing.TB, document []byte, role string) ownerpolicy.Signature {
	t.Helper()
	digest := sha512.Sum384(ownerpolicy.SigningInput(document, k.Algorithm, role))
	signature, err := ecdsa.SignASN1(rand.Reader, k.Private, digest[:])
	if err != nil {
		t.Fatalf("sign with owner key %s: %v", k.Name, err)
	}
	return ownerpolicy.Signature{Role: role, Key: k.Fingerprint(), Signature: signature}
}

// First returns revision 1 of an installation's policy.
func First(installation [32]byte, rules string, keys ...Key) ownerpolicy.Document {
	document := ownerpolicy.Document{
		Schema:       ownerpolicy.DocumentSchema{Name: ownerpolicy.SchemaName, Version: ownerpolicy.SchemaVersion},
		Installation: hex.EncodeToString(installation[:]),
		Revision:     1,
		Previous:     ownerpolicy.NoRevision,
		Rules:        rules,
	}
	for _, key := range keys {
		document.OwnerKeys = append(document.OwnerKeys, key.OwnerKey)
	}
	return document
}

// Encode returns the bytes of document.
func Encode(t testing.TB, document ownerpolicy.Document) []byte {
	t.Helper()
	encoded, err := document.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// Rules compiles rules.
func Rules(t testing.TB, rules string) *ownerpolicy.Rules {
	t.Helper()
	compiled, err := ownerpolicy.LoadRules(rules)
	if err != nil {
		t.Fatalf("load %q: %v", rules, err)
	}
	return compiled
}

// Install installs rules as revision 1 of the policy of the installation
// database in dir, under two new keys, and returns its document.
func Install(t testing.TB, dir, rules string) []byte {
	t.Helper()
	Rules(t, rules)
	return install(t, dir, rules)
}

// InstallUntaken installs, as Install does, rules that this ES does not take,
// as a restore leaves them or a change of ES. ES does not start under them.
func InstallUntaken(t testing.TB, dir, rules string) []byte {
	t.Helper()
	if _, err := ownerpolicy.LoadRules(rules); err == nil {
		t.Fatalf("this ES takes the rules %q", rules)
	}
	return install(t, dir, rules)
}

func install(t testing.TB, dir, rules string) []byte {
	t.Helper()
	ctx := context.Background()
	database, err := controlstate.Open(ctx, dir)
	if err != nil {
		t.Fatalf("open the installation database: %v", err)
	}
	defer database.Close()
	installation, err := database.Installation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	everyday, spare := NewKey(t, "test-everyday", ownerpolicy.RoleEveryday), NewKey(t, "test-spare", ownerpolicy.RoleSpare)
	document := Encode(t, First(installation.ID, rules, everyday, spare))
	signatures, err := ownerpolicy.EncodeSignatures([]ownerpolicy.Signature{
		everyday.Sign(t, document, ownerpolicy.RoleNew), spare.Sign(t, document, ownerpolicy.RoleNew),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.AddOwnerPolicy(ctx, controlstate.OwnerPolicyRevision{Revision: 1, Document: document, Signatures: signatures},
		ownerpolicy.Digest(document)); err != nil {
		t.Fatalf("install the test policy: %v", err)
	}
	return document
}

// Rule returns a permit rule with the id for actions, such as "run", and the
// conditions in its when clause; none leaves the clause out.
func Rule(id string, conditions string, actions ...string) string {
	named := make([]string, 0, len(actions))
	for _, action := range actions {
		named = append(named, `ES::Action::"`+action+`"`)
	}
	when := ""
	if conditions != "" {
		when = "\nwhen { " + conditions + " }"
	}
	return `@id("` + id + `")
permit (principal, action in [` + strings.Join(named, ", ") + `], resource)` + when + ";\n"
}
