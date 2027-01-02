package controlstate_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"execution-substrate/es/controlstate"
	"execution-substrate/es/ownerpolicy"
	"execution-substrate/es/ownerpolicy/ownerpolicytest"
)

// storedPolicies is a database that holds these revisions, as a file edited
// outside ES could. Every other part of the database is absent.
type storedPolicies struct {
	controlstate.Database
	id                       [32]byte
	revisions                []controlstate.OwnerPolicyRevision
	installationErr, listErr error
}

func (s storedPolicies) Installation(context.Context) (controlstate.Installation, error) {
	return controlstate.Installation{ID: s.id}, s.installationErr
}

func (s storedPolicies) OwnerPolicyRevisions(_ context.Context, visit func(controlstate.OwnerPolicyRevision) error) error {
	for _, stored := range s.revisions {
		if err := visit(stored); err != nil {
			return err
		}
	}
	return s.listErr
}

// The chain of the stored revisions is checked from the first one, signatures
// included, and whatever does not hold is named as a corrupt database.
func TestOwnerPolicyChainChecksEveryStoredRevision(t *testing.T) {
	id := [32]byte{7}
	desk, safe := ownerpolicytest.NewKey(t, "desk", ownerpolicy.RoleEveryday), ownerpolicytest.NewKey(t, "safe", ownerpolicy.RoleSpare)
	revision := func(document ownerpolicy.Document, role string, keys ...ownerpolicytest.Key) controlstate.OwnerPolicyRevision {
		encoded := ownerpolicytest.Encode(t, document)
		var signatures []ownerpolicy.Signature
		for _, key := range keys {
			signatures = append(signatures, key.Sign(t, encoded, role))
		}
		stored, err := ownerpolicy.EncodeSignatures(signatures)
		if err != nil {
			t.Fatal(err)
		}
		return controlstate.OwnerPolicyRevision{Revision: document.Revision, Document: encoded, Signatures: stored}
	}
	document := ownerpolicytest.First(id, "", desk, safe)
	first := revision(document, ownerpolicy.RoleNew, desk, safe)
	document.Revision, document.Previous = 2, controlstate.DigestText(ownerpolicy.Digest(first.Document))
	document.Rules = ownerpolicytest.PermitEverything
	second := revision(document, ownerpolicy.RoleEveryday, desk)
	bySpare := revision(document, ownerpolicy.RoleSpare, safe)

	chain, err := controlstate.OwnerPolicyChain(context.Background(), storedPolicies{id: id, revisions: []controlstate.OwnerPolicyRevision{first, second}})
	if err != nil {
		t.Fatal(err)
	}
	if newest, current, ok := chain.Current(); !ok || newest.Revision != 2 || !bytes.Equal(current, second.Document) {
		t.Fatalf("the newest revision is %d, %t:\n%s", newest.Revision, ok, current)
	}
	if chain, err = controlstate.OwnerPolicyChain(context.Background(), storedPolicies{id: id}); err != nil {
		t.Fatal(err)
	} else if _, _, ok := chain.Current(); ok {
		t.Fatal("a database without a policy has one")
	}

	edited := second
	edited.Document = bytes.Replace(second.Document, []byte(`"rules": "`), []byte(`"rules": "// `), 1)
	respelled := first
	respelled.Signatures = append(bytes.Clone(first.Signatures), '\n')
	unsigned := first
	unsigned.Signatures = []byte("[]")
	for name, c := range map[string]struct {
		id        [32]byte
		revisions []controlstate.OwnerPolicyRevision
		want      string
	}{
		"an edited document":                 {id, []controlstate.OwnerPolicyRevision{first, edited}, "revision 2 of the owner policy: the signature of owner key desk"},
		"a revision no one signed":           {id, []controlstate.OwnerPolicyRevision{unsigned, second}, "revision 1 of the owner policy: the policy adds 2 owner keys, and 0 of them signed it"},
		"a signature of another role":        {id, []controlstate.OwnerPolicyRevision{first, bySpare}, "revision 2 of the owner policy: the policy leaves the owner keys as they are"},
		"signatures spelled another way":     {id, []controlstate.OwnerPolicyRevision{respelled}, "revision 1 of the owner policy: the signatures of the revision are not written as ES writes them"},
		"the policy of another installation": {[32]byte{8}, []controlstate.OwnerPolicyRevision{first}, "revision 1 of the owner policy: the policy is for installation"},
	} {
		chain, err := controlstate.OwnerPolicyChain(context.Background(), storedPolicies{id: c.id, revisions: c.revisions})
		if !errors.Is(err, controlstate.ErrCorrupt) || !strings.Contains(err.Error(), c.want) || chain != nil {
			t.Errorf("%s: %v, want a corrupt database and %q", name, err, c.want)
		}
	}
	failed := errors.New("failed")
	for name, database := range map[string]storedPolicies{
		"the installation":   {id: id, installationErr: failed},
		"the last revisions": {id: id, revisions: []controlstate.OwnerPolicyRevision{first}, listErr: failed},
	} {
		if chain, err := controlstate.OwnerPolicyChain(context.Background(), database); !errors.Is(err, failed) || chain != nil {
			t.Errorf("a database that cannot give %s: %v", name, err)
		}
	}
}
