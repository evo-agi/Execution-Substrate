package ownerpolicy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

// RoleNew is the role a key signs in when a revision adds it: the signature
// proves that the key exists and works before anything depends on it.
const RoleNew = "new"

// MaxSignaturesBytes is the longest EncodeSignatures writes. A revision that
// replaces every owner key has 2*MaxOwnerKeys signatures. The installation
// database has this limit in its format, so it has room for that many of
// ML-DSA-87, the longest of ML-DSA, although ES takes none yet.
const MaxSignaturesBytes = 128 << 10

// Signature is one owner key's signature under a revision.
type Signature struct {
	Role string `json:"role"`
	// Key is the fingerprint of the owner key.
	Key string `json:"key"`
	// Signature is in the form of the key's algorithm. The key names that
	// algorithm, so the signature does not: ES would not go by it.
	Signature []byte `json:"signature"`
}

// SigningInput returns the bytes an owner key signs, with algorithm, to sign
// document in role. It names what is signed, the algorithm and the role, so a
// signature counts for nothing else, and it stays short whatever the size of
// the policy.
func SigningInput(document []byte, algorithm, role string) []byte {
	return []byte("Execution Substrate owner signature\n" +
		"document: " + SchemaName + "\n" +
		"algorithm: " + algorithm + "\n" +
		"role: " + role + "\n" +
		"digest: " + digestText(Digest(document)) + "\n")
}

func (k OwnerKey) verifies(document []byte, role string, signature []byte) bool {
	verify, err := k.verifier()
	return err == nil && verify(SigningInput(document, k.Algorithm, role), signature)
}

// EncodeSignatures writes the signatures of a revision for the installation
// database.
func EncodeSignatures(signatures []Signature) ([]byte, error) {
	data, err := json.Marshal(signatures)
	if err != nil {
		return nil, fmt.Errorf("write the signatures of the revision: %w", err)
	}
	if len(data) > MaxSignaturesBytes {
		return nil, fmt.Errorf("the signatures of the revision are %d bytes long, and ES takes at most %d", len(data), MaxSignaturesBytes)
	}
	return data, nil
}

// DecodeSignatures reads what EncodeSignatures wrote.
func DecodeSignatures(data []byte) ([]Signature, error) {
	var signatures []Signature
	if err := json.Unmarshal(data, &signatures); err != nil {
		return nil, fmt.Errorf("the signatures of the revision: %w", err)
	}
	if canonical, err := EncodeSignatures(signatures); err != nil || !bytes.Equal(canonical, data) {
		return nil, errors.New("the signatures of the revision are not written as ES writes them")
	}
	return signatures, nil
}

// Chain is the revisions of one installation's policy. It keeps the newest,
// which is the one in force, and judges the next one by it.
type Chain struct {
	installation string
	document     []byte
	current      Document
}

// NewChain starts the chain of an installation. It has no revision yet.
func NewChain(installation [32]byte) *Chain {
	return &Chain{installation: hex.EncodeToString(installation[:])}
}

// Installation is the ID of the chain's installation, as its policies name it.
func (c *Chain) Installation() string { return c.installation }

// Current returns the newest revision and its bytes, and false while there is
// none.
func (c *Chain) Current() (Document, []byte, bool) {
	return c.current, c.document, c.document != nil
}

// Identify returns data, the bytes an owner key signed document with in role,
// as that key's signature. It looks for the key among those that may sign in
// that role.
func (c *Chain) Identify(document []byte, role string, data []byte) (Signature, error) {
	next, err := Decode(document)
	if err != nil {
		return Signature{}, err
	}
	for _, key := range c.signers(next, role) {
		if key.verifies(document, role, data) {
			return Signature{Role: role, Key: key.Fingerprint(), Signature: data}, nil
		}
	}
	return Signature{}, fmt.Errorf("the signature in the role %s is of none of the keys that may sign revision %d in that role", role, next.Revision)
}

// signers returns the keys that may sign next in role: a key of the revision
// in force in its own role, and a key that next adds in the role new.
func (c *Chain) signers(next Document, role string) []OwnerKey {
	if role == RoleNew {
		return slices.DeleteFunc(slices.Clone(next.OwnerKeys), func(key OwnerKey) bool {
			return slices.ContainsFunc(c.current.OwnerKeys, key.sameKey)
		})
	}
	return slices.DeleteFunc(slices.Clone(c.current.OwnerKeys), func(key OwnerKey) bool { return key.Role != role })
}

func (k OwnerKey) sameKey(other OwnerKey) bool { return k.PublicKey == other.PublicKey }

// Add checks that document, with signatures, is the next revision of the
// chain, and makes it the newest. On an error the chain stays as it is.
//
//   - A revision that leaves the owner keys as they are needs one everyday key
//     of the revision in force.
//   - A revision that adds, removes, renames or re-roles an owner key needs
//     two different keys of the revision in force, and each key it adds in the
//     role new. It changes nothing else, so nobody can hide a rule in it.
//   - Revision 1 adds every key it names, so each of them signs it as new.
//
// Every signature given has to count: one that does not says that the owner
// signed something else than they meant.
//
// Add does not check the rules, which only the newest revision needs to pass
// (LoadRules).
func (c *Chain) Add(document []byte, signatures []Signature) error {
	next, err := Decode(document)
	if err != nil {
		return err
	}
	if next.Installation != c.installation {
		return fmt.Errorf("the policy is for installation %s, and this one is %s", next.Installation, c.installation)
	}
	if next.Revision != c.current.Revision+1 {
		return fmt.Errorf("the policy is revision %d, and the next one here is %d", next.Revision, c.current.Revision+1)
	}
	keysChange := !slices.Equal(next.OwnerKeys, c.current.OwnerKeys)
	if c.document != nil {
		if next.Previous != digestText(Digest(c.document)) {
			return fmt.Errorf("the policy was not made from revision %d as this installation has it: make it again with es policy draft and that revision as -previous", c.current.Revision)
		}
		if keysChange && next.Rules != c.current.Rules {
			return errors.New("the policy changes the owner keys and the rules at once: change them in two revisions")
		}
	}
	signed, err := c.count(next, document, signatures)
	if err != nil {
		return err
	}
	added := len(c.signers(next, RoleNew))
	switch held := signed[RoleEveryday] + signed[RoleSpare]; {
	case signed[RoleNew] < added:
		return fmt.Errorf("the policy adds %d owner keys, and %d of them signed it in the role %s: each has to", added, signed[RoleNew], RoleNew)
	case c.document == nil:
	case keysChange && held < 2:
		return fmt.Errorf("the policy changes the owner keys, and %d of the present keys signed it: two different ones have to", held)
	case !keysChange && (signed[RoleEveryday] < 1 || signed[RoleSpare] > 0):
		return fmt.Errorf("the policy leaves the owner keys as they are, so keys with the role %s sign it, at least one, and no other key", RoleEveryday)
	}
	c.document = bytes.Clone(document)
	c.current = next
	return nil
}

// count verifies signatures under next and returns how many different keys
// signed in each role.
func (c *Chain) count(next Document, document []byte, signatures []Signature) (map[string]int, error) {
	counted := map[string]bool{}
	signed := map[string]int{}
	for _, signature := range signatures {
		signers := c.signers(next, signature.Role)
		at := slices.IndexFunc(signers, func(key OwnerKey) bool { return key.Fingerprint() == signature.Key })
		if at < 0 {
			return nil, fmt.Errorf("the key %s may not sign revision %d in the role %q", signature.Key, next.Revision, signature.Role)
		}
		if !signers[at].verifies(document, signature.Role, signature.Signature) {
			return nil, fmt.Errorf("the signature of owner key %s in the role %s does not verify", signers[at].Name, signature.Role)
		}
		if counted[signature.Key] {
			return nil, fmt.Errorf("owner key %s signed twice: one key counts once", signers[at].Name)
		}
		counted[signature.Key] = true
		signed[signature.Role]++
	}
	return signed, nil
}

// Policy is a revision whose rules ES can decide by.
type Policy struct {
	Revision int64
	Digest   [sha256.Size]byte
	// Document is the exact bytes the owner signed.
	Document []byte
	Rules    *Rules
}

// Load reads the rules of document. It checks no signature: the caller has
// the document from a Chain, or from what one accepted.
func Load(document []byte) (Policy, error) {
	d, err := Decode(document)
	if err != nil {
		return Policy{}, err
	}
	rules, err := LoadRules(d.Rules)
	if err != nil {
		return Policy{}, fmt.Errorf("revision %d of the owner policy: %w", d.Revision, err)
	}
	return Policy{Revision: d.Revision, Digest: Digest(document), Document: bytes.Clone(document), Rules: rules}, nil
}
