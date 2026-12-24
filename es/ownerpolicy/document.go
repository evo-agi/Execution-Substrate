// Package ownerpolicy holds the policy that the owner of an ES installation
// signs: the document, the owner's keys and their signatures, the chain of
// revisions, and the Cedar rules that decide what ES may run
// (.docs/execution_lifecycle/contracts.md, section 5D).
//
// It reads no file, no clock and no configuration, and it holds no private
// key: it checks what the owner signed and never signs.
package ownerpolicy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const (
	// SchemaName and SchemaVersion are the schema of a policy document.
	SchemaName    = "execution-substrate.owner-policy"
	SchemaVersion = "v1"
	// MaxDocumentBytes is the longest document. It holds the longest rules
	// even when every character of them is escaped in JSON.
	MaxDocumentBytes = 2*MaxRulesBytes + 16<<10
	// MinOwnerKeys and MaxOwnerKeys are how many owner keys a policy names.
	// Two are the fewest that can still change the keys.
	MinOwnerKeys = 2
	MaxOwnerKeys = 8

	digestLabel = "sha256:"
)

// The two roles of an owner key.
const (
	// RoleEveryday signs a revision that leaves the owner keys as they are.
	RoleEveryday = "everyday"
	// RoleSpare signs only a change of the owner keys, together with another
	// key.
	RoleSpare = "spare"
)

// Document is one revision of the owner's policy. What the owner signs, what
// ES stores and what ES hashes are the exact bytes Encode writes.
type Document struct {
	Schema DocumentSchema `json:"schema"`
	// Installation is the ID of the one installation the policy is for, as 64
	// hexadecimal digits.
	Installation string `json:"installation"`
	// Revision is 1 for the first and one more for each next one.
	Revision int64 `json:"revision"`
	// Previous is the digest of the revision before, and of 64 zeros for the
	// first.
	Previous  string     `json:"previous"`
	OwnerKeys []OwnerKey `json:"owner_keys"`
	// Rules is the text of the Cedar rules.
	Rules string `json:"rules"`
}

// DocumentSchema names the format of a document.
type DocumentSchema struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// OwnerKey is the public half of one of the owner's keys.
type OwnerKey struct {
	// Name is the owner's name for the key, such as the serial number of the
	// hardware key that holds it.
	Name string `json:"name"`
	Role string `json:"role"`
	// PublicKey is the ECDSA P-256 public key as the 65 bytes of its
	// uncompressed point, in hexadecimal.
	PublicKey string `json:"public_key"`
}

var (
	// shortName is how the owner spells the name of a key and the @id of a rule.
	shortName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	lowerHex  = regexp.MustCompile(`^[0-9a-f]+$`)
)

// shortNameForm says in a message what shortName takes.
const shortNameForm = "at most 64 lowercase letters, digits, dots, dashes and underscores, starting with a letter or a digit"

// NoRevision is what the first revision names as the one before it.
var NoRevision = digestText([sha256.Size]byte{})

// Digest is the SHA-256 of the exact bytes of a document. It names a revision
// wherever one is compared.
func Digest(document []byte) [sha256.Size]byte {
	return sha256.Sum256(document)
}

func digestText(digest [sha256.Size]byte) string {
	return digestLabel + hex.EncodeToString(digest[:])
}

// isDigest says whether text is a digest as digestText writes one, which is
// how ES writes every digest.
func isDigest(text string) bool {
	digits, labeled := strings.CutPrefix(text, digestLabel)
	return labeled && len(digits) == 2*sha256.Size && lowerHex.MatchString(digits)
}

// Encode returns the bytes of a document, after checking its fields. It does
// not check the rules: LoadRules does.
func (d Document) Encode() ([]byte, error) {
	if err := d.check(); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(d); err != nil {
		return nil, fmt.Errorf("write the policy: %w", err)
	}
	if out.Len() > MaxDocumentBytes {
		return nil, fmt.Errorf("the policy is %d bytes long, and ES takes at most %d", out.Len(), MaxDocumentBytes)
	}
	return out.Bytes(), nil
}

// Decode reads a document. It takes only the bytes that Encode writes for
// what it read, so a document has one spelling: no key that ES does not know,
// repeats or spells otherwise, and nothing that ES would read but a person
// would not see.
func Decode(data []byte) (Document, error) {
	if len(data) > MaxDocumentBytes {
		return Document{}, fmt.Errorf("the policy is %d bytes long, and ES takes at most %d", len(data), MaxDocumentBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var d Document
	if err := decoder.Decode(&d); err != nil {
		return Document{}, fmt.Errorf("the policy is not a policy document: %w", err)
	}
	if d.Schema != (DocumentSchema{Name: SchemaName, Version: SchemaVersion}) {
		return Document{}, fmt.Errorf("the policy has the schema %q %q, and this ES reads only %q %q", d.Schema.Name, d.Schema.Version, SchemaName, SchemaVersion)
	}
	canonical, err := d.Encode()
	if err != nil {
		return Document{}, err
	}
	if !bytes.Equal(canonical, data) {
		return Document{}, errors.New("the policy is not written the one way ES takes: make it with es policy draft")
	}
	return d, nil
}

func (d Document) check() error {
	if d.Schema != (DocumentSchema{Name: SchemaName, Version: SchemaVersion}) {
		return fmt.Errorf("a policy has the schema %q %q", SchemaName, SchemaVersion)
	}
	if len(d.Installation) != 2*sha256.Size || !lowerHex.MatchString(d.Installation) || strings.Trim(d.Installation, "0") == "" {
		return fmt.Errorf("the installation %q is not an installation ID: es state init prints it as 64 hexadecimal digits", d.Installation)
	}
	if d.Revision < 1 {
		return fmt.Errorf("the revision is %d: the first is 1", d.Revision)
	}
	if !isDigest(d.Previous) {
		return fmt.Errorf("previous %q is not sha256: and 64 hexadecimal digits", d.Previous)
	}
	if (d.Revision == 1) != (d.Previous == NoRevision) {
		return errors.New("only revision 1 names no revision before it, as sha256: and 64 zeros")
	}
	return checkOwnerKeys(d.OwnerKeys)
}

func checkOwnerKeys(keys []OwnerKey) error {
	if len(keys) < MinOwnerKeys || len(keys) > MaxOwnerKeys {
		return fmt.Errorf("the policy names %d owner keys, and it needs %d to %d", len(keys), MinOwnerKeys, MaxOwnerKeys)
	}
	everyday := 0
	for i, key := range keys {
		if !shortName.MatchString(key.Name) {
			return fmt.Errorf("owner key %d has the name %q: use %s", i+1, key.Name, shortNameForm)
		}
		switch key.Role {
		case RoleEveryday:
			everyday++
		case RoleSpare:
		default:
			return fmt.Errorf("owner key %s has the role %q: it is %s or %s", key.Name, key.Role, RoleEveryday, RoleSpare)
		}
		if _, err := key.public(); err != nil {
			return err
		}
		for _, other := range keys[:i] {
			if other.Name == key.Name || other.PublicKey == key.PublicKey {
				return fmt.Errorf("owner keys %s and %s have the same name or the same key: each is another key", other.Name, key.Name)
			}
		}
	}
	if everyday == 0 {
		return fmt.Errorf("no owner key has the role %s, so nobody could sign the next ordinary revision", RoleEveryday)
	}
	return nil
}

// public returns the key for verifying. The uncompressed point is the only
// spelling of a key ES takes, so two names never hide one key.
func (k OwnerKey) public() (*ecdsa.PublicKey, error) {
	point, err := hex.DecodeString(k.PublicKey)
	if err != nil || !lowerHex.MatchString(k.PublicKey) {
		return nil, fmt.Errorf("the public key of owner key %s is not lowercase hexadecimal", k.Name)
	}
	public, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return nil, fmt.Errorf("the public key of owner key %s is not the 65-byte uncompressed point of an ECDSA P-256 key", k.Name)
	}
	return public, nil
}

// Fingerprint is the SHA-256 of the key's 65 bytes, for a person to compare.
func (k OwnerKey) Fingerprint() string {
	point, _ := hex.DecodeString(k.PublicKey)
	return digestText(sha256.Sum256(point))
}

// NewOwnerKey names public as an owner key.
func NewOwnerKey(name, role string, public *ecdsa.PublicKey) (OwnerKey, error) {
	if public == nil || public.Curve != elliptic.P256() {
		return OwnerKey{}, fmt.Errorf("owner key %s is not an ECDSA P-256 key, the one kind ES takes", name)
	}
	point, err := public.Bytes()
	if err != nil {
		return OwnerKey{}, fmt.Errorf("owner key %s: %w", name, err)
	}
	return OwnerKey{Name: name, Role: role, PublicKey: hex.EncodeToString(point)}, nil
}
