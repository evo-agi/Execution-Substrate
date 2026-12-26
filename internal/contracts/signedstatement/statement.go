// Package signedstatement holds the message that AGS and EGS sign, and that
// everyone who checks their signatures rebuilds: a short statement about a
// document, instead of the document. It is less than 256 bytes long however
// long the document is, so the key can lie in a store that signs only short
// messages.
package signedstatement

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
)

// SchemaName and SchemaVersion name the format. Its bytes never change under
// the same version.
const (
	SchemaName    = "execution-substrate.signed-statement"
	SchemaVersion = "v1"
)

// Kind says what kind of document a statement is about, so that a signature
// over one never passes for a signature over another.
type Kind string

const (
	// ArtifactEvidence is the canonical claims of an evidence record. AGS signs it.
	ArtifactEvidence Kind = "artifact-evidence"
	// TrustModel is the answer to GET /v2/trust-model, with its nonce. EGS signs it.
	TrustModel Kind = "trust-model"
	// RuntimeTrust is the payload of GET /v1/trust-model. EGS signs it.
	RuntimeTrust Kind = "runtime-trust"
)

// Kinds returns every kind there is. Each one has a line in
// .docs/system_overview/contracts.md, section 3, "Signed statements".
func Kinds() []Kind { return []Kind{ArtifactEvidence, TrustModel, RuntimeTrust} }

// Bytes returns the statement about a document, given the document's canonical
// bytes: compact JSON with its keys in this order. They are the bytes that are
// signed.
func Bytes(kind Kind, document []byte) ([]byte, error) {
	if !slices.Contains(Kinds(), kind) {
		return nil, fmt.Errorf("no signed statement is about a document of the kind %q", string(kind))
	}
	if len(document) == 0 {
		return nil, fmt.Errorf("no signed statement is about an empty document")
	}
	type schema struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	type about struct {
		Kind   Kind   `json:"kind"`
		Digest string `json:"digest"`
	}
	digest := sha256.Sum256(document)
	return json.Marshal(struct {
		Schema   schema `json:"schema"`
		Document about  `json:"document"`
	}{
		Schema:   schema{Name: SchemaName, Version: SchemaVersion},
		Document: about{Kind: kind, Digest: "sha256:" + hex.EncodeToString(digest[:])},
	})
}
