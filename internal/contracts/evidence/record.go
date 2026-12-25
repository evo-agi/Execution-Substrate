package evidence

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"execution-substrate/internal/contracts/signedstatement"
)

// ErrRetiredSeal is returned by Verify for a record that the key did sign, but
// over the record itself, as AGS did before it signed statements. ES admits no
// such record. The carry-over of revocations still reads them in the
// registries that earlier signing keys left.
var ErrRetiredSeal = errors.New("the signature is over the record itself, not over a statement about it")

type ArtifactEvidence struct {
	Claims Claims `json:"claims"`
	Seal   Seal   `json:"seal"`
}

type Seal struct {
	Algorithm     string `json:"algorithm"`
	KeyID         string `json:"key_id"`
	ContentDigest string `json:"content_digest"`
	Signature     string `json:"signature"`
}

func (e ArtifactEvidence) CanonicalBytes() ([]byte, error) {
	return e.Claims.CanonicalBytes()
}

// SignedBytes returns what the seal's signature is over: the statement about
// the record's canonical bytes.
func SignedBytes(canonical []byte) ([]byte, error) {
	return signedstatement.Bytes(signedstatement.ArtifactEvidence, canonical)
}

func (e ArtifactEvidence) Validate() error {
	if err := e.Claims.Validate(); err != nil {
		return err
	}
	if err := e.validateSeal(); err != nil {
		return err
	}
	return nil
}

func (e ArtifactEvidence) validateSeal() error {
	requiredStrings := map[string]string{
		"seal.algorithm":      e.Seal.Algorithm,
		"seal.key_id":         e.Seal.KeyID,
		"seal.content_digest": e.Seal.ContentDigest,
		"seal.signature":      e.Seal.Signature,
	}
	for field, value := range requiredStrings {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("%s is required", field)
		}
	}
	if err := validateDigest(strings.TrimSpace(e.Seal.ContentDigest)); err != nil {
		return fmt.Errorf("seal.content_digest: %w", err)
	}
	return nil
}

func NewSeal(canonical []byte, keyID string, algorithm string, signature string) Seal {
	return Seal{
		Algorithm:     strings.TrimSpace(algorithm),
		KeyID:         strings.TrimSpace(keyID),
		ContentDigest: ContentDigest(canonical),
		Signature:     strings.TrimSpace(signature),
	}
}

func Verify(e ArtifactEvidence, expectedKeyID string, expectedAlgorithm string, publicKey ed25519.PublicKey) error {
	canonical, err := e.CanonicalBytes()
	if err != nil {
		return err
	}
	if strings.TrimSpace(e.Seal.KeyID) != strings.TrimSpace(expectedKeyID) {
		return fmt.Errorf("unexpected signing key id")
	}
	if strings.TrimSpace(e.Seal.Algorithm) != strings.TrimSpace(expectedAlgorithm) {
		return fmt.Errorf("unexpected signing algorithm")
	}
	if strings.TrimSpace(e.Seal.ContentDigest) != ContentDigest(canonical) {
		return fmt.Errorf("content digest mismatch")
	}
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(e.Seal.Signature))
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	signed, err := SignedBytes(canonical)
	if err != nil {
		return err
	}
	if !ed25519.Verify(publicKey, signed, signature) {
		if ed25519.Verify(publicKey, canonical, signature) {
			return ErrRetiredSeal
		}
		return fmt.Errorf("signature verification failed")
	}
	return nil
}

func ContentDigest(canonical []byte) string {
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:])
}
