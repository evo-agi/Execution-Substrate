// Package sign seals what AGS publishes. The key is in the secret store, and
// AGS never holds it (.docs/system_overview/secret_store.md).
package sign

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"

	"execution-substrate/internal/secretstore"
)

type Signer interface {
	// Check shows that the key signs now.
	Check(ctx context.Context) error
	SignDetached(ctx context.Context, message []byte) (string, error)
	Algorithm() string
	KeyID() string
}

// StoreSigner signs with a key of the secret store.
type StoreSigner struct {
	key   *secretstore.Signer
	keyID string
}

// NewStoreSigner returns the Signer that others know as keyID. keyName is what
// the store calls its key, and publicKey is the key's public half.
func NewStoreSigner(store secretstore.Store, keyID, keyName string, publicKey ed25519.PublicKey) (*StoreSigner, error) {
	if keyID == "" {
		return nil, errors.New("signer.key_id is required")
	}
	key, err := secretstore.NewSigner(store, keyName, publicKey)
	if err != nil {
		return nil, err
	}
	return &StoreSigner{key: key, keyID: keyID}, nil
}

func (s *StoreSigner) Check(ctx context.Context) error { return s.key.Check(ctx) }

func (s *StoreSigner) SignDetached(ctx context.Context, message []byte) (string, error) {
	signature, err := s.key.Sign(ctx, message)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(signature), nil
}

func (s *StoreSigner) Algorithm() string { return "ed25519" }

func (s *StoreSigner) KeyID() string { return s.keyID }
