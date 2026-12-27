// Package sign signs the trust model that EGS answers with. The key is in the
// secret store, and EGS never holds it
// (.docs/system_overview/secret_store.md).
package sign

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"

	"execution-substrate/egs/contract"
	"execution-substrate/internal/secretstore"
)

type Result struct {
	RuntimeTrust  contract.RuntimeTrustPolicy `json:"runtime_trust"`
	Algorithm     string                      `json:"algorithm"`
	KeyID         string                      `json:"key_id"`
	PayloadDigest string                      `json:"payload_digest"`
	Signature     string                      `json:"signature"`
}

// NoncedTrustModelResult is a signed v2 trust model.
type NoncedTrustModelResult struct {
	TrustModel contract.NoncedTrustModel `json:"trust_model"`
	Algorithm  string                    `json:"algorithm"`
	KeyID      string                    `json:"key_id"`
	Signature  string                    `json:"signature"`
}

type Signer interface {
	// Check shows that the key signs now.
	Check(ctx context.Context) error
	Sign(ctx context.Context, runtimeTrust contract.RuntimeTrustPolicy) (Result, error)
	SignNoncedTrustModel(ctx context.Context, model contract.NoncedTrustModel) (NoncedTrustModelResult, error)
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

func (s *StoreSigner) Sign(ctx context.Context, runtimeTrust contract.RuntimeTrustPolicy) (Result, error) {
	payloadDigest, err := runtimeTrust.PayloadDigest()
	if err != nil {
		return Result{}, err
	}
	signed, err := runtimeTrust.SignedBytes()
	if err != nil {
		return Result{}, err
	}

	signature, err := s.key.Sign(ctx, signed)
	if err != nil {
		return Result{}, err
	}
	return Result{
		RuntimeTrust:  runtimeTrust.Normalized(),
		Algorithm:     "ed25519",
		KeyID:         s.keyID,
		PayloadDigest: payloadDigest,
		Signature:     base64.StdEncoding.EncodeToString(signature),
	}, nil
}

// SignNoncedTrustModel signs the statement about the model. The model it
// returns carries the normalized trust lists it vouches for.
func (s *StoreSigner) SignNoncedTrustModel(ctx context.Context, model contract.NoncedTrustModel) (NoncedTrustModelResult, error) {
	message, err := model.SignedBytes()
	if err != nil {
		return NoncedTrustModelResult{}, err
	}
	signature, err := s.key.Sign(ctx, message)
	if err != nil {
		return NoncedTrustModelResult{}, err
	}
	signed := model
	signed.RuntimeTrust = model.RuntimeTrust.Normalized()
	return NoncedTrustModelResult{
		TrustModel: signed,
		Algorithm:  "ed25519",
		KeyID:      s.keyID,
		Signature:  base64.StdEncoding.EncodeToString(signature),
	}, nil
}

func (s *StoreSigner) Algorithm() string { return "ed25519" }

func (s *StoreSigner) KeyID() string { return s.keyID }
