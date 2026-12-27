package sign

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"execution-substrate/egs/contract"
	"execution-substrate/internal/contracts/signedstatement"
	"execution-substrate/internal/secretstore"
	"execution-substrate/internal/secretstore/secretstoretest"
)

func newTestSigner(t *testing.T) (*secretstoretest.Memory, ed25519.PublicKey, *StoreSigner) {
	t.Helper()
	store := secretstoretest.NewMemory()
	public := store.AddSigningKey("egs-signing-1")
	signer, err := NewStoreSigner(store, "key", "egs-signing-1", public)
	if err != nil {
		t.Fatal(err)
	}
	return store, public, signer
}

func TestNewStoreSignerRefusesWhatCannotSign(t *testing.T) {
	store := secretstoretest.NewMemory()
	public := store.AddSigningKey("egs-signing-1")
	for _, tc := range []struct {
		name           string
		keyID, keyName string
		public         ed25519.PublicKey
		want           string
	}{
		{"no key ID", "", "egs-signing-1", public, "signer.key_id is required"},
		{"a path as key name", "key", "../egs-signing-1", public, `the signing key's name "../egs-signing-1" is not`},
		{"a short public key", "key", "egs-signing-1", public[:31], "is 31 bytes, not 32"},
	} {
		if signer, err := NewStoreSigner(store, tc.keyID, tc.keyName, tc.public); signer != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: NewStoreSigner() = %v, %v, want an error containing %q", tc.name, signer, err, tc.want)
		}
	}
}

// Each call asks the store: nothing is left to sign with while it is away.
func TestNothingIsSignedWithoutTheStore(t *testing.T) {
	store, _, signer := newTestSigner(t)
	model := contract.NoncedTrustModel{
		Format:   contract.NoncedTrustModelFormat,
		Nonce:    base64.RawURLEncoding.EncodeToString(make([]byte, contract.NoncedTrustModelNonceBytes)),
		Sequence: 1,
	}
	ctx := t.Context()
	calls := map[string]func() error{
		"Check": func() error { return signer.Check(ctx) },
		"Sign": func() error {
			result, err := signer.Sign(ctx, contract.RuntimeTrustPolicy{})
			if err != nil && result.Signature+result.KeyID != "" {
				t.Errorf("Sign() returns %+v with its error", result)
			}
			return err
		},
		"SignNoncedTrustModel": func() error {
			result, err := signer.SignNoncedTrustModel(ctx, model)
			if err != nil && result.Signature+result.KeyID != "" {
				t.Errorf("SignNoncedTrustModel() returns %+v with its error", result)
			}
			return err
		},
	}
	for _, available := range []bool{true, false, true} {
		store.SetAvailable(available)
		for name, call := range calls {
			if err := call(); errors.Is(err, secretstore.ErrUnavailable) == available || available && err != nil {
				t.Errorf("%s with the store available = %t: %v", name, available, err)
			}
		}
	}

	// The key in the store is another one than the configured.
	store.AddSigningKey("egs-signing-1")
	for name, call := range calls {
		if err := call(); err == nil || !strings.Contains(err.Error(), "does not verify under the configured public key") {
			t.Errorf("%s with another key in the store: %v, want the refusal", name, err)
		}
	}

	// The caller has gone: the store is asked for nothing.
	var cancel context.CancelFunc
	ctx, cancel = context.WithCancel(t.Context())
	cancel()
	for name, call := range calls {
		if err := call(); !errors.Is(err, context.Canceled) {
			t.Errorf("%s for a caller that has gone: %v", name, err)
		}
	}
}

func TestSignReturnsAVerifiableNormalizedResult(t *testing.T) {
	_, public, signer := newTestSigner(t)
	trust := contract.RuntimeTrustPolicy{
		SignerPolicy: contract.SignerPolicy{
			AllowedSigners: []string{" b", "a"},
			RevokedSigners: []string{" z", "y "},
		},
	}
	canonical, err := trust.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	statement, err := signedstatement.Bytes(signedstatement.RuntimeTrust, canonical)
	if err != nil {
		t.Fatal(err)
	}
	result, err := signer.Sign(t.Context(), trust)
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	if result.Algorithm != "ed25519" || result.KeyID != "key" {
		t.Fatalf("Algorithm = %q, KeyID = %q, want ed25519 and key", result.Algorithm, result.KeyID)
	}
	if got := strings.Join(result.RuntimeTrust.SignerPolicy.AllowedSigners, ","); got != "a,b" {
		t.Errorf("AllowedSigners = %q, want normalized a,b", got)
	}
	if got := strings.Join(result.RuntimeTrust.SignerPolicy.RevokedSigners, ","); got != "y,z" {
		t.Errorf("RevokedSigners = %q, want normalized y,z", got)
	}
	sum := sha256.Sum256(canonical)
	if want := "sha256:" + hex.EncodeToString(sum[:]); result.PayloadDigest != want {
		t.Errorf("PayloadDigest = %q, want %q", result.PayloadDigest, want)
	}
	signature, err := base64.StdEncoding.DecodeString(result.Signature)
	if err != nil || !ed25519.Verify(public, statement, signature) {
		t.Fatalf("Signature does not verify over the statement about the canonical bytes: %v", err)
	}
}

func TestSignRefusesInvalidTrust(t *testing.T) {
	_, _, signer := newTestSigner(t)
	invalid := contract.RuntimeTrustPolicy{SignerPolicy: contract.SignerPolicy{AllowedSigners: []string{"a", "a"}}}
	if result, err := signer.Sign(t.Context(), invalid); err == nil {
		t.Fatalf("Sign() = %+v, want error for invalid trust", result)
	}
}

func TestSignNoncedTrustModelSignsNormalizedModel(t *testing.T) {
	_, public, signer := newTestSigner(t)
	nonce := base64.RawURLEncoding.EncodeToString(make([]byte, contract.NoncedTrustModelNonceBytes))
	model := contract.NoncedTrustModel{
		Format:   contract.NoncedTrustModelFormat,
		Nonce:    nonce,
		Sequence: 7,
		RuntimeTrust: contract.RuntimeTrustPolicy{
			SignerPolicy: contract.SignerPolicy{
				AllowedSigners: []string{" b", "a"},
				RevokedSigners: []string{" z", "y "},
			},
		},
	}
	canonical, err := model.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	statement, err := signedstatement.Bytes(signedstatement.TrustModel, canonical)
	if err != nil {
		t.Fatal(err)
	}
	result, err := signer.SignNoncedTrustModel(t.Context(), model)
	if err != nil {
		t.Fatalf("SignNoncedTrustModel() error = %v", err)
	}
	if result.Algorithm != "ed25519" || result.KeyID != "key" {
		t.Fatalf("Algorithm = %q, KeyID = %q, want ed25519 and key", result.Algorithm, result.KeyID)
	}
	if result.TrustModel.Format != model.Format || result.TrustModel.Nonce != nonce || result.TrustModel.Sequence != model.Sequence {
		t.Fatalf("TrustModel loses request fields: %+v", result.TrustModel)
	}
	if got := strings.Join(result.TrustModel.RuntimeTrust.SignerPolicy.AllowedSigners, ","); got != "a,b" {
		t.Errorf("AllowedSigners = %q, want normalized a,b", got)
	}
	if got := strings.Join(result.TrustModel.RuntimeTrust.SignerPolicy.RevokedSigners, ","); got != "y,z" {
		t.Errorf("RevokedSigners = %q, want normalized y,z", got)
	}
	if again, err := result.TrustModel.CanonicalBytes(); err != nil || string(again) != string(canonical) {
		t.Fatalf("returned model canonical bytes = %s, %v; want %s", again, err, canonical)
	}
	signature, err := base64.StdEncoding.DecodeString(result.Signature)
	if err != nil || !ed25519.Verify(public, statement, signature) {
		t.Fatalf("Signature does not verify over the statement about the canonical bytes: %v", err)
	}
}

func TestSignNoncedTrustModelRefusesInvalidModel(t *testing.T) {
	_, _, signer := newTestSigner(t)
	if result, err := signer.SignNoncedTrustModel(t.Context(), contract.NoncedTrustModel{}); err == nil {
		t.Fatalf("SignNoncedTrustModel() = %+v, want error for invalid model", result)
	}
}
