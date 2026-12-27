package sign

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"execution-substrate/internal/secretstore"
	"execution-substrate/internal/secretstore/secretstoretest"
)

func TestNewStoreSignerRefusesWhatCannotSign(t *testing.T) {
	store := secretstoretest.NewMemory()
	public := store.AddSigningKey("ags-signing-1")
	for _, tc := range []struct {
		name           string
		keyID, keyName string
		public         ed25519.PublicKey
		want           string
	}{
		{"no key ID", "", "ags-signing-1", public, "signer.key_id is required"},
		{"a path as key name", "key", "../ags-signing-1", public, `the signing key's name "../ags-signing-1" is not`},
		{"a short public key", "key", "ags-signing-1", public[:31], "is 31 bytes, not 32"},
	} {
		if signer, err := NewStoreSigner(store, tc.keyID, tc.keyName, tc.public); signer != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: NewStoreSigner() = %v, %v, want an error containing %q", tc.name, signer, err, tc.want)
		}
	}
}

func TestSignDetachedSignsExactBytesWithTheKeyInTheStore(t *testing.T) {
	store := secretstoretest.NewMemory()
	public := store.AddSigningKey("ags-signing-1")
	store.AddSigningKey("ags-signing-2")
	signer, err := NewStoreSigner(store, "key", "ags-signing-1", public)
	if err != nil {
		t.Fatal(err)
	}
	if signer.Algorithm() != "ed25519" || signer.KeyID() != "key" {
		t.Fatalf("Algorithm() = %q, KeyID() = %q, want ed25519 and key", signer.Algorithm(), signer.KeyID())
	}
	if err := signer.Check(t.Context()); err != nil {
		t.Fatalf("Check() = %v", err)
	}
	for _, message := range []string{"one", "two"} {
		signature, err := signer.SignDetached(t.Context(), []byte(message))
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := base64.StdEncoding.DecodeString(signature)
		if err != nil || !ed25519.Verify(public, []byte(message), decoded) {
			t.Fatalf("the signature %q of %q does not verify: %v", signature, message, err)
		}
	}

	// The caller has gone: the store is asked for nothing.
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if signature, err := signer.SignDetached(gone, []byte("one")); signature != "" || !errors.Is(err, context.Canceled) {
		t.Errorf("SignDetached() for a caller that has gone = %q, %v", signature, err)
	}
	if err := signer.Check(gone); !errors.Is(err, context.Canceled) {
		t.Errorf("Check() for a caller that has gone = %v", err)
	}

	// Each call asks the store: nothing is left to sign with while it is away.
	store.SetAvailable(false)
	if signature, err := signer.SignDetached(t.Context(), []byte("one")); signature != "" || !errors.Is(err, secretstore.ErrUnavailable) {
		t.Errorf("SignDetached() without the store = %q, %v", signature, err)
	}
	if err := signer.Check(t.Context()); !errors.Is(err, secretstore.ErrUnavailable) {
		t.Errorf("Check() without the store = %v", err)
	}
	store.SetAvailable(true)
	if _, err := signer.SignDetached(t.Context(), []byte("one")); err != nil {
		t.Errorf("SignDetached() after the store came back: %v", err)
	}
}

// The public key in the configuration belongs to another key of the store.
func TestTheSignerRefusesAKeyThatIsNotTheConfiguredOne(t *testing.T) {
	store := secretstoretest.NewMemory()
	store.AddSigningKey("ags-signing-1")
	signer, err := NewStoreSigner(store, "key", "ags-signing-1", store.AddSigningKey("ags-signing-2"))
	if err != nil {
		t.Fatal(err)
	}
	if err := signer.Check(t.Context()); err == nil || !strings.Contains(err.Error(), "does not verify under the configured public key") {
		t.Errorf("Check() = %v, want the refusal", err)
	}
	if signature, err := signer.SignDetached(t.Context(), []byte("message")); signature != "" || err == nil {
		t.Errorf("SignDetached() = %q, %v, want a refusal", signature, err)
	}
}
