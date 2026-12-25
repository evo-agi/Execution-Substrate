package secretstore_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"testing"

	"execution-substrate/internal/secretstore"
)

// SecretStoreRulesSigningStore answers Sign from one private key and records
// the key names and messages it is given.
type SecretStoreRulesSigningStore struct {
	privateKey ed25519.PrivateKey
	keys       []string
	messages   [][]byte
	signature  []byte
	err        error
}

func (s *SecretStoreRulesSigningStore) Read(context.Context, string) (string, error) {
	return "", errors.New("Read is not used")
}

func (s *SecretStoreRulesSigningStore) Sign(_ context.Context, key string, message []byte) ([]byte, error) {
	s.keys = append(s.keys, key)
	s.messages = append(s.messages, append([]byte(nil), message...))
	if s.err != nil {
		return s.signature, s.err
	}
	if s.privateKey != nil {
		return ed25519.Sign(s.privateKey, message), nil
	}
	return s.signature, nil
}

func SecretStoreRulesCheckErrorLinesAndLeaks(t *testing.T, err error, leaks ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("expected an error")
	}
	text := fmt.Sprintf("%+v", err)
	if strings.ContainsAny(text, "\r\n") {
		t.Errorf("the error is not one line: %q", text)
	}
	for _, leak := range leaks {
		if leak == "" {
			continue
		}
		if strings.Contains(text, leak) {
			t.Errorf("the error repeats the secret or token %q: %q", leak, text)
		}
	}
}

func SecretStoreRulesCheckNoFailureKind(t *testing.T, err error) {
	t.Helper()
	for _, kind := range []error{secretstore.ErrUnavailable, secretstore.ErrRefused, secretstore.ErrNotFound} {
		if errors.Is(err, kind) {
			t.Errorf("the error %v is of kind %q, want none of the three", err, kind)
		}
	}
}

func TestSecretStoreRulesSignerTakesOnly32BytePublicKeys(t *testing.T) {
	t.Parallel()

	store := &SecretStoreRulesSigningStore{}
	valid := make(ed25519.PublicKey, ed25519.PublicKeySize)
	if signer, err := secretstore.NewSigner(store, "signing-1", valid); signer == nil || err != nil {
		t.Fatalf("NewSigner with a 32-byte public key = %v, %v; want a signer", signer, err)
	}
	for name, size := range map[string]int{
		"SecretStoreRulesShortPublicKey": ed25519.PublicKeySize - 1,
		"SecretStoreRulesLongPublicKey":  ed25519.PublicKeySize + 1,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			signer, err := secretstore.NewSigner(store, "signing-1", make(ed25519.PublicKey, size))
			if signer != nil {
				t.Errorf("NewSigner with a %d-byte public key returned a signer", size)
			}
			if err == nil {
				t.Fatal("NewSigner accepted a public key that is not 32 bytes")
			}
			t.Logf("NewSigner with a %d-byte public key: %v", size, err)
			SecretStoreRulesCheckErrorLinesAndLeaks(t, err, "made-up-secret", "hvb.made-up-token")
		})
	}
}

func TestSecretStoreRulesSignerDropsTheStoresBytesWhenItFails(t *testing.T) {
	t.Parallel()

	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := &SecretStoreRulesSigningStore{
		signature: bytes.Repeat([]byte{0x5a}, ed25519.SignatureSize),
		err:       errors.New("the store failed"),
	}
	signer, err := secretstore.NewSigner(store, "signing-1", public)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := signer.Sign(t.Context(), []byte("message"))
	if signature != nil {
		t.Errorf("Sign returned %x with the store's error", signature)
	}
	if err != store.err {
		t.Fatalf("Sign error = %v, want the store's own error", err)
	}
	t.Logf("Sign with a failed store: %v", err)
	SecretStoreRulesCheckErrorLinesAndLeaks(t, err, "made-up-secret", "hvb.made-up-token")
	SecretStoreRulesCheckNoFailureKind(t, err)
}

func TestSecretStoreRulesSignerUsesTheConfiguredKeyName(t *testing.T) {
	t.Parallel()

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const keyName = "signing-other"
	store := &SecretStoreRulesSigningStore{privateKey: private}
	signer, err := secretstore.NewSigner(store, keyName, public)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte(`{"made-up":"statement"}`)
	signature, err := signer.Sign(t.Context(), message)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !ed25519.Verify(public, message, signature) {
		t.Fatal("Sign returned a signature that does not verify under the configured public key")
	}
	if err := signer.Check(t.Context()); err != nil {
		t.Fatalf("Check: %v", err)
	}
	if len(store.keys) != 2 {
		t.Fatalf("the store saw %d calls, want 2", len(store.keys))
	}
	for _, key := range store.keys {
		if key != keyName {
			t.Errorf("the signer asked for key %q, want %q", key, keyName)
		}
	}
}
