package secretstore_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"execution-substrate/internal/secretstore"
	"execution-substrate/internal/secretstore/secretstoretest"
)

func TestCheckNameTakesOnlyPlainNames(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"a", "a1", "ags", "nomad-token", "ags-signing-1", "a-1-b2", strings.Repeat("a", 63)} {
		if err := secretstore.CheckName("the name", name); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
	for _, name := range []string{
		"", "-", "-a", "a-", "a--b", "1a", "A", "aB", "a_b", "a.b", "..", "a b", " a", "a\n", "\na", "a/b", "a\\b", "a%2fb", "é",
		strings.Repeat("a", 64),
	} {
		err := secretstore.CheckName("the name", name)
		if err == nil || !strings.HasPrefix(err.Error(), "the name \"") {
			t.Errorf("%q: %v, want a refusal that starts with what was named", name, err)
		}
	}
}

func TestCheckMessageAndCheckSecretKeepToTheirSizes(t *testing.T) {
	t.Parallel()

	for size, refused := range map[int]bool{0: true, 1: false, secretstore.MaxMessageBytes: false, secretstore.MaxMessageBytes + 1: true} {
		if err := secretstore.CheckMessage(make([]byte, size)); (err != nil) != refused {
			t.Errorf("a message of %d bytes: %v, want refused = %v", size, err, refused)
		}
	}
	for size, refused := range map[int]bool{0: true, 1: false, secretstore.MaxSecretBytes: false, secretstore.MaxSecretBytes + 1: true} {
		err := secretstore.CheckSecret("token", strings.Repeat("s", size))
		if (err != nil) != refused {
			t.Errorf("a secret of %d bytes: %v, want refused = %v", size, err != nil, refused)
		}
		if err != nil && strings.Contains(err.Error(), "ssss") {
			t.Errorf("the refusal of a secret of %d bytes repeats it", size)
		}
	}
}

// answeringStore answers every Sign with what it holds.
type answeringStore struct {
	secretstore.Store
	signature []byte
	err       error
	ctx       context.Context
	key       string
	message   []byte
}

func (s *answeringStore) Sign(ctx context.Context, key string, message []byte) ([]byte, error) {
	s.ctx, s.key, s.message = ctx, key, message
	return s.signature, s.err
}

func TestSignerReturnsOnlyWhatItsPublicKeyVerifies(t *testing.T) {
	t.Parallel()

	store := secretstoretest.NewMemory()
	public, other := store.AddSigningKey("signing-1"), store.AddSigningKey("signing-2")
	message := []byte(`{"claims":{}}`)

	signer, err := secretstore.NewSigner(store, "signing-1", public)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := signer.Sign(t.Context(), message)
	if err != nil || !ed25519.Verify(public, message, signature) {
		t.Fatalf("Sign = %x, %v; want a signature that verifies", signature, err)
	}
	if err := signer.Check(t.Context()); err != nil {
		t.Fatalf("Check with the right key: %v", err)
	}

	wrong, err := secretstore.NewSigner(store, "signing-1", other)
	if err != nil {
		t.Fatal(err)
	}
	const refusal = `the secret store's signature with key "signing-1" does not verify under the configured public key; configure the public key and the name of the same key`
	if signature, err := wrong.Sign(t.Context(), message); signature != nil || err == nil || err.Error() != refusal {
		t.Errorf("Sign with the public half of another key = %x, %v; want the refusal", signature, err)
	}
	if err := wrong.Check(t.Context()); err == nil || err.Error() != refusal {
		t.Errorf("Check with the public half of another key: %v, want the refusal", err)
	}

	// A signature of something else, a changed one and none at all.
	forSomethingElse, err := store.Sign(t.Context(), "signing-1", []byte("something else"))
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Clone(signature)
	changed[0] ^= 1
	for _, answer := range [][]byte{forSomethingElse, changed, signature[:63], nil} {
		signer, err := secretstore.NewSigner(&answeringStore{signature: answer}, "signing-1", public)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := signer.Sign(t.Context(), message); got != nil || err == nil {
			t.Errorf("Sign with the answer %x = %x, %v; want a refusal", answer, got, err)
		}
	}
}

func TestSignerPassesOnTheCallersContext(t *testing.T) {
	t.Parallel()

	store := &answeringStore{err: errors.New("enough")}
	signer, err := secretstore.NewSigner(store, "signing-1", make(ed25519.PublicKey, ed25519.PublicKeySize))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, _ = signer.Sign(ctx, []byte("message"))
	if store.ctx != ctx {
		t.Error("Sign gives the store another context than the caller's")
	}
	store.ctx = nil
	_ = signer.Check(ctx)
	if store.ctx != ctx {
		t.Error("Check gives the store another context than the caller's")
	}
}

func TestSignerPassesOnTheStoresFailure(t *testing.T) {
	t.Parallel()

	failure := errors.New("the store's own words")
	signer, err := secretstore.NewSigner(&answeringStore{err: failure}, "signing-1", make(ed25519.PublicKey, ed25519.PublicKeySize))
	if err != nil {
		t.Fatal(err)
	}
	if signature, err := signer.Sign(t.Context(), []byte("message")); signature != nil || err != failure {
		t.Errorf("Sign = %x, %v; want the store's error", signature, err)
	}
	if err := signer.Check(t.Context()); err != failure {
		t.Errorf("Check: %v, want the store's error", err)
	}
}

// What Check signs must not pass for a document that a service signed. All of
// those are JSON.
func TestSignerChecksWithATextThatIsNotJSON(t *testing.T) {
	t.Parallel()

	store := &answeringStore{err: errors.New("enough")}
	signer, err := secretstore.NewSigner(store, "signing-1", make(ed25519.PublicKey, ed25519.PublicKeySize))
	if err != nil {
		t.Fatal(err)
	}
	_ = signer.Check(t.Context())
	if store.key != "signing-1" || len(store.message) == 0 || json.Valid(store.message) {
		t.Fatalf("Check signs %q with key %q; want a text that is not JSON, with the signer's key", store.message, store.key)
	}
}

func TestNewSignerRefusesWhatCannotSign(t *testing.T) {
	t.Parallel()

	store := secretstoretest.NewMemory()
	public := store.AddSigningKey("signing-1")
	for name, make := range map[string]func() (*secretstore.Signer, error){
		"no store":           func() (*secretstore.Signer, error) { return secretstore.NewSigner(nil, "signing-1", public) },
		"no key name":        func() (*secretstore.Signer, error) { return secretstore.NewSigner(store, "", public) },
		"a path as key name": func() (*secretstore.Signer, error) { return secretstore.NewSigner(store, "../signing-1", public) },
		"a short public key": func() (*secretstore.Signer, error) { return secretstore.NewSigner(store, "signing-1", public[:31]) },
		"no public key":      func() (*secretstore.Signer, error) { return secretstore.NewSigner(store, "signing-1", nil) },
	} {
		if signer, err := make(); signer != nil || err == nil {
			t.Errorf("%s: NewSigner = %v, %v; want a refusal", name, signer, err)
		}
	}

	// The signer keeps its own copy of the public key.
	mine := bytes.Clone(public)
	signer, err := secretstore.NewSigner(store, "signing-1", mine)
	if err != nil {
		t.Fatal(err)
	}
	clear(mine)
	if err := signer.Check(t.Context()); err != nil {
		t.Errorf("Check after the caller changed its public key: %v", err)
	}
}
