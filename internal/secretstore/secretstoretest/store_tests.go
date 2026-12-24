package secretstoretest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"execution-substrate/internal/secretstore"
)

// Fixture is a store that is set up for one service, and what its operator
// does to it.
type Fixture struct {
	// Store is the service's access to it.
	Store secretstore.Store
	// PutSecret stores a secret of the service.
	PutSecret func(t *testing.T, name, secret string)
	// PutSecretOfAnother stores a secret of another service.
	PutSecretOfAnother func(t *testing.T, name, secret string)
	// AddSigningKey makes a key that the service may sign with.
	AddSigningKey func(t *testing.T, name string) ed25519.PublicKey
	// AddKeyOfAnother makes a key that only another service may sign with.
	AddKeyOfAnother func(t *testing.T, name string)
	// Close makes the store refuse all work, and Open ends that.
	Close, Open func(t *testing.T)
}

// RunStoreTests runs the tests that every store has to pass, each with a
// fixture of its own. They say in code what
// .docs/system_overview/secret_store.md, section 3, asks of a store.
func RunStoreTests(t *testing.T, newFixture func(t *testing.T) Fixture) {
	for _, test := range []struct {
		name string
		run  func(t *testing.T, f Fixture)
	}{
		{"reads a secret exactly as it was stored", testReadsExactly},
		{"reads a replaced secret", testReadsReplacedSecret},
		{"says that a secret is missing", testMissingSecret},
		{"signs with ed25519", testSigns},
		{"refuses a key of another service", testRefusesKeyOfAnother},
		{"refuses a name that breaks the rules", testRefusesNames},
		{"refuses a message that is empty or too long", testRefusesMessages},
		{"works again after it was unavailable", testUnavailable},
		{"stops when the caller does", testCancelled},
		{"serves several callers at once", testSeveralCallers},
	} {
		t.Run(test.name, func(t *testing.T) { test.run(t, newFixture(t)) })
	}
}

// kinds returns which of the three kinds of failure err is.
func kinds(err error) string {
	var found []string
	for _, kind := range []error{secretstore.ErrUnavailable, secretstore.ErrRefused, secretstore.ErrNotFound} {
		if errors.Is(err, kind) {
			found = append(found, kind.Error())
		}
	}
	return strings.Join(found, " and ")
}

func wantKind(t *testing.T, what string, err, kind error) {
	t.Helper()
	want := ""
	if kind != nil {
		want = kind.Error()
	}
	if err == nil || kinds(err) != want {
		t.Errorf("%s: error %v is of kind %q, want an error of kind %q", what, err, kinds(err), want)
	}
	if err != nil && strings.ContainsAny(err.Error(), "\r\n") {
		t.Errorf("%s: error %q is longer than one line", what, err)
	}
}

func testReadsExactly(t *testing.T, f Fixture) {
	for i, secret := range []string{
		"x",
		"5c1b39c4-7f0e-4d5d-9a52-3f6f3f5b9a11",
		" spaces around it and a line end \n",
		`{"a": "<&>\u2028\\"}`,
		"žluťoučký kůň\u2028\x00\x7f",
		strings.Repeat("s", secretstore.MaxSecretBytes),
		// Six bytes for each one in a store that speaks JSON.
		strings.Repeat("\x01", secretstore.MaxSecretBytes),
	} {
		name := fmt.Sprintf("secret-%d", i)
		f.PutSecret(t, name, secret)
		got, err := f.Store.Read(t.Context(), name)
		if err != nil || got != secret {
			t.Errorf("secret %d: Read returned %d bytes that are the stored ones: %v, error %v", i, len(got), got == secret, err)
		}
	}
}

func testReadsReplacedSecret(t *testing.T, f Fixture) {
	for _, secret := range []string{"first", "second"} {
		f.PutSecret(t, "token", secret)
		if got, err := f.Store.Read(t.Context(), "token"); err != nil || got != secret {
			t.Fatalf("Read = %q, %v; want %q", got, err, secret)
		}
	}
}

func testMissingSecret(t *testing.T, f Fixture) {
	f.PutSecret(t, "mine", "value")
	f.PutSecretOfAnother(t, "theirs", "value of another service")
	for _, name := range []string{"nothing", "theirs"} {
		secret, err := f.Store.Read(t.Context(), name)
		wantKind(t, name, err, secretstore.ErrNotFound)
		if secret != "" {
			t.Errorf("Read of %q returned %q with its error", name, secret)
		}
	}
}

func testSigns(t *testing.T, f Fixture) {
	first, second := f.AddSigningKey(t, "signing-1"), f.AddSigningKey(t, "signing-2")
	every := make([]byte, 256)
	for i := range every {
		every[i] = byte(i)
	}
	for _, message := range [][]byte{
		{0},
		every,
		[]byte(`{"schema_version":"v1"}`),
		bytes.Repeat([]byte{0xff}, secretstore.MaxMessageBytes),
	} {
		one, err := f.Store.Sign(t.Context(), "signing-1", message)
		if err != nil || !ed25519.Verify(first, message, one) {
			t.Errorf("a message of %d bytes: the signature verifies under its key: %v, error %v", len(message), ed25519.Verify(first, message, one), err)
		}
		again, err := f.Store.Sign(t.Context(), "signing-1", message)
		if err != nil || !bytes.Equal(one, again) {
			t.Errorf("a message of %d bytes: a second signature is the same: %v, error %v", len(message), bytes.Equal(one, again), err)
		}
		other, err := f.Store.Sign(t.Context(), "signing-2", message)
		if err != nil || !ed25519.Verify(second, message, other) {
			t.Errorf("a message of %d bytes: the second key's signature verifies under it: %v, error %v", len(message), ed25519.Verify(second, message, other), err)
		}
	}
}

func testRefusesKeyOfAnother(t *testing.T, f Fixture) {
	f.AddSigningKey(t, "mine-1")
	f.AddKeyOfAnother(t, "theirs-1")
	for _, key := range []string{"theirs-1", "nothing-1"} {
		signature, err := f.Store.Sign(t.Context(), key, []byte("message"))
		wantKind(t, key, err, secretstore.ErrRefused)
		if signature != nil {
			t.Errorf("Sign with %q returned a signature with its error", key)
		}
	}
}

// refusedNames break the rules for names, one in each way.
var refusedNames = []string{
	"", "-", "-a", "a-", "a--b", "1a", "A", "aB", "a_b", "a.b", "a b", "a\n", "a/b", "../a", "a%2fb", "a?b", "a#b", "ä",
	strings.Repeat("a", 64),
}

func testRefusesNames(t *testing.T, f Fixture) {
	longest := strings.Repeat("a", 63)
	f.PutSecret(t, longest, "value")
	if got, err := f.Store.Read(t.Context(), longest); err != nil || got != "value" {
		t.Errorf("a name of 63 letters: Read = %q, %v", got, err)
	}
	for _, name := range refusedNames {
		_, err := f.Store.Read(t.Context(), name)
		wantKind(t, fmt.Sprintf("Read(%q)", name), err, nil)
		_, err = f.Store.Sign(t.Context(), name, []byte("message"))
		wantKind(t, fmt.Sprintf("Sign(%q)", name), err, nil)
	}
}

func testRefusesMessages(t *testing.T, f Fixture) {
	f.AddSigningKey(t, "signing-1")
	for _, message := range [][]byte{nil, {}, make([]byte, secretstore.MaxMessageBytes+1)} {
		_, err := f.Store.Sign(t.Context(), "signing-1", message)
		wantKind(t, fmt.Sprintf("a message of %d bytes", len(message)), err, nil)
	}
}

func testUnavailable(t *testing.T, f Fixture) {
	f.PutSecret(t, "token", "value")
	public := f.AddSigningKey(t, "signing-1")
	works := func(when string) {
		t.Helper()
		if got, err := f.Store.Read(t.Context(), "token"); err != nil || got != "value" {
			t.Errorf("%s: Read = %q, %v", when, got, err)
		}
		if signature, err := f.Store.Sign(t.Context(), "signing-1", []byte("message")); err != nil || !ed25519.Verify(public, []byte("message"), signature) {
			t.Errorf("%s: Sign: %v", when, err)
		}
	}
	works("before")
	f.Close(t)
	_, err := f.Store.Read(t.Context(), "token")
	wantKind(t, "Read while the store is closed", err, secretstore.ErrUnavailable)
	_, err = f.Store.Sign(t.Context(), "signing-1", []byte("message"))
	wantKind(t, "Sign while the store is closed", err, secretstore.ErrUnavailable)
	f.Open(t)
	works("afterwards")
}

func testCancelled(t *testing.T, f Fixture) {
	f.PutSecret(t, "token", "value")
	f.AddSigningKey(t, "signing-1")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := f.Store.Read(ctx, "token")
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Read for a caller that is gone: %v, want context.Canceled", err)
	}
	wantKind(t, "Read for a caller that is gone", err, nil)
	_, err = f.Store.Sign(ctx, "signing-1", []byte("message"))
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Sign for a caller that is gone: %v, want context.Canceled", err)
	}
	wantKind(t, "Sign for a caller that is gone", err, nil)
}

func testSeveralCallers(t *testing.T, f Fixture) {
	public := f.AddSigningKey(t, "signing-1")
	for caller := range 8 {
		f.PutSecret(t, fmt.Sprintf("secret-%d", caller), fmt.Sprintf("value-%d", caller))
	}
	var callers sync.WaitGroup
	for caller := range 8 {
		callers.Go(func() {
			for round := range 5 {
				want := fmt.Sprintf("value-%d", caller)
				if got, err := f.Store.Read(t.Context(), fmt.Sprintf("secret-%d", caller)); err != nil || got != want {
					t.Errorf("caller %d: Read = %q, %v", caller, got, err)
				}
				message := fmt.Appendf(nil, "message %d of caller %d", round, caller)
				if signature, err := f.Store.Sign(t.Context(), "signing-1", message); err != nil || !ed25519.Verify(public, message, signature) {
					t.Errorf("caller %d: Sign: %v", caller, err)
				}
			}
		})
	}
	callers.Wait()
}
