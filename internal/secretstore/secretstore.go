// Package secretstore is how a service gets at the secrets it does not keep
// itself: it reads a secret by its name, and has a message signed by a key
// that never leaves the store.
//
// A service asks for a Store with storeconfig.Open and signs with a Signer.
// Which product the store is, only the package that implements Store for it
// knows. The contract is .docs/system_overview/secret_store.md.
package secretstore

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"regexp"
)

const (
	// MaxSecretBytes is the longest secret a Store gives out.
	MaxSecretBytes = 64 << 10
	// MaxMessageBytes is the longest message a Store signs. A service signs a
	// short statement that holds the SHA-256 of a document, and not the
	// document, so that a store whose keys sign only short messages will do.
	MaxMessageBytes = 4 << 10
)

// A failed call of a Store matches at most one of these with errors.Is. A
// failure that matches none is a mistake of the caller, such as a name the
// rules refuse, something in the store that a retry does not repair, or
// context.Canceled for a caller that gave up.
var (
	// ErrUnavailable: the store cannot be reached, is sealed, did not answer
	// in time or has a fault of its own. The same call can work later.
	ErrUnavailable = errors.New("secret store unavailable")
	// ErrRefused: the store does not accept the service's login, or does not
	// allow it this secret or key.
	ErrRefused = errors.New("secret store refused")
	// ErrNotFound: the service's folder holds no secret with this name.
	ErrNotFound = errors.New("secret not found")
)

// Store is one service's access to the store that holds its secrets. Its
// methods can be called from several goroutines at once.
//
// An error of a Store names the secret, the key or the service's role, and what
// to do. It never holds a secret, a token or text that the store sent.
type Store interface {
	// Read returns the secret called name in the service's own folder.
	Read(ctx context.Context, name string) (string, error)
	// Sign returns the Ed25519 signature of message by the store's key called
	// key. The caller has to check it: use a Signer.
	Sign(ctx context.Context, key string, message []byte) ([]byte, error)
}

var namePattern = regexp.MustCompile(`\A[a-z][a-z0-9]*(-[a-z0-9]+)*\z`)

const maxNameBytes = 63

// CheckName refuses a name of a secret, a key or a role that is not 1 to 63
// lower-case letters, digits and single hyphens between them, starting with a
// letter. what says what the name is of. Every Store applies it before it
// asks for anything, so a name cannot lead out of the service's folder.
func CheckName(what, name string) error {
	if len(name) > maxNameBytes || !namePattern.MatchString(name) {
		return fmt.Errorf("%s %q is not 1 to %d lower-case letters, digits and single hyphens between them, starting with a letter", what, name, maxNameBytes)
	}
	return nil
}

// CheckMessage refuses a message that is empty or longer than
// MaxMessageBytes. Every Store applies it before it signs.
func CheckMessage(message []byte) error {
	if len(message) == 0 || len(message) > MaxMessageBytes {
		return fmt.Errorf("a message to sign is 1 to %d bytes, not %d", MaxMessageBytes, len(message))
	}
	return nil
}

// CheckSecret refuses a secret that is empty or longer than MaxSecretBytes.
// Every Store applies it to what it is about to return. The error does not
// hold the secret.
func CheckSecret(name, secret string) error {
	if len(secret) == 0 || len(secret) > MaxSecretBytes {
		return fmt.Errorf("the secret %q is %d bytes, and a secret is 1 to %d; store it again", name, len(secret), MaxSecretBytes)
	}
	return nil
}

// Signer signs with one key of a Store, and returns a signature only when it
// verifies under the public key that the Signer was made with.
type Signer struct {
	store     Store
	key       string
	publicKey ed25519.PublicKey
}

// NewSigner returns the Signer for the store's key called key, whose public
// half is publicKey. It asks the store for nothing: call Check before the
// first signature is needed.
func NewSigner(store Store, key string, publicKey ed25519.PublicKey) (*Signer, error) {
	if store == nil {
		return nil, errors.New("a signer needs a secret store")
	}
	if err := CheckName("the signing key's name", key); err != nil {
		return nil, err
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("the public key of signing key %q is %d bytes, not %d", key, len(publicKey), ed25519.PublicKeySize)
	}
	return &Signer{store: store, key: key, publicKey: append(ed25519.PublicKey(nil), publicKey...)}, nil
}

// Sign returns the signature of message.
func (s *Signer) Sign(ctx context.Context, message []byte) ([]byte, error) {
	signature, err := s.store.Sign(ctx, s.key, message)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(s.publicKey, message, signature) {
		return nil, fmt.Errorf("the secret store's signature with key %q does not verify under the configured public key; configure the public key and the name of the same key", s.key)
	}
	return signature, nil
}

// signerCheckMessage is what Check signs. It is neither a document of a
// service, which all are JSON, nor a statement about one, so its signature
// cannot pass for one of theirs.
const signerCheckMessage = "execution-substrate: this signature only shows that the secret store signs with the configured key"

// Check shows that the store lets this service sign with the key and that the
// key is the configured one. A service calls it at start, before it listens.
func (s *Signer) Check(ctx context.Context) error {
	_, err := s.Sign(ctx, []byte(signerCheckMessage))
	return err
}
