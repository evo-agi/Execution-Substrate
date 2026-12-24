// Package secretstoretest is the test support of internal/secretstore: a
// store in memory, a stand-in for the Vault server in front of one, and the
// tests that every store has to pass. Only test files import it, so no
// program can be configured to keep its secrets here.
package secretstoretest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"

	"execution-substrate/internal/secretstore"
)

// Memory is a store in memory with the secrets and keys of one service.
type Memory struct {
	mu          sync.Mutex
	secrets     map[string]string
	keys        map[string]ed25519.PrivateKey
	unavailable bool
}

var _ secretstore.Store = (*Memory)(nil)

// NewMemory returns an empty store.
func NewMemory() *Memory {
	return &Memory{secrets: map[string]string{}, keys: map[string]ed25519.PrivateKey{}}
}

// PutSecret stores a secret under name, in place of one that was there.
func (m *Memory) PutSecret(name, secret string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.secrets[name] = secret
}

// AddSigningKey makes a new key called name that the service may sign with,
// in place of one that was there, and returns its public half.
func (m *Memory) AddSigningKey(name string) ed25519.PublicKey {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	m.PutSigningKey(name, private)
	return public
}

// PutSigningKey makes a key that the test already has the service's signing
// key called name.
func (m *Memory) PutSigningKey(name string, key ed25519.PrivateKey) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.keys[name] = key
}

// SetAvailable turns the store off and on again.
func (m *Memory) SetAvailable(available bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.unavailable = !available
}

func (m *Memory) available() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return !m.unavailable
}

// Read implements secretstore.Store.
func (m *Memory) Read(ctx context.Context, name string) (string, error) {
	if err := secretstore.CheckName("the secret's name", name); err != nil {
		return "", err
	}
	if err := m.ready(ctx); err != nil {
		return "", err
	}
	m.mu.Lock()
	secret, found := m.secrets[name]
	m.mu.Unlock()
	if !found {
		return "", fmt.Errorf("%w: the store in memory holds no secret %q", secretstore.ErrNotFound, name)
	}
	if err := secretstore.CheckSecret(name, secret); err != nil {
		return "", err
	}
	return secret, nil
}

// Sign implements secretstore.Store.
func (m *Memory) Sign(ctx context.Context, key string, message []byte) ([]byte, error) {
	if err := secretstore.CheckName("the signing key's name", key); err != nil {
		return nil, err
	}
	if err := secretstore.CheckMessage(message); err != nil {
		return nil, err
	}
	if err := m.ready(ctx); err != nil {
		return nil, err
	}
	m.mu.Lock()
	private, found := m.keys[key]
	m.mu.Unlock()
	if !found {
		return nil, fmt.Errorf("%w: the store in memory does not let the service sign with key %q", secretstore.ErrRefused, key)
	}
	return ed25519.Sign(private, message), nil
}

func (m *Memory) ready(ctx context.Context) error {
	switch err := ctx.Err(); {
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("the caller gave up: %w", err)
	case err != nil:
		return fmt.Errorf("%w: %w", secretstore.ErrUnavailable, err)
	}
	if !m.available() {
		return fmt.Errorf("%w: the store in memory is turned off", secretstore.ErrUnavailable)
	}
	return nil
}
