// Package vendorkeys gives out the keys of model vendors. They are secrets in
// MAGS's folder of the secret store, and nowhere else
// (.docs/system_overview/model_access_governance.md, section 5, "Vendor
// keys").
package vendorkeys

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"execution-substrate/addons/mags/modelapi"
	"execution-substrate/internal/secretstore"
)

// checkInterval is the shortest time between two times that Ready asks the
// store.
const checkInterval = 10 * time.Second

// Use is a key that a scope names, and the model API that it is for.
type Use struct {
	API  modelapi.API
	Name string // the secret's name in the store
}

// Keys reads the keys of all scopes. Its methods can be called from several
// goroutines at once.
type Keys struct {
	store secretstore.Store
	uses  []Use

	mu      sync.Mutex
	reads   int // how many reads have begun
	last    map[string]*held
	checked time.Time // when Ready last began to ask the store
}

// held is what MAGS knows about one key. It is in memory only.
type held struct {
	// key is the key that the store gave out last, or empty when it then said
	// that there is none for MAGS.
	key  string
	read int // the number of the read that said so
	// away says that the store has not answered since.
	away bool
}

// New returns the keys for uses. It asks the store for nothing.
func New(store secretstore.Store, uses []Use) *Keys {
	k := &Keys{store: store, uses: uses, last: map[string]*held{}}
	for _, use := range uses {
		k.last[use.Name] = &held{}
	}
	return k
}

// ReadAll reads every key, for the start of MAGS. It returns the first error.
func (k *Keys) ReadAll(ctx context.Context) error {
	for _, use := range k.uses {
		if _, err := k.Read(ctx, use); err != nil {
			return err
		}
	}
	return nil
}

// Read returns a key of New's list as the store has it now, so that a replaced
// one serves the next request. While the store is unavailable, it returns the
// key that it read last. When it has none, the error matches
// secretstore.ErrUnavailable. Every other error says that MAGS has no such key
// until the owner stores one. No error holds a part of a key.
func (k *Keys) Read(ctx context.Context, use Use) (string, error) {
	k.mu.Lock()
	k.reads++
	number := k.reads
	k.mu.Unlock()

	key, err := k.store.Read(ctx, use.Name)
	if err == nil {
		if err = use.API.CheckKey(key); err != nil {
			key, err = "", fmt.Errorf("the secret %q is no key for %s: %w", use.Name, use.API.Name(), err)
		}
	}

	k.mu.Lock()
	defer k.mu.Unlock()
	last := k.last[use.Name]
	switch {
	case errors.Is(err, context.Canceled):
		// The caller gave up. That says nothing about the store.
		return "", err
	case errors.Is(err, secretstore.ErrUnavailable):
		if last.key == "" {
			return "", err
		}
		if !last.away {
			last.away = true
			log.Printf("mags: the vendor key %q is the one that the secret store gave out last: %v", use.Name, err)
		}
		return last.key, nil
	}
	// The answer to an earlier read can come after that to a later one.
	if number > last.read {
		*last = held{key: key, read: number}
	}
	return key, err
}

// Ready reports whether MAGS has every key. It asks the store first, unless it
// has done so in the last 10 seconds: a health request must not become work for
// the store.
func (k *Keys) Ready(ctx context.Context) bool {
	k.mu.Lock()
	now := time.Now()
	due := k.checked.IsZero() || now.Sub(k.checked) >= checkInterval
	if due {
		k.checked = now
	}
	k.mu.Unlock()
	if due {
		var wait sync.WaitGroup
		for _, use := range k.uses {
			wait.Go(func() {
				if _, err := k.Read(ctx, use); err != nil {
					log.Printf("mags: the vendor key %q cannot be used: %v", use.Name, err)
				}
			})
		}
		wait.Wait()
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, last := range k.last {
		if last.key == "" {
			return false
		}
	}
	return true
}
