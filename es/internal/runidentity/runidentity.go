// Package runidentity reads the run identity, the value with which a run shows
// an add-on who it is (.docs/system_overview/addons.md, section 5). Nomad signs
// it when it starts the run. Only ES reads it, and nothing here signs anything.
//
// No error of this package holds an identity or a part of one.
package runidentity

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"execution-substrate/internal/sharedcheck"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	// Audience is whom Nomad makes a run identity for: ES's lookup and nobody
	// else.
	Audience = "execution-substrate.run-lookup"
	// MaxBytes is the longest identity that ES reads. The signatures of
	// algorithms that resist quantum computers are several KiB long.
	MaxBytes = 16 << 10
	// keysMaxAge is how long ES goes on using the keys that Nomad gave it. A
	// key that Nomad has given up counts for no longer than this.
	keysMaxAge = time.Minute
)

// algorithms are the signature algorithms that ES accepts, each with the check of
// a public key for it. No other place names one: a new algorithm is one more
// entry, and an old one is taken out the same way. An identity has one spelling
// (spelledOnce). With ECDSA anybody can turn a good signature into a second one,
// so an entry for it also needs a rule which of the two counts.
func algorithms() map[jose.SignatureAlgorithm]func(key any) bool {
	return map[jose.SignatureAlgorithm]func(key any) bool{
		// Nomad 2.1.1 signs with it. It falls back to Ed25519 only for a key
		// from before Nomad 1.7.
		jose.RS256: func(key any) bool {
			public, ok := key.(*rsa.PublicKey)
			return ok && public.N.BitLen() >= 2048
		},
	}
}

var (
	// ErrInvalid says that a value is no identity of a run: it is made up,
	// changed, badly signed or for somebody else.
	ErrInvalid = errors.New("the value is no run identity")
	// ErrNoKeys says that Nomad did not give its keys, so ES cannot tell.
	ErrNoKeys = errors.New("the keys of the run identities could not be read")

	errUnknownKey = errors.New("the key of the run identity is not known")
)

// Identity is what an identity says about its run. That it is good does not
// mean that the run is still going.
type Identity struct {
	JobID        string
	AllocationID string
}

// Reader reads identities. Its methods can be called from several goroutines
// at once.
type Reader struct {
	namespace, task string
	algorithms      map[jose.SignatureAlgorithm]func(key any) bool
	ask             *sharedcheck.Check[keys]

	mu     sync.Mutex
	newest keys
}

// New returns a Reader for the runs that Nomad starts as task of a job in
// namespace. fetch asks Nomad for its key set, a JSON document (RFC 7517), and
// has to end by itself.
func New(namespace, task string, fetch func(ctx context.Context) ([]byte, error)) *Reader {
	reader := &Reader{namespace: namespace, task: task, algorithms: algorithms()}
	reader.ask = sharedcheck.New(func(ctx context.Context) keys {
		asked := time.Now()
		document, err := fetch(ctx)
		if err != nil {
			return keys{}
		}
		return keys{asked: asked, byID: reader.parseKeys(document)}
	})
	return reader
}

// Read returns what the identity in value says. It asks Nomad for its keys when
// the ones that it has are too old or lack the key of this identity. However
// many made-up identities arrive, sharedcheck bounds how often it asks.
func (r *Reader) Read(ctx context.Context, value string) (Identity, error) {
	if len(value) > MaxBytes {
		return Identity{}, ErrInvalid
	}
	token, err := jwt.ParseSigned(value, slices.Collect(maps.Keys(r.algorithms)))
	if err != nil || !spelledOnce(value) {
		return Identity{}, ErrInvalid
	}
	r.mu.Lock()
	known := r.newest
	r.mu.Unlock()
	if known.byID != nil && time.Since(known.asked) < keysMaxAge {
		if identity, err := r.verify(known, token); err != errUnknownKey {
			return identity, err
		}
	}
	known = r.ask.Do(ctx)
	if known.byID == nil {
		return Identity{}, ErrNoKeys
	}
	r.mu.Lock()
	r.newest = known
	r.mu.Unlock()
	identity, err := r.verify(known, token)
	if err == errUnknownKey {
		err = ErrInvalid
	}
	return identity, err
}

// spelledOnce reports whether value is spelled as its signer spells it. Base64
// has several texts for the same bytes, because the last character of a text
// can have bits to spare and Go passes over line ends. Without this, a run could
// have hundreds of identities and have an add-on ask about each.
func spelledOnce(value string) bool {
	for part := range strings.SplitSeq(value, ".") {
		bytes, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil || base64.RawURLEncoding.EncodeToString(bytes) != part {
			return false
		}
	}
	return true
}

func (r *Reader) verify(known keys, token *jwt.JSONWebToken) (Identity, error) {
	header := token.Headers[0]
	key, ok := known.byID[header.KeyID]
	if !ok {
		return Identity{}, errUnknownKey
	}
	// The key says for which algorithm it is, and the identity has no say in it.
	if key.Algorithm != header.Algorithm {
		return Identity{}, ErrInvalid
	}
	var registered jwt.Claims
	var run struct {
		Namespace    string `json:"nomad_namespace"`
		JobID        string `json:"nomad_job_id"`
		AllocationID string `json:"nomad_allocation_id"`
		Task         string `json:"nomad_task"`
		Service      string `json:"nomad_service"`
	}
	if err := token.Claims(key.Key, &registered, &run); err != nil {
		return Identity{}, ErrInvalid
	}
	if err := registered.ValidateWithLeeway(jwt.Expected{Time: time.Now()}, 0); err != nil {
		return Identity{}, ErrInvalid
	}
	if len(registered.Audience) != 1 || registered.Audience[0] != Audience ||
		run.Namespace != r.namespace || run.Task != r.task || run.Service != "" ||
		run.JobID == "" || run.AllocationID == "" {
		return Identity{}, ErrInvalid
	}
	return Identity{JobID: run.JobID, AllocationID: run.AllocationID}, nil
}

// keys are the keys with which Nomad signs. byID is nil when Nomad gave none.
type keys struct {
	asked time.Time
	byID  map[string]jose.JSONWebKey
}

// parseKeys keeps the keys that ES can use and passes over the others, such as
// one for an algorithm that it does not know: Nomad can have several. It
// returns nil when the document is no key set.
func (r *Reader) parseKeys(document []byte) map[string]jose.JSONWebKey {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(document, &set); err != nil || set.Keys == nil {
		return nil
	}
	found := map[string]jose.JSONWebKey{}
	for _, raw := range set.Keys {
		var key jose.JSONWebKey
		if err := json.Unmarshal(raw, &key); err != nil {
			continue
		}
		fits, accepted := r.algorithms[jose.SignatureAlgorithm(key.Algorithm)]
		if accepted && fits(key.Key) && key.Use == "sig" && key.KeyID != "" {
			found[key.KeyID] = key
		}
	}
	return found
}
