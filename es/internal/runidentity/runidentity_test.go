package runidentity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	testNamespace  = "es-submit-v1"
	testTask       = "task"
	testJob        = "exec-run-0123456789abcdef"
	testAllocation = "7a1f3c52-6d0e-4b8a-9c57-2e1d0f4b6a93"
)

var (
	nomadKey     = mustRSA(2048)
	otherKey     = mustRSA(2048)
	shortKey     = mustRSA(2047)
	curveKey     = must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	longCurveKey = must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	edwardsKey   = func() ed25519.PrivateKey { _, key, err := ed25519.GenerateKey(rand.Reader); return must(key, err) }()
)

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func mustRSA(bits int) *rsa.PrivateKey { return must(rsa.GenerateKey(rand.Reader, bits)) }

// nomadClaims are the claims that Nomad 2.1.1 writes into the identity of a
// run, with the changes of edit.
func nomadClaims(edit map[string]any) map[string]any {
	now := time.Now().Unix()
	claims := map[string]any{
		"aud": Audience, "iat": now, "nbf": now, "jti": "3a5d",
		"sub":             "global:" + testNamespace + ":" + testJob + ":execution:" + testTask + ":run",
		"nomad_namespace": testNamespace, "nomad_job_id": testJob, "nomad_allocation_id": testAllocation, "nomad_task": testTask,
	}
	for name, value := range edit {
		if value == nil {
			delete(claims, name)
			continue
		}
		claims[name] = value
	}
	return claims
}

func sign(t testing.TB, algorithm jose.SignatureAlgorithm, key any, keyID string, claims map[string]any) string {
	t.Helper()
	options := (&jose.SignerOptions{}).WithType("JWT")
	if keyID != "" {
		options = options.WithHeader("kid", keyID)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: algorithm, Key: key}, options)
	if err != nil {
		t.Fatal(err)
	}
	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func keySet(t testing.TB, keys ...any) []byte {
	t.Helper()
	document, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	return document
}

func publicKey(id string, algorithm jose.SignatureAlgorithm, key any) jose.JSONWebKey {
	return jose.JSONWebKey{KeyID: id, Algorithm: string(algorithm), Use: "sig", Key: key}
}

func readerOf(document []byte) *Reader {
	return New(testNamespace, testTask, func(context.Context) ([]byte, error) { return document, nil })
}

func TestTheIdentityOfARunIsReadAndEveryOtherValueIsRefused(t *testing.T) {
	keys := keySet(t,
		publicKey("nomad", jose.RS256, &nomadKey.PublicKey),
		publicKey("short", jose.RS256, &shortKey.PublicKey),
		publicKey("curve", jose.ES256, &curveKey.PublicKey),
		publicKey("curve-as-rsa", jose.RS256, &curveKey.PublicKey),
		publicKey("edwards", jose.EdDSA, edwardsKey.Public()),
		publicKey("rsa-for-another-algorithm", jose.PS256, &nomadKey.PublicKey),
		jose.JSONWebKey{KeyID: "for-encryption", Algorithm: "RS256", Use: "enc", Key: &nomadKey.PublicKey},
		jose.JSONWebKey{KeyID: "without-algorithm", Use: "sig", Key: &nomadKey.PublicKey},
		publicKey("", jose.RS256, &nomadKey.PublicKey),
		map[string]any{"kid": "of-the-future", "kty": "AKP", "alg": "ML-DSA-65", "use": "sig", "pub": "AAAA"},
	)
	good := sign(t, jose.RS256, nomadKey, "nomad", nomadClaims(nil))
	parts := strings.Split(good, ".")
	header := func(text string) string { return base64.RawURLEncoding.EncodeToString([]byte(text)) }
	changedClaims := base64.RawURLEncoding.EncodeToString(must(json.Marshal(nomadClaims(map[string]any{"nomad_job_id": "exec-run-ffffffffffffffff"}))))
	flipped := []byte(parts[2])
	flipped[10] ^= 1

	if identity, err := readerOf(keys).Read(t.Context(), good); err != nil || identity != (Identity{JobID: testJob, AllocationID: testAllocation}) {
		t.Fatalf("the identity that Nomad signs: %+v, %v", identity, err)
	}
	withClaims := func(edit map[string]any) string {
		return sign(t, jose.RS256, nomadKey, "nomad", nomadClaims(edit))
	}
	ago, ahead := time.Now().Add(-time.Minute).Unix(), time.Now().Add(time.Minute).Unix()
	for name, value := range map[string]string{
		"nothing":                             "",
		"text":                                "not-an-identity",
		"three empty parts":                   "..",
		"changed claims":                      parts[0] + "." + changedClaims + "." + parts[2],
		"changed signature":                   parts[0] + "." + parts[1] + "." + string(flipped),
		"no signature":                        parts[0] + "." + parts[1] + ".",
		"no algorithm":                        header(`{"alg":"none","kid":"nomad","typ":"JWT"}`) + "." + parts[1] + ".",
		"the public key as a shared secret":   sign(t, jose.HS256, keys, "nomad", nomadClaims(nil)),
		"signed by somebody else":             sign(t, jose.RS256, otherKey, "nomad", nomadClaims(nil)),
		"a key that Nomad does not have":      sign(t, jose.RS256, otherKey, "unknown", nomadClaims(nil)),
		"no key named":                        sign(t, jose.RS256, nomadKey, "", nomadClaims(nil)),
		"a longer hash":                       sign(t, jose.RS512, nomadKey, "nomad", nomadClaims(nil)),
		"an elliptic curve":                   sign(t, jose.ES256, curveKey, "curve", nomadClaims(nil)),
		"Ed25519":                             sign(t, jose.EdDSA, edwardsKey, "edwards", nomadClaims(nil)),
		"a key that is for another algorithm": sign(t, jose.RS256, nomadKey, "rsa-for-another-algorithm", nomadClaims(nil)),
		"a key that is for encryption":        sign(t, jose.RS256, nomadKey, "for-encryption", nomadClaims(nil)),
		"a key that names no algorithm":       sign(t, jose.RS256, nomadKey, "without-algorithm", nomadClaims(nil)),
		"the algorithm in lower case":         header(`{"alg":"rs256","kid":"nomad"}`) + "." + parts[1] + "." + parts[2],
		"the whole signature as JSON":         `{"protected":"` + parts[0] + `","payload":"` + parts[1] + `","signature":"` + parts[2] + `"}`,
		"two identities":                      good + " " + good,
		"a word before it":                    "Bearer " + good,
		"longer than ES reads":                withClaims(map[string]any{"extra_claims": strings.Repeat("a", MaxBytes)}),
		"for somebody else":                   withClaims(map[string]any{"aud": "vault.io"}),
		"for ES and somebody else":            withClaims(map[string]any{"aud": []string{Audience, "vault.io"}}),
		"for nobody":                          withClaims(map[string]any{"aud": nil}),
		"of another namespace":                withClaims(map[string]any{"nomad_namespace": "default"}),
		"of another task":                     withClaims(map[string]any{"nomad_task": "sidecar"}),
		"of a service":                        withClaims(map[string]any{"nomad_service": "web"}),
		"of a node":                           withClaims(map[string]any{"nomad_namespace": nil, "nomad_job_id": nil, "nomad_allocation_id": nil, "nomad_task": nil, "nomad_node_id": "n"}),
		"of no job":                           withClaims(map[string]any{"nomad_job_id": nil}),
		"of no allocation":                    withClaims(map[string]any{"nomad_allocation_id": nil}),
		"past its own end":                    withClaims(map[string]any{"exp": ago}),
		"before its own begin":                withClaims(map[string]any{"nbf": ahead}),
		"a time that is no number":            withClaims(map[string]any{"exp": "tomorrow"}),
		"a job that is no text":               withClaims(map[string]any{"nomad_job_id": 7}),
	} {
		reader := readerOf(keys)
		for _, when := range []string{"to a reader that asks for the keys", "to one that has them"} {
			identity, err := reader.Read(t.Context(), value)
			if err != ErrInvalid || identity != (Identity{}) {
				t.Errorf("%s, %s: %+v, %v; want ErrInvalid", name, when, identity, err)
			}
			if _, err := reader.Read(t.Context(), good); err != nil {
				t.Fatalf("the good identity after it: %v", err)
			}
		}
	}
	// It is the key that is too short, not the name of the algorithm.
	if signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: shortKey}, (&jose.SignerOptions{}).WithHeader("kid", "short")); err == nil {
		value := must(jwt.Signed(signer).Claims(nomadClaims(nil)).Serialize())
		if _, err := readerOf(keys).Read(t.Context(), value); err != ErrInvalid {
			t.Errorf("a key of 2047 bits: %v, want ErrInvalid", err)
		}
	}
}

// An add-on counts its questions by the text of an identity.
func TestAnIdentityHasOneSpelling(t *testing.T) {
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	keys := keySet(t, publicKey("nomad", jose.RS256, &nomadKey.PublicKey))
	spellings := [3]int{}
	// The number of bits to spare depends on the length of a part.
	for length := range 3 {
		good := sign(t, jose.RS256, nomadKey, "nomad", nomadClaims(map[string]any{"extra_claims": strings.Repeat("a", length)}))
		reader := readerOf(keys)
		if _, err := reader.Read(t.Context(), good); err != nil {
			t.Fatal(err)
		}
		for at := range 3 {
			parts := strings.Split(good, ".")
			part := parts[at]
			others := []string{part + "\n", part[:4] + "\r\n" + part[4:]}
			for _, letter := range letters {
				other := part[:len(part)-1] + string(letter)
				if other != part && bytes.Equal(must(base64.RawURLEncoding.DecodeString(other)), must(base64.RawURLEncoding.DecodeString(part))) {
					others = append(others, other)
					spellings[at]++
				}
			}
			for _, other := range others {
				parts[at] = other
				if identity, err := reader.Read(t.Context(), strings.Join(parts, ".")); err != ErrInvalid || identity != (Identity{}) {
					t.Errorf("part %d ends with %q: %+v, %v; want ErrInvalid", at, other[len(other)-4:], identity, err)
				}
			}
		}
	}
	if spellings[1] == 0 || spellings[2] == 0 {
		t.Errorf("other last characters tried: %v, want some for the claims and for the signature", spellings)
	}
}

// A signature of an algorithm that resists quantum computers is several KiB
// long, and an identity with one still has to be read.
func TestAnIdentityOfSixteenKiBIsRead(t *testing.T) {
	var keys []byte
	// Base64 has no text of every length, but two parts of it together do.
	signed := func(length int) string {
		for id := "nomad"; ; id += "d" {
			part := func(padding int) string {
				return sign(t, jose.RS256, nomadKey, id, nomadClaims(map[string]any{"extra_claims": strings.Repeat("a", padding)}))
			}
			padding := (length-len(part(0)))*3/4 - 3
			for ; len(part(padding)) < length; padding++ {
			}
			if value := part(padding); len(value) == length {
				keys = keySet(t, publicKey(id, jose.RS256, &nomadKey.PublicKey))
				return value
			}
		}
	}
	for length, want := range map[int]error{MaxBytes: nil, MaxBytes + 1: ErrInvalid} {
		value := signed(length)
		if _, err := readerOf(keys).Read(t.Context(), value); err != want {
			t.Errorf("an identity of %d bytes: %v, want %v", len(value), err, want)
		}
	}
}

func TestKeysThatCannotBeReadAreNoAnswerAboutAnIdentity(t *testing.T) {
	value := sign(t, jose.RS256, nomadKey, "nomad", nomadClaims(nil))
	for name, document := range map[string]string{
		"nothing": "", "text": "keys", "a list": "[]", "no keys field": `{"error":"x"}`, "keys is null": `{"keys":null}`, "keys is text": `{"keys":"x"}`,
	} {
		if _, err := readerOf([]byte(document)).Read(t.Context(), value); err != ErrNoKeys {
			t.Errorf("%s: %v, want ErrNoKeys", name, err)
		}
	}
	failing := New(testNamespace, testTask, func(context.Context) ([]byte, error) { return nil, errors.New("no answer") })
	if _, err := failing.Read(t.Context(), value); err != ErrNoKeys {
		t.Errorf("Nomad does not answer: %v, want ErrNoKeys", err)
	}
	// Nomad says that it has no key at all, so this one is nobody's.
	if _, err := readerOf([]byte(`{"keys":[]}`)).Read(t.Context(), value); err != ErrInvalid {
		t.Errorf("an empty key set: %v, want ErrInvalid", err)
	}
}

// changingKeys is Nomad's key set, which the test changes.
type changingKeys struct {
	document atomic.Pointer[[]byte]
	asked    atomic.Int64
}

func (k *changingKeys) set(document []byte) { k.document.Store(&document) }

func (k *changingKeys) fetch(context.Context) ([]byte, error) {
	k.asked.Add(1)
	if document := k.document.Load(); document != nil {
		return *document, nil
	}
	return nil, errors.New("no answer")
}

func TestANewKeyCountsAtOnceAndAGivenUpOneForAMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first := sign(t, jose.RS256, nomadKey, "first", nomadClaims(nil))
		second := sign(t, jose.RS256, otherKey, "second", nomadClaims(nil))
		var nomad changingKeys
		reader := New(testNamespace, testTask, nomad.fetch)
		read := func(when, value string, want error, wantAsked int64) {
			t.Helper()
			if _, err := reader.Read(t.Context(), value); err != want {
				t.Errorf("%s: %v, want %v", when, err, want)
			}
			if asked := nomad.asked.Load(); asked != wantAsked {
				t.Errorf("%s: Nomad was asked %d times, want %d", when, asked, wantAsked)
			}
		}
		read("no keys yet", first, ErrNoKeys, 1)
		nomad.set(keySet(t, publicKey("first", jose.RS256, &nomadKey.PublicKey)))
		read("the first key", first, nil, 2)
		read("again", first, nil, 2)
		read("before the second key is there", second, ErrInvalid, 3)
		nomad.set(keySet(t, publicKey("first", jose.RS256, &nomadKey.PublicKey), publicKey("second", jose.RS256, &otherKey.PublicKey)))
		read("the second key", second, nil, 4)
		read("the first key beside it", first, nil, 4)

		nomad.set(keySet(t, publicKey("second", jose.RS256, &otherKey.PublicKey)))
		time.Sleep(keysMaxAge - time.Second)
		read("a given-up key within the minute", first, nil, 4)
		time.Sleep(time.Second)
		read("a given-up key after it", first, ErrInvalid, 5)
		read("the key that is left", second, nil, 5)
		time.Sleep(keysMaxAge)
		nomad.document.Store(nil)
		read("old keys, and Nomad is silent", second, ErrNoKeys, 6)
	})
}

// Whoever can reach an add-on can make it ask about made-up identities.
func TestMadeUpIdentitiesDoNotFloodNomad(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var nomad changingKeys
		nomad.set(keySet(t, publicKey("nomad", jose.RS256, &nomadKey.PublicKey)))
		reader := New(testNamespace, testTask, nomad.fetch)
		good := sign(t, jose.RS256, nomadKey, "nomad", nomadClaims(nil))
		made := make([]string, 200)
		for i := range made {
			made[i] = sign(t, jose.RS256, otherKey, fmt.Sprintf("made-up-%d", i), nomadClaims(nil))
		}
		began := time.Now()
		for round := 0; round < 10; round++ {
			answers := make(chan error, len(made))
			for _, value := range made {
				go func() { _, err := reader.Read(t.Context(), value); answers <- err }()
			}
			for range made {
				if err := <-answers; err != ErrInvalid {
					t.Fatalf("a made-up identity: %v", err)
				}
			}
			asked := nomad.asked.Load()
			if _, err := reader.Read(t.Context(), good); err != nil || nomad.asked.Load() != asked {
				t.Fatalf("a good identity meanwhile: %v, Nomad asked %d times", err, nomad.asked.Load()-asked)
			}
		}
		if asked, most := nomad.asked.Load(), int64(time.Since(began)/(250*time.Millisecond))+2; asked > most {
			t.Fatalf("2,000 made-up identities in %v made ES ask Nomad %d times, want at most %d", time.Since(began), asked, most)
		}
	})
}

func TestACallerWhoLeavesGetsNoAnswerFromTheKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		reader := New(testNamespace, testTask, func(context.Context) ([]byte, error) {
			<-release
			return keySet(t, publicKey("nomad", jose.RS256, &nomadKey.PublicKey)), nil
		})
		value := sign(t, jose.RS256, nomadKey, "nomad", nomadClaims(nil))
		first := make(chan error, 1)
		go func() { _, err := reader.Read(t.Context(), value); first <- err }()
		synctest.Wait()
		// The second one joins the check after that of the first.
		waiting := make(chan error, 1)
		go func() { _, err := reader.Read(t.Context(), value); waiting <- err }()
		synctest.Wait()
		ctx, leave := context.WithCancel(t.Context())
		leave()
		if _, err := reader.Read(ctx, value); err != ErrNoKeys {
			t.Errorf("the caller who left: %v, want ErrNoKeys", err)
		}
		close(release)
		if err := <-first; err != nil {
			t.Errorf("the first caller: %v", err)
		}
		if err := <-waiting; err != nil {
			t.Errorf("the second caller: %v", err)
		}
	})
}

// Both are promises: whoever writes a run's job names the audience
// (.docs/execution_lifecycle/contracts.md, section 10A), and an add-on knows how
// long an identity may be (.docs/system_overview/addons.md, section 5).
func TestTheAudienceAndTheLengthOfTheContract(t *testing.T) {
	if Audience != "execution-substrate.run-lookup" || MaxBytes != 16384 {
		t.Errorf("audience %q, %d bytes", Audience, MaxBytes)
	}
}

// A new algorithm is one more entry of the list, and from then on an identity is
// checked with the algorithm of its key and not with the one that it names.
func TestANewAlgorithmIsOneMoreEntry(t *testing.T) {
	document := keySet(t,
		publicKey("nomad", jose.RS256, &nomadKey.PublicKey), publicKey("curve", jose.ES384, &longCurveKey.PublicKey), publicKey("pss", jose.PS256, &otherKey.PublicKey),
	)
	for name, tc := range map[string]struct {
		value    string
		want     error // of the reader as it is
		wantMore error // of one whose list has two entries more
	}{
		"the present algorithm":                    {sign(t, jose.RS256, nomadKey, "nomad", nomadClaims(nil)), nil, nil},
		"a new one":                                {sign(t, jose.ES384, longCurveKey, "curve", nomadClaims(nil)), ErrInvalid, nil},
		"a new one with the same kind of key":      {sign(t, jose.PS256, otherKey, "pss", nomadClaims(nil)), ErrInvalid, nil},
		"the present one with a key for a new one": {sign(t, jose.RS256, otherKey, "pss", nomadClaims(nil)), ErrInvalid, ErrInvalid},
		"a new one with a key for the present one": {sign(t, jose.PS256, nomadKey, "nomad", nomadClaims(nil)), ErrInvalid, ErrInvalid},
	} {
		if _, err := readerOf(document).Read(t.Context(), tc.value); err != tc.want {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
		more := readerOf(document)
		more.algorithms[jose.ES384] = func(key any) bool { _, ok := key.(*ecdsa.PublicKey); return ok }
		more.algorithms[jose.PS256] = more.algorithms[jose.RS256]
		if _, err := more.Read(t.Context(), tc.value); err != tc.wantMore {
			t.Errorf("%s, once the list has it: %v, want %v", name, err, tc.wantMore)
		}
	}
}
