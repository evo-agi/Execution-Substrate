package admission

// ES's own v2 trust model fetch, unchanged, against EGS's real HTTP handler
// (egs/api) instead of a test double. Every other ES test EGS is written in
// this package, with ES's own copy of EGS's answer type and a hand copy of
// EGS's query rule, so it checks ES only against itself. This test ties
// both halves of the wire contract (.docs/system_overview/contracts.md,
// section 8) to EGS's code: the raw query ES sends and the field names of
// the answer ES decodes. Check 03 of PR #109 (C03-1) found the answer half
// unpinned. The imports of egs/api and egs/sign are listed in
// layoutCrossServiceExceptions (service_layout_test.go).

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	egsapi "execution-substrate/egs/api"
	egscontract "execution-substrate/egs/contract"
	egssign "execution-substrate/egs/sign"
	"execution-substrate/internal/callerauth/callerauthtest"
	"execution-substrate/internal/secretstore/secretstoretest"
)

func TestOperationalNoncedTrustModelFetchAgainstTheRealEGSHandler(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	const keyID = "egs-real-handler"
	store := secretstoretest.NewMemory()
	store.PutSigningKey("egs-signing-1", private)
	signer, err := egssign.NewStoreSigner(store, keyID, "egs-signing-1", public)
	if err != nil {
		t.Fatal(err)
	}
	trust := egscontract.RuntimeTrustPolicy{
		SignerPolicy:   egscontract.SignerPolicy{AllowedSigners: []string{"signer-b", "signer-a"}},
		ArtifactPolicy: egscontract.ArtifactPolicy{RevokedArtifacts: []string{"sha256:" + strings.Repeat("c", 64)}},
	}
	const sequence = 9
	handler := egsapi.NewServer(trust, egscontract.PublicationMetadata{Version: "v", UpdateRevision: sequence}, signer,
		"bootstrap-ca", func() bool { return true }).Handler()
	// The caller's mTLS identity, as EGS's own handler tests present it.
	caller := callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer,
		callerauthtest.SPIFFEID("service/execution")))
	var mu sync.Mutex
	var queries []string
	s := &Service{trustModelVerifier: &ed25519Verifier{algorithm: "ed25519", keyID: keyID, publicKey: public}}
	s.egsClient = newResolvedPlanDependencyClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		queries = append(queries, r.URL.RawQuery)
		mu.Unlock()
		r.TLS = caller
		handler.ServeHTTP(w, r)
	}))
	s.egsClient.client.Timeout = 5 * time.Second
	// A nonce holds '-' or '_' with probability about 0.74, so 64 fetches
	// show a respelling of those characters too.
	const fetches = 64
	for i := range fetches {
		lists, got, err := s.fetchVerifiedNoncedTrustModel(context.Background())
		if err != nil || got != sequence || !reflect.DeepEqual(lists, trust.Normalized()) {
			t.Fatalf("fetch %d against the real EGS handler: sequence=%d err=%v lists=%+v", i, got, err, lists)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	seen := map[string]bool{}
	for _, query := range queries {
		seen[query] = true
	}
	if len(queries) != fetches || len(seen) != fetches {
		t.Fatalf("control: %d requests with %d distinct queries, want %d fresh nonces", len(queries), len(seen), fetches)
	}
}

// trustPolicyWithV2AnswerAt pads the allowed signers of trust so that the
// real EGS handler's v2 answer body is target bytes long.
func trustPolicyWithV2AnswerAt(t *testing.T, trust egscontract.RuntimeTrustPolicy,
	publication egscontract.PublicationMetadata, keyID string, target int64) egscontract.RuntimeTrustPolicy {
	t.Helper()
	padded := trust
	padded.SignerPolicy.AllowedSigners = append(append([]string(nil), trust.SignerPolicy.AllowedSigners...), "x")
	padded.SignerPolicy.RevokedSigners = append([]string(nil), trust.SignerPolicy.RevokedSigners...)
	padded.ArtifactPolicy.RevokedArtifacts = append([]string(nil), trust.ArtifactPolicy.RevokedArtifacts...)
	_, baseBytes := egscontract.TrustModelResponseLengths(padded, publication, keyID)
	if target <= baseBytes {
		t.Fatalf("target %d is not above the %d-byte base answer", target, baseBytes)
	}
	filler := strings.Repeat("x", int(target-baseBytes)+1)
	padded.SignerPolicy.AllowedSigners[len(padded.SignerPolicy.AllowedSigners)-1] = filler
	_, gotBytes := egscontract.TrustModelResponseLengths(padded, publication, keyID)
	if gotBytes != target {
		t.Fatalf("measured v2 answer is %d bytes, want %d", gotBytes, target)
	}
	return padded
}

// ES reads a v2 trust model answer exactly at MaxTrustModelResponseBytes and
// refuses one a byte longer from the same stand-in, before its signature is
// checked, as the size limit rather than an earlier refusal.
func TestFetchVerifiedNoncedTrustModelResponseLimit(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	const keyID = "egs-real-handler"
	store := secretstoretest.NewMemory()
	store.PutSigningKey("egs-signing-1", private)
	signer, err := egssign.NewStoreSigner(store, keyID, "egs-signing-1", public)
	if err != nil {
		t.Fatal(err)
	}
	publication := egscontract.PublicationMetadata{Version: "v", UpdateRevision: 9}
	base := egscontract.RuntimeTrustPolicy{
		SignerPolicy: egscontract.SignerPolicy{
			AllowedSigners: []string{"signer-b", "signer-a"},
			RevokedSigners: []string{"signer-old"},
		},
		ArtifactPolicy: egscontract.ArtifactPolicy{
			RevokedArtifacts: []string{"sha256:" + strings.Repeat("c", 64)},
		},
	}
	caller := callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer,
		callerauthtest.SPIFFEID("service/execution")))
	newService := func(trust egscontract.RuntimeTrustPolicy) *Service {
		handler := egsapi.NewServer(trust, publication, signer, "bootstrap-ca",
			func() bool { return true }).Handler()
		s := &Service{trustModelVerifier: &ed25519Verifier{algorithm: "ed25519", keyID: keyID, publicKey: public}}
		s.egsClient = newResolvedPlanDependencyClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.TLS = caller
			handler.ServeHTTP(w, r)
		}))
		s.egsClient.client.Timeout = 60 * time.Second
		return s
	}

	atLimit := trustPolicyWithV2AnswerAt(t, base, publication, keyID, egscontract.MaxTrustModelResponseBytes)
	lists, sequence, err := newService(atLimit).fetchVerifiedNoncedTrustModel(context.Background())
	if err != nil || sequence != int64(publication.UpdateRevision) || !reflect.DeepEqual(lists, atLimit.Normalized()) {
		t.Fatalf("answer exactly at the limit: sequence=%d err=%v lists=%+v", sequence, err, lists)
	}

	overLimit := trustPolicyWithV2AnswerAt(t, base, publication, keyID, egscontract.MaxTrustModelResponseBytes+1)
	_, _, err = newService(overLimit).fetchVerifiedNoncedTrustModel(context.Background())
	if err == nil {
		t.Fatal("answer one byte over the limit was accepted")
	}
	t.Logf("fetch refused one byte over the limit: %v", err)
	want := "decode trust model v2: response body exceeds configured limit"
	if err.Error() != want {
		t.Fatalf("answer one byte over the limit: %v, want %q", err, want)
	}
}

// The stated revocation load, built with the longest names es/config takes
// for signer key IDs and publisher principals, is answered by the real EGS
// handler and read by ES.
func TestTrustModelReadsTheStatedRevocationLoad(t *testing.T) {
	revokedArtifacts := make([]string, 0, 1000)
	for index := range 1000 {
		revokedArtifacts = append(revokedArtifacts, fmt.Sprintf("sha256:%064x", index))
	}
	revokedSigners := make([]string, 0, 200)
	allowedSigners := make([]string, 0, 202)
	for index := range 200 {
		revokedSigners = append(revokedSigners, fmt.Sprintf("s%0255d", index))
		allowedSigners = append(allowedSigners, fmt.Sprintf("p%0255d", index))
	}
	allowedSigners = append(allowedSigners, "ags-key-1", "ags-0123456789abcdef")
	trust := egscontract.RuntimeTrustPolicy{
		SignerPolicy: egscontract.SignerPolicy{
			AllowedSigners: allowedSigners,
			RevokedSigners: revokedSigners,
		},
		ArtifactPolicy: egscontract.ArtifactPolicy{RevokedArtifacts: revokedArtifacts},
	}
	publication := egscontract.PublicationMetadata{Version: "v1", UpdateRevision: 1}
	const keyID = "egs-real-handler"
	v1Bytes, v2Bytes := egscontract.TrustModelResponseLengths(trust, publication, keyID)
	if length := max(v1Bytes, v2Bytes); length > egscontract.MaxTrustModelResponseBytes*3/4 {
		t.Fatalf("the stated load measures %d bytes, over three quarters of the %d-byte limit", length, egscontract.MaxTrustModelResponseBytes)
	}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	store := secretstoretest.NewMemory()
	store.PutSigningKey("egs-signing-1", private)
	signer, err := egssign.NewStoreSigner(store, keyID, "egs-signing-1", public)
	if err != nil {
		t.Fatal(err)
	}
	handler := egsapi.NewServer(trust, publication, signer, "bootstrap-ca", func() bool { return true }).Handler()
	caller := callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer,
		callerauthtest.SPIFFEID("service/execution")))
	s := &Service{trustModelVerifier: &ed25519Verifier{algorithm: "ed25519", keyID: keyID, publicKey: public}}
	s.egsClient = newResolvedPlanDependencyClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.TLS = caller
		handler.ServeHTTP(w, r)
	}))
	s.egsClient.client.Timeout = 60 * time.Second
	lists, sequence, err := s.fetchVerifiedNoncedTrustModel(context.Background())
	if err != nil || sequence != int64(publication.UpdateRevision) || !reflect.DeepEqual(lists, trust.Normalized()) {
		t.Fatalf("the stated load: sequence=%d err=%v lists=%d signers, %d revoked signers, %d revoked artifacts",
			sequence, err, len(lists.SignerPolicy.AllowedSigners), len(lists.SignerPolicy.RevokedSigners), len(lists.ArtifactPolicy.RevokedArtifacts))
	}
}
