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
