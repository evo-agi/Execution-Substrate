package api_test

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"execution-substrate/egs/api"
	"execution-substrate/egs/contract"
	"execution-substrate/egs/sign"
	"execution-substrate/internal/callerauth/callerauthtest"
)

const testBootstrapIssuer = "bootstrap-ca"

type countingSigner struct {
	mu           sync.Mutex
	calls        int
	lastTrust    contract.RuntimeTrustPolicy
	lastNonced   contract.NoncedTrustModel
	signResult   sign.Result
	signErr      error
	noncedResult sign.NoncedTrustModelResult
	noncedErr    error
	checkErr     error
}

func (s *countingSigner) Check(context.Context) error { return s.checkErr }

func (s *countingSigner) Sign(_ context.Context, trust contract.RuntimeTrustPolicy) (sign.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	s.lastTrust = trust
	return s.signResult, s.signErr
}

func (s *countingSigner) SignNoncedTrustModel(_ context.Context, model contract.NoncedTrustModel) (sign.NoncedTrustModelResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	s.lastNonced = model
	return s.noncedResult, s.noncedErr
}

func (s *countingSigner) Algorithm() string { return "test" }
func (s *countingSigner) KeyID() string     { return "test" }

func (s *countingSigner) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func TestEGSTrustModelAppliesTheSharedCallerAuthenticationRule(t *testing.T) {
	signer := &countingSigner{}
	server := api.NewServer(contract.RuntimeTrustPolicy{}, contract.PublicationMetadata{}, signer, testBootstrapIssuer, func() bool { return true })
	for _, path := range []string{"service/execution", "operator/local"} {
		callerauthtest.CheckRoute(t, server.Handler(), callerauthtest.Route{
			Name:        "trust_model_as_" + map[string]string{"service/execution": "execution", "operator/local": "operator"}[path],
			Method:      http.MethodGet,
			Target:      "/v1/trust-model",
			AllowedPath: path,
		}, testBootstrapIssuer, signer.count)
	}
}

// The v2 trust model route authenticates and authorizes exactly as the v1
// route does (.docs/system_overview/contracts.md, section 8).
func TestEGSNoncedTrustModelAppliesTheSharedCallerAuthenticationRule(t *testing.T) {
	signer := &countingSigner{}
	server := api.NewServer(contract.RuntimeTrustPolicy{}, contract.PublicationMetadata{UpdateRevision: 1}, signer, testBootstrapIssuer, func() bool { return true })
	for _, path := range []string{"service/execution", "operator/local"} {
		callerauthtest.CheckRoute(t, server.Handler(), callerauthtest.Route{
			Name:        "trust_model_v2_as_" + map[string]string{"service/execution": "execution", "operator/local": "operator"}[path],
			Method:      http.MethodGet,
			Target:      contract.NoncedTrustModelPath + "?nonce=" + testNonce,
			AllowedPath: path,
		}, testBootstrapIssuer, signer.count)
	}
	before := signer.count()
	for _, path := range []string{"operator", "service/execution/sub", "service/deployment"} {
		state := callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID(path)))
		response := callerauthtest.Serve(t, server.Handler(), http.MethodGet, contract.NoncedTrustModelPath+"?nonce="+testNonce, "", state)
		if response.Code != http.StatusForbidden || response.Body.String() != "Caller not authorized for this operation" {
			t.Errorf("%s: %d %q", path, response.Code, response.Body.String())
		}
	}
	if signer.count() != before {
		t.Fatalf("unauthorized callers reached the signer %d times", signer.count()-before)
	}
}

// testNonce is a nonce in its one spelling: 32 bytes in unpadded base64url.
const testNonce = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"

func TestEGSAuthorizationStaysLocalAfterAuthentication(t *testing.T) {
	signer := &countingSigner{}
	server := api.NewServer(contract.RuntimeTrustPolicy{}, contract.PublicationMetadata{}, signer, testBootstrapIssuer, func() bool { return true })
	for _, path := range []string{"operator", "service/execution/sub", "service/deployment"} {
		state := callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID(path)))
		response := callerauthtest.Serve(t, server.Handler(), http.MethodGet, "/v1/trust-model", "", state)
		if response.Code != http.StatusForbidden || response.Body.String() != "Caller not authorized for this operation" {
			t.Errorf("%s: %d %q", path, response.Code, response.Body.String())
		}
	}
	if signer.count() != 0 {
		t.Fatalf("unauthorized callers reached the signer %d times", signer.count())
	}
}
