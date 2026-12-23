package api_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"execution-substrate/egs/api"
	"execution-substrate/egs/contract"
	"execution-substrate/internal/callerauth/callerauthtest"
)

// TestEGSNoncedTrustModelRouteMatchesTheContractPath pins the server's route
// literal to contract.NoncedTrustModelPath. The server registers a literal
// while the clients read the contract constant, so only a request on the
// constant's path proves the two still name the same route. The answer must
// hold a trust_model object, which the v1 route's answer does not: both routes
// answer this request 200 after one signer call.
func TestEGSNoncedTrustModelRouteMatchesTheContractPath(t *testing.T) {
	signer := &countingSigner{}
	server := api.NewServer(contract.RuntimeTrustPolicy{}, contract.PublicationMetadata{UpdateRevision: 1}, signer, testBootstrapIssuer, func() bool { return true })
	state := callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID("service/execution")))
	response := callerauthtest.Serve(t, server.Handler(), http.MethodGet, contract.NoncedTrustModelPath+"?nonce="+testNonce, "", state)
	if response.Code != http.StatusOK || signer.count() != 1 || !strings.Contains(response.Body.String(), `"trust_model":`) {
		t.Fatalf("the server's route and contract.NoncedTrustModelPath differ: a client requested GET %s and the server answered %d %q with %d signer call(s)", contract.NoncedTrustModelPath, response.Code, response.Body.String(), signer.count())
	}
}

// The v2 trust model route answers 400, before signing, unless the raw query
// is exactly the nonce parameter and one nonce in its canonical spelling: no
// missing or empty parameter, no other or repeated parameter, no escaped
// character, and no invalid or non-canonical nonce.
func TestEGSNoncedTrustModelRefusesAnyQueryOtherThanOneCanonicalNonce(t *testing.T) {
	signer := &countingSigner{}
	server := api.NewServer(contract.RuntimeTrustPolicy{}, contract.PublicationMetadata{UpdateRevision: 1}, signer, testBootstrapIssuer, func() bool { return true })
	state := callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID("service/execution")))
	valid := contract.NoncedTrustModelNonceParameter + "=" + testNonce
	prefix := contract.NoncedTrustModelPath
	for _, target := range []string{
		prefix,
		prefix + "?" + testNonce,
		prefix + "?nonce=",
		prefix + "?" + valid + "&extra=1",
		prefix + "?extra=1&" + valid,
		prefix + "?" + valid + "&" + valid,
		prefix + "?nonce=%41" + testNonce[1:],
		prefix + "?non%63e=" + testNonce,
		prefix + "?nonce=" + testNonce + "A",
		prefix + "?nonce=" + testNonce[:len(testNonce)-1],
		prefix + "?nonce=" + testNonce[:len(testNonce)-1] + "!",
		prefix + "?" + valid[:len(valid)-1] + "9",
	} {
		before := signer.count()
		response := callerauthtest.Serve(t, server.Handler(), http.MethodGet, target, "", state)
		var got api.ErrorResponse
		if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
			t.Fatalf("%s: answer %q: %v", target, response.Body.String(), err)
		}
		want := api.ErrorResponse{Error: "the request needs exactly one query parameter, nonce: 32 random bytes in unpadded base64url"}
		if response.Code != http.StatusBadRequest || got != want {
			t.Errorf("%s: answered %d %+v, want 400 %+v", target, response.Code, got, want)
		}
		if signer.count() != before {
			t.Errorf("%s: reached the signer %d time(s)", target, signer.count()-before)
		}
	}
}
