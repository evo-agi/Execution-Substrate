package api_test

import (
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
