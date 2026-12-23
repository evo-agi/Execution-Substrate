package api_test

import (
	"net/http"
	"strings"
	"testing"

	"execution-substrate/egs/api"
	"execution-substrate/egs/contract"
	"execution-substrate/internal/callerauth/callerauthtest"
)

// TestEGSNoncedTrustModelRouteMatchesTheContractPath checks that GET
// contract.NoncedTrustModelPath with a valid nonce answers 200 after one
// signer call and its body contains a trust_model object. The server
// registers a path literal while clients read the contract constant, so a
// request on the constant's path checks that the two name the same route.
func TestEGSNoncedTrustModelRouteMatchesTheContractPath(t *testing.T) {
	signer := &countingSigner{}
	server := api.NewServer(contract.RuntimeTrustPolicy{}, contract.PublicationMetadata{UpdateRevision: 1}, signer, testBootstrapIssuer, func() bool { return true })
	state := callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID("service/execution")))
	response := callerauthtest.Serve(t, server.Handler(), http.MethodGet, contract.NoncedTrustModelPath+"?nonce="+testNonce, "", state)
	if response.Code != http.StatusOK || signer.count() != 1 || !strings.Contains(response.Body.String(), `"trust_model":`) {
		t.Fatalf("the server's route and contract.NoncedTrustModelPath differ: a client requested GET %s and the server answered %d %q with %d signer call(s)", contract.NoncedTrustModelPath, response.Code, response.Body.String(), signer.count())
	}
}
