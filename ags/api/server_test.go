package api_test

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"testing"

	"execution-substrate/ags/api"
	"execution-substrate/internal/callerauth"
	"execution-substrate/internal/callerauth/callerauthtest"
)

// NewServer keeps its own copy of the allowed prefixes: changing the slice
// handed to it does not change which callers it allows.
func TestAGSNewServerCopiesAllowedPrefixes(t *testing.T) {
	prefixes := []string{"operator/local"}
	publisher := &recordingPublisher{}
	server := api.NewServer(publisher, testBootstrapIssuer, prefixes, func() bool { return true })
	prefixes[0] = "service/control-plane"
	state := callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID("operator/local")))
	response := callerauthtest.Serve(t, server.Handler(), http.MethodPost, "/v1/artifacts:publish", "{}", state)
	if response.Code != http.StatusOK || publisher.count() != 1 {
		t.Fatalf("caller of the original prefix answered %d %q with %d publish call(s)", response.Code, response.Body.String(), publisher.count())
	}
}

// NewServer gives the caller authenticator the namespace issuer bindings it
// receives: a caller path in a bound namespace needs the bound CA.
func TestAGSPublishAppliesNamespaceIssuerBindings(t *testing.T) {
	bound := callerauthtest.IssueCredential(t, callerauthtest.RuntimeIssuer, callerauthtest.LeafProfile{}, callerauthtest.SPIFFEID("user/alice"))
	sum := sha256.Sum256(bound.CA.Raw)
	issuer, err := callerauth.ParseNamespaceIssuer("user", hex.EncodeToString(sum[:]))
	if err != nil {
		t.Fatal(err)
	}
	chainState := func(credential *callerauthtest.Credential) *tls.ConnectionState {
		return &tls.ConnectionState{
			HandshakeComplete: true,
			PeerCertificates:  []*x509.Certificate{credential.Leaf, credential.CA},
			VerifiedChains:    [][]*x509.Certificate{{credential.Leaf, credential.CA}},
		}
	}
	publisher := &recordingPublisher{}
	server := api.NewServer(publisher, testBootstrapIssuer, []string{"user/alice"}, func() bool { return true }, issuer)

	response := callerauthtest.Serve(t, server.Handler(), http.MethodPost, "/v1/artifacts:publish", "{}", chainState(bound))
	if response.Code != http.StatusOK || publisher.count() != 1 {
		t.Fatalf("caller issued by the bound CA: %d %q", response.Code, response.Body.String())
	}
	other := callerauthtest.IssueCredential(t, callerauthtest.RuntimeIssuer, callerauthtest.LeafProfile{}, callerauthtest.SPIFFEID("user/alice"))
	response = callerauthtest.Serve(t, server.Handler(), http.MethodPost, "/v1/artifacts:publish", "{}", chainState(other))
	if response.Code != http.StatusUnauthorized || response.Body.String() != callerauthtest.UnauthenticatedBody || publisher.count() != 1 {
		t.Fatalf("caller issued by another CA: %d %q with %d publish call(s)", response.Code, response.Body.String(), publisher.count())
	}
}
