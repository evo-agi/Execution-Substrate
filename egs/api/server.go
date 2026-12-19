package api

import (
	"net/http"
	"strings"

	"execution-substrate/egs/contract"
	"execution-substrate/egs/sign"
	"execution-substrate/internal/callerauth"
	"execution-substrate/internal/httpx"
	"execution-substrate/internal/observability"
)

const serviceName = "execution-governance"

type Server struct {
	runtimeTrust contract.RuntimeTrustPolicy
	publication  contract.PublicationMetadata
	signer       sign.Signer
	callers      callerauth.Authenticator
	isStarted    func() bool
}

func NewServer(
	runtimeTrust contract.RuntimeTrustPolicy,
	publication contract.PublicationMetadata,
	signer sign.Signer,
	bootstrapIssuerCN string,
	isStarted func() bool,
) *Server {
	return &Server{
		runtimeTrust: runtimeTrust.Normalized(),
		publication:  publication.Normalized(),
		signer:       signer,
		callers:      callerauth.NewAuthenticator(bootstrapIssuerCN),
		isStarted:    isStarted,
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("GET /v1/trust-model", s.handleTrustModel)
	mux.HandleFunc("GET "+contract.NoncedTrustModelPath, s.handleNoncedTrustModel)
	return observability.WrapHandler(serviceName, mux)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	_ = r

	started := false
	if s.isStarted != nil {
		started = s.isStarted()
	}
	signerReady := s.signer != nil
	trustModelReady := s.runtimeTrust.Validate() == nil
	ready := started && signerReady && trustModelReady

	status := "unhealthy"
	if ready {
		status = "healthy"
	}

	httpx.WriteJSON(w, http.StatusOK, HealthResponse{
		Status:  status,
		Ready:   ready,
		Service: serviceName,
		AdditionalProperties: HealthAdditionalProperties{
			Readiness: HealthReadiness{
				Signer:     readinessLabel(signerReady, "initialized", "missing"),
				TrustModel: readinessLabel(trustModelReady, "loaded", "missing"),
			},
		},
	})
}

func (s *Server) handleTrustModel(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.callers.Authenticate(w, r)
	if !ok {
		return
	}
	if !authorizedTrustModelCaller(caller.ID().Path()) {
		httpx.WriteText(w, http.StatusForbidden, "Caller not authorized for this operation")
		return
	}

	result, err := s.signer.Sign(s.runtimeTrust)
	if err != nil {
		httpx.WriteJSON(w, http.StatusInternalServerError, ErrorResponse{
			Error: "failed to sign trust model",
		})
		return
	}

	httpx.WriteJSON(w, http.StatusOK, SignedRuntimeTrustResponse{
		RuntimeTrust:  result.RuntimeTrust,
		Algorithm:     result.Algorithm,
		KeyID:         result.KeyID,
		PayloadDigest: result.PayloadDigest,
		Signature:     result.Signature,
		Publication:   s.publication,
	})
}

// handleNoncedTrustModel answers one request of a caller with a v2 trust model
// that signs the trust lists, the publication's sequence and the caller's
// nonce together. It authorizes exactly as handleTrustModel does.
func (s *Server) handleNoncedTrustModel(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.callers.Authenticate(w, r)
	if !ok {
		return
	}
	if !authorizedTrustModelCaller(caller.ID().Path()) {
		httpx.WriteText(w, http.StatusForbidden, "Caller not authorized for this operation")
		return
	}
	nonce, ok := noncedTrustModelNonce(r)
	if !ok {
		httpx.WriteJSON(w, http.StatusBadRequest, ErrorResponse{
			Error: "the request needs exactly one query parameter, nonce: 32 random bytes in unpadded base64url",
		})
		return
	}
	result, err := s.signer.SignNoncedTrustModel(contract.NoncedTrustModel{
		Format:       contract.NoncedTrustModelFormat,
		Nonce:        nonce,
		RuntimeTrust: s.runtimeTrust,
		Sequence:     int64(s.publication.UpdateRevision),
	})
	if err != nil {
		httpx.WriteJSON(w, http.StatusInternalServerError, ErrorResponse{
			Error: "failed to sign trust model",
		})
		return
	}
	httpx.WriteJSON(w, http.StatusOK, SignedNoncedTrustModelResponse{
		TrustModel: result.TrustModel,
		Algorithm:  result.Algorithm,
		KeyID:      result.KeyID,
		Signature:  result.Signature,
	})
}

// noncedTrustModelNonce returns the request's nonce when the raw query is
// exactly "nonce=" and a valid nonce. The query is compared before anything
// decodes it: a nonce is unpadded base64url, whose characters need no
// escaping, so this is the one spelling of a query that holds the nonce
// parameter once and nothing else. An escaped character, an empty or second
// parameter and a repeated nonce are refused.
func noncedTrustModelNonce(r *http.Request) (string, bool) {
	nonce, ok := strings.CutPrefix(r.URL.RawQuery, contract.NoncedTrustModelNonceParameter+"=")
	if !ok || !contract.ValidNoncedTrustModelNonce(nonce) {
		return "", false
	}
	return nonce, true
}

func authorizedTrustModelCaller(callerPath string) bool {
	switch callerPath {
	case "service/execution", "operator/local":
		return true
	default:
		return false
	}
}

func readinessLabel(ok bool, readyValue string, notReadyValue string) string {
	if ok {
		return readyValue
	}
	return notReadyValue
}
