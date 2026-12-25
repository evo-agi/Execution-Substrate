package api

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"

	"execution-substrate/egs/contract"
	"execution-substrate/egs/sign"
	"execution-substrate/internal/callerauth"
	"execution-substrate/internal/httpx"
	"execution-substrate/internal/observability"
	"execution-substrate/internal/secretstore"
	"execution-substrate/internal/sharedcheck"
)

// ServiceName is what the log lines and GET /health call EGS.
const ServiceName = "execution-governance"

type Server struct {
	runtimeTrust contract.RuntimeTrustPolicy
	publication  contract.PublicationMetadata
	signer       sign.Signer
	callers      callerauth.Authenticator
	isStarted    func() bool
	// signerReady is what GET /health finds out about the signer.
	signerReady *sharedcheck.Check[bool]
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
		signerReady: sharedcheck.New(func(ctx context.Context) bool {
			ctx, stop := httpx.LeaveTimeToAnswer(ctx)
			defer stop()
			return signer.Check(ctx) == nil
		}),
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("GET /v1/trust-model", s.handleTrustModel)
	mux.HandleFunc("GET /v2/trust-model", s.handleNoncedTrustModel)
	return observability.WrapHandler(ServiceName, httpx.WithAnswerDeadline(mux))
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	started := false
	if s.isStarted != nil {
		started = s.isStarted()
	}
	signerReady := s.signerReady.Do(r.Context())
	trustModelReady := s.runtimeTrust.Validate() == nil
	ready := started && signerReady && trustModelReady

	status := "unhealthy"
	if ready {
		status = "healthy"
	}

	httpx.WriteJSON(w, http.StatusOK, HealthResponse{
		Status:  status,
		Ready:   ready,
		Service: ServiceName,
		AdditionalProperties: HealthAdditionalProperties{
			Readiness: HealthReadiness{
				Signer:     readinessLabel(signerReady, "ready", "unavailable"),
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

	ctx, stop := httpx.LeaveTimeToAnswer(r.Context())
	defer stop()
	result, err := s.signer.Sign(ctx, s.runtimeTrust)
	if err != nil {
		signingFailed(w, r, err)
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
	ctx, stop := httpx.LeaveTimeToAnswer(r.Context())
	defer stop()
	result, err := s.signer.SignNoncedTrustModel(ctx, contract.NoncedTrustModel{
		Format:       contract.NoncedTrustModelFormat,
		Nonce:        nonce,
		RuntimeTrust: s.runtimeTrust,
		Sequence:     int64(s.publication.UpdateRevision),
	})
	if err != nil {
		signingFailed(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, SignedNoncedTrustModelResponse{
		TrustModel: result.TrustModel,
		Algorithm:  result.Algorithm,
		KeyID:      result.KeyID,
		Signature:  result.Signature,
	})
}

// signingFailed answers a request for a trust model that EGS could not sign.
// The answer says whether another try can work, and nothing about the secret
// store: the reason goes into EGS's log, as one signing_failure event with
// the request's trace ID.
func signingFailed(w http.ResponseWriter, r *http.Request, err error) {
	event := signingFailureEvent{Event: "signing_failure", Service: ServiceName, Dependency: "secret-store", Error: err.Error()}
	if trace, ok := observability.TraceContextFromContext(r.Context()); ok {
		event.TraceID, event.RequestID = trace.TraceID, trace.RequestID
	}
	if line, marshalErr := json.Marshal(event); marshalErr == nil {
		log.Print(string(line))
	}
	if errors.Is(err, secretstore.ErrUnavailable) {
		httpx.WriteJSON(w, http.StatusServiceUnavailable, ErrorResponse{
			Error: "EGS got no signature, because the secret store is not available; ask again once it is",
		})
		return
	}
	httpx.WriteJSON(w, http.StatusInternalServerError, ErrorResponse{
		Error: "EGS cannot sign the trust model; its operator finds the reason in the signing_failure line of EGS's log",
	})
}

// signingFailureEvent is the log line signingFailed writes.
type signingFailureEvent struct {
	Event      string `json:"event"`
	TraceID    string `json:"trace_id,omitempty"`
	RequestID  string `json:"request_id,omitempty"`
	Service    string `json:"service"`
	Dependency string `json:"dependency"`
	Error      string `json:"error"`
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
