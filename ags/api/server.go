package api

import (
	"context"
	"net/http"

	"execution-substrate/ags/publish"
	"execution-substrate/internal/callerallowlist"
	"execution-substrate/internal/callerauth"
	"execution-substrate/internal/httpx"
	"execution-substrate/internal/observability"
	"execution-substrate/internal/sharedcheck"
)

const serviceName = "artifact-governance"

type publishingService interface {
	Health(ctx context.Context) publish.HealthSnapshot
	Publish(ctx context.Context, caller publish.CallerIdentity, req publish.PublishRequest) (publish.PublishResult, *publish.Error)
}

type Server struct {
	service             publishingService
	callers             callerauth.Authenticator
	allowedPathPrefixes []string
	isStarted           func() bool
	// health is what GET /health finds out about what a publish needs.
	health *sharedcheck.Check[publish.HealthSnapshot]
}

// NewServer returns the server. namespaceIssuers are the caller namespace
// issuer bindings from security.namespace_issuers (see
// callerauth.Authenticator.WithNamespaceIssuers).
func NewServer(service publishingService, bootstrapIssuerCN string, allowedPathPrefixes []string, isStarted func() bool, namespaceIssuers ...callerauth.NamespaceIssuer) *Server {
	return &Server{
		service:             service,
		callers:             callerauth.NewAuthenticator(bootstrapIssuerCN).WithNamespaceIssuers(namespaceIssuers...),
		allowedPathPrefixes: append([]string(nil), allowedPathPrefixes...),
		isStarted:           isStarted,
		health: sharedcheck.New(func(ctx context.Context) publish.HealthSnapshot {
			ctx, stop := httpx.LeaveTimeToAnswer(ctx)
			defer stop()
			return service.Health(ctx)
		}),
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("POST /v1/artifacts:publish", s.handlePublish)
	return observability.WrapHandler(serviceName, httpx.WithAnswerDeadline(mux))
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	started := false
	if s.isStarted != nil {
		started = s.isStarted()
	}

	snapshot := s.health.Do(r.Context())
	ready := started && snapshot.SignerReady && snapshot.ArtifactRegistryHealthy
	status := "unhealthy"
	if ready {
		status = "healthy"
	}

	httpx.WriteJSON(w, http.StatusOK, HealthResponse{
		Status:  status,
		Ready:   ready,
		Service: serviceName,
		AdditionalProperties: HealthAdditionalProperties{
			Dependencies: HealthDependencies{
				ArtifactRegistry: label(snapshot.ArtifactRegistryHealthy, "healthy", "unhealthy"),
			},
			Readiness: HealthReadiness{
				ServerStarted: label(started, "started", "not_started"),
				Signer:        label(snapshot.SignerReady, "ready", "unavailable"),
			},
		},
	})
}

func (s *Server) handlePublish(w http.ResponseWriter, r *http.Request) {
	authenticated, ok := s.callers.Authenticate(w, r)
	if !ok {
		return
	}
	caller := publish.CallerIdentity{
		Path:     authenticated.ID().Path(),
		SPIFFEID: authenticated.ID().String(),
	}
	if !callerallowlist.MatchesAny(authenticated.ID(), s.allowedPathPrefixes) {
		httpx.WriteText(w, http.StatusForbidden, "Caller not authorized for this operation")
		return
	}

	body, limitErr := httpx.LimitBody(w, r, publish.MaxRequestBytes)
	var request publish.PublishRequest
	var decodeErr *publish.Error
	if limitErr != nil {
		decodeErr = publish.RequestTooLarge()
	} else {
		request, decodeErr = publish.DecodeRequest(body)
	}
	if decodeErr != nil {
		httpx.WriteJSON(w, decodeErr.Status, ErrorResponse{
			Success: false,
			Error:   decodeErr.Message,
			Code:    decodeErr.Code,
		})
		return
	}

	result, err := s.service.Publish(r.Context(), caller, request)
	if err != nil {
		httpx.WriteJSON(w, err.Status, ErrorResponse{
			Success: false,
			Error:   err.Message,
			Code:    err.Code,
		})
		return
	}

	httpx.WriteJSON(w, http.StatusOK, result)
}

func label(ok bool, healthy string, unhealthy string) string {
	if ok {
		return healthy
	}
	return unhealthy
}
