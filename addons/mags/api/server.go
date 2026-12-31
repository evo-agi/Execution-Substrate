// Package api is where others ask MAGS whether it is ready. Runs cannot reach
// it.
package api

import (
	"context"
	"net/http"

	"execution-substrate/internal/httpx"
	"execution-substrate/internal/observability"
)

// ServiceName is the name of MAGS in its answers and logs.
const ServiceName = "model-access-governance"

// Scope is a scope and what its door has refused.
type Scope struct {
	Name                 string
	RefusedRunIdentities func() int64
}

// Server answers GET /health, and nothing else. Whoever has a certificate that
// the server's TLS settings accept may ask.
type Server struct {
	scopes    []Scope
	keysReady func(context.Context) bool
	isStarted func() bool
}

func NewServer(scopes []Scope, keysReady func(context.Context) bool, isStarted func() bool) *Server {
	return &Server{scopes: scopes, keysReady: keysReady, isStarted: isStarted}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.handleHealth)
	return observability.WrapHandler(ServiceName, httpx.WithAnswerDeadline(mux))
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	// The next caller gets what this one finds out, so a caller that hangs up
	// must not end the look at the keys.
	ctx, stop := httpx.LeaveTimeToAnswer(context.WithoutCancel(r.Context()))
	defer stop()
	started, keys := s.isStarted(), s.keysReady(ctx)

	response := HealthResponse{Status: "unhealthy", Service: ServiceName}
	if started && keys {
		response.Status, response.Ready = "healthy", true
	}
	response.AdditionalProperties.Readiness = HealthReadiness{ServerStarted: started, VendorKeys: "unavailable"}
	if keys {
		response.AdditionalProperties.Readiness.VendorKeys = "ready"
	}
	for _, scope := range s.scopes {
		response.AdditionalProperties.Scopes = append(response.AdditionalProperties.Scopes, HealthScope{
			Name: scope.Name, RefusedRunIdentities: scope.RefusedRunIdentities(),
		})
	}
	httpx.WriteJSON(w, http.StatusOK, response)
}
