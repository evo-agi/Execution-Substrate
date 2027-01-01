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

// Checks is what MAGS needs to serve a new run on any of its scopes. It is ready
// only while each of them is true.
type Checks struct {
	IsStarted func() bool
	HasKeys   func(context.Context) bool
	HasRoom   func() bool // for the ledger of one more run
	HasPrices func() bool
}

// Server answers GET /health, and nothing else. Whoever has a certificate that
// the server's TLS settings accept may ask.
type Server struct {
	scopes []Scope
	checks Checks
}

func NewServer(scopes []Scope, checks Checks) *Server {
	return &Server{scopes: scopes, checks: checks}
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
	started, keys, room, prices := s.checks.IsStarted(), s.checks.HasKeys(ctx), s.checks.HasRoom(), s.checks.HasPrices()

	response := HealthResponse{Status: "unhealthy", Service: ServiceName}
	if started && keys && room && prices {
		response.Status, response.Ready = "healthy", true
	}
	response.AdditionalProperties.Readiness = HealthReadiness{
		ServerStarted: started, VendorKeys: readyOrNot(keys), SpendRecords: readyOrNot(room), ModelPrices: readyOrNot(prices),
	}
	for _, scope := range s.scopes {
		response.AdditionalProperties.Scopes = append(response.AdditionalProperties.Scopes, HealthScope{
			Name: scope.Name, RefusedRunIdentities: scope.RefusedRunIdentities(),
		})
	}
	httpx.WriteJSON(w, http.StatusOK, response)
}

func readyOrNot(is bool) string {
	if is {
		return "ready"
	}
	return "unavailable"
}
