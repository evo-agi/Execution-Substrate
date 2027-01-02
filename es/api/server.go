package api

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"execution-substrate/es/admission"
	"execution-substrate/internal/callerallowlist"
	"execution-substrate/internal/callerauth"
	"execution-substrate/internal/httpx"
	"execution-substrate/internal/observability"
	"execution-substrate/internal/sharedcheck"
)

const serviceName = "execution"

type preparationService interface {
	Health(ctx context.Context) admission.HealthSnapshot
	ProducerContract(ctx context.Context) admission.ProducerContractDeclaration
	Prepare(ctx context.Context, req admission.PrepareRequest) (admission.PrepareResult, *admission.Error)
	Submit(ctx context.Context, req admission.PrepareRequest) (admission.SubmitResult, *admission.Error)
	RefuseRequest(ctx context.Context, operation string, refusal *admission.Error) *admission.Error
	Status(ctx context.Context, runID string) (admission.ExecutionStatusResult, *admission.Error)
	Logs(ctx context.Context, runID string) (admission.ExecutionLogsResult, *admission.Error)
	LogsAllowingIncomplete(ctx context.Context, runID string) (admission.ExecutionLogsResult, *admission.Error)
	Result(ctx context.Context, runID string) (admission.ExecutionResultBundle, *admission.Error)
	ResultAllowingIncomplete(ctx context.Context, runID string) (admission.ExecutionResultBundle, *admission.Error)
	Cancel(ctx context.Context, runID string) (admission.ExecutionCancelResult, *admission.Error)
}

const (
	headerOutcomeSource             = admission.OutcomeHeaderSource
	headerOutcomeObservation        = admission.OutcomeHeaderObservation
	headerOutcomeAccessClass        = admission.OutcomeHeaderAccessClass
	headerProviderTerminalObserved  = admission.OutcomeHeaderProviderTerminalObserved
	headerLifecycleProjectionSource = admission.OutcomeHeaderLifecycleProjectionSource
	headerLifecycleProjectionRev    = admission.OutcomeHeaderLifecycleProjectionRev
)

type Server struct {
	service             preparationService
	callers             callerauth.Authenticator
	allowedPathPrefixes []string
	isStarted           func() bool
	// health is what GET /health finds out about what an admission needs.
	health *sharedcheck.Check[admission.HealthSnapshot]
	// lookups answers the questions of addons, which are kept by their SPIFFE
	// IDs (WithAddons).
	lookups runLookupService
	addons  map[string]addonCaller
}

// NewServer returns the server. namespaceIssuers are the caller namespace
// issuer bindings from security.namespace_issuers (see
// callerauth.Authenticator.WithNamespaceIssuers).
func NewServer(service preparationService, bootstrapIssuerCN string, allowedPathPrefixes []string, isStarted func() bool, namespaceIssuers ...callerauth.NamespaceIssuer) *Server {
	return &Server{
		service:             service,
		callers:             callerauth.NewAuthenticator(bootstrapIssuerCN).WithNamespaceIssuers(namespaceIssuers...),
		allowedPathPrefixes: append([]string(nil), allowedPathPrefixes...),
		isStarted:           isStarted,
		health: sharedcheck.New(func(ctx context.Context) admission.HealthSnapshot {
			ctx, stop := httpx.LeaveTimeToAnswer(ctx)
			defer stop()
			return service.Health(ctx)
		}),
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("GET /v1/executions:contract", s.handleProducerContract)
	// TODO: /v1/executions:prepare is a bounded milestone surface for the
	// 		 admission/preparation slice. It is not yet a permanent long-term public
	// 		 execution API and must not accumulate run IDs, scheduler metadata, or
	// 		 proto-execution state.
	mux.HandleFunc("POST /v1/executions:prepare", s.handlePrepare)

	// TODO: /v1/executions:submit is the minimal real execution surface for the
	// 		 first Nomad/Docker slice. It is intentionally async-only and returns a
	// 		 bounded submission receipt, not a durable execution lifecycle API.
	mux.HandleFunc("POST /v1/executions:submit", s.handleSubmit)

	mux.HandleFunc("POST /v1/executions:lookup", s.handleRunLookup)

	mux.HandleFunc("GET /v1/executions/", s.handleLifecycleGet)
	mux.HandleFunc("POST /v1/executions/", s.handleLifecyclePost)
	return observability.WrapHandler(serviceName, httpx.WithAnswerDeadline(mux))
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	started := false
	if s.isStarted != nil {
		started = s.isStarted()
	}

	snapshot := s.health.Do(r.Context())
	ready := started && snapshot.TrustModelLoaded && snapshot.ArtifactRegistryHealthy && snapshot.DecisionRecordAvailable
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
				ServerStarted:  label(started, "started", "not_started"),
				TrustModel:     label(snapshot.TrustModelLoaded, "loaded", "missing"),
				DecisionRecord: label(snapshot.DecisionRecordAvailable, "available", "unavailable"),
			},
		},
	})
}

func (s *Server) handleProducerContract(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeExecutionCaller(w, r) {
		return
	}

	httpx.WriteJSON(w, http.StatusOK, s.service.ProducerContract(r.Context()))
}

func (s *Server) handlePrepare(w http.ResponseWriter, r *http.Request) {
	ctx, request, ok := s.decodeAuthorizedExecutionRequest(w, r, admission.OperationPrepare)
	if !ok {
		return
	}

	result, err := s.service.Prepare(ctx, request)
	if err != nil {
		httpx.WriteJSON(w, err.Status, admission.ErrorResponse{
			Success: false,
			Error:   err.Message,
			Code:    err.Code,
		})
		return
	}

	httpx.WriteJSON(w, http.StatusOK, result)
}

func (s *Server) handleSubmit(w http.ResponseWriter, r *http.Request) {
	submitCtx, stop := submitContext(r)
	defer stop()
	ctx, request, ok := s.decodeAuthorizedExecutionRequest(w, r.WithContext(submitCtx), admission.OperationSubmit)
	if !ok {
		return
	}

	result, err := s.service.Submit(ctx, request)
	if err != nil {
		httpx.WriteJSON(w, err.Status, admission.ErrorResponse{
			Success: false,
			Error:   err.Message,
			Code:    err.Code,
		})
		return
	}

	httpx.WriteJSON(w, http.StatusAccepted, result)
}

// submitContext returns the context of a Submit, which must not start a run
// once its caller can no longer get the answer. Besides when the caller leaves,
// it ends when the caller sends more on the connection, after which Go's HTTP
// server no longer notices that the caller leaves, and at four fifths of the
// server's write timeout, after which the server closes the connection without
// an answer. A write timeout of zero sets no limit, as in net/http. Call it
// before r's body is read.
func submitContext(r *http.Request) (context.Context, context.CancelFunc) {
	ctx, stop := callerauth.UntilMoreData(r)
	server, ok := r.Context().Value(http.ServerContextKey).(*http.Server)
	if !ok || server.WriteTimeout <= 0 {
		return ctx, stop
	}
	ctx, cancel := context.WithTimeout(ctx, server.WriteTimeout-server.WriteTimeout/5)
	return ctx, func() {
		cancel()
		stop()
	}
}

func (s *Server) handleLifecycleGet(w http.ResponseWriter, r *http.Request) {
	ctx, ok := s.authorizedLifecycleContext(w, r)
	if !ok {
		return
	}

	runID, action, ok := parseLifecycleRequest(r.URL.Path)
	if !ok || (action != "status" && action != "logs" && action != "result") {
		http.NotFound(w, r)
		return
	}

	switch action {
	case "status":
		result, err := s.service.Status(ctx, runID)
		if err != nil {
			httpx.WriteJSON(w, err.Status, admission.ErrorResponse{
				Success: false,
				Error:   err.Message,
				Code:    err.Code,
			})
			return
		}
		httpx.WriteJSON(w, http.StatusOK, result)
	case "logs":
		allowIncomplete, queryErr := allowIncompleteFromQuery(r.URL.RawQuery)
		if queryErr != nil {
			httpx.WriteJSON(w, http.StatusBadRequest, admission.ErrorResponse{
				Success: false,
				Error:   queryErr.Error(),
				Code:    "invalid_request",
			})
			return
		}
		fetchLogs := s.service.Logs
		if allowIncomplete {
			fetchLogs = s.service.LogsAllowingIncomplete
		}
		result, err := fetchLogs(ctx, runID)
		if err != nil {
			httpx.WriteJSON(w, err.Status, admission.ErrorResponse{
				Success: false,
				Error:   err.Message,
				Code:    err.Code,
			})
			return
		}
		w.Header().Set("Content-Type", admission.LogsMediaType)
		writeOutcomeEvidenceHeaders(w.Header(), result.OutcomeEvidence)
		w.Header().Set(admission.LogsHeaderComplete, strconv.FormatBool(result.Complete))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(result.Payload)
	case "result":
		allowIncomplete, queryErr := allowIncompleteFromQuery(r.URL.RawQuery)
		if queryErr != nil {
			httpx.WriteJSON(w, http.StatusBadRequest, admission.ErrorResponse{
				Success: false,
				Error:   queryErr.Error(),
				Code:    "invalid_request",
			})
			return
		}
		fetchResult := s.service.Result
		if allowIncomplete {
			fetchResult = s.service.ResultAllowingIncomplete
		}
		bundle, err := fetchResult(ctx, runID)
		if err != nil {
			httpx.WriteJSON(w, err.Status, admission.ErrorResponse{
				Success: false,
				Error:   err.Message,
				Code:    err.Code,
			})
			return
		}
		w.Header().Set("Content-Type", bundle.MediaType)
		writeOutcomeEvidenceHeaders(w.Header(), bundle.OutcomeEvidence)
		w.Header().Set(admission.ResultHeaderWorkloadEnd, string(bundle.WorkloadEnd))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bundle.Payload)
	}
}

// queryAllowIncomplete is the query parameter of a request that also takes an
// incomplete log or result (contracts.md sections 8 and 9).
const queryAllowIncomplete = "allow_incomplete"

// allowIncompleteFromQuery reads queryAllowIncomplete. "true" is its only
// value: a misspelled one must not look like a request for a complete log or
// result.
// url.ParseQuery leaves out each part that it cannot read, which could be this
// parameter, so ES refuses the whole query then.
func allowIncompleteFromQuery(rawQuery string) (bool, error) {
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return false, fmt.Errorf("the query cannot be read: give %s=true, or no query", queryAllowIncomplete)
	}
	values, given := query[queryAllowIncomplete]
	if !given {
		return false, nil
	}
	if len(values) != 1 || values[0] != "true" {
		return false, fmt.Errorf("%s must be given once, as %s=true, or left out", queryAllowIncomplete, queryAllowIncomplete)
	}
	return true, nil
}

func writeOutcomeEvidenceHeaders(header http.Header, evidence admission.ExecutionOutcomeEvidence) {
	if strings.TrimSpace(evidence.Source) != "" {
		header.Set(headerOutcomeSource, evidence.Source)
	}
	if strings.TrimSpace(evidence.Observation) != "" {
		header.Set(headerOutcomeObservation, evidence.Observation)
	}
	if strings.TrimSpace(evidence.AccessClass) != "" {
		header.Set(headerOutcomeAccessClass, evidence.AccessClass)
	}
	if evidence.ProviderTerminalObserved != nil {
		header.Set(headerProviderTerminalObserved, strconv.FormatBool(*evidence.ProviderTerminalObserved))
	}
	if evidence.LifecycleProjection != nil {
		if strings.TrimSpace(evidence.LifecycleProjection.Source) != "" {
			header.Set(headerLifecycleProjectionSource, evidence.LifecycleProjection.Source)
		}
		if strings.TrimSpace(evidence.LifecycleProjection.Revision) != "" {
			header.Set(headerLifecycleProjectionRev, evidence.LifecycleProjection.Revision)
		}
	}
}

func (s *Server) handleLifecyclePost(w http.ResponseWriter, r *http.Request) {
	ctx, ok := s.authorizedLifecycleContext(w, r)
	if !ok {
		return
	}

	runID, action, ok := parseLifecycleRequest(r.URL.Path)
	if !ok || action != "cancel" {
		http.NotFound(w, r)
		return
	}

	result, err := s.service.Cancel(ctx, runID)
	if err != nil {
		httpx.WriteJSON(w, err.Status, admission.ErrorResponse{
			Success: false,
			Error:   err.Message,
			Code:    err.Code,
		})
		return
	}

	httpx.WriteJSON(w, http.StatusOK, result)
}

// decodeAuthorizedExecutionRequest authorizes the caller and decodes the
// request. The returned context carries the caller the connection
// authenticated, which ES admission matches workload grants on: the caller
// identity comes from the mTLS connection only, never from the body. It also
// carries the body's digest for the record of admission decisions. A body that
// ES cannot read as a request is a refusal of operation, and goes into that
// record as one; a caller that ES does not serve gets no entry there.
func (s *Server) decodeAuthorizedExecutionRequest(w http.ResponseWriter, r *http.Request, operation string) (context.Context, admission.PrepareRequest, bool) {
	caller, ok := s.authorizedExecutionCaller(w, r)
	if !ok {
		return nil, admission.PrepareRequest{}, false
	}
	ctx := admission.WithAuthenticatedCaller(r.Context(), caller)

	var request admission.PrepareRequest
	body, err := httpx.ReadBody(w, r, admission.MaxRunRequestBytes)
	if err == nil {
		ctx = admission.WithRequestBody(ctx, body)
		err = httpx.DecodeStrictJSON(bytes.NewReader(body), &request)
	}
	if err == nil {
		return ctx, request, true
	}
	refusal := &admission.Error{
		Status:  http.StatusBadRequest,
		Code:    "invalid_request",
		Message: "invalid request body",
	}
	if httpx.BodyTooLarge(err) {
		refusal = &admission.Error{
			Status:  http.StatusRequestEntityTooLarge,
			Code:    "request_too_large",
			Message: fmt.Sprintf("the run request is longer than the %d bytes ES reads of one; pass large inputs in the artifact payload or a mount, not in argv, env or annotations", admission.MaxRunRequestBytes),
		}
	}
	refusal = s.service.RefuseRequest(ctx, operation, refusal)
	httpx.WriteJSON(w, refusal.Status, admission.ErrorResponse{
		Success: false,
		Error:   refusal.Message,
		Code:    refusal.Code,
	})
	return nil, admission.PrepareRequest{}, false
}

// authorizedLifecycleContext authorizes the caller of a status, logs,
// result or cancel request and returns the request context carrying that
// caller, so ES admission answers only the run's submitter (contracts section
// 4, run submitter). Like decodeAuthorizedExecutionRequest, it takes the
// caller from the mTLS connection only.
func (s *Server) authorizedLifecycleContext(w http.ResponseWriter, r *http.Request) (context.Context, bool) {
	caller, ok := s.authorizedExecutionCaller(w, r)
	if !ok {
		return nil, false
	}
	return admission.WithAuthenticatedCaller(r.Context(), caller), true
}

func (s *Server) authorizeExecutionCaller(w http.ResponseWriter, r *http.Request) bool {
	_, ok := s.authorizedExecutionCaller(w, r)
	return ok
}

// authorizedExecutionCaller authenticates the caller from the TLS connection
// the request arrived on, which ES's server accepts through
// callerauth.NewListener and hands callerauth through its ConnContext hook
// (es/app), and checks it against the allowlist. An add-on faces runs, so it is
// refused even when the allowlist admits it.
func (s *Server) authorizedExecutionCaller(w http.ResponseWriter, r *http.Request) (callerauth.ConnectionCaller, bool) {
	caller, ok := s.callers.AuthenticateConnection(w, r)
	if !ok {
		return callerauth.ConnectionCaller{}, false
	}
	_, isAddon := s.addons[caller.ID().String()]
	if isAddon || !callerallowlist.MatchesAny(caller.ID(), s.allowedPathPrefixes) {
		httpx.WriteText(w, http.StatusForbidden, "Caller not authorized for this operation")
		return callerauth.ConnectionCaller{}, false
	}
	return caller, true
}

func parseLifecycleRequest(requestPath string) (runID string, action string, ok bool) {
	const prefix = "/v1/executions/"
	if !strings.HasPrefix(requestPath, prefix) {
		return "", "", false
	}

	trimmed := strings.TrimPrefix(requestPath, prefix)
	switch {
	case strings.HasSuffix(trimmed, "/status"):
		runID = strings.TrimSuffix(trimmed, "/status")
		action = "status"
	case strings.HasSuffix(trimmed, "/logs"):
		runID = strings.TrimSuffix(trimmed, "/logs")
		action = "logs"
	case strings.HasSuffix(trimmed, "/result"):
		runID = strings.TrimSuffix(trimmed, "/result")
		action = "result"
	case strings.HasSuffix(trimmed, ":cancel"):
		runID = strings.TrimSuffix(trimmed, ":cancel")
		action = "cancel"
	default:
		return "", "", false
	}

	if runID == "" || strings.Contains(runID, "/") {
		return "", "", false
	}
	return runID, action, true
}

func label(ok bool, healthy string, unhealthy string) string {
	if ok {
		return healthy
	}
	return unhealthy
}
