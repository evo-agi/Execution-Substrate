// Package api is where ES tells MAGS about its runs. Runs cannot reach it.
package api

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"time"

	"execution-substrate/es/contract"
	"execution-substrate/internal/callerauth"
	"execution-substrate/internal/httpx"
	"execution-substrate/internal/observability"
	"execution-substrate/addons/mags/modelaccess"
	"execution-substrate/addons/mags/modelapi"
	"execution-substrate/addons/mags/spend"
	"execution-substrate/addons/mags/vendorkeys"
)

const serviceName = "model-access-governance"

// executionCaller is ES, the only caller that may store an allowance.
const executionCaller = "service/execution"

// Lane is a lane and what its door has refused.
type Lane struct {
	Name          string
	RefusedTokens func() int64
}

type Server struct {
	store     *spend.Store
	keys      *vendorkeys.Store
	lanes     []Lane
	now       func() time.Time
	callers   callerauth.Authenticator
	isStarted func() bool
}

func NewServer(store *spend.Store, keys *vendorkeys.Store, lanes []Lane, now func() time.Time, bootstrapIssuerCN string, isStarted func() bool) *Server {
	return &Server{
		store: store, keys: keys, lanes: lanes, now: now,
		callers: callerauth.NewAuthenticator(bootstrapIssuerCN), isStarted: isStarted,
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("PUT /v1/allowances/{run_id}", s.handleStoreAllowance)
	return observability.WrapHandler(serviceName, mux)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	response := HealthResponse{Status: "unhealthy", Service: serviceName}
	if s.isStarted() {
		response.Status, response.Ready = "healthy", true
	}
	for _, lane := range s.lanes {
		response.AdditionalProperties.Lanes = append(response.AdditionalProperties.Lanes, HealthLane{
			Name: lane.Name, RefusedRunTokens: lane.RefusedTokens(),
		})
	}
	httpx.WriteJSON(w, http.StatusOK, response)
}

// handleStoreAllowance stores the allowance of a run before the run starts. It
// answers 201 when it is new and 200 when the same one is already there, so
// ES can send it again after a lost answer.
func (s *Server) handleStoreAllowance(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.callers.Authenticate(w, r)
	if !ok {
		return
	}
	if caller.ID().Path() != executionCaller {
		httpx.WriteText(w, http.StatusForbidden, "Caller not authorized for this operation")
		return
	}
	body, err := httpx.ReadBody(w, r, contract.MaxAllowanceBytes)
	if httpx.BodyTooLarge(err) {
		answer(w, http.StatusRequestEntityTooLarge, fmt.Errorf("the allowance is longer than %d bytes: shorten door_settings", contract.MaxAllowanceBytes))
		return
	}
	if err != nil {
		answer(w, http.StatusBadRequest, errors.New("the body did not arrive whole: send it again"))
		return
	}
	allowance, endsAt, err := contract.DecodeAllowance(body)
	if err != nil {
		answer(w, http.StatusBadRequest, err)
		return
	}
	if r.PathValue("run_id") != allowance.Run.ID {
		answer(w, http.StatusBadRequest, errors.New("the path names another run than the allowance: use the run.id of the allowance"))
		return
	}
	// What was accepted once stays accepted: this check is for a new allowance
	// only, and its answer changes with the time.
	var unfit error
	created, err := s.store.Put(allowance, func() error {
		unfit = s.checkNew(allowance, endsAt)
		return unfit
	})
	switch {
	case unfit != nil:
		answer(w, http.StatusBadRequest, unfit)
	case errors.Is(err, spend.ErrDiffers):
		answer(w, http.StatusConflict, errors.New("this run already has another allowance, and an allowance never changes: start a new run"))
	case errors.Is(err, spend.ErrFull):
		answer(w, http.StatusServiceUnavailable, errors.New("the ledgers could pass state.max_bytes: remove folders of ended runs from state.dir, or raise the limit"))
	case err != nil:
		log.Printf("mags: store the allowance of %s: %v", allowance.Run.ID, err)
		answer(w, http.StatusServiceUnavailable, errors.New("the allowance cannot be stored: see the log of MAGS"))
	case created:
		w.WriteHeader(http.StatusCreated)
	default:
		w.WriteHeader(http.StatusOK)
	}
}

// checkNew refuses an allowance under which every request would be refused,
// or that lasts too long.
func (s *Server) checkNew(allowance contract.Allowance, endsAt time.Time) error {
	now := s.now()
	if !endsAt.After(now) {
		return fmt.Errorf("ends_at %s has passed: give a later time", allowance.EndsAt)
	}
	if endsAt.After(now.Add(contract.MaxAllowanceTime)) {
		return fmt.Errorf("ends_at %s is more than %d days away: give an earlier time", allowance.EndsAt, contract.MaxAllowanceTime/(24*time.Hour))
	}
	if !slices.ContainsFunc(s.lanes, func(lane Lane) bool { return lane.Name == allowance.Lane }) {
		return fmt.Errorf("MAGS has no lane %q: add it to lanes in the config of MAGS", allowance.Lane)
	}
	access, err := modelaccess.Parse(allowance.DoorSettings)
	if err != nil {
		return err
	}
	for _, api := range access.ModelAPIs {
		if !slices.Contains(modelapi.Known, api.API) {
			return fmt.Errorf("MAGS does not know the model API %q: use one of %q", api.API, modelapi.Known)
		}
		for _, model := range api.Models {
			if _, err := modelapi.PriceOf(api.API, model, now); err != nil {
				return err
			}
		}
		if _, err := s.keys.Read(api.API, api.KeyName); err != nil {
			if vendorkeys.Missing(err) {
				return fmt.Errorf("MAGS has no key %q for %s: import it with mags key import", api.KeyName, api.API)
			}
			log.Printf("mags: the vendor key %s/%s is unavailable: %v", api.API, api.KeyName, err)
			return fmt.Errorf("MAGS cannot use the key %q for %s: import it again with mags key import", api.KeyName, api.API)
		}
	}
	return nil
}

func answer(w http.ResponseWriter, status int, err error) {
	httpx.WriteJSON(w, status, ErrorResponse{Error: err.Error()})
}
