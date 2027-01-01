package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"execution-substrate/es/admission"
	"execution-substrate/internal/httpx"
)

const (
	// maxLookupRequestBytes is the longest question about a run.
	maxLookupRequestBytes = 64 << 10
	// maxLookupWaitSeconds is how long an add-on may let ES hold an answer back.
	maxLookupWaitSeconds = 15
	// maxLookupsPerAddon is how many questions of one add-on ES works on at a
	// time.
	maxLookupsPerAddon = 256
)

// Addon is an optional service that may ask about the runs whose lane names it
// (.docs/system_overview/addons.md). SPIFFEID is who it is as a caller.
type Addon struct {
	Name     string
	SPIFFEID string
}

type runLookupService interface {
	LookupRun(ctx context.Context, addon string, identity string, wait time.Duration) (admission.RunLookup, *admission.Error)
}

type addonCaller struct {
	name  string
	slots chan struct{}
}

// WithAddons lets the add-ons ask service about their runs, and closes every
// other route that checks its caller to them. Without it, ES answers no
// question about a run.
func (s *Server) WithAddons(service runLookupService, addons ...Addon) *Server {
	s.lookups, s.addons = service, make(map[string]addonCaller, len(addons))
	for _, addon := range addons {
		s.addons[addon.SPIFFEID] = addonCaller{name: addon.Name, slots: make(chan struct{}, maxLookupsPerAddon)}
	}
	return s
}

// RunLookupResponse is the answer about a run. A run that is not active gets
// only the first field.
type RunLookupResponse struct {
	Active    bool         `json:"active"`
	Run       RunLookupRun `json:"run,omitzero"`
	Scope     string       `json:"scope,omitempty"`
	ExpiresAt string       `json:"expires_at,omitempty"`
}

// RunLookupRun names the run.
type RunLookupRun struct {
	ID string `json:"id"`
}

func (s *Server) handleRunLookup(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	caller, ok := s.callers.AuthenticateConnection(w, r)
	if !ok {
		return
	}
	addon, ok := s.addons[caller.ID().String()]
	if !ok {
		httpx.WriteText(w, http.StatusForbidden, "Caller not authorized for this operation")
		return
	}
	refuse := func(status int, code, message string) {
		httpx.WriteJSON(w, status, admission.ErrorResponse{Success: false, Error: message, Code: code})
	}
	select {
	case addon.slots <- struct{}{}:
		defer func() { <-addon.slots }()
	default:
		refuse(http.StatusTooManyRequests, "too_many_requests", fmt.Sprintf("%d questions of this add-on are under way: ask again when one of them has its answer", maxLookupsPerAddon))
		return
	}
	identity, wait, err := readLookupRequest(w, r)
	if err != nil {
		refuse(http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	ctx, stop, err := holdAnswer(w, r, wait)
	if err != nil {
		httpx.WriteText(w, http.StatusInternalServerError, "The answer cannot be held back")
		return
	}
	defer stop()
	run, lookupErr := s.lookups.LookupRun(ctx, addon.name, identity, wait)
	switch {
	case lookupErr != nil:
		refuse(lookupErr.Status, lookupErr.Code, lookupErr.Message)
	case !run.Active:
		httpx.WriteJSON(w, http.StatusOK, RunLookupResponse{})
	default:
		httpx.WriteJSON(w, http.StatusOK, RunLookupResponse{
			Active: true, Run: RunLookupRun{ID: run.RunID}, Scope: run.Scope,
			ExpiresAt: run.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z"),
		})
	}
}

// readLookupRequest reads the form of a question. No error repeats a part of
// it, because it holds a secret.
func readLookupRequest(w http.ResponseWriter, r *http.Request) (identity string, wait time.Duration, _ error) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		return "", 0, errors.New("the address has a query: send every field in the body")
	}
	if media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || media != "application/x-www-form-urlencoded" {
		return "", 0, errors.New("the body is no form: send it as application/x-www-form-urlencoded")
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxLookupRequestBytes))
	if err != nil {
		return "", 0, fmt.Errorf("the body cannot be read: send a form of at most %d bytes", maxLookupRequestBytes)
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return "", 0, errors.New("the form cannot be read: send token, and wait if the answer may be held back")
	}
	for field, values := range form {
		if field != "token" && field != "wait" || len(values) != 1 {
			return "", 0, errors.New("the form has a field twice or one that is not known: send token, and wait if the answer may be held back")
		}
	}
	if form.Get("token") == "" {
		return "", 0, errors.New("the form has no token: send the run identity as token")
	}
	if form.Has("wait") {
		seconds, err := strconv.Atoi(form.Get("wait"))
		if err != nil || strconv.Itoa(seconds) != form.Get("wait") || seconds < 1 || seconds > maxLookupWaitSeconds {
			return "", 0, fmt.Errorf("wait must be a whole number of seconds from 1 to %d", maxLookupWaitSeconds)
		}
		wait = time.Duration(seconds) * time.Second
	}
	return form.Get("token"), wait, nil
}

// holdAnswer gives an answer that is held back for wait that much more time than
// the server gives every other one. The returned context ends in time for an
// answer that says that there is none. Call it once the body is read.
func holdAnswer(w http.ResponseWriter, r *http.Request, wait time.Duration) (context.Context, context.CancelFunc, error) {
	if wait == 0 {
		ctx, stop := httpx.LeaveTimeToAnswer(r.Context())
		return ctx, stop, nil
	}
	connection := http.NewResponseController(w)
	// The server goes on reading, to see whether the caller leaves, and takes
	// the end of its read timeout for that.
	if err := connection.SetReadDeadline(time.Time{}); err != nil {
		return nil, nil, err
	}
	server, ok := r.Context().Value(http.ServerContextKey).(*http.Server)
	if !ok || server.WriteTimeout <= 0 {
		ctx, stop := context.WithCancel(r.Context())
		return ctx, stop, nil
	}
	if err := connection.SetWriteDeadline(time.Now().Add(wait + server.WriteTimeout)); err != nil {
		return nil, nil, err
	}
	ctx, stop := context.WithTimeout(r.Context(), wait+server.WriteTimeout-server.WriteTimeout/5)
	return ctx, stop, nil
}
