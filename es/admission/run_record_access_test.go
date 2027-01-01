package admission

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"execution-substrate/es/controlstate"
	"execution-substrate/internal/httpx"
)

const (
	accessRunID        = "run-0123456789abcdef"
	accessUnknownRunID = "run-0000000000000000"
	accessKeptResult   = "kept result for run record access"
	accessLogLine      = "log line\n"
)

var accessDefaultNomadCounts = map[string]int{"status": 2, "logs": 3, "cancel": 2, "result": 0}

type accessHandoffCall struct {
	runID      string
	handoff    controlstate.RunHandoff
	contextErr error
}

type accessRunRecords struct {
	mu         sync.Mutex
	records    map[string]controlstate.RunRecord
	readErrors map[string]error
	setErrors  map[string]error
	beforeSet  func()
	admitCalls int
	runCalls   []string
	runCtxErrs []error
	setCalls   []accessHandoffCall
}

func newAccessRunRecords() *accessRunRecords {
	return &accessRunRecords{
		records:    map[string]controlstate.RunRecord{},
		readErrors: map[string]error{},
		setErrors:  map[string]error{},
	}
}

func (r *accessRunRecords) put(record controlstate.RunRecord) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records[record.RunID] = record
}

func (r *accessRunRecords) failRead(runID string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.readErrors[runID] = err
}

func (r *accessRunRecords) failSetHandoff(runID string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.setErrors[runID] = err
}

func (r *accessRunRecords) AdmitRun(
	context.Context,
	controlstate.Decision,
	controlstate.RunOpening,
) (controlstate.StoredDecision, controlstate.DecisionRoom, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.admitCalls++
	return controlstate.StoredDecision{}, controlstate.DecisionRoom{}, errors.New("AdmitRun is not used by run record access")
}

func (r *accessRunRecords) SetHandoff(ctx context.Context, runID string, handoff controlstate.RunHandoff) error {
	if r.beforeSet != nil {
		r.beforeSet()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.setCalls = append(r.setCalls, accessHandoffCall{runID: runID, handoff: handoff, contextErr: ctx.Err()})
	if err := r.setErrors[runID]; err != nil {
		return err
	}
	record, ok := r.records[runID]
	if !ok {
		return controlstate.ErrNoRunRecord
	}
	record.Handoff = handoff
	r.records[runID] = record
	return nil
}

func (r *accessRunRecords) Run(ctx context.Context, runID string) (controlstate.RunRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.runCalls = append(r.runCalls, runID)
	r.runCtxErrs = append(r.runCtxErrs, ctx.Err())
	record := r.records[runID]
	if err := r.readErrors[runID]; err != nil {
		return record, err
	}
	if _, ok := r.records[runID]; !ok {
		return controlstate.RunRecord{}, controlstate.ErrNoRunRecord
	}
	return record, nil
}

func (r *accessRunRecords) snapshot() (admitCalls int, runCalls []string, runCtxErrs []error, setCalls []accessHandoffCall) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.admitCalls, append([]string(nil), r.runCalls...),
		append([]error(nil), r.runCtxErrs...), append([]accessHandoffCall(nil), r.setCalls...)
}

func (r *accessRunRecords) stored(runID string) (controlstate.RunRecord, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	record, ok := r.records[runID]
	return record, ok
}

type accessNomad struct {
	mu           sync.Mutex
	requests     []string
	jobMode      string
	jobSubmitter string
	presentRunID string
	// jobBody writes what Nomad answers after the status 200 for the job of
	// presentRunID, in the place of the job.
	jobBody func(http.ResponseWriter, *http.Request)
}

func newAccessNomad() *accessNomad {
	return &accessNomad{jobSubmitter: testGrantCaller, presentRunID: accessRunID}
}

func (n *accessNomad) snapshot() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.requests...)
}

func (n *accessNomad) resetRequests() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.requests = nil
}

func (n *accessNomad) servesJob(runID string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.jobMode != "" {
		return false
	}
	return n.presentRunID == "" || n.presentRunID == runID
}

func (n *accessNomad) client(t *testing.T) *nomadClient {
	t.Helper()
	return newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		n.requests = append(n.requests, r.Method+" "+r.URL.Path)
		mode := n.jobMode
		submitter := n.jobSubmitter
		presentRunID := n.presentRunID
		jobBody := n.jobBody
		n.mu.Unlock()
		jobPathPrefix := "/v1/job/exec-"
		jobIDPrefix := "/v1/job/"
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, jobPathPrefix) &&
			strings.HasSuffix(r.URL.Path, "/allocations"):
			switch mode {
			case "absent":
				http.Error(w, "job not found", http.StatusNotFound)
				return
			case "down":
				http.Error(w, "nomad down", http.StatusServiceUnavailable)
				return
			case "close":
				panic(http.ErrAbortHandler)
			}
			_, _ = w.Write([]byte(`[{"ID":"alloc-access","ClientStatus":"running","ModifyIndex":3,` +
				`"TaskStates":{"task":{"State":"running"}}}]`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, jobPathPrefix):
			switch mode {
			case "absent":
				http.Error(w, "job not found", http.StatusNotFound)
			case "down":
				http.Error(w, "nomad down", http.StatusServiceUnavailable)
			case "close":
				panic(http.ErrAbortHandler)
			default:
				jobID := strings.TrimPrefix(r.URL.Path, jobIDPrefix)
				if presentRunID != "" && jobID != "exec-"+presentRunID {
					http.Error(w, "job not found", http.StatusNotFound)
					return
				}
				if jobBody != nil {
					jobBody(w, r)
					return
				}
				meta := "{" + strconv.Quote(runSubmitterMetaKey) + ":" + strconv.Quote(submitter) + "}"
				_, _ = w.Write([]byte(`{"ID":` + strconv.Quote(jobID) + `,"Status":"running","ModifyIndex":7,"Meta":` + meta + `}`))
			}
		case r.Method == http.MethodGet && r.URL.Path == "/v1/client/fs/logs/alloc-access":
			_, _ = w.Write([]byte(accessLogLine))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, jobPathPrefix):
			_, _ = w.Write([]byte(`{"EvalID":"eval-1"}`))
		default:
			t.Errorf("unexpected Nomad request %s %q", r.Method, r.URL.Path)
			http.Error(w, "unexpected", http.StatusInternalServerError)
		}
	}))
}

func accessRecord(runID string, submitter string, handoff controlstate.RunHandoff) controlstate.RunRecord {
	return controlstate.RunRecord{
		RunOpening: controlstate.RunOpening{
			RunID: runID, Submitter: submitter, Runtime: "nomad", Reference: "exec-" + runID,
		},
		Handoff: handoff,
	}
}

func newAccessRouteFixture(t *testing.T, records *accessRunRecords, nomad *accessNomad) (*Service, executionLocator) {
	t.Helper()
	service, locator, _ := newResultTestService(t)
	writeRetainedResultBundleBytes(t, service, locator, []byte(accessKeptResult))
	service.nomadClient = nomad.client(t)
	if records != nil {
		service.runs = records
	}
	return service, locator
}

// newAccessRouteFixtureWithoutKeptResult makes a route fixture whose results
// folder holds no kept result for its run.
func newAccessRouteFixtureWithoutKeptResult(t *testing.T, records *accessRunRecords, nomad *accessNomad) (*Service, executionLocator) {
	t.Helper()
	service, locator, _ := newResultTestService(t)
	service.nomadClient = nomad.client(t)
	if records != nil {
		service.runs = records
	}
	return service, locator
}

type accessRouteOutcome struct {
	answer   any
	err      *Error
	requests []string
}

// settleRunHandoffs waits until ES has tried to store every handoff that it
// learned so far: no request waits for that.
func settleRunHandoffs(t *testing.T, service *Service) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		service.handoffs.mu.Lock()
		waiting := len(service.handoffs.waiting)
		service.handoffs.mu.Unlock()
		if waiting == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d handoffs were not stored within 60 s", waiting)
		}
		time.Sleep(time.Millisecond)
	}
}

// callSettled runs one lifecycle route and then waits for the handoff that it
// may have learned.
func callSettled(t *testing.T, route lifecycleRoute, service *Service, ctx context.Context, runID string) (any, *Error) {
	t.Helper()
	answer, err := route.call(service, ctx, runID)
	settleRunHandoffs(t, service)
	return answer, err
}

var anyRunID = regexp.MustCompile(`run-[0-9a-f]{16}`)

// withoutRunIDs replaces every run ID in the requests, so that requests for
// different runs can be compared.
func withoutRunIDs(requests []string) []string {
	var plain []string
	for _, request := range requests {
		plain = append(plain, anyRunID.ReplaceAllString(request, "<run>"))
	}
	return plain
}

// callAccessRoute runs one lifecycle route against service with runID and
// returns its whole answer, error and Nomad requests, without the run ID in
// each request so outcomes for different run IDs can be compared.
func callAccessRoute(t *testing.T, route lifecycleRoute, service *Service, nomad *accessNomad, ctx context.Context, runID string) accessRouteOutcome {
	t.Helper()
	nomad.resetRequests()
	var answer any
	var err *Error
	answer, err = callSettled(t, route, service, ctx, runID)
	return accessRouteOutcome{answer: answer, err: err, requests: withoutRunIDs(nomad.snapshot())}
}

func captureAccessLog(t *testing.T, call func()) string {
	t.Helper()
	var captured bytes.Buffer
	previousWriter := log.Writer()
	previousFlags := log.Flags()
	previousPrefix := log.Prefix()
	log.SetOutput(&captured)
	log.SetFlags(0)
	log.SetPrefix("")
	defer func() {
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
		log.SetPrefix(previousPrefix)
	}()
	call()
	return captured.String()
}

func assertAccessError(t *testing.T, err *Error, want *Error) {
	t.Helper()
	if err == nil {
		t.Fatalf("got no error, want %+v", want)
	}
	t.Logf("refusal: %+v", err)
	if !reflect.DeepEqual(err, want) {
		t.Fatalf("got error %+v, want %+v", err, want)
	}
}

func newAccessUnavailableError() *Error {
	return &Error{
		Status:  http.StatusServiceUnavailable,
		Code:    codeExecutionRuntimeUnavailable,
		Message: "ES could not read its own record of the run: try again, and tell the operator if this repeats",
	}
}

func accessErrorsForAllRoutes(err *Error) map[string]*Error {
	return map[string]*Error{"status": err, "logs": err, "result": err, "cancel": err}
}

func accessBaselineAnswers(t *testing.T) map[string]any {
	t.Helper()
	nomad := newAccessNomad()
	service, locator, _ := newResultTestService(t)
	writeRetainedResultBundleBytes(t, service, locator, []byte(accessKeptResult))
	service.nomadClient = nomad.client(t)
	answers := map[string]any{}
	for _, route := range lifecycleRoutes {
		answer, err := callSettled(t, route, service, testCallerContext(), locator.RunID)
		if err != nil {
			t.Fatalf("baseline %s answered %+v", route.name, err)
		}
		answers[route.name] = answer
	}
	return answers
}

type accessRowCase struct {
	name              string
	build             func(t *testing.T) (*accessRunRecords, *accessNomad, context.Context)
	wantErr           map[string]*Error
	wantNomad         map[string]int
	wantSetHandoff    controlstate.RunHandoff
	wantSetCalls      int
	hasRecord         bool
	wantRecordHandoff controlstate.RunHandoff
	wantKeptOpened    map[string]bool
	wantReadLogError  error
	compareUnknown    bool
}

func (c accessRowCase) wantNomadCount(route string) int {
	if count, ok := c.wantNomad[route]; ok {
		return count
	}
	if c.wantErr[route] != nil {
		return 0
	}
	return accessDefaultNomadCounts[route]
}

func accessRows() []accessRowCase {
	setsHandoff := func(records *accessRunRecords) {
		records.put(accessRecord(accessRunID, testGrantCaller, controlstate.HandoffNotConfirmed))
	}
	return []accessRowCase{
		{
			name: "no record",
			build: func(t *testing.T) (*accessRunRecords, *accessNomad, context.Context) {
				return newAccessRunRecords(), newAccessNomad(), testCallerContext()
			},
			wantKeptOpened: map[string]bool{"result": true},
		},
		{
			name: "port missing",
			build: func(t *testing.T) (*accessRunRecords, *accessNomad, context.Context) {
				return nil, newAccessNomad(), testCallerContext()
			},
			wantKeptOpened: map[string]bool{"result": true},
		},
		{
			name: "caller's record",
			build: func(t *testing.T) (*accessRunRecords, *accessNomad, context.Context) {
				records := newAccessRunRecords()
				records.put(accessRecord(accessRunID, testGrantCaller, controlstate.HandoffConfirmed))
				nomad := newAccessNomad()
				nomad.jobSubmitter = testOtherCaller
				return records, nomad, testCallerContext()
			},
			hasRecord:         true,
			wantRecordHandoff: controlstate.HandoffConfirmed,
			wantKeptOpened:    map[string]bool{"result": true},
		},
		{
			name: "another caller's record",
			build: func(t *testing.T) (*accessRunRecords, *accessNomad, context.Context) {
				records := newAccessRunRecords()
				records.put(accessRecord(accessRunID, testOtherCaller, controlstate.HandoffNotConfirmed))
				return records, newAccessNomad(), testCallerContext()
			},
			wantErr:           accessErrorsForAllRoutes(executionNotFoundError()),
			hasRecord:         true,
			wantRecordHandoff: controlstate.HandoffNotConfirmed,
			compareUnknown:    true,
		},
		{
			name: "unreadable record plain error",
			build: func(t *testing.T) (*accessRunRecords, *accessNomad, context.Context) {
				records := newAccessRunRecords()
				records.put(accessRecord(accessRunID, testGrantCaller, controlstate.HandoffConfirmed))
				readErr := errors.New("synthetic record read failure")
				records.failRead(accessRunID, readErr)
				return records, newAccessNomad(), testCallerContext()
			},
			wantErr:           accessErrorsForAllRoutes(newAccessUnavailableError()),
			hasRecord:         true,
			wantRecordHandoff: controlstate.HandoffConfirmed,
			wantReadLogError:  errors.New("synthetic record read failure"),
		},
		{
			name: "unreadable record ErrClosed",
			build: func(t *testing.T) (*accessRunRecords, *accessNomad, context.Context) {
				records := newAccessRunRecords()
				records.put(accessRecord(accessRunID, testGrantCaller, controlstate.HandoffConfirmed))
				records.failRead(accessRunID, controlstate.ErrClosed)
				return records, newAccessNomad(), testCallerContext()
			},
			wantErr:           accessErrorsForAllRoutes(newAccessUnavailableError()),
			hasRecord:         true,
			wantRecordHandoff: controlstate.HandoffConfirmed,
			wantReadLogError:  controlstate.ErrClosed,
		},
		{
			name: "unreadable record ErrCorrupt",
			build: func(t *testing.T) (*accessRunRecords, *accessNomad, context.Context) {
				records := newAccessRunRecords()
				records.put(accessRecord(accessRunID, testGrantCaller, controlstate.HandoffConfirmed))
				records.failRead(accessRunID, controlstate.ErrCorrupt)
				return records, newAccessNomad(), testCallerContext()
			},
			wantErr:           accessErrorsForAllRoutes(newAccessUnavailableError()),
			hasRecord:         true,
			wantRecordHandoff: controlstate.HandoffConfirmed,
			wantReadLogError:  controlstate.ErrCorrupt,
		},
		{
			name: "never taken",
			build: func(t *testing.T) (*accessRunRecords, *accessNomad, context.Context) {
				records := newAccessRunRecords()
				records.put(accessRecord(accessRunID, testGrantCaller, controlstate.HandoffNeverTaken))
				return records, newAccessNomad(), testCallerContext()
			},
			wantErr:           accessErrorsForAllRoutes(executionNotFoundError()),
			hasRecord:         true,
			wantRecordHandoff: controlstate.HandoffNeverTaken,
		},
		{
			name: "not confirmed with a job",
			build: func(t *testing.T) (*accessRunRecords, *accessNomad, context.Context) {
				records := newAccessRunRecords()
				setsHandoff(records)
				nomad := newAccessNomad()
				nomad.jobSubmitter = testOtherCaller
				return records, nomad, testCallerContext()
			},
			wantSetHandoff:    controlstate.HandoffConfirmed,
			wantSetCalls:      1,
			hasRecord:         true,
			wantRecordHandoff: controlstate.HandoffConfirmed,
			wantKeptOpened:    map[string]bool{"result": true},
		},
		{
			name: "not confirmed without a job",
			build: func(t *testing.T) (*accessRunRecords, *accessNomad, context.Context) {
				records := newAccessRunRecords()
				setsHandoff(records)
				nomad := newAccessNomad()
				nomad.jobMode = "absent"
				return records, nomad, testCallerContext()
			},
			wantErr:           map[string]*Error{"status": executionNotFoundError(), "logs": executionNotFoundError(), "cancel": executionNotFoundError()},
			wantNomad:         map[string]int{"status": 1, "logs": 1, "cancel": 1},
			hasRecord:         true,
			wantRecordHandoff: controlstate.HandoffNotConfirmed,
			wantKeptOpened:    map[string]bool{"result": true},
		},
		{
			name: "not confirmed while Nomad is down",
			build: func(t *testing.T) (*accessRunRecords, *accessNomad, context.Context) {
				records := newAccessRunRecords()
				setsHandoff(records)
				nomad := newAccessNomad()
				nomad.jobMode = "down"
				return records, nomad, testCallerContext()
			},
			wantErr: map[string]*Error{
				"status": nomadUnavailableError("execution runtime returned status 503"),
				"logs":   nomadUnavailableError("execution runtime returned status 503"),
				"cancel": nomadUnavailableError("execution runtime returned status 503"),
			},
			wantNomad:         map[string]int{"status": 1, "logs": 1, "cancel": 1},
			hasRecord:         true,
			wantRecordHandoff: controlstate.HandoffNotConfirmed,
			wantKeptOpened:    map[string]bool{"result": true},
		},
		{
			name: "confirmed",
			build: func(t *testing.T) (*accessRunRecords, *accessNomad, context.Context) {
				records := newAccessRunRecords()
				records.put(accessRecord(accessRunID, testGrantCaller, controlstate.HandoffConfirmed))
				return records, newAccessNomad(), testCallerContext()
			},
			hasRecord:         true,
			wantRecordHandoff: controlstate.HandoffConfirmed,
			wantKeptOpened:    map[string]bool{"result": true},
		},
	}
}

func TestRunRecordAccessAcrossLifecycleRoutes(t *testing.T) {
	baseline := accessBaselineAnswers(t)
	for _, row := range accessRows() {
		for _, route := range lifecycleRoutes {
			t.Run(row.name+"/"+route.name, func(t *testing.T) {
				records, nomad, ctx := row.build(t)
				service, locator := newAccessRouteFixture(t, records, nomad)
				var answer any
				var err *Error
				captured := captureAccessLog(t, func() {
					answer, err = callSettled(t, route, service, ctx, locator.RunID)
				})
				wantErr := row.wantErr[route.name]
				wantSetCalls, wantRecordHandoff := row.wantSetCalls, row.wantRecordHandoff
				if route.name == "result" && wantSetCalls != 0 {
					// The kept result is served without asking Nomad, so
					// nothing confirms the handoff.
					wantSetCalls, wantRecordHandoff = 0, controlstate.HandoffNotConfirmed
				}
				if wantErr != nil {
					if !reflect.DeepEqual(answer, zeroValueOf(answer)) {
						t.Fatalf("refusal answer = %+v, want the zero value", answer)
					}
					assertAccessError(t, err, wantErr)
				} else {
					if err != nil {
						t.Fatalf("answer error = %+v, want baseline success", err)
					}
					if !reflect.DeepEqual(answer, baseline[route.name]) {
						t.Fatalf("answer = %+v, want baseline %+v", answer, baseline[route.name])
					}
				}
				requests := nomad.snapshot()
				if row.compareUnknown {
					nomad.resetRequests()
					unknownAnswer, unknownErr := callSettled(t, route, service, ctx, accessUnknownRunID)
					unknownRequests := withoutRunIDs(nomad.snapshot())
					requests = withoutRunIDs(requests)
					if !reflect.DeepEqual(err, unknownErr) {
						t.Fatalf("foreign run error = %+v, unknown run error = %+v", err, unknownErr)
					}
					if !reflect.DeepEqual(answer, unknownAnswer) {
						t.Fatalf("foreign run answer = %+v, unknown run answer = %+v", answer, unknownAnswer)
					}
					if !reflect.DeepEqual(requests, unknownRequests) {
						t.Fatalf("foreign run Nomad requests = %v, unknown run requests = %v", requests, unknownRequests)
					}
				} else if len(requests) != row.wantNomadCount(route.name) {
					t.Fatalf("Nomad requests = %v, want %d", requests, row.wantNomadCount(route.name))
				}
				if records != nil {
					admitCalls, runCalls, runCtxErrs, setCalls := records.snapshot()
					if admitCalls != 0 {
						t.Fatalf("AdmitRun calls = %d, want 0", admitCalls)
					}
					wantRunCalls := []string{locator.RunID}
					if row.compareUnknown {
						wantRunCalls = []string{locator.RunID, accessUnknownRunID}
					}
					if !reflect.DeepEqual(runCalls, wantRunCalls) {
						t.Fatalf("Run calls = %v, want %v", runCalls, wantRunCalls)
					}
					for _, ctxErr := range runCtxErrs {
						if ctxErr != nil {
							t.Fatalf("Run context error = %v, want nil", ctxErr)
						}
					}
					if len(setCalls) != wantSetCalls {
						t.Fatalf("SetHandoff calls = %+v, want %d", setCalls, wantSetCalls)
					}
					for _, call := range setCalls {
						if call.runID != locator.RunID || call.handoff != row.wantSetHandoff || call.contextErr != nil {
							t.Fatalf("SetHandoff call = %+v, want %s %s with a live context", call, locator.RunID, row.wantSetHandoff)
						}
					}
					if row.hasRecord {
						record, ok := records.stored(locator.RunID)
						if !ok || record.Handoff != wantRecordHandoff {
							t.Fatalf("stored record = %+v, want handoff %s", record, wantRecordHandoff)
						}
					}
				}
				opened := false
				if route.name == "result" {
					bundle, ok := answer.(ExecutionResultBundle)
					if ok && len(bundle.Payload) > 0 {
						opened = true
					}
				}
				if opened != row.wantKeptOpened[route.name] {
					t.Fatalf("kept result opened = %t, want %t", opened, row.wantKeptOpened[route.name])
				}
				runRecordLines := accessRunRecordLogLines(captured)
				if row.wantReadLogError != nil {
					if len(runRecordLines) != 1 {
						t.Fatalf("run record log lines = %q, want one", runRecordLines)
					}
					line := runRecordLines[0]
					if !strings.Contains(line, locator.RunID) || !strings.Contains(line, row.wantReadLogError.Error()) {
						t.Fatalf("run record log line %q does not name %s and %q", line, locator.RunID, row.wantReadLogError)
					}
				} else if len(runRecordLines) != 0 {
					t.Fatalf("unexpected run record log lines: %q", runRecordLines)
				}
			})
		}
	}
}

func accessRunRecordLogLines(captured string) []string {
	var lines []string
	for _, line := range strings.Split(strings.TrimSuffix(captured, "\n"), "\n") {
		if strings.HasPrefix(line, "es run record: ") {
			lines = append(lines, line)
		}
	}
	return lines
}

func TestRunRecordAndNomadJobDisagreeAboutSubmitter(t *testing.T) {
	baseline := accessBaselineAnswers(t)
	t.Run("the record names the caller", func(t *testing.T) {
		for _, route := range lifecycleRoutes {
			t.Run(route.name, func(t *testing.T) {
				records := newAccessRunRecords()
				records.put(accessRecord(accessRunID, testGrantCaller, controlstate.HandoffConfirmed))
				nomad := newAccessNomad()
				nomad.jobSubmitter = testOtherCaller
				service, locator := newAccessRouteFixture(t, records, nomad)
				answer, err := callSettled(t, route, service, testCallerContext(), locator.RunID)
				if err != nil {
					t.Fatalf("record-allowed caller got %+v", err)
				}
				if !reflect.DeepEqual(answer, baseline[route.name]) {
					t.Fatalf("answer = %+v, want baseline %+v", answer, baseline[route.name])
				}
				if requests := nomad.snapshot(); len(requests) != accessDefaultNomadCounts[route.name] {
					t.Fatalf("Nomad requests = %v, want %d", requests, accessDefaultNomadCounts[route.name])
				}
			})
		}
	})
	t.Run("the record names somebody else", func(t *testing.T) {
		for _, route := range lifecycleRoutes {
			t.Run(route.name, func(t *testing.T) {
				records := newAccessRunRecords()
				records.put(accessRecord(accessRunID, testOtherCaller, controlstate.HandoffConfirmed))
				nomad := newAccessNomad()
				service, locator := newAccessRouteFixture(t, records, nomad)
				foreign := callAccessRoute(t, route, service, nomad, testCallerContext(), locator.RunID)
				if !reflect.DeepEqual(foreign.answer, zeroValueOf(foreign.answer)) {
					t.Fatalf("refusal answer = %+v, want the zero value", foreign.answer)
				}
				assertAccessError(t, foreign.err, executionNotFoundError())
				unknown := callAccessRoute(t, route, service, nomad, testCallerContext(), accessUnknownRunID)
				if !reflect.DeepEqual(foreign.err, unknown.err) {
					t.Fatalf("foreign run error = %+v, unknown run error = %+v", foreign.err, unknown.err)
				}
				if !reflect.DeepEqual(foreign.answer, unknown.answer) {
					t.Fatalf("foreign run answer = %+v, unknown run answer = %+v", foreign.answer, unknown.answer)
				}
				if !reflect.DeepEqual(foreign.requests, unknown.requests) {
					t.Fatalf("foreign run Nomad requests = %v, unknown run requests = %v", foreign.requests, unknown.requests)
				}
			})
		}
	})
}

func TestAnotherCallersRequestGoesOnWithARunThatDoesNotExist(t *testing.T) {
	callers := map[string]struct {
		ctx       func() context.Context
		submitter string
	}{
		"another caller":             {ctx: testCallerContext, submitter: testOtherCaller},
		"no caller":                  {ctx: func() context.Context { return context.Background() }, submitter: testGrantCaller},
		"no caller and no submitter": {ctx: func() context.Context { return context.Background() }, submitter: ""},
	}
	for _, handoff := range []controlstate.RunHandoff{
		controlstate.HandoffNotConfirmed,
		controlstate.HandoffConfirmed,
		controlstate.HandoffNeverTaken,
	} {
		for name, test := range callers {
			t.Run(string(handoff)+"/"+name, func(t *testing.T) {
				records := newAccessRunRecords()
				records.put(accessRecord(accessRunID, test.submitter, handoff))
				nomad := newAccessNomad()
				service, locator := newAccessRouteFixture(t, records, nomad)
				access, err := service.accessRunRecord(test.ctx(), locator)
				if err != nil {
					t.Fatalf("accessRunRecord = %+v, want no error", err)
				}
				drawn := access.run
				access.run = executionLocator{}
				if !reflect.DeepEqual(access, runRecordAccess{}) {
					t.Fatalf("accessRunRecord = %+v, want only a run", access)
				}
				again, err := service.accessRunRecord(test.ctx(), locator)
				if err != nil {
					t.Fatalf("accessRunRecord = %+v, want no error", err)
				}
				for _, run := range []executionLocator{drawn, again.run} {
					if !runIDPattern.MatchString(run.RunID) || run.JobID() != "exec-"+run.RunID || run == locator {
						t.Fatalf("the route goes on with %+v, want a run ID that names no run", run)
					}
				}
				if drawn == again.run {
					t.Fatalf("two requests go on with the same run ID %s, want one drawn for each", drawn.RunID)
				}
				if requests := nomad.snapshot(); len(requests) != 0 {
					t.Fatalf("Nomad requests = %v, want none", requests)
				}
				admitCalls, runCalls, runCtxErrs, setCalls := records.snapshot()
				if admitCalls != 0 || !reflect.DeepEqual(runCalls, []string{locator.RunID, locator.RunID}) || len(setCalls) != 0 {
					t.Fatalf("port calls: AdmitRun=%d Run=%v SetHandoff=%+v, want one Run for each request and no write", admitCalls, runCalls, setCalls)
				}
				for _, ctxErr := range runCtxErrs {
					if ctxErr != nil {
						t.Fatalf("Run context error = %v, want nil", ctxErr)
					}
				}
				record, ok := records.stored(locator.RunID)
				if !ok || record.Handoff != handoff {
					t.Fatalf("stored record = %+v, want handoff %s unchanged", record, handoff)
				}
			})
		}
	}
}

func TestRunRecordOfAnotherCallerMatchesUnknownRunInEveryRuntimeAndResultsState(t *testing.T) {
	replaceResultsRootWithFile := func(t *testing.T, service *Service, _ executionLocator) {
		t.Helper()
		resultsRoot := service.cfg.Execution.ResultsRootDir
		if err := os.RemoveAll(resultsRoot); err != nil {
			t.Fatalf("remove results root: %v", err)
		}
		if err := os.WriteFile(resultsRoot, []byte("results root is not a directory"), 0o600); err != nil {
			t.Fatalf("replace results root with a file: %v", err)
		}
	}
	type stateRow struct {
		name string
		// unknownNomadHasNoJob says that the ID without a record compares
		// with "Nomad has no such job": the stand-in holds the job only
		// under the recorded run's ID.
		unknownNomadHasNoJob bool
		configureNomad       func(*accessNomad)
		configureResults     func(t *testing.T, service *Service, locator executionLocator)
		noNomadClient        bool
		wantErr              map[string]*Error
	}
	rows := []stateRow{
		{
			name: "job names the record's submitter", unknownNomadHasNoJob: true,
			configureNomad: func(nomad *accessNomad) { nomad.jobSubmitter = testOtherCaller },
			wantErr:        accessErrorsForAllRoutes(executionNotFoundError()),
		},
		{
			name: "job names the caller who asks and results holds a kept result of the caller", unknownNomadHasNoJob: true,
			configureNomad: func(nomad *accessNomad) { nomad.jobSubmitter = testGrantCaller },
			configureResults: func(t *testing.T, service *Service, locator executionLocator) {
				t.Helper()
				writeRetainedResultBundleBytes(t, service, locator, []byte(accessKeptResult))
			},
			wantErr: accessErrorsForAllRoutes(executionNotFoundError()),
		},
		{
			name: "job exists and results holds an invalid pair", unknownNomadHasNoJob: true,
			configureNomad: func(nomad *accessNomad) { nomad.jobSubmitter = testOtherCaller },
			configureResults: func(t *testing.T, service *Service, locator executionLocator) {
				t.Helper()
				writeRetainedResultBundleBytes(t, service, locator, []byte("invalid pair"))
				if err := os.Chmod(service.retainedResultBundlePath(locator), 0o644); err != nil {
					t.Fatalf("make the retained bundle invalid: %v", err)
				}
			},
			wantErr: accessErrorsForAllRoutes(executionNotFoundError()),
		},
		{
			name: "Nomad has no such job and results holds a kept result of the record's submitter", unknownNomadHasNoJob: true,
			configureNomad: func(nomad *accessNomad) { nomad.jobMode = "absent" },
			configureResults: func(t *testing.T, service *Service, locator executionLocator) {
				t.Helper()
				digest := runSubmitter{principal: testOtherCaller}.digest()
				writeRetainedResultBundleBytesFor(t, service, locator, []byte(accessKeptResult), digest)
			},
			wantErr: accessErrorsForAllRoutes(executionNotFoundError()),
		},
		{
			name:           "Nomad answers 503",
			configureNomad: func(nomad *accessNomad) { nomad.jobMode = "down" },
			wantErr:        accessErrorsForAllRoutes(nomadUnavailableError("execution runtime returned status 503")),
		},
		{
			name:           "Nomad closes the connection",
			configureNomad: func(nomad *accessNomad) { nomad.jobMode = "close" },
			wantErr:        accessErrorsForAllRoutes(nomadUnavailableError("execution runtime is unavailable")),
		},
		{
			name: "job exists and results folder is a file", unknownNomadHasNoJob: true,
			configureNomad:   func(nomad *accessNomad) { nomad.jobSubmitter = testOtherCaller },
			configureResults: replaceResultsRootWithFile,
			wantErr: map[string]*Error{
				"status": executionNotFoundError(),
				"logs":   executionNotFoundError(),
				"cancel": executionNotFoundError(),
				"result": resultUnavailableError("execution result bundle is not readable"),
			},
		},
		{
			name:          "Nomad is not configured",
			noNomadClient: true,
			wantErr:       accessErrorsForAllRoutes(nomadUnavailableError("execution runtime is unavailable")),
		},
	}
	for _, row := range rows {
		for _, route := range lifecycleRoutes {
			t.Run(row.name+"/"+route.name, func(t *testing.T) {
				records := newAccessRunRecords()
				records.put(accessRecord(accessRunID, testOtherCaller, controlstate.HandoffNotConfirmed))
				nomad := newAccessNomad()
				if row.configureNomad != nil {
					row.configureNomad(nomad)
				}
				service, locator := newAccessRouteFixtureWithoutKeptResult(t, records, nomad)
				if row.configureResults != nil {
					row.configureResults(t, service, locator)
				}
				if row.noNomadClient {
					service.nomadClient = nil
				}
				if row.unknownNomadHasNoJob && service.nomadClient != nil && nomad.servesJob(accessUnknownRunID) {
					t.Fatal("control: the stand-in serves the job for the ID without a record")
				}
				ctx := testCallerContext()
				foreign := callAccessRoute(t, route, service, nomad, ctx, locator.RunID)
				if !reflect.DeepEqual(foreign.answer, zeroValueOf(foreign.answer)) {
					t.Fatalf("refusal answer = %+v, want the zero value", foreign.answer)
				}
				assertAccessError(t, foreign.err, row.wantErr[route.name])
				unknown := callAccessRoute(t, route, service, nomad, ctx, accessUnknownRunID)
				if !reflect.DeepEqual(foreign.err, unknown.err) {
					t.Fatalf("foreign run error = %+v, unknown run error = %+v", foreign.err, unknown.err)
				}
				if !reflect.DeepEqual(foreign.answer, unknown.answer) {
					t.Fatalf("foreign run answer = %+v, unknown run answer = %+v", foreign.answer, unknown.answer)
				}
				if !reflect.DeepEqual(foreign.requests, unknown.requests) {
					t.Fatalf("foreign run Nomad requests = %v, unknown run requests = %v", foreign.requests, unknown.requests)
				}
				admitCalls, _, runCtxErrs, setCalls := records.snapshot()
				if admitCalls != 0 || len(setCalls) != 0 {
					t.Fatalf("port writes: AdmitRun=%d SetHandoff=%+v, want none", admitCalls, setCalls)
				}
				for _, ctxErr := range runCtxErrs {
					if ctxErr != nil {
						t.Fatalf("Run context error = %v, want nil", ctxErr)
					}
				}
				record, ok := records.stored(locator.RunID)
				if !ok || record.Handoff != controlstate.HandoffNotConfirmed {
					t.Fatalf("stored record = %+v, want handoff not_confirmed unchanged", record)
				}
			})
		}
	}
}

// Nomad's answer about a run can be empty, broken or cut short, or never end.
// Nobody but the submitter learns from that whether the run exists: a run that
// does not exist has no such answer.
func TestAnotherCallersRunAnswersAsUnknownRunWhenNomadsAnswerBreaksOff(t *testing.T) {
	sendHead := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
		w.(http.Flusher).Flush()
	}
	for name, jobBody := range map[string]func(http.ResponseWriter, *http.Request){
		"no body":                 func(w http.ResponseWriter, _ *http.Request) { sendHead(w, "") },
		"a body of another shape": func(w http.ResponseWriter, _ *http.Request) { sendHead(w, `["not a job"]`) },
		"more after the body":     func(w http.ResponseWriter, _ *http.Request) { sendHead(w, `{"ID":"exec"} {"more":1}`) },
		"a body that is cut": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "1000")
			sendHead(w, `{"ID":"exec"`)
			panic(http.ErrAbortHandler)
		},
		"a body that never ends": func(w http.ResponseWriter, r *http.Request) {
			sendHead(w, `{"ID":"exec"`)
			<-r.Context().Done()
		},
	} {
		for _, route := range lifecycleRoutes {
			t.Run(name+"/"+route.name, func(t *testing.T) {
				records := newAccessRunRecords()
				records.put(accessRecord(accessRunID, testOtherCaller, controlstate.HandoffConfirmed))
				nomad := newAccessNomad()
				nomad.jobBody = jobBody
				service, locator := newAccessRouteFixtureWithoutKeptResult(t, records, nomad)
				foreign := callAccessRoute(t, route, service, nomad, testCallerContext(), locator.RunID)
				assertAccessError(t, foreign.err, executionNotFoundError())
				unknown := callAccessRoute(t, route, service, nomad, testCallerContext(), accessUnknownRunID)
				if !reflect.DeepEqual(foreign, unknown) {
					t.Fatalf("another caller's run answered %+v, unknown run answered %+v", foreign, unknown)
				}
				submitterCtx, cancel := context.WithTimeout(callerContext(context.Background(), testOtherCaller), 500*time.Millisecond)
				defer cancel()
				if _, err := route.call(service, submitterCtx, locator.RunID); err == nil || err.Code != codeExecutionRuntimeUnavailable {
					t.Fatalf("control: the submitter got %+v, want %s", err, codeExecutionRuntimeUnavailable)
				}
			})
		}
	}
}

// For another caller's run ES asks Nomad nothing about that run, whatever the
// record says of its handoff.
func TestAnotherCallersRequestNamesTheRunToNobody(t *testing.T) {
	for _, handoff := range []controlstate.RunHandoff{
		controlstate.HandoffNotConfirmed, controlstate.HandoffConfirmed, controlstate.HandoffNeverTaken,
	} {
		for _, route := range lifecycleRoutes {
			t.Run(string(handoff)+"/"+route.name, func(t *testing.T) {
				records := newAccessRunRecords()
				records.put(accessRecord(accessRunID, testOtherCaller, handoff))
				nomad := newAccessNomad()
				service, locator := newAccessRouteFixture(t, records, nomad)
				_, err := callSettled(t, route, service, testCallerContext(), locator.RunID)
				assertAccessError(t, err, executionNotFoundError())
				requests := nomad.snapshot()
				if len(requests) != 1 || !strings.HasPrefix(requests[0], "GET /v1/job/exec-run-") || strings.Contains(requests[0], locator.RunID) {
					t.Fatalf("Nomad requests = %v, want one lookup of a job that no run has", requests)
				}
			})
		}
	}
}

// A handoff that ES learns while it answers a lifecycle request can wait for a
// disk that hangs. No answer waits with it, and asking again adds no second
// write.
func TestRunRecordRoutesAnswerWhileAHandoffWaitsForTheDisk(t *testing.T) {
	records := newAccessRunRecords()
	records.put(accessRecord(accessRunID, testGrantCaller, controlstate.HandoffNotConfirmed))
	goOn := make(chan struct{})
	letGo := sync.OnceFunc(func() { close(goOn) })
	t.Cleanup(letGo)
	records.beforeSet = func() { <-goOn }
	service, locator := newAccessRouteFixture(t, records, newAccessNomad())
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		for range 3 {
			for _, route := range lifecycleRoutes {
				if _, err := route.call(service, testCallerContext(), locator.RunID); err != nil {
					t.Errorf("%s while the handoff waits: %+v", route.name, err)
				}
			}
		}
	}()
	select {
	case <-answered:
	case <-time.After(20 * time.Second):
		t.Fatal("the routes did not answer within 20 s while a handoff waited")
	}
	if record, _ := records.stored(locator.RunID); record.Handoff != controlstate.HandoffNotConfirmed {
		t.Fatalf("control: the handoff is stored as %s before the disk went on", record.Handoff)
	}
	letGo()
	settleRunHandoffs(t, service)
	if record, _ := records.stored(locator.RunID); record.Handoff != controlstate.HandoffConfirmed {
		t.Fatalf("stored handoff %s, want confirmed once the disk goes on", record.Handoff)
	}
	if _, _, _, setCalls := records.snapshot(); len(setCalls) != 1 {
		t.Fatalf("SetHandoff calls = %+v, want one", setCalls)
	}
}

func TestRunRecordSubmitterComparisonIsByteForByte(t *testing.T) {
	callers := map[string]string{
		"last character differs":  testGrantCaller[:len(testGrantCaller)-1] + "m",
		"one letter case differs": strings.Replace(testGrantCaller, "operator", "Operator", 1),
		"one character more":      testGrantCaller + "x",
	}
	for name, caller := range callers {
		if caller == testGrantCaller {
			t.Fatalf("%s caller %q equals the recorded submitter", name, caller)
		}
	}
	for _, route := range lifecycleRoutes {
		for name, caller := range callers {
			t.Run(route.name+"/"+name, func(t *testing.T) {
				records := newAccessRunRecords()
				records.put(accessRecord(accessRunID, testGrantCaller, controlstate.HandoffConfirmed))
				nomad := newAccessNomad()
				service, locator := newAccessRouteFixture(t, records, nomad)
				ctx := callerContext(context.Background(), caller)
				foreign := callAccessRoute(t, route, service, nomad, ctx, locator.RunID)
				if !reflect.DeepEqual(foreign.answer, zeroValueOf(foreign.answer)) {
					t.Fatalf("refusal answer = %+v, want the zero value", foreign.answer)
				}
				assertAccessError(t, foreign.err, executionNotFoundError())
				unknown := callAccessRoute(t, route, service, nomad, ctx, accessUnknownRunID)
				if !reflect.DeepEqual(foreign.err, unknown.err) {
					t.Fatalf("foreign run error = %+v, unknown run error = %+v", foreign.err, unknown.err)
				}
				if !reflect.DeepEqual(foreign.answer, unknown.answer) {
					t.Fatalf("foreign run answer = %+v, unknown run answer = %+v", foreign.answer, unknown.answer)
				}
				if !reflect.DeepEqual(foreign.requests, unknown.requests) {
					t.Fatalf("foreign run Nomad requests = %v, unknown run requests = %v", foreign.requests, unknown.requests)
				}
			})
		}
	}
}

func TestRunRecordAccessWithoutCaller(t *testing.T) {
	for _, route := range lifecycleRoutes {
		for _, test := range []struct {
			name    string
			records func(*accessRunRecords)
		}{
			{"record", func(records *accessRunRecords) {
				records.put(accessRecord(accessRunID, testGrantCaller, controlstate.HandoffConfirmed))
			}},
			{"record with no submitter", func(records *accessRunRecords) {
				records.put(accessRecord(accessRunID, "", controlstate.HandoffConfirmed))
			}},
			{"no record", func(*accessRunRecords) {}},
		} {
			t.Run(route.name+"/"+test.name, func(t *testing.T) {
				records := newAccessRunRecords()
				test.records(records)
				nomad := newAccessNomad()
				service, locator := newAccessRouteFixture(t, records, nomad)
				ctx := context.Background()
				foreign := callAccessRoute(t, route, service, nomad, ctx, locator.RunID)
				if !reflect.DeepEqual(foreign.answer, zeroValueOf(foreign.answer)) {
					t.Fatalf("refusal answer = %+v, want the zero value", foreign.answer)
				}
				assertAccessError(t, foreign.err, executionNotFoundError())
				unknown := callAccessRoute(t, route, service, nomad, ctx, accessUnknownRunID)
				if !reflect.DeepEqual(foreign.err, unknown.err) {
					t.Fatalf("run error = %+v, unknown run error = %+v", foreign.err, unknown.err)
				}
				if !reflect.DeepEqual(foreign.answer, unknown.answer) {
					t.Fatalf("run answer = %+v, unknown run answer = %+v", foreign.answer, unknown.answer)
				}
				if !reflect.DeepEqual(foreign.requests, unknown.requests) {
					t.Fatalf("run Nomad requests = %v, unknown run requests = %v", foreign.requests, unknown.requests)
				}
			})
		}
	}
}

func TestABrokenResultsFolderAnswersAnotherCallerAsAnUnknownRun(t *testing.T) {
	service, locator, _ := newResultTestService(t)
	writeRetainedResultBundleBytes(t, service, locator, []byte("kept by the caller"))
	resultsRoot := service.cfg.Execution.ResultsRootDir
	if err := os.Rename(resultsRoot, resultsRoot+".kept"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(resultsRoot, []byte("results root is not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	records := newAccessRunRecords()
	records.put(accessRecord(locator.RunID, testOtherCaller, controlstate.HandoffConfirmed))
	service.runs = records
	nomad := newAccessNomad()
	service.nomadClient = nomad.client(t)
	bundle, err := service.Result(testCallerContext(), locator.RunID)
	if len(bundle.Payload) != 0 {
		t.Fatalf("refusal returned kept result bytes %q", bundle.Payload)
	}
	wantErr := &Error{
		Status:  http.StatusConflict,
		Code:    codeResultUnavailable,
		Message: "execution result bundle is not readable",
	}
	assertAccessError(t, err, wantErr)
	if requests := nomad.snapshot(); len(requests) != 0 {
		t.Fatalf("Nomad requests = %v, want none", requests)
	}
	unknownBundle, unknownErr := service.Result(testCallerContext(), accessUnknownRunID)
	if !reflect.DeepEqual(err, unknownErr) || !reflect.DeepEqual(bundle, unknownBundle) {
		t.Fatalf("another caller's run answered %+v, %+v; unknown run answered %+v, %+v", bundle, err, unknownBundle, unknownErr)
	}
	records.put(accessRecord(locator.RunID, testGrantCaller, controlstate.HandoffConfirmed))
	_, openedErr := service.Result(testCallerContext(), locator.RunID)
	assertAccessError(t, openedErr, wantErr)
}

func TestRunRecordHandoffConfirmationFailureDoesNotChangeAnswer(t *testing.T) {
	baseline := accessBaselineAnswers(t)
	for _, route := range lifecycleRoutes {
		t.Run(route.name, func(t *testing.T) {
			records := newAccessRunRecords()
			records.put(accessRecord(accessRunID, testGrantCaller, controlstate.HandoffNotConfirmed))
			setErr := errors.New("synthetic handoff write failure")
			records.failSetHandoff(accessRunID, setErr)
			nomad := newAccessNomad()
			fixture, wantNomad := newAccessRouteFixture, accessDefaultNomadCounts[route.name]
			if route.name == "result" {
				// Only a result that ES has not kept asks Nomad.
				fixture, wantNomad = newAccessRouteFixtureWithoutKeptResult, 2
			}
			service, locator := fixture(t, records, nomad)
			var answer any
			var err *Error
			captured := captureAccessLog(t, func() {
				answer, err = callSettled(t, route, service, testCallerContext(), locator.RunID)
			})
			if route.name == "result" {
				assertAccessError(t, err, resultUnavailableError("execution is not terminal"))
			} else if err != nil {
				t.Fatalf("answer error = %+v, want baseline success", err)
			} else if !reflect.DeepEqual(answer, baseline[route.name]) {
				t.Fatalf("answer = %+v, want baseline %+v", answer, baseline[route.name])
			}
			if requests := nomad.snapshot(); len(requests) != wantNomad {
				t.Fatalf("Nomad requests = %v, want %d", requests, wantNomad)
			}
			_, runCalls, _, setCalls := records.snapshot()
			if len(runCalls) != 1 || len(setCalls) != 1 {
				t.Fatalf("port calls: Run=%v SetHandoff=%+v, want one each", runCalls, setCalls)
			}
			record, ok := records.stored(locator.RunID)
			if !ok || record.Handoff != controlstate.HandoffNotConfirmed {
				t.Fatalf("stored record = %+v, want it not confirmed", record)
			}
			lines := accessRunRecordLogLines(captured)
			if len(lines) != 1 {
				t.Fatalf("run record log lines = %q, want one", lines)
			}
			if !strings.Contains(lines[0], locator.RunID) || !strings.Contains(lines[0], setErr.Error()) {
				t.Fatalf("run record log line %q does not name %s and %q", lines[0], locator.RunID, setErr)
			}
		})
	}
}

func TestRunRecordHandoffConfirmationSurvivesCallerLeaving(t *testing.T) {
	for _, route := range lifecycleRoutes {
		t.Run(route.name, func(t *testing.T) {
			records := newAccessRunRecords()
			records.put(accessRecord(accessRunID, testGrantCaller, controlstate.HandoffNotConfirmed))
			service, locator := newAccessRouteFixtureWithoutKeptResult(t, records, newAccessNomad())
			ctx, cancel := context.WithCancel(testCallerContext())
			cancel()
			_, err := callSettled(t, route, service, ctx, locator.RunID)
			if err == nil {
				t.Fatalf("%s with a cancelled caller returned no error", route.name)
			}
			admitCalls, runCalls, runCtxErrs, setCalls := records.snapshot()
			if admitCalls != 0 || len(runCalls) != 1 || len(setCalls) != 1 {
				t.Fatalf("port calls: AdmitRun=%d Run=%v SetHandoff=%+v, want one Run and one SetHandoff", admitCalls, runCalls, setCalls)
			}
			if runCtxErrs[0] != nil || setCalls[0].contextErr != nil {
				t.Fatalf("context passed with a cancelled caller: Run=%v SetHandoff=%+v", runCtxErrs, setCalls)
			}
			record, ok := records.stored(locator.RunID)
			if !ok || record.Handoff != controlstate.HandoffConfirmed {
				t.Fatalf("stored record = %+v, want it confirmed", record)
			}
		})
	}
}

func TestRunRecordUnreadableAnswerIsSameForEveryCallerAndRunID(t *testing.T) {
	runIDs := []string{accessRunID, "run-fedcba9876543210"}
	errorsToReturn := map[string]error{
		"plain":      errors.New("synthetic record read failure"),
		"ErrClosed":  controlstate.ErrClosed,
		"ErrCorrupt": controlstate.ErrCorrupt,
	}
	callers := map[string]context.Context{
		"the submitter":  testCallerContext(),
		"another caller": callerContext(context.Background(), testOtherCaller),
		"no caller":      context.Background(),
	}
	for name, readErr := range errorsToReturn {
		t.Run(name, func(t *testing.T) {
			for _, route := range lifecycleRoutes {
				for callerName, ctx := range callers {
					for _, runID := range runIDs {
						t.Run(route.name+"/"+callerName+"/"+runID, func(t *testing.T) {
							records := newAccessRunRecords()
							records.put(accessRecord(accessRunID, testGrantCaller, controlstate.HandoffConfirmed))
							records.put(accessRecord("run-fedcba9876543210", testGrantCaller, controlstate.HandoffConfirmed))
							records.failRead(runID, readErr)
							nomad := newAccessNomad()
							service, _ := newAccessRouteFixture(t, records, nomad)
							var answer any
							var err *Error
							captured := captureAccessLog(t, func() {
								answer, err = callSettled(t, route, service, ctx, runID)
							})
							if !reflect.DeepEqual(answer, zeroValueOf(answer)) {
								t.Fatalf("refusal answer = %+v, want the zero value", answer)
							}
							assertAccessError(t, err, newAccessUnavailableError())
							if requests := nomad.snapshot(); len(requests) != 0 {
								t.Fatalf("Nomad requests = %v, want none", requests)
							}
							lines := accessRunRecordLogLines(captured)
							if len(lines) != 1 || !strings.Contains(lines[0], runID) || !strings.Contains(lines[0], readErr.Error()) {
								t.Fatalf("run record log lines = %q, want one naming %s and %q", lines, runID, readErr)
							}
						})
					}
				}
			}
		})
	}
}

func TestRunRecordNotConfirmedWithoutRuntimeServesKeptResult(t *testing.T) {
	service, locator, _ := newResultTestService(t)
	writeRetainedResultBundleBytes(t, service, locator, []byte(accessKeptResult))
	records := newAccessRunRecords()
	records.put(accessRecord(locator.RunID, testGrantCaller, controlstate.HandoffNotConfirmed))
	service.runs = records
	access, accessErr := service.accessRunRecord(testCallerContext(), locator)
	if accessErr != nil || !access.recorded || !access.unconfirmed {
		t.Fatalf("accessRunRecord = %+v, %+v; want the recorded caller of a run that is not confirmed", access, accessErr)
	}
	_, runCalls, _, setCalls := records.snapshot()
	if len(runCalls) != 1 || len(setCalls) != 0 {
		t.Fatalf("port calls: Run=%v SetHandoff=%+v, want one Run and no SetHandoff", runCalls, setCalls)
	}
	bundle, err := service.Result(testCallerContext(), locator.RunID)
	if err != nil || string(bundle.Payload) != accessKeptResult {
		t.Fatalf("Result = %q, %+v; want the kept result", bundle.Payload, err)
	}
	_, _, _, setCalls = records.snapshot()
	if len(setCalls) != 0 {
		t.Fatalf("SetHandoff calls = %+v, want none without a runtime", setCalls)
	}
	record, ok := records.stored(locator.RunID)
	if !ok || record.Handoff != controlstate.HandoffNotConfirmed {
		t.Fatalf("stored record = %+v, want it not confirmed", record)
	}
}

func TestRunRecordNotConfirmedWithoutConfiguredRuntimeAnswersRuntimeUnavailable(t *testing.T) {
	records := newAccessRunRecords()
	records.put(accessRecord(accessRunID, testGrantCaller, controlstate.HandoffNotConfirmed))
	nomad := newAccessNomad()
	service := &Service{nomadClient: nomad.client(t), runs: records}
	_, err := service.Result(testCallerContext(), accessRunID)
	if err == nil || err.Status != http.StatusServiceUnavailable || err.Code != codeExecutionRuntimeUnavailable ||
		err.Message != "execution runtime is unavailable" {
		t.Fatalf("Result = %+v, want 503 execution_runtime_unavailable", err)
	}
	if requests := nomad.snapshot(); len(requests) != 0 {
		t.Fatalf("Nomad requests = %v, want none without configuration", requests)
	}
	_, _, _, setCalls := records.snapshot()
	if len(setCalls) != 0 {
		t.Fatalf("SetHandoff calls = %+v, want none without configuration", setCalls)
	}
}

func TestRunRecordPortIsWiredIntoNewService(t *testing.T) {
	source := mustReadAdmissionSource(t, "service.go")
	field := "\t// runs is the port to the run records in the same database. NewService sets\n" +
		"\t// it once. It is nil in a Service made without NewService.\n" +
		"\truns controlstate.RunRecords\n"
	if count := strings.Count(source, field); count != 1 {
		t.Fatalf("es/admission/service.go has the runs field block %d times, want once", count)
	}
	line := "\t\truns:                       trustFloor,\n"
	if count := strings.Count(source, line); count != 1 {
		t.Fatalf("es/admission/service.go sets runs in the literal of NewService %d times, want once", count)
	}
}

func TestRunRecordPortMatchesItsContract(t *testing.T) {
	for handoff, want := range map[controlstate.RunHandoff]string{
		controlstate.HandoffNotConfirmed: "not_confirmed",
		controlstate.HandoffConfirmed:    "confirmed",
		controlstate.HandoffNeverTaken:   "never_taken",
	} {
		if string(handoff) != want {
			t.Fatalf("handoff %q = %q, want %q", handoff, string(handoff), want)
		}
	}
	for err, want := range map[error]string{
		controlstate.ErrNoRunRecord:  "there is no record of this run",
		controlstate.ErrRunRecorded:  "this run has a record already",
		controlstate.ErrHandoffKnown: "the record of this run already says how its handoff went",
	} {
		if err.Error() != want {
			t.Fatalf("error %v = %q, want %q", err, err.Error(), want)
		}
	}
	record := controlstate.RunRecord{
		RunOpening: controlstate.RunOpening{RunID: accessRunID, Submitter: testGrantCaller, Runtime: "nomad", Reference: "exec-" + accessRunID},
		Decision:   controlstate.RunDecision{Epoch: 1, Sequence: 2, Hash: [32]byte{3}},
		OpenedAt:   time.Time{},
		Handoff:    controlstate.HandoffNotConfirmed,
		HandoffAt:  time.Time{},
	}
	if record.RunID != accessRunID || record.Submitter != testGrantCaller || record.Decision.Sequence != 2 {
		t.Fatalf("run record port shape changed: %+v", record)
	}
}

func TestRunRecordAccessFollowsTheRuntimeCheckInEachRoute(t *testing.T) {
	for _, route := range lifecycleRoutes {
		t.Run(route.name+"/never taken", func(t *testing.T) {
			records := newAccessRunRecords()
			records.put(accessRecord(accessRunID, testGrantCaller, controlstate.HandoffNeverTaken))
			service := &Service{runs: records}
			answer, err := callSettled(t, route, service, testCallerContext(), accessRunID)
			if !reflect.DeepEqual(answer, zeroValueOf(answer)) {
				t.Fatalf("refusal answer = %+v, want the zero value", answer)
			}
			if route.name == "result" {
				assertAccessError(t, err, executionNotFoundError())
				_, runCalls, _, _ := records.snapshot()
				if len(runCalls) != 1 {
					t.Fatalf("Run calls = %v, want one", runCalls)
				}
				return
			}
			assertAccessError(t, err, nomadUnavailableError("execution runtime is unavailable"))
			_, runCalls, _, _ := records.snapshot()
			if len(runCalls) != 0 {
				t.Fatalf("Run calls = %v, want none before the runtime check", runCalls)
			}
		})
		t.Run(route.name+"/unreadable", func(t *testing.T) {
			records := newAccessRunRecords()
			records.failRead(accessRunID, controlstate.ErrCorrupt)
			service := &Service{runs: records}
			answer, err := callSettled(t, route, service, testCallerContext(), accessRunID)
			if !reflect.DeepEqual(answer, zeroValueOf(answer)) {
				t.Fatalf("refusal answer = %+v, want the zero value", answer)
			}
			if route.name == "result" {
				assertAccessError(t, err, newAccessUnavailableError())
				_, runCalls, _, _ := records.snapshot()
				if len(runCalls) != 1 {
					t.Fatalf("Run calls = %v, want one", runCalls)
				}
				return
			}
			assertAccessError(t, err, nomadUnavailableError("execution runtime is unavailable"))
			_, runCalls, _, _ := records.snapshot()
			if len(runCalls) != 0 {
				t.Fatalf("Run calls = %v, want none before the runtime check", runCalls)
			}
		})
	}
}

func TestResultWithRunRecordAndNoKeptResultUsesNomadAnswer(t *testing.T) {
	for _, test := range []struct {
		name         string
		handoff      controlstate.RunHandoff
		jobMode      string
		wantErr      *Error
		wantSetCalls int
	}{
		{
			name: "confirmed job absent", handoff: controlstate.HandoffConfirmed, jobMode: "absent",
			wantErr: executionNotFoundError(),
		},
		{
			name: "confirmed Nomad down", handoff: controlstate.HandoffConfirmed, jobMode: "down",
			wantErr: nomadUnavailableError("execution runtime returned status 503"),
		},
		{
			name: "not confirmed job absent", handoff: controlstate.HandoffNotConfirmed, jobMode: "absent",
			wantErr: executionNotFoundError(),
		},
		{
			name: "not confirmed Nomad down", handoff: controlstate.HandoffNotConfirmed, jobMode: "down",
			wantErr: nomadUnavailableError("execution runtime returned status 503"),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			service, locator, _ := newResultTestService(t)
			records := newAccessRunRecords()
			records.put(accessRecord(locator.RunID, testGrantCaller, test.handoff))
			service.runs = records
			nomad := newAccessNomad()
			nomad.jobMode = test.jobMode
			service.nomadClient = nomad.client(t)
			bundle, err := service.Result(testCallerContext(), locator.RunID)
			settleRunHandoffs(t, service)
			if len(bundle.Payload) != 0 {
				t.Fatalf("refusal returned kept result bytes %q", bundle.Payload)
			}
			assertAccessError(t, err, test.wantErr)
			requests := nomad.snapshot()
			if len(requests) != 1 || requests[0] != "GET /v1/job/exec-"+locator.RunID {
				t.Fatalf("Nomad requests = %v, want only the job lookup", requests)
			}
			_, runCalls, _, setCalls := records.snapshot()
			if len(runCalls) != 1 || len(setCalls) != test.wantSetCalls {
				t.Fatalf("port calls: Run=%v SetHandoff=%+v, want one Run and %d SetHandoff", runCalls, setCalls, test.wantSetCalls)
			}
		})
	}
}

// A kept result waits for no Nomad: a Nomad that hangs, or that has lost the
// run, would otherwise keep the run's submitter from it.
func TestAKeptResultAsksNomadNothing(t *testing.T) {
	for _, test := range []struct {
		name    string
		handoff controlstate.RunHandoff
	}{
		{name: "no run record"},
		{name: "confirmed", handoff: controlstate.HandoffConfirmed},
		{name: "not confirmed", handoff: controlstate.HandoffNotConfirmed},
	} {
		t.Run(test.name, func(t *testing.T) {
			records := newAccessRunRecords()
			if test.handoff != "" {
				records.put(accessRecord(accessRunID, testGrantCaller, test.handoff))
			}
			service, locator, _ := newResultTestService(t)
			writeRetainedResultBundleBytes(t, service, locator, []byte(accessKeptResult))
			service.runs = records
			service.nomadClient = newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.Errorf("ES asked Nomad %s %s for a kept result", r.Method, r.URL.Path)
				http.Error(w, "unexpected", http.StatusInternalServerError)
			}))
			bundle, err := service.Result(testCallerContext(), locator.RunID)
			settleRunHandoffs(t, service)
			if err != nil || string(bundle.Payload) != accessKeptResult {
				t.Fatalf("Result = %q, %+v; want the kept result", bundle.Payload, err)
			}
		})
	}
}

// ES answers a kept result before it compares the job's submitter, so only a
// run without one shows that the result route follows the record there too.
func TestResultThatIsNotKeptFollowsTheRecordAboutItsSubmitter(t *testing.T) {
	for _, handoff := range []controlstate.RunHandoff{controlstate.HandoffConfirmed, controlstate.HandoffNotConfirmed} {
		t.Run(string(handoff), func(t *testing.T) {
			records := newAccessRunRecords()
			records.put(accessRecord(accessRunID, testGrantCaller, handoff))
			nomad := newAccessNomad()
			nomad.jobSubmitter = testOtherCaller
			service, locator := newAccessRouteFixtureWithoutKeptResult(t, records, nomad)
			// The caller that only the job names gets the answer for an unknown run.
			bundle, err := service.Result(callerContext(context.Background(), testOtherCaller), locator.RunID)
			settleRunHandoffs(t, service)
			if len(bundle.Payload) != 0 {
				t.Fatalf("the caller that only the job names got the result %q", bundle.Payload)
			}
			assertAccessError(t, err, executionNotFoundError())
			if record, _ := records.stored(locator.RunID); record.Handoff != handoff {
				t.Fatalf("stored handoff %s after another caller asked, want it still %s", record.Handoff, handoff)
			}
			bundle, err = service.Result(testCallerContext(), locator.RunID)
			settleRunHandoffs(t, service)
			if len(bundle.Payload) != 0 {
				t.Fatalf("a run that is not over returned the result %q", bundle.Payload)
			}
			assertAccessError(t, err, resultUnavailableError("execution is not terminal"))
			if record, _ := records.stored(locator.RunID); record.Handoff != controlstate.HandoffConfirmed {
				t.Fatalf("stored handoff %s, want it confirmed by the job that Nomad showed", record.Handoff)
			}
		})
	}
}

func accessHTTPHandler(t *testing.T, service *Service, caller string) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := WithAuthenticatedCaller(r.Context(), authenticatedCaller(caller))
		runID, action, ok := parseAccessLifecyclePath(r.URL.Path)
		if !ok {
			http.NotFound(w, r)
			return
		}
		var err *Error
		switch action {
		case "status":
			_, err = service.Status(ctx, runID)
		case "logs":
			_, err = service.Logs(ctx, runID)
		case "result":
			_, err = service.Result(ctx, runID)
		case "cancel":
			_, err = service.Cancel(ctx, runID)
		}
		if err == nil {
			t.Errorf("expected refusal for %s", r.URL.Path)
			http.Error(w, "unexpected success", http.StatusInternalServerError)
			return
		}
		httpx.WriteJSON(w, err.Status, ErrorResponse{Success: false, Error: err.Message, Code: err.Code})
	})
}

func parseAccessLifecyclePath(path string) (string, string, bool) {
	const prefix = "/v1/executions/"
	if !strings.HasPrefix(path, prefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(path, prefix)
	for _, suffix := range []struct{ suffix, action string }{
		{"/status", "status"}, {"/logs", "logs"}, {"/result", "result"}, {":cancel", "cancel"},
	} {
		if strings.HasSuffix(rest, suffix.suffix) {
			runID := strings.TrimSuffix(rest, suffix.suffix)
			return runID, suffix.action, runID != "" && !strings.Contains(runID, "/")
		}
	}
	return "", "", false
}

func accessHTTPRequest(t *testing.T, client *http.Client, method string, target string) (int, []byte) {
	t.Helper()
	request, err := http.NewRequest(method, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	return response.StatusCode, body
}

func TestAnotherCallersRunAnswersAsUnknownRunOverHTTP(t *testing.T) {
	routes := []struct{ name, method, suffix string }{
		{"status", http.MethodGet, "/status"},
		{"logs", http.MethodGet, "/logs"},
		{"result", http.MethodGet, "/result"},
		{"cancel", http.MethodPost, ":cancel"},
	}
	const wantBody = "{\"success\":false,\"error\":\"execution was not found\",\"code\":\"execution_not_found\"}\n"
	for _, route := range routes {
		t.Run(route.name, func(t *testing.T) {
			unknownRecords := newAccessRunRecords()
			unknownNomad := newAccessNomad()
			unknownNomad.jobMode = "absent"
			unknownService, _ := newAccessRouteFixture(t, unknownRecords, unknownNomad)
			unknownServer := httptest.NewServer(accessHTTPHandler(t, unknownService, testOtherCaller))
			defer unknownServer.Close()
			unknownClient := unknownServer.Client()
			unknownClient.Timeout = 60 * time.Second
			unknownStatus, unknownBody := accessHTTPRequest(t, unknownClient, route.method,
				unknownServer.URL+"/v1/executions/"+accessUnknownRunID+route.suffix)
			if unknownStatus != http.StatusNotFound || string(unknownBody) != wantBody {
				t.Fatalf("unknown run answered %d %q, want 404 %q", unknownStatus, unknownBody, wantBody)
			}
			unknownRequests := withoutRunIDs(unknownNomad.snapshot())
			records := newAccessRunRecords()
			records.put(accessRecord(accessRunID, testGrantCaller, controlstate.HandoffConfirmed))
			nomad := newAccessNomad()
			service, _ := newAccessRouteFixture(t, records, nomad)
			server := httptest.NewServer(accessHTTPHandler(t, service, testOtherCaller))
			defer server.Close()
			client := server.Client()
			client.Timeout = 60 * time.Second
			status, body := accessHTTPRequest(t, client, route.method, server.URL+"/v1/executions/"+accessRunID+route.suffix)
			if status != unknownStatus || !bytes.Equal(body, unknownBody) {
				t.Fatalf("another caller's run answered %d %q, want %d %q", status, body, unknownStatus, unknownBody)
			}
			if string(body) != wantBody {
				t.Fatalf("answer body = %q, want raw %q", body, wantBody)
			}
			requests := withoutRunIDs(nomad.snapshot())
			if !reflect.DeepEqual(requests, unknownRequests) {
				t.Fatalf("another caller's run Nomad requests = %v, unknown run requests = %v", requests, unknownRequests)
			}
		})
	}
}
