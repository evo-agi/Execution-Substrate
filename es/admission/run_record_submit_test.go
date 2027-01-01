package admission

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	egscontract "execution-substrate/egs/contract"
	"execution-substrate/es/controlstate"
	"golang.org/x/sys/unix"
)

// submitRunCall is one call that ES made to the run records, or to the record
// of admission decisions when the Service has no run records.
type submitRunCall struct {
	method  string
	entry   controlstate.Decision
	opening controlstate.RunOpening
	runID   string
	handoff controlstate.RunHandoff
}

// submitRunRecords is the stand-in for the run records and the record of
// admission decisions. It keeps every call in order, with the entry and the
// opening, and can fail or block on request.
type submitRunRecords struct {
	controlstate.DecisionRecord
	mu             sync.Mutex
	calls          []submitRunCall
	openings       map[string]controlstate.RunOpening
	handoffs       map[string]controlstate.RunHandoff
	beforeAdmit    func(context.Context, controlstate.Decision, controlstate.RunOpening)
	admit          func(context.Context, controlstate.Decision, controlstate.RunOpening) (controlstate.StoredDecision, controlstate.DecisionRoom, error)
	appendDecision func(context.Context, controlstate.Decision) (controlstate.StoredDecision, controlstate.DecisionRoom, error)
	setHandoff     func(context.Context, string, controlstate.RunHandoff) error
}

func (r *submitRunRecords) record(call submitRunCall) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, call)
}

func (r *submitRunRecords) callList() []submitRunCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]submitRunCall(nil), r.calls...)
}

func (r *submitRunRecords) callsOf(method string) []submitRunCall {
	var calls []submitRunCall
	for _, call := range r.callList() {
		if call.method == method {
			calls = append(calls, call)
		}
	}
	return calls
}

func (r *submitRunRecords) AppendDecision(ctx context.Context, decision controlstate.Decision) (controlstate.StoredDecision, controlstate.DecisionRoom, error) {
	r.record(submitRunCall{method: "AppendDecision", entry: decision})
	if r.beforeAdmit != nil && decision.Outcome == controlstate.DecisionAdmit && decision.Run != nil {
		opening := controlstate.RunOpening{RunID: decision.Run.ID, Submitter: decision.Caller}
		r.beforeAdmit(ctx, decision, opening)
	}
	if r.appendDecision != nil {
		return r.appendDecision(ctx, decision)
	}
	return r.DecisionRecord.AppendDecision(ctx, decision)
}

func (r *submitRunRecords) storeAdmit(
	ctx context.Context,
	decision controlstate.Decision,
	opening controlstate.RunOpening,
) (controlstate.StoredDecision, controlstate.DecisionRoom, error) {
	stored, room, err := r.DecisionRecord.AppendDecision(ctx, decision)
	if err != nil {
		return stored, room, err
	}
	r.mu.Lock()
	r.openings[opening.RunID] = opening
	r.mu.Unlock()
	return stored, room, nil
}

func (r *submitRunRecords) AdmitRun(
	ctx context.Context,
	decision controlstate.Decision,
	opening controlstate.RunOpening,
) (controlstate.StoredDecision, controlstate.DecisionRoom, error) {
	r.record(submitRunCall{method: "AdmitRun", entry: decision, opening: opening})
	if err := ctx.Err(); err != nil {
		return controlstate.StoredDecision{}, controlstate.DecisionRoom{}, err
	}
	if r.beforeAdmit != nil {
		r.beforeAdmit(ctx, decision, opening)
	}
	if r.admit != nil {
		return r.admit(ctx, decision, opening)
	}
	return r.storeAdmit(ctx, decision, opening)
}

func (r *submitRunRecords) storeHandoff(runID string, handoff controlstate.RunHandoff) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.handoffs[runID] = handoff
}

func (r *submitRunRecords) SetHandoff(ctx context.Context, runID string, handoff controlstate.RunHandoff) error {
	r.record(submitRunCall{method: "SetHandoff", runID: runID, handoff: handoff})
	if err := ctx.Err(); err != nil {
		return err
	}
	if r.setHandoff != nil {
		if err := r.setHandoff(ctx, runID, handoff); err != nil {
			return err
		}
	}
	r.storeHandoff(runID, handoff)
	return nil
}

func (r *submitRunRecords) handoffOf(runID string) (controlstate.RunHandoff, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	handoff, ok := r.handoffs[runID]
	return handoff, ok
}

func (r *submitRunRecords) Run(_ context.Context, runID string) (controlstate.RunRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	opening, ok := r.openings[runID]
	if !ok {
		return controlstate.RunRecord{}, controlstate.ErrNoRunRecord
	}
	handoff := r.handoffs[runID]
	if handoff == "" {
		handoff = controlstate.HandoffNotConfirmed
	}
	return controlstate.RunRecord{RunOpening: opening, Handoff: handoff}, nil
}

type runRecordFixture struct {
	*decisionFixture
	t           *testing.T
	runs        *submitRunRecords
	ctx         context.Context
	jobRequests atomic.Int32
}

func newRunRecordFixture(t *testing.T) *runRecordFixture {
	t.Helper()
	return newRunRecordFixtureOf(t, true)
}

func newRunRecordFixtureOf(t *testing.T, withRunRecords bool) *runRecordFixture {
	t.Helper()
	f := newDecisionFixture(t)
	runs := &submitRunRecords{
		DecisionRecord: f.record,
		openings:       map[string]controlstate.RunOpening{},
		handoffs:       map[string]controlstate.RunHandoff{},
	}
	f.service.decisions = runs
	if withRunRecords {
		f.service.runs = runs
	} else {
		f.service.runs = nil
	}
	fixture := &runRecordFixture{decisionFixture: f, t: t, runs: runs, ctx: f.context()}
	f.service.nomadClient.client.Transport = nomadJobRequestCounter{
		next:  f.service.nomadClient.client.Transport,
		count: &fixture.jobRequests,
	}
	return fixture
}

func (f *runRecordFixture) submit() (SubmitResult, *Error) {
	result, refusal := f.service.Submit(f.ctx, f.request)
	settleRunHandoffs(f.t, f.service)
	return result, refusal
}

// requireNoRunRecord fails when ES stored an opening or a handoff.
func (f *runRecordFixture) requireNoRunRecord() {
	f.t.Helper()
	settleRunHandoffs(f.t, f.service)
	if admits, sets := f.runs.callsOf("AdmitRun"), f.runs.callsOf("SetHandoff"); len(admits) != 0 || len(sets) != 0 {
		f.t.Fatalf("AdmitRun calls %+v and SetHandoff calls %+v, want none", admits, sets)
	}
}

// comparableSubmitResult removes the run-specific values that two fresh
// fixtures draw differently from the run ID.
func comparableSubmitResult(result SubmitResult, runID string) SubmitResult {
	result.RunID = ""
	if result.AuthorityHandoff != nil {
		handoff := *result.AuthorityHandoff
		handoff.IdentityHandoff.EndpointURI = strings.ReplaceAll(handoff.IdentityHandoff.EndpointURI, runID, "<run>")
		result.AuthorityHandoff = &handoff
	}
	return result
}

type nomadJobRequestCounter struct {
	next  http.RoundTripper
	count *atomic.Int32
}

func (c nomadJobRequestCounter) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Method == http.MethodPost && request.URL.Path == "/v1/jobs" {
		c.count.Add(1)
	}
	return c.next.RoundTrip(request)
}

func submitRunRecordCase(t *testing.T, withRuns bool, setup func(t *testing.T, f *runRecordFixture) func()) (SubmitResult, *Error, *runRecordFixture) {
	t.Helper()
	f := newRunRecordFixtureOf(t, withRuns)
	cleanup := setup(t, f)
	if cleanup != nil {
		defer cleanup()
	}
	result, refusal := f.submit()
	return result, refusal, f
}

func requireLogPrefixLine(t *testing.T, logs, prefix string) string {
	t.Helper()
	found := ""
	count := 0
	for line := range strings.Lines(logs) {
		if strings.HasPrefix(line, prefix) {
			count++
			found = strings.TrimSuffix(line, "\n")
		}
	}
	if count != 1 {
		t.Fatalf("log holds %d lines starting %q, want 1: %q", count, prefix, logs)
	}
	return found
}

func requireNoLogPrefixLine(t *testing.T, logs, prefix string) {
	t.Helper()
	if strings.Contains(logs, prefix) {
		t.Fatalf("log %q holds a line starting %q", logs, prefix)
	}
}

func TestSubmitStoresTheRunOpeningBeforeStagingAndNomad(t *testing.T) {
	f := newRunRecordFixture(t)
	var opening controlstate.RunOpening
	var jobID string
	var jobMeta map[string]string
	checked := false
	f.runs.beforeAdmit = func(_ context.Context, entry controlstate.Decision, submitted controlstate.RunOpening) {
		opening = submitted
		checked = true
		if entry.Operation != OperationSubmit || entry.Outcome != controlstate.DecisionAdmit {
			t.Errorf("the opening was stored with entry %+v", entry)
		}
		if entry.Run == nil || entry.Run.ID != submitted.RunID || submitted.RunID == "" {
			t.Errorf("the opening run %q does not name the admitted run %+v", submitted.RunID, entry.Run)
		}
		if submitted.Submitter != testGrantCaller {
			t.Errorf("the opening submitter is %q, want %q", submitted.Submitter, testGrantCaller)
		}
		if submitted.Runtime != "nomad" {
			t.Errorf("the opening runtime is %q, want nomad", submitted.Runtime)
		}
		if want := "exec-" + submitted.RunID; submitted.Reference != want {
			t.Errorf("the opening reference is %q, want %q", submitted.Reference, want)
		}
		assertDirectoryEmpty(t, f.stagingRoot)
		if f.jobRequests.Load() != 0 || f.nomad.count() != 0 {
			t.Errorf("Nomad got %d job requests and %d jobs before the opening", f.jobRequests.Load(), f.nomad.count())
		}
	}
	f.onNomad("/v1/jobs", func(request *http.Request, next http.RoundTripper) (*http.Response, error) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			return nil, err
		}
		request.Body = io.NopCloser(bytes.NewReader(body))
		var submitted struct {
			Job struct {
				ID   string            `json:"ID"`
				Meta map[string]string `json:"Meta"`
			} `json:"Job"`
		}
		if err := json.Unmarshal(body, &submitted); err != nil {
			return nil, err
		}
		jobID = submitted.Job.ID
		jobMeta = submitted.Job.Meta
		return next.RoundTrip(request)
	})
	result, refusal := f.submit()
	if refusal != nil {
		t.Fatalf("submit: %+v", refusal)
	}
	if !checked {
		t.Fatal("control: the stand-in never received the admit")
	}
	if result.RunID != opening.RunID || opening.RunID == "" {
		t.Fatalf("result run %q, opening run %q", result.RunID, opening.RunID)
	}
	if f.nomad.count() != 1 || f.jobRequests.Load() != 1 {
		t.Fatalf("Nomad got %d job requests and %d jobs, want one of each", f.jobRequests.Load(), f.nomad.count())
	}
	if got := jobMeta[runSubmitterMetaKey]; got != opening.Submitter {
		t.Fatalf("Nomad job submitter %q, opening submitter %q", got, opening.Submitter)
	}
	if jobID != opening.Reference {
		t.Fatalf("Nomad job ID %q, opening reference %q", jobID, opening.Reference)
	}
	calls := f.runs.callList()
	if len(calls) != 2 || calls[0].method != "AdmitRun" || calls[1].method != "SetHandoff" {
		t.Fatalf("run record calls %+v, want AdmitRun then SetHandoff", calls)
	}
	if calls[0].opening != opening {
		t.Fatalf("AdmitRun opening %+v, want %+v", calls[0].opening, opening)
	}
	if calls[1].runID != opening.RunID || calls[1].handoff != controlstate.HandoffConfirmed {
		t.Fatalf("SetHandoff call %+v, want run %q confirmed", calls[1], opening.RunID)
	}
	handoff, ok := f.runs.handoffOf(opening.RunID)
	if !ok || handoff != controlstate.HandoffConfirmed {
		t.Fatalf("stored handoff %q (%t), want confirmed", handoff, ok)
	}
	entries := recordedEntries(t, f.record)
	if len(entries) != 1 || entries[0].Outcome != controlstate.DecisionAdmit || entries[0].Run == nil || entries[0].Run.ID != opening.RunID {
		t.Fatalf("decision record holds %+v, want one admit of run %q", entries, opening.RunID)
	}
}

func TestSubmitLogsTheAdmitEntryAndRoomThroughRunRecords(t *testing.T) {
	logs := captureLog(t)
	f := newRunRecordFixture(t)
	f.runs.admit = func(
		ctx context.Context,
		decision controlstate.Decision,
		opening controlstate.RunOpening,
	) (controlstate.StoredDecision, controlstate.DecisionRoom, error) {
		stored, _, err := f.runs.storeAdmit(ctx, decision, opening)
		if err != nil {
			return stored, controlstate.DecisionRoom{}, err
		}
		return stored, controlstate.DecisionRoom{Record: 99_000, Caller: 9_000}, nil
	}
	if _, refusal := f.submit(); refusal != nil {
		t.Fatalf("submit: %+v", refusal)
	}
	var stored controlstate.StoredDecision
	if err := f.record.Decisions(context.Background(), 0, func(entry controlstate.StoredDecision) error {
		stored = entry
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(stored.Entry)
	entryLine := fmt.Sprintf("es decision: entry %d, sha256:%s: submit, admit, trace %s", stored.Sequence, hex.EncodeToString(sum[:]), testTraceID)
	recordLine := "es decision: the record has room for 99000 more entries, and without room ES admits nothing: " +
		"copy the oldest entries elsewhere and remove them with es state trim-decisions (.docs/system_overview/configuration.md, \"state\")"
	callerLine := "es decision: the record has room for 9000 more entries of the caller " + testGrantCaller +
		", and without room ES refuses that caller: check why it sends so many requests, and trim the record with " +
		"es state trim-decisions (.docs/system_overview/configuration.md, \"state\")"
	requireLogLine(t, logs.String(), entryLine)
	requireLogLine(t, logs.String(), recordLine)
	requireLogLine(t, logs.String(), callerLine)
}

func TestSubmitStoresNeverTakenForEveryReturnBeforeRegister(t *testing.T) {
	rows := []struct {
		name        string
		setup       func(t *testing.T, f *runRecordFixture) func()
		wantStatus  int
		wantCode    string
		wantMessage string
	}{
		{
			name: "the staging root is not a directory",
			setup: func(t *testing.T, f *runRecordFixture) func() {
				f.runs.beforeAdmit = func(context.Context, controlstate.Decision, controlstate.RunOpening) {
					if err := os.Remove(f.stagingRoot); err != nil {
						t.Fatalf("remove staging root: %v", err)
					}
					if err := os.WriteFile(f.stagingRoot, []byte("not a directory"), 0o600); err != nil {
						t.Fatalf("replace staging root with a file: %v", err)
					}
				}
				return nil
			},
			wantStatus:  http.StatusInternalServerError,
			wantCode:    codeSubmissionFailed,
			wantMessage: "claim execution staging root failed",
		},
		{
			name: "the staging root is gone",
			setup: func(t *testing.T, f *runRecordFixture) func() {
				f.runs.beforeAdmit = func(context.Context, controlstate.Decision, controlstate.RunOpening) {
					if err := os.Remove(f.stagingRoot); err != nil {
						t.Fatalf("remove staging root: %v", err)
					}
				}
				return nil
			},
			wantStatus:  http.StatusInternalServerError,
			wantCode:    codeSubmissionFailed,
			wantMessage: "claim execution staging root failed",
		},
		{
			name: "the run root already exists",
			setup: func(t *testing.T, f *runRecordFixture) func() {
				f.runs.beforeAdmit = func(_ context.Context, _ controlstate.Decision, opening controlstate.RunOpening) {
					if err := os.Mkdir(filepath.Join(f.stagingRoot, opening.RunID), 0o700); err != nil {
						t.Fatalf("create the run root: %v", err)
					}
				}
				return nil
			},
			wantStatus:  http.StatusInternalServerError,
			wantCode:    codeSubmissionFailed,
			wantMessage: "claim execution staging root failed",
		},
		{
			name: "materializing a mount fails",
			setup: func(t *testing.T, f *runRecordFixture) func() {
				beforeStagingChildRegistrationStatForTest = func(relativePath string, fd int, directory bool) {
					if !directory || relativePath != executionMountsStageDirName+"/00/contents" {
						return
					}
					occupiedFD, err := unix.Openat(fd, "config.txt", unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, 0o600)
					if err != nil {
						t.Fatalf("occupy the mount file: %v", err)
						return
					}
					if err := unix.Close(occupiedFD); err != nil {
						t.Fatalf("close the occupied mount file: %v", err)
					}
				}
				return func() {
					beforeStagingChildRegistrationStatForTest = nil
				}
			},
			wantStatus:  http.StatusConflict,
			wantCode:    codeMountArtifactInvalid,
			wantMessage: "mount payload file creation failed",
		},
		{
			name: "handoff validation fails",
			setup: func(t *testing.T, f *runRecordFixture) func() {
				beforeStagingHandoffValidationForTest = func(custody *stagingCustody) {
					path := filepath.Join(custody.stagingRootPath, custody.runID, "unexpected")
					if err := os.WriteFile(path, []byte("outside"), 0o600); err != nil {
						t.Fatalf("inject an unexpected staging child: %v", err)
					}
				}
				return func() {
					beforeStagingHandoffValidationForTest = nil
				}
			},
			wantStatus:  http.StatusInternalServerError,
			wantCode:    codeSubmissionFailed,
			wantMessage: "stage artifact payload failed",
		},
		{
			name: "the request ends before validation finishes",
			setup: func(t *testing.T, f *runRecordFixture) func() {
				ctx, leave := context.WithCancelCause(f.context())
				f.ctx = ctx
				beforeStagingHandoffValidationForTest = func(*stagingCustody) {
					leave(context.Canceled)
				}
				return func() {
					beforeStagingHandoffValidationForTest = nil
					leave(nil)
				}
			},
			wantStatus:  http.StatusInternalServerError,
			wantCode:    codeSubmissionFailed,
			wantMessage: "the request ended before ES sent the run to Nomad, so no run was started: submit again",
		},
		{
			name: "the trust recheck refuses a revoked artifact",
			setup: func(t *testing.T, f *runRecordFixture) func() {
				revoked := f.revoking(func(trust *egscontract.RuntimeTrustPolicy) {
					trust.ArtifactPolicy.RevokedArtifacts = []string{f.artifact.discovery.Artifact.ArtifactDigest}
				})
				f.runs.beforeAdmit = func(context.Context, controlstate.Decision, controlstate.RunOpening) {
					f.egs.serve(revoked)
				}
				return nil
			},
			wantStatus:  http.StatusForbidden,
			wantCode:    codeArtifactRevoked,
			wantMessage: "artifact is revoked by the TrustModel",
		},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			result, refusal, f := submitRunRecordCase(t, true, row.setup)
			baselineResult, baselineRefusal, baseline := submitRunRecordCase(t, false, row.setup)
			if refusal == nil || baselineRefusal == nil {
				t.Fatalf("refusal %+v, baseline refusal %+v, want the same refusal", refusal, baselineRefusal)
			}
			if refusal.Status != row.wantStatus || refusal.Code != row.wantCode || refusal.Message != row.wantMessage {
				t.Fatalf("refusal %+v, want status %d code %q message %q", refusal, row.wantStatus, row.wantCode, row.wantMessage)
			}
			if *refusal != *baselineRefusal {
				t.Fatalf("refusal %+v, want the answer without a run record %+v", refusal, baselineRefusal)
			}
			if result != (SubmitResult{}) || baselineResult != (SubmitResult{}) {
				t.Fatalf("result %+v, baseline %+v, want a refused submit", result, baselineResult)
			}
			if baseline.jobRequests.Load() != 0 {
				t.Fatalf("the control sent Nomad %d job requests", baseline.jobRequests.Load())
			}
			admitCalls := f.runs.callsOf("AdmitRun")
			if len(admitCalls) != 1 || admitCalls[0].opening.RunID == "" {
				t.Fatalf("AdmitRun calls %+v, want one with a run ID", admitCalls)
			}
			runID := admitCalls[0].opening.RunID
			handoffCalls := f.runs.callsOf("SetHandoff")
			if len(handoffCalls) != 1 || handoffCalls[0].runID != runID || handoffCalls[0].handoff != controlstate.HandoffNeverTaken {
				t.Fatalf("SetHandoff calls %+v, want one never_taken for run %q", handoffCalls, runID)
			}
			if f.jobRequests.Load() != 0 || f.nomad.count() != 0 {
				t.Fatalf("Nomad got %d job requests and %d jobs, want none", f.jobRequests.Load(), f.nomad.count())
			}
			handoff, ok := f.runs.handoffOf(runID)
			if !ok || handoff != controlstate.HandoffNeverTaken {
				t.Fatalf("stored handoff %q (%t), want never_taken", handoff, ok)
			}
			entries := recordedEntries(t, f.record)
			if len(entries) != 2 || entries[0].Outcome != controlstate.DecisionAdmit || entries[1].Outcome != controlstate.DecisionRefuse {
				t.Fatalf("decision record holds %+v, want the admit and the refusal", entries)
			}
		})
	}

	// A few of the returns can't be made to happen from outside: a root that
	// changes, or that can't be closed, between two steps. All of them leave
	// through one deferred call, which stores never_taken unless ES has called
	// Nomad. So nothing else may say that it has.
	source := mustReadAdmissionSource(t, "submit.go")
	const register = "\t_, submitErr := s.nomadClient.submitJob(ctx, jobSpec)\n\tsubmitJobCalled = true\n"
	const deferred = "\t\t\tif !submitJobCalled {\n\t\t\t\tdecision.setRunHandoff(controlstate.HandoffNeverTaken)\n\t\t\t}\n"
	if strings.Count(source, register) != 1 || strings.Count(source, deferred) != 1 || strings.Count(source, "submitJobCalled") != 3 {
		t.Fatalf("submit.go names submitJobCalled %d times, want its start at false, the deferred call and the line after the call of Nomad",
			strings.Count(source, "submitJobCalled"))
	}
}

func TestSubmitRecordsHandoffOnlyWhenNomadAcceptedTheJob(t *testing.T) {
	answer := func(f *runRecordFixture, status int, body string) func() {
		f.onNomad("/v1/jobs", func(request *http.Request, _ http.RoundTripper) (*http.Response, error) {
			f.jobRequests.Add(1)
			return &http.Response{
				StatusCode: status,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(body)),
				Request:    request,
			}, nil
		})
		return nil
	}
	rows := []struct {
		name     string
		setup    func(t *testing.T, f *runRecordFixture) func()
		accepted bool
	}{
		{
			name: "Nomad accepts the job",
			setup: func(t *testing.T, f *runRecordFixture) func() {
				f.onNomad("/v1/jobs", func(request *http.Request, next http.RoundTripper) (*http.Response, error) {
					return next.RoundTrip(request)
				})
				return nil
			},
			accepted: true,
		},
		{
			name:  "Nomad answers 400",
			setup: func(t *testing.T, f *runRecordFixture) func() { return answer(f, http.StatusBadRequest, "bad request") },
		},
		{
			name: "Nomad answers 500",
			setup: func(t *testing.T, f *runRecordFixture) func() {
				return answer(f, http.StatusInternalServerError, "internal error")
			},
		},
		{
			name: "Nomad answers 403",
			setup: func(t *testing.T, f *runRecordFixture) func() {
				return answer(f, http.StatusForbidden, "Permission denied")
			},
		},
		{
			name: "Nomad answers 429",
			setup: func(t *testing.T, f *runRecordFixture) func() {
				return answer(f, http.StatusTooManyRequests, "too many")
			},
		},
		{
			name:  "Nomad answers 200 with a body that is no answer",
			setup: func(t *testing.T, f *runRecordFixture) func() { return answer(f, http.StatusOK, "not an answer") },
		},
		{
			name: "the connection is refused",
			setup: func(t *testing.T, f *runRecordFixture) func() {
				f.onNomad("/v1/jobs", func(*http.Request, http.RoundTripper) (*http.Response, error) {
					f.jobRequests.Add(1)
					return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
				})
				return nil
			},
		},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			result, refusal, f := submitRunRecordCase(t, true, row.setup)
			baselineResult, baselineRefusal, baseline := submitRunRecordCase(t, false, row.setup)
			if result.RunID == "" && baselineResult.RunID == "" {
				if refusal == nil || baselineRefusal == nil {
					t.Fatalf("refusal %+v, baseline refusal %+v, want a refusal", refusal, baselineRefusal)
				}
				if *refusal != *baselineRefusal {
					t.Fatalf("refusal %+v, want the answer without a run record %+v", refusal, baselineRefusal)
				}
				if refusal.Status != http.StatusServiceUnavailable || refusal.Code != codeSubmissionFailed || refusal.Message != "execution submission failed" {
					t.Fatalf("refusal %+v, want the fixed submission failure", refusal)
				}
				if result != (SubmitResult{}) || baselineResult != (SubmitResult{}) {
					t.Fatalf("result %+v, baseline %+v, want a refused submit", result, baselineResult)
				}
			} else {
				if refusal != nil || baselineRefusal != nil {
					t.Fatalf("refusal %+v, baseline refusal %+v, want the same success", refusal, baselineRefusal)
				}
				if !reflect.DeepEqual(comparableSubmitResult(result, result.RunID), comparableSubmitResult(baselineResult, baselineResult.RunID)) {
					t.Fatalf("result %+v, want the answer without a run record %+v", result, baselineResult)
				}
			}
			if f.jobRequests.Load() != 1 || baseline.jobRequests.Load() != 1 {
				t.Fatalf("Nomad got %d and %d job requests, want one of each", f.jobRequests.Load(), baseline.jobRequests.Load())
			}
			admitCalls := f.runs.callsOf("AdmitRun")
			if len(admitCalls) != 1 {
				t.Fatalf("AdmitRun calls %+v, want one", admitCalls)
			}
			runID := admitCalls[0].opening.RunID
			handoffCalls := f.runs.callsOf("SetHandoff")
			if row.accepted {
				if len(handoffCalls) != 1 || handoffCalls[0].runID != runID || handoffCalls[0].handoff != controlstate.HandoffConfirmed {
					t.Fatalf("SetHandoff calls %+v, want one confirmed for run %q", handoffCalls, runID)
				}
				handoff, ok := f.runs.handoffOf(runID)
				if !ok || handoff != controlstate.HandoffConfirmed {
					t.Fatalf("stored handoff %q (%t), want confirmed", handoff, ok)
				}
				if got := baseline.runs.callsOf("SetHandoff"); len(got) != 0 {
					t.Fatalf("the control without run records called SetHandoff %+v", got)
				}
			} else {
				if len(handoffCalls) != 0 {
					t.Fatalf("SetHandoff calls %+v, want none", handoffCalls)
				}
				if _, ok := f.runs.handoffOf(runID); ok {
					t.Fatalf("a failed register stored the handoff of run %q", runID)
				}
				record, err := f.runs.Run(context.Background(), runID)
				if err != nil || record.Handoff != controlstate.HandoffNotConfirmed {
					t.Fatalf("run record %+v, %v, want an unconfirmed handoff", record, err)
				}
				entries := recordedEntries(t, f.record)
				if len(entries) != 2 || entries[0].Outcome != controlstate.DecisionAdmit || entries[1].Outcome != controlstate.DecisionUnknown {
					t.Fatalf("decision record holds %+v, want the admit and the unknown outcome", entries)
				}
			}
		})
	}
	t.Run("the request ends while Nomad works", func(t *testing.T) {
		result, refusal, f := submitWithNomadWorking(t, true)
		baselineResult, baselineRefusal, baseline := submitWithNomadWorking(t, false)
		if refusal == nil || baselineRefusal == nil {
			t.Fatalf("refusal %+v, baseline refusal %+v, want a refusal", refusal, baselineRefusal)
		}
		if *refusal != *baselineRefusal {
			t.Fatalf("refusal %+v, want the answer without a run record %+v", refusal, baselineRefusal)
		}
		if refusal.Status != http.StatusServiceUnavailable || refusal.Code != codeSubmissionFailed || refusal.Message != "execution submission failed" {
			t.Fatalf("refusal %+v, want the fixed submission failure", refusal)
		}
		if result != (SubmitResult{}) || baselineResult != (SubmitResult{}) {
			t.Fatalf("result %+v, baseline %+v, want a refused submit", result, baselineResult)
		}
		if f.jobRequests.Load() != 1 || baseline.jobRequests.Load() != 1 {
			t.Fatalf("Nomad got %d and %d job requests, want one of each", f.jobRequests.Load(), baseline.jobRequests.Load())
		}
		admitCalls := f.runs.callsOf("AdmitRun")
		if len(admitCalls) != 1 {
			t.Fatalf("AdmitRun calls %+v, want one", admitCalls)
		}
		if handoffCalls := f.runs.callsOf("SetHandoff"); len(handoffCalls) != 0 {
			t.Fatalf("SetHandoff calls %+v, want none", handoffCalls)
		}
		if _, ok := f.runs.handoffOf(admitCalls[0].opening.RunID); ok {
			t.Fatalf("the interrupted register stored the handoff of run %q", admitCalls[0].opening.RunID)
		}
		entries := recordedEntries(t, f.record)
		if len(entries) != 2 || entries[0].Outcome != controlstate.DecisionAdmit || entries[1].Outcome != controlstate.DecisionUnknown {
			t.Fatalf("decision record holds %+v, want the admit and the unknown outcome", entries)
		}
	})
}

func submitWithNomadWorking(t *testing.T, withRuns bool) (SubmitResult, *Error, *runRecordFixture) {
	t.Helper()
	f := newRunRecordFixtureOf(t, withRuns)
	ctx, cancel := context.WithCancel(f.context())
	f.ctx = ctx
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	letGo := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(func() {
		cancel()
		letGo()
	})
	f.onNomad("/v1/jobs", func(request *http.Request, _ http.RoundTripper) (*http.Response, error) {
		f.jobRequests.Add(1)
		close(entered)
		<-request.Context().Done()
		<-release
		return nil, request.Context().Err()
	})
	done := make(chan struct {
		result  SubmitResult
		refusal *Error
	}, 1)
	go func() {
		result, refusal := f.service.Submit(f.ctx, f.request)
		done <- struct {
			result  SubmitResult
			refusal *Error
		}{result: result, refusal: refusal}
	}()
	select {
	case <-entered:
	case outcome := <-done:
		t.Fatalf("Submit answered result %+v, refusal %+v before Nomad got the job", outcome.result, outcome.refusal)
	case <-time.After(60 * time.Second):
		t.Fatal("Nomad did not receive the job within 60 s")
	}
	cancel()
	letGo()
	select {
	case outcome := <-done:
		return outcome.result, outcome.refusal, f
	case <-time.After(60 * time.Second):
		t.Fatal("Submit did not answer within 60 s")
		return SubmitResult{}, nil, f
	}
}

func TestSubmitAdmitRunFailureAdmitsNothing(t *testing.T) {
	const canary = "CANARY_ADMIT_RETURN_DATA_9c"
	for name, failure := range map[string]error{
		"a plain failure":     errors.New("the disk is full"),
		"a failed commit":     fmt.Errorf("%w: the disk stopped", controlstate.ErrCommitUnknown),
		"a full record":       fmt.Errorf("%w: 1000000 entries", controlstate.ErrRecordFull),
		"a closed database":   fmt.Errorf("%w: it was closed", controlstate.ErrClosed),
		"a damaged database":  fmt.Errorf("%w: a page is missing", controlstate.ErrCorrupt),
		"a busy database":     fmt.Errorf("%w: it waits for the disk", controlstate.ErrUnavailable),
		"a run with a record": fmt.Errorf("%w: run-0123456789abcdef", controlstate.ErrRunRecorded),
	} {
		t.Run(name, func(t *testing.T) {
			logs := captureLog(t)
			f := newRunRecordFixture(t)
			f.body = []byte("CANARY_REQUEST_BODY_3d")
			f.ctx = f.context()
			f.runs.admit = func(context.Context, controlstate.Decision, controlstate.RunOpening) (controlstate.StoredDecision, controlstate.DecisionRoom, error) {
				return controlstate.StoredDecision{
						Sequence: 987654,
						Hash:     [32]byte{1, 2, 3},
						Entry:    []byte(canary),
					},
					controlstate.DecisionRoom{Record: 555555, Caller: 444444},
					failure
			}
			result, refusal := f.submit()
			want := decisionRecordUnavailableError()
			if refusal == nil || *refusal != *want {
				t.Fatalf("refusal %+v, want %+v", refusal, want)
			}
			if result != (SubmitResult{}) {
				t.Fatalf("result %+v, want the zero result", result)
			}
			if len(f.runs.callsOf("SetHandoff")) != 0 || len(f.runs.callsOf("AppendDecision")) != 0 {
				t.Fatalf("run record calls %+v, want only AdmitRun", f.runs.callList())
			}
			if calls := f.runs.callsOf("AdmitRun"); len(calls) != 1 {
				t.Fatalf("AdmitRun calls %+v, want one", calls)
			}
			if f.jobRequests.Load() != 0 || f.nomad.count() != 0 {
				t.Fatalf("Nomad got %d job requests and %d jobs, want none", f.jobRequests.Load(), f.nomad.count())
			}
			assertDirectoryEmpty(t, f.stagingRoot)
			if entries := recordedEntries(t, f.record); len(entries) != 0 {
				t.Fatalf("decision record holds %+v, want no entry", entries)
			}
			requireLogLine(t, logs.String(), "es decision: ES could not record a decision (submit, admit, trace "+testTraceID+"): "+failure.Error())
			if strings.Contains(logs.String(), canary) {
				t.Fatalf("the log holds data of the failed AdmitRun: %q", logs.String())
			}
			for _, data := range []string{canary, "987654", "555555", "444444"} {
				if strings.Contains(refusal.Message, data) || strings.Contains(logs.String(), data) {
					t.Fatalf("the answer or log holds data of the failed AdmitRun: %q, %+v", logs.String(), refusal)
				}
			}
		})
	}
}

func TestSubmitHandoffFailureKeepsAnswerAndLogsOneLine(t *testing.T) {
	const errText = "the database refused the handoff"
	t.Run("confirmed", func(t *testing.T) {
		const canary = "CANARY_CONFIRMED_REQUEST_4f"
		logs := captureLog(t)
		f := newRunRecordFixture(t)
		f.body = []byte(canary)
		f.ctx = f.context()
		f.runs.setHandoff = func(context.Context, string, controlstate.RunHandoff) error {
			return errors.New(errText)
		}
		result, refusal := f.submit()
		if refusal != nil {
			t.Fatalf("submit: %+v", refusal)
		}
		if result.RunID == "" || !result.Success || !result.Submitted || result.Status != "submitted" || result.AuthorityHandoff == nil {
			t.Fatalf("result %+v, want the success receipt", result)
		}
		baselineResult, baselineRefusal, _ := submitRunRecordCase(t, false, func(*testing.T, *runRecordFixture) func() { return nil })
		if baselineRefusal != nil || !baselineResult.Success {
			t.Fatalf("control submit: result %+v, refusal %+v", baselineResult, baselineRefusal)
		}
		if !reflect.DeepEqual(comparableSubmitResult(result, result.RunID), comparableSubmitResult(baselineResult, baselineResult.RunID)) {
			t.Fatalf("result %+v, want the answer without a run record %+v", result, baselineResult)
		}
		if f.nomad.count() != 1 || f.jobRequests.Load() != 1 {
			t.Fatalf("Nomad got %d job requests and %d jobs, want one of each", f.jobRequests.Load(), f.nomad.count())
		}
		roots, err := os.ReadDir(f.stagingRoot)
		if err != nil {
			t.Fatal(err)
		}
		if len(roots) != 1 || !roots[0].IsDir() || roots[0].Name() != result.RunID {
			t.Fatalf("staging root holds %v, want the retained run root %q", roots, result.RunID)
		}
		handoffCalls := f.runs.callsOf("SetHandoff")
		if len(handoffCalls) != 1 || handoffCalls[0].handoff != controlstate.HandoffConfirmed {
			t.Fatalf("SetHandoff calls %+v, want one confirmed", handoffCalls)
		}
		line := requireLogPrefixLine(t, logs.String(), "es run record: ")
		if !strings.Contains(line, handoffCalls[0].runID) || !strings.Contains(line, errText) {
			t.Fatalf("log line %q, want the run ID and the error", line)
		}
		if strings.Contains(line, canary) || strings.Contains(line, testTraceID) {
			t.Fatalf("log line %q holds the request", line)
		}
	})
	t.Run("never taken", func(t *testing.T) {
		const canary = "CANARY_NEVER_TAKEN_REQUEST_6a"
		logs := captureLog(t)
		setup := func(t *testing.T, f *runRecordFixture) func() {
			f.body = []byte(canary)
			f.ctx = f.context()
			f.runs.beforeAdmit = func(_ context.Context, _ controlstate.Decision, opening controlstate.RunOpening) {
				if err := os.Mkdir(filepath.Join(f.stagingRoot, opening.RunID), 0o700); err != nil {
					t.Fatalf("create the run root: %v", err)
				}
			}
			return nil
		}
		f := newRunRecordFixture(t)
		setup(t, f)
		f.runs.setHandoff = func(context.Context, string, controlstate.RunHandoff) error {
			return errors.New(errText)
		}
		result, refusal := f.submit()
		_, baselineRefusal, _ := submitRunRecordCase(t, false, setup)
		if refusal == nil || baselineRefusal == nil || *refusal != *baselineRefusal {
			t.Fatalf("refusal %+v, want the answer without a run record %+v", refusal, baselineRefusal)
		}
		if refusal.Status != http.StatusInternalServerError || refusal.Code != codeSubmissionFailed || refusal.Message != "claim execution staging root failed" {
			t.Fatalf("refusal %+v, want the staging claim failure", refusal)
		}
		if result != (SubmitResult{}) {
			t.Fatalf("result %+v, want the zero result", result)
		}
		admitCalls := f.runs.callsOf("AdmitRun")
		if len(admitCalls) != 1 {
			t.Fatalf("AdmitRun calls %+v, want one", admitCalls)
		}
		runID := admitCalls[0].opening.RunID
		handoffCalls := f.runs.callsOf("SetHandoff")
		if len(handoffCalls) != 1 || handoffCalls[0].runID != runID || handoffCalls[0].handoff != controlstate.HandoffNeverTaken {
			t.Fatalf("SetHandoff calls %+v, want one never_taken for run %q", handoffCalls, runID)
		}
		entries := recordedEntries(t, f.record)
		if len(entries) != 2 || entries[1].Outcome != controlstate.DecisionRefuse {
			t.Fatalf("decision record holds %+v, want the admit and the refusal", entries)
		}
		line := requireLogPrefixLine(t, logs.String(), "es run record: ")
		if !strings.Contains(line, runID) || !strings.Contains(line, errText) {
			t.Fatalf("log line %q, want the run ID and the error", line)
		}
		if strings.Contains(line, canary) || strings.Contains(line, testTraceID) {
			t.Fatalf("log line %q holds the request", line)
		}
	})
	t.Run("a refusal entry that cannot be stored still stores the handoff", func(t *testing.T) {
		logs := captureLog(t)
		setup := func(t *testing.T, f *runRecordFixture) func() {
			f.runs.beforeAdmit = func(_ context.Context, _ controlstate.Decision, opening controlstate.RunOpening) {
				if err := os.Mkdir(filepath.Join(f.stagingRoot, opening.RunID), 0o700); err != nil {
					t.Fatalf("create the run root: %v", err)
				}
			}
			return nil
		}
		f := newRunRecordFixture(t)
		setup(t, f)
		f.runs.appendDecision = func(context.Context, controlstate.Decision) (controlstate.StoredDecision, controlstate.DecisionRoom, error) {
			return controlstate.StoredDecision{Sequence: 123456, Entry: []byte("CANARY_APPEND_RETURN_7b")},
				controlstate.DecisionRoom{Record: 333333, Caller: 222222},
				errors.New("no room")
		}
		result, refusal := f.submit()
		_, baselineRefusal, _ := submitRunRecordCase(t, false, setup)
		if refusal == nil || baselineRefusal == nil || *refusal != *baselineRefusal {
			t.Fatalf("refusal %+v, want the answer without a run record %+v", refusal, baselineRefusal)
		}
		if refusal.Status != http.StatusInternalServerError || refusal.Code != codeSubmissionFailed || refusal.Message != "claim execution staging root failed" {
			t.Fatalf("refusal %+v, want the staging claim failure", refusal)
		}
		if result != (SubmitResult{}) {
			t.Fatalf("result %+v, want the zero result", result)
		}
		admitCalls := f.runs.callsOf("AdmitRun")
		if len(admitCalls) != 1 {
			t.Fatalf("AdmitRun calls %+v, want one", admitCalls)
		}
		runID := admitCalls[0].opening.RunID
		handoffCalls := f.runs.callsOf("SetHandoff")
		if len(handoffCalls) != 1 || handoffCalls[0].runID != runID || handoffCalls[0].handoff != controlstate.HandoffNeverTaken {
			t.Fatalf("SetHandoff calls %+v, want one never_taken for run %q", handoffCalls, runID)
		}
		handoff, ok := f.runs.handoffOf(runID)
		if !ok || handoff != controlstate.HandoffNeverTaken {
			t.Fatalf("stored handoff %q (%t), want never_taken", handoff, ok)
		}
		if entries := recordedEntries(t, f.record); len(entries) != 1 || entries[0].Outcome != controlstate.DecisionAdmit {
			t.Fatalf("decision record holds %+v, want the admit only", entries)
		}
		requireLogLine(t, logs.String(), "es decision: ES could not record a decision (submit, refuse, trace "+testTraceID+"): no room")
		requireNoLogPrefixLine(t, logs.String(), "es run record: ")
		if strings.Contains(logs.String(), "CANARY_APPEND_RETURN_7b") {
			t.Fatalf("the log holds data of the failed AppendDecision: %q", logs.String())
		}
		if strings.Contains(refusal.Message, "CANARY_APPEND_RETURN_7b") {
			t.Fatalf("the refusal holds data of the failed AppendDecision: %+v", refusal)
		}
	})
}

func TestSubmitDoesNotStoreNeverTakenWhenAPanicEndsTheHandoff(t *testing.T) {
	const panicValue = "the validation hook panicked"
	f := newRunRecordFixture(t)
	beforeStagingHandoffValidationForTest = func(*stagingCustody) {
		panic(panicValue)
	}
	t.Cleanup(func() {
		beforeStagingHandoffValidationForTest = nil
	})
	var recovered any
	var result SubmitResult
	var refusal *Error
	func() {
		defer func() {
			recovered = recover()
		}()
		result, refusal = f.submit()
	}()
	if recovered != panicValue {
		t.Fatalf("recovered %v with result %+v and refusal %+v, want the panic %q", recovered, result, refusal, panicValue)
	}
	settleRunHandoffs(t, f.service)
	if calls := f.runs.callsOf("SetHandoff"); len(calls) != 0 {
		t.Fatalf("SetHandoff calls %+v, want none after a panic", calls)
	}
	if f.jobRequests.Load() != 0 || f.nomad.count() != 0 {
		t.Fatalf("Nomad got %d job requests and %d jobs, want none", f.jobRequests.Load(), f.nomad.count())
	}
	entries := recordedEntries(t, f.record)
	if len(entries) != 1 || entries[0].Outcome != controlstate.DecisionAdmit {
		t.Fatalf("decision record holds %+v, want the admit only", entries)
	}
}

func TestSetRunHandoffWithoutARunStoresNothing(t *testing.T) {
	runs := &submitRunRecords{openings: map[string]controlstate.RunOpening{}, handoffs: map[string]controlstate.RunHandoff{}}
	d := &decision{runs: runs}
	d.setRunHandoff(controlstate.HandoffConfirmed)
	if calls := runs.callsOf("SetHandoff"); len(calls) != 0 {
		t.Fatalf("SetHandoff calls %+v, want none without a run", calls)
	}
}

func TestSubmitUnknownOutcomeEntryFailureKeepsItsAnswer(t *testing.T) {
	const canary = "CANARY_UNKNOWN_ENTRY_8d"
	logs := captureLog(t)
	f := newRunRecordFixture(t)
	f.onNomad("/v1/jobs", func(*http.Request, http.RoundTripper) (*http.Response, error) {
		f.jobRequests.Add(1)
		return nil, errors.New("the connection broke")
	})
	f.runs.appendDecision = func(context.Context, controlstate.Decision) (controlstate.StoredDecision, controlstate.DecisionRoom, error) {
		return controlstate.StoredDecision{Sequence: 111111, Entry: []byte(canary)},
			controlstate.DecisionRoom{Record: 222222, Caller: 333333},
			errors.New("no room")
	}
	result, refusal := f.submit()
	baselineResult, baselineRefusal := submitBrokenNomad(t, false)
	if refusal == nil || baselineRefusal == nil || *refusal != *baselineRefusal {
		t.Fatalf("refusal %+v, want the answer without a run record %+v", refusal, baselineRefusal)
	}
	if result != (SubmitResult{}) || baselineResult != (SubmitResult{}) {
		t.Fatalf("result %+v, baseline %+v, want a refused submit", result, baselineResult)
	}
	admitCalls := f.runs.callsOf("AdmitRun")
	if len(admitCalls) != 1 {
		t.Fatalf("AdmitRun calls %+v, want one", admitCalls)
	}
	if handoffCalls := f.runs.callsOf("SetHandoff"); len(handoffCalls) != 0 {
		t.Fatalf("SetHandoff calls %+v, want none", handoffCalls)
	}
	if _, ok := f.runs.handoffOf(admitCalls[0].opening.RunID); ok {
		t.Fatalf("a failed unknown entry stored the handoff of run %q", admitCalls[0].opening.RunID)
	}
	appendCalls := f.runs.callsOf("AppendDecision")
	if len(appendCalls) != 1 || appendCalls[0].entry.Outcome != controlstate.DecisionUnknown {
		t.Fatalf("AppendDecision calls %+v, want one unknown outcome", appendCalls)
	}
	entries := recordedEntries(t, f.record)
	if len(entries) != 1 || entries[0].Outcome != controlstate.DecisionAdmit {
		t.Fatalf("decision record holds %+v, want the admit only", entries)
	}
	requireLogLine(t, logs.String(), "es decision: ES could not record a decision (submit, unknown, trace "+testTraceID+"): no room")
	requireNoLogPrefixLine(t, logs.String(), "es run record: ")
	if strings.Contains(logs.String(), canary) || strings.Contains(refusal.Message, canary) {
		t.Fatalf("the answer or log holds data of the failed AppendDecision: %q, %+v", logs.String(), refusal)
	}
}

func submitBrokenNomad(t *testing.T, withRuns bool) (SubmitResult, *Error) {
	t.Helper()
	result, refusal, _ := submitRunRecordCase(t, withRuns, func(t *testing.T, f *runRecordFixture) func() {
		f.onNomad("/v1/jobs", func(*http.Request, http.RoundTripper) (*http.Response, error) {
			f.jobRequests.Add(1)
			return nil, errors.New("the connection broke")
		})
		return nil
	})
	return result, refusal
}

func TestSubmitStoresConfirmedHandoffWhenCallerLeavesAfterNomadAccepted(t *testing.T) {
	t.Run("the caller leaves", func(t *testing.T) {
		f, callerCtx := newCallerLeavingFixture(t)
		result, refusal := f.submit()
		if refusal != nil {
			t.Fatalf("submit: %+v", refusal)
		}
		if callerCtx.Err() == nil {
			t.Fatal("control: the caller did not leave before the handoff")
		}
		if result.RunID == "" || !result.Submitted {
			t.Fatalf("result %+v, want a submitted run", result)
		}
		calls := f.runs.callsOf("SetHandoff")
		if len(calls) != 1 || calls[0].handoff != controlstate.HandoffConfirmed {
			t.Fatalf("SetHandoff calls %+v, want one confirmed", calls)
		}
		handoff, ok := f.runs.handoffOf(result.RunID)
		if !ok || handoff != controlstate.HandoffConfirmed {
			t.Fatalf("stored handoff %q (%t), want confirmed", handoff, ok)
		}
	})
}

// The write of a handoff does not hold up the answer to its submit by itself,
// however long it takes, and it is done once the disk goes on, also when the
// caller has left by then. The stand-in stores handoffs apart from the record of
// admission decisions. In ES both are in one database, so a refusal, which has an
// entry of its own, can wait there for the handoff.
func TestSubmitAnswersWhileTheHandoffWaitsForTheDisk(t *testing.T) {
	for _, test := range []struct {
		name    string
		handoff controlstate.RunHandoff
		setup   func(t *testing.T, f *runRecordFixture)
		refusal *Error
	}{
		{name: "Nomad took the job", handoff: controlstate.HandoffConfirmed},
		{
			name: "ES did not try to send the job", handoff: controlstate.HandoffNeverTaken,
			setup: func(t *testing.T, f *runRecordFixture) {
				f.runs.beforeAdmit = func(_ context.Context, _ controlstate.Decision, opening controlstate.RunOpening) {
					if err := os.Mkdir(filepath.Join(f.stagingRoot, opening.RunID), 0o700); err != nil {
						t.Errorf("create the run root: %v", err)
					}
				}
			},
			refusal: stagingClaimSubmissionError(nil),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRunRecordFixture(t)
			if test.setup != nil {
				test.setup(t, f)
			}
			callerCtx, leave := context.WithCancel(f.context())
			defer leave()
			entered := make(chan struct{})
			goOn := make(chan struct{})
			letGo := sync.OnceFunc(func() { close(goOn) })
			t.Cleanup(letGo)
			f.runs.setHandoff = func(ctx context.Context, _ string, _ controlstate.RunHandoff) error {
				close(entered)
				<-goOn
				return ctx.Err()
			}
			type outcome struct {
				result  SubmitResult
				refusal *Error
			}
			done := make(chan outcome, 1)
			go func() {
				result, refusal := f.service.Submit(callerCtx, f.request)
				done <- outcome{result, refusal}
			}()
			var got outcome
			select {
			case got = <-done:
			case <-time.After(20 * time.Second):
				t.Fatal("Submit did not answer within 20 s while the handoff waited")
			}
			select {
			case <-entered:
			case <-time.After(60 * time.Second):
				t.Fatal("control: the handoff did not reach the disk within 60 s")
			}
			admits := f.runs.callsOf("AdmitRun")
			if len(admits) != 1 {
				t.Fatalf("AdmitRun calls %+v, want one", admits)
			}
			runID := admits[0].opening.RunID
			if test.refusal == nil {
				if got.refusal != nil || !got.result.Submitted || got.result.RunID != runID {
					t.Fatalf("answer %+v, refusal %+v, want the run ID %s", got.result, got.refusal, runID)
				}
			} else if got.refusal == nil || *got.refusal != *test.refusal || got.result != (SubmitResult{}) {
				t.Fatalf("answer %+v, refusal %+v, want %+v", got.result, got.refusal, test.refusal)
			}
			if handoff, ok := f.runs.handoffOf(runID); ok {
				t.Fatalf("the handoff is stored as %q before the disk went on", handoff)
			}
			leave()
			letGo()
			settleRunHandoffs(t, f.service)
			if handoff, ok := f.runs.handoffOf(runID); !ok || handoff != test.handoff {
				t.Fatalf("stored handoff %q (%t), want %s", handoff, ok, test.handoff)
			}
			if calls := f.runs.callsOf("SetHandoff"); len(calls) != 1 {
				t.Fatalf("SetHandoff calls %+v, want one", calls)
			}
		})
	}
}

func TestSubmitStoresConfirmedHandoffWhenDeadlinePassedAfterNomadAccepted(t *testing.T) {
	f := newRunRecordFixture(t)
	callerCtx := newControlledDeadlineContext(f.context(), time.Now().Add(time.Hour))
	f.ctx = callerCtx
	f.runs.setHandoff = func(ctx context.Context, _ string, _ controlstate.RunHandoff) error {
		if callerCtx.Err() != context.DeadlineExceeded {
			return errors.New("control: the deadline had not passed")
		}
		if ctx.Err() != nil {
			return errors.New("the handoff context has an error")
		}
		if _, ok := ctx.Deadline(); ok {
			return errors.New("the handoff context keeps a deadline")
		}
		return nil
	}
	f.onNomad("/v1/jobs", func(request *http.Request, next http.RoundTripper) (*http.Response, error) {
		response, err := next.RoundTrip(request)
		if err != nil {
			return nil, err
		}
		response.Body = &onCloseBody{ReadCloser: response.Body, onClose: callerCtx.expire}
		return response, nil
	})
	result, refusal := f.submit()
	if refusal != nil {
		t.Fatalf("submit: %+v", refusal)
	}
	if callerCtx.Err() != context.DeadlineExceeded {
		t.Fatalf("control: the deadline is %v, want passed", callerCtx.Err())
	}
	if result.RunID == "" || !result.Submitted {
		t.Fatalf("result %+v, want a submitted run", result)
	}
	calls := f.runs.callsOf("SetHandoff")
	if len(calls) != 1 || calls[0].handoff != controlstate.HandoffConfirmed {
		t.Fatalf("SetHandoff calls %+v, want one confirmed", calls)
	}
	handoff, ok := f.runs.handoffOf(result.RunID)
	if !ok || handoff != controlstate.HandoffConfirmed {
		t.Fatalf("stored handoff %q (%t), want confirmed", handoff, ok)
	}
}

type cryptoRandReaderFunc func([]byte) (int, error)

func (f cryptoRandReaderFunc) Read(p []byte) (int, error) {
	return f(p)
}

func submitWhenCallerLeavesBeforeAdmit(t *testing.T, withRuns bool) (SubmitResult, *Error, *runRecordFixture) {
	t.Helper()
	f := newRunRecordFixtureOf(t, withRuns)
	callerCtx, leave := context.WithCancelCause(f.context())
	f.ctx = callerCtx
	previous := cryptorand.Reader
	canceled := false
	cryptorand.Reader = cryptoRandReaderFunc(func(p []byte) (int, error) {
		if !canceled && len(p) == 8 {
			leave(context.Canceled)
			canceled = true
		}
		return previous.Read(p)
	})
	defer func() {
		cryptorand.Reader = previous
	}()
	result, refusal := f.submit()
	return result, refusal, f
}

func TestSubmitStoresOpeningAndNeverTakenWhenCallerLeavesBeforeAdmit(t *testing.T) {
	result, refusal, f := submitWhenCallerLeavesBeforeAdmit(t, true)
	baselineResult, baselineRefusal, _ := submitWhenCallerLeavesBeforeAdmit(t, false)
	if refusal == nil || baselineRefusal == nil || *refusal != *baselineRefusal {
		t.Fatalf("refusal %+v, want the answer without a run record %+v", refusal, baselineRefusal)
	}
	if result != (SubmitResult{}) || baselineResult != (SubmitResult{}) {
		t.Fatalf("result %+v, baseline %+v, want a refused submit", result, baselineResult)
	}
	if refusal.Status != http.StatusInternalServerError || refusal.Code != codeSubmissionFailed ||
		refusal.Message != "the request ended before ES sent the run to Nomad, so no run was started: submit again" {
		t.Fatalf("refusal %+v, want the refusal of an ended request", refusal)
	}
	admitCalls := f.runs.callsOf("AdmitRun")
	if len(admitCalls) != 1 || admitCalls[0].opening.RunID == "" {
		t.Fatalf("AdmitRun calls %+v, want one with a run ID", admitCalls)
	}
	runID := admitCalls[0].opening.RunID
	record, err := f.runs.Run(context.Background(), runID)
	if err != nil || record.Submitter != testGrantCaller {
		t.Fatalf("run record %+v, %v, want the opening of the admitted run", record, err)
	}
	handoffCalls := f.runs.callsOf("SetHandoff")
	if len(handoffCalls) != 1 || handoffCalls[0].runID != runID || handoffCalls[0].handoff != controlstate.HandoffNeverTaken {
		t.Fatalf("SetHandoff calls %+v, want one never_taken for run %q", handoffCalls, runID)
	}
	handoff, ok := f.runs.handoffOf(runID)
	if !ok || handoff != controlstate.HandoffNeverTaken {
		t.Fatalf("stored handoff %q (%t), want never_taken", handoff, ok)
	}
	if f.jobRequests.Load() != 0 || f.nomad.count() != 0 {
		t.Fatalf("Nomad got %d job requests and %d jobs, want none", f.jobRequests.Load(), f.nomad.count())
	}
}

func newCallerLeavingFixture(t *testing.T) (*runRecordFixture, context.Context) {
	t.Helper()
	f := newRunRecordFixture(t)
	callerCtx, cancel := context.WithCancel(f.context())
	t.Cleanup(cancel)
	f.ctx = callerCtx
	f.runs.setHandoff = func(ctx context.Context, _ string, _ controlstate.RunHandoff) error {
		if callerCtx.Err() == nil {
			return errors.New("control: the caller had not left")
		}
		if ctx.Err() != nil {
			return errors.New("the handoff context was canceled")
		}
		return nil
	}
	f.onNomad("/v1/jobs", func(request *http.Request, next http.RoundTripper) (*http.Response, error) {
		response, err := next.RoundTrip(request)
		if err != nil {
			return nil, err
		}
		response.Body = &onCloseBody{ReadCloser: response.Body, onClose: cancel}
		return response, nil
	})
	return f, callerCtx
}

type onCloseBody struct {
	io.ReadCloser
	once    sync.Once
	onClose func()
}

func (b *onCloseBody) Close() error {
	b.once.Do(b.onClose)
	return b.ReadCloser.Close()
}

type controlledDeadlineContext struct {
	context.Context
	mu       sync.Mutex
	deadline time.Time
	expired  bool
	done     chan struct{}
}

func newControlledDeadlineContext(parent context.Context, deadline time.Time) *controlledDeadlineContext {
	return &controlledDeadlineContext{Context: parent, deadline: deadline, done: make(chan struct{})}
}

func (c *controlledDeadlineContext) Deadline() (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.deadline, true
}

func (c *controlledDeadlineContext) Done() <-chan struct{} {
	return c.done
}

func (c *controlledDeadlineContext) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.expired {
		return context.DeadlineExceeded
	}
	return nil
}

func (c *controlledDeadlineContext) expire() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.expired {
		return
	}
	c.expired = true
	c.deadline = time.Now().Add(-time.Second)
	close(c.done)
}

func TestSubmitWithoutRunRecordsUsesDecisionRecordAsBefore(t *testing.T) {
	t.Run("an accepted submit", func(t *testing.T) {
		f := newRunRecordFixtureOf(t, false)
		result, refusal := f.submit()
		if refusal != nil {
			t.Fatalf("submit: %+v", refusal)
		}
		calls := f.runs.callList()
		if len(calls) != 1 || calls[0].method != "AppendDecision" || calls[0].entry.Outcome != controlstate.DecisionAdmit {
			t.Fatalf("record calls %+v, want one admit append", calls)
		}
		if calls[0].entry.Run == nil || calls[0].entry.Run.ID != result.RunID {
			t.Fatalf("admit entry %+v, want run %q", calls[0].entry, result.RunID)
		}
		want := f.entry(OperationSubmit, knowsMountPublisher)
		want.Run = &controlstate.DecisionRun{ID: result.RunID}
		requireEntries(t, f.record, want)
	})
	t.Run("a refused submit", func(t *testing.T) {
		f := newRunRecordFixtureOf(t, false)
		f.service.cfg.AdmissionPolicy = nil
		result, refusal := f.submit()
		assertAdmissionError(t, refusal, http.StatusForbidden, codeNetworkAccessNotGranted)
		if result != (SubmitResult{}) {
			t.Fatalf("result %+v, want the zero result", result)
		}
		calls := f.runs.callList()
		if len(calls) != 1 || calls[0].method != "AppendDecision" || calls[0].entry.Outcome != controlstate.DecisionRefuse {
			t.Fatalf("record calls %+v, want one refusal append", calls)
		}
		want := refusedAt(f.entry(OperationSubmit, knowsProfile), "network_grant", refusal.Status, refusal.Code, refusal.Message)
		requireEntries(t, f.record, want)
	})
}

func TestPrepareAndRefusalsNeverWriteRunRecords(t *testing.T) {
	t.Run("prepare", func(t *testing.T) {
		f := newRunRecordFixture(t)
		if _, refusal := f.run(OperationPrepare); refusal != nil {
			t.Fatalf("prepare: %+v", refusal)
		}
		calls := f.runs.callList()
		if len(calls) != 1 || calls[0].method != "AppendDecision" ||
			calls[0].entry.Operation != OperationPrepare || calls[0].entry.Outcome != controlstate.DecisionAdmit {
			t.Fatalf("record calls %+v, want one prepare admit append", calls)
		}
		want := f.entry(OperationPrepare, knowsLane)
		requireEntries(t, f.record, want)
	})
	t.Run("submit refusal", func(t *testing.T) {
		f := newRunRecordFixture(t)
		f.service.cfg.AdmissionPolicy = nil
		_, refusal := f.submit()
		assertAdmissionError(t, refusal, http.StatusForbidden, codeNetworkAccessNotGranted)
		calls := f.runs.callList()
		if len(calls) != 1 || calls[0].method != "AppendDecision" || calls[0].entry.Outcome != controlstate.DecisionRefuse {
			t.Fatalf("record calls %+v, want one refusal append", calls)
		}
	})
	for _, jobMode := range []string{"", "absent"} {
		for _, kept := range []bool{false, true} {
			for _, route := range lifecycleRoutes {
				name := route.name + " about a run without a record"
				if jobMode == "absent" {
					name += " or a job"
				}
				if kept {
					name += ", result kept"
				}
				t.Run(name, func(t *testing.T) {
					records, nomad := newAccessRunRecords(), newAccessNomad()
					if jobMode != "" {
						nomad.jobMode = jobMode
					}
					fixture := newAccessRouteFixtureWithoutKeptResult
					if kept {
						fixture = newAccessRouteFixture
					}
					service, locator := fixture(t, records, nomad)
					_, err := callSettled(t, route, service, testCallerContext(), locator.RunID)
					t.Logf("%s: %+v", name, err)
					admitCalls, runCalls, _, setCalls := records.snapshot()
					if admitCalls != 0 || len(setCalls) != 0 {
						t.Fatalf("%d AdmitRun calls and the SetHandoff calls %+v, want none", admitCalls, setCalls)
					}
					if len(runCalls) != 1 {
						t.Fatalf("control: %s read the run records %d times, want once", route.name, len(runCalls))
					}
				})
			}
		}
	}
}
