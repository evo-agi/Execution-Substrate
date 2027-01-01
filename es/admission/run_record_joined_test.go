package admission

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"execution-substrate/es/controlstate"
)

type joinedRunRecordNomad struct {
	mu                 sync.Mutex
	requests           []string
	jobs               map[string]map[string]any
	refuseRegistration bool
	forgetJob          bool
	answer503          bool
}

func newJoinedRunRecordNomad() *joinedRunRecordNomad {
	return &joinedRunRecordNomad{jobs: map[string]map[string]any{}}
}

func (n *joinedRunRecordNomad) logRequest(r *http.Request) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.requests = append(n.requests, r.Method+" "+r.URL.Path)
}

func (n *joinedRunRecordNomad) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n.logRequest(r)
	n.mu.Lock()
	answer503 := n.answer503
	n.mu.Unlock()
	if answer503 {
		http.Error(w, "nomad unavailable", http.StatusServiceUnavailable)
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/jobs":
		var submitted struct {
			Job map[string]any `json:"Job"`
		}
		if err := json.NewDecoder(r.Body).Decode(&submitted); err != nil {
			http.Error(w, "invalid job body", http.StatusBadRequest)
			return
		}
		job := submitted.Job
		if job == nil {
			http.Error(w, "job is missing", http.StatusBadRequest)
			return
		}
		jobID, _ := job["ID"].(string)
		if jobID == "" {
			http.Error(w, "job has no ID", http.StatusBadRequest)
			return
		}
		job["Status"] = "running"
		job["ModifyIndex"] = float64(7)
		if _, ok := job["Meta"]; !ok {
			job["Meta"] = map[string]any{}
		}
		if _, ok := job["TaskGroups"]; !ok {
			job["TaskGroups"] = []any{}
		}
		n.mu.Lock()
		n.jobs[jobID] = job
		refuse := n.refuseRegistration
		n.mu.Unlock()
		if refuse {
			http.Error(w, "registration refused", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"EvalID":"eval-run-record-joined"}`))
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/job/"):
		rest := strings.TrimPrefix(r.URL.Path, "/v1/job/")
		if strings.HasSuffix(rest, "/allocations") {
			jobID := strings.TrimSuffix(rest, "/allocations")
			n.mu.Lock()
			_, exists := n.jobs[jobID]
			forget := n.forgetJob
			n.mu.Unlock()
			if forget || !exists {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[]`))
			return
		}
		n.mu.Lock()
		job, exists := n.jobs[rest]
		forget := n.forgetJob
		var payload []byte
		var marshalErr error
		if exists && !forget {
			payload, marshalErr = json.Marshal(job)
		}
		n.mu.Unlock()
		if forget || !exists {
			http.NotFound(w, r)
			return
		}
		if marshalErr != nil {
			http.Error(w, "invalid job", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/job/"):
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"EvalID":"eval-run-record-joined"}`))
	default:
		http.Error(w, "unexpected Nomad request", http.StatusInternalServerError)
	}
}

func (n *joinedRunRecordNomad) snapshot() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.requests...)
}

func (n *joinedRunRecordNomad) registrationCount() int {
	count := 0
	for _, request := range n.snapshot() {
		if request == "POST /v1/jobs" {
			count++
		}
	}
	return count
}

func (n *joinedRunRecordNomad) setRefuseRegistration(refuse bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.refuseRegistration = refuse
}

func (n *joinedRunRecordNomad) setAnswer503(answer bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.answer503 = answer
}

func (n *joinedRunRecordNomad) setForgetJob(forget bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.forgetJob = forget
}

func (n *joinedRunRecordNomad) setSubmitter(submitter string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, job := range n.jobs {
		meta, _ := job["Meta"].(map[string]any)
		if meta == nil {
			meta = map[string]any{}
			job["Meta"] = meta
		}
		if submitter == "" {
			delete(meta, runSubmitterMetaKey)
		} else {
			meta[runSubmitterMetaKey] = submitter
		}
	}
}

func (n *joinedRunRecordNomad) addJob(runID string, submitter string) {
	jobID := "exec-" + runID
	meta := map[string]any{}
	if submitter != "" {
		meta[runSubmitterMetaKey] = submitter
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.jobs[jobID] = map[string]any{
		"ID":          jobID,
		"Name":        jobID,
		"Status":      "running",
		"ModifyIndex": float64(7),
		"Meta":        meta,
		"TaskGroups":  []any{},
	}
}

func (n *joinedRunRecordNomad) jobExists(runID string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	_, ok := n.jobs["exec-"+runID]
	return ok
}

func (n *joinedRunRecordNomad) metaSubmitter(runID string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	job, ok := n.jobs["exec-"+runID]
	if !ok {
		return ""
	}
	meta, _ := job["Meta"].(map[string]any)
	submitter, _ := meta[runSubmitterMetaKey].(string)
	return submitter
}

type joinedRunRecordFixture struct {
	*trustRecheckFixture
	stateDir       string
	database       controlstate.Database
	databaseClosed bool
	standIn        *joinedRunRecordNomad
}

func newJoinedRunRecordFixtureAt(
	t *testing.T,
	stateDir string,
	standIn *joinedRunRecordNomad,
) *joinedRunRecordFixture {
	t.Helper()
	base := newTrustRecheckFixture(t)
	database, err := controlstate.Open(context.Background(), stateDir)
	if err != nil {
		t.Fatalf("open installation database: %v", err)
	}
	base.service.decisions = database
	base.service.decisionConfig = &controlstate.DecisionConfig{Digest: labeledDigest("c0")}
	base.service.decisionRelease = &controlstate.DecisionRelease{
		Revision:   strings.Repeat("a", 40),
		Executable: strings.Repeat("e", 64),
	}
	base.service.runs = database
	base.service.resultAuth = syntheticResultAuthenticator()
	base.service.nomadClient = newResolvedPlanNomadClient(t, standIn)
	fixture := &joinedRunRecordFixture{
		trustRecheckFixture: base,
		stateDir:            stateDir,
		database:            database,
		standIn:             standIn,
	}
	t.Cleanup(func() {
		if fixture.databaseClosed {
			return
		}
		if closeErr := fixture.database.Close(); closeErr != nil {
			t.Errorf("close installation database: %v", closeErr)
		}
		fixture.databaseClosed = true
	})
	return fixture
}

func (f *joinedRunRecordFixture) stopDatabase(t *testing.T) {
	t.Helper()
	if f.databaseClosed {
		t.Fatal("control: database is already closed")
	}
	if err := f.database.Close(); err != nil {
		t.Fatalf("close installation database: %v", err)
	}
	f.databaseClosed = true
}

func withJoinedRunRecordDatabase(t *testing.T, stateDir string, use func(controlstate.Database)) {
	t.Helper()
	database, err := controlstate.Open(context.Background(), stateDir)
	if err != nil {
		t.Fatalf("open installation database: %v", err)
	}
	defer func() {
		if closeErr := database.Close(); closeErr != nil {
			t.Errorf("close installation database: %v", closeErr)
		}
	}()
	use(database)
}

func (f *joinedRunRecordFixture) submit(t *testing.T) (SubmitResult, *Error) {
	t.Helper()
	ctx := WithRequestBody(testCallerContext(), []byte("joined run record submit request"))
	result, refusal := f.service.Submit(ctx, f.request)
	settleRunHandoffs(t, f.service)
	return result, refusal
}

func (f *joinedRunRecordFixture) submitSuccess(t *testing.T) string {
	t.Helper()
	result, refusal := f.submit(t)
	if refusal != nil {
		t.Fatalf("submit: %+v", refusal)
	}
	if result.Success && result.Submitted && result.RunID != "" {
		return result.RunID
	}
	t.Fatalf("submit result = %+v, want a submitted run", result)
	return ""
}

func (f *joinedRunRecordFixture) submitRefusal(t *testing.T, want *Error) {
	t.Helper()
	result, refusal := f.submit(t)
	t.Logf("submit refusal: %+v", refusal)
	if !reflect.DeepEqual(refusal, want) {
		t.Fatalf("submit refusal = %+v, want %+v", refusal, want)
	}
	if result != (SubmitResult{}) {
		t.Fatalf("refused submit result = %+v, want the zero value", result)
	}
}

func assertJoinedRunRecordError(t *testing.T, what string, got *Error, want *Error) {
	t.Helper()
	t.Logf("%s refusal: %+v", what, got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s refusal = %+v, want %+v", what, got, want)
	}
}

func assertJoinedRunRecordMatchesUnknown(
	t *testing.T,
	fixture *joinedRunRecordFixture,
	ctx context.Context,
	runID string,
	wantErr *Error,
) {
	t.Helper()
	for _, route := range lifecycleRoutes {
		answer, err := callSettled(t, route, fixture.service, ctx, runID)
		if !reflect.DeepEqual(answer, zeroValueOf(answer)) {
			t.Fatalf("%s answer = %+v, want the zero value", route.name, answer)
		}
		assertJoinedRunRecordError(t, route.name, err, wantErr)
		unknownAnswer, unknownErr := callSettled(t, route, fixture.service, ctx, accessUnknownRunID)
		if !reflect.DeepEqual(answer, unknownAnswer) {
			t.Fatalf("%s answer = %+v, unknown run answer = %+v", route.name, answer, unknownAnswer)
		}
		if !reflect.DeepEqual(err, unknownErr) {
			t.Fatalf("%s error = %+v, unknown run error = %+v", route.name, err, unknownErr)
		}
	}
}

type joinedRunRecordDecisionEntry struct {
	Sequence     int64 `json:"sequence"`
	Installation struct {
		Epoch int64 `json:"epoch"`
	} `json:"installation"`
	controlstate.Decision
}

func joinedRunRecordDecisions(t *testing.T, database controlstate.Database) []controlstate.StoredDecision {
	t.Helper()
	var stored []controlstate.StoredDecision
	err := database.Decisions(context.Background(), 0, func(entry controlstate.StoredDecision) error {
		stored = append(stored, entry)
		return nil
	})
	if err != nil {
		t.Fatalf("read decision record: %v", err)
	}
	return stored
}

func joinedRunRecordDecision(t *testing.T, stored controlstate.StoredDecision) joinedRunRecordDecisionEntry {
	t.Helper()
	var entry joinedRunRecordDecisionEntry
	if err := json.Unmarshal(stored.Entry, &entry); err != nil {
		t.Fatalf("decode decision entry %d: %v", stored.Sequence, err)
	}
	return entry
}

func joinedAdmittedRunID(t *testing.T, decisions []controlstate.StoredDecision) string {
	t.Helper()
	runID := ""
	for _, stored := range decisions {
		entry := joinedRunRecordDecision(t, stored)
		if entry.Operation != controlstate.DecisionSubmit || entry.Outcome != controlstate.DecisionAdmit || entry.Run == nil {
			continue
		}
		if runID != "" && runID != entry.Run.ID {
			t.Fatalf("decision record admits more than one run: %q and %q", runID, entry.Run.ID)
		}
		runID = entry.Run.ID
	}
	if runID == "" {
		t.Fatal("decision record holds no admit of a run")
	}
	return runID
}

func TestRunRecordJoinedDecidesNotTheJob(t *testing.T) {
	standIn := newJoinedRunRecordNomad()
	fixture := newJoinedRunRecordFixtureAt(t, newTestStateDir(t), standIn)
	runID := fixture.submitSuccess(t)
	if got := standIn.metaSubmitter(runID); got != testGrantCaller {
		t.Fatalf("job meta submitter = %q, want %q", got, testGrantCaller)
	}
	standIn.setSubmitter(testOtherCaller)
	if got := standIn.metaSubmitter(runID); got != testOtherCaller {
		t.Fatalf("changed job meta submitter = %q, want %q", got, testOtherCaller)
	}
	status, err := fixture.service.Status(testCallerContext(), runID)
	if err != nil {
		t.Fatalf("submitter status: %+v", err)
	}
	if !status.Success || status.RunID != runID {
		t.Fatalf("submitter status = %+v, want success for %s", status, runID)
	}
	secondCtx := callerContext(context.Background(), testOtherCaller)
	assertJoinedRunRecordMatchesUnknown(t, fixture, secondCtx, runID, executionNotFoundError())
}

func TestRunRecordJoinedSecondCallerMatchesUnknownWhileNomadAnswers503(t *testing.T) {
	standIn := newJoinedRunRecordNomad()
	fixture := newJoinedRunRecordFixtureAt(t, newTestStateDir(t), standIn)
	runID := fixture.submitSuccess(t)
	standIn.setAnswer503(true)
	secondCtx := callerContext(context.Background(), testOtherCaller)
	wantErr := nomadUnavailableError("execution runtime returned status 503")
	assertJoinedRunRecordMatchesUnknown(t, fixture, secondCtx, runID, wantErr)
}

func TestRunRecordJoinedWhatASubmitLeaves(t *testing.T) {
	standIn := newJoinedRunRecordNomad()
	fixture := newJoinedRunRecordFixtureAt(t, newTestStateDir(t), standIn)
	runID := fixture.submitSuccess(t)
	fixture.stopDatabase(t)
	withJoinedRunRecordDatabase(t, fixture.stateDir, func(database controlstate.Database) {
		ctx := context.Background()
		installation, err := database.Installation(ctx)
		if err != nil {
			t.Fatalf("read installation: %v", err)
		}
		record, err := database.Run(ctx, runID)
		if err != nil {
			t.Fatalf("read run record of %s: %v", runID, err)
		}
		if record.RunID != runID {
			t.Fatalf("run record run_id = %q, want %q", record.RunID, runID)
		}
		if record.Submitter != testGrantCaller {
			t.Fatalf("run record submitter = %q, want %q", record.Submitter, testGrantCaller)
		}
		if record.Runtime != "nomad" {
			t.Fatalf("run record runtime = %q, want nomad", record.Runtime)
		}
		if record.Reference != "exec-"+runID {
			t.Fatalf("run record reference = %q, want %q", record.Reference, "exec-"+runID)
		}
		if record.Handoff != controlstate.HandoffConfirmed || record.HandoffAt.IsZero() {
			t.Fatalf("run record handoff = %q at %v, want confirmed with a time", record.Handoff, record.HandoffAt)
		}
		if record.Decision.Epoch != installation.Epoch {
			t.Fatalf("run record decision epoch = %d, want installation epoch %d", record.Decision.Epoch, installation.Epoch)
		}
		if record.Decision.Sequence < 1 {
			t.Fatalf("run record decision sequence = %d, want at least 1", record.Decision.Sequence)
		}
		decisions := joinedRunRecordDecisions(t, database)
		found := false
		for _, stored := range decisions {
			if stored.Sequence != record.Decision.Sequence {
				continue
			}
			found = true
			if stored.Hash != record.Decision.Hash {
				t.Fatalf("decision entry hash = %x, run record names %x", stored.Hash, record.Decision.Hash)
			}
			if sha256.Sum256(stored.Entry) != record.Decision.Hash {
				t.Fatalf("decision entry %d bytes hash to %x, run record names %x", stored.Sequence, sha256.Sum256(stored.Entry), record.Decision.Hash)
			}
			entry := joinedRunRecordDecision(t, stored)
			if entry.Sequence != record.Decision.Sequence {
				t.Fatalf("decision entry sequence = %d, want %d", entry.Sequence, record.Decision.Sequence)
			}
			if entry.Installation.Epoch != record.Decision.Epoch {
				t.Fatalf("decision entry epoch = %d, want %d", entry.Installation.Epoch, record.Decision.Epoch)
			}
			if entry.Operation != controlstate.DecisionSubmit || entry.Outcome != controlstate.DecisionAdmit {
				t.Fatalf("decision entry = %s %s, want submit admit", entry.Operation, entry.Outcome)
			}
			if entry.Run == nil || entry.Run.ID != runID {
				t.Fatalf("decision entry run = %+v, want %q", entry.Run, runID)
			}
			if entry.Caller != testGrantCaller {
				t.Fatalf("decision entry caller = %q, want %q", entry.Caller, testGrantCaller)
			}
		}
		if !found {
			t.Fatalf("decision record has no entry %d named by the run record", record.Decision.Sequence)
		}
	})
}

func TestRunRecordJoinedRegistrationRefusalConfirmsWhenJobShows(t *testing.T) {
	standIn := newJoinedRunRecordNomad()
	standIn.setRefuseRegistration(true)
	stateDir := newTestStateDir(t)
	fixture := newJoinedRunRecordFixtureAt(t, stateDir, standIn)
	wantRefusal := &Error{
		Status:  http.StatusServiceUnavailable,
		Code:    codeSubmissionFailed,
		Message: "execution submission failed",
	}
	fixture.submitRefusal(t, wantRefusal)
	if got := standIn.registrationCount(); got != 1 {
		t.Fatalf("Nomad registration requests = %d, want 1", got)
	}
	fixture.stopDatabase(t)
	runID := ""
	withJoinedRunRecordDatabase(t, stateDir, func(database controlstate.Database) {
		decisions := joinedRunRecordDecisions(t, database)
		runID = joinedAdmittedRunID(t, decisions)
		record, err := database.Run(context.Background(), runID)
		if err != nil {
			t.Fatalf("read run record of %s: %v", runID, err)
		}
		if record.Handoff != controlstate.HandoffNotConfirmed || !record.HandoffAt.IsZero() {
			t.Fatalf("stored handoff = %q at %v, want not_confirmed without a time", record.Handoff, record.HandoffAt)
		}
	})
	if !standIn.jobExists(runID) {
		t.Fatal("control: the stand-in does not show the job that Nomad took")
	}
	if got := standIn.metaSubmitter(runID); got != testGrantCaller {
		t.Fatalf("job meta submitter = %q, want %q", got, testGrantCaller)
	}
	restarted := newJoinedRunRecordFixtureAt(t, stateDir, standIn)
	status, err := restarted.service.Status(testCallerContext(), runID)
	settleRunHandoffs(t, restarted.service)
	if err != nil {
		t.Fatalf("submitter status after restart: %+v", err)
	}
	if !status.Success || status.RunID != runID {
		t.Fatalf("submitter status after restart = %+v, want success for %s", status, runID)
	}
	restarted.stopDatabase(t)
	withJoinedRunRecordDatabase(t, stateDir, func(database controlstate.Database) {
		record, err := database.Run(context.Background(), runID)
		if err != nil {
			t.Fatalf("read run record of %s: %v", runID, err)
		}
		if record.Handoff != controlstate.HandoffConfirmed || record.HandoffAt.IsZero() {
			t.Fatalf("stored handoff after status = %q at %v, want confirmed with a time", record.Handoff, record.HandoffAt)
		}
	})
}

// afterAdmitRun is the run records of a database, and calls then once it has
// stored an admit.
type afterAdmitRun struct {
	controlstate.RunRecords
	then func()
}

func (r afterAdmitRun) AdmitRun(
	ctx context.Context,
	admit controlstate.Decision,
	opening controlstate.RunOpening,
) (controlstate.StoredDecision, controlstate.DecisionRoom, error) {
	stored, room, err := r.RunRecords.AdmitRun(ctx, admit, opening)
	if err == nil {
		r.then()
	}
	return stored, room, err
}

func TestRunRecordJoinedStopsBeforeNomadStoresNeverTaken(t *testing.T) {
	standIn := newJoinedRunRecordNomad()
	stateDir := newTestStateDir(t)
	fixture := newJoinedRunRecordFixtureAt(t, stateDir, standIn)
	// A file takes the place of the staging root right after the admit is stored.
	// That stops the submit for every user, root too.
	fixture.service.runs = afterAdmitRun{RunRecords: fixture.database, then: func() {
		if err := os.Remove(fixture.stagingRoot); err != nil {
			t.Errorf("remove the staging root: %v", err)
		}
		if err := os.WriteFile(fixture.stagingRoot, []byte("not a directory"), 0o600); err != nil {
			t.Errorf("put a file in the place of the staging root: %v", err)
		}
	}}
	wantRefusal := &Error{
		Status:  http.StatusInternalServerError,
		Code:    codeSubmissionFailed,
		Message: "claim execution staging root failed",
	}
	fixture.submitRefusal(t, wantRefusal)
	if got := standIn.registrationCount(); got != 0 {
		t.Fatalf("Nomad registration requests = %d, want 0", got)
	}
	fixture.stopDatabase(t)
	runID := ""
	withJoinedRunRecordDatabase(t, stateDir, func(database controlstate.Database) {
		decisions := joinedRunRecordDecisions(t, database)
		runID = joinedAdmittedRunID(t, decisions)
		record, err := database.Run(context.Background(), runID)
		if err != nil {
			t.Fatalf("read run record of %s: %v", runID, err)
		}
		if record.Handoff != controlstate.HandoffNeverTaken || record.HandoffAt.IsZero() {
			t.Fatalf("stored handoff = %q at %v, want never_taken with a time", record.Handoff, record.HandoffAt)
		}
		if record.Submitter != testGrantCaller || record.Runtime != "nomad" || record.Reference != "exec-"+runID {
			t.Fatalf("run record = %+v, want the opening of run %s", record, runID)
		}
	})
	standIn.addJob(runID, testGrantCaller)
	if !standIn.jobExists(runID) {
		t.Fatal("control: the stand-in does not show the job of the never taken run")
	}
	restarted := newJoinedRunRecordFixtureAt(t, stateDir, standIn)
	for _, route := range lifecycleRoutes {
		answer, err := callSettled(t, route, restarted.service, testCallerContext(), runID)
		if !reflect.DeepEqual(answer, zeroValueOf(answer)) {
			t.Fatalf("%s answer = %+v, want the zero value", route.name, answer)
		}
		assertJoinedRunRecordError(t, "submitter of never taken run "+route.name, err, executionNotFoundError())
	}
	if requests := standIn.snapshot(); len(requests) != 0 {
		t.Fatalf("Nomad requests = %v, want none for a run never taken", requests)
	}
}

func TestRunRecordJoinedSurvivesRestartWhenJobNamesNobody(t *testing.T) {
	standIn := newJoinedRunRecordNomad()
	stateDir := newTestStateDir(t)
	fixture := newJoinedRunRecordFixtureAt(t, stateDir, standIn)
	runID := fixture.submitSuccess(t)
	fixture.stopDatabase(t)
	standIn.setSubmitter("")
	if got := standIn.metaSubmitter(runID); got != "" {
		t.Fatalf("job meta submitter = %q, want none", got)
	}
	restarted := newJoinedRunRecordFixtureAt(t, stateDir, standIn)
	status, err := restarted.service.Status(testCallerContext(), runID)
	settleRunHandoffs(t, restarted.service)
	if err != nil {
		t.Fatalf("submitter status after restart: %+v", err)
	}
	if !status.Success || status.RunID != runID {
		t.Fatalf("submitter status after restart = %+v, want success for %s", status, runID)
	}
	secondCtx := callerContext(context.Background(), testOtherCaller)
	assertJoinedRunRecordMatchesUnknown(t, restarted, secondCtx, runID, executionNotFoundError())
}

func TestRunRecordJoinedLostDatabaseUsesJobMetaAgain(t *testing.T) {
	standIn := newJoinedRunRecordNomad()
	fixture := newJoinedRunRecordFixtureAt(t, newTestStateDir(t), standIn)
	runID := fixture.submitSuccess(t)
	if got := standIn.metaSubmitter(runID); got != testGrantCaller {
		t.Fatalf("job meta submitter = %q, want %q", got, testGrantCaller)
	}
	type routeAnswer struct {
		answer any
		err    *Error
	}
	submitterAsks := func(service *Service) map[string]routeAnswer {
		answers := map[string]routeAnswer{}
		for _, route := range lifecycleRoutes {
			answer, err := callSettled(t, route, service, testCallerContext(), runID)
			if reflect.DeepEqual(err, executionNotFoundError()) {
				t.Fatalf("the submitter's %s: %+v, and Nomad has the job", route.name, err)
			}
			answers[route.name] = routeAnswer{answer, err}
		}
		return answers
	}
	before := submitterAsks(fixture.service)
	fixture.stopDatabase(t)
	restarted := newJoinedRunRecordFixtureAt(t, newTestStateDir(t), standIn)
	if after := submitterAsks(restarted.service); !reflect.DeepEqual(after, before) {
		t.Fatalf("the submitter's answers after database loss = %+v, want those before it %+v", after, before)
	}
	status, err := restarted.service.Status(testCallerContext(), runID)
	settleRunHandoffs(t, restarted.service)
	if err != nil {
		t.Fatalf("submitter status after database loss: %+v", err)
	}
	if !status.Success || status.RunID != runID {
		t.Fatalf("submitter status after database loss = %+v, want success for %s", status, runID)
	}
	secondCtx := callerContext(context.Background(), testOtherCaller)
	assertJoinedRunRecordMatchesUnknown(t, restarted, secondCtx, runID, executionNotFoundError())
}

// A request that keeps the installation database to itself, as one does while
// the disk hangs under its write, holds up none of the four routes: not for the
// submitter, not for another caller and not for a run that does not exist.
func TestRunRecordJoinedRoutesAnswerWhileTheDatabaseIsBusy(t *testing.T) {
	fixture := newJoinedRunRecordFixtureAt(t, newTestStateDir(t), newJoinedRunRecordNomad())
	runID := fixture.submitSuccess(t)
	busy := make(chan struct{})
	goOn := make(chan struct{})
	ended := make(chan error, 1)
	holdOnce := sync.OnceFunc(func() {
		close(busy)
		<-goOn
	})
	go func() {
		ended <- fixture.database.Decisions(context.Background(), 0, func(controlstate.StoredDecision) error {
			holdOnce()
			return nil
		})
	}()
	select {
	case <-busy:
	case err := <-ended:
		t.Fatalf("control: the database was read without an entry: %v", err)
	case <-time.After(60 * time.Second):
		t.Fatal("control: nothing keeps the database busy after 60 s")
	}
	waits := make(chan error, 1)
	go func() { _, err := fixture.database.Installation(context.Background()); waits <- err }()
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		other := callerContext(context.Background(), testOtherCaller)
		for _, route := range lifecycleRoutes {
			_, submitterErr := route.call(fixture.service, testCallerContext(), runID)
			code := ""
			if submitterErr != nil {
				code = submitterErr.Code
			}
			if want := map[string]string{"logs": codeLogsUnavailable, "result": codeResultUnavailable}[route.name]; code != want {
				t.Errorf("%s for the submitter: %+v, want the code %q of a run that Nomad has not started", route.name, submitterErr, want)
			}
			for what, err := range map[string]*Error{
				"another caller's run": lastOf(route.call(fixture.service, other, runID)),
				"an unknown run":       lastOf(route.call(fixture.service, other, accessUnknownRunID)),
			} {
				if err == nil || *err != *executionNotFoundError() {
					t.Errorf("%s of %s: %+v, want %+v", route.name, what, err, executionNotFoundError())
				}
			}
		}
	}()
	select {
	case <-answered:
	case <-time.After(20 * time.Second):
		t.Error("the routes did not answer within 20 s while the database was busy")
	}
	select {
	case err := <-waits:
		t.Errorf("control: another read of the database did not wait: %v", err)
	default:
	}
	close(goOn)
	<-answered
	if err := <-ended; err != nil {
		t.Errorf("read the decisions: %v", err)
	}
	if err := <-waits; err != nil {
		t.Errorf("read the installation: %v", err)
	}
}

func lastOf(_ any, err *Error) *Error { return err }
