package admission

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"execution-substrate/es/admission/internal/grantcaller"
	"execution-substrate/es/internal/ownershipnorm"
	"execution-substrate/internal/callerauth"
	"golang.org/x/sys/unix"
)

// lifecycleRoute calls one lifecycle route and returns its answer as a value
// and its error, so the four routes can be compared with one another's
// unknown-run answer.
type lifecycleRoute struct {
	name string
	call func(s *Service, ctx context.Context, runID string) (any, *Error)
}

var lifecycleRoutes = []lifecycleRoute{
	{"status", func(s *Service, ctx context.Context, runID string) (any, *Error) { return s.Status(ctx, runID) }},
	{"logs", func(s *Service, ctx context.Context, runID string) (any, *Error) { return s.Logs(ctx, runID) }},
	{"result", func(s *Service, ctx context.Context, runID string) (any, *Error) { return s.Result(ctx, runID) }},
	{"cancel", func(s *Service, ctx context.Context, runID string) (any, *Error) { return s.Cancel(ctx, runID) }},
}

// fakeRunNomad is a fake Nomad that logs every request. The job of
// run-0123456789abcdef is running, has no allocation yet, and carries meta;
// with absent set, Nomad holds no such job. A stop is accepted.
type fakeRunNomad struct {
	mu       sync.Mutex
	requests []string
	meta     map[string]string
	absent   bool
}

func (n *fakeRunNomad) log() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.requests...)
}

func (n *fakeRunNomad) client(t *testing.T) *nomadClient {
	t.Helper()
	return newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		n.requests = append(n.requests, r.Method+" "+r.URL.Path)
		n.mu.Unlock()
		switch {
		case r.URL.Path == "/v1/job/exec-run-0123456789abcdef" && n.absent:
			http.Error(w, "job not found", http.StatusNotFound)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/job/exec-run-0123456789abcdef":
			job := map[string]any{"ID": "exec-run-0123456789abcdef", "Status": "running", "ModifyIndex": 7}
			if n.meta != nil {
				job["Meta"] = n.meta
			}
			body, err := json.Marshal(job)
			if err != nil {
				t.Error(err)
			}
			_, _ = w.Write(body)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/job/exec-run-0123456789abcdef/allocations":
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/job/exec-run-0123456789abcdef":
			_, _ = w.Write([]byte(`{"EvalID":"eval-1"}`))
		default:
			t.Errorf("unexpected Nomad request %s %q", r.Method, r.URL.Path)
			http.Error(w, "unexpected", http.StatusInternalServerError)
		}
	}))
}

// zeroValueOf returns the zero value of answer's type, which every route
// returns beside an error.
func zeroValueOf(answer any) any {
	return reflect.Zero(reflect.TypeOf(answer)).Interface()
}

// Status, logs, result and cancel answer only the run's submitter, the
// caller its job names under runSubmitterMetaKey, byte for byte. Every other
// requester gets exactly the answer of a run_id that names no run, and ES
// asks Nomad nothing after the job lookup: no allocation, log or stop
// request, and no retention (contracts section 4, run submitter).
func TestLifecycleRoutesAnswerOnlyTheRunSubmitter(t *testing.T) {
	const runID = "run-0123456789abcdef"
	submitterMeta := map[string]string{runSubmitterMetaKey: testGrantCaller, "run_id": runID}
	with := func(key string, value string) map[string]string {
		return map[string]string{key: value, "run_id": runID}
	}
	for _, route := range lifecycleRoutes {
		t.Run(route.name, func(t *testing.T) {
			// The answer for a run_id that names no run.
			unknownService, _, _ := newResultTestService(t)
			unknownNomad := &fakeRunNomad{absent: true}
			unknownService.nomadClient = unknownNomad.client(t)
			unknownAnswer, unknownErr := route.call(unknownService, testCallerContext(), runID)
			if !reflect.DeepEqual(unknownErr, executionNotFoundError()) || !reflect.DeepEqual(unknownAnswer, zeroValueOf(unknownAnswer)) {
				t.Fatalf("unknown run answered %+v, %+v; want execution_not_found", unknownAnswer, unknownErr)
			}
			if unknownErr.Status != http.StatusNotFound || unknownErr.Code != "execution_not_found" || unknownErr.Message != "execution was not found" {
				t.Fatalf("unknown run error = %+v, want 404 execution_not_found with its fixed message", unknownErr)
			}

			// The submitter gets the run's own answer, which reads Nomad past
			// the job lookup.
			submitterService, _, _ := newResultTestService(t)
			ownNomad := &fakeRunNomad{meta: submitterMeta}
			submitterService.nomadClient = ownNomad.client(t)
			if _, err := route.call(submitterService, testCallerContext(), runID); err != nil && err.Code == codeExecutionNotFound {
				t.Fatalf("the run's submitter got %+v", err)
			}
			if requests := ownNomad.log(); len(requests) < 2 || requests[0] != "GET /v1/job/exec-"+runID {
				t.Fatalf("the submitter's %s read Nomad as %v, want the job lookup and more", route.name, requests)
			}

			for name, test := range map[string]struct {
				ctx  context.Context
				meta map[string]string
			}{
				"another caller":                         {callerContext(context.Background(), testOtherCaller), submitterMeta},
				"no caller":                              {context.Background(), submitterMeta},
				"a zero connection caller":               {WithAuthenticatedCaller(context.Background(), callerauth.ConnectionCaller{}), submitterMeta},
				"a caller below the submitter":           {callerContext(context.Background(), testGrantCaller+"/sub"), submitterMeta},
				"a caller above the submitter":           {callerContext(context.Background(), "spiffe://execution.internal/operator"), submitterMeta},
				"a job from before submitters were kept": {testCallerContext(), map[string]string{"run_id": runID}},
				"a job without meta":                     {testCallerContext(), nil},
				"an empty submitter":                     {testCallerContext(), with(runSubmitterMetaKey, "")},
				"no caller and an empty submitter":       {context.Background(), with(runSubmitterMetaKey, "")},
				"a submitter in another case":            {testCallerContext(), with(runSubmitterMetaKey, strings.ToUpper(testGrantCaller))},
				"a submitter with a trailing slash":      {testCallerContext(), with(runSubmitterMetaKey, testGrantCaller+"/")},
				"a submitter with white space":           {testCallerContext(), with(runSubmitterMetaKey, " "+testGrantCaller)},
				"the submitter under another key":        {testCallerContext(), with("Execution_substrate.run_submitter", testGrantCaller)},
				"the submitter under the task's key":     {testCallerContext(), with("execution_substrate.run_submitter ", testGrantCaller)},
			} {
				t.Run(name, func(t *testing.T) {
					service, locator, layout := newResultTestService(t)
					if err := os.MkdirAll(layout.resultStageDir, 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(layout.resultStageDir, "summary.txt"), []byte("ok\n"), 0o644); err != nil {
						t.Fatal(err)
					}
					nomad := &fakeRunNomad{meta: test.meta}
					service.nomadClient = nomad.client(t)
					answer, err := route.call(service, test.ctx, locator.RunID)
					if !reflect.DeepEqual(err, unknownErr) || !reflect.DeepEqual(answer, unknownAnswer) {
						t.Fatalf("got %+v, %+v; want the unknown run's %+v, %+v", answer, err, unknownAnswer, unknownErr)
					}
					if requests := nomad.log(); !reflect.DeepEqual(requests, []string{"GET /v1/job/exec-" + runID}) {
						t.Fatalf("Nomad saw %v, want only the job lookup", requests)
					}
					if _, statErr := os.Lstat(service.retainedResultRunDir(locator)); !os.IsNotExist(statErr) {
						t.Fatalf("a requester that is not the submitter caused retention: %v", statErr)
					}
				})
			}
		})
	}
}

// A retained result is served without Nomad only to the submitter its
// record names. Any other requester takes the unknown-run path: it needs the
// runtime, looks the job up and is checked against the job's submitter, so
// it gets what it would get for a run_id without a retained bundle.
func TestRetainedResultIsServedOnlyToTheRunSubmitter(t *testing.T) {
	payload := []byte("retained for the submitter")
	newService := func(t *testing.T) (*Service, executionLocator) {
		service, locator, _ := newResultTestService(t)
		writeRetainedResultBundleBytes(t, service, locator, payload)
		return service, locator
	}

	t.Run("the submitter without Nomad", func(t *testing.T) {
		service, locator := newService(t)
		bundle, err := service.Result(testCallerContext(), locator.RunID)
		if err != nil || string(bundle.Payload) != string(payload) {
			t.Fatalf("the submitter's retained result: %q %+v", bundle.Payload, err)
		}
	})

	t.Run("another caller without Nomad", func(t *testing.T) {
		service, locator := newService(t)
		bundle, err := service.Result(callerContext(context.Background(), testOtherCaller), locator.RunID)
		unknown, _, _ := newResultTestService(t)
		_, want := unknown.Result(callerContext(context.Background(), testOtherCaller), locator.RunID)
		if want == nil || want.Code != codeExecutionRuntimeUnavailable {
			t.Fatalf("an unknown run without Nomad answered %+v, want the runtime-unavailable answer", want)
		}
		if !reflect.DeepEqual(err, want) || len(bundle.Payload) != 0 {
			t.Fatalf("another caller without Nomad got %q %+v, want %+v", bundle.Payload, err, want)
		}
	})

	for name, test := range map[string]struct {
		ctx  context.Context
		meta map[string]string
	}{
		"another caller, job gone":                {callerContext(context.Background(), testOtherCaller), nil},
		"another caller, job names the submitter": {callerContext(context.Background(), testOtherCaller), map[string]string{runSubmitterMetaKey: testGrantCaller}},
		"no caller, job names the submitter":      {context.Background(), map[string]string{runSubmitterMetaKey: testGrantCaller}},
	} {
		t.Run(name, func(t *testing.T) {
			service, locator := newService(t)
			nomad := &fakeRunNomad{meta: test.meta, absent: test.meta == nil}
			service.nomadClient = nomad.client(t)
			bundle, err := service.Result(test.ctx, locator.RunID)
			if !reflect.DeepEqual(err, executionNotFoundError()) || len(bundle.Payload) != 0 {
				t.Fatalf("got %q %+v, want execution_not_found", bundle.Payload, err)
			}
			if requests := nomad.log(); !reflect.DeepEqual(requests, []string{"GET /v1/job/exec-" + locator.RunID}) {
				t.Fatalf("Nomad saw %v, want only the job lookup", requests)
			}
		})
	}

	// A live job that names another submitter than the record does cannot
	// be made through ES; if it were, the record still does not name the
	// caller, so its result is not served.
	t.Run("a job and a record that disagree", func(t *testing.T) {
		service, locator := newService(t)
		var lookups atomic.Int32
		service.nomadClient = submitterJobNomad(t, testOtherCaller, &lookups)
		bundle, err := service.Result(callerContext(context.Background(), testOtherCaller), locator.RunID)
		if err == nil || err.Status != http.StatusConflict || err.Code != codeResultUnavailable || len(bundle.Payload) != 0 || lookups.Load() != 1 {
			t.Fatalf("got %q %+v after %d lookups, want 409 result_unavailable after one", bundle.Payload, err, lookups.Load())
		}
	})
}

// A results root that fails before ES opens the run's folder gives every
// run_id and every caller the same answer, so ES answers it without Nomad,
// and a topology failure never falls through to Nomad.
func TestRetainedResultRootFailureIsAnsweredWithoutNomadToEveryCaller(t *testing.T) {
	for name, ctx := range map[string]context.Context{
		"the submitter":  testCallerContext(),
		"another caller": callerContext(context.Background(), testOtherCaller),
		"no caller":      context.Background(),
	} {
		t.Run(name, func(t *testing.T) {
			service, locator := newResultTestServiceWithPair(t)
			service.resultAuth = nil
			service.nomadClient = newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.Errorf("a results root failure reached Nomad: %s %s", r.Method, r.URL.Path)
			}))
			if _, err := service.Result(ctx, locator.RunID); err == nil || err.Status != http.StatusConflict || err.Code != codeResultUnavailable {
				t.Fatalf("got %+v, want 409 result_unavailable", err)
			}
		})
	}
}

func newResultTestServiceWithPair(t *testing.T) (*Service, executionLocator) {
	t.Helper()
	service, locator, _ := newResultTestService(t)
	writeRetainedResultBundleBytes(t, service, locator, []byte("synthetic committed bytes"))
	return service, locator
}

// encodeRetiredRetainedResultRecord writes a record in the retired version
// 1 format, which had no submitter line, signed with auth's key: what an ES
// from before run submitters wrote.
func encodeRetiredRetainedResultRecord(auth *retainedResultAuthenticator, record retainedResultRecord) []byte {
	payload := fmt.Sprintf("%s\nstore_id=%s\nkey_id=%s\nrun_id=%s\nroot=%s\nrun_dir=%s\nfinal=%s\nlength=%016x\nsha256=%x\n",
		"es-retained-result-commit-v1", record.storeID, record.keyID, record.runID,
		formatRetainedResultIdentity(record.root), formatRetainedResultIdentity(record.run), formatRetainedResultIdentity(record.final),
		record.length, record.digest)
	mac := hmac.New(sha256.New, auth.key[:])
	_, _ = mac.Write([]byte(payload))
	return []byte(payload + "mac=" + hex.EncodeToString(mac.Sum(nil)) + "\n")
}

// A result retained before run submitters has a version 1 record only. Its
// bytes are never served: its submitter, shown by the live job, gets
// result_unavailable while Nomad holds the job, and everyone gets
// execution_not_found once Nomad has removed it.
func TestResultWithOnlyAVersion1RecordIsNeverServed(t *testing.T) {
	setup := func(t *testing.T) (*Service, executionLocator) {
		service, locator := newResultTestServiceWithPair(t)
		recordPath := filepath.Join(service.retainedResultRunDir(locator), retainedResultRecordCurrent.fileName)
		recordBytes, err := os.ReadFile(recordPath)
		if err != nil {
			t.Fatal(err)
		}
		record, err := service.resultAuth.verifyRecord(retainedResultRecordCurrent, recordBytes)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(recordPath); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(service.retainedResultRunDir(locator), "result.commit.v1"), encodeRetiredRetainedResultRecord(service.resultAuth, record), 0o600); err != nil {
			t.Fatal(err)
		}
		return service, locator
	}
	t.Run("its submitter while Nomad holds the job", func(t *testing.T) {
		service, locator := setup(t)
		lookups := withSubmitterJob(t, service)
		bundle, err := service.Result(testCallerContext(), locator.RunID)
		if err == nil || err.Status != http.StatusConflict || err.Code != codeResultUnavailable || len(bundle.Payload) != 0 || lookups.Load() != 1 {
			t.Fatalf("got %q %+v after %d lookups, want 409 result_unavailable after one", bundle.Payload, err, lookups.Load())
		}
	})
	for name, ctx := range map[string]context.Context{
		"its submitter once Nomad removed the job": testCallerContext(),
		"another caller": callerContext(context.Background(), testOtherCaller),
	} {
		t.Run(name, func(t *testing.T) {
			service, locator := setup(t)
			nomad := &fakeRunNomad{absent: true}
			service.nomadClient = nomad.client(t)
			bundle, err := service.Result(ctx, locator.RunID)
			if !reflect.DeepEqual(err, executionNotFoundError()) || len(bundle.Payload) != 0 {
				t.Fatalf("got %q %+v, want execution_not_found", bundle.Payload, err)
			}
		})
	}
	// A version 1 record put under the current name fails to verify.
	t.Run("a version 1 record under the current name", func(t *testing.T) {
		service, locator := newResultTestServiceWithPair(t)
		recordPath := filepath.Join(service.retainedResultRunDir(locator), retainedResultRecordCurrent.fileName)
		recordBytes, err := os.ReadFile(recordPath)
		if err != nil {
			t.Fatal(err)
		}
		record, err := service.resultAuth.verifyRecord(retainedResultRecordCurrent, recordBytes)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(recordPath, encodeRetiredRetainedResultRecord(service.resultAuth, record), 0o600); err != nil {
			t.Fatal(err)
		}
		withSubmitterJob(t, service)
		bundle, resultErr := service.Result(testCallerContext(), locator.RunID)
		if resultErr == nil || resultErr.Code != codeResultUnavailable || len(bundle.Payload) != 0 {
			t.Fatalf("a version 1 record was accepted: %q %+v", bundle.Payload, resultErr)
		}
	})
}

// Retention needs a known submitter, and the record it publishes names that
// submitter, so a read for any other submitter, or for none, finds the pair
// unreadable.
func TestRetainedResultRecordBindsTheRunSubmitter(t *testing.T) {
	service, locator, layout := newFinishedRunTestService(t)
	if err := os.MkdirAll(layout.resultStageDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(layout.resultStageDir, "summary.txt"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if retained, err := service.retainTerminalResult(locator, runSubmitter{}); err == nil || retained {
		t.Fatalf("retention without a submitter: retained=%t err=%v", retained, err)
	}
	if _, err := os.Lstat(service.retainedResultRunDir(locator)); !os.IsNotExist(err) {
		t.Fatalf("retention without a submitter left a result folder: %v", err)
	}
	if retained, err := service.retainTerminalResult(locator, testRunSubmitter); err != nil || !retained {
		t.Fatalf("retention for the submitter: retained=%t err=%v", retained, err)
	}
	recordBytes, err := os.ReadFile(filepath.Join(service.retainedResultRunDir(locator), retainedResultRecordCurrent.fileName))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(testGrantCaller))
	if lines := strings.Split(string(recordBytes), "\n"); len(lines) != 13 || lines[0] != "es-retained-result-commit-v3" || lines[4] != "submitter_sha256="+hex.EncodeToString(digest[:]) || lines[5] != "workload_end=exited" {
		t.Fatalf("the record does not name the submitter and the workload's end on its fifth and sixth line:\n%s", recordBytes)
	}
	if _, ok, readErr := service.readRetainedResultBundle(locator, testRunSubmitter); readErr != nil || !ok {
		t.Fatalf("the submitter's read: ok=%t err=%+v", ok, readErr)
	}
	for name, reader := range map[string]runSubmitter{
		"no submitter":         {},
		"another submitter":    {principal: testOtherCaller},
		"a submitter below":    {principal: testGrantCaller + "/sub"},
		"a different spelling": {principal: strings.ToUpper(testGrantCaller)},
	} {
		if _, ok, readErr := service.readRetainedResultBundle(locator, reader); ok || readErr == nil || readErr.Code != codeResultUnavailable {
			t.Fatalf("%s read the submitter's pair: ok=%t err=%+v", name, ok, readErr)
		}
		// Retention for another submitter does not adopt the pair either.
		if retained, retainErr := service.retainTerminalResult(locator, reader); retainErr == nil || retained {
			t.Fatalf("%s re-retained the submitter's pair: retained=%t err=%v", name, retained, retainErr)
		}
	}
}

// Retention never binds the empty submitter (above). Should a record bind
// it anyway, a reader without a caller still does not get the pair.
func TestRetainedResultRecordOfTheEmptySubmitterIsNotServedWithoutACaller(t *testing.T) {
	service, locator, _ := newResultTestService(t)
	writeRetainedResultBundleBytesFor(t, service, locator, []byte("bound to no one"), runSubmitter{}.digest())
	if _, ok, readErr := service.readRetainedResultBundle(locator, runSubmitter{}); ok || readErr == nil || readErr.Code != codeResultUnavailable {
		t.Fatalf("a reader without a caller read a pair bound to the empty submitter: ok=%t err=%+v", ok, readErr)
	}
}

// Status and logs retain a finished run's result for the submitter the job
// check proved, not for another caller and not for no one, at every place
// they retain: a submitter that read only the run's status or only its logs
// is served the retained result after Nomad removed the job, without Nomad,
// and another caller then gets execution_not_found.
func TestStatusAndLogsRetainTheResultForTheCheckedSubmitter(t *testing.T) {
	for _, test := range []struct {
		name        string
		route       string
		finished    bool // the supervisor recorded the end
		allocations string
	}{
		{"status of a finished task", "status", true, `[{"ID":"alloc-1","ClientStatus":"complete","ModifyIndex":1,"TaskStates":{"task":{"State":"dead","Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":0}]}}}]`},
		{"status of a dead job with no allocation left", "status", false, `[]`},
		{"status of a terminal allocation without the task's state", "status", false, `[{"ID":"alloc-1","ClientStatus":"complete","ModifyIndex":1,"TaskStates":{}}]`},
		{"logs of a finished task", "logs", true, `[{"ID":"alloc-1","ClientStatus":"complete","ModifyIndex":1,"TaskStates":{"task":{"State":"dead","Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":0}]}}}]`},
	} {
		t.Run(test.name, func(t *testing.T) {
			service, locator, _ := newResultTestService(t)
			custody, layout := claimFinishedRunCustody(t, service.cfg.Execution.StagingRootDir, locator.RunID)
			if test.finished {
				writeRunEndRecord(t, layout, runEndRecordForTest(locator.RunID, "alloc-1", "0"))
			}
			if err := custody.writeFile("run/result/summary.txt", []byte("finished"), stableStageFileMode); err != nil {
				t.Fatal(err)
			}
			if err := custody.close(); err != nil {
				t.Fatal(err)
			}
			leaveStdoutRecord(t, service.cfg.Execution.StagingRootDir, locator.RunID, "alloc-1", "logs\n")
			var gone atomic.Bool
			var callsAfterGone atomic.Int32
			service.nomadClient = newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if gone.Load() {
					callsAfterGone.Add(1)
					http.Error(w, "job not found", http.StatusNotFound)
					return
				}
				switch {
				case r.URL.Path == "/v1/job/exec-"+locator.RunID:
					_, _ = w.Write([]byte(`{"ID":"exec-` + locator.RunID + `","Status":"dead",` + testSubmitterJobMeta + `}`))
				case r.URL.Path == "/v1/job/exec-"+locator.RunID+"/allocations":
					_, _ = w.Write([]byte(test.allocations))
				case r.URL.Path == "/v1/client/fs/logs/alloc-1" && test.route == "logs":
					_, _ = w.Write([]byte("logs\n"))
				default:
					t.Errorf("unexpected Nomad request %s %q", r.Method, r.URL.Path)
					http.Error(w, "unexpected", http.StatusInternalServerError)
				}
			}))
			if test.route == "status" {
				status, err := service.Status(testCallerContext(), locator.RunID)
				if err != nil || !status.Terminal {
					t.Fatalf("the submitter's status: %+v, err=%+v; want terminal", status, err)
				}
			} else if _, err := service.Logs(testCallerContext(), locator.RunID); err != nil {
				t.Fatalf("the submitter's logs: %+v", err)
			}
			recordBytes, readErr := os.ReadFile(filepath.Join(service.retainedResultRunDir(locator), retainedResultRecordCurrent.fileName))
			if readErr != nil {
				t.Fatalf("%s retained no record: %v", test.route, readErr)
			}
			if lines := strings.Split(string(recordBytes), "\n"); len(lines) != 13 || lines[4] != "submitter_sha256="+hex.EncodeToString(testRunSubmitterDigestOf(testGrantCaller)) {
				t.Fatalf("the record %s retained does not name the run's submitter:\n%s", test.route, recordBytes)
			}

			gone.Store(true)
			bundle, resultErr := service.Result(testCallerContext(), locator.RunID)
			if resultErr != nil || len(bundle.Payload) == 0 || callsAfterGone.Load() != 0 {
				t.Fatalf("the submitter's result after %s and Nomad GC: %d bytes, err=%+v, Nomad calls=%d; want the retained bundle without Nomad", test.route, len(bundle.Payload), resultErr, callsAfterGone.Load())
			}
			if _, otherErr := service.Result(callerContext(context.Background(), testOtherCaller), locator.RunID); !reflect.DeepEqual(otherErr, executionNotFoundError()) {
				t.Fatalf("another caller's result after %s and Nomad GC: %+v, want execution_not_found", test.route, otherErr)
			}
		})
	}
}

// The longest record, with 32-byte store and key identifiers and the longest
// workload end, is 540 bytes, within the 1024-byte bound the contract names.
func TestRetainedResultRecordLongestEncodingFitsItsBound(t *testing.T) {
	auth := &retainedResultAuthenticator{storeID: strings.Repeat("s", 32), keyID: strings.Repeat("k", 32)}
	record := retainedResultRecord{
		storeID:   auth.storeID,
		keyID:     auth.keyID,
		runID:     "run-0123456789abcdef",
		submitter: testRunSubmitter.digest(),
		end:       ownershipnorm.WorkloadIdentityLost,
		root:      custodyIdentity{Device: ^uint64(0), Inode: ^uint64(0), Mode: unix.S_IFDIR},
		run:       custodyIdentity{Device: ^uint64(0), Inode: ^uint64(0), Mode: unix.S_IFDIR},
		final:     custodyIdentity{Device: ^uint64(0), Inode: ^uint64(0), Mode: unix.S_IFREG},
		// length is always 16 hex digits wide.
		length: 17,
	}
	encoded := auth.encodeRecord(retainedResultRecordCurrent, record)
	if len(encoded) != 540 || retainedResultRecordMaxBytes != 1024 {
		t.Fatalf("longest record is %d bytes with bound %d, want 540 within 1024", len(encoded), retainedResultRecordMaxBytes)
	}
	if got, err := auth.verifyRecord(retainedResultRecordCurrent, encoded); err != nil || got != record {
		t.Fatalf("longest record did not verify: %+v %v", got, err)
	}
}

// Submit records its caller as the run submitter in the job it registers,
// for every caller, and refuses a context without one before any effect.
func TestSubmitRecordsTheCallerAsTheRunSubmitter(t *testing.T) {
	for _, caller := range []string{testGrantCaller, "spiffe://execution.internal/user/claude", testGrantCaller + "/x/y"} {
		t.Run(caller, func(t *testing.T) {
			if got := submittedJobMeta(t, callerContext(context.Background(), caller))[runSubmitterMetaKey]; got != caller {
				t.Fatalf("job meta %s = %q, want %q", runSubmitterMetaKey, got, caller)
			}
		})
	}
}

// The private handoff's job names the delivery's bound claim caller as its
// run submitter, and its provider sends no job without a submitter.
func TestOperationalHandoffJobNamesTheClaimCallerAsRunSubmitter(t *testing.T) {
	f := makeOperationalFixture(t, "", "alpha")
	out := f.submit()
	f.receiver.mu.Lock()
	job := append([]byte(nil), f.receiver.job...)
	f.receiver.mu.Unlock()
	if out.kind != operationalAccepted || job == nil {
		t.Fatalf("the handoff did not send a job: %s", operationalResultText(out))
	}
	var sent struct {
		Meta map[string]string `json:"Meta"`
	}
	if err := json.Unmarshal(job, &sent); err != nil {
		t.Fatal(err)
	}
	if got, want := sent.Meta[runSubmitterMetaKey], f.domain.caller.String(); got != want || want == "" {
		t.Fatalf("handoff job meta %s = %q, want the claim caller %q", runSubmitterMetaKey, got, want)
	}

	caller, err := newSyntheticCallerFact(f.domain.caller.String())
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := parsePrivateReplayDelivery(f.raw, caller)
	if err != nil {
		t.Fatal(err)
	}
	original, err := f.service.composeOperationalOriginal(context.Background(), delivery, f.domain.keys, f.domain.realm)
	if err != nil {
		t.Fatal(err)
	}
	if !f.domain.provider.fits(original.resolved, caller.grant) {
		t.Fatal("the fixture's job does not fit with its claim caller")
	}
	if f.domain.provider.fits(original.resolved, grantcaller.Caller{}) {
		t.Fatal("a job without a run submitter fits")
	}
	stage, name := "run-0123456789abcdef", "esoh-job-00"
	if _, err := f.domain.provider.project(newResolvedRunProjection(original.resolved.plan, original.resolved.host, grantcaller.Caller{}, executionLocator{RunID: stage, jobID: name}), name); err == nil {
		t.Fatal("the provider projected a job without a run submitter")
	}
}

// submittedJobMeta runs Submit for the default-profile fixture with ctx and
// returns the meta of the job it registers.
func submittedJobMeta(t *testing.T, ctx context.Context) map[string]string {
	t.Helper()
	fixture := newPreparedArtifactFixture(t)
	policyPayload := buildAdmissionPolicyStaticScriptArchive(t, map[string][]byte{
		staticScriptEntrypointName: []byte(benignPolicyFixtureText()),
	})
	fixture = fixture.withPayload(t, policyPayload)
	fixture.evidence.Claims.Admission.Execution.Access.NetworkAccess = false
	resignPreparedArtifactFixture(t, &fixture)
	service, _, _ := newAdmissionTestService(t, fixture)
	service.arsClient = newResolvedPlanDependencyClient(t, resolvedPlanArtifactHandler(t, fixture, policyPayload, nil))
	var submitted []byte
	service.nomadClient = newResolvedPlanNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/jobs" {
			t.Errorf("unexpected Nomad request %s %q", r.Method, r.URL.Path)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		submitted = body
		_, _ = w.Write([]byte(`{"EvalID":"eval-submitter"}`))
	}))
	result, err := service.Submit(ctx, fixture.prepareRequest())
	if err != nil || !result.Submitted {
		t.Fatalf("Submit: %+v %+v", result, err)
	}
	var job struct {
		Job struct {
			Meta map[string]string `json:"Meta"`
		} `json:"Job"`
	}
	if err := json.Unmarshal(submitted, &job); err != nil {
		t.Fatal(err)
	}
	return job.Job.Meta
}

// Step 5 of the Revoke runbook lists each ES job's run submitter under the
// meta key Submit writes, so the operator can find a revoked caller's runs.
func TestRevokeRunbookListsTheRunSubmitterUnderTheKeySubmitWrites(t *testing.T) {
	runbook := mustReadAdmissionRepoSource(t, admissionRepoRoot(t), ".runbooks/system/Governed Execution ES Revoke An Artifact Or Signer.md")
	want := `{{with index .Meta "` + runSubmitterMetaKey + `"}}{{.}}{{else}}no-submitter{{end}}`
	if count := strings.Count(runbook, want); count != 1 {
		t.Fatalf("the Revoke runbook names %q %d times, want once in step 5's listing", want, count)
	}
}
