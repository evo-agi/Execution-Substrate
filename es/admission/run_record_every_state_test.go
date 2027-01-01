package admission

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"execution-substrate/es/controlstate"
)

var everyHandoff = []controlstate.RunHandoff{
	controlstate.HandoffNotConfirmed, controlstate.HandoffConfirmed, controlstate.HandoffNeverTaken,
}

// notTheSubmitter has the callers that are not testGrantCaller, one of them
// with a SPIFFE ID that testGrantCaller's begins with, and one without any.
var notTheSubmitter = map[string]string{
	"another caller":               testOtherCaller,
	"a caller above the submitter": "spiffe://execution.internal/operator",
	"a caller below the submitter": testGrantCaller + "/sub",
	"a caller in another case":     strings.Replace(testGrantCaller, "operator", "Operator", 1),
	"no caller":                    "",
}

func contextOf(caller string) context.Context {
	if caller == "" {
		return context.Background()
	}
	return callerContext(context.Background(), caller)
}

// What ES answers about a run that has a record, in every mix of the record's
// handoff, the caller, what Nomad tells about the job, the submitter that the
// job names, what ES keeps of the result, and the route:
//
//   - The submitter in the record gets what they would get without a record when
//     the job names them, and ES asks Nomad the same. A run that was never taken
//     does not exist for them, and ES asks Nomad nothing.
//   - Everybody else gets what they get for a run that does not exist. ES asks
//     Nomad the same as for that one, and names the run to nobody.
//   - ES stores one handoff: confirmed, for a run whose handoff is not
//     confirmed, when its submitter asks and Nomad shows the job.
func TestARunWithARecordAnswersItsSubmitterOnlyInEveryState(t *testing.T) {
	type nomadState struct {
		name  string
		mode  string
		shows string                                   // the status of the job that Nomad shows
		body  func(http.ResponseWriter, *http.Request) // what Nomad answers in the place of the job
	}
	broken := func(length string, body string) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", length)
			_, _ = io.WriteString(w, body)
		}
	}
	states := []nomadState{
		{name: "a pending job", shows: "pending"},
		{name: "a running job", shows: "running"},
		{name: "a dead job", shows: "dead"},
		{name: "no such job", mode: "absent"},
		{name: "503", mode: "down"},
		{name: "a broken connection", mode: "close"},
		{name: "no body", body: broken("0", "")},
		{name: "a body of another shape", body: broken("13", `["not a job"]`)},
		{name: "a body that is cut", body: broken("1000", `{"ID":"exec"`)},
	}
	keeps := map[string]func(*testing.T, *accessRunRecords, *accessNomad) (*Service, executionLocator){
		"the result": newAccessRouteFixture,
		"no result":  newAccessRouteFixtureWithoutKeptResult,
		"a damaged result": func(t *testing.T, records *accessRunRecords, nomad *accessNomad) (*Service, executionLocator) {
			service, locator := newAccessRouteFixture(t, records, nomad)
			if err := os.Remove(service.retainedResultBundlePath(locator)); err != nil {
				t.Fatal(err)
			}
			return service, locator
		},
	}
	callers := map[string]string{"the submitter": testGrantCaller}
	for name, caller := range notTheSubmitter {
		callers[name] = caller
	}
	drawn := map[string]bool{}
	for kept, fixture := range keeps {
		t.Run("ES keeps "+kept, func(t *testing.T) {
			nomad := newAccessNomad()
			service, locator := fixture(t, nil, nomad)
			ask := func(records *accessRunRecords, state nomadState, jobNames string, route lifecycleRoute, caller string, runID string) (accessRouteOutcome, []string) {
				nomad.mu.Lock()
				nomad.jobMode, nomad.jobBody = state.mode, state.body
				if state.shows != "" {
					nomad.jobBody = func(w http.ResponseWriter, _ *http.Request) {
						_, _ = fmt.Fprintf(w, `{"ID":%q,"Status":%q,"ModifyIndex":7,"Meta":{%q:%q}}`, locator.JobID(), state.shows, runSubmitterMetaKey, jobNames)
					}
				}
				nomad.mu.Unlock()
				service.runs = nil
				if records != nil {
					service.runs = records
				}
				outcome := callAccessRoute(t, route, service, nomad, contextOf(caller), runID)
				return outcome, nomad.snapshot()
			}
			for _, state := range states {
				for _, route := range lifecycleRoutes {
					asBefore, _ := ask(nil, state, testGrantCaller, route, testGrantCaller, locator.RunID)
					if state.shows == "running" && route.name != "result" && asBefore.err != nil {
						t.Fatalf("control: %s without a record: %+v", route.name, asBefore.err)
					}
					for _, handoff := range everyHandoff {
						for who, caller := range callers {
							names := []string{caller, testGrantCaller}
							if caller == testGrantCaller {
								names = []string{caller, testOtherCaller}
							}
							if state.shows == "" {
								names = names[:1]
							}
							for _, jobNames := range names {
								records := newAccessRunRecords()
								records.put(accessRecord(locator.RunID, testGrantCaller, handoff))
								got, requests := ask(records, state, jobNames, route, caller, locator.RunID)
								at := fmt.Sprintf("%s of %s, handoff %s, Nomad shows %s naming %q", route.name, who, handoff, state.name, jobNames)
								want, stored := asBefore, handoff
								switch {
								case caller != testGrantCaller:
									want, _ = ask(newAccessRunRecords(), state, jobNames, route, caller, accessUnknownRunID)
									for _, request := range requests {
										id := anyRunID.FindString(request)
										if id == locator.RunID || drawn[id] {
											t.Errorf("%s: ES asks Nomad %q, want a run ID that it drew for this request", at, request)
										}
										drawn[id] = true
									}
									if state.mode != "down" && state.mode != "close" && !reflect.DeepEqual(got.err, executionNotFoundError()) {
										t.Errorf("%s: %+v, want execution_not_found", at, got.err)
									}
								case handoff == controlstate.HandoffNeverTaken:
									want = accessRouteOutcome{answer: zeroValueOf(got.answer), err: executionNotFoundError()}
								case handoff == controlstate.HandoffNotConfirmed && state.shows != "" && len(requests) != 0:
									stored = controlstate.HandoffConfirmed
								}
								if !reflect.DeepEqual(got, want) {
									t.Errorf("%s: %+v %+v, want %+v %+v", at, got, got.err, want, want.err)
								}
								if kept == "the result" && route.name == "result" && caller == testGrantCaller && len(requests) != 0 {
									t.Errorf("%s: ES asks Nomad %q for a result that it keeps", at, requests)
								}
								admits, _, _, sets := records.snapshot()
								if record, _ := records.stored(locator.RunID); record.Handoff != stored || admits != 0 || (stored == handoff) != (len(sets) == 0) || len(sets) > 1 {
									t.Errorf("%s: ES stored %s with %+v and %d openings, want %s", at, record.Handoff, sets, admits, stored)
								}
							}
						}
					}
				}
			}
		})
	}
}

// A handoff that waits for the disk gets no second write, whichever request
// learned it and whichever asks meanwhile.
func TestAHandoffThatWaitsGetsNoSecondWrite(t *testing.T) {
	learns := []string{"submit"}
	for _, route := range lifecycleRoutes {
		learns = append(learns, route.name)
	}
	for _, first := range learns {
		t.Run(first, func(t *testing.T) {
			f := newRunRecordFixture(t)
			goOn := make(chan struct{})
			letGo := sync.OnceFunc(func() { close(goOn) })
			t.Cleanup(letGo)
			f.runs.setHandoff = func(context.Context, string, controlstate.RunHandoff) error {
				<-goOn
				return nil
			}
			runID := accessRunID
			if first == "submit" {
				result, refusal := f.service.Submit(f.ctx, f.request)
				if refusal != nil {
					t.Fatal(refusal)
				}
				runID = result.RunID
			} else {
				f.runs.openings[runID] = accessRecord(runID, testGrantCaller, "").RunOpening
			}
			nomad := newAccessNomad()
			nomad.presentRunID = runID
			f.service.nomadClient = nomad.client(t)
			ask := func(route lifecycleRoute) {
				if _, err := route.call(f.service, testCallerContext(), runID); err != nil && err.Code != codeResultUnavailable {
					t.Fatalf("%s while the handoff waits: %+v", route.name, err)
				}
			}
			for _, route := range lifecycleRoutes {
				if route.name == first {
					ask(route)
				}
			}
			for range 2 {
				for _, route := range lifecycleRoutes {
					ask(route)
				}
			}
			if lookups := strings.Count(strings.Join(nomad.snapshot(), "\n")+"\n", "/v1/job/exec-"+runID+"\n"); lookups < 2*len(lifecycleRoutes) {
				t.Fatalf("control: Nomad showed the job %d times, want once for each request", lookups)
			}
			// A second write would begin beside the answers, and wait too.
			for end := time.Now().Add(50 * time.Millisecond); time.Now().Before(end) && len(f.runs.callsOf("SetHandoff")) < 2; {
				time.Sleep(time.Millisecond)
			}
			letGo()
			settleRunHandoffs(t, f.service)
			if calls := f.runs.callsOf("SetHandoff"); len(calls) != 1 || calls[0].runID != runID || calls[0].handoff != controlstate.HandoffConfirmed {
				t.Errorf("SetHandoff calls %+v, want one that confirms run %s", calls, runID)
			}
		})
	}
}

// Handoffs of several runs can wait for the disk at once. None is lost: not one
// that a submit learned, of either kind, and not one that a later request did.
func TestEachHandoffIsStoredWhileOthersWait(t *testing.T) {
	f := newRunRecordFixture(t)
	goOn := make(chan struct{})
	letGo := sync.OnceFunc(func() { close(goOn) })
	t.Cleanup(letGo)
	f.runs.setHandoff = func(context.Context, string, controlstate.RunHandoff) error {
		<-goOn
		return nil
	}
	want := map[string]controlstate.RunHandoff{}
	submit := func(handoff controlstate.RunHandoff) {
		t.Helper()
		f.runs.beforeAdmit = nil
		if handoff == controlstate.HandoffNeverTaken {
			f.runs.beforeAdmit = func(_ context.Context, _ controlstate.Decision, opening controlstate.RunOpening) {
				if err := os.Mkdir(filepath.Join(f.stagingRoot, opening.RunID), 0o700); err != nil {
					t.Errorf("create the run root: %v", err)
				}
			}
		}
		_, refusal := f.service.Submit(f.ctx, f.request)
		if (refusal == nil) != (handoff == controlstate.HandoffConfirmed) {
			t.Fatalf("control: a submit that should end as %s: %+v", handoff, refusal)
		}
		admits := f.runs.callsOf("AdmitRun")
		want[admits[len(admits)-1].opening.RunID] = handoff
	}
	for range 2 {
		submit(controlstate.HandoffConfirmed)
		submit(controlstate.HandoffNeverTaken)
	}
	nomad := newAccessNomad()
	nomad.presentRunID = ""
	f.service.nomadClient = nomad.client(t)
	for i := range 2 {
		runID := "run-00000000000000b" + strconv.Itoa(i)
		f.runs.openings[runID] = accessRecord(runID, testGrantCaller, "").RunOpening
		if _, err := f.service.Status(testCallerContext(), runID); err != nil {
			t.Fatal(err)
		}
		want[runID] = controlstate.HandoffConfirmed
	}
	for runID := range want {
		if handoff, ok := f.runs.handoffOf(runID); ok {
			t.Fatalf("control: the handoff of run %s is stored as %s before the disk went on", runID, handoff)
		}
	}
	letGo()
	settleRunHandoffs(t, f.service)
	for runID, handoff := range want {
		if stored, _ := f.runs.handoffOf(runID); stored != handoff {
			t.Errorf("the handoff of run %s is stored as %q, want %s", runID, stored, handoff)
		}
	}
	if calls := f.runs.callsOf("SetHandoff"); len(calls) != len(want) {
		t.Errorf("SetHandoff calls %+v, want one for each of %d runs", calls, len(want))
	}
}
