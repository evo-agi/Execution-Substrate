package admission

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"execution-substrate/es/controlstate"
	"execution-substrate/es/internal/ownershipnorm"
)

// Where a run has a record, it also decides who learns that the run's result is
// incomplete or lost: the submitter that it names, whoever the job names. To
// everybody else the run does not exist, before ES has kept the result and after.
func TestTheRecordDecidesWhoLearnsThatAResultIsIncompleteOrLost(t *testing.T) {
	for name, test := range map[string]struct {
		handedBack bool
		// The codes of the submitter's two reads, or none for a result.
		plain, allowing string
	}{
		"incomplete": {handedBack: true, plain: codeResultIncomplete},
		"lost":       {plain: codeResultLost, allowing: codeResultLost},
	} {
		for _, handoff := range everyHandoff {
			t.Run(name+"/"+string(handoff), func(t *testing.T) {
				service, locator, layout := newResultTestService(t)
				writeFileWithMode(t, filepath.Join(layout.resultStageDir, "summary.txt"), []byte("so far\n"), 0o600)
				writeFileWithMode(t, filepath.Join(layout.platformStageDir, "run-started"), nil, 0o600)
				if test.handedBack {
					marker := ownershipnorm.NewNormalizedMarker(locator.RunID, os.Getuid(), os.Getgid(), ownershipnorm.WorkloadTimedOut, time.Now())
					writeOwnershipNormalizationMarker(t, layout.platformStageDir, marker, 0o600)
				}
				service.nomadClient = newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/v1/job/" + locator.JobID():
						_, _ = fmt.Fprintf(w, `{"ID":%q,"Status":"dead","Meta":{%q:%q}}`, locator.JobID(), runSubmitterMetaKey, testOtherCaller)
					case "/v1/job/" + locator.JobID() + "/allocations":
						_, _ = w.Write([]byte(`[{"ID":"alloc-1","ModifyIndex":1,"ClientStatus":"failed","TaskStates":{"task":{"State":"dead","Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":124}]}}}]`))
					default:
						http.Error(w, "job not found", http.StatusNotFound)
					}
				}))
				records := newAccessRunRecords()
				records.put(accessRecord(locator.RunID, testGrantCaller, handoff))
				service.runs = records

				toOthers := func(when string) {
					t.Helper()
					for who, caller := range notTheSubmitter {
						for _, read := range []resultRead{service.Result, service.ResultAllowingIncomplete} {
							bundle, err := read(contextOf(caller), locator.RunID)
							if !reflect.DeepEqual(err, executionNotFoundError()) || !reflect.DeepEqual(bundle, ExecutionResultBundle{}) {
								t.Errorf("%s, %s gets %q and %+v, want execution_not_found", when, who, bundle.WorkloadEnd, err)
							}
						}
					}
				}
				toOthers("before the submitter asks")
				assertDirectoryEmpty(t, service.cfg.Execution.ResultsRootDir)

				plain, allowing := test.plain, test.allowing
				if handoff == controlstate.HandoffNeverTaken {
					plain, allowing = codeExecutionNotFound, codeExecutionNotFound
				}
				// The second time ES has kept the result, if there is one.
				for range 2 {
					bundle, err := service.Result(testCallerContext(), locator.RunID)
					if err == nil || err.Code != plain || bundle.Payload != nil {
						t.Errorf("the submitter gets %d bytes and %+v, want %s", len(bundle.Payload), err, plain)
					}
					bundle, err = service.ResultAllowingIncomplete(testCallerContext(), locator.RunID)
					if allowing != "" {
						if err == nil || err.Code != allowing || bundle.Payload != nil {
							t.Errorf("the submitter who allows an incomplete result gets %d bytes and %+v, want %s", len(bundle.Payload), err, allowing)
						}
					} else if err != nil || bundle.WorkloadEnd != ownershipnorm.WorkloadTimedOut {
						t.Errorf("the submitter who allows an incomplete result gets one with the end %q and %+v, want timed_out", bundle.WorkloadEnd, err)
					}
				}
				settleRunHandoffs(t, service)
				toOthers("after the submitter asked")
			})
		}
	}
}
