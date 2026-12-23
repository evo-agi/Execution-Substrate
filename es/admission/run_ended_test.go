package admission

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
)

// TestARunIsOverOnlyWhenEveryAllocationHasEnded gives status, logs and result
// the same Nomad answers and checks that all three agree on whether the run is
// over, and that nothing of its result is retained before. In each case Nomad
// reports the job as dead, because it does so as soon as it accepts a stop,
// while the workload may still run.
func TestARunIsOverOnlyWhenEveryAllocationHasEnded(t *testing.T) {
	const (
		running    = `{"task":{"State":"running","Events":[{"Type":"Started"}]}}`
		exited     = `{"task":{"State":"dead","Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":0}]}}`
		refused    = `{"task":{"State":"dead","Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":125}]}}`
		noTaskSeen = `{}`
		// refusedLater: Nomad lists the allocation as running, and answers it
		// as failed and refused when ES then asks for it alone.
		refusedLater = "refused later"
	)
	type allocation struct{ id, clientStatus, taskStates string }
	for _, tc := range []struct {
		name string
		// allocations are listed from the oldest to the latest modified.
		allocations []allocation
		wantEnded   bool
		wantExit    int // -1: no exit code
		// wantNoLogs: the allocation that ES answers from never had a task.
		wantNoLogs bool
	}{
		{"one runs", []allocation{{"first", "running", running}}, false, -1, false},
		{"one is lost while its task runs", []allocation{{"first", "lost", running}}, false, -1, false},
		{"one is lost and its client reported no task", []allocation{{"first", "lost", noTaskSeen}}, false, -1, true},
		{"one is unknown while its task runs", []allocation{{"first", "unknown", running}}, false, -1, false},
		{"one is lost and its client reported the end", []allocation{{"first", "lost", exited}}, true, 0, false},
		{"one is complete", []allocation{{"first", "complete", exited}}, true, 0, false},
		{"one is complete and its client reported no task", []allocation{{"first", "complete", noTaskSeen}}, true, -1, true},
		{"one failed before it had a task", []allocation{{"first", "failed", noTaskSeen}}, true, -1, true},
		{"the first is lost, the second was refused", []allocation{{"first", "lost", running}, {"second", "failed", refused}}, false, -1, false},
		{"the first still runs, the second was refused", []allocation{{"first", "running", running}, {"second", "failed", refused}}, false, -1, false},
		{"the first is lost, the second waits", []allocation{{"first", "lost", running}, {"second", "pending", noTaskSeen}}, false, -1, true},
		{"the first is lost, the second is refused between ES's two reads", []allocation{{"first", "lost", running}, {"second", "running", refusedLater}}, false, -1, false},
		{"the first is lost with its end reported, the second runs", []allocation{{"first", "lost", exited}, {"second", "running", running}}, false, -1, false},
		{"the first is lost with its end reported, the second was refused", []allocation{{"first", "lost", exited}, {"second", "failed", refused}}, true, 125, false},
		{"both have ended", []allocation{{"first", "complete", exited}, {"second", "failed", refused}}, true, 125, false},
	} {
		for _, route := range []string{"status", "logs", "result"} {
			t.Run(tc.name+"/"+route, func(t *testing.T) {
				service, locator, _ := newResultTestService(t)
				custody, _ := claimTestStagingCustody(t, service.cfg.Execution.StagingRootDir, locator.RunID)
				if err := custody.writeFile("run/result/summary.txt", []byte("so far"), stableStageFileMode); err != nil {
					t.Fatal(err)
				}
				if err := custody.close(); err != nil {
					t.Fatal(err)
				}
				service.nomadClient = newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch path := strings.TrimPrefix(r.URL.Path, "/v1/"); {
					case path == "job/exec-"+locator.RunID:
						_, _ = w.Write([]byte(`{"ID":"exec-` + locator.RunID + `","Status":"dead",` + testSubmitterJobMeta + `}`))
					case path == "job/exec-"+locator.RunID+"/allocations":
						var entries []string
						for i, a := range tc.allocations {
							if a.taskStates == refusedLater {
								a.taskStates = running
							}
							entries = append(entries, fmt.Sprintf(`{"ID":%q,"ClientStatus":%q,"ModifyIndex":%d,"TaskStates":%s}`, a.id, a.clientStatus, i+1, a.taskStates))
						}
						_, _ = w.Write([]byte("[" + strings.Join(entries, ",") + "]"))
					case strings.HasPrefix(path, "client/fs/logs/"):
						_, _ = w.Write([]byte("logs\n"))
					default:
						for i, a := range tc.allocations {
							if path == "allocation/"+a.id {
								if a.taskStates == refusedLater {
									a.clientStatus, a.taskStates = "failed", refused
								}
								_, _ = fmt.Fprintf(w, `{"ID":%q,"ClientStatus":%q,"ModifyIndex":%d,"TaskStates":%s}`, a.id, a.clientStatus, i+1, a.taskStates)
								return
							}
						}
						t.Errorf("unexpected Nomad request %q", r.URL.Path)
						http.Error(w, "unexpected", http.StatusInternalServerError)
					}
				}))

				wantRetained := tc.wantEnded
				switch route {
				case "status":
					status, err := service.Status(testCallerContext(), locator.RunID)
					if err != nil {
						t.Fatalf("status: %+v", err)
					}
					wantStatus := executionLifecycleStatusRunning
					if tc.wantEnded {
						wantStatus = executionLifecycleStatusTerminal
					}
					if status.Terminal != tc.wantEnded || status.Status != wantStatus || *status.OutcomeEvidence.ProviderTerminalObserved != tc.wantEnded {
						t.Fatalf("status %+v, evidence terminal=%v; want ended=%v", status, *status.OutcomeEvidence.ProviderTerminalObserved, tc.wantEnded)
					}
					wantObservation := outcomeObservationNomadTaskStateProjection
					if tc.wantNoLogs {
						wantObservation = outcomeObservationNomadProjectedAllocation
					}
					if status.OutcomeEvidence.Observation != wantObservation {
						t.Fatalf("observation %q, want %q", status.OutcomeEvidence.Observation, wantObservation)
					}
					gotExit := -1
					if status.ExitCode != nil {
						gotExit = *status.ExitCode
					}
					if gotExit != tc.wantExit {
						t.Fatalf("exit code %d, want %d", gotExit, tc.wantExit)
					}
				case "logs":
					logs, err := service.Logs(testCallerContext(), locator.RunID)
					if tc.wantNoLogs {
						if err == nil || err.Code != codeLogsUnavailable {
							t.Fatalf("logs of an allocation without a task: %+v", err)
						}
						wantRetained = false
						break
					}
					if err != nil {
						t.Fatalf("logs: %+v", err)
					}
					if *logs.OutcomeEvidence.ProviderTerminalObserved != tc.wantEnded {
						t.Fatalf("logs evidence terminal=%v, want %v", *logs.OutcomeEvidence.ProviderTerminalObserved, tc.wantEnded)
					}
				case "result":
					_, err := service.Result(testCallerContext(), locator.RunID)
					if tc.wantEnded && err != nil {
						t.Fatalf("result: %+v", err)
					}
					if !tc.wantEnded && (err == nil || err.Status != http.StatusConflict || err.Code != codeResultUnavailable) {
						t.Fatalf("result of a run that is not over: %+v", err)
					}
				}

				_, statErr := os.Stat(service.retainedResultBundlePath(locator))
				if retained := statErr == nil; retained != wantRetained {
					t.Fatalf("result retained=%v (%v), want %v", retained, statErr, wantRetained)
				}
			})
		}
	}
}
