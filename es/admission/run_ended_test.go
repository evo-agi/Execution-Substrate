package admission

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

// TestARunIsOverOnlyWhenEveryAllocationHasEnded gives status, logs and result
// the same Nomad answers and checks that all three agree on whether the run is
// over, and that nothing of its result is retained before. Nomad reports the
// job as dead unless the case says otherwise, because it does so as soon as it
// accepts a stop, while the workload may still run.
func TestARunIsOverOnlyWhenEveryAllocationHasEnded(t *testing.T) {
	const (
		running           = `{"task":{"State":"running","Events":[{"Type":"Started"}]}}`
		exited            = `{"task":{"State":"dead","Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":0}]}}`
		refused           = `{"task":{"State":"dead","Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":125}]}}`
		refusedAgain      = `{"task":{"State":"dead","Events":[{"Type":"Started"},{"Type":"Failed Restoring Task"},{"Type":"Started"},{"Type":"Terminated","ExitCode":125}]}}`
		late              = `{"task":{"State":"dead","Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":123}]}}`
		failed            = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":7,"Details":{"exit_code":"7","oom_killed":"false"}}]}}`
		restarted         = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Started"},{"Type":"Restart Signaled"},{"Type":"Terminated","ExitCode":143},{"Type":"Restarting"},{"Type":"Started"},{"Type":"Terminated","ExitCode":125}]}}`
		restartedUnseen   = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Started"},{"Type":"Restart Signaled"},{"Type":"Terminated","ExitCode":0,"Details":{"exit_code":"0","exit_message":"unexpected EOF","oom_killed":"false"}},{"Type":"Restarting"},{"Type":"Started"},{"Type":"Terminated","ExitCode":125}]}}`
		startedTwice      = `{"task":{"State":"dead","Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":1},{"Type":"Restarting"},{"Type":"Started"},{"Type":"Terminated","ExitCode":0}]}}`
		dockerDownAtStart = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Started"},{"Type":"Failed Restoring Task"},{"Type":"Driver Failure"},{"Type":"Not Restarting"}]}}`
		dockerDiedAtStop  = `{"task":{"State":"dead","Events":[{"Type":"Started"},{"Type":"Killing"},{"Type":"Terminated","ExitCode":0,"Details":{"exit_code":"0","exit_message":"unexpected EOF","oom_killed":"false"}},{"Type":"Killed"}]}}`
		secondStartLost   = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":1},{"Type":"Restarting"},{"Type":"Started"},{"Type":"Failed Restoring Task"},{"Type":"Driver Failure"},{"Type":"Not Restarting"}]}}`
		cannotStart       = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Driver Failure"},{"Type":"Not Restarting"}]}}`
		dockerDied        = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":0,"Details":{"exit_code":"0","exit_message":"unexpected EOF","oom_killed":"false"}}]}}`
		outOfMemory       = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":0,"Details":{"exit_code":"0","exit_message":"OOM Killed","oom_killed":"true"}}]}}`
		failedWithMessage = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":7,"Details":{"exit_code":"7","exit_message":"Docker container exited with non-zero exit code: 7","oom_killed":"false"}}]}}`
		restartedAfterOOM = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":0,"Details":{"exit_code":"0","exit_message":"OOM Killed","oom_killed":"true"}},{"Type":"Restarting"},{"Type":"Started"},{"Type":"Terminated","ExitCode":125}]}}`
		noTaskSeen        = `{}`

		// Nomad keeps a task's last ten events, so the start can be gone.
		stoppedStartGone   = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Signaling"},{"Type":"Killing"},{"Type":"Terminated","ExitCode":143},{"Type":"Killed"}]}}`
		restartedStartGone = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Restart Signaled"},{"Type":"Terminated","ExitCode":143},{"Type":"Restarting"},{"Type":"Started"},{"Type":"Terminated","ExitCode":125}]}}`
		refusedStartGone   = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Terminated","ExitCode":125},{"Type":"Not Restarting"}]}}`
		diedStartGone      = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Signaling"},{"Type":"Terminated","ExitCode":0,"Details":{"exit_code":"0","exit_message":"unexpected EOF","oom_killed":"false"}}]}}`

		// What the supervisor left in the run's platform folder.
		started = "a start"
		ended   = "a start and an end"
	)
	for _, tc := range []struct {
		name string
		job  string // Nomad's status of the job; "" is dead
		// allocations are listed from the oldest to the latest modified.
		allocations []allocationForTest
		folder      string
		wantEnded   bool
		wantExit    int // -1: no exit code
		// wantNoLogs: the allocation that ES answers from never had a task.
		wantNoLogs bool
		// wantForgotten: ES answers as if the run did not exist.
		wantForgotten bool
	}{
		{name: "one runs", allocations: []allocationForTest{{"first", "running", running}}, wantExit: -1},
		{name: "one is lost while its task runs", allocations: []allocationForTest{{"first", "lost", running}}, wantExit: -1},
		{name: "one is lost and its client reported no task", allocations: []allocationForTest{{"first", "lost", noTaskSeen}}, wantExit: -1, wantNoLogs: true},
		{name: "one is unknown while its task runs", allocations: []allocationForTest{{"first", "unknown", running}}, wantExit: -1},
		{name: "one is unknown and its client reported no task", allocations: []allocationForTest{{"first", "unknown", noTaskSeen}}, wantExit: -1, wantNoLogs: true},
		{name: "one is lost and its client reported the end", allocations: []allocationForTest{{"first", "lost", exited}}, wantEnded: true, wantExit: 0},
		{name: "one is complete", allocations: []allocationForTest{{"first", "complete", exited}}, wantEnded: true, wantExit: 0},
		{name: "one failed with Docker's message", allocations: []allocationForTest{{"first", "failed", failedWithMessage}}, folder: started, wantEnded: true, wantExit: 7},
		{name: "one is complete and its client reported no task", allocations: []allocationForTest{{"first", "complete", noTaskSeen}}, wantEnded: true, wantExit: -1, wantNoLogs: true},
		{name: "one failed before it had a task", allocations: []allocationForTest{{"first", "failed", noTaskSeen}}, wantEnded: true, wantExit: -1, wantNoLogs: true},
		{name: "the first is lost, the second was refused", allocations: []allocationForTest{{"first", "lost", running}, {"second", "failed", refused}}, wantExit: -1},
		{name: "the first still runs, the second was refused", allocations: []allocationForTest{{"first", "running", running}, {"second", "failed", refused}}, wantExit: -1},
		{name: "the first is lost, the second waits", allocations: []allocationForTest{{"first", "lost", running}, {"second", "pending", noTaskSeen}}, wantExit: -1},
		{name: "the first never started, the second waits", allocations: []allocationForTest{{"first", "lost", noTaskSeen}, {"second", "pending", noTaskSeen}}, wantExit: -1, wantNoLogs: true},
		{name: "the first is lost with its end reported, the second runs", allocations: []allocationForTest{{"first", "lost", exited}, {"second", "running", running}}, wantExit: -1},
		{name: "the first is lost with its end reported, the second was refused", allocations: []allocationForTest{{"first", "lost", exited}, {"second", "failed", refused}}, folder: started, wantEnded: true, wantExit: 0},
		{name: "both have ended", allocations: []allocationForTest{{"first", "complete", exited}, {"second", "failed", refused}}, folder: started, wantEnded: true, wantExit: 0},
		{name: "both have ended and the first is modified last", allocations: []allocationForTest{{"second", "failed", refused}, {"first", "failed", failed}}, folder: started, wantEnded: true, wantExit: 7},
		{name: "one was restarted by hand and the second start refused", allocations: []allocationForTest{{"first", "failed", restarted}}, folder: started, wantEnded: true, wantExit: 143},
		{name: "the first start could not be recorded and the second did the work", allocations: []allocationForTest{{"first", "complete", startedTwice}}, folder: ended, wantEnded: true, wantExit: 0},
		{name: "one was restarted by hand while Docker died and the second start refused", allocations: []allocationForTest{{"first", "failed", restartedUnseen}}, folder: started, wantEnded: true, wantExit: 125},

		{name: "its container could not start", allocations: []allocationForTest{{"first", "failed", cannotStart}}, wantEnded: true, wantExit: -1},

		// Nomad did not see the end.
		{name: "Docker died", allocations: []allocationForTest{{"first", "failed", dockerDied}}, folder: started, wantExit: -1},
		{name: "Docker died and the second start was refused", allocations: []allocationForTest{{"first", "failed", dockerDied}, {"second", "failed", refused}}, folder: started, wantExit: -1},
		{name: "Docker died while Nomad stopped the run", allocations: []allocationForTest{{"first", "complete", dockerDiedAtStop}}, folder: started, wantExit: -1},
		{name: "Docker was down when Nomad came back", allocations: []allocationForTest{{"first", "failed", dockerDownAtStart}}, folder: started, wantExit: -1},
		{name: "the first start could not be recorded, the second did the work and Docker was down when Nomad came back", allocations: []allocationForTest{{"first", "failed", secondStartLost}}, folder: started, wantExit: -1},
		{name: "the client was lost and had not seen the end", allocations: []allocationForTest{{"first", "lost", dockerDied}}, folder: started, wantExit: -1},
		{name: "a process was killed for memory, and then Nomad lost Docker for a moment", allocations: []allocationForTest{{"first", "failed", outOfMemory}}, folder: started, wantExit: -1},
		{name: "a process was killed for memory and the workload ended with 0", allocations: []allocationForTest{{"first", "failed", outOfMemory}}, folder: ended, wantExit: -1},
		{name: "a process was killed for memory and the second start was refused", allocations: []allocationForTest{{"first", "failed", restartedAfterOOM}}, folder: started, wantEnded: true, wantExit: 125},
		{name: "Docker died and Nomad no longer shows the start", allocations: []allocationForTest{{"first", "failed", diedStartGone}}, folder: started, wantExit: -1},

		// Nomad no longer shows the start that it shows the end of.
		{name: "one was stopped", allocations: []allocationForTest{{"first", "failed", stoppedStartGone}}, folder: started, wantEnded: true, wantExit: 143},
		{name: "one was stopped and the second was refused", allocations: []allocationForTest{{"first", "failed", stoppedStartGone}, {"second", "failed", refused}}, folder: started, wantEnded: true, wantExit: 143},
		{name: "one was restarted by hand and refused", allocations: []allocationForTest{{"first", "failed", restartedStartGone}}, folder: started, wantEnded: true, wantExit: 143},
		{name: "only the end of a refused second start is shown", allocations: []allocationForTest{{"second", "failed", refusedStartGone}}, folder: started, wantForgotten: true},

		// Nomad can still place an allocation.
		{name: "one never started and Nomad holds its replacement back", job: "pending", allocations: []allocationForTest{{"first", "complete", noTaskSeen}}, wantExit: -1, wantNoLogs: true},
		{name: "one has ended and the job is pending", job: "pending", allocations: []allocationForTest{{"first", "complete", exited}}, folder: ended, wantExit: -1},
		{name: "one has ended and the job is running", job: "running", allocations: []allocationForTest{{"first", "complete", exited}}, folder: ended, wantExit: -1},
		{name: "nothing is placed yet", job: "pending", wantExit: -1, wantNoLogs: true},

		// Nomad no longer shows, or never had, the run's one start.
		{name: "stopped before it was placed", wantEnded: true, wantExit: -1, wantNoLogs: true},
		{name: "nothing is shown and the run started", folder: started, wantForgotten: true},
		{name: "nothing is shown and the run ended", folder: ended, wantEnded: true, wantExit: -1, wantNoLogs: true},
		{name: "only a refused second start is shown", allocations: []allocationForTest{{"second", "failed", refused}}, folder: started, wantForgotten: true},
		{name: "only an allocation without a task is shown and the run started", allocations: []allocationForTest{{"second", "complete", noTaskSeen}}, folder: started, wantForgotten: true},
		{name: "the workload itself ended with 125", allocations: []allocationForTest{{"first", "failed", refused}}, folder: ended, wantEnded: true, wantExit: 125},
		{name: "one was started again and refused", allocations: []allocationForTest{{"first", "failed", refusedAgain}}, folder: started, wantEnded: true, wantExit: 125},
		{name: "one was cut short and left no end", allocations: []allocationForTest{{"first", "complete", exited}}, folder: started, wantEnded: true, wantExit: 0},
		{name: "one was refused as too late", allocations: []allocationForTest{{"first", "failed", late}}, folder: started, wantEnded: true, wantExit: 123},
	} {
		for _, route := range []string{"status", "logs", "result"} {
			t.Run(tc.name+"/"+route, func(t *testing.T) {
				service, locator, _ := newResultTestService(t)
				custody, layout := claimTestStagingCustody(t, service.cfg.Execution.StagingRootDir, locator.RunID)
				if err := custody.writeFile("run/result/summary.txt", []byte("so far"), stableStageFileMode); err != nil {
					t.Fatal(err)
				}
				stageSupervisor(t, custody)
				if tc.folder != "" {
					if err := custody.writeFile("run/platform/run-started", nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				if tc.folder == ended {
					writeOwnershipNormalizationMarker(t, layout.platformStageDir, validOwnershipNormalizationMarker(locator.RunID), 0o600)
				}
				if err := custody.close(); err != nil {
					t.Fatal(err)
				}
				job := tc.job
				if job == "" {
					job = "dead"
				}
				service.nomadClient = newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch path := strings.TrimPrefix(r.URL.Path, "/v1/"); {
					case path == "job/exec-"+locator.RunID:
						_, _ = w.Write([]byte(nomadJobForTest(locator, job)))
					case path == "job/exec-"+locator.RunID+"/allocations":
						_, _ = w.Write([]byte(nomadAllocationsForTest(tc.allocations)))
					case strings.HasPrefix(path, "client/fs/logs/"):
						_, _ = w.Write([]byte("logs of " + strings.TrimPrefix(path, "client/fs/logs/")))
					default:
						t.Errorf("unexpected Nomad request %q", r.URL.Path)
						http.Error(w, "unexpected", http.StatusInternalServerError)
					}
				}))

				wantRetained := tc.wantEnded
				switch route {
				case "status":
					status, err := service.Status(testCallerContext(), locator.RunID)
					if tc.wantForgotten {
						assertRunForgotten(t, err)
						break
					}
					if err != nil {
						t.Fatalf("status: %+v", err)
					}
					wantStatus := executionLifecycleStatusRunning
					switch {
					case tc.wantEnded:
						wantStatus = executionLifecycleStatusTerminal
					case tc.allocations == nil:
						wantStatus = executionLifecycleStatusSubmitted
					}
					if status.Terminal != tc.wantEnded || status.Status != wantStatus || *status.OutcomeEvidence.ProviderTerminalObserved != tc.wantEnded {
						t.Fatalf("status %+v, evidence terminal=%v; want ended=%v", status, *status.OutcomeEvidence.ProviderTerminalObserved, tc.wantEnded)
					}
					wantObservation := outcomeObservationNomadTaskStateProjection
					switch {
					case tc.allocations == nil:
						wantObservation = outcomeObservationNomadJobProjection
					case tc.wantNoLogs:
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
					if tc.wantForgotten {
						assertRunForgotten(t, err)
						break
					}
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
					if string(logs.Payload) != "logs of first" {
						t.Fatalf("ES serves the %s, want the first, which did the work", logs.Payload)
					}
				case "result":
					_, err := service.Result(testCallerContext(), locator.RunID)
					if tc.wantForgotten {
						assertRunForgotten(t, err)
						break
					}
					if tc.wantEnded && err != nil {
						t.Fatalf("result: %+v", err)
					}
					if !tc.wantEnded && (err == nil || err.Status != http.StatusConflict || err.Code != codeResultUnavailable) {
						t.Fatalf("result of a run that is not over: %+v", err)
					}
				}
				assertResultRetained(t, service, locator, wantRetained)
			})
		}
	}
}

// TestNomadStillChangingWhileESReadsIsNoEnd lets Nomad move on after each of
// its answers: the first allocation has ended, then Nomad places a second one,
// and then the job is stopped while the second one still runs. Whatever ES
// reads and in whatever order, it must not put two answers together to an end
// that never was.
func TestNomadStillChangingWhileESReadsIsNoEnd(t *testing.T) {
	const (
		running = `{"task":{"State":"running","Events":[{"Type":"Started"}]}}`
		exited  = `{"task":{"State":"dead","Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":0}]}}`
	)
	type moment struct {
		job         string
		allocations []allocationForTest
	}
	for name, moments := range map[string][]moment{
		"placed after the first ended, then stopped": {
			{"pending", []allocationForTest{{"first", "complete", exited}}},
			{"dead", []allocationForTest{{"first", "complete", exited}, {"second", "running", running}}},
		},
		"placed after ES read the allocations, then stopped": {
			{"pending", []allocationForTest{{"first", "complete", exited}}},
			{"pending", []allocationForTest{{"first", "complete", exited}}},
			{"dead", []allocationForTest{{"first", "complete", exited}, {"second", "running", running}}},
		},
		"first ends while the second is placed": {
			{"running", []allocationForTest{{"first", "running", running}}},
			{"running", []allocationForTest{{"first", "running", running}}},
			{"running", []allocationForTest{{"first", "complete", exited}, {"second", "running", running}}},
		},
	} {
		for _, route := range []string{"status", "logs", "result"} {
			t.Run(name+"/"+route, func(t *testing.T) {
				service, locator, _ := newResultTestService(t)
				custody, _ := claimTestStagingCustody(t, service.cfg.Execution.StagingRootDir, locator.RunID)
				if err := custody.writeFile("run/result/summary.txt", []byte("so far"), stableStageFileMode); err != nil {
					t.Fatal(err)
				}
				if err := custody.close(); err != nil {
					t.Fatal(err)
				}
				var answers atomic.Int32
				service.nomadClient = newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					now := moments[min(int(answers.Add(1)), len(moments))-1]
					switch path := strings.TrimPrefix(r.URL.Path, "/v1/job/exec-"+locator.RunID); path {
					case "":
						_, _ = w.Write([]byte(nomadJobForTest(locator, now.job)))
					case "/allocations":
						_, _ = w.Write([]byte(nomadAllocationsForTest(now.allocations)))
					default:
						if !strings.HasPrefix(path, "/v1/client/fs/logs/") {
							t.Errorf("unexpected Nomad request %q", r.URL.Path)
						}
						_, _ = w.Write([]byte("logs\n"))
					}
				}))
				switch route {
				case "status":
					if status, err := service.Status(testCallerContext(), locator.RunID); err != nil || status.Terminal {
						t.Fatalf("status: %+v, %+v; want a run that is not over", status, err)
					}
				case "logs":
					if logs, err := service.Logs(testCallerContext(), locator.RunID); err != nil || *logs.OutcomeEvidence.ProviderTerminalObserved {
						t.Fatalf("logs: %+v, %+v; want a run that is not over", logs, err)
					}
				case "result":
					if _, err := service.Result(testCallerContext(), locator.RunID); err == nil || err.Code != codeResultUnavailable {
						t.Fatalf("result: %+v; want a run that is not over", err)
					}
				}
				assertResultRetained(t, service, locator, false)
			})
		}
	}
}

// The revision in a status answer changes with every allocation of the run, also
// with one that ES does not answer from.
func TestStatusRevisionFollowsEveryAllocation(t *testing.T) {
	service, locator, _ := newResultTestService(t)
	var changedAt atomic.Int32
	service.nomadClient = newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/allocations") {
			_, _ = w.Write([]byte(nomadJobForTest(locator, "running")))
			return
		}
		_, _ = fmt.Fprintf(w, `[{"ID":"first","ClientStatus":"running","CreateIndex":1,"ModifyIndex":10,"TaskStates":{"task":{"State":"running","Events":[{"Type":"Started"}]}}},`+
			`{"ID":"second","ClientStatus":"pending","CreateIndex":2,"ModifyIndex":%d,"TaskStates":{}}]`, changedAt.Load())
	}))
	revisionAt := func(modifyIndex int32) string {
		t.Helper()
		changedAt.Store(modifyIndex)
		status, err := service.Status(testCallerContext(), locator.RunID)
		if err != nil {
			t.Fatalf("status: %+v", err)
		}
		return status.LifecycleProjection.Revision
	}
	before := revisionAt(11)
	if again := revisionAt(11); again != before {
		t.Errorf("the revision changed from %q to %q and nothing else did", before, again)
	}
	if after := revisionAt(12); after == before {
		t.Errorf("the revision is still %q after the second allocation changed", before)
	}
}

// When ES needs the run's folder to tell whether a run is over and cannot read
// it, it says so and claims neither.
func TestAnUnreadableRunFolderIsNoEnd(t *testing.T) {
	for name, spoil := range map[string]func(t *testing.T, layout executionPackageLayout){
		"the platform folder is a link": func(t *testing.T, layout executionPackageLayout) {
			if err := os.Rename(layout.platformStageDir, layout.platformStageDir+"-moved"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(layout.platformStageDir+"-moved", layout.platformStageDir); err != nil {
				t.Fatal(err)
			}
		},
		"the run's folder is a file": func(t *testing.T, layout executionPackageLayout) {
			if err := os.Rename(layout.stageRootDir, layout.stageRootDir+"-moved"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(layout.stageRootDir, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			service, locator, _ := newResultTestService(t)
			custody, layout := claimTestStagingCustody(t, service.cfg.Execution.StagingRootDir, locator.RunID)
			if err := custody.writeFile("run/platform/run-started", nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := custody.close(); err != nil {
				t.Fatal(err)
			}
			spoil(t, layout)
			service.nomadClient = newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/allocations") {
					_, _ = w.Write([]byte("[]"))
					return
				}
				_, _ = w.Write([]byte(nomadJobForTest(locator, "dead")))
			}))
			_, statusErr := service.Status(testCallerContext(), locator.RunID)
			_, logsErr := service.Logs(testCallerContext(), locator.RunID)
			_, resultErr := service.Result(testCallerContext(), locator.RunID)
			for route, err := range map[string]*Error{"status": statusErr, "logs": logsErr, "result": resultErr} {
				if err == nil || err.Status != http.StatusServiceUnavailable || err.Message != "the run's folder could not be read: check the staging root and ask again" {
					t.Errorf("%s: %+v, want the folder named as unreadable", route, err)
				}
			}
		})
	}
}

// ES makes a folder for every run and never deletes it, so one that is gone
// does not say that a run of which Nomad shows no allocation never started.
func TestAMissingRunFolderIsNoEnd(t *testing.T) {
	for name, gone := range map[string]func(root string, layout executionPackageLayout) string{
		"staging root":    func(root string, _ executionPackageLayout) string { return root },
		"run's folder":    func(_ string, layout executionPackageLayout) string { return layout.stageRootDir },
		"platform folder": func(_ string, layout executionPackageLayout) string { return layout.platformStageDir },
	} {
		t.Run(name, func(t *testing.T) {
			service, locator, _ := newResultTestService(t)
			custody, layout := claimTestStagingCustody(t, service.cfg.Execution.StagingRootDir, locator.RunID)
			stageSupervisor(t, custody)
			if err := custody.close(); err != nil {
				t.Fatal(err)
			}
			service.nomadClient = newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/allocations") {
					_, _ = w.Write([]byte("[]"))
					return
				}
				_, _ = w.Write([]byte(nomadJobForTest(locator, "dead")))
			}))
			if status, err := service.Status(testCallerContext(), locator.RunID); err != nil || !status.Terminal {
				t.Fatalf("status: %+v, %+v; want a run that is over, because its folder shows no start", status, err)
			}

			folder := gone(service.cfg.Execution.StagingRootDir, layout)
			if err := os.Rename(folder, folder+"-moved"); err != nil {
				t.Fatal(err)
			}
			_, err := service.Status(testCallerContext(), locator.RunID)
			assertRunForgotten(t, err)
		})
	}
}

// stageSupervisor puts the supervisor's program into the run's folder, as ES
// does for every run. The folder then shows no start.
func stageSupervisor(t *testing.T, custody *stagingCustody) {
	t.Helper()
	if err := custody.writeFile("run/platform/"+executionRuntimeSupportName, nil, stableStageExecFileMode); err != nil {
		t.Fatal(err)
	}
}

// allocationForTest is one allocation as Nomad lists it. "first" was created
// before "second".
type allocationForTest struct{ id, clientStatus, taskStates string }

func nomadAllocationsForTest(allocations []allocationForTest) string {
	entries := make([]string, 0, len(allocations))
	for i, a := range allocations {
		created := map[string]int{"first": 1, "second": 2}[a.id]
		entries = append(entries, fmt.Sprintf(`{"ID":%q,"ClientStatus":%q,"CreateIndex":%d,"ModifyIndex":%d,"TaskStates":%s}`, a.id, a.clientStatus, created, 10+i, a.taskStates))
	}
	return "[" + strings.Join(entries, ",") + "]"
}

func nomadJobForTest(locator executionLocator, status string) string {
	return `{"ID":"exec-` + locator.RunID + `","Status":"` + status + `",` + testSubmitterJobMeta + `}`
}

func assertRunForgotten(t *testing.T, err *Error) {
	t.Helper()
	if err == nil || *err != *executionNotFoundError() {
		t.Fatalf("a run whose end nobody knows: %+v, want %+v", err, executionNotFoundError())
	}
}

func assertResultRetained(t *testing.T, service *Service, locator executionLocator, want bool) {
	t.Helper()
	_, err := os.Stat(service.retainedResultBundlePath(locator))
	if retained := err == nil; retained != want {
		t.Fatalf("result retained=%v (%v), want %v", retained, err, want)
	}
}
