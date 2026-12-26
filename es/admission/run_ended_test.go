package admission

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"execution-substrate/es/internal/runend"

	"golang.org/x/sys/unix"
)

// TestARunIsOverOnlyWhenEveryAllocationHasEnded gives status, logs and result
// the same Nomad answers and checks that all three agree on whether the run is
// over, and that nothing of its result is retained before. Nomad reports the
// job as dead unless the case says otherwise, because it does so as soon as it
// accepts a stop, while the workload may still run.
//
// Each case also runs without the hand-back marker. ES then retains nothing, and
// says that a result can still come for as long as the run is not over. After
// that the result is lost, or there is none because the run never started.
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
		failedTwice       = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":1},{"Type":"Restarting"},{"Type":"Started"},{"Type":"Terminated","ExitCode":7}]}}`
		dockerDownAtStart = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Started"},{"Type":"Failed Restoring Task"},{"Type":"Driver Failure"},{"Type":"Not Restarting"}]}}`
		dockerDiedAtStop  = `{"task":{"State":"dead","Events":[{"Type":"Started"},{"Type":"Killing"},{"Type":"Terminated","ExitCode":0,"Details":{"exit_code":"0","exit_message":"unexpected EOF","oom_killed":"false"}},{"Type":"Killed"}]}}`
		secondStartLost   = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":1},{"Type":"Restarting"},{"Type":"Started"},{"Type":"Failed Restoring Task"},{"Type":"Driver Failure"},{"Type":"Not Restarting"}]}}`
		cannotStart       = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Driver Failure"},{"Type":"Not Restarting"}]}}`
		stoppedInTime     = `{"task":{"State":"dead","Events":[{"Type":"Started"},{"Type":"Killing"},{"Type":"Terminated","ExitCode":143,"Details":{"exit_code":"143","exit_message":"Docker container exited with non-zero exit code: 143","oom_killed":"false"}},{"Type":"Killed"}]}}`
		endNotSeen        = `{"task":{"State":"dead","Events":[{"Type":"Started"},{"Type":"Killing"}]}}`
		secondEndNotSeen  = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":137},{"Type":"Started"},{"Type":"Killing"}]}}`
		secondNotStarted  = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":137},{"Type":"Driver Failure"}]}}`
		noImage           = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Received"},{"Type":"Setup Failure"}]}}`
		dockerDied        = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":0,"Details":{"exit_code":"0","exit_message":"unexpected EOF","oom_killed":"false"}}]}}`
		outOfMemory       = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":0,"Details":{"exit_code":"0","exit_message":"OOM Killed","oom_killed":"true"}}]}}`
		failedWithMessage = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":7,"Details":{"exit_code":"7","exit_message":"Docker container exited with non-zero exit code: 7","oom_killed":"false"}}]}}`
		restartedAfterOOM = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":0,"Details":{"exit_code":"0","exit_message":"OOM Killed","oom_killed":"true"}},{"Type":"Restarting"},{"Type":"Started"},{"Type":"Terminated","ExitCode":125}]}}`
		noTaskSeen        = `{}`

		// Nomad keeps a task's last ten events, so the start can be gone. Only a
		// termination's exit code is the task's.
		stoppedStartGone   = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Signaling"},{"Type":"Killing"},{"Type":"Terminated","ExitCode":143},{"Type":"Killed","ExitCode":9}]}}`
		restartedStartGone = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Restart Signaled"},{"Type":"Terminated","ExitCode":143},{"Type":"Restarting"},{"Type":"Started"},{"Type":"Terminated","ExitCode":125}]}}`
		refusedStartGone   = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Terminated","ExitCode":125},{"Type":"Not Restarting"}]}}`
		diedStartGone      = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Signaling"},{"Type":"Terminated","ExitCode":0,"Details":{"exit_code":"0","exit_message":"unexpected EOF","oom_killed":"false"}}]}}`

		killed = `{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Started"},{"Type":"Killing"},{"Type":"Terminated","ExitCode":137},{"Type":"Killed"}]}}`

		// What the supervisor left in the run's platform folder: a start without
		// an end, or a start and the exit code of the end.
		started    = "a start"
		endedWith0 = "0"
		endedWith7 = "7"
	)
	for _, tc := range []struct {
		name string
		job  string // Nomad's status of the job; "" is dead
		// allocations are listed from the oldest to the latest modified.
		allocations []allocationForTest
		folder      string // "": no start
		didTheWork  string // the allocation in the record of the end; "": the first
		wantEnded   bool
		wantExit    int // -1: no exit code
		// wantNoLogs: Nomad does not show the allocation that did the work, or
		// the one that ES answers from never had a task.
		wantNoLogs bool
		// wantNoAllocation: Nomad does not show the allocation that did the work.
		wantNoAllocation bool
		// wantForgotten: ES answers as if the run did not exist.
		wantForgotten bool
	}{
		{name: "one runs", allocations: []allocationForTest{{"first", "running", running}}, wantExit: -1},
		{name: "one is lost while its task runs", allocations: []allocationForTest{{"first", "lost", running}}, wantExit: -1},
		{name: "one is lost and its client reported no task", allocations: []allocationForTest{{"first", "lost", noTaskSeen}}, wantExit: -1, wantNoLogs: true},
		{name: "one is unknown while its task runs", allocations: []allocationForTest{{"first", "unknown", running}}, wantExit: -1},
		{name: "one is unknown and its client reported no task", allocations: []allocationForTest{{"first", "unknown", noTaskSeen}}, wantExit: -1, wantNoLogs: true},
		{name: "one is lost and its client reported the end", allocations: []allocationForTest{{"first", "lost", exited}}, folder: endedWith0, wantEnded: true, wantExit: 0},
		{name: "one is complete", allocations: []allocationForTest{{"first", "complete", exited}}, folder: endedWith0, wantEnded: true, wantExit: 0},
		{name: "one failed with Docker's message", allocations: []allocationForTest{{"first", "failed", failedWithMessage}}, folder: started, wantEnded: true, wantExit: 7},
		{name: "one is complete and its client reported no task", allocations: []allocationForTest{{"first", "complete", noTaskSeen}}, wantEnded: true, wantExit: -1, wantNoLogs: true},
		{name: "one failed before it had a task", allocations: []allocationForTest{{"first", "failed", noTaskSeen}}, wantEnded: true, wantExit: -1, wantNoLogs: true},
		{name: "the first is lost, the second was refused", allocations: []allocationForTest{{"first", "lost", running}, {"second", "failed", refused}}, wantExit: -1},
		{name: "the first still runs, the second was refused", allocations: []allocationForTest{{"first", "running", running}, {"second", "failed", refused}}, wantExit: -1},
		{name: "the first is lost, the second waits", allocations: []allocationForTest{{"first", "lost", running}, {"second", "pending", noTaskSeen}}, wantExit: -1},
		{name: "the first never started, the second waits", allocations: []allocationForTest{{"first", "lost", noTaskSeen}, {"second", "pending", noTaskSeen}}, wantExit: -1, wantNoLogs: true},
		{name: "the first is lost with its end reported, the second runs", allocations: []allocationForTest{{"first", "lost", exited}, {"second", "running", running}}, wantExit: -1},
		{name: "the first is lost with its end reported, the second was refused", allocations: []allocationForTest{{"first", "lost", exited}, {"second", "failed", refused}}, folder: endedWith0, wantEnded: true, wantExit: 0},
		{name: "both have ended", allocations: []allocationForTest{{"first", "complete", exited}, {"second", "failed", refused}}, folder: endedWith0, wantEnded: true, wantExit: 0},
		{name: "both have ended and the first is modified last", allocations: []allocationForTest{{"second", "failed", refused}, {"first", "failed", failed}}, folder: started, wantEnded: true, wantExit: 7},
		{name: "one was restarted by hand and the second start refused", allocations: []allocationForTest{{"first", "failed", restarted}}, folder: started, wantEnded: true, wantExit: 143},
		{name: "the first start could not be recorded and the second did the work", allocations: []allocationForTest{{"first", "complete", startedTwice}}, folder: endedWith0, wantEnded: true, wantExit: 0},
		{name: "the first start could not be recorded and the second failed", allocations: []allocationForTest{{"first", "failed", failedTwice}}, folder: started, wantEnded: true, wantExit: 7},
		{name: "one was restarted by hand while Docker died and the second start refused", allocations: []allocationForTest{{"first", "failed", restartedUnseen}}, folder: started, wantEnded: true, wantExit: 125},

		{name: "its container could not start", allocations: []allocationForTest{{"first", "failed", cannotStart}}, wantEnded: true, wantExit: -1},
		{name: "it never got to Docker", allocations: []allocationForTest{{"first", "failed", noImage}}, wantEnded: true, wantExit: -1},
		{name: "its container ended before it recorded the start", allocations: []allocationForTest{{"first", "complete", stoppedInTime}}, wantEnded: true, wantExit: 143},
		{name: "one was cancelled and recorded no end", allocations: []allocationForTest{{"first", "complete", stoppedInTime}}, folder: started, wantEnded: true, wantExit: 143},
		{name: "one ended and Nomad could not start it again", allocations: []allocationForTest{{"first", "failed", secondNotStarted}}, folder: started, wantEnded: true, wantExit: 137},

		// Nomad says 0 and the supervisor recorded no end.
		{name: "Docker missed the end or the run was cut off", allocations: []allocationForTest{{"first", "complete", exited}}, folder: started, wantExit: -1},
		{name: "Docker missed the end and the second start was refused", allocations: []allocationForTest{{"first", "complete", exited}, {"second", "failed", refused}}, folder: started, wantExit: -1},
		{name: "one was submitted by an ES that records no start", allocations: []allocationForTest{{"first", "complete", exited}}, wantExit: -1},

		// What the supervisor recorded decides, whatever Nomad says.
		{name: "Docker missed the end and the workload failed", allocations: []allocationForTest{{"first", "complete", exited}}, folder: endedWith7, wantEnded: true, wantExit: 7},
		{name: "Docker died and the workload failed", allocations: []allocationForTest{{"first", "failed", dockerDied}}, folder: endedWith7, wantEnded: true, wantExit: 7},
		{name: "Docker was down when Nomad came back and the workload ended", allocations: []allocationForTest{{"first", "failed", dockerDownAtStart}}, folder: endedWith0, wantEnded: true, wantExit: 0},
		{name: "Docker died as it started the container and the workload failed", allocations: []allocationForTest{{"first", "failed", cannotStart}}, folder: endedWith7, wantEnded: true, wantExit: 7},
		{name: "a process was killed for memory and the workload ended with 0", allocations: []allocationForTest{{"first", "failed", outOfMemory}}, folder: endedWith0, wantEnded: true, wantExit: 0},
		{name: "a process was killed for memory and the workload failed", allocations: []allocationForTest{{"first", "failed", outOfMemory}}, folder: endedWith7, wantEnded: true, wantExit: 7},
		{name: "the container was killed after the workload had ended", allocations: []allocationForTest{{"first", "failed", killed}}, folder: endedWith0, wantEnded: true, wantExit: 0},
		{name: "only a refused second start is shown and the workload failed", allocations: []allocationForTest{{"second", "failed", refused}}, folder: endedWith7, wantEnded: true, wantExit: 7, wantNoLogs: true, wantNoAllocation: true},
		{name: "the first died before it recorded its start and the second did the work", allocations: []allocationForTest{{"second", "complete", exited}, {"first", "failed", failed}}, folder: endedWith0, didTheWork: "second", wantEnded: true, wantExit: 0},

		// The workload has ended, and Nomad is not done with the container.
		{name: "one was stopped and still runs", allocations: []allocationForTest{{"first", "running", running}}, folder: endedWith7, wantExit: -1},
		{name: "one is lost and the workload failed", allocations: []allocationForTest{{"first", "lost", running}}, folder: endedWith7, wantExit: -1},
		{name: "the first is complete and the second still runs", allocations: []allocationForTest{{"first", "complete", exited}, {"second", "running", running}}, folder: endedWith0, wantExit: -1},

		// Nomad did not see the end.
		{name: "Nomad shows the start and no end", allocations: []allocationForTest{{"first", "complete", endNotSeen}}, folder: started, wantExit: -1},
		{name: "Nomad shows no end of a later start", allocations: []allocationForTest{{"first", "failed", secondEndNotSeen}}, folder: started, wantExit: -1},
		{name: "Docker died", allocations: []allocationForTest{{"first", "failed", dockerDied}}, folder: started, wantExit: -1},
		{name: "Docker died and the second start was refused", allocations: []allocationForTest{{"first", "failed", dockerDied}, {"second", "failed", refused}}, folder: started, wantExit: -1},
		{name: "Docker died while Nomad stopped the run", allocations: []allocationForTest{{"first", "complete", dockerDiedAtStop}}, folder: started, wantExit: -1},
		{name: "Docker was down when Nomad came back", allocations: []allocationForTest{{"first", "failed", dockerDownAtStart}}, folder: started, wantExit: -1},
		{name: "the first start could not be recorded, the second did the work and Docker was down when Nomad came back", allocations: []allocationForTest{{"first", "failed", secondStartLost}}, folder: started, wantExit: -1},
		{name: "the client was lost and had not seen the end", allocations: []allocationForTest{{"first", "lost", dockerDied}}, folder: started, wantExit: -1},
		{name: "a process was killed for memory, and then Nomad lost Docker for a moment", allocations: []allocationForTest{{"first", "failed", outOfMemory}}, folder: started, wantExit: -1},
		{name: "a process was killed for memory and the second start was refused", allocations: []allocationForTest{{"first", "failed", restartedAfterOOM}}, folder: started, wantEnded: true, wantExit: 125},
		{name: "Docker died as it started the container", allocations: []allocationForTest{{"first", "failed", cannotStart}}, folder: started, wantExit: -1},
		{name: "the client was lost before it reported the start", allocations: []allocationForTest{{"first", "complete", noTaskSeen}}, folder: started, wantExit: -1, wantNoLogs: true},
		{name: "Docker died and Nomad no longer shows the start", allocations: []allocationForTest{{"first", "failed", diedStartGone}}, folder: started, wantExit: -1},

		// Nomad no longer shows the start that it shows the end of.
		{name: "one was stopped", allocations: []allocationForTest{{"first", "failed", stoppedStartGone}}, folder: started, wantEnded: true, wantExit: 143},
		{name: "one was stopped and the second was refused", allocations: []allocationForTest{{"first", "failed", stoppedStartGone}, {"second", "failed", refused}}, folder: started, wantEnded: true, wantExit: 143},
		{name: "one was restarted by hand and refused", allocations: []allocationForTest{{"first", "failed", restartedStartGone}}, folder: started, wantEnded: true, wantExit: 143},
		{name: "only the end of a refused second start is shown", allocations: []allocationForTest{{"second", "failed", refusedStartGone}}, folder: started, wantForgotten: true},

		// Nomad can still place an allocation.
		{name: "one never started and Nomad holds its replacement back", job: "pending", allocations: []allocationForTest{{"first", "complete", noTaskSeen}}, wantExit: -1, wantNoLogs: true},
		{name: "one has ended and the job is pending", job: "pending", allocations: []allocationForTest{{"first", "complete", exited}}, folder: endedWith0, wantExit: -1},
		{name: "one has ended and the job is running", job: "running", allocations: []allocationForTest{{"first", "complete", exited}}, folder: endedWith0, wantExit: -1},
		{name: "nothing is placed yet", job: "pending", wantExit: -1, wantNoLogs: true},

		// Nomad no longer shows, or never had, the run's one start.
		{name: "stopped before it was placed", wantEnded: true, wantExit: -1, wantNoLogs: true},
		{name: "nothing is shown and the run started", folder: started, wantForgotten: true},
		{name: "nothing is shown and the run ended", folder: endedWith7, wantEnded: true, wantExit: 7, wantNoLogs: true},
		{name: "only a refused second start is shown", allocations: []allocationForTest{{"second", "failed", refused}}, folder: started, wantForgotten: true},
		{name: "the workload itself ended with 125", allocations: []allocationForTest{{"first", "failed", refused}}, folder: "125", wantEnded: true, wantExit: 125},
		{name: "one was started again and refused", allocations: []allocationForTest{{"first", "failed", refusedAgain}}, folder: started, wantEnded: true, wantExit: 125},
		{name: "one was refused as too late", allocations: []allocationForTest{{"first", "failed", late}}, folder: started, wantEnded: true, wantExit: 123},
	} {
		for _, route := range []string{"status", "logs", "result", "status without a marker", "logs without a marker", "result without a marker"} {
			t.Run(tc.name+"/"+route, func(t *testing.T) {
				route, noMarker := strings.CutSuffix(route, " without a marker")
				claimCustody := claimFinishedRunCustody
				if noMarker {
					claimCustody = claimTestStagingCustody
				}
				didTheWork := tc.didTheWork
				if didTheWork == "" {
					didTheWork = "first"
				}
				service, locator, _ := newResultTestService(t)
				custody, layout := claimCustody(t, service.cfg.Execution.StagingRootDir, locator.RunID)
				if err := custody.writeFile("run/result/summary.txt", []byte("so far"), stableStageFileMode); err != nil {
					t.Fatal(err)
				}
				stageSupervisor(t, custody)
				if tc.folder != "" {
					if err := custody.writeFile("run/platform/run-started", nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				if tc.folder != "" && tc.folder != started {
					writeRunEndRecord(t, layout, runEndRecordForTest(locator.RunID, didTheWork, tc.folder))
				}
				if err := custody.close(); err != nil {
					t.Fatal(err)
				}
				leaveStdoutRecord(t, service.cfg.Execution.StagingRootDir, locator.RunID, didTheWork, "logs of "+didTheWork)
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

				wantRetained := tc.wantEnded && !noMarker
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
					case tc.allocations == nil || tc.wantNoAllocation:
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
					if string(logs.Payload) != "logs of "+didTheWork {
						t.Fatalf("ES serves the %s, want those of %s, which did the work", logs.Payload, didTheWork)
					}
				case "result":
					_, err := service.Result(testCallerContext(), locator.RunID)
					if tc.wantForgotten {
						assertRunForgotten(t, err)
						break
					}
					wantStatus, wantCode := 0, ""
					switch {
					case !tc.wantEnded:
						wantStatus, wantCode = http.StatusConflict, "result_unavailable"
					case !noMarker:
					case tc.folder == "":
						wantStatus, wantCode = http.StatusNotFound, "result_not_found"
					default:
						wantStatus, wantCode = http.StatusConflict, "result_lost"
					}
					gotStatus, gotCode := 0, ""
					if err != nil {
						gotStatus, gotCode = err.Status, err.Code
					}
					if gotStatus != wantStatus || gotCode != wantCode {
						t.Fatalf("result: %+v, want %d %s", err, wantStatus, wantCode)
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
		failed  = `{"task":{"State":"dead","Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":7}]}}`
	)
	type moment struct {
		job         string
		allocations []allocationForTest
	}
	for name, moments := range map[string][]moment{
		"placed after the first ended, then stopped": {
			{"pending", []allocationForTest{{"first", "failed", failed}}},
			{"dead", []allocationForTest{{"first", "failed", failed}, {"second", "running", running}}},
		},
		"placed after ES read the allocations, then stopped": {
			{"pending", []allocationForTest{{"first", "failed", failed}}},
			{"pending", []allocationForTest{{"first", "failed", failed}}},
			{"dead", []allocationForTest{{"first", "failed", failed}, {"second", "running", running}}},
		},
		"first ends while the second is placed": {
			{"running", []allocationForTest{{"first", "running", running}}},
			{"running", []allocationForTest{{"first", "running", running}}},
			{"running", []allocationForTest{{"first", "failed", failed}, {"second", "running", running}}},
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
	const (
		running = `{"task":{"State":"running","Events":[{"Type":"Started"}]}}`
		exited  = `{"task":{"State":"dead","Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":0}]}}`
		refused = `{"task":{"State":"dead","Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":125}]}}`
	)
	for _, tc := range []struct {
		name          string
		job           string
		first, second allocationForTest
		over          bool
	}{
		{"while it runs", "running", allocationForTest{"first", "running", running}, allocationForTest{"second", "pending", "{}"}, false},
		{"once it is over", "dead", allocationForTest{"first", "complete", exited}, allocationForTest{"second", "failed", refused}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service, locator, _ := newResultTestService(t)
			custody, layout := claimTestStagingCustody(t, service.cfg.Execution.StagingRootDir, locator.RunID)
			stageSupervisor(t, custody)
			if err := custody.close(); err != nil {
				t.Fatal(err)
			}
			if tc.over {
				writeRunEndRecord(t, layout, runEndRecordForTest(locator.RunID, "first", "0"))
			}
			var changedAt atomic.Int32
			service.nomadClient = newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasSuffix(r.URL.Path, "/allocations") {
					_, _ = w.Write([]byte(nomadJobForTest(locator, tc.job)))
					return
				}
				_, _ = fmt.Fprintf(w, `[{"ID":%q,"ClientStatus":%q,"CreateIndex":1,"ModifyIndex":10,"TaskStates":%s},{"ID":%q,"ClientStatus":%q,"CreateIndex":2,"ModifyIndex":%d,"TaskStates":%s}]`,
					tc.first.id, tc.first.clientStatus, tc.first.taskStates, tc.second.id, tc.second.clientStatus, changedAt.Load(), tc.second.taskStates)
			}))
			revisionAt := func(modifyIndex int32) string {
				t.Helper()
				changedAt.Store(modifyIndex)
				status, err := service.Status(testCallerContext(), locator.RunID)
				if err != nil || status.Terminal != tc.over {
					t.Fatalf("status: %+v, %+v; want terminal=%v", status, err, tc.over)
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
		})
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

// Nomad says that the run ended well. ES believes neither that nor a record that
// it cannot read as the supervisor's record of this run.
func TestARunEndRecordThatIsNotTheSupervisorsIsNoEnd(t *testing.T) {
	content := func(content string) func(t *testing.T, layout executionPackageLayout, path string) {
		return func(t *testing.T, layout executionPackageLayout, _ string) { writeRunEndRecord(t, layout, content) }
	}
	const runID = "run-0123456789abcdef"
	good := runEndRecordForTest(runID, "first", "0")
	for name, leave := range map[string]func(t *testing.T, layout executionPackageLayout, path string){
		"empty":             content(""),
		"cut off":           content(good[:len(good)-4]),
		"of another run":    content(runEndRecordForTest("run-fedcba9876543210", "first", "0")),
		"without exit code": content(strings.Replace(good, `,"exit_code":0`, "", 1)),
		"exit code 256":     content(runEndRecordForTest(runID, "first", "256")),
		"too long":          content(good + strings.Repeat(" ", 4<<10)),
		"writable for all": func(t *testing.T, layout executionPackageLayout, path string) {
			writeRunEndRecord(t, layout, good)
			if err := os.Chmod(path, 0o666); err != nil {
				t.Fatal(err)
			}
		},
		"in a folder that another group owns with it": func(t *testing.T, layout executionPackageLayout, path string) {
			writeRunEndRecord(t, layout, good)
			giveToAnotherGroup(t, path)
			giveToAnotherGroup(t, filepath.Dir(path))
		},
		"a link": func(t *testing.T, _ executionPackageLayout, path string) {
			if err := os.WriteFile(path+"-elsewhere", []byte(good), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(path+"-elsewhere", path); err != nil {
				t.Fatal(err)
			}
		},
		"a folder": func(t *testing.T, _ executionPackageLayout, path string) {
			if err := os.Mkdir(path, 0o750); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			service, locator, _ := newResultTestService(t)
			if locator.RunID != runID {
				t.Fatalf("the test service's run is %s", locator.RunID)
			}
			custody, layout := claimTestStagingCustody(t, service.cfg.Execution.StagingRootDir, locator.RunID)
			for path, content := range map[string]string{"run/platform/run-started": "", "run/result/summary.txt": "so far"} {
				if err := custody.writeFile(path, []byte(content), stableStageFileMode); err != nil {
					t.Fatal(err)
				}
			}
			if err := custody.close(); err != nil {
				t.Fatal(err)
			}
			leave(t, layout, filepath.Join(layout.platformStageDir, "run-ended.json"))
			service.nomadClient = newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/allocations") {
					_, _ = w.Write([]byte(nomadAllocationsForTest([]allocationForTest{{"first", "complete", `{"task":{"State":"dead","Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":0}]}}`}})))
					return
				}
				_, _ = w.Write([]byte(nomadJobForTest(locator, "dead")))
			}))
			before := time.Now()
			_, statusErr := service.Status(testCallerContext(), locator.RunID)
			if took, want := time.Since(before), (maximumReadAttempts-1)*readRetryPause; took < want {
				t.Errorf("ES gave up after %v; want it to read for at least %v", took, want)
			}
			_, logsErr := service.Logs(testCallerContext(), locator.RunID)
			_, resultErr := service.Result(testCallerContext(), locator.RunID)
			for route, err := range map[string]*Error{"status": statusErr, "logs": logsErr, "result": resultErr} {
				if err == nil || err.Status != http.StatusServiceUnavailable || err.Message != "the run's folder could not be read: check the staging root and ask again" {
					t.Errorf("%s: %+v, want the folder named as unreadable", route, err)
				}
			}
			assertResultRetained(t, service, locator, false)
		})
	}
}

// ES believes an exit code of 0 only from the record, so nobody but the owner of
// its folders may be able to write one. Only root can give a file to another
// user: without it, the test asks for another owner of the folder, and gives the
// record to another group of its own user.
func TestARunEndRecordThatOthersCouldWriteIsRefused(t *testing.T) {
	const (
		runID         = "run-0123456789abcdef"
		foreignFolder = "run end authority directory has unexpected ownership"
		openFolder    = "run end authority directory is not a private directory"
		foreignRecord = "run end record has unexpected ownership"
		openRecord    = "run end record is group- or world-writable"
	)
	type testCase struct {
		name       string
		folderMode os.FileMode
		recordMode os.FileMode
		// give changes the record's owner.
		give func(t *testing.T, path string)
		// ask changes the owner that ES expects.
		ask  func(owner *custodyIdentity)
		want string
	}
	cases := []testCase{
		{name: "the owner's alone", folderMode: 0o750, recordMode: 0o640},
		{name: "in another user's folder", folderMode: 0o750, recordMode: 0o640, ask: func(owner *custodyIdentity) { owner.UID++ }, want: foreignFolder},
		{name: "in another group's folder", folderMode: 0o750, recordMode: 0o640, ask: func(owner *custodyIdentity) { owner.GID++ }, want: foreignFolder},
		{name: "in a folder its group can write", folderMode: 0o770, recordMode: 0o640, want: openFolder},
		{name: "in a folder others can write", folderMode: 0o752, recordMode: 0o640, want: openFolder},
		{name: "its group can write", folderMode: 0o750, recordMode: 0o660, want: openRecord},
		{name: "others can write", folderMode: 0o750, recordMode: 0o642, want: openRecord},
		{name: "another group's", folderMode: 0o750, recordMode: 0o640, give: giveToAnotherGroup, want: foreignRecord},
	}
	if os.Geteuid() == 0 {
		cases = append(cases, testCase{name: "another user's", folderMode: 0o750, recordMode: 0o640, give: func(t *testing.T, path string) {
			if err := os.Chown(path, 54321, -1); err != nil {
				t.Fatal(err)
			}
		}, want: foreignRecord})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			folder := t.TempDir()
			path := filepath.Join(folder, "run-ended.json")
			if err := os.WriteFile(path, []byte(runEndRecordForTest(runID, "first", "0")), 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.give != nil {
				tc.give(t, path)
			}
			if err := errors.Join(os.Chmod(path, tc.recordMode), os.Chmod(folder, tc.folderMode)); err != nil {
				t.Fatal(err)
			}
			opened, err := os.Open(folder)
			if err != nil {
				t.Fatal(err)
			}
			defer opened.Close()
			var stat unix.Stat_t
			if err := unix.Fstat(int(opened.Fd()), &stat); err != nil {
				t.Fatal(err)
			}
			owner := custodyIdentityFromStat(stat)
			if tc.ask != nil {
				tc.ask(&owner)
			}
			end, err := readRunEnd(int(opened.Fd()), owner, runID)
			if tc.want == "" {
				if err != nil || end != (runend.End{AllocationID: "first"}) {
					t.Fatalf("%+v, %v; want the record", end, err)
				}
				return
			}
			if err == nil || err.Error() != tc.want {
				t.Fatalf("%+v, %v; want %q", end, err, tc.want)
			}
		})
	}
}

func giveToAnotherGroup(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	own := int(info.Sys().(*syscall.Stat_t).Gid)
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		groups = []int{own + 1}
	}
	for _, group := range groups {
		if group == own {
			continue
		}
		if err := os.Chown(path, -1, group); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Skip("this user is in no second group")
}

// ES refuses its folders for a moment while the host's mounts change. It then
// reads again, but neither for ever nor for something that is not there.
func TestAReadThatFailsForAMomentIsTriedAgain(t *testing.T) {
	refused := errors.New("mountinfo changed during acquisition")
	for _, tc := range []struct {
		name      string
		answers   []error // the last one repeats
		wantReads int
		wantErr   error
	}{
		{"read at once", []error{nil}, 1, nil},
		{"read the fifth time", []error{refused, refused, refused, refused, nil}, 5, nil},
		{"never read", []error{refused}, 5, refused},
		{"not there", []error{unix.ENOENT}, 1, unix.ENOENT},
		{"not there the second time", []error{refused, fmt.Errorf("open: %w", unix.ENOENT)}, 2, unix.ENOENT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := 0
			content, err := readWithRetries(func() (int, error) {
				reads++
				return reads, tc.answers[min(reads, len(tc.answers))-1]
			})
			if reads != tc.wantReads || content != reads || !errors.Is(err, tc.wantErr) {
				t.Fatalf("%d reads gave %d, %v; want %d reads and %v", reads, content, err, tc.wantReads, tc.wantErr)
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

// writeRunEndRecord puts the supervisor's record of the run's end into the run's
// folder.
func writeRunEndRecord(t *testing.T, layout executionPackageLayout, record string) {
	t.Helper()
	if err := os.MkdirAll(layout.platformStageDir, 0o750); err != nil {
		t.Fatal(err)
	}
	writeFileWithMode(t, filepath.Join(layout.platformStageDir, "run-ended.json"), []byte(record), 0o640)
}

func runEndRecordForTest(runID string, allocationID string, exitCode string) string {
	return `{"schema":{"name":"execution-substrate.run-end","version":"v1"},"run_id":"` + runID + `","allocation_id":"` + allocationID + `","exit_code":` + exitCode + "}\n"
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
