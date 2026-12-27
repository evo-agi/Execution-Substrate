package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"execution-substrate/es/internal/runend"
)

const (
	startedLateExitCode  = 123
	startedAgainExitCode = 125
	workloadStartedLine  = "WORKLOAD-STARTED"
)

// Nomad starts a run's container again although ES's jobs allow no restart
// and no reschedule: after the host lost power, on an operator's restart, and
// as a new allocation when it gave up on the first. Each case makes a real
// Nomad do that to a real run while its workload runs. The workload must have
// started once, what it wrote must still be there, and ES must report the run
// as over, with the workload's log, which is incomplete when the supervisor was
// killed before it could leave its record. Where the supervisor recorded how the
// first start ended, ES shows that exit code, and otherwise the one for a refused
// start. The refused start changes nothing about the result either: ES hands out
// what the supervisor handed back after the first one, and none when it was
// killed before that.
func TestAContainerThatNomadStartsAgainDoesNotStartTheWorkloadAgain(t *testing.T) {
	for _, test := range []struct {
		name string
		// keepsState is for the case that starts Nomad itself again.
		keepsState bool
		// startAgain makes Nomad start the container of allocationID again.
		startAgain func(t *testing.T, nomad *nomadHarness, allocationID string)
		// allocations is how many allocations the run has in the end.
		allocations int
		wantExit    int
		// wantRefusal is why ES refuses the result, "" when it does not.
		wantRefusal string
	}{
		{"the host lost power", true, loseHostPower, 1, startedAgainExitCode, "result_lost"},
		{"the host lost power before Nomad saw the end", true, loseHostPowerAfterTheEnd, 1, 0, ""},
		{"the allocation was restarted", false, restartAllocation, 1, 143, "result_incomplete"},
		{"the allocation was replaced", false, stopAllocation, 2, 143, "result_incomplete"},
	} {
		t.Run(test.name, func(t *testing.T) {
			stack := startRuntimeIdentitySubmitStackWithOptions(t, submitStackOptions{nomadKeepsState: test.keepsState})
			publishSubmitArtifactArchive(t, stack, buildArchiveFromScript(t, `#!/bin/sh
cat /proc/sys/kernel/random/uuid > /execution/run/result/first-start
echo `+workloadStartedLine+`
while ! test -e /execution/run/result/end; do sleep 0.2; done
`))
			submitted := submitExecution(t, stack, 10, 128)
			jobID := stack.nomad.waitForExecutionJob(t, submitted.RunID)
			t.Cleanup(func() { removeRunContainers(t, stack.nomad, jobID) })
			first := stack.nomad.waitForLatestAllocation(t, jobID)
			stack.nomad.waitForAllocationLogsContaining(t, first.ID, workloadStartedLine, 20*time.Second)
			writtenPath := filepath.Join(stack.rootDir, "es-stage", submitted.RunID, "run", "result", "first-start")
			written, err := os.ReadFile(writtenPath)
			if err != nil || len(written) == 0 {
				t.Fatalf("the workload's first start wrote no file: %q %v", written, err)
			}

			// Only the platform folder is closed to the workload.
			startedPath := filepath.Join(stack.rootDir, "es-stage", submitted.RunID, "run", "platform", "run-started")
			if info, err := os.Lstat(startedPath); err != nil || !info.Mode().IsRegular() {
				t.Fatalf("the run-started file while the workload runs: %v %v", info, err)
			}

			test.startAgain(t, stack.nomad, first.ID)

			allocations := waitUntilRunEnded(t, stack.nomad, jobID, test.allocations)
			starts := 0
			refused := false
			for _, allocation := range allocations {
				starts += strings.Count(stack.nomad.allocLogs(t, allocation.ID), workloadStartedLine)
				if allocation.TaskStates["task"].exitCode() == startedAgainExitCode {
					refused = true
				}
			}
			if starts != 1 {
				t.Fatalf("the workload started %d times, want once: %+v", starts, allocations)
			}
			if !refused {
				t.Fatalf("no start of the container was refused with exit code %d: %+v", startedAgainExitCode, allocations)
			}
			if after, err := os.ReadFile(writtenPath); err != nil || !bytes.Equal(after, written) {
				t.Fatalf("the refused start changed what the workload wrote: %q, want %q (%v)", after, written, err)
			}
			status := fetchExecutionStatus(t, stack, submitted.RunID)
			if !status.Terminal || status.ExitCode == nil || *status.ExitCode != test.wantExit {
				t.Fatalf("ES does not report the run as over with exit code %d: %+v", test.wantExit, status)
			}
			query, complete := "", "true"
			if test.wantExit == startedAgainExitCode {
				query, complete = "?allow_incomplete=true", "false"
			}
			if logs := requireRunLog(t, stack, submitted.RunID, query, complete); logs != workloadStartedLine+"\n" {
				t.Fatalf("ES serves the logs of a start that ran nothing: %q", logs)
			}
			result := executionResultRequestWithCaller(t, stack, submitted.RunID, "operator/local")
			if test.wantRefusal != "" {
				requireExecutionRefusal(t, result, http.StatusConflict, test.wantRefusal)
				result = incompleteResultRequest(t, stack, submitted.RunID)
			}
			if test.wantRefusal == "result_lost" {
				requireExecutionRefusal(t, result, http.StatusConflict, test.wantRefusal)
				return
			}
			defer result.Body.Close()
			body := mustReadBody(t, result.Body)
			if result.StatusCode != http.StatusOK || readResultBundleEntries(t, body)["first-start"] != string(written) {
				t.Fatalf("the result is not what the first start left behind: HTTP %d, %d bytes", result.StatusCode, len(body))
			}
		})
	}
}

// Nomad keeps a run whose replacement it cannot place yet, such as while the
// host takes no new work, and places it later. Until then the run is not over,
// although its only allocation has ended.
func TestARunWhoseReplacementNomadHoldsBackIsNotOver(t *testing.T) {
	stack := startRuntimeIdentitySubmitStackWithOptions(t, submitStackOptions{})
	publishSubmitArtifactArchive(t, stack, buildArchiveFromScript(t, "#!/bin/sh\necho "+workloadStartedLine+"\nexec sleep 300\n"))
	submitted := submitExecution(t, stack, 10, 128)
	jobID := stack.nomad.waitForExecutionJob(t, submitted.RunID)
	t.Cleanup(func() { removeRunContainers(t, stack.nomad, jobID) })
	first := stack.nomad.waitForLatestAllocation(t, jobID)
	stack.nomad.waitForAllocationLogsContaining(t, first.ID, workloadStartedLine, 20*time.Second)

	setNodeEligibility(t, stack.nomad, "ineligible")
	stopAllocation(t, stack.nomad, first.ID)
	waitUntilRunEnded(t, stack.nomad, jobID, 1)
	assertExecutionIsNotOver(t, stack, submitted.RunID)

	setNodeEligibility(t, stack.nomad, "eligible")
	waitUntilRunEnded(t, stack.nomad, jobID, 2)
	if status := fetchExecutionStatus(t, stack, submitted.RunID); !status.Terminal || status.ExitCode == nil || *status.ExitCode != 143 {
		t.Fatalf("ES does not report the run as over with its own exit code: %+v", status)
	}
}

// A run can be over although its workload never ran. Whether the supervisor
// recorded the run's start decides what ES says about the result: that there is
// none, or that it is lost, because ES cannot tell what a start left behind.
func TestARunWhoseWorkloadNeverRanHasNoResult(t *testing.T) {
	proxy := startDockerProxy(t)
	stack := startRuntimeIdentitySubmitStackWithOptions(t, submitStackOptions{nomadDockerHost: "unix://" + proxy.path})
	publishSubmitArtifactArchive(t, stack, buildArchiveFromScript(t, "#!/bin/sh\necho ran > /execution/run/result/ran\n"))
	cancel := func(t *testing.T, runID string) {
		t.Helper()
		response := executionCancelRequestWithCaller(t, stack, runID, "operator/local")
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("cancel: HTTP %d %s", response.StatusCode, mustReadBody(t, response.Body))
		}
	}
	for _, test := range []struct {
		name string
		// end ends the run, whose folder is runDir. Nomad holds the run back
		// until then.
		end        func(t *testing.T, runID string, runDir string)
		wantExit   int // -1 for none
		wantStatus int
		wantCode   string
	}{
		{"cancelled before Nomad placed it", func(t *testing.T, runID string, _ string) {
			cancel(t, runID)
		}, -1, http.StatusNotFound, "result_not_found"},
		{"its image could not be pulled", func(t *testing.T, _ string, _ string) {
			proxy.noImages.Store(true)
			t.Cleanup(func() { proxy.noImages.Store(false) })
			setNodeEligibility(t, stack.nomad, "eligible")
		}, -1, http.StatusNotFound, "result_not_found"},
		{"cancelled while the supervisor prepared it", func(t *testing.T, runID string, runDir string) {
			// The supervisor never gets past a pipe that nothing writes to.
			archive := filepath.Join(filepath.Dir(runDir), "payload", "artifact.tar.gz")
			if err := os.Remove(archive); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(archive, 0o644); err != nil {
				t.Fatal(err)
			}
			setNodeEligibility(t, stack.nomad, "eligible")
			waitForPath(t, filepath.Join(runDir, "platform", "run-started"))
			cancel(t, runID)
		}, 143, http.StatusConflict, "result_lost"},
	} {
		t.Run(test.name, func(t *testing.T) {
			setNodeEligibility(t, stack.nomad, "ineligible")
			submitted := submitExecution(t, stack, 10, 128)
			jobID := stack.nomad.waitForExecutionJob(t, submitted.RunID)
			t.Cleanup(func() { removeRunContainers(t, stack.nomad, jobID) })
			requireExecutionRefusal(t, incompleteResultRequest(t, stack, submitted.RunID), http.StatusConflict, "result_unavailable")

			runDir := filepath.Join(stack.rootDir, "es-stage", submitted.RunID, "run")
			test.end(t, submitted.RunID, runDir)
			status := fetchExecutionStatus(t, stack, submitted.RunID)
			for deadline := time.Now().Add(30 * time.Second); !status.Terminal && time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
				status = fetchExecutionStatus(t, stack, submitted.RunID)
			}
			exit := -1
			if status.ExitCode != nil {
				exit = *status.ExitCode
			}
			if !status.Terminal || exit != test.wantExit {
				t.Fatalf("ES does not report the run as over with exit code %d: %+v, exit code %d", test.wantExit, status, exit)
			}
			requireExecutionRefusal(t, executionResultRequestWithCaller(t, stack, submitted.RunID, "operator/local"), test.wantStatus, test.wantCode)
			requireExecutionRefusal(t, incompleteResultRequest(t, stack, submitted.RunID), test.wantStatus, test.wantCode)
			if _, err := os.Stat(filepath.Join(runDir, "result", "ran")); !os.IsNotExist(err) {
				t.Fatalf("the workload ran: %v", err)
			}
		})
	}
}

// ES trusts a run when it admits it. A run that Nomad could start only much
// later, when that trust may be gone, starts nothing.
func TestARunThatNomadStartsTooLateRunsNothing(t *testing.T) {
	stack := startRuntimeIdentitySubmitStackWithOptions(t, submitStackOptions{})
	publishSubmitArtifactArchive(t, stack, buildArchiveFromScript(t, "#!/bin/sh\necho ran > /execution/run/result/ran\necho "+workloadStartedLine+"\n"))
	// Of a container that ends right after its start, Nomad now and then keeps
	// not one line. Then the next run has to say why it was refused.
	reason := ""
	for run := 0; run < 3 && reason == ""; run++ {
		reason = refuseALateStart(t, stack)
	}
	if !strings.Contains(reason, "may start only within 1h0m0s: submit it as a new run") {
		t.Fatalf("the refused start does not say why: %q", reason)
	}
}

// refuseALateStart submits a run that Nomad starts two hours after ES admitted
// it, checks that nothing of it ran, and returns what Nomad kept of the reason
// that the supervisor gave.
func refuseALateStart(t *testing.T, stack *submitStack) string {
	t.Helper()

	setNodeEligibility(t, stack.nomad, "ineligible")
	submitted := submitExecution(t, stack, 10, 128)
	jobID := stack.nomad.waitForExecutionJob(t, submitted.RunID)
	t.Cleanup(func() { removeRunContainers(t, stack.nomad, jobID) })
	runDir := filepath.Join(stack.rootDir, "es-stage", submitted.RunID, "run")
	program := filepath.Join(runDir, "platform", "es-runtime-support")
	info, err := os.Stat(program)
	if err != nil || time.Since(info.ModTime()) > time.Minute || time.Until(info.ModTime()) > time.Second {
		t.Fatalf("the supervisor's program does not say when ES admitted the run: %v %v", info, err)
	}
	// Two hours pass before the host takes new work again.
	admitted := info.ModTime().Add(-2 * time.Hour)
	if err := os.Chtimes(program, admitted, admitted); err != nil {
		t.Fatal(err)
	}
	setNodeEligibility(t, stack.nomad, "eligible")

	allocations := waitUntilRunEnded(t, stack.nomad, jobID, 1)
	status := fetchExecutionStatus(t, stack, submitted.RunID)
	if !status.Terminal || status.ExitCode == nil || *status.ExitCode != startedLateExitCode {
		t.Fatalf("ES does not report the run as refused for its age: %+v", status)
	}
	if logs := requireRunLog(t, stack, submitted.RunID, "?allow_incomplete=true", "false"); logs != "" {
		t.Fatalf("a run that started too late wrote a log: %q", logs)
	}
	if _, err := os.Stat(filepath.Join(runDir, "result", "ran")); !os.IsNotExist(err) {
		t.Fatalf("a run that started too late did its work: %v", err)
	}
	return stack.nomad.allocStderrLogs(t, allocations[0].ID)
}

// When Nomad or Docker lost sight of the run's container, Nomad says that the
// task ended with exit code 0 and never corrects it, while the container can run
// on. Nomad says that it failed when the Docker daemon died, and that it ended
// well when Docker itself missed the end. When the daemon died as it started the
// container, Nomad says that nothing ever ran. ES must not take any of these for
// an end, nor the 0 for the workload's exit code. Only what the supervisor
// recorded says how the run ended.
func TestARunWhoseContainerWasLostOutOfSightIsNotOver(t *testing.T) {
	for _, test := range []struct {
		name       string
		atStart    bool // lose the container as it starts, not while it runs
		lose       func(proxy *dockerProxy)
		wantFailed bool
		wantEvents string // what Nomad says of the task's start and end
	}{
		{"the Docker daemon died", false, (*dockerProxy).cut, true, "Started, Terminated 0"},
		{"Docker missed the end", false, (*dockerProxy).missTheEnd, false, "Started, Terminated 0"},
		{"the Docker daemon died as it started the container", true, (*dockerProxy).cut, true, "Driver Failure"},
	} {
		// loseContainer returns the run and its container, which runs on although
		// Nomad says otherwise.
		loseContainer := func(t *testing.T) (stack *submitStack, runID string, container string) {
			proxy := startDockerProxy(t)
			if test.atStart {
				proxy.onceStarted = test.lose
			}
			stack = startRuntimeIdentitySubmitStackWithOptions(t, submitStackOptions{nomadDockerHost: "unix://" + proxy.path})
			publishSubmitArtifactArchive(t, stack, buildArchiveFromScript(t, `#!/bin/sh
touch /execution/run/result/started
while ! test -e /execution/run/result/end; do sleep 0.2; done
echo failed > /execution/run/result/how
exit 7
`))
			runID = submitExecution(t, stack, 10, 128).RunID
			jobID := stack.nomad.waitForExecutionJob(t, runID)
			allocation := stack.nomad.waitForLatestAllocation(t, jobID)
			t.Cleanup(func() { removeRunContainers(t, stack.nomad, jobID) })
			waitForPath(t, filepath.Join(stack.rootDir, "es-stage", runID, "run", "result", "started"))

			if !test.atStart {
				test.lose(proxy)
			}
			task := waitUntilRunEnded(t, stack.nomad, jobID, 1)[0].TaskStates["task"]
			var events []string
			for _, event := range task.Events {
				switch event.Type {
				case "Terminated":
					events = append(events, "Terminated "+strconv.Itoa(event.ExitCode))
				case "Started", "Driver Failure":
					events = append(events, event.Type)
				}
			}
			if said := strings.Join(events, ", "); task.Failed != test.wantFailed || said != test.wantEvents {
				t.Fatalf("Nomad says failed=%v, %s, and no longer failed=%v, %s: look again at how ES tells this case: %+v", task.Failed, said, test.wantFailed, test.wantEvents, task)
			}
			container = "task-" + allocation.ID
			if state := containerState(t, container); state != "running 0" {
				t.Fatalf("the workload's container is %q after Nomad lost it, want it to run on", state)
			}
			assertExecutionIsNotOver(t, stack, runID)
			return stack, runID, container
		}

		t.Run(test.name+" and the workload fails", func(t *testing.T) {
			stack, runID, container := loseContainer(t)
			endWorkload := exec.Command("docker", "exec", container, "touch", "/execution/run/result/end")
			if output, err := endWorkload.CombinedOutput(); err != nil {
				t.Fatalf("tell the workload to end: %v output=%s", err, output)
			}
			waitForContainerState(t, container, "exited 7")
			if status := fetchExecutionStatus(t, stack, runID); !status.Terminal || status.ExitCode == nil || *status.ExitCode != 7 {
				t.Fatalf("ES does not report the run as over with the workload's exit code 7: %+v", status)
			}
			entries := readResultBundleEntries(t, fetchExecutionResultBundle(t, stack, runID, "operator/local"))
			if entries["how"] != "failed\n" {
				t.Fatalf("the result is not the one that the workload ended with: %v", entries)
			}
		})
		t.Run(test.name+" and the container is killed", func(t *testing.T) {
			stack, runID, container := loseContainer(t)
			if output, err := exec.Command("docker", "kill", container).CombinedOutput(); err != nil {
				t.Fatalf("kill the container: %v output=%s", err, output)
			}
			waitForContainerState(t, container, "exited 137")
			assertExecutionIsNotOver(t, stack, runID)
		})
	}
}

// Once a process of the run was killed for memory, Nomad gives the same answer
// for a workload that ended with 0 and for one that it stopped itself, because
// it lost Docker for a moment: failed, exit code 0, out of memory. ES must tell
// them apart.
//
// Nomad then has Docker kill the container right after the stop signal, so
// either of the two can end the run. The proxy decides which one it is.
func TestARunWithAProcessKilledForMemoryHasTheExitCodeOfItsEnd(t *testing.T) {
	const killedLine = "the child ended with 137"
	const cutOff = "echo cut off > /execution/run/result/how\nexec sleep 300\n"
	for _, test := range []struct {
		name     string
		then     string // what the workload does after it lost a process
		stopWith string // how Docker stops the container, if Nomad loses Docker
		wantOver bool
		wantExit int
	}{
		// The pause lets Docker hear of the killed process before the end.
		{"the workload ended with 0", "sleep 2\necho well > /execution/run/result/how\nexit 0\n", "", true, 0},
		{"Nomad lost Docker for a moment and the run ended in time", cutOff, "t=20", true, 143},
		{"Nomad lost Docker for a moment and the run was killed", cutOff, "signal=SIGKILL", false, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			proxy := startDockerProxy(t)
			proxy.stopWith = test.stopWith
			stack := startRuntimeIdentitySubmitStackWithOptions(t, submitStackOptions{nomadDockerHost: "unix://" + proxy.path})
			publishSubmitArtifactArchive(t, stack, buildArchiveFromScript(t, "#!/bin/sh\ntail /dev/zero\necho the child ended with $?\n"+test.then))
			submitted := submitExecution(t, stack, 30, 128)
			jobID := stack.nomad.waitForExecutionJob(t, submitted.RunID)
			t.Cleanup(func() { removeRunContainers(t, stack.nomad, jobID) })
			first := stack.nomad.waitForLatestAllocation(t, jobID)
			stack.nomad.waitForAllocationLogsContaining(t, first.ID, killedLine, 20*time.Second)
			if test.stopWith != "" {
				time.Sleep(2 * time.Second)
				proxy.interrupt()
			}

			task := waitUntilRunEnded(t, stack.nomad, jobID, 1)[0].TaskStates["task"]
			killedForMemory := false
			for _, event := range task.Events {
				killedForMemory = killedForMemory || event.Type == "Terminated" && event.Details["oom_killed"] == "true"
			}
			if !task.Failed || task.exitCode() != 0 || !killedForMemory {
				t.Fatalf("Nomad no longer says that the task failed with exit code 0 and out of memory: look again at how ES tells this case: %+v", task)
			}
			if !test.wantOver {
				waitUntilContainerRunsNoMore(t, "task-"+first.ID)
				record := filepath.Join(stack.rootDir, "es-stage", submitted.RunID, "run", "platform", runend.FileName)
				if _, err := os.Lstat(record); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("a supervisor that was killed left a record of the run's end: %v", err)
				}
				assertExecutionIsNotOver(t, stack, submitted.RunID)
				return
			}
			status := fetchExecutionStatus(t, stack, submitted.RunID)
			for deadline := time.Now().Add(20 * time.Second); !status.Terminal && time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
				// Nomad can report the end before the container it stops has ended.
				status = fetchExecutionStatus(t, stack, submitted.RunID)
			}
			if !status.Terminal || status.ExitCode == nil || *status.ExitCode != test.wantExit {
				t.Fatalf("ES does not report the run as over with exit code %d: %+v", test.wantExit, status)
			}
		})
	}
}

// A stop can reach the supervisor at any moment, also after the workload ended
// and before the end is recorded, and a run's time limit is a stop of its own.
// Whatever the moment, the record must be there once the container has ended,
// and say what the container says.
func TestAStopNeverKeepsTheSupervisorFromRecordingTheEnd(t *testing.T) {
	const files = 3000 // enough work after the workload's end to meet a signal
	stack := startRuntimeIdentitySubmitStackWithOptions(t, submitStackOptions{})
	publishSubmitArtifactArchive(t, stack, buildArchiveFromScript(t, `#!/bin/sh
echo `+workloadStartedLine+`
i=0
while test $i -lt `+strconv.Itoa(files)+`; do echo $i > /execution/run/result/$i; i=$((i+1)); done
while ! test -e /execution/run/result/end; do :; done
`))
	for _, test := range []struct {
		name    string
		seconds int // the run's time limit, 0 for none
		// signalAt says when the stop comes, from what the run's folder shows. Nil:
		// only the time limit stops the workload.
		signalAt func(runDir string) bool
		wantExit int
		// wantStderr is all that the supervisor says about it.
		wantStderr string
	}{
		{"at the run's time limit", 1, nil, 124, "workload timed out after 1 seconds\n"},
		{"while the workload runs", 0, func(string) bool { return true }, 143, "told to stop\n"},
		{"after the workload ended", 0, func(runDir string) bool {
			info, err := os.Lstat(filepath.Join(runDir, "result"))
			if err != nil {
				return false
			}
			return int(info.Sys().(*syscall.Stat_t).Uid) == os.Getuid() // no longer the workload's
		}, 0, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			submitted := submitExecutionWithTimeLimit(t, stack, 60, 128, test.seconds)
			jobID := stack.nomad.waitForExecutionJob(t, submitted.RunID)
			t.Cleanup(func() { removeRunContainers(t, stack.nomad, jobID) })
			first := stack.nomad.waitForLatestAllocation(t, jobID)
			container := "task-" + first.ID
			stack.nomad.waitForAllocationLogsContaining(t, first.ID, workloadStartedLine, 20*time.Second)
			runDir := filepath.Join(stack.rootDir, "es-stage", submitted.RunID, "run")
			if test.signalAt != nil {
				waitForPath(t, filepath.Join(runDir, "result", strconv.Itoa(files-1)))
				if test.wantExit == 0 {
					if output, err := exec.Command("docker", "exec", container, "touch", "/execution/run/result/end").CombinedOutput(); err != nil {
						t.Fatalf("tell the workload to end: %v output=%s", err, output)
					}
				}
				for deadline := time.Now().Add(20 * time.Second); !test.signalAt(runDir); time.Sleep(time.Millisecond) {
					if time.Now().After(deadline) {
						t.Fatal("the moment for the stop never came")
					}
				}
				if output, err := exec.Command("docker", "kill", "--signal", "TERM", container).CombinedOutput(); err != nil {
					t.Fatalf("stop the container: %v output=%s", err, output)
				}
			}

			task := waitUntilRunEnded(t, stack.nomad, jobID, 1)[0].TaskStates["task"]
			content, err := os.ReadFile(filepath.Join(runDir, "platform", runend.FileName))
			if err != nil {
				t.Fatalf("the supervisor recorded no end: %v", err)
			}
			end, err := runend.Parse(content, submitted.RunID)
			if want := (runend.End{AllocationID: first.ID, ExitCode: test.wantExit}); err != nil || end != want || task.exitCode() != test.wantExit {
				t.Fatalf("the record says %+v, %v and Nomad says %d; want %+v", end, err, task.exitCode(), want)
			}
			if stderr := stack.nomad.allocStderrLogs(t, first.ID); stderr != test.wantStderr {
				t.Fatalf("the supervisor said %q, want %q", stderr, test.wantStderr)
			}
			if status := fetchExecutionStatus(t, stack, submitted.RunID); !status.Terminal || status.ExitCode == nil || *status.ExitCode != test.wantExit {
				t.Fatalf("ES does not report the run as over with exit code %d: %+v", test.wantExit, status)
			}
		})
	}
}

func waitForPath(t *testing.T, path string) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Lstat(path); err == nil {
			return
		} else if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
}

func assertExecutionIsNotOver(t *testing.T, stack *submitStack, runID string) {
	t.Helper()

	status := fetchExecutionStatus(t, stack, runID)
	if status.Terminal || status.Status != "running" || status.ExitCode != nil {
		t.Fatalf("ES reports the run as over: %+v", status)
	}
	response := doJSONRequest(t, stack.es.Addr(), http.MethodGet, "/v1/executions/"+runID+"/result", stack.fixture.clientTLSConfigForServer(t, stack.fixture.esServerName, "operator/local", false), nil)
	defer response.Body.Close()
	if response.StatusCode != http.StatusConflict {
		t.Fatalf("result of a run that is not over: status %d body=%s", response.StatusCode, mustReadBody(t, response.Body))
	}
}

func containerState(t *testing.T, container string) string {
	t.Helper()

	inspect := exec.Command("docker", "inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", container)
	output, err := inspect.CombinedOutput()
	if err != nil {
		t.Fatalf("inspect container %s: %v output=%s", container, err, output)
	}
	return strings.TrimSpace(string(output))
}

func waitForContainerState(t *testing.T, container string, want string) {
	t.Helper()

	for deadline := time.Now().Add(20 * time.Second); containerState(t, container) != want; time.Sleep(200 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the workload's container is %q, want %q", containerState(t, container), want)
		}
	}
}

// waitUntilContainerRunsNoMore returns once the container has ended, also when
// Nomad has removed it since.
func waitUntilContainerRunsNoMore(t *testing.T, container string) {
	t.Helper()

	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		running, err := exec.Command("docker", "ps", "--quiet", "--filter", "name=^"+container+"$").CombinedOutput()
		if err != nil {
			t.Fatalf("list container %s: %v output=%s", container, err, running)
		}
		if len(running) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the workload's container %s still runs", container)
		}
	}
}

// setNodeEligibility tells Nomad whether it may place anything on its one node.
func setNodeEligibility(t *testing.T, nomad *nomadHarness, eligibility string) {
	t.Helper()

	response, err := nomad.httpClient(2 * time.Second).Get(nomad.addr + "/v1/nodes")
	if err != nil {
		t.Fatalf("list nomad nodes: %v", err)
	}
	defer response.Body.Close()
	var nodes []struct {
		ID string `json:"ID"`
	}
	if err := json.NewDecoder(response.Body).Decode(&nodes); err != nil || len(nodes) != 1 {
		t.Fatalf("list nomad nodes: %v %+v, want one", err, nodes)
	}
	putNomad(t, nomad, "/v1/node/"+nodes[0].ID+"/eligibility", `{"NodeID":"`+nodes[0].ID+`","Eligibility":"`+eligibility+`"}`)
}

// dockerProxy stands between a Nomad and the real Docker, so that a test can
// take Docker away from that Nomad alone, or have Docker tell it alone that every
// container ended with 0.
type dockerProxy struct {
	path     string
	listener net.Listener
	docker   http.RoundTripper
	// missed is closed once Docker has missed the end of every container.
	missed chan struct{}
	// onceStarted runs when Docker has started a container and before the Nomad
	// hears of it.
	onceStarted func(proxy *dockerProxy)
	// noImages makes Docker have no image and get none.
	noImages atomic.Bool
	// stopWith replaces the options of each request to stop a container.
	stopWith string
	mu       sync.Mutex
	gone     bool
	open     []net.Conn
}

func startDockerProxy(t *testing.T) *dockerProxy {
	t.Helper()

	hostOf := exec.Command("docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
	output, err := hostOf.CombinedOutput()
	if err != nil {
		t.Fatalf("find Docker: %v output=%s", err, output)
	}
	docker, isSocket := strings.CutPrefix(strings.TrimSpace(string(output)), "unix://")
	if !isSocket {
		t.Skipf("Docker listens on %s and this test needs its socket", output)
	}
	// A socket's path must be short, and a test's own folder is not.
	folder, err := os.MkdirTemp("", "docker")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(folder) })
	proxy := &dockerProxy{path: filepath.Join(folder, "s"), missed: make(chan struct{})}
	if proxy.listener, err = net.Listen("unix", proxy.path); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.cut)
	proxy.docker = &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _ string, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", docker)
		},
	}
	quiet := log.New(io.Discard, "", 0)
	forward := &httputil.ReverseProxy{
		Rewrite: func(request *httputil.ProxyRequest) {
			request.Out.URL.Scheme = "http"
			request.Out.URL.Host = "docker"
		},
		Transport:     proxy.docker,
		FlushInterval: -1,
		ErrorLog:      quiet,
	}
	server := &http.Server{ErrorLog: quiet, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !proxy.answerItself(w, r) {
			forward.ServeHTTP(w, r)
		}
	})}
	go func() { _ = server.Serve(proxy) }()
	return proxy
}

// Accept, Close and Addr make the proxy the listener of its own server, so that
// it can end the connections that it took.
func (proxy *dockerProxy) Accept() (net.Conn, error) {
	for {
		connection, err := proxy.listener.Accept()
		if err != nil || proxy.keep(connection) {
			return connection, err
		}
		_ = connection.Close()
	}
}

func (proxy *dockerProxy) Close() error   { return proxy.listener.Close() }
func (proxy *dockerProxy) Addr() net.Addr { return proxy.listener.Addr() }

// missTheEnd lets Docker say from now on that every container ended with 0,
// also to who already waits for one. A real Docker does so when containerd, which
// watches its containers, died and the container cannot be found again. Nothing
// happens to the container.
func (proxy *dockerProxy) missTheEnd() { close(proxy.missed) }

// answerItself answers what the test wants Docker to say wrongly. It returns false
// for a request that the real Docker is to answer.
func (proxy *dockerProxy) answerItself(w http.ResponseWriter, r *http.Request) bool {
	_, request, ofContainer := strings.Cut(r.URL.Path, "/containers/")
	_, action, _ := strings.Cut(request, "/")
	missed := false
	select {
	case <-proxy.missed:
		missed = true
	default:
	}
	if action == "stop" && proxy.stopWith != "" {
		r.URL.RawQuery = proxy.stopWith
	}
	switch {
	case proxy.noImages.Load() && strings.Contains(r.URL.Path, "/images/"):
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"message":"the test's Docker proxy has no such image"}`)
		return true
	case !ofContainer:
		return false
	case action == "start" && proxy.onceStarted != nil:
		response, err := proxy.ask(r)
		if err != nil {
			return false
		}
		_ = response.Body.Close()
		proxy.onceStarted(proxy)
		return true
	case action == "wait":
		ended := make(chan []byte, 1)
		go func() {
			answer := []byte(`{"message":"the test's Docker proxy cannot reach Docker"}`)
			if response, err := proxy.ask(r); err == nil {
				answer, _ = io.ReadAll(response.Body)
				_ = response.Body.Close()
			}
			ended <- answer
		}()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case answer := <-ended:
			_, _ = w.Write(answer)
		case <-proxy.missed:
			_, _ = io.WriteString(w, `{"StatusCode":0}`)
		case <-r.Context().Done():
		}
		return true
	case !missed:
		return false
	case action == "json":
		response, err := proxy.ask(r)
		if err != nil {
			return false
		}
		defer response.Body.Close()
		var container map[string]any
		if json.NewDecoder(response.Body).Decode(&container) != nil {
			return false
		}
		if state, ok := container["State"].(map[string]any); ok {
			state["Status"], state["Running"], state["ExitCode"], state["Pid"] = "exited", false, 0, 0
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(container)
		return true
	case action == "stop" || action == "kill":
		w.WriteHeader(http.StatusNotModified) // it does not run any more
		return true
	case r.Method == http.MethodDelete:
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	return false
}

func (proxy *dockerProxy) ask(r *http.Request) (*http.Response, error) {
	request := r.Clone(r.Context())
	request.RequestURI = ""
	request.URL.Scheme, request.URL.Host = "http", "docker"
	return proxy.docker.RoundTrip(request)
}

func (proxy *dockerProxy) keep(connection net.Conn) bool {
	proxy.mu.Lock()
	defer proxy.mu.Unlock()
	proxy.open = append(proxy.open, connection)
	return !proxy.gone
}

// cut ends every connection at once and takes no new one, as a daemon that
// dies does.
func (proxy *dockerProxy) cut() {
	proxy.mu.Lock()
	proxy.gone = true
	proxy.mu.Unlock()
	_ = proxy.listener.Close()
	proxy.interrupt()
}

// interrupt ends every connection and takes new ones, as a daemon that dies and
// is back at once does.
func (proxy *dockerProxy) interrupt() {
	proxy.mu.Lock()
	defer proxy.mu.Unlock()
	for _, connection := range proxy.open {
		_ = connection.Close()
	}
	proxy.open = nil
}

// loseHostPower ends Nomad and its helper processes with SIGKILL, takes the
// container away and starts Nomad again. To the Nomad that starts, that is a
// host that lost power and on which Docker is not up yet or no longer has the
// container: it cannot attach to the task it knows.
func loseHostPower(t *testing.T, nomad *nomadHarness, allocationID string) {
	t.Helper()

	killNomad(t, nomad)
	removeContainer(t, "task-"+allocationID)
	startNomadAgain(t, nomad)
}

// loseHostPowerAfterTheEnd is loseHostPower for a workload that ends well first,
// at a moment when Nomad cannot see it any more.
func loseHostPowerAfterTheEnd(t *testing.T, nomad *nomadHarness, allocationID string) {
	t.Helper()

	killNomad(t, nomad)
	container := "task-" + allocationID
	endWorkload := exec.Command("docker", "exec", container, "touch", "/execution/run/result/end")
	if output, err := endWorkload.CombinedOutput(); err != nil {
		t.Fatalf("tell the workload to end: %v output=%s", err, output)
	}
	waitForContainerState(t, container, "exited 0")
	removeContainer(t, container)
	startNomadAgain(t, nomad)
}

func killNomad(t *testing.T, nomad *nomadHarness) {
	t.Helper()

	children := childProcesses(t, nomad.cmd.Process.Pid)
	if err := nomad.cmd.Process.Kill(); err != nil {
		t.Fatalf("kill nomad: %v", err)
	}
	_ = nomad.cmd.Wait()
	for _, pid := range children {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
}

func removeContainer(t *testing.T, container string) {
	t.Helper()

	remove := exec.Command("docker", "rm", "-f", container)
	if output, err := remove.CombinedOutput(); err != nil {
		t.Fatalf("remove the run's container: %v output=%s", err, output)
	}
}

func startNomadAgain(t *testing.T, nomad *nomadHarness) {
	t.Helper()

	logFile, err := os.OpenFile(nomad.outputPath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("open nomad log: %v", err)
	}
	defer logFile.Close()
	again := exec.Command(nomad.cmd.Path, nomad.cmd.Args[1:]...)
	again.Stdout = logFile
	again.Stderr = logFile
	if err := again.Start(); err != nil {
		t.Fatalf("start nomad again: %v", err)
	}
	nomad.cmd = again
	nomad.waitReady(t)
}

func childProcesses(t *testing.T, parent int) []int {
	t.Helper()

	list := exec.Command("ps", "-o", "pid=", "--ppid", strconv.Itoa(parent))
	output, err := list.Output()
	if err != nil {
		t.Fatalf("list the processes nomad started: %v", err)
	}
	var children []int
	for _, field := range strings.Fields(string(output)) {
		pid, err := strconv.Atoi(field)
		if err != nil {
			t.Fatalf("read process ID %q: %v", field, err)
		}
		children = append(children, pid)
	}
	return children
}

func restartAllocation(t *testing.T, nomad *nomadHarness, allocationID string) {
	t.Helper()
	putNomad(t, nomad, "/v1/client/allocation/"+allocationID+"/restart", `{}`)
}

// stopAllocation stops the allocation alone. Nomad then places a new one,
// because the job still asks for it.
func stopAllocation(t *testing.T, nomad *nomadHarness, allocationID string) {
	t.Helper()
	putNomad(t, nomad, "/v1/allocation/"+allocationID+"/stop", "")
}

func putNomad(t *testing.T, nomad *nomadHarness, path string, body string) {
	t.Helper()

	request, err := http.NewRequest(http.MethodPut, nomad.addr+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	response, err := nomad.httpClient(10 * time.Second).Do(request)
	if err != nil {
		t.Fatalf("PUT %s: %v", path, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("PUT %s: status %d body=%s", path, response.StatusCode, mustReadBody(t, response.Body))
	}
}

// waitUntilRunEnded returns the job's allocations once there are want of them
// and each has ended after its last start.
func waitUntilRunEnded(t *testing.T, nomad *nomadHarness, jobID string, want int) []nomadAllocationSummary {
	t.Helper()

	var allocations []nomadAllocationSummary
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		allocations = nomad.jobAllocations(jobID)
		ended := 0
		for _, allocation := range allocations {
			if allocation.ClientStatus == "complete" || allocation.ClientStatus == "failed" {
				ended++
			}
		}
		if len(allocations) == want && ended == want {
			return allocations
		}
		time.Sleep(200 * time.Millisecond)
	}
	for _, allocation := range allocations {
		t.Logf("allocation %s stdout: %s", allocation.ID, nomad.allocLogs(t, allocation.ID))
	}
	t.Fatalf("the run did not end with %d allocations: %+v", want, allocations)
	return nil
}

// jobAllocations returns the details of the job's allocations, or none while
// Nomad does not answer.
func (n *nomadHarness) jobAllocations(jobID string) []nomadAllocationSummary {
	response, err := n.httpClient(2 * time.Second).Get(n.addr + "/v1/job/" + jobID + "/allocations")
	if err != nil {
		return nil
	}
	defer response.Body.Close()
	var listed []nomadAllocationSummary
	if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(&listed) != nil {
		return nil
	}
	details := make([]nomadAllocationSummary, 0, len(listed))
	for _, entry := range listed {
		detail, ok := n.tryFetchAllocation(entry.ID)
		if !ok {
			return nil
		}
		details = append(details, detail)
	}
	return details
}

// removeRunContainers ends what a failed case leaves running: a Nomad that
// keeps its state leaves its containers alone when it stops.
func removeRunContainers(t *testing.T, nomad *nomadHarness, jobID string) {
	for _, allocation := range nomad.jobAllocations(jobID) {
		remove := exec.Command("docker", "rm", "-f", "task-"+allocation.ID)
		_ = remove.Run()
	}
}
