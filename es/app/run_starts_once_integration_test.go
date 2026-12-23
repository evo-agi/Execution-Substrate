package app_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	startedAgainExitCode = 125
	workloadStartedLine  = "WORKLOAD-STARTED"
)

// Nomad starts a run's container again although ES's jobs allow no restart
// and no reschedule: after the host lost power, on an operator's restart, and
// as a new allocation when it gave up on the first. Each case makes a real
// Nomad do that to a real run while its workload runs. The workload must have
// started once, what it wrote must still be there, and ES must report the run
// as over with the exit code for a start that ran nothing.
func TestAContainerThatNomadStartsAgainDoesNotStartTheWorkloadAgain(t *testing.T) {
	for _, test := range []struct {
		name string
		// keepsState is for the case that starts Nomad itself again.
		keepsState bool
		// startAgain makes Nomad start the container of allocationID again.
		startAgain func(t *testing.T, nomad *nomadHarness, allocationID string)
		// allocations is how many allocations the run has in the end.
		allocations int
	}{
		{"the host lost power", true, loseHostPower, 1},
		{"the allocation was restarted", false, restartAllocation, 1},
		{"the allocation was replaced", false, stopAllocation, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			stack := startRuntimeIdentitySubmitStackWithOptions(t, submitStackOptions{nomadKeepsState: test.keepsState})
			publishSubmitArtifactArchive(t, stack, buildArchiveFromScript(t, `#!/bin/sh
cat /proc/sys/kernel/random/uuid > /execution/run/result/first-start
echo `+workloadStartedLine+`
exec sleep 300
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
			if !status.Terminal || status.ExitCode == nil || *status.ExitCode == 0 {
				t.Fatalf("ES does not report the run as over and failed: %+v", status)
			}
		})
	}
}

// loseHostPower ends Nomad and its helper processes with SIGKILL, takes the
// container away and starts Nomad again. To the Nomad that starts, that is a
// host that lost power and on which Docker is not up yet or no longer has the
// container: it cannot attach to the task it knows.
func loseHostPower(t *testing.T, nomad *nomadHarness, allocationID string) {
	t.Helper()

	children := childProcesses(t, nomad.cmd.Process.Pid)
	if err := nomad.cmd.Process.Kill(); err != nil {
		t.Fatalf("kill nomad: %v", err)
	}
	_ = nomad.cmd.Wait()
	for _, pid := range children {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	remove := exec.Command("docker", "rm", "-f", "task-"+allocationID)
	if output, err := remove.CombinedOutput(); err != nil {
		t.Fatalf("remove the run's container: %v output=%s", err, output)
	}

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
