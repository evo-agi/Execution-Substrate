package app_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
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
// as over, with the workload's log. Where Nomad knows how the first start ended,
// ES shows that exit code, and otherwise the one for a refused start.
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
	}{
		{"the host lost power", true, loseHostPower, 1, startedAgainExitCode},
		{"the allocation was restarted", false, restartAllocation, 1, 143},
		{"the allocation was replaced", false, stopAllocation, 2, 143},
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
			if !status.Terminal || status.ExitCode == nil || *status.ExitCode != test.wantExit {
				t.Fatalf("ES does not report the run as over with exit code %d: %+v", test.wantExit, status)
			}
			if logs := fetchExecutionLogs(t, stack, submitted.RunID); !strings.Contains(logs, workloadStartedLine) {
				t.Fatalf("ES serves the logs of a start that ran nothing: %q", logs)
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

// ES trusts a run when it admits it. A run that Nomad could start only much
// later, when that trust may be gone, starts nothing.
func TestARunThatNomadStartsTooLateRunsNothing(t *testing.T) {
	stack := startRuntimeIdentitySubmitStackWithOptions(t, submitStackOptions{})
	publishSubmitArtifactArchive(t, stack, buildArchiveFromScript(t, "#!/bin/sh\necho ran > /execution/run/result/ran\necho "+workloadStartedLine+"\n"))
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
	if reason := stack.nomad.allocStderrLogs(t, allocations[0].ID); !strings.Contains(reason, "may start only within 1h0m0s: submit it as a new run") {
		t.Fatalf("the refused start does not say why: %q", reason)
	}
	if logs := fetchExecutionLogs(t, stack, submitted.RunID); logs != "" {
		t.Fatalf("a run that started too late wrote a log: %q", logs)
	}
	if _, err := os.Stat(filepath.Join(runDir, "result", "ran")); !os.IsNotExist(err) {
		t.Fatalf("a run that started too late did its work: %v", err)
	}
}

// When the Docker daemon dies, Nomad says that the task failed with exit code
// 0, and never corrects it, while the container can run on. ES must not take
// that for an end, nor the 0 for the workload's exit code.
func TestARunWhoseContainerNomadLostOutOfSightIsNotOver(t *testing.T) {
	proxy := startDockerProxy(t)
	stack := startRuntimeIdentitySubmitStackWithOptions(t, submitStackOptions{nomadDockerHost: "unix://" + proxy.path})
	publishSubmitArtifactArchive(t, stack, buildArchiveFromScript(t, `#!/bin/sh
echo `+workloadStartedLine+`
while ! test -e /execution/run/result/end; do sleep 0.2; done
echo failed > /execution/run/result/how
exit 7
`))
	submitted := submitExecution(t, stack, 10, 128)
	jobID := stack.nomad.waitForExecutionJob(t, submitted.RunID)
	allocation := stack.nomad.waitForLatestAllocation(t, jobID)
	t.Cleanup(func() { removeRunContainers(t, stack.nomad, jobID) })
	stack.nomad.waitForAllocationLogsContaining(t, allocation.ID, workloadStartedLine, 20*time.Second)

	proxy.cut()
	ended := waitUntilRunEnded(t, stack.nomad, jobID, 1)[0]
	if task := ended.TaskStates["task"]; !task.Failed || task.exitCode() != 0 {
		t.Fatalf("Nomad no longer says that the task failed with exit code 0: look again at how ES tells this case: %+v", task)
	}
	container := "task-" + allocation.ID
	if state := containerState(t, container); state != "running 0" {
		t.Fatalf("the workload's container is %q after Nomad lost Docker, want it to run on", state)
	}
	assertExecutionIsNotOver(t, stack, submitted.RunID)

	resultDir := filepath.Join(stack.rootDir, "es-stage", submitted.RunID, "run", "result")
	endWorkload := exec.Command("docker", "exec", container, "touch", "/execution/run/result/end")
	if output, err := endWorkload.CombinedOutput(); err != nil {
		t.Fatalf("tell the workload to end: %v output=%s", err, output)
	}
	for deadline := time.Now().Add(20 * time.Second); containerState(t, container) != "exited 7"; time.Sleep(200 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the workload's container is %q, want it to end with 7", containerState(t, container))
		}
	}
	if how, err := os.ReadFile(filepath.Join(resultDir, "how")); err != nil || string(how) != "failed\n" {
		t.Fatalf("the workload's result: %q %v", how, err)
	}
	assertExecutionIsNotOver(t, stack, submitted.RunID)
}

// Once a process of the run was killed for memory, Nomad gives the same answer
// for a workload that ended with 0 and for one that it stopped itself, because
// it lost Docker for a moment: failed, exit code 0, out of memory. ES must not
// take that for an end with 0.
func TestARunWithAProcessKilledForMemoryAndExitCode0IsNotOver(t *testing.T) {
	const killedLine = "the child ended with 137"
	for _, test := range []struct {
		name      string
		then      string // what the workload does after it lost a process
		interrupt bool
	}{
		// The pause lets Docker hear of the killed process before the end.
		{"the workload ended with 0", "sleep 2\nexit 0\n", false},
		{"Nomad lost Docker for a moment", "exec sleep 300\n", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			proxy := startDockerProxy(t)
			stack := startRuntimeIdentitySubmitStackWithOptions(t, submitStackOptions{nomadDockerHost: "unix://" + proxy.path})
			publishSubmitArtifactArchive(t, stack, buildArchiveFromScript(t, "#!/bin/sh\ntail /dev/zero\necho the child ended with $?\n"+test.then))
			submitted := submitExecution(t, stack, 30, 128)
			jobID := stack.nomad.waitForExecutionJob(t, submitted.RunID)
			t.Cleanup(func() { removeRunContainers(t, stack.nomad, jobID) })
			first := stack.nomad.waitForLatestAllocation(t, jobID)
			stack.nomad.waitForAllocationLogsContaining(t, first.ID, killedLine, 20*time.Second)
			if test.interrupt {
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
			assertExecutionIsNotOver(t, stack, submitted.RunID)
		})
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
// take Docker away from that Nomad alone.
type dockerProxy struct {
	path     string
	listener net.Listener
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
	proxy := &dockerProxy{path: filepath.Join(folder, "s")}
	if proxy.listener, err = net.Listen("unix", proxy.path); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.cut)
	go func() {
		for {
			client, err := proxy.listener.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("unix", docker)
			if err != nil || !proxy.keep(client, server) {
				_ = client.Close()
				continue
			}
			for _, pair := range [][2]net.Conn{{client, server}, {server, client}} {
				go func() {
					_, _ = io.Copy(pair[0], pair[1])
					_ = pair[0].(*net.UnixConn).CloseWrite()
				}()
			}
		}
	}()
	return proxy
}

func (proxy *dockerProxy) keep(connections ...net.Conn) bool {
	proxy.mu.Lock()
	defer proxy.mu.Unlock()
	proxy.open = append(proxy.open, connections...)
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
