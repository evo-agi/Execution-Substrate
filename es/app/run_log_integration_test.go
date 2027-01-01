package app_test

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"execution-substrate/es/admission"
	esconfig "execution-substrate/es/config"
	"execution-substrate/es/internal/runend"
)

// runLogTestScript prints in ways that can cost a run parts of its log: fast,
// a lot, right before it ends, and with something of its own in the way.
const runLogTestScript = `#!/bin/sh
print_lines() { awk -v count="$1" 'BEGIN { for (n = 1; n <= count; n++) printf "line %07d of what this run prints\n", n }'; }

case "$APP_MODE" in
burst)
  print_lines 20000
  ;;
unfinished)
  print_lines 20000
  head -c 49153 /dev/zero | tr '\0' x
  ;;
not-text)
  print_lines 100
  head -c 300000 /dev/zero | tr '\0' '\351'
  # Each line after this one starts a new part of what Docker passes on.
  printf '\n'
  head -c 16383 /dev/zero | tr '\0' x
  printf '\346\235\261\n'
  head -c 16384 /dev/zero | tr '\0' x
  printf '\n\346\235\261\n'
  head -c 16382 /dev/zero | tr '\0' x
  printf '\346\235\261\346\235\261'
  ;;
large)
  print_lines 1500000
  ;;
processes)
  # The shell that starts the background processes ends once it cannot start
  # another one.
  ( while :; do sleep 60 & done ) 2>/dev/null
  exec awk 'BEGIN { for (n = 1; n <= 20000; n++) printf "line %07d of what this run prints\n", n }'
  ;;
left-behind)
  ( sleep 60; echo too late ) &
  print_lines 20000
  ;;
stays)
  print_lines 1
  exec sleep 60
  ;;
esac
`

const runLogTestLine = "line 0000001 of what this run prints\n"

func runLogTestLines(count int) string {
	var lines strings.Builder
	for n := 1; n <= count; n++ {
		fmt.Fprintf(&lines, "line %07d of what this run prints\n", n)
	}
	return lines.String()
}

// TestRunLogIsCompleteOrRefusedOnRealNomadAndDocker reads the logs of runs whose
// output went through a real Docker and a real Nomad.
func TestRunLogIsCompleteOrRefusedOnRealNomadAndDocker(t *testing.T) {
	requireRuntimeIdentityCapabilities(t)
	stack := startSubmitStackWithOptions(t, submitStackOptions{agentProfile: esconfig.AgentRuntimeProfileConfig{
		Enabled:           true,
		Image:             pinnedTestImage(t, "alpine:3.20"),
		MaxTimeoutSeconds: 120,
		MaxCPU:            1500,
		MaxMemoryMB:       256,
		MaxProcesses:      40,
	}})
	publishSubmitArtifactArchive(t, stack, buildArchiveFromScript(t, runLogTestScript))

	lines := runLogTestLines(20000)
	x := func(count int) string { return strings.Repeat("x", count) }
	// Docker passes a line on in parts of 16 KiB, and the end of a last line
	// without a line break when the container ends.
	unfinished := lines + x(3<<14+1)
	// It replaces each byte that is not UTF-8, and so also the character 東 where
	// a part ends in it.
	const replaced = "\ufffd"
	notText := runLogTestLines(100) + strings.Repeat(replaced, 300000) + "\n" +
		x(1<<14-1) + strings.Repeat(replaced, 3) + "\n" +
		x(1<<14) + "\n東\n" +
		x(1<<14-2) + strings.Repeat(replaced, 3) + "東"

	for _, test := range []struct {
		name, profile, mode string
		repeat              int
		log                 string
	}{
		// The end of such a log went missing in one run of ten.
		{"burst, agent profile", "agent/v1", "burst", 5, lines},
		{"burst, default profile", "", "burst", 5, lines},
		{"no last line break, agent profile", "agent/v1", "unfinished", 5, unfinished},
		{"no last line break, default profile", "", "unfinished", 5, unfinished},
		{"not only text, agent profile", "agent/v1", "not-text", 5, notText},
		{"not only text, default profile", "", "not-text", 5, notText},
		{"a log just under the limit", "agent/v1", "large", 1, runLogTestLines(1500000)},
		{"no process left to start", "agent/v1", "processes", 1, lines},
		{"a process that outlives the workload", "agent/v1", "left-behind", 1, lines},
	} {
		t.Run(test.name, func(t *testing.T) {
			for range test.repeat {
				submitted := submitProfileRun(t, stack, test.profile, test.mode, 0)
				allocation := stack.nomad.waitForTerminalExecutionAllocation(t, submitted.RunID)
				status := fetchExecutionStatus(t, stack, submitted.RunID)
				messages := stack.nomad.allocStderrLogs(t, allocation.ID)
				if status.ExitCode == nil || *status.ExitCode != 0 {
					t.Fatalf("status %+v, stderr %q", status, messages)
				}
				// A supervisor that does not find Nomad's copy waits in vain, and says so.
				if strings.Contains(messages, "the run's log is incomplete") {
					t.Fatalf("the supervisor did not see the whole copy: %q", messages)
				}
				if log := requireRunLog(t, stack, submitted.RunID, "", "true"); log != test.log {
					t.Fatalf("the log has %d bytes and %d lines, and is not the expected one of %d and %d", len(log), strings.Count(log, "\n"), len(test.log), strings.Count(test.log, "\n"))
				}
			}
		})
	}

	t.Run("a canceled run", func(t *testing.T) {
		submitted := submitProfileRun(t, stack, "agent/v1", "stays", 0)
		waitForRunningLog(t, stack, submitted.RunID, runLogTestLine)
		response := executionCancelRequestWithCaller(t, stack, submitted.RunID, "operator/local")
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("cancel: HTTP %d", response.StatusCode)
		}
		stack.nomad.waitForTerminalExecutionAllocation(t, submitted.RunID)
		if log := requireRunLog(t, stack, submitted.RunID, "", "true"); log != runLogTestLine {
			t.Fatalf("log = %q", log)
		}
	})

	t.Run("a line that is missing", func(t *testing.T) {
		submitted := submitProfileRun(t, stack, "agent/v1", "burst", 0)
		allocation := stack.nomad.waitForTerminalExecutionAllocation(t, submitted.RunID)
		whole := requireRunLog(t, stack, submitted.RunID, "", "true")

		copied := filepath.Join(filepath.Dir(stack.nomad.configPath), "nomad-data", "alloc", allocation.ID, "alloc", "logs", "task.stdout.0")
		content, err := os.ReadFile(copied)
		if err != nil {
			t.Fatal(err)
		}
		const line = "line 0010000 of what this run prints\n"
		if err := os.WriteFile(copied, []byte(strings.Replace(string(content), line, "", 1)), 0o644); err != nil {
			t.Fatal(err)
		}

		requireExecutionRefusal(t, executionLogsRequestWithCaller(t, stack, submitted.RunID, "operator/local"), http.StatusConflict, "logs_incomplete")
		if log := requireRunLog(t, stack, submitted.RunID, "?allow_incomplete=true", "false"); log != strings.Replace(whole, line, "", 1) {
			t.Fatalf("the log has %d bytes, want the %d of the whole one without the line", len(log), len(whole))
		}
	})

	t.Run("a supervisor that was killed", func(t *testing.T) {
		submitted := submitProfileRun(t, stack, "agent/v1", "stays", 0)
		waitForRunningLog(t, stack, submitted.RunID, runLogTestLine)
		allocation := stack.nomad.waitForLatestAllocation(t, "exec-"+submitted.RunID)
		if output, err := exec.Command("docker", "kill", "task-"+allocation.ID).CombinedOutput(); err != nil {
			t.Fatalf("docker kill: %v\n%s", err, output)
		}
		stack.nomad.waitForTerminalExecutionAllocation(t, submitted.RunID)
		requireExecutionRefusal(t, executionLogsRequestWithCaller(t, stack, submitted.RunID, "operator/local"), http.StatusConflict, "logs_incomplete")
		if log := requireRunLog(t, stack, submitted.RunID, "?allow_incomplete=true", "false"); log != runLogTestLine {
			t.Fatalf("log = %q", log)
		}
	})
}

// TestSupervisorCountsTheOutputAndWaitsForItsCopy runs the whole supervisor, with
// a folder in place of Nomad's that holds a copy of the output or none.
func TestSupervisorCountsTheOutputAndWaitsForItsCopy(t *testing.T) {
	const (
		boundary = "RUNTIME-WORKLOAD-BOUNDARY uid=10000 gid=10000 groups=[] cap_eff=0000000000000000 cap_prm=0000000000000000 cap_amb=0000000000000000 cap_bnd=0000000000000000 no_new_privs=true\n"
		printed  = "what the workload prints"
		// The supervisor's threads once the workload runs: the nine it
		// reserves, so that a workload that uses up the process limit cannot
		// stop it, the one it goes on with, and the Go runtime's monitor.
		// Without the nine it has eight to ten.
		leastThreads = 11
	)
	for _, test := range []struct {
		name string
		// script goes on after the workload has printed printed and lineBreak.
		lineBreak, script string
		// copied is what Nomad has copied.
		copied   string
		stop     bool
		exitCode int
		// least and most are how long the supervisor takes once the workload has
		// ended or the supervisor is told to stop.
		least, most time.Duration
		// wantLogError says that the supervisor reports an incomplete copy.
		wantLogError bool
	}{
		{name: "the copy is there", lineBreak: "\n", copied: printed + "\n", most: 4 * time.Second},
		{name: "no last line break", most: 4 * time.Second},
		{name: "no copy", lineBreak: "\n", least: 5 * time.Second, most: 9 * time.Second, wantLogError: true},
		{name: "no copy, the workload fails", lineBreak: "\n", script: "exit 3", exitCode: 3,
			least: 5 * time.Second, most: 9 * time.Second, wantLogError: true},
		{name: "no copy, a run that is stopped", lineBreak: "\n", script: "exec sleep 60", stop: true, exitCode: 143,
			least: 2 * time.Second, most: 4500 * time.Millisecond, wantLogError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			container := newSupervisorContainer(t, "#!/bin/sh\nprintf '"+printed+test.lineBreak+"'\ngrep Threads /proc/$PPID/status >&2\n"+test.script+"\n")
			allocation := filepath.Join(container.rootDir, "alloc")
			if err := os.MkdirAll(filepath.Join(allocation, "logs"), 0o755); err != nil {
				t.Fatal(err)
			}
			if test.copied != "" {
				if err := os.WriteFile(filepath.Join(allocation, "logs", "task.stdout.0"), []byte(test.copied), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			name := filepath.Base(container.rootDir)
			command := container.command("--name", name, "--tmpfs", "/secrets", "--volume", allocation+":/alloc",
				"--env", "NOMAD_ALLOC_DIR=/alloc", "--env", "NOMAD_TASK_NAME=task")
			var stdout bytes.Buffer
			command.Stdout = &stdout
			stderr, err := command.StderrPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			messages := bufio.NewReader(stderr)
			boundaryLine, err := messages.ReadString('\n')
			if err != nil {
				t.Fatalf("the workload boundary line did not arrive: %q (%v)", boundaryLine, err)
			}
			if boundaryLine != boundary {
				t.Errorf("stderr begins with %q, want %q", boundaryLine, boundary)
			}
			line, err := messages.ReadString('\n')
			if err != nil {
				t.Fatalf("the workload did not start: %q (%v)", line, err)
			}
			if threads, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "Threads:"))); err != nil || threads < leastThreads {
				t.Errorf("the supervisor has %q, want at least %d threads", line, leastThreads)
			}
			started := time.Now()
			if test.stop {
				if output, err := exec.Command("docker", "kill", "--signal", "TERM", name).CombinedOutput(); err != nil {
					t.Fatalf("docker kill: %v\n%s", err, output)
				}
			}
			message, err := io.ReadAll(messages)
			if err != nil {
				t.Fatal(err)
			}
			_ = command.Wait()
			took := time.Since(started)

			if got := command.ProcessState.ExitCode(); got != test.exitCode {
				t.Errorf("exit code %d, want %d", got, test.exitCode)
			}
			output := printed + test.lineBreak
			if stdout.String() != output {
				t.Errorf("stdout = %q, want %q", stdout.String(), output)
			}
			wantIncomplete := "the run's log is incomplete: Nomad copied 0 of " + strconv.Itoa(len(output)) + " bytes\n"
			if incomplete := strings.Contains(string(message), wantIncomplete); incomplete != test.wantLogError {
				t.Errorf("stderr = %q", message)
			}
			if took < test.least || took > test.most {
				t.Errorf("the supervisor took %s, want %s to %s", took, test.least, test.most)
			}
			record, err := os.ReadFile(filepath.Join(container.rootDir, "run", "platform", "stdout-record.json"))
			want := fmt.Sprintf(`{"schema":{"name":"execution-substrate.stdout-record","version":"v1"},"run_id":"run-0123456789abcdef","allocation_id":"allocation-1","log":{"bytes":%d,"sha256":"%x"}}`+"\n", len(output), sha256.Sum256([]byte(output)))
			if err != nil || string(record) != want {
				t.Errorf("record = %q (%v), want %q", record, err, want)
			}
		})
	}
}

// While the supervisor waits for the copy of the log, something can kill it, for
// example Nomad at its own time limit. How the run ended is on record by then.
func TestTheEndOfARunIsOnRecordBeforeTheWaitForItsLog(t *testing.T) {
	container := newSupervisorContainer(t, "#!/bin/sh\necho text\nexit 3\n") // without a text there is no log to wait for
	allocation := filepath.Join(container.rootDir, "alloc")
	if err := os.MkdirAll(filepath.Join(allocation, "logs"), 0o755); err != nil {
		t.Fatal(err)
	}
	name := filepath.Base(container.rootDir)
	command := container.command("--name", name, "--tmpfs", "/secrets", "--volume", allocation+":/alloc",
		"--env", "NOMAD_ALLOC_DIR=/alloc", "--env", "NOMAD_TASK_NAME=task")
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	platformDir := filepath.Join(container.rootDir, "run", "platform")
	// The supervisor writes this record and then waits: here for five seconds,
	// because Nomad copies nothing.
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, err := os.Lstat(filepath.Join(platformDir, "stdout-record.json")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("there is no record of the log after a minute")
		}
	}
	if output, err := exec.Command("docker", "kill", name).CombinedOutput(); err != nil {
		t.Fatalf("docker kill: %v\n%s", err, output)
	}
	_ = command.Wait()
	if code := command.ProcessState.ExitCode(); code != 137 {
		t.Fatalf("the container ended with %d before anything killed it", code)
	}
	content, err := os.ReadFile(filepath.Join(platformDir, runend.FileName))
	if err != nil {
		t.Fatal(err)
	}
	if end, err := runend.Parse(content, "run-0123456789abcdef"); err != nil || end != (runend.End{AllocationID: "allocation-1", ExitCode: 3}) {
		t.Fatalf("the record of the end is %+v (%v), want exit code 3", end, err)
	}
}

// waitForRunningLog waits until ES returns want as the log of a run that goes
// on, and fails when ES calls that log complete.
func waitForRunningLog(t *testing.T, stack *submitStack, runID string, want string) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		response := executionLogsRequestWithCaller(t, stack, runID, "operator/local")
		body := string(mustReadBody(t, response.Body))
		_ = response.Body.Close()
		if response.StatusCode == http.StatusOK && body == want {
			if complete := response.Header.Get(admission.LogsHeaderComplete); complete != "false" {
				t.Fatalf("the log of a run that goes on is complete = %q", complete)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the run's log is not %q yet: HTTP %d %s", want, response.StatusCode, body)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func requireRunLog(t *testing.T, stack *submitStack, runID string, query string, complete string) string {
	t.Helper()
	client := &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: stack.fixture.clientTLSConfigForServer(t, stack.fixture.esServerName, "operator/local", false),
		},
	}
	defer client.CloseIdleConnections()
	response, err := client.Get("https://" + stack.es.Addr() + "/v1/executions/" + runID + "/logs" + query)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body := string(mustReadBody(t, response.Body))
	if response.StatusCode != http.StatusOK {
		t.Fatalf("logs%s: HTTP %d %s", query, response.StatusCode, body)
	}
	if got := response.Header.Get(admission.LogsHeaderComplete); got != complete {
		t.Fatalf("logs%s: complete = %q, want %q", query, got, complete)
	}
	return body
}
