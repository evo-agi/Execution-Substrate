package app_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"execution-substrate/es/admission"
	esconfig "execution-substrate/es/config"
)

// agentTestScript is the workload of the agent profile's test on a real Nomad
// and Docker. APP_MODE says what it does. It looks at its container the way a
// hostile program would, from inside, and writes what it found.
const agentTestScript = `#!/bin/sh
result=/execution/run/result
can_write() { ( : > "$1" ) 2>/dev/null && echo yes || echo no; }
can_list() { ls "$1" >/dev/null 2>&1 && echo yes || echo no; }
first_of() { for file; do if [ -r "$file" ]; then cat "$file"; return; fi; done; echo unknown; }

case "$APP_MODE" in
look)
  env > "$result/environment"
  {
    echo "user=$(id -u):$(id -g):$(id -G | tr ' ' ,)"
    sed -n 's/^\(Cap[A-Z][a-z]*\|NoNewPrivs\):[[:space:]]*/\1=/p' /proc/self/status
    for path in /outside /etc/outside /usr/bin/outside /execution/outside /execution/run/outside \
      /execution/run/platform/outside /alloc/outside /local/outside /secrets/outside; do
      echo "write $path=$(can_write "$path")"
    done
    for path in "$result/inside" "$HOME/inside" "$TMPDIR/inside" /tmp/inside; do
      echo "write $path=$(can_write "$path")"
    done
    for path in /alloc /local /secrets /execution/run/platform /run/es-runtime-identity; do
      echo "list $path=$(can_list "$path")"
    done
    for folder in "$TMPDIR" /tmp; do
      printf '#!/bin/sh\n' > "$folder/program" && chmod 0755 "$folder/program"
      if "$folder/program" 2>/dev/null; then echo "start $folder=yes"; else echo "start $folder=no"; fi
    done
    echo "network=$(ls /sys/class/net | tr '\n' ,)"
    echo "memory=$(first_of /sys/fs/cgroup/memory.max /sys/fs/cgroup/memory/memory.limit_in_bytes)"
    echo "processes=$(first_of /sys/fs/cgroup/pids.max /sys/fs/cgroup/pids/pids.max)"
    echo "cpu=$(first_of /sys/fs/cgroup/cpu.max /sys/fs/cgroup/cpu/cpu.cfs_quota_us | cut -d ' ' -f 1)"
  } > "$result/found" 2>"$result/errors"
  ;;
background)
  # More finished background processes than the process limit: each one is
  # left behind by a shell that is gone, so only the init process can reap it.
  # At the limit that shell can still start, but not its background process.
  started=0
  while [ "$started" -lt 200 ]; do
    ( : & ) || exit 1
    started=$((started + 1))
  done
  echo "$started" > "$result/started"
  ;;
fork)
  (
    started=0
    while [ "$started" -lt 200 ]; do
      sleep 60 &
      started=$((started + 1))
      echo "$started" > "$result/started"
    done
  ) 2>/dev/null
  exit 0
  ;;
finish-late)
  # Longer than the 5 seconds Nomad waits when the job names no time.
  trap 'sleep 8; echo late > "$result/last"; exit 0' TERM
  echo early > "$result/first"
  while :; do sleep 0.1; done
  ;;
quiet)
  echo one line
  ;;
loud)
  head -c 67108865 /dev/zero | tr '\0' x
  ;;
large)
  truncate -s 67108864 "$result/large"
  ;;
esac
`

// TestAgentRunOnRealNomadAndDocker runs the agent profile through every real
// part: ES, a Nomad under the supported settings, Docker, and ES's supervisor
// in a container of an image pinned by digest.
func TestAgentRunOnRealNomadAndDocker(t *testing.T) {
	requireRuntimeIdentityCapabilities(t)
	// The run that prints 64 MiB needs this MaxCPU. With 200 it ran for more than
	// 45 s on a slow machine, which is as long as this test waits for a run.
	limits := esconfig.AgentRuntimeProfileConfig{
		Enabled:           true,
		Image:             pinnedTestImage(t, "alpine:3.20"),
		MaxTimeoutSeconds: 120,
		MaxCPU:            1500,
		MaxMemoryMB:       128,
		MaxProcesses:      40,
	}
	const vaultAddress = "https://vault.agent-test.internal:8200"
	stack := startSubmitStackWithOptions(t, submitStackOptions{agentProfile: limits, workloadVaultAddress: vaultAddress})
	publishSubmitArtifactArchive(t, stack, buildArchiveFromScript(t, agentTestScript))

	run := func(t *testing.T, mode string, timeoutSeconds int) (admission.SubmitResult, admission.ExecutionStatusResult) {
		t.Helper()
		submitted := submitAgentRun(t, stack, mode, timeoutSeconds)
		allocation := stack.nomad.waitForTerminalExecutionAllocation(t, submitted.RunID)
		status := fetchExecutionStatus(t, stack, submitted.RunID)
		if !status.Terminal || status.ExitCode == nil {
			t.Fatalf("mode %s: no exit code, task states %+v", mode, allocation.TaskStates)
		}
		return submitted, status
	}
	requireSuccess := func(t *testing.T, submitted admission.SubmitResult, status admission.ExecutionStatusResult) {
		t.Helper()
		if *status.ExitCode != 0 {
			allocation := stack.nomad.waitForTerminalExecutionAllocation(t, submitted.RunID)
			t.Fatalf("exit code %d, stdout %q, stderr %q", *status.ExitCode, stack.nomad.allocLogs(t, allocation.ID), stack.nomad.allocStderrLogs(t, allocation.ID))
		}
	}
	result := func(t *testing.T, submitted admission.SubmitResult) map[string]string {
		t.Helper()
		return readResultBundleEntries(t, fetchExecutionResultBundle(t, stack, submitted.RunID, "operator/local"))
	}

	t.Run("the container from inside", func(t *testing.T) {
		submitted, status := run(t, "look", 0)
		requireSuccess(t, submitted, status)
		entries := result(t, submitted)

		want := map[string]string{
			"user":   "10000:10000:10000",
			"CapInh": "0000000000000000", "CapPrm": "0000000000000000", "CapEff": "0000000000000000",
			"CapBnd": "0000000000000000", "CapAmb": "0000000000000000", "NoNewPrivs": "1",
			"write /outside": "no", "write /etc/outside": "no", "write /usr/bin/outside": "no",
			"write /execution/outside": "no", "write /execution/run/outside": "no", "write /execution/run/platform/outside": "no",
			"write /alloc/outside": "no", "write /local/outside": "no", "write /secrets/outside": "no",
			"write /execution/run/result/inside": "yes", "write /execution/run/home/inside": "yes",
			"write /execution/run/tmp/inside": "yes", "write /tmp/inside": "yes",
			"list /alloc": "no", "list /local": "no", "list /secrets": "no",
			"list /execution/run/platform": "no", "list /run/es-runtime-identity": "no",
			"start /execution/run/tmp": "yes", "start /tmp": "no",
			"network":   "lo,",
			"memory":    strconv.Itoa(limits.MaxMemoryMB << 20),
			"processes": strconv.Itoa(limits.MaxProcesses),
		}
		got := map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(entries["found"]), "\n") {
			name, value, _ := strings.Cut(line, "=")
			got[name] = value
		}
		// The CPU limit is a share of the host's clock rate, so only its
		// presence is the same everywhere.
		if quota, err := strconv.Atoi(got["cpu"]); err != nil || quota <= 0 {
			t.Errorf("CPU limit %q, want a number above 0", got["cpu"])
		}
		delete(got, "cpu")
		if !reflect.DeepEqual(got, want) {
			for name := range want {
				if got[name] != want[name] {
					t.Errorf("%s = %q, want %q", name, got[name], want[name])
				}
				delete(got, name)
			}
			t.Errorf("not expected: %v, errors %q", got, entries["errors"])
		}

		environment := ""
		for _, line := range strings.SplitAfter(entries["environment"], "\n") {
			// Nomad passes a job's metadata on, and the run submitter in it is
			// a SPIFFE name. It says who asked for the run and proves nothing.
			if !strings.HasPrefix(strings.ToUpper(line), "NOMAD_META_EXECUTION_SUBSTRATE.RUN_SUBMITTER=") {
				environment += line
			}
		}
		for _, value := range []string{"HOME=/execution/run/home\n", "TMPDIR=/execution/run/tmp\n", "EXEC_WORK_DIR=/execution/run/work\n", "APP_MODE=look\n"} {
			if !strings.Contains(environment, value) {
				t.Errorf("the environment has no %q", value)
			}
		}
		for _, value := range []string{"vault", "codex", "spiffe", "spire", "identity", "ssl_cert", "nomad_token", vaultAddress, stack.workloadZoneVaultDigest} {
			if strings.Contains(strings.ToLower(environment), strings.ToLower(value)) {
				t.Errorf("the environment holds %q", value)
			}
		}

		handoff := submitted.AuthorityHandoff
		if handoff == nil || handoff.AuthorityPath != "none" || handoff.IdentityHandoff.Mode != "none" || handoff.RuntimeProfile.Name != "agent/v1" {
			t.Errorf("authority handoff of the submit = %+v", handoff)
		}
		if !reflect.DeepEqual(status.AuthorityHandoff, handoff) {
			t.Errorf("authority handoff of the status = %+v, want that of the submit, %+v", status.AuthorityHandoff, handoff)
		}

		// The run's own folders are back with the owner of ES's state.
		for _, name := range []string{"home", "tmp"} {
			info, err := os.Lstat(filepath.Join(stack.rootDir, "es-stage", submitted.RunID, "run", name))
			if err != nil {
				t.Fatal(err)
			}
			owner := info.Sys().(*syscall.Stat_t)
			if info.Mode() != os.ModeDir|0o700 || int(owner.Uid) != os.Geteuid() || int(owner.Gid) != os.Getegid() {
				t.Errorf("%s after the run: %v %d:%d", name, info.Mode(), owner.Uid, owner.Gid)
			}
		}
	})

	t.Run("finished background processes do not count", func(t *testing.T) {
		submitted, status := run(t, "background", 0)
		requireSuccess(t, submitted, status)
		if got := strings.TrimSpace(result(t, submitted)["started"]); got != "200" {
			t.Fatalf("the run started %s background processes, want 200", got)
		}
	})

	t.Run("process limit", func(t *testing.T) {
		submitted, status := run(t, "fork", 0)
		requireSuccess(t, submitted, status)
		started, err := strconv.Atoi(strings.TrimSpace(result(t, submitted)["started"]))
		if err != nil || started < 1 || started >= limits.MaxProcesses {
			t.Fatalf("the run had %d processes at a time (%v), want fewer than %d", started, err, limits.MaxProcesses)
		}
	})

	// Both files are there, so the workload had more than 8 seconds to finish.
	requireIncomplete := func(t *testing.T, submitted admission.SubmitResult, end string) {
		t.Helper()
		requireExecutionRefusal(t, executionResultRequestWithCaller(t, stack, submitted.RunID, "operator/local"), http.StatusConflict, "result_incomplete")
		response := incompleteResultRequest(t, stack, submitted.RunID)
		defer response.Body.Close()
		body := mustReadBody(t, response.Body)
		if got := response.Header.Get("Execution-Substrate-Workload-End"); response.StatusCode != http.StatusOK || got != end {
			t.Fatalf("HTTP %d with the end %q, want 200 with %q", response.StatusCode, got, end)
		}
		if entries := readResultBundleEntries(t, body); entries["first"] != "early\n" || entries["last"] != "late\n" {
			t.Fatalf("result = %q", entries)
		}
	}

	t.Run("time limit", func(t *testing.T) {
		submitted, status := run(t, "finish-late", 3)
		if *status.ExitCode != 124 {
			t.Fatalf("exit code %d, want 124", *status.ExitCode)
		}
		requireIncomplete(t, submitted, "timed_out")
	})

	t.Run("cancel", func(t *testing.T) {
		submitted := submitAgentRun(t, stack, "finish-late", 0)
		first := filepath.Join(stack.rootDir, "es-stage", submitted.RunID, "run", "result", "first")
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
			if info, err := os.Stat(first); err == nil && info.Size() > 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the workload never started")
			}
		}
		response := executionCancelRequestWithCaller(t, stack, submitted.RunID, "operator/local")
		response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("cancel: HTTP %d", response.StatusCode)
		}
		// Nomad calls the job dead at once, while the workload still writes.
		// What is there is no result yet, and no lost one either.
		if job := stack.nomad.waitForExecutionJobTerminalStatus(t, submitted.RunID); job.Status != "dead" {
			t.Fatalf("job status %q", job.Status)
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(first), "last")); !os.IsNotExist(err) {
			t.Fatalf("the workload had finished before Nomad called the job dead: %v", err)
		}
		requireExecutionRefusal(t, incompleteResultRequest(t, stack, submitted.RunID), http.StatusConflict, "result_unavailable")

		stack.nomad.waitForTerminalExecutionAllocation(t, submitted.RunID)
		if status := fetchExecutionStatus(t, stack, submitted.RunID); status.ExitCode == nil || *status.ExitCode != 143 {
			t.Fatalf("status = %+v, want exit code 143", status)
		}
		requireIncomplete(t, submitted, "stopped")
	})

	t.Run("logs", func(t *testing.T) {
		submitted, status := run(t, "quiet", 0)
		requireSuccess(t, submitted, status)
		if logs := fetchExecutionLogs(t, stack, submitted.RunID); !strings.Contains(logs, "one line\n") {
			t.Fatalf("logs = %q", logs)
		}
	})

	t.Run("logs over the limit", func(t *testing.T) {
		submitted, status := run(t, "loud", 0)
		requireSuccess(t, submitted, status)
		requireExecutionRefusal(t, executionLogsRequestWithCaller(t, stack, submitted.RunID, "operator/local"), http.StatusConflict, "logs_too_large")
	})

	t.Run("result over the limit", func(t *testing.T) {
		submitted, status := run(t, "large", 0)
		requireSuccess(t, submitted, status)
		requireExecutionRefusal(t, executionResultRequestWithCaller(t, stack, submitted.RunID, "operator/local"), http.StatusConflict, "result_too_large")
		if _, err := os.Lstat(filepath.Join(stack.rootDir, "es-results", submitted.RunID)); !os.IsNotExist(err) {
			t.Fatalf("the results root holds something of the run: %v", err)
		}
	})
}

// TestSupervisorStartsNothingInAContainerThatIsNotCutOff starts ES's
// supervisor the way an agent run does, as root in a container, where the
// container breaks one of the promises made to such a run.
func TestSupervisorStartsNothingInAContainerThatIsNotCutOff(t *testing.T) {
	const workloadRan = "THE WORKLOAD RAN"
	for _, test := range []struct {
		name string
		// options are what this container has beyond a good one.
		options []string
		// refusal is the supervisor's error, "" for a container it accepts.
		refusal string
	}{
		{"cut off", []string{"--tmpfs", "/secrets"}, ""},
		{"certificates of the image", []string{"--tmpfs", "/secrets", "--env", "SSL_CERT_FILE=/etc/ssl/cert.pem"}, ""},
		{"identity endpoint", []string{"--tmpfs", "/secrets", "--env", "EXEC_WORKLOAD_IDENTITY_ENDPOINT=unix:///x"}, "must not have the environment variable EXEC_WORKLOAD_IDENTITY_ENDPOINT"},
		{"Vault address", []string{"--tmpfs", "/secrets", "--env", "VAULT_ADDR=https://vault.internal:8200"}, "must not have the environment variable VAULT_ADDR"},
		{"no folder to close", nil, "close directory to workload: lstat /secrets: no such file or directory"},
		{"folder of the workload user", []string{"--tmpfs", "/secrets:uid=10000"}, "close directory to workload: /secrets belongs to the workload user 10000"},
	} {
		t.Run(test.name, func(t *testing.T) {
			container := newSupervisorContainer(t, "#!/bin/sh\necho "+workloadRan+"\n")
			output, err := container.command(test.options...).CombinedOutput()
			if ran := strings.Contains(string(output), workloadRan); ran != (test.refusal == "") {
				t.Fatalf("the workload ran = %t: %v\n%s", ran, err, output)
			}
			if (err == nil) != (test.refusal == "") || !strings.Contains(string(output), test.refusal) {
				t.Fatalf("supervisor: %v, want %q\n%s", err, test.refusal, output)
			}
		})
	}
}

// supervisorContainer starts ES's supervisor as root in a container, the way an
// agent run does, but without Nomad.
type supervisorContainer struct {
	// rootDir holds the run's folder and the staged one.
	rootDir    string
	supervisor string
}

func newSupervisorContainer(t *testing.T, script string) supervisorContainer {
	t.Helper()
	requireHealthyDockerDaemon(t)
	rootDir := newExecutionWorkspaceTempDir(t, "es-supervisor-")
	platformDir := filepath.Join(rootDir, "run", "platform")
	stagedDir := filepath.Join(rootDir, "staged")
	for _, dir := range []string{platformDir, stagedDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	supervisor := buildRuntimeSupportBinary(t, platformDir)
	if err := os.WriteFile(filepath.Join(stagedDir, "artifact.tar.gz"), buildArchiveFromScript(t, script), 0o644); err != nil {
		t.Fatal(err)
	}
	return supervisorContainer{rootDir: rootDir, supervisor: "/execution/run/platform/" + filepath.Base(supervisor)}
}

// command starts the container with options of docker run.
func (container supervisorContainer) command(options ...string) *exec.Cmd {
	arguments := append([]string{
		"run", "--rm", "--network", "none", "--user", "0:0",
		"--entrypoint", container.supervisor,
		"--volume", filepath.Join(container.rootDir, "run") + ":/execution/run",
		"--volume", filepath.Join(container.rootDir, "staged") + ":/execution/staged:ro",
		"--env", "EXEC_RUN_ID=run-0123456789abcdef",
		"--env", "NOMAD_ALLOC_ID=allocation-1",
		"--env", "EXEC_PLATFORM_STATE_OWNER_SCHEMA=v1",
		"--env", "EXEC_PLATFORM_STATE_OWNER_UID=" + strconv.Itoa(os.Geteuid()),
		"--env", "EXEC_PLATFORM_STATE_OWNER_GID=" + strconv.Itoa(os.Getegid()),
	}, options...)
	return exec.Command("docker", append(arguments, "alpine:3.20",
		"supervisor",
		"--payload-archive", "/execution/staged/artifact.tar.gz",
		"--work-dir", "/execution/run/work",
		"--result-dir", "/execution/run/result",
		"--entrypoint", "/execution/run/work/entrypoint",
		"--no-identity", "--closed-dir", "/secrets", "--")...)
}

// incompleteResultRequest asks for a run's result also if it is incomplete.
func incompleteResultRequest(t *testing.T, stack *submitStack, runID string) *http.Response {
	t.Helper()
	return doJSONRequest(t, stack.es.Addr(), http.MethodGet, "/v1/executions/"+runID+"/result?allow_incomplete=true",
		stack.fixture.clientTLSConfigForServer(t, stack.fixture.esServerName, "operator/local", false), nil)
}

func submitAgentRun(t *testing.T, stack *submitStack, mode string, timeoutSeconds int) admission.SubmitResult {
	t.Helper()
	return submitProfileRun(t, stack, "agent/v1", mode, timeoutSeconds)
}

// submitProfileRun starts the stack's artifact on a runtime profile, "" for the
// default one.
func submitProfileRun(t *testing.T, stack *submitStack, profile string, mode string, timeoutSeconds int) admission.SubmitResult {
	t.Helper()
	response := submitExecutionRequest(t, stack, mustMarshalJSON(t, admission.PrepareRequest{
		SchemaVersion: "v1",
		Invocation: admission.ArtifactInvocation{
			SchemaVersion:        "v1",
			ArtifactDigest:       stack.publishResponse.ArtifactDigest,
			DerivationSpecDigest: stack.derivationSpecDigest,
			OutputID:             stack.outputID,
			Env:                  map[string]string{"APP_MODE": mode},
			Annotations:          map[string]string{"execution_substrate.runtime_profile": profile},
		},
		Mode:           admission.ExecutionModeAsync,
		TimeoutSeconds: timeoutSeconds,
	}))
	defer response.Body.Close()
	if response.StatusCode != http.StatusAccepted {
		t.Fatalf("mode %s: HTTP %d %s", mode, response.StatusCode, mustReadBody(t, response.Body))
	}
	var submitted admission.SubmitResult
	if err := json.NewDecoder(response.Body).Decode(&submitted); err != nil {
		t.Fatal(err)
	}
	return submitted
}

func requireExecutionRefusal(t *testing.T, response *http.Response, status int, code string) {
	t.Helper()
	defer response.Body.Close()
	var payload admission.ErrorResponse
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil || response.StatusCode != status || payload.Code != code {
		t.Fatalf("HTTP %d %+v (%v), want %d %s", response.StatusCode, payload, err, status, code)
	}
}

// pinnedTestImage is the name by digest of an image Docker has under tag.
func pinnedTestImage(t *testing.T, tag string) string {
	t.Helper()
	output, err := exec.Command("docker", "image", "inspect", "--format", "{{json .RepoDigests}}", tag).Output()
	if err != nil {
		t.Fatalf("inspect %s: %v", tag, err)
	}
	var names []string
	if err := json.Unmarshal(output, &names); err != nil || len(names) == 0 {
		t.Fatalf("Docker has no digest for %s: pull it by digest and tag it (%s)", tag, fmt.Sprint(err))
	}
	return names[0]
}
