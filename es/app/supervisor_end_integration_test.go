package app_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"execution-substrate/es/internal/runend"
)

// supervisorEndScript is the workload of TestSupervisorHandsTheFilesBackHoweverTheRunEnds.
// It leaves a pipe in its own folder, as a program that is stopped leaves its
// sockets. MODE says how it goes on. result/ready says that it got there.
const supervisorEndScript = `#!/bin/sh
result=/execution/run/result
echo part > "$result/so-far"
mkfifo left-behind
wait_forever() { while :; do sleep 0.1; done; }
case "$MODE" in
finish)
  # When memory runs out, the kernel ends the process with the higher value.
  cat /proc/self/oom_score_adj "/proc/$PPID/oom_score_adj" > "$result/oom-scores"
  echo -1 2>/dev/null > /proc/self/oom_score_adj && echo lowered >> "$result/oom-scores"
  exit 3
  ;;
polite)
  trap 'echo asked > "$result/asked"; exit 0' TERM
  : > "$result/ready"
  wait_forever
  ;;
wrapped)
  # The shell has no trap, so SIGTERM ends it at once. Its program needs a second.
  sh -c 'trap "sleep 1; echo asked > \"$0/asked\"; exit 0" TERM; : > "$0/ready"; while :; do sleep 0.1; done' "$result"
  ;;
identity)
  # Its helper is still there while it finishes, so it can still use its identity.
  trap 'sleep 1; pgrep -f "es-runtime-support helper$" && echo asked > "$result/asked"; exit 0' TERM
  : > "$result/ready"
  wait_forever
  ;;
survivor)
  # The first process ends as soon as it is told to. Another one needs a second.
  echo "$$" > "$result/first"
  echo "$PPID" > "$result/supervisor"
  sh -c 'trap "sleep 1; echo asked > \"$0/asked\"; exit 0" TERM; : > "$0/ready"; while :; do sleep 0.1; done' "$result" &
  trap 'exit 0' TERM
  wait_forever
  ;;
needs-identity)
  # It ends politely, with exit code 0, when it gets no token any more.
  while /execution/run/platform/run-end-program ask-for-token; do : > "$result/ready"; sleep 1; done
  exit 0
  ;;
skips-without-identity)
  # Without a token it leaves out a part of its work. It goes on with the next.
  while /execution/run/platform/run-end-program ask-for-token; do : > "$result/ready"; sleep 0.2; done
  : > "$result/skipped"
  until /execution/run/platform/run-end-program ask-for-token; do sleep 0.2; done
  exit 0
  ;;
busy)
  # Its programs do not end on SIGTERM. Once somebody opens the pipe, they use up
  # the CPU time of the run.
  for name in $(seq 140); do sh -c 'trap "" TERM; read -r nothing < left-behind; while :; do :; done' & done
  trap 'exit 0' TERM
  : > "$result/ready"
  wait_forever
  ;;
leaves-busy)
  # It ends by itself. What it leaves behind uses up the CPU time of the run from
  # then on, and does not end on SIGTERM.
  for name in $(seq 140); do sh -c 'trap "" TERM; read -r nothing < left-behind; while :; do :; done' & done
  : > "$result/ready"
  : > left-behind
  exit 0
  ;;
stubborn)
  trap 'echo asked > "$result/asked"' TERM
  : > "$result/ready"
  wait_forever
  ;;
kill)
  kill -9 $$
  ;;
leftover)
  # Processes in sessions of their own, which SIGTERM does not end and which
  # never stop writing.
  for name in one two three; do
    setsid sh -c 'trap "" TERM; while :; do echo more; done > "$0"' "$result/$name" &
  done
  while [ ! -s "$result/three" ]; do sleep 0.1; done
  exit 0
  ;;
full)
  # No process or thread can start any more, also none of the supervisor, the
  # parent of this shell. The last line waits without one.
  sed -n 's/^Threads:[[:space:]]*//p' "/proc/$PPID/status" > "$result/supervisor-threads"
  trap '' TERM
  ( while :; do sleep 1000 & done ) 2>/dev/null
  read -r nothing < left-behind
  ;;
attack)
  # Without a pause, try to stop each thread of the supervisor.
  trap '' TERM
  threads=$(ls "/proc/$PPID/task")
  for name in one two three; do
    ( while :; do kill -STOP $threads; done ) 2>/dev/null &
  done
  wait_forever
  ;;
pipe)
  mkfifo "$result/pipe"
  ;;
esac
`

// runEndProgramSource is what the runs need and a shell cannot do.
//
// beyond-signals is a process that can change the workload's files and that no
// signal of the supervisor reaches: only its effective user ID is the
// workload's, and a signal goes by the real and the saved one. No workload can
// start such a process. It stands for one that the kernel cannot end, for
// example while a disk does not answer.
//
// ask-for-token asks the run's identity endpoint once, and fails when it gets
// no token.
const runEndProgramSource = `package main

import (
	"bufio"
	"log"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

func main() {
	switch os.Args[1] {
	case "beyond-signals":
		if err := syscall.Setresuid(0, 10000, 0); err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile("/execution/run/result/beyond-signals", nil, 0o644); err != nil {
			log.Fatal(err)
		}
		time.Sleep(time.Hour)
	case "ask-for-token":
		endpoint, err := net.Dial("unix", strings.TrimPrefix(os.Getenv("EXEC_WORKLOAD_IDENTITY_ENDPOINT"), "unix://"))
		if err != nil {
			log.Fatal(err)
		}
		if _, err := endpoint.Write([]byte("{\"kind\":\"jwt_svid\",\"target\":\"workload_vault\"}\n")); err != nil {
			log.Fatal(err)
		}
		if answer, err := bufio.NewReader(endpoint).ReadString('\n'); err != nil || !strings.Contains(answer, "\"jwt\"") {
			log.Fatal("no token: ", answer, err)
		}
	}
}
`

// buildRunEndProgram builds runEndProgramSource for a container.
func buildRunEndProgram(t *testing.T, folder string) []byte {
	t.Helper()
	source := filepath.Join(folder, "run_end_program.go")
	if err := os.WriteFile(source, []byte(runEndProgramSource), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(folder, "run-end-program")
	command := exec.Command("go", "build", "-o", path, source)
	command.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build run-end-program: %v\n%s", err, output)
	}
	program, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return program
}

// TestSupervisorHandsTheFilesBackHoweverTheRunEnds runs ES's supervisor in a
// container like that of an agent run and ends the run in every way. Each time
// the files come back with a marker that says how the workload ended, or there
// is no marker. The supervisor also records the end, and a second start of the
// same container changes nothing. A run with an identity has its real helper,
// which gets its token from a stand-in for SPIRE.
func TestSupervisorHandsTheFilesBackHoweverTheRunEnds(t *testing.T) {
	requireHealthyDockerDaemon(t)
	rootDir := newExecutionWorkspaceTempDir(t, "es-run-end-")
	supervisor, err := os.ReadFile(buildRuntimeSupportBinary(t, rootDir))
	if err != nil {
		t.Fatal(err)
	}
	archive := buildArchiveFromScript(t, supervisorEndScript)
	runEndProgram := buildRunEndProgram(t, rootDir)
	startSPIRE := func() *mockWorkloadAPIServer {
		spire := startMockWorkloadAPIServer(t, rootDir, mockWorkloadAPIServerOptions{jwtTTL: 6 * time.Second})
		t.Cleanup(spire.stop)
		return spire
	}
	spire, spireThatHangs, spireThatComesBack, silentSPIRE := startSPIRE(), startSPIRE(), startSPIRE(), startSPIRE()
	silentSPIRE.setHangFetch(true)

	docker := func(t *testing.T, arguments ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		output, err := exec.CommandContext(ctx, "docker", arguments...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %s: %v\n%s", strings.Join(arguments, " "), err, output)
		}
		return strings.TrimSpace(string(output))
	}
	stop := func(t *testing.T, container string) { docker(t, "kill", "--signal", "TERM", container) }

	type runEnd struct {
		name string
		mode string
		// identity is where the run gets its identity, if it has one.
		identity *mockWorkloadAPIServer
		// options are the supervisor's, beyond those every run has.
		options []string
		// act is what happens to the run once result/ready, or the path in
		// result/ that actAfter names, is there.
		act      func(t *testing.T, container string)
		actAfter string
		exitCode int
		// end is what the marker says, "" for no marker.
		end   string
		asked bool
		// orStopped says that the run can also be stopped with exit code 143.
		orStopped bool
		// stopSignal is the stop signal that the image names.
		stopSignal string
		// noLogCopy gives the run Nomad's log folder, but no copy of its log
		// ever comes there. The supervisor waits 2 seconds for one after it was
		// told to stop, and 5 otherwise.
		noLogCopy bool
		// cpus limits the CPU time of the run, which then can have more
		// processes than the others.
		cpus string
		// environment is set in the image, for the supervisor too.
		environment string
		// archiveNeverComes gives the run a pipe that nothing writes to, so the
		// supervisor never gets past unpacking it.
		archiveNeverComes bool
		// neverStarts says that the workload does not start.
		neverStarts bool
		// atLeast and atMost bound the time from the act, or from the start
		// without one, to the end of the run.
		atLeast, atMost time.Duration
	}
	tests := []runEnd{
		{name: "by itself", mode: "finish", exitCode: 3, end: "exited"},
		{name: "by itself, with an identity", mode: "finish", identity: spire, exitCode: 3, end: "exited"},
		{name: "by itself, with processes left", mode: "leftover", exitCode: 0, end: "exited"},
		{name: "killed", mode: "kill", exitCode: 137, end: "killed"},

		{name: "time limit", mode: "polite", options: []string{"--timeout-seconds", "2", "--time-to-finish-seconds", "20"},
			exitCode: 124, end: "timed_out", asked: true, atLeast: 2 * time.Second, atMost: 12 * time.Second},
		{name: "time limit, the program below a shell finishes", mode: "wrapped", options: []string{"--timeout-seconds", "2", "--time-to-finish-seconds", "20"},
			exitCode: 124, end: "timed_out", asked: true, atLeast: 3 * time.Second, atMost: 12 * time.Second},
		{name: "time limit, the workload does not end", mode: "stubborn", options: []string{"--timeout-seconds", "2", "--time-to-finish-seconds", "3"},
			exitCode: 124, end: "timed_out", asked: true, atLeast: 5 * time.Second, atMost: 15 * time.Second},
		{name: "time limit without a time to finish of its own, the workload does not end", mode: "stubborn", options: []string{"--timeout-seconds", "1"},
			exitCode: 124, end: "timed_out", asked: true, atLeast: 6 * time.Second, atMost: 9 * time.Second},
		{name: "time limit at the process limit", mode: "full", options: []string{"--timeout-seconds", "2", "--time-to-finish-seconds", "1"},
			exitCode: 124, end: "timed_out"},

		{name: "time limit, with an identity", mode: "identity", identity: spire, options: []string{"--timeout-seconds", "2"},
			exitCode: 124, end: "timed_out", asked: true, atLeast: 3 * time.Second},

		{name: "told to stop", mode: "polite", options: []string{"--time-to-finish-seconds", "20"}, act: stop,
			exitCode: 143, end: "stopped", asked: true, atMost: 10 * time.Second},
		// Nomad kills a container 5 seconds after it told it to stop, when the
		// job does not name another time.
		{name: "told to stop within 5 seconds, the workload does not end", mode: "stubborn",
			act:      func(t *testing.T, container string) { docker(t, "stop", "--time", "5", container) },
			exitCode: 143, end: "stopped", asked: true, atLeast: 2 * time.Second, atMost: 4 * time.Second},
		{name: "told to stop, neither the workload ends nor its log is copied", mode: "stubborn", noLogCopy: true, act: stop,
			exitCode: 143, end: "stopped", asked: true, atLeast: 4 * time.Second, atMost: 6 * time.Second},
		// Then the 5 seconds it has at its time limit shrink to 2.
		{name: "told to stop after the time limit", mode: "stubborn", options: []string{"--timeout-seconds", "2"}, act: stop, actAfter: "asked",
			exitCode: 124, end: "timed_out", asked: true, atMost: 3500 * time.Millisecond},
		{name: "told to stop after the time limit, the log is not copied", mode: "stubborn", noLogCopy: true, options: []string{"--timeout-seconds", "2"}, act: stop, actAfter: "asked",
			exitCode: 124, end: "timed_out", asked: true, atLeast: 4 * time.Second, atMost: 6 * time.Second},

		// But they never grow: 3 seconds after its time limit it is over.
		{name: "told to stop just before its time to finish is over", mode: "stubborn",
			options: []string{"--timeout-seconds", "2", "--time-to-finish-seconds", "3"}, actAfter: "asked",
			act: func(t *testing.T, container string) {
				time.Sleep(2 * time.Second)
				stop(t, container)
			},
			exitCode: 124, end: "timed_out", asked: true, atMost: 4 * time.Second},

		{name: "the identity helper ends", mode: "polite", identity: spire,
			act: func(t *testing.T, container string) {
				docker(t, "exec", container, "pkill", "-9", "-f", "es-runtime-support helper$")
			},
			exitCode: 1, end: "identity_lost", asked: true, atMost: 10 * time.Second},
		// The helper waits longer for SPIRE than its token is valid. In that
		// time the workload ends, before the helper does.
		{name: "the workload ends because it gets no identity", mode: "needs-identity", identity: spireThatHangs,
			act:      func(*testing.T, string) { spireThatHangs.setHangFetch(true) },
			exitCode: 1, end: "identity_lost"},
		{name: "the workload got no identity for a while", mode: "skips-without-identity", identity: spireThatComesBack,
			act: func(t *testing.T, container string) {
				spireThatComesBack.setHangFetch(true)
				docker(t, "exec", container, "sh", "-c", "while [ ! -e /execution/run/result/skipped ]; do sleep 0.1; done")
				spireThatComesBack.setHangFetch(false)
			},
			exitCode: 1, end: "identity_lost"},

		{name: "the files cannot be handed back", mode: "pipe", exitCode: 1},
		// No signal of the supervisor reaches this process, but as the
		// workload user it can change the workload's files.
		{name: "a process is left that cannot be killed", mode: "polite", exitCode: 143,
			act: func(t *testing.T, container string) {
				docker(t, "exec", "--detach", container, "/execution/run/platform/run-end-program", "beyond-signals")
				docker(t, "exec", container, "sh", "-c", "while [ ! -e /execution/run/result/beyond-signals ]; do sleep 0.1; done")
				stop(t, container)
			}},

		{name: "told to stop while the run waits for its identity", mode: "polite", identity: silentSPIRE, act: stop, actAfter: "../work/entrypoint", neverStarts: true,
			exitCode: 143, atMost: 4 * time.Second},
	}
	// The Go runtime ignores SIGWINCH until a program asks for it.
	for _, signal := range []string{"SIGTERM", "SIGWINCH"} {
		tests = append(tests, runEnd{name: "told to stop by " + signal + " while the run is prepared", mode: "polite", archiveNeverComes: true, neverStarts: true, stopSignal: signal,
			act: func(t *testing.T, container string) { docker(t, "stop", "--time", "20", container) }, actAfter: "../work",
			exitCode: 143, atMost: 10 * time.Second})
	}
	// Nomad has Docker send the stop signal of the image.
	for _, signal := range []string{"SIGHUP", "SIGINT", "SIGQUIT", "SIGUSR1", "SIGUSR2", "SIGTERM", "SIGWINCH", "SIGRTMIN+3"} {
		tests = append(tests, runEnd{name: "told to stop by " + signal, mode: "polite", options: []string{"--time-to-finish-seconds", "20"}, stopSignal: signal,
			act:      func(t *testing.T, container string) { docker(t, "stop", "--time", "20", container) },
			exitCode: 143, end: "stopped", asked: true, atMost: 10 * time.Second})
	}
	// A host that shuts down tells every process to stop at once. The workload
	// can then end before the supervisor sees its own signal.
	for round := range 3 {
		tests = append(tests, runEnd{name: "the supervisor told to stop after the workload has ended " + strconv.Itoa(round), mode: "survivor", options: []string{"--time-to-finish-seconds", "20"},
			act: func(t *testing.T, container string) {
				docker(t, "exec", container, "sh", "-c", `cd /execution/run/result
first=$(cat first) supervisor=$(cat supervisor)
kill -TERM "$first"
while [ -e "/proc/$first" ]; do :; done
sleep 0.05
kill -TERM "$supervisor"`)
			},
			exitCode: 143, end: "stopped", asked: true, atMost: 4 * time.Second})
	}
	for round := range 4 {
		tests = append(tests, runEnd{name: "every process told to stop at once " + strconv.Itoa(round), mode: "polite", options: []string{"--time-to-finish-seconds", "20"},
			act:      func(t *testing.T, container string) { docker(t, "exec", container, "sh", "-c", "kill -TERM -1") },
			exitCode: 143, end: "stopped", asked: true, atMost: 10 * time.Second})
	}
	// The workload's first process ends at once, and its other programs leave the
	// supervisor little CPU time to see its own signal.
	for round := range 8 {
		tests = append(tests, runEnd{name: "every process told to stop at once, the run has no CPU time left " + strconv.Itoa(round), mode: "busy", cpus: "0.2",
			options: []string{"--time-to-finish-seconds", "1"},
			act: func(t *testing.T, container string) {
				docker(t, "exec", container, "sh", "-c", ": > /execution/run/work/left-behind; sleep 0.5; kill -TERM -1")
			},
			exitCode: 143, end: "stopped", atMost: 2 * time.Minute})
	}
	// Once the workload has ended by itself, a stop does not cost the run its
	// result. With this setting of the Go runtime, which an image can name, one
	// thread of the supervisor takes no SIGURG.
	for round := range 6 {
		tests = append(tests, runEnd{name: "told to stop after its own end, the run has no CPU time left " + strconv.Itoa(round), mode: "leaves-busy", cpus: "0.2",
			options: []string{"--time-to-finish-seconds", "1"}, environment: "GODEBUG=asyncpreemptoff=" + strconv.Itoa(round%2),
			act: func(t *testing.T, container string) {
				time.Sleep(time.Second)
				docker(t, "stop", "--time", "50", container)
			},
			exitCode: 0, end: "exited", orStopped: true, atMost: time.Minute})
	}
	// The thread that signals the workload has the workload's rights for a
	// moment. With the workload's real user ID too, most such runs would never
	// end.
	for round := range 3 {
		tests = append(tests, runEnd{name: "time limit, the workload attacks the supervisor " + strconv.Itoa(round), mode: "attack",
			options:  []string{"--timeout-seconds", "2", "--time-to-finish-seconds", "1"},
			exitCode: 124, end: "timed_out", atMost: 15 * time.Second})
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			folder, err := os.MkdirTemp(rootDir, "run-")
			if err != nil {
				t.Fatal(err)
			}
			runDir := filepath.Join(folder, "run")
			platformDir := filepath.Join(runDir, "platform")
			for _, dir := range []string{platformDir, filepath.Join(folder, "staged")} {
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			markerPath := filepath.Join(platformDir, "ownership-normalization.json")
			endPath := filepath.Join(platformDir, "run-ended.json")
			for path, file := range map[string]struct {
				data []byte
				mode os.FileMode
			}{
				filepath.Join(platformDir, "es-runtime-support"): {supervisor, 0o755},
				filepath.Join(platformDir, "run-end-program"):    {runEndProgram, 0o755},
				// A marker that is already there says nothing about this run, and
				// half of one does not stop this run's.
				markerPath:          {[]byte(`{"workload_end":"earlier"}`), 0o640},
				markerPath + ".tmp": {[]byte(`{"workload_end":`), 0o640},
			} {
				if err := os.WriteFile(path, file.data, file.mode); err != nil {
					t.Fatal(err)
				}
			}
			archivePath := filepath.Join(folder, "staged", "artifact.tar.gz")
			if test.archiveNeverComes {
				err = syscall.Mkfifo(archivePath, 0o644)
			} else {
				err = os.WriteFile(archivePath, archive, 0o644)
			}
			if err != nil {
				t.Fatal(err)
			}

			arguments := []string{
				"create", "--init", "--network", "none", "--user", "0:0", "--pids-limit", "40",
				"--security-opt", "no-new-privileges", "--cap-drop", "all",
				"--entrypoint", "/execution/run/platform/es-runtime-support",
				"--volume", runDir + ":/execution/run",
				"--volume", filepath.Join(folder, "staged") + ":/execution/staged:ro",
				"--env", "MODE=" + test.mode,
				"--env", "EXEC_RUN_ID=run-0123456789abcdef",
				"--env", "NOMAD_ALLOC_ID=allocation-1",
				"--env", "EXEC_PLATFORM_STATE_OWNER_SCHEMA=v1",
				"--env", "EXEC_PLATFORM_STATE_OWNER_UID=" + strconv.Itoa(os.Geteuid()),
				"--env", "EXEC_PLATFORM_STATE_OWNER_GID=" + strconv.Itoa(os.Getegid()),
			}
			for _, capability := range []string{"chown", "dac_override", "fowner", "kill", "setgid", "setpcap", "setuid"} {
				arguments = append(arguments, "--cap-add", capability)
			}
			if test.cpus != "" {
				arguments = append(arguments, "--cpus", test.cpus, "--cpu-shares", "2", "--pids-limit", "200")
			}
			if test.environment != "" {
				arguments = append(arguments, "--env", test.environment)
			}
			if test.stopSignal != "" {
				arguments = append(arguments, "--stop-signal", test.stopSignal)
			}
			if test.noLogCopy {
				allocation := filepath.Join(folder, "alloc")
				if err := os.Mkdir(allocation, 0o755); err != nil {
					t.Fatal(err)
				}
				arguments = append(arguments, "--volume", allocation+":/alloc:ro",
					"--env", "NOMAD_ALLOC_DIR=/alloc", "--env", "NOMAD_TASK_NAME=task")
			}
			options := test.options
			if test.identity != nil {
				const identityFolder = "/run/es-runtime-identity/run-0123456789abcdef"
				arguments = append(arguments,
					"--volume", test.identity.socketDir+":"+identityFolder+"/internal/source:ro",
					"--env", "EXEC_WORKLOAD_IDENTITY_ENDPOINT=unix://"+identityFolder+"/identity.sock",
					"--env", "EXEC_WORKLOAD_VAULT_AUTH_MODE=vault_identity_jwt",
					"--env", "EXEC_WORKLOAD_VAULT_JWT_AUDIENCE=vault")
			} else {
				options = append([]string{"--no-identity"}, options...)
			}
			arguments = append(arguments, "alpine:3.20",
				"supervisor",
				"--payload-archive", "/execution/staged/artifact.tar.gz",
				"--work-dir", "/execution/run/work",
				"--result-dir", "/execution/run/result",
				"--entrypoint", "/execution/run/work/entrypoint")
			container := docker(t, append(append(arguments, options...), "--")...)
			t.Cleanup(func() {
				_ = exec.Command("docker", "rm", "--force", container).Run()
				// A run without a marker leaves files of the workload user.
				_ = exec.Command("docker", "run", "--rm", "--network", "none", "--volume", folder+":/folder", "alpine:3.20",
					"chown", "-R", strconv.Itoa(os.Geteuid())+":"+strconv.Itoa(os.Getegid()), "/folder").Run()
			})

			// The run's time starts before this command returns.
			from := time.Now()
			docker(t, "start", container)
			if test.act != nil {
				actAfter := test.actAfter
				if actAfter == "" {
					actAfter = "ready"
				}
				for deadline := from.Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
					if _, err := os.Stat(filepath.Join(runDir, "result", actAfter)); err == nil {
						break
					}
					if time.Now().After(deadline) {
						t.Fatalf("the workload never wrote %s\n%s", actAfter, docker(t, "logs", container))
					}
				}
				from = time.Now()
				test.act(t, container)
			}
			exitCode := docker(t, "wait", container)
			took := time.Since(from)
			logs := docker(t, "logs", container)
			if test.orStopped && exitCode == "143" {
				test.exitCode, test.end = 143, "stopped"
			}
			if exitCode != strconv.Itoa(test.exitCode) {
				t.Fatalf("exit code %s, want %d\n%s", exitCode, test.exitCode, logs)
			}
			if took < test.atLeast || test.atMost != 0 && took > test.atMost {
				t.Errorf("the run took %s to end, want from %s to %s\n%s", took, test.atLeast, test.atMost, logs)
			}

			record, err := os.ReadFile(endPath)
			if err != nil {
				t.Fatalf("no record of the end: %v\n%s", err, logs)
			}
			if end, err := runend.Parse(record, "run-0123456789abcdef"); err != nil || end != (runend.End{AllocationID: "allocation-1", ExitCode: test.exitCode}) {
				t.Fatalf("the record of the end says %+v, %v, want exit code %d\n%s", end, err, test.exitCode, logs)
			}
			data, err := os.ReadFile(markerPath)
			startAgain := func() {
				before := filesWithTimes(t, runDir)
				docker(t, "start", container)
				if exitCode := docker(t, "wait", container); exitCode != strconv.Itoa(startedAgainExitCode) {
					t.Errorf("a second start ended with exit code %s, want %d\n%s", exitCode, startedAgainExitCode, docker(t, "logs", container))
				}
				if after := filesWithTimes(t, runDir); !maps.Equal(after, before) {
					t.Errorf("a second start changed the run's files:\n%v\nwant\n%v", after, before)
				}
			}
			if test.end == "" {
				if !os.IsNotExist(err) {
					t.Fatalf("there is a marker, %s (%v), although the files are not back\n%s", data, err, logs)
				}
				if _, err := os.Stat(filepath.Join(runDir, "result", "so-far")); (err == nil) == test.neverStarts {
					t.Errorf("the workload started: %v, want %v\n%s", err == nil, !test.neverStarts, logs)
				}
				startAgain()
				return
			}
			var marker struct {
				WorkloadEnd string `json:"workload_end"`
			}
			if err != nil || json.Unmarshal(data, &marker) != nil || marker.WorkloadEnd != test.end {
				t.Fatalf("marker %s (%v), want the end %s\n%s", data, err, test.end, logs)
			}
			if part, err := os.ReadFile(filepath.Join(runDir, "result", "so-far")); err != nil || string(part) != "part\n" {
				t.Errorf("what the workload had written: %q, %v", part, err)
			}
			if _, err := os.Stat(filepath.Join(runDir, "result", "asked")); (err == nil) != test.asked {
				t.Errorf("the workload was asked to finish: %v, want %t", err, test.asked)
			}
			if test.mode == "finish" {
				if scores, err := os.ReadFile(filepath.Join(runDir, "result", "oom-scores")); err != nil || string(scores) != "500\n0\n" {
					t.Errorf("oom_score_adj of the workload and the supervisor: %q (%v), want 500 and 0, and the workload cannot go below 0", scores, err)
				}
			}
			if test.mode == "full" {
				// It runs into the limit only now and then, so count.
				data, err := os.ReadFile(filepath.Join(runDir, "result", "supervisor-threads"))
				if threads, convertErr := strconv.Atoi(strings.TrimSpace(string(data))); err != nil || convertErr != nil || threads < 12 || threads > 20 {
					t.Errorf("the supervisor has %q threads (%v), want from 12, enough for all it does until the run ends, to 20", data, err)
				}
			}
			markerInfo, err := os.Stat(markerPath)
			if err != nil {
				t.Fatal(err)
			}
			// The marker is the last thing that happens to the files. Only the
			// records of the end and of what the run printed come later.
			if err := filepath.WalkDir(runDir, func(path string, entry fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				info, err := entry.Info()
				if err != nil {
					return err
				}
				if owner := info.Sys().(*syscall.Stat_t); int(owner.Uid) != os.Geteuid() || int(owner.Gid) != os.Getegid() {
					t.Errorf("%s belongs to %d:%d after the run", path, owner.Uid, owner.Gid)
				}
				if path != platformDir && path != endPath && entry.Name() != "stdout-record.json" && info.ModTime().After(markerInfo.ModTime()) {
					t.Errorf("%s changed after the marker was written", path)
				}
				return nil
			}); err != nil {
				t.Error(err)
			}
			startAgain()
		})
	}
}

// filesWithTimes returns every path under root with its size, mode, owner and
// the time of its last change.
func filesWithTimes(t *testing.T, root string) map[string]string {
	t.Helper()
	files := make(map[string]string)
	if err := filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		owner := info.Sys().(*syscall.Stat_t)
		files[path] = fmt.Sprintln(info.Size(), info.Mode(), owner.Uid, owner.Gid, info.ModTime())
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return files
}
