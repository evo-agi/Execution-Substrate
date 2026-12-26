package scripts_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// The bash of macOS, 3.2, can be killed in the middle of its EXIT trap after a
// signal that has no trap, so there the client helpers set traps for INT, TERM
// and HUP. In bash 5 such traps do more harm than good, so there they must stay
// away. client_default_signals in scripts/internal/client_failures.sh says why.
// The Linux runner checks bash 5 and the macOS runner checks 3.2, also if a
// newer bash comes first on its PATH.
//
// While curl runs, TERM and HUP have no trap in either: bash would wait for
// curl to end before it runs one.
func TestClientHelpersTrapSignalsOnlyInTheBashOfMacOS(t *testing.T) {
	t.Parallel()
	const script = `source "$1" || exit 1
folder=$2
export PATH="$folder:$PATH"
CA_CERT=ca.pem
stub_exit=0
exec 5>&1
state() {
  trap - DEBUG
  echo "[$1]" >&5
  trap -p >&5
  trap 'debug_hook "${BASH_COMMAND}"' DEBUG
}
debug_hook() {
  if [[ "${BASH_COMMAND}" == "sh -c "* || "${BASH_COMMAND}" == "/bin/sh -c "* ]]; then
    trap - DEBUG
    echo "[during curl]" >&5
    trap -p >&5
    trap 'debug_hook "${BASH_COMMAND}"' DEBUG
  fi
}
trap 'debug_hook "${BASH_COMMAND}"' DEBUG
rm() {
  if [[ "$*" == *client-run-request-status* ]]; then
    state "before curl"
  fi
  command rm "$@"
}
request() {
  local answer=""
  client_run_request GET https://es.stub.test/ "" "${folder}/response" "" cert.pem key.pem "${folder}/stderr" answer || echo "exit $?"
}
export STUB_CURL_EXIT
echo "${BASH_VERSINFO[0]}"
state "sourced"
STUB_CURL_EXIT=0
request
state "after curl"
stub_exit=52
STUB_CURL_EXIT=52
request
state "after a failed curl"
TMPDIR="${folder}/missing"
request 2>/dev/null
state "without a temporary folder"`
	bash := "bash"
	if runtime.GOOS == "darwin" {
		bash = "/bin/bash"
	}
	folder := t.TempDir()
	curlStandIn := "#!/bin/sh\nprintf '200'\nexit \"${STUB_CURL_EXIT:-0}\"\n"
	if err := os.WriteFile(filepath.Join(folder, "curl"), []byte(curlStandIn), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bash, "-c", script, "client-signal-traps-test", repoPath("scripts/internal/client_failures.sh"), folder)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = environmentWithValues(os.Environ(),
		"PATH="+folder+string(os.PathListSeparator)+os.Getenv("PATH"))
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("bash: %v\n%s", err, output)
	}
	version, got, _ := strings.Cut(string(output), "\n")

	trap := func(signal string) string {
		return fmt.Sprintf("trap -- 'trap - %[1]s; kill -%[1]s \"$$\"' SIG%[1]s\n", signal)
	}
	idle, exit := "", ""
	if version == "3" {
		exit = "trap -- ':' EXIT\n"
		idle = exit + trap("HUP") + trap("INT") + trap("TERM")
	}
	status := "trap -- 'client_request_hup=\"true\"' SIGHUP\n" + trap("INT")
	if version == "3" {
		status = exit + status + trap("TERM")
	}
	during := "[before curl]\n" + status + "[during curl]\n" + exit + trap("INT")
	want := "[sourced]\n" + idle +
		during + "[after curl]\n" + idle +
		during + "exit 52\n[after a failed curl]\n" + idle +
		"exit 125\n[without a temporary folder]\n" + idle
	if got != want {
		t.Errorf("bash %s has these traps:\n%s\nwant:\n%s", version, got, want)
	}
}

// Ctrl-C and a SIGTERM to the process group also end the command that reads a
// value for the loop, so the value can be empty when the exit handler writes
// summary.json. The summary must be there all the same, and must not claim
// more than the loop had read.
func TestExecuteLoopWritesItsSummaryWhenASignalToTheGroupCutsAValueShort(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		// The command that reads the value, and its arguments.
		command string
		args    string
		want    []string
	}{
		{"exit_code", "sed", "-n 3p", []string{`"exit_code": null,`, `"result_available": false,`, `"result_bytes": 0,`}},
		{"result_size", "wc", "-c", []string{`"exit_code": 0,`, `"result_available": false,`, `"result_bytes": 0,`}},
	} {
		for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
			tc, sig := tc, sig
			t.Run(fmt.Sprintf("%s_signal_%d", tc.name, sig), func(t *testing.T) {
				t.Parallel()
				ws := newClientStubWorkspace(t)
				real, err := exec.LookPath(tc.command)
				if err != nil {
					t.Fatal(err)
				}
				standIn := fmt.Sprintf("#!/bin/sh\nif [ \"$*\" = %q ]; then kill -%d 0; fi\nexec %q \"$@\"\n", tc.args, int(sig), real)
				if err := os.WriteFile(filepath.Join(ws.bin, tc.command), []byte(standIn), 0o700); err != nil {
					t.Fatal(err)
				}
				run := ws.runUntilSignaled(t, "scripts/60_execute_loop.sh",
					[]string{"--artifact-digest", stubRunDigest, executeLoopSpec(t, t.TempDir(), false)},
					map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": "", "FETCH_RESULT": "1"}, sig)
				if summary := readExecuteLoopSummary(t, run); summary.OK || summary.RunID != "run-0123456789abcdef" {
					t.Errorf("summary %+v, want a failure with the run ID", summary)
				}
				body, err := os.ReadFile(filepath.Join(run.workdirs[0], "summary.json"))
				if err != nil {
					t.Fatal(err)
				}
				for _, line := range tc.want {
					if !strings.Contains(string(body), line) {
						t.Errorf("summary.json lacks %s:\n%s", line, body)
					}
				}
			})
		}
	}
}

// The values that the exit handler fills in are for a run that was cut short.
// A run that succeeded has the size of its result, or it is no success.
func TestExecuteLoopNeedsTheSizeOfAResultForASuccess(t *testing.T) {
	t.Parallel()
	loop := func(t *testing.T, ws clientStubWorkspace) (clientScriptRun, string) {
		t.Helper()
		run := ws.run(t, "bash", "scripts/60_execute_loop.sh",
			[]string{"--artifact-digest", stubRunDigest, executeLoopSpec(t, t.TempDir(), false)},
			map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": "", "FETCH_RESULT": "1"})
		if len(run.workdirs) != 1 {
			t.Fatalf("workdirs %v, want one:\n%s", run.workdirs, run.output)
		}
		body, err := os.ReadFile(filepath.Join(run.workdirs[0], "summary.json"))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return run, string(body)
	}

	run, summary := loop(t, newClientStubWorkspace(t))
	if run.exitCode != 0 {
		t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
	}
	for _, line := range []string{`"ok": true,`, `"exit_code": 0,`, `"result_available": true,`, `"result_bytes": 12,`} {
		if !strings.Contains(summary, line) {
			t.Errorf("summary.json lacks %s:\n%s", line, summary)
		}
	}

	ws := newClientStubWorkspace(t)
	if err := os.WriteFile(filepath.Join(ws.bin, "wc"), []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	run, summary = loop(t, ws)
	if run.exitCode == 0 || !strings.Contains(run.output, "result: success bytes=\n") {
		t.Fatalf("exit code %d, want a failure after an empty result size:\n%s", run.exitCode, run.output)
	}
	if strings.Contains(summary, `"ok": true`) {
		t.Errorf("summary.json calls the run a success:\n%s", summary)
	}
}
