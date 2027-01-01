package scripts_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"execution-substrate/internal/testutil"
)

const esBinaryRunsAnotherBinary = "es.service still runs another binary than the payload's es: restart es.service, then run apply again"

// putESBinaryDeploymentPayloadInPlace leaves the host as an earlier apply
// does: both binaries are the payload's already.
func putESBinaryDeploymentPayloadInPlace(t *testing.T, f esBinaryDeploymentFixture) {
	t.Helper()
	for name, live := range map[string]string{"es": f.LiveESBinaryPath, "es-runtime-support": f.LiveRuntimePath} {
		data, err := os.ReadFile(filepath.Join(f.PayloadDir, name))
		if err != nil {
			t.Fatal(err)
		}
		testutil.WriteExecutable(t, live, data, 0o755)
	}
}

// keepESBinaryDeploymentMainProcess makes the main process of es.service run
// the bytes given, whatever the installed binary holds.
func keepESBinaryDeploymentMainProcess(t *testing.T, f esBinaryDeploymentFixture, data string) {
	t.Helper()
	if err := os.Remove(f.ProcExePath); err != nil {
		t.Fatal(err)
	}
	testutil.WriteExecutable(t, f.ProcExePath, []byte(data), 0o755)
}

func esBinaryDeploymentBlockers(t *testing.T, summary map[string]any) []string {
	t.Helper()
	var found []string
	for _, raw := range summary["blockers"].([]any) {
		blocker := jsonMap(t, raw)
		found = append(found, fmt.Sprintf("%v: %v", blocker["scope"], blocker["summary"]))
	}
	return found
}

// When the binaries are in place already, apply changes and restarts
// nothing, and it still passes only for an ES that it sees ready, that
// answers the contract and whose main process runs the payload's binary. The
// apply that put the binaries there may have ended before ES ran them.
func TestRemoteAlphaESBinaryDeploymentApplyWithTheBinariesInPlaceJudgesTheRunningES(t *testing.T) {
	t.Parallel()
	inPlaceCalls := []string{"systemctl show", esBinaryDeploymentHealthCall, esBinaryDeploymentContractCall, "systemctl show"}
	for _, tc := range []struct {
		name     string
		prepare  func(t *testing.T, f esBinaryDeploymentFixture) []string
		calls    []string
		blockers []string
	}{
		{name: "ready on the payload's binary", calls: inPlaceCalls},
		{
			name: "ready after a try that was not",
			prepare: func(*testing.T, esBinaryDeploymentFixture) []string {
				return []string{"REMOTE_ALPHA_TEST_HEALTH_FAILURE=not_ready", "REMOTE_ALPHA_TEST_HEALTH_FAILURES=1"}
			},
			calls: slices.Insert(slices.Clone(inPlaceCalls), 1, esBinaryDeploymentHealthCall),
		},
		{
			name: "still runs the old binary",
			prepare: func(t *testing.T, f esBinaryDeploymentFixture) []string {
				keepESBinaryDeploymentMainProcess(t, f, "old es live binary\n")
				return nil
			},
			calls:    inPlaceCalls,
			blockers: []string{"running_es_binary: " + esBinaryRunsAnotherBinary},
		},
		{
			name: "a main process whose binary cannot be read",
			prepare: func(t *testing.T, f esBinaryDeploymentFixture) []string {
				if err := os.Remove(f.ProcExePath); err != nil {
					t.Fatal(err)
				}
				return nil
			},
			calls: inPlaceCalls,
			blockers: []string{"running_es_binary: could not read the binary of es.service's main process 4242 (No such file or directory): " +
				"see systemctl status es.service, then run apply again"},
		},
		{
			name: "contract refused",
			prepare: func(*testing.T, esBinaryDeploymentFixture) []string {
				return []string{"REMOTE_ALPHA_TEST_CONTRACT_FAILURE=true"}
			},
			calls: inPlaceCalls,
			blockers: []string{"contract: curl probe failed for https://127.0.0.1:8445/v1/executions:contract: " +
				"curl: (22) The requested URL returned error: 403"},
		},
		{
			name: "unit stops while it is probed",
			prepare: func(*testing.T, esBinaryDeploymentFixture) []string {
				return []string{"REMOTE_ALPHA_TEST_SYSTEMCTL_SUB_STATE_AFTER_PROBES=auto-restart"}
			},
			calls:    inPlaceCalls,
			blockers: []string{"service_posture: service is not active/running: active/auto-restart"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			run := runESBinaryDeploymentApply(t, "5", func(f esBinaryDeploymentFixture) []string {
				putESBinaryDeploymentPayloadInPlace(t, f)
				if tc.prepare == nil {
					return nil
				}
				return tc.prepare(t, f)
			})
			passes := tc.blockers == nil
			if (run.err == nil) != passes {
				t.Fatalf("apply returned %v, want a pass: %v\n%s", run.err, passes, run.output)
			}
			if got := esBinaryDeploymentBlockers(t, run.summary); !slices.Equal(got, tc.blockers) {
				t.Fatalf("blockers = %q, want %q", got, tc.blockers)
			}
			want := "blocker"
			if passes {
				want = "pass"
			}
			result := nestedMap(t, run.summary, "result")
			if run.summary["overall_classification"] != want || result["status"] != want || result["ok"] != passes {
				t.Fatalf("overall %v, result %v, want %s", run.summary["overall_classification"], result, want)
			}
			if !slices.Equal(run.calls, tc.calls) {
				t.Fatalf("apply called\n%s\nwant\n%s", strings.Join(run.calls, "\n"), strings.Join(tc.calls, "\n"))
			}

			// Nothing changed, and the summary says so.
			if entries, err := os.ReadDir(run.backupRoot); err != nil || len(entries) != 0 {
				t.Fatalf("apply made a backup of binaries it did not replace: %v (%v)", entries, err)
			}
			if backup := nestedMap(t, run.summary, "backup"); backup["status"] != "not_created" {
				t.Fatalf("backup = %v", backup)
			}
			if changed, ok := run.summary["changed_paths"].([]any); !ok || len(changed) != 0 {
				t.Fatalf("changed_paths = %v, want none", run.summary["changed_paths"])
			}
			if nestedMap(t, run.summary, "proof")["host_mutation_performed"] != false || result["non_mutating"] != true {
				t.Fatalf("the summary claims a change: proof %v, result %v", run.summary["proof"], result)
			}
		})
	}
}

// The wait for a ready ES is the same with the binaries in place.
func TestRemoteAlphaESBinaryDeploymentApplyWithTheBinariesInPlaceIsABlockerWhenESIsNotReady(t *testing.T) {
	t.Parallel()
	run := runESBinaryDeploymentApply(t, "1", func(f esBinaryDeploymentFixture) []string {
		putESBinaryDeploymentPayloadInPlace(t, f)
		return []string{"REMOTE_ALPHA_TEST_HEALTH_FAILURE=not_ready", "REMOTE_ALPHA_TEST_HEALTH_FAILURES=1000"}
	})
	if run.err == nil || run.summary["overall_classification"] != "blocker" {
		t.Fatalf("apply passed with an ES that is not ready: %v\n%s", run.summary, run.output)
	}
	blockers := esBinaryDeploymentBlockers(t, run.summary)
	if len(blockers) != 2 ||
		!strings.HasPrefix(blockers[0], "health: ES did not answer https://127.0.0.1:8445/health as ready within 1s (") ||
		blockers[1] != "contract: contract probe skipped because ES did not answer /health as ready" {
		t.Fatalf("blockers = %q", blockers)
	}
	if slices.Contains(run.calls, "systemctl restart") {
		t.Fatalf("apply restarted ES: %q", run.calls)
	}
}

// After a deployment, too, apply passes only when the main process of the
// restarted unit runs the new binary, and it records which one it runs.
func TestRemoteAlphaESBinaryDeploymentApplyChecksTheRestartedMainProcess(t *testing.T) {
	t.Parallel()
	for _, keepsOld := range []bool{false, true} {
		t.Run(fmt.Sprintf("keeps the old binary %v", keepsOld), func(t *testing.T) {
			t.Parallel()
			run := runESBinaryDeploymentApply(t, "5", func(f esBinaryDeploymentFixture) []string {
				if keepsOld {
					keepESBinaryDeploymentMainProcess(t, f, "old es live binary\n")
				}
				return nil
			})
			running := nestedMap(t, nestedMap(t, run.summary, "post_apply_validation"), "running_es_binary")
			payloadSHA256 := nestedMap(t, nestedMap(t, run.summary, "local_artifacts"), "es")["sha256"]
			if running["main_pid"] != "4242" || (running["sha256"] == payloadSHA256) == keepsOld {
				t.Fatalf("running_es_binary = %v, payload %v", running, payloadSHA256)
			}
			if nonMutating := nestedMap(t, run.summary, "result")["non_mutating"]; nonMutating != false {
				t.Fatalf("a deployment is recorded as non_mutating %v", nonMutating)
			}
			if !keepsOld {
				if run.err != nil || running["classification"] != "pass" || running["summary"] != "es.service runs the payload's es" {
					t.Fatalf("apply: %v, running_es_binary = %v", run.err, running)
				}
				return
			}
			if got := esBinaryDeploymentBlockers(t, run.summary); run.err == nil || !slices.Equal(got, []string{"running_es_binary: " + esBinaryRunsAnotherBinary}) {
				t.Fatalf("apply: %v, blockers %q", run.err, got)
			}
			if proof := nestedMap(t, run.summary, "proof"); proof["host_mutation_performed"] != true {
				t.Fatalf("proof = %v", proof)
			}
		})
	}
}

// An apply whose restart fails has installed the binaries already. Running
// it again finds nothing to install; it must not pass until ES runs them.
func TestRemoteAlphaESBinaryDeploymentSecondApplyAfterAFailedRestartDoesNotPass(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatal(err)
	}
	fixture := setupESBinaryDeploymentFixture(t, tmpDir)
	setupFakeESBinaryDeploymentCommands(t, fakeBin, fixture)
	keepESBinaryDeploymentMainProcess(t, fixture, "old es live binary\n")
	summaryPath := filepath.Join(tmpDir, "apply-summary.json")
	apply := func(env ...string) ([]string, error) {
		_, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(fakeBin, append(env,
			"REMOTE_ALPHA_TEST_BACKUP_ROOT="+filepath.Join(tmpDir, "backup-root"))...),
			esBinaryDeploymentExpectedSliceShell(fixture)+fmt.Sprintf("remote_alpha_deploy_es_binaries_main --apply --summary-path %q\n", summaryPath))
		return esBinaryDeploymentBlockers(t, readJSONFile(t, summaryPath)), err
	}

	if got, err := apply("REMOTE_ALPHA_TEST_ON_RESTART=exit 1"); err == nil || !slices.Equal(got, []string{"service_restart: systemctl restart failed"}) {
		t.Fatalf("first apply: %v, blockers %q", err, got)
	}
	if live, err := os.ReadFile(fixture.LiveESBinaryPath); err != nil || string(live) != "new es payload\n" {
		t.Fatalf("the first apply did not install the binary: %q (%v)", live, err)
	}
	if got, err := apply(); err == nil || !slices.Equal(got, []string{"running_es_binary: " + esBinaryRunsAnotherBinary}) {
		t.Fatalf("second apply: %v, blockers %q", err, got)
	}
	keepESBinaryDeploymentMainProcess(t, fixture, "new es payload\n")
	if got, err := apply(); err != nil || got != nil {
		t.Fatalf("apply after the restart: %v, blockers %q", err, got)
	}
}

// The tool's own default for /proc, with a real process: replacing the file
// a process was started from does not change what apply sees it run. The
// process has the installation database open, as ES has.
func TestRemoteAlphaESBinaryDeploymentApplyReadsTheRunningBinaryFromProc(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("needs Linux's /proc")
	}
	shell, err := os.ReadFile("/bin/bash")
	if err != nil {
		t.Fatal(err)
	}
	for _, restarted := range []bool{false, true} {
		t.Run(fmt.Sprintf("restarted %v", restarted), func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			fakeBin := filepath.Join(tmpDir, "bin")
			if err := os.MkdirAll(fakeBin, 0o755); err != nil {
				t.Fatal(err)
			}
			fixture := setupESBinaryDeploymentFixture(t, tmpDir)
			setupFakeESBinaryDeploymentCommands(t, fakeBin, fixture)
			fixture.ProcRoot = ""

			// The process starts from the live path, which holds a shell. The
			// payload is that same shell when ES counts as restarted onto it.
			testutil.WriteExecutable(t, fixture.LiveESBinaryPath, shell, 0o755)
			if restarted {
				testutil.WriteExecutable(t, filepath.Join(fixture.PayloadDir, "es"), shell, 0o755)
			}
			main := exec.Command(fixture.LiveESBinaryPath, "-c", `exec 7<"$1" && read -r _`, "es", fixture.stateDatabase())
			main.Dir = tmpDir
			stdin, err := main.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := main.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				stdin.Close()
				main.Wait()
			})
			if err := os.Remove(fixture.LiveESBinaryPath); err != nil {
				t.Fatal(err)
			}
			putESBinaryDeploymentPayloadInPlace(t, fixture)

			summaryPath := filepath.Join(tmpDir, "apply-summary.json")
			output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(fakeBin,
				"REMOTE_ALPHA_TEST_BACKUP_ROOT="+filepath.Join(tmpDir, "backup-root"),
				"REMOTE_ALPHA_TEST_SYSTEMCTL_MAIN_PID="+strconv.Itoa(main.Process.Pid)),
				esBinaryDeploymentExpectedSliceShell(fixture)+fmt.Sprintf("remote_alpha_deploy_es_binaries_main --apply --summary-path %q\n", summaryPath))
			var want []string
			if !restarted {
				want = []string{"running_es_binary: " + esBinaryRunsAnotherBinary}
			}
			if got := esBinaryDeploymentBlockers(t, readJSONFile(t, summaryPath)); (err == nil) != restarted || !slices.Equal(got, want) {
				t.Fatalf("apply: %v, blockers %q, want %q\n%s", err, got, want, output)
			}
		})
	}
}
