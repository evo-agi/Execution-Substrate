package scripts_test

// The staging cleanup record says whether the host cleanup really removed
// every folder the run had to remove, in both sudo modes and after a
// success, a failed deployment, a failure before anything was copied and a
// failure after the copy. A failed removal still tries the other folders,
// names the folder left behind on stderr and leaves the script's exit code
// as the deployment or failed step gave it.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

const cleanupRecordLeftPrefix = "remote alpha ES binary deployment: cleanup left "
const cleanupRecordUnknownPrefix = "remote alpha ES binary deployment: cleanup cannot tell whether "
const cleanupRecordCouldNotRunPrefix = "remote alpha ES binary deployment: cleanup could not run; these folders may be left on "

type cleanupRecordScenario struct {
	name          string
	blocked       bool
	checkExit     int
	uploadTreeBad bool
	installFails  bool
	failFolder    string
	wantExit      int
}

func writeCleanupRecordFakeRM(t *testing.T, dir, logPath string) {
	t.Helper()
	script := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
log_path=%q
fail_on="${FAKE_REMOTE_RM_FAIL_ON:-}"
fail_after="${FAKE_REMOTE_RM_FAIL_ON_AFTER:-}"
original=("$@")
targets=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --)
      shift
      while [[ $# -gt 0 ]]; do
        targets+=("$1")
        shift
      done
      ;;
    -*)
      shift
      ;;
    *)
      targets+=("$1")
      shift
      ;;
  esac
done
for target in "${targets[@]}"; do
  display="$target"
  if [[ -n "${FAKE_REMOTE_ROOT:-}" && "${display}" == "${FAKE_REMOTE_ROOT}"* ]]; then
    display="${display#${FAKE_REMOTE_ROOT}}"
  fi
  case "${display}" in
    /tmp/execution-substrate-es-binary-deployment-*|/var/tmp/execution-substrate-remote-alpha/helper-staging/*)
      printf '%%s\n' "${display}" >> "${log_path}"
      ;;
  esac
  if [[ -n "${fail_on}" && "${display}" == "${fail_on}" && ( -e "${target}" || -L "${target}" ) ]]; then
    fail_this=1
    if [[ -n "${fail_after}" ]]; then
      calls=$(grep -c -x -F -- "${display}" "${log_path}" 2>/dev/null || true)
      if [[ "${calls}" -lt "${fail_after}" ]]; then
        fail_this=0
      fi
    fi
    if [[ "${fail_this}" == "1" ]]; then
      printf 'simulated rm failure for %%s\n' "${display}" >&2
      exit 1
    fi
  fi
done
exec /bin/rm "${original[@]}"
`, logPath)
	writeExecutable(t, dir, "rm", script)
}

func cleanupRecordCheckOnlyReport(blocked bool) map[string]any {
	report := goodESBinaryDeploymentStageCheckOnlyReport()
	if blocked {
		report["overall_classification"] = "blocker"
		report["blockers"] = []any{
			map[string]any{
				"scope":   "es_service_posture",
				"summary": "the test makes the deployment check report a blocker",
			},
		}
	}
	return report
}

func cleanupRecordLeftLines(stderr string) []string {
	return cleanupRecordLines(stderr, cleanupRecordLeftPrefix)
}

func cleanupRecordLines(stderr, prefix string) []string {
	var lines []string
	for _, line := range strings.Split(stderr, "\n") {
		if strings.HasPrefix(line, prefix) {
			lines = append(lines, line)
		}
	}
	return lines
}

func cleanupRecordExitCode(t *testing.T, err error) int {
	t.Helper()
	if err == nil {
		return 0
	}
	exitErr, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("stage did not exit with a status: %v", err)
	}
	return exitErr.ExitCode()
}

func cleanupRecordStageShellBody(uploadTreeOverride, operation, runID, modeFlag, outputDir string) string {
	return fmt.Sprintf(`
remote_alpha_deploy_es_binaries_stage_run_remote_batch_with_tty() {
  local script=$1
  shift
  remote_alpha_deploy_es_binaries_stage_run_remote_batch "${script}" "$@"
}
remote_alpha_deploy_es_binaries_stage_make_local_payload_tree() {
  local payload_dir=$1
%s  mkdir -p "$payload_dir"
  for name in es es-runtime-support esconfigcheck agsconfigcheck egsconfigcheck; do
    printf '%%s\n' "$name" > "$payload_dir/$name"
    chmod 0755 "$payload_dir/$name"
  done
  printf '{}\n' > "$payload_dir/build-provenance.json"
}
%sremote_alpha_deploy_es_binaries_stage_main --ssh-target ds@m75q-test --run-id %s%s%s --output-dir %q
`, esBinaryStageFakeScripts, uploadTreeOverride, runID, operation, modeFlag, outputDir)
}

func TestRemoteAlphaDeployESBinariesCleanupRecord(t *testing.T) {
	t.Parallel()
	scenarios := []cleanupRecordScenario{
		{
			name:       "success",
			failFolder: "artifact",
			wantExit:   0,
		},
		{
			name:       "failed deployment",
			blocked:    true,
			checkExit:  1,
			failFolder: "staging",
			wantExit:   1,
		},
		{
			name:          "failure before anything was copied",
			uploadTreeBad: true,
			failFolder:    "upload",
			wantExit:      1,
		},
		{
			name:         "failure after the copy",
			installFails: true,
			failFolder:   "upload",
			wantExit:     1,
		},
	}
	for _, mode := range []string{"noninteractive", "interactive"} {
		for _, scenario := range scenarios {
			for _, leavesFolder := range []bool{false, true} {
				mode := mode
				scenario := scenario
				leavesFolder := leavesFolder
				outcome := "cleanup works"
				if leavesFolder {
					outcome = "cleanup leaves a folder behind"
				}
				t.Run(mode+"/"+scenario.name+"/"+outcome, func(t *testing.T) {
					t.Parallel()
					runCleanupRecordRow(t, mode, scenario, leavesFolder)
				})
			}
		}
	}
}

// An artifact folder kept on purpose because it may hold an apply summary
// that could not be fetched is not a failed cleanup: the other folders are
// gone, remote_cleanup_completed is true and transient_staging_removed is
// false, as it was.
func TestRemoteAlphaDeployESBinariesCleanupRecordKeepsArtifactForUnfetchedSummary(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"noninteractive", "interactive"} {
		mode := mode
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			runID := "cleanup-kept-summary-" + mode
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, cleanupRecordCheckOnlyReport(false))
			writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			rmLogPath := filepath.Join(tmpDir, "rm.log")
			writeCleanupRecordFakeRM(t, h.remoteBin, rmLogPath)
			modeFlag := ""
			if mode == "interactive" {
				modeFlag = " --interactive-sudo"
			}
			outputDir := filepath.Join(tmpDir, "output")
			artifactRoot := "/tmp/execution-substrate-es-binary-deployment-artifacts-" + runID
			summaryPath := artifactRoot + "/es-binary-deployment-summary.json"
			env := h.env("FAKE_SCP_FETCH_FAIL_ON=" + filepath.Base(summaryPath))
			shellBody := cleanupRecordStageShellBody("", " --apply", runID, modeFlag, outputDir)
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, env, shellBody)
			if got := cleanupRecordExitCode(t, err); got != 1 {
				t.Fatalf("exit status is %d, want 1\nstdout=%s\nstderr=%s", got, stdout, stderr)
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			if record["remote_cleanup_completed"] != true {
				t.Fatalf("remote_cleanup_completed is %v, want true", record["remote_cleanup_completed"])
			}
			if record["transient_staging_removed"] != false {
				t.Fatalf("transient_staging_removed is %v, want false", record["transient_staging_removed"])
			}
			if leftLines := cleanupRecordLeftLines(string(stderr)); len(leftLines) != 0 {
				t.Fatalf("a kept artifact folder was reported as left behind: %q", leftLines)
			}
			if !strings.Contains(string(stderr), "it stays on the host at "+summaryPath+": copy it from there") {
				t.Fatalf("the operator is not told where the kept summary is:\n%s", stderr)
			}
			if _, statErr := os.Stat(fakeRemotePath(h.remoteRoot, summaryPath)); statErr != nil {
				t.Fatalf("the kept summary is gone: %v", statErr)
			}
			for _, gone := range []string{
				"/tmp/execution-substrate-es-binary-deployment-upload-" + runID,
				remoteAlphaESBinaryDeploymentStageDefaultStagingRoot + "/" + runID,
			} {
				if _, statErr := os.Stat(fakeRemotePath(h.remoteRoot, gone)); !os.IsNotExist(statErr) {
					t.Fatalf("%s is still on the host: %v", gone, statErr)
				}
			}
		})
	}
}

// When the cleanup batch cannot run, a second stderr line names the host
// and the folders that may be left, in both sudo modes, on the way out and
// in the visible interactive cleanup.
func TestRemoteAlphaDeployESBinariesCleanupRecordWhenCleanupBatchFails(t *testing.T) {
	t.Parallel()
	const sshFailure = "simulated ssh failure: connection closed"
	for _, tc := range []struct {
		name             string
		mode             string
		uploadTreeBad    bool
		keepArtifact     bool
		sshFailOn        string
		wantExit         int
		wantWrapperError bool
	}{
		{
			name:      "noninteractive cleanup fails on the way out",
			mode:      "noninteractive",
			sshFailOn: "artifact_root=$3",
			wantExit:  0,
		},
		{
			name:             "interactive cleanup fails in visible cleanup",
			mode:             "interactive",
			sshFailOn:        "The interactive batch removes the root-owned staging folder itself",
			wantExit:         1,
			wantWrapperError: true,
		},
		{
			name:             "interactive cleanup fails on the way out",
			mode:             "interactive",
			uploadTreeBad:    true,
			sshFailOn:        "The interactive batch removes the root-owned staging folder itself",
			wantExit:         1,
			wantWrapperError: true,
		},
		{
			name:             "interactive cleanup fails on the way out with a kept artifact root",
			mode:             "interactive",
			keepArtifact:     true,
			sshFailOn:        "The interactive batch removes the root-owned staging folder itself",
			wantExit:         1,
			wantWrapperError: true,
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			runID := strings.NewReplacer(" ", "-", "_", "-").Replace("cleanup-cannot-run-" + tc.name)
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, cleanupRecordCheckOnlyReport(false))
			writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			outputDir := filepath.Join(tmpDir, "output")
			stagingRoot := remoteAlphaESBinaryDeploymentStageDefaultStagingRoot + "/" + runID
			uploadRoot := "/tmp/execution-substrate-es-binary-deployment-upload-" + runID
			artifactRoot := "/tmp/execution-substrate-es-binary-deployment-artifacts-" + runID
			modeFlag := ""
			if tc.mode == "interactive" {
				modeFlag = " --interactive-sudo"
			}
			uploadTreeOverride := ""
			if tc.uploadTreeBad {
				uploadTreeOverride = "remote_alpha_deploy_es_binaries_stage_upload_remote_tree() { return 1; }\n"
			}
			envArgs := []string{"FAKE_SSH_FAIL_ON_SCRIPT=" + tc.sshFailOn}
			if tc.keepArtifact {
				envArgs = append(envArgs, "FAKE_SCP_FETCH_FAIL_ON=es-binary-deployment-summary.json")
			}
			env := h.env(envArgs...)
			shellBody := cleanupRecordStageShellBody(uploadTreeOverride, " --apply", runID, modeFlag, outputDir)
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, env, shellBody)
			if got := cleanupRecordExitCode(t, err); got != tc.wantExit {
				t.Fatalf("exit status is %d, want %d\nstdout=%s\nstderr=%s", got, tc.wantExit, stdout, stderr)
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			if record["remote_cleanup_completed"] != false || record["transient_staging_removed"] != false {
				t.Fatalf("remote_cleanup_completed=%v transient_staging_removed=%v, want false and false",
					record["remote_cleanup_completed"], record["transient_staging_removed"])
			}
			if record["wrapper_tooling_error"] != tc.wantWrapperError {
				t.Fatalf("wrapper_tooling_error is %v, want %v", record["wrapper_tooling_error"], tc.wantWrapperError)
			}
			if !strings.Contains(string(stderr), sshFailure) {
				t.Fatalf("the wrapper did not show why the cleanup batch failed:\n%s", stderr)
			}
			wantPaths := stagingRoot + ", " + uploadRoot
			if !tc.keepArtifact {
				wantPaths += ", " + artifactRoot
			}
			wantLine := cleanupRecordCouldNotRunPrefix + "ds@m75q-test: " + wantPaths
			lines := cleanupRecordLines(string(stderr), cleanupRecordCouldNotRunPrefix)
			if len(lines) != 1 || lines[0] != wantLine {
				t.Fatalf("cleanup named %q on stderr, want one line %q\nstderr=%s", lines, wantLine, stderr)
			}
		})
	}
}

// The parent of the root-owned staging folder can be closed to the SSH
// user. The user-owned parent is made mode 0000 to stand in for another
// owner's 0700, and the stand-in sudo opens it to 0700 around its command
// and closes it again.
func TestRemoteAlphaDeployESBinariesCleanupRecordStagingParentClosed(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"noninteractive", "interactive"} {
		mode := mode
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			runID := "cleanup-closed-parent-" + mode
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, cleanupRecordCheckOnlyReport(false))
			writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			rmLogPath := filepath.Join(tmpDir, "rm.log")
			writeCleanupRecordFakeRM(t, h.remoteBin, rmLogPath)
			stagingParent := remoteAlphaESBinaryDeploymentStageDefaultStagingRoot
			hostParent := fakeRemotePath(h.remoteRoot, stagingParent)
			if err := os.MkdirAll(filepath.Dir(hostParent), 0o755); err != nil {
				t.Fatalf("mkdir staging parent parent: %v", err)
			}
			if err := os.Mkdir(hostParent, 0o755); err != nil {
				t.Fatalf("mkdir staging parent: %v", err)
			}
			if err := os.Chmod(hostParent, 0o000); err != nil {
				t.Fatalf("close staging parent: %v", err)
			}
			t.Cleanup(func() { _ = os.Chmod(hostParent, 0o755) })
			modeFlag := ""
			if mode == "interactive" {
				modeFlag = " --interactive-sudo"
			}
			outputDir := filepath.Join(tmpDir, "output")
			stagingRoot := stagingParent + "/" + runID
			uploadRoot := "/tmp/execution-substrate-es-binary-deployment-upload-" + runID
			artifactRoot := "/tmp/execution-substrate-es-binary-deployment-artifacts-" + runID
			env := h.env(
				"FAKE_REMOTE_RM_FAIL_ON="+stagingRoot,
				"FAKE_REMOTE_SUDO_OPEN_DIR="+stagingParent,
			)
			shellBody := cleanupRecordStageShellBody("", " --check-only", runID, modeFlag, outputDir)
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, env, shellBody)
			if got := cleanupRecordExitCode(t, err); got != 0 {
				t.Fatalf("exit status is %d, want 0\nstdout=%s\nstderr=%s", got, stdout, stderr)
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			if record["remote_cleanup_completed"] != false || record["transient_staging_removed"] != false {
				t.Fatalf("remote_cleanup_completed=%v transient_staging_removed=%v, want false and false",
					record["remote_cleanup_completed"], record["transient_staging_removed"])
			}
			if mode == "noninteractive" {
				wantLine := cleanupRecordLeftPrefix + stagingRoot + " on ds@m75q-test"
				leftLines := cleanupRecordLeftLines(string(stderr))
				if len(leftLines) != 1 || leftLines[0] != wantLine {
					t.Fatalf("cleanup named %q on stderr, want one line %q\nstderr=%s", leftLines, wantLine, stderr)
				}
				if unknown := cleanupRecordLines(string(stderr), cleanupRecordUnknownPrefix); len(unknown) != 0 {
					t.Fatalf("cleanup reported an unknown staging state: %q", unknown)
				}
			} else {
				wantLine := cleanupRecordLeftPrefix + stagingRoot + " on ds@m75q-test"
				left := cleanupRecordLeftLines(string(stderr))
				if len(left) != 1 || left[0] != wantLine {
					t.Fatalf("cleanup named %q on stderr, want one line %q\nstderr=%s", left, wantLine, stderr)
				}
				if unknown := cleanupRecordLines(string(stderr), cleanupRecordUnknownPrefix); len(unknown) != 0 {
					t.Fatalf("cleanup reported an unknown staging state instead of the batch's answer: %q", unknown)
				}
			}
			if err := os.Chmod(hostParent, 0o755); err != nil {
				t.Fatalf("open staging parent: %v", err)
			}
			if _, statErr := os.Stat(fakeRemotePath(h.remoteRoot, stagingRoot)); statErr != nil {
				t.Fatalf("the staging folder was not left on the host: %v", statErr)
			}
			for _, gone := range []string{uploadRoot, artifactRoot} {
				if _, statErr := os.Stat(fakeRemotePath(h.remoteRoot, gone)); !os.IsNotExist(statErr) {
					t.Fatalf("%s is still on the host: %v", gone, statErr)
				}
			}
		})
	}
}

// When the parent of the staging folder does not exist, the staging
// folder is gone and the cleanup is complete.
func TestRemoteAlphaDeployESBinariesCleanupRecordStagingParentMissing(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"noninteractive", "interactive"} {
		mode := mode
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			runID := "cleanup-missing-parent-" + mode
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, cleanupRecordCheckOnlyReport(false))
			writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			stagingParent := remoteAlphaESBinaryDeploymentStageDefaultStagingRoot
			hostParent := fakeRemotePath(h.remoteRoot, stagingParent)
			if _, statErr := os.Stat(hostParent); !os.IsNotExist(statErr) {
				t.Fatalf("the staging parent already exists: %v", statErr)
			}
			modeFlag := ""
			if mode == "interactive" {
				modeFlag = " --interactive-sudo"
			}
			outputDir := filepath.Join(tmpDir, "output")
			stagingRoot := stagingParent + "/" + runID
			uploadRoot := "/tmp/execution-substrate-es-binary-deployment-upload-" + runID
			artifactRoot := "/tmp/execution-substrate-es-binary-deployment-artifacts-" + runID
			uploadTreeOverride := "remote_alpha_deploy_es_binaries_stage_upload_remote_tree() { return 1; }\n"
			shellBody := cleanupRecordStageShellBody(uploadTreeOverride, " --apply", runID, modeFlag, outputDir)
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, h.env(), shellBody)
			if got := cleanupRecordExitCode(t, err); got != 1 {
				t.Fatalf("exit status is %d, want 1\nstdout=%s\nstderr=%s", got, stdout, stderr)
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			wantRemoved := mode == "noninteractive"
			if record["remote_cleanup_completed"] != true || record["transient_staging_removed"] != wantRemoved {
				t.Fatalf("remote_cleanup_completed=%v transient_staging_removed=%v, want true and %v",
					record["remote_cleanup_completed"], record["transient_staging_removed"], wantRemoved)
			}
			for _, prefix := range []string{
				cleanupRecordLeftPrefix,
				cleanupRecordUnknownPrefix,
				cleanupRecordCouldNotRunPrefix,
			} {
				if lines := cleanupRecordLines(string(stderr), prefix); len(lines) != 0 {
					t.Fatalf("cleanup reported %q on stderr:\n%s", lines, stderr)
				}
			}
			for _, gone := range []string{uploadRoot, artifactRoot, stagingRoot} {
				if _, statErr := os.Stat(fakeRemotePath(h.remoteRoot, gone)); !os.IsNotExist(statErr) {
					t.Fatalf("%s is still on the host: %v", gone, statErr)
				}
			}
			if mode == "interactive" {
				if _, statErr := os.Stat(hostParent); !os.IsNotExist(statErr) {
					t.Fatalf("the missing staging parent was created: %v", statErr)
				}
			}
		})
	}
}

// A noninteractive staging-folder check that cannot run (sudo refuses with
// its own message and status 1) is "cannot tell", not "gone", and is not
// reported as a folder left behind.
func TestRemoteAlphaDeployESBinariesCleanupRecordSudoRefusedInCleanup(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name               string
		refuseAll          bool
		wantStagingPresent bool
	}{
		{
			name:               "sudo refuses everything in cleanup",
			refuseAll:          true,
			wantStagingPresent: true,
		},
		{
			name:               "sudo refuses only the check",
			refuseAll:          false,
			wantStagingPresent: false,
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			runID := strings.NewReplacer(" ", "-", "_", "-").Replace("cleanup-sudo-refused-" + tc.name)
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, cleanupRecordCheckOnlyReport(false))
			writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			rmLogPath := filepath.Join(tmpDir, "rm.log")
			writeCleanupRecordFakeRM(t, h.remoteBin, rmLogPath)
			outputDir := filepath.Join(tmpDir, "output")
			stagingRoot := remoteAlphaESBinaryDeploymentStageDefaultStagingRoot + "/" + runID
			uploadRoot := "/tmp/execution-substrate-es-binary-deployment-upload-" + runID
			artifactRoot := "/tmp/execution-substrate-es-binary-deployment-artifacts-" + runID
			envArgs := []string{}
			if tc.refuseAll {
				envArgs = append(envArgs, "FAKE_SSH_REFUSE_SUDO_ON_SCRIPT=artifact_root=$3")
			} else {
				envArgs = append(envArgs, "FAKE_REMOTE_SUDO_REFUSE_ON=remote-alpha-cleanup")
			}
			shellBody := cleanupRecordStageShellBody("", " --check-only", runID, "", outputDir)
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, h.env(envArgs...), shellBody)
			if got := cleanupRecordExitCode(t, err); got != 0 {
				t.Fatalf("exit status is %d, want 0\nstdout=%s\nstderr=%s", got, stdout, stderr)
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			if record["remote_cleanup_completed"] != false || record["transient_staging_removed"] != false {
				t.Fatalf("remote_cleanup_completed=%v transient_staging_removed=%v, want false and false",
					record["remote_cleanup_completed"], record["transient_staging_removed"])
			}
			if !strings.Contains(string(stderr), "sudo: a password is required") {
				t.Fatalf("the wrapper did not show sudo's refusal:\n%s", stderr)
			}
			wantLine := cleanupRecordUnknownPrefix + stagingRoot + " is gone on ds@m75q-test"
			unknown := cleanupRecordLines(string(stderr), cleanupRecordUnknownPrefix)
			if len(unknown) != 1 || unknown[0] != wantLine {
				t.Fatalf("cleanup named %q on stderr, want one line %q\nstderr=%s", unknown, wantLine, stderr)
			}
			if left := cleanupRecordLeftLines(string(stderr)); len(left) != 0 {
				t.Fatalf("cleanup reported a folder left behind instead of unknown: %q", left)
			}
			if lines := cleanupRecordLines(string(stderr), cleanupRecordCouldNotRunPrefix); len(lines) != 0 {
				t.Fatalf("cleanup reported that it could not run: %q", lines)
			}
			_, stagingErr := os.Stat(fakeRemotePath(h.remoteRoot, stagingRoot))
			if stagingPresent := stagingErr == nil; stagingPresent != tc.wantStagingPresent {
				t.Fatalf("staging folder present is %v, want %v (stat: %v)", stagingPresent, tc.wantStagingPresent, stagingErr)
			}
			for _, gone := range []string{uploadRoot, artifactRoot} {
				if _, statErr := os.Stat(fakeRemotePath(h.remoteRoot, gone)); !os.IsNotExist(statErr) {
					t.Fatalf("%s is still on the host: %v", gone, statErr)
				}
			}
		})
	}
}

// A failed deployment with --keep-staging-on-failure keeps the staging
// folder on the host and prints no cleanup line; the fields keep their
// start-commit values.
func TestRemoteAlphaDeployESBinariesCleanupRecordKeepsStagingOnFailure(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"noninteractive", "interactive"} {
		mode := mode
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			runID := "cleanup-keep-staging-" + mode
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, cleanupRecordCheckOnlyReport(false))
			writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			rmLogPath := filepath.Join(tmpDir, "rm.log")
			writeCleanupRecordFakeRM(t, h.remoteBin, rmLogPath)
			outputDir := filepath.Join(tmpDir, "output")
			stagingRoot := remoteAlphaESBinaryDeploymentStageDefaultStagingRoot + "/" + runID
			modeFlag := " --keep-staging-on-failure"
			envArgs := []string{"FAKE_SCP_FETCH_FAIL_ON=es-binary-deployment-summary.json"}
			if mode == "interactive" {
				modeFlag = " --interactive-sudo --keep-staging-on-failure"
				envArgs = append(envArgs,
					"FAKE_REMOTE_RM_FAIL_ON="+stagingRoot,
					"FAKE_REMOTE_RM_FAIL_ON_AFTER=4",
				)
			}
			shellBody := cleanupRecordStageShellBody("", " --apply", runID, modeFlag, outputDir)
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, h.env(envArgs...), shellBody)
			if got := cleanupRecordExitCode(t, err); got != 1 {
				t.Fatalf("exit status is %d, want 1\nstdout=%s\nstderr=%s", got, stdout, stderr)
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			if record["remote_cleanup_completed"] != false || record["transient_staging_removed"] != false {
				t.Fatalf("remote_cleanup_completed=%v transient_staging_removed=%v, want false and false",
					record["remote_cleanup_completed"], record["transient_staging_removed"])
			}
			for _, prefix := range []string{
				cleanupRecordLeftPrefix,
				cleanupRecordUnknownPrefix,
				cleanupRecordCouldNotRunPrefix,
			} {
				if lines := cleanupRecordLines(string(stderr), prefix); len(lines) != 0 {
					t.Fatalf("cleanup printed %q with --keep-staging-on-failure:\nstdout=%s\nstderr=%s", lines, stdout, stderr)
				}
			}
			if _, statErr := os.Stat(fakeRemotePath(h.remoteRoot, stagingRoot)); statErr != nil {
				t.Fatalf("the staging folder is gone although --keep-staging-on-failure was given: %v", statErr)
			}
		})
	}
}

// With no folder to name, the cleanup-could-not-run line prints nothing.
func TestRemoteAlphaDeployESBinariesCleanupRecordCleanupCouldNotRunWithNoFolders(t *testing.T) {
	t.Parallel()
	output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(t.TempDir()), `
remote_alpha_deploy_es_binaries_stage_note_cleanup_could_not_run
`)
	if err != nil || len(output) != 0 {
		t.Fatalf("cleanup-could-not-run with no folders printed %q (%v), want nothing", output, err)
	}
}

// When the local payload fails before any folder is copied to the host,
// there is nothing to remove there, and the cleanup is complete.
func TestRemoteAlphaDeployESBinariesCleanupRecordWithNothingCopied(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"noninteractive", "interactive"} {
		mode := mode
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			runID := "cleanup-nothing-copied-" + mode
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t,
				filepath.Join(tmpDir, "unused-check.json"),
				filepath.Join(tmpDir, "unused-summary.json"),
			)
			rmLogPath := filepath.Join(tmpDir, "rm.log")
			writeCleanupRecordFakeRM(t, h.remoteBin, rmLogPath)
			modeFlag := ""
			wantRemoved := true
			if mode == "interactive" {
				modeFlag = " --interactive-sudo"
				wantRemoved = false
			}
			outputDir := filepath.Join(tmpDir, "output")
			shellBody := fmt.Sprintf(`
remote_alpha_deploy_es_binaries_stage_run_remote_batch_with_tty() {
  local script=$1
  shift
  remote_alpha_deploy_es_binaries_stage_run_remote_batch "${script}" "$@"
}
remote_alpha_deploy_es_binaries_stage_make_local_payload_tree() { return 1; }
remote_alpha_deploy_es_binaries_stage_main --ssh-target ds@m75q-test --run-id %s --apply%s --output-dir %q
`, runID, modeFlag, outputDir)
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, h.env(), shellBody)
			if got := cleanupRecordExitCode(t, err); got != 1 {
				t.Fatalf("exit status is %d, want 1\nstdout=%s\nstderr=%s", got, stdout, stderr)
			}
			if len(stderr) != 0 {
				t.Fatalf("stderr is %q, want it empty", stderr)
			}
			if got := readIfExists(rmLogPath); got != "<missing>" {
				t.Fatalf("rm ran when nothing was copied: %q", got)
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			if record["remote_cleanup_completed"] != true {
				t.Fatalf("remote_cleanup_completed is %v, want true", record["remote_cleanup_completed"])
			}
			if record["transient_staging_removed"] != wantRemoved {
				t.Fatalf("transient_staging_removed is %v, want %v", record["transient_staging_removed"], wantRemoved)
			}
		})
	}
}

// A run that stops at the noninteractive sudo check made no folder on the
// host: both cleanup fields are true, no cleanup batch runs and stderr has no
// cleanup line.
func TestRemoteAlphaDeployESBinariesCleanupRecordStopsBeforeAnyHostFolder(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		env        []string
		wantStderr string
	}{
		{
			name:       "sudo refuses the check",
			env:        []string{"FAKE_REMOTE_SUDO_PREFLIGHT_EXIT=1"},
			wantStderr: "",
		},
		{
			name:       "ssh ends with 255 at the check",
			env:        []string{"FAKE_SSH_FAIL_ON_SCRIPT=sudo -n true"},
			wantStderr: "simulated ssh failure: connection closed\n",
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			runID := strings.NewReplacer(" ", "-", "_", "-").Replace("cleanup-before-folders-" + tc.name)
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, cleanupRecordCheckOnlyReport(false))
			writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			outputDir := filepath.Join(tmpDir, "output")
			shellBody := cleanupRecordStageShellBody("", " --check-only", runID, "", outputDir)
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, h.env(tc.env...), shellBody)
			if got := cleanupRecordExitCode(t, err); got != 1 {
				t.Fatalf("exit status is %d, want 1\nstdout=%s\nstderr=%s", got, stdout, stderr)
			}
			if string(stderr) != tc.wantStderr {
				t.Fatalf("stderr is %q, want %q", stderr, tc.wantStderr)
			}
			if count := runRecordCallCount(h.sshLogPath); count != 1 {
				t.Fatalf("ssh was called %d times, want 1, the sudo check alone\nstderr=%s", count, stderr)
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			if record["remote_cleanup_completed"] != true || record["transient_staging_removed"] != true {
				t.Fatalf("remote_cleanup_completed=%v transient_staging_removed=%v, want true and true",
					record["remote_cleanup_completed"], record["transient_staging_removed"])
			}
			stagingRoot := remoteAlphaESBinaryDeploymentStageDefaultStagingRoot + "/" + runID
			if record["remote_staged_path"] != stagingRoot {
				t.Fatalf("remote_staged_path is %v, want %s", record["remote_staged_path"], stagingRoot)
			}
			if record["staging_occurred"] != false || record["checker_ran"] != false || record["apply_ran"] != false {
				t.Fatalf("the run says it staged, checked or applied: %v", record)
			}
			for _, path := range []string{
				"/tmp/execution-substrate-es-binary-deployment-upload-" + runID,
				"/tmp/execution-substrate-es-binary-deployment-artifacts-" + runID,
				stagingRoot,
			} {
				if _, statErr := os.Stat(fakeRemotePath(h.remoteRoot, path)); !os.IsNotExist(statErr) {
					t.Fatalf("%s exists on the host: %v", path, statErr)
				}
			}
		})
	}
}

// A noninteractive apply whose ssh ended with 128 or more may still run on
// the host: the cleanup keeps root's staging folder, says so once, removes
// the upload folder, and records both fields false.
func TestRemoteAlphaDeployESBinariesCleanupRecordApplyConnectionBreakKeepsStaging(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name           string
		applyExit      string
		wantStaging    bool
		wantCleanup    bool
		wantTransient  bool
		wantKeptFolder bool
	}{
		{"apply fails before a connection break", "127", false, true, true, false},
		{"ssh ends with 128 during apply", "128", true, false, false, true},
		{"a signal ends ssh during apply", "137", true, false, false, true},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			runID := strings.NewReplacer(" ", "-", "_", "-").Replace("apply-break-" + tc.name)
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, cleanupRecordCheckOnlyReport(false))
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, filepath.Join(tmpDir, "missing-summary.json"))
			outputDir := filepath.Join(tmpDir, "output")
			shellBody := cleanupRecordStageShellBody("", " --apply", runID, "", outputDir)
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, h.env("FAKE_REMOTE_APPLY_EXIT="+tc.applyExit), shellBody)
			if got := cleanupRecordExitCode(t, err); got != 1 {
				t.Fatalf("exit status is %d, want 1\nstdout=%s\nstderr=%s", got, stdout, stderr)
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			if record["remote_cleanup_completed"] != tc.wantCleanup || record["transient_staging_removed"] != tc.wantTransient {
				t.Fatalf("remote_cleanup_completed=%v transient_staging_removed=%v, want %v and %v",
					record["remote_cleanup_completed"], record["transient_staging_removed"], tc.wantCleanup, tc.wantTransient)
			}
			stagingRoot := remoteAlphaESBinaryDeploymentStageDefaultStagingRoot + "/" + runID
			if _, statErr := os.Stat(fakeRemotePath(h.remoteRoot, stagingRoot)); (statErr == nil) != tc.wantStaging {
				t.Fatalf("the staging folder is present %v (stat: %v), want %v", statErr == nil, statErr, tc.wantStaging)
			}
			uploadRoot := "/tmp/execution-substrate-es-binary-deployment-upload-" + runID
			if _, statErr := os.Stat(fakeRemotePath(h.remoteRoot, uploadRoot)); !os.IsNotExist(statErr) {
				t.Fatalf("the upload folder %s is still on the host: %v", uploadRoot, statErr)
			}
			artifactRoot := "/tmp/execution-substrate-es-binary-deployment-artifacts-" + runID
			if _, statErr := os.Stat(fakeRemotePath(h.remoteRoot, artifactRoot)); (statErr == nil) != tc.wantKeptFolder {
				t.Fatalf("the artifact folder is present %v (stat: %v), want %v", statErr == nil, statErr, tc.wantKeptFolder)
			}
			wantLine := "remote alpha ES binary deployment: cleanup left " + stagingRoot +
				" on ds@m75q-test because apply may still run\n"
			leftLines := cleanupRecordLeftLines(string(stderr))
			if tc.wantStaging {
				if len(leftLines) != 1 || leftLines[0] != strings.TrimSuffix(wantLine, "\n") {
					t.Fatalf("cleanup named %q on stderr, want one line %q", leftLines, wantLine)
				}
			} else if len(leftLines) != 0 {
				t.Fatalf("cleanup named a folder left behind: %q\nstderr=%s", leftLines, stderr)
			}
			if unknown := cleanupRecordLines(string(stderr), cleanupRecordUnknownPrefix); len(unknown) != 0 {
				t.Fatalf("cleanup said it could not tell: %q\nstderr=%s", unknown, stderr)
			}
		})
	}
}

// A signal that ends the script while apply runs on the host leaves no exit
// status of apply. The cleanup on the way out keeps root's staging folder and
// says so, both fields are false, and apply can still end and write its
// summary.
func TestRemoteAlphaDeployESBinariesCleanupRecordScriptStoppedDuringApply(t *testing.T) {
	t.Parallel()
	for _, stop := range []struct {
		name   string
		signal syscall.Signal
	}{
		{"terminated", syscall.SIGTERM},
		{"terminal closed", syscall.SIGHUP},
	} {
		t.Run(stop.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			runID := strings.ReplaceAll("stopped-during-apply-"+stop.name, " ", "-")
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, cleanupRecordCheckOnlyReport(false))
			writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			outputDir := filepath.Join(tmpDir, "output")
			stagingRoot := remoteAlphaESBinaryDeploymentStageDefaultStagingRoot + "/" + runID
			uploadRoot := "/tmp/execution-substrate-es-binary-deployment-upload-" + runID
			artifactRoot := "/tmp/execution-substrate-es-binary-deployment-artifacts-" + runID
			releasePath := filepath.Join(tmpDir, "apply-may-end")
			helperPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_deploy_es_binaries.sh")
			shellBody := cleanupRecordStageShellBody("", " --apply", runID, "", outputDir)
			cmd := exec.Command("/bin/bash", "-c", fmt.Sprintf("set -euo pipefail\nsource %q\n%s\n", helperPath, shellBody))
			cmd.Dir = executionSubstrateRepoRoot
			cmd.Env = h.env("FAKE_REMOTE_APPLY_WAITS_FOR=" + releasePath)
			// A file, not a buffer: apply holds stderr open after the script ended.
			stderrPath := filepath.Join(tmpDir, "stderr")
			stderrFile, err := os.Create(stderrPath)
			if err != nil {
				t.Fatal(err)
			}
			defer stderrFile.Close()
			cmd.Stderr = stderrFile
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			ended := make(chan error, 1)
			go func() { ended <- cmd.Wait() }()
			summaryPath := fakeRemotePath(h.remoteRoot, artifactRoot+"/es-binary-deployment-summary.json")
			applyStarted := func() bool { return strings.Contains(readIfExists(h.helperLogPath), "apply\t") }
			applyEnded := func() bool { return strings.HasSuffix(readIfExists(summaryPath), "}\n") }
			defer func() {
				_ = cmd.Process.Kill()
				if err := os.WriteFile(releasePath, nil, 0o600); err != nil {
					t.Error(err)
				}
				if applyStarted() && !cleanupRecordWaitFor(applyEnded) {
					t.Errorf("apply did not end with its summary at %s", summaryPath)
				}
			}()
			if !cleanupRecordWaitFor(applyStarted) {
				t.Fatalf("apply did not start\nstderr=%s", readIfExists(stderrPath))
			}
			if err := cmd.Process.Signal(stop.signal); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-ended:
				if err == nil {
					t.Fatalf("the stopped script ended with 0\nstderr=%s", readIfExists(stderrPath))
				}
			case <-time.After(cleanupRecordWaitLimit):
				t.Fatalf("the script did not end after the signal\nstderr=%s", readIfExists(stderrPath))
			}
			stderr := readIfExists(stderrPath)
			if applyEnded() {
				t.Fatal("apply ended before the script did, so this run shows nothing")
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			for field, want := range map[string]any{
				"apply_ran":                 true,
				"apply_exit_code":           nil,
				"remote_cleanup_completed":  false,
				"transient_staging_removed": false,
			} {
				if got, there := record[field]; !there || got != want {
					t.Errorf("%s is %v, want %v", field, got, want)
				}
			}
			for _, program := range []string{"es", "es-runtime-support"} {
				if _, err := os.Stat(fakeRemotePath(h.remoteRoot, stagingRoot+"/payload/"+program)); err != nil {
					t.Errorf("the running apply lost its program: %v", err)
				}
			}
			if _, err := os.Stat(fakeRemotePath(h.remoteRoot, uploadRoot)); !os.IsNotExist(err) {
				t.Errorf("the upload folder %s is still on the host: %v", uploadRoot, err)
			}
			wantLine := cleanupRecordLeftPrefix + stagingRoot + " on ds@m75q-test because apply may still run"
			if left := cleanupRecordLeftLines(stderr); len(left) != 1 || left[0] != wantLine {
				t.Errorf("cleanup named %q on stderr, want one line %q\nstderr=%s", left, wantLine, stderr)
			}
		})
	}
}

const cleanupRecordWaitLimit = 90 * time.Second

func cleanupRecordWaitFor(done func() bool) bool {
	for deadline := time.Now().Add(cleanupRecordWaitLimit); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if done() {
			return true
		}
	}
	return false
}

func TestRemoteAlphaDeployESBinariesCleanupRecordApplyMayStillRunRule(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, mode, applyRan, exitCode string
		want                           int
	}{
		{"noninteractive apply ends with 128", "noninteractive", "true", "128", 0},
		{"noninteractive apply ends with 255", "noninteractive", "true", "255", 0},
		{"noninteractive apply ends with 127", "noninteractive", "true", "127", 1},
		{"check-only connection break", "noninteractive", "false", "255", 1},
		{"no apply exit code yet", "noninteractive", "true", "", 0},
		{"nonnumeric apply exit code", "noninteractive", "true", "abc", 0},
		{"noninteractive apply ends with 0", "noninteractive", "true", "0", 1},
		{"check-only without an apply exit code", "noninteractive", "false", "", 1},
		{"interactive apply without an exit code", "interactive", "true", "", 1},
		{"interactive apply ends with 255", "interactive", "true", "255", 1},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(t.TempDir()), fmt.Sprintf(`
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE=%q
REMOTE_ALPHA_DEPLOY_ES_BINARIES_APPLY_RAN=%q
REMOTE_ALPHA_DEPLOY_ES_BINARIES_APPLY_EXIT_CODE=%q
status=0
remote_alpha_deploy_es_binaries_stage_apply_may_still_run || status=$?
printf 'status=%%s\n' "${status}"
`, tc.mode, tc.applyRan, tc.exitCode))
			if err != nil {
				t.Fatalf("apply-may-still-run helper failed: %v\n%s", err, output)
			}
			want := fmt.Sprintf("status=%d\n", tc.want)
			if string(output) != want {
				t.Fatalf("apply-may-still-run printed %q, want %q", output, want)
			}
		})
	}
}

func prepareCleanupRecordClosedStagingParent(t *testing.T, h *fakeRemoteESBinaryDeploymentStageHarness) string {
	t.Helper()
	stagingParent := remoteAlphaESBinaryDeploymentStageDefaultStagingRoot
	hostParent := fakeRemotePath(h.remoteRoot, stagingParent)
	if err := os.MkdirAll(filepath.Dir(hostParent), 0o755); err != nil {
		t.Fatalf("mkdir staging parent parent: %v", err)
	}
	if err := os.Mkdir(hostParent, 0o755); err != nil {
		t.Fatalf("mkdir staging parent: %v", err)
	}
	if err := os.Chmod(hostParent, 0o000); err != nil {
		t.Fatalf("close staging parent: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(hostParent, 0o755) })
	return stagingParent
}

// With --interactive-sudo and a staging parent the SSH user cannot search,
// the clean-up uses the answer the interactive batch leaves: gone, left, or
// none when the batch was cut off; with no batch answer nothing is said.
func TestRemoteAlphaDeployESBinariesCleanupRecordInteractiveAnswerWithClosedParent(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name           string
		operation      string
		extraEnv       []string
		wantExit       int
		wantCleanup    bool
		wantTransient  bool
		wantStaging    bool
		wantLeftLine   bool
		wantUnknown    bool
		wantStderrOnly bool
	}{
		{
			name:           "good run",
			operation:      " --check-only",
			wantCleanup:    true,
			wantTransient:  true,
			wantStderrOnly: true,
		},
		{
			name:         "staging folder really left",
			operation:    " --check-only",
			wantStaging:  true,
			wantLeftLine: true,
		},
		{
			name:        "batch cut off before its end",
			operation:   " --check-only",
			extraEnv:    []string{"FAKE_REMOTE_KILL_BATCH_BEFORE_HELPER=1"},
			wantExit:    1,
			wantStaging: true,
			wantUnknown: true,
		},
		{
			name:        "sudo refuses the last look of the check batch",
			operation:   " --check-only",
			extraEnv:    []string{"FAKE_REMOTE_SUDO_REFUSE_ON=remote-alpha-stage-staging-check"},
			wantUnknown: true,
		},
		{
			name:           "password refused",
			operation:      " --check-only",
			extraEnv:       []string{"FAKE_REMOTE_SUDO_PREFLIGHT_EXIT=1"},
			wantExit:       1,
			wantCleanup:    true,
			wantStderrOnly: true,
		},
		{
			name:           "good apply run",
			operation:      " --apply",
			wantCleanup:    true,
			wantTransient:  true,
			wantStderrOnly: true,
		},
		{
			name:        "sudo refuses the last look of the apply batch",
			operation:   " --apply",
			extraEnv:    []string{"FAKE_REMOTE_SUDO_REFUSE_ON=remote-alpha-stage-staging-check"},
			wantUnknown: true,
		},
		{
			name:         "apply staging folder really left",
			operation:    " --apply",
			extraEnv:     []string{"FAKE_REMOTE_RM_FAIL_ON_AFTER=4"},
			wantStaging:  true,
			wantLeftLine: true,
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			runID := strings.NewReplacer(" ", "-", "_", "-").Replace("cleanup-answer-" + tc.name)
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, cleanupRecordCheckOnlyReport(false))
			writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			stagingParent := prepareCleanupRecordClosedStagingParent(t, h)
			writeCleanupRecordFakeRM(t, h.remoteBin, filepath.Join(tmpDir, "rm.log"))
			stagingRoot := stagingParent + "/" + runID
			env := []string{"FAKE_REMOTE_SUDO_OPEN_DIR=" + stagingParent}
			if tc.wantLeftLine {
				env = append(env, "FAKE_REMOTE_RM_FAIL_ON="+stagingRoot)
			}
			env = append(env, tc.extraEnv...)
			outputDir := filepath.Join(tmpDir, "output")
			shellBody := cleanupRecordStageShellBody("", tc.operation, runID, " --interactive-sudo", outputDir)
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, h.env(env...), shellBody)
			if got := cleanupRecordExitCode(t, err); got != tc.wantExit {
				t.Fatalf("exit status is %d, want %d\nstdout=%s\nstderr=%s", got, tc.wantExit, stdout, stderr)
			}
			if err := os.Chmod(fakeRemotePath(h.remoteRoot, stagingParent), 0o755); err != nil {
				t.Fatal(err)
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			if record["remote_cleanup_completed"] != tc.wantCleanup || record["transient_staging_removed"] != tc.wantTransient {
				t.Fatalf("remote_cleanup_completed=%v transient_staging_removed=%v, want %v and %v",
					record["remote_cleanup_completed"], record["transient_staging_removed"], tc.wantCleanup, tc.wantTransient)
			}
			if _, statErr := os.Stat(fakeRemotePath(h.remoteRoot, stagingRoot)); (statErr == nil) != tc.wantStaging {
				t.Fatalf("the staging folder is present %v (stat: %v), want %v", statErr == nil, statErr, tc.wantStaging)
			}
			leftLines := cleanupRecordLeftLines(string(stderr))
			if tc.wantLeftLine {
				wantLine := cleanupRecordLeftPrefix + stagingRoot + " on ds@m75q-test"
				if len(leftLines) != 1 || leftLines[0] != wantLine {
					t.Fatalf("cleanup named %q, want one line %q\nstderr=%s", leftLines, wantLine, stderr)
				}
			} else if len(leftLines) != 0 {
				t.Fatalf("cleanup named a folder left behind: %q\nstderr=%s", leftLines, stderr)
			}
			unknownLines := cleanupRecordLines(string(stderr), cleanupRecordUnknownPrefix)
			if tc.wantUnknown {
				wantLine := cleanupRecordUnknownPrefix + stagingRoot + " is gone on ds@m75q-test"
				if len(unknownLines) != 1 || unknownLines[0] != wantLine {
					t.Fatalf("cleanup said %q, want one line %q\nstderr=%s", unknownLines, wantLine, stderr)
				}
			} else if len(unknownLines) != 0 {
				t.Fatalf("cleanup said it could not tell: %q\nstderr=%s", unknownLines, stderr)
			}
			if lines := cleanupRecordLines(string(stderr), cleanupRecordCouldNotRunPrefix); len(lines) != 0 {
				t.Fatalf("cleanup said it could not run: %q\nstderr=%s", lines, stderr)
			}
			if tc.wantStderrOnly && len(stderr) != 0 {
				t.Fatalf("stderr is %q, want it empty", stderr)
			}
			uploadRoot := "/tmp/execution-substrate-es-binary-deployment-upload-" + runID
			artifactRoot := "/tmp/execution-substrate-es-binary-deployment-artifacts-" + runID
			for _, gone := range []string{uploadRoot, artifactRoot} {
				if _, statErr := os.Stat(fakeRemotePath(h.remoteRoot, gone)); !os.IsNotExist(statErr) {
					t.Fatalf("%s is still on the host: %v", gone, statErr)
				}
			}
		})
	}
}

// The interactive batch's answer decides the staging folder's state only
// when the walk cannot tell, and only the exact answers "gone" and "left"
// count; absent, empty and cut-off answers differ.
func TestRemoteAlphaDeployESBinariesCleanupRecordInteractiveAnswerAndWalk(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		parentClosed  bool
		answer        *string
		answerSymlink bool
		answerFolder  bool
		stagingExists bool
		wantStatus    int
		wantLine      string
	}{
		{"closed parent and gone answer", true, ptrString("gone"), false, false, false, 0, ""},
		{"closed parent and left answer", true, ptrString("left"), false, false, true, 3, cleanupRecordLeftPrefix},
		{"closed parent and no answer", true, nil, false, false, false, 0, ""},
		{"closed parent and empty answer", true, ptrString(""), false, false, false, 3, cleanupRecordUnknownPrefix},
		{"closed parent and cut-off answer", true, ptrString("gon"), false, false, false, 3, cleanupRecordUnknownPrefix},
		{"closed parent and other answer", true, ptrString("GONE"), false, false, false, 3, cleanupRecordUnknownPrefix},
		{"closed parent and gone with more text", true, ptrString("gone?"), false, false, false, 3, cleanupRecordUnknownPrefix},
		{"closed parent and left with more text", true, ptrString("left?"), false, false, true, 3, cleanupRecordUnknownPrefix},
		{"closed parent and symlink answer", true, ptrString("gone"), true, false, false, 3, cleanupRecordUnknownPrefix},
		{"closed parent and dangling symlink answer", true, nil, true, false, false, 3, cleanupRecordUnknownPrefix},
		{"closed parent and folder answer", true, nil, false, true, false, 3, cleanupRecordUnknownPrefix},
		{"searchable parent ignores a gone answer", false, ptrString("gone"), false, false, true, 3, cleanupRecordLeftPrefix},
		{"searchable parent ignores a left answer", false, ptrString("left"), false, false, false, 0, ""},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			runID := strings.NewReplacer(" ", "-", "_", "-").Replace("cleanup-answer-direct-" + tc.name)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, filepath.Join(tmpDir, "unused-check.json"), filepath.Join(tmpDir, "unused-summary.json"))
			stagingParent := remoteAlphaESBinaryDeploymentStageDefaultStagingRoot
			hostParent := fakeRemotePath(h.remoteRoot, stagingParent)
			if err := os.MkdirAll(filepath.Dir(hostParent), 0o755); err != nil {
				t.Fatalf("mkdir staging parent parent: %v", err)
			}
			if err := os.Mkdir(hostParent, 0o755); err != nil {
				t.Fatalf("mkdir staging parent: %v", err)
			}
			stagingRoot := stagingParent + "/" + runID
			if tc.stagingExists {
				if err := os.Mkdir(fakeRemotePath(h.remoteRoot, stagingRoot), 0o755); err != nil {
					t.Fatalf("mkdir staging folder: %v", err)
				}
			}
			if tc.parentClosed {
				if err := os.Chmod(hostParent, 0o000); err != nil {
					t.Fatalf("close staging parent: %v", err)
				}
				t.Cleanup(func() { _ = os.Chmod(hostParent, 0o755) })
			}
			uploadRoot := "/tmp/execution-substrate-es-binary-deployment-upload-" + runID
			artifactRoot := "/tmp/execution-substrate-es-binary-deployment-artifacts-" + runID
			if err := os.MkdirAll(fakeRemotePath(h.remoteRoot, uploadRoot), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(fakeRemotePath(h.remoteRoot, artifactRoot), 0o700); err != nil {
				t.Fatal(err)
			}
			answerPath := fakeRemotePath(h.remoteRoot, artifactRoot+"/staging-answer")
			if tc.answerFolder {
				if err := os.Mkdir(answerPath, 0o700); err != nil {
					t.Fatal(err)
				}
			} else if tc.answerSymlink {
				target := filepath.Join(tmpDir, "missing-answer-target")
				if tc.answer != nil {
					target = filepath.Join(tmpDir, "answer-target")
					if err := os.WriteFile(target, []byte(*tc.answer), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Symlink(target, answerPath); err != nil {
					t.Fatal(err)
				}
			} else if tc.answer != nil {
				if err := os.WriteFile(answerPath, []byte(*tc.answer), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			output, err := runSourcedESBinaryDeploymentHelper(t, h.env(), fmt.Sprintf(`
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_BIN=ssh
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET=ds@m75q-test
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_UPLOAD_ROOT=%s
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_ARTIFACT_ROOT=%s
REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGE_REMOTE_STAGING_ROOT=%s
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE=interactive
status=0
remote_alpha_deploy_es_binaries_stage_remove_remote_user_owned_roots 2>%q || status=$?
printf 'status=%%s\n' "${status}"
`, uploadRoot, artifactRoot, stagingRoot, filepath.Join(tmpDir, "stderr")))
			if err != nil {
				t.Fatalf("cleanup helper: %v\n%s", err, output)
			}
			wantOutput := fmt.Sprintf("status=%d\n", tc.wantStatus)
			if string(output) != wantOutput {
				t.Fatalf("cleanup printed %q, want %q", output, wantOutput)
			}
			stderr := mustRead(t, filepath.Join(tmpDir, "stderr"))
			if tc.wantLine == "" {
				if stderr != "" {
					t.Fatalf("cleanup said %q, want nothing", stderr)
				}
			} else if !strings.Contains(stderr, tc.wantLine+stagingRoot) {
				t.Fatalf("cleanup did not name %q in %q", stagingRoot, stderr)
			}
		})
	}
}

// The apply batch takes back the check batch's "gone" answer before it makes
// the staging folder, so a cut-off apply batch leaves no answer to trust.
func TestRemoteAlphaDeployESBinariesCleanupRecordInteractiveApplyTakesBackCheckAnswer(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	runID := "cleanup-answer-apply"
	checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
	applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
	writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, cleanupRecordCheckOnlyReport(false))
	writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
	h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
	stagingParent := prepareCleanupRecordClosedStagingParent(t, h)
	writeCleanupRecordFakeRM(t, h.remoteBin, filepath.Join(tmpDir, "rm.log"))
	stagingRoot := stagingParent + "/" + runID
	artifactRoot := "/tmp/execution-substrate-es-binary-deployment-artifacts-" + runID
	outputDir := filepath.Join(tmpDir, "output")
	env := h.env(
		"FAKE_REMOTE_SUDO_OPEN_DIR="+stagingParent,
		"FAKE_REMOTE_KILL_BATCH_BEFORE_HELPER=--apply",
	)
	shellBody := cleanupRecordStageShellBody("", " --apply", runID, " --interactive-sudo", outputDir)
	stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, env, shellBody)
	if got := cleanupRecordExitCode(t, err); got != 1 {
		t.Fatalf("exit status is %d, want 1\nstdout=%s\nstderr=%s", got, stdout, stderr)
	}
	if err := os.Chmod(fakeRemotePath(h.remoteRoot, stagingParent), 0o755); err != nil {
		t.Fatal(err)
	}
	record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
	if record["remote_cleanup_completed"] != false || record["transient_staging_removed"] != false {
		t.Fatalf("remote_cleanup_completed=%v transient_staging_removed=%v, want false and false",
			record["remote_cleanup_completed"], record["transient_staging_removed"])
	}
	if _, statErr := os.Stat(fakeRemotePath(h.remoteRoot, stagingRoot)); statErr != nil {
		t.Fatalf("the cut-off apply batch did not leave the staging folder: %v", statErr)
	}
	if got := readIfExists(fakeRemotePath(h.remoteRoot, artifactRoot+"/staging-answer")); got != "" {
		t.Fatalf("the apply batch did not take back the check batch's answer: %q", got)
	}
	wantUnknown := cleanupRecordUnknownPrefix + stagingRoot + " is gone on ds@m75q-test"
	unknown := cleanupRecordLines(string(stderr), cleanupRecordUnknownPrefix)
	if len(unknown) != 1 || unknown[0] != wantUnknown {
		t.Fatalf("cleanup said %q, want one line %q\nstderr=%s", unknown, wantUnknown, stderr)
	}
	if left := cleanupRecordLeftLines(string(stderr)); len(left) != 0 {
		t.Fatalf("cleanup named a folder left behind: %q\nstderr=%s", left, stderr)
	}
}

// A cut-off batch's trap does not make its artifact folder again after the
// cleanup removed it, and keeps the batch's exit status.
func TestRemoteAlphaDeployESBinariesCleanupRecordBatchTrapLeavesNoArtifactAndKeepsStatus(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	runID := "cleanup-trap-recreate"
	checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
	writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, cleanupRecordCheckOnlyReport(false))
	h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, filepath.Join(tmpDir, "missing-summary.json"))
	artifactRoot := "/tmp/execution-substrate-es-binary-deployment-artifacts-" + runID
	hostArtifactRoot := fakeRemotePath(h.remoteRoot, artifactRoot)
	markerPath := filepath.Join(tmpDir, "artifact-marker")
	statusPath := filepath.Join(tmpDir, "batch-status")
	override := fmt.Sprintf(`
remote_alpha_deploy_es_binaries_stage_run_remote_batch_with_tty() {
  local script=$1
  shift
  local status=0
  remote_alpha_deploy_es_binaries_stage_run_remote_batch "${script}" "$@" || status=$?
  printf '%%s\n' "${status}" > %q
  return "${status}"
}
remote_alpha_deploy_es_binaries_stage_remove_remote_user_owned_roots() {
  if [[ -e %q || -L %q ]]; then
    printf 'artifact-recreated\n' > %q
  else
    printf 'artifact-absent\n' > %q
  fi
  return 0
}
`, statusPath, hostArtifactRoot, hostArtifactRoot, markerPath, markerPath)
	outputDir := filepath.Join(tmpDir, "output")
	shellBody := cleanupRecordStageShellBody(override, " --check-only", runID, " --interactive-sudo", outputDir)
	env := h.env(
		"FAKE_REMOTE_WRAPPER_REMOVES_DIR="+artifactRoot,
		"FAKE_REMOTE_CHECK_ONLY_EXIT=7",
	)
	stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, env, shellBody)
	if got := cleanupRecordExitCode(t, err); got != 1 {
		t.Fatalf("exit status is %d, want 1\nstdout=%s\nstderr=%s", got, stdout, stderr)
	}
	if got := readIfExists(statusPath); got != "7\n" {
		t.Fatalf("the batch exit status was %q, want 7", got)
	}
	if got := readIfExists(markerPath); got != "artifact-absent\n" {
		t.Fatalf("the cut-off batch's trap left %q, want the artifact folder absent", got)
	}
	if _, statErr := os.Stat(hostArtifactRoot); !os.IsNotExist(statErr) {
		t.Fatalf("the cut-off batch's trap made the artifact folder again: %v", statErr)
	}
}

// An interactive batch writes its answer to the file it opened before it made
// the staging folder. An artifact folder that was made again under the same
// name while root's helper ran gets nothing.
func TestRemoteAlphaDeployESBinariesCleanupRecordBatchAnswersOnlyInTheFileItOpened(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, operation string
		rmFailsAfter    string // the run's removal of the staging folder that fails first; empty: none
	}{
		{"check, folder gone", "--check-only", ""},
		{"check, folder left", "--check-only", "2"},
		{"apply, folder gone", "--apply", ""},
		{"apply, folder left", "--apply", "4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			runID := "answer-remade-" + strings.NewReplacer(",", "", " ", "-").Replace(tc.name)
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, cleanupRecordCheckOnlyReport(false))
			writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			writeCleanupRecordFakeRM(t, h.remoteBin, filepath.Join(tmpDir, "rm.log"))
			artifactRoot := "/tmp/execution-substrate-es-binary-deployment-artifacts-" + runID
			stagingRoot := remoteAlphaESBinaryDeploymentStageDefaultStagingRoot + "/" + runID
			settings := []string{
				"FAKE_REMOTE_WRAPPER_REMOVES_DIR=" + artifactRoot,
				"FAKE_REMOTE_WRAPPER_REMOVES_DIR_ON=" + tc.operation,
				"FAKE_REMOTE_WRAPPER_MAKES_FILE=staging-answer",
			}
			if tc.rmFailsAfter != "" {
				settings = append(settings, "FAKE_REMOTE_RM_FAIL_ON="+stagingRoot, "FAKE_REMOTE_RM_FAIL_ON_AFTER="+tc.rmFailsAfter)
			}
			keepFolders := "remote_alpha_deploy_es_binaries_stage_remove_remote_user_owned_roots() { return 0; }\n"
			shellBody := cleanupRecordStageShellBody(keepFolders, " "+tc.operation, runID, " --interactive-sudo", filepath.Join(tmpDir, "output"))
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, h.env(settings...), shellBody)
			if got := cleanupRecordExitCode(t, err); got != 1 {
				t.Fatalf("exit status is %d, want 1\nstdout=%s\nstderr=%s", got, stdout, stderr)
			}
			if got := readIfExists(fakeRemotePath(h.remoteRoot, artifactRoot+"/staging-answer")); got != "made later\n" {
				t.Fatalf("the file in the folder that was made later holds %q, want it untouched\nstderr=%s", got, stderr)
			}
			if _, err := os.Stat(fakeRemotePath(h.remoteRoot, stagingRoot)); (err == nil) != (tc.rmFailsAfter != "") {
				t.Fatalf("the staging folder is there %v (stat: %v), want %v", err == nil, err, tc.rmFailsAfter != "")
			}
		})
	}
}

// A batch that cannot open the file of its answer stops before it stages: it
// could not take the previous answer back.
func TestRemoteAlphaDeployESBinariesCleanupRecordBatchStopsWithoutItsAnswerFile(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		operation, when, wantHelper string
		wantStaged                  bool
	}{
		{"--check-only", "FAKE_REMOTE_FAIL_ONLY_AFTER_CHECK=", "", false},
		{"--apply", "FAKE_REMOTE_FAIL_ONLY_AFTER_CHECK=1", "check_only\t\n", true},
	} {
		t.Run(tc.operation, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			runID := "cleanup-no-answer-file" + strings.ReplaceAll(tc.operation, "--", "-")
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, cleanupRecordCheckOnlyReport(false))
			writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			outputDir := filepath.Join(tmpDir, "output")
			answerPath := "/tmp/execution-substrate-es-binary-deployment-artifacts-" + runID + "/staging-answer"
			env := h.env("FAKE_REMOTE_FOLDER_AT="+answerPath, tc.when)
			shellBody := cleanupRecordStageShellBody("", " "+tc.operation, runID, " --interactive-sudo", outputDir)
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, env, shellBody)
			if got := cleanupRecordExitCode(t, err); got != 1 {
				t.Fatalf("exit status is %d, want 1\nstdout=%s\nstderr=%s", got, stdout, stderr)
			}
			if !strings.Contains(string(stderr), "./staging-answer: Is a directory") {
				t.Fatalf("stderr does not name the file that cannot be opened:\n%s", stderr)
			}
			if got := strings.TrimPrefix(readIfExists(h.helperLogPath), "<missing>"); got != tc.wantHelper {
				t.Fatalf("root's helper ran as %q, want %q\nstderr=%s", got, tc.wantHelper, stderr)
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			for field, want := range map[string]any{
				"apply_ran":                false,
				"staging_occurred":         tc.wantStaged,
				"remote_cleanup_completed": true,
			} {
				if got, there := record[field]; !there || got != want {
					t.Errorf("%s is %v, want %v", field, got, want)
				}
			}
		})
	}
}

// A hang-up or a stop ends only the batch's own shell while root still fills
// the staging folder. The batch looks at that folder after the copying has
// ended, so its answer "gone" stays true.
func TestRemoteAlphaDeployESBinariesCleanupRecordStoppedBatchLooksAfterTheCopies(t *testing.T) {
	t.Parallel()
	const lastCopied = "/payload/build-provenance.json"
	const look = "remote-alpha-stage-staging-check"
	for _, tc := range []struct {
		name, operation, signal string
		when                    string // the first sudo call of the batch that holds this text
		env                     []string
	}{
		{name: "check, hang-up at the first folder", operation: "--check-only", signal: "HUP", when: "install -d"},
		{name: "check, hang-up at a later folder", operation: "--check-only", signal: "HUP", when: "/scripts/internal"},
		{name: "check, hang-up at the last copy", operation: "--check-only", signal: "HUP", when: lastCopied},
		{name: "check, terminated at the first folder", operation: "--check-only", signal: "TERM", when: "install -d"},
		{name: "apply, hang-up at the first folder", operation: "--apply", signal: "HUP", when: "install -d", env: []string{"FAKE_REMOTE_FAIL_ONLY_AFTER_CHECK=1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			runID := "stopped-" + strings.NewReplacer(",", "", " ", "-").Replace(tc.name)
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, cleanupRecordCheckOnlyReport(false))
			writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			stagingParent := prepareCleanupRecordClosedStagingParent(t, h)

			// The step during which the signal comes goes on when the batch has
			// looked, or after two seconds when the batch rightly waits for it.
			pidPath := filepath.Join(tmpDir, "batch-pid")
			hook := filepath.Join(tmpDir, "hook.sh")
			writeFile(t, hook, []byte(fmt.Sprintf(`set -euo pipefail
printf 'STOPPED\n' >> %[1]q
kill -s %[2]s "$(cat %[3]q)"
for ((i = 0; i < 20; i++)); do
  if sed '1,/^STOPPED$/d' %[1]q | grep -q %[4]s; then
    break
  fi
  sleep 0.1
done
`, h.sudoLogPath, tc.signal, pidPath, look)), 0o600)
			batchTellsItsPID := fmt.Sprintf(`remote_alpha_deploy_es_binaries_stage_run_remote_batch_with_tty() {
  local script=$1
  shift
  remote_alpha_deploy_es_binaries_stage_run_remote_batch "printf '%%s\n' \"\$\$\" > '%s'
${script}" "$@"
}
`, pidPath)
			outputDir := filepath.Join(tmpDir, "output")
			env := h.env(append([]string{
				"FAKE_REMOTE_SUDO_OPEN_DIR=" + stagingParent,
				"FAKE_REMOTE_SUDO_HOOK=" + hook, "FAKE_REMOTE_SUDO_HOOK_ON=" + tc.when,
			}, tc.env...)...)
			shellBody := cleanupRecordStageShellBody(batchTellsItsPID, " "+tc.operation, runID, " --interactive-sudo", outputDir)
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, env, shellBody)
			if got := cleanupRecordExitCode(t, err); got != 1 {
				t.Errorf("exit status is %d, want 1\nstdout=%s\nstderr=%s", got, stdout, stderr)
			}
			_, later, stopped := strings.Cut(readIfExists(h.sudoLogPath), "STOPPED\n")
			if !stopped {
				t.Fatalf("no sudo call held %q\nstderr=%s", tc.when, stderr)
			}
			beforeLook, _, looked := strings.Cut(later, look)
			if !looked {
				t.Fatalf("the stopped batch did not look at the staging folder:\n%s\nstderr=%s", later, stderr)
			}
			if tc.when != lastCopied && !strings.Contains(beforeLook, lastCopied) {
				t.Errorf("the batch looked before root had copied everything:\n%s", later)
			}
			if err := os.Chmod(fakeRemotePath(h.remoteRoot, stagingParent), 0o755); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(fakeRemotePath(h.remoteRoot, stagingParent+"/"+runID)); !os.IsNotExist(err) {
				t.Errorf("the staging folder is still on the host: %v", err)
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			if record["remote_cleanup_completed"] != true || record["transient_staging_removed"] != false {
				t.Errorf("remote_cleanup_completed=%v transient_staging_removed=%v, want true and false",
					record["remote_cleanup_completed"], record["transient_staging_removed"])
			}
		})
	}
}

// A batch can go on after its connection broke, while the cleanup removes the
// folders it uses in /tmp. When others stand under their names later, the batch
// uses nothing in them: it writes there into no file, root copies nothing from
// there, and root's helper does not start.
func TestRemoteAlphaDeployESBinariesBatchUsesOnlyTheFoldersOfItsRun(t *testing.T) {
	t.Parallel()
	const applyOnly = "FAKE_REMOTE_FAIL_ONLY_AFTER_CHECK=1"
	const someCopied = "/payload/es-runtime-support"
	const lastCopied = "/payload/build-provenance.json"
	type replacement struct {
		name, operation, mode string
		when                  string   // the first sudo call of the batch that holds this text
		folders               string   // the folders that are replaced then
		env                   []string // for a batch that is not the first one
		wantLater             []string // the kinds of sudo calls that may still follow
		wantHelper            string
	}
	replacements := []replacement{
		{name: "check, while sudo waits for the password", operation: "--check-only", mode: " --interactive-sudo", when: "-v", folders: "artifacts upload", wantLater: []string{"prepare"}},
		{name: "check, upload folder while sudo waits", operation: "--check-only", mode: " --interactive-sudo", when: "-v", folders: "upload", wantLater: []string{"prepare"}},
		{name: "check, while root copies", operation: "--check-only", mode: " --interactive-sudo", when: someCopied, folders: "artifacts upload"},
		{name: "check, after the last copy", operation: "--check-only", mode: " --interactive-sudo", when: lastCopied, folders: "artifacts"},
		{name: "check, while it lists the copies", operation: "--check-only", mode: " --interactive-sudo", when: "%a", folders: "artifacts", wantLater: []string{"stat"}},
		{name: "apply, while sudo waits for the password", operation: "--apply", mode: " --interactive-sudo", when: "-v", folders: "artifacts upload", env: []string{applyOnly}, wantLater: []string{"prepare"}, wantHelper: "check_only\t\n"},
		{name: "apply, upload folder while sudo waits", operation: "--apply", mode: " --interactive-sudo", when: "-v", folders: "upload", env: []string{applyOnly}, wantLater: []string{"prepare"}, wantHelper: "check_only\t\n"},
		{name: "apply, while root copies", operation: "--apply", mode: " --interactive-sudo", when: someCopied, folders: "artifacts upload", env: []string{applyOnly}, wantHelper: "check_only\t\n"},
		{name: "apply, after the last copy", operation: "--apply", mode: " --interactive-sudo", when: lastCopied, folders: "artifacts", env: []string{applyOnly}, wantHelper: "check_only\t\n"},
		{name: "without a password, before root copies", operation: "--check-only", when: "-s --", folders: "upload"},
	}
	for _, copied := range []string{
		"/scripts/remote_alpha_deploy_es_binaries.sh", "/scripts/internal/remote_alpha_deploy_es_binaries.sh",
		"/payload/es ", someCopied, "/payload/esconfigcheck", "/payload/agsconfigcheck", "/payload/egsconfigcheck", lastCopied,
	} {
		replacements = append(replacements, replacement{
			name:      "without a password, while root copies " + strings.ReplaceAll(strings.Trim(copied, "/ "), "/", "-"),
			operation: "--check-only", when: copied, folders: "upload",
		})
	}
	for _, tc := range replacements {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			runID := "replaced-" + strings.NewReplacer(",", "", " ", "-").Replace(tc.name)
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, cleanupRecordCheckOnlyReport(false))
			writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			folder := func(kind string) string {
				return fakeRemotePath(h.remoteRoot, "/tmp/execution-substrate-es-binary-deployment-"+kind+"-"+runID)
			}

			// The new artifact folder has the permits, and links to one file under
			// the names that the batch writes. The new upload folder is a link to
			// a copy of the first one.
			copied := filepath.Join(tmpDir, "copied")
			target := filepath.Join(tmpDir, "linked-file")
			hook := filepath.Join(tmpDir, "hook.sh")
			writeFile(t, target, []byte("keep\n"), 0o600)
			writeFile(t, hook, []byte(fmt.Sprintf(`set -euo pipefail
if [[ %[3]q == *upload* ]]; then
  cp -R -- %[1]q %[2]q
fi
for folder in %[3]s; do
  rm -rf -- "%[4]s/tmp/execution-substrate-es-binary-deployment-${folder}-%[5]s"
done
if [[ %[3]q == *artifacts* ]]; then
  mkdir -p -- %[6]q/check-permit %[6]q/apply-permit
  for name in staging-answer stage-stat.txt es-binary-deployment-check-only.json es-binary-deployment-apply-stdout.txt; do
    ln -s -- %[7]q %[6]q/"${name}"
  done
fi
if [[ %[3]q == *upload* ]]; then
  ln -s -- %[2]q %[1]q
fi
printf 'REPLACED\n' >> %[8]q
`, folder("upload"), copied, tc.folders, h.remoteRoot, runID, folder("artifacts"), target, h.sudoLogPath)), 0o600)

			// The cleanup of this test's own run would remove what the hook made.
			keepFolders := `remote_alpha_deploy_es_binaries_stage_remove_remote_user_owned_roots() { return 0; }
remote_alpha_deploy_es_binaries_stage_remote_cleanup() { return 0; }
`
			env := h.env(append([]string{"FAKE_REMOTE_SUDO_HOOK=" + hook, "FAKE_REMOTE_SUDO_HOOK_ON=" + tc.when}, tc.env...)...)
			shellBody := cleanupRecordStageShellBody(keepFolders, " "+tc.operation, runID, tc.mode, filepath.Join(tmpDir, "output"))
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, env, shellBody)
			if got := cleanupRecordExitCode(t, err); got != 1 {
				t.Errorf("exit status is %d, want 1\nstdout=%s\nstderr=%s", got, stdout, stderr)
			}
			if got := readIfExists(target); got != "keep\n" {
				t.Errorf("the linked file holds %q, want it untouched", got)
			}
			if got := strings.TrimPrefix(readIfExists(h.helperLogPath), "<missing>"); got != tc.wantHelper {
				t.Errorf("root's helper ran as %q, want %q", got, tc.wantHelper)
			}
			_, later, replaced := strings.Cut(readIfExists(h.sudoLogPath), "REPLACED\n")
			if !replaced {
				t.Fatalf("no sudo call held %q\nstderr=%s", tc.when, stderr)
			}
			for _, call := range strings.Split(strings.TrimSuffix(later, "\n"), "\n") {
				kind := batchSudoCallKind(call)
				if kind != "" && !slices.Contains(tc.wantLater, kind) {
					t.Errorf("after that, root still ran %q", call)
					break
				}
			}
			if t.Failed() {
				t.Logf("stderr=%s", stderr)
			}
		})
	}
}

// batchSudoCallKind names what a sudo call of a staging batch does; it is
// empty for the batch's own removal of the staging folder and the look after
// it, which end every batch.
func batchSudoCallKind(call string) string {
	call = strings.TrimPrefix(call, "-n ")
	switch {
	case call == "", strings.HasPrefix(call, "rm -rf -- "), strings.Contains(call, "remote-alpha-stage-staging-check"):
		return ""
	case strings.HasPrefix(call, "/bin/bash -s -- "):
		return "prepare"
	}
	kind, _, _ := strings.Cut(call, " ")
	return kind
}

func ptrString(value string) *string {
	return &value
}

func runCleanupRecordRow(t *testing.T, mode string, scenario cleanupRecordScenario, leavesFolder bool) {
	t.Helper()
	tmpDir := t.TempDir()
	runID := strings.NewReplacer(" ", "-", "_", "-").Replace(mode + "-" + scenario.name)
	if leavesFolder {
		runID += "-left"
	}
	checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
	applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
	writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, cleanupRecordCheckOnlyReport(scenario.blocked))
	writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
	h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
	rmLogPath := filepath.Join(tmpDir, "rm.log")
	writeCleanupRecordFakeRM(t, h.remoteBin, rmLogPath)

	uploadRoot := "/tmp/execution-substrate-es-binary-deployment-upload-" + runID
	artifactRoot := "/tmp/execution-substrate-es-binary-deployment-artifacts-" + runID
	stagingRoot := remoteAlphaESBinaryDeploymentStageDefaultStagingRoot + "/" + runID
	failPath := map[string]string{
		"upload":   uploadRoot,
		"artifact": artifactRoot,
		"staging":  stagingRoot,
	}[scenario.failFolder]

	extraEnv := []string{}
	if scenario.installFails {
		extraEnv = append(extraEnv, "FAKE_REMOTE_INSTALL_FAIL_ON=/scripts/remote_alpha_deploy_es_binaries.sh")
	}
	if scenario.checkExit != 0 {
		extraEnv = append(extraEnv, fmt.Sprintf("FAKE_REMOTE_CHECK_ONLY_EXIT=%d", scenario.checkExit))
	}
	if leavesFolder {
		extraEnv = append(extraEnv, "FAKE_REMOTE_RM_FAIL_ON="+failPath)
	}

	modeFlag := ""
	if mode == "interactive" {
		modeFlag = " --interactive-sudo"
	}
	uploadTreeOverride := ""
	if scenario.uploadTreeBad {
		uploadTreeOverride = "remote_alpha_deploy_es_binaries_stage_upload_remote_tree() { return 1; }\n"
	}
	outputDir := filepath.Join(tmpDir, "output")
	shellBody := cleanupRecordStageShellBody(uploadTreeOverride, " --apply", runID, modeFlag, outputDir)
	stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, h.env(extraEnv...), shellBody)
	gotExit := cleanupRecordExitCode(t, err)
	if gotExit != scenario.wantExit {
		t.Fatalf("exit status is %d, want %d\nstdout=%s\nstderr=%s", gotExit, scenario.wantExit, stdout, stderr)
	}

	record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
	wantCleanup := !leavesFolder
	if record["remote_cleanup_completed"] != wantCleanup {
		t.Fatalf("remote_cleanup_completed is %v, want %v", record["remote_cleanup_completed"], wantCleanup)
	}
	// An interactive run that ends early leaves this field as it was: the
	// batch that removes the staging folder may still run on the host.
	wantRemoved := wantCleanup && (mode == "noninteractive" || scenario.wantExit == 0)
	if record["transient_staging_removed"] != wantRemoved {
		t.Fatalf("transient_staging_removed is %v, want %v", record["transient_staging_removed"], wantRemoved)
	}

	leftLines := cleanupRecordLeftLines(string(stderr))
	if !leavesFolder {
		if len(leftLines) != 0 {
			t.Fatalf("cleanup named a folder left behind when it worked: %q\nstdout=%s\nstderr=%s", leftLines, stdout, stderr)
		}
	} else {
		wantLine := cleanupRecordLeftPrefix + failPath + " on ds@m75q-test"
		if len(leftLines) != 1 || leftLines[0] != wantLine {
			t.Fatalf("cleanup named %q on stderr, want one line %q\nstdout=%s\nstderr=%s", leftLines, wantLine, stdout, stderr)
		}
	}
	for _, prefix := range []string{cleanupRecordUnknownPrefix, cleanupRecordCouldNotRunPrefix} {
		if lines := cleanupRecordLines(string(stderr), prefix); len(lines) != 0 {
			t.Fatalf("cleanup reported %q on stderr:\n%s", lines, stderr)
		}
	}

	tried := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(readIfExists(rmLogPath)), "\n") {
		switch line {
		case "":
		case uploadRoot:
			tried["upload"] = true
		case artifactRoot:
			tried["artifact"] = true
		case stagingRoot:
			tried["staging"] = true
		default:
			t.Fatalf("rm was tried on an unexpected path %q", line)
		}
	}
	wantTried := []string{"artifact", "staging", "upload"}
	if mode == "interactive" && scenario.name == "failure before anything was copied" {
		wantTried = []string{"artifact", "upload"}
	}
	for _, folder := range []string{"artifact", "staging", "upload"} {
		want := false
		for _, name := range wantTried {
			if name == folder {
				want = true
			}
		}
		if tried[folder] != want {
			t.Fatalf("rm tried %s is %v, want %v; tried=%v", folder, tried[folder], want, tried)
		}
	}

	for _, folder := range []struct {
		name string
		path string
	}{
		{"upload", uploadRoot},
		{"artifact", artifactRoot},
		{"staging", stagingRoot},
	} {
		_, statErr := os.Stat(fakeRemotePath(h.remoteRoot, folder.path))
		wantPresent := leavesFolder && folder.name == scenario.failFolder
		if wantPresent {
			if statErr != nil {
				t.Fatalf("the %s folder %s was not left on the host: %v", folder.name, folder.path, statErr)
			}
		} else if !os.IsNotExist(statErr) {
			t.Fatalf("the %s folder %s is still on the host (stat: %v)", folder.name, folder.path, statErr)
		}
	}
}
