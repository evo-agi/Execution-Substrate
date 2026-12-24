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
	"strings"
	"testing"
)

const cleanupRecordLeftPrefix = "remote alpha ES binary deployment: cleanup left "
const cleanupRecordUnknownPrefix = "remote alpha ES binary deployment: cleanup cannot tell whether "
const cleanupRecordCouldNotRunPrefix = "remote alpha ES binary deployment: cleanup could not run; these folders may be left on "

type cleanupRecordScenario struct {
	name                string
	blocked             bool
	checkExit           int
	uploadTreeBad       bool
	installFails        bool
	failFolder          string
	wantExit            int
	wantInteractiveExit int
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
	scenarios := []cleanupRecordScenario{
		{
			name:                "success",
			failFolder:          "artifact",
			wantExit:            0,
			wantInteractiveExit: 0,
		},
		{
			name:                "failed deployment",
			blocked:             true,
			checkExit:           1,
			failFolder:          "staging",
			wantExit:            1,
			wantInteractiveExit: 1,
		},
		{
			name:                "failure before anything was copied",
			uploadTreeBad:       true,
			failFolder:          "upload",
			wantExit:            1,
			wantInteractiveExit: 1,
		},
		{
			name:                "failure after the copy",
			installFails:        true,
			failFolder:          "upload",
			wantExit:            1,
			wantInteractiveExit: 88,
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
				wantLine := cleanupRecordUnknownPrefix + stagingRoot + " is gone on ds@m75q-test"
				unknown := cleanupRecordLines(string(stderr), cleanupRecordUnknownPrefix)
				if len(unknown) != 1 || unknown[0] != wantLine {
					t.Fatalf("cleanup named %q on stderr, want one line %q\nstderr=%s", unknown, wantLine, stderr)
				}
				if left := cleanupRecordLeftLines(string(stderr)); len(left) != 0 {
					t.Fatalf("cleanup claimed to see the hidden staging folder: %q", left)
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
// folder is gone and the record says so.
func TestRemoteAlphaDeployESBinariesCleanupRecordStagingParentMissing(t *testing.T) {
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
			if record["remote_cleanup_completed"] != true || record["transient_staging_removed"] != true {
				t.Fatalf("remote_cleanup_completed=%v transient_staging_removed=%v, want true and true",
					record["remote_cleanup_completed"], record["transient_staging_removed"])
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
// there is nothing to remove there: the fields keep the values they had.
func TestRemoteAlphaDeployESBinariesCleanupRecordWithNothingCopied(t *testing.T) {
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
			wantCleanup := true
			if mode == "interactive" {
				modeFlag = " --interactive-sudo"
				wantCleanup = false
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
			if record["remote_cleanup_completed"] != wantCleanup {
				t.Fatalf("remote_cleanup_completed is %v, want %v", record["remote_cleanup_completed"], wantCleanup)
			}
			if record["transient_staging_removed"] != wantCleanup {
				t.Fatalf("transient_staging_removed is %v, want %v", record["transient_staging_removed"], wantCleanup)
			}
		})
	}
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
	wantExit := scenario.wantExit
	if mode == "interactive" {
		modeFlag = " --interactive-sudo"
		wantExit = scenario.wantInteractiveExit
	}
	uploadTreeOverride := ""
	if scenario.uploadTreeBad {
		uploadTreeOverride = "remote_alpha_deploy_es_binaries_stage_upload_remote_tree() { return 1; }\n"
	}
	outputDir := filepath.Join(tmpDir, "output")
	shellBody := cleanupRecordStageShellBody(uploadTreeOverride, " --apply", runID, modeFlag, outputDir)
	stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, h.env(extraEnv...), shellBody)
	gotExit := cleanupRecordExitCode(t, err)
	if gotExit != wantExit {
		t.Fatalf("exit status is %d, want %d\nstdout=%s\nstderr=%s", gotExit, wantExit, stdout, stderr)
	}

	record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
	wantCleanup := !leavesFolder
	if record["remote_cleanup_completed"] != wantCleanup {
		t.Fatalf("remote_cleanup_completed is %v, want %v", record["remote_cleanup_completed"], wantCleanup)
	}
	if record["transient_staging_removed"] != wantCleanup {
		t.Fatalf("transient_staging_removed is %v, want %v", record["transient_staging_removed"], wantCleanup)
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
