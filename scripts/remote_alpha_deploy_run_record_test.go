package scripts_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const runRecordWriteFailurePrefix = "remote alpha ES binary deployment: could not write the helper staging record "

const runRecordGoodRunExpected = `{
  "apply_exit_code": null,
  "apply_ran": false,
  "checker": {
    "accepted_evidence": true,
    "apply_ready": true,
    "blocker_count": 0,
    "deployment_needed": true,
    "errors": [],
    "expected_exit_code": 0,
    "overall_classification": "warning",
    "schema_version": "execution-substrate.remote-alpha.es-binary-deployment-summary.v1",
    "valid_json": true,
    "warning_count": 1
  },
  "checker_exit_code": 0,
  "checker_ran": true,
  "failure_classification": null,
  "git_commit": "",
  "local_files": [
    {
      "path": "/fixed/local",
      "sha256": "abc"
    }
  ],
  "local_git_commit": "",
  "local_outputs": {
    "apply_summary_output_path": "es-binary-deployment-apply-summary.json",
    "check_output_path": "es-binary-deployment-check-only.json",
    "helper_staging_record_output_path": "es-binary-deployment-helper-staging-record.json"
  },
  "remote_cleanup_completed": true,
  "remote_staged_path": "/var/tmp/execution-substrate-remote-alpha/helper-staging/good-run",
  "remote_staging": {
    "items": [
      {
        "group": "root",
        "inside_staging_root": true,
        "mode": "0755",
        "not_group_or_other_writable": true,
        "owner": "root",
        "path": "/var/tmp/execution-substrate-remote-alpha/helper-staging/good-run",
        "root_owned": true
      },
      {
        "group": "root",
        "inside_staging_root": true,
        "mode": "0755",
        "not_group_or_other_writable": true,
        "owner": "root",
        "path": "/var/tmp/execution-substrate-remote-alpha/helper-staging/good-run/scripts",
        "root_owned": true
      },
      {
        "group": "root",
        "inside_staging_root": true,
        "mode": "0755",
        "not_group_or_other_writable": true,
        "owner": "root",
        "path": "/var/tmp/execution-substrate-remote-alpha/helper-staging/good-run/scripts/internal",
        "root_owned": true
      },
      {
        "group": "root",
        "inside_staging_root": true,
        "mode": "0755",
        "not_group_or_other_writable": true,
        "owner": "root",
        "path": "/var/tmp/execution-substrate-remote-alpha/helper-staging/good-run/payload",
        "root_owned": true
      },
      {
        "group": "root",
        "inside_staging_root": true,
        "mode": "0755",
        "not_group_or_other_writable": true,
        "owner": "root",
        "path": "/var/tmp/execution-substrate-remote-alpha/helper-staging/good-run/scripts/remote_alpha_deploy_es_binaries.sh",
        "root_owned": true
      },
      {
        "group": "root",
        "inside_staging_root": true,
        "mode": "0644",
        "not_group_or_other_writable": true,
        "owner": "root",
        "path": "/var/tmp/execution-substrate-remote-alpha/helper-staging/good-run/scripts/internal/remote_alpha_deploy_es_binaries.sh",
        "root_owned": true
      },
      {
        "group": "root",
        "inside_staging_root": true,
        "mode": "0755",
        "not_group_or_other_writable": true,
        "owner": "root",
        "path": "/var/tmp/execution-substrate-remote-alpha/helper-staging/good-run/payload/es",
        "root_owned": true
      },
      {
        "group": "root",
        "inside_staging_root": true,
        "mode": "0755",
        "not_group_or_other_writable": true,
        "owner": "root",
        "path": "/var/tmp/execution-substrate-remote-alpha/helper-staging/good-run/payload/es-runtime-support",
        "root_owned": true
      },
      {
        "group": "root",
        "inside_staging_root": true,
        "mode": "0755",
        "not_group_or_other_writable": true,
        "owner": "root",
        "path": "/var/tmp/execution-substrate-remote-alpha/helper-staging/good-run/payload/esconfigcheck",
        "root_owned": true
      },
      {
        "group": "root",
        "inside_staging_root": true,
        "mode": "0755",
        "not_group_or_other_writable": true,
        "owner": "root",
        "path": "/var/tmp/execution-substrate-remote-alpha/helper-staging/good-run/payload/agsconfigcheck",
        "root_owned": true
      },
      {
        "group": "root",
        "inside_staging_root": true,
        "mode": "0755",
        "not_group_or_other_writable": true,
        "owner": "root",
        "path": "/var/tmp/execution-substrate-remote-alpha/helper-staging/good-run/payload/egsconfigcheck",
        "root_owned": true
      },
      {
        "group": "root",
        "inside_staging_root": true,
        "mode": "0644",
        "not_group_or_other_writable": true,
        "owner": "root",
        "path": "/var/tmp/execution-substrate-remote-alpha/helper-staging/good-run/payload/build-provenance.json",
        "root_owned": true
      }
    ],
    "root_owned_before_execution": true,
    "staged_root": "/var/tmp/execution-substrate-remote-alpha/helper-staging/good-run",
    "validation_errors": []
  },
  "run_id": "good-run",
  "schema_version": "execution-substrate.remote-alpha.es-binary-deployment-stage-provenance.v1",
  "ssh_target": "ds@m75q-test",
  "staged_files": [
    {
      "local_path": "scripts/remote_alpha_deploy_es_binaries.sh",
      "remote_path": "/var/tmp/execution-substrate-remote-alpha/helper-staging/good-run/scripts/remote_alpha_deploy_es_binaries.sh"
    },
    {
      "local_path": "scripts/internal/remote_alpha_deploy_es_binaries.sh",
      "remote_path": "/var/tmp/execution-substrate-remote-alpha/helper-staging/good-run/scripts/internal/remote_alpha_deploy_es_binaries.sh"
    },
    {
      "local_path": "payload/es",
      "remote_path": "/var/tmp/execution-substrate-remote-alpha/helper-staging/good-run/payload/es"
    },
    {
      "local_path": "payload/es-runtime-support",
      "remote_path": "/var/tmp/execution-substrate-remote-alpha/helper-staging/good-run/payload/es-runtime-support"
    },
    {
      "local_path": "payload/esconfigcheck",
      "remote_path": "/var/tmp/execution-substrate-remote-alpha/helper-staging/good-run/payload/esconfigcheck"
    },
    {
      "local_path": "payload/agsconfigcheck",
      "remote_path": "/var/tmp/execution-substrate-remote-alpha/helper-staging/good-run/payload/agsconfigcheck"
    },
    {
      "local_path": "payload/egsconfigcheck",
      "remote_path": "/var/tmp/execution-substrate-remote-alpha/helper-staging/good-run/payload/egsconfigcheck"
    }
  ],
  "staging_occurred": true,
  "staging_retained_for_diagnostics": false,
  "sudo_mode": "noninteractive",
  "sudo_or_preflight_blocker": null,
  "sudo_unavailable": false,
  "transient_staging_removed": true,
  "wrapper_tooling_error": false
}
`

func runRecordCallCount(path string) int {
	text := readIfExists(path)
	if text == "<missing>" {
		return 0
	}
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return 0
	}
	return len(strings.Split(trimmed, "\n"))
}

func runRecordOutputNames(t *testing.T, dir string) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make(map[string]bool, len(entries))
	for _, entry := range entries {
		names[entry.Name()] = true
	}
	return names
}

func TestRemoteAlphaDeployESBinariesRunRecordEarlyStopRemovesEarlierRecord(t *testing.T) {
	t.Parallel()
	const earlier = `{"run":"earlier"}` + "\n"
	for _, mode := range []string{"check", "apply"} {
		for _, row := range []string{"missing ssh command", "refused path option"} {
			t.Run(mode+"/"+row, func(t *testing.T) {
				t.Parallel()
				tmpDir := t.TempDir()
				h := setupFakeRemoteESBinaryDeploymentStageHarness(t,
					filepath.Join(tmpDir, "unused-check.json"),
					filepath.Join(tmpDir, "unused-summary.json"),
				)
				outputDir := filepath.Join(tmpDir, "output")
				recordPath := filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName)
				if err := os.MkdirAll(outputDir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(recordPath, []byte(earlier), 0o644); err != nil {
					t.Fatal(err)
				}
				operation := " --check-only"
				if mode == "apply" {
					operation = " --apply"
				}
				override := ""
				refusedPath := ""
				refusedParent := ""
				if row == "missing ssh command" {
					override = `remote_alpha_deploy_es_binaries_require_command() {
  if [[ "$1" == ssh ]]; then
    printf 'ssh is required\n' >&2
    return 1
  fi
  command -v "$1" >/dev/null 2>&1
}
`
				} else {
					blocker := filepath.Join(tmpDir, "not-a-folder")
					if err := os.WriteFile(blocker, nil, 0o644); err != nil {
						t.Fatal(err)
					}
					refusedPath = filepath.Join(blocker, "check-only.json")
					refusedParent = blocker
					operation += " --check-output " + fmt.Sprintf("%q", refusedPath)
				}
				shellBody := cleanupRecordStageShellBody(override, operation, "early-stop", "", outputDir)
				stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, h.env(), shellBody)
				if got := cleanupRecordExitCode(t, err); got != 1 {
					t.Fatalf("exit status is %d, want 1\nstdout=%s\nstderr=%s", got, stdout, stderr)
				}
				if got := readIfExists(recordPath); got != "<missing>" {
					t.Fatalf("an earlier record is still in the output folder: %q", got)
				}
				if row == "missing ssh command" {
					if string(stderr) != "ssh is required\n" {
						t.Fatalf("the run did not refuse the missing ssh command once: %q", stderr)
					}
				} else {
					lines := 0
					for _, line := range strings.Split(string(stderr), "\n") {
						if strings.Contains(line, refusedParent) {
							lines++
						}
					}
					if lines != 1 || !strings.Contains(string(stderr), "File exists") {
						t.Fatalf("the run did not refuse the path option once with File exists: %q", stderr)
					}
				}
				if count := runRecordCallCount(h.sshLogPath); count != 0 {
					t.Fatalf("ssh was called %d times before the run stopped\nstdout=%s\nstderr=%s", count, stdout, stderr)
				}
				if count := runRecordCallCount(h.scpLogPath); count != 0 {
					t.Fatalf("scp was called %d times before the run stopped\nstdout=%s\nstderr=%s", count, stdout, stderr)
				}
			})
		}
	}
}

func TestRemoteAlphaDeployESBinariesRunRecordCannotBeRemovedStopsBeforeRemote(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"check", "apply"} {
		mode := mode
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t,
				filepath.Join(tmpDir, "unused-check.json"),
				filepath.Join(tmpDir, "unused-summary.json"),
			)
			outputDir := filepath.Join(tmpDir, "output")
			recordPath := filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName)
			if err := os.MkdirAll(recordPath, 0o755); err != nil {
				t.Fatal(err)
			}
			operation := " --check-only"
			if mode == "apply" {
				operation = " --apply"
			}
			shellBody := cleanupRecordStageShellBody("", operation, "unremovable-record", "", outputDir)
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, h.env(), shellBody)
			if got := cleanupRecordExitCode(t, err); got != 1 {
				t.Fatalf("exit status is %d, want 1\nstdout=%s\nstderr=%s", got, stdout, stderr)
			}
			if count := runRecordCallCount(h.sshLogPath); count != 0 {
				t.Fatalf("ssh was called %d times although the earlier record could not be removed\nstderr=%s", count, stderr)
			}
			if count := runRecordCallCount(h.scpLogPath); count != 0 {
				t.Fatalf("scp was called %d times although the earlier record could not be removed\nstderr=%s", count, stderr)
			}
			lines := 0
			for _, line := range strings.Split(string(stderr), "\n") {
				if strings.Contains(line, recordPath) {
					lines++
				}
			}
			lowered := strings.ToLower(string(stderr))
			if lines != 1 || !strings.Contains(lowered, "is a directory") {
				t.Fatalf("the run did not refuse the unremovable record once with its reason: %q", stderr)
			}
			if info, statErr := os.Lstat(recordPath); statErr != nil || !info.IsDir() {
				t.Fatalf("the planted folder at the record path changed: %v %v", info, statErr)
			}
			if got := readIfExists(recordPath); got != "<missing>" {
				t.Fatalf("a record was read from the unremovable path: %q", got)
			}
			if got := readIfExists(filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageCheckOnlyArtifactName)); got != "<missing>" {
				t.Fatalf("the check report was written after the refusal: %q", got)
			}
		})
	}
}

func TestRemoteAlphaDeployESBinariesRunRecordWriteFailure(t *testing.T) {
	t.Parallel()
	const applyError = "an error that apply prints"
	const installError = "simulated install failure for /tmp/execution-substrate-es-binary-deployment-upload-write-failure-failed-install-interactive/"
	for _, tc := range []struct {
		name        string
		operation   string
		modeFlag    string
		env         []string
		wantExit    int
		firstError  string
		wantCheck   bool
		wantSummary bool
		failed      bool
	}{
		{
			name:      "check noninteractive",
			operation: " --check-only",
			wantExit:  1,
			wantCheck: true,
		},
		{
			name:      "check interactive",
			operation: " --check-only",
			modeFlag:  " --interactive-sudo",
			wantExit:  1,
			wantCheck: true,
		},
		{
			name:        "apply noninteractive",
			operation:   " --apply",
			wantExit:    1,
			wantCheck:   true,
			wantSummary: true,
		},
		{
			name:        "apply interactive",
			operation:   " --apply",
			modeFlag:    " --interactive-sudo",
			wantExit:    1,
			wantCheck:   true,
			wantSummary: true,
		},
		{
			name:        "failed apply noninteractive",
			operation:   " --apply",
			env:         []string{"FAKE_REMOTE_APPLY_EXIT=1", "FAKE_REMOTE_APPLY_STDERR=" + applyError + "\n"},
			wantExit:    1,
			firstError:  applyError + "\n",
			wantCheck:   true,
			wantSummary: true,
			failed:      true,
		},
		{
			name:       "failed install interactive",
			operation:  " --apply",
			modeFlag:   " --interactive-sudo",
			env:        []string{"FAKE_REMOTE_INSTALL_FAIL_ON=/scripts/remote_alpha_deploy_es_binaries.sh"},
			wantExit:   1,
			firstError: installError,
			failed:     true,
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, goodESBinaryDeploymentStageCheckOnlyReport())
			writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			realMktemp, lookPathErr := exec.LookPath("mktemp")
			if lookPathErr != nil {
				t.Fatal(lookPathErr)
			}
			outputDir := filepath.Join(tmpDir, "output")
			recordPath := filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName)
			tempDir := filepath.Join(tmpDir, "temp")
			if err := os.Mkdir(tempDir, 0o700); err != nil {
				t.Fatal(err)
			}
			mktempScript := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "-d" && "${RUN_RECORD_MKTEMP_DIR:-}" != "" ]]; then
  mkdir -p -- "${RUN_RECORD_MKTEMP_DIR}"
  mkdir -- "${RUN_RECORD_MKTEMP_DIR}/record-run"
  printf '%%s\n' "${RUN_RECORD_MKTEMP_DIR}/record-run"
  exit 0
fi
exec %q "$@"
`, realMktemp)
			writeExecutable(t, h.localBin, "mktemp", mktempScript)
			override := fmt.Sprintf("remote_alpha_deploy_es_binaries_stage_validate_local_upload_tree() {\n  mkdir -p -- %q\n}\n", recordPath)
			runID := strings.NewReplacer(" ", "-", "_", "-").Replace("write-failure-" + tc.name)
			shellBody := cleanupRecordStageShellBody(override, tc.operation, runID, tc.modeFlag, outputDir)
			env := h.env(append([]string{"TMPDIR=" + tempDir, "RUN_RECORD_MKTEMP_DIR=" + tempDir}, tc.env...)...)
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, env, shellBody)
			if got := cleanupRecordExitCode(t, err); got != tc.wantExit {
				t.Fatalf("exit status is %d, want %d\nstdout=%s\nstderr=%s", got, tc.wantExit, stdout, stderr)
			}
			wantRecordLine := runRecordWriteFailurePrefix + recordPath + " (Is a directory)\n"
			if got := strings.Count(string(stderr), runRecordWriteFailurePrefix); got != 1 {
				t.Fatalf("the record failure was said %d times, want once\nstderr=%s", got, stderr)
			}
			if !strings.Contains(string(stderr), wantRecordLine) {
				t.Fatalf("the record failure line is missing %q\nstderr=%s", wantRecordLine, stderr)
			}
			if tc.firstError != "" && !strings.HasPrefix(string(stderr), tc.firstError) {
				t.Fatalf("the first error line changed, want prefix %q\nstderr=%s", tc.firstError, stderr)
			}
			if info, statErr := os.Lstat(recordPath); statErr != nil || !info.IsDir() {
				t.Fatalf("the planted folder at the record path changed: %v %v", info, statErr)
			}
			if got := readIfExists(recordPath); got != "<missing>" {
				t.Fatalf("a record was read from the failed write path: %q", got)
			}
			names := runRecordOutputNames(t, outputDir)
			allowed := map[string]bool{
				remoteAlphaESBinaryDeploymentStageHelperStagingRecordName:  true,
				remoteAlphaESBinaryDeploymentStageCheckOnlyArtifactName:    true,
				remoteAlphaESBinaryDeploymentStageApplySummaryArtifactName: true,
			}
			for name := range names {
				if !allowed[name] || strings.HasPrefix(name, ".") {
					t.Fatalf("the failed write left %q beside the record\nstdout=%s\nstderr=%s", name, stdout, stderr)
				}
			}
			checkReport := filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageCheckOnlyArtifactName)
			if present := readIfExists(checkReport) != "<missing>"; present != tc.wantCheck {
				t.Fatalf("the check report is present %v, want %v\nstderr=%s", present, tc.wantCheck, stderr)
			}
			applySummary := filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageApplySummaryArtifactName)
			if present := readIfExists(applySummary) != "<missing>"; present != tc.wantSummary {
				t.Fatalf("the apply summary is present %v, want %v\nstderr=%s", present, tc.wantSummary, stderr)
			}
			entries, readErr := os.ReadDir(tempDir)
			if readErr != nil || len(entries) != 0 {
				t.Fatalf("the temporary folder was not removed: %v %v", readErr, entries)
			}
			if !tc.failed {
				for _, remotePath := range []string{
					"/tmp/execution-substrate-es-binary-deployment-upload-" + runID,
					"/tmp/execution-substrate-es-binary-deployment-artifacts-" + runID,
					remoteAlphaESBinaryDeploymentStageDefaultStagingRoot + "/" + runID,
				} {
					_, statErr := os.Stat(fakeRemotePath(h.remoteRoot, remotePath))
					if !os.IsNotExist(statErr) {
						t.Fatalf("%s was not cleaned up before the record write: %v", remotePath, statErr)
					}
				}
			}
		})
	}
}

func TestRemoteAlphaDeployESBinariesRunRecordGoodRunBytes(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
	applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
	writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, goodESBinaryDeploymentStageCheckOnlyReport())
	writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
	h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
	outputDir := filepath.Join(tmpDir, "output")
	override := "umask 022\n" +
		"remote_alpha_deploy_es_binaries_stage_local_file_meta() {\n" +
		"  printf '%s\\n' '[{\"path\": \"/fixed/local\", \"sha256\": \"abc\"}]' > \"$1\"\n" +
		"}\n"
	shellBody := cleanupRecordStageShellBody(override, " --check-only", "good-run", "", outputDir)
	output, err := runSourcedESBinaryDeploymentHelper(t, h.env(), shellBody)
	if err != nil {
		t.Fatalf("the good run failed: %v\n%s", err, output)
	}
	data, readErr := os.ReadFile(filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(data) != runRecordGoodRunExpected {
		t.Fatalf("the record bytes changed:\ngot:\n%s\nwant:\n%s", data, runRecordGoodRunExpected)
	}
	info, statErr := os.Lstat(filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
	if statErr != nil {
		t.Fatal(statErr)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("the record is mode %04o under umask 022, want 0644", info.Mode().Perm())
	}
}

func TestRemoteAlphaDeployESBinariesRunRecordIsWrittenBesideAndRenamed(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
	applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
	writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, goodESBinaryDeploymentStageCheckOnlyReport())
	writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
	h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
	outputDir := filepath.Join(tmpDir, "output")
	recordPath := filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName)
	victim := filepath.Join(tmpDir, "victim.json")
	const victimText = "victim\n"
	if err := os.WriteFile(victim, []byte(victimText), 0o644); err != nil {
		t.Fatal(err)
	}
	override := fmt.Sprintf("remote_alpha_deploy_es_binaries_stage_validate_local_upload_tree() {\n  ln -s %q %q\n}\n",
		victim, recordPath)
	shellBody := cleanupRecordStageShellBody(override, " --check-only", "renamed-record", "", outputDir)
	output, err := runSourcedESBinaryDeploymentHelper(t, h.env(), shellBody)
	if err != nil {
		t.Fatalf("the good run failed: %v\n%s", err, output)
	}
	if got := readIfExists(victim); got != victimText {
		t.Fatalf("the record was written through the symbolic link: %q", got)
	}
	info, statErr := os.Lstat(recordPath)
	if statErr != nil {
		t.Fatal(statErr)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("the record was not renamed into place as a regular file: %v", info.Mode())
	}
	record := readJSONFile(t, recordPath)
	if record["run_id"] != "renamed-record" {
		t.Fatalf("the renamed record names run_id %v, want renamed-record", record["run_id"])
	}
}

// When one of the small JSON files the record is built from is empty or cut
// off, the record cannot be made: one line names its path and the decoder's
// reason, without a traceback, and the run ends 1.
func TestRemoteAlphaDeployESBinariesRunRecordUnreadableLocalFileMetaGivesOneLine(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		content    string
		wantReason string
	}{
		{
			name:       "empty file",
			content:    "",
			wantReason: "Expecting value: line 1 column 1 (char 0)",
		},
		{
			name:       "cut off in the middle",
			content:    `[{"path": "/fixed/local", "sha256": "ab`,
			wantReason: "Unterminated string starting at: line 1 column 37 (char 36)",
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, goodESBinaryDeploymentStageCheckOnlyReport())
			writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			outputDir := filepath.Join(tmpDir, "output")
			recordPath := filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName)
			override := fmt.Sprintf(`remote_alpha_deploy_es_binaries_stage_local_file_meta() {
  printf '%%s' %q > "$1"
}
`, tc.content)
			shellBody := cleanupRecordStageShellBody(override, " --check-only", "unreadable-local-meta", "", outputDir)
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, h.env(), shellBody)
			if got := cleanupRecordExitCode(t, err); got != 1 {
				t.Fatalf("exit status is %d, want 1\nstdout=%s\nstderr=%s", got, stdout, stderr)
			}
			wantLine := runRecordWriteFailurePrefix + recordPath + " (" + tc.wantReason + ")\n"
			if string(stderr) != wantLine {
				t.Fatalf("stderr is %q, want one line %q", stderr, wantLine)
			}
			if strings.Contains(string(stderr), "Traceback") {
				t.Fatalf("the record failure showed a traceback:\n%s", stderr)
			}
			if got := readIfExists(recordPath); got != "<missing>" {
				t.Fatalf("a record was written to the failed path: %q", got)
			}
		})
	}
}

// A run that already failed keeps its exit status when the record cannot be
// written, not the 1 a run that would have passed gets.
func TestRemoteAlphaDeployESBinariesRunRecordFailedRunKeepsItsExitStatus(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	h := setupFakeRemoteESBinaryDeploymentStageHarness(t,
		filepath.Join(tmpDir, "unused-check.json"),
		filepath.Join(tmpDir, "unused-summary.json"),
	)
	outputDir := filepath.Join(tmpDir, "output")
	recordPath := filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName)
	if err := os.MkdirAll(recordPath, 0o755); err != nil {
		t.Fatal(err)
	}
	localMetaPath := filepath.Join(tmpDir, "missing-local-files.json")
	shellBody := fmt.Sprintf(`
remote_alpha_deploy_es_binaries_stage_defaults
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_OUTPUT_DIR=%q
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET=ds@m75q-test
remote_alpha_deploy_es_binaries_stage_finalize_paths
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_LOCAL_FILE_META_PATH=%q
trap remote_alpha_deploy_es_binaries_stage_exit_trap EXIT
exit 7
`, outputDir, localMetaPath)
	stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, h.env(), shellBody)
	if got := cleanupRecordExitCode(t, err); got != 7 {
		t.Fatalf("exit status is %d, want 7\nstdout=%s\nstderr=%s", got, stdout, stderr)
	}
	wantLine := runRecordWriteFailurePrefix + recordPath + " (Is a directory)\n"
	if string(stderr) != wantLine {
		t.Fatalf("stderr is %q, want one line %q", stderr, wantLine)
	}
	if info, statErr := os.Lstat(recordPath); statErr != nil || !info.IsDir() {
		t.Fatalf("the planted folder at the record path changed: %v %v", info, statErr)
	}
}

// The record's mode follows the umask.
func TestRemoteAlphaDeployESBinariesRunRecordModeFollowsUmask(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
	applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
	writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, goodESBinaryDeploymentStageCheckOnlyReport())
	writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
	h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
	outputDir := filepath.Join(tmpDir, "output")
	override := "umask 077\n" +
		"remote_alpha_deploy_es_binaries_stage_local_file_meta() {\n" +
		"  printf '%s\\n' '[{\"path\": \"/fixed/local\", \"sha256\": \"abc\"}]' > \"$1\"\n" +
		"}\n"
	shellBody := cleanupRecordStageShellBody(override, " --check-only", "umask-077", "", outputDir)
	output, err := runSourcedESBinaryDeploymentHelper(t, h.env(), shellBody)
	if err != nil {
		t.Fatalf("the good run failed: %v\n%s", err, output)
	}
	info, statErr := os.Lstat(filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
	if statErr != nil {
		t.Fatal(statErr)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("the record is mode %04o under umask 077, want 0600", info.Mode().Perm())
	}
}

// The record is written through a temporary file beside its path, so the
// rename into place cannot fail across folders.
func TestRemoteAlphaDeployESBinariesRunRecordTempFileIsBesideItsPath(t *testing.T) {
	t.Parallel()
	source := mustRead(t, filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_deploy_es_binaries.sh"))
	want := `tempfile.mkstemp(prefix=f".{output_path.name}.", dir=os.fspath(output_path.parent))`
	if !strings.Contains(source, want) {
		t.Fatalf("the record's temporary file is not made beside its path: missing %q", want)
	}
}
