package scripts_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func runStageESTLSPrepRulesWrapperInDir(t *testing.T, dir string, env []string, args ...string) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	scriptPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_stage_es_config_tls_prep.sh")
	cmd := exec.CommandContext(ctx, "/bin/bash", append([]string{scriptPath}, args...)...)
	cmd.Dir = dir
	cmd.Env = env
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("wrapper did not finish within 60 seconds: %v\n%s", err, output)
	}
	return output, err
}

func runStageESTLSPrepRulesWrapper(t *testing.T, env []string, args ...string) ([]byte, error) {
	t.Helper()
	return runStageESTLSPrepRulesWrapperInDir(t, executionSubstrateRepoRoot, env, args...)
}

func runStageESTLSPrepRulesBash(t *testing.T, env []string, script string, args ...string) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	argv := append([]string{"-c", script, "_"}, args...)
	cmd := exec.CommandContext(ctx, "/bin/bash", argv...)
	cmd.Dir = executionSubstrateRepoRoot
	if env == nil {
		cmd.Env = os.Environ()
	} else {
		cmd.Env = env
	}
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("bash did not finish within 60 seconds: %v\n%s", err, output)
	}
	return output, err
}

func quoteStageESTLSPrepRulesShell(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func requireStageESTLSPrepRulesSuccess(t *testing.T, output []byte, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("command failed: %v\n%s", err, output)
	}
}

func requireStageESTLSPrepRulesFailure(t *testing.T, output []byte, err error, wantExit int, wantText string) {
	t.Helper()
	if err == nil {
		t.Fatalf("command succeeded, want exit %d and refusal %q\n%s", wantExit, wantText, output)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("command failed without exit status: %v\n%s", err, output)
	}
	gotExit := exitErr.ExitCode()
	if gotExit != wantExit {
		t.Fatalf("exit %d, want %d; output %q, want refusal %q", gotExit, wantExit, output, wantText)
	}
	if wantText != "" && !strings.Contains(string(output), wantText) {
		t.Fatalf("output %q, want refusal %q", output, wantText)
	}
}

func withStageESTLSPrepRulesEnv(env []string, key string, value string) []string {
	out := make([]string, 0, len(env)+1)
	prefix := key + "="
	replaced := false
	for _, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			out = append(out, prefix+value)
			replaced = true
			continue
		}
		out = append(out, entry)
	}
	if !replaced {
		out = append(out, prefix+value)
	}
	return out
}

func readStageESTLSPrepRulesLogLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		t.Fatalf("read %s: %v", path, err)
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

func writeStageESTLSPrepRulesRaw(t *testing.T, path string, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func setupStageESTLSPrepRulesHarness(t *testing.T, report map[string]any) (*fakeRemoteStageHarness, string, string) {
	t.Helper()
	tmpDir := t.TempDir()
	checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
	applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
	if report == nil {
		report = goodStageCheckOnlyReport(remoteAlphaStageDefaultSummaryPath)
	}
	writeStageCheckOnlyReport(t, checkOnlyReportPath, report)
	writeStageApplySummary(t, applySummaryPath)
	h := setupFakeRemoteStageHarness(t, checkOnlyReportPath, applySummaryPath)
	return h, checkOnlyReportPath, applySummaryPath
}

func warmStageESTLSPrepRulesHarness(t *testing.T, h *fakeRemoteStageHarness) {
	t.Helper()
	var scripts []string
	for _, dir := range []string{h.localBin, h.remoteBin} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("read stand-in folder %s: %v", dir, err)
		}
		for _, entry := range entries {
			if entry.IsDir() || entry.Name() == "mktemp" {
				continue
			}
			scripts = append(scripts, filepath.Join(dir, entry.Name()))
		}
	}
	var wait sync.WaitGroup
	for _, path := range scripts {
		path := path
		wait.Add(1)
		go func() {
			defer wait.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, path)
			cmd.Dir = executionSubstrateRepoRoot
			cmd.Env = append(os.Environ(), "PATH="+h.localBin+":"+h.remoteBin+":"+os.Getenv("PATH"))
			cmd.Stdout = io.Discard
			cmd.Stderr = io.Discard
			if err := cmd.Run(); err != nil && ctx.Err() != nil {
				t.Errorf("warm stand-in %s: %v", path, err)
			}
		}()
	}
	wait.Wait()
	resetStageESTLSPrepRulesHarnessLogs(t, h)
}

func resetStageESTLSPrepRulesHarnessLogs(t *testing.T, h *fakeRemoteStageHarness) {
	t.Helper()
	for _, path := range []string{h.sshLogPath, h.scpLogPath, h.sudoLogPath, h.installLogPath, h.helperLogPath} {
		removeStageESTLSPrepRulesFile(t, path)
	}
}

func removeStageESTLSPrepRulesFile(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("remove %s: %v", path, err)
	}
}

func wrapStageESTLSPrepRulesStandIn(t *testing.T, dir string, name string, wrapper string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	original := filepath.Join(dir, name+"-standin")
	if err := os.Rename(path, original); err != nil {
		t.Fatalf("rename stand-in %s: %v", path, err)
	}
	content := strings.ReplaceAll(wrapper, "@ORIGINAL@", quoteStageESTLSPrepRulesShell(original))
	writeExecutable(t, dir, name, content)
	return original
}

func installStageESTLSPrepRulesSudoHooks(t *testing.T, h *fakeRemoteStageHarness) {
	t.Helper()
	wrapStageESTLSPrepRulesStandIn(t, h.remoteBin, "sudo", `#!/usr/bin/env bash
set -euo pipefail
export STAGE_ESTLSPREP_RULES_SUDO=1
exec @ORIGINAL@ "$@"
`)
	wrapStageESTLSPrepRulesStandIn(t, h.remoteBin, "install", `#!/usr/bin/env bash
set -euo pipefail
if [[ "${STAGE_ESTLSPREP_RULES_SUDO:-}" != "1" ]]
then
  echo "install must run through sudo: $*" >&2
  exit 97
fi
exec @ORIGINAL@ "$@"
`)
	realRM, err := exec.LookPath("rm")
	if err != nil {
		t.Fatalf("find rm: %v", err)
	}
	rmScript := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
if [[ "${STAGE_ESTLSPREP_RULES_SUDO:-}" != "1" ]]
then
  for arg in "$@"
  do
    case "$arg" in
      */helper-staging|*/helper-staging/*)
        echo "staging removal must run through sudo: $*" >&2
        exit 97
        ;;
    esac
  done
fi
exec %s "$@"
`, quoteStageESTLSPrepRulesShell(realRM))
	writeExecutable(t, h.remoteBin, "rm", rmScript)
}

func wrapStageESTLSPrepRulesScpSnapshot(t *testing.T, h *fakeRemoteStageHarness) string {
	t.Helper()
	snapshotPath := filepath.Join(t.TempDir(), "upload-snapshot.json")
	wrapStageESTLSPrepRulesStandIn(t, h.localBin, "scp", `#!/usr/bin/env bash
set -euo pipefail
if [[ -n "${STAGE_ESTLSPREP_RULES_UPLOAD_SNAPSHOT:-}" ]]
then
  python3 - "$@" <<'PY'
import hashlib
import json
import os
import pathlib
import stat
import sys

snapshot = pathlib.Path(os.environ["STAGE_ESTLSPREP_RULES_UPLOAD_SNAPSHOT"])
fake_root = os.environ["FAKE_REMOTE_ROOT"]
args = sys.argv[1:]
if args and args[0] == "-r":
    args = args[1:]
if len(args) == 2:
    src, dest = args
    if ":" in dest and ":" not in src:
        remote_path = dest.split(":", 1)[1]
        upload_root = pathlib.Path(fake_root + remote_path.rstrip("/"))
        info = upload_root.stat() if upload_root.exists() else None
        files = {}
        for path in sorted(pathlib.Path(src).rglob("*")):
            if path.is_file():
                rel = path.relative_to(src).as_posix()
                files[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
        payload = {
            "dest": dest,
            "upload_root_exists": info is not None,
            "upload_root_mode": format(stat.S_IMODE(info.st_mode), "04o") if info else "",
            "upload_root_entries": sorted(p.name for p in upload_root.iterdir()) if info else [],
            "source_files": files,
        }
        snapshot.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")
PY
fi
exec @ORIGINAL@ "$@"
`)
	return snapshotPath
}

func wrapStageESTLSPrepRulesScpFailures(t *testing.T, h *fakeRemoteStageHarness) {
	t.Helper()
	wrapStageESTLSPrepRulesStandIn(t, h.localBin, "scp", `#!/usr/bin/env bash
set -euo pipefail
src="$1"
dest="$2"
if [[ "$1" == "-r" ]]
then
  src="$2"
  dest="$3"
fi
if [[ "$src" == *:* && "$dest" != *:* && -n "${STAGE_ESTLSPREP_RULES_FETCH_PARENT_LOG:-}" ]]
then
  if [[ -d "$(dirname "$dest")" ]]
  then
    printf 'present\n' >> "${STAGE_ESTLSPREP_RULES_FETCH_PARENT_LOG}"
  else
    printf 'missing\n' >> "${STAGE_ESTLSPREP_RULES_FETCH_PARENT_LOG}"
  fi
fi
if [[ "${STAGE_ESTLSPREP_RULES_SCP_FAIL_UPLOAD:-}" == "true" && "$src" != *:* && "$dest" == *:* ]]
then
  echo "scp: upload failed" >&2
  exit 71
fi
if [[ "${STAGE_ESTLSPREP_RULES_SCP_FAIL_FETCH:-}" == "true" && "$src" == *:* && "$dest" != *:* ]]
then
  echo "scp: fetch failed" >&2
  exit 71
fi
exec @ORIGINAL@ "$@"
`)
}

func wrapStageESTLSPrepRulesSshFailure(t *testing.T, h *fakeRemoteStageHarness) {
	t.Helper()
	wrapStageESTLSPrepRulesStandIn(t, h.localBin, "ssh", `#!/usr/bin/env bash
set -euo pipefail
tmp="$(mktemp)"
cat >"$tmp"
status=0
body="$(cat "$tmp")"
if [[ -n "${STAGE_ESTLSPREP_RULES_SSH_FAIL_TEXT:-}" ]]
then
  if [[ "$body" == *"${STAGE_ESTLSPREP_RULES_SSH_FAIL_TEXT}"* ]]
  then
    echo "ssh: remote step failed" >&2
    rm -f "$tmp"
    exit 71
  fi
fi
@ORIGINAL@ "$@" <"$tmp" || status=$?
rm -f "$tmp"
exit "$status"
`)
}

func wrapStageESTLSPrepRulesSshOutputFailure(t *testing.T, h *fakeRemoteStageHarness, text string) {
	t.Helper()
	script := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
tmp="$(mktemp)"
cat >"$tmp"
status=0
body="$(cat "$tmp")"
if [[ "$body" == *%s* ]]
then
  @ORIGINAL@ "$@" <"$tmp" || status=$?
  rm -f "$tmp"
  echo "ssh: remote step failed" >&2
  exit 71
fi
@ORIGINAL@ "$@" <"$tmp" || status=$?
rm -f "$tmp"
exit "$status"
`, fmt.Sprintf("%q", text))
	wrapStageESTLSPrepRulesStandIn(t, h.localBin, "ssh", script)
}

func wrapStageESTLSPrepRulesSshBlocker(t *testing.T, h *fakeRemoteStageHarness) {
	t.Helper()
	wrapStageESTLSPrepRulesStandIn(t, h.localBin, "ssh", `#!/usr/bin/env bash
set -euo pipefail
tmp="$(mktemp)"
cat >"$tmp"
status=0
body="$(cat "$tmp")"
if [[ -n "${STAGE_ESTLSPREP_RULES_SSH_BLOCK_TEXT:-}" ]]
then
  if [[ "$body" == *"${STAGE_ESTLSPREP_RULES_SSH_BLOCK_TEXT}"* && ! -e "${STAGE_ESTLSPREP_RULES_SSH_BLOCK_FLAG:-}" ]]
  then
    : >"${STAGE_ESTLSPREP_RULES_SSH_BLOCK_FLAG}"
    printf 'blocked\n' >"${STAGE_ESTLSPREP_RULES_SSH_READY_FIFO}"
    exec 9<>"${STAGE_ESTLSPREP_RULES_SSH_HOLD_FIFO}"
    deadline=$((SECONDS + 60))
    while [[ $SECONDS -lt $deadline ]]
    do
      if IFS= read -r -t 1 -u 9 _
      then
        break
      fi
    done
    if [[ $SECONDS -ge $deadline ]]
    then
      echo "ssh stand-in timed out waiting for the hold handshake" >&2
      exit 124
    fi
  fi
fi
@ORIGINAL@ "$@" <"$tmp" || status=$?
rm -f "$tmp"
exit "$status"
`)
}

func wrapStageESTLSPrepRulesStatEditor(t *testing.T, h *fakeRemoteStageHarness) {
	t.Helper()
	wrapStageESTLSPrepRulesStandIn(t, h.remoteBin, "stat", `#!/usr/bin/env bash
set -euo pipefail
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
@ORIGINAL@ "$@" >"$tmp"
python3 - "$tmp" <<'PY'
import os
import pathlib
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
suffix = os.environ.get("STAGE_ESTLSPREP_RULES_STAT_PATH_SUFFIX", "")
field = os.environ.get("STAGE_ESTLSPREP_RULES_STAT_FIELD", "")
value = os.environ.get("STAGE_ESTLSPREP_RULES_STAT_VALUE", "")
strip_zero = os.environ.get("STAGE_ESTLSPREP_RULES_STAT_STRIP_ZERO", "") == "true"
out = []
for line in text.splitlines():
    if not line:
        continue
    fields = line.split("\t")
    if strip_zero and len(fields) >= 3 and fields[2].startswith("0"):
        fields[2] = fields[2][1:]
    if suffix and len(fields) >= 4 and fields[3].endswith(suffix):
        if field == "drop":
            continue
        if field == "truncate":
            out.append("\t".join(fields[:3]))
            continue
        if field == "owner":
            fields[0] = value
        elif field == "group":
            fields[1] = value
        elif field == "mode":
            fields[2] = value
        elif field == "path":
            fields[3] = value
    out.append("\t".join(fields))
sys.stdout.write("\n".join(out) + ("\n" if out else ""))
PY
`)
}

func goodStageESTLSPrepRulesStat(stagingRoot string) string {
	paths := []struct {
		mode string
		path string
	}{
		{"0755", stagingRoot},
		{"0755", stagingRoot + "/scripts"},
		{"0755", stagingRoot + "/scripts/internal"},
		{"0755", stagingRoot + "/scripts/remote_alpha_prepare_es_config_tls.sh"},
		{"0644", stagingRoot + "/scripts/internal/remote_alpha_prepare_es_config_tls.sh"},
	}
	var builder strings.Builder
	for _, item := range paths {
		builder.WriteString(fmt.Sprintf("root\troot\t%s\t%s\n", item.mode, item.path))
	}
	return builder.String()
}

func runStageESTLSPrepRulesStageStatValidator(t *testing.T, statText string, stagingRoot string) (map[string]any, []byte, error) {
	t.Helper()
	dir := t.TempDir()
	statPath := filepath.Join(dir, "stat.txt")
	outputPath := filepath.Join(dir, "remote-meta.json")
	writeStageESTLSPrepRulesRaw(t, statPath, statText)
	script := `set -euo pipefail
REPO_ROOT="$1"
source "$1/scripts/internal/remote_alpha_stage_es_config_tls_prep.sh"
REMOTE_ALPHA_STAGE_ES_CONFIG_TLS_PREP_REMOTE_STAGING_ROOT="$4"
remote_alpha_stage_es_config_tls_prep_validate_stage_stat "$2" "$3"`
	output, err := runStageESTLSPrepRulesBash(t, nil, script,
		executionSubstrateRepoRoot, statPath, outputPath, stagingRoot)
	var meta map[string]any
	if _, statErr := os.Stat(outputPath); statErr == nil {
		meta = readJSONFile(t, outputPath)
	}
	return meta, output, err
}

func runStageESTLSPrepRulesCheckOnlyValidator(t *testing.T, reportText string) ([]byte, error) {
	t.Helper()
	dir := t.TempDir()
	reportPath := filepath.Join(dir, "report.json")
	writeStageESTLSPrepRulesRaw(t, reportPath, reportText)
	script := `set -euo pipefail
REPO_ROOT="$1"
source "$1/scripts/internal/remote_alpha_stage_es_config_tls_prep.sh"
REMOTE_ALPHA_STAGE_ES_CONFIG_TLS_PREP_REMOTE_SUMMARY_PATH="$2"
remote_alpha_stage_es_config_tls_prep_validate_check_only_report "$3"`
	return runStageESTLSPrepRulesBash(t, nil, script,
		executionSubstrateRepoRoot, remoteAlphaStageDefaultSummaryPath, reportPath)
}

func installStageESTLSPrepRulesMktempRecorder(t *testing.T, h *fakeRemoteStageHarness) (string, []string) {
	t.Helper()
	realMktemp, err := exec.LookPath("mktemp")
	if err != nil {
		t.Fatalf("find mktemp: %v", err)
	}
	logPath := filepath.Join(t.TempDir(), "mktemp.log")
	createdDir := filepath.Join(t.TempDir(), "created")
	if err := os.MkdirAll(createdDir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", createdDir, err)
	}
	quoted := quoteStageESTLSPrepRulesShell(realMktemp)
	script := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
if [[ -z "${STAGE_ESTLSPREP_RULES_MKTEMP_LOG:-}" ]]
then
  exec %s "$@"
fi
if [[ "${1:-}" == "-d" ]]
then
  out="$(%s -d "${STAGE_ESTLSPREP_RULES_MKTEMP_DIR}/dir.XXXXXX")"
else
  out="$(%s "${STAGE_ESTLSPREP_RULES_MKTEMP_DIR}/file.XXXXXX")"
fi
printf '%%s\n' "$out" >> "${STAGE_ESTLSPREP_RULES_MKTEMP_LOG}"
printf '%%s\n' "$out"
`, quoted, quoted, quoted)
	writeExecutable(t, h.localBin, "mktemp", script)
	warmDir := filepath.Join(t.TempDir(), "warm")
	if err := os.MkdirAll(warmDir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", warmDir, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	warmCmd := exec.CommandContext(ctx, filepath.Join(h.localBin, "mktemp"))
	warmCmd.Dir = executionSubstrateRepoRoot
	warmCmd.Env = append(os.Environ(),
		"STAGE_ESTLSPREP_RULES_MKTEMP_LOG="+filepath.Join(t.TempDir(), "warm.log"),
		"STAGE_ESTLSPREP_RULES_MKTEMP_DIR="+warmDir)
	warmOutput, err := warmCmd.Output()
	if err != nil {
		t.Fatalf("warm mktemp stand-in: %v", err)
	}
	createdPath := strings.TrimSpace(string(warmOutput))
	if err := os.Remove(createdPath); err != nil {
		t.Fatalf("remove warmed mktemp path %s: %v", createdPath, err)
	}
	env := []string{
		"STAGE_ESTLSPREP_RULES_MKTEMP_LOG=" + logPath,
		"STAGE_ESTLSPREP_RULES_MKTEMP_DIR=" + createdDir,
	}
	return logPath, env
}

func requireStageESTLSPrepRulesAllGone(t *testing.T, paths []string) {
	t.Helper()
	for _, path := range paths {
		if _, err := os.Lstat(path); err == nil {
			t.Fatalf("leftover temporary path %s", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stat %s: %v", path, err)
		}
	}
}

func copyStageESTLSPrepRulesRepoRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "repo-root")
	files := []string{
		"scripts/remote_alpha_prepare_es_config_tls.sh",
		"scripts/internal/remote_alpha_prepare_es_config_tls.sh",
		"scripts/internal/remote_alpha_output_dir.sh",
	}
	for _, rel := range files {
		data, err := os.ReadFile(filepath.Join(executionSubstrateRepoRoot, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		dest := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(dest), err)
		}
		if err := os.WriteFile(dest, data, 0o644); err != nil {
			t.Fatalf("write %s: %v", dest, err)
		}
	}
	return root
}

func TestRemoteAlphaStageESConfigTLSPrepStageESTLSPrepRulesDefaultRunIDAndPaths(t *testing.T) {
	t.Parallel()
	h, _, _ := setupStageESTLSPrepRulesHarness(t, nil)
	warmStageESTLSPrepRulesHarness(t, h)
	repoRoot := copyStageESTLSPrepRulesRepoRoot(t)
	env := h.env("REPO_ROOT=" + repoRoot)
	output, err := runStageESTLSPrepRulesWrapper(t, env, "--ssh-target", "ds@m75q-test")
	requireStageESTLSPrepRulesSuccess(t, output, err)
	prepRoot := filepath.Join(repoRoot, ".out", "remote-alpha-stage-es-config-tls-prep")
	entries, err := os.ReadDir(prepRoot)
	if err != nil {
		t.Fatalf("read default output folder %s: %v\n%s", prepRoot, err, output)
	}
	if len(entries) != 1 {
		t.Fatalf("default output folder has %d entries, want 1: %v", len(entries), entries)
	}
	runID := entries[0].Name()
	matched, err := regexp.MatchString(`^[0-9]{8}T[0-9]{6}Z-[0-9]+$`, runID)
	if err != nil {
		t.Fatalf("match run id pattern: %v", err)
	}
	if !matched {
		t.Fatalf("default run id %q is not a timestamp with pid", runID)
	}
	outputDir := filepath.Join(prepRoot, runID)
	checkOutputPath := filepath.Join(outputDir, remoteAlphaStageCheckOnlyArtifactName)
	if _, err := os.Stat(checkOutputPath); err != nil {
		t.Fatalf("missing default check output: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outputDir, remoteAlphaStageHelperStagingRecordName)); err != nil {
		t.Fatalf("missing default staging record: %v", err)
	}
	if got := strings.TrimSpace(string(output)); got != checkOutputPath {
		t.Fatalf("wrapper printed %q, want %q", got, checkOutputPath)
	}
	sshLines := readStageESTLSPrepRulesLogLines(t, h.sshLogPath)
	if len(sshLines) == 0 {
		t.Fatal("wrapper made no ssh call")
	}
	for _, line := range sshLines {
		if !strings.HasPrefix(line, "target=ds@m75q-test args=") {
			t.Fatalf("ssh line %q does not use the requested target", line)
		}
	}
	scpLines := readStageESTLSPrepRulesLogLines(t, h.scpLogPath)
	if len(scpLines) != 1 {
		t.Fatalf("scp log has %d calls, want 1: %v", len(scpLines), scpLines)
	}
	parts := strings.Split(scpLines[0], "\t")
	if len(parts) != 2 {
		t.Fatalf("unexpected scp log line %q", scpLines[0])
	}
	wantUploadDest := "ds@m75q-test:/tmp/execution-substrate-remote-alpha-helper-upload-" + runID + "/"
	if parts[1] != wantUploadDest {
		t.Fatalf("scp upload destination %q, want %q", parts[1], wantUploadDest)
	}
	helperLines := readStageESTLSPrepRulesLogLines(t, h.helperLogPath)
	if len(helperLines) != 1 || helperLines[0] != "check_only\t"+remoteAlphaStageDefaultSummaryPath {
		t.Fatalf("helper calls = %v, want one check-only at the default summary path", helperLines)
	}
	uploadRoot := fakeRemotePath(h.remoteRoot, "/tmp/execution-substrate-remote-alpha-helper-upload-"+runID)
	stagingRoot := fakeRemotePath(h.remoteRoot, remoteAlphaStageDefaultStagingRoot+"/"+runID)
	requireStageESTLSPrepRulesAllGone(t, []string{uploadRoot, stagingRoot})
}

func runStageESTLSPrepRulesCustomOptions(t *testing.T, h *fakeRemoteStageHarness, checkReportPath string, applyTemplate string, baseEnv []string) {
	fetchParentLog := filepath.Join(t.TempDir(), "fetch-parent.log")
	t.Run("StageESTLSPrepRules check-only custom paths create no apply folders", func(t *testing.T) {
		runID := "custom-check"
		remoteSummary := "/var/tmp/execution-substrate-remote-alpha/custom-check-summary.json"
		writeStageCheckOnlyReport(t, checkReportPath, goodStageCheckOnlyReport(remoteSummary))
		resetStageESTLSPrepRulesHarnessLogs(t, h)
		base := t.TempDir()
		checkOutput := filepath.Join(base, "check", "nested", "report.json")
		provenanceOutput := filepath.Join(base, "record", "nested", "record.json")
		applySummaryOutput := filepath.Join(base, "apply-summary", "nested", "summary.json")
		applyStdoutOutput := filepath.Join(base, "apply-stdout", "nested", "stdout.txt")
		args := []string{
			"--ssh-target", "ops@example",
			"--run-id", runID,
			"--remote-summary-path", remoteSummary,
			"--check-output", checkOutput,
			"--helper-staging-record-output", provenanceOutput,
			"--apply-summary-output", applySummaryOutput,
			"--apply-stdout-output", applyStdoutOutput,
		}
		output, err := runStageESTLSPrepRulesWrapper(t, baseEnv, args...)
		requireStageESTLSPrepRulesSuccess(t, output, err)
		if got := strings.TrimSpace(string(output)); got != checkOutput {
			t.Fatalf("wrapper printed %q, want %q", got, checkOutput)
		}
		if _, err := os.Stat(checkOutput); err != nil {
			t.Fatalf("missing custom check output: %v", err)
		}
		record := readJSONFile(t, provenanceOutput)
		if record["run_id"] != runID || record["command_mode"] != "check_only" {
			t.Fatalf("record run_id=%v command_mode=%v, want %q and check_only", record["run_id"], record["command_mode"], runID)
		}
		stagingRoot := remoteAlphaStageDefaultStagingRoot + "/" + runID
		remoteStaging := jsonMap(t, record["remote_staging"])
		if remoteStaging["remote_summary_path"] != remoteSummary {
			t.Fatalf("record remote_summary_path=%v, want %q", remoteStaging["remote_summary_path"], remoteSummary)
		}
		if remoteStaging["staged_wrapper_path"] != stagingRoot+"/scripts/remote_alpha_prepare_es_config_tls.sh" {
			t.Fatalf("record staged_wrapper_path=%v", remoteStaging["staged_wrapper_path"])
		}
		if remoteStaging["staged_internal_path"] != stagingRoot+"/scripts/internal/remote_alpha_prepare_es_config_tls.sh" {
			t.Fatalf("record staged_internal_path=%v", remoteStaging["staged_internal_path"])
		}
		recordedAt, ok := record["recorded_at"].(string)
		if !ok || !strings.HasSuffix(recordedAt, "Z") {
			t.Fatalf("recorded_at=%v, want UTC timestamp ending in Z", record["recorded_at"])
		}
		if _, err := time.Parse(time.RFC3339, recordedAt); err != nil {
			t.Fatalf("recorded_at=%q is not RFC3339: %v", recordedAt, err)
		}
		for _, path := range []string{applySummaryOutput, applyStdoutOutput} {
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("check-only run created apply artifact %s: %v", path, err)
			}
		}
		for _, dir := range []string{filepath.Dir(applySummaryOutput), filepath.Dir(applyStdoutOutput)} {
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Fatalf("check-only run created apply folder %s: %v", dir, err)
			}
		}
		for _, line := range readStageESTLSPrepRulesLogLines(t, h.sshLogPath) {
			if !strings.HasPrefix(line, "target=ops@example args=") {
				t.Fatalf("ssh line %q does not use the requested target", line)
			}
		}
		scpLines := readStageESTLSPrepRulesLogLines(t, h.scpLogPath)
		if len(scpLines) != 1 {
			t.Fatalf("scp calls = %v, want one upload", scpLines)
		}
		if !strings.HasSuffix(scpLines[0], "\tops@example:/tmp/execution-substrate-remote-alpha-helper-upload-"+runID+"/") {
			t.Fatalf("scp upload line %q does not use the requested target and run id", scpLines[0])
		}
		helperLines := readStageESTLSPrepRulesLogLines(t, h.helperLogPath)
		if len(helperLines) != 1 || helperLines[0] != "check_only\t"+remoteSummary {
			t.Fatalf("helper calls = %v, want one check-only at %s", helperLines, remoteSummary)
		}
	})
	t.Run("StageESTLSPrepRules apply custom paths and provenance alias", func(t *testing.T) {
		runID := "custom-apply"
		remoteSummary := "/var/tmp/execution-substrate-remote-alpha/custom-apply-summary.json"
		writeStageCheckOnlyReport(t, checkReportPath, goodStageCheckOnlyReport(remoteSummary))
		resetStageESTLSPrepRulesHarnessLogs(t, h)
		removeStageESTLSPrepRulesFile(t, fakeRemotePath(h.remoteRoot, remoteSummary))
		removeStageESTLSPrepRulesFile(t, fetchParentLog)
		base := t.TempDir()
		outputDir := filepath.Join(base, "out", "nested")
		checkOutput := filepath.Join(outputDir, remoteAlphaStageCheckOnlyArtifactName)
		provenanceOutput := filepath.Join(base, "record", "nested", "record.json")
		applySummaryOutput := filepath.Join(base, "summary", "nested", "summary.json")
		applyStdoutOutput := filepath.Join(base, "stdout", "nested", "stdout.txt")
		args := []string{
			"--ssh-target", "ops@example",
			"--run-id", runID,
			"--output-dir", outputDir,
			"--remote-summary-path", remoteSummary,
			"--provenance-output", provenanceOutput,
			"--apply-summary-output", applySummaryOutput,
			"--apply-stdout-output", applyStdoutOutput,
			"--apply",
		}
		env := withStageESTLSPrepRulesEnv(baseEnv, "STAGE_ESTLSPREP_RULES_FETCH_PARENT_LOG", fetchParentLog)
		output, err := runStageESTLSPrepRulesWrapper(t, env, args...)
		requireStageESTLSPrepRulesSuccess(t, output, err)
		if got := strings.TrimSpace(string(output)); got != applySummaryOutput {
			t.Fatalf("wrapper printed %q, want %q", got, applySummaryOutput)
		}
		if _, err := os.Stat(checkOutput); err != nil {
			t.Fatalf("missing check output: %v", err)
		}
		templateData, err := os.ReadFile(applyTemplate)
		if err != nil {
			t.Fatalf("read template: %v", err)
		}
		fetchedData, err := os.ReadFile(applySummaryOutput)
		if err != nil {
			t.Fatalf("read fetched apply summary: %v", err)
		}
		if string(fetchedData) != string(templateData) {
			t.Fatalf("fetched apply summary %q differs from host template %q", fetchedData, templateData)
		}
		if _, err := os.Stat(applyStdoutOutput); err != nil {
			t.Fatalf("missing apply stdout: %v", err)
		}
		record := readJSONFile(t, provenanceOutput)
		if record["run_id"] != runID || record["command_mode"] != "apply" {
			t.Fatalf("record run_id=%v command_mode=%v, want %q and apply", record["run_id"], record["command_mode"], runID)
		}
		stagingRoot := remoteAlphaStageDefaultStagingRoot + "/" + runID
		remoteStaging := jsonMap(t, record["remote_staging"])
		if remoteStaging["remote_summary_path"] != remoteSummary {
			t.Fatalf("record remote_summary_path=%v, want %q", remoteStaging["remote_summary_path"], remoteSummary)
		}
		helperLines := readStageESTLSPrepRulesLogLines(t, h.helperLogPath)
		if len(helperLines) != 2 {
			t.Fatalf("helper calls = %v, want check-only then apply", helperLines)
		}
		if helperLines[0] != "check_only\t"+remoteSummary || helperLines[1] != "apply\t"+remoteSummary {
			t.Fatalf("helper calls = %v, want check-only then apply at %s", helperLines, remoteSummary)
		}
		scpLines := readStageESTLSPrepRulesLogLines(t, h.scpLogPath)
		if len(scpLines) != 2 {
			t.Fatalf("scp calls = %v, want upload then fetch", scpLines)
		}
		wantFetch := "ops@example:" + remoteSummary + "\t" + applySummaryOutput
		if scpLines[1] != wantFetch {
			t.Fatalf("scp fetch line %q, want %q", scpLines[1], wantFetch)
		}
		probeData, err := os.ReadFile(fetchParentLog)
		if err != nil {
			t.Fatalf("read fetch parent probe: %v", err)
		}
		if string(probeData) != "present\n" {
			t.Fatalf("apply summary parent folder before fetch = %q, want present", probeData)
		}
		uploadRoot := fakeRemotePath(h.remoteRoot, "/tmp/execution-substrate-remote-alpha-helper-upload-"+runID)
		stagingRootMapped := fakeRemotePath(h.remoteRoot, stagingRoot)
		requireStageESTLSPrepRulesAllGone(t, []string{uploadRoot, stagingRootMapped})
	})
}

func TestRemoteAlphaStageESConfigTLSPrepStageESTLSPrepRulesRefusesBadArguments(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		args     []string
		wantText string
	}{
		{"StageESTLSPrepRules unknown option", []string{"--no-such-option"}, "unknown argument: --no-such-option"},
		{"StageESTLSPrepRules missing ssh target", []string{}, "--ssh-target is required"},
		{"StageESTLSPrepRules service name override", []string{"--service-name", "other"}, "unknown argument: --service-name"},
		{"StageESTLSPrepRules prep user override", []string{"--prep-user", "root"}, "unknown argument: --prep-user"},
		{"StageESTLSPrepRules prep group override", []string{"--prep-group", "root"}, "unknown argument: --prep-group"},
		{"StageESTLSPrepRules binary path override", []string{"--binary-path", "/tmp/es"}, "unknown argument: --binary-path"},
		{"StageESTLSPrepRules config path override", []string{"--config-path", "/tmp/es.json"}, "unknown argument: --config-path"},
		{"StageESTLSPrepRules healthcheck env override", []string{"--healthcheck-env-path", "/tmp/h.env"}, "unknown argument: --healthcheck-env-path"},
		{"StageESTLSPrepRules service unit override", []string{"--service-unit-path", "/tmp/es.service"}, "unknown argument: --service-unit-path"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h, _, _ := setupStageESTLSPrepRulesHarness(t, nil)
			outputDir := filepath.Join(t.TempDir(), "output")
			args := append([]string{}, tc.args...)
			args = append(args, "--output-dir", outputDir)
			if tc.name == "StageESTLSPrepRules missing ssh target" {
				args = args[:len(args)-2]
			}
			output, err := runStageESTLSPrepRulesWrapper(t, h.env(), args...)
			requireStageESTLSPrepRulesFailure(t, output, err, 2, tc.wantText)
			if _, err := os.Stat(outputDir); !os.IsNotExist(err) {
				t.Fatalf("bad arguments created output dir: %v", err)
			}
			for _, path := range []string{h.sshLogPath, h.scpLogPath, h.helperLogPath, h.installLogPath, h.sudoLogPath} {
				if lines := readStageESTLSPrepRulesLogLines(t, path); len(lines) != 0 {
					t.Fatalf("%s recorded calls for bad arguments: %v", filepath.Base(path), lines)
				}
			}
		})
	}
}

func TestRemoteAlphaStageESConfigTLSPrepStageESTLSPrepRulesMissingTools(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		tool     string
		wantText string
	}{
		{"StageESTLSPrepRules missing ssh", "ssh", "missing-ssh-tool is required"},
		{"StageESTLSPrepRules missing scp", "scp", "missing-scp-tool is required"},
		{"StageESTLSPrepRules missing python3", "python3", "python3 is required"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h, _, _ := setupStageESTLSPrepRulesHarness(t, nil)
			outputDir := filepath.Join(t.TempDir(), "output")
			env := h.env()
			switch tc.tool {
			case "ssh":
				env = withStageESTLSPrepRulesEnv(env, "REMOTE_ALPHA_STAGE_ES_CONFIG_TLS_PREP_SSH_BIN", "missing-ssh-tool")
			case "scp":
				env = withStageESTLSPrepRulesEnv(env, "REMOTE_ALPHA_STAGE_ES_CONFIG_TLS_PREP_SCP_BIN", "missing-scp-tool")
			case "python3":
				binDir := t.TempDir()
				for _, name := range []string{"bash", "env", "date", "printenv", "dirname", "mkdir", "mktemp", "cp", "rm", "cat"} {
					target, err := exec.LookPath(name)
					if err != nil {
						t.Fatalf("find %s: %v", name, err)
					}
					if err := os.Symlink(target, filepath.Join(binDir, name)); err != nil {
						t.Fatalf("link %s: %v", name, err)
					}
				}
				for _, name := range []string{"ssh", "scp"} {
					if err := os.Symlink(filepath.Join(h.localBin, name), filepath.Join(binDir, name)); err != nil {
						t.Fatalf("link fake %s: %v", name, err)
					}
				}
				env = withStageESTLSPrepRulesEnv(env, "PATH", binDir)
			}
			output, err := runStageESTLSPrepRulesWrapper(t, env,
				"--ssh-target", "ds@m75q-test", "--run-id", "missing-tool", "--output-dir", outputDir)
			requireStageESTLSPrepRulesFailure(t, output, err, 1, tc.wantText)
			if _, err := os.Stat(outputDir); !os.IsNotExist(err) {
				t.Fatalf("missing %s created output dir: %v", tc.tool, err)
			}
			for _, path := range []string{h.sshLogPath, h.scpLogPath, h.helperLogPath, h.installLogPath, h.sudoLogPath} {
				if lines := readStageESTLSPrepRulesLogLines(t, path); len(lines) != 0 {
					t.Fatalf("%s recorded calls with %s missing: %v", filepath.Base(path), tc.tool, lines)
				}
			}
		})
	}
}

func TestRemoteAlphaStageESConfigTLSPrepStageESTLSPrepRulesHelpNeedsNoTools(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	outputDir := filepath.Join(tmpDir, "output")
	env := append(os.Environ(), "REMOTE_ALPHA_STAGE_ES_CONFIG_TLS_PREP_SSH_BIN=missing-ssh-tool")
	env = append(env, "REMOTE_ALPHA_STAGE_ES_CONFIG_TLS_PREP_SCP_BIN=missing-scp-tool")
	for _, flag := range []string{"--help", "-h"} {
		output, err := runStageESTLSPrepRulesWrapper(t, env,
			flag, "--ssh-target", "ds@m75q-test", "--apply", "--output-dir", outputDir)
		requireStageESTLSPrepRulesSuccess(t, output, err)
		if !strings.HasPrefix(string(output), "Usage:") {
			t.Fatalf("%s output %q does not start with Usage:", flag, output)
		}
		if _, err := os.Stat(outputDir); !os.IsNotExist(err) {
			t.Fatalf("%s created output dir: %v", flag, err)
		}
	}
}

func TestRemoteAlphaStageESConfigTLSPrepStageESTLSPrepRulesSourcedHelperFailsFast(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	internalRel := filepath.Join("scripts", "internal", "remote_alpha_stage_es_config_tls_prep.sh")
	internalPath := filepath.Join(root, internalRel)
	if err := os.MkdirAll(filepath.Dir(internalPath), 0o755); err != nil {
		t.Fatalf("mkdir internal helper folder: %v", err)
	}
	source := mustRead(t, filepath.Join(executionSubstrateRepoRoot, internalRel))
	if err := os.WriteFile(internalPath, []byte(source), 0o600); err != nil {
		t.Fatalf("write internal helper copy: %v", err)
	}
	script := `unset REPO_ROOT
source "$1"
printf 'reached\n'`
	output, err := runStageESTLSPrepRulesBash(t, nil, script, internalPath)
	if err == nil || strings.Contains(string(output), "reached") {
		t.Fatalf("sourced staging helper continued after a failed dependency: err=%v output=%q", err, output)
	}
	missing := filepath.Join(root, "scripts", "internal", "remote_alpha_prepare_es_config_tls.sh")
	if !strings.Contains(string(output), missing) {
		t.Fatalf("sourced staging helper error %q does not name the missing dependency %s", output, missing)
	}
}

func requireStageESTLSPrepRulesExactFailure(t *testing.T, output []byte, err error, wantExit int, wantText string) {
	t.Helper()
	if err == nil {
		t.Fatalf("command succeeded with output %q, want exit %d", output, wantExit)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != wantExit {
		t.Fatalf("command returned %v with output %q, want exit %d", err, output, wantExit)
	}
	if string(output) != wantText {
		t.Fatalf("command output %q, want exactly %q", output, wantText)
	}
}

func TestRemoteAlphaStageESConfigTLSPrepStageESTLSPrepRulesStagingStepsFailBeforeProvenance(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name            string
		runID           string
		setup           func(t *testing.T, h *fakeRemoteStageHarness)
		env             []string
		wantOutput      string
		wantSCPCalls    int
		wantInstallRan  bool
		wantStatChecked bool
	}{
		{
			name:         "upload root preparation ssh fails",
			runID:        "step-596",
			setup:        func(t *testing.T, h *fakeRemoteStageHarness) { wrapStageESTLSPrepRulesSshFailure(t, h) },
			env:          []string{"STAGE_ESTLSPREP_RULES_SSH_FAIL_TEXT=mkdir -m 0700"},
			wantOutput:   "ssh: remote step failed\n",
			wantSCPCalls: 0,
		},
		{
			name:         "upload copy scp fails",
			runID:        "step-597",
			setup:        func(t *testing.T, h *fakeRemoteStageHarness) { wrapStageESTLSPrepRulesScpFailures(t, h) },
			env:          []string{"STAGE_ESTLSPREP_RULES_SCP_FAIL_UPLOAD=true"},
			wantOutput:   "scp: upload failed\n",
			wantSCPCalls: 0,
		},
		{
			name:         "staged tree install ssh fails",
			runID:        "step-598",
			setup:        func(t *testing.T, h *fakeRemoteStageHarness) { wrapStageESTLSPrepRulesSshFailure(t, h) },
			env:          []string{"STAGE_ESTLSPREP_RULES_SSH_FAIL_TEXT=sudo install -d -m 0755 -o root -g root"},
			wantOutput:   "ssh: remote step failed\n",
			wantSCPCalls: 1,
		},
		{
			name:  "stage stat ssh fails",
			runID: "step-599",
			setup: func(t *testing.T, h *fakeRemoteStageHarness) {
				wrapStageESTLSPrepRulesSshOutputFailure(t, h, "sudo stat --printf")
			},
			wantOutput:     "ssh: remote step failed\n",
			wantSCPCalls:   1,
			wantInstallRan: true,
		},
		{
			name:  "staged stat validation fails",
			runID: "step-600",
			setup: func(t *testing.T, h *fakeRemoteStageHarness) { wrapStageESTLSPrepRulesStatEditor(t, h) },
			env: []string{
				"STAGE_ESTLSPREP_RULES_STAT_PATH_SUFFIX=/scripts/remote_alpha_prepare_es_config_tls.sh",
				"STAGE_ESTLSPREP_RULES_STAT_FIELD=owner",
				"STAGE_ESTLSPREP_RULES_STAT_VALUE=alice",
			},
			wantOutput:      "",
			wantSCPCalls:    1,
			wantInstallRan:  true,
			wantStatChecked: true,
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h, _, _ := setupStageESTLSPrepRulesHarness(t, nil)
			tc.setup(t, h)
			warmStageESTLSPrepRulesHarness(t, h)
			env := h.env(tc.env...)
			outputDir := filepath.Join(t.TempDir(), "output")
			output, err := runStageESTLSPrepRulesWrapper(t, env,
				"--ssh-target", "ds@m75q-test", "--run-id", tc.runID, "--output-dir", outputDir)
			requireStageESTLSPrepRulesExactFailure(t, output, err, 1, tc.wantOutput)
			for _, path := range []string{
				filepath.Join(outputDir, remoteAlphaStageHelperStagingRecordName),
				filepath.Join(outputDir, remoteAlphaStageCheckOnlyArtifactName),
				filepath.Join(outputDir, remoteAlphaStageApplySummaryArtifactName),
				filepath.Join(outputDir, remoteAlphaStageApplyStdoutArtifactName),
			} {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatalf("failed staging step left %s: %v", path, err)
				}
			}
			if lines := readStageESTLSPrepRulesLogLines(t, h.helperLogPath); len(lines) != 0 {
				t.Fatalf("helper ran after failed staging step: %v", lines)
			}
			scpLines := readStageESTLSPrepRulesLogLines(t, h.scpLogPath)
			if len(scpLines) != tc.wantSCPCalls {
				t.Fatalf("scp calls = %v, want %d", scpLines, tc.wantSCPCalls)
			}
			installLines := readStageESTLSPrepRulesLogLines(t, h.installLogPath)
			if got := len(installLines) != 0; got != tc.wantInstallRan {
				t.Fatalf("install ran = %v (%d lines), want %v", got, len(installLines), tc.wantInstallRan)
			}
			if tc.wantStatChecked {
				if _, err := os.Stat(h.statVerifiedPath); err != nil {
					t.Fatalf("staged stat did not run before validation failed: %v", err)
				}
			}
		})
	}
}

func writeStageESTLSPrepRulesSourcedRepoCopy(t *testing.T, outputDirState string) string {
	t.Helper()
	root := t.TempDir()
	rels := []string{
		"scripts/internal/remote_alpha_stage_es_config_tls_prep.sh",
		"scripts/internal/remote_alpha_prepare_es_config_tls.sh",
	}
	for _, rel := range rels {
		content := mustRead(t, filepath.Join(executionSubstrateRepoRoot, rel))
		writeStageESTLSPrepRulesRaw(t, filepath.Join(root, rel), content)
	}
	helperPath := filepath.Join(root, "scripts", "internal", "remote_alpha_output_dir.sh")
	switch outputDirState {
	case "missing":
	case "broken":
		if err := os.Mkdir(helperPath, 0o755); err != nil {
			t.Fatalf("mkdir broken helper path: %v", err)
		}
	default:
		t.Fatalf("unknown output dir helper state %q", outputDirState)
	}
	return root
}

func TestRemoteAlphaStageESConfigTLSPrepStageESTLSPrepRulesBatchBuildFailureSendsNothing(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name        string
		helperState string
		call        string
	}{
		{"line 259 missing output dir helper", "missing", "install"},
		{"line 259 broken output dir helper", "broken", "install"},
		{"line 517 missing output dir helper", "missing", "cleanup"},
		{"line 517 broken output dir helper", "broken", "cleanup"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := writeStageESTLSPrepRulesSourcedRepoCopy(t, tc.helperState)
			fakeBin := filepath.Join(t.TempDir(), "bin")
			if err := os.Mkdir(fakeBin, 0o755); err != nil {
				t.Fatalf("mkdir fake bin: %v", err)
			}
			sshLog := filepath.Join(t.TempDir(), "ssh.log")
			sshScript := `#!/bin/sh
if [ -n "${SSH_LOG:-}" ]; then
  printf 'ssh' >> "$SSH_LOG"
  for arg in "$@"; do
    printf ' %s' "$arg" >> "$SSH_LOG"
  done
  printf '\n' >> "$SSH_LOG"
fi
cat >/dev/null
exit 0
`
			writeExecutable(t, fakeBin, "ssh", sshScript)
			env := envWithPath(fakeBin,
				"REPO_ROOT="+root,
				"SSH_LOG="+sshLog,
				"REMOTE_ALPHA_STAGE_ES_CONFIG_TLS_PREP_SSH_BIN="+filepath.Join(fakeBin, "ssh"),
			)
			script := `source "${REPO_ROOT}/scripts/internal/remote_alpha_stage_es_config_tls_prep.sh"
REMOTE_ALPHA_STAGE_ES_CONFIG_TLS_PREP_SSH_TARGET="ds@example"
REMOTE_ALPHA_STAGE_ES_CONFIG_TLS_PREP_REMOTE_UPLOAD_ROOT="/tmp/upload"
REMOTE_ALPHA_STAGE_ES_CONFIG_TLS_PREP_REMOTE_STAGING_ROOT="/var/tmp/staging"
REMOTE_ALPHA_STAGE_ES_CONFIG_TLS_PREP_REMOTE_STAGED_WRAPPER_PATH="/var/tmp/staging/scripts/remote_alpha_prepare_es_config_tls.sh"
REMOTE_ALPHA_STAGE_ES_CONFIG_TLS_PREP_REMOTE_STAGED_INTERNAL_PATH="/var/tmp/staging/scripts/internal/remote_alpha_prepare_es_config_tls.sh"
`
			if tc.call == "install" {
				script += "remote_alpha_stage_es_config_tls_prep_remote_install_staged_tree\n"
			} else {
				script += "remote_alpha_stage_es_config_tls_prep_cleanup_remote\n"
			}
			output, err := runStageESTLSPrepRulesBash(t, env, script)
			helperPath := filepath.Join(root, "scripts", "internal", "remote_alpha_output_dir.sh")
			if err == nil {
				t.Fatalf("command succeeded with output %q, want exit 1 naming %s", output, helperPath)
			}
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
				t.Fatalf("command returned %v with output %q, want exit 1", err, output)
			}
			if !strings.Contains(string(output), helperPath) {
				t.Fatalf("refusal %q does not name the missing or broken helper %s", output, helperPath)
			}
			if lines := readStageESTLSPrepRulesLogLines(t, sshLog); len(lines) != 0 {
				t.Fatalf("ssh was called although the batch could not be built: %v", lines)
			}
		})
	}
}

func writeStageESTLSPrepRulesCleanupFakes(t *testing.T, bin string) (string, string, string) {
	t.Helper()
	sshLog := filepath.Join(t.TempDir(), "ssh.log")
	rmLog := filepath.Join(t.TempDir(), "rm.log")
	sudoLog := filepath.Join(t.TempDir(), "sudo.log")
	sshScript := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
printf 'ssh' >> %q
for arg in "$@"; do
  printf ' %%s' "$arg" >> %q
done
printf '\n' >> %q
if [[ "${FAKE_SSH_EXECUTE:-false}" == "true" ]]; then
  shift
  exec "$@"
fi
cat >/dev/null
exit 0
`, sshLog, sshLog, sshLog)
	writeExecutable(t, bin, "ssh", sshScript)
	realRM, err := exec.LookPath("rm")
	if err != nil {
		t.Fatalf("find rm: %v", err)
	}
	rmScript := fmt.Sprintf(`#!/bin/sh
printf 'rm %%s\n' "$*" >> %q
exec %q "$@"
`, rmLog, realRM)
	writeExecutable(t, bin, "rm", rmScript)
	sudoScript := fmt.Sprintf(`#!/bin/sh
printf 'sudo %%s\n' "$*" >> %q
exec "$@"
`, sudoLog)
	writeExecutable(t, bin, "sudo", sudoScript)
	return sshLog, rmLog, sudoLog
}

func TestRemoteAlphaStageESConfigTLSPrepStageESTLSPrepRulesCleanupRemoteGuards(t *testing.T) {
	t.Parallel()
	runCleanup := func(t *testing.T, target, upload, staging string, execute bool) ([]byte, error, string, string, string) {
		t.Helper()
		fakeBin := filepath.Join(t.TempDir(), "bin")
		if err := os.Mkdir(fakeBin, 0o755); err != nil {
			t.Fatalf("mkdir fake bin: %v", err)
		}
		sshLog, rmLog, sudoLog := writeStageESTLSPrepRulesCleanupFakes(t, fakeBin)
		env := envWithPath(fakeBin,
			"REPO_ROOT="+executionSubstrateRepoRoot,
			"SSH_LOG="+sshLog,
			"RM_LOG="+rmLog,
			"SUDO_LOG="+sudoLog,
			"FAKE_SSH_EXECUTE="+fmt.Sprintf("%t", execute),
			"REMOTE_ALPHA_STAGE_ES_CONFIG_TLS_PREP_SSH_BIN="+filepath.Join(fakeBin, "ssh"),
		)
		script := `source "${REPO_ROOT}/scripts/internal/remote_alpha_stage_es_config_tls_prep.sh"
REMOTE_ALPHA_STAGE_ES_CONFIG_TLS_PREP_SSH_TARGET="$1"
REMOTE_ALPHA_STAGE_ES_CONFIG_TLS_PREP_REMOTE_UPLOAD_ROOT="$2"
REMOTE_ALPHA_STAGE_ES_CONFIG_TLS_PREP_REMOTE_STAGING_ROOT="$3"
remote_alpha_stage_es_config_tls_prep_cleanup_remote`
		output, err := runStageESTLSPrepRulesBash(t, env, script, target, upload, staging)
		return output, err, sshLog, rmLog, sudoLog
	}
	t.Run("no target sends nothing", func(t *testing.T) {
		t.Parallel()
		output, err, sshLog, rmLog, sudoLog := runCleanup(t, "",
			"/tmp/should-not-be-cleaned-upload", "/var/tmp/should-not-be-cleaned-staging", false)
		requireStageESTLSPrepRulesSuccess(t, output, err)
		if len(output) != 0 {
			t.Fatalf("cleanup without target printed %q", output)
		}
		for _, path := range []string{sshLog, rmLog, sudoLog} {
			if lines := readStageESTLSPrepRulesLogLines(t, path); len(lines) != 0 {
				t.Fatalf("cleanup without target ran a command: %v", lines)
			}
		}
	})
	t.Run("target but no folders sends nothing", func(t *testing.T) {
		t.Parallel()
		output, err, sshLog, rmLog, sudoLog := runCleanup(t, "ds@example", "", "", false)
		requireStageESTLSPrepRulesSuccess(t, output, err)
		if len(output) != 0 {
			t.Fatalf("cleanup without folders printed %q", output)
		}
		for _, path := range []string{sshLog, rmLog, sudoLog} {
			if lines := readStageESTLSPrepRulesLogLines(t, path); len(lines) != 0 {
				t.Fatalf("cleanup without folders ran a command: %v", lines)
			}
		}
	})
	t.Run("only the set upload folder is cleaned", func(t *testing.T) {
		t.Parallel()
		base := t.TempDir()
		upload := filepath.Join(base, "upload")
		if err := os.Mkdir(upload, 0o700); err != nil {
			t.Fatalf("mkdir upload folder: %v", err)
		}
		writeStageESTLSPrepRulesRaw(t, filepath.Join(upload, "keep"), "keep\n")
		untouched := filepath.Join(base, "untouched")
		writeStageESTLSPrepRulesRaw(t, filepath.Join(untouched, "keep"), "keep\n")
		output, err, sshLog, rmLog, sudoLog := runCleanup(t, "ds@example", upload, "", true)
		requireStageESTLSPrepRulesSuccess(t, output, err)
		requireStageESTLSPrepRulesAllGone(t, []string{upload})
		if got := readIfExists(filepath.Join(untouched, "keep")); got != "keep\n" {
			t.Fatalf("cleanup changed the untouched folder: %q", got)
		}
		if lines := readStageESTLSPrepRulesLogLines(t, sshLog); len(lines) != 1 {
			t.Fatalf("ssh calls = %v, want one cleanup call", lines)
		}
		rmLines := readStageESTLSPrepRulesLogLines(t, rmLog)
		if len(rmLines) != 1 || !strings.Contains(rmLines[0], upload) {
			t.Fatalf("rm calls = %v, want only %s", rmLines, upload)
		}
		if lines := readStageESTLSPrepRulesLogLines(t, sudoLog); len(lines) != 0 {
			t.Fatalf("cleanup without staging used sudo: %v", lines)
		}
	})
	t.Run("only the set staging folder is cleaned", func(t *testing.T) {
		t.Parallel()
		base := t.TempDir()
		staging := filepath.Join(base, "staging")
		if err := os.Mkdir(staging, 0o700); err != nil {
			t.Fatalf("mkdir staging folder: %v", err)
		}
		writeStageESTLSPrepRulesRaw(t, filepath.Join(staging, "keep"), "keep\n")
		untouched := filepath.Join(base, "untouched")
		writeStageESTLSPrepRulesRaw(t, filepath.Join(untouched, "keep"), "keep\n")
		output, err, sshLog, rmLog, sudoLog := runCleanup(t, "ds@example", "", staging, true)
		requireStageESTLSPrepRulesSuccess(t, output, err)
		requireStageESTLSPrepRulesAllGone(t, []string{staging})
		if got := readIfExists(filepath.Join(untouched, "keep")); got != "keep\n" {
			t.Fatalf("cleanup changed the untouched folder: %q", got)
		}
		if lines := readStageESTLSPrepRulesLogLines(t, sshLog); len(lines) != 1 {
			t.Fatalf("ssh calls = %v, want one cleanup call", lines)
		}
		rmLines := readStageESTLSPrepRulesLogLines(t, rmLog)
		if len(rmLines) != 1 || !strings.Contains(rmLines[0], staging) {
			t.Fatalf("rm calls = %v, want only %s", rmLines, staging)
		}
		if lines := readStageESTLSPrepRulesLogLines(t, sudoLog); len(lines) == 0 {
			t.Fatal("cleanup with staging recorded no sudo call")
		}
	})
}

func TestRemoteAlphaStageESConfigTLSPrepStageESTLSPrepRulesProvenanceOutsideRepoUsesBaseName(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	outsideDir := filepath.Join(dir, "outside")
	if err := os.Mkdir(outsideDir, 0o755); err != nil {
		t.Fatalf("mkdir outside folder: %v", err)
	}
	outside := filepath.Join(outsideDir, "outside-cert.pem")
	if err := os.WriteFile(outside, []byte("certificate\n"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	localMeta := filepath.Join(dir, "local-meta.json")
	writeJSONFile(t, localMeta, []map[string]string{{"path": outside, "sha256": "abc123"}})
	remoteMeta := filepath.Join(dir, "remote-meta.json")
	writeJSONFile(t, remoteMeta, map[string]any{
		"items":                       []any{},
		"root_owned_before_execution": true,
	})
	provenancePath := filepath.Join(dir, "provenance.json")
	script := `source "$1/scripts/internal/remote_alpha_stage_es_config_tls_prep.sh"
REMOTE_ALPHA_STAGE_ES_CONFIG_TLS_PREP_MODE="apply"
REMOTE_ALPHA_STAGE_ES_CONFIG_TLS_PREP_SSH_TARGET="ds@example"
REMOTE_ALPHA_STAGE_ES_CONFIG_TLS_PREP_REMOTE_STAGING_ROOT="/var/tmp/staging"
REMOTE_ALPHA_STAGE_ES_CONFIG_TLS_PREP_REMOTE_STAGED_WRAPPER_PATH="/var/tmp/staging/scripts/remote_alpha_prepare_es_config_tls.sh"
REMOTE_ALPHA_STAGE_ES_CONFIG_TLS_PREP_REMOTE_STAGED_INTERNAL_PATH="/var/tmp/staging/scripts/internal/remote_alpha_prepare_es_config_tls.sh"
REMOTE_ALPHA_STAGE_ES_CONFIG_TLS_PREP_REMOTE_SUMMARY_PATH="/var/tmp/remote-alpha/es-config-tls-prep-summary.json"
REMOTE_ALPHA_STAGE_ES_CONFIG_TLS_PREP_RUN_ID="outside-test"
remote_alpha_stage_es_config_tls_prep_write_provenance "$2" "$3" "$4" "abc123"`
	output, err := runStageESTLSPrepRulesBash(t, nil, script,
		executionSubstrateRepoRoot, localMeta, remoteMeta, provenancePath)
	requireStageESTLSPrepRulesSuccess(t, output, err)
	provenance := readJSONFile(t, provenancePath)
	stagedFiles, ok := provenance["staged_files"].([]any)
	if !ok || len(stagedFiles) != 1 {
		t.Fatalf("staged_files = %v, want one entry", provenance["staged_files"])
	}
	entry := jsonMap(t, stagedFiles[0])
	if got := entry["local_path"]; got != "outside-cert.pem" {
		t.Fatalf("staged_files[0].local_path = %v, want outside-cert.pem", got)
	}
	if got := entry["remote_path"]; got != "/var/tmp/staging/outside-cert.pem" {
		t.Fatalf("staged_files[0].remote_path = %v, want the staged base name path", got)
	}
}

func runStageESTLSPrepRulesGitCommit(t *testing.T, h *fakeRemoteStageHarness, baseEnv []string) {
	t.Run("StageESTLSPrepRules git commit comes from the repo root", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		headCmd := exec.CommandContext(ctx, "git", "-C", executionSubstrateRepoRoot, "rev-parse", "HEAD")
		headCmd.Dir = executionSubstrateRepoRoot
		headBytes, err := headCmd.Output()
		if err != nil {
			t.Fatalf("read repo HEAD: %v", err)
		}
		wantHead := strings.TrimSpace(string(headBytes))
		if len(wantHead) != 40 {
			t.Fatalf("repo HEAD %q is not a full commit hash", wantHead)
		}
		outputDir := filepath.Join(t.TempDir(), "output")
		output, err := runStageESTLSPrepRulesWrapperInDir(t, t.TempDir(), baseEnv,
			"--ssh-target", "ds@m75q-test", "--run-id", "git-cwd", "--output-dir", outputDir)
		requireStageESTLSPrepRulesSuccess(t, output, err)
		record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaStageHelperStagingRecordName))
		if record["git_commit"] != wantHead || record["local_git_commit"] != wantHead {
			t.Fatalf("record commits %v/%v, want %q", record["git_commit"], record["local_git_commit"], wantHead)
		}
	})
	t.Run("StageESTLSPrepRules git failure records null commit", func(t *testing.T) {
		resetStageESTLSPrepRulesHarnessLogs(t, h)
		falsePath, err := exec.LookPath("false")
		if err != nil {
			t.Fatalf("find false: %v", err)
		}
		gitPath := filepath.Join(h.localBin, "git")
		if err := os.Symlink(falsePath, gitPath); err != nil {
			t.Fatalf("link false as git: %v", err)
		}
		outputDir := filepath.Join(t.TempDir(), "output")
		output, err := runStageESTLSPrepRulesWrapper(t, baseEnv,
			"--ssh-target", "ds@m75q-test", "--run-id", "git-fail", "--output-dir", outputDir)
		requireStageESTLSPrepRulesSuccess(t, output, err)
		record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaStageHelperStagingRecordName))
		for _, key := range []string{"git_commit", "local_git_commit"} {
			value, ok := record[key]
			if !ok || value != nil {
				t.Fatalf("record %s=%v (present=%v), want null on git failure", key, value, ok)
			}
		}
		removeStageESTLSPrepRulesFile(t, gitPath)
	})
	t.Run("StageESTLSPrepRules missing git reports no commit", func(t *testing.T) {
		script := `set -euo pipefail
REPO_ROOT="$1"
source "$1/scripts/internal/remote_alpha_stage_es_config_tls_prep.sh"
printf '[%s]' "$(remote_alpha_stage_es_config_tls_prep_git_commit)"`
		env := []string{"PATH=/nonexistent", "REPO_ROOT=" + executionSubstrateRepoRoot}
		output, err := runStageESTLSPrepRulesBash(t, env, script, executionSubstrateRepoRoot)
		requireStageESTLSPrepRulesSuccess(t, output, err)
		if string(output) != "[]" {
			t.Fatalf("missing git produced %q, want []", output)
		}
	})
}

func TestRemoteAlphaStageESConfigTLSPrepStageESTLSPrepRulesUploadAndStagingIntegrity(t *testing.T) {
	t.Parallel()
	runID := "integrity"
	report := goodStageCheckOnlyReport(remoteAlphaStageDefaultSummaryPath)
	jsonMap(t, report["result"])["ok"] = false
	h, _, _ := setupStageESTLSPrepRulesHarness(t, report)
	installStageESTLSPrepRulesSudoHooks(t, h)
	snapshotPath := wrapStageESTLSPrepRulesScpSnapshot(t, h)
	warmStageESTLSPrepRulesHarness(t, h)
	uploadRoot := "/tmp/execution-substrate-remote-alpha-helper-upload-" + runID
	stagingRoot := remoteAlphaStageDefaultStagingRoot + "/" + runID
	uploadRootMapped := fakeRemotePath(h.remoteRoot, uploadRoot)
	stagingRootMapped := fakeRemotePath(h.remoteRoot, stagingRoot)
	if err := os.MkdirAll(uploadRootMapped, 0o777); err != nil {
		t.Fatalf("mkdir planted upload root: %v", err)
	}
	if err := os.Chmod(uploadRootMapped, 0o777); err != nil {
		t.Fatalf("chmod planted upload root: %v", err)
	}
	writeStageESTLSPrepRulesRaw(t, filepath.Join(uploadRootMapped, "stale"), "stale\n")
	if err := os.MkdirAll(stagingRootMapped, 0o755); err != nil {
		t.Fatalf("mkdir planted staging root: %v", err)
	}
	staleStaging := filepath.Join(stagingRootMapped, "stale")
	writeStageESTLSPrepRulesRaw(t, staleStaging, "stale\n")
	outputDir := filepath.Join(t.TempDir(), "output")
	env := withStageESTLSPrepRulesEnv(h.env(), "STAGE_ESTLSPREP_RULES_UPLOAD_SNAPSHOT", snapshotPath)
	output, err := runStageESTLSPrepRulesWrapper(t, env,
		"--ssh-target", "ops@example",
		"--run-id", runID,
		"--output-dir", outputDir,
		"--keep-staging-on-failure",
		"--apply")
	requireStageESTLSPrepRulesFailure(t, output, err, 1, "check-only result.ok must be true")
	helperLines := readStageESTLSPrepRulesLogLines(t, h.helperLogPath)
	if len(helperLines) != 1 || helperLines[0] != "check_only\t"+remoteAlphaStageDefaultSummaryPath {
		t.Fatalf("helper calls = %v, want one check-only and no apply", helperLines)
	}
	if _, err := os.Stat(uploadRootMapped); !os.IsNotExist(err) {
		t.Fatalf("upload root remains after install: %v", err)
	}
	if _, err := os.Stat(staleStaging); !os.IsNotExist(err) {
		t.Fatalf("stale staging item remains after install: %v", err)
	}
	wrapperPath := filepath.Join(stagingRootMapped, "scripts", "remote_alpha_prepare_es_config_tls.sh")
	internalPath := filepath.Join(stagingRootMapped, "scripts", "internal", "remote_alpha_prepare_es_config_tls.sh")
	wantWrapper := sha256File(t, filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_prepare_es_config_tls.sh"))
	wantInternal := sha256File(t, filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_prepare_es_config_tls.sh"))
	if got := sha256File(t, wrapperPath); got != wantWrapper {
		t.Fatalf("staged wrapper sha256 %s, want %s", got, wantWrapper)
	}
	if got := sha256File(t, internalPath); got != wantInternal {
		t.Fatalf("staged internal sha256 %s, want %s", got, wantInternal)
	}
	for _, item := range []struct {
		path string
		mode os.FileMode
	}{
		{wrapperPath, 0o755},
		{internalPath, 0o644},
	} {
		info, err := os.Stat(item.path)
		if err != nil {
			t.Fatalf("stat staged file %s: %v", item.path, err)
		}
		if info.Mode().Perm() != item.mode {
			t.Fatalf("staged file %s mode %04o, want %04o", item.path, info.Mode().Perm(), item.mode)
		}
	}
	provenance := readJSONFile(t, filepath.Join(outputDir, remoteAlphaStageHelperStagingRecordName))
	if provenance["run_id"] != runID || provenance["command_mode"] != "apply" {
		t.Fatalf("record run_id=%v command_mode=%v, want %q and apply", provenance["run_id"], provenance["command_mode"], runID)
	}
	recordedAt, ok := provenance["recorded_at"].(string)
	if !ok || !strings.HasSuffix(recordedAt, "Z") {
		t.Fatalf("recorded_at=%v, want UTC timestamp ending in Z", provenance["recorded_at"])
	}
	if _, err := time.Parse(time.RFC3339, recordedAt); err != nil {
		t.Fatalf("recorded_at=%q is not RFC3339: %v", recordedAt, err)
	}
	remoteStaging := jsonMap(t, provenance["remote_staging"])
	wantPaths := map[string]string{
		stagingRoot:                       "0755",
		stagingRoot + "/scripts":          "0755",
		stagingRoot + "/scripts/internal": "0755",
		stagingRoot + "/scripts/remote_alpha_prepare_es_config_tls.sh":          "0755",
		stagingRoot + "/scripts/internal/remote_alpha_prepare_es_config_tls.sh": "0644",
	}
	if remoteStaging["staged_root"] != stagingRoot {
		t.Fatalf("staged_root=%v, want %q", remoteStaging["staged_root"], stagingRoot)
	}
	if remoteStaging["staged_wrapper_path"] != stagingRoot+"/scripts/remote_alpha_prepare_es_config_tls.sh" {
		t.Fatalf("staged_wrapper_path=%v", remoteStaging["staged_wrapper_path"])
	}
	if remoteStaging["staged_internal_path"] != stagingRoot+"/scripts/internal/remote_alpha_prepare_es_config_tls.sh" {
		t.Fatalf("staged_internal_path=%v", remoteStaging["staged_internal_path"])
	}
	if remoteStaging["remote_summary_path"] != remoteAlphaStageDefaultSummaryPath {
		t.Fatalf("remote_summary_path=%v, want default", remoteStaging["remote_summary_path"])
	}
	if remoteStaging["root_owned_before_execution"] != true {
		t.Fatalf("root_owned_before_execution=%v, want true", remoteStaging["root_owned_before_execution"])
	}
	items, ok := remoteStaging["items"].([]any)
	if !ok || len(items) != 5 {
		t.Fatalf("remote staging items=%v, want five items", remoteStaging["items"])
	}
	seenPaths := map[string]bool{}
	for _, raw := range items {
		item := jsonMap(t, raw)
		path, ok := item["path"].(string)
		if !ok {
			t.Fatalf("item path is not a string: %v", item)
		}
		seenPaths[path] = true
		wantMode, known := wantPaths[path]
		if !known {
			t.Fatalf("unexpected staged item path %q", path)
		}
		if item["owner"] != "root" || item["group"] != "root" {
			t.Fatalf("staged item %s owner/group=%v/%v, want root/root", path, item["owner"], item["group"])
		}
		if item["mode"] != wantMode {
			t.Fatalf("staged item %s mode=%v, want %s", path, item["mode"], wantMode)
		}
		if item["root_owned"] != true || item["not_group_or_other_writable"] != true || item["inside_staging_root"] != true {
			t.Fatalf("staged item %s flags are not all true: %v", path, item)
		}
	}
	if len(seenPaths) != len(wantPaths) {
		t.Fatalf("staged item paths %v, want %v", seenPaths, wantPaths)
	}
	snapshot := readJSONFile(t, snapshotPath)
	if snapshot["dest"] != "ops@example:"+uploadRoot+"/" {
		t.Fatalf("upload destination %v, want ops@example:%s/", snapshot["dest"], uploadRoot)
	}
	if snapshot["upload_root_exists"] != true || snapshot["upload_root_mode"] != "0700" {
		t.Fatalf("upload root snapshot exists=%v mode=%v, want fresh mode 0700", snapshot["upload_root_exists"], snapshot["upload_root_mode"])
	}
	if entries, ok := snapshot["upload_root_entries"].([]any); !ok || len(entries) != 0 {
		t.Fatalf("upload root entries=%v, want none", snapshot["upload_root_entries"])
	}
	files := jsonMap(t, snapshot["source_files"])
	if len(files) != 2 {
		t.Fatalf("uploaded files=%v, want only the two helpers", files)
	}
	if files["remote_alpha_prepare_es_config_tls.sh"] != wantWrapper {
		t.Fatalf("uploaded wrapper digest=%v, want %s", files["remote_alpha_prepare_es_config_tls.sh"], wantWrapper)
	}
	if files["internal/remote_alpha_prepare_es_config_tls.sh"] != wantInternal {
		t.Fatalf("uploaded internal digest=%v, want %s", files["internal/remote_alpha_prepare_es_config_tls.sh"], wantInternal)
	}
}

func TestRemoteAlphaStageESConfigTLSPrepStageESTLSPrepRulesUploadRootRaceRefused(t *testing.T) {
	t.Parallel()
	runID := "upload-race"
	h, _, _ := setupStageESTLSPrepRulesHarness(t, nil)
	realRM, err := exec.LookPath("rm")
	if err != nil {
		t.Fatalf("find rm: %v", err)
	}
	uploadRootMapped := fakeRemotePath(h.remoteRoot, "/tmp/execution-substrate-remote-alpha-helper-upload-"+runID)
	flagPath := filepath.Join(t.TempDir(), "planted-flag")
	script := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
target=""
for arg in "$@"
do
  target="$arg"
done
if [[ "$target" == %s && ! -e %s ]]
then
  %s "$@"
  mkdir -p "$target"
  chmod 0777 "$target"
  : >"$target/planted"
  : >%s
  exit 0
fi
exec %s "$@"
`, quoteStageESTLSPrepRulesShell(uploadRootMapped),
		quoteStageESTLSPrepRulesShell(flagPath),
		quoteStageESTLSPrepRulesShell(realRM),
		quoteStageESTLSPrepRulesShell(flagPath),
		quoteStageESTLSPrepRulesShell(realRM))
	writeExecutable(t, h.remoteBin, "rm", script)
	warmStageESTLSPrepRulesHarness(t, h)
	outputDir := filepath.Join(t.TempDir(), "output")
	output, err := runStageESTLSPrepRulesWrapper(t, h.env(),
		"--ssh-target", "ds@m75q-test", "--run-id", runID, "--output-dir", outputDir)
	requireStageESTLSPrepRulesFailure(t, output, err, 1, "File exists")
	for _, path := range []string{h.scpLogPath, h.installLogPath, h.helperLogPath} {
		if lines := readStageESTLSPrepRulesLogLines(t, path); len(lines) != 0 {
			t.Fatalf("%s ran after raced upload root: %v", filepath.Base(path), lines)
		}
	}
	requireStageESTLSPrepRulesAllGone(t, []string{uploadRootMapped})
}

func TestRemoteAlphaStageESConfigTLSPrepStageESTLSPrepRulesStagedStatValidation(t *testing.T) {
	t.Parallel()
	t.Run("StageESTLSPrepRules staged stat refusals", func(t *testing.T) {
		t.Parallel()
		stagingRoot := "/var/tmp/execution-substrate-remote-alpha/helper-staging/stat-rules"
		wrapperSuffix := "/scripts/remote_alpha_prepare_es_config_tls.sh"
		internalDirSuffix := "/scripts/internal"
		for _, tc := range []struct {
			name       string
			mutate     func(string) string
			wantError  bool
			wantDetail string
		}{
			{
				"StageESTLSPrepRules owner is not root",
				func(text string) string {
					return strings.Replace(text, "root\troot\t0755\t"+stagingRoot+wrapperSuffix,
						"alice\troot\t0755\t"+stagingRoot+wrapperSuffix, 1)
				},
				false,
				"owner should be refused",
			},
			{
				"StageESTLSPrepRules group write bit refused",
				func(text string) string {
					return strings.Replace(text, "root\troot\t0755\t"+stagingRoot+internalDirSuffix,
						"root\troot\t0775\t"+stagingRoot+internalDirSuffix, 1)
				},
				false,
				"group write should be refused",
			},
			{
				"StageESTLSPrepRules other write bit refused",
				func(text string) string {
					return strings.Replace(text, "root\troot\t0755\t"+stagingRoot+wrapperSuffix,
						"root\troot\t0757\t"+stagingRoot+wrapperSuffix, 1)
				},
				false,
				"other write should be refused",
			},
			{
				"StageESTLSPrepRules path outside staging root refused",
				func(text string) string {
					return strings.Replace(text, stagingRoot+wrapperSuffix,
						stagingRoot+"-evil"+wrapperSuffix, 1)
				},
				false,
				"outside path should be refused",
			},
			{
				"StageESTLSPrepRules four items refused",
				func(text string) string {
					line := "root\troot\t0755\t" + stagingRoot + "/scripts/internal\n"
					return strings.Replace(text, line, "", 1)
				},
				false,
				"four items should be refused",
			},
			{
				"StageESTLSPrepRules truncated line refused",
				func(text string) string {
					return strings.Replace(text, "root\troot\t0755\t"+stagingRoot+wrapperSuffix,
						"root\troot\t0755", 1)
				},
				true,
				"truncated line should be refused",
			},
		} {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				statText := tc.mutate(goodStageESTLSPrepRulesStat(stagingRoot))
				meta, output, err := runStageESTLSPrepRulesStageStatValidator(t, statText, stagingRoot)
				if err == nil {
					t.Fatalf("%s: validator accepted %q", tc.wantDetail, statText)
				}
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
					t.Fatalf("%s: validator failed with %v, output %q", tc.wantDetail, err, output)
				}
				if tc.wantError {
					if !strings.Contains(string(output), "not enough values to unpack") {
						t.Fatalf("%s: output %q does not show the truncated-line parse refusal", tc.wantDetail, output)
					}
					if meta != nil {
						t.Fatalf("%s: truncated input wrote metadata %v", tc.wantDetail, meta)
					}
					return
				}
				if strings.TrimSpace(string(output)) != "" {
					t.Fatalf("%s: unexpected validator output %q", tc.wantDetail, output)
				}
				if meta == nil {
					t.Fatalf("%s: refusal wrote no staging metadata", tc.wantDetail)
				}
				if meta["root_owned_before_execution"] != false {
					t.Fatalf("%s: metadata claims root ownership: %v", tc.wantDetail, meta)
				}
			})
		}
	})
	t.Run("StageESTLSPrepRules mode is normalized to four digits", func(t *testing.T) {
		t.Parallel()
		stagingRoot := "/var/tmp/execution-substrate-remote-alpha/helper-staging/stat-mode"
		statText := goodStageESTLSPrepRulesStat(stagingRoot)
		statText = strings.ReplaceAll(statText, "\t0755\t", "\t755\t")
		statText = strings.ReplaceAll(statText, "\t0644\t", "\t644\t")
		meta, output, err := runStageESTLSPrepRulesStageStatValidator(t, statText, stagingRoot)
		requireStageESTLSPrepRulesSuccess(t, output, err)
		if meta == nil || meta["root_owned_before_execution"] != true {
			t.Fatalf("normalized metadata = %v", meta)
		}
		items, ok := meta["items"].([]any)
		if !ok || len(items) != 5 {
			t.Fatalf("normalized items = %v", meta["items"])
		}
		for _, raw := range items {
			item := jsonMap(t, raw)
			path, _ := item["path"].(string)
			mode, _ := item["mode"].(string)
			wantMode := "0755"
			if strings.HasSuffix(path, "/scripts/internal/remote_alpha_prepare_es_config_tls.sh") {
				wantMode = "0644"
			}
			if mode != wantMode {
				t.Fatalf("item %s mode %q, want %q", path, mode, wantMode)
			}
		}
	})
	t.Run("StageESTLSPrepRules invalid owner stops before helper", func(t *testing.T) {
		t.Parallel()
		h, _, _ := setupStageESTLSPrepRulesHarness(t, nil)
		wrapStageESTLSPrepRulesStatEditor(t, h)
		warmStageESTLSPrepRulesHarness(t, h)
		outputDir := filepath.Join(t.TempDir(), "output")
		env := h.env(
			"STAGE_ESTLSPREP_RULES_STAT_PATH_SUFFIX=/scripts/remote_alpha_prepare_es_config_tls.sh",
			"STAGE_ESTLSPREP_RULES_STAT_FIELD=owner",
			"STAGE_ESTLSPREP_RULES_STAT_VALUE=alice",
		)
		output, err := runStageESTLSPrepRulesWrapper(t, env,
			"--ssh-target", "ds@m75q-test", "--run-id", "bad-owner", "--output-dir", outputDir, "--apply")
		requireStageESTLSPrepRulesFailure(t, output, err, 1, "")
		if strings.TrimSpace(string(output)) != "" {
			t.Fatalf("unexpected output before helper refusal: %q", output)
		}
		if lines := readStageESTLSPrepRulesLogLines(t, h.helperLogPath); len(lines) != 0 {
			t.Fatalf("helper ran on invalid staged ownership: %v", lines)
		}
		if _, err := os.Stat(filepath.Join(outputDir, remoteAlphaStageApplySummaryArtifactName)); !os.IsNotExist(err) {
			t.Fatalf("apply summary exists on invalid staged ownership: %v", err)
		}
		stagingRootMapped := fakeRemotePath(h.remoteRoot, remoteAlphaStageDefaultStagingRoot+"/bad-owner")
		requireStageESTLSPrepRulesAllGone(t, []string{stagingRootMapped})
	})
}

func TestRemoteAlphaStageESConfigTLSPrepStageESTLSPrepRulesCheckOnlyReportValidation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		build    func() string
		wantText string
	}{
		{
			"StageESTLSPrepRules result ok false",
			func() string {
				report := goodStageCheckOnlyReport(remoteAlphaStageDefaultSummaryPath)
				jsonMap(t, report["result"])["ok"] = false
				data, err := json.Marshal(report)
				if err != nil {
					return ""
				}
				return string(data)
			},
			"check-only result.ok must be true",
		},
		{
			"StageESTLSPrepRules non mutating false",
			func() string {
				report := goodStageCheckOnlyReport(remoteAlphaStageDefaultSummaryPath)
				jsonMap(t, report["result"])["non_mutating"] = false
				data, err := json.Marshal(report)
				if err != nil {
					return ""
				}
				return string(data)
			},
			"check-only result.non_mutating must be true",
		},
		{
			"StageESTLSPrepRules blockers present",
			func() string {
				report := goodStageCheckOnlyReport(remoteAlphaStageDefaultSummaryPath)
				jsonMap(t, report["plan"])["blockers"] = []string{"host is not ready"}
				data, err := json.Marshal(report)
				if err != nil {
					return ""
				}
				return string(data)
			},
			"check-only plan.blockers must be empty before apply",
		},
		{
			"StageESTLSPrepRules service identity not root default",
			func() string {
				report := goodStageCheckOnlyReport(remoteAlphaStageDefaultSummaryPath)
				jsonMap(t, report["plan"])["service_identity_would_remain_root_default"] = false
				data, err := json.Marshal(report)
				if err != nil {
					return ""
				}
				return string(data)
			},
			"check-only must prove es.service remains root(default)",
		},
		{
			"StageESTLSPrepRules rewrite scope not pass",
			func() string {
				report := goodStageCheckOnlyReport(remoteAlphaStageDefaultSummaryPath)
				jsonMap(t, jsonMap(t, report["validation"])["config_rewrite_scope"])["status"] = "fail"
				data, err := json.Marshal(report)
				if err != nil {
					return ""
				}
				return string(data)
			},
			"check-only validation.config_rewrite_scope.status must be pass",
		},
		{
			"StageESTLSPrepRules tls sibling path refused",
			func() string {
				report := goodStageCheckOnlyReport(remoteAlphaStageDefaultSummaryPath)
				plan := jsonMap(t, report["plan"])
				paths, _ := plan["paths_written"].([]string)
				plan["paths_written"] = append(paths, "/etc/execution-substrate/es-tls-evil/key.pem")
				data, err := json.Marshal(report)
				if err != nil {
					return ""
				}
				return string(data)
			},
			"planned writes are broader than the allowed ES config/TLS prep paths",
		},
		{
			"StageESTLSPrepRules config sibling path refused",
			func() string {
				report := goodStageCheckOnlyReport(remoteAlphaStageDefaultSummaryPath)
				plan := jsonMap(t, report["plan"])
				paths, _ := plan["paths_written"].([]string)
				plan["paths_written"] = append(paths, "/etc/execution-substrate/es.json.bak")
				data, err := json.Marshal(report)
				if err != nil {
					return ""
				}
				return string(data)
			},
			"planned writes are broader than the allowed ES config/TLS prep paths",
		},
		{
			"StageESTLSPrepRules summary sibling path refused",
			func() string {
				report := goodStageCheckOnlyReport(remoteAlphaStageDefaultSummaryPath)
				plan := jsonMap(t, report["plan"])
				paths, _ := plan["paths_written"].([]string)
				plan["paths_written"] = append(paths, remoteAlphaStageDefaultSummaryPath+"-old")
				data, err := json.Marshal(report)
				if err != nil {
					return ""
				}
				return string(data)
			},
			"planned writes are broader than the allowed ES config/TLS prep paths",
		},
		{
			"StageESTLSPrepRules truncated report refused",
			func() string {
				return `{"result": {"ok": true}`
			},
			"JSONDecodeError",
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			text := tc.build()
			if text == "" {
				t.Fatal("test fixture failed to marshal")
			}
			output, err := runStageESTLSPrepRulesCheckOnlyValidator(t, text)
			requireStageESTLSPrepRulesFailure(t, output, err, 1, tc.wantText)
		})
	}
	t.Run("StageESTLSPrepRules passing report accepted", func(t *testing.T) {
		t.Parallel()
		report := goodStageCheckOnlyReport(remoteAlphaStageDefaultSummaryPath)
		data, err := json.Marshal(report)
		if err != nil {
			t.Fatalf("marshal report: %v", err)
		}
		output, err := runStageESTLSPrepRulesCheckOnlyValidator(t, string(data))
		requireStageESTLSPrepRulesSuccess(t, output, err)
		if strings.TrimSpace(string(output)) != "" {
			t.Fatalf("accepted report produced output %q", output)
		}
	})
}

func runStageESTLSPrepRulesCheckOnlyExitStatus(t *testing.T, h *fakeRemoteStageHarness, checkReportPath string, baseEnv []string) {
	t.Run("StageESTLSPrepRules check-only nonzero status preserved", func(t *testing.T) {
		resetStageESTLSPrepRulesHarnessLogs(t, h)
		writeStageCheckOnlyReport(t, checkReportPath, goodStageCheckOnlyReport(remoteAlphaStageDefaultSummaryPath))
		outputDir := filepath.Join(t.TempDir(), "output")
		env := withStageESTLSPrepRulesEnv(baseEnv, "FAKE_REMOTE_CHECK_ONLY_EXIT", "7")
		output, err := runStageESTLSPrepRulesWrapper(t, env,
			"--ssh-target", "ds@m75q-test", "--run-id", "check-fail", "--output-dir", outputDir)
		requireStageESTLSPrepRulesFailure(t, output, err, 1, "")
		if strings.TrimSpace(string(output)) != "" {
			t.Fatalf("failed check-only mode printed %q", output)
		}
		helperLines := readStageESTLSPrepRulesLogLines(t, h.helperLogPath)
		if len(helperLines) != 1 || !strings.HasPrefix(helperLines[0], "check_only\t") {
			t.Fatalf("helper calls = %v, want one check-only", helperLines)
		}
		if _, err := os.Stat(filepath.Join(outputDir, remoteAlphaStageCheckOnlyArtifactName)); err != nil {
			t.Fatalf("missing saved check-only output: %v", err)
		}
	})
	t.Run("StageESTLSPrepRules failed check-only blocks apply", func(t *testing.T) {
		resetStageESTLSPrepRulesHarnessLogs(t, h)
		outputDir := filepath.Join(t.TempDir(), "output")
		env := withStageESTLSPrepRulesEnv(baseEnv, "FAKE_REMOTE_CHECK_ONLY_EXIT", "7")
		output, err := runStageESTLSPrepRulesWrapper(t, env,
			"--ssh-target", "ds@m75q-test", "--run-id", "check-fail-apply", "--output-dir", outputDir, "--apply")
		requireStageESTLSPrepRulesFailure(t, output, err, 1, "")
		helperLines := readStageESTLSPrepRulesLogLines(t, h.helperLogPath)
		if len(helperLines) != 1 || !strings.HasPrefix(helperLines[0], "check_only\t") {
			t.Fatalf("helper calls = %v, want one check-only and no apply", helperLines)
		}
		if _, err := os.Stat(filepath.Join(outputDir, remoteAlphaStageApplySummaryArtifactName)); !os.IsNotExist(err) {
			t.Fatalf("apply summary exists after failed check-only: %v", err)
		}
	})
	t.Run("StageESTLSPrepRules missing check-only output refused", func(t *testing.T) {
		resetStageESTLSPrepRulesHarnessLogs(t, h)
		writeStageESTLSPrepRulesRaw(t, checkReportPath, "")
		outputDir := filepath.Join(t.TempDir(), "output")
		output, err := runStageESTLSPrepRulesWrapper(t, baseEnv,
			"--ssh-target", "ds@m75q-test", "--run-id", "empty-check", "--output-dir", outputDir, "--apply")
		requireStageESTLSPrepRulesFailure(t, output, err, 1, "remote check-only did not produce JSON output")
		helperLines := readStageESTLSPrepRulesLogLines(t, h.helperLogPath)
		if len(helperLines) != 1 || !strings.HasPrefix(helperLines[0], "check_only\t") {
			t.Fatalf("helper calls = %v, want one check-only and no apply", helperLines)
		}
		if _, err := os.Stat(filepath.Join(outputDir, remoteAlphaStageApplySummaryArtifactName)); !os.IsNotExist(err) {
			t.Fatalf("apply summary exists after empty check-only output: %v", err)
		}
	})
}

func runStageESTLSPrepRulesApplyFailureHandling(t *testing.T, h *fakeRemoteStageHarness, checkReportPath string, applyTemplate string, baseEnv []string) {
	remoteSummaryMapped := fakeRemotePath(h.remoteRoot, remoteAlphaStageDefaultSummaryPath)
	t.Run("StageESTLSPrepRules failed apply salvages host summary", func(t *testing.T) {
		resetStageESTLSPrepRulesHarnessLogs(t, h)
		writeStageCheckOnlyReport(t, checkReportPath, goodStageCheckOnlyReport(remoteAlphaStageDefaultSummaryPath))
		removeStageESTLSPrepRulesFile(t, remoteSummaryMapped)
		writeStageApplySummary(t, applyTemplate)
		outputDir := filepath.Join(t.TempDir(), "output")
		env := withStageESTLSPrepRulesEnv(baseEnv, "FAKE_REMOTE_APPLY_EXIT", "7")
		output, err := runStageESTLSPrepRulesWrapper(t, env,
			"--ssh-target", "ds@m75q-test", "--run-id", "apply-fail", "--output-dir", outputDir, "--apply")
		requireStageESTLSPrepRulesFailure(t, output, err, 1, "")
		if strings.Contains(string(output), filepath.Join(outputDir, remoteAlphaStageApplySummaryArtifactName)) {
			t.Fatalf("failed apply printed a summary path: %q", output)
		}
		templateData, err := os.ReadFile(applyTemplate)
		if err != nil {
			t.Fatalf("read template: %v", err)
		}
		salvaged, err := os.ReadFile(filepath.Join(outputDir, remoteAlphaStageApplySummaryArtifactName))
		if err != nil {
			t.Fatalf("read salvaged summary: %v", err)
		}
		if string(salvaged) != string(templateData) {
			t.Fatalf("salvaged summary %q differs from host template %q", salvaged, templateData)
		}
		helperLines := readStageESTLSPrepRulesLogLines(t, h.helperLogPath)
		if len(helperLines) != 2 || !strings.HasPrefix(helperLines[0], "check_only\t") || !strings.HasPrefix(helperLines[1], "apply\t") {
			t.Fatalf("helper calls = %v, want check-only then apply", helperLines)
		}
	})
	t.Run("StageESTLSPrepRules failed apply without summary does not fetch", func(t *testing.T) {
		resetStageESTLSPrepRulesHarnessLogs(t, h)
		writeStageCheckOnlyReport(t, checkReportPath, goodStageCheckOnlyReport(remoteAlphaStageDefaultSummaryPath))
		const earlier = `{"result":{"ok":true},"run":"earlier-failure"}` + "\n"
		writeStageESTLSPrepRulesRaw(t, remoteSummaryMapped, earlier)
		removeStageESTLSPrepRulesFile(t, applyTemplate)
		outputDir := filepath.Join(t.TempDir(), "output")
		env := withStageESTLSPrepRulesEnv(baseEnv, "FAKE_REMOTE_APPLY_EXIT", "7")
		output, err := runStageESTLSPrepRulesWrapper(t, env,
			"--ssh-target", "ds@m75q-test", "--run-id", "apply-fail-none", "--output-dir", outputDir, "--apply")
		wantRefusal := "remote apply did not report that it wrote its summary, so none was saved; read its error output above. " +
			"If the connection broke, apply may still run and write " + remoteAlphaStageDefaultSummaryPath +
			" on the host; a file there can be an earlier run's"
		requireStageESTLSPrepRulesFailure(t, output, err, 1, wantRefusal)
		if _, err := os.Stat(filepath.Join(outputDir, remoteAlphaStageApplySummaryArtifactName)); !os.IsNotExist(err) {
			t.Fatalf("salvaged summary exists although host left none: %v", err)
		}
		scpLines := readStageESTLSPrepRulesLogLines(t, h.scpLogPath)
		if len(scpLines) != 1 {
			t.Fatalf("scp calls = %v, want only the upload call", scpLines)
		}
		if got := readIfExists(remoteSummaryMapped); got != earlier {
			t.Fatalf("host's earlier summary = %q, want it untouched", got)
		}
	})
	t.Run("StageESTLSPrepRules successful apply without summary fails", func(t *testing.T) {
		resetStageESTLSPrepRulesHarnessLogs(t, h)
		writeStageCheckOnlyReport(t, checkReportPath, goodStageCheckOnlyReport(remoteAlphaStageDefaultSummaryPath))
		writeStageESTLSPrepRulesRaw(t, remoteSummaryMapped, `{"result":{"ok":true},"run":"earlier"}`+"\n")
		removeStageESTLSPrepRulesFile(t, applyTemplate)
		outputDir := filepath.Join(t.TempDir(), "output")
		output, err := runStageESTLSPrepRulesWrapper(t, baseEnv,
			"--ssh-target", "ds@m75q-test", "--run-id", "apply-no-summary", "--output-dir", outputDir, "--apply")
		wantRefusal := "remote apply did not report that it wrote its summary, so none was saved; read its error output above. " +
			"If the connection broke, apply may still run and write " + remoteAlphaStageDefaultSummaryPath +
			" on the host; a file there can be an earlier run's"
		requireStageESTLSPrepRulesFailure(t, output, err, 1, wantRefusal)
		if _, err := os.Stat(filepath.Join(outputDir, remoteAlphaStageApplySummaryArtifactName)); !os.IsNotExist(err) {
			t.Fatalf("apply summary exists although host left none: %v", err)
		}
		scpLines := readStageESTLSPrepRulesLogLines(t, h.scpLogPath)
		if len(scpLines) != 1 {
			t.Fatalf("scp calls = %v, want only the upload call", scpLines)
		}
		if got := readIfExists(remoteSummaryMapped); got != `{"result":{"ok":true},"run":"earlier"}`+"\n" {
			t.Fatalf("host's earlier summary = %q, want it untouched", got)
		}
	})
	t.Run("StageESTLSPrepRules apply summary fetch failure fails", func(t *testing.T) {
		resetStageESTLSPrepRulesHarnessLogs(t, h)
		writeStageCheckOnlyReport(t, checkReportPath, goodStageCheckOnlyReport(remoteAlphaStageDefaultSummaryPath))
		removeStageESTLSPrepRulesFile(t, remoteSummaryMapped)
		writeStageApplySummary(t, applyTemplate)
		outputDir := filepath.Join(t.TempDir(), "output")
		env := withStageESTLSPrepRulesEnv(baseEnv, "STAGE_ESTLSPREP_RULES_SCP_FAIL_FETCH", "true")
		output, err := runStageESTLSPrepRulesWrapper(t, env,
			"--ssh-target", "ds@m75q-test", "--run-id", "fetch-fail", "--output-dir", outputDir, "--apply")
		requireStageESTLSPrepRulesFailure(t, output, err, 1, "could not fetch the apply summary; it stays on the host at "+remoteAlphaStageDefaultSummaryPath)
		if !strings.Contains(string(output), "scp: fetch failed\n") {
			t.Fatalf("failed fetch output %q does not name the scp error", output)
		}
		if strings.Contains(string(output), filepath.Join(outputDir, remoteAlphaStageApplySummaryArtifactName)) {
			t.Fatalf("failed fetch printed a summary path: %q", output)
		}
		if _, err := os.Stat(filepath.Join(outputDir, remoteAlphaStageApplySummaryArtifactName)); !os.IsNotExist(err) {
			t.Fatalf("apply summary exists after fetch failure: %v", err)
		}
	})
}

func runStageESTLSPrepRulesCleanup(t *testing.T, h *fakeRemoteStageHarness, checkReportPath string, mktempLog string, baseEnv []string) {
	goodReport := goodStageCheckOnlyReport(remoteAlphaStageDefaultSummaryPath)
	badReport := goodStageCheckOnlyReport(remoteAlphaStageDefaultSummaryPath)
	jsonMap(t, badReport["result"])["ok"] = false
	t.Run("StageESTLSPrepRules success with keep flag still cleans up", func(t *testing.T) {
		resetStageESTLSPrepRulesHarnessLogs(t, h)
		removeStageESTLSPrepRulesFile(t, mktempLog)
		writeStageCheckOnlyReport(t, checkReportPath, goodReport)
		runID := "success-keep"
		outputDir := filepath.Join(t.TempDir(), "output")
		output, err := runStageESTLSPrepRulesWrapper(t, baseEnv,
			"--ssh-target", "ds@m75q-test", "--run-id", runID, "--output-dir", outputDir, "--keep-staging-on-failure")
		requireStageESTLSPrepRulesSuccess(t, output, err)
		uploadRoot := fakeRemotePath(h.remoteRoot, "/tmp/execution-substrate-remote-alpha-helper-upload-"+runID)
		stagingRoot := fakeRemotePath(h.remoteRoot, remoteAlphaStageDefaultStagingRoot+"/"+runID)
		requireStageESTLSPrepRulesAllGone(t, []string{uploadRoot, stagingRoot})
		requireStageESTLSPrepRulesAllGone(t, readStageESTLSPrepRulesLogLines(t, mktempLog))
	})
	t.Run("StageESTLSPrepRules failure cleans up host and local temporaries", func(t *testing.T) {
		resetStageESTLSPrepRulesHarnessLogs(t, h)
		removeStageESTLSPrepRulesFile(t, mktempLog)
		writeStageCheckOnlyReport(t, checkReportPath, badReport)
		runID := "fail-clean"
		outputDir := filepath.Join(t.TempDir(), "output")
		output, err := runStageESTLSPrepRulesWrapper(t, baseEnv,
			"--ssh-target", "ds@m75q-test", "--run-id", runID, "--output-dir", outputDir)
		requireStageESTLSPrepRulesFailure(t, output, err, 1, "check-only result.ok must be true")
		uploadRoot := fakeRemotePath(h.remoteRoot, "/tmp/execution-substrate-remote-alpha-helper-upload-"+runID)
		stagingRoot := fakeRemotePath(h.remoteRoot, remoteAlphaStageDefaultStagingRoot+"/"+runID)
		requireStageESTLSPrepRulesAllGone(t, []string{uploadRoot, stagingRoot})
		requireStageESTLSPrepRulesAllGone(t, readStageESTLSPrepRulesLogLines(t, mktempLog))
	})
	t.Run("StageESTLSPrepRules keep flag retains staging on failure", func(t *testing.T) {
		resetStageESTLSPrepRulesHarnessLogs(t, h)
		removeStageESTLSPrepRulesFile(t, mktempLog)
		writeStageCheckOnlyReport(t, checkReportPath, badReport)
		runID := "fail-keep"
		outputDir := filepath.Join(t.TempDir(), "output")
		output, err := runStageESTLSPrepRulesWrapper(t, baseEnv,
			"--ssh-target", "ds@m75q-test", "--run-id", runID, "--output-dir", outputDir, "--keep-staging-on-failure")
		requireStageESTLSPrepRulesFailure(t, output, err, 1, "check-only result.ok must be true")
		uploadRoot := fakeRemotePath(h.remoteRoot, "/tmp/execution-substrate-remote-alpha-helper-upload-"+runID)
		stagingRoot := fakeRemotePath(h.remoteRoot, remoteAlphaStageDefaultStagingRoot+"/"+runID)
		if _, err := os.Stat(stagingRoot); err != nil {
			t.Fatalf("keep-staging-on-failure removed staging root: %v", err)
		}
		requireStageESTLSPrepRulesAllGone(t, []string{uploadRoot})
	})
	t.Run("StageESTLSPrepRules upload failure cleans upload root", func(t *testing.T) {
		resetStageESTLSPrepRulesHarnessLogs(t, h)
		removeStageESTLSPrepRulesFile(t, mktempLog)
		writeStageCheckOnlyReport(t, checkReportPath, goodReport)
		runID := "scp-fail"
		env := withStageESTLSPrepRulesEnv(baseEnv, "STAGE_ESTLSPREP_RULES_SCP_FAIL_UPLOAD", "true")
		outputDir := filepath.Join(t.TempDir(), "output")
		output, err := runStageESTLSPrepRulesWrapper(t, env,
			"--ssh-target", "ds@m75q-test", "--run-id", runID, "--output-dir", outputDir)
		requireStageESTLSPrepRulesFailure(t, output, err, 1, "scp: upload failed")
		uploadRoot := fakeRemotePath(h.remoteRoot, "/tmp/execution-substrate-remote-alpha-helper-upload-"+runID)
		requireStageESTLSPrepRulesAllGone(t, []string{uploadRoot})
		for _, path := range []string{h.installLogPath, h.helperLogPath} {
			if lines := readStageESTLSPrepRulesLogLines(t, path); len(lines) != 0 {
				t.Fatalf("%s ran after upload scp failure: %v", filepath.Base(path), lines)
			}
		}
		for _, line := range readStageESTLSPrepRulesLogLines(t, h.sudoLogPath) {
			if strings.Contains(line, "install ") {
				t.Fatalf("sudo log shows install after upload scp failure: %q", line)
			}
		}
		requireStageESTLSPrepRulesAllGone(t, readStageESTLSPrepRulesLogLines(t, mktempLog))
	})
	t.Run("StageESTLSPrepRules upload root preparation failure stops", func(t *testing.T) {
		resetStageESTLSPrepRulesHarnessLogs(t, h)
		removeStageESTLSPrepRulesFile(t, mktempLog)
		writeStageCheckOnlyReport(t, checkReportPath, goodReport)
		env := withStageESTLSPrepRulesEnv(baseEnv, "STAGE_ESTLSPREP_RULES_SSH_FAIL_TEXT", "mkdir -m 0700")
		outputDir := filepath.Join(t.TempDir(), "output")
		output, err := runStageESTLSPrepRulesWrapper(t, env,
			"--ssh-target", "ds@m75q-test", "--run-id", "prepare-fail", "--output-dir", outputDir)
		requireStageESTLSPrepRulesFailure(t, output, err, 1, "ssh: remote step failed")
		for _, path := range []string{h.scpLogPath, h.installLogPath, h.helperLogPath} {
			if lines := readStageESTLSPrepRulesLogLines(t, path); len(lines) != 0 {
				t.Fatalf("%s ran after upload root preparation failed: %v", filepath.Base(path), lines)
			}
		}
		uploadRoot := fakeRemotePath(h.remoteRoot, "/tmp/execution-substrate-remote-alpha-helper-upload-prepare-fail")
		requireStageESTLSPrepRulesAllGone(t, []string{uploadRoot})
		requireStageESTLSPrepRulesAllGone(t, readStageESTLSPrepRulesLogLines(t, mktempLog))
	})
	t.Run("StageESTLSPrepRules provenance write failure stops before helper", func(t *testing.T) {
		resetStageESTLSPrepRulesHarnessLogs(t, h)
		removeStageESTLSPrepRulesFile(t, mktempLog)
		writeStageCheckOnlyReport(t, checkReportPath, goodReport)
		runID := "record-fail"
		provenanceDir := filepath.Join(t.TempDir(), "record-dir")
		if err := os.MkdirAll(provenanceDir, 0o755); err != nil {
			t.Fatalf("mkdir provenance dir: %v", err)
		}
		outputDir := filepath.Join(t.TempDir(), "output")
		output, err := runStageESTLSPrepRulesWrapper(t, baseEnv,
			"--ssh-target", "ds@m75q-test",
			"--run-id", runID,
			"--output-dir", outputDir,
			"--provenance-output", provenanceDir)
		requireStageESTLSPrepRulesFailure(t, output, err, 1, "IsADirectoryError")
		if lines := readStageESTLSPrepRulesLogLines(t, h.helperLogPath); len(lines) != 0 {
			t.Fatalf("helper ran after provenance write failure: %v", lines)
		}
		uploadRoot := fakeRemotePath(h.remoteRoot, "/tmp/execution-substrate-remote-alpha-helper-upload-"+runID)
		stagingRoot := fakeRemotePath(h.remoteRoot, remoteAlphaStageDefaultStagingRoot+"/"+runID)
		requireStageESTLSPrepRulesAllGone(t, []string{uploadRoot, stagingRoot})
		requireStageESTLSPrepRulesAllGone(t, readStageESTLSPrepRulesLogLines(t, mktempLog))
	})
	t.Run("StageESTLSPrepRules check-only removes nothing", func(t *testing.T) {
		resetStageESTLSPrepRulesHarnessLogs(t, h)
		removeStageESTLSPrepRulesFile(t, mktempLog)
		writeStageCheckOnlyReport(t, checkReportPath, goodReport)
		outputDir := filepath.Join(t.TempDir(), "output")
		if err := os.MkdirAll(outputDir, 0o755); err != nil {
			t.Fatalf("mkdir output folder: %v", err)
		}
		earlierSummary := filepath.Join(outputDir, remoteAlphaStageApplySummaryArtifactName)
		earlierStdout := filepath.Join(outputDir, remoteAlphaStageApplyStdoutArtifactName)
		if err := os.WriteFile(earlierSummary, []byte("earlier summary\n"), 0o644); err != nil {
			t.Fatalf("write earlier summary: %v", err)
		}
		if err := os.WriteFile(earlierStdout, []byte("earlier stdout\n"), 0o644); err != nil {
			t.Fatalf("write earlier stdout: %v", err)
		}
		earlierStaging := fakeRemotePath(h.remoteRoot, remoteAlphaStageDefaultStagingRoot+"/earlier-run")
		writeStageESTLSPrepRulesRaw(t, filepath.Join(earlierStaging, "keep"), "keep\n")
		earlierUpload := fakeRemotePath(h.remoteRoot, "/tmp/execution-substrate-remote-alpha-helper-upload-earlier-run")
		writeStageESTLSPrepRulesRaw(t, filepath.Join(earlierUpload, "keep"), "keep\n")
		output, err := runStageESTLSPrepRulesWrapper(t, baseEnv,
			"--ssh-target", "ds@m75q-test", "--run-id", "check-only-keep", "--output-dir", outputDir)
		requireStageESTLSPrepRulesSuccess(t, output, err)
		for path, want := range map[string]string{
			earlierSummary:                        "earlier summary\n",
			earlierStdout:                         "earlier stdout\n",
			filepath.Join(earlierStaging, "keep"): "keep\n",
			filepath.Join(earlierUpload, "keep"):  "keep\n",
		} {
			if got := readIfExists(path); got != want {
				t.Fatalf("check-only changed earlier file %s to %q, want %q", path, got, want)
			}
		}
		helperLines := readStageESTLSPrepRulesLogLines(t, h.helperLogPath)
		if len(helperLines) != 1 || !strings.HasPrefix(helperLines[0], "check_only\t") {
			t.Fatalf("helper calls = %v, want one check-only", helperLines)
		}
		scpLines := readStageESTLSPrepRulesLogLines(t, h.scpLogPath)
		if len(scpLines) != 1 {
			t.Fatalf("scp calls = %v, want only the upload call", scpLines)
		}
		requireStageESTLSPrepRulesAllGone(t, readStageESTLSPrepRulesLogLines(t, mktempLog))
	})
}

type StageESTLSPrepRulesFIFOResult struct {
	data []byte
	file *os.File
	err  error
}

func readStageESTLSPrepRulesFIFOSign(path string) StageESTLSPrepRulesFIFOResult {
	file, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return StageESTLSPrepRulesFIFOResult{err: err}
	}
	data, err := io.ReadAll(file)
	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}
	return StageESTLSPrepRulesFIFOResult{data: data, err: err}
}

func openStageESTLSPrepRulesFIFOHold(path string) StageESTLSPrepRulesFIFOResult {
	file, err := os.OpenFile(path, os.O_WRONLY, 0)
	return StageESTLSPrepRulesFIFOResult{file: file, err: err}
}

func TestRemoteAlphaStageESConfigTLSPrepStageESTLSPrepRulesWrapperHarnessRules(t *testing.T) {
	t.Parallel()
	h, checkReportPath, applyTemplate := setupStageESTLSPrepRulesHarness(t, nil)
	installStageESTLSPrepRulesSudoHooks(t, h)
	wrapStageESTLSPrepRulesScpFailures(t, h)
	wrapStageESTLSPrepRulesSshFailure(t, h)
	mktempLog, mktempEnv := installStageESTLSPrepRulesMktempRecorder(t, h)
	warmStageESTLSPrepRulesHarness(t, h)
	baseEnv := append(h.env(), mktempEnv...)
	runStageESTLSPrepRulesCustomOptions(t, h, checkReportPath, applyTemplate, baseEnv)
	runStageESTLSPrepRulesCheckOnlyExitStatus(t, h, checkReportPath, baseEnv)
	runStageESTLSPrepRulesApplyFailureHandling(t, h, checkReportPath, applyTemplate, baseEnv)
	runStageESTLSPrepRulesCleanup(t, h, checkReportPath, mktempLog, baseEnv)
	runStageESTLSPrepRulesGitCommit(t, h, baseEnv)
}

func startStageESTLSPrepRulesProcessGroupReaper(t *testing.T, group int) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("find python3: %v", err)
	}
	script := fmt.Sprintf(`import os
import signal
import time

parent = %d
group = %d
while True:
    try:
        os.kill(parent, 0)
    except ProcessLookupError:
        break
    except PermissionError:
        time.sleep(0.2)
        continue
    time.sleep(0.2)
try:
    os.killpg(group, signal.SIGKILL)
except ProcessLookupError:
    pass
`, os.Getpid(), group)
	reaper := exec.Command(python, "-I", "-c", script)
	reaper.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	reaper.Dir = executionSubstrateRepoRoot
	reaper.Stdout = io.Discard
	reaper.Stderr = io.Discard
	if err := reaper.Start(); err != nil {
		t.Fatalf("start process group reaper: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		done <- reaper.Wait()
	}()
	t.Cleanup(func() {
		_ = syscall.Kill(-reaper.Process.Pid, syscall.SIGKILL)
		select {
		case <-done:
		case <-time.After(10 * time.Second):
		}
	})
}

func TestRemoteAlphaStageESConfigTLSPrepStageESTLSPrepRulesCleanupOnInterrupt(t *testing.T) {
	t.Parallel()
	h, _, _ := setupStageESTLSPrepRulesHarness(t, nil)
	wrapStageESTLSPrepRulesSshBlocker(t, h)
	warmStageESTLSPrepRulesHarness(t, h)
	runID := "interrupt"
	readyFIFO := filepath.Join(t.TempDir(), "ready")
	holdFIFO := filepath.Join(t.TempDir(), "hold")
	flagPath := filepath.Join(t.TempDir(), "blocked")
	for _, path := range []string{readyFIFO, holdFIFO} {
		if err := syscall.Mkfifo(path, 0o600); err != nil {
			t.Fatalf("mkfifo %s: %v", path, err)
		}
	}
	env := h.env()
	env = withStageESTLSPrepRulesEnv(env, "STAGE_ESTLSPREP_RULES_SSH_BLOCK_TEXT", "--summary-path")
	env = withStageESTLSPrepRulesEnv(env, "STAGE_ESTLSPREP_RULES_SSH_BLOCK_FLAG", flagPath)
	env = withStageESTLSPrepRulesEnv(env, "STAGE_ESTLSPREP_RULES_SSH_READY_FIFO", readyFIFO)
	env = withStageESTLSPrepRulesEnv(env, "STAGE_ESTLSPREP_RULES_SSH_HOLD_FIFO", holdFIFO)
	outputPath := filepath.Join(t.TempDir(), "wrapper-output.txt")
	outputFile, err := os.Create(outputPath)
	if err != nil {
		t.Fatalf("create output file: %v", err)
	}
	t.Cleanup(func() { outputFile.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	scriptPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_stage_es_config_tls_prep.sh")
	args := []string{
		scriptPath,
		"--ssh-target", "ds@m75q-test",
		"--run-id", runID,
		"--output-dir", filepath.Join(t.TempDir(), "output"),
	}
	cmd := exec.CommandContext(ctx, "/bin/bash", args...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout = outputFile
	cmd.Stderr = outputFile
	cmd.Cancel = func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start wrapper: %v", err)
	}
	waitDone := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		close(waitDone)
	}()
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		select {
		case <-waitDone:
		case <-time.After(10 * time.Second):
		}
	})
	startStageESTLSPrepRulesProcessGroupReaper(t, cmd.Process.Pid)
	readyCh := make(chan StageESTLSPrepRulesFIFOResult, 1)
	go func() {
		readyCh <- readStageESTLSPrepRulesFIFOSign(readyFIFO)
	}()
	select {
	case ready := <-readyCh:
		if ready.err != nil {
			t.Fatalf("read ready fifo: %v", ready.err)
		}
		if string(ready.data) != "blocked\n" {
			t.Fatalf("blocker sign = %q, want blocked", ready.data)
		}
	case <-waitDone:
		t.Fatalf("wrapper ended before blocker sign: %v", waitErr)
	case <-ctx.Done():
		t.Fatalf("wrapper did not reach blocker sign within 60 seconds")
	}
	holdCh := make(chan StageESTLSPrepRulesFIFOResult, 1)
	go func() {
		holdCh <- openStageESTLSPrepRulesFIFOHold(holdFIFO)
	}()
	var holdFile *os.File
	select {
	case hold := <-holdCh:
		if hold.err != nil {
			t.Fatalf("open hold fifo: %v", hold.err)
		}
		holdFile = hold.file
	case <-waitDone:
		t.Fatalf("wrapper ended before hold handshake: %v", waitErr)
	case <-ctx.Done():
		t.Fatalf("wrapper did not reach hold handshake within 60 seconds")
	}
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGINT); err != nil {
		t.Fatalf("send SIGINT: %v", err)
	}
	select {
	case <-waitDone:
	case <-ctx.Done():
		t.Fatalf("wrapper did not stop within 60 seconds after SIGINT")
	}
	if err := holdFile.Close(); err != nil {
		t.Fatalf("close hold fifo: %v", err)
	}
	if waitErr == nil {
		t.Fatalf("wrapper succeeded after SIGINT")
	}
	uploadRoot := fakeRemotePath(h.remoteRoot, "/tmp/execution-substrate-remote-alpha-helper-upload-"+runID)
	stagingRoot := fakeRemotePath(h.remoteRoot, remoteAlphaStageDefaultStagingRoot+"/"+runID)
	requireStageESTLSPrepRulesAllGone(t, []string{uploadRoot, stagingRoot})
	if lines := readStageESTLSPrepRulesLogLines(t, h.helperLogPath); len(lines) != 0 {
		t.Fatalf("helper ran after SIGINT before interruption: %v", lines)
	}
}
