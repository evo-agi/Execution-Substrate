package scripts_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const remoteAlphaESBinaryDeploymentStageDefaultStagingRoot = "/var/tmp/execution-substrate-remote-alpha/helper-staging"
const remoteAlphaESBinaryDeploymentStageCheckOnlyArtifactName = "es-binary-deployment-check-only.json"
const remoteAlphaESBinaryDeploymentStageApplySummaryArtifactName = "es-binary-deployment-apply-summary.json"
const remoteAlphaESBinaryDeploymentStageHelperStagingRecordName = "es-binary-deployment-helper-staging-record.json"

type fakeRemoteESBinaryDeploymentStageHarness struct {
	*fakeRemoteStageHarness
	uploadLogPath string
}

func goodESBinaryDeploymentStageCheckOnlyReport() map[string]any {
	return map[string]any{
		"schema_version": "execution-substrate.remote-alpha.es-binary-deployment-summary.v1",
		"mode": map[string]any{
			"name":                    "check_only",
			"non_mutating":            true,
			"explicit_apply_required": true,
		},
		"proof": map[string]any{
			"check_only_is_not_proof": true,
			"host_mutation_performed": false,
		},
		"plan": map[string]any{
			"deployment_needed": true,
			"apply_ready":       true,
		},
		"warnings": []any{
			map[string]any{
				"summary": "repo-built binaries differ from the live host payloads",
			},
		},
		"blockers":               []any{},
		"overall_classification": "warning",
		"not_claimed": map[string]any{
			"service_user_change": true,
		},
	}
}

func writeESBinaryDeploymentStageCheckOnlyReport(t *testing.T, path string, payload map[string]any) {
	t.Helper()
	writeJSONFile(t, path, payload)
}

func writeESBinaryDeploymentStageApplySummary(t *testing.T, path string) {
	t.Helper()
	writeJSONFile(t, path, map[string]any{
		"schema_version": "execution-substrate.remote-alpha.es-binary-deployment-summary.v1",
		"result": map[string]any{
			"ok": true,
		},
	})
}

func setupFakeRemoteESBinaryDeploymentStageHarness(t *testing.T, checkOnlyReportPath, applySummaryPath string) *fakeRemoteESBinaryDeploymentStageHarness {
	t.Helper()

	tmpDir := t.TempDir()
	localBin := filepath.Join(tmpDir, "local-bin")
	remoteBin := filepath.Join(tmpDir, "remote-bin")
	remoteRoot := filepath.Join(tmpDir, "remote-root")
	if err := os.MkdirAll(localBin, 0o755); err != nil {
		t.Fatalf("mkdir local bin: %v", err)
	}
	if err := os.MkdirAll(remoteBin, 0o755); err != nil {
		t.Fatalf("mkdir remote bin: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(remoteRoot, "tmp"), 0o755); err != nil {
		t.Fatalf("mkdir remote root: %v", err)
	}

	h := &fakeRemoteESBinaryDeploymentStageHarness{
		fakeRemoteStageHarness: &fakeRemoteStageHarness{
			localBin:       localBin,
			remoteBin:      remoteBin,
			remoteRoot:     remoteRoot,
			sshLogPath:     filepath.Join(tmpDir, "ssh.log"),
			scpLogPath:     filepath.Join(tmpDir, "scp.log"),
			sudoLogPath:    filepath.Join(tmpDir, "sudo.log"),
			installLogPath: filepath.Join(tmpDir, "install.log"),
			helperLogPath:  filepath.Join(tmpDir, "helper.log"),
			metadataPath:   filepath.Join(tmpDir, "remote-metadata.json"),
		},
		uploadLogPath: filepath.Join(tmpDir, "uploaded-paths.log"),
	}

	writeExecutable(t, localBin, "go", `#!/bin/sh
if [ "$1" = "version" ]; then
  echo "go version go1.26.12 linux/amd64"
  exit 0
fi
exit 0
`)
	writeExecutable(t, localBin, "ssh", fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
target="$1"
shift
printf 'target=%%s args=%%s\n' "$target" "$*" >> %q
export PATH="${FAKE_REMOTE_BIN}:${PATH}"
if [[ "${1:-}" != "/bin/bash" || "${2:-}" != "-s" ]]; then
  echo "unexpected ssh invocation: $*" >&2
  exit 64
fi
shift 2
if [[ "${1:-}" == "--" ]]; then
  shift
fi
mapped_args=()
for arg in "$@"; do
  if [[ "$arg" == /* ]]; then
    mapped_args+=("${FAKE_REMOTE_ROOT}${arg}")
  else
    mapped_args+=("$arg")
  fi
done
script_path="$(mktemp)"
cat >"${script_path}"
if [[ -n "${FAKE_SSH_FAIL_ON_SCRIPT:-}" ]] && grep -qF -- "${FAKE_SSH_FAIL_ON_SCRIPT}" "${script_path}"; then
  rm -f "${script_path}"
  echo "simulated ssh failure: connection closed" >&2
  exit 255
fi
stdout_path="$(mktemp)"
stderr_path="$(mktemp)"
if ((${#mapped_args[@]} > 0)); then
  /bin/bash "${script_path}" "${mapped_args[@]}" >"${stdout_path}" 2>"${stderr_path}"
else
  /bin/bash "${script_path}" >"${stdout_path}" 2>"${stderr_path}"
fi
status=$?
sed "s#${FAKE_REMOTE_ROOT}##g" "${stdout_path}"
sed "s#${FAKE_REMOTE_ROOT}##g" "${stderr_path}" >&2
rm -f "${script_path}"
rm -f "${stdout_path}" "${stderr_path}"
exit "${status}"
`, h.sshLogPath))
	writeExecutable(t, localBin, "scp", fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
recursive=false
args=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -r)
      recursive=true
      shift
      ;;
    *)
      args+=("$1")
      shift
      ;;
  esac
done
if [[ "${#args[@]}" -ne 2 ]]; then
  echo "unexpected scp args: ${args[*]}" >&2
  exit 64
fi
src="${args[0]}"
dest="${args[1]}"
printf '%%s\t%%s\n' "$src" "$dest" >> %q
if [[ "$src" == *:* && "$dest" != *:* ]]; then
  remote_path="${src#*:}"
  if [[ -n "${FAKE_SCP_FETCH_FAIL_ON:-}" && "$remote_path" == *"${FAKE_SCP_FETCH_FAIL_ON}" ]]; then
    echo "simulated scp failure fetching ${remote_path}" >&2
    exit 1
  fi
  mapped_src="${FAKE_REMOTE_ROOT}${remote_path}"
  mkdir -p "$(dirname "$dest")"
  cp "$mapped_src" "$dest"
  exit 0
fi
if [[ "$src" != *:* && "$dest" == *:* ]]; then
  remote_path="${dest#*:}"
  mapped_dest="${FAKE_REMOTE_ROOT}${remote_path}"
  if [[ "$recursive" == "true" ]]; then
    src_trimmed="${src%%/}"
    base="$(basename "$src_trimmed")"
    mkdir -p "$mapped_dest"
    target="${mapped_dest}/${base}"
    cp -R "$src_trimmed" "$target"
    while IFS= read -r uploaded; do
      printf '%%s\n' "${uploaded#"${FAKE_REMOTE_ROOT}"}" >> %q
    done < <(find "$target" -type f | sort)
    exit 0
  fi
  mkdir -p "$(dirname "$mapped_dest")"
  cp "$src" "$mapped_dest"
  printf '%%s\n' "${remote_path}" >> %q
  exit 0
fi
echo "unsupported scp direction: $src -> $dest" >&2
exit 64
`, h.scpLogPath, h.uploadLogPath, h.uploadLogPath))
	writeExecutable(t, remoteBin, "install", fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
directory=false
mode="0755"
owner="root"
group="root"
args=()

set_meta() {
  python3 - %q "$1" "$2" "$3" "$4" <<'PY'
import json
import pathlib
import sys

meta_path = pathlib.Path(sys.argv[1])
target = sys.argv[2]
owner = sys.argv[3]
group = sys.argv[4]
mode = sys.argv[5]
payload = {}
if meta_path.exists():
    payload = json.loads(meta_path.read_text(encoding="utf-8"))
payload[target] = {
    "owner": owner,
    "group": group,
    "mode": mode,
}
meta_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
}

unmap_path() {
  local path=$1
  printf '%%s' "${path#"${FAKE_REMOTE_ROOT}"}"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -d)
      directory=true
      shift
      ;;
    -m)
      mode="$2"
      shift 2
      ;;
    -o)
      owner="$2"
      shift 2
      ;;
    -g)
      group="$2"
      shift 2
      ;;
    *)
      args+=("$1")
      shift
      ;;
  esac
done

if [[ "$directory" == "true" ]]; then
  for dest in "${args[@]}"; do
    mkdir -p "$dest"
    chmod "$mode" "$dest"
    printf 'dir\t%%s\t%%s:%%s\t%%s\n' "$(unmap_path "$dest")" "$owner" "$group" "$mode" >> %q
    set_meta "$dest" "$owner" "$group" "$mode"
  done
  exit 0
fi

if [[ "${#args[@]}" -ne 2 ]]; then
  echo "unexpected install args: ${args[*]}" >&2
  exit 64
fi
src="${args[0]}"
dest="${args[1]}"
unmapped_src="$(unmap_path "$src")"
if [[ -n "${FAKE_REMOTE_INSTALL_FAIL_ON:-}" && "$unmapped_src" == *"${FAKE_REMOTE_INSTALL_FAIL_ON}" && ( -z "${FAKE_REMOTE_FAIL_ONLY_AFTER_CHECK:-}" || -s %q ) ]]; then
  echo "simulated install failure for ${unmapped_src}" >&2
  exit 88
fi
mkdir -p "$(dirname "$dest")"
cp "$src" "$dest"
chmod "$mode" "$dest"
printf 'file\t%%s\t%%s\t%%s:%%s\t%%s\n' "$unmapped_src" "$(unmap_path "$dest")" "$owner" "$group" "$mode" >> %q
set_meta "$dest" "$owner" "$group" "$mode"
`, h.metadataPath, h.installLogPath, h.helperLogPath, h.installLogPath))
	writeExecutable(t, remoteBin, "stat", fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" != "-c" ]]; then
  echo "unexpected stat args: $*" >&2
  exit 64
fi
format="$2"
shift 2
python3 - "$format" %q "$@" <<'PY'
import json
import pathlib
import sys

format_text = bytes(sys.argv[1], "utf-8").decode("unicode_escape")
meta_path = pathlib.Path(sys.argv[2])
payload = {}
if meta_path.exists():
    payload = json.loads(meta_path.read_text(encoding="utf-8"))

for raw_path in sys.argv[3:]:
    item = payload.get(raw_path)
    if item is None:
        raise SystemExit(f"missing fake stat metadata for {raw_path}")
    display_path = raw_path
    fake_root = pathlib.Path().joinpath("").as_posix()
    fake_root = __import__("os").environ.get("FAKE_REMOTE_ROOT", "")
    if fake_root and display_path.startswith(fake_root):
        display_path = display_path[len(fake_root):]
    line = format_text
    line = line.replace("%%U", item["owner"])
    line = line.replace("%%G", item["group"])
    line = line.replace("%%a", item["mode"])
    line = line.replace("%%n", display_path)
    print(line)
PY
`, h.metadataPath))
	writeExecutable(t, remoteBin, "sudo", fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
printf '%%s\n' "$*" >> %q

unmap_path() {
  local path=$1
  printf '%%s' "${path#"${FAKE_REMOTE_ROOT}"}"
}

if [[ "${1:-}" == "-n" ]]; then
  shift
fi

if [[ "${1:-}" == "-v" ]]; then
  if [[ -n "${FAKE_REMOTE_FAIL_ONLY_AFTER_CHECK:-}" && ! -s %q ]]; then
    exit 0
  fi
  exit "${FAKE_REMOTE_SUDO_PREFLIGHT_EXIT:-0}"
fi

if [[ "${1:-}" == "true" ]]; then
  exit "${FAKE_REMOTE_SUDO_PREFLIGHT_EXIT:-0}"
fi

if [[ "${1:-}" == */scripts/remote_alpha_deploy_es_binaries.sh ]]; then
  summary_path=""
  check_only=false
  args=("$@")
  for ((i=0; i<${#args[@]}; i++)); do
    case "${args[$i]}" in
      --check-only|--dry-run)
        check_only=true
        ;;
      --summary-path)
        if (( i + 1 < ${#args[@]} )); then
          summary_path="${args[$((i + 1))]}"
        fi
        ;;
    esac
  done

  if [[ "$check_only" == "true" ]]; then
    printf 'check_only\t%%s\n' "$(unmap_path "${summary_path}")" >> %q
    cat %q
    exit "${FAKE_REMOTE_CHECK_ONLY_EXIT:-0}"
  fi

  printf 'apply\t%%s\n' "$(unmap_path "${summary_path}")" >> %q
  if [[ -n "${summary_path}" && -f %q ]]; then
    mkdir -p "$(dirname "${summary_path}")"
    cp %q "${summary_path}"
  fi
  exit "${FAKE_REMOTE_APPLY_EXIT:-0}"
fi

exec "$@"
`, h.sudoLogPath, h.helperLogPath, h.helperLogPath, checkOnlyReportPath, h.helperLogPath, applySummaryPath, applySummaryPath))

	return h
}

func (h *fakeRemoteESBinaryDeploymentStageHarness) env(extra ...string) []string {
	base := []string{
		"FAKE_REMOTE_BIN=" + h.remoteBin,
		"FAKE_REMOTE_ROOT=" + h.remoteRoot,
		"FAKE_REMOTE_CHECK_ONLY_EXIT=0",
		"FAKE_REMOTE_APPLY_EXIT=0",
	}
	return envWithPath(h.localBin, append(base, extra...)...)
}

func TestRemoteAlphaESBinaryDeploymentStageUploadsExactMinimalHelperTree(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
	applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
	writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, goodESBinaryDeploymentStageCheckOnlyReport())
	writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)

	h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
	outputDir := filepath.Join(tmpDir, "output")

	shellBody := fmt.Sprintf(`
remote_alpha_deploy_es_binaries_stage_make_local_payload_tree() {
  local payload_dir=$1
`+esBinaryStageFakeScripts+`  mkdir -p "$payload_dir"
  printf 'es\n' > "$payload_dir/es"
  chmod 0755 "$payload_dir/es"
  printf 'runtime\n' > "$payload_dir/es-runtime-support"
  chmod 0755 "$payload_dir/es-runtime-support"
  printf 'esconfigcheck\n' > "$payload_dir/esconfigcheck"
  chmod 0755 "$payload_dir/esconfigcheck"
  printf 'agsconfigcheck\n' > "$payload_dir/agsconfigcheck"
  chmod 0755 "$payload_dir/agsconfigcheck"
  printf 'egsconfigcheck\n' > "$payload_dir/egsconfigcheck"
  chmod 0755 "$payload_dir/egsconfigcheck"
  printf '{}\n' > "$payload_dir/build-provenance.json"
}
remote_alpha_deploy_es_binaries_stage_main --ssh-target ds@m75q-test --run-id exact-upload --output-dir %q
`, outputDir)
	output, err := runSourcedESBinaryDeploymentHelper(t, h.env(), shellBody)
	if err != nil {
		t.Fatalf("wrapper failed: %v\noutput=%s\nscp=%q\nsudo=%q\ninstall=%q\nuploaded=%q\nhelper=%q\ncheck_only=%q\nprovenance=%q", err, output, readIfExists(h.scpLogPath), readIfExists(h.sudoLogPath), readIfExists(h.installLogPath), readIfExists(h.uploadLogPath), readIfExists(h.helperLogPath), readIfExists(filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageCheckOnlyArtifactName)), readIfExists(filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName)))
	}

	if _, err := os.Stat(filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageCheckOnlyArtifactName)); err != nil {
		t.Fatalf("missing check-only output: %v", err)
	}

	uploadedLines := strings.Fields(strings.TrimSpace(readIfExists(h.uploadLogPath)))
	uploaded := make(map[string]bool, len(uploadedLines))
	for _, line := range uploadedLines {
		uploaded[line] = true
	}
	requiredUploadedPaths := []string{
		"/tmp/execution-substrate-es-binary-deployment-upload-exact-upload/scripts/remote_alpha_deploy_es_binaries.sh",
		"/tmp/execution-substrate-es-binary-deployment-upload-exact-upload/scripts/internal/remote_alpha_deploy_es_binaries.sh",
	}
	for _, required := range requiredUploadedPaths {
		if !uploaded[required] {
			t.Fatalf("missing uploaded path %q in %q", required, uploadedLines)
		}
	}

	installLog := strings.TrimSpace(readIfExists(h.installLogPath))
	fileInstalls := make([]string, 0)
	for _, line := range strings.Split(installLog, "\n") {
		if strings.HasPrefix(line, "file\t") {
			fileInstalls = append(fileInstalls, line)
			parts := strings.Split(line, "\t")
			if len(parts) < 3 {
				t.Fatalf("unexpected install log line %q", line)
			}
			if !uploaded[parts[1]] {
				t.Fatalf("install referenced %q before it was uploaded; uploaded=%q", parts[1], uploadedLines)
			}
		}
	}
	if len(fileInstalls) != 8 {
		t.Fatalf("expected exactly eight staged files (two scripts, two binaries, three config checks, build provenance), got %q", fileInstalls)
	}
	for _, checker := range []string{"esconfigcheck", "agsconfigcheck", "egsconfigcheck"} {
		if !uploaded["/tmp/execution-substrate-es-binary-deployment-upload-exact-upload/payload/"+checker] {
			t.Fatalf("the config check %s was not uploaded: %q", checker, uploadedLines)
		}
	}

	helperLog := readIfExists(h.helperLogPath)
	if !strings.Contains(helperLog, "check_only\t") {
		t.Fatalf("expected check-only invocation, got %q", helperLog)
	}
	if strings.Contains(helperLog, "apply\t") {
		t.Fatalf("did not expect apply invocation, got %q", helperLog)
	}

	provenance := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
	if got := provenance["wrapper_tooling_error"]; got != false {
		t.Fatalf("expected wrapper_tooling_error=false, got %v", got)
	}
	if got := provenance["staging_occurred"]; got != true {
		t.Fatalf("expected staging_occurred=true, got %v", got)
	}
	if got := provenance["checker_ran"]; got != true {
		t.Fatalf("expected checker_ran=true, got %v", got)
	}
	if got := provenance["apply_ran"]; got != false {
		t.Fatalf("expected apply_ran=false, got %v", got)
	}

	remoteUploadRoot := fakeRemotePath(h.remoteRoot, "/tmp/execution-substrate-es-binary-deployment-upload-exact-upload")
	if _, err := os.Stat(remoteUploadRoot); !os.IsNotExist(err) {
		t.Fatalf("upload root should be removed after successful check-only run: %v", err)
	}
	remoteStageRoot := fakeRemotePath(h.remoteRoot, remoteAlphaESBinaryDeploymentStageDefaultStagingRoot+"/exact-upload")
	if _, err := os.Stat(remoteStageRoot); !os.IsNotExist(err) {
		t.Fatalf("staging root should be removed after successful check-only run: %v", err)
	}
}

func TestRemoteAlphaESBinaryDeploymentStageMissingUploadSourceIsStructured(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	sshLogPath := filepath.Join(tmpDir, "ssh.log")
	scpLogPath := filepath.Join(tmpDir, "scp.log")
	writeExecutable(t, fakeBin, "ssh", fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$*\" >> %q\nexit 0\n", sshLogPath))
	writeExecutable(t, fakeBin, "scp", fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$*\" >> %q\nexit 0\n", scpLogPath))
	writeExecutable(t, fakeBin, "go", `#!/bin/sh
if [ "$1" = "version" ]; then
  echo "go version go1.26.12 linux/amd64"
  exit 0
fi
exit 0
`)

	outputDir := filepath.Join(tmpDir, "output")
	shellBody := fmt.Sprintf(`
remote_alpha_deploy_es_binaries_stage_make_local_upload_tree() {
  local upload_dir=$1
  mkdir -p "$upload_dir/scripts/internal" "$upload_dir/payload"
  cp "${REPO_ROOT}/scripts/internal/remote_alpha_deploy_es_binaries.sh" "$upload_dir/scripts/internal/remote_alpha_deploy_es_binaries.sh"
  printf 'es\n' > "$upload_dir/payload/es"
  chmod 0755 "$upload_dir/payload/es"
  printf 'runtime\n' > "$upload_dir/payload/es-runtime-support"
  chmod 0755 "$upload_dir/payload/es-runtime-support"
  printf 'esconfigcheck\n' > "$upload_dir/payload/esconfigcheck"
  chmod 0755 "$upload_dir/payload/esconfigcheck"
  printf 'agsconfigcheck\n' > "$upload_dir/payload/agsconfigcheck"
  chmod 0755 "$upload_dir/payload/agsconfigcheck"
  printf 'egsconfigcheck\n' > "$upload_dir/payload/egsconfigcheck"
  chmod 0755 "$upload_dir/payload/egsconfigcheck"
  printf '{}\n' > "$upload_dir/payload/build-provenance.json"
}
remote_alpha_deploy_es_binaries_stage_main --ssh-target fake-target --run-id missing-upload-source --output-dir %q
`, outputDir)
	output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(fakeBin), shellBody)
	if err == nil {
		t.Fatalf("expected missing upload source failure\noutput=%q", output)
	}
	if strings.Contains(string(output), "cannot stat") {
		t.Fatalf("expected structured wrapper error, got raw install failure: %q", output)
	}
	if _, err := os.Stat(sshLogPath); !os.IsNotExist(err) {
		t.Fatalf("ssh should not run when the local upload tree is invalid: %v", err)
	}
	if _, err := os.Stat(scpLogPath); !os.IsNotExist(err) {
		t.Fatalf("scp should not run when the local upload tree is invalid: %v", err)
	}

	provenance := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
	if got := provenance["wrapper_tooling_error"]; got != true {
		t.Fatalf("expected wrapper_tooling_error=true, got %v", got)
	}
	if got := provenance["failure_classification"]; got != "wrapper_tooling_error" {
		t.Fatalf("expected failure_classification=wrapper_tooling_error, got %v", got)
	}
	if got := provenance["staging_occurred"]; got != false {
		t.Fatalf("expected staging_occurred=false, got %v", got)
	}
	if got := provenance["checker_ran"]; got != false {
		t.Fatalf("expected checker_ran=false, got %v", got)
	}
	if got := provenance["apply_ran"]; got != false {
		t.Fatalf("expected apply_ran=false, got %v", got)
	}
}

func TestRemoteAlphaESBinaryDeploymentStageInstallFailureRecordsCleanupAndSkipsApply(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
	applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
	writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, goodESBinaryDeploymentStageCheckOnlyReport())
	writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)

	h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
	outputDir := filepath.Join(tmpDir, "output")

	shellBody := fmt.Sprintf(`
remote_alpha_deploy_es_binaries_stage_make_local_payload_tree() {
  local payload_dir=$1
`+esBinaryStageFakeScripts+`  mkdir -p "$payload_dir"
  printf 'es\n' > "$payload_dir/es"
  chmod 0755 "$payload_dir/es"
  printf 'runtime\n' > "$payload_dir/es-runtime-support"
  chmod 0755 "$payload_dir/es-runtime-support"
  printf 'esconfigcheck\n' > "$payload_dir/esconfigcheck"
  chmod 0755 "$payload_dir/esconfigcheck"
  printf 'agsconfigcheck\n' > "$payload_dir/agsconfigcheck"
  chmod 0755 "$payload_dir/agsconfigcheck"
  printf 'egsconfigcheck\n' > "$payload_dir/egsconfigcheck"
  chmod 0755 "$payload_dir/egsconfigcheck"
  printf '{}\n' > "$payload_dir/build-provenance.json"
}
remote_alpha_deploy_es_binaries_stage_main --ssh-target ds@m75q-test --run-id install-failure --output-dir %q
`, outputDir)
	output, err := runSourcedESBinaryDeploymentHelper(t, h.env(
		"FAKE_REMOTE_INSTALL_FAIL_ON=/scripts/remote_alpha_deploy_es_binaries.sh",
	), shellBody)
	if err == nil {
		t.Fatalf("expected staged install failure\noutput=%q", output)
	}

	provenance := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
	if got := provenance["wrapper_tooling_error"]; got != true {
		t.Fatalf("expected wrapper_tooling_error=true, got %v", got)
	}
	if got := provenance["failure_classification"]; got != "wrapper_tooling_error" {
		t.Fatalf("expected failure_classification=wrapper_tooling_error, got %v", got)
	}
	if got := provenance["remote_cleanup_completed"]; got != true {
		t.Fatalf("expected remote_cleanup_completed=true, got %v", got)
	}
	if got := provenance["transient_staging_removed"]; got != true {
		t.Fatalf("expected transient_staging_removed=true, got %v", got)
	}
	if got := provenance["apply_ran"]; got != false {
		t.Fatalf("expected apply_ran=false, got %v", got)
	}
	if got := provenance["checker_ran"]; got != false {
		t.Fatalf("expected checker_ran=false, got %v", got)
	}

	if helperLog := strings.TrimSpace(readIfExists(h.helperLogPath)); helperLog != "<missing>" && helperLog != "" {
		t.Fatalf("helper should not run after staged install failure, got %q", helperLog)
	}

	remoteUploadRoot := fakeRemotePath(h.remoteRoot, "/tmp/execution-substrate-es-binary-deployment-upload-install-failure")
	if _, err := os.Stat(remoteUploadRoot); !os.IsNotExist(err) {
		t.Fatalf("upload root should be removed after install failure cleanup: %v", err)
	}
	remoteStageRoot := fakeRemotePath(h.remoteRoot, remoteAlphaESBinaryDeploymentStageDefaultStagingRoot+"/install-failure")
	if _, err := os.Stat(remoteStageRoot); !os.IsNotExist(err) {
		t.Fatalf("staging root should be removed after install failure cleanup: %v", err)
	}
}

// The apply summary root writes is one the SSH user can fetch: by default
// es-binary-deployment-summary.json in the run's artifact folder, which the
// SSH user made 0700 (box run 58: the old default, in
// /var/tmp/execution-substrate-remote-alpha, sat in a 0750 folder whose
// group the SSH user is not in, and the run needed --remote-summary-path to
// fetch it).
// --remote-summary-path still names another file. When the summary cannot
// be fetched, the wrapper asks the host whether apply wrote it. If it did,
// or the host cannot tell, the cleanup keeps the artifact folder that may
// hold it, its only copy with the backup path and rollback notes, and the
// operator is told where it is; if apply wrote none, the operator is told
// that, and the folder goes. The staging and upload folders go as always.
func TestRemoteAlphaESBinaryDeploymentStageApplyFetchesTheSummaryRootWrote(t *testing.T) {
	t.Parallel()
	const artifactRoot = "/tmp/execution-substrate-es-binary-deployment-artifacts-apply-run"
	const defaultSummary = artifactRoot + "/es-binary-deployment-summary.json"
	const namedSummary = "/var/tmp/execution-substrate-remote-alpha/named-summary.json"
	const present = "present"
	const absent = "absent"
	const unknown = "unknown"
	for _, tc := range []struct {
		name string
		args string
		// unfetched is what the host shows when the fetch fails: present,
		// absent (apply wrote no summary) or unknown (the host does not
		// answer); empty when the fetch works.
		unfetched    string
		summary      string
		keptArtifact bool
	}{
		{name: "default summary path", summary: defaultSummary},
		{name: "named summary path", args: "--remote-summary-path " + namedSummary, summary: namedSummary},
		{name: "default summary path, fetch fails", unfetched: present, summary: defaultSummary, keptArtifact: true},
		{name: "named summary path, fetch fails", args: "--remote-summary-path " + namedSummary, unfetched: present, summary: namedSummary},
		{name: "default summary path, apply wrote none", unfetched: absent, summary: defaultSummary},
		{name: "default summary path, fetch fails, host does not answer", unfetched: unknown, summary: defaultSummary, keptArtifact: true},
		{name: "named summary path, fetch fails, host does not answer", args: "--remote-summary-path " + namedSummary, unfetched: unknown, summary: namedSummary},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, goodESBinaryDeploymentStageCheckOnlyReport())
			if tc.unfetched != absent {
				writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			}
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			outputDir := filepath.Join(tmpDir, "output")
			var extraEnv []string
			switch tc.unfetched {
			case present:
				extraEnv = append(extraEnv, "FAKE_SCP_FETCH_FAIL_ON="+filepath.Base(tc.summary))
			case absent:
				// The stand-in apply writes no summary without its template,
				// and fails, as apply does when it stops before writing one.
				extraEnv = append(extraEnv, "FAKE_REMOTE_APPLY_EXIT=1")
			case unknown:
				extraEnv = append(extraEnv, "FAKE_SCP_FETCH_FAIL_ON="+filepath.Base(tc.summary), `FAKE_SSH_FAIL_ON_SCRIPT=folder=$(dirname -- "${path}")`)
			}
			output, err := runSourcedESBinaryDeploymentHelper(t, h.env(extraEnv...), fmt.Sprintf(`
remote_alpha_deploy_es_binaries_stage_make_local_payload_tree() {
  local payload_dir=$1
`+esBinaryStageFakeScripts+`  mkdir -p "$payload_dir"
  for name in es es-runtime-support esconfigcheck agsconfigcheck egsconfigcheck; do
    printf '%%s\n' "$name" > "$payload_dir/$name"
    chmod 0755 "$payload_dir/$name"
  done
  printf '{}\n' > "$payload_dir/build-provenance.json"
}
remote_alpha_deploy_es_binaries_stage_main --ssh-target ds@m75q-test --run-id apply-run --apply --output-dir %q %s
`, outputDir, tc.args))
			if (err != nil) != (tc.unfetched != "") {
				t.Fatalf("stage apply returned %v, want a failure only when the fetch fails\n%s\nscp=%s", err, output, readIfExists(h.scpLogPath))
			}
			if helperLog := readIfExists(h.helperLogPath); !strings.Contains(helperLog, "apply\t"+tc.summary+"\n") {
				t.Fatalf("root's apply did not write its summary to %s: %q", tc.summary, helperLog)
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			if record["apply_ran"] != true {
				t.Fatalf("the staging record says apply did not run: %v", record)
			}
			localSummary := filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageApplySummaryArtifactName)
			remoteSummary := fakeRemotePath(h.remoteRoot, tc.summary)
			blocker, _ := record["sudo_or_preflight_blocker"].(string)
			var wantBlocker, wantMessage string
			switch tc.unfetched {
			case "":
				if got, want := readIfExists(localSummary), readIfExists(applySummaryPath); got != want {
					t.Fatalf("the fetched summary is %q, want root's %q", got, want)
				}
			case present:
				wantBlocker = "could not fetch remote ES binary deployment apply summary " + tc.summary + "; it stays on the host"
				wantMessage = "remote alpha ES binary deployment: could not fetch the apply summary; it stays on the host at " + tc.summary + ": copy it from there\n"
			case absent:
				wantBlocker = "remote ES binary deployment apply wrote no summary at " + tc.summary
				wantMessage = "remote alpha ES binary deployment: apply wrote no summary at " + tc.summary + "; read apply's error output above\n"
			case unknown:
				wantBlocker = "could not fetch remote ES binary deployment apply summary " + tc.summary + "; if apply wrote it, it stays on the host"
				wantMessage = "remote alpha ES binary deployment: could not fetch the apply summary or see whether apply wrote it; if it did, it stays on the host at " + tc.summary + ": look there\n"
			}
			if tc.unfetched != "" {
				if record["failure_classification"] != "wrapper_tooling_error" || blocker != wantBlocker {
					t.Fatalf("the staging record's blocker is %q (%v), want %q", blocker, record["failure_classification"], wantBlocker)
				}
				if !strings.Contains(string(output), wantMessage) {
					t.Fatalf("the operator is not told %q:\n%s", wantMessage, output)
				}
				wantOnHost := readIfExists(applySummaryPath)
				if got := readIfExists(remoteSummary); tc.keptArtifact || tc.summary == namedSummary {
					if got != wantOnHost {
						t.Fatalf("the summary on the host is %q, want %q", got, wantOnHost)
					}
				}
			}
			if record["transient_staging_removed"] != !tc.keptArtifact {
				t.Fatalf("transient_staging_removed is %v with the artifact folder kept=%v", record["transient_staging_removed"], tc.keptArtifact)
			}
			if _, err := os.Stat(fakeRemotePath(h.remoteRoot, artifactRoot)); (err == nil) != tc.keptArtifact {
				t.Fatalf("artifact folder kept is %v (stat: %v), want %v", err == nil, err, tc.keptArtifact)
			}
			for _, gone := range []string{
				"/tmp/execution-substrate-es-binary-deployment-upload-apply-run",
				remoteAlphaESBinaryDeploymentStageDefaultStagingRoot + "/apply-run",
			} {
				if _, err := os.Stat(fakeRemotePath(h.remoteRoot, gone)); !os.IsNotExist(err) {
					t.Fatalf("%s is still on the host: %v", gone, err)
				}
			}
		})
	}
}

// The interactive cleanup (--interactive-sudo) removes the upload folder and
// keeps the artifact folder while it holds an apply summary that could not
// be fetched, as the noninteractive cleanup does, and records it the same
// way.
func TestRemoteAlphaESBinaryDeploymentStageInteractiveCleanupKeepsAnUnfetchedSummary(t *testing.T) {
	t.Parallel()
	const uploadRoot = "/tmp/execution-substrate-es-binary-deployment-upload-cleanup-run"
	const artifactRoot = "/tmp/execution-substrate-es-binary-deployment-artifacts-cleanup-run"
	for _, keep := range []bool{false, true} {
		keep := keep
		t.Run(fmt.Sprintf("summary kept %v", keep), func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, filepath.Join(tmpDir, "unused-check.json"), filepath.Join(tmpDir, "unused-summary.json"))
			for _, root := range []string{uploadRoot, artifactRoot} {
				if err := os.MkdirAll(fakeRemotePath(h.remoteRoot, root), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			summary := fakeRemotePath(h.remoteRoot, artifactRoot+"/es-binary-deployment-summary.json")
			if err := os.WriteFile(summary, []byte("{}\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			output, err := runSourcedESBinaryDeploymentHelper(t, h.env(), fmt.Sprintf(`
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_BIN=ssh
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET=ds@m75q-test
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_UPLOAD_ROOT=%s
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_ARTIFACT_ROOT=%s
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE=interactive
REMOTE_ALPHA_DEPLOY_ES_BINARIES_KEEP_REMOTE_ARTIFACT_ROOT=%v
remote_alpha_deploy_es_binaries_stage_visible_cleanup_if_needed
printf 'cleanup completed=%%s staging removed=%%s\n' "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_REMOTE_CLEANUP_COMPLETED}" "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_TRANSIENT_STAGING_REMOVED}"
`, uploadRoot, artifactRoot, keep))
			if err != nil {
				t.Fatalf("the interactive cleanup failed: %v\n%s", err, output)
			}
			if _, err := os.Stat(fakeRemotePath(h.remoteRoot, uploadRoot)); !os.IsNotExist(err) {
				t.Fatalf("the upload folder is still there: %v", err)
			}
			if _, err := os.Stat(summary); (err == nil) != keep {
				t.Fatalf("the summary kept is %v (stat: %v), want %v", err == nil, err, keep)
			}
			want := fmt.Sprintf("cleanup completed=true staging removed=%v\n", !keep)
			if string(output) != want {
				t.Fatalf("the cleanup recorded %q, want %q", output, want)
			}
		})
	}
}

// When an interactive run (--interactive-sudo) ends early, the exit cleanup
// removes the upload and artifact folders and records that it did, but not
// that root's staging folder is gone: only the interactive batch can remove
// that one. When the host does not answer, it records no cleanup.
func TestRemoteAlphaESBinaryDeploymentStageInteractiveExitCleanupIsRecorded(t *testing.T) {
	t.Parallel()
	const uploadRoot = "/tmp/execution-substrate-es-binary-deployment-upload-exit-run"
	const artifactRoot = "/tmp/execution-substrate-es-binary-deployment-artifacts-exit-run"
	for _, reachable := range []bool{true, false} {
		reachable := reachable
		t.Run(fmt.Sprintf("host answers %v", reachable), func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, filepath.Join(tmpDir, "unused-check.json"), filepath.Join(tmpDir, "unused-summary.json"))
			for _, root := range []string{uploadRoot, artifactRoot} {
				if err := os.MkdirAll(fakeRemotePath(h.remoteRoot, root), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			var extraEnv []string
			if !reachable {
				extraEnv = append(extraEnv, `FAKE_SSH_FAIL_ON_SCRIPT=rm -rf -- "${upload_root}" || true`)
			}
			output, err := runSourcedESBinaryDeploymentHelper(t, h.env(extraEnv...), fmt.Sprintf(`
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_BIN=ssh
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET=ds@m75q-test
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_UPLOAD_ROOT=%s
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_ARTIFACT_ROOT=%s
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE=interactive
remote_alpha_deploy_es_binaries_stage_finalize_on_exit
printf 'cleanup completed=%%s staging removed=%%s\n' "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_REMOTE_CLEANUP_COMPLETED}" "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_TRANSIENT_STAGING_REMOVED}"
`, uploadRoot, artifactRoot))
			if err != nil {
				t.Fatalf("the exit cleanup failed: %v\n%s", err, output)
			}
			for _, root := range []string{uploadRoot, artifactRoot} {
				if _, err := os.Stat(fakeRemotePath(h.remoteRoot, root)); os.IsNotExist(err) != reachable {
					t.Fatalf("%s removed is %v (stat: %v), want %v", root, os.IsNotExist(err), err, reachable)
				}
			}
			if want := fmt.Sprintf("cleanup completed=%v staging removed=false\n", reachable); string(output) != want {
				t.Fatalf("the exit cleanup recorded %q, want %q", output, want)
			}
		})
	}
}

// An interactive check that finds a blocker, or an interactive apply that
// fails, exits 1 on the host. The run still fetches the report or the
// summary and records what ran before it fails, as a noninteractive one
// does.
func TestRemoteAlphaESBinaryDeploymentStageInteractiveFailureIsFetchedAndRecorded(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, classification, exit string
		record                     map[string]any
	}{
		{"check finds a blocker", "blocker", "FAKE_REMOTE_CHECK_ONLY_EXIT=1", map[string]any{
			"staging_occurred": true, "checker_ran": true, "checker_exit_code": float64(1), "apply_ran": false,
			"wrapper_tooling_error": false, "remote_cleanup_completed": true, "transient_staging_removed": false,
		}},
		{"apply fails", "warning", "FAKE_REMOTE_APPLY_EXIT=1", map[string]any{
			"staging_occurred": true, "checker_ran": true, "checker_exit_code": float64(0), "apply_ran": true, "apply_exit_code": float64(1),
			"wrapper_tooling_error": false, "remote_cleanup_completed": true, "transient_staging_removed": true,
		}},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			report := goodESBinaryDeploymentStageCheckOnlyReport()
			report["overall_classification"] = tc.classification
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, report)
			writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			outputDir := filepath.Join(tmpDir, "output")
			output, err := runSourcedESBinaryDeploymentHelper(t, h.env(tc.exit), interactiveESBinaryDeploymentStageShell("interactive-failure", outputDir))
			if err == nil {
				t.Fatalf("the interactive stage apply passed\n%s", output)
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			for field, want := range tc.record {
				if record[field] != want {
					t.Errorf("the staging record says %s=%v, want %v", field, record[field], want)
				}
			}
			applied := tc.record["apply_ran"] == true
			if helperLog := readIfExists(h.helperLogPath); strings.Contains(helperLog, "apply\t") != applied {
				t.Errorf("root's helper ran %q, want an apply: %v", helperLog, applied)
			}
			if got, want := readIfExists(filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageCheckOnlyArtifactName)), readIfExists(checkOnlyReportPath); got != want {
				t.Errorf("the fetched check report is %q, want the host's %q", got, want)
			}
			wantSummary := "<missing>"
			if applied {
				wantSummary = readIfExists(applySummaryPath)
			}
			if got := readIfExists(filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageApplySummaryArtifactName)); got != wantSummary {
				t.Errorf("the fetched summary is %q, want %q", got, wantSummary)
			}
			if t.Failed() {
				t.Logf("output:\n%s", output)
			}
		})
	}
}

// An interactive batch asks for the password, stages and runs root's helper
// in one go, and can stop at each step. The staging record says only what
// ran: files were staged once all of them were, the check ran once it left a
// report, and apply ran unless the host shows that it never started. A
// refused password is sudo_unavailable; every other early stop is a wrapper
// tooling error that names the batch's exit status, which is no exit code of
// the helper.
func TestRemoteAlphaESBinaryDeploymentStageInteractiveEarlyStopRecordsOnlyWhatRan(t *testing.T) {
	t.Parallel()
	const summary = "/tmp/execution-substrate-es-binary-deployment-artifacts-early-stop/es-binary-deployment-summary.json"
	const checked, applied = "check_only\t\n", "check_only\t\napply\t" + summary + "\n"
	const applyBatch, question = "--apply --summary-path", `folder=$(dirname -- "${path}")`
	for _, tc := range []struct {
		name, option string
		emptyReport  bool
		noSummary    bool
		env          []string
		helper       string
		staged       bool
		// checkExit and applyExit are nil where the helper did not run.
		checkExit, applyExit any
		sudoUnavailable      bool
		detail               string
	}{
		{name: "sudo refuses the check batch", env: []string{"FAKE_REMOTE_SUDO_PREFLIGHT_EXIT=1"},
			helper: "<missing>", sudoUnavailable: true,
			detail: "interactive sudo was refused for root-owned staged ES binary deployment execution"},
		{name: "the host does not answer the check batch", env: []string{"FAKE_SSH_FAIL_ON_SCRIPT=--check-only"},
			helper: "<missing>",
			detail: "could not fetch remote staged ES binary deployment helper ownership evidence; the interactive check batch ended with exit status 255"},
		{name: "staging stops half way", env: []string{"FAKE_REMOTE_INSTALL_FAIL_ON=payload/es"},
			helper: "<missing>",
			detail: "could not fetch remote staged ES binary deployment helper ownership evidence; the interactive check batch ended with exit status 88"},
		{name: "staging stops half way and staging is to be kept", option: "--keep-staging-on-failure", env: []string{"FAKE_REMOTE_INSTALL_FAIL_ON=payload/es"},
			helper: "<missing>",
			detail: "could not fetch remote staged ES binary deployment helper ownership evidence; the interactive check batch ended with exit status 88"},
		{name: "the check leaves an empty report", emptyReport: true, env: []string{"FAKE_REMOTE_CHECK_ONLY_EXIT=126"},
			helper: checked, staged: true,
			detail: "staged ES binary deployment helper left an empty check-only report; the interactive check batch ended with exit status 126"},
		{name: "the report cannot be fetched", env: []string{"FAKE_SCP_FETCH_FAIL_ON=es-binary-deployment-check-only.json"},
			helper: checked, staged: true, checkExit: float64(0),
			detail: "staged ES binary deployment helper did not produce fetchable check-only JSON output; the interactive check batch ended with exit status 0"},
		{name: "the host stops answering before the report is fetched", env: []string{"FAKE_SCP_FETCH_FAIL_ON=es-binary-deployment-check-only.json", "FAKE_SSH_FAIL_ON_SCRIPT=" + question},
			helper: checked, staged: true,
			detail: "staged ES binary deployment helper did not produce fetchable check-only JSON output; the interactive check batch ended with exit status 0"},
		{name: "sudo refuses the apply batch", env: []string{"FAKE_REMOTE_FAIL_ONLY_AFTER_CHECK=1", "FAKE_REMOTE_SUDO_PREFLIGHT_EXIT=1"},
			helper: checked, staged: true, checkExit: float64(0), sudoUnavailable: true,
			detail: "interactive sudo was refused before ES binary deployment apply started"},
		{name: "the host does not answer the apply batch", env: []string{"FAKE_SSH_FAIL_ON_SCRIPT=" + applyBatch},
			helper: checked, staged: true, checkExit: float64(0),
			detail: "the interactive apply batch ended with exit status 255 before ES binary deployment apply started"},
		{name: "staging for apply stops half way", env: []string{"FAKE_REMOTE_FAIL_ONLY_AFTER_CHECK=1", "FAKE_REMOTE_INSTALL_FAIL_ON=payload/es"},
			helper: checked, staged: true, checkExit: float64(0),
			detail: "the interactive apply batch ended with exit status 88 before ES binary deployment apply started"},
		{name: "the host stops answering at the apply batch", env: []string{"FAKE_SSH_FAIL_ON_SCRIPT=" + applyBatch + "\n" + question},
			helper: checked, staged: true, checkExit: float64(0), applyExit: float64(255),
			detail: "could not fetch remote ES binary deployment apply summary " + summary + "; if apply wrote it, it stays on the host"},
		{name: "the connection ends during apply", env: []string{"FAKE_REMOTE_APPLY_EXIT=255"},
			helper: applied, staged: true, checkExit: float64(0), applyExit: float64(255)},
		{name: "apply stops before it writes its summary", noSummary: true, env: []string{"FAKE_REMOTE_APPLY_EXIT=1"},
			helper: applied, staged: true, checkExit: float64(0), applyExit: float64(1),
			detail: "remote ES binary deployment apply wrote no summary at " + summary},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, goodESBinaryDeploymentStageCheckOnlyReport())
			if tc.emptyReport {
				if err := os.Truncate(checkOnlyReportPath, 0); err != nil {
					t.Fatal(err)
				}
			}
			if !tc.noSummary {
				writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			}
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			outputDir := filepath.Join(tmpDir, "output")
			output, err := runSourcedESBinaryDeploymentHelper(t, h.env(tc.env...), interactiveESBinaryDeploymentStageShell("early-stop", outputDir, tc.option))
			if err == nil {
				t.Fatalf("the interactive stage apply passed\n%s", output)
			}
			if got := readIfExists(h.helperLogPath); got != tc.helper {
				t.Fatalf("root's helper ran %q, want %q\n%s", got, tc.helper, output)
			}
			want := map[string]any{
				"staging_occurred": tc.staged, "staging_retained_for_diagnostics": false,
				"checker_ran": tc.checkExit != nil, "checker_exit_code": tc.checkExit,
				"apply_ran": tc.applyExit != nil, "apply_exit_code": tc.applyExit,
				"sudo_unavailable": tc.sudoUnavailable, "wrapper_tooling_error": tc.detail != "" && !tc.sudoUnavailable,
				"failure_classification": nil, "sudo_or_preflight_blocker": nil,
				"remote_cleanup_completed": tc.option == "",
			}
			if tc.detail != "" {
				want["failure_classification"], want["sudo_or_preflight_blocker"] = "wrapper_tooling_error", tc.detail
			}
			if tc.sudoUnavailable {
				want["failure_classification"] = "sudo_unavailable"
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			for field, value := range want {
				if got, ok := record[field]; !ok || got != value {
					t.Errorf("the staging record says %s=%v, want %v", field, got, value)
				}
			}
			// The operator hears that nothing was deployed exactly when the
			// apply batch ended before apply started.
			if got, want := strings.Contains(string(output), "apply started; nothing was deployed\n"), strings.HasSuffix(tc.detail, "apply started"); got != want {
				t.Errorf("the run says that nothing was deployed: %v, want %v", got, want)
			}
			if _, err := os.Stat(fakeRemotePath(h.remoteRoot, remoteAlphaESBinaryDeploymentStageDefaultStagingRoot+"/early-stop")); !os.IsNotExist(err) {
				t.Errorf("the batch left its staging folder on the host: %v", err)
			}
			if t.Failed() {
				t.Logf("output:\n%s", output)
			}
		})
	}
}

// --keep-staging-on-failure keeps the staging folder of a run that does not
// ask for the password, and its record says so.
func TestRemoteAlphaESBinaryDeploymentStageKeptStagingIsRecorded(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	h := setupFakeRemoteESBinaryDeploymentStageHarness(t, filepath.Join(tmpDir, "no-report.json"), filepath.Join(tmpDir, "no-summary.json"))
	outputDir := filepath.Join(tmpDir, "output")
	shell := strings.Replace(interactiveESBinaryDeploymentStageShell("kept-staging", outputDir), "--interactive-sudo", "--keep-staging-on-failure", 1)
	output, err := runSourcedESBinaryDeploymentHelper(t, h.env("FAKE_REMOTE_INSTALL_FAIL_ON=payload/es"), shell)
	if err == nil {
		t.Fatalf("the stage apply passed\n%s", output)
	}
	record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
	if record["staging_retained_for_diagnostics"] != true || record["transient_staging_removed"] != false || record["wrapper_tooling_error"] != true {
		t.Errorf("the staging record does not say that a tooling error kept the staging folder: %v", record)
	}
	if _, err := os.Stat(fakeRemotePath(h.remoteRoot, remoteAlphaESBinaryDeploymentStageDefaultStagingRoot+"/kept-staging")); err != nil {
		t.Errorf("the staging folder is not on the host: %v\n%s", err, output)
	}
}

// interactiveESBinaryDeploymentStageShell runs the whole --interactive-sudo
// stage apply with small payload files and any further options. Only its tty
// is not the harness's: the batches that need one go through the plain batch
// transport instead.
func interactiveESBinaryDeploymentStageShell(runID string, outputDir string, options ...string) string {
	return fmt.Sprintf(`
remote_alpha_deploy_es_binaries_stage_make_local_payload_tree() {
  local payload_dir=$1
`+esBinaryStageFakeScripts+`  mkdir -p "$payload_dir"
  for name in es es-runtime-support esconfigcheck agsconfigcheck egsconfigcheck; do
    printf '%%s\n' "$name" > "$payload_dir/$name"
    chmod 0755 "$payload_dir/$name"
  done
  printf '{}\n' > "$payload_dir/build-provenance.json"
}
remote_alpha_deploy_es_binaries_stage_run_remote_batch_with_tty() {
  local script=$1
  shift
  remote_alpha_deploy_es_binaries_stage_run_remote_batch "${script}" "$@"
}
remote_alpha_deploy_es_binaries_stage_main --ssh-target ds@m75q-test --run-id %q --apply --interactive-sudo --output-dir %q %s
`, runID, outputDir, strings.Join(options, " "))
}

// The whole --interactive-sudo stage apply. Root's apply gets the default
// summary path in the artifact folder; on a failed fetch of a summary that
// is on the host the folder stays and the record says so, otherwise the
// folder goes.
func TestRemoteAlphaESBinaryDeploymentStageInteractiveApplyFetchesTheSummaryRootWrote(t *testing.T) {
	t.Parallel()
	const artifactRoot = "/tmp/execution-substrate-es-binary-deployment-artifacts-interactive-run"
	const defaultSummary = artifactRoot + "/es-binary-deployment-summary.json"
	for _, fetchFails := range []bool{false, true} {
		fetchFails := fetchFails
		t.Run(fmt.Sprintf("fetch fails %v", fetchFails), func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, goodESBinaryDeploymentStageCheckOnlyReport())
			writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			outputDir := filepath.Join(tmpDir, "output")
			var extraEnv []string
			if fetchFails {
				extraEnv = append(extraEnv, "FAKE_SCP_FETCH_FAIL_ON="+filepath.Base(defaultSummary))
			}
			output, err := runSourcedESBinaryDeploymentHelper(t, h.env(extraEnv...), interactiveESBinaryDeploymentStageShell("interactive-run", outputDir))
			if (err != nil) != fetchFails {
				t.Fatalf("interactive stage apply returned %v, want a failure only when the fetch fails\n%s", err, output)
			}
			if helperLog := readIfExists(h.helperLogPath); !strings.Contains(helperLog, "apply\t"+defaultSummary+"\n") {
				t.Fatalf("root's interactive apply did not write its summary to %s: %q\n%s", defaultSummary, helperLog, output)
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			if record["apply_ran"] != true || record["transient_staging_removed"] != !fetchFails {
				t.Fatalf("the staging record says apply_ran=%v transient_staging_removed=%v, want true and %v", record["apply_ran"], record["transient_staging_removed"], !fetchFails)
			}
			if record["remote_cleanup_completed"] != true {
				t.Fatalf("the staging record says remote_cleanup_completed=%v, want true", record["remote_cleanup_completed"])
			}
			if _, err := os.Stat(fakeRemotePath(h.remoteRoot, artifactRoot)); (err == nil) != fetchFails {
				t.Fatalf("artifact folder kept is %v (stat: %v), want %v", err == nil, err, fetchFails)
			}
			if fetchFails {
				if !strings.Contains(string(output), "could not fetch the apply summary; it stays on the host at "+defaultSummary+": copy it from there\n") {
					t.Fatalf("the operator is not told where the summary is:\n%s", output)
				}
			} else if got, want := readIfExists(filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageApplySummaryArtifactName)), readIfExists(applySummaryPath); got != want {
				t.Fatalf("the fetched summary is %q, want root's %q", got, want)
			}
			if _, err := os.Stat(fakeRemotePath(h.remoteRoot, "/tmp/execution-substrate-es-binary-deployment-upload-interactive-run")); !os.IsNotExist(err) {
				t.Fatalf("the upload folder is still on the host: %v", err)
			}
		})
	}
}

// What the wrapper asks the host after a failed fetch, as the SSH user: a
// regular file is present; nothing in a folder it can search is absent;
// anything else (a link, a folder, a folder it cannot search, that is not
// there or that is a file) is unknown: the wrapper answers absent only
// where it can see that nothing is there.
func TestRemoteAlphaESBinaryDeploymentStageAsksTheHostWhetherTheSummaryIsThere(t *testing.T) {
	t.Parallel()
	const folder = "/tmp/execution-substrate-es-binary-deployment-artifacts-state-run"
	const summary = folder + "/es-binary-deployment-summary.json"
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, folderOnHost, summaryOnHost string)
		want    string
	}{
		{"a regular file", func(t *testing.T, folderOnHost, summaryOnHost string) {
			if err := os.WriteFile(summaryOnHost, []byte("{}\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, "present"},
		{"nothing there", func(t *testing.T, folderOnHost, summaryOnHost string) {}, "absent"},
		{"a link to a regular file", func(t *testing.T, folderOnHost, summaryOnHost string) {
			target := filepath.Join(folderOnHost, "target")
			if err := os.WriteFile(target, []byte("{}\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, summaryOnHost); err != nil {
				t.Fatal(err)
			}
		}, "unknown"},
		{"a dangling link", func(t *testing.T, folderOnHost, summaryOnHost string) {
			if err := os.Symlink(filepath.Join(folderOnHost, "missing"), summaryOnHost); err != nil {
				t.Fatal(err)
			}
		}, "unknown"},
		{"a folder", func(t *testing.T, folderOnHost, summaryOnHost string) {
			if err := os.Mkdir(summaryOnHost, 0o700); err != nil {
				t.Fatal(err)
			}
		}, "unknown"},
		{"no folder", func(t *testing.T, folderOnHost, summaryOnHost string) {
			if err := os.Remove(folderOnHost); err != nil {
				t.Fatal(err)
			}
		}, "unknown"},
		{"a file where the folder should be", func(t *testing.T, folderOnHost, summaryOnHost string) {
			if err := os.Remove(folderOnHost); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(folderOnHost, []byte("#!/bin/sh\n"), 0o755); err != nil {
				t.Fatal(err)
			}
		}, "unknown"},
		{"a folder it cannot search", func(t *testing.T, folderOnHost, summaryOnHost string) {
			if os.Geteuid() == 0 {
				t.Skip("root searches any folder")
			}
			if err := os.Chmod(folderOnHost, 0o600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(folderOnHost, 0o700) })
		}, "unknown"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, filepath.Join(tmpDir, "unused-check.json"), filepath.Join(tmpDir, "unused-summary.json"))
			folderOnHost := fakeRemotePath(h.remoteRoot, folder)
			if err := os.MkdirAll(folderOnHost, 0o700); err != nil {
				t.Fatal(err)
			}
			tc.prepare(t, folderOnHost, fakeRemotePath(h.remoteRoot, summary))
			output, err := runSourcedESBinaryDeploymentHelper(t, h.env(), fmt.Sprintf(`
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_BIN=ssh
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET=ds@m75q-test
remote_alpha_deploy_es_binaries_stage_remote_file_state %s
`, summary))
			if err != nil || string(output) != tc.want+"\n" {
				t.Fatalf("the host's answer is %q (%v), want %q", output, err, tc.want)
			}
		})
	}
	t.Run("the host does not answer", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		h := setupFakeRemoteESBinaryDeploymentStageHarness(t, filepath.Join(tmpDir, "unused-check.json"), filepath.Join(tmpDir, "unused-summary.json"))
		if err := os.MkdirAll(fakeRemotePath(h.remoteRoot, folder), 0o700); err != nil {
			t.Fatal(err)
		}
		output, err := runSourcedESBinaryDeploymentHelper(t, h.env(`FAKE_SSH_FAIL_ON_SCRIPT=folder=$(dirname -- "${path}")`), fmt.Sprintf(`
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_BIN=ssh
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET=ds@m75q-test
remote_alpha_deploy_es_binaries_stage_remote_file_state %s
`, summary))
		if err != nil || string(output) != "unknown\n" {
			t.Fatalf("the answer of a host that does not answer is %q (%v), want unknown", output, err)
		}
	})
}
