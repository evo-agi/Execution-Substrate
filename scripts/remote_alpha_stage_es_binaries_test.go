package scripts_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const remoteAlphaESBinaryDeploymentStageDefaultStagingRoot = "/var/tmp/execution-substrate-remote-alpha/helper-staging"
const remoteAlphaESBinaryDeploymentStageCheckOnlyArtifactName = "es-binary-deployment-check-only.json"
const remoteAlphaESBinaryDeploymentStageApplySummaryArtifactName = "es-binary-deployment-apply-summary.json"
const remoteAlphaESBinaryDeploymentStageHelperStagingRecordName = "es-binary-deployment-helper-staging-record.json"

type fakeRemoteESBinaryDeploymentStageHarness struct {
	*fakeRemoteStageHarness
	uploadLogPath string
	goLogPath     string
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
		goLogPath:     filepath.Join(tmpDir, "go.log"),
	}

	writeExecutable(t, localBin, "go", fmt.Sprintf(`#!/bin/sh
printf 'go %%s\n' "$*" >> %q
if [ "$1" = "version" ]; then
  echo "go version go1.26.12 linux/amd64"
  exit 0
fi
exit 0
`, h.goLogPath))
	writeExecutable(t, localBin, "ssh", fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
target="$1"
shift
printf 'target=%%s args=%%s\n' "$target" "$*" >> %q
eval "set -- $*"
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
if [[ -n "${FAKE_SSH_FAIL_ON_SCRIPT:-}" && ( -z "${FAKE_REMOTE_FAIL_ONLY_AFTER_CHECK:-}" || -s %q ) ]] && grep -qF -- "${FAKE_SSH_FAIL_ON_SCRIPT}" "${script_path}"; then
  rm -f "${script_path}"
  echo "simulated ssh failure: connection closed" >&2
  exit "${FAKE_SSH_FAIL_STATUS:-255}"
fi
if [[ -n "${FAKE_SSH_REFUSE_SUDO_ON_SCRIPT:-}" ]] && grep -qF -- "${FAKE_SSH_REFUSE_SUDO_ON_SCRIPT}" "${script_path}"; then
  export FAKE_REMOTE_SUDO_REFUSE_ALL=1
fi
stdout_path="$(mktemp)"
stderr_path="$(mktemp)"
status=0
if ((${#mapped_args[@]} > 0)); then
  /bin/bash "${script_path}" "${mapped_args[@]}" >"${stdout_path}" 2>"${stderr_path}" || status=$?
else
  /bin/bash "${script_path}" >"${stdout_path}" 2>"${stderr_path}" || status=$?
fi
sed "s#${FAKE_REMOTE_ROOT}##g" "${stdout_path}"
sed "s#${FAKE_REMOTE_ROOT}##g" "${stderr_path}" >&2
rm -f "${script_path}"
rm -f "${stdout_path}" "${stderr_path}"
exit "${status}"
`, h.sshLogPath, h.helperLogPath))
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
  if [[ -n "${FAKE_SCP_FETCH_FAIL_ON:-}" ]] && grep -qF -- "${FAKE_SCP_FETCH_FAIL_ON}" <<<"${remote_path}"; then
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
  if [[ -n "${FAKE_SCP_UPLOAD_FAIL_ON:-}" && ( -z "${FAKE_REMOTE_FAIL_ONLY_AFTER_CHECK:-}" || -s %q ) ]] && grep -qF -- "${FAKE_SCP_UPLOAD_FAIL_ON}" <<<"${src} ${remote_path}"; then
    echo "simulated scp failure sending ${remote_path}" >&2
    exit 1
  fi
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
`, h.scpLogPath, h.helperLogPath, h.uploadLogPath, h.uploadLogPath))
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
if [[ "$src" == ./* ]]; then
  here="$(pwd -P)"
  host_root="$(cd -P -- "${FAKE_REMOTE_ROOT}" && pwd)"
  src="${FAKE_REMOTE_ROOT}${here#"${host_root}"}/${src#./}"
fi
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
if [[ -n "${FAKE_REMOTE_STAT_FAILS:-}" ]]; then
  exit 91
fi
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
    open_file = __import__("os").environ.get("FAKE_REMOTE_OPEN_FILE", "")
    line = line.replace("%%a", "777" if open_file and raw_path.endswith(open_file) else item["mode"])
    line = line.replace("%%n", display_path)
    print(line)
PY
`, h.metadataPath))
	// A batch that ends right before it starts root's helper: the first
	// removal of the permit fails.
	writeExecutable(t, remoteBin, "rmdir", fmt.Sprintf(`#!/usr/bin/env bash
if [[ -n "${FAKE_REMOTE_BATCH_ENDS_AT:-}" && "${*: -1}" == *"${FAKE_REMOTE_BATCH_ENDS_AT}" && ! -e %q ]]; then
  : >%q
  exit "${FAKE_REMOTE_BATCH_END_STATUS:-90}"
fi
exec /bin/rmdir "$@"
`, h.helperLogPath+".ended", h.helperLogPath+".ended"))
	writeExecutable(t, remoteBin, "sudo", fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
printf '%%s\n' "$*" >> %q

unmap_path() {
  local path=$1
  printf '%%s' "${path#"${FAKE_REMOTE_ROOT}"}"
}

open_dir="${FAKE_REMOTE_SUDO_OPEN_DIR:-}"
open_path=""
open_active="false"
if [[ -n "${open_dir}" ]]; then
  open_path="${FAKE_REMOTE_ROOT}${open_dir}"
  if [[ -e "${open_path}" && -d "${open_path}" ]]; then
    chmod 0700 "${open_path}"
    open_active="true"
  fi
fi
restore_open_dir() {
  if [[ "${open_active}" == "true" ]]; then
    chmod 0000 "${open_path}"
  fi
}
trap restore_open_dir EXIT

# Something that happens on the host while a batch runs: once, at the first
# call that holds the text FAKE_REMOTE_SUDO_HOOK_ON.
if [[ -n "${FAKE_REMOTE_SUDO_HOOK:-}" && "$*" == *"${FAKE_REMOTE_SUDO_HOOK_ON}"* && -e "${FAKE_REMOTE_SUDO_HOOK}" ]] &&
  [[ -z "${FAKE_REMOTE_FAIL_ONLY_AFTER_CHECK:-}" || -s %q ]]; then
  mv -- "${FAKE_REMOTE_SUDO_HOOK}" "${FAKE_REMOTE_SUDO_HOOK}.done"
  /bin/bash "${FAKE_REMOTE_SUDO_HOOK}.done"
fi

if [[ "${FAKE_REMOTE_SUDO_REFUSE_ALL:-}" == "1" ]]; then
  echo "sudo: a password is required" >&2
  exit 1
fi
if [[ -n "${FAKE_REMOTE_SUDO_REFUSE_ON:-}" && "$*" == *"${FAKE_REMOTE_SUDO_REFUSE_ON}"* ]]; then
  echo "sudo: a password is required" >&2
  exit 1
fi
if [[ -n "${FAKE_REMOTE_KILL_BATCH_BEFORE_HELPER:-}" && "${1:-}" == */scripts/remote_alpha_deploy_es_binaries.sh ]] &&
  [[ "${FAKE_REMOTE_KILL_BATCH_BEFORE_HELPER}" == "1" || "$*" == *"${FAKE_REMOTE_KILL_BATCH_BEFORE_HELPER}"* ]]; then
  kill -9 "$PPID"
  exit 1
fi

if [[ "${1:-}" == "-n" ]]; then
  shift
fi

if [[ "${1:-}" == "-v" ]]; then
  if [[ -n "${FAKE_REMOTE_FOLDER_AT:-}" && ( -z "${FAKE_REMOTE_FAIL_ONLY_AFTER_CHECK:-}" || -s %q ) ]]; then
    rm -rf -- "${FAKE_REMOTE_ROOT}${FAKE_REMOTE_FOLDER_AT}"
    mkdir -- "${FAKE_REMOTE_ROOT}${FAKE_REMOTE_FOLDER_AT}"
  fi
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
  started_permit=""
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
      --helper-started-permit)
        if (( i + 1 < ${#args[@]} )); then
          started_permit="${args[$((i + 1))]}"
        fi
        ;;
      esac
  done
  if [[ -n "${FAKE_REMOTE_SUDO_START_WARNING:-}" &&
    ( -z "${FAKE_REMOTE_SUDO_START_WARNING_ON:-}" || "$*" == *"${FAKE_REMOTE_SUDO_START_WARNING_ON}"* ) ]]; then
    printf '%%s\n' "${FAKE_REMOTE_SUDO_START_WARNING}" >&2
  fi
  if [[ -n "${started_permit}" && -z "${FAKE_REMOTE_SUDO_KEEP_START_PERMIT:-}" ]]; then
    rmdir -- "${started_permit}" || exit 1
  fi
  if [[ -n "${FAKE_REMOTE_WRAPPER_REMOVES_DIR:-}" && "$*" == *"${FAKE_REMOTE_WRAPPER_REMOVES_DIR_ON:-}"* ]]; then
    rm -rf -- "${FAKE_REMOTE_ROOT}${FAKE_REMOTE_WRAPPER_REMOVES_DIR}"
    if [[ -n "${FAKE_REMOTE_WRAPPER_MAKES_FILE:-}" ]]; then
      mkdir -- "${FAKE_REMOTE_ROOT}${FAKE_REMOTE_WRAPPER_REMOVES_DIR}"
      printf 'made later\n' > "${FAKE_REMOTE_ROOT}${FAKE_REMOTE_WRAPPER_REMOVES_DIR}/${FAKE_REMOTE_WRAPPER_MAKES_FILE}"
    fi
  fi

  if [[ "$check_only" == "true" ]]; then
    printf 'check_only\t%%s\n' "$(unmap_path "${summary_path}")" >> %q
    printf '%%s' "${FAKE_REMOTE_CHECK_STDERR:-}" >&2
    cat %q
    if [[ -n "${FAKE_REMOTE_CHECK_REMOVES:-}" ]]; then
      rm -f -- "${FAKE_REMOTE_ROOT}${FAKE_REMOTE_CHECK_REMOVES}"
    fi
    exit "${FAKE_REMOTE_CHECK_ONLY_EXIT:-0}"
  fi

  printf 'apply\t%%s\n' "$(unmap_path "${summary_path}")" >> %q
  printf '%%s' "${FAKE_REMOTE_APPLY_STDERR:-}" >&2
  if [[ -n "${FAKE_REMOTE_APPLY_WAITS_FOR:-}" ]]; then
    for ((i = 0; i < 1200; i++)); do
      if [[ -e "${FAKE_REMOTE_APPLY_WAITS_FOR}" ]]; then
        break
      fi
      sleep 0.1
    done
  fi
  if [[ -n "${summary_path}" && -f %q ]]; then
    mkdir -p "$(dirname "${summary_path}")"
    cp %q "${summary_path}"
    if [[ -z "${FAKE_REMOTE_APPLY_UNNAMED:-}" ]]; then
      printf '%%s\n' "$(unmap_path "${summary_path}")"
    fi
    printf '%%s' "${FAKE_REMOTE_APPLY_LAST_LINE:-}"
  fi
  exit "${FAKE_REMOTE_APPLY_EXIT:-0}"
fi

if [[ "${open_active}" == "true" ]]; then
  status=0
  "$@" || status=$?
  exit "${status}"
fi
exec "$@"
`, h.sudoLogPath, h.helperLogPath, h.helperLogPath, h.helperLogPath, h.helperLogPath, checkOnlyReportPath, h.helperLogPath, applySummaryPath, applySummaryPath))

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
// or the host cannot tell, or the connection broke while apply ran and it
// may still write it, the cleanup keeps the artifact folder that may
// hold it, its only copy with the backup path and rollback notes, and the
// operator is told where it is; if apply wrote none, the operator is told
// that, and the folder goes. The staging and upload folders go as always.
// An earlier run's summary never stays in the output folder as this run's.
func TestRemoteAlphaESBinaryDeploymentStageApplyFetchesTheSummaryRootWrote(t *testing.T) {
	t.Parallel()
	const artifactRoot = "/tmp/execution-substrate-es-binary-deployment-artifacts-apply-run"
	const defaultSummary = artifactRoot + "/es-binary-deployment-summary.json"
	const namedSummary = "/var/tmp/execution-substrate-remote-alpha/named-summary.json"
	const present = "present"
	const absent = "absent"
	const unknown = "unknown"
	const broken = "broken"
	for _, tc := range []struct {
		name string
		args string
		// unfetched is what the host shows when the fetch fails: present,
		// absent (apply wrote no summary), unknown (the host does not
		// answer) or broken (no summary yet, and the connection broke while
		// apply ran); empty when the fetch works.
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
		{name: "default summary path, connection breaks during apply", unfetched: broken, summary: defaultSummary, keptArtifact: true},
		{name: "named summary path, connection breaks during apply", args: "--remote-summary-path " + namedSummary, unfetched: broken, summary: namedSummary},
		{name: "named summary path, fetch fails, host does not answer", args: "--remote-summary-path " + namedSummary, unfetched: unknown, summary: namedSummary},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, goodESBinaryDeploymentStageCheckOnlyReport())
			if tc.unfetched != absent && tc.unfetched != broken {
				writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			}
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			outputDir := filepath.Join(tmpDir, "output")
			localSummary := filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageApplySummaryArtifactName)
			if err := os.MkdirAll(outputDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(localSummary, []byte("an earlier run's\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			var extraEnv []string
			switch tc.unfetched {
			case present:
				extraEnv = append(extraEnv, "FAKE_SCP_FETCH_FAIL_ON="+filepath.Base(tc.summary))
			case absent:
				// The stand-in apply writes no summary without its template,
				// and fails, as apply does when it stops before writing one.
				extraEnv = append(extraEnv, "FAKE_REMOTE_APPLY_EXIT=1")
			case broken:
				extraEnv = append(extraEnv, "FAKE_REMOTE_APPLY_EXIT=255")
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
			case unknown, broken:
				wantBlocker = "could not fetch remote ES binary deployment apply summary " + tc.summary + "; if apply wrote it, it stays on the host; a file there can be an earlier run's"
				wantMessage = "remote alpha ES binary deployment: could not fetch the apply summary or see whether apply wrote it; if it did, it stays on the host at " + tc.summary + ": look there; a file there can be an earlier run's\n"
			}
			if tc.unfetched != "" {
				if got := readIfExists(localSummary); got != "<missing>" {
					t.Fatalf("the output folder holds the apply summary %q, though this run's was not fetched", got)
				}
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
			wantStagingLeft := tc.unfetched == broken
			wantCleanup := !wantStagingLeft
			if record["remote_cleanup_completed"] != wantCleanup {
				t.Fatalf("remote_cleanup_completed is %v with the staging folder left=%v", record["remote_cleanup_completed"], wantStagingLeft)
			}
			wantTransient := !tc.keptArtifact && !wantStagingLeft
			if record["transient_staging_removed"] != wantTransient {
				t.Fatalf("transient_staging_removed is %v with artifact folder kept=%v staging folder left=%v",
					record["transient_staging_removed"], tc.keptArtifact, wantStagingLeft)
			}
			if _, err := os.Stat(fakeRemotePath(h.remoteRoot, artifactRoot)); (err == nil) != tc.keptArtifact {
				t.Fatalf("artifact folder kept is %v (stat: %v), want %v", err == nil, err, tc.keptArtifact)
			}
			stagingRoot := remoteAlphaESBinaryDeploymentStageDefaultStagingRoot + "/apply-run"
			if _, err := os.Stat(fakeRemotePath(h.remoteRoot, stagingRoot)); (err == nil) != wantStagingLeft {
				t.Fatalf("the staging folder is present %v (stat: %v), want %v", err == nil, err, wantStagingLeft)
			}
			for _, gone := range []string{
				"/tmp/execution-substrate-es-binary-deployment-upload-apply-run",
			} {
				if _, err := os.Stat(fakeRemotePath(h.remoteRoot, gone)); !os.IsNotExist(err) {
					t.Fatalf("%s is still on the host: %v", gone, err)
				}
			}
			wantLeftLine := "remote alpha ES binary deployment: cleanup left " + stagingRoot + " on ds@m75q-test because apply may still run\n"
			if got := strings.Count(string(output), wantLeftLine); (tc.unfetched == broken && got != 1) || (tc.unfetched != broken && got != 0) {
				t.Fatalf("the cleanup left line was said %d times, want one only after a broken apply:\n%s", got, output)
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
// that one. When the host does not answer, it records no cleanup and names
// the folders that may be left.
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
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, h.env(extraEnv...), fmt.Sprintf(`
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_BIN=ssh
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET=ds@m75q-test
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_UPLOAD_ROOT=%s
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_ARTIFACT_ROOT=%s
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE=interactive
remote_alpha_deploy_es_binaries_stage_finalize_on_exit
printf 'cleanup completed=%%s staging removed=%%s\n' "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_REMOTE_CLEANUP_COMPLETED}" "${REMOTE_ALPHA_DEPLOY_ES_BINARIES_TRANSIENT_STAGING_REMOVED}"
`, uploadRoot, artifactRoot))
			if err != nil {
				t.Fatalf("the exit cleanup failed: %v\n%s%s", err, stdout, stderr)
			}
			for _, root := range []string{uploadRoot, artifactRoot} {
				if _, err := os.Stat(fakeRemotePath(h.remoteRoot, root)); os.IsNotExist(err) != reachable {
					t.Fatalf("%s removed is %v (stat: %v), want %v", root, os.IsNotExist(err), err, reachable)
				}
			}
			if want := fmt.Sprintf("cleanup completed=%v staging removed=false\n", reachable); string(stdout) != want {
				t.Fatalf("the exit cleanup recorded %q, want %q", stdout, want)
			}
			wantStderr := ""
			if !reachable {
				wantStderr = "simulated ssh failure: connection closed\n" +
					"remote alpha ES binary deployment: cleanup could not run; these folders may be left on ds@m75q-test: " +
					uploadRoot + ", " + artifactRoot + "\n"
			}
			if string(stderr) != wantStderr {
				t.Fatalf("the exit cleanup said %q, want %q", stderr, wantStderr)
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
// in one go, and can stop at each step. The staging record says of the
// staging and of the check that they ran, that they did not, or null where
// the host does not show it. A passed batch ran both. After a failed one the
// files were staged once all of them were, and the check ran once it left a
// report that is not empty. Apply ran unless the host or a refused password
// shows that it never started: only then the operator hears that nothing was
// deployed. A refused password is sudo_unavailable; every other early stop is
// a wrapper tooling error that names the batch's exit status.
func TestRemoteAlphaESBinaryDeploymentStageInteractiveEarlyStopRecordsOnlyWhatRan(t *testing.T) {
	t.Parallel()
	const summary = "/tmp/execution-substrate-es-binary-deployment-artifacts-early-stop/es-binary-deployment-summary.json"
	const none, checked, applied = "<missing>", "check_only\t\n", "check_only\t\napply\t" + summary + "\n"
	const listing, report = "stage-stat.txt", "es-binary-deployment-check-only.json"
	// Text of the two batches and of every question the wrapper asks the host.
	const checkBatch, applyBatch, question = "--check-only", "--apply --summary-path", `folder=$(dirname -- "${path}")`
	// Text of the batch that makes the upload folder, before each upload.
	const uploadFolder = `mkdir -m 0700 -- "${upload_root}"`
	const (
		refusedCheck     = "interactive sudo was refused for root-owned staged ES binary deployment execution"
		refusedApply     = "interactive sudo was refused before ES binary deployment apply started"
		noCheck          = "the interactive check batch ended with exit status %d before the check-only helper started"
		noApply          = "the interactive apply batch ended with exit status %d before ES binary deployment apply started"
		noListing        = "could not fetch remote staged ES binary deployment helper ownership evidence; the interactive check batch ended with exit status %d"
		openTree         = "staged ES binary deployment helper tree failed root-owned or non-writable validation; the interactive check batch ended with exit status %d"
		noReport         = "staged ES binary deployment helper did not produce fetchable check-only JSON output; the interactive check batch ended with exit status %d"
		emptyReport      = "staged ES binary deployment helper left an empty check-only report; the interactive check batch ended with exit status %d"
		unlikeReport     = "the check-only helper ended with exit status %d, which does not fit the classification of its report, "
		noUploadFolder   = "could not prepare remote upload root for interactive ES binary deployment apply staging"
		noUpload         = "could not copy staged ES binary deployment helper tree for interactive apply"
		unfetchedSummary = "could not fetch remote ES binary deployment apply summary " + summary + "; it stays on the host"
		unseenSummary    = "could not fetch remote ES binary deployment apply summary " + summary + "; if apply wrote it, it stays on the host; a file there can be an earlier run's"
		unnamedSummary   = "remote ES binary deployment apply did not report that it wrote its summary; the file at " + summary + " on the host is incomplete or an earlier run's"
		noSummary        = "remote ES binary deployment apply wrote no summary at " + summary
	)
	const afterCheck = "FAKE_REMOTE_FAIL_ONLY_AFTER_CHECK=1"
	for _, tc := range []struct {
		name, option string
		env          []string
		// report is the check's: one that passes when not set, "blocker" or
		// "empty"; "no summary" and "empty summary" are a passing one before
		// an apply that leaves no summary or an empty one.
		report string
		// helper is what root ran. staged and check are true, false or nil.
		helper          string
		staged, check   any
		checkExit       any
		apply           bool
		applyExit       any
		sudoUnavailable bool
		// kept is whether the artifact folder stays on the host.
		kept   bool
		detail string
	}{
		{name: "sudo refuses the check batch", env: []string{"FAKE_REMOTE_SUDO_PREFLIGHT_EXIT=1"},
			helper: none, staged: false, check: false, sudoUnavailable: true, detail: refusedCheck},
		{name: "sudo refuses the check batch and the host stops answering", env: []string{"FAKE_REMOTE_SUDO_PREFLIGHT_EXIT=1", "FAKE_SSH_FAIL_ON_SCRIPT=" + question},
			helper: none, staged: false, check: false, sudoUnavailable: true, detail: refusedCheck},
		{name: "the host does not answer the check batch", env: []string{"FAKE_SSH_FAIL_ON_SCRIPT=" + checkBatch},
			helper: none, staged: nil, check: false, detail: fmt.Sprintf(noCheck, 255)},
		{name: "a signal ends ssh before the check", env: []string{"FAKE_SSH_FAIL_ON_SCRIPT=" + checkBatch, "FAKE_SSH_FAIL_STATUS=129"},
			helper: none, staged: nil, check: false, detail: fmt.Sprintf(noCheck, 129)},
		{name: "the host stops answering at the check batch", env: []string{"FAKE_SSH_FAIL_ON_SCRIPT=" + checkBatch + "\n" + question, "FAKE_SCP_FETCH_FAIL_ON=" + listing + "\n" + report},
			helper: none, staged: nil, check: nil, detail: fmt.Sprintf(noListing, 255)},
		{name: "staging stops half way", env: []string{"FAKE_REMOTE_INSTALL_FAIL_ON=payload/es"},
			helper: none, staged: false, check: false, detail: fmt.Sprintf(noCheck, 88)},
		{name: "staging stops half way and staging is to be kept", kept: true, option: "--keep-staging-on-failure", env: []string{"FAKE_REMOTE_INSTALL_FAIL_ON=payload/es"},
			helper: none, staged: false, check: false, detail: fmt.Sprintf(noCheck, 88)},
		{name: "the listing stops at its first file", env: []string{"FAKE_REMOTE_STAT_FAILS=1"},
			helper: none, staged: true, check: false, detail: fmt.Sprintf(noCheck, 91)},
		{name: "the batch ends right before the check", env: []string{"FAKE_REMOTE_BATCH_ENDS_AT=/check-permit"},
			helper: none, staged: true, check: false, detail: fmt.Sprintf(noCheck, 90)},
		{name: "the connection ends right before the check", env: []string{"FAKE_REMOTE_BATCH_ENDS_AT=/check-permit", "FAKE_REMOTE_BATCH_END_STATUS=255"},
			helper: none, staged: true, check: false, detail: fmt.Sprintf(noCheck, 255)},
		{name: "the check leaves no report file", env: []string{"FAKE_REMOTE_CHECK_ONLY_EXIT=1", "FAKE_REMOTE_CHECK_REMOVES=" + filepath.Dir(summary) + "/" + report},
			helper: checked, staged: true, check: nil, detail: fmt.Sprintf(noReport, 1)},
		{name: "the check leaves an empty report", report: "empty", env: []string{"FAKE_REMOTE_CHECK_ONLY_EXIT=126"},
			helper: checked, staged: true, check: nil, detail: fmt.Sprintf(emptyReport, 126)},
		{name: "an empty report cannot be fetched", report: "empty", env: []string{"FAKE_REMOTE_CHECK_ONLY_EXIT=126", "FAKE_SCP_FETCH_FAIL_ON=" + report},
			helper: checked, staged: true, check: nil, detail: fmt.Sprintf(noReport, 126)},
		{name: "the check passes with an empty report", report: "empty",
			helper: checked, staged: true, check: true, checkExit: 0.0, detail: fmt.Sprintf(emptyReport, 0)},
		{name: "the connection ends during the check", report: "empty", env: []string{"FAKE_REMOTE_CHECK_ONLY_EXIT=255"},
			helper: checked, staged: true, check: nil, detail: fmt.Sprintf(emptyReport, 255)},
		{name: "the connection ends after the check", env: []string{"FAKE_REMOTE_CHECK_ONLY_EXIT=255"},
			helper: checked, staged: true, check: true, checkExit: 255.0, detail: fmt.Sprintf(unlikeReport, 255) + "warning"},
		{name: "the check fails with a report that passes", env: []string{"FAKE_REMOTE_CHECK_ONLY_EXIT=1"},
			helper: checked, staged: true, check: true, checkExit: 1.0, detail: fmt.Sprintf(unlikeReport, 1) + "warning"},
		{name: "the check passes with a report of a blocker", report: "blocker",
			helper: checked, staged: true, check: true, checkExit: 0.0, detail: fmt.Sprintf(unlikeReport, 0) + "blocker"},
		{name: "the listing of a passed batch cannot be fetched", env: []string{"FAKE_SCP_FETCH_FAIL_ON=" + listing},
			helper: checked, staged: true, check: true, checkExit: 0.0, detail: fmt.Sprintf(noListing, 0)},
		{name: "the listing of a failed batch cannot be fetched", report: "blocker", env: []string{"FAKE_REMOTE_CHECK_ONLY_EXIT=1", "FAKE_SCP_FETCH_FAIL_ON=" + listing},
			helper: checked, staged: true, check: true, checkExit: 1.0, detail: fmt.Sprintf(noListing, 1)},
		{name: "others can write a staged file and the check passes", env: []string{"FAKE_REMOTE_OPEN_FILE=payload/es"},
			helper: checked, staged: true, check: true, checkExit: 0.0, detail: fmt.Sprintf(openTree, 0)},
		{name: "others can write a staged file and the check finds a blocker", report: "blocker", env: []string{"FAKE_REMOTE_CHECK_ONLY_EXIT=1", "FAKE_REMOTE_OPEN_FILE=payload/es"},
			helper: checked, staged: true, check: true, checkExit: 1.0, detail: fmt.Sprintf(openTree, 1)},
		{name: "the report cannot be fetched", env: []string{"FAKE_SCP_FETCH_FAIL_ON=" + report},
			helper: checked, staged: true, check: true, checkExit: 0.0, detail: fmt.Sprintf(noReport, 0)},
		{name: "the report of a blocker cannot be fetched", report: "blocker", env: []string{"FAKE_REMOTE_CHECK_ONLY_EXIT=1", "FAKE_SCP_FETCH_FAIL_ON=" + report},
			helper: checked, staged: true, check: true, checkExit: 1.0, detail: fmt.Sprintf(noReport, 1)},
		{name: "the host stops answering after a passed batch", env: []string{"FAKE_SSH_FAIL_ON_SCRIPT=" + question, "FAKE_SCP_FETCH_FAIL_ON=" + listing + "\n" + report},
			helper: checked, staged: true, check: true, checkExit: 0.0, detail: fmt.Sprintf(noListing, 0)},
		{name: "the host stops answering before the report of a failed batch is fetched", report: "blocker", env: []string{"FAKE_REMOTE_CHECK_ONLY_EXIT=1", "FAKE_SSH_FAIL_ON_SCRIPT=" + question, "FAKE_SCP_FETCH_FAIL_ON=" + report},
			helper: checked, staged: true, check: nil, detail: fmt.Sprintf(noReport, 1)},
		{name: "the host does not take the upload for apply", env: []string{afterCheck, "FAKE_SSH_FAIL_ON_SCRIPT=" + uploadFolder},
			helper: checked, staged: true, check: true, checkExit: 0.0, detail: noUploadFolder},
		{name: "the upload for apply stops half way", env: []string{afterCheck, "FAKE_SCP_UPLOAD_FAIL_ON=/payload"},
			helper: checked, staged: true, check: true, checkExit: 0.0, detail: noUpload},
		{name: "sudo refuses the apply batch", env: []string{afterCheck, "FAKE_REMOTE_SUDO_PREFLIGHT_EXIT=1"},
			helper: checked, staged: true, check: true, checkExit: 0.0, sudoUnavailable: true, detail: refusedApply},
		{name: "sudo refuses the apply batch and the host stops answering", env: []string{afterCheck, "FAKE_REMOTE_SUDO_PREFLIGHT_EXIT=1", "FAKE_SSH_FAIL_ON_SCRIPT=" + question},
			helper: checked, staged: true, check: true, checkExit: 0.0, sudoUnavailable: true, detail: refusedApply},
		{name: "the host does not answer the apply batch", env: []string{"FAKE_SSH_FAIL_ON_SCRIPT=" + applyBatch},
			helper: checked, staged: true, check: true, checkExit: 0.0, detail: fmt.Sprintf(noApply, 255)},
		{name: "staging for apply stops half way", env: []string{afterCheck, "FAKE_REMOTE_INSTALL_FAIL_ON=payload/es"},
			helper: checked, staged: true, check: true, checkExit: 0.0, detail: fmt.Sprintf(noApply, 88)},
		{name: "the batch ends right before apply", env: []string{"FAKE_REMOTE_BATCH_ENDS_AT=/apply-permit"},
			helper: checked, staged: true, check: true, checkExit: 0.0, detail: fmt.Sprintf(noApply, 90)},
		{name: "the host stops answering at the apply batch", env: []string{"FAKE_SSH_FAIL_ON_SCRIPT=" + applyBatch + "\n" + question},
			helper: checked, staged: true, check: true, checkExit: 0.0, apply: true, applyExit: 255.0, kept: true, detail: unseenSummary},
		{name: "the connection ends during apply", report: "no summary", env: []string{"FAKE_REMOTE_APPLY_EXIT=255"},
			helper: applied, staged: true, check: true, checkExit: 0.0, apply: true, applyExit: 255.0, kept: true, detail: unseenSummary},
		{name: "a signal ends ssh during apply", report: "no summary", env: []string{"FAKE_REMOTE_APPLY_EXIT=137"},
			helper: applied, staged: true, check: true, checkExit: 0.0, apply: true, applyExit: 137.0, kept: true, detail: unseenSummary},
		{name: "the connection ends after apply", env: []string{"FAKE_REMOTE_APPLY_EXIT=255"},
			helper: applied, staged: true, check: true, checkExit: 0.0, apply: true, applyExit: 255.0},
		{name: "apply stops with an empty summary", report: "empty summary", env: []string{"FAKE_REMOTE_APPLY_EXIT=1", "FAKE_REMOTE_APPLY_UNNAMED=true"},
			helper: applied, staged: true, check: true, checkExit: 0.0, apply: true, applyExit: 1.0, kept: true, detail: unnamedSummary},
		{name: "an empty summary cannot be fetched", report: "empty summary", env: []string{"FAKE_REMOTE_APPLY_EXIT=1", "FAKE_SCP_FETCH_FAIL_ON=" + filepath.Base(summary)},
			helper: applied, staged: true, check: true, checkExit: 0.0, apply: true, applyExit: 1.0, kept: true, detail: unfetchedSummary},
		{name: "apply stops before it writes its summary", report: "no summary", env: []string{"FAKE_REMOTE_APPLY_EXIT=1"},
			helper: applied, staged: true, check: true, checkExit: 0.0, apply: true, applyExit: 1.0, detail: noSummary},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			checkOnlyReport := goodESBinaryDeploymentStageCheckOnlyReport()
			if tc.report == "blocker" {
				checkOnlyReport["overall_classification"] = "blocker"
			}
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, checkOnlyReport)
			if tc.report == "empty" {
				if err := os.Truncate(checkOnlyReportPath, 0); err != nil {
					t.Fatal(err)
				}
			}
			if tc.report != "no summary" {
				writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			}
			if tc.report == "empty summary" {
				if err := os.Truncate(applySummaryPath, 0); err != nil {
					t.Fatal(err)
				}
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
				"checker_ran": tc.check, "checker_exit_code": tc.checkExit,
				"apply_ran": tc.apply, "apply_exit_code": tc.applyExit,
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
			if got, want := strings.Contains(string(output), "nothing was deployed"), strings.HasSuffix(tc.detail, "apply started"); got != want {
				t.Errorf("the run says that nothing was deployed: %v, want %v", got, want)
			}
			if _, err := os.Stat(fakeRemotePath(h.remoteRoot, remoteAlphaESBinaryDeploymentStageDefaultStagingRoot+"/early-stop")); !os.IsNotExist(err) {
				t.Errorf("the batch left its staging folder on the host: %v", err)
			}
			if _, err := os.Stat(fakeRemotePath(h.remoteRoot, filepath.Dir(summary))); (err == nil) != tc.kept {
				t.Errorf("the artifact folder is on the host: %v (%v), want %v", err == nil, err, tc.kept)
			}
			if t.Failed() {
				t.Logf("output:\n%s", output)
			}
		})
	}
}

// The connection breaks before a batch has started root's helper, and the
// batch goes on later. Once the run has recorded that the helper did not
// run, and said that nothing was deployed, the batch cannot start it, also
// when --keep-staging-on-failure keeps every folder the batch needs.
func TestRemoteAlphaESBinaryDeploymentStageInteractiveHelperCannotStartAfterTheRunSaidItDidNot(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, batch, field, helper string }{
		{"check", "--check-only", "checker_ran", "<missing>"},
		{"apply", "--apply --summary-path", "apply_ran", "check_only\t\n"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			checkOnlyReportPath, applySummaryPath := filepath.Join(tmpDir, "report.json"), filepath.Join(tmpDir, "summary.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, goodESBinaryDeploymentStageCheckOnlyReport())
			writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			outputDir, runEnded, batchStatus := filepath.Join(tmpDir, "output"), filepath.Join(tmpDir, "run-ended"), filepath.Join(tmpDir, "batch-status")
			output, err := runSourcedESBinaryDeploymentHelper(t, h.env(), interactiveESBinaryDeploymentStageShellWithBatch("late-batch", outputDir, tc.batch, fmt.Sprintf(`
    (
      for ((i = 0; i < 600; i++)); do [[ -e %q ]] && break; sleep 0.1; done
      status=0
      remote_alpha_deploy_es_binaries_stage_run_remote_batch "${script}" "$@" || status=$?
      printf '%%s\n' "${status}" >%q.new
      mv %q.new %q
    ) >/dev/null 2>&1 &
    return 255
`, runEnded, batchStatus, batchStatus, batchStatus), "--keep-staging-on-failure"))
			if err == nil {
				t.Errorf("the interactive stage apply passed\n%s", output)
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			if record[tc.field] != false {
				t.Errorf("the staging record says %s=%v, want false\n%s", tc.field, record[tc.field], output)
			}
			if err := os.WriteFile(runEnded, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			for end := time.Now().Add(time.Minute); readIfExists(batchStatus) == "<missing>"; time.Sleep(50 * time.Millisecond) {
				if time.Now().After(end) {
					t.Fatal("the late batch did not end")
				}
			}
			if got := readIfExists(batchStatus); got != "1\n" {
				t.Errorf("the late batch ended with exit status %q, want 1, as it finds no permit", got)
			}
			if got := readIfExists(h.helperLogPath); got != tc.helper {
				t.Errorf("root's helper ran %q, want %q", got, tc.helper)
			}
		})
	}
}

// A run that is itself ended by a signal while a batch runs, as when its
// terminal closes, does not know what the batch does. Its record does not say
// that the check or apply did not run, and it keeps the folder that apply may
// still write its summary to.
func TestRemoteAlphaESBinaryDeploymentStageInteractiveRunEndedDuringABatchDeniesNothing(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, batch string
		kept        bool
		want        map[string]any
	}{
		{"check", "--check-only", false, map[string]any{"staging_occurred": nil, "checker_ran": nil, "checker_exit_code": nil, "apply_ran": false, "apply_exit_code": nil}},
		{"apply", "--apply --summary-path", true, map[string]any{"staging_occurred": true, "checker_ran": true, "checker_exit_code": 0.0, "apply_ran": true, "apply_exit_code": nil}},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			checkOnlyReportPath := filepath.Join(tmpDir, "report.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, goodESBinaryDeploymentStageCheckOnlyReport())
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, filepath.Join(tmpDir, "no-summary.json"))
			outputDir := filepath.Join(tmpDir, "output")
			output, err := runSourcedESBinaryDeploymentHelper(t, h.env(), interactiveESBinaryDeploymentStageShellWithBatch("ended-run", outputDir, tc.batch, `
    kill -TERM "$$"
`))
			if err == nil {
				t.Fatalf("the run was not ended by the signal\n%s", output)
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			for field, value := range tc.want {
				if got, ok := record[field]; !ok || got != value {
					t.Errorf("the staging record says %s=%v, want %v\n%s", field, got, value, output)
				}
			}
			if _, err := os.Stat(fakeRemotePath(h.remoteRoot, "/tmp/execution-substrate-es-binary-deployment-artifacts-ended-run")); (err == nil) != tc.kept {
				t.Errorf("the artifact folder is on the host: %v (%v), want %v", err == nil, err, tc.kept)
			}
		})
	}
}

// Without --interactive-sudo too, a check whose exit status does not fit its
// report stops the run before apply. One that fits does not count as a
// tooling error.
func TestRemoteAlphaESBinaryDeploymentStageCheckExitStatusMustFitItsReport(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, classification string
		exit                 float64
		toolingError         bool
	}{
		{"a blocker", "blocker", 1, false},
		{"the connection ends after a passed check", "warning", 255, true},
		{"a failed check with a report that passes", "pass", 1, true},
		{"a passed check with a report of a blocker", "blocker", 0, true},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			checkOnlyReportPath, applySummaryPath := filepath.Join(tmpDir, "report.json"), filepath.Join(tmpDir, "summary.json")
			checkOnlyReport := goodESBinaryDeploymentStageCheckOnlyReport()
			checkOnlyReport["overall_classification"] = tc.classification
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, checkOnlyReport)
			writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			outputDir := filepath.Join(tmpDir, "output")
			shell := strings.Replace(interactiveESBinaryDeploymentStageShell("exit-status", outputDir), " --interactive-sudo", "", 1)
			output, err := runSourcedESBinaryDeploymentHelper(t, h.env(fmt.Sprintf("FAKE_REMOTE_CHECK_ONLY_EXIT=%v", tc.exit)), shell)
			if err == nil {
				t.Errorf("the stage apply passed\n%s", output)
			}
			if got := readIfExists(h.helperLogPath); got != "check_only\t\n" {
				t.Errorf("root's helper ran %q, want only the check\n%s", got, output)
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			if record["checker_ran"] != true || record["checker_exit_code"] != tc.exit || record["apply_ran"] != false || record["wrapper_tooling_error"] != tc.toolingError {
				t.Errorf("the staging record says checker_ran=%v checker_exit_code=%v apply_ran=%v wrapper_tooling_error=%v, want true, %v, false and %v",
					record["checker_ran"], record["checker_exit_code"], record["apply_ran"], record["wrapper_tooling_error"], tc.exit, tc.toolingError)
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

// interactiveESBinaryDeploymentStageShellWithBatch is the same run, with body
// in place of the one batch whose script holds text.
func interactiveESBinaryDeploymentStageShellWithBatch(runID, outputDir, text, body string, options ...string) string {
	const transport = "  remote_alpha_deploy_es_binaries_stage_run_remote_batch \"${script}\" \"$@\"\n}\n"
	return strings.Replace(interactiveESBinaryDeploymentStageShell(runID, outputDir, options...), transport,
		fmt.Sprintf("  if [[ \"${script}\" == *%q* ]]; then%s  fi\n", text, body)+transport, 1)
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

// With --apply the wrapper runs root's apply also when check-only found the
// binaries in place: that apply is what looks at the running ES. The wrapper
// passes only when it does, and fetches its summary.
func TestRemoteAlphaESBinaryDeploymentStageApplyRunsWithTheBinariesInPlace(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                    string
		interactive, applyFails bool
	}{
		{"apply passes", false, false},
		{"apply fails", false, true},
		{"apply passes, interactive sudo", true, false},
		{"apply fails, interactive sudo", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			report := goodESBinaryDeploymentStageCheckOnlyReport()
			nestedMap(t, report, "plan")["deployment_needed"] = false
			report["warnings"] = []any{}
			report["overall_classification"] = "pass"
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, report)
			writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			outputDir := filepath.Join(tmpDir, "output")
			var args string
			if tc.interactive {
				args = "--interactive-sudo"
			}
			var extraEnv []string
			if tc.applyFails {
				extraEnv = append(extraEnv, "FAKE_REMOTE_APPLY_EXIT=1")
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
remote_alpha_deploy_es_binaries_stage_run_remote_batch_with_tty() {
  local script=$1
  shift
  remote_alpha_deploy_es_binaries_stage_run_remote_batch "${script}" "$@"
}
remote_alpha_deploy_es_binaries_stage_main --ssh-target ds@m75q-test --run-id in-place-run --apply --output-dir %q %s
`, outputDir, args))
			if (err != nil) != tc.applyFails {
				t.Fatalf("stage apply returned %v, want a failure only when root's apply fails\n%s", err, output)
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			if record["apply_ran"] != true {
				t.Fatalf("the staging record says apply did not run: %v", record)
			}
			if got, want := readIfExists(filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageApplySummaryArtifactName)), readIfExists(applySummaryPath); got != want {
				t.Fatalf("the fetched summary is %q, want root's %q", got, want)
			}
		})
	}
}

// What the wrapper asks the host after a failed fetch, as the SSH user: a
// regular file is present, or empty without content; nothing in a folder it can search is absent;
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
		{"an empty file", func(t *testing.T, folderOnHost, summaryOnHost string) {
			if err := os.WriteFile(summaryOnHost, nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}, "empty"},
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

// Whether a failed batch started root's helper, asked as the SSH user: it did
// if its permit is gone from a folder that can be searched. A permit that is
// still there is removed, so the batch cannot start the helper any more.
// Anything else is unknown, but for a batch that says that sudo refused it.
func TestRemoteAlphaESBinaryDeploymentStageAsksTheHostWhetherTheHelperStarted(t *testing.T) {
	t.Parallel()
	const folder = "/tmp/execution-substrate-es-binary-deployment-artifacts-permit-run"
	const permit = folder + "/apply-permit"
	const noAnswer = `FAKE_SSH_FAIL_ON_SCRIPT=folder=$(dirname -- "${path}")`
	mkdir := func(paths ...string) func(*testing.T, string) {
		return func(t *testing.T, root string) {
			for _, path := range paths {
				if err := os.MkdirAll(fakeRemotePath(root, path), 0o700); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	file := func(path string) func(*testing.T, string) {
		return func(t *testing.T, root string) {
			mkdir(filepath.Dir(path))(t, root)
			if err := os.WriteFile(fakeRemotePath(root, path), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		name, env string
		status    int
		prepare   func(*testing.T, string)
		want      string
	}{
		{"a passed batch needs no answer", noAnswer, 0, mkdir(permit), "started"},
		{"the permit is there", "", 255, mkdir(permit), "not_started"},
		{"the permit is gone", "", 255, mkdir(folder), "started"},
		{"the permit is gone though sudo refused", "", 77, mkdir(folder), "started"},
		{"the folder is gone", "", 255, mkdir("/tmp"), "unknown"},
		{"the folder is gone and sudo refused", "", 77, mkdir("/tmp"), "not_started"},
		{"the permit is not empty", "", 255, mkdir(permit + "/other"), "unknown"},
		{"a file where the permit should be", "", 255, file(permit), "unknown"},
		{"a file where the folder should be", "", 255, file(folder), "unknown"},
		{"the host does not answer", noAnswer, 255, mkdir(permit), "unknown"},
		{"the host does not answer and sudo refused", noAnswer, 77, mkdir(permit), "not_started"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, filepath.Join(tmpDir, "unused-check.json"), filepath.Join(tmpDir, "unused-summary.json"))
			tc.prepare(t, h.remoteRoot)
			output, err := runSourcedESBinaryDeploymentHelper(t, h.env(tc.env), fmt.Sprintf(`
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_BIN=ssh
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET=ds@m75q-test
remote_alpha_deploy_es_binaries_stage_helper_start_state %d %s
`, tc.status, permit))
			if err != nil || string(output) != tc.want+"\n" {
				t.Fatalf("the answer is %q (%v), want %q", output, err, tc.want)
			}
			if _, err := os.Stat(fakeRemotePath(h.remoteRoot, permit)); tc.want == "not_started" && tc.env == "" && !os.IsNotExist(err) {
				t.Errorf("the permit is still there: %v", err)
			}
		})
	}
}

func TestRemoteAlphaESBinaryDeploymentStageRejectsPinnedOverrideEnv(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, env, wantLine string
	}{
		{"service name", "REMOTE_ALPHA_SERVICE_NAME=other", "remote alpha ES binary deployment does not accept REMOTE_ALPHA_SERVICE_NAME: it always uses es (got other)"},
		{"binary path", "REMOTE_ALPHA_BINARY_PATH=/tmp/not-es", "remote alpha ES binary deployment does not accept REMOTE_ALPHA_BINARY_PATH: it always uses /usr/local/lib/execution-substrate/bin/es (got /tmp/not-es)"},
		{"runtime support path", "REMOTE_ALPHA_RUNTIME_SUPPORT_PATH=/tmp/not-es-runtime-support", "remote alpha ES binary deployment does not accept REMOTE_ALPHA_RUNTIME_SUPPORT_PATH: it always uses /usr/local/bin/es-runtime-support (got /tmp/not-es-runtime-support)"},
		{"config path", "REMOTE_ALPHA_CONFIG_PATH=/tmp/not-es.json", "remote alpha ES binary deployment does not accept REMOTE_ALPHA_CONFIG_PATH: it always uses /etc/execution-substrate/es.json (got /tmp/not-es.json)"},
		{"healthcheck env path", "REMOTE_ALPHA_HEALTHCHECK_ENV_PATH=/tmp/not-healthcheck.env", "remote alpha ES binary deployment does not accept REMOTE_ALPHA_HEALTHCHECK_ENV_PATH: it always uses /etc/execution-substrate/healthcheck.env (got /tmp/not-healthcheck.env)"},
		{"service unit path", "REMOTE_ALPHA_SERVICE_UNIT_PATH=/tmp/not-es.service", "remote alpha ES binary deployment does not accept REMOTE_ALPHA_SERVICE_UNIT_PATH: it always uses /etc/systemd/system/es.service (got /tmp/not-es.service)"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, filepath.Join(tmpDir, "unused-check.json"), filepath.Join(tmpDir, "unused-summary.json"))
			outputDir := filepath.Join(tmpDir, "output")
			output, err := runSourcedESBinaryDeploymentHelper(t, h.env(tc.env), fmt.Sprintf(`
remote_alpha_deploy_es_binaries_stage_make_local_payload_tree() {
  local payload_dir=$1
`+esBinaryStageFakeScripts+`  mkdir -p "$payload_dir"
  for name in es es-runtime-support esconfigcheck agsconfigcheck egsconfigcheck; do
    printf x > "$payload_dir/$name"
  done
  printf '{}\n' > "$payload_dir/build-provenance.json"
}
remote_alpha_deploy_es_binaries_main --ssh-target ds@m75q-test --apply --output-dir %q
`, outputDir))
			if err == nil {
				t.Fatalf("expected slice override rejection for %s, got success\n%s", tc.name, output)
			}
			exitErr, ok := err.(*exec.ExitError)
			if !ok || exitErr.ExitCode() != 1 {
				t.Fatalf("expected exit status 1 for %s, got %v\n%s", tc.name, err, output)
			}
			if got := string(output); got != tc.wantLine+"\n" {
				t.Fatalf("expected refusal %q for %s, got %q", tc.wantLine+"\n", tc.name, got)
			}
			for _, path := range []string{h.sshLogPath, h.scpLogPath, h.goLogPath} {
				if got := readIfExists(path); got != "<missing>" {
					t.Fatalf("%s ran for %s: %q", filepath.Base(path), tc.name, got)
				}
			}
			if _, err := os.Stat(outputDir); !os.IsNotExist(err) {
				t.Fatalf("the output folder was made for %s: %v", tc.name, err)
			}
		})
	}
}

// A check that stops on a blocker, or an apply that fails, leaves one line
// with the result and the path of its report.
func TestRemoteAlphaESBinaryDeploymentStageFailedRunNamesTheResultAndReport(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, operation, modeFlag, wantLine string
		summaryOverall, summaryStatus       string
		applyFails                          bool
	}{
		{
			name:      "check blocker without a password",
			operation: " --check-only",
			wantLine:  "remote alpha ES binary deployment: check-only result is blocker; report: ",
		},
		{
			name:      "check blocker with a password",
			operation: " --check-only",
			modeFlag:  " --interactive-sudo",
			wantLine:  "remote alpha ES binary deployment: check-only result is blocker; report: ",
		},
		{
			name:           "apply fails without a password",
			operation:      " --apply",
			wantLine:       "remote alpha ES binary deployment: apply result is blocker; report: ",
			summaryOverall: "blocker",
			applyFails:     true,
		},
		{
			name:           "apply fails with a password",
			operation:      " --apply",
			modeFlag:       " --interactive-sudo",
			wantLine:       "remote alpha ES binary deployment: apply result is blocker; report: ",
			summaryOverall: "blocker",
			applyFails:     true,
		},
		{
			name:           "apply fails with the summary's overall classification",
			operation:      " --apply",
			wantLine:       "remote alpha ES binary deployment: apply result is warning; report: ",
			summaryOverall: "warning",
			applyFails:     true,
		},
		{
			name:          "apply fails with the summary's result status",
			operation:     " --apply",
			wantLine:      "remote alpha ES binary deployment: apply result is warning; report: ",
			summaryStatus: "warning",
			applyFails:    true,
		},
		{
			name:       "apply fails without a classification",
			operation:  " --apply",
			wantLine:   "remote alpha ES binary deployment: apply result is blocker; report: ",
			applyFails: true,
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			checkOnlyReport := goodESBinaryDeploymentStageCheckOnlyReport()
			if !tc.applyFails {
				checkOnlyReport["overall_classification"] = "blocker"
				checkOnlyReport["result"] = map[string]any{"status": "blocker", "ok": false}
			}
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, checkOnlyReport)
			if tc.summaryOverall != "" || tc.summaryStatus != "" {
				summary := map[string]any{
					"schema_version": "execution-substrate.remote-alpha.es-binary-deployment-summary.v1",
					"result":         map[string]any{"ok": tc.summaryOverall == "blocker"},
				}
				if tc.summaryOverall != "" {
					summary["overall_classification"] = tc.summaryOverall
				}
				if tc.summaryStatus != "" {
					nestedMap(t, summary, "result")["status"] = tc.summaryStatus
				}
				writeJSONFile(t, applySummaryPath, summary)
			} else {
				writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			}
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			outputDir := filepath.Join(tmpDir, "output")
			env := h.env("FAKE_REMOTE_CHECK_ONLY_EXIT=1")
			if tc.applyFails {
				env = h.env("FAKE_REMOTE_APPLY_EXIT=1")
			}
			shellBody := cleanupRecordStageShellBody("", tc.operation, "result-line", tc.modeFlag, outputDir)
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, env, shellBody)
			if got := cleanupRecordExitCode(t, err); got != 1 {
				t.Fatalf("exit status is %d, want 1\nstdout=%s\nstderr=%s", got, stdout, stderr)
			}
			reportName := remoteAlphaESBinaryDeploymentStageCheckOnlyArtifactName
			if tc.applyFails {
				reportName = remoteAlphaESBinaryDeploymentStageApplySummaryArtifactName
			}
			wantStderr := tc.wantLine + filepath.Join(outputDir, reportName) + "\n"
			if string(stderr) != wantStderr {
				t.Fatalf("stderr is %q, want one line %q", stderr, wantStderr)
			}
		})
	}
}

// A failed interactive apply prints its result and report line before the
// visible clean-up on the host: a clean-up whose connection drops is still
// said, and the run keeps exit status 1 without losing the result line.
func TestRemoteAlphaESBinaryDeploymentStageApplyFailureKeepsResultLineWhenCleanupFails(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
	applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
	writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, goodESBinaryDeploymentStageCheckOnlyReport())
	writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
	h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
	outputDir := filepath.Join(tmpDir, "output")
	env := h.env(
		"FAKE_REMOTE_APPLY_EXIT=1",
		"FAKE_SSH_FAIL_ON_SCRIPT=The interactive batch removes the root-owned staging folder itself",
	)
	shellBody := cleanupRecordStageShellBody("", " --apply", "result-before-cleanup", " --interactive-sudo", outputDir)
	stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, env, shellBody)
	if got := cleanupRecordExitCode(t, err); got != 1 {
		t.Fatalf("exit status is %d, want 1\nstdout=%s\nstderr=%s", got, stdout, stderr)
	}
	resultLine := "remote alpha ES binary deployment: apply result is blocker; report: " +
		filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageApplySummaryArtifactName)
	stderrText := string(stderr)
	resultAt := strings.Index(stderrText, resultLine)
	cleanupAt := strings.Index(stderrText, "simulated ssh failure: connection closed")
	if resultAt < 0 || cleanupAt < 0 || resultAt > cleanupAt {
		t.Fatalf("stderr does not print the result before the failed cleanup:\n%s", stderrText)
	}
	if !strings.Contains(stderrText, cleanupRecordCouldNotRunPrefix+"ds@m75q-test: ") {
		t.Fatalf("the failed cleanup was not said:\n%s", stderrText)
	}
	record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
	if record["wrapper_tooling_error"] != true {
		t.Fatalf("the failed cleanup did not set wrapper_tooling_error: %v", record)
	}
}

// A noninteractive run that sudo refuses to start records the refused sudo
// as a refused password, not a helper that ran, and says the refusal once.
func TestRemoteAlphaESBinaryDeploymentStageNoninteractiveSudoRefusalIsRecorded(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, operation, runID, envValue, wantBlocker, wantStderrTail string
		envName, wantHelper                                           string
		staged, check                                                 any
		checkExit                                                     any
	}{
		{
			name:        "check refused by the batch",
			operation:   " --check-only",
			runID:       "refused-check-batch",
			envName:     "FAKE_SSH_REFUSE_SUDO_ON_SCRIPT",
			envValue:    "--check-only",
			staged:      true,
			check:       false,
			wantHelper:  "<missing>",
			wantBlocker: "noninteractive sudo was refused for root-owned staged ES binary deployment execution",
		},
		{
			name:        "check refused by the helper's sudo",
			operation:   " --check-only",
			runID:       "refused-check-helper",
			envName:     "FAKE_REMOTE_SUDO_REFUSE_ON",
			envValue:    "--check-only",
			staged:      true,
			check:       false,
			wantHelper:  "<missing>",
			wantBlocker: "noninteractive sudo was refused for root-owned staged ES binary deployment execution",
		},
		{
			name:           "apply refused by the batch",
			operation:      " --apply",
			runID:          "refused-apply-batch",
			envName:        "FAKE_SSH_REFUSE_SUDO_ON_SCRIPT",
			envValue:       "--apply --summary-path",
			staged:         true,
			check:          true,
			checkExit:      0.0,
			wantHelper:     "check_only\t\n",
			wantBlocker:    "noninteractive sudo was refused before ES binary deployment apply started",
			wantStderrTail: "remote alpha ES binary deployment: the apply batch ended with exit status 77 before apply started; nothing was deployed\n",
		},
		{
			name:           "apply refused by the helper's sudo",
			operation:      " --apply",
			runID:          "refused-apply-helper",
			envName:        "FAKE_REMOTE_SUDO_REFUSE_ON",
			envValue:       "--apply --summary-path",
			staged:         true,
			check:          true,
			checkExit:      0.0,
			wantHelper:     "check_only\t\n",
			wantBlocker:    "noninteractive sudo was refused before ES binary deployment apply started",
			wantStderrTail: "remote alpha ES binary deployment: the apply batch ended with exit status 77 before apply started; nothing was deployed\n",
		},
		{
			name:        "check refused by its sudo check",
			operation:   " --check-only",
			runID:       "refused-check-sudo",
			envName:     "FAKE_SSH_REFUSE_SUDO_ON_SCRIPT",
			envValue:    "--helper-started-permit",
			staged:      true,
			check:       false,
			wantHelper:  "<missing>",
			wantBlocker: "noninteractive sudo was refused for root-owned staged ES binary deployment execution",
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
			shellBody := cleanupRecordStageShellBody("", tc.operation, tc.runID, "", outputDir)
			env := h.env(tc.envName + "=" + tc.envValue)
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, env, shellBody)
			if got := cleanupRecordExitCode(t, err); got != 1 {
				t.Fatalf("exit status is %d, want 1\nstdout=%s\nstderr=%s", got, stdout, stderr)
			}
			if got := strings.Count(string(stderr), "sudo: a password is required"); got != 1 {
				t.Fatalf("the refusal was printed %d times, want once:\n%s", got, stderr)
			}
			wantStderr := "sudo: a password is required\n" + tc.wantStderrTail
			if string(stderr) != wantStderr {
				t.Fatalf("stderr is %q, want %q", stderr, wantStderr)
			}
			if got := readIfExists(h.helperLogPath); got != tc.wantHelper {
				t.Fatalf("root's helper ran %q, want %q\nstderr=%s", got, tc.wantHelper, stderr)
			}
			if count := runRecordCallCount(h.scpLogPath); count == 0 {
				t.Fatalf("the run did not get past the sudo preflight and upload\nstderr=%s", stderr)
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			want := map[string]any{
				"staging_occurred":          tc.staged,
				"checker_ran":               tc.check,
				"checker_exit_code":         tc.checkExit,
				"apply_ran":                 false,
				"apply_exit_code":           nil,
				"sudo_unavailable":          true,
				"wrapper_tooling_error":     false,
				"failure_classification":    "sudo_unavailable",
				"sudo_or_preflight_blocker": tc.wantBlocker,
				"remote_cleanup_completed":  true,
				"transient_staging_removed": true,
			}
			for field, value := range want {
				if got, ok := record[field]; !ok || got != value {
					t.Errorf("the staging record says %s=%v, want %v", field, got, value)
				}
			}
			artifactRoot := "/tmp/execution-substrate-es-binary-deployment-artifacts-" + tc.runID
			if _, statErr := os.Stat(fakeRemotePath(h.remoteRoot, artifactRoot)); !os.IsNotExist(statErr) {
				t.Fatalf("the artifact folder is still on the host after the refusal: %v", statErr)
			}
		})
	}
}

// The noninteractive apply batch asks sudo before it starts the helper.
func TestRemoteAlphaESBinaryDeploymentStageApplyBatchAsksSudoFirst(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	h := setupFakeRemoteESBinaryDeploymentStageHarness(t,
		filepath.Join(tmpDir, "unused-check.json"),
		filepath.Join(tmpDir, "unused-summary.json"),
	)
	output, err := runSourcedESBinaryDeploymentHelper(t, h.env("FAKE_REMOTE_SUDO_REFUSE_ON=-n true"), `
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_BIN=ssh
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET=ds@m75q-test
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_ARTIFACT_ROOT=/tmp/artifact-root
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_STAGED_WRAPPER_PATH=/var/tmp/staging/scripts/remote_alpha_deploy_es_binaries.sh
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_SUMMARY_PATH=/tmp/artifact-root/es-binary-deployment-summary.json
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_APPLY_STDOUT_ARTIFACT_PATH=/tmp/artifact-root/es-binary-deployment-apply-stdout.txt
status=0
remote_alpha_deploy_es_binaries_stage_run_remote_apply || status=$?
printf 'status=%s\n' "${status}"
`)
	if err != nil {
		t.Fatalf("the apply batch failed: %v\n%s", err, output)
	}
	if want := "sudo: a password is required\nstatus=77\n"; string(output) != want {
		t.Fatalf("the apply batch printed %q, want %q", output, want)
	}
	if got := readIfExists(h.helperLogPath); got != "<missing>" {
		t.Fatalf("root's helper ran %q, want nothing", got)
	}
}

// A sudo warning or a helper's own line beginning with "sudo:" does not hide
// that the helper ran: its exit status, report and summary are kept.
func TestRemoteAlphaESBinaryDeploymentStageSudoTextDoesNotLookRefused(t *testing.T) {
	t.Parallel()
	const sudoWarning = "sudo: unable to resolve host m75q: Name or service not known\n"
	for _, tc := range []struct {
		name, operation, helperStderr string
		apply, keepPermit             bool
	}{
		{
			name:         "check sudo warning",
			operation:    " --check-only",
			helperStderr: sudoWarning,
		},
		{
			name:         "apply sudo warning",
			operation:    " --apply",
			helperStderr: sudoWarning,
			apply:        true,
		},
		{
			name:         "check helper sudo line",
			operation:    " --check-only",
			helperStderr: "sudo: from the helper\n",
			keepPermit:   true,
		},
		{
			name:         "apply helper sudo line",
			operation:    " --apply",
			helperStderr: "sudo: from the helper\n",
			apply:        true,
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			checkOnlyReport := goodESBinaryDeploymentStageCheckOnlyReport()
			if !tc.apply {
				checkOnlyReport["overall_classification"] = "blocker"
				checkOnlyReport["result"] = map[string]any{"status": "blocker", "ok": false}
			}
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, checkOnlyReport)
			summary := map[string]any{
				"schema_version":         "execution-substrate.remote-alpha.es-binary-deployment-summary.v1",
				"overall_classification": "blocker",
				"result":                 map[string]any{"status": "blocker", "ok": false},
			}
			writeJSONFile(t, applySummaryPath, summary)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			outputDir := filepath.Join(tmpDir, "output")
			runID := "sudo-text-" + strings.ReplaceAll(tc.name, " ", "-")
			var env []string
			if tc.apply {
				env = h.env("FAKE_REMOTE_APPLY_EXIT=1")
				if strings.HasSuffix(tc.name, "sudo warning") {
					env = append(env,
						"FAKE_REMOTE_SUDO_START_WARNING="+strings.TrimSuffix(tc.helperStderr, "\n"),
						"FAKE_REMOTE_SUDO_START_WARNING_ON=--apply")
				} else {
					env = append(env, "FAKE_REMOTE_APPLY_STDERR="+tc.helperStderr)
				}
			} else {
				env = h.env("FAKE_REMOTE_CHECK_ONLY_EXIT=1")
				if strings.HasSuffix(tc.name, "sudo warning") {
					env = append(env,
						"FAKE_REMOTE_SUDO_START_WARNING="+strings.TrimSuffix(tc.helperStderr, "\n"),
						"FAKE_REMOTE_SUDO_START_WARNING_ON=--check-only")
				} else {
					env = append(env, "FAKE_REMOTE_CHECK_STDERR="+tc.helperStderr)
				}
			}
			if tc.keepPermit {
				env = append(env, "FAKE_REMOTE_SUDO_KEEP_START_PERMIT=1")
			}
			shellBody := cleanupRecordStageShellBody("", tc.operation, runID, "", outputDir)
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, env, shellBody)
			if got := cleanupRecordExitCode(t, err); got != 1 {
				t.Fatalf("exit status is %d, want 1\nstdout=%s\nstderr=%s", got, stdout, stderr)
			}
			reportName := remoteAlphaESBinaryDeploymentStageCheckOnlyArtifactName
			result := "check-only result is blocker"
			if tc.apply {
				reportName = remoteAlphaESBinaryDeploymentStageApplySummaryArtifactName
				result = "apply result is blocker"
			}
			reportPath := filepath.Join(outputDir, reportName)
			wantStderr := tc.helperStderr +
				"remote alpha ES binary deployment: " + result + "; report: " + reportPath + "\n"
			if string(stderr) != wantStderr {
				t.Fatalf("stderr is %q, want %q", stderr, wantStderr)
			}
			if strings.Contains(string(stderr), "nothing was deployed") {
				t.Fatalf("the run said nothing was deployed although the helper ran:\n%s", stderr)
			}
			if tc.apply {
				if got, want := readIfExists(reportPath), mustRead(t, applySummaryPath); got != want {
					t.Fatalf("the fetched summary is %q, want %q", got, want)
				}
			} else {
				if got, want := readIfExists(reportPath), mustRead(t, checkOnlyReportPath); got != want {
					t.Fatalf("the check report is %q, want %q", got, want)
				}
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			want := map[string]any{
				"staging_occurred":       true,
				"checker_ran":            true,
				"checker_exit_code":      map[bool]any{true: 0.0, false: 1.0}[tc.apply],
				"apply_ran":              tc.apply,
				"apply_exit_code":        map[bool]any{true: 1.0, false: nil}[tc.apply],
				"sudo_unavailable":       false,
				"wrapper_tooling_error":  false,
				"failure_classification": nil,
			}
			for field, value := range want {
				if got, ok := record[field]; !ok || got != value {
					t.Errorf("the staging record says %s=%v, want %v", field, got, value)
				}
			}
		})
	}
}

// The noninteractive check batch asks sudo before it starts the helper.
func TestRemoteAlphaESBinaryDeploymentStageCheckBatchAsksSudoFirst(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	h := setupFakeRemoteESBinaryDeploymentStageHarness(t,
		filepath.Join(tmpDir, "unused-check.json"),
		filepath.Join(tmpDir, "unused-summary.json"),
	)
	permitHostPath := fakeRemotePath(h.remoteRoot, "/tmp/artifact-root/check-permit")
	if err := os.MkdirAll(permitHostPath, 0o700); err != nil {
		t.Fatal(err)
	}
	checkOutput := filepath.Join(tmpDir, "check-output.json")
	output, err := runSourcedESBinaryDeploymentHelper(t, h.env("FAKE_REMOTE_SUDO_REFUSE_ON=-n true"), fmt.Sprintf(`
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_BIN=ssh
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SSH_TARGET=ds@m75q-test
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_ARTIFACT_ROOT=/tmp/artifact-root
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_STAGED_WRAPPER_PATH=/var/tmp/staging/scripts/remote_alpha_deploy_es_binaries.sh
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_CHECK_PERMIT_PATH=/tmp/artifact-root/check-permit
status=0
remote_alpha_deploy_es_binaries_stage_run_remote_check_only %q || status=$?
printf 'status=%%s\n' "${status}"
`, checkOutput))
	if err != nil {
		t.Fatalf("the check batch failed: %v\n%s", err, output)
	}
	if want := "sudo: a password is required\nstatus=77\n"; string(output) != want {
		t.Fatalf("the check batch printed %q, want %q", output, want)
	}
	if got := readIfExists(h.helperLogPath); got != "<missing>" {
		t.Fatalf("root's helper ran %q, want nothing", got)
	}
}

// When a helper starts but leaves no report, the run cannot show it did not
// start: it counts as run with its exit status, as before.
func TestRemoteAlphaESBinaryDeploymentStageStartedHelperWithoutReportCountsAsRun(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
	applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
	writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, goodESBinaryDeploymentStageCheckOnlyReport())
	if err := os.Truncate(checkOnlyReportPath, 0); err != nil {
		t.Fatal(err)
	}
	writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
	h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
	outputDir := filepath.Join(tmpDir, "output")
	shellBody := cleanupRecordStageShellBody("", " --check-only", "empty-report", "", outputDir)
	env := h.env("FAKE_REMOTE_CHECK_ONLY_EXIT=1")
	stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, env, shellBody)
	if got := cleanupRecordExitCode(t, err); got != 1 {
		t.Fatalf("exit status is %d, want 1\nstdout=%s\nstderr=%s", got, stdout, stderr)
	}
	record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
	want := map[string]any{
		"staging_occurred":       true,
		"checker_ran":            true,
		"checker_exit_code":      1.0,
		"apply_ran":              false,
		"sudo_unavailable":       false,
		"wrapper_tooling_error":  true,
		"failure_classification": "wrapper_tooling_error",
	}
	for field, value := range want {
		if got, ok := record[field]; !ok || got != value {
			t.Errorf("the staging record says %s=%v, want %v", field, got, value)
		}
	}
	wantBlocker := "staged ES binary deployment helper did not produce local check-only JSON output"
	if record["sudo_or_preflight_blocker"] != wantBlocker {
		t.Fatalf("the staging record says blocker %q, want %q", record["sudo_or_preflight_blocker"], wantBlocker)
	}
}

// When an apply helper starts but leaves no summary, the run keeps the old
// tooling error and counts the apply as run with its exit status.
func TestRemoteAlphaESBinaryDeploymentStageStartedHelperWithoutSummaryCountsAsRun(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
	applySummaryPath := filepath.Join(tmpDir, "missing-summary-template.json")
	writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, goodESBinaryDeploymentStageCheckOnlyReport())
	h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
	outputDir := filepath.Join(tmpDir, "output")
	shellBody := cleanupRecordStageShellBody("", " --apply", "started-no-summary", "", outputDir)
	env := h.env("FAKE_REMOTE_APPLY_EXIT=1")
	stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, env, shellBody)
	if got := cleanupRecordExitCode(t, err); got != 1 {
		t.Fatalf("exit status is %d, want 1\nstdout=%s\nstderr=%s", got, stdout, stderr)
	}
	remoteSummary := "/tmp/execution-substrate-es-binary-deployment-artifacts-started-no-summary/es-binary-deployment-summary.json"
	wantStderr := "remote alpha ES binary deployment: apply wrote no summary at " + remoteSummary +
		"; read apply's error output above\n"
	if string(stderr) != wantStderr {
		t.Fatalf("stderr is %q, want %q", stderr, wantStderr)
	}
	if got := readIfExists(filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageApplySummaryArtifactName)); got != "<missing>" {
		t.Fatalf("an apply summary was saved although apply wrote none: %q", got)
	}
	record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
	want := map[string]any{
		"staging_occurred":          true,
		"checker_ran":               true,
		"checker_exit_code":         0.0,
		"apply_ran":                 true,
		"apply_exit_code":           1.0,
		"sudo_unavailable":          false,
		"wrapper_tooling_error":     true,
		"failure_classification":    "wrapper_tooling_error",
		"sudo_or_preflight_blocker": "remote ES binary deployment apply wrote no summary at " + remoteSummary,
	}
	for field, value := range want {
		if got, ok := record[field]; !ok || got != value {
			t.Errorf("the staging record says %s=%v, want %v", field, got, value)
		}
	}
}

// A NOPASSWD rule for commands only can refuse sudo -v while the run's
// preflight and helper sudo -n true are allowed; the batches use sudo -n true.
func TestRemoteAlphaESBinaryDeploymentStageSudoQuestionDoesNotUseValidate(t *testing.T) {
	t.Parallel()
	for _, apply := range []bool{false, true} {
		apply := apply
		t.Run(fmt.Sprintf("apply %v", apply), func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, goodESBinaryDeploymentStageCheckOnlyReport())
			writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			outputDir := filepath.Join(tmpDir, "output")
			operation := " --check-only"
			if apply {
				operation = " --apply"
			}
			shellBody := cleanupRecordStageShellBody("", operation, "sudo-true", "", outputDir)
			env := h.env("FAKE_REMOTE_SUDO_REFUSE_ON=-n -v")
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, env, shellBody)
			if err != nil {
				t.Fatalf("the run failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
			}
			if record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName)); record["checker_ran"] != true {
				t.Fatalf("the check did not run: %v", record)
			}
		})
	}
}

// A helper that leaves its summary output shows it started even if its start
// permit is still there.
func TestRemoteAlphaESBinaryDeploymentStageHelperOutputShowsStartedWhenPermitRemains(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
	applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
	writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, goodESBinaryDeploymentStageCheckOnlyReport())
	writeJSONFile(t, applySummaryPath, map[string]any{
		"schema_version":         "execution-substrate.remote-alpha.es-binary-deployment-summary.v1",
		"overall_classification": "blocker",
		"result":                 map[string]any{"status": "blocker", "ok": false},
	})
	h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
	outputDir := filepath.Join(tmpDir, "output")
	shellBody := cleanupRecordStageShellBody("", " --apply", "permit-remains", "", outputDir)
	env := h.env("FAKE_REMOTE_APPLY_EXIT=1", "FAKE_REMOTE_SUDO_KEEP_START_PERMIT=1")
	stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, env, shellBody)
	if got := cleanupRecordExitCode(t, err); got != 1 {
		t.Fatalf("exit status is %d, want 1\nstdout=%s\nstderr=%s", got, stdout, stderr)
	}
	reportPath := filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageApplySummaryArtifactName)
	wantStderr := "remote alpha ES binary deployment: apply result is blocker; report: " + reportPath + "\n"
	if string(stderr) != wantStderr {
		t.Fatalf("stderr is %q, want %q", stderr, wantStderr)
	}
	if got, want := readIfExists(reportPath), mustRead(t, applySummaryPath); got != want {
		t.Fatalf("the fetched summary is %q, want %q", got, want)
	}
	record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
	if record["apply_ran"] != true || record["apply_exit_code"] != 1.0 ||
		record["sudo_unavailable"] != false || record["wrapper_tooling_error"] != false {
		t.Fatalf("the staging record does not say the helper ran: %v", record)
	}
}

// The host helper takes its start permit away as its first action, and stops
// if the permit is already gone.
func TestRemoteAlphaESBinaryDeploymentHostHelperTakesItsStartPermit(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	permit := filepath.Join(tmpDir, "check-permit")
	if err := os.Mkdir(permit, 0o700); err != nil {
		t.Fatal(err)
	}
	shellBody := fmt.Sprintf(`
remote_alpha_deploy_es_binaries_require_root() { return 0; }
remote_alpha_deploy_es_binaries_require_health_wait() { return 0; }
remote_alpha_deploy_es_binaries_require_command() { return 0; }
remote_alpha_prepare_output_dir() { return 0; }
remote_alpha_deploy_es_binaries_python() { return 0; }
remote_alpha_deploy_es_binaries_host_main --check-only --helper-started-permit %q
`, permit)
	output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(t.TempDir()), shellBody)
	if err != nil {
		t.Fatalf("the host helper failed: %v\n%s", err, output)
	}
	if _, statErr := os.Stat(permit); !os.IsNotExist(statErr) {
		t.Fatalf("the host helper did not take its start permit: %v", statErr)
	}
	output, err = runSourcedESBinaryDeploymentHelper(t, envWithPath(t.TempDir()), shellBody)
	if err == nil {
		t.Fatalf("the host helper ran with its start permit already gone:\n%s", output)
	}
	output, err = runSourcedESBinaryDeploymentHelper(t, envWithPath(t.TempDir()), `
remote_alpha_deploy_es_binaries_defaults
remote_alpha_deploy_es_binaries_parse_host_args --helper-started-permit
`)
	if err == nil {
		t.Fatalf("the host helper accepted a missing start permit path:\n%s", output)
	}
	if !strings.Contains(string(output), "--helper-started-permit needs a path") {
		t.Fatalf("the host helper did not name the missing start permit path:\n%s", output)
	}
	refusedPermit := filepath.Join(tmpDir, "refused-permit")
	if err := os.Mkdir(refusedPermit, 0o700); err != nil {
		t.Fatal(err)
	}
	output, err = runSourcedESBinaryDeploymentHelper(t,
		envWithPath(t.TempDir(), "REMOTE_ALPHA_SERVICE_NAME=other"),
		fmt.Sprintf("remote_alpha_deploy_es_binaries_host_main --check-only --helper-started-permit %q\n", refusedPermit))
	if err == nil {
		t.Fatalf("the host helper accepted a pinned override:\n%s", output)
	}
	if _, statErr := os.Stat(refusedPermit); !os.IsNotExist(statErr) {
		t.Fatalf("the host helper refused before taking its start permit: %v", statErr)
	}
}

// A batch that fails before the helper starts is not called a refused sudo
// when its status is not the refusal status.
func TestRemoteAlphaESBinaryDeploymentStageBatchFailingBeforeHelperIsNotRefused(t *testing.T) {
	t.Parallel()
	for _, apply := range []bool{false, true} {
		apply := apply
		t.Run(fmt.Sprintf("apply %v", apply), func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, goodESBinaryDeploymentStageCheckOnlyReport())
			writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)
			outputDir := filepath.Join(tmpDir, "output")
			operation := " --check-only"
			failingScript := "--check-only"
			wantBlocker := "the check-only batch ended with exit status 255 before the check-only helper started"
			wantHelper := "<missing>"
			wantStderrTail := ""
			if apply {
				operation = " --apply"
				failingScript = "--apply --summary-path"
				wantBlocker = "the apply batch ended with exit status 255 before ES binary deployment apply started"
				wantHelper = "check_only\t\n"
				wantStderrTail = "remote alpha ES binary deployment: the apply batch ended with exit status 255 before apply started; nothing was deployed\n"
			}
			shellBody := cleanupRecordStageShellBody("", operation, "break-before-helper", "", outputDir)
			env := h.env("FAKE_SSH_FAIL_ON_SCRIPT=" + failingScript)
			stdout, stderr, err := runSourcedESBinaryDeploymentHelperStreams(t, env, shellBody)
			if got := cleanupRecordExitCode(t, err); got != 1 {
				t.Fatalf("exit status is %d, want 1\nstdout=%s\nstderr=%s", got, stdout, stderr)
			}
			wantStderr := "simulated ssh failure: connection closed\n" + wantStderrTail
			if string(stderr) != wantStderr {
				t.Fatalf("stderr is %q, want %q", stderr, wantStderr)
			}
			if got := readIfExists(h.helperLogPath); got != wantHelper {
				t.Fatalf("root's helper ran %q, want %q", got, wantHelper)
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			want := map[string]any{
				"staging_occurred":          true,
				"checker_ran":               apply,
				"checker_exit_code":         map[bool]any{true: 0.0, false: nil}[apply],
				"apply_ran":                 false,
				"apply_exit_code":           nil,
				"sudo_unavailable":          false,
				"wrapper_tooling_error":     true,
				"failure_classification":    "wrapper_tooling_error",
				"sudo_or_preflight_blocker": wantBlocker,
				"remote_cleanup_completed":  true,
				"transient_staging_removed": true,
			}
			for field, value := range want {
				if got, ok := record[field]; !ok || got != value {
					t.Errorf("the staging record says %s=%v, want %v", field, got, value)
				}
			}
		})
	}
}

// The interactive branch of the noninteractive install helper was never
// reached and hid the remote install's exit status.
func TestRemoteAlphaESBinaryDeploymentStageRemoteInstallReturnsTheBatchStatus(t *testing.T) {
	t.Parallel()
	output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(t.TempDir()), `
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_SUDO_MODE=interactive
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_REMOTE_UPLOAD_ROOT=/tmp/upload
REMOTE_ALPHA_DEPLOY_ES_BINARIES_STAGE_REMOTE_STAGING_ROOT=/var/tmp/staging
remote_alpha_deploy_es_binaries_stage_remote_batch_with_output_dir_check() { printf 'script\n'; }
remote_alpha_deploy_es_binaries_stage_run_remote_batch() { return 9; }
remote_alpha_deploy_es_binaries_stage_run_remote_batch_with_tty() { return 0; }
status=0
remote_alpha_deploy_es_binaries_stage_remote_install_staged_tree || status=$?
printf 'status=%s\n' "${status}"
`)
	if err != nil {
		t.Fatalf("the install function failed: %v\n%s", err, output)
	}
	if want := "status=9\n"; string(output) != want {
		t.Fatalf("the install function returned %q, want %q", output, want)
	}
}
