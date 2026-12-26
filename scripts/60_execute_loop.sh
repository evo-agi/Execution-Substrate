#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CANONICALIZE_JSON="${SCRIPT_DIR}/canonicalize_json.py"
# shellcheck source=scripts/internal/client_failures.sh
source "${SCRIPT_DIR}/internal/client_failures.sh"

DEFAULT_TIMEOUT_SECONDS=120
POLL_INTERVAL_SECONDS="${POLL_INTERVAL_SECONDS:-2}"
SUMMARY_MESSAGE_MAX_LENGTH=16384
SUMMARY_MESSAGE_CUT_NOTICE=" [truncated: message cut at ${SUMMARY_MESSAGE_MAX_LENGTH} characters]"
WORKDIR=""
SUMMARY_PATH=""
INPUT_COPY_PATH=""
INTENT_PATH=""
DERIVATION_SPEC_PATH=""
BUILD_LOG_PATH=""
COMPUTED_DIGESTS_PATH=""
PUBLISH_JSON_PATH=""
PUBLISH_RESPONSE_PATH=""
PREPARE_JSON_PATH=""
PREPARE_RESPONSE_PATH=""
SUBMIT_JSON_PATH=""
SUBMIT_RESPONSE_PATH=""
STATUS_PATH=""
LOGS_PATH=""
RESULT_PATH=""

SPEC_PATH=""
SPEC_NAME=""
RESOLVED_PAYLOAD_PATH=""
ARTIFACT_DIGEST=""
RUN_ID=""
INTENT_DIGEST=""
DERIVATION_SPEC_DIGEST=""
BUILD_LOG_DIGEST=""

FAILED_PHASE=""
MESSAGE=""
ERROR_CODE=""
HTTP_STATUS=""
FAILURE_CATEGORY=""
NEXT_STEP=""
STATE=""
EXIT_CODE_JSON="null"
TERMINAL="false"
LOGS_AVAILABLE="false"
LOGS_RETRY_DEADLINE=""
RESULT_AVAILABLE="false"
RESULT_BYTES="0"
OK="false"

RUN_BY_DIGEST="false"
ARTIFACT_DIGEST_OPTION=""
# "true" from just before submit is sent until its outcome is recorded: the
# run ID, or every field of the failure. An end in between, as when a signal
# ends curl before it reaches this script, must not read as invalid input.
SUBMIT_IN_FLIGHT="false"
submit_status=""
CURRENT_PHASE="setup"
STOPPED_RUN_STILL_RUNNING="false"
STOPPED_BEFORE_SUBMIT="false"
STEP_FAILED="false"

usage() {
  cat <<'EOF'
Usage:
  scripts/60_execute_loop.sh [--artifact-digest sha256:<64 hex>] /path/to/input.json

Without --artifact-digest, the loop publishes the input spec's payload through
AGS, then prepares, submits and follows the run in ES. With --artifact-digest,
it publishes nothing: it runs the artifact already published under that
digest, and from the input spec it uses only name (for the work folder),
derivation_spec, publish.derivation.output_id, prepare and submit.

Required environment variables:
  AGS_URL        (not with --artifact-digest)
  ES_URL
  CA_CERT
  CALLER_CERT
  CALLER_KEY

Optional environment variables:
  WORKDIR_BASE   Base directory for per-run output workdirs; without it, a
                 workdir is made as execution-loop-* in $TMPDIR, or in /tmp.
                 A base directory that another account can change, also as
                 a member of its group, is refused
  POLL_INTERVAL_SECONDS  Poll interval in seconds, a whole number from 1 to 3600 (default 2)
  AGS_RESOLVE    Optional curl --resolve value for AGS
  ES_RESOLVE     Optional curl --resolve value for ES
  FETCH_RESULT   Set to 1 to fetch GET /v1/executions/{run_id}/result after terminal success
EOF
}

write_summary() {
  if [[ -z "${SUMMARY_PATH}" ]]; then
    return 0
  fi

  python3 -I - <<'PY' \
    "${SUMMARY_PATH}" \
    "${OK}" \
    "${FAILED_PHASE}" \
    "${FAILURE_CATEGORY}" \
    "${MESSAGE}" \
    "${ERROR_CODE}" \
    "${HTTP_STATUS}" \
    "${NEXT_STEP}" \
    "${SPEC_PATH}" \
    "${WORKDIR}" \
    "${ARTIFACT_DIGEST}" \
    "${INTENT_DIGEST}" \
    "${DERIVATION_SPEC_DIGEST}" \
    "${BUILD_LOG_DIGEST}" \
    "${RUN_ID}" \
    "${STATE}" \
    "${TERMINAL}" \
    "${EXIT_CODE_JSON}" \
    "${LOGS_PATH}" \
    "${LOGS_AVAILABLE}" \
    "${RESULT_PATH}" \
    "${RESULT_AVAILABLE}" \
    "${RESULT_BYTES}"
import json
import os
import pathlib
import sys
import tempfile

summary_path = pathlib.Path(sys.argv[1])
http_status = sys.argv[7]
payload = {
    "ok": sys.argv[2] == "true",
    "failed_phase": sys.argv[3],
    "failure_category": sys.argv[4],
    "message": sys.argv[5],
    "error_code": sys.argv[6],
    "http_status": int(http_status) if http_status else None,
    "next_step": sys.argv[8],
    "spec_path": sys.argv[9],
    "workdir": sys.argv[10],
    "artifact_digest": sys.argv[11],
    "intent_digest": sys.argv[12],
    "derivation_spec_digest": sys.argv[13],
    "build_log_digest": sys.argv[14],
    "run_id": sys.argv[15],
    "state": sys.argv[16],
    "terminal": sys.argv[17] == "true",
    "exit_code": None if sys.argv[18] == "null" else json.loads(sys.argv[18]),
    "logs_path": sys.argv[19],
    "logs_available": sys.argv[20] == "true",
    "result_path": sys.argv[21],
    "result_available": sys.argv[22] == "true",
    "result_bytes": int(sys.argv[23]),
}
text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
descriptor, temporary_path = tempfile.mkstemp(
    prefix=summary_path.name + ".",
    suffix=".tmp",
    dir=str(summary_path.parent),
)
try:
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.replace(temporary_path, summary_path)
except BaseException:
    try:
        os.unlink(temporary_path)
    except OSError:
        pass
    raise
PY
}

finalize() {
  local exit_code=$?
  local saved_run_id=""
  local run_id_word=""
  local report_code=""
  local report_heading=""
  if [[ "${BASH_SUBSHELL:-0}" != "0" ]]; then
    trap - EXIT
    exit "${exit_code}"
  fi
  trap '' INT TERM HUP
  # On macOS /bin/bash 3.2.57, trap '' PIPE here is a no-op when PIPE was
  # already ignored before the signal; clear it first so setting it re-installs SIG_IGN.
  trap - PIPE; trap '' PIPE
  client_stop_active_request
  client_cleanup_request_status_files

  if [[ "${SUBMIT_IN_FLIGHT}" == "true" && -z "${RUN_ID}" ]]; then
    if [[ -z "${submit_status}" || "${submit_status}" == "202" ]]; then
      run_id_word=""
      if [[ -z "${submit_status}" ]]; then
        run_id_word="strict"
      fi
      if saved_run_id="$(client_subshell_prepare; client_submit_response_run_id "${SUBMIT_RESPONSE_PATH}" "${run_id_word}" 2>/dev/null)"; then
        RUN_ID="${saved_run_id}"
        HTTP_STATUS="${submit_status}"
        ERROR_CODE=""
        SUBMIT_IN_FLIGHT="false"
      fi
    fi
  fi

  if [[ "${SUBMIT_IN_FLIGHT}" == "true" && -z "${RUN_ID}" ]]; then
    FAILED_PHASE="submit"
    MESSAGE="$(client_subshell_prepare; client_interrupted_submit_message "${submit_status}")"
    ERROR_CODE=""
    if [[ -z "${submit_status}" ]]; then
      ERROR_CODE="curl_error"
    fi
    HTTP_STATUS="${submit_status}"
    FAILURE_CATEGORY="$(client_subshell_prepare; client_category_readiness)"
    NEXT_STEP="$(client_subshell_prepare; client_interrupted_submit_next_step "${FAILURE_CATEGORY}" "${submit_status}")"
    OK="false"
  fi

  if [[ "${OK}" != "true" && -z "${FAILED_PHASE}" && -z "${RUN_ID}" ]]; then
    if [[ "${STEP_FAILED}" != "true" ]]; then
      FAILED_PHASE="${CURRENT_PHASE}"
      FAILURE_CATEGORY="$(client_subshell_prepare; client_category_readiness)"
      MESSAGE="the execution loop was stopped during ${FAILED_PHASE}; nothing was submitted"
      NEXT_STEP="$(client_subshell_prepare; client_stopped_before_submit_next_step)"
      ERROR_CODE=""
      HTTP_STATUS=""
      STOPPED_BEFORE_SUBMIT="true"
    fi
  fi

  if [[ "${LOGS_AVAILABLE}" != "true" && -f "${LOGS_PATH}" ]]; then
    LOGS_AVAILABLE="true"
  fi

  if [[ "${OK}" != "true" && -z "${FAILED_PHASE}" && -n "${RUN_ID}" ]]; then
    FAILED_PHASE="execution"
    FAILURE_CATEGORY="$(client_subshell_prepare; client_category_execution)"
    if [[ "${TERMINAL}" == "true" ]]; then
      MESSAGE="the run has ended, but the execution loop stopped before it reported how"
    else
      MESSAGE="the execution loop stopped before it saw how the run ended"
      STOPPED_RUN_STILL_RUNNING="true"
    fi
    NEXT_STEP="$(client_subshell_prepare; client_run_outcome_next_step "${RUN_ID}" "${TERMINAL}")"
    # After an unbound variable, bash 3.2 gives the EXIT trap the status 0.
    if [[ "${exit_code}" == "0" ]]; then
      exit_code=1
    fi
  fi

  if [[ "${OK}" != "true" && -z "${FAILED_PHASE}" ]]; then
    FAILED_PHASE="internal"
  fi
  if [[ "${OK}" != "true" && -z "${FAILURE_CATEGORY}" ]]; then
    FAILURE_CATEGORY="$(client_subshell_prepare; client_category_input)"
  fi
  if [[ "${OK}" != "true" && -z "${MESSAGE}" ]]; then
    MESSAGE="execution loop failed"
  fi
  if [[ "${OK}" != "true" && -z "${NEXT_STEP}" ]]; then
    if [[ -n "${RUN_ID}" ]]; then
      NEXT_STEP="$(client_subshell_prepare; client_next_step_for_run_after_accept "${RUN_ID}" "${TERMINAL}" "${FAILURE_CATEGORY}" "${FAILED_PHASE}")"
    else
      NEXT_STEP="$(client_subshell_prepare; client_next_step_for_category "${FAILURE_CATEGORY}" "${FAILED_PHASE}")"
    fi
  fi
  if [[ "${OK}" != "true" ]]; then
    # A signal to the whole process group also ends the commands that read these
    # two, and can leave them empty. summary.json needs a value for each.
    EXIT_CODE_JSON="${EXIT_CODE_JSON:-null}"
    RESULT_BYTES="${RESULT_BYTES:-0}"
  fi

  if [[ "${OK}" != "true" && "${CLIENT_FAILURE_REPORTED}" != "true" ]]; then
    if [[ "${FAILED_PHASE}" == "submit" || -n "${RUN_ID}" || "${STOPPED_BEFORE_SUBMIT}" == "true" ]]; then
      report_code="${HTTP_STATUS:+${ERROR_CODE}}"
      report_heading=""
      if [[ "${STOPPED_RUN_STILL_RUNNING}" == "true" ]]; then
        report_heading="execution loop: stopped"
      fi
      if ! client_print_failure_report "${FAILED_PHASE}" "${FAILURE_CATEGORY}" "${MESSAGE}" "${NEXT_STEP}" \
        "${HTTP_STATUS}" "${report_code}" "${report_heading}"; then
        :
      fi
    fi
  fi
  if ! write_summary 2>/dev/null; then
    printf 'execution loop: could not write summary %s\n' "${SUMMARY_PATH}" | cat >&2 2>/dev/null || true
  fi
  exit "${exit_code}"
}

trap finalize EXIT
trap 'STEP_FAILED="true"' ERR
# A closed output pipe, as when `tee` dies with the signal, must not end the
# trap with SIGPIPE before it has written summary.json and exited cleanly.
trap '' PIPE

# Pause between status polls. A SIGINT sent to this script alone ends it, as
# Ctrl-C sent to the whole process group does. The trap covers only the sleep
# and not the loop's command substitutions, where bash 5.2 can end the script
# with a syntax error when a trap runs.
pause_for_poll_interval() {
  trap 'trap - INT; kill -INT "$$"' INT
  sleep "${POLL_INTERVAL_SECONDS}"
  client_default_signals INT
}

record_failure() {
  local phase=$1
  local message=$2
  local error_code=${3:-}
  local http_status=${4:-}
  local failure_category=${5:-}
  local next_step=${6:-}

  if (( ${#message} > SUMMARY_MESSAGE_MAX_LENGTH )); then
    message="${message:0:$(( SUMMARY_MESSAGE_MAX_LENGTH - ${#SUMMARY_MESSAGE_CUT_NOTICE} ))}${SUMMARY_MESSAGE_CUT_NOTICE}"
  fi
  MESSAGE="${message}"
  ERROR_CODE="${error_code}"
  HTTP_STATUS="${http_status}"
  FAILURE_CATEGORY="${failure_category}"
  NEXT_STEP="${next_step}"
  OK="false"
  # After the other fields: finalize takes a failure with a phase as recorded.
  FAILED_PHASE="${phase}"
  # Last, so that an end before this line still finds submit in flight.
  SUBMIT_IN_FLIGHT="false"
}

fail_phase() {
  record_failure "$@"
  write_summary
  exit 1
}

progress_line() {
  local phase=$1
  local line=$2

  if write_stdout_line "${line}"; then
    return 0
  fi
  if [[ "${OK}" != "true" ]]; then
    OK="false"
    FAILED_PHASE="${phase}"
    FAILURE_CATEGORY="output write failure"
    MESSAGE="progress output could not be written"
    if [[ -n "${RUN_ID}" ]]; then
      NEXT_STEP="$(client_subshell_prepare; client_run_outcome_next_step "${RUN_ID}" "${TERMINAL}")"
    else
      NEXT_STEP="Restore the script's output reader and retry ${phase}."
    fi
  fi
  write_summary
  exit 1
}

# Bash 3.2 keeps a failed builtin write in its stream buffer, which later
# command substitutions capture. Printing through cat keeps that buffer out
# of the script and reports a closed stdout as a nonzero status.
write_stdout_line() {
  printf '%s\n' "$1" | cat 2>/dev/null
}

require_env() {
  local name=$1
  local category

  if [[ -z "${!name:-}" ]]; then
    category="$(client_subshell_prepare; client_category_input)"
    client_report_local_failure "internal" "${category}" "${name} is required"
    fail_phase "internal" "${name} is required" "" "" "${category}" \
      "$(client_subshell_prepare; client_next_step_for_category "${category}" "internal")"
  fi
}

require_readable() {
  local path=$1
  local label=$2
  local category

  if [[ ! -r "${path}" ]]; then
    category="$(client_subshell_prepare; client_category_input)"
    client_report_local_failure "internal" "${category}" "${label} must point to a readable file: ${path}"
    fail_phase "internal" "${label} must point to a readable file: ${path}" "" "" "${category}" \
      "$(client_subshell_prepare; client_next_step_for_category "${category}" "internal")"
  fi
}

json_get() {
  local path=$1
  local python_expr=$2
  python3 -I - <<'PY' "${path}" "${python_expr}"
import json
import pathlib
import sys

payload = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
result = eval(sys.argv[2], {"payload": payload})
if result is None:
    print("")
else:
    print(result)
PY
}

json_error_fields() {
  local path=$1
  python3 -I - <<'PY' "${path}"
import json
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
try:
    payload = json.loads(path.read_text(encoding="utf-8"))
except Exception:
    print("")
    print("")
    raise SystemExit(0)

code = payload.get("code", "")
message = payload.get("message") or payload.get("error") or ""
print(code)
print(message)
PY
}

curl_json() {
  local method=$1
  local url=$2
  local body_path=$3
  local response_path=$4
  local resolve_value=$5
  local stderr_path=$6
  local status_var=$7

  client_run_request "${method}" "${url}" "${body_path}" "${response_path}" "${resolve_value}" "${CALLER_CERT}" "${CALLER_KEY}" "${stderr_path}" "${status_var}"
}

write_phase_http_error() {
  local phase=$1
  local status=$2
  local response_path=$3
  local fallback=$4

  local code
  local message
  local category
  local next_step
  local body

  code="$(client_subshell_prepare; client_response_error_code "${response_path}")"
  message="$(client_subshell_prepare; client_response_error_message "${response_path}")"
  body="$(client_subshell_prepare; client_trimmed_file "${response_path}")"
  if [[ -z "${message}" ]]; then
    message="${fallback}"
  fi

  category="$(client_subshell_prepare; client_category_for_http_failure "${phase}" "${status}" "${code}" "${body}")"
  if [[ -n "${RUN_ID}" ]]; then
    next_step="$(client_subshell_prepare; client_next_step_for_http_failure_after_accept \
      "${phase}" "${status}" "${code}" "${category}" "${RUN_ID}" "${TERMINAL}")"
  else
    next_step="$(client_subshell_prepare; client_next_step_for_http_failure "${phase}" "${status}" "${code}" "${category}")"
  fi
  record_failure "${phase}" "${message}" "${code}" "${status}" "${category}" "${next_step}"
  client_print_failure_report "${phase}" "${category}" "${MESSAGE}" "${next_step}" "${status}" "${code}"
  printf 'response:\n' >&2
  client_print_payload "${response_path}" >&2
  write_summary
  exit 1
}

write_phase_transport_error() {
  local phase=$1
  local curl_exit=$2
  local stderr_path=$3
  local url=$4
  local category
  local next_step
  local detail
  local error_code="curl_error"
  local failure_exit=1

  category="$(client_subshell_prepare; client_category_for_transport_failure "${curl_exit}" "${stderr_path}")"
  detail="$(client_subshell_prepare; client_trimmed_file "${stderr_path}")"
  if client_transport_failure_is_temporary_file_failure "${curl_exit}"; then
    detail="$(client_subshell_prepare; client_temporary_file_failure_message)"
    error_code="temporary_file_error"
    failure_exit="${CLIENT_TEMPORARY_FILE_EXIT_CODE}"
    if [[ -n "${RUN_ID}" ]]; then
      failure_exit=1
    fi
  elif [[ -z "${detail}" ]]; then
    detail="curl failed for ${url}"
  fi
  if [[ -n "${RUN_ID}" ]]; then
    next_step="$(client_subshell_prepare; client_next_step_for_transport_failure_after_accept \
      "${phase}" "${curl_exit}" "${category}" "${RUN_ID}" "${TERMINAL}")"
  else
    next_step="$(client_subshell_prepare; client_next_step_for_transport_failure "${phase}" "${curl_exit}" "${detail}" "${category}")"
  fi

  record_failure "${phase}" "${detail}" "${error_code}" "" "${category}" "${next_step}"
  client_print_failure_report "${phase}" "${category}" "${MESSAGE}" "${next_step}"
  if [[ -s "${stderr_path}" ]]; then
    printf 'curl stderr:\n' >&2
    cat "${stderr_path}" >&2
  fi
  write_summary
  exit "${failure_exit}"
}

fail_local_phase() {
  local phase=$1
  local category=$2
  local message=$3
  local error_code=${4:-}
  local http_status=${5:-}
  local next_step
  next_step=${6:-}

  if [[ -z "${next_step}" ]]; then
    if [[ -n "${RUN_ID}" ]]; then
      next_step="$(client_subshell_prepare; client_next_step_for_run_after_accept "${RUN_ID}" "${TERMINAL}" "${category}" "${phase}")"
    else
      next_step="$(client_subshell_prepare; client_next_step_for_category "${category}" "${phase}")"
    fi
  fi
  record_failure "${phase}" "${message}" "${error_code}" "${http_status}" "${category}" "${next_step}"
  client_print_failure_report "${phase}" "${category}" "${MESSAGE}" "${next_step}" "${http_status}" "${error_code}"
  write_summary
  exit 1
}

parse_status_snapshot() {
  python3 -I - <<'PY' "${STATUS_PATH}"
import json
import pathlib
import sys

try:
    payload = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception:
    raise SystemExit(1)
if not isinstance(payload, dict):
    raise SystemExit(1)

abstract_state = payload.get("status", "")
terminal = bool(payload.get("terminal"))
exit_code = payload.get("exit_code", None)
print(abstract_state)
print("true" if terminal else "false")
print("null" if exit_code is None else json.dumps(exit_code))
PY
}

compute_file_digest() {
  python3 -I - <<'PY' "$1"
import hashlib
import pathlib
import sys

data = pathlib.Path(sys.argv[1]).read_bytes()
print("sha256:" + hashlib.sha256(data).hexdigest())
PY
}

fail_usage() {
  local message=$1
  local category

  usage >&2
  category="$(client_subshell_prepare; client_category_input)"
  client_report_local_failure "internal" "${category}" "${message}"
  fail_phase "internal" "${message}" "" "" "${category}" \
    "$(client_subshell_prepare; client_next_step_for_category "${category}" "internal")"
}

# Options may stand before or after the input spec path; "--" ends them.
spec_arg=""
spec_arg_count=0
options_done="false"
while (( $# > 0 )); do
  if [[ "${options_done}" == "true" ]]; then
    spec_arg=$1
    spec_arg_count=$(( spec_arg_count + 1 ))
    shift
    continue
  fi
  case "$1" in
    -h|--help)
      usage
      OK="true"
      exit 0
      ;;
    --artifact-digest|--artifact-digest=*)
      if [[ "${RUN_BY_DIGEST}" == "true" ]]; then
        fail_usage "--artifact-digest is given more than once"
      fi
      RUN_BY_DIGEST="true"
      if [[ "$1" == "--artifact-digest" ]]; then
        if (( $# < 2 )); then
          fail_usage "--artifact-digest needs the digest of a published artifact"
        fi
        ARTIFACT_DIGEST_OPTION=$2
        shift 2
      else
        ARTIFACT_DIGEST_OPTION=${1#--artifact-digest=}
        shift
      fi
      ;;
    --)
      options_done="true"
      shift
      ;;
    -*)
      fail_usage "unknown option: $1"
      ;;
    *)
      spec_arg=$1
      spec_arg_count=$(( spec_arg_count + 1 ))
      shift
      ;;
  esac
done

if (( spec_arg_count > 1 )); then
  fail_usage "expected one input spec path, got ${spec_arg_count}"
fi
if [[ "${RUN_BY_DIGEST}" == "true" ]] && ! client_artifact_digest_is_valid "${ARTIFACT_DIGEST_OPTION}"; then
  fail_usage "--artifact-digest must be sha256: and 64 lower-case hex characters: ${ARTIFACT_DIGEST_OPTION}"
fi

SPEC_PATH="${spec_arg:-${LOOP_SPEC:-}}"
if [[ -z "${SPEC_PATH}" ]]; then
  usage >&2
  fail_phase "internal" "input spec path is required"
fi

if [[ "${RUN_BY_DIGEST}" != "true" ]]; then
  require_env AGS_URL
fi
require_env ES_URL
require_env CA_CERT
require_env CALLER_CERT
require_env CALLER_KEY

require_readable "${CA_CERT}" "CA_CERT"
require_readable "${CALLER_CERT}" "CALLER_CERT"
require_readable "${CALLER_KEY}" "CALLER_KEY"
require_readable "${SPEC_PATH}" "input spec"
require_readable "${CANONICALIZE_JSON}" "canonicalize_json.py"
client_require_json_file_or_die "internal" "input spec" "${SPEC_PATH}"
client_validate_integer_setting "internal" "POLL_INTERVAL_SECONDS" "${POLL_INTERVAL_SECONDS}" 1 3600

SPEC_PATH="$(client_subshell_prepare; python3 -I - <<'PY' "${SPEC_PATH}"
import pathlib
import sys
print(pathlib.Path(sys.argv[1]).resolve())
PY
)"

SPEC_NAME="$(client_subshell_prepare; python3 -I - <<'PY' "${SPEC_PATH}"
import json
import pathlib
import re
import sys

spec_path = pathlib.Path(sys.argv[1]).resolve()
payload = json.loads(spec_path.read_text(encoding="utf-8"))
name = str(payload.get("name") or spec_path.stem).strip()
name = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-")
print(name or "execution-loop")
PY
)"

timestamp="$(client_subshell_prepare; date -u +%Y%m%dT%H%M%SZ)"
workdir_name="${SPEC_NAME}-${timestamp}"
workdir_base_setting=""
if [[ -z "${WORKDIR_BASE:-}" ]]; then
  WORKDIR_BASE="${TMPDIR:-/tmp}"
  workdir_name="execution-loop-${workdir_name}"
else
  workdir_base_setting="WORKDIR_BASE"
fi
WORKDIR="$(client_subshell_prepare; client_make_output_folder_or_die "internal" "${WORKDIR_BASE}" "${workdir_name}" "${workdir_base_setting}")"

SUMMARY_PATH="${WORKDIR}/summary.json"
INPUT_COPY_PATH="${WORKDIR}/input.json"
INTENT_PATH="${WORKDIR}/intent.json"
DERIVATION_SPEC_PATH="${WORKDIR}/derivation-spec.json"
BUILD_LOG_PATH="${WORKDIR}/build.log"
COMPUTED_DIGESTS_PATH="${WORKDIR}/computed-digests.json"
PUBLISH_JSON_PATH="${WORKDIR}/publish.json"
PUBLISH_RESPONSE_PATH="${WORKDIR}/publish-response.json"
PREPARE_JSON_PATH="${WORKDIR}/prepare.json"
PREPARE_RESPONSE_PATH="${WORKDIR}/prepare-response.json"
SUBMIT_JSON_PATH="${WORKDIR}/submit.json"
SUBMIT_RESPONSE_PATH="${WORKDIR}/submit-response.json"
STATUS_PATH="${WORKDIR}/status.json"
LOGS_PATH="${WORKDIR}/logs.txt"
RESULT_PATH="${WORKDIR}/result.tar.gz"

cp "${SPEC_PATH}" "${INPUT_COPY_PATH}"

python3 -I - <<'PY' "${SPEC_PATH}" "${WORKDIR}" "${RUN_BY_DIGEST}"
import json
import pathlib
import sys

spec_path = pathlib.Path(sys.argv[1]).resolve()
workdir = pathlib.Path(sys.argv[2]).resolve()
run_by_digest = sys.argv[3] == "true"
payload = json.loads(spec_path.read_text(encoding="utf-8"))
spec_dir = spec_path.parent

# A run by digest publishes nothing, so it needs none of the publish inputs.
intent = payload.get("intent")
if intent is None and not run_by_digest:
    raise SystemExit("input spec must contain intent")

derivation_spec = payload.get("derivation_spec")
if derivation_spec is None:
    raise SystemExit("input spec must contain derivation_spec")

raw_derivation_path = workdir / "derivation-spec.raw.json"
raw_derivation_path.write_text(json.dumps(derivation_spec, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
if run_by_digest:
    raise SystemExit(0)

raw_intent_path = workdir / "intent.raw.json"
raw_intent_path.write_text(json.dumps(intent, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")

build_log = payload.get("build_log", {})
resolved_payload_path = spec_dir.joinpath(payload["payload_path"]).resolve() if not pathlib.Path(payload["payload_path"]).is_absolute() else pathlib.Path(payload["payload_path"]).resolve()
if not resolved_payload_path.is_file():
    raise SystemExit(f"payload_path must point to a file: {resolved_payload_path}")

resolved_build_log_path = None
if "path" in build_log:
    candidate = pathlib.Path(build_log["path"])
    if not candidate.is_absolute():
        candidate = spec_dir.joinpath(candidate)
    resolved_build_log_path = candidate.resolve()
    if not resolved_build_log_path.is_file():
        raise SystemExit(f"build_log.path must point to a file: {resolved_build_log_path}")

metadata = {
    "payload_path": str(resolved_payload_path),
    "build_log_path": "" if resolved_build_log_path is None else str(resolved_build_log_path),
    "build_log_inline": build_log.get("inline", ""),
}
(workdir / "spec-metadata.json").write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY

python3 -I "${CANONICALIZE_JSON}" canonicalize "${WORKDIR}/derivation-spec.raw.json" > "${DERIVATION_SPEC_PATH}"
DERIVATION_SPEC_DIGEST="$(client_subshell_prepare; python3 -I "${CANONICALIZE_JSON}" digest "${DERIVATION_SPEC_PATH}")"

if [[ "${RUN_BY_DIGEST}" != "true" ]]; then
  python3 -I "${CANONICALIZE_JSON}" canonicalize "${WORKDIR}/intent.raw.json" > "${INTENT_PATH}"
  INTENT_DIGEST="$(client_subshell_prepare; python3 -I "${CANONICALIZE_JSON}" digest "${INTENT_PATH}")"

  RESOLVED_PAYLOAD_PATH="$(client_subshell_prepare; json_get "${WORKDIR}/spec-metadata.json" 'payload["payload_path"]')"
  require_readable "${RESOLVED_PAYLOAD_PATH}" "payload_path"

  resolved_build_log_path="$(client_subshell_prepare; json_get "${WORKDIR}/spec-metadata.json" 'payload["build_log_path"]')"
  build_log_inline="$(client_subshell_prepare; json_get "${WORKDIR}/spec-metadata.json" 'payload["build_log_inline"]')"
  if [[ -n "${resolved_build_log_path}" ]]; then
    cp "${resolved_build_log_path}" "${BUILD_LOG_PATH}"
  elif [[ -n "${build_log_inline}" ]]; then
    printf '%s' "${build_log_inline}" > "${BUILD_LOG_PATH}"
  else
    : > "${BUILD_LOG_PATH}"
  fi
  BUILD_LOG_DIGEST="$(client_subshell_prepare; compute_file_digest "${BUILD_LOG_PATH}")"

  python3 -I - <<'PY' \
    "${COMPUTED_DIGESTS_PATH}" \
    "${INTENT_DIGEST}" \
    "${DERIVATION_SPEC_DIGEST}" \
    "${BUILD_LOG_DIGEST}" \
    "${INTENT_PATH}" \
    "${DERIVATION_SPEC_PATH}" \
    "${BUILD_LOG_PATH}"
import json
import pathlib
import sys

payload = {
    "intent_digest": sys.argv[2],
    "derivation_spec_digest": sys.argv[3],
    "build_log_digest": sys.argv[4],
    "intent_path": sys.argv[5],
    "derivation_spec_path": sys.argv[6],
    "build_log_path": sys.argv[7],
}
pathlib.Path(sys.argv[1]).write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
fi

python3 -I - <<'PY' \
  "${SPEC_PATH}" \
  "${PUBLISH_JSON_PATH}" \
  "${PREPARE_JSON_PATH}" \
  "${SUBMIT_JSON_PATH}" \
  "${RESOLVED_PAYLOAD_PATH}" \
  "${INTENT_DIGEST}" \
  "${DERIVATION_SPEC_DIGEST}" \
  "${BUILD_LOG_DIGEST}" \
  "${RUN_BY_DIGEST}" \
  "${ARTIFACT_DIGEST_OPTION}"
import base64
import json
import pathlib
import sys

spec_path = pathlib.Path(sys.argv[1]).resolve()
publish_path = pathlib.Path(sys.argv[2]).resolve()
prepare_path = pathlib.Path(sys.argv[3]).resolve()
submit_path = pathlib.Path(sys.argv[4]).resolve()
intent_digest = sys.argv[6]
derivation_spec_digest = sys.argv[7]
build_log_digest = sys.argv[8]
run_by_digest = sys.argv[9] == "true"
artifact_digest = sys.argv[10] if run_by_digest else ""

spec = json.loads(spec_path.read_text(encoding="utf-8"))
publish = spec["publish"]
prepare = spec.get("prepare", {})
submit = spec.get("submit", {})
if "caller" in publish:
    raise SystemExit("publish.caller is no longer supported; caller identity comes from CALLER_CERT/CALLER_KEY")

publish_request = None
if not run_by_digest:
    payload_path = pathlib.Path(sys.argv[5]).resolve()
    artifact_payload_b64 = base64.b64encode(payload_path.read_bytes()).decode("ascii")

    publish_request = {
        "artifact_payload_b64": artifact_payload_b64,
        "artifact": {
            "artifact_type": publish["artifact_type"],
            "intent_digest": intent_digest,
        },
        "publication": {
            "policy_decisions": publish["provenance"]["policy_decisions"],
            "build_log_digest": build_log_digest,
        },
        "admission": {
            "runtime": publish["runtime_interface"],
            "access": {
                "network_access": publish["access"]["network_access"],
            },
            "derivation": {
                "derivation_spec_digest": derivation_spec_digest,
                "output_id": publish["derivation"]["output_id"],
            },
            "workload": {
                "target_platform": publish.get("workload", {}).get("target_platform", ""),
            },
        },
    }

# A published run fills in artifact_digest after AGS answers; a run by digest
# names it from the start.
invocation = {
    "schema_version": "v1",
    "artifact_digest": artifact_digest,
    "derivation_spec_digest": derivation_spec_digest,
    "output_id": publish["derivation"]["output_id"],
}

env = prepare.get("env")
if env:
    invocation["env"] = env

annotations = prepare.get("annotations") or submit.get("annotations")
if annotations:
    invocation["annotations"] = annotations

prepare_request = {
    "schema_version": "v1",
    "invocation": invocation,
}

submit_request = {
    "schema_version": "v1",
    "invocation": dict(invocation),
}

mode = submit.get("mode")
if mode:
    submit_request["mode"] = mode

resources = submit.get("resources")
if resources:
    submit_request["resources"] = resources

if "timeout_seconds" in submit:
    submit_request["timeout_seconds"] = submit["timeout_seconds"]

if publish_request is not None:
    publish_path.write_text(json.dumps(publish_request, indent=2, sort_keys=True) + "\n", encoding="utf-8")
prepare_path.write_text(json.dumps(prepare_request, indent=2, sort_keys=True) + "\n", encoding="utf-8")
submit_path.write_text(json.dumps(submit_request, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY

CURRENT_PHASE="publish"
progress_line "publish" "workdir=${WORKDIR}"

if [[ "${RUN_BY_DIGEST}" == "true" ]]; then
  ARTIFACT_DIGEST="${ARTIFACT_DIGEST_OPTION}"
  progress_line "publish" "publish: skipped artifact_digest=${ARTIFACT_DIGEST}"
else
  publish_status=""
  publish_stderr="${WORKDIR}/publish.stderr"
  if curl_json POST "${AGS_URL}/v1/artifacts:publish" "${PUBLISH_JSON_PATH}" "${PUBLISH_RESPONSE_PATH}" "${AGS_RESOLVE:-}" "${publish_stderr}" publish_status; then
    :
  else
    curl_exit=$?
    write_phase_transport_error "publish" "${curl_exit}" "${publish_stderr}" "${AGS_URL}/v1/artifacts:publish"
  fi
  HTTP_STATUS="${publish_status}"
  if [[ "${publish_status}" != "200" ]]; then
    write_phase_http_error "publish" "${publish_status}" "${PUBLISH_RESPONSE_PATH}" "publish request failed"
  fi

  publish_digest_status=0
  publish_digest="$(client_subshell_prepare; client_publish_response_artifact_digest "${PUBLISH_RESPONSE_PATH}")" || publish_digest_status=$?
  case "${publish_digest_status}" in
    0)
      ARTIFACT_DIGEST="${publish_digest}"
      ;;
    1)
      publish_digest_message="publish response did not include artifact_digest"
      fail_local_phase "publish" "$(client_subshell_prepare; client_category_readiness)" \
        "${publish_digest_message}" "invalid_publish_response" "${publish_status}"
      ;;
    2)
      publish_digest_message="AGS publish answer is not usable: artifact_digest must be sha256: and 64 lower-case hex characters: ${publish_digest}"
      fail_local_phase "publish" "$(client_subshell_prepare; client_category_readiness)" \
        "${publish_digest_message}" "invalid_publish_response" "${publish_status}"
      ;;
    3)
      publish_digest_message="AGS answer to publish is not usable because it is not a JSON object"
      fail_local_phase "publish" "$(client_subshell_prepare; client_category_readiness)" \
        "${publish_digest_message}" "invalid_publish_response" "${publish_status}"
      ;;
    *)
      publish_digest_message="AGS answer to publish could not be read because the JSON reader failed"
      fail_local_phase "publish" "$(client_subshell_prepare; client_category_readiness)" \
        "${publish_digest_message}" "invalid_publish_response" "${publish_status}"
      ;;
  esac
  progress_line "publish" "publish: success artifact_digest=${ARTIFACT_DIGEST}"

  python3 -I - <<'PY' "${PREPARE_JSON_PATH}" "${SUBMIT_JSON_PATH}" "${ARTIFACT_DIGEST}"
import json
import pathlib
import sys

prepare_path = pathlib.Path(sys.argv[1])
submit_path = pathlib.Path(sys.argv[2])
artifact_digest = sys.argv[3]

for path in (prepare_path, submit_path):
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["invocation"]["artifact_digest"] = artifact_digest
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
fi

CURRENT_PHASE="prepare"
prepare_status=""
prepare_stderr="${WORKDIR}/prepare.stderr"
if curl_json POST "${ES_URL}/v1/executions:prepare" "${PREPARE_JSON_PATH}" "${PREPARE_RESPONSE_PATH}" "${ES_RESOLVE:-}" "${prepare_stderr}" prepare_status; then
  :
else
  curl_exit=$?
  write_phase_transport_error "prepare" "${curl_exit}" "${prepare_stderr}" "${ES_URL}/v1/executions:prepare"
fi
HTTP_STATUS="${prepare_status}"
if [[ "${prepare_status}" != "200" ]]; then
  write_phase_http_error "prepare" "${prepare_status}" "${PREPARE_RESPONSE_PATH}" "prepare request failed"
fi

prepare_success="$(client_subshell_prepare; json_get "${PREPARE_RESPONSE_PATH}" 'payload.get("success", False)')"
if [[ "${prepare_success}" != "True" ]]; then
  fail_local_phase "prepare" "$(client_subshell_prepare; client_category_readiness)" \
    "prepare response was not successful" "prepare_unsuccessful" "${prepare_status}"
fi
progress_line "prepare" "prepare: success"

submit_stderr="${WORKDIR}/submit.stderr"
SUBMIT_IN_FLIGHT="true"
if curl_json POST "${ES_URL}/v1/executions:submit" "${SUBMIT_JSON_PATH}" "${SUBMIT_RESPONSE_PATH}" "${ES_RESOLVE:-}" "${submit_stderr}" submit_status; then
  :
else
  curl_exit=$?
  write_phase_transport_error "submit" "${curl_exit}" "${submit_stderr}" "${ES_URL}/v1/executions:submit"
fi
HTTP_STATUS="${submit_status}"
if [[ "${submit_status}" != "202" ]]; then
  write_phase_http_error "submit" "${submit_status}" "${SUBMIT_RESPONSE_PATH}" "submit request failed"
fi

# ES answered 202, so a body without a readable string run_id is a missing
# run_id: the run may have started, and the loop must say so instead of
# stopping here.
RUN_ID="$(client_subshell_prepare; client_submit_response_run_id "${SUBMIT_RESPONSE_PATH}" 2>/dev/null)" || RUN_ID=""
if [[ -z "${RUN_ID}" ]]; then
  submit_ambiguity_next_step="$(client_subshell_prepare; client_next_step_for_missing_run_id "$(client_subshell_prepare; client_category_readiness)")"
  fail_local_phase "submit" "$(client_subshell_prepare; client_category_readiness)" \
    "submit response omitted run_id" "invalid_submit_response" "${submit_status}" "${submit_ambiguity_next_step}"
fi
SUBMIT_IN_FLIGHT="false"
progress_line "submit" "submit: accepted run_id=${RUN_ID}"

deadline_seconds="$(client_subshell_prepare; python3 -I - <<'PY' "${SUBMIT_JSON_PATH}" "${DEFAULT_TIMEOUT_SECONDS}"
import json
import pathlib
import sys

payload = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if "timeout_seconds" not in payload:
    print(sys.argv[2])
else:
    print(payload["timeout_seconds"])
PY
)"
deadline_at=$(( $(client_subshell_prepare; date +%s) + deadline_seconds ))

while true; do
  now="$(client_subshell_prepare; date +%s)"
  if [[ "${TERMINAL}" != "true" ]] && (( now > deadline_at )); then
    fail_local_phase "execution" "$(client_subshell_prepare; client_category_execution)" \
      "execution status polling timed out" "execution_timeout" "" \
      "$(client_subshell_prepare; client_next_step_for_run_after_accept "${RUN_ID}" "${TERMINAL}" "$(client_subshell_prepare; client_category_execution)" "execution" "execution_timeout")"
  fi

  status_http=""
  status_stderr="${WORKDIR}/status.stderr"
  if curl_json GET "${ES_URL}/v1/executions/${RUN_ID}/status" "" "${STATUS_PATH}" "${ES_RESOLVE:-}" "${status_stderr}" status_http; then
    :
  else
    curl_exit=$?
    write_phase_transport_error "execution" "${curl_exit}" "${status_stderr}" "${ES_URL}/v1/executions/${RUN_ID}/status"
  fi
  HTTP_STATUS="${status_http}"

  case "${status_http}" in
    200)
      ;;
    404)
      write_phase_http_error "execution" "${status_http}" "${STATUS_PATH}" "execution status not found"
      ;;
    503)
      write_phase_http_error "execution" "${status_http}" "${STATUS_PATH}" "execution status unavailable"
      ;;
    *)
      write_phase_http_error "execution" "${status_http}" "${STATUS_PATH}" "unexpected execution status response"
      ;;
  esac

  parsed_status="$(client_subshell_prepare; parse_status_snapshot)"
  STATE="$(client_subshell_prepare; printf '%s\n' "${parsed_status}" | sed -n '1p')"
  TERMINAL="$(client_subshell_prepare; printf '%s\n' "${parsed_status}" | sed -n '2p')"
  EXIT_CODE_JSON="$(client_subshell_prepare; printf '%s\n' "${parsed_status}" | sed -n '3p')"
  if [[ "${TERMINAL}" == "true" && -z "${LOGS_RETRY_DEADLINE}" ]]; then
    LOGS_RETRY_DEADLINE=$(( $(client_subshell_prepare; date +%s) + POLL_INTERVAL_SECONDS + 10 ))
  fi

  if [[ "${TERMINAL}" != "true" && "${STATE}" == "submitted" ]]; then
    pause_for_poll_interval
    continue
  fi

  logs_http=""
  logs_stderr="${WORKDIR}/logs.stderr"
  logs_response_path="${WORKDIR}/logs.response"
  if curl_json GET "${ES_URL}/v1/executions/${RUN_ID}/logs" "" "${logs_response_path}" "${ES_RESOLVE:-}" "${logs_stderr}" logs_http; then
    :
  else
    curl_exit=$?
    write_phase_transport_error "logs" "${curl_exit}" "${logs_stderr}" "${ES_URL}/v1/executions/${RUN_ID}/logs"
  fi
  HTTP_STATUS="${logs_http}"
  logs_code=""
  if [[ "${logs_http}" == "409" ]]; then
    logs_code="$(client_subshell_prepare; client_response_error_code "${logs_response_path}")"
  fi

  if [[ "${TERMINAL}" != "true" && "${STATE}" == "running" ]]; then
    case "${logs_http}" in
      200)
        mv -f "${logs_response_path}" "${LOGS_PATH}"
        LOGS_AVAILABLE="true"
        ;;
      409)
        # How the run ends comes first: once it has ended, ES refuses such logs again.
        if [[ "${logs_code}" != "logs_unavailable" && "${logs_code}" != "logs_too_large" && "${logs_code}" != "logs_incomplete" ]]; then
          write_phase_http_error "logs" "${logs_http}" "${logs_response_path}" "unexpected logs response"
        fi
        ;;
      404)
        write_phase_http_error "logs" "${logs_http}" "${logs_response_path}" "execution logs not found"
        ;;
      503)
        write_phase_http_error "logs" "${logs_http}" "${logs_response_path}" "execution logs unavailable"
        ;;
      *)
        write_phase_http_error "logs" "${logs_http}" "${logs_response_path}" "unexpected logs response"
        ;;
    esac

    pause_for_poll_interval
    continue
  fi

  case "${logs_http}" in
    200)
      mv -f "${logs_response_path}" "${LOGS_PATH}"
      LOGS_AVAILABLE="true"
      ;;
    409)
      if [[ "${logs_code}" == "logs_incomplete" || "${logs_code}" == "logs_too_large" ]]; then
        # Asking again gives the same answer. A run that failed is reported as
        # that, below.
        if [[ "${EXIT_CODE_JSON}" == "0" ]]; then
          write_phase_http_error "logs" "${logs_http}" "${logs_response_path}" "execution logs refused"
        fi
      elif [[ "${logs_code}" != "logs_unavailable" ]]; then
        write_phase_http_error "logs" "${logs_http}" "${logs_response_path}" "unexpected logs response"
      elif [[ "${TERMINAL}" == "true" ]]; then
        if [[ -n "${LOGS_RETRY_DEADLINE}" ]] && (( $(client_subshell_prepare; date +%s) <= LOGS_RETRY_DEADLINE )); then
          pause_for_poll_interval
          continue
        fi
        # Through cat, so a closed stderr leaves no failed builtin write buffer in bash 3.2.
        if [[ "${LOGS_AVAILABLE}" == "true" ]]; then
          printf '%s\n' "logs: the run has ended and its last logs are gone; logs.txt can be incomplete" | cat >&2 2>/dev/null || true
        else
          printf '%s\n' "logs: the run has ended and its logs are gone" | cat >&2 2>/dev/null || true
        fi
      elif [[ "${LOGS_AVAILABLE}" != "true" ]]; then
        pause_for_poll_interval
        continue
      fi
      ;;
    404)
      write_phase_http_error "logs" "${logs_http}" "${logs_response_path}" "execution logs not found"
      ;;
    503)
      write_phase_http_error "logs" "${logs_http}" "${logs_response_path}" "execution logs unavailable"
      ;;
    *)
      write_phase_http_error "logs" "${logs_http}" "${logs_response_path}" "unexpected logs response"
      ;;
  esac

  if [[ "${EXIT_CODE_JSON}" == "null" ]]; then
    fail_local_phase "execution" "$(client_subshell_prepare; client_category_execution)" \
      "terminal execution did not report an exit code" "execution_failed" "${status_http}"
  fi
  if [[ "${EXIT_CODE_JSON}" != "0" ]]; then
    fail_local_phase "execution" "$(client_subshell_prepare; client_category_execution)" \
      "terminal exit code is ${EXIT_CODE_JSON}" "execution_failed" "${status_http}" \
      "$(client_subshell_prepare; client_next_step_for_run_after_accept "${RUN_ID}" "${TERMINAL}" "$(client_subshell_prepare; client_category_execution)" "execution" "exit_code_${EXIT_CODE_JSON}")"
  fi

  if [[ "${FETCH_RESULT:-0}" == "1" ]]; then
    result_http=""
    result_stderr="${WORKDIR}/result.stderr"
    deadline_at_result=$(( $(client_subshell_prepare; date +%s) + POLL_INTERVAL_SECONDS + 10 ))
    while true; do
      if curl_json GET "${ES_URL}/v1/executions/${RUN_ID}/result" "" "${RESULT_PATH}" "${ES_RESOLVE:-}" "${result_stderr}" result_http; then
        :
      else
        curl_exit=$?
        write_phase_transport_error "result" "${curl_exit}" "${result_stderr}" "${ES_URL}/v1/executions/${RUN_ID}/result"
      fi
      HTTP_STATUS="${result_http}"
      result_code=""
      if [[ "${result_http}" == "409" ]]; then
        result_code="$(client_subshell_prepare; client_response_error_code "${RESULT_PATH}")"
      fi
      case "${result_http}" in
        200)
          # The size first: after a signal in between, summary.json must not
          # call a result available and give it no bytes.
          RESULT_BYTES="$(client_subshell_prepare; wc -c < "${RESULT_PATH}" | tr -d '[:space:]')"
          RESULT_AVAILABLE="true"
          break
          ;;
        409)
          if [[ "${result_code}" != "result_unavailable" ]]; then
            write_phase_http_error "result" "${result_http}" "${RESULT_PATH}" "execution result unavailable"
          fi
          if (( $(client_subshell_prepare; date +%s) > deadline_at_result )); then
            write_phase_http_error "result" "${result_http}" "${RESULT_PATH}" "execution result unavailable"
          fi
          pause_for_poll_interval
          ;;
        404)
          write_phase_http_error "result" "${result_http}" "${RESULT_PATH}" "execution result not found"
          ;;
        503)
          write_phase_http_error "result" "${result_http}" "${RESULT_PATH}" "execution result unavailable"
          ;;
        *)
          write_phase_http_error "result" "${result_http}" "${RESULT_PATH}" "unexpected execution result response"
          ;;
      esac
    done
  fi

  OK="true"
  FAILED_PHASE=""
  FAILURE_CATEGORY=""
  MESSAGE="execution completed successfully"
  ERROR_CODE=""
  HTTP_STATUS="${status_http}"
  NEXT_STEP=""
  progress_line "execution" "execution: success run_id=${RUN_ID} exit_code=0"
  if [[ "${FETCH_RESULT:-0}" == "1" ]]; then
    progress_line "result" "result: success bytes=${RESULT_BYTES}"
  fi
  break
done

write_summary
exit 0
