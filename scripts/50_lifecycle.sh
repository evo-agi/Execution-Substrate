#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/internal/bringup.sh
source "${SCRIPT_DIR}/internal/bringup.sh"
# shellcheck source=scripts/internal/client_failures.sh
source "${SCRIPT_DIR}/internal/client_failures.sh"

WAIT_FOR_TERMINAL="${WAIT_FOR_TERMINAL:-0}"
TIMEOUT_SECONDS="${TIMEOUT_SECONDS:-120}"
POLL_INTERVAL_SECONDS="${POLL_INTERVAL_SECONDS:-2}"
DO_CANCEL="${DO_CANCEL:-0}"

required_envs=(
  RUN_ID
  ES_URL
  CA_CERT
  CALLER_CERT
  CALLER_KEY
)

for name in "${required_envs[@]}"; do
  client_require_env_or_die "lifecycle" "${name}" "false"
done

client_require_readable_file_or_die "lifecycle" "CA_CERT" "${CA_CERT}" "false"
client_require_readable_file_or_die "lifecycle" "CALLER_CERT" "${CALLER_CERT}" "false"
client_require_readable_file_or_die "lifecycle" "CALLER_KEY" "${CALLER_KEY}" "false"
client_validate_run_id_or_die "lifecycle" "${RUN_ID}" "false"
client_validate_integer_setting "lifecycle" "TIMEOUT_SECONDS" "${TIMEOUT_SECONDS}" 0 604800 "false"
client_validate_integer_setting "lifecycle" "POLL_INTERVAL_SECONDS" "${POLL_INTERVAL_SECONDS}" 1 3600 "false"

status_path=""
logs_path=""
status_stderr=""
logs_stderr=""
cancel_path=""
cancel_stderr=""
cleanup() {
  trap '' INT TERM HUP PIPE
  client_stop_active_request
  rm -f "${status_path}" "${logs_path}" "${status_stderr}" "${logs_stderr}" "${cancel_path}" "${cancel_stderr}"
  client_cleanup_request_status_files
}
trap cleanup EXIT
# A closed output pipe must not end the trap with SIGPIPE before temporary files are removed.
trap '' PIPE
client_create_temporary_file "lifecycle" status_path "true"
client_create_temporary_file "lifecycle" logs_path "true"
client_create_temporary_file "lifecycle" status_stderr "true"
client_create_temporary_file "lifecycle" logs_stderr "true"

status_url="${ES_URL}/v1/executions/${RUN_ID}/status"
logs_url="${ES_URL}/v1/executions/${RUN_ID}/logs"
cancel_url="${ES_URL}/v1/executions/${RUN_ID}:cancel"

fetch_status() {
  local status_http
  if client_run_request GET "${status_url}" "" "${status_path}" "$(resolve_value ES_RESOLVE)" "${CALLER_CERT}" "${CALLER_KEY}" "${status_stderr}" status_http; then
    :
  else
    curl_exit=$?
    client_report_transport_failure "lifecycle" "${curl_exit}" "${status_stderr}" "${status_url}" "true" "true"
    exit "${curl_exit}"
  fi

  if [[ "${status_http}" != "200" ]]; then
    client_report_http_failure "lifecycle" "${status_http}" "${status_path}" "false"
    exit 22
  fi
}

print_status_json() {
  client_print_request_line GET "${status_url}" "" "$(resolve_value ES_RESOLVE)" "${CALLER_CERT}" "${CALLER_KEY}"
  client_print_payload "${status_path}"
  printf '\n'
}

status_terminal() {
  python3 -I - <<'PY' "${status_path}"
import json
import pathlib
import sys

payload = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
raise SystemExit(0 if payload.get("terminal") is True else 1)
PY
}

parse_status_snapshot() {
  python3 -I - <<'PY' "${status_path}"
import json
import pathlib
import sys

payload = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
abstract_state = payload.get("status", "")
terminal = bool(payload.get("terminal"))
exit_code = payload.get("exit_code", None)
print(abstract_state)
print("true" if terminal else "false")
print("null" if exit_code is None else json.dumps(exit_code))
PY
}

print_logs() {
  client_print_request_line GET "${logs_url}" "" "$(resolve_value ES_RESOLVE)" "${CALLER_CERT}" "${CALLER_KEY}"
  cat "${logs_path}"
  printf '\n\n'
}

deadline=$((SECONDS + TIMEOUT_SECONDS))
current_status=""
terminal_state="false"
exit_code_json="null"
logs_deadline_at=""

if [[ "${WAIT_FOR_TERMINAL}" == "1" ]]; then
  while true; do
    fetch_status
    if status_terminal; then
      logs_deadline_at=$((SECONDS + POLL_INTERVAL_SECONDS + 10))
      break
    fi
    parsed_status="$(python3 -I - <<'PY' "${status_path}"
import json
import pathlib
import sys

payload = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
print(payload.get("status", ""))
PY
)"
    if ((SECONDS >= deadline)); then
      execution_category="$(client_category_execution)"
      timeout_next_step="$(client_next_step_for_category "${execution_category}" "lifecycle" "execution_timeout" "false")"
      client_report_local_failure "lifecycle" "${execution_category}" \
        "timed out waiting for execution ${RUN_ID} to become terminal within ${TIMEOUT_SECONDS}s" "${timeout_next_step}"
      print_status_json
      exit 1
    fi
    sleep "${POLL_INTERVAL_SECONDS}"
  done
else
  fetch_status
fi

parsed_status="$(parse_status_snapshot)"
current_status="$(printf '%s\n' "${parsed_status}" | sed -n '1p')"
terminal_state="$(printf '%s\n' "${parsed_status}" | sed -n '2p')"
exit_code_json="$(printf '%s\n' "${parsed_status}" | sed -n '3p')"

print_status_json

logs_failed="false"
while true; do
  logs_http=""
  if client_run_request GET "${logs_url}" "" "${logs_path}" "$(resolve_value ES_RESOLVE)" "${CALLER_CERT}" "${CALLER_KEY}" "${logs_stderr}" logs_http; then
    :
  else
    curl_exit=$?
    client_report_transport_failure "logs" "${curl_exit}" "${logs_stderr}" "${logs_url}" "true" "true"
    exit "${curl_exit}"
  fi

  if [[ "${logs_http}" == "200" ]]; then
    print_logs
    break
  fi
  if [[ "${logs_http}" == "409" ]]; then
    logs_code="$(client_response_error_code "${logs_path}")"
    if [[ "${logs_code}" == "logs_unavailable" ]]; then
      if [[ "${terminal_state}" != "true" ]]; then
        echo "logs: not ready yet (current execution status is ${current_status}); retry later or set WAIT_FOR_TERMINAL=1" >&2
        break
      fi
      if [[ "${WAIT_FOR_TERMINAL}" == "1" && -n "${logs_deadline_at}" ]] && (( SECONDS <= logs_deadline_at )); then
        sleep "${POLL_INTERVAL_SECONDS}"
        continue
      fi
      echo "logs: the run has ended and its logs are gone" >&2
      break
    fi
  fi
  client_report_http_failure "logs" "${logs_http}" "${logs_path}" "false"
  # A run that failed gets its exit code explained below. And what a run prints
  # must not keep it from being canceled: ES refuses a log that is too large
  # while the run still goes on.
  if [[ "${terminal_state}" == "true" && "${exit_code_json}" == "0" ]]; then
    exit 22
  fi
  logs_failed="true"
  break
done

if [[ "${terminal_state}" == "true" ]]; then
  if [[ "${exit_code_json}" == "null" ]]; then
    execution_category="$(client_category_execution)"
    client_report_local_failure "lifecycle" "${execution_category}" \
      "execution ${RUN_ID} reached terminal state without an exit_code" "" "false"
    exit 1
  fi
  if [[ "${exit_code_json}" != "0" ]]; then
    execution_category="$(client_category_execution)"
    exit_code_next_step="$(client_next_step_for_category "${execution_category}" "lifecycle" "exit_code_${exit_code_json}" "false")"
    client_report_local_failure "lifecycle" "${execution_category}" \
      "execution ${RUN_ID} reached terminal state with exit_code=${exit_code_json}" "${exit_code_next_step}"
    exit 1
  fi
  echo "lifecycle: execution completed successfully"
fi

if [[ "${DO_CANCEL}" == "1" ]]; then
  client_create_temporary_file "cancel" cancel_path "true"
  client_create_temporary_file "cancel" cancel_stderr "true"
  cancel_http=""
  if client_run_request POST "${cancel_url}" "" "${cancel_path}" "$(resolve_value ES_RESOLVE)" "${CALLER_CERT}" "${CALLER_KEY}" "${cancel_stderr}" cancel_http; then
    :
  else
    curl_exit=$?
    client_report_transport_failure "cancel" "${curl_exit}" "${cancel_stderr}" "${cancel_url}" "true" "true"
    exit "${curl_exit}"
  fi
  if [[ "${cancel_http}" != "200" ]]; then
    client_report_http_failure "cancel" "${cancel_http}" "${cancel_path}" "false"
    exit 22
  fi
  client_print_request_line POST "${cancel_url}" "" "$(resolve_value ES_RESOLVE)" "${CALLER_CERT}" "${CALLER_KEY}"
  client_print_payload "${cancel_path}"
fi

if [[ "${logs_failed}" == "true" ]]; then
  exit 22
fi
