#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/internal/bringup.sh
source "${SCRIPT_DIR}/internal/bringup.sh"
# shellcheck source=scripts/internal/client_failures.sh
source "${SCRIPT_DIR}/internal/client_failures.sh"

PHASE="prepare"
PREPARE_URL="${ES_URL:-}/v1/executions:prepare"

required_envs=(
  ES_URL
  CA_CERT
  CALLER_CERT
  CALLER_KEY
  PREPARE_JSON
)

for name in "${required_envs[@]}"; do
  client_require_env_or_die "${PHASE}" "${name}"
done

client_require_readable_file_or_die "${PHASE}" "CA_CERT" "${CA_CERT}"
client_require_readable_file_or_die "${PHASE}" "CALLER_CERT" "${CALLER_CERT}"
client_require_readable_file_or_die "${PHASE}" "CALLER_KEY" "${CALLER_KEY}"
client_require_json_file_or_die "${PHASE}" "PREPARE_JSON" "${PREPARE_JSON}"

tmp_response=""
tmp_stderr=""
cleanup() {
  trap '' INT TERM HUP PIPE
  client_stop_active_request
  rm -f "${tmp_response}" "${tmp_stderr}"
  client_cleanup_request_status_files
}
trap cleanup EXIT
# A closed output pipe must not end the trap with SIGPIPE before temporary files are removed.
trap '' PIPE
client_create_temporary_file "${PHASE}" tmp_response
client_create_temporary_file "${PHASE}" tmp_stderr

client_print_request_line POST "${PREPARE_URL}" "${PREPARE_JSON}" "${ES_RESOLVE:-}" "${CALLER_CERT}" "${CALLER_KEY}"

prepare_status=""
if client_run_request POST "${PREPARE_URL}" "${PREPARE_JSON}" "${tmp_response}" "${ES_RESOLVE:-}" "${CALLER_CERT}" "${CALLER_KEY}" "${tmp_stderr}" prepare_status; then
  :
else
  curl_exit=$?
  if [[ -n "${PREPARE_RESPONSE:-}" ]]; then
    cp "${tmp_response}" "${PREPARE_RESPONSE}" 2>/dev/null || true
  fi
  client_report_transport_failure "${PHASE}" "${curl_exit}" "${tmp_stderr}" "${PREPARE_URL}"
  exit "${curl_exit}"
fi

if [[ -n "${PREPARE_RESPONSE:-}" ]]; then
  cp "${tmp_response}" "${PREPARE_RESPONSE}"
  echo "saved prepare response to ${PREPARE_RESPONSE}"
fi

if [[ "${prepare_status}" != "200" ]]; then
  client_report_http_failure "${PHASE}" "${prepare_status}" "${tmp_response}"
  exit 22
fi

echo "prepare: success"
client_print_payload "${tmp_response}"
printf '\n'
echo "note: prepare proves bounded preflight only. Use scripts/01_bringup.sh check for submit-ready."
