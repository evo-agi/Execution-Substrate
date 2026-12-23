#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/internal/bringup.sh
source "${SCRIPT_DIR}/internal/bringup.sh"
# shellcheck source=scripts/internal/client_failures.sh
source "${SCRIPT_DIR}/internal/client_failures.sh"

PHASE="submit"
SUBMIT_URL="${ES_URL:-}/v1/executions:submit"

required_envs=(
  ES_URL
  CA_CERT
  CALLER_CERT
  CALLER_KEY
  SUBMIT_JSON
)

for name in "${required_envs[@]}"; do
  client_require_env_or_die "${PHASE}" "${name}"
done

client_require_readable_file_or_die "${PHASE}" "CA_CERT" "${CA_CERT}"
client_require_readable_file_or_die "${PHASE}" "CALLER_CERT" "${CALLER_CERT}"
client_require_readable_file_or_die "${PHASE}" "CALLER_KEY" "${CALLER_KEY}"
client_require_json_file_or_die "${PHASE}" "SUBMIT_JSON" "${SUBMIT_JSON}"

tmp_response="$(mktemp)"
tmp_stderr="$(mktemp)"
trap 'rm -f "${tmp_response}" "${tmp_stderr}"' EXIT

handle_submit_interrupt() {
  local signal=$1
  local code=$2

  trap '' INT TERM
  if [[ -n "${SUBMIT_RESPONSE:-}" ]]; then
    cp "${tmp_response}" "${SUBMIT_RESPONSE}" 2>/dev/null || true
  fi
  client_report_submit_interrupt "${PHASE}"
  trap - "${signal}"
  kill -"${signal}" "$$"
  exit "${code}"
}

client_print_request_line POST "${SUBMIT_URL}" "${SUBMIT_JSON}" "${ES_RESOLVE:-}" "${CALLER_CERT}" "${CALLER_KEY}"

submit_status=""
submit_request_ok="false"
trap 'handle_submit_interrupt INT 130' INT
trap 'handle_submit_interrupt TERM 143' TERM
if client_run_request POST "${SUBMIT_URL}" "${SUBMIT_JSON}" "${tmp_response}" "${ES_RESOLVE:-}" "${CALLER_CERT}" "${CALLER_KEY}" "${tmp_stderr}" submit_status; then
  submit_request_ok="true"
else
  curl_exit=$?
fi
trap - INT TERM
if [[ "${submit_request_ok}" != "true" ]]; then
  if [[ -n "${SUBMIT_RESPONSE:-}" ]]; then
    cp "${tmp_response}" "${SUBMIT_RESPONSE}" 2>/dev/null || true
  fi
  client_report_transport_failure "${PHASE}" "${curl_exit}" "${tmp_stderr}" "${SUBMIT_URL}"
  exit "${curl_exit}"
fi

if [[ -n "${SUBMIT_RESPONSE:-}" ]]; then
  cp "${tmp_response}" "${SUBMIT_RESPONSE}"
  echo "saved submit response to ${SUBMIT_RESPONSE}"
fi

if [[ "${submit_status}" != "202" ]]; then
  client_report_http_failure "${PHASE}" "${submit_status}" "${tmp_response}"
  exit 22
fi

echo "submit: accepted"
client_print_payload "${tmp_response}"
printf '\n'

python3 -I - <<'PY' "${tmp_response}"
import json, pathlib, sys
payload = json.loads(pathlib.Path(sys.argv[1]).read_text())
for key in ("run_id", "status"):
    value = payload.get(key, "")
    if value:
        print(f"{key.upper()}={value}")
PY

echo "note: submit acceptance does not prove runtime success. Use RUN_ID with scripts/50_lifecycle.sh."
