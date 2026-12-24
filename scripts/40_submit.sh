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
# "true" from just before submit is sent until the script says that ES accepted
# it. An end in between without a failure report, as when a signal ends curl
# before it reaches this script, must not leave the caller without a word
# about the run.
SUBMIT_IN_FLIGHT="false"
submit_status=""
submit_response_save_failed="false"

cleanup() {
  local category
  local message
  local next_step

  trap '' INT TERM HUP
  # On macOS /bin/bash 3.2.57, trap '' PIPE here is a no-op when PIPE was
  # already ignored before the signal; clear it first so setting it re-installs SIG_IGN.
  trap - PIPE; trap '' PIPE
  client_cleanup_request_status_files
  if [[ "${SUBMIT_IN_FLIGHT}" == "true" && "${CLIENT_FAILURE_REPORTED}" != "true" ]]; then
    if [[ -n "${SUBMIT_RESPONSE:-}" ]]; then
      cp "${tmp_response}" "${SUBMIT_RESPONSE}" 2>/dev/null || true
    fi
    rm -f "${tmp_response}" "${tmp_stderr}"
    category="$(client_category_readiness)"
    message="$(client_interrupted_submit_message "${submit_status}")"
    next_step="$(client_interrupted_submit_next_step "${category}" "${submit_status}")"
    client_print_failure_report "${PHASE}" "${category}" "${message}" "${next_step}" "${submit_status}"
  fi
  rm -f "${tmp_response}" "${tmp_stderr}"
}
trap cleanup EXIT
# A closed output pipe, as when `tee` dies with the signal, must not end the
# trap with SIGPIPE before it has removed its temporary files.
trap '' PIPE

client_print_request_line POST "${SUBMIT_URL}" "${SUBMIT_JSON}" "${ES_RESOLVE:-}" "${CALLER_CERT}" "${CALLER_KEY}"

submit_request_ok="false"
SUBMIT_IN_FLIGHT="true"
if client_run_request POST "${SUBMIT_URL}" "${SUBMIT_JSON}" "${tmp_response}" "${ES_RESOLVE:-}" "${CALLER_CERT}" "${CALLER_KEY}" "${tmp_stderr}" submit_status; then
  submit_request_ok="true"
else
  curl_exit=$?
fi
if [[ "${submit_request_ok}" != "true" ]]; then
  if [[ -n "${SUBMIT_RESPONSE:-}" ]]; then
    if [[ -d "${SUBMIT_RESPONSE}" ]]; then
      submit_response_save_failed="true"
    elif ! cp "${tmp_response}" "${SUBMIT_RESPONSE}" 2>/dev/null; then
      submit_response_save_failed="true"
    fi
  fi
  client_report_transport_failure "${PHASE}" "${curl_exit}" "${tmp_stderr}" "${SUBMIT_URL}"
  if [[ -n "${SUBMIT_RESPONSE:-}" && "${submit_response_save_failed}" == "true" ]]; then
    printf 'submit: could not save the response to %s\n' "${SUBMIT_RESPONSE}" >&2
  fi
  exit "${curl_exit}"
fi

if [[ -n "${SUBMIT_RESPONSE:-}" ]]; then
  if [[ -d "${SUBMIT_RESPONSE}" ]]; then
    submit_response_save_failed="true"
  elif ! cp "${tmp_response}" "${SUBMIT_RESPONSE}" 2>/dev/null; then
    submit_response_save_failed="true"
  else
    echo "saved submit response to ${SUBMIT_RESPONSE}"
  fi
fi

if [[ "${submit_status}" != "202" ]]; then
  client_report_http_failure "${PHASE}" "${submit_status}" "${tmp_response}"
  if [[ "${submit_response_save_failed}" == "true" ]]; then
    printf 'submit: could not save the response to %s\n' "${SUBMIT_RESPONSE}" >&2
  fi
  exit 22
fi

run_id="$(client_submit_response_run_id "${tmp_response}" 2>/dev/null)" || run_id=""
if [[ -z "${run_id}" ]]; then
  failure_category="$(client_category_readiness)"
  failure_next_step="$(client_next_step_for_missing_run_id "${failure_category}")"
  client_print_failure_report "${PHASE}" "${failure_category}" "submit response omitted run_id" "${failure_next_step}" "${submit_status}" "invalid_submit_response"
  printf 'response:\n' >&2
  client_print_payload "${tmp_response}" >&2
  if [[ "${submit_response_save_failed}" == "true" ]]; then
    printf 'submit: could not save the response to %s\n' "${SUBMIT_RESPONSE}" >&2
  fi
  exit 1
fi

echo "submit: accepted"
SUBMIT_IN_FLIGHT="false"
client_print_payload "${tmp_response}"
printf '\n'
printf 'RUN_ID=%s\n' "${run_id}"
submit_response_status="$(client_submit_response_status "${tmp_response}" 2>/dev/null || true)"
if [[ -n "${submit_response_status}" ]]; then
  printf 'STATUS=%s\n' "${submit_response_status}"
fi
echo "note: submit acceptance does not prove runtime success. Use RUN_ID with scripts/50_lifecycle.sh."
if [[ "${submit_response_save_failed}" == "true" ]]; then
  printf 'submit: could not save the response to %s; the run goes on. Follow it with RUN_ID=%s scripts/50_lifecycle.sh.\n' "${SUBMIT_RESPONSE}" "${run_id}" >&2
  exit 1
fi
