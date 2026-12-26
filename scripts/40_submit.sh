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

# "true" from just before submit is sent until the outcome is recorded: the
# accepted run ID, or the failure report. An end in between without a failure
# report, as when a signal ends curl before it reaches this script, must not
# leave the caller without a word about the run.
tmp_response=""
tmp_stderr=""
SUBMIT_IN_FLIGHT="false"
submit_status=""
ACCEPTED_RUN_ID=""
ACCEPTED_REPORTED="false"
ACCEPTED_COMPLETE="false"
submit_response_save_failed="false"

cleanup() {
  local exit_code=$?
  local category
  local message
  local next_step
  local save_failed="false"
  local accepted_run_id=""
  local response_parent=""

  trap '' INT TERM HUP
  # On macOS /bin/bash 3.2.57, trap '' PIPE here is a no-op when PIPE was
  # already ignored before the signal; clear it first so setting it re-installs SIG_IGN.
  trap - PIPE; trap '' PIPE
  if [[ "${BASH_SUBSHELL:-0}" != "0" ]]; then
    exit "${exit_code}"
  fi
  client_stop_active_request
  accepted_run_id="${ACCEPTED_RUN_ID:-}"
  if [[ -z "${accepted_run_id}" && "${submit_status}" == "202" && -n "${run_id:-}" ]]; then
    accepted_run_id="${run_id}"
  fi
  if [[ -z "${accepted_run_id}" && "${SUBMIT_IN_FLIGHT}" == "true" ]]; then
    if [[ -z "${submit_status}" || "${submit_status}" == "202" ]]; then
      if accepted_run_id="$(client_subshell_prepare; client_submit_response_run_id "${tmp_response}" 2>/dev/null)"; then
        :
      else
        accepted_run_id=""
      fi
    fi
  fi
  if [[ -n "${accepted_run_id}" ]]; then
    if [[ -n "${SUBMIT_RESPONSE:-}" && "${ACCEPTED_REPORTED}" != "true" && "${ACCEPTED_COMPLETE}" != "true" ]]; then
      if [[ -d "${SUBMIT_RESPONSE}" ]]; then
        save_failed="true"
      elif [[ -s "${tmp_response}" ]]; then
        if ! cp "${tmp_response}" "${SUBMIT_RESPONSE}" 2>/dev/null; then
          save_failed="true"
        fi
      fi
    fi
    rm -f "${tmp_response}" "${tmp_stderr}"
    client_cleanup_request_status_files
    if [[ "${ACCEPTED_REPORTED}" != "true" && "${ACCEPTED_COMPLETE}" != "true" ]]; then
      client_print_accepted_run_follow_up "${accepted_run_id}"
      if [[ "${save_failed}" == "true" ]]; then
        client_print_accepted_run_save_failure "${SUBMIT_RESPONSE}" "${accepted_run_id}"
      fi
    fi
  elif [[ "${SUBMIT_IN_FLIGHT}" == "true" && "${CLIENT_FAILURE_REPORTED}" != "true" ]]; then
    if [[ -n "${SUBMIT_RESPONSE:-}" ]]; then
      if [[ -d "${SUBMIT_RESPONSE}" ]]; then
        save_failed="true"
      elif [[ -s "${tmp_response}" ]]; then
        if ! cp "${tmp_response}" "${SUBMIT_RESPONSE}" 2>/dev/null; then
          save_failed="true"
        fi
      elif [[ ! -e "${SUBMIT_RESPONSE}" ]]; then
        if ! response_parent="$(client_subshell_prepare; dirname -- "${SUBMIT_RESPONSE}")"; then
          save_failed="true"
        elif [[ ! -d "${response_parent}" ]]; then
          save_failed="true"
        fi
      fi
    fi
    rm -f "${tmp_response}" "${tmp_stderr}"
    client_cleanup_request_status_files
    category="$(client_subshell_prepare; client_category_readiness)"
    message="$(client_subshell_prepare; client_interrupted_submit_message "${submit_status}")"
    next_step="$(client_subshell_prepare; client_interrupted_submit_next_step "${category}" "${submit_status}")"
    client_print_failure_report "${PHASE}" "${category}" "${message}" "${next_step}" "${submit_status}"
    if [[ "${save_failed}" == "true" ]]; then
      client_print_submit_response_save_failure "${SUBMIT_RESPONSE}"
    fi
  else
    rm -f "${tmp_response}" "${tmp_stderr}"
    client_cleanup_request_status_files
  fi
}
trap cleanup EXIT
# A closed output pipe, as when `tee` dies with the signal, must not end the
# trap with SIGPIPE before it has removed its temporary files.
trap '' PIPE

# Bash 3.2 keeps a failed builtin write in its stream buffer, which later
# command substitutions capture. Printing through cat keeps that buffer out
# of the script and reports a closed stdout as a nonzero status.
write_stdout_line() {
  printf '%s\n' "$1" | cat 2>/dev/null
}

write_stdout_payload() {
  client_print_payload "$1" | cat 2>/dev/null
}

client_create_temporary_file "${PHASE}" tmp_response
client_create_temporary_file "${PHASE}" tmp_stderr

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
    elif [[ -s "${tmp_response}" ]]; then
      if ! cp "${tmp_response}" "${SUBMIT_RESPONSE}" 2>/dev/null; then
        submit_response_save_failed="true"
      fi
    elif [[ ! -e "${SUBMIT_RESPONSE}" ]]; then
      if ! submit_response_parent="$(client_subshell_prepare; dirname -- "${SUBMIT_RESPONSE}")"; then
        submit_response_save_failed="true"
      elif [[ ! -d "${submit_response_parent}" ]]; then
        submit_response_save_failed="true"
      fi
    fi
  fi
  client_report_transport_failure "${PHASE}" "${curl_exit}" "${tmp_stderr}" "${SUBMIT_URL}"
  if [[ -n "${SUBMIT_RESPONSE:-}" && "${submit_response_save_failed}" == "true" ]]; then
    client_print_submit_response_save_failure "${SUBMIT_RESPONSE}"
  fi
  exit "${curl_exit}"
fi

if [[ -n "${SUBMIT_RESPONSE:-}" ]]; then
  if [[ -d "${SUBMIT_RESPONSE}" ]]; then
    submit_response_save_failed="true"
  elif ! cp "${tmp_response}" "${SUBMIT_RESPONSE}" 2>/dev/null; then
    submit_response_save_failed="true"
  else
    write_stdout_line "saved submit response to ${SUBMIT_RESPONSE}" || true
  fi
fi

if [[ "${submit_status}" != "202" ]]; then
  client_report_http_failure "${PHASE}" "${submit_status}" "${tmp_response}"
  if [[ "${submit_response_save_failed}" == "true" ]]; then
    client_print_submit_response_save_failure "${SUBMIT_RESPONSE}"
  fi
  exit 22
fi

run_id="$(client_subshell_prepare; client_submit_response_run_id "${tmp_response}" 2>/dev/null)" || run_id=""
if [[ -z "${run_id}" ]]; then
  failure_category="$(client_subshell_prepare; client_category_readiness)"
  failure_next_step="$(client_subshell_prepare; client_next_step_for_missing_run_id "${failure_category}")"
  client_print_failure_report "${PHASE}" "${failure_category}" "submit response omitted run_id" "${failure_next_step}" "${submit_status}" "invalid_submit_response"
  printf 'response:\n' >&2
  client_print_payload "${tmp_response}" >&2
  if [[ "${submit_response_save_failed}" == "true" ]]; then
    client_print_submit_response_save_failure "${SUBMIT_RESPONSE}"
  fi
  exit 1
fi

trap 'trap - INT; kill -INT "$$"' INT
ACCEPTED_RUN_ID="${run_id}"
SUBMIT_IN_FLIGHT="false"

accepted_output_failed() {
  local run_id=$1

  client_print_accepted_run_follow_up "${run_id}"
  ACCEPTED_REPORTED="true"
  exit 1
}

if ! write_stdout_line "submit: accepted"; then
  accepted_output_failed "${run_id}"
fi
if ! write_stdout_payload "${tmp_response}"; then
  accepted_output_failed "${run_id}"
fi
if ! write_stdout_line ""; then
  accepted_output_failed "${run_id}"
fi
if ! write_stdout_line "RUN_ID=${run_id}"; then
  accepted_output_failed "${run_id}"
fi
submit_response_status="$(client_subshell_prepare; client_submit_response_status "${tmp_response}" 2>/dev/null || true)"
if [[ -n "${submit_response_status}" ]]; then
  if ! write_stdout_line "STATUS=${submit_response_status}"; then
    accepted_output_failed "${run_id}"
  fi
fi
if ! write_stdout_line "note: submit acceptance does not prove runtime success. Use RUN_ID with scripts/50_lifecycle.sh."; then
  accepted_output_failed "${run_id}"
fi
if [[ "${submit_response_save_failed}" == "true" ]]; then
  client_print_accepted_run_save_failure "${SUBMIT_RESPONSE}" "${run_id}"
  ACCEPTED_REPORTED="true"
  exit 1
fi
ACCEPTED_COMPLETE="true"
