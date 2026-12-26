#!/usr/bin/env bash

# Every request through client_run_request has these two curl limits, so a
# service that accepts the connection and never answers cannot make a helper
# wait forever.
CLIENT_CONNECT_TIMEOUT_SECONDS=10
CLIENT_MAX_TIME_SECONDS=300

# A temporary file that cannot be created is not curl's "could not connect"
# (exit 7). Curl's documented exit codes stop at 100 and these helpers use 1,
# 22, 23, 129, 130 and 143, so 125 is unused by both.
CLIENT_TEMPORARY_FILE_EXIT_CODE=125

# A request's curl gets this many tenths of a second to end after the helper
# sends it a stop signal, and is then killed before the helper removes its
# temporary files.
CLIENT_REQUEST_STOP_WAIT_TENTHS=30

# The file that names the running curl child, while a request runs.
CLIENT_REQUEST_PID_FILE=""

# The private temporary folder of this run, or empty when none was made.
CLIENT_TEMPORARY_FOLDER=""

# client_subshell_prepare is the first command in a command
# substitution. A subshell killed by a signal that came to the whole process
# group can send that signal to the group once more, which races with the
# owner script's exit handler. These traps end only the subshell, with the
# exit status the shell uses for that signal, and leave the owner script's
# own signal disposition unchanged.
client_subshell_prepare() {
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
}

# "true" once client_print_failure_report has printed a whole report, so an EXIT
# trap knows whether the caller still has to be told.
CLIENT_FAILURE_REPORTED="false"

# The outcome of client_save_failed_response for the caller's response file.
CLIENT_RESPONSE_SAVE_FAILED="false"
CLIENT_RESPONSE_SAVED_PART="false"

# client_default_signals SIGNAL... lets these signals end the script, as they do
# without a trap.
#
# Without a trap, bash only notes the signal at first. If a child ends next, as
# the one in "$(...)" does, bash runs the EXIT trap inside its handler for ended
# children, perhaps in the middle of its own memory allocation. macOS then kills
# its bash 3.2, and the EXIT trap leaves no report. With a trap for the signal,
# that bash ends the script between two commands.
#
# Bash 5.2 can crash the same way, but far less often than a trap fails there:
# one that runs during "$(...)" can end the script with a syntax error.
client_default_signals() {
  local name

  for name in "$@"; do
    if (( BASH_VERSINFO[0] < 4 )); then
      trap "trap - ${name}; kill -${name} \"\$\$\"" "${name}"
    else
      trap - "${name}"
    fi
  done
}

if (( BASH_VERSINFO[0] < 4 )); then
  # "trap - SIGNAL" goes back to what the signal did before its first trap. Only
  # if there was an EXIT trap by then does the signal still run one, and the
  # scripts set theirs later.
  trap : EXIT
  client_default_signals INT TERM HUP
fi

CLIENT_FAILURES_DIR="$(client_subshell_prepare; cd "$(client_subshell_prepare; dirname "${BASH_SOURCE[0]}")" && pwd)"
CLIENT_FAILURES_REPO_ROOT="$(client_subshell_prepare; cd "${CLIENT_FAILURES_DIR}/../.." && pwd)"
CLIENT_TROUBLESHOOTING_RUNBOOK="${CLIENT_FAILURES_REPO_ROOT}/.runbooks/system/Governed Execution ES System Bring-Up.md"

client_category_auth() {
  printf '%s\n' "caller authorization / credential failure"
}

client_category_trust() {
  printf '%s\n' "trust / evidence / admission failure"
}

client_category_runtime_config() {
  printf '%s\n' "runtime-config reference or blob failure"
}

client_category_readiness() {
  printf '%s\n' "service health / readiness failure"
}

client_category_substrate() {
  printf '%s\n' "substrate failure (Docker / Nomad / runtime availability)"
}

client_category_execution() {
  printf '%s\n' "execution failure after successful submit"
}

client_category_input() {
  printf '%s\n' "invalid input"
}

client_category_policy() {
  printf '%s\n' "admission policy refusal"
}

client_category_temporary_file() {
  printf '%s\n' "local temporary file failure"
}

client_normalize_category() {
  local raw=$1
  local normalized

  normalized="$(client_subshell_prepare; printf '%s' "${raw}" | tr '[:upper:]' '[:lower:]' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"

  case "${normalized}" in
    auth|authorization|credential|credentials|"caller authorization / credential failure")
      client_category_auth
      ;;
    trust|evidence|admission|"trust / evidence / admission failure")
      client_category_trust
      ;;
    runtime-config|runtime_config|config|runtime|"runtime-config reference or blob failure")
      client_category_runtime_config
      ;;
    readiness|health|"service health / readiness failure")
      client_category_readiness
      ;;
    substrate|runtime-availability|runtime_availability|"substrate failure (docker / nomad / runtime availability)")
      client_category_substrate
      ;;
    execution|lifecycle|"execution failure after successful submit")
      client_category_execution
      ;;
    input|invalid-input|invalid_input|misuse|"invalid input")
      client_category_input
      ;;
    policy|admission-policy|admission_policy|"admission policy refusal")
      client_category_policy
      ;;
    temporary-file|temporary_file|temp-file|temp_file|"local temporary file failure")
      client_category_temporary_file
      ;;
    *)
      return 1
      ;;
  esac
}

client_category_key() {
  local canonical

  canonical="$(client_subshell_prepare; client_normalize_category "$1")" || return 1

  case "${canonical}" in
    "$(client_subshell_prepare; client_category_auth)")
      printf '%s\n' "auth"
      ;;
    "$(client_subshell_prepare; client_category_trust)")
      printf '%s\n' "trust"
      ;;
    "$(client_subshell_prepare; client_category_runtime_config)")
      printf '%s\n' "runtime-config"
      ;;
    "$(client_subshell_prepare; client_category_readiness)")
      printf '%s\n' "readiness"
      ;;
    "$(client_subshell_prepare; client_category_substrate)")
      printf '%s\n' "substrate"
      ;;
    "$(client_subshell_prepare; client_category_execution)")
      printf '%s\n' "execution"
      ;;
    "$(client_subshell_prepare; client_category_input)")
      printf '%s\n' "input"
      ;;
    "$(client_subshell_prepare; client_category_policy)")
      printf '%s\n' "policy"
      ;;
    "$(client_subshell_prepare; client_category_temporary_file)")
      printf '%s\n' "input"
      ;;
    *)
      return 1
      ;;
  esac
}

client_diagnostics_command_for_category() {
  local category_key

  category_key="$(client_subshell_prepare; client_category_key "$1")" || return 1
  printf '%s\n' "scripts/70_diagnostics.sh --category ${category_key}"
}

client_diagnostics_instruction_for_category() {
  local canonical
  local command

  canonical="$(client_subshell_prepare; client_normalize_category "$1")" || return 1
  if [[ "${canonical}" == "$(client_subshell_prepare; client_category_execution)" ]]; then
    printf '%s\n' "Run scripts/70_diagnostics.sh --run-id <run_id> if you have the run_id, or scripts/70_diagnostics.sh --category execution otherwise, to collect the bounded diagnostics bundle."
    return 0
  fi

  command="$(client_subshell_prepare; client_diagnostics_command_for_category "${canonical}")" || return 1
  printf '%s\n' "Run ${command} to collect the bounded diagnostics bundle."
}

client_troubleshooting_reference() {
  printf '%s\n' "See \"${CLIENT_TROUBLESHOOTING_RUNBOOK}\" for the troubleshooting matrix."
}

client_next_step_for_category() {
  local category=$1
  local phase=${2:-}
  # An optional cause narrows a category whose advice depends on its code: the
  # HTTP service codes logs_unavailable, logs_incomplete, logs_too_large,
  # result_unavailable, result_too_large and execution_not_found, the curl
  # certificate-verify causes curl_certificate_verify and
  # curl_certificate_verify_60, exit_code_<code> of a run that has ended, or
  # execution_timeout when the helper stopped waiting for a run's end.
  local cause=${3:-}
  # "false" leaves out every retry instruction: a run that ES accepted goes
  # on, so its next step follows the run instead of asking for the request
  # again.
  local include_retry=${4:-true}
  # A named output folder names the setting to change; when the folder came
  # from TMPDIR this stays empty. "true" when the caller already has a run ID:
  # then no advice says that no request was sent.
  local folder_setting=${5:-}
  local run_known=${6:-false}
  local retry_tail="."
  local no_request_sent="No request was sent. "
  local auth_retry="."
  local policy_retry=""
  local policy_after_grant="ask the operator"
  local policy_grant_owner="manage workload grants"
  local conflict_advice=""
  local certificate_retry=""
  local certificate_verify_note=""
  local reference
  local diagnostics
  local advice_prefix=""

  if [[ "${phase}" == "internal" ]]; then
    # "internal" names no step a reader knows; the loop's first step is setup.
    phase="setup"
  fi
  if [[ "${include_retry}" == "true" ]]; then
    retry_tail=" before retrying ${phase}."
    auth_retry=", then retry ${phase}."
    policy_retry=", so retrying ${phase} unchanged is refused again"
    policy_grant_owner="add or change one"
    policy_after_grant="ask them, or publish the artifact again without network access under a new intent digest and run that one:"
    policy_after_grant="${policy_after_grant} under the same intent digest that publish is refused with artifact_fact_conflict,"
    policy_after_grant="${policy_after_grant} because the registry keeps the first registration, which is the artifact ES just refused."
    policy_after_grant="${policy_after_grant} No grant gives a run on agent/v1 the network yet,"
    policy_after_grant="${policy_after_grant} so for such a run only publishing again helps."
    policy_after_grant="${policy_after_grant} For a content denial, change the script or command"
    conflict_advice=" For artifact_fact_conflict, retrying unchanged is refused again:"
    conflict_advice="${conflict_advice} the artifact registry keeps the first registration of an artifact digest,"
    conflict_advice="${conflict_advice} and the digest comes from the payload, the artifact type, the intent digest and the publisher,"
    conflict_advice="${conflict_advice} so only your own earlier publication of the same artifact holds it."
    conflict_advice="${conflict_advice} Publish under a new intent digest, or change the payload or the artifact type."
    conflict_advice="${conflict_advice} Use the artifact already registered only if its signed claims are the ones you need;"
    conflict_advice="${conflict_advice} if ES refused it, publish under a new intent digest."
    certificate_retry=" Retry ${phase} once the certificate verifies."
  fi

  reference="$(client_subshell_prepare; client_troubleshooting_reference)"
  diagnostics="$(client_subshell_prepare; client_diagnostics_instruction_for_category "${category}" 2>/dev/null || true)"

  case "${category}" in
    "$(client_subshell_prepare; client_category_auth)")
      printf '%s\n' "Verify CALLER_CERT and CALLER_KEY are your caller identity's certificate and key, and that AGS or ES allows that identity (authorization.allowed_spiffe_path_prefixes)${auth_retry} ${diagnostics} ${reference}"
      ;;
    "$(client_subshell_prepare; client_category_trust)")
      printf '%s\n' "Check the published artifact, aggregate evidence, and EGS trust inputs${retry_tail} ${diagnostics} ${reference}"
      ;;
    "$(client_subshell_prepare; client_category_runtime_config)")
      printf '%s\n' "Re-run scripts/01_bringup.sh check, then confirm ES_CONFIG.runtime_config.workload_zone_vault_config_ref.digest points at a readable ARS JSON blob. ${diagnostics} ${reference}"
      ;;
    "$(client_subshell_prepare; client_category_readiness)")
      if [[ "${cause}" == "logs_unavailable" ]]; then
        printf '%s\n' "The run has not started yet or its logs are gone: check the run's status; if the run has not ended, ask again later, and if it has ended, the lifecycle helpers report that its logs are gone and how the run ended. ${diagnostics} ${reference}"
      elif [[ "${cause}" == "result_unavailable" ]]; then
        printf '%s\n' "ES has no result to hand out for this run right now; the message says why. Asking again for the result is safe and does not start a run. If the message says that the result bundle is not readable or not available, the operator should check ES's results folder (execution.results_root_dir) and look in es.log for a line about this run_id. ${diagnostics} ${reference}"
      else
        printf '%s\n' "Re-run scripts/01_bringup.sh check and restore service health or prepare-ready state${retry_tail} ${diagnostics} ${reference}"
      fi
      ;;
    "$(client_subshell_prepare; client_category_substrate)")
      printf '%s\n' "Re-run scripts/01_bringup.sh check, then verify Docker, required runtime-profile images, Nomad leader/client readiness, and ES submit config${retry_tail} ${diagnostics} ${reference}"
      ;;
    "$(client_subshell_prepare; client_category_execution)")
      case "${cause}" in
        exit_code_123)
          printf '%s\n' "Unless the workload itself exits with 123, it never ran: a run may start only within an hour of its admission, and this one could start only later. Submit it as a new run. ${diagnostics} ${reference}"
          ;;
        exit_code_125)
          printf '%s\n' "Unless the workload itself exits with 125, ES cannot tell how it ended: the runtime started the run a second time, and ES refused that start. Check what the workload did before you submit it as a new run. ${diagnostics} ${reference}"
          ;;
        logs_too_large|result_too_large)
          printf '%s\n' "The run's output is over a limit of ES, so asking again gives the same answer: run it again with less output, as the message says. The files of a result that is too large are still in the host staging folder execution.staging_root_dir/<run_id>. ${diagnostics} ${reference}"
          ;;
        logs_incomplete)
          printf '%s\n' "ES cannot show that the run's log is complete, and asking again gives the same answer. To see what there is of it, request /v1/executions/<run_id>/logs?allow_incomplete=true; to get all of it, run the work again with less output, or write the output to /execution/run/result. ${diagnostics} ${reference}"
          ;;
        execution_timeout)
          printf '%s\n' "The run may still be working: ask for its status again later. If that never changes, cancel the run: that stops it if it still works, and if it had ended before, ES then gives the exit code and the result it ended with. If its status is still running after that, the run may have ended without ES knowing, for example in a power cut: ask the operator to check for its container, and for its files under execution.staging_root_dir/<run_id>, before you submit it as a new run. ${diagnostics} ${reference}"
          ;;
        *)
          printf '%s\n' "Inspect lifecycle status/logs for the run. Every post-claim outcome retains host staging under execution.staging_root_dir/<run_id>, including successful, failed, canceled, lost, and ambiguous outcomes. ${diagnostics} ${reference}"
          ;;
      esac
      ;;
    "$(client_subshell_prepare; client_category_input)")
      if [[ "${cause}" == "curl_certificate_verify" || "${cause}" == "curl_certificate_verify_60" ]]; then
        if [[ "${cause}" == "curl_certificate_verify_60" ]]; then
          certificate_verify_note=" If curl names no reason, also check that your own CALLER_CERT has not expired."
        fi
        printf '%s\n' "Check that CA_CERT is the CA that signed the service's certificate and that the URL's host name is one the certificate names; if both are right, the service's certificate is wrong, so tell the operator.${certificate_verify_note}${certificate_retry} ${diagnostics} ${reference}"
      elif [[ "${cause}" == "execution_not_found" ]]; then
        printf '%s\n' "Check the run_id, and ask with the caller identity that submitted the run: ES gives every other caller this answer. If both are right, Nomad no longer shows the run, and its workload may still be running: ask the operator to check that before you submit it as a new run. ${diagnostics} ${reference}"
      else
        local input_message="Check request JSON, env vars, readable file paths, and run_id values${retry_tail}"
        input_message="${input_message}${conflict_advice} ${diagnostics} ${reference}"
        printf '%s\n' "${input_message}"
      fi
      ;;
    "$(client_subshell_prepare; client_category_policy)")
      local policy_message="ES admission policy does not permit this run as requested${policy_retry}."
      policy_message="${policy_message} For network_access_not_granted, no workload grant in ES configuration"
      policy_message="${policy_message} (admission_policy.workload_grants) matches this run, or the one that matches grants no egress lane:"
      policy_message="${policy_message} a grant must name exactly the artifact's publisher, your ES caller, the signer key ID,"
      policy_message="${policy_message} the artifact type and the runtime profile, and grant an egress lane."
      policy_message="${policy_message} Only the operator can ${policy_grant_owner}, so ${policy_after_grant}. ${diagnostics} ${reference}"
      printf '%s\n' "${policy_message}"
      ;;
    "$(client_subshell_prepare; client_category_temporary_file)")
      if [[ "${include_retry}" != "false" && "${run_known}" != "true" ]]; then
        advice_prefix="${no_request_sent}"
      fi
      if [[ -n "${folder_setting}" ]]; then
        printf '%s%s%s\n' \
          "${advice_prefix}" \
          "Name another output folder with ${folder_setting}${retry_tail} " \
          "${diagnostics} ${reference}"
      else
        printf '%s%s%s\n' \
          "${advice_prefix}" \
          "Free space in the temporary folder named in the message, " \
          "or set TMPDIR to a writable folder with free space${retry_tail} ${diagnostics} ${reference}"
      fi
      ;;
    *)
      if [[ "${include_retry}" == "true" ]]; then
        printf '%s\n' "Inspect the response below and retry once the underlying issue is clear. ${diagnostics} ${reference}"
      else
        printf '%s\n' "Inspect the response below once the underlying issue is clear. ${diagnostics} ${reference}"
      fi
      ;;
  esac
}

client_accepted_run_next_step() {
  local run_id=$1
  printf '%s\n' "ES accepted the submit, so the run goes on. Do not submit it again. Follow it with RUN_ID=${run_id} scripts/50_lifecycle.sh."
}

client_ended_run_next_step() {
  local run_id=$1
  printf '%s\n' "The run has ended. Do not submit it again. See how it ended with RUN_ID=${run_id} scripts/50_lifecycle.sh."
}

client_run_outcome_next_step() {
  local run_id=$1
  local terminal=$2
  if [[ "${terminal}" == "true" ]]; then
    client_ended_run_next_step "${run_id}"
  else
    client_accepted_run_next_step "${run_id}"
  fi
}

client_next_step_for_run_after_accept() {
  local run_id=$1
  local terminal=$2
  local category=$3
  local phase=$4
  local cause=${5:-}
  local lead
  local advice

  lead="$(client_subshell_prepare; client_run_outcome_next_step "${run_id}" "${terminal}")"
  if [[ "${cause}" == "exit_code_123" || "${cause}" == "exit_code_125" ]]; then
    # The advice for these two says itself when to submit the run anew.
    lead="${lead/ Do not submit it again./}"
  fi
  if [[ "${terminal}" == "true" && "${cause}" == "execution_not_found" ]]; then
    # That advice says the workload may still be running; ES has already
    # reported this run's end.
    cause=""
  fi
  advice="$(client_subshell_prepare; client_next_step_for_category "${category}" "${phase}" "${cause}" "false")"
  printf '%s %s\n' "${lead}" "${advice}"
}

client_next_step_for_http_failure_after_accept() {
  local phase=$1
  local status=$2
  local code=$3
  local category=$4
  local run_id=$5
  local terminal=$6

  client_next_step_for_run_after_accept "${run_id}" "${terminal}" "${category}" "${phase}" "${code}"
}

client_next_step_for_transport_failure_after_accept() {
  local phase=$1
  local curl_exit=$2
  local category=$3
  local run_id=$4
  local terminal=$5
  local cause=""
  local suffix=""
  local lead
  local advice

  suffix="$(client_subshell_prepare; client_transport_failure_advice_suffix "${curl_exit}")"
  cause="$(client_subshell_prepare; client_transport_failure_certificate_verify_cause "${curl_exit}")"
  lead="$(client_subshell_prepare; client_run_outcome_next_step "${run_id}" "${terminal}")"
  advice="$(client_subshell_prepare; client_next_step_for_category "${category}" "${phase}" "${cause}" "false")"
  printf '%s %s%s\n' "${lead}" "${advice}" "${suffix}"
}

client_submit_ambiguity_next_step() {
  local category=$1
  local lead=$2
  local reference
  local diagnostics

  reference="$(client_subshell_prepare; client_troubleshooting_reference)"
  diagnostics="$(client_subshell_prepare; client_diagnostics_instruction_for_category "${category}" 2>/dev/null || true)"
  printf '%s\n' "${lead} Do not submit again yet: that can start a second run. Ask the operator to check Nomad for a new exec-run-... job first. ${diagnostics} ${reference}"
}

client_next_step_for_submit_ambiguity() {
  client_submit_ambiguity_next_step "$1" "ES may have started this run, because it could not confirm whether Nomad took the job."
}

client_next_step_for_missing_run_id() {
  client_submit_ambiguity_next_step "$1" "ES accepted the submit, but its answer names no run_id that can be read, so ES may have started this run."
}

# client_interrupted_submit_message STATUS and client_interrupted_submit_next_step
# CATEGORY STATUS are for a script that ends after it sent submit and before it
# has said what the outcome was. STATUS is the HTTP status of ES's answer, or
# empty when none arrived.
client_interrupted_submit_message() {
  if [[ -n "$1" ]]; then
    printf '%s\n' "interrupted before the answer to submit was handled"
  else
    printf '%s\n' "interrupted before an answer to submit arrived"
  fi
}

client_interrupted_submit_next_step() {
  if [[ -n "$2" ]]; then
    client_submit_ambiguity_next_step "$1" "The answer to submit was not handled, so ES may have started this run."
  else
    client_submit_ambiguity_next_step "$1" "No answer to submit arrived, so ES may have started this run."
  fi
}

# client_stopped_before_submit_next_step is for an execution loop that a
# signal stopped before it sent submit: no run exists, so the loop can be
# started again.
client_stopped_before_submit_next_step() {
  local category
  local diagnostics
  local reference

  category="$(client_subshell_prepare; client_category_readiness)"
  reference="$(client_subshell_prepare; client_troubleshooting_reference)"
  diagnostics="$(client_subshell_prepare; client_diagnostics_instruction_for_category "${category}" 2>/dev/null || true)"
  printf '%s\n' "Because nothing was submitted, no run exists; the execution loop can be started again. ${diagnostics} ${reference}"
}

client_print_submit_response_save_failure() {
  printf 'submit: could not save the response to %s\n' "$1" >&2 || true
}

client_print_response_save_failure() {
  printf '%s: could not save the response to %s\n' "$1" "$2" >&2 || true
}

client_print_unchanged_saved_answer() {
  printf '%s was not changed; it holds the answer to an earlier call\n' "$1" >&2 || true
}

# client_saved_answer_was_left_alone RESPONSE_PATH EXISTED_BEFORE is true when
# an answer file was there before the call and the failed request left it
# alone.
client_saved_answer_was_left_alone() {
  local response_path=$1
  local existed_before=$2

  if [[ -z "${response_path}" || "${existed_before}" != "true" ]]; then
    return 1
  fi
  if [[ "${CLIENT_RESPONSE_SAVED_PART}" == "true" || ! -f "${response_path}" ]]; then
    return 1
  fi
  return 0
}

# client_save_failed_response RESPONSE_PATH TMP_RESPONSE applies the saved
# answer rules after a failed request: an empty answer replaces nothing, a
# part of an answer is saved, and a folder in its place or an answer that
# cannot be written sets CLIENT_RESPONSE_SAVE_FAILED. It sets
# CLIENT_RESPONSE_SAVED_PART when it copied a non-empty answer.
client_save_failed_response() {
  local response_path=$1
  local tmp_response=$2
  local response_parent=""

  CLIENT_RESPONSE_SAVE_FAILED="false"
  CLIENT_RESPONSE_SAVED_PART="false"
  if [[ -z "${response_path}" ]]; then
    return 0
  fi
  if [[ -d "${response_path}" ]]; then
    CLIENT_RESPONSE_SAVE_FAILED="true"
  elif [[ -s "${tmp_response}" ]]; then
    if cp "${tmp_response}" "${response_path}" 2>/dev/null; then
      CLIENT_RESPONSE_SAVED_PART="true"
    else
      CLIENT_RESPONSE_SAVE_FAILED="true"
    fi
  elif [[ ! -e "${response_path}" ]]; then
    if ! response_parent="$(client_subshell_prepare; dirname -- "${response_path}")"; then
      CLIENT_RESPONSE_SAVE_FAILED="true"
    elif [[ ! -d "${response_parent}" ]]; then
      CLIENT_RESPONSE_SAVE_FAILED="true"
    fi
  fi
}

client_print_accepted_run_follow_up() {
  local run_id=$1
  local next_step

  next_step="$(client_subshell_prepare; client_accepted_run_next_step "${run_id}")"
  printf 'submit: %s\n' "${next_step}" >&2 || true
}

client_print_accepted_run_save_failure() {
  printf 'submit: could not save the response to %s; the run goes on. Follow it with RUN_ID=%s scripts/50_lifecycle.sh.\n' "$1" "$2" >&2 || true
}

client_trimmed_file() {
  local path=$1
  python3 -I - <<'PY' "$path"
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
if not path.exists():
    print("")
    raise SystemExit(0)

print(path.read_text(encoding="utf-8", errors="replace").strip())
PY
}

client_response_error_code() {
  local path=$1
  python3 -I - <<'PY' "$path"
import json
import pathlib
import sys

def printable(value):
    return value.encode("utf-8", "backslashreplace").decode("utf-8")

path = pathlib.Path(sys.argv[1])
if not path.exists():
    print("")
    raise SystemExit(0)

text = path.read_text(encoding="utf-8", errors="replace")
try:
    payload = json.loads(text)
except Exception:
    print("")
    raise SystemExit(0)

code = payload.get("code") if isinstance(payload, dict) else None
print(printable("" if code is None else str(code).strip()))
PY
}

client_response_error_message() {
  local path=$1
  python3 -I - <<'PY' "$path"
import json
import pathlib
import sys

def printable(value):
    return value.encode("utf-8", "backslashreplace").decode("utf-8")

path = pathlib.Path(sys.argv[1])
if not path.exists():
    print("")
    raise SystemExit(0)

text = path.read_text(encoding="utf-8", errors="replace")
try:
    payload = json.loads(text)
except Exception:
    payload = None
if not isinstance(payload, dict):
    print(text.strip())
    raise SystemExit(0)

message = payload.get("message") or payload.get("error") or ""
print(printable(str(message).strip()))
PY
}

# client_artifact_digest_is_valid VALUE is true when VALUE has the one
# labeled SHA-256 form ES accepts: sha256: and 64 lower-case hex characters.
# It matches in the C locale, where [0-9a-f] is ASCII only, as in ES: under
# a locale such as en_US.UTF-8 the C library's ranges follow collation order
# and also match letters such as "á" and digits such as "٣".
client_artifact_digest_is_valid() {
  local digest=$1

  (LC_ALL=C; [[ "${digest}" =~ ^sha256:[0-9a-f]{64}$ ]])
}

# client_run_id_is_valid VALUE is true when VALUE has the one form ES makes
# and accepts: run- and 16 lower-case hex characters. It matches in the C
# locale for the same reason as client_artifact_digest_is_valid.
client_run_id_is_valid() {
  local run_id=$1

  (LC_ALL=C; [[ "${run_id}" =~ ^run-[0-9a-f]{16}$ ]])
}

# client_publish_response_artifact_digest PATH prints the artifact_digest of
# a publish answer when it is a string in the form ES accepts, and returns 0.
# It returns 1 when the answer has no non-empty artifact_digest, and 2 when
# the field has another form; for 2 it prints a display of the value with at
# most 100 characters and no control characters, so the caller can say what
# it refused without copying control bytes into its report. It returns 3
# when the publish answer is not a JSON object and 4 when Python could not
# read it at all.
client_publish_response_artifact_digest() {
  local path=$1
  local extracted=""
  local status=0
  local display
  local value

  if extracted="$(client_subshell_prepare; python3 -I - <<'PY' "$path"
import json
import pathlib
import sys

def display(value):
    if isinstance(value, str):
        text = value
    else:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    parts = []
    for ch in text:
        code = ord(ch)
        control = code < 0x20 or 0x7f <= code <= 0x9f
        separator = code in (0x2028, 0x2029)
        surrogate = 0xd800 <= code <= 0xdfff
        if control or separator or surrogate:
            parts.append(ch.encode("unicode_escape").decode("ascii"))
        else:
            parts.append(ch)
    return "".join(parts)[:100]

try:
    payload = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception:
    raise SystemExit(12)
if not isinstance(payload, dict):
    raise SystemExit(12)
value = payload.get("artifact_digest")
if value is None or value == "":
    raise SystemExit(10)
if isinstance(value, str) and "\x00" not in value:
    try:
        value.encode("utf-8", "strict")
    except UnicodeEncodeError:
        pass
    else:
        sys.stdout.buffer.write((display(value) + "\n").encode("utf-8"))
        sys.stdout.buffer.write((value + "__END__\n").encode("utf-8"))
        raise SystemExit(0)
sys.stdout.buffer.write((display(value) + "\n").encode("utf-8"))
raise SystemExit(11)
PY
)"; then
    status=0
  else
    status=$?
  fi

  display=${extracted%%$'\n'*}
  case "${status}" in
    0)
      value=${extracted#*$'\n'}
      value=${value%__END__}
      if client_artifact_digest_is_valid "${value}"; then
        printf '%s\n' "${value}"
        return 0
      fi
      printf '%s\n' "${display}"
      return 2
      ;;
    11)
      printf '%s\n' "${display}"
      return 2
      ;;
    10)
      return 1
      ;;
    12)
      return 3
      ;;
    *)
      return 4
      ;;
  esac
}

client_submit_response_run_id() {
  local path=$1
  local strict=${2:-}
  local extracted
  local run_id

  if ! extracted="$(client_subshell_prepare; python3 -I - <<'PY' "$path" "${strict}"
import json
import pathlib
import sys

try:
    payload = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception:
    raise SystemExit(1)
if not isinstance(payload, dict):
    raise SystemExit(1)
if sys.argv[2] == "strict":
    for key in ("error", "message", "code"):
        if key in payload:
            raise SystemExit(1)
    if "success" in payload and payload["success"] is not True:
        raise SystemExit(1)
run_id = payload.get("run_id")
if not isinstance(run_id, str) or run_id == "":
    raise SystemExit(1)
if "\x00" in run_id:
    raise SystemExit(1)
try:
    run_id.encode("utf-8", "strict")
except UnicodeEncodeError:
    raise SystemExit(1)
sys.stdout.buffer.write((run_id + "__END__\n").encode("utf-8"))
PY
)"; then
    return 1
  fi
  run_id=${extracted%__END__}
  if ! client_run_id_is_valid "${run_id}"; then
    return 1
  fi
  printf '%s\n' "${run_id}"
}

client_submit_response_status() {
  local path=$1
  python3 -I - <<'PY' "$path"
import json
import pathlib
import sys

def printable(value):
    return value.encode("utf-8", "backslashreplace").decode("utf-8")

try:
    payload = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception:
    raise SystemExit(0)
if not isinstance(payload, dict):
    raise SystemExit(0)
status = payload.get("status", "")
if status:
    print(printable(str(status)))
PY
}

client_print_payload() {
  local path=$1
  if [[ ! -s "${path}" ]]; then
    printf '(empty response)\n'
    return 0
  fi

  if python3 -I -m json.tool "${path}" 2>/dev/null; then
    return 0
  fi
  cat "${path}"
}

client_first_nonempty_line() {
  local path=$1
  sed -n '/./{p;q;}' "${path}"
}

client_print_request_line() {
  local method=$1
  local url=$2
  local body_path=${3:-}
  local resolve=${4:-}
  local cert=${5:-${CALLER_CERT:-}}
  local key=${6:-${CALLER_KEY:-}}

  printf '+ curl --silent --show-error --cacert %q --cert %q --key %q ' "${CA_CERT}" "${cert}" "${key}"
  if [[ -n "${resolve}" ]]; then
    printf -- '--resolve %q ' "${resolve}"
  fi
  printf -- '-X %q ' "${method}"
  if [[ -n "${body_path}" ]]; then
    printf -- '-H %q --data @%q ' 'Content-Type: application/json' "${body_path}"
  fi
  printf '%q\n' "${url}"
}

# client_run_request_status_name_is_valid NAME prints why NAME cannot hold
# the HTTP status and returns 1 when it cannot.
client_run_request_status_name_is_valid() {
  local name=$1
  local declaration
  local flags

  if ! (LC_ALL=C; [[ "${name}" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]); then
    printf 'client_run_request: status variable name is invalid: %s\n' "${name:-<empty>}" >&2
    return 1
  fi
  if declaration="$(client_subshell_prepare; declare -p "${name}" 2>/dev/null)"; then
    flags="${declaration#declare -}"
    flags="${flags%% *}"
    case "${flags}" in
      *r*)
        printf 'client_run_request: status variable name is read-only: %s\n' "${name}" >&2
        return 1
        ;;
    esac
  fi
  return 0
}

# client_run_request fills the caller's variable named by $9 with the HTTP
# status. The wrapper declares no variable of its own, so any name the caller
# uses, including a local of the calling function such as http_status, is
# filled in the caller's scope.
client_run_request() {
  if ! client_run_request_status_name_is_valid "${9:-}"; then
    return 2
  fi
  client_run_request_run "$@" || return $?
  printf -v "$9" '%s' "${CLIENT_RUN_REQUEST_HTTP_STATUS}"
}

client_run_request_run() {
  local method=$1
  local url=$2
  local body_path=$3
  local response_path=$4
  local resolve=$5
  local cert=$6
  local key=$7
  local stderr_path=$8

  local -a args
  args=(
    --silent
    --show-error
    --connect-timeout "${CLIENT_CONNECT_TIMEOUT_SECONDS}"
    --max-time "${CLIENT_MAX_TIME_SECONDS}"
    --cacert "${CA_CERT}"
    --cert "${cert}"
    --key "${key}"
    --output "${response_path}"
    --write-out "%{http_code}"
    -X "${method}"
  )

  if [[ -n "${resolve}" ]]; then
    args+=(--resolve "${resolve}")
  fi
  if [[ -n "${body_path}" ]]; then
    args+=(-H 'Content-Type: application/json' --data @"${body_path}")
  fi

  local client_request_status_path
  local client_request_hup="false"
  local client_request_errexit_was_on="false"
  local client_request_created_folder="false"
  local http_status=""
  local curl_exit=0
  case "$-" in
    *e*)
      client_request_errexit_was_on="true"
      ;;
  esac
  if [[ -z "${CLIENT_TEMPORARY_FOLDER:-}" ]]; then
    if ! client_ensure_temporary_folder; then
      printf 'client_run_request: cannot create a temporary file in %s\n' "${TMPDIR:-/tmp}" >&2
      return "${CLIENT_TEMPORARY_FILE_EXIT_CODE}"
    fi
    client_request_created_folder="true"
  fi
  local client_request_status_path="${CLIENT_TEMPORARY_FOLDER}/client-run-request-status"
  # The status file has a fixed name inside this run's private folder; its
  # name is not read back through "$(...)": bash 5.2 can end a script with a
  # syntax error and exit code 2 when a signal trap runs while a command
  # substitution is parsed. No command substitution runs while this trap is
  # set.
  trap 'client_request_hup="true"' HUP
  trap 'trap - INT; kill -INT "$$"' INT
  if ! { : > "${client_request_status_path}"; } 2>/dev/null; then
    client_default_signals INT HUP
    if [[ "${client_request_hup}" == "true" ]]; then
      kill -HUP "$$"
    fi
    if [[ "${client_request_created_folder}" == "true" ]]; then
      client_remove_temporary_folder
    fi
    printf 'client_run_request: cannot create a temporary file in %s\n' "${TMPDIR:-/tmp}" >&2
    return "${CLIENT_TEMPORARY_FILE_EXIT_CODE}"
  fi
  exec 3<>"${client_request_status_path}"
  exec 4<"${client_request_status_path}"
  rm -f "${client_request_status_path}" 2>/dev/null || true
  client_default_signals INT HUP
  if [[ "${client_request_hup}" == "true" ]]; then
    kill -HUP "$$"
  fi
  local client_request_pid_file="${CLIENT_TEMPORARY_FOLDER}/request.pid"
  trap 'trap - INT; kill -INT "$$"' INT
  # No trap for these two while curl runs: bash would wait for curl to end
  # before it runs one.
  trap - TERM HUP
  set +e
  rm -f "${client_request_pid_file}" 2>/dev/null || true
  CLIENT_REQUEST_PID_FILE="${client_request_pid_file}"
  sh -c 'if ! printf "%s\n" "$$" 2>/dev/null > "$1"; then exit 125; fi; if [ ! -f "$1" ]; then exit 125; fi; shift; exec curl -q "$@"' \
    client-run-request "${client_request_pid_file}" "${args[@]}" "${url}" >&3 2>"${stderr_path}"
  curl_exit=$?
  rm -f "${client_request_pid_file}" 2>/dev/null || true
  CLIENT_REQUEST_PID_FILE=""
  IFS= read -r -u 4 http_status
  exec 3>&-
  exec 4<&-
  if [[ "${client_request_errexit_was_on}" == "true" ]]; then
    set -e
  else
    set +e
  fi
  client_default_signals INT TERM HUP
  if [[ "${client_request_created_folder}" == "true" ]]; then
    client_remove_temporary_folder
  fi

  if (( curl_exit != 0 )); then
    return "${curl_exit}"
  fi
  if ! (LC_ALL=C; [[ "${http_status}" =~ ^[0-9]{3}$ ]]); then
    return 23
  fi

  CLIENT_RUN_REQUEST_HTTP_STATUS="${http_status}"
}

client_stop_active_request() {
  local pid_file="${CLIENT_REQUEST_PID_FILE:-}"
  local pid=""
  local waited=0

  if [[ "${BASH_SUBSHELL:-0}" != "0" ]]; then
    return 0
  fi
  if [[ -z "${pid_file}" ]]; then
    return 0
  fi
  CLIENT_REQUEST_PID_FILE=""
  # A directory here means no shell has opened its PID file and none can any
  # more: the shell's own write fails, as does its check after the write. Up
  # to then the folder and everything in it stay for the exit handler.
  if mkdir -- "${pid_file}" 2>/dev/null; then
    return 0
  fi
  if [[ ! -e "${pid_file}" ]]; then
    return 0
  fi
  # Open the file first, remove its name, and only then read the number: a
  # shell that already opened it writes into the open file, and the reader
  # sees the number once the shell has written it.
  { rm -f "${pid_file}"; IFS= read -r pid; } < "${pid_file}" || pid=""
  if [[ -z "${pid}" ]]; then
    return 0
  fi
  {
    if kill -0 "${pid}" 2>/dev/null; then
      kill -TERM "${pid}" 2>/dev/null || true
      while kill -0 "${pid}" 2>/dev/null && (( waited < CLIENT_REQUEST_STOP_WAIT_TENTHS )); do
        sleep 0.1 || true
        waited=$(( waited + 1 ))
      done
      if kill -0 "${pid}" 2>/dev/null; then
        kill -KILL "${pid}" 2>/dev/null || true
      fi
    fi
    wait "${pid}" 2>/dev/null || true
  } 2>/dev/null
  return 0
}

client_ensure_temporary_folder() {
  local created

  if [[ -n "${CLIENT_TEMPORARY_FOLDER:-}" ]]; then
    return 0
  fi
  if ! created="$(client_subshell_prepare; mktemp -d "${TMPDIR:-/tmp}/execution-substrate-client.$$.XXXXXXXXXX" 2>/dev/null)"; then
    return 1
  fi
  CLIENT_TEMPORARY_FOLDER="${created}"
  return 0
}

client_remove_temporary_folder() {
  if [[ "${BASH_SUBSHELL:-0}" != "0" ]]; then
    return 0
  fi
  if [[ -n "${CLIENT_TEMPORARY_FOLDER:-}" ]]; then
    rm -rf -- "${CLIENT_TEMPORARY_FOLDER}" 2>/dev/null || true
    CLIENT_TEMPORARY_FOLDER=""
  fi
  rm -rf -- "${TMPDIR:-/tmp}/execution-substrate-client.$$".* 2>/dev/null || true
  return 0
}

client_cleanup_request_status_files() {
  client_stop_active_request
  rm -f "${TMPDIR:-/tmp}/client-run-request-status.$$".* 2>/dev/null || true
  client_remove_temporary_folder
}

client_transport_failure_is_temporary_file_failure() {
  local curl_exit=$1

  [[ "${curl_exit}" == "${CLIENT_TEMPORARY_FILE_EXIT_CODE}" ]]
}

client_transport_failure_is_certificate_verify_failure() {
  local curl_exit=$1

  case "${curl_exit}" in
    51|60|77)
      return 0
      ;;
  esac
  return 1
}

client_category_for_transport_failure() {
  local curl_exit=$1
  local stderr_path=$2
  local detail

  if client_transport_failure_is_temporary_file_failure "${curl_exit}"; then
    client_category_temporary_file
    return 0
  fi
  detail="$(client_subshell_prepare; client_trimmed_file "${stderr_path}")"
  if client_transport_failure_is_certificate_verify_failure "${curl_exit}"; then
    client_category_input
    return 0
  fi

  case "${curl_exit}" in
    35|58)
      client_category_auth
      return 0
      ;;
  esac

  if client_transport_failure_has_certificate_tls_alert "${curl_exit}" "${detail}"; then
    client_category_auth
    return 0
  fi

  client_category_readiness
}

client_category_for_http_failure() {
  local phase=$1
  local status=$2
  local code=$3
  local body=$4

  case "${status}" in
    401)
      client_category_auth
      return 0
      ;;
  esac

  if [[ "${status}" == "403" ]]; then
    case "${code}" in
      artifact_evidence_invalid|signer_not_allowed|signer_revoked|artifact_revoked)
        client_category_trust
        return 0
        ;;
      publish_forbidden)
        client_category_auth
        return 0
        ;;
    esac
    if [[ "${body}" == *"Authenticated caller identity required"* || "${body}" == *"Bootstrap PKI callers are not accepted"* || "${body}" == *"Caller not authorized for this operation"* ]]; then
      client_category_auth
      return 0
    fi
  fi

  case "${code}" in
    invalid_request|invalid_run_id|unsupported_execution_mode|unsupported_artifact_type|unsupported_capabilities|mount_conflict|execution_not_found|artifact_fact_conflict|resource_limit_exceeded)
      client_category_input
      ;;
    artifact_evidence_not_found|artifact_evidence_invalid|signer_not_allowed|signer_revoked|artifact_revoked|mount_artifact_invalid)
      client_category_trust
      ;;
    network_access_not_granted|workload_identity_not_granted|destructive_shell_command_denied|configured_static_script_content_denied)
      client_category_policy
      ;;
    logs_incomplete|logs_too_large|result_too_large)
      client_category_execution
      ;;
    workload_zone_vault_unavailable)
      client_category_runtime_config
      ;;
    execution_runtime_unavailable|submission_failed)
      client_category_substrate
      ;;
    logs_unavailable|result_unavailable|artifact_registry_unavailable|publish_failed|artifact_evidence_unavailable|payload_unavailable|trust_model_unavailable)
      client_category_readiness
      ;;
    *)
      if (( status >= 500 )); then
        if [[ "${phase}" == "submit" || "${phase}" == "lifecycle" || "${phase}" == "execution" || "${phase}" == "logs" || "${phase}" == "cancel" ]]; then
          client_category_substrate
        else
          client_category_readiness
        fi
      elif (( status >= 400 )); then
        client_category_input
      else
        client_category_readiness
      fi
      ;;
  esac
}

client_submit_5xx_code_is_before_nomad() {
  case "$1" in
    execution_runtime_unavailable|trust_model_unavailable|artifact_evidence_unavailable|workload_zone_vault_unavailable|payload_unavailable|submission_failed)
      return 0
      ;;
  esac
  return 1
}

client_http_failure_may_have_started_submit() {
  local phase=$1
  local status=$2
  local code=$3

  if [[ "${phase}" != "submit" ]]; then
    return 1
  fi
  case "${status}" in
    202)
      return 1
      ;;
    2[0-9][0-9])
      return 0
      ;;
  esac
  case "${status}" in
    5[0-9][0-9])
      if [[ "${code}" == "submission_failed" && "${status}" != "500" ]]; then
        return 0
      fi
      if client_submit_5xx_code_is_before_nomad "${code}"; then
        return 1
      fi
      return 0
      ;;
  esac
  return 1
}

client_transport_failure_has_certificate_tls_alert() {
  local curl_exit=$1
  local detail=$2
  local normalized

  case "${curl_exit}" in
    55|56) ;;
    *) return 1 ;;
  esac
  normalized="$(client_subshell_prepare; printf '%s' "${detail}" | LC_ALL=C tr '[:upper:]' '[:lower:]')"
  case "${normalized}" in
    *alert*)
      case "${normalized}" in
        *certificate*|*"unknown ca"*|*unknown_ca*)
          return 0
          ;;
      esac
      ;;
  esac
  return 1
}

client_transport_failure_may_have_started_submit() {
  local phase=$1
  local curl_exit=$2
  local detail=$3

  if [[ "${phase}" != "submit" ]]; then
    return 1
  fi
  if client_transport_failure_is_temporary_file_failure "${curl_exit}"; then
    return 1
  fi
  case "${curl_exit}" in
    5|6|7|35|51|58|60|77)
      return 1
      ;;
  esac
  if client_transport_failure_has_certificate_tls_alert "${curl_exit}" "${detail}"; then
    return 1
  fi
  return 0
}

client_next_step_for_http_failure() {
  local phase=$1
  local status=$2
  local code=$3
  local category=$4
  local include_retry=${5:-true}

  if client_http_failure_may_have_started_submit "${phase}" "${status}" "${code}"; then
    client_next_step_for_submit_ambiguity "${category}"
    return 0
  fi
  client_next_step_for_category "${category}" "${phase}" "${code}" "${include_retry}"
}

client_transport_failure_advice_suffix() {
  local curl_exit=$1

  case "${curl_exit}" in
    52|55|56)
      printf ' If this keeps happening, check that CALLER_CERT is valid and signed by the CA that the service trusts.'
      ;;
  esac
}

client_transport_failure_certificate_verify_cause() {
  local curl_exit=$1

  if ! client_transport_failure_is_certificate_verify_failure "${curl_exit}"; then
    return 0
  fi
  if [[ "${curl_exit}" == "60" ]]; then
    printf 'curl_certificate_verify_60'
  else
    printf 'curl_certificate_verify'
  fi
}

client_next_step_for_transport_failure() {
  local phase=$1
  local curl_exit=$2
  local detail=$3
  local category=$4
  local include_retry=${5:-true}
  local run_known=${6:-false}
  local advice
  local suffix
  local cause

  suffix="$(client_subshell_prepare; client_transport_failure_advice_suffix "${curl_exit}")"

  if client_transport_failure_is_temporary_file_failure "${curl_exit}"; then
    cause="$(client_subshell_prepare; client_category_temporary_file)"
    advice="$(client_subshell_prepare; client_next_step_for_category "${cause}" "${phase}" "" "${include_retry}" "" "${run_known}")"
    printf '%s%s\n' "${advice}" "${suffix}"
    return 0
  fi
  if [[ "${phase}" == "submit" ]]; then
    case "${curl_exit}" in
      18|23)
        local partial_answer="The answer to submit did not arrive in full or could not be saved, so ES may have started this run."
        advice="$(client_subshell_prepare; client_submit_ambiguity_next_step "${category}" "${partial_answer}")"
        printf '%s%s\n' "${advice}" "${suffix}"
        return 0
        ;;
    esac
  fi
  if client_transport_failure_may_have_started_submit "${phase}" "${curl_exit}" "${detail}"; then
    advice="$(client_subshell_prepare; client_submit_ambiguity_next_step "${category}" "No answer to submit arrived, so ES may have started this run.")"
    printf '%s%s\n' "${advice}" "${suffix}"
    return 0
  fi
  if client_transport_failure_is_certificate_verify_failure "${curl_exit}"; then
    cause="$(client_subshell_prepare; client_transport_failure_certificate_verify_cause "${curl_exit}")"
    advice="$(client_subshell_prepare; client_next_step_for_category "${category}" "${phase}" "${cause}" "${include_retry}")"
    printf '%s%s\n' "${advice}" "${suffix}"
    return 0
  fi
  advice="$(client_subshell_prepare; client_next_step_for_category "${category}" "${phase}" "" "${include_retry}")"
  printf '%s%s\n' "${advice}" "${suffix}"
}

client_print_failure_report() {
  local phase=$1
  local category=$2
  local message=$3
  local next_step=$4
  local status=${5:-}
  local code=${6:-}
  local heading=${7:-}

  if [[ -z "${heading}" ]]; then
    heading="${phase}: failed"
  fi
  printf '%s\n' "${heading}" >&2
  printf 'failure category: %s\n' "${category}" >&2
  if [[ -n "${status}" ]]; then
    printf 'http status: %s\n' "${status}" >&2
  fi
  if [[ -n "${code}" ]]; then
    printf 'service code: %s\n' "${code}" >&2
  fi
  printf 'message: %s\n' "${message}" >&2
  printf 'next: %s\n' "${next_step}" >&2
  CLIENT_FAILURE_REPORTED="true"
}

client_temporary_file_failure_message() {
  local folder=${1:-${TMPDIR:-/tmp}}

  printf 'cannot create a temporary file in %s\n' "${folder}"
}

client_report_temporary_file_failure() {
  local phase=$1
  local folder=${2:-${TMPDIR:-/tmp}}
  local folder_setting=${3:-}
  local run_known=${4:-false}
  local category
  local message
  local next_step

  category="$(client_subshell_prepare; client_category_temporary_file)"
  message="$(client_subshell_prepare; client_temporary_file_failure_message "${folder}")"
  next_step="$(client_subshell_prepare; client_next_step_for_category \
    "${category}" "${phase}" "" "true" "${folder_setting}" "${run_known}")"
  client_report_local_failure "${phase}" "${category}" "${message}" "${next_step}"
}

client_exit_temporary_file_failure() {
  local phase=$1
  local folder=${2:-${TMPDIR:-/tmp}}
  local folder_setting=${3:-}
  local run_known=${4:-false}

  client_report_temporary_file_failure "${phase}" "${folder}" "${folder_setting}" "${run_known}"
  exit "${CLIENT_TEMPORARY_FILE_EXIT_CODE}"
}

client_create_temporary_file() {
  local phase=$1
  local variable=$2
  local run_known=${3:-false}
  local path

  if ! client_ensure_temporary_folder; then
    client_exit_temporary_file_failure "${phase}" "" "" "${run_known}"
  fi
  if ! path="$(client_subshell_prepare; mktemp "${CLIENT_TEMPORARY_FOLDER}/tmp.XXXXXXXXXX" 2>/dev/null)"; then
    client_exit_temporary_file_failure "${phase}" "" "" "${run_known}"
  fi
  printf -v "${variable}" '%s' "${path}"
}

client_report_transport_failure() {
  local phase=$1
  local curl_exit=$2
  local stderr_path=$3
  local url=$4
  local include_retry=${5:-true}
  local run_known=${6:-false}
  local detail
  local category
  local next_step

  detail="$(client_subshell_prepare; client_trimmed_file "${stderr_path}")"
  if client_transport_failure_is_temporary_file_failure "${curl_exit}"; then
    detail="$(client_subshell_prepare; client_temporary_file_failure_message)"
  elif [[ -z "${detail}" ]]; then
    detail="curl failed for ${url}"
  fi
  category="$(client_subshell_prepare; client_category_for_transport_failure "${curl_exit}" "${stderr_path}")"
  next_step="$(client_subshell_prepare; client_next_step_for_transport_failure \
    "${phase}" "${curl_exit}" "${detail}" "${category}" "${include_retry}" "${run_known}")"
  client_print_failure_report "${phase}" "${category}" "${detail}" "${next_step}"
  if [[ -s "${stderr_path}" ]] && ! client_transport_failure_is_temporary_file_failure "${curl_exit}"; then
    printf 'curl stderr:\n' >&2
    cat "${stderr_path}" >&2
  fi
}

client_report_http_failure() {
  local phase=$1
  local status=$2
  local response_path=$3
  local include_retry=${4:-true}
  local code
  local message
  local body
  local category
  local next_step

  code="$(client_subshell_prepare; client_response_error_code "${response_path}")"
  message="$(client_subshell_prepare; client_response_error_message "${response_path}")"
  body="$(client_subshell_prepare; client_trimmed_file "${response_path}")"
  if [[ -z "${message}" ]]; then
    message="unexpected HTTP ${status} response"
  fi

  category="$(client_subshell_prepare; client_category_for_http_failure "${phase}" "${status}" "${code}" "${body}")"
  next_step="$(client_subshell_prepare; client_next_step_for_http_failure "${phase}" "${status}" "${code}" "${category}" "${include_retry}")"
  client_print_failure_report "${phase}" "${category}" "${message}" "${next_step}" "${status}" "${code}"
  printf 'response:\n' >&2
  client_print_payload "${response_path}" >&2
}

client_report_local_failure() {
  local phase=$1
  local category=$2
  local message=$3
  local next_step=${4:-}
  local include_retry=${5:-true}

  if [[ -z "${next_step}" ]]; then
    next_step="$(client_subshell_prepare; client_next_step_for_category "${category}" "${phase}" "" "${include_retry}")"
  fi
  client_print_failure_report "${phase}" "${category}" "${message}" "${next_step}"
}

client_require_env_or_die() {
  local phase=$1
  local name=$2
  local include_retry=${3:-true}

  if [[ -z "${!name:-}" ]]; then
    client_report_local_failure "${phase}" "$(client_subshell_prepare; client_category_input)" "${name} is required" "" "${include_retry}"
    exit 1
  fi
}

client_require_readable_file_or_die() {
  local phase=$1
  local label=$2
  local path=$3
  local include_retry=${4:-true}

  if [[ ! -r "${path}" ]]; then
    client_report_local_failure "${phase}" "$(client_subshell_prepare; client_category_input)" \
      "${label} must point to a readable file: ${path}" "" "${include_retry}"
    exit 1
  fi
}

client_require_json_file_or_die() {
  local phase=$1
  local label=$2
  local path=$3
  local include_retry=${4:-true}

  client_require_readable_file_or_die "${phase}" "${label}" "${path}" "${include_retry}"

  if ! python3 -I - <<'PY' "${path}"
import json
import pathlib
import sys

json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
PY
  then
    client_report_local_failure "${phase}" "$(client_subshell_prepare; client_category_input)" "${label} must contain valid JSON: ${path}" "" "${include_retry}"
    exit 1
  fi
}

client_validate_run_id_or_die() {
  local phase=$1
  local run_id=$2
  local include_retry=${3:-true}

  if ! client_run_id_is_valid "${run_id}"; then
    client_report_local_failure "${phase}" "$(client_subshell_prepare; client_category_input)" \
      "RUN_ID must match run-<16 hex characters>: ${run_id}" "" "${include_retry}"
    exit 1
  fi
}

# client_make_output_folder_or_die PHASE BASE NAME prints the path of a new
# folder in BASE: NAME and six random characters, mode 0700. It makes BASE when
# it is missing, for the caller alone.
#
# The folder's own mode is not enough: whoever can change BASE, or a folder
# above it, can put another folder in its place while the helper runs, and the
# helper sends requests from it. So each of these folders must belong to the
# caller, to root or to the user who ran sudo, and may be writable by its group
# or by others only when it is sticky, as /tmp is.
#
# A folder that belongs to the overflow user, or a refusal of /, means the
# caller cannot tell accounts apart in a sandbox, so the next step says to run
# outside it rather than to change the folder.
client_make_output_folder_or_die() {
  local phase=$1
  local base=$2
  local name=$3
  local folder_setting=${4:-}
  local run_known=${5:-false}
  local checked
  local check_status
  local next_step
  local created

  if ! (umask 077 && mkdir -p -- "${base}") 2>/dev/null; then
    client_exit_temporary_file_failure "${phase}" "${base}" "${folder_setting}" "${run_known}"
  fi
  # The answer is BASE's real path with a slash at the end: a link on the way
  # that somebody changes later leads nowhere else.
  if checked="$(client_subshell_prepare; python3 -I - "${base}" <<'PY'
import os
import pathlib
import stat
import sys

base = pathlib.Path(os.path.realpath(sys.argv[1]))
trusted = {0, os.geteuid()}
if os.environ.get("SUDO_UID", "").isdigit():
    trusted.add(int(os.environ["SUDO_UID"]))
overflow = None
try:
    with open("/proc/sys/kernel/overflowuid", encoding="ascii") as file:
        overflow = int(file.read().strip())
except (OSError, ValueError):
    pass

def judge(path, info):
    problem = ""
    if not stat.S_ISDIR(info.st_mode):
        problem = "is not a folder"
    elif info.st_uid not in trusted:
        problem = f"belongs to another account (uid {info.st_uid})"
    elif info.st_mode & stat.S_ISVTX:
        return
    elif info.st_mode & stat.S_IWOTH:
        problem = "can be changed by every account"
    elif info.st_mode & stat.S_IWGRP:
        problem = "can be changed by its group"
    if problem:
        print(f"the output folder {base} is refused: {path} {problem}")
        if str(path) == "/" or info.st_uid == overflow:
            sys.exit(2)
        sys.exit(1)

# From / down: in a folder that passed, no other account can replace a folder
# that passes next, so each one stays where it was looked at. The path has no
# link in it, so a link here was put in since then and is refused. A folder that
# passed by its name is then judged from inside, by its entry ".", as its user
# finds it.
for path in [*reversed(base.parents), base]:
    judge(path, os.lstat(path))
    judge(path, os.stat(os.path.join(path, ".")))
print(os.path.join(base, ""))
PY
  )"; then
    :
  else
    check_status=$?
    next_step="Run chmod go-w on the folder named last if it is yours, or name another output folder"
    if [[ ${check_status} -eq 2 ]]; then
      next_step="The script cannot tell accounts apart in this sandbox, so run it outside the sandbox and retry."
    else
      if [[ -n "${folder_setting}" ]]; then
        next_step="${next_step} with ${folder_setting}"
      fi
      next_step="${next_step}, then retry."
    fi
    client_report_local_failure "${phase}" "$(client_subshell_prepare; client_category_input)" "${checked:-cannot check the output folder ${base}}" "${next_step}"
    exit 1
  fi
  if ! created="$(client_subshell_prepare; mktemp -d "${checked}${name}-XXXXXX" 2>/dev/null)"; then
    client_exit_temporary_file_failure "${phase}" "${base}" "${folder_setting}" "${run_known}"
  fi
  printf '%s\n' "${created}"
}

client_validate_integer_setting() {
  local phase=$1
  local name=$2
  local value=$3
  local min=$4
  local max=$5
  local include_retry=${6:-true}
  local message

  if (LC_ALL=C; [[ "${value}" =~ ^(0|[1-9][0-9]{0,9})$ ]]) && (( 10#${value} >= min && 10#${value} <= max )); then
    return 0
  fi
  message="${name} must be a whole number from ${min} to ${max}: ${value}"
  client_report_local_failure "${phase}" "$(client_subshell_prepare; client_category_input)" "${message}" "" "${include_retry}"
  exit 1
}
