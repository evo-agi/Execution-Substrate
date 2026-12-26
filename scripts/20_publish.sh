#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/internal/bringup.sh
source "${SCRIPT_DIR}/internal/bringup.sh"
# shellcheck source=scripts/internal/client_failures.sh
source "${SCRIPT_DIR}/internal/client_failures.sh"

PHASE="publish"
PUBLISH_URL="${AGS_URL:-}/v1/artifacts:publish"

required_envs=(
  AGS_URL
  CA_CERT
  CALLER_CERT
  CALLER_KEY
  PUBLISH_JSON
)

for name in "${required_envs[@]}"; do
  client_require_env_or_die "${PHASE}" "${name}"
done

client_require_readable_file_or_die "${PHASE}" "CA_CERT" "${CA_CERT}"
client_require_readable_file_or_die "${PHASE}" "CALLER_CERT" "${CALLER_CERT}"
client_require_readable_file_or_die "${PHASE}" "CALLER_KEY" "${CALLER_KEY}"
client_require_json_file_or_die "${PHASE}" "PUBLISH_JSON" "${PUBLISH_JSON}"

publish_response_existed_before="false"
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

if [[ -n "${PUBLISH_RESPONSE:-}" && -f "${PUBLISH_RESPONSE}" ]]; then
  publish_response_existed_before="true"
fi
client_print_request_line POST "${PUBLISH_URL}" "${PUBLISH_JSON}" "${AGS_RESOLVE:-}" "${CALLER_CERT}" "${CALLER_KEY}"

publish_status=""
if client_run_request POST "${PUBLISH_URL}" "${PUBLISH_JSON}" "${tmp_response}" "${AGS_RESOLVE:-}" "${CALLER_CERT}" "${CALLER_KEY}" "${tmp_stderr}" publish_status; then
  :
else
  curl_exit=$?
  client_save_failed_response "${PUBLISH_RESPONSE:-}" "${tmp_response}"
  client_report_transport_failure "${PHASE}" "${curl_exit}" "${tmp_stderr}" "${PUBLISH_URL}"
  if [[ "${CLIENT_RESPONSE_SAVE_FAILED}" == "true" ]]; then
    client_print_response_save_failure "${PHASE}" "${PUBLISH_RESPONSE}"
  fi
  if client_saved_answer_was_left_alone "${PUBLISH_RESPONSE:-}" "${publish_response_existed_before}"; then
    client_print_unchanged_saved_answer "${PUBLISH_RESPONSE}"
  fi
  exit "${curl_exit}"
fi

if [[ -n "${PUBLISH_RESPONSE:-}" ]]; then
  cp "${tmp_response}" "${PUBLISH_RESPONSE}"
  echo "saved publish response to ${PUBLISH_RESPONSE}"
fi

if [[ "${publish_status}" != "200" ]]; then
  client_report_http_failure "${PHASE}" "${publish_status}" "${tmp_response}"
  exit 22
fi

echo "publish: success"
client_print_payload "${tmp_response}"
printf '\n'

artifact_digest="$(python3 -I - <<'PY' "${tmp_response}"
import json, pathlib, sys
payload = json.loads(pathlib.Path(sys.argv[1]).read_text())
print(payload.get("artifact_digest", ""))
PY
)"

if [[ -n "${artifact_digest}" ]]; then
  echo "ARTIFACT_DIGEST=${artifact_digest}"
fi
