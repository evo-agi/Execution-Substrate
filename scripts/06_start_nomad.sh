#!/usr/bin/env bash
set -euo pipefail

if [[ -z "${NOMAD_CONFIG:-}" ]]; then
  echo "NOMAD_CONFIG is required" >&2
  exit 1
fi
if [[ ! -r "${NOMAD_CONFIG}" || -d "${NOMAD_CONFIG}" ]]; then
  echo "NOMAD_CONFIG must point to a readable file: ${NOMAD_CONFIG}" >&2
  exit 1
fi

NOMAD_ARGS=(agent "-config=${NOMAD_CONFIG}")

if [[ -n "${NOMAD_CLIENT_CPU_TOTAL_COMPUTE:-}" ]]; then
  # Taken only when the arithmetic says it is positive, so an arithmetic error
  # refuses it. 10# reads a leading 0 as decimal, not octal, the C locale
  # keeps [0-9] to ASCII digits, and nine digits keep the arithmetic from
  # overflowing. Nomad gets the value as a plain decimal number.
  if ! { (LC_ALL=C; [[ "${NOMAD_CLIENT_CPU_TOTAL_COMPUTE}" =~ ^[0-9]{1,9}$ ]]) && (( 10#${NOMAD_CLIENT_CPU_TOTAL_COMPUTE} > 0 )); }; then
    echo "NOMAD_CLIENT_CPU_TOTAL_COMPUTE must be a positive integer when set" >&2
    exit 1
  fi
  NOMAD_CLIENT_CPU_TOTAL_COMPUTE=$((10#${NOMAD_CLIENT_CPU_TOTAL_COMPUTE}))

  override_dir="${BRINGUP_DIR:-$(pwd)/.tmp/bringup}"
  override_path="${override_dir}/nomad-client-overrides.hcl"
  mkdir -p "${override_dir}"
  rm -f "${override_path}"
  (umask 077 && set -o noclobber && cat >"${override_path}") <<EOF
client {
  cpu_total_compute = ${NOMAD_CLIENT_CPU_TOTAL_COMPUTE}
}
EOF
  echo "nomad override: cpu_total_compute=${NOMAD_CLIENT_CPU_TOTAL_COMPUTE} (temporary bounded slice-0 override; this host is not naturally self-schedulable)" >&2
  NOMAD_ARGS+=("-config=${override_path}")
fi

# Bring-up sets this for the start in which it provisions Nomad's ACLs
# (write_nomad_provisioning_files). It comes last: Nomad's last config wins.
if [[ -n "${NOMAD_PROVISIONING_CONFIG:-}" ]]; then
  NOMAD_ARGS+=("-config=${NOMAD_PROVISIONING_CONFIG}")
fi

printf '+ '
printf '%q ' nomad "${NOMAD_ARGS[@]}"
printf '\n'

exec nomad "${NOMAD_ARGS[@]}"
