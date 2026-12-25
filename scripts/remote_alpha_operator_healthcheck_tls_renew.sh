#!/usr/bin/env bash
set -euo pipefail

# Kept as the caller gave it: a name inside the working folder stays inside the
# folder that the staged run has entered.
SCRIPT_DIR="$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=scripts/internal/remote_alpha_operator_healthcheck_tls_renew.sh
source "${SCRIPT_DIR}/internal/remote_alpha_operator_healthcheck_tls_renew.sh"

remote_alpha_operator_healthcheck_tls_renew_main "$@"
