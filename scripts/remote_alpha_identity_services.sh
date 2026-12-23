#!/usr/bin/env bash
# SPIRE and Vault on the Remote Alpha box, on or off as one.
#   sudo scripts/remote_alpha_identity_services.sh status
#   sudo scripts/remote_alpha_identity_services.sh off [--apply]
#   sudo scripts/remote_alpha_identity_services.sh on [--apply]
# Contract: .docs/system_overview/remote_supported_host_alpha.md, section
# "Remote SPIRE And Vault Off And On".
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# -I: ignore PYTHON* variables, the user site directory and the script's
# directory on the import path. -B: write no bytecode next to the script.
exec /usr/bin/python3 -I -B "${SCRIPT_DIR}/internal/remote_alpha_identity_services.py" "$@"
