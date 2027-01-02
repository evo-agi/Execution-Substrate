#!/usr/bin/env bash
# The Vault that keeps the services' secrets: set it up, open it, check it.
#   sudo scripts/vault_setup.sh init       # a new, empty Vault with one unseal key
#   sudo scripts/vault_setup.sh configure  # keys, roles and policies as they should be
#   sudo scripts/vault_setup.sh configure --new-signing-key ags  # and its next key
#   sudo scripts/vault_setup.sh configure --addon mags  # and an optional service
#   sudo scripts/vault_setup.sh put-secret mags/agent-runs  # or delete-secret
#   sudo scripts/vault_setup.sh unseal     # after a restart of the host
#   sudo scripts/vault_setup.sh check      # asks for nothing, changes nothing
# A service that runs as another user than its own name: --account es=root
# Contract: .docs/system_overview/secret_store.md
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"  # with its links, which the tool checks
# -I: ignore PYTHON* variables, the user site directory and the script's
# directory on the import path. -B: write no bytecode next to the script.
exec /usr/bin/python3 -I -B "${SCRIPT_DIR}/internal/vault_setup.py" "$@"
