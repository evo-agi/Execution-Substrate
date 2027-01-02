#!/usr/bin/env bash
# The closed networks that runs on an egress lane use, and the host's rules
# around them.
#   sudo scripts/egress_lanes.sh apply   # make them as the settings say
#   sudo scripts/egress_lanes.sh check   # changes nothing
#   sudo scripts/egress_lanes.sh remove  # take all of it away
# Contract: .docs/system_overview/egress_lanes.md
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# -I: ignore PYTHON* variables, the user site directory and the script's
# directory on the import path. -B: write no bytecode next to the script.
exec /usr/bin/python3 -I -B "${SCRIPT_DIR}/internal/egress_lanes.py" "$@"
