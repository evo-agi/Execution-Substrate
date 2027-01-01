#!/usr/bin/env bash
set -euo pipefail

if [[ -n "${EXECUTION_SUBSTRATE_REPO_ROOT:-}" ]]; then
  REPO_ROOT="${EXECUTION_SUBSTRATE_REPO_ROOT}"
  SCRIPT_DIR="${REPO_ROOT}/scripts"
else
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
fi
source "${SCRIPT_DIR}/internal/supported_local_retained_result_auth.sh"
source "${SCRIPT_DIR}/internal/nomad_acl.sh"
ES_ROOTS_HELPER="${SCRIPT_DIR}/internal/supported_local_execution_roots.py"
ES_ROOTS_PROFILE="service-root-v1"

ACTION="${1:-setup}"
PROOF_DIR="${SUPPORTED_LOCAL_PROOF_DIR:-/tmp/execution-substrate-supported-local-proof}"
PROOF_ID="${SUPPORTED_LOCAL_PROOF_ID:-supported-local}"
PORT_BASE="${SUPPORTED_LOCAL_PORT_BASE:-18440}"
RUNTIME_SUPPORT_INSTALL_PATH="${SUPPORTED_LOCAL_RUNTIME_SUPPORT_BINARY:-/usr/local/bin/es-runtime-support}"
PREBUILT_RUNTIME_SUPPORT_BINARY="${SUPPORTED_LOCAL_PREBUILT_RUNTIME_SUPPORT_BINARY:-}"
RETAINED_RESULT_AUTH_STORE_ID="${SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_STORE_ID:-}"
RETAINED_RESULT_AUTH_KEY_ID="${SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_KEY_ID:-}"
RETAINED_RESULT_AUTH_KEY_FILE="${SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_KEY_FILE:-}"
# Nomad stays on loopback and serves HTTPS only; only its port can differ
# from 4646 (a test that starts its own Nomad uses another one). Its CA is
# the one scripts/70_linux_setup.sh issues; ES also pins the server key.
SUPPORTED_LOCAL_NOMAD_PORT="${SUPPORTED_LOCAL_NOMAD_PORT:-4646}"
SUPPORTED_LOCAL_NOMAD_ADDR="https://127.0.0.1:${SUPPORTED_LOCAL_NOMAD_PORT}"
SUPPORTED_LOCAL_NOMAD_CACERT="${SUPPORTED_LOCAL_NOMAD_CACERT:-/etc/nomad.d/tls/ca.pem}"
SUPPORTED_LOCAL_NOMAD_SERVER_NAME="server.global.nomad"
SUPPORTED_LOCAL_NOMAD_SERVER_SPKI_SHA256=""
NOMAD_ACL_DIR="${SUPPORTED_LOCAL_NOMAD_ACL_DIR:-/etc/execution-substrate/nomad-acl}"
# ES's state folder is outside the proof folder: every folder above it must
# belong to root or to ES's user (create_supported_local_es_state). /run is
# emptied at boot, as /tmp is, so the folder lasts as long as the proof.
ES_STATE_PARENT="${SUPPORTED_LOCAL_ES_STATE_PARENT:-/run/execution-substrate/supported-local}"
# The user Nomad runs as (root for nomad.service): tokens go only to a
# listener that user owns.
NOMAD_USER="${SUPPORTED_LOCAL_NOMAD_USER:-root}"
GO_REQUIRED_VERSION="go1.26.12"

ARS_PORT=$((PORT_BASE + 2))
EGS_PORT=$((PORT_BASE + 3))
AGS_PORT=$((PORT_BASE + 4))
ES_PORT=$((PORT_BASE + 5))
SECRET_STORE_PORT=$((PORT_BASE + 6))

ARS_HOST="server.artifact-registry.internal"
EGS_HOST="server.execution-governance.internal"
AGS_HOST="server.artifact-governance.internal"
ES_HOST="server.execution.internal"

usage() {
  cat <<'EOF'
Usage:
  scripts/72_supported_local_setup.sh setup

This helper prepares the repo-owned supported-local proof environment on a Linux
host/VM that already satisfies the supported-host baseline (Docker healthy,
packaged pre-managed non-dev nomad.service, natural cpu.totalcompute).

What it writes under /tmp/execution-substrate-supported-local-proof by default:
  - generated control-plane Dockerfile for guest-writable image builds
  - runtime CA and leaf certs
  - ARS/EGS/AGS/ES JSON configs, mode 0600
  - the secret store: a Vault on 127.0.0.1 (port base + 6) with this
    install's own freshly made AGS and EGS signing keys. It keeps them in
    memory only: once it has stopped, the proof needs a new setup
  - ARS storage root
  - operator env.sh for scripts/01_bringup.sh and scripts/60_execute_loop.sh

ES's state folder, with its installation database, is not in the proof
folder: setup makes it as root at
/run/execution-substrate/supported-local/<proof-id>/es-state.

Optional environment variables:
  SUPPORTED_LOCAL_PROOF_DIR=/abs/path
  SUPPORTED_LOCAL_PROOF_ID=<proof-id>
  SUPPORTED_LOCAL_PORT_BASE=18440
  SUPPORTED_LOCAL_RUNTIME_SUPPORT_BINARY=/abs/path/to/es-runtime-support
  SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_STORE_ID=<stable non-secret identifier>
  SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_KEY_ID=<stable non-secret identifier>
  SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_KEY_FILE=/external/private/keys/key
  SUPPORTED_LOCAL_NOMAD_ACL_DIR=/etc/execution-substrate/nomad-acl
  SUPPORTED_LOCAL_ES_STATE_PARENT=/run/execution-substrate/supported-local   holds <proof-id>/es-state
  SUPPORTED_LOCAL_NOMAD_PORT=4646   Nomad HTTPS port on 127.0.0.1
  SUPPORTED_LOCAL_NOMAD_CACERT=/etc/nomad.d/tls/ca.pem   Nomad's CA certificate
  SUPPORTED_LOCAL_NOMAD_USER=root   user Nomad runs as
  SUPPORTED_LOCAL_ES_ROOTS_PROFILE=service-root-v1   only accepted profile

Nomad must enforce access control (ACLs): scripts/70_linux_setup.sh enables
and bootstraps them and keeps the management token in the directory named by
SUPPORTED_LOCAL_NOMAD_ACL_DIR. Setup then runs scripts/nomad_acl_setup.sh as
root (sudo -n) to keep or issue ES's submit token (es-token, owned by root,
because ES runs as root in this profile) and a read-only observer token
(observer-token, owned by the user running setup). es.json names es-token as
nomad.token_file and env.sh exports NOMAD_TOKEN_FILE=<observer-token>.
Nomad serves HTTPS only (TLS 1.3); scripts trust only
SUPPORTED_LOCAL_NOMAD_CACERT, and es.json pins the key of the certificate
the running Nomad presents (nomad.server_spki_sha256).
EOF
}

require_command() {
  local name=$1
  if ! command -v "${name}" >/dev/null 2>&1; then
    echo "${name} is required" >&2
    exit 1
  fi
}

require_supported_go_toolchain() {
  local observed_version

  require_command go
  observed_version="$(env GOTOOLCHAIN=local go version 2>/dev/null | awk '{print $3}' || true)"
  if [[ "${observed_version}" != "${GO_REQUIRED_VERSION}" ]]; then
    echo "unsupported Go toolchain: expected ${GO_REQUIRED_VERSION}, observed ${observed_version:-unavailable}" >&2
    exit 1
  fi
}

supported_local_setup_requires_local_go() {
  # local-Go-required: setup always runs local Go helpers and may compile
  # es-runtime-support. A prebuilt es-runtime-support bypasses only its own
  # build step; it is not a no-local-Go setup path.
  # prebuilt/no-local-Go: not applicable for this setup entry point.
  return 0
}

preflight_supported_local_setup_go_if_required() {
  if supported_local_setup_requires_local_go; then
    require_supported_go_toolchain
  fi
}

preflight_supported_local_setup_retained_result_auth() {
  local proof_dir="${1:-${PROOF_DIR}}"
  supported_local_validate_retained_result_auth \
    "${RETAINED_RESULT_AUTH_STORE_ID}" \
    "${RETAINED_RESULT_AUTH_KEY_ID}" \
    "${RETAINED_RESULT_AUTH_KEY_FILE}" \
    "${proof_dir}" \
    "${proof_dir}/es-staging" \
    "${proof_dir}/es-results"
}

# Refuse before any effect unless the token directory is placed outside the
# proof scopes and the host's Nomad presents a certificate from its CA and
# enforces ACLs with no anonymous policy.
preflight_supported_local_setup_nomad_acl() {
  local proof_dir="${1:-${PROOF_DIR}}"
  # Taken only when the arithmetic says it is a port, so an arithmetic error
  # refuses it; the C locale keeps [0-9] to ASCII digits.
  if ! { (LC_ALL=C; [[ "${SUPPORTED_LOCAL_NOMAD_PORT}" =~ ^[1-9][0-9]{0,4}$ ]]) && (( 10#${SUPPORTED_LOCAL_NOMAD_PORT} <= 65535 )); }; then
    echo "supported-local Nomad port must be a TCP port number" >&2
    return 1
  fi
  if [[ "${SUPPORTED_LOCAL_NOMAD_CACERT}" != /* || -L "${SUPPORTED_LOCAL_NOMAD_CACERT}" || ! -f "${SUPPORTED_LOCAL_NOMAD_CACERT}" || ! -r "${SUPPORTED_LOCAL_NOMAD_CACERT}" ]]; then
    echo "supported-local Nomad CA certificate is missing; run scripts/70_linux_setup.sh as root, which issues Nomad's TLS certificate" >&2
    return 1
  fi
  nomad_acl_validate_dir_placement \
    "${NOMAD_ACL_DIR}" \
    "${proof_dir}" \
    "${proof_dir}/es-staging" \
    "${proof_dir}/es-results" || return 1
  observe_supported_local_nomad_server_key || return 1
  if ! NOMAD_ADDR="${SUPPORTED_LOCAL_NOMAD_ADDR}" NOMAD_CACERT="${SUPPORTED_LOCAL_NOMAD_CACERT}" nomad_acl_state_check >/dev/null; then
    echo "supported-local Nomad does not enforce access control; run scripts/70_linux_setup.sh as root, which enables and bootstraps Nomad ACLs" >&2
    return 1
  fi
}

preflight_supported_local_setup_execution_roots() {
  if [[ "${SUPPORTED_LOCAL_ES_ROOTS_PROFILE:-${ES_ROOTS_PROFILE}}" != "${ES_ROOTS_PROFILE}" ]]; then
    echo "supported-local execution-root profile is invalid" >&2
    return 1
  fi
  if [[ -n "${CONTROL_PLANE_IMAGE:-}" && "${CONTROL_PLANE_IMAGE}" != "execution-substrate/control-plane:supported-local" ]]; then
    echo "supported-local service image is incompatible" >&2
    return 1
  fi
  if [[ -n "${CONTROL_PLANE_DOCKERFILE:-}" && "${CONTROL_PLANE_DOCKERFILE}" != "${PROOF_DIR}/Dockerfile" ]]; then
    echo "supported-local service Dockerfile is incompatible" >&2
    return 1
  fi
  if ! python3 -I "${ES_ROOTS_HELPER}" preflight "${PROOF_DIR}" "${PROOF_ID}" >/dev/null 2>&1; then
    echo "supported-local execution-root scope is invalid" >&2
    return 1
  fi
  if (( EUID != 0 )); then
    if ! command -v sudo >/dev/null 2>&1 || ! sudo -n true >/dev/null 2>&1; then
      echo "supported-local execution-root privilege is unavailable" >&2
      return 1
    fi
  fi
}

provision_supported_local_execution_roots() {
  local binding
  if ! binding="$(python3 -I "${ES_ROOTS_HELPER}" bind "${PROOF_DIR}" "${PROOF_ID}" 2>/dev/null)"; then
    echo "supported-local execution roots invalid" >&2
    return 1
  fi
  if (( EUID == 0 )); then
    if ! python3 -I "${ES_ROOTS_HELPER}" provision "${PROOF_DIR}" "${PROOF_ID}" "${binding}" >/dev/null 2>&1; then
      echo "supported-local execution roots invalid" >&2
      return 1
    fi
  elif ! sudo -n python3 -I "${ES_ROOTS_HELPER}" provision "${PROOF_DIR}" "${PROOF_ID}" "${binding}" >/dev/null 2>&1; then
    echo "supported-local execution roots invalid" >&2
    return 1
  fi
}

# Keep or issue ES's submit token and the observer token. The script is
# idempotent: a working token is kept, so a running ES is not disturbed.
provision_supported_local_nomad_acl() {
  local observer_user
  local -a command

  observer_user="$(id -un)"
  command=(
    env
    "NOMAD_ADDR=${SUPPORTED_LOCAL_NOMAD_ADDR}"
    "NOMAD_CACERT=${SUPPORTED_LOCAL_NOMAD_CACERT}"
    "NOMAD_ACL_DIR=${NOMAD_ACL_DIR}"
    "NOMAD_USER=${NOMAD_USER}"
    "ES_USER=root"
    "OBSERVER_USER=${observer_user}"
    bash "${SCRIPT_DIR}/nomad_acl_setup.sh" provision
  )
  if (( EUID != 0 )); then
    command=(sudo -n "${command[@]}")
  fi
  if ! "${command[@]}"; then
    echo "supported-local Nomad access control provisioning failed" >&2
    return 1
  fi
}

# The observer token can read the agent. Refuse a Nomad whose drivers or
# Docker plugin limits are not the supported ones before any proof effect.
verify_supported_local_nomad_runtime_posture() {
  local agent_path
  local status=0

  agent_path="$(mktemp)"
  if ! NOMAD_ADDR="${SUPPORTED_LOCAL_NOMAD_ADDR}" NOMAD_CACERT="${SUPPORTED_LOCAL_NOMAD_CACERT}" NOMAD_TOKEN_FILE="${NOMAD_ACL_DIR}/observer-token" \
      nomad_api_get "/v1/agent/self" "${agent_path}" || ! nomad_runtime_posture_check "${agent_path}"; then
    echo "supported-local Nomad does not limit its drivers the supported way; run scripts/70_linux_setup.sh as root, then rerun this setup" >&2
    status=1
  fi
  rm -f "${agent_path}"
  return "${status}"
}

# es.json pins the key of the certificate the running Nomad presents, once it
# verified under Nomad's CA for its server name: the certificate
# scripts/70_linux_setup.sh issued, because that CA signs nothing else.
observe_supported_local_nomad_server_key() {
  if ! SUPPORTED_LOCAL_NOMAD_SERVER_SPKI_SHA256="$(python3 -I "${SCRIPT_DIR}/internal/nomad_tls_identity.py" pin \
      "${SUPPORTED_LOCAL_NOMAD_ADDR}" "${SUPPORTED_LOCAL_NOMAD_CACERT}" "${SUPPORTED_LOCAL_NOMAD_SERVER_NAME}")"; then
    echo "supported-local Nomad does not present a certificate from its CA; run scripts/70_linux_setup.sh as root, then rerun this setup" >&2
    return 1
  fi
}

write_supported_local_execution_root_evidence() {
  local proof_dir=$1
  if ! python3 -I - "${proof_dir}" >/dev/null 2>&1 <<'PY'
import json
import os
import stat
import sys

payload = (json.dumps({
    "schema": "supported-local-execution-roots-setup-safe-v1",
    "profile": "service-root-v1",
    "configured_root_uid": 0,
    "configured_root_gid": 0,
    "configured_root_mode": "0755",
    "static_root_owner_mode_checked": True,
    "operator_write_access_required": False,
    "container_identity_or_behavioral_capability_proved": False,
}, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
root_fd = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
try:
    name = "execution-roots-setup-safe.json"
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=root_fd)
    try:
        os.fchmod(fd, 0o600)
        if os.write(fd, payload) != len(payload):
            raise OSError()
        os.fsync(fd)
        held = os.fstat(fd)
        visible = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
        if (not stat.S_ISREG(held.st_mode) or held.st_nlink != 1 or
                stat.S_IMODE(held.st_mode) != 0o600 or held.st_size != len(payload) or
                (held.st_dev, held.st_ino, held.st_uid, held.st_gid, held.st_mode) !=
                (visible.st_dev, visible.st_ino, visible.st_uid, visible.st_gid, visible.st_mode)):
            raise OSError()
    finally:
        os.close(fd)
finally:
    os.close(root_fd)
PY
  then
    echo "supported-local execution roots invalid" >&2
    return 1
  fi
}

supported_local_setup_repair_test_sentinel() {
  if [[ "${SUPPORTED_LOCAL_REPAIR_TEST_SENTINEL:-}" == "after-go-preflight" ]]; then
    echo "supported-local setup exact Go preflight complete"
    exit 0
  fi
}

stop_background_process() {
  local pid_file=$1
  local pid=""

  if [[ -r "${pid_file}" ]]; then
    pid="$(tr -d '[:space:]' <"${pid_file}")"
  fi
  if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
    kill "${pid}" >/dev/null 2>&1 || true
    wait "${pid}" >/dev/null 2>&1 || true
  fi
}

# openssl creates the file of -keyout with mode 0600 itself.
make_leaf_certificate() {
  local tls_dir=$1
  local ca_cert=$2
  local ca_key=$3
  local prefix=$4
  local common_name=$5
  local san=$6

  openssl req -new -newkey rsa:2048 -nodes \
    -keyout "${tls_dir}/${prefix}-key.pem" \
    -out "${tls_dir}/${prefix}.csr" \
    -subj "/CN=${common_name}" >/dev/null 2>&1
  cat > "${tls_dir}/${prefix}.ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=${san}
EOF
  openssl x509 -req \
    -in "${tls_dir}/${prefix}.csr" \
    -CA "${ca_cert}" \
    -CAkey "${ca_key}" \
    -CAcreateserial \
    -out "${tls_dir}/${prefix}-cert.pem" \
    -days 30 \
    -extfile "${tls_dir}/${prefix}.ext" >/dev/null 2>&1
}

build_runtime_support_binary() {
  local output_path="${PROOF_DIR}/bin/es-runtime-support"
  local target_arch

  echo "==> building es-runtime-support to ${output_path}"
  require_supported_go_toolchain
  target_arch="$(env GOTOOLCHAIN=local go env GOARCH)"
  mkdir -p "$(dirname "${output_path}")"
  (
    cd "${REPO_ROOT}"
    env GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH="${target_arch}" go build -o "${output_path}" ./cmd/es-runtime-support
  )
  echo "==> installing es-runtime-support to ${RUNTIME_SUPPORT_INSTALL_PATH}"
  if install -m 0755 "${output_path}" "${RUNTIME_SUPPORT_INSTALL_PATH}" 2>/dev/null; then
    return 0
  fi
  require_command sudo
  sudo install -m 0755 "${output_path}" "${RUNTIME_SUPPORT_INSTALL_PATH}"
}

install_prebuilt_binary() {
  local source_path=$1
  local destination_path=$2
  local label=$3

  if [[ ! -r "${source_path}" ]]; then
    echo "${label} prebuilt binary is not readable: ${source_path}" >&2
    exit 1
  fi

  echo "==> using prebuilt ${label} binary from ${source_path}"
  mkdir -p "$(dirname "${destination_path}")"
  if install -m 0755 "${source_path}" "${destination_path}" 2>/dev/null; then
    return 0
  fi
  require_command sudo
  sudo install -m 0755 "${source_path}" "${destination_path}"
}

prepare_runtime_support_binary() {
  if [[ -n "${PREBUILT_RUNTIME_SUPPORT_BINARY}" ]]; then
    install_prebuilt_binary "${PREBUILT_RUNTIME_SUPPORT_BINARY}" "${RUNTIME_SUPPORT_INSTALL_PATH}" "es-runtime-support"
    return 0
  fi
  build_runtime_support_binary
}

# Each install signs with its own keys (.docs/system_overview/configuration.md,
# "Signing keys"). AGS and EGS sign through the secret store, so this gives the
# proof root a small Vault that keeps everything in memory, with a new key for
# each of them. The config renderer below reads from secret-store/ how each
# service reaches it and which key is its own.
start_supported_local_secret_store() {
  local proof_dir=$1

  python3 -I "${SCRIPT_DIR}/internal/supported_local_secret_store.py" "${proof_dir}" "${SECRET_STORE_PORT}"
}

write_runtime_configs() {
  local proof_dir=$1
  local tls_dir="${proof_dir}/tls"
  local ars_storage="${proof_dir}/ars-storage"
  local index_path="${proof_dir}/ars-index/artifact-index.json"
  local staging_root="${proof_dir}/es-staging"
  local results_root="${proof_dir}/es-results"

  preflight_supported_local_setup_retained_result_auth "${proof_dir}"

  python3 -I - <<'PY' \
    "${proof_dir}" \
    "${tls_dir}" \
    "${ars_storage}" \
    "${index_path}" \
    "${staging_root}" \
    "${results_root}" \
    "${RUNTIME_SUPPORT_INSTALL_PATH}" \
    "${ARS_PORT}" \
    "${EGS_PORT}" \
    "${AGS_PORT}" \
    "${ES_PORT}" \
    "${ARS_HOST}" \
    "${EGS_HOST}" \
    "${AGS_HOST}" \
    "${ES_HOST}" \
    "${RETAINED_RESULT_AUTH_STORE_ID}" \
    "${RETAINED_RESULT_AUTH_KEY_ID}" \
    "${RETAINED_RESULT_AUTH_KEY_FILE}" \
    "${NOMAD_ACL_DIR}/es-token" \
    "${SUPPORTED_LOCAL_NOMAD_ADDR}" \
    "${SUPPORTED_LOCAL_NOMAD_SERVER_NAME}" \
    "${SUPPORTED_LOCAL_NOMAD_CACERT}" \
    "${SUPPORTED_LOCAL_NOMAD_SERVER_SPKI_SHA256}" \
    "${ES_STATE_PARENT}/${PROOF_ID}/es-state"
import hashlib
import json
import os
import pathlib
import sys

proof_dir = pathlib.Path(sys.argv[1])
tls_dir = pathlib.Path(sys.argv[2])
ars_storage = pathlib.Path(sys.argv[3])
index_path = pathlib.Path(sys.argv[4])
staging_root = pathlib.Path(sys.argv[5])
results_root = pathlib.Path(sys.argv[6])
runtime_support_binary = sys.argv[7]
ars_port = int(sys.argv[8])
egs_port = int(sys.argv[9])
ags_port = int(sys.argv[10])
es_port = int(sys.argv[11])
ars_host = sys.argv[12]
egs_host = sys.argv[13]
ags_host = sys.argv[14]
es_host = sys.argv[15]
result_auth_store_id = sys.argv[16]
result_auth_key_id = sys.argv[17]
result_auth_key_file = sys.argv[18]
nomad_token_file = sys.argv[19]
nomad_base_url = sys.argv[20]
nomad_server_name = sys.argv[21]
nomad_root_ca_file = sys.argv[22]
nomad_server_spki_sha256 = sys.argv[23]
es_state_dir = sys.argv[24]
# The pin comes from the running Nomad (observe_supported_local_nomad_server_key
# in the preflight); es.json is never written without it.
if len(nomad_server_spki_sha256) != 64 or any(c not in "0123456789abcdef" for c in nomad_server_spki_sha256):
    raise SystemExit("supported-local Nomad server key pin is missing; the preflight observes it from the running Nomad")


# This install's own AGS and EGS signing keys, which are in the secret store
# that start_supported_local_secret_store started; configs never name any
# other key.
def read_store_settings(role):
    try:
        settings = json.loads((proof_dir / "secret-store" / f"{role}.json").read_text(encoding="utf-8"))
        store, (key,) = settings["secret_store"], settings["signing_keys"]
        public_key = bytes.fromhex(key["public_key_hex"])
        signer = {
            "algorithm": "ed25519",
            "key_id": f"{role}-{hashlib.sha256(public_key).hexdigest()[:16]}",
            "key_name": key["name"],
            "public_key_hex": public_key.hex(),
        }
    except (OSError, ValueError, KeyError, TypeError):
        raise SystemExit(f"supported-local {role} has no signing key in the secret store; start_supported_local_secret_store makes it") from None
    return signer, store


ags_signer, ags_store = read_store_settings("ags")
egs_signer, egs_store = read_store_settings("egs")


def verifier(signer):
    return {"algorithm": signer["algorithm"], "key_id": signer["key_id"], "public_key_hex": signer["public_key_hex"]}

# The callers that AGS and ES allow.
allowed_callers = ["operator/local"]

# ARS's launcher mounts the folder of the index into the container. It is not
# the proof folder itself: that lies directly in /tmp, where ARS refuses a mount
# (.docs/system_overview/configuration.md, "Paths a service trusts").
index_path.parent.mkdir(mode=0o700, exist_ok=True)
index_path.write_text("{}\n", encoding="utf-8")
# ARS records a failed sync in its runtime directory first
# (.docs/system_overview/contracts.md, section 6). A proof root keeps it
# beside the storage: the record carries the host's boot ID, so a directory
# that survives a reboot works too.
ars_runtime = proof_dir / "ars-runtime"
ars_runtime.mkdir(mode=0o700, exist_ok=True)
# The renderer serializes the two roots already provisioned by setup. It does
# not create, adopt, or normalize execution state.

ars_cfg = {
    "http": {"bind_address": "127.0.0.1", "port": ars_port, "read_timeout_seconds": 5, "write_timeout_seconds": 5, "shutdown_timeout_seconds": 5},
    "tls": {
        "cert_file": str(tls_dir / "ars-server-cert.pem"),
        "key_file": str(tls_dir / "ars-server-key.pem"),
        "client_ca_file": str(tls_dir / "runtime-ca.pem"),
    },
    "security": {"bootstrap_issuer_common_name": "Bootstrap Root CA Example"},
    "authorization": {"allowed_spiffe_path_prefixes": ["service/execution", "service/artifact-governance", "operator/local"]},
    "storage": {"root_dir": str(ars_storage), "index_file": str(index_path), "runtime_dir": str(ars_runtime)},
}
egs_cfg = {
    "http": {"bind_address": "127.0.0.1", "port": egs_port, "read_timeout_seconds": 5, "write_timeout_seconds": 5, "shutdown_timeout_seconds": 5},
    "tls": {
        "cert_file": str(tls_dir / "egs-server-cert.pem"),
        "key_file": str(tls_dir / "egs-server-key.pem"),
        "client_ca_file": str(tls_dir / "runtime-ca.pem"),
    },
    "security": {"bootstrap_issuer_common_name": "Bootstrap Root CA Example"},
    "signer": egs_signer,
    "secret_store": egs_store,
    "runtime_trust": {
        "signer_policy": {"allowed_signers": [ags_signer["key_id"]], "revoked_signers": []},
        "artifact_policy": {"revoked_artifacts": []},
    },
    "publication": {"update_revision": 1, "version": "v1"},
}
ags_cfg = {
    "http": {"bind_address": "127.0.0.1", "port": ags_port, "read_timeout_seconds": 5, "write_timeout_seconds": 5, "shutdown_timeout_seconds": 5},
    "tls": {
        "cert_file": str(tls_dir / "ags-server-cert.pem"),
        "key_file": str(tls_dir / "ags-server-key.pem"),
        "client_ca_file": str(tls_dir / "runtime-ca.pem"),
    },
    "security": {"bootstrap_issuer_common_name": "Bootstrap Root CA Example"},
    "authorization": {"allowed_spiffe_path_prefixes": allowed_callers},
    "dependencies": {
        "artifact_registry": {
            "base_url": f"https://127.0.0.1:{ars_port}",
            "server_name": ars_host,
            "client_cert_file": str(tls_dir / "ags-client-cert.pem"),
            "client_key_file": str(tls_dir / "ags-client-key.pem"),
            "root_ca_file": str(tls_dir / "runtime-ca.pem"),
            "timeout_seconds": 5,
        }
    },
    "signer": ags_signer,
    "secret_store": ags_store,
}
# Today's workload grants (.docs/execution_lifecycle/contracts.md, section
# 5B): for each <prefix> in ES's allowlist, the publisher
# spiffe://execution.internal/<prefix> may run its own static-script runs
# that request the network, called by that same principal, through the only
# lane before egress lanes land. ES admits a run that requests the network
# only with a grant naming its publisher and its caller, and no setting turns
# grants off.
provenance_key_id = ags_signer["key_id"]
workload_grants = {
    "egress_lanes": [{"name": "unrestricted", "reaches_workload_vault": True}],
    "rules": [
        {
            "id": f"{prefix.replace('/', '-')}-default",
            "publisher_principal": f"spiffe://execution.internal/{prefix}",
            "caller_principal": f"spiffe://execution.internal/{prefix}",
            "signer_key_id": provenance_key_id,
            "artifact_type": "static-script",
            "runtime_profile": "static-script/default",
            "egress_lane": "unrestricted",
        }
        for prefix in allowed_callers
    ],
}
es_cfg = {
    "http": {"bind_address": "127.0.0.1", "port": es_port, "read_timeout_seconds": 5, "write_timeout_seconds": 5, "shutdown_timeout_seconds": 5},
    "tls": {
        "cert_file": str(tls_dir / "es-server-cert.pem"),
        "key_file": str(tls_dir / "es-server-key.pem"),
        "client_ca_file": str(tls_dir / "runtime-ca.pem"),
    },
    "security": {"bootstrap_issuer_common_name": "Bootstrap Root CA Example"},
    "authorization": {"allowed_spiffe_path_prefixes": allowed_callers},
    "dependencies": {
        "artifact_registry": {
            "base_url": f"https://127.0.0.1:{ars_port}",
            "server_name": ars_host,
            "client_cert_file": str(tls_dir / "execution-client-cert.pem"),
            "client_key_file": str(tls_dir / "execution-client-key.pem"),
            "root_ca_file": str(tls_dir / "runtime-ca.pem"),
            "timeout_seconds": 5,
        },
        "execution_governance": {
            "base_url": f"https://127.0.0.1:{egs_port}",
            "server_name": egs_host,
            "client_cert_file": str(tls_dir / "execution-client-cert.pem"),
            "client_key_file": str(tls_dir / "execution-client-key.pem"),
            "root_ca_file": str(tls_dir / "runtime-ca.pem"),
            "timeout_seconds": 5,
        },
    },
    "verification": {
        "trust_model": verifier(egs_signer),
        "provenance": verifier(ags_signer),
        "derivation_attestation": verifier(ags_signer),
        "workload_identity_binding": verifier(ags_signer),
    },
    "admission_policy": {"workload_grants": workload_grants},
    "nomad": {
        "base_url": nomad_base_url,
        "server_name": nomad_server_name,
        "root_ca_file": nomad_root_ca_file,
        "server_spki_sha256": nomad_server_spki_sha256,
        "datacenter": "dc1",
        "timeout_seconds": 5,
        "token_file": nomad_token_file,
    },
    # ES keeps its trust floor in this folder's installation database,
    # which setup creates once (create_supported_local_es_state).
    "state": {"dir": es_state_dir},
    "execution": {
        "staging_root_dir": str(staging_root),
        "results_root_dir": str(results_root),
        "retained_result_auth": {
            "store_id": result_auth_store_id,
            "key_id": result_auth_key_id,
            "key_file": result_auth_key_file,
        },
        "base_image": "python:3.13-alpine",
        "runtime_support_binary": runtime_support_binary,
    },
}

# Every config is created new, 0600, without following a link; only the user
# who runs the services can read it.
for name, payload in (
    ("ars.json", ars_cfg),
    ("egs.json", egs_cfg),
    ("ags.json", ags_cfg),
    ("es.json", es_cfg),
):
    data = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd = os.open(proof_dir / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as handle:
        os.fchmod(handle.fileno(), 0o600)
        handle.write(data)
PY
}

# ES keeps its trust floor in the installation database in state.dir and
# does not start without it (.docs/system_overview/configuration.md,
# "state"). A new proof is a new installation, so its floor starts at 0. ES
# runs as root in this profile, so the folder and the database belong to
# root. Every folder above state.dir must belong to root or to ES's user,
# which the operator's proof folder does not, so the folder is
# <ES_STATE_PARENT>/<proof-id>/es-state: root makes its parents with mode
# 0755, and then the folder itself new, 0700 from the start; it follows no
# link and re-owns nothing that is already there. A folder left by an
# earlier proof with the same id stops setup: es state init would refuse it,
# and its floor is not this proof's. Whoever removes the proof folder removes
# <ES_STATE_PARENT>/<proof-id> too, as root.
create_supported_local_es_state() {
  local proof_dir=$1
  local state_dir=$2
  local tool="${proof_dir}/bin/es"
  local -a as_root=()
  local state_ok=false

  case "${state_dir}" in
    *//*|*/./*|*/../*) ;;
    /?*/?*/es-state) state_ok=true ;;
  esac
  if [[ "${state_ok}" != true ]]; then
    echo "supported-local ES state folder ${state_dir} is not <parent>/<proof-id>/es-state under an absolute parent: set SUPPORTED_LOCAL_ES_STATE_PARENT to an absolute folder with no //, . or .." >&2
    return 1
  fi
  if [[ -e "${state_dir}" || -L "${state_dir}" ]]; then
    echo "supported-local ES state folder ${state_dir} is left from an earlier proof with id ${PROOF_ID}: remove it as root, or choose another SUPPORTED_LOCAL_PROOF_ID" >&2
    return 1
  fi
  require_supported_go_toolchain
  mkdir -p "$(dirname "${tool}")"
  (
    cd "${REPO_ROOT}"
    env GOTOOLCHAIN=local go build -o "${tool}" ./cmd/es
  )
  if (( EUID != 0 )); then
    require_command sudo
    as_root=(sudo -n)
  fi
  if ! ${as_root[@]+"${as_root[@]}"} sh -c 'umask 022 && mkdir -p -- "$1"' sh "$(dirname "${state_dir}")" ||
     ! ${as_root[@]+"${as_root[@]}"} mkdir -m 0700 -- "${state_dir}" ||
     ! ${as_root[@]+"${as_root[@]}"} "${tool}" state init -config "${proof_dir}/es.json" -trust-floor 0; then
    echo "supported-local ES installation database could not be created" >&2
    return 1
  fi
}

write_env_file() {
  local env_path=$1

  cat > "${env_path}" <<EOF
export SUPPORTED_LOCAL_PROOF_ID="${PROOF_ID}"
export SUPPORTED_LOCAL_PROOF_DIR="${PROOF_DIR}"
export SUPPORTED_LOCAL_ES_ROOTS_PROFILE="${ES_ROOTS_PROFILE}"
export BRINGUP_DIR="${PROOF_DIR}/bringup-state"
export READY_TIMEOUT_SECONDS=60
export CONTROL_PLANE_IMAGE="execution-substrate/control-plane:supported-local"
export CONTROL_PLANE_DOCKERFILE="${PROOF_DIR}/Dockerfile"
export ARS_CONFIG="${PROOF_DIR}/ars.json"
export EGS_CONFIG="${PROOF_DIR}/egs.json"
export AGS_CONFIG="${PROOF_DIR}/ags.json"
export ES_CONFIG="${PROOF_DIR}/es.json"
export ARS_URL="https://${ARS_HOST}:${ARS_PORT}"
export EGS_URL="https://${EGS_HOST}:${EGS_PORT}"
export AGS_URL="https://${AGS_HOST}:${AGS_PORT}"
export ES_URL="https://${ES_HOST}:${ES_PORT}"
export NOMAD_ADDR="${SUPPORTED_LOCAL_NOMAD_ADDR}"
export NOMAD_CACERT="${SUPPORTED_LOCAL_NOMAD_CACERT}"
export NOMAD_TOKEN_FILE="${NOMAD_ACL_DIR}/observer-token"
export ARS_RESOLVE="${ARS_HOST}:${ARS_PORT}:127.0.0.1"
export EGS_RESOLVE="${EGS_HOST}:${EGS_PORT}:127.0.0.1"
export AGS_RESOLVE="${AGS_HOST}:${AGS_PORT}:127.0.0.1"
export ES_RESOLVE="${ES_HOST}:${ES_PORT}:127.0.0.1"
export CA_CERT="${PROOF_DIR}/tls/runtime-ca.pem"
export CALLER_CERT="${PROOF_DIR}/tls/operator-client-cert.pem"
export CALLER_KEY="${PROOF_DIR}/tls/operator-client-key.pem"
export WORKDIR_BASE="${PROOF_DIR}/workdirs"
EOF
}

setup() {
  # The services refuse a path whose folders their group or others can write
  # (.docs/system_overview/configuration.md, "Paths a service trusts"), so
  # nothing made here is, whatever the caller's umask.
  umask g-w,o-w

  require_command openssl
  require_command python3
  require_command curl
  require_command vault
  require_command docker
  require_command nomad

  if [[ "$(uname -s)" != "Linux" ]]; then
    echo "scripts/72_supported_local_setup.sh must run on the Linux host/VM that will run Docker and Nomad" >&2
    exit 1
  fi
  if [[ -z "${PROOF_DIR}" || "${PROOF_DIR}" == "/" ]]; then
    echo "SUPPORTED_LOCAL_PROOF_DIR is unsafe" >&2
    exit 1
  fi
  # WORKDIR_BASE is below the proof folder, and scripts/60_execute_loop.sh makes
  # no workdir below a folder that its group can write. So the group can write
  # nothing that is made from here on, whatever the caller's umask.
  umask g-w,o-w

  # Exact Go preflight for local-Go-required setup paths must precede proof/process/workspace mutation.
  preflight_supported_local_setup_go_if_required
  supported_local_setup_repair_test_sentinel
  preflight_supported_local_setup_retained_result_auth
  preflight_supported_local_setup_execution_roots
  preflight_supported_local_setup_nomad_acl

  stop_background_process "${PROOF_DIR}/secret-store.pid"

  # This setup selects a fresh proof root: mkdir refuses a folder that an
  # earlier setup left, and setup never changes that folder's owners.
  mkdir -- "${PROOF_DIR}"
  mkdir -p "${PROOF_DIR}/tls" "${PROOF_DIR}/ars-storage" "${PROOF_DIR}/bin" "${PROOF_DIR}/logs" "${PROOF_DIR}/workdirs"
  provision_supported_local_execution_roots
  echo "==> keeping or issuing Nomad tokens for ES and readiness checks"
  provision_supported_local_nomad_acl
  verify_supported_local_nomad_runtime_posture

  prepare_runtime_support_binary

  echo "==> generating guest-writable control-plane Dockerfile"
  bash "${REPO_ROOT}/scripts/generate_control_plane_dockerfile.sh" "${PROOF_DIR}/Dockerfile" >/dev/null

  echo "==> generating runtime CA and leaf certificates"
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "${PROOF_DIR}/tls/runtime-ca-key.pem" \
    -out "${PROOF_DIR}/tls/runtime-ca.pem" \
    -subj '/CN=Runtime Root CA Example' \
    -days 30 >/dev/null 2>&1

  make_leaf_certificate "${PROOF_DIR}/tls" "${PROOF_DIR}/tls/runtime-ca.pem" "${PROOF_DIR}/tls/runtime-ca-key.pem" "ars-server" "${ARS_HOST}" "DNS:${ARS_HOST}"
  make_leaf_certificate "${PROOF_DIR}/tls" "${PROOF_DIR}/tls/runtime-ca.pem" "${PROOF_DIR}/tls/runtime-ca-key.pem" "egs-server" "${EGS_HOST}" "DNS:${EGS_HOST}"
  make_leaf_certificate "${PROOF_DIR}/tls" "${PROOF_DIR}/tls/runtime-ca.pem" "${PROOF_DIR}/tls/runtime-ca-key.pem" "ags-server" "${AGS_HOST}" "DNS:${AGS_HOST}"
  make_leaf_certificate "${PROOF_DIR}/tls" "${PROOF_DIR}/tls/runtime-ca.pem" "${PROOF_DIR}/tls/runtime-ca-key.pem" "es-server" "${ES_HOST}" "DNS:${ES_HOST}"
  make_leaf_certificate "${PROOF_DIR}/tls" "${PROOF_DIR}/tls/runtime-ca.pem" "${PROOF_DIR}/tls/runtime-ca-key.pem" "execution-client" "client.execution" "DNS:client.execution,URI:spiffe://execution.internal/service/execution"
  make_leaf_certificate "${PROOF_DIR}/tls" "${PROOF_DIR}/tls/runtime-ca.pem" "${PROOF_DIR}/tls/runtime-ca-key.pem" "ags-client" "client.artifact-governance" "DNS:client.artifact-governance,URI:spiffe://execution.internal/service/artifact-governance"
  make_leaf_certificate "${PROOF_DIR}/tls" "${PROOF_DIR}/tls/runtime-ca.pem" "${PROOF_DIR}/tls/runtime-ca-key.pem" "operator-client" "client.operator" "DNS:client.operator,URI:spiffe://execution.internal/operator/local"
  chmod 600 "${PROOF_DIR}/tls/runtime-ca-key.pem"

  echo "==> starting the secret store with this install's own AGS and EGS signing keys"
  start_supported_local_secret_store "${PROOF_DIR}"

  echo "==> writing proof configs"
  write_runtime_configs "${PROOF_DIR}"
  if ! python3 -I "${ES_ROOTS_HELPER}" check "${PROOF_DIR}" "${PROOF_ID}" "${PROOF_DIR}/es.json" >/dev/null 2>&1; then
    echo "supported-local execution roots invalid" >&2
    return 1
  fi
  write_supported_local_execution_root_evidence "${PROOF_DIR}"
  echo "==> creating ES's installation database"
  create_supported_local_es_state "${PROOF_DIR}" "${ES_STATE_PARENT}/${PROOF_ID}/es-state"
  write_env_file "${PROOF_DIR}/env.sh"

  cat <<EOF
supported local proof environment is ready under:
  ${PROOF_DIR}

next steps:
  cd "${REPO_ROOT}"
  source "${PROOF_DIR}/env.sh"
  export BRINGUP_PROFILE=prepare-only
  scripts/01_bringup.sh up
  BRINGUP_PROFILE=full scripts/01_bringup.sh check
  scripts/60_execute_loop.sh .examples/execution_loop/static_script_success.input.json
  scripts/01_bringup.sh down
EOF
}

# bash -s has no top-level source filename; a sourced file does. Running the
# file and passing it to bash on standard input both dispatch once.
if [[ -z "${BASH_SOURCE[0]-}" || "${BASH_SOURCE[0]-}" == "$0" ]]; then
case "${ACTION}" in
  setup)
    setup
    ;;
  -h|--help|help)
    usage
    ;;
  *)
    usage >&2
    exit 1
    ;;
esac
fi
