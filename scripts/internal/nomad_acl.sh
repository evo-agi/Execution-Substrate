#!/usr/bin/env bash

# Nomad access control (ACL) helpers shared by the bring-up, health-check and
# proof scripts. ES submits only with its own least-privilege token in
# namespace es-submit-v1 (see scripts/internal/nomad_acl.py). Operator checks
# read Nomad with a read-only observer token named by NOMAD_TOKEN_FILE.
#
# A token is read from its file and handed to curl through a configuration on
# a file descriptor, so it never appears on a command line. Requests to Nomad
# go only to an https:// NOMAD_ADDR over TLS 1.3, trust only the CA in
# NOMAD_CACERT (Nomad's own CA, see scripts/70_linux_setup.sh), use no proxy
# and follow no redirect, so a token reaches only the loopback Nomad. This
# file has no top-level effects.

NOMAD_ACL_NAMESPACE="es-submit-v1"

nomad_acl_tool() {
  printf '%s\n' "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/nomad_acl.py"
}

# nomad_token_from_file <path>: print the token held in <path> (no newline).
nomad_token_from_file() {
  local path=$1
  local token=""

  if [[ -z "${path}" || -L "${path}" || ! -f "${path}" || ! -r "${path}" ]]; then
    echo "nomad: token file is missing, unreadable or a symbolic link: ${path:-<unset>}" >&2
    return 1
  fi
  IFS= read -r token <"${path}" || true
  if (LC_ALL=C; [[ ! "${token}" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]); then
    echo "nomad: token file does not hold one Nomad token: ${path}" >&2
    return 1
  fi
  printf '%s' "${token}"
}

# nomad_curl <curl args...>: run curl for a request to Nomad: HTTPS only,
# TLS 1.3, only NOMAD_CACERT trusted (no system CAs), no proxy; waits at most
# 5 seconds to connect and 10 seconds for the whole request. curl follows no
# redirect unless asked to.
nomad_curl() {
  if [[ "${NOMAD_ADDR:-}" != https://* ]]; then
    echo "nomad: NOMAD_ADDR must be Nomad's https:// address (got ${NOMAD_ADDR:-<unset>})" >&2
    return 1
  fi
  if [[ -z "${NOMAD_CACERT:-}" || -L "${NOMAD_CACERT}" || ! -f "${NOMAD_CACERT}" || ! -r "${NOMAD_CACERT}" ]]; then
    echo "nomad: NOMAD_CACERT must name Nomad's CA certificate file (for example /etc/nomad.d/tls/ca.pem)" >&2
    return 1
  fi
  curl -q --noproxy '*' --proto =https --tlsv1.3 --cacert "${NOMAD_CACERT}" --capath /dev/null \
    --connect-timeout 5 --max-time 10 "$@"
}

# nomad_api_get <api-path> <output-file>: GET ${NOMAD_ADDR}<api-path> with the
# token from NOMAD_TOKEN_FILE.
nomad_api_get() {
  local api_path=$1
  local output_path=$2
  local token

  if [[ -z "${NOMAD_TOKEN_FILE:-}" ]]; then
    echo "nomad: NOMAD_TOKEN_FILE is required to read ${api_path} from an ACL-enforcing Nomad" >&2
    return 1
  fi
  token="$(nomad_token_from_file "${NOMAD_TOKEN_FILE}")" || return 1
  nomad_curl --fail-with-body --silent --show-error \
    --config <(printf 'header = "X-Nomad-Token: %s"\n' "${token}") \
    "${NOMAD_ADDR}${api_path}" >"${output_path}"
}

# nomad_acl_state_check: refuse unless Nomad enforces ACLs and holds no
# anonymous policy. ES itself checks the same two facts before each submit.
nomad_acl_state_check() {
  local self_path
  local anonymous_status

  self_path="$(mktemp)"
  if ! nomad_curl --fail-with-body --silent --show-error "${NOMAD_ADDR}/v1/acl/token/self" >"${self_path}"; then
    rm -f "${self_path}"
    echo "nomad: ACL self request failed for ${NOMAD_ADDR}/v1/acl/token/self" >&2
    return 1
  fi
  if ! python3 -I - "${self_path}" <<'PY'
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        document = json.load(handle)
except (OSError, ValueError):
    document = None
accessor = document.get("AccessorID") if isinstance(document, dict) else None
if accessor == "acls-disabled":
    print(
        "nomad: ACLs are disabled; ES refuses to submit to a Nomad that accepts jobs without a token "
        "(add `acl { enabled = true }` to the Nomad configuration, restart Nomad, and provision tokens "
        "with scripts/internal/nomad_acl.py)",
        file=sys.stderr,
    )
    raise SystemExit(1)
if accessor != "anonymous":
    print("nomad: unexpected answer from /v1/acl/token/self without a token", file=sys.stderr)
    raise SystemExit(1)
PY
  then
    rm -f "${self_path}"
    return 1
  fi
  rm -f "${self_path}"

  anonymous_status="$(nomad_curl --silent --output /dev/null --write-out '%{http_code}' "${NOMAD_ADDR}/v1/acl/policy/anonymous")" || anonymous_status="000"
  if [[ "${anonymous_status}" != "404" ]]; then
    echo "nomad: an anonymous ACL policy exists or could not be checked (HTTP ${anonymous_status}); ES refuses to submit while requests without a token hold capabilities" >&2
    return 1
  fi
  echo "nomad: acl=enforced anonymous_policy=absent"
}

# nomad_runtime_posture_check <agent-self-json>: refuse unless the agent
# described by a /v1/agent/self answer enables only the Docker driver and
# limits the Docker plugin the supported way: privileged containers refused,
# and only capabilities ES's runtime helper uses (audit INF-02); and serves
# HTTPS and RPC over TLS 1.3 only, verifying server names; and encrypts its
# gossip, so that no process without the key joins it as a peer (red-team
# RT60-1). Reading /v1/agent/self needs the observer token.
nomad_runtime_posture_check() {
  python3 -I - "$1" <<'PY'
import json
import sys

HELPER_CAPABILITIES = {"chown", "dac_override", "fowner", "kill", "setgid", "setuid", "setpcap"}

try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        document = json.load(handle)
except (OSError, ValueError):
    document = None
config = document.get("config") if isinstance(document, dict) else None
if not isinstance(config, dict):
    print("nomad: the agent configuration could not be read", file=sys.stderr)
    raise SystemExit(1)

problems = []
client = config.get("Client") if isinstance(config.get("Client"), dict) else {}
options = client.get("Options") if isinstance(client.get("Options"), dict) else {}
if options.get("driver.allowlist") != "docker":
    problems.append('the client must enable only the Docker driver (options "driver.allowlist" = "docker")')
plugins = [plugin for plugin in (config.get("Plugins") or []) if isinstance(plugin, dict) and plugin.get("Name") == "docker"]
capabilities = []
if len(plugins) != 1 or not isinstance(plugins[0].get("Config"), dict):
    problems.append('the Docker driver needs an explicit plugin "docker" block')
else:
    plugin_config = plugins[0]["Config"]
    if plugin_config.get("allow_privileged") is not False:
        problems.append("the Docker plugin must refuse privileged containers (allow_privileged = false)")
    capabilities = plugin_config.get("allow_caps")
    if (
        not isinstance(capabilities, list)
        or not capabilities
        or not all(isinstance(capability, str) for capability in capabilities)
        or not {capability.lower() for capability in capabilities} <= HELPER_CAPABILITIES
    ):
        problems.append(
            "the Docker plugin must allow only capabilities ES's runtime helper uses (allow_caps within "
            + ", ".join(sorted(HELPER_CAPABILITIES))
            + ")"
        )
        capabilities = []
tls = config.get("TLSConfig") if isinstance(config.get("TLSConfig"), dict) else {}
if not (
    tls.get("EnableHTTP") is True
    and tls.get("EnableRPC") is True
    and tls.get("TLSMinVersion") == "tls13"
    and tls.get("VerifyServerHostname") is True
    and tls.get("RPCUpgradeMode") is False
):
    problems.append(
        "Nomad must serve HTTPS and RPC over TLS 1.3 only and verify server names "
        '(tls { http = true, rpc = true, tls_min_version = "tls13", verify_server_hostname = true })'
    )
# Nomad reports "true" or "false", as a string.
stats = document.get("stats") if isinstance(document.get("stats"), dict) else {}
serf = stats.get("serf") if isinstance(stats.get("serf"), dict) else {}
if serf.get("encrypted") != "true":
    problems.append(
        "Nomad must encrypt its gossip (a keyring in <data_dir>/server/serf.keyring when it starts, "
        "as scripts/70_linux_setup.sh writes)"
    )
if problems:
    print("nomad: " + "; ".join(problems), file=sys.stderr)
    raise SystemExit(1)
print(
    "nomad: drivers=docker docker_privileged=refused docker_caps="
    + ",".join(sorted(c.lower() for c in capabilities))
    + " tls=1.3 gossip=encrypted"
)
PY
}

# nomad_acl_validate_dir_placement <acl-dir> <scope>...: refuse unless
# <acl-dir> is a clean absolute path below the root that overlaps none of the
# given scopes (for example a proof directory a cleanup step may remove) and
# is not under /tmp/es-proof-*. Metadata only: nothing is opened or created.
nomad_acl_validate_dir_placement() {
  local acl_dir=$1
  shift

  python3 -I - "${acl_dir}" "$@" <<'PY'
import posixpath
import sys

acl_dir, *scopes = sys.argv[1:]


def clean_absolute(path):
    return (
        bool(path)
        and path.startswith("/")
        and not path.startswith("//")
        and path.strip() == path
        and "\x00" not in path
        and posixpath.normpath(path) == path
    )


def overlaps(left, right):
    return left == right or left.startswith(right + "/") or right.startswith(left + "/")


valid = clean_absolute(acl_dir) and acl_dir != "/" and not any(c.isspace() for c in acl_dir)
for scope in scopes:
    if not clean_absolute(scope) or scope == "/" or (valid and overlaps(acl_dir, scope)):
        valid = False
parts = acl_dir.split("/")
if len(parts) > 2 and parts[1] == "tmp" and parts[2].startswith("es-proof-"):
    valid = False
if not valid:
    raise SystemExit("nomad: the Nomad ACL token directory must be a clean absolute path outside the proof, staging, results and SPIRE socket directories")
PY
}
