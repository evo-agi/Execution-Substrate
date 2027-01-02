# Governed Execution ES Submit Runtime Identity Vault Login Workload

## What is it?

**This flow cannot run at the moment.** The workload needs the network to reach Vault, and a run with a workload identity gets none: ES gives a network only to runs on `agent/v1`, over an egress lane, and no lane leads to Vault ([contracts](../../.docs/execution_lifecycle/contracts.md) section 5B). ES refuses the submit with `403 network_access_not_granted`. The flow comes back with a lane that reaches Vault ([named workload identities](../../.docs/system_overview/named_workload_identities.md) section 2), and the steps below stay as they were for that.

This runbook proves the current bounded useful credential flow through the governed execution path: a workload logs in to Vault with the identity the platform gives it, and reads one secret.

`AGS publish -> ARS -> ES submit -> Nomad/Docker -> workload uses EXEC_WORKLOAD_IDENTITY_ENDPOINT -> workload performs Vault auth/jwt/login -> workload reads one secret`

This runbook is the current platform-owned proof path for useful credential flow completion. It does **not** use the legacy workload-authored bridge.

The downstream target in this runbook is a proof-scoped real Vault dev/test server. That is a realism upgrade for the bounded proof path, not a claim of full production Vault integration.

## What does it prove?

The workload:

- consumes only `EXEC_WORKLOAD_IDENTITY_ENDPOINT`
- proves the raw SPIRE socket remains helper-private
- requests the bounded JWT-SVID for `workload_vault`
- performs `POST /v1/auth/<mount>/login` itself as a client
- uses the returned Vault token to read one secret
- remains alive briefly after printing success markers so the normal operator polling path can capture workload logs before Nomad client log state disappears for this fast-completing proof workload

This slice deliberately does **not**:

- expose raw SPIRE to the workload
- introduce platform-owned Vault token brokerage
- broaden helper requests beyond the bounded `workload_vault` JWT-SVID target
- claim X.509, multi-host, or broader workload compatibility

This runbook does **not** prove:

- host qualification by itself; use [.docs/system_overview/supported_linux_host_qualification.md](../../.docs/system_overview/supported_linux_host_qualification.md) and [.runbooks/system/Governed Execution ES System Bring-Up.md](../system/Governed%20Execution%20ES%20System%20Bring-Up.md) to distinguish `supported` from `bounded-fallback`
- arbitrary or root workload compatibility
- X.509 SVID delivery
- multi-host topology
- the final control-plane network model
- full production Vault integration

## What do I need?

All prerequisites from [.runbooks/system/Governed Execution ES System Bring-Up.md](../system/Governed%20Execution%20ES%20System%20Bring-Up.md) still apply.

In particular, before continuing:

- the standard operator bring-up path must report `submit-ready: true`
- ES config must already point at a workload-zone Vault blob in ARS
- that blob must use the bounded fields ES already consumes:
  - `vault_config.address`
  - `vault_config.auth_mount`
  - `vault_config.auth_role`
  - `vault_config.jwt_audience`

For this proof, set that workload-zone Vault blob so `vault_config.address` points at the proof-scoped Vault dev/test target you start in step 2. Do not replace the bounded auth fields with broader or custom ones for this slice.

The workload artifact lives at:

- [.examples/runtime_identity_vault_login/entrypoint](../../.examples/runtime_identity_vault_login/entrypoint)

The operator execute-loop input for this workload is:

- [.examples/execution_loop/runtime_identity_vault_success.input.json](../../.examples/execution_loop/runtime_identity_vault_success.input.json)

## How to use it?

Run command examples from the repository root unless a step says otherwise. The output to expect is taken from the scripts in this repository; Test Evidence says what has been run.

### 1. Bring up the stack

Use the normal bring-up/readiness path that preserves the supported-host truth. No host is qualified for the setup script now ([host qualification](../../.docs/system_overview/supported_linux_host_qualification.md) section 5):

```bash
scripts/72_supported_local_setup.sh setup
source /tmp/execution-substrate-supported-local-proof/env.sh
export BRINGUP_PROFILE="prepare-only"
scripts/01_bringup.sh up
BRINGUP_PROFILE=full scripts/01_bringup.sh check
```

Expect `bring-up complete` from `up`, then the readiness report from `check`. Do not continue unless the check reports `submit-ready: true`.

### 2. Start the proof-scoped Vault dev/test target

`scripts/72_supported_local_setup.sh setup` starts and configures the proof-scoped Vault dev/test target, writes the generated bootstrap material to `managed-secrets.conf` and aligns the workload-zone Vault blob for this proof. Use it rather than an ad hoc mock:

```bash
scripts/72_supported_local_setup.sh setup
source /tmp/execution-substrate-supported-local-proof/env.sh
source /tmp/execution-substrate-supported-local-proof/managed-secrets.conf
```

That setup script is the authoritative proof bootstrap for this runbook. It:

- boots a proof-scoped real SPIRE server/agent path and real Workload API socket used by the helper-private ES runtime mount
- starts `vault server -dev -dev-tls` as a proof-scoped process
- explicitly ensures the proof JWT auth mount exists at `auth/<mount>/login` and configures it with proof-only JWT validation material derived from the real SPIRE bundle
- explicitly enables or verifies the proof KV v2 mount backing `proof-secrets/data/...` before writing the bounded proof secret
- writes the proof secret used by the workload
- records the generated root token, CA cert path, JWT validation material, and proof secret mount details in `managed-secrets.conf`

For example, after setup you can inspect the real Vault dev/test target directly:

```bash
VAULT_ADDR="$PROOF_VAULT_LOCAL_ADDR" \
VAULT_CACERT="$PROOF_VAULT_CA_CERT_FILE" \
VAULT_TOKEN="$PROOF_VAULT_ROOT_TOKEN" \
vault status
```

Expect Vault's status table, with `Sealed` `false`.

This target is deliberately proof-scoped and dev/test only. It is real Vault, but it does **not** make Execution Substrate a production Vault integrator, a long-lived token broker, or a general infra manager. Long-lived Vault ownership still belongs to the larger ecosystem outside this bounded proof tooling. The proof still relies on the dev root token plus Vault's built-in system mounts for bootstrap, but the workload-facing JWT auth path and KV v2 secret mount are now established explicitly by the repo-owned proof setup.

### 3. Align the workload-zone Vault blob

Before submitting the workload, ensure the workload-zone Vault blob referenced by `ES_CONFIG.runtime_config.workload_zone_vault_config_ref.digest` has these bounded values:

```json
{
  "vault_config": {
    "address": "https://<container-reachable-host>:18200",
    "auth_mount": "jwt",
    "auth_role": "service_execution",
    "jwt_audience": "vault",
    "ca_bundle_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n"
  }
}
```

The setup script performs that alignment. Do not bypass the configured runtime-config reference with workload-owned overrides.

### 4. Execute the proof through the normal operator path

Package the workload:

```bash
".examples/runtime_identity_vault_login/package.sh"
```

The resulting archive is:

- `.examples/runtime_identity_vault_login/dist/runtime_identity_vault_login.tar.gz`

Run the normal execute-loop helper:

```bash
scripts/60_execute_loop.sh ".examples/execution_loop/runtime_identity_vault_success.input.json"
```

Expect `workdir=` and the run's work directory, `publish: success artifact_digest=sha256:…`, `prepare: success`, `submit: accepted run_id=run-…`, and last `execution: success run_id=run-… exit_code=0`. The work directory holds a structured summary and the captured logs.

### 5. Check the success markers

Successful workload logs include:

- `PLATFORM-ENDPOINT-USED`
- `RAW-SPIRE-DENIED`
- `IDENTITY-JWT-RECEIVED`
- `VAULT-LOGIN-SUCCESS`
- `SECRET-READ-SUCCESS:runtime-identity-ok`

The final log line is a JSON status object containing:

- `"status": "ok"`
- `"secret_message": "runtime-identity-ok"`
- the governed `artifact_digest`

## Notes

- The workload archive is a generated local proof artifact, not tracked repo authority. Rebuild it with `package.sh` when needed.
- The repo also carries a native-Linux bootstrap validation at `go test ./es/app -run TestSupportedLocalSetupScriptBootstrapsRealSPIREAndVaultDevTarget -count=1`.

## Test Evidence

- **Automated, in CI on every pull request:** the Linux workflow `go.yml`, whose required check is "build, vet and test", runs `TestSupportedLocalSetupScriptBootstrapsRealSPIREAndVaultDevTarget`, the native-Linux bootstrap validation named in Notes. No test submits this runbook's workload while the flow cannot run. `TestTheProofOfVaultSecretsRestsOnlyWhileNoGrantNamesSecrets` fails as soon as a grant can name secrets of Vault, and says where the test that did is.
- **Not run:** the manual steps above, as written, were not run end to end when this runbook was restructured into this layout on 2026-11-25; no step's commands changed then.

## History

- **2026-04-07:** version `v1` of this runbook, last updated on this date before it came into this repository (from its former header).
- **2026-04-19:** came into this repository as `v1_submit_runtime_identity_vault_login.md` (PR #1).
- **2026-11-23:** renamed to its current name (PR #37).
- **2026-11-25:** restructured into the layout of the project's other runbooks (What is it?, What do I need?, How to use it? with numbered steps and the output to expect, Notes, Test Evidence, History), with the former sections "What This Flow Proves" and "What This Does Not Prove" under "What does it prove?"; the bring-up runbook was renamed to `Governed Execution ES System Bring-Up.md`. No command changed.
- **2026-12-23:** step 1, the supported-local proof wrapper `scripts/73_supported_local_proof.sh`, left with the script, and the other steps moved up by one.
- **2027-01-02:** the flow cannot run until a lane leads to Vault, and the test of it rests until then ("What is it?", Test Evidence). No step changed.
