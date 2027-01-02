# Remote Supported-Host Alpha 0.3

## Purpose And Status

Remote Supported-Host Alpha 0.3 is an intermediate alpha for a client on a Mac against one remote Linux Execution Substrate host. It extends Alpha 0.2 with a fixture-driven readiness report that combined Control Plane profile diagnostics, now retired with Control Plane, and Infrastructure Manager remote-doctor output; it does not change ES runtime semantics.

`Temporary compatibility edge`: the v1 readiness/migration portions of this
document are now historical evidence only. Remote Alpha existing-host ES
writable-state readiness, readiness staging, ES service-user migration,
ownership preparation, generated rollback rehearsal, and old-root planning are
retired through fixed fail-closed tombstones. They perform no inspection,
staging, mutation, or evidence production. Archived v1 bytes remain historical
evidence only and no live operator route parses or projects their retired
schemas. No v2 replacement exists for that retired ES writable-state/
service-user migration family. Unrelated Vault, TLS, runtime-identity,
governance, operator-healthcheck, recovery, and Vault service-user routes
remain separately bounded and are not retired by this decision. The unrelated
current EGS hardening v2 schema also remains current.

Fresh-host provisioning is the required direction for future infrastructure
recovery, but no complete supported fresh-host ES provisioner currently exists.
Reuse of an old or nonempty host remains blocked without a separately governed
migration contract. Archived v1 artifacts cannot authorize deployment,
migration, drain, reclamation, or mutation.

### Current Remote Alpha root-custody observation gate

For a claimed running Remote Alpha environment, a specifically authorized task
must identify one concrete currently running in-scope ES process and
authenticate its process/start identity, mount namespace, configured roots,
held descriptor identities, canonical presentation, selected mount records,
source coordinates, root-value classification, and descendant-mount result.
Historical `es.service` prose, launcher source, and modeled mountinfo are not
observations. The observation must retain unrelated valid opaque `nsfs`
namespace-object records for complete analysis while refusing an opaque
selected root as a pathname-coordinate source; it must not filter away records
or substitute mountpoint or configured spelling for source coordinates. Real
repaired-helper mounted-alias evidence remains required where the operational
claim depends on it.

These are environment-bound operational qualification requirements under
`.docs/standing_rules/execution_admission_and_custody.md` and
`.docs/execution_lifecycle/contracts.md`. They are not an
independent blanket prerequisite to a separately authorized local source-
preservation or integration commit. At that historical gate, the H/C/T
integrated source was unaccepted and required focused changed-interaction
assessment and explicit commit authority. PR #8 later completed source
publication only. A concrete changed interaction may require a separately
selected bounded witness; merge ancestry alone does not create a blanket
native campaign. C's selected observations remain historical exact-C evidence,
not executions of the PR #8 merged tree. No current deployment compatibility,
supported-host claim, or rollout readiness is inferred here.

It is not the final commercial deployment target. Full remote Control Plane plus remote Execution Substrate with the operator's Mac browser as the human surface, remote Temporal, HA, object storage, and source/workspace sync models remain out of scope for this alpha.

Status classification:

- The direct client-to-AGS/ES HTTPS+mTLS boundary is a bounded alpha acceptance posture.
- Bridge or tunnel mode is a temporary compatibility edge for supported-local and troubleshooting lineage, not product posture.
- The current `execution_substrate.runtime_profile` annotation, producer contract version, outcome evidence, lifecycle projection, retained-result behavior, and authority handoff remain unchanged.
- ES retains every post-claim staging root. Lifecycle and result-publication
  observations never authorize automatic whole-root reclamation; that future
  capability is an ES-owned reopened seam with disk, capacity,
  sensitive-material-residence, and operator costs.
- The combined readiness report is pre-live fixture reporting, not ES service health, submit readiness, retained-result proof, lifecycle truth, runtime authority, or run authority.

## Remote Alpha Access Contract v1 Boundary

`Reopened redesign seam`: the governing ES access-profile and access-status
target is `.docs/system_overview/remote_alpha_access_contract.md`. Tranche A
freezes the schema envelope and state/safety semantics of
`es.remote-alpha.access-profile/v1` and
`es.remote-alpha.access-status/v1` in docs and a contract test only. The exact
OpenSSH grammar, Include closure, system-config interaction, filesystem
acceptance policy, and agent/Keychain/certificate interpretation are reopened
Tranche B implementation-contract decisions, not Tranche A claims of profile
conformance. No validator, access-status emitter, fixed identity-only route,
monitor identity, scheduled remote check, host setup, or TLS repair is
implemented by this addition. Its producer-owned v1
`scheduled_execution_allowed=false` rule remains separate from the existing
monitor-eligible evidence classification below.

`Temporary compatibility edge`: the current operator-owned
`host_to_remote_linux_m75q` alias and existing `--ssh-target` operator
routes are retained without alteration. The P0s/P0t status facade names remain bounded interactive compatibility
routes to a dedicated status-only collector; both renewal names are held
before host contact. P0v remains
an implemented TLS-specific noninteractive status route with scheduling
disabled. Neither is an access-status route or a general Remote Alpha
deployment/management interface. Access evidence does not establish ES
runtime, IM readiness, sudo readiness, TLS correctness, or governed execution.

## Milestone 1 Boundary Reading

Remote Supported-Host Alpha is the current host/operator reading of
Milestone 1: Least-Privilege Runtime/Security Boundary Closeout.

A supported host runs `es.service` as `User=es`, `Group=es`, `UMask=0027`.
The ES upgrade refuses a host where the service runs as another user.
Archived v1 evidence records bounded checks from an earlier hardening
exercise. Those records are no proof that a given host is ready.

Do not call this milestone `rootless everything` or full ES/runtime de-root.

Milestone 1 preserves these current boundaries:

- Nomad remains lifecycle authority after ES submission.
- ES remains a lifecycle projector, not a parallel scheduler.
- The raw SPIRE Workload API socket remains helper-private.
- Workloads see `EXEC_WORKLOAD_IDENTITY_ENDPOINT`, not the raw SPIRE Workload
  API socket.
- Workload-side Vault credential acquisition remains preserved.
- ES does not fetch, mint, broker, store, rotate, parse, or validate Vault
  tokens.
- Infrastructure Manager support bundles and readiness/support artifacts remain
  evidence/projection/diagnostics only. They are not authority and are not
  governed execution proof by themselves.

C4 is the focused tests/docs guardrail slice for runtime identity and Vault
handoff boundaries. C4 is guardrail work, not runtime redesign and not live
helper execution. Runtime identity acquisition is workload-side or
helper-mediated at runtime, not CP-owned and not IM-owned. ES may stage
non-secret runtime identity and Vault configuration metadata, but ES must not
mint, fetch, broker, parse, store, rotate, or validate Vault tokens. ES must
not record or expose JWT-SVID bodies, SPIFFE JWTs, X.509 SVID bodies, private
keys, API keys, proof secrets, root tokens, unseal keys, Vault client tokens,
or secret payloads through public DTOs, lifecycle responses, retained-result
metadata, summaries, logs, reports, `.out`, support bundles, or proof
artifacts. `authority_handoff` may include non-secret credential-location and
configuration metadata only. `authority_handoff` must not carry live
credentials, leases, approvals, Vault tokens, Codex credentials, JWT-SVIDs,
API keys, or scheduler truth. Workload-side Vault auth remains workload-side;
Vault owns token, secret, and lease authority. SPIRE owns identity issuance
and SVID material. ES must not expose raw SPIRE socket access to workloads as
public ES grammar. `EXEC_WORKLOAD_IDENTITY_ENDPOINT` remains the
workload-facing identity endpoint contract rather than raw SPIRE socket
access. Runtime identity and Vault handoff evidence remains non-authoritative
and redacted. A client may consume runtime identity/Vault handoff evidence, but
does not own credential acquisition, Vault tokens, SPIRE identity issuance, or
ES runtime handoff boundaries. IM and Maintenance Agent may report
diagnostics/readiness/status, but do not own runtime identity or Vault
authority. The `execution_substrate.runtime_profile` annotation remains
preserved unless an explicit migration/versioning plan exists. Existing
workload-auth Remote Alpha helpers remain bounded operator/support surfaces,
not ES token brokerage or production Vault readiness.

Milestone 1 boundary posture matrix:

| Surface | Posture | Rationale | Current evidence | Removal condition | Explicit non-claim |
| --- | --- | --- | --- | --- | --- |
| Nomad host client/server substrate | `blocker` | Remote Alpha still depends on a pre-managed non-dev Linux Nomad client/server. Upstream least-privilege guidance is to keep Nomad servers as narrow as feasible, but the Linux Nomad client remains a root-managed isolation boundary today and a rootless client is not the current supported/well-tested repo posture. | Remote Alpha doctor vocabulary still treats `nomad_ready` as an environment gate, the supported-path docs still require a pre-managed Nomad baseline, and the landed ES happy paths still hand lifecycle authority to Nomad. | Revisit only if a later separately documented substrate decision proves a supported client posture that does not depend on an unsupported rootless-client assumption while preserving Nomad as lifecycle authority. | Milestone 1 does not claim a rootless Nomad client or full Nomad least-privilege closeout. |
| SPIRE raw-socket traversal and selector posture | `accepted MVP compatibility edge` | The workload-visible contract is already narrowed to `EXEC_WORKLOAD_IDENTITY_ENDPOINT`, but the helper-private raw SPIRE path and the broad root selector scope remain explicit compatibility edges rather than a finished least-privilege identity model. | The runtime-identity helper proof slice and runtime-helper tests keep the raw SPIRE path out of workload env; the retired ES service-user route provides no current evidence. | Revisit only through the later runtime-boundary redesign seam after a narrower helper principal or equivalent traversal model is documented and re-proved. Workstream F slice F1 removes the broad root selector scope with WI-3 and keeps the helper-private raw SPIRE path. | Workloads do not receive the raw SPIRE Workload API socket, and this milestone does not claim final SPIRE selector least privilege. |
| Vault workload-side auth / workload-zone handoff | `accepted MVP compatibility edge` | The least-privilege direction is workload-side credential acquisition without ES token brokerage. Remote Alpha preserves that handoff boundary; where Vault host posture is operator-owned, the intended direction is a dedicated unprivileged Vault service account rather than root, but Milestone 1 does not widen ES contracts into full remote Vault lifecycle authority. | Useful credential flow completion is already landed, `sudo scripts/remote_alpha_vault_workload_auth_check.sh` records bounded host-local evidence, and the current `authority_handoff` plus `readiness_not_claimed.*` vocabulary preserve non-brokering, workload-side auth. | Revisit only if a later documented boundary change keeps workload-side auth intact and preserves the no-token-brokerage rule. | ES does not broker Vault tokens, and Vault/readiness summaries do not by themselves prove runtime-profile readiness or governed execution proof. |
| ES runtime helper | `accepted MVP compatibility edge` | The current helper isolates privileged runtime bootstrap from the long-lived ES service path, but it still starts from root and therefore remains a bounded compatibility edge rather than a full runtime de-root result. | The runtime-identity helper proof slice, helper-death/task-fatal behavior, and the remote helper summary all prove the current fail-closed helper boundary. | Revisit only if a later redesign re-proves equivalent runtime identity delivery, workload launch, and result-path guarantees with a narrower startup privilege model. | Milestone 1 does not claim rootless helper startup or full ES/runtime de-root. |
| Nomad task user | `accepted MVP compatibility edge` | The current runtime companion still needs task-start `0:0` so it can create the helper-private SPIRE boundary and exec the workload as fixed non-root `10000:10000`. | The current remote/runtime helper proof and the landed ES happy path still rely on the present task-start contract, and the docs keep `User: "0:0"` explicit rather than implied. | Revisit only as part of a broader runtime-boundary redesign that re-derives helper launch, workload launch, and SPIRE/Vault handoff together. | The current posture is not non-root task launch and not rootless workload orchestration. |
| Evidence/support artifacts | `accepted MVP compatibility edge` | Privilege-sensitive host evidence collection may still be necessary, but it must stay outside ES/CP authority boundaries and must not backdoor a broader runtime claim. | Remote doctor output, support-bundle summaries, staged-helper records, apply summaries, and the combined readiness report are all already documented as evidence/projection/provenance only. | Revisit only if later operator tooling reduces privileged collection without weakening the non-authority and non-proof boundary. | Support bundles, readiness reports, and apply summaries are not ES/CP/IM authority and are not governed execution proof by themselves. |

## Remote Runtime/Security Boundary Checker

Remote Supported-Host Alpha now also carries one bounded host-local
runtime/security boundary posture checker for Milestone 1.

The repo-owned public wrapper is:

- `scripts/remote_alpha_runtime_security_boundary_check.sh`

The sourced internal implementation is:

- `scripts/internal/remote_alpha_runtime_security_boundary_check.sh`

This checker is evidence/projection only. Default behavior is `check_only`,
non-mutating, and must not SSH by default, mutate services, change ownership,
restart services, archive files, or delete anything. It makes its summary in a
private temporary folder, which it removes when it ends, also when it fails or
a signal such as Ctrl-C stops it, and prints or writes the summary only once it
has passed the check for secrets. The folder of `--summary-path` must first pass
`remote_alpha_prepare_output_dir`, and the path must not name a folder.

The current schema name for that checker is:

- `execution-substrate.remote-alpha.runtime-security-boundary-check.v1`

The suggested output artifact name is:

- `runtime-security-boundary-check.json`

The checker prints its summary on standard output, and with `--summary-path`
also writes it there as mode `0644` after the summary's folder passes the
shared output-folder rule (`remote_alpha_prepare_output_dir`) before the check
and again before the write, refusing a path that names a folder or a symbolic
link. The working copy of the summary lives in a private `mktemp -d` folder
with mode `0700` under `${TMPDIR:-/tmp}` and is removed when the checker ends,
including on failure or interrupt, so no working copy stays and no file is
left behind without `--summary-path`.

Required top-level fields for
`execution-substrate.remote-alpha.runtime-security-boundary-check.v1` are:

- `mode`
- `non_mutating`
- `schema`
- `generated_at`
- `host`
- `runtime_inventory`
- `cve_readiness`
- `runtime_chain`
- `surfaces`
- `accepted_compatibility_edges`
- `least_privilege_findings`
- `blockers`
- `not_evaluated`
- `redaction`
- `non_authority_labels`
- `explicit_non_claims`

The checker must classify these current surfaces explicitly:

- Nomad server privilege posture
- Nomad client privilege posture
- whether those Nomad server/client surfaces were independently evaluated or
  are only one combined-service reading
- non-secret host/runtime inventory, including kernel, OS release, package
  versions, relevant service users, Docker/Nomad runtime chain observations,
  Docker storage-driver observation status, FUSE/fuse-overlayfs/rootless
  storage observation status, and Podman/crun/idmapped or `mount_setattr`
  path observation status
- CVE-2026-31431 and CVE-2026-31465 readiness as evidence-only
  classifications of `fixed`, `vulnerable`, `not_affected`,
  `mitigated_not_fixed`, or `unknown`; host-observed vendor status may justify
  a direct classification, while unobserved vendor status must remain
  `unknown`; CVE-2026-31431 `mitigated_not_fixed` requires both
  `algif_aead` currently not loaded and non-mutating modprobe policy evidence
  blocking autoload, and it is not a kernel patch or proof of production safety
- whether the current Nomad client root posture remains an accepted MVP
  substrate dependency
- Nomad task user posture, including the current `User: "0:0"` edge
- ES runtime helper/supervisor root-start posture
- SPIRE helper-private socket traversal
- broad root selector posture
- workload-visible identity endpoint contract through
  `EXEC_WORKLOAD_IDENTITY_ENDPOINT`
- Vault service account posture
- Vault root/unseal/client-token leakage checks
- workload-zone handoff posture
- whether ES is brokering Vault tokens, which must remain false
- whether support/evidence artifacts remain non-authoritative

The current expected classifications for the active Alpha posture are:

- Nomad host client/server least-privilege closeout remains a `blocker`
- Nomad client root is an accepted MVP substrate dependency, not a de-rooted
  client claim
- Nomad task `User: "0:0"` remains an accepted MVP compatibility edge
- the root-start ES runtime helper/supervisor remains an accepted MVP
  compatibility edge
- the raw SPIRE Workload API socket remains helper-private
- workloads see `EXEC_WORKLOAD_IDENTITY_ENDPOINT`, not the raw SPIRE Workload
  API socket
- workload-side Vault credential acquisition and workload-zone handoff remain
  explicit compatibility-heavy handoff posture
- ES Vault token brokerage must remain false
- support bundles and related evidence artifacts remain non-authoritative
- CVE/runtime inventory evidence must not claim service health, submit
  readiness, runtime-profile readiness, governed execution proof, full
  ES/runtime de-root, a rootless Nomad client, support-bundle authority, or
  CVE patch authority

Nomad server/client posture reporting must stay role-aware and honest.

- When safely available, the checker may use local role evidence such as
  readable Nomad config values like `server.enabled` and `client.enabled`,
  plus other local non-mutating Nomad role observations, to identify whether
  the current host is acting as a server, a client, or one co-located
  single-node server+client service.
- A single combined `nomad.service` privilege observation is not by itself
  proof of separate server and client least-privilege posture.
- When one combined service unit is the privilege evidence path for both
  server and client posture, the checker must mark those surfaces
  `independently_evaluated=false`, set
  `evaluation_source=combined_nomad_systemd_unit`, and explain that one
  combined service unit does not prove separate server/client posture.
- Stable Nomad posture fields may include:
  - `nomad_roles_detected`
  - `evaluation_source`
  - `independently_evaluated`
  - `combined_single_node_service`
  - `role_evidence`
- If safe local role evidence is unavailable, the checker must emit an honest
  `not_evaluated` posture or blocker entry rather than reusing one
  `systemctl show nomad` observation as if it independently proved both
  surfaces.

The checker must report missing local tools or unavailable host observations as
honest `blockers` or `not_evaluated` entries. It must not silently convert a
missing observation into a pass.

The checker must fail closed if the emitted output would contain:

- JWT-SVID material
- Vault tokens
- root tokens
- unseal keys
- PEM private keys
- API keys
- Codex credentials
- raw secret payloads

The checker must also fail closed if the emitted output contains overclaim text
such as:

- `full ES/runtime de-root`
- `rootless Nomad client`
- `governed execution proof`
- `Vault production readiness`
- `workload credential success`
- `support-bundle authority`

The `non_authority_labels` and `explicit_non_claims` fields must keep the
surface honest: this checker is not runtime-profile readiness, not submit
readiness, not service health, not producer-contract compatibility, not
retained-result proof, not workload credential success proof, not Vault
production readiness, not support-bundle authority, and not CVE patch
authority. Direct vendor status, when observed and recorded, is evidence for
the CVE classification only.

## Topology

For Remote Alpha 0.3:

- Control Plane API, UI, worker, and Temporal remain on the Mac.
- Safari on the Mac remains the operator browser for the current alpha.
- ES, AGS, ARS, EGS, Docker, Nomad, SPIRE, Vault, and runtime support run on one remote Linux host.
- CP connects to AGS and ES over direct routable HTTPS with mTLS.
- No shared filesystem is assumed between Mac and remote host.
- Infrastructure Manager may emit profile, doctor, support-bundle, and combined readiness-report outputs, but it is installer/profile/doctor/support-bundle/report direction only. It is not CP run authority, ES runtime authority, a remote SSH installer, a remote host provisioner, a live remote proof runner, or a long-lived reconciler.

## Future ES-Owned Remote Alpha Operator Facade

The standing route rules for P0i to P0v are in
`.docs/standing_rules/remote_alpha_operator_routes.md`. The sections below hold
the detailed route contracts.

`Bounded slice rule`: a future ES-owned Remote Alpha operator facade is allowed
only as a bounded MVP proof/support helper plus evidence/projection outputs
only. This P0 effort is operator-helper consolidation and manual recovery
minimization, not a new product deployment surface.

Classification:

- bounded MVP proof/support helper plus evidence/projection outputs only

ES product architecture leads this boundary. Operator-facade compatibility is
not a product invariant merely because it was implemented, and compatibility
for the retired runtime-identity, Vault workload-auth, and Vault service-user
artifact families is not a Tranche B prerequisite. Their producer scripts are
optional owner-local proof emitters for this tranche, not operator contracts or
permanent architecture. The cutoff does not retire or change the underlying ES
runtime-identity, SPIRE, admission-handoff, or workload-side Vault product
boundaries.

Proposed path:

- `scripts/remote_alpha_operator.sh`

Current implementation/design status through P0v and the accepted retirement:

- P0b implemented the help, inventory, and print-command skeleton.
- P0e aligned help, inventory, and route wording with the operator
  involvement model: the human remains the operator, the script is a bounded
  ES Remote Alpha operator facade/workflow, and the goal is minimizing manual
  stitching rather than eliminating prompts.
- P0d's former staged-helper delegation route,
  `es-writable-state-readiness-check`, is retired. Every non-secret argument
  shape now reaches a fixed two-line exit-2 refusal with no host inspection,
  staging, mutation, or evidence production. The global privacy prefilter is
  the first argument-sensitive operation and remains earlier in dispatch, so
  secret-like argument shapes receive its fixed one-line privacy refusal
  instead.
- P0f's former `readiness-session` workflow is retired under the same fixed
  precedence and produces no current readiness projection or artifact refresh.
- P0g's former local evidence-ingestion mode is retired. The current
  `recovery-session` retains its unrelated print-only and individually bounded
  recovery routes, but it provides no generic evidence parser, schema
  interpretation, automatic discovery, aggregation, or projection adapter.
- P0h's historical-v1 display is retired. The live operator no longer accepts
  the historical readiness/staging flags, discovers the historical filenames,
  recognizes the retired ES schemas, or publishes their metadata. Archived v1
  bytes remain historical evidence only. Recognized historical P0h option forms
  receive their fixed one-line historical-option refusal; they do not enter the
  operator-compatibility retirement handler.
- P0i adds exactly one secret-sensitive recovery-session route,
  `recovery-session vault-unseal-existing --host-local`, which delegates only to
  the public reset helper's `--unseal-only` mode from a fixed script-relative
  path.
- P0j preserves that host-local fallback and adds one Mac-side secret-sensitive
  route, `recovery-session vault-unseal-existing --ssh-target <target>
  --interactive-tty`, which stages only
  `scripts/remote_alpha_reset_disposable_vault.sh` to the remote host and
  invokes only the staged helper's `--unseal-only` mode over an interactive SSH
  TTY.
- P0k adds one Mac-side dry-run-only disposable reset planning route,
  `recovery-session vault-reset-disposable --ssh-target <target> --dry-run`,
  which stages only `scripts/remote_alpha_reset_disposable_vault.sh` to the
  remote host and invokes only the staged helper's `--dry-run` mode.
- P0l is design/static-test prep only. It documents the future Mac-side
  destructive disposable reset contract as
  `recovery-session vault-reset-disposable --ssh-target <target>
  --execute-reset --interactive-tty`, but at P0l it did not implement
  `--execute-reset`; that route remained future until later implementation,
  audit, and live-validation slices.
- P0m implements exactly that Mac-side destructive disposable reset operator
  route, `recovery-session vault-reset-disposable --ssh-target <target>
  --execute-reset --interactive-tty`, with static and fake SSH/SCP validation
  only. P0m does not run live SSH, sudo, Vault, reset, unseal, execute-reset,
  Infrastructure Manager refresh, support-bundle collection, CP proof,
  workload-auth live checks, runtime identity generation, or network-dependent
  integration tests.
- P0n's former Mac-side workload-auth checker staging route is retired. The
  direct owner-local workload-auth producer and its independent consumers are
  unchanged, but the operator facade no longer initializes, stages, invokes,
  ingests, discovers, aggregates, or projects that artifact family.
- P0o adds one safe local/print-only post-reset Vault workload-auth bootstrap
  planning surface, `recovery-session vault-workload-auth-bootstrap
  [--help|--plan|--inventory]`. It performs no live bootstrap, no SSH, no sudo,
  no Vault command, no root-token prompt, no proof secret creation, no
  workload-auth check, no reset/unseal, no IM execution, no support-bundle
  collection, no CP proof, and no runtime identity generation.
- P0p is design/static-test prep only for the future secret-sensitive execution
  route, `recovery-session vault-workload-auth-bootstrap --ssh-target <target>
  --execute-bootstrap --interactive-tty`. It defines the helper, prompt,
  summary, flag, boundary, and fake/static-test contract for a later
  implementation slice, but it implements no helper, no staging, no Vault
  writes, no root-token or proof-secret prompt, no workload-auth check, no
  reset/unseal, no IM/support-bundle/CP/runtime-identity execution, no summary,
  and no live validation.
- P0q implements exactly that secret-sensitive workload-auth bootstrap helper,
  Mac-side recovery-session route, and bounded remote filesystem preparation
  for the bootstrap summary path, with static and fake tests only:
  `recovery-session vault-workload-auth-bootstrap --ssh-target <target>
  --execute-bootstrap --interactive-tty`, plus
  `recovery-session vault-workload-auth-bootstrap --ssh-target <target>
  --prepare-summary-path --interactive-tty`. P0q stages only
  `scripts/remote_alpha_vault_workload_auth_bootstrap.sh` and
  `scripts/internal/remote_alpha_vault_workload_auth_bootstrap.sh`, preserves
  their public/internal relative layout, invokes only the staged public helper
  over `ssh -tt`, obtains Vault bootstrap authority and proof secret values
  only from the visible/silent remote helper TTY prompt, uses an in-process
  Vault API client rather than `VAULT_TOKEN` or `vault login`, writes only the
  remote non-secret summary at
  `/var/tmp/execution-substrate-remote-alpha/vault-workload-auth-bootstrap-summary.json`,
  copies no summary back to Mac `.out`, captures no transcript, and keeps
  workload-auth checks, reset/unseal, IM refresh, support bundles, CP proof,
  and runtime identity work separate. The `--prepare-summary-path` form is
  OS/filesystem preparation only: it prepares the remote summary directory,
  bootstrap summary file ownership/mode when needed, and same-directory temp
  writability before any helper staging or Vault/root/proof prompt.
- P0r's former Mac-side runtime-identity summary staging route is retired. The
  direct owner-local runtime-identity proof producer remains separately
  documented and unchanged, but the operator facade no longer initializes,
  stages, invokes, ingests, discovers, aggregates, or projects that artifact
  family.
- P0s/P0t retain only the bounded interactive `es-service-tls-status` and
  `es-governance-tls-status` facade names over the dedicated status-only TLS
  collector. Status stages only `scripts/internal/remote_alpha_es_tls_status.py`
  and a fixed, source-controlled root bootstrap. It publishes protected remote
  status summaries without Mac `.out` copy-back or transcript capture. Both
  renewal names refuse before host contact; the former public renewal wrapper
  fails locally and the old internal renewal helper is undispatched. The
  complete bounded status, failure-witness, OpenSSL 3, diagnostic, and
  nonpublication contract is specified in the current P0s/P0t section below.
- P0u adds exactly one bounded Remote Alpha host-local operator healthcheck
  client TLS status/renew helper pair and two Mac-side recovery-session routes,
  `recovery-session operator-healthcheck-tls-status --ssh-target <target>
  --interactive-tty` and
  `recovery-session operator-healthcheck-tls-renew --ssh-target <target>
  --interactive-tty --execute-renew`, with static and fake SSH/SCP validation
  only. P0u stages only
  `scripts/remote_alpha_operator_healthcheck_tls_renew.sh` and
  `scripts/internal/remote_alpha_operator_healthcheck_tls_renew.sh`, invokes
  only `--status` or `--execute-renew`, currently fails closed before mutation
  for renew with `unsupported_signing_topology` until a documented CA
  custody/signing design exists, keeps the canonical
  summary on the remote host at
  `/var/tmp/execution-substrate-remote-alpha/operator-healthcheck-tls-renew-summary.json`,
  does not copy the summary back to Mac `.out`, creates no operator summary,
  captures no transcript, handles no secrets, does not restart ES, and keeps IM
  refresh, support-bundle collection, CP proof, Vault/SPIRE/Nomad changes,
  workload-auth, reset/unseal, runtime identity work, ES service TLS renewal,
  and ES governance TLS renewal separate.
- P0v implements the ES-owned noninteractive read-only operator-healthcheck TLS
  status route
  `recovery-session operator-healthcheck-tls-status-noninteractive
  --ssh-target <target> --format json`. The implemented contract is recorded
  in `.docs/remote_alpha_operator_healthcheck_noninteractive_status.md`; it
  uses a dedicated local Python runtime and a streamed fixed remote collector,
  changes no MA route metadata, allows no scheduled execution, and performs no
  renewal or mutation.
- Current operator-facade names still include `help`, `inventory`, the bounded
  print commands, `es-writable-state-readiness-check`, `readiness-session`, and
  `recovery-session`, but the two existing-host ES names are compatibility
  tombstones rather than live helper workflows.
- All six existing-host ES readiness/migration helpers are effect-free
  tombstones: writable-state readiness, readiness staging, ownership
  preparation, ES service-user migration, generated rollback rehearsal, and
  old-root planning. They perform no SSH, refresh, staging, current readiness
  artifact creation, mutation plan, migration evidence, backup, cleanup, or
  host/service inspection.

#### Current effect-free evidence-refusal taxonomy

The retired runtime-identity, Vault workload-auth, and Vault service-user
operator-compatibility surface has exactly four refusal classes. These classes
do not promise identical stderr:

1. Canonically recognized retired routes, aliases, and evidence flags receive
   the exact two-line operator-compatibility retirement refusal:

   ```text
   remote alpha operator evidence ingestion, staging, aggregation, and projection compatibility is retired; no artifact inspection, helper execution, staging, or evidence projection occurred
   use the owning producer directly only under its separately documented contract; this operator facade provides no compatibility adapter
   ```

2. The historical P0h options `--readiness-summary` and `--staging-record`
   receive the fixed one-line historical-option refusal:
   `error: retired historical ES evidence options are unavailable`.
3. Prefixed, malformed, or otherwise unrecognized stale forms receive the fixed
   generic refusal. The demonstrated prefixed aliases receive
   `error: unknown operator subcommand` followed by
   `No helper execution routing occurred.`; no raw argument, option, path, or
   value is echoed.
4. Secret-like forms receive the fixed privacy refusal
   `error: secret material must never be passed by CLI args/env/logs/reports/artifacts`.
   The global privacy prefilter remains the first argument-sensitive operation.

`Current invariant` — secret-like option recognition is byte-deterministic and
independent of the caller's locale. For matching only, ASCII uppercase letters
normalize to lowercase and ASCII underscore to hyphen. The fixed family set is
`root-token`, `unseal-key`, `client-token`, `vault-token`, `api-key`, `jwt-svid`,
`private-key`, `password`, `secret`, `token-file`, and `secret-value`. A recognized
form is any raw token occurrence of `--<secret-family>` whose following byte is
end-of-token or outside ASCII `[A-Za-z0-9_-]`. A non-ASCII following byte is
therefore a fail-closed delimiter. ASCII alphanumeric, underscore, or hyphen
continuations keep near-names such as `--api-keyboard`, `--token-filed`,
`--passwordless`, `--secretary`, and `--private-keyboard` outside that family
match. Arbitrary words such as `api`, `key`, `token`, `secret`, and `password`
are not secret-like options. The existing `--<prefix>-<secret-family>` option
alias, such as `--operator-api-key=`, remains a `Temporary compatibility edge`:
its ASCII prefix must end at a hyphen, and the family still requires the same
following-byte rule. It is retained solely for the existing ASCII privacy
refusal; it grants no new accepted option or route. The one global prefilter
scans each complete token in work bounded linearly by token length for the
fixed eleven families. Repeated shrinking-token copies and locale-sensitive
POSIX character classes must not define this security boundary.

The common safety invariant across all four classes is:

- exit `2`;
- zero stdout;
- no supplied-value echo;
- no file access;
- no helper or subprocess;
- no host inspection;
- no staging, discovery, mutation, or projection.

Every class completes before script-directory canonicalization or helper-path
initialization.

The canonically recognized retirement inventory is finite and exact:

- top-level evidence routes are `vault-workload-auth-check`,
  `runtime-identity-summary`, and `vault-service-user-check`;
- nested `recovery-session` evidence aliases are
  `vault-workload-auth-check` and `runtime-identity-summary`; there is no nested
  `recovery-session vault-service-user-check` alias;
- evidence flags, in split and equals form where a value form is possible, are
  `--evidence-check`, `--evidence-dir`, `--strict-known-schema`,
  `--vault-workload-auth-summary`, `--runtime-identity-summary`, and
  `--vault-service-user-summary`;
- historical P0h flags, in split and equals form, are `--readiness-summary`
  and `--staging-record`;
- the separate existing-host ES tombstone routes are
  `es-writable-state-readiness-check` and `readiness-session`.

`reject_retired_operator_evidence_args` is the only live scanner for the
evidence-route/alias/flag inventory and
`retired_operator_evidence_compatibility` is its only refusal handler.
`route_es_writable_state_readiness_check` and `readiness_session` delegate only
to `retired_es_existing_host_route`. The privacy prefilter
`reject_secret_args` runs before either retirement classification. Exact source
tests freeze these handlers, scanner entries, dispatch occurrences, symbol
counts, privacy order, and the absence of the retired spellings outside the
reviewed inventories. Prefixed, malformed, or newly invented near-aliases stay
outside the recognized inventory and receive the generic refusal; they do not
silently widen compatibility.

Source tests use a test-local fail-closed accepted grammar for
`reject_secret_args` and `reject_retired_operator_evidence_args`. It consumes
every protected-body token and admits only the reviewed local declarations and
assignments, predicates, `if`/`for`/`case` structure, `continue`, exact
`nocasematch` query/enable/restore operations, and exact privacy or retirement-
handler calls. Unknown executable syntax, command/arithmetic/process
substitutions, redirections, and heredocs are rejected, including in
assignments or double-quoted words. A separate prefix check requires those
scanner calls to be the first two nontrivia statements of `parse_args`, in
privacy-first order. Formatting, comments, and unreferenced fresh locals
initialized only from inert literals remain tolerated. This is bounded static
assurance for the two scanners and entry prefix, not a general Bash parser,
whole-script effect analysis, or comparison of complete handler or scanner raw
text.

This classification-specific behavior is intentional. The retired grammar is
not widened merely to make prefixed or malformed stale forms enter the exact
two-line retirement handler.

- The former current-schema evidence checker, automatic filename discovery,
  schema maps, and safe-field projections are absent from the live facade. The
  cutoff adds no replacement schema, parser, adapter, registry, v2 protocol, or
  Infrastructure Manager dependency.
- No schema, validator, fixture, producer, artifact, or protocol v2 replacement
  exists for the retired ES writable-state/service-user migration family. The
  unrelated current EGS hardening v2 schema remains current.
- Unrelated recovery, Vault bootstrap, TLS, runtime-identity runtime,
  governance,
  operator-healthcheck, and Vault service-user routes remain current only where the operator source
  still implements their individually bounded behavior. Retirement of the six
  existing-host ES helpers does not retire those unrelated routes.

#### Historical pre-retirement design record — superseded and non-authoritative

This paragraph is superseded, non-authoritative history. It is not an available
operator workflow and grants no readiness, migration, cleanup, or reclamation
authority. P0d formerly delegated writable-state readiness to
`scripts/remote_alpha_stage_es_writable_state_readiness_check.sh` after
allowlisted argument checks and an explicit SSH target. P0f formerly composed a
readiness session that preserved two Infrastructure Manager-consumed artifact
filenames and displayed redacted metadata. Those delegation, SSH, refresh,
artifact-production, and current-readiness behaviors are retired and must not
be inferred from the retained narrative.

- The current recovery session accepts its separately allowlisted safe/local
  flags plus the source-implemented, route-specific Vault bootstrap, TLS,
  governance, and operator-healthcheck submodes described below. Its safe modes
  do not inspect live host state, dispatch generic helpers, or execute
  destructive or authority-bearing work. The former evidence checker and the
  two producer-staging routes are retired.
- The `vault-unseal-existing --host-local` route is secret-sensitive but
  non-destructive. It must be run on the Remote Alpha host where Vault is
  installed and reachable, and the human operator enters any unseal key directly
  into the visible delegated helper/Vault CLI prompt. The facade does not prompt
  for, read, type, log, relay, persist, summarize, or accept secret material.
- The `vault-unseal-existing --ssh-target <target> --interactive-tty` route is
  the Mac-side topology for the same non-destructive unseal-existing workflow.
  It requires a visible local terminal before staging, allocates an interactive
  SSH TTY for the remote helper, stages only the public reset helper to a
  route-specific remote scratch path, invokes only `--unseal-only`, attempts
  staged-helper cleanup by default, and writes no `.out`, transcript, log,
  support bundle, report, generated JSON, or operator summary.
- The `vault-reset-disposable --ssh-target <target> --dry-run` route is the
  Mac-side topology for disposable Vault reset planning only. It does not
  require an interactive TTY, stages only the public reset helper to a
  route-specific remote scratch path, invokes only `--dry-run`, attempts
  staged-helper cleanup by default, and writes no `.out`, transcript, log,
  support bundle, report, generated JSON, or operator summary. It is
  non-destructive: it does not stop Vault, move raft storage, init or unseal
  Vault, run post-unseal checks, run workload-auth checks, run Infrastructure
  Manager, or collect support bundles.
- The `vault-reset-disposable --ssh-target <target> --execute-reset
  --interactive-tty` route is the P0m Mac-side destructive disposable reset
  operator route. It requires a visible local terminal before staging,
  allocates an interactive SSH TTY, stages only the public reset helper to a
  route-specific remote scratch path, invokes only `--execute-reset`, requires
  the existing exact confirmation phrase
  `RESET DISPOSABLE REMOTE ALPHA VAULT` only in the visible remote helper/Vault
  terminal, attempts staged-helper cleanup by default, writes no `.out` summary
  or operator summary, captures no transcript, handles no secrets, and keeps
  post-reset evidence checks as separate later steps. P0m validation is static
  and fake SSH/SCP only; it is not live execute-reset validation.
- The former P0n `vault-workload-auth-check` facade route is retired. Every
  non-secret invocation reaches the fixed evidence-compatibility retirement
  refusal before file access, discovery, helper initialization, staging, or
  projection. The direct owner-local workload-auth producer remains separate.
- The `vault-workload-auth-bootstrap [--help|--plan|--inventory]` submode is the
  P0o safe local/print-only planning surface for the P0q bootstrap route. With
  no mode, the submode defaults to printing the plan/help and exiting zero. It accepts only
  `--help`, `--plan`, and `--inventory`. It writes no `.out`, JSON, support
  bundle, report, generated artifact, operator summary, retained bundle, or CP
  artifact and performs no live action.
- The `vault-workload-auth-bootstrap --ssh-target <target>
  --execute-bootstrap --interactive-tty` route is the P0q Mac-side
  secret-sensitive bootstrap route. It requires a visible Mac-side terminal
  before staging, allocates an interactive SSH TTY, stages exactly the
  dedicated workload-auth bootstrap public/internal helper pair, obtains
  bootstrap authority and proof secret values only from TTY prompts owned by
  the human operator in the remote helper, writes only a remote non-secret
  summary, and attempts staged-helper cleanup by default. It must not pass or
  store secrets through args, env, files, logs, `.out`, reports, support
  bundles, retained bundles, CP artifacts, transcripts, helper summaries,
  printed commands, or Codex output.
- The `vault-workload-auth-bootstrap --ssh-target <target>
  --prepare-summary-path --interactive-tty` route is bounded OS/filesystem
  preparation only. It requires a visible Mac-side terminal, allocates an
  interactive SSH TTY, may prompt only for OS sudo, prepares only
  `/var/tmp/execution-substrate-remote-alpha`,
  `/var/tmp/execution-substrate-remote-alpha/vault-workload-auth-bootstrap-summary.json`,
  and same-directory temp writability, creates no final bootstrap summary,
  does not stage helpers, and does not run Vault, workload-auth checks,
  reset/unseal, IM, support bundles, CP proof, or runtime identity generation.
- The `vault-workload-auth-bootstrap --ssh-target <target>
  --prepare-config-readability --interactive-tty` route is bounded OS/filesystem
  preparation only. It requires a visible Mac-side terminal, allocates an
  interactive SSH TTY, may prompt only for OS sudo, prepares only helper-user
  readability for
  `/etc/execution-substrate/vault/workload-zone-vault-config.json` through
  fixed-path user ACLs when needed, prints no config contents, does not stage
  helpers, and does not run Vault, workload-auth checks, reset/unseal, IM,
  support bundles, CP proof, or runtime identity generation.
- The former P0r `runtime-identity-summary` facade route is retired. Every
  non-secret invocation reaches the same fixed evidence-compatibility
  retirement refusal before file access, discovery, helper initialization,
  staging, or projection. The direct owner-local runtime-identity proof
  producer remains separate.
- The `es-service-tls-status --ssh-target <target> --interactive-tty` and
  `es-governance-tls-status --ssh-target <target> --interactive-tty` routes
  retain bounded visible-TTY operator forms over the dedicated status-only
  collector. They stage the fixed Python collector with no-follow custody and
  invoke the fixed root bootstrap; the canonical status summaries stay on the
  remote host. Status performs no renewal, service restart, IM refresh, CP
  proof, Vault/SPIRE/Nomad mutation, workload-auth, runtime-identity, or
  production-readiness work. The `es-service-tls-renew` and
  `es-governance-tls-renew` route names are held before SSH, SCP, sudo,
  staging, or host contact. They do not dispatch the old renewal helper.
- The `operator-healthcheck-tls-status --ssh-target <target>
  --interactive-tty` route is the P0u Mac-side host-local operator healthcheck
  client TLS evidence route. It requires a visible local terminal before
  staging, allocates an interactive SSH TTY, stages exactly the operator
  healthcheck TLS public/internal helper pair, invokes only `--status`,
  attempts staged-helper cleanup by default, writes no `.out` summary or
  operator summary, captures no transcript, handles no secrets, does not print
  full summary JSON, and leaves the canonical summary on the remote host at
  `/var/tmp/execution-substrate-remote-alpha/operator-healthcheck-tls-renew-summary.json`.
  Status mode is non-mutating.
- The `operator-healthcheck-tls-renew --ssh-target <target>
  --interactive-tty --execute-renew` route is the P0u Mac-side host-local
  operator healthcheck client TLS recovery route. It uses the same staged
  helper pair, invokes only `--execute-renew`, and is bounded to
  `/etc/execution-substrate/tls/operator-client-cert.pem` and
  `/etc/execution-substrate/tls/operator-client-key.pem`. Until a documented
  CA custody/signing design exists, it fails closed with
  `unsupported_signing_topology` before backup, install, service restart, or
  post-renew probes. Any future renewed client certificate must use
  `URI:spiffe://execution.internal/operator/local`. It does not restart ES. It
  is not generic TLS deployment, not IM
  reconciliation, not CP proof, not Vault/SPIRE/Nomad change, not workload-auth,
  not runtime identity, not ES service TLS renewal, not ES governance TLS
  renewal, and not production readiness.
- The `operator-healthcheck-tls-status-noninteractive --ssh-target <target>
  --format json` route is implemented by P0v as a separate no-prompt,
  read-only JSON route. It preserves the current interactive status route,
  requires no local TTY, creates no pseudo-TTY, uses no-prompt SSH, uses no
  prompt-capable sudo, avoids password storage/replay, avoids remote helper
  staging, avoids remote summary mutation, emits only bounded JSON from the
  local runtime, and fails closed when noninteractive auth, protocol shape, or
  redaction cannot be proven.
- The operator-authorized operator-healthcheck TLS replacement design is
  recorded separately in
  `.docs/remote_alpha_operator_healthcheck_tls_operator_authorized_replacement.md`,
  with signing/custody hardening in
  `.docs/remote_alpha_operator_healthcheck_tls_signing_custody.md` and
  resolution criteria in
  `.docs/remote_alpha_operator_healthcheck_tls_signing_custody_resolution.md`,
  plus a blocked signer/custody decision record in
  `.docs/remote_alpha_operator_healthcheck_tls_signing_custody_decision.md`.
  It is docs/static-test only and does not implement renewal, replacement,
  CP diagnose, IM profile-lineage refresh, Bridge
  authority, Maintenance Agent authority, route eligibility widening, or live
  proof. It preserves `operator-healthcheck-tls-renew` as blocked with
  `unsupported_signing_topology` because signing authority, signer custody, key
  custody, CSR/cert flow, backup/rollback evidence, redaction, and post-check
  semantics remain explicit ES unresolved stop conditions for
  `spiffe://execution.internal/operator/local`.
- The combined `vault-workload-auth-bootstrap --ssh-target <target>
  --execute-bootstrap --prepare-summary-path --prepare-config-readability
  --interactive-tty` route runs summary preparation and then config readability
  preparation before helper staging, helper preflights, any Vault bootstrap
  authority prompt, any proof secret prompt, and any Vault write.
- Before retirement, the facade printed Mac-side Infrastructure Manager refresh
  and support-bundle commands without invoking either action, and the former
  readiness session printed them as follow-up evidence/provenance actions. That
  readiness-session behavior is superseded history, not current availability:
  the retired readiness session now prints no follow-up commands. The unrelated
  current bounded print commands and recovery-session next-step text remain
  governed by their separately documented routes.
- P0q implements the safe local/print-only workload-auth bootstrap modes and
  the Mac-side secret-sensitive bootstrap execution route described here, in
  addition to the retained reset/unseal routes. The former P0n workload-auth
  evidence and P0r runtime-identity summary facade routes are retired.
  P0s/P0t retain only the bounded dedicated ES TLS status routes; both renewal
  names are pre-contact holds. Their current status-only collector and
  diagnostic contracts are specified below. P0u adds
  the separate bounded operator healthcheck TLS status/renew route for the
  host-local operator client identity. P0v adds the implemented read-only
  noninteractive operator-healthcheck TLS status contract, but scheduled
  execution remains false and no consumer authority changes.
  Vault service-user check/apply execution, runtime security
  check, post-unseal check combination, live execute-reset validation, live
  workload-auth bootstrap validation, preinstalled helper bundles, generic
  helper dispatch, and all other staged `es-*` helper delegation remain not
  implemented and require later audited slices.
- Before retirement, operator-facade output was deterministic guidance and
  evidence/projection only, and an invoked delegated helper remained owner of
  its own readiness/provenance artifacts. That former readiness-session
  invocation and artifact-ownership statement is superseded history: the
  retired readiness session is not available for follow-up use and currently
  stages, creates, refreshes, and owns no artifact. Unrelated current recovery
  routes preserve their separately documented owner-local helper contracts. The
  current recovery session creates no summary file, writes no `.out`, and does
  not wrap the P0i/P0j unseal delegation, the P0k reset dry-run delegation, or
  the P0m execute-reset delegation in transcript capture.

### Operator Involvement Model

Human operator involvement is expected and allowed for this facade. The goal is
to minimize manual stitching, copying, and recovery sequencing, not to
eliminate all prompts.

The human operator remains the authority for interactive prompts. The script is
a bounded operator facade/workflow, not the operator and not an authority
source.

Interactive sudo is allowed only under the explicit `--interactive-sudo` route
flag and only from a visible terminal. The P0i `vault-unseal-existing
--host-local` mode may delegate to the existing public reset helper's
`--unseal-only` flow from a visible terminal on the Remote Alpha host. The P0j
Mac-side `vault-unseal-existing --ssh-target <target> --interactive-tty` mode
may stage that same public helper and run only `--unseal-only` through an
interactive SSH TTY from the Mac. The P0k Mac-side
`vault-reset-disposable --ssh-target <target> --dry-run` mode may stage that
same public helper and run only `--dry-run`; it does not require an interactive
TTY because it does not run reset, init, unseal, or secret-producing flows. P0l
fixed the destructive Mac-side
`vault-reset-disposable --ssh-target <target> --execute-reset --interactive-tty`
contract as an explicit visible-terminal mode, and P0m implements that bounded
operator route without live execute-reset validation. The former P0n
workload-auth evidence facade is retired; its direct owner-local producer is
not a facade compatibility contract. P0o adds only the safe
local/print-only `vault-workload-auth-bootstrap` planning surface; it has no
root-token prompt and no live bootstrap execution. P0p defines only the future
prompt-only, TTY-bound execution contract; it still has no implemented
root-token or proof-secret prompt and no live bootstrap execution. P0q
implements the prompt-only, TTY-bound workload-auth bootstrap route over the
dedicated bootstrap public/internal helper pair, with no live validation in
this slice and no ES Vault token brokerage. The former P0r runtime-identity
summary facade is retired; its direct owner-local proof producer remains
separate from the facade. P0s/P0t retain only the two bounded Mac-side ES TLS status names over
one dedicated status-only collector. Both renewal names refuse before host
contact. Status is evidence only; it grants no generic TLS deployment,
IM reconciliation, CP proof, Vault/SPIRE/Nomad change, workload-auth, runtime
identity, EGS trust-model redesign, or production readiness. The current
collector contract is specified below. P0u adds the
Mac-side `operator-healthcheck-tls-status --ssh-target <target>
--interactive-tty` and `operator-healthcheck-tls-renew --ssh-target <target>
--interactive-tty --execute-renew` routes over only the fixed operator
healthcheck TLS public/internal helper pair; they are not generic TLS
deployment, IM reconciliation, CP proof, Vault/SPIRE/Nomad change,
workload-auth, runtime identity, ES service restart, or production readiness. In these topologies the
facade itself does not prompt for, read, type, log, relay, persist, summarize,
or accept the unseal key, root token, client token, Vault token, API key,
private key, password, JWT-SVID payload, proof secret material, or secret
payload. Future Vault, reset, unseal, or workload-auth prompts may be allowed
only in explicit secret-sensitive modes, silent where appropriate, and never
through CLI arguments, environment variables, environment files, local or remote
files, logs, reports, `.out`, support bundles, retained bundles, CP artifacts,
helper summaries, readiness outputs, printed commands, or Codex output. The P0m
execute-reset phrase
`RESET DISPOSABLE REMOTE ALPHA VAULT` must be typed by the operator directly in
the visible remote helper/Vault terminal and must not be accepted via CLI args,
environment values, environment files, files, logs, artifacts, or Codex output.
Root tokens, unseal keys, client tokens, JWT-SVID payloads, API keys, TLS
private keys, SPIFFE material, passwords, raw prompts, and secret payloads must
not be recorded by the facade or delegated helpers.

Helper outputs remain evidence/projection only. Infrastructure Manager live
refresh and support-bundle collection remain separate IM
evidence/provenance/diagnostics actions unless a later reviewed contract says
otherwise. Remote Alpha remains bounded proof/support posture only; it is not
production, HA, multi-tenant, general deployment architecture, remote
provisioning, or reconciliation.

Purpose:

- operator ergonomics over existing bounded helpers
- inventory of available ES-owned Remote Alpha helper surfaces
- printing exact commands for existing Mac-side Infrastructure Manager refresh
  and existing ES helper paths
- future staged-wrapper delegation only after each delegated surface has an
  audited sudo and artifact model

Execution-context split:

- Mac-side only: inventory, print IM commands, staged-wrapper delegation for
  existing repo-side staged helpers, P0j
  `recovery-session vault-unseal-existing --ssh-target <target>
  --interactive-tty`, and P0k
  `recovery-session vault-reset-disposable --ssh-target <target> --dry-run`,
  and P0m
  `recovery-session vault-reset-disposable --ssh-target <target>
  --execute-reset --interactive-tty`, while P0o
  `recovery-session vault-workload-auth-bootstrap [--help|--plan|--inventory]`
  remains safe local/print-only and does not use SSH or staging. P0p defined
  the future Mac-side
  `recovery-session vault-workload-auth-bootstrap --ssh-target <target>
  --execute-bootstrap --interactive-tty` contract, and P0q implements it with
  the dedicated bootstrap public/internal helper pair and fake/static
  validation only. P0q also implements the bounded
  `recovery-session vault-workload-auth-bootstrap --ssh-target <target>
  --prepare-summary-path --interactive-tty` preparation form for summary-path
  writability only. The former P0n and P0r evidence compatibility routes are
  retired and are not Mac-side execution contexts. P0s/P0t retain only
  `recovery-session es-service-tls-status --ssh-target <target>
  --interactive-tty` and `recovery-session es-governance-tls-status
  --ssh-target <target> --interactive-tty` as bounded status-only routes.
  Both corresponding renewal names refuse before contact. The status facade
  stages the dedicated fixed collector and retains protected summaries on the
  remote host without Mac `.out` copy-back.
  P0u adds the Mac-side
  `recovery-session operator-healthcheck-tls-status --ssh-target <target>
  --interactive-tty` and `recovery-session operator-healthcheck-tls-renew
  --ssh-target <target> --interactive-tty --execute-renew` routes over only
  `scripts/remote_alpha_operator_healthcheck_tls_renew.sh` and
  `scripts/internal/remote_alpha_operator_healthcheck_tls_renew.sh`, with
  fake/static validation only, no summary copy-back, no helper overrides, and
  no ES restart.
- Remote-host only: P0i `recovery-session vault-unseal-existing --host-local`,
  and the independent owner-local Vault service-user, runtime-identity, and
  workload-auth proof producers. The operator facade provides no route or
  compatibility adapter for those three evidence families. The former ES service TLS renewal public wrapper refuses locally, its old
  internal helper remains undispatched, and P0s/P0t use only the dedicated
  status-only collector. The host-local operator healthcheck TLS helper remains
  available as a direct helper, but P0u adds the Mac-side operator topology for
  that bounded host-local client identity status/renew route. P0m does not add a
  host-local execute-reset route through the operator facade; the reset
  helper's direct host-local capability remains outside the P0m
  operator-facade route.
- Not v1 except the P0j unseal-existing route, the P0k reset dry-run planning
  route, the P0m explicit execute-reset operator route, the P0o safe bootstrap
  planning surface, the P0q workload-auth bootstrap execution route, the P0s/P0t dedicated ES TLS status routes with held renewal, and the P0u operator healthcheck TLS
  status/renew route: generic remote staging, arbitrary shell passthrough,
  post-unseal/service-user/IM/support-bundle/CP-proof bundling, live execute-reset
  validation, or live Vault workload-auth bootstrap validation.

Historical v1/v2 slice sequence — superseded and non-authoritative:

The numbered record below preserves how the facade evolved. It grants no
current route, alias, ingestion, staging, discovery, aggregation, projection,
or Tranche B prerequisite for the retired P0g, P0n, or P0r compatibility
surfaces.

1. docs/static-test prep
2. help/inventory/print-command skeleton
3. staged-helper delegation after sudo-model review
4. host-local Vault unseal-existing after reset-helper tests and audit, with
   destructive reset kept for a later exact-phrase slice
5. Mac-side interactive TTY unseal-existing over the existing reset helper,
   without reset, post-unseal checks, generic helper dispatch, transcripts, or
   generated evidence
6. Mac-side disposable Vault reset dry-run planning over the existing reset
   helper, without destructive reset, init, unseal, post-unseal checks, IM,
   support-bundle collection, generic helper dispatch, transcripts, or
   generated evidence
7. Mac-side disposable Vault reset execute-reset contract prep as
   docs/static-test only, with the P0k dry-run route as prerequisite, exact
   phrase confirmation, visible-terminal-only secret handling, no transcript
   capture, no post-unseal/workload-auth/IM/support-bundle/CP-proof bundling,
   and no implementation
8. Mac-side disposable Vault reset execute-reset implementation with static and
   fake SSH/SCP validation only, no live reset, no secret handling, no
   transcript capture, and no bundled post-reset evidence checks
9. Mac-side post-reset Vault workload-auth evidence route over the fixed
   public/internal workload-auth helper pair, with static and fake SSH/SCP
   validation only, no summary copy-back, no bootstrap, no token brokerage, no
   IM/support-bundle/CP-proof/runtime-identity/reset/unseal bundling, and no
   transcript capture
10. safe local/print-only workload-auth bootstrap planning surface after the
   post-reset evidence route reported a conservative Vault JWT login failure
11. secret-sensitive workload-auth bootstrap execution contract prep as
   docs/static-test only, with a dedicated future helper, prompt-only secret
   handling, remote-only non-secret evidence, fake/static tests, and no
   implementation
12. secret-sensitive workload-auth bootstrap implementation with static and
   fake validation only, no live bootstrap, prompt-only secret handling, no
   transcript capture, and no workload-auth check/reset/unseal/IM/support/CP or
   runtime identity bundling
13. Mac-side runtime identity summary evidence route over only the fixed public
   runtime identity helper summary script, with static and fake SSH/SCP
   validation only, no summary copy-back, no helper overrides, no
   workload-auth/reset/unseal/IM/support/CP bundling, no readiness claim, and no
   transcript capture
14. Mac-side ES service TLS status-only compatibility route over the dedicated
   fixed-scope collector, with protected remote status evidence and renewal held
   before contact
15. Mac-side ES governance TLS status-only compatibility route over the same
   collector's separate fixed execution-governance scope, distinct protected
   summary, and renewal held before contact
16. Mac-side operator healthcheck TLS status/renew route over only the fixed
   operator healthcheck TLS public/internal helper pair, with static and fake
   validation only, no summary copy-back, no helper overrides, no ES restart,
   no Vault/SPIRE/Nomad/IM/CP/runtime identity/workload-auth bundling, and no
   production readiness claim
17. later separate audit/live-validation and post-reset evidence slices before
   any live destructive execute-reset validation or post-reset authority claim

Sudo model:

- prefer one explicit interactive sudo validation followed by `sudo -n` where
  supported
- noninteractive default for staged wrappers that support it
- config/TLS staged wrapper is currently a sudo-model gap unless fixed

The facade is not IM automation or reconciliation, not CP authority, not Vault
production lifecycle, not ES token brokerage, and not deployment architecture.

The facade must not make IM a remote reconciler, CP a Vault/runtime recovery
authority, ES a Vault token broker, or Remote Alpha a production/general
deployment architecture.

The facade must not rename, replace, aggregate, or obscure existing
IM-consumed artifact filenames.

Any optional operator summary is non-secret evidence/projection only, not an
IM input in v1.

The `vault-workload-auth-bootstrap` execution surface is implemented only as
the P0q bounded Remote Alpha helper/facade route, with a separate bounded
summary-path preparation form. Live validation remains blocked/reopened for a
later audited slice. P0q does not implement root-token automation, ES token
brokerage, workload-auth success proof, live validation, or
production/deployment/reconciliation architecture.

### Historical P0c Staged-Helper Delegation Plan — Retired

This subsection is historical design context only. It does not authorize a
current route, helper execution, readiness claim, staging action, or evidence
refresh. The readiness staging route is now a fixed tombstone and must not
contact a host or produce evidence.

`Bounded slice rule`: P0c is design/static-test prep only. It does not
implement helper delegation, does not change `scripts/remote_alpha_operator.sh`
behavior beyond existing refusal coverage, and does not route to SSH, sudo,
Infrastructure Manager, Vault, Nomad, Docker, SPIRE, `systemctl`, support
bundle collection, reset/unseal flows, or ES helper execution.

The target selected in that historical plan was:

- proposed operator subcommand: `es-writable-state-readiness-check`
- exact helper to delegate later:
  `scripts/remote_alpha_stage_es_writable_state_readiness_check.sh`
- helper internal implementation:
  `scripts/internal/remote_alpha_stage_es_writable_state_readiness_check.sh`

The later route may pass only these helper flags:

- `--ssh-target <user@host>`
- `--mode <alpha-compat|future-non-root-required>`
- `--run-id <timestamp-or-id>`
- `--output-dir </path/to/output-dir>`
- `--readiness-output </path/to/es-writable-state-readiness.json>`
- `--helper-staging-record-output </path/to/es-writable-state-readiness-helper-staging-record.json>`
- `--provenance-output </path/to/es-writable-state-readiness-helper-staging-record.json>`
- `--interactive-sudo`
- `--keep-staging-on-failure`

The later route must forbid:

- `--apply`
- reset/unseal behavior
- Vault workload-auth bootstrap or workload-auth proof routing
- runtime-identity summary routing
- Vault service-user or ES service-user migration routing
- ES config/TLS apply routing
- ES binary deployment routing
- generic remote staging options
- arbitrary shell or command strings
- secret-like CLI arguments, environment values, logs, reports, summaries, or
  artifacts
- any new aggregate operator summary in the first delegation slice

The first delegation slice must stay check-only/non-mutating. It may rely on
the helper's existing temporary checker staging under
`/var/tmp/execution-substrate-remote-alpha/helper-staging/<run-id>/`, but the
operator facade itself must not introduce a generic remote staging framework.

`Current invariant`: root writes summaries, preflights, backups and staged
helpers into the shared artifact folder `/var/tmp/execution-substrate-remote-alpha`
by name, and `/var/tmp` is writable by every account, so another account could
create that folder first and plant links in it (whole-trunk red-team follow-up
N-1, 2026-11-24). Every helper that writes there, and every Mac-side route that
stages helpers there, first runs `remote_alpha_prepare_output_dir`
(`scripts/internal/remote_alpha_output_dir.sh`; helpers that are staged on
their own carry an identical copy, which a test keeps identical). It creates
missing folders one at a time without following links and refuses a symbolic
link anywhere on the path, a folder that belongs to an account other than root,
the user running the step or the user who ran sudo, a folder its group or
others can write unless root owns it and it is sticky (such as `/var/tmp`
itself), an artifact folder its group or others can write, and a path with a
`..` component (normalizing `link/..` away would check a folder other than the
one the write reaches). It reads owners and modes without needing read
permission on a folder, so a root-owned private folder still passes when the
SSH user checks it before sudo hands it over. The Mac-side
staging routes run that check through sudo before any other sudo step, so a
folder they create belongs to root, and they make their `/tmp` upload and
artifact folders fresh and private (`mkdir -m 0700` without `-p`, which fails
when a folder of that name already exists). The Vault reset reads the
workload-auth summary only from a folder that passes the same check.
The operator's Vault unseal, Vault reset (dry run and execute), workload-auth
bootstrap and operator healthcheck TLS routes stage their helpers in a folder
named `<route prefix>-<run id>` directly under `/tmp`, such as
`/tmp/execution-substrate-remote-alpha-vault-unseal-existing-<run id>`, made
with `mkdir -m 0700` and no `-p`. A folder or link someone planted at that name
makes staging fail, no parent another account could own sits between `/tmp`
and the staged helpers (the healthcheck route runs its helper through sudo),
and cleanup removes only a real folder the SSH user owns (red-team re-check 14
of PR #50, O14-1). The route stops at the first staging step that fails and
copies or runs nothing after it, and the run step runs a helper only from a
real `0700` folder the SSH user owns.
Default sudo behavior must remain the helper's noninteractive `sudo -n`
preflight and structured `sudo_unavailable` evidence. `--interactive-sudo`
may remain available only for a visible terminal when a bounded password
handoff is authorized.

The first delegation slice must preserve the exact existing
Infrastructure Manager-consumed local artifact filenames:

- `es-writable-state-readiness.json`
- `es-writable-state-readiness-helper-staging-record.json`

The route must not rename, replace, aggregate, or obscure those files. It must
not call Infrastructure Manager; the facade may continue to print the
Mac-side IM refresh and support-bundle commands only.

Expected tests for the later implementation slice:

- operator help/inventory documents the new check-only route without widening
  the facade classification
- the new subcommand delegates only to
  `scripts/remote_alpha_stage_es_writable_state_readiness_check.sh`
- the route allows only the flags listed above and rejects `--apply`, unknown
  flags, arbitrary command strings, and secret-like arguments before routing
- default route execution passes `--ssh-target`, optional `--mode`, output
  paths, and sudo mode through to the existing helper without changing helper
  artifact names
- the route preserves the helper's `sudo -n` default and structured
  `sudo_unavailable` behavior
- the route writes no aggregate operator summary and does not call
  Infrastructure Manager
- the existing staged-helper tests remain the source of truth for helper
  staging, provenance, JSON validation, and non-mutating evidence acceptance

This target is safer than the other staged candidates because it has no
`--apply` mode, writes only readiness/provenance evidence, stages only the
minimal checker helper tree, already defaults to noninteractive `sudo -n`, and
does not touch config/TLS, binaries, stable writable-state ownership,
long-lived service-user posture, Vault, runtime identity, reset/unseal, or
workload-auth bootstrap. The binary-deployment, writable-state ownership, and
service-user migration wrappers have check-only defaults but also expose
mutation-capable `--apply` paths. The config/TLS staged wrapper is already
called out above as a sudo-model gap unless fixed and also fronts a helper
whose host-local default is apply.

### Historical P0d Staged-Helper Delegation Implementation — Retired

This subsection is historical v1 implementation context only. The live route
described below is retired. Non-secret operator-facade argument shapes reach
the fixed two-line tombstone; secret-like shapes are rejected first by the
fixed one-line privacy prefilter. Direct compatibility wrappers still delegate
argument-agnostically to their fixed tombstones.

Historical bounded-slice record: P0d implemented exactly one Remote Alpha operator route:
`scripts/remote_alpha_operator.sh es-writable-state-readiness-check`.

The implemented route delegates only to:

- `scripts/remote_alpha_stage_es_writable_state_readiness_check.sh`

It does not source helper scripts, does not invoke `scripts/internal/*`, does
not construct helper paths from user input, and does not introduce generic
staging or generic helper routing.

The route requires:

- `--ssh-target <user@host>`

Host-local execution is intentionally not enabled through the operator facade in
P0d. That keeps this first delegation slice aligned with the existing staged
wrapper contract and avoids turning the facade into a local privileged helper
runner.

The route may pass only these helper flags:

- `--ssh-target <user@host>`
- `--mode <alpha-compat|future-non-root-required>`
- `--run-id <timestamp-or-id>`
- `--output-dir </path/to/output-dir>`
- `--readiness-output </path/to/es-writable-state-readiness.json>`
- `--helper-staging-record-output </path/to/es-writable-state-readiness-helper-staging-record.json>`
- `--provenance-output </path/to/es-writable-state-readiness-helper-staging-record.json>`
- `--interactive-sudo`
- `--keep-staging-on-failure`
- `--help`

The route rejects before helper execution:

- `--apply`
- `--dry-run`
- unknown flags
- unknown positional arguments
- duplicate route flags; the operator does not rely on helper last-one-wins
  parsing
- secret-like arguments, including root tokens, unseal keys, client tokens,
  Vault tokens, JWT-SVID payloads, API keys, TLS private keys, passwords, and
  secret payloads

The operator facade itself does not call `sudo`, `ssh`, `scp`, Vault, Nomad,
Docker, SPIRE, `systemctl`, Infrastructure Manager refresh, support-bundle
collection, reset/unseal flows, workload-auth bootstrap or checks,
runtime-identity summaries, service-user migration helpers, config/TLS helpers,
binary deployment helpers, or writable-state ownership helpers. SSH/SCP and the
helper's noninteractive `sudo -n` preflight remain inside the existing delegated
staged wrapper and only run when an operator intentionally invokes this route
with an explicit `--ssh-target`.

The implemented route preserves the exact existing Infrastructure
Manager-consumed local artifact filenames:

- `es-writable-state-readiness.json`
- `es-writable-state-readiness-helper-staging-record.json`

It does not rename, replace, aggregate, or obscure those files. It writes no
aggregate operator summary and does not call Infrastructure Manager; the facade
may continue to print the Mac-side IM refresh and support-bundle commands only.

### Historical P0f Readiness Session Workflow — Retired

This subsection is historical v1 context only. The readiness session no longer
stages, invokes, discovers, refreshes, or projects current readiness evidence.

Historical bounded-slice record: P0f implemented exactly one Remote Alpha operator
workflow command:
`scripts/remote_alpha_operator.sh readiness-session`.

This session is a bounded workflow consolidation over the already implemented
`es-writable-state-readiness-check` route. It is not a live validation slice by
itself, not a new authority source, not a new helper-dispatch framework, and
not an Infrastructure Manager runner.

The session requires:

- `--ssh-target <user@host>`

The session may accept only these flags:

- `--ssh-target <target>`
- `--mode <alpha-compat|future-non-root-required>`
- `--output-dir </path/to/output-dir>`
- `--run-id <timestamp-or-id>`
- `--interactive-sudo`
- `--keep-staging-on-failure`
- `--ssh-alias <alias>` for printed IM commands only
- `--im-profile-dir </path/to/profile-dir>` for printed IM commands only
- `--support-output-root </path/to/support-bundles>` for printed IM commands
  only
- `--help`

The session rejects before route execution:

- `--apply`
- `--dry-run`
- equals-form options
- unknown flags
- positional arguments
- missing flag values
- duplicate workflow flags
- secret-like arguments, including root tokens, unseal keys, client tokens,
  Vault tokens, JWT-SVID payloads, API keys, TLS private keys, passwords, and
  secret payloads

When `--output-dir` is omitted, the session must generate a fresh
run-specific directory under the repo-local `.out` tree, such as
`.out/remote-alpha-m75q-readiness-session-<UTC timestamp>`. When
`--output-dir` is supplied, the session must use that directory. In both cases
it must refuse to proceed if the selected directory already contains either
expected artifact:

- `es-writable-state-readiness.json`
- `es-writable-state-readiness-helper-staging-record.json`

The session must not treat pre-existing artifacts as fresh evidence.

After the readiness route returns success, the session verifies:

- both expected artifact filenames exist at the selected paths
- both artifacts pass a secret-like content scan before any JSON fields are
  read
- the readiness artifact schema is
  `execution-substrate.remote-alpha.es-writable-state-readiness.v1`
- the staging record schema is
  `execution-substrate.remote-alpha.es-writable-state-readiness-stage-provenance.v1`
- readiness `operation_mode` is `check_only`
- readiness `non_mutating` is `true`
- readiness `checker_mode` matches the requested mode
- the staging record indicates `checker_ran=true`

The session may print only non-secret metadata: artifact paths, byte counts,
SHA-256 digests, schema names, overall classification, blocker/warning counts,
operation/checker mode, and sudo/checker status fields. It must not print full
JSON contents and must not write an operator summary file.

At the end, the session may print the Mac-side Infrastructure Manager live
refresh and support-bundle commands as separate follow-up actions. Those
printed commands remain IM evidence/provenance/diagnostics actions only; the
session does not execute them, and they are not authority.

P0f does not add Vault reset/unseal, Vault workload-auth, runtime identity,
service-user migration, config/TLS, binary deployment, writable-state
ownership, generic remote staging, arbitrary shell passthrough, live IM
execution, CP proof, support-bundle collection, or Remote Alpha deployment
architecture.

### Historical P0g Evidence Ingestion — Superseded and Non-Authoritative

This entire subsection is design history only. It grants no current
evidence-check flag, parser, schema interpretation, discovery, aggregation, or
projection behavior. The former defenses remain useful rationale for any separately
governed future local-file reader, but no such replacement is selected here.

`Bounded slice rule`: P0g implements one safe/local Remote Alpha operator
workflow command:
`scripts/remote_alpha_operator.sh recovery-session`.

This session is a recovery sequencing skeleton and local evidence-check only. It
is not a live validation slice, not a new authority source, not a helper-dispatch
framework, not an Infrastructure Manager runner, not Vault token brokerage, and
not Remote Alpha deployment/provisioning/reconciliation architecture.

The supported modes are:

- `--help`
- `--plan`
- `--inventory`
- `--next-steps`
- `--evidence-check`

Calling `recovery-session` with no mode prints the plan/help and exits zero. It
must not run live tools.

The session may accept only these shared flags:

- `--help`
- `--plan`
- `--inventory`
- `--next-steps`
- `--evidence-check`
- `--ssh-alias <alias>` for printed IM commands only
- `--im-profile-dir </path/to/profile-dir>` for printed IM commands only
- `--support-output-root </path/to/support-bundles>` for printed IM commands
  only

The session may accept these evidence path flags only with `--evidence-check`:

- `--vault-workload-auth-summary <path>`
- `--runtime-identity-summary <path>`
- `--vault-service-user-summary <path>`

The retired `--readiness-summary` and `--staging-record` spellings are handled
as explicit stale inputs. Each receives one fixed non-echoing refusal before
the supplied value is inspected or any file is opened.

The session rejects:

- `--ssh-target`
- `--interactive-sudo`
- `--apply`
- `--dry-run`
- `--execute-reset`
- `--unseal-only`
- `--post-unseal-check`
- `--governed-smoke-command`
- arbitrary command strings
- helper path overrides
- unknown flags
- positional arguments
- duplicate operational flags
- equals-form options
- secret-like arguments, including root tokens, unseal keys, client tokens,
  Vault tokens, JWT-SVID payloads, API keys, TLS private keys, passwords, and
  secret payloads

`--plan` prints the bounded recovery sequence only:

- inventory/status is safe/planned
- unseal-existing is a future explicit secret-sensitive mode
- disposable reset dry-run planning is implemented later in P0k as an explicit
  Mac-side dry-run submode
- disposable reset execute-reset remains a future destructive exact-phrase mode
- workload-auth check execution is a future audited live check
- runtime identity summary generation is a future audited evidence route
- Vault service-user check/apply remains separate
- IM refresh and support-bundle commands are separate IM
  evidence/provenance/diagnostics actions and may be printed only

`--inventory` prints static helper inventory only. It may list the reset helper,
workload-auth check helper, runtime identity helper summary, Vault service-user
migration/check helper, and readiness session, with classifications such as
safe/local, check-only, secret-sensitive, destructive, future, and
blocked/reopened. It must not inspect live host state and must not run any
helper.

`--next-steps` prints command text only. It identifies `readiness-session` as
retired and may print the Mac-side Infrastructure Manager refresh and
support-bundle command texts. Those printed IM commands remain separate
IM-owned evidence/provenance actions, not ES execution and not authority.

`--evidence-check` is local-only and current-only. If no evidence path flags are
supplied, it prints a non-error message that no evidence paths were supplied.
For each supplied current path, it requires a bounded no-follow regular file,
computes byte count and SHA-256, scans for secret-like content before JSON
parsing, and uses a strict duplicate-aware decoder that rejects non-finite
numbers and requires an exact scalar schema identifier.
The local Python runtime must expose `O_NOFOLLOW`; capability absence fails
closed rather than substituting zero. The reader performs `lstat` before open,
opens no-follow, validates the descriptor, reads within the fixed bound,
revalidates the descriptor, and then `lstat`s the visible path again to require
that it still names the same regular object with the same size. Decoded-key
privacy inspection uses an explicit bounded stack rather than recursive calls.
Every selected input is validated completely and projected into a private
buffer before the complete output is published, so a later failure produces no
partial banner or earlier projection. It never prints the supplied path. The
three selected current schemas use explicit safe-field allowlists. It must not
print full JSON, create a session summary file, write `.out`, run helpers, run
IM, or treat evidence as authority. Symlink, nonregular, oversized, malformed,
duplicate-member, non-finite, secret-like, non-scalar-schema, and unknown-schema
inputs fail closed without file contents or supplied paths.

P0g does not add Vault reset/unseal execution, Vault workload-auth check
execution, runtime identity summary generation, Vault service-user check/apply
execution, config/TLS, binary deployment, writable-state ownership, generic
remote staging, arbitrary shell passthrough, live IM execution, CP proof,
support-bundle collection, or Remote Alpha deployment architecture.

### P0h Historical-v1 Evidence Interpretation — Retired

`Temporary compatibility edge`: P0h's former local historical-v1 display is
retired. Archived readiness, readiness-staging, and ES service-user migration
v1 fixture and artifact bytes remain historical evidence only, but no live
operator route parses, validates, or projects those schemas. The former
`--readiness-summary` and `--staging-record` flags are absent from current help
and ordinary dispatch and receive a fixed non-echoing stale-input refusal
before file access. `--evidence-dir` does not discover their former filenames.

The unrelated producer schemas remained separately bounded at the time of this
historical design, and their owner-local producer contracts remain documented;
they no longer have operator-facade interpretation:

- `execution-substrate.remote-alpha.vault-workload-auth-summary.v1`
- `execution-substrate.remote-runtime-identity-helper-summary.v1alpha1`
- `execution-substrate.remote-alpha.vault-service-user-migration-summary.v1`

The former facade interpreted those schemas through explicit safe-field
allowlists. That parser and those projections are now absent.

Missing no-follow capability, FIFO, socket, directory, symlink, oversized,
removed/replaced/unstable path, malformed, secret-like, and unknown-schema
inputs fail closed without printing file contents or supplied paths.

The former local-only evidence-directory mode discovered four direct filenames
under a supplied directory. This list is superseded history, not current
discovery authority:

- `vault-workload-auth-summary.json`
- `runtime-identity-helper-summary.json`
- `vault-service-user-migration-check-only.json`
- `vault-service-user-migration-apply-summary.json`

The historical directory mode was non-recursive and read-only. The current
facade does not accept that control and performs no artifact discovery.

The historical interpretation was evidence/projection/diagnostics only. It was
not IM authority, CP recovery authority, ES Vault token brokerage, Vault
production lifecycle, or Remote Alpha deployment/provisioning/reconciliation
architecture. The historical bytes grant no readiness, migration, rollback,
cleanup, reclamation, scheduler, or mutation authority.

### P0i Host-Local Vault Unseal Existing Recovery Session

`Bounded slice rule`: P0i adds exactly one secret-sensitive
`recovery-session` route:
`scripts/remote_alpha_operator.sh recovery-session vault-unseal-existing
--host-local`.

This route is an explicit host-local operator mode. It must be run on the Remote
Alpha host where Vault is installed and reachable, and it must require
`--host-local` before delegation. The facade does not detect the host, does not
use SSH or remote staging, and does not provide a Mac-side path for unseal.

The route may delegate only to the public helper:

- `scripts/remote_alpha_reset_disposable_vault.sh --unseal-only`

The helper path is fixed relative to the operator script. The route must not
source helper scripts, call `scripts/internal/*`, accept helper path overrides,
construct helper paths from user input, or introduce generic helper dispatch.

P0i preserves the explicit operator prompt model:

- the human remains the operator
- the operator enters any unseal key directly into the visible delegated
  helper/Vault CLI terminal prompt
- Codex and the facade must not receive, type, read, log, relay, persist,
  summarize, or accept unseal keys, root tokens, Vault tokens, API keys,
  passwords, private keys, JWT-SVIDs, or secret payloads
- secret material must never be passed through CLI arguments, environment files,
  logs, `.out`, reports, support bundles, retained bundles, helper summaries,
  readiness outputs, printed commands, or Codex output

Allowed flags for this route are:

- `--help`
- `--host-local`

The route must reject:

- `--ssh-target`
- `--execute-reset`
- `--post-unseal-check`
- `--apply`
- `--dry-run`
- `--interactive-sudo`
- `--governed-smoke-command`
- arbitrary command strings
- helper path overrides
- unknown flags
- duplicate flags
- positional arguments beyond the submode
- equals-form options
- secret-like arguments, including root tokens, unseal keys, client tokens,
  Vault tokens, JWT-SVID payloads, API keys, TLS private keys, passwords, and
  secret payloads

P0i is secret-sensitive but non-destructive. It is not destructive reset, not
workload-auth bootstrap or check, not runtime identity summary generation, not
Vault service-user execution, not Infrastructure Manager refresh or
support-bundle collection, not CP proof, and not default noninteractive
readiness validation. It must not write logs, `.out`, transcripts, reports,
operator summaries, support bundles, or retained bundles, and it must not wrap
the delegated helper in transcript capture.

The route remains evidence/projection/diagnostics workflow glue only. It is not
ES Vault token brokerage, IM authority or reconciliation, CP recovery authority,
Vault production lifecycle, and not Remote Alpha
deployment/provisioning/reconciliation architecture.

### P0j Mac-Side Vault Unseal Existing Recovery Session

`Bounded slice rule`: P0j extends only the existing
`recovery-session vault-unseal-existing` surface with one Mac-side interactive
TTY topology:
`scripts/remote_alpha_operator.sh recovery-session vault-unseal-existing
--ssh-target <target> --interactive-tty`.

The P0i host-local route remains available:

- `scripts/remote_alpha_operator.sh recovery-session vault-unseal-existing
  --host-local`

The Mac-side route exists because the operator normally works from the
Mac/operator workstation and the Linux Remote Alpha host does not necessarily
have `scripts/remote_alpha_operator.sh`. The Mac-side route keeps one
repo-supported ES operator facade while staging only the approved helper to the
remote host.

Topology rules:

- exactly one topology is required: `--host-local` or `--ssh-target <target>
  --interactive-tty`
- `--host-local` and `--ssh-target` together must fail
- `--interactive-tty` without `--ssh-target` must fail
- `--ssh-target` without `--interactive-tty` must fail
- bare `vault-unseal-existing` execution must fail
- the `--ssh-target` value must be a single SSH target, not an SSH option or
  shell command
- before Mac-side staging or SSH, local stdin and stdout must both be visible
  terminals

Allowed flags for `vault-unseal-existing` are:

- `--help`
- `--host-local`
- `--ssh-target <target>`
- `--interactive-tty`

The route must reject:

- `--execute-reset`
- `--post-unseal-check`
- `--unseal-only`
- `--apply`
- `--dry-run`
- `--interactive-sudo`
- `--governed-smoke-command`
- `--keep-staging-on-failure`
- arbitrary command strings
- helper path overrides
- unknown flags
- duplicate flags
- positional arguments beyond the submode
- equals-form options
- secret-like arguments, including root tokens, unseal keys, client tokens,
  Vault tokens, JWT-SVID payloads, API keys, TLS private keys, passwords, and
  secret payloads

Mac-side staging behavior:

- stage only `scripts/remote_alpha_reset_disposable_vault.sh`
- do not stage `scripts/remote_alpha_operator.sh`
- do not stage a bundle
- do not source helper scripts
- do not call `scripts/internal/*`
- do not construct helper paths from user input
- do not introduce generic helper dispatch
- use a route-specific remote scratch path
- do not offer `--keep-staging-on-failure`, because the staged helper contains
  destructive reset code even though this route invokes only `--unseal-only`

Remote invocation behavior:

- allocate an interactive SSH TTY only for the explicit Mac-side route
- invoke the staged helper only as
  `remote_alpha_reset_disposable_vault.sh --unseal-only`
- never pass `--execute-reset`, `--post-unseal-check`, workload-auth flags,
  Infrastructure Manager commands, helper path overrides, or arbitrary commands
- do not capture stdout or stderr to files
- do not use `tee`
- do not run `script`
- do not create transcripts or logs

Cleanup and evidence behavior:

- cleanup of the staged helper/root must be attempted by default after the
  remote command returns, where safe
- the route writes no `.out`
- the route writes no operator summary
- the route writes no support bundle
- the route writes no report
- the route writes no generated JSON
- process exit plus operator-visible terminal output are the only route result
  surfaces in this slice
- post-unseal evidence checks, Infrastructure Manager refresh, support-bundle
  collection, and workload-auth checks remain separate follow-up actions and
  are not executed here

P0j preserves the explicit operator prompt and secret model:

- the human remains the operator
- the operator enters any unseal key directly into the visible SSH/helper/Vault
  CLI terminal prompt
- Codex and the facade must not receive, type, read, parse, log, relay,
  persist, summarize, or accept unseal keys, root tokens, Vault tokens, API
  keys, passwords, private keys, JWT-SVIDs, or secret payloads
- secret material must never be passed through CLI arguments, environment files,
  logs, `.out`, reports, support bundles, retained bundles, helper summaries,
  readiness outputs, printed commands, or Codex output

P0j is secret-sensitive but non-destructive. It is not destructive reset, not
workload-auth bootstrap or check, not runtime identity summary generation, not
Vault service-user execution, not Infrastructure Manager refresh or
support-bundle collection, not CP proof, and not default noninteractive
readiness validation. It is not ES Vault token brokerage, IM authority or
reconciliation, CP recovery authority, Vault production lifecycle, and not
Remote Alpha deployment/provisioning/reconciliation architecture.

### P0k Mac-Side Disposable Vault Reset Dry-Run Recovery Session

`Bounded slice rule`: P0k adds exactly one Mac-side dry-run planning route:
`scripts/remote_alpha_operator.sh recovery-session vault-reset-disposable
--ssh-target <target> --dry-run`.

This route helps the operator inspect the disposable reset plan from the
Mac/operator workstation without performing the reset. It is an ES Remote Alpha
operator facade/workflow surface, not Vault lifecycle automation and not a new
authority source.

Topology rules:

- Mac-side only for this slice
- `--ssh-target <target>` is required
- `--dry-run` is required
- `--interactive-tty` is not required for dry-run and is rejected
- `--host-local` is not accepted for this route
- the `--ssh-target` value must be a single SSH target, not an SSH option or
  shell command
- bare `vault-reset-disposable` execution must fail

Allowed flags for `vault-reset-disposable` are:

- `--help`
- `--ssh-target <target>`
- `--dry-run`

The route must reject:

- `--execute-reset`
- `--unseal-only`
- `--post-unseal-check`
- `--host-local`
- `--interactive-tty`
- `--interactive-sudo`
- `--apply`
- `--governed-smoke-command`
- `--keep-staging-on-failure`
- workload-auth flags
- Infrastructure Manager commands
- arbitrary command strings
- helper path overrides
- unknown flags
- duplicate flags
- positional arguments beyond the submode
- equals-form options
- secret-like arguments, including root tokens, unseal keys, client tokens,
  Vault tokens, JWT-SVID payloads, API keys, TLS private keys, passwords, and
  secret payloads

Mac-side staging behavior:

- stage only `scripts/remote_alpha_reset_disposable_vault.sh`
- do not stage `scripts/remote_alpha_operator.sh`
- do not stage a bundle
- do not source helper scripts
- do not call `scripts/internal/*`
- do not construct helper paths from user input
- do not introduce generic helper dispatch
- use a route-specific remote scratch path
- do not offer `--keep-staging-on-failure`, because the staged helper contains
  destructive reset code even though this route invokes only `--dry-run`

Remote invocation behavior:

- invoke the staged helper only as
  `remote_alpha_reset_disposable_vault.sh --dry-run`
- the helper supports `--dry-run`, so the operator facade passes it explicitly
- never pass `--execute-reset`, `--unseal-only`, `--post-unseal-check`,
  workload-auth flags, Infrastructure Manager commands, helper path overrides,
  or arbitrary commands
- do not allocate an interactive SSH TTY for dry-run
- do not capture stdout or stderr to files
- do not use `tee`
- do not run `script`
- do not create transcripts or logs

Cleanup and evidence behavior:

- cleanup of the staged helper/root must be attempted by default after the
  remote command returns, where safe
- the route writes no `.out`
- the route writes no operator summary
- the route writes no support bundle
- the route writes no report
- the route writes no generated JSON
- artifacts and outputs remain evidence/projection/diagnostics only, never
  authority

Dry-run non-destructive posture:

- the route does not stop Vault
- the route does not move raft storage
- the route does not run `vault operator init`
- the route does not unseal Vault
- the route does not run post-unseal checks
- the route does not run workload-auth checks
- the route does not run Infrastructure Manager refresh
- the route does not collect support bundles
- the route does not run CP proof or default noninteractive readiness validation

Destructive `--execute-reset` remains a future explicit destructive mode with
the exact confirmation phrase `RESET DISPOSABLE REMOTE ALPHA VAULT`. P0k is not
ES Vault token brokerage, IM authority or reconciliation, CP recovery authority,
Vault production lifecycle, and not Remote Alpha
deployment/provisioning/reconciliation architecture.

### P0l Mac-Side Disposable Vault Reset Execute-Reset Contract Prep

`Bounded slice rule`: P0l was design/static-test prep only. It defined the
destructive disposable reset contract before implementation; it did not
implement `--execute-reset`, did not add a behavior route, and did not run live
SSH, sudo, Vault, reset, unseal, Infrastructure Manager refresh, support-bundle
collection, CP proof, workload-auth checks, or runtime identity generation. At
P0l, execute-reset remained future until later separate implementation, audit,
and live-validation slices.

The already validated P0k dry-run route was the prerequisite for this contract
and remains the prerequisite/planning route for P0m. The validated prerequisite
command shape was:

- `scripts/remote_alpha_operator.sh recovery-session vault-reset-disposable
  --ssh-target host_to_remote_linux_m75q --dry-run`

That validation proved non-destructive staging, helper invocation, and
cleanup-attempt behavior for the reset planning path only. It did not prove or
enable destructive reset execution.

Contract command shape:

- `scripts/remote_alpha_operator.sh recovery-session vault-reset-disposable
  --ssh-target <target> --execute-reset --interactive-tty`

Topology rules:

- Mac-side only for this operator-facade route
- `--ssh-target <target>` is required
- `--execute-reset` is required for the destructive route
- `--interactive-tty` is required for `--execute-reset`
- `--dry-run` and `--execute-reset` are mutually exclusive
- `--host-local` is not accepted for this operator-facade route in P0l
- bare `vault-reset-disposable` execution must fail
- the `--ssh-target` value must be a single SSH target, not an SSH option or
  shell command
- before staging or SSH, local stdin and stdout must both be visible terminals

Allowed flags for the P0l `vault-reset-disposable --execute-reset` contract are:

- `--help`
- `--ssh-target <target>`
- `--execute-reset`
- `--interactive-tty`

The P0l contract route must reject:

- `--dry-run`
- `--unseal-only`
- `--post-unseal-check`
- `--host-local`
- `--interactive-sudo`
- `--apply`
- `--governed-smoke-command`
- `--keep-staging-on-failure`
- workload-auth flags
- Infrastructure Manager commands
- support-bundle commands
- CP proof or governed-smoke commands
- runtime identity summary flags
- helper path overrides
- preinstalled remote bundle assumptions
- arbitrary command strings
- unknown flags
- duplicate flags
- positional arguments beyond the submode
- equals-form options
- secret-like arguments, including root tokens, unseal keys, client tokens,
  Vault tokens, JWT-SVID payloads, API keys, TLS private keys, private keys,
  passwords, and secret payloads

Confirmation behavior:

- the exact confirmation phrase remains
  `RESET DISPOSABLE REMOTE ALPHA VAULT`
- the phrase must be typed by the human operator in the visible remote
  helper/Vault terminal
- the phrase must not be accepted via CLI arguments, environment variables,
  environment files, local files, remote files, helper summaries, readiness
  outputs, `.out`, logs, reports, support bundles, retained bundles, CP
  artifacts, or Codex output
- the phrase must not be logged, summarized, captured, parsed, replayed, or
  relayed by the operator facade
- exact phrase mismatch is a stop condition and must leave no route-level
  attempt to continue reset execution

Secret handling:

- root tokens, unseal keys, client tokens, Vault tokens, API keys, private keys,
  passwords, JWT-SVID payloads, and secret payloads must not be accepted as
  arguments, environment values, environment files, local files, remote files,
  logs, artifacts, or Codex output
- any Vault init output, root token, unseal key, or Vault unseal material is
  handled only by the human operator in the visible remote helper/Vault terminal
- the operator route must not tee, run `script`, record, capture, parse, or
  summarize terminal transcripts
- the operator facade must not receive, type, read, log, relay, persist,
  summarize, or accept secret material

Mac-side staging behavior:

- stage only `scripts/remote_alpha_reset_disposable_vault.sh`
- do not stage `scripts/remote_alpha_operator.sh`
- do not stage a bundle
- do not source helper scripts
- do not call `scripts/internal/*`
- do not construct helper paths from user input
- do not introduce generic helper dispatch
- do not require a preinstalled remote bundle
- use a route-specific remote scratch path
- do not offer `--keep-staging-on-failure`, because the staged helper contains
  destructive reset capabilities

Remote invocation behavior:

- allocate an interactive SSH TTY only for this explicit destructive route
- invoke the staged helper only as
  `remote_alpha_reset_disposable_vault.sh --execute-reset`
- never pass `--dry-run`, `--unseal-only`, `--post-unseal-check`,
  workload-auth flags, Infrastructure Manager commands, support-bundle
  commands, CP proof commands, runtime identity flags, helper path overrides,
  or arbitrary commands
- never include `--post-unseal-check` in the first destructive slice
- never combine reset with workload-auth check, runtime identity summary,
  Infrastructure Manager refresh, support-bundle collection, CP proof, governed
  smoke, or default noninteractive readiness validation
- do not capture stdout or stderr to files
- do not use `tee`
- do not run `script`
- do not create transcripts or logs

Cleanup and evidence behavior:

- cleanup of the staged reset-capable helper/root must be attempted by default
  after the remote command returns, where safe
- failure to clean up the staged reset-capable helper is a route failure and a
  stop condition for claiming completion
- no `.out` summary from the ES operator route
- no operator summary file
- no support bundle
- no report
- no generated JSON
- no retained bundle
- no CP artifact
- no Infrastructure Manager execution
- no transcript capture
- process exit and operator-visible helper output are the only route result
  surfaces for this destructive route
- post-reset evidence checks are separate later steps
- evidence/projection output is non-authoritative and must not become IM, CP,
  Vault, or ES runtime authority

Stop conditions for the contract route:

- no visible local TTY
- SSH host-auth prompt or unknown-host authenticity prompt
- any request to pass secrets as CLI args, environment values, environment
  files, local files, remote files, logs, artifacts, or Codex output
- reset helper broad raft path guard triggers
- exact phrase mismatch
- request to run post-unseal check, workload-auth check, Infrastructure Manager
  refresh, support-bundle collection, CP proof, governed smoke, runtime identity
  summary, or default noninteractive readiness validation in the same command
- failure to clean up the staged reset-capable helper

The contract remains bounded ES Remote Alpha proof/support workflow glue only.
The human remains the operator. The script minimizes manual stitching, but does
not eliminate explicit operator prompts. It is not Vault production lifecycle
automation, not ES Vault token brokerage, not IM authority or reconciliation,
not CP recovery authority, not Nomad/SPIRE boundary redesign, not governed
execution proof, and not Remote Alpha production, deployment, provisioning, or
reconciliation architecture.

### P0m Mac-Side Disposable Vault Reset Execute-Reset Recovery Session

`Bounded slice rule`: P0m implements exactly the P0l Mac-side destructive
disposable Vault reset contract as an explicit operator route:

- `scripts/remote_alpha_operator.sh recovery-session vault-reset-disposable
  --ssh-target <target> --execute-reset --interactive-tty`

P0m is implementation/self-audit with static and fake SSH/SCP validation only.
It does not run live SSH, sudo, Vault, reset, unseal, execute-reset,
Infrastructure Manager refresh, support-bundle collection, CP proof,
workload-auth live checks, runtime identity generation, or network-dependent
integration tests. The already validated P0k dry-run route remains the
prerequisite/planning route. Live execute-reset must be run only when the human
operator intentionally wants to reset disposable Remote Alpha Vault state.

Topology and mode rules:

- Mac-side only for this operator-facade route
- `--ssh-target <target>` is required
- `--execute-reset` requires `--interactive-tty`
- local stdin and stdout must both be visible terminals before staging or SSH
- `--dry-run` and `--execute-reset` are mutually exclusive
- `--dry-run` remains the non-destructive prerequisite/planning route and does
  not use `--interactive-tty`
- `--host-local` is not accepted for execute-reset through the operator facade
- bare `vault-reset-disposable` execution must fail
- the `--ssh-target` value must be a single SSH target, not an SSH option or
  shell command

Allowed flags for `vault-reset-disposable` in P0m are:

- `--help`
- `--ssh-target <target>`
- `--dry-run`
- `--execute-reset`
- `--interactive-tty`

P0m must reject:

- `--execute-reset` without `--ssh-target`
- `--execute-reset` without `--interactive-tty`
- `--execute-reset` combined with `--dry-run`
- `--execute-reset` combined with `--post-unseal-check`
- `--execute-reset` combined with `--unseal-only`
- `--execute-reset` combined with `--host-local`
- `--interactive-sudo`
- `--apply`
- `--governed-smoke-command`
- `--keep-staging-on-failure`
- workload-auth flags
- Infrastructure Manager commands
- support-bundle commands
- CP proof or governed-smoke commands
- runtime identity summary flags
- helper path overrides
- preinstalled remote bundle assumptions
- arbitrary command strings
- unknown flags
- duplicate flags
- positional arguments beyond the submode
- equals-form options
- secret-like arguments, including root tokens, unseal keys, client tokens,
  Vault tokens, JWT-SVID payloads, API keys, TLS private keys, private keys,
  passwords, and secret payloads

Prompt and secret model:

- the exact confirmation phrase remains
  `RESET DISPOSABLE REMOTE ALPHA VAULT`
- the phrase is typed only by the human operator in the visible remote
  helper/Vault terminal
- the phrase must not be accepted through CLI arguments, environment variables,
  environment files, local files, remote files, helper summaries, readiness
  outputs, `.out`, logs, reports, support bundles, retained bundles, CP
  artifacts, or Codex output
- the phrase must not be logged, summarized, captured, parsed, replayed,
  relayed, printed, or persisted by the operator facade
- root tokens, unseal keys, client tokens, Vault tokens, API keys, private
  keys, passwords, JWT-SVID payloads, Vault init output, and secret payloads
  must not be accepted as arguments, environment values, environment files,
  local files, remote files, logs, artifacts, or Codex output
- any Vault init output, root token, unseal key, or Vault unseal material is
  handled only by the human operator in the visible remote helper/Vault terminal
- the operator route must not tee, run `script`, record, capture, parse, or
  summarize terminal transcripts

Mac-side staging behavior:

- stage only `scripts/remote_alpha_reset_disposable_vault.sh`
- do not stage `scripts/remote_alpha_operator.sh`
- do not stage a bundle
- do not source helper scripts
- do not call `scripts/internal/*`
- do not construct helper paths from user input
- do not introduce generic helper dispatch
- do not require a preinstalled remote bundle
- use a fixed helper path resolved from `BASH_SOURCE[0]`
- use a route-specific remote scratch path
- do not offer `--keep-staging-on-failure`, because the staged helper contains
  destructive reset capabilities

Remote invocation behavior:

- allocate an interactive SSH TTY with `ssh -tt`
- invoke the staged helper only as
  `remote_alpha_reset_disposable_vault.sh --execute-reset`
- never pass `--dry-run`, `--unseal-only`, `--post-unseal-check`,
  workload-auth flags, Infrastructure Manager commands, support-bundle
  commands, CP proof commands, runtime identity flags, helper path overrides,
  or arbitrary commands
- never include `--post-unseal-check` in this destructive slice
- never combine reset with workload-auth check, runtime identity summary,
  Infrastructure Manager refresh, support-bundle collection, CP proof, governed
  smoke, or default noninteractive readiness validation
- do not capture stdout or stderr to files
- do not use `tee`
- do not run `script`
- do not create transcripts or logs

Cleanup and evidence behavior:

- cleanup of the staged reset-capable helper/root must be attempted by default
  after the remote command returns, where safe
- failure to clean up the staged reset-capable helper is a route failure and a
  stop condition for claiming completion
- no `.out` summary from the ES operator route
- no operator summary file
- no support bundle
- no report
- no generated JSON
- no retained bundle
- no CP artifact
- no Infrastructure Manager execution
- no transcript capture
- process exit and operator-visible helper output are the only route result
  surfaces
- post-reset evidence checks are separate later steps
- evidence/projection output is non-authoritative and must not become IM, CP,
  Vault, or ES runtime authority

Stop conditions for P0m:

- no visible local TTY
- SSH host-auth prompt or unknown-host authenticity prompt
- any request to pass secrets as CLI args, environment values, environment
  files, local files, remote files, logs, artifacts, or Codex output
- reset helper broad raft path guard triggers
- the raft path is a symbolic link or does not belong to the Vault service user
- a process still runs as the Vault service user after the unit stops; the
  helper moves nothing and Vault stays stopped (whole-trunk red-team RT-2,
  2026-11-24)
- a directory on the raft path is a symbolic link when the helper moves the
  raft directory, or the raft directory is no longer the Vault service user's;
  the helper reaches the raft directory's parent from `/` without following a
  link, moves the old directory and creates the new one inside that parent,
  and hands the new one over through its own descriptor, so a link the Vault
  account plants anywhere on the path cannot point root at another directory
  (audit 03 of PR #49, 2026-11-24)
- exact phrase mismatch
- request to run post-unseal check, workload-auth check, Infrastructure Manager
  refresh, support-bundle collection, CP proof, governed smoke, runtime identity
  summary, or default noninteractive readiness validation in the same command
- failure to clean up the staged reset-capable helper

P0m remains bounded ES Remote Alpha proof/support workflow glue only. The human
remains the operator. The script minimizes manual stitching, but does not
eliminate explicit operator prompts. It is not Vault production lifecycle
automation, not ES Vault token brokerage, not IM authority or reconciliation,
not CP recovery authority, not Nomad/SPIRE boundary redesign, not governed
execution proof, and not Remote Alpha production, deployment, provisioning, or
reconciliation architecture.

### Historical P0n Mac-Side Vault Workload-Auth Check — Superseded and Non-Authoritative

This entire subsection records superseded compatibility design. It grants no
current operator route, alias, helper staging, artifact ingestion, discovery,
aggregation, projection, or Tranche B prerequisite. The direct producer
contract described later remains independent of this history.

Historical bounded-slice record: P0n implemented one Mac-side post-reset
workload-auth evidence route:

- `scripts/remote_alpha_operator.sh recovery-session vault-workload-auth-check
  --ssh-target <target> --interactive-tty`

P0n is implementation/self-audit with static and fake SSH/SCP validation only.
It does not run live SSH, sudo, Vault, workload-auth checks, reset, unseal,
Infrastructure Manager refresh, support-bundle collection, CP proof, runtime
identity generation, or network-dependent integration tests during validation.
The route is separate from reset/unseal. It is not workload-auth bootstrap, not
ES token brokerage, not Vault production lifecycle automation, not IM
reconciliation, not CP recovery authority, and not Remote Alpha deployment,
provisioning, or reconciliation architecture.

Topology rules:

- Mac-side only for this operator-facade route
- `--ssh-target <target>` is required
- `--interactive-tty` is required
- local stdin and stdout must both be visible terminals before staging or SSH
- `--host-local` is not accepted for this Mac-side route
- bare `vault-workload-auth-check` execution must fail
- the `--ssh-target` value must be a single SSH target, not an SSH option or
  shell command

Allowed flags for `vault-workload-auth-check` in P0n are:

- `--help`
- `--ssh-target <target>`
- `--interactive-tty`

P0n must reject:

- missing `--ssh-target`
- missing `--interactive-tty`
- `--host-local`
- `--dry-run`
- `--execute-reset`
- `--unseal-only`
- `--post-unseal-check`
- `--apply`
- `--interactive-sudo`
- `--governed-smoke-command`
- workload-auth helper override flags
- Vault address, role, audience, path, or proof-path overrides
- SPIFFE ID overrides
- config path overrides
- summary path overrides
- container probe image overrides
- SPIRE socket overrides
- Infrastructure Manager commands
- support-bundle commands
- CP proof or governed-smoke commands
- runtime identity summary flags
- helper path overrides
- preinstalled remote bundle assumptions
- arbitrary command strings
- unknown flags
- duplicate flags
- positional arguments beyond the submode
- equals-form options
- secret-like arguments, including root tokens, unseal keys, client tokens,
  Vault tokens, JWT-SVID payloads, API keys, TLS private keys, private keys,
  passwords, proof secret material, and secret payloads

Secret model:

- the route must not accept, parse, print, log, relay, persist, summarize, or
  copy JWT-SVIDs, Vault client tokens, proof secret payloads, root tokens,
  unseal keys, API keys, private keys, passwords, or secret payloads
- helper summary redaction remains owned by the existing workload-auth helper
- when the helper reaches Vault JWT login and `auth_smoke.vault_login=fail`,
  it may add only safe failure triage fields to the existing v1 summary:
  `auth_smoke.vault_login_failure_phase`,
  `auth_smoke.vault_login_failure_class`,
  `auth_smoke.vault_login_http_status`,
  `auth_smoke.vault_login_error_count`,
  `auth_smoke.vault_login_error_class`, and
  `auth_smoke.vault_login_raw_error_recorded`, with
  `auth_smoke.vault_login_raw_error_recorded=false`
- login failure classes are bounded labels only:
  `auth_mount_missing_or_unreachable`, `role_missing_or_rejected`,
  `invalid_jwt`, `invalid_audience`, `invalid_subject`,
  `invalid_issuer_or_validation_key`, `permission_denied`,
  `vault_api_error`, `invalid_response`, `tls_or_connectivity_error`, and
  `unknown`
- the helper must not print or persist the raw Vault login response body, raw
  HTTP headers, Authorization header, full Vault login JSON, stack traces,
  JWT-SVID payload, Vault client token, root token, unseal key, proof secret
  value, API key, or private key while producing those labels
- the operator facade must not print full summary JSON
- the operator facade must not tee, run `script`, record, capture, parse, or
  summarize terminal transcripts

Mac-side staging behavior:

- stage only `scripts/remote_alpha_vault_workload_auth_check.sh`
- stage only
  `scripts/internal/remote_alpha_vault_workload_auth_check.sh` as the matching
  internal helper
- preserve the remote `scripts/` and `scripts/internal/` relative layout so the
  public wrapper can source the internal helper
- do not stage `scripts/remote_alpha_operator.sh`
- do not stage reset/unseal helpers
- do not stage runtime identity helpers
- do not stage service-user helpers
- do not stage config/TLS helpers
- do not stage binary deployment helpers
- do not stage bundles or unrelated helpers
- do not source helper scripts from the operator facade
- do not construct helper paths from user input
- do not introduce generic helper dispatch
- do not require a preinstalled remote bundle
- use a fixed helper path resolved from `BASH_SOURCE[0]`
- use a route-specific remote scratch path
- do not offer `--keep-staging-on-failure`

Remote invocation behavior:

- allocate an interactive SSH TTY with `ssh -tt`
- invoke only the staged public helper as
  `remote_alpha_vault_workload_auth_check.sh`
- run the staged public helper with root through the explicit interactive TTY
  path when required
- pass no workload-auth helper override flags
- never pass reset/unseal flags, `--dry-run`, `--execute-reset`,
  `--unseal-only`, `--post-unseal-check`, Infrastructure Manager commands,
  support-bundle commands, CP proof commands, runtime identity flags, helper
  path overrides, or arbitrary commands
- never combine workload-auth evidence with reset, unseal, post-unseal checks,
  runtime identity summary, Infrastructure Manager refresh, support-bundle
  collection, CP proof, governed smoke, or default noninteractive readiness
  validation
- do not capture stdout or stderr to files
- do not use `tee`
- do not run `script`
- do not create transcripts or logs

Cleanup and evidence behavior:

- cleanup of the staged workload-auth helper files/root must be attempted by
  default after the remote command returns, where safe
- the canonical summary remains remote at
  `/var/tmp/execution-substrate-remote-alpha/vault-workload-auth-summary.json`
- no summary is copied back to Mac `.out` in this route
- no `.out` summary from the ES operator route
- no operator summary file
- no support bundle
- no report
- no generated JSON
- no retained bundle
- no CP artifact
- no Infrastructure Manager execution
- no transcript capture
- after remote success, the operator facade may print only non-secret next
  steps: the remote summary path, a recommendation to use
  `recovery-session --evidence-check` after separate IM/local evidence
  collection, and printed-only IM refresh/support-bundle commands as separate
  IM evidence/provenance actions
- the workload-auth summary is evidence/projection only, not readiness
  authority, not Vault production readiness, not governed execution proof, not
  CP recovery authority, not IM authority, and not ES Vault token brokerage

Stop conditions for P0n:

- no visible local TTY
- SSH host-auth prompt or unknown-host authenticity prompt
- any request to pass secrets as CLI args, environment values, environment
  files, local files, remote files, logs, artifacts, or Codex output
- staging the workload-auth route requires more files than the public wrapper
  and internal helper
- helper override flags are accepted
- the operator route copies the summary back to Mac `.out`
- the operator route prints full summary JSON
- the operator route creates operator summaries or generated artifacts
- the operator route runs Infrastructure Manager refresh, support-bundle
  collection, CP proof, reset/unseal, runtime identity generation, or
  workload-auth bootstrap
- the operator route combines workload-auth evidence with reset/unseal
- a generic helper dispatcher is introduced
- generated artifacts are staged or untracked after validation

P0n remains bounded ES Remote Alpha proof/support workflow glue only. The human
remains the operator. The script minimizes manual stitching, but does not
eliminate explicit operator prompts. It is not Vault production lifecycle
automation, not workload-auth bootstrap, not ES Vault token brokerage, not IM
authority or reconciliation, not CP recovery authority, not Nomad/SPIRE
boundary redesign, not governed execution proof, and not Remote Alpha
production, deployment, provisioning, or reconciliation architecture.

### P0o Vault Workload-Auth Bootstrap Planning Surface

`Bounded slice rule`: P0o implements exactly one safe local/print-only
post-reset bootstrap planning surface:

- `scripts/remote_alpha_operator.sh recovery-session
  vault-workload-auth-bootstrap [--help|--plan|--inventory]`

This surface exists because the first post-reset workload-auth evidence route
proved route mechanics far enough to write the canonical summary, but the
functional smoke failed at Vault JWT login. Safe triage fields from that summary
were:

- schema matched
- summary was fresh
- redaction scan passed
- `vault.initialized=true`
- `vault.sealed=false`
- `vault.auth_mount=jwt`
- `vault.role=service_execution`
- `vault.audience=vault`
- `vault_workload_auth_smoke=fail`
- `auth_smoke.vault_login=fail`

The conservative failure classification is only:

- `Vault JWT login rejected or not configured`

That classification means the route mechanics partially passed and the
workload-auth functional failure point is Vault JWT login. It does not prove
which Vault object is missing or mismatched.

P0o is plan/inventory only. It does not run live SSH, sudo, Vault,
workload-auth checks, reset/unseal, Infrastructure Manager refresh,
support-bundle collection, CP proof, runtime identity generation, or network
integration tests. It does not write `.out`, JSON, reports, support bundles,
operator summaries, generated artifacts, retained bundles, or CP artifacts. It
does not stage helpers and does not introduce generic helper dispatch.

The P0o plan/inventory text may describe likely post-reset Vault objects/config
inferred from the existing helper, docs, and tests:

- auth mount: `jwt`
- JWT auth config with SPIRE JWT validation material selected for the workload
  trust domain and bound issuer
- role: `service_execution`
- `role_type=jwt`
- `user_claim=sub`
- `bound_audiences=vault`
- `bound_subject=spiffe://execution.internal/workload`
- policy such as `runtime-identity-proof`
- KV v2 proof secret paths and field shape:
  - `proof-secrets/data/runtime-identity-vault-login`
  - `proof-secrets/data/codex-runtime-profile`
  - field `api_key` present and non-empty, with the value never printed
- workload-zone config alignment:
  - `/etc/execution-substrate/vault/workload-zone-vault-config.json`

Allowed flags for `vault-workload-auth-bootstrap` in P0o are:

- `--help`
- `--plan`
- `--inventory`

With no mode, the submode defaults to printing the plan/help and exiting zero.

P0o must reject:

- `--execute-bootstrap`
- `--ssh-target`
- `--interactive-tty`
- `--host-local`
- `--root-token`
- `--unseal-key`
- `--client-token`
- `--vault-token`
- `--api-key`
- `--jwt-svid`
- `--private-key`
- `--password`
- `--secret`
- `--execute-reset`
- `--dry-run`
- `--unseal-only`
- `--post-unseal-check`
- `--apply`
- `--governed-smoke-command`
- workload-auth helper override flags
- proof secret value flags
- arbitrary commands
- unknown flags
- duplicate flags
- equals-form options
- extra positionals beyond the submode/mode

Future bootstrap execution, if implemented, must be a separately audited
secret-sensitive route. Root tokens must never be accepted as CLI arguments,
environment variables, files, `.out`, reports, support bundles, retained
bundles, or Codex output. Any root-token use must happen only through an
explicit visible or silent operator prompt in a named secret-sensitive mode. The
future route must use no transcript capture, no `tee`, and no `script`. Proof
secret values must never be printed, copied, summarized, or logged.

Bootstrap must not claim workload-auth success; it only configures expected
objects. The workload-auth check remains a separate command after bootstrap.
Any future bootstrap artifact must be non-secret evidence/projection only and
must not become readiness authority, Vault production readiness, governed
execution proof, IM authority, CP recovery authority, ES Vault token brokerage,
or Remote Alpha deployment/provisioning/reconciliation architecture.

### P0p Vault Workload-Auth Bootstrap Execution Contract Prep

`Bounded slice rule`: P0p defines the future secret-sensitive workload-auth
bootstrap execution route before implementation. It is docs/static-test prep
only.

Future command shape:

- `scripts/remote_alpha_operator.sh recovery-session
  vault-workload-auth-bootstrap --ssh-target <target> --execute-bootstrap
  --interactive-tty`

Current safe modes remain:

- `scripts/remote_alpha_operator.sh recovery-session
  vault-workload-auth-bootstrap --help`
- `scripts/remote_alpha_operator.sh recovery-session
  vault-workload-auth-bootstrap --plan`
- `scripts/remote_alpha_operator.sh recovery-session
  vault-workload-auth-bootstrap --inventory`

With no mode, the submode must continue to print plan/help and exit zero. P0p
does not implement `--execute-bootstrap`, `--ssh-target` execution, helper
staging, root-token prompts, proof-secret prompts, Vault writes, remote summary
creation, or live validation.

Helper strategy:

- The future implementation should add one dedicated fixed public helper,
  `scripts/remote_alpha_vault_workload_auth_bootstrap.sh`, with one fixed
  sourced internal implementation,
  `scripts/internal/remote_alpha_vault_workload_auth_bootstrap.sh`.
- The operator facade may stage only that public/internal bootstrap helper
  pair and must preserve their relative layout on the remote host.
- Ad hoc manual Vault write commands are not the preferred execution path
  because they reintroduce stitching and are harder to test and redact.
- The future route must not stage `scripts/remote_alpha_operator.sh`, stage a
  helper bundle, stage reset/unseal helpers, stage the workload-auth check
  helper, stage runtime identity or service-user helpers, source remote helpers
  from the facade, construct helper paths from user input, or introduce generic
  helper dispatch.

Intended Vault objects/config:

- auth mount `jwt`
- JWT auth config with SPIRE validation material selected for the workload trust
  domain and bound issuer
- JWT auth config includes all active JWT-SVID RSA validation public keys for
  the selected workload trust domain, not just the first key
- role `service_execution`
- `role_type=jwt`
- `user_claim=sub`
- `bound_audiences=vault`
- `bound_subject=spiffe://execution.internal/workload`
- policy `runtime-identity-proof`
- KV v2 proof paths:
  - `proof-secrets/data/runtime-identity-vault-login`
  - `proof-secrets/data/codex-runtime-profile`
- proof runtime field `api_key` present and non-empty, with the value never
  printed
- workload-zone config alignment at
  `/etc/execution-substrate/vault/workload-zone-vault-config.json`

Prompt and secret model:

- The human remains the operator.
- ES remains a bounded Remote Alpha operator facade/workflow, not a Vault token
  broker.
- Vault owns token, secret, and lease authority.
- SPIRE owns JWT-SVID issuance.
- If the future route needs a Vault root token or equivalent bootstrap
  authority, it may obtain it only through an explicit visible or silent
  prompt bound to the named `--execute-bootstrap --interactive-tty` mode,
  reading from the interactive TTY only.
- If the future route needs a proof secret value, it may obtain it only through
  the same TTY-only prompt posture.
- Root tokens, unseal keys, client tokens, Vault tokens, JWT-SVID payloads, API
  keys, private keys, passwords, proof secret values, and secret payloads must
  never enter CLI arguments, environment variables, environment files, local or
  remote files, shell history, logs, `.out`, reports, support bundles, retained
  bundles, CP artifacts, helper summaries, printed commands, terminal
  transcripts, or Codex output.
- The future helper must not rely on token-bearing `VAULT_TOKEN` environment
  variables, token-bearing Vault CLI arguments, token files such as
  `.vault-token`, `tee`, or `script`. If the Vault CLI cannot satisfy that
  posture, the helper must use an implementation path that keeps bootstrap
  authority only in process memory and never exposes it through argv, env,
  files, or output.

Execution boundaries:

- The future route may configure only the intended Vault objects/config.
- It must not run a workload-auth check.
- It must not run reset or unseal.
- It must not run Infrastructure Manager refresh.
- It must not collect support bundles.
- It must not run CP proof.
- It must not run runtime identity summary or runtime identity generation.
- It must not run governed smoke or default readiness validation.
- It must not claim workload-auth success, runtime-profile readiness, submit
  readiness, Vault production readiness, governed execution proof, IM
  authority, CP recovery authority, ES Vault token brokerage, or Remote Alpha
  deployment/provisioning/reconciliation architecture.
- The workload-auth check remains a separate post-bootstrap command.

Summary/evidence behavior:

- The future implementation should write one remote-only non-secret bootstrap
  summary:
  `/var/tmp/execution-substrate-remote-alpha/vault-workload-auth-bootstrap-summary.json`.
- The schema name should be
  `execution-substrate.remote-alpha.vault-workload-auth-bootstrap-summary.v1`.
- The first execution slice must not copy that summary back to Mac `.out`.
- The summary is evidence/projection only, not authority and not an IM input.
- The summary may contain only statuses, booleans, path labels, object names,
  byte counts, SHA-256 digests, cleanup status, redaction flags, non-authority
  labels, and explicit non-claims.
- The summary must not contain a root token, unseal key, client token, Vault
  token, JWT-SVID payload, API key value, private key, password, proof secret
  value, secret payload, raw Vault output, or terminal transcript.

Allowed future execution flags:

- `--help`
- `--plan`
- `--inventory`
- `--ssh-target <target>`
- `--execute-bootstrap`
- `--interactive-tty`

Flag and topology rules:

- `--help`, `--plan`, `--inventory`, and `--execute-bootstrap` are mutually
  exclusive route modes.
- `--ssh-target` and `--interactive-tty` are valid only with
  `--execute-bootstrap`.
- `--execute-bootstrap` requires both `--ssh-target <target>` and
  `--interactive-tty`.
- The SSH target must be a single target, not an SSH option or shell command.
- The future Mac-side route must require visible local stdin and stdout before
  staging, allocate an interactive SSH TTY such as `ssh -tt`, stage into a
  route-specific remote scratch root, and attempt staged-helper cleanup by
  default.
- Duplicate route flags, equals-form options, unknown flags, extra
  positionals, and secret-like arguments must fail before staging or live
  action.

Forbidden future execution flags and inputs include:

- `--host-local`
- `--dry-run`
- `--execute-reset`
- `--unseal-only`
- `--post-unseal-check`
- `--apply`
- `--interactive-sudo`
- `--governed-smoke-command`
- `--keep-staging-on-failure`
- workload-auth helper override flags
- Vault address, role, audience, path, proof-path, SPIFFE ID, config path,
  summary path, container probe image, or SPIRE socket override flags
- arbitrary commands
- helper path overrides
- `--root-token`
- `--unseal-key`
- `--client-token`
- `--vault-token`
- `--api-key`
- `--jwt-svid`
- `--private-key`
- `--password`
- `--secret`
- proof secret value flags
- any secret-like positional argument

Future implementation tests:

- must be fake/static before any live-validation slice
- must not run live Vault, live SSH, sudo, workload-auth checks, reset/unseal,
  Infrastructure Manager refresh, support-bundle collection, CP proof, runtime
  identity generation, or network-dependent integration tests
- should use fake SSH/SCP, a fake staged helper, and fake Vault/API command
  capture when the helper is introduced
- should assert no secret is passed by argv, env, file, printed command,
  transcript, `.out`, report, support bundle, retained bundle, CP artifact,
  helper summary, or Codex-facing output
- should assert no `tee`, no `script`, no token-bearing `VAULT_TOKEN`, no
  token-bearing Vault CLI argument, and no token file such as `.vault-token`
- should assert only the dedicated public/internal bootstrap helper pair is
  staged and cleanup is attempted by default
- should assert summary schema and redaction behavior if the summary is
  implemented
- should assert the future route cannot bundle workload-auth checks,
  reset/unseal, IM refresh, support-bundle collection, CP proof, runtime
  identity summary, runtime identity generation, governed smoke, or default
  readiness validation

### P0q Vault Workload-Auth Bootstrap Execution Route

`Bounded slice rule`: P0q implements the dedicated secret-sensitive
workload-auth bootstrap execution route and bounded summary-path preparation
route plus bounded config-readability and SPIRE bundle-read preparation routes
with fake/static validation only. It does not run live SSH, live sudo,
Vault, workload-auth checks, reset/unseal,
Infrastructure Manager refresh, support-bundle collection, CP proof, runtime
identity summary, runtime identity generation, governed smoke, default
readiness validation, or network-dependent integration tests during validation.

Helper strategy:

- Public helper:
  `scripts/remote_alpha_vault_workload_auth_bootstrap.sh`
- Internal helper:
  `scripts/internal/remote_alpha_vault_workload_auth_bootstrap.sh`
- The public helper sources only the fixed internal helper from the repository
  relative layout.
- The operator facade may stage only that public/internal bootstrap helper pair.
  It must not stage `scripts/remote_alpha_operator.sh`, reset/unseal helpers,
  the workload-auth check helper, runtime identity helpers, service-user
  helpers, bundles, unrelated helpers, or a generic helper dispatcher.

Mac-side operator route:

- `scripts/remote_alpha_operator.sh recovery-session
  vault-workload-auth-bootstrap --ssh-target <target> --execute-bootstrap
  --interactive-tty`
- `scripts/remote_alpha_operator.sh recovery-session
  vault-workload-auth-bootstrap --ssh-target <target> --prepare-summary-path
  --interactive-tty`
- `scripts/remote_alpha_operator.sh recovery-session
  vault-workload-auth-bootstrap --ssh-target <target>
  --prepare-config-readability --interactive-tty`
- `scripts/remote_alpha_operator.sh recovery-session
  vault-workload-auth-bootstrap --ssh-target <target>
  --prepare-spire-bundle-read --interactive-tty`
- Combined form:
  `scripts/remote_alpha_operator.sh recovery-session
  vault-workload-auth-bootstrap --ssh-target <target> --execute-bootstrap
  --prepare-summary-path --prepare-config-readability
  --prepare-spire-bundle-read --interactive-tty`

Safe modes remain:

- `scripts/remote_alpha_operator.sh recovery-session
  vault-workload-auth-bootstrap --help`
- `scripts/remote_alpha_operator.sh recovery-session
  vault-workload-auth-bootstrap --plan`
- `scripts/remote_alpha_operator.sh recovery-session
  vault-workload-auth-bootstrap --inventory`

Secret prompt model:

- The human remains the operator.
- ES remains a bounded Remote Alpha operator facade/workflow, not a Vault token
  broker.
- Vault owns token, secret, and lease authority.
- SPIRE owns JWT-SVID issuance.
- The helper prompts for Vault bootstrap authority and proof secret values only
  on the visible/silent remote TTY owned by the human operator.
- Root tokens, unseal keys, client tokens, Vault tokens, JWT-SVID payloads, API
  keys, private keys, passwords, proof secret values, and secret payloads must
  never enter CLI arguments, environment variables, environment files, local or
  remote files, shell history, logs, `.out`, reports, support bundles, retained
  bundles, CP artifacts, helper summaries, printed commands, terminal
  transcripts, `tee`, `script`, or Codex output.
- Before either prompt, and before any SPIRE/Vault operation or Vault write, the
  helper must run a secret-free writability preflight for the canonical summary
  path
  `/var/tmp/execution-substrate-remote-alpha/vault-workload-auth-bootstrap-summary.json`.
  The preflight may create `/var/tmp/execution-substrate-remote-alpha` when it
  is missing and safe for the helper user to create. If the parent exists but is
  not writable by the helper user, or the summary path cannot be written safely,
  the helper must fail before prompting, print only a non-secret
  `summary_preflight_failed` classification, leave no summary or temp summary
  when possible, and run no Vault writes.
- After summary preflight succeeds, and still before either prompt or any
  SPIRE/Vault operation, the helper must preflight readability of
  `/etc/execution-substrate/vault/workload-zone-vault-config.json`. If the
  config is missing, not regular, or unreadable by the helper user, the helper
  must fail before prompting, write/retain only a safe failure summary when
  summary preflight passed, classify the failure as `config_load` with
  `config_missing`, `config_invalid`, or `config_unreadable`, and run no Vault
  writes.
- After config preflight/load succeeds, and still before either prompt or any
  Vault operation/write, the helper must preflight the fixed SPIRE bundle-read
  command used to obtain public JWT validation material:
  `spire-server bundle show -format spiffe -socketPath
  /run/spire/server/private/api.sock`. If the command fails, returns malformed
  output, or does not contain usable JWT-SVID RSA validation material, the
  helper must fail before prompting, write/retain only a safe failure summary
  when summary preflight passed, classify the failure as `jwt_auth_config` with
  a safe class such as `invalid_response` and a safe message class such as
  `spire_bundle_show_failed`, set
  `operations.spire_jwt_validation_material.status=fail`, and run no Vault
  writes. It must not print raw SPIRE output, raw SPIRE stderr, or bundle
  contents. When the SPIFFE bundle output is a bundle map, the helper must select
  JWT validation material from the workload SPIFFE ID trust domain rather than
  from the first available trust domain. It must configure all active JWT-SVID
  RSA validation public keys for that selected trust domain rather than one
  arbitrary key. The helper may record only safe source/shape labels, selected
  trust-domain labels, key counts, a validation pubkey count, and a digest set or
  aggregate digest; it must not summarize raw public key material or raw bundle
  JSON. This preserves the older safe-diagnostic vocabulary of safe source/shape
  labels, key counts, selected trust-domain labels, and a digest while adding
  the all-key count and digest-set detail.

Summary-path preparation:

- The first real bootstrap attempt failed because the remote summary parent
  `/var/tmp/execution-substrate-remote-alpha` existed as `root:root` mode
  `0755`, and the helper could not write
  `/var/tmp/execution-substrate-remote-alpha/vault-workload-auth-bootstrap-summary.json`.
  Because the failure occurred at summary writing, that attempt did not prove
  whether Vault objects were or were not configured.
- Commit `e4d7016` added helper-side summary writability preflight before any
  Vault/root/proof prompt. The bounded follow-up operator route adds
  `--prepare-summary-path` so the human operator can explicitly prepare the
  path before retrying live bootstrap.
- Preparation is OS/filesystem setup only. It prepares only
  `/var/tmp/execution-substrate-remote-alpha`,
  `/var/tmp/execution-substrate-remote-alpha/vault-workload-auth-bootstrap-summary.json`,
  and same-directory temp writability for that summary. It must not run Vault,
  request Vault/root/proof secret material, run workload-auth checks,
  reset/unseal, IM, support bundles, CP proof, runtime identity generation,
  helper staging, or summary copy-back.
- Before any sudo step, preparation checks the parent with
  `remote_alpha_prepare_output_dir`: it refuses
  (`error_classification=summary_parent_unsafe`) a symbolic link anywhere on
  the path, a parent that belongs to an account other than root or the helper
  user, and a parent its group or others can write.
- If the parent is missing, preparation creates it. If the parent exists but is
  not writable/executable by the helper user, preparation uses only an explicit
  operator-authorized OS sudo prompt through the visible SSH TTY to make that
  parent helper-user/group owned with mode `0750` (through `chown -h`, which
  never follows a link). The preparation command must
  keep SSH stdin attached to the visible terminal instead of feeding the remote
  script over SSH stdin, so sudo controls password echo suppression. If the
  bootstrap summary file already exists as a regular file but is not writable by
  the helper user, preparation uses visible sudo to make only that file
  helper-owned with mode `0600`; a summary path that is a symbolic link is
  refused (`summary_path_symlink`). Preparation does not delete workload-auth check
  summaries or other unrelated evidence files, creates and removes only a hidden
  same-directory temp probe, and creates no final bootstrap summary in
  standalone mode.
- In the combined form, preparation must complete before helper staging,
  helper-side preflight, any Vault bootstrap authority prompt, any proof secret
  prompt, and any Vault write. If preparation fails, the route stops before
  helper execution and prints only non-secret status/classification.

Config-readability preparation:

- After `e4d7016` and `a0efd04`, a live retry reached `config_load` and failed
  before any secret prompt with `secret_prompts_started=false` and
  `vault_operations_started=false`, likely because the helper user could not
  read
  `/etc/execution-substrate/vault/workload-zone-vault-config.json`.
- `--prepare-config-readability` is OS/filesystem setup only. It prepares only
  helper-user readability for the fixed workload-zone config path and the fixed
  parent execute ACLs needed for that path. It must not run Vault, request
  Vault/root/proof secret material, run workload-auth checks, reset/unseal, IM,
  support bundles, CP proof, runtime identity generation, helper staging,
  config content printing, or summary/config copy-back.
- Because this repo does not define a workload-zone-config-specific group
  ownership model, the bounded preparation policy is fixed-path user ACLs when
  needed: require the config file to exist and be regular; if it is already
  readable by the helper user, make no permission change; otherwise use only an
  explicit operator-authorized OS sudo prompt through the visible SSH TTY to
  apply execute ACLs to `/etc/execution-substrate` and
  `/etc/execution-substrate/vault`, and a read ACL to
  `/etc/execution-substrate/vault/workload-zone-vault-config.json` for the helper
  user. It must not world-read the config, chown broad `/etc` directories,
  delete unrelated summaries, or print the config contents. If `setfacl` is
  unavailable or readability is still not proven, preparation fails before
  helper execution with only non-secret status/classification.
- In the combined form, config-readability preparation runs after summary-path
  preparation and before SPIRE bundle-read preparation, helper staging/execution,
  any Vault bootstrap authority prompt, proof secret prompt, or Vault write.
  Inside the helper, summary preflight runs before config readability/load
  preflight, and both complete before the SPIRE bundle-read preflight and before
  any Vault prompt or write.

SPIRE bundle-read preparation:

- After summary-path and config-readability preparation succeeded, a live retry
  reached `jwt_auth_config` before any secret prompt or Vault operation and
  failed while obtaining SPIRE JWT validation material from `spire-server bundle
  show -format spiffe -socketPath /run/spire/server/private/api.sock`.
- `--prepare-spire-bundle-read` is OS/filesystem/capability setup only. It
  prepares only helper-user access for the fixed SPIRE server bundle-read
  command and fixed SPIRE server socket path. It must not run Vault, request
  Vault/root/proof secret material, run workload-auth checks, reset/unseal, IM,
  support bundles, CP proof, runtime identity generation, helper staging, SPIRE
  bundle content printing, or summary/bundle copy-back. The bundle output is
  discarded.
- Because this repo does not define a SPIRE-server-socket-specific group
  ownership model for this recovery route, the bounded preparation policy is
  fixed-path user ACLs when needed: discard-output probe the exact bundle-read
  command first; if it already succeeds, classify the path as
  `spire_socket_present_accessible` and make no permission change. Otherwise
  require `spire-server` to exist, failing with
  `spire_server_command_missing` when absent; if systemd service state is
  available and `spire-server` is not active, fail with
  `spire_server_inactive_or_unknown`.
  The route then uses only the explicit operator-authorized OS sudo prompt
  through the visible SSH TTY to inspect the fixed parents and socket before
  classifying absence, so helper-user traversal denial under `/run/spire/server`
  is not mislabeled as a missing parent. If sudo-visible inspection shows a
  missing fixed parent, missing socket, or wrong socket type, fail with
  `spire_socket_parent_missing`, `spire_socket_missing`, or
  `spire_socket_not_socket`; do not create SPIRE parents or sockets and do not
  restart or reconfigure SPIRE. If sudo-visible inspection shows the fixed
  socket exists as a socket but the helper user lacks traversal or socket
  read/write access, classify it as `spire_socket_present_needs_acl`, require
  `setfacl`, apply execute ACLs only to `/run/spire`, `/run/spire/server`, and
  `/run/spire/server/private` when needed, and apply a read/write ACL only to
  `/run/spire/server/private/api.sock` for the helper user. If the exact
  discard-output bundle-read still fails after fixed-path access prep, fail
  with `spire_bundle_show_failed`. The route must not world-read or world-write
  the socket, chown broad `/run` directories, grant access to workloads, add
  generic command execution, print bundle contents, or copy bundle contents to
  Mac `.out`.
- In the combined form, ordering is summary-path preparation, then
  config-readability preparation, then SPIRE bundle-read preparation, then
  helper staging/execution. Inside the helper, summary preflight runs before
  config readability/load preflight, and the SPIRE bundle-read preflight runs
  before any Vault bootstrap authority prompt, proof secret prompt, Vault
  operation, or Vault write.

Vault API strategy:

- The helper uses an in-process HTTPS client for Vault API writes.
- The helper must not use `VAULT_TOKEN`, `vault login`, token-bearing Vault CLI
  arguments, token files such as `.vault-token`, transcript capture, `tee`, or
  `script`.
- Bootstrap authority may exist only in helper process memory for the duration
  of the helper operation and should be cleared where practical.

Configured Vault objects/config:

- auth mount `jwt`
- JWT auth config with SPIRE validation material selected for the workload trust
  domain and bound issuer
- JWT auth config includes all active JWT-SVID RSA validation public keys for
  the selected workload trust domain, not just the first key
- role `service_execution`
- `role_type=jwt`
- `user_claim=sub`
- `bound_audiences=vault`
- `bound_subject=spiffe://execution.internal/workload`
- policy `runtime-identity-proof`
- KV v2 proof paths:
  - `proof-secrets/data/runtime-identity-vault-login`
  - `proof-secrets/data/codex-runtime-profile`
- proof runtime field `api_key` present and non-empty, with the value never
  printed
- workload-zone config alignment at
  `/etc/execution-substrate/vault/workload-zone-vault-config.json`

Execution boundaries:

- P0q may configure only the intended Vault objects/config.
- It must not run a workload-auth check.
- It must not run reset or unseal.
- It must not run Infrastructure Manager refresh.
- It must not collect support bundles.
- It must not run CP proof.
- It must not run runtime identity summary or runtime identity generation.
- It must not run governed smoke, default readiness validation, or post-unseal
  checks.
- It must not claim workload-auth success, runtime-profile readiness, submit
  readiness, Vault production readiness, governed execution proof, IM
  authority, CP recovery authority, ES Vault token brokerage, or Remote Alpha
  production/deployment/provisioning/reconciliation architecture.
- The workload-auth check remains a separate post-bootstrap command.

Summary/evidence behavior:

- P0q writes only one remote-only non-secret bootstrap summary:
  `/var/tmp/execution-substrate-remote-alpha/vault-workload-auth-bootstrap-summary.json`.
- The schema is
  `execution-substrate.remote-alpha.vault-workload-auth-bootstrap-summary.v1`.
- The summary is evidence/projection only, not authority and not an IM input.
- The route must not copy that summary back to Mac `.out`.
- The route must not create an operator summary.
- The helper must write the summary through a temp file in the same directory
  and atomically rename it only after redaction checks pass. Temp summary files
  must be removed on failure when possible.
- The summary may contain only schema, generated time, operation mode,
  configured-object labels, operation statuses/booleans, safe failure
  phase/class labels, safe prompt/operation-start booleans, safe last/next
  operation labels, path labels, source labels, shape labels, counts, digests,
  redaction booleans, and explicit non-claims.
- After summary preflight succeeds, failures must write a non-secret
  classification summary when possible: `overall_status=fail`, `failure_phase`,
  `failure_class`, optional sanitized `failure_message_class`,
  `secret_prompts_started`, `vault_operations_started`, and
  `operations.<phase>.status=fail` where applicable. Pre-prompt failures must
  make clear that secret prompts did not start; post-prompt failures may only
  record that prompts started, never prompt values.
- The summary must not contain a root token, unseal key, client token, Vault
  token, JWT-SVID payload, API key value, private key, password, proof secret
  value, secret payload, raw exception string, traceback, raw Vault output, raw
  HTTP headers, operator-entered prompt values, or terminal transcript.

Allowed execution flags:

- `--help`
- `--plan`
- `--inventory`
- `--ssh-target <target>`
- `--execute-bootstrap`
- `--prepare-summary-path`
- `--prepare-config-readability`
- `--prepare-spire-bundle-read`
- `--interactive-tty`

Flag and staging rules:

- `--help`, `--plan`, and `--inventory` are mutually exclusive with
  `--execute-bootstrap`, `--prepare-summary-path`,
  `--prepare-config-readability`, and `--prepare-spire-bundle-read`.
- `--ssh-target` and `--interactive-tty` are valid only with
  `--execute-bootstrap`, `--prepare-summary-path`,
  `--prepare-config-readability`, and/or `--prepare-spire-bundle-read`.
- `--execute-bootstrap`, `--prepare-summary-path`, and
  `--prepare-config-readability`, and `--prepare-spire-bundle-read` each require
  both `--ssh-target <target>` and `--interactive-tty`.
- The SSH target must be a single target, not an SSH option or shell command.
- The route requires visible local stdin and stdout before preparation or
  staging.
- The route allocates an interactive SSH TTY with `ssh -tt` only for the
  explicit `--interactive-tty` preparation/execution path.
- Standalone `--prepare-summary-path` runs only the fixed bounded remote
  preparation command. It does not stage helpers and does not create a bootstrap
  summary.
- Standalone `--prepare-config-readability` runs only the fixed bounded remote
  preparation command for the workload-zone config path. It does not stage
  helpers, print config contents, or create a bootstrap summary.
- Standalone `--prepare-spire-bundle-read` runs only the fixed bounded remote
  preparation command for the SPIRE server bundle-read socket path. It does not
  stage helpers, print SPIRE bundle contents, copy bundle contents, or create a
  bootstrap summary.
- Combined `--execute-bootstrap --prepare-summary-path
  --prepare-config-readability --prepare-spire-bundle-read` runs summary
  preparation, then config preparation, then SPIRE bundle-read preparation
  before helper staging and helper execution.
- The route stages to a route-specific remote scratch root, stages only the two
  bootstrap helper files, invokes only the staged public helper, and attempts
  staged-helper cleanup by default.
- P0q does not offer `--keep-staging-on-failure`.

Forbidden execution flags and inputs include:

- `--host-local`
- `--dry-run`
- `--execute-reset`
- `--unseal-only`
- `--post-unseal-check`
- `--apply`
- `--interactive-sudo`
- `--governed-smoke-command`
- `--keep-staging-on-failure`
- helper override flags
- workload-auth helper override flags
- Vault address, role, audience, path, proof-path, SPIFFE ID, config path,
  summary path, container probe image, or SPIRE socket override flags
- arbitrary commands
- helper path overrides
- `--root-token`
- `--unseal-key`
- `--client-token`
- `--vault-token`
- `--api-key`
- `--jwt-svid`
- `--private-key`
- `--password`
- `--secret`
- proof secret value flags
- any secret-like positional argument

P0q tests:

- helper help documents secret posture and non-claims
- helper rejects secret CLI args, equals-form secret args, and secret env vars
- fake Vault API capture proves bootstrap authority is not passed by argv, env,
  file, summary, or Codex-facing output
- fake Vault API capture proves the proof secret value is never printed or
  summarized
- preflight failure before secret prompts proves no root-token prompt, no proof
  secret prompt, no fake Vault API call, and no summary or temp summary
- config readability preflight failure before secret prompts proves no root-token
  prompt, no proof secret prompt, no fake Vault API call, and a safe failure
  summary with `operations.config_load.status=fail`
- SPIRE bundle-read preflight failure before secret prompts proves no root-token
  prompt, no proof secret prompt, no fake Vault API call, and a safe failure
  summary with `operations.spire_jwt_validation_material.status=fail`
- fake bootstrap writes the expected fake Vault objects only
- fake bootstrap writes the Vault JWT auth config with the expected validation
  material and bound issuer shape
- fake bootstrap writes all selected workload-trust-domain JWT-SVID RSA
  validation public keys and ignores non-JWT-SVID RSA keys
- fake workload-auth check JWT claims align with the bootstrap config labels
- fake successful bootstrap records the summary preflight and config load as
  passed, records SPIRE JWT validation material as passed, and stores only a
  digest instead of raw bundle material
- static source tests prove redaction checks run before final summary rename
- summary schema and redaction scans fail on secret-like material
- operator tests prove help, plan, and inventory stay safe
- operator tests reject missing `--ssh-target`, missing `--interactive-tty`,
  forbidden reset/unseal/check/IM/CP/runtime flags, helper override flags,
  secret-like flags, unknown flags, duplicate flags, equals-form options, and
  extra positionals before staging
- fake SSH tests prove `--prepare-summary-path` uses only the bounded remote
  preparation command, may use visible OS sudo only for filesystem preparation,
  does not stage helpers, does not invoke Vault/workload-auth/reset/IM/CP/runtime
  routes, creates no local `.out`, creates no final bootstrap summary, and
  removes its temp probe
- fake SSH tests prove `--prepare-config-readability` uses only the bounded
  fixed-path ACL preparation command, may use visible OS sudo only for
  filesystem preparation, does not print config contents, does not stage helpers,
  does not invoke Vault/workload-auth/reset/IM/CP/runtime routes, and creates no
  local `.out`
- fake SSH tests prove `--prepare-spire-bundle-read` uses only the bounded
  fixed-path ACL preparation command, may use visible OS sudo only for
  filesystem/capability preparation, discards SPIRE bundle command output, does
  not print/copy bundle contents, does not stage helpers, does not invoke
  Vault/workload-auth/reset/IM/CP/runtime routes, and creates no local `.out`
- fake SSH tests prove combined `--execute-bootstrap --prepare-summary-path
  --prepare-config-readability --prepare-spire-bundle-read` runs summary
  preparation, then config preparation, then SPIRE bundle-read preparation
  before helper staging and helper execution
- fake SSH/SCP tests prove exactly the two bootstrap helper files are staged,
  `ssh -tt` is used only for execution, only the public bootstrap helper is
  invoked, cleanup is attempted, no transcript/`tee`/`script` is used, and no
  Mac `.out` copy-back occurs

#### P0q-R1 Bootstrap Token Limits, Proof History And Unseal-Key Authority

`Bounded slice rule`: P0q-R1 refines the bootstrap helper for findings INF-04,
INF-05 and the root-token half of INF-06 of the 2026-11-23 infrastructure
audit. Everything above still holds unless this subsection says otherwise.

Role token limits:

- role `service_execution` also gets `token_ttl`, `token_max_ttl` and
  `token_bound_cidrs`, from the non-secret environment
  `REMOTE_ALPHA_BOOTSTRAP_TOKEN_TTL` (default `15m`),
  `REMOTE_ALPHA_BOOTSTRAP_TOKEN_MAX_TTL` (default `30m`) and
  `REMOTE_ALPHA_BOOTSTRAP_TOKEN_BOUND_CIDRS` (default `172.17.0.0/16`, the
  Docker bridge that workloads log in from)
- Vault checks the bound CIDRs against the connection's source address,
  for the login and for every later use of the token. Workload containers
  on the default bridge connect from `172.17.0.x`. The box's own
  workload-auth check connects from the bridge address only while the host
  firewall's `host_to_vault_source` chain is loaded (section "Remote Alpha
  Host Firewall"); without it Docker's masquerade rule makes Vault see the
  box's LAN address and the login fails with a plain 403
- the helper validates them before any prompt or Vault request: durations
  `N` followed by `s`, `m` or `h`, `token_ttl` not above `token_max_ttl`,
  neither above 24 hours, and at least one strict CIDR that is not `/0`;
  otherwise it fails at phase `role_token_limits` with `config_invalid`.
  This operation sits between `summary_preflight` and `config_load`, so a
  later config failure reports `last_completed_operation=role_token_limits`

Proof history:

- before the new value is written, the helper deletes the metadata, and with
  it every earlier version, of both proof paths
  (`proof-secrets/metadata/runtime-identity-vault-login` and
  `proof-secrets/metadata/codex-runtime-profile`); a path that does not exist
  yet is accepted
- so no earlier value, for example an API key written there by hand, stays
  readable through `?version=N`; the summary records
  `proof_path_history=all_earlier_versions_and_metadata_deleted_before_write`

Proof value source:

- `REMOTE_ALPHA_BOOTSTRAP_PROOF_VALUE=prompt` (default) keeps the hidden
  prompt
- `REMOTE_ALPHA_BOOTSTRAP_PROOF_VALUE=generate` writes a random value made in
  helper memory to both proof paths and never shows it; this is how the Codex
  key is discarded

Bootstrap authority:

- `REMOTE_ALPHA_BOOTSTRAP_AUTHORITY=root-token` (default) keeps the prompt for
  an existing root token
- `REMOTE_ALPHA_BOOTSTRAP_AUTHORITY=unseal-key` prompts for the single unseal
  key share instead. The helper starts `sys/generate-root` without a token,
  requires a threshold of exactly one share, sends the key with the attempt's
  nonce, and decodes the root token with the one-time password in memory. It
  uses that root token once, for `auth/token/create-orphan` with policy
  `root`, `ttl` and `explicit_max_ttl` `15m` and `renewable=false`, then
  revokes the root token with `auth/token/revoke-self` as the very next
  request, before Vault's configuration is put back (see "Generate-root
  access") and before any configuration request. Configuration runs with
  the 15-minute token, which the helper revokes before it exits, also after
  a failure.
- a generate-root attempt that someone else started is refused, not
  cancelled; an attempt the helper started is cancelled when a later step
  fails
- a root token that cannot be revoked fails the run with
  `root_token_revoke_failed` and a plain warning; a 15-minute token that
  cannot be revoked is reported and expires by itself
- the unseal key, the root token, the 15-minute token, the nonce and the
  one-time password are never printed, logged, written or passed on a command
  line; the summary records labels only

Signals and interrupted runs:

- before it reads anything, the helper turns core dumps off
  (`RLIMIT_CORE` 0, which the commands it starts inherit, and
  `PR_SET_DUMPABLE` 0 through `prctl`, which also stops a `core_pattern`
  pipe such as systemd-coredump), and it stops (phase `disable_core_dumps`)
  if either does not hold. It reads both back and does not look at the
  operating system's name: on a host without `prctl`, such as macOS, it
  stops there with `core_dumps_not_disabled` (message class
  `process_still_dumpable`), and there is no fallback. So a crash while the
  unseal key or a token is in memory writes no core file
- from before generate-root until the root token is revoked and Vault's
  configuration is back, SIGINT, SIGTERM, SIGHUP and SIGQUIT are blocked;
  the reload command inherits that, so Ctrl-C does not cut a reload short.
  A signal that arrives then takes effect right after that section, at the
  latest after the reload timeout (60 s) and the two waits (20 s each).
  The terminal's stop signals (SIGTSTP from Ctrl-Z, SIGTTIN, SIGTTOU) are
  held over the same section, so the run stops only after it; SIGSTOP
  cannot be held
- SIGTERM, SIGHUP and SIGQUIT are turned into the same clean stop as
  Ctrl-C: no configuration request follows, the 15-minute token is
  revoked, the summary records `failure_class=interrupted` and
  `interrupted_by`, the warnings are printed, and the exit code is 128 plus
  the signal number
- SIGKILL and a power loss cannot be deferred. Inside the two requests
  between generate-root's last step and the revoke, they can leave a root
  token that never expires; its value existed only in the killed process.
  During the enable or restore reload, they can leave the added line in the
  file, or Vault answering generate-root without a token from memory while
  the file is clean. A power loss also reseals Vault
- the next run finds each of these. With `temporary-config` it refuses a
  file that mentions `enable_unauthenticated_access` (phase
  `vault_config_preflight`; remove the marked line, reload) and a Vault
  that answers generate-root without a token while the file does not say
  so (phase `generate_root_access_preflight`, class
  `generate_root_access_open_outside_config_file`; reload Vault). With the
  15-minute token it counts the root-policy tokens that never expire (no
  `expire_time`, or periodic) and warns when there are any, operation
  `standing_root_tokens`, before any configuration request.
  `REMOTE_ALPHA_BOOTSTRAP_STANDING_ROOT_TOKENS=revoke` (unseal-key only)
  revokes them with `auth/token/revoke-accessor`, which also revokes the
  tokens each one made that are not orphans. The summary records counts,
  never accessors

Generate-root access:

- Vault 2.x (2.0.0 on the box, 2.2.2 in CI) answers `403` to
  `sys/generate-root` without a token unless its server configuration holds
  `enable_unauthenticated_access = ["generate-root"]`, which a reload (SIGHUP)
  applies without a restart or reseal
- with `unseal-key`, the helper asks Vault (read-only) before it asks for the
  key, phase `generate_root_access_preflight`
- `REMOTE_ALPHA_BOOTSTRAP_GENERATE_ROOT_ACCESS=as-configured` (default) never
  touches Vault's configuration and fails there with
  `generate_root_unauthenticated_access_disabled` when Vault refuses
- `REMOTE_ALPHA_BOOTSTRAP_GENERATE_ROOT_ACCESS=temporary-config` (unseal-key
  only) checks before any prompt that `REMOTE_ALPHA_BOOTSTRAP_VAULT_CONFIG_PATH`
  (default `/etc/vault.d/vault.hcl`) is a regular file, not a symlink,
  writable, and does not mention `enable_unauthenticated_access`, and that
  the first word of `REMOTE_ALPHA_BOOTSTRAP_VAULT_RELOAD_COMMAND` (default
  `systemctl reload vault.service`) exists. Only when Vault refuses does it
  add a marked comment and that one setting to the file, reload Vault and
  wait until Vault answers. After generate-root, once the 15-minute token is
  made and the root token is revoked, it writes the original bytes back with
  the same owner and mode, reloads again, and waits until Vault refuses
  again, all before any configuration request. The Vault account may own
  the folder of that file, so the helper reads the file without following
  a link at its name and sets the new file's owner and mode through the
  descriptor it created it with, never by name. If that cannot be shown, it
  revokes the 15-minute token, fails with `vault_config_restore_failed` and
  prints the exact line to remove and the reload command.
- with `temporary-config`, a Vault that already answers generate-root
  without a token is refused, before the key prompt and again just before
  generate-root, because the file was checked not to mention the setting:
  that state is what a run killed during the restore leaves. If the setting
  is meant to stay on (set in another file), `as-configured` uses it

Validation:

- fake-Vault tests cover every order, refusal and failure path above
- one test runs the helper against a real local Vault server (not dev mode;
  raft, TLS, one key share). It shows that Vault refuses generate-root without
  a token until the setting is reloaded, that the token accessor list is the
  same before and after a run, that earlier proof versions are gone, that a
  workload login gets the 900-second TTL, that a login from outside
  `token_bound_cidrs` is refused, that a wrong key changes nothing, that the
  initial root token is reported as a standing root token and that `revoke`
  revokes it. A second real-Vault test sends SIGINT, SIGTERM, SIGHUP and
  SIGQUIT from inside the enable and the restore reload and checks that no
  token stays valid, the file is back, Vault refuses again and no
  configuration ran. CI installs Vault 2.2.2, so both run there. They still
  run no live box, SSH or sudo.

### Historical P0r Mac-Side Runtime Identity Summary — Superseded and Non-Authoritative

This entire subsection records superseded compatibility design. It grants no
current operator route, alias, helper staging, artifact ingestion, discovery,
aggregation, projection, or Tranche B prerequisite. The direct producer proof
section remains independent of this history.

Historical bounded-slice record: P0r implemented one Mac-side runtime identity
evidence route:

- `scripts/remote_alpha_operator.sh recovery-session runtime-identity-summary
  --ssh-target <target> --interactive-tty`

P0r is implementation/self-audit with static and fake SSH/SCP validation only.
It does not run live SSH, sudo, SPIRE commands, Vault, workload-auth
bootstrap/check, reset, unseal, Infrastructure Manager refresh,
support-bundle collection, CP proof, runtime identity summary live, runtime
identity generation, or network-dependent integration tests during validation.

The route is separate from workload-auth bootstrap/check and reset/unseal. It is
evidence/projection only over the existing host-local runtime identity helper
summary script; it is not runtime identity generation, not runtime-profile
readiness, not submit readiness, not retained-result readiness, not governed
execution proof, not CP proof, not production readiness, and not Remote Alpha
deployment/provisioning/reconciliation architecture. It does not settle the
reopened runtime-identity handoff seam.

Topology rules:

- `--ssh-target <target>` is required.
- `--interactive-tty` is required.
- local stdin and stdout must both be visible terminals before staging or SSH.
- `--host-local` is not accepted for this Mac-side route.
- bare `runtime-identity-summary` execution must fail.

Allowed flags for `runtime-identity-summary` in P0r are:

- `--help`
- `--ssh-target <target>`
- `--interactive-tty`

P0r must reject:

- `--host-local`
- `--dry-run`
- `--check-only`
- `--execute-reset`
- `--unseal-only`
- `--post-unseal-check`
- `--execute-bootstrap`
- `--prepare-summary-path`
- `--prepare-config-readability`
- `--prepare-spire-bundle-read`
- `--apply`
- `--interactive-sudo`
- `--governed-smoke-command`
- runtime identity helper override flags
- output or summary path overrides
- runtime-support path overrides
- SPIRE socket overrides
- workload SPIFFE ID overrides
- audience overrides
- arbitrary commands
- unknown flags
- duplicate flags
- extra positional arguments
- equals-form options
- secret-like arguments, including root tokens, unseal keys, client tokens,
  Vault tokens, JWT-SVID payloads, API keys, private keys, passwords, proof
  secrets, raw identity payloads, and secret payloads

Secret model:

- The route must not accept, parse, print, log, relay, persist, summarize, or
  copy JWT-SVIDs, Vault tokens, root tokens, unseal keys, API keys, private
  keys, passwords, proof secrets, raw identity payloads, or secret material.
- It must not print full summary JSON.
- It relies on the existing helper's non-secret summary and redaction behavior.

Staging and invocation:

- stage only `scripts/remote_alpha_runtime_identity_helper_summary.sh`
- do not stage `scripts/remote_alpha_operator.sh`
- do not stage `scripts/internal/*`
- do not stage reset/unseal helpers
- do not stage workload-auth helpers
- do not stage workload-auth bootstrap helpers
- do not stage service-user helpers
- do not stage config/TLS helpers
- do not stage binary deployment helpers
- do not stage bundles or unrelated helpers
- do not introduce generic helper dispatch
- allocate an interactive SSH TTY with `ssh -tt`
- invoke only the staged runtime identity helper summary script
- pass no runtime identity helper override flags
- never combine runtime identity evidence with workload-auth bootstrap/check,
  reset, unseal, post-unseal checks, Infrastructure Manager refresh,
  support-bundle collection, CP proof, runtime identity generation, runtime
  profile readiness, submit readiness, or retained-result readiness
- do not capture stdout or stderr to files
- do not use `tee`
- do not run `script`
- cleanup of the staged helper file/root must be attempted by default

Summary/evidence behavior:

- the canonical summary remains remote at
  `/var/tmp/execution-substrate-remote-alpha/runtime-identity-helper-summary.json`
- no summary is copied back to Mac `.out` in this route
- no operator summary file is created
- after remote success, the operator facade may print only the canonical remote
  summary path, a reminder that the summary is evidence/projection only and
  non-authoritative, and printed-only next steps such as
  `recovery-session --evidence-check --runtime-identity-summary <local-path>`
  after separate evidence collection

Stop conditions for P0r:

- staging the route requires more files than the public runtime identity helper
  summary script
- helper override flags are accepted
- secret-bearing inputs are accepted
- JWT-SVIDs, token payloads, raw identity payloads, or secret material are
  printed or copied
- the route copies the summary back to Mac `.out`
- the route prints full summary JSON
- the route creates operator summaries or generated artifacts
- the route runs Infrastructure Manager refresh, support-bundle collection, CP
  proof, reset/unseal, workload-auth bootstrap/check, runtime identity
  generation, or readiness proof
- a generic helper dispatcher is introduced

P0r remains bounded ES Remote Alpha proof/support workflow glue only. It is not
runtime-profile readiness, not submit readiness, not retained-result readiness,
not governed execution proof, not CP proof, not production readiness, and not
Remote Alpha production, deployment, provisioning, or reconciliation
architecture.

### P0s/P0t Dedicated ES TLS Status-Only Collector

`Reopened redesign seam`: P0s/P0t status and renewal cease to share the
committed public/internal helper pair. The status replacement is a bounded
Remote Alpha evidence and repair-support refinement; the old shared
supervisor/renewal candidate is design evidence only. Renewal is held. This
section does not grant host provisioning, production PKI, automatic repair,
service restoration, MA scheduling, IM or CP authority, or governed proof.
P0q legacy use, the P0u hold, and P0v remain separate.

`Temporary compatibility edge`: `recovery-session es-service-tls-status` and
`recovery-session es-governance-tls-status` retain fixed `--ssh-target` and
visible `--interactive-tty` facade forms. They stage only
`scripts/internal/remote_alpha_es_tls_status.py` and call one fixed,
source-controlled root bootstrap through visible sudo with
`/usr/bin/python3 -I -B -c`, fixed locale, and exact scope. TTY output
is operator acknowledgment, never machine evidence; the remote summary is not
copied to `.out`. Both `es-service-tls-renew` and
`es-governance-tls-renew` refuse before stage, SSH, SCP, sudo, or contact.
`--execute-renew` on status refuses before contact. The direct public renewal
wrapper fails locally and does not source the old internal helper. The old
internal helper remains committed, historical, and undispatched. It makes new
keys only inside its private temporary folder, which it removes when it ends,
also when it fails or a signal such as Ctrl-C stops it. It first copies every
file that it replaces into a new backup folder and syncs that folder to disk.
It makes no key and replaces no file when a copy or the backup's description
cannot be written, or when the sync fails. A file that is not there needs no
copy, and the renewal makes it; a file that it cannot look up, for example
after a disk error, counts as one that it cannot copy. It stops at the first
key, certificate or install that fails, before any service restart, and says
whether a TLS file can have changed. When several runs in a row stop while
they put new files in place, the backup folder of the first one holds the
original files.
The fixed remote wrapper is delivered as a bounded, single-quoted SSH remote
command derived only from source-controlled bytes and validated stage
directory, custody identity, scope, and digest operands; it is independent of
SSH stdin. SSH stdin stays attached to the real local operator terminal for
the entire `ssh -tt` invocation, so its remote TTY can service a
password-required sudo prompt. Success requires neither cached sudo
credentials nor NOPASSWD. The sudo password is never captured, relayed outside
that terminal, or retained. Invalid targets or an overlarge command fail
before contact, and the returned custody identity is validated before the
interactive invocation; no arbitrary remote command or caller shell fragment
is accepted.

`Bounded slice rule` prospective failure witness: the fixed root bootstrap
alone may emit at most one diagnostic line on the existing controlling
terminal after a failed P0s/P0t invocation has proved its applicable
stage/descriptor/lock, child and temporary closeout. The collector selects a
private invocation-local phase/reason but never emits. The line is exactly
`ES_TLS_STATUS_FAILURE_V1 scope=<scope> origin=<origin> source=<source> collector_sha256=<digest> phase=<phase> reason=<reason>`
plus LF, ASCII and at most 512 bytes including LF, with one space between
fields. Scope is `artifact-registry`, `execution-governance`, or `unknown`;
`unknown` is allowed only at bootstrap entry before scope validation. Origin
is `bootstrap` or `collector`. Source is `verified` only after the current
stable staged-leaf read has matched its complete SHA-256 to the intended
digest; that exact payload is dispatched from memory. Before verification,
source is `unverified` and digest is `none`; verified digest is exactly 64
lowercase hex digits. Collector-origin selection requires verified source and
a fixed scope. The digest binds intended source bytes, not a trusted remote
attestation. The private phase/reason coupling is closed:

| Origin | Phase | Specific reasons (each phase also allows `interrupted` and `unknown`) |
| --- | --- | --- |
| bootstrap | `bootstrap_entry` | `invocation_unproved`, `caller_identity_unproved` |
| bootstrap | `stage_custody` | `stage_custody_unproved`, `source_unproved` |
| bootstrap | `stage_disposition` | `stage_disposition_unproved` |
| bootstrap | `collector_load` | `collector_load_unproved` |
| collector | `collector_entry` | `invocation_unproved` |
| collector | `protected_ancestry` | `protected_state_unproved` |
| collector | `scope_lock` | `lock_state_unproved`, `lock_acquisition_unproved` |
| collector | `process_capability` | `process_capability_unproved` |
| collector | `prior_snapshot` | `prior_summary_unaccepted`, `prior_read_unproved` |
| collector | `collection` | `fixed_input_unproved`, `fixed_command_unproved`, `openssl_child_unproved`, `openssl_grammar_unaccepted` |
| collector | `record_encoding` | `record_unaccepted` |
| collector | `publication_precommit` | `publication_unproved` |

Selection requires the reached source boundary and exact type-checked literal
`Incomplete.args` membership; any unmapped or hostile exception selects
`unknown`, without stringification. The existing flock `OSError` label does
not prove contention and maps to `lock_acquisition_unproved`. A completed
negative protected record is completed evidence, so emits no incomplete
failure witness. No raw exception, path, subject, PID, command, OpenSSL stream,
config, private material or material digest can enter a witness.

Emission is best effort through one independently opened, output-only,
nonblocking descriptor to the fixed controlling-terminal device, verified as
a terminal. It never changes inherited stream flags or terminal input mode,
captures a sudo/SSH transcript, falls back to a file, waits or retries. A
blocked, short, missing, forged or duplicate line is not accepted diagnosis.
The bootstrap emits only after existing resolved closeout; an unproved stage
may remain as diagnostic residue without a deletion claim. An unresolved
child/member hold, failed close (including a fixed-input leaf or ancestry
descriptor close that a config, certificate, or key consumer wraps as an
`Incomplete`), or uncertain temporary cleanup suppresses output without
releasing a lock early or adding cleanup. Escaped collector
dispatch with unproved disposition is suppressed. For parent-owned protected
ancestry, capability/proc descriptors, selected-anchor pipes, selector and
OpenSSL streams, the pending close token is consumed before the one explicit
close attempt. The first failed close stays unproved across `Incomplete`
wrapping, a stream's `.closed` state, or later cleanup success. A different
still-owned descriptor or stream receives its own close attempt; an ambiguous
numeric descriptor is never retried merely to obtain proof. Child exit/reap
settles only child-owned copies, not the parent's close obligation. This is
private close accounting, with no change to process holds, lock release order,
or accepted result. Successful publication retains immediate `os.replace`
then `os._exit(0)` with no postcommit action.
For fixed inputs, leaf close precedes independent reverse-ancestry attempts;
an invalid newly opened child is settled separately from its retained parent
chain. A missing final leaf is completed absence only when every acquired
input descriptor closes successfully. If any such close fails, the primitive
reports a controlled incomplete input operation after all other applicable
attempts, even if a final-leaf `FileNotFoundError` was already pending. A
close-raised `FileNotFoundError` cannot become completed missing or absent
evidence at a config, certificate, or key caller. The scope lock closes before
the status-directory descriptor, with the second still attempted after an
uncertain first close. Each acquired member
pidfd has one local close obligation; a failed close remains invocation-sticky
while later observed candidates are independently pinned and identity-checked
before any signal. Per-member faults are aggregated after the finite scan into
the existing incomplete child-owner hold. None of these close groups retries
an ambiguous descriptor or converts later cleanup into witness eligibility.
Only the original no-follow final-leaf stat can provisionally observe missing
input. After safe ancestry revalidation and settled input closeout, a private
`_VerifiedFinalLeafAbsent` marker carries that observation to the config,
certificate and reached-key callers. All other `FileNotFoundError` origins
are incomplete, including root/ancestor operations, present-leaf reads and
later rechecks. A settled operation failure can select the existing
`fixed_input_unproved` advisory reason; failed closeout suppresses it. No
public result or protected-reader rule changes.
The facade's fixed post-contact failure acknowledgment covers stage/custody
response, upload, post-stage command construction, and interactive SSH failures.
It reports remote phase unproved and public exit 2; it does not parse the TTY,
infer a root cause from SSH/sudo exit, or claim no helper ran. The witness is not protected status,
reader acceptance, renewal, readiness, restoration, IM/CP/MA or retry authority.
The facade sets the one staged collector to `0600` through a no-follow
descriptor check before sudo; the bootstrap independently verifies stage
custody and removes it before collector observation.
One fixed remote Python stage-creation helper opens the fixed `/tmp` parent,
rejects an existing generated name, creates only that name with mode `0700`,
opens it immediately with `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`, verifies its
directory type, current caller UID/GID, mode, link rules, empty entry set,
and parent-entry/descriptor identity, and closes every descriptor. Its sole
dynamic output is two strict unsigned decimal device/inode fields, the
**custody-acquisition identity**. POSIX offers no atomic `mkdir`-and-open
identity primitive. The supported operator route trusts its nonroot `ds`
account for this fixed creation helper; concurrent malicious same-UID
substitution before custody acquisition is outside this route's trust
boundary. After acquisition, root still requires that measured identity and
exact digest; correct collector bytes cannot authorize a different directory
identity or scope.

After stage creation the nonroot facade performs no destructive stage cleanup.
SCP, sudo launch/authentication, transport, bootstrap, or earlier setup failure
returns nonzero and retains the stage as diagnostic residue. The stage holds
only the fixed public collector payload and bounded metadata, never a
credential, host key, certificate, private key, config, summary, or raw child
output. The facade emits only a bounded non-sensitive cleanup disposition.
The fixed root bootstrap is the sole supported stage-deletion authority and
requires measured custody identity, caller UID/GID, directory metadata and
entry set, exact leaf, payload identity, and SHA-256 digest before removal.
A substituted or unproved path remains residue. Successful root removal has
no later facade cleanup. No automatic residue sweeper, wildcard cleanup, or
historical-stage migration is introduced. Residue is not accepted evidence,
route success, host readiness, renewal authority, or permission for later
deletion; retaining an unproved object is the bounded compatibility rule.
Facade setup and bootstrap verification and self-cleanup inspect
the final staged entry without following it before any blocking open. FIFO,
socket, symlink, directory, device, and other nonregular entries are promptly
refused and retained. Only a prechecked regular file is opened with
`O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK`, then immediately `fstat`-matched to the
pre-open device, inode, type, owner, mode, and link count. A substituted or
unproved entry is never removed; failed cleanup is incomplete and preserves
the previous canonical generation.
The facade derives the expected SHA-256 from its exact fixed local collector
source; it accepts no digest override. Root bootstrap operands are only the
generated stage directory, fixed collector basename, internally derived
64-hex digest, one fixed scope, and the strict unsigned decimal custody-acquisition
device and inode derived internally by the facade. The bootstrap opens the
fixed parent, inspects the stage entry no-follow, and opens the stage with
`O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`. It proves the parent entry and opened
directory are the measured custody-acquisition identity before and after open and
immediately before leaf and directory removal, with exact nonroot caller
UID/GID, owner, mode, links, and one-file entry set. It opens
the observed regular leaf with `O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK`, requires
descriptor identity, reads one bounded complete payload, checks its SHA-256,
and rechecks pathname identity. It transfers the directory to root custody,
unlinks only that identity-proved leaf, proves the directory empty, and removes
the exact stage before compiling and executing the already-read bytes in
memory. A same-path replacement, including one with correct digest-bound
bytes, is neither executed nor deleted as the measured stage. Root never
loads an operator-writable pathname. The collector requires
an internal bootstrap marker, latched-signal handoff, and synthetic, non-host-path source
label; direct pathname invocation refuses before any status read or publication.
Substitution, FIFO, symlink, unexpected entry, digest mismatch, or failed
cleanup is incomplete and publishes no new generation. No later
post-publication cleanup acts on the stage.

The collector has one lifecycle-owning Python process and fixed read-only
OpenSSL leaf children. No custom supervisor, child-held lock, background
process-group observer, backup, key/cert generation, install, restart, post-renewal
probe, shell, arbitrary command, path override, or renewal mode is available.
Exactly two immutable source-controlled scopes exist:

| Scope | Fixed role and topology observation |
| --- | --- |
| `artifact-registry` | ARS server cert/key and runtime client CA; AGS artifact-registry client cert/key and runtime root copy; ES artifact-registry client cert/key and root copy. ARS/AGS/ES configs must bind those paths. AGS/ES dependency URLs are HTTPS loopback ARS port 8442. Three cert/key pairs and four fixed CA checks cover AGS/ES clients against ARS CA and ARS server against AGS/ES roots. Related external TLS sharing a covered path is a typed topology failure. |
| `execution-governance` | EGS server cert/key and runtime client CA; ES governance client cert/key and root copy. EGS/ES configs bind those paths. ES dependency URL is HTTPS loopback EGS port 8443 with server name `server.execution-governance.internal`. AGS must have no execution-governance dependency. Two cert/key pairs and two fixed CA checks cover ES client against EGS CA and EGS server against ES root. |

The fixed public certificate roles and paths are:

| Scope | Role label | Certificate path | Role |
| --- | --- | --- | --- |
| P0s | `ars_trusted_runtime_client_ca` | `/etc/execution-substrate/ars-tls/runtime-ca.pem` | CA |
| P0s | `ars_server` | `/etc/execution-substrate/ars-tls/ars-server-cert.pem` | server |
| P0s | `ags_artifact_registry_client` | `/etc/execution-substrate/tls/ags-client-cert.pem` | client |
| P0s | `ags_artifact_registry_root_ca` | `/etc/execution-substrate/tls/runtime-ca.pem` | CA |
| P0s | `es_artifact_registry_client` | `/etc/execution-substrate/es-tls/artifact-registry-client-cert.pem` | client |
| P0s | `es_artifact_registry_root_ca` | `/etc/execution-substrate/es-tls/artifact-registry-root-ca.pem` | CA |
| P0t | `egs_trusted_runtime_client_ca` | `/etc/execution-substrate/egs-tls/runtime-ca.pem` | CA |
| P0t | `egs_server` | `/etc/execution-substrate/egs-tls/egs-server-cert.pem` | server |
| P0t | `es_execution_governance_client` | `/etc/execution-substrate/es-tls/execution-governance-client-cert.pem` | client |
| P0t | `es_execution_governance_root_ca` | `/etc/execution-substrate/es-tls/execution-governance-root-ca.pem` | CA |

The fixed key-pair labels use the matching `ars_server`,
`ags_artifact_registry_client`, `es_artifact_registry_client`, `egs_server`,
and `es_execution_governance_client` roles with, respectively,
`ars-server-key.pem`, `ags-client-key.pem`,
`artifact-registry-client-key.pem`, `egs-server-key.pem`, and
`execution-governance-client-key.pem` beside their certificates. Fixed chain
checks are `ags_client_cert_against_ars_client_ca`,
`es_client_cert_against_ars_client_ca`,
`ars_server_cert_against_ags_root_ca`,
`ars_server_cert_against_es_root_ca`,
`es_execution_governance_client_cert_against_egs_client_ca`, and
`egs_server_cert_against_es_execution_governance_root_ca`. Server checks
use `sslserver` with `server.artifact-registry.internal` or
`server.execution-governance.internal`; client checks use `sslclient`.
P0s checks related AGS/ES/EGS service TLS for covered-path overlap. P0t
checks related ARS/AGS/ES service TLS and other dependency material for
covered-path overlap, and excludes AGS execution-governance dependency.

`Bounded slice rule` for optional related topology: the P0s related EGS
config and P0t related ARS config may be safely absent. Their dedicated
related-config check then records `status=pass, code=absent`; dependent
disjointness checks may pass only when every other input also permits it.
A present, safely read and valid related config records `pass` and is
inspected for covered-path overlap and, for P0t, the fixed dependency
exclusion. A present syntactically or structurally malformed optional config
records `status=fail, code=related_config_malformed` on its related-config
check and the affected disjointness/exclusion checks. A required malformed
config retains `config_malformed` on its required-config check and produces
`related_config_malformed` on affected disjointness/exclusion checks. A
missing required config uses `config_missing` on its required-config check
and affected disjointness/exclusion checks. None may infer a pass from an
empty-object fallback. An unsafe, over-limit, changing, or unexpectedly
unreadable config makes the entire observation incomplete with no new
generation and no completed unreadable code.
Required and present optional configs use strict JSON: duplicate keys,
`NaN`, `Infinity`, `-Infinity`, every parsed non-finite numeric value including
`1e10000`, `-1e10000`, and nested overflow in ignored fields, invalid UTF-8,
trailing data, and non-object top levels are malformed.
Every strict-JSON payload handled by the collector has
`MAX_JSON_CONTAINER_DEPTH = 64`: the top-level object or array is container
depth 1; each nested object or array adds 1; scalars add none. Depth 64 is
accepted only when the separate schema and byte-size limits pass; depth 65
and decoder recursion exhaustion are controlled structural rejections.
Required config retains completed `config_malformed` and its dependent
blocker relationship; a present optional related config retains completed
`related_config_malformed`, never absent/pass. An over-depth protected reader
summary is unaccepted evidence through the controlled reader failure API,
without traceback or raw exception text. The exact summary schema remains an
independent reader acceptance rule.
`Bounded slice rule` for the pre-run canonical target: its private states are
`ABSENT`, `VALID(generation)`, and `INVALID_OR_UNACCEPTED`. `ABSENT` requires
proved safe absence of the verified final leaf; a present target that cannot
yield the snapshot is invalid/unaccepted. A present protected leaf is
`VALID` only if strict JSON provides the selected scope's expected
`schema_version`, `collector_contract`, `finalized=true`, `scope`, and `route`,
plus a string `generation` of exactly 32 lowercase hexadecimal characters.
This bounded snapshot checks identity, not the full accepted-reader semantic
or freshness policy. A stale or completed-fail prior record may be replaced
when snapshot identity is valid; the replacement generation must differ.
Every strict-JSON or snapshot-shape rejection in a present leaf, including
depth, non-finite value, literal constant, duplicate key, invalid UTF-8,
trailing data, non-object root, decoder exhaustion, or mixed defects in any
field order, and every snapshot identity failure is `INVALID_OR_UNACCEPTED`.
After the one
process preflight and status lock, that state stops incomplete before status
collection, material read, OpenSSL spawn, or publication setup. It preserves
the existing canonical bytes and metadata identity; no new generation, raw
exception text, or public evidence code is emitted. Unsafe type, identity,
or read failure remains incomplete under the protected-leaf rule.
A participating certificate, key, or CA path is
accepted only as an absolute lexical canonical POSIX material path: not `/`,
no NUL, empty, `.`, or `..` component, repeated separators or a trailing separator, and
equal to its own lexical normalization. A noncanonical present config takes
the governed malformed typed result. Expected-path and related-material
disjointness compare only accepted canonical values, never raw aliases or
host `realpath`.

The protected status contract is
`execution-substrate.remote-alpha.es-tls-status-evidence/v1` under
`/var/lib/execution-substrate-remote-alpha/status`. Every component from
`/var` down must be verified descriptor-first, real root:root directory,
symlink-free, not group/world writable, without unresolved ACL/equivalent
access. The two protected directories under `/var/lib` are exact `0755`.
Missing directories fail: separate later host preparation owns creation.
There is no `private-backups` use in status.

| Scope | Canonical record | Same-scope lock | Schema |
| --- | --- | --- | --- |
| P0s | `es-service-tls-status-summary.json` | `.es-service-tls-status.lock` | `execution-substrate.remote-alpha.es-service-tls-status-summary.v1` |
| P0t | `es-governance-tls-status-summary.json` | `.es-governance-tls-status.lock` | `execution-substrate.remote-alpha.es-governance-tls-status-summary.v1` |

The names above are relative to the protected status directory. Canonical
records must be root:root `0644`, regular, single-link, no-follow, without
unsafe or unresolved extended access, and at most one MiB. Each persistent
lock is root:root `0600`, regular, single-link, no-follow, opened relative to
the verified status descriptor with `O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC`
and held by this collector with `flock(LOCK_EX|LOCK_NB)`. Same-scope
contention is incomplete; different scopes may run concurrently. OpenSSL
children never inherit the lock.

Before protected-root access or any config/TLS read, the root bootstrap requires
effective root and matching nonroot `SUDO_UID`/`SUDO_USER` for the fixed
Remote Alpha operator `ds`, validates the
one-file stage directory directly under `/tmp` with exact generated prefix,
owner, `0700` directory, `0600` regular single-link collector, no symlinks,
entry and descriptor identity, transfers the verified stage directory
to root custody, and removes its own file and directory via verified handles.
It latches catchable signals during the cleanup decision.
Failed or unprovable cleanup exits incomplete without a new record. No later
`/tmp` status scratch is used. The collector itself starts only after that
cleanup and cannot infer cleanup authority from its synthetic `__file__` label.

Fixed config, certificate, and key reads traverse verified no-follow ancestor
and leaf descriptors. The final entry is inspected without following it before
any blocking read open. FIFO, socket, symlink, directory, device, or another
nonregular type is rejected promptly without opening it for blocking I/O.
Only a prechecked regular entry is opened with
`O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK`, then immediately `fstat`-matched on
device, inode, type, owner, mode, link count, and governed metadata. A swap to
another regular file or unsupported type fails closed. Only an absent final
leaf beneath proved safe ancestry and successful input-descriptor closeout is
a completed missing result. The primitive conveys that observation through
the private verified final-leaf marker, never through a generic
`FileNotFoundError`. Unsafe ancestry, type, permission denial, metadata
failure, present-leaf read failure, and race are incomplete.
Bounded bytes
from the verified leaf become an immutable invocation snapshot. Each fixed
OpenSSL metadata, SAN/EKU, key, and verification command receives those exact
bytes through fresh anonymous pipes, never by reopening the mutable source
pathname. Transient key bytes feed only the fixed OpenSSL child; no key bytes
or digest are published or retained afterward. The public fixed certificate
path remains a source label; `/dev/stdin` is the leaf/key invocation operand,
and one inherited `/dev/fd/<n>` is the selected CA operand. Descriptor
setup/support failure is incomplete and creates no retained scratch. One child at a
time uses absolute argv and a fixed environment, no shell, concurrent bounded
stdout/stderr draining, timeout, one bounded TERM/KILL path, and complete
reaping. Unexpected output grammar, timeout, overflow, interruption, or
unreaped child is incomplete. Raw command output and config contents never
enter the summary.

`Bounded slice rule` for subprocess ownership: immediately after a successful
`Popen`, one cleanup owner covers selector construction and registration,
nonblocking pipe setup, collection, parsing, timeout, interruption, and
signaling and wait/poll exceptions. Every incomplete path terminates and reaps that child
and closes selector resources. Spawn failure before a child exists is simply
incomplete. A group-signaling error requires identity-safe same-group member
disposition and an incomplete result, never a direct-child-only fallback; no
returned attempt may leave the fixed child or process group alive. The
collector validates nonreaping waitid and fixed pidfd/proc cleanup capability
exactly once after bootstrap stage removal and status-lock acquisition,
before any status config, certificate, key, trust-anchor, or prior-summary read
and before any OpenSSL spawn. One fixed internal fork child proves
`waitid(P_PID, WEXITED|WNOHANG|WNOWAIT)` observes terminal state without
reaping, proves subsequent exact reap and fixed pidfd/proc member operations;
the probe child closes inherited descriptors, including the status lock,
before its fixed release and is reaped on every path. One successful
invocation-local capability state is required by every fixed OpenSSL command;
no command forks another probe. Failure or indeterminate capability reads no
status input, spawns no OpenSSL child, publishes no generation, and leaves no
probe descriptor or process. A second part of the same probe proves the
PID-namespace containment stated below with two further fixed internal fork
children, a probe anchor and one probe member, under the same rules. On group signal
failure it enumerates only members whose observed PGID equals the reserved
leader PGID, acquires pidfds, revalidates identity and membership, signals
members through pidfds, and repeats bounded scans until nonleader members are
proved gone. An individual member error does not skip other identity-proved
members in that scan; each later candidate must acquire its own pidfd and pass
the exact group/start-time revalidation before signaling. A member pidfd close
failure remains unproved even if later group cleanup succeeds. If group and
member signaling remain unproved, the leader stays
unreaped and lifecycle ownership and status lock stay held without publication.
Every ordinary `Exception` from membership scanning, pidfd acquisition,
identity revalidation, signaling, polling, waiting, or cleanup-state
reporting is contained by this unresolved-cleanup hold. One-shot faults
recover on later iterations; persistent faults retain the invocation and
lock with bounded backoff. No outer retry may return until group absence
and exactly one direct-child reap are proved, and no fixed command returns
before the anchor of its PID namespace is reaped. No unrelated process is signaled.
Group TERM and KILL occur while the child remains unreaped, so
its PID remains reserved; cleanup never signals a process group after reaping.
Nonreaping `waitid` with `WNOWAIT` detects terminal leader state without
releasing that PID, using the target C runtime when Python lacks a wrapper.
Bounded TERM then KILL when required addresses the fixed group while its
leader PID remains reserved; a known return code never skips disposition.
A zombie-only group may still answer a zero-signal check before reap. After
direct-child reap, the collector uses only a non-signaling, identity-based
proc group scan in the fail-closed group-absence hold and never sends a raw
numeric group signal. Post-exit
wait/poll failure must still contain any descendant while the leader PID is
reserved. The required syscall and group check are capability-sensitive:
unavailable or indeterminate behavior is incomplete, with no new generation
and no OS-label or direct-child-only fallback. No child
inherits the same-scope status lock; no unbounded ordinary child wait or
double reap is allowed. The unresolved-cleanup hold is exceptional.

`Bounded slice rule` for the process-identity read: the capability probe and
every membership scan read `/proc/<pid>/stat` of every process on the host,
including processes of other accounts, so a process outside the fixed group
must not decide the result. The reader parses the stat line as bytes. The
process name between the first `(` and the last `)` is chosen by its own
process and may hold any byte, including non-ASCII bytes, `)`, spaces, and
newlines; it is never decoded, compared, or otherwise interpreted. Only the
kernel-written fields after the last `)` supply the group ID and the start
time. The stat file never proves that a process is absent. While a thread
other than the first thread of a live process calls exec, the kernel can
answer `ENOENT` or `ESRCH` at open, `ESRCH` at read, or a line with a
negative group ID, although the process keeps running under the same ID.
After such an answer a listed process is absent only when `pidfd_open`
confirms that no process has its ID. `pidfd_open` does not use `/proc`; it
succeeds for every existing process, including a zombie and a process in the
middle of an exec, and it fails with `ESRCH`, or with `EINVAL` from a kernel
that answers so for a number that no process leads, when none has the ID.
When a process still has the ID, the reader reads the stat file again, four
times at most, and an answer that stays unclear is unproved, never absent;
any other `pidfd_open` error is unproved as well. Every other open or read
error is unproved, never absent, and a missing `<pid> (` prefix, a line over
4096 bytes, and a missing or non-numeric field remain
`process_identity_unproved`. The name or the exit of an unrelated process
therefore neither fails the capability probe nor prolongs the
unresolved-cleanup hold. This rule adds no time limit to that hold and never
counts a visible zombie as absent.

`Bounded slice rule` for fixed-child containment: the process-group
disposition reaches only a process that stays in the fixed child's process
group and that one identity scan observes. A descendant that leaves the group
with `setsid` or `setpgid`, or that ignores TERM and replaces itself with a
new process between two scans, is outside both. Each fixed OpenSSL command
therefore runs in a PID namespace of its own, and the kernel, not a scan,
accounts for its processes. The sequence for one command is fixed:

1. The collector opens `/proc/self/ns/pid` and proves that
   `/proc/self/ns/pid_for_children` names the same namespace object, by
   device and inode. Otherwise the command refuses before any spawn.
2. It creates one control pipe and one ready pipe, calls
   `unshare(CLONE_NEWPID)`, and forks exactly one fixed internal anchor. The
   anchor is the first process of the new namespace. It first asks the
   kernel with `prctl(PR_SET_PDEATHSIG)` to kill it when the collector's
   thread that forked it ends. It then closes every inherited descriptor
   except its standard streams, the read end of the control pipe and the
   write end of the ready pipe, including the status lock and the
   trust-anchor pipe, checks that none is left, and ends with a nonzero
   status when one is. Only then does it write one byte to the ready pipe and
   close it. It then reaps every orphan of the namespace and ends with status
   zero when the control pipe reports end of input. The reaping is required:
   an orphan that ends as a zombie in the fixed child's process group would
   otherwise stay visible to the absence scan of step 6 and hold it. The
   anchor runs no other code and reads no status input. The collector reads
   the ready byte before step 3, so no fixed child exists while a death of
   the collector could leave the anchor alive.
3. The collector spawns the fixed child exactly as before. The child is the
   second process of the namespace and a direct child of the collector, so
   the collector sees its ordinary process and group IDs and every existing
   cleanup step applies to it unchanged.
4. Directly after the spawn attempt, successful or not, the collector calls
   `setns` with its own namespace and proves the reset by the check of step 1.
5. Collection runs unchanged.
6. The cleanup owner, process-group disposition, the unresolved-cleanup hold,
   the direct-child reap, and the post-reap absence scan run unchanged, and on
   every path after the spawn the collector closes the control pipe before the
   cleanup owner runs and sends the anchor, its own unreaped child, one KILL.
   The namespace therefore ends whatever a process of the namespace does to
   the pipe or to the anchor: a root process can open the collector's end of
   the pipe once more through `/proc`, or stop the anchor with `ptrace`, and
   any process can keep the anchor busy with orphans to reap. A descendant
   that left the group can keep a child of its own in the fixed child's
   process group and leave it unreaped. Once that child has ended, it is a
   zombie that is not an orphan, so the anchor cannot reap it, and no group
   signal can end it; the unchanged cleanup would wait until the descendant
   ends by itself, which may be never. With the namespace ended first, the
   kernel kills that descendant, the zombie goes to the anchor, which reaps
   it, and the cleanup finds the fixed child alone. A fixed child that still
   runs at a timeout, an interruption, an output overflow, or a failed step
   after the spawn, and any process that outlived the fixed child, is
   therefore killed by the kernel without the grace period of TERM before
   KILL; on those paths the command is incomplete, and after a normal end the
   result is already complete, so nothing such a process could still write
   counts. When the anchor ends, the kernel kills every process that is still
   in the namespace, admits no new process into it, and lets the anchor
   become terminal only when no other process of the namespace is left, which
   includes an unreaped direct child of the collector.

   The fixed command can make such a direct child itself: a process that it
   makes with `clone` and `CLONE_PARENT` is inside the namespace, and its
   parent is the collector. Only the collector can reap that stray, and its
   zombie would hold the group cleanup when it stays in the fixed child's
   group, and the anchor otherwise. Before the cleanup owner runs, the
   collector therefore waits without a time limit until the fixed child is
   terminal and then reaps every stray: each child of the collector, as
   `/proc/self/task/<tid>/children` lists them, that is outside the
   collector's own PID namespace and is neither the anchor nor the fixed
   child. It waits for a stray once it has ended and never signals it, and it
   goes on until one list of its children holds no stray. Only the fixed
   child and a stray can make a stray, so a list that holds none, read after
   the fixed child was seen terminal, is final. The fixed child stays
   unreaped for the cleanup owner.
7. The collector waits for the anchor with a nonblocking `waitpid`, reaping
   every ended stray in the same loop, sends the anchor one KILL when it has
   not had one and is not terminal after the grace period or when the pipe
   close failed, and reaps it exactly once. No fixed command returns, with a
   result or incomplete, before that reap.

A collector that ceases to exist ends its anchor through the parent-death
signal of step 2, whatever a process of the namespace does to the control
pipe or to the anchor, so a killed collector takes its fixed child and every
descendant in the namespace with it. As the first process of its namespace
the anchor cannot be ended by a signal from inside it. An anchor that does
not become terminal holds the invocation with lifecycle ownership and the
status lock retained, as the unresolved-cleanup hold does, and that hold has
no time limit.

Failure never selects a weaker mode. A missing `os.unshare` or `os.setns`, a
refused namespace, a failed anchor fork, or an anchor that does not write its
ready byte means no spawn and an incomplete command. An unproved reset, a
failed control-pipe close, a failed KILL of the anchor, a failed list of the
collector's children or wait for a stray, an anchor that ends in any way
other than status zero or the collector's own KILL, and an unproved anchor
reap are incomplete after the complete cleanup; the private
`child_namespace_unproved` literal maps to the existing
`openssl_child_unproved` collection witness reason. While the reset stays
unproved, every later command refuses at step 1. No command falls back to
process-group disposition alone.

The process-capability probe proves this by behavior in its second part,
after its first part succeeded and before any status input is read. It opens
one probe namespace by steps 1, 2 and 4 with one fixed internal member in
place of the fixed child. The member closes its inherited descriptors and
then waits for input that never comes, so it never ends by itself. After the
collector closes the control pipe, the member must become terminal by the
kernel's KILL within the grace period, the anchor must not be terminal while
the member is unreaped, the ended member must be listed among the
collector's children outside its own PID namespace, as a stray is found, and
after the member's reap the anchor must end with status zero without a KILL
from the collector. Both children are reaped and
every probe descriptor is closed on every path. Any other outcome is
`process_capability_unproved` before any status input is read and before any
OpenSSL spawn. The decision is by behavior, never by an OS label, a kernel
version, or the caller's user ID.

Limits that this rule states and does not remove:

- The fixed child still runs as root. It cannot leave its PID namespace, but
  a hostile child could ask a service of the host to start a process outside
  it, or write any file that root may write. A root process of the namespace
  that may trace the anchor could also undo the anchor's parent-death
  signal, so that a killed collector leaves that namespace alive; while the
  collector lives, its KILL ends the anchor all the same. The rule contains
  the processes of the fixed command, not the authority of root.
- A process that cannot die, for example one that is stuck in the kernel,
  keeps the anchor or a stray from becoming terminal. The invocation then
  holds.
- Inside its namespace the fixed child has process ID 2 and parent ID 0,
  while `/proc` stays the host's and shows the host's process IDs.
- The namespace setting belongs to the calling thread, and a kernel may
  refuse `unshare(CLONE_NEWPID)` to a process with several threads. The
  collector keeps exactly one thread.
- Creating a PID namespace needs root on Linux. Local and unprivileged tests
  replace the namespace steps with a stand-in and prove nothing about the
  kernel path; only a run as root on Linux does.

This rule changes no process-group signal, hold, direct-child reap, lock,
publication, public code, schema, reader, or retry authority.

The exact client verification argv is `/usr/bin/openssl verify -trusted
<selected-ca-fd> -purpose sslclient /dev/stdin`. The server argv is
`/usr/bin/openssl verify -trusted <selected-ca-fd> -purpose sslserver
-verify_hostname <fixed-server-name> /dev/stdin`. The selected descriptor
contains exactly the same observed bytes as the scope's selected anchor:
one PEM `CERTIFICATE` block with only bounded ASCII whitespace around it.
Every fixed P0s/P0t CA-role input is one selected certificate, not a bundle.
Zero or multiple certificate blocks, another PEM block, or non-whitespace
outside the block is completed `trust_anchor_count_mismatch` with null
certificate metadata and dependent `certificate_unavailable` verification.
The same rule applies to the runtime CA and each client trust copy. A later
anchor in the file cannot rescue a wrong first anchor. Broader host references
to a CA bundle do not redefine these status-role inputs. Future bundle
support requires reporting every trusted anchor and a versioned reader/schema
decision. No `-CAfile`, `-CApath`,
`-CAstore`, `-untrusted`, shell, path/purpose/hostname override, or ambient
trust/config environment is admitted. The child environment is fixed with
`LC_ALL=C`; `SSL_CERT_FILE`, `SSL_CERT_DIR`, `OPENSSL_MODULES`,
`OPENSSL_ENGINES`, and other inherited trust/config overrides are absent.
`OPENSSL_CONF=/dev/null` is fixed. `-trusted` excludes default trust sources:
a wrong selected anchor cannot be rescued by ambient trust. Unsupported
`-verify_hostname` or descriptor operands are incomplete. Positive target
capability is a later host-preflight fact, not assumed by local tests.

The OpenSSL response contract is whole-response and command-specific. A
completed result requires an admitted exit status and the complete admitted
stdout/stderr grammar; a recognized word embedded in extra or mixed output
has no standing. Fixed `x509` metadata success requires exactly one each of
subject, issuer, notBefore, notAfter, and one SHA-256 fingerprint field in
that order, with valid values and empty stderr. Public-key PEM success has
the complete `BEGIN PUBLIC KEY`/base64-lines/`END PUBLIC KEY` envelope and
final newline; DER success is one length-consistent ASN.1 SEQUENCE of at
least 64 bytes. Both require exit zero and empty stderr. The `x509 -text`
success boundary is narrower than a full certificate-text parser: exit zero,
empty stderr, a fixed `Certificate:\n    Data:\n` prefix, no carriage-return
or NUL byte, UTF-8 text, and a terminal `    Signature Algorithm: <token>`
line followed by exactly one of two complete signature-tail alternatives:
the existing one or more nine-space-indented lowercase hexadecimal signature
lines with no heading, or exactly one `    Signature Value:` heading followed
by one or more eight-space-indented lowercase hexadecimal signature lines.
The token matches `[A-Za-z0-9-]+`. Each alternative retains the existing
optional terminal colon and newline policy, requires consistent indentation,
and is anchored at end of output. A heading plus nine-space rows, eight-space
rows without a heading, mixed indentation, repeated or unknown headings, and
trailing bytes remain incomplete. The intervening certificate text is not
independently validated as a complete grammar; fixed SAN/EKU extraction
governs the role checks. The earlier bounded text-tail refinement is supported by
local synthetic public material and a retained OpenSSL 3.6.2 response; by
itself it did not qualify the target's reported OpenSSL 3.0.13 binary or the
complete collector run. A subsequent single nonroot synthetic target
observation captured 55 complete native tuples from OpenSSL 3.0.13: 39 were
accepted by the unchanged consumer, 13 were closed-grammar gaps, and three
later malformed-output controls were unreachable at current call sites.
This later evidence supports only the finite negative-response additions
below. It does not establish production material, root-context behavior,
complete P0t inventory, or service readiness. `verify` success requires
exit zero, empty stderr, and exactly
`/dev/stdin: OK\n` on stdout. A generic nonzero status never
means malformed certificate, malformed key, or failed chain.

The admitted malformed-material response has the shape first observed with
LibreSSL 3.3.6 on macOS: exit 1, empty stdout, and exactly two stderr lines.
For `x509`, the first is `unable to load certificate`; for `pkey`, it is
`unable to load key`. The second is a decimal thread identifier followed by
`:error:09FFF06C:PEM routines:CRYPTO_internal:no start line:`, the source
location, `:Expecting: `, and respectively `TRUSTED CERTIFICATE` or
`ANY PRIVATE KEY`, then one newline. The source location is the path of
`crypto/pem/pem_lib.c` in the Apple build that made `/usr/bin/openssl`, a
colon and a decimal line number. That path differs from one Apple build to the
next, so the collector fixes only its form: absolute, ending in
`/crypto/pem/pem_lib.c`, with no colon or control character in it.
The target 3.0.13 observation additionally admits exactly two command-kind
specific malformed tuples. For the fixed certificate metadata command, exit
1, empty stdout and stderr exactly
`Could not read certificate from /dev/stdin\nUnable to load certificate\n`
produce the existing `certificate_malformed` with null metadata and dependent
handling. For the fixed private-key-to-public-DER command, exit 1, empty
stdout and stderr exactly `Could not read key from /dev/stdin\n` produce the
existing `key_malformed`. Neither tuple admits the other command kind. Later
public-PEM, DER and text malformed outputs remain native-only qualification
controls and incomplete at their current call sites. No generic nonzero
failure is admitted.
The admitted fixture-proven chain failure is exit 2, empty stderr, and exactly
three stdout lines: `CN = <token>`,
`error 20 at 0 depth lookup:unable to get local issuer certificate`, and
`/dev/stdin: verification failed: 20 (unable to get local issuer certificate)`.
`<token>` matches `[A-Za-z0-9.-]+`; the final path must be the actual fixed
certificate operand. The additional fixture-proven expiry failure for all
four P0s chain checks has exit 2, empty stderr, and stdout exactly three
repetitions of `CN = Remote Alpha Internal Runtime Root CA\nerror 10 at 1 depth lookup:certificate has expired\n`,
then `CN = <DNS token>\nerror 10 at 0 depth lookup:certificate has expired\n`,
then `/dev/stdin: verification failed: 10 (certificate has expired)\n`.
The fixture-proven not-yet-valid server failure has exit 2, empty stderr,
and stdout exactly
`CN = <DNS token>\nerror 9 at 0 depth lookup:certificate is not yet valid\n/dev/stdin: verification failed: 9 (certificate is not yet valid)\n`.
The earlier compact OpenSSL-3-shaped failure remains: exit 2, empty
stdout, and stderr exactly
`CN=<DNS token>\nerror <code> at 0 depth lookup: <reason>\nerror /dev/stdin: verification failed\n`,
with its existing code/reason pairs `(20, unable to get local issuer certificate)`
and `(62, hostname mismatch)`. The latter requires `sslserver` with a nonempty
fixed hostname. The target 3.0.13 observation adds one exact three-line
envelope: exit 2, empty stdout, and stderr
`CN = <subject>\nerror <code> at <depth> depth lookup: <reason>\nerror /dev/stdin: verification failed\n`.
The six alternatives couple every field: code 20/depth 0/`unable to get local
issuer certificate`, code 10/depth 0/`certificate has expired`, and code
9/depth 0/`certificate is not yet valid` use a `[A-Za-z0-9.-]+` subject under
either `sslclient` or `sslserver`; code 10/depth 1/`certificate has expired`
uses exactly `Remote Alpha Internal Runtime Root CA` under either purpose;
code 26/depth 0/`unsuitable certificate purpose` uses a bounded subject under
`sslclient` only; code 62/depth 0/`hostname mismatch` uses a bounded subject
under `sslserver` with its nonempty fixed hostname only. Every admitted
negative tuple returns the existing completed `chain_failed`, even if a
separate certificate validity check already failed. The final operand is
always `/dev/stdin`. Each admitted response is a whole tuple. Code, depth, reason, subject and
context are not independent options. No cross-product, arbitrary RDN, CR/NUL, missing final
LF, changed operand, extra/reordered/repeated error block, warning, mixed
stream or unknown exit is admitted. These narrow grammars are bounded
responses, not a claim that all OpenSSL or LibreSSL versions emit them. An
unknown stack variant, code/depth, signal exit, truncated output, setup
failure or runtime grammar drift is incomplete and publishes no generation.
Raw child output never enters evidence.

The common collector contract is
`execution-substrate.remote-alpha.es-tls-status-collector/v1`. Each completed
record contains its exact scope schema, route, 32-character lowercase-hex
random generation, UTC `checked_at`, `finalized=true`, exact fixed role and
topology records, typed blocker codes, consistent `result.status`/`ok`,
explicit false flags for renewal, backup, material generation/installation,
service restart, and post-renewal probe, and disclosure flags. Completed
`pass` and completed typed `fail` are both accepted observations. Topology
mismatch, missing or malformed fixed config, missing/malformed/expired/not-yet
valid cert, missing key, key mismatch, chain failure, or P0t AGS exclusion
may be completed failure evidence. No raw stdout/stderr, raw config, private
key or key digest, environment value, arbitrary path or command, renewal
backup, or rollback field is allowed. Fixed public certificate paths are
allowed only as frozen scope labels.

The v1 completed-record code vocabulary is closed: topology checks use
`pass`, `absent`, `config_missing`, `config_malformed`,
`topology_mismatch`, `topology_overlap`, `related_config_malformed`, or
`ags_scope_present` according to the fixed check ID; certificate roles use
`pass`, `certificate_missing`, `certificate_malformed`,
`trust_anchor_count_mismatch` only for CA roles, `certificate_expired`,
`certificate_not_yet_valid`, `san_missing`, `san_mismatch`, `eku_missing`, or
`eku_mismatch`; key pairs use `pass`, `certificate_unavailable`,
`key_missing`, `key_malformed`, or `key_mismatch`; and chain
checks use `pass`, `certificate_unavailable`, or `chain_failed`. The reader
requires each record's `status` and code to agree, exact check IDs and
cardinalities, typed public metadata, and blocker set equality. Unsafe or
unprovable config, certificate, and key reads are incomplete observations;
they emit no completed unreadable code.

`Bounded slice rule` semantic table for collector self-validation and reader
acceptance (the certificate record has no `exists` field):

| Record | Required semantic relationship |
| --- | --- |
| Topology | The exact scope-specific ordered check IDs and code sets apply. A required-config check uses only `pass`, `config_missing`, or `config_malformed`. The one optional related-config check uses only `status=pass, code=pass`, `status=pass, code=absent`, or `status=fail, code=related_config_malformed`. A binding or URL check uses only `pass` or `topology_mismatch`. An affected disjointness or exclusion check uses `config_missing` if a required input is missing, or `related_config_malformed` if an input is safely present but malformed; it cannot pass in either case. When all inputs are valid or explicitly safe absent, that check uses its fixed overlap/exclusion code or `pass`. |
| Certificate | Each fixed label binds exactly one scope, public path, and CA/server/client role. `certificate_missing` and `certificate_malformed` have `status=fail` and null date, digest, and SAN/EKU metadata. A CA-only `trust_anchor_count_mismatch` has the same null metadata and means the observed CA bytes did not contain exactly one isolated PEM certificate. Every securely parsed certificate has valid UTC `not_before` and `not_after`, `not_before <= not_after`, all five 64-character SHA-256 fields, and boolean validity flags. One captured UTC `checked_at` governs every role: `expired` is exactly `checked_at > not_after` and `not_yet_valid` is exactly `checked_at < not_before`; equality at either boundary is valid. CA SAN/EKU flags are null; client SAN is null; server SAN and server/client EKU are boolean when present and null only for the respective missing extension. `pass` requires both validity flags false and all applicable role flags true. Failure codes follow validity, then server SAN, then server/client EKU precedence and agree with the reported flags. |
| Key pair | A label binds its one fixed certificate/key relationship. `certificate_unavailable` is possible only when that certificate has no parsed public key hash. Otherwise the fixed key outcome determines `key_missing`, `key_malformed`, `key_mismatch`, or `pass`; `matches` is true exactly for `pass`. |
| Verification | A label binds its one fixed CA, leaf, purpose, and server hostname or empty client hostname. `certificate_unavailable` is possible only when the CA or leaf has no parsed certificate hash. Otherwise only admitted whole-response OpenSSL output determines `chain_failed` or `pass`. |
| Aggregate | Every nested record has its exact field set and no unknown field. Each code belongs to its check type and scope, with `pass` iff its status passes. `blockers` is exactly the sorted distinct set of failed record codes. Overall `pass`/`ok=true` requires every child pass; overall `fail`/`ok=false` requires a failed child and its exact blockers. The collector uses this same validator before publication; any contradiction is incomplete and publishes nothing. |

The evidence commit rule is post-cleanup canonical publication. Before it,
all stage cleanup, status work, OpenSSL reaping, encoding and one-MiB check,
exclusive no-follow temporary write/fsync, temporary mode/identity validation,
and existing-target validation finish. HUP/INT/QUIT/TERM handlers only latch
the first signal; they do no I/O or asynchronous raise. The collector blocks
them and checks both latch and pending set before replacement. A pre-boundary
signal removes only the proven invocation temporary and publishes no new
generation. Once exclusive temporary creation succeeds, one cleanup owner
covers the first `fstat`, mode changes/checks, writes, file fsync, size and
identity checks, existing-target validation, signal closeout, and replacement.
On a pre-replacement failure it closes the temporary descriptor and unlinks
only after revalidating that entry as its own invocation temporary. If this
identity cannot be proved, bounded protected diagnostic residue remains and
the prior canonical generation is unchanged. Successful `os.replace` through
the verified directory is the
last evidence operation; `os._exit(0)` follows immediately, without required
cleanup, callback, directory fsync, post-verify, or machine output. Thus the
record is atomically visible but has no crash-durability claim. After reboot
or uncertain persistence, run a fresh observation. Exit zero means a record
was published, not that TLS passed; facade/transport acknowledgment is a
separate fact.

A reader accepts only via descriptor-first ancestry and canonical-file
checks: exact owner/mode/type/link/ACL, size bound, a complete read equal to the
pre-read file size, stable descriptor metadata and entry identity after the
read, strict JSON decoding that rejects duplicate keys, non-finite
constants, and parsed non-finite numeric values, exact schema and collector
id, `finalized=true`, expected scope and route, 32-character lowercase-hex
generation different from the pre-run snapshot, UTC `checked_at` at most five
minutes old and no more than thirty seconds future, exact fields, role labels,
cardinalities and enum values, consistent result/non-effect flags, and no
unknown fields. Completed `fail` is accepted failure evidence. An unchanged
old generation cannot satisfy a new attempt. The pre-run generation snapshot
uses the same complete-read and stable-file checks before it can be used for
comparison. Route exit plus file presence is
insufficient. No monitor or scheduler consumes this record in this tranche.
Publication existing-target checks, `check_existing`, the pre-run generation
snapshot, and `read_accepted_status` share one canonical-summary regular-leaf
primitive. After no-follow protected ancestry verification it inspects the
final entry without following it, rejecting FIFO, socket, directory, device,
symlink, hard-link anomaly, or unsafe owner/mode/link count before read-open.
Only an observed regular leaf opens with
`O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK`. Immediate `fstat` must match the
pre-open identity and governed metadata. Reads use only that descriptor under
the one-MiB bound, require complete stable bytes, and recheck descriptor and
pathname identity afterward. A regular-to-FIFO, symlink, or different-regular
swaps cannot block or pass. Only a safely absent leaf uses the exact governed
absent behavior. An incomplete check or snapshot publishes no new generation;
reader rejection is bounded.

Old `/var/tmp/execution-substrate-remote-alpha/*tls*summary*.json`, old
`*-renew-summary.json`, blocked-candidate summaries, and renewal backups are
historical only: no migration, copy, deletion, overwrite, symlink, fallback,
current status, or renewal/rollback authority. Status validation is static
and fake only. No live SSH, sudo, host config/certificate/key read, service,
Docker, Nomad, IM, CP, P0t package, or host-preparation effect belongs here.

### P0t First-Rejection OpenSSL Grammar Diagnostic

`Bounded slice rule` inside the P0s/P0t reopened seam: the fixed
`recovery-session es-governance-tls-grammar-diagnostic` nonpublishing route is separate from
the two status routes above. It is execution-governance only and records a
newly observed first rejection at one of the existing ten direct
`unexpected_openssl_grammar` guards. It does not reconstruct the consumed
attempt, publish P0t status, prove TLS health/readiness, or grant renewal or
service restoration. Retire or explicitly re-justify this route after the
installed-response issue is resolved and required status observation can
complete. The facade remains a Temporary compatibility edge.

The diagnostic route has only the existing validated `--ssh-target` and
visible `--interactive-tty` live operands, plus contact-free `--verify-only`.
Verify-only checks its single fixed local collector source and worst-case
source-controlled command/custody construction with zero transport, sudo,
native OpenSSL or host-material dispatch. Live use retains real terminal stdin
and visible foreground sudo; no cached sudo/NOPASSWD requirement, password
relay, TTY capture, weakened SSH policy or arbitrary scope/path/argv/entrypoint
is introduced. At most one stage SSH, one source SCP and one interactive SSH
are dispatched; the fixed command stays at most 32768 bytes. The exact
`/tmp/.es-tls-status-[0-9a-f]{32}` one-file stage, measured device/inode,
source digest, no-follow type-first checks and identity-safe root-only disposal
remain in force. An unproved or substituted stage is retained as residue, not
executed or broadly cleaned. Root loads only verified bytes already in memory
under a distinct diagnostic marker and non-`__main__` synthetic module name;
the old status marker and `ES_TLS_STATUS_FAILURE_V1` emitter are not installed
for this branch. A source/custody/load uncertainty has no detailed result.

The diagnostic parent calls only `open_status_dir`, new
`open_existing_scope_lock`, `validate_process_capability`, the production
`preexisting_generation` reader, then `diagnose_first_rejection` if the fresh
snapshot is `ABSENT`. The new lock adapter requires an initially no-follow
root:root regular single-link `0600` size-zero existing lock, opens only its
fixed name through the verified status descriptor with
`O_RDWR|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK`, checks governed extended access
and full descriptor/path identity before and after `flock(LOCK_EX|LOCK_NB)`,
and never creates, truncates, writes, chmods, chowns, fsyncs, unlinks or
explicitly unlocks it. A missing/unsafe/replaced/held/unproved lock fails
before material work; flock error does not prove contention. Ownership starts
as soon as open succeeds. Every acquired descriptor gets at most one explicit
close attempt; a failed lock close remains sticky while the independently
owned status descriptor is still closed. Child/member/selected-anchor/input
obligations settle before lock release, including existing unresolved owner
holds; no blanket timeout or double-close rescue is added. The prior reader
may read present canonical evidence to refuse it; no canonical, lock or
summary namespace change is made by the diagnostic.
The shared protected-summary reader's one canonical-leaf close attempt marks
disposition unproved and re-raises the same close failure, including
`FileNotFoundError` and interruptions. This is the sole explicit exception to
the original 53-function freeze: its close bookkeeping changes, while the
other 52 original functions remain exact. A successful close never clears an
earlier unproved marker. A settled prior read/metadata failure with successful
close retains its existing `incomplete_other` path after independent lock and
status closeout; the diagnostic does not blanket-suppress prior-reader errors.

The finite traversal reuses `collect_topology` (all four fixed config paths),
then four cert roles, two key-pair roles and two verify roles in existing
execution-governance order. It keeps the exact fixed input snapshots,
OpenSSL argv/environment, selected CA, strict parser predicates, typed
missing/malformed/dependency results and one behavior-based capability child.
Only optional invocation-local context at `cert_metadata`, `cert_role`,
`key_pair` and `verify_chain` observes a returned native tuple after an
unchanged direct guard rejects. At most eighteen attempted fixed calls are
counted, including a pre-spawn attempt and excluding capability children;
first rejection stops later native calls. The all-success graph never reaches
status `collect`, generation, `main`, `encode_document`, `publish`, summary
temp, canonical replacement or publisher `os._exit(0)`. The unchanged
capability child's `os._exit(child_code)` remains required.

After proved source/stage and all child, input, lock and status closeout, root
alone may write one strict ASCII terminal line of at most 2048 bytes including
LF, prefixed `ES_TLS_GRAMMAR_DIAGNOSTIC_V2 `. The closed body includes source
digest, fixed scope, one of `first_grammar_rejection`,
`no_grammar_rejection_reached`, `incomplete_other`, 0–18 attempted fixed-call
count and a coupled first-rejection shape only for that outcome. Its ten site
IDs, seven operation IDs, role/predicate coupling, stream byte/line/UTF-8/LF/
CR/NUL flags, closed exit class and closed verify token are checked with
standard-library code. Recognized verify lines are counted in each original
native stream, requiring exactly one complete LF-terminated occurrence;
cross-stream fragments, repeated identical lines and multiple recognized
lines yield `other`. The formatter rejects impossible LF/non-LF byte
capacity. A specific token must fit one of its two admitted ASCII literal
lengths including LF in one original stream after all other LF bytes are
charged. Any unterminated tail is nonempty, and distinct CR, NUL and invalid
UTF-8 evidence occupies non-LF bytes outside that literal. A sole complete
line without a tail has exactly an admitted literal length and no nonliteral
flag or residual byte. These necessary checks do not reconstruct or
authenticate native bytes from counts.
For `verify_success_stderr_nonempty`, the private formatter requires the full
shape of exact ASCII stdout `/dev/stdin: OK` plus LF: 15 bytes, one line,
nonempty, valid UTF-8, final LF, no CR and no NUL. It does not impose that
shape on `verify_success_stdout_not_exact`, because different bytes can have
identical shape. Private `schema_version` and `scope` have exact string types
before literal comparison; equality-overloaded subclasses are refused.
JSON Schema annotations alone do not enforce these relations. Raw native stdout/stderr, PEM/DER, key/config contents and digests,
subjects/SANs/serials/fingerprints, paths/PIDs, provider text and exceptions
never enter the advisory. Unknown/context-invalid observations map only to a
closed `other` token or refusal, never new parser acceptance. No terminal
retry, tee, file fallback or inherited stream-mode change is allowed. A
completed diagnostic exit acknowledges only diagnostic completion; an
incomplete/transport failure leaves remote phase uncertain. Neither line nor
exit is a protected record, status acceptance, live identity proof, retry
permission, or restoration authority.

The current private diagnostic identity is
`es-p0t-openssl-grammar-diagnostic/v2` for every outcome and first-rejection
site. Its v1 schema and consumed v1 observation remain historical. Only a
first `VERIFY_FAILURE_ENVELOPE_UNADMITTED` receives `verify_projection` from
the already returned tuple. The fixed argv, selected anchor, status parser,
traversal, ownership, closeout and single terminal writer are unchanged.
Each original stream is split only at LF. Its complete lines retain order and
repetitions as `known` (closed code/depth/reason in context),
`context_invalid_unclassified` (no code/reason disclosed),
`unknown_numeric` (canonical code 1–999 and depth 0–9 only), `unclassified`
error-like, exact `terminal`, or `opaque` (including subject-like lines).
Unknown-numeric framing requires a 1–128-byte printable ASCII reason, which
is never emitted. An unterminated tail is separately `error_like_unclassified`
or `opaque`. Both streams retain all six kind counts, complete-line counts,
tail kinds, `known_count` and `recognized_literal_count`. Up to eight complete
lines globally retain both full sequences; above eight both sequences are
empty with explicit cap and incompleteness flags while counts still cover all
bounded bytes. Exact type/field, legacy token and predicate, count/shape,
classified-byte range and nonliteral CR/NUL/invalid-UTF-8 capacity checks
refuse contradictions. A specific legacy token requires one recognized,
context-valid literal; a single context-invalid literal takes the existing
context predicate only when the higher-priority exit and placement predicates
do not apply. Capped counts support only derivable relationships. The
2048-byte single-line bound refuses overlong v2 output without truncation or
v1 fallback. Structural consistency does not authenticate native text or
identify the prior five-line failure.
For exit two with both original streams nonempty, one context-invalid literal
cannot form an admissible advisory: placement retains priority, the unchanged
producer's specific wrong-context token fails the existing formatter, and a
substituted `other` token also fails even above the eight-line sequence cap.
Counts preserve this contradiction when ordered sequences are absent. No
native-response alternative or source-side predicate changes.

### P0u Mac-Side Operator Healthcheck TLS Status/Renew Recovery Session

`Bounded slice rule`: P0u implements exactly one bounded Remote Alpha
host-local operator healthcheck client TLS helper pair and exactly two
Mac-side recovery-session routes:

- `scripts/remote_alpha_operator.sh recovery-session
  operator-healthcheck-tls-status --ssh-target <target> --interactive-tty`
- `scripts/remote_alpha_operator.sh recovery-session
  operator-healthcheck-tls-renew --ssh-target <target> --interactive-tty
  --execute-renew`

P0u validation is static and fake SSH/SCP only. It does not run live SSH, sudo,
live OpenSSL against the remote host, Vault, reset, unseal, workload-auth
bootstrap/check, runtime identity summary, Infrastructure Manager refresh,
support-bundle collection, CP proof, SPIRE or Nomad mutation, ES binary
deployment, ES service restart, or network-dependent integration tests. The
route is separate from IM, CP, Vault, SPIRE, Nomad, workload-auth, reset,
unseal, runtime identity, ES service TLS renewal, ES governance TLS renewal,
and general deployment.

Covered topology and fixed paths:

- `/etc/execution-substrate/tls/operator-client-cert.pem`
- `/etc/execution-substrate/tls/operator-client-key.pem`
- `/etc/execution-substrate/tls/combined-service-ca-bundle.pem` only as the
  configured healthcheck server CA bundle for safe mTLS probes
- ES config only to identify the ES server client CA used for operator-client
  certificate verification

Identity rule:

- The current ES authorization allowlist accepts the repo-owned operator path
  `spiffe://execution.internal/operator/local`.
- The previously observed `spiffe://execution.internal/operator` SAN is a
  legacy mismatch for current authorization semantics and must be reported as
  needing renewal.
- Any future renewed operator healthcheck client certificates use subject
  `CN=client.operator` and SAN
  `URI:spiffe://execution.internal/operator/local`.

Status behavior:

- `operator-healthcheck-tls-status` is non-mutating.
- It reports public certificate fields only: subject, issuer, SAN, EKU,
  notBefore, notAfter, expired/not-yet-valid status, file SHA-256, public
  fingerprint, and public-key fingerprint.
- It confirms operator cert/key public-key match without printing private keys.
- It verifies the operator certificate against the ES server client CA bundle
  when that topology is configured.
- It may probe `/health` and `/v1/executions:contract` only with the configured
  healthcheck env and only when the URLs are safe non-mutating local HTTPS
  targets. Probe response bodies are not recorded.
- The `/health` probe passes only when ES answers it as ready: HTTP 200 with
  `"status": "healthy"` and `"ready": true`. A 200 alone is not enough,
  since ES answers `/health` with 200 also while it is not ready.
- The contract probe passes only when ES answers it with HTTP 200. Any other
  status, another 2xx or a redirect included, fails either probe.

Renew behavior:

- `operator-healthcheck-tls-renew` requires explicit `--execute-renew`.
- Both status and renew require visible `--interactive-tty` and
  `--ssh-target <target>`.
- The Mac-side facade stages only
  `scripts/remote_alpha_operator_healthcheck_tls_renew.sh` and
  `scripts/internal/remote_alpha_operator_healthcheck_tls_renew.sh`.
- The remote command invokes only `--status` or `--execute-renew` through
  `ssh -tt`; it passes no helper override flags.
- Before `sudo` may ask for a password, the remote command enters the stage
  folder that this run made and starts the helper by its name inside it. When
  that folder is gone or replaced by then, nothing runs.
- Current renewal is design-blocked because no authoritative Remote Alpha CA
  custody/signing topology exists for this host-local operator client
  identity.
- The helper must not assume a retained remote CA private key such as
  `/etc/execution-substrate/tls/runtime-ca-key.pem` and must not accept ad hoc
  signing material.
- It fails closed with `unsupported_signing_topology` before backup, install,
  service restart, or post-renew probes.
- It records explicit next-step text requiring a future documented CA
  custody/signing design.
- It does not restart ES; client certificate renewal is recorded as not
  requiring service restart in this bounded route.
- Status and renew remove the helper's private temporary folder when the
  helper ends, also when it fails or a signal such as Ctrl-C stops it.

Summary/evidence behavior:

- The canonical summary remains remote at
  `/var/tmp/execution-substrate-remote-alpha/operator-healthcheck-tls-renew-summary.json`.
- The schema is
  `execution-substrate.remote-alpha.operator-healthcheck-tls-renew-summary.v1`.
- The summary is evidence/projection only, never authority and not an IM input.
- The operator facade must not print full summary JSON and must not copy the
  summary back to Mac `.out`.
- Allowed summary fields include paths, byte counts, public certificate
  metadata, certificate file SHA-256, public fingerprints, validity windows,
  identity classification, key-public-digest match status, verification
  statuses, unsupported-signing-topology failure classification, next-step
  text, not-run backup/install/probe metadata, and explicit non-claims.
- Forbidden summary/output content includes private key PEM bodies, full
  certificate PEM bodies, private-key backup digests, Vault tokens, root
  tokens, unseal keys, client tokens, JWT-SVID payloads, API keys, passwords,
  proof secrets, terminal transcripts, support-bundle content, raw retained
  bundles, raw workspace contents, and raw secret-bearing command output.

Allowed flags for P0u are:

- `--help`
- `--ssh-target <target>`
- `--interactive-tty`
- `--execute-renew` only for `operator-healthcheck-tls-renew`

P0u must reject:

- `--host-local`
- `--dry-run`
- `--check-only`
- `--status`
- `--scope`
- `--apply`
- `--execute-reset`
- `--unseal-only`
- `--post-unseal-check`
- `--execute-bootstrap`
- `--prepare-summary-path`
- `--prepare-config-readability`
- `--prepare-spire-bundle-read`
- `--interactive-sudo`
- `--governed-smoke-command`
- helper override flags
- output or summary path overrides
- TLS/config/path overrides
- arbitrary commands
- unknown flags
- duplicate flags
- extra positional arguments
- equals-form options
- secret-like arguments, including private keys, root tokens, unseal keys,
  client tokens, Vault tokens, JWT-SVID payloads, API keys, passwords, proof
  secrets, and secret payloads

P0u tests:

- status detects an expired operator certificate
- status detects a valid operator certificate
- status detects the legacy `spiffe://execution.internal/operator` URI mismatch
- renew mode refuses without `--execute-renew`
- renew/status modes refuse without `--interactive-tty` and `--ssh-target`
- secret-like arguments fail before staging
- fake SSH/SCP tests prove exactly the fixed public/internal operator
  healthcheck TLS helper pair is staged
- fake renew tests prove private key PEM bodies are not printed or persisted to
  summaries
- fake renew tests prove `unsupported_signing_topology` before backup,
  install, service restart, or post-renew probes
- fake/static renew tests prove no retained remote CA private key is required
- docs tests preserve non-authority, non-production, non-IM, and non-CP claims
- existing P0s/P0t service and governance TLS tests remain passing

Stop conditions for P0u:

- the needed operator identity would not be
  `spiffe://execution.internal/operator/local`
- staging the route requires more files than the fixed helper pair
- helper override flags are accepted
- private keys or full certificate PEM bodies are printed or copied into
  summaries, reports, `.out`, support bundles, retained bundles, raw workspace
  output, or Codex output
- the route touches Vault, SPIRE, Nomad, workload-auth, runtime identity,
  reset/unseal, IM refresh/support-bundle collection, CP proof, ES service
  restart, or generic deployment/provisioning/reconciliation
- generated artifacts appear outside the documented remote summary/backup path
  or test temp fixtures

P0u remains bounded ES Remote Alpha proof/support workflow glue only. It is not
generic TLS deployment, not Infrastructure Manager reconciliation, not Control
Plane authority, not Vault/SPIRE/Nomad authority, not workload-auth or runtime
identity authority, not production readiness, and not Remote Alpha production,
deployment, provisioning, or reconciliation architecture.

### External TLS Single-Use Incident Authorization

`Bounded slice rule`: ES records one documentation-only incident authority in
`.docs/system_overview/remote_alpha_external_tls_one_time_incident_contract.md`.
Report-derived certificate-validity failures are an incident input, not live
repository truth; read-only inventory must establish the prior state before
effect. The authority covers one proof/support host, incident, execution, and
fresh role-separated external family. It is separate from internal service and
governance TLS, adds no operator route, and leaves reusable P0u renewal blocked
with `unsupported_signing_topology`.

Remote Alpha remains bounded proof/support infrastructure. ES acceptance
precedes any separately governed IM projection, and neither IM nor MA gains
recovery authority. Terminal closure must remove or convert this active
authorization and its tests and remove the four P0u cross-references.

### P0v Operator Healthcheck TLS Noninteractive Status Implementation

`Bounded slice rule`: P0v implements the ES-owned read-only operator
healthcheck TLS noninteractive status route:

```text
scripts/remote_alpha_operator.sh recovery-session operator-healthcheck-tls-status-noninteractive --ssh-target <target> --format json
```

The authoritative route contract is
`.docs/remote_alpha_operator_healthcheck_noninteractive_status.md`.

P0v chooses a new route id, `operator-healthcheck-tls-status-noninteractive`,
instead of adding a mode flag to the current interactive
`operator-healthcheck-tls-status` route. The existing interactive route remains
the current implemented foreground operator route with required
`--interactive-tty`, local stdin/stdout TTY preflight, `ssh -tt`, visible
sudo/password prompt behavior, fixed helper-pair staging, and remote summary
retention. P0v does not change P0u behavior or MA route metadata.

The implemented route contract requires:

- no local stdin/stdout TTY requirement
- no pseudo-TTY creation
- no prompt-capable SSH or sudo path
- fixed Bash facade argument parsing and contact-free local prerequisite checks
- a dedicated checked-in local Python runtime as the sole final JSON emitter
- a fixed checked-in remote Python collector streamed over SSH stdin
- no Bash JSON assembly and no fallback emitter
- fail-closed behavior when noninteractive auth is not already ready
- no password storage or replay
- no certificate, key, trust bundle, profile, env, support-bundle,
  retained-bundle, proof artifact, SQLite state, or remote-state mutation
- no remote helper staging and no remote summary mutation
- JSON-only bounded status evidence using schema
  `execution-substrate.remote-alpha.operator-healthcheck-tls-status-noninteractive.v1`
- internal remote protocol
  `execution-substrate.remote-alpha.operator-healthcheck-tls-status-noninteractive.remote.v1`
- no raw stdout/stderr transcripts, helper transcripts, SSH transcripts, PEM
  bodies, private keys, env values, endpoint secrets, remote paths, raw logs,
  TLS/SPIFFE/Vault material, connector/workspace/org IDs, raw payloads,
  support-bundle content, retained-bundle content, or unsafe local paths
- evidence/projection-only semantics for CP, IM, MA, Bridge, and Coordinator
  consumers

No fallback emitters are allowed. ES machine-readable route JSON is promised
only after declared route prerequisites pass. Missing local runtime, local
`ssh`, fixed runtime source, or fixed collector source is a contact-free exit
`2` refusal, not ES route-output fallback. The Bash facade performs no SSH,
SCP, sudo, staging, cleanup, or summary behavior for P0v.

Failure classes include `noninteractive_auth_required`,
`ssh_batch_mode_failed`, `remote_status_unavailable`,
`cert_metadata_expired`, `cert_metadata_not_yet_valid`,
`trust_chain_unavailable`, `trust_chain_failed`, `identity_mismatch`,
`key_pair_mismatch`, `unexpected_output_shape`, `forbidden_output_material`,
and `remote_status_failed`.

P0v status evidence remains non-authoritative. CP consumes nothing in this
tranche; IM consumes nothing in this tranche; MA consumes, invokes, and
schedules nothing in this tranche; Bridge invokes and synthesizes nothing in
this tranche; Coordinator consumes nothing in this tranche.
Bridge/MA/CP/IM/Coordinator must not wrap missing ES prerequisites into ES
status truth. Route metadata records `requires_interactive_tty=false`,
`supports_noninteractive=true`, `current_status=implemented`, and
`scheduled_execution_allowed=false`. CP diagnose rerun and IM profile-lineage
refresh remain future owning-repo tranches.

Stop conditions for P0v:

- the route would require a local TTY, pseudo-TTY, SSH prompt, sudo prompt, or
  password storage/replay
- the route would need fallback JSON assembly because local runtime, schema, or
  redaction prerequisites are unavailable
- the route would stage helpers, mutate a remote summary, or mutate certificate,
  key, trust, profile, env, support, retained, proof, SQLite, or remote state
- bounded JSON redaction cannot be guaranteed
- forbidden output material or unsafe path/token/env/cert/log content could be
  emitted or retained
- the route would be treated as renewal, CP run-control truth, ES runtime
  truth, IM authority, MA authority, Bridge authority, production readiness,
  live proof, operational acceptance, or infrastructure reconciliation truth

### Remote Alpha Maintenance Monitor Boundary

This section is documentation/contract alignment only. It does not implement a
monitor, create a new project, add a scheduler, invoke helpers, run proof, or
renew anything.

`Bounded slice rule`: a future Mac-side Remote Alpha maintenance project may
exist only as scheduler, notifier, local-evidence summarizer, and allowlisted
invoker of ES-owned commands. ES remains the owner of all Remote Alpha status,
renewal, repair, helper routing, topology validation, mutation semantics, and
route contracts.

External schedulers may invoke documented allowlisted ES commands, but they may
not define command semantics, infer route eligibility from implementation
details, bypass ES topology checks, construct helper paths from user input,
pass secrets through args/env/logs/notifications, or become ES runtime
authority, IM readiness/provenance authority, CP run-control authority, a
hidden remote reconciler, or broad provisioning automation.

Remote Alpha remains bounded proof/support posture only. Maintenance summaries,
helper summaries, support bundles, proof summaries, IM readiness reports, and
CP warnings are evidence/projection/diagnostics. They are not production
readiness, deployment authority, lifecycle truth, renewal authority, or run
authority.

Maintenance route eligibility:

| Route | Read-only monitor | Operator-approved renewal now | Future automatic renewal | Boundary |
| --- | --- | --- | --- | --- |
| `es-service-tls-status` | future candidate; no current monitor | not a renewal route | not a renewal route | non-mutating ES-owned status over ARS/AGS/ES artifact-registry TLS; fresh reader acceptance required |
| `es-service-tls-renew` | held | held | held | no supported renewal dispatch or monitor authority |
| `es-governance-tls-status` | future candidate; no current monitor | not a renewal route | not a renewal route | non-mutating ES-owned status over ES -> EGS execution-governance TLS; fresh reader acceptance required |
| `es-governance-tls-renew` | held | held | held | no supported renewal dispatch or monitor authority |
| `operator-healthcheck-tls-status` | eligible | not a renewal route | not a renewal route | non-mutating status over the host-local operator client certificate |
| `operator-healthcheck-tls-renew` | blocked/status-only | not eligible | blocked | missing authoritative CA custody/signing topology; future identity must be `spiffe://execution.internal/operator/local` |
| binary deployment check | eligible | not a renewal route | not eligible | check-only deployment evidence; no monitor-driven apply |
| binary deployment apply | evidence may be summarized after an operator-run helper | not eligible through a monitor | not eligible | deployment/provisioning-like mutation, not maintenance renewal |
| workload-auth check | eligible | not a renewal route | not eligible | evidence/projection only |
| workload-auth bootstrap | evidence may be summarized after an operator-run helper | not eligible through a monitor | not eligible | authority-bearing Vault/bootstrap surface, not renewal |
| runtime identity summary | eligible | not a renewal route | not eligible | monitorable evidence only; not runtime identity authority |

Automatic renewal eligibility requires all of the following before a route can
be marked eligible: route-specific docs, route-specific tests, audit evidence,
idempotence, backup-before-replace, post-renew verification, fail-closed
topology and capability behavior, explicit no-secret monitor-controlled
surfaces, explicit notification/audit records, and an ES-owned helper that
defines the full mutation semantics. No route may become auto-renew eligible by
inference from an existing helper.

Stop conditions for the future monitor:

- any doc or implementation implies the monitor owns ES renewal semantics
- any route becomes auto-renew eligible without route-specific docs, tests, and
  audit gates
- any renewal requires secrets in monitor-controlled args, env, logs, evidence,
  or notifications
- any scheduler behavior becomes a hidden remote reconciliation loop
- binary deployment apply, workload-auth bootstrap, CP proof, IM refresh, or
  support-bundle collection is treated as renewal authority
- operator healthcheck renewal proceeds before CA custody/signing topology is
  documented

### Historical P0d interactive validation evidence — superseded and non-authoritative

This is a superseded historical record, not a current-status section or an
invocable helper contract. It grants no current readiness, migration, apply,
cleanup, or reclamation authority. The P0d interactive validation artifact directory
`.out/remote-alpha-m75q-p0d-alpha-compat-interactive-20260524T033740Z` is
operator-workstation-to-remote interactive-sudo validation evidence only. It is
generated output, not tracked source, not design authority, and not an ES, CP,
or IM authority surface.

The reported run validated the P0d operator route handoff to the staged
writable-state readiness helper, remote temporary staging, checker execution,
readiness and staging-record artifact schemas, transient-staging cleanup
evidence, and the secret-like redaction scan. The readiness record used schema
`execution-substrate.remote-alpha.es-writable-state-readiness.v1`,
`operation_mode=check_only`, `non_mutating=true`,
`checker_mode=alpha-compat`, `overall_classification=warning`,
`blockers_count=0`, and `warnings_count=2`. The staging record used schema
`execution-substrate.remote-alpha.es-writable-state-readiness-stage-provenance.v1`,
`sudo_mode=interactive`, `staging_occurred=true`, `checker_ran=true`,
`sudo_unavailable=false`, `wrapper_exit_code=0`, `checker_exit_code=0`,
`transient_staging_removed=true`, and
`staging_retained_for_diagnostics=false`.

The evidence did not validate the default noninteractive `sudo -n` path. It
did not prove governed execution, CP orchestration, production readiness, Vault
workload authentication, IM authority, submit readiness, runtime-profile
readiness, retained-result readiness, or Remote Alpha deployment architecture.

Digest summary for the untracked evidence files:

- `es-writable-state-readiness.json`: sha256
  `ab52a79b478877368dd4613430c1eaf30498f9f25363912d5593fbae67ec718e`,
  290018 bytes.
- `es-writable-state-readiness-helper-staging-record.json`: sha256
  `dac32b552d6da8b39411839099a3f704e6d70890da147caf2bccbad10a4c59e7`,
  5245 bytes.

## Remote Alpha User Caller Identities

`Bounded slice rule`: the Remote Alpha box may give a named person or agent
its own API caller identity, `spiffe://execution.internal/user/<name>`, so
that it calls AGS and ES as itself instead of borrowing the operator or
Control Plane certificate. The first name is `user/claude` (decided by the box
owner on 2026-11-23); later users follow the same `user/<name>` form. One
operator-owned helper, `scripts/remote_alpha_user_identity.sh`, mints and
installs these identities. The slice adds one product rule, the namespace
issuer binding of AGS and ES (`.docs/system_overview/contracts.md` section
3A, configured in `security.namespace_issuers`), and changes no other ES,
AGS, ARS or EGS code, contract, route or refusal; everything else it changes
is a Remote Alpha box file.

A `user/<name>` identity is an API identity only. It is not a Unix account,
gives no SSH or sudo access, and is unrelated to any Unix login of the same
name on the box (the box login `claude` is a separate grant). Removing someone
entirely means revoking both.

### Modes

Box modes run as root on the box and change nothing without `--apply`:

- `status`: read-only report of the user CA, the registry, both client CA
  files (including any other user CA in them), the namespace bindings, the
  `user/` entries in both allowlists in every spelling, workload grant rules
  that name an inactive user, unfinished revocations, and the AGS and ES
  units.
- `init-ca [--replace] [--apply]`: create the user CA once. It touches no
  service file. `--replace` replaces it with a new CA, only while the old one
  is in neither client CA file, bound by neither service, no `user/` entry is
  in either allowlist, no name is active and no revocation is unfinished;
  every revoked name stays revoked.
- `issue --name <name> --csr <file> --out <file> [--apply]`: sign one leaf
  certificate for `user/<name>` from a CSR made on the caller's machine.
- `allow --name <name> [--apply]`: install the user CA as a client trust
  anchor if it is not installed yet, bind the `user` namespace to it in the
  AGS and ES `security.namespace_issuers`, add the exact prefix
  `user/<name>` to the AGS and ES allowlists, and restart `ags.service` then
  `es.service`. It adds no workload grant rule (see "Network grants for user
  callers").
- `revoke --name <name> [--apply] [--remove-ca]`: mark the name revoked for
  good, remove every entry for `user/<name>` from both allowlists (repeated
  copies and spellings with extra leading or trailing slashes included) and
  every workload grant rule whose `publisher_principal` or
  `caller_principal` is `spiffe://execution.internal/user/<name>` or a path
  below it, and restart both services. `--remove-ca` also retires the CA and
  removes it from each client CA file that holds it, then the `user` binding
  of each service whose file no longer holds it; it is refused while any
  other name is active or any other `user/` entry remains. Once the CA is
  retired, every `revoke` finishes that removal from wherever an earlier run
  stopped or failed.

Caller modes run as the caller (refused as root), on the machine that will
call AGS and ES, and support the Mac's `/usr/bin/python3` (3.9) and its
LibreSSL `openssl`:

- `request --name <name> [--renew]`: generate the caller's RSA-3072 key and a
  CSR with subject `CN=<name>` in
  `~/.config/execution-substrate/callers/<name>/` (directory `0700`, key
  `0600`). `--renew` puts a new key and CSR in `pending/` next to the
  current ones.
- `install --name <name> --cert <file> [--server-ca <file>]`: install the
  issued certificate after checking that it carries exactly the expected URI
  SAN and the client-auth usage and matches the local key (a match with
  `pending/` promotes the renewal key; the old key and certificate move to
  `previous/`). `--server-ca` stores the public AGS/ES server CA bundle for
  `check`; every certificate in it must be a CA.
- `check --name <name> [--url https://<host>:<port> [--service es|ags]]`:
  check the local files, and with `--url` call the service over mTLS,
  verifying that the server certificate is for that host. For ES
  it calls the read-only `GET /v1/executions:contract`. For AGS it sends
  `POST /v1/artifacts:publish` with an empty body: AGS authenticates and
  authorizes the caller first and then refuses the empty body with `400
  invalid_request` before its publish service runs, so the check reaches the
  authorization decision without publishing anything. The tests pin that
  order against the real AGS handler.

Only the CSR and public certificates cross machines. The caller's private key
never leaves the caller's machine and is never printed.

### User CA, custody and leaf profile

The user CA is a separate CA, not the external client CA of the
`.docs/system_overview/remote_alpha_external_tls_one_time_incident_contract.md`
family. Profile: RSA-3072, SHA-256, subject `O=Execution Substrate,
CN=Execution Substrate Remote Alpha User CA`, critical `CA:TRUE, pathlen:0`,
critical `keyCertSign, cRLSign`, EKU `clientAuth` only, a critical name
constraint permitting only URIs in `execution.internal`, 400 days. `init-ca`
and `allow` refuse when either service's
`security.bootstrap_issuer_common_name` equals the user CA's Common Name.

The user CA key can sign a certificate for any identity in
`execution.internal`, the operator's and the Control Plane's included: a URI
name constraint limits only the host of the URI, so it holds the CA to the
trust domain but not to `user/`. What holds it to `user/` is the namespace
binding that `allow` writes. With the binding in force, AGS and ES refuse
with `401` a caller whose chain ends at the user CA unless its path is in
`user/`, and a `user/` path whose chain ends at any other CA; a leaked user
CA key can then pass as any `user/<name>` that is allowed, and as no other
identity. Without it, which is the state of a client CA file that holds the
user CA with no binding beside it, or of an AGS or ES build older than the
binding, the user CA key is as strong as the operator's certificate. No step
of `allow` or `revoke` leaves that state on disk, even when the run is killed
between two file writes: `allow` writes the binding before it adds the user
CA to a client CA file; `revoke --remove-ca` removes the user CA from a
client CA file before it removes that service's binding, and keeps the
binding when the file cannot be written; and the rollback of a failed `allow`
keeps a service's config, binding included, while its client CA file may
still hold the user CA. An AGS or ES build without the binding refuses the
unknown field at startup, so `allow` fails and rolls back on it (redeploy AGS
and ES from `trunk_dev` first). `status` checks each service on its own and
reports a client CA file that holds the user CA while that service's config
does not bind `user` to it alone, and `revoke` does not end `ok` in that
state.

Custody: the CA key stays on the box, root-only and without a passphrase, in
`/etc/execution-substrate/user-ca/` (directory `root:root 0700`, key `0600`).
Root on the box can already read every service key there, so a passphrase
would add a secret to keep without protecting against anyone who can reach
the file. The CA key never leaves the box. Guard every copy of it (a backup,
a disk image) like the operator's key: until `revoke --remove-ca`, whoever
holds one can pass as any allowed user name, and as the operator wherever the
binding is not in force. The recovery runbook's host archives in
`/var/backups/execution-substrate-remote-alpha/` are such copies: each holds
all of `/etc/execution-substrate`, the user CA key and the registry included.

Leaves: critical `CA:FALSE`, critical `digitalSignature` only, EKU
`clientAuth` only, exactly one SAN, the URI
`spiffe://execution.internal/user/<name>`, subject `CN=<name>`, subject and
authority key identifiers, a random 127-bit serial (126 random bits, top bit
set), and 90 days that may not outlast the CA. `issue` copies no CSR
extension, requires the CSR subject to be exactly `CN=<name>` and its
self-signature to verify, accepts RSA keys of 3072 to 8192 bits or EC
P-256/P-384 keys, each only in its one canonical encoding (EC keys as
uncompressed points, the only form Go reads), refuses a key that the CA, a
retired CA or any earlier issued certificate already uses, and checks every field of the signed leaf,
its key included, before it records or writes it. A malformed CSR is
refused, never a crash. Names are 1 to 32 characters of `a-z`, `0-9` and
`-`, starting with a letter and not ending with `-`.

The registry `/etc/execution-substrate/user-ca/registry.json` records the
current CA, every retired one, each name's state and every certificate issued
for it (serial, SHA-256 of the certificate and of its public key, validity).
A revoked name is never issued or allowed again, under any CA. Each issued
certificate is also kept in `issued/`; if `issue` cannot write `--out`, the
certificate is already recorded and the message names its file there.

`revoke --remove-ca` retires the CA: `issue` and `allow` refuse a retired
CA, and `init-ca --replace` makes a new one. The replacement keeps the old
certificate in `retired/<sha256>.pem` and deletes the old key; it builds the
new CA in a staging directory, puts it in place whole as `next/`, names it in
the registry, and then moves it into place, so a stop at any point leaves
either the old CA in force (the next `init-ca --replace` discards `next/` or
the staging directory) or the new one named (the next `init-ca --replace
--apply` finishes the move, also when both files have moved and only the
empty `next/` is left), and every other mode refuses until it is finished.

### Trust installation

AGS and ES each load the file named by their `tls.client_ca_file` once, at
startup. On the box these are
`/etc/execution-substrate/tls/external-client-auth-ca.pem` and
`/etc/execution-substrate/es-tls/server-client-ca.pem`, which the recovery
runbook keeps byte-identical. `allow` appends the user CA certificate to the
end of both files and keeps them identical; it refuses unless both services
point at exactly those files, the two files are identical before the change
or differ only by the user CA at the end of one (an `allow` stopped between
its two client CA file writes, which the next `allow` finishes), every block
in them is a certificate, and the user CA is either absent or
present exactly once as the final block. The external client CA stays first,
so tools that read only the first certificate of these files (expiry checks
and `openssl x509`) still see it.

`allow` also refuses, and `status` reports, a certificate in those files
that carries the user CA's Common Name but is not the current user CA, or
that is a retired user CA: it would stay trusted with nothing recording it.
`allow` refuses when any AGS, ES, ARS or EGS config names either file
anywhere but AGS's and ES's own `tls.client_ca_file`, by path or as the same
file under another name, because the user CA would then be trusted there
too. `allow` refuses a binding in either service that would conflict with
`user` bound to the user CA. `allow` and `revoke` refuse a service file that
carries an extended attribute other than a `security.` label (an ACL
included), since replacing the file would drop it.

Appending to the existing files, instead of pointing the services at a new
bundle file, keeps a stale bundle from ever breaking operator or Control
Plane access: a recovery reissue that does not know about the user CA can
only drop the user CA, which locks out user callers and nobody else.

`allow` refuses when an allowlist entry other than `user/<name>` already
authorizes `user/<name>`, because revoking the name could not then take
effect. `revoke` checks the same after removing the name's entries. The
check uses the broader matching rule of the AGS and ES builds before ES PR
#38, which also lets a bare `user` or `user/` authorize `user/<name>`;
builds since then refuse such an entry at startup (`internal/callerallowlist`),
but the box's AGS may be older. Refusing by the broader rule refuses every
covering entry under either build, and `status` and `--remove-ca` look for
`user/` entries by the same rule.

### Applying, rollback and evidence

Every box mode but `status` takes an exclusive lock
(`/run/execution-substrate-remote-alpha-user-identity.lock`). It refuses a
lock path that is not a regular file the running user owns, and a lock file
that gives its group or other accounts any access (an ACL entry for another
account shows in the group bits and counts): `flock` needs only a
descriptor open for reading, so an account that could open the file could
hold the lock and keep every tool that takes it out. It decides this before
it takes the lock, so a loose file another process holds is refused for its
mode. Each tool that takes this lock makes a missing lock file `0600`. While
another run holds the lock, the refusal of each tool names another run of
that tool, every other tool that takes it and a locked shell from step 6 of
the user identity runbook, and points to `fuser -v` to find the holder.

Every tool that rewrites a service config in `/etc/execution-substrate` holds
this lock from its first read of a config to its last write of one, so none
puts back what another changed in between: this helper, the ES upgrade, the
service upgrade (of ARS, AGS or EGS), the signing key rotation, the recovery
reissue, the ES config/TLS preparation, and the ARS and EGS hardening. The
last three take it with
`remote_alpha_take_user_identity_lock`, a function defined in
`scripts/internal/remote_alpha_user_identity_lock.sh`; each carries a copy,
because a helper staged to the host has only its own files there.
The host updates (section "Host Updates") hold it too, because they stop and
start ES.
`scripts/remote_alpha_service_config_lock_test.go` keeps the copies equal,
and fails for a script in `scripts/` that names a service config, or the
folder `/etc/execution-substrate`, until it lists the script as one that takes
the lock or as one that needs none. It cannot see a script that gets the path
from elsewhere, such as from an argument or from a systemd unit.
Each request that such a tool makes with `curl` has a time limit, so a service
that accepts a request and never answers fails its check, and the tool goes on
to its end and lets go of the lock. The same test fails for a `curl` call
without a limit.

`allow` and `revoke` copy the four files they may change into
`/etc/execution-substrate/user-ca/backups/<time>-<mode>-<name>/`, write each
new file through a same-directory temporary file and a rename with the old
owner, group and mode, and edit only the allowlist array, the namespace
binding and the grant rules in each JSON file: every other byte is kept, the
edited document must equal the old one with only that change, and duplicate
or case-variant JSON keys are refused. They then restart `ags.service` and
`es.service` in that order and require each to be active with a stable main
process.

`allow` is one change: any failure, or a stop signal (`SIGHUP`, `SIGINT`,
`SIGTERM`), restores the exact previous bytes, restarts the services this run
restarted, reads the files back, and reports the result. A signal that
arrives during that rollback is held until it ends. `allow` saves the
registry after both services are back, inside the same change: if the
registry cannot be saved, the service files go back too.

`revoke` is forward-only. Before any service file changes, it saves in the
registry that the name is revoked, that the CA is retired (with
`--remove-ca`), and which services it still has to restart. A failure or a
stop after that keeps every removal already written, so a service that
starts later starts without the name; nothing is put back. A stop signal
that arrives while `revoke` writes the files is held until the writes end and
then stops it before the restarts. `revoke` needs no CA key: a CA key file
whose owner or mode has drifted, or that is gone, is reported as `attention`,
not a reason to stop. `status` reports such a key as a check of its own and
still checks each service, and `init-ca --replace`, which never reads the old
key, replaces it. A plain `revoke` writes no client CA file, so one it cannot
read in the user CA's shape (another CA after the user CA, say) does not stop
it either: it ends `attention` and says to look at that file; `--remove-ca`
must cut the file and still refuses. What can still refuse a revocation (a service file with an ACL or a
`user.` attribute, a directory writable by group or others, an unreadable
registry or CA certificate, an unfinished `init-ca --replace`) is listed in
the runbook, with the steps to revoke by hand. The report says
what did not come back and to run `revoke` again; `status` lists the
services still to restart; `allow` and `init-ca --replace` refuse while any
revocation is unfinished; and the next `revoke` of that name restarts what is
left and clears the record. A revocation cannot be undone; a caller who
needs access again gets a new name. The backups hold `ags.json`, which
carries the AGS signer key, so they stay root-only (`0600` files in `0700`
directories), and the report prints digests of the client CA files but never
of the configs.

### Revocation and its limits

ES has no certificate revocation list. Revoking a name removes its allowlist
entries, so AGS and ES answer its API calls with `403`, while its
certificates stay cryptographically valid until they expire. While the user
CA stays installed, those certificates still complete the TLS handshake, and
`GET /health`, which asks for no allowlist entry, stays readable with them
until they expire or `revoke --remove-ca` removes the CA. One certificate
cannot be revoked alone: revoke the name and issue a new name. `revoke` does
not stop or list the runs the caller already submitted. ES answers the
lifecycle routes of a run only to the caller that submitted it, so neither
the revoked caller nor the operator's identity can cancel those runs through
ES: the operator finds them by their run submitter in Nomad and stops the
ones that must not finish there, as root on the host (runbook "Governed
Execution ES Revoke An Artifact Or Signer", step 5). A compromised
user CA key means revoking every name, `revoke --remove-ca`, deleting the
recovery archives made before it (they hold the old CA key and the old trust
state), and `init-ca --replace` before the next name.

User certificates are not SPIRE-issued, like the operator and Control Plane
certificates. ES accepts them because their issuer Common Name is not the
bootstrap issuer; the `403` text that names SPIRE for bootstrap callers is
unchanged by this slice.

### Recovery runbook interaction

The Archived-Runbooks Remote Alpha Linux Recovery runbook must accept
`user/<name>` allowlist entries and the `user` namespace binding in its
topology check. When it reissues the external client CA, it keeps the user
CA trust state and never creates it: it carries the user CA over only when
both client CA files being replaced end with that exact certificate
(`/etc/execution-substrate/user-ca/ca-cert.pem`), and otherwise installs the
new external client CA alone. That the file exists is not enough: `init-ca`
creates it before any `allow`, and `revoke --remove-ca` keeps it, because the
registry beside it is what keeps revoked names revoked. Until the runbook
does this, its topology check refuses a box with user identities, and an
external reissue drops user access (and only user access). The reissue holds
the helper's lock from just before it installs until AGS and ES are back, and
first checks again that `ags.json` and both client CA files are as it staged
them, so a `revoke` between its staging and its install is never half undone.
Its saved rollback commands leave `/etc/execution-substrate/user-ca` out, so a
rollback cannot undo a revocation in the registry or bring back a deleted CA
key. The service files it puts back may still allow a name revoked since, or
trust a user CA removed or replaced since, with the `user` binding the archive
holds beside it; `status` reports each. The owner runs `revoke` again for each
name it lists, which also finishes removing a retired user CA, and removes an
older user CA that `init-ca --replace` replaced by hand, as the user identity
runbook says.

### ES upgrade rollback interaction

The ES upgrade (`scripts/remote_alpha_upgrade_es.sh`) backs up `es.json` but
not ES's client CA file, so its `rollback` after `allow` would put back an
`es.json` without the `user` binding beside a client CA file that still holds
the user CA: ES would then accept a certificate for `operator/local` signed
with the user CA key. Its `rollback` and `restore` refuse that, the same for
`ags.json`, and a backup that would put back an allowlist entry under `user/`
or another bound namespace that the config no longer lists (a revoked name),
before any service stops, and change nothing. They also refuse a backup that
holds a client CA file `es.json` or `ags.json` names, now or in the backup
(matched by path, by file and by directory entry), and a backup or current
config that Go's JSON decoder could read otherwise than the check does (a
repeated key, a key that is not lower-case ASCII, such as `ſecurity`, which
Go reads as `security`, or bytes that are not UTF-8), that is nested too
deeply for the check to read, or whose `tls.client_ca_file` is not a clean
absolute path (ES reads a relative one from its own working directory). A
current config the check cannot read, one that is not JSON at all included,
blocks `rollback` and `restore` until it is fixed by hand; a missing one
reads as empty. `apply`, `rollback`, `restore` and `drop-retired-profile`
hold the helper's lock
(`/run/execution-substrate-remote-alpha-user-identity.lock`) from their first
read of these files to their last write, so no `allow` or `revoke` lands in
between; while a run of the helper holds it, they refuse and change nothing,
and they refuse a lock file the helper refuses (one that is not a
regular file root owns, or that gives its group or other accounts any
access). To roll an ES upgrade back on a box with user identities, revoke
every name, run `revoke --remove-ca`, then roll back; revoked names stay
revoked, so the identities come back later under new names. A rollback
restores an older ES build, which refuses the binding at its start, so
`allow` cannot repair this state on it.

### Signing key rotation interaction

The signing key rotation (`scripts/remote_alpha_rotate_signing_keys.sh`,
section "Remote Signing Key Rotation") writes `ags.json` and `es.json`
too. It changes only their signer and verification keys and grant rules'
signer key IDs, so the `user` binding and the `user/` allowlist entries come
through it unchanged. Its `apply` and `rollback` hold the helper's lock for
their whole run, from before their first read of a config, so no `allow` or
`revoke` lands between the rotation's read and write of a config and no
rollback of either puts back a config the other wrote. While a run of the
helper holds the lock they refuse and change nothing, and the helper refuses
while they run. A rotation's `rollback` puts its backup back only over the
configs that rotation wrote or replaced, so it refuses after an `allow` or a
`revoke`: roll a rotation back before changing user identities.

### Service upgrade interaction

The service upgrade (`scripts/remote_alpha_upgrade_service.sh`, section
"Remote Service Upgrade") with `--service ags` is how the box gets an AGS
that has the binding `allow` writes. It writes `ags.json` too, but changes
only the allowlist entry `operator`, which AGS builds since ES PR #38
refuse, to `operator/local`, so the `user` binding and the `user/`
allowlist entries come through it unchanged. Its `apply` and `rollback`
hold the helper's lock for their whole run, for each service, from before
their first read of the config, and refuse while another run holds it; the
helper refuses while they run. The AGS upgrade's `rollback` puts its backup
back only over the `ags.json` and AGS binary that upgrade wrote or
replaced, so it refuses after an `allow` or a `revoke`: the older AGS it
would bring back refuses the binding at its start. Roll an AGS upgrade back
before changing user identities. ARS's and EGS's upgrades write no file the
helper writes.

### Network grants for user callers

ES gives a run that asks for network access only through an owner rule in
`admission_policy.workload_grants` that names both the run's publisher
(`publisher_principal`, the AGS caller that published the artifact) and the
ES caller that submits it (`caller_principal`, as ES authenticated it over
mTLS), and refuses other such runs with `403 network_access_not_granted`
(`.docs/execution_lifecycle/contracts.md`, section 5B). The Remote Alpha ES
upgrade writes rules for the box's other callers and none for a `user/`
name, and `allow` writes none, so a `user/<name>` caller has no network
access until the box owner adds a rule naming it. `allow`'s plan says so
and names that step. Runs that do not ask for network access are not
affected.

The box owner adds the rule by hand, in `/etc/execution-substrate/es.json`,
after `allow` has applied, because ES refuses at startup a rule whose caller
its allowlist does not admit. Holding the helper's lock with `flock`, so
that no tool that writes `es.json` runs meanwhile (under `umask 077`, so a
lock file `flock` makes after a boot is `0600` too, and with `-o`, so the
lock ends with the shell it opens), the owner appends to
`admission_policy.workload_grants.rules` a rule with
`spiffe://execution.internal/user/<name>` as both `publisher_principal` and
`caller_principal`, the file's `verification.provenance.key_id` as
`signer_key_id`, `artifact_type` `static-script`, `runtime_profile`
`static-script/default` and `egress_lane` `unrestricted`, and restarts
`es.service`. Step 6 of the runbook has the exact rule and the steps. The
lane `unrestricted` is the containers' bridge network under the box's host
firewall. ES matches the rule against the caller's own certificate, so it
gives no network to another name or to a path below `user/<name>`.

ES refuses at startup a rule whose caller the allowlist does not admit, so
`revoke` removes every rule naming the identity as publisher or caller in
the same write that removes its allowlist entry, and `status` reports any
rule that names a `user/` identity that is not active. The signing key
rotation moves every rule's `signer_key_id`, a user's included, to AGS's
new key ID.

### Not claimed

This slice adds no quotas, run listing, CRL, OCSP,
CA renewal in place (`init-ca --replace` needs every name revoked first),
reload without restart, or user role beyond the existing allowlists: a
`user/<name>` caller can do everything the AGS and ES allowlists permit any
allowed caller to do. Like every ES caller, it reads and cancels only the
runs it submitted (`.docs/execution_lifecycle/contracts.md` section 4, run
submitter). The operator's step-by-step procedure is
`.runbooks/system/Governed Execution ES Remote Alpha User Identity.md`.

## Direct Remote Requirements

AGS and ES must be reachable from the Mac over the direct remote HTTPS/mTLS boundary.

Requirements:

- AGS and ES listeners can bind routable interfaces suitable for the remote host network.
- AGS and ES server certificates include DNS or IP SANs matching the hosts clients connect to.
- mTLS accepts the callers the configured allowlists name, such as `spiffe://execution.internal/operator/local`.
- The same direct boundary reaches service health and governed execution surfaces:
  - ES `/health`
  - ES `GET /v1/executions:contract`
  - AGS `POST /v1/artifacts:publish`
  - ES `POST /v1/executions:prepare`
  - ES `POST /v1/executions:submit`
  - ES `GET /v1/executions/{run_id}/status`
  - ES `GET /v1/executions/{run_id}/logs`
  - ES `GET /v1/executions/{run_id}/result`
  - ES `POST /v1/executions/{run_id}:cancel`
- The producer contract remains `execution-substrate.producer-contract/v1` with `governed-execution-producer/v1` and the enabled `static-script/default` runtime profile.

## Client Non-Dependencies

The remote profile and its clients must not depend on:

- Nomad APIs
- Vault APIs
- SPIRE sockets
- ES staging root paths
- ES results root paths
- remote filesystem paths
- shared Mac/remote filesystem access

Those are ES/runtime/operator environment internals. A client uses the documented AGS/ES HTTPS APIs, producer declaration, outcome evidence, lifecycle projection, retained opaque result bundle, and bounded authority handoff facts. No consumer may treat runtime internals as orchestration, review, checkpoint, finalization, intervention, or run-control authority.

## Compatibility Bridge

Bridge or tunnel mode may remain useful as compatibility or troubleshooting evidence, especially for supported-local lineage. It must be labeled compatibility-only and must not be used as Remote Alpha acceptance posture.

Direct HTTPS/mTLS with matching DNS/IP SANs is the acceptance posture for this alpha.

## Doctor And Support-Bundle Vocabulary

Infrastructure Manager doctor output, the Alpha 0.3 combined readiness report, and ES support-bundle expectations use the same Remote Alpha stage vocabulary:

- `remote_host_reachable`
- `docker_ready`
- `nomad_ready`
- `runtime_profile_ready`
- `es_services_healthy`
- `cert_trust_ok`
- `producer_contract_compatible`
- `ags_publish_probe`
- `es_prepare_probe`
- `submit_ready`
- `retained_result_fetch`
- `cp_profile_usable`

Those stages are operator diagnostics, readiness-report inputs, and support-bundle provenance. They are not ES core lifecycle contracts, not Control Plane run-control authority, not ES runtime authority, not a durable reconciliation loop, and not proof that Control Plane review, checkpoint, finalization, hold/resume/reject, or intervention semantics moved into ES.

Support-bundle summaries for this alpha should preserve product blocker codes tied to the vocabulary above. They should not surface script numbers, Lima implementation details, bridge ports, proof-harness names, or remote filesystem paths as product blocker identifiers.

## Combined Readiness Report Boundary

The Alpha 0.3 combined report schema is
`remote-supported-host.alpha-readiness-report.v1` and is owned by
Infrastructure Manager as an operator UX artifact. It consumes CP
`control-plane.remote-profile-diagnostic.v1` and IM
`infra-manager.remote-supported-host-doctor.v1` fixture JSON. It may report
`accepted`, `compatibility_only`, `blocked`, or `unknown`.

`accepted` means the supplied fixtures satisfy the direct DNS/SAN HTTPS/mTLS
Remote Alpha posture and all required doctor stages passed or were explicitly
acceptable for pre-live reporting. `retained_result_fetch` may be
`not_exercised` before live proof. Bridge mode is `compatibility_only`, not
accepted.

The report does not install a host, provision a host, call ES, submit a job,
fetch a live retained result, or prove Temporal history. It prepares the next
live remote-host proof without changing ES admission, lifecycle, runtime,
retained-result, outcome-evidence, or authority-handoff semantics.

## Support-Bundle Summary Sections

The first support-bundle contract remains IM-owned at the top level, but ES
owns the bundle's substrate diagnostic summary sections. The intended ES
shareable evidence files are:

- `evidence/execution-substrate/producer-contract-summary.json`
- `evidence/execution-substrate/health-readiness-summary.json`
- `evidence/execution-substrate/probe-summaries.json`

The current ES section schema names are:

- `execution-substrate.producer-contract-summary.v1`
- `execution-substrate.health-readiness-summary.v1`
- `execution-substrate.probe-summaries.v1`

Those sections may contribute only bounded summary evidence:

- producer contract compatibility summary
- health and readiness summary
- AGS publish probe summary
- ES prepare, submit, status, and result summaries
- Nomad, Docker, Vault, and SPIRE structured status summaries
- blocker codes
- byte counts
- digest values
- non-authority labels

Those sections must not contribute:

- raw logs
- raw retained-result bundles
- artifact payload bytes
- private keys, PEM bodies, Vault tokens, JWT-SVIDs, or API credentials
- raw Nomad, Docker, Vault, or SPIRE implementation dumps
- new Control Plane run-control authority
- new Infrastructure Manager runtime authority

These support-bundle summaries are ES-owned runtime and substrate evidence only.
They do not change ES lifecycle semantics, retained-result semantics,
authority-handoff semantics, readiness truth, or the producer declaration
boundary.

## Runtime Identity Helper Proof Slice

The current remote supported-host runtime identity helper proof slice is
intentionally narrower than a live remote governed-execution proof. It is
limited to verifying:

- `/usr/local/bin/es-runtime-support` is installed on the remote host
- remote-host SPIRE server and SPIRE agent health
- the persistent SPIRE workload registration used by the helper
- root-owned local fetch over `/run/spire/sockets/agent.sock`
- helper-private raw SPIRE exposure boundaries
- non-secret host evidence summaries

It does not prove Vault readiness, runtime-profile readiness, ES submit
readiness, producer-contract compatibility, retained-result readiness, or live
run compatibility for a client.

Because the current helper starts as `0:0`, the current Remote Alpha helper
proof registration also uses the broad root selector set `unix:uid:0` plus
`unix:gid:0` for `spiffe://execution.internal/workload`. That registration is
Alpha-only proof scope, not product posture. Remote product hardening must
narrow or replace that selector model before a broader runtime identity claim
is accepted.
Workstream F slice F1 (`.docs/system_overview/runtime_identity_handoff.md`,
section 11) replaces it with one entry per named workload, selected by a
Docker container label and `unix:uid:0`, and one Vault role and policy per
name. It lands with WI-3, with a box run and scripted rollback.

The raw SPIRE Workload API socket remains helper-private. Fixed workload
UID:GID `10000:10000` and other non-helper identities must not receive direct
access to `/run/spire/sockets/agent.sock` or to helper-private raw SPIRE path
aliases.

The current host-local non-secret evidence summary for this slice is
`/var/tmp/execution-substrate-remote-alpha/runtime-identity-helper-summary.json`.
That summary, Remote Alpha support bundles, and any repo-retained artifacts
accepted as evidence for this slice must not persist JWT-SVID contents, X.509
SVID bodies, private keys, or other secret material. Old ignored
`.out/es-proof-*` supported-local proof workspaces are not accepted evidence
for this remote helper slice and must not be used to widen its claims.

The repo-supported generator for that host-local summary is
`scripts/remote_alpha_runtime_identity_helper_summary.sh`. Operators run the
generator on the Remote Alpha host, normally with `sudo`, so it can exercise
the helper-local SPIRE fetch smoke as root while still recording only
non-secret status. The generator writes
`execution-substrate.remote-runtime-identity-helper-summary.v1alpha1` JSON to
`/var/tmp/execution-substrate-remote-alpha/runtime-identity-helper-summary.json`
by default and must keep the summary readable by Infrastructure Manager live
refresh. It records the installed `/usr/local/bin/es-runtime-support` metadata,
SPIRE server/agent health, the Alpha-only
`spiffe://execution.internal/workload` registration, helper-local fetch status
without JWT-SVID bodies, raw SPIRE socket non-exposure checks for `ds` and UID
`10000`, Docker/Nomad status, non-authority labels, and explicit redaction
markers.

The generator is a Remote Alpha evidence generator only. It is not governed
execution proof, not CP run-control authority, not ES submit authority, not
runtime-profile readiness, not Vault readiness, not production posture, and not
a replacement for the Milestone 3 proof. `--dry-run`/`--check-only` mode must
skip the SPIRE JWT fetch smoke, write nothing, and print only non-secret
diagnostic JSON.

## Remote AGS Sealed + ARS De-root + EGS De-root Hardening Tranche

Remote Supported-Host Alpha currently carries one bounded service hardening
tranche: `AGS sealed + ARS de-root + EGS de-root`.

AGS, ARS, and EGS are already de-rooted in this tranche. The EGS helper and
summary schema remain documented because they still define preserved tranche
state that later ES slices must not disturb.

That tranche is intentionally limited to:

- preserving the landed `ags.service` non-root `ags:ags` posture plus the
  narrowed shared TLS readability needed by AGS
- preserving the landed `ars.service` non-root `ars:ars` posture plus its
  dedicated TLS and writable-state ownership model
- moving only `egs.service` from the default root service context to a
  dedicated non-root `egs:egs` account
- preserving direct HTTPS/mTLS from the Mac to AGS `/health` and
  `POST /v1/artifacts:publish`, plus direct HTTPS/mTLS from the Mac to ES
  `/health` and `GET /v1/executions:contract`
- preserving the current EGS internal-only loopback listener at
  `https://127.0.0.1:8443`
- preserving AGS publication to ARS over the current loopback/internal HTTPS
  dependency path
- preserving ES local `/health` and producer-contract compatibility surfaces
- recording non-secret host-local summaries for the landed AGS step, the
  landed ARS step, and the landed EGS de-root step
- leaving `es.service` in its current posture for this tranche
- leaving the current SPIRE selector model unchanged for this tranche
- preserving the current no-bridge and no-shared-filesystem remote path facts

This tranche does not prove a new remote happy path, does not start a new
hardening tranche, does not move ES off root, does not change ES public
contracts, does not change current Control Plane, ES, or Infrastructure
Manager ownership boundaries, does not widen the current SPIRE selector model,
and does not widen into broader proof expansion.

### Landed AGS Seal Step

The AGS step in this tranche is already landed. It remains documented because
the landed helper, summary schema, and ownership model are still part of the
tranche state that must remain preserved while later service-account steps in
this tranche land.

The repo-owned host-local hardening command for that landed step is:

- `sudo scripts/remote_alpha_harden_ags_service.sh`

That command must be run as root because the current live Alpha posture keeps
AGS config and TLS material root-owned before the slice is applied, and `ds`
must still not rely on passwordless sudo for this path.

The AGS hardening script must not accept `REMOTE_ALPHA_SERVICE_NAME`,
`REMOTE_ALPHA_SERVICE_USER`, `REMOTE_ALPHA_SERVICE_GROUP`,
`REMOTE_ALPHA_BINARY_PATH`, `REMOTE_ALPHA_CONFIG_PATH`,
`REMOTE_ALPHA_HEALTHCHECK_ENV_PATH`, `REMOTE_ALPHA_SERVICE_UNIT_PATH`,
`REMOTE_ALPHA_SERVICE_DROPIN_DIR`, `REMOTE_ALPHA_SERVICE_DROPIN_PATH`,
`--service-name`, `--service-user`, `--service-group`, `--binary-path`,
`--config-path`, `--healthcheck-env-path`, `--service-unit-path`,
`--service-dropin-dir`, or `--service-dropin-path` as mutable inputs. The
helper must fail fast instead of silently retargeting the landed AGS step away
from the repo-owned AGS service posture. Only `--summary-path` and
`REMOTE_ALPHA_SUMMARY_PATH` may vary for output placement.

The summary schema for that host-local step record is:

- `execution-substrate.remote-alpha.ags-service-hardening-summary.v1`

The current host-local non-secret evidence summary for that landed step is:

- `/var/tmp/execution-substrate-remote-alpha/ags-service-hardening-summary.json`

It is a host-local hardening record for the landed AGS step, not a new
happy-path proof and not an ES lifecycle, readiness, runtime-profile, or
producer-contract surface.

Required summary fields for
`execution-substrate.remote-alpha.ags-service-hardening-summary.v1` are:

- `schema_version`
- `checked_at`
- `slice.classification`
- `slice.not_a_new_happy_path_proof`
- `service.name`
- `service.user`
- `service.group`
- `service.binary_path`
- `service.config_path`
- `service.health_url`
- `service.publish_url`
- `dependencies.artifact_registry.base_url`
- `dependencies.server_tls.cert_file`
- `dependencies.server_tls.key_file`
- `dependencies.server_tls.client_ca_file`
- `dependencies.artifact_registry.client_cert_file`
- `dependencies.artifact_registry.client_key_file`
- `dependencies.artifact_registry.root_ca_file`
- `dependencies.signer.material_location`
- `dependencies.local_state_paths`
- `dependencies.log_sink`
- `ownership_model.config_file`
- `ownership_model.tls_directory`
- `ownership_model.tls_files`
- `ownership_model.systemd_dropin`
- `validation.local_health`
- `validation.local_publish_probe`
- `validation.ars_service_posture`
- `validation.egs_service_posture`
- `validation.es_service_posture`
- `validation.mac_health_probe`
- `validation.mac_publish_probe`
- `preserved_remote_path.direct_https_mtls`
- `preserved_remote_path.no_bridge`
- `preserved_remote_path.no_shared_filesystem`
- `security.ds_not_in_docker_group`
- `security.passwordless_sudo_for_ds`
- `not_claimed.es_runtime_hardening`
- `not_claimed.submit_runtime_profile_changes`
- `not_claimed.spire_selector_model_changes`
- `not_claimed.new_remote_happy_path_proof`

That summary must record only bounded safe evidence such as:

- the AGS service user/group and AGS ownership model
- the exact AGS binary, config, TLS, and ARS dependency file paths AGS needs
- AGS local `/health` and focused publish-probe results
- the preserved direct HTTPS/mTLS, no-bridge, and no-shared-filesystem facts
- explicit non-claim vocabulary for ES runtime hardening, submit/runtime-profile
  changes, SPIRE selector-model changes, and new happy-path proof claims

Current reruns of the landed AGS step must preserve the current ARS `ars:ars`,
EGS `egs:egs`, and ES `User=es`, `Group=es`, `UMask=0027` service postures
while recording validation only as bounded hardening evidence.

That summary and any derivative artifacts accepted as evidence for this step
must not persist:

- signer private-key bytes
- TLS private-key PEM bodies
- client cert private keys
- JWT-SVIDs
- Vault tokens
- API keys
- raw secret payloads
- raw retained-result bundles

The active repo-derived AGS service inputs for that landed step remain:

- service name `ags`
- service user `ags`
- service group `ags`
- binary path `/usr/local/lib/execution-substrate/bin/ags`
- config path `/etc/execution-substrate/ags.json`
- healthcheck env path `/etc/execution-substrate/healthcheck.env`
- systemd unit path `/etc/systemd/system/ags.service`
- systemd drop-in dir `/etc/systemd/system/ags.service.d`
- systemd drop-in path `/etc/systemd/system/ags.service.d/10-account.conf`

### How Root Writes A Service's Config And TLS Files

`Current invariant`: the ARS and EGS hardening helpers and the ES config/TLS
preparation write a service's config and the files of its TLS folder only with
`remote_alpha_write_service_file`
(`scripts/internal/remote_alpha_service_file.sh`; each helper that uses it
carries an identical copy, because a helper is staged on its own, and a test
keeps the copies identical). It writes a new file in the same folder, gives it
the service's group and mode `0640` before the first byte, and renames it over
the old one when it is complete and on disk. So:

- no account but root and the service's group can open the new content at any
  time
- a reader sees the old file or the complete new one, and a descriptor opened
  on the old file never shows the new content
- a link at the file's name is replaced, not followed
- a write that fails before the rename leaves the old file as it was and
  removes the new one, and empty content and a group that does not exist are
  refused; a helper that is killed in the middle of a write can leave the new
  file behind, as `.<file name>.<random>.tmp` with the owner and mode it
  already had
- the function has the whole new content before it starts, from a file or from
  a text that the helper holds, and never through a pipe from another process,
  whose early end would look like the end of the content; for a long text, bash
  uses a temporary file with mode `0600`, which it deletes before the function
  starts, so that only a kill in between can leave it behind
- after the rename the helper syncs the folder, so that a power cut cannot
  bring the old file back; when only that fails, the file has its new content
  already, and the helper says so and stops

The TLS folder has its group and mode `0710` before the first file goes into
it, and a helper stops at the first file that it cannot write. On a later run
the source of each TLS file is the file itself, which is then written again
with the same content.

The ARS, EGS and AGS hardening helpers write the service's systemd drop-in
with the same function, for the group `root`, and then give it mode `0644`: it
holds no secret. systemd takes the service's account from it. So a helper
restarts the service only when the complete drop-in is in place and on disk
and systemd has loaded it: after the reload, `systemctl show` must give the
drop-in's user and group for the service. Another drop-in can override them,
and `systemctl cat <service>` shows which. When one of these steps fails, the
helper says that it did not restart the service, and stops; once the cause is
gone, run it again. A umask that another drop-in gives does not stop it: by
then the service's files belong to the new account, so the helper restarts the
service and reports that umask as a failure afterwards.

The Vault service-user migration writes Vault's drop-in in the same way, as a
new file with mode `0644` that it syncs and renames over the old one, and
makes the same checks. When it fails before it has restarted Vault, it puts
the old drop-in back, or leaves none when there was none. So Vault keeps its
account then, also when something else restarts it.

systemd runs as root what a service's unit file and its drop-ins say, and it
looks for them in several folders (`systemctl show -p UnitPath`). So all four
tools look at:

- the unit file that systemd has loaded, the folders where it looks for units,
  and each file there that it would load for the service with its next reload,
  also by another name that a link there gives the service;
- the folders in which an entry makes systemd start another unit with the
  service (`<service>.service.wants`, `.requires` and `.upholds`), wherever it
  looks for one;
- the folder of the tool's own drop-in, each folder from which systemd has
  loaded a drop-in for the service, and each one from which it would take one,
  with each entry in these folders;
- every folder above these.

They look before they change anything of the service, and once more after
systemd has loaded the new drop-in. When one of these belongs to another
account than root, or can be written by others than root, the tool names it and
stops; the plan of the Vault migration has it as the blocker `unit_files`. They
do not look at what else systemd reads: the files of other units, also of those
that it starts with the service, and its own settings and generators. The tools
follow a link of root's to where it leads, through every folder on the way.
Only a folder of drop-ins and the entries in it may not be links. A sticky
folder that everyone can write passes when it is only above the others, because
nobody else can replace what root has there.

The three helpers then enable the service, which the Vault migration does not.
`systemctl enable` does what the service's files say below `[Install]`: with
`Alias=` the service gets another name, for which systemd takes files too, and
with `RequiredBy=` another unit needs it. So a helper enables only a service
whose unit file and drop-ins have nothing there but `WantedBy=` with targets,
because a start with a target changes nothing in what the helper has looked at.
Each time it looks at these files, it also names the first other line that it
finds there, and stops. Take that line out, and run the helper again.

`systemctl enable` also follows the links to a unit file, out of the folders
for units and back in. When one of them ends in the name of another unit, it
can enable that unit instead. So when the unit file is a link, each link on the
way has to end in the service's own name. Otherwise a helper names the unit
file whenever it looks at the files above, and stops. An earlier `systemctl
enable` can have enabled the other unit, which then starts with the host and
has nothing of what the helper sets. So read the file that the link leads to,
and run `systemctl disable` for the service while the link is still there. That
disables the other unit in most cases, and can remove the link. Stop the other
unit if it runs. Then put the file itself in the link's place, and run the
helper again.

A second unit for the same service would start with the host too, without what
the helper sets, and could be the one that gets the port. So whenever a helper
looks at the files above, it also asks systemd what starts with the host:
`default.target`, the service itself, and each unit that one of these asks for,
directly or through other units, that a timer, a socket or a path among them
starts, or that `OnSuccess=` or `OnFailure=` starts when one of them ends. When
the `ExecStart=` of another service there has the same program and the same
config file, the helper names it and stops. Disable and stop that service with
`systemctl disable --now`, and run the helper again. When the helper still
names it, another unit asks for it or starts it, and `systemctl show -p
RequiredBy,RequisiteOf,WantedBy,BoundBy,UpheldBy,TriggeredBy,OnSuccessOf,OnFailureOf`
shows for the service which one; change that unit. After you change or remove a
unit yourself, run `systemctl daemon-reload`. The helpers compare the paths as
`ExecStart=` writes them, so they do not see a unit that names the program or
the config file through a link or a variable. They also do not see what a
program starts by itself, what `udev` starts for a device, what a socket with
`Accept=yes` starts for a connection, or what a unit asks for with `Upholds=`
where systemd does not tell it (249).

Read a file that the tool names, and then replace it with a new file of root's.
A drop-in can also go. A new owner and mode for the old file are not enough,
because whoever had it open can still write to it. In a folder, first look for
what root did not put there. When only a link leads to the folder, such as one
into somebody's home, leave the folder to its owner and replace the link with a
file or folder of root's. For Vault, replace a drop-in and do not remove it: by
one that names the Vault user, the migration knows a Vault that ran as that
user before. The folder of the tool's own drop-in gets mode `0755`, whether it
is new or not and whatever the caller's umask is.

A wide umask of the caller's does not let a group or others write to what these
four tools make. They leave the right to read to the caller's umask, because
the summary folder that they create must stay readable for the accounts that
read it. Each of the four removes the summary of an earlier run when it starts,
so a run that stops early leaves none that says it passed. It knows such a
summary by its `schema_version`. When `--summary-path` names any other file,
such as a config, that file stays, and the tool stops before it changes
anything. Give another path then, or move that file away. At its end each tool
saves its summary only where nothing is. A file that the run itself has made
there, such as the drop-in, stays, and the tool fails and says that it has no
summary: run it again with another path. An apply of the Vault migration needs
two different files for `--summary-path` and `--preflight-path`, because it
writes its plan before its summary.

A service writes files as the account that it runs under, up to the moment it
ends. So the ARS hardening and the Vault migration hand its files over while it
is stopped. They start it afterwards, also when they refuse a file or get
`SIGHUP`, `SIGINT` (Ctrl-C) or `SIGTERM` meanwhile. They do that with
`systemctl restart`, because systemd passes a restart on to the units that need
the service, such as one that unseals Vault, and a start not. Before it, they
let systemd forget the service's earlier starts (`systemctl reset-failed`), so
its start limit does not keep it stopped. What else ends the tool in that
moment can leave the service stopped: `SIGKILL`, Ctrl-\, or a host that goes
down. Ctrl-Z leaves it stopped until the tool goes on (`fg`). And bash 5.2
hangs, in any script, when a Ctrl-C comes in the instant in which it starts to
wait for a command. That is rare; when a tool does not go on after a Ctrl-C,
end its `bash` process, not `sudo`, with `SIGKILL`, and wait until none of its
`python3` processes is left. Run the tool again then, and do what it says. The
ARS hardening finishes the work in that run. The Vault migration can refuse
first, more than once: with its drop-in in place it takes no file for Vault's
by itself, and says for each file, or for the storage, how to hand it over.
Vault stays stopped until an apply passes.

While such a tool has the service stopped, systemd also stops each unit that is
bound to it (`BindsTo=`, or `StopPropagatedFrom=`) and what needs that unit, and
starts none of them again. So both tools refuse while a bound unit runs, before
they change anything and once more after systemd has loaded the drop-in. They
name the units; the plan of the Vault migration has them as the blocker
`bound_units`. Stop them, run the tool, and then start them and what stopped
with them. Any other unit that needs the service sees one restart, as with
`systemctl restart`, unless it ends by itself when the service does.

A unit that needs the service can end by itself when the service does. It then
stays down when systemd does not restart it (`Restart=`): start it after the
run. When systemd does, it starts the service with it, and that cancels a stop
that still runs. So both tools also refuse, at the same two moments, while a
unit runs that needs the service, itself or through other units, and that
systemd restarts less than a second after its end (`RestartSec=`; without one,
100 ms). They name the units and their delays; the plan of the Vault migration
has them as the blocker `restarting_units`. Stop them, run the tool, and start
them again, or give them a longer `RestartSec=`. When the service needs longer
to end than such a unit's delay, its stop can still be canceled. The tool then
restarts the service and fails; stop the unit that started it, and run the tool
again.

The checks at the end of a run fail for a service that you stopped for it, such
as ES. Start that service then, and look at its health yourself.

The unit says only which account systemd would use. So after the restart and
the health checks, each of the four also reads the account of the service's
main process, and fails when it is not the service's own. `service.user` and
`service.group` in the summaries of the three helpers are that process's
account, and the apply summary of the Vault migration has it as
`post_apply_checks.vault_process`. It is the process's effective user and
group. A process that keeps root as its real user, or an older one that a unit
with `KillMode=process` leaves behind, is not seen; no unit in this repository
does either.

### Landed ARS De-root Step

The ARS step in this tranche is already landed. It remains documented because
its helper, summary schema, and dedicated ownership model remain part of the
tranche state that must stay preserved while EGS is de-rooted.

That step is intentionally limited to:

- preserving the landed `ars.service` non-root `ars:ars` account
- preserving the current ARS internal-only loopback listener at
  `https://127.0.0.1:8442`
- preserving AGS local `/health` plus a focused
  `POST /v1/artifacts:publish` probe through the existing AGS -> ARS loopback
  dependency path
- preserving the current AGS `ags:ags` posture
- recording a non-secret host-local summary for the landed step
- preserving the current EGS `egs:egs` posture and the current ES `User=es`,
  `Group=es`, `UMask=0027` posture on any current rerun of this landed step
- leaving the current SPIRE selector model unchanged for this tranche
- preserving the current no-bridge and no-shared-filesystem remote path facts

The repo-owned host-local hardening command for that landed ARS de-root step
is:

- `sudo scripts/remote_alpha_harden_ars_service.sh`

That command must be run as root because the current live Alpha posture keeps
ARS config, the pre-hardening source TLS material, and ARS writable state root-owned
before the slice is applied, and `ds` must still not rely on passwordless sudo
for this path. It rewrites `ars.json`, so it holds the user identity helper's
lock for its whole run and refuses, changing nothing, while another tool holds
it.

Because the current shared `/etc/execution-substrate/tls` directory is already
narrowed for the landed AGS seal at `root:ags`, this ARS de-root step must not
widen that shared TLS directory and must not introduce a shared Unix-account
model. Instead, it stages only the ARS server cert, ARS server key, and ARS
client-CA bundle into dedicated ARS-readable paths under
`/etc/execution-substrate/ars-tls`.

The ARS hardening script must not accept `REMOTE_ALPHA_SERVICE_NAME`,
`REMOTE_ALPHA_SERVICE_USER`, `REMOTE_ALPHA_SERVICE_GROUP`,
`REMOTE_ALPHA_BINARY_PATH`, `REMOTE_ALPHA_CONFIG_PATH`,
`REMOTE_ALPHA_HEALTHCHECK_ENV_PATH`, `REMOTE_ALPHA_SERVICE_UNIT_PATH`,
`REMOTE_ALPHA_SERVICE_DROPIN_DIR`, `REMOTE_ALPHA_SERVICE_DROPIN_PATH`,
`--service-name`, `--service-user`, `--service-group`, `--binary-path`,
`--config-path`, `--healthcheck-env-path`, `--service-unit-path`,
`--service-dropin-dir`, or `--service-dropin-path` as mutable inputs. The
helper must fail fast instead of silently retargeting the ARS de-root step away
from the repo-owned ARS service posture. Only `--summary-path` and
`REMOTE_ALPHA_SUMMARY_PATH` may vary for output placement.

The summary schema for that host-local step record is:

- `execution-substrate.remote-alpha.ars-service-hardening-summary.v1`

The current host-local non-secret evidence summary for that ARS step is:

- `/var/tmp/execution-substrate-remote-alpha/ars-service-hardening-summary.json`

It is a host-local hardening record for the landed ARS de-root step, not a new
happy-path proof and not an ES lifecycle, readiness, runtime-profile, or
producer-contract surface.

Required summary fields for
`execution-substrate.remote-alpha.ars-service-hardening-summary.v1` are:

- `schema_version`
- `checked_at`
- `slice.classification`
- `slice.not_a_new_happy_path_proof`
- `service.name`
- `service.user`
- `service.group`
- `service.binary_path`
- `service.config_path`
- `service.health_url`
- `dependencies.server_tls.cert_file`
- `dependencies.server_tls.key_file`
- `dependencies.server_tls.client_ca_file`
- `dependencies.blob_root`
- `dependencies.index_file`
- `dependencies.local_state_paths`
- `dependencies.log_sink`
- `ownership_model.config_file`
- `ownership_model.tls_directory`
- `ownership_model.tls_files`
- `ownership_model.state_root`
- `ownership_model.blob_root`
- `ownership_model.index_file`
- `ownership_model.systemd_dropin`
- `validation.local_ars_health`
- `validation.local_ags_health`
- `validation.local_ags_publish_probe`
- `validation.state_ownership`
- `validation.ags_service_posture`
- `validation.egs_service_posture`
- `validation.es_service_posture`
- `preserved_remote_path.ars_loopback_only`
- `preserved_remote_path.direct_https_mtls`
- `preserved_remote_path.no_bridge`
- `preserved_remote_path.no_shared_filesystem`
- `security.ds_not_in_docker_group`
- `security.passwordless_sudo_for_ds`
- `not_claimed.es_or_egs_hardening`
- `not_claimed.es_public_contract_changes`
- `not_claimed.spire_selector_model_changes`
- `not_claimed.new_remote_happy_path_proof`

That summary must record only bounded safe evidence such as:

- the ARS service user/group and ARS config, TLS, and writable-state ownership
  model
- the exact ARS binary, config, TLS, blob-root, and index-file paths ARS needs
- ARS local `/health`, AGS local `/health`, and focused AGS publish-probe
  results after the change
- the preserved direct HTTPS/mTLS, no-bridge, and no-shared-filesystem facts
- explicit non-claim vocabulary for ES or EGS hardening, ES public-contract
  changes, SPIRE selector-model changes, and new happy-path proof claims

That summary and any derivative artifacts accepted as evidence for this step
must not persist:

- TLS private-key PEM bodies
- JWT-SVIDs
- Vault tokens
- API keys
- raw secret payloads
- raw retained-result bundles

The active repo-derived ARS service inputs for that ARS step remain:

- service name `ars`
- service user `ars`
- service group `ars`
- binary path `/usr/local/lib/execution-substrate/bin/ars`
- config path `/etc/execution-substrate/ars.json`
- healthcheck env path `/etc/execution-substrate/healthcheck.env`
- ARS bind `https://127.0.0.1:8442`
- source server cert at the time of the hardening `/etc/execution-substrate/tls/ars-server-cert.pem`
- source server key at the time of the hardening `/etc/execution-substrate/tls/ars-server-key.pem`
- source client CA / runtime root CA at the time of the hardening `/etc/execution-substrate/tls/runtime-ca.pem`
- dedicated ARS-readable TLS dir `/etc/execution-substrate/ars-tls`
- ARS-readable server cert `/etc/execution-substrate/ars-tls/ars-server-cert.pem`
- ARS-readable server key `/etc/execution-substrate/ars-tls/ars-server-key.pem`
- ARS-readable client CA / runtime root CA `/etc/execution-substrate/ars-tls/runtime-ca.pem`
- blob storage root `/var/lib/execution-substrate/ars/blobs`
- index file `/var/lib/execution-substrate/ars/index.json`
- systemd unit path `/etc/systemd/system/ars.service`
- systemd drop-in dir `/etc/systemd/system/ars.service.d`
- systemd drop-in path `/etc/systemd/system/ars.service.d/10-account.conf`

ARS reads the shared paths above only until the host is hardened:
`scripts/remote_alpha_harden_ars_service.sh` reads them when a host's
pre-hardening `ars.json` still names the shared TLS directory, copies them into
`/etc/execution-substrate/ars-tls`, and rewrites `ars.json` to the dedicated
paths. After that step, and on any later run, ARS reads only the dedicated
paths under `/etc/execution-substrate/ars-tls`. AGS keeps reading
`/etc/execution-substrate/tls/runtime-ca.pem` as its ARS root CA, so don't
remove it.

An ARS built from the current tree also needs `storage.runtime_dir`, which
this step neither sets nor gives a directory for; the box's ARS upgrade adds
it to `ars.json`, and the directory in its own drop-in, as
`.docs/system_overview/configuration.md` describes at the end of its list of
this step's inputs. That upgrade is `scripts/remote_alpha_upgrade_service.sh`
with `--service ars` (section "Remote Service Upgrade").

`Current invariant`: after the first run the ars account owns its state tree,
so a rerun must not follow names in it (whole-trunk red-team RT-1,
2026-11-24). The state step opens every directory and file without following
links, refuses a link, a file with more than one link, anything that is not a
directory or regular file, and a tree more than 16 directories deep, checks
the whole tree before it changes anything, and requires the state root's
parent to belong to root and not be writable by group or others.

### EGS De-root Step

The EGS step in this tranche is already landed. It remains documented because
its helper, summary schema, and preserved evidence shape still define tranche
state that later ES slices must not disturb.

That step is intentionally limited to:

- moving only `egs.service` from the default root service context to a
  dedicated non-root `egs:egs` account
- preserving the current EGS internal-only loopback listener at
  `https://127.0.0.1:8443`
- preserving AGS local `/health` plus a focused
  `POST /v1/artifacts:publish` probe through the existing AGS -> ARS loopback
  dependency path
- preserving local ES `/health` plus
  `GET /v1/executions:contract` through the current direct HTTPS/mTLS path
- preserving the current AGS `ags:ags` posture
- preserving the current ARS `ars:ars` posture
- recording a non-secret host-local summary for the landed step
- preserving the current ES `User=es`, `Group=es`, `UMask=0027` posture
- leaving the current SPIRE selector model unchanged for this tranche
- preserving the current no-bridge and no-shared-filesystem remote path facts

The repo-owned host-local hardening command for that EGS de-root step is:

- `sudo scripts/remote_alpha_harden_egs_service.sh`

That command must be run as root because the current live Alpha posture keeps
EGS config, the pre-hardening source TLS material, and the inline signer
material in that config root-owned before the slice is applied, and `ds` must
still not rely on passwordless sudo for this path. It rewrites `egs.json`, so it holds
the user identity helper's lock for its whole run and refuses, changing
nothing, while another tool holds it.

If the target host already has an `egs` user/group, the helper must prove that
the pre-existing service account is still acceptably narrow for this slice
before it is reused. At minimum, that check must confirm primary group `egs`,
no supplementary groups, and no unexpected extra members in the `egs` group
itself; otherwise the helper must fail instead of silently claiming a
dedicated narrow account/group.

Because the current shared `/etc/execution-substrate/tls` directory remains
narrowed for the landed AGS seal at `root:ags`, this EGS de-root step must not
widen that shared TLS directory and must not introduce a shared Unix-account
model. Instead, it stages only the EGS server cert, EGS server key, and EGS
client-CA bundle into dedicated EGS-readable paths under
`/etc/execution-substrate/egs-tls`.

The EGS hardening script must not accept `REMOTE_ALPHA_SERVICE_NAME`,
`REMOTE_ALPHA_SERVICE_USER`, `REMOTE_ALPHA_SERVICE_GROUP`,
`REMOTE_ALPHA_BINARY_PATH`, `REMOTE_ALPHA_CONFIG_PATH`,
`REMOTE_ALPHA_HEALTHCHECK_ENV_PATH`, `REMOTE_ALPHA_SERVICE_UNIT_PATH`,
`REMOTE_ALPHA_SERVICE_DROPIN_DIR`, `REMOTE_ALPHA_SERVICE_DROPIN_PATH`,
`--service-name`, `--service-user`, `--service-group`, `--binary-path`,
`--config-path`, `--healthcheck-env-path`, `--service-unit-path`,
`--service-dropin-dir`, or `--service-dropin-path` as mutable inputs. The
helper must fail fast instead of silently retargeting the EGS de-root step away
from the repo-owned EGS service posture. Only `--summary-path` and
`REMOTE_ALPHA_SUMMARY_PATH` may vary for output placement.

The summary schema for that host-local step record is:

- `execution-substrate.remote-alpha.egs-service-hardening-summary.v2`

The current host-local non-secret evidence summary for that EGS step is:

- `/var/tmp/execution-substrate-remote-alpha/egs-service-hardening-summary.json`

It is a host-local hardening record for the EGS de-root step, not a new
happy-path proof and not an ES lifecycle, readiness, runtime-profile, or
producer-contract surface.

Required summary fields for
`execution-substrate.remote-alpha.egs-service-hardening-summary.v2` are:

- `schema_version`
- `checked_at`
- `slice.classification`
- `slice.not_a_new_happy_path_proof`
- `service.name`
- `service.user`
- `service.group`
- `service.binary_path`
- `service.config_path`
- `service.health_url`
- `dependencies.server_tls.cert_file`
- `dependencies.server_tls.key_file`
- `dependencies.server_tls.client_ca_file`
- `dependencies.signer.material_location`
- `dependencies.runtime_trust.material_location`
- `dependencies.publication.material_location`
- `dependencies.local_state_paths`
- `dependencies.log_sink`
- `ownership_model.account.group_members`
- `ownership_model.config_file`
- `ownership_model.tls_directory`
- `ownership_model.tls_files`
- `ownership_model.runtime_state`
- `ownership_model.systemd_dropin`
- `validation.local_egs_health`
- `validation.local_ags_health`
- `validation.local_ags_publish_probe`
- `validation.local_es_health`
- `validation.local_es_contract_probe`
- `validation.service_account_narrowness`
- `validation.service_account_narrowness.group_members`
- `validation.service_account_narrowness.unexpected_group_members`
- `validation.ownership`
- `validation.ags_service_posture`
- `validation.ars_service_posture`
- `validation.es_service_posture`
- `preserved_remote_path.egs_loopback_only`
- `preserved_remote_path.direct_https_mtls`
- `preserved_remote_path.no_bridge`
- `preserved_remote_path.no_shared_filesystem`
- `security.ds_not_in_docker_group`
- `security.passwordless_sudo_for_ds`
- `security.shared_unix_account_model_introduced`
- `not_claimed.es_de_root`
- `not_claimed.es_public_contract_changes`
- `not_claimed.spire_selector_model_changes`
- `not_claimed.new_remote_happy_path_proof`

For this EGS host-local summary, the preserved-remote/security facts above are
not all the same kind of evidence:

- `validation.service_account_narrowness` must prove the `egs` account remains
  narrow for this slice before the summary may describe it as dedicated. At
  minimum that proof requires primary group `egs`, no supplementary groups, and
  no unexpected extra members in the `egs` group itself.
- `validation.service_account_narrowness` must record the actual primary group,
  supplementary groups, and effective `egs` group members seen by the helper.
- `preserved_remote_path.direct_https_mtls` must be an inference record
  derived from current AGS/ES host config plus the host-local HTTPS+mTLS
  probes. It is not a Mac-side reachability proof.
- `preserved_remote_path.no_bridge` and
  `preserved_remote_path.no_shared_filesystem` must be explicit operator
  assertion records unless a future slice adds proof inputs that can validate
  them directly.
- `security.shared_unix_account_model_introduced` must be derived from
  `validation.service_account_narrowness`. It must not report `false` unless
  the helper has proved the EGS account remained narrow for this slice.

That summary must record only bounded safe evidence such as:

- the EGS service user/group and EGS config/TLS ownership model
- the exact EGS binary, config, TLS, and signer/runtime-trust/publication
  material locations EGS needs
- the explicit fact that EGS has no dedicated writable state in this slice
- EGS local `/health`, AGS local `/health`, focused AGS publish-probe, ES local
  `/health`, and ES local `GET /v1/executions:contract` results after the
  change
- the preserved direct HTTPS/mTLS, no-bridge, and no-shared-filesystem facts
- explicit non-claim vocabulary for ES de-root, ES public-contract changes,
  SPIRE selector-model changes, and new happy-path proof claims

Current reruns of the landed EGS step must preserve the current AGS `ags:ags`,
ARS `ars:ars`, and ES `User=es`, `Group=es`, `UMask=0027` service postures
while recording validation only as bounded hardening evidence.

That summary and any derivative artifacts accepted as evidence for this step
must not persist:

- signer private-key bytes
- TLS private-key PEM bodies
- JWT-SVIDs
- Vault tokens
- API keys
- private keys
- raw secret payloads
- raw retained-result bundles

The active repo-derived EGS service inputs for that EGS step remain:

- service name `egs`
- service user `egs`
- service group `egs`
- binary path `/usr/local/lib/execution-substrate/bin/egs`
- config path `/etc/execution-substrate/egs.json`
- healthcheck env path `/etc/execution-substrate/healthcheck.env`
- EGS bind `https://127.0.0.1:8443`
- source server cert at the time of the hardening `/etc/execution-substrate/tls/egs-server-cert.pem`
- source server key at the time of the hardening `/etc/execution-substrate/tls/egs-server-key.pem`
- source client CA / runtime root CA at the time of the hardening `/etc/execution-substrate/tls/runtime-ca.pem`
- dedicated EGS-readable TLS dir `/etc/execution-substrate/egs-tls`
- EGS-readable server cert `/etc/execution-substrate/egs-tls/egs-server-cert.pem`
- EGS-readable server key `/etc/execution-substrate/egs-tls/egs-server-key.pem`
- EGS-readable client CA / runtime root CA `/etc/execution-substrate/egs-tls/runtime-ca.pem`
- signing key in the secret store, named by `signer.key_name` in `/etc/execution-substrate/egs.json`
- files that EGS logs in to the secret store with: `vault-ca.pem`, `egs.pem` and `egs-key.pem` in `/etc/execution-substrate/secret-store`
- runtime-trust policy location `/etc/execution-substrate/egs.json`
- publication metadata location `/etc/execution-substrate/egs.json`
- no EGS-local writable state paths
- systemd unit path `/etc/systemd/system/egs.service`
- systemd drop-in dir `/etc/systemd/system/egs.service.d`
- systemd drop-in path `/etc/systemd/system/egs.service.d/10-account.conf`

EGS reads the shared paths above only until the host is hardened:
`scripts/remote_alpha_harden_egs_service.sh` reads them when a host's
pre-hardening `egs.json` still names the shared TLS directory, copies them into
`/etc/execution-substrate/egs-tls`, and rewrites `egs.json` to the dedicated
paths. After that step, and on any later run, EGS reads its server cert, its
server key and its client CA only from `/etc/execution-substrate/egs-tls`. AGS
keeps reading `/etc/execution-substrate/tls/runtime-ca.pem` as its ARS root CA,
so don't remove it.

## Remote ES Config/TLS Ownership Prep Slice

Remote Supported-Host Alpha may also apply one separate ES config/TLS
ownership prep slice without changing the live ES service user.

Archived v1 evidence recorded this earlier bounded ES state:

- ES config/TLS prep is applied.
- ES stable writable-state roots are prepared.
- the observed long-lived `es.service` ran as `User=es`,
  `Group=es`, `UMask=0027`.
- post-apply `/health`, `GET /v1/executions:contract`, the retained-result
  fetch/materialization flow, and the current lowest-cost existing happy path
  all passed.
- the then-current future-mode writable-state check passed with the long-lived service at
  `es:es`.
- Infrastructure Manager readiness was accepted for that historical exercise.
- this does not claim full ES/runtime de-root.
- the root-start runtime helper, Nomad task `User: "0:0"`, helper-private
  SPIRE traversal, broad selector posture, and Vault/workload-zone handoff
  remain bounded compatibility edges.
- old root-era staging/results roots were recorded as preserved
  rollback/debug/evidence state. That record does not authorize current cleanup,
  archive, recursive ownership change, or deletion.

The config/TLS, binary-deployment, and writable-state subsections below still
describe earlier bounded slices whose own apply summaries intentionally record
`root(default)` at those earlier steps. That historical wording remains true
for those slice-specific artifacts and should not be read as the current live
service posture after the later bounded `User=es` service-user migration.

This slice is intentionally limited to:

- introducing dedicated ES-readable config ownership plus a dedicated
  ES-readable TLS directory for the current ES runtime config
- preserving the current direct HTTPS/mTLS ES `/health` and
  `GET /v1/executions:contract` path
- preserving the current AGS, ARS, and EGS service postures
- preserving the current SPIRE selector posture, SPIRE socket traversal, and
  Vault/runtime-helper semantics
- preserving the current Nomad task user model
- leaving ES staging and retained-results ownership untouched
- recording one non-secret host-local summary for the prep step
- leaving `es.service` in its then-live `root(default)` posture for this
  earlier slice
- preserving the current no-bridge and no-shared-filesystem remote path facts

This slice is a `Bounded slice rule` on host-local ES-readable ownership only.
Its defining `Temporary compatibility edge` is that, at that earlier step, live
`es.service` remained `root(default)` while dedicated `root:es` readable
config/TLS material was prepared for the later ES de-root slice.

The preferred repo-side operator wrapper for that slice is:

- `scripts/remote_alpha_stage_es_config_tls_prep.sh`

That productized wrapper runs from the operator repo, stages only the minimal
helper tree onto the remote host, defaults to non-mutating check-only, records
the required staging provenance, executes only from the root-owned staged
helper path, and requires `--apply` before any live mutation is attempted.

The remote staged helper entrypoint for that slice remains:

- `scripts/remote_alpha_prepare_es_config_tls.sh`

The remote host does not need a full Execution Substrate repo checkout for
this slice. The current accepted live-host invocation model is transient
helper staging from the operator repo into a root-owned staging tree under
`/var/tmp/execution-substrate-remote-alpha/helper-staging/`.

At minimum, the operator must stage the repo-owned wrapper
`scripts/remote_alpha_prepare_es_config_tls.sh` and its sourced helper
`scripts/internal/remote_alpha_prepare_es_config_tls.sh`, preserving their
relative layout under that staging tree so the staged wrapper path is:

- `/var/tmp/execution-substrate-remote-alpha/helper-staging/scripts/remote_alpha_prepare_es_config_tls.sh`

Execution must run from that root-owned staged tree, not from a user-writable
upload path. Any user-scoped upload directory is transport only and must not
be used as the execution path for the live helper invocation.

The staged wrapper must still be run as root because the current live Alpha
posture keeps ES config and the current shared TLS material root-owned before
the slice is applied, and `ds` must still not rely on passwordless sudo for
this path.

The required operator-staged provenance record for that transient helper tree
must include:

- the local git commit when available
- the sha256 of each staged helper file
- the remote staged path
- the remote owner/mode proving the staged tree is root-owned rather than a
  user-writable upload path

The required operator-staged flow for this slice is:

1. Prefer the repo-side wrapper
   `scripts/remote_alpha_stage_es_config_tls_prep.sh --ssh-target <user@host>`
   for the default non-mutating check-only path. That wrapper must stage only
   the minimal helper tree from the local operator repo snapshot; a full
   remote repo checkout is not required.
   Copy only the minimal helper tree from the local operator repo snapshot; a
   full remote repo checkout is not required.
2. Install that helper tree into
   `/var/tmp/execution-substrate-remote-alpha/helper-staging/` as a root-owned
   staged tree, record the required provenance above, and execute the staged
   wrapper from that location.
3. Run the staged wrapper with `--check-only` before any live apply.
4. Review the `--check-only` JSON report. Apply may proceed only when
   `result.ok=true`, `plan.blockers` is empty,
   `plan.service_identity_would_remain_root_default=true`, and
   `validation.config_rewrite_scope.status=pass`; the planned writes must stay
   limited to `/etc/execution-substrate/es.json`,
   `/etc/execution-substrate/es-tls`, the files beneath that dedicated TLS
   directory, and the configured summary path.
5. Run the staged wrapper without `--check-only` only after those gates pass.
   That run rewrites `es.json`, so it holds the user identity helper's lock
   until it ends and refuses, changing nothing, while another tool holds it;
   `--check-only` takes no lock.
6. Preserve the apply summary, backup path, rollback notes, live
   `es.service` identity, and post-apply `/health` plus
   `GET /v1/executions:contract` status as the bounded post-apply evidence
   set.
7. Remove the transient helper staging tree after that bounded evidence is
   collected, while preserving the apply backup and summaries under
   `/var/tmp/execution-substrate-remote-alpha/`.
8. Do not run governed proof as part of this staged operator flow.

This operator-staged flow is ownership prep only. It is not ES de-rooting.

The preferred productized operator commands are:

- `scripts/remote_alpha_stage_es_config_tls_prep.sh --ssh-target <user@host>`
- `scripts/remote_alpha_stage_es_config_tls_prep.sh --ssh-target <user@host> --apply`
- `scripts/remote_alpha_stage_es_config_tls_prep.sh --ssh-target <user@host> --output-dir .out/remote-alpha-m75q`
- `scripts/remote_alpha_stage_es_config_tls_prep.sh --ssh-target <user@host> --output-dir .out/remote-alpha-m75q --apply`

The wrapper's default invocation above must remain check-only. The second form
must run apply only after the wrapper's repo-side gate validation accepts the
check-only JSON report for this slice.

When `--output-dir` points at an Infrastructure Manager profile directory such
as `.out/remote-alpha-m75q`, the wrapper must write predictable local evidence
artifacts with the filenames Infrastructure Manager consumes directly:

- `es-config-tls-check-only.json`
- `es-config-tls-helper-staging-record.json`
- `es-config-tls-apply-summary.json` when `--apply` is used
- `es-config-tls-apply-stdout.txt` when `--apply` is used

Those local artifacts are hardening evidence/provenance only. They are not a
new governed proof, they do not authorize a wider ES prep slice, and they do
not change the host-local apply summary contract under
`/var/tmp/execution-substrate-remote-alpha/es-config-tls-prep-summary.json`.

The wrapper saves `es-config-tls-apply-summary.json` only when this run's apply
wrote it, also after failed checks: apply names the summary on its stdout once
it has written it. With `--apply` the wrapper first removes an earlier run's
apply summary and stdout from the output folder. So after an apply that was
refused, for example because another tool holds the lock, the folder holds no
apply summary. When the connection breaks during apply, the wrapper cannot
see whether apply still runs, and its message names the path to look at on
the host. A file there can be an earlier run's.

That machine-readable prep record must keep the live bridge explicit through
`slice.classification`, `slice.not_a_new_happy_path_proof`, and
`slice.temporary_compatibility_edge`; the last field must continue to name the
active `root(default)` service-user posture as the temporary compatibility edge
for this ownership-prep-only slice.

The required first step before any live apply is:

- `sudo /var/tmp/execution-substrate-remote-alpha/helper-staging/scripts/remote_alpha_prepare_es_config_tls.sh --check-only`

## Historical Remote ES Writable-State Readiness Evidence Flow — Retired

Everything in this subsection records the superseded v1 route and artifact
shape for archival interpretation only. It is not current operator guidance.
The wrapper now reaches a fixed tombstone for every argument and performs no
host contact, inspection, staging, temporary creation, or evidence production.

Remote Supported-Host Alpha may also record one separate ES writable-state
readiness evidence flow without mutating the live ES host state.

This flow is intentionally limited to:

- staging only the minimal repo-owned checker helper tree needed to run the
  current non-mutating writable-state readiness checker
- preserving the then-live `es.service` `root(default)` posture
- preserving the current AGS, ARS, and EGS service postures
- preserving the current SPIRE selector posture, SPIRE socket traversal, and
  Vault/runtime-helper semantics
- preserving the current Nomad task user model
- collecting readiness evidence and staging provenance only
- leaving ES config/TLS ownership, staging ownership, retained results, and
  service identity unchanged
- preserving the current no-bridge and no-shared-filesystem remote path facts

This flow is `Checker-backed` operator evidence only. It is non-mutating
except for temporary checker staging under the helper staging tree. It is
readiness evidence only. It is not governed proof. It is not approval to
de-root ES.

The preferred repo-side operator wrapper for this flow is:

- `scripts/remote_alpha_stage_es_writable_state_readiness_check.sh`

The remote staged helper entrypoint for this flow remains:

- `scripts/remote_alpha_check_es_writable_state_readiness.sh`

The checker's sourced internal helper remains:

- `scripts/internal/remote_alpha_check_es_writable_state_readiness.sh`

The remote host does not need a full Execution Substrate repo checkout for
this evidence flow. The current accepted live-host invocation model is
transient helper staging from the operator repo into a root-owned staging tree
under `/var/tmp/execution-substrate-remote-alpha/helper-staging/`.

At minimum, the operator must stage only:

- `scripts/remote_alpha_check_es_writable_state_readiness.sh`
- `scripts/internal/remote_alpha_check_es_writable_state_readiness.sh`

The staged helper layout must preserve those relative paths under the
root-owned staging tree so the staged checker path is:

- `/var/tmp/execution-substrate-remote-alpha/helper-staging/<run-id>/scripts/remote_alpha_check_es_writable_state_readiness.sh`

Execution must run from that root-owned staged tree, not from a user-writable
upload path. Any user-scoped upload directory is transport only and must not
be used as the execution path for the staged checker invocation.

The staged checker must still be run as root because the accepted Alpha
posture keeps live ES writable-state and runtime-helper semantics in the
current root-compatible model. The default wrapper path must perform a
noninteractive `sudo -n` preflight and fail cleanly with structured
`sudo_unavailable` evidence if passwordless sudo is not available. An explicit
`--interactive-sudo` mode may be used only from a visible terminal when a
bounded password handoff is authorized. Batch execution must stay bounded and
must not rely on a forced-PTY heredoc path. Interactive collection must write
stage-stat and checker outputs to user-owned remote artifact files and fetch
them afterward rather than redirecting tty-backed SSH stdout directly into the
local evidence files. The interactive privileged portion of the staged checker
flow should complete within one visible sudo-backed SSH session so the
operator does not need to re-enter the password for separate staged-install,
stage-stat, and checker legs.

The wrapper must default to `--mode alpha-compat`. Operators must request
explicit `--mode future-non-root-required` when they want a non-mutating
future-readiness gate. Those blocker findings were expected before the
now-applied long-lived service-user migration, and they remain valid readiness
evidence rather than wrapper failure by themselves when the gate is rerun
against later host drift or rollback-window changes.

The required operator-staged provenance record for this transient helper flow
must include:

- the local git commit when available
- the sha256 of each staged helper file
- the remote staged path
- the remote owner/mode proving the staged tree is root-owned rather than a
  user-writable upload path
- the requested checker mode
- the sudo mode used for staged execution
- whether staging occurred
- whether the checker ran
- whether transient staging was removed
- whether `sudo_unavailable` blocked noninteractive root-owned staging
- whether `wrapper_tooling_error` blocked execution before checker evidence was
  accepted
- any sudo or preflight blocker if staging could not proceed

The required operator-staged flow for this evidence slice is:

1. Prefer the repo-side wrapper
   `scripts/remote_alpha_stage_es_writable_state_readiness_check.sh --ssh-target <user@host>`
   for the default noninteractive path. That wrapper must stage only the
   minimal helper tree from the local operator repo snapshot; a full remote
   repo checkout is not required.
   Use `--interactive-sudo` only when the default noninteractive `sudo -n`
   preflight reports `sudo_unavailable` and a visible terminal is available
   for the bounded password handoff.
2. Install that helper tree into
   `/var/tmp/execution-substrate-remote-alpha/helper-staging/<run-id>/` as a
   root-owned staged tree, record the required provenance above, and execute
   the staged checker from that location. Batch execution must use bounded
   remote commands that terminate and must not drop into an interactive shell.
   Interactive runs must keep sudo prompts on the visible terminal instead of
   hiding them behind local stdout redirection, and should not reopen separate
   password-backed SSH legs for staged install, stage-stat capture, and
   checker execution.
3. Run the wrapper's default `--mode alpha-compat` flow when collecting
   current Alpha-compatible readiness evidence.
4. Use `--mode future-non-root-required` only when the repo wants an explicit
   non-mutating future readiness gate. A checker result with
   `overall_classification=blocker` is still valid measurement evidence when
   the JSON is structurally valid and honest.
5. Review the local `es-writable-state-readiness.json` artifact. Collection
   must fail closed only when the staged helper tree is not root-owned, staged
   files are group-writable or world-writable, checker output is malformed,
   checker output claims mutation, or checker output does not match the
   requested mode.
6. Preserve the local
   `es-writable-state-readiness-helper-staging-record.json` artifact as
   provenance only. That staging record is not proof and is not readiness by
   itself.
7. Remove the transient helper staging tree after successful collection.
   `--keep-staging-on-failure` may retain it for diagnostics.
8. Do not run governed proof as part of this staged operator flow.

This operator-staged flow is readiness evidence only. It is not proof. It is
not approval to de-root ES.

The preferred productized operator commands are:

- `scripts/remote_alpha_stage_es_writable_state_readiness_check.sh --ssh-target <user@host>`
- `scripts/remote_alpha_stage_es_writable_state_readiness_check.sh --ssh-target <user@host> --mode future-non-root-required`
- `scripts/remote_alpha_stage_es_writable_state_readiness_check.sh --ssh-target <user@host> --output-dir .out/remote-alpha-m75q`
- `scripts/remote_alpha_stage_es_writable_state_readiness_check.sh --ssh-target <user@host> --output-dir .out/remote-alpha-m75q --keep-staging-on-failure`

When `--output-dir` points at an Infrastructure Manager profile directory such
as `.out/remote-alpha-m75q`, the wrapper must write predictable local evidence
artifacts with the filenames Infrastructure Manager consumes directly:

- `es-writable-state-readiness.json`
- `es-writable-state-readiness-helper-staging-record.json`

Those local artifacts are readiness evidence and provenance only. They are not
a governed proof, they did not by themselves authorize the later bounded
service-user migration, and they do not claim full ES/runtime de-root.

## Remote ES Binary Deployment Surface

Remote Supported-Host Alpha may now carry one repo-side operator surface that
replaces the ES binary and its runtime helper on the host with ones built from
this repository before any writable-state or service-user mutation is
attempted.

This surface is intentionally limited to:

- the live `es` binary at `/usr/local/lib/execution-substrate/bin/es`
- the live runtime helper binary at `/usr/local/bin/es-runtime-support`
- default non-mutating `--check-only` plus explicit `--apply` for any later
  live operator use
- preserving the accepted ES config/TLS ownership prep bridge
- preserving the accepted live `es.service` identity on the host without
  changing `User=`, `Group=`, or `UMask=`
- preserving ES public contracts, lifecycle semantics, retained-result
  semantics, `authority_handoff`, staging/results ownership, and all current
  bounded runtime compatibility edges
- refusing to run governed proof as part of the helper flow

Historical note:

- the earlier live-host-evidenced binary deployment apply happened before the
  later service-user migration, so those earlier apply summaries honestly
  record `root(default)`
- current binary deployments must instead preserve the accepted long-lived
  `User=es`, `Group=es`, `UMask=0027` posture and must not treat that
  accepted service identity as drift
- current binary deployments must block any root-like service identity
  instead of silently preserving it; if operators ever need to return to a
  root-era service posture, that is a separate rollback/service-user surface
  rather than a binary-deployment helper mode

The preferred public repo-side/operator surface is:

- `scripts/remote_alpha_deploy_es_binaries.sh`

Its sourced internal implementation is:

- `scripts/internal/remote_alpha_deploy_es_binaries.sh`

Its payload build, which the stage step runs on the caller's workstation and
does not stage, is:

- `scripts/internal/remote_alpha_deploy_es_binaries_build.py`

The payload is built from commit `HEAD` of the caller's clone, and root on
the box builds nothing:

- The stage step runs the clone's own
  `remote_alpha_deploy_es_binaries_build.py build --out <upload>/payload
  --commit <HEAD> --go <the go on PATH> --scripts`, unprivileged. Its build is the service
  upgrade's hermetic build, with the service upgrade's build inputs block and
  go build info block word for word (section "Remote Service Upgrade";
  `TestAGSAndESUpgradesCheckTheBuildInputsAlike` holds the deployment's
  build, the service upgrade's and the ES upgrade's together): go and git work
  only in a new build root of its own, with a new clone of the commit, new
  Go folders and an empty `HOME`; modules come only as the commit's
  `go.sum` pins them; and the build judges what still comes from outside
  the root (the go program, `GOROOT`, `/usr/bin`, `/bin`, `git`, the
  temporary folder, the clone's `.git` and the payload folder's place)
  before go builds, every folder and link on the way to each, and on macOS
  their volumes (section "Remote Service Upgrade"). It builds `./cmd/es`, `./cmd/es-runtime-support` and
  the three config checks with `go build -trimpath -buildvcs=true` and
  `go1.26.12`, and each binary's own Go build info must name a clean
  `go1.26.12` build of its package at the commit with exactly the build's
  settings. The clone's tracked files must be the commit's, since what the
  stage step stages is the commit: a changed one is refused. Its untracked
  and ignored files, the default output folder `.out/remote-alpha-m75q`
  among them, never reach go, and the clone stays as it was (no `git` of the
  build writes its index). The payload folder must not exist yet; it may lie
  in the clone's ignored output folder. The build writes
  `payload/build-provenance.json` (schema
  `execution-substrate.remote-alpha.es-binary-deployment-payload.v2`: the
  commit, the Go version, `dirty_worktree: false`, the build commands, each
  binary's SHA-256 and the time). With `--scripts` it also writes, from its
  own clone of the commit, the deployment's two scripts, which root runs on
  the box, and `scripts/internal/remote_alpha_output_dir.sh`, whose function
  the stage step puts in front of each batch that checks the host's
  artifact folder (root's install, the interactive check and apply
  sequences, and the cleanup), into `scripts/` next to the payload folder,
  each read once and compared with the commit's blob and mode, and refuses
  a `scripts` folder that is already there. The stage step uploads those
  two scripts and the payload, and reads the output folder check for those
  batches from that copy of `remote_alpha_output_dir.sh`, so the files root
  receives, and the output folder check at the front of those batches, are
  the commit's, read from the build's clone, even when the worktree changes
  after the build compared it. The rest of each batch is the stage step's
  own text: its own scripts (the wrapper, its internal script and the build
  helper) run from the clone's worktree, so the clone, its worktree too,
  must be writable by the operator alone. The build refuses those three
  scripts, and every folder on the way to them, when an account other than
  the builder and root could change them, as it refuses such a `.git`; that
  catches a clone others can write before anyone stages from it, and cannot
  undo what such an account already changed. Any refusal stops the stage
  step before anything is uploaded, as a `wrapper_tooling_error`.
- The stage step makes the upload folder, the payload folder's place, `0700`
  whatever the caller's umask, and only looks `go` up on `PATH`: it runs no
  `go` before the build has judged the program, and the build refuses a Go
  other than `go1.26.12` itself. The staging record names the commit the
  stage step handed to the build; `HEAD` is read once.
- The workstation's Go therefore has to pass the same checks as the box's
  Go for the upgrades: a Go installation that a group or others can write
  (Homebrew can leave its folders writable by the `admin` group, for
  example), or one with an access control list entry that lets another
  account write, is refused with the path and the fix. The workstation's Go
  cache and module cache are not used; its module download cache only seeds
  the build's downloads.
- The root-owned helper on the box only loads the staged payload. Without
  one, it reports the blocker `local_payload`, which names the stage step;
  it no longer builds a payload as root from a tree that holds the sources,
  with whatever `go` and environment root had.
- Tests. `scripts/remote_alpha_deploy_es_binaries_build_test.go` runs the
  build against a throwaway git repository with the service upgrade's fake `go`
  and fixture: the payload and its provenance, also into the clone's
  ignored output folder past untracked files, which the build leaves as
  they were; go building each package once into the build root from its
  clone, with only the root's folders and the fixed settings; and the
  refusals that reach it (another Go, another commit, a short commit, a
  changed tracked file, a change in the build's clone while go builds, a
  checkout `.git` file its group can write, a temporary folder others can
  write, a `GOROOT` others can write, a go program named by a relative
  path, a failed build, build info that names another commit, another
  package, another Go or a modified checkout or carries a `DefaultGODEBUG`,
  a payload folder that exists or that goes into a folder others can
  write), and the record's schema, build commands, empty status and time;
  with `--scripts`, a `scripts` folder that exists is refused.
  `scripts/remote_alpha_upgrade_build_isolation_test.go` runs it with the
  real `go` past a `go.work` above the clone and a go env file, as it runs
  the upgrades' builds. `scripts/remote_alpha_stage_es_binaries_upload_tree_test.go`
  runs the stage step's upload tree, the step `stage_main` runs, under umask
  `002`: the caller's untracked and ignored files, even ones its group can
  write, and its git config in `HOME` and in the environment
  (`core.autocrlf`, which would check files out with other line ends)
  change nothing, the upload folder is `0700`, the caller's clone is left
  byte for byte as it was, go builds in the build root's clone, the root is
  removed, and a changed tracked file is refused; the two scripts in the
  upload tree are the commit's even when the worktree's copies change at
  copy time and are put back before the build compares them, or change
  while go builds; and when go rewrites the worktree's two scripts and
  `remote_alpha_output_dir.sh` while it builds, no batch the stage step
  sends the fake host carries the worktree's text, and the staging record
  hashes the upload tree's copies, which are the commit's; without the
  upload tree's copy of `remote_alpha_output_dir.sh` the batch builder
  refuses and never falls back to the worktree's; and the build refuses
  the stage step's scripts, or a folder on the way to them, that others can
  write. The stage step runs no `go` in a folder others can write
  (`remote_alpha_deploy_es_binaries_build_test.go`), and its record names
  the commit built when `HEAD` moves while go builds.
  `scripts/remote_alpha_upgrade_build_hermetic_test.go` holds the path
  judge to links on the way (`..` after a link goes up from where the link
  led; 40 links on one path pass and a 41st is refused), to `statfs`
  (crafted bytes) and to the files handed on from the clone, in all three
  carriers; on macOS,
  `scripts/remote_alpha_build_volume_ownership_darwin_test.go` attaches a
  disk image with `-owners off` (refused) and `-owners on` (not refused).
  `scripts/remote_alpha_deploy_es_binaries_test.go` requires that the
  helper without a staged payload runs no `go`, even from a tree with the
  sources.
- A text guard keeps Go builds in the build inputs block. It is a
  best-effort tripwire, not a parser of shell or Python, and it claims only
  the shapes that the true rows of `TestGoBuildGuardPatterns` list.
  `scripts/go_build_only_in_shared_block_test.go` fails when a script of
  the repository (a `.sh`, `.bash` or `.py` file, or one whose first line
  starts with `#!`, a choice it tests) runs `go build`, `go run` or
  `go install` outside the block in one of these shapes:
  - a shell command: `go build`, also after `env NAME=value`, `;`, `&&`,
    `||`, `(` or a backquote; `go -C <dir> build`; `go1.26.12 build`;
    `/usr/local/go/bin/go build`; `"${GO}" build` or `"$go_program"
    install`; `$(command -v go)`, `$(which go)`, `$(type -P go)` or
    `$(type -p go)` before `build`; continued over lines with a backslash;
    followed by a space, a quote of either kind, a backquote, `;`, `&`,
    `|`, `)` or the line's end;
  - an argument list: `[go, "build"]`, `["go", "build"]`, with the program
    `args.go`, `go_program`, `gobin`, `toolchain_go`, `GO`,
    `os.fspath(go)`, a quoted path ending in `/go`, `which("go")`,
    `shutil.which("go")` or `cfg["go"]`; with `"-C", repo` or `*flags`
    before the command; `["go"] + ["build"]`;
  - in Python, a shell string run by `os.system` (also with a space before
    the parenthesis), `os.popen`, `getoutput`, `getstatusoutput`,
    `create_subprocess_shell`, `shlex.split` or `shell=True` (also with
    spaces around `=`), that holds `go build`, also after `env
    NAME=value`, `GOOS=linux` or `cd dir &&`, or holds `go1.26.12 build`,
    `go -C x build`, a path ending in `/go`, `f"{go} build"`, `{GO}`,
    `{self.go_program}`, `{toolchain_go}`, `$GO` or `"${GO}"`;
  - the command string of `sh`, `bash`, `dash`, `zsh` or `ksh` in an
    argument list, by name, by a path such as `/bin/bash`,
    `/usr/local/bin/bash` or `/opt/homebrew/bin/zsh`, or through
    `shutil.which("bash")`; with `-c`, `-lc`, `-ec` or `-ce`, after
    options such as `-e`, `-l`, `+h`, `--norc`, `-o pipefail`,
    `-eo pipefail`, `--noprofile --norc -eo pipefail`, `+O extglob`,
    `--rcfile rc` or `--init-file rc`; with `--` after `-c`; with an `f`,
    `r`, `rf` or `b` prefix; holding go as the Python shell strings above
    do, also after quotes of the other kind or escaped ones
    (`cd '{repo}' && go build`, `env X='a b' go build`, `'"$GO" build'`).

  Among what it does not see, which rows pin: a go program held in a
  variable such as `${TOOLCHAIN}`, `[toolchain, "build"]`,
  `[mygo, "build"]` or `f"{mygo} build"`, or in an expression
  (`{cfg['go']}`); options after `-c`; and `shell=1`. It reads one line at
  a time, so it also misses a command assembled across lines or in
  variables, and `eval`. Review remains the check for all of those. It
  fails unless the test names the
  script with its reason: the supported-local setup script
  (`scripts/72_supported_local_setup.sh`), which builds for the developer's own
  local Docker setup, and `scripts/generate_control_plane_dockerfile.sh`, whose
  `go build` lines run inside the image build. A named script that builds nothing
  any more fails it too, and each carrier of the block runs `go build` exactly
  once, in `go_build`.

When remote staging is used through `--ssh-target`, the helper must stage only
the minimal helper files plus the built linux/amd64 binary payloads required
for this surface:

- `scripts/remote_alpha_deploy_es_binaries.sh` and
  `scripts/internal/remote_alpha_deploy_es_binaries.sh`, as the build wrote
  them from its clone of the commit
- one staged payload file for `/usr/local/lib/execution-substrate/bin/es`
- one staged payload file for `/usr/local/bin/es-runtime-support`
- three staged config checks, `payload/esconfigcheck`,
  `payload/agsconfigcheck` and `payload/egsconfigcheck`, built from the same
  tree as the binaries
- one staged payload provenance file `payload/build-provenance.json`

The repo-side upload step must preserve the exact remote relative paths the
root-owned install step later consumes:

- `<upload-root>/scripts/remote_alpha_deploy_es_binaries.sh`
- `<upload-root>/scripts/internal/remote_alpha_deploy_es_binaries.sh`
- `<upload-root>/payload/es`
- `<upload-root>/payload/es-runtime-support`
- `<upload-root>/payload/esconfigcheck`
- `<upload-root>/payload/agsconfigcheck`
- `<upload-root>/payload/egsconfigcheck`
- `<upload-root>/payload/build-provenance.json`

Execution must still run only from a root-owned staged path under
`/var/tmp/execution-substrate-remote-alpha/helper-staging/<run-id>/`, not from
a user-writable upload directory, and the staged provenance record must include
the local git commit, whether the worktree was dirty (it cannot be, for a
tracked file, since the build refuses that), the
sha256 of each staged helper or payload file, the remote staged path, and the
remote owner or mode proving the staged tree was root-owned before execution.

The required operator flow for this binary-deployment surface is:

1. Run `scripts/remote_alpha_deploy_es_binaries.sh --ssh-target <user@host>`
   first. That default invocation must remain non-mutating `--check-only`.
   The default staged-wrapper path must perform a noninteractive `sudo -n`
   preflight and fail cleanly with structured `sudo_unavailable` evidence
   before any helper upload or root-owned staging when passwordless sudo is
   unavailable. An explicit `--interactive-sudo` mode may be used only from a
   visible terminal when a bounded password handoff is authorized. Interactive
   staged execution must fetch check-only/apply outputs from user-owned remote
   artifact files rather than redirecting tty-backed SSH stdout directly into
   the local evidence files. The wrapper must validate the local staged upload
   tree before upload and treat any missing staged helper or payload path as
   structured `wrapper_tooling_error` evidence rather than surfacing a raw
   root-owned `install: cannot stat` failure.
2. Treat check-only as planning evidence only. It must use the staged
   linux/amd64 payload that the stage step built (above) and record its
   build provenance (a dirty-worktree build no longer reaches the box: the
   build refuses a checkout whose tracked files differ from the commit, and
   builds the commit itself in a new clone), compare local and live
   hashes,
   and report hash differences as `deployment_needed` rather than as a failed
   host mutation.
3. Use `--apply` only after explicit approval and after the helper reports no
   blockers other than `deployment_needed`, with
   `plan.service_identity_matches_current_supported_posture=true`.
   The backup that apply makes holds the two binaries and not the installation
   database, and a new ES can bring that database to a format that the old ES
   refuses (`.docs/system_overview/configuration.md`, ES, "state"). So before
   apply, stop `es.service`, copy the folder that `state.dir` in `es.json`
   names, and start `es.service` again: going back to the old binaries needs
   that copy. To go back, change `es.json` only as the rollback notes in
   apply's summary say, with `narrow-config` ("Narrowing es.json for an older
   ES" below), and never put an older `es.json` back. An old ES that needs a
   setting which was taken out of `es.json` for the new ES does not come back
   that way: keep the new ES. Put the copy of the folder back only with
   `put-back-state` ("Putting a copy of the installation database back" below).
   Check-only and apply both run the payload's three config checks on
   `/etc/execution-substrate/es.json`, `ags.json` and `egs.json` first. Each
   is a thin wrapper around its service's own `config.Load`
   (`scripts/internal/esconfigcheck`, `agsconfigcheck`, `egsconfigcheck`),
   run as root and without the unit's environment. A config that it refuses,
   such as one still on the repository's published signing keys
   (`.docs/system_overview/contracts.md`, section 3B), is the blocker
   `es_config_check`, `ags_config_check` or `egs_config_check`, and apply
   then installs nothing and restarts nothing. On the box this puts the
   signing key rotation ("Remote Signing Key Rotation") before a binary
   deployment from a tree that refuses the published keys. It also stops a
   deployment on an `egs.json` whose `revoked_artifacts` holds a digest in
   any spelling but `sha256:` and 64 lower-case hex characters
   (`.docs/system_overview/configuration.md`, EGS), naming the entry: the
   deployment replaces ES and not EGS, so an older EGS that accepted the
   entry would keep serving it, the new ES would refuse that trust model and
   not start, and nothing would put the old ES back.
   `scripts/remote_alpha_deploy_es_binaries_revoked_digest_test.go` runs the
   deployment with the real `egsconfigcheck` to hold this.
   `esconfigcheck` accepts an `es.json` without `state.dir`, and does not look
   for the installation database, but ES does not start when either is
   missing. So check-only and apply also look for the file
   `es-state.sqlite3` in the folder that `state.dir` names. When `state.dir`
   is not set, or no regular file is there, that is the blocker
   `state_database`, and apply installs nothing and restarts nothing. They
   look no further, as root and outside the unit. Whether the new ES starts
   only ES says. It also needs a database that it can use (its owner and
   modes, the folders above it, the file system, its format and content), an
   `es.service` whose own mounts and sandbox settings let ES see and write the
   folder, and an EGS whose signatures the new ES verifies and whose trust the
   database's floor accepts (`.docs/system_overview/contracts.md`, section 8,
   "Trust floor").

   An ES from before the installation database is also from before the signed
   statements (`.docs/system_overview/contracts.md`, section 3). No EGS serves
   both that ES and the new one, so on such a host AGS, EGS and ES move
   together, and ES can be down in between. This deployment replaces ES alone,
   and this page has no order of steps for that move. Do not add `state` to
   `es.json` only to get past the blocker: the old ES refuses it and would not
   start again, and the new ES does not start on the old EGS.

   The checks are worth something only if `es.service` starts that binary with
   that `es.json`, so `es_service_posture` is a blocker unless the unit has
   exactly one `ExecStart`, whose program (systemd's `path=` in
   `systemctl show`, what it runs) is the pinned binary and whose
   arguments are that binary and `-config` (or `--config`, or either with
   `=`) with the pinned config: a second `-config`, which ES would read in
   place of the first, a config path that only contains the pinned one,
   and systemd's `@` prefix running another program are each refused. A
   config check that a signal ends is a blocker that says so.
4. Preserve the apply summary, backup path, rollback notes, exact changed
   binary paths, preserved live `es.service` identity, and the `/health`,
   `GET /v1/executions:contract` and running-binary validation as the
   bounded post-apply evidence set. The helper staging record must distinguish
   `sudo_unavailable` from `wrapper_tooling_error`, record whether staging
   occurred, whether the check-only helper ran, and whether transient staging
   was removed. An `--interactive-sudo` run asks for the password, stages and
   runs the helper in one remote batch, which stops at its first failed step.
   Its exit status 0 shows that the files were staged and the check ran. After
   any other exit status the record goes by what the batch left on the host:
   the files count as staged once all of them are, and the check as run once it
   left a report that is not empty. `staging_occurred` and `checker_ran` are
   `null` when the host does not show whether that step ran, for example
   because the connection broke, or because the check was started and left no
   report. Apply counts as run unless the host or a refused password shows that
   it never started. A refused password is `sudo_unavailable`. A run that
   records that the check or apply never started also keeps it from starting
   later: right before each of them the batch needs a permit on the host that
   works once, and the wrapper takes it away. With or without
   `--interactive-sudo`, a check whose exit status does not fit its report is a
   `wrapper_tooling_error`, and apply does not run.
   `systemctl restart` returns before ES listens, so after the restart apply
   probes `/health` once a second until ES answers it as ready: HTTP 200
   with `"status": "healthy"` and `"ready": true`, the rule ES applies to a
   dependency's `/health` itself. A 200 alone is not enough, since ES
   answers `/health` with 200 also while it is not ready. No try starts
   more than 60 seconds after the first, and each has a 10-second limit, so
   the wait ends within 60 seconds plus one try. Only once ES is ready does
   apply probe the contract, once. Apply reads the unit's posture last,
   whether or not ES got ready. The summary's
   `post_apply_validation.health` records the tries, the seconds waited and
   the limit. When ES is not ready in time, `health` is a blocker that gives
   ES's last answer, `contract` is a blocker that says the probe was
   skipped, and apply exits 1. When `healthcheck.env` or the address in
   `es.json` no longer lets apply probe ES, both are blockers too, never a
   pass that was not observed. Either way the installed binaries stay in
   place, and the summary of an apply that installed them holds the backup
   path and rollback notes.
   Apply also reads the program that the main process of `es.service` runs,
   from `/proc/<MainPID>/exe`, since a file can change on disk while the old
   program keeps running. When that program is not the payload's `es`, or
   apply cannot read it, `running_es_binary` is a blocker that says what to
   do next.
   When both binaries are already the payload's, apply installs nothing,
   makes no backup and restarts nothing, but makes the same checks, because
   an earlier apply can have installed them and ended before ES ran them.
   Its summary then has no `changed_paths` and `result.non_mutating=true`,
   and it passes only for an ES that runs the payload's `es` and is ready.
   With `--ssh-target --apply` the wrapper runs apply on the host in that
   case too.
   `scripts/remote_alpha_deploy_es_binaries_in_place_test.go` holds the
   running-binary check and the apply with nothing to install.
   `scripts/remote_alpha_deploy_es_binaries_test.go` holds
   the wait, the tool's own 60-second limit, each kind of answer ES's rule
   refuses, the order of the calls, the blockers, and the refusal of a
   test's wait over 60 seconds before anything is installed.
   Root writes the apply summary as mode `0644`, whatever its umask, to
   `es-binary-deployment-summary.json` in the run's artifact folder,
   `/tmp/execution-substrate-es-binary-deployment-artifacts-<run-id>/`,
   which the SSH user makes `0700`, so the SSH user can read it, unless
   `--remote-summary-path` names another file; the wrapper then fetches it
   to `es-binary-deployment-apply-summary.json`. It does so only when apply
   names the summary last on its stdout, which apply does once it has written
   it: without that line, a file at the path is incomplete or an earlier
   run's. With `--apply` the wrapper removes an earlier run's file of that
   name from the output folder before it stages anything, so a run that
   stops, at whatever step, leaves none there.
   `scripts/remote_alpha_stage_es_binaries_apply_summary_test.go` holds this.
   The wrapper removes an earlier run's
   `es-binary-deployment-helper-staging-record.json` from the output folder
   before it checks commands or stages anything, in both check-only and apply
   modes; if it cannot remove it, the run stops there and the error names the
   path. The wrapper writes the record to a new file beside its path and
   renames it into place, with mode `0666` minus the umask, so the record is
   whole or absent: if the record cannot be made, whether a small JSON file it
   is built from cannot be read or the write fails, one stderr line names the
   record's path and the reason, with no traceback, a run that would have
   ended `0` ends `1`, a run that already failed keeps its exit code, the host
   cleanup and the removal of the temporary folder still run, and the bytes
   of a record that is written are unchanged.
   `scripts/remote_alpha_deploy_run_record_test.go` holds this.
   Root refuses to write the
   summary through a symbolic link, and then names the backup path in its
   error instead. A hard link at that path is not refused: root writes the
   summary into the file it links to and makes that file mode `0644`. The
   summary's folder must first pass `remote_alpha_prepare_output_dir`, so
   only root and the user who ran sudo can make such a link, and that user
   already chooses what root runs. The host-local default,
   `/var/tmp/execution-substrate-remote-alpha/es-binary-deployment-summary.json`,
   is only the summary path of the helper run on the host itself: the SSH
   user cannot fetch it where that folder is `0750` and the user is not in
   its group, as on the Remote Alpha box.
5. Remove transient staging after collection unless
   `--keep-staging-on-failure` is requested. Deferred cleanup must remove the
   user-owned remote upload root, the user-owned remote artifact root, and any
   root-owned helper staging root that was created for the run. The one
   exception is an apply summary in the artifact root that could not be
   fetched. The wrapper then asks the host, as the SSH user, whether the
   summary is there. If it is, or the host cannot tell, the cleanup keeps
   the artifact root, which may hold the summary's only copy, and the
   wrapper names the summary's path; if the host shows that apply wrote no
   summary, the wrapper says so and the cleanup removes the artifact root
   as always. When the connection broke while apply ran, an absent summary
   counts as an answer the host cannot give, because apply may still write
   it. The same holds when apply's stdout cannot be fetched. Either way the
   wrapper fails as `wrapper_tooling_error`, and when it keeps the artifact
   root the staging record says transient staging was not removed.
   A kept summary is in `/tmp`, so copy it before the host restarts.
   `scripts/remote_alpha_stage_es_binaries_test.go` holds the summary paths,
   the fetch, the host's three answers and the kept artifact root, with and
   without `--interactive-sudo`.
   `remote_cleanup_completed` is `true` only when every folder the run had
   to remove on the host is gone, after the check ran and found it not
   there, after a success, failed deployment or failed later step;
   `transient_staging_removed` follows it, with two exceptions where it stays
   `false`: an artifact root kept on purpose for an unfetched summary, which
   is not a failed cleanup, and an `--interactive-sudo` run that ends early,
   because a batch whose connection broke may still run and stage again. A run
   that stops at the noninteractive sudo check before it makes any folder on
   the host has nothing to clean up: both fields are `true`, no cleanup batch
   runs and no cleanup line is printed, and the other fields, including
   `remote_staged_path`, keep their values; with `--interactive-sudo` the
   first host step already makes a folder. When the connection broke while
   apply ran without `--interactive-sudo` (apply's exit status is 128 or
   more), or the wrapper itself was stopped before apply ended, apply may
   still run and need its programs: the cleanup removes the upload folder and
   any unkept artifact root, leaves root's staging folder, says in one line
   `cleanup left <folder> on <host> because apply may still run`, and both
   fields are `false`. The host batch tries every folder even
   if one removal fails and fails at the
   end if a folder remains. The two user-owned `/tmp` folders are checked
   as the SSH user. Without a password the root-owned staging folder is
   checked with `sudo -n`, as it is removed; only explicit "there" and "not
   there" answers count, and any other status, such as sudo refusing, is
   "cannot tell" (sudo's stdout or stderr does not change the answer).
   With `--interactive-sudo` the cleanup batch has no sudo and walks from
   `/` to the staging folder's parent: an existing parent the user cannot
   search is "cannot tell", while a missing parent means the folder is
   gone. Each interactive batch looks with sudo, at its end, at whether the
   staging folder is gone and leaves that answer in the run's artifact folder,
   where the cleanup reads it before it removes that folder; it opens the
   file of its answer once, before it makes the staging folder, which takes
   the previous answer back, and a batch that cannot open it stops there.
   A batch that is stopped while root still copies looks only after the
   copying has ended.
   Each staging batch enters the run's own upload folder in `/tmp`, and an
   interactive one also its artifact folder, and uses bare file names there
   (`remote_alpha_enter_run_folder`), so a batch that still runs when the
   cleanup has removed them stops and does not start root's helper.
   Only the exact answer "gone" counts as gone and the exact answer "left"
   as left; an empty, cut-off or other answer counts as "cannot tell", and the
   answer is used only when the walk cannot tell. With no answer file at all
   no interactive batch reached staging, so nothing is said about it, also
   when sudo refused its password. "Cannot tell" counts as not removed, sets the record false and
   prints one stderr line, `cleanup cannot tell whether <folder> is gone on
   <host>`; a folder left prints `cleanup left <folder> on <host>` once
   and sets it false too. When the cleanup batch cannot run (exit other
   than 0 and 3), one more stderr line in both modes, on the way out and in
   the visible interactive cleanup, names the host and the folders that may
   be left, and the record stays false. The exit status stays the one the
   deployment or failed step gave. When the run stops before it makes any
   folder on the host, the cleanup counts as complete and no cleanup batch
   runs. In `--interactive-sudo` mode the interactive batch removes the
   root-owned staging folder itself, its EXIT trap does not make the artifact
   folder again after the cleanup removed it, and keeps the batch's exit
   status, and the cleanup checks that folder too.
   `--keep-staging-on-failure` leaves all of this unchanged.
6. Do not widen this helper flow into service-user changes, config/TLS
   rewrites, staging/results ownership changes, Nomad task-user changes,
   helper or selector redesign, Vault handoff redesign, or governed proof.

When `--output-dir` points at an Infrastructure Manager profile directory such
as `.out/remote-alpha-m75q`, the wrapper must write predictable local
artifacts:

- `es-binary-deployment-check-only.json`
- `es-binary-deployment-helper-staging-record.json`
- `es-binary-deployment-apply-summary.json` when `--apply` is used

Those local artifacts are deployment evidence and provenance only. They are
not governed proof. Historical artifacts from earlier deployments may preserve
the then live `root(default)` service identity, while current deployment
artifacts must preserve the accepted `User=es`, `Group=es`, `UMask=0027`
service identity instead of treating it as drift. Those artifacts still do
not by themselves authorize writable-state or service-user mutation.

## Historical Remote ES Writable-State Ownership Surface — Retired

Everything in this subsection records superseded v1 design history only. The
current wrapper delegates to a fixed tombstone and performs no discovery,
ownership change, rotation, backup, staging, or artifact production.

Remote Supported-Host Alpha may now carry one bounded repo-side operator
surface for preparing only the stable staging/results roots required before the
long-lived `es.service` can later run as `es:es`.

This surface is intentionally limited to:

- `execution.staging_root_dir` from `/etc/execution-substrate/es.json`
- `execution.results_root_dir` from `/etc/execution-substrate/es.json`
- default non-mutating `--check-only` plus explicit `--apply` for any later
  live operator use
- preserving the then-live `es.service` `root(default)` posture during this
  earlier slice
- preserving ES public contracts, lifecycle semantics, retained-result
  semantics, `authority_handoff`, and the root-start runtime compatibility
  edges
- refusing to recursively re-owner retained run or debug trees
- refusing to run governed proof as part of this helper flow
- allowing a separate explicit non-empty-root maintenance window to stop/start
  `es.service` once while preserving the then-live `root(default)` identity for
  that earlier slice

The preferred public repo-side/operator surface is:

- `scripts/remote_alpha_prepare_es_writable_state_ownership.sh`

Its sourced internal implementation is:

- `scripts/internal/remote_alpha_prepare_es_writable_state_ownership.sh`

When remote staging is used through `--ssh-target`, the helper must stage only
the minimal helper files required for this surface:

- `scripts/remote_alpha_prepare_es_writable_state_ownership.sh`
- `scripts/internal/remote_alpha_prepare_es_writable_state_ownership.sh`

The repo-side upload step must preserve the exact remote relative paths the
root-owned install step later consumes:

- `<upload-root>/scripts/remote_alpha_prepare_es_writable_state_ownership.sh`
- `<upload-root>/scripts/internal/remote_alpha_prepare_es_writable_state_ownership.sh`

Execution must still run only from a root-owned staged path under
`/var/tmp/execution-substrate-remote-alpha/helper-staging/<run-id>/`, not from
a user-writable upload directory, and the staged provenance record must include
the local git commit when available, the sha256 of each staged helper file, the
remote staged path, and the remote owner or mode proving the staged tree was
root-owned before execution.

The required operator flow for this writable-state ownership surface is:

1. Run
   `scripts/remote_alpha_prepare_es_writable_state_ownership.sh --ssh-target <user@host>`
   first. That default invocation must remain non-mutating `--check-only`.
   The default staged-wrapper path must perform a noninteractive `sudo -n`
   preflight and fail cleanly with structured `sudo_unavailable` evidence
   before any helper upload or root-owned staging when passwordless sudo is
   unavailable. An explicit `--interactive-sudo` mode may be used only from a
   visible terminal when a bounded password handoff is authorized. Interactive
   staged execution must fetch check-only/apply outputs from user-owned remote
   artifact files rather than redirecting tty-backed SSH stdout directly into
   the local evidence files.
2. Review the machine-readable check-only JSON before any later live apply.
   Apply readiness must stay blocked unless the helper reports:
   - a narrow `es:es` account/group
   - exact target paths from `es.json`
   - current owner/mode state for both stable roots
   - current owner/mode/manageability state for the minimal common parent
     traversal directory or directories needed to reach those roots
   - empty roots or an explicit `--rotate-nonempty-roots`
     maintenance-window path proving no retained run/debug content would be
     re-owned implicitly
   - no active-run or drain ambiguity the helper cannot classify safely
   - any legacy run directories without retained-result or normalization-
     marker evidence are classified read-only through the existing configured
     Nomad connection only, using the current internal locator mapping
     `run_id -> exec-<run_id>`
   - any scheduler-backed stale/orphan acceptance remains an explicit
     maintenance-window decision rather than a silent quarantine default
   - any later bounded artifact reconciliation plan is limited to direct
     retained-result artifacts under `execution.results_root_dir` and direct
     run-scoped stage roots under `execution.staging_root_dir`, with explicit
     quarantine targets for anything that cannot be repaired in place without
     fabricating evidence
   - a rollback path
3. Treat check-only as planning evidence only. It is not proof and it is not a
   host mutation.
4. Use `--apply` only after explicit approval and after the helper reports no
   blockers. Apply must change only the two stable roots to the documented
   `es:es` ownership model, must not recursively `chown` arbitrary run/debug
   trees, and must not delete retained staging or result content. When
   non-empty roots require explicit maintenance-window rotation, apply may:
   - stop `es.service` while it remains `root(default)`
   - move the old configured roots aside to timestamped root-owned quarantine
     paths
   - create fresh live roots at the configured paths as `es:es` `0750`
   - start `es.service` again and require `/health` plus
     `GET /v1/executions:contract` validation
   If legacy run directories remain only as terminal or stale/orphan
   filesystem state, apply must require explicit `--rotate-nonempty-roots`
   plus explicit `--accept-stale-orphaned-runs`; default behavior must remain
   blocked.
   When the roots already match `es:es` but the shared traversal parent still
   blocks future non-root ES, apply may use a separate explicit parent-chain
   flag such as `--fix-parent-chain` only to preserve the existing parent
   owner and grant group `es` mode `0750` traversal access. Under the current
   live layout that means `/var/lib/execution-substrate/es` becomes
   `root:es` `0750`. That parent-only apply must not revisit old quarantined
   roots and should avoid any `es.service` restart unless a measured host
   proves it is required.
   When the live roots already match the documented owner model but specific
   legacy retained-result or run-scoped staging artifacts still block future
   readiness, apply may use a separate explicit flag such as
   `--reconcile-artifacts` only to:
   - repair the retained run directory, retained bundle, and preserved
     normalization sidecar when that direct bounded set already exists
   - quarantine legacy retained run directories that still lack preserved
     normalization evidence outside the live results root instead of
     fabricating a new sidecar
   - quarantine inactive incompatible run-scoped stage roots outside the live
     staging root instead of recursively re-owning arbitrary descendants
   - preserve rollback notes, exact changed/quarantined paths, and explicit
     confirmation that no service restart occurred unless a measured host
     proves one is required
5. Preserve the apply summary, backup path, rollback notes, exact changed
   root paths, preserved `es.service` identity, explicit confirmation that old
   roots were preserved rather than recursively re-owned, and either explicit
   confirmation that no service restart occurred or the bounded maintenance-
   window stop/start record when non-empty-root rotation was used as the
   bounded post-apply evidence set. Parent-only traversal apply must likewise
   report the exact changed parent path or paths, preserved owner strategy,
   unchanged quarantined roots, and whether any restart occurred. Bounded
   artifact-reconciliation apply must likewise report the exact repaired or
   quarantined retained/stage paths, the evidence that each stage-root
   quarantine was inactive, and the fact that no recursive ownership rewrite
   occurred. The helper
   staging record must distinguish
   `sudo_unavailable` from `wrapper_tooling_error`, record whether staging
   occurred, whether the check-only helper ran, and whether transient staging
   was removed.
6. Remove transient staging after collection unless
   `--keep-staging-on-failure` is requested.
7. Do not widen this helper flow into recursive retained-run ownership
   migration, config/TLS rewrites, service-user changes, Nomad task-user
   changes, helper or selector redesign, Vault handoff redesign, or governed
   proof.

When `--output-dir` points at an Infrastructure Manager profile directory such
as `.out/remote-alpha-m75q`, the wrapper must write predictable local
artifacts:

- `es-writable-state-ownership-check-only.json`
- `es-writable-state-ownership-helper-staging-record.json`
- `es-writable-state-ownership-apply-summary.json` when `--apply` is used

Those local artifacts are ownership evidence and provenance only. They are not
governed proof, they preserve the earlier slice-specific fact that
`es.service` still ran as `root(default)` at that step, and they did not by
themselves authorize or prove the later `es.service` user flip.

## Historical Remote ES Service-User Migration Surface — Retired

Everything in this subsection through the next top-level section is superseded
v1 design/evidence history, not current operator guidance. The service-user,
readiness, rollback-generation, and old-root-planning wrappers now delegate to
fixed tombstones. They perform no host or artifact inspection, staging,
mutation, backup, plan, JSON, Markdown, or evidence production. Archived v1
files have no readiness, migration, drain, reclamation, or mutation authority.

Remote Supported-Host Alpha may now carry one bounded repo-side operator
migration surface for the long-lived `es.service` user flip.

This surface is intentionally limited to:

- the long-lived `es.service` only
- default non-mutating `--check-only` plus explicit `--apply` for any later
  live operator use
- preserving the accepted ES config/TLS ownership prep bridge
- preserving the documented writable-state ownership model and runtime
  ownership-normalization contract as readiness inputs
- preserving ES public contracts, lifecycle semantics, retained-result
  semantics, and `authority_handoff`
- preserving the root-start runtime helper, Nomad task `User: "0:0"`,
  helper-private SPIRE traversal, broad root selector scope, and
  Vault/workload-zone handoff semantics as bounded compatibility edges
- refusing to claim full ES/runtime de-root
- refusing to run governed proof as part of the helper flow

The preferred public repo-side/operator surface is:

- `scripts/remote_alpha_migrate_es_service_user.sh`

Its sourced internal implementation is:

- `scripts/internal/remote_alpha_migrate_es_service_user.sh`

When remote staging is used through `--ssh-target`, the helper must stage only
the minimal helper files required for this migration surface:

- `scripts/remote_alpha_migrate_es_service_user.sh`
- `scripts/internal/remote_alpha_migrate_es_service_user.sh`
- `scripts/remote_alpha_check_es_writable_state_readiness.sh`
- `scripts/internal/remote_alpha_check_es_writable_state_readiness.sh`

The repo-side upload step must preserve the exact remote relative paths the
root-owned install step later consumes:

- `<upload-root>/scripts/remote_alpha_migrate_es_service_user.sh`
- `<upload-root>/scripts/internal/remote_alpha_migrate_es_service_user.sh`
- `<upload-root>/scripts/remote_alpha_check_es_writable_state_readiness.sh`
- `<upload-root>/scripts/internal/remote_alpha_check_es_writable_state_readiness.sh`

Execution must still run only from a root-owned staged path under
`/var/tmp/execution-substrate-remote-alpha/helper-staging/<run-id>/`, not from
a user-writable upload directory, and the staged provenance record must include
the local git commit when available, the sha256 of each staged helper file, the
remote staged path, and the remote owner/mode proving the staged tree was
root-owned before execution.

The required operator flow for this migration surface is:

1. Run `scripts/remote_alpha_migrate_es_service_user.sh --ssh-target <user@host>`
   first. That default invocation must remain non-mutating `--check-only`.
   The default staged-wrapper path must perform a noninteractive `sudo -n`
   preflight and fail cleanly with structured `sudo_unavailable` evidence
   before any helper upload or root-owned staging when passwordless sudo is
   unavailable. An explicit `--interactive-sudo` mode may be used only from a
   visible terminal when a bounded password handoff is authorized. Interactive
   staged execution must fetch check-only/apply outputs from user-owned remote
   artifact files rather than redirecting tty-backed SSH stdout directly into
   the local evidence files, and interactive check-only should avoid reopening
   multiple password-backed SSH legs for staged install, stage-stat capture,
   and helper execution.
2. Review the machine-readable check-only JSON before any later live apply.
   Apply readiness must stay blocked unless the helper reports:
   - a narrow `es:es` account/group
   - readable ES config/TLS material for `es:es`
   - passing long-lived ES startup validation for the target service user
   - manageable `execution.staging_root_dir` and
     `execution.results_root_dir` for `es:es`
   - no active runs and no runs that cannot be ruled out safely
   - passing `future-non-root-required` writable-state readiness evidence
   - a valid helper-private SPIRE runtime input path proved as operator-side readiness evidence rather than as a direct `es:es` raw-socket read requirement
   - a plannable systemd service-user change and rollback path
3. Treat check-only as planning evidence only. It is not proof and it is not a
   host mutation.
4. Use `--apply` only after explicit approval, rollback readiness, and the
   check-only gate above all pass.
5. Preserve the apply summary, backup path, rollback notes, exact
   `es.service` drop-in change, unchanged bounded compatibility edges, and
   post-apply `/health` plus `GET /v1/executions:contract` validation as the
   bounded post-apply evidence set.
   The helper staging record must distinguish `sudo_unavailable` from
   `wrapper_tooling_error`, record whether staging occurred, whether the
   check-only helper ran, and whether transient staging was removed.
6. Remove transient staging after collection unless
   `--keep-staging-on-failure` is requested.
7. Do not widen this helper flow into Nomad task-user changes, helper or
   selector redesign, Vault handoff redesign, or governed proof.

When `--output-dir` points at an Infrastructure Manager profile directory such
as `.out/remote-alpha-m75q`, the wrapper must write predictable local
artifacts:

- `es-service-user-migration-check-only.json`
- `es-service-user-migration-helper-staging-record.json`
- `es-service-user-migration-apply-summary.json` when `--apply` is used
- `es-service-user-migration-apply-stdout.txt` when `--apply` is used

Those local artifacts are migration evidence and provenance only. They are not
governed proof, they do not prove full ES/runtime de-root, and they do not
change the accepted Alpha fact that the root-start helper, Nomad task user
model, helper-private SPIRE traversal, broad selector scope, and workload-zone
Vault handoff remain bounded compatibility edges until a later redesign slice
changes them explicitly.

For later preserved-root cleanup/archive planning only, the repo-local helper
surface is:

- `scripts/remote_alpha_plan_old_root_cleanup.sh`

That helper must consume only local `*-apply-summary.json` artifacts. It must
not SSH, must not use `sudo`, must not mutate the live host, and must not
archive or delete anything. While the rollback window remains active, its
default recommendation must stay `retain`.

The historical planner did not implement a live preserved-root cleanup/archive
executor, and the current planner is a fixed tombstone. Any later operator
helper for that action must stay
separate from this planner, must require explicit `check-only` and `apply`
modes, must run only after the rollback window is explicitly closed and
preserved old-root evidence is archived elsewhere or explicitly deemed
unnecessary, must require operator signoff, must not recursively `chown` old
roots, and must not delete by default.

The archived bounded state recorded after that later apply was the converse of
the earlier check-only posture: the observed long-lived `es.service` ran
as `User=es`, `Group=es`, `UMask=0027`; ES config/TLS prep is applied; stable
writable-state roots are prepared; post-apply `/health`,
`GET /v1/executions:contract`, the current lowest-cost existing happy path, and
future writable-state readiness all passed; and the old root-era staging/results
roots remain preserved as rollback/debug/evidence state. This still does not
claim full ES/runtime de-root.

For historical bounded rollback rehearsal after that completed service-user
change, the earlier tranche carried the local-only checker
`scripts/remote_alpha_es_service_user_rollback_rehearsal.sh`. Its archived
default input was `.out/remote-alpha-m75q`, and it emitted:

- `es-service-user-rollback-rehearsal.json`
- `es-service-user-rollback-rehearsal.md`

That historical rehearsal was non-mutating and local-evidence-only. It did not SSH, use
`sudo`, mutate the live host, execute rollback, run ES apply, run governed
proof, or do PR/merge prep. It must classify findings as `pass`, `warning`, or
`blocker` while verifying that the service-user backup path is recorded, the
previous service unit/drop-in state is recorded, the bounded drop-in remains
limited to `User=es`, `Group=es`, and `UMask=0027`, rollback notes exist, the
binary-deployment backup plus writable-state backup/quarantine paths are
referenced, old root-era staging/results roots remain preserved as
rollback/debug/evidence state, and no recorded rollback instruction requires
recursive chown or broad deletion.

The current repository does not implement a live rollback executor, and the
rollback-generation wrapper is a fixed tombstone. Any later rollback execution
helper must remain recovery-only, must
stay bounded with explicit `check-only` and `apply` modes, and must not be run
live unless operationally necessary.

`--dry-run` is an accepted alias for that same non-mutating repo-side check.
That check-only path must perform discovery and validation only. It must emit a
machine-readable JSON plan/report to stdout and must not create users or
groups, call `chown` or `chmod`, rewrite systemd units or drop-ins, create a
backup directory under `/var/tmp/execution-substrate-remote-alpha/`, restart
`es.service`, delete staging/results, or run governed proof. It may inspect the
current `es.service` posture, current config/TLS dependency paths, writable
state owner/mode state, active-run evidence, and the
`future-non-root-required` writable-state readiness checker output.

Before any apply-mode mutation primitive runs, the helper must create a
timestamped backup directory under
`/var/tmp/execution-substrate-remote-alpha/`. That backup directory must:

- copy the pre-apply ES config into `es.json`
- copy the current `es.service` unit fragment plus any current drop-ins
- write `pre-apply-snapshot.json`
- record the pre-apply config/TLS path, owner, group, mode, and sha256 for
  each current ES TLS/dependency input path
- record the current `es.service` `User`, `Group`, `ActiveState`, and
  `SubState` before apply
- record staging/results root owner/mode summary plus active-run evidence
- record rollback notes for restoring the pre-apply service-user posture

If the target host already has an `es` user/group, the helper must prove that
the pre-existing service account is still acceptably narrow for this slice before
it is reused. At minimum, that check must confirm primary group `es` and no
supplementary groups; otherwise the helper must fail instead of silently
claiming a dedicated narrow account/group.

For this sealed ES service-user migration slice, the host-local helper must not
accept `REMOTE_ALPHA_SERVICE_NAME`, `REMOTE_ALPHA_SERVICE_USER`,
`REMOTE_ALPHA_SERVICE_GROUP`, `REMOTE_ALPHA_BINARY_PATH`,
`REMOTE_ALPHA_CONFIG_PATH`, `REMOTE_ALPHA_HEALTHCHECK_ENV_PATH`,
`REMOTE_ALPHA_SERVICE_UNIT_PATH`, `REMOTE_ALPHA_SERVICE_DROPIN_DIR`,
`REMOTE_ALPHA_SERVICE_DROPIN_PATH`, `--service-name`, `--service-user`,
`--service-group`, `--binary-path`, `--config-path`,
`--healthcheck-env-path`, `--service-unit-path`, `--service-dropin-dir`, or
`--service-dropin-path` as mutable inputs. The helper must fail fast instead of
silently retargeting the service-user migration away from the repo-owned ES
posture. Only `--summary-path` and `REMOTE_ALPHA_SUMMARY_PATH` may vary for
apply output placement.

The summary schema for this host-local migration record is:

- `execution-substrate.remote-alpha.es-service-user-migration-summary.v1`

The current host-local non-secret apply summary for that migration step is:

- `/var/tmp/execution-substrate-remote-alpha/es-service-user-migration-summary.json`

Apply mode writes that file. Check-only must not create it; instead it must
emit stdout JSON in the same schema family with `mode.name=check_only`,
`mode.non_mutating=true`, `proof.check_only_is_not_proof=true`,
`proof.host_mutation_performed=false`, a boolean `plan.apply_ready`, a
`bounded_compatibility_edges` array, and
`not_claimed.full_es_runtime_deroot=true`. Apply may change only the bounded
`es.service` account drop-in needed to set `User=es`, `Group=es`, and
`UMask=0027`, run `systemctl daemon-reload`, restart `es.service` at most once,
and validate `User=es`, `Group=es`, `/health`, and
`GET /v1/executions:contract` afterward. This is a bounded service-user
migration record only; it is not governed proof, not full ES/runtime de-root
evidence, and not a redesign of the accepted compatibility edges above.

The summary must stay limited to bounded safe evidence such as:

- preflight blocker and warning classification for service-account narrowness,
  config/TLS readability, target-service-user startup-validation readiness,
  helper-private SPIRE runtime-input validation, writable-state
  manageability, active-run/drain evidence, future-non-root-required
  readiness evidence, and the plannable systemd drop-in change
- the explicit list of bounded compatibility edges left unchanged
- the pre-mutation backup path plus rollback notes
- the exact `es.service` drop-in lines applied in live mode
- post-apply `User=es`, `Group=es`, `/health`, and
  `GET /v1/executions:contract` validation results
- explicit non-claim vocabulary for full ES/runtime de-root, Nomad task-user
  changes, helper-private SPIRE traversal changes, selector-model changes,
  Vault/workload-zone handoff changes, and governed proof

That summary and any derivative artifacts accepted as evidence for this step
must not persist TLS private keys, JWT-SVIDs, Vault tokens, API keys, other
secret payloads, or raw retained-result bundles.

The active repo-derived inputs for this migration helper remain:

- service name `es`
- service account user `es`
- service account group `es`
- binary path `/usr/local/lib/execution-substrate/bin/es`
- config path `/etc/execution-substrate/es.json`
- healthcheck env path `/etc/execution-substrate/healthcheck.env`
- systemd unit path `/etc/systemd/system/es.service`
- systemd drop-in dir `/etc/systemd/system/es.service.d`
- systemd drop-in path `/etc/systemd/system/es.service.d/10-account.conf`

## Remote Vault/Workload-Auth Slice

Remote Supported-Host Alpha may also prove a separate host-local Vault and
workload-auth slice without installing ES services or widening ES runtime
claims.

That slice is intentionally limited to verifying:

- Vault is installed from an operator-chosen package source and runs as a
  systemd service on the remote Linux host
- the Vault posture is explicitly Alpha/internal rather than production
- the workload-visible Vault HTTPS address is reachable from future
  bridge-networked Docker/Nomad allocations only as broadly as needed for that
  workload-auth path
- the Vault JWT auth mount and role are configured for the helper SPIFFE
  identity path needed by future ES runtime identity handoff
- a root-owned helper-matching process can fetch a SPIRE JWT-SVID for the
  expected audience, log in through the configured Vault JWT auth path, and
  receive a Vault token without printing or persisting the token
- the issued Vault token can perform the bounded self-verification and proof
  operations this slice treats as required: self-lookup over
  `GET /auth/token/lookup-self`, one proof read at
  `proof-secrets/data/runtime-identity-vault-login`, one exact proof-runtime
  secret read at `proof-secrets/data/codex-runtime-profile` for field
  `api_key`, and self-revoke, all without persisting the token or secret
  payload
- non-secret workload-zone Vault configuration material exists for later ES
  startup/config installation
- non-secret host evidence summaries record only bounded metadata and explicit
  not-claimed readiness fields

This slice does not prove ES service health, runtime-profile readiness, submit
readiness, producer-contract compatibility, retained-result readiness, or live
run compatibility for a client.

The current repo-derived workload-auth target for this slice remains the
bounded helper identity path:

- trust domain `execution.internal`
- SPIFFE ID `spiffe://execution.internal/workload`
- JWT auth method constrained as narrowly as the active repo/runtime supports
- current JWT audience `vault`
- current required proof-read path `proof-secrets/data/runtime-identity-vault-login`
- current required proof-runtime secret path `proof-secrets/data/codex-runtime-profile`
- current required proof-runtime secret field `api_key`

### Alpha Vault posture

Remote Alpha Vault for this slice must stay explicitly internal and
non-productized:

- single-node only
- no CP-facing or operator-product API claims
- no assumption that this alpha posture is a production Vault lifecycle model
- no claim that supported-local Vault dev/test conventions are acceptable as
  remote product posture by default

If the chosen Vault mode requires init, unseal, or root-token material, that
material must remain root-only on the remote host. It must not be copied into:

- Infrastructure Manager `.out`
- Control Plane artifacts
- ES support bundles
- remote Alpha proof summaries
- repo-retained proof workspaces

If init or unseal material cannot be handled that way, the slice must stop
instead of widening evidence or secret persistence.

This posture, the reset helper below and the workload-auth bootstrap are for
the Vault that workloads log in to. The Vault that keeps the services' own
secrets is another one, with a setup, an unseal key and rules of its own:
`scripts/vault_setup.sh`, in the contract [secret store](secret_store.md),
section 7. A host runs one Vault at a time, so setting that one up stops this
one. The reset helper and the workload-auth bootstrap must not be used on it.

### Disposable Vault reset/rebootstrap helper

When the Remote Alpha Vault contents are disposable and the Shamir unseal key
is unavailable, operators may use one repo-owned reset helper to rebootstrap
the Alpha/internal Vault instance:

- `scripts/remote_alpha_reset_disposable_vault.sh`

This helper is a bounded recovery path for the sealed-and-unrecoverable Remote
Alpha Vault case. It is not production Vault lifecycle automation, not
Infrastructure Manager reconciliation, not a CP/ES governed proof, not submit
readiness, not runtime-profile readiness, and not a general deployment
architecture.

Required behavior for this helper:

- default to `--dry-run` and perform read-only inspection only
- require `--execute-reset` for destructive reset
- allow `--unseal-only` when the operator has the existing Shamir unseal key
  and wants to bypass raft reset and Vault init
- require interactive stdin and stdout before destructive or secret-producing
  steps
- print the raft storage path and require the exact confirmation phrase
  `RESET DISPOSABLE REMOTE ALPHA VAULT` before moving any storage
- reject empty, non-absolute, or broad raft paths such as `/`, `/var`,
  `/var/lib`, `/opt`, `/home`, `/etc`, `/usr`, or `/tmp`
- stop the Vault systemd service before moving storage
- move the old raft path to a timestamped sibling backup rather than deleting
  it
- recreate the raft path for the Vault service user and group with restrictive
  permissions
- run the Vault CLI only against an `https://` address and with a CA file that
  the operator can read, so that Vault's certificate is always checked before
  the CLI sends anything. The CA file is the one named by `--vault-cacert`,
  else by `VAULT_CACERT`, else by `tls_client_ca_file` or `tls_ca_file` in
  Vault's config. Without such an address or file, `--execute-reset` and
  `--unseal-only` refuse before they change anything, and `--dry-run` says so
  and does not ask Vault for its status
- give the Vault CLI only `PATH`, `TERM`, that address, that CA file and the
  operator's `VAULT_CLIENT_CERT` and `VAULT_CLIENT_KEY`, and a home folder
  that does not exist. No other setting of the operator reaches the CLI: no
  other `VAULT_*` variable, no proxy, no `~/.vault`, no saved token and no
  saved HCP session. Once the helper has found this host's Vault at an IP
  address, the CLI gets that address, and the name in `VAULT_TLS_SERVER_NAME`
  to check the certificate with, because a name can have more addresses
- when Vault runs, ask it for its status before the confirmation of
  `--execute-reset`, and refuse when no answer comes with that address and CA
  file. When another Vault still answers there once the service has stopped,
  move nothing and leave the service stopped
- start Vault and run `vault operator init -key-shares=1 -key-threshold=1` in
  the operator's interactive terminal without redirecting, teeing, or logging
  the output. Ask the operator to be ready for the new key and token before the
  stop, and ask nothing between the start and the init, because anyone who
  reaches a Vault that is not initialized can initialize it. Only `sudo` may
  still ask for a password there, on a host where it does so every time
- stop the new Vault again when the reset ends before that init has succeeded,
  whatever ends it. A helper that was killed or suspended cannot do that, nor
  one that lost its connection where `sudo` needs a password. So before the
  start, in the same `sudo`, the helper gives systemd a small service that waits
  180 seconds and then stops Vault, and takes it back after the init. It is no
  timer, because systemd counts the time of one set with `--on-active` from zero
  again when it reloads. A restart of the service, as after an update of a
  library, does not begin the 180 seconds again, and systemd starts it again when
  it was killed. `systemctl isolate` leaves it alone. It asks again when the stop
  fails, as it does while systemd re-executes itself. Each Vault unit has its own
  service, for example `remote-alpha-vault-reset-guard-vault.service`. Without
  it the helper does not start Vault. The helper asks systemd once for the name
  of the unit, before it changes anything, and refuses without an answer
- do the same when `--unseal-only` starts Vault, until Vault has said that it is
  initialized. Then take back that service also when an earlier run has left it
- let one `--execute-reset` or `--unseal-only` at a time run on the host, and
  refuse while another one has not ended, also when that one waits for the
  operator, is suspended or has lost its connection: it could stop Vault later,
  or take back what stops the new Vault of the other. A run locks the folder
  `/run/systemd/system` from its beginning to its end. Every account on the host
  can lock it and so keep the helper out; `sudo fuser -v /run/systemd/system`
  shows the process
- never end well while systemd still stops Vault, or has stopped it: say so
  after the init, before the operator stores the key, and again as the last
  thing, before asking for the key
- run the init and ask for the unseal key only when the process of this host's
  Vault unit holds the other end of a connection to the address, because another
  Vault's certificate can come from the same CA. Look right before the unseal and
  right after it whether that Vault has run ever since. Do not ask for the key
  when it has not, and when it ends while the Vault CLI asks for the key, say
  that another process may have the key
- pause so the operator can store the printed unseal key and root token in a
  private password manager
- run `vault operator unseal` interactively and never pass the unseal key as a
  command-line argument
- verify the post-unseal state reports `sealed=false`
- optionally run the repo-supported workload-auth checker after unseal when
  the operator requests `--post-unseal-check`. The checker is the one named by
  `--workload-auth-checker`, else `scripts/remote_alpha_vault_workload_auth_check.sh`
  in the checkout that holds the helper; it is never searched for. The helper
  resolves that path once per run, before changing anything, to an absolute
  path with no `..`, `.` or symbolic link, and hands `sudo` exactly that
  path, so a link that moves during the reset does not change what runs. It
  runs it with `sudo` only when nobody but root and the operator can change
  the scripts folder that holds it (every folder from `/` down belongs to
  root or the operator and is writable by neither its group nor others unless
  it has the sticky bit; everything in it belongs to root or the operator, is
  a folder or a regular file, and is writable by neither its group nor
  others; no symbolic link), and it checks that before changing anything and
  again right before running it
- print the Mac-side Infrastructure Manager live-refresh command after
  completion

The helper must use `set +x`, `umask 077`, and must not write generated secret
values to repo files, `.out`, logs, support bundles, retained bundles, reports,
shell history, or script output. The helper may print non-secret status such
as service state, config path, selected raft path, timestamped backup path,
Vault initialized/sealed booleans, and checker paths. It must not print,
capture, persist, or relay Vault unseal keys, root tokens, client tokens,
TLS private keys, SPIFFE private material, API keys, raw prompts, JWT-SVID
bodies, or secret payloads.

`--unseal-only` is non-destructive but still secret-sensitive. It may start the
Vault service when needed, wait until the Vault CLI can read seal status, run
`vault operator unseal` interactively, verify `sealed=false`, optionally run
the repo-supported workload-auth checker after unseal, and print the Mac-side
Infrastructure Manager refresh command. It must not move the raft path, run
`vault operator init`, create reset backups, or ask for the destructive reset
confirmation phrase.

After an `--execute-reset` that ended before the init, run it again without
delay, or keep Vault stopped with `sudo systemctl disable --now vault`. The
stopped Vault starts again with the host when its service is enabled, and with
another unit that wants it.

After an `--unseal-only` that ended early, systemd may stop Vault within 180
seconds. Run `--unseal-only` again, which prevents that. The
`sudo vault operator unseal` below does not.

The operator routes pass neither `--vault-cacert` nor `--vault-addr`. When the
helper refuses there, the operator runs it on the host with the option that
its message names:

1. Copy the helper from the checkout to the operator's home on the host, and
   log in there:

   ```bash
   scp scripts/remote_alpha_reset_disposable_vault.sh <ssh-target>:
   ssh <ssh-target>
   ```

2. If only Vault's account can read Vault's CA file, make a copy that the
   operator can read. A CA certificate is not secret, but keep the copy in the
   operator's own home, where nobody else can replace it:

   ```bash
   sudo install -m 0600 -o "$(id -un)" <vault-ca-file> "$HOME/vault-ca.pem"
   ```

3. Look first: when Vault runs, the dry run must show its status. Then reset:

   ```bash
   bash remote_alpha_reset_disposable_vault.sh --dry-run --vault-cacert "$HOME/vault-ca.pem"
   bash remote_alpha_reset_disposable_vault.sh --execute-reset --vault-cacert "$HOME/vault-ca.pem"
   ```

4. Remove both files:

   ```bash
   rm remote_alpha_reset_disposable_vault.sh "$HOME/vault-ca.pem"
   ```

To unseal only, neither the helper nor a copy is needed. Root can read the CA
file:

```bash
sudo vault operator unseal -address=https://<vault-host>:8200 -ca-cert=<vault-ca-file>
```

After a manual reset/rebootstrap, operators must refresh Infrastructure
Manager evidence from the Mac side before treating runtime-identity readiness
as current:

```bash
cd "$HOME/Repositories/Infrastructure Manager"
PYTHONPATH=src python3 -m infra_manager.cli remote-alpha-live-refresh \
  --profile-dir ".out/remote-alpha-m75q" \
  --ssh-alias host_to_remote_linux_m75q
```

Only after that refresh reports unsealed, fresh Vault/workload-auth evidence
should operators consider rerunning the bounded CP/ES proof path. The reset
helper itself must never run the full CP/ES proof.

### Remote Vault evidence

The current canonical non-secret evidence summary for this slice remains on the
Remote Alpha host at:

- `/var/tmp/execution-substrate-remote-alpha/vault-workload-auth-summary.json`

The repo-owned direct host-local check path for this slice is:

- `sudo scripts/remote_alpha_vault_workload_auth_check.sh`

That command is an optional owner-local host check under its own contract. The
operator facade does not stage or invoke it and does not ingest, discover,
aggregate, or project its summary. The direct helper is evidence only: it does
not install ES, AGS, ARS, or EGS, call ES `:prepare` or `:submit`, change ES
public contracts, bootstrap workload auth, or make ES a Vault token broker.

The summary schema for that host-local record is:

- `execution-substrate.remote-alpha.vault-workload-auth-summary.v1`

It is a bounded host-local audit record, not an ES lifecycle or readiness surface.
It must not be treated as:

- ES `/health`
- ES submit readiness
- ES service health
- producer-contract compatibility
- retained-result readiness
- Control Plane run-control truth

The current status vocabulary for the summary is:

- `vault_workload_auth_smoke`: `pass` or `fail`
- `auth_smoke.*`: `pass`, `fail`, `not_exercised`, or `unknown`
- `reachability.*`: `pass`, `fail`, `not_exercised`, or `unknown`
- `readiness_not_claimed.*`: literal `not_claimed`

The current required auth-smoke checks for a passing
`vault_workload_auth_smoke` are:

- `auth_smoke.jwt_fetch = pass`
- `auth_smoke.vault_login = pass`
- `auth_smoke.token_lookup = pass`
- `auth_smoke.proof_read = pass`
- `auth_smoke.proof_runtime_secret = pass`
- `auth_smoke.token_revoked = pass`

`auth_smoke.token_lookup` uses the documented Vault token self-lookup endpoint,
`GET /auth/token/lookup-self`, and therefore requires `read` capability on that
path. The current intended source for that capability is Vault's attached
`default` policy rather than an extra compatibility policy stanza.

When JWT fetch passes but Vault JWT login fails, the same v1 summary may include
backward-compatible safe triage fields under `auth_smoke`: login failure phase
`vault_login`, a safe `vault_login_failure_class`, optional
`vault_login_http_status`, `vault_login_error_count`,
`vault_login_error_class`, and `vault_login_raw_error_recorded=false`. The
helper may also record `auth_smoke.jwt_issuer_verified` as `true`, `false`, or
`unknown`, `auth_smoke.jwt_issuer_expected_source`,
`auth_smoke.jwt_issuer_expected_class`, and
`auth_smoke.jwt_issuer_actual_class` when it can compare the JWT issuer to the
repo-derived bound issuer without printing the JWT. For issuer comparison, the
helper must understand the same SPIRE bundle JSON shape
used by bootstrap, including `trust_domains` maps keyed by bare trust-domain
labels, so a parseable repo-derived bound issuer does not degrade to `unknown`.
For an
`invalid_issuer_or_validation_key` login failure, it may record
`auth_smoke.vault_login_failure_alignment_hint` as a safe label such as
`issuer_mismatch`, `validation_key_mismatch_or_rotation`, or
`issuer_or_key_unknown`. The safe classes are:
`auth_mount_missing_or_unreachable`, `role_missing_or_rejected`,
`invalid_jwt`, `invalid_audience`, `invalid_subject`,
`invalid_issuer_or_validation_key`, `permission_denied`, `vault_api_error`,
`invalid_response`, `tls_or_connectivity_error`, and `unknown`. These labels do
not persist raw Vault error strings, raw Vault response bodies, raw HTTP
headers, Authorization headers, stack traces, JWT-SVIDs, Vault tokens, root
tokens, unseal keys, proof secret values, API keys, or private keys.

### Remote Vault service-user migration

Remote Supported-Host Alpha may also use one separate bounded Vault
service-user migration surface without changing ES public contracts, Nomad
task-user behavior, SPIRE socket exposure, or Vault token brokerage.

The repo-owned public wrapper for that surface is:

- `scripts/remote_alpha_migrate_vault_service_user.sh`

Its sourced implementation is:

- `scripts/internal/remote_alpha_migrate_vault_service_user.sh`

The summary schema for both the check-only and apply artifacts is:

- `execution-substrate.remote-alpha.vault-service-user-migration-summary.v1`

The default local artifact names for that surface are:

- `/var/tmp/execution-substrate-remote-alpha/vault-service-user-migration-check-only.json`
- `/var/tmp/execution-substrate-remote-alpha/vault-service-user-migration-apply-summary.json`

Default behavior must stay `check_only` and non-mutating. That preflight must:

- validate the target dedicated Vault service account, typically `vault:vault`
  or a configured equivalent
- inspect the current Vault service identity without mutating it: the unit's
  account and the account of the main process, which stays the old one until
  Vault restarts
- inspect the planned Vault systemd drop-in or equivalent unit changes
- validate the Vault config read path, any local storage path, any log path,
  any audit-device path, and TLS read paths needed by Vault
- fail closed if the summary would persist Vault tokens, root tokens, unseal
  keys, JWT-SVIDs, PEM private keys, API keys, Codex credentials, or raw
  secret payloads
- preserve workload-side Vault JWT login through
  `EXEC_WORKLOAD_IDENTITY_ENDPOINT`
- preserve `es_vault_token_brokerage=false`

When that non-mutating check-only collection cannot actually run because the
documented root prerequisite is missing, the helper must still emit the same
canonical check-only artifact as honest blocked evidence instead of silently
omitting Vault evidence or claiming success.

- if `id -u != 0`, the helper must probe noninteractive root with a behavioral
  check such as `sudo -n true`
- if that prerequisite probe fails, the helper must emit
  `vault-service-user-migration-check-only.json` in the same schema family with
  `collection_status = "preflight_blocked"` or equivalent
- that blocked artifact must record the exact missing prerequisite, the
  attempted prerequisite command, `mode.name = "check_only"`,
  `mode.non_mutating = true`, `plan.apply_ready = false`,
  `apply_performed = false`, `governed_smoke_performed = false`, `blockers`,
  `skipped_checks`, `redaction`, `non_authority_labels`, and the explicit
  non-claim labels below
- the blocked artifact must not claim that Vault service-user migration passed,
  that apply ran, that Vault is production-ready, that governed execution was
  proved, that full ES/runtime de-root or a rootless Nomad client was reached,
  or that ES brokers Vault tokens
- if noninteractive root is available later, the existing real check-only
  behavior must remain intact and must continue to produce the same canonical
  check-only artifact path with real discovery results

Apply for that surface must require explicit `--apply` and a successful
check-ready preflight artifact or equivalent rerun of the same checks. Before
mutation it must create backup evidence and rollback notes. The mutation scope
must stay limited to the dedicated Vault service account posture, the Vault
systemd drop-in, and the minimum config or storage or log or audit or TLS
ownership or readability changes needed for Vault.

`Current invariant`: the vault account may own the directories this helper
changes, so root must never change a path by name there (whole-trunk red-team
RT-3, 2026-11-24). The check-only plan blocks a path that goes through a
symbolic link, any directory the apply would change that is not dedicated to
Vault (owned by the Vault account or group, and never a shared system directory
such as `/etc` or `/var/log`), a log, audit or storage directory that vault can
only read now and the apply would make writable by it, a storage directory that
is not Vault's own or inside one, and a directory the plan would give two
owners. Apply opens every
path without following links, checks all of them before changing any, takes a
config or TLS file's directory to `root:<vault group>` before the file, changes
only regular files with one link, and refuses anything else with a summary
that says whether a path had already changed. It installs the drop-in, lets
systemd load it and stops Vault. Then it checks all paths again, changes them,
and restarts Vault. Once the unit runs as the Vault user, or the drop-in of an
earlier apply is there, a process of that account may have moved or renamed
entries in the directories it owns, so the plan and the apply also refuse a
config or TLS file that vault cannot read now, and the apply refuses a storage
entry vault does not own, instead of opening either up to vault (red-team
re-check 06 of PR #49, RC-1). Before that, those files are root's by design
and the apply hands them over.

`Current invariant`: Vault as the Vault user cannot use a storage file that
belongs to another account. Such a file can be Vault's own, from a time when it
ran as root again, or one that somebody put there, and only the operator can
tell. So when the storage directory has the owner and mode that an apply gives
it (`0750`), the plan has the blocker `storage_access` for such files, and the
apply changes nothing. After the restart the apply looks once more, and fails
when there is one. The messages give the number of the files, the command that
lists them, and the commands that stop Vault and hand them over; the summary is
open to every account, and the names of files in the storage can be the names of
secrets. `scripts/remote_alpha_vault_storage_owner_test.go` holds this.

The apply summary must record changed paths, backups, rollback path,
post-apply checks, skipped checks, redaction status, and explicit non-claims.
Required post-apply checks are Vault `/v1/sys/health` or an equivalent local
health check, ES `/health`, ES `GET /v1/executions:contract`, that Vault's
main process runs as the dedicated account with umask `0027`
(`vault_process`), and that every file in a local storage path belongs to that
account (`vault_storage`). Lowest-cost
governed execution smoke must run only when the operator supplies the
documented smoke profile plus command; otherwise the summary must record that
smoke as `skipped`, not passed.

The Vault health check asks the URL given with `--vault-health-url`, or else
`/v1/sys/health` at the Vault config's `api_addr`, or at its first listener's
address when it has no `api_addr`. That URL must be a plain `http` or `https`
URL: a host, an optional port and an optional path, with no user name.
Check-only reports any other as the blocker `vault_health_url`, and apply
refuses it before it makes a backup or changes anything, also when an earlier
preflight passed. When the Vault config is HCL, `#`, `//` and `/* */` start a
comment only outside a quoted string, so an address keeps its `//`.
That check trusts the CA file given with `--vault-health-cacert-path`. Without
one it trusts the first `tls_client_ca_file` of the Vault config's listeners,
or, when no listener names one or `--vault-health-url` is given, the `CA_CERT`
of `healthcheck.env`. Give the flag when another CA signed Vault's own
certificate. Each of the post-apply requests has a time limit.
`scripts/remote_alpha_migrate_vault_health_url_test.go` holds this.

The explicit non-claims for that surface must stay label-based and include:

- `not_vault_production_ready`
- `not_governed_execution_proof`
- `not_full_es_runtime_deroot`
- `not_full_nomad_client_deroot`
- `not_spire_redesign`

Required non-authority labels for the check-only artifact, including the
blocked prerequisite case, must stay label-based and include at least:

- `not_service_health`
- `not_submit_readiness`
- `not_runtime_profile_readiness`
- `not_producer_contract_compatibility`
- `not_retained_result_readiness`
- `not_governed_proof`
- `not_workload_credential_success_proof`
- `not_vault_production_ready`
- `not_support_bundle_authority`

Required summary fields for
`execution-substrate.remote-alpha.vault-workload-auth-summary.v1` are:

- `schema_version`
- `checked_at`
- `vault_workload_auth_smoke`
- `host_identity`
- `vault.address`
- `vault.auth_mount`
- `vault.role`
- `vault.audience`
- `vault.policy_names`
- `vault.initialized`
- `vault.sealed`
- `vault.storage`
- `spire.trust_domain`
- `spire.socket_path`
- `workload.spiffe_id`
- `workload.registration_selector_scope`
- `workload.registration_alpha_only`
- `auth_smoke.jwt_fetch`
- `auth_smoke.jwt_issuer_verified`
- `auth_smoke.jwt_issuer_expected_source`
- `auth_smoke.jwt_issuer_expected_class`
- `auth_smoke.jwt_issuer_actual_class`
- `auth_smoke.vault_login_failure_alignment_hint`
- `auth_smoke.vault_login`
- `auth_smoke.token_lookup`
- `auth_smoke.proof_read`
- `auth_smoke.proof_runtime_secret`
- `auth_smoke.token_revoked`
- `auth_smoke_requirements.token_lookup_required`
- `auth_smoke_requirements.proof_read_required`
- `auth_smoke_requirements.proof_runtime_secret_required`
- `auth_smoke_requirements.token_revoked_required`
- `auth_smoke_requirements.proof_read_path`
- `auth_smoke_requirements.proof_runtime_secret_path`
- `auth_smoke_requirements.proof_runtime_secret_field`
- `proof_runtime_secret.status`
- `proof_runtime_secret.path`
- `proof_runtime_secret.field`
- `proof_runtime_secret.field_present`
- `proof_runtime_secret.field_nonempty`
- `proof_runtime_secret.field_shape`
- `security.ds_not_in_docker_group`
- `security.passwordless_sudo_for_ds`
- `security.raw_spire_socket_access_ds`
- `security.raw_spire_socket_access_uid_10000`
- `redaction.jwt_persisted`
- `redaction.vault_client_token_persisted`
- `redaction.root_token_persisted`
- `redaction.secret_payload_persisted`
- `readiness_not_claimed.runtime_profile_ready`
- `readiness_not_claimed.submit_ready`
- `readiness_not_claimed.es_services_healthy`
- `readiness_not_claimed.producer_contract_compatible`
- `readiness_not_claimed.retained_result_fetch`

The same summary must also record bounded safe evidence for:

- host reachability to `https://172.17.0.1:8200/v1/sys/health`
- bounded Docker bridge reachability to that same health endpoint when a safe
  pre-existing probe image is available; otherwise `not_exercised`
- validation of
  `/etc/execution-substrate/vault/workload-zone-vault-config.json` against the
  current workload-zone Vault config shape, including labeled digest and CA
  bundle presence

`host_identity` is a safe local host summary only. It must not expand into
remote filesystem truth, SSH-install truth, or an IM/CP support-bundle
contract.

That summary and any derivative support-bundle material must not persist:

- Vault root tokens or client tokens
- JWT-SVID bodies
- X.509 SVID bodies
- unseal keys
- private keys
- secret payloads

Allowed shareable evidence is limited to bounded metadata such as:

- success or failure
- SPIFFE ID
- auth mount and role names
- JWT audience
- token TTL or lease duration
- policy names
- workload-zone Vault config digest
- workload-zone Vault config validation result
- explicit redaction and non-persistence flags
- explicit `not_claimed` readiness fields for surfaces this slice does not prove

## Remote SPIRE Agent Bootstrap Trust And Recovery Helper

Classification: **Bounded slice rule** for one operator-owned host helper. It
closes INF-14 of the 2026-11-23 infrastructure security audit in its
short-term form and makes an expired SPIRE agent recoverable. It changes no
ES, AGS, ARS or EGS contract, no SPIRE registration model and no Vault
configuration.

Facts it rests on, observed on the Remote Alpha host on 2026-11-23 and
tested against the same SPIRE 1.14.4 binaries: the agent attests with
`join_token`, which cannot re-attest, and with `insecure_bootstrap = true`.
Its own SVID lives `default_x509_svid_ttl` (48h on the host) and renews at
about half of that while the agent and server run. An agent kept from its
server for longer than the SVID's remaining life never recovers on its own,
and `es.service` (`Requires=spire-agent.service`) stays down with it. A fresh
bootstrap with `insecure_bootstrap` attests to any server holding the
agent's server address; with `trust_bundle_path` it refuses a server whose
certificate does not chain to the bundle. With cached agent data, the
bundle file is not read at all.

The bundle file is a copy of the server's CA certificates, and the server
replaces its CA on a schedule: it prepares the next CA at half of the
current CA's life and makes it active at about five sixths. With the
host's `ca_ttl = "168h"` a new CA appears every 84 hours and is used 56
hours later, so a copy taken once lacks the CA a fresh bootstrap must
trust within days (on 2026-11-27 the host's copy, taken on 2026-11-24,
lacked the prepared CA and still held an expired one). The helper keeps
the copy current with a timer.

Operator interface (run as root on the host):

- `sudo scripts/remote_alpha_spire_agent.sh status`
- `sudo scripts/remote_alpha_spire_agent.sh pin` and `sudo scripts/remote_alpha_spire_agent.sh pin --apply`
- `sudo scripts/remote_alpha_spire_agent.sh recover` and `sudo scripts/remote_alpha_spire_agent.sh recover --apply`, optionally with `--evict-old-agent`
- `sudo scripts/remote_alpha_spire_agent.sh refresh` and `sudo scripts/remote_alpha_spire_agent.sh refresh --apply`
- `--json` prints the report as JSON with schema `execution-substrate.remote-alpha.spire-agent.v1`

Without `--apply`, `pin`, `recover` and `refresh` run every check and print
their plan, and change nothing. The wrapper runs the Python core with `python3 -I -B`.
Every path, account, unit and command the helper uses is fixed in its
`Layout`; it reads no environment variable and accepts no path option. Exit
status: 0 for success, a plan, or a status with nothing to act on; 1 for a
refusal, a failure or a status that needs attention; 2 for a usage error or
a caller that is not root.

`status` is read-only. It reports the states of `spire-server.service`,
`spire-agent.service` and `es.service`; the admin socket
`/run/spire/server/private/api.sock` (`spire:spire 0600`); the agent's own
SVID read from `/var/lib/spire/agent/agent-data.json` (expiry and hours left;
under 12h is attention, expired is a failure); the server's record of that
agent and the count of other agent records; whether `agent.conf` uses
`insecure_bootstrap` or `trust_bundle_path` (a `trust_bundle_path` file
counts as pinned only when `spire-agent validate` accepts it both plain and
with `-trustBundle /etc/spire/agent/bootstrap-bundle.pem`, so SPIRE's own
parser confirms that it reads a trust bundle and no `insecure_bootstrap`);
whether
`/etc/spire/agent/bootstrap-bundle.pem` matches the server's current bundle,
and if not, whether that matters: a file that lacks an unexpired server CA
issued more than 12 hours ago, or holds an unexpired CA the server no longer
publishes, is attention; one that lacks only a CA issued in the last 12
hours is info (the timer's next run adds it); one that differs only in
expired CAs is ok; a file larger than 1 MiB or not a PEM bundle is
attention; on a pinned host, whether the bundle refresh timer is
installed as `pin` installs it (the helper copy and both unit files present
with `pin`'s bytes, owner `root` and mode `0644`; `/usr/local`,
`/usr/local/libexec` and `/usr/local/libexec/execution-substrate` owned by
`root` and writable by no one else; systemd loading each unit from its file
in `/etc/systemd/system`, with no drop-in and nothing changed on disk since
it last loaded them, as `systemctl show` reports `LoadState`,
`FragmentPath`, `DropInPaths` and `NeedDaemonReload`, so a masked unit or
one that systemd refuses for a bad setting is attention; systemd 255 shows
a drop-in added since its last `daemon-reload` only after the next one; the
timer enabled and active; for any of these `status` runs `pin`'s own
checks in step 5 below: where they would refuse, it names that refusal as a
fix by hand before `pin --apply`; where `pin` would change nothing for the
timer (its files in place, no reload pending, the timer enabled and active,
yet systemd reports a unit as, for example, `bad-setting` or `error`), it
asks for a hand check with `systemctl status` instead; otherwise it suggests
`pin --apply`) and
whether its last run succeeded (attention otherwise);
whether every SPIRE runtime directory (`/run/spire`, `/run/spire/server`,
`/run/spire/server/private`, `/run/spire/sockets`) is recreated at boot by a
tmpfiles.d rule (as `systemd-tmpfiles --cat-config` merges them) or by a
unit's `RuntimeDirectory=`; and `spire-agent healthcheck`. The agent's
SVID, the server bundle and the bundle file are parsed in the SPIRE data
check described below, never by root.

`pin --apply` requires an active server, an active and healthy agent with a
valid SVID and an unbanned server record. In this order it:

1. Reads the server bundle as `spire` over the admin socket, which a process
   that only holds TCP 127.0.0.1:8081 cannot answer. The socket must be
   `spire:spire 0600`, and every directory from its own up to `/run` must be
   writable only by root or `spire` (group-writable only for a `spire` group
   with no other member, listed or by primary group). The SPIRE data check
   reads and checks the bundle: every certificate must be a CA certificate
   whose only URI SAN is the trust domain, at least one must be unexpired,
   and nothing but CERTIFICATE blocks may appear. Root writes the PEM text
   the check returns atomically to `/etc/spire/agent/bootstrap-bundle.pem`,
   `root:root 0644`, unless the file already holds exactly those
   certificates, and reads the file back to compare its bytes.
2. If some runtime directory has no boot-time rule, writes
   `/etc/tmpfiles.d/spire.conf` with one `d` line per missing directory,
   copying its current owner and mode, after the host's own
   `systemd-tmpfiles --create` applied the candidate as expected under an
   empty alternate root. It refuses when that file exists but does not cover
   the directories.
3. If `agent.conf` has exactly one `insecure_bootstrap = true` line in its
   single `agent {` block and no trust bundle key, replaces that one line
   with `trust_bundle_path = "/etc/spire/agent/bootstrap-bundle.pem"` and
   keeps the original bytes, owner and mode in
   `agent.conf.bak-<UTC timestamp>`. It runs `spire-agent validate` as
   `spire`, plain and with `-trustBundle
   /etc/spire/agent/bootstrap-bundle.pem -trustBundleFormat pem` (which SPIRE
   refuses while its own reading still has `insecure_bootstrap`), and
   restores the original when either refuses or a stop signal arrives. Any
   other bootstrap shape (a second key, a key in another letter case, a
   quoted key anywhere, a non-ASCII character, a heredoc, a comment naming a
   key, a block comment, `trust_bundle_url`, another bundle path) is refused
   for a hand edit, and a file the scan calls pinned is refused when SPIRE's
   check above does not confirm it.
4. Only when it edited `agent.conf`, restarts `spire-agent.service`, which
   restarts `es.service` through `Requires=`. It then requires within fixed
   timeouts: a healthy agent, the same agent ID as before (no
   re-attestation), a live server record for it, a workload SVID for
   `spiffe://execution.internal/workload` served to root, and `es.service`
   active again. On a failure it restores the original `agent.conf`,
   restarts again and reports a failure.
5. Installs the bundle refresh timer, unless it is already installed as
   described here. It copies its own file, which must be owned by `root`
   and writable by no one else, to
   `/usr/local/libexec/execution-substrate/remote_alpha_spire_agent.py`
   (`root:root 0644`; it creates `/usr/local/libexec` and
   `/usr/local/libexec/execution-substrate` as `root:root 0755` if they
   are missing, and refuses either, or `/usr/local`, when it exists with
   another owner or is writable by group or others). It writes
   `execution-substrate-spire-bundle-refresh.service` and
   `execution-substrate-spire-bundle-refresh.timer` in `/etc/systemd/system`
   (`root:root 0644`), each starting with a marker line; a file of that name
   without the marker, a drop-in for either unit, or a unit of that name
   that systemd loads from another directory is refused for a hand check. It
   then runs `systemctl daemon-reload` and `systemctl enable --now
   execution-substrate-spire-bundle-refresh.timer`, and requires both units
   loaded from their files with no drop-in and the timer enabled and active.
   The service is a oneshot that runs `/usr/bin/python3 -I -B -S
   /usr/local/libexec/execution-substrate/remote_alpha_spire_agent.py
   refresh --apply` as root (`-S`: no site directory, so no `.pth` file runs
   in the unattended run) with `TimeoutStartSec=5min`. Its sandbox:
   `ProtectSystem=strict` with write access only to `/etc/spire/agent` and
   to the helper's lock directory
   `/run/execution-substrate-remote-alpha-spire-agent`, which the unit names
   as `RuntimeDirectory=` (`RuntimeDirectoryMode=0700`,
   `RuntimeDirectoryPreserve=yes`); `ReadOnlyPaths=/run`, so the rest of
   `/run`, including `/run/systemd`, is read-only (on systemd 255,
   `ProtectSystem=strict` alone leaves `/run` writable once
   `ProtectKernelTunables=` or `ProtectControlGroups=` is set);
   `ProtectHome=yes`, `PrivateTmp=yes`,
   `PrivateDevices=yes`, `NoNewPrivileges=yes`;
   `CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_DAC_READ_SEARCH` (what
   `setpriv` needs to run commands as `spire`, and what root needs to reach
   the admin socket inside `spire`'s `0700` directory);
   `RestrictAddressFamilies=AF_UNIX`, `RestrictNamespaces=yes`,
   `RestrictSUIDSGID=yes`, `RestrictRealtime=yes`, `LockPersonality=yes`,
   `MemoryDenyWriteExecute=yes`, `ProtectKernelTunables=yes`,
   `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, and
   `SystemCallFilter=@system-service` with `SystemCallErrorNumber=EPERM`.
   The sandbox stops the run's own processes from writing outside
   `/etc/spire/agent` and the lock directory, from using capabilities
   beyond those three, sockets other than UNIX ones, and system calls
   outside `@system-service`. It does not confine root: a root process in
   the unit can still ask systemd over D-Bus (`/run/systemd/private`, the
   system bus; connecting to a socket is not a write, and the helper's own
   `systemctl` calls need them) to start a command outside the sandbox,
   connect to any UNIX socket that root owns, and read any file
   (`CAP_DAC_READ_SEARCH`). What keeps a flaw in parsing SPIRE's data from
   root is that root parses none of it (the SPIRE data check, below).
   The timer, `OnCalendar=*-*-* 00/6:00:00`
   with `RandomizedDelaySec=15min` and `Persistent=true`, runs it every 6
   hours and once after a boot that missed a run. On a failure `pin` puts
   each of these files and directories back as it was, disables the timer
   if it was not enabled before, and reports a failure that names the pin
   steps already done, which stay. Run the service once by hand after a
   first install (`systemctl start
   execution-substrate-spire-bundle-refresh.service`) to prove it on the
   host; `status` then shows its result.

A second `pin --apply` changes nothing. `pin` never needs a join token.

`refresh --apply` is what the timer runs. It requires an active server with
the admin socket checks of `pin`, and an `agent.conf` that is pinned to
`/etc/spire/agent/bootstrap-bundle.pem` and confirmed by `spire-agent
validate` as for `status`; it refuses an `insecure_bootstrap` or
unrecognized `agent.conf` (that is `pin`'s job). It does not need a healthy
agent. It reads the server bundle as `pin` step 1 does and, only when the
file does not already hold exactly those certificates, writes it atomically
as `root:root 0644`; a file that is larger than 1 MiB or not a PEM bundle
is replaced too, while a symlink or other non-regular file is refused. It
edits no config, unit or boot rule and restarts nothing, since SPIRE reads
the file only at a fresh bootstrap. A run that
another run of the helper holds the lock for is refused, and the timer's
next run tries again.

The SPIRE data check: everything SPIRE produces that the helper parses as
certificates (the server bundle, the bundle file it was copied into, the
agent's SVID in `agent-data.json`) is parsed in a separate process that
root starts as `spire` with `setpriv` (`/usr/bin/python3 -I -B -S -c`,
with the helper's own code and the request on stdin). That process runs
`spire-server bundle show` and every `openssl x509` itself, refuses to run
as any account other than `spire`, and has 120 s to answer. A flaw in
`openssl` or in the PEM parsing therefore gives no more than the `spire`
account already has, and `spire` already decides what the server bundle
is. Root reads only the files' bytes and the check's JSON reply; it passes
`agent-data.json`, which lies in a directory `spire` owns, to the check
only when `spire` owns the opened file (and it has a single link), so root
never passes on a file `spire` cannot already read: no link, unlink or
rename changes the owner of the file root opened. It accepts a reply only
in the exact shapes the check produces (every key, type, state and length
checked; the PEM text only base64, `=`, `-`, space and newline characters,
1 byte to 1 MiB; at most 16 certificates; an agent ID under
`spiffe://execution.internal/spire/agent/`; an SVID expiry from 0 to the
end of the year 9999), and writes the PEM text as opaque bytes. Root still
decodes JSON from SPIRE with Python's decoder: the check's reply, and in
`pin`, `recover` and `status` the output of `spire-server agent list`,
`entry show` and `token generate`. A wrong shape, an SVID expiry in `agent
list` that is not a whole number of seconds from 0 to the end of the year
9999, an entry ID that is not 1 to 255 printable ASCII characters without
spaces, or nesting too deep for the decoder is a command error, never a
crash. The text report shows a backslash and every character other than
printable ASCII in what it quotes as an escape (`\n`, `\x1b`, `\u2028`),
so quoted text cannot add a line or reach the terminal as a control
sequence. In `pin --apply` and `recover --apply` root also runs SPIRE's
own client, `spire-agent api fetch x509`, to see the agent serve
`spiffe://execution.internal/workload`; it runs as root because that
workload's registration entry selects `unix:uid:0` and `unix:gid:0`, and
the helper only matches the `SPIFFE ID:` lines of the client's text.

Every mode bounds what it reads from a command: a command that prints more
than 4 MiB on stdout or stderr is stopped and the run fails, and so is one
that runs past its time limit. The server bundle is bounded before any
certificate is parsed or written: `bundle show` output over 1 MiB, more
than 16 certificates, or a PEM file over 1 MiB is refused. The helper's
lock is
`/run/execution-substrate-remote-alpha-spire-agent/lock`; a run creates the
directory as `root 0700` when it is missing and refuses one that is not
root's directory or that others can write.

`recover --apply` runs only when the server is active and the agent's own
SVID has expired or the agent never attested; it refuses a valid SVID, an
unreadable agent state, a server record that is still live for an expired
local SVID, and a server with no registration entry under
`spiffe://execution.internal/spire-agent`. It first runs the same three
pinning steps, so it never bootstraps with `insecure_bootstrap`, and always
with a bundle just read over the admin socket. Then it stops
`spire-agent.service` (`es.service` stops with it), moves
`/var/lib/spire/agent` aside to `/var/lib/spire/agent.recover-<UTC timestamp>`
(kept, never deleted) and creates an empty one with the same owner and mode.
It sets that owner and mode through a descriptor opened without following
symlinks, and only on the empty directory it just created, because `spire`
may be able to write `/var/lib/spire`: a symlink or directory put in its
place is refused and rolled back, never handed over.
It generates one join token for `spiffe://execution.internal/spire-agent`
with a 120 s lifetime over the admin socket as `spire`. The token stays in
the helper's memory and in a `0600` file owned by `spire` inside a
directory under `/run` (tmpfs) that stays root's own, mode `0710` with
group `spire`: `spire` can reach the token file but cannot create, rename
or replace anything there. The token is never printed, logged by the
helper, put in an environment or on any command line. The attesting
agent's output goes to a log file the helper creates there as a new file
(never through an existing name or symlink) and reads back, for a failure
report, through its own descriptor. The helper runs
`spire-agent run -config /etc/spire/agent/agent.conf -trustBundle /etc/spire/agent/bootstrap-bundle.pem -trustBundleFormat pem -joinTokenFile <file>`
as `spire` until the new agent's SVID appears (with `-trustBundle`, SPIRE
itself refuses to start if it still reads `insecure_bootstrap` in
`agent.conf`, whatever the helper's own scan concluded), deletes the token file at
once, checks the server lists the new agent, stops that process and removes
the token directory. It then starts `spire-agent.service` and
`es.service` and requires the same health, identity, server record,
workload SVID and unit checks as `pin`. If the attestation fails, it moves
the new data directory aside to `/var/lib/spire/agent.failed-<UTC timestamp>`,
puts the old one back and leaves both units stopped. An OS error or a stop
signal (`SIGINT`, `SIGHUP` from an SSH drop, `SIGTERM`) during the swap or
the attestation ends the same way: the attesting process is stopped, the
token file and its directory are removed, the old data directory is put
back, and the report is printed.
Cleanup and rollback hold further stop signals until they finish. After a
successful attestation, a failed start or verification is reported and not
rolled back, because the old identity has expired.

A join token is single use, and SPIRE names an agent after its token
(`spiffe://execution.internal/spire/agent/join_token/<token>`), so SPIRE's
own logs show the token once it is spent. The helper prints agent IDs with
that part redacted, plus a `sha256:` fingerprint for comparison.

`recover` leaves the expired agent record and its alias entry in place.
`--evict-old-agent` evicts exactly the agent record that this run replaced
and deletes the alias entries whose parent is that agent; both are
deletions on the SPIRE server, so a host run uses the flag only with the
owner's go. The evict command names the old agent ID, which contains the
old, already spent join token; the new token never appears on a command
line.

Operator rule: If the box or `spire-server.service` has been off for more
than a day, run `sudo scripts/remote_alpha_spire_agent.sh status` before
expecting ES to work, and `sudo scripts/remote_alpha_spire_agent.sh recover --apply`
when it reports an expired agent SVID. `recover` is never automatic.
`recover` pins `agent.conf` but leaves the refresh timer to `pin`: on a host
without the timer, `status` asks for `pin --apply` after a `recover`.

Evidence: the repository tests drive the helper against real SPIRE 1.14.4
binaries (the pinned release in `scripts/internal/spire_release.sha256`)
with the host's server, agent and registration shape and short SVID
lifetimes. They include a fresh bootstrap with the pinned `agent.conf`
refusing an impostor server on the real server's port, while the same
bootstrap with the original `agent.conf` attests to it, and a server that
prepares a new CA (`spire-server localauthority x509 prepare`), which
`status` reports and the refresh service's run copies into the file. Other
tests check that root's process refuses to parse certificates, that every
`openssl` run comes from the SPIRE data check, and that root refuses every
reply outside the check's shapes and writes nothing. systemd
and `setpriv` are replaced by test fakes there, so `Requires=` propagation,
privilege dropping, boot-time directory creation and the refresh units'
sandbox and schedule are proved only by a run on the host.

Not covered (long-term work owned elsewhere): a node attestor that can
re-attest so that expiry heals itself, expiry alerting from the Maintenance
Agent, issuing the services' certificates from SPIRE, and reproducing the
host's SPIRE configuration from a repository.

## Remote Alpha Host Firewall

`Bounded slice rule`: the Remote Alpha box sits on the operator's home
network, so one operator-run host firewall keeps containers off the home LAN
and limits who reaches the box. It closes INF-01, INF-13 and INF-23 of the
2026-11-23 infrastructure audit. It is a short-term bridge until the named
workload identities, network grants and egress lanes of Workstream F slice
F1 (`.docs/system_overview/runtime_identity_handoff.md`, section 11) land.
F1 keeps its container rules as a second wall under the egress lanes: WI-4
gives lane networks matching rules, so a misconfigured lane proxy still
cannot reach the home LAN.

Scripts:

- public: `scripts/remote_alpha_host_firewall.sh`
- internal: `scripts/internal/remote_alpha_host_firewall.sh` (host checks,
  apply, confirm, rollback, status, probe) and
  `scripts/internal/remote_alpha_host_firewall.py` (settings validation,
  rendering, listener classification)

What it owns, and nothing else:

- nftables tables `inet es_host_firewall` and `bridge es_host_firewall`.
  A load gives them new rules in one transaction and keeps their chains, so
  each packet meets the rules from before or the new ones. The undo step of
  `--apply` makes them anew instead, and until it is done a copy of the old
  rules in tables named `es_host_firewall_copy` refuses what they refuse.
  Docker's, ufw's and every other table stay as they are
- files it installs under `/etc/execution-substrate/host-firewall`
  (`es-host-firewall.nft` and its listing); it reads the settings file there
  and never writes it
- unit `/etc/systemd/system/es-host-firewall.service`, which loads the
  installed ruleset at boot and then fails unless both tables exist (`nft -f`
  succeeds on an empty file and loads nothing). A restart of
  `nftables.service`, and so an update of its package while it runs, empties
  the tables of every program. So does a reload of it when its file begins
  with `flush ruleset`, as Ubuntu's does. While this unit is active, systemd
  passes both on to it, and it loads its ruleset again when that has ended;
  the known limits below name the cases where it does not
- sshd drop-in `/etc/ssh/sshd_config.d/00-execution-substrate-host-access.conf`
- a transient `es-host-firewall-rollback` timer and the records of an apply
  that awaits `--confirm`, under `/var/lib/es-host-firewall`. They are on
  disk so that an apply cut short by a reboot (which also ends the timer)
  stays visible: its marker makes `--status` report it and `--plan` and
  `--apply` refuse until `--rollback` runs. At boot the loaded tables are
  the installed ruleset (or none), while the unconfirmed sshd drop-in may
  still be in place

It reloads sshd. It does not touch other sshd files, Vault, Nomad, Docker or
ES, and reads no secrets.

Rules (`execution-substrate.remote-alpha.host-firewall.v1`, golden file
`testdata/remote_alpha_host_firewall/ruleset.golden.nft`):

- input, default drop, at priority `filter - 10` so that a drop is final even
  when another table accepts: loopback (all host-local traffic, including to
  the box's own LAN and bridge addresses), replies, and then by source
  interface
- from container interfaces (`CONTAINER_INTERFACES`, default `docker0 br-*
  nomad`): only `VAULT_ADDRESS:VAULT_PORT` (default `172.17.0.1:8200`)
- from the LAN: needed ICMP and ICMPv6, DHCP replies, SSH from
  `SSH_SOURCES` on `SSH_PORT`, and `SERVICE_PORTS` (default `8444 8445`, AGS
  and ES) from `SERVICE_CALLERS` (neither source list has a default: the
  host's settings file names both); everything else is counted, rate-limited
  logged and dropped. IPv6 is filtered the same way, so the box's public and
  unique-local IPv6 addresses take only what an IPv6 source entry allows
- forward: containers reach the listed resolvers on port 53 and the
  internet, and no private, loopback, link-local, multicast or reserved
  range; no new connection into a container is forwarded, published ports
  (Docker DNAT) included, so a port published later stays closed until this
  rule changes
- bridge table: containers cannot reach each other at layer 2, whatever
  the `br_netfilter` state: no frame passes from one bridge port to another
  (IPv4 whatever its addresses, IPv6, VLAN-tagged frames, ARP), so a forged
  source address, an 802.1Q priority tag or a forged ARP reply does not
  help either. The bridge forward hook sees only port-to-port frames, so
  this does not touch traffic to the host. The rule cannot be keyed on the
  container bridges (`meta ibrname` is not supported here), so it covers
  every bridge; `--apply` refuses while a bridge exists that is not a
  container interface
- box's own connections to Vault: chain `host_to_vault_source` (nat,
  postrouting, priority `srcnat - 10`) applies an identity snat to
  connections that leave through `lo` from `VAULT_ADDRESS` to
  `VAULT_ADDRESS:VAULT_PORT`. Docker masquerades everything from a bridge
  subnet that leaves through another interface (`-s 172.17.0.0/16 ! -o
  docker0` for the default bridge), and the box's own connection to the
  bridge address leaves through `lo`; the kernel then picks the first
  interface's global address, which on the box is the LAN address. Without
  the chain Vault sees the box as its LAN address, and the workload role's
  `token_bound_cidrs` (`172.17.0.0/16`, P0q-R1) refuses the box's own
  workload-auth check with a plain 403. The identity snat binds the
  connection first, so Docker's rule is not consulted for it; an `accept`
  would not do this. It is the only address rewrite in the ruleset; no other
  traffic and no Docker rule changes
- named counters for every drop and for the kept-source connections
  (`host_to_vault_source_kept`); `--status` prints them. They go on counting
  when the rules are loaded again, and start from 0 when the tables are made
  anew: after an undo, a restart of `nftables.service` or a boot
- a rule that drops, or that leads to another chain, has no list (`{ ... }`).
  The kernel looks up a list in a step of its own and can find it empty while
  rules with it come in. Rules that accept may have lists: a packet that
  misses one is at worst dropped, as if it was lost on the way

Settings:

- file `/etc/execution-substrate/host-firewall/settings.env` (or
  `REMOTE_ALPHA_HOST_FIREWALL_SETTINGS_FILE`), one `NAME=value` or
  `NAME="value"` line per setting, names without the
  `REMOTE_ALPHA_HOST_FIREWALL_` prefix
- refused, before anything else: unknown or repeated names, quotes inside a
  value, `$`, backquotes, backslashes, carriage returns, a symlink, and (when
  run as root) a file not owned by root or writable by group or others
- a non-empty environment variable `REMOTE_ALPHA_HOST_FIREWALL_<NAME>` wins
  over the file; the file wins over the built-in defaults
- `SSH_SOURCES` and `SERVICE_CALLERS` have no default: every LAN has its own
  range, so the host's settings file names both, and with either unset
  `--plan` and `--apply` refuse before any change. Adding a device that may
  call ES and AGS is one address added to `SERVICE_CALLERS`, then `--plan`,
  `--apply` and `--confirm`
- `PROBE_LAN_ADDRESS` defaults to `auto`: `--probe` aims at the source address
  of the box's default IPv4 route (on Wi-Fi or cable alike) and refuses
  before starting a container when there is no default route
- `SSH_PASSWORD_SOURCES` (default empty: keys only) must lie inside
  `SSH_SOURCES`
- `CONTAINER_DNS_SERVERS=auto` picks the resolvers the way Docker does for
  its default bridge (`daemon.json` `dns`; else `/etc/resolv.conf` without
  loopback, or systemd-resolved's upstream list when 127.0.0.53 is the only
  entry; IPv6 resolvers only when `daemon.json` enables IPv6)
- `ACCEPT_BLOCKED_LISTENERS` names listening sockets (`tcp/PORT`,
  `udp/PORT`) that the firewall makes unreachable from the LAN and that the
  operator checked nobody needs; `--apply` refuses while an unlisted one
  exists

sshd drop-in:

- `PasswordAuthentication no`, `KbdInteractiveAuthentication no`,
  `X11Forwarding no`, then `Match Address <SSH_PASSWORD_SOURCES>` with
  `PasswordAuthentication yes` when the list is not empty
- it sorts first in `sshd_config.d` and sshd keeps the first value it reads,
  so these values win over later files and `sshd_config`; a `Match` block in
  an included file ends at the end of that file
- before anything changes, the script requires an `Include` of
  `sshd_config.d/*.conf` in `sshd_config`, no other `Match` block, and no
  unmanaged file at the drop-in path; it runs `sshd -t` and `sshd -T` for a
  password source, `192.0.2.1`, `2001:db8::1` and the first address of each
  SSH source outside the password sources, with the new drop-in first
- after installing it, the same `sshd -T` check runs on the live
  configuration before sshd reloads; any difference restores the previous
  state
- root login, forwarding and accounts stay as they are

Modes:

- `--plan` (default): read-only; settings, host facts (including the
  source address Vault sees for the box's own connections), inbound SSH
  peers, listening sockets and what the firewall does to each, the ruleset,
  the drop-in, and every check `--apply` makes
- `--apply`: the checks (the kernel accepts the ruleset with `nft -c`, every
  chain, set and counter of the loaded tables is one of the ruleset, current SSH peers stay allowed, the Vault address is on a container
  interface, every bridge is a container interface, no
  container interface has a global or unique-local IPv6 address, every
  newly blocked listener is accepted, the sshd checks, no earlier apply
  awaiting confirm or left unconfirmed), then it arms the rollback
  timer (`ROLLBACK_SECONDS`, default 180), loads the ruleset, installs and
  checks the drop-in and reloads sshd. Existing sessions stay
- `--confirm`: only from an SSH connection opened after `--apply` and with
  the same settings; installs the ruleset and unit, keeps the drop-in and
  cancels the timer. Every file it installs (and the drop-in `--apply`
  installs) is written to a temporary file, flushed to disk, renamed into
  place, and its directory flushed, so a crash or power cut leaves the old
  file or the new one, never an empty one. The new connection must come from an address inside
  `SSH_SOURCES` and not from loopback (IPv4-mapped addresses are compared as
  IPv4); a loopback connection proves nothing about the operator's path. At
  the box's console, where no SSH connection can prove anything,
  `REMOTE_ALPHA_HOST_FIREWALL_CONFIRM_WITHOUT_NEW_SSH=1` skips the
  new-connection check
- `--status`: read-only; whether both tables are loaded at all (an empty
  installed ruleset or listing counts as not installed), whether they are as
  the last `--confirm` left them, whether nft accepts the installed ruleset,
  whether every chain, set and
  counter of the loaded tables is one of it, whether the drop-in matches the
  settings and `sshd -T` agrees, whether the unit is enabled for every boot
  and active, whether it follows `nftables.service`, a pending rollback,
  whether every bridge is
  still a container interface and no container interface has a global or unique-local IPv6
  address (so a bridge or an IPv6 network added after `--apply` shows up
  here, not only at the next `--apply`), the source Vault sees for the box
  and the counters. Exit 0 only when both tables are loaded and as the last
  `--confirm` left them, nothing else is in them, nft accepts the installed
  ruleset, the drop-in and `sshd -T` are as the settings say, the unit is
  enabled for every boot and active and follows `nftables.service`, no apply is
  pending, and both host checks pass. Two results do not count: the source
  Vault sees, and whether the current settings render the installed ruleset.
  What it does not look at stands in the known limits
- `--probe`: two short-lived containers from `PROBE_IMAGE` (never pulled);
  Vault, DNS and the internet must work, and the box's LAN services (at
  `PROBE_LAN_ADDRESS`, default `auto`: the source address of the default
  IPv4 route, so Wi-Fi or cable alike), the LAN gateway and the other
  container must not; Vault must see the box's own connections from
  `VAULT_ADDRESS`; the drop counters must move
- `--rollback`: removes both tables, the unit, the installed files, the
  records of an earlier `--apply` under `/var/lib/es-host-firewall` and the
  drop-in (only when it carries the script's marker) and reloads sshd; the
  settings file stays
- `--render`: prints the ruleset for the current settings

Only one at a time ends or undoes an `--apply`: `--confirm`, the undo step of
the timer, an `--apply` that fails, or `--rollback`. Each holds the lock
`turn.lock` beside the records until it has ended, and whoever comes second
waits for it. So when the timer runs out at the very moment of `--confirm`,
either everything is confirmed and the undo step does nothing, or `--apply`
is undone, `--confirm` installs nothing and does not exit with 0. After a wait
of 60 seconds `--confirm` and `--rollback` give up and change nothing. An
`--apply` that takes so long that its own timer runs out undoes everything and
says so.

Recovery: SSH reaches the box only from `SSH_SOURCES`. If the operator's
address changes (for example a lost DHCP reservation), recover at the box's
console with `sudo bash scripts/remote_alpha_host_firewall.sh --rollback`,
or by changing `SSH_SOURCES` and running `--apply` and then `--confirm` with
`REMOTE_ALPHA_HOST_FIREWALL_CONFIRM_WITHOUT_NEW_SSH=1`.

Host facts (`--plan`): interfaces, the default route, whether the unit is set
up to load the rules again after a restart of `nftables.service`, ufw,
iptables, whether `br_netfilter` is active (read from
`/proc/sys/net/bridge/bridge-nf-call-iptables`, which exists whether it is
a module or built in), every bridge and whether it is a container
interface, the tables, the unit, the rollback timer and the source check.

Known limits:

- rules that an earlier version installed have lists in more places. A start
  of the unit before `--confirm` loads them, and a packet can miss one then
- a load takes nothing out of the tables but rules. A chain, a set or a
  counter that somebody added stays, and a chain that stands at another
  type, hook or priority makes the load fail. `--status` names both kinds
  and `--apply` refuses over them. `--rollback` and then `--apply` takes them
  away; in between the box has no such rules
- from the moment when `nftables.service` empties all tables until it has
  ended its restart or reload and this unit has loaded them again, the rules
  are missing. That is well under a second, and longer when its file names
  hosts that have to be looked up. A connection to the box that opens in that
  time goes on afterwards, until one side ends it. So does one into a
  container from a public address. What one from a private address sends still
  arrives there, but no answer gets back to it
- the rules stay away after a restart of `nftables.service` while this unit is
  not active (somebody stopped it, or its last start failed), while it is one
  that an earlier version installed, while the installed ruleset is missing,
  empty or one that nft refuses, and before the first `--confirm`. They
  also stay away after a stop of that service, and after a start of it while
  it does not run when its file begins with `flush ruleset`. `--status` names
  each of these and the next step, and does not exit with 0
- they can stay away, too, when `nftables.service` is reloaded while this unit
  is still loading them, for example right after a restart or another reload:
  systemd may then not pass the reload on. Then the tables are missing until
  `systemctl restart es-host-firewall.service`. `--status` says so afterwards,
  not before. Leave a few seconds between two such commands and run
  `--status` after them
- `--status` and `--plan` judge the next start of this unit by what systemd has
  loaded of it and by whether nft accepts the installed file now on a host
  without tables (they ask in a network namespace of its own). They do not see
  a change to the unit, in its file or beside it, that changes what it runs or
  when, or a unit file that systemd has not read yet. Nor do they compare the rules in the file with
  the loaded ones: one that somebody edited into other rules that nft accepts
  shows only as "current settings: do not render the installed ruleset", which
  a change of the settings and a newer version of this script cause too, and
  the next start loads it
- listener classification treats a UDP socket on a port in the ephemeral
  range as a client socket that only gets replies; a real UDP service on
  such a port is blocked like any other unlisted listener, and the
  classification line names its owner so the operator can check
- the role's `token_bound_cidrs` (`172.17.0.0/16`) admits only the default
  bridge. Containers on `br-*` or `nomad` bridges reach Vault through this
  firewall but their logins are refused with a plain 403 until their
  subnet is added there. Because the identity snat gives every local
  process that connects to `VAULT_ADDRESS:VAULT_PORT` the bridge address,
  the bound CIDR limits by network, not by workload: a process on the box
  passes it, which the box's own workload-auth check needs
- container networks with IPv6 are refused (see `--apply`; `--status`
  reports one added later): the forward rules block only private IPv6
  ranges for containers, so containers with IPv6 could reach LAN hosts at
  the LAN's global IPv6 prefix
- a bridge created after `--apply` that is not a container interface (for
  example a libvirt bridge) loses every frame between its ports, because
  the bridge table cannot be keyed on the bridge name; `--status` reports
  it. Remove it, or, if it is a container network, list it in
  `CONTAINER_INTERFACES` (its ports then stay isolated like those of every
  container bridge) and run `--plan`, `--apply` and `--confirm`

Source check (`host-vault-source`, used by `--plan`, `--status` and
`--probe`): when `VAULT_ADDRESS` is an address of the host, it opens a TCP
connection to `VAULT_ADDRESS:VAULT_PORT`, sends nothing, and reads the
accepted side of that connection from `/proc/net/tcp` (or `tcp6`); its
remote address is what Vault sees. It reports `kept`, `REWRITTEN` (with the
address Vault sees) or `unknown`.

Validation:

- rendering against the golden ruleset and invariants (including that the
  identity snat is the only address rewrite), settings and settings file
  refusals, listener classification, SSH peer and bridge checks, chains that
  the ruleset lacks, the source check against a local listener, and the
  apply/confirm/rollback order with fakes
- real-kernel tests in network namespaces load the rendered ruleset and
  check real traffic (LAN, containers, Vault, DNS, a Docker-style published
  port that must stay closed, IPv4 and, where the kernel has it, IPv6); one
  loads the rules again and again while the LAN and a container send what the
  firewall refuses, of which nothing may arrive, also with another program's
  chains at the same place and when the undo step brings lists back; one
  turns `br_netfilter` off in the lab and sends forged-source IPv4, raw
  IPv6, VLAN-tagged and ARP frames between two containers, which must not
  arrive; they run `--apply`, `--confirm`,
  `--status` and `--rollback`; with Docker's masquerade rule in the lab and
  the LAN interface created before `docker0`, the source check reports
  `REWRITTEN` to the LAN address without the firewall and `kept` with it;
  they need root and skip themselves without it
- a test on the machine's own systemd restarts and reloads a service in the
  place of `nftables.service` and checks that the unit loads after it each
  time, that it does not while it is stopped, has failed, is one of an
  earlier version or has a ruleset that nft refuses, and that the tool tells
  these states apart; it needs root and
  a running systemd
- a real-sshd test checks the drop-in with `sshd -t` and `sshd -T`; it needs
  root, `sshd` and `ssh-keygen`
- `--probe` on the box itself

Non-claims: not egress lanes (a container still reaches the whole internet),
not a per-run network grant, not Docker or Nomad hardening, not a full sshd
hardening, not protection against root on the box, and not a change to the
router or any other home device.

## Remote ES Upgrade And Nomad HTTPS

`Bounded slice rule`: the one existing-host migration contract. It moves the
Remote Alpha box from where the upgrade of ES PR #54 left it, ES built from
`16cbf739` and Nomad enforcing ACLs on plain HTTP (the shape `locked-http`),
to one named `trunk_dev` commit with Nomad serving its API and RPC only over
TLS 1.3 (the shape `https`): part 2b of the Nomad lock. Current ES requires
a loopback `https://` `nomad.base_url` with `nomad.server_name`,
`nomad.root_ca_file` and `nomad.server_spki_sha256`, and decodes its config
with unknown fields refused, while the box's ES cannot read a config that has
them, so the binaries, the config and Nomad's listener change together. It
applies to those two host shapes only. It does not redeploy AGS, ARS or EGS,
change a unit file, move ES storage, or replace Nomad's ACL token files. The
first upgrade, from `74748063` to `16cbf739` with the Nomad lock, has run on
the box; the version of this script at `16cbf739` is the one that does it.

Scripts:

- public: `scripts/remote_alpha_upgrade_es.sh`, which runs the Python core
  with `python3 -I -B`
- internal: `scripts/internal/remote_alpha_upgrade_es.py`
- config check: `scripts/internal/esconfigcheck`, a Go program that only
  calls ES's own `config.Load` on a file and reports its answer, so the
  upgrade accepts exactly the configs the new ES accepts. Tests keep it to
  that one call.
- reused: the `nomad_tls` functions of `scripts/70_linux_setup.sh`, which
  issue and check Nomad's TLS material on every supported host,
  `scripts/nomad_acl_setup.sh` and `scripts/internal/nomad_tls_identity.py`,
  all from the same checkout.

Operator interface:

- `scripts/remote_alpha_upgrade_es.sh build --out <dir> --commit <sha>`,
  unprivileged, from a clone whose `HEAD` is `<sha>` and whose tracked files
  are the commit's. It requires Go `go1.26.12` (`/usr/local/go/bin/go` by
  default; `--go` names another) and an output folder outside the clone. It
  builds `es`, `es-runtime-support` and `esconfigcheck` with `go build
  -trimpath -buildvcs=true`, checks that each binary's build info names
  `<sha>`, its package, `go1.26.12` and `vcs.modified=false` and carries
  exactly the build's settings, and writes them, mode `0755`, and
  `provenance.json` with their SHA-256 into the new folder. The build is
  the service upgrade's hermetic build (section "Remote Service Upgrade"), by the
  same rules and the same code (the ES binary deployment's build carries it
  too, and a test holds the three copies together): go and git
  work only in a new build root of their own, with a new clone of the
  commit, new Go folders and an empty `HOME`, modules come only as the
  commit's `go.sum` pins them, and `build` judges what still comes from
  outside the root (the go program, `GOROOT`, `/usr/bin`, `/bin`, `git`, the
  temporary folder, the checkout's `.git` and the payload folder's place)
  before go builds.
- `sudo scripts/remote_alpha_upgrade_es.sh check --payload <dir> --commit <sha>`
  reads only. It prints a JSON report (schema
  `execution-substrate.remote-alpha.es-upgrade-summary.v2`) with the host's
  shape, each part's state and every change apply would make, and exits 1
  with nothing changed when there is a blocker.
- `sudo scripts/remote_alpha_upgrade_es.sh apply --payload <dir> --commit <sha>`
  runs the same checks, then the steps below.
- `sudo scripts/remote_alpha_upgrade_es.sh rollback --backup-dir <dir>`
  puts a backup back.
- `sudo scripts/remote_alpha_upgrade_es.sh drop-retired-profile` takes the
  retired runtime profile `control-plane-normal-shell/v1` out of the
  installed `es.json` ("The retired runtime profile" below). With
  `--dry-run` it only prints what it would take out.
- `sudo scripts/remote_alpha_upgrade_es.sh narrow-config --from <file>` puts a
  changed copy of `es.json` in place of the installed one, and only if all it
  does is take something out ("Narrowing es.json for an older ES" below).
  With `--dry-run` it only compares.
- `sudo scripts/remote_alpha_upgrade_es.sh put-back-state --from <folder>
  --trust-floor <n>` puts a copy of ES's installation database in place of the
  one in use, after the installed ES applied the restore rule to it ("Putting a
  copy of the installation database back" below).

Hand the clone and the payload to root before `check` (`chown -R root:root`)
so that no other account can change them between the check and the run;
`check` refuses a payload that is not root's. Run
`apply` under `systemd-run` so that a dropped SSH session does not stop it;
its output then goes to the journal, and its summary to the backup folder.

`check` and `apply` first read the host's shape from four parts, each on its
own:

| Part | `locked-http` | `https` |
| --- | --- | --- |
| `/etc/nomad.d/nomad.hcl` | the box's file after the lock and the host-network repair of 2026-11-24 (SHA-256 `ea333055…5163`, 1126 bytes) | that file with the `tls` block of `scripts/70_linux_setup.sh` appended |
| `/etc/nomad.d/tls` | absent | `root:root 0755`, holding exactly `ca.pem`, `server.pem` and `server-key.pem`, which pass the setup's `nomad_tls_material_ok` |
| `/etc/execution-substrate/es.json` | the box build's 49 key paths, of which the five of the retired runtime profile may be gone, and the four that ES PR #54's upgrade added (`nomad.token_file` `/etc/execution-substrate/nomad-acl/es-token`, `execution.retained_result_auth` `{store_id: remote-alpha, key_id: k1, key_file: /etc/execution-substrate/retained-result-auth/es.key}`), with `nomad.base_url` `http://127.0.0.1:4646` | the same without the five of the retired runtime profile and with today's workload grants, with `nomad.base_url` `https://127.0.0.1:4646` and `nomad.server_name` `server.global.nomad`, `nomad.root_ca_file` `/etc/nomad.d/tls/ca.pem` and `nomad.server_spki_sha256` the SHA-256 of the public key of the certificate on disk |
| `es` and `es-runtime-support` | clean builds of `16cbf739` by their own Go build info | the verified payload's builds of `<commit>` |

On `locked-http`, `check` reports what `apply` will change. On `https` for
the named commit there is nothing to do: `check` and `apply` verify the host
in place (Nomad names a leader over HTTPS, `nomad_tls_identity.py check`
passes with the installed `es.json`, Nomad answers an anonymous job list
with 403, and it answers a request without a token for its `anonymous` ACL
policy with 404, as ES's own check before each submit requires), write no
backup, touch no service, and exit 0 with the result `nothing to do`. The job
list asks only about the namespace `default`, so only the policy request
shows an anonymous policy that opens ES's namespace. These requests only
read: `nomad_acl_setup.sh check` is not run here, because it creates and
deletes short-lived probe tokens. Anything else is refused, and the refusal names the state
of every part: the pre-lock `nomad.hcl` (SHA-256 `5d5e106c…96b8`, ES PR
#54's upgrade has not run), a file of unknown content, or parts that
disagree, such as TLS material left by an `apply` that was cut off before
its rollback. That includes the box after this upgrade once a later commit
is named: Nomad and `es.json` are `https`, but `es` and `es-runtime-support`
are builds of the commit installed before, so `check` and `apply` refuse it
and stop and change nothing. A later ES reaches the box through the ES
binary deployment ("Remote ES Binary Deployment Surface").

`check` refuses when:

- it does not run as root, or the payload folder, `provenance.json` or a
  payload file is not `root:root` or is writable by group or others, the
  provenance names another commit, another Go or a modified checkout, or a
  file does not match the SHA-256 it records
- `es` or `es-runtime-support` does not name, in its own Go build info (the
  `.go.buildinfo` section that `go version -m` reads, read here without
  running anything), a clean `go1.26.12` build of its package
  (`execution-substrate/cmd/es` or `execution-substrate/cmd/es-runtime-support`)
  at the commit (`vcs.revision=<commit>`, `vcs.modified=false`), or does not
  carry exactly the build settings `build` writes, each once: the service
  upgrade's list (section "Remote Service Upgrade"), checked by the same code. A
  test keeps that reader in agreement with `go version -m`. `apply` repeats the check and installs copies with the
  same SHA-256. `esconfigcheck` is bound by its owner and SHA-256 only, since the
  upgrade runs it and does not install it
- the named commit is `16cbf739`, or the host has no shape it knows
- one of `ars`, `ags`, `egs`, `es`, `vault`, `spire-server`, `spire-agent`,
  `nomad` and `docker` is not active, or `es.service` does not run
  `/usr/local/lib/execution-substrate/bin/es -config /etc/execution-substrate/es.json`
  as `es`
- ES's `/health` and AGS's `/health` do not both answer as ready (HTTP 200
  with `"status": "healthy"` and `"ready": true`; ES and AGS answer `/health`
  with 200 also while they are not ready, so a 200 alone is not enough), or
  ES's `/v1/executions:contract` does not answer 200, at the addresses their
  configs name and with the operator certificate of
  `/etc/execution-substrate/healthcheck.env` (healthcheck runbook step 4)
- `es.json` is not `root:es 0640`, `nomad.hcl` is not `root:root 0640`,
  `/etc/nomad.d` holds another `.hcl` or `.json` file that Nomad would load,
  or `/etc/nomad.d`, `/opt/nomad` (0755) and `/opt/nomad/data` (0700) are not
  `root:root` folders with those modes (audit INF-16)
- on `locked-http`: the new ES's `config.Load` refuses the migrated
  `es.json` (with a stand-in pin, since the key does not exist yet); a token
  file under `/etc/execution-substrate/nomad-acl` is not as provision left it
  (`management-token` root 0600, `es-token` `es` 0400, `observer-token` root
  0400); the retained-result key is missing or breaks ES's rules for it;
  `openssl` or the setup's `nomad_tls` functions are missing; Nomad names no
  leader at `http://127.0.0.1:4646`; or a container of a Nomad allocation is
  running (`docker ps --filter label=com.hashicorp.nomad.alloc_id`, which
  needs no Nomad token)
- on `https`: one of the in-place checks above fails

`apply`, after a clean check of a `locked-http` host:

1. backs up `es.json`, both ES binaries and `nomad.hcl` (bytes, owner, mode
   and SHA-256) into a new folder
   `/var/backups/execution-substrate-es-upgrade/<UTC time>-<commit>` (root,
   0700), records there that it creates `/etc/nomad.d/tls`
   (`created.json`), and copies the verified payload into it
2. stops ES
3. issues Nomad's TLS material into `/etc/nomad.d/tls` with the setup's
   `nomad_tls_issue`: a P-256 CA whose key is deleted once it has signed, and
   a server certificate for `server.global.nomad`, `localhost`, `127.0.0.1`
   and `::1`, valid 825 days, all root's, the key 0600. It requires
   `nomad_tls_material_ok` and reads the server key's SHA-256, the pin.
4. checks `nomad.hcl` with the `tls` block appended with
   `nomad config validate`, refusing its warnings about TLS files it cannot
   read or a config without TLS (it exits 0 with both), stops Nomad, writes
   the new `nomad.hcl` (`root:root 0640`), starts Nomad and waits up to 90
   seconds for a named leader over HTTPS (`curl --proto =https --tlsv1.3
   --cacert /etc/nomad.d/tls/ca.pem --capath /dev/null`). A test keeps the
   `tls` block equal to the setup script's.
5. runs `scripts/nomad_acl_setup.sh` against `https://127.0.0.1:4646` with
   `NOMAD_CACERT=/etc/nomad.d/tls/ca.pem`, `ES_USER=es`, `NOMAD_USER=root`
   and `OBSERVER_USER=root`: `provision` keeps the working token files and
   writes the policies again, so the observer policy gains `list-jobs`, and
   ends with its `check`; then `placement` with `ES_CONFIG` the box's
   `es.json`, `NOMAD_STARTED_AT` the time just before the Nomad start and
   `NOMAD_PLACEMENT_WAIT_SECONDS=120`: within 120 seconds the restarted node
   must have a host-mode network, and plans of both ES job shapes (Docker,
   `network_mode` `none` and `bridge`) made with ES's token must place.
   Every other check passes on a Nomad that can place nothing. Pass the same
   `ES_USER` and `OBSERVER_USER` to a later `check`, `rotate` or
   `placement`.
6. writes `es.json` with `nomad.base_url` `https://127.0.0.1:4646` and
   `nomad.server_name`, `nomad.root_ca_file` and `nomad.server_spki_sha256`
   added after it, today's workload grants
   (`.docs/system_overview/configuration.md`, `admission_policy`) added and
   the retired runtime profile taken out, and nothing else changed, after the
   new ES's `config.Load` accepts it; requires the retained-result key and ES's token
   file to be ES's own; then installs `es` and `es-runtime-support`
   (`root:root 0755`). Every file is replaced by one rename.
7. starts ES and verifies: within 60 seconds ES is active, ES's and AGS's
   `/health` answer as ready and ES's contract answers 200,
   `nomad_tls_identity.py check` (ES's own checks: TLS
   1.3, the CA, the server name, the pin, and at least 14 days of validity)
   passes with the installed `es.json`, Nomad answers an anonymous job list
   over HTTPS with 403 and a request without a token for its `anonymous`
   ACL policy with 404, and `nomad_acl_setup.sh check` passes. The summary
   goes to `summary.json` in the backup folder.

Every command runs in a process group of its own. When a command times out
or a signal interrupts it, its whole group is ended and drained before
anything else happens, so no child of it keeps changing the host. If any step
after the backup fails, or `apply` gets `SIGTERM`, `SIGHUP` or `SIGINT`, it
ignores further signals and rolls back: it verifies the whole backup (every
copy's SHA-256, and that `created.json` names only `/etc/nomad.d/tls`)
before it touches a service, stops ES and Nomad and confirms that both are
stopped (if either will not stop, nothing is put back and the result is
`rollback_failed`), puts every backed-up file back with its owner and mode,
and removes every path `apply` created. Every file and every created path
is tried: after verifying the backup, a file that cannot be put back or
does not match its backup afterwards in bytes, mode, owner or group, or a
created path that cannot be removed, is recorded with its path and error
and the restore goes on with the next one. The result names the paths put
back in `restored` (with `changed`), absent at the backup in
`absent_at_backup`, removed in `removed`, and failed in `failed`, each with
its error; a result with any failed path is a failed restore. An incomplete restore starts
nothing: Nomad and ES stay stopped, because old and new files side by side
must not run. A reboot of the host starts both again, so finish the restore
before one. Only a restore with every file back and every created path
removed starts Nomad and ES, and requires Nomad to name a leader within 90
seconds at the address the restored `nomad.hcl` serves (plain HTTP after a
full restore), because ES's `/health` does not ask Nomad. It then waits up to
60 seconds until ES and AGS answer as ready, and looks at the host once more.
That last look, which the report shows, decides: `rolled_back` needs every
service active, ES's and AGS's `/health` ready, ES's contract at 200 and a
Nomad that still names a leader (`nomad_leader` is in the report only when it
names none). Otherwise the result is `rolled_back_unhealthy`, and
`after_rollback_problem` says why, also when the state cannot be read, for
example because `systemctl` does not answer for every service, or the wait
could not ask at all (`error` in `after_rollback`). A restore that fails is
`rollback_failed`, with the failure. A `rollback_failed` always records
`after_rollback`: the state of the services, the health answers and a Nomad
without a leader, read once without waiting, in every case (a service that does not stop, a file
that cannot be put back, a service that does not start, a Nomad without a
leader); what the restore put back and removed before the failure is in
the rollback result too. If reading part of the state for `after_rollback`
fails, `rollback_failure` keeps the first error and `after_rollback` records
what could be read under its name, with an `error` that names what could not
be read and why. `apply` prints its report before it writes `summary.json`:
when the summary cannot be written, for example on a disk that turned
read-only, the last line says so, the printed report is the only copy, and
`apply` exits 1, also after an upgrade whose result is `applied`. A good
`apply` ends with the same last look, in `after`: when it isn't good, the
upgrade stays in place, the result is `applied_unhealthy`, `after_problem`
says why, and `apply` names the reason and exits 1.
`rollback` does the same from a backup folder, ignoring `SIGHUP`, and exits
1 on any of those failures. `rollback` and `restore`, run by hand, print
their JSON result even when the restore fails, then fail with the error
line and exit 1; the error line names the files that are not back, at most
five of them and then the number of the others. Before it stops anything,
`rollback` (and `restore`) refuses a backup whose `es.json` would not bind a
namespace to a CA that ES's client CA file holds, or the user CA to `user`,
or that would put back a `user/` allowlist entry `es.json` no longer lists;
no backup may hold the client CA file, so the user identity helper's binding and its CA
must not come apart. `apply`, `rollback`, `restore` and
`drop-retired-profile` hold the helper's lock throughout ("ES upgrade rollback interaction" in the user identity
section). It refuses a backup of ES PR #54's upgrade
(schema v1), which the script at `16cbf739` restores. Output that can no
longer be written never stops either one: a terminal that hangs up sends
`SIGHUP`, so `apply` rolls back, while a closed output pipe alone does not,
so `apply` goes on with its output sent to `/dev/null`; the summary records
`output_lost` either way. Under `systemd-run`, give the unit
`KillMode=mixed` and a long `TimeoutStopSec`, so that stopping the unit
signals `apply` alone and leaves it time to roll back. Neither changes the
key, the token files or Nomad's ACL policies back: the policies stay as
`provision` last wrote them, and the observer's `list-jobs` is a read.
So after a rollback, `nomad_acl_setup.sh check` from the checkout of
`16cbf739` refuses the observer policy until `provision` from that checkout
writes it back; this script's `check` and `apply` accept the rolled-back host
as `locked-http`. Nothing prints a key or a token. A rollback, or any
redeploy, to an ES build from before the run submitter rule
(`.docs/execution_lifecycle/contracts.md` section 4, run submitter) undoes
that rule until ES is upgraded again: the older ES answers every run to
every allowed caller, and a result retained under `result.commit.v2` or
`result.commit.v3` answers `result_unavailable` on it. After the upgrade, a
run the older ES submitted answers `execution_not_found` to every caller, its
submitter included, and a result the older ES retained is never served through ES
(`result_unavailable` while Nomad holds a job that names the caller as its
submitter, `execution_not_found` otherwise); the operator can still read
both on the host. An ES that has this rule but does not know
`result.commit.v3` cannot read a result retained under that record.

A rollback to an ES that gives its runs a login for Vault (`es.json` has
`workload_vault_auth`) brings back that login's settings and not the Vault it
was for. Where `scripts/vault_setup.sh` has set up the services' own Vault
since ([secret store](secret_store.md), section 7), a run of that ES that reads
a secret from Vault fails, while the ES answers as ready. The runbook
[Secret Store Setup](../../.runbooks/system/Governed%20Execution%20ES%20Secret%20Store%20Setup.md),
"Rolling ES back", says how to find out before a rollback and what the ways out
are.

### The retired runtime profile

A box that an earlier upgrade moved to HTTPS still has the retired profile
in its `es.json`: the block
`execution.runtime_profiles.control_plane_normal_shell`, and a workload grant
for the profile where someone wrote one. Current ES refuses such a file, so
`drop-retired-profile` has to run before the ES binary deployment brings a
current ES; the deployment's config check stops it otherwise.

`drop-retired-profile` takes out that block, also when it is disabled, and
every grant whose `runtime_profile` is `control-plane-normal-shell/v1`. It
leaves the config of any other profile alone, and takes out the key
`execution.runtime_profiles` when no other profile is in it. It adds nothing: the
box's ES already enforces grants, so a grant that is not in the file is a
network that the caller does not have. It keeps every other key, value and
grant, the key order, and the file's owner, group and mode. It does not take
the caller `service/control-plane` out of an allowlist, nor a grant that
names that caller for another profile: the owner does both by hand.

It holds the user identity helper's lock from its first read to its last
write, copies `es.json` into a new folder
`/var/backups/execution-substrate-es-upgrade/<UTC time>-drop-retired-profile`
(root, 0700), replaces `es.json` in one rename, and prints what it took out
and the folder. When there is nothing to take out it writes nothing and prints
no folder. It refuses an `es.json` that is a link, that is not JSON, or that
Go could read otherwise than it does. It restarts nothing. An ES from before
the profile was retired accepts the file too, so restart ES on it before the
deployment to see that. `restore --backup-dir <dir>` puts the old file back,
which only such an older ES accepts; `rollback` refuses that folder, because
it does not hold what `apply` backs up.

`migrate-config`, the step of `apply` that writes the grants, changes nothing
in an `es.json` that already reaches Nomad over HTTPS: it refuses one that
still has the retired profile or has no workload grants.

### Narrowing es.json for an older ES

When the ES binary deployment ("Remote ES Binary Deployment Surface") is taken
back, the older ES can refuse the `es.json` that the newer one ran with.
An `es.json` from before the deployment is no way out: it gives back every
caller and grant that was taken out since, and it lacks every limit that was
added since. So the operator takes what the older ES refuses out of a copy of
the current `es.json`, and `narrow-config --from <the copy>` puts that copy in
place after it has compared the two.

The copy may lack these, and may differ in nothing else:

- a caller, an entry of `authorization.allowed_spiffe_path_prefixes`;
- a workload grant or an egress lane, an entry of
  `admission_policy.workload_grants.rules` or `.egress_lanes`;
- the agent runtime profile, the whole of `execution.runtime_profiles.agent`.

Without one of them a caller or a run gets less. The order of the entries
doesn't count. Every other difference is refused and named, and then nothing is
changed: an entry that the current `es.json` does not have exactly so, or not
as often, a setting that is left out, added or changed, and one that
`narrow-config` does not know. So it never lifts the limit on a client CA
(`security.namespace_issuers`) or an entry of the deny list, and never gives
runs an identity. When the older ES needs such a change, keep the newer ES.

It compares with the installed file at the moment it runs, so what the owner
limited a minute ago counts. It can't see a change that was made in the
installed file itself, so change only the copy; it refuses a `--from` that is
the installed file. Nor does it know what the older ES's program allows, or
what a newer ES limits outside `es.json`.

It holds the user identity helper's lock from its first read to its last
write. It keeps what it took out in `taken-out.json`, in a new folder
`/var/backups/execution-substrate-es-upgrade/<UTC time>-narrow-config` (root,
0700), and no copy of the older `es.json`. Then it replaces `es.json` in one
rename, with the owner, group and mode that it had, and prints what it took
out and the folder. When the two files say the same it writes nothing and
prints no folder. It refuses a file that is a link, that is not JSON, or that
Go could read otherwise than it does. It restarts nothing. What it took out
stays out, also when the newer ES stays or comes back: giving it back is a new
decision of the owner.

### Putting a copy of the installation database back

An older ES can refuse the format of the installation database, and then needs
the copy of the `state.dir` folder from before the deployment. A copy has the
trust floor of its day, and ES can't see that it runs on one: started on the
copy as it is, it would accept trust that ES had already left behind. So
`put-back-state --from <the copy> --trust-floor <n>` runs the restore rule
(`.docs/system_overview/configuration.md`, ES, "state") before the copy gets
the name that `es.json` knows. `<n>` is the highest
`publication.update_revision` that EGS ever had on this host, from the record
kept off it.

It copies the database to a new folder beside `state.dir` and runs
`es state restore` of the installed ES on that, as ES's user. So first install
the ES that is to run on it. The trust floor of the database in use it reads
from a copy too, also as ES's user: that user can write the files beside a
database, and SQLite does what they say, so root only copies them. Only when
the restore step succeeds does it rename the folder in use to
`<state.dir>.replaced-<UTC time>`, which keeps its record of admission
decisions and its run records, and the new one to `state.dir`. It changes
neither the copy nor `es.json`. It prints the kept folder and what ES said: set
`publication.update_revision` in the current `egs.json` above the trust floor in
it, and restart EGS before you start ES. It starts and restarts nothing. To go
back to the newer ES, install that one and run it again with `--from` the kept
folder.

It refuses, and puts nothing in place:

- when `es.service` runs, at the start or at the exchange;
- when `<n>` is below the trust floor of the database in use, or below
  `publication.update_revision` in `egs.json`, or when it can't read one of
  them. It can't see a higher revision that only the record off the host knows;
- when a folder above `state.dir` is a link, belongs to anyone but root, or can
  be written by others and has no sticky bit: root works there;
- when the copy is a link, also one written with a slash at its end, or is the
  folder in use;
- when a file of either database is a link, or belongs to another account than
  the folder it is in, unless that folder is root's;
- when `es state restore` fails; the refusal gives ES's own words.

It needs room beside `state.dir` for a copy of each of the two databases. A run
that is cut off, or that can't remove everything at its end, can leave a folder
`<state.dir>.putting-back-<random>`, which nothing uses: remove it.
When the host stops between the two renames, `state.dir` is missing and ES does
not start: give the kept folder its name again, and run the command again. It
holds the user identity helper's lock as `narrow-config` does.

### Tests

The tests (`scripts/remote_alpha_upgrade_es_test.go`,
`scripts/remote_alpha_upgrade_es_host_test.go`,
`scripts/remote_alpha_upgrade_es_drop_retired_profile_test.go`,
`scripts/remote_alpha_upgrade_es_rollback_report_test.go`,
`scripts/remote_alpha_upgrade_es_restore_outcome_test.go`,
`scripts/remote_alpha_upgrade_es_signal_start_test.go` and
`scripts/remote_alpha_upgrade_es_config_check_test.go`) run `check`,
`apply`, the in-place check of a migrated host, the automatic rollback, an
interrupted apply and `rollback` on a host-shaped folder with fake
`systemctl`, `curl`, `nomad`, `docker`, ACL setup and identity check, and the
real `nomad_tls_issue`: hosts of every refused shape, each named part by
part; payload binaries whose Go build info names another commit, another Go
or a modified build; payload files of another owner or group; a validation
warning about unreadable TLS files; failures at each step after the backup;
damaged backups; an `apply` whose terminal hangs up and one whose output
pipe closes; every-file and every-created-path restore attempts, failed
paths in the result and error line, the whole `after_rollback` state on each
`rollback_failed` case, and the rollback output kept as before; and `build`
with a fake Go against a dirty checkout and build info that names another
commit or a modified build. They run
`drop-retired-profile` on an `es.json` with and without grants of its own and
hold the whole file to the old one without the profile, ES's own
`config.Load` to the result, the file's owner and mode, the backup, the lock
and each refusal.
`scripts/remote_alpha_upgrade_es_narrow_config_test.go` runs `narrow-config` on
each thing that may go, on an `es.json` from before the owner limited
something, and on every setting that ES's `config.Config` has, left out,
changed and added one at a time.
`scripts/remote_alpha_upgrade_es_put_back_state_test.go` runs `put-back-state`
with the ES of this tree on databases that it made, also on one that a crash left
in the middle of a write, and on each refusal; the change to ES's user is a
stand-in there. One test, which CI runs as root, changes to another account and
lets that account's folder hold a journal that names `es.json`, a link to it, a
second name of it and a damaged write-ahead log: `es.json` stays as it is. Its ES
is a stand-in.
`TestRemoteAlphaUpgradeESMovesARealNomadToHTTPS` runs `check`, `apply`, the
in-place check and `rollback` against a real Nomad agent started on the
box's own `nomad.hcl` (with a data folder, free ports and the TLS paths under
the test folder added by `-config` overrides), set up the way ES PR #54's
upgrade left the box: ACLs bootstrapped over plain HTTP, the token files in
a root-owned folder, and the observer policy without `list-jobs`. `apply`
runs the real `scripts/nomad_acl_setup.sh` through `sudo` as root, and the
real `nomad_tls_identity.py`, so no stand-in can hide a broken step; the
test then proves that Nomad answers only over HTTPS and that the observer
token, kept, now lists ES's jobs. CI runs it with Nomad 2.1.1 and
passwordless `sudo`.

## Remote Signing Key Rotation

`Bounded slice rule`: moves the Remote Alpha box's AGS and EGS to their
newest signing keys in the secret store, points EGS and ES at them, and
retires ARS's index, in one step with a backup. Each host signs with its own
keys (`.docs/system_overview/configuration.md`, "Signing keys"). The rotation
changes only `ags.json`, `egs.json`, `es.json` and
ARS's index file; it does not change a binary, a unit file, TLS material,
`ars.json`, a key in the store, or a blob ARS stores.

The new keys come first. This command makes the next key of AGS and of EGS
inside the store (`.docs/system_overview/secret_store.md`), where both then
wait, unused, for the rotation:

```bash
sudo scripts/vault_setup.sh configure --new-signing-key ags --new-signing-key egs
```

A host set up before the secret store has its keys in `ags.json` and
`egs.json` themselves (`signer.private_key_hex`). The rotation moves such a
host to the store: it takes the keys that `configure` made there, and adds
`secret_store` to both configs. AGS and EGS that sign this way refuse the old
configs, and older ones refuse the new configs. ES takes the configs as
before, but a new ES accepts nothing that AGS and EGS sign the old way
(`.docs/system_overview/contracts.md`, section 3), and an older ES nothing
that they sign the new way. So the new
binaries of the three services have to be in place, without a restart, before
`apply`, which restarts all of them. When that `apply` rolls back, it ends
`rolled_back_unhealthy`, because the new binaries refuse the configs that it
puts back: put the old binaries back and restart the services. The same helps
when one of the three was restarted on its new binary before `apply`: AGS and
EGS do not start with the old configs, nor ES with a trust model signed the
old way, and `check` refuses a host where one of them does not run. Then put
the new binaries in place again, without a restart.

After a lost or stolen unseal key, `scripts/vault_setup.sh init` makes a new
store with new keys. AGS and EGS then name keys that it does not have. They
cannot sign, and once they are restarted, they do not start, and neither does
ES. For such a host `check` and `apply` have the option `--new-store`: they
then take a key in use that is not among the keys of the store, and services
that do not run or do not answer as ready. All else is as without it. ES no
longer accepts what the earlier keys sign, also when somebody has a copy of
them. A rollback puts back configs that work only with the earlier store, and
`check` says so. When neither service signs with a key of another store,
`--new-store` is refused.

Scripts:

- public: `scripts/remote_alpha_rotate_signing_keys.sh`, which checks the
  clone and then runs the Python core with `python3 -I -B`
- internal: `scripts/internal/remote_alpha_rotate_signing_keys.py`

Operator interface, all as root from a clone root owns. The wrapper checks
the clone on its own, for every command, before any of the clone's code
runs, since a check inside the code it guards is gone once someone replaces
that code. It refuses a start path with `..`; it finds its own physical
path from the kernel's working folder with every symbolic link resolved
(never from an inherited `PWD` or `CDPATH`) and refuses a start path that
is not that path, such as a symbolic link to the wrapper or a path through
one; and it refuses unless no account but root (for a run by another user,
root and that user) can change the code: every folder from `/` down to
`scripts/` must belong to one of them and be writable by neither its group
nor others unless it has the sticky bit, and `scripts/`,
`scripts/internal/`, the wrapper and the helper must belong to one of them,
be no symbolic link and be writable by neither group nor others, and the
two folders must be folders and the two files regular files (Python runs a
folder that holds `__main__.py`). Only then
does it run the helper by that physical path. The helper checks the whole
`scripts` folder again, as a second line for a start without the wrapper.
These checks are the ES upgrade wrapper's word for word (ES PR #63), and a
test holds the two together once that wrapper carries them:

- `sudo scripts/remote_alpha_rotate_signing_keys.sh check [--new-store]` reads only. It
  prints a JSON report (schema
  `execution-substrate.remote-alpha.signing-key-rotation.v1`) with each
  config's SHA-256, owner and mode, the current AGS and EGS keys and the
  ones that they would get, ARS's
  index and how many records it holds, the state of the `ars`, `egs`, `ags`
  and `es` units and their answers, every change `apply` would make, and the
  problems, and exits 1 with nothing changed when there is one.
- `sudo scripts/remote_alpha_rotate_signing_keys.sh apply [--new-store]` runs the same
  checks, then the steps below.
- `sudo scripts/remote_alpha_rotate_signing_keys.sh rollback --backup-dir <dir>`
  puts a backup back.

Run `apply` under `systemd-run`, as for the ES upgrade, so that a dropped
SSH session does not stop it, and give the unit `KillMode=mixed` and a long
`TimeoutStopSec` (`-p KillMode=mixed -p TimeoutStopSec=300`), so that
stopping the unit signals `apply` alone and leaves it time to roll back.

The configs are read strictly. The services read them with Go's
`encoding/json`, which matches a field name in any letter case and lets a
later duplicate win, so `check` refuses a config with a key that is not
ASCII, two keys that differ only in letter case, a repeated key, `NaN` or
`Infinity`, bytes that are not UTF-8, or deeper nesting than a config has:
each of those could make the services read a key the rotation does not see.
It also refuses a string with a `\u` escape of half a UTF-16 surrogate pair,
which Go reads as U+FFFD, and a number written with a fraction or an
exponent that is too large for a 64-bit float: the rotation could not write
either back as the services read it, so `check` refuses what `apply` could
not do.

`check` and `apply` refuse a host where:

- a folder from `/` down to `/etc/execution-substrate` is not root's, is
  writable by its group or others, or is a link; `ags.json`, `egs.json` or
  `es.json` is not a regular file `root:<service> 0640` with one link, or
  `ars.json` is not `root:ars 0640`; or `healthcheck.env` is not a regular
  file root owns with one link that neither its group nor others can write;
- a unit (`ars`, `egs`, `ags`, `es`) does not have exactly one `ExecStart`,
  whose program (systemd's `path=` in `systemctl show`, what it runs) is
  `/usr/local/lib/execution-substrate/bin/<unit>` and whose arguments are
  that binary and `-config /etc/execution-substrate/<unit>.json` (with
  systemd's `@` prefix the first argument is only the name the program is
  given);
- a unit's main process (systemd's `MainPID`) does not see, at its config's
  path and, for ARS, at the index's path, the very file the host has there
  (the same device and inode), read through `/proc/<pid>/root` one name at a
  time without following a symbolic link, or the unit has no main process.
  The `ExecStart` rule pins the command line only: a unit's own root folder
  or mounts (`RootDirectory=`, `RootImage=`, `BindPaths=`,
  `TemporaryFileSystem=` and the like) can show its service another file
  under the same name, and that service would keep the retired key while
  the rotation said `rotated`. Mounts that show the same file, as
  `ProtectSystem=` or `ReadOnlyPaths=` make, pass. With `--new-store` this is
  asked only of the units that run;
- AGS's or EGS's `signer` is not exactly an Ed25519 key with its four
  fields, or AGS and EGS share a key;
- `/etc/execution-substrate/secret-store/ags.json` or `egs.json`, where
  `configure` writes the way to the store and the service's signing keys, is
  not such a file of root's that nobody else can write, or names a key that is
  not finished;
- AGS or EGS would get a key that an earlier rotation replaced. The `es.json`
  in the backup of each rotation shows it: it names the keys that AGS and EGS
  had until then. That can be so after a way back to an earlier store, or with
  an old copy of that service's file in
  `/etc/execution-substrate/secret-store/`, and `check` names the command that
  makes another key;
- the `es.json` in a backup is missing, or is not the copy that the
  `manifest.json` there describes, so that nobody can tell which keys that
  rotation replaced;
- the last record in a backup does not say how its rotation or rollback ended;
- AGS or EGS signs with a key that is not in that file, and `--new-store` is
  not given;
- AGS or EGS signs with a key that is in that file, and the file has another
  name for it or another `secret_store` than the service's config, or it is the
  last key there: there is no newer key to move to, and `check` names the
  command that makes one. After a rotation `check` says so for both services;
- EGS revokes the key ID that AGS would get;
- ES's `verification` does not have exactly its four entries,
  `verification.trust_model` is not exactly EGS's algorithm, key ID and
  public key, or `provenance`, `derivation_attestation` or
  `workload_identity_binding` is not exactly AGS's;
- EGS's `runtime_trust.signer_policy` has a field other than
  `allowed_signers` and `revoked_signers`, does not allow AGS's key ID, or
  EGS has no positive `publication.update_revision` or one above
  9007199254740989, which leaves no two higher values EGS signs for the
  rotation and a rollback of it;
- a rule of ES's `admission_policy.workload_grants` names a
  `signer_key_id` other than AGS's key ID;
- ARS's index (`storage.index_file` of `ars.json`) is not a regular file
  with one link that root or ARS's account owns and neither its group nor
  others can write, in a folder root or ARS's account owns under folders
  root owns, none writable by its group or others, or it is not one JSON
  object of records, as ARS writes it;
- a rotation or a rollback did not finish: a backup folder has neither
  `summary.json` nor `rollback.json`, a backup folder is still being built,
  a rollback started in a backup folder and recorded no end, the last result
  recorded in a backup folder is `rollback_failed`, or a temporary file of
  the rotation is left next to a config or the index (see below);
- without `--new-store`, the four units are not active, ARS and EGS do not accept connections on
  the address their configs name, or, with the operator certificate of
  `/etc/execution-substrate/healthcheck.env`, ES's `/health` and AGS's
  `/health` do not both answer as ready (HTTP 200 with `"status":
  "healthy"` and `"ready": true`; ES and AGS answer `/health` with 200 also
  while they are not ready) or ES's `/v1/executions:contract` does not
  answer 200.

The index must be readable as ARS writes it because the rotation reads its
records again after the restarts (step 8).

`apply` then:

1. takes, for AGS and for EGS, the last key of that file. The key ID is the
   role, a hyphen, and the first 16 hex digits of the SHA-256 of the public
   key. The rotation never sees a private key;
2. copies the three configs, as `check` read them, into a new folder
   `/var/backups/execution-substrate-signing-keys/<UTC time>-<new AGS key ID>`
   (`0700`; copies `0600`, with each one's SHA-256, owner and mode and the
   SHA-256 of the config that will replace it in `manifest.json`). The folder
   is built under a `.incomplete-` name and gets its final name only once
   every copy is on disk and each config still holds what `check` read;
3. writes each config in one rename with its owner and mode kept, after
   checking once more that it still holds what `check` read, and checks the
   bytes: AGS's and EGS's new `signer`; in EGS's signer policy the new AGS
   key ID in place of the old one, the old one added to `revoked_signers`,
   and `publication.update_revision` one higher; ES's four `verification`
   entries; and the new AGS key ID in every workload grant rule. Nothing else
   in the configs changes;
4. stops `es`, `ags` and `ars`, and checks that `ars` is stopped;
5. copies ARS's index into the backup (`ars-index.json`, with
   `ars-index.manifest.json`) and replaces the index with an empty one in
   one rename, keeping its owner and mode. Every record in it is sealed with
   the AGS key being retired, so ES would refuse each of them, and ARS keeps
   one record per artifact digest (`.docs/system_overview/contracts.md`,
   section 6): an artifact published before the rotation can be published
   again only into an index without its old record. The blobs stay where
   they are;
6. restarts `ars` and waits for it to accept connections, restarts `egs`
   and waits for it the same way, then restarts `ags` and `es`. A
   `systemctl reset-failed` before each lets systemd start a unit that failed
   too often before. Each is a
   restart, not a start: a start does nothing to a unit that something else
   started after step 4, and such a process may have read its files before
   they were written; ARS would then keep the retired records in memory and
   write them back. ES fetches EGS's
   trust policy and verifies it with `verification.trust_model` before it
   listens (`es/app/app.go`, `Start`), so ES answering shows that ES and the
   new EGS key agree. AGS and EGS listen only once the store has signed with
   the key that their config names;
7. waits up to 60 seconds for the four units to be active, ARS and EGS to
   accept connections, ES's and AGS's `/health` to answer as ready and ES's
   contract to answer 200, and then
   compares the files each restarted unit's main process sees with the
   host's again, as `check` does, and requires each config to still hold the
   bytes step 3 wrote (a command a unit runs when it starts could have
   changed it); either failing fails `apply`, which rolls back;
8. reads ARS's index once more. ARS holds its index in memory and writes the
   whole of it on every registration, so an ARS that something else started
   after step 4, and that took a registration before step 6 stopped it, has
   written the records it read back to disk. A record of the retired index
   found unchanged in the index fails `apply`, which rolls back; a record of
   the same artifact published again since differs from the retired one.
   `apply` then prints the report and writes it as `summary.json` (`0600`)
   into the backup folder.

Each file the rotation replaces is written as a new file next to it, named
`.<name>.signing-key-rotation.<random>`, created exclusively without
following a link, synced, and renamed over the old one.

From the backup on, any failure puts the backup back: the configs it wrote,
and the index once it was moved. `SIGTERM`, `SIGHUP`, `SIGINT` and `SIGQUIT`
are recorded while `apply` runs and turn into the same rollback at its next
step; the rollback itself does not stop for them. The rollback tries every
step even when one fails: it stops `es`, `ags` and `ars`, removes the
rotation's temporary files, puts the files back, restarts the services in
the order of step 6, waits for them as in step 7, compares the files as in
step 7 (each unit that runs must see the host's config, and ARS its index,
and each config must still hold the copy put back; a unit that does not run
is left to the health check), and reads the index again as in step 8: every
record of the copy it put back must be in it unchanged.
The result is `rotated`,
`rolled_back` (every step worked and the services answer),
`rolled_back_unhealthy` (the files are back, but a service step failed or
the services do not answer) or `rollback_failed` (a file could not be put
back, a restarted unit sees another file or a config no longer holds its
copy, or the index lacks records of the copy after the restarts; for the
index the failure names the copy and the index it replaced, which is kept), with
the failure and each step's outcome; `apply` exits 1 on any but
the first. Neither `check` nor `apply` asks the store for a signature, so
`ready` does not say that AGS and EGS can start with their new keys. While the
store is sealed, an AGS that signs through it already is not ready, so without
`--new-store` both refuse. On the move to the store and with `--new-store`
neither notices a sealed store, nor does `apply` when the store is sealed
between its look and the restarts. As long as it stays sealed, AGS and EGS then
start with neither the new nor the old configs, and `apply` ends
`rolled_back_unhealthy`. The report is printed before `summary.json` is
written, so a
summary that cannot be written is said on its own line without hiding the
result; `check` then names that backup as unfinished until the printed
report is saved there.

A `SIGKILL`, a crash or a power loss can stop `apply` where nothing can roll
back. `check` and `apply` then name the unfinished rotation, its backup
folder and any temporary file it left, and refuse to run until it is
settled. `rollback --backup-dir` of that folder puts the backup back and
removes the temporary files; of a `.incomplete-` folder, which `apply` never
got past, it removes the folder and changes nothing else. A rotation writes
only files, so a folder named like one of its temporary files is someone
else's (ARS's account owns the folder that holds the index and can make
one there): `check` names it as a folder to look into and remove by hand,
and a rollback leaves it in place, names it under `folders_left_in_place`,
and still ends `rolled_back` when everything else worked.

`apply` and `rollback` hold a lock on
`/var/backups/execution-substrate-signing-keys` for their whole run, so no
second `apply` or `rollback` runs at the same time; `apply` makes the
folder, when it is missing, once `check`'s reading finds nothing wrong, and
reads the backups again under the lock. While one holds the lock, another
is refused and `check` names it; `check` then leaves that run's backup and
temporary files alone, since they are its work in progress, and says to run
`check` again once it has ended. Removing an `.incomplete-` folder takes the
lock too, so it never removes the backup of an `apply` that is still
writing it. The lock ends with the process, also on a `SIGKILL`.

`apply` and `rollback` also hold the user identity helper's lock
(`/run/execution-substrate-remote-alpha-user-identity.lock`, section
"Remote Alpha User Caller Identities") for their whole run, from before
their first read of a config: every other tool that rewrites a service config
takes the same lock (that section, "Applying, rollback and evidence"). While
another run holds it, `apply` and `rollback` refuse before they read a
config or a backup, and change nothing; a second `apply` or `rollback` of
this rotation is refused on this lock first. An `apply` that fails after it
wrote holds the lock until its own rollback has ended. Like the helper,
they refuse a lock file that is not a regular file root owns or that gives
its group or other accounts any access. `check` does not take it.

`rollback --backup-dir <dir>` takes only a folder directly under
`/var/backups/execution-substrate-signing-keys`, `0700` and root's, with a
manifest and copies that match each other, and it puts a backup back only
while every config is still the one that backup's rotation wrote or the one
it replaced. So it refuses the backup of an earlier rotation, and a backup
whose configs were changed since, for example by an ES upgrade. It also
refuses a backup whose last result is `rolled_back` or
`rolled_back_unhealthy`: every file is back, and its index copy would drop
what ARS took since. After `rolled_back_unhealthy` the refusal says to
restart the services that do not run by hand and run `check`. It says on
standard error which keys it puts back in place of which, and puts the index
back as well; records ARS took after the rotation are then gone from the
index, and their blobs stay. Before it replaces the index, it keeps the
index it replaces in the backup folder as `ars-index.replaced-<ID>.json`
(`ars-index.replaced-apply.json` for `apply`'s own rollback), and its
report names that file, so no rollback destroys the only copy of a record.
Before it changes anything it writes
`rollback-started.json` (with an ID) into the backup folder, and when it
ends it writes its report, with the same ID, to `rollback.json`. A rollback
that a `SIGKILL` or a crash stops leaves the first without the second, and
`check` and `apply` name it and the folder whose `rollback --backup-dir`
finishes it. A rollback that ends `rollback_failed` is named the same way
until a later rollback of that folder ends otherwise, or, once the host is
settled by hand, the folder is moved out of the backup root. From then on
`check` can miss a key that its rotation replaced. For a folder
whose rotation or rollback did not finish, and for one whose last rollback
failed, `check` reads that folder's manifest and copies, and the configs, as
a rollback first does: when a config now holds neither the config the
rotation wrote nor the one it replaced (a unit wrote it when the rotation or
a rollback restarted it, or it was edited), a rollback refuses the folder,
and `check` and the refusal say to put the backup's copy of that config back
by hand first, the refusal naming the run that did not finish as `check`
does (the rotation, even when a rollback of it was stopped too, or else the
rollback), or else the rollback that failed; a folder a rollback cannot read
is named as such, with no rollback offered. After each file
it puts back, the rollback reads the file again and requires the bytes it
wrote: the backup's copy, except that `egs.json` goes back with
`publication.update_revision` two above the copy's, one above the
rotation's. ES keeps the highest revision it has seen as its trust floor
and refuses trust under a lower one (`.docs/system_overview/contracts.md`,
section 8, "Trust floor"), so the old lists go back under a revision ES has
not seen. A config that holds what a rollback wrote counts as the one the
rotation replaced.

The old keys stay in the store, so a rollback can sign with them. After
`--new-store` they are only in the earlier store.

After the rotation ES refuses evidence sealed with the old AGS key. The
rotation does not re-sign it: anyone could seal evidence with a known key,
so re-signing it would vouch for evidence that may be forged. An artifact
still needed is published again from its source through AGS, and prepares
again once it is (`ags/app/signing_key_rotation_e2e_test.go`). The report's
`ars_index_entries` counts the records this applies to.

Other copies of the configs are out of date too. An ES-upgrade backup made
before the rotation (`/var/backups/execution-substrate-es-upgrade/`) holds an
`es.json` that trusts the old keys, and a copy of `/etc/execution-substrate`
made by hand or by the recovery runbook names whatever keys it named then:
none of them is a valid rollback target after the rotation.

A backup of the rotation that moved the host to the store, and every older
one, holds private keys: its `ags.json` and `egs.json` have them. Once the
rotated host has run its smoke test, delete those two files, and treat any
copy of `/etc/execution-substrate` from that time as secret. Once they are
deleted, the folder can no longer be rolled back. `check` and `apply` go on:
of a finished rotation they need only the records (`summary.json`,
`rollback-started.json`, `rollback.json`), and `es.json` with `manifest.json`,
which hold no private key and show which keys the rotation replaced.

Keep the rest of the folder, of every rotation. Without it `check` can miss a
key that the rotation replaced. And the Revoke runbook's step 7
reads its `ars-index.json` and its
`es.json`, which hold no private key, to carry over the revocations of the
records this rotation retired. Without that `ars-index.json` and `es.json`,
a revocation of such a record lapses at the move to claims schema v2. A
backup whose `es.json` trusts the AGS key the repository's example
configurations published, as a host's first rotation left it, is the
exception: anyone could have sealed its records, so step 7 refuses it;
delete that folder whole.

Roll back only while the box runs binaries that accept the old configs, so
after the move to the store, put the old binaries back first: otherwise the
rollback ends `rolled_back_unhealthy` with the services down.

The tests (`scripts/remote_alpha_rotate_signing_keys_test.go`) run `check`,
`apply` and `rollback` on a host-shaped folder holding the example
configurations and an ARS index, with a fake `systemctl` that runs
stand-in listeners for ARS and EGS and a fake `curl`: the rotated configs,
checked against the key ID rule, and accepted by AGS's,
EGS's and ES's own `config.Load`; the retired index and its backup; the
restart order; a host with its keys in the configs moved to the store and
back, with no private key in any output; what `scripts/vault_setup.sh` with a
real Vault writes, read by the rotation; a rollback after each failing
stop, start, restart, readiness or health check, after a stop of `ars` that
reports success but leaves it running, after a config changed by hand while
`apply` runs (the change is kept), after each of the four signals, and after
a kill at each point that leaves something behind; a rollback whose service
step fails reported as `rolled_back_unhealthy` even when every service
answers; a rollback that finds ARS still running reported as
`rollback_failed` without putting the index back under it; a rollback
stopped by a kill, or ended `rollback_failed`, named by `check` until a
second rollback settles it; no second rollback of a backup whose files a
rollback already put back, healthy or not; the index a rollback replaces
kept in the backup folder; a folder named like a temporary file named by
`check` and left by a rollback that still ends `rolled_back`; signals held
by the `rollback` command; a config
changed while the backup is written, before it is named, and a file changed
after a write or a restore put it back, each caught by the read that
follows; an ARS that something else starts while `apply` or a rollback
writes the index, restarted so that the ARS that runs at the end read the
index on disk (the fake's `start` does nothing to a running unit, as
systemd's), one reported as `activating` after the stop, and one that
writes the index it read back to disk before its restart, which `apply` rolls back and a rollback ends `rollback_failed`
naming the copy and the kept index; `apply`'s own rollback that cannot put
the index or a config back, recorded as `rollback_failed` in `summary.json`
and named by `check`; a rollback that cannot keep the index it would
replace, which leaves it in place; a unit whose main process sees another
file at its config's path, a symbolic link there, no main process, or a
gone one, refused before anything changes, and a unit restarted into a root
folder of its own, whose config is written again when it starts, or with no
main process after the restarts, rolled back; the same after a rollback's
restarts (a manual one and `apply`'s own; a unit seen with other files on
one read and gone or with no main process on the next, or gone on one read
and seen with other files on the next; a running unit whose root folder has
no config; a config written again by a unit with no main process; and a
config written again while another service does not answer), ended
`rollback_failed` and settled by a second rollback, while a unit seen with
other files on one read and with the host's on the next passes (the fake
shows each process's root folder as a link under its state folder); after
a failed rollback whose unit wrote a third content into its config, or
whose configs were changed by hand after it (each of the three, and two at
once), and after a rotation, a rotation and then a rollback of it, a first
rollback, or a rollback after a failed one, each stopped by a `SIGKILL` as
AGS restarts, with a third content in one config or two, `check`'s advice and
the next rollback's refusal both naming each such config and asking for the
backup's copy by hand, and the rollback after it settling the host; a
damaged backup named by `check` as one a rollback cannot read after a failed
rollback and after each of those four; `check`, and each refused rollback
(over a changed config, of a broken backup, of one rolled back already, of a
folder that is not a backup or not directly under the backup root, of an
`.incomplete-` folder another account owns, when another account owns the
backup root, or while another run holds the lock), leaving every file and
folder under the host root, backups included, as it was (the user identity
lock file aside, which a run makes when it is missing); a backup refused
for not being the latest rotation's, or for a config changed after its
rotation or after it was rolled back (a stopped rotation's backup too, once
a rollback put it back), with both reasons given and every such config
named; a second `apply`, a `rollback` and `check` while an `apply` holds the
lock, and while another process holds it, `check` leaving the running run's
backup alone; the removal of an `.incomplete-` folder refused
while another run holds the lock; a short wait for a `check` that holds it; `apply` and `rollback`
refused before they read a config or a backup while another process holds the user identity
helper's lock, exclusive or shared, that lock held at each step of both from just after it is
taken to their last record and free once they end, also while a failed `apply` rolls itself back,
a link, a folder, a FIFO or a file its group or other accounts can open at its path refused (each
group and other bit on its own, an ACL entry for another account, and such a file another process
holds, each with the whole refusal), and
the user binding and `user/` allowlist entries kept through `apply`
(`scripts/remote_alpha_rotate_signing_keys_user_identity_lock_test.go`); a backup that appears
between `apply`'s reading and its lock, and one whose records cannot be
read, each named; a time limit that ends
a command's whole process group; the health calls' TLS arguments; every
refused host and every refused backup above, each leaving the configs, the
index, the backups and the units alone; and, as root, the owners and groups
kept, a file bound over a config or the index in a real process's mount
namespace refused, a copy of the config folder bound over it there after a
rollback's restarts ended `rollback_failed`, and a `--host-root` that is a bind mount of `/` taken
for the host, so it turns no test hook on. `scripts/remote_alpha_rotate_signing_keys_wrapper_test.go`
starts the wrapper of a copied clone and plants code that must never run:
beside a symbolic link to the wrapper, behind a path with `..`, through an
inherited `PWD` or `CDPATH`, in `PYTHONPATH`, and as a helper replaced
through a folder its group can write, and as a folder holding
`__main__.py` (Python runs such a folder) in the helper's place; each is
refused, or the clone's own helper runs; and, as root, code of another account, an ordinary user's
clone included, is refused by the wrapper before it runs, and a folder
above `scripts/` of another account by the helper started on its own (as a
normal user too, with the helper judging for another owner), and by the
helper started on its own, a folder above `scripts/` its group can write
and a clone reached through a symbolic link.
`ags/app/signing_key_rotation_e2e_test.go` runs the real script against
real ARS, EGS, AGS and ES that load the files it writes: an artifact
published before the rotation publishes and prepares again after it, a
record sealed with the old AGS key is refused, ES refuses an EGS still on
its old key, and a rollback brings back the old keys and the old index.

## Remote Service Upgrade

`Bounded slice rule`: moves one of the Remote Alpha box's ARS, AGS and EGS to
a build of one named commit, made on the box, with a backup and an exact
rollback. One run moves the one service that `--service` names (`ars`, `ags`
or `egs`), with a payload, a backup and a rollback of its own; ES has its own
upgrade (section "Remote ES Upgrade And Nomad HTTPS"). Besides the binary
(`/usr/local/lib/execution-substrate/bin/<service>`) a run changes only what
a build of the commit does not start without:

| Service | `/etc/execution-substrate/<service>.json` | Unit |
| --- | --- | --- |
| `ars` | `operator` becomes `operator/local`; `storage.runtime_dir` `/run/ars` is added | the drop-in `/etc/systemd/system/ars.service.d/20-runtime-directory.conf` is added |
| `ags` | `operator` becomes `operator/local` | not changed |
| `egs` | not changed | not changed |

It does not change another service's binary or config, TLS material or a
client CA file.

- AGS: the user identity helper's `allow` writes
  `security.namespace_issuers` (section "Remote Alpha User Caller
  Identities"), which AGS builds older than that helper refuse at startup, and
  the box's AGS was such a build (a build of April 2026, read-only inventory
  of 2026-12-04).
- The allowlist entry: ARS and AGS builds since ES PR #38 refuse an
  allowlist entry with one path segment (`internal/callerallowlist`), and the
  box's `ars.json` and `ags.json` list `operator`. The only operator identity
  the box issues is `operator/local`, the identity ES already allows and the
  one `healthcheck.env` uses, so the upgrade moves that entry to
  `operator/local` in the same step. The older builds accept
  `operator/local` too.
- ARS's runtime directory: ARS builds since ES PR #117 record a failed sync
  in `storage.runtime_dir` (`.docs/system_overview/contracts.md`, section 6)
  and do not start without it, while older builds refuse the field as unknown.
  The drop-in has systemd create that directory:

  ```ini
  [Service]
  RuntimeDirectory=ars
  RuntimeDirectoryMode=0700
  RuntimeDirectoryPreserve=yes
  ```

  Neither ARS build starts with the other's `ars.json`, so the binary and
  `ars.json` change together, in one run, and go back together.
- EGS: ES builds since ES PR #109 read the trust lists from EGS's
  `GET /v2/trust-model` (`.docs/system_overview/contracts.md`, section 8) and
  do not start on an EGS without that route, and the box's EGS is older than
  it. An upgraded EGS still serves the older route, so the ES that runs keeps
  working: upgrade EGS before ES. The other way round, roll ES back before
  EGS: an EGS older than that route leaves a newer ES without trust lists.

AGS, EGS and ES have to agree on what a signature is over (`contracts.md`,
section 3, "Signed statements"). An AGS or EGS built before that rule may move
to a build with it only together with the other one and ES, with a new AGS
signing key and all artifacts published again. For that move it is not enough
to upgrade EGS before ES. One run of this upgrade moves one service and looks
only at that one, so its success does not say that ES takes what the new AGS
or EGS signs.

Scripts:

- public: `scripts/remote_alpha_upgrade_service.sh`, which checks the clone and
  then runs the Python core with `python3 -I -B`
- internal: `scripts/internal/remote_alpha_upgrade_service.py`

The wrapper's checks of the clone are the signing key rotation wrapper's,
word for word apart from the names (section "Remote Signing Key Rotation"),
and a test holds the two together; the helper checks the whole `scripts`
folder again. `build` runs them too, as the user who builds: a clone that
user owns passes, and root later runs what it builds.

Operator interface:

- `scripts/remote_alpha_upgrade_service.sh build --service <service> --out <dir> --commit <sha>`,
  unprivileged, on the box, from a clone whose `HEAD` is the commit and
  whose tracked files are the commit's (its untracked and ignored files do
  not matter, since they never reach go). It builds `./cmd/<service>` and
  `./scripts/internal/<service>configcheck` with `go build -trimpath
  -buildvcs=true` and the box's Go (`/usr/local/go/bin/go`; `--go` names
  another), which must be `go1.26.12`, and writes them and `provenance.json`
  into a new folder outside the clone (schema
  `execution-substrate.remote-alpha.<service>-upgrade-payload.v1`: the commit,
  the Go version, `vcs_modified: false`, each file's SHA-256 and the time).
  Each binary's own Go build info must name the commit, its package,
  `go1.26.12` and `vcs.modified=false`, and carry exactly the build settings
  such a build writes (below).
- The build is hermetic by construction. go and git work only in a new
  folder of the build's own, the build root, which `build` makes in the
  temporary folder (`TMPDIR`, or `/tmp`) with mode `0700` and removes when it
  ends; a root that carries an access control list is refused. In the root
  go gets a new Go cache, module cache, `GOPATH`, `HOME` and `TMPDIR`, so no
  cache of the caller's is used (go takes a compiled package from its cache
  after checking only its size, and reads modules from its module cache
  without hashing them again). git makes a new clone of the commit there:
  `git init` with no template, so no hook, a `.git/config` that `build`
  writes itself, and `git fetch` of the commit by its id, at depth 1, from
  the checkout, whose pack transfer hashes every object it receives. So the
  clone holds exactly the commit's files, whatever the checkout's objects,
  refs, worktree, attributes and index hold. At depth 1 a shallow checkout
  (`git clone --depth`) builds as a full one does, and to the same bytes:
  go's VCS stamp reads only the commit itself. The modules go needs come through
  go's own module download: `GOPROXY` is the caller's module download cache
  (`cache/download` in the module cache that `go env` names) as a `file://`
  proxy, then `https://proxy.golang.org`, with no `direct`, so no version
  control program runs; and go checks every module against the commit's
  `go.sum` (`GOFLAGS=-mod=readonly`, `GOSUMDB=off`), so that cache supplies
  only bytes the commit pins and needs no judging. Before go builds, `build`
  runs `go telemetry off` with go build's environment, which turns go's
  telemetry off in the root's `HOME`: `go build` then writes no counter file
  and starts no telemetry process (go starts that in a session of its own
  and does not wait for it, so it could write in the root while the root is
  removed). When `go build` fails, the refusal gives what go said without
  its `go: downloading` lines, which a new module cache gives one of for
  each module, so that the cause is not cut off. The binaries are built
  into the root and checked there, and the bytes checked are the bytes
  written into the payload folder.
- What go and git get. `go build` gets only the root's folders, that
  `GOPROXY`, `PATH=/usr/bin:/bin`, `GOTOOLCHAIN=local`, `CGO_ENABLED=0`,
  `GOOS=linux`, `GOARCH=amd64`, `GOFLAGS=-mod=readonly`, `GOWORK=off`,
  `GOENV=off`, `GOSUMDB=off`, `LC_ALL=C` and the git settings below. So no
  `GOFLAGS`, `GOPROXY`, `GOINSECURE` or `GONOSUMDB` of the caller's shapes
  the build, no `go.work` file in a folder above the clone does either (its
  `godebug` and `replace` lines would change the binaries while their build
  info still named a clean build of the commit), and no go env file does
  (`$HOME/.config/go/env` can set `GOAMD64`, `GOEXPERIMENT`, `GOPROXY` and
  the like). The caller's `HOME`, `GOPATH`, `GOMODCACHE` and `TMPDIR` reach
  only `go env`, which names `GOROOT` and the module cache by them, and the
  choice of the temporary folder. With the caller's `HOME`, go's telemetry
  acts there for `go env`, outside the root, as for any go command of the
  caller's: its counter files, and the upload process go starts unless the
  caller's telemetry mode is off. Every `git` that `build` runs, and those
  that go runs in the clone (`git status`, `git log`, `git config`,
  `git for-each-ref` and `git cat-file`, for the VCS stamp and the main
  module's version), get
  `PATH=/usr/bin:/bin`, the root's empty `HOME`, `GIT_CONFIG_NOSYSTEM=1`,
  `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_ATTR_NOSYSTEM=1`,
  `GIT_NO_REPLACE_OBJECTS=1`, `GIT_OPTIONAL_LOCKS=0`,
  `GIT_TERMINAL_PROMPT=0`, and `core.fsmonitor=false`,
  `core.hooksPath=/dev/null`, `maintenance.auto=false` and `gc.auto=0` at
  the command scope (`GIT_CONFIG_COUNT`), which no config overrides: no
  system or user git config or attributes, `.netrc` or Go telemetry of the
  caller's reaches them, and no hook, file system monitor or automatic
  maintenance runs (the fetch also passes `--no-auto-gc`; git 2.47 and later
  leave automatic maintenance running in the background, where it would
  write in the clone while the root is removed). In the checkout no `git`
  reads a worktree file, so none of its attributes or filters runs. A git
  of the caller's own, though, can leave maintenance running in the
  checkout's `.git` (git 2.47 and later start it after `git commit` or
  `git fetch`); when the refusal says a path there is gone (`No such file or
  directory`), wait for that to end and run `build` again.
- What go compiles. `build` compares the clone's files with the tree of the
  commit itself, by their git blob hashes and modes, after the checkout and
  again after go builds: every file of the commit must be there with its
  content and its executable bit, and nothing else (a file the commit lacks
  outside the clone's own `.git`, a nested `.git` among them, or a
  submodule, is refused), and a change while go builds is refused
  afterwards. It first compares the checkout's tracked files with the
  commit the same way, so that what it builds is what the caller sees; no
  git setting, index flag (`assume-unchanged`, `skip-worktree`) or replace
  ref can hide a change there.
- What still comes from outside the root, which `build` judges before go
  builds: the go program (checked before it first runs) and everything in
  `GOROOT` as `go env` names it; `/usr/bin`, `/bin` and the `git` there; the
  temporary folder the root goes into; the checkout's `.git` and everything
  in it, which git fetches from, and which must be a folder with no
  `objects/info/alternates` and no `commondir` and whose `config` names no
  other file (`include.` and `includeIf.` settings); the folder the payload
  folder goes into; and the commit, by its id. For each, only the builder
  and root may be able to change it: every folder from `/` down to it must
  be the builder's or root's and writable by neither its group nor others
  (a folder above it may be, when it has the sticky bit, as `/tmp` has, and
  so may the temporary folder and the folder the payload folder goes into
  themselves), and so must everything in `GOROOT` and the checkout's
  `.git`, with no symbolic link there. No access control list may let
  another account write either: on Linux no folder that `build` judges may
  carry a default access control list, which what is made in it takes
  whatever the umask (a list of a file or folder itself is held to its
  group's mode bits, which are judged), and on macOS no entry may allow an
  account other than the builder and root a right that writes, and a list
  that does not read as `acl_to_text` writes one (a word it does not write
  for the entry's kind, inheritance or rights, an empty one too) is
  refused. Each path is followed one name at a time, as the kernel follows
  it: a symbolic link on the way is read and its target followed from the
  folder that holds it, and every folder and link reached is judged, so a
  link anywhere on the path, and the folder that holds it, are held to the
  same rules (more than 40 links on one path are refused). On macOS a
  folder or file on a volume mounted with ownership ignored (Finder's
  "Ignore ownership on this volume", `noowners`, `hdiutil -owners off`) is
  refused, since there every account but root sees itself as the owner of
  every file; `build` reads each volume's flags once with `statfs`, and
  refuses one it cannot read. A folder
  that does not exist yet must be one that no other account can make first.
  The payload folder goes into a folder that only the builder and root can
  change, or one with the sticky bit, so that no other account can put
  another folder in its place before root takes it. The refusal names each
  path and the fix: `chmod go-w`, `setfacl -k` (Linux) or `chmod -N`
  (macOS), or another `TMPDIR`.
- The rest is the system, which `build` does not judge: git's own programs
  where git is installed (`git --exec-path`), the shared libraries and the
  dynamic loader. go's builds run with umask `077`.
- Root then takes the clone and the payload (`chown -R root:root`,
  `chmod -R go-w`), in folders only root can change.
- `sudo scripts/remote_alpha_upgrade_service.sh check --service <service> --payload <dir> --commit <sha>`
  changes nothing: it writes only the two folders of the config check
  (below), and removes them before it ends. It prints a JSON report (schema
  `execution-substrate.remote-alpha.<service>-upgrade.v1`) with the installed
  build (Go version, revision and SHA-256), the payload's SHA-256s, the
  verdicts of the payload's config checker on the live config and on the one
  `apply` would write, the service's state and answer and those of the
  services that ask it, every change `apply` would make (the binary, from
  which commit to which, each allowlist entry it moves, the field and the
  drop-in it adds), and the problems. It exits 1 with nothing changed when
  there is one; otherwise the result is `ready`, or `nothing to do` when the
  binary is the payload's and nothing else changes.
- `sudo scripts/remote_alpha_upgrade_service.sh apply --service <service> --payload <dir> --commit <sha>`
  runs the same checks, then the steps below.
- `sudo scripts/remote_alpha_upgrade_service.sh rollback --service <service> --backup-dir <dir>`
  puts a backup back.

Run `apply` under `systemd-run`, as for the rotation, with `-p
KillMode=mixed -p TimeoutStopSec=300`, so that a dropped SSH session does
not stop it and stopping the unit leaves it time to roll back.

The payload is read once, verified, and installed from the bytes verified:
its path must be absolute without symbolic links, every folder above it
root's and writable by neither its group nor others unless it has the
sticky bit, and the folder root:root, writable by neither group nor others,
holding exactly `provenance.json`, `<service>` and `<service>configcheck`, each a
regular file root:root with one link that neither group nor others can
write. `provenance.json` must have exactly its six fields, the named commit,
`go1.26.12` and `vcs_modified: false`, and each file's SHA-256 must match it.
The service binary's own Go build info, read from its `.go.buildinfo` section
without running it as `go version -m` reads it (a test holds the two
together), must name a clean `go1.26.12` build of
`execution-substrate/cmd/<service>` at the commit, and carry exactly the build
settings that `build` writes, each once: `-buildmode=exe`, `-compiler=gc`,
`-trimpath=true`, `CGO_ENABLED=0`, `GOARCH=amd64`, `GOOS=linux`,
`GOAMD64=v1`, `vcs=git`, `vcs.revision`, `vcs.time` and
`vcs.modified=false`. Any other setting or value, such as a
`DefaultGODEBUG`, a `GOEXPERIMENT`, `-tags`, `-ldflags` or another
`GOAMD64`, changes what runs while the rest of the build info still names
a clean build of the commit, so `build`, `check` and `apply` refuse it.

Whoever runs `build` is trusted with the service itself. Root installs the
binary that account's build made, and `check` and `apply` run the payload's
config checker as the service's account, which can read AGS's and EGS's
private signing key, as each service itself can. The checks above guard against accidents and against other
accounts (a `go.work` or go env file another account planted, a Go
toolchain, temporary folder or checkout another account can change, a Go
cache or module cache of the caller's, which the build does not use, a
module whose bytes the commit's `go.sum` does not pin, a git setting in a
file another account could change, a payload another account can change,
a build of another commit or of a modified checkout);
they do not guard against the builder, who can make a payload
that passes them. So build only as an account trusted with the service and
its signing key, from a clone of a reviewed commit, and run `check` and `apply`
only on such a payload.

The payload's config checker calls the service's own `config.Load` and nothing
else (a test keeps each that thin). `check` and `apply` run it on the config
`apply` would write and on the live one as the service's account (`ars`, `ags`
or `egs`, with no other groups), never as root, so no code of the payload runs
as root. Each goes into a new root:<service> `0750` folder, removed at once:
the config it judges (`0640` root:<service>) under `/run`, a memory file
system on the box, and the checker (`0750` root:<service>) under
`/usr/local/lib/execution-substrate`, on the file system the service itself
runs from, since `/run` may not allow running programs (Ubuntu mounts it
`noexec`). `ags.json` and `egs.json` hold a private signing key, so the backup
holds the only copy written to disk. `check` and `apply` refuse when the
payload's build would refuse the config `apply` would write. `SIGTERM`,
`SIGHUP`, `SIGINT` and `SIGQUIT` end `check`, and `apply` before its backup,
only once both folders are removed, with nothing changed. A `SIGKILL` or a
crash during the config check leaves both folders
(`execution-substrate-<service>-upgrade-check.<random>` under `/run` and under
`/usr/local/lib/execution-substrate`) in place: the one under `/run` keeps a
copy of the config, with AGS's or EGS's private key, readable by root and the
service's group as the config is, until the next reboot. A run holds a lock
(`flock`) on each of its folders, so `check` and `apply` can tell one that no
run uses any more, or that its run could not remove. They name it and refuse
until it is removed with `rm -r`.

The config is read as strictly as the rotation reads the configs (a key that
is not ASCII, keys that differ only in letter case, a repeated key, `NaN`
or `Infinity`, bytes that are not UTF-8, deeper nesting than a config has,
half a UTF-16 surrogate pair, or a number too large for a 64-bit float are
refused). In `ars.json` and `ags.json` each entry `operator` of
`authorization.allowed_spiffe_path_prefixes` becomes `operator/local`. An
entry is then dropped when an earlier entry already holds its value and a move
made one of the two; the first stays. Repeats that no move takes part in stay
as they are (the services accept them). `ars.json` gets
`"runtime_dir": "/run/ars"` as the last field of `storage` when `storage` has
no such field; one with another value, or spelled in another letter case, is
refused, since the drop-in creates `/run/ars` only. Nothing else changes and
the key order is kept. A config that needs no change is not written at all.

`check` and `apply` refuse a host where:

- a folder from `/` down to `/etc/execution-substrate`,
  `/usr/local/lib/execution-substrate/bin` or `/run`, or for ARS to
  `/etc/systemd/system/ars.service.d` (which the ARS hardening step makes), is
  not root's, is writable by its group or others, or is not a folder; the
  config is not a regular file `root:<service> 0640` with one link; the
  binary is not a regular file `root:root 0755` with one link; or
  `healthcheck.env`, or for ARS and EGS `es.json`, is not a regular file root
  owns with one link that neither its group nor others can write;
- the installed binary is not, by its own Go build info, a build of
  `execution-substrate/cmd/<service>` from a clean checkout;
- the unit does not have exactly one `ExecStart`, whose program (systemd's
  `path=`) is the binary and whose arguments are the binary and
  `-config /etc/execution-substrate/<service>.json`;
- the service's main process does not see, at the binary's path and at the
  config's, the very file the host has there, compared as the rotation
  compares them, or the service has no main process;
- the service is not active or does not answer `/health` as ready (HTTP 200
  with `"status": "healthy"` and `"ready": true`; each service answers
  `/health` with 200 also while it is not ready), at the address its config
  names. AGS is asked with the operator certificate of `healthcheck.env`. ARS
  and EGS are asked as ES asks them: with the client certificate, the CA and
  the server name of `dependencies.artifact_registry` or
  `dependencies.execution_governance` in `es.json`. On the box each of the two
  takes only callers of an internal CA of its own, which did not issue the
  operator certificate, and its certificate names it, not its address;
- a service that asks it (step 5 below) runs, but its answer cannot be read:
  its config or `healthcheck.env` does not say how to ask it, `curl` gets no
  answer (an operator certificate that expired is one cause), or the answer is
  longer than 4 MiB or nested too deeply to read. The upgrade could not tell
  whether it left such a one down. Mend that, or stop that service first; one
  that is not active, or that answers that it is not ready, is not refused;
- the payload or the config check refuses (above);
- a folder of a config check is left (above);
- an upgrade or a rollback of the service did not finish, or a temporary file
  of one is left next to a file it writes, as for the rotation;
- ARS recorded a failed sync since the host started: `/run/ars/ars-sync-state`
  holds anything but 4096 spaces (a missing or an empty record is none). Such
  an ARS must not write before the host reboots, and an older build does not
  read the record. This refuses AGS and EGS too: a run for EGS can start ES,
  and with it ARS, which ES requires, and none of the three is changed on a
  host that has to reboot first. Reboot the host first. An ARS that writes
  names each sync in the record too, while the sync runs. So the upgrade reads
  a record that names one again, for up to 30 seconds, until it is blank or
  names another sync, which ARS starts only once the first has succeeded. A
  name that stays is of a sync that hangs or that ARS was killed in. It may
  have failed, so it counts as a failed sync here and below, and the refusal
  says that ARS did not end it. ARS overwrites its record in place. So the
  upgrade reads it twice each time and goes by it only when both reads give
  the same, since a single read can hold the start of a sync's name and the
  end of the failure ARS writes over it. And a record that goes away, is
  emptied or is replaced by another file while the upgrade waits counts as a
  failed sync too. Only that run can say so, since what the record said is
  lost, so reboot the host then as well;
- ARS left a marker of a failed sync, `.ars-sync-failed`, beside its blobs (in
  `storage.root_dir` of `ars.json`) or beside its index (in the folder of
  `storage.index_file`), and the host has not rebooted since. An ARS that
  starts after a failed sync leaves its new record empty, so when `/run/ars`
  went with the earlier ARS, only a marker still tells. This refuses AGS and
  EGS too. A marker names the boot it was left in, so one of an earlier boot
  is none; the next ARS that reads markers removes it. One that names no boot,
  that cannot be read, that belongs to an account other than root and `ars`,
  or that its group or others can write counts, and so does any on a host that
  does not name its own boot, as in ARS: reboot the host and remove the marker
  then. The upgrade also refuses an `ars.json` that does not say where to
  look, unless there is none, since no ARS starts then;
- ARS did not end in order since the host started, and its record is gone.
  While ARS runs it keeps a run mark, `.ars-running`, in `storage.root_dir`,
  which names the boot and the record. An ARS that ends in order removes it,
  and one that is killed leaves it. A sync that ARS is killed in leaves no
  marker, so then only the record tells, and when that is missing or empty, or
  the mark names another one than `/run/ars/ars-sync-state`, a sync may have
  failed unseen. This refuses AGS and EGS too. A mark of an earlier boot is
  none, and so is an empty one, which only a power cut leaves. One that names
  no boot counts when the record is gone, as does any on a host that does not
  name its own boot; one that cannot be read, that names no record, or that is
  not ARS's own by its owner or mode, as for the markers, counts whatever the
  record holds. Reboot the host, and remove such a mark then. An ARS that is
  older than the run mark leaves none;
- a rollback of ARS keeps it stopped until the host reboots (below), whatever
  the record says. This refuses AGS and EGS too.

For ARS they also refuse a host where:

- the drop-in is there but is not a regular file `root:root 0644` with one
  link that holds exactly the four lines above;
- systemd has not read the unit's files as they are on disk
  (`NeedDaemonReload=yes`): `apply` has systemd read them again, which would
  put into effect whatever else changed there;
- the unit has a `RuntimeDirectory` without the drop-in, or with it other
  values of the three settings than the drop-in's. When systemd would remove
  `/run/ars` with ARS then, the refusal asks for a reboot too, once that
  setting is out, since a stop of ARS may have taken the record of a failed
  sync with it;
- `/run/ars` is there but is not a folder `ars:ars 0700`.

`apply` then:

1. takes the user identity helper's lock before its first read, and, once
   `check`'s reading finds nothing wrong, the lock on
   `/var/backups/execution-substrate-<service>-upgrade`, and reads the backups
   again under it;
2. copies the binary, the config and, for ARS, the drop-in, as `check` read
   them, into a new folder
   `/var/backups/execution-substrate-<service>-upgrade/<UTC time>-<first 12
   digits of the commit>` (`0700`; copies `0600`, with each one's SHA-256,
   owner and mode and the SHA-256 of what will replace it in `manifest.json`;
   a drop-in that was not there has no copy, and `null` for its copy, SHA-256
   and size). For ARS and EGS `manifest.json` also names, as
   `ready_dependents`, the services that ask it and are ready. The folder is
   built under an `.incomplete-` name and gets its final name only once every
   copy is on disk and every file still holds what `check` read. The copy of
   `ags.json` or `egs.json` holds the service's private key;
3. writes what changes, each file in one rename with its owner and mode,
   after checking once more that it still holds what `check` read, and reads
   it back: for ARS the drop-in first, after which systemd reads the unit's
   files again (`systemctl daemon-reload`) and must have exactly the three
   settings in effect; then the config; then the binary. For AGS the config
   goes before the binary because the build that runs accepts
   `operator/local` too, so a stop between the two writes leaves an AGS that
   starts. For ARS no order does that: a `SIGKILL`, a crash or a power loss
   between the two writes leaves an ARS that keeps running until it stops and
   then does not start, until `rollback` has put both back;
4. has systemd forget how often the service started (`systemctl
   reset-failed`), then restarts it (a restart, not a start, as for the
   rotation). systemd refuses to start a unit that started too often within
   its start limit, which a build that ends at each start uses up, and the
   limit is the unit's own setting, so the upgrade does not count on one;
5. waits up to 60 seconds for the service to be active and answer `/health` as
   ready, and for each service that asks it and was ready before the restart
   to be ready again: for ARS AGS and ES, for EGS ES, each with its unit
   active and its `/health` ready at the address its own config names, asked
   with the operator certificate. The box's `es.service` has `Requires=` on
   both, so systemd restarts ES with either. One that is down (`inactive` or
   `failed`) once the upgraded service is ready is started, once, after a
   `systemctl reset-failed`, and named under `started` in the report: an ES
   that ends at each start while ARS or EGS is away can reach systemd's start
   limit, and then no restart of ARS or EGS starts it. One that was not ready
   before is not required and not started (ES may be down because it waits for
   this very upgrade); the last lines name it when it is not ready after the
   restart either. The report's `before` and `after` name each with what it
   answered, under `dependents`. No service's `/health` depends on AGS;
6. for EGS, asks the new EGS once for `GET /v2/trust-model` as ES does (the
   same certificate as for `/health`), with a new nonce of 32 random bytes. The
   answer must be a trust model of the format
   `execution-substrate.egs-trust-model/v2` with that nonce, `egs.json`'s
   `publication.update_revision` as its sequence, its three trust lists and its
   signer's key ID. The upgrade does not verify the signature; ES does, on
   every read;
7. compares the files the service's main process sees with the host's again
   and requires the binary and the config to still hold the bytes of step 3,
   and, for ARS, `/run/ars` to be a folder `ars:ars 0700` that holds
   `ars-sync-state`, and ARS to keep its run mark (above): nothing would tell
   that a build without one was killed, once its record is gone. Any of steps
   3 to 7 failing fails `apply`, which rolls back;
8. prints the report and writes it as `summary.json` (`0600`) into the
   backup folder, with the result `upgraded`.

Each file the upgrade replaces is written as a new file next to it, named
`.<name>.<service>-upgrade.<random>`, created exclusively without following a
link, synced, and renamed over the old one.

From the backup on, any failure puts back the files `apply` wrote. `SIGTERM`,
`SIGHUP`, `SIGINT` and `SIGQUIT` are recorded while `apply` runs and turn into
the same rollback at its next step; the rollback does not stop for them.

The rollback removes the upgrade's temporary files. Before it changes the
first file it writes each copy it will put back to a new file next to the file
it replaces, so when one cannot be written, as on a full disk, no file has
changed. A file that holds its copy already, with its owner and mode, is not
written again. Then it puts the binary back, then the config, and removes the
drop-in when it was not there. A file that does not go back stops the ones
after it. Only when the binary and the config are both back does it have
systemd read the unit's files again (for ARS's drop-in) and restart the
service as in step 4: most builds do not start with another build's config,
and a service that still runs goes on with what it started with. Then it waits
as in step 5, also until each service that asks it and ran before runs again,
ready or not, and starts one that is down, once. Last, it compares the files
as in step 7 (a running service must see the host's files, and the binary and
the config must still hold the copy put back).

A rollback of ARS stops ARS once the copies are written and before the first
file changes, so that systemd, which starts a service again when it ends by
itself, starts no older build. Only then does it read ARS's record of a failed
sync and look for its markers and its run mark (above), since a sync can fail
as late as ARS's own stop, or that stop can kill ARS in one, and an older
build does not read the record. When the record was there before the stop, and
after it is gone, empty or another file, that counts as a failed sync too,
because one may have failed unseen: when another drop-in sets
`RuntimeDirectoryPreserve=no`, which `check`, `apply` and `rollback` refuse
when they begin, systemd removes `/run/ars` with ARS.

Someone can start ARS again after that stop, while the newer binary is still
there, and a sync can fail in it. So once the binary is back, and before
`ars.json` goes back, the rollback stops ARS and reads them all again. That
reading is the last one needed: the newer build is gone, and an older build
that does not read the record does not start with the newer build's `ars.json`
either, since it does not know `runtime_dir`.

When a stop of ARS fails or takes longer than 120 seconds, or a file does not
go back, the rollback does not start ARS again: the result is
`rollback_failed`.

With a failed sync on record nothing may start the older build before the host
reboots, nor ES, which requires ARS and would start it. So before another file
changes the rollback writes the drop-in
`/run/systemd/system/ars.service.d/90-reboot-first.conf` and has systemd read
it:

```ini
[Unit]
AssertPathExists=!/run/systemd/system/ars.service.d/90-reboot-first.conf
```

While that file is there systemd refuses to start ARS, and with it each
service that requires ARS, whoever asks. A start asked for before systemd read
the drop-in still goes on, and so do its restarts, so the rollback then stops
ARS once more. When systemd does not read it, or that stop fails, no further
file goes back and the result is `rollback_failed`.

A rollback can also end `rollback_failed` before it has started ARS again: a
stop of ARS took too long, say, or a copy cannot be written. It then reads the
record and looks for the markers and the run mark too, and after a failed sync
it writes the drop-in and stops ARS, so the newer build does not start before
the reboot either. ARS can end after the rollback gave up on its stop, and
systemd can remove the record with it (above): without the drop-in the next
rollback could not tell that the host has to reboot first. An ARS that the
rollback did start again runs on: a build that records a failed sync stops its
own writes.

The reboot clears `/run`, so the record and the drop-in are gone, and a marker
or a run mark that stays is one of an earlier boot; ARS then starts with the
host when its unit is enabled. A rollback leaves `/run/ars` in place until the
next reboot: it may hold that record, and the upgrade can run again with it
there.

The result, in the report and in the last line, is one of:

| Result | What it means |
| --- | --- |
| `upgraded` | the service runs the payload's build and is ready, and so is each service that asks it and was ready before |
| `rolled_back` | the files are back, the service is ready, and so is each service that asks it and was ready before; each other one that ran before runs |
| `rolled_back_unhealthy` | the files are back, but the restart failed, or the service, or one that asks it, is not as it must be for `rolled_back`; or an ARS that keeps the record of a failed sync has recorded one |
| `rolled_back_reboot` | ARS only: the files are back and systemd starts neither ARS nor ES before the host reboots, because a sync of ARS failed or may have; reboot the host, and start or roll back nothing before |
| `rollback_failed` | a file could not be put back, systemd could not read the unit's files or stop ARS, the service sees other files, or a file no longer holds its copy; the service, and those that ask it, may be down |

`apply` exits 1 on any but the first, and `rollback` on any but `rolled_back`.
After the other results the last line also says what is wrong and what to do
next: reboot the host; run the rollback again, or settle the host by hand; or
start the services again (`systemctl reset-failed` of each, then `systemctl
restart` of the upgraded one, then `systemctl start` of those that ask it) and
read why one stays down in its journal. After `upgraded` and `rolled_back` the
last lines name each service that asks the upgraded one and is not ready, or
whose answer cannot be read. The report has the failure and each step's
outcome. It is printed before `summary.json` is written, and a summary that
cannot be written is said on its own line.

A `SIGKILL`, a crash or a power loss can stop `apply` where nothing can
roll back. `check` and `apply` then name the unfinished upgrade, its backup
folder and any temporary file it left, and refuse to run until it is
settled: `rollback --backup-dir` of that folder puts the backup back and
removes the temporary files, and of an `.incomplete-` folder, which `apply`
never got past, it removes the folder and changes nothing else. A folder
named like a temporary file is someone else's: `check` names it, and a
rollback leaves it in place under `folders_left_in_place`.

The locks are the rotation's: `apply` and `rollback` hold the lock on the
backup root for their whole run, so no second one runs at the same time, and
`check` names a run that holds it and leaves that run's backup and temporary
files alone. They also hold the user identity helper's lock
(`/run/execution-substrate-remote-alpha-user-identity.lock`) for their whole
run, from before their first read of the config, since that helper, the ES
upgrade, the signing key rotation and the recovery reissue write service
configs too and take the same lock; so no two services are upgraded at the
same time either. While another run holds it, they refuse and
change nothing, and like the helper they refuse a lock file that is not a
regular file root owns or that gives its group or other accounts any
access. `check` does not take the user identity lock, and takes the backup
root's lock only for a moment, to see whether a run holds it.

`rollback --backup-dir <dir>` takes only a folder directly under
`/var/backups/execution-substrate-<service>-upgrade`, `0700` and root's, with
a manifest and copies that match each other. It puts back only the files that
backup's `apply` changed, and any other stays as it is: a revocation written
into `egs.json` after an upgrade of EGS, which changes the binary alone, is
not undone. It puts a backup back only while each of those files is what that
`apply` wrote or what it replaced, and AGS's only while that is so of
`ags.json` too, also when `apply` left it alone: an older AGS can refuse, at
its start, the binding that the user identity helper's `allow` writes. So it
refuses the backup of an earlier upgrade, and a backup whose `apply` changed a
file that was changed again since, or AGS's after any change of `ags.json`: by
the user identity helper's `allow` or `revoke`, by the signing key rotation,
or by hand. When that backup's upgrade or rollback did not finish, the refusal
and `check` say how to go on: note what changed in the file, put the backup's
copy back by hand, roll back again, and then make that change again. It
refuses a backup whose last result is `rolled_back`, `rolled_back_unhealthy`
or `rolled_back_reboot`. It refuses to roll any of the three back while ARS's
record or a marker names a failed sync, while ARS's run mark is there and its
record is gone, or while a rollback keeps ARS stopped, whatever they say
(above): a rollback of ARS or EGS could start an older ARS, which would write
again before the reboot. The rollback that `apply` makes itself does not wait
for that, since an ARS that stopped its writes is not ready and is then what
failed: it keeps ARS stopped (above), and `check` names the failed sync from
then on. `rollback` does not roll ARS back while systemd would remove
`/run/ars` with ARS, as when another drop-in sets
`RuntimeDirectoryPreserve=no`: a sync can fail in the rollback's own stop of
ARS, and when a `SIGKILL` ends the rollback there too, nothing would tell the
next one. Take that setting out, run `systemctl daemon-reload`, reboot the
host and roll back again. The reboot is needed because an earlier stop of ARS
may have removed such a record already, and of a sync that ARS was killed in
it leaves no marker. Its run mark then has the next `rollback` refuse until
the reboot (above), but an ARS that is older than the run mark leaves nothing.
`rollback` requires what `apply`'s rollback requires, of the services that
were ready before the upgrade (`ready_dependents`) or when the rollback
started. It writes `rollback-started.json` (with an ID) before it changes
anything and its report, with the same ID, to `rollback.json` when it ends;
`check` names a rollback that recorded no end, or that ended
`rollback_failed`, until a later rollback of that folder ends otherwise or,
once the host is settled by hand, the folder is moved out of the backup root.

Copies of `ars.json` and `ags.json` made before the upgrade, such as an
ES-upgrade backup or a recovery archive, list `operator`, which the upgraded
service refuses at startup, and such an `ars.json` has no
`storage.runtime_dir`: put one back only with the older binary. AGS's and
EGS's backup folders hold the service's private key: treat them as secret,
and delete one once no rollback to the older build is wanted. The Archived-Runbooks Remote Alpha
Linux Recovery runbook's topology check must accept `operator/local` in
`ags.json`.

The tests of what the three services share
(`scripts/remote_alpha_upgrade_service_test.go`) run AGS's `check`,
`apply` and `rollback` on a host-shaped folder holding the box's
`ags.json` (the example config with `operator`, `service/release-bot`
and a key of its own) and an AGS binary that carries only Go build info,
with the rotation's fake `systemctl`, a fake `curl`, and a payload whose
`agsconfigcheck` is the real one built from the checkout: `check` reporting
both changes and both verdicts and changing nothing, its two check folders
in their places with their modes, nothing under `/run` that can run, and
both removed; the checker run as a stand-in account for `ags` with no other
groups, though the upgrade itself has one (`root` only; the job's root
step runs it), and an `ags` account that is root refused by `check` and
`apply` before the checker runs, with nothing changed; `apply` installing the payload's bytes, moving the entry
with nothing else changed and the key order kept, AGS's own `config.Load`
accepting the result, one restart, the backup and its records, and then
`nothing to do`; only the binary, or only the config, written when the other
already matches, a repeated `operator/local` that a move makes dropped, and
repeats no move takes part in kept; a rollback that puts both files back
once, the binary before `ags.json`, and refusals of a rollback over an
`ags.json` changed since, of a folder that is not a backup, and of a broken
backup, each changing nothing; `apply` rolled back after a failed restart,
an AGS that does not answer, a config written again as AGS starts,
`SIGTERM`, `SIGHUP`, `SIGINT` and `SIGQUIT`, and a full disk at each write;
`rolled_back_unhealthy` and `rollback_failed` reported, and
`rollback_failed` named by `check` and settled by a second rollback; a kill
at four points, with `ags.json` written before the binary, named by
`check`, refused by `apply`, and settled by a rollback, and a kill of a
rollback between its two files settled by a second one; an unfinished
upgrade that appears after `check`'s reading, and an `ags.json` changed
after the backup copies or before its write, each stopping `apply`; every
refused host, payload (among them build settings other than the build's,
or a setting named twice) and config above (among them each strict JSON
rule and a health address with a port or a bad port), refused by `check`
and `apply` alike with nothing changed; `apply` and `rollback` refused
while another process holds the user identity lock, exclusive or shared,
that lock held at four points of `apply` and free once it ends, and a lock
file others can open, or a link at its path, refused; `check` naming a run
that holds the backup root's lock, and `apply` (also when that run starts
after its reading) and `rollback` refused while it does; the allowlist
moves held to entries the current AGS refuses and targets it accepts; and
the Go build info reader held to `debug/buildinfo` on a synthetic and a
real binary. The two mutants of the audits that no test can kill are named
in the test file.

`scripts/remote_alpha_upgrade_service_ars_test.go` runs ARS's upgrade with a
fake `systemctl` that reads the drop-ins at each `daemon-reload`, makes the
runtime directory they name, and starts an ARS only with the `ars.json` its
build accepts: `check` naming the four changes; `apply` writing the drop-in,
`ars.json` and the binary in that order, with one `daemon-reload` and one
restart; a rollback that removes the drop-in and leaves `/run/ars`; a later
ARS build moved by its binary alone; `apply` rolled back when systemd cannot
read the drop-in or another one wins over a setting, at `SIGTERM`, at a full
disk at each write, when the restart fails or ARS does not answer, when AGS or
ES is not ready again, and when `/run/ars` has another mode, is missing or
holds no record; an AGS or ES that was not ready before not required, and one
that runs but cannot be asked refused, with nothing changed, until it is
stopped; an ES that systemd left down started once, only when it was ready
before and once ARS is ready; `rolled_back_unhealthy` for a service that was
ready, or ran, and is not or does not after a rollback; a kill at five points
of `apply` and three of `rollback`, each settled by a rollback; every host
refused for ARS above, with nothing changed, and an empty or blank record, a
runtime directory and a drop-in that are there already accepted; `rollback`
refused after a failed sync until `/run/ars` is gone; ARS kept stopped by a
rollback of `apply`'s own, or one that ARS's stop makes a sync fail in; and a
drop-in changed by hand never written over.
`scripts/remote_alpha_upgrade_service_egs_test.go` runs EGS's: the binary
alone changed; one valid nonce of its own for each `apply`, none for `check`
or a rollback; `apply` rolled back for an EGS without the route and for each
field of the trust model that differs or is missing; an answer nested too
deeply or without end counted as no trust model; and lists that `egs.json`
leaves out read as empty. It also has the upgrade ask ARS and EGS as `es.json`
says, each setting reaching `curl`, and refuse an `es.json` that does not say
how. `egs/app/service_upgrade_trust_model_test.go` has the upgrade's own code
read a real EGS over mTLS with the system's `curl`, as ES does, and
`ars/app/sync_failure_marker_test.go` has it read what a real ARS starts with,
its record, its markers and its run mark, when they stop that ARS and when
not. `ars/app/service_upgrade_runtime_record_test.go` has it read those of the
real ARS program during a sync that ends, one that hangs and one that a kill
cuts off, after a kill that its record is gone with, with the mark that kill
left also made unreadable for a while or empty, and after an orderly end.

`scripts/remote_alpha_upgrade_service_rollback_test.go` holds ARS's and EGS's
rollback, with a fake `systemctl` that keeps a start limit: a service that
used up its starts restarted all the same; no file changed when a copy cannot
be written, and no restart when a file does not go back; nothing written that
is back already; ES started again after an upgrade that a kill stopped; a
manifest whose `ready_dependents` is missing, not in order or not the
service's refused; a revocation in `egs.json`, and any other file that `apply`
did not change, left as it is; AGS not rolled back once `ags.json` changed;
the advice for a file that changed; ARS stopped before its first file changes
and again once its binary is back, and not started again when either stop
fails; with a failed sync on record, `check`, `apply` and `rollback` of each
of the three refused with nothing changed, and an ARS that someone starts
right after the first stop stopped again, also when a sync fails only in that
one; a sync that the record names waited for by `check` of each of the three,
which goes on once that sync has ended or the next one has started, and
refused by each run when it stays or fails, also when ARS writes the record at
that moment, with a read torn at each place where the name and the failure
differ, and when the record is removed, emptied or replaced; ARS kept stopped
when the rollback's stop kills it in a sync, also when systemd removes the
record with it, at the first stop, at the second or after a stop that failed;
ARS kept stopped as well when a rollback gives up on a stop or cannot write a
copy, and the next rollback refused until the reboot; no rollback of ARS begun
while systemd would remove the record with ARS, with the reboot in its advice;
a sync that ends in the ARS put back let through; each run of the three
refused while ARS is kept stopped; and after `rolled_back_reboot` a start of
ES that starts neither ARS nor ES until the reboot, or no file changed when
systemd does not read the drop-in for that. The rollback says so when systemd
does not restart the service, or when `es.json` no longer says how to ask it.
It also sends `check` and `apply` each of the four signals during the config
check, which leave no folder, and has a folder that a kill left named, but not
one of a `check` that runs; and it ends a program that hangs or prints without
end. `scripts/remote_alpha_upgrade_service_marker_test.go` holds the markers:
`check`, `apply` and `rollback` of each of the three refused, with nothing
changed, by a marker in either folder until the host's boot ID is another one;
ARS kept stopped when a marker appears while the rollback runs; which markers
count; an `ars.json` that does not say where to look refused; the same
refusals for the run mark of an ARS that was killed, once its record is
missing or empty, also after a rollback that was killed too; which run marks
count, and that an ARS that starts while the upgrade looks is not refused; and
the names of the marker, the run mark and what they hold the same in the
upgrade and in ARS.

`scripts/remote_alpha_upgrade_service_build_test.go` runs
`build` against a throwaway git repository with a fake `go`: the payload
and its provenance from a checkout with untracked and ignored files, which
`build` leaves as they were; the go commands, each building into the build
root from its clone, and the environment go gets (the root's own folders,
its clone as the working folder, the `GOPROXY` above, the fixed settings,
nothing else of the caller's, and a root removed afterwards), also when
go's defaults under the caller's `HOME` name the caller's module cache,
whose download cache then seeds `GOPROXY`, and with caller Go folders
others can write, which the build leaves empty; and each refusal (another
Go, another commit, and the checkout's tracked files: a changed file, also
one the index marks `assume-unchanged`, a file a replace ref puts in the
commit, a file whose executable bit differs, a missing file, a tracked file
that is now a named pipe and a submodule; a change in the build's clone
while go builds; the checkout's `.git`: a file there its group can write, a
`.git` others can write, a `.git` that is a file naming another folder,
alternates, a common folder elsewhere and a config that includes another
file, also for a folder; build info that names another commit or a
modified checkout or carries a `DefaultGODEBUG`; a failed build; a helper
others can change; the go program: one its group can write, which then
never runs, one named by a relative path, one that is not a regular file
and a link to it in a folder others can write; `GOROOT`: a folder or a file
only others can write, a symbolic link and a named pipe there, and a `go
env` that names no folder, prints `null` or names one by a number; a
temporary folder others can write or another account could make first;
and a payload folder in a folder others can write, inside the checkout or
already there, and a short commit); requires that `git` runs from
`/usr/bin:/bin` when the caller's `PATH` holds a `git` that fails, that no
`git` reads the caller's git config (its `trace2` target, which a plain
`git` run from that home is shown to write, stays empty), and that a
payload folder may go into a folder with the sticky bit; refuses `GOROOT`,
a temporary folder or a checkout's objects of another account, and a link
another account owns to the temporary folder or to the go program (`root`
only; the job's root step runs it); and holds the wrapper to the
rotation's and starts it from a copied clone. The ES upgrade's build test
(`TestRemoteAlphaUpgradeESBuildChecksToolchainCheckoutAndBuildInfo`) runs
its three binaries through the same fixture, with its own refusals of
build info and the block's refusals that reach it. Making `/usr/bin`,
`/bin` or `git` writable would change the host, so
`TestAGSAndESUpgradesCheckThePathFoldersAndGit` runs both upgrades' check
with `BUILD_PATH` pointed at folders of its own, and requires a folder
there that its group or others can write, a `git` its group can write and
a missing `git` refused.
`scripts/remote_alpha_upgrade_build_hermetic_test.go` refuses, for both
upgrades, an access control list another account could write through
(on Linux a default list on the temporary folder, on a folder of `GOROOT`,
on a folder of the checkout's `.git` and on the folder the payload folder
goes into, while an access list for another account that its mask holds to
`r-x` goes through; on macOS an entry that lets everyone add to the
temporary folder or write a file of `GOROOT` or of the checkout's `.git`,
and an entry of the builder's that the build root inherits, while the
builder's own entries and an entry that denies go through), each on the
system it names; reads macOS access control list text as above, every
right that writes and every kind of entry, on every system; finds a nested
`.git` in a clone as a file the commit lacks; gives `git` the build's own
`HOME`, whatever the caller's; and, with the real `go`, builds a commit
that needs a module only the caller's download cache holds, refuses it once
that module's zip there has changed (`checksum mismatch`), and refuses a
commit without `go.sum` (`missing go.sum entry`).
`scripts/remote_alpha_upgrade_build_isolation_test.go` runs the service
upgrade's and the ES upgrade's `build` with the real `go`, from a copy of
the host's `GOROOT` that only the test's account can change (GitHub's
runner keeps Go under folders others can write, which `build` refuses),
from a clone with a `go.work` above it, a go env file and a
`core.fsmonitor` program in the caller's home and another `core.fsmonitor`
program in the clone's `.git/config`, after showing that a plain `git
status` from that home runs both programs and a plain `go build` there takes
the `go.work` and the go env file and runs the clone's program, and requires
binaries that carry neither setting, have mode `0755`, no `core.fsmonitor`
program run, the clone's index not written, the caller's Go folders and
temporary folder left empty; and requires that the two upgrades and the ES
binary deployment's build carry the build inputs block and the go build
info block word for word. It runs the deployment's build with the real
`go` the same way.

## Host Updates

`Bounded slice rule`: how the software around ES on a host is updated: Nomad
by one upgrade with a backup and a rollback, and Ubuntu's packages every day,
with every restart that ES would notice moved to one weekly window. Before
this, Ubuntu's own daily update restarted Nomad and ES on the Remote Alpha
box whenever it replaced a library they use, at a random minute between 06:00
and 07:00, whether or not a run was in progress.

Scripts:

- public: `scripts/remote_alpha_host_updates.sh`, which checks the clone and
  then runs the Python core with `python3 -I -B`. Its checks are the signing
  key rotation wrapper's, word for word apart from the names (section "Remote
  Signing Key Rotation"), and a test holds the two together.
- internal: `scripts/internal/remote_alpha_host_updates.py`
- reused, from the same checkout: the `nomad_release` functions of
  `scripts/70_linux_setup.sh` and `scripts/internal/nomad_acl.py`

Operator interface, each `sudo scripts/remote_alpha_host_updates.sh <command>`
from a clone that root owns:

- `check` changes nothing. It prints lines that start `ok` or `attention`, and
  exits 1 if any needs attention. It looks, in this order, at: each difference
  between the host and the one layout that this tool works on (below); an
  upgrade, a rollback or a window that did not end, with the command that
  finishes it; whether containerd, Docker and Nomad run, and ES, AGS, ARS, EGS,
  Vault and SPIRE where the host has them, whether ES is ready, and whether
  Nomad can place ES's jobs now; on a host with that layout, whether the running
  Nomad keeps its state where a backup takes it from, and Nomad's version and
  unit against the pinned release; the window's files and timer against this
  version, and whether systemd has read them; when the daily updates and the
  window last succeeded (3 and 8 days are too long ago), and whether apt's daily
  updates are on; services that still run files an update replaced; whether dpkg
  was cut off, and packages that no automatic update covers; and a pending
  reboot. A part that it cannot look at is one more line that asks for
  attention, and the other parts are reported all the same
- `upgrade-nomad` moves Nomad to the pinned release
- `rollback-nomad --backup-dir <dir>` puts the Nomad of one backup back
- `install-window` installs or refreshes the update window, and
  `remove-window` removes it
- `run-window` is what the window runs; an operator may run it at any time

Every command but `check` holds the user identity helper's lock
(`/run/execution-substrate-remote-alpha-user-identity.lock`, section "Remote
Alpha User Caller Identities") for its whole run. `upgrade-nomad`,
`rollback-nomad` and `run-window` stop ES first, so that no new run starts, and
refuse to go on while a container runs or Nomad has an allocation of ES's that
has not ended; they look before and after they stop ES. Once ES is stopped,
`SIGTERM`, `SIGHUP` and `SIGINT` do not end them, and every step has a time
limit. None of them restarts Vault, which seals when it stops, or SPIRE, and
none reboots the host.

Before one of these three stops ES, it notes on disk what ran
(`/var/lib/execution-substrate-update-window/unfinished`), and it takes the
note back only once ES and the rest are as they were. So a run that was killed,
or that failed after it stopped ES, is known: `check` reports it, and the next
`run-window`, by its timer or by hand, starts what the note names and repeats
the proof that ES's jobs can be placed. A run that refuses because another run
began while it stopped ES undoes only its own part: the note of an earlier one
stays. ES is started again after a step fails, and if it was ready before, the
tool waits until it is ready again. A run that fails after it stopped a service
ends with one line for each: whether it runs again, whether ES is ready, or how
to start it; while an upgrade is cut off, only its rollback is the way back.
"Refused, nothing was changed" means that no service was stopped either.

A file is written whole or not at all: the tool writes it under a temporary
name (`.execution-substrate-new` at its end) and renames it. One that a killed
run left goes at the next write of that file, and a rollback clears those that
an upgrade left. The next `upgrade-nomad` or `run-window` removes, and names,
a backup that a killed upgrade had not finished.

### The one layout

Root runs Nomad and the window, and a rollback must be able to put back what an
upgrade replaced. The tool gets both from one layout of the host, the one that
`scripts/70_linux_setup.sh` makes, and handles no other:

- Nomad's program is `/usr/local/bin/nomad`. Its unit is
  `/etc/systemd/system/nomad.service`, which starts with the setup's line
  `# Managed by Execution Substrate scripts/70_linux_setup.sh.`, starts that
  program, and has no mask. No settings for it are beside it, in any folder
  where systemd looks for units (`systemctl show -p UnitPath`): under its name,
  another name of it, or for services in general (`service.d`), whether systemd
  has read them yet or not. No unit file of its name, or of the window's, is in
  a folder that comes before `/etc/systemd/system`. HashiCorp's apt package
  `nomad` is not installed;
- in `/etc/nomad.d`, `nomad.hcl` is the only entry whose name ends in `.hcl` or
  `.json`. Other files, such as `nomad.env`, `tls/` and older copies of
  `nomad.hcl`, may be there;
- `/opt/nomad` holds `data` and `alloc_mounts`, and `/opt/nomad/data` only what
  Nomad and the setup make there: `server`, `client`, `alloc`, `alloc_mounts`,
  `checkpoint-signature` and `execution-substrate-restart-pending`. Either may
  hold the `lost+found` of a disk;
- `/var/backups/execution-substrate-nomad-upgrade` holds only backups of this
  tool, named `<time>-<from>-to-<to>`;
- all these files and folders, whatever is in `/etc/nomad.d`, in `server` and
  `client`, in the backups and in `/opt/cni`, the files that `install-window`
  writes, whatever else is in `/usr/local/libexec/execution-substrate`,
  settings that an operator gave the window's units, the window's note and
  record in `/var/lib/execution-substrate-update-window`, the folders where
  systemd looks for units, and each folder that leads to one of them, from `/`
  on, are real files and folders, not links or special files. Each belongs to
  root, gives group and others no write, and has no ACL. None is immutable,
  append-only or, for a folder, read-only, and nothing is mounted on one,
  except on a folder that leads to them.

What a host lacks is no difference: Nomad may not be installed yet, and a
rollback makes a file or a state folder that is gone.

`upgrade-nomad`, `rollback-nomad`, `install-window` and `run-window` refuse a
host that differs, before they stop or change anything, and the output says how.
`check` names each difference. The upgrade looks once more when ES and Nomad are
stopped, just before it copies. The tool changes no such host itself; what to do
depends on the difference:

- a link, a mount, an entry that does not belong there, a mask, settings beside
  the unit or an attribute: undo it as the line says;
- something that another account can change: look at what it holds, and make it
  root's alone. That does not undo what the account did before. If you do not
  trust every account that could change it, set the host up again;
- HashiCorp's package, or a Nomad that someone installed by hand: set the host
  up again. The setup, too, stops on a host with a Nomad elsewhere than at
  `/usr/local/bin/nomad`.

### Nomad's release

One marked block of `scripts/70_linux_setup.sh` names the supported Nomad: the
version, the SHA-256 of HashiCorp's archive for amd64 and arm64, the program
`/usr/local/bin/nomad` and the unit `/etc/systemd/system/nomad.service`. It is
the release CI runs ES against, and a test holds it to `.github/workflows/go.yml`.
The setup installs it on a host without Nomad, and stops on a host with
another one: an older one at the same place must be moved by `upgrade-nomad`. It
does not install HashiCorp's apt package, because that package has no version in
this repository, restarts Nomad whenever apt upgrades it, and gives
`/etc/nomad.d` to another account each time
([configuration.md](configuration.md#nomad-requirements)).

`upgrade-nomad` refuses, before it changes anything, when

- the host has another layout (the section above), or no Nomad;
- the Nomad that runs is another program than the one its next start runs,
  because someone replaced the file. A restart would then give Nomad's state to
  the other program without a backup, so `run-window` refuses too, and `check`
  names the command that puts the old program back;
- Nomad or Docker is stopped, ES runs but is not ready, or a run is in progress;
- Nomad is newer than the pinned release, or an earlier upgrade was cut off;
- the Nomad that is there does not pass the proof of step 4, since a failure
  after the upgrade would then say nothing about the upgrade.

The observer token may belong to any account that `nomad_acl_setup.sh` gave it
to. It then

1. downloads the archive, checks it, and lets the new Nomad validate
   `/etc/nomad.d`;
2. stops ES, and refuses if ES was not ready just before, or ran at the start
   and is down now, because step 4 would then say nothing. If the note of an
   earlier run that did not end says that ES was ready then, it goes on, and
   step 4 waits for ES. It also refuses if Nomad ended or its program was
   replaced since the start. It stops Nomad and copies the program, the unit,
   `nomad.hcl` and Nomad's `server` and `client` state to
   `/var/backups/execution-substrate-nomad-upgrade/<time>-<from>-to-<to>`, which
   only root can open, because it holds Nomad's tokens. Once the whole copy is
   on the disk, the upgrade writes the manifest, which has the SHA-256 of each
   file and makes the backup complete;
3. replaces the program and the unit, and no other file;
4. starts Nomad, and requires that the program which then runs is the one just
   installed, with its version and with its state in Nomad's data folder, that
   ES's job shapes can be placed (`nomad_acl.py placement`), that access control
   is as designed (`nomad_acl.py check`), if ES ran before, that ES reports
   itself healthy and ready, and that Nomad still runs then.

If a step fails before the backup is complete, or a signal ends the command
before it stops ES, it removes the unfinished backup and starts what it
stopped. If anything fails after step 2, it puts the old Nomad back from the
backup and says so. If that fails too, the output names the `rollback-nomad`
command that repeats it, and no later upgrade starts before it has succeeded.
Once the old Nomad runs again, it is back: if ES's jobs still cannot be placed
on it, ES is not ready, or Nomad ends while ES starts, ES is started all the
same, the command fails and says what is wrong, and repeating the rollback would
not help.

A rollback first compares the backup with its manifest, and refuses a damaged
one, as it refuses another layout, before it stops anything. It can be repeated
as often as needed, also after it was cut off. It puts back Nomad's state, the
program, the unit and `nomad.hcl`, and is complete only when the Nomad that runs
is that program, with the old version and with its state in Nomad's data folder.
It restores the state as it was, since an older Nomad cannot read the state of a
newer one, and makes a data folder that is missing. So it forgets every job
since the upgrade, and every token: after a rotation (`nomad_acl_setup.sh
rotate`) since then, the rollback fails its proof, and the output names the
command that makes new tokens. The rest of `/etc/nomad.d` is in no backup and
stays as it is on the host: `nomad.env`, and the TLS files, because ES is pinned
to them. A rollback cannot ask a Nomad that hangs whether a run is in progress,
so it refuses; stop Nomad first (`sudo systemctl stop nomad`), and only Docker's
containers count. A Docker that does not answer must be restarted first. Backups
are kept until the operator removes them.

### The update window

`install-window` needs Ubuntu's `needrestart` and `unattended-upgrades`
packages. Ubuntu keeps installing its security updates every day. The window's
files change three things:

- `/etc/needrestart/conf.d/execution-substrate.conf`: `needrestart`, which
  restarts services after an update, leaves containerd, Docker, Nomad, ES, AGS,
  ARS, EGS, Vault and SPIRE running
- `/etc/apt/execution-substrate-daily-hold.conf`, which only the daily run
  reads: it holds back Ubuntu's `containerd` and `docker.io`, whose own
  installation restarts the service
- `/etc/apt/apt.conf.d/52execution-substrate-updates`: the daily updates are
  on, and never reboot the host

`execution-substrate-update-window.timer` runs `run-window` on Sundays at 04:00
and, as a retry, at 05:00, local time, from root-owned copies in
`/usr/local/libexec/execution-substrate`. Its unit makes no folder: the tool
makes `/var/lib/execution-substrate-update-window`, for its note and the time of
the last window that succeeded, after it has looked at the host. If a held
package has an update that `unattended-upgrade --dry-run` would install, the
window runs `unattended-upgrade` without the hold. It then restarts containerd,
Docker and Nomad, each only if it still runs files that an update replaced. It
also restarts Nomad when containerd or Docker started after it and within the
last two minutes: Nomad looks at Docker every 30 seconds, and until then it
answers for the Docker before. It then checks that ES's jobs can be placed, and
starts ES. A window that finds nothing to do stops nothing, one that has work
refuses while a run is in progress, and one that finds an upgrade cut off
refuses and names the rollback.

A window succeeds only when, at its end, containerd, Docker and Nomad run,
ES's jobs can be placed, and, on a host that has ES, ES runs, is ready and has
its Nomad token. That holds for every window, also one that finds nothing to
do. It starts what the note of a run that did not end names. It does not start
a service that was down before it, since an operator may have stopped it: it
fails and names the service, and so does `check`.

A host that is off on Sunday runs the window at its next start
(`Persistent=true`). ES may not become ready then until an operator has
unsealed Vault, and the window fails; run `run-window` once ES is ready.
Installing the window never starts it: `remove-window` removes the time systemd
remembers for the timer, and `install-window` does too when the timer is not
active.

The trade-off: a service named above can run up to a week with the old copy of
a library whose fix is already on disk, and a security update of Ubuntu's
containerd or Docker waits as long. In return no update cuts off a run. An
operator who cannot wait runs `run-window` at once. What stays by hand: a
restart of Vault, SPIRE, AGS, ARS or EGS that `check` asks for, a reboot, after
which Vault must be unsealed, and packages from other repositories than
Ubuntu's (`docker-ce`, `containerd.io`, `vault`), which no automatic update
covers and `check` compares with their repository.

`scripts/70_linux_setup.sh` installs the window on a new host.

Proof surface: `scripts/remote_alpha_host_updates_test.go` runs every command
on a stand-in host, with each refusal, a failure after each step, the rollback
and its repetition, signals, and every file of the window byte for byte;
`scripts/remote_alpha_host_updates_layout_test.go` changes one thing after the
other of the layout, wants each command that relies on it to refuse the host
untouched and `check` to name the difference, and holds the tool's own names of
the setup's places to the setup;
`scripts/remote_alpha_host_updates_stops_test.go` ends each command that stops
ES at every one of its steps, once by a kill and once by an error, does what
`check` then says, and wants the host whole;
`scripts/linux_setup_nomad_release_test.go` runs the setup's functions.

Non-claims: not a high-availability upgrade (ES is down for the minute or so an
upgrade or a window takes), not an update of ES's own services, not kernel live
patching, not a check that an update is good, and not a judgment of what
`nomad.hcl` or ES's own configuration say.

## Claims Schema v2 Move

`Bounded slice rule`: the one move of the Remote Alpha box from artifact
evidence claims schema `v1` to `v2`, which puts the publisher into the
artifact digest (`.docs/system_overview/contracts.md`, section 3). It goes in
this order:

1. With ES and AGS still on schema `v1`, carry the artifact revocations
   over: step 7 of `.runbooks/system/Governed Execution ES Revoke An Artifact
   Or Signer.md` (`scripts/internal/revocationcarryover`), until the command
   exits 0, restarting EGS and then ES after the digests it prints are added.
   Exit 0 also means that they are in effect: `egs.service` and `es.service`
   are active, ES started after EGS, and the running EGS serves every revoked
   digest in `egs.json`. Done later, an ES on schema `v2` would already admit a
   revoked artifact that its publisher published again.
2. Upgrade ES (section "Remote ES Binary Deployment Surface") to the schema
   `v2` commit. Then run step 7 again, and upgrade AGS (section "Remote
   Service Upgrade") only once it exits 0 again: that run shows that the upgraded ES
   started after EGS, and it catches a revocation added since step 1. From
   that run until AGS is upgraded, add no revocation; if one must be added,
   run step 7 again before AGS is upgraded. Until then nothing published is
   admitted, so that run comes before any artifact can run under schema `v2`:
   an ES on schema `v2` refuses every schema `v1` record, and an AGS on schema
   `v1` writes no other.
3. Publish again every artifact that callers still run, and give them the
   new artifact digests (`artifact_digest` in the publish response). The
   schema `v1` records stay in ARS, where ES refuses them with
   `artifact_evidence_invalid`; ARS's index needs no reset, because no schema
   `v2` digest equals a schema `v1` digest.

Workload grants match the publisher, the caller, the signer key ID, the
artifact type and the runtime profile, not an artifact digest, so they need
no change. A reliable-submit original retained from before the move fails its
recovery check (`OperationalDenied`, fail-closed); no production caller uses
that path. Rolling only one of the two upgrades back brings the gap of step 2
back; roll back both, and publish again under schema `v1`.

A rollback also drops every revocation added after the move. Such an entry
names a schema `v2` digest, and an ES on schema `v1` admits the same artifact
under its schema `v1` digest, from the record still in ARS or from a copy
published again (ES matches a revocation against the requested digest only).
So roll back in this order. Roll back AGS first: an ES on schema `v2` refuses
every schema `v1` record, so nothing the rolled-back AGS publishes is
admitted. Then run step 7 of the Revoke runbook with `-rollback`, built from
the commit ES runs before the rollback, until it exits 0. For each revoked digest whose record is
in schema `v2`, it prints the schema `v1` digest of the same payload digest,
artifact type and intent digest, derived by the rule ES on schema `v1`
applies; add each with step 2 of that runbook, and restart EGS and then ES.
That digest names every publisher's copy of that artifact under schema `v1`.
Do not derive it by hand: the rule hashes the JSON that Go's `encoding/json` writes, which escapes
`&`, `<`, `>`, U+2028 and U+2029, so a JSON text written by hand gives another
digest for such an artifact type. Only then roll back ES. From that run until
ES is rolled back, add no revocation. Once ES is rolled back, run step 7 with
`-rollback` once more, with the same build (the schema `v1` commit has no
carry-over command), and see exit 0: it shows that the rolled-back ES started
after EGS.

## Python In The Scripts

Every Python run that a script under `scripts/` starts, the remote alpha
scripts and the supported-local ones alike, starts in isolated mode:
`python3 -I`, and `#!/usr/bin/env -S python3 -I` as the first line of a
Python file. Without `-I`, Python puts the current folder (for a file, the
file's folder) first on `sys.path` and reads `PYTHONPATH`, the other
`PYTHON*` variables and the user's site-packages. A root run started from a
folder that another account can write would then import that account's
module in place of a standard one. The scripts' Python uses only the
standard library, so isolated mode changes nothing else.

`TestScriptsStartPythonInIsolatedMode` fails on every mention of Python
under `scripts/` that is not followed by `-I`. A child that a script's
Python starts with `sys.executable` counts too: `"-I"` must be the next
item of its argument list. The only exceptions are
mentions that run nothing: a `command -v` or `require_command` check, the
commands printed for the operator to run in the Infrastructure Manager
checkout on the Mac (they need `PYTHONPATH=src`), an image, package or
field name, and a message. The test lists each one with its reason. A line
that occurs more than once is listed once for each occurrence.

## Non-Goals

Remote Alpha 0.3 does not add:

- remote SSH install automation
- remote install commands
- remote host provisioning
- live remote host proof in this repository
- ES runtime semantic changes
- full remote CP
- remote Temporal
- HA
- object storage
- source/workspace sync model
- UI changes
