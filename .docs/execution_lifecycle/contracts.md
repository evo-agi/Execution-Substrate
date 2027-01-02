# Execution Lifecycle Contracts

## H/C/T integration candidate status and exact boundary (historical construction scope)

The following construction-stage disposition predates accepted integration I
and the completed original-checkout local cutover. It is retained for its
original source/evidence limits, not as today's source acceptance status. The
private admission binding v1 candidate is a separate, unaccepted and
runtime-unwired source slice; current public reliable-submit refusal and legacy
Submit behavior remain unchanged.

This uncommitted source is unaccepted. C's dated exact-source development acceptance and selected native evidence retain their original identities and limits; T is a preservation-only WIP, and its consumed one-time checkpoint exception confers no qualification or commit authority. This candidate requires changed-interaction review. Historical process `PARTIAL`, modeled ownership, compile-only results, operational key/topology/capacity/residence/reclamation gates, and publication limits remain open. Reliable submit remains runtime-unwired and unavailable.

For current unkeyed Submit, one execution/placement snapshot is captured after successful `prepareAdmission` and reused through resolution, materialization, and handoff, including one staging/results pair. It does not promise atomic concurrent configuration capture, a snapshot of earlier admission/trust/Vault/policy reads, or lifetime consistency for later Status/Logs/Result calls. Artifact, capability, target, and profile gates precede placement errors. T's semantic plan is admission-owned and separate from placement. C's complete archive scan, exact mount and custody modes, retained incomplete leaves/probe fixtures, mandatory result authenticator, authenticated final/record pair, and no in-place metadata repair govern this candidate. Result refuses an invalid existing pair without Nomad fallback or a success body; Status and Logs retain their documented Nomad projections and best-effort retention attempts. The three retention failure events contain the fixed message and validated public run ID only.

The paired-root topology contract is a **Bounded slice rule pending integrated review**. Retained roots and probe fixtures are a **Temporary compatibility edge** with capacity and sensitive-material residence costs. Governed whole-root reclamation is a **Reopened redesign seam** and remains unavailable. The six existing-host ES helper routes are retired tombstones; the separate operator-facade evidence cutoff does not retire underlying owner-local producers.

## 1. Purpose and status

This document defines the current ES lifecycle and public execution contract in the repository's bounded platform phase.

Some lifecycle endpoints are live today but intentionally bounded. This file is authoritative for current endpoint, response, error, and lookup semantics. `.docs/execution_lifecycle/design.md` is the higher-level lifecycle design map, and `.docs/execution_lifecycle/implementation.md` records lower-level implementation behavior.

The authoritative Workstream C classification of ES public execution surfaces,
admission composition, compatibility edges, and reopened seams lives in
`es_execution_admission_model.md`.

The standing Workstream C admission and custody rules are in
`.docs/standing_rules/execution_admission_and_custody.md`. This file holds the
detailed lifecycle contract for them.

The target submit idempotency, correlation and recovery contract seam is in
`submit_idempotency_correlation_and_recovery.md`. Its public/operational rules
remain target-only. Its bounded private codec-3 synthetic custody is source
behavior but changes no current endpoint, request/response, route, header,
error code, Nomad behavior or reliable keyed-submit availability.

The private `resolved-execution-plan-extraction-foundation` changes only the
internal current-Submit resolution boundary. It does not add or change a public
request field, response field, route, status, code, fixed error message,
producer declaration, configuration field, or reliable-submit behavior.

C0 is the docs and docs-contract-test gate for the ES-owned public
execution/admission/runtime model. It makes no runtime implementation changes,
and Workstream C implementation must not start until C0 docs and docs-contract
tests pass.

C2 is the tests/docs guardrail slice for submit and lifecycle projection. It
keeps `POST /v1/executions:submit` as the ES-owned async handoff through
Nomad, keeps the submit receipt bounded and free of Control Plane
attempt/review/checkpoint/finalization/intervention, approval,
hold/resume/reject, Temporal, or workflow grammar, keeps
`lifecycle_projection.source=nomad` with an opaque same-run
read-coordination `revision`, and preserves current status/logs/result/cancel
compatibility. It does not redesign runtime behavior.

C3 is the focused tests/docs guardrail slice for retained-result and
`authority_handoff` boundaries. C3 is guardrail work, not runtime redesign.
C3 pins that retained result bundles remain ES-owned opaque output artifacts
and that a client may materialize, review, checkpoint, and finalize retained
result contents semantically, but does not own the retained bundle as run-control
state. Retained result references, paths, manifests, archives, `.out` copies,
and materialized workspaces are evidence/projection or implementation detail,
not orchestration authority. `GET /v1/executions/{run_id}/result`
compatibility shape remains unchanged unless an explicit migration/versioning
plan exists. `authority_handoff` remains bounded non-secret runtime handoff
evidence only. `authority_handoff` never carries or implies live credentials,
Vault tokens, Codex credentials, leases, approvals, operator authorization, CP
workflow state, scheduler truth, or retained-result authority. Runtime
identity/Vault handoff remains workload-side and non-secret; ES does not
become a Vault token broker or Codex credential broker. `outcome_evidence`
remains bounded evidence/projection; current labels remain compatibility
surfaces. The `execution_substrate.runtime_profile` annotation remains
preserved unless an explicit migration/versioning plan exists.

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

C5 is the focused tests/docs guardrail slice for current
status/logs/result/cancel compatibility and non-authority posture. C5 is
guardrail work, not runtime redesign, live proof, or remote validation.
Status remains Nomad-backed lifecycle projection and evidence, not CP workflow
truth or ES lifecycle-store truth. Logs remain a bounded current
compatibility/evidence surface, not final log architecture, CP run-control
truth, or scheduler authority. Result remains opaque ES-retained output
delivery, not CP checkpoint, finalization, or review state. Cancel remains a
bounded ES/Nomad cancellation handoff, not CP intervention authority,
operator approval authority, or Temporal workflow truth. Status/cancel JSON
envelopes and successful logs/result headers must exclude CP run-control
grammar and live credential/security fields; logs/result bodies remain
payload/output surfaces governed by the existing compatibility contract and
must not be newly sanitized, interpreted, or promoted into authority.

C6 is ES's admission policy. It is a Workstream C admission extension and keeps
ES as the final admission-policy gate for ES-bound executions. A client may
preflight or render ES policy decisions, but no client is the final ES gate. IM
remains readiness, provenance, and diagnostics only. What ES may run is decided
by the owner policy: rules in Cedar that the owner signs and that ES evaluates
itself in the shared `:prepare`/`:submit` admission path (section 5D), under the
conditions of the
[Workstream D decision record](../standing_rules/workstream_decisions.md#workstream-d-decision-record).
It replaced the two content policies of ES Admission Policy Layer v0, which
compared text in one file of a script and protected nothing. ES records each
admission decision (section 5C). Policy denials use the existing redacted ES
error envelope with safe reason code and message only.

The owner policy decides who may run which package, with which limits, network
and mounts. It does not look at what a package does. Its claim is not universal
malware detection, complete command sandboxing, proof that all destructive
behavior is impossible, production endpoint security proof, runtime identity or
Vault proof, IM support-bundle proof, public/demo readiness proof, independent
audit proof, cancel/failure/intervention proof, CP-owned final ES policy,
IM-owned policy authority, or semantic understanding of all Control Plane
prompts, workspaces, scripts, retained bundles, logs, model outputs, or
generated artifacts.

The C6 workload-grant follow-up, decided in Workstream F slice F1, adds two
built-in ES admission policies that read owner grants from ES
deployment/admin configuration: `execution-substrate.admission.network-grant/v1`
(reason code `network_access_not_granted`) and
`execution-substrate.admission.workload-identity-grant/v1` (reason code
`workload_identity_not_granted`). Section 5B is their contract. The network
policy is implemented; the identity policy is not yet implemented and lands
with WI-3. Grants match exactly. They are fixed checks of ES, which no rule of
the owner policy can change or turn off (section 5D).

A consumer may use the accepted lifecycle surface, but its documents, probes, examples, and proof harnesses do not define ES lifecycle contracts. Control Plane, the first non-operator consumer, is retired. Any widening or breaking change must be planned in `PLANS.md` and the ES docs before implementation spreads outward.
Orchestration, workflow state, review, checkpoint, finalization, intervention, and operator-facing control semantics belong to a consumer, not to ES, and no consumer defines ES core contracts.
IM readiness/profile/support-bundle/provenance artifacts remain
evidence/projection/diagnostics only; they do not become ES or CP authority.
Maintenance Agent summaries remain scheduler/notifier/local-evidence outputs
only and do not define ES route semantics.

## 2. How to read this document

- **Observed current contract**: A public endpoint, response, error, or lookup rule enforced by the current Go code and tests.
- **Current contract invariant**: A current rule callers and upstream docs can rely on and that must not change silently.
- **Bounded slice contract**: A live contract rule that is intentionally narrow and should not be treated as permanent architecture by default.
- **Deliberate absence**: A lifecycle capability or response surface the current slice intentionally does not offer.
- **Reopened lifecycle seam**: An active lifecycle surface that `PLANS.md` and the redesign-phase docs explicitly keep open.

These labels are intentionally different. A contract may be live today, relied on now, and still explicitly bounded or reopened.

## 3. Endpoint inventory

| Endpoint | Purpose | Current status | Response type | High-level ownership note |
| --- | --- | --- | --- | --- |
| `GET /v1/executions:contract` | Return the narrow producer compatibility declaration for the current governed-execution contract | Active and bounded | `200` JSON `ProducerContractDeclaration` | ES-owned static compatibility declaration, not readiness or run authority |
| `POST /v1/executions:prepare` | Return bounded preflight success without creating execution state | Active and bounded | `200` JSON `PrepareResult` | ES-owned admission composition surface |
| `POST /v1/executions:submit` | Perform real execution submission | Active and bounded | `202` JSON `SubmitResult` | ES hands off to Nomad |
| `GET /v1/executions/{run_id}/status` | Return current execution status view plus bounded projection revision | Active | `200` JSON `ExecutionStatusResult` | Nomad-backed status projection through ES |
| `GET /v1/executions/{run_id}/logs` | Return execution logs | Active and bounded | `200` `text/plain` | Nomad-backed stdout retrieval through ES |
| `GET /v1/executions/{run_id}/result` | Return retained terminal result bundle | Active and bounded | `200` `application/gzip` | ES-owned retained opaque bundle for current static-script slice |
| `POST /v1/executions/{run_id}:cancel` | Request cancellation of a submitted execution | Active and bounded | `200` JSON `ExecutionCancelResult` | Bounded Nomad stop request through ES |

`POST /v1/executions:prepare` is a live public endpoint in the current repo. It must not be omitted from contract documentation just because it is bounded.

## 4. Caller authorization contract

**Observed current contract**

- All lifecycle/execution endpoints require an authenticated caller identity.
- The authenticated caller identity is defined once for all services by the
  caller authentication contract in
  `.docs/system_overview/contracts.md` section 3A: the verified client
  certificate carries exactly one URI SAN, and that URI is a conforming SPIFFE
  ID with a path in the trust domain `execution.internal` whose first segment
  is not `workload` in any letter case. Anything else, including a
  certificate with several URI SANs, a non-canonical path such as one with a
  trailing slash, or a workload identity such as
  `spiffe://execution.internal/workload/codex-agent`, is `401` before
  allowlist matching.
- Bootstrap PKI callers are rejected for execution operations.
- Accepted caller identities are the SPIFFE paths whose prefixes match `authorization.allowed_spiffe_path_prefixes` in ES config.
- Prefix matching is exact-or-subpath: a caller path is accepted only when it
  equals a configured prefix or starts with that prefix followed by `/`.
- ES startup config validation keeps those prefixes narrow. Each configured
  prefix must be a relative SPIFFE path prefix with at least two non-empty path
  segments, no leading or trailing slash, no `.` or `..` segment, and no first
  segment `workload` in any letter case, and every segment uses only the
  SPIFFE ID path characters, under the allowlist-prefix rule in
  `.docs/system_overview/contracts.md` section 3A.
- Single-segment prefixes such as `service` or `operator`, root-like prefixes
  such as `/`, and traversal-like prefixes are rejected because exact-or-subpath
  matching would make them broad namespace grants.
- The default example configs keep that allowlist operator-only:
  - `spiffe://execution.internal/operator/local`
- `.docs/system_overview/configuration.md`, section "Callers the repository's configs allow", lists every repo-owned config, script and runbook that adds a caller to the AGS and ES allowlists, and the callers each adds
- No repo-owned config adds a caller other than the operator. A second caller gets a narrow prefix with at least two segments, such as `service/release-bot`; a broad `service/` allowlist is not required
- The governed sequencing for a caller is producer contract compatibility check, AGS publish, ES `:prepare`, ES `:submit`, and then status/logs/result/cancel only for submitted runs.
- These caller rules apply to:
  - `:contract`
  - `:prepare`
  - `:submit`
  - `status`
  - `logs`
  - `result`
  - `cancel`

**Current contract invariants**

- Missing authenticated caller identity returns `401`.
- Bootstrap PKI callers return `403`.
- Authenticated callers outside the configured allowlist return `403`.

**Run submitter (current contract invariant)**

- Every run ES submits records its run submitter: the authenticated caller
  of the `:submit` that created it, as its canonical SPIFFE ID. A keyed run's
  submitter is the caller its claim is bound to.
- `status`, `logs`, `result` and `cancel` answer only the run's submitter.
  Any other allowed caller gets exactly the answer for a `run_id` that names no
  run, but for the one exception at the end of the next point. As a rule that is
  `404 execution_not_found` with the message `execution was not found`. For that
  caller ES reads no allocation, logs or result bytes, retains nothing and sends
  no stop request.
- When the run of another caller has a run record, ES takes the steps after
  reading that record with a `run_id` that it draws for this request and that
  names no run. So nothing that Nomad or a disk tells about the run can reach
  the answer. When such a run has no run record, ES looks up the run's own job,
  and for `result` opens the run's retained folder before and authenticates its
  record, when one exists. What keeps ES from reading one of these, such as a
  Nomad that breaks off its answer or a disk that answers no read, can then show
  that the run is there.
- ES records the submitter in three places. The first decides: ES's own
  [run record](run_record.md), which ES stores for each run that it admits,
  before it creates anything for the run or sends Nomad the job. The submitter
  that it names is the run's submitter, whatever the other two places say. A
  run that an ES from before the run record submitted has none, and neither has
  one whose record was lost with the installation database. For such a run the
  other two places decide.
- A run whose run record says that it was never taken does not exist for its
  submitter either: these four routes answer `404 execution_not_found`, and ES
  asks Nomad nothing about it. But an ES without submit configured answers
  `status`, `logs` and `cancel` with `503 execution_runtime_unavailable`, as it
  does for every `run_id`. The record says that a run was never taken once ES
  has stored that it did not try to send the run to Nomad. As long as the record
  does not say so, the submitter may ask about the run, whether its handoff is
  confirmed or not.
- ES holds the run records in memory. It reads them from its installation
  database when it starts, and does not start when it cannot. From then on it
  takes over each change once it knows that the change is stored. So these four
  routes wait for no disk under `state.dir`, and for no other request that
  stores something there, to learn what the run record says. After a write whose
  outcome ES could not tell, the database can hold that change while these
  routes do not know it, until ES is started again (section 5C). Were ES ever
  unable to read a record, they would answer every caller `503
  execution_runtime_unavailable`, and ES would ask Nomad nothing.
- The other two places are the job and the retained result. The Nomad job ES
  registers carries the submitter's SPIFFE ID in its job meta under
  `execution_substrate.run_submitter`. Only ES's Nomad token, and the
  host's root-only Nomad management token, may write jobs in ES's Nomad
  namespace, so that value is ES's own record; the workload can
  read it, as it can the rest of its job meta (`NOMAD_META_` environment
  variables). The retained-result record `result.commit.v3` carries the
  SHA-256 of the submitter's SPIFFE ID under its HMAC (section 9), so
  `result` keeps answering the submitter, and only the submitter, after
  Nomad has removed the job. ES serves a retained result only when both this
  record and the run record, where there is one, name the caller.
- `:submit` refuses, before any staging or Nomad effect, a request whose
  context carries no authenticated caller. Through the API that cannot
  happen.
- A job without that meta belongs to a run that an ES from before this
  rule submitted, before the rule took effect or during a rollback to such
  an ES (see the bullet on rolling ES back, below). It has no recorded
  submitter and answers `execution_not_found` to every caller, the caller
  that submitted it included. A result with only a `result.commit.v1` record was retained by
  such an ES and is never served: while Nomad holds a job that names the
  caller as its submitter, that caller gets `result_unavailable` (section
  9), and every other answer is `execution_not_found`. ES migrates, repairs
  and deletes nothing: the operator can still read them on the host.
- No caller may act on every run, the operator's identity included. To stop
  another caller's run, such as a revoked caller's, the operator stops its
  Nomad job on the host (runbook "Governed Execution ES Revoke An Artifact Or
  Signer", step 5).
- The term is run submitter, not run owner, so that a later rule can add a
  run owner distinct from the submitter, for example when a proxy submits
  for someone else. No such owner exists today: access follows the submitter
  only.
- Rolling ES back to a build from before this rule undoes it until ES is
  upgraded again: the older ES answers every run to every allowed caller,
  and it reads only `result.commit.v1` records, so a result retained under
  `result.commit.v2` or `result.commit.v3` answers `result_unavailable` on it.
  The older ES neither changes nor replaces such a record, so after the
  upgrade those results answer their submitters again. What the older ES did
  stays after the upgrade: the runs it submitted have no run submitter, and the results
  it retained have only a `result.commit.v1` record, so they answer as the
  bullet on a job without that meta says, to their submitter too.
- Limits: the timing of these answers is not claimed to be the same. A name
  issued again to another holder would get the name's earlier runs, so a revoked
  name is never issued again.

**Response semantics**

- Authorization failures are plain-text responses, not JSON lifecycle error payloads.
- Once authorization succeeds, endpoint failures are returned as JSON `ErrorResponse` payloads except for successful `logs`, which returns `text/plain`, and successful `result`, which returns binary `application/gzip`.

## 4A. Producer Contract Declaration

### Purpose

`GET /v1/executions:contract` returns a non-secret, non-run-specific declaration for the current governed-execution producer compatibility surface.

It exists so a client or an infrastructure manager can fail fast when a pointed-at ES instance does not declare the current producer contract before a high-value run is submitted.
`GET /v1/executions:contract` remains a narrow producer compatibility
declaration, not health, submit readiness, run authority, or a general
capability registry.

### Response contract

**Observed current contract**

Successful response is `200` JSON with these fields:

- `schema_version = "execution-substrate.producer-contract/v1"`
- `service = "execution"`
- `governed_execution`
  - `contract = "governed-execution-producer/v1"`
  - `enabled`
  - optional `disabled_reason`
  - `runtime_profiles`
  - `outcome_evidence`
- `non_authority`

The `outcome_evidence` declaration says that the current governed-execution producer contract requires:

- status JSON to include `outcome_evidence`
- cancel JSON to include `outcome_evidence`
- successful logs responses to preserve `text/plain; charset=utf-8` and expose outcome evidence through `Execution-Substrate-Outcome-*` headers
- successful result responses to preserve `application/gzip`, expose outcome evidence through `Execution-Substrate-Outcome-*` headers, and say how the workload ended in `Execution-Substrate-Workload-End` (section 9)

Whether a log is complete is not part of this declaration; every successful logs response says it in the header `Execution-Substrate-Logs-Complete` (section 8).

The declared evidence labels are the current bounded vocabulary:

- status observations from Nomad: `nomad_job_projection`, `nomad_projected_allocation`, and `nomad_task_state_projection`
- cancel receipt observation from Nomad: `nomad_stop_request_accepted`
- logs observation from Nomad: `nomad_task_stdout` with access class `plaintext_stdout`
- result observation from the ES retained-result store: `retained_result_bundle` with access class `opaque_result_bundle`

When ES submit configuration is absent, `governed_execution.enabled` is `false` with `disabled_reason = "submit_not_configured"`. This is an early compatibility failure for current live governed-execution clients; it is not a health failure.

Runtime-profile entries are configuration-aware:

- `static-script/default` is `enabled` only when submit is configured
- `agent/v1` is `enabled` only when submit is configured and `execution.runtime_profiles.agent.enabled=true`

Runtime-profile disabled reasons are part of the current declaration shape:

- when submit configuration is absent, governed execution is disabled with `disabled_reason = "submit_not_configured"` and each declared runtime-profile entry is disabled for the same reason
- when submit configuration is present but the agent profile is not enabled, its entry is disabled with `disabled_reason = "profile_not_enabled"`

### Current contract invariants

- The declaration is read-only and non-secret.
- The declaration is served only after the same authenticated caller and configured SPIFFE allowlist check used by the execution and lifecycle API.
- The declaration is not service health, submit readiness, artifact-specific admission proof, run existence proof, lifecycle state, lifecycle write coordination, credential possession, policy approval, or scheduler API.
- The current `non_authority` classifications include `not_service_health`, `not_submit_readiness`, `not_artifact_admission_proof`, `not_run_authority`, `not_run_existence_proof`, `not_lifecycle_truth`, `not_lifecycle_write_coordination`, `not_credential_truth`, `not_policy_truth`, and `not_scheduler_api`.
- The declaration must not expose Nomad job IDs, allocation IDs, task IDs, host paths, result filesystem paths, Vault tokens, Codex credential material, JWT-SVIDs, leases, or policy approval state.
- Consumers may use the declaration as an early compatibility gate by requiring `governed_execution.contract = "governed-execution-producer/v1"`, `governed_execution.enabled = true`, and mandatory status/cancel/logs/result outcome-evidence surfaces.
- Consumers must still use `/health`, submit-readiness checks, and `:prepare` for service health, environment readiness, and artifact-specific admission proof.

### Target reliable-submit producer sub-contract selection

**Target-only public selection; not implemented by the current server**

The current producer-contract outer identity remains
`execution-substrate.producer-contract/v1`, and the current governed-execution
contract remains `governed-execution-producer/v1`.

A later implementation may add one explicitly named and versioned
reliable-submit producer sub-contract under the governed-execution declaration.
That addition is narrow and additive to the current declaration. It declares
only the reliable-submit contract family/version supported, whether reliable
submit is enabled for this installation, a bounded safe unavailable or disabled
reason, request and response schema identifiers, the minimum safe
request-contract discriminator required by a reliable client, supported
recovery modes, the installation identifier that keyed requests name (selected
in section 18 of
[the submit and recovery contract](submit_idempotency_correlation_and_recovery.md)),
and non-authority labels.

The target reliable-submit producer sub-contract name is `reliable_submit`.
The reliable contract identifier is
`execution-substrate.reliable-submit/v1`. The reliable request schema
identifier is `execution-substrate.reliable-submit-request/v1`. The mandatory
request-body discriminator is the top-level `reliable_submit` object. The
later producer declaration should follow the current narrow style: a `schema`
object that names the reliable-submit contract
([naming rules](../system_overview/naming.md) section 5), `enabled`,
`disabled_reason` when disabled, request and response schema identifiers in
that object's form, required discriminator, supported recovery modes,
the installation identifier, and non-authority labels. It must not freeze a redundant
enabled/status/reason triple, and transient store health must not become
producer-contract truth.

The reliable-submit producer sub-contract is not a generic `capabilities` map,
feature registry, plugin registry, cross-service probing framework, health
check, submit-readiness proof, admission proof, run authority, run existence
proof, lifecycle truth, scheduler API, or execution permission.

Reliable clients must treat this declaration as a preflight compatibility gate
only. They must authenticate, read the producer declaration, require the exact
reliable-submit sub-contract and enabled status, and then submit a structurally
distinct reliable request body. The declaration alone is not sufficient opt-in;
the request body discriminator remains an independent fail-closed gate.

Section 18 of
[the submit and recovery contract](submit_idempotency_correlation_and_recovery.md)
selects the public response schema identifier and the `schema` object that
carries it, the `schema` objects of the keyed request (all but the name of its
invocation's format), the public error vocabulary, the recovery mode (resend,
no query route) and the enablement behavior (commissioning is the switch); none
of them is implemented yet.
The current producer declaration has no implemented reliable-submit
sub-contract.

### Error contract

| Outcome | HTTP | Current code / class |
| --- | --- | --- |
| Missing authenticated caller | `401` | plain text |
| Disallowed or bootstrap caller | `403` | plain text |

### Bounded slice notes

**Bounded slice contract**

- The declaration is a narrow compatibility-gate surface for the current governed-execution producer path.
- It describes the current producer contract; it does not create a broad capability registry or a cross-service probing framework.
- It does not replace the existing submit-ready operator checks.

### Reopened seams

**Reopened lifecycle seams**

- The long-term ES public execution shape remains reopened.
- The declaration is retained as current compatibility support while the request, runtime-profile, lifecycle, and evidence vocabularies remain bounded.

## 4B. Runtime profile compatibility matrix

This matrix records the current runtime-profile vocabulary and adjacent
runtime-profile-looking values. It is a compatibility cleanup, not a final
runtime-selection design.

| Surface or value | Current classification | Current behavior | Non-claim |
| --- | --- | --- | --- |
| `execution_substrate.runtime_profile` | `Temporary compatibility edge` | The only current request annotation key for opt-in runtime-profile selection. Omitted or empty keeps the default current `static-script` runtime behavior. | Not the final runtime-profile selection model, not a shared-kernel grammar, and not CP workflow authority. |
| omitted or empty `execution_substrate.runtime_profile` | `Bounded slice rule` | Accepted. Resolves to the current default runtime name `static-script/default` and uses `execution.base_image`. | Not a package-kind redesign, not proof that every advertised runtime profile can prepare, and not a final default-runtime vocabulary. |
| `static-script/default` | `Bounded slice rule` | The current default runtime name, used in producer declarations, submit metadata, and `authority_handoff`. It is selected by omitting the annotation or leaving it empty; current source does not treat a non-empty annotation value of `static-script/default` as a separate opt-in selector. | Not the final package model and not a promise that the explicit annotation value is accepted unless a future ES-owned migration documents that change. |
| `agent/v1` | `Bounded slice rule` | Accepted only as an explicit opt-in annotation when submit is configured, `execution.runtime_profiles.agent.enabled=true` and the artifact is `static-script`. The run gets the agent container of section 6 (agent runtime profile): an image pinned by digest, a read-only root file system, the owner's caps on time, CPU, memory and processes, and no workload identity, workload-zone Vault settings or SPIRE socket. Until WI-4 it gets no network either: an artifact whose signed evidence has `network_access=true` is refused with `403 network_access_not_granted` (section 5B). | Not the default runtime model, not a sandbox for hostile code beyond the container boundary, not an identity, credential or egress decision, and not evidence that the image holds a particular agent. |
| `execution.runtime_profiles.agent.*` | `Bounded slice rule` | ES deployment/admin config that enables the agent profile, names its image by digest, and sets the owner's maxima for time, CPU, memory and processes (section 6, agent runtime profile). | Not a public runtime-profile name, not request grammar, and not a capacity reservation. |
| any other non-empty value, the retired `control-plane-normal-shell/v1` included | `Rejected/unsupported` | Rejected by `:prepare` and by the configured `:submit` path as `unsupported_runtime_profile` before run ID creation, staging, or scheduler handoff. | No fallback profile is selected. |
| long-term runtime-profile vocabulary, runtime identity handoff owner, and workload-zone runtime-config owner | `Reopened redesign seam` | Remain open beyond the current default runtime behavior. | This cleanup does not settle final package layout, DTOs, runtime identity, workload-zone config, credential acquisition, or final runtime vocabulary. |

Runtime-profile public surfaces remain non-secret. Producer declarations expose
only profile names, status, disabled reasons, and outcome-evidence declarations.
`authority_handoff` may expose only the documented non-secret runtime profile,
workload identity endpoint, workload-Vault metadata, and
runtime-config digest; for an `agent/v1` run it exposes the runtime profile and
the absence of an identity (section 7). Runtime-profile fields must not expose
private keys, PEM bodies, raw cert bodies, env values, endpoint secrets,
TLS/SPIFFE/Vault material beyond documented safe labels, raw logs,
support/retained/proof payloads, unsafe paths, or CP workflow, review,
checkpoint, and finalization fields.

## 5. Prepare contract

### Purpose

`POST /v1/executions:prepare` returns bounded preflight success for a requested artifact execution without creating execution state.
`POST /v1/executions:prepare` remains bounded preflight and creates no run
object or scheduler handoff.

### Request contract

**Observed current contract**

- Request body is JSON using the current shared execution request shape also used by `:submit`.
- The current top-level request includes:
  - `schema_version`
  - `invocation`
  - `mode`
  - `timeout_seconds`
  - `resources`
- The current invocation payload includes:
  - `schema_version`
  - `artifact_digest`
  - `derivation_spec_digest`
  - `output_id`
  - optional `argv`
  - optional `env`
  - optional `mounts`
  - optional `annotations`
- The only currently defined runtime-profile annotation is `execution_substrate.runtime_profile`. Omitted or empty keeps the default current `static-script` runtime behavior; `agent/v1` opts in to the agent runtime profile (section 6).

**Current contract invariants**

- ES accepts a `:prepare` or `:submit` request body of at most 262,144 bytes (256 KiB, `es/admission.MaxRunRequestBytes`), the bound it gives each JSON answer from ARS and EGS, and refuses a longer one with `413 request_too_large` before it decodes it, having read none of the body when the request declares a longer `Content-Length`, and otherwise at most one byte past the limit. Of a refused body that declares no length, Go's HTTP server may then read and discard up to 524,289 more bytes (2 × 256 KiB + 1); it reads no more than that, and closes the connection if the body is longer. Large inputs go in the artifact payload or a mount, not in `argv`, `env` or `annotations`.
- `invocation.artifact_digest` must be a labeled SHA-256 digest: `sha256:` and 64 lower-case hex digits, with no white space before or after.
- `invocation.derivation_spec_digest` must be a labeled SHA-256 digest in that same exact form.
- `invocation.output_id` is required and is at most 256 bytes. ES refuses a longer one with `400 invalid_request` before it reads the artifact. Nomad puts it, as job meta, in the environment of the run's processes, so with one longer than Linux takes there Nomad would take the run and it could never start.
- `invocation.derivation_spec_digest` and `invocation.output_id` are the only currently shared derivation authorization inputs ES compares against aggregate artifact evidence during `:prepare`.
- `timeout_seconds` must be non-negative and at most 2,147,483,647, on every runtime profile.
- If `resources` is present, CPU must be greater than zero and `memory_mb` must be at least 10, the least memory Nomad registers a task with. Each is at most 2,147,483,647, on every runtime profile.
- On `agent/v1`, `timeout_seconds` and `resources` are also held to the owner's maxima, and a value left out means the maximum (section 6, agent runtime profile). `static-script/default` has no owner maxima: `timeout_seconds` of zero means no time limit there.
- If `mode` is present, it must be `sync` or `async`.
- `invocation.output_id`, every `argv` element, every environment key and value, and every mount target path must not contain `${`, `%{` or a NUL byte. Nomad's client evaluates `${...}` and `%{...}` in each string of a task's driver configuration as an HCL template (with node attributes, node metadata, the task environment and a set of functions), rewrites the escapes `$${` and `%%{`, and replaces `${name}` in environment and meta values; no process can receive a NUL byte. ES refuses such a request with `400 invalid_request` before anything is staged or sent, so the workload receives exactly the strings ES admitted. Other control bytes are passed on as written.
- Every `argv` element and every mount target path must also be in Unicode Normalization Form C, must hold only code points that are assigned in the Unicode version of ES's normalization tables (today 15.0.0), and must not begin with a byte order mark (U+FEFF). Nomad's client parses each string of a task's driver configuration with HCL, which drops a byte order mark at the start of a string and holds every string in Normalization Form C, so it would pass such a string on in another form than ES admitted, and two mount targets that differ only in normal form would be one path for the container. A string that holds only assigned code points and is in Normalization Form C stays unchanged under every later version of the normalization tables. ES refuses such a request with `400 invalid_request` before anything is staged or sent. Environment keys and values and `invocation.output_id` are not parsed that way and are not held to this rule.
- Each `argv` element and each environment entry (the key, an equals sign and the value) is at most 131,071 bytes, the longest single argument or environment entry with which Linux starts a program (`MAX_ARG_STRLEN`, 32 pages of 4 KiB, less the closing NUL). ES refuses a longer one with `400 invalid_request` before anything is staged or sent, because Nomad would take the run and it could never start. Larger data goes in a mount.
- The artifact's signed runtime interface, `claims.admission.execution.runtime` in the aggregate evidence, is the only source of what a caller may set in `invocation.env` or mount through `invocation.mounts`. Neither the request nor ES configuration widens it. ES applies the rules below in the shared admission path, so `:prepare`, `:submit` and every other path that admits a request apply them alike.
- Every environment key must be a portable name: an ASCII letter or underscore, followed by ASCII letters, digits and underscores. A key outside that form could carry an equals sign, which ends the name in the environment string the container receives, so a key such as `VAULT_ADDR=x` would set a reserved variable.
- Environment keys must not use reserved keys, whether or not the artifact declares them. ES matches reserved keys with ASCII letters folded to upper case, so `http_proxy` is reserved with `HTTPS_PROXY`. The reserved keys are:
  - ES's own runtime and control-plane keys: `PROJECT_NAME`, `ENVIRONMENT`, `PLATFORM`, `GUID`, `SERVICE_ID`, `SESSION_ID`, `PARENT_SESSION_ID`, `TRACEPARENT`, `EXEC_SVID_PATH`, `VAULT_AGENT_TOKEN_PATH`, `VAULT_ADDR`, `VAULT_CACERT`, `VAULT_NAMESPACE`, `SSL_CERT_FILE`, and every key starting with `EXEC_`;
  - the keys the GNU C library removes before it starts a set-user-ID program (glibc 2.42, `sysdeps/generic/unsecvars.h`), and every key starting with `LD_`, the dynamic loader's keys;
  - the keys sudo 1.9.16p2 removes from the environment of every command it runs (`plugins/sudoers/env.c`, `initial_badenv_table`, the entries that apply on Linux), and the entries sudo's development branch adds to that table after 1.9.16p2 (read on 2026-11-26): `_JAVA_OPTIONS`, `CLASSPATH`, `PYTHONSTARTUP`, `NODE_OPTIONS`, `NODE_PATH`, `GIT_SSH_COMMAND`, `GIT_CONFIG_*` and `GCONV_PATH`, which the glibc list above already holds. The 1.9.16p2 wildcard entries `LD_*`, `_RLD*` and `KRB5_CONFIG*` become the prefixes `LD_`, `_RLD` and `KRB5_CONFIG`. The later `GIT_SSH_COMMAND` and `GIT_CONFIG_*` fall under the wider prefix `GIT_`, because Git reads many `GIT_` keys that run commands or change TLS verification, and the later `PYTHONSTARTUP` under the prefix `PYTHON` below. sudo's bash-function entry becomes the prefix `BASH_FUNC_`, the form in which current bash imports a function; such a key also fails the portable-name rule. These keys include shell startup files and options (`ENV`, `BASH_ENV`, `SHELLOPTS`, `PS4` and others) and the best-known module-path and option keys of Python, Perl, Ruby, Node.js, Java and Git. They do not include every such key; the families below add more;
  - `PATH`, which decides which program a command name or a `#!/usr/bin/env` line runs; `HOME`, which decides where programs read per-user startup and configuration files, such as Python's user site directory and its `usercustomize` module; and `JDK_JAVA_OPTIONS`;
  - every key starting with `PYTHON`, because CPython reads many such keys to load code or change how it runs;
  - the keys that send the run's traffic through a host the caller chooses or exempt hosts from a proxy (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `FTP_PROXY`, `NO_PROXY`), change which certificates the run trusts (`SSL_CERT_DIR`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `NODE_TLS_REJECT_UNAUTHORIZED`), or write its TLS session keys to a file (`SSLKEYLOGFILE`);
  - whole families whose keys load code, name a program or a configuration file, or change TLS trust, the address a client talks to or its credentials. A family is reserved as a whole, so that the list does not have to keep up with each program's next key: every key starting with `VAULT_` (the Vault client), `XDG_` (per-user configuration directories, which stand in for `HOME`), `OPENSSL_`, `NPM_CONFIG_` (npm reads its settings in either letter case), `NOMAD_` (the scheduler's task variables), `CODEX_` or `OPENAI_` (the agent CLI the control-plane image installs), `PIP_`, `PYTEST_`, `PERL`, `RUBY`, `GEM_`, `BUNDLE_`, `JAVA_`, `MAVEN_`, `GRADLE_`, `DOTNET_`, `CORECLR_`, `COMPLUS_`, `PHP`, `LUA_`, `CARGO_`, `RUSTUP_`, `RUSTC`, `CGO_` (cgo's compiler and linker flags), `PKG_CONFIG` (the pkg-config program a cgo build runs, and the keys that choose the `.pc` files that give it flags and libraries), `DOCKER_`, `SSH_`, `GRPC_` or `CURL_`;
  - single keys of the same kinds that no list above names and no prefix covers: `WORKLOAD_VAULT_INSECURE_SKIP_VERIFY`, which the repository's own Vault login code reads to skip the TLS check; client configuration files (`WGETRC`, `NETRC`, `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, `KUBECONFIG`, `GNUPGHOME`); other proxies and trust stores (`WS_PROXY`, `WSS_PROXY`, `RSYNC_PROXY`, `SOCKS_PROXY`, `AWS_CA_BUNDLE`); Node.js keys that load or write files (`NODE_REPL_EXTERNAL_MODULE`, `NODE_COMPILE_CACHE` and others); the option keys of other Java virtual machines; Python environments and settings modules (`VIRTUAL_ENV`, `DJANGO_SETTINGS_MODULE`); programs that other programs start by name (`SHELL`, `PAGER`, `EDITOR`, `VISUAL`, `BROWSER` and others); the module paths and profiles of R and Tcl; build and archive tool options and helper programs (`MAKEFLAGS`, `TAR_OPTIONS`, `LESSOPEN`, `CC`, `CFLAGS`, `RUSTFLAGS` and others); the Go toolchain keys that choose which toolchain, compiler or helper command runs, where modules, sources and build results come from or go, or how the toolchain builds and fetches (`GOROOT`, `GOPATH`, `GOCACHE`, `GOCACHEPROG`, `GOAUTH`, `GOWORK`, `GOFLAGS`, `GOTOOLCHAIN`, `GOPROXY`, `GOEXPERIMENT`, `FC`, `PKG_CONFIG` and others, every such key `go help environment` lists in Go 1.26.5), and `GODEBUG` and `GOTRACEBACK`, which change how ES's own Go supervisor runs in the container; the GNU C compiler's keys that choose the programs it runs, the headers and libraries it builds with, extra options, or a file it writes with text the caller chooses (`GCC_EXEC_PREFIX`, `COMPILER_PATH`, `LIBRARY_PATH`, `LPATH`, `CPATH`, `C_INCLUDE_PATH`, `CPLUS_INCLUDE_PATH`, `OBJC_INCLUDE_PATH`, `OBJCPLUS_INCLUDE_PATH`, `MSP430_GCC_INCLUDE_DIR`, `VSB_DIR`, `GCC_COMPARE_DEBUG`, `DEPENDENCIES_OUTPUT`, `SUNPRO_DEPENDENCIES`, `MAKE`, which names the program gcc's link-time optimizer runs for a parallel link, and `CXX_MODULE_MAPPER`, whose `|program` form names a program the C++ compiler starts: every such key a GCC program reads that the GCC 14.2.0 manual, `gcc/doc/gcc.texi` and the files it includes, names in any section, not only in its section on environment variables, and the two that gcc's driver and preprocessor read and the manual leaves out, `LPATH` and `OBJCPLUS_INCLUDE_PATH`); and `TEXTDOMAINDIR`, `TEXTDOMAIN` and `LANGUAGE`, the directory, domain and language list bash reads the translations of `$"..."` strings from, which it expands as double-quoted text, so a catalog the caller chooses could run commands in a script that translates its messages. Upstream glibc's gettext (`intl/dcigettext.c`, read in 2.39 and 2.42) skips a `LANGUAGE` entry that holds a path only in set-user-ID programs, so such an entry can name a catalog outside the directory; one Ubuntu build of glibc 2.39 ignored such entries, but the backstop does not rest on one build;
  - every key that ends in `INSECURE_SKIP_VERIFY`, a switch named after InsecureSkipVerify, the setting of Go's TLS library that turns off the certificate check, so that a workload's own switch of that name is reserved without being listed: the repository's Vault login code reads `WORKLOAD_VAULT_INSECURE_SKIP_VERIFY` and the legacy reference workload reads `REFERENCE_VAULT_INSECURE_SKIP_VERIFY`.
  The exact list is `reservedRuntimeEnvKeys`, `reservedRuntimeEnvPrefixes` and `reservedRuntimeEnvSuffixes` in `es/admission/service.go`, and `TestReservedEnvironmentKeySetIsPinned` pins it. It is a backstop for a publisher's mistake, not the boundary: no list can name every variable every program reads. The boundary is the allowlist in the next rule. Some keys of these kinds stay open on purpose. `LANG` and `LC_ALL` stay open: glibc refuses a locale name that climbs out of the locale directory and looks a name up only under that directory unless `LOCPATH`, which is reserved, is set (`locale/findlocale.c`), so they select only installed locales. `GOOS`, `GOARCH` and the other target keys, `GO111MODULE` and `GOFIPS140` choose only among code the artifact or the Go toolchain already holds. gcc's `SOURCE_DATE_EPOCH` and `GCC_EXTRA_DIAGNOSTIC_OUTPUT` change only a timestamp and the text of its diagnostics. The gcc keys above are the ones a GCC program reads: keys the GCC manual names that a program built with gcc reads when it runs, such as the sanitizer runtime's `ASAN_OPTIONS` and the coverage runtime's `GCOV_PREFIX`, are outside that class and are not reserved.
- Every environment key must be one the artifact declares in its signed `environment_variables` list, compared byte for byte with the declared entries after surrounding white space is trimmed from them, the form the evidence canonicalization signs. An empty or absent list admits no caller environment key. A publisher that declares a key accepts any value a caller ES admits gives it.
- If mounts are provided, they must satisfy the current mount contract:
  - artifact-backed, with `source.artifact_digest` a labeled SHA-256 digest in that same exact form
  - read-only
  - absolute cleaned target paths
  - target paths under `/execution/mounts`
  - each target path at most 512 bytes long, and each name in it at most 255 bytes, the longest name Linux creates. The whole path is held far below the 4,095 bytes Linux takes, because Docker creates the target below the container's root folder on the host, whose own path counts too, and the workload opens files below the target. The record of admission decisions names target paths too (section 5C).
  - no overlap between mount targets
  - each target path one the artifact declares in its signed `mount_targets` list, compared byte for byte with the declared entries after surrounding white space is trimmed from them. An artifact that declares no mount target admits no caller mount, and a declared target that breaks the rules above can never be used. A declared target admits a mount of any artifact that passes evidence and runtime-trust checks, whoever published it: the declaration says where the artifact reads caller-supplied files, not whose files it trusts.
- A request whose `invocation.artifact_digest` or `invocation.derivation_spec_digest` is not a labeled SHA-256 digest in that exact form is refused with `400 invalid_request` in `validatePrepareRequest`, before ES asks EGS or ARS, reads any evidence, stages anything or contacts Nomad. A request whose mount `source.artifact_digest` is not a labeled SHA-256 digest in that exact form is refused with `400 invalid_request` in `validateInvocationAgainstManifest`, after ES verifies the artifact evidence and before it reads the payload or any mount artifact, stages anything or contacts Nomad. A request that breaks a rule on environment keys or mount targets is refused with `400 invalid_request`, except overlapping mount targets, which keep `409 mount_conflict`. ES refuses it after it verifies the artifact evidence and before it reads the payload or any mount artifact, stages anything or contacts Nomad. ES checks environment keys in byte order of the key and reports the first that fails.
- `invocation.argv` is not bounded by a declaration. The arguments go to the artifact's own entrypoint, and the artifact's code decides what they mean: an artifact that runs its arguments as a command lets every caller ES admits run that command with the artifact's network access and identity.
- Every `invocation.env` key and value and every `invocation.argv` element goes into the job that `:submit` registers with Nomad. Nomad keeps that job, and shows it to every Nomad token that may read ES's jobs, until it collects the job: in the supported Nomad configuration, at least 24 hours after the job ends (`job_gc_threshold`, [configuration](../system_overview/configuration.md#nomad-requirements)). Nomad's data directory on the host can keep them longer, in its Raft log and snapshots, which Nomad trims by count, not by age. So a secret never goes in `env` or `argv`: the workload reads it from Vault with its own identity (section 14).
- A request leaves `execution_substrate.runtime_profile` out, or empty, to run on `static-script/default`, or names `agent/v1` where the owner has enabled it. Any other value fails during `:prepare` before any run ID exists.

### Response contract

**Observed current contract**

Successful response is `200` JSON with these contract fields:

- `success`

### Current invariants

**Current contract invariants**

- `:prepare` reads the registered artifact discovery record from ARS and follows it to the aggregate artifact-evidence blob.
- `:prepare` treats the ARS discovery record as an upstream discoverability
  input, not as ES public execution grammar.
- `:prepare` requires aggregate artifact evidence and verifies that record before success.
- `:prepare` does not require ARS descriptor or manifest support data on the
  current hot path.
- `:prepare` verifies publish-time evidence and EGS runtime-trust constraints before success.
- `:prepare` uses only the narrow shared execution/runtime claims ES currently enforces from aggregate artifact evidence: runtime env allowlist, declared mount targets, required capabilities, `target_platform`, and `network_access`.
- `:prepare` resolves workload-zone vault information through the configured workload-zone Vault config reference and ARS before success.
- `:prepare` evaluates the network grant policy of section 5B after the
  workload-zone Vault config read and before the owner policy: signed
  `network_access=true` needs a workload grant that names the run's
  publisher and its authenticated ES caller and grants an egress lane, and
  is otherwise refused with `403 network_access_not_granted` before any
  payload read. `:submit` evaluates it again in the same place.
- `:prepare` asks the owner policy of section 5D whether the run may run and,
  for a run that gets a network, whether it may use it. What no rule permits is
  refused with `403 owner_policy_refused` before any payload read. `:submit`
  asks again in the same place, and also about each mount.
- `:prepare` then reads the payload of a `static-script` once, through the
  explicit ARS payload digest carried by the discovery/evidence relationship
  already cross-checked by admission, and checks its shape (below).
- `:prepare` verifies every ARS blob it reads by digest, including the
  aggregate evidence, the workload-zone Vault config, and the payload, against
  the requested digest before using it (section 5A). The
  discovery record is read by artifact digest and is not verified; section 5A
  states what binds it.
- The Workstream E E0 decision in
  `.docs/system_overview/runtime_config_ownership.md` classifies this path:
  runtime-config semantics live in `internal/contracts/runtimeconfig`, ARS
  owns blob storage/read by digest only, ES is the current consumer and lookup
  orchestrator, and no ACS hop exists.
- ES startup-config placement of the required runtime-config reference is
  compatibility/config residue on a reopened ownership seam, while startup
  validation still guarantees the typed reference is configured before ES
  serves governed execution traffic.
- `workload_vault_auth.default_mode` is current ES config residue and bounded
  current behavior, not a generalized runtime-auth-plan contract.
- `.docs/system_overview/artifact_publication_storage.md` records the authoritative Workstream B publication/storage/discoverability decision that this prepare contract consumes. On the current hot path ES follows ARS discovery plus explicit evidence/payload references, keeps descriptor/manifest support paths as secondary compatibility support rather than ES public grammar, and preserves the explicit separation between `artifact_digest` and `payload_digest`.
- `:prepare` does not surface EGS publication metadata or internal composition detail as part of its preparation result.
- `:prepare` does not treat Control Plane orchestration, review, checkpoint, finalization, task-attempt, or proof-harness metadata as shared admission facts.
- The payload shape is a fixed check of ES, whatever the owner policy permits.
  ES reads the archive's structure and that the script is text, and nothing of
  what the script says. It is not CP prompt parsing, CP workspace parsing, CP
  package grammar, decoded workspace archive inspection, binary payload
  inspection, retained bundle scanning, support-bundle scanning, raw log
  scanning, model-output scanning, or generated-artifact scanning, and a script
  that passes has not been found safe.
- A payload with another shape is refused with `403 payload_invalid` and the
  fixed message `the artifact's payload is not a static-script ES can run:
  publish a tar.gz of at most 256 KiB and 64 entries, with one text file named
  entrypoint of at most 64 KiB`. ES's log names what was wrong.
- For a `static-script` payload, ES requires one effective
  regular top-level `entrypoint` after trimming pathname whitespace and
  cleaning slash-separated tar paths. A lone normalized alias is supported.
  The entire archive must have no duplicate regular destination (including
  identical-body duplicates), file/directory or implicit-parent conflict,
  traversal, link, special entry, nonzero decoded tar tail, or additional
  compressed gzip member/bytes. An ambiguous or malformed archive fails with
  `payload_invalid` before Submit run assignment, materialization, or provider
  registration. The check has the 256 KiB compressed payload, 64 KiB entrypoint text and 64 tar-entry
  limits, and limits the whole decoded tar stream, including headers, skipped
  bodies and trailing bytes, to 16 MiB. Runtime extraction independently
  enforces the same canonical destination and stream-tail integrity before
  launch; generic runtime archives need not contain a top-level entrypoint.
  This bounded rule does not inspect nested workspace archives or establish
  universal script safety. Extraction failure may leave temporary files already
  written; it never authorizes a workload launch.
- GNU sparse representations are outside the current static-script archive
  contract: the old GNU sparse type and any effective header carrying a
  `GNU.sparse.*` PAX record reject before body reading or runtime
  destination creation, including recognized 0.0/0.1/1.0, all-hole, and
  unknown sparse metadata. Go's tar reader may parse bounded sparse metadata
  during `Next` before ES checks the returned header. The 16 MiB
  decoded-stream budget of the check counts physical gzip-emitted tar bytes, not logical
  sparse holes, so ES does not read those holes. This does not add a 16 MiB cap
  to generic runtime extraction or exclude ordinary PAX/GNU long names.
  Canonical destination interpretation trims the raw effective tar name once
  and then cleans slash-separated components once. Both namespace registration
  and runtime placement use that same value without re-trimming it. Significant
  component whitespace exposed by cleaning remains: `./ entrypoint` becomes
  ` entrypoint`, distinct from `entrypoint`. True aliases and collisions still
  reject; runtime containment and exclusive file creation still apply.
- Policy denial responses must not expose the text or the ids of the owner's
  rules, raw payload text, prompts, workspaces, model outputs, logs, retained bundles, support bundles,
  credentials, environment values, DB contents, local process records,
  cert/key/TLS/SPIFFE/Vault/WebAuthn/passkey/API-key material, or generated
  artifact contents.
- Successful `:prepare` returns bounded preflight success only, not execution state.

### Explicit non-effects

- No `run_id` is created.
- No Nomad job or eval ID is returned.
- No scheduler handoff occurs.
- No proto-execution state or durable ES execution record is created. The entry
  in the record of admission decisions (section 5C) says what ES decided and
  names no run.
- No workload-vault plan, signer detail, or workload identity detail is returned.

### Error contract

| Outcome | HTTP | Current code / class |
| --- | --- | --- |
| Malformed request body, invalid request fields, or request/fact mismatch | `400` | `invalid_request` |
| Request body longer than 256 KiB | `413` | `request_too_large` |
| Missing authenticated caller | `401` | plain text |
| Disallowed or bootstrap caller | `403` | plain text |
| Aggregate artifact evidence is structurally invalid or fails signature verification | `403` | `artifact_evidence_invalid` |
| Signer not allowed | `403` | `signer_not_allowed` |
| Signer revoked | `403` | `signer_revoked` |
| Artifact revoked | `403` | `artifact_revoked` |
| Aggregate artifact evidence not registered for the artifact | `404` | `artifact_evidence_not_found` |
| Trust model unavailable | `503` | `trust_model_unavailable` |
| Aggregate artifact evidence blob or response is unavailable after registration | `503` | `artifact_evidence_unavailable` |
| Workload-zone vault lookup or blob unavailable | `503` | `workload_zone_vault_unavailable` |
| Unsupported, disabled, or invalid runtime profile selection | `400` | `unsupported_runtime_profile` |
| `timeout_seconds` or `resources` above the owner's maximum for the runtime profile (section 6, agent runtime profile) | `403` | `resource_limit_exceeded` |
| Signed `network_access=true` without a workload grant that names an egress lane (section 5B) | `403` | `network_access_not_granted` |
| No rule of the owner policy permits the run, its network or one of its mounts (section 5D) | `403` | `owner_policy_refused` |
| A rule of the owner policy failed on the request (section 5D) | `403` | `owner_policy_rule_failed` |
| The payload is not a `static-script` ES can run | `403` | `payload_invalid` |
| The payload is unavailable or does not match its signed digest (section 5A) | `503` | `payload_unavailable` |
| Dependency payload invalid or dependency request failed | `503` | current endpoint-specific code is preserved and the logical class remains the same as the missing dependency |
| ES cannot store its decision (section 5C) | `503` | `decision_record_unavailable` |

### Bounded slice notes

**Bounded slice contract**

- `POST /v1/executions:prepare` is an active milestone surface, not a declared long-term public execution API.
- `:prepare` is active today but intentionally bounded.
- It proves preflight success only.
- It does not create a long-lived execution object, scheduler record, or wider lifecycle surface.

### Reopened seams

**Reopened lifecycle seams**

- The public role and future of `:prepare`
- The long-term shape of the preparation result
- The extent to which preflight success should remain part of a public execution contract

## 5A. ARS blob byte verification contract

`Current invariant`

ES does not trust ARS for the integrity of the blobs it reads by digest. ARS
still re-verifies blobs on its own read path, but ES does not rely on that
check. Every ES read of an ARS blob by digest verifies the received bytes
itself. ES still trusts ARS for one choice: which sealed evidence document
applies to an artifact, through the discovery record (see "Outside this
contract").

**Covered reads.** These are all of ES's reads of `GET /v1/blobs/{digest}`.
There is no other:

| Read | View | Digest it is verified against | Where that digest comes from |
| --- | --- | --- | --- |
| Aggregate artifact evidence | `:json` | evidence digest | ARS discovery record, which ES does not verify (evidence authenticity comes from the evidence seal) |
| Workload-zone Vault runtime config | `:json` | configured reference digest | ES startup config `runtime_config.workload_zone_vault_config_ref` |
| Primary payload | `:bytes` | `payload_digest` | signature-verified aggregate evidence, cross-checked with discovery |
| Governed mount payload | `:bytes` | mount `payload_digest` | that mount's signature-verified aggregate evidence, cross-checked with its discovery |

**Rules.**

- The requested digest must be exactly `sha256:` followed by 64 lowercase hex
  digits. Any other value is refused before a request is sent. The string that
  is requested is the string that is verified; it is not trimmed or
  normalized in between.
- ES reads the bounded response body into one in-memory buffer, using the
  existing per-read size limits, and computes SHA-256 over exactly that buffer.
  ES returns the buffer only when `sha256:<hex>` of it equals the requested
  digest. A mismatched buffer is dropped.
- The verified buffer is the only copy ES uses. Strict JSON decoding, Vault
  configuration resolution, the payload shape check, mount archive parsing, and
  primary payload staging all consume that buffer. ES makes no second read of
  the same blob for use: Submit stages the very buffer of the primary payload
  whose shape admission checked.
- A mismatch fails closed. Every covered read happens before the Submit freeze
  point, so a mismatch leaves no run ID, staging directory, file write,
  ownership change, or Nomad registration behind.
- `HEAD /v1/blobs/{digest}`, the ARS `Content-Digest` header, and ARS
  read-path verification are not used as evidence of byte integrity.
- ES's ARS and EGS clients do not follow redirects. A `3xx` answer is the
  dependency's final answer: ES refuses it like any other unexpected status
  and sends no request to the address it names, on the dependency or
  elsewhere.

**Public mapping.** A mismatch keeps each read's existing HTTP status and code.
Only the message names the cause. No digest value, byte count, or received
byte is exposed.

| Read | HTTP | Code | Exact public message on mismatch |
| --- | --- | --- | --- |
| Aggregate artifact evidence | `503` | `artifact_evidence_unavailable` | `artifact evidence blob does not match its discovery digest` |
| Workload-zone Vault runtime config | `503` | `workload_zone_vault_unavailable` | `artifact registry workload-zone vault blob does not match its configured digest` |
| Primary payload | `503` | `payload_unavailable` | `artifact payload bytes do not match the signed payload digest` |
| Governed mount payload | `503` | `payload_unavailable` | `artifact payload bytes do not match the signed payload digest` |

A non-canonical digest maps to the read's existing "unavailable" message.

**Outside this contract.** Staged files after the Submit freeze point are
protected by the Tranche A staging custody contract, not re-hashed. The
runtime-support binary is a local file captured with its own digest. The
runtime-profile container image is not ARS content.

The ARS discovery record (`GET /v1/artifacts/{artifact_digest}/discovery`) is
not read by digest. ES has no trusted digest for it and does not verify its
bytes. ES binds what it uses from it: its artifact digest must equal the
requested one (the invocation's `artifact_digest`, or a governed mount's source
`artifact_digest`), and its payload digest, artifact type and intent digest
must equal the signature-verified evidence claims. Its evidence digest is used
only to choose which evidence blob to read, and to name that evidence in the
record of admission decisions once ES has read it (section 5C). That evidence
must carry a valid seal from an allowed signer and claim the requested
`artifact_digest`; for the primary artifact it must also claim the requested
`derivation_spec_digest` and `output_id`. ES does not check that it is the only
such document.
`artifact_digest` is derived from the payload digest, artifact type, intent
digest and publisher (claims schema `v2`,
`.docs/system_overview/contracts.md` section 3) and not from admission claims,
so the provenance key can seal more than one evidence document from the same
publisher that passes these checks, with different `network_access`,
`target_platform` or runtime interface claims: for the primary artifact, with
the same artifact digest, derivation spec digest and output ID; for a governed
mount, with the same artifact digest. Another publisher's evidence cannot claim
that artifact digest, because the digest names the publisher and the evidence
must name its publisher as the invoker. When more than
one exists, ARS chooses which of them ES admits. For a mount this changes no
staged byte, because the artifact digest fixes the payload digest; for the
primary artifact it decides which execution claims apply. ARS's index accepts
one discovery record per artifact digest, so an ARS that follows its own
registration contract always names the first registered document.

## 5B. Workload grants contract

### Purpose

Owner-written grants in ES deployment configuration decide, together with
the publisher's signed request, whether a run gets a network and which named
workload identity it gets. The design is the F1 decision in
`.docs/system_overview/runtime_identity_handoff.md`, section 11.

### Status

The network part of this contract is implemented: WI-2 landed it. The
identity part is decided and not yet implemented; it lands with WI-3
(`.docs/system_overview/runtime_identity_handoff.md`, section 11.10). Until
it lands, sections 5 and 6 describe current behavior for it: every run
receives the shared workload identity, except a run on the agent runtime
profile, `agent/v1`, which receives none (section 6, agent runtime
profile). The pull request that lands it moves
that text to this contract in the same change. The identity part is
`workload_identities`, a rule's `workload_identity`, evaluation steps 4 and
5, and the identity values of the decision.

### Configuration

Grants live in ES deployment configuration at
`admission_policy.workload_grants`:

```json
"admission_policy": {
  "workload_grants": {
    "workload_identities": ["codex-agent"],
    "egress_lanes": [
      {"name": "unrestricted", "reaches_workload_vault": true}
    ],
    "rules": [
      {
        "id": "release-bot-default",
        "publisher_principal": "spiffe://execution.internal/service/release-bot",
        "caller_principal": "spiffe://execution.internal/service/release-bot",
        "signer_key_id": "<AGS evidence signing key ID>",
        "artifact_type": "static-script",
        "runtime_profile": "static-script/default",
        "workload_identity": "codex-agent",
        "egress_lane": "unrestricted"
      }
    ]
  }
}
```

- Grants are ES deployment/admin configuration only, read at startup. A
  change takes effect when ES restarts. Requests cannot carry grants, CP does
  not define or supply them, and IM remains readiness, provenance and
  diagnostics only.
- No setting turns grants off. A configuration without `workload_grants`, or
  with no rules, admits only runs that request no network and whose runtime
  profile needs no credential, and those runs receive no identity. Until
  WI-3, the credential condition and the identity do not apply: such a
  configuration admits every run that requests no network, and every run
  receives the shared workload identity, except a run on `agent/v1`, which
  receives none.
- Until WI-3, ES startup refuses `workload_identities` and a rule's
  `workload_identity` as unknown keys, so no configuration can name an
  identity that ES would not give.
- `workload_identities` lists the names the owner registered with the setup
  scripts (one SPIRE entry, one Vault role and one Vault policy each). A name
  is 1 to 63 characters from `a-z`, `0-9` and `-`, starting with a letter or a
  digit.
- `egress_lanes` lists the lanes, each with a `name` under the same rule as
  identity names and a Boolean `reaches_workload_vault`. Until WI-4, the only
  accepted lane is `unrestricted` with `reaches_workload_vault=true`, realized
  as the current `bridge` network mode. On the Remote Supported Host Alpha
  box that network sits under the host firewall of
  `.docs/system_overview/remote_supported_host_alpha.md`. Supported-local
  hosts have no host firewall, so there `unrestricted` is the full `bridge`
  network, which reaches the local network and host services.
- Each rule has:
  - `id`: unique, at most 64 bytes, starting and ending with an ASCII letter
    or digit, and containing only ASCII letters, digits, dot, underscore and
    hyphen;
  - five required match fields, compared byte for byte:
    `publisher_principal`, the AGS caller that published the artifact, as
    the verified evidence names it; `caller_principal`, the ES caller that
    asks ES to run it, as ES authenticated it over mTLS for the request;
    `signer_key_id`; `artifact_type`; and `runtime_profile` (the effective
    profile name, `static-script/default` when the request names none). A
    request selects the default profile only by naming none: the
    runtime-profile annotation does not accept `static-script/default`. Both
    principals are SPIFFE IDs that the caller authentication contract in
    `.docs/system_overview/contracts.md`, section 3A, accepts, written in
    that form, with at least two path segments. The publisher principal is
    the one `claims.package.publication` claim ES admission reads, as this match
    fact and as the publisher the record of admission decisions names (section
    5C): it does not become ES request or response grammar, and no other
    publication claim reaches admission. The caller principal
    comes only from the client certificate of the connection the request
    arrived on, never from the request body, the evidence or a header.
    ES's server accepts each TLS connection through caller authentication,
    which does the connection's TLS handshake itself, verifying the client's
    certificate chain, and hands the connection's TLS state to no other
    code: a request carries none, and no other package can read or change
    the certificates the handshake verified. It resumes no TLS session, so
    every connection's chain comes from that connection's own full
    handshake, and it refuses a server configuration that names no client
    CAs or that sets a callback that sees or decides the verified chains,
    during the handshake or when a session is saved or resumed. Caller
    authentication keeps the connection with its requests under a context
    key no other package can set and reads the caller from that state. Only caller authentication can
    make such a connection caller, and admission takes no other kind.
    Admission keeps the caller in a type whose fields only its own small
    package can set, and that package builds one only from a connection
    caller or from the caller a private reliable submit delivery is bound to
    (step 1 of the decision below). So the Go compiler, not a test, keeps a
    value from a request, a header, the evidence, configuration or a built
    connection state from becoming a connection's caller, and keeps code
    elsewhere from reaching the certificates it is read from. The same
    caller is the run submitter of the run a `:submit` creates (section 4,
    run submitter). Guard tests
    check what the compiler cannot see: by type, that only ES's server setup
    accepts connections through caller authentication and hands them to it,
    and only the ES API reads a caller from one; and that admission builds a
    delivery's caller in one place, from the peer its handoff authenticated,
    and the run submitter of the jobs reliable submit expiry projects in one
    other, from the one caller the private path accepts deliveries from.
    Outside those checks are reflection, unsafe and cgo, whose imports the
    import inventory pins file by file; edits to caller authentication
    (`internal/callerauth` and the packages below it), to that small
    package and to ES's server setup (which CAs it trusts and which
    listener it serves), which are reviewed as the trust root; and
    moving one real caller to where another belongs, so any edit to how a
    request's or a delivery's caller is chosen is an auditor-reviewed
    change;
  - two optional grant fields: `workload_identity`, a name from
    `workload_identities`, and `egress_lane`, a name from `egress_lanes`.
- ES startup refuses: more than 32 rules; a duplicate rule ID; two rules with
  the same five match fields, so at most one rule matches a run; a missing or
  empty match field; a match value with surrounding white space; a principal
  with fewer than two path segments; a principal that is a workload
  identity, since workload identities are never callers; a
  `caller_principal` that `authorization.allowed_spiffe_path_prefixes` does
  not admit, since ES would refuse that caller before admission; a name not
  in its list; a lane other than `unrestricted`, or `unrestricted` with
  `reaches_workload_vault=false`, before WI-4; and a rule that grants an
  identity without a lane that reaches the workload-zone Vault.
- ES startup also refuses rules that could never match a run, and values
  that differ from a matching one only in what cannot be seen: a
  `signer_key_id` other than `verification.provenance.key_id`, the only key
  ES admits artifact evidence from; a `runtime_profile` other than
  `static-script/default` and `agent/v1`; an `artifact_type` or
  `signer_key_id` longer than 256 bytes, not valid UTF-8, or with control,
  format or other unprintable characters; a lane without
  `reaches_workload_vault`; and two lanes with the same name.
- Until WI-3, ES startup refuses every rule whose `runtime_profile` is
  `agent/v1` and whose `egress_lane` names a lane with
  `reaches_workload_vault=true`, whether or not
  `execution.runtime_profiles.agent.enabled` is set. An agent run may go
  before named workload identities only because it is cut off from the
  workload-zone Vault: it has no identity, no Vault settings, no SPIRE socket
  and no route to Vault. This refusal is what keeps the last of these true.
  Before WI-4 the only lane is `unrestricted`, which reaches Vault, so a rule
  for `agent/v1` can grant no lane at all. A rule that names `agent/v1`
  without an `egress_lane` is accepted and grants nothing. WI-3 replaces the
  refusal with the identity a rule grants, and changes this text with it.

### Evaluation

Two built-in ES admission policies read the same grants. They run on
`:prepare` and on `:submit` alike, in the shared admission path after
evidence verification and the workload-zone Vault config read, and before
the owner policy, whose rules see the lane they give. A refused run fetches no
payload:

1. ES finds the rule whose five match fields equal the run's facts: the
   publisher principal and signer key ID from the verified evidence, with
   surrounding white space removed; the caller principal ES authenticated for
   the request; the artifact type; and the effective runtime profile, as the
   runtime-profile check resolves it. A private reliable submit delivery,
   which has no public listener yet, matches on the caller its claim is
   bound to, the authenticated peer of its handoff (for a synthetic replay,
   the caller fact the replay is bound to), and on no other. A
   request or delivery that carries no authenticated ES caller matches no
   rule.
2. The effective lane is none when signed `network_access` is false,
   whatever the rule grants. When `network_access` is true, it is the rule's
   `egress_lane`.
3. `network_access=true` with no matching rule, or with a rule that grants no
   lane, is refused by `execution-substrate.admission.network-grant/v1` with
   `403`, reason code `network_access_not_granted` and safe message
   `network access not granted by admission policy`.
4. The effective identity is the rule's `workload_identity` when the
   effective lane reaches the workload-zone Vault, and none otherwise.
5. A runtime profile that needs a credential (ES has none today), with no
   effective identity, is refused by
   `execution-substrate.admission.workload-identity-grant/v1` with `403`,
   reason code `workload_identity_not_granted` and safe message
   `workload identity not granted by admission policy`.
6. Otherwise the grants admit the run with its effective identity and lane, and
   ES asks the owner policy (section 5D). A run
   without an identity receives no identity handoff
   (`.docs/system_overview/runtime_identity_handoff.md`, section 11.5).

Steps 4 and 5 are the identity part.

Rules for these policies:

- The network policy runs first, so a run refused by both reports
  `network_access_not_granted`.
- A request that names a runtime profile ES does not support gets no grant
  decision: the runtime-profile check refuses it with `400
  unsupported_runtime_profile`, as it does without grants. That refusal
  comes at the grant step, before the owner policy, so such a request
  reads no payload, whoever the caller is. The grant policies match only the
  profile names ES supports.
- The runtime-profile check also applies the owner's limits of `agent/v1`
  (section 6, agent runtime profile), so a request above one is refused with
  `403 resource_limit_exceeded` before any grant decision. Until WI-4 it also
  refuses a run on `agent/v1` whose signed `network_access` is true with
  `403 network_access_not_granted`, whatever the grants say. This does not
  depend on the startup refusal above: each of the two alone keeps an agent
  run off a network that reaches Vault.
- Both refusals are deterministic policy denials in the existing redacted
  error envelope. A failure to read the workload-zone Vault config remains an
  unavailable dependency, not a grant denial.
- The decision holds the matching rule ID, the effective identity name and
  the effective lane name. These are safe, non-secret values. Until WI-3,
  only the owner policy reads one of them, the lane, as the fact `egress_lane`
  (section 5D), and the record of admission decisions names it (section 5C).
  Nothing acts on it: the only lane, `unrestricted`, is realized as the
  network mode signed `network_access` already selects. WI-3 hands the
  identity name to runtime realization and carries it into durable formats,
  and WI-5 does the latter for the lane name.
- Every delivery that can cause an effect evaluates the grants again with the
  configuration ES runs with at that time, and refuses when a grant was
  removed or narrowed. Read-only receipt recovery does not evaluate them.
  This settles, for workload grants and the owner policy (section 5D) only, the
  question that
  `.docs/execution_lifecycle/submit_idempotency_correlation_and_recovery.md`
  section 11 leaves open for mutable admission policy.
- While any rule grants the lane `unrestricted`, readiness reports
  `workload_egress_unrestricted=true`. This is a `Temporary compatibility
  edge`: a granted run reaches the internet without an egress filter of its
  own, through the host firewall on the Remote Supported Host Alpha box and
  through the full `bridge` network on supported-local hosts.
  WI-4 removes the value, and from then on ES startup refuses a configuration
  that uses it. Four tests in `es/config` are the trigger. While ES still
  accepts `unrestricted`, they fail once an egress lane gains a field; once
  ES accepts another lane named by one of the tests' sample names, alone or
  listed in any other configuration list as well, or by any string written
  in ES's source; once any code keeps the decision that a call of
  `decideWorkloadGrants` returns; or once any non-test Go code other than the
  grant validation in `es/config` and the grant code in admission reads a field
  that holds a lane. The code that hands a run's lane to the record of admission
  decisions, which only stores it, is pinned word for word. The check for code
  that reads a lane looks for the names of those fields in the source: code that
  prints, encodes or compares a whole value that holds a lane, such as an entry
  of the record, passes it.

### Guardrails

- Matching is exact. Grants do not add regex, glob, prefix matching, Boolean
  policy logic, OPA/Rego, a DSL, customer policy bundles, an external
  evaluator, request-supplied grants, CP-defined grants, user-defined reason
  codes or user-defined API messages. A finer rule belongs in the owner policy,
  which can only narrow what a grant gives.
- Grant and admission-policy code names no scheduler or container term:
  runtime realization alone maps an identity name and a lane name to job,
  label, network and environment values.
- Signed `network_access` stays the publisher's least-privilege request, and
  only a request: AGS signs what the publisher declared and checks nothing
  about networks, and the ES grant is the one authority that gives a
  network. A grant never gives a network to a run that did not request one,
  and a signed request without a grant that names both the publisher and the
  ES caller gets none.
- A grant names one ES caller. Another caller of the same artifact, such as
  a principal under a `user/` prefix that the caller allowlist admits, gets
  a network only where a rule names it.
- Grants are not a sandbox, an egress filter or a firewall. Until WI-4, a
  granted run's network is the current `bridge` network: under the host
  firewall on the Remote Supported Host Alpha box, and without one on
  supported-local hosts.
- A list of allowed hosts and ports limits where a run connects, not what it
  sends: a program that may talk to a site where anyone can store something,
  such as a code host, can send data there. Allow such a host only for runs
  that hold nothing secret. ES has no such list yet (WI-4).

## 5C. Admission decision record contract

### Purpose

ES keeps a record of what it decides on `:prepare` and `:submit` requests, and
why: refusals as well as admits, each with facts that ES had when it decided.
"What gets an entry" below names the requests that have none. The
[Workstream D decision record](../standing_rules/workstream_decisions.md#workstream-d-decision-record)
accepts this record and sets its conditions.

- The record is evidence and gives no permission. ES admits or refuses no
  request, and answers no resent one, by what an entry says, so a recorded admit
  permits nothing, and no delivery of a keyed submit is judged by it. ES only
  counts the entries, in all and for each caller, to know whether the record has
  room for one more.
- It says what ES decided and nothing about what the run did afterwards. It is
  no lifecycle store: Nomad stays the authority on a run.
- It records the decisions of the owner policy (section 5D) and of ES's fixed
  checks.

### What gets an entry

- ES stores an entry for each `:prepare` and each `:submit` of a caller that
  section 4 accepts, once ES's own code judges it: for a body that ES cannot
  read as a request, a refusal at any check, a dependency that does not answer,
  and an admit. "Without a record there is no admission" and "Limits" below say
  when an entry is missing all the same.
- A request that Go's HTTP server answers itself, before ES's own code sees it,
  gets none: ES decides nothing on it. Examples are `417` for an unknown
  `Expect` header, `431` for headers that are too long and `501` for an unknown
  transfer encoding.
- A request that section 4 refuses, with `401` or `403` in plain text, gets
  none, so a caller that ES does not serve cannot fill the record. No other
  route writes to it.
- ES stores the admit of a `:submit` after the checks of every stage that stands
  before `staging` in the table below, once the run has its run ID, and before
  it creates anything for the run in the staging folder or sends Nomad the job.
- A run that ES admitted can still stop before Nomad has confirmed its job. ES
  then tries once to store a second entry with the same `run.id`: outcome
  `refuse` when ES did not try to send Nomad the job, and `unknown` when it
  tried and Nomad did not confirm the job, also when ES could not reach Nomad.
- An admit with no second entry says that ES admitted the run, and no more: ES
  can have stopped in between, or can have failed to store the second entry.
  Whether the run exists is Nomad's to say.
- The private reliable-submit path, which has no caller yet, stores no entry.
  The change that gives it one must record its decisions here
  (`.docs/execution_lifecycle/reliable_submit_operational_handoff.md`, section
  8, `CP-DECISION-RECORD`).

### Entry

An entry is one JSON object. Its fields come in this order, and a field that
does not apply is left out:

| Field | What it holds |
| --- | --- |
| `schema` | `name`, `execution-substrate.admission-decision`, and `version`, `v2`. A reader compares both for equality. |
| `sequence` | The number of the entry: 1 for the first, and one more for each next one. |
| `previous` | The SHA-256 of the exact bytes of the entry before, written as `sha256:` and 64 hexadecimal digits; 64 zeros in entry 1. |
| `installation` | `id` and `epoch` of the installation that wrote the entry (`.docs/system_overview/configuration.md`, ES, "state"). |
| `time` | When ES made the entry, by its host's clock, in UTC to the millisecond, such as `2026-12-24T15:04:05.006Z`. |
| `salt` | 128 random bits, drawn anew for each entry, as 32 hexadecimal digits. Someone who has only an entry's hash cannot test a guess at the entry against it. |
| `operation` | `prepare` or `submit`. |
| `outcome` | `admit`, `refuse` or `unknown`. |
| `stage` | Where ES stopped (below). Not in an admit. |
| `answer` | ES's refusal: its HTTP `status`, `code` and `message`. Where the message quotes the request, the record leaves the quoted text out. Not in an admit. |
| `run` | `id`, the run ID of an admitted `:submit`. |
| `caller` | The SPIFFE ID of the ES caller of the connection. |
| `request` | `digest`, the SHA-256 of the exact bytes of the request body, left out when ES did not read the whole body; and `trace_id`, the trace ID in ES's log lines about the request, which the caller can choose. |
| `artifact` | The artifact to run, once ES has checked the request's fields. `digest` is the one the request names. `evidence_digest` is there once ES has read the evidence. `type`, `publisher`, `signer_key_id` and `network_access` (only when it is true) are there once ES has verified the evidence's signature, and come from the evidence. The publisher chose the `type`, so ES leaves out one that is not 1 to 128 letters, digits and `.`, `_`, `+`, `/` or `-`: the evidence holds it. |
| `mounts` | Every mount of the request, in its order, once ES has checked the request against the artifact's evidence. Each has the fields of `artifact` and `target_path`, which is a path that the evidence declares. A mount that ES did not look at, as every one on a `:prepare`, has only `digest` and `target_path`. |
| `runtime_profile` | The runtime profile of the run. |
| `limits` | The limits of the run on that profile, also where the request leaves them out: `cpu_mhz`, `memory_mb` and, when the run has a time limit, `timeout_seconds`. A run without a time limit has no `timeout_seconds` here, and never 0. |
| `egress_lane` | The egress lane that a workload grant gives the run (section 5B). Left out when the run gets no network. |
| `policy` | The owner policy, once ES has asked it about the run: its `revision` and `digest` (section 5D), and `permits`, what its rules permitted, in the order ES asked. Each of these has `effect`, which is `run`, `use_network` or `mount`; for a mount `mount`, the digest of the mounted artifact; and `rules`, the ids of the rules that permitted it, at most 4, with the number of the others in `more_rules`. An effect that ES refused is not in it. |
| `trust` | The EGS trust model that ES judged by: its `sequence`, and `lists_digest`, the digest of its lists as ES's trust floor keeps it. Left out when ES accepted no answer of EGS for that check. |
| `config` | `digest`, the SHA-256 of the exact bytes of the `es.json` that ES started with, written as in `previous`. It does not cover the files that `es.json` names. |
| `release` | The ES build: `revision`, its git commit, and `executable`, the SHA-256 of its executable. Left out for a build that is not from a clean git checkout, and where ES cannot read its own executable, as on macOS. |

`stage` is one of these:

| Stage | What ES was doing |
| --- | --- |
| `request` | Reading the body as a request and checking its fields. |
| `runtime` | `:submit` only: checking that ES is configured to submit to Nomad. |
| `trust_model` | Asking EGS for its trust model and judging the answer. |
| `artifact` | Reading the artifact's discovery record and evidence, verifying them, judging the signer and the artifact by the trust model, and checking the request against what the evidence declares. |
| `workload_vault` | Reading the workload-zone Vault configuration. |
| `network_grant` | Resolving the runtime profile the request names, and deciding the workload grants (section 5B). |
| `owner_policy` | Asking the owner policy whether the run may run and, for a run that gets a network, whether it may use it (section 5D). |
| `payload` | Reading the payload of a `static-script` and checking its shape. |
| `execution` | Working out how to run the artifact. On a `:submit` this includes its type, capabilities and platform, its payload, and the files and folders on ES's host. |
| `mounts` | `:submit` only: reading and judging each mount artifact, asking the owner policy about it, and checking the target paths. |
| `nomad_access` | `:submit` only: checking that Nomad enforces access control, and making the run ID. |
| `staging` | After the admit: making the run's folder in the staging folder, and writing and checking its files. |
| `trust_recheck` | After the admit: asking EGS again and judging every artifact of the run by the new answer. The entry's `trust` is that answer's, when ES accepted it. |
| `nomad_register` | After the admit: sending Nomad the job. Its outcome is `unknown`. |

The entry does not hold the workload grant that matched. The `es.json` that
`config` names says which one it was: at most one rule there has the publisher,
the signer key, the caller, the artifact type and the runtime profile of the
run. A type that the entry leaves out is in the evidence.

An admit holds the caller, the artifact, the runtime profile, the limits, each
mount with its target path and, for a run that gets a network, the egress lane.
So a new rule that compares only these can be tried on what ES has admitted. The
entry of a refusal holds them as far as ES had got, and no entry holds the rest
of the request, such as its arguments.

These fields and stages are all of `v2`. Entries of `v1` are from before the
owner policy: they have no `policy`, and in place of the stages `owner_policy`
and `payload` they have `content_policy`, for two checks that searched the
script's text. A change of ES that adds a field or a stage, removes one or
gives one another meaning must write entries of a new version and give the
database a new format, so that an older ES refuses the database instead of
calling its record damaged. The entries already written keep their version, so
one record can have entries of more than one.

### How the record is kept

- The record is part of ES's installation database
  (`.docs/system_overview/configuration.md`, ES, "state"). ES syncs an entry to
  the disk before it answers the request.
- ES never changes an entry, and adds one only after the newest one. Since each
  entry names the hash of the one before it, no entry can be changed, put in
  between two others or taken out from between them without changing every later
  one. ES checks the whole record each time it starts and refuses to start on
  one that does not add up. No later entry names the newest one yet. Of that
  one, ES's check looks only at the first fields, from `schema` to
  `installation`, so a change to a field after them shows only beside its hash
  in the log or in a printed copy.
- ES writes one log line for each entry that it stored: `es decision: entry <n>,
  <hash>: <operation>, <outcome>, trace <trace ID>`. The hash is the one the
  next entry names, so a log kept on another host can show that the record was
  changed or cut later.
- ES deletes no entry. The record takes 1,000,000 entries, of at most 64 KiB
  each: about 1.6 KB for a run without mounts, and about 5.5 KB for one with eight
  mounts at short target paths. Once it has room for fewer than 100,000 more, ES
  says in its log, every 1,000 entries, how much room is left.
- At most 100,000 of them are of one caller, so that no caller can fill the
  record alone. Once a caller has room for fewer than 10,000 more, ES says in
  its log, every 1,000 entries of that caller, which caller it is and how much
  room it has left. The second entry of an admitted run counts, but does not
  need room: a caller and the record can go past their limits by the second
  entries of the runs that ES had already admitted.
- Nothing that a caller or a publisher chooses makes an entry too long. Of that,
  an entry holds digests, a trace ID and the limits, whose form bounds their
  length, for each artifact whether it asks for the network and a type of at
  most 128 characters, and for each of at most eight mounts a target path of at
  most 512 bytes, which JSON can make up to six times as long. Of the owner's
  rules it holds at most 4 ids for each effect. It also holds names that the
  owner gives, and ES does not check their length for the record: SPIFFE IDs
  must keep to the 2,048 bytes that the SPIFFE standard allows, and the signer's
  key ID to the 256 bytes that a workload grant takes.
- The owner reads and trims the record with `es decisions export` and `es
  decisions trim`, with ES stopped (`.docs/system_overview/configuration.md`,
  ES, "state"). Only the user ES runs as, and root, can read it: no route
  serves it, and `GET /health` says of it only whether it takes entries, as far
  as ES knows.

### Without a record there is no admission

- When ES cannot store the entry of a decision, it answers `503`
  `decision_record_unavailable` in place of that decision, admits nothing, and
  writes the reason to its log. For a `:submit` that is before anything is
  staged or sent to Nomad. The message is `ES could not record its decision, so
  it admitted nothing: send the request again, and tell the operator if this
  repeats`.
- That holds for a refusal too, and not for the second entry of an admitted run:
  when ES cannot store that one, it only logs the failure, because the answer
  about the run says more.
- How the handoff of a run went is stored in the same database, beside the
  answer ([run record](run_record.md), section 5). When ES cannot store it, ES
  logs that, and the answer to the submit and the run stay as they are. In the
  rules below, a handoff that ES could not store counts like an entry that it
  could not store. A handoff takes no room in the record, and one that ES stores
  ends nothing that an earlier failure began.
- When the disk refuses to write an entry, as when it is full or a quota is used
  up, nothing was stored. ES answers as above, tries the disk again with the
  next request, and goes on without a restart once the disk takes entries again.
- When ES cannot tell whether the disk holds an entry, as after a disk error at
  the last sync of a write, the record takes no further entry, ES stores no
  further handoff of a run, and ES answers every `:prepare` and `:submit` as
  above, until it is restarted: check the disk, then restart ES.
- When the record is full, ES refuses every decision in the same way until the
  owner trims it. When one caller has no room left, ES refuses the requests of
  that caller in the same way until a trim has removed entries of it, and decides
  on those of the other callers as before.
- `GET /health` answers `"ready": false`, with `"decision_record":
  "unavailable"` under `readiness`, once ES knows that the record takes no entry
  from any caller: after a write of unknown outcome, while the record is full,
  while ES cannot read it, and after an entry that ES could not store because of
  an error of the disk or the database, until it has stored one again or the try
  below succeeds.
- When the disk refused to write that entry, `GET /health` also tries whether it
  takes writes again: it makes a file of its own in `state.dir`, removes its
  name at once, and writes and syncs 128 KiB to it at the offset where the
  database ends, so that a limit on the size of a file counts too. One try
  serves everyone who asks at about the same time. When it succeeds,
  `decision_record` is `available` again.
- `GET /health` cannot know whether the next entry will be stored. ES notices a
  full disk at the first entry it cannot store, not before. And the try does not
  write to the database's own files: when only such a write fails, as with an
  immutable attribute on `es-state.sqlite3-journal`, ES can be ready while it
  refuses every request.
- A caller that leaves while ES judges its request does not keep that request
  out of the record.

### Showing a decision to others

- An entry is private: it names callers, publishers and artifacts. ES signs none
  and sends none anywhere. ES's log lines about the record name only an entry's
  number, hash, operation, outcome and trace ID, how much room the record has
  left, in all or for one caller, once that is little, the caller's SPIFFE ID
  once that caller has little room left or none, and why ES could not store an
  entry or the record takes none.
- An entry is checked as a whole, so a copy with a field taken out no longer
  fits its hash, and would not fit a signature over it either. A statement about
  a decision that is signed or shown to others is therefore a document of its
  own. It holds only the fields that its readers may see, and can name the entry
  by its hash. ES makes no such document yet.
- The `salt` stays private with the entry. So do `request.digest` and
  `config.digest`: each is a digest, without a salt, of text that is private,
  and a guess at that text can be tested against it.

### Limits

- The record proves nothing by itself against someone who can write the
  database, which is the user ES runs as, and root: they can write a whole new
  record that adds up. Only a hash that they cannot change, in a printed copy or
  in logs on another host, can show that, to someone who compares it with the
  record, and only for the entries up to that one.
- A record adds up as well when its newest entries are gone, as after the
  database was restored from a copy, or its oldest, as after a trim. ES cannot
  tell either from a cut by someone else: that shows only beside a longer copy
  or a log. After `es state mark-restored` the numbers go on from the restored
  record under a higher epoch, so the same `sequence` can be in two copies with
  two epochs. Two restores from one copy give the same epoch: then only the
  hash tells the entries apart.
- An ES that is killed, or whose code panics, while it judges a request can
  leave no entry for it, or only the admit.
- An entry whose write had an unknown outcome can be in the record although ES
  answered its caller `decision_record_unavailable`. If it is an admit, ES did
  not start that run.
- `time` follows the host's clock, which can step. `sequence` gives the order.
- A disk that hangs holds the request, past `http.write_timeout_seconds` too.
  When the disk goes on, ES goes on with it, but starts no run for a `:submit`
  that has ended by then (section 6). If ES had admitted that run, the second
  entry has the outcome `refuse`.
- While a disk that hangs holds the write of a run's handoff, `GET /health`,
  every `:prepare` and every `:submit` can wait with it, also after Nomad has
  taken the job. The run ID of a run that Nomad has confirmed does not wait for
  that write, and neither do `status`, `logs`, `result` and `cancel`.
- A caller that section 4 accepts can use up its own room in the record with
  requests, and ten such callers together can fill the record for everyone. A
  caller is one SPIFFE ID, so whoever can issue client certificates below an
  allowed path prefix can be all ten. Many requests of one caller also slow the
  others down, because ES stores one entry at a time.
- With a publisher that declares the longest target paths, one caller can make
  entries of about 29 KB, more with long SPIFFE IDs. At 100,000 entries they
  take about 3 GB of the disk.
- The request digest lets a person who has the record and a guess of a whole
  request body check that guess.
- A trim leaves the file of the database at its size, and ES uses the room again.

### Guardrails

- ES puts no secret and no payload text into an entry. Of the owner policy it
  takes only the revision, the digest and the ids of rules, and not what a rule
  says. Of the request it takes only the digest of its body, the artifact
  digests, the trace ID, one of the fixed runtime profile names, the limits, and
  mount target paths that the artifact's evidence declares. It takes no other
  text: no environment key or value, argument, annotation, other path or unknown
  field. A message of ES that quotes the request is recorded without the quote.
- A caller still chooses the digests, the trace ID and the limits, and ES
  records them also when it refuses the request. So a caller can write bytes of
  its own choice into the private record, as the 64 hexadecimal digits of a
  digest for example.
- No admission, answer, claim or readiness value depends on what an entry says,
  but for the count of each caller's entries. In admission, ES's code adds
  entries, asks whether the record takes them, and has no other use of the
  record.
- The record is not a public surface: no request field and no producer
  declaration names it. What a caller sees of it is the code above and
  `decision_record` in `GET /health`.
- `sequence`, `previous` and the entry's exact bytes are for checking the
  record. They are no idempotency key, no claim and no proof to a third party.

## 5D. Owner policy contract

### Purpose

The owner policy is the owner's word on what this ES may run. It is a list of
rules in the Cedar policy language that the owner signs, and ES runs nothing
that no rule permits. The
[Workstream D decision record](../standing_rules/workstream_decisions.md#workstream-d-decision-record)
sets its conditions. How to write, sign and install one is in
`.docs/system_overview/configuration.md`, "The owner policy".

- A new installation permits nothing. ES does not start without an owner policy.
- The rules decide about the facts below and nothing else. They do not see the
  arguments, the environment values or the annotations of a request, nor what is
  in a package, so they cannot recognize a harmful script. The owner decides
  whose packages run, for whom and with what, and trusts the publisher for what
  is in them.
- The rules only ever permit. What must never happen, whoever permits it, is a
  fixed check in ES's code (below).

### What ES asks

ES asks one question for each effect a run would have, and each needs its own
yes:

| Effect | Asked for | On |
| --- | --- | --- |
| `run` | Every run. | `:prepare` and `:submit` |
| `use_network` | A run that gets a network: its evidence asks for one with `network_access=true` and a workload grant gives it a lane (section 5B). | `:prepare` and `:submit` |
| `mount` | Each mount of the run. | `:submit` only, because `:prepare` does not read mount artifacts |

A question that no rule answers is a no, so a rule for `run` alone never gives a
network or a mount, and an effect that a later ES asks about is refused until the
owner permits it. A `:prepare` that succeeds says nothing about the mounts.

A yes to `run` includes the shared workload identity that every run but one on
`agent/v1` gets today (section 5B). A named identity gets a question of its own
here, in the change that lets ES hand one out.

This is the whole Cedar schema of what ES tells the rules. The facts are ES's
own: the caller is the one it authenticated on the connection, the package is as
its verified evidence describes it, and the limits are those the job gets.

```cedarschema
// What ES tells the owner's rules about a run, and what it asks them.
//
// ES checks every rule against this schema before it uses one, so a rule that
// names a fact ES does not give is refused when it is signed and when it is
// installed. ES asks one question for each effect a run would have. A rule
// that says nothing about an effect never permits it.
namespace ES {
  // Who asks ES for a run, as ES authenticated it, or who published a package,
  // as AGS authenticated it. Its id is its SPIFFE ID, so the two can be
  // compared.
  entity Caller;

  // An artifact. Its id is the artifact digest, sha256: and 64 lowercase
  // hexadecimal digits. The rest comes from the artifact's evidence, and ES has
  // verified the signature of that evidence before it asks.
  entity Package = {
    artifact_type: String,
    publisher: Caller,
  };

  // May this caller run this package? Asked for every run.
  //
  // cpu_mhz and memory_mb are what the run gets, also when the request leaves
  // them out. timeout_seconds is there only when the run has a time limit: a
  // run without one runs until it ends or is cancelled.
  action run appliesTo {
    principal: Caller,
    resource: Package,
    context: {
      runtime_profile: String,
      cpu_mhz: Long,
      memory_mb: Long,
      timeout_seconds?: Long,
    },
  };

  // May that run use the network, through this egress lane? Asked only for a
  // run that gets a network.
  action use_network appliesTo {
    principal: Caller,
    resource: Package,
    context: {
      runtime_profile: String,
      cpu_mhz: Long,
      memory_mb: Long,
      timeout_seconds?: Long,
      egress_lane: String,
    },
  };

  // May that run read this package, mounted at target_path? Asked once for
  // each mount. The resource is the mounted package, and context.package is
  // the package that runs. A mount is always read-only.
  action mount appliesTo {
    principal: Caller,
    resource: Package,
    context: {
      runtime_profile: String,
      cpu_mhz: Long,
      memory_mb: Long,
      timeout_seconds?: Long,
      package: Package,
      target_path: String,
    },
  };
}
```

Cedar's own tools can read this schema, so rules can be checked and tried
without an ES.

### What a rule looks like

```cedar
@id("team-builds")
permit (
  principal == ES::Caller::"spiffe://execution.internal/user/alice",
  action == ES::Action::"run",
  resource
) when {
  resource.publisher == ES::Caller::"spiffe://execution.internal/service/ci" &&
  context has timeout_seconds && context.timeout_seconds <= 3600 &&
  context.memory_mb <= 2048
};
```

ES takes only rules that meet all of these, when a policy is drafted, before its
signing input is written, when it is installed and when ES starts:

- Each rule is a `permit`. A `forbid` is refused: with permits only, what a rule
  gives can be read from that rule alone, and no rule can be lost and take a ban
  with it.
- Each rule has its own `@id`, of at most 64 lowercase letters, digits, dots,
  dashes and underscores, starting with a letter or a digit. Refusals in ES's log
  and the decision record name rules by it.
- Each rule names its actions, with `==` or a list. A rule for every action
  would also permit an effect that a later ES asks about.
- Each rule fits the schema above under Cedar's strict validation.
- Each name in a rule is one that ES gives: each fact of `context` is there for
  every action the rule names, each fact of a package is in the schema, each type
  is that of what it is asked about, and each action is one the rule names. Cedar
  alone answers a question about any other name with a no and says nothing. So
  `unless { context has memory && context.memory > 2048 }` would permit a run of
  any size, because the fact is `memory_mb`. ES refuses that rule.
- A fact that only some of a rule's actions have needs a rule of its own for
  those. Only a mount has `context.package`, so in one rule for `run` and `mount`,
  `unless { context has package && context.package.publisher == ES::Caller::"..." }`
  would let that publisher's packages run. ES refuses that rule.
- A rule asks for the facts of `resource` and of `context.package` only. A package
  that it writes out by its digest can be compared with those two, as in
  `resource == ES::Package::"sha256:..."`. ES gives no facts about it, and Cedar
  answers `has` with a no there too.
- A package that a rule writes out is `sha256:` and 64 lowercase hexadecimal
  digits. A caller or a publisher is a whole SPIFFE ID that an allowlist of ES or
  AGS can let in (section 4), as in
  `ES::Caller::"spiffe://execution.internal/user/alice"`.
  Cedar compares ids byte for byte, and ES never gives one in another form. So
  `unless { resource == ES::Package::"sha256:AB..." }`, with the digest in
  capitals, would permit the package it names. ES refuses that rule.
- `in` stands before a list, in a condition such as `principal in
  [ES::Caller::"...", ES::Caller::"..."]`, and asks whether the list has it. ES
  gives no groups, so after `in` one caller would stand for itself alone and not
  for the callers below its path. ES refuses a rule that has one caller, package
  or action there.
- A caller is compared only with callers, a package with packages, an action with
  actions and a value with values. `context` is used one fact at a time. Tags,
  record values, empty sets, `isEmpty()` and functions such as `ip()` and
  `decimal()` are refused: no fact here needs them.
- The publisher of a package is a caller too, so a rule can compare it with the
  one who asks. `resource.publisher == principal` permits each caller its own
  packages, and `resource.publisher != principal` only those of others. ES
  compares SPIFFE IDs, so one person with two of them is two callers.
- The rules are plain ASCII text, so that what the owner reads is what Cedar
  reads. A character outside it is written as a Cedar escape, such as `\u{e9}`.
  ES refuses such a code for a plain character, because it hides what the rule
  says: `\u{61}lice` is `alice`. A comment starts with `//` on each of its lines.
  Cedar has no `/* */`.
- There are at most 256 rules, and at most 128 KiB of text. A policy without a
  rule is valid and permits nothing.

ES refuses a name or an id in a form that it never gives, but it cannot see a
wrong value, such as a misspelled publisher, the digest of another package or a
limit that is too high, nor that a condition says something else than the owner
meant. Such a mistake can refuse a run that was meant to be permitted, and it can
permit one that was meant to be refused, after `when` as well as after `unless`.
A rule that says what it keeps out, with `unless`, `!` or `!=`, permits whatever a
wrong value fails to keep out: with a misspelled publisher,
`when { resource.publisher != ES::Caller::"..." }` permits the one it was meant to
refuse. So say what a rule permits, wherever that can be said, and try every rule
on runs that it must refuse.

A run without a time limit has no `timeout_seconds`, and a rule that limits the
time has to refuse it as well. After `when`, `team-builds` above does. After
`unless`, "at most an hour" is:

```cedar
@id("at-most-an-hour")
permit (
  principal == ES::Caller::"spiffe://execution.internal/user/alice",
  action == ES::Action::"run",
  resource
) unless {
  !(context has timeout_seconds && context.timeout_seconds <= 3600)
};
```

With `unless { context has timeout_seconds && context.timeout_seconds > 3600 }`,
the rule would permit a run without a time limit.

### How ES decides

- ES evaluates the rules in its own process with the Go library `cedar-go`. It
  asks no other service and reads no file or clock for a decision.
- One rule that permits is enough for its question. More rules never take
  anything away.
- A rule that fails while it is evaluated refuses the whole request, whatever the
  other rules permit. Cedar alone would skip that rule and decide by the others.
  The validation above already refuses most rules that could fail. An integer
  overflow is one it cannot see.
- A request without an authenticated ES caller is never permitted.
- ES asks after the workload grants (section 5B) and before it reads any payload,
  and about a mount after it has verified that mount's evidence and before it
  reads that mount's payload. So a run that the rules do not permit costs no
  payload read.
- The limits the rules judged are the ones the job gets. ES works them out before
  it asks: for a limit that the request leaves out, the rules see what the run gets
  in its place.

### Fixed checks

These stay in ES's Go code. No rule changes one, turns one off or overrules its
refusal, and no rule is asked about them:

- the caller allowlist and the authentication of the caller (section 4);
- the form and the bounds of a request (section 5): its fields, argument and
  environment rules, limits and size;
- the EGS trust model: a signer it does not allow, a revoked signer, a revoked
  artifact, and trust older than ES's trust floor;
- the signature of the artifact's evidence, by the one signing key that ES is
  configured with, and every digest (section 5A);
- what the evidence declares: the environment keys, mount targets, capabilities
  and platform that the publisher signed;
- the runtime profiles ES knows and has enabled, the owner's maxima on `agent/v1`
  (section 6), and the workload grants (section 5B);
- the shape of a `static-script` payload (section 5);
- the reserved paths, and that every mount is read-only (section 6);
- the isolation of the job, which no request and no rule can loosen;
- a Nomad that enforces access control (section 6).

A request passes only when these checks and the owner policy both let it. The
workload grants stay in `es.json`, unsigned: they pick the lane and the identity
of a run, and the owner policy must permit the run and its network as well, so a
grant alone gives nothing.

### The policy document

A policy is one JSON document, with these fields in this order:

| Field | What it holds |
| --- | --- |
| `schema` | `name`, `execution-substrate.owner-policy`, and `version`, `v1`. ES compares both for equality. |
| `installation` | The ID of the one installation the policy is for, as 64 hexadecimal digits. |
| `revision` | 1 for the first policy, and one more for each next one. |
| `previous` | The digest of the revision before, as `sha256:` and 64 hexadecimal digits; 64 zeros in revision 1. |
| `owner_keys` | The public keys whose signatures ES accepts for the next revision: 2 to 8, each with a `name`, spelled like the `@id` of a rule, a `role`, an `algorithm` and `public_key`. The last is the key as its PEM file has it between the two marker lines, without line breaks: the base64 of its SubjectPublicKeyInfo in DER. |
| `rules` | The text of the Cedar rules. |

- The document has exactly one spelling, the one `es policy draft` writes, and
  ES refuses any other. The digest of a revision is the SHA-256 of those exact
  bytes, and the owner signs that digest.
- A policy holds no secret, but it names callers and publishers, so it is as
  private as `es.json`.
- A policy does not expire. It is in force until the owner installs the next one.

### Owner keys and signatures

- `algorithm` says how a key signs. ES takes one: `ecdsa-p384-sha384`, ECDSA with
  a P-384 key over the SHA-384 of what is signed. ES reads it from the key in the
  policy and never from a signature, so nobody can choose another one. A later ES
  can take another one beside it, such as ML-DSA, as a new value here, and the
  owner then moves to it with a change of the keys.
- A key signs the signing input of a document: five lines that name what is
  signed, the algorithm, the role and the digest of the document. A signature made
  for anything else, with another algorithm or in another role, counts for nothing
  here.
- The fingerprint of a key is `sha256:` and the SHA-256 of its `public_key` in
  DER, so it stands for the kind of key as well.
- A key has the role `everyday` or `spare`. One everyday key signs a revision
  that leaves the keys as they are. A spare key signs no such revision, so using
  a spare is always a change of the keys.
- A revision that adds, removes, renames or re-roles a key needs two different
  keys of the revision in force, and the signature of each key it adds, in the
  role `new`, which shows that the key works before anything depends on it. Such
  a revision cannot change the rules as well.
- One lost or stolen key therefore cannot change the keys. The owner takes it out
  with two of the others, which takes at least three keys: with two, the loss of
  one means that the keys can never change again, and ES's commands say so.
- Someone who has one everyday key can change the rules. The owner sees it in the
  revision number and the digest that ES logs, and stops it with a change of the
  keys.
- Revision 1 is signed by every key it names, and by nobody else, since nothing
  vouches for them yet. The person who installs it gives the fingerprint of each
  key, from the owner's own record, as `-trust-owner-key`.
- ES holds no private key and signs nothing here.

### How a revision reaches ES

- Only `es policy install`, run on ES's host by the user ES runs as, brings a
  revision in, and today only while ES is stopped. No route takes one, and no
  request, caller, publisher or other service supplies, selects or changes a
  rule.
- `es policy install` says that it installed a revision only when the database
  that took it was still at its path after the write. Otherwise it ends with an
  error. Where that error says `the write is stored`, the revision is in the
  database that the command opened, and ES starts under it only if that database
  is at the path then.
- ES keeps every revision with its signatures in its installation database
  (`.docs/system_overview/configuration.md`, ES, "state"). Each time ES starts it
  verifies them all again from revision 1 and takes the newest.
- The database also has a floor: the highest revision this installation has had,
  with its digest. ES does not start under an older one, so putting an old policy
  back needs a new revision that the owner signs.
- ES does not start under rules that it does not take. An installed revision can
  have some after a change of ES, or after a restore, which needs every revision
  back. `es policy show` checks the newest revision, its floor and its rules as a
  start of ES does, and says whether this ES takes it, and if not, why. A start
  also writes the floor again, and ES does not start when it cannot.
- After a restore of the database, the owner's own record gives the floor: the
  number and the digest of the newest revision (`es state mark-restored
  -highest-policy-revision -policy-digest`). The number alone would not do. In
  an older copy, a key that a later revision took out still counts, and could
  sign another revision with that number. ES takes the revision at the floor
  only with the floor's digest.
- Today a running ES keeps the revision it started with, so a new one is in force
  from the next start. That is how this ES works, and not a promise: a later ES
  may take a new revision while it runs, by the same checks. Go by the revision in
  ES's log and in each decision.
- ES writes the revision, its digest and the owner keys to its log when it
  starts, and each decision records the revision it was made under (section 5C).

### Reliable submit

The private reliable-submit path decides by the same policy. The exact bytes of
the document in force are part of its admission content, so its digest names
which rules decided (`reliable_submit_operational_handoff.md`, section 3). Any
other document is other content, also when it would permit the same. ES asks
again, by the policy it runs with at that time, before each delivery that can
cause an effect. It does not ask for a delivery that only reads a stored receipt.

### Refusals

| Case | HTTP | Code | Message |
| --- | --- | --- | --- |
| No rule permits the run | `403` | `owner_policy_refused` | `the owner policy does not permit this run: ask the owner of this ES for a rule that permits it` |
| No rule permits its network | `403` | `owner_policy_refused` | `the owner policy does not permit this run to use the network: ask the owner of this ES for a rule that permits it` |
| No rule permits one of its mounts | `403` | `owner_policy_refused` | `the owner policy does not permit this run to mount one of its artifacts: ask the owner of this ES for a rule that permits it` |
| A rule failed | `403` | `owner_policy_rule_failed` | `a rule of the owner policy failed on this request, so ES admitted nothing: ask the owner of this ES to correct the rule` |

The codes and messages are fixed. The caller never learns what the rules say or
which rule failed. The rule that failed, and why, is in ES's log.

### Limits

- The signatures protect the rules from everyone who does not hold the owner's
  keys, except where ES itself is changed. The user ES runs as, and root, can
  replace the ES program, or the whole database with one of another owner or with
  an older copy of its own. The digest of the policy in ES's log and in the
  decision record, compared with the owner's own record, shows that.
- The rules are as good as the facts. `publisher` is what AGS signed about who
  published.
- `cpu_mhz` is the `cpu` of the request's `resources`, in MHz as Nomad counts it,
  or what the runtime profile gives a run whose request leaves it out.
- A time limit is what the request asks for, and a run that reaches it still has
  up to 20 seconds to finish (section 9). A run on `agent/v1` always has a time
  limit (section 6, agent runtime profile). On `static-script/default` the rules decide
  whether ES admits a run without one ("What a rule looks like" above).

### Guardrails

- There is no other rule language, no evaluator outside ES's process, no rule in
  a request or in `es.json`, and no reason code or message that the owner or a
  caller defines.
- Nothing in ES reads the text of a rule except to check and evaluate it.
- A change that lets ES cause a new effect, or give a run more, such as an
  identity, a device or more disk, adds a question for it here. It never comes as
  a new fact, or a new value of one: a rule that was signed before says nothing
  about it. To a new question that is a no, but a fact that a rule does not look at
  holds no run back.
- A new fact describes a run and gives it nothing. A fact, a type or an action
  never gets another name, type, unit or meaning once an owner can have signed a
  rule with it.
- An ES that takes a new version of the policy document, or another algorithm of
  the owner's keys, still takes the earlier ones, because it verifies every
  revision from the first at each start.
- A change of the facts changes the schema above and the tests that compare it
  with the code.

## 6. Submit contract

### Purpose

`POST /v1/executions:submit` performs real execution submission in the current slice.
`POST /v1/executions:submit` remains the MVP execution handoff surface: async,
bounded receipt, and Nomad submission through ES.

### Request contract

**Observed current contract**

- Request body uses the same JSON execution request shape as `:prepare`.
- The request is revalidated through the full preparation path before submission proceeds.
- The shared admission path borrows the caller request and immediately
  deep-copies every mutable member. One private Prepare-versus-Submit intent
  makes that admission-owned working copy the sole mutable authority for mode
  handling, schema defaulting, validation, and normalization. Successful
  admission returns one frozen authoritative snapshot; immutable defensive
  transfer copies are permitted and are not competing authorities.
- The caller retains ownership until the initial admission copy completes and
  must keep the request and every reachable mutable member race-free through
  that copy. Concurrent unsynchronized mutation during copying is a caller
  data race, not an ES synchronization guarantee. After the owned copy
  completes, later caller mutation cannot change admitted or submitted state;
  downstream defensive copies do not create a second mutable authority.

**Current contract invariants**

- Omitted `mode` defaults to `async`.
- Only `async` submission is supported in the current slice.
- The current execution slice only accepts:
  - `static-script` artifacts
  - no required runtime capabilities
  - `target_platform` unset or `docker`
- `invocation.annotations["execution_substrate.runtime_profile"]` selects the runtime profile; section 4B lists what ES accepts. `agent/v1` selects the agent runtime profile, whose requirements, limits and container are in "Agent runtime profile" below.
- In the repo-owned supported-local runtime surface, submit-readiness for an enabled agent profile also requires the configured image to be present and Nomad Docker image garbage collection to be disabled through the Docker plugin's `gc { image = false }`, so repeated client runs from the same prepared environment are not invalidated merely by Nomad's stopped-task image cleanup.
- Runtime mounts, when present, must satisfy both the prepare-time mount request rules and submit-time reserved-path checks.
- Submit resolves payload bytes through the explicit payload digest carried in aggregate evidence, and uses only bytes that hash to that digest (section 5A).
- Submit asks the owner policy the same questions as `:prepare`, in the same
  path, and asks it once more for each mount (section 5D). It cannot bypass a
  policy that `:prepare` would deny.
- Submit evaluates the workload grants of section 5B again with the
  configuration ES runs with at that time. Signed `network_access=true`
  without a grant that names the run's publisher and its authenticated ES
  caller and grants an egress lane is refused with `403
  network_access_not_granted` before payload staging, run ID creation and
  Nomad submission.
- Policy denial happens before payload staging, mount staging, run ID creation,
  and Nomad submission.
- Current submit resolves and freezes one private source-grounded semantic plan
  plus owned payload/runtime-support/mount/trust material before assigning its
  run ID. Successful resolver return is the freeze point. There is no staging
  directory creation, file write, ownership mutation, or Nomad registration before
  that point.
- The private `resolvedExecutionPlan` is admitted semantic truth. It owns
  request/invocation schema facts, effective mode and timeout, CPU and memory,
  runtime-profile identity and selected image, semantic profile/caller
  environment inputs, one typed runtime command, distinct
  artifact/payload/derivation/output identities, ordered governed mounts,
  network permission, current authority inputs, runtime-support digest,
  runtime-identity tmpfs size, and the fixed semantic job envelope. The
  source-grounded payload digest comes only from the discovery/evidence
  relationship already cross-checked by admission; raw payload bytes remain
  material and do not enter the plan or public/Nomad projections.
- Captured host context contains only normalized qualified values: the cleaned
  absolute staging root, qualified owner UID/GID, cleaned absolute SPIRE source
  directory, and trimmed non-empty Nomad datacenter. The results root is
  trimmed, cleaned, and required absolute for current ES service/custody
  qualification, but remains outside the semantic plan, captured host context,
  provider-job projection, and B1 binding. The plan owns none of those
  placement facts and owns no run/job identity, owner-derived environment,
  endpoint URI, staged path, workspace path, or other derived host/run path.
  Runtime-identity tmpfs size remains
  semantic plan state because it changes the workload resource contract.
- After freeze, the run projection combines only the semantic plan, captured
  host context, and assigned locator. It adds run/job identity,
  owner/run/endpoint environment, host/staged mount sources, datacenter,
  endpoint, and derived run paths. Submit builders consume those typed
  projections and do not reread request, prepared admission, live service
  config, runtime-profile maps, workload-Vault/trust/ARS sources, filesystem
  owner state, SPIRE source, or datacenter.
- Current authority handoff is structurally present and unconditional for every
  successful current Submit. For a run without an identity, today every run on
  `agent/v1` and no other, the plan says so in one flag, and the handoff then
  has the shape of section 7 for such a run.
- The semantic plan is admitted semantic truth only. Semantic-plan equality
  across qualified host contexts is not provider-job, dispatch, replay,
  restart, safe-host-substitution, or provider-effect identity. Captured host
  context and run/provider projection add additional execution-shaping facts.
  The later private v1 `PlanBinding` producer now binds admitted semantics and
  captured material identities while keeping host/run facts outside semantic
  binding as later prerequisites. Historical B1 selected no canonical
  encoding, witness, replay, restart, or host-context binding treatment.
- One private typed runtime command is constructed before freeze and copied
  through plan, run, and provider projections. No execution-package or test
  helper owns a second complete supervisor grammar. A complete
  source-distinct literal default-profile expected job, direct pointer-owned
  token/template ledger expanded only in the expected tree, unmodified actual
  job tree, and separate literal authority-handoff expected object reached
  through real `Service.Submit` protect current successful behavior. A finite
  package-local direct-call closure plus exact producer, freeze, validation,
  payload-projection, and metadata inventories protect the B1 shape without
  claiming whole-program noninterference or general analysis. Tranche B2 now
  completes fixed public operational messages, prepared-admission ordinary
  redaction, bounded result-retention logs, selected structured Nomad response
  bounds, an explicit unbounded job-summary compatibility
  policy, and dedicated finite assurance. Reliable keyed-submit runtime
  remains unwired, and native Linux runtime validation remains pending.
- After the freeze, exclusive creation of the run-scoped staging root is the
  first filesystem mutation. ES holds and verifies the parent/root descriptors,
  refuses every pre-existing object type, never adopts or mutates a pre-existing
  name, and revalidates the complete expected tree immediately before the one
  Nomad registration. Expected ownership is an invocation-local hierarchy in
  which each directory owns only its direct-child map and each unique edge owns
  its segment bytes and expected identity once. No cumulative path or second
  full-path index is retained. Revalidation keeps the identity descriptor and
  opens a fresh independent no-follow open-file description for enumeration at
  position zero. That fresh description is used directly, and its observed
  direct-child set must equal the owning node's map exactly. Each expected child
  is then checked descriptor-relative and no-follow for type, device,
  retained identity, owner/group, mode, and link-count policy. The
  revalidation walks down from the run root and opens each directory by its
  name in the parent it still holds, never again from the root, so its work is
  linear in the staged files and folders however deep they are. It holds one
  descriptor for each directory on its current path and none for siblings.
  When everything below a directory is checked, it checks the directory again:
  the directory's state is the one recorded on entry, and its name in the
  parent still leads to it. The visible run root and staging root are checked
  before the walk and after it. Missing,
  replaced, malformed, duplicate, unexpected, symlink, special-file, or
  cross-device state fails closed before Nomad without changing the entry.
  Regular expected children require link count exactly one. Expected
  directories require a positive link count because their count may grow as
  expected child directories are materialized.
  Construction is linear in traversed path-segment occurrences; retained
  variable data is linear in unique edge-segment bytes plus expected nodes;
  validation uses the expected tree plus one fixed enumeration batch. These
  are structural bounds, not exact Go heap, allocator, stack, descriptor, RSS,
  or secure-erasure claims.
  Once creation succeeds, every return closes descriptors and retains the
  visible root. Descriptor-close failure cannot replace a primary error or
  convert an accepted registration into a public failure.
- Payload staging, mount staging, and runtime-ready package assembly are now localized behind one internal ES-owned execution-package layout rather than being public contract.
- Successful and failed post-claim staging remains retained. Terminal result files written under the bounded reserved runtime result directory may also be retained outside staging, but result publication never authorizes staging mutation.

### Agent runtime profile

**Bounded slice contract**

`agent/v1` runs one agent, a program its owner does not fully trust, on a
machine the owner controls. It is an overlay on the current `static-script`
package path: the artifact, the supervisor, the staging tree, the workload user
`10000:10000` and `/execution/run/result` are those of every run. What differs
is the container and what the run is given. A run on
`static-script/default` keeps the Nomad job it had before this profile
existed, byte for byte.

Selection. A request selects the profile with the runtime-profile annotation.
ES refuses it with `400 unsupported_runtime_profile` when
`execution.runtime_profiles.agent.enabled` is not true or the artifact is not
`static-script`. Until WI-4 an artifact whose signed evidence has
`network_access=true` is refused with `403 network_access_not_granted`
(section 5B), so an agent run has Docker network mode `none`.

Image. ES runs the image `execution.runtime_profiles.agent.image` names and no
other. It must be written `<name>@sha256:<64 lowercase hex digits>`, without a
tag. ES startup refuses any other form, because a tag names whatever was last
pushed under it. The digest fixes the image's content; it says nothing about
who built it.

Owner limits. The owner sets four maxima in ES configuration, all required
when the profile is enabled:

| Configuration key | What it bounds | Request field | A request that leaves the field out gets |
| --- | --- | --- | --- |
| `max_timeout_seconds` | time from workload start until the supervisor stops it, 1 to 86,400 seconds | `timeout_seconds` (`0` counts as left out) | the maximum |
| `max_cpu` | CPU in Nomad's MHz, a hard limit, 100 to 2,147,483,647 | `resources.cpu` | the maximum, when it leaves out `resources` |
| `max_memory_mb` | memory in MiB without swap, 64 to 2,147,483,647 | `resources.memory_mb` | the maximum, when it leaves out `resources` |
| `max_processes` | processes and threads in the container at one time, 32 to 32,768 | none | the maximum |

- A request above a maximum is refused with `403 resource_limit_exceeded`, on
  `:prepare` and `:submit` alike, and a message that names the field and the
  maximum. ES never lowers a value the caller asked for: a run under other
  limits than the caller asked for could look like a result it is not.
- A request that gives `resources` gives both of its fields, as on every
  profile (section 5).
- `resources.cpu` below 100 is refused with `400 invalid_request`: Docker
  refuses a container whose hard CPU limit is less than 1 percent of one CPU.
- A run on this profile therefore always has a time limit.

Container. ES submits the run with:

- a read-only root file system. Writable are only the run's own folder
  `/execution/run`, a memory-backed `/tmp` of half the memory limit on which
  programs cannot be started and whose content counts toward the memory
  limit, and what Docker itself provides, such as `/dev/shm`, plus a volume
  for each `VOLUME` the image declares;
- the supervisor as the container's entrypoint, in place of the image's, and
  the image's health check switched off, so no program of the image runs
  before the supervisor has dropped to `10000:10000`;
- an init process, so that finished background processes do not count toward
  the process limit;
- every Linux capability dropped except the seven the supervisor needs to
  prepare the run's folders, start the workload as `10000:10000` and stop it
  (`chown`, `dac_override`, `fowner`, `kill`, `setgid`, `setpcap`, `setuid`),
  and `no-new-privileges`. The workload itself has no capability, as on every
  profile;
- the hard CPU limit, the memory limit and the process limit;
- Docker's own log at most 2 files of 256 MiB, and Nomad's at most 10 files of
  10 MB for each of stdout and stderr. Docker's are that large because Docker
  drops its older file whether or not Nomad has copied it (section 8). They
  can take 512 MiB of the host's disk until the container is removed;
- a Nomad limit on the run's whole time of its `timeout_seconds` plus 600
  seconds, after which Nomad stops the run even when the supervisor has not.
  Nomad counts from the time it creates the allocation, so pulling the image
  and staging count toward the 600 seconds. Nomad stops the run as on a cancel
  (section 9). When the workload was still running then, and within its
  `timeout_seconds`, status reports exit code `143`, or `137` when Nomad had to
  kill the container before the supervisor had recorded the end (section 12A);
- a Nomad kill timeout of 30 seconds, so that a run that is told to stop has
  time to finish its result and the supervisor has time to hand it back
  (section 9);
- `SIGTERM` as the signal with which Nomad stops the run, whatever signal the
  image names (section 9);
- a constraint to Nomad 2.1.1 or later. An older Nomad could ignore a field it
  does not know, such as that limit; under the constraint it never starts the
  run.

What the run is not given. A run on this profile has no workload identity:

- its environment, its Nomad job, its mounts and its staging tree hold no
  `EXEC_WORKLOAD_IDENTITY_ENDPOINT`, no `VAULT_ADDR`, `VAULT_CACERT` or
  `SSL_CERT_FILE`, none of the `EXEC_WORKLOAD_VAULT_*` values, no
  runtime-identity tmpfs, no SPIRE socket or its folder, no workload-zone
  Vault CA and no digest of the workload-zone Vault config;
- the supervisor starts no identity helper. ES tells it so with the argument
  `--no-identity`, never by leaving a variable out, and with that argument the
  supervisor refuses to start a workload when an identity or workload-zone Vault
  variable is present, for example from the image;
- before it starts the workload, the supervisor closes the folders Nomad
  mounts into every container, `/alloc`, `/local` and `/secrets`, to every
  user but root and their owner, the user Nomad runs as. Nomad's own API
  socket is in `/secrets` and is open to every user of the container
  otherwise. If the supervisor cannot close one, or one belongs to the
  workload user, the run fails before the workload starts.

Nomad adds variables of its own to the environment, named `NOMAD_*`. They name
the run, its limits and its job's metadata, which includes the run submitter,
and hold no credential.

Home and temporary folders. `HOME` is `/execution/run/home` and `TMPDIR` is
`/execution/run/tmp`. The supervisor creates both, empty, for `10000:10000`
only. They are on the run's staging disk, so programs built there can be
started. When the supervisor hands the run's files back (section 9), it also
takes both folders back to the platform state owner, closed to everyone else;
what is in them is neither read, normalized nor retained as a result, and stays
in the staging tree like everything else there.

Time to finish. At its time limit, and when it is told to stop, a run on this
profile gets `SIGTERM` and then up to 20 seconds to finish its result, more than
on `static-script/default` (section 9). The supervisor then stops it and hands
back what it had written.

Not covered. The profile puts no limit on the disk the run's folders use. The
private keyed submit path refuses the profile: its contract covers
`static-script/default` only.

### Tranche A resource and filesystem custody contract

The following are active `Bounded slice rule` and compatibility/security
requirements for current Submit:

| Resource | ES consumer limit | Accounting boundary |
| --- | ---: | --- |
| discovery, evidence, workload-zone runtime-config, and trust-model JSON | 256 KiB each | response bytes before strict JSON decode |
| `static-script` payload | 256 KiB | response bytes before the archive's shape is checked |
| `:prepare` and `:submit` request body | 256 KiB | request bytes before strict JSON decode |
| primary Submit payload | 32 MiB, the most ARS stores as one blob | response bytes before resolved material ownership |
| governed mount transport | 8 MiB per mount; 32 MiB aggregate | response bytes, including unknown/chunked bodies |
| complete decompressed mount stream | 16 MiB per mount; 64 MiB aggregate | bytes between gzip and tar, including metadata, headers, padding, bodies, end records, and trailing bytes |
| extracted regular-file bodies | 8 MiB per mount; 32 MiB aggregate | declared and consumed regular body bytes before allocation |
| files and folders of all mounts | 4,096 aggregate | each archive entry, and each folder that only an entry's path names, as its header is read; an entry that names a folder again counts once more |
| one path in a mount archive | 64 names; 255 bytes per name | the entry's cleaned name, before anything is recorded for it |
| runtime-support binary | 32 MiB | stable no-follow regular-file capture |
| normalized Vault CA; selected system CA | 256 KiB each | normalized captured bytes |
| combined workload trust bundle | 524,289 bytes | two bounded inputs plus at most one separator |

Every bounded response rejects `Content-Length` above its effective limit
before reading, reads at most effective-limit-plus-one for all other cases, and
accepts equality only with EOF. A governed mount read receives the smaller of
its per-mount limit and remaining aggregate transport budget. The archive
stream budget is installed before `tar.NewReader`, and the remaining gzip
stream is drained through the same budget after logical tar EOF. PAX local
headers and GNU long names remain supported under that stream budget.

ES stages every file and folder of a mount on its own, and syncs each of them,
so the bytes of an archive do not bound its work: headers compress to almost
nothing. The file-and-folder limit does. All mounts of a request share it, and
an archive mounted at two targets counts twice, because ES stages it twice. ES
stages all that lies below a folder together, so it opens each folder once,
however deep it lies, and most of the time goes to creating and syncing the
files and folders. A folder takes about as long as an empty file. 4,096 comes
from a measurement: ES staged the slowest trees within these limits in 1 to 2.5
seconds on a disk that creates and syncs an empty file in 0.2 milliseconds. A
slower disk takes longer, and when a Submit runs out of time there ("Error
contract" below), ES refuses it and starts no run. A larger tree is mounted as
one archive file inside the mount, which the workload unpacks. The 64-name
limit bounds the folders that staging and the handoff revalidation hold open at
once. A name over 255 bytes cannot be created on Linux at all. ES refuses an
archive over one of these limits with `409 mount_artifact_invalid`, at the
first entry that breaks it, before it claims a run root. The message names the
limit and what to change.

Zero remaining aggregate regular-body budget still permits directories and empty
regular files when compressed and whole-stream budgets remain available; any positive
regular-file body is rejected before allocation. The parser itself performs no
body allocation: it converts a checked header size to a closed internal token,
and a narrow reader allocates only from that token.

The staging parent and results root are opened without following any configured
path component. The run root is claimed with exclusive directory creation and
held by descriptor plus device/inode identity. Descendant creation is
descriptor-relative, no-follow, exclusive for files, and verified for type,
device, link count, owner, and mode on the opened object. There is no claim
marker, cleanup eligibility state, mutation/adoption reopening path,
quarantine rename, general residue or cleanup scan, or recursive whole-root
deletion. The bounded pre-handoff enumeration above is operation-local
completeness validation only and cannot be reused for discovery, adoption,
cleanup, quarantine, or reclamation. These are the rules of an ordinary
Submit. The private keyed handoff, which has no production caller, completes in
place the locked root that a stopped attempt at the same run left
([Operational Handoff](reliable_submit_operational_handoff.md) section 5).

Result packaging may call `openStagingTreeFromQualifiedRoot` to reopen a retained root read-only.
That read-only handle exposes only visibility verification, no-follow directory
opening, and descriptor closure. It exposes no write, unlink, rename, mutation,
adoption, cleanup, quarantine, or reclamation method. Result publication,
terminal status, failure, cancellation, loss, or ambiguity grants no staging
deletion authority.

A post-claim failure preserves its existing primary public error, closes held
descriptors best-effort, and retains all partial invocation-owned state. An
ambiguous Nomad response retains the complete root and preserves the existing
`503 submission_failed` behavior. Successful registration retains the root and
returns the unchanged receipt. Exactly one registration remains.

Incomplete exclusive leaves, unpublished result and normalization temporaries,
and startup capability-probe fixtures remain when exact effect-time identity
for deletion is unproved. Pathname reuse is insufficient. No scan, recursive
cleanup, or later residue-reclamation owner is selected. Automatic whole-run-root reclamation is not implemented;
governed reclamation is an ES-owned `Reopened redesign seam`.
- Governed runtime-mount staging uses a distinct normalized workload-visibility rule: the complete mount subtree has `0755` directories, `0644` non-executable regular files, and `0755` executable regular files. Ownership stays with the selected execution-platform state owner; only executable intent survives archive-mode normalization. The claimed `0750` run-root ancestry and generic private payload, runtime-support, platform, trust, result-auth, and non-mount modes do not change. Exact custody identity registration and complete-tree pre-dispatch validation apply to these mount modes, and the Nomad/Docker mount stays read-only. This candidate-only source rule does not prove the later live Docker bind or native runtime success.
- The Review-07 CUSTODY-MODE-01 repair requires pre-dispatch expected-tree validation to compare the recorded and observed Unix file type, ordinary `0777` permissions, setuid, setgid, and sticky bits exactly. The claimed run root receives the same exact recorded-mode check. A mismatch fails before provider submission without chmod, chown, deletion, or replacement. Object-identity comparisons used for pathname binding and controlled metadata transitions retain their separate meaning.
- The Review-08 REGISTRATION-MODE-01 repair requires each newly created staging child directory and file, after its controlled ownership, mode, and file-content operations, to match the intended Unix file type and all `07777` mode bits before its identity enters the expected tree. A registration mismatch retains the unregistered child and claimed root without metadata repair or deletion and prevents provider submission. Later complete-tree handoff still validates the exact recorded state. This Review-08 source-stage correction required independent re-audit and did not by itself qualify native runtime or deployment behavior; missing historical Review-08 runtime records are not reconstructed by later selected evidence.
- The isolated candidate retains every successfully claimed run root, including terminal success and post-claim failure. Terminal result files remain opaque bundles outside staging; whole-root reclamation remains a pending environment-bound operational/rollout acceptance decision. No reclamation implementation or authority is selected by development-source acceptance.
- For the current `static-script` slice, ES reserves `/execution/run/result` as a writable workload-authored terminal output directory. The workload may write result files there, and ES treats those files as opaque bundle content rather than interpreting their semantics.

### Isolated resolved-plan and custody candidate

This local candidate refines the reopened internal Submit seam and bounded
slice rules; it is not accepted for rollout. `prepareAdmission` owns a copied
request and performs its established artifact, trust, Vault/auth and policy
reads and gates. Following successful admission, `Submit` takes one owned
execution/placement configuration snapshot for subsequent profile, placement
and materialization facts. This is not an atomic snapshot of earlier admission
or all service-configuration reads. Artifact, capability, target and profile gates
precede placement validation; runtime-unavailable still precedes mode rejection,
and sync rejection precedes dependency admission. Policy denial precedes run
assignment, run-specific materialization and Nomad dispatch. Material capture
may now reject before run assignment. A private semantic plan owns admitted
execution meaning and one typed command; private captured material owns bytes,
private host context owns qualified host facts, and a separate custody-placement
value owns both staging and results roots from the same snapshot. The results
root is absent from the semantic plan, host context, job and private v1 binding.

Per-submission byte limits: 256 KiB for the request body, each dependency JSON
body and `static-script` payload; 32 MiB for primary Submit payload; 8 MiB per governed mount and
32 MiB aggregate compressed transport; 8 MiB per mount and 32 MiB aggregate
extracted regular-file bodies; 16 MiB per mount and 64 MiB aggregate for the
complete decompressed tar stream, including headers and trailing bytes; 32 MiB
for a stable no-follow runtime-support file; 256 KiB each for normalized Vault
and system CA input; 524,289 bytes for the combined bundle. Limits are checked
before unsafe allocation or accumulation. All mounts of one submission together
hold at most 4,096 files and folders, and a path in a mount archive at most 64
names of at most 255 bytes. No global concurrency/capacity budget is selected.
Oversize material, unstable files,
invalid roots, unavailable filesystem capabilities, malformed archives and
unsafe links now reject. Startup fails when configured Submit cannot prove a
required capability; prepare-only does not acquire run/staging effects. Two
missing roots in the same deepest existing lookup context reject before
provisioning. Roots with provably disjoint existing parents may be provisioned
one component at a time, with the pair requalified after each creation. Linux
qualification binds the held descriptor to fstat/statx mount ID, canonical
`/proc/self/fd` presentation and bounded mountinfo selection; an opaque
selected namespace root or unprovable mount topology rejects. Darwin binds
F_GETPATH/fstatfs/getfsstat and refuses unprovable same-FSID presentations.
These are implementation requirements, not native Linux qualification evidence.

Exclusive descriptor-held claim refuses every pre-existing run-root object.
Materialization uses captured bytes and verifies the complete expected tree
before one Nomad registration. Every successfully claimed root is retained,
including partial materialization, failed/ambiguous registration, terminal
success and result-publication failure. Cleanup requires effect-time proof of
the exact operation-created object. Incomplete leaves and unpublished result or
normalization temporaries remain when pathname reuse prevents that proof.
Current capability-probe fixtures also remain because their names do not prove
exact-object ownership at unlink time. No cleanup scans or recurses.
Materialization preserves validated archive component names,
including whitespace within a component. Complete-tree pre-dispatch validation
must not retain a descriptor per sibling directory. Existing result directories
and normalization evidence are validated without chown, chmod or adoption.
Fresh pair/topology qualification is a prerequisite for named result operations,
not independent cleanup or existing-object metadata-repair authority. New
unpublished result temporaries/records and newly created normalization
evidence receive their selected owner/mode on creation; existing directories,
finals, and evidence are only checked. Result packaging reopens staging
read-only and uses no-replace publication.
The isolated R1 refinement requires a writer-derived compressed-byte
commitment, held-candidate and installed-winner validation, and a private
authenticated completion record before public result bytes are eligible.
Existing final objects require identity, owner, mode, link-count, size, digest
and stable-path validation. A pre-existing unmarked final is never signed or
adopted on retry. No whole-
root reclamation policy is implemented;
capacity use and sensitive-material residence increase. Captured in-memory
bytes are not durable replay custody, and a held descriptor/tree check does not
prove the later Nomad/Docker mount topology. Image tags do not prove immutable
content. One registration per unkeyed Submit does not deduplicate retries.
The following Review-20/21/22 source-stage fixture requirements and supplied
report outcomes are historical; the dated current evidence overlay follows.
Review-19 independently accepted the bounded A2/material-capture and focused
composition source interaction only. The Review-20 test-owned governed-mount
fixture must later prove actual installed directory and selected file identity
in one live, correlated, bounded native single-host allocation, with a held
pre-registration source anchor and a qualified common filesystem domain.
Failure teardown attempts barrier release or container stop and exact captured
test-owned Nomad job cancellation before closing held source anchors.
Offline modeled comparisons, Nomad/Docker source strings, and equal contents
do not close that gate. A running-deployment topology observation, native
architecture qualification, deployed key isolation, capacity and retention
decisions, and final acceptance remain separate.
The Review-21 test-only repair orders fixed workload readiness after supervisor
preparation, admitted-container identity before effects, installed-object
observation while held, release, and exact-allocation terminal success. The
observer cannot release before readiness or act on a rejected Docker candidate.
Its bounded selected-field Nomad job and terminal reads use fixed safe failures
without raw response bodies, logs, task messages, or allocation formatting.
Control-request success alone is not observed termination. This is a bounded
qualification-fixture rule, not a production lifecycle or authority change.
The test-only `test-mounted-source-identity/v2` projection records anchor,
ready, installed-object observation, release and terminal times separately.
The Review-22 test-owned task-label prerequisite correction applies only to
the fresh installed-identity fixture agent. Its Docker plugin requests exactly
`extra_labels = ["task_name"]`, with volumes enabled and image cleanup disabled
in one profile; ordinary and capability-probe agents retain their prior
configuration. This is a Bounded slice rule for the qualification fixture,
not an unconditional Nomad label guarantee or a production ES contract. The
task driver derives the label from its task identity, and the observer still
requires the actual immutable ID, running state, allocation label and task
label before adoption or any Docker effect. The supplied Review-21 native N4
attempt refused before readiness and installed-object observation and emitted
no v2 identity record; N5 and arm64 did not run. Separately reported N1-N3
amd64 passes remain report-supported pending safe-package inspection. The
repair changes fixture-agent configuration only; native receipt of the label
and installed-object identity require a future witness. Running-deployment,
key, retention, architecture and final acceptance gates remain open.

### Development-source foundation and acceptance boundaries

The 2026-11-13 `DEVELOPMENT_SOURCE_FOUNDATION_ACCEPTED` disposition in
`.docs/standing_rules/execution_admission_and_custody.md` binds the exact authenticated Review-22 implementation archive and
canonical source manifest to the accepted source reviews, selected linux/amd64
and linux/arm64 N1-N5 native programme, and bounded original-byte Review-17
proof contribution. The documentation-only successor preserves the reviewed
implementation bytes; its new all-file manifest is not a historical native
execution identity. Earlier refusals, missing records, supplied-record limits
and process PARTIAL remain historical. The test-owned installed-source witness
does not observe a running deployment or create a production Nomad label rule.

Development-qualified source foundation is an engineering evidence state, not
final product or environment acceptance. It grants no standing workload or
feature/producer enablement, reliable-submit availability, general platform
support, isolated qualification task, staging, cleanup, commit, integration,
merge, publication or deployment authority. Current admission, startup
capability, key-load, no-follow/ownership and authenticated result-byte rules
remain unchanged and fail closed.

A local source-preservation commit is a separate, explicitly authorized effect.
It may be considered after the governing amendment and focused document tests
are reviewed and the exact candidate, index and intended commit contents are
reauthenticated. Development evidence alone grants no Git effect. Integration
into another checkout/branch, merge, remote publication and rollout require
their own authority and applicable checks; a local tracking ref is not current
remote truth. The unresolved publication/remote-owner policy is not selected
here. Absence of a selected production environment alone does not forbid
consideration of a separately authorized local preservation gate.

Environment-bound operational/rollout acceptance remains open. Before expanded
or unattended workload operation it requires a named environment and
architecture; observed actual service/operator/workload trust and permission
relationships; actual running mount/source paths and backing objects; actual
key exposure and isolation, including physical aliases and relevant same-UID
contexts; selected and enforced accumulated-root/result/probe capacity and
sensitive-material residence bounds; and an explicit reclamation owner,
authority and implementation or enforceable bounded operating disposition.
The current-source/environment supported-local consumer interaction must be
qualified when claimed. The selected native programme and test-owned witness
do not replace these observations. Qualification scratch caps, including the
4 GiB task cap and 8 GiB free-space gate, are not an ES product retention
policy. Existing retained test material remains resident and protected pending
its own disposition. No target, trust model, TTL, numeric product cap, cleanup
authority or successful deployment-key-isolation result is selected here.

Selected Submit-path fixed operational messages are `workload-zone vault
configuration is invalid`, `derive execution host context failed`, `stage
workload vault trust material failed`, `derive execution platform state owner
failed` and `execution submission failed`. Registration response JSON is
limited to 256 KiB and one compatible document; unknown provider fields remain
accepted. Raw provider bodies, host paths and request values are not public
error messages. Private admission formatting redacts ordinary output. No
universal provider-response limit is selected; the logs limit is in section 8.
Successful public
receipt, job and handoff shapes stay compatible. Blank schema/version defaults
to v1; explicit nonblank legacy versions remain accepted; mode defaults async,
timeout zero and omitted CPU/memory to 10/128. Environment and mount
admission (section 5) and caller/profile/platform precedence are those of the
shared admission path; the foundation adds no rule of its own. Structural
`reliable_submit` bodies remain strictly rejected. The selected private schema
is `execution-substrate.reliable-submit-request/v1` with nested
`reliable_submit.contract = execution-substrate.reliable-submit/v1` (the public
keyed request names both in `schema` objects instead,
[the submit and recovery contract](submit_idempotency_correlation_and_recovery.md)
section 18); reliable runtime and producer remain unavailable.

### Response contract

**Observed current contract**

Successful response is `202` JSON with these fields:

- `success`
- `submitted`
- `run_id`
- `status`
- `authority_handoff`

**Current contract invariants**

- Successful `:submit` returns a bounded submission receipt.
- The receipt confirms execution handoff through `run_id`, not durable ES lifecycle ownership.
- Current successful receipts use `status = "submitted"`.
- Successful receipts include the bounded non-secret `authority_handoff` facts ES selected for the submitted runtime handoff.

### Explicit non-effects

- No durable ES lifecycle record is created. The entry in the record of
  admission decisions (section 5C) says what ES decided, not what the run does.
- No sync execution result is returned.
- No retry or reschedule policy is created.
- No richer scheduler abstraction is exposed.
- No live Vault, Codex, SPIRE, lease, token-expiry, or approval state is returned.

### Error contract

| Outcome | HTTP | Current code / class |
| --- | --- | --- |
| Malformed or invalid request body | `400` | `invalid_request` |
| Request body longer than 256 KiB | `413` | `request_too_large` |
| Missing authenticated caller | `401` | plain text |
| Disallowed or bootstrap caller | `403` | plain text |
| Prepare-time validation or trust errors | same as `:prepare` | propagated |
| Signed `network_access=true` without a workload grant that names an egress lane (section 5B) | `403` | `network_access_not_granted` |
| No rule of the owner policy permits the run, its network or one of its mounts (section 5D) | `403` | `owner_policy_refused` |
| A rule of the owner policy failed on the request (section 5D) | `403` | `owner_policy_rule_failed` |
| The payload is not a `static-script` ES can run | `403` | `payload_invalid` |
| Unsupported submission mode | `400` | `unsupported_execution_mode` |
| Unsupported artifact type or target platform | `400` | `unsupported_artifact_type` |
| Unsupported required capabilities | `400` | `unsupported_capabilities` |
| Unsupported, disabled, or invalid runtime profile selection | `400` | `unsupported_runtime_profile` |
| `timeout_seconds` or `resources` above the owner's maximum for the runtime profile | `403` | `resource_limit_exceeded` |
| Mount conflict or reserved-path overlap | `409` | `mount_conflict` |
| Invalid or unusable mount artifact | `409` | `mount_artifact_invalid` |
| Payload unavailable | `503` | `payload_unavailable` |
| Execution runtime unavailable | `503` | `execution_runtime_unavailable` |
| Nomad submission failed | `503` | `submission_failed` |
| Request ended while ES resolved the run, checked Nomad's access control, stored the run's admit or a newer trust floor, or staged or checked the run's files, and no refusal of a step stands (below) | `500` | `submission_failed` |
| ES cannot store its decision (section 5C) | `503` | `decision_record_unavailable` |

B2 preserves every status and code above and the public
`{success,error,code}` DTO. The selected cause-bearing messages are fixed:

| Cause family | HTTP | Code | Exact public message |
| --- | --- | --- | --- |
| Workload-zone Vault resolution | `503` | `workload_zone_vault_unavailable` | `workload-zone vault configuration is invalid` |
| Host-context derivation | `500` | `submission_failed` | `derive execution host context failed` |
| Workload Vault trust capture or materialization | `500` | `submission_failed` | `stage workload vault trust material failed` |
| Platform-state owner derivation | `500` | `submission_failed` | `derive execution platform state owner failed` |
| Nomad submission transport, bounded read, decode, trailing document, or missing EvalID | `503` | `submission_failed` | `execution submission failed` |
| The caller left while ES resolved the run, checked Nomad's access control, stored the run's admit or a newer trust floor, or staged or checked the run's files | `500` | `submission_failed` | `the request ended before ES sent the run to Nomad, so no run was started: submit again` |
| The Submit ran out of time while ES staged or checked the run's files, or at another step before ES sent the job to Nomad, when that step gave no refusal | `500` | `submission_failed` | `ES ran out of time before it sent the run to Nomad, so no run was started: submit again, with fewer files in the mounts if this repeats` |
| The caller sent more while ES resolved the run, checked Nomad's access control, stored the run's admit or a newer trust floor, or staged or checked the run's files | `500` | `submission_failed` | `more data arrived on the connection before ES answered, so no run was started: submit again, and send nothing more until the answer arrives` |
| Nomad access control not enforced, an anonymous ACL policy present, or ES's own token not a client token | `503` | `execution_runtime_unavailable` | `execution runtime access control check failed` |

A Submit ends before ES has answered it in three cases:

- Its caller closes the connection, for example at the caller's own time limit.
- Four fifths of `http.write_timeout_seconds` have passed since ES read the
  request's headers: 4 seconds with the 5 of the generated configurations. After
  the whole write timeout ES's HTTP server closes the connection without an
  answer.
- More data arrives on the connection after the request. From then on ES's HTTP
  server no longer notices that the caller leaves. Data that arrives together
  with the end of the request can go unnoticed. It then ends nothing, and ES's
  HTTP server still notices that the caller leaves.

Once it has ended, ES stages no further mount entry and checks no further
directory, reads no further trust model and sends no job to Nomad. The run root
stays, like that of every other failed submission. A Submit that ends while ES
resolves the run, checks Nomad's access control, stores the run's admit (section
5C), or stages or checks the run's files gets the `500` `submission_failed`
answer for its cause above, and no run was started. Two refusals stand instead:
one that came before the end of the request, and, when the time limit ended it,
the one of the step that ran then. When ES cannot store its decision, it answers
`503` `decision_record_unavailable` instead, as section 5C says. If the limit
cut off a request to EGS, ARS or Nomad's access control, that is the refusal ES
gives whenever this request fails: for example `503` `trust_model_unavailable`
for EGS, and `503` `payload_unavailable` for the payload that ES reads from
ARS to check its shape. No run was started then either. One that ends
while ES reads the second trust model, after it stages and checks the files,
gets `503` `trust_model_unavailable`, and no run was started. One that ends
while ES stores a newer trust floor from that read gets the refusal of the read,
when ES could not store the floor or the newer lists refuse an artifact or a
signer, and otherwise one of the three `500` messages above. No run was started
in either case. One that ends while ES waits for Nomad's answer to the job gets
`503` `execution submission failed`, like every submission Nomad did not
confirm: the run may have started. A Prepare ends only when its caller closes
the connection.

No underlying cause, provider body, cause field, diagnostic field, or new code
is included. Existing safe specific errors outside these families remain
unchanged.

### Bounded slice notes

**Bounded slice contract**

- `:submit` is the real execution surface, but it is intentionally narrow.
- It is async-only.
- Its response is a bounded receipt, not a durable run model.
- The Nomad registration response is limited to 256 KiB before buffering and
  must be exactly one unknown-field-compatible JSON document. Exact limit is
  accepted; limit plus one, fixed-length truncation or surplus, malformed or
  trailing JSON, and missing EvalID fail with the fixed submission message.
  Non-success response bodies are not read or exposed.
- It uses the explicit payload reference carried by the ARS discovery record and cross-checks that reference against aggregate evidence rather than treating `artifact_digest` as the payload locator.
- ES submits only to a Nomad that enforces access control (ACLs). After the
  execution plan is resolved and before a run is assigned or anything is
  staged, ES asks Nomad, with its own token, whether that token is a client
  token, and asks without a token whether ACLs are enabled and whether an
  anonymous policy exists. ACLs off, an anonymous policy or any other answer
  refuses with the fixed access-control message above; a transport failure
  refuses as execution runtime unavailable (`503
  execution_runtime_unavailable`, "execution runtime is unavailable"). Either
  way ES creates no run and registers no job. The check runs before every
  submit, so a Nomad that loses its lock later is refused at the next submit.
- ES registers jobs only in Nomad namespace `es-submit-v1`, with a
  least-privilege client token (policy `es-submit-v1`: `submit-job`,
  `read-job` and `read-logs` in that namespace, nothing else). Status, logs,
  result and cancel read and stop jobs in the same namespace with the same
  token. The token file is configured as `nomad.token_file`; see
  [configuration.md](../system_overview/configuration.md#nomad-access-control).
- ES reaches Nomad only over TLS 1.3 and sends its token only to the server
  whose certificate verifies under `nomad.root_ca_file` for
  `nomad.server_name` and carries the key `nomad.server_spki_sha256` pins.
  Any other certificate fails the handshake before ES sends anything; that
  is a transport failure, so the access-control check refuses the submit as
  execution runtime unavailable, as above; see
  [configuration.md](../system_overview/configuration.md#nomad-https).

### Reopened seams

**Reopened lifecycle seams**

- The long-term receipt shape of `:submit`
- The current async-only public contract
- The current execution-package layout and container path conventions behind submission

### Target reliable keyed-submit contract

The current submit contract above remains implemented behavior. A future
reliable keyed submit mode is an opt-in target contract only, governed by
`submit_idempotency_correlation_and_recovery.md`.

That target contract keeps current unkeyed submit valid, until the refusal
change its section 18 selects, while defining the future ES-owned semantics for submit idempotency key handling, submit
correlation, exact replay, conflicting reuse, pending outcome, ambiguous
outcome, expiry, caller isolation, and response-loss recovery.

The target contract covers both ambiguity boundaries:

- caller or adapter to ES response loss after ES may have accepted a
  submission and produced a `run_id`;
- ES to Nomad registration-response uncertainty where ES attempted an
  execution-producing provider effect but cannot prove whether Nomad accepted
  or rejected it.

The target contract reserves only a narrow ES-owned durable
submit-correlation record. It must not become an allocation history, runtime
status timeline, log index, result-content store, cancellation-completion
truth, runtime retry or reschedule policy store, semantic work store,
Coordinator desired state, or Nomad mirror.

The target public opt-in/versioning selection uses the existing
`POST /v1/executions:submit` route for both the current legacy variant and the
future reliable variant. The reliable variant uses the submit-specific request
schema `execution-substrate.reliable-submit-request/v1`, distinct from
`PrepareRequest`. It carries the mandatory top-level structural discriminator
`reliable_submit`, which names the reliable contract
`execution-substrate.reliable-submit/v1` and whose nested `submit_key` field
carries the caller-provided reliable submit key. The request, its
`reliable_submit` object and its `invocation` each name their format or
contract in a `schema` object (section 18 of
[the submit and recovery contract](submit_idempotency_correlation_and_recovery.md)). Current strict
`PrepareRequest` decoding rejects that discriminator before current `Submit`
behavior can run. A changed value in the current `schema_version` field alone is
not the selected discriminator.

Reliable clients must pass two independent fail-closed gates: producer
declaration preflight requiring the exact enabled reliable-submit sub-contract,
and in-band request discrimination. Header-only reliable opt-in is rejected
because current servers may ignore unknown headers and execute the current
unkeyed body. A future supplemental header remains unselected and could only be
supplemental to the required body discriminator.

If reliable support is absent, incompatible, disabled, or unavailable, a
reliable Coordinator or adapter stops before submit. If a reliable body reaches
a future server where reliable mode is disabled or unsupported, that server must
reject before admission is treated as successful, before effect-capable `run_id`
assignment, before execution-package staging, before Nomad registration, and
before fallback to current unkeyed submit.

Section 18 of that target contract selects some public response field names
(the response schema identifier and the `schema` object that carries it,
`submission_outcome`, the 202 answer's `success`, `receipt` and `run` object,
and the refusal body; the receipt's fields stay open), recovery by
resend with no recovery route, the state-path configuration key,
TTL and tombstone handling (how the caps are set and the default retention
window stay open), the HTTP status mapping, the public error codes and
the Nomad reconciliation mechanism; none of them is implemented yet. The
`run_id` generation strategy remains open. The private admission-local foundation selects request-family names,
submit-key syntax, caller/key derivation, composite `ClaimID` construction
through the committed pure-model constructor, and ES-neutral submission-outcome
semantics, but current handlers do not call that foundation. It does not select
or implement source-grounded resolved effective-plan extraction, canonical
effective-plan encoding, `PlanBinding` construction from admitted facts, complete
effective-plan witness construction, durable replay-envelope custody, or runtime
orchestration. The later private PB1 producer and codec-3 synthetic custody
implement only the runtime-unwired internal binding/reload subset; they do
not change this public target contract or create a RunRef/effect permit.

## 7. Status contract

### Purpose

`GET /v1/executions/{run_id}/status` returns the current status projection for a submitted execution.

### Lookup contract

**Observed current contract**

- `run_id` is required in the path.
- ES validates `run_id` before any runtime lookup.
- ES resolves `run_id` through an explicit internal execution-locator policy before reading Nomad.
- Before the job lookup, ES reads its run record (section 4, run submitter).
  That record decides who may ask. For a run that has none, the job's run
  submitter decides, right after the lookup. A run the caller did not submit
  gets the answer that section 4 gives it, before any allocation read.
- Status is read from Nomad job and allocation state.

### Response contract

**Observed current contract**

Successful response is `200` JSON with these current fields:

- `success`
- `run_id`
- `status`
- `lifecycle_projection`
  - `source`
  - `revision`
- `outcome_evidence`
  - `source`
  - `observation`
  - `lifecycle_projection`
    - `source`
    - `revision`
  - `provider_terminal_observed`
- optional `authority_handoff`
- optional `exit_code`
- `terminal`

**Current contract invariants**

- Status is a Nomad-backed projection.
- `lifecycle_projection.source` is `nomad` in the current contract because Nomad is the submitted-execution lifecycle authority.
- No alternate successful `lifecycle_projection.source` value is currently documented. Any future projection source must be recorded in `PLANS.md` and this lifecycle contract before it appears in public status JSON.
- `lifecycle_projection.revision` is an opaque same-run read-coordination token produced by ES from implementation-private lifecycle observation inputs while serving the status request.
- Callers may compare `lifecycle_projection.revision` values for the same `run_id` to detect that ES observed a different lifecycle projection.
- Callers must not parse or order `lifecycle_projection.revision`, infer scheduler or backend state from it, treat it as a Nomad job/allocation identifier or index, or use it as a write precondition for `logs`, `result`, or `cancel`.
- `lifecycle_projection` remains a Nomad-backed projection with `source=nomad`
  and an opaque read-coordination revision; it is not a Nomad scheduler id, ES
  lifecycle store, or write guard.
- `lifecycle_projection.revision` is not a Control Plane workflow version or
  revision, scheduler allocation id, result-reference id, or proof of global
  freshness outside the documented same-run status read model.
- `authority_handoff`, when present, is recovered from the submitted runtime spec and remains a bounded non-secret read fact. It does not make status a run store, scheduler abstraction, live credential observation, or Control Plane orchestration record.
- `authority_handoff.runtime_config_refs` is non-secret handoff evidence only.
  It is not runtime-config authority, live credential truth, token or lease
  truth, or workload-zone Vault semantic ownership.
- The status JSON envelope remains lifecycle projection and evidence only. It
  must not add Control Plane run-control grammar such as review, checkpoint,
  finalization, intervention, approval, hold/resume/reject, Temporal, or
  workflow, and it must not add live credential or security fields such as
  Vault tokens, client/root tokens, unseal keys, JWT-SVIDs, X.509 SVIDs,
  private keys, API keys, proof secrets, secret payloads, lease IDs, or lease
  durations.
- If Nomad shows no allocation of the run and the run is not over (section 12), status still succeeds with `status = "submitted"`.
- While Nomad shows an allocation of the run and the run is not over (section 12), status returns `status = "running"`.
- Once the run is over (section 12), status returns `status = "terminal"`.
- Failed workloads still return `200`; failure is expressed through terminal state plus `exit_code` when available. A status that is not terminal has no `exit_code`. `exit_code` is `0` only when the run's supervisor recorded that (section 12).
- `exit_code` `125` says that the runtime started the run's container again, that this start ran nothing (section 12A), and that nobody saw how the start before it ended, unless the workload itself exited with `125`.
- `exit_code` `123` says that the run's first start came too late and ran nothing (section 12A), unless the workload itself exited with `123`.
- ES must not synthesize richer lifecycle phases than the current Nomad-backed projection exposes.
- `outcome_evidence` is an additive read-only descriptor for the status observation ES just served. In the current slice its `source` is `nomad`; its `observation` label is one of `nomad_job_projection`, `nomad_projected_allocation`, or `nomad_task_state_projection`; its nested `lifecycle_projection` repeats the opaque status read token; and `provider_terminal_observed` says whether this status read observed a terminal provider state.
- `outcome_evidence` remains bounded evidence/projection; current labels are
  compatibility surfaces, not final scheduler/result/log/cancel vocabulary.
- When status observes terminal execution, ES first attempts idempotent retention of any files under `/execution/run/result`.
- Lifecycle projection and result-attempt timing have no staging-mutation
  consequence. Successful, failed, canceled, lost, running, unknown, missing,
  and contradictory provider evidence all leave the same run root retained.

### Authority handoff read surface

**Observed current contract**

`authority_handoff` is present on successful `:submit` responses for new submissions and may be present on `status` responses when ES can recover the submitted handoff facts.

Current shape:

- `authority_path`
- `runtime_profile`
  - `name`
- `identity_handoff`
  - `mode`
  - `endpoint_env`
  - `endpoint_uri`
  - `jwt_svid_target`
- `workload_vault`
  - `auth_mode`
  - `address`
  - `auth_mount`
  - `auth_role`
  - `jwt_audience`
  - optional `ca_cert_env`
  - optional `ca_cert_path`
  - optional `tls_bundle_env`
  - optional `tls_bundle_path`
- `runtime_config_refs`
  - `workload_zone_vault_config`
    - `digest`
- `evidence`
  - `source`
  - `runtime_profile`
  - `identity_handoff`
  - `workload_vault`
  - `runtime_config_refs`

A run without an identity, today every run on `agent/v1` and no other, has
this shape, and the fields it does not list are absent, not empty:

- `authority_path`, which is `none`
- `runtime_profile`
  - `name`
- `identity_handoff`
  - `mode`, which is `none`
- `evidence`
  - `source`
  - `runtime_profile`
  - `identity_handoff`

ES recovers it for `status` from the submitted job when the job names a
profile without an identity. When such a job also carries an identity
endpoint, a workload-zone Vault value or a workload-zone Vault config digest,
the two contradict each other, and ES reports no `authority_handoff` rather
than choosing one.

**Current contract invariants**

- `authority_handoff` is additive and read-only.
- It contains only non-secret handoff facts ES selected, derived, or injected at admission/runtime handoff time.
- It must not expose Nomad job IDs, allocation IDs, task IDs, raw SPIRE socket source paths, Vault tokens, Codex credential material, JWT-SVIDs, leases, token expirations, or rich policy/approval state.
- `authority_handoff` remains bounded non-secret runtime handoff evidence; it
  never becomes a live credential, lease, approval, or scheduler truth.
- Its evidence labels identify the bounded source family for each fact; they are not write preconditions and not ordering tokens.
- `authority_handoff.runtime_config_refs` is non-secret handoff evidence only.
- `runtime_config_refs` inside `authority_handoff` identifies the selected
  workload-zone Vault config digest as evidence only. It must not be used as
  runtime-config authority or live credential truth.
- F0 classifies `authority_handoff` as non-secret runtime-handoff evidence
  only. It is not runtime-identity authority, credential authority, proof of
  live JWT-SVID/Vault token/secret/lease possession, or Control Plane
  review/approval/checkpoint/finalization state.

**Bounded slice contract**

- The current `authority_path` is `workload_identity_endpoint/workload_vault`, and `none` for a run without an identity.
- The current identity handoff mode is `workload_identity_endpoint`, and `none` for a run without an identity.
- The current JWT-SVID target label is `workload_vault`.
- The current workload-vault auth mode is `vault_identity_jwt`.

**Deliberate absences**

- No claim that the workload has successfully used the endpoint.
- No claim that a JWT-SVID, Vault token, Codex token, or lease exists or is still valid.
- No claim that ES has observed or approved Control Plane review/checkpoint/finalization state.
- No claim that the submitted scheduler job or selected allocation identifiers are public contract.

### Error contract

| Outcome | HTTP | Current code / class |
| --- | --- | --- |
| Missing authenticated caller | `401` | plain text |
| Disallowed or bootstrap caller | `403` | plain text |
| Invalid `run_id` | `400` | `invalid_run_id` |
| Execution not found, or the caller is not the run's submitter | `404` | `execution_not_found` |
| Nomad unavailable or unusable runtime response | `503` | `execution_runtime_unavailable` |

### Bounded slice notes

**Bounded slice contract**

- Status is intentionally minimal.
- The projected-allocation list response uses the 256 KiB one-document
  compatible JSON boundary. Unknown provider fields remain accepted;
  non-success bodies are not read for diagnostics.
- Job lookup remains explicitly unbounded but exactly one compatible JSON
  document. The caller environment comes from a `:prepare` or `:submit`
  request body of at most 256 KiB, but Nomad's job summary echoes `Task.Env`
  and the rest of the job, including ES's own job fields and environment
  entries, and no rule bounds that echo. A universal job-summary cap requires
  a separate decision on that bound.
- The contract is built around current Nomad projection rather than a richer ES-owned execution model.
- The public response no longer carries scheduler job/allocation identifiers or task-state detail.
- The projection revision is the only current status lifecycle read-coordination fact; it does not imply an ES-owned lifecycle-state store.
- `authority_handoff`, when present, is a separate runtime-handoff evidence fact, not a lifecycle revision or write-coordination token.
- `outcome_evidence` is a current-slice status evidence descriptor. It does not make Nomad job IDs, allocation IDs, task IDs, task-state detail, or the current allocation-selection rule public contract.
- Lifecycle vocabulary beyond this current Nomad-backed projection, execution
  locator/allocation projection, retained-result route evolution, runtime
  identity handoff ownership, workload-zone runtime-config ownership, and ARS
  discovery/index long-term shape remain reopened seams unless a future source
  explicitly re-derives them.

### Reopened seams

**Reopened lifecycle seams**

- The internal execution-locator policy behind `run_id` lookup
- The current status projection depth
- The extent to which minimal status projection is durable versus slice-bounded

## 8. Logs contract

### Purpose

`GET /v1/executions/{run_id}/logs` returns current execution logs for the selected runtime allocation.

### Lookup contract

**Observed current contract**

- `run_id` validation, internal execution-locator resolution and the run
  submitter check follow the same rules as `status`.
- ES resolves logs through the currently projected allocation.

### Request contract

**Observed current contract**

The query parameter `allow_incomplete=true` asks for what there is of a log
that ES otherwise refuses as incomplete or too large. `true` is its only
value: ES refuses any other, and the parameter given twice, with
`400 invalid_request`. ES refuses a query that it cannot read whole in
the same way, for example one with a broken percent escape or a semicolon,
because the part it cannot read may be this parameter.

### Response contract

**Observed current contract**

Successful response is:

- `200`
- `Content-Type: text/plain; charset=utf-8`
- stdout payload bytes only
- `Execution-Substrate-Logs-Complete: true|false`
- `Execution-Substrate-Outcome-Source: nomad`
- `Execution-Substrate-Outcome-Observation: nomad_task_stdout`
- `Execution-Substrate-Outcome-Access-Class: plaintext_stdout`
- `Execution-Substrate-Provider-Terminal-Observed: true|false`

**Current contract invariants**

- Logs are resolved from the currently projected allocation only.
- Task name is fixed to `task`.
- Output source is stdout only.
- Successful `200` responses may still carry an empty stdout body if the selected allocation has not produced visible stdout bytes yet.
- The successful response headers are additive descriptors for the bytes being returned. They say ES fetched current stdout through the bounded Nomad log path for the selected task; they are not pagination cursors, log revisions, scheduler IDs, stderr indicators, or write preconditions.
- The successful response headers remain the logs envelope. They must not add
  Control Plane run-control grammar or live credential/security fields. The
  stdout body remains payload content under the existing compatibility
  contract; ES does not sanitize, interpret, or promote raw log content into
  scheduler, CP run-control, credential, or policy authority.
- No streaming, pagination, tailing, stderr aggregation, or multi-allocation merge exists in the current contract.
- If logs observes that the run is over (section 12), ES first attempts idempotent retention of any files under `/execution/run/result`.
- Logs retrieval and its result-retention attempt never authorize staging
  deletion or any other staging mutation.
- Successful Logs bytes are opaque authenticated workload output of at most
  64 MiB (67,108,864 bytes), on every runtime profile. They are the bytes
  Nomad holds, including empty bodies: ES normalizes nothing, and cuts a log
  at 64 MiB only for a request with `allow_incomplete=true`.
- “Bounded Nomad log path” above means both the slice-bounded task/allocation
  selection and this limit.

### Complete and incomplete logs

**Observed current contract**

The output of a run reaches ES through Docker's log and Nomad's copy of it,
and both can lose parts. Docker drops its older log file when the run prints
faster than Nomad copies. Nomad stops copying within milliseconds of the
container's end, and keeps at most 10 files of 10 MB of a run's stdout, of
which it drops the oldest. ES therefore compares each log with what the run
printed. These rules hold on every runtime profile:

- `Execution-Substrate-Logs-Complete: true` says that the run has ended and
  that nothing it printed is missing. `false` says that the run still goes on,
  or that parts of its log are missing or may be.
- While a run goes on, ES returns what there is of its log, with `false`, or
  refuses it with `409 logs_too_large` once it is over 64 MiB.
- Of a run that has ended, ES returns a complete log with `true`, and refuses
  any other: with `409 logs_too_large` when the whole log is over 64 MiB, and
  with `409 logs_incomplete` when parts are missing or ES cannot tell. A
  caller that knows nothing of incomplete logs therefore never takes one for a
  complete log.
- With `allow_incomplete=true`, ES returns what there is instead of either
  refusal, at most the first 64 MiB, with `false`. A complete log comes with
  `true` as before.
- ES asks Nomad once per request and does not repair a log. A part that is
  missing stays missing, so asking again changes neither refusal.

How ES knows what the log of a run has to be:

- The supervisor passes the run's stdout on and works out the log that Docker
  makes of it. When the workload has ended, it writes the stdout record,
  `platform/stdout-record.json`, in the run's staging folder. That folder and
  the file belong to the platform state owner; the workload can write to
  neither.
- The record is one JSON object of at most 4 KiB with exactly these fields:
  `schema`, with `name` `execution-substrate.stdout-record` and `version`
  `v1`; `run_id`; `allocation_id`, Nomad's ID of the start the record is
  about; and `log`, with `bytes`, the length of the whole log, and `sha256`,
  its SHA-256 in lowercase hex.
- A log is complete when it has that length and that SHA-256. Nothing can then
  be missing from it, whatever the run printed.
- The whole log is not always the same as what the run printed. Docker passes
  output on in parts, which end at each line break and after each 16 KiB of a
  line, and writes each byte that is not valid UTF-8 within its part as U+FFFD,
  which takes three bytes. A character that two parts share is replaced too. If
  a version of Docker does this in another way, ES refuses the log of such
  output as incomplete although nothing is missing.
- After it has written the record, the supervisor waits until Nomad has copied
  all that Docker passes on before the container ends: at most 30 seconds, at
  most 5 seconds in which the copy does not grow, and at most 2 seconds once
  Nomad has told it to stop. The run's status is `running` until then. It does
  not wait for the copy of a log over 64 MiB, and a copy that stays incomplete
  does not change the run's exit code.
- Of a last line without a line break, Docker passes on what is left after its
  full parts only when the container ends. The supervisor cannot wait for that
  rest. A log in which Nomad has missed it is incomplete.
- The supervisor reads the output until every workload process has ended
  (section 9). When one of them cannot be killed, what it prints later can be
  left out, and the record does not count it then.
- A run has no record when its supervisor refused to start it (section 12A),
  when it could not prepare the run's folders or a stop kept it from doing so,
  when the supervisor could not write one, for example because the disk was
  full, or was killed before it could, for example by Nomad after its wait
  (section 9), or when an ES from before this rule started it. ES then answers
  `409 logs_incomplete`. A record about another start of the run, or one whose
  content is not exactly as above, counts as none.
- When ES cannot read the record, or its size, owner or mode is not as above,
  ES tries again up to four times, because the host's mounts can change at that
  moment. When that does not help, ES answers `409 logs_unavailable`.
- The record is evidence about the log and nothing else: it holds none of the
  output, and ES reads no lifecycle state from it.

### Error contract

| Outcome | HTTP | Current code / class |
| --- | --- | --- |
| Missing authenticated caller | `401` | plain text |
| Disallowed or bootstrap caller | `403` | plain text |
| Invalid `run_id` | `400` | `invalid_run_id` |
| `allow_incomplete` given twice, or with a value other than `true`, or a query that ES cannot read whole | `400` | `invalid_request` |
| Execution not found, or the caller is not the run's submitter | `404` | `execution_not_found` |
| Allocation or logs not ready, logs gone after the run ended, or the stdout record not readable | `409` | `logs_unavailable` |
| Logs longer than 64 MiB, without `allow_incomplete=true` | `409` | `logs_too_large` |
| Logs of a run that has ended with parts missing, or that ES cannot tell to be complete, without `allow_incomplete=true` | `409` | `logs_incomplete` |
| Nomad unavailable or unusable runtime response | `503` | `execution_runtime_unavailable` |

### Bounded slice notes

**Bounded slice contract**

- Lookup through one allocation only is a bounded rule.
- The logs contract is intentionally narrow:
  - task `task`
  - stdout only
  - `text/plain`
  - no streaming
  - no pagination
  - no stderr aggregation
- It is explicitly outside the structured Nomad control-JSON boundary.

### Reopened seams

**Reopened lifecycle seams**

- The internal projected-allocation rule used for log selection
- Current logs minimalism
- The current single-task, stdout-only log contract

## 9. Result contract

### Purpose

`GET /v1/executions/{run_id}/result` returns the retained terminal result bundle for a submitted execution when the current bounded `static-script` workload wrote files under the reserved runtime result directory.

### Runtime output convention

**Bounded slice contract**

- The current `static-script` slice reserves `/execution/run/result` as the workload-authored terminal output directory.
- The workload may create arbitrary regular result files and directories there.
- ES packages retained result content opaquely and does not parse Control Plane semantics, checkpoint decisions, review outcomes, or finalization metadata from those files.
- ES-retained result bundles remain opaque output artifacts owned by ES; a client
  may materialize, review, and finalize their contents semantically, but does not
  own the retained bundle as run-control state.
- Host staging paths, Nomad allocation IDs, and Docker bind-mount sources are not part of the client-facing result contract.

**Reopened lifecycle seam**

- `/execution/run/result` is active for this bounded result-materialization slice, but it remains part of the reopened execution-package and runtime path convention surface.

### How a run ends and its files come back

**Bounded slice contract**

While a run is on, `/execution/run/result` belongs to the workload. ES keeps a
result only after the supervisor has handed the run's files back. When something
ends the supervisor before that, for example the kernel or a power cut, the run
has no result. Otherwise the supervisor does the same however the workload ends:

1. When the run is `timed_out` or `stopped`, or is `identity_lost` while its
   workload still runs, the supervisor sends `SIGTERM` to every workload process
   and gives them time to finish. It goes on as soon as all of them have ended.
   A program that a shell script started has the whole time, also when the shell
   ends first.
2. It sends `SIGKILL` to every workload process that is left, and waits until
   none is. A background process therefore never outlives the run and never
   changes a file while the files are handed back.
3. It gives the run's folders to the platform state owner.
4. It writes the hand-back marker,
   `run/platform/ownership-normalization.json`.
5. It stops the identity helper, if the run has one, and records how the run
   ended (section 12A).
6. It gives Nomad time to copy the run's log (section 8), and exits.

A workload process is any process of the workload user `10000:10000`. One signal
that the supervisor sends with that user's rights reaches all of them at once,
also those that left the workload's session or process group. When one of the
steps 2 to 4 fails, for example because a workload process is still there 5
seconds after `SIGKILL`, the supervisor writes no marker.

The marker says how the workload ended:

| `workload_end` | The workload | Exit code in status | Time to finish on `agent/v1` | Time to finish on `static-script/default` |
| --- | --- | --- | --- | --- |
| `exited` | ended by itself, with any exit code | the workload's own | none needed | none needed |
| `killed` | was ended by a signal that the supervisor did not send, for example because memory ran out | 128 plus the signal's number | none | none |
| `timed_out` | was still running at its `timeout_seconds` | `124` | 20 seconds | 5 seconds |
| `stopped` | was told to stop: a cancel, a stop by the operator, or Nomad's own limit on the run | `143` | 20 seconds | 2 seconds |
| `identity_lost` | lost its identity: the identity helper ended, or had no token for it | `1` | has no identity | 5 seconds, or none needed when it has ended |

- The exit codes in the table are those that the supervisor records (section
  12A). Without its record status can show another one, which Nomad reports: for
  example `137` when the supervisor was killed after it had written the marker,
  or `1` instead of `0` or `125` when it could not write the record. ES does not
  believe a `0` that only Nomad reports (section 12A).
- The first cause that the supervisor learns of counts. A run that is cancelled
  while it finishes after its time limit stays `timed_out`, and gets at most the
  time a cancel leaves it.
- A stop counts before the workload's own end: a run whose supervisor gets a
  stop before it learns that the workload has ended, or within a quarter of a
  second after it, is `stopped`. A host that shuts down tells every process to
  stop at once, and a workload that ends because of that may not have finished
  its work.
- When no stop has come by then, the supervisor kills what is left of the
  workload. A stop that it learns of only later can still make the run
  `stopped`, but nothing of the workload gets time to finish.
- The supervisor goes by what has reached it. When the workload's processes use
  up the run's CPU time, a stop, the time limit and the workload's end can reach
  it late, and in another order than they happened. A workload that ended by
  itself after its time limit can then be `exited`, and one that ended by itself
  before a cancel can be `stopped`. After a cancel there can also be too little
  time left for the hand-back, and the run then ends without a marker.
- A lost identity counts before the workload's own end too. When a workload with
  an identity has ended by itself, the supervisor asks the identity endpoint
  (section 14) for a token. If it gets none, the run is `identity_lost`, with
  any exit code of the workload: a workload that gets no token can end for that
  reason, and with exit code 0. A run that had just finished its work can be
  `identity_lost` too. When the identity helper has ended, the supervisor first
  waits a quarter of a second for a stop, and the run is `stopped` if one comes.
- The exit code alone does not tell the end: a workload can itself exit with
  `124` or `143`.
- A workload has ended by itself once its first process has. The supervisor
  waits for no background process, so the entrypoint has to.
- `exited` does not say that the work succeeded. A workload that fails as it
  starts has ended by itself too, and so has a shell script when a program it
  started failed or was killed. For that, read the exit code in status and what
  the workload wrote.
- The supervisor and Docker's init process count toward a run's process limit,
  with about 20 processes and threads. They are more where a run may use many
  CPUs and its package is large, for example about 30 with 64 CPUs. A limit that
  leaves too little room can make the run fail before its workload has started.
  The supervisor starts all it needs before the workload, so a workload that has
  used up the limit cannot keep it from stopping the run and handing the files
  back.
- On a cancel Nomad waits for the supervisor before it kills the container: 30
  seconds on `agent/v1`, and Nomad's default of 5 seconds on
  `static-script/default`, whose Nomad job stays as it was. The time to finish
  is shorter than that wait, to leave room for the hand-back, the record of the
  end and then at most 2 seconds for the log. If the hand-back does not fit, for
  example because the host's Nomad caps the wait (`max_kill_timeout`), the run
  ends without a marker.
- Docker waits only about 10 seconds when it is itself stopped in an orderly
  way. An `agent/v1` workload that then needs longer to finish is killed with
  its supervisor, and the run ends without a marker.
- An image can name the signal that stops its containers. The supervisor takes
  `SIGHUP`, `SIGINT`, `SIGQUIT`, `SIGUSR1`, `SIGUSR2`, `SIGTERM`, `SIGWINCH` and
  `SIGRTMIN+3` as a stop, and the workload gets `SIGTERM` for each of them.
  With any other signal a stopped run ends without a marker, unless it ends in
  another of these ways before the container is killed. On `agent/v1` that
  concerns only a stop by Docker itself, because Nomad always sends `SIGTERM`
  there.
- A stop that reaches the supervisor while it still prepares the run ends the
  run without the rest of the preparation, with exit code `143`. The workload
  then never starts, and there is no marker and no result. When the stop comes
  just as the preparation ends, the workload can still start. It is then told to
  finish, and the run is `stopped`. A stop that comes before the supervisor has
  recorded the run's start (section 12A) can also end it without any record: the
  run then never started.
- When memory runs out, the kernel chooses the process that it ends by its memory
  and its `oom_score_adj`. A workload starts with 500 and the supervisor has 0,
  so the kernel usually ends a process of the workload, also when the memory of
  the host runs out. A workload can lower its own value to 0. The kernel can then
  end the supervisor instead, and a run whose files are not handed back yet loses
  its result.
- Sockets and named pipes that a workload leaves in its working folder do not
  stop the hand-back. In `/execution/run/result` they do: a result holds only
  files and folders.

ES calls the result of a run **incomplete** when its workload ended in any way
but `exited`, or when the end was not recorded. Such a result is what the
workload had written by its end: a file can be missing, and the last one can be
half written. ES never hands it out unless the caller asks for it.

The marker is one JSON object: `schema`
(`{"name": "execution-substrate.es.runtime-ownership-normalization", "version": "v2"}`),
`status` (`normalized`), `run_id`, `target_uid`, `target_gid`,
`paths_normalized`, `workload_end` and `completed_at`. ES still reads version
1, which a supervisor from an older ES writes: it names its format in
`schema_version` and does not say how the workload ended, so ES keeps such a
result with the end `not_recorded`.

### Reading a result safely

Treat a result as data from somebody else. Git reads the settings of the repository it is started
in, some of which name programs it starts, such as `core.fsmonitor` and `diff.external`, so
a person, script or editor running `git status` or `git diff` there can run a program the workload
chose outside the sandbox; the same holds for an editor or build tool started in the folder. To
take commits out, clone with
`git clone --no-local --no-checkout /path/to/result /path/to/clean` and work in the clone.
Git tries to ignore the hooks and dangerous settings of a repository it clones from, and
`--no-local` makes it do so for a folder of your own too. Unpack the bundle as yourself;
don't add the folder to `safe.directory`. The files in the clone are still the workload's:
don't build them or open them in an editor that runs project tasks outside a sandbox.
To read files without Git, run
`tar -xOzf /path/to/result.tar.gz path/to/file`. Any review step built later must follow this rule,
with a test that uses a result with such a setting.

### Lookup and retention contract

**Observed current contract**

- `run_id` validation and internal execution-locator resolution follow the same rules as `status` and `logs`.
- `result` answers only the run's submitter (section 4, run submitter). ES
  serves a retained bundle when its authenticated record names the caller
  as submitter, and the run record, where there is one, names no other. It then
  asks Nomad nothing. Otherwise it answers as it would for a
  `run_id` with no retained bundle: it needs the runtime, looks the job up
  and checks the run submitter, so a caller that is not the submitter gets the
  answer that section 4 gives it. But for a staging root or a results root that
  fails its checks (below), only a caller that one of these records or the live
  job shows to be the submitter ever gets `result_unavailable`,
  `result_incomplete`, `result_lost` or `result_not_found`. A retained-result
  record that is invalid, or a final with only a `result.commit.v1` record,
  therefore answers `result_unavailable` only while Nomad still holds the job and
  the caller is the run submitter, and `execution_not_found` once Nomad has
  removed it. For such a pair ES asks Nomad only for the job: it reads no
  allocation and neither retains nor repairs the pair. A staging root or a
  results root that fails its checks before ES opens the run's own folder answers
  `result_unavailable`, alike for every caller and every `run_id`, so a topology
  failure never falls through to Nomad. ES reads the run record before all of
  this (section 4): a run whose record says that it was never taken answers its
  submitter `execution_not_found`, also while one of them fails its checks.
- Retained result bundles are stored outside `execution.staging_root_dir` under `execution.results_root_dir`.
- Retained bundles are keyed by `run_id`.
- The only public retained-result lookup reference documented today is the `run_id` in `GET /v1/executions/{run_id}/result`.
- Any later retained-result reference vocabulary must be documented as a safe handle scoped to a `run_id` or another explicitly documented result reference. It must not expose retention filesystem paths, host paths, scheduler IDs, Nomad allocation IDs, support-bundle paths, proof paths, or artifact-discovery/index internals as public lookup material.
- The retained bundle is a tar.gz archive of the reserved result directory contents.
- ES retains a result only once the run is over (section 12), and only when the
  run's hand-back marker is there, is valid, and names this run and the owner of
  ES's execution roots.
- A run's workload starts at most once (section 12A), so its marker is written
  once, and nothing of the run changes the result after that. ES checks this all
  the same: the supervisor removes a marker that it finds before it touches the
  result folder, and ES looks for that same marker again after it has read the
  result. When it is gone, ES keeps nothing and answers
  `409 result_unavailable`.
- While ES has kept no result of a run, `result` goes by what `status` answers
  for it (section 12):
  - When `status` answers `submitted` or `running`, `result` answers
    `409 result_unavailable`. As far as ES knows, a result can still come.
  - When `status` answers `terminal` and the run left no marker, no result can
    come as far as ES knows. `result` then answers `409 result_lost` when the
    supervisor recorded the run's start (section 12A): the workload may have
    written something, and ES leaves its files in the run's staging tree. It
    answers `404 result_not_found` when the supervisor recorded no start, for
    example because the run was cancelled before Nomad placed it, or because its
    image could not be pulled.
  - When `status` answers `terminal` and the run left a valid marker but nothing
    in `/execution/run/result`, `result` answers `404 result_not_found`, however
    its workload ended.
  - These answers go by what ES finds in the run's staging folder. When somebody
    has deleted or changed that folder, they can be different, for example
    `404 result_not_found` for a run that started.
- `404 result_not_found` says neither that the workload never ran nor that it
  finished. Its exit code in status does not say that it finished either.
- `409 result_unavailable` can also be the answer when the run is over, for
  example when ES cannot read the run's marker.
- A plain `GET /v1/executions/{run_id}/result` returns only the result of a
  workload that ended by itself. For an incomplete result it answers
  `409 result_incomplete`, with a message that says how the workload ended, or
  that this was not recorded. A client that knows nothing of incomplete results
  can therefore never take one for a complete result.
- `GET /v1/executions/{run_id}/result?allow_incomplete=true` returns the result
  however the workload ended. An `allow_incomplete` with any other value, or
  given more than once, is `400 invalid_request`, and so is a query that ES
  cannot read whole (section 8).
- The current route shape, public `run_id` lookup, `application/gzip` encoding, and successful outcome-evidence headers are the active bounded compatibility retrieval path for those ES-owned bundles.
- Result retention is idempotent:
  - repeated terminal `status`, `logs`, and `result` calls are safe
  - if an authenticated bundle/record pair already exists, ES reuses it before
    staging traversal or temporary publication, even if retained staging later
    changes or disappears; no refresh or newest-result rule applies
  - a partial or invalid pair fails closed; only an absent final and record
    allows new publication, while already prepared competing candidates retain
    their no-overwrite conflict rule and possible unpublished residue
  - retained bundles are independent of retained staging
- ES retains a result only within these limits, on every runtime profile:

  | What | Limit |
  | --- | ---: |
  | the bundle's tar archive before compression, with its headers and padding | 64 MiB (67,108,864 bytes) |
  | files and folders together | 10,000 |
  | folder levels below `/execution/run/result` | 128 |

  ES measures the whole result before it creates anything in the results
  root, and holds the bundle it then writes to the same limits. Over a limit it
  retains nothing: it keeps no part of the result, leaves no file behind, and
  `result` answers `409 result_too_large`. The files stay in the run's
  staging tree. A result does not shrink after the run has ended, so asking
  again gives the same answer. A bundle that was retained before these limits
  existed stays readable. A result that the supervisor cannot hand back, for
  example because its paths are too long, is lost instead.
- If no retained bundle exists yet, `result` uses the same bounded Nomad-backed terminal observation model as `status` to decide whether retention can be attempted. The marker then decides whether there is a result to retain.
- Result availability is evidence/projection for the ES-retained output surface. `result_not_found` means ES has no retained bundle for that `run_id`; it is not, by itself, Control Plane workflow failure, review failure, checkpoint failure, finalization failure, or Temporal run-control truth.

**Selected isolated R1 byte-eligibility contract.** Configured Submit requires
`execution.retained_result_auth.store_id`, `key_id`, and `key_file` at startup.
The first two are stable, non-secret identifiers of 1–32 ASCII bytes matching
`[a-z][a-z0-9_-]{0,31}`. `key_file` is an explicitly configured, clean absolute
path with a non-root parent directory, outside staging/results storage, to exactly 32 raw bytes of independent
HMAC-SHA-256 key material. ES itself has no default, generator, fallback,
keyring, rotation or automatic recovery for it; on the Remote Alpha box the
first ES upgrade made the file once, with the code of its `provision-key`
command (configuration.md, `execution.retained_result_auth`). ES reads the key once into private service
memory at configured-Submit initialization. A genuinely Submit-disabled
service does not require or read it; `BRINGUP_PROFILE=prepare-only` does not
remove the canonical supported-local Submit configuration or its startup key
and root-capability prerequisites. Retained reads without a configured verifier fail closed. Static file checks
cannot establish deployment isolation against an arbitrary same-UID process.
Actual key isolation and exposure remain environment-bound
operational/rollout acceptance gates. Development-source acceptance does not
establish deployment isolation or remove those gates.
Key exclusion uses the same effective `Clean(TrimSpace(root))` staging and
results paths as root custody; an already canonical key path and every
component of its derived parent are opened exactly, without another trim.
The supported-local setup accepts, from a trusted operator, the two non-secret IDs and a reference to an external key file on the host that runs ES. It
rejects lexically unsafe placement before setup effects, and neither
provisions nor reads the key bytes. Raw key bytes never enter environment
variables, argv, proof assets, workload environment, Nomad, authority handoff
or public output. This lexical fence does not prove physical alias or same-UID
isolation. The proof workspace requires a clean single-leading-slash absolute
non-root path; root and either direction of key/scope containment are rejected
before setup effects. The setup helper dispatches direct-file and canonical
stdin invocations once, while sourcing it for production-function reuse has no
setup effect. Neither rule changes ES key custody or result-publication
authority.

For the bounded supported-local `service-root-v1` rootful identity-mapped
profile, canonical setup is the sole creator of the two fresh configured
execution roots, with owner `0:0` and exact mode `0755`. The generated env
selects one static, no-repair read-only validator for prepare-only bring-up,
the ES launcher, and full-profile submit-readiness through the direct health
check and diagnostics consumer. The validator checks proof binding, generated
config, service image and Dockerfile, root owner/mode/identity, and exact
same-path read-write mounts before the ordinary operator's own write access is
omitted from the readiness test. Generic callers without that profile retain
their prior caller-writable check of existing roots; unknown profiles refuse.
Readiness does not create roots or write staging-invariant evidence. The
`service-root-v1` profile does not alter ES's natural `0750` per-run
directory rule, prove the future container's identity or mapping, or approve
rootless/non-root variants.
The generic ES launcher runs the ES container as the caller's numeric
effective UID and primary GID, so the natural result directories that ES
creates carry the UID and GID of roots the caller created; it refuses before
any image, root or container effect unless both IDs are numeric. Docker gives
that container no supplementary groups, so the roots must carry the caller's
UID and primary GID, and every file the ES config names must be readable by
that UID or GID. The launcher does not branch on daemon labels. On a
user-namespace-remapped daemon, Docker refuses the host networking that
bring-up requires, so ES does not start; rootless Docker is untested and
unsupported for bring-up.
Within this bounded setup profile, the privileged helper checks each new
fixed child against its held no-follow descriptor before owner/mode mutation,
retains both held identities through a final visible pair and proof-root
binding check, and refuses substitution without adoption or cleanup. This
establishes that successful visible roots are the objects the helper held and
initialized. The operator-owned proof parent does not make `mkdir` plus
subsequent `open` atomic: an arbitrary concurrent replacement before
descriptor acquisition cannot be ruled out by a later pathname stat. A
protected creation namespace would be a separate authority decision, not a
claim of this bounded repair.
The retained `execution-roots-setup-safe.json` projection reports only the
fixed profile and successful static configured-root owner/mode check, with no
root paths or key data. Its explicit container-capability-false field is not
a substitute for ES's later behavioral qualification or live proof.

The private record is `<results_root>/<run_id>/result.commit.v3`, mode `0600`,
separate from `ownership-normalization.json`. It is at most 1024 bytes (540
with the longest values) and has exactly twelve LF-terminated ASCII lines,
with no extra bytes:

```text
es-retained-result-commit-v3
store_id=<identifier>
key_id=<identifier>
run_id=run-<16 lowercase hex digits>
submitter_sha256=<64 lowercase hex digits>
workload_end=<exited, killed, timed_out, stopped, identity_lost or not_recorded>
root=<16 lowercase hex device>:<16 lowercase hex inode>:d
run_dir=<16 lowercase hex device>:<16 lowercase hex inode>:d
final=<16 lowercase hex device>:<16 lowercase hex inode>:f
length=<16 lowercase hex digits>
sha256=<64 lowercase hex digits>
mac=<64 lowercase hex digits>
```

`submitter_sha256` is the SHA-256 of the run submitter's canonical SPIFFE ID
(section 4, run submitter), taken from the caller after it was checked against
the run record or, without one, the job's run submitter; retention happens only
after that check.
`workload_end` is the end from the hand-back marker, or `not_recorded` for a
marker of version 1. The marker carries no key: somebody with the rights of ES
or root on the host can change what it says before ES has kept the result.
Version 2, `result.commit.v2` with first line `es-retained-result-commit-v2`,
is version 3 without the `workload_end` line. ES still reads it, with the end
`not_recorded`, and no longer writes it. An ES from before version 3 cannot read
a version 3 result. A run with records of both versions has no valid record.
Version 1 of the record, `result.commit.v1` with first line
`es-retained-result-commit-v1`, at most 512 bytes, had no submitter line. ES no longer reads or
writes it: a final with only a v1 record is a final without a valid record.
All integer fields are unsigned, fixed-width hexadecimal, most significant
digit first. The `d`/`f` suffix is the observed directory/regular-file type.
The HMAC covers every byte through the `sha256` line's LF, including the
domain/version first line; `mac` is the lowercase hex encoding of that 32-byte
HMAC. The bounded reader verifies the HMAC with `crypto/hmac.Equal` before
parsing semantic fields or using a stored length for allocation. It then
requires this exact canonical grammar and rejects unknown versions, duplicate
or extra fields, trailing data, uppercase hex, and wrong run/store/key or
root/run/final identity context. The HMAC key never appears in this record.
Object identities are local custody context, not portable content identity.
The restart claim covers reopening the same backing store/objects with the
same key; it does not promise relocation, backup restore, host migration,
reboot-independent device identity or power-loss durability.

The producer hashes/counts compressed bytes as the archive writer emits them,
including successful compressor close, and compares the synced held candidate
descriptor against that independent commitment. Successful no-replace
installation is not completion. The winner must reopen the final no-follow,
prove it is the held candidate object, and validate metadata, size and digest.
Only then may it exclusively publish a complete authenticated record. A later
or competing publisher that finds an unmarked pre-existing final must not
sign, rebuild-and-endorse or adopt it. It may observe a completed matching
pair, but cannot overwrite or endorse conflicting bytes. Uncertain objects
remain in place; no name-based cleanup or metadata repair is authorized.

Before `Service.Result` succeeds, ES authenticates the record for the requested
run/store and qualified object context, reads the final through the existing
non-mutating no-follow path under the authenticated length and existing size
limit, and compares the length/SHA-256 of the *buffered response bytes* with
the record. It does not validate one pathname read and serve another. The held
final descriptor must itself satisfy the required owner, mode,
link-count, device, regular-file and size policy before any response read;
visible-path identity alone is insufficient. No final and no record retains
the existing terminal lookup/retention behavior. A final
without a valid record, a record without a matching final, altered bytes or
malformed/forged/context-mismatched evidence returns fixed `409
result_unavailable` without Nomad-backed endorsement or repair. A record that
became valid before a publisher error may still authorize a matching read. This
protocol authenticates bytes but is not anti-rollback or a lifecycle truth
source.
Legacy unmarked finals and crash-interrupted final-only states stay unavailable
until a separately selected migration/recovery policy exists.

### Response contract

**Observed current contract**

Successful response is:

- `200`
- `Content-Type: application/gzip`
- retained tar.gz bundle bytes
- `Execution-Substrate-Outcome-Source: es_retained_result_store`
- `Execution-Substrate-Outcome-Observation: retained_result_bundle`
- `Execution-Substrate-Outcome-Access-Class: opaque_result_bundle`
- `Execution-Substrate-Workload-End`: how the workload ended, one of `exited`,
  `killed`, `timed_out`, `stopped`, `identity_lost` and `not_recorded`

**Current contract invariants**

- Without `allow_incomplete=true`, `Execution-Substrate-Workload-End` is always
  `exited`.
- The result endpoint is a retained output retrieval surface, not a lifecycle-state registry.
- ES does not synthesize Control Plane checkpoints, review decisions, or task-finalization outcomes from retained result files.
- ES does not require callers to know host staging paths, Nomad allocation IDs, or Docker bind-mount sources.
- The successful response headers label the body as an opaque ES-retained result bundle. They do not reveal bundle contents, host paths, retention filesystem paths, or any semantic interpretation of the files inside the archive.
- The successful response headers remain the result envelope. They must not add
  Control Plane run-control grammar or live credential/security fields. The
  bundle body remains opaque output content under the existing compatibility
  contract; ES does not sanitize, parse, or promote bundle contents into CP
  checkpoint, finalization, review, scheduler, credential, or policy authority.
- ES does not add raw logs, proof payloads, support bundle payloads, retained-internal metadata, credentials, environment values, TLS/SPIFFE/Vault material, PEM/cert/key
  bodies, endpoint secrets, unsafe paths, scheduler IDs, CP workflow fields,
  review fields, checkpoint fields, or finalization fields to the result
  response envelope. The private completion record contains only
  the bounded authentication fields specified above; its key and key-file
  path are never recorded. Of the retained-internal metadata, only how the
  workload ended enters the public response envelope.
  Workload-authored files under `/execution/run/result` remain opaque bundle
  content; this is not a sanitization guarantee over those workload-authored
  bytes.
- The result route is not a CP artifact-serving authority. A client may consume
  and interpret retrieved bytes semantically, but ES storage layout, retention
  mechanics, and result availability do not become a client's materialization,
  checkpoint, review, finalization, or run-control state.
- Logs are not the result contract; stdout remains a separate narrow logs surface.

### Error contract

| Outcome | HTTP | Current code / class |
| --- | --- | --- |
| Missing authenticated caller | `401` | plain text |
| Disallowed or bootstrap caller | `403` | plain text |
| Invalid `run_id` | `400` | `invalid_run_id` |
| Execution not found, or the caller is not the run's submitter | `404` | `execution_not_found` |
| `allow_incomplete` has a value other than `true`, or is given more than once, or ES cannot read the whole query | `400` | `invalid_request` |
| Execution is not terminal, result is not retained yet, or the retained result or its storage is not readable or usable | `409` | `result_unavailable` |
| The result is incomplete, and the request does not say `allow_incomplete=true` | `409` | `result_incomplete` |
| The run's result is lost (section 9) | `409` | `result_lost` |
| The run's result is over a result limit | `409` | `result_too_large` |
| Execution is terminal, no retained result bundle exists, and none of the rows above fits | `404` | `result_not_found` |
| Nomad unavailable or unusable runtime response while the endpoint still needs terminal lookup | `503` | `execution_runtime_unavailable` |

### Bounded slice notes

**Bounded slice contract**

- The result endpoint is intentionally limited to retained opaque bundles for the current `static-script` slice.
- It does not introduce background lifecycle reconciliation, callbacks, streaming output, or a broad runtime-output platform.
- It does not change ES into the orchestration owner.
- Retained-result route evolution, result-reference vocabulary, result payload
  identity versus artifact identity, CP materialization semantics, and
  artifact discovery/index long-term shape remain reopened seams unless a
  future source explicitly re-derives them.

## 10. Cancel contract

### Purpose

`POST /v1/executions/{run_id}:cancel` requests cancellation of a submitted execution.

### Lookup contract

**Observed current contract**

- `run_id` validation, internal execution-locator resolution and the run
  submitter check follow the same rules as `status`.
- ES confirms the job exists and that the caller submitted it, then issues a stop request to Nomad.

### Response contract

**Observed current contract**

Successful response is `200` JSON with these fields:

- `success`
- `run_id`
- `status`
- `outcome_evidence`
  - `source`
  - `observation`
  - `provider_terminal_observed`

**Current contract invariants**

- Current successful cancel receipts use `status = "cancel_requested"`.
- Cancel is a bounded Nomad stop request, not a wider cancellation model.
- `outcome_evidence.source` is `nomad`, `outcome_evidence.observation` is `nomad_stop_request_accepted`, and `outcome_evidence.provider_terminal_observed` is `false` on the current successful receipt because ES has only observed Nomad accepting the stop request, not provider termination.
- The cancel JSON envelope remains a bounded ES/Nomad handoff receipt. It must
  not add Control Plane intervention, approval, hold/resume/reject, Temporal,
  workflow, review, checkpoint, finalization, operator-approval, scheduler
  authority, or live credential/security fields.

### Error contract

| Outcome | HTTP | Current code / class |
| --- | --- | --- |
| Missing authenticated caller | `401` | plain text |
| Disallowed or bootstrap caller | `403` | plain text |
| Invalid `run_id` | `400` | `invalid_run_id` |
| Execution not found, or the caller is not the run's submitter | `404` | `execution_not_found` |
| Nomad unavailable or unusable runtime response | `503` | `execution_runtime_unavailable` |

### Explicit non-effects

- Cancel does not create a richer cancellation state model.
- Cancel does not purge the Nomad job.
- Cancel does not create a durable ES cancellation record.
- Cancel does not return proof that the workload has stopped. Callers must use status reads for later terminal observation.
- Cancel does not discard what the workload had written. The supervisor hands it back if it can do so within Nomad's wait, normally as an incomplete result (section 9).

### Reopened seams

**Reopened lifecycle seams**

- The current bounded cancellation receipt shape
- The long-term scope of the public cancel surface

## 11. Run-ID and scheduler lookup contract

**Observed current contract**

- `run_id` must match `run-[0-9a-f]{16}`.
- ES owns one explicit internal execution-locator policy for lifecycle lookup.
- The current locator resolves scheduler lookup as `nomad_job_id = exec-<run_id>`.
- Status, logs, and cancel all depend on this derivation today.
- The run submitter check (section 4) reads ES's run record, and the job that
  this lookup names only for a run that has none.
- Status responses expose `lifecycle_projection.revision` instead of exposing that internal scheduler lookup target.

**Current contract invariant**

- This internal locator policy is currently authoritative for lifecycle lookup because ES does not own a lifecycle store: its [run record](run_record.md) says who submitted a run and what ES knows of its handoff, and holds no state of the run.
- The status projection revision is produced after this lookup from implementation-private Nomad observation inputs, and it does not make the locator mapping public contract.

**What this contract does not imply**

- It does not imply ES owns a richer lifecycle namespace.
- It does not imply the current mapping is architecturally untouchable.
- It does not imply a run record exists behind every `run_id`: a run that an ES from before the run record submitted has none.

**Reopened lifecycle seam**

- The mapping is active and meaningful today, but it remains explicitly reopened in the redesign phase.

## 12. Allocation-selection contract

**Observed current contract**

- An allocation has ended when Nomad reports its client status as `complete` or `failed`, or its task as `dead`, and one of these says that its workload does not run: the run's end record (section 12A), a termination with another exit code than `0` that Nomad reports after the task's last start, or that Nomad shows no start of the task, unless the supervisor recorded a start that Nomad shows nowhere. Exit code `0` from Nomad alone says nothing. Nomad reports it, with or without an error, also when Nomad or Docker lost sight of the container, and the workload may then still be running or may have ended with another exit code. Nomad also reports that it could not start a container that did start, when Docker died in that moment.
- The client statuses `lost` and `unknown` are not an end either: Nomad has no contact with the client that runs the allocation, the workload may still be running, and the client reports how it ended once it is back.
- A run is over when its job is `dead` and every one of its allocations has ended. It takes both: Nomad reports a job as `dead` as soon as it accepts a stop, while the workload can still run, and Nomad can still place an allocation while the job is not `dead`. ES reads the job before the allocations, because Nomad places none for a job that is `dead`, unless an operator starts the job again by hand.
- ES uses one explicit internal projected-allocation policy that selects one allocation for detailed status/log lookup: the one that holds the run's one start, which is a start that the runtime supervisor did not refuse (section 12A), however late Nomad changed another one. Nomad keeps only the last ten events of a task, so an end that it shows without a start counts as a start too. When that does not name one allocation, ES takes the one created first of those that started, and when none started, the one created last. Once the run is over, its end record names the allocation, and ES goes by that. When Nomad no longer shows that one, status still gives the exit code, and logs answers `logs_unavailable`.

**Current contract invariants**

- Current logs and detailed status fields are derived from that selected allocation.
- Status, logs and result use the same rule for when a run is over, and ES retains no result before.
- The end record also gives the run's exit code, whatever Nomad reports: Nomad says how the container ended, and that can be later and in another way than the workload. Only without an end record does the exit code come from Nomad.
- Nomad removes the allocations of a stopped job before the job itself, also one that had not ended. So when Nomad shows no allocation, or only starts that the supervisor refused, and the supervisor recorded a start in the run's folder and no end, the workload may still be running, and ES answers `execution_not_found`, as it does once Nomad has removed the job. A folder that is gone counts as one with a start and no end. When ES cannot read the folder or its end record, it answers `execution_runtime_unavailable`.
- A run whose client does not come back, or whose end neither the supervisor recorded nor Nomad saw, for example because the host lost power, stays `running` until Nomad removes it, also when its workload does not run any more. Nomad removes only a job that is `dead`, so the caller must cancel a run that still waits for its client. After that, ES answers `execution_not_found`.
- A run whose end the supervisor recorded stays `running` too, for as long as Nomad does not see that its container ended. When that lasts, the caller can cancel the run: once the container is gone, ES gives the exit code from the record, and the result.
- That allocation-selection rule does not define public `lifecycle_projection.revision` semantics or a scheduler ordering promise.

**Bounded slice contract**

- This rule is valid only because a run's workload starts at most once (section 12A), so at most one of its allocations ran it.
- It is not a general multi-allocation lifecycle model.

**Reopened lifecycle seam**

- If multiple meaningful allocations become normal, this rule must be revisited explicitly before contract changes land.

## 12A. One start per run

**Current contract invariants**

- The workload of a run starts at most once. ES checks trust when it admits a run, not when the runtime starts the run's container.
- The runtime can start that container again without asking ES, although ES's jobs set restart and reschedule attempts to `0`. Nomad does so when its host lost power and it cannot attach to the container again, when it replaces an allocation whose client it lost contact with, and when an operator restarts or stops the allocation.
- The runtime supervisor, which starts before every other program of the run, therefore records the start before it changes anything of the run: it creates the empty file `run-started` in the run's `platform` folder, which the workload cannot write, and syncs the file and the folder to stable storage. Only then does it prepare the run's folders and start the workload.
- When something already has that name, the supervisor starts nothing, changes nothing the first start left behind, and exits with code `125`.
- A run can start only within one hour of its admission. Nomad can hold a job for much longer until a client is there and has the memory and CPU for it, and nothing sees a revocation in between. The supervisor compares the host's clock with the modification time of its own program, which ES writes for each run before the last trust check of the admission. When more than an hour has passed, or the clock is more than a minute behind that time, it starts nothing and exits with code `123`. It has recorded the start by then, so the run never starts later.
- When it cannot create or sync the file, or read that time, it starts nothing and exits with code `1`. The file can exist all the same, and a later start then exits with `125` although the workload never ran.
- Once the run has ended, the supervisor writes its end record: `run-ended.json` in the same folder, with the run's exit code and the allocation it ran in. The record is there as a whole or not at all, and it is on stable storage before the supervisor exits. When the supervisor handed the run's files back (section 9) and could write this record, so are the files in `/execution/run/result` and the hand-back marker, without which ES keeps no result. Only the stdout record and the wait for the log come after the end record (section 8), so what kills the supervisor during that wait does not change how the run ended. A start that the supervisor refuses leaves no end record.
- When the supervisor cannot write the end record, it exits with `1` where it would have exited with `0` or `125`: ES does not believe a `0` without the record, and would take the `125` for a refused start.
- ES syncs every file and folder it staged for the run to stable storage before it hands the run to Nomad, so a start after a power cut finds its inputs whole.

**What this contract does not imply**

- Exit code `125` does not say how the first start ended, and a workload can exit with `123` or `125` itself.
- A run can end without an end record: the supervisor was killed, or the host lost power, before it could write one. ES also has none once someone has deleted the run's folder.
- A start that ended after the file was written and before the workload started, for example in a power cut, also used up the run. To run the workload then, submit a new run, which ES admits anew.
- The hour limits when a run can start. It stops no run that has started. It holds only as far as the host's clock is right: on a host whose clock stood still or was set back, a run can start later.
- It does not cover a run that an ES without this rule submitted. Such a run has no end record, so after the upgrade of ES its status is `running` when it ended with `0`, also if it was `terminal` before, and ES hands out its result only if it had retained it by then. When it ended with another exit code and left no hand-back marker, `result` can answer `404 result_not_found` although it may have written files. Let these runs end and fetch their results before the upgrade.

## 13. Failure and status-code matrix

| Outcome | Endpoints | HTTP | Response form | Current code / note |
| --- | --- | --- | --- | --- |
| Successful prepare | `:prepare` | `200` | JSON | `PrepareResult` |
| Successful submit | `:submit` | `202` | JSON | `SubmitResult`, bounded receipt |
| Successful status | `status` | `200` | JSON | `ExecutionStatusResult` |
| Successful logs | `logs` | `200` | `text/plain` | stdout only; `Execution-Substrate-Logs-Complete` says whether it is complete |
| Successful result | `result` | `200` | `application/gzip` | retained opaque tar.gz result bundle |
| Successful cancel | `cancel` | `200` | JSON | `ExecutionCancelResult` |
| Invalid request body, request validation failure, or request/fact mismatch | `:prepare`, `:submit` | `400` | JSON | `invalid_request` |
| Request body longer than 256 KiB | `:prepare`, `:submit` | `413` | JSON | `request_too_large` |
| Unsupported, disabled, or invalid runtime profile selection | `:prepare`, `:submit` | `400` | JSON | `unsupported_runtime_profile` |
| `timeout_seconds` or `resources` above the owner's maximum for the runtime profile | `:prepare`, `:submit` | `403` | JSON | `resource_limit_exceeded` |
| Unauthorized caller | all lifecycle/execution endpoints | `401` | plain text | authenticated caller identity required |
| Forbidden caller | all lifecycle/execution endpoints | `403` | plain text | bootstrap or disallowed identity |
| Aggregate artifact evidence invalid during admission | `:prepare`, `:submit` | `403` | JSON | `artifact_evidence_invalid` |
| Signed `network_access=true` without a workload grant that names an egress lane | `:prepare`, `:submit` | `403` | JSON | `network_access_not_granted` |
| No rule of the owner policy permits the run, its network or one of its mounts | `:prepare`, `:submit` | `403` | JSON | `owner_policy_refused` |
| A rule of the owner policy failed on the request | `:prepare`, `:submit` | `403` | JSON | `owner_policy_rule_failed` |
| The payload is not a `static-script` ES can run | `:prepare`, `:submit` | `403` | JSON | `payload_invalid` |
| Aggregate artifact evidence not registered for admission | `:prepare`, `:submit` | `404` | JSON | `artifact_evidence_not_found` |
| Invalid `run_id` | `status`, `logs`, `result`, `cancel` | `400` | JSON | `invalid_run_id` |
| Execution not found, or the caller is not the run's submitter | `status`, `logs`, `result`, `cancel` | `404` | JSON | `execution_not_found` |
| `allow_incomplete` given twice, or with a value other than `true`, or a query that ES cannot read whole | `logs`, `result` | `400` | JSON | `invalid_request` |
| Logs not ready, or logs gone after the run ended | `logs` | `409` | JSON | `logs_unavailable` |
| Logs longer than 64 MiB | `logs` | `409` | JSON | `logs_too_large` |
| Logs of a run that has ended not complete, or not known to be | `logs` | `409` | JSON | `logs_incomplete` |
| Result not ready, not retained yet, or not readable or usable | `result` | `409` | JSON | `result_unavailable` |
| Incomplete result, asked for without `allow_incomplete=true` | `result` | `409` | JSON | `result_incomplete` |
| Result lost (section 9) | `result` | `409` | JSON | `result_lost` |
| Result over a result limit | `result` | `409` | JSON | `result_too_large` |
| Terminal execution has no retained result bundle, and none of the rows above fits | `result` | `404` | JSON | `result_not_found` |
| Aggregate artifact evidence unavailable after registration | `:prepare`, `:submit` | `503` | JSON | `artifact_evidence_unavailable` |
| ES cannot store its decision (section 5C) | `:prepare`, `:submit` | `503` | JSON | `decision_record_unavailable` |
| Submit ended while ES resolved the run, checked Nomad's access control, stored the run's admit or a newer trust floor, or staged or checked the run's files, and no refusal of a step stands | `:submit` | `500` | JSON | `submission_failed`; no run was started |
| Nomad unavailable or malformed runtime response, or a run folder or end record (section 12) or a run record (section 4, run submitter) that ES cannot read | `status`, `logs`, `result` when it still needs terminal lookup, `cancel`, and submit runtime path | `503` | JSON | `execution_runtime_unavailable` or `submission_failed` depending on operation |
| Workload failure reflected in status | `status` | `200` | JSON | failure is expressed in Nomad-derived fields, not a separate HTTP error |

`execution_not_found` is a lifecycle observation absence on the current Nomad-backed lookup for the supplied `run_id`, or the same answer to a caller that is not the run's submitter (section 4, run submitter), or the answer for a run that Nomad no longer shows and that is not known to have ended (section 12), or for a run whose run record says that it was never taken (section 4). It is not a producer declaration incompatibility and not, by itself, a submit-readiness or substrate-health result.

## 14. Runtime identity and lifecycle edge

**Observed current contract-adjacent conventions**

- The Workstream F F0 ownership decision lives in
  `.docs/system_overview/runtime_identity_handoff.md`.
- Runtime identity handoff is currently ES-selected and platform-delivered.
  ES owns handoff selection, env injection, reserved path layout, mounts, and
  Nomad job construction for the current slice.
- A run on `agent/v1` gets no runtime identity handoff at all: none of the
  environment, mounts, helper or trust files this section describes
  (section 6, agent runtime profile). The rest of this section is about every
  other run.
- ES injects the current endpoint-discovery environment conventions:
  - canonical `EXEC_WORKLOAD_IDENTITY_ENDPOINT=unix://<ES-owned run-scoped endpoint>`
- ES also injects the current non-secret workload-vault runtime inputs derived from the resolved workload-vault auth plan.
  - `VAULT_ADDR`
  - `EXEC_WORKLOAD_VAULT_AUTH_MODE`
  - `EXEC_WORKLOAD_VAULT_AUTH_MOUNT`
  - `EXEC_WORKLOAD_VAULT_AUTH_ROLE`
  - `EXEC_WORKLOAD_VAULT_JWT_AUDIENCE`
  - when configured, `VAULT_CACERT=/execution/run/platform/workload-vault-ca.pem`
  - when configured, `SSL_CERT_FILE=/execution/run/platform/workload-ca-bundle.pem`
- The runtime-identity workspace is mounted as writable tmpfs in the current submit slice.
- The bounded slice-1 implementation keeps the workload-visible endpoint but
  puts the runtime-side owner behind it in a platform-owned helper launched by
  a platform-owned supervisor.
- The runtime supervisor/helper owns the in-task endpoint implementation,
  helper-private SPIRE traversal, readiness-before-workload, and
  root-to-workload privilege boundary for the current implementation.
- SPIRE owns JWT-SVID issuance.
- Vault owns token, secret, and lease issuance after workload-side login.
- ES exposes the same bounded non-secret facts through `authority_handoff` on submit/status when available. That read surface is evidence of the submitted runtime handoff, not evidence of live credential possession.

**Current contract invariants**

- Caller runtime mounts must not overlap the ES-owned subtree that backs the discovered endpoint.
- `EXEC_WORKLOAD_IDENTITY_ENDPOINT` is the bounded workload-visible discovery
  contract only. It is not raw SPIRE socket exposure, Vault token brokerage,
  runtime-config authority, or a secret payload.
- The endpoint answers a request with the error `identity_unavailable` when it
  has no valid token, for example because SPIRE has not answered in time. From
  then on it has none for any request, also when SPIRE answers again: a workload
  may have given up work because it got no token. The run ends as
  `identity_lost` (section 9), unless something else ends it first.
- ES derives the bounded workload-vault handoff from workload-zone vault runtime fields plus `workload_vault_auth.default_mode`.
- If that runtime config supplies Vault CA trust material, ES stages it as workload-visible trust files and uses standard TLS environment rather than disabling verification.
- ES does not turn runtime identity or Vault-auth failures into a distinct ES lifecycle phase.
- ES does not broker Vault tokens, Vault secrets, JWT-SVID payloads, leases,
  Codex credential material, or credential payloads. The selected workload is
  responsible for using the existing identity endpoint and workload-vault
  metadata to read material it is allowed to read.
- Runtime identity and workload credential handoff remain non-secret and
  workload-side; ES must not become a Vault token broker or Codex credential
  broker.
- ES does not expose live runtime credential state through `authority_handoff`.
- The first platform-owned runtime-identity slice is intentionally limited to platform-controlled non-root workloads with no privilege-escalation path.
- The public runtime identity endpoint must remain a bounded platform endpoint, not a raw SPIRE proxy.
- Current helper/root/Nomad task user/SPIRE traversal/reserved-path surfaces
  are bounded or compatibility-heavy, not final generalized architecture.
- Runtime-config refs, `authority_handoff.runtime_config_refs`, ARS blob
  storage/read mechanics, digest-only runtime-config refs, and
  `workload_vault_auth.default_mode` are not runtime-identity or credential
  authority.
- EGS `publication.version`, EGS unsigned publication metadata, AGS
  `policy_decisions`, retained bundles, `outcome_evidence`,
  `authority_handoff`, IM profiles, support bundles, logs, traces, reports,
  `.out` artifacts, and CP review/approval/checkpoint/finalization state are
  not runtime-identity or credential authority.

**Reopened lifecycle seams**

- The reserved-path conventions
- The endpoint environment convention
- The extent to which runtime identity handoff should remain part of the public execution contract
- The long-term runtime-identity owner, helper/root/task-user model, SPIRE
  selector posture, Vault posture, and reserved-path architecture

## 15. Bounded slice rules

**Bounded slice contract**

- `:prepare` is active today but bounded.
- `:submit` is bounded async-only submission.
- Allocation selection is a slice rule, not a general lifecycle model.
- Status is a minimal Nomad-backed projection.
- Logs are a minimal single-allocation stdout contract.
- Result retrieval is a bounded retained opaque bundle contract for `/execution/run/result` in the current `static-script` slice.
- `agent/v1` is a bounded runtime-profile slice rule layered on the current `static-script` package/runtime path, without an identity and, until WI-4, without a network.
- The `execution_substrate.runtime_profile` annotation remains preserved
  unless an explicit migration/versioning plan exists.
- No retry or reschedule policy is exposed.
- No rich ES-owned lifecycle model is exposed.

These rules are active today, but they should not be preserved by inertia.

## 16. Deliberate absences

**Deliberate absences**

- No ES-owned run persistence
- No ES-owned lifecycle-state store
- No route or field that shows the record of ES's admission decisions (section 5C)
- No retry or reschedule control surface
- No multi-allocation aggregation API
- No streaming logs contract
- No stderr or multi-task log contract
- No ES interpretation of retained result bundle semantics
- No ES-owned checkpoint, review, or terminal-finalization model
- No synthetic ES lifecycle phases
- No public contract for runtime token minting
- ES must not absorb CP attempt/review/checkpoint/finalization semantics.
- ES must not become a Vault token broker, Codex credential broker, IM
  readiness authority, CP run-control authority, or maintenance-agent
  authority.

The [run record](run_record.md) is the one accepted exception to the first two
absences: one record for each run that ES admits, with its submitter, its
handoff and its end, but no state in between. Its first part is implemented: the
submitter, which decides who may ask about the run (section 4, run submitter),
and the handoff. The end is not, and no other section of this document includes
it.

## 17. Reopened lifecycle seams

- The public role of `:prepare`
- The bounded receipt shape of `:submit`
- The internal execution-locator policy behind `run_id` lookup
- Allocation selection
- Runtime identity reserved-path conventions
- Current logs minimalism
- Current retained-result bundle convention and `/execution/run/result` runtime path
- Current runtime-profile annotation
- The extent to which lifecycle minimalism is durable versus slice-bounded

These seams are active today and intentionally not fixed.

## 18. Decision rules for future edits

- Do not omit active endpoints from this contract document.
- Label bounded slice rules as bounded.
- Keep public response and error semantics here instead of leaving them only in code comments.
- Move implementation detail into `.docs/execution_lifecycle/implementation.md`.
- Keep high-level lifecycle ownership in `.docs/execution_lifecycle/design.md`.
- Do not describe a contract as fixed unless that decision is explicit and intentional.

## 19. Final-audit archive and execution-root contract refinements

Each runtime mount archive uses one invocation-local iterative compressed
byte-radix namespace ledger. Its non-root labels are substring views into
normalized names already retained by the ordered validated entries; branches
are keyed by the next byte, terminals distinguish directory and regular file,
and the ledger creates nodes only for accepted terminals and required branch
points. It does not split per path segment, copy cumulative prefixes, recurse,
or build a second full-name index. File ancestry is recognized only across a
`/` boundary. Probe precedes type/body work where required by existing error
precedence, while commit occurs only after every fallible per-entry check and
the ordered entry append.

This structural repair preserves repeated directories, implicit-parent
completion, normalized-alias behavior, duplicate/file-directory/ancestor
refusals, entry order, and all existing compressed, body, aggregate, and
complete decompressed-stream limits. The ledger also says how many files and
folders a name creates, which is what the file-and-folder limit in section 6
counts, so ES keeps no second index for it. Reachable PAX/GNU deep/shared-prefix
fixtures and the exact 32,768-header EOF boundary instrument real production
probe, comparison, lookup, allocation, and commit sites. The pinned Go
`archive/tar` reader's 1-MiB hidden special-file processing limit is inherited
dependency behavior. ES's own limits on a path's names, a name's bytes and the
files and folders of all mounts are separate and lower, and dependency refusal
is not radix coverage.

`execution.staging_root_dir` and `execution.results_root_dir` are one
operation-local qualified root set. Lexical non-overlap is an early shape
check, not physical proof. Canonical descriptor identity and platform topology
must reject equality and either-direction ancestry before startup provisioning,
Submit claim, or every named retained-result mutation. Linux derives source
coordinates from the held descriptor presentation and its mount-ID-selected
bounded mountinfo record only when that record has canonical pathname-root
semantics. Complete source-valid `nsfs` records with opaque namespace-object
roots remain in snapshot integrity and descendant checks, but an opaque
selected root refuses before coordinate arithmetic or effects; its mountpoint
and the configured spelling are never substitute coordinates. The accepted
opaque envelope is an exact `mnt|net|uts|ipc|pid|user|cgroup|time` kind plus a
canonical decimal inode label, without numeric interpretation or a separate
ES width limit. Malformed or other non-path roots reject, and recognizing such
records does not authorize `nsfs` as a configured execution-root filesystem.
Darwin uses `F_GETPATH`/`fstatfs`/bounded
`getfsstat` and rejects same-FSID distinct presentations. Ambiguous
dual-missing roots fail closed. Existing retained bundles remain readable when
staging is absent; missing results are not provisioned by reads, and topology
failure does not fall through to Nomad.

Modeled topology tests do not claim an actual bind or casefold mount. C's
selected native observations remain historical evidence for exact C source and
its environments, not executions of the then-unaccepted integrated tree; T and
that candidate did not inherit C's development acceptance. At that gate, local
source or integration acceptance required focused candidate-specific
changed-interaction assessment and validation, followed by separate explicit
commit authority. PR #8 later completed source publication of the accepted
tree, without operational qualification.

Running-deployment topology observation for a claimed Remote Alpha environment,
real repaired-helper mounted-alias fixtures where the operational claim depends
on them, and native syscall and mount-crossing evidence for each claimed Linux
operating architecture remain environment-bound qualification requirements.
They are not an independent blanket prerequisite to a separately authorized
local commit. A concrete uncovered changed interaction or operating claim may
require a separately selected bounded witness; merge ancestry alone does not
create a blanket native campaign. No integrated native observation,
supported-host qualification, or rollout readiness is inferred here. Operational topology,
key exposure, capacity, sensitive-material residence, reclamation, and
publication gates remain open for their operational scope. See
`.docs/standing_rules/execution_admission_and_custody.md` under
"Current paired-root custody and acceptance scope" and the current gates in
`.docs/system_overview/remote_supported_host_alpha.md` and
`.docs/system_overview/supported_linux_host_qualification.md`.
