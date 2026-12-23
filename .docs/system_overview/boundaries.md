# Service Boundary Map

## 1. Purpose and scope

A boundary in this repository is an ownership line: which service is authoritative for a behavior, which other services consume that behavior, and which responsibilities remain explicitly outside that service.

This document records the repository's current service ownership in the bounded platform phase described in `PLANS.md`. The boundaries below are real and active today, but they are not automatically permanent architecture. Where the current split is serving a bounded slice, compatibility need, or inherited choreography, that is called out explicitly.

## 2. How to read this document

- **Observed current boundary**: A service split or responsibility line that is implemented and visible in the current Go repo.
- **Current ownership**: Behavior or data the service is currently authoritative for.
- **Explicit non-ownership**: Behavior the service currently must not be treated as owning, even if it collaborates closely with the owning service.
- **Temporary compatibility edge**: An active boundary behavior retained to keep the current slice coherent or interoperable. It should not be treated as settled architecture without being named again elsewhere.
- **Reopened redesign seam**: A boundary that is active today but explicitly reopened in `PLANS.md` and related design docs. The current shape is descriptive, not final.

## 3. Boundary map overview

| Service | Observed current boundary | Current ownership summary |
| --- | --- | --- |
| ARS | Storage and artifact discoverability service | Blob storage, integrity enforcement, evidence-centered artifact registration, and canonical artifact retrieval |
| AGS | Artifact publication service | Evidence-first publication assembly, caller-bound publication claims, and publication into ARS |
| EGS | Trust model publication service | Signed signer/artifact runtime-trust publication plus separate EGS-owned publication metadata |
| CGS | Authorization service | Direct authorize-only decision surface backed by caller/workload identity checks and explicit `id.conf` subject policy |
| ES | Admission, submission, and lifecycle projection service | Execution request validation, composition across upstream services, Nomad submission, and bounded execution status/log projection |
| MAGS (optional add-on) | Door from runs to model APIs | Vendor keys, the closed list of requests to a model API, the price table, and the allowance and spend ledger of each run |

Important absences in the current Go repo:

- There is no standalone Deployment service boundary in this repository.
- There is no standalone IGS service boundary in this repository.
- There is no separate lifecycle-state service boundary beyond ES projecting Nomad state.

Those absences are current facts, not design commitments.

## 4. Boundary interaction rules

- ES is the main composition boundary. It consumes startup-owned runtime-config references, ARS artifact evidence/records and blobs, and EGS trust policy during admission and submission.
- AGS depends on ARS as the publication sink. AGS publishes through ARS rather than owning artifact storage or discoverability itself.
- EGS publishes signed signer/artifact trust policy; ES consumes that policy.
  Separate EGS-owned publication metadata remains outside the signed
  runtime-trust payload. ES asks EGS for the signed trust model when it
  starts and again for each admission, so every admission depends on EGS; EGS
  plays no part in a run after its admission.
- CGS is a direct authorize-only boundary. It is active today, but it is not
  part of the current ES hot path.
- MAGS is the only door of the first egress lanes. It decides which models a run may use and how much it may spend, from an allowance that only ES may write. It is implemented, and ES does not use it yet (`egress_lanes.md`, section 1).
- ARS is the storage and discoverability authority, not the governance or execution authority. Other services must not rely on ARS to make trust or policy decisions for them.
- `internal/contracts/runtimeconfig` is the shared schema surface for the workload-zone Vault config reference and blob. It is not a standalone service boundary.
- The Workstream E E0 runtime-config ownership decision lives in
  `runtime_config_ownership.md`: runtime-config semantics live in the
  runtime-config contract surface, ARS owns blob storage/read by digest only,
  and ES is the current consumer and lookup orchestrator.
- `internal/contracts/evidence` is now the active shared cross-service kernel for the primary AGS-published artifact path into ES. It is not itself a standalone service boundary.
- The Workstream A classification of what is kernel-level shared meaning versus service-owned contract lives in `shared_kernel.md`.
- The shared evidence package is not a cross-service semantic dumping ground.
  Package placement does not make AGS publication claims, ARS
  discoverability/index/support shapes, ES lifecycle/runtime-profile grammar, CP
  attempt semantics, or generated evidence/projection outputs shared-kernel
  owned.
- The Workstream B classification of AGS publication ownership, ARS
  storage/discoverability authority, canonical runtime-discoverable surfaces,
  and secondary publication/support detail lives in
  `artifact_publication_storage.md`.
- In the current evidence record, `claims.package.identity`, narrow derivation request-binding authorization, the narrow execution/runtime claims ES actually enforces, and `seal` verification are the kernel-level shared surface. `claims.package.publication` remains AGS-owned publication meaning carried inside the signed record.
- `claims.package.identity` is the shared-kernel identity surface ES consumes:
  `payload_digest` identifies payload bytes or payload content identity, while
  `artifact_digest` identifies artifact/package identity as currently derived
  and documented.
- ARS runtime-facing discovery, descriptor, and index shapes are ARS-owned discoverability contracts. ES may consume them, but they are not the shared kernel and must not become ES public grammar by reuse.
- Descriptor/manifest/index/support tuples are compatibility/support or
  implementation-only surfaces unless explicitly migrated, and ES must consume
  artifacts through a designed discoverability surface rather than inheriting
  ARS support tuple grammar as ES public grammar.
- ES-owned admission, submission, lifecycle projection, runtime-profile, runtime-identity, retained-result, and readiness semantics are defined by this repository's planning and boundary docs.
- ES Admission Policy Layer v0 is ES-owned final admission policy for ES-bound
  executions. It is local to ES admission and does not make CP the final ES
  gate, make IM policy/run/runtime authority, or import CGS `id.conf`,
  OPA/Rego, a DSL, customer regex config, signed policy bundles, an external
  policy service, or durable policy-decision storage into ES. The
  [Workstream D decision record](../standing_rules/workstream_decisions.md#workstream-d-decision-record)
  accepts three additions, each in its own change: Cedar rules that ES
  evaluates itself, rules that the owner signs and an ES-owned record of each
  admission decision, which may come while ES still decides by v0. None of
  them is implemented, and an external policy service stays excluded.
- For Workstream C0, ES owns the public admission model, prepare model, submit
  model, Nomad-backed lifecycle projection, retained opaque result bundles,
  runtime-profile compatibility, runtime-boundary handoff semantics, and
  bounded runtime identity/workload credential handoff boundaries.
- ES owns the target submit idempotency, submit correlation, and recovery
  contract seam documented in
  `.docs/execution_lifecycle/submit_idempotency_correlation_and_recovery.md`.
  That ownership is limited to reliable keyed submit protocol semantics and a
  future narrow submit-correlation record. It does not make ES a broad
  lifecycle store, scheduler, allocation history, runtime status timeline, log
  index, result-content store, cancellation-completion authority, Coordinator
  desired-state owner, or Nomad mirror. Nomad remains authoritative for
  submitted execution lifecycle. Coordinator and adapters must not compensate
  for the seam by scraping Nomad, treating trace IDs or request IDs as recovery
  authority, or storing parallel submitted-runtime lifecycle truth.
- ES also owns the reliable-submit persistence and concurrency ADR at
  `.docs/execution_lifecycle/reliable_submit_persistence_and_concurrency.md`.
  That ADR selects a narrow local SQLite submit-correlation store family, the
  current `CGO_ENABLED=0` build posture, `modernc.org/sqlite v1.54.0` with exact
  `modernc.org/libc v1.74.1` coupling, private same-package hydration in
  `es/admission/internal/reliablesubmit`, revision/CAS, durable provider-effect
  intent, tombstone/no-reuse retention, fail-closed corruption behavior, and
  the historical latest-operation replay descriptor implemented by SQLite
  schema v2, and private codec-3 synthetic custody in current schema v3.
  Complete codec-2 rows persist `lastMutation`, closed private operation
  kind, and input-binding digest; migrated codec-1 rows preserve only legacy
  `lastMutation` as unbound state without invented operation semantics. Codec-3
  alone adds sealed original-intent/material custody and a same-DB key-use
  ledger; codec-1/2 opaque lengths remain unchanged. The ADR adds private
  source only; it does not add global config or runtime
  wiring, reuse staging or retained results as the
  database path, import Coordinator writer-session authority, make provider
  metadata a recovery source, promise PostgreSQL implementation, promise live
  backend switching, or promise automatic data migration.
- ES owns the unavailable reliable-submit contract-adapter foundation in
  private admission-local source. That foundation selects the reliable request
  schema `execution-substrate.reliable-submit-request/v1`, reliable contract
  `execution-substrate.reliable-submit/v1`, top-level discriminator
  `reliable_submit`, nested `contract` (the public keyed request names the
  schema and the contract in `schema` objects instead,
  [submit and recovery](../execution_lifecycle/submit_idempotency_correlation_and_recovery.md)
  section 18), nested `submit_key`, caller/key
  safe-reference derivation from the exact authenticated SPIFFE URI, composite
  `ClaimID` construction through the committed pure-model constructor, and
  ES-neutral outcome semantics. That adapter foundation does not construct a
  resolved plan, canonical encoding, effective-plan commitment, completeness
  witness, durable replay envelope, or runtime orchestration.
- ES now owns the separate
  `resolved-execution-plan-extraction-foundation` inside package
  `es/admission`. It derives one private source-grounded semantic plan from the
  actual shared admission and current submit-resolution path before any run ID
  or execution-producing effect. Admission borrows the caller request,
  immediately deep-copies mutable members, and uses one private intent so its
  owned working copy is the sole mode/default/validation/normalization writer.
  Successful admission returns one frozen authoritative snapshot; immutable
  defensive copies remain permitted. The caller retains ownership until the
  initial copy completes and must keep the request and every reachable mutable
  member race-free through that copy. Concurrent unsynchronized mutation while
  copying is a caller data race, not an ES synchronization guarantee. After
  the owned copy completes, later caller mutation cannot change admitted or
  submitted state; defensive copies do not create another mutable authority.
  That snapshot and the exact successfully
  consumed workload-zone Vault reference feed one immutable submit/config
  snapshot. The effectful resolver then captures all mutable byte material and
  resolves the current semantic and host facts; qualified platform-state owner
  resolution is its final variable host observation. Successful resolver
  return is the freeze point.
- After that freeze, current legacy `Submit` may consume only narrow typed plan,
  material, run-projection, host-materialization, authority-handoff, and
  Nomad-job inputs. It may use `context.Context` and the existing Nomad client
  for the one provider call,
  but it must not reread the request, prepared admission, service config,
  runtime-profile maps, workload-Vault plan, admission trust model, ARS, runtime
  support source, mount sources, trust sources, owner state, SPIRE source, or
  datacenter. The plan owns admitted semantics: schemas/mode/timeout/resources,
  profile identity/image and semantic environment inputs, one typed command,
  distinct artifact/payload/derivation/output identities, mounts, network
  permission, unconditional authority inputs, runtime-support digest,
  runtime-identity tmpfs size, and the fixed semantic envelope. Private
  material owns payload/runtime-support/mount/trust bytes. Captured host context
  contains only normalized qualified values: the cleaned absolute staging root,
  qualified owner, cleaned absolute SPIRE source, and trimmed non-empty
  datacenter. The normalized absolute results root remains current ES
  service/custody placement outside the semantic plan, captured host context,
  provider-job projection, and B1 binding. Run and
  provider projections own locator, owner/run/endpoint environment, staged and
  host paths, endpoint, datacenter projection, and other derived facts.
- Current authority handoff is unconditional; the semantic plan has no
  applicability flag, while Codex credential-location applicability remains a
  real optional subcomponent. The payload digest is retained privately from
  the admission-cross-checked discovery/evidence relationship but is neither
  public nor Nomad metadata and is distinct from raw material bytes.
- The semantic plan is admitted semantic truth only. Semantic-plan equality
  across qualified host contexts is admitted-semantic equality only, not
  provider-job, provider-effect, dispatch, replay, restart, or safe-host-
  substitution identity. Captured host and run/provider facts add additional
  execution-shaping inputs. The later private v1 producer binds admitted
  semantics and captured material identities but keeps host/run facts outside
  semantic `PlanBinding` as separate later prerequisites. The historical B1
  foundation alone selected no encoding, witness, durable custody, replay,
  restart, or host-context binding treatment.
- B1 protects the unchanged default-profile provider job with one complete
  source-distinct direct literal expected tree, one direct pointer-owned
  token/template ledger expanded only in that expected tree, the unmodified
  actual tree, and a separate direct literal public handoff expected object
  through real `Service.Submit`. A finite package-local direct-call closure and
  exact producer, freeze, validation, payload-projection, metadata, and source
  inventories protect the finite plan/host/run/command/source shape. These are
  not whole-program proofs. Tranche B2 now completes a separate source-bounded privacy and
  compatibility guard, a second complete source-distinct
  `control-plane-normal-shell/v1` job and authority-handoff golden, fixed public
  operational-failure messages, prepared-admission redaction, bounded ordinary
  result-retention logs, and selected structured-response bounds without
  changing B1 semantic ownership. Reliable keyed-submit runtime remains
  unwired, and native Linux runtime validation remains pending.
- ES owns the B2 fixed-message boundary. Existing routes, HTTP statuses, error
  codes, the `{success,error,code}` DTO shape, field names, precedence, and
  successful behavior remain unchanged. The selected fixed messages are
  `workload-zone vault configuration is invalid`,
  `derive execution host context failed`,
  `stage workload vault trust material failed`,
  `derive execution platform state owner failed`, and
  `execution submission failed`; neither an underlying cause nor a Nomad body
  is a public or ordinary-log diagnostic.
- ES owns the bounded ordinary result-retention event
  `es result retention failed run_id=%s`, whose only argument is the validated
  public run ID. This is a three-call source inventory, not process-wide log
  noninterference; generic HTTP/TLS errors and observability route identifiers
  remain outside it.
- Submit registration, projected-allocation list, and allocation-detail
  responses use a 256 KiB one-document compatible JSON boundary. Unknown Nomad
  fields remain accepted and non-success bodies are not read for diagnostics.
  Job lookup remains explicitly unbounded but one-document because no rule
  bounds Nomad's echo of the job in the job summary: caller-environment
  aggregates are bounded by the 256 KiB `:prepare` and `:submit` request body,
  but the echo also carries ES's own job fields and environment entries.
  Successful authenticated public Logs remain unbounded opaque workload
  output. ES selects no universal provider-response or workload-output limit
  in B2.
- `preparedAdmission` embeds the existing private formatter marker first. Its
  ordinary formatting and formatted standard-library logging are fixed to
  `<private execution value redacted>`, and ordinary JSON is `{}`. This does
  not claim reflection, `unsafe`, malicious same-package, arbitrary serializer,
  secure-erasure, or authorization-to-log protection.
- This extraction foundation is not a public DTO surface, producer declaration,
  config surface, reliable store/runtime integration, canonical encoding,
  `PlanBinding`, witness, durable-custody decision, Nomad reconciliation path,
  recovery route, shared grammar kernel, Coordinator integration, or runtime
  capability claim. It does not implement or imply a public request/response
  change.
- The later ES-private admission binding v1 producer consumes the actual
  frozen resolver tuple, checks signed returned mount artifact and payload
  identities against requested identity and captured bytes, and builds an
  opaque commitment and existing fourteen-category witness. The resolver
  carries the two verified mount identities and itself refuses a mount whose
  discovery record names another artifact than the request (contracts section
  5A). The producer is always
  not-effect-ready. At PB1 it had no production caller; the later bounded
  codec-3 synthetic composer is its only selected private non-test caller.
  It adds no public grammar, shared kernel, provider call, genuine image pin,
  host-substitution proof, runtime key source or effect authority. Its private
  encrypted custody stays under the admission/internal SQLite ownership split.
- The Workstream F F0 runtime-identity handoff ownership decision lives in
  `runtime_identity_handoff.md`: runtime identity handoff is currently
  ES-selected and platform-delivered, `EXEC_WORKLOAD_IDENTITY_ENDPOINT` is the
  bounded workload-visible discovery contract, the runtime supervisor/helper
  owns the in-task endpoint implementation and helper-private SPIRE traversal,
  SPIRE owns JWT-SVID issuance, and Vault owns token/secret/lease issuance
  after workload-side login.
- Control Plane is a consumer of accepted AGS and ES surfaces, not an owner of ES core contracts. CP documents, examples, probes, or proof-harness expectations must be treated as consumer compatibility inputs unless `PLANS.md` explicitly promotes a rule into ES-owned semantics.
- Control Plane owns orchestration, Temporal workflow state, review,
  checkpoint, finalization, intervention, and operator-facing control
  semantics. CP consumes accepted ES surfaces but does not define ES core
  contracts.
- IM readiness/profile/support-bundle/provenance artifacts remain
  evidence/projection/diagnostics only; they do not become ES or CP authority.
- Maintenance Agent summaries remain scheduler/notifier/local-evidence outputs
  only and do not define ES route semantics.
- Generated evidence, `.out` workspaces, support bundles, retained bundles,
  reports, traces, logs, summaries, and proof artifacts remain
  evidence/projection/diagnostics only. They are not service-boundary authority
  and do not define shared-kernel meaning.
- Generated evidence, `.out`, reports, traces, logs, summaries, support
  bundles, retained bundles, proof artifacts, and maintenance summaries remain
  non-authoritative evidence/projection.

## 4A. Proof Bootstrap Ownership

**Purpose**

Keep the bounded supported-local proof honest about what this repo bootstraps for proof execution versus what still belongs to the larger ecosystem.

**Current ownership**

- Repo-owned proof tooling under `scripts/72_supported_local_setup.sh` and `scripts/73_supported_local_proof.sh`
- Proof-scoped SPIRE dev/test bootstrap needed to exercise the helper-private workload identity path
- Proof-scoped Vault dev/test bootstrap needed to exercise the bounded workload JWT login and secret-read proof
- Proof-scoped non-secret Vault CA trust material needed to verify that dev/test Vault TLS endpoint from workloads
- Proof-scoped guest scratch cleanup and canonical host evidence capture under `.out/es-proof-<id>/`

**Explicit non-ownership**

- Long-lived Nomad, Vault, or SPIRE lifecycle management for a real environment
- Production Vault policy, secrets-engine, auth-method, or token lifecycle management
- General machine orchestration, shared ecosystem infra reconciliation, or cross-repo environment ownership

**Boundary note**

- The larger ecosystem still has to own long-lived infrastructure bootstrap and lifecycle somewhere; this repo only owns the bounded proof-scoped bootstrap it needs to prove the current Execution Substrate slice honestly.

## 5. Workload-zone Vault runtime-config surface

**Purpose**

Provide the explicit shared reference and config schema ES uses to resolve workload-zone Vault runtime settings.

**Current ownership**

- `internal/contracts/runtimeconfig.WorkloadZoneVaultConfigRef`
- `internal/contracts/runtimeconfig.WorkloadZoneVaultConfigBlob`
- `internal/contracts/runtimeconfig.WorkloadZoneVaultConfig`
- ES startup validation that `runtime_config.workload_zone_vault_config_ref` exists before ES serves traffic
- Runtime-config semantics for the current workload-zone Vault reference/blob
  surface

**Explicit non-ownership**

- Blob storage or blob integrity enforcement after a digest is known
- Runtime lookup networking or a standalone service hop
- ARS blob mechanics as semantic ownership of workload-zone Vault config
- Runtime-config authority from CGS authorize output, `id.conf`,
  `policy.id_conf_path`, `audit.policy_version`, EGS `publication.version`,
  EGS unsigned publication metadata, AGS `policy_decisions`, ES retained
  bundles, ES `outcome_evidence`, ES `authority_handoff`, IM profiles,
  support bundles, logs, traces, reports, `.out` artifacts, or CP
  review/approval/checkpoint/finalization state
- Artifact publication
- Execution admission or scheduler submission
- Trust model publication or enforcement
- Runtime identity minting or runtime credential delivery
- Vault tokens, JWT-SVIDs, secret payloads, leases, Codex credential material,
  or runtime identity handoff
- General configuration authority beyond the current workload-zone Vault reference/blob surface

**Current consumers / collaborators**

- ES consumes the configured `WorkloadZoneVaultConfigRef` during preparation and submission
- ARS serves the blob named by that reference
- Test fixtures and startup config install the required reference
- No ACS hop exists in the current runtime-config path

**Boundary pressure points**

- The repo now has an explicit shared runtime-config surface, but the long-term owner of that surface is still under review.
- ES currently remains the only live consumer, so future changes must not let consumer-local convenience become de facto schema ownership again.

**Temporary compatibility edges**

- The current runtime-config surface remains intentionally small and workload-zone-specific rather than becoming a generic config platform by drift.
- ES startup-config placement of
  `runtime_config.workload_zone_vault_config_ref` is compatibility/config
  residue on a reopened ownership seam. It is active today, but it is not the
  final runtime-config owner by inertia.
- The digest-only ref shape is an active temporary compatibility edge and
  bounded current surface.
- `workload_vault_auth.default_mode` is current ES config residue and bounded
  current behavior, not a generalized runtime-auth-plan contract.
- `authority_handoff.runtime_config_refs` is non-secret handoff evidence only,
  not runtime-config authority or live credential truth.

**Reopened seams**

- Whether the runtime-config surface should remain startup-configured or move behind a different narrow boundary later
- Whether the current config-reference indirection should remain digest-based or evolve once a broader config owner is explicit

## 6. ARS boundary

**Purpose**

Provide artifact blob storage plus the registration and read surfaces that make published artifacts discoverable.

**Current ownership**

- Content-addressed blob write, read, and integrity verification
- Registration of evidence-centered artifact records through `/v1/artifacts:register`
- Fact retrieval through `/v1/artifacts/{artifact_digest}/{kind}`
- Current artifact index entry shape in `ars/index/index.go`
- Descriptor, manifest, index, and support read semantics for the current ARS
  compatibility/support surfaces
- Read-time guarantees that referenced blobs exist, are integrity-valid, and are JSON-valid where the contract requires JSON facts

**Explicit non-ownership**

- Publish-time fact assembly
- Trust or policy evaluation
- Runtime execution or lifecycle state
- Authorization semantics beyond the bounded write and read caller checks implemented by ARS itself
- ES public grammar for descriptor/manifest/index/support tuples

**Current consumers / collaborators**

- AGS writes blobs and registers artifacts through ARS
- ES reads blobs and artifact evidence/records through ARS
- ES reads artifacts through designed ARS discoverability outputs rather than
  inheriting ARS support tuple grammar as ES public grammar
- Other configured callers may read through ARS if their SPIFFE path matches allowed prefixes

**Boundary pressure points**

- The current runtime-facing discovery record shapes what AGS must publish and what ES can later discover through ARS.
- The current ARS discovery record is the canonical runtime-discoverable
  surface for the current slice, while descriptor/manifest support data remain
  secondary publication detail.
- Artifact discoverability is not independent of the registration/index model; downstream services still inherit that model.
- AGS now publishes distinct artifact and payload identities. ARS discoverability and ES consumption both depend on the runtime-facing payload reference plus evidence-claim cross-checks rather than on any hidden digest equality.

**Temporary compatibility edges**

- Descriptor read/support path (`GET /v1/artifacts/{artifact_digest}/descriptor`, optional `descriptor_digest`) is a system-visible compatibility edge on the current ARS boundary. Reason: preserve publication/support descriptor reads while the discovery record remains the canonical runtime-discoverable surface. Scope: secondary descriptor registration and support reads only; not ES hot-path admission or ES public grammar. Affected boundary: ARS boundary and ARS storage/discoverability contract. Removal condition: change only with a documented support-surface migration, deprecation path, or explicit versioning plan first. Full Workstream B metadata lives in `artifact_publication_storage.md`.
- Manifest read/support path (`GET /v1/artifacts/{artifact_digest}/manifest` through descriptor `package.supporting[name=manifest]`) is a system-visible compatibility edge on the current ARS boundary. Reason: preserve publication/support manifest reads without promoting manifest into canonical runtime discoverability or ES admission semantics. Scope: secondary manifest support data plus the current descriptor-carried manifest reference only; not ES hot-path admission or ES public grammar. Affected boundary: ARS boundary, the ARS storage/discoverability contract, and the current AGS/ARS support-data choreography. Removal condition: change only with a documented support-surface or descriptor-layout migration, deprecation path, or explicit versioning plan first. Full Workstream B metadata lives in `artifact_publication_storage.md`.

**Reopened seams**

- The long-term role of the current artifact registration/index model
- Whether ARS should continue to expose the current runtime-facing discovery record and secondary descriptor support path
- Whether current artifact read paths are the right ownership split between storage authority and broader choreography

## 7. AGS boundary

**Purpose**

Assemble the publish-time aggregate evidence record, bind publication to the authenticated caller, and publish the resulting artifact package through ARS.

**Current ownership**

- Publish API at `/v1/artifacts:publish`
- Artifact digest derivation from package-facing identity inputs rooted in `payload_digest`, `artifact_type`, `intent_digest`, and the publisher principal taken from the verified caller identity (claims schema `v2`)
- Evidence-native publish request grammar with `artifact`, `publication`, and `admission` sections
- Construction of the aggregate `internal/contracts/evidence` publication record, with package identity/publication claims kept separate from narrow shared derivation request-binding authorization claims and execution/runtime claims
- Construction of manifest as supporting publication data
- Signing of the aggregate artifact-evidence record using `internal/contracts/evidence`
- Bounded publish caller authorization through configured SPIFFE path-prefix allowlists; `configuration.md`, section "Callers the repository's configs allow", lists the callers each repo-owned config, script and runbook puts in them
- Uploading blobs to ARS and registering the evidence-centered artifact record with ARS

**Explicit non-ownership**

- Blob storage or discoverability after publication
- Execution-time trust evaluation
- Runtime admission, submission, or lifecycle projection
- Runtime identity delivery or token minting
- General-purpose signing unrelated to the publish contract

**Current consumers / collaborators**

- The current repo-owned operator path invokes AGS directly, and additional callers may do so if their SPIFFE paths are allowed by AGS config
- The first repo-owned non-operator governed-execution caller activation path is Control Plane at `spiffe://execution.internal/service/control-plane`
- The current repo-owned direct API example for that caller lives at `.examples/control_plane_static_script/run.sh`
- ARS is AGS's publication sink
- ES later consumes the aggregate evidence and payloads AGS published through
  ARS, but not descriptor/manifest support data on the current hot path, and
  ES does not call AGS on the runtime path

**Boundary pressure points**

- AGS currently sits at the seam between caller input and the canonical aggregate evidence record.
- The publication material AGS assembles determines what ES can verify and admit later.
- AGS and ARS are coupled through the current evidence-centered registration record and the runtime-facing discovery object ARS now owns.
- The shared evidence kernel is narrower than before, but AGS still sits at the split between package/publication claims, narrow derivation request-binding authorization, and execution/runtime claims.

**Temporary compatibility edges**

- `policy_decisions` are structurally normalized on publish, but AGS does not semantically validate them as policy.

**Reopened seams**

- Whether AGS should continue to be the publication boundary for the current fact family
- Whether the current fact assembly model should continue to define the shared cross-service package
- Whether `internal/contracts/evidence` should remain the architecture-defining kernel behind AGS publication

## 8. ES boundary

**Purpose**

Own admission, compose upstream contract checks into an execution decision, submit work to Nomad, project execution status/logs, and retain bounded terminal result bundles without taking ownership of underlying lifecycle state or orchestration decisions.

The authoritative Workstream C classification of ES public execution surfaces,
admission composition, scheduler handoff, retained-result ownership,
runtime-profile handling, and compatibility edges lives in
`.docs/execution_lifecycle/es_execution_admission_model.md`. The current
paired-root custody and authenticated final/record eligibility contract is
owned by `.docs/execution_lifecycle/contracts.md`: pair proof gates permitted
ES result operations but grants no existing-object repair, pathname deletion,
or cross-service reclamation authority. Retained roots and probe fixtures remain
a temporary compatibility edge; whole-root reclamation remains reopened.

**Current ownership**

- Public request surfaces:
  - `/v1/executions:contract`
  - `/v1/executions:prepare`
  - `/v1/executions:submit`
  - `/v1/executions/{run_id}/status`
  - `/v1/executions/{run_id}/logs`
  - `/v1/executions/{run_id}/result`
  - `/v1/executions/{run_id}:cancel`
- Admission validation and execution request shaping
- Composition across startup-owned runtime-config references, ARS, and EGS during prepare and submit, with CGS explicitly outside the current hot path
- Current runtime-config consumer and lookup orchestration during prepare and
  submit; the workload-zone Vault runtime-config semantics themselves live in
  `internal/contracts/runtimeconfig`
- Trust model reading and verification at startup and for each admission
- Nomad job submission and bounded runtime mount/environment assembly
- Projection of lifecycle and logs from Nomad without synthesizing independent ES lifecycle state, including the bounded status `lifecycle_projection` read-coordination fact
- Bounded retained-result storage for opaque tar.gz bundles captured from `/execution/run/result` in the current `static-script` slice
- Additive outcome/evidence descriptors for current lifecycle observations and retained outputs that ES can directly source: Nomad status projection depth, Nomad task stdout, accepted Nomad stop request receipts, and opaque ES-retained result bundles
- A narrow non-secret producer compatibility declaration for the current governed-execution contract, submit/profile enablement, and mandatory outcome-evidence response carriers
- `GET /v1/executions:contract` remains a narrow producer compatibility
  declaration, not health, submit readiness, run authority, or a general
  capability registry.
- ES also owns the future narrow reliable-submit producer sub-contract selected
  by `submit_idempotency_correlation_and_recovery.md`. That sub-contract remains
  additive under the current governed-execution declaration, versioned, and
  limited to reliable-submit support, enabled status, bounded safe unavailable
  reason, and minimum request discriminator; it is not a general capability
  registry, plugin registry, health check, submit-readiness proof, admission
  proof, run authority, lifecycle truth, or scheduler API.
- ES also owns the reliable-submit persistence and concurrency target decision
  in `reliable_submit_persistence_and_concurrency.md`: a narrow local SQLite
  submit-correlation store family, the current `CGO_ENABLED=0` build posture,
  `modernc.org/sqlite v1.54.0` with exact `modernc.org/libc v1.74.1` coupling,
  private same-package hydration, revision/CAS, durable provider-effect intent,
  tombstone/no-reuse retention, fail-closed corruption behavior, historical
  latest-operation replay descriptor from SQLite schema v2, and private
  codec-3 synthetic custody in schema v3. Complete codec-2 rows persist
  `lastMutation`, closed private operation kind, and
  input-binding digest; migrated codec-1 rows preserve only legacy
  `lastMutation` as unbound state without invented operation semantics. Codec-3
  alone adds original-intent/complete-material sealed custody and a same-DB
  key-use ledger; codec-1/2 generic opaque lengths remain unchanged. It adds
  private source only; it does not add global config or runtime wiring, reuse staging or
  retained results as the database path, import Coordinator writer-session
  authority, make provider metadata a recovery source, promise PostgreSQL
  implementation, promise live backend switching, or promise automatic data
  migration.
- `POST /v1/executions:prepare` remains bounded preflight and creates no run
  object or scheduler handoff.
- `POST /v1/executions:submit` remains the MVP execution handoff surface:
  async, bounded receipt, and Nomad submission through ES.
- Runtime identity endpoint handoff and ES-owned subtree protection for the backing workspace
- Current runtime-identity handoff selection, environment injection, reserved
  path layout, mount assembly, and Nomad job construction for the bounded
  slice
- Consumption of workload-zone vault runtime fields plus the bounded local default auth mode
- Bounded non-secret `authority_handoff` read facts for submitted runs, sourced from ES-selected runtime handoff facts and the submitted runtime spec
- One bounded opt-in runtime profile for Control Plane normal-shell workloads:
  - profile name `control-plane-normal-shell/v1`
  - selected by `invocation.annotations["execution_substrate.runtime_profile"]`
  - realized by an ES-configured Docker image
  - exposes only non-secret Codex credential-location metadata to the workload
  - relies on the existing platform-owned runtime identity endpoint plus workload-side Vault login for credential material acquisition
  - carries workload-zone Vault CA trust material when the runtime config supplies it, without becoming a Vault token broker

**Explicit non-ownership**

- Artifact publication
- Artifact storage
- ARS descriptor/manifest/index/support tuple grammar as ES public grammar
- Trust model publication
- Canonical lifecycle state independent of Nomad
- Control Plane checkpoint, review, accept, revise, fail, hold, resume, reject, escalation, or terminal-run semantics
- Semantic interpretation of workload-authored result bundle contents
- Vault token minting, storage, or rotation
- Runtime identity endpoint implementation inside the task; the current
  supervisor/helper owns endpoint serving, helper-private SPIRE traversal,
  readiness-before-workload, and root-to-workload privilege boundary
- Workload-vault selector policy or workload-specific auth-role/audience override logic
- Runtime-config semantic ownership beyond ES's current consumer/lookup role
- `authority_handoff.runtime_config_refs` as runtime-config authority or live
  credential truth
- Raw SPIRE socket exposure to workloads
- JWT-SVID issuance or payload brokerage
- Vault token, secret, or lease issuance after workload-side login
- Live credential possession, lease, token-expiry, or rich approval-state observation behind the `authority_handoff` read surface
- `authority_handoff` remains bounded non-secret runtime handoff evidence; it
  never becomes a live credential, lease, approval, or scheduler truth.
- Scheduler identifiers, backend allocation/task IDs, Control Plane workflow versions or revisions, global ES run revisions, cancel completion truth, result-content meaning, stdout/stderr completeness, global freshness proof, or write-precondition semantics behind the `outcome_evidence` descriptor surface
- `outcome_evidence` remains bounded evidence/projection; current labels are
  compatibility surfaces, not final scheduler/result/log/cancel vocabulary.
- Service health, submit readiness, run authority, credential truth, lifecycle write coordination, policy truth, or scheduler API semantics behind the producer compatibility declaration
- CGS authorize decisions, policy-approval state, or runtime auth-plan truth as ES hot-path admission inputs, `authority_handoff` facts, `outcome_evidence`, or producer-contract truth
- Policy publication or broader governance decisions that belong upstream
- Control Plane normal-shell orchestration, task-attempt progression, review, accept/revise/fail branching, checkpoint promotion, hold/resume/reject semantics, or finalization
- Codex token brokerage, Codex token minting, Codex token rotation, Codex service invocation ownership, or semantic interpretation of Codex outputs
- Runtime identity and workload credential handoff remain non-secret and
  workload-side; ES must not become a Vault token broker or Codex credential
  broker.
- ES must not absorb CP attempt/review/checkpoint/finalization semantics.
- ES must not become a Vault token broker, Codex credential broker, IM
  readiness authority, CP run-control authority, or maintenance-agent
  authority.
- Runtime identity or credential authority from CGS authorize output,
  `id.conf`, `policy.id_conf_path`, `audit.policy_version`, CGS v1/v2 design
  docs, EGS `publication.version`, EGS unsigned publication metadata, AGS
  `policy_decisions`, runtime-config refs, `authority_handoff.runtime_config_refs`,
  ARS blob mechanics, digest-only runtime-config refs,
  `workload_vault_auth.default_mode`, retained bundles, `outcome_evidence`,
  `authority_handoff`, IM profiles, support bundles, logs, traces, reports,
  `.out` artifacts, or CP review/approval/checkpoint/finalization state

**Current consumers / collaborators**

- The current repo-owned operator path invokes ES directly, and additional callers may do so if their SPIFFE paths are allowed by ES config
- The first repo-owned non-operator governed-execution caller activation path is Control Plane at `spiffe://execution.internal/service/control-plane`
- The current repo-owned direct API example for that caller lives at `.examples/control_plane_static_script/run.sh`
- ES consumes ARS evidence and payloads, EGS trust policy, and the configured workload-zone Vault config reference
- Nomad is the execution backend ES submits to and reads from
- The supported-local CP consumer runbook documents how CP consumes the accepted ES surface; it does not define ES core contracts.

**R6J-R9.28/Stage-A target boundary (non-enabling)**

The accepted outside-observer artifact is a proposed contract, not current ES
runtime behavior. Stage A contains only private structural parsing, local
hash-domain checks, documentation, and tests under
`.docs/execution_lifecycle/outside_observer_protocol.md`. Its successful parse
means well-formed **untrusted** data; it does not authenticate a peer, verify
`RunEntryV4` or a permit/receipt, consume authority, or permit launch.

Current ES still owns admission, Nomad submission and lifecycle projection;
the current supervisor/helper still owns the bounded workload JWT endpoint.
The proposed observer/receiver endpoint is distinct and is not installed by
this slice. In the target model the receiver would own journal evidence custody
and a derived `SOURCE_STATE.json` cache, neither of which becomes an ES or
Nomad execution-lifecycle store. The artifact excludes ES admission, app,
runtimehelper, observer, and receiver from permit-consumption authority. Its
assumed `RunEntryV4` issuer/key suite/atomic ledger remains an unestablished
integration dependency, not an assignment to ES, CP, Coordinator, Bridge, IM,
MA, or an approval loop. Authority-dependent implementation requires the
explicit decision and gate in the
[outside-observer Stage A rule](../standing_rules/execution_admission_and_custody.md#r6j-r928stage-a--inert-outside-observer-structural-contract);
current SPIFFE allowlist behavior and the `control-plane-normal-shell/v1`
temporary compatibility edge continue.

**Boundary pressure points**

- ES currently composes multiple upstream services into one admission path, making it the main cross-boundary choreography point.
- `:prepare` and `:submit` are intentionally bounded current surfaces, not statements that this request shape is settled architecture.
- `:submit` is now the primary public execution handoff, while `:prepare` is a much smaller preflight-success surface.
- ES now requires aggregate artifact evidence for first-class admission and mount preparation; absence or corruption of that evidence fails the ES path instead of reviving the legacy fact family.
- ES submit now consumes the payload reference discovered through ARS and cross-checked against aggregate evidence claims; it does not depend on artifact identity equaling payload identity.
- ES now localizes its current lifecycle lookup and projected-allocation rules inside explicit internal policy code instead of letting those Nomad-shaped assumptions drift across helpers and tests.
- ES status now exposes only the bounded `lifecycle_projection.source` and opaque same-run read-coordination `lifecycle_projection.revision` facts from that projection path; it still does not expose Nomad job IDs, allocation IDs, task-state detail, CP workflow versions or revisions, freshness proof outside the documented same-run read model, or scheduler sequencing semantics as public lifecycle contract.
- `lifecycle_projection` remains a Nomad-backed projection with `source=nomad`
  and an opaque read-coordination revision; it is not a Nomad scheduler id, ES
  lifecycle store, or write guard.
- C2 is the narrow tests/docs guardrail slice for this submit/lifecycle
  projection boundary. It preserves ES-owned async submit through Nomad,
  bounded submit receipts without Control Plane run-control grammar,
  non-secret `authority_handoff` evidence, status/logs/result/cancel
  compatibility, and `control-plane-normal-shell/v1` compatibility. It does
  not redesign runtime behavior, retained results, runtime identity, Vault
  handoff, Nomad integration, or Control Plane behavior.
- C3 is the focused tests/docs guardrail slice for retained-result and
  `authority_handoff` boundaries. C3 is guardrail work, not runtime redesign.
  C3 pins that retained result bundles remain ES-owned opaque output artifacts
  and that CP may materialize, review, checkpoint, and finalize retained result
  contents semantically, but CP does not own the retained bundle as run-control
  state. Retained result references, paths, manifests, archives, `.out`
  copies, and materialized workspaces are evidence/projection or
  implementation detail, not orchestration authority.
  `GET /v1/executions/{run_id}/result` compatibility shape remains unchanged
  unless an explicit migration/versioning plan exists. `authority_handoff`
  remains bounded non-secret runtime handoff evidence only.
  `authority_handoff` never carries or implies live credentials, Vault tokens,
  Codex credentials, leases, approvals, operator authorization, CP workflow
  state, scheduler truth, or retained-result authority. Runtime identity/Vault
  handoff remains workload-side and non-secret; ES does not become a Vault
  token broker or Codex credential broker. `outcome_evidence` remains bounded
  evidence/projection; current labels remain compatibility surfaces.
  `control-plane-normal-shell/v1` and `execution_substrate.runtime_profile`
  compatibility remain preserved unless an explicit migration/versioning plan
  exists.
- C4 is the focused tests/docs guardrail slice for runtime identity and Vault
  handoff boundaries. C4 is guardrail work, not runtime redesign and not live
  helper execution. Runtime identity acquisition is workload-side or
  helper-mediated at runtime, not CP-owned and not IM-owned. ES may stage
  non-secret runtime identity and Vault configuration metadata, but ES must
  not mint, fetch, broker, parse, store, rotate, or validate Vault tokens. ES
  must not record or expose JWT-SVID bodies, SPIFFE JWTs, X.509 SVID bodies,
  private keys, API keys, proof secrets, root tokens, unseal keys, Vault client
  tokens, or secret payloads through public DTOs, lifecycle responses,
  retained-result metadata, summaries, logs, reports, `.out`, support bundles,
  or proof artifacts. `authority_handoff` may include non-secret
  credential-location and configuration metadata only. `authority_handoff`
  must not carry live credentials, leases, approvals, Vault tokens, Codex
  credentials, JWT-SVIDs, API keys, or scheduler truth. Workload-side Vault
  auth remains workload-side; Vault owns token, secret, and lease authority.
  SPIRE owns identity issuance and SVID material. ES must not expose raw SPIRE
  socket access to workloads as public ES grammar.
  `EXEC_WORKLOAD_IDENTITY_ENDPOINT` remains the workload-facing identity
  endpoint contract rather than raw SPIRE socket access. Runtime identity and
  Vault handoff evidence remains non-authoritative and redacted. CP may
  consume runtime identity/Vault handoff evidence, but CP does not own
  credential acquisition, Vault tokens, SPIRE identity issuance, or ES runtime
  handoff boundaries. IM and Maintenance Agent may report
  diagnostics/readiness/status, but do not own runtime identity or Vault
  authority. `control-plane-normal-shell/v1` and
  `execution_substrate.runtime_profile` compatibility remain preserved unless
  an explicit migration/versioning plan exists. Existing workload-auth Remote
  Alpha helpers remain bounded operator/support surfaces, not ES token
  brokerage or production Vault readiness.
- C5 is the focused tests/docs guardrail slice for current
  status/logs/result/cancel compatibility and non-authority posture. C5 is
  guardrail work, not runtime redesign, live proof, or remote validation.
  Status remains Nomad-backed lifecycle projection and evidence, not CP
  workflow truth or ES lifecycle-store truth. Logs remain a bounded current
  compatibility/evidence surface, not final log architecture, CP run-control
  truth, or scheduler authority. Result remains opaque ES-retained output
  delivery, not CP checkpoint, finalization, or review state. Cancel remains a
  bounded ES/Nomad cancellation handoff, not CP intervention authority,
  operator approval authority, or Temporal workflow truth. Status/cancel JSON
  envelopes and successful logs/result headers must exclude CP run-control
  grammar and live credential/security fields, while logs/result bodies remain
  payload/output surfaces under the existing compatibility contract and are
  not newly sanitized, interpreted, or promoted into authority.
- ES status/cancel JSON and successful logs/result responses now include additive outcome/evidence descriptors that label what ES observed or retained without promoting the current scheduler lookup, projected-allocation rule, stdout path, or retained-result storage layout into broader public contract.
- ES exposes `GET /v1/executions:contract` so allowed CP/IM consumers can verify the current producer contract and mandatory outcome-evidence carriers before submitting a high-value run, without treating the declaration as readiness, run authority, credential truth, or scheduler API.
- ES submit/status now expose a bounded `authority_handoff` fact for non-secret runtime authority handoff evidence; it still does not expose live credential state or scheduler identifiers.
- ES now localizes payload staging, mount staging, result-directory staging, and runtime-ready package assembly behind one explicit internal execution-package layout; the current `/execution/...` runtime paths, `/execution/run/result`, and runtime-identity backing subtree remain active conventions inside that layout.
- F0 documents the current runtime identity handoff ownership split without
  making helper/root/Nomad task-user/SPIRE traversal/reserved-path surfaces
  final generalized architecture.
- ES retained-result storage closes the current terminal-output gap for real clients without making stdout logs a fake result contract and without making ES a Control Plane state store.
- ES-retained result bundles remain opaque output artifacts owned by ES; CP
  may materialize, review, and finalize their contents semantically, but CP
  does not own the retained bundle as run-control state.
- ES now relies only on the narrower shared execution/runtime inputs it actually enforces: runtime env allowlist, declared mount targets, required capabilities, `target_platform`, and `network_access`.
- The current `verification.derivation_attestation.*` and
  `verification.workload_identity_binding.*` config/startup verifier shapes are
  residue from earlier admission forms. They do not add active shared-kernel
  authorization meaning or CGS coupling to the current ES hot path.
- D1 keeps ES consuming no CGS facts. If a later slice adds a CGS-derived ES
  admission input, it must use a separately versioned bounded authorization
  fact such as allow/deny plus opaque decision reference and expiry rather than
  the current CGS v1 request/response shape, subject grammar, role fields,
  `audit.policy_version`, runtime auth-plan material, workload-vault fields,
  runtime-config refs, credential material, or identity-handoff facts.
- D1b keeps that future fact design-only. If a later versioned CGS
  authorization fact is added, it may carry only allow/deny, opaque decision
  reference, expiry or another bounded freshness indicator if justified, and
  audit/evaluation metadata that remains non-authoritative outside CGS.
- That hypothetical future fact must not carry JWT-SVIDs, credential payloads,
  scheduler facts, ES lifecycle/admission facts, workload-zone Vault ownership
  facts, or Control Plane review/approval/checkpoint/finalization semantics.
- D1c keeps ES consuming EGS only for signed signer/artifact runtime trust.
  EGS publication metadata remains outside the signed payload and outside ES
  hot-path admission facts. The v2 trust model's signed `sequence`, EGS's
  `publication.update_revision`, only orders the trust answers ES accepts
  (`.docs/system_overview/contracts.md`, section 8); it is not a fact of any
  run.
- D1c keeps any future EGS versioned runtime-trust wrapper design-only and
  requires explicit wrapper/payload/versioning before implementation.
- D1c does not change the Workstream B AGS/ARS artifact
  publication/storage/discoverability decision, does not change the
  Workstream C ES admission/runtime public model, does not reopen the accepted
  Workstream A/B/C decisions, and does not settle Workstream E runtime-config
  ownership or Workstream F runtime-identity handoff.
- D1d keeps `id.conf`, the current CGS v1 subject grammar, and
  `policy.id_conf_path` outside the ES admission model. They remain
  CGS-local current-v1 compatibility/config residue, not ES admission policy
  truth, runtime-config ownership input, or runtime-identity handoff input.

**Temporary compatibility edges**

- `/v1/executions:prepare` exists as a bounded milestone surface and is explicitly not the permanent public API endpoint.
- `/v1/executions:contract` exists as a bounded producer compatibility declaration for the current CP governed-execution path. It should not grow into a general capability registry by drift.
- The future reliable-submit producer sub-contract is a bounded additive
  declaration owned by ES. Reliable adapters and Coordinator consumers must
  require it before reliable submit, but they do not own it and cannot use it as
  execution authorization, admission proof, health, submit readiness, runtime
  lifecycle truth, or a generic probing framework.
- Future reliable keyed submit uses the existing `POST /v1/executions:submit`
  route with a distinct submit-specific reliable request family and an in-band
  structural discriminator that current strict decoding rejects. Header-only
  opt-in is rejected, and disabled or unsupported reliable mode must not fall
  back to current unkeyed submit.
- Current runtime mount conventions use `/execution/staged`, `/execution/run`, `/execution/run/result`, and the current ES-owned runtime-identity backing layout.
- The workload-visible runtime identity convention currently injects `EXEC_WORKLOAD_IDENTITY_ENDPOINT`.
- `EXEC_WORKLOAD_IDENTITY_ENDPOINT` is the bounded workload-visible discovery
  contract only. It is not raw SPIRE socket exposure, Vault token brokerage,
  runtime-config authority, or a secret payload.
- Helper start as `0:0`, Nomad task `User: "0:0"`, fixed workload
  `10000:10000`, helper-private SPIRE traversal, and current reserved runtime
  paths are bounded or compatibility-heavy first-slice surfaces.
- The `authority_handoff` field layout and evidence labels are current read vocabulary for the bounded handoff slice, not a durable policy or lifecycle model.
- The `outcome_evidence` JSON field layout, successful logs/result evidence headers, and observation labels are current read vocabulary for the bounded Nomad/retained-result slice, not durable scheduler, result, log, cancellation, or lifecycle architecture.
- ES currently supports only async submit mode and only `static-script` artifacts for real execution.
- The current `GET /v1/executions/{run_id}/result` route, public `run_id` lookup, and retained `application/gzip` bundle retrieval shape are active compatibility edges for the bounded retained-result slice, not a broad output platform, raw path reference model, artifact-serving authority, or CP materialization authority.
- `control-plane-normal-shell/v1` is a bounded `static-script` runtime-profile overlay for the CP normal-shell attempt slice. It is not a broad package-kind redesign, a general developer image contract, or a transfer of CP control semantics into ES.
- `control-plane-normal-shell/v1` and `execution_substrate.runtime_profile`
  compatibility remain preserved unless an explicit migration/versioning plan
  exists.
- Current CP compatibility for publish -> prepare -> submit -> status/logs/result/cancel is a retained consumer edge. Breaking it requires an explicit compatibility, drain, migration, or versioning plan rather than an implied ES boundary change.
- Current CP/demo, IM, and `control-plane-normal-shell/v1` compatibility remain
  unchanged by the reliable-submit public opt-in/versioning docs tranche. CP and
  IM may ignore the future additive reliable-submit sub-declaration for their
  current compatibility checks; that evidence does not make CP or IM part of the
  target autonomous-development topology.

**Reopened seams**

- The long-term ES request model and package-resolution shape
- The long-term ES admission policy model
- The current division between prepare-time composition and submit-time execution
- Submit idempotency, submit correlation, and recovery: the target contract is
  ES-owned, current no-key submit remains current behavior, and future
  reliable keyed submit must handle caller-to-ES response loss and ES-to-Nomad
  registration-response uncertainty without creating a broad ES lifecycle
  store.
- The current execution-package layout, retained-result behavior, result-reference vocabulary, and reserved path conventions
- Retained-result route evolution, result payload identity versus artifact identity, CP materialization semantics, and artifact discovery/index long-term shape
- The final owner and vocabulary for the remaining shared execution/runtime inputs
- Whether runtime profiles remain annotation-selected overlays or become part of a later re-derived ES admission model
- The long-term runtime-identity owner, helper/root/task-user model, SPIRE
  selector posture, Vault posture, and reserved-path architecture

### 8.1 PR #12 private admission ownership

This subsection uses the labels of §2. The private operational handoff has no
production caller and no public route.

- Current ownership: ES alone owns current admission before a private
  retained first effect. ES owns the durable admission row in its SQLite
  store (installation, epoch, admission generation, admission digest, enabled
  or withdrawn), the token comparison under the writer lock, the Service view
  of that row, and the confirmation deadline.
- Explicit non-ownership: ARS supplies artifact discovery, payload and signed
  evidence to the one ordinary fresh resolution. EGS supplies the signed
  TrustModel, at startup, for each admission, and again when the private path
  confirms it before a first effect; EGS does not decide a claim and is not told about one. A
  separate owned full-evidence carrier inside ES transports the successful
  record to a new authenticated v2 operational original. It does not move admission authority into the shared evidence contract, ARS, EGS, Nomad, Control Plane or
  the durable store: the store records which admission content is current and
  refuses a writer whose token differs, but stores no per-claim decision. The
  SQLite writer invokes finite local qualification, never a fresh resolver,
  remote dependency or arbitrary policy plugin. Receipt replay and marked
  positive reconciliation use retained facts and their original caller/key
  authority, without granting a new effect.
- Temporary compatibility edge: none. `operational_local_v1` is removed.
- Reopened redesign seam: the whole path sits on the reliable-submit seam
  kept open in the
  [Workstream C admission and custody rules](../standing_rules/execution_admission_and_custody.md)
  (`PLANS.md` lists it as Correlation And Recovery). Installed commissioning, the custody of the right
  to commission, advance and withdraw, an epoch change, rollback protection
  for the trust publication, identity selection, public routing and policy
  distribution remain separate seams, named as prerequisites in the
  [operational handoff contract](../execution_lifecycle/reliable_submit_operational_handoff.md).

## 9. EGS boundary

**Purpose**

Publish a signed trust model that downstream execution logic can verify and enforce.

**Current ownership**

- `GET /v1/trust-model`
- `GET /v2/trust-model`, the v2 trust model: the same lists, the publication's sequence and the caller's nonce, signed together; its `v2` versions the trust-model resource and is not Workstream D's EGS v2 (`.docs/system_overview/contracts.md`, section 8)
- Signed signer/artifact runtime-trust publication plus separate EGS-owned publication metadata
- Current runtime-trust and publication-metadata shape in `egs/contract/trustmodel.go`
- Signing the runtime-trust payload returned to consumers, with publication metadata remaining separate and outside the signed payload
- Publication of allowed signers, revoked signers, and revoked artifacts as the signed runtime-trust payload
- Publication of version and update revision as separate EGS-owned metadata

**Explicit non-ownership**

- Artifact signing
- Artifact publication
- Authorization decisions or runtime auth-plan shaping
- Execution request validation
- Runtime lifecycle state
- ES runtime handoff facts
- Runtime credential delivery

**Current consumers / collaborators**

- ES reads and verifies the v2 trust model when it starts and for each admission, and each admission enforces the answer to its own request; ES keeps the highest sequence it has seen as its trust floor, in its installation database, and refuses older trust, after a restart too
- ES's private reliable-submit path reads the v2 trust model when it commissions or advances its admission, where it refuses trust below its stored floor, and at each confirmation, where it compares the answer with its installed view

**Boundary pressure points**

- The current trust model form directly shapes what ES can enforce without further interpretation.
- EGS signs its own runtime-trust payload format rather than reusing the AGS/ES shared signing kernel, which keeps the boundary narrow but makes the EGS contract family distinct.
- D1b does not expand the EGS boundary. EGS remains signer/artifact
  runtime-trust publication plus separate EGS-owned publication metadata only.
- D1c keeps any future EGS versioned trust wrapper design-only. ES continues
  to consume EGS only for signed signer/artifact runtime trust, while EGS
  publication metadata remains unsigned service-owned metadata outside that
  payload.

**Temporary compatibility edges**

- The route remains `GET /v1/trust-model` even though the signed shared payload is now the narrower `runtime_trust` contract plus separate publication metadata.
- The current route plus wrapper/payload shape are the live EGS v1 compatibility surface.
- `publication.version` and `publication.update_revision` are EGS publication metadata, not trust-contract/schema/API versioning for that surface.
- Semantic expansion of the EGS trust surface requires explicit wrapper/payload versioning before implementation; do not widen the current v1 surface in place.
- D1b keeps that surface design-stable at signer/artifact runtime trust only;
  it does not add authorization, runtime-config, runtime-identity, or
  orchestration semantics to EGS.
- D1c is design-only and docs/tests-only. It does not implement EGS v2 or
  change the current `GET /v1/trust-model` route, wrapper, signed
  `runtime_trust` payload, or signing behavior.
- Any future EGS semantic expansion requires explicit
  wrapper/payload/versioning before implementation.
- Any future versioned EGS trust wrapper must distinguish signed runtime-trust
  payload facts, unsigned publication/discovery metadata, compatibility
  routing or API version, and non-authoritative service metadata.
- That future wrapper must not carry CGS authorization decisions, Control
  Plane review/approval/checkpoint/finalization semantics, runtime auth plans,
  Vault token material, JWT-SVIDs, credential payloads, scheduler truth, ES
  lifecycle/admission truth, runtime-config refs, workload-zone Vault
  ownership facts, runtime identity handoff facts, or AGS/ARS
  artifact-publication authority.

**Reopened seams**

- The long-term trust model form exposed by EGS
- Whether the current trust model fields are the right boundary between policy publication and execution enforcement

## 10. CGS boundary

**Purpose**

Provide a separate authorize-only decision surface for workload credential access using caller/workload identity checks and startup-loaded explicit subject policy.

**Current ownership**

- `POST /v1/credential/authorize`
- Direct authorize-only decisions for current requested capabilities
- Policy loading from `id.conf`
- Mapping authenticated callers and workload principals into authorization decisions
- Workload-bound caller/workload identity matching on the live request path

**Explicit non-ownership**

- Artifact publication
- Trust model publication
- ES scheduler submission or lifecycle state
- Scheduler facts or ES lifecycle/admission facts
- General execution admission
- Runtime auth-plan shaping
- ES runtime handoff facts
- Runtime-config refs or workload-zone Vault ownership facts
- Credential material, Vault token material, or JWT-SVID material
- Credential payloads
- Vault token issuance or workload-vault auth-plan shaping
- Control Plane review/approval/checkpoint/finalization semantics

**Current consumers / collaborators**

- External callers can invoke CGS directly if authenticated
- CGS is active today, but it is not part of the current ES hot path

**Boundary pressure points**

- `id.conf` still strongly influences CGS's current explicit subject grammar and policy-input shape.
- CGS's request and decision logic now center on caller/workload identity interpretation instead of path-derived workload location.
- CGS must stay separate from ES-owned workload-vault auth resolution and runtime identity handling.

**Temporary compatibility edges**

- The current request/response shape is the live CGS v1 compatibility surface.
- `audit.policy_version` is CGS audit/evaluation metadata, not transport/schema/API versioning.
- `id.conf` remains current-CGS-v1 compatibility/config residue even while it is active today.
- `id.conf` remains active as the current explicit subject-policy grammar until it is removed with CGS, which is retired.
- The repo ships a minimal checked-in baseline at `cgs/policy/id.conf`.
  - It exists to make the current `id.conf` dependency explicit and testable.
  - It does not expand `id.conf` into a declared complete production policy grammar or final policy architecture.
- D1d keeps `id.conf`, the current CGS v1 subject grammar, and
  `policy.id_conf_path` as CGS-local current-v1 compatibility/config residue
  rather than a shared policy language or repo-wide policy registry.
- D1d keeps those surfaces out of ES admission policy truth, EGS trust truth,
  Control Plane review/approval/checkpoint/finalization policy truth, and
  Infrastructure Manager readiness/profile/support-bundle authority truth.
- D1d keeps `id.conf` out of Workstream E runtime-config ownership and
  Workstream F runtime-identity handoff.
- Semantic expansion of the CGS authorize surface requires explicit versioning before implementation; do not widen the current v1 surface in place.
- D1b is design-only and docs/tests-only. The current `POST /v1/credential/authorize` shape remains CGS v1 compatibility, and any future CGS v2 authorize contract must be explicitly versioned before behavior changes land.
- D1b keeps ES as a non-consumer. Any hypothetical future ES-consumed CGS fact must stay version-gated and limited to allow/deny, opaque decision reference, expiry or another bounded freshness indicator if justified, and audit/evaluation metadata that remains non-authoritative outside CGS.
- That future fact must not become runtime auth plans, scheduler facts, ES lifecycle/admission facts, runtime-config refs, workload-zone Vault ownership facts, identity-handoff facts, or Control Plane review/approval/checkpoint/finalization semantics.
- D1b does not rewrite the current `id.conf` grammar or evaluation and does not expand EGS beyond signer/artifact runtime-trust publication.
- D1d is design-only and docs/tests-only. It does not change current
  `POST /v1/credential/authorize` behavior, does not implement CGS v2, and
  does not change EGS trust semantics, ES admission behavior, Workstream E
  runtime-config ownership, or Workstream F runtime-identity handoff.

**Reopened seams**

- None. CGS is retired ([Workstream D decision record](../standing_rules/workstream_decisions.md#workstream-d-decision-record)): it is removed, not kept as a narrow compatibility boundary or made part of a redesigned policy/runtime identity split, and its authorize DTO and `id.conf` go with it.

## 10A. MAGS boundary

**Purpose**

Be the only way from a run on an egress lane to a model API, so that a run never holds a vendor key and never spends more than its cap. MAGS is an optional add-on in `opt/mags`. ES does not depend on it: a run that calls no model needs no MAGS, and nothing outside `opt/mags` may import from it. The contract is `egress_lanes.md`.

**Current ownership**

- `PUT /v1/allowances/{run_id}` and the stored allowances
- The door of each lane: the closed list of requests, headers, and answer headers of each model API
- The vendor keys and their import (`mags key import`)
- The price table, the reservation and charge of each request, and the spend ledger of each run

**Explicit non-ownership**

- Which run gets a lane, an allowance, or a time limit: ES decides that from owner configuration. ES also passes the owner's settings for the door on, unread
- The form of an allowance and of a run token: `es/contract` holds both
- The network of a lane and the host's rules around it: the runtime and the host own them
- A run's status, admission, or result: the ledger decides nothing in ES
- Workload identity, Vault tokens, and any credential other than the vendor keys

**Current consumers / collaborators**

- ES is the only caller that may write an allowance. It does not do so yet
- Runs on a lane, once ES gives them one
- The vendor of each model API

**Temporary compatibility edges**

- None.

**Reopened seams**

- None. `egress_lanes.md`, section 13, lists what the changes that connect ES to MAGS must settle.

## 11. Cross-cutting packages that are not service boundaries

| Package / layer | Current role | Boundary note |
| --- | --- | --- |
| `internal/contracts/evidence` | Active shared kernel for the aggregate AGS -> ARS -> ES artifact-evidence path | Cross-service kernel and redesign pressure point, but not a standalone service boundary |
| `internal/httpx` | Cross-cutting transport helper for strict JSON request decoding, text responses, JSON responses, and method negotiation headers | Support layer only; it standardizes low-level HTTP mechanics without owning auth, lifecycle, or domain behavior |
| `internal/observability` | Cross-cutting utility for request tracing, dependency logging, and trace propagation decisions | Support layer only; it does not own business behavior or define service authority |
| `internal/callerauth` | Cross-cutting caller authentication for ARS, AGS, EGS, CGS, ES, and MAGS: reads the caller's SPIFFE ID from the verified client certificate and applies the one rule in `contracts.md` section 3A, including the bootstrap-issuer refusal | Authentication only; every allowlist, route, and policy decision (authorization) stays service-local. `internal/callerauth/callerauthtest` is test support that only test files import |
| `internal/callerallowlist` | Cross-cutting path-prefix allowlist rule for ARS, AGS, and ES: checks each configured prefix against the canonical SPIFFE ID path of `contracts.md` section 3A, with at least two segments, and matches an authenticated caller's path against the prefixes | Shape of a valid prefix and the match only; which prefixes each service configures and which routes they open stay service-local |
| `internal/exactkeys` | Cross-cutting check of JSON config files for ES and MAGS: refuses a key repeated in one object and a key that differs from its field in letter case only | Support layer only; which files a service holds to it stays service-local |
| service contract packages (`ars/contract`, `egs/contract`, `es/contract`) | The types of a service-owned contract that another service's code reads: ARS's registration and discovery records, EGS's signed runtime-trust payload with its canonical bytes, and ES's allowance and run token | Owned by the service whose folder holds it, not shared kernel; it imports no service code, so a consumer does not link the owner's server or storage. `service_layout_test.go` allows production cross-service imports only through these packages, apart from the exceptions it lists by file; tests may also start another service through its `app` and `config` packages |
| service bootstrap / config entrypoints | Service-local startup wiring, config loading, auth setup, and dependency client construction | Support layer; may reveal coupling, but does not by itself define a service boundary |

These layers can create coupling pressure without owning domain responsibilities. Future edits must not let a shared package silently become a de facto new service boundary.

## 12. Boundary leaks and pressure points

- `internal/contracts/evidence` now concentrates the shared artifact-kernel role between AGS, ARS, and ES. That shared-kernel scope is active today and remains a redesign pressure point rather than a declared final boundary split.
- ES, ARS, and the runtime-config surface currently participate in a tight choreography around reference resolution, artifact retrieval, trust validation, and execution preparation. ES carries the composition burden, but the split is still under redesign pressure.
- The ARS runtime-facing discovery record and secondary descriptor support path constrain both AGS publication and ES discoverability. That storage-facing model still reaches further into service interaction than a pure storage boundary would.
- ES runtime identity handoff currently depends on reserved runtime workspace paths and environment conventions, including a temporary legacy alias. Those conventions are real, but they should not be mistaken for a settled ownership split between ES and runtime-side components.
- CGS's authorize surface is narrow, but its DTO and policy inputs remain coupled to compatibility-oriented `id.conf` and caller/workload identity interpretation.
- The workload-zone Vault config reference and blob schema are now explicit, but the long-term owner of that surface is still a redesign pressure point.

## 13. Temporary compatibility-heavy edges

- ES `:prepare` remains an active but bounded compatibility surface rather than the declared long-term execution API.
- ES runtime path conventions under `/execution/staged`, `/execution/run`, and the current ES-owned runtime-identity backing root are active today but should be treated as conventions under review.
- AGS retains request fields such as `builder_service` and `policy_decisions` in forms that help preserve the current publication slice without proving those fields belong in the long-term kernel.
- ARS exposes a smaller runtime-facing discovery record plus a secondary descriptor support path because that is the active bounded choreography, not because that specific split is already frozen as the final storage boundary.

## 14. Reopened redesign seams

- Workload-zone Vault runtime-config ownership, especially the long-term owner of the named config reference
- ARS storage, registration, and discoverability shape, including the current runtime-facing discovery record, secondary descriptor support path, and index contract
- AGS publication responsibility shape and its relationship to shared signed fact assembly
- ES admission surface and runtime package boundary, including prepare/submit partitioning, the admission policy model and package-resolution assumptions
- EGS policy-publication shape, especially the current trust model form
- ES runtime identity handoff surface, including reserved runtime workspace conventions
- The role of `internal/contracts/evidence` in cross-boundary coupling

These seams are intentionally open in the redesign phase. Future readers must not treat the current shapes as fixed endpoints without an explicit decision.

## 15. Decision rules for future boundary changes

- Do not preserve a boundary split without naming what that split buys in ownership clarity or risk reduction.
- Document explicit non-ownership, not just ownership.
- Label compatibility-only edges when they are retained.
- Do not let a shared package silently become a new service boundary.
- Keep boundary changes aligned with `PLANS.md` and `.docs/system_overview/contracts.md`.
- No service boundary becomes "fixed" unless it is named explicitly as such in the authoritative docs.
