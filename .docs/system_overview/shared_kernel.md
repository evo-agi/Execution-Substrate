# Shared Contract And Kernel Decision

## 1. Purpose and scope

This document records the bounded Workstream A shared-contract and shared-kernel
decision for Milestone 2A.1.

It answers only the questions needed to keep ES admission ownership explicit for
the current `AGS -> ARS -> ES` governed artifact path. It does not settle the
broader Workstream B publication/discoverability redesign, the Workstream C ES
public execution redesign, the Workstream E runtime-config ownership redesign,
or the Workstream F runtime-identity redesign.

## 2. Decision summary

- `internal/contracts/evidence` is the only active shared artifact evidence
  kernel for the current `AGS -> ARS -> ES` path.
- `internal/contracts/evidence` is not a standalone service boundary and is
  not permission to grow a broad new shared grammar.
- `internal/contracts/evidence` is not a cross-service semantic dumping
  ground. A field does not become shared-kernel-owned merely because it lives in
  or near a shared package.
- The kernel must remain narrow and evidence-owned. Kernel-level shared meaning
  is currently limited to:
  - package identity
  - narrow derivation request-binding authorization
  - narrow execution/runtime claims ES actually enforces
  - canonicalization plus `seal` verification
- AGS owns publish-time fact assembly and signing into ARS.
- ARS owns blob storage, integrity, artifact registration, and runtime-facing
  discoverability.
- ES owns admission composition and verifies/consumes designed ARS, EGS, and
  runtime-config outputs. ES must not inherit AGS publication grammar, ARS
  tuple/index grammar, or CP example expectations as public ES grammar.
- Payload identity and artifact identity remain separate. ES consumes payload
  discoverability through ARS and cross-checks it against evidence claims; it
  does not assume `artifact_digest == payload_digest`.
- `claims.package.identity` is the shared-kernel identity surface ES consumes.
  `payload_digest` identifies payload bytes or payload content identity, while
  `artifact_digest` identifies artifact/package identity as currently derived
  and documented. AGS publication claims and ARS descriptor/manifest/index/support
  tuples do not replace that identity surface.
- The current runtime-profile compatibility key is
  `execution_substrate.runtime_profile`, and the current bounded opt-in profile
  name is `control-plane-normal-shell/v1`. Both remain outside the shared
  kernel and retain only temporary compatibility status.
- AGS publication claims, ARS discoverability/index shapes, ES public
  execution/lifecycle grammar, and the long-term workload-zone Vault
  runtime-config owner remain service-owned or reopened elsewhere.
- Control Plane orchestration, review, checkpoint, finalization,
  task-attempt/proof-harness expectations, `.out` workspaces, generated
  evidence, support bundles, retained bundles, reports, traces, logs,
  summaries, proof artifacts, and semantic interpretation of retained-result
  contents remain outside the shared kernel and outside ES run authority.
- This A0 decision preserves the current `control-plane-normal-shell/v1`
  compatibility edge. It does not change the runtime path, runtime-profile
  selection mechanism, or `static-script` overlay behavior.

## 3. Surface classes used here

| Class | Meaning for Workstream A |
| --- | --- |
| `kernel-level shared contract` | Cross-service meaning that more than one service depends on semantically today and that must stay narrow and jointly explicit. |
| `service-owned contract` | An active surface that may cross boundaries, but whose meaning is authoritative to one service rather than to the shared kernel. |
| `temporary compatibility edge` | An active compatibility shape retained for continuity; it is real today but must not be preserved by inertia. |
| `implementation-only/current-slice detail` | Current code-path, proof, or storage detail that must not be mistaken for a shared or public cross-service contract. |
| `reopened seam` | An active architecture-defining surface that remains intentionally open in `PLANS.md` and is not settled by this decision. |

## 4. Classified current surfaces

### 4A. Kernel-level shared contract

| Surface | Class | Current rule | Guardrail |
| --- | --- | --- | --- |
| `internal/contracts/evidence.ArtifactEvidence` envelope, canonicalization, and `seal` verification | `kernel-level shared contract` | AGS signs a statement about the canonical aggregate evidence bytes; ES reconstructs those bytes and the statement and verifies `schema_version`, `algorithm`, `key_id`, `content_digest`, and detached signature before admission succeeds. | Keep the shared kernel evidence-owned. Do not let storage/discoverability, proof harnesses, or CP runtime expectations expand this envelope by convenience. |
| `internal/contracts/signedstatement`, the message AGS and EGS sign | `kernel-level shared contract` | One format for the statement about a document: its kind and the SHA-256 of its canonical bytes (`contracts.md`, section 3, "Signed statements"). | It holds the format and the list of kinds, nothing about what a document means. A new kind needs its own line in the contract. |
| `claims.package.identity` | `kernel-level shared contract` | `artifact_digest`, `payload_digest`, `artifact_type`, `intent_digest`, and `publisher_principal` are the current shared package-identity facts (claims schema `v2`): `artifact_digest` is derived from the other four, and `publisher_principal` must equal the publication invoker principal. ARS discoverability and ES admission cross-check them today. | Preserve visible separation between artifact identity and payload identity. Do not collapse payload reference into package identity or vice versa by shortcut. |
| `claims.admission.authorization.derivation` | `kernel-level shared contract` | Shared derivation authorization is intentionally limited to `derivation_spec_digest` and `output_id`. ES compares only those request-binding facts from the evidence record when admitting a request. | Do not add workload binding, policy linkage, producer traces, derivation constraints, or CP task-attempt grammar here without a separate documented redesign. |
| `claims.admission.execution` | `kernel-level shared contract` | The live shared execution/runtime contract is intentionally limited to runtime environment allowlist, declared mount targets, required capabilities, `target_platform`, and `network_access`. ES uses those claims when preparing and selecting runtime behavior. The environment allowlist and the declared mount targets are the publisher's signed statement of what a caller may set or mount; they are shared because only the signed evidence can carry a per-artifact publisher statement to ES, and ES alone decides what it admits from them (`.docs/execution_lifecycle/contracts.md`, section 5). `mount_targets` is omitted from the canonical bytes when empty, so the canonical bytes of a record from before it existed are the same. | Do not absorb CP orchestration, review, checkpoint, finalization, task-attempt, proof-harness, or retained-result semantics into shared execution/runtime claims. |

### 4B. Service-owned contracts

| Surface | Class | Current owner | Current rule |
| --- | --- | --- | --- |
| `claims.package.publication` | `service-owned contract` | `AGS` | `builder_service`, caller-derived `invoker`, `policy_decisions`, and `build_log_digest` remain AGS-owned publish-time facts carried inside the signed evidence record. ES verifies the signed record but must not treat publication claims as public ES admission grammar. ES admission reads one of them, `invoker.principal`, only as an exact-match workload grant fact (`.docs/execution_lifecycle/contracts.md`, section 5B). |
| `POST /v1/artifacts:publish` request grammar and AGS manifest/support-data assembly | `service-owned contract` | `AGS` | AGS accepts the publish request, derives artifact identity, builds aggregate evidence, signs it, uploads payload/evidence/supporting blobs, and registers the artifact through ARS. |
| ARS blob, registration, discovery, descriptor, manifest routes, index helpers, and support-read mechanics | `service-owned contract` | `ARS` | ARS owns blob storage, integrity enforcement, artifact registration, runtime-facing discoverability, index behavior, descriptor/manifest support reads, and support-read mechanics. ES consumes designed ARS outputs; ARS route/index/descriptor/manifest/support tuple shapes are not themselves the shared kernel or ES public grammar. |
| EGS runtime-trust payload and signed response wrapper | `service-owned contract` | `EGS` | EGS owns signer/artifact trust policy publication. ES consumes that trust output but the EGS payload does not become part of the shared artifact kernel. |
| ES public execution request, lifecycle, result, and `authority_handoff` surfaces | `service-owned contract` | `ES` | ES owns admission composition, runtime-profile handling, scheduler handoff, lifecycle projection, retained-result exposure, and runtime handoff evidence. ES must not let AGS/ARS or CP consumer assumptions define those public ES semantics. |

In the code, the types of a service-owned contract that another service's Go code reads live in the owning service's `contract` package (`ars/contract`, `egs/contract`). The shared kernel lives in `internal/contracts/`.

### 4C. Temporary compatibility edges

| Surface | Reason | Scope | Removal condition |
| --- | --- | --- | --- |
| Current CP governed execution consumer path | Preserve the first repo-owned non-operator governed execution path while Workstream C remains open. | AGS publish plus ES `:prepare`, `:submit`, `status`, `logs`, `result`, and `cancel` over HTTPS+mTLS for the current CP consumer path only. | Remove or change only with an explicit compatibility, drain, migration, or versioning plan that documents the replacement consumer path first. |
| `invocation.annotations["execution_substrate.runtime_profile"]` plus `control-plane-normal-shell/v1` | Preserve the accepted CP normal-shell runtime selection path without widening it into the shared kernel. | Annotation-selected ES runtime-profile choice and the bounded `static-script` overlay behavior for the current CP normal-shell attempt slice only. | Remove or change only after an ES-owned replacement runtime-profile/package-selection contract and a coordinated compatibility/versioning plan are documented. |
| ES evidence verification reuses the AGS artifact-signer trust settings already configured for provenance verification | Keep the current verifier setup coherent while the long-term evidence-verifier split remains under review. | Current `key_id` and algorithm reuse for ES evidence verification only. It does not merge AGS publication ownership with ES admission ownership. | Remove when a separate documented evidence-verifier contract or config split is adopted and migrated. |

### 4D. Implementation-only/current-slice details

| Surface | Class | Why it is not shared-kernel authority |
| --- | --- | --- |
| `ars/index.Entry` plus `KindDiscovery`, `KindDescriptor`, `KindEvidence`, and `KindManifest` | `implementation-only/current-slice detail` | These are current ARS indexing/persistence mechanics. They do not define the minimum cross-service kernel ES should inherit. |
| `es/admission.Manifest`, `preparedArtifact`, and `manifestFromEvidence` | `implementation-only/current-slice detail` | These are ES-local projections and helpers derived from shared/kernel and service-owned inputs. They are not themselves shared contracts. |
| Example callers, proof harnesses, `.out` workspaces, generated evidence, support bundles, retained bundles, reports, traces, logs, summaries, proof artifacts, and semantic interpretation of logs or retained-result bundle contents | `implementation-only/current-slice detail` | These may prove, inspect, summarize, or diagnose the current slice, but they do not define shared-kernel meaning and must not become ES run authority. |

### 4E. Reopened seams

| Surface | Class | What remains open |
| --- | --- | --- |
| Long-term scope of `internal/contracts/evidence` | `reopened seam` | Workstream A settles the current minimum kernel only. Whether publication facts stay in this package, shrink further, or move behind a different boundary remains open. |
| ARS registration/discoverability/index shape and precise artifact-identity publication model | `reopened seam` | Workstream B must decide the long-term discoverability surface, optional support-data role, and whether the current artifact-identity derivation/publication model survives unchanged. |
| ES public execution request shape, lifecycle model, runtime-profile selection surface, and runtime-identity handoff | `reopened seam` | Workstream C and Workstream F must settle these ES-owned surfaces. Workstream A does not grant permission to import upstream or CP grammar into them. |
| Workload-zone Vault runtime-config owner | `reopened seam` | The current `internal/contracts/runtimeconfig` surface is active and adjacent, but Workstream E remains the place to decide the long-term owner and replacement boundary. |

## 5. Guardrails for future edits

- Do not add new shared-kernel meaning just because a field already exists in a
  shared package.
- Do not use a shared package as a cross-service semantic dumping ground. Any
  proposed shared meaning needs an explicit owner, consumer, classification, and
  reason it cannot remain service-owned.
- Do not widen `claims.admission.authorization` beyond
  `derivation_spec_digest` and `output_id` without a separate documented
  redesign decision.
- Do not widen `claims.admission.execution` with CP orchestration,
  review/checkpoint/finalization semantics, task-attempt state, proof-harness
  expectations, or retained-result meaning.
- Do not treat ARS discoverability/index shapes as ES public grammar just
  because ES currently consumes them.
- Do not treat ARS descriptor/manifest/index/support tuple grammar as the
  shared-kernel identity surface ES consumes.
- Do not let CP examples, reports, support artifacts, `.out` artifacts, or
  proof harnesses become ES admission or run authority.
- Do not treat generated evidence, support bundles, retained bundles, reports,
  traces, logs, summaries, proof artifacts, or `.out` workspaces as shared
  kernel authority.
- Do not change or remove the bounded `control-plane-normal-shell/v1`
  compatibility path in Workstream A. Runtime-profile replacement belongs to an
  ES-owned compatibility/versioning plan in a later slice.
- Do not use Workstream A to widen the workload-zone Vault runtime-config
  surface. That surface is active and adjacent, but its long-term owner remains
  a separate reopened seam.
