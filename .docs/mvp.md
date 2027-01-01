# Milestone 0 MVP Claim Freeze

## Purpose and status

This document is the canonical Milestone 0 planning freeze for the current MVP
claim.

It states what the MVP currently claims, what it explicitly does not claim, and
how MVP-relevant surfaces should be classified before more implementation work
widens by inertia.

This is a documentation/planning slice only. It does not widen Execution
Substrate contracts, promote proof-harness behavior into architecture, or make
generated evidence authoritative.

Control Plane was the MVP's UI and orchestration layer when this claim was
frozen. It is retired as an ES consumer (`PLANS.md`, Current Decision Rules), so
the claim no longer includes it, and no other consumer has taken its place.

This classification overlay does not replace the redesign-phase
`Current invariant`, `Bounded slice rule`, `Temporary compatibility edge`, and
`Reopened redesign seam` vocabulary used elsewhere in `AGENTS.md` and
`PLANS.md`. It is a narrower MVP-claim freeze used to keep the current product
story honest.

## Governing sources consulted

- `AGENTS.md`
- `PLANS.md`
- `.docs/system_overview/boundaries.md`
- `.docs/execution_lifecycle/contracts.md`
- `../../Infrastructure Manager/README.md`
- `../../Infrastructure Manager/.docs/architecture.md`
- `../../Infrastructure Manager/.docs/remote-supported-host-alpha.md`

## Frozen MVP claim

The current MVP claims exactly this:

1. Execution Substrate is the core product. ES owns admission composition,
   submission handoff, runtime-profile compatibility, Nomad or Docker-backed
   lifecycle projection, retained opaque result bundles, runtime identity or
   workload-credential handoff boundaries, and what can safely be admitted, run,
   projected, retained, and exposed to callers.
   ES owns the public admission model, prepare model, submit model,
   Nomad-backed lifecycle projection, retained opaque result bundles,
   runtime-profile compatibility, runtime-boundary handoff semantics, and
   bounded runtime identity/workload credential handoff boundaries.
2. The MVP has no UI and no orchestration layer. Orchestration, workflow state,
   review, checkpoint, finalization, intervention, and operator-facing control
   semantics belong to a consumer, not to ES, and no consumer defines ES core
   contracts.
3. Infrastructure Manager is bootstrap, readiness, provenance, and diagnostics.
   For this claim, IM owns Remote Alpha readiness/profile emission, provenance
   tooling, support-bundle assembly, and diagnostics. IM outputs are evidence,
   projection, or diagnostics unless an explicit contract says otherwise.
   IM readiness/profile/support-bundle/provenance artifacts remain
   evidence/projection/diagnostics only; they do not become ES authority.
4. App, iMessage, browser, CLI, report, dashboard, notification, and channel
   surfaces are presentation, notification, or guarded action-adapter surfaces
   only, whichever consumer provides them. They cannot become ES runtime
   authority or hidden sources of run truth.
5. Remote Alpha is not production, HA, multi-tenant, or a general deployment
   architecture. It is a pre-live or bounded proof or support posture. It does
   not move a consumer to the remote host, does not provision remote hosts, and
   does not run a governed live job by itself unless a later repo-validated
   contract explicitly changes that claim.

## Explicit non-claims

The current MVP does not claim:

- production readiness
- high availability
- multi-tenant deployment
- a general remote deployment architecture
- a consumer's ownership of ES contracts
- IM ownership of ES runtime truth
- `.out/`, reports, traces, support bundles, profiles, logs, retained bundles,
  or proof artifacts as orchestration authority
- Maintenance Agent summaries as ES route semantics, IM readiness/provenance
  authority, or maintenance-agent authority
- app, iMessage, notification, report, dashboard, or channel surfaces as run
  truth
- remote SSH install automation, remote provisioning automation, or a long-lived
  remote reconciler
- that proof-only runner holds or supported-local helper scripts are product
  runtime guarantees
- that proof harnesses define ES admission, lifecycle, runtime-profile,
  runtime-identity, retained-result, or readiness contracts
- ES Admission Policy Layer v0 as universal malware detection, complete command
  sandboxing, proof that all destructive behavior is impossible, production
  endpoint security proof, runtime identity or Vault proof, IM support-bundle
  proof, public/demo readiness proof, independent audit proof,
  cancel/failure/intervention proof, CP-owned final ES policy, IM-owned policy
  authority, or semantic understanding of all Control Plane prompts,
  workspaces, scripts, retained bundles, logs, model outputs, or generated
  artifacts
- either content policy of ES Admission Policy Layer v0 as protection: each
  compares text in one file, and a script that does the same with other text
  passes
- Cedar rules, or rules that the owner signs: the
  [Workstream D decision record](standing_rules/workstream_decisions.md#workstream-d-decision-record)
  accepts them, each in its own change, and neither is implemented
- the record of ES's admission decisions as proof to anyone but the owner: the
  user ES runs as, and root, can write a new one, which only a hash kept
  elsewhere can show ([contracts](execution_lifecycle/contracts.md), section 5C)
- configurable inputs for built-in ES admission policies as a broad policy
  engine, evaluator injection hook, OPA/Rego, DSL, regex engine,
  customer-authored policy bundles, external evaluator service, CP-defined ES
  policy input, request-supplied policy entries, user-defined reason codes, or
  user-defined API messages

## Surface classes

| Class | Definition |
| --- | --- |
| `stable contract` | A repo-backed MVP ownership rule or externally consumed semantic boundary that the MVP is explicitly claiming now and that must not change silently. |
| `bounded MVP proof` | A proof, runbook, validation ladder, or support posture that substantiates the current MVP claim without becoming product architecture or a broad runtime guarantee. |
| `compatibility edge` | An active route, field, profile name, or integration path retained for MVP continuity or consumer compatibility, but not promoted to enduring architecture by this freeze. |
| `evidence/projection` | A read model, generated artifact, diagnostic output, profile, summary, or other non-authoritative surface that may inform operators or consumers without owning run truth. |
| `implementation detail` | A realization choice, helper path, local convenience, or proof-storage mechanic that may change without changing the MVP claim, so long as documented contracts and proof claims remain honest. |
| `reopened seam` | An active architecture-defining surface that the current docs explicitly keep open for re-derivation; this freeze records it without settling it. |

## Surface classification

### Execution Substrate

| Surface | Class | Frozen MVP treatment | Source path(s) |
| --- | --- | --- | --- |
| ES primary-program orientation and ES ownership of admission, submission, lifecycle projection, retained results, and runtime handoff boundaries | `stable contract` | Freeze this as the core MVP claim. Consumers and IM use it but do not redefine it. This treatment is inferred from planning, boundary, and lifecycle docs together. | `PLANS.md`; `.docs/system_overview/boundaries.md`; `.docs/execution_lifecycle/contracts.md` |
| C0 ES public execution/admission/runtime ownership gate | `stable contract` | C0 is the docs and docs-contract-test gate for ES admission, prepare, submit, lifecycle projection, retained-result ownership, runtime-profile compatibility, runtime handoff, outcome evidence, and runtime identity/workload credential handoff boundaries. C0 makes no runtime implementation changes, and Workstream C implementation must not start until C0 docs and docs-contract tests pass. | `.docs/standing_rules/workstream_decisions.md`; `.docs/execution_lifecycle/es_execution_admission_model.md`; `.docs/execution_lifecycle/contracts.md` |
| Nomad as authoritative for submitted execution lifecycle; ES as lifecycle projector rather than parallel scheduler or lifecycle-store owner | `stable contract` | Preserve Nomad authority and the no-parallel-lifecycle-store rule for the MVP. | `PLANS.md`; `.docs/system_overview/boundaries.md`; `.docs/execution_lifecycle/contracts.md` |
| Caller authentication and narrow SPIFFE allowlist on governed execution | `stable contract` | Keep authenticated caller identity and configured narrow allowlists as required governed-execution boundaries. | `.docs/execution_lifecycle/contracts.md`; `.docs/system_overview/contracts.md` |
| `GET /v1/executions:contract` producer declaration | `compatibility edge` | Keep this as the current read-only producer compatibility declaration and early gate. Do not promote it into health, submit readiness, run authority, or a general capability registry. | `PLANS.md`; `.docs/execution_lifecycle/contracts.md` |
| `POST /v1/executions:prepare` | `compatibility edge` | Keep this as the current bounded preflight surface. It proves preflight success only and creates no run object or scheduler handoff. | `PLANS.md`; `.docs/execution_lifecycle/contracts.md` |
| ES Admission Policy Layer v0 | `stable contract` | ES remains the final admission-policy gate for ES-bound executions. The v0 implementation is intentionally small and replaceable, with redacted denials and one bounded selected-pattern static-script content policy, plus one built-in configured static-script literal-deny policy whose inputs come only from ES deployment/admin config. Neither content policy is protection. A client may preflight or render ES decisions, but no client becomes the final ES gate; IM remains readiness/provenance/diagnostics only. This is not a broad policy engine, OPA/Rego, DSL, regex policy config, customer-authored policy bundle path, external evaluator service, CP-defined ES policy input, or request-supplied policy entry path. | `.docs/standing_rules/workstream_decisions.md`; `.docs/execution_lifecycle/es_execution_admission_model.md`; `.docs/execution_lifecycle/contracts.md` |
| `POST /v1/executions:submit` | `stable contract` | Freeze this as the MVP execution handoff surface: async, bounded receipt, and Nomad submission through ES. The long-term request or receipt shape stays open elsewhere in this document. | `.docs/execution_lifecycle/contracts.md`; `.docs/system_overview/boundaries.md` |
| `GET /v1/executions/{run_id}/status` and minimal Nomad-backed status projection | `stable contract` | Keep status as a Nomad-backed projection only. Do not widen it into an ES-owned lifecycle model. The accepted [run record](execution_lifecycle/run_record.md) decides who may read it. Once ES also records how a run ended, which is not implemented, status answers from the record only for a run that has ended, never started, or is no longer held by the runtime. | `.docs/execution_lifecycle/contracts.md`; `.docs/system_overview/boundaries.md` |
| `lifecycle_projection` | `stable contract` | Keep `source=nomad` and `revision` as an opaque same-run read-coordination token, not a scheduler id or write guard. | `PLANS.md`; `.docs/execution_lifecycle/contracts.md` |
| `outcome_evidence` on status or cancel JSON and successful logs or result responses | `compatibility edge` | Keep the current evidence carriers and labels for the MVP, but do not treat the present vocabulary as the final scheduler, result, log, or cancellation model. | `PLANS.md`; `.docs/execution_lifecycle/contracts.md` |
| `authority_handoff` on submit or status | `compatibility edge` | Keep this as bounded non-secret runtime handoff evidence only. It never becomes live credential, lease, approval, or scheduler truth. | `PLANS.md`; `.docs/execution_lifecycle/contracts.md` |
| `GET /v1/executions/{run_id}/logs`, `GET /v1/executions/{run_id}/result`, and `POST /v1/executions/{run_id}:cancel` current consumer path | `compatibility edge` | Preserve the current lifecycle, logs, result, and cancel path for MVP continuity without promoting it into a broader orchestration or scheduler contract. | `PLANS.md`; `.docs/execution_lifecycle/contracts.md`; `.docs/system_overview/boundaries.md` |
| ES-retained opaque result bundles | `stable contract` | Freeze the ownership rule that ES retains opaque output bundles and a consumer interprets them semantically. | `PLANS.md`; `.docs/system_overview/boundaries.md`; `.docs/execution_lifecycle/contracts.md` |
| ES-retained result bundle ownership versus a consumer's review/finalization | `stable contract` | ES-retained result bundles remain opaque output artifacts owned by ES; a consumer may materialize, review, and finalize their contents semantically, but it does not own the retained bundle as run-control state. | `.docs/execution_lifecycle/es_execution_admission_model.md`; `.docs/execution_lifecycle/contracts.md` |
| `execution_substrate.runtime_profile` compatibility | `compatibility edge` | Keep the annotation as the way a request selects a runtime profile. It is not a general package-kind redesign. | `PLANS.md`; `.docs/system_overview/boundaries.md`; `.docs/execution_lifecycle/contracts.md` |
| Supported-local ES setup, readiness, and proof surfaces such as `scripts/01_bringup.sh` and `scripts/72_supported_local_setup.sh` | `bounded MVP proof` | These substantiate the current claim and operator path without becoming the architecture or the public client contract. | `PLANS.md` |
| Repo helper scripts | `bounded MVP proof` | Freeze these as proof scaffolding only. They may demonstrate the bounded runtime contract without becoming a product guarantee. | `PLANS.md` |
| Host staging roots, guest `/tmp` scratch, current helper paths, and similar proof-storage mechanics | `implementation detail` | Treat these as replaceable realization details so long as the documented contracts and proof claims stay honest. | `PLANS.md`; `.docs/system_overview/boundaries.md` |
| ES request model, runtime-profile model, runtime identity path, retained-result behavior or path conventions, and lifecycle vocabulary seams | `reopened seam` | Record these as active and real, but intentionally not settled. Future re-derivation must go through ES planning and docs first. | `PLANS.md`; `.docs/system_overview/boundaries.md`; `.docs/execution_lifecycle/contracts.md` |

### Infrastructure Manager

IM's supported-local flow set up ES in a VM on a Mac for Control Plane. Both are
retired, so that flow is not part of this claim. IM still writes its Remote
Alpha profile and readiness report for Control Plane; until IM changes that, the
report cannot accept an ES that has no Control Plane client.

| Surface | Class | Frozen MVP treatment | Source path(s) |
| --- | --- | --- | --- |
| `control-plane.remote-supported-host-profile.v1` Remote Alpha profile emitter | `evidence/projection` | Treat the emitted profile as compatibility or runnable-profile provenance, not ES runtime authority. | `../../Infrastructure Manager/.docs/remote-supported-host-alpha.md` |
| Remote Alpha doctor vocabulary and remote-doctor output | `evidence/projection` | Keep doctor output as fixed-stage environment provenance only. | `../../Infrastructure Manager/.docs/remote-supported-host-alpha.md` |
| Remote Alpha live refresh | `evidence/projection` | Keep live refresh as read-only evidence collection and summarization. It does not run governed jobs or install or provision hosts. | `../../Infrastructure Manager/.docs/remote-supported-host-alpha.md` |
| Remote Alpha readiness report | `evidence/projection` | Keep the combined report as pre-live operator UX evidence, not governed execution proof or runtime truth. | `../../Infrastructure Manager/.docs/remote-supported-host-alpha.md` |
| Remote Alpha support bundles and hardening checkpoint outputs | `evidence/projection` | Keep bundles and checkpoints as copied, redacted, non-authoritative diagnostics and provenance. | `../../Infrastructure Manager/.docs/remote-supported-host-alpha.md`; `../../Infrastructure Manager/.docs/architecture.md` |
| Remote SSH install, provisioning, reconciler, and general remote lifecycle automation | `reopened seam` | Record these as explicitly not owned by the current MVP. Any later claim needs a separate repo-validated contract. | `../../Infrastructure Manager/.docs/architecture.md`; `../../Infrastructure Manager/.docs/remote-supported-host-alpha.md` |

### Cross-repo

| Surface | Class | Frozen MVP treatment | Source path(s) |
| --- | --- | --- | --- |
| Remote Alpha direct HTTPS+mTLS posture | `bounded MVP proof` | Freeze Remote Alpha as a direct Mac-to-AGS or ES HTTPS+mTLS pre-live posture only, with the client still local. | `.docs/system_overview/remote_supported_host_alpha.md`; `../../Infrastructure Manager/.docs/remote-supported-host-alpha.md` |
| Browser, CLI, app, report, dashboard, notification, iMessage, and channel surfaces | `stable contract` | Freeze these as presentation, notification, or guarded action-adapter surfaces only. They may show authoritative facts, but they do not become run truth, ES runtime authority, or hidden control paths. | `PLANS.md`; `.docs/system_overview/artifact_hygiene.md` |
| `.out/`, reports, traces, local proof outputs, support bundles, retained bundles, logs, and generated profiles | `evidence/projection` | Freeze all of these as evidence, projection, diagnostics, or operator convenience outputs. None becomes orchestration authority by drift. | `.docs/system_overview/artifact_hygiene.md`; `../../Infrastructure Manager/.docs/architecture.md`; `../../Infrastructure Manager/.docs/remote-supported-host-alpha.md` |
| Maintenance Agent summaries | `evidence/projection` | Maintenance Agent summaries remain scheduler/notifier/local-evidence outputs only and do not define ES route semantics. | `PLANS.md`; `.docs/system_overview/artifact_hygiene.md` |

## Validation matrix

This matrix defines what should be validated before presenting the MVP claim. It
does not require every row to be rerun in every documentation-edit session.

### Execution Substrate

| Validation | Minimum gate or command or proof source | Pass condition | Explicit non-claim |
| --- | --- | --- | --- |
| ES ownership doc-alignment test | `go test -run TestPrimaryMilestoneRealignmentPreservesESOwnership -count=1 .` from the ES repo root | The ownership and contract-alignment test passes in the current checkout. | Does not prove live governed execution, supported-local readiness, or Remote Alpha posture. |
| ES repo test suite | `go test ./...` from the ES repo root when practical | Repo tests pass for the current checkout. | Does not prove live Nomad or Docker placement, Vault behavior, or remote host posture. |
| Producer declaration compatibility | `GET /v1/executions:contract` over the real HTTPS+mTLS boundary using the intended caller identity, or an equivalent client contract probe | `200` plus the current producer schema, enabled governed execution, required runtime profile when applicable, mandatory outcome-evidence carriers, and non-authority labels. | Not service health, submit readiness, run existence, credential truth, or scheduler API proof. |
| Supported-local submit readiness | `scripts/01_bringup.sh check` or `VERIFY_RUNTIME_CONFIG=1 scripts/10_health_check.sh` from the ES repo | The environment truthfully reports submit-ready for the configured profile. | Not a guarantee of every future workload placement or production Vault policy. |
| Supported-local setup path | `scripts/72_supported_local_setup.sh setup` when the documented supported-local prerequisites are present | The setup completes and the stack reports submit-ready. | Not production readiness, not live agent proof, and not a general deployment story. |
| Remote Alpha ES hardening or check summaries | Existing `scripts/remote_alpha_*` check-only or summary artifacts referenced by ES or IM docs | Evidence is present, non-secret, and honestly labeled as bounded hardening or readiness evidence. | Not governed live job proof, not production remote deployment, and not full ES/runtime de-root. |

### Infrastructure Manager

| Validation | Minimum gate or command or proof source | Pass condition | Explicit non-claim |
| --- | --- | --- | --- |
| IM repo boundary tests | `pytest tests/test_long_running_contract_alignment.py` from the IM repo | IM tests pass and preserve provenance boundaries. | Does not prove ES runtime behavior. |
| Remote Alpha profile or doctor or readiness outputs | `pytest tests/test_remote_profile_emission.py tests/test_remote_alpha_readiness_report.py tests/test_remote_alpha_live_refresh.py` or the corresponding CLI commands | Remote Alpha outputs preserve the fixed vocabulary, provenance, and pre-live posture. | Not governed live job proof, not provisioning, and not ES authority. |
| Remote Alpha support-bundle outputs | `pytest tests/test_remote_support_bundle.py tests/test_remote_alpha_live_support_bundle.py` or the corresponding CLI commands | Bundle assembly, redaction, and non-authority labeling pass in the current checkout. | Not runtime health proof, not run-control authority, and not remote deployment architecture. |
| IM provenance-only rule | IM architecture and Remote Alpha docs taken together | Profiles, readiness reports, and checks remain provenance or liveness evidence only. | Not freshness truth, submit-ready truth by themselves, or run authority. |

### Cross-repo

| Validation | Minimum gate or command or proof source | Pass condition | Explicit non-claim |
| --- | --- | --- | --- |
| Remote Alpha pre-live readiness posture | IM remote profile diagnostic plus remote-doctor plus readiness-report outputs | The posture is reported honestly as direct HTTPS+mTLS pre-live readiness or compatibility-only, without inventing new authority. | Not governed execution proof by itself and not a production rollout claim. |
| Evidence, artifact-redaction, and non-authority checks | IM tests plus the documented artifact or bundle routes and collectors | Generated evidence stays redacted, deny-listed where required, and explicitly non-authoritative. | Not a statement that the underlying runtime is healthy or production-safe. |

## Use of this freeze

Future work should use this document to answer three questions before changing
behavior:

1. Is the surface being changed part of the frozen MVP claim, a bounded proof, a
   compatibility edge, evidence or projection, an implementation detail, or a
   reopened seam?
2. If the change widens or weakens an authority boundary, has that widening been
   explicitly documented first in the owning repo?
3. If the change only affects proof scaffolding or local diagnostics, is it
   still clearly labeled so the MVP does not silently become "whatever the proof
   harness happens to do"?
