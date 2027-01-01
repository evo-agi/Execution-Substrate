package executionsubstrate_test

import (
	"regexp"
	"strings"
	"testing"
)

// retirementSentences are the sentences and table rows that the retirement of
// Control Plane and its runtime profile added or reworded and that no other
// test holds, by document. A document that has a sentence more than once
// lists it as often. A change that gives ES another runtime profile, client
// or setup path changes them here and in the document together.
var retirementSentences = map[string][]string{
	".docs/execution_lifecycle/contracts.md": {
		"A request leaves `execution_substrate.runtime_profile` out, or empty, to run on `static-script/default`, or names `agent/v1` where the owner has enabled it.",
		"| Unsupported, disabled, or invalid runtime profile selection | `400` | `unsupported_runtime_profile` |",
		"| Unsupported, disabled, or invalid runtime profile selection | `400` | `unsupported_runtime_profile` |",
		"| Unsupported, disabled, or invalid runtime profile selection | `:prepare`, `:submit` | `400` | JSON | `unsupported_runtime_profile` |",
		"A client may consume and interpret retrieved bytes semantically, but ES storage layout, retention mechanics, and result availability do not become a client's materialization, checkpoint, review, finalization, or run-control state.",
		"A client may preflight or render ES policy decisions, but no client is the final ES gate.",
		"\"id\": \"release-bot-default\", \"publisher_principal\": \"spiffe://execution.internal/service/release-bot\", \"caller_principal\": \"spiffe://execution.internal/service/release-bot\", \"signer_key_id\": \"<AGS evidence signing key ID>\", \"artifact_type\": \"static-script\", \"runtime_profile\": \"static-script/default\", \"workload_identity\": \"codex-agent\", \"egress_lane\": \"unrestricted\"",
		"It keeps `POST /v1/executions:submit` as the ES-owned async handoff through Nomad, keeps the submit receipt bounded and free of Control Plane attempt/review/checkpoint/finalization/intervention, approval, hold/resume/reject, Temporal, or workflow grammar, keeps `lifecycle_projection.source=nomad` with an opaque same-run read-coordination `revision`, and preserves current status/logs/result/cancel compatibility.",
		"The `execution_substrate.runtime_profile` annotation remains preserved unless an explicit migration/versioning plan exists.",
		"The `execution_substrate.runtime_profile` annotation remains preserved unless an explicit migration/versioning plan exists.",
		"The `execution_substrate.runtime_profile` annotation remains preserved unless an explicit migration/versioning plan exists.",
		"Control Plane, the first non-operator consumer, is retired.",
		"No repo-owned config adds a caller other than the operator.",
		"A second caller gets a narrow prefix with at least two segments, such as `service/release-bot`; a broad `service/` allowlist is not required",
		"The governed sequencing for a caller is producer contract compatibility check, AGS publish, ES `:prepare`, ES `:submit`, and then status/logs/result/cancel only for submitted runs.",
		"It exists so a client or an infrastructure manager can fail fast when a pointed-at ES instance does not declare the current producer contract before a high-value run is submitted.",
		"The declaration is a narrow compatibility-gate surface for the current governed-execution producer path.",
		"A runtime profile that needs a credential (ES has none today), with no effective identity, is refused by `execution-substrate.admission.workload-identity-grant/v1` with `403`, reason code `workload_identity_not_granted` and safe message `workload identity not granted by admission policy`.",
		"Omitted or empty keeps the default current `static-script` runtime behavior; `agent/v1` opts in to the agent runtime profile (section 6).",
		"In the repo-owned supported-local runtime surface, submit-readiness for an enabled agent profile also requires the configured image to be present and Nomad Docker image garbage collection to be disabled through the Docker plugin's `gc { image = false }`, so repeated client runs from the same prepared environment are not invalidated merely by Nomad's stopped-task image cleanup.",
		"The supported-local setup accepts, from a trusted operator, the two non-secret IDs and a reference to an external key file on the host that runs ES.",
		"It rejects lexically unsafe placement before setup effects, and neither provisions nor reads the key bytes.",
		"The proof workspace requires a clean single-leading-slash absolute non-root path; root and either direction of key/scope containment are rejected before setup effects.",
	},
	".docs/execution_lifecycle/design.md": {
		"No consumer defines ES lifecycle ownership:",
		"It pins `:submit` as the ES-owned async Nomad handoff, keeps lifecycle projection Nomad-backed with `source=nomad` and an opaque same-run read-coordination revision, preserves current status/logs/result/cancel compatibility, and does not redesign runtime behavior.",
		"The `execution_substrate.runtime_profile` annotation remains preserved unless an explicit migration/versioning plan exists.",
		"The `execution_substrate.runtime_profile` annotation remains preserved unless an explicit migration/versioning plan exists.",
		"The `execution_substrate.runtime_profile` annotation remains preserved unless an explicit migration/versioning plan exists.",
		"Current authority handoff is structurally present and unconditional.",
		"The private `preparedAdmission` aggregate gains fixed ordinary-formatting redaction and ordinary `{}` JSON.",
	},
	".docs/execution_lifecycle/es_execution_admission_model.md": {
		"A client may preflight or render ES policy decisions, but no client is the final ES admission gate.",
		"It answers only the questions needed to keep ES public admission, execution handoff, lifecycle projection, retained-result ownership, runtime handoff, and current client compatibility explicit for the current governed execution path.",
		"It proves `POST /v1/executions:submit` remains the ES-owned async execution handoff through Nomad, the receipt remains bounded and free of Control Plane attempt/review/checkpoint/finalization/intervention, approval, hold/resume/reject, Temporal, or workflow grammar, `authority_handoff` remains non-secret handoff evidence only, `lifecycle_projection` remains Nomad-backed with `source=nomad` and an opaque same-run read-coordination `revision`, and current status/logs/result/cancel compatibility remains unchanged.",
		"The `execution_substrate.runtime_profile` annotation remains preserved unless an explicit migration/versioning plan exists.",
		"The `execution_substrate.runtime_profile` annotation remains preserved unless an explicit migration/versioning plan exists.",
		"The `execution_substrate.runtime_profile` annotation remains preserved unless an explicit migration/versioning plan exists.",
		"`invocation.annotations[\"execution_substrate.runtime_profile\"]` remains an explicit compatibility edge on a reopened ES runtime/package seam.",
		"| Current governed path consumption | `temporary compatibility edge` | Preserve AGS publish plus ES contract/prepare/submit/status/logs/result/cancel over HTTPS+mTLS for current clients without importing a consumer's orchestration grammar into ES. |",
		"| Current governed execution client path | Preserve the governed execution path that clients use while Workstream C clarifies ES-owned public semantics. | AGS publish plus ES `GET /v1/executions:contract`, `POST /v1/executions:prepare`, `POST /v1/executions:submit`, `GET /v1/executions/{run_id}/status`, `GET /v1/executions/{run_id}/logs`, `GET /v1/executions/{run_id}/result`, and `POST /v1/executions/{run_id}:cancel` over HTTPS+mTLS only. | ES public execution contract and ES consumer boundary. | `system-visible` | Remove or change only with an explicit compatibility, drain, migration, or versioning plan that documents the replacement consumer path first. |",
		"| `invocation.annotations[\"execution_substrate.runtime_profile\"]` | Preserve runtime-profile selection by annotation without widening it into a package-kind redesign. | Annotation-selected ES runtime-profile choice only; leaving the annotation out selects `static-script/default`. | ES request contract and ES runtime-boundary contract. | `system-visible` | Remove or change only after an ES-owned replacement runtime-profile/package-selection contract and coordinated compatibility/versioning plan are documented first. |",
		"| Current `authority_handoff` field names and evidence-source labels | Preserve the current client-visible runtime handoff evidence vocabulary while the request/runtime-identity seam remains open. | Submit/status `authority_handoff` JSON field names, nested shape, and evidence labels only. | ES public execution contract and ES runtime handoff boundary. | `system-visible` | Remove or change only after a documented replacement handoff vocabulary and explicit compatibility/versioning plan exist. WI-3b took the fields and labels of the shared identity out without one (`.docs/system_overview/named_workload_identities.md`, section 3); the rule holds for those that are left. |",
		"Public structural reliable-request refusal, unkeyed Submit, authentication-before-existence-disclosure, conflict privacy and bounded client compatibility remain current invariants.",
		"Any change that breaks the current client path, runtime-profile annotation, `authority_handoff` vocabulary, `outcome_evidence` vocabulary, or current result-route path/lookup/`application/gzip` bundle behavior requires an explicit compatibility, drain, migration, or versioning plan first.",
		"They may assert retained result ownership, result-route compatibility shape, public result and authority-handoff grammar exclusions, bounded `outcome_evidence` label compatibility, non-secret `authority_handoff` posture, runtime identity/Vault handoff non-broker posture, and the runtime-profile annotation.",
		"They may assert runtime identity and Vault handoff public DTO exclusions, non-secret `authority_handoff` credential-location/configuration metadata, workload-zone Vault config as non-secret metadata, `EXEC_WORKLOAD_IDENTITY_ENDPOINT` as the workload-facing endpoint contract, and Remote Alpha workload-auth evidence as evidence/projection only.",
		"They may assert current status/logs/result/cancel response envelopes, successful logs/result outcome-evidence headers, bounded `outcome_evidence` label compatibility, opaque `lifecycle_projection` read-coordination posture, backend-ID non-authority, non-secret `authority_handoff` posture where it appears near status/cancel, raw logs/result payload opacity, and generated-artifact non-authority.",
		"Its authority plan contains the runtime-profile name.",
	},
	".docs/execution_lifecycle/implementation.md": {
		"| `es/admission/runtimeprofile.go` | Runtime-profile selection, the profile's image and artifact type, and the owner's limits of `agent/v1` | Package-kind redesign, lifecycle semantics, secret brokerage | This keeps the one place that names ES's runtime profiles small |",
		"ES `/health` remains admission-oriented only; the operator bring-up/check path layers, for the full profile, ES submit-config, Docker, and Nomad checks on top before declaring submit readiness.",
		"Structural presence of the authority plan represents applicability, and its one flag says that a run has no identity.",
		"default executions use `execution.base_image`",
		"For repo-owned readiness checks, an enabled `agent/v1` profile also requires the configured image to be present in the Docker daemon used by Nomad before `submit-ready` is claimed.",
		"For that supported-local runtime-profile surface, readiness also requires Nomad's Docker plugin to report `gc.image = false`. ES-supported readiness must not claim repeated-run durability while Nomad can remove that image after stopped allocations.",
		"Supported-local setup renders stable non-secret store/key IDs and an external key-file reference into ES configuration only after a lexical preflight; it reads no key bytes.",
		"A `bash -s -- setup` stdin transport must dispatch the unmodified setup file once with explicit repository-root input.",
		"Its preflight requires a clean single-leading-slash non-root spelling for the proof workspace, and rejects key/scope overlap before any workspace write.",
		"The same operator-script coverage now also confirms that the readiness helper distinguishes service health, prepare-ready state, and full submit-ready state instead of treating ES `/health` as sufficient on its own.",
		"Runtime-profile unit coverage confirms that an omitted or empty annotation selects `static-script/default`, that `agent/v1` selects the agent profile where it is enabled, and that `:prepare` and `:submit` refuse every other value, the retired `control-plane-normal-shell/v1` included.",
		"Result integration coverage confirms an allowed caller can submit a current-slice static-script workload, wait for terminal status, fetch the retained result bundle while the same staging root remains, receive `404 result_not_found` for terminal runs with no result files, receive `403` as a disallowed caller, and repeat result fetches idempotently.",
		"`scripts/10_health_check.sh` is the unified readiness verifier for service health, Nomad, Docker, and the image of an enabled `agent/v1` profile.",
	},
	".docs/execution_lifecycle/outside_observer_protocol.md": {
		"The runtime-profile selection annotation remains a **Temporary compatibility edge** with the reason, scope, and removal condition in the existing lifecycle contracts.",
	},
	".docs/execution_lifecycle/submit_idempotency_correlation_and_recovery.md": {
		"| `AuthorityHandoffApplicability` | Current unconditional authority plan and coherent profile; category is always resolved. |",
		"ID10 is network bool; ID11 authority count-1, the profile; ID12 support digest; ID13 job envelope count-17.",
	},
	".docs/execution_lifecycle/workstream_c7_checkpoint.md": {
		"Why safe: clarifies the current `execution_substrate.runtime_profile` compatibility matrix before new behavior.",
	},
	".docs/standing_rules/execution_admission_and_custody.md": {
		"This pointer changes no ES Workstream C priority, current admission/Nomad lifecycle authority, caller SPIFFE allowlist, or workload JWT endpoint.",
		"Caller, profile and platform environment precedence, policy-fetched payload reuse and the implicit default profile remain in force.",
		"**Supported-local proof wrapper, retired:** script 73, which ran the supported-local proof on the Mac VM and collected its evidence, is gone with the Control Plane runtime profile it proved, and so are its evidence, lineage and result-handoff rules (Reviews 09 to 13 and 17).",
		"The setup script's sourceability guard does not dispatch the canonical `bash -s -- setup` stdin invocation, and the supported-local key-placement fence fails to reject a filesystem-root owned proof scope.",
		"Review-05 selects only the entrypoint and lexical owned-scope repair: direct-file and canonical stdin setup dispatch exactly once, sourcing remains inert, and every declared proof scope must be a clean single-leading-slash non-root path before setup writes anything.",
		"Current authority handoff is unconditionally applicable for every admitted Submit; no plan-level applicability degree of freedom remains.",
		"This removes runner-created Unix-socket pathname inflation.",
		"The current continuation is a bounded test-assurance refinement only: it may align the explicit Linux post-freeze semantic-call ledger with the already documented nsfs implementation.",
		"One distinct successor generation is allowed only after closing and preserving a causally demonstrated defect confined to the authorized test expectation or minimal validation plumbing; at most two final generations may run, unchanged failures are never retried, and no earlier pass is credited to changed bytes.",
	},
	".docs/standing_rules/workstream_decisions.md": {
		"It adds tests for AGS publication output, ARS runtime-facing discovery, ES admission hot-path consumption, payload/artifact/package identity separation, and CP proof/example non-authority.",
		"It pins `POST /v1/executions:submit` as the ES-owned async execution handoff through Nomad, keeps the submit receipt bounded and free of Control Plane attempt/review/checkpoint/finalization, intervention, approval, hold/resume/reject, Temporal, or workflow grammar, preserves `authority_handoff` as non-secret handoff evidence only, keeps `lifecycle_projection.source=nomad` with an opaque same-run read-coordination `revision`, preserves status/logs/result/cancel compatibility, and prevents generated evidence, reports, logs, support bundles, retained bundles, proof artifacts, and maintenance summaries from becoming authority.",
		"The `execution_substrate.runtime_profile` annotation remains preserved unless an explicit migration/versioning plan exists.",
		"The `execution_substrate.runtime_profile` annotation remains preserved unless an explicit migration/versioning plan exists.",
		"`invocation.annotations[\"execution_substrate.runtime_profile\"]`, the current `/execution/...` conventions, the current `authority_handoff` vocabulary, the current `outcome_evidence` vocabulary, and retained `application/gzip` result bundles keyed by `run_id` remain explicit compatibility edges rather than settled architecture.",
		"use the repo-owned `scripts/72_supported_local_setup.sh` helper for the current supported local proof path instead of the earlier out-of-repo `/tmp` harnesses",
	},
	".docs/system_overview/architecture.md": {
		"Client compatibility is important and must remain explicit, but a consumer's documents, probes, examples, or proof-harness expectations do not define ES admission, lifecycle, runtime-profile, runtime-identity, result-retention, or readiness semantics.",
		"`GET /v1/executions:contract` is active today as a narrow producer compatibility declaration for the current governed-execution path.",
	},
	".docs/system_overview/boundaries.md": {
		"Current authority handoff is unconditional; the semantic plan's one flag says that a run has no identity.",
		"Its documents, examples, probes, or proof-harness expectations must be treated as consumer compatibility inputs unless `PLANS.md` explicitly promotes a rule into ES-owned semantics.",
		"It preserves ES-owned async submit through Nomad, bounded submit receipts without Control Plane run-control grammar, non-secret `authority_handoff` evidence, and status/logs/result/cancel compatibility.",
		"The `execution_substrate.runtime_profile` annotation remains preserved unless an explicit migration/versioning plan exists.",
		"The `execution_substrate.runtime_profile` annotation remains preserved unless an explicit migration/versioning plan exists.",
		"The `execution_substrate.runtime_profile` annotation remains preserved unless an explicit migration/versioning plan exists.",
		"ES exposes `GET /v1/executions:contract` so allowed consumers can verify the current producer contract and mandatory outcome-evidence carriers before submitting a high-value run, without treating the declaration as readiness, run authority, credential truth, or scheduler API.",
		"`/v1/executions:contract` exists as a bounded producer compatibility declaration for the current governed-execution path.",
	},
	".docs/system_overview/configuration.md": {
		"no repo-owned config adds a caller other than the operator; prefer a narrow allowlist such as `[\"operator/local\", \"service/release-bot\"]` over a broad `service/` prefix",
		"no repo-owned config adds a caller other than the operator; prefer a narrow allowlist such as `[\"operator/local\", \"service/release-bot\"]` over a broad `service/` prefix",
		"Prefixes such as `service/release-bot` and `operator/local` are accepted; `service`, `operator`, `/`, `.`, `..`, `service//release-bot`, `service/./release-bot`, and `service/../release-bot` are rejected.",
		"`service/release-bot` authorizes `service/release-bot` and `service/release-bot/provider`, but not `service/release-bot-evil`.",
		"supported-local setup requires the two stable non-secret identifiers and the key-file reference through trusted operator inputs `SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_STORE_ID`, `SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_KEY_ID`, and `SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_KEY_FILE`, which name a key on the host that runs ES",
		"the key reference must be lexically outside the setup proof workspace; this lexical check does not prove physical alias isolation or safety against a same-UID process",
		"the supported-local proof workspace path must be a clean, single-leading-slash absolute non-root spelling; root, equality, and either ancestor/descendant overlap with the key reference fail closed before setup writes anything, while distinct sibling components remain distinct",
		"the setup script dispatches a requested action once when run as a file or through a `bash -s -- setup` stdin transport with explicit `EXECUTION_SUBSTRATE_REPO_ROOT`; sourcing it exposes production functions without dispatching setup",
		"`execution.runtime_profiles.control_plane_normal_shell`, which configured the retired `control-plane-normal-shell/v1` profile, is no longer a key ES knows:",
		"ES refuses to start with an `es.json` that still has it.",
		"`sudo scripts/remote_alpha_upgrade_es.sh drop-retired-settings` takes it out of a Remote Alpha box's `es.json`, with the workload grants for that profile, and adds nothing.",
		"for fresh Linux workload-zone VMs, `scripts/70_linux_setup.sh` now installs Docker, Vault, Go, the pinned Nomad release and the weekly update window ([Host Updates](remote_supported_host_alpha.md#host-updates)), writes the current single-node `/etc/nomad.d/nomad.hcl` with bind mounts enabled and Nomad Docker image cleanup disabled, and then tries to qualify the root-managed `nomad.service` baseline",
		"submit-ready: prepare-ready plus ES submit config present (including a `nomad.token_file` that is a regular 0400/0600 file), Nomad presenting the pinned certificate over TLS 1.3 with at least 14 days of validity left, Docker available, the image of an enabled `agent/v1` profile present and protected from Nomad's image cleanup, Nomad leader present, Nomad enforcing ACLs with no anonymous policy (read with the observer token named by `NOMAD_TOKEN_FILE`), and exactly one ready Nomad client node that exposes positive `cpu.totalcompute`, a healthy Docker driver and a host-mode network",
		"Nomad Docker image garbage collection disabled in that block through `gc { image = false }`, so Nomad does not remove a local image after a stopped allocation (the supported config no longer writes the older `client.options` keys `docker.cleanup.image` and `docker.volumes.enabled`; readiness checks this setting only while `agent/v1` is enabled, in the plugin block, which Nomad 2.1 reports as an object and Nomad 2.0 as a list holding one object; both are accepted)",
		"`scripts/72_supported_local_setup.sh setup` is the guest-side repo-owned proof-environment helper; it writes the current Dockerfile/TLS/config assets, installs the `es-runtime-support` binary path used by ES submit config, writes `env.sh`, and replaces the earlier out-of-repo `/tmp` harnesses",
		"`.out/Dockerfile` remains the tracked control-plane image projection, and kept integration harness workspaces such as `es-submit-*` are created under `.out/`",
		"`scripts/72_supported_local_setup.sh`, the proof wrapper that has since been removed, and the existing bring-up and execute-loop helpers.",
	},
	".docs/system_overview/contracts.md": {
		"The `execution_substrate.runtime_profile` annotation remains preserved unless an explicit migration/versioning plan exists.",
		"The `execution_substrate.runtime_profile` annotation remains preserved unless an explicit migration/versioning plan exists.",
		"The `execution_substrate.runtime_profile` annotation remains preserved unless an explicit migration/versioning plan exists.",
		"current client compatibility for AGS publish plus ES prepare, submit, status, logs, result, and cancel",
		"no repo-owned config adds a caller other than the operator; a second caller gets a narrow prefix with at least two segments, such as `service/release-bot`, and a broad `service/` allowlist is not required",
		"the governed sequencing for a caller is producer contract compatibility check, AGS publish, ES `:prepare`, ES `:submit`, and then status/logs/result/cancel only for submitted runs",
		"omitted or empty: the default, `static-script/default`",
		"any other value: refused as `unsupported_runtime_profile`",
		"Successful submit returns the bounded `authority_handoff` read fact: the selected runtime profile, and that the run has no workload identity (section 10).",
		"The producer contract declaration lets clients verify before submission that this ES instance declares `governed-execution-producer/v1`, whether submit is enabled, and that status/cancel JSON plus successful logs/result responses require the current outcome-evidence carriers.",
		"The current producer declaration names absent submit configuration with the disabled reason `submit_not_configured`.",
		"`GET /v1/executions:contract` is a current compatibility-gate declaration for consumers; it is not a broad capability registry or replacement for readiness checks.",
	},
	".docs/system_overview/hybrid_integration_architecture_adr.md": {
		"| CP | Retired. It held MVP/demo workflow, progression, review, checkpoint, cancellation decision, intervention, and finalization authority. | Not ES admission/runtime owner; not Coordinator coding-work state owner; not target autonomous-development architecture owner; not receipt provisioner by inference. |",
		"| CP | Retired. Its ES adapter, remote profile diagnostics, intervention/action authority, and long-running operator contract remain in its own repository. | None. It was MVP/demo run-control, workflow review, intervention, cancellation decision, checkpoint, and operator-facing orchestration. | None; not target autonomous-development architecture. | Not ES admission/runtime owner, not IM profile owner, not Coordinator state owner, not TLS renewal executor. | Guarded action-intent handoff, profile diagnostics inputs, review/finalization recovery, and eventual migration/retirement treatment. |",
		"| CP ES adapter/remote profile diagnostics | retired; in the Control Plane repository only | None: ES keeps nothing for it. |",
		"CP is retired, and is absent from the target autonomous-development architecture;",
		"ES Workstream A/B/C planning boundaries, no parallel ES scheduler/lifecycle store, Bridge dry-run/no-mutation, Maintenance versus coding-lease separation, and all no-secret/raw-material rules remain intact;",
	},
	".docs/system_overview/remote_supported_host_alpha.md": {
		"The tests (`scripts/remote_alpha_upgrade_es_test.go`, `scripts/remote_alpha_upgrade_es_host_test.go`, `scripts/remote_alpha_upgrade_es_drop_retired_settings_test.go`, `scripts/remote_alpha_upgrade_es_rollback_report_test.go`, `scripts/remote_alpha_upgrade_es_restore_outcome_test.go`, `scripts/remote_alpha_upgrade_es_signal_start_test.go` and `scripts/remote_alpha_upgrade_es_config_check_test.go`) run `check`,",
		"Current ES refuses an `es.json` that still has a setting of something ES no longer has. A box that an earlier upgrade moved to HTTPS still has two kinds: - the retired runtime profile: the block `execution.runtime_profiles.control_plane_normal_shell`, and a workload grant for the profile where someone wrote one; - the shared workload identity: `runtime_config`, `workload_vault_auth`, `execution.spire_workload_api_socket_path` and, where someone set it, `execution.runtime_identity_tmpfs_size`.",
		"So `drop-retired-settings` has to run before the ES binary deployment brings a current ES; the deployment's config check stops it otherwise.",
		"An ES that still gives runs that identity does not start on the result, so do not restart ES between this command and the deployment.",
		"Copying the folder that `state.dir` names takes a restart (step 3 of the ES binary deployment), so make that copy before this command.",
		"To go back to such an ES, put the settings of that identity back first (`put-back-identity-settings --backup-dir <dir>`), then the old binaries.",
		"`drop-retired-settings` takes out that block, also when it is disabled, every grant whose `runtime_profile` is `control-plane-normal-shell/v1`, and those settings of the shared identity.",
		"It leaves the config of any other profile alone, and takes out the key `execution.runtime_profiles` when no other profile is in it.", "| the box build's 49 key paths, of which the eight of the retired settings may be gone, and the four that ES PR #54's upgrade added",
		"It adds nothing: the box's ES already enforces grants, so a grant that is not in the file is a network that the caller does not have.",
		"It keeps every other key, value and grant, the key order, and the file's owner, group and mode.",
		"It does not take the caller `service/control-plane` out of an allowlist, nor a grant that names that caller for another profile: the owner does both by hand.",
		"It holds the user identity helper's lock from its first read to its last write, copies `es.json` into a new folder `/var/backups/execution-substrate-es-upgrade/<UTC time>-drop-retired-settings` (root, 0700), replaces `es.json` in one rename, and prints what it took out and the folder.",
		"When there is nothing to take out it writes nothing and prints no folder.",
		"It refuses an `es.json` that is a link, that is not JSON, that has a key twice in one object, or that has a key of anything but lower-case ASCII letters, digits and `_` at the top level or in `tls`, `security` or `authorization`.",
		"It restarts nothing.",
		"`restore` and `rollback` refuse that backup by its manifest, so also when its folder was copied or has another name: the older `es.json` in it may lack a limit that the owner has set since, or allow what the owner has taken away since, so it does not go back whole.",
		"`put-back-identity-settings --backup-dir <that folder>` puts the settings of the shared identity that the older file has into `es.json`, and nothing else of that file: not the retired runtime profile, nor a grant for it.",
		"Whatever `es.json` has now stays as it is, also a setting of that identity that is there already.",
		"Current ES refuses the result.",
		"The command refuses a backup without any of these settings, and an `es.json` that `drop-retired-settings` refuses.",
		"It keeps the file's owner, group and mode, and it restarts nothing.",
		"It makes no backup: `drop-retired-settings` takes the settings out again.",
		"Going back to that older ES gives more than the current ES does:",
		"- Every run on `static-script/default` has the shared identity again, whoever submits it.",
		"One whose network reaches the workload-zone Vault can log in there and read whatever any other such run can.",
		"- An ES from before the run submitter rule (`.docs/execution_lifecycle/contracts.md` section 4) answers every run to every allowed caller, so each of them can see and stop the others' runs.",
		"- It lacks every other limit that a later ES added.",
		"For example, an ES that does not ask EGS at each request reads the revoked artifacts only when it starts, so a later revocation takes effect only once ES restarts too.",
		"So take every caller who may not have that out of `es.json` first.",
		"Whoever was let in since always goes out.",
		"The command refuses while `es.json` has an allowlist entry, a workload grant or an egress lane that the older file does not have exactly so, and names up to five of them.",
		"One that was only made narrower counts too.",
		"The command sees only `es.json`.",
		"A caller that got its certificate since, under an entry that both files have, does not show there: take that entry out too.",
		"Take a user name out with the user identity helper's `revoke`, and the rest by hand.",
		"Where one of them has to stay, keep the current ES.",
		"To keep the current ES after this command, run `drop-retired-settings` again.",
		"An older ES refuses a setting that it does not know, and does not start.",
		"Do not take only that setting out of `es.json`: it can be a limit, and the older ES would then run without it.",
		"Take out with it whatever it limits, such as a caller, a grant or a client CA, and put nothing in its place.",
		"Apart from the shared identity, the changed file may allow nobody more than the current one does; where that is not possible, keep the current ES.",
		"One case is an ES from before `security.namespace_issuers`: without that setting it accepts a certificate for the operator that the user CA signed.",
		"For such an ES, first revoke every user name and run `revoke --remove-ca` (\"ES upgrade rollback interaction\" above), and only then `put-back-identity-settings`.",
		"`revoke --remove-ca` takes the user CA out of ES's client CA file, and then its binding out of `es.json`.",
		"`migrate-config`, the step of `apply` that writes the grants, changes nothing in an `es.json` that already reaches Nomad over HTTPS: it refuses one that still has a retired setting or has no workload grants.",
		"- `sudo scripts/remote_alpha_upgrade_es.sh drop-retired-settings` takes the settings of what current ES no longer has out of the installed `es.json`: those of the retired runtime profile `control-plane-normal-shell/v1` and of the shared workload identity (\"The retired settings\" below).",
		"With `--dry-run` it only prints what it would take out.",
		"- `sudo scripts/remote_alpha_upgrade_es.sh put-back-identity-settings --backup-dir <dir>` puts the settings of the shared workload identity, and nothing else, back into the installed `es.json` from a backup of `drop-retired-settings`, for an older ES that does not start without them (\"The retired settings\" below).",
		"They run `drop-retired-settings` on an `es.json` with and without grants of its own and hold the whole file to the old one without the retired settings, ES's own `config.Load` to the result, the file's owner and mode, the backup, the lock and each refusal.",
		"They run `put-back-identity-settings` on an `es.json` that the owner has changed since, and hold the whole file to the changed one with the settings of the identity.",
		"A client may consume runtime identity/Vault handoff evidence, but does not own credential acquisition, Vault tokens, SPIRE identity issuance, or ES runtime handoff boundaries.",
		"It extends Alpha 0.2 with a fixture-driven readiness report that combined Control Plane profile diagnostics, now retired with Control Plane, and Infrastructure Manager remote-doctor output; it does not change ES runtime semantics.",
		"The direct client-to-AGS/ES HTTPS+mTLS boundary is a bounded alpha acceptance posture.",
		"The current `execution_substrate.runtime_profile` annotation, producer contract version, outcome evidence, lifecycle projection, retained-result behavior, and authority handoff remain unchanged.",
		"The `execution_substrate.runtime_profile` annotation remains preserved unless an explicit migration/versioning plan exists.",
		"AGS and ES server certificates include DNS or IP SANs matching the hosts clients connect to.",
		"The producer contract remains `execution-substrate.producer-contract/v1` with `governed-execution-producer/v1` and the enabled `static-script/default` runtime profile.",
		"The remote profile and its clients must not depend on:",
		"A client uses the documented AGS/ES HTTPS APIs, producer declaration, outcome evidence, lifecycle projection, retained opaque result bundle, and bounded authority handoff facts.",
		"No consumer may treat runtime internals as orchestration, review, checkpoint, finalization, intervention, or run-control authority.",
		"It does not prove Vault readiness, runtime-profile readiness, ES submit readiness, producer-contract compatibility, retained-result readiness, or live run compatibility for a client.",
		"It fails unless the test names the script with its reason: the supported-local setup script (`scripts/72_supported_local_setup.sh`), which builds for the developer's own local Docker setup, and `scripts/generate_control_plane_dockerfile.sh`, whose `go build` lines run inside the image build.",
		"This slice does not prove ES service health, runtime-profile readiness, submit readiness, producer-contract compatibility, retained-result readiness, or live run compatibility for a client.",
		"The direct helper is evidence only: it does not install ES, AGS, ARS, or EGS, call ES `:prepare` or `:submit`, change ES public contracts, bootstrap workload auth, or make ES a Vault token broker.",
		"`apply`, `rollback`, `restore`, `drop-retired-settings` and `put-back-identity-settings` hold the helper's lock (`/run/execution-substrate-remote-alpha-user-identity.lock`) from their first read of these files to their last write, so no `allow` or `revoke` lands in between; while a run of the helper holds it, they refuse and change nothing, and they refuse a lock file the helper refuses (one that is not a regular file root owns, or that gives its group or other accounts any access).",
		"| `/etc/execution-substrate/es.json` | the box build's 49 key paths, of which the eight of the retired settings may be gone, and the four that ES PR #54's upgrade added (`nomad.token_file` `/etc/execution-substrate/nomad-acl/es-token`, `execution.retained_result_auth` `{store_id: remote-alpha, key_id: k1, key_file: /etc/execution-substrate/retained-result-auth/es.key}`), with `nomad.base_url` `http://127.0.0.1:4646` | the same without the eight of the retired settings and with today's workload grants, with `nomad.base_url` `https://127.0.0.1:4646` and `nomad.server_name` `server.global.nomad`, `nomad.root_ca_file` `/etc/nomad.d/tls/ca.pem` and `nomad.server_spki_sha256` the SHA-256 of the public key of the certificate on disk |",
		"6. writes `es.json` with `nomad.base_url` `https://127.0.0.1:4646` and `nomad.server_name`, `nomad.root_ca_file` and `nomad.server_spki_sha256` added after it, today's workload grants (`.docs/system_overview/configuration.md`, `admission_policy`) added and the retired settings taken out, and nothing else changed, after the new ES's `config.Load` accepts it; requires the retained-result key and ES's token file to be ES's own; then installs `es` and `es-runtime-support` (`root:root 0755`).",
		"`apply`, `rollback`, `restore`, `drop-retired-settings` and `put-back-identity-settings` hold the helper's lock throughout (\"ES upgrade rollback interaction\" in the user identity section).",
		"### The retired settings Current ES refuses an `es.json` that still has a setting of something ES no longer has.",
	},
	".docs/system_overview/runtime_identity_handoff.md": {
		"how any replacement preserves ES public execution DTOs, `GET /v1/executions:contract`, `POST /v1/executions:prepare`, and M6 support-bundle input shapes",
		"No current profile needs one.",
		"The field names that are left are a temporary compatibility edge for clients (`.docs/execution_lifecycle/es_execution_admission_model.md`, section 4C), so they change only with a documented replacement handoff vocabulary and an explicit compatibility and versioning plan.",
	},
	".docs/system_overview/shared_kernel.md": {
		"The current runtime-profile compatibility key is `execution_substrate.runtime_profile`.",
		"It remains outside the shared kernel and retains only temporary compatibility status.",
		"| Current governed execution client path | Preserve the governed execution path that clients use while Workstream C remains open. | AGS publish plus ES `:prepare`, `:submit`, `status`, `logs`, `result`, and `cancel` over HTTPS+mTLS only. | Remove or change only with an explicit compatibility, drain, migration, or versioning plan that documents the replacement consumer path first. |",
		"| `invocation.annotations[\"execution_substrate.runtime_profile\"]` | Preserve runtime-profile selection by annotation without widening it into the shared kernel. | Annotation-selected ES runtime-profile choice only. | Remove or change only after an ES-owned replacement runtime-profile/package-selection contract and a coordinated compatibility/versioning plan are documented. |",
		"Do not change runtime-profile selection in Workstream A.",
	},
	".docs/system_overview/supported_linux_host_qualification.md": {
		"`allow_privileged = false`, `allow_caps` limited to `chown`, `dac_override`, `fowner`, `kill`, `setgid`, `setuid`, `setpcap` (what ES's runtime helper uses), `volumes { enabled = true }` for ES's bind mounts, and `gc { image = false }` so local images survive completed allocations",
		"the supported-local single-node Nomad baseline disables Nomad Docker image cleanup so that local images last; external Docker image pruning remains outside the support claim",
		"The proof script that drove that VM is gone.",
		"That order keeps host qualification and smoke execution separate.",
	},
	".examples/config/README.md": {
		"A client may receive and render ES admission outcomes, but it does not define, configure, or supply ES admission-policy inputs.",
		"Use `es.json`, the operator-only default, for successful, non-denying paths.",
	},
	".runbooks/system/Governed Execution ES Remote Alpha User Identity.md": {
		"`TestUserIdentityFlowThroughRealESAndAGSHandlers` runs steps 3 to 7 and step 9 with `--remove-ca`, and after `install`, `allow`, `revoke` and `--remove-ca` calls the real ES and AGS handlers, loaded from the configs as the helper left them; it also signs certificates for `operator/local` and `service/release-bot` with the user CA key and requires both handlers to refuse them with `401` once `allow` has written the binding.",
	},
	".runbooks/system/Governed Execution ES Revoke An Artifact Or Signer.md": {
		"sys.exit(\"CALLER must be the caller's SPIFFE path without spiffe://execution.internal/, such as user/alice; nothing changed\")",
	},
	".runbooks/system/Governed Execution ES System Bring-Up.md": {
		"clean supported-host qualification:",
		"the first execution, the static-script example, through `scripts/60_execute_loop.sh`",
		"`submit-ready`: prepare-ready plus ES submit config present, Docker available, the image of an enabled `agent/v1` profile present and protected from Nomad's image cleanup, Nomad leader present, and exactly one ready Nomad client node with positive `cpu.totalcompute`, a healthy Docker driver and a host-mode network",
		"disables Nomad Docker image cleanup in that config so locally built images survive completed allocations",
		"Before a configured Submit setup, provide stable `SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_STORE_ID` and `SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_KEY_ID` identifiers and `SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_KEY_FILE`, a reference to an already provisioned key on the machine running ES.",
		"The file must be in an external private directory outside staging, results, and the replaceable proof workspace.",
		"Use one of the paths below: the supported-host qualification path where Nomad already runs as a pre-managed service, the full execution profile when the repo is to start Nomad itself, or the prepare-only profile.",
		"After bring-up succeeds, run the static-script example through `scripts/60_execute_loop.sh`:",
		"`scripts/60_execute_loop.sh` is the operator's one-command smoke path, which `scripts/01_bringup.sh up` also suggests after a full-profile bring-up.",
		"Control Plane and its runtime profile are retired, so the parts of this runbook that served them left: the proof wrapper `scripts/73_supported_local_proof.sh` for the Mac VM (step 4 and step 6), and the pointers to the Control Plane consumer runbook.",
	},
	"PLANS.md": {
		"`scripts/remote_alpha_upgrade_es.sh` (`build`, `check`, `apply`, `rollback`, `drop-retired-settings`, `put-back-identity-settings`).",
		"ES-owned semantics stay in ES docs.",
		"keep ES-owned contracts defined in this repo, whatever its consumers expect",
		"Preserve the public routes and the `execution_substrate.runtime_profile` annotation for governed execution unless a coordinated compatibility, drain, migration, or versioning plan is documented first.",
		"Control Plane is retired as an ES consumer.",
		"The profile `control-plane-normal-shell/v1`, which ran the Codex CLI for Control Plane, and the caller `service/control-plane` are gone, with no drain, because nothing used them.",
		"ES refuses a request or a workload grant that names the retired profile, and an `es.json` that still has its block `execution.runtime_profiles.control_plane_normal_shell`; `sudo scripts/remote_alpha_upgrade_es.sh drop-retired-settings` takes both out of a Remote Alpha box's `es.json` and adds nothing.",
		"The caller path `service/control-plane` means nothing special to ES, so an allowlist that still lists it still admits it: take it out of a host's `es.json` and `ags.json`.",
		"The profile for agents, `agent/v1`, is a new profile and took nothing over from it.",
		"`scripts/72_supported_local_setup.sh` prepares the supported-local proof environment.",
		"No host is qualified for this path now; CI runs the setup against a real Nomad.",
		"The supported single-node Nomad baseline disables Nomad Docker image garbage collection through the explicit Docker plugin block's `gc { image = false }` (formerly `client.options[\"docker.cleanup.image\"]=\"false\"`; the same plugin block now also refuses privileged containers and limits capabilities, and the client enables only the Docker driver), so local images outlive the runs that use them.",
		"preserving the public routes of the governed execution path unless an explicit compatibility, drain, migration, or versioning plan is documented",
		"ES may expose a bounded `authority_handoff` read surface on submission/status responses for non-secret runtime authority facts ES actually selected and handed off for a run: its effective runtime profile, and that it has no workload identity.",
		"current client compatibility for AGS publish plus ES prepare, submit, status, logs, result, and cancel over HTTPS+mTLS",
		"supported-local image durability: the Nomad Docker plugin setting `gc.image = false`",
		"It is derived from ES-selected submit-time handoff facts and the submitted runtime spec, and it exposes only non-secret runtime authority facts: the selected runtime profile, and that the run has no workload identity.",
		"`invocation.annotations[\"execution_substrate.runtime_profile\"]` selects a runtime profile.",
		"An omitted or empty annotation means `static-script/default`; ES refuses a name it does not know.",
		"Consumer compatibility can rely on the accepted API path, but consumer-specific convenience expectations are not mistaken for AGS/ARS/ES core semantics.",
		"Keep the public routes compatible without letting a consumer's orchestration, review, checkpoint, or finalization assumptions become ES-owned semantics.",
		"The public routes and the `execution_substrate.runtime_profile` annotation remain compatible unless an explicit migration/versioning note says otherwise.",
	},
	"README.md": {
		"Live agent proof is an open gap (G-06 in the [claim ledger](.docs/commercialization/claim-ledger.md)).",
	},
	".docs/system_overview/capability_probing.md": {
		"They may declare static compatibility facts owned by the producer, such as the current governed-execution producer contract, the names of ES's runtime profiles, and mandatory response-evidence carriers.",
	},
}

func TestDocsKeepTheRetirementSentences(t *testing.T) {
	assertKeepsSentences(t, retirementSentences)
}

// assertKeepsSentences fails for each listed sentence or table row that its
// document has less often than the list does.
func assertKeepsSentences(t *testing.T, kept map[string][]string) {
	t.Helper()
	for path, sentences := range kept {
		document := compactText(mustRead(t, path))
		want := map[string]int{}
		for _, sentence := range sentences {
			want[sentence]++
		}
		for sentence, count := range want {
			if got := strings.Count(document, sentence); got < count {
				t.Errorf("%s has %d times, want %d: %q", path, got, count, sentence)
			}
		}
	}
}

// retiredNames finds the retired runtime profile, by its name or its config
// key, the caller service/control-plane, the script that proved them and the
// runbook for that caller. The key execution.runtime_profiles is not here: the
// agent profile uses it.
var retiredNames = regexp.MustCompile(`(?i)control[-_]plane[-_]normal[-_]shell|service/control-plane|73_supported_local_proof|cp_consumer_runbook`)

// retiredNameMentions are the only places outside tests that may use those
// names, by file, each with enough of its text to show that it calls the
// thing retired, records history or takes it out of a host.
var retiredNameMentions = map[string][]string{
	".docs/execution_lifecycle/contracts.md": {
		"| any other non-empty value, the retired `control-plane-normal-shell/v1` included | `Rejected/unsupported` |",
	},
	".docs/execution_lifecycle/implementation.md": {
		"refuse every other value, the retired `control-plane-normal-shell/v1` included.",
	},
	".docs/system_overview/configuration.md": {
		"`execution.runtime_profiles.control_plane_normal_shell`, which configured the retired `control-plane-normal-shell/v1` profile, is no longer a key ES knows:",
	},
	".docs/system_overview/contracts.md": {
		"The bounded `control-plane-normal-shell/v1` profile is retired, and ES refuses a request that names it.",
	},
	".docs/system_overview/remote_alpha_external_tls_one_time_incident_contract.md": {
		"\"control_plane_uri\": \"spiffe://execution.internal/service/control-plane\",",
	},
	".docs/system_overview/remote_supported_host_alpha.md": {
		"those of the retired runtime profile `control-plane-normal-shell/v1` and of the shared workload identity",
		"- the retired runtime profile: the block `execution.runtime_profiles.control_plane_normal_shell`,",
		"takes out that block, also when it is disabled, every grant whose `runtime_profile` is `control-plane-normal-shell/v1`,",
		"It does not take the caller `service/control-plane` out of an allowlist,",
	},
	".runbooks/system/Governed Execution ES System Bring-Up.md": {
		"so the parts of this runbook that served them left: the proof wrapper `scripts/73_supported_local_proof.sh`",
	},
	"PLANS.md": {
		"ES refuses a request or a workload grant that names the retired profile, and an `es.json` that still has its block `execution.runtime_profiles.control_plane_normal_shell`;",
		"The profile `control-plane-normal-shell/v1`, which ran the Codex CLI for Control Plane, and the caller `service/control-plane` are gone,",
		"The caller path `service/control-plane` means nothing special to ES, so an allowlist that still lists it still admits it: take it out",
	},
	"scripts/internal/remote_alpha_upgrade_es.py": {
		"RETIRED_RUNTIME_PROFILE = \"control-plane-normal-shell/v1\"",
		"and \"control_plane_normal_shell\" in profiles:",
		"if name != \"control_plane_normal_shell\"}",
		"changes.append(\"execution.runtime_profiles.control_plane_normal_shell (removed)\")",
	},
}

// TestOnlyListedFilesNameTheRetiredProfileAndCaller fails when a file uses a
// retired name in a place that is not listed, so that no text or script
// offers the profile, the caller or the script as something ES still has.
func TestOnlyListedFilesNameTheRetiredProfileAndCaller(t *testing.T) {
	files, _ := repositoryFiles(t)
	seen := map[string]bool{}
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") || strings.Contains(path, "/testdata/") {
			continue
		}
		text := compactText(mustRead(t, path))
		for _, mention := range retiredNameMentions[path] {
			if got := strings.Count(text, mention); got != 1 || !retiredNames.MatchString(mention) {
				t.Errorf("%s has %d times, want once, and with a retired name in it: %q", path, got, mention)
			}
			text = strings.Replace(text, mention, "", 1)
		}
		seen[path] = true
		if at := retiredNames.FindStringIndex(text); at != nil {
			t.Errorf("%s names %q, which is retired, in a place that is not listed: ...%s...; say that it is retired or take it out, and list it in retiredNameMentions",
				path, text[at[0]:at[1]], text[max(0, at[0]-80):min(len(text), at[1]+80)])
		}
	}
	for path := range retiredNameMentions {
		if !seen[path] {
			t.Errorf("%s is listed in retiredNameMentions but is not a file of the repository", path)
		}
	}
}
