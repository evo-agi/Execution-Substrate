package executionsubstrate_test

import "testing"

// The agent runtime profile was written down before its code, in contracts.md
// and the pages that point to it. These tests pin its text, so that a weaker
// promise to the owner or the caller is a visible change to the contract. The
// code behind each promise has its own tests: es/config, es/admission,
// es/runtimehelper, and a run on a real Nomad and Docker in es/app.
func TestAgentRuntimeProfileContractIsDocumented(t *testing.T) {
	contracts := mustRead(t, ".docs/execution_lifecycle/contracts.md")
	assertContainsAll(t, "agent runtime profile", compactDocSection(t, contracts, "### Agent runtime profile", "### Tranche A resource and filesystem custody contract"),
		"`agent/v1` runs one agent, a program its owner does not fully trust, on a machine the owner controls. It is an overlay on the current `static-script` package path: the artifact, the supervisor, the staging tree, the workload user `10000:10000` and `/execution/run/result` are those of every run. What differs is the container and what the run is given. The other two profiles keep the Nomad job they had before this profile existed, byte for byte.",
		"Selection. A request selects the profile with the runtime-profile annotation. ES refuses it with `400 unsupported_runtime_profile` when `execution.runtime_profiles.agent.enabled` is not true or the artifact is not `static-script`. Until WI-4 an artifact whose signed evidence has `network_access=true` is refused with `403 network_access_not_granted` (section 5B), so an agent run has Docker network mode `none`.",
		"Image. ES runs the image `execution.runtime_profiles.agent.image` names and no other. It must be written `<name>@sha256:<64 lowercase hex digits>`, without a tag. ES startup refuses any other form, because a tag names whatever was last pushed under it. The digest fixes the image's content; it says nothing about who built it.",
		"Owner limits. The owner sets four maxima in ES configuration, all required when the profile is enabled:",
		"| Configuration key | What it bounds | Request field | A request that leaves the field out gets |",
		"| `max_timeout_seconds` | time from workload start until the supervisor stops it, 1 to 86,400 seconds | `timeout_seconds` (`0` counts as left out) | the maximum |",
		"| `max_cpu` | CPU in Nomad's MHz, a hard limit, 100 to 2,147,483,647 | `resources.cpu` | the maximum, when it leaves out `resources` |",
		"| `max_memory_mb` | memory in MiB without swap, 64 to 2,147,483,647 | `resources.memory_mb` | the maximum, when it leaves out `resources` |",
		"| `max_processes` | processes and threads in the container at one time, 32 to 32,768 | none | the maximum |",
		"- A request above a maximum is refused with `403 resource_limit_exceeded`, on `:prepare` and `:submit` alike, and a message that names the field and the maximum. ES never lowers a value the caller asked for: a run under other limits than the caller asked for could look like a result it is not.",
		"- A request that gives `resources` gives both of its fields, as on every profile (section 5).",
		"- `resources.cpu` below 100 is refused with `400 invalid_request`: Docker refuses a container whose hard CPU limit is less than 1 percent of one CPU.",
		"- A run on this profile therefore always has a time limit.",
		"Container. ES submits the run with:",
		"- a read-only root file system. Writable are only the run's own folder `/execution/run`, a memory-backed `/tmp` of half the memory limit on which programs cannot be started and whose content counts toward the memory limit, and what Docker itself provides, such as `/dev/shm`, plus a volume for each `VOLUME` the image declares;",
		"- the supervisor as the container's entrypoint, in place of the image's, and the image's health check switched off, so no program of the image runs before the supervisor has dropped to `10000:10000`;",
		"- an init process, so that finished background processes do not count toward the process limit;",
		"- every Linux capability dropped except the seven the supervisor needs to prepare the run's folders, start the workload as `10000:10000` and stop it (`chown`, `dac_override`, `fowner`, `kill`, `setgid`, `setpcap`, `setuid`), and `no-new-privileges`. The workload itself has no capability, as on every profile;",
		"- the hard CPU limit, the memory limit and the process limit;",
		"- Docker's own log at most 2 files of 256 MiB, and Nomad's at most 10 files of 10 MB for each of stdout and stderr. Docker's are that large because Docker drops its older file whether or not Nomad has copied it (section 8). They can take 512 MiB of the host's disk until the container is removed;",
		"- a Nomad limit on the run's whole time of its `timeout_seconds` plus 600 seconds, after which Nomad stops the run even when the supervisor has not. Nomad counts from the time it creates the allocation, so pulling the image and staging count toward the 600 seconds. Nomad stops the run as on a cancel (section 9). Unless the supervisor had recorded by then how the run ended (section 12A), status reports exit code `143`, or `137` when Nomad had to kill the container;",
		"- a Nomad kill timeout of 30 seconds, so that a run that is told to stop has time to finish its result and the supervisor has time to hand it back (section 9);",
		"- `SIGTERM` as the signal with which Nomad stops the run, whatever signal the image names (section 9);",
		"- a constraint to Nomad 2.1.1 or later. An older Nomad could ignore a field it does not know, such as that limit; under the constraint it never starts the run.",
		"What the run is not given. A run on this profile has no workload identity:",
		"- its environment, its Nomad job, its mounts and its staging tree hold no `EXEC_WORKLOAD_IDENTITY_ENDPOINT`, no `VAULT_ADDR`, `VAULT_CACERT` or `SSL_CERT_FILE`, none of the `EXEC_WORKLOAD_VAULT_*` and `EXEC_CODEX_*` values, no runtime-identity tmpfs, no SPIRE socket or its folder, no workload-zone Vault CA and no digest of the workload-zone Vault config;",
		"- the supervisor starts no identity helper. ES tells it so with the argument `--no-identity`, never by leaving a variable out, and with that argument the supervisor refuses to start a workload when an identity, workload-zone Vault or Codex credential variable is present, for example from the image;",
		"- before it starts the workload, the supervisor closes the folders Nomad mounts into every container, `/alloc`, `/local` and `/secrets`, to every user but root and their owner, the user Nomad runs as. Nomad's own API socket is in `/secrets` and is open to every user of the container otherwise. If the supervisor cannot close one, or one belongs to the workload user, the run fails before the workload starts.",
		"Nomad adds variables of its own to the environment, named `NOMAD_*`. They name the run, its limits and its job's metadata, which includes the run submitter, and hold no credential.",
		"Home and temporary folders. `HOME` is `/execution/run/home` and `TMPDIR` is `/execution/run/tmp`. The supervisor creates both, empty, for `10000:10000` only. They are on the run's staging disk, so programs built there can be started. After the workload ends, the supervisor takes both folders back to the platform state owner, closed to everyone else; what is in them is neither read, normalized nor retained as a result, and stays in the staging tree like everything else there.",
		"Time to finish. At its time limit, and when it is told to stop, a run on this profile gets `SIGTERM` and then 20 seconds to finish its result, more than on the other two profiles (section 9). The supervisor then stops it and hands back what it had written.",
		"Not covered. The profile puts no limit on the disk the run's folders use. The private keyed submit path refuses the profile: its contract covers `static-script/default` only.",
	)
	assertContainsAll(t, "agent runtime profile outside its own section", compactText(contracts),
		"| `agent/v1` | `Bounded slice rule` | Accepted only as an explicit opt-in annotation when submit is configured, `execution.runtime_profiles.agent.enabled=true` and the artifact is `static-script`. The run gets the agent container of section 6 (agent runtime profile): an image pinned by digest, a read-only root file system, the owner's caps on time, CPU, memory and processes, and no workload identity, workload-zone Vault settings or SPIRE socket. Until WI-4 it gets no network either: an artifact whose signed evidence has `network_access=true` is refused with `403 network_access_not_granted` (section 5B). | Not the default runtime model, not a sandbox for hostile code beyond the container boundary, not an identity, credential or egress decision, and not evidence that the image holds a particular agent. |",
		"| `execution.runtime_profiles.agent.*` | `Bounded slice rule` | ES deployment/admin config that enables the agent profile, names its image by digest, and sets the owner's maxima for time, CPU, memory and processes (section 6, agent runtime profile). | Not a public runtime-profile name, not request grammar, and not a capacity reservation. |",
		"`authority_handoff` may expose only the documented non-secret runtime profile, workload identity endpoint, workload-Vault metadata, runtime-config digest, and Codex credential-location labels; for an `agent/v1` run it exposes the runtime profile and the absence of an identity (section 7).",
		"`control-plane-normal-shell/v1` opts in to the bounded Control Plane normal-shell runtime profile, and `agent/v1` to the agent runtime profile (section 6).",
		"- `timeout_seconds` must be non-negative and at most 2,147,483,647, on every runtime profile.",
		"Each is at most 2,147,483,647, on every runtime profile.",
		"- On `agent/v1`, `timeout_seconds` and `resources` are also held to the owner's maxima, and a value left out means the maximum (section 6, agent runtime profile). The other two profiles have no owner maxima: `timeout_seconds` of zero means no time limit there.",
		"| `timeout_seconds` or `resources` above the owner's maximum for the runtime profile (section 6, agent runtime profile) | `403` | `resource_limit_exceeded` |",
		"Until it lands, sections 5 and 6 describe current behavior for it: every run receives the shared workload identity, except a run on the agent runtime profile, `agent/v1`, which receives none (section 6, agent runtime profile).",
		"Until WI-3, the credential condition and the identity do not apply: such a configuration admits every run that requests no network, and every run receives the shared workload identity, except a run on `agent/v1`, which receives none.",
		"- ES startup also refuses rules that could never match a run, and values that differ from a matching one only in what cannot be seen: a `signer_key_id` other than `verification.provenance.key_id`, the only key ES admits artifact evidence from; a `runtime_profile` other than `static-script/default`, `control-plane-normal-shell/v1` and `agent/v1`; an `artifact_type` or `signer_key_id` longer than 256 bytes, not valid UTF-8, or with control, format or other unprintable characters; a lane without `reaches_workload_vault`; and two lanes with the same name.",
		"The grant policies match only the profile names ES supports.",
		"- `invocation.annotations[\"execution_substrate.runtime_profile\"]=\"agent/v1\"` selects the agent runtime profile, whose requirements, limits and container are in \"Agent runtime profile\" below.",
		"Tranche B2 now completes fixed public operational messages, prepared-admission ordinary redaction, bounded result-retention logs, selected structured Nomad response bounds, an explicit unbounded job-summary compatibility policy, a second source-distinct control-plane-profile golden, and dedicated finite assurance.",
		"No universal provider-response limit is selected; the logs limit is in section 8.",
		"| `timeout_seconds` or `resources` above the owner's maximum for the runtime profile | `403` | `resource_limit_exceeded` |",
		"| Allocation or logs not ready, logs gone after the run ended, or the stdout record not readable | `409` | `logs_unavailable` |",
		"| Successful logs | `logs` | `200` | `text/plain` | stdout only; `Execution-Substrate-Logs-Complete` says whether it is complete |",
		"| `timeout_seconds` or `resources` above the owner's maximum for the runtime profile | `:prepare`, `:submit` | `403` | JSON | `resource_limit_exceeded` |",
		"| Logs of a run that has ended not complete, or not known to be | `logs` | `409` | JSON | `logs_incomplete` |",
		"- A run on `agent/v1` gets no runtime identity handoff at all: none of the environment, mounts, helper or trust files this section describes (section 6, agent runtime profile). The rest of this section is about every other run.",
		"- `agent/v1` is a bounded runtime-profile slice rule layered on the same path, without an identity and, until WI-4, without a network.",
	)
}

// Until WI-3 an agent run may go without a named identity only because it is
// cut off from the workload-zone Vault. The refusal at startup is what keeps
// it cut off (es/config, validateRuntimeProfileMayUseLane).
func TestAgentRuntimeProfileStartupRefusalIsDocumented(t *testing.T) {
	assertContainsAll(t, "agent profile startup refusal", compactDocSection(t, mustRead(t, ".docs/execution_lifecycle/contracts.md"), "## 5B.", "## 6."),
		"- Until WI-3, ES startup refuses every rule whose `runtime_profile` is `agent/v1` and whose `egress_lane` names a lane with `reaches_workload_vault=true`, whether or not `execution.runtime_profiles.agent.enabled` is set. An agent run may go before named workload identities only because it is cut off from the workload-zone Vault: it has no identity, no Vault settings, no SPIRE socket and no route to Vault. This refusal is what keeps the last of these true. Before WI-4 the only lane is `unrestricted`, which reaches Vault, so a rule for `agent/v1` can grant no lane at all. A rule that names `agent/v1` without an `egress_lane` is accepted and grants nothing. WI-3 replaces the refusal with the identity a rule grants, and changes this text with it.",
		"- The runtime-profile check also applies the owner's limits of `agent/v1` (section 6, agent runtime profile), so a request above one is refused with `403 resource_limit_exceeded` before any grant decision. Until WI-4 it also refuses a run on `agent/v1` whose signed `network_access` is true with `403 network_access_not_granted`, whatever the grants say. This does not depend on the startup refusal above: each of the two alone keeps an agent run off a network that reaches Vault.",
	)
}

// The logs and result limits hold for every runtime profile.
func TestOutputLimitsAreDocumented(t *testing.T) {
	assertContainsAll(t, "output limits", compactText(mustRead(t, ".docs/execution_lifecycle/contracts.md")),
		"Whether a log is complete is not part of this declaration; every successful logs response says it in the header `Execution-Substrate-Logs-Complete` (section 8).",
		"- `agent/v1` is `enabled` only when submit is configured and `execution.runtime_profiles.agent.enabled=true`",
		"- when submit configuration is present but the bounded Control Plane normal-shell profile or the agent profile is not enabled, that profile entry is disabled with `disabled_reason = \"profile_not_enabled\"`",
		"- `Execution-Substrate-Logs-Complete: true|false`",
		"- “Bounded Nomad log path” above means both the slice-bounded task/allocation selection and this limit.",
		"- ES retains a result only within these limits, on every runtime profile:",
		"| What | Limit |",
		"| the bundle's tar archive before compression, with its headers and padding | 64 MiB (67,108,864 bytes) |",
		"| files and folders together | 10,000 |",
		"| folder levels below `/execution/run/result` | 128 |",
		"ES measures the whole result before it creates anything in the results root, and holds the bundle it then writes to the same limits. Over a limit it retains nothing: it keeps no part of the result, leaves no file behind, and `result` answers `409 result_too_large`. The files stay in the run's staging tree. A result does not shrink after the run has ended, so asking again gives the same answer. A bundle that was retained before these limits existed stays readable.",
		"| The run's result is over a result limit | `409` | `result_too_large` |",
		"| Logs longer than 64 MiB | `logs` | `409` | JSON | `logs_too_large` |",
		"| Result over a result limit | `result` | `409` | JSON | `result_too_large` |",
	)
}

// What makes a log complete, and what ES does with one that is not
// (es/internal/runlog, es/admission/run_log.go, es/runtimehelper).
func TestCompleteAndIncompleteLogsAreDocumented(t *testing.T) {
	assertContainsAll(t, "complete and incomplete logs", compactDocSection(t, mustRead(t, ".docs/execution_lifecycle/contracts.md"), "## 8. Logs contract", "## 9."),
		"### Complete and incomplete logs",
		"The query parameter `allow_incomplete=true` asks for what there is of a log that ES otherwise refuses as incomplete or too large. `true` is its only value: ES refuses any other, and the parameter given twice, with `400 invalid_request`. ES refuses a query that it cannot read whole in the same way, for example one with a broken percent escape or a semicolon, because the part it cannot read may be this parameter.",
		"- Successful Logs bytes are opaque authenticated workload output of at most 64 MiB (67,108,864 bytes), on every runtime profile. They are the bytes Nomad holds, including empty bodies: ES normalizes nothing, and cuts a log at 64 MiB only for a request with `allow_incomplete=true`.",
		"The output of a run reaches ES through Docker's log and Nomad's copy of it, and both can lose parts. Docker drops its older log file when the run prints faster than Nomad copies. Nomad stops copying within milliseconds of the container's end, and keeps at most 10 files of 10 MB of a run's stdout, of which it drops the oldest. ES therefore compares each log with what the run printed. These rules hold on every runtime profile:",
		"- `Execution-Substrate-Logs-Complete: true` says that the run has ended and that nothing it printed is missing. `false` says that the run still goes on, or that parts of its log are missing or may be.",
		"- While a run goes on, ES returns what there is of its log, with `false`, or refuses it with `409 logs_too_large` once it is over 64 MiB.",
		"- Of a run that has ended, ES returns a complete log with `true`, and refuses any other: with `409 logs_too_large` when the whole log is over 64 MiB, and with `409 logs_incomplete` when parts are missing or ES cannot tell. A caller that knows nothing of incomplete logs therefore never takes one for a complete log.",
		"- With `allow_incomplete=true`, ES returns what there is instead of either refusal, at most the first 64 MiB, with `false`. A complete log comes with `true` as before.",
		"- ES asks Nomad once per request and does not repair a log. A part that is missing stays missing, so asking again changes neither refusal.",
		"How ES knows what the log of a run has to be:",
		"- The supervisor passes the run's stdout on and works out the log that Docker makes of it. When the workload has ended, it writes the stdout record, `platform/stdout-record.json`, in the run's staging folder. That folder and the file belong to the platform state owner; the workload can write to neither.",
		"- The record is one JSON object of at most 4 KiB with exactly these fields: `schema`, with `name` `execution-substrate.stdout-record` and `version` `v1`;",
		"`allocation_id`, Nomad's ID of the start the record is about; and `log`, with `bytes`, the length of the whole log, and `sha256`, its SHA-256 in lowercase hex.",
		"- A log is complete when it has that length and that SHA-256. Nothing can then be missing from it, whatever the run printed.",
		"- The whole log is not always the same as what the run printed. Docker passes output on in parts, which end at each line break and after each 16 KiB of a line, and writes each byte that is not valid UTF-8 within its part as U+FFFD, which takes three bytes. A character that two parts share is replaced too. If a version of Docker does this in another way, ES refuses the log of such output as incomplete although nothing is missing.",
		"- After it has written the record, the supervisor waits until Nomad has copied all that Docker passes on before the container ends: at most 30 seconds, at most 5 seconds in which the copy does not grow, and at most 2 seconds once Nomad has told it to stop. The run's status is `running` until then. It does not wait for the copy of a log over 64 MiB, and a copy that stays incomplete does not change the run's exit code.",
		"- Of a last line without a line break, Docker passes on what is left after its full parts only when the container ends. The supervisor cannot wait for that rest. A log in which Nomad has missed it is incomplete.",
		"- The supervisor reads the output until every workload process has ended (section 9). When one of them cannot be killed, what it prints later can be left out, and the record does not count it then.",
		"- A run has no record when its supervisor refused to start it (section 12A), could not prepare it or was told to stop before it had, when the supervisor was killed before it could write one, for example by Nomad after its wait (section 9), or when an ES from before this rule started it. ES then answers `409 logs_incomplete`. A record about another start of the run, or one whose content is not exactly as above, counts as none.",
		"- When ES cannot read the record, or its size, owner or mode is not as above, ES tries again up to four times, because the host's mounts can change at that moment. When that does not help, ES answers `409 logs_unavailable`.",
		"- The record is evidence about the log and nothing else: it holds none of the output, and ES reads no lifecycle state from it.",
		"| `allow_incomplete` given twice, or with a value other than `true`, or a query that ES cannot read whole | `400` | `invalid_request` |",
		"| Logs longer than 64 MiB, without `allow_incomplete=true` | `409` | `logs_too_large` |",
		"| Logs of a run that has ended with parts missing, or that ES cannot tell to be complete, without `allow_incomplete=true` | `409` | `logs_incomplete` |",
	)
	assertContainsAll(t, "complete and incomplete logs outside their own section", compactText(mustRead(t, ".docs/execution_lifecycle/contracts.md")),
		"| `allow_incomplete` given twice, or with a value other than `true`, or a query that ES cannot read whole | `logs`, `result` | `400` | JSON | `invalid_request` |",
	)
}

func TestHandoffOfARunWithoutAnIdentityIsDocumented(t *testing.T) {
	assertContainsAll(t, "handoff of a run without an identity", compactText(mustRead(t, ".docs/execution_lifecycle/contracts.md")),
		"For a run without an identity, today every run on `agent/v1` and no other, the plan says so in one flag, and the handoff then has the shape of section 7 for such a run; the Codex credential-location subcomponent remains genuinely optional.",
		"A run without an identity, today every run on `agent/v1` and no other, has this shape, and the fields it does not list are absent, not empty: - `authority_path`, which is `none` - `runtime_profile` - `name` - `identity_handoff` - `mode`, which is `none` - `evidence` - `source` - `runtime_profile` - `identity_handoff`",
		"ES recovers it for `status` from the submitted job when the job names a profile without an identity. When such a job also carries an identity endpoint, a workload-zone Vault value or a workload-zone Vault config digest, the two contradict each other, and ES reports no `authority_handoff` rather than choosing one.",
		"- The current `authority_path` is `workload_identity_endpoint/workload_vault`, and `none` for a run without an identity.",
		"- The current identity handoff mode is `workload_identity_endpoint`, and `none` for a run without an identity.",
	)
}

// The other pages say in their own words what the profile and the output
// limits mean for their subject.
func TestAgentRuntimeProfileIsDocumentedOnThePagesItChanges(t *testing.T) {
	for _, page := range []struct {
		path string
		text []string
	}{
		{".docs/execution_lifecycle/design.md", []string{
			"- `agent/v1` is a second explicit opt-in runtime-profile overlay on the same path, for a program its owner does not fully trust. It exists to run one agent inside limits the owner sets, cut off from the workload-zone Vault and, until WI-4, from every network (contracts.md section 6, agent runtime profile). The profile is a separate name rather than a stricter default because the existing profiles serve callers whose runs need an identity and carry no owner limits.",
			"Successful authenticated public Logs are opaque workload bytes of at most 64 MiB. A longer log, or an incomplete one of a run that has ended, is refused unless the caller allows it, and is then marked as incomplete (contracts.md section 8).",
			"- A run on `agent/v1` has none of this interaction: ES hands it no endpoint, no workload-vault metadata and no trust material, and its handoff fact says so.",
		}},
		{".docs/execution_lifecycle/es_execution_admission_model.md", []string{
			"| Runtime-profile selection | `temporary compatibility edge` | `invocation.annotations[\"execution_substrate.runtime_profile\"]` plus `control-plane-normal-shell/v1` or `agent/v1` remains the current opt-in `static-script` runtime overlay.",
			"`fetchJob` remains explicitly unbounded but one-document because no rule bounds Nomad's echo of the job, which carries ES's own job fields and environment entries besides caller-environment aggregates (those are bounded by the 256 KiB `:prepare` and `:submit` request body); successful authenticated public Logs are opaque bytes of at most 64 MiB, and say whether they are complete (contracts.md section 8). This is not a universal provider-response limit.",
		}},
		{".docs/execution_lifecycle/implementation.md", []string{
			"| `es/admission/runtimeprofile.go` | Bounded runtime-profile selection, validation, image selection, non-secret profile environment metadata, and the owner's limits of `agent/v1` | Package-kind redesign, lifecycle semantics, secret brokerage | This keeps the Control Plane normal-shell runtime contract explicit without moving CP control behavior into ES |",
			"Successful authenticated public Logs are opaque workload-output bytes of at most 64 MiB: `fetchTaskLogs` reads one byte past that at most. For a run that has ended, `compareWithStdoutRecord` (`es/admission/run_log.go`) compares them with the record that the supervisor left of the run's whole log (`es/runtimehelper/stdout_relay.go`, `es/internal/runlog`), and refuses them unless they are complete or the caller allows an incomplete log (contracts.md section 8). There is no universal provider-response limit.",
			"- `bridge` when signed aggregate evidence execution claims carry `network_access=true`; admission admits such a run only with a workload grant whose egress lane is `unrestricted`, the only lane until WI-4, and never on `agent/v1`",
			"- `agent/v1` executions use `execution.runtime_profiles.agent.image`, which is pinned by digest",
			"- container restrictions, for `agent/v1` executions only (`resolvedAgentContainer` in `es/admission/resolved_execution_plan.go`, written into the job by `applyAgentContainer` in `es/admission/submit.go`): the settings, limits and Nomad version constraint of contracts.md section 6, agent runtime profile. The job of every other execution holds none of these fields",
		}},
		{".docs/execution_lifecycle/submit_idempotency_correlation_and_recovery.md", []string{
			"Tranche B2 now completes the bounded privacy and independent-assurance refinement: three governed retention logs contain only `es result retention failed run_id=%s` and the validated run ID; selected structured Nomad control JSON is bounded to 256 KiB and one compatible document; job summaries remain explicitly unbounded but one-document because no rule bounds Nomad's echo of the job, which carries ES's own job fields and environment entries besides caller-environment aggregates (those are bounded by the 256 KiB `:prepare` and `:submit` request body); and successful authenticated public Logs are opaque workload output of at most 64 MiB (contracts.md section 8).",
			"B2 does not select a universal provider-response limit.",
		}},
		{".docs/standing_rules/execution_admission_and_custody.md", []string{
			"Successful authenticated public Logs are opaque workload-output bytes of at most 64 MiB, the limit of `.docs/execution_lifecycle/contracts.md` section 8, and are not structured provider JSON. B2 selects no universal provider-response limit.",
		}},
		{".docs/supported_local_cp_consumer_runbook.md", []string{
			"Successful logs responses also say whether the log is complete, in `Execution-Substrate-Logs-Complete`. ES refuses the log of a run that has ended with `409 logs_incomplete` when parts of it are missing (`.docs/execution_lifecycle/contracts.md`, section 8).",
		}},
		{".docs/system_overview/architecture.md", []string{
			"A run on the agent runtime profile, `agent/v1`, takes no part in this flow: ES gives it no identity endpoint, no SPIRE channel and no workload-vault handoff, the supervisor starts no helper, and `authority_handoff` reports the absence of an identity (`.docs/execution_lifecycle/contracts.md`, sections 6 and 7).",
		}},
		{".docs/system_overview/boundaries.md", []string{
			"Successful authenticated public Logs are opaque workload output of at most 64 MiB. ES refuses a longer or an incomplete log of a run that has ended unless the caller allows an incomplete one, and then says so. ES selects no universal provider-response limit.",
			"- One bounded opt-in runtime profile for agents, `agent/v1`: selected by the same annotation, realized by an ES-configured image pinned by digest, held to the owner's limits on time, CPU, memory and processes, and handed no runtime identity, no workload-zone Vault settings and, until WI-4, no network (`.docs/execution_lifecycle/contracts.md`, section 6)",
		}},
		{".docs/system_overview/configuration.md", []string{
			"- `execution.runtime_profiles.agent.*` only when the agent runtime profile is enabled",
			"- A rule's `signer_key_id` must be `verification.provenance.key_id`, the only key ES admits artifact evidence from, and its `runtime_profile` must be `static-script/default`, `control-plane-normal-shell/v1` or `agent/v1`.",
			"- Until WI-3, ES refuses to start when a rule for `agent/v1` grants an egress lane with `reaches_workload_vault=true`. Before WI-4 that is the only kind of lane, so a rule for `agent/v1` grants none.",
			"- Today's grants, written by the example configurations, `scripts/72_supported_local_setup.sh` and the Remote Alpha ES upgrade (`scripts/internal/remote_alpha_upgrade_es.py migrate-config`), give the lane `unrestricted` to `static-script` runs on `static-script/default` and `control-plane-normal-shell/v1`, and none to runs on `agent/v1`, for each `<prefix>` in `authorization.allowed_spiffe_path_prefixes`, where `spiffe://execution.internal/<prefix>` is both the publisher and the caller, signed with the provenance key.",
			"- to enable the agent runtime profile, include: - `execution.runtime_profiles.agent.enabled=true` - `execution.runtime_profiles.agent.image` - `execution.runtime_profiles.agent.max_timeout_seconds` - `execution.runtime_profiles.agent.max_cpu` - `execution.runtime_profiles.agent.max_memory_mb` - `execution.runtime_profiles.agent.max_processes`",
			"- the agent runtime profile `agent/v1` runs without a workload identity, without workload-zone Vault settings and, until WI-4, without a network; `.docs/execution_lifecycle/contracts.md`, section 6 (agent runtime profile), is its contract. When `execution.runtime_profiles.agent.enabled` is true, ES startup requires:",
			"- `execution.runtime_profiles.agent.image`: the image, written `<name>@sha256:<64 lowercase hex digits>` without a tag; `docker image inspect --format '{{index .RepoDigests 0}}' <image>` prints this form for an image that was pulled from a registry",
			"- `execution.runtime_profiles.agent.max_timeout_seconds`: the longest time a run may ask for and the time a run gets that asks for none, 1 to 86,400 seconds",
			"- `execution.runtime_profiles.agent.max_cpu`: the most CPU a run may ask for, in Nomad's MHz, and what a run gets that asks for none; 100 to 2,147,483,647",
			"- `execution.runtime_profiles.agent.max_memory_mb`: the same for memory, in MiB; 64 to 2,147,483,647",
			"- `execution.runtime_profiles.agent.max_processes`: the most processes and threads one run may have at a time, 32 to 32,768; every run gets this limit, and ES's supervisor and Docker's init process take up to 20 of it",
			"- the image must be present in the Docker daemon used by Nomad before `scripts/10_health_check.sh` reports `submit-ready`, and Nomad must keep it (`gc { image = false }`), as for the Control Plane profile image",
			"- Nomad must be 2.1.1 or later: Nomad never starts an agent run on an older client, so the run stays `submitted`",
		}},
		{".docs/system_overview/contracts.md", []string{
			"- `agent/v1`: opt in to the agent runtime profile",
			"Successful authenticated public Logs are opaque workload output of at most 64 MiB, the bytes Nomad holds. ES refuses a longer log with `409 logs_too_large` and an incomplete one with `409 logs_incomplete`, unless the request has `allow_incomplete=true` (`.docs/execution_lifecycle/contracts.md`, section 8). ES selects no universal control-response size policy.",
			"- A run on the agent runtime profile, `agent/v1`, gets no runtime identity handoff: no endpoint, no helper, no SPIRE channel and no workload-zone Vault settings (`.docs/execution_lifecycle/contracts.md`, section 6). The other invariants here are about every other run.",
		}},
		{".docs/system_overview/runtime_identity_handoff.md", []string{
			"- A run on the agent runtime profile, `agent/v1`, already gets no identity handoff today, before WI-3: it is the first run without one, in the form this section describes. ES startup refuses to grant it a lane that reaches the workload-zone Vault, so that it needs no named identity to be cut off from Vault. The contract is `.docs/execution_lifecycle/contracts.md`, sections 5B and 6 (agent runtime profile). WI-3 decides whether an agent run may be granted an identity, and replaces that refusal in the same change.",
			"`agent/v1` runs, which never had an identity, carry the shape for a run without one from the start (`.docs/execution_lifecycle/contracts.md`, section 7), so no consumer loses a field there. The identity pull request extends that shape to the other profile.",
		}},
		{".runbooks/system/Governed Execution ES System Bring-Up.md", []string{
			"- any enabled `control-plane-normal-shell/v1` or `agent/v1` profile image is present in the Docker daemon used by Nomad before submit-ready is claimed",
			"| execution outcome after successful submit | `:submit` returned a `run_id` and the workload later reached any observable outcome, or ES refused to return its output because it is over a limit (`409 logs_too_large`, `409 result_too_large`), because it cannot show that the log is complete (`409 logs_incomplete`), because the result may be incomplete (`409 result_incomplete`), or because no result can come (`409 result_lost`). | `scripts/50_lifecycle.sh` or `scripts/60_execute_loop.sh`. | Workload logs from `scripts/50_lifecycle.sh` or the per-run `logs.txt` from `scripts/60_execute_loop.sh`, plus `es.log` and `nomad.log` if the runtime handoff itself looks suspicious. | Yes.",
			"For `409 logs_too_large` and `409 result_too_large`, asking again gives the same answer: run it again with less output, as the message says; the files of a result that is too large are still in the retained staging. For `409 logs_incomplete`, asking again gives the same answer too: to see what there is of the log, request `/v1/executions/<run_id>/logs?allow_incomplete=true`; to get all of it, run the work again with less output, or write the output to `/execution/run/result`. For `409 result_incomplete`, the result may be incomplete: ask with `GET /v1/executions/{run_id}/result?allow_incomplete=true` to get what is there. For `409 result_lost`, the run ended without handing its files back: if you still need the result, submit the run again; the files are still in the retained staging. |",
			"- **2026-12-23:** the agent runtime profile, `agent/v1`: `submit-ready` also requires its image when it is enabled, and \"What do the failures mean?\" files `403 resource_limit_exceeded` under invalid input, `409 logs_too_large`, `409 logs_incomplete` and `409 result_too_large` under the execution outcome, and says that no grant gives such a run the network yet. The helpers' categories and next steps match. No step's commands changed; the image check is tested (`TestRuntimeProfileImageReadinessCoversTheAgentProfile`), not run end to end.",
		}},
		{"PLANS.md", []string{
			"- ES has an opt-in agent profile, `agent/v1`, with the owner's limits and no identity (`.docs/execution_lifecycle/contracts.md`, section 6). Until WI-3, ES refuses to start when a grant gives it an egress lane that reaches the workload-zone Vault.",
		}},
	} {
		assertContainsAll(t, page.path, compactText(mustRead(t, page.path)), page.text...)
	}
}
