package executionsubstrate_test

import "testing"

// The agent runtime profile was written down before its code, in contracts.md
// and the pages that point to it. These tests pin what it promises to the
// owner and the caller, so that a weaker promise is a visible change to the
// contract. The code behind each promise has its own tests: es/config,
// es/admission, es/runtimehelper, and a run on a real Nomad and Docker in
// es/app.
func TestAgentRuntimeProfileContractIsDocumented(t *testing.T) {
	contracts := mustRead(t, ".docs/execution_lifecycle/contracts.md")
	profile := compactDocSection(t, contracts, "### Agent runtime profile", "### Tranche A resource and filesystem custody contract")

	assertContainsAll(t, "agent profile selection", profile,
		"The other two profiles keep the Nomad job they had before this profile existed, byte for byte.",
		"ES refuses it with `400 unsupported_runtime_profile` when `execution.runtime_profiles.agent.enabled` is not true or the artifact is not `static-script`.",
		"Until WI-4 an artifact whose signed evidence has `network_access=true` is refused with `403 network_access_not_granted` (section 5B), so an agent run has Docker network mode `none`.",
	)
	assertContainsAll(t, "agent profile image", profile,
		"It must be written `<name>@sha256:<64 lowercase hex digits>`, without a tag. ES startup refuses any other form",
	)
	assertContainsAll(t, "agent profile owner limits", profile,
		"The owner sets four maxima in ES configuration, all required when the profile is enabled:",
		"| `max_timeout_seconds` | time from workload start until the supervisor stops it, 1 to 86,400 seconds | `timeout_seconds` (`0` counts as left out) | the maximum |",
		"| `max_cpu` | CPU in Nomad's MHz, a hard limit, at least 100 | `resources.cpu` | the maximum, when it leaves out `resources` |",
		"| `max_memory_mb` | memory in MiB without swap, at least 64 | `resources.memory_mb` | the maximum, when it leaves out `resources` |",
		"| `max_processes` | processes and threads in the container at one time, 32 to 32,768 | none | the maximum |",
		"A request above a maximum is refused with `403 resource_limit_exceeded`, on `:prepare` and `:submit` alike, and a message that names the field and the maximum. ES never lowers a value the caller asked for",
		"`resources.cpu` below 100 is refused with `400 invalid_request`",
		"A run on this profile therefore always has a time limit.",
	)
	assertContainsAll(t, "agent profile container", profile,
		"- a read-only root file system. Writable are only the run's own folder `/execution/run`, a memory-backed `/tmp` of half the memory limit on which programs cannot be started and whose content counts toward the memory limit, and what Docker itself provides, such as `/dev/shm`, plus a volume for each `VOLUME` the image declares;",
		"- the supervisor as the container's entrypoint, in place of the image's, and the image's health check switched off, so no program of the image runs before the supervisor has dropped to `10000:10000`;",
		"- every Linux capability dropped except the seven the supervisor needs to prepare the run's folders, start the workload as `10000:10000` and stop it (`chown`, `dac_override`, `fowner`, `kill`, `setgid`, `setpcap`, `setuid`), and `no-new-privileges`. The workload itself has no capability, as on every profile;",
		"- the hard CPU limit, the memory limit and the process limit;",
		"- Docker's own log at most 2 files of 2 MB, and Nomad's at most 10 files of 10 MB for each of stdout and stderr;",
		"- a Nomad limit on the run's whole time of its `timeout_seconds` plus 600 seconds, after which Nomad kills it without the supervisor's help.",
		"- a constraint to Nomad 2.1.1 or later.",
	)
	assertContainsAll(t, "agent profile without an identity", profile,
		"A run on this profile has no workload identity:",
		"no `EXEC_WORKLOAD_IDENTITY_ENDPOINT`, no `VAULT_ADDR`, `VAULT_CACERT` or `SSL_CERT_FILE`, none of the `EXEC_WORKLOAD_VAULT_*` and `EXEC_CODEX_*` values, no runtime-identity tmpfs, no SPIRE socket or its folder, no workload-zone Vault CA and no digest of the workload-zone Vault config;",
		"the supervisor starts no identity helper. ES tells it so with the argument `--no-identity`, never by leaving a variable out",
		"the supervisor closes the folders Nomad mounts into every container, `/alloc`, `/local` and `/secrets`, to every user but root and their owner, the user Nomad runs as.",
		"If the supervisor cannot close one, or one belongs to the workload user, the run fails before the workload starts.",
	)
	assertContainsAll(t, "what the agent profile does not cover", profile,
		"The profile puts no limit on the disk the run's folders use, and a run that ends at its time limit keeps no result, as on every profile. The private keyed submit path refuses the profile",
	)

	matrix := markdownTableRowByFirstCell(t, contracts, "`agent/v1`")
	assertContainsAll(t, "agent profile in the compatibility matrix", compactTableRow(matrix),
		"Bounded slice rule",
		"`execution.runtime_profiles.agent.enabled=true` and the artifact is `static-script`.",
		"no workload identity, workload-zone Vault settings or SPIRE socket.",
	)
}

// Until WI-3 an agent run may go without a named identity only because it is
// cut off from the workload-zone Vault. The refusal at startup is what keeps
// it cut off (es/config, validateRuntimeProfileMayUseLane).
func TestAgentRuntimeProfileStartupRefusalIsDocumented(t *testing.T) {
	grants := compactDocSection(t, mustRead(t, ".docs/execution_lifecycle/contracts.md"), "## 5B.", "## 6.")
	assertContainsAll(t, "agent profile startup refusal", grants,
		"Until WI-3, ES startup refuses every rule whose `runtime_profile` is `agent/v1` and whose `egress_lane` names a lane with `reaches_workload_vault=true`, whether or not `execution.runtime_profiles.agent.enabled` is set.",
		"it has no identity, no Vault settings, no SPIRE socket and no route to Vault. This refusal is what keeps the last of these true.",
		"Until WI-4 it also refuses a run on `agent/v1` whose signed `network_access` is true with `403 network_access_not_granted`, whatever the grants say. This does not depend on the startup refusal above: each of the two alone keeps an agent run off a network that reaches Vault.",
	)

	configuration := compactText(mustRead(t, ".docs/system_overview/configuration.md"))
	assertContainsAll(t, "agent profile configuration", configuration,
		"Until WI-3, ES refuses to start when a rule for `agent/v1` grants an egress lane with `reaches_workload_vault=true`.",
		"`execution.runtime_profiles.agent.image`: the image, written `<name>@sha256:<64 lowercase hex digits>` without a tag",
		"`execution.runtime_profiles.agent.max_timeout_seconds`: the longest time a run may ask for and the time a run gets that asks for none, 1 to 86,400 seconds",
		"`execution.runtime_profiles.agent.max_cpu`: the most CPU a run may ask for, in Nomad's MHz, and what a run gets that asks for none; at least 100",
		"`execution.runtime_profiles.agent.max_memory_mb`: the same for memory, in MiB; at least 64",
		"`execution.runtime_profiles.agent.max_processes`: the most processes and threads one run may have at a time, 32 to 32,768; every run gets this limit",
	)
}

// The logs and result limits hold for every runtime profile.
func TestOutputLimitsAreDocumented(t *testing.T) {
	contracts := compactText(mustRead(t, ".docs/execution_lifecycle/contracts.md"))
	assertContainsAll(t, "logs limit", contracts,
		"Successful Logs bytes are opaque authenticated workload output of at most 64 MiB (67,108,864 bytes), on every runtime profile.",
		"when Nomad holds more than 64 MiB of stdout, ES stops reading and answers `409 logs_too_large`.",
		"so ES never returns a log whose start is missing as if it were complete.",
		"| Logs longer than 64 MiB | `409` | `logs_too_large` |",
	)
	assertContainsAll(t, "result limits", contracts,
		"ES retains a result only within these limits, on every runtime profile:",
		"| the bundle's tar archive before compression, with its headers and padding | 64 MiB (67,108,864 bytes) |",
		"| files and folders together | 10,000 |",
		"| folder levels below `/execution/run/result` | 128 |",
		"Over a limit it retains nothing: it keeps no part of the result, leaves no file behind, and `result` answers `409 result_too_large`.",
		"A bundle that was retained before these limits existed stays readable.",
		"| The run's result is over a result limit | `409` | `result_too_large` |",
	)
	assertContainsAll(t, "handoff of a run without an identity", contracts,
		"A run without an identity, today every run on `agent/v1` and no other, has this shape, and the fields it does not list are absent, not empty: - `authority_path`, which is `none` - `runtime_profile` - `name` - `identity_handoff` - `mode`, which is `none` - `evidence` - `source` - `runtime_profile` - `identity_handoff`",
		"the two contradict each other, and ES reports no `authority_handoff` rather than choosing one.",
	)
}
