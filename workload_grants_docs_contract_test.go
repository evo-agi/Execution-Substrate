package executionsubstrate_test

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The F1 decision of Workstream F (named workload identities and workload
// grants) was written down before any code changed, in this order: PLANS.md,
// the runtime identity handoff decision, the workload grants contract, and
// the pages that point to them. These tests pin the decisions, and the
// current rules of the parts that have landed, so that a change to one of
// them is a visible change to the contract and not drift.

func TestWorkstreamFF1NamedWorkloadIdentityDecisionIsDocumented(t *testing.T) {
	decisionRaw := mustRead(t, ".docs/system_overview/runtime_identity_handoff.md")
	f1 := compactDocSection(t, decisionRaw, "## 11. F1 decision: named workload identities and workload grants", "### 11.10 Delivery")
	delivery := compactDocSection(t, decisionRaw, "### 11.10 Delivery", "")

	assertContainsAll(t, "F1 status", f1,
		"F1 is the next behavior-changing Workstream F slice.",
		"Until the pull request that lands a part merges, sections 1 to 10 and the other `.docs/` pages describe current behavior for that part, and this section is the target it implements.",
		"Each of those pull requests moves the matching current-behavior text to the new rule in the same change.",
	)

	// What F1 changes is stated against the time before F1, so landing a
	// part of F1 leaves it true.
	assertContainsAll(t, "F1 starting point", f1,
		"Before F1: - every workload run received the same SPIFFE ID, `spiffe://execution.internal/workload`, and logged in to Vault with one shared role, so any workload could read any other workload's secrets;",
		"- the SPIRE registration for that ID matched any root process on the host (`unix:uid:0` plus `unix:gid:0`), inside a container or not;",
		"- the publisher's signed `network_access` alone decided whether a run got a network.",
		"- network access that needs both the publisher's signed request and an owner grant that names the publisher and the ES caller. The signed request is only a request: AGS checks nothing about networks. This part is implemented: WI-2 landed it (`.docs/execution_lifecycle/contracts.md`, section 5B).",
	)

	assertContainsAll(t, "F1 names and SPIFFE ID layout", f1,
		"A workload identity name is a single SPIFFE path segment of 1 to 63 characters from `a-z`, `0-9` and `-`, starting with a letter or a digit.",
		"A named identity is `spiffe://execution.internal/workload/<name>`.",
		"`spiffe://execution.internal/workload/<name>/run/<run_id>` is reserved for per-run identities. F1 registers none. Every other path under `workload/` is reserved and unused.",
		"The shared ID `spiffe://execution.internal/workload` is retired: ES gives it to no run and no setup script registers it.",
		"The caller authentication contract refuses every caller whose path is `workload` or starts with `workload/`",
		"for ARS, AGS, EGS and ES alike, including the reserved per-run paths.",
		"This part is implemented: WI-3a landed it, and the refusal ignores letter case.",
	)

	assertContainsAll(t, "F1 owner picks the name", f1,
		"A rule matches exactly on five facts: the publisher principal (`claims.package.publication.invoker.principal`, which AGS takes from its authenticated caller), the ES caller principal (the caller ES authenticated over mTLS for the request, never a value from the request body or the evidence), the evidence signer key ID (`seal.key_id`), the artifact type, and the effective runtime profile name.",
		"Keying on the ES caller keeps one caller's grant from serving another caller that runs the same artifact.",
		"Publishers do not request a name. F1 adds no identity claim to signed evidence",
		"ES does not create SPIRE entries, Vault roles or Vault policies, and holds no SPIRE or Vault administrative access.",
		"ES startup refuses a grant that names an identity missing from the configured list.",
	)

	assertContainsAll(t, "F1 realization seam", f1,
		"Admission produces scheduler-neutral results only: an identity name or none, and an egress lane name or none.",
		"Runtime realization alone turns a name into the expected SPIFFE ID string, the container label `execution-substrate.workload-identity=<name>`, the Vault role `workload-<name>`, and the environment the helper and the workload receive.",
		"A guard test fails if grant or admission-policy code names Nomad, Docker or the container label.",
		"F1 adds no scheduler plug-in interface. Nomad remains the lifecycle authority",
	)

	assertContainsAll(t, "F1 runs without an identity and the helper check", f1,
		"no runtime helper endpoint, no `EXEC_WORKLOAD_IDENTITY_ENDPOINT`, no helper-private SPIRE socket mount, no runtime-identity tmpfs, and no workload-zone Vault environment. The supervisor still starts the workload as fixed `10000:10000`. This part is implemented: WI-3b landed it, and until WI-3e it holds for every run, because no rule can name an identity (`.docs/execution_lifecycle/contracts.md`, section 14).",
		"WI-3f decides whether an agent run may be granted an identity, and replaces that refusal in the same change.",
		"is refused at admission with `403 workload_identity_not_granted` when no identity is granted.",
		"ES startup refuses a rule that pairs an identity with a lane that does not.",
		"The helper refuses to serve the endpoint unless the JWT-SVID that SPIRE returns names exactly that ID. A mismatch is task-fatal before the workload starts.",
	)

	assertContainsAll(t, "F1 SPIRE and Vault posture", f1,
		"selectors `docker:label:execution-substrate.workload-identity:<name>` and `unix:uid:0`.",
		"No script registers the broad entry that gave `spiffe://execution.internal/workload` to every root process. A step of its own deletes one that a host still has (`.docs/system_overview/named_workload_identities.md`, section 3).",
		"Readiness refuses `submit-ready` while any `workload` entry uses only `unix` selectors or lacks the label selector, or while the registered names differ from the names ES configuration lists, in either direction: an entry that names an identity ES configuration does not list, and a listed identity with no registered entry, Vault role or Vault policy.",
		"Each name gets a Vault JWT role and a Vault policy, both named `workload-<name>`, with `bound_subject` set to the name's exact SPIFFE ID and explicit `token_ttl`, `token_max_ttl` and `token_bound_cidrs`.",
		"A name's secrets live under `<name>/shared/` in the workload secret mount. `<name>/runs/` stays free for later per-run secrets.",
		"The configuration of the workload-zone Vault that WI-3e brings back has no role field, because the role follows from the name. The Workstream E record in `.docs/standing_rules/workstream_decisions.md` holds the rules that bind it.",
	)

	assertContainsAll(t, "F1 per-run path and non-changes", f1,
		"F1 keeps a path to per-run identities that adds pieces and removes no code:",
		"`EXEC_WORKLOAD_IDENTITY_ENDPOINT` stays the workload-visible discovery contract, and the raw SPIRE socket stays helper-private.",
		"The helper still starts as `0:0`, the Nomad task user is still `0:0`, and the workload still runs as fixed `10000:10000` with no supplemental groups.",
		"SPIRE issues JWT-SVIDs and Vault issues tokens, secrets and leases. ES brokers none of them.",
		"The ES public execution request DTO, the response DTOs apart from their `authority_handoff` field, `GET /v1/executions:contract`, `outcome_evidence`, and M6 support-bundle inputs keep their shapes.",
		"`authority_handoff` stays non-secret evidence, and F1 changes its shape.",
		"WI-3b took the fields and labels of the shared identity out without a transition (`.docs/system_overview/named_workload_identities.md`, section 3). The field names that are left are a temporary compatibility edge for clients (`.docs/execution_lifecycle/es_execution_admission_model.md`, section 4C), so they change only with a documented replacement handoff vocabulary and an explicit compatibility and versioning plan.",
		"For a run without an identity, which today is every run, `authority_path` and `identity_handoff.mode` are `none`, and no field describes an endpoint or a Vault login. This part is implemented: WI-3b landed it (`.docs/execution_lifecycle/contracts.md`, section 7).",
		"For a run with an identity WI-3e brings back the fields that describe the endpoint and the Vault login: `workload_vault.auth_role` names that name's `workload-<name>` role, and `identity_handoff` gains the non-secret fields `workload_identity` (the name) and `spiffe_id` (the expected ID string). It records the exact shape, including `authority_path`, in `.docs/execution_lifecycle/contracts.md` before it changes code.",
	)

	for _, row := range []string{
		"| WI-1 | This decision in `PLANS.md` and `.docs/`, with doc-contract tests. No behavior change. |",
		"| WI-2 | Network grants:",
		"| WI-3a | The caller authentication contract refuses `workload` caller paths |",
		"| WI-3 | Named identities:",
		"| WI-4 | Egress lanes:",
		"| WI-5 | Durable replay and operational formats carry the lane name",
	} {
		assertContainsAll(t, "F1 delivery table", delivery, row)
	}
	assertContainsAll(t, "F1 delivery gates", delivery,
		"| Audit, red-team, a box run with scripted rollback, and the merge gate |",
		"before D3 makes those formats live state |",
	)
}

func TestWorkloadGrantsContractIsDocumented(t *testing.T) {
	lifecycleRaw := mustRead(t, ".docs/execution_lifecycle/contracts.md")
	grants := compactDocSection(t, lifecycleRaw, "## 5B. Workload grants contract", "## 5C. Admission decision record contract")

	assertContainsAll(t, "workload grants status", grants,
		"The network part of this contract is implemented: WI-2 landed it.",
		"The identity part is decided and not yet implemented; it lands with WI-3e (`.docs/system_overview/named_workload_identities.md`, section 2). Until then no run has a workload identity, whatever its runtime profile (section 14).",
		"The pull request that lands it moves that text to this contract in the same change. The identity part is `workload_identities`, a rule's `workload_identity`, evaluation steps 4 and 5, and the identity values of the decision.",
		"Steps 4 and 5 are the identity part.",
	)

	assertContainsAll(t, "workload grants configuration", grants,
		"`admission_policy.workload_grants`",
		"Requests cannot carry grants, CP does not define or supply them, and IM remains readiness, provenance and diagnostics only.",
		"No setting turns grants off. A configuration without `workload_grants`, or with no rules, admits only runs that request no network and whose runtime profile needs no credential, and those runs receive no identity. No runtime profile needs a credential today, so a run that requests no network needs no grant.",
		"A name is 1 to 63 characters from `a-z`, `0-9` and `-`, starting with a letter or a digit.",
		"Until WI-4, the only accepted lane is `unrestricted` with `reaches_workload_vault=true`, realized as the current `bridge` network mode. On the Remote Supported Host Alpha box that network sits under the host firewall",
		"Supported-local hosts have no host firewall, so there `unrestricted` is the full `bridge` network, which reaches the local network and host services.",
		"five required match fields, compared byte for byte: `publisher_principal`, the AGS caller that published the artifact, as the verified evidence names it; `caller_principal`, the ES caller that asks ES to run it, as ES authenticated it over mTLS for the request;",
		"Both principals are SPIFFE IDs that the caller authentication contract in `.docs/system_overview/contracts.md`, section 3A, accepts, written in that form, with at least two path segments.",
		"The caller principal comes only from the client certificate of the connection the request arrived on, never from the request body, the evidence or a header. ES's server accepts each TLS connection through caller authentication, which does the connection's TLS handshake itself, verifying the client's certificate chain, and hands the connection's TLS state to no other code: a request carries none, and no other package can read or change the certificates the handshake verified. It resumes no TLS session, so every connection's chain comes from that connection's own full handshake, and it refuses a server configuration that names no client CAs or that sets a callback that sees or decides the verified chains, during the handshake or when a session is saved or resumed. Caller authentication keeps the connection with its requests under a context key no other package can set and reads the caller from that state. Only caller authentication can make such a connection caller, and admission takes no other kind. Admission keeps the caller in a type whose fields only its own small package can set, and that package builds one only from a connection caller or from the caller a private reliable submit delivery is bound to (step 1 of the decision below). So the Go compiler, not a test, keeps a value from a request, a header, the evidence, configuration or a built connection state from becoming a connection's caller, and keeps code elsewhere from reaching the certificates it is read from.",
		"Guard tests check what the compiler cannot see: by type, that only ES's server setup accepts connections through caller authentication and hands them to it, and only the ES API reads a caller from one; and that admission builds a delivery's caller in one place, from the peer its handoff authenticated, and the run submitter of the jobs reliable submit expiry projects in one other, from the one caller the private path accepts deliveries from. Outside those checks are reflection, unsafe and cgo, whose imports the import inventory pins file by file; edits to caller authentication (`internal/callerauth` and the packages below it), to that small package and to ES's server setup (which CAs it trusts and which listener it serves), which are reviewed as the trust root; and moving one real caller to where another belongs, so any edit to how a request's or a delivery's caller is chosen is an auditor-reviewed change;",
		"`runtime_profile` (the effective profile name, `static-script/default` when the request names none)",
		"The publisher principal is the one `claims.package.publication` claim ES admission reads, as this match fact and as the publisher the record of admission decisions names (section 5C): it does not become ES request or response grammar, and no other publication claim reaches admission.",
		"ES startup refuses: more than 32 rules; a duplicate rule ID; two rules with the same five match fields, so at most one rule matches a run;",
		"a principal with fewer than two path segments; a principal that is a workload identity, since workload identities are never callers; a `caller_principal` that `authorization.allowed_spiffe_path_prefixes` does not admit, since ES would refuse that caller before admission;",
		"a lane other than `unrestricted`, or `unrestricted` with `reaches_workload_vault=false`, before WI-4;",
		"and a rule that grants an identity without a lane that reaches the workload-zone Vault.",
		"Until WI-3e, ES startup refuses `workload_identities` and a rule's `workload_identity` as unknown keys, so no configuration can name an identity that ES would not give.",
		"ES startup also refuses rules that could never match a run, and values that differ from a matching one only in what cannot be seen: a `signer_key_id` other than `verification.provenance.key_id`, the only key ES admits artifact evidence from; a `runtime_profile` other than `static-script/default` and `agent/v1`;",
		"a lane without `reaches_workload_vault`; and two lanes with the same name.",
	)

	assertContainsAll(t, "workload grants evaluation", grants,
		"They run on `:prepare` and on `:submit` alike, in the shared admission path after evidence verification and before the content policies, so a refused run fetches no payload for policy inspection:",
		"A request that names a runtime profile ES does not support gets no grant decision: the runtime-profile check refuses it with `400 unsupported_runtime_profile`, as it does without grants.",
		"That refusal comes at the grant step, before the content policies, so such a request reads no payload, whoever the caller is.",
		"A request selects the default profile only by naming none: the runtime-profile annotation does not accept `static-script/default`.",
		"The decision holds the matching rule ID, the effective identity name and the effective lane name. These are safe, non-secret values. Until WI-3e, nothing acts on them: the only lane, `unrestricted`, is realized as the network mode signed `network_access` already selects. The record of admission decisions names the lane (section 5C). WI-3e hands the identity name to runtime realization and carries it into durable formats, and WI-5 does the latter for the lane name.",
		"The effective lane is none when signed `network_access` is false, whatever the rule grants.",
		"ES finds the rule whose five match fields equal the run's facts: the publisher principal and signer key ID from the verified evidence, with surrounding white space removed; the caller principal ES authenticated for the request; the artifact type; and the effective runtime profile, as the runtime-profile check resolves it.",
		"A private reliable submit delivery, which has no public listener yet, matches on the caller its claim is bound to, the authenticated peer of its handoff (for a synthetic replay, the caller fact the replay is bound to), and on no other. A request or delivery that carries no authenticated ES caller matches no rule.",
		"is refused by `execution-substrate.admission.network-grant/v1` with `403`, reason code `network_access_not_granted` and safe message `network access not granted by admission policy`.",
		"is refused by `execution-substrate.admission.workload-identity-grant/v1` with `403`, reason code `workload_identity_not_granted` and safe message `workload identity not granted by admission policy`.",
		"The network policy runs first, so a run refused by both reports `network_access_not_granted`.",
		"Every delivery that can cause an effect evaluates the grants again with the configuration ES runs with at that time, and refuses when a grant was removed or narrowed. Read-only receipt recovery does not evaluate them. This settles, for workload grants only, the question that `.docs/execution_lifecycle/submit_idempotency_correlation_and_recovery.md` section 11 leaves open for mutable admission policy.",
	)

	assertContainsAll(t, "workload grants temporary edge and its removal condition", grants,
		"While any rule grants the lane `unrestricted`, readiness reports `workload_egress_unrestricted=true`. This is a `Temporary compatibility edge`",
		"a granted run reaches the internet without an egress filter of its own, through the host firewall on the Remote Supported Host Alpha box and through the full `bridge` network on supported-local hosts.",
		"WI-4 removes the value, and from then on ES startup refuses a configuration that uses it. Four tests in `es/config` are the trigger. While ES still accepts `unrestricted`, they fail once an egress lane gains a field; once ES accepts another lane named by one of the tests' sample names, alone or listed in any other configuration list as well, or by any string written in ES's source; once any code keeps the decision that a call of `decideWorkloadGrants` returns; or once any non-test Go code other than the grant validation in `es/config` and the grant code in admission reads a field that holds a lane. The code that hands a run's lane to the record of admission decisions, which only stores it, is pinned word for word. The check for code that reads a lane looks for the names of those fields in the source: code that prints, encodes or compares a whole value that holds a lane, such as an entry of the record, passes it.",
	)

	assertContainsAll(t, "workload grants guardrails", grants,
		"Matching is exact. Grants do not add regex, glob, prefix matching, Boolean policy logic, OPA/Rego, a DSL, customer policy bundles, an external evaluator, request-supplied grants, CP-defined grants, user-defined reason codes or user-defined API messages.",
		"Grant and admission-policy code names no scheduler or container term",
		"Signed `network_access` stays the publisher's least-privilege request, and only a request: AGS signs what the publisher declared and checks nothing about networks, and the ES grant is the one authority that gives a network.",
		"A grant never gives a network to a run that did not request one, and a signed request without a grant that names both the publisher and the ES caller gets none.",
		"A grant names one ES caller. Another caller of the same artifact, such as a principal under a `user/` prefix that the caller allowlist admits, gets a network only where a rule names it.",
		"Grants are not a sandbox, an egress filter or a firewall. Until WI-4, a granted run's network is the current `bridge` network: under the host firewall on the Remote Supported Host Alpha box, and without one on supported-local hosts.",
	)

	idempotency := compactDocSection(t, mustRead(t, ".docs/execution_lifecycle/submit_idempotency_correlation_and_recovery.md"), "## 11. Replay, Authorization, And Admission", "## 12. Retention And Expiry")
	assertContainsAll(t, "idempotency contract points to the workload grants answer", idempotency,
		"Whether mutable admission policy is re-evaluated for read-only receipt recovery remains open.",
		"Workload grants settle this question for themselves only: read-only receipt recovery does not evaluate them, and every delivery that can cause an effect does (`.docs/execution_lifecycle/contracts.md`, section 5B). It stays open for every other mutable admission policy.",
	)

	c6 := compactText(lifecycleRaw)
	assertContainsAll(t, "lifecycle C6 workload-grant follow-up", c6,
		"The C6 workload-grant follow-up, decided in Workstream F slice F1, adds two built-in ES admission policies that read owner grants from ES deployment/admin configuration",
		"Section 5B is their contract. The network policy is implemented; the identity policy is not yet implemented and lands with WI-3e.",
	)
	assertContainsAll(t, "lifecycle network grant refusal on :prepare and :submit", c6,
		"- `:prepare` evaluates the network grant policy of section 5B after evidence verification and before the content policies: signed `network_access=true` needs a workload grant that names the run's publisher and its authenticated ES caller and grants an egress lane, and is otherwise refused with `403 network_access_not_granted` before any payload read. `:submit` evaluates it again in the same place.",
		"| Signed `network_access=true` without a workload grant that names an egress lane (section 5B) | `403` | `network_access_not_granted` |",
		"| Signed `network_access=true` without a workload grant that names an egress lane | `:prepare`, `:submit` | `403` | JSON | `network_access_not_granted` |",
		"- Submit evaluates the workload grants of section 5B again with the configuration ES runs with at that time. Signed `network_access=true` without a grant that names the run's publisher and its authenticated ES caller and grants an egress lane is refused with `403 network_access_not_granted` before payload staging, run ID creation and Nomad submission.",
	)
}

func TestWorkstreamFF1IsPlannedAndPointedTo(t *testing.T) {
	plansRaw := mustRead(t, "PLANS.md")
	workstreamF := compactDocSection(t, plansRaw, "### Workstream F - Runtime Identity Handoff Reset", "## Host And Runtime Boundary Rules")
	f1 := compactDocSection(t, workstreamRecord(t, "F"), "F1 - Named Workload Identities And Workload Grants:", "")
	plans := compactText(plansRaw)

	assertContainsAll(t, "PLANS Workstream F points to its record and F1", workstreamF,
		"the F1 named workload identities and workload grants slice",
		"[`"+standingWorkstreamsPath+"` § Workstream F decision record]("+standingWorkstreamsPath+"#workstream-f-decision-record)",
	)
	assertContainsAll(t, "Workstream F record F1", f1,
		"F1 is the next behavior-changing Workstream F slice, approved by the project owner. Its caller refusal (WI-3a), its network grants (WI-2) and the end of the shared identity (WI-3b) are implemented; the rest is not yet implemented. The decision is section 11 of `.docs/system_overview/runtime_identity_handoff.md`; the workload grants it adds to C6 are section 5B of `.docs/execution_lifecycle/contracts.md`.",
		"It closes two gaps that existed before F1: every workload run shared one SPIFFE ID and one Vault role, so any workload could read any other workload's secrets; and the publisher's signed `network_access` alone decided network access.",
		"`spiffe://execution.internal/workload/<name>`, with its own SPIRE entry (Docker label selector plus `unix:uid:0`) and its own Vault role and policy.",
		"The entry that gives `spiffe://execution.internal/workload` to every root process on the host is removed. ES picks the name from owner grant rules and holds no SPIRE or Vault administrative access; publishers request no name.",
		"Until lanes land, the only lane is `unrestricted`, a `Temporary compatibility edge` that readiness reports as `workload_egress_unrestricted=true`; its removal condition is WI-4.",
		"Workload identities are never callers, a run without an identity grant gets no identity handoff, admission decides in names only, and runtime realization alone maps names to Nomad and Docker values.",
		"`workload/<name>/run/<run_id>` is reserved so per-run identities can be added later without removing code.",
		"WI-5 the durable format revision, before D3 makes those formats live state.",
		"It does not mark full Workstream F complete.",
	)

	assertContainsAll(t, "Workstream C record C6 workload-grant follow-up", workstreamRecord(t, "C"),
		"The C6 workload-grant follow-up is part of Workstream F slice F1: two built-in policies read exact-match owner grants from ES deployment/admin configuration, keep every absence listed for the configurable-input follow-up, and cannot be turned off. The network policy is implemented; the identity policy is not yet implemented.",
	)
	assertContainsAll(t, "hardening tranche F1 edges", hostRuntimeSection(t, raHardeningHeading),
		"The root-start runtime supervisor and Nomad task `User: \"0:0\"` remain bounded compatibility edges. No run has a workload identity, so ES gives no run the SPIRE Workload API socket or a login for the workload-zone Vault. On a host that still has the shared SPIRE entry, the broad root selector posture remains until the last step of WI-3b deletes the entry (`.docs/system_overview/named_workload_identities.md`, section 3).",
		"ES has no setting for the SPIRE Workload API socket and mounts neither the socket nor its folder into a run.",
	)
	assertContainsAll(t, "host network slice F1 firewall", hostRuntimeSection(t, raHostNetworkHeading),
		"Workstream F slice F1 builds on this firewall rather than replacing it.",
	)
	assertContainsAll(t, "PLANS privilege-boundary track F1 redesign", plans,
		"Workstream F slice F1 is the separately documented redesign for the broad root selector posture and the per-workload Vault handoff.",
	)

	contractsRaw := mustRead(t, ".docs/system_overview/contracts.md")
	sharedKernel := compactDocSection(t, contractsRaw, "## 3. Shared Cross-Service Kernel", "## 3A. Caller Authentication Contract")
	assertContainsAll(t, "shared kernel publication claim read by workload grants", sharedKernel,
		"`claims.package.publication` remains AGS-owned publish-time meaning carried inside the signed record; ES must not treat those publication claims as ES public admission grammar.",
		"Workload grants (`.docs/execution_lifecycle/contracts.md`, section 5B) read one of them, `claims.package.publication.invoker.principal`, as an exact-match fact against ES configuration; that read adds nothing to ES request or response grammar, and no other publication claim reaches ES admission.",
	)
	assertContainsAll(t, "shared kernel classification row for publication claims", compactText(mustRead(t, ".docs/system_overview/shared_kernel.md")),
		"ES admission reads one of them, `invoker.principal`, only as an exact-match workload grant fact and as the publisher that the record of admission decisions names (`.docs/execution_lifecycle/contracts.md`, sections 5B and 5C). |",
	)
	callerAuth := compactDocSection(t, contractsRaw, "## 3A. Caller Authentication Contract", "## 4. Workload-Zone Vault Runtime-Config Contract")
	assertContainsAll(t, "caller authentication workload rule", callerAuth,
		"A caller whose path starts with the segment `workload`, in any letter case, has no caller identity, at every service.",
		"Workload identities exist so that workloads can log in to the workload-zone Vault; they are never callers, and a later design that lets a workload call a service must change this rule explicitly.",
		"A configured prefix whose first segment is `workload`, in any letter case, is refused at startup like any other prefix no caller could match, with its own message.",
		"A path that only contains the word later, such as `service/workload`, or whose first segment is longer, such as `workloads`, is not affected.",
		"The comparison ignores letter case on purpose, so no configuration can name a workload identity in another letter case. It closes letter-case variants only: a different word, such as `workloads/x` or `work-load/x`, is a different SPIFFE ID and stays a valid path.",
	)
	// Every page that restates the caller identity or the allowlist-prefix
	// rule restates the workload exclusion too.
	esContractPrefixes := compactDocSection(t, contractsRaw, "## 7. ES Admission And Execution Contract", "## 8.")
	assertContainsAll(t, "ES section 7 restates the workload prefix refusal", esContractPrefixes,
		"no `.` or `..` segment, and no first segment `workload` in any letter case, and every segment uses only `A-Z`, `a-z`, `0-9`, `.`, `-`, and `_`.",
		"and so is a workload prefix such as `workload/codex-agent`.",
	)
	lifecycleCallerAuthorization := compactDocSection(t, mustRead(t, ".docs/execution_lifecycle/contracts.md"), "## 4. Caller authorization contract", "## 5.")
	assertContainsAll(t, "lifecycle caller authorization restates the workload exclusion", lifecycleCallerAuthorization,
		"that URI is a conforming SPIFFE ID with a path in the trust domain `execution.internal` whose first segment is not `workload` in any letter case.",
		"or a workload identity such as `spiffe://execution.internal/workload/codex-agent`, is `401` before allowlist matching.",
		"no `.` or `..` segment, and no first segment `workload` in any letter case,",
	)
	assertContainsAll(t, "PLANS restates the workload exclusion", plans,
		"exactly one URI SAN that is a conforming SPIFFE ID in the trust domain `execution.internal` and not a workload identity, identifies a caller;",
		"a prefix must be a canonical SPIFFE ID path of at least two segments whose first segment is not `workload` in any letter case, and a prefix that fails the rule matches nothing.",
	)
	assertContainsAll(t, "configuration lists the workload prefix refusal", compactText(mustRead(t, ".docs/system_overview/configuration.md")),
		"- A prefix whose first segment is `workload`, in any letter case, such as `workload/codex-agent`, is rejected: workload identities are never callers (`contracts.md` section 3A).",
	)
	esContract := compactDocSection(t, contractsRaw, "## 7. ES Admission And Execution Contract", "## 8.")
	assertContainsAll(t, "ES network mapping F1 change", esContract,
		"A run that requests the network is admitted only with an owner grant in ES configuration that names its publisher and its ES caller and grants an egress lane, and is otherwise refused with `network_access_not_granted` (`.docs/execution_lifecycle/contracts.md`, section 5B). The only lane, `unrestricted`, is this `bridge` mapping. From WI-4, a granted run joins its egress lane's network instead of `bridge`.",
	)
	agsPublication := compactDocSection(t, contractsRaw, "## 5. AGS Publication Contract", "## 6. ARS Storage And Discoverability Contract")
	assertContainsAll(t, "AGS signs the network request without checking it", agsPublication,
		"It is the publisher's request, signed as the publisher declared it: AGS checks nothing about networks, and a signed `network_access=true` gives no network by itself. ES gives a network only through its own workload grants, which name both the publisher and the ES caller (`.docs/execution_lifecycle/contracts.md`, section 5B).",
	)
	runtimeIdentity := compactDocSection(t, contractsRaw, "## 10. Runtime Identity Handoff Contract", "## 11. Temporary Compatibility Edges")
	assertContainsAll(t, "runtime identity contract F1 pointer", runtimeIdentity,
		"The next slice, F1, is decided and recorded in section 11 of `runtime_identity_handoff.md`",
		"No run has a workload identity today. The next slice, F1,",
		"`named_workload_identities.md` says how it is built, step by step. WI-3e brings identities to ES; until then this section describes current behavior.",
	)

	admissionModel := compactText(mustRead(t, ".docs/execution_lifecycle/es_execution_admission_model.md"))
	assertContainsAll(t, "admission model workload grants", admissionModel,
		"The workload-grant follow-up to C6 is decided in Workstream F slice F1",
		"These grants add no policy language: the guardrails for configurable inputs below apply to them unchanged.",
		"Do not let workload grants become prefix, glob or regex matching, Boolean rule logic, a publisher-requested identity, an identity claim in signed evidence, a switch that turns grants off, or a path for ES to create SPIRE entries, Vault roles or Vault policies.",
	)

	configuration := compactText(mustRead(t, ".docs/system_overview/configuration.md"))
	assertContainsAll(t, "configuration workload grants", configuration,
		"`admission_policy.workload_grants` is ES deployment/admin configuration for the owner's workload grants (Workstream F slice F1)",
		"each keyed on publisher principal (the AGS caller that published the artifact), caller principal (the ES caller, as ES authenticated it over mTLS), evidence signer key ID, artifact type and runtime profile.",
		"A run whose signed evidence requests the network needs a rule that names its publisher and its caller and grants an egress lane, and is otherwise refused with `403 network_access_not_granted`. The signed request alone gives no network.",
		"A rule's `caller_principal` must be a caller that `authorization.allowed_spiffe_path_prefixes` admits, and both principals need at least two path segments. Neither may be a workload identity: workload identities are never callers (`contracts.md` section 3A).",
		"A prefix whose first segment is `user`, in any letter case, gets no grant: a person's caller gets a network only where the owner writes a rule that names it.",
		"ES reads `es.json` with exact keys: it refuses a key repeated in one object and a key that matches a field only in another letter case, anywhere in the file. `scripts/10_health_check.sh` refuses a repeated key anywhere too, and a key in another letter case along the path it reads (`admission_policy`, `workload_grants`, `rules`, `egress_lane`). So for every file ES starts with, it reports the lanes ES reads; for a file ES refuses only for a key elsewhere, it still prints its line.",
		"No setting turns grants off: a configuration without grants admits only runs that request no network.",
		"A rule's `signer_key_id` must be `verification.provenance.key_id`, the only key ES admits artifact evidence from, and its `runtime_profile` must be `static-script/default` or `agent/v1`.",
		"Today's grants, written by the example configurations, `scripts/72_supported_local_setup.sh` and the Remote Alpha ES upgrade (`scripts/internal/remote_alpha_upgrade_es.py migrate-config`), give the lane `unrestricted` to `static-script` runs on `static-script/default`, and none to runs on `agent/v1`, for each `<prefix>` in `authorization.allowed_spiffe_path_prefixes`, where `spiffe://execution.internal/<prefix>` is both the publisher and the caller, signed with the provenance key.",
		"While any rule grants the lane `unrestricted`, readiness reports `workload_egress_unrestricted=true`: `scripts/10_health_check.sh` prints that line in its \"workload grants\" section.",
		"A Remote Supported-Host Alpha box from before WI-3b still has the SPIRE entry of the shared identity, `spiffe://execution.internal/workload` with the selectors `unix:uid:0` plus `unix:gid:0`, and scripts for that box still check it. That selector set is broad across root-owned processes. Current ES uses the entry for no run, and it must be deleted before a run gets an identity again. Workstream F slice F1 replaces it (`.docs/system_overview/runtime_identity_handoff.md`, section 11): one entry per named workload with the selectors `docker:label:execution-substrate.workload-identity:<name>` and `unix:uid:0`, and no entry that matches every root process.",
	)

	remoteAlpha := compactText(mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md"))
	assertContainsAll(t, "remote alpha F1 pointers", remoteAlpha,
		"F1 keeps its container rules as a second wall under the egress lanes",
		"replaces it with one entry per named workload, selected by a Docker container label and `unix:uid:0`, and one Vault role and policy per name.",
	)
}

// The parts of F1 land in separate pull requests. While a part has not
// landed, PLANS.md and .docs/ say so in status sentences; the pull request
// that lands a part puts one of its markers into ES Go code and moves its
// status sentences to the current rule in the same change. Every status
// sentence about F1 that scanF1StatusSentences finds must be listed,
// exactly as it reads, in f1StatusSentences with the parts it speaks for, so
// a reworded or added status sentence fails until it is classified.
var f1PartMarkers = map[string][]string{
	"network grants (WI-2)": {
		"network_access_not_granted",
		"execution-substrate.admission.network-grant/v1",
		"workload_grants",
	},
	"identity grants (WI-3e)": {
		"workload_identity_not_granted",
		"execution-substrate.admission.workload-identity-grant/v1",
		"execution-substrate.workload-identity",
	},
	"caller refusal (WI-3a)": {
		"workload identities are never callers",
	},
}

var f1StatusSentences = []struct {
	file     string
	sentence string
	parts    []string
}{
	{standingWorkstreamsPath, "The network policy is implemented; the identity policy is not yet implemented.",
		[]string{"identity grants (WI-3e)"}},
	{standingWorkstreamsPath, "Its caller refusal (WI-3a), its network grants (WI-2) and the end of the shared identity (WI-3b) are implemented; the rest is not yet implemented.",
		[]string{"identity grants (WI-3e)"}},
	{standingWorkstreamsPath, "Until the others land, ES refuses a configuration that names an identity.",
		[]string{"identity grants (WI-3e)"}},
	{"PLANS.md", "Until WI-3f, ES refuses to start when a grant gives it an egress lane that reaches the workload-zone Vault.",
		[]string{"identity grants (WI-3e)"}},
	{"PLANS.md", "- Until WI-3e, no service reads or accepts a workload-zone Vault configuration.",
		[]string{"identity grants (WI-3e)"}},
	{"PLANS.md", "- From WI-3e on, its reference and schema are explicit, ES checks the reference at startup before it serves a run that needs it, ARS owns only the blob, and ES is only the consumer.",
		[]string{"identity grants (WI-3e)"}},
	{".docs/execution_lifecycle/contracts.md", "The network policy is implemented; the identity policy is not yet implemented and lands with WI-3e.",
		[]string{"identity grants (WI-3e)"}},
	{".docs/execution_lifecycle/contracts.md", "The identity part is decided and not yet implemented; it lands with WI-3e (`.docs/system_overview/named_workload_identities.md`, section 2).",
		[]string{"identity grants (WI-3e)"}},
	{".docs/execution_lifecycle/contracts.md", "Until then no run has a workload identity, whatever its runtime profile (section 14).",
		[]string{"identity grants (WI-3e)"}},
	{".docs/execution_lifecycle/contracts.md", "No runtime profile needs a credential today, so a run that requests no network needs no grant.",
		[]string{"identity grants (WI-3e)"}},
	{".docs/execution_lifecycle/contracts.md", "- Until WI-3f, ES startup refuses every rule whose `runtime_profile` is `agent/v1` and whose `egress_lane` names a lane with `reaches_workload_vault=true`, whether or not `execution.runtime_profiles.agent.enabled` is set.",
		[]string{"identity grants (WI-3e)"}},
	{".docs/execution_lifecycle/contracts.md", "- Until WI-3e, ES startup refuses `workload_identities` and a rule's `workload_identity` as unknown keys, so no configuration can name an identity that ES would not give.",
		[]string{"identity grants (WI-3e)"}},
	{".docs/execution_lifecycle/contracts.md", "Until WI-3e, nothing acts on them: the only lane, `unrestricted`, is realized as the network mode signed `network_access` already selects.",
		[]string{"identity grants (WI-3e)"}},
	{".docs/execution_lifecycle/contracts.md", "- The supervisor starts no identity helper.",
		[]string{"identity grants (WI-3e)"}},
	{".docs/execution_lifecycle/contracts.md", "- ES configuration has no setting for an identity.",
		[]string{"identity grants (WI-3e)"}},
	{".docs/execution_lifecycle/es_execution_admission_model.md", "It adds two built-in ES policies that read owner grants from ES deployment/admin config, `admission_policy.workload_grants`: `execution-substrate.admission.network-grant/v1` (reason code `network_access_not_granted`, implemented by WI-2) and `execution-substrate.admission.workload-identity-grant/v1` (reason code `workload_identity_not_granted`, lands with WI-3e).",
		[]string{"identity grants (WI-3e)"}},
	{".docs/system_overview/configuration.md", "It lands with WI-3e (`.docs/system_overview/named_workload_identities.md`), which brings its settings.",
		[]string{"identity grants (WI-3e)"}},
	{".docs/system_overview/configuration.md", "- Until WI-3f, ES refuses to start when a rule for `agent/v1` grants an egress lane with `reaches_workload_vault=true`.",
		[]string{"identity grants (WI-3e)"}},
	{".docs/system_overview/configuration.md", "- The registered workload identity names (`workload_identities`) and a rule's `workload_identity` land with WI-3e; until then ES refuses both as unknown keys.",
		[]string{"identity grants (WI-3e)"}},
	{".docs/system_overview/contracts.md", "WI-3e brings identities to ES; until then this section describes current behavior.",
		[]string{"identity grants (WI-3e)"}},
	{".docs/system_overview/contracts.md", "A run gets one only through a workload grant that names an identity, and ES refuses a configuration with such a grant until WI-3e.",
		[]string{"identity grants (WI-3e)"}},
	{".docs/system_overview/remote_supported_host_alpha.md", "It lands with WI-3, with a box run and scripted rollback.",
		[]string{"identity grants (WI-3e)"}},
	{".docs/system_overview/runtime_identity_handoff.md", "This part is implemented: WI-3b landed it, and until WI-3e it holds for every run, because no rule can name an identity (`.docs/execution_lifecycle/contracts.md`, section 14).",
		[]string{"identity grants (WI-3e)"}},
	{namedWorkloadIdentitiesDoc, "ES refuses to start when a grant gives the runtime profile for agents, `agent/v1`, such a lane, and that refusal stays until WI-3f.",
		[]string{"identity grants (WI-3e)"}},
	{namedWorkloadIdentitiesDoc, "So from WI-3e on, ES sets the label on every run, and leaves it empty for a run without an identity.",
		[]string{"identity grants (WI-3e)"}},
	{namedWorkloadIdentitiesDoc, "Nothing else on this page is implemented.",
		[]string{"identity grants (WI-3e)"}},
}

type f1StatusSentence struct {
	file     string
	sentence string
}

var (
	f1StatusPhrase = regexp.MustCompile(`not yet implemented|\b(?:[Ll]ands? with|[Uu]ntil|[Ff]rom|[Ww]hen) WI-(?:2|3[a-g]?)\b|\b[Uu]ntil (?:then|it lands)\b`)
	f1Term         = regexp.MustCompile(`WI-|\bF1\b|[Ww]orkload grant|workload_grants|[Ww]orkload identit`)
)

// scanF1StatusSentences returns every sentence of PLANS.md and .docs/ that
// says a part of F1 has not landed: a sentence with a status phrase ("not
// yet implemented", "lands with", "until", "from" or "when" followed by
// WI-2, WI-3 or a step of WI-3, "until then" or "until it lands") in a Markdown
// paragraph, list item or table row that mentions F1. A sentence is read
// within its block. Other phrasings, and status text about WI-4 and WI-5,
// are outside its scope; f1StatusSentences lists the status sentences of the
// design of named workload identities by hand.
func scanF1StatusSentences(t *testing.T) []f1StatusSentence {
	t.Helper()
	files := []string{"PLANS.md"}
	err := filepath.WalkDir(".docs", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && strings.HasSuffix(path, ".md") {
			files = append(files, filepath.ToSlash(path))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk .docs: %v", err)
	}
	var found []f1StatusSentence
	for _, file := range files {
		for _, block := range markdownBlocks(mustRead(t, file)) {
			block = compactText(block)
			if !f1Term.MatchString(block) {
				continue
			}
			for _, sentence := range strings.SplitAfter(block, ". ") {
				sentence = strings.TrimSpace(sentence)
				if f1StatusPhrase.MatchString(sentence) {
					found = append(found, f1StatusSentence{file: file, sentence: sentence})
				}
			}
		}
	}
	return found
}

// markdownBlocks splits Markdown into paragraphs, list items, table rows and
// headings.
func markdownBlocks(doc string) []string {
	var blocks []string
	var current []string
	flush := func() {
		if len(current) > 0 {
			blocks = append(blocks, strings.Join(current, " "))
			current = nil
		}
	}
	for _, line := range strings.Split(doc, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "":
			flush()
		case strings.HasPrefix(trimmed, "#"), strings.HasPrefix(trimmed, "|"):
			flush()
			blocks = append(blocks, trimmed)
		case strings.HasPrefix(trimmed, "- "), strings.HasPrefix(trimmed, "* "), orderedListItem.MatchString(trimmed):
			flush()
			current = append(current, trimmed)
		default:
			current = append(current, trimmed)
		}
	}
	flush()
	return blocks
}

var orderedListItem = regexp.MustCompile(`^[0-9]+\. `)

// TestF1StatusSentencesAreAllClassified fails on a status sentence about F1
// that f1StatusSentences does not list, so a reworded or new one cannot
// escape TestF1StatusSentencesSayNotYetLandedOnlyWhileTrue.
func TestF1StatusSentencesAreAllClassified(t *testing.T) {
	for _, found := range scanF1StatusSentences(t) {
		classified := false
		for _, known := range f1StatusSentences {
			classified = classified || (known.file == found.file && found.sentence == known.sentence)
		}
		if !classified {
			t.Errorf("%s: status sentence %q is not listed in f1StatusSentences with the parts of F1 it speaks for", found.file, found.sentence)
		}
	}
	for _, known := range f1StatusSentences {
		if len(known.parts) == 0 {
			t.Errorf("%s: status sentence %q names no part of F1", known.file, known.sentence)
		}
		for _, part := range known.parts {
			if len(f1PartMarkers[part]) == 0 {
				t.Errorf("%s: status sentence %q names the unknown part %q", known.file, known.sentence, part)
			}
		}
	}
}

// TestF1StatusSentencesSayNotYetLandedOnlyWhileTrue fails while a status
// sentence is still in its document and a marker of a part it speaks for is
// already in ES Go code: the pull request that lands a part moves that
// part's status sentences to the current rule in the same change.
// It also fails when a listed sentence is no longer in its document although
// none of its parts has landed: otherwise a reworded sentence that the scan
// does not find would drop out of the check unseen.
func TestF1StatusSentencesSayNotYetLandedOnlyWhileTrue(t *testing.T) {
	landed := landedF1Parts(t)
	for _, known := range f1StatusSentences {
		if !strings.Contains(compactText(mustRead(t, known.file)), known.sentence) {
			partLanded := false
			for _, part := range known.parts {
				partLanded = partLanded || landed[part] != ""
			}
			if !partLanded {
				t.Errorf("%s no longer says %q, and none of its parts has landed: list the sentence as it reads now", known.file, known.sentence)
			}
			continue
		}
		for _, part := range known.parts {
			if evidence, ok := landed[part]; ok {
				t.Errorf("%s still says %q, but the %s part has landed (%s): move that part's status sentences to the current rule in the same change", known.file, known.sentence, part, evidence)
			}
		}
	}
}

// landedF1Parts returns the parts of F1 that ES Go code already implements,
// each with the file that shows it.
func landedF1Parts(t *testing.T) map[string]string {
	t.Helper()
	landed := map[string]string{}
	for _, root := range []string{"es", "internal", "cmd"} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			data := mustRead(t, path)
			for part, markers := range f1PartMarkers {
				for _, marker := range markers {
					if _, seen := landed[part]; !seen && strings.Contains(data, marker) {
						landed[part] = fmt.Sprintf("%s names %q", path, marker)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
	return landed
}

// noRunHasAnIdentity finds the ways in which the pages say that no run has a
// workload identity today.
var noRunHasAnIdentity = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bno run has (?:a workload |an )?identity\b`),
	regexp.MustCompile(`(?i)\bno run has (?:one|these paths|today)\b`),
	regexp.MustCompile(`(?i)\bno run (?:gets|uses) the (?:raw )?(?:SPIRE|helper)\b`),
	regexp.MustCompile(`(?i)\bno run starts\b`),
	regexp.MustCompile(`(?i)\bhands no run an identity\b`),
	regexp.MustCompile(`(?i)\bES gives no run\b`),
	regexp.MustCompile(`(?i)\btoday is every run\b`),
	regexp.MustCompile(`(?i)\bholds for every run today\b`),
	regexp.MustCompile(`(?i)\bthe run has no (?:workload )?identity\b`),
	regexp.MustCompile(`(?i)\bno service and no helper calls SPIRE\b`),
	regexp.MustCompile(`(?i)\bA run gets no identity\b`),
}

// noIdentityStatements returns every sentence of the pages that
// noRunHasAnIdentity finds, and how often each expression found one.
func noIdentityStatements(pages map[string]string) ([]string, []int) {
	var statements []string
	hits := make([]int, len(noRunHasAnIdentity))
	paths := make([]string, 0, len(pages))
	for path := range pages {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		for _, block := range markdownBlocks(pages[path]) {
			for _, sentence := range strings.SplitAfter(compactText(block), ". ") {
				found := false
				for i, expression := range noRunHasAnIdentity {
					if expression.MatchString(sentence) {
						hits[i]++
						found = true
					}
				}
				if found {
					statements = append(statements, path+": "+strings.TrimSpace(sentence))
				}
			}
		}
	}
	return statements, hits
}

// TestDocsSayNoRunHasAnIdentityOnlyWhileTrue makes WI-3e correct every page
// that tells a reader no run has a workload identity. Many pages say it in
// passing, so this test finds the sentences instead of listing them.
func TestDocsSayNoRunHasAnIdentityOnlyWhileTrue(t *testing.T) {
	files, _ := repositoryFiles(t)
	pages := map[string]string{}
	for _, path := range files {
		if strings.HasSuffix(path, ".md") && !strings.HasPrefix(path, ".docs/history/") {
			pages[path] = mustRead(t, path)
		}
	}
	statements, hits := noIdentityStatements(pages)
	if evidence, ok := landedF1Parts(t)["identity grants (WI-3e)"]; ok {
		for _, statement := range statements {
			t.Errorf("identity grants have landed (%s), but a page still says no run has an identity: %s", evidence, statement)
		}
		return
	}
	for i, count := range hits {
		if count == 0 {
			t.Errorf("no page has a sentence that %q finds: change the expression with the sentence it was for", noRunHasAnIdentity[i])
		}
	}
}

// A list of allowed hosts and ports limits where a run connects, not what it
// sends, and both places that describe a run's network say so.
func TestAllowedHostListsLimitConnectionsNotWhatARunSends(t *testing.T) {
	configuration := compactText(mustRead(t, ".docs/system_overview/configuration.md"))
	assertContainsAll(t, "configuration workload grants allowed host list", configuration,
		"- A list of allowed hosts and ports limits where a run connects, not what it sends:",
		"a program that may talk to a site where anyone can store something, such as a code host, can send data there.",
		"Allow such a host only for runs that hold nothing secret.",
		"ES has no such list yet (WI-4).",
	)
	lifecycle := mustRead(t, ".docs/execution_lifecycle/contracts.md")
	grants := compactDocSection(t, lifecycle, "## 5B. Workload grants contract", "## 6. Submit contract")
	assertContainsAll(t, "workload grants allowed host list", grants,
		"- A list of allowed hosts and ports limits where a run connects, not what it sends:",
		"a program that may talk to a site where anyone can store something, such as a code host, can send data there.",
		"Allow such a host only for runs that hold nothing secret.",
		"ES has no such list yet (WI-4).",
	)
}
