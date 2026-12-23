package executionsubstrate_test

import (
	"strings"
	"testing"
)

// The Workstream D decision record accepts a direction for ES's admission
// policy that the rules of ES Admission Policy Layer v0 used to forbid: rules
// in Cedar that ES evaluates itself, rules the owner signs, and an ES-owned
// record of each admission decision. ES has the record, whose contract
// decision_record_docs_contract_test.go pins. The tests below pin where the
// docs accept the three, that they say neither kind of rules is implemented,
// and what stays excluded.

// policyLayerRecordLink and policyLayerRecordLinkFromStandingRules are the
// links to that record from the docs' other folders and from a file beside it.
const (
	policyLayerRecordLink                  = "[Workstream D decision record](../standing_rules/workstream_decisions.md#workstream-d-decision-record)"
	policyLayerRecordLinkFromStandingRules = "[Workstream D decision record](workstream_decisions.md#workstream-d-decision-record)"
)

// policyLayerRecordBullets are the policy layer's bullets in the Workstream D
// decision record, whole and in order.
var policyLayerRecordBullets = []string{
	"- ES policy layer (accepted direction, partly implemented): ES gets an admission policy that the owner sets, in place of ES Admission Policy Layer v0. " +
		"It needs three things that C6 must not add: rules in the Cedar policy language, rules that the owner signs, and an ES-owned record of each admission decision. " +
		"Each comes in its own change, contract first, under the conditions below. The record of admission decisions waited for neither of the others: " +
		"ES has it, and records v0's decisions in it. The first rules that the owner signs may be today's workload grants, unchanged, before any Cedar rule. " +
		"Today ES has neither Cedar rules nor signed ones: its admission policies are built in, and what the owner sets for them is unsigned ES deployment/admin configuration.",
	"- Cedar rules: ES evaluates them itself, in its own process, with the Go library `cedar-go`. A rule can only permit, and ES refuses a request that no rule permits. " +
		"An error in any rule refuses the whole request, because Cedar alone would skip that rule and decide from the others. " +
		"ES's fixed safety checks stay in Go, and no rule can change one, turn one off or overrule its refusal. " +
		"The change that brings Cedar rules lists those checks, and v0's two content policies are not among them. " +
		"Whether the owner writes Cedar or fills in a table that is turned into Cedar is open.",
	"- Owner-signed rules: ES uses rules only after it has verified the owner's signature on them. " +
		"No request, caller, publisher or other service can supply, select or change a rule. The signed format and how signed rules reach ES are open.",
	"- Decision record: " +
		"ES records every admission decision it makes on a `:prepare` or a `:submit`, each refusal as well as each admit, in its installation database (`.docs/execution_lifecycle/contracts.md`, section 5C). " +
		"The record is evidence and gives no permission: " +
		"ES never reads it to admit or refuse a request or to answer a resent one, so a recorded admit permits nothing and no delivery of a keyed submit is judged by it. " +
		"It says what ES decided and nothing about what the run did afterwards, so it is not a broad ES lifecycle store. " +
		"That store stays prohibited, and Nomad stays the lifecycle authority. The record never holds a secret, payload text, a configured literal or matched content. " +
		"ES admits nothing that it cannot record: when an entry cannot be written it answers 503 `decision_record_unavailable`, because an admission without a trace is what the record is there to rule out. " +
		"ES deletes no entry; the owner reads and trims the record on the host, with ES stopped. " +
		"A route that serves the record, who else may read it, and a signature of ES over it are open.",
	"- Cedar rules and reliable submit: the reliable-submit admission content holds the built-in policy set and accepts no other evaluator (`.docs/execution_lifecycle/reliable_submit_operational_handoff.md`, section 3, \"Admission content, digest, token and view\"). " +
		"The change that brings Cedar rules into ES defines there how they enter that content, so that what is hashed stays what is enforced.",
	"- Still excluded from ES: an external policy-decision or evaluator service, evaluator injection, OPA/Rego, any language other than Cedar for the rules ES evaluates, CGS `id.conf` reuse, user-defined reason codes and user-defined API messages. " +
		"The inputs of v0, its literal entries and the workload grants, keep exact matching.",
}

// TestPolicyLayerDirectionIsRecordedInPlansAndTheDecisionRecord pins the
// direction in the two places that own it: Workstream D in PLANS.md and the
// Workstream D decision record.
func TestPolicyLayerDirectionIsRecordedInPlansAndTheDecisionRecord(t *testing.T) {
	workstreamD := compactDocSection(t, mustRead(t, "PLANS.md"), "### Workstream D - Policy And Authorization Reset", "### Workstream E - Lookup And Config Indirection Reset")
	assertContainsAll(t, "PLANS Workstream D", workstreamD,
		"- Give ES an admission policy the owner sets: rules in Cedar that the owner signs and ES evaluates itself, and an ES-owned record of each admit and each refusal. "+
			"The record is implemented (`.docs/execution_lifecycle/contracts.md`, section 5C), the rules are not; the conditions, and what stays excluded, are in the Workstream D decision record.",
		"- `es/admission/`, for ES's own admission policy",
		"- ES admits a run only under rules the owner signed, and keeps a record of each admission decision.",
	)

	assertContainsAll(t, "Workstream D decision record", workstreamRecord(t, "D"),
		strings.Join(policyLayerRecordBullets, " ")+" - Workstream D checkpoint:",
		"The ES policy layer above belongs to the policy-input seam, which stays reopened until that layer is implemented.",
	)

	c6 := workstreamRecord(t, "C")
	assertContainsAll(t, "Workstream C decision record", c6,
		"C6 must not add OPA/Rego, Cedar or another DSL, customer regex configuration, CGS `id.conf` reuse, signed policy bundles, "+
			"an external policy-decision service, durable policy-decision storage, CP prompt/workspace parsing, workspace archive decoding, "+
			"binary payload inspection, retained bundle scanning, support-bundle scanning, or raw payload/matched-content disclosure.",
		"The Workstream D decision record accepts three of these, each in its own change and under its own conditions: "+
			"Cedar rules, rules the owner signs, and a record of ES's admission decisions. ES has the record, for v0's decisions, and neither kind of rules.",
	)
}

// TestPolicyLayerDirectionReachesTheDocsThatForbadeIt pins the docs that kept
// an engine, signed rules and stored decisions out of ES. Each keeps the ban
// for v0 itself, names what the decision record accepts, and says that the
// record is implemented, for v0's decisions, and the two kinds of rules are
// not.
func TestPolicyLayerDirectionReachesTheDocsThatForbadeIt(t *testing.T) {
	const accepts = "The " + policyLayerRecordLink + " accepts three additions, each in its own change: " +
		"Cedar rules that ES evaluates itself, rules that the owner signs and an ES-owned record of each admission decision. " +
		"The record is implemented, for v0's decisions ("
	const inTheContracts = "`.docs/execution_lifecycle/contracts.md`, section 5C). The two kinds of rules are not"

	systemContracts := compactText(mustRead(t, ".docs/system_overview/contracts.md"))
	assertContainsAll(t, "system contracts", systemContracts,
		"not a CGS/EGS policy-language redesign, OPA/Rego surface, DSL, customer regex configuration, signed policy-bundle system, "+
			"external policy service, or durable policy-decision store. "+accepts+inTheContracts+".",
		"- The long-term ES admission policy model is explicitly reopened in `PLANS.md` (Workstream D). ## 8. EGS Policy Contract",
		"- The ES request model, payload-resolution path, and scheduler handoff shape. - The long-term ES admission policy model. - The EGS runtime-trust form",
	)

	boundaries := compactText(mustRead(t, ".docs/system_overview/boundaries.md"))
	assertContainsAll(t, "system boundaries", boundaries,
		"or import CGS `id.conf`, OPA/Rego, a DSL, customer regex config, signed policy bundles, an external policy service, "+
			"or durable policy-decision storage into ES. "+accepts+inTheContracts+", and an external policy service stays excluded.",
		"- The long-term ES request model and package-resolution shape - The long-term ES admission policy model - The current division",
		"- ES admission surface and runtime package boundary, including prepare/submit partitioning, the admission policy model and package-resolution assumptions",
	)

	lifecycleContracts := compactText(mustRead(t, ".docs/execution_lifecycle/contracts.md"))
	assertContainsAll(t, "lifecycle contracts", lifecycleContracts,
		accepts+"section 5C). The two kinds of rules are not, and no contract in this document includes them.",
		"- No ES-owned lifecycle-state store - No route or field that shows the record of ES's admission decisions (section 5C) - No retry",
	)

	model := compactText(mustRead(t, ".docs/execution_lifecycle/es_execution_admission_model.md"))
	assertContainsAll(t, "ES admission model", model,
		"| Long-term ES admission policy model | `reopened seam` | C6 proves only a replaceable ES-owned policy seam and one built-in bounded content policy. "+
			accepts+"[contracts](contracts.md), section 5C); the two kinds of rules are not. "+
			"What that decision record leaves open stays open, and so do customer policy distribution, CGS/EGS policy redesign and the audit model. "+
			"An external policy service stays excluded. |",
		"- Do not let ES Admission Policy Layer v0 become OPA/Rego, a DSL, customer regex config, CGS `id.conf`, signed policy bundles, "+
			"external policy decision service, or durable policy-decision storage by drift. "+
			"What the Workstream D decision record accepts comes in its own changes and under that record's conditions. "+
			"The record of ES's admission decisions is one of these ([contracts](contracts.md), section 5C): it records v0's decisions and takes no part in them. "+
			"Do not let ES read it to decide anything, and do not add to it what a run did.",
	)
	assertContainsNone(t, "ES admission model", strings.ToLower(model),
		"it does not settle a broad policy language",
	)

	assertContainsAll(t, "MVP non-claims", compactDocSection(t, mustRead(t, ".docs/mvp.md"), "The current MVP does not claim:", "## Surface classes"),
		"- Cedar rules, or rules that the owner signs: the "+
			"[Workstream D decision record](standing_rules/workstream_decisions.md#workstream-d-decision-record) "+
			"accepts them, each in its own change, and neither is implemented",
		"- the record of ES's admission decisions as proof to anyone but the owner: the user ES runs as, and root, can write a new one, "+
			"which only a hash kept elsewhere shows ([contracts](execution_lifecycle/contracts.md), section 5C)",
	)
}

// TestCedarIsNotADependencyWhileTheDocsSayNotImplemented ties "the two kinds
// of rules are not" to the code. ES can evaluate Cedar rules only once go.mod
// requires a Cedar module. The change that adds one brings the contract for
// the rules with it, and updates the sentences the tests above pin.
func TestCedarIsNotADependencyWhileTheDocsSayNotImplemented(t *testing.T) {
	if strings.Contains(strings.ToLower(mustRead(t, "go.mod")), "cedar") {
		t.Error("go.mod names a Cedar module, but PLANS.md and .docs/ say Cedar rules are not implemented: update them, and policy_layer_docs_contract_test.go, in the same change")
	}
}

// TestContentPoliciesAreNotDescribedAsProtection pins what the docs say the
// two content policies of ES Admission Policy Layer v0 check, and that this
// is not protection. TestContentPoliciesCheckNoMoreThanTheDocsSay, in
// es/admission, holds the code to the same words.
func TestContentPoliciesAreNotDescribedAsProtection(t *testing.T) {
	assertContainsAll(t, "Workstream C decision record", workstreamRecord(t, "C"),
		"one built-in selected-pattern static-script content policy to prove the seam. "+
			"That content policy is not protection: it knows two spellings of one command in one file.",
	)

	lifecycleContracts := compactText(mustRead(t, ".docs/execution_lifecycle/contracts.md"))
	assertContainsAll(t, "lifecycle contracts", lifecycleContracts,
		"one built-in selected-pattern static-script content policy. That content policy is not protection (section 5).",
	)
	assertContainsAll(t, "lifecycle contracts section 5", compactDocSection(t, mustRead(t, ".docs/execution_lifecycle/contracts.md"), "\n## 5. Prepare contract\n", "\n## 5A. "),
		"and safe deny message `destructive shell command denied by admission policy`. "+
			"It refuses two spellings of one command in the text of one file, the package's top-level `entrypoint`. "+
			"It is not protection: other spellings of that command pass, for example with its flags written apart, and so does that command in any other file. "+
			"The reason code and the message name more than the policy checks.",
		"and safe deny message `static script content denied by admission policy`. "+
			"It compares exact text in the same one file and is not protection either: a script that does the same with other text passes.",
	)

	model := compactText(mustRead(t, ".docs/execution_lifecycle/es_execution_admission_model.md"))
	assertContainsAll(t, "ES admission model", model,
		"The policy claim is only that ES refuses two spellings of one destructive shell command in the text of one file, the package's top-level `entrypoint`. "+
			"That is not protection: other spellings of the command pass, for example with its flags written apart, and so does the command in any other file. "+
			"The reason code and the message name more than the policy checks. "+
			"It is not universal malware detection",
		"This policy is not protection either: it compares exact text in the same one file, so a script that does the same with other text passes.",
		"- Do not describe either content policy as protection, and do not count a script as checked because a content policy admitted it.",
	)
	assertContainsNone(t, "ES admission model", strings.ToLower(model),
		"rejects selected destructive shell-pattern content",
	)

	assertContainsAll(t, "configuration", compactText(mustRead(t, ".docs/system_overview/configuration.md")),
		"- this policy compares exact text in one file, the package's top-level `entrypoint`, and is not protection: "+
			"a script that does the same with other text, or from another file, passes",
	)

	mvpRaw := mustRead(t, ".docs/mvp.md")
	assertContainsAll(t, "MVP non-claims", compactDocSection(t, mvpRaw, "The current MVP does not claim:", "## Surface classes"),
		"- either content policy of ES Admission Policy Layer v0 as protection: each compares text in one file, and a script that does the same with other text passes",
	)
	assertContainsAll(t, "MVP ES Admission Policy Layer v0 row", compactText(mvpRaw),
		"one built-in configured static-script literal-deny policy whose inputs come only from ES deployment/admin config. Neither content policy is protection.",
	)
}

// TestAdmissionDecisionRecordIsNoLifecycleStoreAndNoClaim pins the two rules
// the record of admission decisions must not weaken: the ban on a
// broad ES lifecycle store, and reliable submit's rule that a stored claim,
// and nothing else ES keeps, answers a resent delivery.
func TestAdmissionDecisionRecordIsNoLifecycleStoreAndNoClaim(t *testing.T) {
	assertContainsAll(t, "admission and custody standing rules", compactText(mustRead(t, standingAdmissionRulesPath)),
		"and the prohibition on a broad ES lifecycle store. "+
			"The record of ES's admission decisions that the "+policyLayerRecordLinkFromStandingRules+" accepts is not such a store: "+
			"it says what ES decided, not what a run did (`.docs/execution_lifecycle/contracts.md`, section 5C).",
	)
	assertContainsAll(t, "submit and recovery section 18", compactText(mustRead(t, ".docs/execution_lifecycle/submit_idempotency_correlation_and_recovery.md")),
		"A refusal that stores nothing speaks for that delivery only.",
		"waits for every answer before it uses a new key. "+
			"\"Stored\" here means stored as a claim. "+
			"The record of admission decisions ([contracts](contracts.md), section 5C) holds no claim, and ES judges no delivery by it. "+
			"The change that wires the keyed path stores an entry there for each delivery that ES admits or refuses, not for one that a stored claim answers.",
	)
	assertContainsAll(t, "persistence ADR", compactText(mustRead(t, ".docs/execution_lifecycle/reliable_submit_persistence_and_concurrency.md")),
		"no Allow bit, permit or per-claim verdict is stored",
		"neither a read-only observation nor a historical Allow bit confers a sender",
	)
}
