package executionsubstrate_test

import (
	"strings"
	"testing"
)

const submitRecoveryDoc = ".docs/execution_lifecycle/submit_idempotency_correlation_and_recovery.md"

// reliableSubmitWiringSelectionRequired lists the sentences of section 18 of
// the submit and recovery document that carry a safety or owner decision of
// the B1 wiring program. Each must appear exactly once in the section.
var reliableSubmitWiringSelectionRequired = []string{
	"Status: selection only.",
	"`execution-substrate.reliable-submit-response/v1`",
	"`submission_outcome` takes `accepted`, `pending` or `unknown`",
	"a `run_id` is disclosed only to the same authorized caller and only after assignment",
	"| accepted, exact replay | 202 | `submission_outcome: accepted` with the receipt | yes | none |",
	"| pending | 202 | `submission_outcome: pending` | after assignment | resend the same body and key |",
	"| ambiguous | 202 | `submission_outcome: unknown` | after assignment | resend the same body and key; never send the same work under a new key without checking |",
	"| provably not accepted: Nomad answered 401 or 403 to the registration | 502 | code `submission_rejected`, `submission_outcome: rejected` (names pending owner confirmation) | no | a new key once ES's Nomad access is fixed |",
	"| conflict | 409 | code `submit_key_conflict` | no | a new key for different work |",
	"| expired or unavailable correlation | 410 | code `submit_key_expired` | no | check before sending the work under a new key |",
	"| unauthorized | the current caller-authorization refusal | no claim disclosed | no | none |",
	"503 `reliable_submit_unavailable`; the same body and key may be resent",
	"a full claim store or tombstone set: 503 `reliable_submit_capacity_exhausted`",
	"422 `reliable_submit_shape_unsupported`",
	"a first delivery that ordinary resolution refuses: the code ordinary submit names for that refusal",
	"nothing is stored",
	"Its one recovery mode is `resend`; there is no query route.",
	"There is no enable configuration key: commissioning is the switch",
	"The keyed request names its installation in `reliable_submit.installation`",
	"A key that names another installation answers `submit_key_expired`",
	"`reliable_submit.state_dir`",
	"`reliable_submit.retention_days`",
	"Every new run records its submitter, and status, logs, result and cancel answer only that caller.",
	"The first native target is the Remote Alpha host (Ubuntu 24.04, linux/amd64) instead of supported-local arm64.",
	"Claim and tombstone caps are configured; the proof's four claims do not carry over.",
	"The retention window must exceed Nomad's job and evaluation garbage-collection thresholds",
	"Tombstones are kept for the life of the installation and answer `submit_key_expired`.",
	"a tombstone is never deleted to make room",
	"Expiry is never proof that no execution existed, and a key is never reused.",
	"ES re-observes Nomad inside the request, with reads only, within a fixed budget before it answers",
	"records a receipt on positive proof only",
	"It sends nothing and adds no claim",
	"neither a lifecycle store nor a capability probe",
	"Where ES proves that no request byte reached Nomad, because no connection was ever obtained",
	"may dispatch again under a new first marker with the same `run_id` and job ID",
	"After any answer that leaves acceptance uncertain, ES never sends the registration again (section 9).",
	"ES refuses to cancel a keyed run whose receipt it cannot record",
	"ES refuses a submit body without `reliable_submit` with HTTP 400 `submit_key_required`.",
	"Until that change, the current-behavior statements of section 13 hold.",
}

// reliableSubmitWiringSelectionForbidden lists wordings that would weaken a
// selection; none may appear in section 18.
var reliableSubmitWiringSelectionForbidden = []string{
	"reliable_submit.enabled",
	"falls back to unkeyed",
	"sends the registration again after",
	"tombstone may be deleted",
	"key may be reused",
}

func reliableSubmitWiringSelectionRule(section string) bool {
	for _, s := range reliableSubmitWiringSelectionRequired {
		if strings.Count(section, s) != 1 {
			return false
		}
	}
	for _, s := range reliableSubmitWiringSelectionForbidden {
		if strings.Contains(section, s) {
			return false
		}
	}
	return true
}

// reliableSubmitWiringHandoffRequired lists the selected commissioning answers
// in section 8 of the operational handoff document.
var reliableSubmitWiringHandoffRequired = []string{
	"Selected answers. The B1 wiring program",
	"Each answer lands in its own change before the commissioning change adds the one startup reference; until then the gate stands unchanged.",
	"`CP-ROLLBACK`: a new, versioned EGS route `GET /v2/trust-model` signs a monotonic sequence together with an ES nonce; ES keeps the highest sequence it has used and refuses a lower one.",
	"`GET /v1/trust-model` is unchanged.",
	"`CP-EPOCH`: no epoch change. ES refuses to start with a store whose installation or epoch differs from the installation policy.",
	"`CP-POLICY-CUSTODY`: the owner commissions, advances and withdraws through a root operator tool on the host.",
	"a root-owned file under `/etc/execution-substrate/` that ES reads and never writes",
	"`CP-NATIVE`: the first native target is the Remote Alpha host (Ubuntu 24.04, linux/amd64) instead of supported-local arm64.",
	"an uncommissioned ES refuses keyed submit with `reliable_submit_unavailable`, and no enable configuration key exists",
	"`CP-RELEASE`: the admission digest covers the ES build's VCS revision.",
	"`CP-NOMAD-ACL`: a 401 or 403 answer to the registration is a definite refusal.",
	"that registration is never sent again",
	"The observation template is captured from the qualified Nomad version's own read-back and changes only with it",
	"`NomadTokenID` is compared with ES's own token accessors instead of being fixed in the template",
	"`CP-PUBLIC-MAPPING`: section 18 there.",
}

func reliableSubmitWiringHandoffRule(section string) bool {
	for _, s := range reliableSubmitWiringHandoffRequired {
		if strings.Count(section, s) != 1 {
			return false
		}
	}
	return true
}

func reliableSubmitWiringSelection(t *testing.T) string {
	t.Helper()
	return compactDocSection(t, mustRead(t, submitRecoveryDoc), "## 18. Selected Public Wiring", "")
}

func reliableSubmitWiringHandoffAnswers(t *testing.T) string {
	t.Helper()
	return compactDocSection(t, mustRead(t, operationalHandoffOwnerDoc), "## 8. Capacity, disposal and later gates", "## 9. Future integrated proof and bounded path map")
}

func TestReliableSubmitWiringSelectionDocsContract(t *testing.T) {
	selection := reliableSubmitWiringSelection(t)
	for _, s := range reliableSubmitWiringSelectionRequired {
		if n := strings.Count(selection, s); n != 1 {
			t.Errorf("section 18 holds %d copies of %q, want 1", n, s)
		}
	}
	assertContainsNone(t, "section 18 weakened wording", selection, reliableSubmitWiringSelectionForbidden...)

	answers := reliableSubmitWiringHandoffAnswers(t)
	for _, s := range reliableSubmitWiringHandoffRequired {
		if n := strings.Count(answers, s); n != 1 {
			t.Errorf("handoff section 8 holds %d copies of %q, want 1", n, s)
		}
	}

	// Section 10, 12, 13 and 17 point at the selection instead of calling it open.
	doc := mustRead(t, submitRecoveryDoc)
	assertContainsAll(t, "section 9 selection pointer",
		compactDocSection(t, doc, "## 9. ES-To-Nomad Reconciliation", "## 10. Semantic Outcome Classes"),
		"Section 18 selects the reconciliation mechanism for the keyed path",
		"The rule above against a second submission after an uncertain response stands.",
		"An uncertain Nomad response must not automatically trigger a second Nomad submission.")
	assertContainsAll(t, "section 13 selected target",
		compactDocSection(t, doc, "## 13. Compatibility And Opt-In Treatment", "## 14. Safe Projection And Privacy"),
		"Selected target (section 18): once keyed submit is commissioned and proven on the native target, a submit body without `reliable_submit` is refused.",
		"The statements above describe current behavior until that change.")

	assertContainsAll(t, "architecture reconciler note",
		compactText(mustRead(t, ".docs/system_overview/architecture.md")),
		"does not run reconciliation loops",
		"one ES-owned, observe-only reconciler that records the registration receipts of ES's own keyed claims. It records no lifecycle state; status, logs and results stay derived from Nomad.")
	assertContainsAll(t, "standing rules wiring program",
		compactText(mustRead(t, standingAdmissionRulesPath)),
		"**Wiring program (B1, selected 2026-12-10):**",
		"and last the refusal of unkeyed submit. That last change is the coordinated compatibility plan the current decision rules require",
		"Until each change lands, this section's statements about current behavior hold.")
	assertContainsAll(t, "contracts target section",
		compactDocSection(t, mustRead(t, ".docs/execution_lifecycle/contracts.md"), "### Target reliable keyed-submit contract", "## 7. Status contract"),
		"keeps current unkeyed submit valid, until the refusal change its section 18 selects",
		"none of them is implemented yet. The `run_id` generation strategy remains open.")

	// The wordings that called the selected items open are gone.
	assertContainsNone(t, "submit recovery stale open wordings", compactText(doc),
		"Exact public vocabulary and HTTP/public outcome mapping remain open",
		"Exact TTL, tombstone, garbage-collection, and archival behavior remain open")
	assertContainsNone(t, "persistence ADR stale open wordings",
		compactText(mustRead(t, ".docs/execution_lifecycle/reliable_submit_persistence_and_concurrency.md")),
		"Exact TTL, garbage collection, archival behavior, compaction, and operator repair remain open",
		"exact TTL, tombstone, garbage-collection, archival, and repair policy",
		"exact public receipt, recovery, HTTP status, and error vocabulary")
	assertContainsNone(t, "contracts stale open wording",
		compactText(mustRead(t, ".docs/execution_lifecycle/contracts.md")),
		"leaves public response field names, recovery route")
}

func TestReliableSubmitWiringSelectionRejectsUnsafeMutants(t *testing.T) {
	selection := reliableSubmitWiringSelection(t)
	if !reliableSubmitWiringSelectionRule(selection) {
		t.Fatal("real section 18 fails its own rule")
	}
	for _, tc := range []struct{ name, from, to string }{
		{"ResendInRequest", "with reads only", "with a second registration if needed"},
		{"ReceiptOnAnyAnswer", "records a receipt on positive proof only", "records a receipt on any answer"},
		{"ReconcilerSends", "It sends nothing and adds no claim", "It may send the registration"},
		{"ResendAfterUncertainty", "After any answer that leaves acceptance uncertain, ES never sends the registration again", "After an uncertain answer, ES sends the registration again after a delay"},
		{"AbsenceAsNotSent", "because no connection was ever obtained", "because Nomad shows no job"},
		{"TombstoneEvicted", "a tombstone is never deleted to make room", "the oldest tombstone may be deleted to make room"},
		{"TombstoneShortLived", "Tombstones are kept for the life of the installation", "Tombstones are kept for the retention window"},
		{"KeyReuse", "and a key is never reused", "and an expired key may be reused"},
		{"ShortRetention", "The retention window must exceed Nomad's job and evaluation garbage-collection thresholds", "The retention window may be shorter than Nomad's garbage-collection thresholds"},
		{"NewKeyAfterUnknown", "never send the same work under a new key without checking", "send the work under a new key"},
		{"RunIDToAnyCaller", "a `run_id` is disclosed only to the same authorized caller and only after assignment", "a `run_id` is disclosed to any caller"},
		{"UnkeyedFallback", "with HTTP 400 `submit_key_required`", "or falls back to unkeyed submit"},
		{"EnableKey", "There is no enable configuration key: commissioning is the switch", "The configuration key `reliable_submit.enabled` is the switch"},
		{"CancelUnrecorded", "ES refuses to cancel a keyed run whose receipt it cannot record", "ES cancels a keyed run whether or not its receipt is recorded"},
		{"ForeignInstallationRuns", "A key that names another installation answers `submit_key_expired`", "A key that names another installation runs as a new claim"},
		{"RefusalStoresClaim", "nothing is stored", "a claim is stored"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Count(selection, tc.from) != 1 {
				t.Fatalf("mutation anchor count %d", strings.Count(selection, tc.from))
			}
			if reliableSubmitWiringSelectionRule(strings.Replace(selection, tc.from, tc.to, 1)) {
				t.Fatal("unsafe section 18 mutation survived")
			}
		})
	}

	answers := reliableSubmitWiringHandoffAnswers(t)
	if !reliableSubmitWiringHandoffRule(answers) {
		t.Fatal("real handoff answers fail their own rule")
	}
	for _, tc := range []struct{ name, from, to string }{
		{"GateLifted", "until then the gate stands unchanged", "the gate is lifted now"},
		{"EpochChange", "`CP-EPOCH`: no epoch change.", "`CP-EPOCH`: the epoch changes on restart."},
		{"ACLRetried", "a 401 or 403 answer to the registration is a definite refusal.", "a 401 or 403 answer to the registration is retried."},
		{"ACLResent", "that registration is never sent again", "that registration is sent again later"},
		{"TokenIgnored", "`NomadTokenID` is compared with ES's own token accessors instead of being fixed in the template", "`NomadTokenID` is ignored"},
		{"PolicyWrittenByES", "that ES reads and never writes", "that ES reads and writes"},
		{"LowerSequence", "and refuses a lower one", "and accepts a lower one after a restart"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Count(answers, tc.from) != 1 {
				t.Fatalf("mutation anchor count %d", strings.Count(answers, tc.from))
			}
			if reliableSubmitWiringHandoffRule(strings.Replace(answers, tc.from, tc.to, 1)) {
				t.Fatal("unsafe handoff answer mutation survived")
			}
		})
	}
}
