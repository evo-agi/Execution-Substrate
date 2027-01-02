package executionsubstrate_test

import (
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

const submitRecoveryDoc = ".docs/execution_lifecycle/submit_idempotency_correlation_and_recovery.md"

// submitOpenSeamsText and submitDeclarationText are section 17 of the submit
// and recovery document and section 18's subsection on the declaration, the
// request and the configuration, one heading, paragraph or bullet per entry,
// with the whitespace collapsed. A list of open questions, or of fields the
// public route accepts, says as much by what it leaves out as by what it
// holds, so these two are held word for word: a bullet or sentence added,
// dropped or reworded fails until the change updates the list here too.
var submitOpenSeamsText = []string{
	"## 17. Open Seams",
	"Section 18 closes the seams it selects: the public response schema identifier and declaration rollout, recovery fields (resend only), replay-only versus query route (replay only), the public outcome and error vocabulary, the state-path config key, TTL, tombstone and garbage collection (except the default retention window and how the caps are set, below), and the Nomad reconciliation mechanism.",
	"The following seams remain open:",
	"- runtime consumption of the private v1 binding and witness, with original-key availability and unknown-version refusal;",
	"- full original explicit-intent/presence capture and key-only exact-retry lookup, separately from effective binding equality;",
	"- durable material custody and host-context replay treatment;",
	"- plan snapshot versus immutable references;",
	"- deterministic versus random assigned `run_id`;",
	"- bootstrap exception;",
	"- caller namespace refinement beyond authenticated identity;",
	"- how the claim and tombstone caps are set, and the default retention window, whose floor is not open: the window must be longer than 24 hours, the `job_gc_threshold` of the supported Nomad configuration (section 18, Retention);",
	"- the fields of the 202 answer's receipt;",
	"- the name of the keyed request's invocation format (section 18);",
	"- whether the keyed 202 answer carries the run's authority handoff;",
	"- later Coordinator consumer mapping.",
}

var submitDeclarationText = []string{
	"### Declaration, request and configuration",
	"- The producer declaration's `reliable_submit` sub-contract says `enabled` only while the installation is commissioned and gives `disabled_reason` otherwise. Its one recovery mode is `resend`; there is no query route.",
	"- There is no enable configuration key: commissioning is the switch, and an uncommissioned ES answers `reliable_submit_unavailable`.",
	"- The keyed request names its installation in `reliable_submit.installation`, the identifier the producer declaration publishes. A key that names another installation answers `submit_key_expired`, so a key sent before a store loss or restore cannot run again after it.",
	"- The keyed request and the producer declaration's `reliable_submit` sub-contract name their format and contract in `schema` objects ([naming rules](../system_overview/naming.md) section 5). The request carries `\"schema\": {\"name\": \"execution-substrate.reliable-submit-request\", \"version\": \"v1\"}` at its top level and `\"schema\": {\"name\": \"execution-substrate.reliable-submit\", \"version\": \"v1\"}` inside `reliable_submit`; the declaration's sub-contract names the same contract the same way. The request's `invocation` names its own format in a `schema` object too, whose `version` is `\"v1\"`; the name of that format is still open (section 17). Section 13's private request shape names the three in other fields. The change that wires the keyed path into the public route moves all three into these objects, so the public route never accepts those fields. The unkeyed request keeps its own fields until the review of [naming rules](../system_overview/naming.md) section 8.",
	"- Configuration keys: `reliable_submit.state_dir`, the separate ES-owned state path of the persistence ADR section 12, and `reliable_submit.retention_days`.",
	"- Every new run records its submitter, and status, logs, result and cancel answer only that caller. The run-submitter change owns that contract.",
	"- The first native target is the Remote Alpha host (Ubuntu 24.04, linux/amd64) instead of supported-local arm64.",
}

// reliableSubmitWiringSelectionRequired lists the sentences of section 18 of
// the submit and recovery document that carry a safety or owner decision of
// the reliable-submit wiring program, outside the subsection that
// submitDeclarationText holds. Each must appear exactly once in the section.
var reliableSubmitWiringSelectionRequired = []string{
	"Status: selection only.",
	"The reliable-submit wiring program selects the public keyed path below (owner decisions of 2026-12-10).",
	"Each part lands in its own later change; until then the implementation non-claims of section 15 hold, the public route keeps its structural keyed refusal, and the commissioning gate of [the operational handoff](reliable_submit_operational_handoff.md) section 8 guards every production reference.",
	"Every answer to a keyed submit has two levels.",
	"| `submission_outcome` | Meaning for this body and key | Caller action |",
	"The section 10 classes map as follows.",
	"| Section 10 class | HTTP | `submission_outcome` | `code` | `run.id` |",
	"`submission_outcome` is the class the caller acts on and takes `accepted`, `pending`, `unknown` or `rejected`",
	"`code` names the specific cause of every refusal, as every ES error code does; a 202 answer has no `code`.",
	"A 202 answer names its format in a `schema` object, `\"schema\": {\"name\": \"execution-substrate.reliable-submit-response\", \"version\": \"v1\"}` ([naming rules](../system_overview/naming.md) section 5); a refusal keeps ES's error body (`success`, `error`, `code`) and adds `submission_outcome`.",
	"The one exception is the caller-authorization refusal, which comes before the request is read and carries no `submission_outcome`.",
	"A 202 answer keeps `success: true` and carries no `submitted` or `status` field, because `submission_outcome` says the same (owner decisions of 2026-12-16).",
	"An `accepted` answer gives the caller its receipt in `receipt`.",
	"A 202 answer names its run in a `run` object: `run.id` is the run's ID, and `run.authority` holds the run's authority handoff where the answer carries one.",
	"`run.id` is disclosed only to the same authorized caller and only after assignment.",
	"The fields of the receipt are still open (section 17).",
	"| `accepted` | Nomad accepted the job | stop |",
	"| `pending` | ES has not attempted the registration yet, or cannot read or answer for the key now; the work may still run | resend the same body and key; do not move the work to a new key |",
	"| `unknown` | ES attempted the registration and cannot prove whether Nomad accepted it; the work may be running | resend the same body and key; never send the same work under a new key without checking |",
	"| `rejected` | this body will not run under this key: ES refused it, and nothing it sent started a run | stop; once the cause is fixed, send the work under a new key |",
	"| accepted, exact replay | 202 | `accepted`, with the receipt | none | yes |",
	"| pending | 202 | `pending` | none | after assignment |",
	"| ambiguous | 202 | `unknown` | none | after assignment |",
	"| provably not accepted: Nomad answered 401 or 403 to the registration | 502 | `rejected` | `nomad_registration_refused` | no |",
	"| conflict | 409 | `rejected` | `submit_key_conflict` | no |",
	"| expired or unavailable correlation | 410 | the class its tombstone recorded (`accepted`, `rejected` or `unknown`); `unknown` for a key that names another installation | `submit_key_expired` | no |",
	"| unauthorized | the current caller-authorization refusal | none | none | no claim disclosed |",
	"After a `pending` answer the caller resends the same body and key.",
	"The resend goes on with the same run where the earlier attempt stopped, also after the end of the ES process ([Operational Handoff](reliable_submit_operational_handoff.md) section 5).",
	"There is one exception: a claim that was stored for another Nomad or job template than ES is set up for now, for example before an upgrade of Nomad.",
	"ES sends nothing for it and cannot read what became of it, so it answers `pending` even if Nomad accepted the job.",
	"A claim with a receipt or a recorded refusal keeps that answer. Any other one answers `submit_key_expired` with `unknown` once it has expired.",
	"For such a claim `pending` does not prove that the work did not run, so the caller checks that in Nomad before sending it under a new key.",
	"A 410 answer does not change on resend; with `unknown`, the caller checks whether the work ran before sending it under a new key.",
	"503 `reliable_submit_unavailable` with `pending`; the same body and key may be resent, and the keyed path never answers 500;",
	"a full claim store or tombstone set: 503 `reliable_submit_capacity_exhausted` with `pending`;",
	"a request outside the keyed shape (workload network access, mounts, `sync` mode, another runtime profile or image; handoff section 1): 422 `reliable_submit_shape_unsupported` with `rejected`;",
	"a malformed request, or a first delivery that ordinary resolution refuses: the code ordinary submit names for that refusal",
	"with `rejected` at a 4xx status and `pending` at 503;",
	"nothing is stored",
	"A refusal that stores nothing speaks for that delivery only.",
	"ES reads a stored claim before it judges a request again, so a caller that sends one delivery of a key at a time gets the key's stored outcome on every resend;",
	"a caller that sends the same key concurrently waits for every answer before it uses a new key.",
	"Claim and tombstone caps are configured; the proof's four claims do not carry over.",
	"How the caps are set and the default retention window are still open (section 17).",
	"A claim older than the retention window whose outcome can no longer change (accepted, rejected, or ambiguous) becomes a tombstone that holds the caller and key references, the intent commitment, the `run_id` and the outcome class; its custody objects are deleted.",
	"The retention window must exceed Nomad's job and evaluation garbage-collection thresholds",
	"Tombstones are kept for the life of the installation and answer `submit_key_expired`.",
	"When the tombstone cap is full, new keys are refused with `reliable_submit_capacity_exhausted`; a tombstone is never deleted to make room.",
	"Expiry is never proof that no execution existed, and a key is never reused.",
	"After a lost, failed or inconclusive registration answer, ES re-observes Nomad inside the request, with reads only, within a fixed budget before it answers.",
	"An ES-owned reconciler observes, at startup and on a bounded timer, each of ES's own claims that holds a dispatch marker and no receipt, and records a receipt on positive proof only.",
	"Its timer runs well inside Nomad's garbage-collection windows.",
	"It sends nothing and adds no claim; it is neither a lifecycle store nor a capability probe, and status, logs and results stay projected from Nomad.",
	"Where ES proves that no request byte reached Nomad, because no connection was ever obtained, it records that durably and may dispatch again under a new first marker with the same `run_id` and job ID.",
	"Nomad's register-if-new (`EnforceIndex` with `JobModifyIndex` 0) is a second guard.",
	"After any answer that leaves acceptance uncertain, ES never sends the registration again (section 9).",
	"Cancel of a keyed run first records its receipt.",
	"ES refuses to cancel a keyed run whose receipt it cannot record",
	"Once keyed submit is commissioned and proven on the native target, ES refuses a submit body without `reliable_submit` with HTTP 400 `submit_key_required` and `submission_outcome: rejected`.",
	"Until that change, the current-behavior statements of section 13 hold.",
	"With it, these stop being accepted until the keyed shape widens: `sync` mode, caller mounts, workload network access under a grant, and images other than the installation's pinned image.",
	"No caller outside this repository uses the submit route (checked 2026-12-10 against `governed-execution-bridge-core` and `governed-execution-coordinator` `trunk_dev`).",
}

// reliableSubmitWiringSelectionForbidden lists wordings that would weaken a
// selection; none may appear in section 18.
var reliableSubmitWiringSelectionForbidden = []string{
	"reliable_submit.enabled",
	"falls back to unkeyed",
	"sends the registration again after",
	"tombstone may be deleted",
	"key may be reused",
	"submission_rejected",
	"names pending owner confirmation",
	"B1",
	"is implemented",
	"is lifted",
	"accepts keyed",
	"now accepts",
	"is live",
	"reliable_submit_disabled",
	"outcome_unknown",
	"run_owner",
	"trust-model:statement",
	"submission_ambiguous",
	// The 202 answer, the keyed request and its invocation name their
	// formats in `schema` objects (naming rules section 5), so section 18
	// names no `schema_version` field, in backticks or dotted after another
	// name, such as the private shape's `invocation.schema_version`. The
	// receipt is `receipt` and the run is the `run` object, not the
	// candidates below.
	"schema_version",
	"field that carries the response schema identifier",
	// The keyed request and the declaration name the reliable-submit
	// contract in a `schema` object, not in a `contract` field.
	"`contract`",
	"`reliable_submit.contract`",
	"in the cleanup",
	"naming cleanup",
	"names the two in other fields",
	"moves them into these objects",
	"`invocation` keeps",
	"`run_authority`",
	"`submission_receipt`",
	"`receipt_ref`",
}

func reliableSubmitWiringSelectionRule(section string) bool {
	if strings.Count(section, strings.Join(submitDeclarationText, " ")+" ### Retention") != 1 {
		return false
	}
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
	"Selected answers. The reliable-submit wiring program",
	"Each answer lands no later than the commissioning change that adds the one startup reference; the policy custody, the startup refusal of `CP-EPOCH`, default-off, and the Nomad template and accessor check are that change's own content. Until then the gate stands unchanged.",
	"This document selects no public HTTP status, DTO field, producer declaration or configuration spelling.",
	"Section 18 of [submit and recovery](submit_idempotency_correlation_and_recovery.md) selects the keyed path's HTTP statuses, error codes, declaration fields and configuration keys and some of its DTO fields; the rest of the 202 answer and how the caps are set stay open there, and none is implemented yet.",
	"`CP-ROLLBACK`: a new, versioned EGS route `GET /v2/trust-model` signs a monotonic sequence together with an ES nonce; ES keeps the highest sequence it has used and refuses a lower one.",
	"That change owns the contract;",
	"`GET /v1/trust-model` is unchanged.",
	"`CP-EPOCH`: no epoch change. ES refuses to start with a store whose installation or epoch differs from the installation policy.",
	"A new installation is a new store, and keys of the old one answer `submit_key_expired`.",
	"`CP-POLICY-CUSTODY`: the owner commissions, advances and withdraws through a root operator tool on the host.",
	"a root-owned file under `/etc/execution-substrate/` that ES reads and never writes",
	"`CP-NATIVE`: the first native target is the Remote Alpha host (Ubuntu 24.04, linux/amd64) instead of supported-local arm64.",
	"Default-off means uncommissioned: an uncommissioned ES refuses keyed submit with `reliable_submit_unavailable`, and no enable configuration key exists.",
	"Caller-scoped lifecycle access is the run-submitter rule, owned by its own change.",
	"Finite retained storage is the retention rule of section 18 there.",
	"`CP-RELEASE`: the admission digest covers the ES build's build information, VCS revision included, and the SHA-256 of its executable.",
	"`CP-NOMAD-ACL`: a 401 or 403 answer to the registration is a definite refusal.",
	"The claim records that Nomad did not accept it, which is positive evidence of no effect, and answers `rejected`; that registration is never sent again.",
	"The observation template is captured from the qualified Nomad version's own read-back and changes only with it",
	"`NomadTokenID` is compared with ES's own token accessors instead of being fixed in the template",
	"`CP-PUBLIC-MAPPING`: section 18 there.",
	"`CP-DECISION-RECORD`: the commissioning change stores these entries under contracts.md section 5C, and lists there the stages this path adds.",
}

// reliableSubmitWiringHandoffForbidden lists wordings that would make the
// handoff answers claim running behavior or bring back the colliding label.
var reliableSubmitWiringHandoffForbidden = []string{
	"No new public HTTP status",
	"B1 wiring",
	"gate is lifted",
	"reliable_submit_disabled",
	"reliable_submit.enabled",
	"selects them for the keyed path",
}

func reliableSubmitWiringHandoffRule(section string) bool {
	for _, s := range reliableSubmitWiringHandoffRequired {
		if strings.Count(section, s) != 1 {
			return false
		}
	}
	for _, s := range reliableSubmitWiringHandoffForbidden {
		if strings.Contains(section, s) {
			return false
		}
	}
	return true
}

// reliableSubmitWiringStandingRequired lists the standing-rules sentences of
// the wiring program: its name, its order, and what the last change ends.
var reliableSubmitWiringStandingRequired = []string{
	"**Reliable-submit wiring program (selected 2026-12-10):** the public keyed path, the names it settles (the rest of the 202 answer stays open there), retention and ES-side resolution are selected in `.docs/execution_lifecycle/submit_idempotency_correlation_and_recovery.md` section 18, and the commissioning answers in `.docs/execution_lifecycle/reliable_submit_operational_handoff.md` section 8.",
	"The program lands as separate changes in this order: deterministic crash tests; this documentation; the signed trust sequence, the release and Nomad access answers, retention, and the run submitter; commissioning; the public wire; the reconciler; the proven-not-sent dispatch; the client and the native box run; and last the refusal of unkeyed submit.",
	"That last change is the coordinated compatibility plan the current decision rules require before `sync` mode, caller mounts, granted workload network access and other images stop being accepted; they return only as the keyed shape widens.",
	"Until each change lands, this section's statements about current behavior hold.",
}

// reliableSubmitWiringStandingForbidden keeps the colliding label out: B1
// already names a Workstream C tranche in the same file.
var reliableSubmitWiringStandingForbidden = []string{
	"Wiring program (B1",
	"B1 wiring",
	"its names, retention",
}

func reliableSubmitWiringStandingRule(rules string) bool {
	for _, s := range reliableSubmitWiringStandingRequired {
		if strings.Count(rules, s) != 1 {
			return false
		}
	}
	for _, s := range reliableSubmitWiringStandingForbidden {
		if strings.Contains(rules, s) {
			return false
		}
	}
	return true
}

// reliableSubmitWiringAlignment lists, per document, the sentences that point
// a pre-selection passage at section 18 and say it is not implemented yet,
// and the stale wordings that must stay gone.
var reliableSubmitWiringAlignment = []struct {
	path      string
	required  []string
	forbidden []string
}{
	{
		path: ".docs/system_overview/architecture.md",
		required: []string{
			"does not run reconciliation loops",
			"one ES-owned, observe-only reconciler that records the registration receipts of ES's own keyed claims. It records no lifecycle state; status, logs and results stay derived from Nomad. Not implemented yet; the previous paragraph describes current behavior.",
		},
		forbidden: []string{
			"the sentence above describes current behavior",
		},
	},
	{
		path: ".docs/execution_lifecycle/design.md",
		required: []string{
			"These absences are part of the current design shape, not missing implementation work.",
			"Selected for the reliable keyed path, not implemented yet ([submit and recovery](submit_idempotency_correlation_and_recovery.md) section 18): one ES-owned, observe-only reconciler that records the registration receipts of ES's own keyed claims, and a new dispatch of a keyed claim only where ES proves that no request byte reached Nomad.",
			"Neither is retry or reschedule orchestration: ES never sends a registration again after an uncertain answer, and status, logs and results stay derived from Nomad.",
			"The list above describes current behavior until those changes land.",
			"`reliable_submit`, nested `contract`, and nested `submit_key` (the public keyed request names the schema and the contract in `schema` objects instead, [submit and recovery](submit_idempotency_correlation_and_recovery.md) section 18).",
		},
	},
	{
		path: ".docs/system_overview/boundaries.md",
		required: []string{
			"`reliable_submit`, nested `contract` (the public keyed request names the schema and the contract in `schema` objects instead, [submit and recovery](../execution_lifecycle/submit_idempotency_correlation_and_recovery.md) section 18), nested `submit_key`,",
		},
	},
	{
		path: standingAdmissionRulesPath,
		required: []string{
			"The public keyed request names the schema and the contract in `schema` objects instead (`.docs/execution_lifecycle/submit_idempotency_correlation_and_recovery.md` section 18).",
			"The foundation adds admission-local private validation for that reliable request shape,",
		},
	},
	{
		path: ".docs/execution_lifecycle/contracts.md",
		required: []string{
			"supported recovery modes, the installation identifier that keyed requests name (selected in section 18 of [the submit and recovery contract](submit_idempotency_correlation_and_recovery.md)), and non-authority labels.",
			"required discriminator, supported recovery modes, the installation identifier, and non-authority labels.",
			"selects the public response schema identifier and the `schema` object that carries it, the `schema` objects of the keyed request (all but the name of its invocation's format), the public error vocabulary, the recovery mode (resend, no query route) and the enablement behavior (commissioning is the switch); none of them is implemented yet.",
			"The later producer declaration should follow the current narrow style: a `schema` object that names the reliable-submit contract ([naming rules](../system_overview/naming.md) section 5), `enabled`, `disabled_reason` when disabled, request and response schema identifiers in that object's form, required discriminator,",
			"`reliable_submit.contract = execution-substrate.reliable-submit/v1` (the public keyed request names both in `schema` objects instead, [the submit and recovery contract](submit_idempotency_correlation_and_recovery.md) section 18); reliable runtime and producer remain unavailable.",
			"`reliable_submit`, which names the reliable contract `execution-substrate.reliable-submit/v1` and whose nested `submit_key` field carries the caller-provided reliable submit key.",
			"The request, its `reliable_submit` object and its `invocation` each name their format or contract in a `schema` object (section 18 of [the submit and recovery contract](submit_idempotency_correlation_and_recovery.md)).",
			"Section 18 of that target contract selects some public response field names (the response schema identifier and the `schema` object that carries it, `submission_outcome`, the 202 answer's `success`, `receipt` and `run` object, and the refusal body; the receipt's fields stay open), recovery by resend with no recovery route,",
			"TTL and tombstone handling (how the caps are set and the default retention window stay open),",
		},
		forbidden: []string{
			"runtime enablement behavior remain open",
			"remain open for later tranches",
			"selects the public response field names",
			"TTL and tombstone handling, the HTTP",
			"field that carries the schema identifier",
			"public response schema string",
			"with fields for `contract`",
			"whose nested `contract` field must equal",
		},
	},
	{
		path: submitRecoveryDoc,
		required: []string{
			"supported recovery modes, the installation identifier that keyed requests name (selected in section 18), and non-authority labels.",
			"required discriminator, supported recovery modes, the installation identifier, and non-authority labels.",
			"Section 18 selects recovery by resending the same body and key; there is no query route.",
			"section 18 adds `installation`, the installation identifier the producer declaration publishes (not implemented yet).",
			"Section 18 also moves the request schema identifier, the nested contract and the invocation's `schema_version` into `schema` objects, in the change that wires the keyed path into the public route (not implemented yet).",
			"The later declaration should use a `schema` object that names the reliable-submit contract (section 18), `enabled`, `disabled_reason` when disabled, request and response schema identifiers in that object's form, required discriminator,",
			"| Public only through bounded `run.authority` in the keyed 202 answer (section 18) or `authority_handoff` in the unkeyed submit and status answers, when selected |",
			"section 18 selects the HTTP status codes, the error codes and some of the public JSON field names, and keeps the existing route.",
			"Provably not accepted after assignment retains the assigned `RunRef` internally.",
			"The private foundation encodes its same-caller public disclosure as `open_for_later_transport_contract` and records no receipt, no accepted-reference availability, and no public-transport decision for that outcome; section 18 selects no public run ID (`run.id`) for it (not implemented yet).",
			"- no public reliable response field names implemented; section 18 selects some of them, and section 17 lists the rest as open;",
			"- ES-to-Nomad uncertain-outcome reconciliation decision (made: section 18);",
			"- retention and expiry decision (made: section 18, except the default window and how the caps are set);",
			"Section 18 selects the retention rule, tombstones and garbage collection of custody objects for the keyed path; the default retention window, how the caps are set, and archival remain open.",
			"Section 18 selects the public outcome and error vocabulary and the HTTP/public outcome mapping.",
		},
		forbidden: []string{
			"Recovery-by-key or query-route shape remains open",
			"same-caller public disclosure remains",
			"or error strings; section 18 selects them",
			"response field names implemented; section 18 selects them;",
			"Section 18 selects the public vocabulary and",
			"Section 18 selects the retention window",
			"- retention and expiry decision (made: section 18);",
			"field that carries the response schema identifier",
			"how ES names its schema fields",
			"The later declaration should use `contract`,",
		},
	},
	{
		path: ".docs/execution_lifecycle/es_execution_admission_model.md",
		required: []string{
			"and nested `reliable_submit.contract = execution-substrate.reliable-submit/v1` are selected for the private request shape; the public keyed request names both in `schema` objects instead.",
			"Section 18 of [the submit and recovery contract](submit_idempotency_correlation_and_recovery.md) selects the public outcome and error vocabulary, the recovery mode (resend, no query route) and most of the 202 answer's fields; the receipt's fields stay open there (section 17); none of them is implemented yet.",
		},
		forbidden: []string{
			"field that carries the response schema identifier",
			"error vocabulary and recovery route remain open",
			"selects the public receipt and error vocabulary",
		},
	},
	{
		path: ".docs/execution_lifecycle/reliable_submit_persistence_and_concurrency.md",
		required: []string{
			"[Submit and recovery](submit_idempotency_correlation_and_recovery.md) section 18 selects the keyed path's retention rule, tombstones and garbage collection of custody objects; the default retention window and how the caps are set stay open there.",
			"Selected in [submit and recovery](submit_idempotency_correlation_and_recovery.md) section 18: the state-path config key `reliable_submit.state_dir`, the retention, tombstone and garbage-collection policy, the public outcome, recovery, HTTP status and error vocabulary, and the reconciliation mechanism.",
			"- the rest of the public 202 answer, including the receipt's fields, and how the claim and tombstone caps and the default retention window are set ([submit and recovery](submit_idempotency_correlation_and_recovery.md) section 17);",
		},
		forbidden: []string{
			"the public receipt, recovery, HTTP status and error vocabulary",
			"retention window, tombstones and garbage collection",
		},
	},
}

// reliableSubmitRetiredNames are product-facing candidate names that the
// owner's 2026-12-10 decisions dropped. None may come back in the docs.
var reliableSubmitRetiredNames = []string{
	"reliable_submit_disabled",
	"reliable_submit.enabled",
	"submission_outcome_unknown",
	"outcome_unknown",
	"submission_ambiguous",
	"submission_rejected",
	"submit_key_foreign_installation",
	"run_owner",
	"trust-model:statement",
}

// reliableSubmitRetiredNameHits returns "path: name" for every retired name
// found in the given documents.
func reliableSubmitRetiredNameHits(docs map[string]string) []string {
	var hits []string
	for path, text := range docs {
		for _, name := range reliableSubmitRetiredNames {
			if strings.Contains(text, name) {
				hits = append(hits, path+": "+name)
			}
		}
	}
	return hits
}

func reliableSubmitDocsTree(t *testing.T) map[string]string {
	t.Helper()
	docs := map[string]string{"PLANS.md": mustRead(t, "PLANS.md")}
	err := filepath.WalkDir(".docs", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && strings.HasSuffix(path, ".md") {
			docs[filepath.ToSlash(path)] = mustRead(t, filepath.ToSlash(path))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk .docs: %v", err)
	}
	return docs
}

func TestReliableSubmitRetiredNamesStayOutOfDocs(t *testing.T) {
	docs := reliableSubmitDocsTree(t)
	if _, ok := docs[submitRecoveryDoc]; !ok || len(docs) < 10 {
		t.Fatalf("docs tree holds %d documents and the submit recovery doc %v, want the whole tree", len(docs), ok)
	}
	for _, hit := range reliableSubmitRetiredNameHits(docs) {
		t.Errorf("retired reliable-submit name in %s", hit)
	}
	for _, name := range reliableSubmitRetiredNames {
		mutated := map[string]string{submitRecoveryDoc: docs[submitRecoveryDoc] + "\n" + name + "\n"}
		if len(reliableSubmitRetiredNameHits(mutated)) == 0 {
			t.Errorf("scanner misses retired name %q", name)
		}
	}
}

func reliableSubmitWiringSelection(t *testing.T) string {
	t.Helper()
	return compactDocSection(t, mustRead(t, submitRecoveryDoc), "## 18. Selected Public Wiring", "")
}

func submitOpenSeams(t *testing.T) string {
	t.Helper()
	return compactDocSection(t, mustRead(t, submitRecoveryDoc), "## 17. Open Seams", "## 18. Selected Public Wiring")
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
	assertDocTextIs(t, "section 18's declaration, request and configuration", "submitDeclarationText",
		compactDocSection(t, mustRead(t, submitRecoveryDoc), "### Declaration, request and configuration", "### Retention"), submitDeclarationText)
	assertDocTextIs(t, "section 17", "submitOpenSeamsText", submitOpenSeams(t), submitOpenSeamsText)

	answers := reliableSubmitWiringHandoffAnswers(t)
	for _, s := range reliableSubmitWiringHandoffRequired {
		if n := strings.Count(answers, s); n != 1 {
			t.Errorf("handoff section 8 holds %d copies of %q, want 1", n, s)
		}
	}
	assertContainsNone(t, "handoff section 8 weakened wording", answers, reliableSubmitWiringHandoffForbidden...)

	rules := compactText(mustRead(t, standingAdmissionRulesPath))
	for _, s := range reliableSubmitWiringStandingRequired {
		if n := strings.Count(rules, s); n != 1 {
			t.Errorf("standing rules hold %d copies of %q, want 1", n, s)
		}
	}
	assertContainsNone(t, "standing rules colliding label", rules, reliableSubmitWiringStandingForbidden...)

	for _, doc := range reliableSubmitWiringAlignment {
		text := compactText(mustRead(t, doc.path))
		for _, s := range doc.required {
			if n := strings.Count(text, s); n != 1 {
				t.Errorf("%s holds %d copies of %q, want 1", doc.path, n, s)
			}
		}
		assertContainsNone(t, doc.path+" stale wording", text, doc.forbidden...)
	}

	// Section 10, 12, 13 and 17 point at the selection instead of calling it open.
	doc := mustRead(t, submitRecoveryDoc)
	assertContainsAll(t, "section 9 selection pointer",
		compactDocSection(t, doc, "## 9. ES-To-Nomad Reconciliation", "## 10. Semantic Outcome Classes"),
		"Section 18 selects the reconciliation mechanism for the keyed path: bounded re-observation inside the request, an ES-owned observe-only reconciler of ES's own claims, and a new dispatch only where ES proves that no request byte reached Nomad.",
		"The rule above against a second submission after an uncertain response stands.",
		"An uncertain Nomad response must not automatically trigger a second Nomad submission.")
	assertContainsAll(t, "section 13 selected target",
		compactDocSection(t, doc, "## 13. Compatibility And Opt-In Treatment", "## 14. Safe Projection And Privacy"),
		"Selected target (section 18): once keyed submit is commissioned and proven on the native target, a submit body without `reliable_submit` is refused.",
		"The statements above describe current behavior until that change.")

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
		{"RunIDToAnyCaller", "`run.id` is disclosed only to the same authorized caller and only after assignment", "`run.id` is disclosed to any caller"},
		{"UnkeyedFallback", "with HTTP 400 `submit_key_required`", "or falls back to unkeyed submit"},
		{"EnableKey", "There is no enable configuration key: commissioning is the switch", "The configuration key `reliable_submit.enabled` is the switch"},
		{"CancelUnrecorded", "ES refuses to cancel a keyed run whose receipt it cannot record", "ES cancels a keyed run whether or not its receipt is recorded"},
		{"ForeignInstallationRuns", "A key that names another installation answers `submit_key_expired`", "A key that names another installation runs as a new claim"},
		{"RefusalStoresClaim", "nothing is stored", "a claim is stored"},
		{"PendingMovesKey", "do not move the work to a new key", "or send the work under a new key"},
		{"PendingNeedsANewKey", "After a `pending` answer the caller resends the same body and key", "After a `pending` answer the caller sends the work under a new key"},
		{"PendingLostWithTheProcess", ", also after the end of the ES process", ", unless the ES process ended"},
		{"ClaimOfAnotherNomadGoesOn", "There is one exception: a claim", "This includes a claim"},
		{"ClaimOfAnotherNomadIsSent", "ES sends nothing for it and cannot read what became of it", "ES sends its job to the new Nomad"},
		{"PendingShowsThatNothingRan", "even if Nomad accepted the job", "and Nomad has not accepted the job"},
		{"ReceiptOfAnotherNomadExpires", "A claim with a receipt or a recorded refusal keeps that answer. Any other one", "Such a claim"},
		{"NewKeyWithoutACheck", "does not prove that the work did not run, so the caller checks that in Nomad before sending it under a new key", "shows that the work did not run, so the caller sends it under a new key"},
		{"RejectedMayHaveRun", "and nothing it sent started a run", "though it may have started a run"},
		{"AmbiguousAsRejected", "| ambiguous | 202 | `unknown` |", "| ambiguous | 202 | `rejected` |"},
		{"NomadRefusalOldName", "`nomad_registration_refused`", "`submission_rejected`"},
		{"ForeignInstallationRejected", "`unknown` for a key that names another installation", "`rejected` for a key that names another installation"},
		{"ExpiredUnknownNewKey", "the caller checks whether the work ran before sending it under a new key", "the caller sends the work under a new key"},
		{"UnavailableAsRejected", "`reliable_submit_unavailable` with `pending`", "`reliable_submit_unavailable` with `rejected`"},
		{"ServerErrorAllowed", "and the keyed path never answers 500", "and the keyed path may answer 500 `submission_failed`"},
		{"TransientOrdinaryRejected", "and `pending` at 503", "and `rejected` at 503"},
		{"ConcurrentNewKeyAtOnce", "waits for every answer before it uses a new key", "may use a new key at once"},
		{"UnauthorizedDiscloses", "no claim disclosed", "the claim's outcome"},
		{"AuthRefusalCarriesOutcome", "carries no `submission_outcome`", "carries `submission_outcome: rejected`"},
		{"StatusClaimsRunning", "until then the implementation non-claims of section 15 hold, the public route keeps its structural keyed refusal", "the public route accepts keyed bodies now"},
		{"GateLiftedInStatus", "guards every production reference", "is lifted"},
		{"EnabledByConfiguration", "says `enabled` only while the installation is commissioned", "says `enabled` whenever the configuration allows it"},
		{"PendingTombstoned", "whose outcome can no longer change (accepted, rejected, or ambiguous)", "in any state, pending included,"},
		{"TombstoneDropsClass", "the `run_id` and the outcome class; its custody objects are deleted", "the `run_id`; its custody objects are kept"},
		{"TombstoneDropsIntentCommitment", "the caller and key references, the intent commitment, the `run_id`", "the caller and key references, the `run_id`"},
		{"ReconcilerDaily", "Its timer runs well inside Nomad's garbage-collection windows.", "Its timer runs once a day."},
		{"RegisterIfNewDropped", "Nomad's register-if-new (`EnforceIndex` with `JobModifyIndex` 0) is a second guard.", "Nomad's ordinary register is enough."},
		{"CancelWithoutReceipt", "Cancel of a keyed run first records its receipt.", "Cancel of a keyed run stops the job first."},
		{"UnkeyedListDropsMounts", "`sync` mode, caller mounts, workload network access", "`sync` mode, workload network access"},
		{"CapsSilentlySelected", "How the caps are set and the default retention window are still open (section 17).", "Caps are a release constant."},
		{"HeaderSwap", "| Section 10 class | HTTP | `submission_outcome` | `code` | `run.id` |", "| Section 10 class | HTTP | `submission_outcome` | `run.id` | `code` |"},
		{"CallerClaimDropped", "No caller outside this repository uses the submit route", "Callers outside this repository may use the submit route"},
		{"SchemaOnlyReserved", "A 202 answer names its format in a `schema` object", "A 202 answer keeps the unkeyed `SubmitResult` body, and reserves the response schema"},
		{"Rest202Selected", "The fields of the receipt are still open (section 17).", "The rest of the 202 body keeps the unkeyed answer."},
		{"SuccessDropped", "A 202 answer keeps `success: true`", "A 202 answer drops `success`"},
		{"StatusKept", "carries no `submitted` or `status` field", "keeps the `submitted` and `status` fields"},
		{"ReceiptRenamed", "its receipt in `receipt`", "its receipt in `submission_receipt`"},
		{"HandoffNameKept", "and `run.authority` holds", "and `authority_handoff` holds"},
		{"HandoffFlattened", "and `run.authority` holds", "and `run_authority` holds"},
		{"RunFlattened", "names its run in a `run` object", "names its run in `run_id`"},
		{"RunIDBeforeAssignment", "`run.id` is disclosed only to the same authorized caller and only after assignment.", "`run.id` is disclosed to the same authorized caller."},
		{"UncommissionedDisabled", "an uncommissioned ES answers `reliable_submit_unavailable`", "an uncommissioned ES answers `reliable_submit_disabled`"},
		{"InstallationCallerChosen", "the identifier the producer declaration publishes", "an identifier the caller chooses"},
		{"KeyRunsAfterStoreLoss", "cannot run again after it", "may run again after it"},
		{"ReconcilerEveryJob", "each of ES's own claims that holds a dispatch marker and no receipt", "every job in the operational namespace"},
		{"StatusFromReconciler", "status, logs and results stay projected from Nomad", "status, logs and results are read from its records"},
		{"NotSentNotDurable", "it records that durably and may dispatch again", "it may dispatch again"},
		{"UnkeyedRefusedEarly", "Once keyed submit is commissioned and proven on the native target, ES refuses", "From this change on, ES refuses"},
		{"ShapeListNarrowed", "(workload network access, mounts, `sync` mode, another runtime profile or image; handoff section 1)", "(workload network access or another image; handoff section 1)"},
		{"TombstoneCapRunsUnclaimed", "new keys are refused with `reliable_submit_capacity_exhausted`", "new keys run without a stored claim"},
		{"SchemaFlattened", "`\"schema\": {\"name\": \"execution-substrate.reliable-submit-response\", \"version\": \"v1\"}`", "`\"schema_version\": \"execution-substrate.reliable-submit-response/v1\"`"},
		{"SchemaFullNameString", "`\"schema\": {\"name\": \"execution-substrate.reliable-submit-response\", \"version\": \"v1\"}`", "`\"schema\": \"execution-substrate.reliable-submit-response/v1\"`"},
		{"SchemaVersionNumber", "reliable-submit-response\", \"version\": \"v1\"}`", "reliable-submit-response\", \"version\": 1}`"},
		{"SchemaVersionBare", "reliable-submit-response\", \"version\": \"v1\"}`", "reliable-submit-response\", \"version\": \"1\"}`"},
		{"RequestSchemaFlattened", "`\"schema\": {\"name\": \"execution-substrate.reliable-submit-request\", \"version\": \"v1\"}`", "`\"schema_version\": \"execution-substrate.reliable-submit-request/v1\"`"},
		{"RequestVersionNumber", "reliable-submit-request\", \"version\": \"v1\"}`", "reliable-submit-request\", \"version\": 1}`"},
		{"ContractKept", "`\"schema\": {\"name\": \"execution-substrate.reliable-submit\", \"version\": \"v1\"}` inside `reliable_submit`", "`\"contract\": \"execution-substrate.reliable-submit/v1\"` inside `reliable_submit`"},
		{"ContractVersionBare", "reliable-submit\", \"version\": \"v1\"}` inside", "reliable-submit\", \"version\": \"1\"}` inside"},
		{"DeclarationKeepsContract", "the declaration's sub-contract names the same contract the same way", "the declaration's sub-contract keeps its contract string"},
		{"MoveInCleanup", "The change that wires the keyed path into the public route moves all three into these objects", "The naming cleanup moves all three into these objects later"},
		{"OldFieldsPublic", "so the public route never accepts those fields", "and the public route accepts both forms meanwhile"},
		{"InvocationKept", "The request's `invocation` names its own format in a `schema` object too", "The request's `invocation` keeps its own version field"},
		{"InvocationMovesLater", "moves all three into these objects", "moves the two into these objects"},
		{"InvocationVersionNumber", "whose `version` is `\"v1\"`", "whose `version` is `1`"},
		{"InvocationNameTaken", "the name of that format is still open (section 17)", "its name is the request's name"},
		{"InvocationFieldNamed", "Section 13's private request shape names the three in other fields.", "The invocation keeps `schema_version` meanwhile."},
		{"UnkeyedMovesToo", "The unkeyed request keeps its own fields until the review", "The unkeyed request moves its fields in the same change, before the review"},
		// Adds the private field's dotted name and changes no required
		// sentence, so only the forbidden "schema_version" refuses it.
		{"InvocationOldFieldNamed", "naming.md) section 8.", "naming.md) section 8. Until then the invocation keeps `invocation.schema_version`."},
		{"RequestNotCovered", "The keyed request and the producer declaration's `reliable_submit` sub-contract name", "The producer declaration's `reliable_submit` sub-contract names"},
		{"SchemaReopened", "The fields of the receipt are still open (section 17).", "The field that carries the response schema identifier is open too. The fields of the receipt are still open (section 17)."},
		{"ConfigKeysDropped", "and `reliable_submit.retention_days`.", "and no retention key."},
		{"ReobserveOnlyAfterACL", "After a lost, failed or inconclusive registration answer", "After a Nomad 401 or 403 answer"},
		// Each adds a sentence and leaves the required and forbidden ones
		// alone, so only the word-for-word subsection refuses it.
		{"PrivateShapeMeanwhile", "naming.md) section 8.", "naming.md) section 8. Until then a caller may also send the private shape."},
		{"InvocationFormatNamed", "so the public route never accepts those fields.", "so the public route never accepts those fields. The invocation format is `execution-substrate.artifact-invocation`."},
		{"InvocationOldFieldAccepted", "naming.md) section 8.", "naming.md) section 8. Until the review, the public route also accepts the invocation's old field."},
		{"UnkeyedInvocationMovesToo", "naming.md) section 8.", "naming.md) section 8. The unkeyed request's `invocation` moves in the same change."},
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

	openSeams := submitOpenSeams(t)
	if difference := docTextDifference(openSeams, submitOpenSeamsText); difference != "" {
		t.Fatalf("real section 17 fails its own rule: %s", difference)
	}
	for _, tc := range []struct{ name, from, to string }{
		{"AnswerFormatOpen", "- the fields of the 202 answer's receipt;", "- the fields of the 202 answer's receipt; - the field that names the 202 answer's format;"},
		{"RequestFormatFieldOpen", "- the name of the keyed request's invocation format (section 18);", "- the name of the keyed request's invocation format (section 18); - the field that names the keyed request's format;"},
		{"HandoffSettled", "- whether the keyed 202 answer carries the run's authority handoff; ", ""},
		{"FloorOpen", ", whose floor is not open: the window must be longer than 24 hours,", ", whose floor is open too: the window is longer than 24 hours,"},
	} {
		t.Run("OpenSeams"+tc.name, func(t *testing.T) {
			if strings.Count(openSeams, tc.from) != 1 {
				t.Fatalf("mutation anchor count %d", strings.Count(openSeams, tc.from))
			}
			if docTextDifference(strings.Replace(openSeams, tc.from, tc.to, 1), submitOpenSeamsText) == "" {
				t.Fatal("unsafe section 17 mutation survived")
			}
		})
	}

	answers := reliableSubmitWiringHandoffAnswers(t)
	if !reliableSubmitWiringHandoffRule(answers) {
		t.Fatal("real handoff answers fail their own rule")
	}
	for _, tc := range []struct{ name, from, to string }{
		{"GateLifted", "Until then the gate stands unchanged", "The gate is lifted now"},
		{"EpochChange", "`CP-EPOCH`: no epoch change.", "`CP-EPOCH`: the epoch changes on restart."},
		{"ACLRetried", "a 401 or 403 answer to the registration is a definite refusal.", "a 401 or 403 answer to the registration is retried."},
		{"ACLResent", "that registration is never sent again", "that registration is sent again later"},
		{"TokenIgnored", "`NomadTokenID` is compared with ES's own token accessors instead of being fixed in the template", "`NomadTokenID` is ignored"},
		{"PolicyWrittenByES", "that ES reads and never writes", "that ES reads and writes"},
		{"LowerSequence", "and refuses a lower one", "and accepts a lower one after a restart"},
		{"AnswersAfterCommissioning", "Each answer lands no later than the commissioning change", "Each answer may land after the commissioning change"},
		{"NewInstallationReusesKeys", "A new installation is a new store, and keys of the old one answer `submit_key_expired`.", "A new installation reuses the old store's keys."},
		{"OwnershipUnowned", "Caller-scoped lifecycle access is the run-submitter rule, owned by its own change.", "Caller-scoped lifecycle access is not required."},
		{"RetentionUnbounded", "Finite retained storage is the retention rule of section 18 there.", "Retained storage is unbounded."},
		{"ACLAnswersUnknown", "and answers `rejected`; that registration", "and answers `unknown`; that registration"},
		{"DefaultOffEnabledKey", "Default-off means uncommissioned:", "Default-off means `reliable_submit.enabled` is false:"},
		{"NoNamesSelectedAnywhere", "selects the keyed path's HTTP statuses, error codes, declaration fields and configuration keys and some of its DTO fields", "selects nothing"},
		{"AllDTOFieldsSelected", "the rest of the 202 answer and how the caps are set stay open there", "every DTO field is settled"},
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

	rules := compactText(mustRead(t, standingAdmissionRulesPath))
	if !reliableSubmitWiringStandingRule(rules) {
		t.Fatal("real standing rules fail their own rule")
	}
	for _, tc := range []struct{ name, from, to string }{
		{"OrderSwapped", "commissioning; the public wire; the reconciler;", "the reconciler; commissioning; the public wire;"},
		{"UnkeyedNotLast", "and last the refusal of unkeyed submit.", "and the refusal of unkeyed submit first."},
		{"EndsListDropsMounts", "`sync` mode, caller mounts, granted workload", "`sync` mode, granted workload"},
		{"AllNamesSettled", "the names it settles (the rest of the 202 answer stays open there)", "its names"},
		{"CollidingLabel", "**Reliable-submit wiring program (selected 2026-12-10):**", "**Wiring program (B1, selected 2026-12-10):**"},
	} {
		t.Run("Standing"+tc.name, func(t *testing.T) {
			if strings.Count(rules, tc.from) != 1 {
				t.Fatalf("mutation anchor count %d", strings.Count(rules, tc.from))
			}
			if reliableSubmitWiringStandingRule(strings.Replace(rules, tc.from, tc.to, 1)) {
				t.Fatal("unsafe standing-rules mutation survived")
			}
		})
	}
}

// reliableSubmitReleaseAnswer lists, per document, the sentences of the
// CP-RELEASE answer of the reliable-submit wiring program (the admission
// digest covers the release of the ES build) and the wordings it retired.
// Each required sentence must appear exactly once in the compacted document.
var reliableSubmitReleaseAnswer = []struct {
	path      string
	required  []string
	forbidden []string
}{
	{operationalHandoffOwnerDoc, []string{
		"Cooperating instances run one release on that same local domain and present the same admission token; the admission digest covers the release, so a process of another release cannot present it (§3).",
		"Replacing trust, the provenance verifier, the owner policy or the ES release does not change the epoch; it advances the admission generation of the admission row below.",
		"and the owner policy (`.docs/execution_lifecycle/contracts.md`, section 5D) a process would use to admit, and the release of the ES build it runs. The owner policy is in it as the exact bytes of the document that the owner signed: its rules, its revision and its owner keys. Its signatures are not, because ES verified them before it used the document and they decide nothing about a run.",
		"**Release** is the build information Go records in the ES binary (`runtime/debug.ReadBuildInfo`, in its text form): the Go version, the main package and module, the dependencies and the build settings, which include the git revision.",
		"It ends with the SHA-256 of the executable the process runs, read from `/proc/self/exe`.",
		"That hash names the bytes the process started from only if nothing changed the file after the start: Linux refuses to open a running executable for writing, but below an overlay mount, such as a container's root file system, a write to its file in the overlay's lower or upper directory goes through and is in the hash.",
		"Network and FUSE file systems were not tested.",
		"The build information is only what Go reports: Go reads `vcs.modified` from `git status`, which does not show ignored, excluded, assume-unchanged or skip-worktree files, and Go does not record `-overlay`, `-toolexec`, or `-ldflags` under `-trimpath`.",
		"Nor does it show a dependency edited in the module cache, or code that a `-toolexec` build left in the build cache for later builds.",
		"The executable's hash is what tells two such builds apart.",
		"Go also stamps a tree inside a git-ignored folder of another checkout, a git worktree there with an uncommitted edit included, with that checkout's revision and `vcs.modified=false`, so the revision in a release is not provenance.",
		"Only a build of a full git revision without local changes (`vcs=git`, a 40- or 64-character lowercase hexadecimal `vcs.revision`, `vcs.modified=false`) whose executable could be read has a release.",
		"Any other build has none, and its content has no digest: it cannot commission or advance.",
		"A host without `/proc/self/exe`, macOS included, gives no build a release.",
		"`NewService` reads the release once, at start-up; tests supply a fixed one.",
		"**Admission digest** is SHA-256 over the label `ESOHADM4` followed by length-framed fields:",
		"the verifier algorithm, key ID and public key, the document of the owner policy, and last the release. Content without an owner policy has no digest, as content without a release has none.",
		"The digest covers trust, verifier, owner policy and the release (`CP-RELEASE` in §8). A new revision of the owner policy is other content, also when its rules would permit the same: the domain stays closed to it until the owner advances the domain. Today ES takes a new revision when it starts.",
		"Two ES builds of different releases present different digests for the same configuration.",
		"A process of another release finds the enabled row's digest different, so Commission refuses it, and only Advance enables the domain for it; the advance fences every process of the earlier release at its next first-effect cut.",
		"Through the executable's hash the digest covers the compiled code that evaluates the rules and makes the fixed checks: two processes present one digest only when the executables they read at start-up are byte for byte the same.",
		"It does not cover what the executable reads when it runs and is not ES's configuration: a process of the same executable started with another `GODEBUG` setting presents the same digest.",
		"provenance verifier key bytes, the owner policy's document and the release; the digest is taken over exactly those retained values, so what is hashed is what is enforced.",
		"Replacing trust, verifier, owner policy or the ES release advances the generation in the same epoch and does not invalidate any original:",
		"Admission content crosses the package boundary as plain data: the normalized trust lists and their sequence, the verifier's algorithm, key ID and public key, the document of the owner policy, and the release. It is copied on the way in and on every way out, so no caller holds memory that a view enforces. `es/admission` reads the rules from the view's document for every evaluation, so what is evaluated is what the digest names. A document whose rules cannot be read makes the path unavailable.",
		"Under a writer, ES evaluates only the rules that it reads from the document the view holds, with the same code as the ordinary path; there is no evaluator to inject.",
		"| `CP-RELEASE` | One qualified release per domain is enforced, or the admission digest covers the release. Answered for this path: the admission digest covers the release of the ES build, its build information with a clean git revision and the SHA-256 of its executable, and a build without one cannot commission or advance (§3 \"Admission content, digest, token and view\").",
		"Open for the startup reference: after an ES upgrade the domain stays closed to the new release until the owner advances it; the commissioning change's operator tool and runbook carry that step.",
		// Check 01 of PR #148 (O3): the gate the first production caller
		// trips names RT111-1's hardening.
		"Also open: on an overlay, FUSE or network file system the executable's hash can name bytes the process did not start from, so before the startup reference ES names no release when `/proc/self/exe` is on one, or records the file system in the release (red-team C of PR #111, RT111-1). |",
		"the release `Service.operationalRelease` (set once by `NewService`, read only for the admission content),",
	}, []string{
		"One qualified release per domain therefore remains a premise",
		"The digest covers configuration, not the compiled behaviour",
		"two different ES builds with the same configuration present the same digest",
		"The digest still does not read the compiled behaviour of the built-in policies",
		"two builds of one release, the same revision built with the same Go version, dependencies and settings, present one digest",
		"`ESOHADM1`",
		"`ESOHADM2`",
		"`ESOHADM3`",
		"run one qualified release",
		"two builds present one digest only when their executables are byte for byte the same",
	}},
	{".docs/execution_lifecycle/es_execution_admission_model.md", []string{
		"Service owns a view installed at most once by commissioning or advancing that row: the returned admission token with deep copies of the normalized trust lists and their sequence, the provenance verifier, the document of the owner policy and the release of the ES build, which the admission digest also covers.",
		"Service trust-owner, verified, state-handle, release and proof fields",
		"Replacing trust, verifier, policy or the ES release does not change the epoch. A restarted process advances the generation;",
	}, []string{
		"Replacing trust, verifier or policy does not change the epoch.",
	}},
	{".docs/execution_lifecycle/submit_idempotency_correlation_and_recovery.md", []string{
		"Replacing trust, verifier, policy or the ES release advances the admission generation in the same epoch:",
	}, []string{
		"Replacing trust, verifier or policy advances the admission generation",
	}},
}

func reliableSubmitReleaseAnswerRule(path, text string) bool {
	for _, doc := range reliableSubmitReleaseAnswer {
		if doc.path != path {
			continue
		}
		for _, s := range doc.required {
			if strings.Count(text, s) != 1 {
				return false
			}
		}
		for _, s := range doc.forbidden {
			if strings.Contains(text, s) {
				return false
			}
		}
		return true
	}
	return false
}

func TestReliableSubmitReleaseAnswerDocsContract(t *testing.T) {
	for _, doc := range reliableSubmitReleaseAnswer {
		text := compactText(mustRead(t, doc.path))
		for _, s := range doc.required {
			if n := strings.Count(text, s); n != 1 {
				t.Errorf("%s holds %d copies of %q, want 1", doc.path, n, s)
			}
		}
		assertContainsNone(t, doc.path+" retired release wording", text, doc.forbidden...)
		if !reliableSubmitReleaseAnswerRule(doc.path, text) {
			t.Errorf("%s fails its own release rule", doc.path)
		}
	}
}

func TestReliableSubmitReleaseAnswerRejectsUnsafeMutants(t *testing.T) {
	handoff := compactText(mustRead(t, operationalHandoffOwnerDoc))
	if !reliableSubmitReleaseAnswerRule(operationalHandoffOwnerDoc, handoff) {
		t.Fatal("real handoff document fails its own release rule")
	}
	for _, tc := range []struct{ name, from, to string }{
		{"OtherReleaseJoins", "so Commission refuses it, and only Advance enables the domain for it", "so Commission adopts its generation"},
		{"AdvanceDoesNotFence", "the advance fences every process of the earlier release at its next first-effect cut", "the earlier release keeps its token"},
		{"ModifiedBuildReleased", "`vcs.modified=false`) whose executable", "any `vcs.modified`) whose executable"},
		{"UnreleasedCommissions", "Any other build has none, and its content has no digest: it cannot commission or advance.", "Any other build commissions with an empty release."},
		{"RevisionOnly", "the Go version, the main package and module, the dependencies and the build settings, which include the git revision", "the git revision alone"},
		{"OldLabel", "the label `ESOHADM4` followed", "the label `ESOHADM3` followed"},
		{"OldestLabel", "the label `ESOHADM4` followed", "the label `ESOHADM1` followed"},
		{"ReleaseNotHashed", "the document of the owner policy, and last the release.", "the document of the owner policy."},
		{"OwnerPolicyNotHashed", "public key, the document of the owner policy, and last the release", "public key, and last the release"},
		{"NewRulesNeedNoAdvance", "the domain stays closed to it until the owner advances the domain", "the domain takes it at once"},
		{"SignaturesHashed", "Its signatures are not, because", "Its signatures are too, because"},
		{"ExecutableNotHashed", "It ends with the SHA-256 of the executable the process runs", "It ends with the git revision"},
		{"UnreadExecutableReleased", "`vcs.modified=false`) whose executable could be read has a release", "`vcs.modified=false`) has a release"},
		{"RuntimeSettingClaimed", "a process of the same executable started with another `GODEBUG` setting presents the same digest", "a process of the same executable presents the same digest whatever its environment"},
		{"PremiseBack", "The digest covers trust, verifier, owner policy and the release", "One qualified release per domain therefore remains a premise. The digest covers trust, verifier, owner policy and the release"},
		{"GateRowUnanswered", "Answered for this path: the admission digest covers the release of the ES build", "Open: the admission digest covers configuration only"},
		{"OverlayHardeningDropped", "Also open: on an overlay, FUSE or network file system", "Answered: on any file system"},
		{"UpgradeStepDropped", "Open for the startup reference: after an ES upgrade the domain stays closed to the new release until the owner advances it", "After an ES upgrade the new release joins"},
		{"ReleaseNotInView", "the owner policy's document and the release; the digest is taken over", "the owner policy's document; the digest is taken over"},
		{"ReleaseNotAcrossBoundary", "the document of the owner policy, and the release.", "the document of the owner policy."},
		// The content lists name the sequence with the trust (delta audit 02
		// of PR #111, O1).
		{"SequenceNotAcrossBoundary", "plain data: the normalized trust lists and their sequence, the verifier's", "plain data: the normalized trust lists, the verifier's"},
		{"ReleaseKeepsGeneration", "Replacing trust, verifier, owner policy or the ES release advances the generation", "Replacing trust, verifier or owner policy advances the generation, and a new ES release keeps it,"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Count(handoff, tc.from) != 1 {
				t.Fatalf("mutation anchor count %d", strings.Count(handoff, tc.from))
			}
			if reliableSubmitReleaseAnswerRule(operationalHandoffOwnerDoc, strings.Replace(handoff, tc.from, tc.to, 1)) {
				t.Fatal("unsafe release mutation survived")
			}
		})
	}
	// The two parallel sentences outside the owner document (audit 01 of PR
	// #111, N1).
	for _, tc := range []struct{ name, path, from, to string }{
		{"AdmissionModelEpochRuleDropsRelease", ".docs/execution_lifecycle/es_execution_admission_model.md",
			"Replacing trust, verifier, policy or the ES release does not change the epoch.", "Replacing trust, verifier or policy does not change the epoch."},
		{"AdmissionModelViewDropsSequence", ".docs/execution_lifecycle/es_execution_admission_model.md",
			"deep copies of the normalized trust lists and their sequence, the provenance verifier", "deep copies of the normalized trust lists, the provenance verifier"},
		{"AdmissionModelViewDropsRelease", ".docs/execution_lifecycle/es_execution_admission_model.md",
			"the document of the owner policy and the release of the ES build, which the admission digest also covers.", "the document of the owner policy."},
		{"RecoveryGenerationRuleDropsRelease", ".docs/execution_lifecycle/submit_idempotency_correlation_and_recovery.md",
			"Replacing trust, verifier, policy or the ES release advances the admission generation", "Replacing trust, verifier or policy advances the admission generation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := compactText(mustRead(t, tc.path))
			if !reliableSubmitReleaseAnswerRule(tc.path, text) {
				t.Fatal("real document fails its own release rule")
			}
			if strings.Count(text, tc.from) != 1 {
				t.Fatalf("mutation anchor count %d", strings.Count(text, tc.from))
			}
			if reliableSubmitReleaseAnswerRule(tc.path, strings.Replace(text, tc.from, tc.to, 1)) {
				t.Fatal("unsafe release mutation survived")
			}
		})
	}
}

// TestReliableSubmitDocsListTheAuthorityFields pins the two format tables that
// describe a claim's authority facts: the canonical-v1 binding message and the
// frozen original. The formats have no public route yet, so no stored claim
// tells a reader that a table is out of date.
func TestReliableSubmitDocsListTheAuthorityFields(t *testing.T) {
	recovery := mustRead(t, submitRecoveryDoc)
	assertContainsAll(t, "canonical-v1 authority record", recovery,
		"| `14` authority record | `1` applicability state (present for current Submit); `2` runtime profile name; `3` workload Vault record; `4` workload-zone Vault config digest; `5` trust-flag record. Vault record: `1` mode, `2` address, `3` auth mount, `4` auth role, `5` JWT audience (strings). Trust-flag record: `1` Vault-CA present and `2` combined-TLS present (booleans). |",
	)
	assertContainsAll(t, "frozen original authority leaves", compactText(recovery),
		"ID11 authority count-9; ID12 support digest;",
		"Authority leaves, in order, are profile, Vault mode/address/auth mount/auth role/JWT audience, zone-config digest and CA/TLS applicability. Job leaves,",
	)
}
