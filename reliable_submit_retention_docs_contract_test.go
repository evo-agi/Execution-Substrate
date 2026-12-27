package executionsubstrate_test

import (
	"strings"
	"testing"
)

const reliableSubmitPersistenceDoc = ".docs/execution_lifecycle/reliable_submit_persistence_and_concurrency.md"

const reliableSubmitAdmissionModelDoc = ".docs/execution_lifecycle/es_execution_admission_model.md"

// reliableSubmitRefusalAndExpiry lists, per document, the sentences of the
// codec-5 refusal record (CP-NOMAD-ACL) and the in-row expiry of migration 7.
// Each required sentence must appear exactly once; the retired wordings, which
// forbade both, must not appear.
var reliableSubmitRefusalAndExpiry = []struct {
	path      string
	required  []string
	forbidden []string
}{
	{operationalHandoffOwnerDoc, []string{
		"Append migration 7, under the same checked opening transaction, to rebuild claims for the codec-5 refusal record and expiry and to add the custody disposal queue (\"Migration 7\" below).",
		"1 pending, 3 effect-capable assigned, 6 accepted, 7 provably not accepted.",
		"The refusal record preserves run/time and changes a marked 3 to 7. Phases 6 and 7 never change.",
		"One atomic refusal record writes kind=4 ref/time and leaves the receipt NULL.",
		"On marker without receipt or refusal record disclose ambiguity.",
		"The refusal record of §6 is the only negative terminal.",
		"Expiry sets retention_state 3, unavailable_at_unix_ns and the reason `retention` once; expires_at_unix_ns stays NULL.",
		"An expired row is immutable and keeps its caller/key occupied; its original custody file is queued for deletion.",
		"Kind codes 1, 2, 3, 4, 5, 8, 9 and 10 across the selected transitions.",
		"For kind 1 use existing establish with immutable descriptor, kind 2 binds run, kind 3 binds intent ref, kind 4 stage ref, kind 5 marker ref, kind 8 binds receipt then positive observation ref, kind 9 binds the refusal observation ref and kind 10 binds the retention state, the reason and the expiry HMAC X (§5).",
		"Kind=0 with NULL receipt/ref/time until phase 6 or 7.",
		"No durable ambiguous observation, reconciliation or stage-repair mutation.",
		"NULL, 1, NULL, empty text respectively while active.",
		"Applied, confirmed or exact replay project the same run as provably not accepted, with no receipt.",
		"No operations 6 or 7 on codec 5.",
		"migration 7 extends the exception to kinds 9 and 10 (below).",
		"Migration 7 rebuilds `reliable_submit_claims` under the same checked opening transaction, as migration 5 did: the same 47 columns, the same constraints for codecs 1–4, every row copied with its physical rowid, and both row sets compared with explicit BINARY text comparison before the old table is dropped and its triggers and run index are created again.",
		"SQLite cannot change a table constraint in place, and two codec-5 rules change:",
		"Refusal record (operation 9, `CP-NOMAD-ACL`): from a marked phase-3 row at revision 5 without a receipt, one write sets phase 7 and provider observation kind 4 with its reference and time, leaves the receipt NULL and moves the revision to 6.",
		"Expiry (operation 10): an active row moves once to `retention_state` 3 with `unavailable_at_unix_ns` and the fixed reason `retention`.",
		"The row keeps every other column, so its caller, key, run, phase, marker and receipt stay readable, and no later write applies to it.",
		"The admission clause of the codec-5 update trigger exempts kinds 8, 9 and 10: each records an answer to a POST already sent or closes a claim, and none sends anything.",
		"Inserts and kinds 2 to 5 still need an enabled admission row.",
		"Only the codec-5 expiry trigger inserts a row, in the transaction of the expiry.",
		"A row leaves the queue only after its file has been unlinked or found absent, and nothing deletes a custody file the queue does not name.",
		"Migration 7 also creates `reliable_submit_custody_disposal`, a STRICT table with one row for each original custody object waiting to be deleted: the object reference (the expired row's `envelope_ref`), the claim rowid and the time it was queued.",
		"It adds one partial index on active codec-5 rows by `updated_at_unix_ns`, and changes no other table.",
		"Closed command variants Establish, Assign, Intent, Stamp, Accept, Refuse, Expire",
		"| Refusal record | Only a registration answered 401 or 403 in this invocation (§6) records operation 9.",
		"Refusal or unknown leaves eligible marker ambiguity. |",
		"| RegistrationRefused | Record the refusal (operation 9) when Nomad answers the registration 401 or 403; never send it again | 0 |",
		"A registration that Nomad answers with HTTP 401 or 403 is a definite refusal (`CP-NOMAD-ACL`, §8).",
		"Only the pinned Nomad answers on the direct connection, and in the qualified Nomad version every path that answers 401 or 403 to `POST /v1/jobs` ends before the registration's Raft write.",
		"In Nomad v2.1.1 (`d0f21042997689c7690421ede8849be694e2ce46`) the HTTP layer answers 403 only for an error that carries its own HTTP code or that ends in `Permission denied`, `ACL token not found` or the registration-disabled error ([errCodeFromHandler](https://github.com/hashicorp/nomad/blob/d0f21042997689c7690421ede8849be694e2ce46/command/agent/http.go#L752-L779)).",
		"On this path the coded errors carry 400 or 405 ([`JobsRequest`](https://github.com/hashicorp/nomad/blob/d0f21042997689c7690421ede8849be694e2ce46/command/agent/job_endpoint.go#L28-L37), [`jobUpdate`](https://github.com/hashicorp/nomad/blob/d0f21042997689c7690421ede8849be694e2ce46/command/agent/job_endpoint.go#L555-L614)), and `Job.Register` returns no coded error.",
		"[`Job.Register`](https://github.com/hashicorp/nomad/blob/d0f21042997689c7690421ede8849be694e2ce46/nomad/job_endpoint.go#L93-L111) and [`doRegister`](https://github.com/hashicorp/nomad/blob/d0f21042997689c7690421ede8849be694e2ce46/nomad/job_endpoint.go#L115-L207) return each of those before the [Raft apply](https://github.com/hashicorp/nomad/blob/d0f21042997689c7690421ede8849be694e2ce46/nomad/job_endpoint.go#L342-L362), and after it only the multiregion steps run, which do nothing in this edition ([job_endpoint_ce.go](https://github.com/hashicorp/nomad/blob/d0f21042997689c7690421ede8849be694e2ce46/nomad/job_endpoint_ce.go#L29-L37)).",
		"The only 401 comes from the [task API's authentication](https://github.com/hashicorp/nomad/blob/d0f21042997689c7690421ede8849be694e2ce46/command/agent/http.go#L1290-L1295), before any handler.",
		"ES records operation 9 in the same invocation: phase 7, provider observation kind 4 with a reference that binds the run, marker, request digest and HTTP status, and no receipt.",
		"That registration is never sent again, and every resend answers the stored refusal without reading Nomad.",
		"If the record does not commit, the claim keeps its marker and stays ambiguous, as after any other inconclusive answer; ES never infers the refusal later.",
		"The argument is tied to the qualified Nomad version and is checked again whenever that version changes, with the observation template (§8).",
		"| RegistrationRefused | Nomad answered the one POST of the applied marker with 401 or 403, recorded by operation 9 | 0 | NeverPost | Same run, provably not accepted, no receipt |",
		"Answered for this path: a 401 or 403 answer to the registration is recorded as a refusal and never sent again (§6, operation 9).",
		"Open for the startup reference: the observation template captured from the qualified Nomad version and the `NomadTokenID` comparison of the selected answers, which the commissioning change carries. |",
		"Expiry measures a row's age from its last write (`updated_at_unix_ns`).",
		"Its operation descriptor binds the retention state, the reason and X after the predecessor revision.",
		"X is an HMAC under the row's binding key over the row's identity, its predecessor revision, its expiry time and every column whose value the store's own check does not fix (§5, Preimages).",
		"The store's own check holds no key: it requires only a complete descriptor of the row's own mutation.",
		"Every answer read from an expired row first recomputes the descriptor with the binding key the resend presents, and a row whose descriptor differs answers an integrity failure.",
		"So a writer of the database file who holds no key cannot make a row answer as expired, nor make an expired row answer from other columns.",
		// Check 01 of PR #149 (C01-F1): what X does not stop, and why only
		// verified evidence gives a definite class.
		"Such a writer can still roll a live row back to an earlier shape before it expires, and expiry then seals that shape; so an expired row answers `accepted` or `rejected` only from a receipt or a refusal record that expiry verified under the row's keys (below), never from a missing marker.",
		// `rejected` rests on a premise about Nomad that no key can check.
		"A verified refusal record proves that Nomad answered 401 or 403, not by itself that Nomad stored nothing: `rejected` is true only while the premise of `CP-NOMAD-ACL` (§8) holds, that in the qualified Nomad version no path with such an answer reaches the registration's Raft write (§6).",
		"A row that holds a receipt or a refusal record answers `accepted` or `rejected` for the life of the installation once it expires, and its custody object may then be gone.",
		"So before such a row expires, expiry verifies the receipt or the refusal record against the row's authenticated custody original, as a resend does.",
		"The job it checks them against names the same run submitter as the resend's: the one caller whose deliveries the private path accepts, so the caller of every claim it holds.",
		"If that evidence does not verify, that row never expires: it stays active and keeps answering an integrity failure, while the other rows of the batch still expire, so such a row never holds expiry back.",
		"A row written under a binding or envelope key that the expiry was not given, or that is revoked, is counted without being checked and does not expire, whether it holds such evidence or not: expiry computes X under the row's binding key.",
		// Check 03 of PR #149 (C03-N1): the window red-team C held.
		"A key revoked after expiry checked a row does not stop that expiry: the row expires and then answers an integrity failure, as every row under a revoked key does.",
		"If the expiry cannot read the key registry, it refuses and expires nothing.",
		"Expiry reports every claim it skipped and how many it could not check, and ES logs one line for each skipped claim and one line with the count.",
		// Check 02 of PR #149 (C02-F1): expiry seals only the row it checked.
		"Expiry seals only the row it checked: a row written since it was read for the check, by a delivery, by another expiry or by a writer of the database file who holds no key, even at the same revision, is left for a later expiry, which checks it again.",
		"An expired claim answers from its row alone and never reads its custody object.",
		"It answers only once X verifies under the binding key the resend presents; otherwise it answers an integrity failure.",
		"A delivery whose receipt or refusal record finds its row expired by a concurrent expiry answers the class that row records, after the same check.",
		"Nothing deletes custody files yet: a trigger refuses every DELETE from the queue, as another refuses every UPDATE, and the change that adds the deleter replaces it.",
		"| X expiry authenticator | HMAC-SHA-256 binding key over `ESOHEXP1`, u64 physical positive rowid, caller B32, key ref B32, F(PB1), u16 resolved mask, u16 inapplicable mask, u64 creation ns, T(assignment), u64 predecessor revision, u64 expiry ns, u16 phase tag, F(run), F(receipt ref), F(I ref), T(intent), F(S ref), T(stage), F(D ref), T(marker), u16 provider observation kind, F(observation ref), T(observation), u16 reconciliation kind, F(reconciliation ref), T(reconciliation), F(canonical envelope ref), u64 envelope size, file digest B32, F(binding key ID), binding FP B32, F(envelope key ID), envelope FP B32, intent commitment B32, context commitment B32 |",
		"X reads the expired row's columns; an absent reference is F of no bytes, and T(t) is u8 0 for an absent time, else u8 1 and u64 ns.",
		"Operation 10's descriptor binds, after the retention state and the reason, X as part tag 11.",
		"| N durable refusal record ref | HMAC-SHA-256 binding key over `ESOHREF1`, O, F(run), S, D, P, L, SHA-256 B32 of the exact registration body sent, u16 HTTP status (401 or 403) |",
		"A resend of the same body gets the class the row records: `accepted` for phase 6; `rejected` for phase 7; `unknown` for every other row, a marked row with neither a receipt nor a refusal record and a row without a dispatch marker alike.",
		"A missing marker is no evidence that a registration was never sent: a writer of the database file who holds no key can roll a marked or accepted row back to the staged shape before expiry, even by writing back a staged row that ES itself wrote.",
		"The cost: a claim that ES staged and then stopped before it wrote the marker never sent its registration, yet answers `unknown` once it expires.",
		"Another body under the same key is a conflict, judged from the intent commitment the row keeps.",
	}, []string{
		"`rejected` for phase 7 and for a row without a dispatch marker",
		"no row of the batch expires",
		"No operations 6, 7, 9 or 10 on codec 5",
		"Always charged and occupied",
		"No durable ambiguous/no-acceptance observation, negative terminal or stage-repair mutation",
		"Kind codes 1, 2, 3, 4, 5 and 8 across",
		"Kind=0 with NULL receipt/ref/time until phase 6. One atomic acceptance",
		"Its operation descriptor binds only the retention state and the reason",
		"a reader recomputes it from the row and refuses a row whose descriptor differs",
		"kind 10 binds the retention state and reason.",
		"A row whose evidence was written under a binding or envelope key",
		"A row that gains such evidence after it was checked is left for a later expiry.",
	}},
	{reliableSubmitPersistenceDoc, []string{
		"Migration 7 extends that exception to the refusal record and expiry, which send nothing",
		"For codec 5, expiry is operation 10 on the claim row itself: the row moves once to the tombstoned retention state and keeps its caller, key, run, phase and effect facts, and its original custody file is queued for deletion in the same transaction",
		"No claim row is deleted.",
	}, nil},
	{reliableSubmitAdmissionModelDoc, []string{
		"The lock is not reentrant, so neither `operationalAdmissionWrite` nor `ExpireOperational` may be reached from a callback of a borrow on the same handle.",
	}, []string{
		"so `operationalAdmissionWrite` must not be reached from a callback",
	}},
	{submitRecoveryDoc, []string{
		"Another body under an expired key answers 409 `submit_key_conflict`, judged from the intent commitment the expired claim keeps.",
		"A claim that never sent its registration (no dispatch marker) also becomes a tombstone once it is older than the window, with the class `unknown`: only a receipt or a refusal record, checked under the claim's keys before it expires, gives a tombstone the class `accepted` or `rejected`, and a missing marker is no such evidence.",
	}, []string{
		"with the class `rejected`, since nothing it sent can run",
	}},
}

func reliableSubmitRefusalAndExpiryRule(path, text string) bool {
	for _, doc := range reliableSubmitRefusalAndExpiry {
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

func TestReliableSubmitRefusalAndExpiryDocsContract(t *testing.T) {
	for _, doc := range reliableSubmitRefusalAndExpiry {
		text := compactText(mustRead(t, doc.path))
		for _, s := range doc.required {
			if n := strings.Count(text, s); n != 1 {
				t.Errorf("%s holds %d copies of %q, want 1", doc.path, n, s)
			}
		}
		assertContainsNone(t, doc.path+" retired codec-5 wording", text, doc.forbidden...)
		if !reliableSubmitRefusalAndExpiryRule(doc.path, text) {
			t.Errorf("%s fails its own refusal and expiry rule", doc.path)
		}
	}
}

func TestReliableSubmitRefusalAndExpiryRejectsUnsafeMutants(t *testing.T) {
	docs := map[string]string{}
	for _, doc := range reliableSubmitRefusalAndExpiry {
		docs[doc.path] = compactText(mustRead(t, doc.path))
		if !reliableSubmitRefusalAndExpiryRule(doc.path, docs[doc.path]) {
			t.Fatalf("real %s fails its own refusal and expiry rule", doc.path)
		}
	}
	for _, tc := range []struct{ name, path, from, to string }{
		{"RefusalResent", operationalHandoffOwnerDoc, "That registration is never sent again", "That registration may be sent again"},
		{"RefusalInferredLater", operationalHandoffOwnerDoc, "ES never infers the refusal later", "a later 404 records the refusal"},
		{"RefusalAfterRaft", operationalHandoffOwnerDoc, "ends before the registration's Raft write", "may end after the registration's Raft write"},
		{"RefusalRecordProvesNoEffect", operationalHandoffOwnerDoc, "answered 401 or 403, not by itself that Nomad stored nothing", "answered 401 or 403, and so that Nomad stored nothing"},
		{"RefusalWithReceipt", operationalHandoffOwnerDoc, "leaves the receipt NULL and moves the revision to 6", "writes a receipt and moves the revision to 6"},
		{"RefusalReadsNomad", operationalHandoffOwnerDoc, "every resend answers the stored refusal without reading Nomad", "every resend reads Nomad again"},
		{"RefusalUnbound", operationalHandoffOwnerDoc, "a reference that binds the run, marker, request digest and HTTP status", "a reference"},
		{"NomadVersionUntied", operationalHandoffOwnerDoc, "is checked again whenever that version changes", "holds for every Nomad version"},
		{"TerminalChanges", operationalHandoffOwnerDoc, "Phases 6 and 7 never change.", "Phase 7 may become 6 on a later observation."},
		{"ExpiredRowWritable", operationalHandoffOwnerDoc, "and no later write applies to it", "and a resend may reactivate it"},
		{"ExpiredKeyFreed", operationalHandoffOwnerDoc, "keeps its caller/key occupied", "frees its caller/key"},
		{"DisposalUnbounded", operationalHandoffOwnerDoc, "nothing deletes a custody file the queue does not name", "the disposal step deletes every unreferenced custody file"},
		{"DisposalOutsideExpiry", operationalHandoffOwnerDoc, "Only the codec-5 expiry trigger inserts a row, in the transaction of the expiry.", "The disposal step inserts rows after the expiry commits."},
		{"EffectsWithoutAdmission", operationalHandoffOwnerDoc, "Inserts and kinds 2 to 5 still need an enabled admission row.", "Inserts and kinds 2 to 5 need no admission row."},
		{"OldOperationsBan", operationalHandoffOwnerDoc, "No operations 6 or 7 on codec 5.", "No operations 6, 7, 9 or 10 on codec 5."},
		{"GateRowUnanswered", operationalHandoffOwnerDoc, "Answered for this path: a 401 or 403 answer to the registration", "Open: a 401 or 403 answer to the registration"},
		{"MigrationWithoutCompare", operationalHandoffOwnerDoc, "and both row sets compared with explicit BINARY text comparison before the old table is dropped", "and the old table dropped"},
		{"RefusalAfterApplyCited", operationalHandoffOwnerDoc, "return each of those before the [Raft apply]", "return some of those after the [Raft apply]"},
		{"Any403Counts", operationalHandoffOwnerDoc, "the HTTP layer answers 403 only for an error that carries", "the HTTP layer may answer 403 for any error, for example one that carries"},
		{"CodedRegistration403", operationalHandoffOwnerDoc, "On this path the coded errors carry 400 or 405", "On this path a coded error may carry 403"},
		{"RegisterCodedError", operationalHandoffOwnerDoc, "and `Job.Register` returns no coded error.", "and `Job.Register` may return a coded 403."},
		{"DisposalQueueUnindexed", operationalHandoffOwnerDoc, "It adds one partial index on active codec-5 rows by `updated_at_unix_ns`, and changes no other table.", "It changes the key registry."},
		{"ExpiryDeletesRow", reliableSubmitPersistenceDoc, "No claim row is deleted.", "The claim row is deleted."},
		{"ExpiredReadsCustody", operationalHandoffOwnerDoc, "An expired claim answers from its row alone and never reads its custody object.", "An expired claim reads its custody object first."},
		{"MarkedExpiresRejected", operationalHandoffOwnerDoc, "`rejected` for phase 7; `unknown` for every other row, a marked row", "`rejected` for phase 7 and for a marked row; `unknown` for every other row, a marked row"},
		{"NeverSentExpiresRejected", operationalHandoffOwnerDoc, "`rejected` for phase 7; `unknown`", "`rejected` for phase 7 and for a row without a dispatch marker; `unknown`"},
		{"MissingMarkerIsEvidence", operationalHandoffOwnerDoc, "A missing marker is no evidence that a registration was never sent:", "A missing marker shows that a registration was never sent:"},
		{"StagedReplayUnstated", operationalHandoffOwnerDoc, ", even by writing back a staged row that ES itself wrote.", "."},
		{"CrashBeforeMarkerCostHidden", operationalHandoffOwnerDoc, " The cost: a claim that ES staged and then stopped before it wrote the marker never sent its registration, yet answers `unknown` once it expires.", ""},
		{"RollbackBeforeExpiryUnstated", operationalHandoffOwnerDoc, "Such a writer can still roll a live row back to an earlier shape before it expires, and expiry then seals that shape;", "Such a writer cannot change a live row;"},
		{"ExpiredOtherBodyTakesClass", operationalHandoffOwnerDoc, "Another body under the same key is a conflict", "Another body under the same key gets the recorded class"},
		{"AgeFromCreation", operationalHandoffOwnerDoc, "Expiry measures a row's age from its last write (`updated_at_unix_ns`).", "Expiry measures a row's age from its creation."},
		{"DescriptorUnchecked", operationalHandoffOwnerDoc, "Every answer read from an expired row first recomputes the descriptor with the binding key the resend presents, and a row whose descriptor differs answers an integrity failure.", "Every answer read from an expired row trusts the stored descriptor."},
		{"ExpiryDescriptorKeyless", operationalHandoffOwnerDoc, "binds the retention state, the reason and X after the predecessor revision.", "binds only the retention state and the reason after the predecessor revision."},
		{"ExpiredAnswerUnchecked", operationalHandoffOwnerDoc, "It answers only once X verifies under the binding key the resend presents; otherwise it answers an integrity failure.", "It answers its class without a key."},
		{"ExpiryRaceIntegrity", operationalHandoffOwnerDoc, "finds its row expired by a concurrent expiry answers the class that row records", "finds its row expired by a concurrent expiry answers an integrity failure"},
		{"ExpiryUnderOtherKeys", operationalHandoffOwnerDoc, "does not expire, whether it holds such evidence or not:", "does not expire if it holds such evidence; any other row expires:"},
		{"DisposalQueueDeletable", operationalHandoffOwnerDoc, "a trigger refuses every DELETE from the queue", "any statement may delete a queue row"},
		{"ExpiryAuthenticatorDomain", operationalHandoffOwnerDoc, "binding key over `ESOHEXP1`, u64 physical positive rowid", "binding key over `ESOHREF1`, u64 physical positive rowid"},
		{"ExpiryAuthenticatorWithoutReceipt", operationalHandoffOwnerDoc, "F(run), F(receipt ref), F(I ref), T(intent)", "F(run), F(I ref), T(intent)"},
		{"ExpiryAuthenticatorWithoutMarker", operationalHandoffOwnerDoc, "F(D ref), T(marker), u16 provider observation kind", "u16 provider observation kind"},
		{"ExpiryAuthenticatorWithoutPredecessor", operationalHandoffOwnerDoc, "T(assignment), u64 predecessor revision, u64 expiry ns", "T(assignment), u64 expiry ns"},
		{"PublicOtherBodyGets410", submitRecoveryDoc, "Another body under an expired key answers 409 `submit_key_conflict`", "Another body under an expired key answers 410 with the recorded class"},
		{"RefusalRefReceiptDomain", operationalHandoffOwnerDoc, "binding key over `ESOHREF1`, O, F(run)", "binding key over `ESOHREC1`, O, F(run)"},
		{"RefusalRefDigestFirst", operationalHandoffOwnerDoc, "`ESOHREF1`, O, F(run), S, D, P, L, SHA-256 B32 of the exact registration body sent,", "`ESOHREF1`, SHA-256 B32 of the exact registration body sent, O, F(run), S, D, P, L,"},
		{"RefusalRefStatusDropped", operationalHandoffOwnerDoc, "body sent, u16 HTTP status (401 or 403) |", "body sent |"},
		{"ExpiryTrustsEvidence", operationalHandoffOwnerDoc, "expiry verifies the receipt or the refusal record against the row's authenticated custody original", "expiry trusts the receipt or the refusal record the row holds"},
		{"ExpirySubmitterUnbound", operationalHandoffOwnerDoc, "names the same run submitter as the resend's: the one caller whose deliveries the private path accepts", "names no run submitter"},
		{"UnverifiedEvidenceExpires", operationalHandoffOwnerDoc, "that row never expires: it stays active and keeps answering an integrity failure", "that row expires with the class `unknown`"},
		{"UnverifiedEvidenceStallsTheBatch", operationalHandoffOwnerDoc, "while the other rows of the batch still expire, so such a row never holds expiry back", "and no other row of the batch expires"},
		{"UnusableKeyEvidenceExpires", operationalHandoffOwnerDoc, "is counted without being checked and does not expire", "expires without being checked"},
		{"RevokedKeyEvidenceChecked", operationalHandoffOwnerDoc, "that the expiry was not given, or that is revoked,", "that the expiry was not given,"},
		{"RevokedAfterCheckStopsExpiry", operationalHandoffOwnerDoc, "A key revoked after expiry checked a row does not stop that expiry: the row expires", "A key revoked after expiry checked a row stops that expiry: the row stays active"},
		{"RevokedAfterCheckAnswersClass", operationalHandoffOwnerDoc, "the row expires and then answers an integrity failure, as every row under a revoked key does.", "the row expires and then answers the class it records."},
		{"RegistryReadFailureCountsKeysUnusable", operationalHandoffOwnerDoc, "If the expiry cannot read the key registry, it refuses and expires nothing.", "If the expiry cannot read the key registry, it counts the keys as unusable."},
		{"WholeBatchRuleBack", operationalHandoffOwnerDoc, "so such a row never holds expiry back.", "so such a row never holds expiry back. If that evidence does not verify, no row of the batch expires."},
		{"SkipsUnreported", operationalHandoffOwnerDoc, "Expiry reports every claim it skipped and how many it could not check, and ES logs one line for each skipped claim and one line with the count.", "Expiry skips such claims silently."},
		{"SkipsLoggedOnlyInTotal", operationalHandoffOwnerDoc, "ES logs one line for each skipped claim and one line with the count", "ES logs one line with the count"},
		{"LateEvidenceExpires", operationalHandoffOwnerDoc, "is left for a later expiry", "expires with the class its row holds"},
		{"ExpirySealsByRevision", operationalHandoffOwnerDoc, "Expiry seals only the row it checked:", "Expiry seals a row whose revision is unchanged since its check:"},
		{"SameRevisionRewriteExpires", operationalHandoffOwnerDoc, ", even at the same revision, is left", ", at another revision, is left"},
		{"KeylessRewriteAfterCheckUnstated", operationalHandoffOwnerDoc, ", by another expiry or by a writer of the database file who holds no key, even", " or by another expiry, even"},
		{"RewrittenRowNotCheckedAgain", operationalHandoffOwnerDoc, "is left for a later expiry, which checks it again.", "is left for a later expiry, which seals it."},
		{"TerminalClassTemporary", operationalHandoffOwnerDoc, "for the life of the installation once it expires", "until the window ends again once it expires"},
		{"TerminalKindOnlyOnAcceptance", operationalHandoffOwnerDoc, "Kind=0 with NULL receipt/ref/time until phase 6 or 7.", "Kind=0 with NULL receipt/ref/time until phase 6."},
		{"AmbiguousObservationDurable", operationalHandoffOwnerDoc, "No durable ambiguous observation, reconciliation or stage-repair mutation.", "A durable ambiguous observation may be recorded."},
		{"ActiveRetentionReason", operationalHandoffOwnerDoc, "NULL, 1, NULL, empty text respectively while active.", "NULL, 1, NULL, `retention` respectively while active."},
		{"MarkerDescriptorDropped", operationalHandoffOwnerDoc, "kind 4 stage ref, kind 5 marker ref, kind 8 binds", "kind 4 stage ref, kind 8 binds"},
		{"Migration7ColumnsChange", operationalHandoffOwnerDoc, "as migration 5 did: the same 47 columns, the same constraints for codecs 1–4,", "with 48 columns and new constraints for codecs 1–4,"},
		{"RefusalReplayAccepted", operationalHandoffOwnerDoc, "project the same run as provably not accepted, with no receipt.", "project the same run as accepted, with a receipt."},
		{"ExpiryReentrant", reliableSubmitAdmissionModelDoc, "so neither `operationalAdmissionWrite` nor `ExpireOperational` may be reached", "so `ExpireOperational` may be reached, but not `operationalAdmissionWrite`,"},
		{"NeverSentStaysActive", submitRecoveryDoc, "also becomes a tombstone once it is older than the window, with the class `unknown`", "stays active for good"},
		{"NeverSentTombstoneRejected", submitRecoveryDoc, "with the class `unknown`: only a receipt", "with the class `rejected`: only a receipt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := docs[tc.path]
			if strings.Count(text, tc.from) != 1 {
				t.Fatalf("mutation anchor count %d", strings.Count(text, tc.from))
			}
			if reliableSubmitRefusalAndExpiryRule(tc.path, strings.Replace(text, tc.from, tc.to, 1)) {
				t.Fatal("unsafe refusal or expiry mutation survived")
			}
		})
	}
}
