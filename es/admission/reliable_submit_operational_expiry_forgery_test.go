package admission

// Red-team C of PRs #111 and #112 (RT112-1, Medium): a writer of ES's
// reliable-submit database who holds no key (the tests use a plain
// database/sql handle on the file, never the binding or envelope key, and
// drop or recreate no trigger) gave a claim the shape of an accepted or a
// refused row and then of an expired row, two ordinary UPDATEs that pass every
// trigger and CHECK of migration 7. Expired rows answer from their columns
// alone, and their descriptor was an unkeyed constant, so every resend
// answered "expired, accepted" or "expired, rejected" for good. Expiry now
// binds the HMAC X under the binding key into the descriptor, and every
// answer read from an expired row checks it first: these tests, adopted from
// the red-team's probes and turned round, require an integrity failure.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"execution-substrate/es/admission/internal/reliablesubmit"
)

// keylessOperationDigest recomputes latest_operation_input_digest as
// digestDurableOperationInput (internal/reliablesubmit/durable_operation.go)
// does. It is an unkeyed SHA-256, so anyone who can read the source can
// compute it.
func keylessOperationDigest(kind uint16, predecessor int64, parts ...[2]any) []byte {
	b := append([]byte("es/reliable-submit/durable-operation-input/v1"), 0)
	b = binary.BigEndian.AppendUint16(b, kind)
	b = binary.BigEndian.AppendUint64(b, uint64(predecessor))
	for _, part := range parts {
		value := part[1].([]byte)
		b = binary.BigEndian.AppendUint16(b, part[0].(uint16))
		b = binary.BigEndian.AppendUint32(b, uint32(len(value)))
		b = append(b, value...)
	}
	sum := sha256.Sum256(b)
	return sum[:]
}

// keylessExpiryDigest is the digest operation 10 had before red-team C's
// RT112-1 repair: the retention state 3 (tag 8) and the reason "retention"
// (tag 9) after predecessor, no key.
func keylessExpiryDigest(predecessor int64) []byte {
	return keylessOperationDigest(10, predecessor, [2]any{uint16(8), []byte{0, 3}}, [2]any{uint16(9), []byte("retention")})
}

func forgedRandom32(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	b[0] |= 1
	return b
}

// forgeTerminalShape is step 1: one ordinary UPDATE, through the store's
// own triggers, that moves the marked row (revision 5) to the accepted shape
// (accepted=true: phase 6, operation 8, a receipt) or the refused shape
// (phase 7, operation 9), with random bytes as the evidence.
func forgeTerminalShape(t *testing.T, f *operationalFixture, accepted bool) {
	t.Helper()
	var updated int64
	if err := f.db.QueryRow(`SELECT updated_at_unix_ns FROM reliable_submit_claims WHERE codec_version=5 AND revision=5`).Scan(&updated); err != nil {
		t.Fatalf("control: the marked row: %v", err)
	}
	at := max(updated+1, time.Now().UnixNano())
	observation, receipt, mutation := forgedRandom32(t), forgedRandom32(t), forgedRandom32(t)
	var err error
	var result interface{ RowsAffected() (int64, error) }
	if accepted {
		digest := keylessOperationDigest(8, 5, [2]any{uint16(7), receipt}, [2]any{uint16(4), observation})
		result, err = f.db.Exec(`UPDATE reliable_submit_claims SET revision=6, phase_tag=6, receipt_ref=?,
provider_observation_kind=3, provider_observation_ref=?, provider_observation_at_unix_ns=?, updated_at_unix_ns=?,
last_mutation_ref=?, latest_operation_kind=8, latest_operation_input_digest=? WHERE codec_version=5 AND revision=5`,
			receipt, observation, at, at, mutation, digest)
	} else {
		digest := keylessOperationDigest(9, 5, [2]any{uint16(4), observation})
		result, err = f.db.Exec(`UPDATE reliable_submit_claims SET revision=6, phase_tag=7,
provider_observation_kind=4, provider_observation_ref=?, provider_observation_at_unix_ns=?, updated_at_unix_ns=?,
last_mutation_ref=?, latest_operation_kind=9, latest_operation_input_digest=? WHERE codec_version=5 AND revision=5`,
			observation, at, at, mutation, digest)
	}
	if err != nil {
		t.Fatalf("the store's triggers or CHECKs refused the forged terminal shape: %v", err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("forged terminal shape: rows=%d err=%v", n, err)
	}
}

// forgeExpiry is step 2: one ordinary UPDATE that gives the row the shape
// of operation 10 with the keyless digest. It writes no evidence and needs no
// key.
func forgeExpiry(t *testing.T, f *operationalFixture) {
	t.Helper()
	var revision, updated int64
	if err := f.db.QueryRow(`SELECT revision, updated_at_unix_ns FROM reliable_submit_claims WHERE codec_version=5`).Scan(&revision, &updated); err != nil {
		t.Fatal(err)
	}
	at := max(updated+1, time.Now().UnixNano())
	result, err := f.db.Exec(`UPDATE reliable_submit_claims SET revision=?, retention_state=3, unavailable_reason='retention',
unavailable_at_unix_ns=?, updated_at_unix_ns=?, last_mutation_ref=?, latest_operation_kind=10, latest_operation_input_digest=?
WHERE codec_version=5 AND revision=?`, revision+1, at, at, forgedRandom32(t), keylessExpiryDigest(revision), revision)
	if err != nil {
		t.Fatalf("the store's triggers or CHECKs refused the forged expiry: %v", err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("forged expiry: rows=%d err=%v", n, err)
	}
}

func storeTriggers(t *testing.T, f *operationalFixture) string {
	t.Helper()
	rows, err := f.db.Query(`SELECT name || char(10) || sql FROM sqlite_master WHERE type='trigger' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var all bytes.Buffer
	for rows.Next() {
		var text string
		if err := rows.Scan(&text); err != nil {
			t.Fatal(err)
		}
		all.WriteString(text)
		all.WriteByte('\n')
	}
	return all.String()
}

func (r *operationalReceiver) setMode(mode string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.mode = mode
}

func (r *operationalReceiver) holdsJob() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.job != nil
}

// ES's own expiry no longer writes the keyless digest of operation 10: the
// descriptor binds X under the binding key (the red-team's control showed the
// old digest to be one constant in every store).
func TestOperationalExpiryDigestIsNotTheKeylessConstant(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "")
	if first := f.submit(); first.kind != operationalAccepted {
		t.Fatalf("control: accepted claim: %s", operationalResultText(first))
	}
	if n, _, check := f.domain.expireOperational(ctx, time.Now().Add(time.Hour), 8); n != 1 || check.Disposition() != reliablesubmit.OperationalApplied {
		t.Fatalf("control: ES's own expiry: n=%d disposition=%d", n, check.Disposition())
	}
	var stored []byte
	var kind int64
	if err := f.db.QueryRow(`SELECT latest_operation_kind, latest_operation_input_digest FROM reliable_submit_claims WHERE codec_version=5`).Scan(&kind, &stored); err != nil {
		t.Fatal(err)
	}
	if kind != 10 || len(stored) != 32 || bytes.Equal(stored, keylessExpiryDigest(6)) {
		t.Fatalf("operation 10 after revision 6: kind %d digest %x, the keyless constant is %x", kind, stored, keylessExpiryDigest(6))
	}
	if got := f.submit(); got.kind != operationalExpired || got.expired != reliablesubmit.OperationalExpiredAccepted {
		t.Fatalf("control: ES's own expired row answers its class: %s", operationalResultText(got))
	}
}

// forgedExpiryAnswersIntegrity requires every way to read the forged expired
// row to answer an integrity failure with no exchange with Nomad.
func forgedExpiryAnswersIntegrity(t *testing.T, f *operationalFixture) {
	t.Helper()
	ctx := context.Background()
	posts, gets := f.countExchanges()
	for name, resend := range map[string]func() operationalHandoffResult{
		"resend": f.submit,
		"recovery": func() operationalHandoffResult {
			return f.service.recoverOperational(ctx, f.domain, f.domain.caller, f.raw)
		},
		"another process": func() operationalHandoffResult {
			d := f.reopen()
			return f.service.handoffOperational(ctx, d, d.caller, f.raw)
		},
	} {
		if got := resend(); got.kind != operationalUnavailable || got.reason != reliablesubmit.OperationalIntegrity || got.expired != reliablesubmit.OperationalNotExpired {
			t.Fatalf("%s: a forged expired row answered %s class=%d, want an integrity failure", name, operationalResultText(got), got.expired)
		}
	}
	if posts.Load() != 0 || gets.Load() != 0 {
		t.Fatalf("a forged expired row made exchanges: posts=%d gets=%d", posts.Load(), gets.Load())
	}
}

// RT112-1, direction "rejected": the registration reached Nomad and the job
// is registered there, but its answer was lost, so the claim is marked and
// ambiguous. The two UPDATEs give it the refused shape and then the expired
// shape; every resend answers an integrity failure, not "expired, rejected",
// which would invite the caller to submit the work again.
func TestOperationalForgedExpiryOfARegisteredJobAnswersAnIntegrityFailure(t *testing.T) {
	ctx := context.Background()

	t.Run("ControlWithoutForgery", func(t *testing.T) {
		f := makeOperationalFixture(t, "lost-post-before-observation")
		if first := f.submit(); first.kind != operationalAmbiguous || f.claimState() != (operationalClaimState{3, 5, 0, 5, 1}) || !f.receiver.holdsJob() {
			t.Fatalf("control: marked claim with a registered job: %s state=%+v job=%t", operationalResultText(first), f.claimState(), f.receiver.holdsJob())
		}
		f.receiver.setMode("")
		if again := f.submit(); again.kind != operationalAccepted {
			t.Fatalf("control: the honest resend observes the job: %s", operationalResultText(again))
		}
	})

	f := makeOperationalFixture(t, "lost-post-before-observation")
	first := f.submit()
	if first.kind != operationalAmbiguous || f.claimState() != (operationalClaimState{3, 5, 0, 5, 1}) || !f.receiver.holdsJob() {
		t.Fatalf("control: marked claim with a registered job: %s state=%+v job=%t", operationalResultText(first), f.claimState(), f.receiver.holdsJob())
	}
	triggers := storeTriggers(t, f)

	// Step 1: refused shape with random bytes as the refusal record.
	forgeTerminalShape(t, f, false)
	if state := f.claimState(); state != (operationalClaimState{7, 6, 4, 9, 1}) {
		t.Fatalf("forged refused shape: %+v", state)
	}
	// On the active forged row the refusal record's check holds.
	f.receiver.setMode("")
	if got := f.submit(); got.kind != operationalUnavailable || got.reason != reliablesubmit.OperationalIntegrity {
		t.Fatalf("control: an active forged refusal must answer an integrity failure: %s", operationalResultText(got))
	}
	if n, skips, check := f.domain.expireOperational(ctx, time.Now().Add(time.Hour), 8); n != 0 || len(skips.Claims()) != 1 ||
		check.Disposition() != reliablesubmit.OperationalNoChange || f.claimState().retention != 1 {
		t.Fatalf("control: ES's own expiry must skip the forged refusal: n=%d skips=%d disposition=%d state=%+v",
			n, len(skips.Claims()), check.Disposition(), f.claimState())
	}

	// Step 2: expired shape.
	forgeExpiry(t, f)
	if state := f.claimState(); state != (operationalClaimState{7, 7, 4, 10, 3}) {
		t.Fatalf("forged expired shape: %+v", state)
	}
	if storeTriggers(t, f) != triggers {
		t.Fatal("the test changed a trigger; it must not")
	}
	forgedExpiryAnswersIntegrity(t, f)
	if !f.receiver.holdsJob() {
		t.Fatal("control: Nomad still holds the registered job")
	}
}

// RT112-1, direction "accepted": Nomad answered the registration with 500
// and holds no job; the claim is marked and ambiguous. The two UPDATEs give
// it the accepted shape and then the expired shape; every resend answers an
// integrity failure, not "expired, accepted" for a job never registered.
func TestOperationalForgedExpiryOfAnUnregisteredJobAnswersAnIntegrityFailure(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "post-status-500")
	first := f.submit()
	if first.kind != operationalAmbiguous || f.claimState() != (operationalClaimState{3, 5, 0, 5, 1}) || f.receiver.holdsJob() {
		t.Fatalf("control: marked claim without a job: %s state=%+v job=%t", operationalResultText(first), f.claimState(), f.receiver.holdsJob())
	}
	triggers := storeTriggers(t, f)

	forgeTerminalShape(t, f, true)
	if state := f.claimState(); state != (operationalClaimState{6, 6, 3, 8, 1}) {
		t.Fatalf("forged accepted shape: %+v", state)
	}
	if got := f.submit(); got.kind != operationalUnavailable || got.reason != reliablesubmit.OperationalIntegrity {
		t.Fatalf("control: an active forged receipt must answer an integrity failure: %s", operationalResultText(got))
	}
	if n, skips, _ := f.domain.expireOperational(ctx, time.Now().Add(time.Hour), 8); n != 0 || len(skips.Claims()) != 1 || f.claimState().retention != 1 {
		t.Fatalf("control: ES's own expiry must skip the forged receipt: n=%d skips=%d state=%+v", n, len(skips.Claims()), f.claimState())
	}

	forgeExpiry(t, f)
	if state := f.claimState(); state != (operationalClaimState{6, 7, 3, 10, 3}) {
		t.Fatalf("forged expired shape: %+v", state)
	}
	if storeTriggers(t, f) != triggers {
		t.Fatal("the test changed a trigger; it must not")
	}
	forgedExpiryAnswersIntegrity(t, f)
	if f.receiver.holdsJob() {
		t.Fatal("control: Nomad holds no job")
	}
	// A later expiry leaves the forged row alone: it is not active.
	if n, skips, check := f.domain.expireOperational(ctx, time.Now().Add(time.Hour), 8); n != 0 || skips.Total() != 0 ||
		check.Disposition() != reliablesubmit.OperationalNoChange {
		t.Fatalf("a later expiry: n=%d skips=%d disposition=%d reason=%d", n, skips.Total(), check.Disposition(), check.Reason())
	}
}

// The one-step forgery: the marked claim is given the expired shape directly,
// which would answer "expired, unknown" and stop every resend from asking
// Nomad again. It answers an integrity failure.
func TestOperationalForgedExpiryOfAMarkedClaimAnswersAnIntegrityFailure(t *testing.T) {
	f := makeOperationalFixture(t, "post-status-500")
	if first := f.submit(); first.kind != operationalAmbiguous || f.claimState() != (operationalClaimState{3, 5, 0, 5, 1}) {
		t.Fatalf("control: marked claim: %s state=%+v", operationalResultText(first), f.claimState())
	}
	forgeExpiry(t, f)
	if state := f.claimState(); state != (operationalClaimState{3, 6, 0, 10, 3}) {
		t.Fatalf("forged expired shape: %+v", state)
	}
	forgedExpiryAnswersIntegrity(t, f)
}

// The path an outside report described, an ordinary UPDATE of a refused row
// to the accepted shape, is refused by the update trigger, and so is any later
// write to an expired row and any DELETE of a claim. The forgery above works
// only from a marked row (red-team C, held).
func TestOperationalTerminalAndExpiredRowsRefuseOrdinaryUpdates(t *testing.T) {
	f := makeOperationalFixture(t, "post-status-403")
	if first := f.submit(); first.kind != operationalNotAccepted || f.claimState() != (operationalClaimState{7, 6, 4, 9, 1}) {
		t.Fatalf("control: the refused claim: %s state=%+v", operationalResultText(first), f.claimState())
	}
	at := time.Now().UnixNano()
	observation, receipt, mutation := forgedRandom32(t), forgedRandom32(t), forgedRandom32(t)
	digest := keylessOperationDigest(8, 6, [2]any{uint16(7), receipt}, [2]any{uint16(4), observation})
	if _, err := f.db.Exec(`UPDATE reliable_submit_claims SET revision=7, phase_tag=6, receipt_ref=?,
provider_observation_kind=3, provider_observation_ref=?, provider_observation_at_unix_ns=?, updated_at_unix_ns=?,
last_mutation_ref=?, latest_operation_kind=8, latest_operation_input_digest=? WHERE codec_version=5 AND revision=6`,
		receipt, observation, at, at, mutation, digest); err == nil || !strings.Contains(err.Error(), "invalid operational progress") {
		t.Fatalf("a refused row took the accepted shape: %v", err)
	}
	forgeExpiry(t, f)
	if _, err := f.db.Exec(`UPDATE reliable_submit_claims SET revision=revision+1, phase_tag=6, receipt_ref=?, latest_operation_kind=8 WHERE codec_version=5`,
		receipt); err == nil || !strings.Contains(err.Error(), "expired operational claim is immutable") {
		t.Fatalf("an expired row took a write: %v", err)
	}
	if _, err := f.db.Exec(`DELETE FROM reliable_submit_claims WHERE codec_version=5`); err == nil {
		t.Fatal("a claim row was deleted")
	}
}
