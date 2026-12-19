package admission

// Behaviour of the private path's retention change (PR #112) that red-team C
// of PRs #111 and #112 showed, adopted from its probes: RT112-2 (a delivery
// that loses the race to expiry answers the expired class) and RT112-3 (the
// disposal queue refuses a DELETE) turned round, and the checks that held,
// which no other test covered.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"execution-substrate/es/admission/internal/reliablesubmit"
)

// operationalBodyUnderAnotherKey is the fixture request with another submit key.
func operationalBodyUnderAnotherKey(t *testing.T, f *operationalFixture, fill byte) []byte {
	t.Helper()
	var request map[string]any
	if err := json.Unmarshal(f.raw, &request); err != nil {
		t.Fatal(err)
	}
	request["reliable_submit"].(map[string]any)["submit_key"] = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{fill}, 32))
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func operationalClaimRows(t *testing.T, f *operationalFixture) int {
	t.Helper()
	var rows int
	if err := f.db.QueryRow(`SELECT count(*) FROM reliable_submit_claims WHERE codec_version=5`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	return rows
}

func operationalQueuedDisposals(t *testing.T, f *operationalFixture) int {
	t.Helper()
	var rows int
	if err := f.db.QueryRow(`SELECT count(*) FROM reliable_submit_custody_disposal`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	return rows
}

// RT112-2: expiry runs while Nomad holds the one registration of a marked
// claim, with the cutoff "now" (there is no minimum age). Nomad then registers
// the job and answers 200. The receipt write finds the expired row (stale),
// and the delivery answers the class that row records, "expired, unknown", as
// the same race with a 403 does, not an integrity failure. The job runs in
// Nomad while every later resend answers "expired, unknown" from the row and
// never asks Nomad again (the known mid-delivery expiry of RS-RETAIN, pinned
// until a minimum age exists).
func TestOperationalExpiryDuringAnAcceptedRegistration(t *testing.T) {
	ctx := context.Background()

	t.Run("RefusedRegistration", func(t *testing.T) {
		f := makeOperationalFixture(t, "post-status-403")
		done, release := f.holdRegistration(ctx)
		time.Sleep(2 * time.Millisecond)
		if n, _, _ := f.domain.expireOperational(ctx, time.Now(), 8); n != 1 {
			t.Fatalf("expiry during the registration: n=%d", n)
		}
		release()
		out := awaitOperationalDelivery(t, done)
		if out.kind != operationalExpired || out.expired != reliablesubmit.OperationalExpiredUnknown ||
			out.operation != reliablesubmit.OperationalRefuse || out.write != reliablesubmit.OperationalStale {
			t.Fatalf("the 403 delivery that lost to expiry: %s class=%d", operationalResultText(out), out.expired)
		}
	})

	t.Run("RefusalRecordedThenExpiredBeforeTheReceipt", func(t *testing.T) {
		// Check 01 of PR #149 (C01-N1): the receipt write finds a row that
		// another delivery's refusal record for the same marker closed and
		// that expiry then expired as "rejected". It answers that class, not
		// a fixed "unknown". (Nomad holds the job: the refusal record is
		// the race the handoff document names for two answers to one
		// marker.)
		f := makeOperationalFixture(t, "")
		var binding operationalDispatchBinding
		f.domain.proof = &operationalHandoffProofHooks{beforeConsume: func(s *liveSender, _ *handoffOwner) { binding = s.binding }}
		done, release := f.holdRegistration(ctx)
		var refused operationalHandoffResult
		check, err := f.borrowOperationalClaim(ctx, func(a *reliablesubmit.OperationalAccess, p reliablesubmit.OperationalProjection, job operationalJob) {
			refused = f.domain.recordOperationalRefusal(ctx, a, p, job, operationalAck{nomadRefusal: 403, request: binding.request})
		})
		if err != nil || check.Disposition() != reliablesubmit.OperationalCurrent || refused.kind != operationalNotAccepted ||
			refused.write != reliablesubmit.OperationalApplied {
			t.Fatalf("control: the refusal record: err=%v disposition=%d kind=%d write=%d", err, check.Disposition(), refused.kind, refused.write)
		}
		if n, skips, check := f.domain.expireOperational(ctx, time.Now().Add(time.Hour), 8); n != 1 || skips.Total() != 0 ||
			check.Disposition() != reliablesubmit.OperationalApplied || f.claimState() != (operationalClaimState{7, 7, 4, 10, 3}) {
			t.Fatalf("expiry of the refused row: n=%d skips=%d disposition=%d state=%+v", n, skips.Total(), check.Disposition(), f.claimState())
		}
		release()
		out := awaitOperationalDelivery(t, done)
		if out.kind != operationalExpired || out.expired != reliablesubmit.OperationalExpiredNotAccepted || out.run != "" ||
			out.receipt.Valid() || out.operation != reliablesubmit.OperationalAccept || out.write != reliablesubmit.OperationalStale {
			t.Fatalf("the 200 delivery that found the expired refused row: %s class=%d operation=%d write=%d",
				operationalResultText(out), out.expired, out.operation, out.write)
		}
	})

	f := makeOperationalFixture(t, "")
	done, release := f.holdRegistration(ctx)
	if state := f.claimState(); state != (operationalClaimState{3, 5, 0, 5, 1}) {
		t.Fatalf("control: the marked claim while Nomad holds the registration: %+v", state)
	}
	time.Sleep(2 * time.Millisecond)
	n, skips, check := f.domain.expireOperational(ctx, time.Now(), 8)
	if n != 1 || skips.Total() != 0 || check.Disposition() != reliablesubmit.OperationalApplied ||
		f.claimState() != (operationalClaimState{3, 6, 0, 10, 3}) {
		t.Fatalf("expiry during the registration: n=%d skips=%d disposition=%d state=%+v", n, skips.Total(), check.Disposition(), f.claimState())
	}
	release()
	out := awaitOperationalDelivery(t, done)
	if !f.receiver.holdsJob() {
		t.Fatal("control: Nomad registered the job")
	}
	if out.kind != operationalExpired || out.expired != reliablesubmit.OperationalExpiredUnknown || out.run != "" ||
		out.operation != reliablesubmit.OperationalAccept || out.write != reliablesubmit.OperationalStale {
		t.Fatalf("the 200 delivery that lost to expiry: %s class=%d", operationalResultText(out), out.expired)
	}

	posts, gets := f.countExchanges()
	for name, resend := range map[string]func() operationalHandoffResult{
		"resend": f.submit,
		"recovery": func() operationalHandoffResult {
			return f.service.recoverOperational(ctx, f.domain, f.domain.caller, f.raw)
		},
	} {
		got := resend()
		if got.kind != operationalExpired || got.expired != reliablesubmit.OperationalExpiredUnknown || got.run != "" {
			t.Fatalf("%s: %s class=%d", name, operationalResultText(got), got.expired)
		}
	}
	if posts.Load() != 0 || gets.Load() != 0 || !f.receiver.holdsJob() {
		t.Fatalf("posts=%d gets=%d job=%t", posts.Load(), gets.Load(), f.receiver.holdsJob())
	}
}

// Red-team C, hypothesis 8 (by design; availability only). One 403 from Nomad, as during
// a token rotation, refuses the claim for good: when Nomad accepts
// registrations again, no resend and no recovery sends anything. The same
// work under a new submit key is accepted.
func TestOperationalTransientNomad403IsRefusedForGood(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "post-status-403")
	if first := f.submit(); first.kind != operationalNotAccepted || f.claimState() != (operationalClaimState{7, 6, 4, 9, 1}) {
		t.Fatalf("control: the refused claim: %s state=%+v", operationalResultText(first), f.claimState())
	}
	// Nomad's ACL trouble is over.
	f.receiver.setMode("")
	posts, gets := f.countExchanges()
	for i := 0; i < 3; i++ {
		if got := f.submit(); got.kind != operationalNotAccepted || got.reason != reliablesubmit.OperationalRegistrationRefused {
			t.Fatalf("resend %d: %s", i, operationalResultText(got))
		}
	}
	if got := f.service.recoverOperational(ctx, f.domain, f.domain.caller, f.raw); got.kind != operationalNotAccepted {
		t.Fatalf("recovery: %s", operationalResultText(got))
	}
	if posts.Load() != 0 || gets.Load() != 0 || f.receiver.holdsJob() {
		t.Fatalf("a refused claim sent something: posts=%d gets=%d job=%t", posts.Load(), gets.Load(), f.receiver.holdsJob())
	}
	other := f.service.handoffOperational(ctx, f.domain, f.domain.caller, operationalBodyUnderAnotherKey(t, f, 0x32))
	if other.kind != operationalAccepted || posts.Load() != 1 || !f.receiver.holdsJob() || operationalClaimRows(t, f) != 2 {
		t.Fatalf("the same work under a new key: %s posts=%d claims=%d", operationalResultText(other), posts.Load(), operationalClaimRows(t, f))
	}
}

// Red-team C, hypothesis 7 (held). A second domain over the same store, bound
// to another caller Y, refuses a delivery whose peer is not its own caller,
// both ways, and gives Y's delivery of X's exact bytes a claim of its own (the
// claim is bound to the caller), so Y reads nothing of X's claim. (That Y's
// expiry reaches X's unfinished claims is the known limit S140-1.)
func TestOperationalAnotherCallersDomainOverTheSameStore(t *testing.T) {
	ctx := context.Background()
	y := spiffeid.RequireFromString("spiffe://execution.internal/operator/other")

	t.Run("Deliveries", func(t *testing.T) {
		f := makeOperationalFixture(t, "")
		first := f.submit()
		if first.kind != operationalAccepted {
			t.Fatalf("control: X's claim: %s", operationalResultText(first))
		}
		d, err := f.reopenAs(y)
		if err != nil {
			t.Fatal(err)
		}
		if got := f.service.handoffOperational(ctx, d, f.domain.caller, f.raw); got.kind != operationalUnauthorized || got.run != "" {
			t.Fatalf("X's peer through Y's domain: %s", operationalResultText(got))
		}
		if got := f.service.handoffOperational(ctx, f.domain, d.caller, f.raw); got.kind != operationalUnauthorized || got.run != "" {
			t.Fatalf("Y's peer through X's domain: %s", operationalResultText(got))
		}
		got := f.service.handoffOperational(ctx, d, d.caller, f.raw)
		if got.kind == operationalAccepted || got.receipt.Valid() || got.run == first.run || operationalClaimRows(t, f) != 2 {
			t.Fatalf("Y's delivery of X's bytes read X's claim: %s claims=%d same run=%t", operationalResultText(got), operationalClaimRows(t, f), got.run == first.run)
		}
	})
}

// Red-team C, hypothesis 14 (held; one observation). The brief asks for a key registry
// change between expiry's two looks at the registry. Neither look calls out
// of the store, so the nearest reachable point is the evidence check of an
// earlier claim: the binding key is revoked inside the check of claim A,
// after A verified. Then:
//   - A still expires in that call: the writer turn does not look at the
//     registry again (operation 10 is exempt from the key state);
//   - B, checked after the revocation, is not expired; it is reported as a
//     claim whose record "could not be verified" in this call and as one
//     "under keys it cannot use" in the next;
//   - no answer leaks: under a revoked key every resend, of the expired A and
//     of the active B, answers an integrity failure.
func TestOperationalKeyRevokedBetweenTwoClaimsOfOneExpiry(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "post-status-403")
	other := operationalBodyUnderAnotherKey(t, f, 0x34)
	if a, b := f.submit(), f.service.handoffOperational(ctx, f.domain, f.domain.caller, other); a.kind != operationalNotAccepted || b.kind != operationalNotAccepted {
		t.Fatalf("control: two refused claims: %s; %s", operationalResultText(a), operationalResultText(b))
	}
	d := f.domain
	revoked, checks := false, 0
	verify := func(view *reliablesubmit.OperationalOriginalView) (reliablesubmit.OperationalOriginalMatch,
		func(*reliablesubmit.OperationalAccess, reliablesubmit.OperationalProjection) bool, error) {
		// The domain's own verifier (expireOperational), plus the revocation.
		original, match, err := d.verifyStoredOperationalOriginal(view)
		if err != nil {
			return reliablesubmit.OperationalOriginalMatch{}, nil, err
		}
		return match, func(a *reliablesubmit.OperationalAccess, p reliablesubmit.OperationalProjection) bool {
			checks++
			job, ok := d.operationalJobOf(original, p)
			verified := ok && p.Refused() && d.operationalRefusalVerifies(a, p, job)
			if verified && !revoked {
				if _, err := f.db.Exec("UPDATE reliable_submit_key_registry SET state=3 WHERE purpose=1"); err != nil {
					t.Errorf("revoking the binding key inside the check: %v", err)
				}
				revoked = true
			}
			return verified
		}, nil
	}
	n, skips, check := d.custody.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, d.keys.storage, verify)
	if n != 1 || checks != 1 || len(skips.Claims()) != 1 || skips.Unverifiable() != 0 || check.Disposition() != reliablesubmit.OperationalApplied {
		t.Fatalf("expiry with a revocation after the first claim verified: n=%d checks=%d skipped=%d unverifiable=%d disposition=%d",
			n, checks, len(skips.Claims()), skips.Unverifiable(), check.Disposition())
	}
	if n, skips, _ := d.expireOperational(ctx, time.Now().Add(time.Hour), 8); n != 0 || len(skips.Claims()) != 0 || skips.Unverifiable() != 1 {
		t.Fatalf("the next expiry: n=%d skipped=%d unverifiable=%d", n, len(skips.Claims()), skips.Unverifiable())
	}
	for name, raw := range map[string][]byte{"expired A": f.raw, "active B": other} {
		if got := f.service.handoffOperational(ctx, f.domain, f.domain.caller, raw); got.kind != operationalUnavailable || got.reason != reliablesubmit.OperationalIntegrity {
			t.Fatalf("resend of %s under the revoked key: %s class=%d", name, operationalResultText(got), got.expired)
		}
	}
}

// Red-team C (held). A delivery of ANOTHER body under a key whose claim
// another process completes and expires first is a conflict; it is not told
// the winner's "expired, accepted". The repository's test
// TestOperationalHandoffOccupiedByAnExpiredWinner covers only the same body.
func TestOperationalAnotherBodyAgainstAnExpiredWinnerIsAConflict(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "")
	var winner operationalHandoffResult
	expired := 0
	f.domain.proof = &operationalHandoffProofHooks{beforeEstablish: func() {
		d := f.reopen()
		winner = f.service.handoffOperational(ctx, d, d.caller, f.raw)
		expired, _, _ = d.expireOperational(ctx, time.Now().Add(time.Hour), 8)
	}}
	got := f.service.handoffOperational(ctx, f.domain, f.domain.caller, f.otherBody())
	f.domain.proof = nil
	if winner.kind != operationalAccepted || expired != 1 {
		t.Fatalf("control: the other process: %s, expired %d", operationalResultText(winner), expired)
	}
	if got.kind != operationalConflict || got.reason != reliablesubmit.OperationalIntentConflict || got.expired != reliablesubmit.OperationalNotExpired {
		t.Fatalf("another body against an expired winner: %s class=%d", operationalResultText(got), got.expired)
	}
}

// Red-team C (held). After migration 7 nothing in the schema names the
// renamed table reliable_submit_claims_v6 or a migration temp table, and
// every foreign key points at a table that exists.
func TestOperationalMigration7LeavesNoReferenceToTheOldTable(t *testing.T) {
	f := makeOperationalFixture(t, "")
	var leftovers int
	if err := f.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE sql LIKE '%claims_v6%' OR name LIKE '%\_v6' ESCAPE '\' OR sql LIKE '%replay_m7%'`).Scan(&leftovers); err != nil || leftovers != 0 {
		t.Fatalf("schema objects naming the old table: %d %v", leftovers, err)
	}
	rows, err := f.db.Query(`SELECT f."table" FROM sqlite_master m, pragma_foreign_key_list(m.name) f WHERE m.type='table'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	targets := 0
	for rows.Next() {
		var target string
		if err := rows.Scan(&target); err != nil {
			t.Fatal(err)
		}
		var exists int
		if err := f.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, target).Scan(&exists); err != nil || exists != 1 {
			t.Fatalf("a foreign key points at %q, which is not a table", target)
		}
		targets++
	}
	if targets != 4 {
		t.Fatalf("foreign keys found: %d, want the 4 of schema 7", targets)
	}
}

// RT112-3: the disposal queue refuses a DELETE, as it refuses an UPDATE, so
// a database writer cannot empty it unnoticed. Nothing deletes custody
// objects yet; the change that adds that deleter replaces the trigger.
func TestOperationalDisposalQueueRefusesADelete(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "")
	if first := f.submit(); first.kind != operationalAccepted {
		t.Fatalf("control: %s", operationalResultText(first))
	}
	if n, _, _ := f.domain.expireOperational(ctx, time.Now().Add(time.Hour), 8); n != 1 || operationalQueuedDisposals(t, f) != 1 {
		t.Fatalf("control: expiry queues the custody object: n=%d queued=%d", n, operationalQueuedDisposals(t, f))
	}
	var rowid, at int64
	if err := f.db.QueryRow(`SELECT claim_rowid, queued_at_unix_ns FROM reliable_submit_custody_disposal`).Scan(&rowid, &at); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(`UPDATE reliable_submit_custody_disposal SET queued_at_unix_ns=queued_at_unix_ns+1`); err == nil ||
		!strings.Contains(err.Error(), "custody disposal is immutable") {
		t.Fatalf("the queue took an UPDATE: %v", err)
	}
	if _, err := f.db.Exec(`INSERT INTO reliable_submit_custody_disposal(object_ref, claim_rowid, queued_at_unix_ns) VALUES ('x', ?, ?)`, rowid, at); err == nil {
		t.Fatal("the queue took a row that names no expired claim's object")
	}
	if _, err := f.db.Exec(`DELETE FROM reliable_submit_custody_disposal`); err == nil ||
		!strings.Contains(err.Error(), "custody disposal deletion is forbidden") {
		t.Fatalf("the queue took a DELETE: %v", err)
	}
	if operationalQueuedDisposals(t, f) != 1 {
		t.Fatal("a refused DELETE changed the queue")
	}
}
