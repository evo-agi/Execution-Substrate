package admission

// Check 02 of PR #149 (C02-F1, Medium): expiry checks a claim's receipt or
// refusal record outside the writer turn, then re-reads the row inside the
// turn. When the turn compared only the revision, a writer of ES's
// reliable-submit database who holds no key could rewrite the row between the
// two reads, at the same revision, into the other terminal shape with random
// evidence and the unkeyed operation descriptor; expiry then sealed evidence
// it never checked under X, and every read answered the forged class for
// good: "expired, accepted" for a claim Nomad refused, "expired, rejected"
// for one Nomad holds. The turn now seals only the row it checked. These
// tests are the checker's probe (zz_check02_probe_test.go, the hooked
// variant) turned round: the rewrite leaves the claim active, the next expiry
// skips its evidence, and without the rewrite each claim expires with its
// true class.

import (
	"context"
	"testing"
	"time"

	"execution-substrate/es/admission/internal/reliablesubmit"
)

const swapToAcceptedSQL = `UPDATE reliable_submit_claims SET phase_tag=6, receipt_ref=?, provider_observation_kind=3,
provider_observation_ref=?, last_mutation_ref=?, latest_operation_kind=8, latest_operation_input_digest=?
WHERE codec_version=5 AND revision=6 AND retention_state=1`

const swapToRefusedSQL = `UPDATE reliable_submit_claims SET phase_tag=7, receipt_ref=NULL, provider_observation_kind=4,
provider_observation_ref=?, last_mutation_ref=?, latest_operation_kind=9, latest_operation_input_digest=?
WHERE codec_version=5 AND revision=6 AND retention_state=1`

// swapTerminalShape is the keyless rewrite of a revision-6 row into the other
// terminal shape, at the same revision: random evidence, a random mutation,
// the unkeyed descriptor.
func swapTerminalShape(t *testing.T, f *operationalFixture, toAccepted bool) {
	t.Helper()
	if toAccepted {
		receipt, observation, mutation := forgedRandom32(t), forgedRandom32(t), forgedRandom32(t)
		rewriteClaimWithTriggersRecreated(t, f, swapToAcceptedSQL, receipt, observation, mutation,
			keylessOperationDigest(8, 5, [2]any{uint16(7), receipt}, [2]any{uint16(4), observation}))
		return
	}
	observation, mutation := forgedRandom32(t), forgedRandom32(t)
	rewriteClaimWithTriggersRecreated(t, f, swapToRefusedSQL, observation, mutation,
		keylessOperationDigest(9, 5, [2]any{uint16(4), observation}))
}

// expireWithVerifierHook is ES's own expiry (operationalDomain.
// expireOperational, the same verifier) with one change: once the verifier's
// check has answered for a claim, after is called with its answer. It stands
// for a writer who acts between the check and the writer turn.
func expireWithVerifierHook(ctx context.Context, f *operationalFixture, after func(bool)) (int, reliablesubmit.OperationalExpirySkips, reliablesubmit.OperationalCheck) {
	d := f.domain
	return d.custody.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, d.keys.storage,
		func(view *reliablesubmit.OperationalOriginalView) (reliablesubmit.OperationalOriginalMatch,
			func(*reliablesubmit.OperationalAccess, reliablesubmit.OperationalProjection) bool, error) {
			original, match, err := d.verifyStoredOperationalOriginal(view)
			if err != nil {
				return reliablesubmit.OperationalOriginalMatch{}, nil, err
			}
			return match, func(a *reliablesubmit.OperationalAccess, p reliablesubmit.OperationalProjection) bool {
				job, ok := d.operationalJobOf(original, p)
				var verified bool
				switch {
				case !ok:
				case p.Refused():
					verified = d.operationalRefusalVerifies(a, p, job)
				default:
					verified = p.Receipt().Valid() && a.VerifyOperationalReceipt(p, job.project, job.locator)
				}
				after(verified)
				return verified
			}, nil
		})
}

func TestOperationalExpirySealsOnlyTheRowItVerified(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name, mode string
		toAccepted bool
		state      operationalClaimState
		truth      reliablesubmit.OperationalExpiredClass
	}{
		// Nomad refused the registration (403) and holds no job; the
		// rewrite gives it the accepted shape with a random receipt.
		{"RefusedClaimRewrittenAccepted", "post-status-403", true, operationalClaimState{7, 6, 4, 9, 1}, reliablesubmit.OperationalExpiredNotAccepted},
		// Nomad holds the job and the caller a receipt; the rewrite gives it
		// the refused shape with a random refusal record.
		{"AcceptedClaimRewrittenRefused", "", false, operationalClaimState{6, 6, 3, 8, 1}, reliablesubmit.OperationalExpiredAccepted},
	} {
		for _, rewrite := range []bool{false, true} {
			name := c.name + "/WithoutTheRewrite"
			if rewrite {
				name = c.name
			}
			t.Run(name, func(t *testing.T) {
				f := makeOperationalFixture(t, c.mode)
				f.submit()
				if f.claimState() != c.state {
					t.Fatalf("control: claim state %+v", f.claimState())
				}
				rewritten := false
				count, skips, check := expireWithVerifierHook(ctx, f, func(verified bool) {
					if rewrite && verified && !rewritten {
						rewritten = true
						swapTerminalShape(t, f, c.toAccepted)
					}
				})
				if !rewrite {
					if count != 1 || check.Disposition() != reliablesubmit.OperationalApplied || skips.Total() != 0 {
						t.Fatalf("control: count=%d disposition=%d skipped=%d", count, check.Disposition(), skips.Total())
					}
					if got := f.submit(); got.kind != operationalExpired || got.expired != c.truth {
						t.Fatalf("control: resend kind=%d class=%d, want expired class %d", got.kind, got.expired, c.truth)
					}
					return
				}
				if !rewritten || count != 0 || check.Disposition() != reliablesubmit.OperationalNoChange || skips.Total() != 0 ||
					f.claimState().retention != 1 {
					t.Fatalf("the turn after the rewrite: rewritten=%t count=%d disposition=%d skipped=%d state=%+v",
						rewritten, count, check.Disposition(), skips.Total(), f.claimState())
				}
				count, skips, check = f.domain.expireOperational(ctx, time.Now().Add(time.Hour), 8)
				if count != 0 || check.Disposition() != reliablesubmit.OperationalNoChange || len(skips.Claims()) != 1 ||
					f.claimState().retention != 1 {
					t.Fatalf("the next expiry: count=%d disposition=%d skipped=%d state=%+v", count, check.Disposition(), len(skips.Claims()), f.claimState())
				}
			})
		}
	}
}
