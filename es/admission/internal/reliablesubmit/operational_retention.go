package reliablesubmit

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"

	"golang.org/x/sys/unix"
)

// maxOperationalExpiryBatch bounds the rows one expiry turn writes, so the
// writer is never held for an unbounded backlog.
const maxOperationalExpiryBatch = 256

// OperationalTerminalVerifier verifies, before a claim expires, the evidence
// its accepted or refused answer rests on. It authenticates the original the
// view holds, as the verify callback of WithOperationalOriginal does, and
// returns the match for that original and the check that the access's
// receipt or refusal record verifies for it. The store calls it for one
// claim at a time, outside the writer turn, and calls the returned check at
// most once, with the access and projection of the same claim.
type OperationalTerminalVerifier func(*OperationalOriginalView) (OperationalOriginalMatch, func(*OperationalAccess, OperationalProjection) bool, error)

// OperationalSkippedClaim names a claim that one expiry call left active
// because it could not verify the claim: its receipt or refusal record did not
// verify against its original, or its row could not be read. Run is empty
// when the row could not be read.
type OperationalSkippedClaim struct {
	rowid int64
	run   string
}

func (s OperationalSkippedClaim) Rowid() int64 { return s.rowid }
func (s OperationalSkippedClaim) Run() string  { return s.run }

// OperationalExpirySkips is what one expiry call left active and why. Claims
// are the candidates it examined and could not verify. Unverifiable counts
// the claims older than the cutoff that hold a receipt or a refusal record
// under keys the call could not use: keys other than the ones it was given,
// or given keys that are revoked or missing. Neither kind ever expires
// through that call, and each keeps answering an integrity failure.
type OperationalExpirySkips struct {
	claims       []OperationalSkippedClaim
	unverifiable int
}

func (s OperationalExpirySkips) Claims() []OperationalSkippedClaim {
	return append([]OperationalSkippedClaim(nil), s.claims...)
}
func (s OperationalExpirySkips) Unverifiable() int { return s.unverifiable }

// Total is the number of claims the call left active because it could not
// verify them.
func (s OperationalExpirySkips) Total() int { return len(s.claims) + s.unverifiable }

// ExpireOperational expires, in one writer turn, at most limit active codec-5
// claims last written before cutoff, oldest first (operation 10). Each row
// moves once to the tombstoned retention state with the reason "retention"
// and keeps every other column; the same transaction queues its custody
// object for deletion. Expiry sends nothing and needs neither an enabled
// admission row nor an active key. The count is the number of rows this turn
// expired: it is meaningful only when the turn committed.
//
// A claim that holds a receipt or a refusal record answers accepted or
// rejected for the life of the installation once it expires, and the custody
// object that evidence is checked against may then be gone. So before the
// turn, each such candidate's evidence is verified against its original with
// verify and keys. A claim that does not verify is skipped: it never expires
// through this call, stays active and keeps answering an integrity failure,
// and the call goes on past it to older-than-cutoff claims behind it, so a
// claim that can never verify cannot stall expiry. Such claims are reported in
// skips. A claim whose row cannot be read is reported the same way, but such a
// row also fails the store's own check, which every writer turn runs: a call
// that selects any other claim refuses and expires nothing until the row is
// repaired, and a call whose only candidate is that row answers that nothing
// changed. Claims under keys the call cannot use (other keys than the call's,
// revoked, or not registered as given) are not candidates at all, whether
// they hold evidence or not; skips counts them. Expiry binds into each row an
// HMAC under the row's binding key (operationalExpiryAuthenticator), which
// every expired answer checks, so it needs the row's keys.
// A failed read of the key registry is a failure of the store and refuses the
// call. A refused call still reports the claims it skipped before it refused.
// A claim the turn finds changed since it was checked is left for a later
// turn.
//
// It holds the custody lock in read mode, which is not reentrant: it must not
// be called from a callback of a borrow on the same handle.
func (c *OperationalCustody) ExpireOperational(ctx context.Context, cutoff time.Time, limit int, keys PrivateReplayKeys,
	verify OperationalTerminalVerifier) (int, OperationalExpirySkips, OperationalCheck) {
	if c == nil || c.self != c {
		return 0, OperationalExpirySkips{}, operationalRefusal(OperationalClosed)
	}
	if ctx.Err() != nil || cutoff.UnixNano() <= 0 || limit < 1 || limit > maxOperationalExpiryBatch || !keys.valid || verify == nil {
		return 0, OperationalExpirySkips{}, operationalRefusal(operationalFailureReason(ctx, OperationalIntegrity))
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.base == nil {
		return 0, OperationalExpirySkips{}, operationalRefusal(OperationalClosed)
	}
	if c.qualify() != nil {
		return 0, OperationalExpirySkips{}, operationalRefusal(OperationalIntegrity)
	}
	selected, skips, reason := c.selectOperationalExpiry(ctx, cutoff, limit, keys, verify)
	if reason != OperationalReasonNone {
		return 0, skips, operationalRefusal(reason)
	}
	if len(selected) == 0 {
		return 0, skips, OperationalCheck{disposition: OperationalNoChange}
	}
	expired := 0
	result := c.operationalTurn(ctx, OperationalExpire, func(writer claimWriter) operationalTurnResult {
		expired = 0
		now := normalizeClaimTime(time.Now())
		var last durableClaimRecord
		for _, candidate := range selected {
			r, err := writer.readClaim(ctx, candidate.claim)
			if err != nil {
				return operationalTurnResult{kind: OperationalRefused, reason: operationalStorageReason(ctx, err)}
			}
			// Only the row that was checked is sealed. A claim written since,
			// by a delivery, by another expiry or by a writer of the file who
			// holds no key and keeps its revision (check 02 of PR #149,
			// C02-F1), is left for a later turn, which checks it again.
			if r.codecVersion != durableClaimCodecVersionOperational || r.retention.state != durableRetentionActive ||
				!r.updatedAt.Before(cutoff) || r.revision != candidate.revision || !r.equal(candidate.record) {
				continue
			}
			next, err := expiredOperationalRecord(r, now, keys)
			if err != nil {
				return operationalTurnResult{kind: OperationalRefused, reason: operationalFailureReason(ctx, OperationalIntegrity)}
			}
			written, err := writer.expireOperationalRow(ctx, r, next)
			if err != nil {
				return operationalTurnResult{kind: OperationalRefused, reason: operationalStorageReason(ctx, err)}
			}
			last = written
			expired++
		}
		if expired == 0 {
			return operationalTurnResult{kind: OperationalNoChange}
		}
		return operationalTurnResult{kind: OperationalApplied, record: last}
	})
	switch result.kind {
	case OperationalApplied, OperationalOwnCommitConfirmed, OperationalAppliedReleaseFailed:
		// The transaction committed: every row of the turn is expired.
		return expired, skips, result.check(ctx)
	default:
		return 0, skips, result.check(ctx)
	}
}

// operationalHoldsTerminalEvidence names the rows whose expired class rests on
// verified evidence: a receipt (phase 6) or a refusal record (phase 7).
func operationalHoldsTerminalEvidence(r durableClaimRecord) bool {
	return r.phase.tag == durablePhaseAccepted || r.phase.tag == durablePhaseProvablyNotAcceptedAfterAssignment
}

// operationalExpiryCandidate is a claim selected for the turn, with the
// revision it was checked at and the row that was checked.
type operationalExpiryCandidate struct {
	claim    ClaimID
	revision claimRevision
	record   durableClaimRecord
}

// selectOperationalExpiry reads the candidates outside the writer, oldest
// first, a page at a time, and returns up to limit claims the turn may
// expire: those without a receipt or refusal record, and those whose evidence
// verifies against its authenticated original. A claim that does not verify,
// or whose row cannot be read, is skipped and the scan goes on past it. Only a
// failure of the store itself refuses the call, including a failed read of the
// key registry. A refused call still returns the claims it skipped before it
// refused.
func (c *OperationalCustody) selectOperationalExpiry(ctx context.Context, cutoff time.Time, limit int, keys PrivateReplayKeys,
	verify OperationalTerminalVerifier) ([]operationalExpiryCandidate, OperationalExpirySkips, OperationalReason) {
	s := c.base.store
	var skips OperationalExpirySkips
	usable, err := s.operationalExpiryKeysUsable(ctx, keys)
	if err != nil {
		return nil, skips, operationalStorageReason(ctx, err)
	}
	filter := operationalExpiryKeyFilter{usable: usable, keys: keys}
	unverifiable, err := s.operationalExpiryUnverifiable(ctx, cutoff, filter)
	if err != nil {
		return nil, skips, operationalStorageReason(ctx, err)
	}
	skips.unverifiable = unverifiable
	var selected []operationalExpiryCandidate
	after := operationalExpiryPosition{}
	for len(selected) < limit {
		page, err := s.operationalExpiryCandidates(ctx, cutoff, after, filter, limit)
		if err != nil {
			return nil, skips, operationalStorageReason(ctx, err)
		}
		for _, candidate := range page {
			after = candidate.position
			record, err := s.loadClaim(ctx, loadClaimQuery{claim: candidate.claim})
			if errors.Is(err, errClaimStoreCorrupt) {
				skips.claims = append(skips.claims, OperationalSkippedClaim{rowid: candidate.position.rowid})
				continue
			}
			if err != nil {
				return nil, skips, operationalStorageReason(ctx, err)
			}
			if record.codecVersion != durableClaimCodecVersionOperational || record.retention.state != durableRetentionActive ||
				!record.updatedAt.Before(cutoff) {
				continue
			}
			if operationalHoldsTerminalEvidence(record) {
				verified, err := c.operationalTerminalVerifies(ctx, record, keys, verify)
				if err != nil {
					return nil, skips, operationalStorageReason(ctx, err)
				}
				if !verified {
					if ctx.Err() != nil {
						return nil, skips, operationalFailureReason(ctx, OperationalIntegrity)
					}
					skips.claims = append(skips.claims, OperationalSkippedClaim{rowid: candidate.position.rowid, run: string(record.phase.run.ref.value)})
					continue
				}
			}
			selected = append(selected, operationalExpiryCandidate{claim: record.claim, revision: record.revision, record: record.clone()})
			if len(selected) == limit {
				break
			}
		}
		if len(page) < limit {
			break
		}
	}
	return selected, skips, OperationalReasonNone
}

// operationalTerminalVerifies opens the claim's custody object, authenticates
// the original under keys, lets verify match it, and runs verify's check on
// an access to that original. The access is closed before it returns. Keys
// that do not match the row, or that the registry does not hold as active or
// retired, do not verify, as a resend's borrow refuses them. The error is a
// failed read of the key registry: the claim was not checked, and the call
// refuses.
func (c *OperationalCustody) operationalTerminalVerifies(ctx context.Context, record durableClaimRecord, keys PrivateReplayKeys,
	verify OperationalTerminalVerifier) (bool, error) {
	if !progressKeysMatch(record.replay, keys) {
		return false, nil
	}
	if usable, err := c.base.store.operationalExpiryKeysUsable(ctx, keys); err != nil || !usable {
		return false, err
	}
	a := &OperationalAccess{issuer: c, keys: keys, record: record, life: &progressOriginalLifetime{ctx: ctx}, objectFD: -1}
	a.self = a
	if err := a.openObject(); err != nil {
		return false, nil
	}
	defer func() {
		a.life.closed.Store(true)
		_ = unix.Close(a.objectFD)
	}()
	raw, header, err := a.authenticateObject(ctx)
	if err != nil {
		return false, nil
	}
	a.header = header
	view, err := operationalOriginalView(ctx, raw)
	if err != nil {
		return false, nil
	}
	m, check, err := verify(view)
	view.life.closed.Store(true)
	a.digest = sha256.Sum256(raw)
	if err != nil || check == nil || !a.matchesOriginal(m) {
		return false, nil
	}
	p, err := projectOperational(record, header, keys)
	if err != nil || ctx.Err() != nil {
		return false, nil
	}
	return check(a, p), nil
}

// operationalExpiryKeyFilter admits only the claims written under the given
// keys, and only when the registry holds those keys as active or retired.
type operationalExpiryKeyFilter struct {
	usable bool
	keys   PrivateReplayKeys
}

// operationalExpiryPosition is a claim's place in the age order.
type operationalExpiryPosition struct {
	updatedAt, rowid int64
}

type operationalExpiryRow struct {
	claim    ClaimID
	position operationalExpiryPosition
}

// expiredOperationalRecord is operation 10 on an active codec-5 row written
// under keys: the next revision, a fresh mutation, the retention state and
// reason, a descriptor binding the expiry HMAC X under keys, and nothing else.
func expiredOperationalRecord(r durableClaimRecord, now time.Time, keys PrivateReplayKeys) (durableClaimRecord, error) {
	if r.codecVersion != durableClaimCodecVersionOperational || r.retention.state != durableRetentionActive ||
		!keys.valid || !progressKeysMatch(r.replay, keys) {
		return durableClaimRecord{}, errInvalidDurableRecord
	}
	at := normalizeClaimTime(now)
	if r.updatedAt.After(at) {
		at = r.updatedAt
	}
	mutation, err := randomOperationalMutation()
	if err != nil {
		return durableClaimRecord{}, err
	}
	next := r.clone()
	next.revision++
	next.updatedAt = at
	next.retention = durableRetentionFact{state: durableRetentionTombstoned, unavailableAt: someClaimTime(at), reason: operationalRetentionReason}
	authenticator, err := operationalExpiryAuthenticator(keys, next)
	if err != nil {
		return durableClaimRecord{}, err
	}
	latest, err := operationalExpiryDescriptor(mutation, r.revision, authenticator)
	if err != nil {
		return durableClaimRecord{}, err
	}
	next.latestOperation = latest.clone()
	next.lastMutation = latest.mutation.clone()
	if err := next.validate(); err != nil {
		return durableClaimRecord{}, err
	}
	return next, nil
}

// operationalExpiryDescriptor is the latest-operation descriptor of
// operation 10 after the predecessor revision: its inputs are the retention
// state, the reason and the expiry HMAC X. Only a holder of the binding key
// recomputes it (operationalExpiryAuthentic).
func operationalExpiryDescriptor(mutation durableMutationRef, predecessor claimRevision,
	authenticator [32]byte) (durableLatestOperationDescriptor, error) {
	return deriveDurableOperationDescriptor(mutation, durableOperationTombstoneOrExpire, predecessor,
		operationPartUint16(durableOperationPartRetentionState, uint16(durableRetentionTombstoned)),
		operationPartString(durableOperationPartRetentionReason, operationalRetentionReason),
		operationPartBytes(durableOperationPartExpiryAuthenticator, authenticator[:]))
}

// operationalExpiryDomain labels the expiry HMAC X.
const operationalExpiryDomain = "ESOHEXP1"

// operationalExpiryAuthenticator is X of the expired row r: the HMAC-SHA-256
// under the binding key over ESOHEXP1 and the preimage the handoff document
// gives (§5, Preimages): the row's identity, its predecessor revision and
// expiry time, and every column whose value the store's own check does not
// fix. An expired row answers from its columns alone, and its evidence is not
// checked again, so without X a writer of the database file who holds no key
// could make a row answer as expired with any class (red-team C, RT112-1).
func operationalExpiryAuthenticator(keys PrivateReplayKeys, r durableClaimRecord) ([32]byte, error) {
	resolved, inapplicable, err := sqliteWitnessMasks(r.plan.Witness())
	if err != nil || !keys.valid || r.progressRowID <= 0 || r.revision < 2 {
		return [32]byte{}, errInvalidDurableRecord
	}
	d := r.replay
	buf := binary.BigEndian.AppendUint64(nil, uint64(r.progressRowID))
	buf = append(buf, r.claim.caller.ref.value...)
	buf = append(buf, r.claim.submitKey.ref.value...)
	buf = operationalAppendFrame(buf, r.plan.binding.ref.value)
	buf = binary.BigEndian.AppendUint16(buf, uint16(resolved))
	buf = binary.BigEndian.AppendUint16(buf, uint16(inapplicable))
	buf = binary.BigEndian.AppendUint64(buf, uint64(r.createdAt.UnixNano()))
	buf = operationalAppendTime(buf, r.assignedAt)
	buf = binary.BigEndian.AppendUint64(buf, uint64(r.revision-1))
	buf = binary.BigEndian.AppendUint64(buf, uint64(r.updatedAt.UnixNano()))
	buf = binary.BigEndian.AppendUint16(buf, uint16(r.phase.tag))
	buf = operationalAppendFrame(buf, r.phase.run.ref.value)
	buf = operationalAppendFrame(buf, r.phase.receipt.ref.value)
	for _, fact := range []durableEffectRefTime{r.effects.intent, r.effects.staging, r.effects.dispatch} {
		buf = operationalAppendFrame(buf, fact.ref.ref.value)
		buf = operationalAppendTime(buf, fact.at)
	}
	buf = binary.BigEndian.AppendUint16(buf, uint16(r.effects.provider.kind))
	buf = operationalAppendFrame(buf, r.effects.provider.fact.ref.ref.value)
	buf = operationalAppendTime(buf, r.effects.provider.fact.at)
	buf = binary.BigEndian.AppendUint16(buf, uint16(r.effects.reconciliation.kind))
	buf = operationalAppendFrame(buf, r.effects.reconciliation.fact.ref.ref.value)
	buf = operationalAppendTime(buf, r.effects.reconciliation.fact.at)
	buf = operationalAppendFrame(buf, []byte(d.ref))
	buf = binary.BigEndian.AppendUint64(buf, uint64(d.size))
	buf = append(buf, d.fileSHA[:]...)
	buf = operationalAppendFrame(buf, []byte(d.bindingKeyID))
	buf = append(buf, d.bindingKeyFP[:]...)
	buf = operationalAppendFrame(buf, []byte(d.envelopeKeyID))
	buf = append(buf, d.envelopeKeyFP[:]...)
	buf = append(buf, d.intentMAC[:]...)
	buf = append(buf, d.contextMAC[:]...)
	return replayHMAC(keys.binding, operationalExpiryDomain, buf), nil
}

// operationalAppendTime appends T(t): u8 0 for an absent time, else u8 1 and
// the u64 nanoseconds.
func operationalAppendTime(buf []byte, t optionalClaimTime) []byte {
	if !t.valid {
		return append(buf, 0)
	}
	return binary.BigEndian.AppendUint64(append(buf, 1), uint64(t.unixNano()))
}

// operationalExpiryAuthentic reports whether the expired row r was expired by
// a holder of its binding key: keys are the row's, and its descriptor is
// operation 10 of its own mutation after the predecessor revision, binding
// the retention state, the reason and X recomputed from the row under keys.
// Every answer read from an expired row checks it first.
func operationalExpiryAuthentic(keys PrivateReplayKeys, r durableClaimRecord) bool {
	if r.retention.state == durableRetentionActive || !keys.valid || !progressKeysMatch(r.replay, keys) {
		return false
	}
	authenticator, err := operationalExpiryAuthenticator(keys, r)
	if err != nil {
		return false
	}
	want, err := operationalExpiryDescriptor(r.lastMutation, r.revision-1, authenticator)
	return err == nil && compareDurableLatestOperation(r.latestOperation, want) == durableOperationReplayExact
}
