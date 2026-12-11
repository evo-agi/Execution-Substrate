package reliablesubmit

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"time"

	"golang.org/x/sys/unix"
)

// maxOperationalExpiryBatch bounds the rows one expiry turn writes, so the
// writer is never held for an unbounded backlog.
const maxOperationalExpiryBatch = 256

const sqliteSelectOperationalExpirySQL = `
SELECT caller_ref, submit_key_ref FROM reliable_submit_claims
WHERE codec_version=5 AND retention_state=1 AND updated_at_unix_ns < ?
ORDER BY updated_at_unix_ns, claim_rowid LIMIT ?`

const sqliteExpireOperationalSQL = `
UPDATE reliable_submit_claims
SET revision=?, updated_at_unix_ns=?, retention_state=3, unavailable_at_unix_ns=?, unavailable_reason='retention',
    last_mutation_ref=?, latest_operation_kind=10, latest_operation_input_digest=?
WHERE claim_rowid=? AND codec_version=5 AND revision=? AND retention_state=1`

// OperationalTerminalVerifier verifies, before a claim expires, the evidence
// its accepted or refused answer rests on. It authenticates the original the
// view holds, as the verify callback of WithOperationalOriginal does, and
// returns the match for that original and the check that the access's
// receipt or refusal record verifies for it. The store calls it for one
// claim at a time, outside the writer turn, and calls the returned check at
// most once, with the access and projection of the same claim.
type OperationalTerminalVerifier func(*OperationalOriginalView) (OperationalOriginalMatch, func(*OperationalAccess, OperationalProjection) bool, error)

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
// verify and keys. If one does not verify, nothing is expired: the call
// answers an integrity failure and the claim stays active, answering one. A
// claim the turn finds holding evidence that was not verified at the same
// revision is left for a later turn.
//
// It holds the custody lock in read mode, which is not reentrant: it must not
// be called from a callback of a borrow on the same handle.
func (c *OperationalCustody) ExpireOperational(ctx context.Context, cutoff time.Time, limit int, keys PrivateReplayKeys,
	verify OperationalTerminalVerifier) (int, OperationalCheck) {
	if c == nil || c.self != c {
		return 0, operationalRefusal(OperationalClosed)
	}
	if ctx.Err() != nil || cutoff.UnixNano() <= 0 || limit < 1 || limit > maxOperationalExpiryBatch || !keys.valid || verify == nil {
		return 0, operationalRefusal(operationalFailureReason(ctx, OperationalIntegrity))
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.base == nil {
		return 0, operationalRefusal(OperationalClosed)
	}
	if c.qualify() != nil {
		return 0, operationalRefusal(OperationalIntegrity)
	}
	s := c.base.store
	verified, reason := c.verifyOperationalTerminals(ctx, cutoff, limit, keys, verify)
	if reason != OperationalReasonNone {
		return 0, operationalRefusal(reason)
	}
	expired := 0
	result := c.operationalTurn(ctx, OperationalExpire, func(conn *sql.Conn) operationalTurnResult {
		expired = 0
		claims, err := operationalExpiryCandidates(ctx, conn, cutoff, limit)
		if err != nil {
			return operationalTurnResult{kind: OperationalRefused, reason: operationalStorageReason(ctx, err)}
		}
		if len(claims) == 0 {
			return operationalTurnResult{kind: OperationalNoChange}
		}
		now := normalizeClaimTime(time.Now())
		var last durableClaimRecord
		for _, claim := range claims {
			r, err := s.selectSQLiteClaim(ctx, conn, claim)
			if err != nil || r.codecVersion != durableClaimCodecVersionOperational ||
				r.retention.state != durableRetentionActive || !r.updatedAt.Before(cutoff) {
				return operationalTurnResult{kind: OperationalRefused, reason: operationalFailureReason(ctx, OperationalIntegrity)}
			}
			if operationalHoldsTerminalEvidence(r) {
				if revision, ok := verified[operationalClaimKey(r.claim)]; !ok || revision != r.revision {
					continue
				}
			}
			next, err := expiredOperationalRecord(r, now)
			if err != nil {
				return operationalTurnResult{kind: OperationalRefused, reason: operationalFailureReason(ctx, OperationalIntegrity)}
			}
			written, err := s.expireOperationalRow(ctx, conn, r, next)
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
		return expired, result.check(ctx)
	default:
		return 0, result.check(ctx)
	}
}

// operationalHoldsTerminalEvidence names the rows whose expired class rests on
// verified evidence: a receipt (phase 6) or a refusal record (phase 7).
func operationalHoldsTerminalEvidence(r durableClaimRecord) bool {
	return r.phase.tag == durablePhaseAccepted || r.phase.tag == durablePhaseProvablyNotAcceptedAfterAssignment
}

func operationalClaimKey(claim ClaimID) string {
	return string(claim.caller.ref.value) + "\x00" + string(claim.submitKey.ref.value)
}

// verifyOperationalTerminals reads the turn's candidates outside the writer
// and verifies the receipt or refusal record of each one that holds such
// evidence, against its authenticated original. It returns the revision each
// verified claim was read at. Any claim whose evidence does not verify, or
// cannot be read, refuses the whole call.
func (c *OperationalCustody) verifyOperationalTerminals(ctx context.Context, cutoff time.Time, limit int, keys PrivateReplayKeys,
	verify OperationalTerminalVerifier) (map[string]claimRevision, OperationalReason) {
	s := c.base.store
	conn, err := s.checkedConn(ctx)
	if err != nil {
		return nil, operationalStorageReason(ctx, err)
	}
	claims, err := operationalExpiryCandidates(ctx, conn, cutoff, limit)
	_ = conn.Close()
	if err != nil {
		return nil, operationalStorageReason(ctx, err)
	}
	verified := make(map[string]claimRevision, len(claims))
	for _, claim := range claims {
		record, err := s.loadClaim(ctx, loadClaimQuery{claim: claim})
		if err != nil {
			return nil, operationalStorageReason(ctx, err)
		}
		if record.codecVersion != durableClaimCodecVersionOperational || record.retention.state != durableRetentionActive ||
			!operationalHoldsTerminalEvidence(record) {
			continue
		}
		if !c.operationalTerminalVerifies(ctx, record, keys, verify) {
			return nil, operationalFailureReason(ctx, OperationalIntegrity)
		}
		verified[operationalClaimKey(record.claim)] = record.revision
	}
	return verified, OperationalReasonNone
}

// operationalTerminalVerifies opens the claim's custody object, authenticates
// the original under keys, lets verify match it, and runs verify's check on
// an access to that original. The access is closed before it returns.
func (c *OperationalCustody) operationalTerminalVerifies(ctx context.Context, record durableClaimRecord, keys PrivateReplayKeys,
	verify OperationalTerminalVerifier) bool {
	if !progressKeysMatch(record.replay, keys) || c.base.store.checkOriginalReplayKeys(ctx, keys, false) != nil {
		return false
	}
	a := &OperationalAccess{issuer: c, keys: keys, record: record, life: &progressOriginalLifetime{ctx: ctx}, objectFD: -1}
	a.self = a
	if err := a.openObject(); err != nil {
		return false
	}
	defer func() {
		a.life.closed.Store(true)
		_ = unix.Close(a.objectFD)
	}()
	raw, header, err := a.authenticateObject(ctx)
	if err != nil {
		return false
	}
	a.header = header
	view, err := operationalOriginalView(ctx, raw)
	if err != nil {
		return false
	}
	m, check, err := verify(view)
	view.life.closed.Store(true)
	a.digest = sha256.Sum256(raw)
	if err != nil || check == nil || !a.matchesOriginal(m) {
		return false
	}
	p, err := projectOperational(record, header)
	if err != nil || ctx.Err() != nil {
		return false
	}
	return check(a, p)
}

func operationalExpiryCandidates(ctx context.Context, conn *sql.Conn, cutoff time.Time, limit int) ([]ClaimID, error) {
	rows, err := conn.QueryContext(ctx, sqliteSelectOperationalExpirySQL, cutoff.UnixNano(), limit)
	if err != nil {
		return nil, mapSQLiteError(err)
	}
	defer rows.Close()
	var out []ClaimID
	for rows.Next() {
		var callerRaw, keyRaw []byte
		if err := rows.Scan(&callerRaw, &keyRaw); err != nil {
			return nil, mapSQLiteError(err)
		}
		caller, err := NewCallerRef(callerRaw)
		if err != nil {
			return nil, errClaimStoreCorrupt
		}
		key, err := NewSubmitKeyRef(keyRaw)
		if err != nil {
			return nil, errClaimStoreCorrupt
		}
		claim, err := NewClaimID(caller, key)
		if err != nil {
			return nil, errClaimStoreCorrupt
		}
		out = append(out, claim)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteError(err)
	}
	if len(out) > limit {
		return nil, errClaimStoreCorrupt
	}
	return out, nil
}

// expiredOperationalRecord is operation 10 on an active codec-5 row: the next
// revision, a fresh mutation, the retention state and reason, and nothing else.
func expiredOperationalRecord(r durableClaimRecord, now time.Time) (durableClaimRecord, error) {
	if r.codecVersion != durableClaimCodecVersionOperational || r.retention.state != durableRetentionActive {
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
	latest, err := operationalExpiryDescriptor(mutation, r.revision)
	if err != nil {
		return durableClaimRecord{}, err
	}
	next := r.clone()
	next.revision++
	next.updatedAt = at
	next.latestOperation = latest.clone()
	next.lastMutation = latest.mutation.clone()
	next.retention = durableRetentionFact{state: durableRetentionTombstoned, unavailableAt: someClaimTime(at), reason: operationalRetentionReason}
	if err := next.validate(); err != nil {
		return durableClaimRecord{}, err
	}
	return next, nil
}

// operationalExpiryDescriptor is the latest-operation descriptor of
// operation 10 after the predecessor revision: its only inputs are the
// retention state and the reason. The reader recomputes it from the row.
func operationalExpiryDescriptor(mutation durableMutationRef, predecessor claimRevision) (durableLatestOperationDescriptor, error) {
	return deriveDurableOperationDescriptor(mutation, durableOperationTombstoneOrExpire, predecessor,
		operationPartUint16(durableOperationPartRetentionState, uint16(durableRetentionTombstoned)),
		operationPartString(durableOperationPartRetentionReason, operationalRetentionReason))
}

func (s *sqliteClaimStore) expireOperationalRow(ctx context.Context, conn *sql.Conn, before, next durableClaimRecord) (durableClaimRecord, error) {
	result, err := conn.ExecContext(ctx, sqliteExpireOperationalSQL, int64(next.revision), next.updatedAt.UnixNano(),
		next.updatedAt.UnixNano(), mutationRefBytes(next.lastMutation), operationInputBindingSQL(next.latestOperation),
		before.progressRowID, int64(before.revision))
	if err != nil {
		return durableClaimRecord{}, mapSQLiteError(err)
	}
	applied, err := result.RowsAffected()
	if err != nil || applied != 1 {
		return durableClaimRecord{}, errClaimStoreUnavailable
	}
	observed, err := s.selectSQLiteClaim(ctx, conn, next.claim)
	if err != nil || !observed.equal(next) {
		return durableClaimRecord{}, errClaimStoreUnavailable
	}
	var object string
	var queued int64
	if err := conn.QueryRowContext(ctx, `SELECT object_ref, queued_at_unix_ns FROM reliable_submit_custody_disposal WHERE claim_rowid=?`,
		before.progressRowID).Scan(&object, &queued); err != nil || object != next.replay.ref || queued != next.updatedAt.UnixNano() {
		return durableClaimRecord{}, errClaimStoreUnavailable
	}
	return observed, nil
}
