package reliablesubmit

import (
	"context"
	"database/sql"
	"time"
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

// ExpireOperational expires, in one writer turn, at most limit active codec-5
// claims last written before cutoff, oldest first (operation 10). Each row
// moves once to the tombstoned retention state with the reason "retention"
// and keeps every other column; the same transaction queues its custody
// object for deletion. Expiry sends nothing and needs neither an enabled
// admission row nor an active key. The count is the number of rows this turn
// expired: it is meaningful only when the turn committed.
func (c *OperationalCustody) ExpireOperational(ctx context.Context, cutoff time.Time, limit int) (int, OperationalCheck) {
	if c == nil || c.self != c {
		return 0, operationalRefusal(OperationalClosed)
	}
	if ctx.Err() != nil || cutoff.UnixNano() <= 0 || limit < 1 || limit > maxOperationalExpiryBatch {
		return 0, operationalRefusal(operationalFailureReason(ctx, OperationalIntegrity))
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.base == nil {
		return 0, operationalRefusal(OperationalClosed)
	}
	s := c.base.store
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
