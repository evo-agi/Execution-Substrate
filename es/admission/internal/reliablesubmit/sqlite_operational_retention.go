package reliablesubmit

import (
	"context"
	"time"
)

// sqliteOperationalExpiryKeysUsableSQL asks, in one statement, whether the
// registry holds both keys with their purposes and fingerprints and neither
// revoked: the conditions under which checkOriginalReplayKeys, read-only and
// not active-only, accepts them.
const sqliteOperationalExpiryKeysUsableSQL = `
SELECT EXISTS (SELECT 1 FROM reliable_submit_key_registry WHERE key_id=? COLLATE BINARY AND purpose=1
    AND material_fingerprint=? AND state IN (1, 2))
  AND EXISTS (SELECT 1 FROM reliable_submit_key_registry WHERE key_id=? COLLATE BINARY AND purpose=2
    AND material_fingerprint=? AND state IN (1, 2))`

// operationalExpiryKeysUsable reports whether the registry holds keys as
// usable for verifying a claim's evidence, as a resend's borrow checks them.
// A refused key (missing, mismatched or revoked) answers false; a failed read
// answers an error, never false. When the borrow's check fails, the registry
// is asked again in one statement: if it refuses the keys the answer is
// false, and if it holds them as usable the check failed on its read.
func (s *sqliteClaimStore) operationalExpiryKeysUsable(ctx context.Context, keys PrivateReplayKeys) (bool, error) {
	if s.checkOriginalReplayKeys(ctx, keys, false) == nil {
		return true, nil
	}
	if ctx.Err() != nil {
		return false, errClaimStoreUnavailable
	}
	conn, err := s.checkedConn(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	var usable int64
	err = conn.QueryRowContext(ctx, sqliteOperationalExpiryKeysUsableSQL,
		keys.bindingID, keys.bindingFP[:], keys.envelopeID, keys.envelopeFP[:]).Scan(&usable)
	if err == nil && s.expiryKeysReadTest != nil {
		err = s.expiryKeysReadTest()
	}
	if err != nil {
		return false, mapSQLiteError(err)
	}
	switch usable {
	case 0:
		return false, nil
	case 1:
		return false, errClaimStoreUnavailable
	default:
		return false, errClaimStoreCorrupt
	}
}

func (f operationalExpiryKeyFilter) args() []any {
	usable := 0
	if f.usable {
		usable = 1
	}
	return []any{usable, f.keys.bindingID, f.keys.bindingFP[:], f.keys.envelopeID, f.keys.envelopeFP[:]}
}

const sqliteOperationalExpiryKeyClause = `(? AND (binding_key_id COLLATE BINARY)=? AND binding_key_fingerprint=?
    AND (envelope_key_id COLLATE BINARY)=? AND envelope_key_fingerprint=?)`

const sqliteSelectOperationalExpirySQL = `
SELECT caller_ref, submit_key_ref, updated_at_unix_ns, claim_rowid FROM reliable_submit_claims
WHERE codec_version=5 AND retention_state=1 AND updated_at_unix_ns < ?
  AND (updated_at_unix_ns > ? OR (updated_at_unix_ns = ? AND claim_rowid > ?))
  AND ` + sqliteOperationalExpiryKeyClause + `
ORDER BY updated_at_unix_ns, claim_rowid LIMIT ?`

const sqliteCountOperationalExpiryUnverifiableSQL = `
SELECT count(*) FROM reliable_submit_claims
WHERE codec_version=5 AND retention_state=1 AND updated_at_unix_ns < ?
  AND NOT ` + sqliteOperationalExpiryKeyClause

func (s *sqliteClaimStore) operationalExpiryUnverifiable(ctx context.Context, cutoff time.Time, filter operationalExpiryKeyFilter) (int, error) {
	conn, err := s.checkedConn(ctx)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	var count int64
	if err := conn.QueryRowContext(ctx, sqliteCountOperationalExpiryUnverifiableSQL,
		append([]any{cutoff.UnixNano()}, filter.args()...)...).Scan(&count); err != nil {
		return 0, mapSQLiteError(err)
	}
	if count < 0 {
		return 0, errClaimStoreCorrupt
	}
	return int(count), nil
}

// operationalExpiryCandidates reads one page of candidates after the given
// position, oldest first.
func (s *sqliteClaimStore) operationalExpiryCandidates(ctx context.Context, cutoff time.Time, after operationalExpiryPosition,
	filter operationalExpiryKeyFilter, limit int) ([]operationalExpiryRow, error) {
	conn, err := s.checkedConn(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	args := append([]any{cutoff.UnixNano(), after.updatedAt, after.updatedAt, after.rowid}, filter.args()...)
	rows, err := conn.QueryContext(ctx, sqliteSelectOperationalExpirySQL, append(args, limit)...)
	if err != nil {
		return nil, mapSQLiteError(err)
	}
	defer rows.Close()
	var out []operationalExpiryRow
	for rows.Next() {
		var callerRaw, keyRaw []byte
		var position operationalExpiryPosition
		if err := rows.Scan(&callerRaw, &keyRaw, &position.updatedAt, &position.rowid); err != nil {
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
		if position.updatedAt < after.updatedAt || position.updatedAt == after.updatedAt && position.rowid <= after.rowid {
			return nil, errClaimStoreCorrupt
		}
		out = append(out, operationalExpiryRow{claim: claim, position: position})
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteError(err)
	}
	if len(out) > limit {
		return nil, errClaimStoreCorrupt
	}
	return out, nil
}

const sqliteExpireOperationalSQL = `
UPDATE reliable_submit_claims
SET revision=?, updated_at_unix_ns=?, retention_state=3, unavailable_at_unix_ns=?, unavailable_reason='retention',
    last_mutation_ref=?, latest_operation_kind=10, latest_operation_input_digest=?
WHERE claim_rowid=? AND codec_version=5 AND revision=? AND retention_state=1`

func (w *sqliteClaimWriter) expireOperationalRow(ctx context.Context, before, next durableClaimRecord) (durableClaimRecord, error) {
	result, err := w.conn.ExecContext(ctx, sqliteExpireOperationalSQL, int64(next.revision), next.updatedAt.UnixNano(),
		next.updatedAt.UnixNano(), mutationRefBytes(next.lastMutation), operationInputBindingSQL(next.latestOperation),
		before.progressRowID, int64(before.revision))
	if err != nil {
		return durableClaimRecord{}, mapSQLiteError(err)
	}
	applied, err := result.RowsAffected()
	if err != nil || applied != 1 {
		return durableClaimRecord{}, errClaimStoreUnavailable
	}
	observed, err := w.store.selectSQLiteClaim(ctx, w.conn, next.claim)
	if err != nil || !observed.equal(next) {
		return durableClaimRecord{}, errClaimStoreUnavailable
	}
	var object string
	var queued int64
	if err := w.conn.QueryRowContext(ctx, `SELECT object_ref, queued_at_unix_ns FROM reliable_submit_custody_disposal WHERE claim_rowid=?`,
		before.progressRowID).Scan(&object, &queued); err != nil || object != next.replay.ref || queued != next.updatedAt.UnixNano() {
		return durableClaimRecord{}, errClaimStoreUnavailable
	}
	return observed, nil
}
