package reliablesubmit

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const sqliteSelectOperationalAdmissionSQL = `SELECT installation, epoch, generation, admission_digest, state, updated_at_unix_ns,
trust_sequence, trust_digest
FROM reliable_submit_operational_admission WHERE singleton=1`

func selectOperationalAdmission(ctx context.Context, conn *sql.Conn) (operationalAdmissionRow, error) {
	var installation, digest, trustDigest []byte
	var epoch, generation, state, updated, sequence int64
	err := conn.QueryRowContext(ctx, sqliteSelectOperationalAdmissionSQL).Scan(
		&installation, &epoch, &generation, &digest, &state, &updated, &sequence, &trustDigest)
	if errors.Is(err, sql.ErrNoRows) {
		return operationalAdmissionRow{}, nil
	}
	if err != nil {
		return operationalAdmissionRow{}, mapSQLiteError(err)
	}
	if len(installation) != 32 || len(digest) != 32 || epoch <= 0 || generation <= 0 || updated <= 0 ||
		(state != operationalAdmissionEnabled && state != operationalAdmissionWithdrawn) ||
		len(trustDigest) != 32 || sequence < 0 || sequence > MaxOperationalTrustSequence {
		return operationalAdmissionRow{}, errClaimStoreCorrupt
	}
	row := operationalAdmissionRow{present: true, state: state, updatedAt: updated}
	copy(row.token.installation[:], installation)
	copy(row.token.digest[:], digest)
	row.token.epoch, row.token.generation = uint64(epoch), uint64(generation)
	row.floor.Sequence = sequence
	copy(row.floor.Digest[:], trustDigest)
	// Only a row that migration 6 carried over has no floor, and it is
	// withdrawn until an advance writes one.
	if !row.token.Valid() || (!row.floor.Valid() && (row.floor != OperationalTrustFloor{} || state != operationalAdmissionWithdrawn)) {
		return operationalAdmissionRow{}, errClaimStoreCorrupt
	}
	return row, nil
}

// operationalAdmissionForTurn reads the enabled token through a writer turn's
// own connection, so the comparison is serialized with the claim write.
func operationalAdmissionForTurn(ctx context.Context, conn *sql.Conn) (OperationalAdmissionToken, bool) {
	row, err := selectOperationalAdmission(ctx, conn)
	if err != nil {
		return OperationalAdmissionToken{}, false
	}
	return row.enabled(), true
}

// operationalAdmissionHint reads the enabled token on an independent read
// path. It is the hint before establishment and the release re-read after
// COMMIT; the writer turn's own read stays the authority.
func (s *sqliteClaimStore) operationalAdmissionHint(ctx context.Context) (OperationalAdmissionToken, bool) {
	if ctx.Err() != nil {
		return OperationalAdmissionToken{}, false
	}
	conn, err := s.checkedConn(ctx)
	if err != nil {
		return OperationalAdmissionToken{}, false
	}
	row, err := selectOperationalAdmission(ctx, conn)
	if err != nil || ctx.Err() != nil {
		_ = discardUncertainSQLiteConn(conn)
		_ = conn.Close()
		return OperationalAdmissionToken{}, false
	}
	if conn.Close() != nil {
		return OperationalAdmissionToken{}, false
	}
	return row.enabled(), true
}

type sqliteOperationalAdmissionWriter struct {
	store *sqliteClaimStore
	conn  *sql.Conn
}

func (w *sqliteOperationalAdmissionWriter) insertOperationalAdmission(ctx context.Context, installation [32]byte, epoch uint64,
	digest [32]byte, floor OperationalTrustFloor, now int64) error {
	if _, err := w.conn.ExecContext(ctx, `INSERT INTO reliable_submit_operational_admission
(singleton, installation, epoch, generation, admission_digest, state, updated_at_unix_ns, trust_sequence, trust_digest)
VALUES (1, ?, ?, 1, ?, 1, ?, ?, ?)`, installation[:], int64(epoch), digest[:], now, floor.Sequence, floor.Digest[:]); err != nil {
		return mapSQLiteError(err)
	}
	return nil
}

func (w *sqliteOperationalAdmissionWriter) advanceOperationalAdmission(ctx context.Context, generation uint64, digest [32]byte,
	floor OperationalTrustFloor, now int64, expectedGeneration uint64) error {
	result, err := w.conn.ExecContext(ctx, `UPDATE reliable_submit_operational_admission
SET generation=?, admission_digest=?, state=1, updated_at_unix_ns=?, trust_sequence=?, trust_digest=?
WHERE singleton=1 AND generation=?`, int64(generation), digest[:], now, floor.Sequence, floor.Digest[:], int64(expectedGeneration))
	if err != nil {
		return mapSQLiteError(err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return errClaimStoreUnavailable
	}
	return nil
}

func (w *sqliteOperationalAdmissionWriter) withdrawOperationalAdmission(ctx context.Context, now int64) error {
	result, err := w.conn.ExecContext(ctx, `UPDATE reliable_submit_operational_admission
SET state=2, updated_at_unix_ns=?
WHERE singleton=1 AND state=1`, now)
	if err != nil {
		return mapSQLiteError(err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return errClaimStoreUnavailable
	}
	return nil
}

// writeOperationalAdmission owns the one writer transaction of commission,
// advance and withdrawal. The step decides from the row read under the writer
// lock and either writes once or reports that the wanted row already exists.
// An unknown COMMIT outcome is an error: the caller stays closed and calls
// again, which is safe because each operation is idempotent by content.
func (s *sqliteClaimStore) writeOperationalAdmission(ctx context.Context, turn operationalAdmissionTurn) (out operationalAdmissionRow, outErr error) {
	conn, err := s.checkedConn(ctx)
	if err != nil {
		return operationalAdmissionRow{}, errClaimStoreUnavailable
	}
	defer conn.Close()
	if err := beginImmediate(ctx, conn); err != nil {
		return operationalAdmissionRow{}, errClaimStoreUnavailable
	}
	commitAttempted := false
	defer func() {
		if commitAttempted {
			return
		}
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := conn.ExecContext(cleanup, "ROLLBACK")
		timely := cleanup.Err() == nil
		cancel()
		if err != nil || !timely {
			_ = discardUncertainSQLiteConn(conn)
			out, outErr = operationalAdmissionRow{}, errClaimStoreUnavailable
		}
	}()
	if (turn.qualify != nil && turn.qualify() != nil) || verifySQLiteStoreCurrent(ctx, conn) != nil {
		return operationalAdmissionRow{}, errClaimStoreUnavailable
	}
	row, err := selectOperationalAdmission(ctx, conn)
	if err != nil {
		return operationalAdmissionRow{}, err
	}
	now := time.Now().UnixNano()
	if row.present && now < row.updatedAt {
		now = row.updatedAt
	}
	writer := &sqliteOperationalAdmissionWriter{store: s, conn: conn}
	want, wrote, err := turn.step(writer, row, now)
	if err != nil {
		return operationalAdmissionRow{}, err
	}
	if !wrote {
		return want, nil
	}
	written, err := selectOperationalAdmission(ctx, conn)
	if err != nil || written != want || ctx.Err() != nil {
		return operationalAdmissionRow{}, errClaimStoreUnavailable
	}
	commitAttempted = true
	attempt := func(ctx context.Context) error {
		return commit(ctx, conn)
	}
	if turn.commitAttempt != nil {
		attempt = func(ctx context.Context) error {
			return turn.commitAttempt(ctx, func() error { return commit(ctx, conn) })
		}
	}
	if err := attempt(ctx); err != nil {
		_ = discardUncertainSQLiteConn(conn)
		return operationalAdmissionRow{}, errClaimStoreCommitUnknown
	}
	return want, nil
}
