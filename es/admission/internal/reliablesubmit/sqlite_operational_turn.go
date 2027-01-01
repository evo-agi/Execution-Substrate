package reliablesubmit

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/url"
	"time"

	"golang.org/x/sys/unix"
)

func openProvisionedOperationalSQLite(ctx context.Context, path string) (*sqliteClaimStore, error) {
	return openProvisionedOperationalSQLiteWithIntegrityCheck(ctx, path, sqliteIntegrityCheck, nil)
}

func openProvisionedOperationalSQLiteWithIntegrityCheck(ctx context.Context, path string,
	integrityCheck func(context.Context, *sql.Conn) error,
	closeConn func(*sql.Conn) error) (*sqliteClaimStore, error) {
	u, err := url.Parse(sqliteClaimStoreDSN(path, sqliteDefaultBusyTimeoutMS))
	if err != nil {
		return nil, errClaimStoreUnavailable
	}
	query := u.Query()
	query.Set("mode", "rw")
	u.RawQuery = query.Encode()
	var file unix.Stat_t
	if unix.Lstat(path, &file) != nil {
		return nil, errClaimStoreUnavailable
	}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, errClaimStoreUnavailable
	}
	db.SetMaxOpenConns(sqliteDefaultMaxOpenConns)
	s := &sqliteClaimStore{db: db, path: path, dsn: u.String(), provisioned: file}
	conn, err := s.checkedConn(ctx)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	err = qualifyOperationalOpening(ctx, conn, integrityCheck)
	closeAttempt := conn.Close
	if closeConn != nil {
		closeAttempt = func() error { return closeConn(conn) }
	}
	if releaseErr := closeAttempt(); releaseErr != nil || err != nil {
		_ = db.Close()
		if releaseErr == nil {
			if errors.Is(err, errOperationalCapacity) {
				return nil, err
			}
			var refusal sqliteIntegrityRefusal
			if errors.As(err, &refusal) {
				return nil, errClaimStoreCorrupt
			}
		}
		return nil, errClaimStoreUnavailable
	}
	return s, nil
}

func qualifyOperationalOpening(ctx context.Context, conn *sql.Conn,
	integrityChecks ...func(context.Context, *sql.Conn) error) (out error) {
	if _, err := conn.ExecContext(ctx, "BEGIN"); err != nil {
		return errClaimStoreUnavailable
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := conn.ExecContext(cleanup, "ROLLBACK"); err != nil {
			_ = discardUncertainSQLiteConn(conn)
			out = errClaimStoreUnavailable
		}
	}()
	integrityCheck := sqliteIntegrityCheck
	if len(integrityChecks) == 1 && integrityChecks[0] != nil {
		integrityCheck = integrityChecks[0]
	}
	if err := verifySQLiteStoreCurrentWithIntegrityCheck(ctx, conn, integrityCheck); err != nil {
		return err
	}
	count, err := operationalClaimCount(ctx, conn)
	if err != nil {
		return err
	}
	if count > 4 {
		return errOperationalCapacity
	}
	return ctx.Err()
}

func (c *OperationalCustody) qualify() error {
	if c == nil || c.self != c || c.base == nil || c.open == nil ||
		c.base.checkParents() != nil || c.base.checkFixtureDBBudget() != nil {
		return errClaimStoreUnavailable
	}
	var visible unix.Stat_t
	if unix.Fstatat(c.base.rootFD, claimDatabaseName, &visible, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		!replayFileQualified(visible) || !sameReplayIdentity(visible, c.db) || visible.Dev != c.base.rootStat.Dev {
		return errClaimStoreUnavailable
	}
	return nil
}

// openOperationalDatabaseAnchor returns what the store saw at the name of the
// database file before SQLite opened it, and one connection of SQLite that
// keeps that file open. The custody opens no descriptor of the file itself,
// see claimDatabaseName. The connection stays out of the pool, so the pool
// gets one more.
func openOperationalDatabaseAnchor(ctx context.Context, base *PrivateReplayCustody) (unix.Stat_t, io.Closer, error) {
	store, ok := base.store.(*sqliteClaimStore)
	if !ok {
		return unix.Stat_t{}, nil, errClaimStoreUnavailable
	}
	store.db.SetMaxOpenConns(sqliteDefaultMaxOpenConns + 1)
	conn, err := store.db.Conn(ctx)
	if err != nil {
		return unix.Stat_t{}, nil, errClaimStoreUnavailable
	}
	// The last statement on this connection. One that read a write-ahead log
	// would keep a shared lock, and with it the log, until the custody closes.
	if leaveSQLiteLog(ctx, conn) != nil {
		_ = conn.Close()
		return unix.Stat_t{}, nil, errClaimStoreUnavailable
	}
	return store.provisioned, conn, nil
}

type sqliteClaimWriter struct {
	store *sqliteClaimStore
	conn  *sql.Conn
}

func (w *sqliteClaimWriter) readClaim(ctx context.Context, claim ClaimID) (durableClaimRecord, error) {
	return w.store.selectSQLiteClaim(ctx, w.conn, claim)
}

func (w *sqliteClaimWriter) operationalAdmission(ctx context.Context) (OperationalAdmissionToken, bool) {
	return operationalAdmissionForTurn(ctx, w.conn)
}

func (w *sqliteClaimWriter) requireNewOperationalSlot(ctx context.Context, claim ClaimID) error {
	var occupied int
	err := w.conn.QueryRowContext(ctx, `SELECT 1 FROM reliable_submit_claims WHERE caller_ref=? AND submit_key_ref=?`,
		claim.caller.ref.value, claim.submitKey.ref.value).Scan(&occupied)
	if err == nil {
		return errOperationalOccupied
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return mapSQLiteError(err)
	}
	count, err := operationalClaimCount(ctx, w.conn)
	if err != nil {
		return err
	}
	if count >= 4 {
		return errOperationalCapacity
	}
	return nil
}

func operationalClaimCount(ctx context.Context, conn *sql.Conn) (int, error) {
	var count int
	err := conn.QueryRowContext(ctx, `SELECT count(*) FROM reliable_submit_claims WHERE codec_version=5`).Scan(&count)
	return count, mapSQLiteError(err)
}

func (w *sqliteClaimWriter) requireOperationalKeys(ctx context.Context, keys PrivateReplayKeys, activeOnly bool) error {
	if !keys.valid {
		return errClaimStoreUnavailable
	}
	for _, key := range []struct {
		id      string
		purpose int
		fp      [32]byte
	}{
		{keys.bindingID, replayKeyPurposeBinding, keys.bindingFP},
		{keys.envelopeID, replayKeyPurposeEnvelope, keys.envelopeFP},
	} {
		if err := w.store.registerOrCompareReplayKey(ctx, w.conn, key.id, key.purpose, key.fp, false); err != nil {
			return err
		}
		if activeOnly {
			var state int
			if err := w.conn.QueryRowContext(ctx, `SELECT state FROM reliable_submit_key_registry WHERE key_id=? COLLATE BINARY`, key.id).Scan(&state); err != nil ||
				state != replayKeyStateActive {
				return errClaimStoreUnavailable
			}
		}
	}
	return nil
}

func (w *sqliteClaimWriter) insertOperationalClaim(ctx context.Context, r durableClaimRecord) (durableClaimRecord, error) {
	args, err := sqliteRecordArgs(r)
	if err != nil {
		return durableClaimRecord{}, errClaimStoreUnavailable
	}
	res, err := w.conn.ExecContext(ctx, sqliteInsertReplayClaimSQL, args...)
	if err != nil {
		return durableClaimRecord{}, errClaimStoreUnavailable
	}
	id, err := res.LastInsertId()
	if id <= 0 || err != nil {
		return durableClaimRecord{}, errClaimStoreUnavailable
	}
	r.progressRowID = id
	written, err := w.store.selectSQLiteClaim(ctx, w.conn, r.claim)
	if err != nil || !written.equal(r) {
		return durableClaimRecord{}, errClaimStoreUnavailable
	}
	return written, nil
}

const sqliteUpdateOperationalSQL = `
UPDATE reliable_submit_claims
SET phase_tag=?, run_ref=?, receipt_ref=?, revision=?, updated_at_unix_ns=?,
    assigned_at_unix_ns=?, effect_intent_ref=?, effect_intent_at_unix_ns=?,
    staging_ref=?, staging_at_unix_ns=?, dispatch_ref=?, dispatch_at_unix_ns=?,
    provider_observation_kind=?, provider_observation_ref=?, provider_observation_at_unix_ns=?,
    last_mutation_ref=?, latest_operation_kind=?, latest_operation_input_digest=?
WHERE claim_rowid=? AND codec_version=5 AND revision=? AND retention_state=1`

// operationalUpdateArgs binds one row update. It is separate from the
// statement's execution so a test can present the same row to the store
// triggers without the checks that precede it in a writer turn.
func operationalUpdateArgs(before, next durableClaimRecord) []any {
	f := next.effects
	return []any{int64(next.phase.tag), optionalOpaqueSQL(next.phase.run.ref),
		optionalOpaqueSQL(next.phase.receipt.ref), int64(next.revision), next.updatedAt.UnixNano(), optionalTimeSQL(next.assignedAt),
		optionalFactSQL(f.intent.ref), optionalTimeSQL(f.intent.at), optionalFactSQL(f.staging.ref), optionalTimeSQL(f.staging.at),
		optionalFactSQL(f.dispatch.ref), optionalTimeSQL(f.dispatch.at), int64(f.provider.kind), optionalFactSQL(f.provider.fact.ref),
		optionalTimeSQL(f.provider.fact.at), mutationRefBytes(next.lastMutation), operationKindSQL(next.latestOperation),
		operationInputBindingSQL(next.latestOperation), before.progressRowID, int64(before.revision)}
}

func (w *sqliteClaimWriter) updateOperationalRow(ctx context.Context, before, next durableClaimRecord) (durableClaimRecord, error) {
	result, err := w.conn.ExecContext(ctx, sqliteUpdateOperationalSQL, operationalUpdateArgs(before, next)...)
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
	return observed, nil
}

// runOperationalTurn owns the writer and its response classification. The
// complete expected row is saved before COMMIT. Readback has no path to the
// directly applied marker result.
func (s *sqliteClaimStore) runOperationalTurn(ctx context.Context, turn operationalTurnSpec) operationalTurnResult {
	if ctx.Err() != nil || turn.qualify() != nil {
		return operationalTurnResult{kind: OperationalRefused}
	}
	conn, err := s.checkedConn(ctx)
	if err != nil {
		return operationalTurnResult{kind: OperationalRefused}
	}
	release := true
	defer func() {
		if release {
			_ = conn.Close()
		}
	}()
	discard := func() bool {
		release = false
		if discardUncertainSQLiteConn(conn) == nil || discardUncertainSQLiteConn(conn) == nil {
			release = true
		}
		return release
	}
	if err := beginImmediate(ctx, conn); err != nil {
		discard()
		return operationalTurnResult{kind: OperationalRefused}
	}
	rollback := func() bool {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := conn.ExecContext(cleanup, "ROLLBACK")
		timely := cleanup.Err() == nil
		cancel()
		if err != nil || !timely {
			discard()
			return false
		}
		return true
	}
	if turn.qualify() != nil || verifySQLiteStoreCurrent(ctx, conn) != nil {
		rollback()
		return operationalTurnResult{kind: OperationalRefused}
	}
	writer := &sqliteClaimWriter{store: s, conn: conn}
	result := turn.step(writer)
	if turn.op == 0 && result.kind == OperationalNoChange && turn.prestageProof.AfterSemantic != nil {
		turn.prestageProof.AfterSemantic()
	}
	if result.kind != OperationalApplied {
		if turn.op == 0 && result.kind == OperationalNoChange &&
			(turn.prestageProof.AfterRollback != nil || turn.prestageProof.AfterRelease != nil) {
			rolledBack := rollback()
			modeledRollbackFailure := false
			if turn.prestageProof.AfterRollback != nil {
				modeledRollbackFailure = turn.prestageProof.AfterRollback(rolledBack)
			}
			if !rolledBack || modeledRollbackFailure {
				return operationalTurnResult{kind: result.kind, reason: operationalFailureReason(ctx, OperationalClosed)}
			}
			closeErr := conn.Close()
			modeledFailure := false
			if turn.prestageProof.AfterRelease != nil {
				modeledFailure = turn.prestageProof.AfterRelease(closeErr == nil)
			}
			if closeErr != nil || modeledFailure || ctx.Err() != nil {
				return operationalTurnResult{kind: result.kind, reason: operationalFailureReason(ctx, OperationalClosed)}
			}
			release = false
			return result
		}
		if !rollback() || conn.Close() != nil || ctx.Err() != nil {
			return operationalTurnResult{kind: result.kind, reason: operationalFailureReason(ctx, OperationalClosed)}
		}
		release = false
		return result
	}
	if ctx.Err() != nil || turn.fault.op == turn.op && turn.fault.rollback {
		if rollback() {
			return operationalTurnResult{kind: OperationalDefinitelyNotApplied}
		}
		return operationalTurnResult{kind: OperationalUnknown}
	}
	if err := commit(ctx, conn); err != nil || turn.fault.op == turn.op {
		if err == nil && turn.fault.replyLost != nil {
			turn.fault.replyLost()
		}
		kind := OperationalUnknown
		if discard() && ctx.Err() == nil && turn.qualify() == nil {
			observation, err := s.loadClaim(ctx, loadClaimQuery{claim: result.record.claim})
			if err == nil && observation.equal(result.record) {
				kind = OperationalOwnCommitConfirmed
			}
		}
		result.kind = kind
		return result
	}
	if err := conn.Close(); err != nil || ctx.Err() != nil || turn.qualify() != nil {
		discard()
		return operationalTurnResult{kind: OperationalAppliedReleaseFailed}
	}
	release = false
	if turn.op == OperationalMark {
		result.kind = OperationalMarkerDirect
	}
	return result
}
