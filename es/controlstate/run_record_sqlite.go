package controlstate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"
)

// runRecordSchema is the run records, which format 3 adds. A run has one row,
// made before ES stages or sends anything for it. Triggers keep it: they refuse
// a DELETE, a second row of a run, and every change but the one of a handoff
// that is not confirmed.
//
// An OR REPLACE removes the row whose key it takes without firing the DELETE
// trigger. The triggers refuse that for the run ID. WITHOUT ROWID leaves the
// table no other key: with SQLite's hidden rowid, a statement could give another
// row the rowid of a stored record, and so remove that record.
var runRecordSchema = []schemaObject{
	{"table", "es_run", `CREATE TABLE es_run (
    run_id TEXT PRIMARY KEY CHECK (length(run_id) BETWEEN 1 AND 128),
    submitter TEXT NOT NULL CHECK (length(submitter) > 0),
    runtime TEXT NOT NULL CHECK (length(runtime) > 0),
    reference TEXT NOT NULL CHECK (length(reference) > 0),
    decision_epoch INTEGER NOT NULL CHECK (decision_epoch >= 1),
    decision_sequence INTEGER NOT NULL CHECK (decision_sequence >= 1),
    decision_hash BLOB NOT NULL CHECK (length(decision_hash) = 32),
    opened_at INTEGER NOT NULL,
    handoff TEXT NOT NULL CHECK (handoff IN ('not_confirmed', 'confirmed', 'never_taken')),
    handoff_at INTEGER,
    CHECK ((handoff = 'not_confirmed' AND handoff_at IS NULL)
        OR (handoff <> 'not_confirmed' AND handoff_at IS NOT NULL))
) STRICT, WITHOUT ROWID`},
	{"trigger", "es_run_kept", `CREATE TRIGGER es_run_kept BEFORE DELETE ON es_run
BEGIN SELECT RAISE(ABORT, 'a run record is never deleted'); END`},
	{"trigger", "es_run_first", `CREATE TRIGGER es_run_first BEFORE INSERT ON es_run
WHEN EXISTS (SELECT 1 FROM es_run WHERE run_id = NEW.run_id)
    OR NEW.handoff IS NOT 'not_confirmed'
BEGIN SELECT RAISE(ABORT, 'a run has one record, made as not confirmed'); END`},
	{"trigger", "es_run_forward", `CREATE TRIGGER es_run_forward BEFORE UPDATE ON es_run
WHEN OLD.handoff IS NOT 'not_confirmed'
    OR NEW.run_id IS NOT OLD.run_id OR NEW.submitter IS NOT OLD.submitter
    OR NEW.runtime IS NOT OLD.runtime OR NEW.reference IS NOT OLD.reference
    OR NEW.decision_epoch IS NOT OLD.decision_epoch
    OR NEW.decision_sequence IS NOT OLD.decision_sequence
    OR NEW.decision_hash IS NOT OLD.decision_hash OR NEW.opened_at IS NOT OLD.opened_at
BEGIN SELECT RAISE(ABORT, 'a run record changes only its handoff, and only while not confirmed'); END`},
}

const (
	runExistsSQL = `SELECT 1 FROM es_run WHERE run_id = ?`
	insertRunSQL = `INSERT INTO es_run (run_id, submitter, runtime, reference,
    decision_epoch, decision_sequence, decision_hash, opened_at, handoff, handoff_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'not_confirmed', NULL)`
	loadRunsSQL = `SELECT run_id, submitter, runtime, reference, decision_epoch,
    decision_sequence, decision_hash, opened_at, handoff, handoff_at
FROM es_run`
	loadHandoffSQL = `SELECT handoff FROM es_run WHERE run_id = ?`
	setHandoffSQL  = `UPDATE es_run SET handoff = ?, handoff_at = ? WHERE run_id = ?`
)

func (s *sqliteStore) AdmitRun(ctx context.Context, admit Decision, opening RunOpening) (StoredDecision, DecisionRoom, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return StoredDecision{}, DecisionRoom{}, ErrClosed
	}
	if err := s.checkPath(nextStepWhileESRuns); err != nil {
		return StoredDecision{}, DecisionRoom{}, err
	}
	if err := s.decisionsStopped(); err != nil {
		return StoredDecision{}, DecisionRoom{}, err
	}
	if err := checkRunOpening(admit, opening); err != nil {
		return StoredDecision{}, DecisionRoom{}, err
	}
	record := RunRecord{RunOpening: opening, Handoff: HandoffNotConfirmed}
	stored, room, err := s.appendDecision(ctx, admit, func(ctx context.Context, tx *sql.Tx, stored StoredDecision, installation Installation, now time.Time) error {
		var exists int
		err := tx.QueryRowContext(ctx, runExistsSQL, opening.RunID).Scan(&exists)
		switch {
		case err == nil:
			return fmt.Errorf("%w: %s", ErrRunRecorded, opening.RunID)
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		_, err = tx.ExecContext(ctx, insertRunSQL, opening.RunID, opening.Submitter, opening.Runtime, opening.Reference,
			installation.Epoch, stored.Sequence, stored.Hash[:], now.UnixMilli())
		record.Decision = RunDecision{Epoch: installation.Epoch, Sequence: stored.Sequence, Hash: stored.Hash}
		record.OpenedAt = storedTime(now.UnixMilli())
		return err
	})
	if err != nil {
		return StoredDecision{}, DecisionRoom{}, err
	}
	s.keepRun(record)
	return stored, room, nil
}

// storedTime is the time that the database holds as so many milliseconds.
func storedTime(milliseconds int64) time.Time {
	return time.UnixMilli(milliseconds).UTC()
}

// keepRun puts the record of one run, as the database now has it, in the place
// of what the store knew of that run. The caller holds mu.
func (s *sqliteStore) keepRun(record RunRecord) {
	s.runsMu.Lock()
	defer s.runsMu.Unlock()
	s.runs[record.RunID] = record
}

// keepRuns puts runs in the place of every record that the store knew. The
// caller holds mu.
func (s *sqliteStore) keepRuns(runs map[string]RunRecord) {
	s.runsMu.Lock()
	defer s.runsMu.Unlock()
	s.runs = runs
}

// checkRunOpening refuses an opening that does not name the admitted run, its
// submitter or where it goes. Each error names the field that is wrong. It is
// ES's error, not the request's: a run opening that names another run would
// make the record point at the wrong decision.
func checkRunOpening(admit Decision, opening RunOpening) error {
	if admit.Outcome != DecisionAdmit {
		return fmt.Errorf("a run opening needs an admit, and the decision's outcome is %q", admit.Outcome)
	}
	if admit.Run == nil {
		return errors.New("a run opening needs the run of the admit, and the admit names no run")
	}
	if opening.RunID == "" {
		return errors.New("the opening's RunID is empty")
	}
	if opening.RunID != admit.Run.ID {
		return fmt.Errorf("the opening's RunID %q is not the run %q of the admit", opening.RunID, admit.Run.ID)
	}
	if opening.Submitter == "" {
		return errors.New("the opening's Submitter is empty")
	}
	if opening.Submitter != admit.Caller {
		return fmt.Errorf("the opening's Submitter %q is not the caller %q of the admit", opening.Submitter, admit.Caller)
	}
	if opening.Runtime == "" {
		return errors.New("the opening's Runtime is empty")
	}
	if opening.Reference == "" {
		return errors.New("the opening's Reference is empty")
	}
	return nil
}

func (s *sqliteStore) SetHandoff(ctx context.Context, runID string, handoff RunHandoff) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if err := s.checkPath(nextStepWhileESRuns); err != nil {
		return err
	}
	if err := s.decisionsStopped(); err != nil {
		return err
	}
	if handoff != HandoffConfirmed && handoff != HandoffNeverTaken {
		return fmt.Errorf("a run's handoff is only stored as confirmed or never taken, not %q", handoff)
	}
	ctx, err := uncancelable(ctx)
	if err != nil {
		return err
	}
	at := s.now().UnixMilli()
	changed := false
	err = s.transaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var stored any
		err := tx.QueryRowContext(ctx, loadHandoffSQL, runID).Scan(&stored)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: %s", ErrNoRunRecord, runID)
		}
		if err != nil {
			return err
		}
		current, ok := stored.(string)
		if !ok {
			return fmt.Errorf("%w: a run record has a handoff that is not a word", ErrCorrupt)
		}
		switch RunHandoff(current) {
		case HandoffNotConfirmed:
			result, err := tx.ExecContext(ctx, setHandoffSQL, string(handoff), at, runID)
			if err != nil {
				return err
			}
			affected, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if affected != 1 {
				return fmt.Errorf("%w: the handoff of run %s changed under its write", ErrCorrupt, runID)
			}
			changed = true
			return nil
		case HandoffConfirmed, HandoffNeverTaken:
			if current == string(handoff) {
				return nil
			}
			return fmt.Errorf("%w: the run's handoff is %s, not %s", ErrHandoffKnown, current, handoff)
		default:
			return fmt.Errorf("%w: a run record has the handoff %q", ErrCorrupt, current)
		}
	})
	if err != nil {
		// These two say nothing about the next entry: one is about this run,
		// and the other says the row is missing.
		if !errors.Is(err, ErrNoRunRecord) && !errors.Is(err, ErrHandoffKnown) {
			if !errors.Is(s.decisionFailure, errWriteRefused) || errors.Is(err, ErrCommitUnknown) {
				s.decisionFailure = err
			}
		}
		return err
	}
	if changed {
		record := s.runs[runID]
		record.Handoff, record.HandoffAt = handoff, storedTime(at)
		s.keepRun(record)
	}
	return nil
}

func (s *sqliteStore) Run(ctx context.Context, runID string) (RunRecord, error) {
	if _, err := uncancelable(ctx); err != nil {
		return RunRecord{}, err
	}
	s.runsMu.RLock()
	defer s.runsMu.RUnlock()
	if s.runs == nil {
		return RunRecord{}, ErrClosed
	}
	record, ok := s.runs[runID]
	if !ok {
		return RunRecord{}, fmt.Errorf("%w: %s", ErrNoRunRecord, runID)
	}
	return record, nil
}

// loadRunRecords reads every row of es_run and checks each against the rules
// that the table's constraints should have made hold. A row that breaks one is
// damage, whatever wrote it, and so are two rows of one run.
func loadRunRecords(ctx context.Context, q rowsQueryer) (map[string]RunRecord, error) {
	rows, err := q.QueryContext(ctx, loadRunsSQL)
	if err != nil {
		return nil, mapError(err)
	}
	defer rows.Close()
	runs := map[string]RunRecord{}
	for rows.Next() {
		var id, submitter, runtimeName, reference any
		var epoch, sequence, hash, openedAt, handoff, handoffAt any
		if err := rows.Scan(&id, &submitter, &runtimeName, &reference,
			&epoch, &sequence, &hash, &openedAt, &handoff, &handoffAt); err != nil {
			return nil, mapError(err)
		}
		record, err := decodeRunRecord(id, submitter, runtimeName, reference, epoch, sequence, hash, openedAt, handoff, handoffAt)
		if err != nil {
			return nil, err
		}
		if _, twice := runs[record.RunID]; twice {
			return nil, fmt.Errorf("%w: run %q has two records", ErrCorrupt, record.RunID)
		}
		runs[record.RunID] = record
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return runs, nil
}

// decodeRunRecord checks the values of one es_run row and returns the record
// they name, in UTC. Every value comes from SQLite as the driver scans it, so
// a column the table's type and checks should have held to its rule is judged
// here too.
func decodeRunRecord(id, submitter, runtimeName, reference, epoch, sequence, hash, openedAt, handoff, handoffAt any) (RunRecord, error) {
	damaged := func(what string) (RunRecord, error) {
		return RunRecord{}, fmt.Errorf("%w: a run record %s", ErrCorrupt, what)
	}
	runID, ok := id.(string)
	if !ok {
		return damaged("has a run ID that is not a word")
	}
	if utf8.RuneCountInString(runID) < 1 || utf8.RuneCountInString(runID) > 128 {
		return damaged("has a run ID that breaks its rules")
	}
	submit, ok := submitter.(string)
	if !ok {
		return damaged("has a submitter that is not a word")
	}
	if submit == "" {
		return damaged("has an empty submitter")
	}
	runtimeValue, ok := runtimeName.(string)
	if !ok {
		return damaged("has a runtime that is not a word")
	}
	if runtimeValue == "" {
		return damaged("has an empty runtime")
	}
	referenceValue, ok := reference.(string)
	if !ok {
		return damaged("has a reference that is not a word")
	}
	if referenceValue == "" {
		return damaged("has an empty reference")
	}
	epochValue, ok := epoch.(int64)
	if !ok {
		return damaged("has a decision epoch that is not a number")
	}
	if epochValue < 1 {
		return damaged("has a decision epoch below 1")
	}
	sequenceValue, ok := sequence.(int64)
	if !ok {
		return damaged("has a decision sequence that is not a number")
	}
	if sequenceValue < 1 {
		return damaged("has a decision sequence below 1")
	}
	hashValue, ok := hash.([]byte)
	if !ok {
		return damaged("has a decision hash that is not bytes")
	}
	if len(hashValue) != 32 {
		return damaged("has a decision hash that is not 32 bytes")
	}
	openedValue, ok := openedAt.(int64)
	if !ok {
		return damaged("has an opened time that is not an integer number of milliseconds")
	}
	handoffValue, ok := handoff.(string)
	if !ok {
		return damaged("has a handoff that is not a word")
	}
	word := RunHandoff(handoffValue)
	record := RunRecord{
		RunOpening: RunOpening{
			RunID:     runID,
			Submitter: submit,
			Runtime:   runtimeValue,
			Reference: referenceValue,
		},
		Decision: RunDecision{
			Epoch:    epochValue,
			Sequence: sequenceValue,
		},
		OpenedAt: storedTime(openedValue),
		Handoff:  word,
	}
	copy(record.Decision.Hash[:], hashValue)
	switch word {
	case HandoffNotConfirmed:
		if handoffAt != nil {
			return damaged("is not confirmed and names a handoff time")
		}
	case HandoffConfirmed, HandoffNeverTaken:
		handoffValue, ok := handoffAt.(int64)
		if !ok {
			return damaged("is confirmed or never taken and names no handoff time")
		}
		record.HandoffAt = storedTime(handoffValue)
	default:
		return damaged("has a handoff word that is not one of the three")
	}
	return record, nil
}
