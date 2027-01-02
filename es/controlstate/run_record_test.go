package controlstate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	sqlite3 "modernc.org/sqlite/lib"
)

func runOpening(admit Decision) RunOpening {
	return RunOpening{
		RunID:     admit.Run.ID,
		Submitter: admit.Caller,
		Runtime:   "nomad",
		Reference: "exec-" + admit.Run.ID,
	}
}

func admitRunTo(t *testing.T, records RunRecords, admit Decision, opening RunOpening) (StoredDecision, DecisionRoom) {
	t.Helper()
	stored, room, err := records.AdmitRun(context.Background(), admit, opening)
	if err != nil {
		t.Fatalf("admit run %s: %v", opening.RunID, err)
	}
	return stored, room
}

func runRecordOf(t *testing.T, records RunRecords, runID string) RunRecord {
	t.Helper()
	record, err := records.Run(context.Background(), runID)
	if err != nil {
		t.Fatalf("read run %s: %v", runID, err)
	}
	requireRunsAsStored(t, records)
	return record
}

// requireRunsAsStored compares what the store answers about runs with the rows
// of its database.
func requireRunsAsStored(t *testing.T, records RunRecords) {
	t.Helper()
	store := records.(*sqliteStore)
	store.mu.Lock()
	defer store.mu.Unlock()
	rows, err := loadRunRecords(context.Background(), store.conn)
	if err != nil {
		t.Fatalf("read the run records of the database: %v", err)
	}
	store.runsMu.RLock()
	defer store.runsMu.RUnlock()
	if !maps.Equal(rows, store.runs) {
		t.Fatalf("the store answers from %+v, and its database holds %+v", store.runs, rows)
	}
}

func requireRunAbsent(t *testing.T, records RunRecords, runID string) {
	t.Helper()
	record, err := records.Run(context.Background(), runID)
	if !errors.Is(err, ErrNoRunRecord) || record != (RunRecord{}) {
		t.Fatalf("run %s: %+v, %v, want ErrNoRunRecord", runID, record, err)
	}
	requireRunsAsStored(t, records)
}

func requireSameRunRecord(t *testing.T, got, want RunRecord) {
	t.Helper()
	if got.RunID != want.RunID || got.Submitter != want.Submitter || got.Runtime != want.Runtime ||
		got.Reference != want.Reference || got.Decision != want.Decision ||
		!got.OpenedAt.Equal(want.OpenedAt) || got.Handoff != want.Handoff || !got.HandoffAt.Equal(want.HandoffAt) {
		t.Fatalf("run record %+v, want %+v", got, want)
	}
	if got.OpenedAt.Location() != time.UTC {
		t.Fatalf("the opened time is in %v, want UTC", got.OpenedAt.Location())
	}
	if !got.HandoffAt.IsZero() && got.HandoffAt.Location() != time.UTC {
		t.Fatalf("the handoff time is in %v, want UTC", got.HandoffAt.Location())
	}
}

func zeroStored(stored StoredDecision) bool {
	return stored.Sequence == 0 && stored.Hash == [32]byte{} && len(stored.Entry) == 0
}

// cancelAfterFirstErr returns nil from Err once, as the context check of
// uncancelable does, and reports Canceled after that. Done is always closed.
type cancelAfterFirstErr struct {
	context.Context
	done  chan struct{}
	calls int
}

func (c *cancelAfterFirstErr) Err() error {
	c.calls++
	if c.calls == 1 {
		return nil
	}
	return context.Canceled
}

func (c *cancelAfterFirstErr) Done() <-chan struct{} { return c.done }

// formatTwoEntries are the entries of a database of format 2, from the first
// to the third epoch of the installation.
func formatTwoEntries(t *testing.T) []StoredDecision {
	t.Helper()
	installation := Installation{ID: [32]byte([]byte(strings.Repeat("\x5a", 32))), Epoch: 3}
	var entries []StoredDecision
	previous := [32]byte{}
	base := time.Date(2026, 12, 24, 10, 4, 5, 0, time.UTC)
	for i, epoch := range []int64{1, 2, 3} {
		salt := [16]byte{byte(i + 1)}
		entry, err := encodeDecision(Installation{ID: installation.ID, Epoch: epoch},
			int64(i+1), previous, base.Add(time.Duration(i)*time.Second), salt, refused(fmt.Sprintf("code_%d", i)))
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256(entry)
		entries = append(entries, StoredDecision{Sequence: int64(i + 1), Hash: hash, Entry: entry})
		previous = hash
	}
	return entries
}

// formatTwo makes a database of format 2, as ES made it before the run
// records: the installation at epoch 3, the trust floor raised to 41 in epoch
// 3, and three entries from epochs 1 to 3.
func formatTwo(t *testing.T) string {
	t.Helper()
	var text strings.Builder
	for _, object := range formatTwoSchema {
		fmt.Fprintf(&text, "%s %s %s\n", object.kind, object.name, object.sql)
	}
	if got := sha256.Sum256([]byte(text.String())); hex.EncodeToString(got[:]) != formatTwoSHA256 {
		t.Fatalf("the schema of format 2 changed (%x): databases that hold it would no longer open", got)
	}
	dir := newFolder(t)
	file, err := os.OpenFile(filepath.Join(dir, FileName), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	for _, object := range formatTwoSchema {
		if err := rawExec(t, dir, object.sql); err != nil {
			t.Fatal(err)
		}
	}
	if err := rawExec(t, dir, fmt.Sprintf(`INSERT INTO es_installation (singleton, installation_id, epoch) VALUES (1, x'%s', 3);
INSERT INTO es_floor (name, value, digest, revision, epoch) VALUES ('egs_trust_sequence', 0, NULL, 1, 3);
UPDATE es_floor SET value = 41, digest = x'%s', revision = 2;
PRAGMA application_id = %d; PRAGMA user_version = 2`, strings.Repeat("5a", 32), strings.Repeat("c3", 32), applicationID)); err != nil {
		t.Fatal(err)
	}
	for _, entry := range formatTwoEntries(t) {
		statement := fmt.Sprintf(`INSERT INTO es_decision (sequence, entry) VALUES (%d, x'%s')`, entry.Sequence, hex.EncodeToString(entry.Entry))
		if err := rawExec(t, dir, statement); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const formatTwoSHA256 = "3a493fb26ce68ba7731685d8216edb23692632ff10ecd6ec0d0c9b9d960eba33"

func requireFormatTwoKept(t *testing.T, store Database) {
	t.Helper()
	ctx := context.Background()
	installation, err := store.Installation(ctx)
	if err != nil || installation != (Installation{ID: [32]byte([]byte(strings.Repeat("\x5a", 32))), Epoch: 3}) {
		t.Fatalf("the upgraded database holds %+v (%v)", installation, err)
	}
	wantFloor := Floor{Value: 41, Digest: [32]byte([]byte(strings.Repeat("\xc3", 32))), DigestKnown: true, Revision: 2, Epoch: 3}
	if floor := floorOf(t, store); floor != wantFloor {
		t.Fatalf("the upgraded database holds the floor %+v", floor)
	}
	entries := decisionsOf(t, store, 0)
	want := formatTwoEntries(t)
	if len(entries) != len(want) {
		t.Fatalf("the upgraded database holds %d entries, want %d", len(entries), len(want))
	}
	for i := range want {
		if entries[i].Sequence != want[i].Sequence || entries[i].Hash != want[i].Hash || string(entries[i].Entry) != string(want[i].Entry) {
			t.Fatalf("entry %d reads back as %+v, want %+v", i+1, entries[i], want[i])
		}
	}
}

// Open brings a database of format 1 or 2 to format 3 and changes nothing it
// held.
func TestOpenUpgradesFormatOneAndTwoToFormatThree(t *testing.T) {
	ctx := context.Background()
	t.Run("format 1", func(t *testing.T) {
		dir := formatOne(t)
		store := openAt(t, dir).(*sqliteStore)
		requireFormatOneKept(t, store)
		if held, err := store.DecisionRange(ctx); err != nil || held != (DecisionRange{}) {
			t.Fatalf("the upgraded record: %+v %v", held, err)
		}
		var version int64
		if err := store.conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil || version != 3 {
			t.Fatalf("the upgraded database has format %d (%v), want 3", version, err)
		}
		admit := admitted("run-0000000000000001")
		stored, room := admitRunTo(t, store, admit, runOpening(admit))
		if want := (DecisionRoom{Record: MaxDecisions - 1, Caller: MaxDecisionsPerCaller - 1}); stored.Sequence != 1 || room != want {
			t.Fatalf("the first run of an upgraded database: %+v, room %+v, want sequence 1 and room %+v", stored, room, want)
		}
		if err := store.verify(ctx, 1, floorSchema); !errors.Is(err, ErrUnsupported) || !strings.Contains(err.Error(), "format 3") {
			t.Fatalf("an ES that reads format 1 would answer %v", err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("format 2", func(t *testing.T) {
		dir := formatTwo(t)
		store := openAt(t, dir).(*sqliteStore)
		requireFormatTwoKept(t, store)
		requireRunAbsent(t, store, "run-0000000000000001")
		var version int64
		if err := store.conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil || version != 3 {
			t.Fatalf("the upgraded database has format %d (%v), want 3", version, err)
		}
		admit := admitted("run-0000000000000001")
		stored, _ := admitRunTo(t, store, admit, runOpening(admit))
		if stored.Sequence != 4 {
			t.Fatalf("the entry after the upgrade is %d, want 4", stored.Sequence)
		}
		record := runRecordOf(t, store, admit.Run.ID)
		if record.Decision != (RunDecision{Epoch: 3, Sequence: 4, Hash: stored.Hash}) {
			t.Fatalf("the run names the decision %+v, want epoch 3, sequence 4 and %x", record.Decision, stored.Hash)
		}
		if err := store.verify(ctx, 2, formatTwoSchema); !errors.Is(err, ErrUnsupported) || !strings.Contains(err.Error(), "format 3") {
			t.Fatalf("an ES that reads format 2 would answer %v", err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("restore upgrades format 2", func(t *testing.T) {
		dir := formatTwo(t)
		_, after, installation, err := Restore(ctx, dir, 50)
		if err != nil || after != (Floor{Value: 50, Revision: 3, Epoch: 4}) || installation.Epoch != 4 {
			t.Fatalf("restore of format 2: %+v %+v %v", after, installation, err)
		}
		store := openAt(t, dir)
		stored, err := store.Installation(ctx)
		wantInstallation := Installation{ID: [32]byte([]byte(strings.Repeat("\x5a", 32))), Epoch: 4}
		if err != nil || stored != wantInstallation {
			t.Fatalf("after the restore the database holds %+v (%v), want %+v", stored, err, wantInstallation)
		}
		if floor := floorOf(t, store); floor != after {
			t.Fatalf("after the restore the database holds the floor %+v, want %+v", floor, after)
		}
		entries := decisionsOf(t, store, 0)
		want := formatTwoEntries(t)
		if len(entries) != len(want) {
			t.Fatalf("after the restore the database holds %d entries, want %d", len(entries), len(want))
		}
		for i := range want {
			if string(entries[i].Entry) != string(want[i].Entry) || entries[i].Hash != want[i].Hash {
				t.Fatalf("after the restore entry %d reads back as %+v, want %+v", i+1, entries[i], want[i])
			}
		}
	})
}

// failingUpgradeStore opens dir over a driver whose ExecContext fails failQuery.
func failingUpgradeStore(t *testing.T, dir, failQuery string) *sqliteStore {
	t.Helper()
	ctx := context.Background()
	fail := &failures{statement: failQuery, statementErr: errors.New("the statement failed for the test")}
	db := sql.OpenDB(failingDriver{filepath.Join(dir, FileName), fail})
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	store := &sqliteStore{dir: dir, db: db, conn: conn, maxDecisions: MaxDecisions, maxDecisionsPerCaller: MaxDecisionsPerCaller, now: time.Now}
	t.Cleanup(func() { _ = store.Close() })
	path := filepath.Join(dir, FileName)
	if store.identity, err = pathIdentityOf(path); err != nil {
		t.Fatal(err)
	}
	if store.identity.journal, err = keepJournal(path, makeDatabaseFile); err != nil {
		t.Fatal(err)
	}
	if err := store.settle(ctx, path, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	return store
}

func requireOldFormat(t *testing.T, dir string, format int64) {
	t.Helper()
	ctx := context.Background()
	store, err := openSQLite(ctx, filepath.Join(dir, FileName))
	if err != nil {
		t.Fatalf("open the old format after a failed upgrade: %v", err)
	}
	defer store.Close()
	objects := floorSchema
	if format == 2 {
		objects = formatTwoSchema
	}
	if err := store.verify(ctx, format, objects); err != nil {
		t.Fatalf("after a failed upgrade the database is not format %d: %v", format, err)
	}
}

// A failure at each statement of the upgrade from format 1 or 2 leaves the
// database in its old format, whole.
func TestAnUpgradeFailsAtEachStatementAndLeavesTheOldFormat(t *testing.T) {
	ctx := context.Background()
	for _, format := range []int64{1, 2} {
		objects := runRecordSchema
		if format == 1 {
			objects = append(append([]schemaObject(nil), decisionSchema...), runRecordSchema...)
		}
		makeDir := formatOne
		if format == 2 {
			makeDir = formatTwo
		}
		for _, object := range objects {
			t.Run(fmt.Sprintf("format %d: %s %s", format, object.kind, object.name), func(t *testing.T) {
				dir := makeDir(t)
				path := filepath.Join(dir, FileName)
				before, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				store := failingUpgradeStore(t, dir, object.sql)
				err = store.upgrade(ctx)
				t.Logf("an upgrade failing at %s %s: %v", object.kind, object.name, err)
				if err == nil || errors.Is(err, ErrCommitUnknown) {
					t.Fatalf("an upgrade failing at %s %s: %v", object.kind, object.name, err)
				}
				if err := store.Close(); err != nil {
					t.Fatal(err)
				}
				requireOldFormat(t, dir, format)
				if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
					t.Fatalf("an upgrade failing at %s changed the database (%v)", object.name, err)
				}
			})
		}
		t.Run(fmt.Sprintf("format %d: the format number", format), func(t *testing.T) {
			dir := makeDir(t)
			path := filepath.Join(dir, FileName)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			failQuery := fmt.Sprintf("PRAGMA user_version = %d", schemaVersion)
			store := failingUpgradeStore(t, dir, failQuery)
			err = store.upgrade(ctx)
			t.Logf("an upgrade failing at %q: %v", failQuery, err)
			if err == nil || errors.Is(err, ErrCommitUnknown) {
				t.Fatalf("an upgrade failing at %q: %v", failQuery, err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			requireOldFormat(t, dir, format)
			if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
				t.Fatalf("an upgrade failing at the format number changed the database (%v)", err)
			}
		})
	}
}

// A database of format 3 is refused when the run table or one of its triggers
// is missing or changed, and an unknown format 4 is refused.
func TestADatabaseOfFormatThreeRefusesChangedRunSchemaAndFormatFour(t *testing.T) {
	ctx := context.Background()
	t.Run("a new database has the run table and its triggers", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		store := openAt(t, dir).(*sqliteStore)
		for _, object := range runRecordSchema {
			var stored string
			err := store.conn.QueryRowContext(ctx, `SELECT sql FROM sqlite_schema WHERE type = ? AND name = ?`,
				object.kind, object.name).Scan(&stored)
			if err != nil || stored != object.sql {
				t.Fatalf("the schema of the new database holds %s %s as %q (%v)", object.kind, object.name, stored, err)
			}
		}
	})
	for _, object := range runRecordSchema {
		t.Run("missing "+object.kind+" "+object.name, func(t *testing.T) {
			dir := newFolder(t)
			initAt(t, dir, 0)
			statement := "DROP TRIGGER " + object.name
			if object.kind == "table" {
				statement = "DROP TABLE " + object.name
			}
			if err := rawExec(t, dir, statement); err != nil {
				t.Fatal(err)
			}
			_, err := Open(ctx, dir)
			t.Logf("open without %s %s: %v", object.kind, object.name, err)
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("open without %s %s: %v, want ErrCorrupt", object.kind, object.name, err)
			}
		})
	}
	for _, object := range runRecordSchema {
		if object.kind != "trigger" {
			continue
		}
		t.Run("changed "+object.name, func(t *testing.T) {
			dir := newFolder(t)
			initAt(t, dir, 0)
			statement := "DROP TRIGGER " + object.name + ";\nCREATE TRIGGER " + object.name +
				" BEFORE DELETE ON es_run BEGIN SELECT 1; END"
			if err := rawExec(t, dir, statement); err != nil {
				t.Fatal(err)
			}
			_, err := Open(ctx, dir)
			t.Logf("open with changed trigger %s: %v", object.name, err)
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("open with changed trigger %s: %v, want ErrCorrupt", object.name, err)
			}
		})
	}
	t.Run("a changed table", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		if err := rawExec(t, dir, `ALTER TABLE es_run ADD COLUMN extra TEXT`); err != nil {
			t.Fatal(err)
		}
		_, err := Open(ctx, dir)
		t.Logf("open with a changed table: %v", err)
		if !errors.Is(err, ErrCorrupt) {
			t.Fatalf("open with a changed table: %v, want ErrCorrupt", err)
		}
	})
	t.Run("an unknown format 4", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		if err := rawExec(t, dir, `PRAGMA user_version = 4`); err != nil {
			t.Fatal(err)
		}
		_, err := Open(ctx, dir)
		t.Logf("open of format 4: %v", err)
		if !errors.Is(err, ErrUnsupported) || !strings.Contains(err.Error(), "format 4") {
			t.Fatalf("open of format 4: %v, want ErrUnsupported naming format 4", err)
		}
	})
	t.Run("a run row that breaks the table's rules", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		store := openAt(t, dir).(*sqliteStore)
		admit := admitted("run-0000000000000001")
		admitRunTo(t, store, admit, runOpening(admit))
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		if err := rawExec(t, dir, `PRAGMA ignore_check_constraints = ON;
UPDATE es_run SET handoff = 'maybe', handoff_at = 1 WHERE run_id = 'run-0000000000000001'`); err != nil {
			t.Fatal(err)
		}
		_, err := Open(ctx, dir)
		t.Logf("open with a run row that breaks the rules: %v", err)
		if !errors.Is(err, ErrCorrupt) {
			t.Fatalf("open with a run row that breaks the rules: %v, want ErrCorrupt", err)
		}
	})
}

const (
	rawRunID        = "run-0000000000000001"
	rawRunID2       = "run-0000000000000002"
	rawSubmitter    = "spiffe://example.org/agent/caller"
	rawRuntime      = "nomad"
	rawReference    = "exec-run-0000000000000001"
	rawHashHex      = "abababababababababababababababababababababababababababababababab"
	rawOpenedAt     = 1798097045000
	rawOpenedAtText = "1798097045000"
)

func rawRunInsertFragments(runIDSQL, submitterSQL, runtimeSQL, referenceSQL string,
	epochSQL, sequenceSQL, hashSQL, openedAtSQL, handoffSQL, handoffAtSQL string) string {
	return fmt.Sprintf(`INSERT INTO es_run (run_id, submitter, runtime, reference,
    decision_epoch, decision_sequence, decision_hash, opened_at, handoff, handoff_at)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)`,
		runIDSQL, submitterSQL, runtimeSQL, referenceSQL, epochSQL, sequenceSQL,
		hashSQL, openedAtSQL, handoffSQL, handoffAtSQL)
}

func rawRunInsertSQL(runID, submitter, runtimeName, reference string, epoch, sequence int64, hashSQL, openedAtSQL, handoffSQL, handoffAtSQL string) string {
	return rawRunInsertFragments("'"+runID+"'", "'"+submitter+"'", "'"+runtimeName+"'", "'"+reference+"'",
		fmt.Sprint(epoch), fmt.Sprint(sequence), hashSQL, openedAtSQL, handoffSQL, handoffAtSQL)
}

func rawRunInsert(runID, submitter, runtimeName, reference string, epoch, sequence int64, handoff, handoffAtSQL string) string {
	return rawRunInsertSQL(runID, submitter, runtimeName, reference, epoch, sequence,
		"x'"+rawHashHex+"'", rawOpenedAtText, "'"+handoff+"'", handoffAtSQL)
}

func rawRunInsertFrom(runID string, epoch, sequence int64, handoff, handoffAtSQL string) string {
	return rawRunInsert(runID, rawSubmitter, rawRuntime, rawReference, epoch, sequence, handoff, handoffAtSQL)
}

func rawRunInsertHashAndTime(hashSQL, openedAtSQL string) string {
	return rawRunInsertSQL(rawRunID, rawSubmitter, rawRuntime, rawReference, 1, 1,
		hashSQL, openedAtSQL, "'not_confirmed'", "NULL")
}

func rawRunUpdate(column, value string) string {
	return fmt.Sprintf(`UPDATE es_run SET %s = %s WHERE run_id = '%s'`, column, value, rawRunID)
}

func rawRunSetFor(runID, assignment string) string {
	return fmt.Sprintf(`UPDATE es_run SET %s WHERE run_id = '%s'`, assignment, runID)
}

func rawRunSet(assignment string) string {
	return rawRunSetFor(rawRunID, assignment)
}

func rawRunReplace(runID string) string {
	return strings.Replace(rawRunInsertFrom(runID, 1, 1, "not_confirmed", "NULL"),
		"INSERT INTO", "INSERT OR REPLACE INTO", 1)
}

func rawRunSetHandoffAt(runID, handoff string, at int64) string {
	return fmt.Sprintf(`UPDATE es_run SET handoff = '%s', handoff_at = %d WHERE run_id = '%s'`, handoff, at, runID)
}

func quoted(value string) string {
	return "'" + value + "'"
}

func requireRawRefused(t *testing.T, dir, name, statement, want string) {
	t.Helper()
	err := rawExec(t, dir, statement)
	t.Logf("%s: %v", name, err)
	if err == nil {
		t.Fatalf("%s: the database accepted %s", name, statement)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("%s: %v, want the refusal to name %q", name, err, want)
	}
}

func runRowsAt(t *testing.T, dir string) int {
	t.Helper()
	ctx := context.Background()
	store := openAt(t, dir).(*sqliteStore)
	var count int
	if err := store.conn.QueryRowContext(ctx, `SELECT count(*) FROM es_run`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	return count
}

// The table and its triggers refuse every row and every change that breaks
// their rules, whoever runs the SQL.
func TestTheDatabaseHoldsTheRulesOfRunRecords(t *testing.T) {
	dir := newFolder(t)
	initAt(t, dir, 0)
	rows := []struct {
		name, statement, want string
	}{
		{"an empty run ID", rawRunInsertFrom("", 1, 1, "not_confirmed", "NULL"), "length(run_id)"},
		{"a run ID over 128 characters", rawRunInsertFrom(strings.Repeat("r", 129), 1, 1, "not_confirmed", "NULL"), "length(run_id)"},
		{"an empty submitter", rawRunInsert(rawRunID, "", rawRuntime, rawReference, 1, 1, "not_confirmed", "NULL"), "length(submitter)"},
		{"an empty runtime", rawRunInsert(rawRunID, rawSubmitter, "", rawReference, 1, 1, "not_confirmed", "NULL"), "length(runtime)"},
		{"an empty reference", rawRunInsert(rawRunID, rawSubmitter, rawRuntime, "", 1, 1, "not_confirmed", "NULL"), "length(reference)"},
		{"a decision epoch below 1", rawRunInsertFrom(rawRunID, 0, 1, "not_confirmed", "NULL"), "decision_epoch"},
		{"a decision sequence below 1", rawRunInsertFrom(rawRunID, 1, 0, "not_confirmed", "NULL"), "decision_sequence"},
		{"a decision hash of 31 bytes", rawRunInsertHashAndTime("x'"+strings.Repeat("ab", 31)+"'", rawOpenedAtText), "decision_hash"},
		{"a decision hash of 33 bytes", rawRunInsertHashAndTime("x'"+strings.Repeat("ab", 33)+"'", rawOpenedAtText), "decision_hash"},
		{"a decision hash that is text", rawRunInsertHashAndTime("'"+strings.Repeat("a", 64)+"'", rawOpenedAtText), "decision_hash"},
		{"an opened time that is text", rawRunInsertHashAndTime("x'"+rawHashHex+"'", "'not a number'"), "opened_at"},
		{"an opened time that is fractional", rawRunInsertHashAndTime("x'"+rawHashHex+"'", "1.5"), "opened_at"},
		{"an insert of a confirmed handoff", rawRunInsertFrom(rawRunID2, 1, 1, "confirmed", "123"), "made as not confirmed"},
		{"an insert of a never-taken handoff", rawRunInsertFrom(rawRunID2, 1, 1, "never_taken", "123"), "made as not confirmed"},
		{"a NULL run ID", rawRunInsertFragments("NULL", quoted(rawSubmitter), quoted(rawRuntime),
			quoted(rawReference), "1", "1", "x'"+rawHashHex+"'", rawOpenedAtText, "'not_confirmed'", "NULL"), "es_run.run_id"},
		{"a NULL submitter", rawRunInsertFragments(quoted(rawRunID), "NULL", quoted(rawRuntime),
			quoted(rawReference), "1", "1", "x'"+rawHashHex+"'", rawOpenedAtText, "'not_confirmed'", "NULL"), "es_run.submitter"},
		{"a NULL runtime", rawRunInsertFragments(quoted(rawRunID), quoted(rawSubmitter), "NULL",
			quoted(rawReference), "1", "1", "x'"+rawHashHex+"'", rawOpenedAtText, "'not_confirmed'", "NULL"), "es_run.runtime"},
		{"a NULL reference", rawRunInsertFragments(quoted(rawRunID), quoted(rawSubmitter), quoted(rawRuntime),
			"NULL", "1", "1", "x'"+rawHashHex+"'", rawOpenedAtText, "'not_confirmed'", "NULL"), "es_run.reference"},
		{"a NULL decision epoch", rawRunInsertFragments(quoted(rawRunID), quoted(rawSubmitter), quoted(rawRuntime),
			quoted(rawReference), "NULL", "1", "x'"+rawHashHex+"'", rawOpenedAtText, "'not_confirmed'", "NULL"), "es_run.decision_epoch"},
		{"a NULL decision sequence", rawRunInsertFragments(quoted(rawRunID), quoted(rawSubmitter), quoted(rawRuntime),
			quoted(rawReference), "1", "NULL", "x'"+rawHashHex+"'", rawOpenedAtText, "'not_confirmed'", "NULL"), "es_run.decision_sequence"},
		{"a NULL decision hash", rawRunInsertFragments(quoted(rawRunID), quoted(rawSubmitter), quoted(rawRuntime),
			quoted(rawReference), "1", "1", "NULL", rawOpenedAtText, "'not_confirmed'", "NULL"), "es_run.decision_hash"},
		{"a NULL opened time", rawRunInsertFragments(quoted(rawRunID), quoted(rawSubmitter), quoted(rawRuntime),
			quoted(rawReference), "1", "1", "x'"+rawHashHex+"'", "NULL", "'not_confirmed'", "NULL"), "es_run.opened_at"},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			requireRawRefused(t, dir, row.name, row.statement, row.want)
		})
	}
	if count := runRowsAt(t, dir); count != 0 {
		t.Fatalf("refused inserts left %d runs", count)
	}
	if err := rawExec(t, dir, rawRunInsert(rawRunID, rawSubmitter, rawRuntime, rawReference, 1, 1, "not_confirmed", "NULL")); err != nil {
		t.Fatalf("control: a run that keeps the rules: %v", err)
	}
	t.Run("a second insert of a run", func(t *testing.T) {
		requireRawRefused(t, dir, "a second insert of a run",
			rawRunInsertFrom(rawRunID, 1, 1, "not_confirmed", "NULL"), "has one record")
	})
	t.Run("an INSERT OR REPLACE of a run", func(t *testing.T) {
		requireRawRefused(t, dir, "an INSERT OR REPLACE of a run",
			rawRunReplace(rawRunID), "has one record")
	})
	for _, row := range []struct{ name, statement, want string }{
		{"a deleted run", fmt.Sprintf(`DELETE FROM es_run WHERE run_id = '%s'`, rawRunID), "never deleted"},
		{"all runs deleted", `DELETE FROM es_run`, "never deleted"},
	} {
		t.Run(row.name, func(t *testing.T) {
			requireRawRefused(t, dir, row.name, row.statement, row.want)
		})
	}
	immutable := []struct{ column, value string }{
		{"run_id", "'" + rawRunID2 + "'"},
		{"submitter", "'spiffe://example.org/agent/other'"},
		{"runtime", "'other'"},
		{"reference", "'other'"},
		{"decision_epoch", "2"},
		{"decision_sequence", "2"},
		{"decision_hash", "x'" + strings.Repeat("cd", 32) + "'"},
		{"opened_at", "1798097045001"},
	}
	for _, column := range immutable {
		t.Run("an update of "+column.column, func(t *testing.T) {
			requireRawRefused(t, dir, "an update of "+column.column,
				rawRunUpdate(column.column, column.value), "changes only its handoff")
		})
	}
	for _, row := range []struct{ name, statement, want string }{
		{"a confirmed handoff without a time", rawRunSet("handoff = 'confirmed'"), "handoff_at"},
		{"a handoff time while not confirmed", rawRunSet("handoff_at = 123"), "handoff_at"},
		{"another handoff word on update", rawRunSet("handoff = 'maybe', handoff_at = 123"), "handoff"},
		{"a NULL handoff on update", rawRunSet("handoff = NULL, handoff_at = NULL"), "handoff"},
		{"a handoff time that is text", rawRunSet("handoff = 'confirmed', handoff_at = 'x'"), "handoff_at"},
		{"a handoff time that is fractional", rawRunSet("handoff = 'confirmed', handoff_at = 1.5"), "handoff_at"},
	} {
		t.Run(row.name, func(t *testing.T) {
			requireRawRefused(t, dir, row.name, row.statement, row.want)
		})
	}
	store := openAt(t, dir).(*sqliteStore)
	unchanged := runRecordOf(t, store, rawRunID)
	if unchanged.Handoff != HandoffNotConfirmed || !unchanged.HandoffAt.IsZero() || unchanged.Submitter != rawSubmitter {
		t.Fatalf("refused updates changed the run record %+v", unchanged)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := rawExec(t, dir, rawRunSet("handoff = 'confirmed', handoff_at = 123456")); err != nil {
		t.Fatalf("control: a handoff stored from not confirmed: %v", err)
	}
	for _, row := range []struct{ name, statement, want string }{
		{"another handoff word from confirmed", rawRunSet("handoff = 'never_taken'"), "changes only its handoff"},
		{"a handoff time changed from confirmed", rawRunSet("handoff_at = 999"), "changes only its handoff"},
		{"a field changed from confirmed", rawRunSet("submitter = 'x'"), "changes only its handoff"},
		{"the same handoff written again from confirmed", rawRunSet("handoff = 'confirmed', handoff_at = 123456"), "changes only its handoff"},
		{"a confirmed handoff taken back", rawRunSet("handoff = 'not_confirmed', handoff_at = NULL"), "changes only its handoff"},
		{"an INSERT OR REPLACE over a confirmed run", rawRunReplace(rawRunID), "has one record"},
		{"a deleted confirmed run", fmt.Sprintf(`DELETE FROM es_run WHERE run_id = '%s'`, rawRunID), "never deleted"},
	} {
		t.Run(row.name, func(t *testing.T) {
			requireRawRefused(t, dir, row.name, row.statement, row.want)
		})
	}
	if err := rawExec(t, dir, rawRunInsert(rawRunID2, rawSubmitter, rawRuntime, rawReference, 1, 2, "not_confirmed", "NULL")); err != nil {
		t.Fatalf("control: a second run: %v", err)
	}
	if err := rawExec(t, dir, rawRunSetHandoffAt(rawRunID2, "never_taken", 234567)); err != nil {
		t.Fatalf("control: a never-taken handoff: %v", err)
	}
	for _, row := range []struct{ name, statement, want string }{
		{"a handoff changed from never taken", rawRunSetFor(rawRunID2, "handoff = 'confirmed'"), "changes only its handoff"},
		{"a handoff time changed from never taken", rawRunSetFor(rawRunID2, "handoff_at = 999"), "changes only its handoff"},
		{"a field changed from never taken", rawRunSetFor(rawRunID2, "submitter = 'x'"), "changes only its handoff"},
		{"the same handoff written again from never taken", rawRunSetHandoffAt(rawRunID2, "never_taken", 234567), "changes only its handoff"},
		{"a never-taken handoff taken back", rawRunSetFor(rawRunID2, "handoff = 'not_confirmed', handoff_at = NULL"), "changes only its handoff"},
		{"an INSERT OR REPLACE over a never-taken run", rawRunReplace(rawRunID2), "has one record"},
		{"a deleted never-taken run", fmt.Sprintf(`DELETE FROM es_run WHERE run_id = '%s'`, rawRunID2), "never deleted"},
	} {
		t.Run(row.name, func(t *testing.T) {
			requireRawRefused(t, dir, row.name, row.statement, row.want)
		})
	}
	store = openAt(t, dir).(*sqliteStore)
	first := runRecordOf(t, store, rawRunID)
	if first.Handoff != HandoffConfirmed || !first.HandoffAt.Equal(time.UnixMilli(123456).UTC()) {
		t.Fatalf("the first run ended as %+v", first)
	}
	second := runRecordOf(t, store, rawRunID2)
	if second.Handoff != HandoffNeverTaken || !second.HandoffAt.Equal(time.UnixMilli(234567).UTC()) {
		t.Fatalf("the second run ended as %+v", second)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	t.Run("the primary key refuses a second run without the triggers", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		if err := rawExec(t, dir, rawRunInsertFrom(rawRunID, 1, 1, "not_confirmed", "NULL")); err != nil {
			t.Fatal(err)
		}
		var drop, create []string
		for _, object := range runRecordSchema {
			if object.kind == "trigger" {
				drop = append(drop, "DROP TRIGGER "+object.name)
				create = append(create, object.sql)
			}
		}
		if err := rawExec(t, dir, strings.Join(drop, ";\n")); err != nil {
			t.Fatal(err)
		}
		err := rawExec(t, dir, rawRunInsertFrom(rawRunID, 1, 2, "not_confirmed", "NULL"))
		t.Logf("a second run without the triggers: %v", err)
		if err == nil || !strings.Contains(err.Error(), "UNIQUE constraint failed: es_run.run_id") {
			t.Fatalf("a second run without the triggers: %v, want the primary key to refuse it", err)
		}
		if err := rawExec(t, dir, strings.Join(create, ";\n")); err != nil {
			t.Fatal(err)
		}
		store := openAt(t, dir).(*sqliteStore)
		if record := runRecordOf(t, store, rawRunID); record.Handoff != HandoffNotConfirmed {
			t.Fatalf("the run after the duplicate insert is %+v", record)
		}
	})
	t.Run("run IDs of 1 and 128 characters are stored", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		short, longest := "x", strings.Repeat("r", 128)
		if err := rawExec(t, dir, rawRunInsertFrom(short, 1, 1, "not_confirmed", "NULL")); err != nil {
			t.Fatalf("a one-character run ID: %v", err)
		}
		if err := rawExec(t, dir, rawRunInsertFrom(longest, 1, 2, "not_confirmed", "NULL")); err != nil {
			t.Fatalf("a 128-character run ID: %v", err)
		}
		store := openAt(t, dir).(*sqliteStore)
		for _, id := range []string{short, longest} {
			if record := runRecordOf(t, store, id); record.RunID != id {
				t.Fatalf("the run of %d characters reads as %+v", len(id), record)
			}
		}
	})
}

// An OR REPLACE removes the row whose key it takes, and SQLite fires no DELETE
// trigger for that. No such statement removes or changes a stored run record,
// whichever key it names: the run ID, or a hidden rowid, which a table has under
// three names unless it is made without one.
func TestNoReplaceRemovesARunRecord(t *testing.T) {
	const other = "run-00000000000000ff"
	type replace struct{ name, statement string }
	statements := func(victim string) []replace {
		list := []replace{
			{"INSERT OR REPLACE of the run ID", rawRunReplace(victim)},
			{"REPLACE of the run ID", strings.Replace(rawRunInsertFrom(victim, 1, 1, "not_confirmed", "NULL"), "INSERT INTO", "REPLACE INTO", 1)},
			{"UPDATE OR REPLACE of another run's ID", fmt.Sprintf(`UPDATE OR REPLACE es_run SET run_id = '%s' WHERE run_id = '%s'`, victim, other)},
			{"an upsert over the run", rawRunInsertFrom(victim, 1, 1, "not_confirmed", "NULL") + ` ON CONFLICT (run_id) DO UPDATE SET submitter = 'x'`},
		}
		for _, rowid := range []string{"rowid", "oid", "_rowid_"} {
			list = append(list,
				replace{"INSERT OR REPLACE of the " + rowid, fmt.Sprintf(`INSERT OR REPLACE INTO es_run (%[1]s, run_id, submitter, runtime, reference,
    decision_epoch, decision_sequence, decision_hash, opened_at, handoff)
SELECT %[1]s, 'run-00000000000000ee', submitter, runtime, reference,
    decision_epoch, decision_sequence, decision_hash, opened_at, 'not_confirmed' FROM es_run WHERE run_id = '%[2]s'`, rowid, victim)},
				replace{"UPDATE OR REPLACE of another run's " + rowid, fmt.Sprintf(
					`UPDATE OR REPLACE es_run SET %[1]s = (SELECT %[1]s FROM es_run WHERE run_id = '%[2]s') WHERE run_id = '%[3]s'`, rowid, victim, other)})
		}
		return list
	}
	for _, victim := range []struct{ name, handoff string }{
		{"not confirmed", ""},
		{"confirmed", "confirmed"},
		{"never taken", "never_taken"},
	} {
		t.Run(victim.name, func(t *testing.T) {
			dir := newFolder(t)
			initAt(t, dir, 0)
			for _, statement := range []string{
				rawRunInsertFrom(rawRunID, 1, 1, "not_confirmed", "NULL"),
				rawRunInsertFrom(other, 1, 2, "not_confirmed", "NULL"),
			} {
				if err := rawExec(t, dir, statement); err != nil {
					t.Fatal(err)
				}
			}
			if victim.handoff != "" {
				if err := rawExec(t, dir, rawRunSetHandoffAt(rawRunID, victim.handoff, 123456)); err != nil {
					t.Fatal(err)
				}
			}
			stored := func() map[string]RunRecord {
				t.Helper()
				store := openAt(t, dir).(*sqliteStore)
				records := maps.Clone(store.runs)
				if err := store.Close(); err != nil {
					t.Fatal(err)
				}
				return records
			}
			before := stored()
			if len(before) != 2 {
				t.Fatalf("control: the database holds %d runs, want 2", len(before))
			}
			for _, row := range statements(rawRunID) {
				err := rawExec(t, dir, row.statement)
				t.Logf("%s: %v", row.name, err)
				if err == nil {
					t.Errorf("%s: the database accepted %s", row.name, row.statement)
				}
				if after := stored(); !maps.Equal(after, before) {
					t.Fatalf("%s: the database holds %+v, want %+v", row.name, after, before)
				}
			}
		})
	}
}

// AdmitRun stores the decision entry and the run's opening, and the row names
// the stored entry and its time in UTC.
func TestAdmitRunStoresTheEntryAndTheOpeningTogether(t *testing.T) {
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir).(*sqliteStore)
	at := time.Date(2026, 12, 24, 10, 4, 5, 6_999_999, time.FixedZone("five behind", -5*3600))
	clockCalls := 0
	store.now = func() time.Time {
		clockCalls++
		if clockCalls == 1 {
			return at
		}
		return at.Add(time.Hour)
	}
	admit := admitted("run-0000000000000001")
	opening := runOpening(admit)
	stored, room := admitRunTo(t, store, admit, opening)
	if clockCalls != 1 {
		t.Fatalf("AdmitRun read the clock %d times, want once", clockCalls)
	}
	wantRoom := DecisionRoom{Record: MaxDecisions - 1, Caller: MaxDecisionsPerCaller - 1}
	if stored.Sequence != 1 || room != wantRoom {
		t.Fatalf("the first run: %+v, room %+v, want sequence 1 and room %+v", stored, room, wantRoom)
	}
	record := runRecordOf(t, store, opening.RunID)
	wantTime := time.Date(2026, 12, 24, 15, 4, 5, 6_000_000, time.UTC)
	want := RunRecord{
		RunOpening: opening,
		Decision:   RunDecision{Epoch: 1, Sequence: 1, Hash: stored.Hash},
		OpenedAt:   wantTime,
		Handoff:    HandoffNotConfirmed,
	}
	requireSameRunRecord(t, record, want)
	if record.OpenedAt.Location() != time.UTC || !record.HandoffAt.IsZero() {
		t.Fatalf("the opened time is %v and the handoff time is %v", record.OpenedAt, record.HandoffAt)
	}
	entries := decisionsOf(t, store, 0)
	if len(entries) != 1 || entries[0].Sequence != stored.Sequence || entries[0].Hash != stored.Hash {
		t.Fatalf("the record of decisions holds %+v, want the stored entry %+v", entries, stored)
	}
	if !strings.Contains(string(entries[0].Entry), `"time":"2026-12-24T15:04:05.006Z"`) {
		t.Fatalf("the entry names the time %s", entries[0].Entry)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openAt(t, dir)
	requireSameRunRecord(t, runRecordOf(t, reopened, opening.RunID), want)
}

// After a restore the opening names the entry of the new epoch, and the
// earlier record stays as it was.
func TestAdmitRunNamesTheNewEpochAfterARestore(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir)
	first := admitted("run-0000000000000001")
	admitRunTo(t, store, first, runOpening(first))
	beforeRestore := runRecordOf(t, store, first.Run.ID)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := Restore(ctx, dir, 0); err != nil {
		t.Fatal(err)
	}
	reopened := openAt(t, dir)
	requireSameRunRecord(t, runRecordOf(t, reopened, first.Run.ID), beforeRestore)
	second := admitted("run-0000000000000002")
	stored, _ := admitRunTo(t, reopened, second, runOpening(second))
	record := runRecordOf(t, reopened, second.Run.ID)
	if record.Decision != (RunDecision{Epoch: 2, Sequence: stored.Sequence, Hash: stored.Hash}) {
		t.Fatalf("the run after the restore names %+v, want epoch 2, sequence %d and %x", record.Decision, stored.Sequence, stored.Hash)
	}
	entries := decisionsOf(t, reopened, 0)
	if len(entries) != 2 || !strings.Contains(string(entries[0].Entry), `"epoch":1}`) ||
		!strings.Contains(string(entries[1].Entry), `"epoch":2}`) {
		t.Fatalf("the entries around the restore are %+v", entries)
	}
}

// AdmitRun refuses an opening that does not name the admitted run before it
// opens a transaction, leaving both the record and the run as they were.
func TestAdmitRunRefusesABadOpeningBeforeATransaction(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir).(*sqliteStore)
	baseAdmit := admitted("run-0000000000000001")
	baseOpening := runOpening(baseAdmit)
	with := func(change func(*Decision, *RunOpening)) (Decision, RunOpening) {
		admit := baseAdmit
		run := baseAdmit.Run
		admit.Run = run
		opening := baseOpening
		change(&admit, &opening)
		return admit, opening
	}
	rows := []struct {
		name   string
		change func(*Decision, *RunOpening)
		want   string
	}{
		{"an outcome that is not an admit", func(d *Decision, _ *RunOpening) { d.Outcome = DecisionRefuse }, "outcome is"},
		{"an admit with no run", func(d *Decision, _ *RunOpening) { d.Run = nil }, "names no run"},
		{"an opening for another run", func(_ *Decision, o *RunOpening) { o.RunID = "run-0000000000000009" }, "is not the run"},
		{"an opening for another submitter", func(_ *Decision, o *RunOpening) { o.Submitter = "spiffe://example.org/agent/other" }, "is not the caller"},
		{"an empty RunID", func(_ *Decision, o *RunOpening) { o.RunID = "" }, "RunID is empty"},
		{"an empty Submitter", func(_ *Decision, o *RunOpening) { o.Submitter = "" }, "Submitter is empty"},
		{"an empty Runtime", func(_ *Decision, o *RunOpening) { o.Runtime = "" }, "Runtime is empty"},
		{"an empty Reference", func(_ *Decision, o *RunOpening) { o.Reference = "" }, "Reference is empty"},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			admit, opening := with(row.change)
			stored, room, err := store.AdmitRun(ctx, admit, opening)
			t.Logf("%s: %v", row.name, err)
			if err == nil || !strings.Contains(err.Error(), row.want) {
				t.Fatalf("%s: %v, want a refusal naming %q", row.name, err, row.want)
			}
			if errors.Is(err, ErrCommitUnknown) || !zeroStored(stored) || room != (DecisionRoom{}) {
				t.Fatalf("%s stored %+v, room %+v: %v", row.name, stored, room, err)
			}
		})
	}
	if held, err := store.DecisionRange(ctx); err != nil || held != (DecisionRange{}) {
		t.Fatalf("refused openings left the record %+v (%v)", held, err)
	}
	requireRunAbsent(t, store, baseOpening.RunID)
	requireTakesEntries(t, store)
	stored, room := admitRunTo(t, store, baseAdmit, baseOpening)
	if stored.Sequence != 1 || room != (DecisionRoom{Record: MaxDecisions - 1, Caller: MaxDecisionsPerCaller - 1}) {
		t.Fatalf("the admit after the refusals: %+v, room %+v", stored, room)
	}
}

// The records' limits hold for AdmitRun as for AppendDecision, a run that has
// a record leaves the entry and the room alone, and an entry that is too long
// is refused without stopping the record.
func TestAdmitRunLimitsAndRecordedRuns(t *testing.T) {
	ctx := context.Background()
	t.Run("a runtime and a reference of one character", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		store := openAt(t, dir)
		admit := admitted("run-0000000000000001")
		opening := runOpening(admit)
		opening.Runtime, opening.Reference = "n", "r"
		admitRunTo(t, store, admit, opening)
		if record := runRecordOf(t, store, admit.Run.ID); record.RunOpening != opening {
			t.Fatalf("the record of the run begins with %+v, want %+v", record.RunOpening, opening)
		}
	})
	for _, handoff := range []RunHandoff{HandoffNotConfirmed, HandoffConfirmed, HandoffNeverTaken} {
		t.Run("a run that has a record, "+string(handoff), func(t *testing.T) {
			dir := newFolder(t)
			initAt(t, dir, 0)
			store := openAt(t, dir).(*sqliteStore)
			first := admitted("run-0000000000000001")
			stored, _ := admitRunTo(t, store, first, runOpening(first))
			if handoff != HandoffNotConfirmed {
				if err := store.SetHandoff(ctx, first.Run.ID, handoff); err != nil {
					t.Fatal(err)
				}
			}
			recorded := runRecordOf(t, store, first.Run.ID)
			for _, caller := range []string{first.Caller, "spiffe://example.org/agent/another"} {
				admit := first
				admit.Caller = caller
				again, room, err := store.AdmitRun(ctx, admit, runOpening(admit))
				t.Logf("an admit of a recorded run: %v", err)
				if !errors.Is(err, ErrRunRecorded) || errors.Is(err, ErrNoRunRecord) || !zeroStored(again) || room != (DecisionRoom{}) {
					t.Fatalf("an admit of a recorded run: %+v, %+v, %v, want ErrRunRecorded", again, room, err)
				}
				if held, err := store.DecisionRange(ctx); err != nil || held != (DecisionRange{First: 1, Last: 1}) {
					t.Fatalf("a recorded run left the record %+v (%v)", held, err)
				}
				requireSameRunRecord(t, runRecordOf(t, store, first.Run.ID), recorded)
				requireRunsAsStored(t, store)
			}
			requireTakesEntries(t, store)
			second := admitted("run-0000000000000002")
			next, nextRoom := admitRunTo(t, store, second, runOpening(second))
			if want := (DecisionRoom{Record: MaxDecisions - 2, Caller: MaxDecisionsPerCaller - 2}); next.Sequence != 2 || nextRoom != want {
				t.Fatalf("the next admit: %+v, room %+v, want sequence 2 and room %+v (first was %d)", next, nextRoom, want, stored.Sequence)
			}
		})
	}
	t.Run("a full record", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		store := openAt(t, dir).(*sqliteStore)
		store.maxDecisions = 3
		var entries []StoredDecision
		for i := range 3 {
			entries = append(entries, appendTo(t, store, of("spiffe://example.org/agent/filler", refused(fmt.Sprintf("code_%d", i)))))
		}
		admit := admitted("run-0000000000000001")
		stored, room, err := store.AdmitRun(ctx, admit, runOpening(admit))
		t.Logf("an admit for a full record: %v", err)
		if !errors.Is(err, ErrRecordFull) || errors.Is(err, ErrCommitUnknown) || !zeroStored(stored) || room != (DecisionRoom{}) {
			t.Fatalf("an admit for a full record: %+v, %+v, %v", stored, room, err)
		}
		if held, err := store.DecisionRange(ctx); err != nil || held != (DecisionRange{First: 1, Last: 3}) {
			t.Fatalf("a full record holds %+v (%v)", held, err)
		}
		requireRunAbsent(t, store, admit.Run.ID)
		if _, err := store.TrimDecisions(ctx, 1, entries[0].Hash); err != nil {
			t.Fatal(err)
		}
		next, nextRoom := admitRunTo(t, store, admit, runOpening(admit))
		if next.Sequence != 4 || nextRoom != (DecisionRoom{Record: 0, Caller: MaxDecisionsPerCaller - 1}) {
			t.Fatalf("the admit after a trim: %+v, room %+v", next, nextRoom)
		}
		other := admitted("run-0000000000000002")
		if _, _, err := store.AdmitRun(ctx, other, runOpening(other)); !errors.Is(err, ErrRecordFull) {
			t.Fatalf("another admit for a full record: %v", err)
		}
	})
	t.Run("a caller without room", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		store := openAt(t, dir).(*sqliteStore)
		store.maxDecisions = 10
		store.maxDecisionsPerCaller = 2
		const a, b = "spiffe://example.org/agent/a", "spiffe://example.org/agent/b"
		firstA := of(a, admitted("run-0000000000000001"))
		secondA := of(a, admitted("run-0000000000000002"))
		thirdA := of(a, admitted("run-0000000000000003"))
		firstB := of(b, admitted("run-0000000000000004"))
		first, room := admitRunTo(t, store, firstA, runOpening(firstA))
		if first.Sequence != 1 || room != (DecisionRoom{Record: 9, Caller: 1}) {
			t.Fatalf("the first admit of a: %+v, room %+v", first, room)
		}
		second, room := admitRunTo(t, store, secondA, runOpening(secondA))
		if second.Sequence != 2 || room != (DecisionRoom{Record: 8, Caller: 0}) {
			t.Fatalf("the second admit of a: %+v, room %+v", second, room)
		}
		stored, refusedRoom, err := store.AdmitRun(ctx, thirdA, runOpening(thirdA))
		t.Logf("an admit for a caller without room: %v", err)
		if !errors.Is(err, ErrCallerRoomUsed) || errors.Is(err, ErrCommitUnknown) ||
			!zeroStored(stored) || refusedRoom != (DecisionRoom{}) {
			t.Fatalf("an admit for a caller without room: %+v, %+v, %v", stored, refusedRoom, err)
		}
		requireRunAbsent(t, store, thirdA.Run.ID)
		requireTakesEntries(t, store)
		other, room := admitRunTo(t, store, firstB, runOpening(firstB))
		if other.Sequence != 3 || room != (DecisionRoom{Record: 7, Caller: 1}) {
			t.Fatalf("an admit of b: %+v, room %+v", other, room)
		}
		if _, err := store.TrimDecisions(ctx, 1, first.Hash); err != nil {
			t.Fatal(err)
		}
		next, room := admitRunTo(t, store, thirdA, runOpening(thirdA))
		if next.Sequence != 4 || room != (DecisionRoom{Record: 7, Caller: 0}) {
			t.Fatalf("an admit of a after a trim: %+v, room %+v", next, room)
		}
	})
	t.Run("an entry that is too long", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		store := openAt(t, dir).(*sqliteStore)
		admit := admitted("run-0000000000000001")
		admit.Caller = strings.Repeat("x", MaxDecisionBytes)
		opening := runOpening(admit)
		stored, room, err := store.AdmitRun(ctx, admit, opening)
		t.Logf("an admit with an entry that is too long: %v", err)
		if !errors.Is(err, ErrDecisionTooLong) || errors.Is(err, ErrCommitUnknown) ||
			!zeroStored(stored) || room != (DecisionRoom{}) {
			t.Fatalf("an admit with an entry that is too long: %+v, %+v, %v", stored, room, err)
		}
		requireRunAbsent(t, store, opening.RunID)
		if held, err := store.DecisionRange(ctx); err != nil || held != (DecisionRange{}) {
			t.Fatalf("the too-long admit left the record %+v (%v)", held, err)
		}
		requireTakesEntries(t, store)
		normal := admitted("run-0000000000000002")
		next, nextRoom := admitRunTo(t, store, normal, runOpening(normal))
		if next.Sequence != 1 || nextRoom != (DecisionRoom{Record: MaxDecisions - 1, Caller: MaxDecisionsPerCaller - 1}) {
			t.Fatalf("the admit after a too-long one: %+v, room %+v", next, nextRoom)
		}
	})
}

// When the entry or the row cannot be written, or the commit's outcome is
// unknown, neither is stored when the database is opened again.
func TestAdmitRunStoresBothOrNeither(t *testing.T) {
	ctx := context.Background()
	t.Run("the entry cannot be written", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		store := openAt(t, dir).(*sqliteStore)
		if _, err := store.conn.ExecContext(ctx,
			`CREATE TEMP TRIGGER refused BEFORE INSERT ON main.es_decision BEGIN SELECT RAISE(ABORT, 'refused'); END`); err != nil {
			t.Fatal(err)
		}
		admit := admitted("run-0000000000000001")
		stored, room, err := store.AdmitRun(ctx, admit, runOpening(admit))
		t.Logf("an admit whose entry cannot be written: %v", err)
		if err == nil || errors.Is(err, ErrCommitUnknown) || !zeroStored(stored) || room != (DecisionRoom{}) {
			t.Fatalf("an admit whose entry cannot be written: %+v, %+v, %v", stored, room, err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		reopened := openAt(t, dir)
		requireRunAbsent(t, reopened, admit.Run.ID)
		if held, err := reopened.DecisionRange(ctx); err != nil || held != (DecisionRange{}) {
			t.Fatalf("a refused entry left the record %+v (%v)", held, err)
		}
		requireTakesEntries(t, reopened)
	})
	t.Run("the row cannot be written", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		store := openAt(t, dir).(*sqliteStore)
		if _, err := store.conn.ExecContext(ctx,
			`CREATE TEMP TRIGGER refused BEFORE INSERT ON main.es_run BEGIN SELECT RAISE(ABORT, 'refused'); END`); err != nil {
			t.Fatal(err)
		}
		admit := admitted("run-0000000000000001")
		stored, room, err := store.AdmitRun(ctx, admit, runOpening(admit))
		t.Logf("an admit whose row cannot be written: %v", err)
		if err == nil || errors.Is(err, ErrCommitUnknown) || !zeroStored(stored) || room != (DecisionRoom{}) {
			t.Fatalf("an admit whose row cannot be written: %+v, %+v, %v", stored, room, err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		reopened := openAt(t, dir)
		requireRunAbsent(t, reopened, admit.Run.ID)
		if held, err := reopened.DecisionRange(ctx); err != nil || held != (DecisionRange{}) {
			t.Fatalf("a refused row left the record %+v (%v)", held, err)
		}
		requireTakesEntries(t, reopened)
	})
	t.Run("the commit has an unknown outcome", func(t *testing.T) {
		store, fail := failingStore(t)
		admit := admitted("run-0000000000000001")
		fail.commit = errors.New("the sync failed")
		stored, room, err := store.AdmitRun(ctx, admit, runOpening(admit))
		t.Logf("an admit whose commit has an unknown outcome: %v", err)
		if !errors.Is(err, ErrCommitUnknown) || !zeroStored(stored) || room != (DecisionRoom{}) {
			t.Fatalf("an admit whose commit has an unknown outcome: %+v, %+v, %v", stored, room, err)
		}
		fail.commit = nil
		later := admitted("run-0000000000000002")
		if _, _, err := store.AdmitRun(ctx, later, runOpening(later)); !errors.Is(err, ErrCommitUnknown) {
			t.Fatalf("an admit after an unknown commit: %v", err)
		}
		if err := store.CheckDecisionRecord(ctx); !errors.Is(err, ErrCommitUnknown) {
			t.Fatalf("a check after an unknown commit: %v", err)
		}
		dir := store.dir
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		reopened := openAt(t, dir)
		requireRunAbsent(t, reopened, admit.Run.ID)
		requireRunAbsent(t, reopened, later.Run.ID)
		if held, err := reopened.DecisionRange(ctx); err != nil || held != (DecisionRange{}) {
			t.Fatalf("an unknown commit left the record %+v (%v)", held, err)
		}
		requireTakesEntries(t, reopened)
	})
	t.Run("the run table cannot be read", func(t *testing.T) {
		store, fail := failingStore(t)
		admit := admitted("run-0000000000000001")
		fail.query, fail.queryErr = runExistsSQL, errors.New("the run query failed")
		stored, room, err := store.AdmitRun(ctx, admit, runOpening(admit))
		t.Logf("an admit whose run query fails: %v", err)
		if err == nil || errors.Is(err, ErrCommitUnknown) || !zeroStored(stored) || room != (DecisionRoom{}) {
			t.Fatalf("an admit whose run query fails: %+v, %+v, %v", stored, room, err)
		}
		dir := store.dir
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		reopened := openAt(t, dir)
		requireRunAbsent(t, reopened, admit.Run.ID)
		if held, err := reopened.DecisionRange(ctx); err != nil || held != (DecisionRange{}) {
			t.Fatalf("a failed run query left the record %+v (%v)", held, err)
		}
	})
}

// SetHandoff stores the first of the two recorded outcomes and refuses the
// other, for each old and new word.
func TestSetHandoffFollowsItsNinePairs(t *testing.T) {
	ctx := context.Background()
	oldWords := []RunHandoff{HandoffNotConfirmed, HandoffConfirmed, HandoffNeverTaken}
	newWords := []RunHandoff{HandoffNotConfirmed, HandoffConfirmed, HandoffNeverTaken}
	for _, oldWord := range oldWords {
		for _, newWord := range newWords {
			t.Run(string(oldWord)+" to "+string(newWord), func(t *testing.T) {
				dir := newFolder(t)
				initAt(t, dir, 0)
				store := openAt(t, dir).(*sqliteStore)
				t0 := time.Date(2026, 12, 24, 10, 4, 5, 0, time.UTC)
				store.now = func() time.Time { return t0 }
				admit := admitted("run-0000000000000001")
				admitRunTo(t, store, admit, runOpening(admit))
				if oldWord != HandoffNotConfirmed {
					if err := store.SetHandoff(ctx, admit.Run.ID, oldWord); err != nil {
						t.Fatal(err)
					}
				}
				t1 := t0.Add(time.Hour)
				store.now = func() time.Time { return t1 }
				err := store.SetHandoff(ctx, admit.Run.ID, newWord)
				if err != nil {
					t.Logf("%s to %s: %v", oldWord, newWord, err)
				}
				record := runRecordOf(t, store, admit.Run.ID)
				oldTime := t0
				if oldWord == HandoffNotConfirmed {
					oldTime = time.Time{}
				}
				switch {
				case newWord == HandoffNotConfirmed:
					if err == nil || !strings.Contains(err.Error(), "confirmed or never taken") ||
						errors.Is(err, ErrHandoffKnown) || errors.Is(err, ErrCommitUnknown) {
						t.Fatalf("%s to %s: %v, want the word refused", oldWord, newWord, err)
					}
					if record.Handoff != oldWord || !record.HandoffAt.Equal(oldTime) {
						t.Fatalf("%s to %s left %+v", oldWord, newWord, record)
					}
				case oldWord == HandoffNotConfirmed:
					want := RunRecord{
						RunOpening: record.RunOpening,
						Decision:   record.Decision,
						OpenedAt:   record.OpenedAt,
						Handoff:    newWord,
						HandoffAt:  t1,
					}
					if err != nil {
						t.Fatalf("%s to %s: %v", oldWord, newWord, err)
					}
					requireSameRunRecord(t, record, want)
				case newWord == oldWord:
					want := RunRecord{
						RunOpening: record.RunOpening,
						Decision:   record.Decision,
						OpenedAt:   record.OpenedAt,
						Handoff:    oldWord,
						HandoffAt:  oldTime,
					}
					if err != nil {
						t.Fatalf("%s to %s: %v", oldWord, newWord, err)
					}
					requireSameRunRecord(t, record, want)
				default:
					if !errors.Is(err, ErrHandoffKnown) || record.Handoff != oldWord || !record.HandoffAt.Equal(oldTime) {
						t.Fatalf("%s to %s: %+v, %v, want ErrHandoffKnown and the old record", oldWord, newWord, record, err)
					}
					requireTakesEntries(t, store)
				}
			})
		}
	}
}

// SetHandoff refuses a word it does not store before a transaction, refuses a
// run without a record, leaves the record going after a refused write, and
// stops the record of decisions after a commit whose outcome is unknown.
func TestSetHandoffRefusalsWritesAndUnknownCommit(t *testing.T) {
	ctx := context.Background()
	t.Run("a word it does not store is refused before a transaction", func(t *testing.T) {
		store, fail := failingStore(t)
		admit := admitted("run-0000000000000001")
		admitRunTo(t, store, admit, runOpening(admit))
		fail.begin = errors.New("a transaction began")
		for _, word := range []RunHandoff{HandoffNotConfirmed, RunHandoff("maybe")} {
			err := store.SetHandoff(ctx, admit.Run.ID, word)
			t.Logf("SetHandoff with %q: %v", word, err)
			want := "a run's handoff is only stored as confirmed or never taken, not " + strconv.Quote(string(word))
			if err == nil || err.Error() != want {
				t.Fatalf("SetHandoff with %q: %v, want %s", word, err, want)
			}
		}
	})
	t.Run("a run without a record", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		store := openAt(t, dir)
		for _, word := range []RunHandoff{HandoffConfirmed, HandoffNeverTaken} {
			err := store.SetHandoff(ctx, "run-0000000000000009", word)
			t.Logf("SetHandoff of a missing run with %s: %v", word, err)
			if !errors.Is(err, ErrNoRunRecord) || errors.Is(err, ErrRunRecorded) || errors.Is(err, ErrCommitUnknown) {
				t.Fatalf("SetHandoff of a missing run with %s: %v", word, err)
			}
		}
		if err := store.SetHandoff(ctx, "", HandoffConfirmed); !errors.Is(err, ErrNoRunRecord) {
			t.Fatalf("SetHandoff of an empty run ID: %v", err)
		}
		requireTakesEntries(t, store)
		appendTo(t, store, refused("after_a_missing_run"))
	})
	for _, test := range []struct {
		name   string
		charge func(*failures)
	}{
		{"a refused update", func(f *failures) {
			f.statement, f.statementErr = setHandoffSQL, codeError(sqliteFull)
		}},
		{"a refused commit", func(f *failures) {
			f.commit = codeError(sqliteFull)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, fail := failingStore(t)
			admit := admitted("run-0000000000000001")
			stored, _ := admitRunTo(t, store, admit, runOpening(admit))
			test.charge(fail)
			err := store.SetHandoff(ctx, admit.Run.ID, HandoffConfirmed)
			t.Logf("SetHandoff whose write was refused: %v", err)
			if !errors.Is(err, errWriteRefused) || !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrCommitUnknown) {
				t.Fatalf("SetHandoff whose write was refused: %v", err)
			}
			if record := runRecordOf(t, store, admit.Run.ID); record.Handoff != HandoffNotConfirmed || !record.HandoffAt.IsZero() {
				t.Fatalf("a refused write left %+v", record)
			}
			fail.commit = nil
			fail.statement, fail.statementErr = setHandoffSQL, errors.New("the update failed for another reason")
			secondErr := store.SetHandoff(ctx, admit.Run.ID, HandoffConfirmed)
			t.Logf("SetHandoff after a refused write with another error: %v", secondErr)
			if secondErr == nil || !errors.Is(secondErr, ErrUnavailable) || errors.Is(secondErr, ErrCommitUnknown) {
				t.Fatalf("SetHandoff after a refused write with another error: %v", secondErr)
			}
			requireTakesEntries(t, store)
			fail.statement, fail.statementErr = "", nil
			fail.commit = nil
			next := appendTo(t, store, refused("after_a_refused_write"))
			if next.Sequence != stored.Sequence+1 {
				t.Fatalf("the entry after a refused write is %d, want %d", next.Sequence, stored.Sequence+1)
			}
			requireTakesEntries(t, store)
			if err := store.SetHandoff(ctx, admit.Run.ID, HandoffConfirmed); err != nil {
				t.Fatalf("SetHandoff after a refused write: %v", err)
			}
			if record := runRecordOf(t, store, admit.Run.ID); record.Handoff != HandoffConfirmed || record.HandoffAt.IsZero() {
				t.Fatalf("the handoff after a refused write is %+v", record)
			}
		})
	}
	t.Run("a commit whose outcome is unknown", func(t *testing.T) {
		store, fail := failingStore(t)
		admit := admitted("run-0000000000000001")
		admitRunTo(t, store, admit, runOpening(admit))
		fail.commit = codeError(sqliteFull)
		err := store.SetHandoff(ctx, admit.Run.ID, HandoffConfirmed)
		t.Logf("SetHandoff whose commit was refused before an unknown one: %v", err)
		if !errors.Is(err, errWriteRefused) || !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrCommitUnknown) {
			t.Fatalf("SetHandoff whose commit was refused before an unknown one: %v", err)
		}
		fail.commit = errors.New("the sync failed")
		err = store.SetHandoff(ctx, admit.Run.ID, HandoffConfirmed)
		t.Logf("SetHandoff whose commit has an unknown outcome: %v", err)
		if !errors.Is(err, ErrCommitUnknown) {
			t.Fatalf("SetHandoff whose commit has an unknown outcome: %v", err)
		}
		fail.commit = nil
		if record := runRecordOf(t, store, admit.Run.ID); record.Handoff != HandoffNotConfirmed || !record.HandoffAt.IsZero() {
			t.Fatalf("an unknown commit left %+v", record)
		}
		later := admitted("run-0000000000000002")
		_, _, admitErr := store.AdmitRun(ctx, later, runOpening(later))
		t.Logf("an admit after SetHandoff's unknown commit: %v", admitErr)
		if !errors.Is(admitErr, ErrCommitUnknown) {
			t.Fatalf("an admit after SetHandoff's unknown commit: %v", admitErr)
		}
		_, _, appendErr := store.AppendDecision(ctx, refused("after_unknown"))
		t.Logf("an append after SetHandoff's unknown commit: %v", appendErr)
		if !errors.Is(appendErr, ErrCommitUnknown) {
			t.Fatalf("an append after SetHandoff's unknown commit: %v", appendErr)
		}
		checkErr := store.CheckDecisionRecord(ctx)
		t.Logf("a check after SetHandoff's unknown commit: %v", checkErr)
		if !errors.Is(checkErr, ErrCommitUnknown) {
			t.Fatalf("a check after SetHandoff's unknown commit: %v", checkErr)
		}
		secondErr := store.SetHandoff(ctx, admit.Run.ID, HandoffConfirmed)
		t.Logf("a second SetHandoff after an unknown commit: %v", secondErr)
		if !errors.Is(secondErr, ErrCommitUnknown) {
			t.Fatalf("a second SetHandoff after an unknown commit: %v", secondErr)
		}
		dir := store.dir
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		reopened := openAt(t, dir)
		if err := reopened.SetHandoff(ctx, admit.Run.ID, HandoffConfirmed); err != nil {
			t.Fatalf("SetHandoff after reopening: %v", err)
		}
		if record := runRecordOf(t, reopened, admit.Run.ID); record.Handoff != HandoffConfirmed || record.HandoffAt.IsZero() {
			t.Fatalf("the handoff after reopening is %+v", record)
		}
		if next := appendTo(t, reopened, refused("after_reopen")); next.Sequence != 2 {
			t.Fatalf("the entry after reopening is %d, want 2", next.Sequence)
		}
	})
	t.Run("the run table cannot be read", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		store := openAt(t, dir).(*sqliteStore)
		admit := admitted("run-0000000000000001")
		admitRunTo(t, store, admit, runOpening(admit))
		if _, err := store.conn.ExecContext(ctx, `ALTER TABLE es_run RENAME TO gone`); err != nil {
			t.Fatal(err)
		}
		err := store.SetHandoff(ctx, admit.Run.ID, HandoffConfirmed)
		t.Logf("SetHandoff without the run table: %v", err)
		if !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), "no such table") {
			t.Fatalf("SetHandoff without the run table: %v, want ErrCorrupt naming the missing table", err)
		}
	})
	for _, test := range []struct {
		name      string
		overrides map[string]string
		want      string
	}{
		{"a handoff that is not a word", map[string]string{"handoff": "123"}, "not a word"},
		{"a handoff word outside the three", map[string]string{"handoff": "'maybe'"}, `has the handoff "maybe"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := newFolder(t)
			initAt(t, dir, 0)
			store := openAt(t, dir).(*sqliteStore)
			admit := admitted("run-0000000000000001")
			admitRunTo(t, store, admit, runOpening(admit))
			if _, err := store.conn.ExecContext(ctx, runViewSQL(test.overrides)); err != nil {
				t.Fatal(err)
			}
			err := store.SetHandoff(ctx, admit.Run.ID, HandoffConfirmed)
			t.Logf("%s: %v", test.name, err)
			if !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("%s: %v, want ErrCorrupt with %q", test.name, err, test.want)
			}
		})
	}
	t.Run("the row changed under its write", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		store := openAt(t, dir).(*sqliteStore)
		admit := admitted("run-0000000000000001")
		admitRunTo(t, store, admit, runOpening(admit))
		if _, err := store.conn.ExecContext(ctx,
			`CREATE TEMP TRIGGER skip BEFORE UPDATE ON main.es_run BEGIN SELECT RAISE(IGNORE); END`); err != nil {
			t.Fatal(err)
		}
		err := store.SetHandoff(ctx, admit.Run.ID, HandoffConfirmed)
		t.Logf("SetHandoff whose row changed under its write: %v", err)
		if !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), "changed under its write") {
			t.Fatalf("SetHandoff whose row changed under its write: %v, want ErrCorrupt", err)
		}
	})
	t.Run("a failed row count", func(t *testing.T) {
		store, fail := failingStore(t)
		admit := admitted("run-0000000000000001")
		admitRunTo(t, store, admit, runOpening(admit))
		fail.rowsAffectedErr = errors.New("the row count failed")
		err := store.SetHandoff(ctx, admit.Run.ID, HandoffConfirmed)
		t.Logf("SetHandoff whose row count failed: %v", err)
		if err == nil || !strings.Contains(err.Error(), "the row count failed") || errors.Is(err, ErrCommitUnknown) {
			t.Fatalf("SetHandoff whose row count failed: %v", err)
		}
		if record := runRecordOf(t, store, admit.Run.ID); record.Handoff != HandoffNotConfirmed || !record.HandoffAt.IsZero() {
			t.Fatalf("a failed row count left %+v", record)
		}
	})
}

// runViewSQL replaces the run table with a view that returns one value for
// each column, with the expressions in overrides in place of the stored ones.
func runViewSQL(overrides map[string]string) string {
	columns := []string{"run_id", "submitter", "runtime", "reference", "decision_epoch",
		"decision_sequence", "decision_hash", "opened_at", "handoff", "handoff_at"}
	selects := make([]string, 0, len(columns))
	for _, column := range columns {
		expr := column
		if other, ok := overrides[column]; ok {
			expr = other
		}
		selects = append(selects, expr+" AS "+column)
	}
	return "ALTER TABLE es_run RENAME TO kept; CREATE VIEW es_run AS SELECT " + strings.Join(selects, ", ") + " FROM kept"
}

// A value that the schema should have made impossible is damage, and ES reads
// no run records beside it. A run without a record answers ErrNoRunRecord.
func TestRunRecordsWithValuesTheSchemaShouldForbidAreNotRead(t *testing.T) {
	ctx := context.Background()
	storedID := "run-0000000000000001"
	longID := strings.Repeat("r", 129)
	t.Run("a run without a record", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		store := openAt(t, dir)
		record, err := store.Run(ctx, storedID)
		t.Logf("Run of a missing run: %v", err)
		if !errors.Is(err, ErrNoRunRecord) || record != (RunRecord{}) {
			t.Fatalf("Run of a missing run: %+v, %v, want ErrNoRunRecord", record, err)
		}
	})
	t.Run("control: a row read through a view", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		store := openAt(t, dir).(*sqliteStore)
		at := time.Date(2026, 12, 24, 10, 4, 5, 0, time.UTC)
		store.now = func() time.Time { return at }
		admit := admitted(storedID)
		opening := runOpening(admit)
		stored, _ := admitRunTo(t, store, admit, opening)
		want := RunRecord{
			RunOpening: opening,
			Decision:   RunDecision{Epoch: 1, Sequence: stored.Sequence, Hash: stored.Hash},
			OpenedAt:   at,
			Handoff:    HandoffNotConfirmed,
		}
		requireSameRunRecord(t, runRecordOf(t, store, storedID), want)
		if _, err := store.conn.ExecContext(ctx, runViewSQL(nil)); err != nil {
			t.Fatal(err)
		}
		requireSameRunRecord(t, runRecordOf(t, store, storedID), want)
	})
	rows := []struct {
		name      string
		overrides map[string]string
	}{
		{"an empty run ID", map[string]string{"run_id": "''"}},
		{"a run ID over 128 characters", map[string]string{"run_id": "'" + longID + "'"}},
		{"an empty submitter", map[string]string{"submitter": "''"}},
		{"an empty runtime", map[string]string{"runtime": "''"}},
		{"an empty reference", map[string]string{"reference": "''"}},
		{"a decision epoch of 0", map[string]string{"decision_epoch": "0"}},
		{"a decision sequence of 0", map[string]string{"decision_sequence": "0"}},
		{"a decision hash of 31 bytes", map[string]string{"decision_hash": "zeroblob(31)"}},
		{"a decision hash of 33 bytes", map[string]string{"decision_hash": "zeroblob(33)"}},
		{"a decision hash that is text", map[string]string{"decision_hash": "'" + strings.Repeat("a", 64) + "'"}},
		{"a submitter that is not a word", map[string]string{"submitter": "123"}},
		{"a runtime that is not a word", map[string]string{"runtime": "123"}},
		{"a reference that is not a word", map[string]string{"reference": "123"}},
		{"a decision epoch that is not a number", map[string]string{"decision_epoch": "'x'"}},
		{"a decision sequence that is not a number", map[string]string{"decision_sequence": "'x'"}},
		{"an opened time that is text", map[string]string{"opened_at": "'x'"}},
		{"an opened time that is NULL", map[string]string{"opened_at": "NULL"}},
		{"a handoff that is NULL", map[string]string{"handoff": "NULL"}},
		{"a handoff word outside the three", map[string]string{"handoff": "'maybe'"}},
		{"a confirmed handoff with no time", map[string]string{"handoff": "'confirmed'", "handoff_at": "NULL"}},
		{"a not-confirmed handoff with a time", map[string]string{"handoff": "'not_confirmed'", "handoff_at": "123"}},
		{"a handoff time that is text", map[string]string{"handoff": "'confirmed'", "handoff_at": "'x'"}},
	}
	wantDetails := map[string]string{
		"an empty run ID":                          "run ID that breaks its rules",
		"a run ID over 128 characters":             "run ID that breaks its rules",
		"an empty submitter":                       "empty submitter",
		"an empty runtime":                         "empty runtime",
		"an empty reference":                       "empty reference",
		"a decision epoch of 0":                    "decision epoch below 1",
		"a decision sequence of 0":                 "decision sequence below 1",
		"a decision hash of 31 bytes":              "decision hash that is not 32 bytes",
		"a decision hash of 33 bytes":              "decision hash that is not 32 bytes",
		"a decision hash that is text":             "decision hash that is not bytes",
		"a submitter that is not a word":           "submitter that is not a word",
		"a runtime that is not a word":             "runtime that is not a word",
		"a reference that is not a word":           "reference that is not a word",
		"a decision epoch that is not a number":    "decision epoch that is not a number",
		"a decision sequence that is not a number": "decision sequence that is not a number",
		"an opened time that is text":              "opened time that is not an integer number of milliseconds",
		"an opened time that is NULL":              "opened time that is not an integer number of milliseconds",
		"a handoff that is NULL":                   "handoff that is not a word",
		"a handoff word outside the three":         "handoff word that is not one of the three",
		"a confirmed handoff with no time":         "names no handoff time",
		"a not-confirmed handoff with a time":      "is not confirmed and names a handoff time",
		"a handoff time that is text":              "names no handoff time",
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			dir := newFolder(t)
			initAt(t, dir, 0)
			store := openAt(t, dir).(*sqliteStore)
			admit := admitted(storedID)
			admitRunTo(t, store, admit, runOpening(admit))
			if _, err := store.conn.ExecContext(ctx, runViewSQL(row.overrides)); err != nil {
				t.Fatal(err)
			}
			runs, err := loadRunRecords(ctx, store.conn)
			t.Logf("%s: %+v, %v", row.name, runs, err)
			if !errors.Is(err, ErrCorrupt) || runs != nil {
				t.Fatalf("%s: %+v, %v, want ErrCorrupt and no records", row.name, runs, err)
			}
			if want, ok := wantDetails[row.name]; ok && !strings.Contains(err.Error(), want) {
				t.Fatalf("%s: %v, want the refusal to name %q", row.name, err, want)
			}
		})
	}
	t.Run("a run ID that is not a word", func(t *testing.T) {
		hash := make([]byte, 32)
		record, err := decodeRunRecord(123, rawSubmitter, rawRuntime, rawReference,
			int64(1), int64(1), hash, int64(1), string(HandoffNotConfirmed), nil)
		t.Logf("a run ID that is not a word: %+v, %v", record, err)
		if !errors.Is(err, ErrCorrupt) || record != (RunRecord{}) || !strings.Contains(err.Error(), "not a word") {
			t.Fatalf("a run ID that is not a word: %+v, %v, want ErrCorrupt naming the run ID", record, err)
		}
	})
	t.Run("the run table cannot be read", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		store := openAt(t, dir).(*sqliteStore)
		admit := admitted(storedID)
		admitRunTo(t, store, admit, runOpening(admit))
		if _, err := store.conn.ExecContext(ctx, `ALTER TABLE es_run RENAME TO gone`); err != nil {
			t.Fatal(err)
		}
		runs, err := loadRunRecords(ctx, store.conn)
		t.Logf("the run records without their table: %v", err)
		if !errors.Is(err, ErrCorrupt) || runs != nil || !strings.Contains(err.Error(), "no such table") {
			t.Fatalf("the run records without their table: %+v, %v, want ErrCorrupt naming the missing table", runs, err)
		}
	})
	t.Run("two records of one run", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		store := openAt(t, dir).(*sqliteStore)
		admit := admitted(storedID)
		admitRunTo(t, store, admit, runOpening(admit))
		for _, statement := range []string{
			`ALTER TABLE es_run RENAME TO stored`,
			`CREATE TEMP VIEW es_run AS SELECT * FROM stored UNION ALL SELECT * FROM stored`,
		} {
			if _, err := store.conn.ExecContext(ctx, statement); err != nil {
				t.Fatal(err)
			}
		}
		runs, err := loadRunRecords(ctx, store.conn)
		t.Logf("two records of one run: %v", err)
		if !errors.Is(err, ErrCorrupt) || runs != nil || !strings.Contains(err.Error(), "two records") {
			t.Fatalf("two records of one run: %+v, %v, want ErrCorrupt naming both", runs, err)
		}
	})
}

// ES opens no database whose run records it cannot read: without them it would
// not know who may ask about a run.
func TestADatabaseWhoseRunRecordsCannotBeReadIsNotOpened(t *testing.T) {
	ctx := context.Background()
	store, fail := failingStore(t)
	fail.query, fail.queryErr = loadRunsSQL, errors.New("the run records cannot be read")
	if err := store.verify(ctx, schemaVersion, schema); err == nil || !strings.Contains(err.Error(), "the run records cannot be read") {
		t.Fatalf("opening without the run records: %v, want the error of the read", err)
	}
	fail.queryErr = nil
	for _, runID := range []string{"run-0000000000000001", "run-0000000000000002"} {
		admitRunTo(t, store, admitted(runID), runOpening(admitted(runID)))
	}
	fail.rowsErr = errors.New("the disk failed after the first run record")
	if err := store.verify(ctx, schemaVersion, schema); err == nil || !strings.Contains(err.Error(), "the disk failed after the first run record") {
		t.Fatalf("opening with a part of the run records: %v, want the error of the read", err)
	}
	fail.rowsErr = nil
	if err := store.verify(ctx, schemaVersion, schema); err != nil {
		t.Fatalf("control: opening with the run records: %v", err)
	}
	requireRunsAsStored(t, store)

	dir := newFolder(t)
	initAt(t, dir, 0)
	if err := rawExec(t, dir, rawRunInsertFrom(rawRunID, 1, 1, "not_confirmed", "NULL")); err != nil {
		t.Fatal(err)
	}
	if err := openAt(t, dir).Close(); err != nil {
		t.Fatal(err)
	}
	// SQLite counts the characters of a text only up to its first zero byte, so
	// the table takes this run ID of 129 characters, and ES does not.
	longID := "CAST(x'72" + strings.Repeat("00", 128) + "' AS TEXT)"
	if err := rawExec(t, dir, rawRunInsertFragments(longID, quoted(rawSubmitter), quoted(rawRuntime),
		quoted(rawReference), "1", "2", "x'"+rawHashHex+"'", rawOpenedAtText, "'not_confirmed'", "NULL")); err != nil {
		t.Fatalf("control: the table refuses the run ID: %v", err)
	}
	opened, err := Open(ctx, dir)
	t.Logf("opening beside a run record that ES cannot read: %v", err)
	if opened != nil || !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), "a run ID that breaks its rules") {
		t.Fatalf("opening beside a run record that ES cannot read: %v, want ErrCorrupt naming the run ID", err)
	}
}

// Every run record function answers ErrClosed after Close and refuses a
// context that has already ended, as the writes of a decision do.
func TestRunRecordFunctionsAfterCloseAndOnAnEndedContext(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir)
	first := admitted("run-0000000000000001")
	admitRunTo(t, store, first, runOpening(first))
	ended, cancel := context.WithCancel(ctx)
	cancel()
	second := admitted("run-0000000000000002")
	_, _, admitErr := store.AdmitRun(ended, second, runOpening(second))
	handoffErr := store.SetHandoff(ended, first.Run.ID, HandoffConfirmed)
	_, runErr := store.Run(ended, first.Run.ID)
	for name, err := range map[string]error{"admit": admitErr, "handoff": handoffErr, "run": runErr} {
		t.Logf("%s on an ended context: %v", name, err)
		if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrCommitUnknown) {
			t.Errorf("%s on an ended context: %v, want ErrUnavailable", name, err)
		}
	}
	requireRunAbsent(t, store, second.Run.ID)
	if record := runRecordOf(t, store, first.Run.ID); record.Handoff != HandoffNotConfirmed {
		t.Fatalf("a SetHandoff on an ended context changed %+v", record)
	}
	if held, err := store.DecisionRange(ctx); err != nil || held != (DecisionRange{First: 1, Last: 1}) {
		t.Fatalf("an AdmitRun on an ended context left the record %+v (%v)", held, err)
	}
	requireTakesEntries(t, store)
	done := make(chan struct{})
	close(done)
	canceled := &cancelAfterFirstErr{Context: context.Background(), done: done}
	record, err := store.Run(canceled, first.Run.ID)
	if err != nil || record.RunID != first.Run.ID {
		t.Fatalf("Run with a context that cancels after its check: %+v, %v", record, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	_, _, closedAdmit := store.AdmitRun(ctx, second, runOpening(second))
	closedHandoff := store.SetHandoff(ctx, first.Run.ID, HandoffConfirmed)
	_, closedRun := store.Run(ctx, first.Run.ID)
	for name, err := range map[string]error{"admit": closedAdmit, "handoff": closedHandoff, "run": closedRun} {
		t.Logf("%s after close: %v", name, err)
		if !errors.Is(err, ErrClosed) {
			t.Errorf("%s after close: %v, want ErrClosed", name, err)
		}
	}
}

// A trim of the record of decisions does not look at or change the runs, and
// a run's record goes on naming an entry that was trimmed.
func TestTrimDecisionsDoesNotLookAtRunRecords(t *testing.T) {
	ctx := context.Background()
	t.Run("a run's record names a trimmed entry", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		store := openAt(t, dir)
		admit := admitted("run-0000000000000001")
		first, _ := admitRunTo(t, store, admit, runOpening(admit))
		appendTo(t, store, refused("newer"))
		before := runRecordOf(t, store, admit.Run.ID)
		held, err := store.TrimDecisions(ctx, 1, first.Hash)
		if err != nil || held != (DecisionRange{First: 2, Last: 2}) {
			t.Fatalf("trim through 1: %+v %v", held, err)
		}
		after := runRecordOf(t, store, admit.Run.ID)
		requireSameRunRecord(t, after, before)
		if after.Decision != (RunDecision{Epoch: 1, Sequence: 1, Hash: first.Hash}) {
			t.Fatalf("the trimmed run's record names %+v", after.Decision)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		reopened := openAt(t, dir)
		requireSameRunRecord(t, runRecordOf(t, reopened, admit.Run.ID), before)
	})
	t.Run("a trim does not look at the runs", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		store := openAt(t, dir).(*sqliteStore)
		admit := admitted("run-0000000000000001")
		first, _ := admitRunTo(t, store, admit, runOpening(admit))
		appendTo(t, store, refused("newer"))
		if _, err := store.conn.ExecContext(ctx, `ALTER TABLE es_run RENAME TO gone`); err != nil {
			t.Fatal(err)
		}
		held, err := store.TrimDecisions(ctx, 1, first.Hash)
		if err != nil || held != (DecisionRange{First: 2, Last: 2}) {
			t.Fatalf("trim without the run table: %+v %v", held, err)
		}
	})
}

// AdmitRun, AppendDecision, SetHandoff and Run from several goroutines at
// once leave one chain and one record for each run.
func TestAdmitRunAppendDecisionSetHandoffAndRunAtOnce(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir)
	pre := []string{"run-0000000000000001", "run-0000000000000002", "run-0000000000000003", "run-0000000000000004"}
	for _, id := range pre {
		admit := admitted(id)
		admitRunTo(t, store, admit, runOpening(admit))
	}
	const perGoroutine = 2
	const goroutines = 4
	var wg sync.WaitGroup
	errs := make([]error, 0, goroutines*4)
	results := make([][]error, goroutines*4)
	addErr := func(index int, err error) {
		results[index] = append(results[index], err)
	}
	for i := range goroutines {
		wg.Add(4)
		go func() {
			defer wg.Done()
			for j := range perGoroutine {
				id := fmt.Sprintf("run-admit-%02d-%02d", i, j)
				admit := admitted(id)
				if _, _, err := store.AdmitRun(ctx, admit, runOpening(admit)); err != nil {
					addErr(i, err)
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			for j := range perGoroutine {
				if _, _, err := store.AppendDecision(ctx, refused(fmt.Sprintf("code_%d_%d", i, j))); err != nil {
					addErr(goroutines+i, err)
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			id := pre[i]
			for range perGoroutine {
				if err := store.SetHandoff(ctx, id, HandoffConfirmed); err != nil {
					addErr(2*goroutines+i, err)
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			for j := range perGoroutine * 5 {
				id := pre[(i+j)%len(pre)]
				record, err := store.Run(ctx, id)
				if err != nil {
					addErr(3*goroutines+i, err)
					return
				}
				if record.RunID != id || record.Handoff != HandoffNotConfirmed && record.Handoff != HandoffConfirmed {
					addErr(3*goroutines+i, fmt.Errorf("Run(%s) read %+v", id, record))
					return
				}
			}
		}()
	}
	wg.Wait()
	for _, result := range results {
		errs = append(errs, result...)
	}
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	wantEntries := int64(len(pre) + goroutines*perGoroutine*2)
	if held, err := store.DecisionRange(ctx); err != nil || held.Count() != wantEntries || held.First != 1 || held.Last != wantEntries {
		t.Fatalf("after the goroutines the record holds %+v (%v), want %d entries", held, err, wantEntries)
	}
	if got := len(decisionsOf(t, store, 0)); int64(got) != wantEntries {
		t.Fatalf("the record holds %d entries, want %d", got, wantEntries)
	}
	for _, id := range pre {
		record := runRecordOf(t, store, id)
		if record.Handoff != HandoffConfirmed || record.HandoffAt.IsZero() {
			t.Fatalf("run %s after the goroutines is %+v", id, record)
		}
	}
	before := maps.Clone(store.(*sqliteStore).runs)
	if want := len(pre) + goroutines*perGoroutine; len(before) != want {
		t.Fatalf("the store knows %d runs, want %d", len(before), want)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if after := openAt(t, dir).(*sqliteStore).runs; !maps.Equal(after, before) {
		t.Fatalf("opened again, the store answers from %+v, want %+v", after, before)
	}
}

// A disk that hangs can hold a write at each of its steps: at the BEGIN, in a
// query, in a statement and in the commit. At none of them does it hold up a
// Run: not of its own run, not of another and not of one that has no record.
// Once the write is stored, Run answers with it.
func TestRunAnswersWhileAWriteWaitsForTheDisk(t *testing.T) {
	ctx := context.Background()
	first, second := admitted("run-0000000000000001"), admitted("run-0000000000000002")
	for _, test := range []struct {
		name  string
		write func(store Database) error
		steps []string // those that write
		after map[string]RunHandoff
	}{
		{"an admit", func(store Database) error {
			_, _, err := store.AdmitRun(ctx, second, runOpening(second))
			return err
		}, []string{"the clock", "BEGIN", appendDecisionSQL, insertRunSQL, "COMMIT"}, map[string]RunHandoff{first.Run.ID: HandoffNotConfirmed, second.Run.ID: HandoffNotConfirmed}},
		{"a handoff", func(store Database) error {
			return store.SetHandoff(ctx, first.Run.ID, HandoffConfirmed)
		}, []string{"the clock", "BEGIN", setHandoffSQL, "COMMIT"}, map[string]RunHandoff{first.Run.ID: HandoffConfirmed}},
		{"a refusal", func(store Database) error {
			_, _, err := store.AppendDecision(ctx, refused("another"))
			return err
		}, []string{"the clock", "BEGIN", appendDecisionSQL, "COMMIT"}, map[string]RunHandoff{first.Run.ID: HandoffNotConfirmed}},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, fail := failingStore(t)
			admitRunTo(t, store, first, runOpening(first))
			var waited []string
			answered := make(chan struct{})
			// The write stands still in this call until each Run has answered.
			fail.beforeStep = func(step string) {
				if t.Failed() {
					return
				}
				waited = append(waited, step)
				answered = make(chan struct{})
				go func() {
					defer close(answered)
					if record, err := store.Run(ctx, first.Run.ID); err != nil || record.Handoff != HandoffNotConfirmed {
						t.Errorf("the first run while the write waits at %q: %+v, %v", step, record, err)
					}
					for _, id := range []string{second.Run.ID, "run-0000000000000003"} {
						if record, err := store.Run(ctx, id); !errors.Is(err, ErrNoRunRecord) || record != (RunRecord{}) {
							t.Errorf("run %s while the write waits at %q: %+v, %v, want ErrNoRunRecord", id, step, record, err)
						}
					}
				}()
				select {
				case <-answered:
				case <-time.After(20 * time.Second):
					t.Errorf("Run did not answer within 20 s while the write waited at %q", step)
				}
			}
			store.now = func() time.Time {
				fail.step("the clock")
				return time.Now()
			}
			if err := test.write(store); err != nil {
				t.Fatal(err)
			}
			<-answered
			fail.beforeStep = nil
			for _, step := range test.steps {
				if !t.Failed() && !slices.Contains(waited, step) {
					t.Errorf("the write did not wait at %q, only at %q", step, waited)
				}
			}
			for id, handoff := range test.after {
				if record := runRecordOf(t, store, id); record.Handoff != handoff {
					t.Errorf("run %s after the write: %+v, want %s", id, record, handoff)
				}
			}
		})
	}
}

// ES answers about a run from memory. An opening and a handoff reach the memory
// once ES knows that they are stored: not while the commit waits for the disk,
// and not when it fails, whatever the disk holds then.
func TestTheMemoryTakesAChangeOnceItIsStored(t *testing.T) {
	ctx := context.Background()
	first, second := admitted("run-0000000000000001"), admitted("run-0000000000000002")
	handoff := func(word RunHandoff) func(Database) error {
		return func(store Database) error { return store.SetHandoff(ctx, first.Run.ID, word) }
	}
	for _, change := range []struct {
		name          string
		write         func(Database) error
		runID         string
		before, after RunHandoff // before is empty for a run without a record
		statement     string     // the one that stores it
	}{
		{"an opening", func(store Database) error {
			_, _, err := store.AdmitRun(ctx, second, runOpening(second))
			return err
		}, second.Run.ID, "", HandoffNotConfirmed, insertRunSQL},
		{"a confirmed handoff", handoff(HandoffConfirmed), first.Run.ID, HandoffNotConfirmed, HandoffConfirmed, setHandoffSQL},
		{"a never-taken handoff", handoff(HandoffNeverTaken), first.Run.ID, HandoffNotConfirmed, HandoffNeverTaken, setHandoffSQL},
	} {
		for _, commit := range []struct {
			name  string
			fails error
		}{
			{"is stored", nil},
			{"finds the disk full", codeError(sqlite3.SQLITE_FULL)},
			{"fails its sync", codeError(sqlite3.SQLITE_IOERR_FSYNC)},
		} {
			t.Run(change.name+" "+commit.name, func(t *testing.T) {
				store, fail := failingStore(t)
				admitRunTo(t, store, first, runOpening(first))
				requireInMemory := func(when string, want RunHandoff) {
					record, err := store.Run(ctx, change.runID)
					if want == "" && !errors.Is(err, ErrNoRunRecord) || want != "" && err != nil || record.Handoff != want {
						t.Errorf("%s the memory holds %+v (%v), want the handoff %q", when, record, err, want)
					}
				}
				commits := 0
				fail.commit = commit.fails
				fail.beforeCommit = func() {
					commits++
					looked := make(chan struct{})
					go func() {
						defer close(looked)
						requireInMemory("while the commit waits", change.before)
					}()
					select {
					case <-looked:
					case <-time.After(20 * time.Second):
						t.Error("Run did not answer within 20 s while the commit waited")
					}
				}
				err := change.write(store)
				if commits != 1 {
					t.Fatalf("control: the write made %d commits, want one", commits)
				}
				if commit.fails != nil {
					if err == nil {
						t.Fatal("a write whose commit failed reports no error")
					}
					requireInMemory("after the failed commit", change.before)
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				requireInMemory("after the commit", change.after)
				requireRunsAsStored(t, store)
			})
		}
		t.Run(change.name+" fails before its commit", func(t *testing.T) {
			store, fail := failingStore(t)
			admitRunTo(t, store, first, runOpening(first))
			fail.statement, fail.statementErr = change.statement, codeError(sqlite3.SQLITE_FULL)
			if err := change.write(store); err == nil {
				t.Fatal("a write whose statement failed reports no error")
			}
			if record, err := store.Run(ctx, change.runID); record.Handoff != change.before || errors.Is(err, ErrNoRunRecord) != (change.before == "") {
				t.Errorf("after the failed statement the memory holds %+v (%v), want the handoff %q", record, err, change.before)
			}
			requireRunsAsStored(t, store)
		})
	}
}

// Run and Close may be called at the same time.
func TestRunAndCloseAtOnce(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir)
	admit := admitted("run-0000000000000001")
	admitRunTo(t, store, admit, runOpening(admit))
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(started)
		for {
			record, err := store.Run(ctx, admit.Run.ID)
			if err != nil {
				if errors.Is(err, ErrClosed) || errors.Is(err, ErrUnavailable) {
					done <- nil
					return
				}
				done <- err
				return
			}
			if record.RunID != admit.Run.ID {
				done <- fmt.Errorf("Run read run %q", record.RunID)
				return
			}
		}
	}()
	<-started
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
