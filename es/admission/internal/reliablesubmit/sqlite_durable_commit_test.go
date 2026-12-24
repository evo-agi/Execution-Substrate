package reliablesubmit

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// claimInDatabaseFile reads the one claim from a copy of the database file
// alone, taken while the store is in use. A finished COMMIT must be found
// there, so the store has no write-ahead log and its journal holds nothing.
func claimInDatabaseFile(t *testing.T, path string) (revision int64, marker bool) {
	t.Helper()
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Lstat(path + suffix); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the store has a %s file: %v", suffix, err)
		}
	}
	// SQLite removes the journal of a stopped transaction once it has put the
	// old pages back.
	if info, err := os.Lstat(path + "-journal"); err == nil && info.Size() != 0 || err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the journal is not empty between two transactions: %+v %v", info, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	alone := filepath.Join(t.TempDir(), "alone.sqlite3")
	if err := os.WriteFile(alone, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", alone)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var check string
	if err := db.QueryRow("PRAGMA quick_check").Scan(&check); err != nil || check != "ok" {
		t.Fatalf("the database file alone is not whole: %q %v", check, err)
	}
	err = db.QueryRow("SELECT revision, dispatch_ref IS NOT NULL FROM reliable_submit_claims").Scan(&revision, &marker)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	return revision, marker
}

// A power loss right after a COMMIT must not take it away. Each finished
// COMMIT of a claim is whole in the database file, which SQLite synced, while
// two processes' worth of connections keep the store open.
func TestSQLiteClaimStoreCommitIsInTheDatabaseFile(t *testing.T) {
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	f.second()
	require := func(revision int64) {
		t.Helper()
		if got, marker := claimInDatabaseFile(t, f.path); got != revision || marker != (revision >= 5) {
			t.Fatalf("the database file alone holds revision %d, marker %t; want revision %d", got, marker, revision)
		}
	}
	require(0)
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	require(1)
	if f.borrow(f.c, f.base, func(a *OperationalAccess, p OperationalProjection) {
		for revision := int64(2); revision <= 5; revision++ {
			p = operationalDriveTo(t, a, p, revision, f.token)
			require(revision)
		}
		if status, _ := a.Apply(context.Background(), p, operationalTestMutation(t), operationalTestAcceptance(t, a, p), nil); status != OperationalApplied {
			t.Fatalf("accept: %d", status)
		}
	}) != OperationalCurrent {
		t.Fatal("borrow")
	}
	require(6)
}

// limitFileSize makes every write of this process past size bytes of a file
// fail until the returned function is called.
func limitFileSize(t *testing.T, size uint64) func() {
	t.Helper()
	var old unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	limit := old
	limit.Cur = size
	if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &limit); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &old); err != nil {
			panic(err)
		}
	}
}

// A COMMIT that fails at any of its writes, in the journal or in the database
// file, is not applied and grants no sender. The store goes on afterwards,
// and what it commits then is whole in the database file again.
func TestSQLiteClaimStoreGoesOnAfterAFailedCommit(t *testing.T) {
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	for _, cut := range operationalCuts {
		if cut.op == 0 {
			continue
		}
		unknown, inJournal, inDatabase := 0, 0, 0
		for size := uint64(0); ; size += 4096 {
			var status OperationalDisposition
			senders := 0
			if f.borrow(f.c, f.base, func(a *OperationalAccess, p OperationalProjection) {
				lift := limitFileSize(t, size)
				defer lift()
				status, _ = cut.attempt(t, a, p, testOperationalQualificationWith(a, f.token), &senders)
			}) != OperationalCurrent {
				t.Fatalf("%s with files of at most %d bytes: borrow", cut.name, size)
			}
			if status == cut.success {
				break
			}
			if status != OperationalUnknown && status != OperationalRefused || senders != 0 {
				t.Fatalf("%s with files of at most %d bytes: disposition=%d senders=%d", cut.name, size, status, senders)
			}
			if status == OperationalUnknown {
				unknown++
			}
			// A failure in the database file leaves the journal, which holds
			// the old pages, for the next connection.
			if info, err := os.Lstat(f.path + "-journal"); err != nil {
				t.Fatal(err)
			} else if info.Size() == 0 {
				inJournal++
			} else {
				inDatabase++
			}
			if got := f.revision(); got != cut.revision {
				t.Fatalf("%s with files of at most %d bytes: revision %d after the failure", cut.name, size, got)
			}
			if got, marker := claimInDatabaseFile(t, f.path); got != cut.revision || marker {
				t.Fatalf("%s with files of at most %d bytes: the database file alone holds revision %d, marker %t", cut.name, size, got, marker)
			}
		}
		if unknown == 0 || inJournal == 0 || inDatabase == 0 {
			t.Fatalf("%s failed %d times in the journal and %d times in the database file, %d times in its COMMIT", cut.name, inJournal, inDatabase, unknown)
		}
		if got, marker := claimInDatabaseFile(t, f.path); got != cut.revision+1 || marker != (cut.op == OperationalMark) {
			t.Fatalf("%s after its failures: the database file alone holds revision %d, marker %t", cut.name, got, marker)
		}
		t.Logf("%s failed %d times in the journal and %d times in the database file, %d times in its COMMIT", cut.name, inJournal, inDatabase, unknown)
	}
}

// Every connection of the store has the settings that a durable COMMIT needs.
func TestSQLiteClaimStoreConnectionSettings(t *testing.T) {
	path := sqliteTestPath(t, "state", "reliable-submit.sqlite3")
	store := mustOpenSQLiteClaimStore(t, path)
	defer store.close()
	ctx := context.Background()
	require := func(what string, conn *sql.Conn) {
		t.Helper()
		for name, want := range map[string]string{"journal_mode": "truncate", "synchronous": "2", "fullfsync": "1", "foreign_keys": "1",
			"recursive_triggers": "1", "trusted_schema": "0", "busy_timeout": fmt.Sprint(sqliteDefaultBusyTimeoutMS)} {
			var got string
			if err := conn.QueryRowContext(ctx, "PRAGMA "+name).Scan(&got); err != nil || got != want {
				t.Errorf("%s: PRAGMA %s is %q, want %q (%v)", what, name, got, want, err)
			}
		}
	}
	// As the driver opens it, before the store sets and checks anything.
	db, err := sql.Open("sqlite", store.dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	require("a new connection", conn)
	// Whatever a connection was set to, the store sets it back before use.
	for _, statement := range []string{"PRAGMA journal_mode=DELETE", "PRAGMA synchronous=OFF", "PRAGMA fullfsync=OFF",
		"PRAGMA foreign_keys=OFF", "PRAGMA recursive_triggers=OFF", "PRAGMA trusted_schema=ON"} {
		if _, err := conn.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := applyAndVerifySQLiteConnectionPragmas(ctx, conn); err != nil {
		t.Fatal(err)
	}
	require("a connection with other settings", conn)
	// A database that cannot keep its journal in a file is not used.
	memory, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer memory.Close()
	other, err := memory.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := applyAndVerifySQLiteConnectionPragmas(ctx, other); !errors.Is(err, errClaimStoreUnsupported) {
		t.Fatalf("a database in memory: %v", err)
	}
}

// A database with a write-ahead log is not used while another connection
// keeps that log. Without one, the store moves what the log holds into the
// database file and works without a log from then on.
func TestSQLiteClaimStoreLeavesWriteAheadLogging(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	if err := f.c.Close(); err != nil {
		t.Fatal(err)
	}
	other, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	other.SetMaxOpenConns(1)
	for _, statement := range []string{"PRAGMA journal_mode=WAL", "UPDATE reliable_submit_key_registry SET state=2 WHERE purpose=2"} {
		if _, err := other.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	if info, err := os.Lstat(f.path + "-wal"); err != nil || info.Size() == 0 {
		t.Fatalf("control: the write is not in a write-ahead log: %+v %v", info, err)
	}
	if store, err := openSQLiteClaimStore(ctx, sqliteClaimStoreOptions{path: f.path, busyTimeout: 25 * time.Millisecond}); err == nil {
		_ = store.close()
		t.Fatal("the store opened a database that another connection keeps in a write-ahead log")
	}
	// The other connection ends as a killed process does: its log stays.
	wal, err := os.ReadFile(f.path + "-wal")
	if err != nil {
		t.Fatal(err)
	}
	database, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{f.path: database, f.path + "-wal": wal} {
		if err := os.WriteFile(name, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	store := mustOpenSQLiteClaimStore(t, f.path)
	defer store.close()
	var state int
	if err := store.db.QueryRow("SELECT state FROM reliable_submit_key_registry WHERE purpose=2").Scan(&state); err != nil || state != 2 {
		t.Fatalf("the row from the write-ahead log is lost: state %d %v", state, err)
	}
	if revision, _ := claimInDatabaseFile(t, f.path); revision != 1 {
		t.Fatalf("the database file alone holds revision %d", revision)
	}
}
