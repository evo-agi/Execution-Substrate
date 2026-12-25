package reliablesubmit

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"modernc.org/sqlite"
)

// claimInDatabaseFile reads the one claim from a copy of the database file
// alone, taken while the store is in use. A finished COMMIT must be found
// there, so the store has no write-ahead log and its journal holds nothing.
// Reading the file here ends every lock that this process has on it, so call
// this only between two transactions, see claimDatabaseName.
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

func rollbackNow(conn *sql.Conn) error {
	_, err := conn.ExecContext(context.Background(), "ROLLBACK")
	return err
}

// A COMMIT that fails at any of its writes, in the journal or in the database
// file, is not applied and grants no sender. The store goes on afterwards,
// and what it commits then is whole in the database file again.
func TestSQLiteClaimStoreGoesOnAfterAFailedCommit(t *testing.T) {
	// The limit holds for the whole process, also for the files that go test
	// itself writes in it. So the test runs in a process of its own.
	const child = "RELIABLE_SUBMIT_SQLITE_FILE_SIZE_LIMIT_HELPER"
	if os.Getenv(child) != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestSQLiteClaimStoreGoesOnAfterAFailedCommit$", "-test.v")
		cmd.Env = append(os.Environ(), child+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte("--- PASS: TestSQLiteClaimStoreGoesOnAfterAFailedCommit")) {
			t.Fatalf("%v\n%s", err, out)
		}
		t.Logf("%s", out)
		return
	}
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
			} else if inDatabase++; inDatabase%2 == 0 {
				// The next connection writes at once. It has to put the old
				// pages back too, not to empty the journal that holds them.
				conn, err := f.c.base.sqliteStore().checkedConn(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				if err := errors.Join(beginImmediate(context.Background(), conn), sqliteQuickCheck(context.Background(), conn),
					rollbackNow(conn), conn.Close()); err != nil {
					t.Fatalf("%s with files of at most %d bytes: the next write: %v", cut.name, size, err)
				}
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

// sqlitePoolIdleTimeout reads the pool setting itself, not only the constant
// that the store passes to it.
func sqlitePoolIdleTimeout(t *testing.T, db *sql.DB) time.Duration {
	t.Helper()
	field := reflect.ValueOf(db).Elem().FieldByName("maxIdleTime")
	if !field.IsValid() || field.Kind() != reflect.Int64 {
		t.Fatal("database/sql pool has no maxIdleTime duration field")
	}
	return time.Duration(field.Int())
}

// The idle connection timeout is one second, and every pool that ES opens has
// that setting. The other idle-connection tests keep their ten-second waits for
// a busy machine.
func TestSQLiteClaimStoreIdleConnectionTimeoutIsOneSecond(t *testing.T) {
	if sqliteIdleConnTimeout != time.Second {
		t.Fatalf("sqliteIdleConnTimeout = %s, want 1s", sqliteIdleConnTimeout)
	}
	check := func(what string, db *sql.DB) {
		t.Helper()
		if got := sqlitePoolIdleTimeout(t, db); got != time.Second {
			t.Fatalf("%s idle timeout = %s, want 1s", what, got)
		}
	}
	store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "idle-timeout.sqlite3"))
	check("claim store pool", store.db)
	if err := store.close(); err != nil {
		t.Fatal(err)
	}
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	check("operational pool", f.c.base.sqliteStore().db)
	recovery, err := openSQLiteClaimStore(context.Background(), sqliteClaimStoreOptions{
		path: fixtureMigrationPath(t, "idle-timeout-recovery-pool"),
		migrationCommit: func(ctx context.Context, conn *sql.Conn) error {
			if err := commit(ctx, conn); err != nil {
				return err
			}
			return errClaimStoreCommitUnknown
		},
	})
	if err != nil || recovery == nil || !recovery.migrationRecoveredNew {
		t.Fatalf("the recovery store: %v", err)
	}
	check("recovery pool", recovery.db)
	if err := recovery.close(); err != nil {
		t.Fatal(err)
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

// waitForSQLiteIdleClose waits until the pool has closed an idle connection
// beyond the given count. The wait is bounded far above the idle timeout and
// the cleaner's interval.
func waitForSQLiteIdleClose(store *sqliteClaimStore, baseline int64) bool {
	limit := time.Now().Add(10 * time.Second)
	for store.db.Stats().MaxIdleTimeClosed <= baseline {
		if time.Now().After(limit) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
	return true
}

// An idle connection that read a write-ahead log keeps the log in use after
// the program that turned it on has ended, so another store cannot write
// again. The pool closes that idle connection, and the first store works
// again without anybody closing or using the second store.
func TestSQLiteClaimStoreGoesOnAfterAnIdleConnectionThatReadALogCloses(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	first := f.c.base.sqliteStore()
	second, err := openSQLiteClaimStore(ctx, sqliteClaimStoreOptions{path: f.path})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := second.close(); err != nil {
			t.Errorf("close the second store: %v", err)
		}
	}()
	if stats := second.db.Stats(); stats.Idle != 1 || stats.OpenConnections != 1 {
		t.Fatalf("control: the second store has no idle connection: %+v", stats)
	}
	baseline := second.db.Stats().MaxIdleTimeClosed
	other, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	other.SetMaxOpenConns(1)
	var mode string
	if err := other.QueryRow("PRAGMA journal_mode=WAL").Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("control: the other program cannot turn the log on: %q %v", mode, err)
	}
	if _, err := other.Exec("UPDATE reliable_submit_key_registry SET state=2 WHERE purpose=2"); err != nil {
		t.Fatal(err)
	}
	got, err := second.loadClaim(ctx, loadClaimQuery{claim: f.base.claim})
	if err != nil || got.revision != initialClaimRevision || !got.claim.Equal(f.base.claim) {
		t.Fatalf("the first read on the idle connection: revision=%d err=%v", got.revision, err)
	}
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	if err := worksAgain(first); err == nil {
		t.Fatal("control: the first store writes while the idle connection keeps the log in use")
	} else {
		t.Logf("the first store refuses while the idle connection keeps the log in use: %v", err)
	}
	if !waitForSQLiteIdleClose(second, baseline) {
		t.Fatalf("the pool did not close the idle connection: %+v", second.db.Stats())
	}
	if err := worksAgain(first); err != nil {
		t.Fatalf("the first store still refuses after its idle connection closed: %v", err)
	}
}

// A connection that a write still uses is not idle, so the idle timeout must
// not close it in the middle of a long writer turn.
func TestSQLiteClaimStoreKeepsALongWriterTurnAcrossTheIdleTimeout(t *testing.T) {
	ctx := context.Background()
	store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "long-writer.sqlite3"))
	defer func() {
		if err := store.close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	record, descriptor := syntheticReplayRecordFixture(t)
	registerSyntheticRecordKeys(t, store, descriptor)
	idle := make([]*sql.Conn, 0, 2)
	for range 2 {
		conn, err := store.checkedConn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		idle = append(idle, conn)
	}
	for _, conn := range idle {
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if stats := store.db.Stats(); stats.Idle != 2 {
		t.Fatalf("control: the store has %d idle connections, want 2", stats.Idle)
	}
	baseline := store.db.Stats().MaxIdleTimeClosed
	sawIdleClose := false
	store.claimCommit = func(ctx context.Context, conn *sql.Conn) error {
		if !waitForSQLiteIdleClose(store, baseline) {
			return errors.New("an idle connection did not close during the writer turn")
		}
		sawIdleClose = true
		var count int
		if err := conn.QueryRowContext(ctx, "SELECT count(*) FROM reliable_submit_claims").Scan(&count); err != nil {
			return err
		}
		return commit(ctx, conn)
	}
	result, err := store.establishClaim(ctx, establishClaimCommand{record: record})
	store.claimCommit = nil
	if err != nil || !result.created || !result.record.equal(record) || !sawIdleClose {
		t.Fatalf("the writer turn across the idle timeout: created=%t sawClose=%t err=%v", result.created, sawIdleClose, err)
	}
	if got, err := store.loadClaim(ctx, loadClaimQuery{claim: record.claim}); err != nil || !got.equal(record) {
		t.Fatalf("the committed record after the long turn: %+v %v", got, err)
	}
}

// The other long-lived pools of the store also close their idle connections:
// the pool opened again after a migration check, and the provisioned
// operational pool.
func TestSQLiteClaimStorePoolsCloseTheirIdleConnections(t *testing.T) {
	ctx := context.Background()
	t.Run("fresh after migration check", func(t *testing.T) {
		path := fixtureMigrationPath(t, "recovery-pool")
		store, err := openSQLiteClaimStore(ctx, sqliteClaimStoreOptions{path: path,
			migrationCommit: func(ctx context.Context, conn *sql.Conn) error {
				if err := commit(ctx, conn); err != nil {
					return err
				}
				return errClaimStoreCommitUnknown
			},
		})
		if err != nil || store == nil || !store.migrationRecoveredNew {
			t.Fatalf("the recovery store: %v", err)
		}
		defer func() {
			if err := store.close(); err != nil {
				t.Errorf("close the recovery store: %v", err)
			}
		}()
		if stats := store.db.Stats(); stats.Idle != 1 {
			t.Fatalf("control: the recovery pool has no idle connection: %+v", stats)
		}
		baseline := store.db.Stats().MaxIdleTimeClosed
		if !waitForSQLiteIdleClose(store, baseline) {
			t.Fatalf("the recovery pool did not close its idle connection: %+v", store.db.Stats())
		}
	})
	t.Run("operational", func(t *testing.T) {
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		store := f.c.base.sqliteStore()
		baseline := store.db.Stats().MaxIdleTimeClosed
		conn, err := store.checkedConn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
		if stats := store.db.Stats(); stats.Idle == 0 {
			t.Fatalf("control: the operational pool has no idle connection: %+v", stats)
		}
		if !waitForSQLiteIdleClose(store, baseline) {
			t.Fatalf("the operational pool did not close its idle connection: %+v", store.db.Stats())
		}
	})
}

// A later write on a checked connection is refused after another program turns
// the write-ahead log on, while the first read on a connection already idle in
// the pool is still answered.
func TestSQLiteClaimStoreRefusesALaterWriteButAnswersTheFirstReadOnAnIdleConnection(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	reader, err := openSQLiteClaimStore(ctx, sqliteClaimStoreOptions{path: f.path})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := reader.close(); err != nil {
			t.Errorf("close the reader: %v", err)
		}
	}()
	// This test holds an idle connection across the log turn, not an idle
	// timeout; the timeout has its own test.
	reader.db.SetConnMaxIdleTime(time.Minute)
	writer, err := openSQLiteClaimStore(ctx, sqliteClaimStoreOptions{path: f.path})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := writer.close(); err != nil {
			t.Errorf("close the writer: %v", err)
		}
	}()
	writerConn, err := writer.checkedConn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stats := reader.db.Stats(); stats.OpenConnections != 1 || stats.Idle != 1 {
		t.Fatalf("control: the reader has no single idle connection: %+v", stats)
	}
	other, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	other.SetMaxOpenConns(1)
	var mode string
	if err := other.QueryRow("PRAGMA journal_mode=WAL").Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("control: the other program cannot turn the log on: %q %v", mode, err)
	}
	if _, err := other.Exec("UPDATE reliable_submit_key_registry SET state=2 WHERE purpose=2"); err != nil {
		t.Fatal(err)
	}
	got, err := reader.loadClaim(ctx, loadClaimQuery{claim: f.base.claim})
	if err != nil || got.revision != initialClaimRevision || !got.claim.Equal(f.base.claim) {
		t.Fatalf("the first read on the idle connection: revision=%d err=%v", got.revision, err)
	}
	if stats := reader.db.Stats(); stats.OpenConnections != 1 || stats.Idle != 1 {
		t.Fatalf("the first read did not use the idle connection: %+v", stats)
	}
	err = beginImmediate(ctx, writerConn)
	requireDurableRefusal(t, "a later write on a checked connection", err, errClaimStoreUnavailable)
	if err := writerConn.PingContext(ctx); !errors.Is(err, sql.ErrConnDone) && !errors.Is(err, driver.ErrBadConn) {
		t.Fatalf("the refused connection is still in use: %v", err)
	}
	if err := writerConn.Close(); err != nil && !errors.Is(err, sql.ErrConnDone) && !errors.Is(err, driver.ErrBadConn) {
		t.Fatalf("close the refused connection: %v", err)
	}
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
}

// otherWriterPath makes TestOperationalCustodyKeepsTheLockOfAnotherCustody the
// other process, which tries to write in the database at this path.
const otherWriterPath = "RELIABLE_SUBMIT_SQLITE_OTHER_WRITER_PATH"

// otherProcessWrites reports whether another process can start a write now.
func otherProcessWrites(t *testing.T, path string) bool {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestOperationalCustodyKeepsTheLockOfAnotherCustody$")
	cmd.Env = append(os.Environ(), otherWriterPath+"="+path)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("the other process: %v\n%s", err, out)
	}
	begun, locked := bytes.Contains(out, []byte("other process: begun")), bytes.Contains(out, []byte("other process: locked"))
	if begun == locked {
		t.Fatalf("the other process gave no answer:\n%s", out)
	}
	return begun
}

func tryToWriteAsOtherProcess(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(25)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	switch _, err := conn.ExecContext(context.Background(), "BEGIN IMMEDIATE"); {
	case err == nil:
		fmt.Println("other process: begun")
	case errors.Is(mapSQLiteError(err), errClaimStoreBusy):
		fmt.Println("other process: locked")
	default:
		t.Fatal(err)
	}
}

// A custody that opens, works and closes while another custody of the same
// process writes must leave that writer its lock. The kernel takes all locks
// of a process on a file away when the process closes any descriptor of it, so
// this holds only while SQLite alone opens the database file.
func TestOperationalCustodyKeepsTheLockOfAnotherCustody(t *testing.T) {
	if path := os.Getenv(otherWriterPath); path != "" {
		tryToWriteAsOtherProcess(t, path)
		return
	}
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	conn, err := f.c.base.sqliteStore().checkedConn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := beginImmediate(ctx, conn); err != nil {
		t.Fatal(err)
	}
	require := func(when string) {
		t.Helper()
		if otherProcessWrites(t, f.path) {
			t.Fatalf("%s, another process can write in the middle of this write", when)
		}
	}
	require("before the second custody")
	second, err := OpenProvisionedOperationalCustody(ctx, f.root)
	if err != nil {
		t.Fatal(err)
	}
	require("with the second custody open")
	if f.borrow(second, f.base, func(*OperationalAccess, OperationalProjection) {}) != OperationalCurrent {
		t.Fatal("borrow")
	}
	require("after the second custody read")
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	require("after the second custody closed")
	ended, end := context.WithCancel(ctx)
	end()
	if c, err := OpenProvisionedOperationalCustody(ended, f.root); err == nil {
		_ = c.Close()
		t.Fatal("a custody opened after its request had ended")
	}
	require("after an opening that failed")
	if err := rollbackNow(conn); err != nil {
		t.Fatal(err)
	}
	if !otherProcessWrites(t, f.path) {
		t.Fatal("control: another process cannot write after the end of this write")
	}
}

// A process that stops after a failed sync can leave a journal of zeros.
// SQLite does not take it for a journal: it neither plays it back nor empties
// it, and writes the next one over it in place, which ext4 can lose without an
// error. So each write empties it first, and before a write nothing touches it.
func TestSQLiteClaimStoreEmptiesALeftoverJournal(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	journal := f.path + "-journal"
	size := func() int64 {
		t.Helper()
		info, err := os.Lstat(journal)
		if err != nil {
			t.Fatal(err)
		}
		return info.Size()
	}
	conn, err := f.c.base.sqliteStore().checkedConn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	leave := func() {
		t.Helper()
		if err := os.WriteFile(journal, make([]byte, 1<<20), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := sqliteQuickCheck(ctx, conn); err != nil || size() != 1<<20 {
			t.Fatalf("control: SQLite did something to a journal of zeros: %d bytes left, %v", size(), err)
		}
	}
	leave()
	if err := beginImmediate(ctx, conn); err != nil {
		t.Fatal(err)
	}
	if size() != 0 {
		t.Fatalf("a write starts with %d bytes in the journal", size())
	}
	if err := rollbackNow(conn); err != nil {
		t.Fatal(err)
	}
	// A leftover that cannot be emptied refuses the write.
	leave()
	if err := os.Chmod(journal, 0o400); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 { // root may empty it all the same
		if err := beginImmediate(ctx, conn); !errors.Is(err, errClaimStoreUnavailable) || size() != 1<<20 {
			t.Fatalf("a write over a journal that cannot be emptied, now %d bytes: %v", size(), err)
		}
		if conn, err = f.c.base.sqliteStore().checkedConn(ctx); err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
	}
	// Nor does ES empty a file that a link in the journal's place leads to.
	target := filepath.Join(t.TempDir(), "target")
	if err := errors.Join(os.Remove(journal), os.WriteFile(target, make([]byte, 100), 0o600), os.Symlink(target, journal)); err != nil {
		t.Fatal(err)
	}
	if err := beginImmediate(ctx, conn); err == nil {
		t.Fatal("a write with a link in the journal's place")
	}
	if info, err := os.Lstat(target); err != nil || info.Size() != 100 {
		t.Fatalf("the file behind the link: %+v %v", info, err)
	}
	if err := os.Remove(journal); err != nil {
		t.Fatal(err)
	}
	if conn, err = f.c.base.sqliteStore().checkedConn(ctx); err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// While another connection writes, the journal is that connection's.
	other := mustRawSQLiteDB(t, f.path)
	defer other.Close()
	other.SetMaxOpenConns(1)
	for _, statement := range []string{"BEGIN IMMEDIATE", "UPDATE reliable_submit_key_registry SET state=2 WHERE purpose=2"} {
		if _, err := other.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	held := size()
	if held == 0 {
		t.Fatal("control: the other write has nothing in its journal")
	}
	if _, err := conn.ExecContext(ctx, "PRAGMA busy_timeout=25"); err != nil {
		t.Fatal(err)
	}
	if err := beginImmediate(ctx, conn); !errors.Is(err, errClaimStoreBusy) {
		t.Fatalf("a write during another one: %v", err)
	}
	if size() != held {
		t.Fatalf("a refused write changed the journal of another one from %d to %d bytes", held, size())
	}
	if _, err := other.Exec("ROLLBACK"); err != nil {
		t.Fatal(err)
	}
}

// Another program, an older ES for example, can turn the write-ahead log on
// after the store checked its connection. The write that follows is refused,
// not made in that log.
func TestSQLiteClaimStoreRefusesAWriteInALog(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	store := f.c.base.sqliteStore()
	conn, err := store.checkedConn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	other := mustRawSQLiteDB(t, f.path)
	defer other.Close()
	var mode string
	if err := other.QueryRow("PRAGMA journal_mode=WAL").Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("control: the other program cannot turn the log on: %q %v", mode, err)
	}
	if err := beginImmediate(ctx, conn); !errors.Is(err, errClaimStoreUnavailable) {
		t.Fatalf("a write in a write-ahead log: %v", err)
	}
	if err := conn.PingContext(ctx); !errors.Is(err, sql.ErrConnDone) && !errors.Is(err, driver.ErrBadConn) {
		t.Fatalf("the refused connection is still in use: %v", err)
	}
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("the store does not go on after the other program ended")
	}
	if revision, _ := claimInDatabaseFile(t, f.path); revision != 1 {
		t.Fatalf("the database file alone holds revision %d", revision)
	}
}

// The custody knows its database file by its inode number and opens no
// descriptor of its own. So one connection stays open for its whole life:
// while it is open, no other file can get that number.
func TestOperationalCustodyRefusesAnotherDatabaseFile(t *testing.T) {
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	raw, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	// The pool closes every connection that nothing uses.
	f.c.base.sqliteStore().db.SetMaxIdleConns(0)
	if stats := f.c.base.sqliteStore().db.Stats(); stats.OpenConnections != 1 || stats.MaxOpenConnections != sqliteDefaultMaxOpenConns+1 {
		t.Fatalf("%d of %d connections keep the database file open, want 1 besides the %d for the work", stats.OpenConnections, stats.MaxOpenConnections, sqliteDefaultMaxOpenConns)
	}
	if err := f.c.qualify(); err != nil {
		t.Fatal(err)
	}
	for range 20 {
		if err := os.Remove(f.path); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		var now unix.Stat_t
		if err := unix.Lstat(f.path, &now); err != nil {
			t.Fatal(err)
		}
		if now.Ino == f.c.db.Ino && now.Dev == f.c.db.Dev {
			t.Fatal("another file has the inode number of the database file")
		}
		if f.c.qualify() == nil {
			t.Fatal("the custody took another file for its database file")
		}
	}
}

// actAtAsk does something when somebody asks the context a question for the
// nth time, so a test can step in at every moment of a call.
type actAtAsk struct {
	context.Context
	left *atomic.Int64
	act  func()
}

func newActAtAsk(ask int64, act func()) actAtAsk {
	c := actAtAsk{context.Background(), new(atomic.Int64), act}
	c.left.Store(ask)
	return c
}

func (c actAtAsk) asked() {
	if c.left.Add(-1) == 0 {
		c.act()
	}
}

func (c actAtAsk) Done() <-chan struct{} { c.asked(); return c.Context.Done() }
func (c actAtAsk) Err() error            { c.asked(); return c.Context.Err() }

// The custody must know the file that SQLite has open, not one that took its
// name in the meantime. So a swap at any moment of the opening ends in a
// refusal, or in a custody that works on the file with the name.
func TestOperationalCustodyRefusesADatabaseFileSwappedWhileItOpens(t *testing.T) {
	f := newUncommissionedOperationalStoreFixture(t, fixtureReplayRoot(t))
	read := func() []byte {
		t.Helper()
		if err := f.c.Close(); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(f.path)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	first := read()
	var err error
	if f.c, err = OpenProvisionedOperationalCustody(context.Background(), f.root); err != nil {
		t.Fatal(err)
	}
	// Only the second file holds an admission, which tells the two apart.
	if _, err := f.c.CommissionOperationalAdmission(context.Background(), operationalStoreFixtureInstallation, operationalStoreFixtureEpoch,
		operationalStoreFixtureDigest, operationalStoreFixtureFloor); err != nil {
		t.Fatal(err)
	}
	second := read()
	other := filepath.Join(t.TempDir(), "other.sqlite3")
	put := func(path string, raw []byte) {
		t.Helper()
		if err := errors.Join(os.RemoveAll(path), os.WriteFile(path, raw, 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	refused := 0
	for ask := int64(1); ; ask++ {
		put(f.path, first)
		put(other, second)
		swapped := false
		c, err := OpenProvisionedOperationalCustody(newActAtAsk(ask, func() {
			swapped = os.Rename(other, f.path) == nil
		}), f.root)
		if err != nil {
			if !swapped {
				t.Fatalf("refused without a swap at question %d: %v", ask, err)
			}
			refused++
			continue
		}
		token, ok := c.base.store.operationalAdmissionHint(context.Background())
		if closeErr := c.Close(); closeErr != nil || !ok {
			t.Fatalf("question %d: %v %v", ask, ok, closeErr)
		}
		if token.Valid() != swapped {
			t.Fatalf("after a swap at question %d the custody works on a file that has lost its name", ask)
		}
		if !swapped {
			break
		}
	}
	if refused < 10 {
		t.Fatalf("only %d swaps were refused", refused)
	}
	t.Logf("%d swaps refused", refused)
}

// logFromAnotherProgram turns the write-ahead log on as another program can,
// and reads, so that the log stays in use until the program closes.
func logFromAnotherProgram(t *testing.T, path string) (turnOn func() bool, other *sql.DB) {
	t.Helper()
	other = mustRawSQLiteDB(t, path)
	t.Cleanup(func() { _ = other.Close() })
	other.SetMaxOpenConns(1)
	if _, err := other.Exec("PRAGMA busy_timeout=0"); err != nil {
		t.Fatal(err)
	}
	return func() bool {
		var mode string
		var rows int
		return other.QueryRow("PRAGMA journal_mode=WAL").Scan(&mode) == nil && mode == "wal" &&
			other.QueryRow("SELECT count(*) FROM reliable_submit_claims").Scan(&rows) == nil
	}, other
}

// worksAgain reports whether the store begins a write again. Each refusal may
// cost one connection of the pool that has read the log.
func worksAgain(store *sqliteClaimStore) error {
	ctx := context.Background()
	var err error
	for range sqliteDefaultMaxOpenConns + 1 {
		var conn *sql.Conn
		if conn, err = store.checkedConn(ctx); err != nil {
			continue
		}
		err = beginImmediate(ctx, conn)
		if err == nil {
			err = rollbackNow(conn)
			if err != nil {
				_ = discardUncertainSQLiteConn(conn)
			}
		}
		closeErr := conn.Close()
		if err == nil {
			err = closeErr
		}
		if err == nil {
			return nil
		}
	}
	return err
}

// A connection that has read a write-ahead log keeps a shared lock while it is
// open, and nobody can leave the log as long as another connection has one.
// Two of them in the pool must not refuse every later submit.
func TestSQLiteClaimStoreGoesOnAfterALogThatTwoConnectionsRead(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	store := f.c.base.sqliteStore()
	turnOn, other := logFromAnotherProgram(t, f.path)
	var readers []*sql.Conn
	for range 2 {
		conn, err := store.checkedConn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		readers = append(readers, conn)
	}
	if !turnOn() {
		t.Fatal("control: the other program cannot turn the log on")
	}
	for _, conn := range readers {
		var rows int
		if err := conn.QueryRowContext(ctx, "SELECT count(*) FROM reliable_submit_claims").Scan(&rows); err != nil {
			t.Fatal(err)
		}
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	if err := worksAgain(store); err != nil {
		t.Fatalf("the store still refuses after the other program ended: %v", err)
	}
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("the store does not write after the other program ended")
	}
}

// The connection that the custody keeps open must not be one that has read a
// write-ahead log, whenever another program turns the log on: it would hold
// the log until the custody closes.
func TestOperationalCustodyDoesNotKeepALogInUse(t *testing.T) {
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if err := f.c.Close(); err != nil {
		t.Fatal(err)
	}
	refused, opened := 0, 0
	for ask := int64(1); ; ask++ {
		turnOn, other := logFromAnotherProgram(t, f.path)
		asked, on := false, false
		c, err := OpenProvisionedOperationalCustody(newActAtAsk(ask, func() { asked, on = true, turnOn() }), f.root)
		if closeErr := other.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if err != nil {
			if !on {
				t.Fatalf("refused without a log at question %d: %v", ask, err)
			}
			refused++
			continue
		}
		again := worksAgain(c.base.sqliteStore())
		if closeErr := c.Close(); again != nil || closeErr != nil {
			t.Fatalf("after a log from question %d on the store refuses although the other program ended: %v %v", ask, again, closeErr)
		}
		if !asked {
			break
		}
		opened++
	}
	if refused < 5 || opened < 5 {
		t.Fatalf("%d openings refused, %d went on: the log did not come at every moment", refused, opened)
	}
	t.Logf("%d openings refused, %d went on", refused, opened)
}

// A write that is refused at its start must not leave its transaction behind
// in the pool, where it would hold the writer lock.
func TestSQLiteProgressWriteRefusedAtItsStartHoldsNoLock(t *testing.T) {
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	store := f.c.base.sqliteStore()
	refused := 0
	for ask := int64(1); ; ask++ {
		turnOn, other := logFromAnotherProgram(t, f.path)
		asked := false
		_, err := store.progressWrite(newActAtAsk(ask, func() { asked = true; turnOn() }), func(*sql.Conn) (progressWriteReply, error) {
			return progressWriteReply{}, nil
		})
		if err != nil {
			refused++
		}
		if _, err := other.Exec("BEGIN IMMEDIATE"); err != nil {
			t.Fatalf("after a log from question %d on another program cannot write: %v", ask, err)
		}
		if err := other.Close(); err != nil {
			t.Fatal(err)
		}
		if err := worksAgain(store); err != nil {
			t.Fatalf("after a log from question %d on the store refuses although the other program ended: %v", ask, err)
		}
		if !asked {
			break
		}
	}
	if refused < 5 {
		t.Fatalf("only %d writes were refused", refused)
	}
	t.Logf("%d writes refused", refused)
}

// The pool does not close a connection that somebody still holds, so the
// custody has to give its own one back.
func TestOperationalCustodyCloseLeavesNoConnection(t *testing.T) {
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	db := f.c.base.sqliteStore().db
	if err := f.c.Close(); err != nil {
		t.Fatal(err)
	}
	if open := db.Stats().OpenConnections; open != 0 {
		t.Fatalf("%d connections are still open after the custody closed", open)
	}
}

// testSQLiteConnector reaches SQLite through a connection wrapper so a test
// can observe, fail or end the process at a chosen statement boundary.
type testSQLiteConnector struct {
	dsn        string
	connectErr error
	exec       func(*testSQLiteConn, context.Context, string, []driver.NamedValue,
		func(context.Context, string, []driver.NamedValue) (driver.Result, error)) (driver.Result, error)
}

func (c testSQLiteConnector) Connect(context.Context) (driver.Conn, error) {
	if c.connectErr != nil {
		return nil, c.connectErr
	}
	conn, err := (&sqlite.Driver{}).Open(c.dsn)
	if err != nil {
		return nil, err
	}
	return &testSQLiteConn{Conn: conn, connector: c}, nil
}

func (c testSQLiteConnector) Driver() driver.Driver { return &sqlite.Driver{} }

type testSQLiteConn struct {
	driver.Conn
	connector testSQLiteConnector
	modified  bool
}

func (c *testSQLiteConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	next := func(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
		execer, ok := c.Conn.(driver.ExecerContext)
		if !ok {
			return nil, errors.New("wrapped SQLite connection cannot execute statements")
		}
		return execer.ExecContext(ctx, query, args)
	}
	if c.connector.exec != nil {
		return c.connector.exec(c, ctx, query, args, next)
	}
	return next(ctx, query, args)
}

func (c *testSQLiteConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	queryer, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, errors.New("wrapped SQLite connection cannot query")
	}
	return queryer.QueryContext(ctx, query, args)
}

func (c *testSQLiteConn) BeginTx(ctx context.Context, options driver.TxOptions) (driver.Tx, error) {
	if begin, ok := c.Conn.(driver.ConnBeginTx); ok {
		return begin.BeginTx(ctx, options)
	}
	return c.Conn.Begin()
}

func (c *testSQLiteConn) Ping(ctx context.Context) error {
	if pinger, ok := c.Conn.(driver.Pinger); ok {
		return pinger.Ping(ctx)
	}
	return nil
}

func (c *testSQLiteConn) ResetSession(ctx context.Context) error {
	if resetter, ok := c.Conn.(driver.SessionResetter); ok {
		return resetter.ResetSession(ctx)
	}
	return nil
}

func (c *testSQLiteConn) IsValid() bool {
	if validator, ok := c.Conn.(driver.Validator); ok {
		return validator.IsValid()
	}
	return true
}

func useTestSQLiteConnector(t *testing.T, store *sqliteClaimStore, connector testSQLiteConnector) {
	t.Helper()
	old := store.db
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(sqliteDefaultMaxOpenConns)
	db.SetMaxIdleConns(sqliteDefaultMaxOpenConns)
	store.db = db
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close wrapped SQLite pool: %v", err)
		}
		store.db = old
	})
}

func sqliteOperationalWriteStatement(query string) string {
	upper := strings.ToUpper(strings.Join(strings.Fields(query), " "))
	for _, prefix := range []string{"INSERT ", "UPDATE ", "DELETE ", "REPLACE "} {
		if strings.HasPrefix(upper, prefix) {
			return "change"
		}
	}
	switch {
	case strings.HasPrefix(upper, "BEGIN IMMEDIATE"):
		return "begin-write"
	case upper == "COMMIT" || strings.HasPrefix(upper, "COMMIT "):
		return "commit"
	case strings.HasPrefix(upper, "ROLLBACK"):
		return "rollback"
	}
	return ""
}

func killTestProcess() {
	_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
	select {}
}

// A step that was applied and whose rollback is not confirmed must be Unknown,
// not DefinitelyNotApplied, which would let a later start dispatch again.
func TestOperationalTurnUnconfirmedRollbackAfterAppliedStepIsUnknown(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cancel bool
	}{
		{"canceled context", true},
		{"configured rollback", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
			if f.establish(f.base) != OperationalApplied {
				t.Fatal("establish")
			}
			store := f.c.base.sqliteStore()
			before, err := store.loadClaim(ctx, loadClaimQuery{claim: f.base.claim})
			if err != nil {
				t.Fatal(err)
			}
			next := conformanceOperationalAssigned(t, before, 2)
			injected := errors.New("injected ROLLBACK failure")
			var rollbacks atomic.Int32
			connector := testSQLiteConnector{dsn: store.dsn, exec: func(c *testSQLiteConn, ctx context.Context, query string,
				args []driver.NamedValue, nextExec func(context.Context, string, []driver.NamedValue) (driver.Result, error)) (driver.Result, error) {
				if !strings.EqualFold(strings.TrimSpace(query), "ROLLBACK") {
					return nextExec(ctx, query, args)
				}
				result, err := nextExec(ctx, query, args)
				rollbacks.Add(1)
				if err != nil {
					return result, err
				}
				return result, injected
			}}
			useTestSQLiteConnector(t, store, connector)
			turnCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			fault := operationalCommitFault{}
			if !tc.cancel {
				fault = operationalCommitFault{op: OperationalAssign, rollback: true}
			}
			result := store.runOperationalTurn(turnCtx, operationalTurnSpec{
				op:      OperationalAssign,
				qualify: func() error { return nil },
				step: func(writer claimWriter) operationalTurnResult {
					written, err := writer.updateOperationalRow(turnCtx, before, next)
					if err != nil {
						return operationalTurnResult{kind: OperationalRefused}
					}
					if tc.cancel {
						cancel()
					}
					return operationalTurnResult{kind: OperationalApplied, record: written}
				},
				fault: fault,
			})
			if tc.cancel && turnCtx.Err() == nil {
				t.Fatal("the test did not cancel the turn context")
			}
			if result.kind != OperationalUnknown {
				t.Fatalf("unconfirmed rollback answer = %d, want OperationalUnknown", result.kind)
			}
			if rollbacks.Load() != 1 {
				t.Fatalf("ROLLBACK calls = %d, want 1", rollbacks.Load())
			}
			loaded, err := store.loadClaim(ctx, loadClaimQuery{claim: before.claim})
			if err != nil || !loaded.equal(before) {
				t.Fatalf("unconfirmed rollback changed the row: err=%v equal=%t", err, loaded.equal(before))
			}
		})
	}
}

// A turn that cannot acquire its checked connection is refused before it runs
// the step, rather than reported as a no-op or an applied write.
func TestOperationalTurnConnectionFailureIsRefused(t *testing.T) {
	connector := testSQLiteConnector{connectErr: errors.New("injected connection failure")}
	db := sql.OpenDB(connector)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close failed SQLite pool: %v", err)
		}
	})
	store := &sqliteClaimStore{db: db}
	qualifyCalls, stepCalls := 0, 0
	result := store.runOperationalTurn(context.Background(), operationalTurnSpec{
		op: OperationalAssign,
		qualify: func() error {
			qualifyCalls++
			return nil
		},
		step: func(claimWriter) operationalTurnResult {
			stepCalls++
			return operationalTurnResult{kind: OperationalNoChange}
		},
	})
	if result.kind != OperationalRefused || qualifyCalls != 1 || stepCalls != 0 {
		t.Fatalf("connection failure turn: kind=%d qualify=%d step=%d", result.kind, qualifyCalls, stepCalls)
	}
}

const (
	operationalEstablishKillRoot  = "RELIABLE_SUBMIT_OPERATIONAL_ESTABLISH_KILL_ROOT"
	operationalEstablishKillEvent = "RELIABLE_SUBMIT_OPERATIONAL_ESTABLISH_KILL_EVENT"
	operationalEstablishKillPhase = "RELIABLE_SUBMIT_OPERATIONAL_ESTABLISH_KILL_PHASE"
)

type operationalEstablishCounts struct {
	objects, claims, grants int
	revision                int64
}

func operationalEstablishCountsAt(t *testing.T, db *sql.DB, root string) operationalEstablishCounts {
	t.Helper()
	ctx := context.Background()
	var out operationalEstablishCounts
	entries, err := os.ReadDir(filepath.Join(root, "objects", "v1"))
	if err != nil {
		t.Fatal(err)
	}
	out.objects = len(entries)
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM reliable_submit_claims`).Scan(&out.claims); err != nil {
		t.Fatal(err)
	}
	if out.claims == 1 {
		if err := db.QueryRowContext(ctx, `SELECT revision FROM reliable_submit_claims`).Scan(&out.revision); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.QueryRowContext(ctx, `SELECT coalesce(sum(granted_count),0) FROM reliable_submit_seal_use`).Scan(&out.grants); err != nil {
		t.Fatal(err)
	}
	return out
}

func operationalEstablishBorrowsOriginal(t *testing.T, c *OperationalCustody, base durableClaimRecord,
	keys PrivateReplayKeys, root string, wantRevision int64) {
	t.Helper()
	f := &operationalStoreFixture{t: t, root: root, c: c, base: base, keys: keys}
	var projection OperationalProjection
	status := f.borrow(c, base, func(_ *OperationalAccess, p OperationalProjection) { projection = p })
	if status != OperationalCurrent || projection.Revision() != wantRevision {
		t.Fatalf("recovered claim borrow: disposition=%d revision=%d, want %d", status, projection.Revision(), wantRevision)
	}
}

func operationalEstablishKillChild(t *testing.T, root string) {
	t.Helper()
	event, err := strconv.Atoi(os.Getenv(operationalEstablishKillEvent))
	if err != nil || event <= 0 {
		t.Fatalf("kill event = %q: %v", os.Getenv(operationalEstablishKillEvent), err)
	}
	phase := os.Getenv(operationalEstablishKillPhase)
	if phase != "before" && phase != "after" {
		t.Fatalf("kill phase = %q", phase)
	}
	ctx := context.Background()
	c, err := OpenProvisionedOperationalCustody(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	store := c.base.sqliteStore()
	token, ok := store.operationalAdmissionHint(ctx)
	if !ok || !token.Valid() {
		t.Fatal("child admission token is not enabled")
	}
	base, _ := syntheticReplayRecordFixture(t)
	keys := fixtureReplayKeys(t, 231)
	raw := operationalFixturePayload(t, base, keys, root)
	var writes atomic.Int32
	connector := testSQLiteConnector{dsn: store.dsn, exec: func(conn *testSQLiteConn, ctx context.Context, query string,
		args []driver.NamedValue, next func(context.Context, string, []driver.NamedValue) (driver.Result, error)) (driver.Result, error) {
		kind := sqliteOperationalWriteStatement(query)
		isWrite := kind == "begin-write" || kind == "change" || kind == "commit" && conn.modified
		var index int32
		if isWrite {
			index = writes.Add(1)
		}
		if isWrite && int(index) == event && phase == "before" {
			killTestProcess()
		}
		result, err := next(ctx, query, args)
		if err == nil {
			switch kind {
			case "begin-write":
				conn.modified = false
			case "change":
				conn.modified = true
			case "commit", "rollback":
				conn.modified = false
			}
		}
		if isWrite && int(index) == event && phase == "after" && err == nil {
			killTestProcess()
		}
		return result, err
	}}
	oldDB := store.db
	wrapped := sql.OpenDB(connector)
	wrapped.SetMaxOpenConns(sqliteDefaultMaxOpenConns)
	wrapped.SetMaxIdleConns(sqliteDefaultMaxOpenConns)
	store.db = wrapped
	check := c.EstablishOperational(ctx, base.claim, base.plan, keys, raw, token)
	if check.Disposition() != OperationalApplied {
		t.Fatalf("child establish disposition=%d reason=%d", check.Disposition(), check.Reason())
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := oldDB.Close(); err != nil {
		t.Fatal(err)
	}
}

// A kill at each write of the establishment that falls between the sealed
// original and the first claim commit must recover: the store reopens whole,
// a retry makes the single claim, and a claim already committed stays one.
func TestOperationalEstablishKilledAtEachWriteRecovers(t *testing.T) {
	if root := os.Getenv(operationalEstablishKillRoot); root != "" {
		operationalEstablishKillChild(t, root)
		return
	}
	ctx := context.Background()
	between := 0
	for event := 1; event <= 64; event++ {
		for _, phase := range []string{"before", "after"} {
			root := fixtureReplayRoot(t)
			f := newOperationalStoreFixture(t, root)
			base, keys, token := f.base, f.keys, f.token
			if err := f.c.Close(); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestOperationalEstablishKilledAtEachWriteRecovers$", "-test.v")
			cmd.Env = append(os.Environ(), operationalEstablishKillRoot+"="+root,
				operationalEstablishKillEvent+"="+strconv.Itoa(event), operationalEstablishKillPhase+"="+phase)
			out, err := cmd.CombinedOutput()
			if err == nil {
				if !bytes.Contains(out, []byte("--- PASS: TestOperationalEstablishKilledAtEachWriteRecovers")) {
					t.Fatalf("child for write %d %s passed without its result line:\n%s", event, phase, out)
				}
				if phase == "before" {
					if between == 0 {
						t.Fatal("no kill fell between the sealing of the original request and the first commit of the claim")
					}
					t.Logf("%d kills fell between the sealing of the original request and the first commit of the claim", between)
					return
				}
				t.Fatalf("child was not killed at write %d after:\n%s", event, out)
			}
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatalf("child was not killed at write %d %s: %v\n%s", event, phase, err, out)
			}
			c, err := OpenProvisionedOperationalCustody(ctx, root)
			if err != nil {
				t.Fatalf("after kill at write %d %s: open custody: %v", event, phase, err)
			}
			var integrity string
			if err := c.base.sqliteStore().db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
				_ = c.Close()
				t.Fatalf("after kill at write %d %s: integrity=%q err=%v", event, phase, integrity, err)
			}
			db := c.base.sqliteStore().db
			before := operationalEstablishCountsAt(t, db, root)
			fellBetween := before.objects > 0 && before.claims == 0
			t.Logf("kill at write %d %s: objects=%d claims=%d revision=%d grants=%d between=%t",
				event, phase, before.objects, before.claims, before.revision, before.grants, fellBetween)
			if before.claims == 0 {
				raw := operationalFixturePayload(t, base, keys, root)
				check := c.EstablishOperational(ctx, base.claim, base.plan, keys, raw, token)
				if check.Disposition() != OperationalApplied {
					_ = c.Close()
					t.Fatalf("after kill at write %d %s: retry establish disposition=%d reason=%d", event, phase, check.Disposition(), check.Reason())
				}
				after := operationalEstablishCountsAt(t, db, root)
				if after.claims != 1 || after.revision != 1 || after.objects != before.objects+1 || after.grants != before.grants+1 {
					_ = c.Close()
					t.Fatalf("after kill at write %d %s: retry state=%+v before=%+v", event, phase, after, before)
				}
				operationalEstablishBorrowsOriginal(t, c, base, keys, root, 1)
			} else if before.claims == 1 {
				if before.revision != 1 || before.objects != 1 || before.grants != 1 {
					_ = c.Close()
					t.Fatalf("after commit kill at write %d %s: state=%+v", event, phase, before)
				}
				raw := operationalFixturePayload(t, base, keys, root)
				check := c.EstablishOperational(ctx, base.claim, base.plan, keys, raw, token)
				if check.Disposition() != OperationalOccupied {
					_ = c.Close()
					t.Fatalf("after kill at write %d %s: retry establish disposition=%d reason=%d", event, phase, check.Disposition(), check.Reason())
				}
				after := operationalEstablishCountsAt(t, db, root)
				if after != before {
					_ = c.Close()
					t.Fatalf("after kill at write %d %s: occupied retry changed state: before=%+v after=%+v", event, phase, before, after)
				}
				operationalEstablishBorrowsOriginal(t, c, base, keys, root, 1)
			} else {
				_ = c.Close()
				t.Fatalf("after kill at write %d %s: claim count %d", event, phase, before.claims)
			}
			if err := c.Close(); err != nil {
				t.Fatalf("after kill at write %d %s: close custody: %v", event, phase, err)
			}
			if fellBetween {
				between++
			}
		}
	}
	t.Fatal("establishment did not reach its end within 64 writes")
}

const (
	operationalPublishKillRoot  = "RELIABLE_SUBMIT_OPERATIONAL_PUBLISH_KILL_ROOT"
	operationalPublishKillPoint = "RELIABLE_SUBMIT_OPERATIONAL_PUBLISH_KILL_POINT"
)

func operationalPublishKillChild(t *testing.T, root string) {
	t.Helper()
	point := os.Getenv(operationalPublishKillPoint)
	ctx := context.Background()
	c, err := OpenProvisionedOperationalCustody(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	store := c.base.sqliteStore()
	token, ok := store.operationalAdmissionHint(ctx)
	if !ok || !token.Valid() {
		t.Fatal("child admission token is not enabled")
	}
	base, _ := syntheticReplayRecordFixture(t)
	keys := fixtureReplayKeys(t, 231)
	raw := operationalFixturePayload(t, base, keys, root)
	switch point {
	case "before_final_name":
		// The sealed object is created directly at its final name, so there is
		// no earlier temporary name; kill before that create call.
		store.allocatorTest = &replayAllocatorTestHooks{
			begin: func(context.Context, *sql.Conn) error {
				killTestProcess()
				return errClaimStoreUnavailable
			},
		}
	case "before_first_byte":
		c.base.allocatorAfterCreate = func(fd int) {
			if err := unix.Fchmod(fd, 0o600); err != nil {
				t.Fatalf("chmod empty sealed file: %v", err)
			}
			killTestProcess()
		}
	case "after_partial_write":
		// The write loop has no callback between its writes; the short-write
		// fault leaves one byte and returns through no later durable write.
		c.base.testPublicationFault = replayPublicationWriteShortThenFail
	case "after_sealed_file":
		connector := testSQLiteConnector{dsn: store.dsn, exec: func(conn *testSQLiteConn, ctx context.Context, query string,
			args []driver.NamedValue, next func(context.Context, string, []driver.NamedValue) (driver.Result, error)) (driver.Result, error) {
			upper := strings.ToUpper(strings.Join(strings.Fields(query), " "))
			if strings.HasPrefix(upper, "INSERT INTO RELIABLE_SUBMIT_CLAIMS") {
				killTestProcess()
			}
			return next(ctx, query, args)
		}}
		oldDB := store.db
		wrapped := sql.OpenDB(connector)
		wrapped.SetMaxOpenConns(sqliteDefaultMaxOpenConns)
		wrapped.SetMaxIdleConns(sqliteDefaultMaxOpenConns)
		store.db = wrapped
		defer func() {
			if closeErr := oldDB.Close(); closeErr != nil {
				t.Errorf("close old SQLite pool: %v", closeErr)
			}
		}()
	default:
		t.Fatalf("kill point = %q", point)
	}
	check := c.EstablishOperational(ctx, base.claim, base.plan, keys, raw, token)
	if point == "after_partial_write" {
		if check.Disposition() != OperationalRefused {
			t.Fatalf("partial publication returned disposition=%d reason=%d", check.Disposition(), check.Reason())
		}
		killTestProcess()
	}
	t.Fatalf("child for %s was not killed: disposition=%d reason=%d", point, check.Disposition(), check.Reason())
}

// The sealed original is created at its final name and then written before the
// claim commits. A kill before creation, before its first byte, after one
// partial byte, or after the complete sealed file leaves the store recoverable:
// it opens again, a retry makes the one claim pointing at a whole sealed file,
// and a leftover name counts against the shared 32-name limit until removed.
func TestOperationalEstablishKilledDuringSealedFilePublicationRecovers(t *testing.T) {
	if root := os.Getenv(operationalPublishKillRoot); root != "" {
		operationalPublishKillChild(t, root)
		return
	}
	ctx := context.Background()
	leftovers := map[string]int{
		"before_final_name":   0,
		"before_first_byte":   1,
		"after_partial_write": 1,
		"after_sealed_file":   1,
	}
	for _, point := range []string{"before_final_name", "before_first_byte", "after_partial_write", "after_sealed_file"} {
		t.Run(point, func(t *testing.T) {
			root := fixtureReplayRoot(t)
			f := newOperationalStoreFixture(t, root)
			base, keys, token := f.base, f.keys, f.token
			if err := f.c.Close(); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestOperationalEstablishKilledDuringSealedFilePublicationRecovers$", "-test.v")
			cmd.Env = append(os.Environ(), operationalPublishKillRoot+"="+root, operationalPublishKillPoint+"="+point)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatalf("child for %s was not killed by SIGKILL: %v\n%s", point, err, out)
			}
			c, err := OpenProvisionedOperationalCustody(ctx, root)
			if err != nil {
				t.Fatalf("after kill at %s: open custody: %v", point, err)
			}
			defer func() {
				if closeErr := c.Close(); closeErr != nil {
					t.Errorf("after kill at %s: close custody: %v", point, closeErr)
				}
			}()
			db := c.base.sqliteStore().db
			var integrity string
			if err := db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
				t.Fatalf("after kill at %s: integrity=%q err=%v", point, integrity, err)
			}
			dir := filepath.Join(root, "objects", "v1")
			entriesBefore, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entriesBefore) != leftovers[point] {
				t.Fatalf("after kill at %s: objects=%d, want %d", point, len(entriesBefore), leftovers[point])
			}
			if point == "before_first_byte" || point == "after_partial_write" || point == "after_sealed_file" {
				info, err := entriesBefore[0].Info()
				if err != nil {
					t.Fatal(err)
				}
				wantEmpty, wantOneByte, wantComplete := point == "before_first_byte", point == "after_partial_write", point == "after_sealed_file"
				if wantEmpty && info.Size() != 0 || wantOneByte && info.Size() != 1 || wantComplete && info.Size() <= 1 {
					t.Fatalf("after kill at %s: leftover size=%d", point, info.Size())
				}
			}
			before := operationalEstablishCountsAt(t, db, root)
			if before.claims != 0 || before.grants != 1 || before.objects != leftovers[point] || before.revision != 0 {
				t.Fatalf("after kill at %s: state=%+v", point, before)
			}
			raw := operationalFixturePayload(t, base, keys, root)
			check := c.EstablishOperational(ctx, base.claim, base.plan, keys, raw, token)
			if check.Disposition() != OperationalApplied {
				t.Fatalf("after kill at %s: retry disposition=%d reason=%d", point, check.Disposition(), check.Reason())
			}
			after := operationalEstablishCountsAt(t, db, root)
			if after.claims != 1 || after.revision != 1 || after.objects != before.objects+1 || after.grants != before.grants+1 {
				t.Fatalf("after kill at %s: retry state=%+v before=%+v", point, after, before)
			}
			record, err := c.base.store.loadClaim(ctx, loadClaimQuery{claim: base.claim})
			if err != nil {
				t.Fatal(err)
			}
			published, err := c.base.checkPublishedRef(ctx, base.claim, base.plan, keys, record.replay)
			if err != nil || !bytes.Equal(published, raw) {
				t.Fatalf("after kill at %s: claim does not point at its whole sealed file: %v", point, err)
			}
			operationalEstablishBorrowsOriginal(t, c, base, keys, root, 1)
			if len(entriesBefore) == 1 && record.replay.ref == "objects/v1/"+entriesBefore[0].Name() {
				t.Fatalf("after kill at %s: retry claim points at the leftover file", point)
			}
			if point != "before_first_byte" {
				return
			}
			leftover := entriesBefore[0].Name()
			entriesAfter, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			used := map[string]bool{}
			for _, entry := range entriesAfter {
				used[entry.Name()] = true
			}
			for n := 1; len(used) < 32; n++ {
				name := fmt.Sprintf("%064x", n)
				if used[name] {
					continue
				}
				if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
					t.Fatal(err)
				}
				used[name] = true
			}
			other := base
			other.claim = mustPrivateClaimID(t, base.claim.caller, mustPrivateSubmitKeyRef(t, bytes.Repeat([]byte{0x7d}, 32)))
			otherRaw := operationalFixturePayload(t, other, keys, root)
			if got := c.EstablishOperational(ctx, other.claim, other.plan, keys, otherRaw, token).Disposition(); got != OperationalRefused {
				t.Fatalf("leftover was not counted at the 32-name limit: disposition=%d", got)
			}
			entriesAfter, err = os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entriesAfter) != 32 {
				t.Fatalf("refused capacity attempt changed names: %d", len(entriesAfter))
			}
			if err := os.Remove(filepath.Join(dir, leftover)); err != nil {
				t.Fatal(err)
			}
			if got := c.EstablishOperational(ctx, other.claim, other.plan, keys, otherRaw, token).Disposition(); got != OperationalApplied {
				t.Fatalf("after removing the leftover the request did not apply: disposition=%d", got)
			}
			otherRecord, err := c.base.store.loadClaim(ctx, loadClaimQuery{claim: other.claim})
			if err != nil {
				t.Fatal(err)
			}
			otherPublished, err := c.base.checkPublishedRef(ctx, other.claim, other.plan, keys, otherRecord.replay)
			if err != nil || !bytes.Equal(otherPublished, otherRaw) {
				t.Fatalf("claim after removing the leftover does not point at its whole sealed file: %v", err)
			}
		})
	}
}
