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
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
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
	if err := db.QueryRow("PRAGMA integrity_check").Scan(&check); err != nil || check != "ok" {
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
				if err := errors.Join(beginImmediate(context.Background(), conn), sqliteIntegrityCheck(context.Background(), conn),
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
		if err := sqliteIntegrityCheck(ctx, conn); err != nil || size() != 1<<20 {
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

// worksAgain reports whether the store gives a connection out again. Each
// refusal may cost one connection of the pool that has read the log.
func worksAgain(store *sqliteClaimStore) error {
	var err error
	for range sqliteDefaultMaxOpenConns + 1 {
		var conn *sql.Conn
		if conn, err = store.checkedConn(context.Background()); err == nil {
			return conn.Close()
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
