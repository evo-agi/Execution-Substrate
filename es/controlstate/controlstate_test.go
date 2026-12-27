package controlstate

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"math/rand"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	egscontract "execution-substrate/egs/contract"
)

// newFolder makes a folder ES's user owns with mode 0700, as state.dir
// names one.
func newFolder(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func initAt(t *testing.T, dir string, trustFloor int64) (Installation, Floor) {
	t.Helper()
	installation, floor, err := Init(context.Background(), dir, trustFloor)
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	return installation, floor
}

func openAt(t *testing.T, dir string) Store {
	t.Helper()
	store, err := Open(context.Background(), dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func floorOf(t *testing.T, store Store) Floor {
	t.Helper()
	floor, err := store.Floor(context.Background(), FloorTrustSequence)
	if err != nil {
		t.Fatalf("read the floor: %v", err)
	}
	return floor
}

// conformance is the port's suite: every backend of Store passes it. open
// gives a fresh store whose trust floor is 0 at revision 1, and reopen the
// same store again after it was closed.
type conformance struct {
	open   func(t *testing.T) (store Store, reopen func(t *testing.T) Store)
	digest [32]byte
}

func (c conformance) run(t *testing.T) {
	ctx := context.Background()
	digest := func(b byte) [32]byte { var d [32]byte; d[0] = b; return d }

	t.Run("a higher value is stored with its digest and kept across a reopen", func(t *testing.T) {
		store, reopen := c.open(t)
		raised, err := store.RaiseFloor(ctx, FloorTrustSequence, 1, 5, digest(1))
		if err != nil {
			t.Fatal(err)
		}
		want := Floor{Value: 5, Digest: digest(1), DigestKnown: true, Revision: 2, Epoch: 1}
		if raised != want {
			t.Fatalf("raise returned %+v, want %+v", raised, want)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		if got := floorOf(t, reopen(t)); got != want {
			t.Fatalf("after a reopen the floor is %+v, want %+v", got, want)
		}
	})

	t.Run("a writer with a stale revision is refused and changes nothing", func(t *testing.T) {
		store, _ := c.open(t)
		if _, err := store.RaiseFloor(ctx, FloorTrustSequence, 1, 5, digest(1)); err != nil {
			t.Fatal(err)
		}
		got, err := store.RaiseFloor(ctx, FloorTrustSequence, 1, 9, digest(2))
		if !errors.Is(err, ErrStale) {
			t.Fatalf("a raise at revision 1 after revision 2: %v", err)
		}
		if want := (Floor{Value: 5, Digest: digest(1), DigestKnown: true, Revision: 2, Epoch: 1}); got != want || floorOf(t, store) != want {
			t.Fatalf("the refused raise returned %+v and left %+v, want %+v", got, floorOf(t, store), want)
		}
	})

	t.Run("a value that is not higher is refused and changes nothing", func(t *testing.T) {
		store, _ := c.open(t)
		if _, err := store.RaiseFloor(ctx, FloorTrustSequence, 1, 5, digest(1)); err != nil {
			t.Fatal(err)
		}
		for _, value := range []int64{5, 4, 0} {
			if _, err := store.RaiseFloor(ctx, FloorTrustSequence, 2, value, digest(3)); !errors.Is(err, ErrNotHigher) {
				t.Fatalf("a raise to %d over 5: %v", value, err)
			}
		}
		if want := (Floor{Value: 5, Digest: digest(1), DigestKnown: true, Revision: 2, Epoch: 1}); floorOf(t, store) != want {
			t.Fatalf("refused raises left %+v, want %+v", floorOf(t, store), want)
		}
	})

	t.Run("of two writers at one revision exactly one wins", func(t *testing.T) {
		store, _ := c.open(t)
		var wg sync.WaitGroup
		errs := make([]error, 8)
		for i := range errs {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				_, errs[i] = store.RaiseFloor(ctx, FloorTrustSequence, 1, int64(10+i), digest(byte(i)))
			}(i)
		}
		wg.Wait()
		won := -1
		for i, err := range errs {
			switch {
			case err == nil && won >= 0:
				t.Fatalf("writers %d and %d both raised the floor at revision 1", won, i)
			case err == nil:
				won = i
			case !errors.Is(err, ErrStale) && !errors.Is(err, ErrNotHigher):
				t.Fatalf("writer %d: %v", i, err)
			}
		}
		if won < 0 {
			t.Fatal("no writer raised the floor")
		}
		if got := floorOf(t, store); got.Value != int64(10+won) || got.Digest != digest(byte(won)) || got.Revision != 2 {
			t.Fatalf("the floor is %+v after writer %d won", got, won)
		}
	})

	t.Run("a confirm writes the floor again with only its revision raised and keeps it across a reopen", func(t *testing.T) {
		store, reopen := c.open(t)
		if _, err := store.RaiseFloor(ctx, FloorTrustSequence, 1, 5, digest(1)); err != nil {
			t.Fatal(err)
		}
		confirmed, err := store.ConfirmFloor(ctx, FloorTrustSequence, 2)
		if err != nil {
			t.Fatal(err)
		}
		want := Floor{Value: 5, Digest: digest(1), DigestKnown: true, Revision: 3, Epoch: 1}
		if confirmed != want || floorOf(t, store) != want {
			t.Fatalf("the confirm returned %+v and left %+v, want %+v", confirmed, floorOf(t, store), want)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		if got := floorOf(t, reopen(t)); got != want {
			t.Fatalf("after a reopen the floor is %+v, want %+v", got, want)
		}
	})

	t.Run("a confirm of a floor that names no digest leaves it naming none", func(t *testing.T) {
		store, _ := c.open(t)
		confirmed, err := store.ConfirmFloor(ctx, FloorTrustSequence, 1)
		if want := (Floor{Value: 0, Revision: 2, Epoch: 1}); err != nil || confirmed != want || floorOf(t, store) != want {
			t.Fatalf("the confirm returned %+v, %v and left %+v, want %+v", confirmed, err, floorOf(t, store), want)
		}
		if _, err := store.RaiseFloor(ctx, FloorTrustSequence, 2, 1, digest(4)); err != nil {
			t.Fatalf("a raise after the confirm: %v", err)
		}
	})

	t.Run("a confirm at a stale revision is refused and changes nothing", func(t *testing.T) {
		store, _ := c.open(t)
		if _, err := store.RaiseFloor(ctx, FloorTrustSequence, 1, 5, digest(1)); err != nil {
			t.Fatal(err)
		}
		want := Floor{Value: 5, Digest: digest(1), DigestKnown: true, Revision: 2, Epoch: 1}
		for _, revision := range []int64{1, 3} {
			if _, err := store.ConfirmFloor(ctx, FloorTrustSequence, revision); !errors.Is(err, ErrStale) {
				t.Fatalf("a confirm at revision %d of a floor at revision 2: %v", revision, err)
			}
		}
		if got := floorOf(t, store); got != want {
			t.Fatalf("refused confirms left %+v, want %+v", got, want)
		}
	})

	t.Run("a confirm whose context has ended writes nothing", func(t *testing.T) {
		store, _ := c.open(t)
		ended, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := store.ConfirmFloor(ended, FloorTrustSequence, 1); err == nil {
			t.Fatal("a confirm on an ended context was stored")
		}
		if got := floorOf(t, store); got.Revision != 1 {
			t.Fatalf("a refused confirm left revision %d", got.Revision)
		}
	})

	t.Run("a closed store answers nothing", func(t *testing.T) {
		store, _ := c.open(t)
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		if err := store.Close(); err != nil {
			t.Fatalf("a second close: %v", err)
		}
		if _, err := store.Floor(ctx, FloorTrustSequence); !errors.Is(err, ErrClosed) {
			t.Fatalf("read after close: %v", err)
		}
		if _, err := store.RaiseFloor(ctx, FloorTrustSequence, 1, 5, digest(1)); !errors.Is(err, ErrClosed) {
			t.Fatalf("raise after close: %v", err)
		}
		if _, err := store.Installation(ctx); !errors.Is(err, ErrClosed) {
			t.Fatalf("installation after close: %v", err)
		}
		if _, err := store.ConfirmFloor(ctx, FloorTrustSequence, 1); !errors.Is(err, ErrClosed) {
			t.Fatalf("confirm after close: %v", err)
		}
	})
}

func TestSQLiteStorePassesTheConformanceSuite(t *testing.T) {
	conformance{open: func(t *testing.T) (Store, func(t *testing.T) Store) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		return openAt(t, dir), func(t *testing.T) Store { return openAt(t, dir) }
	}}.run(t)
}

func TestInitMakesANewInstallationWithTheGivenFloor(t *testing.T) {
	dir := newFolder(t)
	installation, floor := initAt(t, dir, 7)
	if installation.ID == [32]byte{} || installation.Epoch != 1 {
		t.Fatalf("init made installation %x epoch %d", installation.ID, installation.Epoch)
	}
	if want := (Floor{Value: 7, Revision: 1, Epoch: 1}); floor != want {
		t.Fatalf("init made floor %+v, want %+v", floor, want)
	}
	path := filepath.Join(dir, "es-state.sqlite3")
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("the database file %s: %v", path, err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("the database file has mode %v, want 0600", info.Mode().Perm())
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	var storedApplicationID, storedVersion int64
	if err := db.QueryRow(`PRAGMA application_id`).Scan(&storedApplicationID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&storedVersion); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if storedApplicationID != 0x45535354 || storedVersion != 1 {
		t.Fatalf("the database has application ID 0x%x and format %d, want 0x45535354 and format 1", storedApplicationID, storedVersion)
	}
	store := openAt(t, dir)
	stored, err := store.Installation(context.Background())
	if err != nil || stored != installation {
		t.Fatalf("stored installation %+v (%v), want %+v", stored, err, installation)
	}
	if got := floorOf(t, store); got != floor {
		t.Fatalf("stored floor %+v, want %+v", got, floor)
	}

	other := newFolder(t)
	again, _ := initAt(t, other, 0)
	if again.ID == installation.ID {
		t.Fatal("two installations drew the same ID")
	}
}

func TestInitRefusesAFolderThatHoldsADatabaseOrOneOfItsFiles(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	before, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Init(ctx, dir, 5); !errors.Is(err, ErrExists) {
		t.Fatalf("init over a database: %v", err)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, FileName)); string(after) != string(before) {
		t.Fatal("a refused init changed the database")
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		t.Run(suffix, func(t *testing.T) {
			dir := newFolder(t)
			if err := os.WriteFile(filepath.Join(dir, FileName+suffix), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := Init(ctx, dir, 0); !errors.Is(err, ErrExists) {
				t.Fatalf("init beside a left %s file: %v", suffix, err)
			}
			if _, err := os.Lstat(filepath.Join(dir, FileName)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("a refused init left a database")
			}
		})
	}
	if _, _, err := Init(ctx, newFolder(t), -1); err == nil {
		t.Fatal("init accepted a negative floor")
	}
}

func TestInitReportsAnUnavailableStateFolder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can use a folder whatever its mode")
	}
	ctx := context.Background()
	for _, test := range []struct {
		name string
		mode fs.FileMode
	}{
		{"mode 0600, without search permission", 0o600},
		{"mode 0500, without write permission", 0o500},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := newFolder(t)
			if err := os.Chmod(dir, test.mode); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
			_, _, err := Init(ctx, dir, 0)
			t.Logf("init in a folder with %s: %v", test.name, err)
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("init in a folder with %s: %v, want ErrUnavailable", test.name, err)
			}
		})
	}
}

// A failed Init leaves no file behind, so the next es state init can run:
// here the schema write fails because the context is already cancelled.
func TestAFailedInitLeavesNoDatabaseFile(t *testing.T) {
	dir := newFolder(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := Init(ctx, dir, 0); err == nil {
		t.Fatal("init with a cancelled context succeeded")
	}
	for _, name := range databaseFiles(filepath.Join(dir, FileName)) {
		if _, err := os.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("a failed init left %s: %v", name, err)
		}
	}
	initAt(t, dir, 0)
}

type writeFault struct {
	calls   int
	queries []string
}

// failWriteAt replaces execWrite so that the nth write returns failure, and
// records every write attempted.
func failWriteAt(t *testing.T, nth int, failure error) *writeFault {
	t.Helper()
	previous := execWrite
	fault := &writeFault{}
	execWrite = func(ctx context.Context, tx *sql.Tx, query string, args ...any) (sql.Result, error) {
		fault.calls++
		fault.queries = append(fault.queries, query)
		if fault.calls == nth {
			return nil, failure
		}
		return previous(ctx, tx, query, args...)
	}
	t.Cleanup(func() { execWrite = previous })
	return fault
}

// Init returns the error of a write that fails inside its schema
// transaction after the database is open, and removes the database files
// as a failed init does, so the next init can run.
func TestInitReportsAWriteThatFailsAndRemovesTheDatabase(t *testing.T) {
	ctx := context.Background()
	failure := errors.New("the write failed")
	type writeCase struct{ name, query string }
	writes := []writeCase{}
	for _, object := range schema {
		writes = append(writes, writeCase{"schema object " + object.name, object.sql})
	}
	writes = append(writes,
		writeCase{"the installation row", `INSERT INTO es_installation (singleton, installation_id, epoch) VALUES (1, ?, 1)`},
		writeCase{"the floor row", `INSERT INTO es_floor (name, value, digest, revision, epoch) VALUES (?, ?, NULL, 1, 1)`},
		writeCase{"the application ID", fmt.Sprintf("PRAGMA application_id = %d", applicationID)},
		writeCase{"the schema version", fmt.Sprintf("PRAGMA user_version = %d", schemaVersion)},
	)
	for i, test := range writes {
		t.Run(test.name, func(t *testing.T) {
			dir := newFolder(t)
			fault := failWriteAt(t, i+1, failure)
			installation, floor, err := Init(ctx, dir, 7)
			t.Logf("init with write %d (%s) failing: %v", i+1, test.name, err)
			if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), failure.Error()) {
				t.Fatalf("init with write %d failing: %v, want ErrUnavailable naming %q", i+1, err, failure)
			}
			if installation != (Installation{}) || floor != (Floor{}) {
				t.Fatalf("init refused but returned installation %+v and floor %+v", installation, floor)
			}
			if fault.calls != i+1 || len(fault.queries) != i+1 {
				t.Fatalf("init attempted %d writes, want %d", fault.calls, i+1)
			}
			if fault.queries[i] != test.query {
				t.Fatalf("init's failed write was %q, want %q", fault.queries[i], test.query)
			}
			requireAbsent(t, dir, "", "-wal", "-shm", "-journal")
			if _, _, err := Init(ctx, dir, 7); err != nil {
				t.Fatalf("init after the failed write: %v", err)
			}
		})
	}
}

// Restore returns the error of either write that fails inside its
// transaction after the database is open, and leaves the database at its
// older installation and floor.
func TestRestoreReportsAWriteThatFailsAndChangesNothing(t *testing.T) {
	ctx := context.Background()
	failure := errors.New("the write failed")
	for i, test := range []struct{ name, query string }{
		{"the epoch write", restoreEpochSQL},
		{"the floor write", restoreFloorSQL},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := newFolder(t)
			installation, floor := initAt(t, dir, 5)
			beforeFloor, beforeInstallation := fileAlone(t, dir)
			if beforeFloor != floor || beforeInstallation != installation {
				t.Fatalf("before the restore the file holds %+v %+v, want %+v %+v",
					beforeFloor, beforeInstallation, floor, installation)
			}
			fault := failWriteAt(t, i+1, failure)
			gotBefore, gotAfter, gotInstallation, err := Restore(ctx, dir, 9)
			t.Logf("restore with %s failing: %v", test.name, err)
			if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), failure.Error()) {
				t.Fatalf("restore with %s failing: %v, want ErrUnavailable naming %q", test.name, err, failure)
			}
			if gotBefore != (Floor{}) || gotAfter != (Floor{}) || gotInstallation != (Installation{}) {
				t.Fatalf("restore refused but returned before %+v after %+v installation %+v", gotBefore, gotAfter, gotInstallation)
			}
			if fault.calls != i+1 || len(fault.queries) != i+1 {
				t.Fatalf("restore attempted %d writes, want %d", fault.calls, i+1)
			}
			if fault.queries[i] != test.query {
				t.Fatalf("restore's failed write was %q, want %q", fault.queries[i], test.query)
			}
			afterFloor, afterInstallation := fileAlone(t, dir)
			if afterFloor != beforeFloor || afterInstallation != beforeInstallation {
				t.Fatalf("a failed restore left %+v %+v, want %+v %+v",
					afterFloor, afterInstallation, beforeFloor, beforeInstallation)
			}
			store := openAt(t, dir)
			if got := floorOf(t, store); got != beforeFloor {
				t.Fatalf("a failed restore left the floor %+v, want %+v", got, beforeFloor)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			_, after, restored, err := Restore(ctx, dir, 9)
			if err != nil {
				t.Fatalf("restore after the failed write: %v", err)
			}
			if after.Value != 9 || restored.Epoch != beforeInstallation.Epoch+1 {
				t.Fatalf("a later restore left %+v epoch %d, want value 9 and epoch %d",
					after, restored.Epoch, beforeInstallation.Epoch+1)
			}
		})
	}
}

// Init returns the error of the folder sync that fails after it wrote the
// database, with no installation or floor returned.
func TestInitReportsAFolderSyncThatFails(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	previous := syncFolder
	failure := errors.New("the folder sync failed")
	calls := 0
	calledDir := ""
	syncFolder = func(path string) error {
		calls++
		calledDir = path
		return fmt.Errorf("%w: %v: %s", ErrUnavailable, failure, path)
	}
	t.Cleanup(func() { syncFolder = previous })
	installation, floor, err := Init(ctx, dir, 7)
	t.Logf("init with the folder sync failing: %v", err)
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), failure.Error()) {
		t.Fatalf("init with the folder sync failing: %v, want ErrUnavailable naming %q", err, failure)
	}
	if installation != (Installation{}) || floor != (Floor{}) {
		t.Fatalf("init refused but returned installation %+v and floor %+v", installation, floor)
	}
	if calls != 1 || calledDir != dir {
		t.Fatalf("syncFolder was called %d times, last for %q, want once for %q", calls, calledDir, dir)
	}
	wantAdvice := "the new database files are still in " + dir + "; remove them before you run es state init again: "
	if !strings.Contains(err.Error(), wantAdvice) {
		t.Fatalf("init with the folder sync failing: %v, want the advice %q", err, wantAdvice)
	}
	if _, statErr := os.Lstat(filepath.Join(dir, FileName)); statErr != nil {
		t.Fatalf("init with the folder sync failing did not leave the database file %s: %v", FileName, statErr)
	}
	if _, _, againErr := Init(ctx, dir, 7); !errors.Is(againErr, ErrExists) {
		t.Fatalf("init after a failed folder sync = %v, want %v until the files are removed", againErr, ErrExists)
	}
}

func TestSyncFolderReportsAFolderItCannotOpen(t *testing.T) {
	if err := syncFolder(filepath.Join(t.TempDir(), "missing")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("syncFolder of a missing folder: %v, want ErrUnavailable", err)
	}
}

// The connection Open gives runs with the settings the floor's rules rest
// on, read here from outside the code that sets them: an exclusive lock, so
// one ES at a time; a rollback journal (DELETE) with synchronous FULL, so a
// floor stored before use is in the database file itself and survives a
// power loss; fullfsync and checkpoint_fullfsync, so that on macOS each
// sync is F_FULLFSYNC (RT5-2, red-team 05 of ES #160); and no trusted
// schema and no busy timeout, so a held database is refused at once.
func TestOpenRunsWithTheDurableExclusiveSettings(t *testing.T) {
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir).(*sqliteStore)
	for name, want := range map[string]string{"locking_mode": "exclusive", "journal_mode": "delete", "synchronous": "2",
		"fullfsync": "1", "checkpoint_fullfsync": "1", "trusted_schema": "0", "busy_timeout": "0"} {
		var got string
		if err := store.conn.QueryRowContext(context.Background(), "PRAGMA "+name).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if strings.ToLower(got) != want {
			t.Fatalf("PRAGMA %s = %q, want %q", name, got, want)
		}
	}
}

// RT5-2: settle refuses a connection that lacks any one of those settings,
// so a driver that drops one of dsn's pragmas cannot open the database.
// Each case opens the database with dsn's pragmas but one of them set the
// other way, and settle must answer ErrUnavailable naming that setting.
func TestSettleRefusesAConnectionWithoutADurableSetting(t *testing.T) {
	for _, test := range []struct{ pragma, other, refusal string }{
		{"locking_mode(EXCLUSIVE)", "locking_mode(NORMAL)", `PRAGMA locking_mode is "normal", not "exclusive"`},
		{"journal_mode(DELETE)", "journal_mode(TRUNCATE)", `PRAGMA journal_mode is "truncate", not "delete"`},
		{"synchronous(FULL)", "synchronous(NORMAL)", `PRAGMA synchronous is "1", not "2"`},
		{"fullfsync(ON)", "fullfsync(OFF)", `PRAGMA fullfsync is "0", not "1"`},
		{"checkpoint_fullfsync(ON)", "checkpoint_fullfsync(OFF)", `PRAGMA checkpoint_fullfsync is "0", not "1"`},
		{"trusted_schema(OFF)", "trusted_schema(ON)", `PRAGMA trusted_schema is "1", not "0"`},
	} {
		t.Run(test.pragma, func(t *testing.T) {
			ctx := context.Background()
			uri, err := url.Parse(dsn(filepath.Join(newFolder(t), FileName)))
			if err != nil {
				t.Fatal(err)
			}
			query := uri.Query()
			pragmas, found := query["_pragma"], false
			for i, pragma := range pragmas {
				if pragma == test.pragma {
					pragmas[i], found = test.other, true
				}
			}
			if !found {
				t.Fatalf("dsn has no pragma %s: %v", test.pragma, pragmas)
			}
			uri.RawQuery = query.Encode()
			db, err := sql.Open("sqlite", uri.String())
			if err != nil {
				t.Fatal(err)
			}
			conn, err := db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			store := &sqliteStore{db: db, conn: conn}
			defer store.Close()
			if err := store.settle(ctx); !errors.Is(err, ErrUnavailable) || !strings.HasSuffix(err.Error(), ": "+test.refusal) {
				t.Fatalf("settle with %s: %v, want ErrUnavailable with %q", test.other, err, test.refusal)
			}
		})
	}
}

func TestASettleWhoseBeginFailsReportsTheDatabaseHeld(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	db, err := sql.Open("sqlite", dsn(filepath.Join(dir, FileName)))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	store := &sqliteStore{db: db, conn: conn}
	defer store.Close()
	openAt(t, dir)
	if err := store.settle(ctx); !errors.Is(err, ErrHeld) {
		t.Fatalf("settle beside an open store: %v, want ErrHeld", err)
	}
}

func TestOpenRefusesAMissingDatabase(t *testing.T) {
	if _, err := Open(context.Background(), newFolder(t)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("open of an empty folder: %v", err)
	}
}

// The database path is built as a file URI, so characters in state.dir that
// a URI reads as syntax, such as a space, '?' or '#', still name the folder.
func TestTheStateFolderPathIsNotReadAsAURI(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state ?#%")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	installation, floor := initAt(t, dir, 3)
	store := openAt(t, dir)
	stored, err := store.Installation(context.Background())
	if err != nil || stored != installation {
		t.Fatalf("stored installation %+v (%v), want %+v", stored, err, installation)
	}
	if got := floorOf(t, store); got != floor {
		t.Fatalf("stored floor %+v, want %+v", got, floor)
	}
}

func TestOpenAndInitRefuseAnUnsafeFolder(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o750); err != nil {
		t.Fatal(err)
	}
	real := newFolder(t)
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{
		"a folder its group can enter": open,
		"a link to a folder":           link,
		"a file":                       file,
		"a missing folder":             filepath.Join(base, "missing"),
		"a relative path":              "state",
		"a path with a trailing slash": real + "/",
		"a path with a dot-dot part":   filepath.Join(base, "x") + "/../open",
		"an empty path":                "",
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := Init(ctx, dir, 0); !errors.Is(err, ErrUnsafe) {
				t.Fatalf("init: %v", err)
			}
			if _, err := Open(ctx, dir); !errors.Is(err, ErrUnsafe) {
				t.Fatalf("open: %v", err)
			}
		})
	}
	t.Run("a relative path that names an existing folder", func(t *testing.T) {
		base := t.TempDir()
		if err := os.Mkdir(filepath.Join(base, "state"), 0o700); err != nil {
			t.Fatal(err)
		}
		t.Chdir(base)
		if _, _, err := Init(ctx, "state", 0); !errors.Is(err, ErrUnsafe) {
			t.Fatalf("init with a relative path that exists: %v", err)
		}
		if _, err := Open(ctx, "state"); !errors.Is(err, ErrUnsafe) {
			t.Fatalf("open with a relative path that exists: %v", err)
		}
		requireAbsent(t, "state", "", "-journal")
	})
}

func TestAnUnreadableStateFolderIsUnavailable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a folder to which it has no permission")
	}
	ctx := context.Background()
	t.Run("the folder", func(t *testing.T) {
		base := t.TempDir()
		dir := filepath.Join(base, "state")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		initAt(t, dir, 0)
		if err := os.Chmod(base, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(base, 0o700) })
		if _, err := Open(ctx, dir); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("open below an unreadable folder: %v, want ErrUnavailable", err)
		}
	})
	t.Run("the database file", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		if err := os.Chmod(dir, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		if _, err := Open(ctx, dir); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("open of a database file in an unreadable folder: %v, want ErrUnavailable", err)
		}
	})
}

// statInfo is what Lstat gives for a file with these owner and mode bits.
type statInfo struct {
	mode fs.FileMode
	sys  any
}

func (i statInfo) Name() string       { return FileName }
func (i statInfo) Size() int64        { return 0 }
func (i statInfo) Mode() fs.FileMode  { return i.mode }
func (i statInfo) ModTime() time.Time { return time.Time{} }
func (i statInfo) IsDir() bool        { return i.mode.IsDir() }
func (i statInfo) Sys() any           { return i.sys }

// The owner rule itself, without root: a file or folder of another user is
// refused whatever its mode. TestOpenInitAndRestoreRefuseAFolderOrFileOfAnotherUser
// checks that Open, Init and Restore apply it, as root.
func TestOwnerAndModeRefuseAnotherUser(t *testing.T) {
	me := uint32(os.Geteuid())
	for _, test := range []struct {
		name string
		info statInfo
		want string
	}{
		{"ES's user, mode 0600", statInfo{0o600, &syscall.Stat_t{Uid: me}}, ""},
		{"ES's user, a folder with mode 0700", statInfo{fs.ModeDir | 0o700, &syscall.Stat_t{Uid: me}}, ""},
		{"another user, mode 0600", statInfo{0o600, &syscall.Stat_t{Uid: me + 1}}, "belongs to user"},
		{"another user, a folder with mode 0700", statInfo{fs.ModeDir | 0o700, &syscall.Stat_t{Uid: me + 1}}, "belongs to user"},
		{"no owner to read", statInfo{0o600, nil}, "cannot read the owner"},
		{"ES's user, mode 0640", statInfo{0o640, &syscall.Stat_t{Uid: me}}, "its group and others must have no access"},
		{"ES's user, mode 0601", statInfo{0o601, &syscall.Stat_t{Uid: me}}, "its group and others must have no access"},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := checkOwnerAndMode("/state/"+FileName, test.info)
			if test.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, ErrUnsafe) || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("got %v, want ErrUnsafe saying %q", err, test.want)
			}
		})
	}
}

func TestOpenRefusesAnUnsafeDatabaseFile(t *testing.T) {
	for name, spoil := range map[string]func(t *testing.T, dir string){
		"readable by its group": func(t *testing.T, dir string) {
			if err := os.Chmod(filepath.Join(dir, FileName), 0o640); err != nil {
				t.Fatal(err)
			}
		},
		"with a second name": func(t *testing.T, dir string) {
			if err := os.Link(filepath.Join(dir, FileName), filepath.Join(dir, "copy")); err != nil {
				t.Fatal(err)
			}
		},
		"a link": func(t *testing.T, dir string) {
			path := filepath.Join(dir, FileName)
			if err := os.Rename(path, path+".real"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(path+".real", path); err != nil {
				t.Fatal(err)
			}
		},
		"a FIFO": func(t *testing.T, dir string) {
			path := filepath.Join(dir, FileName)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"beside a WAL file others can read": func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, FileName+"-wal"), nil, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Join(dir, FileName+"-wal"), 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"beside a shared-memory file others can read": func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, FileName+"-shm"), nil, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Join(dir, FileName+"-shm"), 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"beside a rollback journal others can read": func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, FileName+"-journal"), nil, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Join(dir, FileName+"-journal"), 0o644); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := newFolder(t)
			initAt(t, dir, 0)
			spoil(t, dir)
			err := openWithin(t, dir, 30*time.Second)
			t.Logf("open: %v", err)
			if !errors.Is(err, ErrUnsafe) {
				t.Fatalf("open: %v", err)
			}
		})
	}
}

// openWithin opens the database in dir and closes it again, and fails the
// test when Open does not return within limit: a FIFO or a device that got
// past the file checks could block the open.
func openWithin(t *testing.T, dir string, limit time.Duration) error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		store, err := Open(context.Background(), dir)
		if err == nil {
			_ = store.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(limit):
		t.Fatalf("Open did not return within %s", limit)
		return nil
	}
}

// continueAsRoot reports whether the calling test may go on in this
// process. As root it may. Otherwise the same test runs again as root
// through passwordless sudo, as on the CI runner, and this run reports that
// result; without passwordless sudo the test skips itself.
func continueAsRoot(t *testing.T) bool {
	t.Helper()
	if os.Geteuid() == 0 {
		return true
	}
	if output, err := exec.Command("sudo", "-n", "true").CombinedOutput(); err != nil {
		t.Skipf("needs root or passwordless sudo to give a file or folder another owner: %v: %s", err, strings.TrimSpace(string(output)))
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	output, err := exec.Command("sudo", "-n", self, "-test.run", "^"+t.Name()+"$", "-test.v", "-test.count=1").CombinedOutput()
	t.Logf("the same test as root:\n%s", output)
	if err != nil {
		t.Fatalf("the test failed as root: %v", err)
	}
	if !strings.Contains(string(output), "--- PASS: "+t.Name()) {
		t.Fatal("the test did not run as root")
	}
	return false
}

// Open, Init and Restore refuse a state folder or a database file of
// another user, whatever its mode: the owner rule as they apply it
// (checkFolder, checkFile). Giving a file or folder away needs root, so the
// test runs as root, through sudo where it was started without root.
func TestOpenInitAndRestoreRefuseAFolderOrFileOfAnotherUser(t *testing.T) {
	if !continueAsRoot(t) {
		return
	}
	ctx := context.Background()
	const nobody = 65534
	refused := func(t *testing.T, what string, err error) {
		t.Helper()
		if !errors.Is(err, ErrUnsafe) || !strings.Contains(err.Error(), fmt.Sprintf("belongs to user %d", nobody)) {
			t.Fatalf("%s: %v, want ErrUnsafe naming user %d", what, err, nobody)
		}
	}
	t.Run("the database file", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		if err := os.Chown(filepath.Join(dir, FileName), nobody, nobody); err != nil {
			t.Fatal(err)
		}
		_, err := Open(ctx, dir)
		refused(t, "open", err)
		_, _, _, err = Restore(ctx, dir, 5)
		refused(t, "restore", err)
	})
	t.Run("a file beside the database", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		wal := filepath.Join(dir, FileName+"-wal")
		if err := os.WriteFile(wal, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(wal, nobody, nobody); err != nil {
			t.Fatal(err)
		}
		_, err := Open(ctx, dir)
		refused(t, "open", err)
	})
	t.Run("the state folder", func(t *testing.T) {
		empty := newFolder(t)
		if err := os.Chown(empty, nobody, nobody); err != nil {
			t.Fatal(err)
		}
		_, _, err := Init(ctx, empty, 0)
		refused(t, "init", err)
		if _, err := os.Lstat(filepath.Join(empty, FileName)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("a refused init left a database: %v", err)
		}
		held := newFolder(t)
		initAt(t, held, 0)
		if err := os.Chown(held, nobody, nobody); err != nil {
			t.Fatal(err)
		}
		_, err = Open(ctx, held)
		refused(t, "open", err)
		_, _, _, err = Restore(ctx, held, 5)
		refused(t, "restore", err)
	})
}

// Open refuses a database that SQLite's quick check finds damaged. Here the
// count of fragmented bytes in the header of the floor table's page is
// wrong: the database still reads, and its kind, format, schema and rows
// are as they should be, so only the quick check refuses it.
func TestOpenRefusesADatabaseTheQuickCheckFindsDamaged(t *testing.T) {
	dir := newFolder(t)
	initAt(t, dir, 7)
	db, err := sql.Open("sqlite", filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	var pageSize, root int64
	if err := db.QueryRow(`PRAGMA page_size`).Scan(&pageSize); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT rootpage FROM sqlite_schema WHERE name = 'es_floor'`).Scan(&root); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if root < 2 {
		t.Fatalf("the floor table's page is %d", root)
	}
	file, err := os.OpenFile(filepath.Join(dir, FileName), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Byte 7 of a b-tree page's header counts its fragmented free bytes.
	header := make([]byte, 8)
	if _, err := file.ReadAt(header, (root-1)*pageSize); err != nil {
		t.Fatal(err)
	}
	if header[0] != 0x0d || header[7] != 0 {
		t.Fatalf("the floor table's page header is %x, not a table leaf with no fragments", header)
	}
	if _, err := file.WriteAt([]byte{9}, (root-1)*pageSize+7); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	err = openWithin(t, dir, 30*time.Second)
	if !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), "quick check: ") {
		t.Fatalf("open of a damaged database: %v, want ErrCorrupt from the quick check", err)
	}
}

// RT2-2 (red-team 02 of ES #160): a program of another process that only
// reads the database holds a lock that Open and Restore cannot take. They
// say so with ErrHeld, not with a write of unknown outcome, since neither
// has written anything, and the database is unchanged afterwards.
func TestAReaderInAnotherProcessMakesOpenAndRestoreReportTheDatabaseHeld(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 5)
	before, _ := fileAlone(t, dir)
	reader := startChild(t, "read", dir)
	_, err := Open(ctx, dir)
	_, _, _, restoreErr := Restore(ctx, dir, 9)
	_, lines := reader.kill(t)
	for name, err := range map[string]error{"open": err, "restore": restoreErr} {
		if !errors.Is(err, ErrHeld) || errors.Is(err, ErrCommitUnknown) {
			t.Fatalf("%s beside a reader in another process: %v, want ErrHeld (the reader wrote %q)", name, err, lines)
		}
	}
	store := openAt(t, dir)
	floor, err := store.Floor(ctx, FloorTrustSequence)
	if err != nil || floor != before {
		t.Fatalf("after the reader left the floor is %+v (%v), want %+v", floor, err, before)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestASecondProcessCannotOpenAHeldDatabase(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	first := openAt(t, dir)
	if _, err := Open(ctx, dir); !errors.Is(err, ErrHeld) {
		t.Fatalf("a second open while the first is open: %v", err)
	}
	if _, _, _, err := Restore(ctx, dir, 5); !errors.Is(err, ErrHeld) {
		t.Fatalf("a restore while ES has the database open: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	openAt(t, dir)
}

// rawExec changes the closed database file directly, as someone with the
// file's owner's rights can.
func rawExec(t *testing.T, dir, statement string) error {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec(statement)
	return err
}

// rawExecWithTriggerDropped runs statement with one trigger of the schema
// dropped, and puts the trigger back afterwards.
func rawExecWithTriggerDropped(t *testing.T, dir, trigger, statement string) error {
	t.Helper()
	original := schemaSQL(t, trigger)
	if err := rawExec(t, dir, "DROP TRIGGER "+trigger); err != nil {
		t.Fatal(err)
	}
	err := rawExec(t, dir, statement)
	if restoreErr := rawExec(t, dir, original); restoreErr != nil {
		t.Fatalf("restoring trigger %s: %v", trigger, restoreErr)
	}
	return err
}

func schemaSQL(t *testing.T, name string) string {
	t.Helper()
	for _, object := range schema {
		if object.name == name {
			return object.sql
		}
	}
	t.Fatalf("the schema has no object named %s", name)
	return ""
}

func TestTheDatabaseRefusesWritesThatBreakItsRules(t *testing.T) {
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir)
	if _, err := store.RaiseFloor(context.Background(), FloorTrustSequence, 1, 5, [32]byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	// A restore moves the installation to epoch 2, so that a lower epoch is
	// one the epoch's own CHECK allows.
	if _, _, _, err := Restore(context.Background(), dir, 0); err != nil {
		t.Fatal(err)
	}
	for name, statement := range map[string]string{
		"a lower floor":                           `UPDATE es_floor SET value = 4, revision = revision + 1`,
		"another digest at the same value":        `UPDATE es_floor SET digest = zeroblob(32), revision = revision + 1`,
		"a floor digest shorter than 32 bytes":    `UPDATE es_floor SET value = 6, digest = randomblob(31), revision = revision + 1`,
		"a floor digest longer than 32 bytes":     `UPDATE es_floor SET value = 6, digest = randomblob(33), revision = revision + 1`,
		"a revision that does not rise":           `UPDATE es_floor SET value = 6`,
		"a revision that jumps":                   `UPDATE es_floor SET value = 6, revision = revision + 2`,
		"a floor of an earlier epoch":             `UPDATE es_floor SET value = 6, revision = revision + 1, epoch = 1`,
		"a floor of a later epoch":                `UPDATE es_floor SET value = 6, revision = revision + 1, epoch = 3`,
		"a deleted floor":                         `DELETE FROM es_floor`,
		"a second floor row":                      `INSERT INTO es_floor (name, value, digest, revision, epoch) VALUES ('other', 0, NULL, 1, 2)`,
		"a lower epoch":                           `UPDATE es_installation SET epoch = 1`,
		"an epoch below one":                      `UPDATE es_installation SET epoch = 0`,
		"another installation ID":                 `UPDATE es_installation SET installation_id = randomblob(32)`,
		"a deleted installation":                  `DELETE FROM es_installation`,
		"a second installation":                   `INSERT INTO es_installation (singleton, installation_id, epoch) VALUES (2, randomblob(32), 2)`,
		"a floor made again by a replace":         `INSERT OR REPLACE INTO es_floor (name, value, digest, revision, epoch) VALUES ('egs_trust_sequence', 0, NULL, 1, 2)`,
		"an installation made again by a replace": `INSERT OR REPLACE INTO es_installation (singleton, installation_id, epoch) VALUES (1, randomblob(32), 2)`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := rawExec(t, dir, statement); err == nil {
				t.Fatalf("the database accepted %s", statement)
			}
		})
	}
	for name, test := range map[string]struct{ statement, want string }{
		"a changed installation singleton": {
			`UPDATE es_installation SET singleton = 2`,
			"the installation ID never changes and the epoch never goes down",
		},
		"a renamed floor": {
			`UPDATE es_floor SET name = 'other', revision = revision + 1`,
			"a floor only rises; at the same value it keeps its digest or loses it",
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := rawExec(t, dir, test.statement)
			t.Logf("%s: %v", name, err)
			if err == nil {
				t.Fatalf("the database accepted %s", test.statement)
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf("%s: %v, want a refusal naming %q", name, err, test.want)
			}
		})
	}
	reopened := openAt(t, dir)
	if got := floorOf(t, reopened); got.Value != 5 || got.Revision != 3 || got.Epoch != 2 || got.DigestKnown {
		t.Fatalf("refused writes left the floor %+v", got)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	// Control: a direct write that keeps the rules is accepted, so each
	// refusal above is the rules'.
	if err := rawExec(t, dir, `UPDATE es_floor SET value = 6, digest = zeroblob(32), revision = revision + 1`); err != nil {
		t.Fatalf("control: a raise that keeps the rules: %v", err)
	}
	// At the same value a floor that names a digest keeps it, as a confirm
	// writes it, or loses it, as a restore does; it never takes another.
	if err := rawExec(t, dir, `UPDATE es_floor SET digest = randomblob(32), revision = revision + 1`); err == nil {
		t.Fatal("the database accepted another digest at the same value over a stored one")
	}
	for name, statement := range map[string]string{
		"the same value and digest, as a confirm writes them": `UPDATE es_floor SET revision = revision + 1`,
		"the same value with no digest, as a restore leaves":  `UPDATE es_floor SET digest = NULL, revision = revision + 1`,
	} {
		if err := rawExec(t, dir, statement); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := rawExec(t, dir, `UPDATE es_floor SET digest = zeroblob(32), revision = revision + 1`); err == nil {
		t.Fatal("the database accepted a digest at the same value over a floor that names none")
	}
	reopened = openAt(t, dir)
	if got := floorOf(t, reopened); got.Value != 6 || got.Revision != 6 || got.DigestKnown {
		t.Fatalf("the writes at the same value left the floor %+v", got)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}

	// An empty installation table lets a first insert reach the table's
	// CHECK constraints, without the insert trigger refusing it first.
	t.Run("the installation table's checks", func(t *testing.T) {
		for _, test := range []struct{ name, statement, want string }{
			{
				"a singleton other than one",
				`INSERT INTO es_installation (singleton, installation_id, epoch) VALUES (2, randomblob(32), 1)`,
				"CHECK constraint failed: singleton = 1",
			},
			{
				"an installation ID of 31 bytes",
				`INSERT INTO es_installation (singleton, installation_id, epoch) VALUES (1, randomblob(31), 1)`,
				"CHECK constraint failed: length(installation_id) = 32 AND installation_id <> zeroblob(32)",
			},
			{
				"an installation ID of zeros",
				`INSERT INTO es_installation (singleton, installation_id, epoch) VALUES (1, zeroblob(32), 1)`,
				"CHECK constraint failed: length(installation_id) = 32 AND installation_id <> zeroblob(32)",
			},
			{
				"an installation epoch of zero",
				`INSERT INTO es_installation (singleton, installation_id, epoch) VALUES (1, randomblob(32), 0)`,
				"CHECK constraint failed: epoch >= 1",
			},
		} {
			t.Run(test.name, func(t *testing.T) {
				dir := newFolder(t)
				initAt(t, dir, 0)
				kept := schemaSQL(t, "es_installation_kept")
				if err := rawExec(t, dir, `DROP TRIGGER es_installation_kept; DELETE FROM es_installation; `+kept); err != nil {
					t.Fatal(err)
				}
				err := rawExec(t, dir, test.statement)
				t.Logf("%s: %v", test.name, err)
				if err == nil {
					t.Fatalf("the database accepted %s", test.statement)
				}
				if !strings.Contains(err.Error(), test.want) {
					t.Fatalf("%s: %v, want a refusal naming %q", test.name, err, test.want)
				}
			})
		}
	})

	// With no floor row, a first insert reaches the first-floor trigger and
	// the floor table's value check. The revision and epoch checks of the
	// table can only be reached when the forward trigger does not refuse the
	// same update first, so their rows drop that trigger and put it back.
	t.Run("the floor table's insert checks and first-floor trigger", func(t *testing.T) {
		for _, test := range []struct{ name, statement, want string }{
			{
				"a floor value below zero",
				`INSERT INTO es_floor (name, value, digest, revision, epoch) VALUES ('egs_trust_sequence', -1, NULL, 1, 1)`,
				"CHECK constraint failed: value >= 0",
			},
			{
				"a first floor at revision two",
				`INSERT INTO es_floor (name, value, digest, revision, epoch) VALUES ('egs_trust_sequence', 0, NULL, 2, 1)`,
				"a floor is made once, at revision 1 with no digest in the current epoch",
			},
			{
				"a first floor with a digest",
				`INSERT INTO es_floor (name, value, digest, revision, epoch) VALUES ('egs_trust_sequence', 0, zeroblob(32), 1, 1)`,
				"a floor is made once, at revision 1 with no digest in the current epoch",
			},
			{
				"a first floor in another epoch",
				`INSERT INTO es_floor (name, value, digest, revision, epoch) VALUES ('egs_trust_sequence', 0, NULL, 1, 2)`,
				"a floor is made once, at revision 1 with no digest in the current epoch",
			},
		} {
			t.Run(test.name, func(t *testing.T) {
				dir := newFolder(t)
				initAt(t, dir, 0)
				kept := schemaSQL(t, "es_floor_kept")
				if err := rawExec(t, dir, `DROP TRIGGER es_floor_kept; DELETE FROM es_floor; `+kept); err != nil {
					t.Fatal(err)
				}
				err := rawExec(t, dir, test.statement)
				t.Logf("%s: %v", test.name, err)
				if err == nil {
					t.Fatalf("the database accepted %s", test.statement)
				}
				if !strings.Contains(err.Error(), test.want) {
					t.Fatalf("%s: %v, want a refusal naming %q", test.name, err, test.want)
				}
			})
		}
	})

	t.Run("the floor table's revision and epoch checks", func(t *testing.T) {
		for _, test := range []struct{ name, statement, want string }{
			{
				"a floor revision of zero",
				`UPDATE es_floor SET revision = 0`,
				"CHECK constraint failed: revision >= 1",
			},
			{
				"a floor epoch of zero",
				`UPDATE es_floor SET epoch = 0`,
				"CHECK constraint failed: epoch >= 1",
			},
		} {
			t.Run(test.name, func(t *testing.T) {
				dir := newFolder(t)
				initAt(t, dir, 0)
				err := rawExecWithTriggerDropped(t, dir, "es_floor_forward", test.statement)
				t.Logf("%s: %v", test.name, err)
				if err == nil {
					t.Fatalf("the database accepted %s", test.statement)
				}
				if !strings.Contains(err.Error(), test.want) {
					t.Fatalf("%s: %v, want a refusal naming %q", test.name, err, test.want)
				}
			})
		}
	})
}

func TestOpenRefusesADatabaseOfAnotherKindFormatOrSchema(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		statement string
		want      error
	}{
		"another application ID": {`PRAGMA application_id = 1`, ErrUnsupported},
		"a newer format":         {`PRAGMA user_version = 2`, ErrUnsupported},
		"no format":              {`PRAGMA user_version = 0`, ErrUnsupported},
		"a dropped trigger":      {`DROP TRIGGER es_floor_forward`, ErrCorrupt},
		"an added table":         {`CREATE TABLE extra (x INTEGER)`, ErrCorrupt},
		"an added trigger":       {`CREATE TRIGGER extra AFTER UPDATE ON es_floor BEGIN SELECT 1; END`, ErrCorrupt},
		"a trigger with another rule under its name": {`DROP TRIGGER es_floor_forward; ` +
			`CREATE TRIGGER es_floor_forward BEFORE UPDATE ON es_floor WHEN 0 BEGIN SELECT RAISE(ABORT, 'never'); END`, ErrCorrupt},
	} {
		t.Run(name, func(t *testing.T) {
			dir := newFolder(t)
			initAt(t, dir, 0)
			if err := rawExec(t, dir, c.statement); err != nil {
				t.Fatal(err)
			}
			if _, err := Open(ctx, dir); !errors.Is(err, c.want) {
				t.Fatalf("open: %v, want %v", err, c.want)
			}
		})
	}
	t.Run("a file that is not a database", func(t *testing.T) {
		dir := newFolder(t)
		if err := os.WriteFile(filepath.Join(dir, FileName), []byte(strings.Repeat("not a database ", 400)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(ctx, dir); !errors.Is(err, ErrCorrupt) && !errors.Is(err, ErrUnsupported) {
			t.Fatalf("open: %v", err)
		}
	})
	t.Run("a floor above the installation's epoch", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		// The trigger is put back exactly as it was, so only the row is wrong.
		var forward string
		for _, object := range schema {
			if object.name == "es_floor_forward" {
				forward = object.sql
			}
		}
		if err := rawExec(t, dir, `DROP TRIGGER es_floor_forward; UPDATE es_floor SET epoch = 3; `+forward); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(ctx, dir); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("open: %v", err)
		}
	})
	t.Run("no installation row", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		kept := schemaSQL(t, "es_installation_kept")
		if err := rawExec(t, dir, `DROP TRIGGER es_installation_kept; DELETE FROM es_installation; `+kept); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(ctx, dir); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("open with no installation row: %v, want ErrCorrupt", err)
		}
	})
	t.Run("no floor row", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		kept := schemaSQL(t, "es_floor_kept")
		if err := rawExec(t, dir, `DROP TRIGGER es_floor_kept; DELETE FROM es_floor; `+kept); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(ctx, dir); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("open with no floor row: %v, want ErrCorrupt", err)
		}
	})
	t.Run("a failed open releases the database", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		if err := rawExec(t, dir, `DROP TRIGGER es_floor_forward`); err != nil {
			t.Fatal(err)
		}
		for attempt := 1; attempt <= 2; attempt++ {
			if _, err := Open(ctx, dir); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("open %d of a damaged database: %v, want ErrCorrupt", attempt, err)
			}
		}
	})
}

func TestRestoreStartsANewEpochAndNeverLowersTheFloor(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	installation, _ := initAt(t, dir, 0)
	store := openAt(t, dir)
	if _, err := store.RaiseFloor(ctx, FloorTrustSequence, 1, 5, [32]byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	// The off-host value is lower: the restored floor stays, without its
	// digest.
	before, after, restored, err := Restore(ctx, dir, 3)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Floor{Value: 5, Digest: [32]byte{1}, DigestKnown: true, Revision: 2, Epoch: 1}); before != want {
		t.Fatalf("before the restore: %+v, want %+v", before, want)
	}
	if want := (Floor{Value: 5, Revision: 3, Epoch: 2}); after != want {
		t.Fatalf("after the restore: %+v, want %+v", after, want)
	}
	if restored.ID != installation.ID || restored.Epoch != 2 {
		t.Fatalf("the restore made installation %x epoch %d, want %x epoch 2", restored.ID, restored.Epoch, installation.ID)
	}

	// The off-host value is higher: it becomes the floor.
	_, after, restored, err = Restore(ctx, dir, 9)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Floor{Value: 9, Revision: 4, Epoch: 3}); after != want || restored.Epoch != 3 {
		t.Fatalf("after the second restore: %+v epoch %d, want %+v epoch 3", after, restored.Epoch, want)
	}

	// After a restore only a higher value is stored, and it is stored in
	// the new epoch.
	store = openAt(t, dir)
	if _, err := store.RaiseFloor(ctx, FloorTrustSequence, 4, 9, [32]byte{2}); !errors.Is(err, ErrNotHigher) {
		t.Fatalf("a raise to the restored value: %v", err)
	}
	raised, err := store.RaiseFloor(ctx, FloorTrustSequence, 4, 10, [32]byte{2})
	if err != nil || raised != (Floor{Value: 10, Digest: [32]byte{2}, DigestKnown: true, Revision: 5, Epoch: 3}) {
		t.Fatalf("a raise above the restored value: %+v %v", raised, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	// The off-host value is higher than a floor that names lists: the
	// floor takes the value and loses the lists, so the lists it named are
	// not accepted under the new value either.
	before, after, restored, err = Restore(ctx, dir, 20)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Floor{Value: 10, Digest: [32]byte{2}, DigestKnown: true, Revision: 5, Epoch: 3}); before != want {
		t.Fatalf("before the third restore: %+v, want %+v", before, want)
	}
	if want := (Floor{Value: 20, Revision: 6, Epoch: 4}); after != want || restored.Epoch != 4 {
		t.Fatalf("after the third restore: %+v epoch %d, want %+v epoch 4", after, restored.Epoch, want)
	}
	store = openAt(t, dir)
	if floor := floorOf(t, store); floor != after {
		t.Fatalf("the reopened floor is %+v, want %+v", floor, after)
	}
	if _, err := store.RaiseFloor(ctx, FloorTrustSequence, 6, 20, [32]byte{2}); !errors.Is(err, ErrNotHigher) {
		t.Fatalf("a raise to the restored value with the old lists: %v", err)
	}
	confirmed, err := store.ConfirmFloor(ctx, FloorTrustSequence, 6)
	if want := (Floor{Value: 20, Revision: 7, Epoch: 4}); err != nil || confirmed != want {
		t.Fatalf("a confirm in epoch 4: %+v %v, want %+v", confirmed, err, want)
	}

	if _, _, _, err := Restore(ctx, newFolder(t), 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a restore of a missing database: %v", err)
	}
	if _, _, _, err := Restore(ctx, dir, -1); err == nil {
		t.Fatal("a restore accepted a negative floor")
	}
}

func TestAFloorOfAnotherNameIsNotReadOrChanged(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir)
	const other FloorName = "other"
	if got, err := store.Floor(ctx, other); !errors.Is(err, ErrCorrupt) || got != (Floor{}) {
		t.Fatalf("Floor of another name: %+v, %v, want zero floor and ErrCorrupt", got, err)
	}
	if got, err := store.RaiseFloor(ctx, other, 1, 5, digestOf(5)); !errors.Is(err, ErrCorrupt) || got != (Floor{}) {
		t.Fatalf("RaiseFloor of another name: %+v, %v, want zero floor and ErrCorrupt", got, err)
	}
	got, err := store.ConfirmFloor(ctx, other, 1)
	t.Logf("ConfirmFloor of another name: %+v, %v", got, err)
	if !errors.Is(err, ErrStale) || got != (Floor{}) {
		t.Fatalf("ConfirmFloor of another name: %+v, %v, want zero floor and ErrStale", got, err)
	}
	if got := floorOf(t, store); got != (Floor{Revision: 1, Epoch: 1}) {
		t.Fatalf("writes to another floor name left the trust floor %+v", got)
	}
}

// Red-team 01 of ES #160 (RT160-1 to RT160-6): each test below is one of
// that report's attacks, inverted.

// copyFileAlone copies dir's es-state.sqlite3, and nothing beside it, into a
// new state folder, as a backup or a move of that one file would, and
// returns the new folder.
func copyFileAlone(t *testing.T, dir string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	to := newFolder(t)
	if err := os.WriteFile(filepath.Join(to, FileName), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return to
}

// fileAlone opens a copy of dir's database file alone with every check
// Open makes, and returns its trust floor and installation.
func fileAlone(t *testing.T, dir string) (Floor, Installation) {
	t.Helper()
	ctx := context.Background()
	store, err := Open(ctx, copyFileAlone(t, dir))
	if err != nil {
		t.Fatalf("open a copy of the database file alone: %v", err)
	}
	defer store.Close()
	installation, err := store.Installation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return floorOf(t, store), installation
}

func digestOf(value int64) [32]byte {
	return [32]byte{byte(value), byte(value >> 8), 0xd1}
}

func requireAbsent(t *testing.T, dir string, suffixes ...string) {
	t.Helper()
	for _, suffix := range suffixes {
		if _, err := os.Lstat(filepath.Join(dir, FileName+suffix)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("the state folder holds %s%s: %v", FileName, suffix, err)
		}
	}
}

// RT160-1 and RT160-5. Every floor that Init, RaiseFloor and Restore report
// stored is in es-state.sqlite3 itself: a copy of that file alone opens,
// with every check, at the floor stored last, while the database is open
// and after it is closed. While it is open the folder holds no write-ahead
// log and no shared-memory file; the -journal file that SQLite keeps
// between transactions in exclusive mode is gone after Close.
func TestTheDatabaseFileAloneHoldsEveryStoredFloor(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	installation, floor := initAt(t, dir, 3)
	if got, gotInstallation := fileAlone(t, dir); got != floor || gotInstallation != installation {
		t.Fatalf("after init the file alone holds %+v %+v, want %+v %+v", got, gotInstallation, floor, installation)
	}
	store := openAt(t, dir)
	for value := int64(4); value <= 40; value++ {
		raised, err := store.RaiseFloor(ctx, FloorTrustSequence, floor.Revision, value, digestOf(value))
		if err != nil {
			t.Fatalf("raise to %d: %v", value, err)
		}
		if got, _ := fileAlone(t, dir); got != raised {
			t.Fatalf("after the raise to %d the file alone holds %+v, want %+v", value, got, raised)
		}
		requireAbsent(t, dir, "-wal", "-shm")
		floor = raised
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	requireAbsent(t, dir, "-wal", "-shm", "-journal")
	_, after, restored, err := Restore(ctx, dir, 45)
	if err != nil {
		t.Fatal(err)
	}
	if after.Value != 45 || after.DigestKnown || restored.Epoch != installation.Epoch+1 {
		t.Fatalf("restore: %+v %+v", after, restored)
	}
	if got, gotInstallation := fileAlone(t, dir); got != after || gotInstallation != restored {
		t.Fatalf("after the restore the file alone holds %+v %+v, want %+v %+v", got, gotInstallation, after, restored)
	}
}

const (
	childModeEnv = "CONTROLSTATE_TEST_CHILD"
	childDirEnv  = "CONTROLSTATE_TEST_CHILD_DIR"
)

// TestControlStateChildProcess is the child process of the crash tests:
// startChild runs the test binary again with only this test and with
// childModeEnv set, and only that process runs the body, runChild. Run as a
// test, it has nothing to do and skips itself on every host.
func TestControlStateChildProcess(t *testing.T) {
	mode := os.Getenv(childModeEnv)
	if mode == "" {
		t.Skip("child process of the crash tests, run only as the process that startChild starts")
	}
	os.Exit(runChild(mode, os.Getenv(childDirEnv)))
}

// runChild is a child process of the crash tests. "raise"
// opens dir, writes "start", and raises the trust floor by one again and
// again, writing "ok <value>" after each raise that RaiseFloor reported
// stored. "confirm" does the same with ConfirmFloor, writing "ok
// <revision>". "init" writes "start" and makes the installation database in dir
// with the trust floor at 7. "read" opens the database file with SQLite
// itself, as another program would, reads the floor in a transaction it
// keeps open, writes "start", and holds that read until it is killed.
func runChild(mode, dir string) int {
	ctx := context.Background()
	switch mode {
	case "read":
		db, err := sql.Open("sqlite", filepath.Join(dir, FileName))
		if err != nil {
			fmt.Printf("open: %v\n", err)
			return 3
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			fmt.Printf("begin: %v\n", err)
			return 3
		}
		var value int64
		if err := tx.QueryRowContext(ctx, "SELECT value FROM es_floor").Scan(&value); err != nil {
			fmt.Printf("read: %v\n", err)
			return 3
		}
		fmt.Println("start")
		for {
			time.Sleep(time.Hour)
		}
	case "raise":
		store, err := Open(ctx, dir)
		if err != nil {
			fmt.Printf("open: %v\n", err)
			return 3
		}
		floor, err := store.Floor(ctx, FloorTrustSequence)
		if err != nil {
			fmt.Printf("floor: %v\n", err)
			return 3
		}
		fmt.Println("start")
		for {
			floor, err = store.RaiseFloor(ctx, FloorTrustSequence, floor.Revision, floor.Value+1, digestOf(floor.Value+1))
			if err != nil {
				fmt.Printf("raise: %v\n", err)
				return 4
			}
			fmt.Printf("ok %d\n", floor.Value)
		}
	case "confirm":
		store, err := Open(ctx, dir)
		if err != nil {
			fmt.Printf("open: %v\n", err)
			return 3
		}
		floor, err := store.Floor(ctx, FloorTrustSequence)
		if err != nil {
			fmt.Printf("floor: %v\n", err)
			return 3
		}
		fmt.Println("start")
		for {
			floor, err = store.ConfirmFloor(ctx, FloorTrustSequence, floor.Revision)
			if err != nil {
				fmt.Printf("confirm: %v\n", err)
				return 4
			}
			fmt.Printf("ok %d\n", floor.Revision)
		}
	case "init":
		fmt.Println("start")
		if _, _, err := Init(ctx, dir, 7); err != nil {
			fmt.Printf("init: %v\n", err)
			return 3
		}
		fmt.Println("done")
		return 0
	}
	fmt.Printf("unknown child mode %q\n", mode)
	return 2
}

// child is a running child process and the lines it writes.
type child struct {
	cmd   *exec.Cmd
	lines chan string
}

func startChild(t *testing.T, mode, dir string) *child {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^TestControlStateChildProcess$")
	cmd.Env = append(os.Environ(), childModeEnv+"="+mode, childDirEnv+"="+dir)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	c := &child{cmd: cmd, lines: make(chan string, 1<<16)}
	go func() {
		scanner := bufio.NewScanner(out)
		for scanner.Scan() {
			c.lines <- scanner.Text()
		}
		close(c.lines)
	}()
	select {
	case line := <-c.lines:
		if line != "start" {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("the child did not start: %q", line)
		}
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal("the child did not start within 30s")
	}
	return c
}

// kill kills the child with SIGKILL, as a crash or the OOM killer does, and
// returns the lines it wrote and the last value it reported stored, or -1.
func (c *child) kill(t *testing.T) (last int64, lines []string) {
	t.Helper()
	_ = c.cmd.Process.Signal(syscall.SIGKILL)
	_ = c.cmd.Wait()
	last = -1
	for line := range c.lines {
		lines = append(lines, line)
		if value, ok := strings.CutPrefix(line, "ok "); ok {
			parsed, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				t.Fatalf("child line %q", line)
			}
			last = parsed
		}
	}
	return last, lines
}

// RT160-1 after a crash. ES is killed at a random moment while it raises
// the floor. The database file alone, and then the whole folder, opens with
// every check at the last floor reported stored, or at the one being
// written when the process died, never lower.
func TestAfterACrashTheDatabaseFileAloneHoldsTheLastStoredFloor(t *testing.T) {
	ctx := context.Background()
	rng := rand.New(rand.NewSource(1601))
	for round := 0; round < 12; round++ {
		dir := newFolder(t)
		initAt(t, dir, 3)
		running := startChild(t, "raise", dir)
		time.Sleep(time.Duration(rng.Intn(40_000)) * time.Microsecond)
		last, lines := running.kill(t)
		if last < 0 {
			last = 3
		}
		alone, _ := fileAlone(t, dir)
		store, err := Open(ctx, dir)
		if err != nil {
			t.Fatalf("round %d: open the whole folder after the crash: %v (child: %v)", round, err, lines)
		}
		whole := floorOf(t, store)
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		for name, got := range map[string]Floor{"the file alone": alone, "the whole folder": whole} {
			if got.Value < last || got.Value > last+1 {
				t.Fatalf("round %d: %s holds floor %d after the child reported %d stored", round, name, got.Value, last)
			}
		}
	}
}

// RT3-1 and RT3-2. ES confirms its floor at every start, so a confirm can be
// cut short by a crash at any moment. The database file alone, and then the
// whole folder, opens with every check at the value and digest that were
// confirmed, at the revision last reported stored or the one being written.
func TestAConfirmKilledAtAnyMomentLeavesTheFloorItConfirmed(t *testing.T) {
	ctx := context.Background()
	rng := rand.New(rand.NewSource(3301))
	for round := 0; round < 12; round++ {
		dir := newFolder(t)
		initAt(t, dir, 3)
		store := openAt(t, dir)
		if _, err := store.RaiseFloor(ctx, FloorTrustSequence, 1, 4, digestOf(4)); err != nil {
			t.Fatal(err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		running := startChild(t, "confirm", dir)
		time.Sleep(time.Duration(rng.Intn(40_000)) * time.Microsecond)
		last, lines := running.kill(t)
		if last < 0 {
			last = 2
		}
		alone, _ := fileAlone(t, dir)
		reopened, err := Open(ctx, dir)
		if err != nil {
			t.Fatalf("round %d: open the whole folder after the crash: %v (child: %v)", round, err, lines)
		}
		whole := floorOf(t, reopened)
		if err := reopened.Close(); err != nil {
			t.Fatal(err)
		}
		for name, got := range map[string]Floor{"the file alone": alone, "the whole folder": whole} {
			if got.Value != 4 || got.Digest != digestOf(4) || !got.DigestKnown || got.Revision < last || got.Revision > last+1 {
				t.Fatalf("round %d: %s holds %+v after the child reported revision %d stored", round, name, got, last)
			}
		}
	}
}

// RT160-6. es state init killed at a random moment leaves nothing, a
// complete database, or a file that holds no installation. Open of that
// file says how to go on.
func TestAnInterruptedInitLeavesADatabaseOrARefusalThatNamesTheNextAction(t *testing.T) {
	ctx := context.Background()
	rng := rand.New(rand.NewSource(1606))
	seen := map[string]int{}
	for round := 0; round < 30; round++ {
		dir := newFolder(t)
		running := startChild(t, "init", dir)
		time.Sleep(time.Duration(rng.Intn(6_000)) * time.Microsecond)
		_, lines := running.kill(t)
		store, err := Open(ctx, dir)
		switch {
		case err == nil:
			if floor := floorOf(t, store); floor.Value != 7 {
				t.Fatalf("round %d: a database an interrupted init left holds floor %d", round, floor.Value)
			}
			_ = store.Close()
			seen["complete"]++
		case errors.Is(err, ErrNotFound):
			seen["nothing"]++
		case errors.Is(err, ErrUnsupported) && strings.Contains(err.Error(), interruptedInitAdvice):
			seen["no installation"]++
		default:
			t.Fatalf("round %d: open after an interrupted init: %v (child: %v)", round, err, lines)
		}
	}
	t.Logf("what an interrupted init left: %v", seen)
}

const interruptedInitAdvice = "as an interrupted es state init leaves it: remove the files in the state folder and run es state init again"

// RT160-6. Open and Restore of a file with no installation in it, what an
// interrupted es state init leaves, say what to do next; a database of
// another kind is refused as such.
func TestOpenOfAFileWithNoInstallationNamesTheNextAction(t *testing.T) {
	ctx := context.Background()
	for _, test := range []struct {
		name, statement string
		advice          bool
	}{
		{"an empty file", "", true},
		{"a database with no application ID", "CREATE TABLE half (a)", true},
		{"a database of another kind", "PRAGMA application_id = 42", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := newFolder(t)
			if err := os.WriteFile(filepath.Join(dir, FileName), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if test.statement != "" {
				if err := rawExec(t, dir, test.statement); err != nil {
					t.Fatal(err)
				}
			}
			_, openErr := Open(ctx, dir)
			_, _, _, restoreErr := Restore(ctx, dir, 5)
			for name, err := range map[string]error{"open": openErr, "restore": restoreErr} {
				if !errors.Is(err, ErrUnsupported) || strings.Contains(err.Error(), interruptedInitAdvice) != test.advice {
					t.Fatalf("%s: %v (advice wanted: %t)", name, err, test.advice)
				}
			}
		})
	}
}

// RT160-2. A raise whose context ends at a random moment never leaves the
// store answering with a floor that is not stored: after each raise, the
// floor Floor reads on the open store is the floor in a copy of the
// database file alone, which holds only committed writes. A context that
// has already ended is refused before anything is written.
func TestARaiseWhoseContextEndsNeverLeavesAFloorThatIsNotStored(t *testing.T) {
	background := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir)
	floor := floorOf(t, store)

	ended, cancel := context.WithCancel(background)
	cancel()
	if _, err := store.RaiseFloor(ended, FloorTrustSequence, floor.Revision, floor.Value+1, digestOf(1)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a raise with an ended context: %v", err)
	}
	if got := floorOf(t, store); got != floor {
		t.Fatalf("a raise with an ended context changed the floor: %+v", got)
	}

	// Time a raise here, so that the cancels below land inside one.
	started := time.Now()
	for i := 0; i < 20; i++ {
		raised, err := store.RaiseFloor(background, FloorTrustSequence, floor.Revision, floor.Value+1, digestOf(floor.Value+1))
		if err != nil {
			t.Fatal(err)
		}
		floor = raised
	}
	window := int(2*time.Since(started)/20/time.Microsecond) + 1

	rng := rand.New(rand.NewSource(1602))
	counts := map[string]int{}
	for round := 0; round < 1500; round++ {
		ctx, cancel := context.WithCancel(background)
		timer := time.AfterFunc(time.Duration(rng.Intn(window))*time.Microsecond, cancel)
		next := floor.Value + 1
		raised, raiseErr := store.RaiseFloor(ctx, FloorTrustSequence, floor.Revision, next, digestOf(next))
		read, readErr := store.Floor(background, FloorTrustSequence)
		timer.Stop()
		cancel()
		if readErr != nil {
			t.Fatalf("round %d: the store is unusable after a raise that ended with %v: %v", round, raiseErr, readErr)
		}
		stored, _ := fileAlone(t, dir)
		if read != stored {
			t.Fatalf("round %d: after a raise that ended with %v, Floor reads %+v and the database holds %+v", round, raiseErr, read, stored)
		}
		if raiseErr == nil {
			if raised != stored || stored.Value != next {
				t.Fatalf("round %d: RaiseFloor reported %+v stored, the database holds %+v", round, raised, stored)
			}
			counts["stored"]++
		} else {
			counts["refused or ended"]++
		}
		floor = stored
	}
	t.Logf("raises in a %dµs window: %v", window, counts)
	if _, err := Open(background, dir); !errors.Is(err, ErrHeld) {
		t.Fatalf("a second open after the ended raises: %v", err)
	}
}

// RT160-3. Open, Init and Restore refuse a state folder below a folder that
// its group or others may write, or below a link: whoever can write a
// folder above state.dir can rename an older copy of the state folder into
// its place. The sticky bit, as on /tmp, keeps others from renaming what
// they do not own, so a folder with it passes.
func TestOpenInitAndRestoreRefuseAParentOthersCanWriteOrALink(t *testing.T) {
	ctx := context.Background()
	for _, test := range []struct {
		name string
		mode fs.FileMode
	}{
		{"its group can write", 0o775},
		{"others can write", 0o757},
		{"anyone can write", 0o777},
	} {
		for _, depth := range []string{"the parent", "a folder two levels up"} {
			t.Run(depth+" "+test.name, func(t *testing.T) {
				open := filepath.Join(t.TempDir(), "open")
				parent := open
				if depth != "the parent" {
					parent = filepath.Join(open, "middle")
				}
				if err := os.MkdirAll(parent, 0o755); err != nil {
					t.Fatal(err)
				}
				dir := filepath.Join(parent, "state")
				fresh := filepath.Join(parent, "fresh")
				for _, folder := range []string{dir, fresh} {
					if err := os.Mkdir(folder, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				initAt(t, dir, 5)
				if err := os.Chmod(open, test.mode); err != nil {
					t.Fatal(err)
				}
				want := fmt.Sprintf("%s, above the state folder, has mode %04o", open, test.mode)
				_, openErr := Open(ctx, dir)
				_, _, initErr := Init(ctx, fresh, 0)
				_, _, _, restoreErr := Restore(ctx, dir, 6)
				for name, err := range map[string]error{"open": openErr, "init": initErr, "restore": restoreErr} {
					if !errors.Is(err, ErrUnsafe) || !strings.Contains(err.Error(), want) {
						t.Fatalf("%s: %v, want ErrUnsafe naming %q", name, err, want)
					}
				}
				requireAbsent(t, fresh, "")
				if err := os.Chmod(open, test.mode|fs.ModeSticky); err != nil {
					t.Fatal(err)
				}
				if floor := floorOf(t, openAt(t, dir)); floor.Value != 5 {
					t.Fatalf("with the sticky bit: floor %d", floor.Value)
				}
			})
		}
	}
	t.Run("which refusal comes first", func(t *testing.T) {
		open := filepath.Join(t.TempDir(), "open")
		dir := filepath.Join(open, "state")
		if err := os.Mkdir(open, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, missing := range []string{dir, filepath.Join(dir, "state")} {
			if _, err := Open(ctx, missing); !errors.Is(err, ErrUnsafe) || !strings.Contains(err.Error(), "the folder "+missing+" does not exist") {
				t.Fatalf("a missing folder: %v", err)
			}
		}
		if err := os.Chmod(open, 0o777); err != nil {
			t.Fatal(err)
		}
		above := open + ", above the state folder, has mode 0777"
		if _, err := Open(ctx, dir); !errors.Is(err, ErrUnsafe) || !strings.Contains(err.Error(), above) {
			t.Fatalf("a missing folder below one that anyone can write: %v", err)
		}
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(ctx, dir); !errors.Is(err, ErrUnsafe) || strings.Contains(err.Error(), above) || !strings.Contains(err.Error(), dir+" has mode 0755") {
			t.Fatalf("both folders are wrong: %v", err)
		}
	})
	t.Run("a link above the state folder", func(t *testing.T) {
		real := filepath.Join(t.TempDir(), "real")
		dir := filepath.Join(real, "state")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		initAt(t, dir, 5)
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(real, link); err != nil {
			t.Fatal(err)
		}
		want := link + ", above the state folder, is a link: name the state folder by a path with no link"
		_, openErr := Open(ctx, filepath.Join(link, "state"))
		_, _, _, restoreErr := Restore(ctx, filepath.Join(link, "state"), 6)
		for name, err := range map[string]error{"open": openErr, "restore": restoreErr} {
			if !errors.Is(err, ErrUnsafe) || !strings.Contains(err.Error(), want) {
				t.Fatalf("%s: %v, want ErrUnsafe naming %q", name, err, want)
			}
		}
		openAt(t, dir)
	})
}

// RT160-3, the swap itself: a folder above the state folder belongs to
// another user, who renames an older copy of the state folder into its
// place. Open, Init and Restore refuse while any folder above belongs to
// someone other than root or ES's user. Giving a folder away needs root, so
// the test runs as root, through sudo where it was started without root.
func TestOpenInitAndRestoreRefuseAParentOfAnotherUser(t *testing.T) {
	if !continueAsRoot(t) {
		return
	}
	ctx := context.Background()
	const nobody = 65534
	base := t.TempDir()
	parent := filepath.Join(base, "parent")
	dir := filepath.Join(parent, "es-state")
	older := filepath.Join(parent, "es-state.before-upgrade")
	fresh := filepath.Join(parent, "fresh")
	for _, folder := range []string{parent, dir, older, fresh} {
		if err := os.Mkdir(folder, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	initAt(t, dir, 7)
	data, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(older, FileName), data, 0o600); err != nil {
		t.Fatal(err)
	}
	store := openAt(t, dir)
	if _, err := store.RaiseFloor(ctx, FloorTrustSequence, floorOf(t, store).Revision, 9, digestOf(9)); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	// The other user's swap.
	if err := os.Rename(dir, dir+".x"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(older, dir); err != nil {
		t.Fatal(err)
	}
	for _, owned := range []string{parent, base} {
		if err := os.Chown(owned, nobody, nobody); err != nil {
			t.Fatal(err)
		}
		want := fmt.Sprintf("%s, above the state folder, belongs to user %d: every folder above it must belong to root or to ES's user", owned, nobody)
		_, openErr := Open(ctx, dir)
		_, _, initErr := Init(ctx, fresh, 0)
		_, _, _, restoreErr := Restore(ctx, dir, 0)
		for name, err := range map[string]error{"open": openErr, "init": initErr, "restore": restoreErr} {
			if !errors.Is(err, ErrUnsafe) || !strings.Contains(err.Error(), want) {
				t.Fatalf("%s with %s given away: %v, want ErrUnsafe naming %q", name, owned, err, want)
			}
		}
		if err := os.Chown(owned, 0, 0); err != nil {
			t.Fatal(err)
		}
	}
	// What the refusal stops: with the folders above back to root, the
	// swapped-in copy opens at its older floor.
	if floor := floorOf(t, openAt(t, dir)); floor.Value != 7 {
		t.Fatalf("the older copy holds floor %d, want 7", floor.Value)
	}
}

// RT160-4. Init and Restore set a trust floor from 0 to one below the
// highest sequence EGS can sign, and refuse a higher one before they write:
// at the highest sequence no EGS answer could pass, and no tool lowers a
// floor. RT2-3 (red-team 02): the refusal says the value is out of range,
// with none of the package's kinds, never that a database is damaged.
func TestInitAndRestoreRefuseAFloorWithNoSequenceAboveIt(t *testing.T) {
	ctx := context.Background()
	if maxTrustFloor != egscontract.MaxTrustModelSequence-1 {
		t.Fatalf("maxTrustFloor is %d", int64(maxTrustFloor))
	}
	want := fmt.Sprintf("the trust floor must be from 0 to %d, one below the highest sequence EGS can sign", int64(maxTrustFloor))
	outOfRange := func(err error) bool {
		return err != nil && err.Error() == want && !isOwnError(err)
	}
	dir := newFolder(t)
	for _, value := range []int64{-1, maxTrustFloor + 1, math.MaxInt64} {
		if _, _, err := Init(ctx, dir, value); !outOfRange(err) {
			t.Fatalf("init at %d: %v, want only %q", value, err, want)
		}
		requireAbsent(t, dir, "", "-journal")
	}
	_, floor := initAt(t, dir, 5)
	for _, value := range []int64{-1, maxTrustFloor + 1} {
		if _, _, _, err := Restore(ctx, dir, value); !outOfRange(err) {
			t.Fatalf("restore at %d: %v, want only %q", value, err, want)
		}
	}
	if got := floorOf(t, openAt(t, dir)); got != floor {
		t.Fatalf("a refused restore changed the floor: %+v", got)
	}
	highest := newFolder(t)
	if _, got := initAt(t, highest, maxTrustFloor); got.Value != maxTrustFloor {
		t.Fatalf("init at the highest floor: %+v", got)
	}
}

// RT160-2, the transaction helper that Open, Init and Restore use: like
// RaiseFloor, it never returns while a rollback of its transaction is
// pending, so a read right after it sees only what is stored.
func TestATransactionWhoseContextEndsNeverLeavesARowThatIsNotStored(t *testing.T) {
	background := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir).(*sqliteStore)
	raise := func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE es_floor SET value = value + 1, revision = revision + 1 WHERE name = ?`, string(FloorTrustSequence))
		return err
	}
	started := time.Now()
	for i := 0; i < 20; i++ {
		if err := store.transaction(background, raise); err != nil {
			t.Fatal(err)
		}
	}
	window := int(2*time.Since(started)/20/time.Microsecond) + 1
	rng := rand.New(rand.NewSource(1603))
	for round := 0; round < 1500; round++ {
		ctx, cancel := context.WithCancel(background)
		timer := time.AfterFunc(time.Duration(rng.Intn(window))*time.Microsecond, cancel)
		txErr := store.transaction(ctx, raise)
		read, err := store.Floor(background, FloorTrustSequence)
		timer.Stop()
		cancel()
		if err != nil {
			t.Fatalf("round %d: the store is unusable after a transaction that ended with %v: %v", round, txErr, err)
		}
		if stored, _ := fileAlone(t, dir); read != stored {
			t.Fatalf("round %d: after a transaction that ended with %v, Floor reads %+v and the database holds %+v", round, txErr, read, stored)
		}
	}
}

func TestATransactionWhoseBodyFailsStoresNothingItWrote(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir).(*sqliteStore)
	before := floorOf(t, store)
	digest := digestOf(5)
	bodyErr := errors.New("the body failed")
	var bodyTx *sql.Tx
	err := store.transaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		bodyTx = tx
		if _, err := tx.ExecContext(ctx, `UPDATE es_floor SET value = 5, digest = ?, revision = revision + 1 WHERE name = ?`, digest[:], string(FloorTrustSequence)); err != nil {
			return err
		}
		return bodyErr
	})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a transaction whose body failed: %v, want ErrUnavailable", err)
	}
	if err := bodyTx.Rollback(); err == nil {
		t.Fatal("a transaction whose body failed left its transaction open")
	}
	if got := floorOf(t, store); got != before {
		t.Fatalf("a failed transaction left the floor %+v, want %+v", got, before)
	}
}

func TestATransactionWhoseBeginFailsReportsTheDatabaseUnavailable(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir).(*sqliteStore)
	if err := store.conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.transaction(ctx, func(context.Context, *sql.Tx) error { return nil }); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a transaction whose begin failed: %v, want ErrUnavailable", err)
	}
}

// The body ends its transaction itself, so the commit the helper attempts
// after it fails.
func TestATransactionWhoseCommitFailsReportsAnUnknownOutcome(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir).(*sqliteStore)
	err := store.transaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return tx.Rollback()
	})
	if !errors.Is(err, ErrCommitUnknown) {
		t.Fatalf("a transaction whose commit failed: %v, want ErrCommitUnknown", err)
	}
}

func TestARaiseFloorWhoseCommitFailsReportsAnUnknownOutcome(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir).(*sqliteStore)
	for _, statement := range []string{
		`PRAGMA foreign_keys = ON`,
		`CREATE TEMP TABLE commit_parent (id INTEGER PRIMARY KEY)`,
		`CREATE TEMP TABLE commit_child (parent_id INTEGER NOT NULL REFERENCES commit_parent(id) DEFERRABLE INITIALLY DEFERRED)`,
		`CREATE TEMP TRIGGER es_floor_commit_fails AFTER UPDATE ON main.es_floor BEGIN INSERT INTO commit_child (parent_id) VALUES (1); END`,
	} {
		if _, err := store.conn.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	raised, err := store.RaiseFloor(ctx, FloorTrustSequence, 1, 5, digestOf(5))
	t.Logf("raise whose commit fails: %+v, %v", raised, err)
	if raised != (Floor{}) || !errors.Is(err, ErrCommitUnknown) {
		t.Fatalf("raise whose commit fails: %+v, %v, want zero floor and ErrCommitUnknown", raised, err)
	}
	if got := floorOf(t, store); got != (Floor{Revision: 1, Epoch: 1}) {
		t.Fatalf("a failed raise left the floor %+v", got)
	}
}

func TestARaiseFloorWhoseBeginFailsReportsTheDatabaseUnavailable(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir).(*sqliteStore)
	if err := store.conn.Close(); err != nil {
		t.Fatal(err)
	}
	raised, err := store.RaiseFloor(ctx, FloorTrustSequence, 1, 5, digestOf(5))
	t.Logf("raise after closing the connection: %+v, %v", raised, err)
	if raised != (Floor{}) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("raise after closing the connection: %+v, %v, want zero floor and ErrUnavailable", raised, err)
	}
}

func TestAFloorWhoseReadFailsReportsTheDatabaseUnavailable(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir).(*sqliteStore)
	if err := store.conn.Close(); err != nil {
		t.Fatal(err)
	}
	floor, err := store.Floor(ctx, FloorTrustSequence)
	t.Logf("floor after closing the connection: %+v, %v", floor, err)
	if floor != (Floor{}) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("floor after closing the connection: %+v, %v, want zero floor and ErrUnavailable", floor, err)
	}
}

func TestAnInstallationWhoseReadFailsReportsTheDatabaseUnavailable(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir).(*sqliteStore)
	if err := store.conn.Close(); err != nil {
		t.Fatal(err)
	}
	installation, err := store.Installation(ctx)
	t.Logf("installation after closing the connection: %+v, %v", installation, err)
	if installation != (Installation{}) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("installation after closing the connection: %+v, %v, want zero installation and ErrUnavailable", installation, err)
	}
}

func TestAFailedFloorWriteReportsTheDatabaseCorrupt(t *testing.T) {
	const updateFails = `CREATE TEMP TRIGGER floor_fault BEFORE UPDATE ON main.es_floor BEGIN SELECT RAISE(ABORT, 'the write failed'); END`
	const readBackFails = `PRAGMA ignore_check_constraints = ON; CREATE TEMP TRIGGER floor_fault AFTER UPDATE ON main.es_floor BEGIN UPDATE es_floor SET value = NEW.value + 1, digest = x'00', revision = NEW.revision + 1 WHERE name = NEW.name; END`
	ctx := context.Background()
	for _, test := range []struct {
		name    string
		fault   string
		confirm bool
	}{
		{"RaiseFloor when its update fails", updateFails, false},
		{"RaiseFloor when it cannot read the floor back", readBackFails, false},
		{"ConfirmFloor when its update fails", updateFails, true},
		{"ConfirmFloor when it cannot read the floor back", readBackFails, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := newFolder(t)
			initAt(t, dir, 0)
			store := openAt(t, dir)
			if _, err := store.(*sqliteStore).conn.ExecContext(ctx, test.fault); err != nil {
				t.Fatal(err)
			}
			var got Floor
			var err error
			if test.confirm {
				got, err = store.ConfirmFloor(ctx, FloorTrustSequence, 1)
			} else {
				got, err = store.RaiseFloor(ctx, FloorTrustSequence, 1, 5, digestOf(5))
			}
			t.Logf("%s: %+v, %v", test.name, got, err)
			if got != (Floor{}) || !errors.Is(err, ErrCorrupt) {
				t.Fatalf("%s: %+v, %v, want zero floor and ErrCorrupt", test.name, got, err)
			}
			if stored := floorOf(t, store); stored != (Floor{Revision: 1, Epoch: 1}) {
				t.Fatalf("%s left the stored floor %+v, want value 0 at revision 1", test.name, stored)
			}
		})
	}
}

func TestMapErrorGivesEachFailureItsKind(t *testing.T) {
	if got := mapError(nil); got != nil {
		t.Fatalf("mapError(nil) = %v, want nil", got)
	}
	for _, own := range []error{ErrNotFound, ErrExists, ErrHeld, ErrStale, ErrNotHigher, ErrCommitUnknown,
		ErrUnsafe, ErrUnsupported, ErrCorrupt, ErrUnavailable, ErrClosed} {
		if got := mapError(fmt.Errorf("wrapped: %w", own)); !errors.Is(got, own) {
			t.Errorf("mapError of %v = %v, want its kind kept", own, got)
		}
	}
	for _, test := range []struct {
		text string
		want error
	}{
		{"database is locked", ErrHeld},
		{"SQLITE_BUSY", ErrHeld},
		{"sqlite_locked", ErrHeld},
		{"file is not a database", ErrCorrupt},
		{"database disk image is malformed", ErrCorrupt},
		{"database corrupt", ErrCorrupt},
		{"CHECK constraint failed: value", ErrCorrupt},
		{"database trigger fired", ErrCorrupt},
		{"check failed", ErrCorrupt},
		{"no such table: es_floor", ErrCorrupt},
		{"no such column: value", ErrCorrupt},
		{"disk I/O error", ErrUnavailable},
	} {
		if got := mapError(errors.New(test.text)); !errors.Is(got, test.want) {
			t.Errorf("mapError(%q) = %v, want %v", test.text, got, test.want)
		}
	}
}
