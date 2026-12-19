package controlstate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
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
	store := openAt(t, dir)
	stored, err := store.Installation(context.Background())
	if err != nil || stored != installation {
		t.Fatalf("stored installation %+v (%v), want %+v", stored, err, installation)
	}
	if got := floorOf(t, store); got != floor {
		t.Fatalf("stored floor %+v, want %+v", got, floor)
	}
	info, err := os.Lstat(filepath.Join(dir, FileName))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the database file has mode %v (%v), want 0600", info.Mode().Perm(), err)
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

// The connection Open gives runs with the settings the floor's rules rest
// on, read here from outside the code that sets them: an exclusive lock, so
// one ES at a time; WAL with synchronous FULL, so a floor stored before use
// survives a power loss; and no trusted schema.
func TestOpenRunsWithTheDurableExclusiveSettings(t *testing.T) {
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir).(*sqliteStore)
	for name, want := range map[string]string{"locking_mode": "exclusive", "journal_mode": "wal", "synchronous": "2", "trusted_schema": "0"} {
		var got string
		if err := store.conn.QueryRowContext(context.Background(), "PRAGMA "+name).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if strings.ToLower(got) != want {
			t.Fatalf("PRAGMA %s = %q, want %q", name, got, want)
		}
	}
}

func TestOpenRefusesAMissingDatabase(t *testing.T) {
	if _, err := Open(context.Background(), newFolder(t)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("open of an empty folder: %v", err)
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
	} {
		t.Run(name, func(t *testing.T) {
			dir := newFolder(t)
			initAt(t, dir, 0)
			spoil(t, dir)
			if err := openWithin(t, dir, 30*time.Second); !errors.Is(err, ErrUnsafe) {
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

	if _, _, _, err := Restore(ctx, newFolder(t), 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a restore of a missing database: %v", err)
	}
	if _, _, _, err := Restore(ctx, dir, -1); err == nil {
		t.Fatal("a restore accepted a negative floor")
	}
}
