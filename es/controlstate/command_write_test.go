package controlstate

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"modernc.org/sqlite"
)

// commandWrite is the write of one command, on the database in a folder.
type commandWriteCase struct {
	run func(ctx context.Context, dir string) error
	// stored says whether a database has the write.
	stored func(t *testing.T, store Database) bool
}

// commandWrites are what `es policy install`, `es state mark-restored`, `es
// decisions trim` and `es state init` store.
var commandWrites = map[string]commandWriteCase{
	"install": {
		run: func(ctx context.Context, dir string) error {
			store, err := Open(ctx, dir)
			if err != nil {
				return err
			}
			defer store.Close()
			return installSecond(ctx, store)
		},
		stored: func(t *testing.T, store Database) bool { return policyFloorOf(t, store).Value == 2 },
	},
	"mark-restored": {
		run: func(ctx context.Context, dir string) error {
			_, _, _, err := Restore(ctx, dir, 9, 3, [32]byte{3})
			return err
		},
		stored: func(t *testing.T, store Database) bool { return policyFloorOf(t, store).Value == 3 },
	},
	"trim": {
		run: func(ctx context.Context, dir string) error {
			store, err := Open(ctx, dir)
			if err != nil {
				return err
			}
			defer store.Close()
			return trimFirst(ctx, store)
		},
		stored: func(t *testing.T, store Database) bool {
			held, err := store.DecisionRange(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			return held.First == 2
		},
	},
	"init": {
		run: func(ctx context.Context, dir string) error {
			_, _, err := Init(ctx, dir, 77)
			return err
		},
		stored: func(t *testing.T, store Database) bool { return floorOf(t, store).Value == 77 },
	},
}

func installSecond(ctx context.Context, store Database) error {
	next, digest := policyRevision(2)
	return store.AddOwnerPolicy(ctx, next, digest)
}

func trimFirst(ctx context.Context, store Database) error {
	var first StoredDecision
	if err := store.Decisions(context.Background(), 0, func(entry StoredDecision) error {
		if entry.Sequence == 1 {
			first = entry
		}
		return nil
	}); err != nil {
		return err
	}
	_, err := store.TrimDecisions(ctx, 1, first.Hash)
	return err
}

// askedContext is a context that calls act when the code asks it for the nth
// time whether it has ended.
type askedContext struct {
	context.Context
	left *atomic.Int64
	act  func()
}

func (c askedContext) asked() {
	if c.left.Add(-1) == 0 {
		c.act()
	}
}

func (c askedContext) Done() <-chan struct{} {
	c.asked()
	return c.Context.Done()
}

func (c askedContext) Err() error {
	c.asked()
	return c.Context.Err()
}

// exchanges are the ways in which something else or nothing comes to the path of
// the database in dir. What was there goes to the folder aside, which does not
// exist yet, and other is a folder with an older database. The ways that
// overwrite (overwrites) write that one into the file at the path and move
// nothing.
var exchanges = map[string]func(dir, aside, other string) error{
	"another folder": func(dir, aside, other string) error {
		return errors.Join(os.Rename(dir, aside), os.Rename(other, dir))
	},
	"no folder": func(dir, aside, _ string) error { return os.Rename(dir, aside) },
	"another file": func(dir, aside, other string) error {
		names, err := filepath.Glob(filepath.Join(dir, "*"))
		if err = errors.Join(err, os.Mkdir(aside, 0o700)); err != nil {
			return err
		}
		for _, name := range names {
			err = errors.Join(err, os.Rename(name, filepath.Join(aside, filepath.Base(name))))
		}
		return errors.Join(err, os.Rename(filepath.Join(other, FileName), filepath.Join(dir, FileName)))
	},
	"a copy over the file":     func(dir, _, other string) error { return overwrite(dir, other, os.O_TRUNC) },
	"a copy of its pages only": func(dir, _, other string) error { return overwrite(dir, other, 0) },
}

func overwrites(way string) bool { return strings.HasPrefix(way, "a copy ") }

// overwrite writes the database in other into the file at the path of the one in
// dir, as cp does with os.O_TRUNC, and dd conv=notrunc without it.
func overwrite(dir, other string, flag int) error {
	older, err := os.ReadFile(filepath.Join(other, FileName))
	if err != nil {
		return err
	}
	file, err := os.OpenFile(filepath.Join(dir, FileName), os.O_WRONLY|os.O_CREATE|flag, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(older)
	return errors.Join(err, file.Close())
}

// writtenHost returns three folders beside each other: dir, with the newer of
// databases, or nothing when empty; other, with the older one; and aside, which
// does not exist.
func writtenHost(t *testing.T, databases [2][]byte, empty bool) (dir, aside, other string) {
	t.Helper()
	dir = newFolder(t)
	aside, other = filepath.Join(filepath.Dir(dir), "aside"), filepath.Join(filepath.Dir(dir), "other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	for i, folder := range []string{other, dir} {
		if folder == dir && empty {
			continue
		}
		path := filepath.Join(folder, FileName)
		if err := os.WriteFile(path, databases[i], 0o600); err != nil {
			t.Fatal(err)
		}
		// Files that a test writes in one go can have the same time.
		written := time.Now().Add(time.Duration(i-2) * time.Hour)
		if err := os.Chtimes(path, written, written); err != nil {
			t.Fatal(err)
		}
	}
	return dir, aside, other
}

// databasesToWrite returns two states of one installation, which both hold
// revision 1 of the owner's policy: the older with one decision, the newer with
// two.
func databasesToWrite(t *testing.T) (databases [2][]byte) {
	t.Helper()
	dir := newFolder(t)
	initAt(t, dir, 5)
	for i := range databases {
		store := openAt(t, dir)
		if i == 0 {
			addPolicy(t, store, 1)
		}
		if _, _, err := store.AppendDecision(context.Background(), refused("signer_revoked")); err != nil {
			t.Fatal(err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		var err error
		if databases[i], err = os.ReadFile(filepath.Join(dir, FileName)); err != nil {
			t.Fatal(err)
		}
	}
	return databases
}

// writtenIn says whether the database in dir has the write of c. Nothing, a file
// that is no installation database yet, and a damaged one have not.
func writtenIn(t *testing.T, c commandWriteCase, dir string) bool {
	t.Helper()
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return false
	}
	store, err := Open(context.Background(), dir)
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrUnsupported) || errors.Is(err, ErrCorrupt) {
		return false
	}
	if err != nil {
		t.Fatalf("open %s afterwards: %v", dir, err)
	}
	defer store.Close()
	return c.stored(t, store)
}

// requireTrueAnswer checks what a command said, err, against the databases at
// its path and aside after an exchange, and returns whether it said that its
// write was stored.
func requireTrueAnswer(t *testing.T, c commandWriteCase, way string, err error, dir, aside string) (saysStored bool) {
	t.Helper()
	here, away := writtenIn(t, c, dir), writtenIn(t, c, aside)
	answer := func() string {
		return fmt.Sprintf("the command says %v, and the write is in the database at the path: %v, in the one moved away: %v", err, here, away)
	}
	switch {
	case err == nil && !here:
		t.Fatal(answer())
	case errors.Is(err, ErrStoredUnconfirmed):
		// SQLite can store its write after another program wrote into the
		// file. The database there then has the write, and not all of its own.
		if !overwrites(way) && (here || !away || !errors.Is(err, ErrReplaced)) {
			t.Fatal(answer())
		}
		return true
	case err != nil && (here || away):
		t.Fatal(answer())
	}
	return false
}

// A command says that it is done only when the database at its path has what it
// wrote, whenever another database, or nothing, comes to that path while it runs,
// or something writes an older one into the file there. When its write was stored
// all the same, it says so.
func TestACommandIsDoneOnlyWhenTheDatabaseAtItsPathHasTheWrite(t *testing.T) {
	databases := databasesToWrite(t)
	for name, c := range commandWrites {
		for way, exchange := range exchanges {
			t.Run(name+", "+way, func(t *testing.T) {
				t.Parallel()
				moments, stored := 0, 0
				for ask := int64(1); ; ask++ {
					dir, aside, other := writtenHost(t, databases, name == "init")
					left := new(atomic.Int64)
					left.Store(ask)
					var failed error
					err := c.run(askedContext{Context: context.Background(), left: left, act: func() { failed = exchange(dir, aside, other) }}, dir)
					if failed != nil {
						t.Fatal(failed)
					}
					if left.Load() > 0 {
						if err != nil || !writtenIn(t, c, dir) {
							t.Fatalf("control: undisturbed, the command ends with %v", err)
						}
						break
					}
					moments++
					if requireTrueAnswer(t, c, way, err, dir, aside) {
						stored++
					}
				}
				if moments < 5 || stored < 5 {
					t.Fatalf("the command was disturbed at %d moments, %d of them after the write", moments, stored)
				}
			})
		}
	}
}

var (
	exchangeDuringWrite func() error
	_                   = registerExchange()
)

// registerExchange gives SQLite a function that runs exchangeDuringWrite, for a
// trigger of a test.
func registerExchange() bool {
	sqlite.MustRegisterScalarFunction("exchange_for_the_test", 0, func(*sqlite.FunctionContext, []driver.Value) (driver.Value, error) {
		return nil, exchangeDuringWrite()
	})
	return true
}

// The path and the file can also change after SQLite has begun to write, which it
// does not notice. Then the write is stored in the database that was moved away,
// or into the file that something else wrote.
func TestAnExchangeDuringTheWriteIsNotDone(t *testing.T) {
	databases := databasesToWrite(t)
	for name, c := range map[string]struct {
		write func(ctx context.Context, store Database) error
		on    string
	}{
		"install": {installSecond, "INSERT ON es_owner_policy"},
		"trim":    {trimFirst, "DELETE ON es_decision"},
	} {
		for way, exchange := range exchanges {
			t.Run(name+", "+way, func(t *testing.T) {
				dir, aside, other := writtenHost(t, databases, false)
				store := openAt(t, dir).(*sqliteStore)
				if _, err := store.conn.ExecContext(context.Background(), "CREATE TEMP TRIGGER exchange AFTER "+c.on+" BEGIN SELECT exchange_for_the_test(); END"); err != nil {
					t.Fatal(err)
				}
				times := 0
				exchangeDuringWrite = func() error { times++; return exchange(dir, aside, other) }
				err := c.write(context.Background(), store)
				if closeErr := store.Close(); closeErr != nil {
					t.Fatal(closeErr)
				}
				if times != 1 {
					t.Fatalf("the path changed %d times during the write", times)
				}
				saysStored := requireTrueAnswer(t, commandWrites[name], way, err, dir, aside)
				if (way == "another folder" || way == "another file") && !strings.Contains(fmt.Sprint(err), ": something else is at ") {
					t.Fatalf("the error does not say what is at the path: %v", err)
				}
				// The older database differs from the newer one only in what a
				// trim writes, so after the trim the file is as it should be.
				if want := !(overwrites(way) && name == "trim"); saysStored != want {
					t.Fatalf("the command says %v", err)
				}
			})
		}
	}
}

// Before its write a command refuses a database that is no longer the one it
// opened, names what is at the path, and leaves it as it is.
func TestAReplacedDatabaseIsNamedAndLeftAlone(t *testing.T) {
	databases := databasesToWrite(t)
	for way, want := range map[string]string{
		"another folder":           "something else is at %s now",
		"another file":             "something else is at %s now",
		"no folder":                "nothing is at %s now",
		"a copy over the file":     "something else wrote to %s",
		"a copy of its pages only": "something else wrote to %s",
	} {
		t.Run(way, func(t *testing.T) {
			dir, aside, other := writtenHost(t, databases, false)
			store := openAt(t, dir)
			if err := exchanges[way](dir, aside, other); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, FileName)
			err := installSecond(context.Background(), store)
			if text := ErrReplaced.Error() + ": " + fmt.Sprintf(want, path); !errors.Is(err, ErrReplaced) || errors.Is(err, ErrStoredUnconfirmed) || err.Error() != text {
				t.Fatalf("install: %v, want %s", err, text)
			}
			if now, err := os.ReadFile(path); way != "no folder" && (err != nil || !bytes.Equal(now, databases[0])) {
				t.Fatalf("the other database changed (%v)", err)
			}
		})
	}
	t.Run("a path that cannot be read", func(t *testing.T) {
		dir, aside, _ := writtenHost(t, databases, false)
		store := openAt(t, dir)
		if err := errors.Join(os.Rename(dir, aside), os.WriteFile(dir, nil, 0o600)); err != nil {
			t.Fatal(err)
		}
		if err := installSecond(context.Background(), store); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrReplaced) || errors.Is(err, ErrStoredUnconfirmed) ||
			!strings.Contains(err.Error(), "ES cannot see whether it is still at its path: ") {
			t.Fatalf("install: %v", err)
		}
	})
}

// Reading the database again tells it from the one before the write for each
// command, also where a new revision of the owner's policy raises no floor: after a
// restore the floor can be above the revisions that the copy has.
func TestTheDatabaseFromBeforeTheWriteIsToldFromTheOneAfter(t *testing.T) {
	ctx := context.Background()
	dir, _, other := writtenHost(t, databasesToWrite(t), false)
	older := databaseFile{path: filepath.Join(other, FileName)}
	newer := databaseFile{path: filepath.Join(dir, FileName)}
	for _, name := range []string{"mark-restored", "install", "trim", "mark-restored"} {
		before, err := os.ReadFile(newer.path)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(os.WriteFile(older.path, before, 0o600), commandWrites[name].run(ctx, dir)); err != nil {
			t.Fatal(err)
		}
		store := openAt(t, dir).(*sqliteStore)
		written, err := loadContents(ctx, store.conn)
		if err := errors.Join(err, store.Close()); err != nil {
			t.Fatal(err)
		}
		if name != "trim" && written.floors.OwnerPolicy.Value != 3 {
			t.Fatalf("control: after %s the floor of the policy is %d", name, written.floors.OwnerPolicy.Value)
		}
		if err := readAgain(ctx, newer, written); err != nil {
			t.Fatalf("after %s: %v", name, err)
		}
		if err := readAgain(ctx, older, written); !errors.Is(err, ErrReplaced) {
			t.Fatalf("the database from before %s is taken for the one after: %v", name, err)
		}
	}
}

// A reading that stops before its end never passes for one that found what was
// written, at whatever step it stops. Here nothing was written, so that it cannot
// have found it before it stopped.
func TestAReadingThatStopsFindsNothing(t *testing.T) {
	dir, _, _ := writtenHost(t, databasesToWrite(t), false)
	file := databaseFile{path: filepath.Join(dir, FileName)}
	stopped, toTheEnd := 0, 0
	// Readings differ in how often they ask, so one that reached its end does not
	// yet mean that every step had its turn.
	for ask := int64(1); toTheEnd < 30; ask++ {
		ctx, cancel := context.WithCancel(context.Background())
		left := new(atomic.Int64)
		left.Store(ask)
		err := readAgain(askedContext{Context: ctx, left: left, act: cancel}, file, contents{})
		cancel()
		if err == nil {
			t.Fatalf("stopped at question %d, the reading has found what nobody wrote", ask)
		}
		if errors.Is(err, ErrUnavailable) {
			stopped++
		}
		if left.Load() > 0 {
			toTheEnd++
			if !errors.Is(err, ErrReplaced) || stopped < 20 {
				t.Fatalf("control: stopped %d times, and a reading to the end: %v", stopped, err)
			}
		}
	}
}

// What ES itself wrote through an open database is no reason to refuse a command
// on it.
func TestAnOwnWriteIsNotTakenForAnothers(t *testing.T) {
	databases := databasesToWrite(t)
	for name, write := range map[string]func(ctx context.Context, store Database, floor Floor) error{
		"a floor raised": func(ctx context.Context, store Database, floor Floor) error {
			_, err := store.RaiseFloor(ctx, FloorTrustSequence, floor.Revision, floor.Value+1, digestOf(1))
			return err
		},
		"a floor confirmed": func(ctx context.Context, store Database, floor Floor) error {
			_, err := store.ConfirmFloor(ctx, FloorTrustSequence, floor.Revision)
			return err
		},
		"a decision": func(ctx context.Context, store Database, _ Floor) error {
			_, _, err := store.AppendDecision(ctx, refused("signer_revoked"))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir, _, _ := writtenHost(t, databases, false)
			store := openAt(t, dir)
			if err := write(context.Background(), store, floorOf(t, store)); err != nil {
				t.Fatal(err)
			}
			if err := installSecond(context.Background(), store); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A command reads its database again beside the connection that holds the lock.
// Closing the file there must not give up the lock: no other process may open the
// database before the command closes it.
func TestTheLockStaysWhileACommandReadsItsDatabaseAgain(t *testing.T) {
	dir, _, _ := writtenHost(t, databasesToWrite(t), false)
	store := openAt(t, dir)
	other := func() string {
		_, lines := startChild(t, "open", dir).wait(t)
		return strings.Join(lines, "\n")
	}
	for when, command := range map[string]func(context.Context, Database) error{"an install": installSecond, "a trim": trimFirst} {
		if err := command(context.Background(), store); err != nil {
			t.Fatal(err)
		}
		if got := other(); got != "open: "+ErrHeld.Error()+": database is locked (5) (SQLITE_BUSY)" {
			t.Fatalf("after %s, another process that opens the database gets %q", when, got)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if got := other(); got != "done" {
		t.Fatalf("control: after the close, another process gets %q", got)
	}
}

// es state init never changes or removes a database that comes to its path while
// it runs, at whatever moment and however it then ends, and cleans up what it made.
func TestInitLeavesAnotherDatabaseAlone(t *testing.T) {
	databases := databasesToWrite(t)
	requireLeft := func(t *testing.T, when string, initErr error, dir string) {
		t.Helper()
		if now, err := os.ReadFile(filepath.Join(dir, FileName)); err != nil || !bytes.Equal(now, databases[0]) {
			t.Fatalf("%s: es state init ended with %v, and the other database is changed or gone (%v)", when, initErr, err)
		}
		requireNoScratchFiles(t, dir)
	}
	for way, exchange := range exchanges {
		if way == "no folder" {
			continue
		}
		t.Run(way, func(t *testing.T) {
			t.Parallel()
			exists := 0
			for ask := int64(1); ; ask++ {
				dir, aside, other := writtenHost(t, databases, true)
				left := new(atomic.Int64)
				left.Store(ask)
				_, _, err := Init(askedContext{Context: context.Background(), left: left, act: func() { _ = exchange(dir, aside, other) }}, dir, 77)
				if left.Load() > 0 {
					break
				}
				requireLeft(t, fmt.Sprintf("question %d", ask), err, dir)
				if errors.Is(err, ErrExists) {
					exists++
				}
			}
			// Both right after es state init made its file and right before it gives
			// that one the name, where the folder that came has no such file.
			if exists < 2 {
				t.Fatal("es state init did not say at each such moment that there is a database")
			}
		})
	}
	// The code asks its context nothing between most of its steps.
	t.Run("at random moments", func(t *testing.T) {
		t.Parallel()
		rng := rand.New(rand.NewSource(3501))
		answers := map[string]int{}
		for range 150 {
			dir, _, other := writtenHost(t, databases, true)
			wait, moved := time.Duration(rng.Intn(40_000))*time.Microsecond, make(chan error)
			go func() {
				time.Sleep(wait)
				moved <- os.Rename(filepath.Join(other, FileName), filepath.Join(dir, FileName))
			}()
			_, _, err := Init(context.Background(), dir, 77)
			if err := <-moved; err != nil {
				t.Fatal(err)
			}
			requireLeft(t, wait.String(), err, dir)
			answers[fmt.Sprintf("exists %t, stored %t", errors.Is(err, ErrExists), errors.Is(err, ErrStoredUnconfirmed))]++
		}
		t.Logf("answers of es state init: %v", answers)
	})
}

func requireNoScratchFiles(t *testing.T, dir string) {
	t.Helper()
	if left, err := filepath.Glob(filepath.Join(dir, FileName+".init-*")); err != nil || len(left) > 0 {
		t.Fatalf("es state init left %v (%v)", left, err)
	}
}

// es state init takes the name of the database only for a whole database, and not
// beside a file that SQLite would take for a part of it. Before that it stores
// nothing, says so, and can run again.
func TestInitNamesOnlyAWholeDatabase(t *testing.T) {
	databases := databasesToWrite(t)
	for name, c := range map[string]struct {
		disturb func(dir, aside string, own []string) error
		want    error
		text    string
	}{
		"a journal at the path": {func(dir, _ string, _ []string) error {
			return os.WriteFile(filepath.Join(dir, FileName+"-journal"), nil, 0o600)
		}, ErrExists, FileName + "-journal"},
		"another database in its own file": {func(_, _ string, own []string) error {
			if len(own) == 0 {
				return nil
			}
			return os.WriteFile(own[0], databases[0], 0o600)
		}, ErrReplaced, "does not have it"},
		"no folder": {func(dir, aside string, _ []string) error { return os.Rename(dir, aside) }, ErrReplaced, "nothing is at "},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			refused, refusedWhole := 0, 0
			for ask := int64(1); ; ask++ {
				dir, aside, _ := writtenHost(t, databases, true)
				path := filepath.Join(dir, FileName)
				named, whole := false, false
				left := new(atomic.Int64)
				left.Store(ask)
				var failed error
				_, _, err := Init(askedContext{Context: context.Background(), left: left, act: func() {
					own, globErr := filepath.Glob(path + ".init-????????????????????????????????")
					_, lstatErr := os.Lstat(path)
					named = lstatErr == nil
					// es state init has closed its database: SQLite's journal is gone.
					if _, err := os.Lstat(strings.Join(own, "") + "-journal"); len(own) == 1 && errors.Is(err, fs.ErrNotExist) {
						info, err := os.Lstat(own[0])
						whole = err == nil && info.Size() > 0
					}
					failed = errors.Join(globErr, c.disturb(dir, aside, own))
				}}, dir, 77)
				if failed != nil {
					t.Fatal(failed)
				}
				if left.Load() > 0 {
					break
				}
				// The own file can also change once es state init has read it. Then
				// it finds that after the file has the name.
				late := name == "another database in its own file" && errors.Is(err, ErrStoredUnconfirmed)
				if named || err == nil || late {
					continue
				}
				if _, lstatErr := os.Lstat(path); !errors.Is(lstatErr, fs.ErrNotExist) || errors.Is(err, ErrStoredUnconfirmed) {
					t.Fatalf("question %d: %v, and there is a database at the path (%v)", ask, err, lstatErr)
				}
				if errors.Is(err, c.want) && strings.Contains(err.Error(), c.text) {
					refused++
					if whole {
						refusedWhole++
					}
				}
				if name != "no folder" {
					requireNoScratchFiles(t, dir)
				}
			}
			if refused < 2 || refusedWhole == 0 {
				t.Fatalf("es state init was refused with %q %d times, and %d times after it had made the database", c.text, refused, refusedWhole)
			}
		})
	}
}

// When the folder cannot be synced, the name of the new database may not outlast a
// crash, and es state init says so.
func TestInitSaysWhenItsFolderCannotBeSynced(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a folder whatever its mode")
	}
	dir := newFolder(t)
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatal(err)
	}
	_, _, err := Init(context.Background(), dir, 77)
	if chmodErr := os.Chmod(dir, 0o700); chmodErr != nil {
		t.Fatal(chmodErr)
	}
	if !errors.Is(err, ErrStoredUnconfirmed) || !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrReplaced) {
		t.Fatalf("init in a folder that cannot be read: %v", err)
	}
	if floor := floorOf(t, openAt(t, dir)); floor.Value != 77 {
		t.Fatalf("the database has the floor %d", floor.Value)
	}
}

// SQLite undoes a write that a crash cut short when it opens the database, which
// changes the file. A command does not take that for a write of something else.
func TestACommandWorksOnADatabaseThatACrashLeftInTheMiddleOfAWrite(t *testing.T) {
	ctx := context.Background()
	databases := databasesToWrite(t)
	dir, _, other := writtenHost(t, databases, false)
	raw, err := sql.Open("sqlite", "file:"+filepath.Join(other, FileName)+"?_pragma=cache_size(1)")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	tx, err := raw.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, "CREATE TABLE unfinished AS WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 200) SELECT randomblob(4000) AS b FROM n"); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", "-journal"} {
		left, err := os.ReadFile(filepath.Join(other, FileName+suffix))
		if err != nil {
			t.Fatal(err)
		}
		if suffix == "" && len(left) <= len(databases[0]) {
			t.Fatal("control: the write has not reached the file")
		}
		if err := os.WriteFile(filepath.Join(dir, FileName+suffix), left, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := installSecond(ctx, openAt(t, dir)); err != nil {
		t.Fatal(err)
	}
}

// A file that another program wrote to is found by its size and by its time.
func TestAWriteOfAnotherProgramIsFoundByTheSizeOrTheTime(t *testing.T) {
	path := filepath.Join(newFolder(t), FileName)
	then := time.Now().Add(-time.Hour)
	write := func(text string, written time.Time) {
		t.Helper()
		if err := errors.Join(os.WriteFile(path, []byte(text), 0o600), os.Chtimes(path, written, written)); err != nil {
			t.Fatal(err)
		}
	}
	write("one", then)
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	file := databaseFile{path, info}
	if err := file.check(); err != nil {
		t.Fatalf("control: %v", err)
	}
	for name, change := range map[string]func(){
		"another size": func() { write("longer", then) },
		"another time": func() { write("two", then.Add(time.Second)) },
	} {
		change()
		if err := file.check(); !errors.Is(err, ErrReplaced) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// What has a name keeps it: the database gets only a free one.
func TestADatabaseGetsOnlyAFreeName(t *testing.T) {
	dir := newFolder(t)
	from, to := filepath.Join(dir, "from"), filepath.Join(dir, "to")
	for name, text := range map[string]string{from: "own", to: "another's"} {
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := renameToFreeName(from, to); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("rename to a name that is taken: %v", err)
	}
	for name, want := range map[string]string{from: "own", to: "another's"} {
		if text, err := os.ReadFile(name); err != nil || string(text) != want {
			t.Fatalf("%s has %q, %v", name, text, err)
		}
	}
	if err := errors.Join(os.Remove(to), renameToFreeName(from, to)); err != nil {
		t.Fatal(err)
	}
	if text, err := os.ReadFile(to); err != nil || string(text) != "own" {
		t.Fatalf("after the rename %s has %q, %v", to, text, err)
	}
}

// Something can also take the name between the look for it and the step that takes
// it. That step then fails, and es state init says what is there.
func TestANameThatIsTakenInTheLastMomentIsRefused(t *testing.T) {
	dir := newFolder(t)
	own, path, others := filepath.Join(dir, "own"), filepath.Join(dir, FileName), filepath.Join(dir, "others")
	named, refused := 0, 0
	for try := range 2000 {
		for name, text := range map[string]string{own: "own", others: "another's"} {
			if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		start, taken := make(chan struct{}), make(chan error)
		// Each of the two is the later one in turn, by a time that grows from nothing,
		// and the first two times by one that is always enough.
		wait := func(later int) {
			if try%2 != later {
				return
			}
			if try < 2 {
				time.Sleep(20 * time.Millisecond)
			}
			for range try % 200 {
				_, _ = os.Lstat(dir)
			}
		}
		go func() {
			<-start
			wait(0)
			taken <- os.Link(others, path)
		}()
		close(start)
		wait(1)
		err := nameDatabase(own, path)
		linkErr := <-taken
		text, readErr := os.ReadFile(path)
		switch {
		case readErr != nil:
			t.Fatal(readErr)
		case err == nil && errors.Is(linkErr, fs.ErrExist) && string(text) == "own":
			named++
		case errors.Is(err, ErrExists) && linkErr == nil && string(text) == "another's":
			refused++
		default:
			t.Fatalf("try %d: the name: %v, the other file: %v, and the path has %q", try, err, linkErr, text)
		}
		for _, name := range []string{own, path, others} {
			_ = os.Remove(name)
		}
	}
	t.Logf("named %d, refused %d", named, refused)
	if named == 0 || refused == 0 {
		t.Fatal("control: one of the two was always first")
	}
}

// Every write of a command goes through commandWrite or ends with readBack, which
// look at the path. A new function with a transaction of its own, or a statement
// outside of one, fails here: a command's belongs in commandWrite, and one of a
// running ES on this list. Files are removed by name only where the name was drawn.
func TestEveryWriteOfACommandLooksAtThePath(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"commandWrite":        {"AddOwnerPolicy", "Restore", "TrimDecisions"},
		"readBack":            {"Init", "commandWrite"},
		"transaction":         {"ConfirmFloor", "SetHandoff", "appendDecision", "commandWrite", "makeDatabase"},
		"BeginTx":             {"RaiseFloor", "settle", "transaction"},
		"Begin":               nil,
		"Exec":                nil,
		"ExecContext":         nil,
		"Prepare":             nil,
		"PrepareContext":      nil,
		"Raw":                 nil,
		"removeDatabaseFiles": {"Init"},
		"Remove":              {"removeDatabaseFiles", "tryWrite"},
		"RemoveAll":           nil,
		"Rename":              nil,
	}
	callers := map[string][]string{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range file.Decls {
			place := "a declaration in " + name
			if function, ok := declaration.(*ast.FuncDecl); ok {
				place = function.Name.Name
			}
			ast.Inspect(declaration, func(node ast.Node) bool {
				called := ""
				switch node := node.(type) {
				case *ast.SelectorExpr:
					called = node.Sel.Name
					// Every *sql.Tx is called tx.
					if on, ok := node.X.(*ast.Ident); ok && on.Name == "tx" && called == "ExecContext" {
						called = ""
					}
				case *ast.CallExpr:
					if function, ok := node.Fun.(*ast.Ident); ok {
						called = function.Name
					}
				}
				if _, listed := want[called]; listed && !slices.Contains(callers[called], place) {
					callers[called] = append(callers[called], place)
				}
				return true
			})
		}
	}
	for call, want := range want {
		slices.Sort(callers[call])
		if !slices.Equal(callers[call], want) {
			t.Errorf("%s is called by %v, want %v", call, callers[call], want)
		}
	}
}
