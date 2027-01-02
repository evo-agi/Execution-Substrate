package controlstate

import (
	"bytes"
	"context"
	"database/sql/driver"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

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
// exist yet, and other is a folder with another database.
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
}

// writtenHost returns three folders beside each other: dir, with a database that
// holds revision 1 of the owner's policy and two decisions, or nothing when
// empty; other, with a copy of that database; and aside, which does not exist.
func writtenHost(t *testing.T, database []byte, empty bool) (dir, aside, other string) {
	t.Helper()
	dir = newFolder(t)
	aside, other = filepath.Join(filepath.Dir(dir), "aside"), filepath.Join(filepath.Dir(dir), "other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, folder := range []string{dir, other} {
		if folder == dir && empty {
			continue
		}
		if err := os.WriteFile(filepath.Join(folder, FileName), database, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, aside, other
}

func databaseToWrite(t *testing.T) []byte {
	t.Helper()
	dir := newFolder(t)
	initAt(t, dir, 5)
	store := openAt(t, dir)
	addPolicy(t, store, 1)
	for range 2 {
		if _, _, err := store.AppendDecision(context.Background(), refused("signer_revoked")); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	database, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	return database
}

// writtenIn says whether the database in dir has the write of c. Nothing, or a
// file that is no installation database yet, has not.
func writtenIn(t *testing.T, c commandWriteCase, dir string) bool {
	t.Helper()
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return false
	}
	store, err := Open(context.Background(), dir)
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrUnsupported) {
		return false
	}
	if err != nil {
		t.Fatalf("open %s afterwards: %v", dir, err)
	}
	defer store.Close()
	return c.stored(t, store)
}

// requireTrueAnswer checks what a command said, err, against the databases at
// its path and aside, and returns whether its write went aside.
func requireTrueAnswer(t *testing.T, c commandWriteCase, when string, err error, dir, aside string) (storedAside bool) {
	t.Helper()
	here, away := writtenIn(t, c, dir), writtenIn(t, c, aside)
	switch {
	case err == nil && !here:
		t.Fatalf("%s: the command says that it is done, and the database at its path does not have the write (the one moved away: %v)", when, away)
	case errors.Is(err, ErrStoredElsewhere):
		if here || !away || !errors.Is(err, ErrReplaced) {
			t.Fatalf("%s: %v, and the write is in the database at the path: %v, in the one moved away: %v", when, err, here, away)
		}
		return true
	case err != nil && (here || away):
		t.Fatalf("%s: %v, and the write is in the database at the path: %v, in the one moved away: %v", when, err, here, away)
	}
	return false
}

// A command says that it is done only when the database at its path has what it
// wrote, whenever another database, or nothing, comes to that path while it runs.
// When its write is in the database that was moved away, it says so.
func TestACommandIsDoneOnlyWhenTheDatabaseAtItsPathHasTheWrite(t *testing.T) {
	database := databaseToWrite(t)
	for name, c := range commandWrites {
		for way, exchange := range exchanges {
			t.Run(name+", "+way, func(t *testing.T) {
				moments, asideCount := 0, 0
				for ask := int64(1); ; ask++ {
					dir, aside, other := writtenHost(t, database, name == "init")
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
						asideCount++
					}
				}
				if moments < 5 {
					t.Fatalf("the command was disturbed at %d moments only", moments)
				}
				// The other two ask their context nothing after the write:
				// TestAnExchangeDuringTheWriteIsNotDone disturbs them there.
				if (name == "mark-restored" || name == "init") && asideCount == 0 {
					t.Fatal("no moment after the write was tried")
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

// The path can also change after SQLite has begun to write, which it does not
// notice. Then the write is stored in the database that was moved away.
func TestAnExchangeDuringTheWriteIsNotDone(t *testing.T) {
	database := databaseToWrite(t)
	for name, c := range map[string]struct {
		write func(ctx context.Context, store Database) error
		on    string
	}{
		"install": {installSecond, "INSERT ON es_owner_policy"},
		"trim":    {trimFirst, "DELETE ON es_decision"},
	} {
		for way, exchange := range exchanges {
			t.Run(name+", "+way, func(t *testing.T) {
				dir, aside, other := writtenHost(t, database, false)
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
				if !requireTrueAnswer(t, commandWrites[name], way, err, dir, aside) {
					t.Fatalf("the write went to the database that was moved away, and the command says: %v", err)
				}
			})
		}
	}
}

// The error names what is at the path now, and another database there stays as
// it is, also when es state init ends this way.
func TestAReplacedDatabaseIsNamedAndLeftAlone(t *testing.T) {
	database := databaseToWrite(t)
	for way, want := range map[string]string{
		"another folder": "something else is at ",
		"another file":   "something else is at ",
		"no folder":      "nothing is at ",
	} {
		t.Run(way, func(t *testing.T) {
			dir, aside, other := writtenHost(t, database, false)
			store := openAt(t, dir)
			if err := exchanges[way](dir, aside, other); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, FileName)
			err := installSecond(context.Background(), store)
			if text := ErrReplaced.Error() + ": " + want + path + " now"; !errors.Is(err, ErrReplaced) || errors.Is(err, ErrStoredElsewhere) || err.Error() != text {
				t.Fatalf("install: %v, want %s", err, text)
			}
			if now, err := os.ReadFile(path); way != "no folder" && (err != nil || !bytes.Equal(now, database)) {
				t.Fatalf("the other database changed (%v)", err)
			}
		})
	}
	t.Run("a path that cannot be read", func(t *testing.T) {
		dir, aside, _ := writtenHost(t, database, false)
		store := openAt(t, dir)
		if err := errors.Join(os.Rename(dir, aside), os.WriteFile(dir, nil, 0o600)); err != nil {
			t.Fatal(err)
		}
		unseen := func(err error) bool {
			return errors.Is(err, ErrUnavailable) && !errors.Is(err, ErrReplaced) && strings.Contains(err.Error(), "ES cannot see whether it is still at its path: ")
		}
		if err := installSecond(context.Background(), store); !unseen(err) || errors.Is(err, ErrStoredElsewhere) {
			t.Fatalf("install: %v", err)
		}
		if err := store.(*sqliteStore).checkStored(); !unseen(err) || !errors.Is(err, ErrStoredElsewhere) {
			t.Fatalf("after a write: %v", err)
		}
	})
	t.Run("init", func(t *testing.T) {
		replaced := 0
		for ask := int64(1); ; ask++ {
			dir, aside, other := writtenHost(t, database, true)
			left := new(atomic.Int64)
			left.Store(ask)
			_, _, err := Init(askedContext{Context: context.Background(), left: left, act: func() { _ = exchanges["another folder"](dir, aside, other) }}, dir, 77)
			if left.Load() > 0 {
				break
			}
			if !errors.Is(err, ErrReplaced) {
				continue
			}
			replaced++
			if now, err := os.ReadFile(filepath.Join(dir, FileName)); err != nil || !bytes.Equal(now, database) {
				t.Fatalf("es state init changed or removed the other database (%v)", err)
			}
		}
		if replaced == 0 {
			t.Fatal("es state init never found another database at its path")
		}
	})
}

// Every write of a command goes through commandWrite, which looks at the path. A
// new function with a transaction of its own fails here: a command's belongs in
// commandWrite, and one of a running ES on this list.
func TestEveryWriteOfACommandLooksAtThePath(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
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
			function, ok := declaration.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(function, func(node ast.Node) bool {
				if selector, ok := node.(*ast.SelectorExpr); ok && slices.Contains([]string{"transaction", "BeginTx", "commandWrite"}, selector.Sel.Name) {
					callers[selector.Sel.Name] = append(callers[selector.Sel.Name], function.Name.Name)
				}
				return true
			})
		}
	}
	for call, want := range map[string][]string{
		"commandWrite": {"AddOwnerPolicy", "Restore", "TrimDecisions", "initSchema"},
		"transaction":  {"ConfirmFloor", "SetHandoff", "appendDecision", "commandWrite"},
		"BeginTx":      {"RaiseFloor", "settle", "transaction"},
	} {
		slices.Sort(callers[call])
		if !slices.Equal(callers[call], want) {
			t.Errorf("%s is called by %v, want %v", call, callers[call], want)
		}
	}
}
