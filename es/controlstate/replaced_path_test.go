package controlstate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

// crashedFloor and crashedEntries are what crashedDatabase has committed.
const (
	crashedFloor   = 70
	crashedEntries = 3
)

// crashedDatabase makes a folder with an installation database as a crash in
// the middle of a write leaves it: some pages are written already, and only the
// -journal file beside it undoes them.
func crashedDatabase(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	source := newFolder(t)
	initAt(t, source, 0)
	store := openAt(t, source)
	if _, err := store.RaiseFloor(ctx, FloorTrustSequence, floorOf(t, store).Revision, crashedFloor, digestOf(crashedFloor)); err != nil {
		t.Fatal(err)
	}
	for i := range crashedEntries {
		appendTo(t, store, refused(fmt.Sprintf("entry_%d", i)))
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(source, FileName))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	// With a cache of one page SQLite writes the pages of a transaction to the
	// database file before it commits.
	for _, statement := range []string{
		"PRAGMA cache_size = 1", "PRAGMA journal_mode = PERSIST", "BEGIN IMMEDIATE",
		fmt.Sprintf("UPDATE es_floor SET value = %d, digest = NULL, revision = revision + 1", crashedFloor+5),
		"INSERT INTO es_decision (sequence, entry) VALUES (4, zeroblob(60000))",
		"INSERT INTO es_decision (sequence, entry) VALUES (5, zeroblob(60000))",
	} {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	crashed := newFolder(t)
	for _, name := range []string{FileName, FileName + "-journal"} {
		data, err := os.ReadFile(filepath.Join(source, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(crashed, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec("ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	return crashed
}

// requireCrashedDatabase checks that the database in dir opens with what
// crashedDatabase had committed.
func requireCrashedDatabase(t *testing.T, dir string) {
	t.Helper()
	if problem := crashedDatabaseProblem(dir); problem != "" {
		t.Fatalf("the other database %s", problem)
	}
}

func crashedDatabaseProblem(dir string) string {
	ctx := context.Background()
	store, err := Open(ctx, dir)
	if err != nil {
		return fmt.Sprintf("does not open: %v", err)
	}
	defer store.Close()
	floor, floorErr := store.Floor(ctx, FloorTrustSequence)
	held, heldErr := store.DecisionRange(ctx)
	if floorErr != nil || heldErr != nil || floor.Value != crashedFloor || held != (DecisionRange{First: 1, Last: crashedEntries}) {
		return fmt.Sprintf("holds floor %d (%v) and entries %+v (%v)", floor.Value, floorErr, held, heldErr)
	}
	return ""
}

// folderContent is every file in dir with its bytes.
func folderContent(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	content := map[string]string{}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		content[entry.Name()] = string(data)
	}
	return content
}

func requireFolderContent(t *testing.T, dir string, want map[string]string) {
	t.Helper()
	got := folderContent(t, dir)
	for name, data := range want {
		if have, ok := got[name]; !ok || have != data {
			t.Fatalf("the other database's %s is there: %t, %d bytes, unchanged: %t", name, ok, len(have), have == data)
		}
	}
	for name := range got {
		if _, ok := want[name]; !ok {
			t.Fatalf("%s is beside the other database", name)
		}
	}
}

// requireNothingToUndo checks that the -journal file of a closed database, when
// there is one, undoes nothing: SQLite looks at its first byte.
func requireNothingToUndo(t *testing.T, dir string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, FileName+"-journal"))
	if err == nil && len(data) > 0 && data[0] != 0 {
		t.Fatalf("the journal of a closed database begins with %x", data[:min(len(data), 8)])
	}
}

// exchanges put the database in another folder at dir's database path: with its
// files renamed over the old ones, or with the whole folder.
var exchanges = map[string]func(t *testing.T, other, dir string){
	"both files": func(t *testing.T, other, dir string) {
		for _, name := range []string{FileName + "-journal", FileName} {
			if err := os.Rename(filepath.Join(other, name), filepath.Join(dir, name)); err != nil {
				t.Error(err)
			}
		}
	},
	"folder": func(t *testing.T, other, dir string) {
		if err := os.Rename(dir, dir+"-old"); err != nil {
			t.Error(err)
		}
		if err := os.Rename(other, dir); err != nil {
			t.Error(err)
		}
	},
}

// Whatever takes the database's path while es state init works is there
// afterwards, byte for byte, and init refuses. The other database here comes
// from a crash, so it needs its -journal file too. It comes at every question
// that Init asks its context, in turn.
func TestInitTouchesNoOtherDatabase(t *testing.T) {
	for how, exchange := range exchanges {
		t.Run(how, func(t *testing.T) {
			for ask := int64(1); ; ask++ {
				dir, other := newFolder(t), crashedDatabase(t)
				want := folderContent(t, other)
				exchanged := false
				left := &atomic.Int64{}
				left.Store(ask)
				_, _, err := Init(questionAct{Context: context.Background(), left: left, act: func() {
					exchange(t, other, dir)
					exchanged = true
				}}, dir, 0)
				if !exchanged {
					if err != nil {
						t.Fatalf("with no exchange: %v", err)
					}
					if got := folderContent(t, dir); len(got) != 1 || ask < 10 {
						t.Fatalf("init left %d files and asked %d questions", len(got), ask-1)
					}
					t.Logf("%d exchanges", ask-1)
					return
				}
				if !errors.Is(err, ErrExists) && !errors.Is(err, ErrReplaced) {
					t.Fatalf("after question %d init answered %v", ask, err)
				}
				requireFolderContent(t, dir, want)
				if ask%10 == 1 {
					requireCrashedDatabase(t, dir)
				}
			}
		})
	}
}

// A database that takes the path while ES opens the old one opens afterwards
// with what it had committed. It comes from a crash, and at every question that
// Open asks its context, in turn: also between SQLite's opening of the file and
// its first read, which looks for a journal by its name, and after the writes
// that bring a database of an older ES to today's format.
func TestOpeningTouchesNoOtherDatabase(t *testing.T) {
	older := folderContent(t, formatOne(t))
	for how, exchange := range exchanges {
		for _, format := range []string{"today's format", "an older format"} {
			t.Run(how+", "+format, func(t *testing.T) {
				for ask := int64(1); ; ask++ {
					dir, other := newFolder(t), crashedDatabase(t)
					if format == "today's format" {
						initAt(t, dir, 3)
					} else if err := os.WriteFile(filepath.Join(dir, FileName), []byte(older[FileName]), 0o600); err != nil {
						t.Fatal(err)
					}
					exchanged := false
					left := &atomic.Int64{}
					left.Store(ask)
					store, err := Open(questionAct{Context: context.Background(), left: left, act: func() {
						exchange(t, other, dir)
						exchanged = true
					}}, dir)
					if !exchanged {
						if err != nil {
							t.Fatalf("with no exchange: %v", err)
						}
						_ = store.Close()
						t.Logf("%d exchanges", ask-1)
						return
					}
					if !errors.Is(err, ErrReplaced) {
						t.Fatalf("after question %d open answered %v", ask, err)
					}
					if problem := crashedDatabaseProblem(dir); problem != "" {
						t.Fatalf("after question %d the other database %s", ask, problem)
					}
				}
			})
		}
	}
}

// unnamedDatabase makes a complete database in dir under a name of its own, as
// init does before it gives it the database's name.
func unnamedDatabase(t *testing.T, dir string) (string, pathIdentity, Installation) {
	t.Helper()
	path := filepath.Join(dir, FileName)
	installation, _, err := Init(context.Background(), dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	own := fmt.Sprintf("%s.init-%x", path, installation.ID[:4])
	if err := os.Rename(path, own); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path + "-journal"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	folder, folderErr := lstatFolder(dir)
	file, fileErr := lstatFile(own)
	if err := errors.Join(folderErr, fileErr); err != nil {
		t.Fatal(err)
	}
	return own, pathIdentity{folder: folder, file: file}, installation
}

// Right before and right after init gives its complete database the name, no
// question to a context stands. Another database that comes there then is there
// afterwards too, and init refuses.
func TestInitNamesItsDatabaseOnlyWhereNoneIs(t *testing.T) {
	for how, exchange := range exchanges {
		for moment, when := range []string{"before it has the name", "after it has the name", "never"} {
			t.Run(how+" "+when, func(t *testing.T) {
				dir, other := newFolder(t), crashedDatabase(t)
				want := folderContent(t, other)
				own, identity, _ := unnamedDatabase(t, dir)
				calls := 0
				err := nameNewDatabase(own, filepath.Join(dir, FileName), identity, func() {
					if calls == moment {
						exchange(t, other, dir)
					}
					calls++
				})
				if when == "never" {
					if err != nil || calls != 2 {
						t.Fatalf("with no exchange: %v after %d calls", err, calls)
					}
					_ = openAt(t, dir).Close()
					return
				}
				if !errors.Is(err, ErrExists) && !errors.Is(err, ErrReplaced) {
					t.Fatalf("init answered %v", err)
				}
				_ = os.Remove(own)
				requireFolderContent(t, dir, want)
				requireCrashedDatabase(t, dir)
			})
		}
	}
}

// Of two es state init at the same time one makes the database and the other
// refuses, and the database is the one that the first reports: also when both
// have seen that the name is free before either takes it.
func TestTwoInitsAtOnceMakeOneDatabase(t *testing.T) {
	type result struct {
		installation Installation
		err          error
	}
	requireOne := func(t *testing.T, dir string, results chan result) {
		t.Helper()
		one, two := <-results, <-results
		if one.err != nil {
			one, two = two, one
		}
		if one.err != nil || !errors.Is(two.err, ErrExists) {
			t.Fatalf("%v and %v", one.err, two.err)
		}
		store := openAt(t, dir)
		defer store.Close()
		if installation, err := store.Installation(context.Background()); err != nil || installation != one.installation {
			t.Fatalf("the database holds %+v (%v), and init reported %+v", installation, err, one.installation)
		}
	}
	t.Run("from the beginning", func(t *testing.T) {
		for range 20 {
			dir, results := newFolder(t), make(chan result, 2)
			for range 2 {
				go func() {
					installation, _, err := Init(context.Background(), dir, 0)
					results <- result{installation, err}
				}()
			}
			requireOne(t, dir, results)
			if got := folderContent(t, dir); len(got) > 2 {
				t.Fatalf("the folder holds %d files", len(got))
			}
		}
	})
	t.Run("at the name", func(t *testing.T) {
		dir, results := newFolder(t), make(chan result, 2)
		var bothLooked sync.WaitGroup
		bothLooked.Add(2)
		for range 2 {
			own, identity, installation := unnamedDatabase(t, dir)
			go func() {
				var once sync.Once
				results <- result{installation, nameNewDatabase(own, filepath.Join(dir, FileName), identity, func() {
					once.Do(func() {
						bothLooked.Done()
						bothLooked.Wait()
					})
				})}
			}()
		}
		requireOne(t, dir, results)
	})
}

// Stopping ES changes nothing of a database that took the path meanwhile. This
// one comes from a crash: without its -journal file it would open with a write
// that was never finished, or not at all.
func TestStoppingESTouchesNoOtherDatabase(t *testing.T) {
	alone := crashedDatabase(t)
	if err := os.Remove(filepath.Join(alone, FileName+"-journal")); err != nil {
		t.Fatal(err)
	}
	if crashedDatabaseProblem(alone) == "" {
		t.Fatal("the other database needs no journal, so this test shows nothing")
	}
	for how, exchange := range exchanges {
		t.Run(how, func(t *testing.T) {
			ctx := context.Background()
			dir, other := newFolder(t), crashedDatabase(t)
			want := folderContent(t, other)
			initAt(t, dir, 0)
			store := openAt(t, dir)
			appendTo(t, store, refused("before"))
			exchange(t, other, dir)
			if err := store.CheckDecisionRecord(ctx); !errors.Is(err, ErrReplaced) {
				t.Fatalf("the check of the record: %v", err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			requireFolderContent(t, dir, want)
			requireCrashedDatabase(t, dir)
		})
	}
}

// A stop leaves nothing to undo beside the database, and the next start opens
// it as it was.
func TestAStopLeavesAJournalWithNothingToUndo(t *testing.T) {
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir)
	stored := appendTo(t, store, refused("only"))
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, FileName+"-journal")); err != nil {
		t.Fatalf("the journal after a stop: %v", err)
	}
	requireNothingToUndo(t, dir)
	again := openAt(t, dir)
	if held := decisionsOf(t, again, 0); len(held) != 1 || held[0].Hash != stored.Hash {
		t.Fatalf("after the stop the record holds %+v", held)
	}
}

// The journal stays after a write, but not the room that a large one took.
func TestTheJournalOfALargeWriteIsCutShort(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir).(*sqliteStore)
	for _, statement := range []string{
		"CREATE TABLE large (a)",
		"INSERT INTO large WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 4000) SELECT randomblob(1000) FROM n",
	} {
		if _, err := store.conn.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	journal := filepath.Join(dir, FileName+"-journal")
	var during int64
	if err := store.transaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE large SET a = randomblob(1000)")
		if info, statErr := os.Stat(journal); err == nil && statErr == nil {
			during = info.Size()
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(journal)
	if err != nil || during <= 2*keptJournalSize || info.Size() > keptJournalSize {
		t.Fatalf("the journal had %d bytes during the write and has %+v after it (%v)", during, info, err)
	}
}

// es state restore says that it raised the floor only when the database at the
// path has it, and leaves another one at the path as it is. That one comes at
// every question in turn.
func TestRestoreReportsTheDatabaseAtThePath(t *testing.T) {
	for how, exchange := range exchanges {
		t.Run(how, func(t *testing.T) {
			for ask := int64(1); ; ask++ {
				dir, other := newFolder(t), crashedDatabase(t)
				initAt(t, dir, 3)
				exchanged := false
				left := &atomic.Int64{}
				left.Store(ask)
				_, after, _, err := Restore(questionAct{Context: context.Background(), left: left, act: func() {
					exchange(t, other, dir)
					exchanged = true
				}}, dir, 90)
				if !exchanged {
					if err != nil || after.Value != 90 {
						t.Fatalf("with no exchange: %+v, %v", after, err)
					}
					t.Logf("%d exchanges", ask-1)
					return
				}
				if !errors.Is(err, ErrReplaced) {
					t.Fatalf("after question %d restore answered %v with floor %d", ask, err, after.Value)
				}
				if problem := crashedDatabaseProblem(dir); problem != "" {
					t.Fatalf("after question %d the other database %s", ask, problem)
				}
			}
		})
	}
}

// When another database comes to the path after es state restore opened the old
// one and before its write, restore leaves the old one as it is too. The old one
// has an older format here: after the writes that bring it to today's, SQLite
// does not look at the path again by itself.
func TestRestoreWritesNothingOnceAnotherDatabaseIsAtThePath(t *testing.T) {
	older := folderContent(t, formatOne(t))
	olderFolder := func() string {
		dir := newFolder(t)
		mustDo(t, os.WriteFile(filepath.Join(dir, FileName), []byte(older[FileName]), 0o600))
		return dir
	}
	const many = 1 << 30
	left := &atomic.Int64{}
	left.Store(many)
	store, err := Open(questionAct{Context: context.Background(), left: left, act: func() {}}, olderFolder())
	if err != nil {
		t.Fatal(err)
	}
	floor, installation := floorOf(t, store), installationOf(t, store)
	_ = store.Close()

	dir, other := olderFolder(), crashedDatabase(t)
	left.Store(many - left.Load() + 1) // the first question after the opening
	if _, _, _, err := Restore(questionAct{Context: context.Background(), left: left, act: func() {
		exchanges["folder"](t, other, dir)
	}}, dir, 90); !errors.Is(err, ErrReplaced) {
		t.Fatalf("restore answered %v", err)
	}
	old := openAt(t, dir+"-old")
	if gotFloor, got := floorOf(t, old), installationOf(t, old); gotFloor != floor || got != installation {
		t.Fatalf("the old database holds %+v and %+v, and held %+v and %+v", gotFloor, got, floor, installation)
	}
	requireCrashedDatabase(t, dir)
}

// A refusal says what is at the path: something else, nothing, or that ES
// cannot see it, and then it does not claim that something was replaced.
func TestARefusalSaysWhatIsAtThePath(t *testing.T) {
	ctx := context.Background()
	for name, test := range map[string]struct {
		change func(t *testing.T, dir string)
		want   func(dir string) string
		kind   error
	}{
		"another file": {func(t *testing.T, dir string) { exchanges["both files"](t, crashedDatabase(t), dir) },
			func(dir string) string { return replacementRefusal("something else", filepath.Join(dir, FileName)) }, ErrReplaced},
		"no file": {func(t *testing.T, dir string) { mustDo(t, os.Remove(filepath.Join(dir, FileName))) },
			func(dir string) string { return replacementRefusal("nothing", filepath.Join(dir, FileName)) }, ErrReplaced},
		"another folder": {func(t *testing.T, dir string) { exchanges["folder"](t, crashedDatabase(t), dir) },
			func(dir string) string { return replacementRefusal("something else", dir) }, ErrReplaced},
		"no folder": {func(t *testing.T, dir string) { mustDo(t, os.Rename(dir, dir+"-old")) },
			func(dir string) string { return replacementRefusal("nothing", dir) }, ErrReplaced},
		"a folder above that ES cannot look into": {func(t *testing.T, dir string) {
			above := filepath.Dir(dir)
			mustDo(t, os.Rename(above, above+"-old"))
			mustDo(t, os.WriteFile(above, nil, 0o600))
		}, func(dir string) string {
			return "the installation database could not be read or written: ES cannot see whether it is still there: lstat " + dir + ": not a directory"
		}, ErrUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			dir := newFolder(t)
			initAt(t, dir, 0)
			store := openAt(t, dir)
			test.change(t, dir)
			_, _, err := store.AppendDecision(ctx, refused("code"))
			if !errors.Is(err, test.kind) || err.Error() != test.want(dir) {
				t.Fatalf("the write answered %v, want %q", err, test.want(dir))
			}
			if check := store.CheckDecisionRecord(ctx); check == nil || check.Error() != err.Error() {
				t.Fatalf("the check of the record answered %v, and the write %v", check, err)
			}
			if errors.Is(err, ErrReplaced) == errors.Is(err, ErrUnavailable) || errors.Is(err, ErrUnsafe) {
				t.Fatalf("%v is of more than one kind or of none", err)
			}
		})
	}
}

func installationOf(t *testing.T, store Database) Installation {
	t.Helper()
	installation, err := store.Installation(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return installation
}

func mustDo(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
