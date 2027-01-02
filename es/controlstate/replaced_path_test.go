package controlstate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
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
	return crashOf(t, source, crashedFloor+5)
}

// crashOf runs statements on the closed database in source, and makes a folder
// with that database as a crash leaves it in the middle of a write that would set
// the floor to floor and add two entries.
func crashOf(t *testing.T, source string, floor int64, statements ...string) string {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(source, FileName))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	// With a cache of one page SQLite writes the pages of a transaction to the
	// database file before it commits.
	for _, statement := range append(append([]string{"PRAGMA cache_size = 1", "PRAGMA journal_mode = PERSIST"}, statements...),
		"BEGIN IMMEDIATE",
		fmt.Sprintf("UPDATE es_floor SET value = %d, digest = NULL, revision = revision + 1", floor),
		"INSERT INTO es_decision (sequence, entry) SELECT coalesce(max(sequence), 0) + 1, zeroblob(60000) FROM es_decision",
		"INSERT INTO es_decision (sequence, entry) SELECT coalesce(max(sequence), 0) + 1, zeroblob(60000) FROM es_decision",
	) {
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
// with what it had committed, and so does the old one where it still has a name.
// The other one comes from a crash, and at every question that Open asks its
// context, in turn: also between SQLite's opening of the file and its first read,
// which looks for a journal by its name, and after the writes that bring a
// database of an older ES to today's format.
func TestOpeningTouchesNoOtherDatabase(t *testing.T) {
	older := folderContent(t, formatOne(t))
	for how, exchange := range exchanges {
		for _, format := range []string{"today's format", "an older format", "from a crash"} {
			t.Run(how+", "+format, func(t *testing.T) {
				for ask := int64(1); ; ask++ {
					dir, other := newFolder(t), crashedDatabase(t)
					switch format {
					case "today's format":
						initAt(t, dir, 3)
					case "an older format":
						mustDo(t, os.WriteFile(filepath.Join(dir, FileName), []byte(older[FileName]), 0o600))
					case "from a crash":
						dir = crashedDatabase(t)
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
					if how == "folder" {
						if problem := crashedDatabaseProblem(dir + "-old"); format == "from a crash" && problem != "" {
							t.Fatalf("after question %d the old database %s", ask, problem)
						}
						_ = openAt(t, dir+"-old").Close()
					}
				}
			})
		}
	}
}

// connect has SQLite open the database file in dir as Open does, and stops right
// before settle. between runs when the path is noted and SQLite has not opened
// the file yet.
func connect(t *testing.T, dir string, between func()) *sqliteStore {
	t.Helper()
	path := filepath.Join(dir, FileName)
	identity, err := pathIdentityOf(path)
	if err != nil {
		t.Fatal(err)
	}
	if identity.journal, err = keepJournal(path, makeDatabaseFile); err != nil {
		t.Fatal(err)
	}
	between()
	return connectTo(t, dir, dsn(path), identity)
}

func connectTo(t *testing.T, dir, source string, identity pathIdentity) *sqliteStore {
	t.Helper()
	db, err := sql.Open("sqlite", source)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	store := &sqliteStore{dir: dir, db: db, conn: conn, identity: identity}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// SQLite looks for a journal by its name at its first read and applies it. ES
// looks at the path after SQLite opened the file and before that read, again after
// it, and once more when SQLite has the journal open for its writes. The files of
// a database from a crash show whether SQLite has read it.
func TestESLooksBeforeAndAfterSQLitesFirstRead(t *testing.T) {
	for name, test := range map[string]struct {
		make  func(t *testing.T) string
		floor int64
	}{"from a crash": {crashedDatabase, crashedFloor}, "stopped cleanly": {stoppedDatabase, 7}} {
		t.Run(name, func(t *testing.T) {
			dir := test.make(t)
			want := folderContent(t, dir)
			path := filepath.Join(dir, FileName)
			store := connect(t, dir, func() {})
			looks := 0
			if err := store.settle(context.Background(), path, func() error {
				if looks++; looks == 1 {
					requireFolderContent(t, dir, want)
				} else {
					requireNothingToUndo(t, dir)
				}
				if looks == 3 {
					return requireOpen(path+"-journal", store.identity.journal)
				}
				return nil
			}); err != nil || looks != 3 {
				t.Fatalf("settle looked %d times and answered %v", looks, err)
			}
			if floor := floorOf(t, store); floor.Value != test.floor {
				t.Fatalf("the floor is %d, want %d", floor.Value, test.floor)
			}
		})
	}
}

// What comes to the path right after the look and before SQLite's first read can
// damage both databases. ES then refuses, and says so.
func TestAnExchangeAtSQLitesFirstReadIsToldAsSuch(t *testing.T) {
	journal := func(dir string) string { return filepath.Join(dir, FileName+"-journal") }
	for name, test := range map[string]struct {
		change func(t *testing.T, dir string)
		want   func(dir string) string
	}{
		"both files": {func(t *testing.T, dir string) { exchanges["both files"](t, crashedDatabase(t), dir) },
			func(dir string) string { return "something else is at " + filepath.Join(dir, FileName) }},
		"the folder": {func(t *testing.T, dir string) { exchanges["folder"](t, crashedDatabase(t), dir) },
			func(dir string) string { return "something else is at " + dir }},
		"no file": {func(t *testing.T, dir string) { mustDo(t, os.Remove(filepath.Join(dir, FileName))) },
			func(dir string) string { return "nothing is at " + filepath.Join(dir, FileName) }},
		"another journal": {func(t *testing.T, dir string) { mustDo(t, os.Rename(journal(crashedDatabase(t)), journal(dir))) },
			func(dir string) string { return "something else is at " + journal(dir) }},
	} {
		t.Run(name, func(t *testing.T) {
			dir := newFolder(t)
			initAt(t, dir, 3)
			store := connect(t, dir, func() {})
			looks := 0
			err := store.settle(context.Background(), filepath.Join(dir, FileName), func() error {
				err := changedPath(dir, filepath.Join(dir, FileName), store.identity)
				if looks++; looks == 1 {
					test.change(t, dir)
				}
				return err
			})
			want := "the installation database was replaced or removed while it was open: " + test.want(dir) +
				" now; this happened while the database was being opened, so both databases can be damaged, and the next start does not notice it:" +
				" before that, move what is there to another folder, put a copy of the right one there and follow the restore rule (.docs/system_overview/configuration.md, \"state\")"
			if !errors.Is(err, ErrReplaced) || err.Error() != want {
				t.Fatalf("settle answered %v, want %q", err, want)
			}
		})
	}
}

// swap exchanges what a and b name.
func swap(t *testing.T, a, b string) {
	t.Helper()
	aside := b + "-aside"
	mustDo(t, os.Rename(b, aside))
	mustDo(t, os.Rename(a, b))
	mustDo(t, os.Rename(aside, a))
}

// stoppedDatabase makes a folder with the database of an ES that was stopped.
func stoppedDatabase(t *testing.T) string {
	t.Helper()
	dir := newFolder(t)
	initAt(t, dir, 7)
	mustDo(t, openAt(t, dir).Close())
	return dir
}

// visits exchange two databases, and exchange them back when they run again.
var visits = map[string]func(t *testing.T, dir, other string){
	"both files": func(t *testing.T, dir, other string) {
		for _, name := range []string{FileName, FileName + "-journal"} {
			swap(t, filepath.Join(dir, name), filepath.Join(other, name))
		}
	},
	"the folder": func(t *testing.T, dir, other string) { swap(t, dir, other) },
	"only the journal": func(t *testing.T, dir, other string) {
		swap(t, filepath.Join(dir, FileName+"-journal"), filepath.Join(other, FileName+"-journal"))
	},
}

// Another database can come to the path while ES opens its own and be gone again
// at ES's next look. What SQLite read from it, or wrote into it, stays: the trust
// floor can be lower then. So ES asks what SQLite did, and refuses. other is the
// one that comes, from a crash or stopped cleanly, and it stays between two
// looks: 0 is the moment when SQLite opens the database file.
func TestAnotherDatabaseThatIsGoneAgainIsNoticed(t *testing.T) {
	for name, test := range map[string]struct {
		own, other func(t *testing.T) string
		from       int
		file       map[string]string // what the refusal names, for each way
		unused     bool              // SQLite used nothing of the other one
	}{
		"when SQLite opens the database file": {stoppedDatabase, stoppedDatabase, 0,
			map[string]string{"both files": "", "the folder": ""}, false},
		"when SQLite opens the database file, ES's from a crash": {crashedDatabase, stoppedDatabase, 0,
			map[string]string{"both files": "", "the folder": ""}, false},
		"when SQLite would apply ES's journal": {crashedDatabase, stoppedDatabase, 1,
			map[string]string{"both files": "-journal", "the folder": "-journal", "only the journal": "-journal"}, true},
		"when SQLite applies the other journal": {stoppedDatabase, crashedDatabase, 1,
			map[string]string{"both files": "-journal", "the folder": "-journal", "only the journal": "-journal"}, false},
	} {
		for way, suffix := range test.file {
			t.Run(name+", "+way, func(t *testing.T) {
				dir, other := test.own(t), test.other(t)
				path := filepath.Join(dir, FileName)
				content, otherContent := folderContent(t, dir), folderContent(t, other)
				store, err := settleWithAVisit(t, dir, other, way, test.from)
				if test.unused {
					want := fmt.Sprintf("%v: SQLite did not apply %s-journal: something else, or nothing, was there for a moment, or the disk failed; "+
						"try again, and when this stays, put a copy of the database there and follow the restore rule (.docs/system_overview/configuration.md, \"state\")", ErrUnavailable, path)
					if !errors.Is(err, ErrUnavailable) || err.Error() != want {
						t.Fatalf("settle answered %v, want %s", err, want)
					}
					mustDo(t, store.Close())
					requireFolderContent(t, dir, content)
					requireFolderContent(t, other, otherContent)
					requireCrashedDatabase(t, dir)
					return
				}
				want := regexp.MustCompile("^the installation database was replaced or removed while it was open: something else(, or nothing,)? was at " +
					regexp.QuoteMeta(path+suffix) + " for a moment; this happened while the database was being opened, so both databases can be damaged, and the next start does not notice it: ")
				if !errors.Is(err, ErrReplaced) || !want.MatchString(err.Error()) {
					t.Fatalf("settle answered %v, want %s", err, want)
				}
			})
		}
	}
}

// settleWithAVisit opens the database in dir while the one in other is at the
// path between two looks only, from is the first of them, and returns the store
// and what settle answered.
func settleWithAVisit(t *testing.T, dir, other, way string, from int) (*sqliteStore, error) {
	t.Helper()
	path := filepath.Join(dir, FileName)
	looks := 0
	store := connect(t, dir, func() {
		if from == 0 {
			visits[way](t, dir, other)
		}
	})
	err := store.settle(context.Background(), path, func() error {
		if looks == from {
			visits[way](t, dir, other)
		}
		looks++
		err := changedPath(dir, path, store.identity)
		if looks == from {
			visits[way](t, dir, other)
		}
		return err
	})
	return store, err
}

// The mix of two databases that are not laid out alike often can't be read. Then
// SQLite's first read fails, and the refusal still has to say that another
// database was there and that both can be damaged. Here each kind of database
// visits each other one: a refusal that doesn't say so has changed neither, and
// an opening that succeeds has not changed the visitor.
func TestAMixThatCannotBeReadIsToldAsAnExchange(t *testing.T) {
	stopped := func(entries int) func(t *testing.T) string {
		return func(t *testing.T) string {
			dir := newFolder(t)
			initAt(t, dir, 7)
			store := openAt(t, dir)
			for i := range entries {
				appendTo(t, store, refused(fmt.Sprintf("entry_%d", i)))
			}
			mustDo(t, store.Close())
			return dir
		}
	}
	upgraded := func(t *testing.T) string {
		dir := formatOne(t)
		store := openAt(t, dir)
		appendTo(t, store, refused("entry_0"))
		mustDo(t, store.Close())
		return dir
	}
	kinds := map[string]func(t *testing.T) string{
		"with 3 entries": stopped(3), "with 40 entries": stopped(40), "once of format 1": upgraded,
		"with 3 entries, from a crash":   func(t *testing.T) string { return crashOf(t, stopped(3)(t), 900) },
		"with 40 entries, from a crash":  func(t *testing.T) string { return crashOf(t, stopped(40)(t), 900) },
		"once of format 1, from a crash": func(t *testing.T) string { return crashOf(t, upgraded(t), 900) },
	}
	unreadable := 0
	for own, makeOwn := range kinds {
		for visitor, makeVisitor := range kinds {
			for way := range visits {
				for from := 0; from <= 1; from++ {
					if from == 0 && way == "only the journal" {
						continue // SQLite opens no journal with the file
					}
					dir, other := makeOwn(t), makeVisitor(t)
					content, otherContent := folderContent(t, dir), folderContent(t, other)
					store, err := settleWithAVisit(t, dir, other, way, from)
					if store.closeRemoves {
						unreadable++
					}
					if errors.Is(err, ErrReplaced) && strings.Contains(err.Error(), "; this happened while the database was being opened, so both databases can be damaged, and the next start does not notice it: ") {
						continue
					}
					what := fmt.Sprintf("the database %s, visited by one %s (%s, look %d): settle answered %v", own, visitor, way, from, err)
					_ = store.Close()
					if !maps.Equal(folderContent(t, other), otherContent) {
						t.Errorf("%s, and the visitor changed", what)
					}
					if err != nil && !maps.Equal(folderContent(t, dir), content) {
						t.Errorf("%s, and it changed", what)
					}
				}
			}
		}
	}
	if unreadable < 10 {
		t.Fatalf("only %d of the mixes could not be read", unreadable)
	}
}

// damagedDatabase makes a folder with a database from a crash whose schema
// SQLite can't read, also once it has undone the write.
func damagedDatabase(t *testing.T) string {
	t.Helper()
	return crashOf(t, stoppedDatabase(t), 900, "PRAGMA writable_schema = ON",
		"UPDATE sqlite_schema SET sql = 'CREATE TABLE es_decision (' WHERE name = 'es_decision'")
}

// A database that is only damaged is told as that, whether SQLite had a journal
// to apply or not: nothing else was at the path.
func TestADamagedDatabaseIsNotToldAsAnExchange(t *testing.T) {
	for name, undone := range map[string]bool{"with a write to undo": false, "with nothing to undo": true} {
		t.Run(name, func(t *testing.T) {
			dir := damagedDatabase(t)
			if undone {
				db, err := sql.Open("sqlite", filepath.Join(dir, FileName))
				if err != nil {
					t.Fatal(err)
				}
				_, _ = db.Exec("PRAGMA journal_mode = PERSIST")
				mustDo(t, db.Close())
			}
			if _, err := Open(context.Background(), dir); !errors.Is(err, ErrCorrupt) || strings.Contains(err.Error(), "while the database was being opened") {
				t.Fatalf("open answered %v", err)
			}
		})
	}
	// A database of es state init that can't be read is no exchange either: nobody
	// else knows its name, and ES notes nothing of what it holds.
	own := filepath.Join(newFolder(t), FileName+".init-00")
	mustDo(t, os.WriteFile(own, []byte(strings.Repeat("no database ", 100)), 0o600))
	file, err := lstatFile(own)
	if err != nil {
		t.Fatal(err)
	}
	unread := connectTo(t, filepath.Dir(own), dsn(own), pathIdentity{file: file})
	if err := unread.settle(context.Background(), own, func() error { return nil }); !errors.Is(err, ErrCorrupt) || errors.Is(err, ErrReplaced) {
		t.Fatalf("an unreadable database of init is answered with %v", err)
	}
	// Another process that has the database can write into it meanwhile.
	dir := stoppedDatabase(t)
	store := connect(t, dir, func() {})
	store.identity.content.written--
	if err := store.usedAnother(filepath.Join(dir, FileName), ErrHeld); err != nil {
		t.Fatalf("with the database held, usedAnother answered %v", err)
	}
}

// When SQLite's first read fails after it applied a journal, closing it would
// remove the file at the journal's name. Another database that has come to the
// path by then keeps its journal: it needs it after a crash.
func TestAFailedOpeningLeavesAnotherJournalThere(t *testing.T) {
	for how, exchange := range exchanges {
		t.Run(how, func(t *testing.T) {
			dir, other := damagedDatabase(t), crashedDatabase(t)
			path, want := filepath.Join(dir, FileName), folderContent(t, other)
			store := connect(t, dir, func() {})
			looks := 0
			err := store.settle(context.Background(), path, func() error {
				err := changedPath(dir, path, store.identity)
				if looks++; looks == 3 {
					exchange(t, other, dir)
				}
				return err
			})
			if err == nil || looks != 3 {
				t.Fatalf("settle looked %d times and answered %v", looks, err)
			}
			mustDo(t, store.Close())
			requireFolderContent(t, dir, want)
			requireCrashedDatabase(t, dir)
		})
	}
}

// The same when another database is there only while SQLite opens its journal for
// the first write: SQLite writes into the journal that it finds then. Before, it
// asks whether the database file still has its name, and writes nothing when not.
func TestAnotherDatabaseAtSQLitesFirstWriteIsNoticed(t *testing.T) {
	ctx := context.Background()
	for way, suffix := range map[string]string{"both files": "", "the folder": "", "only the journal": "-journal"} {
		t.Run(way, func(t *testing.T) {
			dir, other := stoppedDatabase(t), stoppedDatabase(t)
			path := filepath.Join(dir, FileName)
			store := connect(t, dir, func() {})
			if err := store.firstRead(ctx); err != nil {
				t.Fatal(err)
			}
			content, otherContent := folderContent(t, dir), folderContent(t, other)
			visits[way](t, dir, other)
			err := store.firstWrite(ctx, path)
			visits[way](t, dir, other)
			if suffix == "-journal" {
				if want := fmt.Sprintf("%v: something else was at %s-journal for a moment", ErrReplaced, path); !errors.Is(err, ErrReplaced) || err.Error() != want {
					t.Fatalf("the first write answered %v, want %s", err, want)
				}
				return
			}
			if want := fmt.Sprintf("%v: something else, or nothing, was at %s for a moment, or the disk failed; try again", ErrUnavailable, path); !errors.Is(err, ErrUnavailable) || err.Error() != want {
				t.Fatalf("the first write answered %v, want %s", err, want)
			}
			mustDo(t, store.Close())
			requireFolderContent(t, dir, content)
			requireFolderContent(t, other, otherContent)
		})
	}
}

// Whether SQLite applied the journal that ES noted can only be read from that
// file. Another one at its name, or none, says nothing about it.
func TestOnlyTheJournalThatESNotedCountsAsApplied(t *testing.T) {
	for name, test := range map[string]struct {
		stopped, other bool
		want           string
	}{
		"applied":                    {true, false, ""},
		"not applied":                {false, false, "SQLite did not apply %s: something else, or nothing, was there for a moment, or the disk failed; try again, and when this stays, put a copy of the database there and follow the restore rule (.docs/system_overview/configuration.md, \"state\")"},
		"another one there, applied": {false, true, "something else is at %s now"},
		"none there":                 {false, false, "nothing is at %s now"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := crashedDatabase(t)
			if test.stopped {
				dir = stoppedDatabase(t)
			}
			path := filepath.Join(dir, FileName+"-journal")
			noted, err := lstatFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if test.other {
				swap(t, path, filepath.Join(stoppedDatabase(t), FileName+"-journal"))
			} else if strings.HasPrefix(test.want, "nothing") {
				mustDo(t, os.Rename(path, path+"-aside"))
			}
			err = requireApplied(path, noted)
			if test.want == "" {
				mustDo(t, err)
				return
			}
			kind := ErrReplaced
			if name == "not applied" {
				kind = ErrUnavailable // settle asks what SQLite used instead
			}
			if want := fmt.Sprintf("%v: "+test.want, kind, path); !errors.Is(err, kind) || err.Error() != want {
				t.Fatalf("answered %v, want %q", err, want)
			}
		})
	}
}

// While es state init fills its database, that one has a name of its own, and no
// other database is read or written. So when another folder takes the place of
// the state folder then, the refusal claims no damage and gives no advice to put
// a copy there: the operator would replace a good database.
func TestInitClaimsNoDamageToAnotherDatabase(t *testing.T) {
	for exchanged := 1; exchanged <= 2; exchanged++ {
		t.Run(fmt.Sprintf("after look %d", exchanged), func(t *testing.T) {
			dir, other := newFolder(t), crashedDatabase(t)
			content := folderContent(t, other)
			own := filepath.Join(dir, FileName+".init-00")
			file, err := makeDatabaseFile(own)
			if err != nil {
				t.Fatal(err)
			}
			folder, err := lstatFolder(dir)
			if err != nil {
				t.Fatal(err)
			}
			store := connectTo(t, dir, dsn(own), pathIdentity{folder: folder, file: file})
			looks := 0
			err = store.settle(context.Background(), own, func() error {
				err := changedPath(dir, own, store.identity)
				if looks++; looks == exchanged {
					exchanges["folder"](t, other, dir)
				}
				return err
			})
			want := "the installation database was replaced or removed while it was open: something else is at " + dir +
				" now; find out what replaced it before you go on"
			if !errors.Is(err, ErrReplaced) || err.Error() != want {
				t.Fatalf("settle answered %v, want %q", err, want)
			}
			requireFolderContent(t, dir, content)
		})
	}
}

// On a disk that is mounted read-only, as Linux leaves one after an error, ES
// still opens its database, so that es state decisions can print the record.
// SQLite opens the file for reading only there, as mode=ro makes it do here.
func TestADatabaseOpensOnAReadOnlyDisk(t *testing.T) {
	ctx := context.Background()
	refuse := func(name string) (fileIdentity, error) {
		return fileIdentity{}, fmt.Errorf("%w: %w", ErrUnavailable, &fs.PathError{Op: "open", Path: name, Err: syscall.EROFS})
	}
	for name, journal := range map[string]bool{"with its journal": true, "without a journal": false} {
		t.Run(name, func(t *testing.T) {
			dir := newFolder(t)
			initAt(t, dir, 3)
			path := filepath.Join(dir, FileName)
			if journal {
				mustDo(t, openAt(t, dir).Close())
			}
			want := folderContent(t, dir)
			identity, err := pathIdentityOf(path)
			if err != nil {
				t.Fatal(err)
			}
			if identity.journal, err = keepJournal(path, refuse); err != nil || (identity.journal != fileIdentity{}) != journal {
				t.Fatalf("keepJournal answered %+v, %v", identity.journal, err)
			}
			store := connectTo(t, dir, strings.Replace(dsn(path), "mode=rw", "mode=ro", 1), identity)
			look := func() error { return changedPath(dir, path, identity) }
			if err := store.settle(ctx, path, look); err != nil {
				t.Fatalf("settle answered %v", err)
			}
			if floor := floorOf(t, store); floor.Value != 3 {
				t.Fatalf("the floor is %+v", floor)
			}
			if _, err := store.RaiseFloor(ctx, FloorTrustSequence, 1, 4, digestOf(4)); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("a raise answered %v", err)
			}
			mustDo(t, store.Close())
			requireFolderContent(t, dir, want)
		})
	}
	// What has to be written first is refused there, and nothing changes: a write
	// to undo, and the step from an older format.
	for name, database := range map[string]func(t *testing.T) string{"from a crash": crashedDatabase, "of format 1": formatOne} {
		dir := database(t)
		path := filepath.Join(dir, FileName)
		want := folderContent(t, dir)
		identity, err := pathIdentityOf(path)
		if err != nil {
			t.Fatal(err)
		}
		if identity.journal, err = keepJournal(path, refuse); err != nil {
			t.Fatal(err)
		}
		store := connectTo(t, dir, strings.Replace(dsn(path), "mode=rw", "mode=ro", 1), identity)
		err = store.settle(ctx, path, func() error { return changedPath(dir, path, identity) })
		if err == nil {
			err = store.upgrade(ctx)
		}
		if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "attempt to write a readonly database") {
			t.Fatalf("a database %s is answered with %v", name, err)
		}
		_ = store.Close()
		requireFolderContent(t, dir, want)
	}
	// SQLite can write after all: it has made a journal that ES did not note.
	dir := newFolder(t)
	initAt(t, dir, 3)
	store := connect(t, dir, func() {})
	store.identity.journal = fileIdentity{}
	if err := store.settle(ctx, filepath.Join(dir, FileName), func() error { return nil }); !errors.Is(err, ErrUnavailable) ||
		!strings.HasSuffix(err.Error(), "takes writes now: try again") {
		t.Fatalf("on a disk that takes writes again, settle answered %v", err)
	}
}

// Without its journal noted, ES could not notice another one, so it does not open
// a database when it cannot make that file.
func TestOpenNeedsAJournalThatItCanMake(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can use a folder whatever its mode")
	}
	dir := newFolder(t)
	initAt(t, dir, 3)
	mustDo(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	_, err := Open(context.Background(), dir)
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), filepath.Join(dir, FileName+"-journal")) {
		t.Fatalf("open answered %v", err)
	}
}

// Once ES has opened its database, SQLite writes into the files that it has open
// and doesn't look at the path again, not even at its first write. ES's own look
// is left out here.
func TestAnOpenDatabaseLeavesThePathAlone(t *testing.T) {
	for how, exchange := range exchanges {
		t.Run(how, func(t *testing.T) {
			dir, other := newFolder(t), crashedDatabase(t)
			want := folderContent(t, other)
			initAt(t, dir, 3)
			store := openAt(t, dir).(*sqliteStore)
			exchange(t, other, dir)
			if err := store.transaction(context.Background(), func(ctx context.Context, tx *sql.Tx) error {
				return execOne(ctx, tx, confirmFloorSQL, string(FloorTrustSequence), 1)
			}); err != nil {
				t.Fatalf("a write into the files that SQLite has open: %v", err)
			}
			if floor := floorOf(t, store); floor.Revision != 2 {
				t.Fatalf("the floor after the write is %+v", floor)
			}
			mustDo(t, store.Close())
			requireFolderContent(t, dir, want)
			requireCrashedDatabase(t, dir)
		})
	}
}

// A database is two files. When only the database file is back at the path and
// the journal of the other database is still beside it, ES goes on storing
// nothing: the next start would apply that journal to ES's own database and could
// lower its trust floor. Once both are back, ES goes on by itself.
func TestESStoresNothingUntilItsJournalIsBackToo(t *testing.T) {
	ctx := context.Background()
	dir, other, aside := newFolder(t), crashedDatabase(t), newFolder(t)
	initAt(t, dir, 500)
	store := openAt(t, dir)
	floor := floorOf(t, store)
	for _, name := range []string{FileName, FileName + "-journal"} {
		mustDo(t, os.Rename(filepath.Join(dir, name), filepath.Join(aside, name)))
	}
	exchanges["both files"](t, other, dir)

	mustDo(t, os.Rename(filepath.Join(aside, FileName), filepath.Join(dir, FileName)))
	want := replacementRefusal("something else", filepath.Join(dir, FileName+"-journal"))
	if _, err := store.RaiseFloor(ctx, FloorTrustSequence, floor.Revision, 501, digestOf(501)); !errors.Is(err, ErrReplaced) || err.Error() != want {
		t.Fatalf("with the other journal beside it, a raise answered %v, want %q", err, want)
	}

	mustDo(t, os.Rename(filepath.Join(aside, FileName+"-journal"), filepath.Join(dir, FileName+"-journal")))
	raised, err := store.RaiseFloor(ctx, FloorTrustSequence, floor.Revision, 501, digestOf(501))
	if err != nil {
		t.Fatalf("with both files back, a raise answered %v", err)
	}
	mustDo(t, store.Close())
	if got := floorOf(t, openAt(t, dir)); got != raised {
		t.Fatalf("the next start reads the floor %+v, want %+v", got, raised)
	}
}

// SQLite removes the journal beside an empty database file by its name. ES
// refuses such a file before SQLite sees it, so the journal stays.
func TestAnEmptyDatabaseFileKeepsTheJournalBesideIt(t *testing.T) {
	dir := crashedDatabase(t)
	mustDo(t, os.Truncate(filepath.Join(dir, FileName), 0))
	want := folderContent(t, dir)
	if _, err := Open(context.Background(), dir); !errors.Is(err, ErrUnsupported) || !strings.Contains(err.Error(), interruptedInitAdvice) {
		t.Fatalf("open answered %v", err)
	}
	requireFolderContent(t, dir, want)
}

// A disk that takes no write stops ES's writes, not its start: ES reads the
// database and refuses each write.
func TestADatabaseOpensOnADiskThatTakesNoWrite(t *testing.T) {
	dir := newFolder(t)
	initAt(t, dir, 3)
	child := startChild(t, "no room", dir)
	for _, want := range []string{"floor 3 (<nil>)", "raise refused by the disk: true"} {
		select {
		case line := <-child.lines:
			if line != want {
				t.Fatalf("the child wrote %q, want %q", line, want)
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("the child did not write %q within 30s", want)
		}
	}
	child.kill(t)
	if floor := floorOf(t, openAt(t, dir)); floor.Value != 3 || floor.Revision != 1 {
		t.Fatalf("the floor is %+v afterwards", floor)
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

// A file that SQLite keeps beside a database can come alone while init works, and
// SQLite would apply it to the new database. Init looks for one right before it
// gives its database the name, and then leaves the name free and that file as it
// is.
func TestInitTakesNoNameBesideALeftoverFile(t *testing.T) {
	for _, suffix := range []string{"-journal", "-wal", "-shm"} {
		t.Run(suffix, func(t *testing.T) {
			dir := newFolder(t)
			own, identity, _ := unnamedDatabase(t, dir)
			mustDo(t, os.Rename(filepath.Join(crashedDatabase(t), FileName+"-journal"), filepath.Join(dir, FileName+suffix)))
			want := folderContent(t, dir)
			if err := nameNewDatabase(own, filepath.Join(dir, FileName), identity, func() { t.Error("init went on") }); !errors.Is(err, ErrLeftover) {
				t.Fatalf("init answered %v", err)
			}
			requireFolderContent(t, dir, want)
		})
	}
}

// When another folder with a database takes the place of the state folder while
// es state init looks for one, init finds a database there, and not a file that
// its database has left behind: to move a -journal file away would be wrong.
func TestInitTakesNoDatabaseForALeftover(t *testing.T) {
	for before := range databaseFiles("") {
		dir := newFolder(t)
		path, looks := filepath.Join(dir, FileName), 0
		err := requireNoDatabase(path, func(name string) (fs.FileInfo, error) {
			if looks == before {
				exchanges["folder"](t, crashedDatabase(t), dir)
			}
			looks++
			return os.Lstat(name)
		})
		if !errors.Is(err, ErrExists) {
			t.Fatalf("with a database there from look %d on, init answered %v", before+1, err)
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

// es state restore compares the -journal file too.
func TestRestoreReportsAnotherJournal(t *testing.T) {
	for ask := int64(1); ; ask++ {
		dir, other := newFolder(t), crashedDatabase(t)
		initAt(t, dir, 3)
		exchanged := false
		left := &atomic.Int64{}
		left.Store(ask)
		_, after, _, err := Restore(questionAct{Context: context.Background(), left: left, act: func() {
			mustDo(t, os.Rename(filepath.Join(other, FileName+"-journal"), filepath.Join(dir, FileName+"-journal")))
			exchanged = true
		}}, dir, 90)
		if !exchanged {
			if err != nil || after.Value != 90 {
				t.Fatalf("with no exchange: %+v, %v", after, err)
			}
			t.Logf("%d exchanges", ask-1)
			return
		}
		if !errors.Is(err, ErrReplaced) || !strings.Contains(err.Error(), filepath.Join(dir, FileName+"-journal")) {
			t.Fatalf("after question %d restore answered %v with floor %d", ask, err, after.Value)
		}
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
		"another journal": {func(t *testing.T, dir string) {
			mustDo(t, os.Rename(filepath.Join(crashedDatabase(t), FileName+"-journal"), filepath.Join(dir, FileName+"-journal")))
		}, func(dir string) string {
			return replacementRefusal("something else", filepath.Join(dir, FileName+"-journal"))
		}, ErrReplaced},
		"no journal": {func(t *testing.T, dir string) { mustDo(t, os.Remove(filepath.Join(dir, FileName+"-journal"))) },
			func(dir string) string { return replacementRefusal("nothing", filepath.Join(dir, FileName+"-journal")) }, ErrReplaced},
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
