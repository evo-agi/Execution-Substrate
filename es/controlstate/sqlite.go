package controlstate

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	_ "modernc.org/sqlite"

	egscontract "execution-substrate/egs/contract"
	"execution-substrate/internal/pathtrust"
)

const (
	// applicationID marks an installation database ("ESST").
	applicationID = 0x45535354
	// schemaVersion is the one format this ES reads and writes. Open brings a
	// database of format 1, which has the floors only, or of format 2, which
	// adds the record of admission decisions, to it.
	schemaVersion = 3
	// maxTrustFloor is the highest trust sequence floor Init and Restore
	// set: one below the highest sequence EGS can sign, so that EGS can
	// still publish above it. A floor is never lowered.
	maxTrustFloor = egscontract.MaxTrustModelSequence - 1
	// sqliteFull and sqliteWriteFailed are the result codes SQLITE_FULL and
	// SQLITE_IOERR_WRITE of SQLite.
	sqliteFull        = 13
	sqliteWriteFailed = 778
	// sqliteReadOnly is SQLITE_READONLY: SQLite could open the database file for
	// reading only. sqliteMoved is SQLITE_READONLY_DBMOVED: at the first write
	// its name was not the one of the file that SQLite has open.
	sqliteReadOnly = 8
	sqliteMoved    = 1032
	// hotJournal is how a journal of SQLite begins while it holds something to
	// undo.
	hotJournal = "\xd9\xd5\x05\xf9\x20\xa1\x63\xd7"
	// keptJournalSize is how much of the -journal file, in bytes, SQLite keeps
	// from one write to the next. A usual write needs less.
	keptJournalSize = 1 << 20
)

// formatTwoSchema is format 2: the floors and the record of admission
// decisions.
var formatTwoSchema = append(append([]schemaObject(nil), floorSchema...), decisionSchema...)

// schema is the whole schema of the current format, statement by statement.
// Open compares the stored schema with it, so a database whose rules were
// changed, a dropped trigger among them, is refused.
var schema = append(append([]schemaObject(nil), formatTwoSchema...), runRecordSchema...)

// floorSchema is the installation and the floors: the whole of format 1.
var floorSchema = []schemaObject{
	{"table", "es_installation", `CREATE TABLE es_installation (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    installation_id BLOB NOT NULL CHECK (length(installation_id) = 32 AND installation_id <> zeroblob(32)),
    epoch INTEGER NOT NULL CHECK (epoch >= 1)
) STRICT`},
	{"table", "es_floor", `CREATE TABLE es_floor (
    name TEXT PRIMARY KEY CHECK (name IN ('egs_trust_sequence')),
    value INTEGER NOT NULL CHECK (value >= 0),
    digest BLOB CHECK (digest IS NULL OR length(digest) = 32),
    revision INTEGER NOT NULL CHECK (revision >= 1),
    epoch INTEGER NOT NULL CHECK (epoch >= 1)
) STRICT`},
	{"trigger", "es_installation_kept", `CREATE TRIGGER es_installation_kept BEFORE DELETE ON es_installation
BEGIN SELECT RAISE(ABORT, 'the installation is never deleted'); END`},
	// An INSERT OR REPLACE removes the row it replaces without firing the
	// DELETE triggers, so each table refuses a second insert itself.
	{"trigger", "es_installation_first", `CREATE TRIGGER es_installation_first BEFORE INSERT ON es_installation
WHEN EXISTS (SELECT 1 FROM es_installation)
BEGIN SELECT RAISE(ABORT, 'the installation is made once'); END`},
	{"trigger", "es_installation_forward", `CREATE TRIGGER es_installation_forward BEFORE UPDATE ON es_installation
WHEN NEW.singleton IS NOT OLD.singleton OR NEW.installation_id IS NOT OLD.installation_id OR NEW.epoch < OLD.epoch
BEGIN SELECT RAISE(ABORT, 'the installation ID never changes and the epoch never goes down'); END`},
	{"trigger", "es_floor_kept", `CREATE TRIGGER es_floor_kept BEFORE DELETE ON es_floor
BEGIN SELECT RAISE(ABORT, 'a floor is never deleted'); END`},
	{"trigger", "es_floor_first", `CREATE TRIGGER es_floor_first BEFORE INSERT ON es_floor
WHEN NEW.revision IS NOT 1 OR NEW.digest IS NOT NULL OR NEW.epoch IS NOT (SELECT epoch FROM es_installation)
    OR EXISTS (SELECT 1 FROM es_floor WHERE name = NEW.name)
BEGIN SELECT RAISE(ABORT, 'a floor is made once, at revision 1 with no digest in the current epoch'); END`},
	{"trigger", "es_floor_forward", `CREATE TRIGGER es_floor_forward BEFORE UPDATE ON es_floor
WHEN NEW.name IS NOT OLD.name OR NEW.value < OLD.value OR NEW.revision IS NOT OLD.revision + 1
    OR NEW.epoch IS NOT (SELECT epoch FROM es_installation)
    OR (NEW.value = OLD.value AND NEW.digest IS NOT NULL AND NEW.digest IS NOT OLD.digest)
BEGIN SELECT RAISE(ABORT, 'a floor only rises; at the same value it keeps its digest or loses it'); END`},
}

// decisionSchema is the record of admission decisions, which format 2 adds.
// An INSERT OR REPLACE of a stored entry is refused as an entry out of place.
var decisionSchema = []schemaObject{
	{"table", "es_decision", `CREATE TABLE es_decision (
    sequence INTEGER PRIMARY KEY CHECK (sequence >= 1),
    entry BLOB NOT NULL CHECK (length(entry) BETWEEN 1 AND 65536)
) STRICT`},
	{"trigger", "es_decision_kept", `CREATE TRIGGER es_decision_kept BEFORE UPDATE ON es_decision
BEGIN SELECT RAISE(ABORT, 'an entry never changes'); END`},
	{"trigger", "es_decision_next", `CREATE TRIGGER es_decision_next BEFORE INSERT ON es_decision
WHEN NEW.sequence IS NOT (SELECT coalesce(max(sequence), 0) + 1 FROM es_decision)
BEGIN SELECT RAISE(ABORT, 'an entry is only added after the newest one'); END`},
	{"trigger", "es_decision_oldest", `CREATE TRIGGER es_decision_oldest BEFORE DELETE ON es_decision
WHEN OLD.sequence IS NOT (SELECT min(sequence) FROM es_decision) OR OLD.sequence IS (SELECT max(sequence) FROM es_decision)
BEGIN SELECT RAISE(ABORT, 'only the oldest entry is removed, and never the newest'); END`},
}

type schemaObject struct {
	kind, name, sql string
}

const (
	loadInstallationSQL = `SELECT installation_id, epoch FROM es_installation WHERE singleton = 1`
	loadFloorSQL        = `SELECT value, digest, revision, epoch FROM es_floor WHERE name = ?`
	raiseFloorSQL       = `UPDATE es_floor SET value = ?, digest = ?, revision = revision + 1,
    epoch = (SELECT epoch FROM es_installation) WHERE name = ? AND revision = ? AND value < ?`
	confirmFloorSQL = `UPDATE es_floor SET revision = revision + 1,
    epoch = (SELECT epoch FROM es_installation) WHERE name = ? AND revision = ?`
	restoreEpochSQL = `UPDATE es_installation SET epoch = epoch + 1 WHERE singleton = 1`
	restoreFloorSQL = `UPDATE es_floor SET value = max(value, ?), digest = NULL, revision = revision + 1,
    epoch = (SELECT epoch FROM es_installation) WHERE name = ?`
)

// sqliteStore is the SQLite backend of Database. It keeps one connection,
// which holds the database's lock in SQLite's exclusive locking mode from
// Open to Close, so no other process can read or write the database
// meanwhile. mu orders the calls on that connection.
type sqliteStore struct {
	mu     sync.Mutex
	dir    string
	db     *sql.DB
	conn   *sql.Conn
	closed bool
	// identity is the folder and the files that the path named when the store
	// opened them. A write compares it with what the path names now.
	identity pathIdentity
	// closeRemoves says that SQLite would remove the -journal file by its name
	// when it closes (firstRead).
	closeRemoves bool
	// decisionFailure is why the record did not take an entry, for a reason that
	// also stops the next one: nil once it takes one, or once CheckDecisionRecord
	// sees that a disk which refused a write takes one again. After
	// ErrCommitUnknown it takes none (AppendDecision).
	decisionFailure error
	// entriesOf says how many entries of the record each caller has. The table
	// is what counts: Open reads it, and each stored entry and trim follows.
	entriesOf map[string]int64
	// runsMu guards runs. No call holds it while it waits for the disk, so Run
	// answers while a write hangs. A call that holds both locks took mu first.
	runsMu sync.RWMutex
	// runs is each run record as ES knows it to be stored, by run ID: Open
	// reads them, and each opening and handoff follows once its write has
	// succeeded. After ErrCommitUnknown the database can hold a write that runs
	// lacks, until the database is opened again. It is nil before Open has read
	// them and after Close.
	runs map[string]RunRecord
	// maxDecisions, maxDecisionsPerCaller and now are MaxDecisions,
	// MaxDecisionsPerCaller and the clock; tests set others.
	maxDecisions          int64
	maxDecisionsPerCaller int64
	now                   func() time.Time
}

// Open opens the installation database in dir, which must exist. It refuses
// a folder or file that is not safe (checkFolderID, checkFileID), a folder or
// file that changed while it opened it, a database of another kind or format,
// one that fails SQLite's quick check or this package's rules, and one that
// another process holds. It brings a database of format 1 or 2 to the current
// format, in one transaction; an ES that reads only the older format refuses
// it from then on.
func Open(ctx context.Context, dir string) (Database, error) {
	path, folder, err := databaseTarget(dir)
	if err != nil {
		return nil, err
	}
	file, err := checkFileID(path, true)
	if err != nil {
		return nil, err
	}
	content, err := contentOf(path)
	if err != nil {
		return nil, withNextStep(err, nextStepOfACommand)
	}
	if content.size == 0 {
		// SQLite would remove the journal beside an empty file by its name.
		return nil, errNoInstallation
	}
	journal, err := keepJournal(path, makeDatabaseFile)
	if err != nil {
		return nil, err
	}
	identity := pathIdentity{folder: folder, file: file, content: content, journal: journal}
	store, err := openSQLiteWithIdentity(ctx, path, identity)
	if err != nil {
		return nil, err
	}
	err = store.upgrade(ctx)
	if err == nil {
		err = store.verify(ctx, schemaVersion, schema)
	}
	if err != nil {
		if changed := store.checkPath(nextStepOfACommand); changed != nil {
			err = changed
		}
	} else {
		err = checkOpened(path, identity)
	}
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	return store, nil
}

// keepJournal returns the identity of the file that SQLite keeps beside the
// database at path, and makes an empty one when there is none. So the store
// knows from before its opening which file holds what undoes a write, and
// notices when that file is exchanged or gone (changedPath). On a disk that is
// mounted read-only it makes none and returns no identity: nothing writes there,
// so there is nothing to undo.
func keepJournal(path string, create func(name string) (fileIdentity, error)) (fileIdentity, error) {
	journal, err := lstatFile(path + "-journal")
	if errors.Is(err, fs.ErrNotExist) {
		journal, err = create(path + "-journal")
		if errors.Is(err, syscall.EROFS) {
			return fileIdentity{}, nil
		}
		return journal, err
	}
	if err != nil {
		return fileIdentity{}, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return journal, nil
}

// upgrade brings a database of format 1 or 2 to the current format: it checks
// the whole database as its old format and adds what the old format lacks and
// the new format number in one transaction. It leaves any other database as
// it is, for verify to judge.
func (s *sqliteStore) upgrade(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var id, version int64
	if err := s.conn.QueryRowContext(ctx, "PRAGMA application_id").Scan(&id); err != nil {
		return mapError(err)
	}
	if err := s.conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return mapError(err)
	}
	if id != applicationID {
		return nil
	}
	var old, added []schemaObject
	switch version {
	case 1:
		old = floorSchema
		added = append(append([]schemaObject(nil), decisionSchema...), runRecordSchema...)
	case 2:
		old = formatTwoSchema
		added = runRecordSchema
	default:
		return nil
	}
	if err := s.verifyLocked(ctx, version, old); err != nil {
		return err
	}
	return s.transaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		for _, object := range added {
			if _, err := tx.ExecContext(ctx, object.sql); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", schemaVersion))
		return err
	})
}

// Init makes a new installation database in dir: a new installation ID
// from the operating system's random source, epoch 1, and the trust
// sequence floor at trustFloor with no digest. It refuses when dir already
// holds the database or one of its files.
//
// Init makes the database under a name of its own and gives it the database's
// name once it is complete, in one step that fails when something has that
// name. So it never replaces, changes or removes a database that something
// else puts there meanwhile: whatever it removes has the name that it drew.
func Init(ctx context.Context, dir string, trustFloor int64) (Installation, Floor, error) {
	if err := checkTrustFloor(trustFloor); err != nil {
		return Installation{}, Floor{}, err
	}
	path, folder, err := databaseTarget(dir)
	if err != nil {
		return Installation{}, Floor{}, err
	}
	if err := requireNoDatabase(path, os.Lstat); err != nil {
		return Installation{}, Floor{}, err
	}
	var drawn [48]byte
	if _, err := rand.Read(drawn[:]); err != nil {
		return Installation{}, Floor{}, fmt.Errorf("%w: draw the installation ID: %v", ErrUnavailable, err)
	}
	id, own := [32]byte(drawn[:32]), fmt.Sprintf("%s.init-%x", path, drawn[32:])
	defer removeDatabaseFiles(own)
	file, err := makeDatabaseFile(own)
	if err != nil {
		return Installation{}, Floor{}, err
	}
	identity := pathIdentity{folder: folder, file: file}
	installation, floor, err := initSchema(ctx, own, identity, id, trustFloor)
	if err != nil {
		return Installation{}, Floor{}, err
	}
	if err := nameNewDatabase(own, path, identity, func() {}); err != nil {
		return Installation{}, Floor{}, err
	}
	return installation, floor, nil
}

// nameNewDatabase gives the complete database at own, whose identity is
// identity, the name path and syncs its folder. It refuses when something has
// that name or is beside it, and when path names something else afterwards. A
// -journal file that comes alone after the last look for one is not noticed.
// between runs right before and right after the database gets its name: tests
// put another one at path then.
func nameNewDatabase(own, path string, identity pathIdentity, between func()) error {
	dir := filepath.Dir(path)
	if err := requireNoDatabase(path, os.Lstat); err != nil {
		return err
	}
	between()
	if err := renameToFreeName(own, path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%w: %s", ErrExists, path)
		}
		if changed := changedFolder(dir, identity.folder); changed != nil {
			return withNextStep(changed, nextStepOfACommand)
		}
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	between()
	if err := checkOpened(path, identity); err != nil {
		return err
	}
	return syncFolder(dir)
}

// requireNoDatabase refuses when the database at path is there, or one of the
// files that SQLite keeps beside it: SQLite applies such a file to whatever
// database has the name. It looks for the database last, so that one which comes
// with its files meanwhile is not taken for a leftover. lstat is os.Lstat; a test
// puts a database there between two looks.
func requireNoDatabase(path string, lstat func(name string) (fs.FileInfo, error)) error {
	leftover := ""
	for _, name := range append(databaseFiles(path)[1:], path) {
		switch _, err := lstat(name); {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return fmt.Errorf("%w: %v", ErrUnavailable, err)
		case name == path:
			return fmt.Errorf("%w: %s", ErrExists, name)
		default:
			leftover = name
		}
	}
	if leftover != "" {
		return fmt.Errorf("%w: %s; find that database, or move this file to another folder and run es state init again", ErrLeftover, leftover)
	}
	return nil
}

// makeDatabaseFile makes an empty file at path, which must be free, and
// returns its identity, read from the open file, so that no exchange fits
// between making it and noting its values.
func makeDatabaseFile(path string) (fileIdentity, error) {
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fileIdentity{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	info, err := file.Stat()
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fileIdentity{}, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return fileIdentityOfInfo(path, info)
}

func initSchema(ctx context.Context, path string, identity pathIdentity, id [32]byte, trustFloor int64) (Installation, Floor, error) {
	store, err := openSQLiteWithIdentity(ctx, path, identity)
	if err != nil {
		return Installation{}, Floor{}, err
	}
	installation, floor, err := fillNewDatabase(ctx, store, id, trustFloor)
	if closeErr := store.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return Installation{}, Floor{}, err
	}
	return installation, floor, nil
}

func fillNewDatabase(ctx context.Context, store *sqliteStore, id [32]byte, trustFloor int64) (Installation, Floor, error) {
	err := store.transaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		for _, object := range schema {
			if _, err := tx.ExecContext(ctx, object.sql); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO es_installation (singleton, installation_id, epoch) VALUES (1, ?, 1)`, id[:]); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO es_floor (name, value, digest, revision, epoch) VALUES (?, ?, NULL, 1, 1)`,
			string(FloorTrustSequence), trustFloor); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id = %d", applicationID)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", schemaVersion))
		return err
	})
	if err != nil {
		return Installation{}, Floor{}, err
	}
	if err := store.verify(ctx, schemaVersion, schema); err != nil {
		return Installation{}, Floor{}, err
	}
	installation, err := store.Installation(ctx)
	if err != nil {
		return Installation{}, Floor{}, err
	}
	floor, err := store.Floor(ctx, FloorTrustSequence)
	if err != nil {
		return Installation{}, Floor{}, err
	}
	return installation, floor, nil
}

// Restore applies the restore rule to the installation database in dir
// after a restore of the host or of the database: it starts a new epoch,
// and sets the trust sequence floor to the higher of its stored value and
// trustFloor, the value proven outside the restored state, with no digest,
// so that only a higher value is accepted afterwards. A floor added later
// brings its own value proven outside the restored state. It
// returns the installation and the trust sequence floor as stored before
// and after. It refuses before its write and after it when the path no longer
// names the database that it opened, so its success speaks of the database
// that the next start opens.
func Restore(ctx context.Context, dir string, trustFloor int64) (before, after Floor, installation Installation, err error) {
	if err := checkTrustFloor(trustFloor); err != nil {
		return Floor{}, Floor{}, Installation{}, err
	}
	opened, err := Open(ctx, dir)
	if err != nil {
		return Floor{}, Floor{}, Installation{}, err
	}
	store := opened.(*sqliteStore)
	defer store.Close()
	before, err = store.Floor(ctx, FloorTrustSequence)
	if err != nil {
		return Floor{}, Floor{}, Installation{}, err
	}
	if err := store.checkPath(nextStepOfACommand); err != nil {
		return Floor{}, Floor{}, Installation{}, err
	}
	err = store.transaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := execOne(ctx, tx, restoreEpochSQL); err != nil {
			return err
		}
		return execOne(ctx, tx, restoreFloorSQL, trustFloor, string(FloorTrustSequence))
	})
	if err != nil {
		return Floor{}, Floor{}, Installation{}, err
	}
	if err := store.verify(ctx, schemaVersion, schema); err != nil {
		return Floor{}, Floor{}, Installation{}, err
	}
	if installation, err = store.Installation(ctx); err != nil {
		return Floor{}, Floor{}, Installation{}, err
	}
	if after, err = store.Floor(ctx, FloorTrustSequence); err != nil {
		return Floor{}, Floor{}, Installation{}, err
	}
	if err := store.checkPath(nextStepOfACommand); err != nil {
		return Floor{}, Floor{}, Installation{}, err
	}
	return before, after, installation, nil
}

// checkTrustFloor accepts a trust sequence floor that Init or Restore may
// set: from 0 to maxTrustFloor. Its refusal has none of this package's
// kinds: the caller gave a value out of range, and no database is damaged.
func checkTrustFloor(trustFloor int64) error {
	if trustFloor < 0 || trustFloor > maxTrustFloor {
		return fmt.Errorf("the trust floor must be from 0 to %d, one below the highest sequence EGS can sign", int64(maxTrustFloor))
	}
	return nil
}

func execOne(ctx context.Context, tx *sql.Tx, query string, args ...any) error {
	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected != 1 {
		return fmt.Errorf("%w: a restore changed %d rows where it expected one", ErrCorrupt, affected)
	}
	return nil
}

func (s *sqliteStore) Installation(ctx context.Context) (Installation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Installation{}, ErrClosed
	}
	return loadInstallation(ctx, s.conn)
}

func (s *sqliteStore) Floor(ctx context.Context, name FloorName) (Floor, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Floor{}, ErrClosed
	}
	return loadFloor(ctx, s.conn, name)
}

func (s *sqliteStore) RaiseFloor(ctx context.Context, name FloorName, expectedRevision, value int64, digest [32]byte) (Floor, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Floor{}, ErrClosed
	}
	if err := s.checkPath(nextStepWhileESRuns); err != nil {
		return Floor{}, err
	}
	ctx, err := uncancelable(ctx)
	if err != nil {
		return Floor{}, err
	}
	tx, err := s.conn.BeginTx(ctx, nil)
	if err != nil {
		return Floor{}, mapError(err)
	}
	result, err := tx.ExecContext(ctx, raiseFloorSQL, value, digest[:], string(name), expectedRevision, value)
	if err != nil {
		_ = tx.Rollback()
		return Floor{}, mapError(err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		_ = tx.Rollback()
		return Floor{}, mapError(err)
	}
	if affected != 1 {
		// Reading the row in this transaction distinguishes a missing floor
		// from one that changed between statements.
		stored, loadErr := loadFloorTx(ctx, tx, name)
		_ = tx.Rollback()
		switch {
		case loadErr != nil:
			return Floor{}, loadErr
		case stored.Revision != expectedRevision:
			return stored, ErrStale
		default:
			return stored, ErrNotHigher
		}
	}
	stored, err := loadFloorTx(ctx, tx, name)
	if err != nil {
		_ = tx.Rollback()
		return Floor{}, err
	}
	if err := tx.Commit(); err != nil {
		// SQLite may or may not have made the transaction durable; only a
		// new read of the floor says which.
		return Floor{}, fmt.Errorf("%w: %v", ErrCommitUnknown, err)
	}
	return stored, nil
}

// ConfirmFloor writes the floor's row again in one transaction of its own.
// SQLite writes the whole page that holds the row, and the commit syncs the
// journal and the database file, so a nil return means the disk holds the
// value and digest that this connection reads.
func (s *sqliteStore) ConfirmFloor(ctx context.Context, name FloorName, expectedRevision int64) (Floor, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Floor{}, ErrClosed
	}
	if err := s.checkPath(nextStepWhileESRuns); err != nil {
		return Floor{}, err
	}
	var stored Floor
	err := s.transaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, confirmFloorSQL, string(name), expectedRevision)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			// Reading the row in this transaction distinguishes a missing floor
			// from one that changed between statements.
			if _, err := loadFloorTx(ctx, tx, name); err != nil {
				return err
			}
			return ErrStale
		}
		stored, err = loadFloorTx(ctx, tx, name)
		return err
	})
	if err != nil {
		return Floor{}, err
	}
	return stored, nil
}

// Close closes SQLite, which then removes no file by its name (dsn): another
// database that took the path meanwhile keeps its journal. When the first read
// of the database failed, closing would remove that file, so Close leaves SQLite
// open: the lock ends with this process, which has no use for that database.
func (s *sqliteStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	s.keepRuns(nil)
	if s.closeRemoves {
		return nil
	}
	connErr := s.conn.Close()
	dbErr := s.db.Close()
	if connErr != nil {
		return mapError(connErr)
	}
	return mapError(dbErr)
}

// openSQLiteWithIdentity opens path, where before is what the path named before
// the open, and settles the connection, which then has the database's lock until
// Close. It refuses when the path names something else by then.
func openSQLiteWithIdentity(ctx context.Context, path string, before pathIdentity) (*sqliteStore, error) {
	dir := filepath.Dir(path)
	look := func() error { return changedPath(dir, path, before) }
	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		if changed := look(); changed != nil {
			return nil, withNextStep(changed, nextStepOfACommand)
		}
		return nil, mapError(err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)
	conn, err := db.Conn(ctx)
	if err != nil {
		_ = db.Close()
		if changed := look(); changed != nil {
			return nil, withNextStep(changed, nextStepOfACommand)
		}
		return nil, mapError(err)
	}
	store := &sqliteStore{dir: dir, db: db, conn: conn, identity: before,
		maxDecisions: MaxDecisions, maxDecisionsPerCaller: MaxDecisionsPerCaller, now: time.Now}
	if err := store.settle(ctx, path, look); err != nil {
		_ = store.Close()
		return nil, err
	}
	return store, nil
}

// checkOpened compares the folder and file that path names now with what
// before noted, checks them once more, and refuses when either differs.
func checkOpened(path string, before pathIdentity) error {
	dir := filepath.Dir(path)
	if err := changedPath(dir, path, before); err != nil {
		return withNextStep(err, nextStepOfACommand)
	}
	if _, err := checkFolderID(dir); err != nil {
		return err
	}
	_, err := checkFileID(path, true)
	return err
}

// dsn names the SQLite database at path for the driver. mode=rw makes SQLite
// open only a file that is there: SQLite would otherwise make a missing file,
// and a new file at the path of one that was removed could receive the same
// inode number, so the identity comparison would not see the exchange. Init
// makes the database file itself before SQLite opens it.
func dsn(path string) string {
	uri := url.URL{Scheme: "file", Path: path}
	query := uri.Query()
	// A rollback journal, not a write-ahead log: each commit writes the
	// database file itself and syncs it, so es-state.sqlite3 alone holds
	// every floor stored (a WAL holds them in the -wal file until a
	// checkpoint). In exclusive locking mode the connection keeps the lock
	// from its first transaction until it closes, and SQLite keeps the
	// -journal file between transactions: it ends one by clearing the head of
	// that file, which it has open. journal_mode PERSIST keeps the file after
	// Close too. With DELETE, SQLite would remove it at Close by its name, and
	// when another database has taken the path by then, that is the journal
	// that undoes what a crash cut short in that one. journal_size_limit gives
	// back the room that a large write, such as a trim, took in it. fullfsync
	// and checkpoint_fullfsync make
	// SQLite sync the database and its journal with F_FULLFSYNC on macOS,
	// as ARS syncs its files (Go's File.Sync): a plain fsync there can leave
	// a commit in the drive's cache, so a power loss could take away a floor
	// ES already used. SQLite's one sync of the folder, with its first sync of
	// the journal, stays a plain fsync. SQLite elsewhere ignores them and syncs
	// with fsync.
	//
	// The driver runs the pragmas here, in its own order, while it opens the
	// connection. None of them reads the database, so their order does not
	// matter. journal_mode and synchronous do read it, so settle sets them,
	// once it has looked at the path.
	query.Add("_pragma", "locking_mode(EXCLUSIVE)")
	query.Add("_pragma", fmt.Sprintf("journal_size_limit(%d)", keptJournalSize))
	query.Add("_pragma", "fullfsync(ON)")
	query.Add("_pragma", "checkpoint_fullfsync(ON)")
	query.Add("_pragma", "trusted_schema(OFF)")
	query.Add("_pragma", "busy_timeout(0)")
	query.Set("mode", "rw")
	query.Set("_txlock", "immediate")
	uri.RawQuery = query.Encode()
	return uri.String()
}

// readingSettings are the settings of the connection that make SQLite read the
// database when it takes them.
var readingSettings = []string{"journal_mode = PERSIST", "synchronous = FULL"}

// durableSettings are the connection settings that dsn and readingSettings ask
// for, as PRAGMA reads them back; settle refuses a connection without any of
// them.
func durableSettings() map[string]string {
	return map[string]string{
		"locking_mode":         "exclusive",
		"journal_mode":         "persist",
		"journal_size_limit":   strconv.Itoa(keptJournalSize),
		"synchronous":          "2",
		"fullfsync":            "1",
		"checkpoint_fullfsync": "1",
		"trusted_schema":       "0",
	}
}

// settle runs SQLite's first transactions on the database at path, between
// calls of look, which says what path and the names beside it name now.
//
// In them SQLite looks for the journal by its name for the last times: at the
// first read it applies one that it finds there, such as the one of a crash, to
// the file that it has open, and clears it; at the first write it opens it, and
// keeps it open. A database that took the path since that file was opened fails
// the first look and keeps its journal. One that comes later can lose it, and its
// pages can get into the file that SQLite has open, so the refusal says that both
// can be damaged. That one can be gone again at the next look, so settle also
// asks what SQLite did: whether the journal that the store noted is applied, and
// whether the files that the store noted are the ones that SQLite has open. When
// one of its steps fails, the mix of two databases can be the reason, so settle
// asks then too (usedAnother). settle waits for nothing between its looks.
//
// While init fills its database, path is a name that it drew itself. No other
// database has it, so SQLite finds no journal of another one, and damages none.
func (s *sqliteStore) settle(ctx context.Context, path string, look func() error) error {
	ctx, ended := uncancelable(ctx)
	if err := look(); err != nil {
		return withNextStep(err, nextStepOfACommand)
	}
	if ended != nil {
		return ended
	}
	next := nextStepAfterFirstUse
	if filepath.Base(path) != FileName {
		next = nextStepOfACommand
	}
	err := s.firstRead(ctx)
	if changed := look(); changed != nil {
		return withNextStep(changed, next)
	}
	if err == nil {
		err = requireApplied(path+"-journal", s.identity.journal)
	}
	if err == nil {
		err = s.firstWrite(ctx, path)
	}
	if changed := look(); changed != nil {
		err = changed
	} else if err != nil && next == nextStepAfterFirstUse {
		if another := s.usedAnother(path, err); another != nil {
			err = another
		}
	}
	return withNextStep(err, next)
}

// usedAnother refuses when SQLite used a file of another database before a step
// of settle failed with err: when the database file that the store noted is not
// the one that SQLite has open, or when it was written into and the noted journal
// is not the one that SQLite has open. SQLite writes into it only to apply a
// journal, and keeps that one open. usedAnother returns nil when SQLite used none,
// so that plain damage and a disk error are told as what they are, and when it
// cannot tell, because ES cannot see which files it has open.
//
// While another process has the database, SQLite reads nothing and applies
// nothing, and that process can write into it. A write in the last moment before
// the store noted the file can have the same time as the journal's pages on a file
// system that keeps coarse times; ES's own last write is older than that.
func (s *sqliteStore) usedAnother(path string, err error) error {
	if errors.Is(err, ErrReplaced) || errors.Is(err, ErrHeld) {
		return nil
	}
	another := requireOpen(path, s.identity.file)
	if another == nil {
		var content fileContent
		if content, another = contentOf(path); another == nil && content != s.identity.content {
			another = requireOpen(path+"-journal", s.identity.journal)
		}
	}
	if errors.Is(another, ErrReplaced) {
		return another
	}
	return nil
}

// firstRead sets and checks the connection's settings and takes the lock with an
// immediate transaction. Another process that holds the database, or only reads
// it, makes it fail at once with ErrHeld.
//
// journal_mode needs SQLite's first read. When that one fails after it applied a
// journal, the connection is still in mode DELETE, and SQLite would remove the
// file at the journal's name when it closes.
func (s *sqliteStore) firstRead(ctx context.Context) error {
	s.closeRemoves = true
	for _, setting := range readingSettings {
		if _, err := s.conn.ExecContext(ctx, "PRAGMA "+setting); err != nil {
			return mapError(err)
		}
	}
	for name, want := range durableSettings() {
		var got string
		if err := s.conn.QueryRowContext(ctx, "PRAGMA "+name).Scan(&got); err != nil {
			return mapError(err)
		}
		if strings.ToLower(got) != want {
			return fmt.Errorf("%w: PRAGMA %s is %q, not %q", ErrUnavailable, name, got, want)
		}
	}
	s.closeRemoves = false
	tx, err := s.conn.BeginTx(ctx, nil)
	if err != nil {
		return mapError(err)
	}
	// This transaction writes nothing, so a commit that fails has a known
	// outcome: a busy one is the lock that a reader in another process
	// holds, ErrHeld, not a write of unknown outcome.
	return mapError(tx.Commit())
}

// requireApplied refuses when the file that the store noted as its journal still
// holds something to undo after SQLite's first read: something else, or nothing,
// was at the name then, or the disk failed. Whether another database was used is
// for usedAnother to say. Nothing locks the journal, so opening it here takes no
// lock from SQLite, as closing the database file would.
func requireApplied(name string, journal fileIdentity) error {
	if journal == (fileIdentity{}) {
		return nil
	}
	file, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return cannotSee(name, err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	now, err := fileIdentityOfInfo(name, info)
	if err != nil {
		return err
	}
	if now != journal {
		return fmt.Errorf("%w: something else is at %s now", ErrReplaced, name)
	}
	head := make([]byte, len(hotJournal))
	if _, err := io.ReadFull(file, head); err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if string(head) == hotJournal {
		return fmt.Errorf("%w: SQLite did not apply %s: something else, or nothing, was there for a moment, or the disk failed; "+
			"try again, and when this stays, put a copy of the database there and follow the restore rule (.docs/system_overview/configuration.md, \"state\")", ErrUnavailable, name)
	}
	return nil
}

// firstWrite begins a write, so that SQLite opens its journal, and takes it back.
// Then it refuses unless the files that SQLite has open are the ones that the
// store noted.
func (s *sqliteStore) firstWrite(ctx context.Context, path string) error {
	tx, err := s.conn.BeginTx(ctx, nil)
	if err != nil {
		return mapError(err)
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, "PRAGMA user_version = 0")
	journal := s.identity.journal
	switch {
	case hasCode(err, sqliteMoved):
		// SQLite asks this before it opens the journal, so it has written nothing.
		return fmt.Errorf("%w: something else, or nothing, was at %s for a moment, or the disk failed; try again", ErrUnavailable, path)
	case hasCode(err, sqliteReadOnly):
		// On a disk that is mounted read-only SQLite opens no journal, and
		// writes nothing into either file.
		journal = fileIdentity{}
	case err != nil && !writeRefused(err):
		// A disk that refuses this write is no reason to refuse a database that
		// it can still read: SQLite has opened the journal by then.
		return mapError(err)
	case journal == (fileIdentity{}) && filepath.Base(path) == FileName:
		return fmt.Errorf("%w: the disk took no new file beside %s before, and takes writes now: try again", ErrUnavailable, path)
	}
	if err := requireOpen(path, s.identity.file); err != nil || journal == (fileIdentity{}) {
		return err
	}
	return requireOpen(path+"-journal", journal)
}

// requireOpen refuses unless this process has file open, which the store noted
// at name. ES itself keeps neither file of its database open, so it is SQLite
// that does, and when it does not, SQLite found something else at name.
func requireOpen(name string, file fileIdentity) error {
	folder, err := os.Open(openFilesFolder)
	if err != nil {
		return fmt.Errorf("%w: ES cannot see which files it has open: %v", ErrUnavailable, err)
	}
	defer folder.Close()
	numbers, err := folder.Readdirnames(-1)
	if err != nil {
		return fmt.Errorf("%w: ES cannot see which files it has open: %v", ErrUnavailable, err)
	}
	var unseen error
	for _, text := range numbers {
		number, err := strconv.Atoi(text)
		if err != nil {
			continue
		}
		var stat syscall.Stat_t
		switch err := syscall.Fstat(number, &stat); {
		case err == nil && uint64(stat.Dev) == file.dev && uint64(stat.Ino) == file.ino:
			return nil
		case err != nil && !errors.Is(err, syscall.EBADF): // closed since the list was read
			unseen = err
		}
	}
	if unseen != nil {
		return fmt.Errorf("%w: ES cannot see which files it has open: %v", ErrUnavailable, unseen)
	}
	return fmt.Errorf("%w: something else was at %s for a moment", ErrReplaced, name)
}

// verify checks a whole database against a format and its schema: its kind
// and format, SQLite's quick check, the schema object by object, and the
// stored rows against this package's rules.
func (s *sqliteStore) verify(ctx context.Context, format int64, objects []schemaObject) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.verifyLocked(ctx, format, objects)
}

// errNoInstallation refuses a database without an application ID and an empty
// file. An es state init of an older ES left such a file when it was stopped
// before its end, but it can be a database of another program too.
var errNoInstallation = fmt.Errorf("%w: it holds no installation (application ID 0), as an interrupted es state init of an older ES left it: move the files in the state folder to another folder and run es state init again", ErrUnsupported)

func (s *sqliteStore) verifyLocked(ctx context.Context, format int64, objects []schemaObject) error {
	var id, version int64
	if err := s.conn.QueryRowContext(ctx, "PRAGMA application_id").Scan(&id); err != nil {
		return mapError(err)
	}
	if id == 0 {
		return errNoInstallation
	}
	if id != applicationID {
		return fmt.Errorf("%w: it is not an installation database (application ID %d)", ErrUnsupported, id)
	}
	if err := s.conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return mapError(err)
	}
	if version != format {
		return fmt.Errorf("%w: format %d, and this ES reads format %d only", ErrUnsupported, version, schemaVersion)
	}
	var check string
	if err := s.conn.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&check); err != nil {
		return mapError(err)
	}
	if check != "ok" {
		return fmt.Errorf("%w: quick check: %s", ErrCorrupt, check)
	}
	rows, err := s.conn.QueryContext(ctx, `SELECT type, name, sql FROM sqlite_schema ORDER BY name`)
	if err != nil {
		return mapError(err)
	}
	stored := map[string]schemaObject{}
	for rows.Next() {
		var object schemaObject
		var text sql.NullString
		if err := rows.Scan(&object.kind, &object.name, &text); err != nil {
			rows.Close()
			return mapError(err)
		}
		object.sql = text.String
		stored[object.name] = object
	}
	if err := rows.Close(); err != nil {
		return mapError(err)
	}
	if err := rows.Err(); err != nil {
		return mapError(err)
	}
	// SQLite adds an automatic index for each TEXT primary key. es_run needs none:
	// without a rowid, the table itself is ordered by its key.
	expected := map[string]schemaObject{"sqlite_autoindex_es_floor_1": {kind: "index", name: "sqlite_autoindex_es_floor_1"}}
	for _, object := range objects {
		expected[object.name] = object
	}
	if len(stored) != len(expected) {
		return fmt.Errorf("%w: the schema has %d objects, not %d", ErrCorrupt, len(stored), len(expected))
	}
	for name, want := range expected {
		if got, ok := stored[name]; !ok || got != want {
			return fmt.Errorf("%w: schema object %s differs", ErrCorrupt, name)
		}
	}
	installation, err := loadInstallation(ctx, s.conn)
	if err != nil {
		return err
	}
	floor, err := loadFloor(ctx, s.conn, FloorTrustSequence)
	if errors.Is(err, ErrNoFloor) {
		return fmt.Errorf("%w: no %s floor: the database is damaged or was made by another program; "+
			"follow the restore rule (.docs/system_overview/configuration.md, \"state\")", ErrCorrupt, FloorTrustSequence)
	}
	if err != nil {
		return err
	}
	if floor.Epoch > installation.Epoch {
		return fmt.Errorf("%w: the trust floor names epoch %d, after the installation's %d", ErrCorrupt, floor.Epoch, installation.Epoch)
	}
	if format == 1 {
		return nil
	}
	entriesOf := map[string]int64{}
	if err := s.readDecisions(ctx, 0, func(stored StoredDecision) error {
		entriesOf[decisionCaller(stored.Entry)]++
		return nil
	}); err != nil {
		return err
	}
	s.entriesOf = entriesOf
	if format == 2 {
		return nil
	}
	runs, err := loadRunRecords(ctx, s.conn)
	if err != nil {
		return err
	}
	s.keepRuns(runs)
	return nil
}

func (s *sqliteStore) transaction(ctx context.Context, body func(context.Context, *sql.Tx) error) error {
	ctx, err := uncancelable(ctx)
	if err != nil {
		return err
	}
	tx, err := s.conn.BeginTx(ctx, nil)
	if err != nil {
		return mapError(err)
	}
	if err := body(ctx, tx); err != nil {
		_ = tx.Rollback()
		if isOwnError(err) {
			return err
		}
		return mapError(err)
	}
	if err := tx.Commit(); err != nil {
		if writeRefused(err) {
			return mapError(err)
		}
		return fmt.Errorf("%w: %v", ErrCommitUnknown, err)
	}
	return nil
}

// errWriteRefused marks an error of a transaction that failed because the disk
// refused a write.
var errWriteRefused = errors.New("the disk refused a write, so nothing was stored")

// writeRefused says that SQLite failed because the disk refused a write, as a
// full disk (SQLITE_FULL) and a used-up quota (SQLITE_IOERR_WRITE) do. At a
// commit too, the outcome is then known: nothing was stored. The last write of
// a commit clears the header of the journal, and as long as that has not
// happened SQLite undoes the transaction from the journal before it reads
// anything again. A sync that fails is no such case: every write was taken, and
// nobody knows which of them the disk holds.
func writeRefused(err error) bool {
	return hasCode(err, sqliteFull) || hasCode(err, sqliteWriteFailed)
}

// hasCode says whether err is SQLite's, with the result code code.
func hasCode(err error, code int) bool {
	var failed interface{ Code() int }
	return errors.As(err, &failed) && failed.Code() == code
}

// tryWrite says whether the disk that holds dir takes size bytes now, at from
// in a file: it writes and syncs them to a file that has no name in dir any
// more, so that nothing stays behind. What lies before from is a hole, which
// takes no room on any file system that fileSystemOf allows. The bytes are
// random because a file system that compresses stores others in less room.
func tryWrite(dir string, from int64, size int) error {
	file, err := os.CreateTemp(dir, FileName+"-room-*")
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	content := make([]byte, size)
	rand.Read(content) // never fails: Go ends the program instead
	err = os.Remove(file.Name())
	if err == nil {
		_, err = file.WriteAt(content, from)
	}
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return nil
}

// contentOf returns the size of the file at path and the time of its last write.
func contentOf(path string) (fileContent, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return fileContent{}, cannotSee(path, err)
	}
	return fileContent{size: info.Size(), written: info.ModTime().UnixNano()}, nil
}

// fileSize is the size in bytes of the file at path.
func fileSize(path string) (int64, error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return info.Size(), nil
}

// uncancelable refuses a context that has already ended and returns one
// that its end does not reach, for a transaction. database/sql rolls back a
// transaction whose context ends from a goroutine of its own, and Rollback
// does not wait for it: a read on the connection right after could still
// see the rows of a write that is never stored. A transaction on this
// context ends only by its own Commit or Rollback, before the call that
// ran it returns.
func uncancelable(ctx context.Context) (context.Context, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return context.WithoutCancel(ctx), nil
}

type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type rowsQueryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func loadInstallation(ctx context.Context, q queryer) (Installation, error) {
	var id []byte
	var installation Installation
	if err := q.QueryRowContext(ctx, loadInstallationSQL).Scan(&id, &installation.Epoch); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Installation{}, fmt.Errorf("%w: no installation row", ErrCorrupt)
		}
		return Installation{}, mapError(err)
	}
	if len(id) != len(installation.ID) || installation.Epoch < 1 {
		return Installation{}, fmt.Errorf("%w: the installation row breaks its rules", ErrCorrupt)
	}
	copy(installation.ID[:], id)
	if installation.ID == [32]byte{} {
		return Installation{}, fmt.Errorf("%w: the installation ID is zero", ErrCorrupt)
	}
	return installation, nil
}

func loadFloor(ctx context.Context, q queryer, name FloorName) (Floor, error) {
	var digest []byte
	var floor Floor
	if err := q.QueryRowContext(ctx, loadFloorSQL, string(name)).Scan(&floor.Value, &digest, &floor.Revision, &floor.Epoch); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Floor{}, fmt.Errorf("%w: no %s floor", ErrNoFloor, name)
		}
		return Floor{}, mapError(err)
	}
	if floor.Value < 0 || floor.Revision < 1 || floor.Epoch < 1 || (digest != nil && len(digest) != len(floor.Digest)) {
		return Floor{}, fmt.Errorf("%w: the %s floor breaks its rules", ErrCorrupt, name)
	}
	if digest != nil {
		copy(floor.Digest[:], digest)
		floor.DigestKnown = true
	}
	return floor, nil
}

func loadFloorTx(ctx context.Context, tx *sql.Tx, name FloorName) (Floor, error) {
	return loadFloor(ctx, tx, name)
}

// databaseTarget checks dir, names the database in it, and returns the
// identity of the folder from the same look that checked it.
func databaseTarget(dir string) (string, folderIdentity, error) {
	folder, err := checkFolderID(dir)
	if err != nil {
		return "", folderIdentity{}, err
	}
	return filepath.Join(dir, FileName), folder, nil
}

// fileIdentity is the device, inode and kind of the installation database
// file. folderIdentity is the device and inode of its folder. pathIdentity is
// what a store noted when it opened them, and compares with what their paths
// name before each write.
type fileIdentity struct {
	dev, ino uint64
	kind     fs.FileMode
}

type folderIdentity struct {
	dev, ino uint64
}

// fileContent is what tells that a file was written into: its size and the time
// of its last write, in nanoseconds.
type fileContent struct {
	size, written int64
}

// pathIdentity is what the path of a database named at one moment: the folder,
// the database file and the -journal file beside it. journal is zero where it is
// not compared: for a database of init, whose name nobody else knows, and on a
// disk that is mounted read-only. content says what the database file held before
// SQLite opened it; only settle compares it.
type pathIdentity struct {
	folder  folderIdentity
	file    fileIdentity
	content fileContent
	journal fileIdentity
}

// deviceAndInode reads the device and inode of info. Its caller has already
// checked that the file or folder passes its rules.
func deviceAndInode(name string, info fs.FileInfo) (dev, ino uint64, err error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, fmt.Errorf("%w: cannot read the device and inode of %s", ErrUnsafe, name)
	}
	return uint64(stat.Dev), uint64(stat.Ino), nil
}

func folderIdentityOfInfo(name string, info fs.FileInfo) (folderIdentity, error) {
	dev, ino, err := deviceAndInode(name, info)
	if err != nil {
		return folderIdentity{}, err
	}
	return folderIdentity{dev: dev, ino: ino}, nil
}

func fileIdentityOfInfo(name string, info fs.FileInfo) (fileIdentity, error) {
	dev, ino, err := deviceAndInode(name, info)
	if err != nil {
		return fileIdentity{}, err
	}
	return fileIdentity{dev: dev, ino: ino, kind: info.Mode().Type()}, nil
}

func lstatFolder(name string) (folderIdentity, error) {
	info, err := os.Lstat(name)
	if err != nil {
		return folderIdentity{}, err
	}
	return folderIdentityOfInfo(name, info)
}

func lstatFile(name string) (fileIdentity, error) {
	info, err := os.Lstat(name)
	if err != nil {
		return fileIdentity{}, err
	}
	return fileIdentityOfInfo(name, info)
}

// nextStepWhileESRuns, nextStepOfACommand and nextStepAfterFirstUse end a
// refusal with ErrReplaced.
// A file that was removed or replaced has no name any more and is gone once
// the last program that has it open ends, so a running ES must not be stopped
// before the operator knows where its file is.
const (
	nextStepWhileESRuns = "ES stores nothing until the one it opened is back there; before ES ends, " +
		"save the file that it has open, or it can be lost (.docs/system_overview/configuration.md, \"state\")"
	nextStepOfACommand = "find out what replaced it before you go on"
	// nextStepAfterFirstUse is for what settle finds after its first look.
	nextStepAfterFirstUse = "this happened while the database was being opened, so both databases can be damaged, and the next start does not notice it: " +
		"before that, move what is there to another folder, put a copy of the right one there and follow the restore rule (.docs/system_overview/configuration.md, \"state\")"
)

// withNextStep adds next to err when err says that the path names something
// else now, and returns any other err as it is.
func withNextStep(err error, next string) error {
	if errors.Is(err, ErrReplaced) {
		return fmt.Errorf("%w; %s", err, next)
	}
	return err
}

// changedPath refuses when the folder, the database file or its -journal file at
// path is not what before noted, or when ES cannot look, and returns nil when
// they are. The comparison rests on the device, the inode and, for the files,
// the kind: as long as the store has a file open, its inode number cannot be
// given to another file. A write needs its -journal file at its name: after a
// crash, the next start undoes with the one that it finds there.
//
// What it cannot see:
//   - Before SQLite has opened the two files, they are not held open, so their
//     inode numbers can be given to new files at the path; a file that is
//     exchanged in that moment for one with the same number is then the file
//     that the store uses, as if it had been exchanged before the start.
//   - It looks once. An exchange between the look and the end of a write is
//     noticed by the next look only. Once the store is open, SQLite does not look
//     at the path again, so it writes to the files that it has open. Before, a
//     database that comes to the path after the first look of settle can be
//     damaged, and the one that ES opens too.
//   - It does not look for a -wal file, which SQLite reads whatever put it there.
//   - In a container ES sees the folder that the container was given at its
//     start, whatever takes that folder's path on the host.
func changedPath(dir, path string, before pathIdentity) error {
	if err := changedFolder(dir, before.folder); err != nil {
		return err
	}
	file, err := lstatFile(path)
	if err != nil {
		return cannotSee(path, err)
	}
	if file != before.file {
		return fmt.Errorf("%w: something else is at %s now", ErrReplaced, path)
	}
	if before.journal == (fileIdentity{}) {
		return nil
	}
	journal, err := lstatFile(path + "-journal")
	if err != nil {
		return cannotSee(path+"-journal", err)
	}
	if journal != before.journal {
		return fmt.Errorf("%w: something else is at %s-journal now", ErrReplaced, path)
	}
	return nil
}

func changedFolder(dir string, before folderIdentity) error {
	folder, err := lstatFolder(dir)
	if err != nil {
		return cannotSee(dir, err)
	}
	if folder != before {
		return fmt.Errorf("%w: something else is at %s now", ErrReplaced, dir)
	}
	return nil
}

// cannotSee is the refusal when a look at name failed with err: ErrReplaced
// when nothing is there, and otherwise ErrUnavailable, because ES cannot tell.
func cannotSee(name string, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: nothing is at %s now", ErrReplaced, name)
	}
	return fmt.Errorf("%w: ES cannot see whether it is still there: %v", ErrUnavailable, err)
}

// checkPath refuses when the folder, the database file or the -journal file that
// the store opened is not what its path names now, and ends with next. The
// caller holds mu, or is the only one that has the store.
func (s *sqliteStore) checkPath(next string) error {
	return withNextStep(changedPath(s.dir, filepath.Join(s.dir, FileName), s.identity), next)
}

// databaseFiles are the database and the files SQLite may keep beside it.
func databaseFiles(path string) []string {
	return []string{path, path + "-wal", path + "-shm", path + "-journal"}
}

func removeDatabaseFiles(path string) {
	for _, name := range databaseFiles(path) {
		_ = os.Remove(name)
	}
}

// checkFolderID accepts an absolute, clean path to a folder, not a link,
// owned by this process's effective user, that neither its group nor others
// can read, write or enter, below folders that checkParents accepts, on a
// file system that checkFileSystem accepts. It returns the identity of the
// folder from the same look that checked it.
func checkFolderID(dir string) (folderIdentity, error) {
	if dir == "" || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return folderIdentity{}, fmt.Errorf("%w: %q is not an absolute, clean path", ErrUnsafe, dir)
	}
	info, parents := checkParents(dir)
	if info == nil {
		if parents == nil || errors.Is(parents, fs.ErrNotExist) {
			return folderIdentity{}, fmt.Errorf("%w: the folder %s does not exist", ErrUnsafe, dir)
		}
		return folderIdentity{}, parents
	}
	if !info.IsDir() {
		return folderIdentity{}, fmt.Errorf("%w: %s is not a folder", ErrUnsafe, dir)
	}
	if err := checkOwnerAndMode(dir, info); err != nil {
		return folderIdentity{}, err
	}
	if parents != nil {
		return folderIdentity{}, parents
	}
	if err := checkFileSystem(dir, "put state.dir on one of them"); err != nil {
		return folderIdentity{}, err
	}
	return folderIdentityOfInfo(dir, info)
}

// checkParents holds the folders above dir to the parent-folder rule
// (internal/pathtrust): whoever could write one of them could put an older
// copy of the installation database in dir's place. info is what stands at
// dir, also beside an error, and nil when nothing does.
func checkParents(dir string) (info fs.FileInfo, err error) {
	info, err = pathtrust.Service("ES").CheckAbove("the state folder", dir)
	if err == nil {
		return info, nil
	}
	if errors.As(err, new(pathtrust.Refusal)) {
		return info, fmt.Errorf("%w: %v", ErrUnsafe, err)
	}
	return info, fmt.Errorf("%w: %w", ErrUnavailable, err)
}

// checkFileID accepts a regular file with one link, owned by this process's
// effective user, that neither its group nor others can read or write, on a
// file system that checkFileSystem accepts. The files SQLite keeps beside
// the database are held to the same rules when they exist. It returns the
// identity of the database file from the same look that checked it.
func checkFileID(path string, required bool) (fileIdentity, error) {
	var id fileIdentity
	for i, name := range databaseFiles(path) {
		info, err := os.Lstat(name)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				if i == 0 && required {
					return fileIdentity{}, ErrNotFound
				}
				continue
			}
			return fileIdentity{}, fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
		if !info.Mode().IsRegular() {
			return fileIdentity{}, fmt.Errorf("%w: %s is not a regular file", ErrUnsafe, name)
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Nlink != 1 {
			return fileIdentity{}, fmt.Errorf("%w: %s has more than one name", ErrUnsafe, name)
		}
		if err := checkOwnerAndMode(name, info); err != nil {
			return fileIdentity{}, err
		}
		// A file mounted over its name in the folder is on its own file
		// system, whatever the folder's is.
		if err := checkFileSystem(name, "mount nothing over the files in state.dir"); err != nil {
			return fileIdentity{}, err
		}
		if i == 0 {
			if id, err = fileIdentityOfInfo(name, info); err != nil {
				return fileIdentity{}, err
			}
		}
	}
	return id, nil
}

func checkOwnerAndMode(name string, info fs.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: cannot read the owner of %s", ErrUnsafe, name)
	}
	if int(stat.Uid) != os.Geteuid() {
		return fmt.Errorf("%w: %s belongs to user %d, not to ES's user %d", ErrUnsafe, name, stat.Uid, os.Geteuid())
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: %s has mode %04o; its group and others must have no access", ErrUnsafe, name, info.Mode().Perm())
	}
	return nil
}

func syncFolder(dir string) error {
	folder, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	syncErr := folder.Sync()
	closeErr := folder.Close()
	if syncErr != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, closeErr)
	}
	return nil
}

func isOwnError(err error) bool {
	for _, own := range []error{
		ErrNotFound, ErrExists, ErrLeftover, ErrHeld, ErrNoFloor, ErrStale, ErrNotHigher, ErrCommitUnknown,
		ErrUnsafe, ErrReplaced, ErrUnsupported, ErrCorrupt, ErrUnavailable, ErrClosed,
		ErrRecordFull, ErrCallerRoomUsed, ErrDecisionTooLong, ErrNotInRecord,
		ErrNoRunRecord, ErrRunRecorded, ErrHandoffKnown,
	} {
		if errors.Is(err, own) {
			return true
		}
	}
	return false
}

// mapError gives a SQLite error one of this package's errors, keeping its
// text.
func mapError(err error) error {
	if err == nil {
		return nil
	}
	if isOwnError(err) {
		return err
	}
	if writeRefused(err) {
		return fmt.Errorf("%w: %w: %v", ErrUnavailable, errWriteRefused, err)
	}
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "database is locked"), strings.Contains(lower, "sqlite_busy"), strings.Contains(lower, "sqlite_locked"):
		return fmt.Errorf("%w: %v", ErrHeld, err)
	case strings.Contains(lower, "not a database"), strings.Contains(lower, "malformed"), strings.Contains(lower, "corrupt"),
		strings.Contains(lower, "constraint"), strings.Contains(lower, "trigger"), strings.Contains(lower, "check failed"),
		strings.Contains(lower, "no such table"), strings.Contains(lower, "no such column"):
		return fmt.Errorf("%w: %v", ErrCorrupt, err)
	default:
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
}
