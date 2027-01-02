package controlstate

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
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
	// schemaVersion is the newest format, which Init makes. Open takes a
	// database of an older one as it is, and raiseFormat brings it to this one.
	schemaVersion = 4
	// decisionFormat, runRecordFormat and ownerPolicyFormat are the first
	// formats with the record of admission decisions, with the run records and
	// with the owner's policy.
	decisionFormat    = 2
	runRecordFormat   = 3
	ownerPolicyFormat = 4
	// maxTrustFloor is the highest trust sequence floor Init and Restore
	// set: one below the highest sequence EGS can sign, so that EGS can
	// still publish above it. A floor is never lowered.
	maxTrustFloor = egscontract.MaxTrustModelSequence - 1
	// sqliteFull and sqliteWriteFailed are the result codes SQLITE_FULL and
	// SQLITE_IOERR_WRITE of SQLite.
	sqliteFull        = 13
	sqliteWriteFailed = 778
)

// schemaOf returns the whole schema of a format, statement by statement, and
// nothing for a format this ES does not know. Open compares the stored schema
// with it, so a database whose rules were changed, a dropped trigger among
// them, is refused.
func schemaOf(format int64) []schemaObject {
	older := slices.Concat([]schemaObject{installationTable, trustFloorTable}, installationRules, floorRules)
	switch format {
	case 1:
		return older
	case 2:
		return slices.Concat(older, decisionSchema)
	case 3:
		return slices.Concat(older, decisionSchema, runRecordSchema)
	case schemaVersion:
		return slices.Concat([]schemaObject{installationTable, floorTable}, installationRules, floorRules, decisionSchema, runRecordSchema, ownerPolicySchema)
	}
	return nil
}

var installationTable = schemaObject{"table", "es_installation", `CREATE TABLE es_installation (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    installation_id BLOB NOT NULL CHECK (length(installation_id) = 32 AND installation_id <> zeroblob(32)),
    epoch INTEGER NOT NULL CHECK (epoch >= 1)
) STRICT`}

var installationRules = []schemaObject{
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
}

// trustFloorTable is the table of the floors before ownerPolicyFormat. It
// has the trust sequence only.
var trustFloorTable = schemaObject{"table", "es_floor", `CREATE TABLE es_floor (
    name TEXT PRIMARY KEY CHECK (name IN ('egs_trust_sequence')),
    value INTEGER NOT NULL CHECK (value >= 0),
    digest BLOB CHECK (digest IS NULL OR length(digest) = 32),
    revision INTEGER NOT NULL CHECK (revision >= 1),
    epoch INTEGER NOT NULL CHECK (epoch >= 1)
) STRICT`}

// floorTable is the table of the floors since ownerPolicyFormat.
var floorTable = schemaObject{"table", "es_floor", `CREATE TABLE es_floor (
    name TEXT PRIMARY KEY CHECK (name IN ('egs_trust_sequence', 'owner_policy_revision')),
    value INTEGER NOT NULL CHECK (value >= 0),
    digest BLOB CHECK (digest IS NULL OR length(digest) = 32),
    revision INTEGER NOT NULL CHECK (revision >= 1),
    epoch INTEGER NOT NULL CHECK (epoch >= 1)
) STRICT`}

// floorRules are the triggers of the floors, the same in every format.
var floorRules = []schemaObject{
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

// decisionSchema is the record of admission decisions, which decisionFormat adds.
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

// ownerPolicySchema is the owner's policy, which ownerPolicyFormat adds: every
// revision this installation has accepted, none ever changed or removed.
var ownerPolicySchema = []schemaObject{
	{"table", "es_owner_policy", `CREATE TABLE es_owner_policy (
    revision INTEGER PRIMARY KEY CHECK (revision >= 1),
    document BLOB NOT NULL CHECK (length(document) BETWEEN 1 AND 327680),
    signatures BLOB NOT NULL CHECK (length(signatures) BETWEEN 1 AND 131072)
) STRICT`},
	{"trigger", "es_owner_policy_kept", `CREATE TRIGGER es_owner_policy_kept BEFORE UPDATE ON es_owner_policy
BEGIN SELECT RAISE(ABORT, 'a revision never changes'); END`},
	{"trigger", "es_owner_policy_next", `CREATE TRIGGER es_owner_policy_next BEFORE INSERT ON es_owner_policy
WHEN NEW.revision IS NOT (SELECT coalesce(max(revision), 0) + 1 FROM es_owner_policy)
BEGIN SELECT RAISE(ABORT, 'a revision is only added after the newest one'); END`},
	{"trigger", "es_owner_policy_whole", `CREATE TRIGGER es_owner_policy_whole BEFORE DELETE ON es_owner_policy
BEGIN SELECT RAISE(ABORT, 'a revision is never deleted'); END`},
}

type schemaObject struct {
	kind, name, sql string
}

// upgradeOf returns the statements that make the next format of an older one,
// and nothing for any other format.
func upgradeOf(format int64) []string {
	switch format {
	case 1:
		return statements(decisionSchema)
	case 2:
		return statements(runRecordSchema)
	case 3:
		// SQLite cannot change the CHECK of a table, so the floors move to a
		// new one. Its triggers come after the rows, which are not first
		// writes.
		return slices.Concat([]string{
			`ALTER TABLE es_floor RENAME TO es_floor_before`,
			floorTable.sql,
			`INSERT INTO es_floor (name, value, digest, revision, epoch) SELECT name, value, digest, revision, epoch FROM es_floor_before`,
			`DROP TABLE es_floor_before`,
		}, statements(floorRules), []string{firstOwnerPolicyFloorSQL}, statements(ownerPolicySchema))
	}
	return nil
}

func statements(objects []schemaObject) []string {
	var texts []string
	for _, object := range objects {
		texts = append(texts, object.sql)
	}
	return texts
}

const (
	loadInstallationSQL = `SELECT installation_id, epoch FROM es_installation WHERE singleton = 1`
	loadFloorSQL        = `SELECT value, digest, revision, epoch FROM es_floor WHERE name = ?`
	raiseFloorSQL       = `UPDATE es_floor SET value = ?, digest = ?, revision = revision + 1,
    epoch = (SELECT epoch FROM es_installation) WHERE name = ? AND revision = ? AND value < ?`
	confirmFloorSQL = `UPDATE es_floor SET revision = revision + 1,
    epoch = (SELECT epoch FROM es_installation) WHERE name = ? AND revision = ?`
	// An installation starts without a policy, so its first floor is 0.
	firstOwnerPolicyFloorSQL = `INSERT INTO es_floor (name, value, digest, revision, epoch)
    SELECT 'owner_policy_revision', 0, NULL, 1, epoch FROM es_installation`
	restoreEpochSQL = `UPDATE es_installation SET epoch = epoch + 1 WHERE singleton = 1`
	restoreFloorSQL = `UPDATE es_floor SET value = max(value, ?), digest = NULL, revision = revision + 1,
    epoch = (SELECT epoch FROM es_installation) WHERE name = ?`
	restoreOwnerPolicyFloorSQL = `UPDATE es_floor SET value = max(value, ?), digest = iif(? > value, ?, digest),
    revision = revision + 1, epoch = (SELECT epoch FROM es_installation) WHERE name = 'owner_policy_revision'`
)

// sqliteStore is the SQLite backend of Database. It keeps one connection,
// which holds the database's lock in SQLite's exclusive locking mode from
// Open to Close, so no other process can read or write the database
// meanwhile. mu orders the calls on that connection.
type sqliteStore struct {
	mu  sync.Mutex
	dir string
	// file is the database's file as this connection left it.
	file   databaseFile
	db     *sql.DB
	conn   *sql.Conn
	closed bool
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
// a folder or file that is not safe (checkFolder, checkFile), a database of
// another kind or format, one that fails SQLite's quick check or this
// package's rules, and one that another process holds. It leaves a database of
// an older format as it is, so that an older ES can go on with it: that
// database has no owner policy, before runRecordFormat no run records, and
// before decisionFormat no record of decisions. It takes no entry, no run and no
// handoff until a write about the owner policy brings it to the current format.
func Open(ctx context.Context, dir string) (Database, error) {
	path, err := databasePath(dir)
	if err != nil {
		return nil, err
	}
	if err := checkFile(path, true); err != nil {
		return nil, err
	}
	store, err := openSQLite(ctx, path)
	if err != nil {
		return nil, err
	}
	if err := store.verify(ctx); err != nil {
		_ = store.Close()
		return nil, err
	}
	return store, nil
}

// loadFormat returns the format that the database has now.
func loadFormat(ctx context.Context, q queryer) (int64, error) {
	var format int64
	if err := q.QueryRowContext(ctx, "PRAGMA user_version").Scan(&format); err != nil {
		return 0, mapError(err)
	}
	return format, nil
}

// raiseFormat brings a database of an older format to the current one, in the
// transaction of the write that needs it, after which an older ES refuses the
// database. verify has judged the whole of it as the format it has. ES's start
// comes to such a write only with an owner policy it has accepted: an ES that
// refuses to start leaves the older ES a database that it can go on with.
func raiseFormat(ctx context.Context, tx *sql.Tx) error {
	format, err := loadFormat(ctx, tx)
	if err != nil {
		return err
	}
	for ; format < schemaVersion; format++ {
		for _, step := range append(upgradeOf(format), fmt.Sprintf("PRAGMA user_version = %d", format+1)) {
			if _, err := tx.ExecContext(ctx, step); err != nil {
				return err
			}
		}
	}
	return nil
}

// Init makes a new installation database in dir: a new installation ID
// from the operating system's random source, epoch 1, and the trust
// sequence floor at trustFloor with no digest. It refuses when dir already
// holds the database or one of its files.
//
// It makes the database under a name that it draws, and gives it the name of the
// database once it is complete, in one step that fails when something has that
// name. So it never changes or removes a database that comes there meanwhile.
// ErrStoredUnconfirmed says that the database got its name, and that what is at
// its path may not be it, or may not outlast a crash.
func Init(ctx context.Context, dir string, trustFloor int64) (Installation, Floor, error) {
	if err := checkTrustFloor(trustFloor); err != nil {
		return Installation{}, Floor{}, err
	}
	path, err := databasePath(dir)
	if err != nil {
		return Installation{}, Floor{}, err
	}
	if err := requireNoDatabase(path); err != nil {
		return Installation{}, Floor{}, err
	}
	var drawn [48]byte
	if _, err := rand.Read(drawn[:]); err != nil {
		return Installation{}, Floor{}, fmt.Errorf("%w: draw the installation ID: %v", ErrUnavailable, err)
	}
	id, own := [32]byte(drawn[:32]), fmt.Sprintf("%s.init-%x", path, drawn[32:])
	if err := makeEmptyFile(own); err != nil {
		return Installation{}, Floor{}, err
	}
	defer removeDatabaseFiles(own)
	file, written, err := makeDatabase(ctx, own, id, trustFloor)
	if err == nil {
		err = nameDatabase(own, path)
	}
	if err != nil {
		if _, gone := os.Lstat(own); errors.Is(gone, fs.ErrNotExist) && !errors.Is(err, ErrExists) {
			err = fmt.Errorf("%w: nothing is at %s now", ErrReplaced, own)
		}
		return Installation{}, Floor{}, err
	}
	file.path = path
	syncErr := syncFolder(dir)
	if err := file.readBack(ctx, written); err != nil {
		return Installation{}, Floor{}, err
	}
	if syncErr != nil {
		return Installation{}, Floor{}, fmt.Errorf("%w, but %w", ErrStoredUnconfirmed, syncErr)
	}
	return written.installation, written.floors.Trust, nil
}

// requireNoDatabase refuses when there is a database at path, or a file that
// SQLite would take for a part of it.
func requireNoDatabase(path string) error {
	for _, name := range databaseFiles(path) {
		if _, err := os.Lstat(name); err == nil {
			return fmt.Errorf("%w: %s", ErrExists, name)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
	}
	return nil
}

// nameDatabase gives the complete database at own the name path, which must be
// free.
func nameDatabase(own, path string) error {
	if err := requireNoDatabase(path); err != nil {
		return err
	}
	switch err := renameToFreeName(own, path); {
	case errors.Is(err, fs.ErrExist):
		return fmt.Errorf("%w: %s", ErrExists, path)
	case err != nil:
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return nil
}

// makeEmptyFile makes an empty file at path, where nothing may be.
func makeEmptyFile(path string) error {
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err == nil {
		err = file.Close()
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return nil
}

// makeDatabase makes a new installation database in the empty file at path, reads
// it again once it is closed, and returns its file and what it holds.
func makeDatabase(ctx context.Context, path string, id [32]byte, trustFloor int64) (databaseFile, contents, error) {
	store, err := openSQLite(ctx, path)
	if err != nil {
		return databaseFile{}, contents{}, err
	}
	var written contents
	err = store.transaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		for _, object := range schemaOf(schemaVersion) {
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
		if _, err := tx.ExecContext(ctx, firstOwnerPolicyFloorSQL); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id = %d", applicationID)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", schemaVersion)); err != nil {
			return err
		}
		written, err = loadContents(ctx, tx)
		return err
	})
	if closeErr := store.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = readAgain(ctx, store.file, written)
	}
	return store.file, written, err
}

// Floors are the floors of an installation.
type Floors struct {
	Trust       Floor
	OwnerPolicy Floor
}

// Restore applies the restore rule to the installation database in dir
// after a restore of the host or of the database: it starts a new epoch,
// and sets each floor to the higher of its stored value and the value proven
// outside the restored state. The trust sequence floor then names no digest,
// so that only a higher value is accepted afterwards. The floor of the owner's
// policy names the digest of its revision, policyDigest when it rises: a
// number alone does not name a revision, because a key that a missing revision
// took out can still sign another one with that number. The revisions above
// the newest one stored are then missing, and ES does not start before each is
// added again. Restore changes nothing when the database knows revision
// policyFloor by another digest. An installation that never had a policy has
// the floor 0 and the zero digest, and its database keeps an older format.
// Restore returns the installation, and the floors as stored before and after.
// After ErrStoredUnconfirmed what is at the path of the database may not be
// restored.
func Restore(ctx context.Context, dir string, trustFloor, policyFloor int64, policyDigest [32]byte) (before, after Floors, installation Installation, err error) {
	if err := checkTrustFloor(trustFloor); err != nil {
		return Floors{}, Floors{}, Installation{}, err
	}
	if policyFloor < 0 || (policyFloor == 0) != (policyDigest == [32]byte{}) {
		return Floors{}, Floors{}, Installation{}, errors.New("the floor of the owner policy must be a revision with its digest, or neither")
	}
	opened, err := Open(ctx, dir)
	if err != nil {
		return Floors{}, Floors{}, Installation{}, err
	}
	store := opened.(*sqliteStore)
	defer store.Close()
	if before, err = loadFloors(ctx, store.conn); err != nil {
		return Floors{}, Floors{}, Installation{}, err
	}
	if err := store.checkOwnerPolicyDigest(ctx, before.OwnerPolicy, policyFloor, policyDigest); err != nil {
		return Floors{}, Floors{}, Installation{}, err
	}
	written, err := store.commandWrite(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return restoreIn(ctx, tx, trustFloor, policyFloor, policyDigest)
	})
	if err != nil {
		return Floors{}, Floors{}, Installation{}, err
	}
	return before, written.floors, written.installation, nil
}

// restoreIn is what Restore changes, in one transaction.
func restoreIn(ctx context.Context, tx *sql.Tx, trustFloor, policyFloor int64, policyDigest [32]byte) error {
	if err := execOne(ctx, tx, restoreEpochSQL); err != nil {
		return err
	}
	if err := execOne(ctx, tx, restoreFloorSQL, trustFloor, string(FloorTrustSequence)); err != nil {
		return err
	}
	if policyFloor == 0 {
		if format, err := loadFormat(ctx, tx); err != nil || format < ownerPolicyFormat {
			return err
		}
	}
	if err := raiseFormat(ctx, tx); err != nil {
		return err
	}
	return execOne(ctx, tx, restoreOwnerPolicyFloorSQL, policyFloor, policyFloor, policyDigest[:])
}

func loadFloors(ctx context.Context, q queryer) (floors Floors, err error) {
	if floors.Trust, err = loadFloor(ctx, q, FloorTrustSequence); err != nil {
		return Floors{}, err
	}
	if floors.OwnerPolicy, err = loadFloor(ctx, q, FloorOwnerPolicy); err != nil {
		return Floors{}, err
	}
	return floors, nil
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
	ctx, err := uncancelable(ctx)
	if err != nil {
		return Floor{}, err
	}
	defer s.file.note()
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

func (s *sqliteStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	s.keepRuns(nil)
	connErr := s.conn.Close()
	dbErr := s.db.Close()
	if connErr != nil {
		return mapError(connErr)
	}
	return mapError(dbErr)
}

// openSQLite opens path on one connection, sets and checks the
// connection's settings, and takes the database's lock, which the
// connection keeps until Close.
func openSQLite(ctx context.Context, path string) (*sqliteStore, error) {
	// Without info, check refuses every write of a command.
	info, _ := os.Lstat(path)
	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		return nil, mapError(err)
	}
	store, err := onOneConnection(ctx, databaseFile{path, info}, db)
	if err != nil {
		return nil, err
	}
	if err := store.settle(ctx); err != nil {
		_ = store.Close()
		return nil, err
	}
	// SQLite may have undone a write that a crash cut short.
	store.file.note()
	return store, nil
}

func onOneConnection(ctx context.Context, file databaseFile, db *sql.DB) (*sqliteStore, error) {
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)
	conn, err := db.Conn(ctx)
	if err != nil {
		_ = db.Close()
		return nil, mapError(err)
	}
	return &sqliteStore{dir: filepath.Dir(file.path), file: file, db: db, conn: conn, maxDecisions: MaxDecisions, maxDecisionsPerCaller: MaxDecisionsPerCaller, now: time.Now}, nil
}

func dsn(path string) string {
	uri := url.URL{Scheme: "file", Path: path}
	query := uri.Query()
	// A rollback journal, not a write-ahead log: each commit writes the
	// database file itself and syncs it, so es-state.sqlite3 alone holds
	// every floor stored (a WAL holds them in the -wal file until a
	// checkpoint). In exclusive locking mode the connection keeps the lock
	// from its first transaction until it closes, and SQLite keeps the
	// -journal file between transactions and deletes it at Close. The
	// driver runs these pragmas in its own order; with a rollback journal
	// the order does not matter. fullfsync and checkpoint_fullfsync make
	// SQLite sync the database and its journal with F_FULLFSYNC on macOS,
	// as ARS syncs its files (Go's File.Sync): a plain fsync there can leave
	// a commit in the drive's cache, so a power loss could take away a floor
	// ES already used. SQLite's one sync of the folder after it creates the
	// journal stays a plain fsync. SQLite elsewhere ignores them and syncs
	// with fsync.
	query.Add("_pragma", "locking_mode(EXCLUSIVE)")
	query.Add("_pragma", "journal_mode(DELETE)")
	query.Add("_pragma", "synchronous(FULL)")
	query.Add("_pragma", "fullfsync(ON)")
	query.Add("_pragma", "checkpoint_fullfsync(ON)")
	query.Add("_pragma", "trusted_schema(OFF)")
	query.Add("_pragma", "busy_timeout(0)")
	query.Set("_txlock", "immediate")
	uri.RawQuery = query.Encode()
	return uri.String()
}

// readOnlyDSN reads the file at path as it is. With immutable SQLite takes no
// lock on it and looks for no journal, so it does not disturb a connection that
// holds the database.
func readOnlyDSN(path string) string {
	uri := url.URL{Scheme: "file", Path: path}
	query := uri.Query()
	query.Set("mode", "ro")
	query.Set("immutable", "1")
	query.Add("_pragma", "trusted_schema(OFF)")
	uri.RawQuery = query.Encode()
	return uri.String()
}

// durableSettings are the connection settings dsn asks for, as PRAGMA
// reads them back; settle refuses a connection without any of them.
func durableSettings() map[string]string {
	return map[string]string{
		"locking_mode":         "exclusive",
		"journal_mode":         "delete",
		"synchronous":          "2",
		"fullfsync":            "1",
		"checkpoint_fullfsync": "1",
		"trusted_schema":       "0",
	}
}

// settle checks the connection's settings and takes the lock with an
// immediate transaction; another process that holds the database, or only
// reads it, makes it fail at once with ErrHeld.
func (s *sqliteStore) settle(ctx context.Context) error {
	for name, want := range durableSettings() {
		var got string
		if err := s.conn.QueryRowContext(ctx, "PRAGMA "+name).Scan(&got); err != nil {
			return mapError(err)
		}
		if strings.ToLower(got) != want {
			return fmt.Errorf("%w: PRAGMA %s is %q, not %q", ErrUnavailable, name, got, want)
		}
	}
	ctx, err := uncancelable(ctx)
	if err != nil {
		return err
	}
	tx, err := s.conn.BeginTx(ctx, nil)
	if err != nil {
		return mapError(err)
	}
	// The transaction writes nothing, so a commit that fails has a known
	// outcome: a busy one is the lock that a reader in another process
	// holds, ErrHeld, not a write of unknown outcome.
	if err := tx.Commit(); err != nil {
		return mapError(err)
	}
	return nil
}

// verify checks a whole database against the format it has: its kind and
// format, SQLite's quick check, the schema object by object, and the
// stored rows against this package's rules.
func (s *sqliteStore) verify(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var id int64
	if err := s.conn.QueryRowContext(ctx, "PRAGMA application_id").Scan(&id); err != nil {
		return mapError(err)
	}
	if id == 0 {
		// An es state init that did not finish left such a file before Init made
		// the database under another name.
		return fmt.Errorf("%w: it holds no installation (application ID 0), as an interrupted es state init of an older ES leaves it: remove the files in the state folder and run es state init again", ErrUnsupported)
	}
	if id != applicationID {
		return fmt.Errorf("%w: it is not an installation database (application ID %d)", ErrUnsupported, id)
	}
	format, err := loadFormat(ctx, s.conn)
	if err != nil {
		return err
	}
	objects := schemaOf(format)
	if len(objects) == 0 {
		return fmt.Errorf("%w: format %d, and this ES reads formats 1 to %d", ErrUnsupported, format, schemaVersion)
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
	for _, name := range []FloorName{FloorTrustSequence, FloorOwnerPolicy} {
		floor, err := loadFloor(ctx, s.conn, name)
		if err != nil {
			return err
		}
		if floor.Epoch > installation.Epoch {
			return fmt.Errorf("%w: the %s floor names epoch %d, after the installation's %d", ErrCorrupt, name, floor.Epoch, installation.Epoch)
		}
	}
	entriesOf := map[string]int64{}
	if err := s.readDecisions(ctx, 0, func(stored StoredDecision) error {
		entriesOf[decisionCaller(stored.Entry)]++
		return nil
	}); err != nil {
		return err
	}
	s.entriesOf = entriesOf
	runs := map[string]RunRecord{}
	if format >= runRecordFormat {
		if runs, err = loadRunRecords(ctx, s.conn); err != nil {
			return err
		}
	}
	s.keepRuns(runs)
	return nil
}

func (s *sqliteStore) transaction(ctx context.Context, body func(context.Context, *sql.Tx) error) error {
	ctx, err := uncancelable(ctx)
	if err != nil {
		return err
	}
	defer s.file.note()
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

// commandWrite is the transaction of a command: one that ends after its write,
// and whose answer a person goes by. SQLite keeps a file open that was moved
// away, and it reads no page again that another program overwrites. So
// commandWrite looks at the path before the write and reads the whole database
// there again after it: what the command says then holds for the database that the
// next start of ES opens. It returns what that one holds.
func (s *sqliteStore) commandWrite(ctx context.Context, body func(context.Context, *sql.Tx) error) (contents, error) {
	if err := s.file.check(); err != nil {
		return contents{}, err
	}
	var written contents
	err := s.transaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		err := body(ctx, tx)
		if err == nil {
			written, err = loadContents(ctx, tx)
		}
		return err
	})
	if err != nil {
		return contents{}, err
	}
	return written, s.file.readBack(ctx, written)
}

// contents is what a database holds of all that a command can change.
type contents struct {
	installation Installation
	floors       Floors
	decisions    DecisionRange
	// policies is the number of the newest revision of the owner's policy, and
	// newest the digest of its row.
	policies int64
	newest   [32]byte
}

func loadContents(ctx context.Context, q queryer) (held contents, err error) {
	if held.installation, err = loadInstallation(ctx, q); err != nil {
		return contents{}, err
	}
	if held.floors, err = loadFloors(ctx, q); err != nil {
		return contents{}, err
	}
	if held.decisions, err = loadDecisionRange(ctx, q); err != nil {
		return contents{}, err
	}
	if held.policies, held.newest, err = loadNewestOwnerPolicy(ctx, q); err != nil {
		return contents{}, err
	}
	return held, nil
}

// databaseFile is the file of a database: its path, and what the system said
// about the file there when this process last wrote to it, or opened it.
type databaseFile struct {
	path string
	info fs.FileInfo
}

// note takes what the system says now, after a write of this process. Another file
// at the path is not the one that it wrote to.
func (f *databaseFile) note() {
	if now, err := os.Lstat(f.path); err == nil && os.SameFile(f.info, now) {
		f.info = now
	}
}

// check returns nil only when the path still names the file, and nothing wrote to
// it since note.
func (f databaseFile) check() error {
	switch now, err := os.Lstat(f.path); {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("%w: nothing is at %s now", ErrReplaced, f.path)
	case err != nil:
		return fmt.Errorf("%w: ES cannot see whether it is still at its path: %v", ErrUnavailable, err)
	case !os.SameFile(f.info, now):
		return fmt.Errorf("%w: something else is at %s now", ErrReplaced, f.path)
	case now.Size() != f.info.Size() || !now.ModTime().Equal(f.info.ModTime()):
		return fmt.Errorf("%w: something else wrote to %s", ErrReplaced, f.path)
	}
	return nil
}

// fileTimeStep is longer than the steps in which the time of a file moves on,
// 10 ms at most on Linux: a write that is this much later than another has a later
// time, unless the file system keeps whole seconds only.
const fileTimeStep = 20 * time.Millisecond

// readBack returns nil only when the database at the path is whole and holds what
// was written, as the next start of ES finds it. What it reads is not the memory of
// the connection that wrote, and it looks at the file again at the end, because
// another program can write to it while it reads.
func (f databaseFile) readBack(ctx context.Context, written contents) error {
	time.Sleep(fileTimeStep)
	err := f.check()
	if err == nil {
		err = readAgain(ctx, f, written)
		if changed := f.check(); changed != nil {
			err = changed
		}
	}
	if err != nil {
		return fmt.Errorf("%w, but %w", ErrStoredUnconfirmed, err)
	}
	return nil
}

// readAgain reads and checks the whole database at the path of file, and refuses
// one that does not hold what was written.
func readAgain(ctx context.Context, file databaseFile, written contents) error {
	db, err := sql.Open("sqlite", readOnlyDSN(file.path))
	if err != nil {
		return mapError(err)
	}
	store, err := onOneConnection(ctx, file, db)
	if err != nil {
		return err
	}
	defer store.Close()
	if err := store.verify(ctx); err != nil {
		return err
	}
	held, err := loadContents(ctx, store.conn)
	if err != nil {
		return err
	}
	if held != written {
		return fmt.Errorf("%w: what is at %s does not have it", ErrReplaced, file.path)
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
	var failed interface{ Code() int }
	return errors.As(err, &failed) && (failed.Code() == sqliteFull || failed.Code() == sqliteWriteFailed)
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

// loadFloor returns the stored floor of that name. For the owner's policy, a
// database from before ownerPolicyFormat has the floor that raiseFormat makes.
func loadFloor(ctx context.Context, q queryer, name FloorName) (Floor, error) {
	if name == FloorOwnerPolicy {
		if format, err := loadFormat(ctx, q); err != nil {
			return Floor{}, err
		} else if format < ownerPolicyFormat {
			installation, err := loadInstallation(ctx, q)
			return Floor{Revision: 1, Epoch: installation.Epoch}, err
		}
	}
	var digest []byte
	var floor Floor
	if err := q.QueryRowContext(ctx, loadFloorSQL, string(name)).Scan(&floor.Value, &digest, &floor.Revision, &floor.Epoch); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Floor{}, fmt.Errorf("%w: no %s floor", ErrCorrupt, name)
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

// databasePath checks dir and names the database in it.
func databasePath(dir string) (string, error) {
	if err := checkFolder(dir); err != nil {
		return "", err
	}
	return filepath.Join(dir, FileName), nil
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

// checkFolder accepts an absolute, clean path to a folder, not a link,
// owned by this process's effective user, that neither its group nor others
// can read, write or enter, below folders that checkParents accepts, on a
// file system that checkFileSystem accepts.
func checkFolder(dir string) error {
	if dir == "" || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return fmt.Errorf("%w: %q is not an absolute, clean path", ErrUnsafe, dir)
	}
	info, parents := checkParents(dir)
	if info == nil {
		if parents == nil || errors.Is(parents, fs.ErrNotExist) {
			return fmt.Errorf("%w: the folder %s does not exist", ErrUnsafe, dir)
		}
		return parents
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: %s is not a folder", ErrUnsafe, dir)
	}
	if err := checkOwnerAndMode(dir, info); err != nil {
		return err
	}
	if parents != nil {
		return parents
	}
	return checkFileSystem(dir, "put state.dir on one of them")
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

// checkFile accepts a regular file with one link, owned by this process's
// effective user, that neither its group nor others can read or write, on a
// file system that checkFileSystem accepts. The files SQLite keeps beside
// the database are held to the same rules when they exist.
func checkFile(path string, required bool) error {
	for i, name := range databaseFiles(path) {
		info, err := os.Lstat(name)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				if i == 0 && required {
					return ErrNotFound
				}
				continue
			}
			return fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: %s is not a regular file", ErrUnsafe, name)
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Nlink != 1 {
			return fmt.Errorf("%w: %s has more than one name", ErrUnsafe, name)
		}
		if err := checkOwnerAndMode(name, info); err != nil {
			return err
		}
		// A file mounted over its name in the folder is on its own file
		// system, whatever the folder's is.
		if err := checkFileSystem(name, "mount nothing over the files in state.dir"); err != nil {
			return err
		}
	}
	return nil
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
		ErrNotFound, ErrExists, ErrHeld, ErrStale, ErrNotHigher, ErrCommitUnknown,
		ErrUnsafe, ErrUnsupported, ErrCorrupt, ErrUnavailable, ErrClosed,
		ErrRecordFull, ErrCallerRoomUsed, ErrDecisionTooLong, ErrNotInRecord,
		ErrNoRunRecord, ErrRunRecorded, ErrHandoffKnown,
		ErrReplaced, ErrStoredUnconfirmed,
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
