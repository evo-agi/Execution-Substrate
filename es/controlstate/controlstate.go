// Package controlstate is ES's installation database: the control state of
// one installation, which every ES process of that installation reads and
// only one writes at a time. It holds the installation (a random ID and the
// epoch) and the floors, each a register that only rises and that ES writes
// before it first uses the value it raised it to, and writes again at each
// start before it trusts what it read (ConfirmFloor): the sequence of EGS's
// trust model (FloorTrustSequence) and the revision of the owner's policy
// (FloorOwnerPolicy). It also holds the record of admission decisions
// (DecisionRecord) and the owner's policy itself (OwnerPolicies).
//
// Store is the port: ES reads and raises a floor only through it. SQLite,
// one file in the folder state.dir names, is its one backend
// (.docs/system_overview/contracts.md, section 8, "Trust floor"; the
// storage design names the port P3b). Later parts of the control state join
// the same database, so that they can change in one transaction.
package controlstate

import (
	"context"
	"errors"
)

// FileName is the name of the installation database in its folder.
const FileName = "es-state.sqlite3"

// FloorName names one floor of the installation database.
type FloorName string

// FloorTrustSequence is the highest sequence of EGS's trust model that any
// reader of this installation has verified, with the digest of the lists it
// carried at that sequence.
const FloorTrustSequence FloorName = "egs_trust_sequence"

// FloorOwnerPolicy is the highest revision of the owner's policy that this
// installation has accepted, with the digest of that revision; it is 0 while
// it has none. ES does not start on an older revision.
const FloorOwnerPolicy FloorName = "owner_policy_revision"

// Installation is the identity of one installation: an ID drawn from the
// operating system's random source when the database is made, and the epoch,
// which only a restore raises.
type Installation struct {
	ID    [32]byte
	Epoch int64
}

// Floor is one floor as stored. Value only rises. Digest names what the
// value was raised with; after a restore it names nothing (DigestKnown is
// false) until a higher value is stored. Revision rises by one with each
// write and is what RaiseFloor compares. Epoch is the epoch of the write
// that set the floor.
type Floor struct {
	Value       int64
	Digest      [32]byte
	DigestKnown bool
	Revision    int64
	Epoch       int64
}

// Store is the port to the installation database's floors.
type Store interface {
	// Installation returns the stored installation.
	Installation(ctx context.Context) (Installation, error)
	// Floor returns the stored floor of that name.
	Floor(ctx context.Context, name FloorName) (Floor, error)
	// RaiseFloor stores value and digest as the floor of that name, only if
	// the floor's revision is still expectedRevision and value is higher
	// than the stored value. It returns the floor as stored. ErrStale says
	// the revision moved, ErrNotHigher that the value is not higher, and
	// ErrCommitUnknown that the write may or may not have been stored: the
	// caller reads the floor again before it trusts any copy of it.
	RaiseFloor(ctx context.Context, name FloorName, expectedRevision, value int64, digest [32]byte) (Floor, error)
	// ConfirmFloor writes the stored floor of that name again, with its
	// value and digest unchanged and its revision one higher, only if the
	// revision is still expectedRevision, and returns the floor as stored.
	// Once it returns nil, the value and digest this process read are on the
	// disk, whatever an earlier write of unknown outcome left there: ES
	// confirms the floor this way at start, before it trusts it. ErrStale
	// says the revision moved, and ErrCommitUnknown that the write may or may
	// not have been stored.
	ConfirmFloor(ctx context.Context, name FloorName, expectedRevision int64) (Floor, error)
	// Close releases the database and its lock.
	Close() error
}

var (
	// ErrNotFound: the folder holds no installation database.
	ErrNotFound = errors.New("the installation database does not exist")
	// ErrExists: Init found an installation database, or a file of one, in
	// the folder.
	ErrExists = errors.New("the installation database already exists")
	// ErrHeld: another process has the installation database open.
	ErrHeld = errors.New("another process has the installation database open")
	// ErrStale: the floor's revision is not the one the caller expected.
	ErrStale = errors.New("the floor changed since it was read")
	// ErrNotHigher: the value is not higher than the stored floor.
	ErrNotHigher = errors.New("the value is not higher than the stored floor")
	// ErrCommitUnknown: the write may or may not have been stored.
	ErrCommitUnknown = errors.New("the outcome of the write is unknown")
	// ErrUnsafe: the folder or a file of the database is not safe to use
	// (not ES's own, open to other users, a link, or another kind of file).
	ErrUnsafe = errors.New("the installation database's folder or file is not safe to use")
	// ErrReplaced: the path of the database no longer names the file that was
	// opened, or something else wrote to that file.
	ErrReplaced = errors.New("the installation database was replaced or removed while it was open")
	// ErrStoredUnconfirmed: the write was stored in the database that was opened,
	// and ES then did not find it, or could not look for it, in the database at
	// the path. So the next start of ES may open one without the write.
	ErrStoredUnconfirmed = errors.New("the write was stored")
	// ErrUnsupported: the database is not an installation database of a
	// format this ES reads, a newer one among them.
	ErrUnsupported = errors.New("the installation database has a format this ES does not read")
	// ErrCorrupt: the database fails its checks or holds a value its rules
	// forbid.
	ErrCorrupt = errors.New("the installation database is damaged")
	// ErrUnavailable: the database could not be read or written.
	ErrUnavailable = errors.New("the installation database could not be read or written")
	// ErrClosed: the Store was closed.
	ErrClosed = errors.New("the installation database is closed")
)
