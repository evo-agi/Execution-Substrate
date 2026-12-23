package reliablesubmit

import (
	"context"
	"errors"
	"time"
)

type claimRevision int64

const initialClaimRevision claimRevision = 1

// claimStore is the private backend port for reliable-submit durable state.
//
// Every operation below states the durable guarantee a backend must provide.
// The port exposes no backend connection, transaction handle, SQL text or
// backend error classification.
type claimStore interface {
	// establishClaim atomically establishes a claim when no claim with the
	// same caller and submit-key identity exists, or loads the existing claim.
	// The insert-or-load decision and its uniqueness check commit in one
	// transaction. A known-successful commit reports created=true only for
	// the writer that inserted the new row. If the commit outcome is unknown,
	// the operation reports errClaimStoreCommitUnknown and the caller must
	// reload the claim rather than assume the insert did or did not commit.
	establishClaim(context.Context, establishClaimCommand) (establishClaimStoreResult, error)

	// loadClaim returns the claim for the requested identity from one
	// consistent read observation. A missing claim reports
	// errClaimStoreNotFound. A read or cleanup uncertainty reports
	// errClaimStoreUnavailable and discloses no record.
	loadClaim(context.Context, loadClaimQuery) (durableClaimRecord, error)

	// compareAndSwapClaim applies next exactly when the stored claim still has
	// expectedRevision. The read of the current revision, the decision and the
	// write commit in one transaction that excludes other writers. A stale
	// revision returns the current record with applied=false and found=true.
	// A missing claim returns found=false. If the commit outcome is unknown,
	// the operation reports errClaimStoreCommitUnknown and the caller must
	// reload and compare the complete expected record.
	compareAndSwapClaim(context.Context, compareAndSwapClaimCommand) (compareAndSwapClaimStoreResult, error)

	// loadClaimFresh reads a claim through an independent read observation that
	// verifies the store is in its current state without migrating it or
	// reusing any transaction whose outcome may be unknown. It returns the same
	// fixed error classifications as loadClaim.
	loadClaimFresh(context.Context, loadClaimQuery) (durableClaimRecord, error)

	// close releases the store's backend resources.
	close() error

	// checkFixtureBudget reports errClaimStoreUnavailable when the durable
	// files owned by this fixture exceed the bounded fixture storage budget or
	// fail its ownership, mode, link-count or regular-file requirements.
	checkFixtureBudget() error

	// injectClaimCommitFaultForTesting installs the finite test-only claim
	// commit fault. It fails with errClaimStoreUnsupported when a fault is
	// already installed.
	injectClaimCommitFaultForTesting(PrivateReplayClaimCommitFault) error

	// checkOriginalReplayKeys verifies in one read observation that the key
	// registry holds both keys with their purposes and fingerprints and that
	// neither is revoked. A missing key is never registered. When activeOnly
	// is true both keys must also be active; when false a retired key remains
	// usable. Success commits nothing. Any refusal or read uncertainty reports
	// errClaimStoreUnavailable, and an invalid key pair reports
	// errClaimStoreUnsupported.
	checkOriginalReplayKeys(context.Context, PrivateReplayKeys, bool) error

	// reserveReplaySealUse atomically checks the active binding and envelope
	// keys, enforces the per-key and aggregate seal-use reservation bounds and
	// commits one increment of the envelope key's grant count. Only a known
	// successful commit returns a one-use permit bound to this store
	// instance. Each failure returns no permit; an unknown commit outcome
	// discards the uncertain transaction and returns an error. The
	// isolatedLifetimeProfile flag selects the isolated fixture grant profile.
	reserveReplaySealUse(context.Context, PrivateReplayKeys, [32]byte, bool) (*privateSealPermit, error)

	// reserveReplaySealUseWithScope performs the reservation of
	// reserveReplaySealUse in one writer transaction. When operational is
	// non-nil it also requires a free operational claim slot and active keys
	// for the frozen operational original before the grant commits. The same
	// permit, rollback and unknown-commit guarantees hold.
	reserveReplaySealUseWithScope(context.Context, PrivateReplayKeys, [32]byte, bool, *PrivateReplayFrozen) (*privateSealPermit, error)

	// consumeReplaySealPermit burns the process-local permit before checking
	// the active original keys, so a mismatch or failed key check never
	// restores it. A refused key state or failed check reports
	// errClaimStoreUnavailable and never authorizes publication.
	consumeReplaySealPermit(context.Context, PrivateReplayKeys, [32]byte, *privateSealPermit) error

	// transitionReplayKeyState atomically moves one registered key to the
	// requested retired or revoked state. The transition commits in one
	// transaction; a missing row or unknown commit outcome reports
	// errClaimStoreUnavailable or errClaimStoreCommitUnknown as fixed by the
	// operation's error classification, and an invalid identifier or target
	// reports errClaimStoreUnsupported.
	transitionReplayKeyState(context.Context, string, int) error

	// establishProgressRow commits a new progress claim only when no claim with
	// the same identity exists and fewer than four custody-bearing claims are
	// stored. An existing progress claim returns occupied=true with its record.
	// The read decision, capacity check, insert and readback commit in one
	// writer transaction. An unknown commit outcome returns a reply with
	// unknown=true, applied=false and recoverable reporting whether the
	// uncertain transaction was successfully discarded, together with
	// errClaimStoreCommitUnknown.
	establishProgressRow(context.Context, durableClaimRecord) (progressWriteReply, error)

	// compareAndSwapProgress registers or compares the supplied replay keys and
	// applies next exactly when the stored progress claim still equals before
	// at the expected revision. The read, key check, revision decision, update
	// and readback commit in one writer transaction. A changed revision returns
	// occupied=true with the current record and writes nothing. A record or key
	// mismatch returns the fixed store error classification. An unknown commit
	// outcome has the same reply and error guarantees as establishProgressRow.
	compareAndSwapProgress(context.Context, durableClaimRecord, durableClaimRecord, PrivateReplayKeys) (progressWriteReply, error)

	// beforeProgressCompareAndSwap runs the test-only observer registered for
	// the instant before a progress compare-and-swap. Production callers leave
	// it unset and observe no effect.
	beforeProgressCompareAndSwap()

	// operationalAdmissionHint reads the enabled admission token on an
	// independent read path outside a writer turn. A missing, withdrawn,
	// unreadable or interrupted observation reports ok=false and never a
	// stale token; a readable domain without an enabled row reports the zero
	// token with ok=true. The result is a hint only; the writer turn remains
	// the authority.
	operationalAdmissionHint(context.Context) (OperationalAdmissionToken, bool)

	// writeOperationalAdmission runs step in one exclusive writer transaction.
	// After acquiring the writer lock the operation checks qualify when
	// non-nil and verifies that the store is in its current qualified state,
	// then reads the admission row under the lock and passes that row and a
	// non-decreasing timestamp to step. A step that reports wrote=false writes
	// nothing and its result is returned. A step that reports wrote=true must
	// produce the returned row: the operation reads the row back and requires
	// equality before committing. Any step error rolls back without changing
	// the row. The rollback runs under an independent bounded cleanup budget;
	// a failed or unconfirmed rollback discards the uncertain transaction and
	// reports errClaimStoreUnavailable. If the commit returns an error, the
	// operation discards the uncertain transaction and reports
	// errClaimStoreCommitUnknown; the caller must call again, which is safe
	// when the step is idempotent by content. commitAttempt is a test-only
	// replacement for the commit call and is nil in production.
	writeOperationalAdmission(context.Context, operationalAdmissionTurn) (operationalAdmissionRow, error)

	// runOperationalTurn runs one operational writer turn. It checks the
	// caller-supplied qualification, takes the exclusive writer lock and
	// verifies the store is current before calling step. Under the lock step
	// reads and writes through the supplied claimWriter view. A non-Applied
	// result is rolled back before returning; rollback uses an independent
	// bounded cleanup budget and an unconfirmed rollback reports
	// OperationalRefused with the closed reason. An Applied result commits
	// once. If the commit outcome is unknown, or a configured commit fault
	// selects the matching operation, the operation discards the uncertain
	// transaction and may confirm its own commit only by reloading the claim
	// and observing exact equality with the step's record under the caller's
	// qualification; it then reports OperationalOwnCommitConfirmed, otherwise
	// OperationalUnknown. A failed release after a known successful commit
	// reports OperationalAppliedReleaseFailed. A marker turn reports
	// OperationalMarkerDirect only after commit and release succeed. The
	// fault and prestage-proof fields are finite proof/test seams and are zero
	// in ordinary operation.
	runOperationalTurn(context.Context, operationalTurnSpec) operationalTurnResult

	// operationalExpiryKeysUsable reports whether the key registry holds both
	// supplied keys with their purposes and fingerprints and neither revoked,
	// as a retained-evidence verification requires. A refused key state
	// answers false; a key-registry read failure answers an error and never
	// false.
	operationalExpiryKeysUsable(context.Context, PrivateReplayKeys) (bool, error)

	// operationalExpiryUnverifiable counts active operational claims written
	// before cutoff that do not match the supplied key filter. It reads one
	// consistent observation; a negative or unreadable count reports
	// errClaimStoreCorrupt or the fixed store error.
	operationalExpiryUnverifiable(context.Context, time.Time, operationalExpiryKeyFilter) (int, error)

	// operationalExpiryCandidates reads one page of active operational claims
	// written before cutoff and admitted by the supplied key filter, oldest
	// first, strictly after the given position and at most limit rows. A
	// corrupt or out-of-order row reports errClaimStoreCorrupt.
	operationalExpiryCandidates(context.Context, time.Time, operationalExpiryPosition, operationalExpiryKeyFilter, int) ([]operationalExpiryRow, error)

	// runReplayObjectAllocation starts one exclusive writer transaction, runs
	// allocate while the transaction holds the writer lock, then always rolls
	// the transaction back with an independent bounded cleanup budget before
	// returning. It never commits. Cancellation observed before begin or after
	// rollback returns errClaimStoreUnavailable. A failed or unconfirmed begin,
	// rollback or release returns errClaimStoreUnavailable; an allocate error
	// is returned only after rollback and release are confirmed. hooks, when
	// non-nil, carries the finite test seams of this operation.
	runReplayObjectAllocation(context.Context, *replayAllocatorTestHooks, func() error) error
}

type establishClaimCommand struct {
	record durableClaimRecord
}

type establishClaimStoreResult struct {
	record  durableClaimRecord
	created bool
}

type loadClaimQuery struct {
	claim ClaimID
}

type compareAndSwapClaimCommand struct {
	claim            ClaimID
	expectedRevision claimRevision
	next             durableClaimRecord
}

type compareAndSwapClaimStoreResult struct {
	record  durableClaimRecord
	applied bool
	found   bool
}

// claimWriter is the store's view of one exclusive operational writer turn.
// Its methods read and write only through the transaction that holds the
// writer lock; they cannot begin, commit, roll back or release it.
type claimWriter interface {
	// readClaim reads the current claim under the writer lock from the turn's
	// own transaction. It returns errClaimStoreNotFound when absent.
	readClaim(context.Context, ClaimID) (durableClaimRecord, error)

	// operationalAdmission reads the enabled admission token under the writer
	// lock from the turn's own transaction. A read failure reports ok=false.
	operationalAdmission(context.Context) (OperationalAdmissionToken, bool)

	// requireNewOperationalSlot verifies under the writer lock that no claim
	// occupies the caller/key identity and that fewer than four operational
	// claims exist. An occupied identity reports errOperationalOccupied; a full
	// store reports errOperationalCapacity.
	requireNewOperationalSlot(context.Context, ClaimID) error

	// requireOperationalKeys registers or compares the supplied binding and
	// envelope keys under the writer lock. activeOnly additionally requires
	// both keys to be active.
	requireOperationalKeys(context.Context, PrivateReplayKeys, bool) error

	// insertOperationalClaim inserts one new operational claim under the
	// writer lock, records its assigned row identity, reads it back and
	// requires exact equality. Any failure returns an error and the turn must
	// refuse.
	insertOperationalClaim(context.Context, durableClaimRecord) (durableClaimRecord, error)

	// updateOperationalRow applies next to the operational row only when the
	// stored row still matches before at the expected revision and retention
	// state, then reads it back and requires exact equality with next. A stale
	// revision or readback mismatch returns errClaimStoreUnavailable.
	updateOperationalRow(context.Context, durableClaimRecord, durableClaimRecord) (durableClaimRecord, error)

	// expireOperationalRow applies next to the operational row only when the
	// stored row still matches before at the expected revision and retention
	// state, reads it back requiring exact equality with next, and verifies
	// that the row's custody object was queued for disposal in the same
	// transaction. A stale revision, mismatch or missing disposal entry
	// returns errClaimStoreUnavailable.
	expireOperationalRow(context.Context, durableClaimRecord, durableClaimRecord) (durableClaimRecord, error)
}

// operationalAdmissionWriter is the admission-row writer view of an admission
// write transaction. Its methods write only through the transaction that holds
// the writer lock and cannot control the transaction.
type operationalAdmissionWriter interface {
	// insertOperationalAdmission inserts the single enabled generation-1
	// admission row with the supplied installation, epoch, digest and trust
	// floor at now. It fails if a row already exists or the store rejects the
	// write.
	insertOperationalAdmission(context.Context, [32]byte, uint64, [32]byte, OperationalTrustFloor, int64) error

	// advanceOperationalAdmission replaces the admission content and trust
	// floor of the row at expectedGeneration with the next generation, enabled,
	// at now. It fails unless exactly one row matched.
	advanceOperationalAdmission(context.Context, uint64, [32]byte, OperationalTrustFloor, int64, uint64) error

	// withdrawOperationalAdmission marks the enabled row withdrawn at now. It
	// fails unless exactly one enabled row matched.
	withdrawOperationalAdmission(context.Context, int64) error
}

// operationalAdmissionTurn is the caller-supplied decision and test seam of one
// writeOperationalAdmission transaction.
type operationalAdmissionTurn struct {
	qualify       func() error
	step          func(operationalAdmissionWriter, operationalAdmissionRow, int64) (operationalAdmissionRow, bool, error)
	commitAttempt func(context.Context, func() error) error
}

// operationalTurnSpec is the caller-supplied decision and proof seams of one
// runOperationalTurn writer turn. fault and prestageProof are zero in ordinary
// operation.
type operationalTurnSpec struct {
	op            OperationalOperation
	step          func(claimWriter) operationalTurnResult
	qualify       func() error
	fault         operationalCommitFault
	prestageProof OperationalPrestageProofHooks
}

type claimStoreErrorKind uint8

const (
	claimStoreErrorNotFound claimStoreErrorKind = iota + 1
	claimStoreErrorStaleRevision
	claimStoreErrorBusy
	claimStoreErrorUnavailable
	claimStoreErrorUnsupported
	claimStoreErrorCorrupt
	claimStoreErrorCommitUnknown
	claimStoreErrorInternal
	claimStoreErrorMigrationRecoveredOld
)

var (
	errClaimStoreNotFound              = claimStoreError{kind: claimStoreErrorNotFound}
	errClaimStoreStaleRevision         = claimStoreError{kind: claimStoreErrorStaleRevision}
	errClaimStoreBusy                  = claimStoreError{kind: claimStoreErrorBusy}
	errClaimStoreUnavailable           = claimStoreError{kind: claimStoreErrorUnavailable}
	errClaimStoreUnsupported           = claimStoreError{kind: claimStoreErrorUnsupported}
	errClaimStoreCorrupt               = claimStoreError{kind: claimStoreErrorCorrupt}
	errClaimStoreCommitUnknown         = claimStoreError{kind: claimStoreErrorCommitUnknown}
	errClaimStoreInternal              = claimStoreError{kind: claimStoreErrorInternal}
	errClaimStoreMigrationRecoveredOld = claimStoreError{kind: claimStoreErrorMigrationRecoveredOld}
)

type claimStoreError struct {
	kind claimStoreErrorKind
}

func (e claimStoreError) Error() string {
	switch e.kind {
	case claimStoreErrorNotFound:
		return "reliable submit store: claim not found"
	case claimStoreErrorStaleRevision:
		return "reliable submit store: stale revision"
	case claimStoreErrorBusy:
		return "reliable submit store: busy"
	case claimStoreErrorUnavailable:
		return "reliable submit store: temporarily unavailable"
	case claimStoreErrorUnsupported:
		return "reliable submit store: unsupported format"
	case claimStoreErrorCorrupt:
		return "reliable submit store: corrupt or invariant-invalid state"
	case claimStoreErrorCommitUnknown:
		return "reliable submit store: commit outcome unknown"
	case claimStoreErrorMigrationRecoveredOld:
		return "reliable submit store: migration recovered old state"
	default:
		return "reliable submit store: internal persistence failure"
	}
}

func (e claimStoreError) Is(target error) bool {
	var other claimStoreError
	if !errors.As(target, &other) {
		return false
	}
	return e.kind == other.kind
}

func isClaimStoreError(err error, kind claimStoreErrorKind) bool {
	var storeErr claimStoreError
	return errors.As(err, &storeErr) && storeErr.kind == kind
}

// progressWriteReply retains the outcome of one progress write independently of
// whether the caller can still authenticate or use its record.
type progressWriteReply struct {
	record      durableClaimRecord
	applied     bool
	occupied    bool
	unknown     bool
	recoverable bool
}
