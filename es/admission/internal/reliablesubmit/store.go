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
// A store implementation is a pointer; permits are bound to the store value
// itself and compared as the interface's pointer value, never by a name or a
// path. The port exposes no backend connection, transaction handle, SQL text
// or backend error classification. Custody still checks the local database
// file itself and has the store keep it open (OperationalCustody.qualify and
// openOperationalDatabaseAnchor), so a store that is not one local file needs
// more than this port.
type claimStore interface {
	// establishClaim atomically establishes a claim when no claim with the
	// same caller and submit-key identity exists, or loads the existing claim.
	// The insert-or-load decision and its uniqueness check commit in one
	// transaction. A known-successful commit reports created=true only for
	// the writer that inserted the new row. If the commit outcome is unknown,
	// the operation reports errClaimStoreCommitUnknown when the uncertain
	// transaction was discarded, or errClaimStoreUnavailable when it could
	// not be discarded; in either case the caller must reload the claim
	// rather than assume the insert did or did not commit. A failed
	// pre-commit cleanup reports errClaimStoreCommitUnknown after a confirmed
	// discard and errClaimStoreUnavailable otherwise.
	establishClaim(ctx context.Context, cmd establishClaimCommand) (establishClaimStoreResult, error)

	// loadClaim returns the claim for query.claim from one consistent read
	// observation. A missing claim reports errClaimStoreNotFound. A failed
	// store read returns its store error classification, and an invalid claim
	// identity reports errClaimStoreInternal. Cancellation, failed read
	// cleanup or an unconfirmed read commit reports errClaimStoreUnavailable
	// with no record.
	loadClaim(ctx context.Context, query loadClaimQuery) (durableClaimRecord, error)

	// compareAndSwapClaim applies cmd.next exactly when the stored claim still
	// has cmd.expectedRevision. The read of the current revision, the decision
	// and the write commit in one transaction that excludes other writers. A
	// stale revision returns the current record with applied=false and
	// found=true; a missing claim returns found=false. If the commit outcome
	// is unknown, the operation reports errClaimStoreCommitUnknown when the
	// uncertain transaction was discarded, or errClaimStoreUnavailable when
	// it could not be discarded; the caller must reload and compare the
	// complete expected record in either case. A failed pre-commit cleanup
	// always reports errClaimStoreUnavailable, even after a confirmed discard.
	compareAndSwapClaim(ctx context.Context, cmd compareAndSwapClaimCommand) (compareAndSwapClaimStoreResult, error)

	// loadClaimFresh reads query.claim through an independent read observation
	// that verifies the store is in its current state without migrating it or
	// reusing any transaction whose outcome may be unknown. Opening or schema
	// verification failure reports errClaimStoreUnavailable. A missing claim
	// reports errClaimStoreNotFound. A failure to begin or perform the read
	// reports that read failure's store classification (which can be busy,
	// corrupt, internal or unavailable), and a failed or unconfirmed read
	// commit reports errClaimStoreCommitUnknown.
	loadClaimFresh(ctx context.Context, query loadClaimQuery) (durableClaimRecord, error)

	// close releases the store's backend resources.
	close() error

	// checkFixtureBudget reports errClaimStoreUnavailable when the durable
	// files owned by this fixture exceed the bounded fixture storage budget or
	// fail its ownership, mode, link-count or regular-file requirements.
	checkFixtureBudget() error

	// injectClaimCommitFaultForTesting installs the finite test-only claim
	// commit fault. It fails with errClaimStoreUnsupported when a fault is
	// already installed.
	injectClaimCommitFaultForTesting(fault PrivateReplayClaimCommitFault) error

	// checkOriginalReplayKeys verifies in one read observation that the key
	// registry holds both keys in keys with their purposes and fingerprints
	// and that neither is revoked. A missing key is never registered. When
	// activeOnly is true both keys must also be active; when false a retired
	// key remains usable. Success commits nothing. A refused key state
	// (missing, mismatched, activeOnly-retired, revoked) reports
	// errClaimStoreUnavailable; a failed registry read reports its own store
	// error classification (which can be busy, corrupt, internal or
	// unavailable); a canceled read or unconfirmed cleanup reports
	// errClaimStoreUnavailable; and an invalid key pair reports
	// errClaimStoreUnsupported.
	checkOriginalReplayKeys(ctx context.Context, keys PrivateReplayKeys, activeOnly bool) error

	// reserveReplaySealUse atomically ensures the binding and envelope keys in
	// keys are registered and active, enforces the per-key and aggregate
	// seal-use reservation bounds and commits one increment of the envelope
	// key's grant count. In that same transaction a missing key is inserted
	// active; an existing key must match its purpose and fingerprint and must
	// be active (a mismatched, retired or revoked key fails before
	// any grant commits). Only a known successful commit returns a one-use
	// permit bound to this store value. Each failure returns no permit; a
	// failed pre-commit cleanup reports errClaimStoreCommitUnknown after a
	// confirmed discard and errClaimStoreUnavailable otherwise, and a commit
	// error reports the commit error (errClaimStoreCommitUnknown for an
	// unknown outcome) after a confirmed discard or errClaimStoreUnavailable
	// when the uncertain transaction could not be discarded. The
	// isolatedLifetimeProfile flag selects the isolated fixture grant profile
	// and bypasses the fixture aggregate cap.
	reserveReplaySealUse(ctx context.Context, keys PrivateReplayKeys, frozenDigest [32]byte, isolatedLifetimeProfile bool) (*privateSealPermit, error)

	// reserveReplaySealUseWithScope performs the reservation of
	// reserveReplaySealUse in one writer transaction. When operational is nil
	// it registers missing keys active exactly as reserveReplaySealUse does.
	// When operational is non-nil, isolatedLifetimeProfile must be false, the
	// frozen original must be an operational original whose digest equals
	// frozenDigest, and a free operational claim slot and active registered
	// keys are required before the grant commits; in this operational case a
	// missing key is refused with errClaimStoreUnavailable and never
	// registered. The same permit, rollback, discard and commit-unknown
	// guarantees hold.
	reserveReplaySealUseWithScope(ctx context.Context, keys PrivateReplayKeys, frozenDigest [32]byte, isolatedLifetimeProfile bool, operational *PrivateReplayFrozen) (*privateSealPermit, error)

	// consumeReplaySealPermit burns the process-local permit before checking
	// the active original keys, so a foreign-store permit, a mismatched permit
	// or a failed key check never restores it. A permit issued by a different
	// store value is refused and remains burned. A refused key state or failed
	// check reports errClaimStoreUnavailable and never authorizes publication.
	consumeReplaySealPermit(ctx context.Context, keys PrivateReplayKeys, frozenDigest [32]byte, permit *privateSealPermit) error

	// transitionReplayKeyState atomically changes the state of the registered
	// key keyID to target, which is retired or revoked. An active key may
	// become retired or revoked, a retired key may become revoked, and a
	// revoked key stays revoked; a repeated change to the same state is
	// refused. An invalid key identifier or target reports
	// errClaimStoreUnsupported. A missing key or a write matched by
	// anything other than one row reports errClaimStoreUnavailable, while a
	// failed read or write returns its store error classification. When a
	// commit outcome is unknown or the commit returns an error, a confirmed
	// discard returns that commit error (errClaimStoreCommitUnknown for an
	// unknown outcome) and an unconfirmed discard reports
	// errClaimStoreUnavailable; a failed pre-commit rollback reports
	// errClaimStoreCommitUnknown after a confirmed discard and
	// errClaimStoreUnavailable otherwise. The caller must reload and inspect
	// the key state in every such uncertain case.
	transitionReplayKeyState(ctx context.Context, keyID string, target int) error

	// establishProgressRow commits a new progress claim only when no claim with
	// the same identity exists and fewer than four synthetic or progress
	// (codec-3/4) claims are stored. An existing progress claim returns
	// occupied=true with its record and writes nothing. The read decision,
	// capacity check, insert and readback commit in one writer transaction. An
	// unknown commit outcome returns a reply with unknown=true, applied=false
	// and recoverable reporting whether the uncertain transaction was
	// successfully discarded, together with errClaimStoreCommitUnknown.
	establishProgressRow(ctx context.Context, record durableClaimRecord) (progressWriteReply, error)

	// compareAndSwapProgress verifies that the replay keys already exist in
	// the registry with matching purpose and fingerprint and applies next
	// exactly when the stored progress claim still equals before at
	// before.revision. It never registers a missing key: a missing, mismatched
	// or revoked key reports errClaimStoreUnavailable and writes nothing; a
	// retired key is accepted. Caller-side shape, binding, predecessor
	// revision or key-fingerprint checks that fail before the transaction
	// report errClaimStoreUnsupported. The key check, read, revision decision,
	// update and readback commit in one writer transaction. A changed revision
	// returns occupied=true with the current record and writes nothing. A
	// missing claim, a failed claim read or a claim of another progress
	// original reports errClaimStoreUnavailable and writes nothing. A stored
	// record of the same original not equal to before, a non-unit update
	// result or a readback mismatch reports errClaimStoreCorrupt; a failed key
	// read or write returns its store error classification. An unknown commit outcome
	// has the same reply and error guarantees as establishProgressRow.
	compareAndSwapProgress(ctx context.Context, before, next durableClaimRecord, keys PrivateReplayKeys) (progressWriteReply, error)

	// beforeProgressCompareAndSwap runs the test-only observer registered for
	// the instant before a progress compare-and-swap. Production callers leave
	// it unset and observe no effect.
	beforeProgressCompareAndSwap()

	// operationalAdmissionHint reads the enabled admission token on an
	// independent read path outside a writer turn. A readable domain without
	// an enabled row (missing or withdrawn) reports the zero token with
	// ok=true. An unreadable or interrupted observation reports ok=false and
	// never a stale token. The result is a hint only; the writer turn remains
	// the authority.
	operationalAdmissionHint(ctx context.Context) (OperationalAdmissionToken, bool)

	// writeOperationalAdmission runs turn in one exclusive writer transaction.
	// turn.qualify is required and is called under the writer lock, before
	// verifying that the store is in its current qualified state. The operation
	// then reads the admission row under the lock and passes that row and a
	// non-decreasing timestamp to turn.step. A step that reports wrote=false
	// writes nothing and its result is returned. A step that reports wrote=true
	// must produce the returned row: the operation reads the row back and
	// requires equality before committing. Any step error rolls back without
	// changing the row. The rollback runs under an independent bounded cleanup
	// budget; a failed or unconfirmed rollback discards the uncertain
	// transaction and reports errClaimStoreUnavailable. If the commit returns
	// an error, the operation attempts to discard the uncertain transaction and
	// reports errClaimStoreCommitUnknown; the caller must call again, which is
	// safe when the step is idempotent by content. turn.commitAttempt is a
	// test-only replacement for the commit call and is nil in production.
	writeOperationalAdmission(ctx context.Context, turn operationalAdmissionTurn) (operationalAdmissionRow, error)

	// runOperationalTurn runs one operational writer turn. It calls
	// turn.qualify before taking the writer lock and again under the exclusive
	// writer lock; a failed qualification before the lock returns
	// OperationalRefused without touching the store, and a failed qualification
	// under the lock rolls back any begun transaction and returns
	// OperationalRefused without running turn.step. Under the lock it verifies
	// that the store is current, then calls turn.step with a claimWriter view
	// of the transaction. A non-Applied result is rolled back under an
	// independent bounded cleanup budget before returning; when the rollback,
	// the release or the post-rollback context check fails it returns the
	// step's result kind with reason OperationalClosed, or OperationalCanceled
	// when the context has ended, and otherwise returns the step's result
	// unchanged. For an Applied result, if the context has ended before the
	// commit or the configured rollback fault matches turn.op, it rolls the
	// transaction back and returns OperationalDefinitelyNotApplied after a
	// confirmed rollback, or OperationalUnknown when the rollback is not
	// confirmed. Otherwise it attempts the commit once. If the commit returns
	// an error, or a configured commit fault matches turn.op even when the
	// commit returned nil, the outcome is treated as unknown: it discards the
	// uncertain transaction and confirms its own commit only when the discard
	// is confirmed, the context is live and the qualification still passes, by
	// reloading the claim and requiring exact equality with the step's record;
	// it then returns OperationalOwnCommitConfirmed, otherwise
	// OperationalUnknown, and never OperationalMarkerDirect. After a known
	// successful commit, a failed release, an ended context or a failed
	// qualification gives OperationalAppliedReleaseFailed. A marker turn
	// (turn.op == OperationalMark) returns OperationalMarkerDirect only after
	// commit, release and those checks all succeed; other successful turns
	// return the step's Applied result. The fault and prestageProof fields are
	// finite proof/test seams and are zero in ordinary operation.
	runOperationalTurn(ctx context.Context, turn operationalTurnSpec) operationalTurnResult

	// operationalExpiryKeysUsable reports whether the key registry holds both
	// keys in keys with their purposes and fingerprints and neither revoked, as
	// retained-evidence verification requires. If the retained-key check
	// succeeds it reports true. If that check fails and the context is not
	// canceled it re-reads the registry in one statement: keys the registry
	// refuses (missing, mismatched or revoked) report false with nil; keys the
	// registry still holds as active or retired report false with
	// errClaimStoreUnavailable; a failed statement returns its store error
	// classification; and an unexpected result reports errClaimStoreCorrupt.
	// A canceled context reports false with errClaimStoreUnavailable.
	operationalExpiryKeysUsable(ctx context.Context, keys PrivateReplayKeys) (bool, error)

	// operationalExpiryUnverifiable counts active operational claims written
	// before cutoff that do not match filter. It reads one consistent
	// observation; a negative count reports errClaimStoreCorrupt and a failed
	// read returns its store error classification.
	operationalExpiryUnverifiable(ctx context.Context, cutoff time.Time, filter operationalExpiryKeyFilter) (int, error)

	// operationalExpiryCandidates reads one page of active operational claims
	// written before cutoff and admitted by filter, oldest first, strictly
	// after after and at most limit rows. A failed read returns its store error
	// classification; a corrupt or out-of-order row or more than limit rows
	// reports errClaimStoreCorrupt.
	operationalExpiryCandidates(ctx context.Context, cutoff time.Time, after operationalExpiryPosition, filter operationalExpiryKeyFilter, limit int) ([]operationalExpiryRow, error)

	// runReplayObjectAllocation starts one exclusive writer transaction, runs
	// allocate while the transaction holds the writer lock, then always rolls
	// the transaction back with an independent bounded cleanup budget before
	// returning. It never commits. Cancellation observed before begin or after
	// rollback returns errClaimStoreUnavailable. A failed or unconfirmed begin,
	// rollback or release returns errClaimStoreUnavailable; an allocate error
	// is returned only after rollback and release are confirmed. An
	// implementation may keep its own finite test seams private.
	runReplayObjectAllocation(ctx context.Context, allocate func() error) error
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
	// readClaim reads the current claim for claim under the writer lock from
	// the turn's own transaction. A missing claim reports
	// errClaimStoreNotFound; other read failures return their store error
	// classification.
	readClaim(ctx context.Context, claim ClaimID) (durableClaimRecord, error)

	// operationalAdmission reads the enabled admission token under the writer
	// lock from the turn's own transaction. A readable domain without an
	// enabled row (missing or withdrawn) returns the zero token with ok=true;
	// a read failure returns the zero token with ok=false.
	operationalAdmission(ctx context.Context) (OperationalAdmissionToken, bool)

	// requireNewOperationalSlot verifies under the writer lock that no claim
	// occupies claim's caller/key identity and that fewer than four
	// operational claims exist. An occupied identity reports
	// errOperationalOccupied; a full store reports errOperationalCapacity; a
	// read error returns its store error classification.
	requireNewOperationalSlot(ctx context.Context, claim ClaimID) error

	// requireOperationalKeys verifies under the writer lock that both keys in
	// keys are already registered with their purposes and fingerprints and
	// neither revoked. It never registers a missing key: missing, mismatched
	// or revoked keys report errClaimStoreUnavailable, as does a retired key
	// when activeOnly is true; a retired key is accepted when activeOnly is
	// false; an invalid key pair reports errClaimStoreUnavailable; other
	// registry failures return the registry's store error classification.
	requireOperationalKeys(ctx context.Context, keys PrivateReplayKeys, activeOnly bool) error

	// insertOperationalClaim inserts one new operational claim under the
	// writer lock, records its assigned row identity, reads it back and
	// requires exact equality. Any failure returns errClaimStoreUnavailable
	// and the turn must refuse.
	insertOperationalClaim(ctx context.Context, record durableClaimRecord) (durableClaimRecord, error)

	// updateOperationalRow applies next to the operational row only when the
	// stored row still matches before at before.revision and an active
	// retention state, then reads it back and requires exact equality with
	// next. A write error returns its store error classification; a stale
	// revision, a non-unit affected count or a readback error or mismatch
	// returns errClaimStoreUnavailable.
	updateOperationalRow(ctx context.Context, before, next durableClaimRecord) (durableClaimRecord, error)

	// expireOperationalRow applies next to the operational row only when the
	// stored row still matches before at before.revision and an active
	// retention state, reads it back requiring exact equality with next, and
	// verifies that the row's custody object was queued for disposal in the
	// same transaction. A write error returns its store error classification;
	// a stale revision, non-unit affected count, readback error or mismatch,
	// or missing or mismatched disposal entry returns errClaimStoreUnavailable.
	expireOperationalRow(ctx context.Context, before, next durableClaimRecord) (durableClaimRecord, error)
}

// operationalAdmissionWriter is the admission-row writer view of an admission
// write transaction. Its methods write only through the transaction that holds
// the writer lock and cannot control the transaction.
type operationalAdmissionWriter interface {
	// insertOperationalAdmission inserts the single enabled generation-1
	// admission row with installation, epoch, digest and trust floor at now. It returns the store's write error classification if a row already
	// exists or the store rejects the write.
	insertOperationalAdmission(ctx context.Context, installation [32]byte, epoch uint64, digest [32]byte, floor OperationalTrustFloor, now int64) error

	// advanceOperationalAdmission replaces the admission content and trust
	// floor with generation and digest, enabled, at now, but only while the
	// stored row still has expectedGeneration. It fails with
	// errClaimStoreUnavailable unless exactly one row matched, and returns the
	// store's write error classification for a rejected write.
	advanceOperationalAdmission(ctx context.Context, generation uint64, digest [32]byte, floor OperationalTrustFloor, now int64, expectedGeneration uint64) error

	// withdrawOperationalAdmission marks the enabled row withdrawn at now. It
	// fails with errClaimStoreUnavailable unless exactly one enabled row
	// matched, and returns the store's write error classification for a
	// rejected write.
	withdrawOperationalAdmission(ctx context.Context, now int64) error
}

// operationalAdmissionTurn is the caller-supplied decision and test seam of one
// writeOperationalAdmission transaction. qualify is required and is called
// under the writer lock. commitAttempt is nil in production.
type operationalAdmissionTurn struct {
	qualify       func() error
	step          func(operationalAdmissionWriter, operationalAdmissionRow, int64) (operationalAdmissionRow, bool, error)
	commitAttempt func(context.Context, func() error) error
}

// operationalTurnSpec is the caller-supplied decision and proof seams of one
// runOperationalTurn writer turn. qualify and step are required. fault and
// prestageProof are finite proof/test seams and are zero in ordinary operation.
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
// whether the caller can still authenticate or use its record. record is the
// written or current record; applied is true only for a confirmed new write;
// occupied is true when an existing or stale revision was returned without a
// write; unknown is true when the commit outcome was unknown; recoverable
// reports whether the uncertain transaction was successfully discarded.
type progressWriteReply struct {
	record      durableClaimRecord
	applied     bool
	occupied    bool
	unknown     bool
	recoverable bool
}
