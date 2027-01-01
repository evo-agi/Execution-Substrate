package controlstate

import (
	"context"
	"errors"
	"time"
)

// The run records (.docs/execution_lifecycle/run_record.md) live in the
// installation database, one row for each run that ES admitted on a :submit. A
// row says who submitted the run, where it went, and whether the runtime took it.

// RunHandoff says what ES knows about whether the runtime took a run.
type RunHandoff string

const (
	// HandoffNotConfirmed is how every record begins. It stays until ES has
	// stored one of the other two.
	HandoffNotConfirmed RunHandoff = "not_confirmed"
	// HandoffConfirmed: the runtime itself showed the run.
	HandoffConfirmed RunHandoff = "confirmed"
	// HandoffNeverTaken: ES has proof that the runtime never took the run.
	HandoffNeverTaken RunHandoff = "never_taken"
)

// RunOpening is what ES stores about a run before it creates or sends anything
// for it.
type RunOpening struct {
	// RunID is the run's public ID.
	RunID string
	// Submitter is the canonical SPIFFE ID of the caller that submitted the run.
	Submitter string
	// Runtime is the name of the runtime that ES chose, and Reference the name
	// under which that runtime will hold the run.
	Runtime, Reference string
}

// RunDecision names the entry of the record of admission decisions that
// admitted a run.
type RunDecision struct {
	Epoch, Sequence int64
	Hash            [32]byte
}

// RunRecord is the record of one run.
type RunRecord struct {
	RunOpening
	Decision RunDecision
	// OpenedAt is the time in the entry that Decision names.
	OpenedAt time.Time
	Handoff  RunHandoff
	// HandoffAt is when ES stored the handoff. It is the zero time while the
	// handoff is not confirmed.
	HandoffAt time.Time
}

var (
	// ErrNoRunRecord: the database has no record of that run.
	ErrNoRunRecord = errors.New("there is no record of this run")
	// ErrRunRecorded: the database has a record of that run already.
	ErrRunRecorded = errors.New("this run has a record already")
	// ErrHandoffKnown: the record says already that the handoff went the other way.
	ErrHandoffKnown = errors.New("the record of this run already says how its handoff went")
)

// RunRecords is the port to the run records.
type RunRecords interface {
	// AdmitRun stores the admit of a run as AppendDecision does, and the opening
	// of the run's record in the same transaction: both are stored or neither
	// is. Everything that AppendDecision says about its errors and about the room
	// it returns holds here too. ErrRunRecorded says that the run has a record.
	AdmitRun(ctx context.Context, admit Decision, opening RunOpening) (StoredDecision, DecisionRoom, error)
	// SetHandoff stores how the handoff of a run went, HandoffConfirmed or
	// HandoffNeverTaken. The first of the two that is stored stays: the same one
	// again changes nothing and is no error, and the other one is refused with
	// ErrHandoffKnown. A handoff that the disk or the database did not store
	// counts for CheckDecisionRecord and for the entries of the record of
	// admission decisions like an entry that was not stored, and after
	// ErrCommitUnknown none of them is stored until the database is opened again.
	SetHandoff(ctx context.Context, runID string, handoff RunHandoff) error
	// Run returns the record of a run as the last write that is known to be
	// stored left it, or ErrNoRunRecord.
	// It waits for no disk and for no write, its own run's included.
	Run(ctx context.Context, runID string) (RunRecord, error)
}
