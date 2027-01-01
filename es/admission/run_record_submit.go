package admission

import (
	"context"

	"execution-substrate/es/controlstate"
)

// runRecordRuntimeNomad is the runtime that a :submit hands a run to.
const runRecordRuntimeNomad = "nomad"

// writeAdmit stores the admit of a run and, when the Service has run records,
// the opening of the run's record in the same transaction.
func (d *decision) writeAdmit(ctx context.Context, entry controlstate.Decision, run executionLocator) bool {
	if d.runs == nil || entry.Operation != OperationSubmit {
		return d.write(ctx, entry)
	}
	opening := controlstate.RunOpening{
		RunID:     run.RunID,
		Submitter: entry.Caller,
		Runtime:   runRecordRuntimeNomad,
		Reference: run.JobID(),
	}
	stored, room, err := d.runs.AdmitRun(context.WithoutCancel(ctx), entry, opening)
	if err != nil {
		logDecisionWriteFailure(entry, err)
		return false
	}
	logDecisionEntry(entry, stored, room)
	return true
}

// hasRunRecords says whether this decision stores a run record.
func (d *decision) hasRunRecords() bool {
	return d != nil && d.runs != nil
}

// setRunHandoff has the handoff of the run stored and does not wait for it. A
// handoff that cannot be stored changes neither the answer to the submit nor the
// run, and counts for the next decisions as controlstate.RunRecords.SetHandoff says.
func (d *decision) setRunHandoff(handoff controlstate.RunHandoff) {
	if d == nil || d.runs == nil || d.known.Run == nil {
		return
	}
	d.handoffs.store(d.runs, d.known.Run.ID, handoff)
}
