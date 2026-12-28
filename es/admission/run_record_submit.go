package admission

import (
	"context"
	"log"

	"execution-substrate/es/controlstate"
)

// runRecordRuntimeNomad is the runtime that a :submit hands a run to.
const runRecordRuntimeNomad = "nomad"

// writeAdmit stores the admit of a run and, when the Service has run records,
// the opening of the run's record in the same transaction.
func (d *decision) writeAdmit(ctx context.Context, entry controlstate.Decision, run executionLocator) bool {
	if d.runs == nil || entry.Operation != OperationSubmit || run.RunID == "" {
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

// setRunHandoff stores how the handoff of the run went. A handoff that cannot
// be stored changes neither the answer nor the run: ES logs it and goes on.
func (d *decision) setRunHandoff(ctx context.Context, handoff controlstate.RunHandoff) {
	if d == nil || d.runs == nil || d.known.Run == nil {
		return
	}
	runID := d.known.Run.ID
	if err := d.runs.SetHandoff(context.WithoutCancel(ctx), runID, handoff); err != nil {
		log.Printf("es run record: ES could not store how the handoff of run %s went: %v", runID, err)
	}
}
