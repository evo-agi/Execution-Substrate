package admission

import (
	"context"
	"errors"
	"log"
	"net/http"

	"execution-substrate/es/controlstate"
)

const runRecordUnavailableMessage = "ES could not read its own record of the run: try again, and tell the operator if this repeats"

// runRecordAccess is what one lifecycle request learned from the run record.
// run is the run that the route goes on with: the one that the caller asked
// about, or a run that does not exist when that one is another caller's.
// recorded says that the record named the caller, so the caller is the run's
// submitter and the job's submitter is not compared again. fetched says that
// accessRunRecord asked Nomad for the job to decide whether a run with a
// not-confirmed handoff is shown; job and jobErr hold that answer for the route
// to use instead of asking again.
type runRecordAccess struct {
	run      executionLocator
	recorded bool
	fetched  bool
	job      nomadJobSummary
	jobErr   *Error
}

// accessRunRecord decides whether the caller in ctx may ask about the run,
// using the run record when it has one. Every lifecycle route calls it before
// it asks Nomad for anything or reads any output. Without a record, the caller
// is left to the job's submitter as before. With a record that names the
// caller, the record decides and asks nothing of Nomad; a run never taken is
// execution_not_found, and a run shown by Nomad while its handoff is not
// confirmed is confirmed here. For the run of another caller, or a request
// without a caller, the route goes on with a run ID drawn for this request,
// which names no run: nothing that Nomad or a disk tells about the run that the
// caller asked about can then reach the answer. An unreadable record is a
// runtime-unavailable answer.
func (s *Service) accessRunRecord(ctx context.Context, locator executionLocator) (runRecordAccess, *Error) {
	runs := s.runs
	if runs == nil {
		return runRecordAccess{run: locator}, nil
	}
	recordCtx := context.WithoutCancel(ctx)
	record, err := runs.Run(recordCtx, locator.RunID)
	if errors.Is(err, controlstate.ErrNoRunRecord) {
		return runRecordAccess{run: locator}, nil
	}
	if err != nil {
		log.Printf("es run record: read run_id=%s: %v", locator.RunID, err)
		return runRecordAccess{}, &Error{
			Status:  http.StatusServiceUnavailable,
			Code:    codeExecutionRuntimeUnavailable,
			Message: runRecordUnavailableMessage,
		}
	}
	submitter := runSubmitterFrom(recordCtx)
	if submitter.principal == "" || submitter.principal != record.Submitter {
		nobodys, err := newExecutionLocator()
		if err != nil {
			return runRecordAccess{}, executionNotFoundError()
		}
		return runRecordAccess{run: nobodys}, nil
	}
	switch record.Handoff {
	case controlstate.HandoffConfirmed:
		return runRecordAccess{run: locator, recorded: true}, nil
	case controlstate.HandoffNeverTaken:
		return runRecordAccess{}, executionNotFoundError()
	}
	access := runRecordAccess{run: locator, recorded: true}
	if s.nomadClient == nil || !s.cfg.SubmitConfigured() {
		return access, nil
	}
	job, jobErr := s.nomadClient.fetchJob(recordCtx, locator.JobID())
	access.fetched = true
	if jobErr != nil {
		access.jobErr = jobErr
		return access, nil
	}
	access.job = job
	s.handoffs.store(runs, locator.RunID, controlstate.HandoffConfirmed)
	return access, nil
}

// submitterError is the one check all four lifecycle routes make after the
// job lookup. It is nil when the run record named the caller, and otherwise the
// comparison with the job's submitter.
func (access runRecordAccess) submitterError(ctx context.Context, job nomadJobSummary) *Error {
	if access.recorded {
		return nil
	}
	return runSubmitterError(ctx, job)
}
