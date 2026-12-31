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
// recorded says that a run record named the caller, so the caller is the
// run's submitter and the job's submitter is not compared again. foreign says
// that a run record names another submitter or that the request has no
// caller, so the route takes the same steps as for a run without a record and
// refuses at the end. fetched says that accessRunRecord asked Nomad for the
// job to decide whether a run with a not-confirmed handoff is shown; job and
// jobErr hold that answer for the route to use instead of asking again.
type runRecordAccess struct {
	recorded bool
	foreign  bool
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
// confirmed is confirmed here. A record of another caller, or a request
// without a caller, is marked foreign here, without asking Nomad or storing
// anything whatever its handoff says; the route then takes the same steps as
// for a run without a record and refuses at the end. An unreadable record is
// a runtime-unavailable answer.
func (s *Service) accessRunRecord(ctx context.Context, locator executionLocator) (runRecordAccess, *Error) {
	runs := s.runs
	if runs == nil {
		return runRecordAccess{}, nil
	}
	recordCtx := context.WithoutCancel(ctx)
	record, err := runs.Run(recordCtx, locator.RunID)
	if errors.Is(err, controlstate.ErrNoRunRecord) {
		return runRecordAccess{}, nil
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
		return runRecordAccess{foreign: true}, nil
	}
	switch record.Handoff {
	case controlstate.HandoffConfirmed:
		return runRecordAccess{recorded: true}, nil
	case controlstate.HandoffNeverTaken:
		return runRecordAccess{}, executionNotFoundError()
	}
	access := runRecordAccess{recorded: true}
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
	if err := runs.SetHandoff(recordCtx, locator.RunID, controlstate.HandoffConfirmed); err != nil {
		log.Printf("es run record: confirm run_id=%s: %v", locator.RunID, err)
	}
	return access, nil
}

// submitterError is the one check all four lifecycle routes make after the
// job lookup, when the run record did not name the caller. It is nil when the
// record named the caller, execution_not_found for a record of another
// submitter or a request without a caller, and otherwise the comparison with
// the job's submitter as for a run without a record.
func (access runRecordAccess) submitterError(ctx context.Context, job nomadJobSummary) *Error {
	switch {
	case access.recorded:
		return nil
	case access.foreign:
		return executionNotFoundError()
	default:
		return runSubmitterError(ctx, job)
	}
}
