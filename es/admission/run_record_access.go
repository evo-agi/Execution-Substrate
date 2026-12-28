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
// run's submitter and the job's submitter is not compared again. fetched says
// that accessRunRecord asked Nomad for the job to decide whether a run with a
// not-confirmed handoff is shown; job and jobErr hold that answer for the
// route to use instead of asking again.
type runRecordAccess struct {
	recorded bool
	fetched  bool
	job      nomadJobSummary
	jobErr   *Error
}

// accessRunRecord decides whether the caller in ctx may ask about the run,
// using the run record when it has one. Every lifecycle route calls it before
// it asks Nomad for anything or reads any output. Without a record, the
// caller is left to the job's submitter as before. With a record, the record
// names the submitter; an unreadable record is a runtime-unavailable answer,
// a record of another caller or a run never taken is execution_not_found, and
// a run shown by Nomad while its handoff is not confirmed is confirmed here.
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
		return runRecordAccess{}, executionNotFoundError()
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
