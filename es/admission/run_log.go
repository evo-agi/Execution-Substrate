package admission

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"execution-substrate/es/internal/runlog"
	"golang.org/x/sys/unix"
)

// errNoStdoutRecord says that the run left no record that ES can compare its
// log with, and never will.
var errNoStdoutRecord = errors.New("the run has no stdout record")

const (
	maximumReadAttempts = 5
	readRetryPause      = 20 * time.Millisecond
)

// compareWithStdoutRecord says whether fetched is everything that a run that has
// ended printed, and if not, with what error ES refuses it.
func (s *Service) compareWithStdoutRecord(runID string, allocationID string, fetched taskLog) (bool, *Error) {
	record, err := s.readStdoutRecord(runID, allocationID)
	switch {
	case fetched.tooLong || err == nil && record.Log.Bytes > runlog.MaximumBytes:
		// Of a log over the limit, Nomad can hold less than the limit.
		return false, logsTooLargeError()
	case errors.Is(err, errNoStdoutRecord):
		return false, logsIncompleteError("ES has no record of what the run printed, so its log may be incomplete")
	case err != nil:
		return false, logsUnavailableError("ES could not read its record of what the run printed: ask again")
	}
	log := runlog.NewTally()
	_, _ = log.Write(fetched.payload)
	if log.Sum() != record.Log {
		return false, logsIncompleteError("parts of the run's log are missing")
	}
	return true, nil
}

// readStdoutRecord reads the record that the supervisor left of what the start
// allocationID of the run printed. errNoStdoutRecord means that it left none, or
// one that says nothing about that start.
func (s *Service) readStdoutRecord(runID string, allocationID string) (runlog.Record, error) {
	content, err := readWithRetries(func() ([]byte, error) { return s.readStdoutRecordContent(runID) })
	if errors.Is(err, unix.ENOENT) {
		return runlog.Record{}, errNoStdoutRecord
	}
	if err != nil {
		return runlog.Record{}, err
	}
	record, err := runlog.ParseRecord(content, runID, allocationID)
	if err != nil {
		return runlog.Record{}, fmt.Errorf("%w: %w", errNoStdoutRecord, err)
	}
	return record, nil
}

// readWithRetries reads a file of the staging root again when that fails, unless
// the file is not there. ES refuses to use its folders while the host's mounts
// change, and Docker changes them when a container starts or ends, so also when
// the caller asks for the log of a run that has just ended.
func readWithRetries(read func() ([]byte, error)) ([]byte, error) {
	for attempt := 1; ; attempt++ {
		content, err := read()
		if err == nil || errors.Is(err, unix.ENOENT) || attempt == maximumReadAttempts {
			return content, err
		}
		time.Sleep(readRetryPause)
	}
}

// readStdoutRecordContent reads the record's file, which the workload cannot
// write. unix.ENOENT means that there is none.
func (s *Service) readStdoutRecordContent(runID string) ([]byte, error) {
	roots, err := qualifyExecutionRoots(s.cfg.Execution.StagingRootDir, s.cfg.Execution.ResultsRootDir, nil)
	if err != nil {
		return nil, err
	}
	defer roots.close()
	if !roots.staging.observed() {
		return nil, unix.ENOENT
	}
	stagingRoot, err := roots.duplicateStagingQualifiedDirectory()
	if err != nil {
		return nil, err
	}
	stageTree, err := openStagingTreeFromQualifiedRoot(stagingRoot, runID)
	if err != nil {
		return nil, err
	}
	defer stageTree.close()
	platformFD, err := stageTree.openDirectory(executionRunStageDirName + "/platform")
	if err != nil {
		return nil, err
	}
	defer unix.Close(platformFD)
	// The staging root belongs to the platform state owner.
	owner := stageTree.parentIdentity
	return readPlatformStateFileAt(platformFD, "stdout", "record", runlog.RecordFileName, runlog.MaximumRecordBytes, &owner.UID, &owner.GID)
}

func logsUnavailableError(message string) *Error {
	return &Error{
		Status:  http.StatusConflict,
		Code:    codeLogsUnavailable,
		Message: message,
	}
}

func logsTooLargeError() *Error {
	return &Error{
		Status:  http.StatusConflict,
		Code:    codeLogsTooLarge,
		Message: "the run's logs are over 64 MiB: print less, or write the output to /execution/run/result",
	}
}

func logsIncompleteError(reason string) *Error {
	return &Error{
		Status:  http.StatusConflict,
		Code:    codeLogsIncomplete,
		Message: reason + ": ask again with ?allow_incomplete=true to get what is there",
	}
}
