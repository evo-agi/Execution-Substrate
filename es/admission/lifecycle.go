package admission

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"

	"execution-substrate/es/internal/runlog"
	"execution-substrate/es/internal/runstart"
)

const nomadTaskName = "task"

const (
	executionLifecycleStatusSubmitted       = "submitted"
	executionLifecycleStatusRunning         = "running"
	executionLifecycleStatusTerminal        = "terminal"
	executionLifecycleStatusCancelRequested = "cancel_requested"
	lifecycleProjectionSourceNomad          = "nomad"
)

type nomadJobSummary struct {
	ID          string              `json:"ID"`
	Status      string              `json:"Status"`
	ModifyIndex uint64              `json:"ModifyIndex"`
	Meta        map[string]string   `json:"Meta"`
	TaskGroups  []nomadJobTaskGroup `json:"TaskGroups"`
}

type nomadJobTaskGroup struct {
	Tasks []nomadJobTask `json:"Tasks"`
}

type nomadJobTask struct {
	Name string            `json:"Name"`
	Env  map[string]string `json:"Env"`
}

// nomadAllocation is one allocation of a job, as Nomad answers it in the job's
// list of allocations.
type nomadAllocation struct {
	ID           string                    `json:"ID"`
	ClientStatus string                    `json:"ClientStatus"`
	CreateIndex  uint64                    `json:"CreateIndex"`
	ModifyIndex  uint64                    `json:"ModifyIndex"`
	TaskStates   map[string]nomadTaskState `json:"TaskStates"`
}

// projectedAllocation is the allocation that status, logs and result answer
// from.
type projectedAllocation struct {
	nomadAllocation
	// allDone says that Nomad is done with this allocation and with every other
	// one that it shows for the run, and allEnded that it also shows how each of
	// them ended.
	allDone  bool
	allEnded bool
	// modifiedAt is the latest ModifyIndex of all of the run's allocations.
	modifiedAt uint64
	shown      []nomadAllocation
}

// withID returns the projection on the allocation id instead, nil when Nomad
// does not show that one.
func (projected *projectedAllocation) withID(id string) *projectedAllocation {
	if projected == nil {
		return nil
	}
	for _, allocation := range projected.shown {
		if allocation.ID == id {
			other := *projected
			other.nomadAllocation = allocation
			return &other
		}
	}
	return nil
}

type nomadTaskState struct {
	State  string           `json:"State"`
	Failed bool             `json:"Failed"`
	Events []nomadTaskEvent `json:"Events"`
}

type nomadTaskEvent struct {
	Type     string `json:"Type"`
	ExitCode int    `json:"ExitCode"`
}

// observedRun is what Nomad and the run's folder tell about a run.
type observedRun struct {
	// allocation is the one that status, logs and result answer from, nil when
	// Nomad shows none.
	allocation *projectedAllocation
	// over says that nothing of the run runs or will run.
	over bool
	// exitCode is how the run ended, nil when it is not over or nobody saw how.
	exitCode *int
}

// exitCode returns the exit code of the last end that Nomad saw, nil when it
// saw none. When Nomad started the task again and the supervisor refused that
// start, the code of the start before says how the run ended, and the refusal's
// says nothing.
func (s nomadTaskState) exitCode() *int {
	var code *int
	for _, event := range s.Events {
		if event.showsAnEnd() && (code == nil || event.ExitCode != runstart.StartedAgainExit) {
			code = &event.ExitCode
		}
	}
	return code
}

// endSeen reports whether Nomad saw the end of the task's last start; also true
// when the task never started.
func (s nomadTaskState) endSeen() bool {
	seen := true
	for _, event := range s.Events {
		switch event.Type {
		case "Started":
			seen = false
		case "Terminated":
			seen = event.showsAnEnd()
		}
	}
	return seen
}

// showsAnEnd reports whether the event proves that the task ended. Exit code 0
// does not. Nomad reports it, with an error, for a task that it gave up because
// it lost its connection to Docker, and Docker itself does, without one, for a
// container whose end it missed. The workload can then still run, or have ended
// with another code. A run that did end with 0 has the supervisor's record.
func (e nomadTaskEvent) showsAnEnd() bool {
	return e.Type == "Terminated" && e.ExitCode != 0
}

func (s *Service) Status(ctx context.Context, runID string) (ExecutionStatusResult, *Error) {
	locator, err := resolveExecutionLocator(runID)
	if err != nil {
		return ExecutionStatusResult{}, err
	}
	if err := s.lifecycleRuntimeUnavailableError(); err != nil {
		return ExecutionStatusResult{}, err
	}

	job, err := s.nomadClient.fetchJob(ctx, locator.JobID())
	if err != nil {
		return ExecutionStatusResult{}, err
	}
	if err := runSubmitterError(ctx, job); err != nil {
		return ExecutionStatusResult{}, err
	}
	submitter := runSubmitterFrom(ctx)

	result := ExecutionStatusResult{
		Success:             true,
		RunID:               locator.RunID,
		Status:              executionLifecycleStatusSubmitted,
		LifecycleProjection: lifecycleProjectionFromNomad(job.ModifyIndex),
	}
	if authorityHandoff, ok := authorityHandoffFromNomadJob(job); ok {
		result.AuthorityHandoff = authorityHandoff
	}

	run, err := s.observeRun(ctx, locator, job)
	if err != nil {
		return ExecutionStatusResult{}, err
	}
	if run.over {
		result.Terminal = true
		result.Status = executionLifecycleStatusTerminal
		result.ExitCode = run.exitCode
		s.maybeRetainTerminalResult(locator, submitter)
	}
	allocation := run.allocation
	if allocation == nil {
		result.OutcomeEvidence = statusOutcomeEvidence(outcomeObservationNomadJobProjection, result.LifecycleProjection, result.Terminal)
		return result, nil
	}
	if !run.over && allocation.anyTaskStartedOrRunning() {
		result.Status = executionLifecycleStatusRunning
	}
	result.LifecycleProjection = lifecycleProjectionFromNomad(job.ModifyIndex, allocation.modifiedAt)

	observation := outcomeObservationNomadProjectedAllocation
	if _, ok := allocation.TaskStates[nomadTaskName]; ok {
		observation = outcomeObservationNomadTaskStateProjection
	}
	result.OutcomeEvidence = statusOutcomeEvidence(observation, result.LifecycleProjection, result.Terminal)

	return result, nil
}

func authorityHandoffFromNomadJob(job nomadJobSummary) (*ExecutionAuthorityHandoff, bool) {
	if strings.TrimSpace(job.Meta[executionAuthorityMetadataSchemaKey]) != executionAuthorityMetadataSchemaVersion {
		return nil, false
	}
	task, ok := job.task(nomadTaskName)
	if !ok {
		return nil, false
	}
	return executionAuthorityHandoffFromSubmittedRuntimeSpec(
		job.Meta[executionAuthorityMetadataRuntimeProfileKey],
		job.Meta[executionAuthorityMetadataWorkloadZoneVaultConfigKey],
		task.Env,
	)
}

func (j nomadJobSummary) task(name string) (nomadJobTask, bool) {
	for _, group := range j.TaskGroups {
		for _, task := range group.Tasks {
			if strings.TrimSpace(task.Name) == name {
				return task, true
			}
		}
	}
	return nomadJobTask{}, false
}

// Logs returns a run's log. That of a run that has ended is refused unless it
// is complete, so a caller that knows nothing of incomplete logs never takes one
// for the whole log.
func (s *Service) Logs(ctx context.Context, runID string) (ExecutionLogsResult, *Error) {
	return s.logs(ctx, runID, false)
}

// LogsAllowingIncomplete returns what there is of a run's log, up to
// runlog.MaximumBytes. The result says whether it is complete.
func (s *Service) LogsAllowingIncomplete(ctx context.Context, runID string) (ExecutionLogsResult, *Error) {
	return s.logs(ctx, runID, true)
}

func (s *Service) logs(ctx context.Context, runID string, allowIncomplete bool) (ExecutionLogsResult, *Error) {
	locator, err := resolveExecutionLocator(runID)
	if err != nil {
		return ExecutionLogsResult{}, err
	}
	if err := s.lifecycleRuntimeUnavailableError(); err != nil {
		return ExecutionLogsResult{}, err
	}

	job, err := s.nomadClient.fetchJob(ctx, locator.JobID())
	if err != nil {
		return ExecutionLogsResult{}, err
	}
	if err := runSubmitterError(ctx, job); err != nil {
		return ExecutionLogsResult{}, err
	}
	submitter := runSubmitterFrom(ctx)

	run, err := s.observeRun(ctx, locator, job)
	if err != nil {
		return ExecutionLogsResult{}, err
	}
	allocation := run.allocation
	if allocation == nil {
		return ExecutionLogsResult{}, &Error{
			Status:  http.StatusConflict,
			Code:    codeLogsUnavailable,
			Message: "execution allocation is not ready",
		}
	}

	taskState, ok := allocation.TaskStates[nomadTaskName]
	if !ok {
		return ExecutionLogsResult{}, &Error{
			Status:  http.StatusConflict,
			Code:    codeLogsUnavailable,
			Message: "execution allocation is not ready",
		}
	}
	switch taskState.State {
	case "running", "dead":
	default:
		return ExecutionLogsResult{}, &Error{
			Status:  http.StatusConflict,
			Code:    codeLogsUnavailable,
			Message: "execution logs are not available yet",
		}
	}

	if run.over {
		s.maybeRetainTerminalResult(locator, submitter)
	}
	fetched, err := s.nomadClient.fetchTaskLogs(ctx, allocation.ID, nomadTaskName)
	if err != nil {
		return ExecutionLogsResult{}, err
	}

	// The log of a run that goes on is not complete, and needs no refusal for
	// that: its caller knows that more can come.
	complete := false
	var refusal *Error
	if run.over {
		complete, refusal = s.compareWithStdoutRecord(locator.RunID, allocation.ID, fetched)
	} else if fetched.tooLong {
		refusal = logsTooLargeError()
	}
	if refusal != nil && !allowIncomplete {
		return ExecutionLogsResult{}, refusal
	}
	return ExecutionLogsResult{
		OutcomeEvidence: logsOutcomeEvidence(run.over),
		Complete:        complete,
		Payload:         fetched.payload,
	}, nil
}

func (s *Service) Cancel(ctx context.Context, runID string) (ExecutionCancelResult, *Error) {
	locator, err := resolveExecutionLocator(runID)
	if err != nil {
		return ExecutionCancelResult{}, err
	}
	if err := s.lifecycleRuntimeUnavailableError(); err != nil {
		return ExecutionCancelResult{}, err
	}

	job, err := s.nomadClient.fetchJob(ctx, locator.JobID())
	if err != nil {
		return ExecutionCancelResult{}, err
	}
	if err := runSubmitterError(ctx, job); err != nil {
		return ExecutionCancelResult{}, err
	}

	if err := s.nomadClient.stopJob(ctx, locator.JobID()); err != nil {
		return ExecutionCancelResult{}, err
	}

	return ExecutionCancelResult{
		Success:         true,
		RunID:           locator.RunID,
		Status:          executionLifecycleStatusCancelRequested,
		OutcomeEvidence: cancelOutcomeEvidence(),
	}, nil
}

func (s *Service) lifecycleRuntimeUnavailableError() *Error {
	if s.nomadClient == nil || !s.cfg.SubmitConfigured() {
		return nomadUnavailableError("execution runtime is unavailable")
	}
	return nil
}

// starts returns how often Nomad started the allocation's task, and how many
// of these starts the supervisor refused because the run had already had its
// one start. Nomad keeps only the last ten events of a task, so the first end
// can be there without its start, which then counts all the same.
func (allocation nomadAllocation) starts() (started int, refused int) {
	for _, event := range allocation.TaskStates[nomadTaskName].Events {
		switch event.Type {
		case "Started":
			started++
		case "Terminated":
			if started == 0 {
				started++
			}
			if event.ExitCode == runstart.StartedAgainExit {
				refused++
			}
		}
	}
	return started, refused
}

// showsAStart reports whether Nomad shows that it started the allocation's task.
func (allocation nomadAllocation) showsAStart() bool {
	started, _ := allocation.starts()
	return started > 0
}

// taskStartedOrRunning reports whether Nomad shows that the allocation's task
// started, or says that it runs.
func (allocation nomadAllocation) taskStartedOrRunning() bool {
	return strings.TrimSpace(allocation.TaskStates[nomadTaskName].State) == "running" || allocation.showsAStart()
}

// anyTaskStartedOrRunning reports whether Nomad shows a start of one of the
// run's allocations' task, or says that one runs.
func (projected *projectedAllocation) anyTaskStartedOrRunning() bool {
	for _, allocation := range projected.shown {
		if allocation.taskStartedOrRunning() {
			return true
		}
	}
	return false
}

// hasTheStart reports whether one of the allocation's starts was the run's
// one start, as far as Nomad shows.
func (allocation nomadAllocation) hasTheStart() bool {
	started, refused := allocation.starts()
	return started > refused
}

// done reports whether Nomad is done with the allocation. The client status
// "lost" or "unknown" does not say so: Nomad has no contact with the client
// that runs the allocation, the workload may still be running, and the client
// reports how it ended once it is back.
func (allocation nomadAllocation) done() bool {
	switch strings.TrimSpace(allocation.ClientStatus) {
	case "complete", "failed":
		return true
	default:
		return strings.TrimSpace(allocation.TaskStates[nomadTaskName].State) == "dead"
	}
}

// dead reports whether Nomad is done with the job: it was stopped, or nothing
// of it is left to run or to place. A stopped job is dead at once, while its
// workload can still run.
func (job nomadJobSummary) dead() bool {
	return strings.TrimSpace(job.Status) == "dead"
}

func (c *nomadClient) fetchJob(ctx context.Context, jobID string) (nomadJobSummary, *Error) {
	response, err := c.get(ctx, "/v1/job/"+jobID, nil)
	if err != nil {
		return nomadJobSummary{}, nomadUnavailableError("execution runtime is unavailable")
	}
	defer response.Body.Close()

	switch response.StatusCode {
	case http.StatusOK:
		var payload nomadJobSummary
		if err := decodeCompatibleJSONDocument(response.Body, &payload); err != nil {
			return nomadJobSummary{}, nomadUnavailableError("execution runtime returned an invalid job response")
		}
		return payload, nil
	case http.StatusNotFound:
		return nomadJobSummary{}, executionNotFoundError()
	default:
		return nomadJobSummary{}, nomadUnavailableError(fmt.Sprintf("execution runtime returned status %d", response.StatusCode))
	}
}

// observeRun reads the run's allocations, selects the one that status, logs and
// result answer from, and says whether the run is over and how it ended.
//
// A run can be over only when its job is dead and Nomad is done with every
// allocation. While the job is not dead, Nomad can still place an allocation
// although every one it has shown has ended. job is what Nomad answered about
// the job before this call, and it must stay before: Nomad places no allocation
// for a dead job, so the allocations read after it are all that the run will
// ever have, unless an operator starts the job again by hand.
//
// Then the run's folder comes first. The supervisor records there how the run
// ended and which allocation did the work, and what Nomad says can be wrong: the
// container can end later than the workload and in another way, and exit code 0
// can mean that nobody saw the end. Without a record, Nomad must show how every
// allocation ended.
//
// Nomad does not always show the run's one start, and then the folder must not
// show it either. Nomad says that it could not start the container when Docker
// died just as it did start it: the run is not over then. And Nomad removes the
// allocations of a stopped job earlier than the job, also one whose client was
// away and never said how the workload ended: ES then answers as it does once
// Nomad has removed the job.
func (s *Service) observeRun(ctx context.Context, locator executionLocator, job nomadJobSummary) (observedRun, *Error) {
	allocation, err := s.nomadClient.fetchProjectedAllocation(ctx, locator.JobID())
	if err != nil {
		return observedRun{}, err
	}
	notOver := observedRun{allocation: allocation}
	if !job.dead() || allocation != nil && !allocation.allDone {
		return notOver, nil
	}
	folder, readErr := s.readRunFolder(locator)
	switch {
	case readErr != nil:
		log.Printf("es run folder read failed run_id=%s", locator.RunID)
		return observedRun{}, nomadUnavailableError("the run's folder could not be read: check the staging root and ask again")
	case folder.end != nil:
		return observedRun{allocation: allocation.withID(folder.end.AllocationID), over: true, exitCode: &folder.end.ExitCode}, nil
	case allocation != nil && !allocation.allEnded:
		return notOver, nil
	case folder.mayHaveStarted && allocation != nil && !allocation.showsAStart():
		return notOver, nil
	case folder.mayHaveStarted && (allocation == nil || !allocation.hasTheStart()):
		return observedRun{}, executionNotFoundError()
	case allocation == nil:
		return observedRun{over: true}, nil
	default:
		return observedRun{allocation: allocation, over: true, exitCode: allocation.TaskStates[nomadTaskName].exitCode()}, nil
	}
}

func (c *nomadClient) fetchProjectedAllocation(ctx context.Context, jobID string) (*projectedAllocation, *Error) {
	response, err := c.get(ctx, "/v1/job/"+jobID+"/allocations", nil)
	if err != nil {
		return nil, nomadUnavailableError("execution runtime is unavailable")
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return nil, nomadUnavailableError(fmt.Sprintf("execution runtime returned status %d", response.StatusCode))
	}

	var payload []nomadAllocation
	if err := decodeBoundedCompatibleJSONDocumentResponse(response, &payload); err != nil {
		return nil, nomadUnavailableError("execution runtime returned an invalid allocation response")
	}
	return currentLifecycleProjectionPolicy{}.projectAllocations(payload), nil
}

func lifecycleProjectionFromNomad(indices ...uint64) LifecycleProjection {
	hasher := sha256.New()
	_, _ = hasher.Write([]byte("nomad-lifecycle-projection/v1\n"))
	for _, index := range indices {
		_, _ = fmt.Fprintf(hasher, "%d\n", index)
	}
	sum := hasher.Sum(nil)
	return LifecycleProjection{
		Source:   lifecycleProjectionSourceNomad,
		Revision: hex.EncodeToString(sum),
	}
}

// taskLog is what Nomad holds of a task's stdout, or its first
// runlog.MaximumBytes when tooLong says that there is more.
type taskLog struct {
	payload []byte
	tooLong bool
}

func (c *nomadClient) fetchTaskLogs(ctx context.Context, allocationID string, taskName string) (taskLog, *Error) {
	query := url.Values{}
	query.Set("task", taskName)
	query.Set("follow", "false")
	query.Set("type", "stdout")
	query.Set("offset", "0")
	query.Set("origin", "start")
	query.Set("plain", "true")

	response, err := c.get(ctx, "/v1/client/fs/logs/"+allocationID, query)
	if err != nil {
		return taskLog{}, nomadUnavailableError("execution runtime is unavailable")
	}
	defer response.Body.Close()

	switch response.StatusCode {
	case http.StatusOK:
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, runlog.MaximumBytes+1))
		if readErr != nil {
			return taskLog{}, nomadUnavailableError("execution logs read failed")
		}
		if len(payload) > runlog.MaximumBytes {
			return taskLog{payload: payload[:runlog.MaximumBytes], tooLong: true}, nil
		}
		return taskLog{payload: payload}, nil
	case http.StatusNotFound:
		return taskLog{}, &Error{
			Status:  http.StatusConflict,
			Code:    codeLogsUnavailable,
			Message: "execution logs are not available",
		}
	default:
		return taskLog{}, nomadUnavailableError(fmt.Sprintf("execution logs returned status %d", response.StatusCode))
	}
}

func (c *nomadClient) stopJob(ctx context.Context, jobID string) *Error {
	request, err := c.newJobRequest(ctx, http.MethodDelete, "/v1/job/"+jobID, url.Values{"purge": []string{"false"}}, nil)
	if err != nil {
		return nomadUnavailableError("execution runtime is unavailable")
	}
	response, err := c.client.Do(request)
	if err != nil {
		return nomadUnavailableError("execution runtime is unavailable")
	}
	defer response.Body.Close()

	switch response.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusNotFound:
		return executionNotFoundError()
	default:
		return nomadUnavailableError(fmt.Sprintf("execution cancel returned status %d", response.StatusCode))
	}
}

func (c *nomadClient) get(ctx context.Context, requestPath string, query url.Values) (*http.Response, error) {
	request, err := c.newJobRequest(ctx, http.MethodGet, requestPath, query, nil)
	if err != nil {
		return nil, err
	}
	return c.client.Do(request)
}

func nomadUnavailableError(message string) *Error {
	return &Error{
		Status:  http.StatusServiceUnavailable,
		Code:    codeExecutionRuntimeUnavailable,
		Message: message,
	}
}
