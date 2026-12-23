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
	// allEnded says that this allocation and every other allocation that Nomad
	// shows for the run have ended.
	allEnded bool
	// modifiedAt is the latest ModifyIndex of all of the run's allocations.
	modifiedAt uint64
}

type nomadTaskState struct {
	State  string           `json:"State"`
	Failed bool             `json:"Failed"`
	Events []nomadTaskEvent `json:"Events"`
}

type nomadTaskEvent struct {
	Type     string            `json:"Type"`
	ExitCode int               `json:"ExitCode"`
	Details  map[string]string `json:"Details"`
}

// exitCode returns the exit code of the last end that Nomad saw. When Nomad
// started the task again and the supervisor refused that start, the code of the
// start before says how the run ended, and the refusal's says nothing.
func (s nomadTaskState) exitCode() (code int, known bool) {
	for _, event := range s.Events {
		if event.showsAnEnd() && !(known && event.ExitCode == runstart.StartedAgainExit) {
			code, known = event.ExitCode, true
		}
	}
	return code, known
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

// showsAnEnd reports whether Nomad saw the task end when it recorded the event.
// Nomad did not when it lost its connection to Docker, for one because the
// Docker daemon died. It then gives the task up as if it had ended, without a
// termination or with one that has exit code 0 and an error, and never corrects
// that, while the workload can run on. The error does not tell this from an
// end: once the kernel has killed any process of the task for memory, it is
// "OOM Killed" in both cases.
func (e nomadTaskEvent) showsAnEnd() bool {
	return e.Type == "Terminated" && (e.ExitCode != 0 || e.Details["exit_message"] == "")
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

	allocation, over, err := s.observeRun(ctx, locator, job)
	if err != nil {
		return ExecutionStatusResult{}, err
	}
	if over {
		result.Terminal = true
		result.Status = executionLifecycleStatusTerminal
		s.maybeRetainTerminalResult(locator, submitter)
	}
	if allocation == nil {
		result.OutcomeEvidence = statusOutcomeEvidence(outcomeObservationNomadJobProjection, result.LifecycleProjection, result.Terminal)
		return result, nil
	}
	if !over {
		result.Status = executionLifecycleStatusRunning
	}
	result.LifecycleProjection = lifecycleProjectionFromNomad(job.ModifyIndex, allocation.modifiedAt)

	observation := outcomeObservationNomadProjectedAllocation
	if taskState, ok := allocation.TaskStates[nomadTaskName]; ok {
		observation = outcomeObservationNomadTaskStateProjection
		if exitCode, ok := taskState.exitCode(); ok && result.Terminal {
			result.ExitCode = &exitCode
		}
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

func (s *Service) Logs(ctx context.Context, runID string) (ExecutionLogsResult, *Error) {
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

	allocation, over, err := s.observeRun(ctx, locator, job)
	if err != nil {
		return ExecutionLogsResult{}, err
	}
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

	logs, err := s.nomadClient.fetchTaskLogs(ctx, allocation.ID, nomadTaskName)
	if err != nil {
		return ExecutionLogsResult{}, err
	}
	if over {
		s.maybeRetainTerminalResult(locator, submitter)
	}
	return ExecutionLogsResult{
		OutcomeEvidence: logsOutcomeEvidence(over),
		Payload:         logs,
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

// hasTheStart reports whether one of the allocation's starts was the run's
// one start, as far as Nomad shows.
func (allocation nomadAllocation) hasTheStart() bool {
	started, refused := allocation.starts()
	return started > refused
}

// ended reports whether the allocation's workload has ended. The client status
// "lost" or "unknown" does not say so: Nomad has no contact with the client
// that runs the allocation, the workload may still be running, and the client
// reports how it ended once it is back. Neither does any other status when Nomad
// did not see the end of the task.
func (allocation nomadAllocation) ended() bool {
	if !allocation.TaskStates[nomadTaskName].endSeen() {
		return false
	}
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
// result answer from, nil when Nomad has none, and says whether the run is
// over: its job is dead and every allocation has ended. While the job is not
// dead, Nomad can still place an allocation although every one it has shown has
// ended. job is what Nomad answered about the job before this call, and it must
// stay before: Nomad places no allocation for a dead job, so the allocations
// read after it are all that the run will ever have.
//
// Nomad removes the allocations of a stopped job earlier than the job, also one
// whose client was away and never said how the workload ended. So when Nomad
// does not show the run's one start, the run's folder must rule out that the
// workload still runs. When it does not, ES answers as it does once Nomad has
// removed the job.
func (s *Service) observeRun(ctx context.Context, locator executionLocator, job nomadJobSummary) (allocation *projectedAllocation, over bool, err *Error) {
	allocation, err = s.nomadClient.fetchProjectedAllocation(ctx, locator.JobID())
	if err != nil {
		return nil, false, err
	}
	over = job.dead() && (allocation == nil || allocation.allEnded)
	if !over || allocation != nil && allocation.hasTheStart() {
		return allocation, over, nil
	}
	mayRun, readErr := s.workloadMayRun(locator)
	if readErr != nil {
		log.Printf("es run folder read failed run_id=%s", locator.RunID)
		return nil, false, nomadUnavailableError("the run's folder could not be read: check the staging root and ask again")
	}
	if mayRun {
		return nil, false, executionNotFoundError()
	}
	return allocation, true, nil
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

func (c *nomadClient) fetchTaskLogs(ctx context.Context, allocationID string, taskName string) ([]byte, *Error) {
	query := url.Values{}
	query.Set("task", taskName)
	query.Set("follow", "false")
	query.Set("type", "stdout")
	query.Set("offset", "0")
	query.Set("origin", "start")
	query.Set("plain", "true")

	response, err := c.get(ctx, "/v1/client/fs/logs/"+allocationID, query)
	if err != nil {
		return nil, nomadUnavailableError("execution runtime is unavailable")
	}
	defer response.Body.Close()

	switch response.StatusCode {
	case http.StatusOK:
		payload, readErr := io.ReadAll(response.Body)
		if readErr != nil {
			return nil, nomadUnavailableError("execution logs read failed")
		}
		return payload, nil
	case http.StatusNotFound:
		return nil, &Error{
			Status:  http.StatusConflict,
			Code:    codeLogsUnavailable,
			Message: "execution logs are not available",
		}
	default:
		return nil, nomadUnavailableError(fmt.Sprintf("execution logs returned status %d", response.StatusCode))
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
