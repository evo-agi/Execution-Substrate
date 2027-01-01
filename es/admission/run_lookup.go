package admission

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	esconfig "execution-substrate/es/config"
	"execution-substrate/es/internal/runidentity"
	"execution-substrate/es/internal/runwatch"
	"execution-substrate/internal/observability"
)

const (
	// runAddonMetaKey and runAddonScopeMetaKey are the Nomad job meta keys for
	// the add-on that the run's lane names and for the scope that it asks of it,
	// as they were when ES started the run. Only ES writes jobs in its
	// namespace, as with runSubmitterMetaKey.
	runAddonMetaKey      = "execution_substrate.addon"
	runAddonScopeMetaKey = "execution_substrate.addon_scope"

	// lookupConnections is how many connections to Nomad the lookups share.
	// Nomad serves one address at most 100 at a time by default, and however
	// much an add-on asks, ES must still be able to start and stop runs.
	lookupConnections = 8
	// lookupWatchWait is how long Nomad holds back the answer to the watch
	// when nothing changes. Nomad adds up to a sixteenth of it.
	lookupWatchWait = 30 * time.Second
	// maxRunningAllocationsBytes is how much ES reads of the list of everything
	// that runs. Nomad 2.1.1 writes less than 1 KiB for each run into it, so
	// this is room for thousands, and the add-ons can wait for 256 each.
	maxRunningAllocationsBytes int64 = 4 << 20
)

// RunLookup is the answer to an add-on's question about a run. The other fields
// are empty unless the run is active.
type RunLookup struct {
	Active    bool
	RunID     string
	Scope     string
	ExpiresAt time.Time
}

// runLookups answers the questions of add-ons about runs
// (.docs/system_overview/addons.md, section 6). It keeps no state of a run:
// every answer comes from Nomad.
type runLookups struct {
	nomad      *nomadClient
	timeout    time.Duration
	identities *runidentity.Reader
	watch      *runwatch.Watch
}

// newRunLookups returns the lookups at the Nomad of client, over connections of
// their own.
func newRunLookups(cfg esconfig.NomadConfig, client *nomadClient) (*runLookups, error) {
	tlsConfig, err := newNomadTLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	transport := newNomadTransport(tlsConfig)
	transport.MaxConnsPerHost = lookupConnections
	nomad := *client
	nomad.client = &http.Client{
		// Each question has its own time limit: the watch waits for long.
		Transport:     observability.WrapRoundTripper("execution", "nomad", false, transport),
		CheckRedirect: refuseNomadRedirect,
	}
	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
	return &runLookups{
		nomad:   &nomad,
		timeout: timeout,
		identities: runidentity.New(nomadSubmitNamespace, nomadTaskName, func(ctx context.Context) ([]byte, error) {
			ctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			return nomad.fetchRunIdentityKeys(ctx)
		}),
		watch: runwatch.New(func(ctx context.Context, after uint64) (runwatch.Running, error) {
			ctx, cancel := context.WithTimeout(ctx, timeout+lookupWatchWait+lookupWatchWait/16)
			defer cancel()
			return nomad.fetchRunningAllocations(ctx, after)
		}),
	}, nil
}

// LookupRun answers whether the run with the identity may still use the add-on.
// It holds the answer that it may back for wait, and gives every other one at
// once. An error says that there is no answer.
func (s *Service) LookupRun(ctx context.Context, addon string, identity string, wait time.Duration) (RunLookup, *Error) {
	if s.lookups == nil {
		return RunLookup{}, nomadUnavailableError("execution runtime is unavailable")
	}
	return s.lookups.lookup(ctx, addon, identity, wait)
}

// StopRunLookups answers every question that waits, because ES is about to stop.
func (s *Service) StopRunLookups() {
	if s.lookups != nil {
		s.lookups.watch.Close()
	}
}

// runStopped answers the questions that wait for the end of a run which Nomad
// has just taken the order to stop.
func (l *runLookups) runStopped(locator executionLocator) {
	if l != nil {
		l.watch.Ended(locator.JobID())
	}
}

func (l *runLookups) lookup(ctx context.Context, addon string, value string, wait time.Duration) (RunLookup, *Error) {
	end := time.Now().Add(wait)
	identity, err := l.identities.Read(ctx, value)
	if errors.Is(err, runidentity.ErrInvalid) {
		return RunLookup{}, nil
	}
	if err != nil {
		return RunLookup{}, nomadUnavailableError("execution runtime did not give the keys of its run identities")
	}
	answer, placed, lookupErr := l.read(ctx, addon, identity)
	if lookupErr != nil || !answer.Active || wait <= 0 {
		return answer, lookupErr
	}
	if answer.ExpiresAt.Before(end) {
		end = answer.ExpiresAt
	}
	waitCtx, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	switch err := l.watch.Wait(waitCtx, runwatch.Run{JobID: identity.JobID, AllocationID: identity.AllocationID, Placed: placed}); {
	case err == nil:
		return RunLookup{}, nil
	case errors.Is(err, runwatch.ErrUnknown):
		return RunLookup{}, nomadUnavailableError("execution runtime no longer says whether the run goes on")
	default:
		// The time is over. Nomad can have fallen silent meanwhile, so the
		// answer is what it says now.
		answer, _, lookupErr = l.read(ctx, addon, identity)
		return answer, lookupErr
	}
}

// read answers from what Nomad says now. placed is the state of Nomad in which
// it made the run's allocation.
func (l *runLookups) read(ctx context.Context, addon string, identity runidentity.Identity) (answer RunLookup, placed uint64, _ *Error) {
	runID := strings.TrimPrefix(identity.JobID, "exec-")
	if !runIDPattern.MatchString(runID) || newExecutionLocatorFromRunID(runID).JobID() != identity.JobID {
		return RunLookup{}, 0, nil
	}
	ctx, cancel := context.WithTimeout(ctx, l.timeout)
	defer cancel()

	// The job comes first. When it still runs, and then the allocation does too,
	// both did at the moment of the first answer.
	job, found, err := l.nomad.fetchLookedUpJob(ctx, identity.JobID)
	if err != nil || !found {
		return RunLookup{}, 0, err
	}
	scope := job.Meta[runAddonScopeMetaKey]
	if job.Meta["run_id"] != runID || job.Meta[runAddonMetaKey] != addon || scope == "" ||
		job.Stop || job.Status == "dead" || len(job.TaskGroups) != 1 {
		return RunLookup{}, 0, nil
	}
	allocations, err := l.nomad.fetchLookedUpAllocations(ctx, identity.JobID)
	if err != nil {
		return RunLookup{}, 0, err
	}
	at := slices.IndexFunc(allocations, func(a lookedUpAllocation) bool { return a.ID == identity.AllocationID })
	if at < 0 || !allocations[at].runs() {
		return RunLookup{}, 0, nil
	}
	allocation, limit := allocations[at], time.Duration(job.TaskGroups[0].MaxRunDuration)
	if limit <= 0 {
		// ES gives no run without a time limit to an add-on, and it cannot say
		// when this one ends.
		return RunLookup{}, 0, nil
	}
	// Nomad counts the limit from here, also when the run started later.
	expiresAt := time.Unix(0, allocation.CreateTime).Add(limit).UTC().Truncate(time.Second)
	if !time.Now().Before(expiresAt) {
		return RunLookup{}, 0, nil
	}
	return RunLookup{Active: true, RunID: runID, Scope: scope, ExpiresAt: expiresAt}, allocation.CreateIndex, nil
}

// lookedUpJob and lookedUpAllocation are what a lookup reads of Nomad's
// answers.
type lookedUpJob struct {
	Status     string            `json:"Status"`
	Stop       bool              `json:"Stop"`
	Meta       map[string]string `json:"Meta"`
	TaskGroups []struct {
		MaxRunDuration int64 `json:"MaxRunDuration"`
	} `json:"TaskGroups"`
}

type lookedUpAllocation struct {
	ID            string `json:"ID"`
	DesiredStatus string `json:"DesiredStatus"`
	ClientStatus  string `json:"ClientStatus"`
	CreateIndex   uint64 `json:"CreateIndex"`
	CreateTime    int64  `json:"CreateTime"`
	TaskStates    map[string]struct {
		State string `json:"State"`
	} `json:"TaskStates"`
}

// runs reports whether the allocation runs or is about to, and Nomad has not
// ordered it to stop. What Nomad has lost sight of does not count, although its
// workload can still run: the question here is whether it may go on, not
// whether it is over (observeRun).
func (a lookedUpAllocation) runs() bool {
	return a.DesiredStatus == "run" && (a.ClientStatus == "pending" || a.ClientStatus == "running") &&
		a.TaskStates[nomadTaskName].State != "dead"
}

// runningAllocations is runs as a filter that Nomad applies, so that its answer
// does not grow with the runs that have ended, and need not hold what has
// happened to each task, which is most of a record.
const runningAllocations = `DesiredStatus == "run" and (ClientStatus == "pending" or ClientStatus == "running") and ("` +
	nomadTaskName + `" not in TaskStates or TaskStates.` + nomadTaskName + `.State != "dead")`

func (c *nomadClient) fetchLookedUpJob(ctx context.Context, jobID string) (job lookedUpJob, found bool, _ *Error) {
	response, err := c.get(ctx, "/v1/job/"+jobID, nil)
	_, found, answerErr := readLookupAnswer(response, err, maxDependencyJSONResponseBytes, &job)
	return job, found, answerErr
}

func (c *nomadClient) fetchLookedUpAllocations(ctx context.Context, jobID string) (allocations []lookedUpAllocation, _ *Error) {
	response, err := c.get(ctx, "/v1/job/"+jobID+"/allocations", nil)
	_, _, answerErr := readLookupAnswer(response, err, maxDependencyJSONResponseBytes, &allocations)
	return allocations, answerErr
}

// fetchRunningAllocations asks which allocations run, once Nomad's state is
// newer than after or nothing has changed for a while. After zero it asks for
// the present state.
func (c *nomadClient) fetchRunningAllocations(ctx context.Context, after uint64) (runwatch.Running, error) {
	query := url.Values{"filter": {runningAllocations}, "task_states": {"false"}}
	if after > 0 {
		query.Set("index", strconv.FormatUint(after, 10))
		query.Set("wait", lookupWatchWait.String())
	}
	var allocations []struct {
		ID string `json:"ID"`
	}
	response, err := c.get(ctx, "/v1/allocations", query)
	index, found, answerErr := readLookupAnswer(response, err, maxRunningAllocationsBytes, &allocations)
	if answerErr != nil || !found || index == 0 {
		return runwatch.Running{}, errors.New("execution runtime does not say which runs go on")
	}
	running := runwatch.Running{Index: index, Allocations: map[string]struct{}{}}
	for _, allocation := range allocations {
		running.Allocations[allocation.ID] = struct{}{}
	}
	return running, nil
}

// fetchRunIdentityKeys returns the public keys of the run identities. Nomad
// gives them to everybody.
func (c *nomadClient) fetchRunIdentityKeys(ctx context.Context) ([]byte, error) {
	var document json.RawMessage
	response, err := c.get(ctx, "/.well-known/jwks.json", nil)
	if _, found, answerErr := readLookupAnswer(response, err, maxDependencyJSONResponseBytes, &document); answerErr != nil || !found {
		return nil, errors.New("execution runtime does not give its keys")
	}
	return document, nil
}

// readLookupAnswer reads Nomad's answer, of at most limit bytes, into target.
// index is the state of Nomad in which it was so, zero when Nomad does not say.
// found is false when Nomad has nothing of the kind.
func readLookupAnswer(response *http.Response, err error, limit int64, target any) (index uint64, found bool, _ *Error) {
	if err != nil {
		return 0, false, nomadUnavailableError("execution runtime is unavailable")
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return 0, false, nil
	default:
		return 0, false, nomadUnavailableError(fmt.Sprintf("execution runtime returned status %d", response.StatusCode))
	}
	document, err := readBoundedResponseBody(response, limit)
	if err != nil || decodeCompatibleJSONDocument(bytes.NewReader(document), target) != nil {
		return 0, false, nomadUnavailableError("execution runtime returned an invalid answer about a run")
	}
	index, _ = strconv.ParseUint(response.Header.Get("X-Nomad-Index"), 10, 64)
	return index, true, nil
}
