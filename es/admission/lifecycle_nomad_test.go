package admission

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	esconfig "execution-substrate/es/config"
)

var opaqueLifecycleProjectionRevisionPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func TestStatusReturnsSubmittedWhenNoAllocationExistsYet(t *testing.T) {
	service := Service{
		cfg: minimalLifecycleConfig(t),
		nomadClient: newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/job/exec-run-0123456789abcdef":
				_, _ = w.Write([]byte(`{"ID":"exec-run-0123456789abcdef","Status":"running","ModifyIndex":11,` + testSubmitterJobMeta + `}`))
			case "/v1/job/exec-run-0123456789abcdef/allocations":
				_, _ = w.Write([]byte(`[]`))
			default:
				t.Fatalf("unexpected path %q", r.URL.Path)
			}
		})),
	}

	result, err := service.Status(testCallerContext(), "run-0123456789abcdef")
	if err != nil {
		t.Fatalf("status: %+v", err)
	}
	if result.Status != "submitted" || result.Terminal || !result.Success || result.RunID != "run-0123456789abcdef" || result.ExitCode != nil {
		t.Fatalf("expected submitted non-terminal result, got %+v", result)
	}
	expectedProjection := lifecycleProjectionFromNomad(11)
	if result.LifecycleProjection.Source != "nomad" || result.LifecycleProjection != expectedProjection {
		t.Fatalf("expected job-derived lifecycle projection %+v, got %+v", expectedProjection, result.LifecycleProjection)
	}
	assertOpaqueLifecycleProjectionRevision(t, result.LifecycleProjection.Revision)
	if result.OutcomeEvidence.Source != outcomeEvidenceSourceNomad ||
		result.OutcomeEvidence.Observation != outcomeObservationNomadJobProjection ||
		result.OutcomeEvidence.LifecycleProjection == nil ||
		*result.OutcomeEvidence.LifecycleProjection != result.LifecycleProjection ||
		result.OutcomeEvidence.ProviderTerminalObserved == nil ||
		*result.OutcomeEvidence.ProviderTerminalObserved {
		t.Fatalf("unexpected outcome evidence %+v", result.OutcomeEvidence)
	}
}

func TestStatusReturnsTerminalWithExitCodeFromProjectedAllocation(t *testing.T) {
	service := Service{
		cfg: minimalLifecycleConfig(t),
		nomadClient: newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/job/exec-run-0123456789abcdef":
				_, _ = w.Write([]byte(`{"ID":"exec-run-0123456789abcdef","Status":"dead","ModifyIndex":10,` + testSubmitterJobMeta + `}`))
			case "/v1/job/exec-run-0123456789abcdef/allocations":
				_, _ = w.Write([]byte(`[{"ID":"alloc-old","ClientStatus":"complete","ModifyIndex":1},{"ID":"alloc-new","ClientStatus":"complete","ModifyIndex":25,"TaskStates":{"task":{"State":"dead","Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":7}]}}}]`))
			default:
				t.Fatalf("unexpected path %q", r.URL.Path)
			}
		})),
	}

	result, err := service.Status(testCallerContext(), "run-0123456789abcdef")
	if err != nil {
		t.Fatalf("status: %+v", err)
	}
	if result.Status != "terminal" || !result.Terminal || result.ExitCode == nil || *result.ExitCode != 7 || !result.Success || result.RunID != "run-0123456789abcdef" {
		t.Fatalf("expected terminal status with exit code, got %+v", result)
	}
	expectedProjection := lifecycleProjectionFromNomad(10, 25)
	if result.LifecycleProjection.Source != "nomad" || result.LifecycleProjection != expectedProjection {
		t.Fatalf("expected allocation-derived lifecycle projection %+v, got %+v", expectedProjection, result.LifecycleProjection)
	}
	assertOpaqueLifecycleProjectionRevision(t, result.LifecycleProjection.Revision)
	if result.OutcomeEvidence.Source != outcomeEvidenceSourceNomad ||
		result.OutcomeEvidence.Observation != outcomeObservationNomadTaskStateProjection ||
		result.OutcomeEvidence.LifecycleProjection == nil ||
		*result.OutcomeEvidence.LifecycleProjection != result.LifecycleProjection ||
		result.OutcomeEvidence.ProviderTerminalObserved == nil ||
		!*result.OutcomeEvidence.ProviderTerminalObserved {
		t.Fatalf("unexpected outcome evidence %+v", result.OutcomeEvidence)
	}
}

// Status projects every current Nomad lifecycle shape to the documented public
// status values and outcome observation, trims status fields, and leaves
// exit_code unset unless the task recorded an end. The run's folder shows
// neither a start nor an end, so status goes by Nomad alone.
func TestStatusProjectsNomadLifecycleState(t *testing.T) {
	exit7, exit9 := 7, 9
	for _, test := range []struct {
		name, jobStatus, allocations, wantStatus, wantObservation string
		wantTerminal                                              bool
		wantExit                                                  *int
	}{
		{"dead job without allocation", " dead ", `[]`, "terminal", outcomeObservationNomadJobProjection, true, nil},
		{"running allocation and task", "running", `[{"ID":"alloc-1","ClientStatus":"running","ModifyIndex":2,"TaskStates":{"task":{"State":"running"}}}]`, "running", outcomeObservationNomadTaskStateProjection, false, nil},
		{"running task with surrounding space", "running", `[{"ID":"alloc-1","ClientStatus":"running","ModifyIndex":2,"TaskStates":{"task":{"State":" running "}}}]`, "running", outcomeObservationNomadTaskStateProjection, false, nil},
		{"allocation without task state", "running", `[{"ID":"alloc-1","ClientStatus":"pending","ModifyIndex":2,"TaskStates":{}}]`, "submitted", outcomeObservationNomadProjectedAllocation, false, nil},
		{"pending task", "running", `[{"ID":"alloc-1","ClientStatus":"running","ModifyIndex":2,"TaskStates":{"task":{"State":"pending"}}}]`, "submitted", outcomeObservationNomadTaskStateProjection, false, nil},
		{"pending task with events before the start", "running", `[{"ID":"alloc-1","ClientStatus":"running","ModifyIndex":2,"TaskStates":{"task":{"State":"pending","Events":[{"Type":"Received"},{"Type":"Task Setup"}]}}}]`, "submitted", outcomeObservationNomadTaskStateProjection, false, nil},
		{"dead task without a start in a job that is not dead", "running", `[{"ID":"alloc-1","ClientStatus":"failed","ModifyIndex":2,"TaskStates":{"task":{"State":"dead","Failed":true,"Events":[{"Type":"Driver Failure"},{"Type":"Not Restarting"}]}}}]`, "submitted", outcomeObservationNomadTaskStateProjection, false, nil},
		{"dead task that started in a job that is not dead", "running", `[{"ID":"alloc-1","ClientStatus":"complete","ModifyIndex":2,"TaskStates":{"task":{"State":"dead","Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":7}]}}}]`, "running", outcomeObservationNomadTaskStateProjection, false, nil},
		{"terminal allocation without task state", " dead ", `[{"ID":"alloc-1","ClientStatus":" complete ","ModifyIndex":2,"TaskStates":{}}]`, "terminal", outcomeObservationNomadProjectedAllocation, true, nil},
		{"terminal allocation of a job that is not dead", "running", `[{"ID":"alloc-1","ClientStatus":"complete","ModifyIndex":2,"TaskStates":{}}]`, "submitted", outcomeObservationNomadProjectedAllocation, false, nil},
		{"dead task in non-terminal allocation", "dead", `[{"ID":"alloc-1","ClientStatus":"running","ModifyIndex":2,"TaskStates":{"task":{"State":" dead ","Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":7},{"Type":"Not Restarting"}]}}}]`, "terminal", outcomeObservationNomadTaskStateProjection, true, &exit7},
		{"last terminated event wins", "dead", `[{"ID":"alloc-1","ClientStatus":"failed","ModifyIndex":2,"TaskStates":{"task":{"State":"dead","Events":[{"Type":"Terminated","ExitCode":3},{"Type":"Terminated","ExitCode":9}]}}}]`, "terminal", outcomeObservationNomadTaskStateProjection, true, &exit9},
	} {
		t.Run(test.name, func(t *testing.T) {
			service, locator, _ := newResultTestService(t)
			custody, _ := claimTestStagingCustody(t, service.cfg.Execution.StagingRootDir, locator.RunID)
			stageSupervisor(t, custody)
			service.nomadClient = newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/job/exec-run-0123456789abcdef":
					_, _ = w.Write([]byte(`{"ID":"exec-run-0123456789abcdef","Status":"` + test.jobStatus + `","ModifyIndex":10,` + testSubmitterJobMeta + `}`))
				case "/v1/job/exec-run-0123456789abcdef/allocations":
					_, _ = w.Write([]byte(test.allocations))
				default:
					t.Fatalf("unexpected Nomad request %s %s", r.Method, r.URL.Path)
				}
			}))
			result, err := service.Status(testCallerContext(), "run-0123456789abcdef")
			if err != nil {
				t.Fatalf("status: %+v", err)
			}
			if !result.Success || result.RunID != "run-0123456789abcdef" || result.Status != test.wantStatus || result.Terminal != test.wantTerminal {
				t.Fatalf("status result = %+v, want status %q terminal %t", result, test.wantStatus, test.wantTerminal)
			}
			if result.LifecycleProjection.Source != "nomad" || result.OutcomeEvidence.Observation != test.wantObservation || result.OutcomeEvidence.ProviderTerminalObserved == nil || *result.OutcomeEvidence.ProviderTerminalObserved != test.wantTerminal {
				t.Fatalf("status projection/evidence = %+v / %+v", result.LifecycleProjection, result.OutcomeEvidence)
			}
			if test.wantExit == nil && result.ExitCode != nil || test.wantExit != nil && (result.ExitCode == nil || *result.ExitCode != *test.wantExit) {
				t.Fatalf("exit code = %v, want %v", result.ExitCode, test.wantExit)
			}
		})
	}
}

// TestStatusDoesNotReturnToSubmittedWhenANomadAllocationShowsAStart checks
// that any allocation of the run that Nomad shows started keeps the status
// running while the run is not over, including a start that Nomad no longer
// lists because Nomad keeps only the last ten events of a task.
func TestStatusDoesNotReturnToSubmittedWhenANomadAllocationShowsAStart(t *testing.T) {
	deadStarted := `{"task":{"State":"dead","Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":7}]}}`
	// More than ten task events have happened; the start is no longer listed,
	// and the end shown without it counts as the start.
	deadStartGone := `{"task":{"State":"dead","Events":[` +
		strings.Repeat(`{"Type":"Not Restarting"},`, 10) + `{"Type":"Terminated","ExitCode":7}]}}`
	for _, test := range []struct {
		name, allocations, wantStatus, wantObservation string
	}{
		{
			"a second allocation after the first one started",
			`[{"ID":"first","ClientStatus":"complete","CreateIndex":1,"ModifyIndex":2,"TaskStates":` + deadStarted + `},{"ID":"second","ClientStatus":"pending","CreateIndex":5,"ModifyIndex":4,"TaskStates":{"task":{"State":"pending"}}}]`,
			"running", outcomeObservationNomadTaskStateProjection,
		},
		{
			"a second allocation after the first task runs without events",
			`[{"ID":"first","ClientStatus":"running","CreateIndex":1,"ModifyIndex":2,"TaskStates":{"task":{"State":"running"}}},{"ID":"second","ClientStatus":"pending","CreateIndex":5,"ModifyIndex":4,"TaskStates":{"task":{"State":"pending"}}}]`,
			"running", outcomeObservationNomadTaskStateProjection,
		},
		{
			"a second allocation runs after the first one was lost before its start",
			`[{"ID":"first","ClientStatus":"lost","CreateIndex":1,"ModifyIndex":2,"TaskStates":{}},{"ID":"second","ClientStatus":"running","CreateIndex":5,"ModifyIndex":4,"TaskStates":{"task":{"State":"running"}}}]`,
			"running", outcomeObservationNomadTaskStateProjection,
		},
		{
			"the start is no longer listed after the last ten events",
			`[{"ID":"first","ClientStatus":"complete","CreateIndex":1,"ModifyIndex":2,"TaskStates":` + deadStartGone + `}]`,
			"running", outcomeObservationNomadTaskStateProjection,
		},
		{
			"an allocation that lost its contact while its task runs",
			`[{"ID":"first","ClientStatus":"lost","ModifyIndex":2,"TaskStates":{"task":{"State":"running"}}}]`,
			"running", outcomeObservationNomadTaskStateProjection,
		},
		{
			"an allocation that lost its contact before its task started",
			`[{"ID":"first","ClientStatus":"lost","ModifyIndex":2,"TaskStates":{"task":{"State":"pending","Events":[{"Type":"Received"}]}}}]`,
			"submitted", outcomeObservationNomadTaskStateProjection,
		},
		{
			"an allocation that lost its contact before it reported a task",
			`[{"ID":"first","ClientStatus":"lost","ModifyIndex":2,"TaskStates":{}}]`,
			"submitted", outcomeObservationNomadProjectedAllocation,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := Service{
				cfg: minimalLifecycleConfig(t),
				nomadClient: newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/v1/job/exec-run-0123456789abcdef":
						_, _ = w.Write([]byte(`{"ID":"exec-run-0123456789abcdef","Status":"running","ModifyIndex":10,` + testSubmitterJobMeta + `}`))
					case "/v1/job/exec-run-0123456789abcdef/allocations":
						_, _ = w.Write([]byte(test.allocations))
					default:
						t.Fatalf("unexpected Nomad request %s %s", r.Method, r.URL.Path)
					}
				})),
			}
			result, err := service.Status(testCallerContext(), "run-0123456789abcdef")
			if err != nil {
				t.Fatalf("status: %+v", err)
			}
			if result.Status != test.wantStatus || result.Terminal || result.ExitCode != nil {
				t.Fatalf("status result = %+v, want status %q terminal false", result, test.wantStatus)
			}
			if result.OutcomeEvidence.Observation != test.wantObservation {
				t.Fatalf("outcome evidence = %+v, want observation %q", result.OutcomeEvidence, test.wantObservation)
			}
		})
	}
}

// TestStatusDoesNotReturnToSubmittedAfterASecondAllocationIsPlaced checks
// that a later status answer keeps running after Nomad has placed a second
// allocation for a run whose task already started.
func TestStatusDoesNotReturnToSubmittedAfterASecondAllocationIsPlaced(t *testing.T) {
	const (
		first = `{"ID":"first","ClientStatus":"running","CreateIndex":1,"ModifyIndex":2,` +
			`"TaskStates":{"task":{"State":"running","Events":[{"Type":"Started"}]}}}`
		second = `{"ID":"second","ClientStatus":"pending","CreateIndex":5,"ModifyIndex":4,` +
			`"TaskStates":{"task":{"State":"pending"}}}`
	)
	var allocationReads atomic.Int32
	service := Service{
		cfg: minimalLifecycleConfig(t),
		nomadClient: newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/job/exec-run-0123456789abcdef":
				_, _ = w.Write([]byte(`{"ID":"exec-run-0123456789abcdef","Status":"running","ModifyIndex":10,` + testSubmitterJobMeta + `}`))
			case "/v1/job/exec-run-0123456789abcdef/allocations":
				if allocationReads.Add(1) == 1 {
					_, _ = w.Write([]byte(`[` + first + `]`))
					return
				}
				_, _ = w.Write([]byte(`[` + first + `,` + second + `]`))
			default:
				t.Fatalf("unexpected Nomad request %s %s", r.Method, r.URL.Path)
			}
		})),
	}
	before, err := service.Status(testCallerContext(), "run-0123456789abcdef")
	if err != nil {
		t.Fatalf("first status: %+v", err)
	}
	after, err := service.Status(testCallerContext(), "run-0123456789abcdef")
	if err != nil {
		t.Fatalf("second status: %+v", err)
	}
	if before.Status != "running" || after.Status != "running" || after.Terminal || after.ExitCode != nil {
		t.Fatalf("status before = %+v, after = %+v; want running both times", before, after)
	}
	if before.LifecycleProjection == after.LifecycleProjection {
		t.Fatalf("lifecycle projection did not change after the second allocation appeared: %+v", after.LifecycleProjection)
	}
}

func TestLifecycleProjectionFromNomadIsOpaqueStableAndChangeDetecting(t *testing.T) {
	projection := lifecycleProjectionFromNomad(7, 3, 19, 12)
	if projection.Source != lifecycleProjectionSourceNomad {
		t.Fatalf("expected nomad projection source, got %q", projection.Source)
	}
	assertOpaqueLifecycleProjectionRevision(t, projection.Revision)

	if same := lifecycleProjectionFromNomad(7, 3, 19, 12); projection != same {
		t.Fatalf("expected stable lifecycle projection for identical observation, got %+v and %+v", projection, same)
	}
	if changed := lifecycleProjectionFromNomad(7, 3, 20, 12); projection.Revision == changed.Revision {
		t.Fatalf("expected lifecycle projection revision to change when observation changes: %+v vs %+v", projection, changed)
	}
	if changedShape := lifecycleProjectionFromNomad(19); projection.Revision == changedShape.Revision {
		t.Fatalf("expected lifecycle projection revision to distinguish different observation inputs: %+v vs %+v", projection, changedShape)
	}
	if ambiguous := lifecycleProjectionFromNomad(12, 3); projection.Revision == lifecycleProjectionFromNomad(1, 23).Revision || projection.Revision == ambiguous.Revision {
		t.Fatalf("lifecycle projection revision collides on ambiguous index boundaries")
	}
	if lifecycleProjectionFromNomad(1, 23).Revision == lifecycleProjectionFromNomad(12, 3).Revision {
		t.Fatalf("lifecycle projection revision concatenates index sequences ambiguously")
	}
}

func TestLogsReturnsTaskStdoutFromNomad(t *testing.T) {
	service := Service{
		cfg: minimalLifecycleConfig(t),
		nomadClient: newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/job/exec-run-0123456789abcdef":
				_, _ = w.Write([]byte(`{"ID":"exec-run-0123456789abcdef","Status":"running",` + testSubmitterJobMeta + `}`))
			case "/v1/job/exec-run-0123456789abcdef/allocations":
				_, _ = w.Write([]byte(`[{"ID":"alloc-1","ClientStatus":"running","ModifyIndex":4,"TaskStates":{"task":{"State":"running"}}}]`))
			case "/v1/client/fs/logs/alloc-1":
				query := r.URL.Query()
				for key, want := range map[string]string{
					"task": "task", "follow": "false", "type": "stdout", "offset": "0", "origin": "start", "plain": "true",
				} {
					if got := query.Get(key); got != want {
						t.Fatalf("logs query %s = %q, want %q (all=%v)", key, got, want, query)
					}
				}
				_, _ = w.Write([]byte("hello from workload\n"))
			default:
				t.Fatalf("unexpected path %q", r.URL.Path)
			}
		})),
	}

	result, err := service.Logs(testCallerContext(), "run-0123456789abcdef")
	if err != nil {
		t.Fatalf("logs: %+v", err)
	}
	if string(result.Payload) != "hello from workload\n" {
		t.Fatalf("unexpected logs %q", string(result.Payload))
	}
	if result.OutcomeEvidence.Source != outcomeEvidenceSourceNomad ||
		result.OutcomeEvidence.Observation != outcomeObservationNomadTaskStdout ||
		result.OutcomeEvidence.AccessClass != outcomeAccessClassPlaintextStdout ||
		result.OutcomeEvidence.ProviderTerminalObserved == nil ||
		*result.OutcomeEvidence.ProviderTerminalObserved {
		t.Fatalf("unexpected logs outcome evidence %+v", result.OutcomeEvidence)
	}
}

func TestLogsReadinessAndFailureMappings(t *testing.T) {
	runningTask := `[{"ID":"alloc-1","ClientStatus":"running","TaskStates":{"task":{"State":"running"}}}]`
	for _, test := range []struct {
		name, allocations, wantCode, wantMessage string
		logsStatus, wantStatus                   int
	}{
		{"no allocation", `[]`, codeLogsUnavailable, "execution allocation is not ready", 0, http.StatusConflict},
		{"allocation without task state", `[{"ID":"alloc-1","ClientStatus":"running","TaskStates":{}}]`, codeLogsUnavailable, "execution allocation is not ready", 0, http.StatusConflict},
		{"task pending", `[{"ID":"alloc-1","ClientStatus":"running","TaskStates":{"task":{"State":"pending"}}}]`, codeLogsUnavailable, "execution logs are not available yet", 0, http.StatusConflict},
		{"logs not found", runningTask, codeLogsUnavailable, "execution logs are not available", http.StatusNotFound, http.StatusConflict},
		{"logs provider failure", runningTask, codeExecutionRuntimeUnavailable, "execution logs returned status 502", http.StatusBadGateway, http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := Service{
				cfg: minimalLifecycleConfig(t),
				nomadClient: newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/v1/job/exec-run-0123456789abcdef":
						_, _ = w.Write([]byte(`{"ID":"exec-run-0123456789abcdef","Status":"running","ModifyIndex":10,` + testSubmitterJobMeta + `}`))
					case "/v1/job/exec-run-0123456789abcdef/allocations":
						_, _ = w.Write([]byte(test.allocations))
					case "/v1/client/fs/logs/alloc-1":
						if test.logsStatus == 0 {
							t.Fatal("logs requested before the task was ready")
						}
						w.WriteHeader(test.logsStatus)
						_, _ = w.Write([]byte("provider body"))
					default:
						t.Fatalf("unexpected Nomad request %s %s", r.Method, r.URL.Path)
					}
				})),
			}
			result, err := service.Logs(testCallerContext(), "run-0123456789abcdef")
			if err == nil || err.Status != test.wantStatus || err.Code != test.wantCode || err.Message != test.wantMessage {
				t.Fatalf("logs error = %+v, want %d %s %q", err, test.wantStatus, test.wantCode, test.wantMessage)
			}
			if result.Payload != nil || result.OutcomeEvidence.Source != "" {
				t.Fatalf("failed logs returned a result: %+v", result)
			}
		})
	}
}

func TestNomadLifecycleReadersReportTransportErrors(t *testing.T) {
	client := &nomadClient{baseURL: &url.URL{Scheme: "https", Host: "nomad.test"}, token: testNomadToken, client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, io.ErrClosedPipe
	})}}
	check := func(name string, publicErr *Error) {
		if publicErr == nil || publicErr.Status != http.StatusServiceUnavailable || publicErr.Code != codeExecutionRuntimeUnavailable || publicErr.Message != "execution runtime is unavailable" {
			t.Fatalf("%s transport error = %+v", name, publicErr)
		}
	}
	var publicErr *Error
	_, publicErr = client.fetchJob(context.Background(), "exec-run")
	check("fetchJob", publicErr)
	_, publicErr = client.fetchProjectedAllocation(context.Background(), "exec-run")
	check("fetchProjectedAllocation", publicErr)
	_, publicErr = client.fetchTaskLogs(context.Background(), "alloc-1", nomadTaskName)
	check("fetchTaskLogs", publicErr)
	check("stopJob", client.stopJob(context.Background(), "exec-run"))
}

func TestLogsFailureRetainsResultOnlyForTerminalRun(t *testing.T) {
	const (
		terminalAllocation        = `{"ID":"alloc-1","ClientStatus":"complete","TaskStates":{"task":{"State":"dead","Events":[{"Type":"Terminated","ExitCode":0}]}}}`
		deadTaskRunningAllocation = `{"ID":"alloc-1","ClientStatus":"running","TaskStates":{"task":{"State":"dead","FinishedAt":"2026-12-23T12:00:00Z","Events":[{"Type":"Terminated","ExitCode":0}]}}}`
		runningAllocation         = `{"ID":"alloc-1","ClientStatus":"running","TaskStates":{"task":{"State":"running"}}}`
		resultContent             = "finished\n"
	)
	type logsAnswer struct {
		status             int
		cutOff             bool
		closeWithoutAnswer bool
	}
	newService := func(t *testing.T, jobStatus string, allocation string, logs logsAnswer) (*Service, executionLocator) {
		t.Helper()
		service, locator, _ := newResultTestService(t)
		custody, layout := claimTestStagingCustody(t, service.cfg.Execution.StagingRootDir, locator.RunID)
		if err := custody.writeFile("run/result/summary.txt", []byte(resultContent), stableStageFileMode); err != nil {
			t.Fatalf("write staged result: %v", err)
		}
		if err := custody.close(); err != nil {
			t.Fatalf("close staged result: %v", err)
		}
		if jobStatus == "dead" {
			writeRunEndRecord(t, layout, runEndRecordForTest(locator.RunID, "alloc-1", "0"))
		}
		service.nomadClient = newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/job/exec-" + locator.RunID:
				_, _ = w.Write([]byte(nomadJobForTest(locator, jobStatus)))
			case "/v1/job/exec-" + locator.RunID + "/allocations":
				_, _ = w.Write([]byte("[" + allocation + "]"))
			case "/v1/client/fs/logs/alloc-1":
				switch {
				case logs.closeWithoutAnswer:
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Errorf("hijack Nomad log connection: %v", err)
						return
					}
					_ = conn.Close()
				case logs.cutOff:
					w.Header().Set("Content-Length", "100")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("cut off"))
				case logs.status != 0:
					http.Error(w, "synthetic log failure", logs.status)
				default:
					t.Fatal("unexpected logs request")
				}
			default:
				t.Fatalf("unexpected path %q", r.URL.Path)
			}
		}))
		return service, locator
	}
	wantErr := &Error{Status: http.StatusConflict, Code: codeLogsUnavailable, Message: "execution logs are not available"}
	runtimeUnavailable := func(message string) *Error {
		return &Error{Status: http.StatusServiceUnavailable, Code: codeExecutionRuntimeUnavailable, Message: message}
	}

	statusService, statusLocator := newService(t, "dead", terminalAllocation, logsAnswer{})
	if status, err := statusService.Status(testCallerContext(), statusLocator.RunID); err != nil || !status.Terminal {
		t.Fatalf("terminal status: status=%+v err=%+v", status, err)
	}
	statusBundle, ok, readErr := statusService.readRetainedResultBundle(statusLocator, testRunSubmitter)
	if readErr != nil || !ok {
		t.Fatalf("terminal status retained no result: ok=%t err=%+v", ok, readErr)
	}
	assertRetained := func(t *testing.T, service *Service, locator executionLocator, label string) {
		t.Helper()
		bundle, ok, readErr := service.readRetainedResultBundle(locator, testRunSubmitter)
		if readErr != nil || !ok {
			t.Fatalf("%s retained no result: ok=%t err=%+v", label, ok, readErr)
		}
		if !bytes.Equal(bundle.Payload, statusBundle.Payload) {
			t.Fatalf("%s stored a different result than status", label)
		}
		if entries := readAdmissionResultBundleEntries(t, bundle.Payload); entries["summary.txt"] != resultContent {
			t.Fatalf("%s retained result entries = %v, want summary.txt=%q", label, entries, resultContent)
		}
	}

	terminalService, terminalLocator := newService(t, "dead", terminalAllocation, logsAnswer{status: http.StatusNotFound})
	_, err := terminalService.Logs(testCallerContext(), terminalLocator.RunID)
	if err == nil || *err != *wantErr {
		t.Fatalf("terminal logs failure = %+v, want %+v", err, wantErr)
	}
	assertRetained(t, terminalService, terminalLocator, "terminal logs failure")

	for _, c := range []struct {
		name       string
		allocation string
		logs       logsAnswer
		wantErr    *Error
	}{
		{"nomad_answers_500", terminalAllocation, logsAnswer{status: http.StatusInternalServerError}, runtimeUnavailable("execution logs returned status 500")},
		{"nomad_answer_cut_off", terminalAllocation, logsAnswer{cutOff: true}, runtimeUnavailable("execution logs read failed")},
		{"nomad_closes_without_answer", terminalAllocation, logsAnswer{closeWithoutAnswer: true}, runtimeUnavailable("execution runtime is unavailable")},
		{"dead_task_of_running_allocation", deadTaskRunningAllocation, logsAnswer{status: http.StatusNotFound}, wantErr},
	} {
		t.Run(c.name, func(t *testing.T) {
			service, locator := newService(t, "dead", c.allocation, c.logs)
			_, err := service.Logs(testCallerContext(), locator.RunID)
			if err == nil || *err != *c.wantErr {
				t.Fatalf("%s logs failure = %+v, want %+v", c.name, err, c.wantErr)
			}
			assertRetained(t, service, locator, c.name)
		})
	}

	runningService, runningLocator := newService(t, "running", runningAllocation, logsAnswer{status: http.StatusNotFound})
	_, err = runningService.Logs(testCallerContext(), runningLocator.RunID)
	if err == nil || *err != *wantErr {
		t.Fatalf("running logs failure = %+v, want %+v", err, wantErr)
	}
	if _, ok, readErr := runningService.readRetainedResultBundle(runningLocator, testRunSubmitter); readErr != nil || ok {
		t.Fatalf("running logs failure retained a result: ok=%t err=%+v", ok, readErr)
	}
	if _, statErr := os.Stat(runningService.retainedResultRunDir(runningLocator)); !os.IsNotExist(statErr) {
		t.Fatalf("running logs failure created a retained result directory: %v", statErr)
	}
}

func TestCancelStopsNomadJobWithoutPurge(t *testing.T) {
	service := Service{
		cfg: minimalLifecycleConfig(t),
		nomadClient: newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/v1/job/exec-run-0123456789abcdef":
				_, _ = w.Write([]byte(`{"ID":"exec-run-0123456789abcdef","Status":"running",` + testSubmitterJobMeta + `}`))
			case r.Method == http.MethodDelete && r.URL.Path == "/v1/job/exec-run-0123456789abcdef":
				if got := r.URL.Query().Get("purge"); got != "false" {
					t.Fatalf("expected purge=false on cancel, got %q", got)
				}
				_, _ = w.Write([]byte(`{"EvalID":"eval-1"}`))
			default:
				t.Fatalf("unexpected request %s %q", r.Method, r.URL.Path)
			}
		})),
	}

	result, err := service.Cancel(testCallerContext(), "run-0123456789abcdef")
	if err != nil {
		t.Fatalf("cancel: %+v", err)
	}
	if result.Status != "cancel_requested" || result.RunID != "run-0123456789abcdef" || !result.Success {
		t.Fatalf("unexpected cancel result %+v", result)
	}
	if result.OutcomeEvidence.Source != outcomeEvidenceSourceNomad ||
		result.OutcomeEvidence.Observation != outcomeObservationNomadStopAccepted ||
		result.OutcomeEvidence.ProviderTerminalObserved == nil ||
		*result.OutcomeEvidence.ProviderTerminalObserved {
		t.Fatalf("unexpected cancel outcome evidence %+v", result.OutcomeEvidence)
	}
}

func TestCancelPropagatesStopJobFailures(t *testing.T) {
	service := Service{
		cfg: minimalLifecycleConfig(t),
		nomadClient: newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/v1/job/exec-run-0123456789abcdef":
				_, _ = w.Write([]byte(`{"ID":"exec-run-0123456789abcdef","Status":"running",` + testSubmitterJobMeta + `}`))
			case r.Method == http.MethodDelete && r.URL.Path == "/v1/job/exec-run-0123456789abcdef":
				w.WriteHeader(http.StatusBadGateway)
			default:
				t.Fatalf("unexpected Nomad request %s %s", r.Method, r.URL.Path)
			}
		})),
	}
	result, err := service.Cancel(testCallerContext(), "run-0123456789abcdef")
	if err == nil || err.Status != http.StatusServiceUnavailable || err.Code != codeExecutionRuntimeUnavailable || err.Message != "execution cancel returned status 502" {
		t.Fatalf("cancel error = %+v", err)
	}
	if result.Success || result.RunID != "" || result.Status != "" || result.OutcomeEvidence.Source != "" {
		t.Fatalf("failed cancel returned a result: %+v", result)
	}
}

func TestStopJobConstructsExactNonPurgingDelete(t *testing.T) {
	for _, runID := range []string{"run-0123456789abcdef", "run-fedcba9876543210"} {
		t.Run(runID, func(t *testing.T) {
			jobID := "exec-" + runID
			response := fakeNomadResponse(http.StatusOK, []byte(`{"EvalID":"ignored"}`), int64(len(`{"EvalID":"ignored"}`)))
			probe := response.Body.(*readCloseProbe)
			client := fakeNomadClientWithResponse(t, func(request *http.Request) *http.Response {
				if request.Method != http.MethodDelete {
					t.Fatalf("cancel method = %s, want DELETE", request.Method)
				}
				wantPath := "/v1/job/" + jobID
				if request.URL.Path != wantPath || request.URL.EscapedPath() != wantPath {
					t.Fatalf("cancel path = %q escaped=%q, want %q", request.URL.Path, request.URL.EscapedPath(), wantPath)
				}
				if request.URL.RawQuery != "namespace="+nomadSubmitNamespace+"&purge=false" {
					t.Fatalf("cancel raw query = %q, want namespace=%s&purge=false", request.URL.RawQuery, nomadSubmitNamespace)
				}
				query := request.URL.Query()
				values, ok := query["purge"]
				if len(query) != 2 || !ok || len(values) != 1 || values[0] != "false" {
					t.Fatalf("cancel parsed query = %#v, want only namespace and purge=[false]", query)
				}
				if request.Body != nil {
					body, err := io.ReadAll(request.Body)
					if err != nil {
						t.Fatal(err)
					}
					if len(body) != 0 {
						t.Fatalf("cancel request body has %d bytes", len(body))
					}
				}
				return response
			})
			if publicErr := client.stopJob(context.Background(), jobID); publicErr != nil {
				t.Fatalf("stop job failed: %+v", publicErr)
			}
			if probe.reads != 0 || !probe.closed {
				t.Fatalf("status-governed cancel body reads=%d closed=%v, want 0/true", probe.reads, probe.closed)
			}
		})
	}
}

func TestStopJobStatusMappingsCloseWithoutReading(t *testing.T) {
	for _, test := range []struct {
		name       string
		status     int
		wantStatus int
		wantCode   string
	}{
		{name: "accepted", status: http.StatusOK},
		{name: "not found", status: http.StatusNotFound, wantStatus: http.StatusNotFound, wantCode: codeExecutionNotFound},
		{name: "provider unavailable", status: http.StatusBadGateway, wantStatus: http.StatusServiceUnavailable, wantCode: codeExecutionRuntimeUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := fakeNomadResponse(test.status, []byte("private-cancel-provider-body"), int64(len("private-cancel-provider-body")))
			probe := response.Body.(*readCloseProbe)
			client := fakeNomadClientWithResponse(t, func(*http.Request) *http.Response { return response })
			publicErr := client.stopJob(context.Background(), "exec-run-0123456789abcdef")
			if test.wantCode == "" {
				if publicErr != nil {
					t.Fatalf("successful stop returned %+v", publicErr)
				}
			} else if publicErr == nil || publicErr.Status != test.wantStatus || publicErr.Code != test.wantCode {
				t.Fatalf("stop error = %+v, want status=%d code=%q", publicErr, test.wantStatus, test.wantCode)
			}
			if probe.reads != 0 || !probe.closed {
				t.Fatalf("cancel response reads=%d closed=%v, want 0/true", probe.reads, probe.closed)
			}
		})
	}
}

func TestFetchJobMapsNotFoundAndFetchTaskLogsMapsConflict(t *testing.T) {
	client := newTestNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/job/missing":
			http.NotFound(w, r)
		case "/v1/client/fs/logs/alloc-1":
			http.NotFound(w, r)
		default:
			t.Fatalf("unexpected path %q", r.URL.Path)
		}
	}))

	_, err := client.fetchJob(context.Background(), "missing")
	if err == nil || err.Code != codeExecutionNotFound {
		t.Fatalf("expected execution-not-found mapping, got %+v", err)
	}

	_, err = client.fetchTaskLogs(context.Background(), "alloc-1", nomadTaskName)
	if err == nil || err.Code != codeLogsUnavailable {
		t.Fatalf("expected logs-unavailable mapping, got %+v", err)
	}
}

func TestNomadNonSuccessBodiesAreNotReadAndAreClosed(t *testing.T) {
	const marker = "private-nomad-non-success-body"
	for _, test := range []struct {
		name        string
		status      int
		invoke      func(*nomadClient) *Error
		wantStatus  int
		wantCode    string
		wantMessage string
	}{
		{
			name:   "fetch job not found",
			status: http.StatusNotFound,
			invoke: func(client *nomadClient) *Error {
				_, publicErr := client.fetchJob(context.Background(), "missing")
				return publicErr
			},
			wantStatus:  http.StatusNotFound,
			wantCode:    codeExecutionNotFound,
			wantMessage: "execution was not found",
		},
		{
			name:   "fetch job provider failure",
			status: http.StatusBadGateway,
			invoke: func(client *nomadClient) *Error {
				_, publicErr := client.fetchJob(context.Background(), "exec-run")
				return publicErr
			},
			wantStatus:  http.StatusServiceUnavailable,
			wantCode:    codeExecutionRuntimeUnavailable,
			wantMessage: "execution runtime returned status 502",
		},
		{
			name:   "task logs not found",
			status: http.StatusNotFound,
			invoke: func(client *nomadClient) *Error {
				_, publicErr := client.fetchTaskLogs(context.Background(), "alloc-1", nomadTaskName)
				return publicErr
			},
			wantStatus:  http.StatusConflict,
			wantCode:    codeLogsUnavailable,
			wantMessage: "execution logs are not available",
		},
		{
			name:   "task logs provider failure",
			status: http.StatusBadGateway,
			invoke: func(client *nomadClient) *Error {
				_, publicErr := client.fetchTaskLogs(context.Background(), "alloc-1", nomadTaskName)
				return publicErr
			},
			wantStatus:  http.StatusServiceUnavailable,
			wantCode:    codeExecutionRuntimeUnavailable,
			wantMessage: "execution logs returned status 502",
		},
		{
			name:   "allocation list not found",
			status: http.StatusNotFound,
			invoke: func(client *nomadClient) *Error {
				_, publicErr := client.fetchProjectedAllocation(context.Background(), "exec-run")
				return publicErr
			},
			wantStatus:  http.StatusServiceUnavailable,
			wantCode:    codeExecutionRuntimeUnavailable,
			wantMessage: "execution runtime returned status 404",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := fakeNomadResponse(test.status, []byte(marker), int64(len(marker)))
			probe := response.Body.(*readCloseProbe)
			client := fakeNomadClientWithResponse(t, func(*http.Request) *http.Response { return response })
			publicErr := test.invoke(client)
			if publicErr == nil || publicErr.Status != test.wantStatus || publicErr.Code != test.wantCode || publicErr.Message != test.wantMessage {
				t.Fatalf("non-success mapping = %+v, want status=%d code=%q", publicErr, test.wantStatus, test.wantCode)
			}
			if strings.Contains(publicErr.Message, marker) {
				t.Fatalf("provider body escaped into public message: %+v", publicErr)
			}
			if probe.reads != 0 || !probe.closed {
				t.Fatalf("non-success body reads=%d closed=%v, want 0/true", probe.reads, probe.closed)
			}
		})
	}
}

func TestLifecycleStructuredNomadReadersEnforceBoundedOneDocument(t *testing.T) {
	t.Run("projected allocation list", func(t *testing.T) {
		exact := paddedJSON(
			`[{"ID":"alloc-1","ClientStatus":"running","ModifyIndex":7,"TaskStates":{},"CompatibleUnknown":"`,
			`"}]`,
			int(maxDependencyJSONResponseBytes),
		)
		listResponse := fakeNomadResponse(http.StatusOK, exact, -1)
		listProbe := listResponse.Body.(*readCloseProbe)
		client := fakeNomadClientWithResponse(t, func(request *http.Request) *http.Response {
			if request.URL.Path != "/v1/job/exec-run/allocations" {
				t.Fatalf("unexpected path %q", request.URL.Path)
			}
			return listResponse
		})
		allocation, publicErr := client.fetchProjectedAllocation(context.Background(), "exec-run")
		if publicErr != nil || allocation == nil || allocation.ID != "alloc-1" || allocation.ModifyIndex != 7 {
			t.Fatalf("exact-limit compatible list failed: allocation=%+v err=%+v", allocation, publicErr)
		}
		if !listProbe.closed {
			t.Fatal("successful allocation-list response body was not closed")
		}

		tooLarge := append(append([]byte(nil), exact...), ' ')
		client = fakeNomadClientWithResponse(t, func(*http.Request) *http.Response {
			return fakeNomadResponse(http.StatusOK, tooLarge, -1)
		})
		if _, publicErr := client.fetchProjectedAllocation(context.Background(), "exec-run"); publicErr == nil {
			t.Fatal("limit-plus-one projected allocation response succeeded")
		}

		client = fakeNomadClientWithResponse(t, func(*http.Request) *http.Response {
			return fakeNomadResponse(http.StatusOK, []byte(`[] {}`), -1)
		})
		if _, publicErr := client.fetchProjectedAllocation(context.Background(), "exec-run"); publicErr == nil {
			t.Fatal("second projected-allocation JSON document succeeded")
		}

		for name, body := range map[string][]byte{
			"malformed":  []byte(`[{"ID":`),
			"wrong type": []byte(`[{"ID":7}]`),
			"trailing":   []byte(`[] trailing`),
		} {
			t.Run(name, func(t *testing.T) {
				client := fakeNomadClientWithResponse(t, func(*http.Request) *http.Response {
					return fakeNomadResponse(http.StatusOK, body, -1)
				})
				if _, publicErr := client.fetchProjectedAllocation(context.Background(), "exec-run"); publicErr == nil {
					t.Fatalf("%s projected-allocation response succeeded", name)
				}
			})
		}
	})
}

func TestStructuredNomadTransportLengthAndNonSuccessBodies(t *testing.T) {
	const providerMarker = "private-provider-body-path-uid-9123"
	for _, reader := range []struct {
		name   string
		valid  []byte
		invoke func(*nomadClient) *Error
	}{
		{
			name:  "allocation list",
			valid: []byte(`[]`),
			invoke: func(client *nomadClient) *Error {
				_, publicErr := client.fetchProjectedAllocation(context.Background(), "exec-run")
				return publicErr
			},
		},
	} {
		t.Run(reader.name, func(t *testing.T) {
			for _, test := range []struct {
				name          string
				status        int
				contentLength int64
				body          []byte
				wantRead      bool
			}{
				{name: "known oversize", status: http.StatusOK, contentLength: maxDependencyJSONResponseBytes + 1, body: reader.valid},
				{name: "fixed truncation", status: http.StatusOK, contentLength: int64(len(reader.valid) + 1), body: reader.valid, wantRead: true},
				{name: "fixed surplus", status: http.StatusOK, contentLength: int64(len(reader.valid) - 1), body: reader.valid, wantRead: true},
				{name: "non-success body", status: http.StatusBadGateway, contentLength: int64(len(providerMarker)), body: []byte(providerMarker)},
			} {
				t.Run(test.name, func(t *testing.T) {
					probe := &readCloseProbe{reader: bytes.NewReader(test.body)}
					client := fakeNomadClientWithResponse(t, func(*http.Request) *http.Response {
						return &http.Response{StatusCode: test.status, Header: make(http.Header), Body: probe, ContentLength: test.contentLength}
					})
					publicErr := reader.invoke(client)
					if publicErr == nil {
						t.Fatal("invalid transport response succeeded")
					}
					if strings.Contains(publicErr.Message, providerMarker) {
						t.Fatalf("provider body escaped into public error: %+v", publicErr)
					}
					if (probe.reads > 0) != test.wantRead {
						t.Fatalf("body reads=%d, wantRead=%v", probe.reads, test.wantRead)
					}
					if !probe.closed {
						t.Fatal("response body was not closed")
					}
				})
			}
		})
	}
}

func TestFetchJobRemainsUnboundedCompatibleAndOneDocument(t *testing.T) {
	largeValue := strings.Repeat("j", int(maxDependencyJSONResponseBytes)+1)
	body := []byte(fmt.Sprintf(`{"ID":"exec-run","Status":"running","CompatibleUnknown":true,"TaskGroups":[{"Tasks":[{"Name":"task","Env":{"LARGE":"%s"}}]}]}`, largeValue))
	if len(body) <= int(maxDependencyJSONResponseBytes) {
		t.Fatal("oversized job-summary fixture is not oversized")
	}
	largeResponse := fakeNomadResponse(http.StatusOK, body, -1)
	largeProbe := largeResponse.Body.(*readCloseProbe)
	client := fakeNomadClientWithResponse(t, func(*http.Request) *http.Response {
		return largeResponse
	})
	job, publicErr := client.fetchJob(context.Background(), "exec-run")
	if publicErr != nil || len(job.TaskGroups) != 1 || job.TaskGroups[0].Tasks[0].Env["LARGE"] != largeValue {
		t.Fatalf("valid oversized compatible job summary failed: job=%+v err=%+v", job, publicErr)
	}
	if !largeProbe.closed {
		t.Fatal("successful oversized job-summary body was not closed")
	}

	client = fakeNomadClientWithResponse(t, func(*http.Request) *http.Response {
		return fakeNomadResponse(http.StatusOK, []byte(`{"ID":"exec-run"} {}`), -1)
	})
	if _, publicErr := client.fetchJob(context.Background(), "exec-run"); publicErr == nil ||
		publicErr.Status != http.StatusServiceUnavailable || publicErr.Code != codeExecutionRuntimeUnavailable ||
		publicErr.Message != "execution runtime returned an invalid job response" {
		t.Fatalf("invalid job-summary response = %+v", publicErr)
	}
}

func TestNomadTruncatedBodiesAreRefusedByCallers(t *testing.T) {
	const jobPath = "/v1/job/exec-run-0123456789abcdef"
	const allocationsPath = jobPath + "/allocations"
	const logsPath = "/v1/client/fs/logs/alloc-1"
	jobBody := `{"ID":"exec-run-0123456789abcdef","Status":"running","ModifyIndex":10,` + testSubmitterJobMeta + `}`
	allocationsBody := `[{"ID":"alloc-1","ClientStatus":"running","ModifyIndex":2,"TaskStates":{"task":{"State":"running"}}}]`
	for _, test := range []struct {
		name, brokenPath, wantMessage string
		logs                          bool
	}{
		{"job", jobPath, "execution runtime returned an invalid job response", false},
		{"allocation list", allocationsPath, "execution runtime returned an invalid allocation response", false},
		{"logs", logsPath, "execution logs read failed", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := fakeNomadClientWithResponse(t, func(request *http.Request) *http.Response {
				if request.URL.Path == test.brokenPath {
					return truncatedNomadResponse(`{"partial":`)
				}
				switch request.URL.Path {
				case jobPath:
					return fakeNomadResponse(http.StatusOK, []byte(jobBody), int64(len(jobBody)))
				case allocationsPath:
					return fakeNomadResponse(http.StatusOK, []byte(allocationsBody), int64(len(allocationsBody)))
				case logsPath:
					return fakeNomadResponse(http.StatusOK, []byte("logs"), 4)
				default:
					t.Fatalf("unexpected Nomad request %s %s", request.Method, request.URL.Path)
					return nil
				}
			})
			service := Service{cfg: minimalLifecycleConfig(t), nomadClient: client}
			if test.logs {
				result, err := service.Logs(testCallerContext(), "run-0123456789abcdef")
				if err == nil || err.Status != http.StatusServiceUnavailable || err.Code != codeExecutionRuntimeUnavailable || err.Message != test.wantMessage {
					t.Fatalf("logs error = %+v, want 503 %s %q", err, codeExecutionRuntimeUnavailable, test.wantMessage)
				}
				if len(result.Payload) != 0 || result.OutcomeEvidence != (ExecutionOutcomeEvidence{}) {
					t.Fatalf("failed logs returned result %+v", result)
				}
				return
			}
			result, err := service.Status(testCallerContext(), "run-0123456789abcdef")
			if err == nil || err.Status != http.StatusServiceUnavailable || err.Code != codeExecutionRuntimeUnavailable || err.Message != test.wantMessage {
				t.Fatalf("status error = %+v, want 503 %s %q", err, codeExecutionRuntimeUnavailable, test.wantMessage)
			}
			if result != (ExecutionStatusResult{}) {
				t.Fatalf("failed status returned result %+v", result)
			}
		})
	}
}

func TestSuccessfulPublicTaskLogsAreOpaqueAndMayExceedTheControlLimit(t *testing.T) {
	want := bytes.Repeat([]byte{0x00, 0xff, 'x', '\n'}, int(maxDependencyJSONResponseBytes/4)+1)
	if len(want) <= int(maxDependencyJSONResponseBytes) {
		t.Fatal("public Logs fixture is not above the structured-control limit")
	}
	logsResponse := fakeNomadResponse(http.StatusOK, want, -1)
	logsProbe := logsResponse.Body.(*readCloseProbe)
	client := fakeNomadClientWithResponse(t, func(*http.Request) *http.Response {
		return logsResponse
	})
	got, publicErr := client.fetchTaskLogs(context.Background(), "alloc-1", nomadTaskName)
	if publicErr != nil {
		t.Fatalf("oversized successful public Logs failed: %+v", publicErr)
	}
	if !bytes.Equal(got.payload, want) || got.tooLong {
		t.Fatal("successful public Logs bytes changed")
	}
	if !logsProbe.closed {
		t.Fatal("successful public Logs body was not closed")
	}

	service := Service{
		cfg: minimalLifecycleConfig(t),
		nomadClient: newTestNomadClient(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
			switch request.URL.Path {
			case "/v1/job/exec-run-0123456789abcdef":
				_, _ = response.Write([]byte(`{"ID":"exec-run-0123456789abcdef","Status":"running",` + testSubmitterJobMeta + `}`))
			case "/v1/job/exec-run-0123456789abcdef/allocations":
				_, _ = response.Write([]byte(`[{"ID":"alloc-1","ClientStatus":"running","ModifyIndex":1,"TaskStates":{"task":{"State":"running"}}}]`))
			case "/v1/client/fs/logs/alloc-1":
				_, _ = response.Write(want)
			default:
				t.Fatalf("unexpected public Logs path %q", request.URL.Path)
			}
		})),
	}
	result, serviceErr := service.Logs(testCallerContext(), "run-0123456789abcdef")
	if serviceErr != nil {
		t.Fatalf("oversized successful public Logs service path failed: %+v", serviceErr)
	}
	if !bytes.Equal(result.Payload, want) {
		t.Fatal("successful public Logs service bytes changed")
	}
}

type readCloseProbe struct {
	reader *bytes.Reader
	reads  int
	closed bool
}

func (p *readCloseProbe) Read(buffer []byte) (int, error) {
	p.reads++
	return p.reader.Read(buffer)
}

func (p *readCloseProbe) Close() error {
	p.closed = true
	return nil
}

type truncatedNomadBody struct {
	data   []byte
	offset int
	closed bool
}

func (b *truncatedNomadBody) Read(p []byte) (int, error) {
	if b.offset < len(b.data) {
		n := copy(p, b.data[b.offset:])
		b.offset += n
		return n, nil
	}
	return 0, io.ErrUnexpectedEOF
}

func (b *truncatedNomadBody) Close() error {
	b.closed = true
	return nil
}

func truncatedNomadResponse(prefix string) *http.Response {
	return &http.Response{
		StatusCode:    http.StatusOK,
		Header:        make(http.Header),
		Body:          &truncatedNomadBody{data: []byte(prefix)},
		ContentLength: int64(len(prefix) + 16),
	}
}

func paddedJSON(prefix string, suffix string, size int) []byte {
	padding := size - len(prefix) - len(suffix)
	if padding < 0 {
		panic("invalid padded JSON size")
	}
	return []byte(prefix + strings.Repeat("x", padding) + suffix)
}

func fakeNomadResponse(status int, body []byte, contentLength int64) *http.Response {
	return &http.Response{
		StatusCode:    status,
		Header:        make(http.Header),
		Body:          &readCloseProbe{reader: bytes.NewReader(body)},
		ContentLength: contentLength,
	}
}

func fakeNomadClientWithResponse(t *testing.T, response func(*http.Request) *http.Response) *nomadClient {
	t.Helper()
	baseURL, err := url.Parse("http://nomad.test")
	if err != nil {
		t.Fatal(err)
	}
	return &nomadClient{
		baseURL:    baseURL,
		datacenter: "dc1",
		token:      testNomadToken,
		client: &http.Client{Transport: resolvedPlanRoundTripper(func(request *http.Request) (*http.Response, error) {
			assertNomadJobRequestAuthenticated(t, request)
			return response(request), nil
		})},
	}
}

// newTestNomadClient serves handler behind nomadAccessControlTestHandler, an
// ACL-enabled Nomad stand-in that also checks every job request's token and
// namespace.
func newTestNomadClient(t *testing.T, handler http.Handler) *nomadClient {
	t.Helper()

	return newUnwrappedTestNomadClient(t, nomadAccessControlTestHandler(t, handler))
}

// newUnwrappedTestNomadClient serves handler as the whole Nomad, including
// the access-control endpoints, over HTTPS with a pinned test certificate;
// the client uses ES's own TLS configuration and transport.
func newUnwrappedTestNomadClient(t *testing.T, handler http.Handler) *nomadClient {
	t.Helper()

	pki := newTestNomadPKI(t)
	certificate, pin := pki.serverCert(t, testNomadServerCertOptions{})
	server := startTestNomadTLSServer(t, handler, certificate, 0)
	return newTLSTestNomadClient(t, testNomadTLSConfigFor(server, pki, pin))
}

func minimalLifecycleConfig(t *testing.T) esconfig.Config {
	t.Helper()

	return esconfig.Config{
		Execution: esconfig.ExecutionConfig{
			StagingRootDir: t.TempDir(),
			ResultsRootDir: t.TempDir(),
		},
	}
}

func assertOpaqueLifecycleProjectionRevision(t *testing.T, revision string) {
	t.Helper()

	if revision == "" {
		t.Fatal("expected non-empty lifecycle projection revision")
	}
	if !opaqueLifecycleProjectionRevisionPattern.MatchString(revision) {
		t.Fatalf("expected opaque hex lifecycle projection revision, got %q", revision)
	}
	for _, forbidden := range []string{
		"nomad-index",
		"exec-run",
		"alloc-",
		"task",
		":",
		"/",
	} {
		if strings.Contains(revision, forbidden) {
			t.Fatalf("expected lifecycle projection revision to omit %q, got %q", forbidden, revision)
		}
	}
}
