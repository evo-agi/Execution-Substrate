package admission

import (
	"net/http"
	"testing"
)

func TestResolveExecutionLocatorTrimsAndDerivesCurrentJobID(t *testing.T) {
	locator, err := resolveExecutionLocator("  run-deadbeefdeadbeef  ")
	if err != nil {
		t.Fatalf("resolve execution locator: %v", err)
	}
	if locator.RunID != "run-deadbeefdeadbeef" {
		t.Fatalf("expected trimmed run id, got %q", locator.RunID)
	}
	if locator.JobID() != "exec-run-deadbeefdeadbeef" {
		t.Fatalf("expected current derived job id, got %q", locator.JobID())
	}
	direct := newExecutionLocatorFromRunID("  run-deadbeefdeadbeef  ")
	if direct.RunID != "run-deadbeefdeadbeef" || direct.JobID() != "exec-run-deadbeefdeadbeef" {
		t.Fatalf("expected the locator constructor to trim and derive the job id, got %+v", direct)
	}
}

func TestResolveExecutionLocatorRejectsInvalidRunID(t *testing.T) {
	for _, runID := range []string{
		"not-a-run-id", "run-0123456789abcde", "run-0123456789abcdef0", "RUN-0123456789abcdef",
		"run-0123456789ABCDEF", "xrun-0123456789abcdef", "run-0123456789abcdefx",
	} {
		t.Run(runID, func(t *testing.T) {
			locator, err := resolveExecutionLocator(runID)
			if err == nil || err.Status != http.StatusBadRequest || err.Code != codeInvalidRunID || err.Message != "run_id is invalid" {
				t.Fatalf("invalid run id %q resolved to %+v, %+v", runID, locator, err)
			}
			if locator != (executionLocator{}) {
				t.Fatalf("invalid run id %q returned locator %+v", runID, locator)
			}
		})
	}
}

func TestNewExecutionLocatorGeneratesValidRunIDs(t *testing.T) {
	locator, err := newExecutionLocator()
	if err != nil {
		t.Fatalf("new execution locator: %v", err)
	}
	if !runIDPattern.MatchString(locator.RunID) || locator.JobID() != "exec-"+locator.RunID {
		t.Fatalf("generated locator %+v does not match the run id and job id contract", locator)
	}
}

func TestCurrentLifecycleProjectionPolicySelectsAllocation(t *testing.T) {
	task := func(state string, events ...nomadTaskEvent) map[string]nomadTaskState {
		return map[string]nomadTaskState{nomadTaskName: {State: state, Events: events}}
	}
	started := nomadTaskEvent{Type: "Started"}
	endedWith := func(code int) nomadTaskEvent { return nomadTaskEvent{Type: "Terminated", ExitCode: code} }
	for _, tc := range []struct {
		name        string
		allocations []nomadAllocation
		wantID      string
		wantAllDone bool
	}{
		{"one that runs", []nomadAllocation{{ID: "a", ClientStatus: "running", ModifyIndex: 3}}, "a", false},
		{"one that Nomad is done with", []nomadAllocation{{ID: "a", ClientStatus: "complete", ModifyIndex: 3}}, "a", true},
		{"none started: the one created last", []nomadAllocation{
			{ID: "older", ClientStatus: "complete", CreateIndex: 2, ModifyIndex: 9},
			{ID: "newest", ClientStatus: "failed", CreateIndex: 7, ModifyIndex: 7},
			{ID: "middle", ClientStatus: "complete", CreateIndex: 5, ModifyIndex: 8},
		}, "newest", true},
		{"the one that did the work, not the refused one that Nomad changed last", []nomadAllocation{
			{ID: "refused", ClientStatus: "failed", CreateIndex: 5, ModifyIndex: 9, TaskStates: task("dead", started, endedWith(125))},
			{ID: "worked", ClientStatus: "complete", CreateIndex: 2, ModifyIndex: 6, TaskStates: task("dead", started, endedWith(0))},
		}, "worked", true},
		{"the one that did the work, although it was created last", []nomadAllocation{
			{ID: "worked", ClientStatus: "complete", CreateIndex: 7, ModifyIndex: 8, TaskStates: task("dead", started, endedWith(0))},
			{ID: "refused", ClientStatus: "failed", CreateIndex: 2, ModifyIndex: 9, TaskStates: task("dead", started, endedWith(125))},
		}, "worked", true},
		{"the lost one that did the work, while the next one starts", []nomadAllocation{
			{ID: "next", ClientStatus: "running", CreateIndex: 5, ModifyIndex: 9, TaskStates: task("running", started)},
			{ID: "lost", ClientStatus: "lost", CreateIndex: 2, ModifyIndex: 6, TaskStates: task("running", started)},
		}, "lost", false},
		{"the one that did the work, while the next one waits", []nomadAllocation{
			{ID: "worked", ClientStatus: "complete", CreateIndex: 2, ModifyIndex: 6, TaskStates: task("dead", started, endedWith(0))},
			{ID: "next", ClientStatus: "pending", CreateIndex: 5, ModifyIndex: 9},
		}, "worked", false},
		{"the one whose task was started again in place and refused", []nomadAllocation{
			{ID: "refused", ClientStatus: "failed", CreateIndex: 1, ModifyIndex: 9, TaskStates: task("dead", started, endedWith(125))},
			{ID: "worked", ClientStatus: "failed", CreateIndex: 2, ModifyIndex: 6, TaskStates: task("dead", started, started, endedWith(125))},
		}, "worked", true},
		{"one that started, not one that never did", []nomadAllocation{
			{ID: "never", ClientStatus: "complete", CreateIndex: 2, ModifyIndex: 6},
			{ID: "started", ClientStatus: "failed", CreateIndex: 5, ModifyIndex: 5, TaskStates: task("dead", started, endedWith(125))},
			{ID: "never either", ClientStatus: "complete", CreateIndex: 7, ModifyIndex: 9},
		}, "started", true},
		{"a workload that itself ended with 125, not the refused start after it", []nomadAllocation{
			{ID: "refused", ClientStatus: "failed", CreateIndex: 5, ModifyIndex: 9, TaskStates: task("dead", started, endedWith(125))},
			{ID: "worked", ClientStatus: "failed", CreateIndex: 2, ModifyIndex: 6, TaskStates: task("dead", started, endedWith(125))},
		}, "worked", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for range tc.allocations {
				// The order of Nomad's list decides nothing.
				tc.allocations = append(tc.allocations[1:], tc.allocations[0])
				var modifiedAt uint64
				for _, allocation := range tc.allocations {
					modifiedAt = max(modifiedAt, allocation.ModifyIndex)
				}
				projected := currentLifecycleProjectionPolicy{}.projectAllocations(tc.allocations)
				if projected == nil || projected.ID != tc.wantID || projected.allDone != tc.wantAllDone || projected.modifiedAt != modifiedAt {
					t.Fatalf("projected %+v; want %q, all done=%v, modified at %d", projected, tc.wantID, tc.wantAllDone, modifiedAt)
				}
			}
		})
	}
	if projected := (currentLifecycleProjectionPolicy{}).projectAllocations(nil); projected != nil {
		t.Fatalf("no allocation: projected %+v", projected)
	}
}
