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

func TestCurrentLifecycleProjectionPolicySelectsLatestModifyIndex(t *testing.T) {
	selected, ok := currentLifecycleProjectionPolicy{}.selectAllocation([]nomadAllocationListEntry{
		{ID: "alloc-older", ModifyIndex: 2},
		{ID: "alloc-newest", ModifyIndex: 7},
		{ID: "alloc-middle", ModifyIndex: 5},
	})
	if !ok {
		t.Fatalf("expected a selected allocation")
	}
	if selected.ID != "alloc-newest" {
		t.Fatalf("expected latest allocation, got %+v", selected)
	}
}
