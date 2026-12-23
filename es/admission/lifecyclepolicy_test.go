package admission

import "testing"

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
}

func TestResolveExecutionLocatorRejectsInvalidRunID(t *testing.T) {
	if _, err := resolveExecutionLocator("not-a-run-id"); err == nil || err.Code != codeInvalidRunID {
		t.Fatalf("expected invalid run id error, got %v", err)
	}
}

func TestCurrentLifecycleProjectionPolicySelectsAllocation(t *testing.T) {
	for _, tc := range []struct {
		name            string
		allocations     []nomadAllocation
		wantID          string
		wantOthersEnded bool
	}{
		{"one that runs", []nomadAllocation{{ID: "a", ClientStatus: "running", ModifyIndex: 3}}, "a", true},
		{"one that is lost", []nomadAllocation{{ID: "a", ClientStatus: "lost", ModifyIndex: 3}}, "a", true},
		{"all ended: the latest", []nomadAllocation{
			{ID: "older", ClientStatus: "complete", ModifyIndex: 2},
			{ID: "newest", ClientStatus: "failed", ModifyIndex: 7},
			{ID: "middle", ClientStatus: "complete", ModifyIndex: 5},
		}, "newest", true},
		{"a lost one before a later one that ended", []nomadAllocation{
			{ID: "ended", ClientStatus: "failed", ModifyIndex: 9},
			{ID: "lost", ClientStatus: "lost", ModifyIndex: 4},
		}, "lost", true},
		{"an unknown one before a later one that ended", []nomadAllocation{
			{ID: "unknown", ClientStatus: "unknown", ModifyIndex: 4},
			{ID: "ended", ClientStatus: "complete", ModifyIndex: 9},
		}, "unknown", true},
		{"a pending one before a later one that ended", []nomadAllocation{
			{ID: "ended", ClientStatus: "complete", ModifyIndex: 9},
			{ID: "pending", ClientStatus: "pending", ModifyIndex: 4},
		}, "pending", true},
		{"a lost one whose client reported the end is an ended one", []nomadAllocation{
			{ID: "running", ClientStatus: "running", ModifyIndex: 4},
			{ID: "lost", ClientStatus: "lost", ModifyIndex: 9, TaskStates: map[string]nomadTaskState{nomadTaskName: {State: "dead"}}},
		}, "running", true},
		{"two that have not ended: the latest, and another is open", []nomadAllocation{
			{ID: "lost", ClientStatus: "lost", ModifyIndex: 4},
			{ID: "ended", ClientStatus: "complete", ModifyIndex: 9},
			{ID: "running", ClientStatus: "running", ModifyIndex: 6},
		}, "running", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selected, othersEnded, ok := currentLifecycleProjectionPolicy{}.selectAllocation(tc.allocations)
			if !ok || selected.ID != tc.wantID || othersEnded != tc.wantOthersEnded {
				t.Fatalf("selected %+v, othersEnded=%v, ok=%v; want %q, othersEnded=%v", selected, othersEnded, ok, tc.wantID, tc.wantOthersEnded)
			}
		})
	}
	if selected, othersEnded, ok := (currentLifecycleProjectionPolicy{}).selectAllocation(nil); ok || othersEnded || selected.ID != "" {
		t.Fatalf("no allocation: selected %+v, othersEnded=%v, ok=%v", selected, othersEnded, ok)
	}
}
