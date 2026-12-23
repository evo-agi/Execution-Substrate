package admission

import "sort"

// currentLifecycleProjectionPolicy keeps the current bounded Nomad-backed
// lifecycle rules explicit in one place instead of letting them drift through
// ad hoc helpers.
type currentLifecycleProjectionPolicy struct{}

// selectAllocation picks the allocation that status, logs and result answer
// from. A run can have more than one: Nomad places a new allocation when it
// lost contact with the client that runs the first, although ES's jobs allow
// no reschedule. An allocation that has not ended goes before one that has,
// and then the most recently modified one goes first. othersEnded says that
// every allocation except the selected one has ended.
func (currentLifecycleProjectionPolicy) selectAllocation(allocations []nomadAllocation) (selected nomadAllocation, othersEnded bool, ok bool) {
	if len(allocations) == 0 {
		return nomadAllocation{}, false, false
	}

	sort.SliceStable(allocations, func(i, j int) bool {
		if iEnded, jEnded := allocations[i].ended(), allocations[j].ended(); iEnded != jEnded {
			return jEnded
		}
		return allocations[i].ModifyIndex > allocations[j].ModifyIndex
	})
	return allocations[0], len(allocations) == 1 || allocations[1].ended(), true
}
