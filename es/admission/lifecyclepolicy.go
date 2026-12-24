package admission

// currentLifecycleProjectionPolicy keeps the current bounded Nomad-backed
// lifecycle rules explicit in one place instead of letting them drift through
// ad hoc helpers.
type currentLifecycleProjectionPolicy struct{}

// projectAllocations picks the allocation that status, logs and result answer
// from; nil when there is none. A run can have more than one: Nomad places a
// new allocation when it lost contact with the client that runs the first,
// although ES's jobs allow no reschedule. The allocation that holds the run's
// one start did the work, so it goes first, however late Nomad changed another
// one. Two can seem to hold it while Nomad has not yet reported that the later
// one was refused, and none seems to when the workload itself exited with the
// code of a refusal: then the one created first of those that started did the
// work. When none started, the one created last goes first. Once the run is
// over, the supervisor's record names the allocation that did the work, and
// observeRun goes by that.
func (currentLifecycleProjectionPolicy) projectAllocations(allocations []nomadAllocation) *projectedAllocation {
	if len(allocations) == 0 {
		return nil
	}
	projected := &projectedAllocation{nomadAllocation: allocations[0], allDone: true, allEnded: true, shown: allocations}
	for _, allocation := range allocations {
		if allocation.answersBefore(projected.nomadAllocation) {
			projected.nomadAllocation = allocation
		}
		projected.allDone = projected.allDone && allocation.done()
		projected.allEnded = projected.allEnded && allocation.TaskStates[nomadTaskName].endSeen()
		projected.modifiedAt = max(projected.modifiedAt, allocation.ModifyIndex)
	}
	return projected
}

func (allocation nomadAllocation) answersBefore(other nomadAllocation) bool {
	if has := allocation.hasTheStart(); has != other.hasTheStart() {
		return has
	}
	started := allocation.showsAStart()
	if started != other.showsAStart() {
		return started
	}
	if started {
		return allocation.CreateIndex < other.CreateIndex
	}
	return allocation.CreateIndex > other.CreateIndex
}
