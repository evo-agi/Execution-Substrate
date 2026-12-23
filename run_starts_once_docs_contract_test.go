package executionsubstrate_test

import (
	"strings"
	"testing"
)

// A run's workload starts at most once, although Nomad can start the run's
// container again without asking ES, and an allocation that Nomad reports
// `lost` has not ended (backlog RUN-START-ONCE and LOST-ALLOC). These pins
// hold both rules where the documents state them, and the names the rules
// give against the code.
func TestRunStartsOnceAndLostIsNoEndAreDocumented(t *testing.T) {
	document := mustRead(t, ".docs/execution_lifecycle/contracts.md")

	assertContainsAll(t, "status contract", compactDocSection(t, document, "## 7. Status contract", "## 8. Logs contract"),
		"- If the job exists but no allocation is yet selected, status still succeeds with `status = \"submitted\"`. - While an allocation of the run has not ended (section 12), status returns `status = \"running\"`. - Once the run is over (section 12), status returns `status = \"terminal\"`.",
		"failure is expressed through terminal state plus `exit_code` when available. A status that is not terminal has no `exit_code`.",
		"- `exit_code` `125` says that the runtime started the run's container again and that this start ran nothing (section 12A), unless the workload itself exited with `125`.")
	assertContainsAll(t, "logs contract", compactDocSection(t, document, "## 8. Logs contract", "## 9. Result contract"),
		"- If logs observes that the run is over (section 12), ES first attempts idempotent retention of any files under `/execution/run/result`.",
		"- Lookup through one allocation only is a bounded rule.")

	selection := compactDocSection(t, document, "## 12. Allocation-selection contract", "## 12A. One start per run")
	assertContainsAll(t, "allocation-selection contract", selection,
		"- An allocation has ended when Nomad reports its client status as `complete` or `failed`, or its task as `dead`. The client statuses `lost` and `unknown` are not an end: Nomad has no contact with the client that runs the allocation, the workload may still be running, and the client reports how it ended once it is back.",
		"- A run is over when every one of its allocations has ended. Nomad reports a job as `dead` as soon as it accepts a stop, so the job's status decides only for a run that has no allocation.",
		"- ES uses one explicit internal projected-allocation policy that selects one allocation for detailed status/log lookup: an allocation that has not ended before one that has, and then the latest by `ModifyIndex`.",
		"- Status, logs and result use the same rule for when a run is over, and ES retains no result before.",
		"- A run whose client does not come back stays `running` until Nomad removes the job; after that, ES answers `execution_not_found`.",
		"- This rule is valid only because a run's workload starts at most once (section 12A), so at most one of its allocations ran it. When every allocation has ended, the latest can be one that ran nothing.")

	oneStart := compactDocSection(t, document, "## 12A. One start per run", "## 13. Failure and status-code matrix")
	assertContainsAll(t, "one start per run", oneStart,
		"- The workload of a run starts at most once. ES checks trust when it admits a run, not when the runtime starts the run's container.",
		"- The runtime can start that container again without asking ES, although ES's jobs set restart and reschedule attempts to `0`. Nomad does so when its host lost power and it cannot attach to the container again, when it replaces an allocation whose client it lost contact with, and when an operator restarts or stops the allocation.",
		"- The runtime supervisor, the container's first process, therefore records the start before it changes anything of the run: it creates the empty file `run-started` in the run's `platform` folder, which the workload cannot write, and syncs the file and the folder to stable storage. Only then does it prepare the run's folders and start the workload.",
		"- When something already has that name, the supervisor starts nothing, changes nothing the first start left behind, and exits with code `125`.",
		"- When it cannot create or sync the file, it starts nothing and exits with code `1`.",
		"- Exit code `125` does not say how the first start ended, and a workload can exit with `125` itself.",
		"- A start that ended after the file was written and before the workload started, for example in a power cut, also used up the run. To run the workload then, submit a new run, which ES admits anew.",
		"- It sets no limit on the time between a run's admission and its first start: Nomad can hold a job until a client can run it.",
		"- It does not cover a run that an ES without this rule submitted.")
	guard := mustRead(t, "es/runtimehelper/run_started.go") + mustRead(t, "es/runtimehelper/supervisor.go")
	for _, fact := range []string{`runStartedFileName = "run-started"`, "runStartedAgainExit            = 125"} {
		if !strings.Contains(guard, fact) {
			t.Fatalf("the runtime supervisor no longer holds %q, which section 12A of the contracts names", fact)
		}
	}

	assertContainsAll(t, "lifecycle design", compactText(mustRead(t, ".docs/execution_lifecycle/design.md")),
		"- A run's workload starts at most once. Nomad can start the run's container again without asking ES, so the runtime supervisor, not the job's restart settings, enforces this ([contracts](contracts.md) section 12A).",
		"- The current slice assumes one meaningful allocation per execution: the one that ran the workload.",
		"selects one allocation for detailed status/log lookup only, and counts a run as over when every one of its allocations has ended ([contracts](contracts.md) section 12);",
		"- Projected-allocation selection is coherent only because a run's workload starts at most once.",
		"- Single-allocation lifecycle projection")
	implementation := compactText(mustRead(t, ".docs/execution_lifecycle/implementation.md"))
	assertContainsAll(t, "lifecycle implementation", implementation,
		"- `fetchProjectedAllocation` reads the job's allocations, applies the explicit current projected-allocation policy (`selectAllocation`), and says whether the run is over: whether `nomadAllocation.ended` holds for every allocation.",
		"- If the run is over, attempt result retention after fetching stdout; leave staging retained regardless of the result attempt.",
		"- `selectAllocation` is the only allocation-selection logic in the current implementation.",
		"- restart attempts: `0` - reschedule attempts: `0` - Neither setting keeps Nomad from starting the run's container again. `claimOnlyStart` (`es/runtimehelper/run_started.go`), which the runtime supervisor calls before `prepareRuntimeFilesystem`, keeps such a start from running the workload ([contracts](contracts.md) section 12A).",
		"and one allocation that runs the workload in the current slice.",
		"- `Logs` attempts retention whenever it observes that the run is over.",
		"- Allocation selection is simple and coherent only because a run's workload starts at most once.",
		"- Log retrieval is a minimal single-allocation stdout path.",
		"Its field inventory fixes current public execution JSON and only the seven Nomad decode shapes and fields production consumes.",
		"- Allocation selection path",
		"- `es/app/run_starts_once_integration_test.go` makes a real Nomad start a run's container again in three ways (Nomad and its helpers killed and the container gone, as after a power cut; an allocation restart; an allocation stop, which Nomad answers with a new allocation) and confirms that the workload started once, that its files are unchanged, and that ES reports the run as terminal with a nonzero exit code.",
		"- `es/admission/run_ended_test.go` confirms that status, logs and result agree on when a run is over, for allocations that run, have ended, or are `lost` or `unknown`, and that no result is retained before.")
	assertContainsAll(t, "bounded slice rules and reopened seams", compactText(document),
		"it does not change ES's internal allocation-selection rule (section 12).",
		"or the current allocation-selection rule public contract.",
		"- Allocation selection is a slice rule, not a general lifecycle model.",
		"- Logs are a minimal single-allocation stdout contract.",
		"- Allocation selection - Runtime identity reserved-path conventions")
	assertContainsAll(t, "plan of the redesign", compactText(mustRead(t, "PLANS.md")),
		"- the single-allocation projection rule, stdout-only log retrieval,")
	assertContainsAll(t, "admission model", compactText(mustRead(t, ".docs/execution_lifecycle/es_execution_admission_model.md")),
		"and single-allocation selection remain active current-slice lookup mechanics")
	assertContainsAll(t, "system overview of the lifecycle", compactText(mustRead(t, ".docs/system_overview/contracts.md")),
		"- ES uses one explicit projected-allocation policy, and a run is `terminal` only once every one of its allocations has ended: an allocation that Nomad reports `lost` has not (`.docs/execution_lifecycle/contracts.md` section 12)",
		"- a run's workload starts at most once, also when Nomad starts the run's container again (`.docs/execution_lifecycle/contracts.md` section 12A)",
		"- single-allocation projection, stdout-only log retrieval,")

	for _, path := range []string{
		"PLANS.md",
		".docs/execution_lifecycle/contracts.md",
		".docs/execution_lifecycle/design.md",
		".docs/execution_lifecycle/implementation.md",
		".docs/execution_lifecycle/es_execution_admission_model.md",
		".docs/system_overview/contracts.md",
	} {
		assertContainsNone(t, path, strings.ToLower(compactText(mustRead(t, path))),
			"latest-allocation",
			"latest-`modifyindex`",
			"latest nomad allocation")
	}
}
