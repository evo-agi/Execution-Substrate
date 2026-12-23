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
		"- If the job exists but no allocation is yet selected, status still succeeds with `status = \"submitted\"`. - While Nomad shows an allocation of the run and the run is not over (section 12), status returns `status = \"running\"`. - Once the run is over (section 12), status returns `status = \"terminal\"`.",
		"failure is expressed through terminal state plus `exit_code` when available. A status that is not terminal has no `exit_code`.",
		"- `exit_code` `125` says that the runtime started the run's container again, that this start ran nothing (section 12A), and that Nomad does not know how the start before it ended, unless the workload itself exited with `125`. - `exit_code` `123` says that the run's first start came too late and ran nothing (section 12A), unless the workload itself exited with `123`.")
	assertContainsAll(t, "status contract's bounded slice", compactDocSection(t, document, "## 7. Status contract", "## 8. Logs contract"),
		"- The projected-allocation list response uses the 256 KiB one-document compatible JSON boundary. Unknown provider fields remain accepted; non-success bodies are not read for diagnostics.")
	assertContainsAll(t, "failure matrix", compactDocSection(t, document, "## 13. Failure and status-code matrix", "## 14. Runtime identity and lifecycle edge"),
		"| Nomad unavailable or malformed runtime response, or a run folder ES needs and cannot read (section 12) | `status`, `logs`, `result` when it still needs terminal lookup, `cancel`, and submit runtime path | `503` |")
	assertContainsAll(t, "logs contract", compactDocSection(t, document, "## 8. Logs contract", "## 9. Result contract"),
		"- If logs observes that the run is over (section 12), ES first attempts idempotent retention of any files under `/execution/run/result`.",
		"- Lookup through one allocation only is a bounded rule.")

	selection := compactDocSection(t, document, "## 12. Allocation-selection contract", "## 12A. One start per run")
	assertContainsAll(t, "allocation-selection contract", selection,
		"- An allocation has ended when Nomad reports its client status as `complete` or `failed`, or its task as `dead`, and Nomad saw its task end. Nomad did not see that when it started the task and reports no termination of it after its last start, or reports one with exit code `0` and an error, whatever the error. It may then have lost its connection to Docker, and the workload may still be running or may have ended with another exit code.",
		"- The client statuses `lost` and `unknown` are not an end either: Nomad has no contact with the client that runs the allocation, the workload may still be running, and the client reports how it ended once it is back.",
		"- A run is over when its job is `dead` and every one of its allocations has ended. It takes both: Nomad reports a job as `dead` as soon as it accepts a stop, while the workload can still run, and Nomad can still place an allocation while the job is not `dead`. ES reads the job before the allocations, because Nomad places none for a job that is `dead`.",
		"- ES uses one explicit internal projected-allocation policy that selects one allocation for detailed status/log lookup: the one that holds the run's one start, which is a start that the runtime supervisor did not refuse (section 12A), however late Nomad changed another one. Nomad keeps only the last ten events of a task, so an end that it shows without a start counts as a start too. When that does not name one allocation, ES takes the one created first of those that started, and when none started, the one created last.",
		"- Current logs and detailed status fields are derived from that selected allocation.",
		"- Status, logs and result use the same rule for when a run is over, and ES retains no result before.",
		"- Nomad removes the allocations of a stopped job before the job itself, also one that had not ended. So when Nomad shows no allocation that holds the run's one start, ES looks into the run's folder before it calls the run over. When the supervisor recorded a start there and no end, or the folder is gone, the workload may still be running, and ES answers `execution_not_found`, as it does once Nomad has removed the job. When ES cannot read the folder, it answers `execution_runtime_unavailable`.",
		"- A run whose client does not come back, or whose task's end Nomad did not see, stays `running` until Nomad removes it, also when its workload has ended since. So does a run that lost a process to its memory limit and then ended with `0`, because Nomad reports that end with an error. Nomad removes only a job that is `dead`, so the caller must cancel a run that still waits for its client. After that, ES answers `execution_not_found`.",
		"- That allocation-selection rule does not define public `lifecycle_projection.revision` semantics or a scheduler ordering promise.",
		"- This rule is valid only because a run's workload starts at most once (section 12A), so at most one of its allocations ran it.",
		"- It is not a general multi-allocation lifecycle model.",
		"- If multiple meaningful allocations become normal, this rule must be revisited explicitly before contract changes land.")

	oneStart := compactDocSection(t, document, "## 12A. One start per run", "## 13. Failure and status-code matrix")
	assertContainsAll(t, "one start per run", oneStart,
		"- The workload of a run starts at most once. ES checks trust when it admits a run, not when the runtime starts the run's container.",
		"- The runtime can start that container again without asking ES, although ES's jobs set restart and reschedule attempts to `0`. Nomad does so when its host lost power and it cannot attach to the container again, when it replaces an allocation whose client it lost contact with, and when an operator restarts or stops the allocation.",
		"- The runtime supervisor, the container's first process, therefore records the start before it changes anything of the run: it creates the empty file `run-started` in the run's `platform` folder, which the workload cannot write, and syncs the file and the folder to stable storage. Only then does it prepare the run's folders and start the workload.",
		"- When something already has that name, the supervisor starts nothing, changes nothing the first start left behind, and exits with code `125`.",
		"- A run can start only within one hour of its admission. Nomad can hold a job for much longer until a client is there and has the memory and CPU for it, and nothing sees a revocation in between. The supervisor compares the host's clock with the modification time of its own program, which ES writes for each run before the last trust check of the admission. When more than an hour has passed, or the clock is more than a minute behind that time, it starts nothing and exits with code `123`. It has recorded the start by then, so the run never starts later.",
		"- When it cannot create or sync the file, or read that time, it starts nothing and exits with code `1`. The file can exist all the same, and a later start then exits with `125` although the workload never ran.",
		"- ES syncs every file and folder it staged for the run to stable storage before it hands the run to Nomad, so a start after a power cut finds its inputs whole.",
		"- Exit code `125` does not say how the first start ended, and a workload can exit with `123` or `125` itself. When a workload exits with `125` and the supervisor cannot record its end, the supervisor exits with `1`, so that ES does not take the run's one start for a refused one.",
		"- A start that ended after the file was written and before the workload started, for example in a power cut, also used up the run. To run the workload then, submit a new run, which ES admits anew.",
		"- The hour limits when a run can start. It stops no run that has started. It holds only as far as the host's clock is right: on a host whose clock stood still or was set back, a run can start later.",
		"- It does not cover a run that an ES without this rule submitted.")
	for path, facts := range map[string][]string{
		"es/internal/runstart/runstart.go": {`FileName = "run-started"`, "StartedAgainExit = 125"},
		"es/runtimehelper/supervisor.go":   {"runStartedLateExit = 123"},
		"es/runtimehelper/run_started.go":  {"firstStartLimit = time.Hour", "admissionAhead = time.Minute"},
	} {
		assertContainsAll(t, path+", whose names and limits section 12A of the contracts gives", compactText(mustRead(t, path)), facts...)
	}

	assertContainsAll(t, "lifecycle design", compactText(mustRead(t, ".docs/execution_lifecycle/design.md")),
		"Submit registration and the projected-allocation list use the existing 256 KiB acquisition boundary and exactly one unknown-field-compatible JSON document.",
		"- A run's workload starts at most once. Nomad can start the run's container again without asking ES, so the runtime supervisor, not the job's restart settings, enforces this ([contracts](contracts.md) section 12A).",
		"- The current slice assumes one meaningful allocation per execution: the one that ran the workload.",
		"selects one allocation for detailed status/log lookup only, and counts a run as over when its job is `dead` and every one of its allocations has ended ([contracts](contracts.md) section 12);",
		"- Projected-allocation selection is coherent only because a run's workload starts at most once.",
		"- Single-allocation lifecycle projection")
	implementation := compactText(mustRead(t, ".docs/execution_lifecycle/implementation.md"))
	assertContainsAll(t, "lifecycle implementation", implementation,
		"- `observeRun` reads the job's allocations, with one request and after `fetchJob`, applies the explicit current projected-allocation policy (`projectAllocations`), and says whether the run is over: whether the job is `dead` and `nomadAllocation.ended` holds for every allocation ([contracts](contracts.md) section 12).",
		"- When the run is over by that rule and Nomad shows no allocation that holds the run's one start, `observeRun` asks `workloadMayRun`, which looks for `run-started` and `ownership-normalization.json` in the run's `platform` folder. A start without an end, or a folder that is gone, answers `404 execution_not_found`.",
		"- Every staged file is synced to stable storage as it is written, and that revalidation syncs every directory and then the staging root itself. A failed sync refuses the handoff like a failed check.",
		"Structured Nomad registration and projected-allocation-list responses use the existing 256 KiB control-JSON boundary and exactly one compatible JSON document. Unknown provider fields remain accepted, and non-success bodies are neither consumed into public errors nor ordinary logs.",
		"- If the run is over, attempt result retention after fetching stdout; leave staging retained regardless of the result attempt.",
		"- `projectAllocations` is the only allocation-selection logic in the current implementation.",
		"- restart attempts: `0` - reschedule attempts: `0` - Neither setting keeps Nomad from starting the run's container again. `claimOnlyStart` (`es/runtimehelper/run_started.go`), which the runtime supervisor calls before `prepareRuntimeFilesystem`, keeps such a start, and a first start that comes too late, from running the workload ([contracts](contracts.md) section 12A).",
		"and one allocation that runs the workload in the current slice.",
		"- `Logs` attempts retention whenever it observes that the run is over.",
		"- Allocation selection is simple and coherent only because a run's workload starts at most once.",
		"- Log retrieval is a minimal single-allocation stdout path.",
		"Its field inventory fixes current public execution JSON and only the seven Nomad decode shapes and fields production consumes.",
		"- Allocation selection path",
		"- `es/app/run_starts_once_integration_test.go` makes a real Nomad start a run's container again in three ways (Nomad and its helpers killed and the container gone, as after a power cut; an allocation restart; an allocation stop, which Nomad answers with a new allocation) and confirms that the workload started once, that its files are unchanged, and that ES reports the run as terminal with the log of the start that did the work, and with its exit code when Nomad saw its end. It also confirms on a real Nomad that a run whose next allocation Nomad holds back is not over, that a run whose container Nomad lost sight of stays `running` without a retained result, that a run which lost a process to its memory limit and which Nomad then reports with exit code `0` stays `running` too, whether its workload ended or Nomad lost Docker for a moment, and that a start more than an hour after the admission runs nothing.",
		"- `es/admission/run_ended_test.go` confirms that status, logs and result agree on when a run is over, for jobs that are `dead` or not, for allocations that run, have ended, are `lost` or `unknown`, or whose task's end Nomad did not see, and for what the run's folder records, and that no result is retained before. It also lets Nomad change the run while ES reads.")
	assertContainsAll(t, "bounded slice rules and reopened seams", compactText(document),
		"it does not change ES's internal allocation-selection rule (section 12).",
		"or the current allocation-selection rule public contract.",
		"- Allocation selection is a slice rule, not a general lifecycle model.",
		"- Logs are a minimal single-allocation stdout contract.",
		"- Allocation selection - Runtime identity reserved-path conventions")
	assertContainsAll(t, "plan of the redesign", compactText(mustRead(t, "PLANS.md")),
		"- the single-allocation projection rule, stdout-only log retrieval,")
	assertContainsAll(t, "admission model", compactText(mustRead(t, ".docs/execution_lifecycle/es_execution_admission_model.md")),
		"and single-allocation selection remain active current-slice lookup mechanics",
		"Registration and projected-allocation-list JSON use a 256 KiB one-document boundary with unknown fields allowed and non-success bodies suppressed.")
	assertContainsAll(t, "system overview of the lifecycle", compactText(mustRead(t, ".docs/system_overview/contracts.md")),
		"- ES uses one explicit projected-allocation policy, and a run is `terminal` only once its job is `dead` and every one of its allocations has ended: an allocation that Nomad reports `lost`, or whose task it lost sight of, has not (`.docs/execution_lifecycle/contracts.md` section 12)",
		"- a run's workload starts at most once, also when Nomad starts the run's container again, and not later than an hour after ES admitted the run (`.docs/execution_lifecycle/contracts.md` section 12A)",
		"- single-allocation projection, stdout-only log retrieval,",
		"- Nomad Submit registration and projected-allocation list JSON are limited to 256 KiB and exactly one compatible JSON document. Unknown provider fields remain accepted.")
	assertContainsAll(t, "system overview of ES's boundaries", compactText(mustRead(t, ".docs/system_overview/boundaries.md")),
		"- Submit registration and projected-allocation list responses use a 256 KiB one-document compatible JSON boundary. Unknown Nomad fields remain accepted and non-success bodies are not read for diagnostics.")

	assertContainsAll(t, "what the Revoke runbook needs", compactText(mustRead(t, ".runbooks/system/Governed Execution ES Revoke An Artifact Or Signer.md")),
		"- To find and stop the runs in step 5: the `nomad` command on the box, and the `docker` command there. Step 5 runs them as root, through `sudo`.")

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
