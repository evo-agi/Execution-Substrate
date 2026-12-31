package executionsubstrate_test

import (
	"strings"
	"testing"
)

// A run's workload starts at most once, although Nomad can start the run's
// container again without asking ES, an allocation that Nomad reports `lost` has
// not ended, and only the runtime supervisor can say that a run ended with 0
// (backlog RUN-START-ONCE, LOST-ALLOC and RUN-END-RECORD). These pins hold the
// rules where the documents state them, and the names the rules give against the
// code.
func TestRunStartsOnceAndLostIsNoEndAreDocumented(t *testing.T) {
	document := mustRead(t, ".docs/execution_lifecycle/contracts.md")

	assertContainsAll(t, "status contract", compactDocSection(t, document, "## 7. Status contract", "## 8. Logs contract"),
		"- If Nomad shows no allocation of the run and the run is not over (section 12), status still succeeds with `status = \"submitted\"`. - While Nomad shows an allocation of the run and the run is not over (section 12), status returns `status = \"submitted\"` until Nomad shows a start of the task in any allocation of the run or reports its task state as `running`; from then on it returns `status = \"running\"`. - A start that the runtime supervisor refused counts as a start of the task for these status values, and an end that Nomad shows without its start counts as a start too, because Nomad keeps only the last ten events of a task (section 12). - Once Nomad has shown a start of the task in any allocation of the run, status does not return `status = \"submitted\"` again while the run is not over, also when Nomad has placed another allocation. - Once the run is over (section 12), status returns `status = \"terminal\"`.",
		"failure is expressed through terminal state plus `exit_code` when available. A status that is not terminal has no `exit_code`. `exit_code` is `0` only when the run's supervisor recorded that (section 12).",
		"- `exit_code` `125` says that the runtime started the run's container again, that this start ran nothing (section 12A), and that nobody saw how the start before it ended, unless the workload itself exited with `125`. - `exit_code` `123` says that the run's first start came too late and ran nothing (section 12A), unless the workload itself exited with `123`.")
	assertContainsAll(t, "status contract's bounded slice", compactDocSection(t, document, "## 7. Status contract", "## 8. Logs contract"),
		"- The projected-allocation list response uses the 256 KiB one-document compatible JSON boundary. Unknown provider fields remain accepted; non-success bodies are not read for diagnostics.")
	assertContainsAll(t, "failure matrix", compactDocSection(t, document, "## 13. Failure and status-code matrix", "## 14. Runtime identity and lifecycle edge"),
		"| Nomad unavailable or malformed runtime response, or a run folder or end record that ES cannot read (section 12) | `status`, `logs`, `result` when it still needs terminal lookup, `cancel`, and submit runtime path | `503` |")
	assertContainsAll(t, "logs contract", compactDocSection(t, document, "## 8. Logs contract", "## 9. Result contract"),
		"- If logs observes that the run is over (section 12), ES first attempts idempotent retention of any files under `/execution/run/result`.",
		"- Lookup through one allocation only is a bounded rule.")

	selection := compactDocSection(t, document, "## 12. Allocation-selection contract", "## 12A. One start per run")
	assertContainsAll(t, "allocation-selection contract", selection,
		"- An allocation has ended when Nomad reports its client status as `complete` or `failed`, or its task as `dead`, and one of these says that its workload does not run: the run's end record (section 12A), a termination with another exit code than `0` that Nomad reports after the task's last start, or that Nomad shows no start of the task, unless the supervisor recorded a start that Nomad shows nowhere. Exit code `0` from Nomad alone says nothing. Nomad reports it, with or without an error, also when Nomad or Docker lost sight of the container, and the workload may then still be running or may have ended with another exit code. Nomad also reports that it could not start a container that did start, when Docker died in that moment.",
		"- The client statuses `lost` and `unknown` are not an end either: Nomad has no contact with the client that runs the allocation, the workload may still be running, and the client reports how it ended once it is back.",
		"- A run is over when its job is `dead` and every one of its allocations has ended. It takes both: Nomad reports a job as `dead` as soon as it accepts a stop, while the workload can still run, and Nomad can still place an allocation while the job is not `dead`. ES reads the job before the allocations, because Nomad places none for a job that is `dead`, unless an operator starts the job again by hand.",
		"- ES uses one explicit internal projected-allocation policy that selects one allocation for detailed status/log lookup: the one that holds the run's one start, which is a start that the runtime supervisor did not refuse (section 12A), however late Nomad changed another one. Nomad keeps only the last ten events of a task, so an end that it shows without a start counts as a start too. When that does not name one allocation, ES takes the one created first of those that started, and when none started, the one created last. Once the run is over, its end record names the allocation, and ES goes by that. When Nomad no longer shows that one, status still gives the exit code, and logs answers `logs_unavailable`.",
		"- Current logs and detailed status fields are derived from that selected allocation.",
		"Whether status is `running` considers every allocation of the run that Nomad shows started or whose task state it reports as `running` (section 7).",
		"- Status, logs and result use the same rule for when a run is over, and ES retains no result before.",
		"- The end record also gives the run's exit code, whatever Nomad reports: Nomad says how the container ended, and that can be later and in another way than the workload. Only without an end record does the exit code come from Nomad.",
		"- Nomad removes the allocations of a stopped job before the job itself, also one that had not ended. So when Nomad shows no allocation, or only starts that the supervisor refused, and the supervisor recorded a start in the run's folder and no end, the workload may still be running, and ES answers `execution_not_found`, as it does once Nomad has removed the job. A folder that is gone counts as one with a start and no end. When ES cannot read the folder or its end record, it answers `execution_runtime_unavailable`.",
		"- A run whose client does not come back, or whose end neither the supervisor recorded nor Nomad saw, for example because the host lost power, stays `running` once Nomad showed its task started, or `submitted` if it never did, until Nomad removes it, also when its workload does not run any more. Nomad removes only a job that is `dead`, so the caller must cancel a run that still waits for its client. After that, ES answers `execution_not_found`.",
		"- A run whose end the supervisor recorded stays non-terminal too, `running` once Nomad showed its task started and `submitted` otherwise, for as long as Nomad does not see that its container ended. When that lasts, the caller can cancel the run: once the container is gone, ES gives the exit code from the record, and the result.",
		"- That allocation-selection rule does not define public `lifecycle_projection.revision` semantics or a scheduler ordering promise.",
		"- This rule is valid only because a run's workload starts at most once (section 12A), so at most one of its allocations ran it.",
		"- It is not a general multi-allocation lifecycle model.",
		"- If multiple meaningful allocations become normal, this rule must be revisited explicitly before contract changes land.")

	oneStart := compactDocSection(t, document, "## 12A. One start per run", "## 13. Failure and status-code matrix")
	assertContainsAll(t, "one start per run", oneStart,
		"- The workload of a run starts at most once. ES checks trust when it admits a run, not when the runtime starts the run's container.",
		"- The runtime can start that container again without asking ES, although ES's jobs set restart and reschedule attempts to `0`. Nomad does so when its host lost power and it cannot attach to the container again, when it replaces an allocation whose client it lost contact with, and when an operator restarts or stops the allocation.",
		"- The runtime supervisor, which starts before every other program of the run, therefore records the start before it changes anything of the run: it creates the empty file `run-started` in the run's `platform` folder, which the workload cannot write, and syncs the file and the folder to stable storage. Only then does it prepare the run's folders and start the workload.",
		"- When something already has that name, the supervisor starts nothing, changes nothing the first start left behind, and exits with code `125`.",
		"- A run can start only within one hour of its admission. Nomad can hold a job for much longer until a client is there and has the memory and CPU for it, and nothing sees a revocation in between. The supervisor compares the host's clock with the modification time of its own program, which ES writes for each run before the last trust check of the admission. When more than an hour has passed, or the clock is more than a minute behind that time, it starts nothing and exits with code `123`. It has recorded the start by then, so the run never starts later.",
		"- When it cannot create or sync the file, or read that time, it starts nothing and exits with code `1`. The file can exist all the same, and a later start then exits with `125` although the workload never ran.",
		"- Once the run has ended, the supervisor writes its end record: `run-ended.json` in the same folder, with the exit code that the supervisor then exits with and the allocation it ran in. The record is there as a whole or not at all, and it is on stable storage before the supervisor exits. When the workload ended by itself, so are the files it wrote to `/execution/run/result` and `ownership-normalization.json`, which ES checks before it hands them out. Only the stdout record and the wait for the log come after the end record (section 8), so what kills the supervisor during that wait does not change how the run ended. A start that the supervisor refuses leaves no end record.",
		"- When the supervisor cannot write the end record, it exits with `1` where it would have exited with `0` or `125`: ES does not believe a `0` without the record, and would take the `125` for a refused start.",
		"- ES syncs every file and folder it staged for the run to stable storage before it hands the run to Nomad, so a start after a power cut finds its inputs whole.",
		"- Exit code `125` does not say how the first start ended, and a workload can exit with `123` or `125` itself.",
		"- A run can end without an end record: the supervisor was killed, or the host lost power, before it could write one. ES also has none once someone has deleted the run's folder.",
		"- A start that ended after the file was written and before the workload started, for example in a power cut, also used up the run. To run the workload then, submit a new run, which ES admits anew.",
		"- The hour limits when a run can start. It stops no run that has started. It holds only as far as the host's clock is right: on a host whose clock stood still or was set back, a run can start later.",
		"- It does not cover a run that an ES without this rule submitted. Such a run has no end record, so after the upgrade of ES its status is `running` when it ended with `0`, also if it was `terminal` before, and ES hands out its result only if it had retained it by then. Let these runs end and fetch their results before the upgrade.")
	for path, facts := range map[string][]string{
		"es/internal/runstart/runstart.go": {`FileName = "run-started"`, "StartedAgainExit = 125"},
		"es/internal/runend/runend.go":     {`FileName = "run-ended.json"`},
		"es/admission/results.go":          {"maximumReadAttempts = 5"},
		"es/runtimehelper/supervisor.go":   {"runStartedLateExit = 123"},
		"es/runtimehelper/run_started.go":  {"firstStartLimit = time.Hour", "admissionAhead = time.Minute"},
	} {
		assertContainsAll(t, path+", whose names and limits the lifecycle documents give", compactText(mustRead(t, path)), facts...)
	}

	assertContainsAll(t, "lifecycle design", compactText(mustRead(t, ".docs/execution_lifecycle/design.md")),
		"Submit registration and the projected-allocation list use the existing 256 KiB acquisition boundary and exactly one unknown-field-compatible JSON document.",
		"- A run's workload starts at most once. Nomad can start the run's container again without asking ES, so the runtime supervisor, not the job's restart settings, enforces this ([contracts](contracts.md) section 12A).",
		"- The current slice assumes one meaningful allocation per execution: the one that ran the workload.",
		"selects one allocation for detailed status/log lookup only, and counts a run as over when its job is `dead` and every one of its allocations has ended, with exit code `0` only when the runtime supervisor recorded it ([contracts](contracts.md) section 12);",
		"- Projected-allocation selection is coherent only because a run's workload starts at most once.",
		"- Single-allocation lifecycle projection")
	implementation := compactText(mustRead(t, ".docs/execution_lifecycle/implementation.md"))
	assertContainsAll(t, "lifecycle implementation", implementation,
		"- `observeRun` reads the job's allocations, with one request and after `fetchJob`, applies the explicit current projected-allocation policy (`projectAllocations`), and says whether the run is over and with which exit code ([contracts](contracts.md) section 12).",
		"- Once the job is `dead` and Nomad is done with every allocation (`nomadAllocation.done`), `observeRun` reads the run's `platform` folder (`readRunFolder`). It tries up to five times, because ES refuses its folders while the host's mounts change, and Docker changes them whenever a container starts or ends. The supervisor's `run-ended.json` (`es/internal/runend`) decides that the run is over, with which exit code, and which allocation did the work. Without it, Nomad must show how every allocation ended (`nomadTaskState.endSeen`), and a `run-started` file whose start Nomad does not show, or a folder that is gone, keeps the run from being over: ES answers `404 execution_not_found` when Nomad shows no allocation or only refused starts, and otherwise a non-terminal status (`running` once any allocation shows its task started or reports it `running`, `submitted` otherwise).",
		"- Fill `exit_code` once the run is over, from the supervisor's end record, and without one from Nomad.",
		"- Post-submit lifecycle reads are read-through from Nomad rather than reconstructed from staging directories or ES memory. How a run ended is the one exception: the supervisor's end record in the run's staging folder goes before what Nomad says ([contracts](contracts.md) section 12).",
		"- The phase writes the result tree to stable storage (`syncTree`) before it emits the marker. - If marker write or marker validation fails after normalization, the supervisor treats the post-workload normalization phase as failed. - `recordEnd` (`es/runtimehelper/run_ended.go`) comes next, however the run ended: it writes `run/platform/run-ended.json` under a temporary name, syncs it, renames it and syncs the folder. Only `finishRunLog` (`es/runtimehelper/stdout_relay.go`) comes after it: it leaves the stdout record and waits for Nomad's copy of the log ([contracts](contracts.md) section 8). From before the workload starts until the supervisor ends, `SIGINT` and `SIGTERM` do not end it.",
		"- Every staged file is synced to stable storage as it is written, and that revalidation syncs every directory and then the staging root itself. A failed sync refuses the handoff like a failed check.",
		"Structured Nomad registration and projected-allocation-list responses use the existing 256 KiB control-JSON boundary and exactly one compatible JSON document. Unknown provider fields remain accepted, and non-success bodies are neither consumed into public errors nor ordinary logs.",
		"- If the run is over, attempt result retention before fetching stdout, so that a failed log read does not keep the result from being retained; leave staging retained regardless of the result attempt.",
		"- `projectAllocations` is the only allocation-selection logic in the current implementation.",
		"- restart attempts: `0` - reschedule attempts: `0` - Neither setting keeps Nomad from starting the run's container again. `claimOnlyStart` (`es/runtimehelper/run_started.go`), which the runtime supervisor calls before `prepareRuntimeFilesystem`, keeps such a start, and a first start that comes too late, from running the workload ([contracts](contracts.md) section 12A).",
		"and one allocation that runs the workload in the current slice.",
		"- `Logs` attempts retention whenever it observes that the run is over.",
		"- Allocation selection is simple and coherent only because a run's workload starts at most once.",
		"- Log retrieval is a minimal single-allocation stdout path.",
		"Its field inventory fixes current public execution JSON and only the seven Nomad decode shapes and fields production consumes.",
		"- Allocation selection path",
		"- `es/app/run_starts_once_integration_test.go` makes a real Nomad start a run's container again in three ways (Nomad and its helpers killed and the container gone, as after a power cut; an allocation restart; an allocation stop, which Nomad answers with a new allocation) and confirms that the workload started once, that its files are unchanged, and that ES reports the run as terminal with the log of the start that did the work, and with its exit code when Nomad saw its end. It also confirms on a real Nomad that a run whose next allocation Nomad holds back is not over, that a run whose container Nomad or Docker lost sight of, also just as it started, stays non-terminal without a retained result (`running` once Nomad shows its task started, `submitted` otherwise), and becomes `terminal` with the workload's own exit code once the workload ends but not when its container is killed, that a run which lost a process to its memory limit gets the exit code it ended with although Nomad says `0` in every case, that a stop at any moment leaves an end record, and that a start more than an hour after the admission runs nothing.",
		"- `es/admission/run_ended_test.go` confirms that status, logs and result agree on when a run is over, for jobs that are `dead` or not, for allocations that run, have ended, are `lost` or `unknown`, or whose task's end Nomad did not see, and for what the run's folder records, that no result is retained before, and that ES takes no end record that it cannot read as the supervisor's. It also lets Nomad change the run while ES reads.")
	assertContainsAll(t, "bounded slice rules and reopened seams", compactText(document),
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
		"- ES uses one explicit projected-allocation policy, and a run is `terminal` only once its job is `dead` and every one of its allocations has ended: an allocation that Nomad reports `lost`, or whose task it lost sight of, has not, and an exit code `0` counts only when the runtime supervisor recorded it (`.docs/execution_lifecycle/contracts.md` section 12)",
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
