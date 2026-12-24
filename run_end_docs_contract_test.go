package executionsubstrate_test

import "testing"

// How a run ends, and what ES then gives out as its result, is a promise to
// every caller: a result that may be incomplete never looks complete. These
// tests pin its text in contracts.md and on the pages that repeat it. The code
// behind it has its own tests: es/runtimehelper, es/admission, es/api, and runs
// in Docker and on a real Nomad in es/app.
func TestHowARunEndsIsDocumented(t *testing.T) {
	contracts := mustRead(t, ".docs/execution_lifecycle/contracts.md")
	assertContainsAll(t, "how a run ends", compactDocSection(t, contracts, "### How a run ends and its files come back", "### Lookup and retention contract"),
		"**Bounded slice contract**",
		"While a run is on, `/execution/run/result` belongs to the workload. ES keeps a result only after the supervisor has handed the run's files back, and the supervisor does that in the same way however the run ends:",
		"1. Unless the workload has ended by itself, the supervisor sends `SIGTERM` to every workload process and gives them time to finish. It goes on as soon as all of them have ended. A program that a shell script started has the whole time, also when the shell ends first.",
		"2. It sends `SIGKILL` to every workload process that is left, and waits until none is. A background process therefore never outlives the run and never changes a file while the files are handed back.",
		"3. It gives the run's folders to the platform state owner.",
		"4. It writes the hand-back marker, `run/platform/ownership-normalization.json`.",
		"5. It stops the identity helper, if the run has one, waits until Nomad has copied the run's log (section 8), and exits.",
		"A workload process is any process of the workload user `10000:10000`. The supervisor sends its signals with that user's rights, so one signal reaches all of them at once, also those that left the workload's session or process group, and no other process. When a workload process is still there 5 seconds after `SIGKILL`, or a step fails, the supervisor writes no marker.",
		"The marker says how the workload ended:",
		"| `workload_end` | The workload | Exit code in status | Time to finish on `agent/v1` | Time to finish on the other profiles |",
		"| --- | --- | --- | --- | --- |",
		"| `exited` | ended by itself, with any exit code | the workload's own | none needed | none needed |",
		"| `killed` | was ended by a signal that the supervisor did not send, for example because memory ran out | 128 plus the signal's number | none | none |",
		"| `timed_out` | was still running at its `timeout_seconds` | `124` | 20 seconds | 5 seconds |",
		"| `stopped` | was told to stop: a cancel, a stop by the operator, or Nomad's own limit on the run | `143` | 20 seconds | 2 seconds |",
		"| `identity_lost` | was stopped because the identity helper ended | `1` | has no identity | 5 seconds |",
		"- The first cause counts. A run that is cancelled while it finishes after its time limit stays `timed_out`, and gets at most the time a cancel leaves it.",
		"- A stop counts before the workload's own end: a run that is told to stop at the moment its workload ends, or within a quarter of a second after it, is `stopped`. A host that shuts down tells every process to stop at once, and a workload that ends because of that has not finished its work.",
		"- The exit code alone does not tell the end: a workload can itself exit with `124` or `143`.",
		"- A workload has ended by itself once its first process has. The supervisor waits for no background process, so the entrypoint has to: what a background process had not written by then is missing from the result.",
		"- `exited` does not say that the work succeeded. A shell script ends by itself also when a program it started failed or was killed. For that, read the exit code in status and what the workload wrote.",
		"- The supervisor and Docker's init process count toward a run's process limit, with at most 20 processes and threads. The supervisor starts all it needs before the workload, so a workload that has used up the limit cannot keep it from stopping the run and handing the files back.",
		"- On a cancel Nomad waits for the supervisor before it kills the container: 30 seconds on `agent/v1`, and Nomad's default of 5 seconds on the other two profiles, whose Nomad job stays as it was. The time to finish is shorter than that wait, so that the hand-back and then at most 2 seconds for the log fit into the rest. If the hand-back does not fit, or the host's Nomad caps the wait (`max_kill_timeout`), the run ends without a marker.",
		"- Docker waits only about 10 seconds when it is itself stopped in an orderly way. A workload that then needs longer to finish is killed, and the run ends without a marker.",
		"- An image can name the signal that stops its containers. The supervisor takes `SIGHUP`, `SIGINT`, `SIGQUIT`, `SIGUSR1`, `SIGUSR2`, `SIGTERM`, `SIGWINCH` and `SIGRTMIN+3` as a stop, and the workload gets `SIGTERM` for each of them. With any other signal a stopped run ends without a marker.",
		"- When memory runs out, the kernel ends a process of the workload before the supervisor: the workload's `oom_score_adj` is 500. That holds for the memory of the host too, so a workload is among the first to go when that runs out.",
		"- Sockets and named pipes that a workload leaves in its working folder do not stop the hand-back. In `/execution/run/result` they do: a result holds only files and folders.",
		"ES calls the result of a run **incomplete** when its workload ended in any way but `exited`, or when the end was not recorded. Such a result is what the workload had written when it was stopped: a file can be missing, and the last one can be half written. ES never hands it out unless the caller asks for it.",
		"The marker is one JSON object: `schema` (`{\"name\": \"execution-substrate.es.runtime-ownership-normalization\", \"version\": \"v2\"}`), `status` (`normalized`), `run_id`, `target_uid`, `target_gid`, `paths_normalized`, `workload_end` and `completed_at`. ES still reads version 1, which a supervisor from an older ES writes: it names its format in `schema_version` and does not say how the workload ended, so ES keeps such a result with the end `not_recorded`.",
	)
	assertContainsAll(t, "what ES gives out as a result", compactText(contracts),
		"- ES retains a result only when the run's hand-back marker is there, is valid, and names this run and the owner of ES's execution roots. That Nomad calls the job `dead` is not enough: after a cancel Nomad does so while the workload can still be writing.",
		"- ES looks for that same marker again after it has read the result. A run that starts again takes its earlier marker away before it touches the result, so what ES read while the marker stayed in place is whole. Otherwise ES keeps nothing and answers `409 result_unavailable`.",
		"- Without a marker, `result` answers `409 result_unavailable` while one can still come. It answers `409 result_lost` only once Nomad shows that none can: the job is `dead`, the run's allocation is `complete` or `failed`, and Nomad saw the run's container end with an exit code other than 0. Asking again then gives the same answer. The files stay in the run's staging tree.",
		"- In these cases Nomad does not show it, so the answer stays `409 result_unavailable`:",
		"- The allocation is `lost`. Its host can come back with the run still on it.",
		"- Nomad reports no end of the task after its last start, or one with exit code 0. The supervisor ends with 0 only once the marker is there, so a 0 without a marker is not the run's own end, and its container can still run.",
		"- Nomad reports that it could not start the task. Its container can run all the same. A run that never started, for example because its image could not be pulled, looks the same.",
		"- The job has no allocation. Nomad removes a lost allocation before its job. A run that was cancelled before it started looks the same.",
		"- A plain `GET /v1/executions/{run_id}/result` returns only the result of a workload that ended by itself. For an incomplete result it answers `409 result_incomplete`, with a message that says how the workload ended. A client that knows nothing of incomplete results can therefore never take one for a complete result.",
		"- `GET /v1/executions/{run_id}/result?allow_incomplete=true` returns the result however the workload ended. An `allow_incomplete` with any other value, or given more than once, is `400 invalid_request`.",
		"- A run that left no file in `/execution/run/result` answers `404 result_not_found`, however it ended. So does a run without a kept result whose staging folder is gone. A `404` never says that the workload finished; its exit code in status does not either.",
		"`workload_end` is the end from the hand-back marker, or `not_recorded` for a marker of version 1. Because the HMAC covers it, nobody without the key can make an incomplete result look complete. Version 2, `result.commit.v2` with first line `es-retained-result-commit-v2`, is version 3 without the `workload_end` line. ES still reads it, with the end `not_recorded`, and no longer writes it. An ES from before version 3 reads only version 2, so on such an ES a version 3 result answers `result_unavailable` until ES is upgraded again. A run with records of both versions has no valid record. Version 1 of the record, `result.commit.v1` with first line `es-retained-result-commit-v1`, at most 512 bytes, had no submitter line. ES no longer reads or writes it: a final with only a v1 record is a final without a valid record. All integer fields are unsigned, fixed-width hexadecimal, most significant digit first. The `d`/`f` suffix is the observed directory/regular-file type. The HMAC covers every byte through the `sha256` line's LF, including the domain/version first line; `mac` is the lowercase hex encoding of that 32-byte HMAC. The bounded reader verifies the HMAC with `crypto/hmac.Equal` before parsing semantic fields or using a stored length for allocation. It then requires this exact canonical grammar and rejects unknown versions, duplicate or extra fields, trailing data, uppercase hex, and wrong run/store/key or root/run/final identity context. The HMAC key never appears in this record. Object identities are local custody context, not portable content identity. The restart claim covers reopening the same backing store/objects with the same key; it does not promise relocation, backup restore, host migration, reboot-independent device identity or power-loss durability.",
		"Version 2, `result.commit.v2` with first line `es-retained-result-commit-v2`, is version 3 without the `workload_end` line. ES still reads it, with the end `not_recorded`, and no longer writes it. An ES from before version 3 reads only version 2, so on such an ES a version 3 result answers `result_unavailable` until ES is upgraded again. A run with records of both versions has no valid record. Version 1 of the record, `result.commit.v1` with first line `es-retained-result-commit-v1`, at most 512 bytes, had no submitter line. ES no longer reads or writes it: a final with only a v1 record is a final without a valid record. All integer fields are unsigned, fixed-width hexadecimal, most significant digit first. The `d`/`f` suffix is the observed directory/regular-file type. The HMAC covers every byte through the `sha256` line's LF, including the domain/version first line; `mac` is the lowercase hex encoding of that 32-byte HMAC. The bounded reader verifies the HMAC with `crypto/hmac.Equal` before parsing semantic fields or using a stored length for allocation. It then requires this exact canonical grammar and rejects unknown versions, duplicate or extra fields, trailing data, uppercase hex, and wrong run/store/key or root/run/final identity context. The HMAC key never appears in this record. Object identities are local custody context, not portable content identity. The restart claim covers reopening the same backing store/objects with the same key; it does not promise relocation, backup restore, host migration, reboot-independent device identity or power-loss durability.",
		"- `Execution-Substrate-Workload-End`: how the workload ended, one of `exited`, `killed`, `timed_out`, `stopped`, `identity_lost` and `not_recorded`",
		"- Without `allow_incomplete=true`, `Execution-Substrate-Workload-End` is always `exited`.",
		"| `allow_incomplete` has a value other than `true`, or is given more than once | `400` | `invalid_request` |",
		"| The result is incomplete, and the request does not say `allow_incomplete=true` | `409` | `result_incomplete` |",
		"| The run is over and its files were never handed back | `409` | `result_lost` |",
		"- Cancel does not discard what the workload had written: the result of a cancelled run is handed back as an incomplete one (section 9).",
		"| Incomplete result, asked for without `allow_incomplete=true` | `result` | `409` | JSON | `result_incomplete` |",
		"| Run over without handing its files back | `result` | `409` | JSON | `result_lost` |",
		"- successful result responses to preserve `application/gzip`, expose outcome evidence through `Execution-Substrate-Outcome-*` headers, and say how the workload ended in `Execution-Substrate-Workload-End` (section 9)",
		"The marker then decides whether there is a result to retain.",
		"Of the retained-internal metadata, only how the workload ended enters the public response envelope. Workload-authored files under `/execution/run/result` remain opaque bundle content; this is not a sanitization guarantee over those workload-authored bytes.",
	)
	for path, text := range map[string][]string{
		".docs/execution_lifecycle/implementation.md": {
			"- `handBackRun` in `es/runtimehelper/supervisor.go` is the one way out of a run once its workload has started, after `waitForWorkloadEnd` found any of the ends in contracts.md section 9 (\"How a run ends and its files come back\"). After the workload's own end `waitForWorkloadEnd` gives a stop signal another `stopNoticeTime` to arrive, because the signal and the end can reach the supervisor in either order. `signalWorkloadProcesses` and `workloadProcessesLeft` in `es/runtimehelper/workload_processes_linux.go` stop the workload's processes: one thread of the supervisor takes the workload's effective user ID for a single `kill(-1, signal)`, so the kernel itself picks every process of that user and no other, and the supervisor then reads `/proc` until none is left. Starting a program for this instead would fail in a container at its process limit. The thread's real user ID is neither root's nor the workload's while it does so, so the workload can never signal the supervisor. `reserveThreads` makes the Go runtime start spare threads before the workload starts: they count toward the container's process limit, and the runtime ends a program that needs a thread and cannot start one.",
			"- The marker also says how the workload ended. The supervisor removes a marker that is already there before it starts the workload, so a marker always comes from the end of this run. It writes the marker as a new file under a temporary name and then renames it.",
			"- The shared ownership-normalization validator exposes two documented modes. Retention requires the marker, with `target_uid` and `target_gid` equal to the owner of the execution roots. The check of evidence beside an already retained result accepts that there is none, because an older ES retained results without a marker.",
			"- Before that preflight, retention requires the ownership-normalization marker under `run/platform`. A missing marker is the error `errResultNotHandedBack`, which `Result` turns into `result_unavailable` or, once Nomad shows that the run is over, `result_lost`. Retention keeps the marker's file open while it reads the result, and that file must still be linked after each reading: only another start of the run, or an operator, removes it. Status and logs also retain, and only log a failure.",
			"- `Result` refuses an incomplete result unless its caller asked for one (`ResultAllowingIncomplete`, the API's `allow_incomplete=true`). Every retained bundle carries its workload end, so the refusal and the `Execution-Substrate-Workload-End` header use the same authenticated value.",
			"- `es/admission/writablestate_readiness_test.go` covers repo-local non-root writable-state readiness using owner-only temp-dir permissions as the future `es:es` stand-in, including submit-side staging, retained-result fail-closed behavior, successful, failed, lost, and canceled terminal-state staging semantics, repeat retained-result reads without staging mutation, preserved independent normalization evidence, pre-dispatch custody refusal without partial deletion, and the marker that retention requires, with its expected owner.",
		},
		".docs/standing_rules/execution_admission_and_custody.md": {
			"- ES retains a result only with the supervisor's hand-back marker, which the supervisor writes after the last workload process is gone and the run's folders are handed back, however the run ended. The marker and the authenticated record say how the workload ended. An incomplete result, one whose workload did not end by itself or whose end was not recorded, is never handed out unless the request asks for it (`.docs/execution_lifecycle/contracts.md` section 9).",
		},
		".docs/supported_local_cp_consumer_runbook.md": {
			"- an operator removed the run's staging folder before ES had kept a result",
			"`result_unavailable` means that ES has no result yet, or cannot tell whether one still comes. For a run that never started, that answer does not change: read the run's status before waiting longer.",
			"`result_incomplete` means that the run was stopped before it ended by itself, for example at its time limit or by a cancel, so its result may be incomplete. The message says how it ended, and `GET /v1/executions/{run_id}/result?allow_incomplete=true` returns what is there. `result_lost` means that the run is over and never handed its files back: no result can come, so submit the run again.",
			"8. If retained result fetch fails, distinguish `result_unavailable` (not yet, or ES cannot tell), `result_incomplete`, `result_lost` and `result_not_found`, then check whether the workload wrote result files under `/execution/run/result`.",
		},
		".docs/system_overview/contracts.md": {
			"- ES reserves `/execution/run/result` as the current bounded workload-authored terminal result directory for the `static-script` slice, then stores non-empty terminal result contents as an opaque tar.gz bundle under `execution.results_root_dir`. It does so only once the supervisor has stopped every workload process and handed the files back, and it hands out an incomplete result only to a request that asks for it (`.docs/execution_lifecycle/contracts.md`, section 9).",
		},
		".docs/system_overview/remote_alpha_beta_es_runtime_ownership_normalization.md": {
			"Ownership-normalization evidence under an execution package is read by retained-result packaging: ES keeps no result without it, and takes from it how the workload ended (`.docs/execution_lifecycle/contracts.md` section 9). It does not authorize staging deletion. Every exclusively created run root is retained after claim, whether Submit fails, registration is ambiguous or accepted, lifecycle evidence is successful or failed, or result publication is successful, absent, conflicting, or failed.",
		},
		"PLANS.md": {
			"- ES now also keeps the result of a run that was stopped by its time limit, a cancel or the loss of its identity helper. The supervisor stops every workload process and hands the files back on every end, ES keeps no result without its marker, and a result that may be incomplete is refused unless the request asks for it. The contract is `.docs/execution_lifecycle/contracts.md`, section 9.",
		},
		".runbooks/system/Governed Execution ES System Bring-Up.md": {
			"- **2026-12-23:** \"What do the failures mean?\" files `409 result_incomplete` and `409 result_lost` under the execution outcome and says what to do for each. The helpers' categories and next steps match. No step's commands changed.",
		},
	} {
		assertContainsAll(t, path, compactText(mustRead(t, path)), text...)
	}
}
