package executionsubstrate_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const runRecordDoc = ".docs/execution_lifecycle/run_record.md"

// runRecordText is the whole page on the run record, one heading, paragraph,
// list item or table row per entry, with its whitespace collapsed. The page is
// a contract that is written before its code, so the test holds it word for
// word: a change that adds, drops or rewords a rule fails here until the
// change updates this list too, which puts the edit in front of review.
var runRecordText = []string{
	"# Run Record",
	"The run record is what ES itself keeps about a run it hands to a runtime: who submitted it, where it went, how it ended, and which output ES kept. A runtime is what runs the work for ES, today Nomad with Docker. This page owns the contract of the run record. The answers of the public routes stay in [the lifecycle contracts](contracts.md), which change with the code.",
	"## 1. Status",
	"Steps 1 and 2 of section 11 are implemented, and nothing after them. For each run that it admits on a `:submit`, ES stores the opening and the handoff (section 5), and the record decides who may ask about the run or cancel it (section 7). The stop, the final report, the kept output, the pass of section 6, the notice and trimming are not implemented. Each change of section 11 moves its part of this page, and of the lifecycle contracts, to current behavior. Until then:",
	"- The run record says nothing yet about how a run goes or how it ended. What the submitter is told about that is in [the lifecycle contracts](contracts.md).",
	"- A run whose record says that it was never taken does not exist for its submitter ([the lifecycle contracts](contracts.md), section 4), and ES asks the runtime nothing about it.",
	"- ES takes one thing as proof that a run was never taken: that it did not try to send Nomad the job. When it tried and Nomad did not confirm the job, a refusal by Nomad included, the handoff is not confirmed.",
	"- ES stores the handoff beside the answer to the submit. However long that write takes, it keeps no submitter from the run ID once Nomad has confirmed the job. What can wait for it is in [the lifecycle contracts](contracts.md), section 5C.",
	"- As long as ES does not know that it has stored how a handoff went, it takes the handoff as not confirmed. When the submitter asks about such a run later and Nomad answers ES's question about the job with `200` and JSON that ES can read, ES tries to store the handoff as confirmed. After a write of unknown outcome that works only once ES has been started again. ES does not yet check that Nomad's answer names the job.",
	"- No keyed submit is in use, so nothing on this page that speaks of one is.",
	"- ES closes, trims and deletes no record yet.",
	"## 2. The gaps it closes",
	"ES keeps no state of a run and reads it when the submitter asks. Without the run record that leaves three gaps, of which step 2 of section 11 closed the second:",
	"- What Nomad removes is gone. Once Nomad has collected the finished job, `status`, `logs` and `cancel` answer `execution_not_found`, as if the run had never existed. Nomad can remove the logs even sooner. ES keeps the result only when the submitter happened to ask for the status, the logs or the result between the end of the run and that moment.",
	"- Only a run with a Nomad job or a kept result had a submitter that ES could tell. So ES could not tell it for a runtime that has no place for that name.",
	"- A status is Nomad's answer and nothing else. With a second runtime, ES has to know which runtime holds a run, and an answer has to mean the same whichever that is.",
	"## 3. What it is, and what it is not",
	"ES keeps one run record for each run that it admits on a `:submit`.",
	"- The runtime stays the authority on whether a run that it holds goes on. The record never says that a run is waiting or running: while a run goes on, ES asks the runtime.",
	"- The record decides who may ask about the run or cancel it, and whether a `cancel` still has anything to stop (section 7). ES never reads it to admit or refuse a request, to answer a resent submit, or to start, retry or move a run, and never stops a run on its own.",
	"- It is not a broad ES lifecycle store, which stays prohibited. That would be a store that follows a run: its states while it goes on, their history, its attempts, a queue, or the review and approval steps of Control Plane. The run record holds a beginning and an end.",
	"- It is ES's own word. The record is not signed, and whoever can write ES's database can change it.",
	"It is separate from the record of ES's admission decisions, which the [Workstream D decision record](../standing_rules/workstream_decisions.md#workstream-d-decision-record) owns:",
	"| | Record of admission decisions | Run record |",
	"| --- | --- | --- |",
	"| Says | What ES decided about one request, and on which facts | Where one run went and how it ended |",
	"| Covers | Admission decisions, refusals too | Only runs that ES admitted on a `:submit` |",
	"| Changes | Never, once written | Until it is closed (section 5); after that only when ES deletes output |",
	"| ES reads it | Never to decide or answer by what an entry says; ES only counts the entries, to know whether there is room for one more | To decide who may ask, to answer about the run, and to tell whether a `cancel` still has anything to stop |",
	"The run record names its entry in the other record and repeats only the run ID and the submitter from it. It needs its own copy because access depends on the submitter, and the owner may trim the other record.",
	"Both records can say how the handoff went. The other one says what ES knew when it answered the submit, and that entry never changes. What ES found out later is only in the run record, so the run record counts for the handoff.",
	"## 4. What it holds",
	"| Part | What it holds | Whose word | Written |",
	"| --- | --- | --- | --- |",
	"| Opening | The run ID; the submitter's SPIFFE ID; the entry of the admission decision, by installation epoch, number and SHA-256; the name of the runtime that ES chose; the reference under which that runtime will hold the run, when ES chooses it; the time | ES | Before ES stages or sends anything |",
	"| Handoff | Whether the runtime took the run: not confirmed, confirmed, or never taken; the runtime's reference, when the runtime chooses it; the time | ES | When ES knows |",
	"| Stop | That ES sent the runtime a stop for the submitter, and when it first did | ES | When ES sends it |",
	"| Final report | How the run ended; its exit code; when it started and finished, by the runtime's clock; how often the runtime started it; when ES read the report, and whether the runtime still held the run then | ES for an exit code from the run's end record (section 5), otherwise the runtime | Once, at the end |",
	"| Kept output | For the result and for the log, each on its own: kept, with its length and SHA-256; none; not kept, with the reason; or deleted, with the time. Also whether files of the run stayed in the staging folder after a deletion (section 9) | ES | When ES has copied it or cannot |",
	"Rules for all parts:",
	"- Each fact is marked as ES's own or as the runtime's. A run's end record is ES's own word. ES copies what that record and the runtime say about the end of a run and adds nothing to it. A fact that neither of them reports is left out, never guessed.",
	"- No field is named after a runtime. The runtime is a value, and its own terms are translated where ES talks to it (section 8).",
	"- The record holds no secret, environment value, argument, payload text, log text or result content. Of the output it holds lengths and digests. The kept output itself can hold a secret that the run printed or wrote.",
	"- A later change may add a fact with another source, such as a name that the submitter gave the run, or a digest of what the service behind an egress lane logged about it. It is marked as that source's word in the same way.",
	"## 5. When ES writes it",
	"### The opening",
	"- ES stores the opening after every check of the request has passed, and before it creates anything for the run in the staging folder or sends the runtime anything. So ES knows where to look for a run even when it never got an answer.",
	"- The opening and the entry of the admission decision are stored together or not at all.",
	"- When ES cannot store them, it admits nothing: the caller gets the refusal that the record of admission decisions defines for this, and nothing is staged or sent.",
	"- For a keyed submit, ES stores the opening before the claim's dispatch marker. A resend of the same key is the same run and gets no second record. The claim alone answers resends.",
	"### The handoff",
	"- A run starts as not confirmed. That is also how a crash leaves it.",
	"- It becomes confirmed only when the runtime itself shows the run, in its answer to the submit or later, or when the run has an end record.",
	"- It becomes never taken only on proof: ES sent nothing, or the runtime refused the run in a way that rules out that it took it. That a runtime does not show the run is no such proof, because it may have run and be gone.",
	"- For a keyed submit the only such proof is that its claim holds the record of that refusal ([submit and recovery](submit_idempotency_correlation_and_recovery.md), section 18). A claim without a dispatch marker is no proof, and neither is one that says that ES got no connection: a database that was restored from a copy can miss a later send.",
	"- While the claim of a keyed submit can still send the run, and the run has no end record, its record stays open and not confirmed, and a later send belongs to that same record. It becomes never taken, or is closed without a report, only once the claim can send nothing more.",
	"### The final report",
	"- ES stores a final report only when the run is over: nothing of it still works or writes, and its workload will not start again. While the runtime holds the run, that takes the runtime's word, also when the run has an end record. A runtime that lost contact with the run has not said so. Neither has one that only says that it is to stop the run. Until the run is over, `status` does not say that it is, and ES keeps no output of it.",
	"- The exit code is the one in the run's end record, whatever the runtime reports. ES's own supervisor writes that file once the run has ended, in a folder that the workload cannot write to ([the lifecycle contracts](contracts.md), section 12A).",
	"- Without an end record the exit code is the runtime's, but never a `0`. A runtime can report that for a run that it lost sight of. So ES never says without an end record that a run ended well.",
	"- ES stores one final report and never changes it.",
	"- When the runtime says that it does not hold the run, an end record alone is enough for the final report, because the supervisor writes it only once the run has ended, and the workload of a run starts at most once. The report then holds the exit code, and nothing that only the runtime could say.",
	"- When the runtime says that it does not hold the run and there is no end record, ES goes on asking for as long as that runtime keeps a finished run. For a keyed submit that time does not begin while its claim can still send the run. Then ES closes the record without a report. ES then does not know how the run ended, and never says that it succeeded, failed or did not exist.",
	"- A runtime that does not answer changes nothing in the record. Neither does an end record that is there and that ES cannot read, for as long as the runtime holds the run. After that, ES treats it as no end record, and the notice says why.",
	"### What the run leaves for ES",
	"- ES's supervisor runs inside the run's container, next to the workload, and the run's standard output passes through it. In the folder where it writes the end record, it also leaves a copy of the log, saved while the run prints it and up to the size limit, and a list of the result files, each with its length and SHA-256.",
	"- So a run's output does not depend on the runtime, and not on whether ES was there when the run ended.",
	"- That folder is a handover and not a store. The supervisor has no access to ES's database or to kept output, because it runs next to code that ES does not trust.",
	"### The kept output",
	"- ES collects the output of a run once it has stored the final report, also when the runtime no longer holds the run.",
	"- ES keeps an output whole or not at all. A log is whole when ES knows it to be complete, and a result when its files are exactly those of the supervisor's list. How large both may be, and when a log is complete, is in [the lifecycle contracts](contracts.md), sections 8 and 9.",
	"- A whole result can still be incomplete, as section 9 of [the lifecycle contracts](contracts.md) means it: ES cannot say that the workload ended by itself, so it may not have written everything. ES keeps such a result too, and the result's own record says how the workload ended. Without the supervisor's hand-back marker, which the same section describes, ES keeps no result.",
	"- An output that is not whole, is over its limit, or that ES cannot find is recorded as not kept, with that reason. When the disk is full or a store does not answer, ES tries again on its next pass.",
	"- ES puts the output into the store for content (section 9) and has that confirm it before the record names it. ES serves a kept output only when the record names it and its bytes match.",
	"- A kept result stays the retained bundle with its own authenticated record ([the lifecycle contracts](contracts.md), section 9). The run record names the same bytes by their digest. When the two differ, ES serves no result.",
	"- ES keeps the log that `logs` serves, today the standard output of the run's task, and no other.",
	"A record is closed when the run was never taken, or when it has a final report or was closed without one, and both outputs are settled. A write that fails after the handoff refuses nothing: ES logs it and tries again on its next pass.",
	"### The notice",
	"- ES tells the owner when it closed a record without a report, or could not keep an output. The notice names the run, the reason and, when ES is to delete what is left, the day. It also tells the owner while a full disk or a store that does not answer keeps ES from collecting.",
	"- The owner finds the notices in one place that nobody else can read. ES itself sends no message to a phone or a mailbox. The submitter learns the same from the answers about the run (section 7).",
	"## 6. How ES sees the end of a run",
	"- ES looks after its open records itself, without a caller asking: once at startup, then on a timer of at most a minute, one pass at a time. For each open record it asks the runtime about that one run, looks for the run's end record, stores the final report and collects the output.",
	"- A `status`, `logs` or `result` request that sees the end first does the same through the same code.",
	"- The pass reads. It starts, sends, stops, retries and deletes nothing at the runtime. It asks only about runs that have an open record, so it finds no run that ES did not submit.",
	"- It is the same pass as the reconciler of keyed claims ([submit and recovery](submit_idempotency_correlation_and_recovery.md), section 18), not a second loop.",
	"- One run that cannot be read does not hold up the others.",
	"## 7. Who may ask, and what ES answers",
	"- The record decides who may ask. `status`, `logs`, `result` and `cancel` answer only the submitter that it names, whatever the runtime's own copy of the run or the record of the kept result says. Any other caller gets exactly the answer for a run that does not exist: ES goes on with a run ID that it draws for the request and that names no run, so nothing that the runtime or a disk tells about the run can reach the answer. For that caller ES reads no output and stops nothing.",
	"- A run without a record is one that an older ES submitted, one whose record the owner trimmed, or one whose record was lost with the database. ES then decides by the submitter in the runtime's own copy of the run and in the record of the kept result. ES therefore goes on writing the submitter in both, where the runtime has a place for it. For a runtime that has none, such a run is not found.",
	"- `status` comes from the runtime until the record has a final report, and from the record after that. The answer then says that it is ES's stored copy, whose report it is and when ES read it.",
	"- `logs` comes from the runtime until ES has kept the log, and from the kept log after that. A log that ES could not keep still comes from the runtime, by today's rules, for as long as the runtime has it. `result` serves only a kept result, as today, and an incomplete one only to a request that asks for it ([the lifecycle contracts](contracts.md), section 9).",
	"- While there is no final report and the runtime says that it does not hold the run, and after the record was closed without a report, `status` says that ES does not know what became of the run. For a run that was never taken, it says that the run never started.",
	"- An output that ES can no longer give, because it was not kept or was deleted, gets an answer that says so and why. It is not reported as a run that does not exist. ES does not fetch an output again that it has deleted.",
	"- `cancel` sends the runtime nothing once there is a final report or the run was never taken. In every other case ES sends the stop, also for a record closed without a report. One refusal stays: ES does not cancel a keyed run whose receipt it cannot record ([submit and recovery](submit_idempotency_correlation_and_recovery.md), section 18).",
	"## 8. What ES needs from a runtime",
	"The interface between ES and a runtime is a separate decision. For the run record, whatever connects ES to a runtime must be able to do this:",
	"- say whether the runtime holds a given run, and tell \"it does not\" apart from \"it did not answer\";",
	"- say whether a run is over for good, as section 5 needs it, and not only that it was told to stop;",
	"- run ES's supervisor inside the run's container, and bring ES what it leaves (section 5). On ES's own host that is a folder. On another host, a part of ES there sends it;",
	"- state how long the runtime keeps a finished run, so that ES knows how long to go on asking.",
	"ES cannot use a runtime that cannot do the first two. Where one cannot do the others, ES records the output that it could not collect as not kept, and without the supervisor's end record it never says that a run ended well. What a runtime does not report, such as the times, is left out of the record.",
	"For Nomad this means:",
	"- ES chooses the reference, the job `exec-<run_id>`, so the opening holds it.",
	"- Nomad keeps the job for the time that [the configuration page](../system_overview/configuration.md) sets. It promises no time for the log, which it can remove much sooner when many runs have finished or the disk fills up, and its copy can miss parts. ES therefore keeps the log that the supervisor saved, not Nomad's.",
	"- [The lifecycle contracts](contracts.md), sections 12 and 12A, own the rules for when a run is over, which of its allocations counts, and which exit code. They hold for the answers of `status`, `logs` and `result`, and the run record uses the same rules through the same code. It has none of its own.",
	"- A run that is over by those rules gets its final report. While they say that it is `running`, its record stays open. When they answer `execution_not_found`, Nomad does not hold the run, also when it still shows the job.",
	"- A run whose workload started can end without an end record, for example because the host lost power. When Nomad reports no other exit code than `0` for it either, it gets no final report: its record stays open while Nomad holds the run and is then closed without one, as section 5 says.",
	"- The report says that the workload never started only when Nomad shows no start of it and the supervisor recorded none.",
	"- A record can be trimmed (section 9) only once Nomad no longer has the job itself.",
	"## 9. Where it is kept, and for how long",
	"- The record is part of ES's installation database ([configuration](../system_overview/configuration.md), ES, \"state\"), not of a second one. It holds facts, and no output.",
	"- ES reads all records when it starts and keeps them in memory, so what a record says is known without waiting for a disk. The database stays what counts: a change reaches the memory only once it is stored.",
	"- Kept output is in a store for content, today files under `execution.results_root_dir`, which only root and the user ES runs as can read. Each entry belongs to one run, so deleting the output of one run never touches that of another.",
	"- ES reaches both only through interfaces that name no path, no host and no SQL. So a database and an object store that several hosts share can take their place later, without a change to what a run leaves or to this record. None is chosen.",
	"- ES deletes no record itself. The owner trims closed records with ES stopped. An open record cannot be trimmed. Trimming a record first deletes the output of its run under the conditions below, without waiting for the time to be over. It tells the owner which files it had to leave, because no record names them after that. A record can be trimmed only once the runtime says that it no longer holds the run. Before that, a request could bring back output that the trim had deleted, because ES treats a run without a record as today (section 7).",
	"- ES keeps the result and the log of a run for 30 days after it closed the record, by its own clock, and then deletes both. So what ES could not keep is still there for 30 days after the notice. The owner can set another time. The record stays, and goes on saying what was kept and when it was deleted. It says so only once the file is gone.",
	"- Deleting them includes the run's result files in the staging folder, and the log and the list that the supervisor left there, also when ES did not keep the result or the log, for example because it was too large. Today ES keeps every run's staging folder ([lifecycle design](design.md), section 6), so they would otherwise stay on the disk. This is the one exception to that rule. The right to delete comes from the owner, who set the time or trims the record, not from the end of the run or from its result.",
	"- The run chose the names of its result files and can have made links among them. ES therefore deletes them only when the run has a final report, and only what is inside that run's own `run/result` folder. ES goes there from the staging folder one folder at a time and follows no link on the way or inside. It removes a link itself, never what the link points to. Everything else in the staging folder stays.",
	"- When ES cannot show all of this, or cannot remove a file, it leaves what is there. It deletes its own copy all the same, and the record says that files stayed in the staging folder.",
	"- A run without a final report keeps its files in the staging folder, because ES cannot know that nothing writes there any more. How those files, and the rest of a staging folder, are ever cleared stays open ([admission and custody](../standing_rules/execution_admission_and_custody.md)).",
	"- ES deletes no output of an open record, and none that has no record, such as a result that an older ES kept.",
	"- After the database is restored from a copy, records that were open in the copy are open again, and ES asks the runtime about them. A result that ES had already kept and not deleted is still there with its own authenticated record, and the run record names it again. If the runtime no longer has the run and the run left no end record, there is no final report, and the time to keep that result counts from when ES closed the record. Runs that the copy does not know are runs without a record (section 7).",
	"- When ES was stopped for longer than the runtime keeps a finished run, the report of a run that ended in between comes from its end record alone, and its output from what the supervisor left. Without an end record, its record is closed without a report, and the owner gets the notice.",
	"- What is only on a disk that fails is lost, until a store on another host has it.",
	"## 10. What it does not bring",
	"- No list of runs, no search and no route that serves the record. A later change may add a list of a caller's own runs on top of it.",
	"- No access for anyone but the submitter. Whether the owner may read every run through ES is open (section 12).",
	"- No standard error, no live stream and no reading of what a result means.",
	"- No retry, no restart and no choice between runtimes.",
	"- No proof for someone who does not trust the host. A signed digest of the record, or a copy of it on another host, is a separate change.",
	"- Nothing to show to others. The record is private, and ES makes no hash of it. A statement about a run that is signed or shown to others is a document of its own, because a signature no longer fits once a private field is taken out. It holds only the fields that its readers may see. The SHA-256 of a kept output is not among them, since someone can test a guess at a short output against it. A hash over private fields that leaves ES also covers a random value that is stored with them and stays private.",
	"## 11. Order of the work",
	"Each step is one change with its own tests:",
	"1. The record of admission decisions, which this record names. Implemented.",
	"2. The opening and the handoff. Access is decided by the record. Implemented.",
	"3. The supervisor's list of the result files.",
	"4. The pass, the final report, the interface of the store for content, the kept result and the notice. `status` answers from a final report.",
	"5. The log that the supervisor saves, the kept log, and deleting output after its time. They come together, so that ES never keeps a log without an end.",
	"6. A second runtime, on the interface between ES and a runtime.",
	"Step 2 brought the installation database to format 3, with the table `es_run`. `run_record_docs_contract_test.go` fails when a table that it does not know joins that schema, and then asks for section 1 to be brought up to date.",
	"## 12. Open questions for the owner",
	"- Whether the owner may read every run through ES, and not only the runs that they submitted. A page that shows all runs needs it.",
	"- Whether ES is ever to make a statement about a run that is signed or shown to others. Section 10 says what holds for one.",
	"- The names that callers and the owner will see: \"run record\" itself, the fields and values of the record and of the answers in section 7, the setting for how long output is kept, the place of the notices, and the commands that read and trim the record. This page describes them in words and fixes none. They are agreed before the step that shows them ([naming rules](../system_overview/naming.md), section 1). Step 2 shows callers one new message, for a record that ES cannot read, and shows the owner log lines that begin with `es run record:`.",
}

// runRecordPointers holds what other pages say about the run record: those that
// rule out an ES-owned record of runs, those that rule out deleting in the
// staging folder, and those that lead a reader to the contract.
var runRecordPointers = []struct {
	path string
	text string
}{
	{
		".docs/execution_lifecycle/contracts.md",
		"The [run record](run_record.md) is the one accepted exception to the first two absences: one record for each run that ES admits, with its submitter, its handoff and its end, but no state in between. Its first part is implemented: the submitter, which decides who may ask about the run (section 4, run submitter), and the handoff. The end is not, and no other section of this document includes it.",
	},
	{
		".docs/execution_lifecycle/design.md",
		"One exception is accepted: the [run record](run_record.md). ES keeps one record for each run that it admits. Its first part is implemented, with the run's submitter and its handoff. ES is also to look after the open records in one read-only pass, which is not implemented. The record is no lifecycle-state store, and the pass repairs, retries and schedules nothing.",
	},
	{
		submitRecoveryDoc,
		"it is neither a lifecycle store nor a capability probe, and status, logs and results stay projected from Nomad. The [run record](run_record.md) is to use the same pass (its section 6) and to change where they come from once a run has ended or Nomad no longer holds it (its section 7), which is not implemented either. It stays open while the claim can still send the run and the run has no end record (its section 5).",
	},
	{
		".docs/system_overview/architecture.md",
		"Accepted for every run: a [run record](../execution_lifecycle/run_record.md), which holds the submitter, the handoff and the end of each run that ES admits. The submitter and the handoff are implemented: ES stores them in its installation database, and they decide who may ask about the run or cancel it. The end is not implemented. The runtime stays the authority on whether a run that it holds goes on, and ES is to answer from its own copy only once the run has ended, never started, or is no longer held by the runtime.",
	},
	{
		".docs/mvp.md",
		"Do not widen it into an ES-owned lifecycle model. The accepted [run record](execution_lifecycle/run_record.md) decides who may read it. Once ES also records how a run ended, which is not implemented, status answers from the record only for a run that has ended, never started, or is no longer held by the runtime.",
	},
	{
		"README.md",
		"- [.docs/execution_lifecycle/run_record.md](.docs/execution_lifecycle/run_record.md) for the run record: what ES itself keeps about each run it admits, and what it is to keep later",
	},
	{
		".docs/standing_rules/execution_admission_and_custody.md",
		"One narrow exception is accepted and not implemented, to this rule and to every page that repeats it: once the time that the owner set for a finished run's output is over, or when the owner trims the record of that run, ES deletes the run's own output in the staging folder: its result files, and the log and the list of those files that ES's supervisor left. The conditions are those of the [run record](../execution_lifecycle/run_record.md), section 9. The right to delete comes from the owner, who set the time or trims the record, not from the end of the run or from its output. Everything else of a run root stays retained.",
	},
	{
		".docs/standing_rules/execution_admission_and_custody.md",
		"future reclamation requires a separately governed ES-owned design and cannot be inferred from lifecycle or retained-result facts. The one accepted exception, not implemented, is a finished run's own output ([run record](../execution_lifecycle/run_record.md), section 9).",
	},
	{
		".docs/standing_rules/execution_admission_and_custody.md",
		"The [run record](../execution_lifecycle/run_record.md) does say what a run did. It is a narrow exception to that prohibition: it holds how a run began and how it ended, and no state in between. How a run began is implemented, and how it ended is not.",
	},
	{
		".docs/execution_lifecycle/implementation.md",
		"result behavior never authorizes staging deletion. One exception is accepted and not implemented: the [run record](run_record.md), section 9, deletes a finished run's own output there once the time that the owner set for it is over, or when the owner trims the record.",
	},
	{
		".docs/execution_lifecycle/design.md",
		"the current slice attempts no whole-run-root cleanup. One exception is accepted and not implemented: the [run record](run_record.md), section 9, deletes a finished run's own output there once the time that the owner set for it is over, or when the owner trims the record.",
	},
	{
		".docs/execution_lifecycle/es_execution_admission_model.md",
		"without inferring deletion authority from lifecycle or result facts. One exception is accepted and not implemented: the [run record](run_record.md), section 9, deletes a finished run's own output there once the time that the owner set for it is over, or when the owner trims the record.",
	},
	{
		".docs/system_overview/contracts.md",
		"or reclamation policy is selected. One exception is accepted and not implemented: the [run record](../execution_lifecycle/run_record.md), section 9, deletes a finished run's own output there once the time that the owner set for it is over, or when the owner trims the record.",
	},
	{
		".docs/system_overview/remote_alpha_beta_es_runtime_ownership_normalization.md",
		"without deriving deletion authority from lifecycle or result facts. One exception is accepted and not implemented: the [run record](../execution_lifecycle/run_record.md), section 9, deletes a finished run's own output there once the time that the owner set for it is over, or when the owner trims the record.",
	},
}

const runRecordDecision = "- Run record (accepted direction; the submitter and the handoff are implemented, the rest is not): ES keeps one record of its own for each run that it admits: its submitter, its handoff to a runtime, one final report of how it ended, and what ES kept of the output. Its contract is `.docs/execution_lifecycle/run_record.md`. " +
	"- It narrows the ban on a broad ES lifecycle store and does not lift it. The record never says that a run is waiting or running, holds no history of states and no list of attempts, and starts, retries, moves and stops nothing. The runtime stays the authority on whether a run that it holds goes on. " +
	"- ES reads it to answer about a run, to decide who may ask, and to tell whether a `cancel` still has anything to stop, never to admit or refuse a request or to answer a resent submit. " +
	"- It is separate from the record of admission decisions (Workstream D decision record): that one says what ES decided about a request, this one where a run went and how it ended. " +
	"- ES keeps a finished run's result and log for 30 days, a time that the owner can change, and then deletes them, with the run's own output in the staging folder and nothing else there. The record stays until the owner trims it, which deletes that output sooner. " +
	"- ES's supervisor leaves the log and a list of the result files in the run's own folder, and ES collects them whenever it is there. The facts go into ES's database, and logs and results into a store for content. Both are behind interfaces that name no host, so that neither ties ES to one host. " +
	"- Whether the owner may read every run through ES, and the names in the record and in the answers, are open, and the owner decides them."

// runRecordRules holds what the lifecycle contracts say about the part of the run
// record that is current behavior: who may ask about a run, and by which steps ES
// answers a caller that may not.
var runRecordRules = []string{
	"- `status`, `logs`, `result` and `cancel` answer only the run's submitter. Any other allowed caller gets exactly the answer for a `run_id` that names no run, but for the one exception at the end of the next point. As a rule that is `404 execution_not_found` with the message `execution was not found`. " +
		"For that caller ES reads no allocation, logs or result bytes, retains nothing and sends no stop request.",
	"- When the run of another caller has a run record, ES takes the steps after reading that record with a `run_id` that it draws for this request and that names no run. So nothing that Nomad or a disk tells about the run can reach the answer. " +
		"When such a run has no run record, ES looks up the run's own job, and for `result` opens the run's retained folder before and authenticates its record, when one exists. " +
		"What keeps ES from reading one of these, such as a Nomad that breaks off its answer or a disk that answers no read, can then show that the run is there.",
	"- ES records the submitter in three places. The first decides: ES's own [run record](run_record.md), which ES stores for each run that it admits, before it creates anything for the run or sends Nomad the job. The submitter that it names is the run's submitter, whatever the other two places say. " +
		"A run that an ES from before the run record submitted has none, and neither has one whose record was lost with the installation database. For such a run the other two places decide.",
	"- A run whose run record says that it was never taken does not exist for its submitter either: these four routes answer `404 execution_not_found`, and ES asks Nomad nothing about it. " +
		"But an ES without submit configured answers `status`, `logs` and `cancel` with `503 execution_runtime_unavailable`, as it does for every `run_id`. " +
		"The record says that a run was never taken once ES has stored that it did not try to send the run to Nomad. " +
		"As long as the record does not say so, the submitter may ask about the run, whether its handoff is confirmed or not.",
	"- ES holds the run records in memory. It reads them from its installation database when it starts, and does not start when it cannot. From then on it takes over each change once it knows that the change is stored. " +
		"So these four routes wait for no disk under `state.dir`, and for no other request that stores something there, to learn what the run record says. " +
		"After a write whose outcome ES could not tell, the database can hold that change while these routes do not know it, until ES is started again (section 5C). " +
		"Were ES ever unable to read a record, they would answer every caller `503 execution_runtime_unavailable`, and ES would ask Nomad nothing.",
	"ES serves a retained result only when both this record and the run record, where there is one, name the caller.",
	"- Before the job lookup, ES reads its run record (section 4, run submitter). That record decides who may ask. For a run that has none, the job's run submitter decides, right after the lookup. A run the caller did not submit gets the answer that section 4 gives it, before any allocation read.",
}

var nestedListItem = regexp.MustCompile(`(?m)^[ \t]+(?:[-*+]|[0-9]+[.)])[ \t].*$`)

// TestRunRecordContractIsDocumented holds the page to its text, and the pages
// that point to it to what they say about it.
func TestRunRecordContractIsDocumented(t *testing.T) {
	page := mustRead(t, runRecordDoc)
	// markdownBlocks drops the indentation, which is what makes a rule a part of
	// the rule above it.
	if nested := nestedListItem.FindString(page); nested != "" {
		t.Errorf("%s has a list inside a list, which runRecordText cannot show, at %q: write it as its own list or as sentences", runRecordDoc, nested)
	}
	blocks := markdownBlocks(page)
	for i := range max(len(blocks), len(runRecordText)) {
		got, want := "", ""
		if i < len(blocks) {
			got = compactText(blocks[i])
		}
		if i < len(runRecordText) {
			want = runRecordText[i]
		}
		if got != want {
			t.Errorf("%s differs from the reviewed text at entry %d:\n got: %q\nwant: %q\nupdate runRecordText in the same change", runRecordDoc, i, got, want)
			break
		}
	}
	for _, pointer := range runRecordPointers {
		assertContainsAll(t, "what "+pointer.path+" says about the run record", compactText(mustRead(t, pointer.path)), pointer.text)
	}
	assertContainsAll(t, "what the lifecycle contracts say about who may ask", compactText(mustRead(t, ".docs/execution_lifecycle/contracts.md")), runRecordRules...)
	assertContainsAll(t, "the Workstream C record accepts the run record", workstreamRecord(t, "C"), runRecordDecision)
}

// runRecordSections lists the sections of other pages whose rules the run record
// takes over by their number.
var runRecordSections = []struct {
	path    string
	heading string
}{
	{".docs/execution_lifecycle/contracts.md", "## 8. Logs contract"},
	{".docs/execution_lifecycle/contracts.md", "## 9. Result contract"},
	{".docs/execution_lifecycle/contracts.md", "## 12. Allocation-selection contract"},
	{".docs/execution_lifecycle/contracts.md", "## 12A. One start per run"},
	{submitRecoveryDoc, "## 18. Selected Public Wiring"},
	{".docs/execution_lifecycle/design.md", "## 6. Current lifecycle invariants"},
	{".docs/system_overview/naming.md", "## 1. Who chooses a name"},
}

// TestRunRecordRefersToSectionsThatExist fails when a section that the page
// takes a rule from is renumbered, renamed or dropped.
func TestRunRecordRefersToSectionsThatExist(t *testing.T) {
	for _, section := range runRecordSections {
		if !slices.Contains(strings.Split(mustRead(t, section.path), "\n"), section.heading) {
			t.Errorf("%s has no heading %q: %s refers to that section by its number, so change both", section.path, section.heading, runRecordDoc)
		}
	}
}

// controlStateTables lists the tables of ES's installation database. es_decision
// is the record of admission decisions, es_run holds the opening and the handoff
// of each run, step 2 of the page's section 11, and es_owner_policy holds the
// revisions of the owner policy.
var controlStateTables = []string{"es_installation", "es_floor", "es_decision", "es_run", "es_owner_policy"}

var createdTable = regexp.MustCompile("(?i)CREATE\\s+(?:TEMP\\s+|TEMPORARY\\s+)?TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?[\"\\[`]?(\\w+)")

// TestRunRecordPageKnowsEveryTableOfTheDatabase fails when the installation
// database gains a table that controlStateTables does not list, because a later
// step of the run record would bring one, and section 1 of the page says which
// steps are implemented.
func TestRunRecordPageKnowsEveryTableOfTheDatabase(t *testing.T) {
	var tables []string
	err := filepath.WalkDir("es/controlstate", func(file string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || strings.HasSuffix(file, "_test.go") || !slices.Contains([]string{".go", ".sql"}, filepath.Ext(file)) {
			return err
		}
		source, err := os.ReadFile(file)
		for _, match := range createdTable.FindAllStringSubmatch(string(source), -1) {
			tables = append(tables, match[1])
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range controlStateTables {
		if !slices.Contains(tables, table) {
			t.Errorf("found no CREATE TABLE %s in es/controlstate, so this test no longer sees the schema of the installation database", table)
		}
	}
	for _, table := range tables {
		if !slices.Contains(controlStateTables, table) {
			t.Errorf("the installation database has the new table %s: if it belongs to the run record, bring section 1 of %s, the contracts and runRecordPointers up to date, and then list it in controlStateTables", table, runRecordDoc)
		}
	}
}
