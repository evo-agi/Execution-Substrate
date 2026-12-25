package executionsubstrate_test

import (
	"strings"
	"testing"
)

// ES records every admission decision it makes in its installation database
// (.docs/execution_lifecycle/contracts.md, section 5C). The tests below pin
// that contract, the operator's procedures around the record and what the
// other documents say about it. TestDecisionRecordContractNamesWhatTheCodeWrites,
// in es/admission, holds the contract's tables and numbers to the code.

// decisionRecordContract is section 5C of the execution contracts, whole and
// in order: each heading, paragraph, bullet and table row.
var decisionRecordContract = []string{
	"## 5C. Admission decision record contract",
	"### Purpose",
	"ES keeps a record of what it decided on each `:prepare` and each `:submit`, and why: every admit and every refusal, each with the facts it rests on. " +
		"The [Workstream D decision record](../standing_rules/workstream_decisions.md#workstream-d-decision-record) accepts this record and sets its conditions.",
	"- The record is evidence and gives no permission. " +
		"ES never reads it to admit or refuse a request or to answer a resent one, so a recorded admit permits nothing, and no delivery of a keyed submit is judged by it.",
	"- It says what ES decided and nothing about what the run did afterwards. It is no lifecycle store: Nomad stays the authority on a run.",
	"- It records the decisions of the owner policy (section 5D) and of ES's fixed checks.",
	"### What gets an entry",
	"- Every `:prepare` and every `:submit` of a caller that section 4 accepts gets an entry, whatever ES answers: a body that ES cannot read as a request, a refusal at any check, a dependency that does not answer, and an admit.",
	"- A request that section 4 refuses, with `401` or `403` in plain text, gets none, so a caller that ES does not serve cannot fill the record. No other route writes to it.",
	"- ES stores the admit of a `:submit` after every check of the request has passed and the run has its run ID, and before it creates anything for the run in the staging folder or sends Nomad the job.",
	"- A run that ES admitted can still stop before Nomad has confirmed its job. " +
		"ES then stores a second entry with the same `run.id`: outcome `refuse` when ES did not try to send Nomad the job, and `unknown` when it tried and Nomad did not confirm the job, also when ES could not reach Nomad.",
	"- An admit with no second entry says that ES admitted the run, and no more: ES can have stopped in between. Whether the run exists is Nomad's to say.",
	"- The private reliable-submit path, which has no caller yet, stores no entry. " +
		"The change that gives it one must record its decisions here (`.docs/execution_lifecycle/reliable_submit_operational_handoff.md`, section 8, `CP-DECISION-RECORD`).",
	"### Entry",
	"An entry is one JSON object. Its fields come in this order, and a field that does not apply is left out:",
	"| Field | What it holds |",
	"| --- | --- |",
	"| `schema` | `name`, `execution-substrate.admission-decision`, and `version`, `v2`. A reader compares both for equality. |",
	"| `sequence` | The number of the entry: 1 for the first, and one more for each next one. |",
	"| `previous` | The SHA-256 of the exact bytes of the entry before, written as `sha256:` and 64 hexadecimal digits; 64 zeros in entry 1. |",
	"| `installation` | `id` and `epoch` of the installation that wrote the entry (`.docs/system_overview/configuration.md`, ES, \"state\"). |",
	"| `time` | When ES wrote the entry, by its host's clock, in UTC to the millisecond, such as `2026-12-24T15:04:05.006Z`. |",
	"| `salt` | 128 random bits, drawn anew for each entry, as 32 hexadecimal digits. Someone who has only an entry's hash cannot test a guess at the entry against it. |",
	"| `operation` | `prepare` or `submit`. |",
	"| `outcome` | `admit`, `refuse` or `unknown`. |",
	"| `stage` | Where ES stopped (below). Not in an admit. |",
	"| `answer` | The refusal that ES answered with: its HTTP `status`, `code` and `message`. Where the message quotes the request, the record leaves the quoted text out. " +
		"Not in an admit. |",
	"| `run` | `id`, the run ID of an admitted `:submit`. |",
	"| `caller` | The SPIFFE ID of the ES caller of the connection. |",
	"| `request` | `digest`, the SHA-256 of the exact bytes of the request body, left out when ES did not read the whole body; and `trace_id`, the trace ID in ES's log lines about the request, which the caller can choose. |",
	"| `artifact` | The artifact to run, once ES has checked the request's fields. `digest` is the one the request names. " +
		"`evidence_digest` is there once ES has read the evidence. " +
		"`type`, `publisher`, `signer_key_id` and `network_access` (only when it is true) are there once ES has verified the evidence's signature, and come from the evidence. " +
		"The publisher chose the `type`, so ES leaves out one that is not 1 to 128 letters, digits and `.`, `_`, `+`, `/` or `-`: the evidence holds it. |",
	"| `mounts` | The mount artifacts, each with the fields of `artifact`, in the order of the request, up to the last one ES looked at. Only on a `:submit`. |",
	"| `runtime_profile` | The runtime profile the run gets. |",
	"| `policy` | The owner policy, once ES has asked it about the run: its `revision` and `digest` (section 5D), and `permits`, what its rules permitted, in the order ES asked. " +
		"Each of these has `effect`, which is `run`, `use_network` or `mount`; for a mount `mount`, the digest of the mounted artifact; and `rules`, the ids of the rules that permitted it, at most 4, with the number of the others in `more_rules`. " +
		"An effect that ES refused is not in it. |",
	"| `trust` | The EGS trust model that ES judged by: its `sequence`, and `lists_digest`, the digest of its lists as ES's trust floor keeps it. " +
		"Left out when ES accepted no answer of EGS for that check. |",
	"| `config` | `digest`, the SHA-256 of the exact bytes of the `es.json` that ES started with, as `sha256sum` prints it for that file. " +
		"It does not cover the files that `es.json` names. |",
	"| `release` | The ES build: `revision`, its git commit, and `executable`, the SHA-256 of its executable. " +
		"Left out for a build that is not from a clean git checkout, and on macOS. |",
	"`stage` is one of these:",
	"| Stage | What ES was doing |",
	"| --- | --- |",
	"| `request` | Reading the body as a request and checking its fields. |",
	"| `runtime` | `:submit` only: checking that ES is configured to submit to Nomad. |",
	"| `trust_model` | Asking EGS for its trust model and judging the answer. |",
	"| `artifact` | Reading the artifact's discovery record and evidence, verifying them, judging the signer and the artifact by the trust model, and checking the request against what the evidence declares. |",
	"| `workload_vault` | Reading the workload-zone Vault configuration. |",
	"| `network_grant` | Resolving the runtime profile the request names, and deciding the workload grants (section 5B). |",
	"| `owner_policy` | Asking the owner policy whether the run may run and, for a run that gets a network, whether it may use it (section 5D). |",
	"| `payload` | Reading the payload of a `static-script` and checking its shape. |",
	"| `execution` | Working out how to run the artifact. " +
		"On a `:submit` this includes its type, capabilities and platform, its payload, and the files and folders on ES's host. |",
	"| `mounts` | `:submit` only: reading and judging each mount artifact, asking the owner policy about it, and checking the target paths. |",
	"| `nomad_access` | `:submit` only: checking that Nomad enforces access control, and making the run ID. |",
	"| `staging` | After the admit: writing the run's files in the staging folder. |",
	"| `trust_recheck` | After the admit: asking EGS again and judging every artifact of the run by the new answer. The entry's `trust` is that answer's. |",
	"| `nomad_register` | After the admit: sending Nomad the job. Its outcome is `unknown`. |",
	"The entry does not hold the workload grant that matched. " +
		"The publisher, the signer key, the type, the runtime profile, the caller and the `config` digest say which rule did: at most one rule matches a run. " +
		"Naming an egress lane here waits for WI-4, which gives lanes other than `unrestricted` a meaning.",
	"These fields and stages are all of `v2`. " +
		"Entries of `v1` are from before the owner policy: they have no `policy`, and in place of the stages `owner_policy` and `payload` they have `content_policy`, for two checks that searched the script's text. " +
		"A change of ES that adds a field or a stage, removes one or gives one another meaning writes entries of a new version and gives the database a new format, so that an older ES refuses the database instead of calling its record damaged. " +
		"The entries already written keep their version, so one record can have entries of more than one.",
	"### How the record is kept",
	"- The record is part of ES's installation database (`.docs/system_overview/configuration.md`, ES, \"state\"). ES has the disk hold each entry before it answers.",
	"- An entry never changes, and is only added after the newest one. " +
		"Since each entry names the hash of the one before it, an entry cannot be changed, left out or put in without changing every later one. " +
		"ES checks the whole record each time it starts and refuses to start on one that does not add up. " +
		"No later entry names the newest one yet: a change to that one shows only beside its hash in the log or in a printed copy.",
	"- ES writes one log line for each entry: `es decision: entry <n>, <hash>: <operation>, <outcome>, trace <trace ID>`. " +
		"The hash is the one the next entry names, so logs kept on another host show a record that was changed or cut after them.",
	"- ES deletes no entry. The record takes 1,000,000 entries, of at most 32 KiB each: usually about 1.6 KB, and about 6 KB for a run with eight mounts. " +
		"Once it has room for fewer than 100,000 more, ES says in its log, every 1,000 entries, how much room is left.",
	"- At most 100,000 of them are of one caller, so that no caller can fill the record alone. " +
		"Once a caller has room for fewer than 10,000 more, ES says in its log, every 1,000 entries of that caller, which caller it is and how much room it has left. " +
		"The second entry of an admitted run counts, but is stored even when its caller has no room left.",
	"- No request makes an entry too long. " +
		"Of what a caller or a publisher chooses, an entry holds only digests and a trace ID, which have a fixed length, and for each artifact a type of at most 128 characters. " +
		"Of the owner's rules it holds at most 4 ids for each effect. " +
		"It also holds SPIFFE IDs: the owner's SPIRE registrations choose those, and must keep to the 2,048 bytes that the SPIFFE standard allows, because ES does not check that.",
	"- The owner reads and trims the record with `es state decisions` and `es state trim-decisions`, with ES stopped (`.docs/system_overview/configuration.md`, ES, \"state\"). " +
		"Only the user ES runs as, and root, can read it: no route serves it, and `GET /health` says only whether it takes entries.",
	"### Without a record there is no admission",
	"- When ES cannot store the entry of a decision, it answers `503` `decision_record_unavailable` in place of that decision, admits nothing, and writes the reason to its log. " +
		"For a `:submit` that is before anything is staged or sent to Nomad. " +
		"The message is `ES could not record its decision, so it admitted nothing: send the request again, and tell the operator if this repeats`.",
	"- That holds for a refusal too, so that every refusal with another code is in the record. " +
		"Two answers are not: the second entry of an admitted run, which ES tries once and whose failure it only logs, because the answer about the run says more; and an answer to a caller that section 4 refuses.",
	"- When the disk has no room for an entry, because it is full or a quota is used up, nothing was stored. " +
		"ES answers as above for as long as that lasts, tries the disk again with each request, and goes on without a restart once there is room.",
	"- When ES cannot tell whether the disk holds an entry, as after a disk error at the last sync of a write, the record takes no further entry, and ES answers every `:prepare` and `:submit` as above, until it is restarted: check the disk, then restart ES.",
	"- When the record is full, ES refuses every decision in the same way until the owner trims it. " +
		"When one caller has no room left, ES refuses the requests of that caller in the same way until a trim has removed entries of it, and decides on those of the other callers as before.",
	"- `GET /health` answers `\"ready\": false`, with `\"decision_record\": " +
		"\"unavailable\"` under `readiness`, while the record takes no entry from any caller: after a write of unknown outcome, when the record is full, and after an entry that ES could not store, until it has stored one again. " +
		"When the disk had no room for that entry, ES is ready again as soon as there is room: to see that, each `GET /health` until then writes a file of 64 KiB to `state.dir`, syncs it and removes it. " +
		"That file is not the database, so `GET /health` does not see a limit that stops only the database from growing, such as a limit on the size of a file for the ES process: " +
		"ES is then ready while it refuses every request. ES notices a disk without room at the first entry it cannot store, not before.",
	"- A caller that leaves before the answer does not keep its request out of the record.",
	"### Showing a decision to others",
	"- An entry is private: it names callers, publishers and artifacts. ES signs none and sends none anywhere. " +
		"Only the entry's number, hash, operation, outcome and trace ID go into ES's log, and the caller's SPIFFE ID once that caller has little room left in the record or none.",
	"- An entry is checked as a whole, so a copy with a field taken out no longer fits its hash, and would not fit a signature over it either. " +
		"A statement about a decision that is signed or shown to others is therefore a document of its own. " +
		"It holds only the fields that its readers may see, and can name the entry by its hash. ES makes no such document yet.",
	"- The `salt` stays private with the entry. " +
		"So do `request.digest` and `config.digest`: each is a digest, without a salt, of text that is private, and a guess at that text can be tested against it.",
	"### Limits",
	"- The record proves nothing by itself against someone who can write the database, which is the user ES runs as, and root: they can write a whole new record that adds up. " +
		"A hash kept elsewhere, in a printed copy or in logs on another host, shows it.",
	"- A record that ends early, as after the database was restored from a copy, adds up as well. It shows only beside a longer copy or a log. " +
		"After `es state restore` the numbers go on from the restored record under a higher epoch, so the same `sequence` can be in two copies with two epochs. " +
		"Two restores from one copy give the same epoch: then only the hash tells the entries apart.",
	"- An ES that stops, or that fails with a Go panic, while it judges a request leaves no entry for it, and the caller has no answer.",
	"- An entry whose write had an unknown outcome can be in the record although ES answered its caller `decision_record_unavailable`. " +
		"If it is an admit, ES did not start that run.",
	"- `time` follows the host's clock, which can step. `sequence` gives the order.",
	"- A disk that hangs holds the request, past `http.write_timeout_seconds` too. " +
		"When the disk goes on, ES goes on: it can start an admitted run whose caller can no longer get the answer.",
	"- A caller that section 4 accepts can use up its own room in the record with requests, and ten such callers together can fill the record for everyone. " +
		"A caller is one SPIFFE ID, so whoever can issue client certificates below an allowed path prefix can be all ten. " +
		"Many requests of one caller also slow the others down, because ES stores one entry at a time.",
	"- The request digest lets a person who has the record and a guess of a whole request body check that guess.",
	"- A trim leaves the file of the database at its size, and ES uses the room again.",
	"### Guardrails",
	"- The record never holds a secret or payload text. " +
		"Of the owner policy it holds the revision, the digest and the ids of rules, and not what a rule says. " +
		"Of the request it holds the artifact digests it names, the trace ID and one of the fixed runtime profile names, and no other text: no environment key or value, argument, annotation, path or unknown field. " +
		"A message of ES that quotes the request is recorded without the quote.",
	"- No admission, answer, claim or readiness value reads what an entry says. " +
		"In admission, ES's code adds entries, asks whether the record takes them, and has no other use of the record. " +
		"ES counts the entries, in all and for each caller, only to know whether the record has room for one more.",
	"- The record is not a public surface: no request field and no producer declaration names it. " +
		"The code above and `decision_record` in `GET /health` tell a caller that it exists and whether it takes entries, and nothing else does.",
	"- `sequence`, `previous` and the entry's exact bytes are for checking the record. They are no idempotency key, no claim and no proof to a third party.",
}

// decisionRecordProcedures are the bullets on the record in the operator's
// section on the installation database.
var decisionRecordProcedures = []string{
	"- Read the record of admission decisions with ES stopped, as the user ES runs as: `es state decisions -config <es.json> > <file>`. " +
		"It writes the entries to standard output as they are stored, the oldest first, one JSON object on each line, and then one line to standard error that names the installation, its epoch, the first and the last entry, and the hash of the last. " +
		"With `-after <n>` it writes only the entries after number `<n>`, and fails when the record ends before `<n>`. " +
		"It checks the whole record as it reads, and fails on one that does not add up. Keep the file where only you can read it: it is as private as the record.",
	"- Remove old entries only from a record you have printed, and keep that copy on another host. " +
		"With ES stopped, run `es state trim-decisions -config <es.json> -through <n> -hash <hash>`, which removes the entries up to number `<n>`. " +
		"`<hash>` is the `previous` value of the entry after `<n>` in your copy. " +
		"The command removes nothing when entry `<n>` of the record has another hash, so it removes only what you have copied. " +
		"The newest entry always stays, because the next one names its hash: to remove all others, give the number before the newest entry and the newest entry's `previous` value. " +
		"The command needs a little free space on the disk: free some first when the disk is full. " +
		"ES uses the room of the removed entries again, but the file does not get smaller, and until then their text can still be read in it.",
	"- The record has room for 1,000,000 entries, and ES deletes none. " +
		"Full, it takes about 2 GB on the disk that holds `state.dir`, and about 6 GB when most entries are of runs with eight mounts. " +
		"Each start of ES, each `es state` command but `init`, `es policy install` and `es policy show` read all of it. " +
		"For a full record that takes some seconds, or about a minute after a reboot of the host, when the file is not in memory, and `es state restore` reads it twice. " +
		"`scripts/01_bringup.sh` and `scripts/10_health_check.sh` wait 30 seconds for ES: give them a higher `READY_TIMEOUT_SECONDS` when the record is large. " +
		"Once there is room for fewer than 100,000 more entries, ES says so in its log, every 1,000 entries. A full record stops every admission until you trim it.",
	"- At most 100,000 entries of the record are of one caller, which is one SPIFFE ID. " +
		"Once a caller has room for fewer than 10,000 more, ES says so in its log, every 1,000 entries of that caller, and names it. " +
		"ES refuses a caller that has no room left until you trim the record, and goes on with the others. " +
		"A trim gives a caller back the room of the entries of that caller that it removes. Find out first why the caller sent that many requests. " +
		"When it should not have, stop it: `authorization.allowed_spiffe_path_prefixes` says which callers ES serves.",
	"- When ES answers `503` `decision_record_unavailable`, its log names the cause on a line that starts with `es decision: ES could not record a decision`. " +
		"When the record is full, or the caller has no room left in it, trim it. " +
		"When the log says that the disk refused a write, make room on the disk that holds `state.dir`, or raise the quota there: ES goes on by itself. " +
		"When it says that the outcome of an earlier write is unknown, or names another error of the disk, check that disk, then restart ES. " +
		"While the record takes no entry from any caller, `GET /health` says that ES is not ready, with `\"decision_record\": " +
		"\"unavailable\"`, and ES logs the cause on a line that starts with `es health: the record of admission decisions takes no entry`.",
	"- The database has a format, 3 since it holds the owner policy. " +
		"ES and its commands leave a database of an older format as it is until there is a policy to store: " +
		"`es policy install` brings it to format 3 with the first revision, and `es state restore` does with a `-policy-floor` above 0. " +
		"Both keep the installation, the floors and the record. " +
		"An older ES refuses a database of format 3. So before you install the first policy on a host where you may go back, stop ES and copy the folder. " +
		"To go back, stop ES, keep the folder of format 3 elsewhere for its record, put the copy in its place, and apply the restore rule above with the older ES. " +
		"That ES keeps no floor for the owner policy. " +
		"So when you upgrade it again, apply the restore rule with the new ES as well, before you install a policy: without `-policy-floor` and `-policy-digest` from your record, the new ES would also start under a revision older than your newest.",
}

func TestTheDecisionRecordContractIsPinned(t *testing.T) {
	section := compactDocSection(t, mustRead(t, ".docs/execution_lifecycle/contracts.md"), "\n## 5C. ", "\n## 5D. ")
	rest := section
	for _, want := range decisionRecordContract {
		after, found := strings.CutPrefix(rest, want)
		if !found {
			t.Fatalf("section 5C reads\n%.300s\nwhere the pinned contract says\n%s", rest, want)
		}
		rest = strings.TrimPrefix(after, " ")
	}
	if rest != "" {
		t.Fatalf("section 5C goes on with text that is not pinned:\n%.300s", rest)
	}
}

func TestTheOperatorsProceduresForTheDecisionRecordArePinned(t *testing.T) {
	state := compactDocSection(t, mustRead(t, ".docs/system_overview/configuration.md"), "\n### state\n", "\n### The owner policy\n")
	if want := " " + strings.Join(decisionRecordProcedures, " "); !strings.HasSuffix(state, want) {
		t.Fatalf("the ES state section ends with\n%s\nwant\n%s", state[max(0, len(state)-len(want)):], want)
	}
}

// TestTheDocsAroundTheDecisionRecordSayWhatItIs pins what the documents
// outside section 5C say about the record: the refusal it adds to Prepare and
// Submit, where the code stores an entry, what the private reliable-submit
// path must do first, the log line, and how the operator reads it.
func TestTheDocsAroundTheDecisionRecordSayWhatItIs(t *testing.T) {
	contracts := mustRead(t, ".docs/execution_lifecycle/contracts.md")
	assertContainsAll(t, "Prepare contract", compactDocSection(t, contracts, "\n## 5. Prepare contract\n", "\n## 5A. "),
		"- No proto-execution state or durable ES execution record is created. The entry in the record of admission decisions (section 5C) says what ES decided and names no run.",
		"| ES cannot store its decision (section 5C) | `503` | `decision_record_unavailable` |",
	)
	assertContainsAll(t, "Submit contract", compactDocSection(t, contracts, "\n## 6. Submit contract\n", "\n## 7. "),
		"- No durable ES lifecycle record is created. The entry in the record of admission decisions (section 5C) says what ES decided, not what the run does.",
		"| ES cannot store its decision (section 5C) | `503` | `decision_record_unavailable` |",
	)
	assertContainsAll(t, "implementation", compactText(mustRead(t, ".docs/execution_lifecycle/implementation.md")),
		"| `es/admission/decision_record.go` | What ES puts into its record of admission decisions for one `:prepare` or `:submit`, the refusal when an entry cannot be stored, and the log line of each entry | "+
			"How the record is stored, checked and trimmed (`es/controlstate/decision.go`), what a run does after its admission, any decision | "+
			"This keeps every admit and refusal in one record without letting the record decide |",
		"10. Store the admit in the record of admission decisions (contracts section 5C), then return the `PrepareResult`. "+
			"When the entry cannot be stored, refuse with `503 decision_record_unavailable`.",
		"`Prepare` and `Submit` each begin one `decision` (`es/admission/decision_record.go`) and hand it down in the request's context. "+
			"Each step above names its stage there and adds the facts it has established, so the entry of a refusal says where ES stopped and what it knew by then. "+
			"`decision.close`, deferred by both, stores the entry of a refusal and turns the answer into `503 decision_record_unavailable` when it cannot. "+
			"A body that the ES API cannot read as a request reaches the record through `Service.RefuseRequest`.",
		"Then store the admit, with the run ID, in the record of admission decisions (`decision.admit`, contracts section 5C). "+
			"When the entry cannot be stored, refuse with `503 decision_record_unavailable`: nothing below happens. "+
			"A failure of a later step stores a second entry with the same run ID. 10. Derive",
		"- ES stores each admission decision in its installation database and reads none back to decide anything (`es/controlstate/decision.go`, contracts section 5C). "+
			"The entries are no run state.",
		"- No ES-owned checkpoint or terminal decision persistence: the record of admission decisions (section 14) says what ES admitted and refused, not how a run ended",
	)
	assertContainsAll(t, "lock inventory", compactText(mustRead(t, ".docs/execution_lifecycle/es_execution_admission_model.md")),
		"| Lock | `es/controlstate:sqliteStore.mu:sync.Mutex` | The one connection to the installation database, which holds the database's lock for as long as it is open, its closed state, `decisionFailure error`, why the record of admission decisions did not take an entry, which stops further entries after one of unknown outcome, and `entriesOf map[string]int64`, how many entries of that record each caller has | `sqliteStore.Close`; "+
			"`sqliteStore.AppendDecision`, which writes `decisionFailure` and `entriesOf`; `sqliteStore.CheckDecisionRecord`, which writes `decisionFailure`; `sqliteStore.TrimDecisions` and `sqliteStore.verify`, which write `entriesOf` | `sqliteStore.Installation`, `sqliteStore.Floor`, `sqliteStore.RaiseFloor`, `sqliteStore.ConfirmFloor`, `sqliteStore.AddOwnerPolicy`, `sqliteStore.OwnerPolicyRevisions`, `sqliteStore.AppendDecision`, `sqliteStore.CheckDecisionRecord`, `sqliteStore.DecisionRange`, `sqliteStore.Decisions`, `sqliteStore.TrimDecisions`, `sqliteStore.verify` | One open installation database, one ES process |",
	)
	assertContainsAll(t, "map beside a lock", compactText(mustRead(t, ".docs/execution_lifecycle/es_execution_admission_model.md")),
		"It also finds one map, `sqliteStore.entriesOf`: how many entries each caller has in the record of admission decisions. "+
			"The stored record is what counts: `sqliteStore.verify` counts it anew each time the database is opened, and while it is open no other process can write to it. "+
			"The map says only whether the record has room for one more entry of a caller, and is no claim, lease or run state.",
		"any map beside a synchronization field except `sqliteStore.entriesOf` (§7.4),",
	)
	assertContainsAll(t, "reliable submit commissioning gate", compactText(mustRead(t, ".docs/execution_lifecycle/reliable_submit_operational_handoff.md")),
		"| `CP-DECISION-RECORD` | Every delivery that ES admits or refuses on this path has an entry in the record of ES's admission decisions (`.docs/execution_lifecycle/contracts.md`, section 5C), the admit before the provider can send the job, and ES admits nothing that it cannot record. "+
			"Today this path stores no entry. A delivery that a stored claim answers is no admission decision and gets none. |",
	)
	assertContainsAll(t, "observability", compactText(mustRead(t, ".docs/system_overview/observability.md")),
		"ES logs one plain line outside this event model for each entry of its record of admission decisions (`.docs/execution_lifecycle/contracts.md`, section 5C): "+
			"`es decision: entry <n>, <hash>: <operation>, <outcome>, trace <trace ID>`. When it cannot store an entry it logs `es decision: "+
			"ES could not record a decision (<operation>, <outcome>, trace <trace ID>): <error>`, and once the record has little room left, in all or for one caller, it logs how much, every 1,000 entries. "+
			"For a `GET /health` while the record takes no entry from any caller it logs `es health: the record of admission decisions takes no entry: <error>`. "+
			"The line about one caller's room, and the error once that caller has none left, name the caller by its SPIFFE ID. "+
			"The lines carry nothing else of the request or the decision: the record is where the decision is kept, and a log line is no decision.",
	)
	assertContainsAll(t, "deployment of the binaries to the Remote Alpha host", compactText(mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md")),
		"The new ES does not start without an owner policy, so check-only and apply look for one in the installation database that `state.dir` in `es.json` names. "+
			"A database without one is the blocker `owner_policy`, which says so, and apply then installs nothing and restarts nothing. "+
			"The way out is the first policy, installed with the new `es` while `es.service` is stopped, as `.docs/system_overview/configuration.md` says (ES, \"The owner policy\", \"On a host with an ES from before the owner policy\"). "+
			"The old ES refuses the database after that, so leave `es.service` stopped and run check-only and apply again: apply installs the new ES and starts it. "+
			"A stopped `es.service` is a blocker otherwise. It is only a warning when nothing else is wrong with the unit, there is something to install, "+
			"and the payload's `es policy show`, which the check then runs as the user `es`, names a policy that the new ES starts under. "+
			"The backup that apply makes holds the two binaries and not the installation database. "+
			"Going back to an ES from before the owner policy needs a copy of the folder that `state.dir` names from before the first policy was installed (`.docs/system_overview/configuration.md`, ES, \"state\").",
	)
	for _, script := range []string{"scripts/01_bringup.sh", "scripts/10_health_check.sh"} {
		assertContainsAll(t, script+", which the operator's procedures say waits 30 seconds", mustRead(t, script), `READY_TIMEOUT_SECONDS="${READY_TIMEOUT_SECONDS:-30}"`)
	}
	assertContainsAll(t, "bring-up runbook", compactText(mustRead(t, ".runbooks/system/Governed Execution ES System Bring-Up.md")),
		"ES keeps its record of every admission decision in the same database: what it admitted and refused for each `:prepare` and `:submit`, and why. "+
			"Read it with ES stopped, as the account that runs ES: "+
			"```bash go run ./cmd/es state decisions -config \"${ES_CONFIG}\" > /abs/path/es-decisions.jsonl ``` Expect one JSON object on each line of the file, and on the terminal `es state decisions: installation <id>, epoch <n>: the record has entries 1 to <last> and each names the one before it; printed <count>; entry <last> has the hash sha256:<hash>`, or `the record has no entry` before the first request. "+
			"ES deletes no entry; [configuration.md](../../.docs/system_overview/configuration.md), ES, \"state\", says how to remove old ones.",
		"- **2026-12-23:** step 1 says that ES keeps its record of admission decisions in the installation database, how to read it with `es state decisions`, and to copy the folder before an upgrade that may be undone; the readiness row files `503 decision_record_unavailable`, after which nothing was started, under readiness, as the helpers do. "+
			"No existing command changed. The new command is tested against a running ES (`TestARunningESRecordsItsAnswersToPrepareAndSubmit`); step 1 was not run end to end",
	)
}
