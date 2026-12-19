package executionsubstrate_test

import "testing"

// RS PR 7a: ES keeps its trust floor in the installation database in
// state.dir. These pins hold the rule, the operator's commands and the
// restore rule where the documents state them, and keep out the sentences
// of the in-memory floor they replace.
func TestDurableTrustFloorIsDocumented(t *testing.T) {
	configuration := compactDocSection(t, mustRead(t, ".docs/system_overview/configuration.md"), "## ES", "## CGS")
	assertContainsAll(t, "ES configuration of the installation database", configuration,
		"- `state`",
		"- `state.dir`: ES loads a config without it, and does not start without it (see \"state\" below)",
		"- `state.runtime_dir`: ES loads a config without it, and does not start without it (see \"state\" below)",
		"`state.runtime_dir` names ES's runtime folder, where ES records a write to the database whose outcome is unknown, so that a restart before the host reboots still knows of it.",
		"`state.dir` names the folder of ES's installation database, `es-state.sqlite3`. Today it holds the installation (a random 32-byte ID and an epoch) and ES's trust floor",
		"further control state of the installation is to join this database rather than a second store.",
		"- `state.dir` must be an absolute path without a trailing slash, `.` or `..`, and, when submit is configured, neither inside nor around `execution.staging_root_dir` or `execution.results_root_dir`. ES loads a config without it and refuses to start without it.",
		"- The folder must exist, belong to the user ES runs as, and have no group or other permission bits (mode `0700`). The database and its `-wal`, `-shm` and `-journal` files must be regular files of that user with one link and no group or other bits. ES refuses to start on anything else.",
		"- ES never creates the database itself: a database made again after a loss would start at the lowest floor and accept trust ES had already left behind. On a new host, run once, before ES first starts: `es state init -config <es.json> -trust-floor 0`. On a host where ES ran before without this database, give `-trust-floor` the highest `publication.update_revision` EGS ever published there. The new floor names no lists, so ES accepts EGS trust only under a higher sequence: set `publication.update_revision` above that value and restart EGS before you start ES. `-trust-floor` takes a whole number from 0 to 9007199254740990, one below the highest sequence EGS can sign, so that EGS can always publish above the floor.",
		"- Every folder above it, up to `/`, must be a folder, not a symbolic link, that belongs to root or to the user ES runs as, and that group and others cannot write unless it has the sticky bit, as `/tmp` has: anyone else who could write one could put an older copy of the database in the folder's place. Name `state.dir` by a path with no link in it. ES, `es state init` and `es state restore` refuse anything else among the folders they can see. ES in a container sees only the folders bound into it, so `scripts/05_start_es.sh` checks `state.dir` and the host's folders above it by the same rule, for the user ES runs as, before every start, and does not start ES otherwise.",
		"- When `state.dir` lies on a volume of its own, start ES only after that volume is mounted, and keep no database under its mount point: ES would open that one instead, and no check of ES can tell.",
		"- The database is the whole folder, not one file. ES writes each new floor into `es-state.sqlite3` itself before it uses it; while it writes, `es-state.sqlite3-journal` holds what the next open needs to undo a write that a crash cut short. Copy or move the folder only while ES is stopped, and after a crash leave `es-state.sqlite3-journal` where it is.",
		"- When ES cannot tell whether a new floor reached the disk, as after a disk error at the last sync of a write, it refuses every EGS answer under the floor it then reads back until it has stored a higher one, and records that in its runtime record, so that an ES started again before the host reboots refuses the same: check the disk that holds `state.dir`, then set `publication.update_revision` above the floor that the refusal names and restart EGS.",
		"- `state.runtime_dir` must be an absolute path without a trailing slash, `.` or `..`, outside `state.dir`, with `state.dir` outside it, and, when submit is configured, neither inside nor around `execution.staging_root_dir` or `execution.results_root_dir`. ES loads a config without it and refuses to start without it.",
		"The folder is held to `state.dir`'s rules above: it must exist, belong to the user ES runs as with mode `0700`, and have only folders above it that belong to root or to that user and that group and others cannot write unless it has the sticky bit; ES checks it at start, and `scripts/05_start_es.sh` checks the host's folders before every start.",
		"It is meant to be on a file system that only a reboot clears, apart from the disk that holds `state.dir`: on Linux a folder under `/run`, such as `/run/es` in the examples. `/run` is emptied at every boot, so make the folder after every boot, before ES starts: under systemd with `RuntimeDirectory=es`, `RuntimeDirectoryMode=0700` and `RuntimeDirectoryPreserve=yes` in ES's unit, or with a `tmpfiles.d` rule such as `d /run/es 0700 <user> <group> -`. A folder removed while ES is stopped loses the record.",
		"- In it ES keeps one runtime record for each installation, `es-write-outcome-<installation ID in hex>`: a regular file of mode `0600` that ES opens without following a link, fills with 4096 spaces and keeps open. After a write of unknown outcome ES overwrites it in place with the host's boot ID (`/proc/sys/kernel/random/boot_id`), the floor's value and the error, and after the next write that commits, with spaces again, so that recording needs no new name in the folder.",
		"An ES started while the record names the current boot accepts no EGS answer under the floor it reads until it has stored a higher one. One started after a reboot finds another boot's ID there and empties the record, since the floor it reads is then what the disk holds. A record that holds anything else, or a mark or a host without a boot ID, as on macOS, keeps that refusal until a write commits.",
		"ES refuses to start when it cannot open, read or write the record, or when the record is a link, is not a regular file, has a second name, or gives its group or others any permission. When ES logs `ES could not record in <record> that its trust floor is not confirmed on disk`, nothing carries the refusal over a restart: restart ES only after it has stored a higher floor or after a reboot of the host.",
		"- No tool lowers the floor. When `es state init` or `es state restore` was given too high a value, raise EGS's `publication.update_revision` above it, or stop ES, remove the files in `state.dir` and run `es state init` with the right value, which makes a new installation. An `es state init` stopped part-way can leave a file that ES and `es state init` both refuse; remove the files in `state.dir` and run `es state init` again.",
		"- One ES at a time: ES holds the database's lock while it runs, and a second ES, `es state init` or `es state restore` on the same folder is refused.",
		"- Keep a record of the highest `publication.update_revision` off the host, with each change of EGS's `runtime_trust`: the restore rule below needs it.",
		"- Restore rule: after the database is restored from a copy, or the host is rebuilt with one, stop ES and run `es state restore -config <es.json> -trust-floor <n>`, where `<n>` is the highest `publication.update_revision` from that record. It raises the installation's epoch by one and sets the trust floor to the higher of the restored floor and `<n>`, with no lists, so ES then accepts EGS trust only under a higher sequence: set `publication.update_revision` above the floor that `es state restore` prints and restart EGS before you start ES. When the database is lost with no copy, run `es state init` with `<n>` instead, and raise EGS the same way.")

	assertContainsNone(t, "ES configuration of the installation database", configuration,
		"`es state init` and `es state restore` refuse anything else.",
		"which keeps that refusal in memory only")

	decisions := compactText(mustRead(t, ".docs/standing_rules/workstream_decisions.md"))
	assertContainsAll(t, "durable trust floor decision", decisions,
		"- Durable trust floor (reliable-submit wiring PR 7a, backlog RS-2): ES keeps its trust floor in its installation database, `es-state.sqlite3` in `state.dir`, the installation's one control-state database.",
		"Every trust read of ES is judged against the floor, and a higher sequence is stored before anything uses it, so a restarted ES does not go back to trust older than any sequence it has seen, and does not start under it.",
		"ES never creates the database itself: `es state init` makes it once, and `es state restore` applies the restore rule after a loss or a restore, a new epoch and the floor raised to the higher of the restored floor and the operator's record kept off the host.",
		"ES reaches the database only through the Go port `es/controlstate`, whose SQLite backend passes the port's shared conformance tests",
		"Today it holds the installation, a random ID and an epoch, and the floor; further control state of the installation joins it rather than a second store.")
	assertContainsNone(t, "durable trust floor decision", decisions,
		"ES keeps the newest sequence it accepted in memory and refuses older trust while it runs")

	implementation := compactText(mustRead(t, ".docs/execution_lifecycle/implementation.md"))
	assertContainsAll(t, "implementation choice of the trust floor", implementation,
		"Every read is judged against ES's trust floor, the highest sequence it has seen, which the installation database in `state.dir` keeps across restarts, so neither a running nor a restarted ES accepts older trust")
	assertContainsNone(t, "implementation choice of the trust floor", implementation,
		"The newest sequence ES accepted lives only in memory")

	contracts := compactText(mustRead(t, ".docs/system_overview/contracts.md"))
	assertContainsAll(t, "limits of the trust floor rule", contracts,
		"The database is the whole of `state.dir`: ES writes each floor into `es-state.sqlite3` before it uses it, a crash can leave a write that only the `es-state.sqlite3-journal` beside it undoes, and ES refuses a folder that someone other than root or its own user could replace, through the folder or any folder above it; for ES in a container, `scripts/05_start_es.sh` checks the host's folders before every start.",
		"when the write fails, or its outcome is unknown, the answer is refused and ES reads the stored floor again before it judges the next answer. After an unknown outcome the floor read again may not be on the disk, so until a higher sequence is stored ES accepts no answer under that floor's own sequence, and its runtime record in `state.runtime_dir` carries that over a restart of ES until the host reboots.")
	assertContainsNone(t, "limits of the trust floor rule", contracts,
		"or any folder above it. And a revocation",
		"before it judges the next answer. ES does not start")

	owner := compactText(mustRead(t, operationalHandoffOwnerDoc))
	assertContainsAll(t, "trust floor in the owner document", owner,
		"The trust floor holds only while the installation database holds it: after a loss or a restore of that database the operator follows its restore rule",
		"an answer under the view's own sequence older than the trust floor confirms nothing, so the view is used for at most the confirmation limit more, and a restarted ES does not start.",
		"so ES does not start under trust older than any sequence it has seen.",
		"The row's floor is the sequence a domain admitted under, not every sequence a process saw: a confirmation that finds a higher sequence latches supersession, and the row's floor rises when a restarted process advances to that trust.",
		"Writing a seen sequence into the row would need a fourth writer of the row, called inside the borrow of an original, which the lock rule below forbids.")
	assertContainsNone(t, "trust floor in the owner document", owner,
		"On the confirmation, an answer older than the trust floor, or one the floor")

	rotation := compactDocSection(t, mustRead(t, remoteAlphaDoc), "## Remote Signing Key Rotation", "## Remote AGS Upgrade")
	assertContainsAll(t, "signing key rotation rollback and the trust floor", rotation,
		"After each file it puts back, the rollback reads the file again and requires the bytes it wrote: the backup's copy, except that `egs.json` goes back with `publication.update_revision` two above the copy's, one above the rotation's.",
		"so the old lists go back under a revision ES has not seen. A config that holds what a rollback wrote counts as the one the rotation replaced.",
		"EGS has no positive `publication.update_revision` or one above 9007199254740989, which leaves no two higher values EGS signs for the rotation and a rollback of it;")
	assertContainsNone(t, "signing key rotation rollback and the trust floor", rotation,
		"the rollback reads the file again and requires the backup's bytes.")

	bringUp := compactText(mustRead(t, ".runbooks/system/Governed Execution ES System Bring-Up.md"))
	assertContainsAll(t, "bring-up runbook and the installation database", bringUp,
		"ES keeps its trust floor, the highest EGS `publication.update_revision` it has seen, in an installation database in the folder that `state.dir` in `es.json` names, and does not start without it. Make that folder once, outside the staging and results roots, owned by you with mode `0700`, in a folder that every account other than root and you cannot write: ES, and `scripts/05_start_es.sh` on the host before each start of ES's container, refuse a `state.dir` that is a symbolic link or has a folder above it that belongs to another account, that group or others can write without the sticky bit, or that is a symbolic link. Set `state.dir` to it, and make the database there before ES first starts:",
		"mkdir -m 0700 /abs/path/es-state go run ./cmd/es state init -config \"${ES_CONFIG}\" -trust-floor 0",
		"Expect `es state init: installation <id>, epoch 1, trust floor sequence 0; ES accepts only EGS trust under a sequence above 0`. Use `0` only for a new host; on a host where ES ran before without this database, give the highest `publication.update_revision` EGS ever published there, then set EGS's `publication.update_revision` above that value and restart EGS before ES starts: the new floor names no lists, so ES accepts EGS trust only under a higher sequence ([configuration.md](../../.docs/system_overview/configuration.md), ES, \"state\").",
		"The database is the whole folder: copy or move it only while ES is stopped, and after a crash leave `es-state.sqlite3-journal` where it is. If `state.dir` lies on a volume of its own, start ES only after that volume is mounted, and keep no database under its mount point.",
		"- **2026-12-19:** step 1 makes ES's installation database: `state.dir` in `es.json` and `es state init`, which ES needs before it starts (reliable-submit wiring PR 7a, backlog RS-2). Not run end to end; `scripts/72_supported_local_setup.sh` does the same for its proofs and is tested (`TestSupportedLocalSetupCreatesTheInstallationDatabase`).",
		"- **2026-12-19:** step 1 says where ES's state folder may be and how to copy it (red-team 01 of ES #160): every folder above `state.dir` belongs to root or you, with no write for group or others unless it has the sticky bit and no symbolic link, or ES refuses it; the database is the whole folder, copied only while ES is stopped, with `es-state.sqlite3-journal` left in place after a crash. `scripts/72_supported_local_setup.sh` now keeps its proofs' folder at `/run/execution-substrate/supported-local/<proof-id>/es-state`, outside the proof folder. Not run end to end.",
		"- **2026-12-19:** step 1 says who checks the folders above `state.dir` (red-team 02 of ES #160): `scripts/05_start_es.sh` checks the host's before each start of ES's container, which sees only the folders bound into it; and it asks to start ES only after a volume that holds `state.dir` is mounted. The launcher's check is tested (`TestESLauncherChecksStateDirOnTheHost`); not run end to end.")
	assertContainsAll(t, "bring-up runbook and the runtime folder", bringUp,
		"ES also needs its runtime folder, `state.runtime_dir` in `es.json` (`/run/es` in the template), where it records a write to the database whose outcome is unknown, so that an ES restarted before the host reboots still refuses EGS trust under a floor the disk may not hold.",
		"Make it owned by you with mode `0700`, outside `state.dir`, on a file system that only a reboot clears, with the same rule for the folders above it as for `state.dir`. `/run` is emptied at every boot, so make the folder after every boot, before ES starts, or have a `tmpfiles.d` rule such as `d /run/es 0700 <user> <group> -` make it at boot:",
		"sudo install -d -m 0700 -o \"$(id -u)\" -g \"$(id -g)\" /run/es",
		"ES and `scripts/05_start_es.sh` refuse to start while it is missing",
		"- **2026-12-19:** step 1 makes ES's runtime folder, `state.runtime_dir`, after every boot (the restart repair after red-team 02 of ES #160): ES records there a write of its trust floor whose outcome is unknown, so that a restart in the same boot keeps refusing trust under that floor.",
		"Not run end to end; `scripts/72_supported_local_setup.sh` makes it for its proofs beside the state folder (`TestSupportedLocalSetupCreatesTheInstallationDatabase`), and the launcher's check of it is tested (`TestESLauncherChecksStateDirOnTheHost`).")
	assertContainsNone(t, "bring-up runbook and the installation database", bringUp,
		"owned by you with mode `0700`, set `state.dir` to it, and make the database there",
		"cannot write: ES refuses a `state.dir` with a folder above it")

	runbook := compactText(mustRead(t, ".runbooks/system/Governed Execution ES Revoke An Artifact Or Signer.md"))
	assertContainsAll(t, "revocation runbook and the trust floor", runbook,
		"ES keeps the highest value it has seen in its installation database, so an ES restarted meanwhile does not start until then either.",
		"| After a restart, `es.service` does not stay active, and `journalctl -u es.service` shows `start app: EGS served trust sequence <n>, older than sequence <m>, ES's trust floor` |",
		"Put back the newest lists, the ones EGS served under `<m>` and every revocation added since, with the tool that wrote the file, set `publication.update_revision` above `<m>`, restart EGS, then start ES with `sudo systemctl start es.service`. Never raise the value over the older lists alone: that lifts every revocation they lack |",
		"If that line repeats, or it says other lists under the sequence of ES's trust floor,",
		"- After steps 2 and 6, write the new `publication.update_revision` down somewhere off the box. If ES's installation database is ever restored from a copy, or lost, its restore rule needs that value ([.docs/system_overview/configuration.md](../../.docs/system_overview/configuration.md), ES, \"state\").",
		"- **2026-12-19:** ES keeps its trust floor, the highest `publication.update_revision` it has seen, in its installation database (reliable-submit wiring PR 7a, backlog RS-2), so a restarted ES refuses an EGS put back to older lists and does not start: the note forbids getting out of that by raising the value over the older lists, and asks for an off-box record of the value, which the database's restore rule needs; a failure row names the refusal; the row for HTTP 503 uses ES's new wording.")
	assertContainsNone(t, "revocation runbook and the trust floor", runbook,
		"or it says other lists under a sequence ES already used",
		"Step 2 also raises `publication.update_revision` by one: a running ES refuses a changed list")
}
