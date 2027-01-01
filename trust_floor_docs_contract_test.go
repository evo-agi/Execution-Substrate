package executionsubstrate_test

import "testing"

// RS PR 7a: ES keeps its trust floor in the installation database in
// state.dir. These pins hold the rule, the operator's commands and the
// restore rule where the documents state them, and keep out the sentences
// of the in-memory floor they replace.
func TestDurableTrustFloorIsDocumented(t *testing.T) {
	configuration := compactDocSection(t, mustRead(t, ".docs/system_overview/configuration.md"), "## ES", "## Nomad And Docker")
	assertContainsAll(t, "ES configuration of the installation database", configuration,
		"- `state`",
		"- `state.dir`: ES loads a config without it, and does not start without it (see \"state\" below)",
		"`state.dir` names the folder of ES's installation database, `es-state.sqlite3`. Today it holds the installation (a random 32-byte ID and an epoch), ES's trust floor (`.docs/system_overview/contracts.md`, section 8, \"Trust floor\") and the record of ES's admission decisions (`.docs/execution_lifecycle/contracts.md`, section 5C)",
		"further control state of the installation is to join this database rather than a second store.",
		"- `state.dir` must be an absolute path without a trailing slash, `.` or `..`, in valid UTF-8, with no control character such as a line break or a tab and no U+FFFD, and, when submit is configured, neither inside nor around a folder that runs reach (\"Folders that runs reach\"). ES loads a config without it and refuses to start without it. `scripts/05_start_es.sh` mounts it into ES's container exactly as written, and refuses a colon in it, which `docker run -v` reads as a separator.",
		"- The folder must exist, belong to the user ES runs as, and have no group or other permission bits (mode `0700`). The database and its `-wal`, `-shm` and `-journal` files must be regular files of that user with one link and no group or other bits. ES refuses to start on anything else.",
		"- ES never creates the database itself: a database made again after a loss would start at the lowest floor and accept trust ES had already left behind. On a new host, run once, before ES first starts: `es state init -config <es.json> -trust-floor 0`. On a host where ES ran before without this database, give `-trust-floor` the highest `publication.update_revision` EGS ever published there. The new floor names no lists, so ES accepts EGS trust only under a higher sequence: set `publication.update_revision` above that value and restart EGS before you start ES. `-trust-floor` takes a whole number from 0 to 9007199254740990, one below the highest sequence EGS can sign, so that EGS can always publish above the floor.",
		"- Every folder above it, up to `/`, must be a folder, not a symbolic link, that belongs to root or to the user ES runs as, and that group and others cannot write unless it has the sticky bit, as `/tmp` has: anyone else who could write one could put an older copy of the database in the folder's place. Name `state.dir` by a path with no link in it. ES, `es state init` and `es state restore` refuse anything else among the folders they can see. ES in a container sees only the folders bound into it, so `scripts/05_start_es.sh` checks `state.dir` and the host's folders above it by the same rule, for the user ES runs as, before every start, and does not start ES otherwise.",
		"- When `state.dir` lies on a volume of its own, start ES only after that volume is mounted, and keep no database under its mount point: ES would open that one instead, and no check of ES can tell.",
		"- The database is the whole folder, not one file. ES writes each new floor and each entry of the record into `es-state.sqlite3` itself and syncs it, on macOS with `F_FULLFSYNC` as ARS does, before it uses it; while it writes, `es-state.sqlite3-journal` holds what the next open needs to undo a write that a crash cut short. Copy or move the folder only while ES is stopped, and after a crash leave `es-state.sqlite3-journal` where it is.",
		"- When ES cannot tell whether a new floor reached the disk, as after a disk error at the last sync of a write, it refuses every EGS answer under the floor it then reads back until it has stored a higher one: check the disk that holds `state.dir`, then restart ES. Each start of ES writes the floor it reads again, and trusts it only once that write commits, so a restarted ES never trusts a floor that the disk may not hold, even after a crash right after such a write. When that write fails, ES logs `ES could not write its trust floor, sequence <n>, again at start` and refuses the same.",
		"- No tool lowers the floor. When `es state init` or `es state restore` was given too high a value, raise EGS's `publication.update_revision` above it, or stop ES, remove the files in `state.dir` and run `es state init` with the right value, which makes a new installation. An `es state init` stopped part-way can leave a file that ES and `es state init` both refuse; remove the files in `state.dir` and run `es state init` again. Removing them removes the record of admission decisions too: print it first, as below.",
		"- One ES at a time: ES holds the database's lock while it runs, and a second ES or any `es state` command on the same folder is refused.",
		"- That lock holds only among the processes of one kernel, so keep `state.dir` on storage that only the host ES runs on writes, and that no sync tool copies. To tell local storage from shared storage, ES checks only the type of file system: ES, `es state init` and `es state restore` accept ext4, xfs, btrfs and tmpfs, and APFS on macOS, and refuse any other, and a database file mounted from one. That refuses the common shared file systems, NFS, SMB, sshfs, 9p, virtiofs and other FUSE file systems, and overlay. No check of ES can see a disk that two hosts or VMs mount at once, a disk image kept on a shared folder, or a folder that a sync tool such as iCloud Drive, Dropbox, OneDrive or Syncthing copies between hosts: each is an allowed file system to ES, two ES could then write their floors over each other, and a sync could put an older floor back. Never keep `state.dir` there. In a VM, keep `state.dir` on the VM's own disk, never on a folder shared with its host. Docker Desktop for macOS, which is not a supported host, runs ES's container in a Linux VM: ES refuses a `state.dir` that Docker Desktop shares from the Mac through virtiofs or gRPC FUSE, which reaches ES as a FUSE file system, but a share that Docker Desktop keeps as a copy inside the VM, synced with the Mac, is a sync tool that ES cannot see, so never keep `state.dir` on one. On tmpfs, which a reboot empties, ES then finds no database and refuses to start.",
		"- Keep a record of the highest `publication.update_revision` off the host, with each change of EGS's `runtime_trust`: the restore rule below needs it.",
		"- Restore rule: after the database is restored from a copy, or the host is rebuilt with one, or a snapshot of the host or of its VM is reverted, stop ES and run `es state restore -config <es.json> -trust-floor <n>`, where `<n>` is the highest `publication.update_revision` from that record. It raises the installation's epoch by one and sets the trust floor to the higher of the restored floor and `<n>`, with no lists, so ES then accepts EGS trust only under a higher sequence: set `publication.update_revision` above the floor that `es state restore` prints and restart EGS before you start ES. When `es state restore` fails, it names the cause on one line: fix it and run `es state restore` again before you start ES, which would otherwise run on the restored floor. The record of admission decisions goes on after the copy's newest entry; what ES recorded after the copy was made is only in the database you replaced and in what you printed. When the database is lost with no copy, run `es state init` with `<n>` instead, and raise EGS the same way.")

	assertContainsNone(t, "ES configuration of the installation database", configuration,
		"`es state init` and `es state restore` refuse anything else.",
		"before you restart ES, which keeps that refusal in memory only",
		"set `publication.update_revision` above the floor that the refusal names",
		"`.` or `..`, and, when submit is configured,",
		"neither inside nor around `execution.staging_root_dir` or `execution.results_root_dir`",
		"after the database is restored from a copy, or the host is rebuilt with one, stop ES",
		"restart EGS before you start ES. When the database is lost with no copy",
		"are among those refused. In a VM, keep",
		"a tab, and, when submit is configured,",
		"itself before it uses it; while it writes,",
		"For the same reason ES refuses to start in a container on Docker Desktop for macOS",
		"and that no sync tool copies. ES checks only the type of file system")

	decisions := compactText(mustRead(t, ".docs/standing_rules/workstream_decisions.md"))
	assertContainsAll(t, "durable trust floor decision", decisions,
		"- Durable trust floor (reliable-submit wiring PR 7a, backlog RS-2): ES keeps its trust floor in its installation database, `es-state.sqlite3` in `state.dir`, the installation's one control-state database.",
		"Every trust read of ES is judged against the floor, and a higher sequence is stored before anything uses it, so a restarted ES does not go back to trust older than any sequence it has seen, and does not start under it.",
		"ES never creates the database itself: `es state init` makes it once, and `es state restore` applies the restore rule after a loss or a restore, a new epoch and the floor raised to the higher of the restored floor and the operator's record kept off the host.",
		"ES reaches the database only through the Go port `es/controlstate`, whose SQLite backend passes the port's shared conformance tests",
		"Today it holds the installation, a random ID and an epoch, the floor and the record of admission decisions (below); further control state of the installation joins it rather than a second store.")
	assertContainsNone(t, "durable trust floor decision", decisions,
		"ES keeps the newest sequence it accepted in memory and refuses older trust while it runs")

	implementation := compactText(mustRead(t, ".docs/execution_lifecycle/implementation.md"))
	assertContainsAll(t, "implementation choice of the trust floor", implementation,
		"Every read is judged against ES's trust floor, the highest sequence it has seen, which the installation database in `state.dir` keeps across restarts, so neither a running nor a restarted ES accepts older trust")
	assertContainsNone(t, "implementation choice of the trust floor", implementation,
		"The newest sequence ES accepted lives only in memory")

	contracts := compactText(mustRead(t, ".docs/system_overview/contracts.md"))
	assertContainsAll(t, "limits of the trust floor rule", contracts,
		"The database is the whole of `state.dir`: ES writes each floor into `es-state.sqlite3`, and syncs it (on macOS with `F_FULLFSYNC`), before it uses it, a crash can leave a write that only the `es-state.sqlite3-journal` beside it undoes, and ES refuses a folder that someone other than root or its own user could replace, through the folder or any folder above it; for ES in a container, `scripts/05_start_es.sh` checks the host's folders before every start. One ES at a time writes the database, under a lock that holds only among one kernel's processes, so `state.dir` must be on storage that only ES's host writes and that no sync tool copies. To tell local storage from shared storage, ES checks only the type of file system, of `state.dir` and of each database file, and accepts only ext4, xfs, btrfs and tmpfs, and APFS on macOS: that refuses the common shared file systems, but not a disk that two hosts mount at once or a folder that a sync tool copies between hosts, which the operator must not use.",
		"when the write fails, or its outcome is unknown, the answer is refused and ES reads the stored floor again before it judges the next answer. After an unknown outcome the floor read again may not be on the disk, so until a higher sequence is stored ES accepts no answer under that floor's own sequence. The floor ES reads at startup is in the same state until ES has written it again: each start writes it again before it trusts it, and a start whose write fails accepts no answer under the floor's own sequence either.")
	assertContainsNone(t, "limits of the trust floor rule", contracts,
		"or any folder above it. And a revocation",
		"before it judges the next answer. ES does not start",
		"checks the host's folders before every start. And a revocation",
		"so ES refuses a `state.dir`, or a database file, on a file system that is not local to its host",
		"that no sync tool copies. ES checks only the type of file system, of `state.dir`")

	owner := compactText(mustRead(t, operationalHandoffOwnerDoc))
	assertContainsAll(t, "trust floor in the owner document", owner,
		"The trust floor holds only while the installation database holds it: after a loss or a restore of that database the operator follows its restore rule",
		"an answer under the view's own sequence older than the trust floor confirms nothing, so the view is used for at most the confirmation limit more, and a restarted ES does not start.",
		"so ES does not start under trust older than any sequence it has seen.",
		"The row's floor is the sequence a domain admitted under, not every sequence a process saw: a confirmation that finds a higher sequence latches supersession, and the row's floor rises when a restarted process advances to that trust.",
		"Writing a seen sequence into the row would need a fourth writer of the row, called inside the borrow of an original, which the lock rule below forbids.")
	assertContainsNone(t, "trust floor in the owner document", owner,
		"On the confirmation, an answer older than the trust floor, or one the floor")

	rotation := compactDocSection(t, mustRead(t, remoteAlphaDoc), "## Remote Signing Key Rotation", "## Remote Service Upgrade")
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
		"The database is the whole folder: copy or move it only while ES is stopped, and after a crash leave `es-state.sqlite3-journal` where it is. If `state.dir` lies on a volume of its own, start ES only after that volume is mounted, and keep no database under its mount point. Keep `state.dir` on a disk that only the host ES runs on writes, with ext4, xfs, btrfs or tmpfs, or APFS on macOS, and in no folder that a sync tool such as iCloud Drive, Dropbox, OneDrive or Syncthing copies: the lock that keeps one ES at a time holds only within one kernel. To tell local storage from shared storage, ES checks only the type of file system. It refuses NFS, SMB, sshfs, 9p, virtiofs and other FUSE file systems, but it cannot see a disk that two hosts or VMs mount at once, or a sync tool. Docker Desktop for macOS, which is not a supported host, runs ES's container in a Linux VM: ES refuses a `state.dir` that Docker Desktop shares from the Mac through virtiofs or gRPC FUSE, but a share that Docker Desktop keeps as a copy inside the VM, synced with the Mac, is a sync tool that ES cannot see: never keep `state.dir` on one.",
		"- **2026-12-19:** step 1 makes ES's installation database: `state.dir` in `es.json` and `es state init`, which ES needs before it starts (reliable-submit wiring PR 7a, backlog RS-2). Not run end to end; `scripts/72_supported_local_setup.sh` does the same for its proofs and is tested (`TestSupportedLocalSetupCreatesTheInstallationDatabase`).",
		"- **2026-12-19:** step 1 says where ES's state folder may be and how to copy it (red-team 01 of ES #160): every folder above `state.dir` belongs to root or you, with no write for group or others unless it has the sticky bit and no symbolic link, or ES refuses it; the database is the whole folder, copied only while ES is stopped, with `es-state.sqlite3-journal` left in place after a crash. `scripts/72_supported_local_setup.sh` now keeps its proofs' folder at `/run/execution-substrate/supported-local/<proof-id>/es-state`, outside the proof folder. Not run end to end.",
		"- **2026-12-19:** step 1 says who checks the folders above `state.dir` (red-team 02 of ES #160): `scripts/05_start_es.sh` checks the host's before each start of ES's container, which sees only the folders bound into it; and it asks to start ES only after a volume that holds `state.dir` is mounted. The launcher's check is tested (`TestESLauncherChecksStateDirOnTheHost`); not run end to end.",
		"- **2026-12-19:** step 1 says which file systems `state.dir` may be on (red-team 04 of ES #160): a disk of the host with ext4, xfs, btrfs or tmpfs, or APFS on macOS, never a network folder or one shared with a VM; ES, `es state init` and `es state restore` refuse the rest. Tested with a faked file system type (`TestTheInstallationDatabaseIsRefusedOffALocalFileSystem`) and once by hand on a FUSE folder; not run end to end.",
		"- **2026-12-19:** step 1 says that, to tell local storage from shared storage, ES checks only the type of `state.dir`'s file system (red-team 05 and red-team 06 of ES #160): keep it on a disk that only this host writes, never one that two hosts or VMs mount at once or that a sync tool copies, which ES cannot see; and which shares of Docker Desktop for macOS ES refuses and which it cannot see (check 07 and check 08 of ES #160). Docs only; not run end to end.")
	assertContainsNone(t, "bring-up runbook and the installation database", bringUp,
		"owned by you with mode `0700`, set `state.dir` to it, and make the database there",
		"cannot write: ES refuses a `state.dir` with a folder above it",
		"keep no database under its mount point. For the clean supported-host path",
		"ES refuses NFS, SMB, sshfs, 9p, virtiofs and any folder shared between hosts",
		"ES in a container on Docker Desktop for macOS is refused for the same reason",
		"within one kernel. ES checks only the type of file system.",
		"and that ES in a container on Docker Desktop for macOS is refused (check 07 of ES #160)")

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

// The ES binary deployment looks for the installation database before it
// installs an ES that does not start without it
// (scripts/remote_alpha_deploy_es_binaries_state_database_test.go), and the
// page says how far it looks and what the operator does first.
func TestDeploymentLooksForTheInstallationDatabaseIsDocumented(t *testing.T) {
	assertContainsAll(t, "deployment of the ES binaries", compactText(mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md")),
		"so a config that the ES, AGS or EGS of the payload's tree does not load, such as one still on the repository's published signing keys (`.docs/system_overview/contracts.md`, section 3B), is the blocker `es_config_check`, `ags_config_check` or `egs_config_check`, and apply then installs nothing and restarts nothing.",
		"`esconfigcheck` accepts an `es.json` without `state.dir`, and does not look for the installation database, but ES does not start when either is missing. "+
			"So check-only and apply also look for the file `es-state.sqlite3` in the folder that `state.dir` names. "+
			"When `state.dir` is not set, or no regular file is there, that is the blocker `state_database`, and apply installs nothing and restarts nothing. "+
			"They look no further, as root and outside the unit. Whether the new ES starts only ES says. "+
			"It also needs a database that it can use (its owner and modes, the folders above it, the file system, its format and content), an `es.service` whose own mounts and sandbox settings let ES see and write the folder, and EGS's trust above the database's floor.",
		"Where the ES on the host has no such database yet, go by the order below instead.",
		"An ES from before the installation database has none, and refuses an `es.json` with `state`. The new ES needs both. Make them in this order, in which the old ES can start again until step 4: "+
			"1. Copy `es.json`, and keep the copy. Going back to the old binaries needs it. "+
			"2. Make a second copy with the same owner and mode, and change it into the `es.json` that the new ES needs, with `state`. "+
			"Make the database with it, as the user ES runs as, with the `es` of the payload's tree: `es state init -config <second copy> -trust-floor <n>`. "+
			"What `<n>` is, and what the folder must be, says `.docs/system_overview/configuration.md`, ES, \"state\". "+
			"3. Set EGS's `publication.update_revision` above `<n>` and restart EGS. Where `es.service` has `Requires=` on EGS, systemd restarts the old ES with it, so `es.json` must still be the old one here. "+
			"4. Put the second copy in the place of `es.json`, and run check-only and apply right after that. The old ES runs on, but does not start again. If it stops before apply, put the first copy back, start it, and do this step again. "+
			"This first time, leave out the copy of the folder described above: stopping the old ES for it after step 4 would keep it down. Going back does not need that copy, because the old ES never used the database.")
}
