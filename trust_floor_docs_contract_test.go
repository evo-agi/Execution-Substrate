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
		"`state.dir` names the folder of ES's installation database, `es-state.sqlite3`. Today it holds the installation (a random 32-byte ID and an epoch), ES's trust floor (`.docs/system_overview/contracts.md`, section 8, \"Trust floor\"), the owner policy with its own floor (\"The owner policy\" below), the record of ES's admission decisions (`.docs/execution_lifecycle/contracts.md`, section 5C) and the run records (`.docs/execution_lifecycle/run_record.md`); further control state of the installation is to join this database rather than a second store.",
		"further control state of the installation is to join this database rather than a second store.",
		"- `state.dir` must be an absolute path without a trailing slash, `.` or `..`, in valid UTF-8, with no control character such as a line break or a tab and no U+FFFD, and, when submit is configured, neither inside nor around a folder that runs reach (\"Folders that runs reach\"). ES loads a config without it and refuses to start without it. `scripts/05_start_es.sh` mounts it into ES's container exactly as written, and refuses a colon in it, which `docker run -v` reads as a separator.",
		"- The folder must exist, belong to the user ES runs as, and have no group or other permission bits (mode `0700`). The database and its `-wal`, `-shm` and `-journal` files must be regular files of that user with one link and no group or other bits. ES refuses to start on anything else.",
		"- ES never creates the database itself: a database made again after a loss would start at the lowest floor and accept trust ES had already left behind. On a new host, run once, before ES first starts: `es state init -config <es.json> -highest-egs-revision 0`. On a host where ES ran before without this database, give the highest `publication.update_revision` EGS ever published there. It becomes ES's trust floor. The new floor names no lists, so ES accepts EGS trust only under a higher sequence: set `publication.update_revision` above that value and restart EGS before you start ES. `-highest-egs-revision` takes a whole number from 0 to 9007199254740990, one below the highest sequence EGS can sign, so that EGS can always publish above the floor. It prints the installation's ID, which the owner policy needs.",
		"- Every folder above it, up to `/`, must be a folder, not a symbolic link, that belongs to root or to the user ES runs as, and that group and others cannot write unless it has the sticky bit, as `/tmp` has: anyone else who could write one could put an older copy of the database in the folder's place. Name `state.dir` by a path with no link in it. ES, `es state init` and `es state mark-restored` refuse anything else among the folders they can see. ES in a container sees only the folders bound into it, so `scripts/05_start_es.sh` checks `state.dir` and the host's folders above it by the same rule, for the user ES runs as, before every start, and does not start ES otherwise.",
		"- When `state.dir` lies on a volume of its own, start ES only after that volume is mounted, and keep no database under its mount point: ES would open that one instead, and no check of ES can tell.",
		"- The database is the whole folder, not one file. ES writes each new floor and each entry of the record into `es-state.sqlite3` itself and syncs it, on macOS with `F_FULLFSYNC` as ARS does, before it uses it; while it writes, `es-state.sqlite3-journal` holds what the next open needs to undo a write that a crash cut short. Copy or move the folder only while ES is stopped, and after a crash leave `es-state.sqlite3-journal` where it is.",
		"- Move nothing either, and copy nothing onto these files, while `es policy install`, `es state init`, `es state mark-restored` or `es decisions trim` runs. After its write, each reads the whole database at its path again, and says that it is done only when the change is there. Those that change a database also look right before the write whether the one that they opened is still at its path and nothing else wrote to it. Otherwise a command ends with an error. When that error says `the write was stored`, the database at the path may not have the change, or not any more: find out what changed there, put the right database back, and run the command again when the change is not in it. A command may miss what is moved or copied there while it reads the database again, and cannot see what comes later.",
		"- When ES cannot tell whether a new floor reached the disk, as after a disk error at the last sync of a write, it refuses every EGS answer under the floor it then reads back until it has stored a higher one: check the disk that holds `state.dir`, then restart ES. Each start of ES writes the floor it reads again, and trusts it only once that write commits, so a restarted ES never trusts a floor that the disk may not hold, even after a crash right after such a write. When that write fails, ES logs `ES could not write its trust floor, sequence <n>, again at start` and refuses the same.",
		"- No tool lowers the floor. When `es state init` or `es state mark-restored` was given too high a value, raise EGS's `publication.update_revision` above it, or stop ES, remove the files in `state.dir` and run `es state init` with the right value, which makes a new installation. Removing them removes the owner policy and the record of admission decisions too: export the record first, as below. It also removes the run records, and then a run's Nomad job and its kept result say who submitted it, as long as they are there. When `-highest-policy-revision` was too high or `-policy-digest` was wrong, ES does not start: put the same copy in place again and run `es state mark-restored` with the right ones.",
		"- `es state init` makes the database under a name of its own, `es-state.sqlite3.init-` and 32 hexadecimal digits, and names it `es-state.sqlite3` once it is complete, and only while nothing has that name. So it never changes or removes a database that is there or comes there meanwhile. Stopped part-way, it leaves the whole database or none. Files whose names begin with `es-state.sqlite3.init-` are what it did not finish: remove them when no `es state init` runs.",
		"- One ES at a time: ES holds the database's lock while it runs, and a second ES, any `es state` or `es decisions` command and `es policy install` and `es policy show` on the same folder are refused.",
		"- That lock holds only among the processes of one kernel, so keep `state.dir` on storage that only the host ES runs on writes, and that no sync tool copies. To tell local storage from shared storage, ES checks only the type of file system: ES, `es state init` and `es state mark-restored` accept ext4, xfs, btrfs and tmpfs, and APFS on macOS, and refuse any other, and a database file mounted from one. That refuses the common shared file systems, NFS, SMB, sshfs, 9p, virtiofs and other FUSE file systems, and overlay. No check of ES can see a disk that two hosts or VMs mount at once, a disk image kept on a shared folder, or a folder that a sync tool such as iCloud Drive, Dropbox, OneDrive or Syncthing copies between hosts: each is an allowed file system to ES, two ES could then write their floors over each other, and a sync could put an older floor back. Never keep `state.dir` there. In a VM, keep `state.dir` on the VM's own disk, never on a folder shared with its host. Docker Desktop for macOS, which is not a supported host, runs ES's container in a Linux VM: ES refuses a `state.dir` that Docker Desktop shares from the Mac through virtiofs or gRPC FUSE, which reaches ES as a FUSE file system, but a share that Docker Desktop keeps as a copy inside the VM, synced with the Mac, is a sync tool that ES cannot see, so never keep `state.dir` on one. On tmpfs, which a reboot empties, ES then finds no database and refuses to start.",
		"- Keep a record of the highest `publication.update_revision` off the host, with each change of EGS's `runtime_trust`, and of each revision of the owner policy: the restore rule below needs both.",
		"- Restore rule: after you have put a copy of the database in place, or rebuilt the host with one, or reverted a snapshot of the host or of its VM, stop ES and tell it that its database is an old copy: `es state mark-restored -config <es.json> -highest-egs-revision <n> -highest-policy-revision <p> -policy-digest <d>`. The command copies nothing back. From that record, `<n>` is the highest `publication.update_revision`, `<p>` the number of the newest revision of the owner policy, and `<d>` its digest: `sha256:` and what `sha256sum policy-<p>.json` prints. When there never was an owner policy, `<p>` is 0 and `-policy-digest` is left out. It raises the installation's epoch by one and sets the trust floor to the higher of the restored floor and `<n>`, with no lists, so ES then accepts EGS trust only under a higher sequence: set `publication.update_revision` above the floor that `es state mark-restored` prints and restart EGS before you start ES. When `es state mark-restored` fails, it names the cause on one line: fix it and run it again before you start ES, which would otherwise run on the restored floor. The record of admission decisions goes on after the copy's newest entry; what ES recorded after the copy was made is only in the database you replaced and in what you exported. A run that ES admitted after the copy was made has no run record then: its Nomad job and its kept result say who submitted it, as long as they are there. When the database is lost with no copy, run `es state init` with `<n>` instead, and raise EGS the same way. That makes a new installation with a new ID, so it needs a new revision 1 of the owner policy.",
		"- `es state mark-restored` sets the owner policy's floor in the same way, with the digest, and ES does not start under an older revision: install the revisions that the copy does not have, in order, with `es policy install`. Take them only from your record. The copy does not know which keys a later revision took out, so it still accepts what a stolen one signs. ES refuses a revision `<p>` with another digest than `<d>`. A wrong revision before it is only seen at the next one, which then does not fit: put the same copy in place again and start over. At the end, `es policy show -config <es.json>` says whether this ES takes the newest one.")

	assertContainsNone(t, "ES configuration of the installation database", configuration,
		"`es state init` and `es state mark-restored` refuse anything else.",
		"An `es state init` stopped part-way can leave a file that ES and `es state init` both refuse",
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
		"ES never creates the database itself: `es state init` makes it once, and `es state mark-restored` applies the restore rule after a loss or a restore, a new epoch and the floor raised to the higher of the restored floor and the operator's record kept off the host.",
		"ES reaches the database only through the Go port `es/controlstate`, whose SQLite backend passes the port's shared conformance tests",
		"Today it holds the installation, a random ID and an epoch, the floors, the record of admission decisions and the owner policy (below), and the run records (Workstream C); further control state of the installation joins it rather than a second store.")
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
		"mkdir -m 0700 /abs/path/es-state go run ./cmd/es state init -config \"${ES_CONFIG}\" -highest-egs-revision 0",
		"Expect `es state init: installation <id>, epoch 1, trust floor sequence 0; ES accepts only EGS trust under a sequence above 0, and starts only once es policy install has installed the owner policy of this installation`. Use `0` only for a new host; on a host where ES ran before without this database, give the highest `publication.update_revision` EGS ever published there, then set EGS's `publication.update_revision` above that value and restart EGS before ES starts: the new floor names no lists, so ES accepts EGS trust only under a higher sequence ([configuration.md](../../.docs/system_overview/configuration.md), ES, \"state\").",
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
// page says what an older ES needs. What it says after that, on the owner policy
// in that database, is pinned in decision_record_docs_contract_test.go.
func TestDeploymentLooksForTheInstallationDatabaseIsDocumented(t *testing.T) {
	assertContainsAll(t, "deployment of the ES binaries", compactText(mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md")),
		"The backup that apply makes holds the two binaries and not the installation database. "+
			"Going back to an ES from before the owner policy needs a copy of the folder that `state.dir` in `es.json` names from before the first policy was installed (`.docs/system_overview/configuration.md`, ES, \"state\"). "+
			"To go back, change `es.json` only as the rollback notes in apply's summary say, with `narrow-config` (\"Narrowing es.json for an older ES\" below), and never put an older `es.json` back. "+
			"An old ES that needs a setting which was taken out of `es.json` for the new ES does not come back that way: keep the new ES. "+
			"Put the copy of the folder back only with `put-back-state` (\"Putting a copy of the installation database back\" below). "+
			"An ES from before the owner policy does not know it and admits whatever `es.json` allows: keep the new ES where the policy must hold.",
		"(`scripts/internal/esconfigcheck`, `agsconfigcheck`, `egsconfigcheck`), run as root and without the unit's environment. A config that it refuses, such as one still on the repository's published signing keys (`.docs/system_overview/contracts.md`, section 3B), is the blocker `es_config_check`, `ags_config_check` or `egs_config_check`, and apply then installs nothing and restarts nothing.",
		"`esconfigcheck` accepts an `es.json` without `state.dir`, and does not look for the installation database, but ES does not start when either is missing. "+
			"So check-only and apply also look for the file `es-state.sqlite3` in the folder that `state.dir` names. "+
			"When `state.dir` is not set, or no regular file is there, that is the blocker `state_database`, and apply installs nothing and restarts nothing.",
		"An ES from before the installation database is also from before the signed statements (`.docs/system_overview/contracts.md`, section 3). "+
			"No EGS serves both that ES and the new one, so on such a host AGS, EGS and ES move together, and ES can be down in between. "+
			"This deployment replaces ES alone, and this page has no order of steps for that move. "+
			"Do not add `state` to `es.json` only to get past the blocker: the old ES refuses it and would not start again, and the new ES does not start on the old EGS.")
}

// The two commands that an older ES's way back goes through. What they refuse
// is held by scripts/remote_alpha_upgrade_es_narrow_config_test.go and
// scripts/remote_alpha_upgrade_es_put_back_state_test.go.
func TestTheWayBackToAnOlderESIsDocumented(t *testing.T) {
	page := mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md")
	assertContainsAll(t, "Narrowing es.json for an older ES", compactDocSection(t, page, "### Narrowing es.json for an older ES", "### Putting a copy of the installation database back"),
		"When the ES binary deployment (\"Remote ES Binary Deployment Surface\") is taken back, the older ES can refuse the `es.json` that the newer one ran with. An `es.json` from before the deployment is no way out: it gives back every caller and grant that was taken out since, and it lacks every limit that was added since. So the operator takes what the older ES refuses out of a copy of the current `es.json`, and `narrow-config --from <the copy>` puts that copy in place after it has compared the two.",
		"The copy may lack these, and may differ in nothing else:",
		"- a caller, an entry of `authorization.allowed_spiffe_path_prefixes`; - a workload grant or an egress lane, an entry of `admission_policy.workload_grants.rules` or `.egress_lanes`; - the agent runtime profile, the whole of `execution.runtime_profiles.agent`.",
		"Without one of them a caller or a run gets less. The order of the entries doesn't count. Every other difference is refused and named, and then nothing is changed: an entry that the current `es.json` does not have exactly so, or not as often, a setting that is left out, added or changed, and one that `narrow-config` does not know. So it never lifts the limit on a client CA (`security.namespace_issuers`), and never gives runs an identity. When the older ES needs such a change, keep the newer ES.",
		"It compares with the installed file at the moment it runs, so what the owner limited a minute ago counts. It can't see a change that was made in the installed file itself, so change only the copy; it refuses a `--from` that is the installed file. Nor does it know what the older ES's program allows, or what a newer ES limits outside `es.json`.",
		"It holds the user identity helper's lock from its first read to its last write. It keeps what it took out in `taken-out.json`, in a new folder `/var/backups/execution-substrate-es-upgrade/<UTC time>-narrow-config` (root, 0700), and no copy of the older `es.json`. Then it replaces `es.json` in one rename, with the owner, group and mode that it had, and prints what it took out and the folder. When the two files say the same it writes nothing and prints no folder. It refuses a file that is a link, that is not JSON, or that Go could read otherwise than it does. It restarts nothing. What it took out stays out, also when the newer ES stays or comes back: giving it back is a new decision of the owner.")
	assertContainsAll(t, "Putting a copy of the installation database back", compactDocSection(t, page, "### Putting a copy of the installation database back", "### Tests"),
		"An older ES can refuse the format of the installation database, and then needs a copy of the `state.dir` folder from before the database had that format. "+
			"A copy has the trust floor and the owner policy of its day, and ES can't see that it runs on one: started on the copy as it is, it would accept trust that ES had already left behind, and decide by rules that the owner had already replaced. "+
			"So `put-back-state --from <the copy> --highest-egs-revision <n>` runs the restore rule (`.docs/system_overview/configuration.md`, ES, \"state\") before the copy gets the name that `es.json` knows. "+
			"`<n>` is the highest `publication.update_revision` that EGS ever had on this host, from the record kept off it. "+
			"For an ES that has the owner policy, add `--highest-policy-revision <p>` and `--policy-digest <d>`, which the restore rule takes from the same record. "+
			"Without them the tool gives the command of an ES from before the owner policy, and an ES that has the policy refuses that one.",
		"It copies the database to a new folder beside `state.dir` and has the installed ES apply the rule to that, as ES's user. "+
			"So first install the ES that is to run on it. "+
			"The floors of the database in use it reads from a copy too, also as ES's user: that user can write the files beside a database, and SQLite does what they say, so root only copies them. "+
			"Only when ES has applied the rule does it rename the folder in use to `<state.dir>.replaced-<UTC time>`, which keeps its owner policy, its record of admission decisions and its run records, and the new one to `state.dir`. "+
			"It changes neither the copy nor `es.json`. "+
			"It prints the kept folder and what ES said: set `publication.update_revision` in the current `egs.json` above the trust floor in it, and restart EGS before you start ES. "+
			"It starts and restarts nothing. "+
			"To go back to the newer ES, install that one and run it again with `--from` the kept folder and both options for the owner policy.",
		"It refuses, and puts nothing in place:",
		"- when `es.service` runs, at the start or at the exchange; "+
			"- when `<n>` is below the trust floor of the database in use, or below `publication.update_revision` in `egs.json`, or when it can't read one of them. "+
			"It can't see a higher revision that only the record off the host knows; "+
			"- when `<p>` is below the newest revision of the owner policy that the database in use has had, or is that revision and `<d>` is not its digest. "+
			"It can't see a later one that only the record knows; "+
			"- when a folder above `state.dir` is a link, belongs to anyone but root, or can be written by others and has no sticky bit: root works there; "+
			"- when the copy is a link, also one written with a slash at its end, or is the folder in use; "+
			"- when a file of either database is a link, or belongs to another account than the folder it is in, unless that folder is root's; "+
			"- when ES does not apply the rule; the refusal gives ES's own words.",
		"It needs room beside `state.dir` for a copy of each of the two databases. A run that is cut off, or that can't remove everything at its end, can leave a folder `<state.dir>.putting-back-<random>`, which nothing uses: remove it. When the host stops between the two renames, `state.dir` is missing and ES does not start: give the kept folder its name again, and run the command again. It holds the user identity helper's lock as `narrow-config` does.")
	assertContainsAll(t, "the list of commands", compactText(page),
		"`scripts/remote_alpha_upgrade_es_put_back_state_test.go` runs `put-back-state` with the ES of this tree on databases that it made, also on one that a crash left in the middle of a write, and on each refusal; the change to ES's user is a stand-in there, and so is the ES from before the owner policy. "+
			"One test, which CI runs as root, changes to another account and lets that account's folder hold a journal that names `es.json`, a link to it, a second name of it and a damaged write-ahead log: `es.json` stays as it is. Its ES is a stand-in.",
		"`sudo scripts/remote_alpha_upgrade_es.sh narrow-config --from <file>` puts a changed copy of `es.json` in place of the installed one, and only if all it does is take something out (\"Narrowing es.json for an older ES\" below). With `--dry-run` it only compares.",
		"`sudo scripts/remote_alpha_upgrade_es.sh put-back-state --from <folder> --highest-egs-revision <n>`, for an ES that has the owner policy also with `--highest-policy-revision <p> --policy-digest <d>`, puts a copy of ES's installation database in place of the one in use, after the installed ES applied the restore rule to it (\"Putting a copy of the installation database back\" below).")
	assertContainsAll(t, "going back to an older format", compactText(mustRead(t, ".docs/system_overview/configuration.md")),
		"apply the restore rule above with the older ES. On a Remote Alpha box, `sudo scripts/remote_alpha_upgrade_es.sh put-back-state` does this in an order in which ES can't start on the copy before the rule is applied")
}
