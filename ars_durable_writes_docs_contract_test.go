package executionsubstrate_test

import (
	"strings"
	"testing"
)

// systemOverviewContractSection returns the section of
// .docs/system_overview/contracts.md that starts at heading and ends before
// next, which must follow it.
func systemOverviewContractSection(t *testing.T, heading string, next string) string {
	t.Helper()
	contracts := mustRead(t, ".docs/system_overview/contracts.md")
	if strings.Count(contracts, "\n"+heading+"\n") != 1 {
		t.Fatalf(".docs/system_overview/contracts.md must contain exactly one %q heading", heading)
	}
	start := strings.Index(contracts, "\n"+heading+"\n")
	rest := contracts[start:]
	end := strings.Index(rest, "\n"+next+"\n")
	if end < 0 {
		t.Fatalf(".docs/system_overview/contracts.md: %q must follow %q", next, heading)
	}
	return rest[:end]
}

// TestARSDurableWritesDocsContract pins what the ARS storage contract, the
// host and runtime boundary standing rule, the configuration page and the
// Bring-Up runbook say about ARS syncing what it writes before it answers,
// writing a stored blob and the index again instead of syncing them,
// replacing a damaged blob and logging that replacement, stopping
// every write after a failed sync and recording that stop in its runtime
// record and markers, marking each sync while it runs, and itself while it
// runs, so that a killed ARS stops the next one, withholding until a reboot the registration a failed or
// interrupted sync left on the disk, what remains when nothing can be
// recorded, stopping ARS so that it leaves no mark, and the storage check
// locking the runtime record, listing the index directory that ARS syncs and
// leaving a stopped ARS's index alone, against the code that does each.
func TestARSDurableWritesDocsContract(t *testing.T) {
	arsSection := compactText(systemOverviewContractSection(t, "## 6. ARS Storage And Discoverability Contract", "## 7. ES Admission And Execution Contract"))
	assertContainsAll(t, "contracts.md section 6 ARS durable writes", arsSection,
		"ARS answers an upload with success (`201` or `200`) only once the blob's bytes, and every directory entry from its shard directory up to `storage.root_dir`, are synced to stable storage",
		"whether this upload or an earlier one stored the blob",
		"When the blob is already stored, or the file at its path is damaged because its bytes do not match the digest, "+
			"ARS writes it again from the uploaded bytes as a new file renamed into place, rather than syncing the stored "+
			"file: after a failed sync Linux may drop what it could not write and report the error only once, so a later "+
			"sync of the same file can succeed although its bytes never reached the disk",
		"Replacing a damaged blob answers `200` like any stored blob and does so only when the file there is a regular file "+
			"of ARS's own: a link, a named pipe or another user's file there is refused by the same path check, and an "+
			"upload whose bytes do not match the requested digest is refused before ARS looks at the stored file.",
		"ARS logs one `damaged_blob_replaced` JSON event with the digest it was asked for and the digest of the bytes that "+
			"were there, only after the new file is in place and the upload's syncs ended, and never when its writes are stopped",
		"A read of a damaged blob still answers `500` `stored blob digest mismatch`.",
		"It answers a registration with success only once the new index is synced, renamed over the old one, and the index directory is synced, and at startup it writes the index it read again the same way before it serves",
		"A crash or power loss after a success answer therefore takes away neither the blob nor the registration",
		"A failed sync is a `500`. After it ARS answers every upload and registration with `500`, even one it already holds, and its health reports storage and index unhealthy (readiness `stopped`), until it is started again after a reboot of the host: a restart alone leaves the kernel's copy of what the failed sync did not write in place, and a sync of a directory that no later write renames into, such as one above a blob's shard directory, could then succeed without writing it.",
		"ARS logs `ARS stopped writing after a sync of its storage failed (<error>); reboot the host, then restart ARS` once, and records the failure with the host's boot ID (`/proc/sys/kernel/random/boot_id`) first in its runtime record, the file `ars-sync-state` in `storage.runtime_dir`, and then in a file `.ars-sync-failed` in `storage.root_dir` and in the index directory.",
		"`storage.runtime_dir` is a directory for this ARS alone, meant to be on a file system that only a reboot clears, such as one under `/run` on Linux, so that the record does not depend on the storage whose sync failed.",
		"ARS draws a run ID anew at each start that writes its records (16 bytes from `crypto/rand`, as hexadecimal text), writes it with the host's boot ID into the runtime record when it starts and keeps it open, and overwrites the record in place with a failed sync, and with the mark of each sync (below), each with the same run ID, so that writing it needs no new directory entry and no permission on the directory, and on a memory file system such as tmpfs no new block. A new ARS that is killed leaves a runtime record with its run ID, which an earlier version of ARS takes for a failed sync of this boot and keeps its writes stopped until the host reboots; that is safe and stays so. ARS does not start when it cannot open, lock, read or write that record. An ARS whose writes are stopped does not fill the record, so 0 bytes beside such an ARS is normal. ARS holds an exclusive lock (`flock`) on the runtime record from before it reads it until it ends, because a second ARS would overwrite its marks: an ARS does not start on a runtime record that another ARS process holds. The bring-up storage check takes the same lock before it touches the storage and keeps it until it ends, so it refuses beside a running ARS, and no ARS starts beside it.",
		"The runtime record must be a regular file, and ARS opens it without following a symbolic link: ARS does not start when it is a link, wherever it points, or anything but a regular file, because a record written through a link to `/dev/null`, or into a device, would hold nothing for a later start while ARS took the failure as recorded.",
		"Only ARS's identity may be able to write the runtime directory and the runtime record: ARS does not start when group or others can write either of them, because another account could then clear a failure ARS recorded there, and an ARS restarted in the same boot would write again.",
		"On Linux an access ACL that grants write shows in their mode bits, through the ACL's mask; whether a macOS ACL on a directory that Docker Desktop shares does is not tested. Both must also belong to root or to ARS's user, because an account that owns either could change its mode while ARS starts, and the directories above the runtime directory are held to the rule in `configuration.md`, \"Paths a service trusts\".",
		"The bring-up storage check, which runs on the host and sees the real owner, refuses a runtime directory that is a symbolic link or that an account other than ARS's identity or root owns, and a runtime record that an account other than ARS's identity owns. That record may hold a failed or interrupted sync, so it must not be removed: the check gives the `chown` that hands it over to ARS's identity. Which owner ARS sees for these files in its container on Docker Desktop is not tested.",
		"ARS can record a failure only once the sync has returned, and it can be killed before that, or while the sync hangs, although the kernel may have reported the failure to that process alone.",
		"ARS therefore marks each sync as under way in the runtime record before it starts it, with the boot ID and the file or directory it syncs (`sync_under_way`), and clears the mark once the sync succeeded, before it answers; a failure overwrites the mark of its sync.",
		"A sync that ARS cannot mark does not start, and one whose mark it cannot clear is not reported as done: each counts as a failed sync.",
		"An ARS that finds a mark of the current boot starts with its writes stopped, as after a failed sync, because the marked sync may have failed: it logs `ARS stopped writing: an earlier ARS process in this boot ended while a sync of its storage was under way (<path>), so ARS cannot tell whether that sync failed; reboot the host, then restart ARS`, and its health reports readiness `interrupted` instead of `stopped`.",
		"When a record of a failed sync is there too, ARS reports the failed sync.",
		"On SIGTERM, SIGINT or SIGHUP ARS takes no new request and lets those it has go on for `http.shutdown_timeout_seconds`; it then starts no other sync, not even one that already waits, and ends once the sync under way has ended. An orderly stop therefore leaves no mark of a sync, removes the run mark and then empties the runtime record to 4096 spaces, and a write whose sync no longer started gets no answer; with its writes stopped, the run mark and the runtime record stay as they are. An ARS started with SIGHUP ignored, as `nohup` does, keeps ignoring it. `nohup` does not protect an ARS that `scripts/02_start_ars.sh` starts: the Docker client passes the SIGHUP on, and ARS ends in order. An ARS that logs to a pipe nobody reads any more loses those log lines and goes on. Whatever stops ARS must wait longer than that timeout and one sync before it kills ARS; the bring-up scripts call `docker stop -t 60` for ARS and wait up to 60 s for ARS's launcher to end, because ARS makes four syncs when it starts and an orderly stop waits for the one under way, so on a slow disk one sync can take longer than the 10 s `docker stop` waits by default. After `docker rm -f` (with `docker stop` before it in `scripts/02_start_ars.sh` and `scripts/01_bringup.sh`), every start script (`scripts/02_start_ars.sh`, `scripts/03_start_egs.sh`, `scripts/04_start_ags.sh` and `scripts/05_start_es.sh`) and `scripts/01_bringup.sh` wait up to 30 s of elapsed time, including the time Docker calls take, looking several times a second, for the container with that name to be gone, because a container started with `--rm` stays in the way while Docker removes it once its program has ended; when it is still there after that time the start scripts print the container's name and `docker rm -f <name>` in one line and exit 1 before they start anything, while `scripts/01_bringup.sh down` prints the same line, goes on with the other services and exits 1, and prints on standard error that not all bring-up processes stopped. A failed `docker container inspect` is not taken for the container being gone alone: the scripts ask Docker once with `docker container ls -a` filtered to that exact name, and an answer without the container means it is gone, while no answer prints one line on standard error, `Docker did not answer, so it is not known whether the container <name> is gone; check that Docker is reachable and run the command again`: the start scripts go on and the `docker run` that follows fails by itself, while `scripts/01_bringup.sh down` goes on with the other services and exits 1. When there is no `docker` command at all, the scripts go on as before. An ARS killed while no sync is under way leaves no mark of a sync either.",
		"A kill during the overwrite can cut the record short; ARS then takes a record that begins with a run ID and a boot ID (or, from an earlier version, with a boot ID) as a mark of that boot, and leaves `(<path>)` out of the line.",
		"The mark is in the runtime record only, so it is lost with it, for example when systemd removes the runtime directory of an ARS that was killed. ARS therefore also leaves a run mark while it runs, the file `.ars-running` in `storage.root_dir`, which names the boot ID, the path of its runtime record (`runtime_record`) and the run ID that record carries (`id`). It writes and syncs that file at startup before it writes anything else into its storage, and does not start when it cannot; it removes the file when it ends in order, before it empties the runtime record, unless its writes are stopped. An ARS that finds a run mark of the current boot, but not the runtime record that the mark names, because the record is missing, empty, at another path, or does not carry the run ID the mark names (or carries none), cannot tell whether the earlier ARS was in a sync. A run mark without a run ID, as an earlier version left it, goes by the earlier rule, whatever the record holds. It starts with its writes stopped, reports readiness `interrupted` and logs `ARS stopped writing: an earlier ARS process in this boot did not end in order, and ARS does not have its runtime record <path>, so ARS cannot tell whether a sync of its storage failed; reboot the host, then restart ARS`. Nobody knows then which registration was being written, so this ARS serves every registration in the index. Where the runtime record that the mark names is there, it alone decides, so a kill while no sync is under way stops nothing. An empty run mark counts as none, because only a power loss leaves one.",
		"An ARS started while any of these records names the current boot keeps its writes stopped and serves reads, except the registration whose index write was under way when the sync failed or ARS was killed. A registration whose syncs had all ended before the kill is on the disk, and ARS serves it even if it was never answered. An ARS started after a reboot finds an earlier boot's ID in them, or a runtime record the reboot cleared, removes the marker files, puts its own run ID into the runtime record, puts its own run mark in the place of the old one and writes again, with no step from the operator.",
		"ARS believes what a marker file or a run mark says only when the file is a regular file, not a symbolic link, that belongs to root or to ARS's user and that group and others cannot write; any other keeps writes stopped until the operator has removed it.",
		"A failed or interrupted sync can leave on the disk a registration that ARS answered with `500` or never answered: once ARS renamed a new index into place, the sync of the index directory, or another write's sync before that one succeeded, can still fail, or ARS can be killed in it.",
		"Each record and each mark therefore also names the artifact digest of a registration whose index write was under way then (`failed_registration`), and an ARS started with its writes stopped serves the index without that registration and logs `ARS does not serve the registration of <digest>, which it did not answer with success before its writes stopped; publish it again once the host rebooted`.",
		"After a reboot ARS serves what the disk holds, that registration included when its index reached the disk: what a failed or interrupted sync did not write is unknown.",
		"The publisher, whom AGS answered `503`, publishes again; ARS answers that as registered when the registration that reached the disk has the same digests, and as a conflict (`409`) when it has others.",
		"Artifact reads become visible only after successful registration, or, for a registration ARS answered with `500` after a failed sync or did not answer because it ended first, when its index reached the disk and ARS starts again; when that registration's own sync failed or was interrupted, only once ARS starts after a reboot of the host (the sync rule above).",
		"Where ARS cannot read a boot ID in the kernel's form (a host without that file, such as macOS for an ARS that runs there directly), or a record names none, ARS cannot see a reboot: its log line then ends `reboot the host, then remove <files> and restart ARS`, and its writes stay stopped until the operator has removed the files it names, the run mark among them.",
		"For each record ARS could not write, it logs `ARS could not record its stopped writes in <file> (<error>); reboot the host before ARS restarts`, and it keeps its writes stopped while it runs.",
		"When it could write none of them, its run mark still stops an ARS restarted in the same boot, also when the record at the path it names is there, because a record another process filled does not carry the run ID the mark names. Without the run mark, the restarted ARS writes again, and serves the index it finds, and only a reboot before that restart prevents it.",
		"That also takes the runtime record being lost, its directory removed while the sync that fails is running, at the same time as both storage directories refusing their marker: once the record is lost, ARS cannot mark a sync, so none starts.",
		"The lock on the runtime record does not keep out an ARS that starts on the same storage with another runtime directory, or with a new one after the first was removed or replaced under a running ARS. Such an ARS finds the run mark of the one that runs and starts with its writes stopped; only two that start at the same moment can miss each other's, and the first to end then removes the other's. The run mark does not cover one case: an ARS with another `storage.root_dir` but the same `storage.index_file` finds no run mark. So give one `storage.root_dir`, one `storage.index_file` and one `storage.runtime_dir` to one ARS, reboot the host before you change one of them alone, and never remove or replace `storage.runtime_dir` while ARS runs. When an ARS ran since the host started, also reboot the host before an ARS starts with another `storage.runtime_dir` or without its runtime record: unless the earlier ARS ended in order and its writes were not stopped, the new one starts with its writes stopped. ARS and the storage check say so where they advise another directory.",
		"ARS opens a directory for reading to sync it, so it needs read permission on the index directory and on every directory under `storage.root_dir`; the bring-up storage check lists both",
		"A directory ARS cannot open to sync it after a write, for example because it lost that permission or ARS ran out of file descriptors, counts as a failed sync, since what the write renamed into place may then not survive a crash.",
	)

	// The check locks the runtime record before it touches the storage, and
	// leaves the index of an ARS whose writes are stopped alone.
	assertContainsAll(t, "configuration.md ARS storage check beside a running or stopped ARS", compactText(mustRead(t, ".docs/system_overview/configuration.md")),
		"In it, the check first opens ARS's runtime record in the runtime directory for reading and writing, creating it empty with mode `0600` when it is missing, as ARS does at startup, refuses one that is a symbolic link or not a regular file, and takes the lock that ARS holds on it while it runs, so that it refuses beside a running ARS, whatever that ARS's container is called, before it touches the storage. It then searches every directory on the way to the storage root and the index directory,",
		"and last writes a new `0600` copy of the index with the same content, syncs it, and renames it over the old index "+
			"(refusing, removing the copy, and leaving the old index in place if the sync fails), unless the runtime record "+
			"or a marker holds a failed or interrupted sync or the run mark of an ARS that did not end in order is there, "+
			"because an ARS whose writes are stopped writes no index and its index stays as it is. "+
			"The kernel decides each step for that identity.",
		"- `http.shutdown_timeout_seconds` must stay well below the time that whatever stops ARS waits before it kills it: when ARS is stopped, it lets its requests go on for that long and then still waits for the sync under way, and an ARS killed in a sync leaves the next one with its writes stopped until the host reboots (`contracts.md` section 6). The bring-up scripts call `docker stop -t 60` for ARS and wait up to 60 s for ARS's launcher to end, because ARS makes four syncs when it starts and on a slow disk one sync can take longer than the 10 s that `docker stop` waits by default; the example config sets 5",
	)

	const listingClause = "finds its file again by listing each storage directory and the index directory (ARS opens each of them for reading to sync it after a write)"
	for path, required := range map[string]string{
		standingHostRuntimePath:                                     "creates a file in the index directory, finds it again by listing that directory (ARS opens it for reading to sync it after every write of the index) and removes it",
		".docs/system_overview/configuration.md":                    listingClause,
		".runbooks/system/Governed Execution ES System Bring-Up.md": listingClause,
	} {
		assertContainsAll(t, path+" ARS storage check lists the index directory", compactText(mustRead(t, path)), required)
	}
	assertContainsNone(t, standingHostRuntimePath+" stale ARS storage check", compactText(mustRead(t, standingHostRuntimePath)),
		"creates and removes a file in the index directory, creates a file in every directory")
	assertContainsNone(t, "contracts.md section 6 stale re-sync", arsSection,
		"sent again syncs again", "at startup it syncs the index file", "until it restarts,",
		"records the failure with the host's boot ID (`/proc/sys/kernel/random/boot_id`) in a file", "or the file names none", "removes the file and writes again", "no new directory entry, no new block",
		"which it answered with a failure when a sync failed", "its directory removed while ARS runs,",
		"had not answered when it was killed", "starts no other, so an orderly stop")

	// The runtime directory: required, what it must be, and what the
	// storage check does with it.
	assertContainsAll(t, "configuration.md ARS runtime directory", compactText(mustRead(t, ".docs/system_overview/configuration.md")),
		"- `storage.root_dir` - `storage.index_file` - `storage.runtime_dir` ### Required external dependencies",
		"### Required external dependencies - local filesystem storage for blobs - local filesystem index file for artifact registration - a runtime directory for ARS alone, on a file system that only a reboot clears where the host has one ### Minimal valid configuration",
		"- `storage.runtime_dir` must point to an existing directory in which ARS's identity can create, read and write its runtime record `ars-sync-state`; ARS does not start otherwise. The record must be a regular file, not a symbolic link, and group and others must not be able to write the directory or the record (`contracts.md` section 6). ARS records a failed sync there first, and marks each sync there while it runs, so that a restart before the host reboots keeps its writes stopped (`contracts.md` section 6). It belongs to one ARS, which locks the record while it runs, so that a second ARS with the same directory does not start,",
		"It belongs to one ARS, which locks the record while it runs, so that a second ARS with the same directory does not start, and is meant to be on a file system that only a reboot clears, apart from the storage: on Linux a directory under `/run`.",
		"Under systemd, give it with `RuntimeDirectory=` and `RuntimeDirectoryPreserve=yes`, or with a `tmpfiles.d` rule, because otherwise systemd removes the directory when ARS stops, and an ARS started after a kill finds the run mark of the killed one without its runtime record and keeps its writes stopped until the host reboots, also when no sync was under way.",
		"The record carries the host's boot ID, so a directory that survives a reboot also works, as in a supported-local proof root, which keeps it at `<proof root>/ars-runtime`",
		"refuses unless `storage.runtime_dir` is absolute and in normal form and creates it as the operator with mode `0700` when it is missing, refuses a runtime directory, or a runtime record in it, that group or others can write, as ARS does, or that an account other than ARS's identity owns (root may own the directory), refuses a runtime directory that is a symbolic link (whoever owns the link could point it elsewhere before ARS starts), then, before anything is written into them, holds ARS's paths",
		"An ARS built from the current tree also needs `storage.runtime_dir` (see the ARS section above), which this landed step neither sets in `ars.json` nor gives a directory for, and which the ARS the box runs today refuses as an unknown field. So the box's ARS upgrade adds both together with the new binary: `\"runtime_dir\": \"/run/ars\"` in `ars.json`'s `storage`, and `RuntimeDirectory=ars`, `RuntimeDirectoryMode=0700` and `RuntimeDirectoryPreserve=yes` in the unit's drop-in, so that systemd creates `/run/ars` for `ars:ars` and keeps it until the host reboots.",
		"Until then an ARS from the current tree does not start on the box. Those three lines go in a drop-in of their own, such as `/etc/systemd/system/ars.service.d/20-runtime-directory.conf`, not in `10-account.conf`, because a later run of this step writes `10-account.conf` again with only `User`, `Group` and `UMask`. One upgrade step changes the binary, the `ars.json` field and that drop-in together: `scripts/remote_alpha_upgrade_service.sh` with `--service ars` (`.docs/system_overview/remote_supported_host_alpha.md`, section \"Remote Service Upgrade\").",
	)
	assertContainsAll(t, "remote_supported_host_alpha.md ARS step runtime directory", compactText(mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md")),
		"- systemd drop-in path `/etc/systemd/system/ars.service.d/10-account.conf` An ARS built from the current tree also needs `storage.runtime_dir`, which this step neither sets nor gives a directory for; the box's ARS upgrade adds it to `ars.json`, and the directory in its own drop-in, as `.docs/system_overview/configuration.md` describes at the end of its list of this step's inputs. That upgrade is `scripts/remote_alpha_upgrade_service.sh` with `--service ars` (section \"Remote Service Upgrade\"). `Current invariant`:",
	)
	assertContainsAll(t, standingHostRuntimePath+" ARS runtime directory", compactText(mustRead(t, standingHostRuntimePath)),
		"so Docker refuses the check while an ARS container still exists (`02_start_ars.sh` first stops the container it replaces with `docker stop -t 60`, which gives a running ARS 60 s to end by itself, because ARS makes four syncs when it starts and on a slow disk they can take longer than `docker stop`'s default 10 s, and an ARS killed in a sync leaves the next one with its writes stopped (`.docs/system_overview/contracts.md` section 6), and then removes it; `scripts/01_bringup.sh` does the same for a container whose launcher is gone).",
		"`storage.runtime_dir`, where ARS records a failed sync first (`.docs/system_overview/contracts.md` section 6), must be absolute and in normal form too; a missing one is created as the caller with mode `0700`, and the check refuses one that is not a directory or that is a symbolic link, and, as ARS does, a runtime directory or a runtime record `ars-sync-state` in it that group or others can write, and one that an account other than ARS's identity owns (root may own the directory).",
		"therefore decides every step for that identity through the mounts ARS will see; apart from the owner and mode rules that the host step applies itself, for the runtime directory and record and with `SERVICE-PARENT-FOLDER-01`, owners, groups, modes, POSIX ACLs and the sticky rule are not emulated, and UID 0 gets what root gets in a container.",
		"In that container it first changes into every directory on the way to the runtime directory, refuses ARS's runtime record `ars-sync-state` there when it is a symbolic link or not a regular file (ARS opens it without following a link and uses only a regular file), and otherwise opens it for reading and writing, creating it empty with mode `0600` when it is missing, as ARS does at startup (ARS does not take an empty record for one it filled). It takes the lock that ARS holds on that record while it runs, refuses when another ARS or another check holds it, and keeps it until it ends, so it never touches the storage of a running ARS, also of one whose container has another name because it was started with another `BRINGUP_DIR`. It then changes into every directory on the way to the storage root and the index directory,",
		"and last, only when all of that passed, writes a new `0600` file with the index's content, syncs that copy, "+
			"and renames it over the index; when that sync fails it refuses, removes the copy and leaves the old index "+
			"in place. It leaves the index alone when the runtime record holds a failed or interrupted sync (a missing, "+
			"empty, or clean record carrying its run ID is none), or when a marker of a failed sync or the run mark of "+
			"an ARS that did not end in order is there: an ARS whose writes are stopped writes no index, so the index "+
			"it will serve stays as it is.",
		"A passing check that wrote the index leaves it owned by that identity with mode `0600`, as ARS's first write would.",
	)

	assertContainsAll(t, "observability.md ARS sync failure line", compactText(mustRead(t, ".docs/system_overview/observability.md")),
		"ARS logs one plain line outside this event model when a sync of a file or directory it wrote fails and it starts refusing every upload and registration, and when it starts with its writes still stopped by such a failure, or by a sync that an earlier ARS was killed in, or because an earlier ARS did not end in order and its runtime record is gone, in the same boot of the host",
		"`ARS stopped writing after a sync of its storage failed (<error>); reboot the host, then restart ARS`, or, where ARS cannot see a reboot (it cannot read the host's boot ID, or a record names none), `ARS stopped writing after a sync of its storage failed (<error>); reboot the host, then remove <files> and restart ARS`.",
		"For each file it could not record the failure in, it logs `ARS could not record its stopped writes in <file> (<error>); reboot the host before ARS restarts`.",
		"In the line of the process whose sync failed, `<error>` is the operating system's error for that sync, or for opening the directory it was to sync, which names the path.",
		"In the line of a process that starts with its writes stopped, it is `recorded by an earlier ARS process since the host started: <errors>`, or `recorded by an earlier ARS process: <errors>` where ARS cannot see a reboot, and each of `<errors>` is the error a record holds or ARS's own reason that a record stops writes (`cannot read <file>: <error>`, `<file> is not a marker ARS wrote`, `<file> is not a run mark ARS wrote`, `<file> is not a record ARS wrote`).",
		"For a sync that an earlier ARS was killed in, the line is `ARS stopped writing: an earlier ARS process in this boot ended while a sync of its storage was under way (<path>), so ARS cannot tell whether that sync failed; reboot the host, then restart ARS`, or, where ARS cannot see a reboot, `ARS stopped writing: an earlier ARS process ended while a sync of its storage was under way (<path>), so ARS cannot tell whether that sync failed; reboot the host, then remove <files> and restart ARS`, where `<path>` is the file or directory that was being synced.",
		"For a runtime record that is gone, the line is `ARS stopped writing: an earlier ARS process in this boot did not end in order, and ARS does not have its runtime record <path>, so ARS cannot tell whether a sync of its storage failed; reboot the host, then restart ARS`, or, where ARS cannot see a reboot, the same without `in this boot` and with `then remove <files> and restart ARS` at its end; `<path>` is the runtime record that the earlier ARS used. An ARS that ends in order but cannot remove its run mark logs `ARS could not remove its run mark (<error>); an ARS that starts without this one's runtime record keeps its writes stopped until the host reboots`. After removing its run mark, an ARS that cannot empty its runtime record logs `ARS could not empty its runtime record (<error>); an earlier version of ARS keeps its writes stopped until the host reboots`. The lines carry nothing else.",
	)
	assertContainsAll(t, "observability.md ARS damaged blob replacement event", compactText(mustRead(t, ".docs/system_overview/observability.md")),
		"ARS logs one more event at its blob boundary: the JSON event `damaged_blob_replaced`, when an upload whose "+
			"bytes have the requested digest replaces a stored file whose bytes do not (`ars/store/filesystem.go`, `Write`).",
		"It carries `event`, `service` (`artifact-registry`), `digest` (the digest that was asked for) and "+
			"`actual_digest` (the digest of the bytes that were there), and nothing else: no blob bytes and no address of a caller.",
		"ARS writes the line only after the new file is in place and the upload's syncs ended, and writes none when the "+
			"upload fails, when the stored blob was sound or missing, or when ARS's writes are stopped",
	)
	assertContainsNone(t, "observability.md stale ARS line wording", compactText(mustRead(t, ".docs/system_overview/observability.md")),
		"The error is the operating system's, which names the synced path;", "or, where ARS cannot read the host's boot ID, `ARS stopped",
		"for that sync, which names the synced path.")

	const runbookPath = ".runbooks/system/Governed Execution ES System Bring-Up.md"
	assertContainsAll(t, runbookPath+" stopped ARS writes", compactText(mustRead(t, runbookPath)),
		"When ARS's health reports storage and index unhealthy with readiness `stopped`, a sync of its storage failed and ARS refuses every upload and registration: `ars.log` holds the line `ARS stopped writing after a sync of its storage failed`; reboot the host, then restart ARS.",
		"A restart without the reboot keeps it so: the runtime record `ars-sync-state` in `storage.runtime_dir`, the file `.ars-sync-failed` in the storage root and in the index directory, and the file `.ars-running` in the storage root keep ARS's writes stopped until ARS starts after the reboot, which removes the `.ars-sync-failed` files, writes its own run ID into the runtime record and writes `.ars-running` again. `.ars-running` is there whenever ARS runs and is no sign of a failure by itself.",
		"If `ars.log` also says `ARS could not record its stopped writes in` for all three, reboot before you restart ARS, because a restarted ARS may then write again.",
		"- `storage.runtime_dir` is an absolute path in normal form too; a missing one is created as you with mode `0700`. The check refuses it, or a runtime record `ars-sync-state` in it, when group or others can write it, because ARS does not start then. It also refuses a runtime directory that an account other than you or root owns, and a record that another account owns, because that account could change their mode while ARS starts. Hand such a record over with the `chown` the check gives, and do not remove it, because it may hold a failed or interrupted sync. When an ARS ran since the host started, reboot the host before you give ARS another `storage.runtime_dir`. It refuses a runtime directory that is a symbolic link as well, because whoever owns the link could point it elsewhere before ARS starts; write the directory's own path. ARS records a failed sync there first (see the readiness row in the failure table below) - ARS itself could use the storage:",
		"and in it first opens ARS's runtime record `ars-sync-state` in the runtime directory for reading and writing, creating it empty with mode `0600` when it is missing, refuses one that is a symbolic link or not a regular file, and takes the lock that ARS holds on it while it runs. It then searches every directory on the way to the storage root and the index directory,",
		"and last writes a new `0600` copy of the index with the same content, syncs it, and renames it over the old index "+
			"(refusing, removing the copy, and leaving the old index in place if the sync fails), unless ARS's writes are "+
			"stopped after a failed or interrupted sync or an earlier ARS did not end in order.",
		"After a check that rewrote the index, it is a `0600` file owned by you, as after ARS's first write.",
		"- no other ARS runs on the same `storage.runtime_dir`, for example one started with another `BRINGUP_DIR`: the check then says that another ARS, or another storage check, uses the runtime record; stop that ARS first - storage that an earlier bring-up wrote as root",
		"A registration ARS was writing when the sync failed or was interrupted was not answered with success, and AGS answered its publisher `503`; until the reboot a restarted ARS does not serve it and says so in `ars.log` (`ARS does not serve the registration of <digest>`), except where the runtime record is gone: that ARS cannot know the registration and serves what the index holds. Publish that artifact again after the reboot.",
		"- **2026-12-11:** the readiness row says where AGS's `503 artifact_registry_unavailable` details are: AGS no longer puts ARS's answer in that message, only the step and ARS's status, and logs the error and digest of ARS's answer as an `artifact_registry_failure` line in `ags.log`. The row also says what ARS's unhealthy storage and index mean after a failed sync, which now stops every ARS write until ARS starts again after a reboot of the host. Step 4's storage check also lists the index directory, because ARS now opens it to sync the index after every write, and checks ARS's new required `storage.runtime_dir`, where ARS records a failed sync first. No step's commands changed (PR #117).",
		"- **2026-12-18:** the readiness row says that after a failed sync ARS does not serve, until the host rebooted, the registration it was writing and answered with `500`, and that its publisher publishes that artifact again after the reboot. No step's commands changed (PR #117).",
		"Readiness `interrupted` means that an earlier ARS was killed while it synced its storage, or that it did not end in order and its runtime record is gone or does not carry the run ID its run mark names, so ARS cannot tell whether a sync failed (`ars.log` holds `ARS stopped writing: an earlier ARS process`); it needs the same reboot and restart.",
		"- **2026-12-23:** the readiness row says what ARS's readiness `interrupted` means, also when ARS was killed and its runtime record is gone, and that a registration ARS was writing when it was killed is withheld until the reboot too. `scripts/02_start_ars.sh` and `scripts/01_bringup.sh` now let an ARS container that still runs end by itself (`docker stop`) before they remove it, because an ARS killed while it syncs its storage leaves the next one with its writes stopped. Step 4's storage check now takes the lock that ARS holds while it runs before it touches the storage, and leaves the index alone while ARS's writes are stopped or when an earlier ARS did not end in order. Step 4 now also says to hand over a runtime record that another account owns, not to remove it, and to reboot the host before ARS gets another runtime directory. Tested against real Docker with a stand-in container (`TestTheScriptsLetARunningARSContainerEndByItself`, `TestServiceLaunchersContainerUser`); not run end to end. No step's commands changed (PR #227).",
	)

	// The code the docs describe: the probe lists the index directory, and
	// the one sync call is Go's os.File.Sync, which runs F_FULLFSYNC on macOS.
	assertContainsAll(t, "scripts/internal/control_plane.sh index directory listing and runtime record", mustRead(t, "scripts/internal/control_plane.sh"),
		`for e in "$1"/.ars-storage-check.*; do`,
		`[ -n "$found" ] || refuse "$2" "$1" "ARS cannot list this directory"`,
		`reach "$runtime" runtime "ARS cannot search this directory on its way to storage.runtime_dir"`,
		`if [ -L "$runtime/ars-sync-state" ] || { [ -e "$runtime/ars-sync-state" ] && [ ! -f "$runtime/ars-sync-state" ]; }; then
  refuse "runtime record" "$runtime/ars-sync-state" "ARS cannot use its runtime record, which is a symbolic link or not a regular file"
fi
umask 077
true 2>/dev/null 4<> "$runtime/ars-sync-state" || refuse runtime "$runtime/ars-sync-state" "ARS cannot open its runtime record for reading and writing"`,
		`        if kind == "runtime record":
            refuse(
                message, path + ". ARS creates its runtime record as a regular file and never follows a link to it;"
                " remove this entry, and the check creates the record"
            )
        if kind == "runtime in use":
            refuse(message, path + "; stop that ARS, or wait for that check to end, and start ARS again")
        message += f" as {IDENTITY}"
        if kind == "runtime lock":
            refuse(message, path + f"; {REBOOT_FIRST}use a runtime directory on a file system with file locks (flock)")`,
		`REBOOT_FIRST = "if an ARS ran since the host started, reboot the host first; "`,
		`runtime = configured_path("runtime_dir", runtime_dir)`,
		`runtime.mkdir(mode=0o700, parents=True)`,
		`if runtime_info.st_mode & 0o022:
    refuse("ARS cannot use storage.runtime_dir, which group or others can write", f"{runtime}; {REBOOT_FIRST}use a directory that only you can write")
record = runtime / "ars-sync-state"
try:
    record_info = os.lstat(record)
except OSError:
    record_info = None
if record_info is not None and stat.S_ISREG(record_info.st_mode) and record_info.st_mode & 0o022:
    refuse("ARS cannot use its runtime record, which group or others can write", f"{record}; remove the group and other write permission from it")`,
		`IDENTITY_UID = int(user_match.group(1))`,
		`if runtime_info.st_uid not in (IDENTITY_UID, 0):
    refuse("ARS cannot use storage.runtime_dir, which another account owns", f"{runtime}; {REBOOT_FIRST}use a directory that ARS's identity {IDENTITY} owns")
if record_info is not None and stat.S_ISREG(record_info.st_mode) and record_info.st_uid != IDENTITY_UID:
    refuse("ARS cannot use its runtime record, which another account owns", f"{record}; do not remove it, because it may hold a failed or interrupted sync; hand it over with: sudo chown {IDENTITY} {shlex.quote(str(record))}")`,
		`created=
[ -e "$runtime/ars-sync-state" ] || created=1
if [ -L "$runtime/ars-sync-state" ]`,
		`[ -z "$created" ] || chmod 600 "$runtime/ars-sync-state" 2>/dev/null || refuse "runtime mode" "$runtime/ars-sync-state" "ARS cannot set the mode of its runtime record"`,
		`        if kind == "runtime mode":
            # ARS's identity created the record a moment ago and owns it, so
            # no chown can help.
            refuse(
                message, path + ". ARS's identity created it a moment ago and owns it, so ownership is not the"
                f" cause; {REBOOT_FIRST}use a runtime directory where the owner of a file may set its mode"
            )`,
		`try:
    runtime_info = os.lstat(runtime)
except FileNotFoundError:
    try:
        runtime.mkdir(mode=0o700, parents=True)
        runtime_info = os.lstat(runtime)`,
		`if stat.S_ISLNK(runtime_info.st_mode):
    refuse(f"storage.runtime_dir must be a directory, not a symbolic link, because whoever owns the link can point it elsewhere before ARS starts: {runtime}; {REBOOT_FIRST}write the path of a directory that ARS's identity owns")
if not stat.S_ISDIR(runtime_info.st_mode):`,
		`    if runtime_dir and os.path.isabs(runtime_dir):
        rw_dirs.add(os.path.normpath(runtime_dir))`,
	)
	// The check locks the record before it touches the storage, and takes
	// the same runtime record as ARS for one that holds nothing.
	assertContainsInOrder(t, "scripts/internal/control_plane.sh lock and stopped ARS", mustRead(t, "scripts/internal/control_plane.sh"),
		`exec 4<> "$runtime/ars-sync-state"
lock_error=$(flock -xn 4 2>&1) || {
  [ -z "$lock_error" ] || refuse "runtime lock" "$runtime/ars-sync-state" "ARS cannot lock its runtime record ($lock_error)"
  refuse "runtime in use" "$runtime/ars-sync-state" "another ARS, or another storage check, uses this runtime record"
}
reach "$root" storage`,
		`walk "$root"
`,
		`case $record_size:$record_text in
  0:0 | 4096:0) ;;
  *)
    [ "$record_size" -eq 4096 ] || exit 0
    record_json=$(tr -d ' ' < "$runtime/ars-sync-state") || exit 1
    prefix='{"id":"'
    suffix='","boot_id":"'
    case $record_json in
      "$prefix"*"$suffix"*'"}') ;;
      *) exit 0 ;;
    esac
    rest=${record_json#"$prefix"}
    id=${rest%%"$suffix"*}
    rest=${rest#*"$suffix"}
    boot=${rest%??}
    [ ${#id} -eq 32 ] || exit 0
    case $id in
      *[!0-9a-f]*) exit 0 ;;
    esac
    case $boot in
      *[!0-9a-f-]*) exit 0 ;;
    esac
    ;;
esac
for e in "$root/.ars-sync-failed" "$dir/.ars-sync-failed" "$root/.ars-running"; do
  [ ! -e "$e" ] || exit 0
done
current_tmp=$(mktemp -p "$dir" .artifact-index-check.XXXXXX`,
	)
	assertContainsAll(t, "ars/store/durable.go runtime record that holds nothing", mustRead(t, "ars/store/durable.go"),
		`case len(data) == 0 || (len(data) == runtimeRecordSize && len(bytes.TrimRight(data, " ")) == 0):`)
	// The code the stop, the rewrite and the health answer come from.
	assertContainsAll(t, "ars/store/durable.go sync call and stop", mustRead(t, "ars/store/durable.go"),
		"var syncFile = (*os.File).Sync",
		`return fmt.Sprintf("ARS stopped writing after a sync of its storage failed (%v); reboot the host, then restart ARS", e.Err)`,
		`return fmt.Sprintf("ARS stopped writing after a sync of its storage failed (%v); reboot the host, then remove %s and restart ARS", e.Err, strings.Join(e.Remove, " and "))`,
		`unrecorded = append(unrecorded, fmt.Sprintf("ARS could not record its stopped writes in %s (%v); reboot the host before ARS restarts", path, writeErr))`,
		`	rebootFirstAdvice   = "if an ARS ran since the host started, reboot the host first; "
	newRuntimeDirAdvice = rebootFirstAdvice + "give ARS's identity a directory there that only a reboot clears"`,
		`const syncFailureMarkerName = ".ars-sync-failed"`,
		`var bootIDPath = "/proc/sys/kernel/random/boot_id"`,
		`	runtimeRecordName = "ars-sync-state"
	runtimeRecordSize = 4096`,
		`record, err := os.OpenFile(recordPath, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)`,
		`	info, err := statRuntimeRecord(record)
	if err != nil {
		return fmt.Errorf("ARS cannot read its runtime record %s (%v); %s", recordPath, err, newRuntimeDirAdvice)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("ARS cannot use its runtime record %s (not a regular file); %s", recordPath, newRuntimeDirAdvice)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("ARS cannot use its runtime record %s (group or others can write it); remove the group and other write permission from it", recordPath)
	}
	if err := pathtrust.Service("ARS").CheckItself(pathtrust.Path{Name: "ARS's runtime record", Value: recordPath}); err != nil {
		return fmt.Errorf("%w; do not remove it, because it may hold a failed or interrupted sync", err)
	}
	if err := lockRuntimeRecord(record); errors.Is(err, syscall.EWOULDBLOCK) {
		return fmt.Errorf("ARS cannot use its runtime record %s (another ARS process or a storage check holds it); stop that one, then start ARS", recordPath)
	} else if err != nil {
		return fmt.Errorf("ARS cannot lock its runtime record %s (%v); %s", recordPath, err, newRuntimeDirAdvice)
	}
	data := make([]byte, runtimeRecordSize+1)
	n, err := readRuntimeRecordAt(record, data)`,
		`	runtimeDir = filepath.Clean(runtimeDir)
	if info, err := os.Stat(runtimeDir); err == nil && info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("ARS cannot use its runtime directory %s (group or others can write it); %sgive ARS's identity a directory there that only it can write and only a reboot clears", runtimeDir, rebootFirstAdvice)
	}
	recordPath := filepath.Join(runtimeDir, runtimeRecordName)
	record, err := os.OpenFile(recordPath, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)`,
		`		return record.WriteAt(page, 0)`,
		`	return syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)`,
		`marker := syncFailureMarker{ID: recordRunID, BootID: recordBootID, Error: err.Error(), FailedRegistration: pendingRegistration}`,
		`mark := syncFailureMarker{ID: recordRunID, BootID: recordBootID, SyncUnderWay: path, FailedRegistration: pendingRegistration}`,
		"SyncUnderWay       string `json:\"sync_under_way,omitempty\"`",
		`	if err := markSync(file.Name()); err != nil {
		stopWrites(err)
		return err
	}
	if err := syncFile(file); err != nil {
		stopWrites(err)
		return err
	}
	if err := clearSyncMark(file.Name()); err != nil {
		stopWrites(err)
		return err
	}`,
		`	when, next := " in this boot", "restart ARS"
	if len(e.Remove) > 0 {
		when, next = "", "remove "+strings.Join(e.Remove, " and ")+" and restart ARS"
	}`,
		`return fmt.Sprintf("ARS stopped writing: an earlier ARS process%s did not end in order, and ARS does not have its runtime record %s, so ARS cannot tell whether a sync of its storage failed; reboot the host, then %s", when, e.LostRecord, next)`,
		`return fmt.Sprintf("ARS stopped writing: an earlier ARS process%s ended while a sync of its storage was under way%s, so ARS cannot tell whether that sync failed; reboot the host, then %s", when, of, next)`,
		`const runMarkName = ".ars-running"`,
		"RuntimeRecord string `json:\"runtime_record\"`",
		`log.Printf("ARS could not remove its run mark (%v); an ARS that starts without this one's runtime record keeps its writes stopped until the host reboots", err)`,
		`log.Printf("ARS could not empty its runtime record (%v); an earlier version of ARS keeps its writes stopped until the host reboots", err)`,
		`writeRuntimeRecord(runtimeRecord, runtimeRecordPath, blankRuntimeRecord())`,
		"FailedRegistration string `json:\"failed_registration,omitempty\"`",
		`	if runtimeRecord != nil {
		recorded(runtimeRecordPath, writeRuntimeRecord(runtimeRecord, runtimeRecordPath, runtimeRecordPage(marker)))
	}
	payload, marshalErr := json.Marshal(marker)
	for _, dir := range markerDirs {`,
	)
	assertContainsAll(t, "ars/app/app.go records opened before the index", mustRead(t, "ars/app/app.go"),
		`if err := store.OpenSyncFailureRecords(cfg.Storage.RuntimeDir, cfg.Storage.RootDir, filepath.Dir(cfg.Storage.IndexFile)); err != nil {`,
	)
	assertContainsAll(t, "ars/config/config.go runtime directory required", mustRead(t, "ars/config/config.go"),
		"RuntimeDir string `json:\"runtime_dir\"`",
		`return fmt.Errorf("storage.runtime_dir is required")`,
	)
	assertContainsAll(t, "ars/store/filesystem.go stored blob written again", mustRead(t, "ars/store/filesystem.go"),
		`if err := WriteFileAtomically(blobPath, data, ".ars-upload-", s.rootDir); err != nil {
			return false, fmt.Errorf("store blob again: %w", err)`,
		`damaged := existingDigest != digest`,
		`logDamagedBlobReplaced(digest, existingDigest)`,
	)
	assertContainsAll(t, "ars/index/fileindex.go index written again at startup", mustRead(t, "ars/index/fileindex.go"),
		`if syncFailure() == nil {
		if err := writeIndexFile(path, data, ".artifact-index-", filepath.Dir(path), ""); err != nil {
			return nil, fmt.Errorf("write artifact index again: %w", err)
		}
	} else {
		for _, artifactDigest := range withheldRegistrations() {
			if _, held := entries[artifactDigest]; held {
				delete(entries, artifactDigest)
				log.Printf("ARS does not serve the registration of %s, which it did not answer with success before its writes stopped; publish it again once the host rebooted", artifactDigest)`,
		`if err := writeIndexFile(path, payload, ".artifact-index-", filepath.Dir(path), artifactDigest); err != nil {`,
		`if err := syncFailure(); err != nil {
		return false, err
	}`,
	)
	assertContainsAll(t, "ars/api/server.go health after a failed sync", mustRead(t, "ars/api/server.go"),
		"syncFailure:         store.SyncFailure,",
		`if err := s.syncFailure(); err != nil {
		readiness := writesStoppedLabel
		var interrupted store.EarlierSyncInterruptedError
		if errors.As(err, &interrupted) {
			readiness = writesInterruptedLabel
		}
		if storageHealthy {
			storageReadiness = readiness
		}
		if indexHealthy {
			indexReadiness = readiness
		}
		storageHealthy = false
		indexHealthy = false`,
		`writesStoppedLabel     = "stopped"`,
		`writesInterruptedLabel = "interrupted"`,
	)
	// SIGPIPE is ignored, and SIGTERM, SIGINT and, unless ARS was started with
	// it ignored, SIGHUP are caught, before ARS writes anything, and ARS ends
	// only once no sync is under way, also when it fails to start.
	assertContainsInOrder(t, "cmd/ars/main.go orderly end", mustRead(t, "cmd/ars/main.go"),
		"	signal.Ignore(syscall.SIGPIPE)\n",
		`	endSignals := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) {
		endSignals = append(endSignals, syscall.SIGHUP)
	}
	ctx, stop := signal.NotifyContext(context.Background(), endSignals...)`,
		"defer store.FinishSyncs()",
		"service, err := app.New(cfg)",
		"if err := service.Shutdown(shutdownCtx); err != nil {",
	)
	assertContainsInOrder(t, "scripts/02_start_ars.sh stops ARS before it removes it", mustRead(t, "scripts/02_start_ars.sh"),
		`docker stop -t 60 "${CONTAINER_NAME}" >/dev/null 2>&1 || true`,
		`docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true`,
	)
	assertContainsInOrder(t, "scripts/01_bringup.sh stops a container whose launcher is gone before it removes it", mustRead(t, "scripts/01_bringup.sh"),
		`if ! pid_is_running "${pid}"; then`,
		`docker stop -t 60 "${container_name}" >/dev/null 2>&1 || docker_stop_status=$?`,
		`docker stop "${container_name}" >/dev/null 2>&1 || docker_stop_status=$?`,
		`docker rm -f "${container_name}" >/dev/null 2>&1 || true`,
	)
}

// TestARSBlobStoreFailureLineIsDocumented pins what the ARS storage contract
// and the observability page say about the line ARS logs when a blob request
// ends with 500 because its blob store failed (logBlobStoreFailure in
// ars/api/server.go): which requests get it, what it carries and what it
// leaves out, and which answers get none.
func TestARSBlobStoreFailureLineIsDocumented(t *testing.T) {
	const requests = "when a blob request (`HEAD /v1/blobs/{digest}`, `PUT /v1/blobs/{digest}`, `GET /v1/blobs/{digest}:bytes` or " +
		"`GET /v1/blobs/{digest}:json`) is answered `500` because its blob store failed"
	const noLine = "An answer that the store explains itself (a blob not found, a digest that is not valid or does not match " +
		"the uploaded bytes, or a body larger than the limit) gets no new line"
	assertContainsAll(t, "contracts.md section 6 ARS blob store failure line",
		compactText(systemOverviewContractSection(t, "## 6. ARS Storage And Discoverability Contract", "## 7. ES Admission And Execution Contract")),
		"W"+requests[1:]+", ARS logs one `blob_store_failure` JSON event with the operation (`read`, `exists` or `upload`), "+
			"the digest and the store's error, also for a damaged blob (`store.BlobCorruptError`).",
		"The answer to the caller stays the same, and the line carries no blob bytes and nothing from the request's headers.",
		noLine+" (`.docs/system_overview/observability.md`, section 3).",
	)
	assertContainsAll(t, "observability.md ARS blob store failure event", compactText(mustRead(t, ".docs/system_overview/observability.md")),
		"ARS logs one more event at its blob boundary: the JSON event `blob_store_failure`, "+requests+
			", also when the blob is damaged (`store.BlobCorruptError`).",
		"The event carries `event`, `service`, `operation` (`read`, `exists` or `upload`), `digest` and the store's `error`, "+
			"and nothing else: no blob bytes and nothing from the request's headers. The caller's answer is unchanged.",
		noLine+".",
	)
}
