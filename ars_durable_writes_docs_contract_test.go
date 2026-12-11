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
// writing a stored blob and the index again instead of syncing them, stopping
// every write after a failed sync, and the storage check listing the index
// directory that ARS syncs, against the code that does each.
func TestARSDurableWritesDocsContract(t *testing.T) {
	arsSection := compactText(systemOverviewContractSection(t, "## 6. ARS Storage And Discoverability Contract", "## 7. ES Admission And Execution Contract"))
	assertContainsAll(t, "contracts.md section 6 ARS durable writes", arsSection,
		"ARS answers an upload with success (`201` or `200`) only once the blob's bytes, and every directory entry from its shard directory up to `storage.root_dir`, are synced to stable storage",
		"whether this upload or an earlier one stored the blob",
		"When the blob is already stored, ARS writes it again from the uploaded bytes as a new file renamed into place, rather than syncing the stored file: after a failed sync Linux may drop what it could not write and report the error only once, so a later sync of the same file can succeed although its bytes never reached the disk",
		"It answers a registration with success only once the new index is synced, renamed over the old one, and the index directory is synced, and at startup it writes the index it read again the same way before it serves",
		"A crash or power loss after a success answer therefore takes away neither the blob nor the registration",
		"A failed sync is a `500`. After it ARS answers every upload and registration with `500`, even one it already holds, and its health reports storage and index unhealthy, until it is started again after a reboot of the host: a restart alone leaves the kernel's copy of what the failed sync did not write in place, and a sync of a directory that no later write renames into, such as one above a blob's shard directory, could then succeed without writing it.",
		"ARS logs `ARS stopped writing after a sync of its storage failed (<error>); reboot the host, then restart ARS` once, and records the failure with the host's boot ID (`/proc/sys/kernel/random/boot_id`) in a file `.ars-sync-failed` in `storage.root_dir` and in the index directory.",
		"An ARS started while such a file names the current boot keeps its writes stopped and serves reads; one started after a reboot finds an earlier boot's ID there, removes the file and writes again, with no step from the operator.",
		"Where ARS cannot read a boot ID in the kernel's form (a host without that file, such as macOS for an ARS that runs there directly), or the file names none, ARS cannot see a reboot: its log line then ends `reboot the host, then remove <files> and restart ARS`, and its writes stay stopped until the operator has removed the files it names.",
		"ARS opens a directory for reading to sync it, so it needs read permission on the index directory and on every directory under `storage.root_dir`; the bring-up storage check lists both",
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
		"sent again syncs again", "at startup it syncs the index file", "until it restarts,")

	assertContainsAll(t, "observability.md ARS sync failure line", compactText(mustRead(t, ".docs/system_overview/observability.md")),
		"ARS logs one plain line outside this event model when a sync of a file or directory it wrote fails and it starts refusing every upload and registration, and when it starts with its writes still stopped by such a failure in the same boot of the host",
		"`ARS stopped writing after a sync of its storage failed (<error>); reboot the host, then restart ARS`, or, where ARS cannot read the host's boot ID, `ARS stopped writing after a sync of its storage failed (<error>); reboot the host, then remove <files> and restart ARS`.",
		"For each file it could not record the failure in, it logs `ARS could not record its stopped writes in <file> (<error>); reboot the host before ARS restarts`.",
		"The error is the operating system's, which names the synced path; the lines carry nothing else.",
	)

	const runbookPath = ".runbooks/system/Governed Execution ES System Bring-Up.md"
	assertContainsAll(t, runbookPath+" stopped ARS writes", compactText(mustRead(t, runbookPath)),
		"When ARS's health reports storage and index unhealthy although both are in place, a sync of its storage failed and ARS refuses every upload and registration: `ars.log` holds the line `ARS stopped writing after a sync of its storage failed`; reboot the host, then restart ARS.",
		"A restart without the reboot keeps it so: the file `.ars-sync-failed` in the storage root and in the index directory keeps ARS's writes stopped until ARS starts after the reboot, which removes it.",
	)

	// The code the docs describe: the probe lists the index directory, and
	// the one sync call is Go's os.File.Sync, which runs F_FULLFSYNC on macOS.
	assertContainsAll(t, "scripts/internal/control_plane.sh index directory listing", mustRead(t, "scripts/internal/control_plane.sh"),
		`for e in "$1"/.ars-storage-check.*; do`,
		`[ -n "$found" ] || refuse "$2" "$1" "ARS cannot list this directory"`,
	)
	// The code the stop, the rewrite and the health answer come from.
	assertContainsAll(t, "ars/store/durable.go sync call and stop", mustRead(t, "ars/store/durable.go"),
		"var syncFile = (*os.File).Sync",
		`return fmt.Sprintf("ARS stopped writing after a sync of its storage failed (%v); reboot the host, then restart ARS", e.Err)`,
		`return fmt.Sprintf("ARS stopped writing after a sync of its storage failed (%v); reboot the host, then remove %s and restart ARS", e.Err, strings.Join(e.Remove, " and "))`,
		`unrecorded = append(unrecorded, fmt.Sprintf("ARS could not record its stopped writes in %s (%v); reboot the host before ARS restarts", path, writeErr))`,
		`const syncFailureMarkerName = ".ars-sync-failed"`,
		`var bootIDPath = "/proc/sys/kernel/random/boot_id"`,
	)
	assertContainsAll(t, "ars/app/app.go markers opened before the index", mustRead(t, "ars/app/app.go"),
		`if err := store.OpenSyncFailureMarkers(cfg.Storage.RootDir, filepath.Dir(cfg.Storage.IndexFile)); err != nil {`,
	)
	assertContainsAll(t, "ars/store/filesystem.go stored blob written again", mustRead(t, "ars/store/filesystem.go"),
		`if err := WriteFileAtomically(blobPath, data, ".ars-upload-", s.rootDir); err != nil {
			return false, fmt.Errorf("store blob again: %w", err)`,
	)
	assertContainsAll(t, "ars/index/fileindex.go index written again at startup", mustRead(t, "ars/index/fileindex.go"),
		`if syncFailure() == nil {
		if err := writeIndexFile(path, data, ".artifact-index-", filepath.Dir(path)); err != nil {
			return nil, fmt.Errorf("write artifact index again: %w", err)`,
		`if err := syncFailure(); err != nil {
		return false, err
	}`,
	)
	assertContainsAll(t, "ars/api/server.go health after a failed sync", mustRead(t, "ars/api/server.go"),
		"syncFailure:         store.SyncFailure,",
		`if s.syncFailure() != nil {
		storageHealthy = false
		indexHealthy = false`,
	)
}
