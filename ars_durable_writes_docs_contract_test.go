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
// and about the storage check listing the index directory that ARS syncs,
// against the code that does both.
func TestARSDurableWritesDocsContract(t *testing.T) {
	arsSection := compactText(systemOverviewContractSection(t, "## 6. ARS Storage And Discoverability Contract", "## 7. ES Admission And Execution Contract"))
	assertContainsAll(t, "contracts.md section 6 ARS durable writes", arsSection,
		"ARS answers an upload with success (`201` or `200`) only once the blob's bytes, and every directory entry from its shard directory up to `storage.root_dir`, are synced to stable storage",
		"whether this upload or an earlier one stored the blob",
		"It answers a registration with success only once the new index is synced, renamed over the old one, and the index directory is synced, and at startup it syncs the index file and its directory before it serves",
		"A crash or power loss after a success answer therefore takes away neither the blob nor the registration",
		"A failed sync is a `500`, and an upload or registration sent again syncs again",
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

	// The code the docs describe: the probe lists the index directory, and
	// the one sync call is Go's os.File.Sync, which runs F_FULLFSYNC on macOS.
	assertContainsAll(t, "scripts/internal/control_plane.sh index directory listing", mustRead(t, "scripts/internal/control_plane.sh"),
		`for e in "$1"/.ars-storage-check.*; do`,
		`[ -n "$found" ] || refuse "$2" "$1" "ARS cannot list this directory"`,
	)
	assertContainsAll(t, "ars/store/durable.go sync call", mustRead(t, "ars/store/durable.go"),
		"var syncFile = (*os.File).Sync",
	)
}
