package knownkeys_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"execution-substrate/internal/testutil"
)

// carryOverCommand is the revocation carry-over command, the one code outside
// this package that may use KnownKeyError, for a signing key backup's
// es.json; its package's tests may name it too.
const (
	carryOverCommand = "scripts/internal/revocationcarryover/main.go"
	carryOverPackage = "scripts/internal/revocationcarryover/"
)

// TestKnownKeyErrorServesOnlyTheCarryOverCommand is the trigger for the
// temporary compatibility edge of .docs/system_overview/contracts.md,
// section 3B (check 01 of PR #150, F2): KnownKeyError lets the revocation
// carry-over command accept a known key in a signing key backup's es.json.
// No other code may use it, so the exception cannot spread to a service or
// another tool, and once the command is retired after the Claims Schema v2
// Move, KnownKeyError and the edge must go with it. The section must name the
// edge's scope, reason and removal condition.
func TestKnownKeyErrorServesOnlyTheCarryOverCommand(t *testing.T) {
	files := repositoryFiles(t)
	commandExists := false
	for _, file := range files {
		if file == carryOverCommand {
			commandExists = true
		}
		if !strings.HasSuffix(file, ".go") || strings.HasPrefix(file, "internal/knownkeys/") || strings.HasPrefix(file, carryOverPackage) && !strings.Contains(file[len(carryOverPackage):], "/") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(testutil.Root, filepath.FromSlash(file)))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "KnownKeyError") {
			t.Errorf("%s uses KnownKeyError: only %s may accept a known key (contracts.md, section 3B, Temporary compatibility edges)", file, carryOverCommand)
		}
	}
	if !commandExists {
		t.Fatalf("%s is gone: remove KnownKeyError and the temporary compatibility edge of contracts.md, section 3B", carryOverCommand)
	}

	contracts, err := os.ReadFile(filepath.Join(testutil.Root, ".docs", "system_overview", "contracts.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(contracts)
	start := strings.Index(text, "\n## 3B. Known Signing Key Contract\n")
	if start == -1 {
		t.Fatal("contracts.md has no section 3B")
	}
	section := text[start+1:]
	if end := strings.Index(section, "\n## "); end != -1 {
		section = section[:end]
	}
	section = strings.Join(strings.Fields(section), " ")
	for _, sentence := range []string{
		"The one exception is the revocation carry-over command, for a signing key backup's `es.json` only (Temporary compatibility edges, below).",
		"### Temporary compatibility edges `Temporary compatibility edge` - Scope: the revocation carry-over command (`scripts/internal/revocationcarryover`, step 7 of `.runbooks/system/Governed Execution ES Revoke An Artifact Or Signer.md`) verifies the records of a signing key backup with the key that backup's `es.json` trusts even when it is a known key.",
		"It reads that `es.json` with ES's own checks and accepts only `Check`'s known-key error (`KnownKeyError`): a point of small order stays refused, and so does a known key in the host's own `es.json` and in every service.",
		"It still checks each record's seal and digest, and it marks each line from that backup `publisher not authenticated`, because anyone could have sealed its records.",
		"Reason: a host's first signing key rotation moved the records sealed under the published AGS key into such a backup, and their revocations must carry over at the Claims Schema v2 Move (red-team D of PR #122, RT122-1).",
		"Removal condition: the command is retired once every host that keeps such a backup has finished the Claims Schema v2 Move and no longer needs its rollback (`remote_supported_host_alpha.md`, \"Claims Schema v2 Move\"), and `KnownKeyError` goes with it.",
		"`TestKnownKeyErrorServesOnlyTheCarryOverCommand` in `internal/knownkeys` fails if code outside that package and the command uses `KnownKeyError`, and fails once the command is gone while `KnownKeyError` remains. ### Reopened seams",
	} {
		if !strings.Contains(section, sentence) {
			t.Errorf("contracts.md section 3B does not say %q", sentence)
		}
	}
	for _, retired := range []string{
		"None. The rule refuses; it keeps no old key working.",
	} {
		if strings.Contains(section, retired) {
			t.Errorf("contracts.md section 3B still says %q", retired)
		}
	}
}
