package main

import (
	"testing"

	"execution-substrate/internal/testutil"
)

func claimsSchemaMoveSection(t *testing.T) string {
	t.Helper()
	return testutil.Compact(testutil.Section(t, testutil.Read(t, ".docs/system_overview/remote_supported_host_alpha.md"), "## Claims Schema v2 Move\n", "\n## "))
}

// TestClaimsSchemaMoveChecksTheCarryOverBetweenTheUpgrades holds step 2 of
// "Claims Schema v2 Move" in .docs/system_overview/remote_supported_host_alpha.md
// to red-team 14 of PR #99, RT99-1: the carry-over's exit 0 counts only if
// it still holds when the upgraded ES fetches EGS's list, and once an
// artifact can run under schema v2 it is too late. So ES is upgraded first,
// the carry-over runs again, and AGS, the last step before anything runs
// under schema v2, waits for its exit 0, with no revocation added in between.
// TestIsInEffectOnlyOnceEGSServesTheListAndESStartedAfterIt checks that the
// exit 0 means what step 1 says.
func TestClaimsSchemaMoveChecksTheCarryOverBetweenTheUpgrades(t *testing.T) {
	testutil.ContainsAll(t, "Claims Schema v2 Move", claimsSchemaMoveSection(t),
		"Exit 0 also means that they are in effect: `egs.service` and `es.service` are active, ES started after EGS, and the running EGS serves every revoked digest in `egs.json`.",
		"2. Upgrade ES (section \"Remote ES Binary Deployment Surface\") to the schema `v2` commit. Then run step 7 again, and upgrade AGS (section \"Remote Service Upgrade\") only once it exits 0 again:",
		"From that run until AGS is upgraded, add no revocation; if one must be added, run step 7 again before AGS is upgraded.",
		"an ES on schema `v2` refuses every schema `v1` record, and an AGS on schema `v1` writes no other.",
	)
	testutil.ContainsNone(t, "Claims Schema v2 Move", claimsSchemaMoveSection(t), "one right after the other")
}

// TestClaimsSchemaMoveRollbackCarriesBackWithTheCommand holds the rollback
// paragraph of "Claims Schema v2 Move" (audit 01 of PR #99, F99-3, and
// red-team 14, RT99-2): a rollback to schema v1 drops every revocation added
// after the move, and the schema v1 digest that keeps one comes from the
// carry-over's -rollback mode, never from a formula an operator fills in by
// hand, which gives another digest for an artifact type that Go's
// encoding/json escapes (TestCarriesBackArtifactTypesGoEscapes).
func TestClaimsSchemaMoveRollbackCarriesBackWithTheCommand(t *testing.T) {
	section := claimsSchemaMoveSection(t)
	testutil.ContainsAll(t, "Claims Schema v2 Move", section,
		"A rollback also drops every revocation added after the move.",
		"So roll back in this order. Roll back AGS first:",
		"Then run step 7 of the Revoke runbook with `-rollback`, built from the commit ES runs before the rollback, until it exits 0.",
		"Do not derive it by hand: the rule hashes the JSON that Go's `encoding/json` writes, which escapes `&`, `<`, `>`, U+2028 and U+2029,",
		"Only then roll back ES. From that run until ES is rolled back, add no revocation.",
		"Once ES is rolled back, run step 7 with `-rollback` once more, with the same build (the schema `v1` commit has no carry-over command), and see exit 0",
	)
	testutil.ContainsNone(t, "Claims Schema v2 Move", section, `{"schema_version":"v1"`, "without spaces", "If you cannot derive it")
}
