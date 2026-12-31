package scripts_test

// QA-5 on macOS itself: a caller's Mac runs the client helpers with the
// /bin/bash that macOS ships, GNU bash 3.2. This file builds only on macOS,
// where the job "test on macOS" of .github/workflows/go-macos.yml runs it;
// on every runner TestClientHelpersRunAgainstStandInServices runs the same
// checks with the bash on PATH.

import (
	"os/exec"
	"testing"
)

// macOSBash is the bash that a caller's Mac runs the client helpers with.
const macOSBash = "/bin/bash"

// macOSBash must be bash 3.2, the version the Bring-Up runbook names: if a
// macOS release ships another, this test fails rather than passing against a
// bash that no longer is the one a caller's Mac runs.
func TestClientScriptsRunUnderTheBashOfMacOS(t *testing.T) {
	t.Parallel()
	probe := exec.Command(macOSBash, "-c", `printf '%s.%s' "${BASH_VERSINFO[0]}" "${BASH_VERSINFO[1]}"`)
	probe.Dir = executionSubstrateRepoRoot
	version, err := probe.Output()
	if err != nil {
		t.Fatalf("%s: %v", macOSBash, err)
	}
	if string(version) != "3.2" {
		t.Fatalf("%s is bash %s, not the bash 3.2 that macOS has shipped and the Bring-Up runbook names; check the runbook and this test", macOSBash, version)
	}
	checkClientScriptsUnderBash(t, macOSBash)
}
