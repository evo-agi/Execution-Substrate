package scripts_test

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

// The bash of macOS, 3.2, can be killed in the middle of its EXIT trap after a
// signal that has no trap, so there the client helpers set traps for INT, TERM
// and HUP. In bash 5 such traps do more harm than good, so there they must stay
// away. client_default_signals in scripts/internal/client_failures.sh says why.
// The Linux runner checks bash 5 and the macOS runner checks 3.2.
//
// While curl runs, TERM and HUP have no trap in either: bash would wait for
// curl to end before it runs one.
func TestClientHelpersTrapSignalsOnlyInTheBashOfMacOS(t *testing.T) {
	const script = `source "$1" || exit 1
folder=$2
CA_CERT=ca.pem
stub_exit=0
exec 5>&1
state() { echo "[$1]" >&5; trap -p >&5; }
rm() { state "before curl"; command rm "$@"; }
curl() { state "during curl"; printf 200; return "${stub_exit}"; }
request() {
  local answer=""
  client_run_request GET https://es.stub.test/ "" "${folder}/response" "" cert.pem key.pem "${folder}/stderr" answer || echo "exit $?"
}
echo "${BASH_VERSINFO[0]}"
state "sourced"
request
state "after curl"
stub_exit=52
request
state "after a failed curl"
TMPDIR="${folder}/missing"
request 2>/dev/null
state "without a temporary folder"`
	cmd := exec.Command("bash", "-c", script, "client-signal-traps-test", repoPath("scripts/internal/client_failures.sh"), t.TempDir())
	cmd.Dir = executionSubstrateRepoRoot
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("bash: %v\n%s", err, output)
	}
	version, got, _ := strings.Cut(string(output), "\n")

	trap := func(signal string) string {
		return fmt.Sprintf("trap -- 'trap - %[1]s; kill -%[1]s \"$$\"' SIG%[1]s\n", signal)
	}
	idle, exit := "", ""
	if version == "3" {
		exit = "trap -- ':' EXIT\n"
		idle = exit + trap("HUP") + trap("INT") + trap("TERM")
	}
	during := "[before curl]\n" + idle + "[during curl]\n" + exit + trap("INT")
	want := "[sourced]\n" + idle +
		during + "[after curl]\n" + idle +
		during + "exit 52\n[after a failed curl]\n" + idle +
		"exit 7\n[without a temporary folder]\n" + idle
	if got != want {
		t.Errorf("bash %s has these traps:\n%s\nwant:\n%s", version, got, want)
	}
}
