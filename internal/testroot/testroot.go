// Package testroot runs a test as root: a test that gives a file to another
// account needs that. Only test files import it.
package testroot

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// ContinueAsRoot reports whether the calling test may go on in this
// process. As root it may. Otherwise the same test runs again as root
// through passwordless sudo, as on the CI runner, and this run reports that
// result; without passwordless sudo the test skips itself.
func ContinueAsRoot(t testing.TB) bool {
	t.Helper()
	if os.Geteuid() == 0 {
		return true
	}
	if output, err := exec.Command("sudo", "-n", "true").CombinedOutput(); err != nil {
		t.Skipf("needs root or passwordless sudo to give a file or folder another owner: %v: %s", err, strings.TrimSpace(string(output)))
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	output, err := exec.Command("sudo", "-n", self, "-test.run", "^"+t.Name()+"$", "-test.v", "-test.count=1").CombinedOutput()
	t.Logf("the same test as root:\n%s", output)
	if err != nil {
		t.Fatalf("the test failed as root: %v", err)
	}
	if !strings.Contains(string(output), "--- PASS: "+t.Name()) {
		t.Fatal("the test did not run as root")
	}
	return false
}
