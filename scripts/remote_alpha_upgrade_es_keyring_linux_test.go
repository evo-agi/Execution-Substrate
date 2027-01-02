package scripts_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// rootsKey is a key of the one who runs the command.
const rootsKey = "es-upgrade-test"

// newKeyringHost is a newLookingHost for a test that has rootsKey in its
// session keyring. That goes along to every program that a process starts,
// also past a change of the account.
func newKeyringHost(t *testing.T) *putBackStateHost {
	t.Helper()
	// The keyring belongs to this thread and to what it starts. The thread is
	// never unlocked, so it ends with the test.
	runtime.LockOSThread()
	ring, err := unix.KeyctlJoinSessionKeyring(t.Name())
	if err == unix.ENOSYS {
		t.Skip("this kernel has no keyrings")
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unix.AddKey("user", rootsKey, []byte("x"), ring); err != nil {
		t.Fatal(err)
	}
	return newLookingHost(t)
}

// newLookingHost is a host for put-back-state whose ES only says which user it
// is and whether it finds rootsKey.
func newLookingHost(t *testing.T) *putBackStateHost {
	t.Helper()
	look := fmt.Sprintf(`#!/usr/bin/python3 -I
import ctypes, os
found = ctypes.CDLL(None).syscall(%d, %d, %d, b"user", b"%s", 0) > 0
print("as", os.getuid(), "with root's key" if found else "without root's key")
`, unix.SYS_KEYCTL, unix.KEYCTL_SEARCH, unix.KEY_SPEC_SESSION_KEYRING, rootsKey)

	h := &putBackStateHost{upgradeHost: dropProfileHost(t, `{"state": {"dir": "/`+putBackStateDir+`"}}`), copy: filepath.Join(t.TempDir(), "es-state")}
	h.write(putBackStateEGSConfig, `{"publication": {"update_revision": 12}}`, 0o640)
	h.write(putBackStateESBinary, look, 0o755)
	h.bin = t.TempDir()
	if err := os.WriteFile(filepath.Join(h.bin, "systemctl"), []byte("#!/bin/sh\necho inactive\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The test's own folders are closed to other accounts.
	if err := os.Chmod(filepath.Dir(h.root), 0o755); err != nil {
		t.Fatal(err)
	}
	h.mkdir("var/lib", 0o755)
	for _, folder := range []string{h.path(putBackStateDir), h.copy} {
		if err := os.MkdirAll(folder, 0o700); err != nil {
			t.Fatal(err)
		}
		python(t, `
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    db.execute("CREATE TABLE es_floor (name, value, digest)")
    db.execute("INSERT INTO es_floor VALUES ('egs_trust_sequence', 9, NULL)")
`, filepath.Join(folder, esStateDatabaseName(t)))
	}
	return h
}

// requireKeyFound fails unless a program that this test starts with args before
// it finds the key. Without that, the tests here could pass without seeing any.
func (h *putBackStateHost) requireKeyFound(uid int, args ...string) {
	h.t.Helper()
	args = append(args, h.path(putBackStateESBinary))
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Dir = h.root
	out, err := cmd.CombinedOutput()
	if want := fmt.Sprintf("as %d with root's key\n", uid); err != nil || string(out) != want {
		h.t.Fatalf("the control says %q, %v, want %q", out, err, want)
	}
}

// Both programs that put-back-state runs as ES's user start in a new, empty
// session keyring. A fake setpriv, which looks in its own keyring, stands in
// for the change of the account.
func TestRemoteAlphaUpgradeESPutBackStateStartsESsProgramsInANewKeyring(t *testing.T) {
	h := newKeyringHost(t)
	h.requireKeyFound(os.Getuid())
	seen := filepath.Join(h.state, "seen")
	fake := "#!/bin/sh\n'" + h.path(putBackStateESBinary) + "' >> '" + seen + "'\nwhile [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"\n"
	if err := os.WriteFile(filepath.Join(h.bin, "setpriv"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}

	// Each answer comes from the kernel. A system-call filter can give any of
	// them too, so "no such call" doesn't show that the kernel has no keyrings,
	// and 0 doesn't show that there is a new one.
	before := h.snapshot()
	for how, answer := range map[string]string{
		"no new keyring":        "Operation not supported",
		"a kernel that refuses": "Operation not permitted",
		"no such call":          "Function not implemented",
		"the answer 0":          "the answer is 0",
	} {
		if out, code := drivePutBackState(t, h, how); code != 1 || !strings.Contains(out, "cannot join a new session keyring: "+answer) || !strings.HasSuffix(out, "nothing was changed\n") {
			t.Errorf("%s: exit %d: %s", how, code, out)
		}
		if _, err := os.Lstat(seen); !os.IsNotExist(err) {
			t.Errorf("%s: setpriv ran (%v)", how, err)
		}
		assertRestored(t, before, h.snapshot())
	}

	if out, code := drivePutBackState(t, h, "as root"); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	without := fmt.Sprintf("as %d without root's key\n", os.Getuid())
	if got := mustRead(t, seen); got != without+without {
		t.Errorf("the two programs say %q, want twice %q", got, without)
	}
}

// The same with the real setpriv and another account.
func TestRemoteAlphaUpgradeESPutBackStateGivesESsUserNoKeyOfRootsAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root can run a program as another account")
	}
	h := newKeyringHost(t)
	h.requireKeyFound(65534, "setpriv", "--reuid=65534", "--regid=65534", "--init-groups", "--")
	if out, code := drivePutBackState(t, h, "with an account for ES"); code != 0 || !strings.Contains(out, `"es": "as 65534 without root's key"`) {
		t.Errorf("exit %d: %s", code, out)
	}
}

// The command doesn't believe setpriv: each program of ES's user starts only
// after a look at the process itself. This setpriv changes nothing.
func TestRemoteAlphaUpgradeESPutBackStateLooksAtTheAccount(t *testing.T) {
	h := newLookingHost(t)
	fake := "#!/bin/sh\nwhile [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"\n"
	if err := os.WriteFile(filepath.Join(h.bin, "setpriv"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	before := h.snapshot()
	h.requireNotESsUser("setpriv changes nothing", fmt.Sprintf("Uid: %d", os.Getuid()))
	assertRestored(t, before, h.snapshot())
}

// The same with the real setpriv, while the kernel doesn't do what it says. And
// a capability that the command was started with doesn't go along.
func TestRemoteAlphaUpgradeESPutBackStateLooksAtTheAccountAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root can run a program as another account")
	}
	h := newLookingHost(t)
	before := h.snapshot()
	for how, has := range map[string]string{
		"the kernel only says yes to setresuid":                             "Uid: 0",
		"the kernel only says yes to setresgid":                             "Gid: 0",
		"the kernel only says yes to setgroups":                             "Groups: 0 65534",
		"an inheritable capability, and the kernel only says yes to capset": "CapInh: 0000000000000002",
		"an ambient capability, and the kernel only says yes to capset":     "CapInh: 0000000000000002, CapPrm: 0000000000000002, CapEff: 0000000000000002, CapAmb: 0000000000000002",
	} {
		h.requireNotESsUser(how, has)
		assertRestored(t, before, h.snapshot())
	}
	for _, how := range []string{"an inheritable capability", "an ambient capability"} {
		if out, code := drivePutBackState(t, h, "with an account for ES, and "+how); code != 0 || !strings.Contains(out, `"es": "as 65534 without root's key"`) {
			t.Errorf("%s: exit %d: %s", how, code, out)
		}
	}
}

// requireNotESsUser fails unless the command refuses because a process that
// should have only the rights of ES's user has something else.
func (h *putBackStateHost) requireNotESsUser(how, has string) {
	h.t.Helper()
	out, code := drivePutBackState(h.t, h, "with an account for ES, and "+how)
	if code != 1 || !strings.Contains(out, "not exactly ES's user, but "+has) || !strings.HasSuffix(out, "nothing was changed\n") {
		h.t.Errorf("%s: exit %d: %s", how, code, out)
	}
}
