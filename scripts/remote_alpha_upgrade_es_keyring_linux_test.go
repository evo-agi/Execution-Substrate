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

// newKeyringHost is a host for put-back-state whose ES only says whether it
// finds a key of the one who runs the command. That key is in the session
// keyring of this test, which goes along to every program that a process
// starts, also past a change of the account.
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
	const key = "es-upgrade-test"
	if _, err := unix.AddKey("user", key, []byte("x"), ring); err != nil {
		t.Fatal(err)
	}
	look := fmt.Sprintf(`#!/usr/bin/python3 -I
import ctypes, os
found = ctypes.CDLL(None).syscall(%d, %d, %d, b"user", b"%s", 0) > 0
print("as", os.getuid(), "with root's key" if found else "without root's key")
`, unix.SYS_KEYCTL, unix.KEYCTL_SEARCH, unix.KEY_SPEC_SESSION_KEYRING, key)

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
    db.execute("CREATE TABLE es_floor (name, value)")
    db.execute("INSERT INTO es_floor VALUES ('egs_trust_sequence', 9)")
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

	// Both answers come from the kernel: it has no such operation, and then no
	// such call.
	before := h.snapshot()
	if out, code := drivePutBackState(t, h, "no new keyring"); code != 1 || !strings.Contains(out, "cannot join a new session keyring: Operation not supported") || !strings.HasSuffix(out, "nothing was changed\n") {
		t.Errorf("without a new keyring: exit %d: %s", code, out)
	}
	if _, err := os.Lstat(seen); !os.IsNotExist(err) {
		t.Errorf("without a new keyring: setpriv ran (%v)", err)
	}
	assertRestored(t, before, h.snapshot())
	if out, code := drivePutBackState(t, h, "a kernel without keyrings"); code != 0 {
		t.Errorf("on a kernel without keyrings: exit %d: %s", code, out)
	}

	if err := os.Remove(seen); err != nil {
		t.Fatal(err)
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
