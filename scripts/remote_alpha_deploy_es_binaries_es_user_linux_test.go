package scripts_test

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// showsAsESUser runs the deployment's check beside a stopped ES, on a host whose
// account es is uid, and returns what the check says about the owner policy. The
// payload's es only says as whom it runs and whether it finds rootsKey. Without
// a fake setpriv the host's own one runs. With old, the check has new in the
// place of that text, and its step into a new keyring runs on every kernel.
func showsAsESUser(t *testing.T, uid int, setpriv, old, new string) string {
	t.Helper()
	account, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		t.Skipf("needs an account with the number %d: %v", uid, err)
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		t.Fatal(err)
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	host := newOwnerPolicyHost(t)
	host.esBinary = fmt.Appendf(nil, `#!/usr/bin/python3 -I
import ctypes, os, sys
found = ctypes.CDLL(None).syscall(%d, %d, %d, b"user", b"%s", 0) > 0
sys.exit(f"as {os.getuid()} with root's key" if found else f"as {os.getuid()} without root's key")
`, unix.SYS_KEYCTL, unix.KEYCTL_SEARCH, unix.KEY_SPEC_SESSION_KEYRING, rootsKey)
	payload := runESBinaryDeploymentCheckOnlyWith(t, func(f esBinaryDeploymentFixture) []string {
		host.prepare(t, f)
		folder := filepath.Dir(f.StateDir)
		if setpriv != "" {
			fakeSetpriv(t, f, setpriv)
		} else if err := os.Remove(filepath.Join(folder, "bin", "setpriv")); err != nil {
			t.Fatal(err)
		}
		fake := fmt.Sprintf(fakeESUser, python, uid, gid)
		if old != "" {
			step := `if "IN_NEW_SESSION_KEYRING = " in source`
			fake = strings.Replace(fake, step+" and no_keyrings():\n", fmt.Sprintf("%s:\n    assert source.count(%[2]q) == 1\n    source = source.replace(%[2]q, %[3]q)\nif False:\n", step, old, new), 1)
		}
		writeExecutable(t, filepath.Join(folder, "bin"), "python3", fake)
		// The test's own folders are closed to other accounts.
		for _, closed := range []string{folder, filepath.Dir(folder)} {
			if err := os.Chmod(closed, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		return []string{"REMOTE_ALPHA_TEST_SYSTEMCTL_ACTIVE_STATE=inactive", "REMOTE_ALPHA_TEST_SYSTEMCTL_SUB_STATE=dead"}
	})
	status := nestedMap(t, nestedMap(t, payload, "validation"), "owner_policy")
	if status["classification"] != "blocker" {
		t.Fatalf("the check says %v", status)
	}
	return fmt.Sprint(status["summary"])
}

// withRootsKey gives this test, and every program that it starts, a session
// keyring with rootsKey. The thread is never unlocked, so it ends with the test.
func withRootsKey(t *testing.T) {
	t.Helper()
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
}

const (
	// callNumber is the text of the step that says which system call it makes.
	callNumber    = `{("Linux", "x86_64"): 250, ("Linux", "aarch64"): 219}[system.sysname, system.machine]`
	esSays        = "the new ES would not start, so nothing is installed: "
	esDidNotStart = "the new es policy show could not run, so nothing is installed: "
	// changesNothing is a setpriv that only becomes its arguments, and
	// withoutTheLook leaves out the look at the account too.
	changesNothing = "#!/bin/sh\nwhile [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"\n"
	withoutTheLook = "#!/bin/sh\nwhile [ \"$1\" != -- ]; do shift; done\nshift 7\nexec \"$@\"\n"
)

// What the check starts as ES's user has none of the keys in the keyring of the
// one who runs the deployment. Without a new keyring nothing starts.
func TestRemoteAlphaESBinaryDeploymentRunsPolicyShowInANewKeyring(t *testing.T) {
	withRootsKey(t)
	// Without the step the program finds the key. Else this test could pass
	// without seeing any.
	const join = "ring = libc.syscall(ctypes.c_long(KEYCTL), ctypes.c_long(JOIN_SESSION_KEYRING), None)"
	if got, want := showsAsESUser(t, os.Getuid(), withoutTheLook, join, "ring = 1"), fmt.Sprintf("%sas %d with root's key", esSays, os.Getuid()); got != want {
		t.Fatalf("the control says %q, want %q", got, want)
	}
	if got, want := showsAsESUser(t, os.Getuid(), withoutTheLook, "", ""), fmt.Sprintf("%sas %d without root's key", esSays, os.Getuid()); got != want {
		t.Errorf("the check says %q, want %q", got, want)
	}
}

// Each answer comes from the kernel. A system-call filter can give any of them
// too, so "no such call" doesn't show that the kernel has no keyrings, and 0
// doesn't show that there is a new one. This test needs no kernel with keyrings.
func TestRemoteAlphaESBinaryDeploymentRunsNothingWithoutANewKeyring(t *testing.T) {
	t.Parallel()
	for call, reason := range map[int]string{
		99999:                "Function not implemented",
		unix.SYS_FCHDIR:      "Not a directory",
		unix.SYS_SCHED_YIELD: "the answer is 0, which is no keyring's number",
	} {
		t.Run(reason, func(t *testing.T) {
			t.Parallel()
			ran := filepath.Join(t.TempDir(), "ran")
			got := showsAsESUser(t, os.Getuid(), fmt.Sprintf("#!/bin/sh\n: > %q\n", ran), callNumber, strconv.Itoa(call))
			if want := esDidNotStart + "cannot join a new session keyring: " + reason; got != want {
				t.Errorf("the check says %q, want %q", got, want)
			}
			if _, err := os.Lstat(ran); !os.IsNotExist(err) {
				t.Errorf("setpriv ran (%v)", err)
			}
		})
	}
}

// The check doesn't believe setpriv: ES's program starts only after a look at the
// process itself. This setpriv changes nothing.
func TestRemoteAlphaESBinaryDeploymentLooksAtTheAccountOfPolicyShow(t *testing.T) {
	t.Parallel()
	got := showsAsESUser(t, 65534, changesNothing, callNumber, strconv.Itoa(unix.SYS_GETPID))
	if want := fmt.Sprintf("%snot exactly ES's user, but Uid: %d", esDidNotStart, os.Getuid()); !strings.HasPrefix(got, want) {
		t.Errorf("the check says %q, want %q", got, want)
	}
}

// The same with the real setpriv and another account.
func TestRemoteAlphaESBinaryDeploymentGivesPolicyShowNothingOfRootsAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root can run a program as another account")
	}
	withRootsKey(t)
	if got, want := showsAsESUser(t, 65534, "", "", ""), esSays+"as 65534 without root's key"; got != want {
		t.Errorf("the check says %q, want %q", got, want)
	}
}

// The two steps are those of the ES upgrade's put-back-state, word for word.
func TestRemoteAlphaESBinaryDeploymentStartsESsUserAsTheUpgradeDoes(t *testing.T) {
	t.Parallel()
	deploy, upgrade := mustRead(t, "scripts/internal/remote_alpha_deploy_es_binaries.sh"), mustRead(t, upgradeESPython)
	for _, name := range []string{"IN_NEW_SESSION_KEYRING", "ONLY_ES_USER"} {
		_, step, found := strings.Cut(upgrade, "\n"+name+" = \"\"\"\n")
		if step, _, _ = strings.Cut(step, "\"\"\"\n"); !found || strings.Count(deploy, "\n"+name+" = \"\"\"\n"+step+"\"\"\"\n") != 1 {
			t.Errorf("%s is not the same in both", name)
		}
	}
}
