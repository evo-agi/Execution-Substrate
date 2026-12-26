package scripts_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// In a user namespace that maps one account, / belongs to the overflow user,
// so the helper refuses the default folder and names the sandbox. A host may
// let only root make such a namespace. Root maps an account that owns nothing
// here, because / must not belong to the mapped one.
func TestClientOutputFolderRefusalInAUserNamespace(t *testing.T) {
	overflow, ok := clientOutputFolderOverflowUID(t)
	if !ok {
		t.Fatal("no /proc/sys/kernel/overflowuid")
	}
	uid, gid := os.Getuid(), os.Getgid()
	if uid == 0 {
		uid, gid = 12345, 12345
	}
	// The mapped account has to reach the folder and the helper's text, which
	// it can't below a folder of t.TempDir.
	base, err := os.MkdirTemp("", "client-output-namespace-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(base); err != nil {
			t.Error(err)
		}
	})
	if base, err = filepath.EvalSymlinks(base); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	text, err := os.ReadFile(repoPath("scripts/internal/client_failures.sh"))
	if err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(base, "client_failures.sh")
	if err := os.WriteFile(helper, text, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(helper, 0o644); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("/bin/bash", "-c",
		`source "$1" && client_make_output_folder_or_die test "$2" run`,
		"client-output-folder-namespace", helper, base)
	cmd.Dir = "/"
	cmd.Env = clientOutputFolderEnv()
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: uid, Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: gid, Size: 1}},
		Credential:  &syscall.Credential{Uid: 0, Gid: 0, NoSetGroups: true},
	}
	output, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) && os.Getuid() != 0 {
		t.Skipf("only root can make a user namespace here: %v", err)
	}
	want := "test: failed\nfailure category: invalid input\nmessage: the output folder " + base +
		" is refused: / belongs to another account (uid " + strconv.Itoa(overflow) + ")\nnext: " + clientOutputFolderSandboxNextStep
	requireClientOutputFolderRefusal(t, strings.TrimSpace(string(output)), err, want)
}
