package scripts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"execution-substrate/internal/testacl"
)

// TestPrivateFolderIsItsOwnersOnly: private_folder makes a folder, or takes one
// that exists, with mode 0700 and without the access control list that the
// folder above it hands down, on Linux and on macOS. A folder above that it
// makes too is not left to others, and a link is refused.
func TestPrivateFolderIsItsOwnersOnly(t *testing.T) {
	run := func(folder string) {
		t.Helper()
		command := exec.Command("/bin/bash", "-c", `umask 000; source scripts/internal/bringup.sh && private_folder "$1" && : >"$1/file"`, "bash", folder)
		command.Dir = executionSubstrateRepoRoot
		if output, err := command.CombinedOutput(); err != nil || len(output) != 0 {
			t.Fatalf("private_folder %s: %v %s", folder, err, output)
		}
	}
	above := filepath.Join(t.TempDir(), "above")
	run(filepath.Join(above, "a folder"))
	if info, err := os.Stat(above); err != nil || info.Mode().Perm() != 0o755 {
		t.Errorf("the folder above the new one is left to others: %v %v", info, err)
	}
	link := filepath.Join(above, "a link")
	if err := os.Symlink(".", link); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("/bin/bash", "-c", `source scripts/internal/bringup.sh && private_folder "$1"`, "bash", link)
	command.Dir = executionSubstrateRepoRoot
	output, err := command.CombinedOutput()
	if want := "bring-up: cannot keep " + link + " for its owner only ("; err == nil || !strings.HasPrefix(string(output), want) {
		t.Errorf("a link: %v %s, want %q", err, output, want)
	}
	if info, err := os.Stat(above); err != nil || info.Mode().Perm() != 0o755 {
		t.Errorf("the folder that the link names was changed: %v %v", info, err)
	}
	for _, exists := range []bool{false, true} {
		parent := t.TempDir()
		testacl.ShareNewFiles(t, parent)
		folder := filepath.Join(parent, "a folder")
		if exists {
			if err := os.Mkdir(folder, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(folder, 0o777); err != nil {
				t.Fatal(err)
			}
			if !testacl.Has(t, folder) {
				t.Fatal("the folder above hands down no access control list, so this test shows nothing")
			}
		}
		run(folder)
		info, err := os.Stat(folder)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o700 || testacl.Has(t, folder) || testacl.Has(t, filepath.Join(folder, "file")) {
			t.Errorf("exists=%v: the folder has mode %04o, a list: %v, and a file made in it has a list: %v; want 0700 and no list",
				exists, info.Mode().Perm(), testacl.Has(t, folder), testacl.Has(t, filepath.Join(folder, "file")))
		}
	}
}
