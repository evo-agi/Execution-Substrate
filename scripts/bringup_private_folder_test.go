package scripts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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

// TestPrivateFolderRefusesAnotherUsersFolder: also when root asks, who could
// change its mode.
func TestPrivateFolderRefusesAnotherUsersFolder(t *testing.T) {
	folder := filepath.Join(remoteAlphaOutputDirTempDir(t), "a folder")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	remoteAlphaOutputDirGive(t, folder, remoteAlphaOutputDirOtherAccount, "0755")
	ask := []string{"/bin/bash", "-c", `source scripts/internal/bringup.sh && private_folder "$1"`, "bash", folder}
	for name, args := range map[string][]string{"the user": ask, "root": append([]string{"sudo", "-n"}, ask...)} {
		if os.Geteuid() == 0 {
			args = ask
		}
		command := exec.Command(args[0], args[1:]...)
		command.Dir = executionSubstrateRepoRoot
		output, err := command.CombinedOutput()
		if want := "bring-up: cannot keep " + folder + " for its owner only (it belongs to another user): it must be a folder of yours and no link\n"; err == nil || string(output) != want {
			t.Errorf("%s: %v %s, want %q", name, err, output, want)
		}
		if info, err := os.Stat(folder); err != nil || info.Mode().Perm() != 0o755 {
			t.Errorf("%s: the folder was changed: %v %v", name, info, err)
		}
	}
}

// TestPrivateFolderKnowsWhenAListIsGone: on Linux a folder without a list and a
// file system that knows none are fine, and any other error is a refusal.
func TestPrivateFolderKnowsWhenAListIsGone(t *testing.T) {
	for answer, fine := range map[string]bool{"ENODATA": true, "EOPNOTSUPP": true, "EIO": runtime.GOOS != "linux"} {
		command := exec.Command("/bin/bash", "-c", `source scripts/internal/bringup.sh
python3() { { printf 'import errno, os\ndef answer(*_): raise OSError(errno.%s, "")\nos.removexattr = answer\n' "${ANSWER}"; cat; } | command python3 "$@"; }
private_folder "$1"`, "bash", filepath.Join(t.TempDir(), "a folder"))
		command.Dir, command.Env = executionSubstrateRepoRoot, append(os.Environ(), "ANSWER="+answer)
		if output, err := command.CombinedOutput(); (err == nil) != fine {
			t.Errorf("%s: %v %s, want it to be fine: %v", answer, err, output, fine)
		}
	}
}

// TestNewPrivateFileIsANewFile: new_private_file puts an empty file for its
// owner only in place of a link, which it does not follow, or of another file.
func TestNewPrivateFileIsANewFile(t *testing.T) {
	dir := t.TempDir()
	other, link, missing := filepath.Join(dir, "other"), filepath.Join(dir, "a link"), filepath.Join(dir, "a link to nothing")
	if err := os.WriteFile(other, []byte("precious"), 0o644); err != nil {
		t.Fatal(err)
	}
	for path, to := range map[string]string{link: other, missing: filepath.Join(dir, "nothing")} {
		if err := os.Symlink(to, path); err != nil {
			t.Fatal(err)
		}
	}
	run := func(path string) ([]byte, error) {
		command := exec.Command("/bin/bash", "-c", `umask 000; source scripts/internal/bringup.sh && new_private_file "$1"`, "bash", path)
		command.Dir = executionSubstrateRepoRoot
		return command.CombinedOutput()
	}
	for _, path := range []string{link, missing, filepath.Join(dir, "a new one"), other} {
		if path == other {
			if content, err := os.ReadFile(other); err != nil || string(content) != "precious" {
				t.Errorf("the file that the link names was changed: %q %v", content, err)
			}
		}
		output, err := run(path)
		if err != nil || len(output) != 0 {
			t.Errorf("%s: %v %s", path, err, output)
		}
		if info, err := os.Lstat(path); err != nil || info.Mode() != 0o600 || info.Size() != 0 {
			t.Errorf("%s is no empty file for its owner only: %v %v", path, info, err)
		}
	}
	if output, err := run(dir); err == nil {
		t.Errorf("a folder: %s, want a refusal", output)
	}
}
