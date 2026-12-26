package app_test

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"execution-substrate/internal/testacl"
)

const bringupDirAdvice = ` (.docs/system_overview/configuration.md, "Paths a service trusts"); if another user could write it until now, name a new folder instead` + "\n"

// TestBringupHoldsItsFolderToTheRuleForTrustedPaths: up holds a BRINGUP_DIR
// that its caller names to the rule of configuration.md, "Paths a service
// trusts", before it writes there. Then it makes the folder and those in it for
// their owner only, whatever the umask, an earlier start or an access control
// list on the folder above it says.
func TestBringupHoldsItsFolderToTheRuleForTrustedPaths(t *testing.T) {
	const upToDocker = `umask 000
require_bringup_common_env() { :; }
control_plane_operator_user() { echo 1:1; }
check_docker_ready() { echo "went on"; exit 0; }
[[ -z "${CLONE:-}" ]] || bringup_repo_root() { printf '%s\n' "${CLONE}"; }
PROFILE=full
cmd_up`
	for _, test := range []struct {
		name   string
		dir    string            // BRINGUP_DIR, in the workspace
		modes  map[string]uint32 // folders made before
		link   string            // a link to the folder "real"
		clone  bool              // the workspace is the repository
		acl    bool              // new files in the folder "above" inherit an access control list
		refuse string            // with WS for the workspace
	}{
		{name: "a new folder", dir: "new/state"},
		{name: "a folder of the caller", dir: "state", modes: map[string]uint32{"state": 0o755}},
		{name: "a folder that an earlier start left open", dir: "state", modes: map[string]uint32{"state": 0o755, "state/pids": 0o777, "state/logs": 0o777}},
		{name: "a new folder that inherits a list", dir: "above/state", modes: map[string]uint32{"above": 0o755}, acl: true},
		{name: "a folder with a list", dir: "above/state", modes: map[string]uint32{"above": 0o755, "above/state": 0o755, "above/state/pids": 0o755}, acl: true},
		{name: "its group can write it", dir: "state", modes: map[string]uint32{"state": 0o775},
			refuse: "BRINGUP_DIR WS/state on this host has mode 0775: remove its group and other write permission (chmod go-w)"},
		{name: "others can write it", dir: "state", modes: map[string]uint32{"state": 0o757},
			refuse: "BRINGUP_DIR WS/state on this host has mode 0757: remove its group and other write permission (chmod go-w)"},
		{name: "it is a folder like /tmp", dir: "state", modes: map[string]uint32{"state": 0o777 | uint32(os.ModeSticky)},
			refuse: "BRINGUP_DIR WS/state on this host is a folder that other users can write, and its sticky bit does not protect the state in it: name a folder that other users cannot write"},
		{name: "others can write the folder above it", dir: "above/state", modes: map[string]uint32{"above": 0o757},
			refuse: "WS/above, above BRINGUP_DIR WS/above/state on this host, has mode 0757: remove its group and other write permission, or move BRINGUP_DIR"},
		{name: "a link", dir: "link", modes: map[string]uint32{"real": 0o755}, link: "link",
			refuse: "BRINGUP_DIR WS/link is a symbolic link on this host: name BRINGUP_DIR by a path with no link in it"},
		{name: "the default folder", dir: ".tmp/bringup", modes: map[string]uint32{".tmp": 0o775, ".tmp/bringup": 0o775}, clone: true},
		{name: "another folder in the repository", dir: ".tmp/other", modes: map[string]uint32{".tmp": 0o755, ".tmp/other": 0o775}, clone: true,
			refuse: "BRINGUP_DIR WS/.tmp/other on this host has mode 0775: remove its group and other write permission (chmod go-w)"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			workspace, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"above", "above/state", "above/state/pids", "real", "state", "state/pids", "state/logs", ".tmp", ".tmp/bringup", ".tmp/other"} {
				if mode, ok := test.modes[name]; ok {
					if err := os.Mkdir(filepath.Join(workspace, name), 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.Chmod(filepath.Join(workspace, name), os.FileMode(mode)); err != nil {
						t.Fatal(err)
					}
					if name == "above" && test.acl {
						testacl.ShareNewFiles(t, filepath.Join(workspace, name))
					}
				}
			}
			if test.link != "" {
				if err := os.Symlink("real", filepath.Join(workspace, test.link)); err != nil {
					t.Fatal(err)
				}
			}
			dir := filepath.Join(workspace, test.dir)
			env := []string{"BRINGUP_DIR=" + dir}
			if test.clone {
				if err := os.Symlink(filepath.Join(executionPlatformRepoRoot(t), "scripts"), filepath.Join(workspace, "scripts")); err != nil {
					t.Fatal(err)
				}
				env = append(env, "CLONE="+workspace)
			}
			output, err := newBringupNomad(t, workspace, "/usr/bin", env...).run(t, upToDocker)
			output = strings.ReplaceAll(output, workspace, "WS")
			if test.refuse != "" {
				if want := "Bring-up start refused: " + test.refuse + bringupDirAdvice; err == nil || output != want {
					t.Errorf("err=%v output=%q, want %q", err, output, want)
				}
				if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
					t.Errorf("bring-up wrote into the folder that it refused: %v %v", left, err)
				}
				if info, err := os.Stat(dir); err != nil || (test.link == "" && test.modes[test.dir] != 0 && info.Mode().Perm() != os.FileMode(test.modes[test.dir]).Perm()) {
					t.Errorf("bring-up changed the folder that it refused: %v %v", info, err)
				}
				return
			}
			if err != nil || output != "went on\n" {
				t.Fatalf("err=%v output=%q, want bring-up to go on", err, output)
			}
			want := map[string]os.FileMode{dir: 0o700, filepath.Join(dir, "pids"): 0o700, filepath.Join(dir, "logs"): 0o700}
			for folder := filepath.Dir(dir); folder != workspace; folder = filepath.Dir(folder) {
				want[folder] = 0o755
			}
			for folder, mode := range want {
				info, err := os.Stat(folder)
				if err != nil {
					t.Fatal(err)
				}
				if info.Mode().Perm() != mode || (mode == 0o700 && testacl.Has(t, folder)) {
					t.Errorf("bring-up leaves %s with mode %04o and an access control list: %v, want %04o and none", folder, info.Mode().Perm(), testacl.Has(t, folder), mode)
				}
			}
		})
	}
}

// TestFolderCheckNamesTheOwnerItWants: --folder takes a folder of root or of
// the user it is told, and nobody else's.
func TestFolderCheckNamesTheOwnerItWants(t *testing.T) {
	repo := executionPlatformRepoRoot(t)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	owner, user := os.Geteuid(), os.Geteuid()+1
	if owner == 0 {
		// Root's folders are fine for every user.
		owner, user = 12345, 0
		if err := os.Chown(dir, owner, -1); err != nil {
			t.Fatal(err)
		}
	}
	usage := "Bring-up start refused: usage: service_paths_host_check.py --folder <name> <folder> <numeric UID of the user who keeps state in it>\n"
	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{"its owner", []string{"STATE", dir, strconv.Itoa(owner)}, ""},
		{"another user", []string{"STATE", dir, strconv.Itoa(user)}, "Bring-up start refused: STATE " + dir + " on this host belongs to user " + strconv.Itoa(owner) + ": give it to "},
		{"a relative path", []string{"STATE", "state", strconv.Itoa(owner)}, "Bring-up start refused: STATE state must be an absolute path without a trailing slash, . or .. ("},
		{"no folder", []string{"STATE", filepath.Join(dir, "none"), strconv.Itoa(owner)}, "Bring-up start refused: STATE " + dir + "/none does not exist on this host: name the folder ("},
		{"no user", []string{"STATE", dir}, usage},
		{"one argument too many", []string{"STATE", dir, strconv.Itoa(owner), "0"}, usage},
		{"a user's name", []string{"STATE", dir, "root"}, usage},
	} {
		stdout, stderr, code := runLocalStartRulesHostCheckCLI(t, repo, append([]string{"--folder"}, test.args...)...)
		if (code == 0) != (test.want == "") || stdout != "" || !strings.HasPrefix(stderr, test.want) || (test.want == "" && stderr != "") {
			t.Errorf("%s: exit=%d stdout=%q stderr=%q, want %q", test.name, code, stdout, stderr, test.want)
		}
	}
}
