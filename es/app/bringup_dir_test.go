package app_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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

// asRoot runs a command as root, through sudo when the test does not run as
// root, and skips the test when it can do neither.
func asRoot(t *testing.T, args ...string) string {
	t.Helper()
	if os.Geteuid() != 0 {
		if output, err := exec.Command("sudo", "-n", "true").CombinedOutput(); err != nil {
			t.Skipf("needs root or passwordless sudo to give a folder to another user: %v: %s", err, strings.TrimSpace(string(output)))
		}
		args = append([]string{"sudo", "-n"}, args...)
	}
	output, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v: %s", strings.Join(args, " "), err, output)
	}
	return string(output)
}

// upInItsClone is a clone in which bring-up keeps its default folder. Its
// owner starts up there, the user of the test or root.
type upInItsClone struct {
	dir  string
	root bool
}

// forItsOwners runs a test of up as the user of the test and as root.
func forItsOwners(t *testing.T, test func(t *testing.T, root bool)) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Run("the user", func(t *testing.T) { test(t, false) })
	}
	t.Run("root", func(t *testing.T) { test(t, true) })
}

func newUpInItsClone(t *testing.T, root bool) upInItsClone {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(executionPlatformRepoRoot(t), "scripts"), filepath.Join(dir, "scripts")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bin", "es", "real", ".tmp", ".tmp/bringup", ".tmp/bringup/pids", ".tmp/bringup/logs", ".tmp/bringup/nomad-acl"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	config := mustMarshalJSON(t, map[string]any{
		"nomad":     map[string]any{"token_file": filepath.Join(dir, "es", "es-token")},
		"state":     map[string]any{"dir": filepath.Join(dir, "state")},
		"execution": map[string]any{"staging_root_dir": filepath.Join(dir, "staging"), "results_root_dir": filepath.Join(dir, "results")},
	})
	for name, content := range map[string]string{
		"bin/nomad": bringupNomadFake, "bin/docker": "#!/bin/sh\necho \"docker $1\"\n", "es.json": string(config),
		"tool.py": "", "nomad.hcl": "", "ca.pem": "", "Dockerfile": "", "precious": "precious\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	me := strconv.Itoa(os.Geteuid())
	t.Cleanup(func() { asRoot(t, "chown", "-R", "--no-dereference", me, dir) })
	if root {
		asRoot(t, "chown", "-R", "--no-dereference", "0", dir)
	}
	return upInItsClone{dir: dir, root: root}
}

// up runs scripts/01_bringup.sh up until it has started ES, without the steps
// that need Docker, a service or a real Nomad.
func (c upInItsClone) up(t *testing.T, env ...string) (string, error) {
	t.Helper()
	const up = `umask 000
source scripts/01_bringup.sh --help >/dev/null
bringup_repo_root() { printf '%s\n' "${CLONE}"; }
for step in require_bringup_common_env check_docker_ready probe_control_plane_host_loopback verify_ars_storage_for_operator wait_for_ars_storage_check wait_for_service_ready check_workload_zone_vault_blob resolve_value wait_for_nomad_leader wait_for_nomad_ready; do
  eval "${step}() { :; }"
done
nomad_curl() { return 56; }
nomad_acl_tool() { echo "${CLONE}/tool.py"; }
eval "real_$(declare -f start_managed_service)"
start_managed_service() {
  if [[ "$1" == nomad ]]; then real_start_managed_service "$@"; return; fi
  real_start_managed_service "$1" /bin/true
  [[ "$1" != es ]] || { kill "$(managed_pid nomad)"; echo "went on"; exit 0; }
}
PROFILE=full ARS_URL= EGS_URL= AGS_URL= ES_URL=
cmd_up`
	env = auditControlledScriptEnv(t, append(env, "PATH="+filepath.Join(c.dir, "bin")+string(os.PathListSeparator)+auditSafeScriptPath(t),
		"CLONE="+c.dir, "BRINGUP_DIR="+filepath.Join(c.dir, ".tmp", "bringup"), "EVENTS="+filepath.Join(c.dir, "events"),
		"ARS_CONFIG="+filepath.Join(c.dir, "es.json"), "ES_CONFIG="+filepath.Join(c.dir, "es.json"),
		"NOMAD_CONFIG="+filepath.Join(c.dir, "nomad.hcl"), "NOMAD_CACERT="+filepath.Join(c.dir, "ca.pem"),
		"NOMAD_ADDR=https://127.0.0.1:4646", "NOMAD_CLIENT_CPU_TOTAL_COMPUTE=4",
		"CONTROL_PLANE_DOCKERFILE="+filepath.Join(c.dir, "Dockerfile"), "CONTROL_PLANE_IMAGE_BUILD=always")...)
	args := append(append([]string{"env", "-i"}, env...), "/bin/bash", "-c", up)
	if c.root && os.Geteuid() != 0 {
		args = append([]string{"sudo", "-n"}, args...)
	}
	command := exec.Command(args[0], args[1:]...)
	command.Dir = c.dir
	output, err := command.CombinedOutput()
	return string(output), err
}

// TestBringupTakesOnlyItsOwnFolders: up stops at a link, and at a folder of
// another user, in place of BRINGUP_DIR and of each folder that it keeps there,
// also when root starts it. It leaves what it refused as it is.
func TestBringupTakesOnlyItsOwnFolders(t *testing.T) {
	const link, foreign = "a link", "of another user"
	forItsOwners(t, func(t *testing.T, root bool) {
		for _, test := range []struct{ folder, is, says string }{
			{".tmp/bringup", "its own", ""},
			{".tmp/bringup", link, "Not a directory"},
			{".tmp/bringup", foreign, "it belongs to another user"},
			{".tmp/bringup/pids", link, "Not a directory"},
			{".tmp/bringup/pids", foreign, "it belongs to another user"},
			{".tmp/bringup/logs", link, "Not a directory"},
			{".tmp/bringup/logs", foreign, "it belongs to another user"},
			{".tmp/bringup/nomad-acl", link, "Not a directory"},
			{".tmp/bringup/nomad-acl", foreign, "it belongs to another user"},
			// The folder of ES's token is made only when nothing is there.
			{"es", link, ""},
			{".tmp", foreign, ""},
		} {
			if root && test.folder == ".tmp" {
				continue // root may change the mode of any folder
			}
			t.Run(filepath.Base(test.folder)+" is "+test.is, func(t *testing.T) {
				t.Parallel()
				clone := newUpInItsClone(t, root)
				path, stays := filepath.Join(clone.dir, test.folder), filepath.Join(clone.dir, test.folder)
				switch test.is {
				case link:
					stays = filepath.Join(clone.dir, "real")
					to := stays
					if test.folder == "es" {
						to += "/none"
					}
					asRoot(t, "rm", "-r", path)
					asRoot(t, "ln", "-s", to, path)
				case foreign:
					asRoot(t, "chown", "12345", path)
				default:
					stays = filepath.Join(clone.dir, "es")
				}
				before := asRoot(t, "stat", "-c", "%a %u %h", stays)
				output, err := clone.up(t)
				if after := asRoot(t, "stat", "-c", "%a %u %h", stays); after != before {
					t.Errorf("up changed %s from %s to %s", stays, before, after)
				}
				if test.is == "its own" {
					if err != nil || !strings.HasSuffix(output, "\nwent on\n") {
						t.Fatalf("err=%v output=%s, want up to go on", err, output)
					}
					return
				}
				if err == nil || strings.Contains(output, "went on") {
					t.Fatalf("err=%v output=%s, want up to stop", err, output)
				}
				if want := "bring-up: cannot keep " + path + " for its owner only (" + test.says + "): it must be a folder of yours and no link\n"; test.says != "" && !strings.Contains(output, want) {
					t.Errorf("output=%s, want %q", output, want)
				}
			})
		}
	})
}

// bringupFiles are the files that a full-profile up leaves in BRINGUP_DIR,
// beside the tokens.
var bringupFiles = []string{
	"logs/ags.log", "logs/ars.log", "logs/control-plane-image-build.log", "logs/egs.log", "logs/es.log", "logs/nomad.log",
	"nomad-client-overrides.hcl", "pids/ags.pid", "pids/ars.pid", "pids/egs.pid", "pids/es.pid", "pids/nomad.pid", "staging-invariant.json",
}

// TestBringupMakesEachOfItsFilesAnew: up follows no link in place of a file
// that it writes, also when root starts it, and leaves other files alone.
func TestBringupMakesEachOfItsFilesAnew(t *testing.T) {
	forItsOwners(t, func(t *testing.T, root bool) {
		clone := newUpInItsClone(t, root)
		dir, precious := filepath.Join(clone.dir, ".tmp", "bringup"), filepath.Join(clone.dir, "precious")
		asRoot(t, "cp", precious, filepath.Join(dir, "other"))
		for _, name := range bringupFiles {
			asRoot(t, "ln", "-s", precious, filepath.Join(dir, name))
		}
		if output, err := clone.up(t); err != nil || !strings.HasSuffix(output, "\nwent on\n") {
			t.Fatalf("err=%v output=%s, want up to go on", err, output)
		}
		if content := asRoot(t, "cat", precious, filepath.Join(dir, "other")); content != "precious\nprecious\n" {
			t.Errorf("up wrote into a file that is not its own: %q", content)
		}
		left := strings.Fields(asRoot(t, "find", dir, "!", "-type", "d", "!", "-name", "other", "-printf", "%P=%y:%m\n"))
		slices.Sort(left)
		if want := strings.Join(bringupFiles, "=f:600\n") + "=f:600"; strings.Join(left, "\n") != want {
			t.Errorf("up leaves the files\n%s\nwant\n%s", strings.Join(left, "\n"), want)
		}
	})
}

// TestBringupFollowsNoLinkThatAppears: also not one that takes a file's place
// while up makes that file anew. Here rm puts it there.
func TestBringupFollowsNoLinkThatAppears(t *testing.T) {
	for _, name := range bringupFiles {
		t.Run(filepath.Base(name), func(t *testing.T) {
			t.Parallel()
			clone := newUpInItsClone(t, os.Geteuid() == 0)
			const rm = "#!/bin/bash\n/bin/rm \"$@\" || exit\n[[ \"${!#}\" != \"${APPEARS}\" ]] || ln -s \"${CLONE}/precious\" \"${APPEARS}\"\n"
			if err := os.WriteFile(filepath.Join(clone.dir, "bin", "rm"), []byte(rm), 0o755); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(clone.dir, ".tmp", "bringup", name)
			output, err := clone.up(t, "APPEARS="+link)
			if content, err := os.ReadFile(filepath.Join(clone.dir, "precious")); err != nil || string(content) != "precious\n" {
				t.Errorf("up wrote into the file that the link names: %q %v", content, err)
			}
			// The override is written by Nomad's launcher, for which up waits. Here nothing waits.
			if name != "nomad-client-overrides.hcl" && err == nil {
				t.Errorf("output=%s, want up to stop", output)
			}
			if !strings.Contains(output, link+": cannot overwrite existing file") && name != "nomad-client-overrides.hcl" {
				t.Errorf("output=%s, want it to name %s", output, link)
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
