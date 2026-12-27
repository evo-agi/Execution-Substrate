//go:build linux

package scripts_test

import (
	"errors"
	"os/exec"
	"path/filepath"
	"testing"

	"execution-substrate/internal/testutil"
)

// The checks of TestScriptsJudgeAFolderFromInside go into a folder. Here it is
// one with an automount: debugfs mounts tracefs on its folder "tracing". The
// test changes nothing in either file system, and each question has a mount
// namespace of its own.
func TestScriptsGoIntoAFolderToJudgeIt(t *testing.T) {
	if !testutil.ContinueAsRoot(t) {
		return
	}
	if err := rotationMountNamespaceProbe(t); err != nil {
		t.Skipf("no mount namespaces here: %v", err)
	}
	const noSuchFolder, notMounted = 77, 78
	const question = `
top=$1 && shift
mount -t debugfs none "${top}" && ls "${top}/tracing" >/dev/null && umount "${top}/tracing" || exit 77
"$@" "${top}/tracing"
grep -q " ${top}/tracing " /proc/self/mountinfo || exit 78
`
	python := func(script, body string) []string {
		return []string{"python3", "-I", "-B", "-c", upgradeProbePrelude + `
import types
auto = sys.argv[2]
os.chmod = lambda *given: None  # tracefs has one top folder for the whole machine
def upgrade():
    m.BACKUP_ROOT, m.SERVICE, m.folder_chain_problems = auto, types.SimpleNamespace(backup_root=auto), lambda path: []
    return m
try:
    print(` + body + `)
except (m.Refusal, OSError) as exc:
    print(exc)
`, repoPath(script)}
	}
	const build, folders = `m.build_path_problems(auto, 0)`, `m.folder_chain_problems(auto)`
	const backups = `upgrade().backup_root_ready()`
	for _, tc := range []struct {
		name    string
		command []string
		mounted bool
	}{
		{"lstat", []string{"python3", "-I", "-c", "import os, sys; os.lstat(sys.argv[1])"}, false},
		{"the entry .", []string{"python3", "-I", "-c", "import os, sys; os.stat(sys.argv[1] + '/.')"}, true},
		{"the ES upgrade's build", python(upgradeESPython, build), true},
		{"the service upgrade's build", python(upgradeServicePython, build), true},
		{"the service upgrade's folders", python(upgradeServicePython, folders), true},
		{"the ES deployment's build", python(deployBuildPython, build), true},
		{"the key rotation's folders", python(rotateSigningKeysPython, folders), true},
		{"the ES upgrade's backups' folder", python(upgradeESPython, backups), true},
		{"the ES upgrade's backup", python(upgradeESPython, `m.load_backup(auto)`), true},
		{"the service upgrade's backups' folder", python(upgradeServicePython, backups), true},
		{"the service upgrade's backup", python(upgradeServicePython, `m.read_backup(auto)`), true},
		{"the key rotation's backups' folder", python(rotateSigningKeysPython, backups), true},
		{"the key rotation's backup", python(rotateSigningKeysPython, `m.read_backup(auto)`), true},
		{"the SPIRE agent helper's copy", python("scripts/internal/remote_alpha_spire_agent.py",
			`m.helper_copy_dirs(types.SimpleNamespace(file_owner="root", file_group="root", installed_helper_dirs=(auto,)))`), true},
		{"the user identity helper's config folder", python("scripts/internal/remote_alpha_user_identity.py",
			`m.require_box_dir(types.SimpleNamespace(box_owner_uid=0), auto)`), true},
		{"the host updates' folders", python(hostUpdatesTool, `m.entry_problem(auto, "folder")`), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			top, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("unshare", append([]string{"-m", "--propagation", "private", "sh", "-c", question, "sh", top}, tc.command...)...)
			cmd.Dir = top
			output, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			switch mounted := err == nil; {
			case errors.As(err, &exit) && exit.ExitCode() == noSuchFolder:
				t.Skipf("no such folder here: %s", output)
			case err != nil && (exit == nil || exit.ExitCode() != notMounted):
				t.Fatalf("%v: %s", err, output)
			case mounted != tc.mounted:
				t.Errorf("mounted: %t, want %t: %s", mounted, tc.mounted, output)
			}
		})
	}
}
