//go:build linux

package scripts_test

import (
	"errors"
	"os/exec"
	"path/filepath"
	"testing"

	"execution-substrate/internal/testutil"
)

// The checks of TestScriptsJudgeAFolderFromInside and the look at what systemd
// reads for a service go into a folder. Here it is one with an automount:
// debugfs mounts tracefs on its folder "tracing". The test changes nothing in
// either file system, and each question has a mount namespace of its own.
func TestScriptsGoIntoAFolderToJudgeIt(t *testing.T) {
	if !testutil.ContinueAsRoot(t) {
		return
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
auto = sys.argv[2]
try:
    print(` + body + `)
except (m.Refusal, OSError) as exc:
    print(exc)
`, repoPath(script)}
	}
	const build, folders = `m.build_path_problems(auto, 0)`, `m.folder_chain_problems(auto)`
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
		{"the host updates' folders", python(hostUpdatesTool, `m.entry_problem(auto, "folder")`), true},
		{"the way to a unit file", python(remoteAlphaServiceUnitFilesDefinitionPath, `m.foreign_on_the_way(auto)`), true},
		{"a folder of drop-ins", python(remoteAlphaServiceUnitFilesDefinitionPath, `m.foreign_dropin(auto)`), true},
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
