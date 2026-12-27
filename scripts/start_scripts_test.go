package scripts_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

type startScriptCase struct {
	name, script, label, configVar, service string
}

var startScriptCases = []startScriptCase{
	{name: "ars", script: "scripts/02_start_ars.sh", label: "ARS", configVar: "ARS_CONFIG", service: "ars"},
	{name: "egs", script: "scripts/03_start_egs.sh", label: "EGS", configVar: "EGS_CONFIG", service: "egs"},
	{name: "ags", script: "scripts/04_start_ags.sh", label: "AGS", configVar: "AGS_CONFIG", service: "ags"},
	{name: "es", script: "scripts/05_start_es.sh", label: "ES", configVar: "ES_CONFIG", service: "es"},
	{name: "nomad", script: "scripts/06_start_nomad.sh", label: "NOMAD", configVar: "NOMAD_CONFIG", service: "nomad"},
}

func startScriptConfig(t *testing.T, workspace, name string) []byte {
	t.Helper()
	var settings map[string]any
	switch name {
	case "ars":
		for _, folder := range []string{"storage-root", "runtime"} {
			if err := os.Mkdir(filepath.Join(workspace, folder), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		index := filepath.Join(workspace, "index.json")
		if err := os.WriteFile(index, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		settings = map[string]any{"storage": map[string]any{
			"root_dir":    filepath.Join(workspace, "storage-root"),
			"index_file":  index,
			"runtime_dir": filepath.Join(workspace, "runtime"),
		}}
	case "es":
		if err := os.Mkdir(filepath.Join(workspace, "state"), 0o700); err != nil {
			t.Fatal(err)
		}
		settings = map[string]any{
			"state": map[string]any{"dir": filepath.Join(workspace, "state")},
			"execution": map[string]any{
				"staging_root_dir": filepath.Join(workspace, "es-staging"),
				"results_root_dir": filepath.Join(workspace, "es-results"),
			},
		}
	default:
		settings = map[string]any{}
	}
	data, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// startScriptPython puts a python3 in bin that runs the program read from
// standard input or a program it names, with sys.executable pointing back at
// it, and lets the host path check pass so that the config link reaches the
// service start.
func startScriptPython(t *testing.T, bin string) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(t.TempDir(), "wrapper.py")
	const content = `import os, runpy, sys
args = sys.argv[1:]
if any(arg.endswith("/service_paths_host_check.py") or arg == "service_paths_host_check.py" for arg in args):
    sys.exit(0)
target = None
rest = []
i = 0
while i < len(args):
    arg = args[i]
    if arg == "-X":
        i += 2
    elif arg in ("-I", "-B", "-E", "-s"):
        i += 1
    elif arg == "-":
        target = "-"
        rest = args[i + 1:]
        break
    elif arg.startswith("-"):
        i += 1
    else:
        target = arg
        rest = args[i + 1:]
        break
if target == "-":
    source = sys.stdin.buffer.read().decode("utf-8")
    sys.argv = ["-"] + rest
    sys.executable = os.environ["START_TEST_PYTHON"]
    exec(compile(source, "<stdin>", "exec"), {"__name__": "__main__"})
elif target is not None:
    sys.argv = [target] + rest
    sys.executable = os.environ["START_TEST_PYTHON"]
    runpy.run_path(target, run_name="__main__")
else:
    source = sys.stdin.buffer.read().decode("utf-8")
    sys.argv = ["-"] + rest
    sys.executable = os.environ["START_TEST_PYTHON"]
    exec(compile(source, "<stdin>", "exec"), {"__name__": "__main__"})
`
	if err := os.WriteFile(wrapper, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	writeExecutable(t, bin, "python3", fmt.Sprintf("#!/bin/sh\nexec %q -I %q \"$@\"\n", python, wrapper))
}

// A readable folder is not a readable config file: each launcher prints the
// line it prints for an unreadable file and starts nothing.
func TestStartScriptsRefuseAReadableFolderConfig(t *testing.T) {
	t.Parallel()
	for _, tc := range startScriptCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			workspace := t.TempDir()
			config := filepath.Join(workspace, "config")
			if err := os.Mkdir(config, 0o755); err != nil {
				t.Fatal(err)
			}
			bin := filepath.Join(workspace, "bin")
			if err := os.Mkdir(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			calls := filepath.Join(workspace, "calls")
			for _, name := range []string{"docker", "nomad", "python3", "id", "uname", "mkdir", "sudo"} {
				writeExecutable(t, bin, name, fmt.Sprintf(`#!/bin/sh
printf '%%s %%s\n' %q "$*" >> "$START_TEST_CALLS"
exit 97
`, name))
			}
			cmd := exec.Command("/bin/bash", repoPath(tc.script))
			cmd.Dir = workspace
			cmd.Env = []string{
				"PATH=" + bin + ":/usr/bin:/bin",
				"HOME=" + workspace,
				"LC_ALL=C",
				"START_TEST_CALLS=" + calls,
				"BRINGUP_DIR=" + filepath.Join(workspace, "bringup"),
				tc.configVar + "=" + config,
			}
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			exitErr, ok := err.(*exec.ExitError)
			if !ok || exitErr.ExitCode() != 1 {
				t.Fatalf("status %v, want exit 1\nstdout=%s\nstderr=%s", err, stdout.String(), stderr.String())
			}
			want := tc.label + "_CONFIG must point to a readable file: " + config + "\n"
			if stderr.String() != want || stdout.String() != "" {
				t.Fatalf("stdout %q, stderr %q; want only %q on stderr", stdout.String(), stderr.String(), want)
			}
			if got := readIfExists(calls); got != "<missing>" {
				t.Fatalf("the refused launcher started %q", got)
			}
		})
	}
}

// A config that is a link to a file or a pipe still passes the readable file
// check, as before.
func TestStartScriptsAcceptAConfigLinkAndPipe(t *testing.T) {
	t.Parallel()
	for _, tc := range startScriptCases {
		tc := tc
		t.Run(tc.name+"/link", func(t *testing.T) {
			t.Parallel()
			workspace := remoteAlphaOutputDirTempDir(t)
			bin, calls := filepath.Join(workspace, "bin"), filepath.Join(workspace, "calls")
			if err := os.Mkdir(bin, 0o700); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"docker", "nomad"} {
				writeExecutable(t, bin, name, fmt.Sprintf(`#!/bin/sh
printf '%%s %%s\n' %q "$*" >> "$START_TEST_CALLS"
if [ "$1 $2" = "container inspect" ]; then
  exit 1
fi
exit 0
`, name))
			}
			startScriptPython(t, bin)
			target := filepath.Join(workspace, "config.json")
			if err := os.WriteFile(target, startScriptConfig(t, workspace, tc.name), 0o600); err != nil {
				t.Fatal(err)
			}
			dockerfile := filepath.Join(workspace, "Dockerfile")
			if err := os.WriteFile(dockerfile, []byte("FROM scratch\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(workspace, "config-link.json")
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("/bin/bash", repoPath(tc.script))
			cmd.Dir = workspace
			cmd.Env = []string{
				"PATH=" + bin + ":/usr/bin:/bin",
				"HOME=" + workspace,
				"LC_ALL=C",
				"START_TEST_CALLS=" + calls,
				"START_TEST_PYTHON=" + filepath.Join(bin, "python3"),
				"BRINGUP_DIR=" + filepath.Join(workspace, "bringup"),
				"CONTROL_PLANE_DOCKERFILE=" + dockerfile,
				"CONTROL_PLANE_IMAGE=execution-substrate/control-plane:fixture",
				"CONTROL_PLANE_IMAGE_BUILD=never",
				"CONTROL_PLANE_TARGETARCH=amd64",
				tc.configVar + "=" + link,
			}
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("the launcher refused a config link: %v\n%s", err, output)
			}
			started := "/usr/local/bin/" + tc.service + " -config " + link
			if tc.name == "nomad" {
				started = "nomad agent -config=" + link
			}
			if !strings.Contains(readIfExists(calls), started) {
				t.Fatalf("the launcher did not start %s: calls %q\noutput=%s", tc.label, readIfExists(calls), output)
			}
			if strings.Contains(string(output), "must point to a readable file") {
				t.Fatalf("the launcher refused the config link:\n%s", output)
			}
		})
		t.Run(tc.name+"/pipe", func(t *testing.T) {
			t.Parallel()
			workspace := t.TempDir()
			bin, calls := filepath.Join(workspace, "bin"), filepath.Join(workspace, "calls")
			if err := os.Mkdir(bin, 0o700); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"docker", "nomad"} {
				writeExecutable(t, bin, name, fmt.Sprintf(`#!/bin/sh
printf '%%s %%s\n' %q "$*" >> "$START_TEST_CALLS"
if [ "$1 $2" = "container inspect" ]; then
  exit 1
fi
exit 0
`, name))
			}
			writeExecutable(t, bin, "python3", `#!/bin/sh
printf 'python3 %s\n' "$*" >> "$START_TEST_CALLS"
exit 97
`)
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = reader.Close()
				_ = writer.Close()
			})
			const pipePath = "/dev/fd/3"
			cmd := exec.Command("/bin/bash", repoPath(tc.script))
			cmd.Dir = workspace
			cmd.ExtraFiles = []*os.File{reader}
			cmd.Env = []string{
				"PATH=" + bin + ":/usr/bin:/bin",
				"HOME=" + workspace,
				"LC_ALL=C",
				"START_TEST_CALLS=" + calls,
				"BRINGUP_DIR=" + filepath.Join(workspace, "bringup"),
				tc.configVar + "=" + pipePath,
			}
			output, err := cmd.CombinedOutput()
			if strings.Contains(string(output), "must point to a readable file") {
				t.Fatalf("the launcher refused the config pipe:\n%s", output)
			}
			if tc.name == "nomad" {
				if err != nil || !strings.Contains(readIfExists(calls), "nomad agent -config="+pipePath) {
					t.Fatalf("the launcher did not start Nomad from the config pipe: %v\ncalls %q\n%s", err, readIfExists(calls), output)
				}
				return
			}
			exitErr, ok := err.(*exec.ExitError)
			if !ok || exitErr.ExitCode() != 97 || !strings.Contains(readIfExists(calls), "python3 ") {
				t.Fatalf("the launcher did not get past the config pipe check: %v\ncalls %q\n%s", err, readIfExists(calls), output)
			}
		})
	}
}

// TestStartScriptsWaitForContainerGoneIsDefinedOnlyInSharedFile pins that the
// wait_for_container_gone function that every start script and the bring-up
// script call is defined once, in scripts/internal/control_plane.sh, and not
// in any other script under scripts/.
func TestStartScriptsWaitForContainerGoneIsDefinedOnlyInSharedFile(t *testing.T) {
	t.Parallel()
	const shared = "scripts/internal/control_plane.sh"
	definition := regexp.MustCompile(`(?m)^[[:space:]]*wait_for_container_gone\(\)[[:space:]]*\{`)
	seenShared := false
	shellScripts := 0
	err := filepath.WalkDir(repoPath("scripts"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || strings.HasSuffix(entry.Name(), "_test.go") || !entry.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(executionSubstrateRepoRoot, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		count := len(definition.FindAllIndex(data, -1))
		if rel == shared {
			seenShared = true
			if count != 1 {
				t.Errorf("%s defines wait_for_container_gone %d time(s), want once", rel, count)
			}
			return nil
		}
		if strings.HasSuffix(rel, ".sh") {
			shellScripts++
		}
		if count > 0 {
			t.Errorf("%s defines wait_for_container_gone; only %s may define it", rel, shared)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk scripts: %v", err)
	}
	if !seenShared {
		t.Fatalf("the walk did not find %s", shared)
	}
	if shellScripts < 50 {
		t.Fatalf("the walk found %d shell scripts under scripts/, expected at least 50", shellScripts)
	}
}
