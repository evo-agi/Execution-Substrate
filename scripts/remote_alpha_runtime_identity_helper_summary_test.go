package scripts_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRemoteAlphaRuntimeIdentityHelperSummaryScriptSyntax(t *testing.T) {
	scriptPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_runtime_identity_helper_summary.sh")
	cmd := exec.Command("/bin/bash", "-n", scriptPath)
	cmd.Dir = executionSubstrateRepoRoot
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("bash -n failed: %v\n%s", err, output)
	}
}

func TestRemoteAlphaRuntimeIdentityHelperSummaryDryRun(t *testing.T) {
	tmpDir := t.TempDir()
	binDir := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}

	writeExecutable(t, binDir, "es-runtime-support", `#!/bin/sh
echo 'usage: es-runtime-support <supervisor|helper|exec-workload> [...]' >&2
exit 1
`)
	writeExecutable(t, binDir, "systemctl", `#!/bin/sh
if [ "$1" = "is-active" ]; then
  echo active
  exit 0
fi
exit 1
`)
	writeExecutable(t, binDir, "spire-agent", `#!/bin/sh
if [ "$1" = "healthcheck" ]; then
  echo "Agent is healthy."
  exit 0
fi
if [ "$1" = "api" ]; then
  echo "dry-run must not fetch JWT-SVID bodies" >&2
  exit 97
fi
exit 1
`)
	writeExecutable(t, binDir, "spire-server", `#!/bin/sh
if [ "$1" = "healthcheck" ]; then
  echo "Server is healthy."
  exit 0
fi
if [ "$1" = "entry" ] && [ "$2" = "show" ]; then
  cat <<'EOF'
Entry ID         : test-entry
SPIFFE ID        : spiffe://execution.internal/workload
Parent ID        : spiffe://execution.internal/spire-agent
Selector         : unix:uid:0
Selector         : unix:gid:0
EOF
  exit 0
fi
exit 1
`)
	writeExecutable(t, binDir, "docker", `#!/bin/sh
if [ "$1" = "info" ]; then
  echo '{}'
  exit 0
fi
exit 1
`)
	writeExecutable(t, binDir, "nomad", `#!/bin/sh
if [ "$1" = "node" ] && [ "$2" = "status" ] && [ "$3" = "-json" ]; then
  echo '[{"Status":"ready"}]'
  exit 0
fi
exit 1
`)

	outputPath := filepath.Join(tmpDir, "runtime-identity-helper-summary.json")
	scriptPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_runtime_identity_helper_summary.sh")
	cmd := exec.Command(
		"/bin/bash",
		scriptPath,
		"--dry-run",
		"--pretty",
		"--output", outputPath,
		"--runtime-support-path", filepath.Join(binDir, "es-runtime-support"),
		"--spire-agent-socket-path", filepath.Join(tmpDir, "agent.sock"),
		"--spire-server-socket-path", filepath.Join(tmpDir, "server.sock"),
	)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PATH="+binDir+":"+os.Getenv("PATH"))
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("dry-run failed: %v\n%s", err, output)
	}
	if _, err := os.Stat(outputPath); !os.IsNotExist(err) {
		t.Fatalf("dry-run wrote output path %s", outputPath)
	}
	if strings.Contains(string(output), "eyJ") {
		t.Fatalf("dry-run output contains JWT-like material: %s", output)
	}

	var payload map[string]any
	if err := json.Unmarshal(output, &payload); err != nil {
		t.Fatalf("dry-run output was not JSON: %v\n%s", err, output)
	}
	if got, want := payload["schema"], "execution-substrate.remote-runtime-identity-helper-summary.v1alpha1"; got != want {
		t.Fatalf("schema = %v, want %s", got, want)
	}
	if got := payload["mode"]; got != "dry_run" {
		t.Fatalf("mode = %v, want dry_run", got)
	}
	if got := payload["runtime_identity_helper_local_fetch"]; got != "not_proven" {
		t.Fatalf("runtime_identity_helper_local_fetch = %v, want not_proven in dry-run", got)
	}
	health, ok := payload["health"].(map[string]any)
	if !ok {
		t.Fatalf("health missing or not an object: %#v", payload["health"])
	}
	if health["spire_server_health"] != true || health["spire_agent_health"] != true {
		t.Fatalf("SPIRE health was not reflected in dry-run payload: %#v", health)
	}
	if _, ok := payload["readiness_not_claimed"]; !ok {
		t.Fatalf("readiness_not_claimed missing from payload")
	}
	if _, ok := payload["redaction"]; !ok {
		t.Fatalf("redaction markers missing from payload")
	}
}

// runtimeIdentityHelperSummaryFakeBin makes the commands the summary runs.
func runtimeIdentityHelperSummaryFakeBin(t *testing.T) string {
	t.Helper()
	bin := t.TempDir()
	writeExecutable(t, bin, "es-runtime-support", `#!/bin/sh
echo 'usage: es-runtime-support <supervisor|helper|exec-workload> [...]' >&2
exit 1
`)
	writeExecutable(t, bin, "systemctl", `#!/bin/sh
if [ "$1" = "is-active" ]; then
  echo active
  exit 0
fi
exit 1
`)
	writeExecutable(t, bin, "spire-agent", `#!/bin/sh
if [ "$1" = "healthcheck" ]; then
  echo "Agent is healthy."
  exit 0
fi
if [ "$1" = "api" ]; then
  exit 0
fi
exit 1
`)
	writeExecutable(t, bin, "spire-server", `#!/bin/sh
if [ "$1" = "healthcheck" ]; then
  echo "Server is healthy."
  exit 0
fi
if [ "$1" = "entry" ] && [ "$2" = "show" ]; then
  cat <<'EOF'
Entry ID         : test-entry
SPIFFE ID        : spiffe://execution.internal/workload
Parent ID        : spiffe://execution.internal/spire-agent
Selector         : unix:uid:0
Selector         : unix:gid:0
EOF
  exit 0
fi
exit 1
`)
	writeExecutable(t, bin, "docker", `#!/bin/sh
if [ "$1" = "info" ]; then
  echo '{}'
  exit 0
fi
exit 1
`)
	writeExecutable(t, bin, "nomad", `#!/bin/sh
if [ "$1" = "node" ] && [ "$2" = "status" ] && [ "$3" = "-json" ]; then
  echo '[{"Status":"ready"}]'
  exit 0
fi
exit 1
`)
	return bin
}

// runtimeIdentityHelperSummaryPython puts a python3 in bin that runs the
// program read from standard input after prelude, which can make one step of
// the summary fail.
func runtimeIdentityHelperSummaryPython(t *testing.T, bin, prelude string) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(t.TempDir(), "wrapper.py")
	content := "import builtins, errno, os, runpy, sys\n" + prelude + `
args = sys.argv[1:]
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
wrapper_path = os.path.abspath(__file__)
if target == "-":
    source = sys.stdin.buffer.read().decode("utf-8")
    sys.argv = ["-"] + rest
    sys.executable = wrapper_path
    exec(compile(source, "<stdin>", "exec"), {"__name__": "__main__"})
elif target is not None:
    sys.argv = [target] + rest
    sys.executable = wrapper_path
    runpy.run_path(target, run_name="__main__")
else:
    source = sys.stdin.buffer.read().decode("utf-8")
    sys.argv = ["-"] + rest
    sys.executable = wrapper_path
    exec(compile(source, "<stdin>", "exec"), {"__name__": "__main__"})
`
	if err := os.WriteFile(wrapper, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	writeExecutable(t, bin, "python3", fmt.Sprintf("#!/bin/sh\nexec %q -I %q \"$@\"\n", python, wrapper))
}

// The summary writes a temporary file beside the old summary and puts it in
// place with os.replace. A failure before os.replace removes the temporary
// file, keeps the old summary and its mode, and still reports the error with
// the same exit code.
func TestRemoteAlphaRuntimeIdentityHelperSummaryRemovesTemporaryFileOnFailure(t *testing.T) {
	t.Parallel()

	const writeFailure = `
real_open = builtins.open


class FailingWrite:
    def __init__(self, handle):
        self.handle = handle

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.handle.close()
        return False

    def write(self, data):
        raise OSError(errno.ENOSPC, "synthetic write failure")


def failing_open(file, mode="r", *args, **kwargs):
    handle = real_open(file, mode, *args, **kwargs)
    if "w" in mode and ".tmp." in os.fspath(file):
        return FailingWrite(handle)
    return handle


builtins.open = failing_open
`
	const replaceFailure = `
def failing_replace(*args, **kwargs):
    raise OSError(errno.EIO, "synthetic replace failure")


os.replace = failing_replace
`
	const chmodBeforeReplaceFailure = `
real_chmod = os.chmod


def failing_chmod(path, mode, *args, **kwargs):
    if ".tmp." in os.fspath(path):
        raise OSError(errno.EIO, "synthetic chmod failure")
    return real_chmod(path, mode, *args, **kwargs)


os.chmod = failing_chmod
`
	for _, tc := range []struct {
		name, prelude, says string
	}{
		{name: "the write fails", prelude: writeFailure, says: "synthetic write failure"},
		{name: "os.replace fails", prelude: replaceFailure, says: "synthetic replace failure"},
		{name: "the chmod before os.replace fails", prelude: chmodBeforeReplaceFailure, says: "synthetic chmod failure"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			base := remoteAlphaOutputDirTempDir(t)
			bin := runtimeIdentityHelperSummaryFakeBin(t)
			runtimeIdentityHelperSummaryPython(t, bin, tc.prelude)
			const old = "{\"old\": true}\n"
			output := filepath.Join(base, "summary.json")
			if err := os.WriteFile(output, []byte(old), 0o640); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(output, 0o640); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("/bin/bash", repoPath("scripts/remote_alpha_runtime_identity_helper_summary.sh"),
				"--output", output,
				"--runtime-support-path", filepath.Join(bin, "es-runtime-support"),
				"--spire-agent-socket-path", filepath.Join(base, "agent.sock"),
				"--spire-server-socket-path", filepath.Join(base, "server.sock"),
			)
			cmd.Dir = executionSubstrateRepoRoot
			cmd.Env = envWithPath(bin, "LC_ALL=C")
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			exitErr, ok := err.(*exec.ExitError)
			if !ok || exitErr.ExitCode() != 1 {
				t.Fatalf("status %v, want exit 1\nstdout=%s\nstderr=%s", err, stdout.String(), stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.says) || strings.Contains(stdout.String(), "wrote ") {
				t.Fatalf("stdout %q, stderr %q; want the reported failure %q and no success line", stdout.String(), stderr.String(), tc.says)
			}
			entries, err := os.ReadDir(base)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 || entries[0].Name() != "summary.json" {
				t.Fatalf("the folder holds %v, want only summary.json", entries)
			}
			data, err := os.ReadFile(output)
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Lstat(output)
			if err != nil {
				t.Fatal(err)
			}
			if string(data) != old || info.Mode().Perm() != 0o640 {
				t.Fatalf("the old summary is now %q with mode %04o, want %q with mode 0640", data, info.Mode().Perm(), old)
			}
		})
	}
}

// The script sets umask 077, so its temporary file needs the chmod before
// os.replace for the summary to be readable by others than its owner.
func TestRemoteAlphaRuntimeIdentityHelperSummaryWritesMode0644(t *testing.T) {
	t.Parallel()

	base := remoteAlphaOutputDirTempDir(t)
	bin := runtimeIdentityHelperSummaryFakeBin(t)
	runtimeIdentityHelperSummaryPython(t, bin, "")
	output := filepath.Join(base, "summary.json")
	cmd := exec.Command("/bin/bash", repoPath("scripts/remote_alpha_runtime_identity_helper_summary.sh"),
		"--output", output,
		"--runtime-support-path", filepath.Join(bin, "es-runtime-support"),
		"--spire-agent-socket-path", filepath.Join(base, "agent.sock"),
		"--spire-server-socket-path", filepath.Join(base, "server.sock"),
	)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = envWithPath(bin, "LC_ALL=C")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if exitErr, ok := err.(*exec.ExitError); ok {
		if exitErr.ExitCode() != 1 || !strings.Contains(stderr.String(), "did not pass all checks") {
			t.Fatalf("status %v\nstdout=%s\nstderr=%s", err, stdout.String(), stderr.String())
		}
	} else if err != nil {
		t.Fatalf("status %v\nstdout=%s\nstderr=%s", err, stdout.String(), stderr.String())
	}
	info, err := os.Lstat(output)
	if err != nil {
		t.Fatalf("no summary written: %v\nstdout=%s\nstderr=%s", err, stdout.String(), stderr.String())
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("summary mode = %04o, want 0644", info.Mode().Perm())
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "execution-substrate.remote-runtime-identity-helper-summary") {
		t.Fatalf("the summary is %q, want the generated summary", data)
	}
}

func TestRemoteAlphaRuntimeIdentityHelperSummaryGeneratorIsDocumented(t *testing.T) {
	remoteDoc := compactText(mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md"))

	for _, required := range []string{
		"`scripts/remote_alpha_runtime_identity_helper_summary.sh`",
		"`/var/tmp/execution-substrate-remote-alpha/runtime-identity-helper-summary.json`",
		"`execution-substrate.remote-runtime-identity-helper-summary.v1alpha1`",
		"not CP run-control authority",
		"not ES submit authority",
		"not runtime-profile readiness",
		"not a replacement for the Milestone 3 proof",
		"skip the SPIRE JWT fetch smoke",
	} {
		if !strings.Contains(remoteDoc, required) {
			t.Fatalf("runtime identity helper generator docs missing %q", required)
		}
	}
}
