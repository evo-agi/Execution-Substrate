package app_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type LockAndReleaseRulesResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

type LockAndReleaseRulesTextCase struct {
	name  string
	input string
	want  string
}

type LockAndReleaseRulesNomadSetup struct {
	Script     string
	Tool       string
	Bin        string
	ACLDir     string
	ToolLog    string
	PythonLog  string
	IDLog      string
	InstallLog string
}

func LockAndReleaseRulesRun(t *testing.T, command string, args []string, dir string, env []string, stdin string) LockAndReleaseRulesResult {
	t.Helper()
	process := exec.Command(command, args...)
	process.Dir = dir
	process.Env = env
	process.Stdin = strings.NewReader(stdin)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	process.Stdout = &stdout
	process.Stderr = &stderr
	err := process.Run()
	result := LockAndReleaseRulesResult{Stdout: stdout.String(), Stderr: stderr.String()}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			result.ExitCode = exitErr.ExitCode()
		} else {
			t.Fatalf("run %s %v: %v", command, args, err)
		}
	}
	return result
}

func LockAndReleaseRulesPythonPath(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func LockAndReleaseRulesWriteFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
}

func LockAndReleaseRulesMkdir(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(path, mode); err != nil {
		t.Fatal(err)
	}
}

func LockAndReleaseRulesReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func LockAndReleaseRulesReadLogText(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func LockAndReleaseRulesReadCalls(t *testing.T, path string) [][]string {
	t.Helper()
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	text := strings.TrimSuffix(string(data), "\n")
	if text == "" {
		return nil
	}
	var calls [][]string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSuffix(line, "\x1f")
		if line == "" {
			calls = append(calls, []string{})
			continue
		}
		calls = append(calls, strings.Split(line, "\x1f"))
	}
	return calls
}

func LockAndReleaseRulesRequireCalls(t *testing.T, got, want [][]string, what string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: got %d call(s) %q, want %d %q", what, len(got), got, len(want), want)
	}
	for index := range want {
		if !slices.Equal(got[index], want[index]) {
			t.Fatalf("%s call %d: got %q, want %q", what, index, got[index], want[index])
		}
	}
}

func LockAndReleaseRulesNewNomadSetup(t *testing.T) *LockAndReleaseRulesNomadSetup {
	t.Helper()
	repo := executionPlatformRepoRoot(t)
	workspace := t.TempDir()
	scriptDir := filepath.Join(workspace, "scripts")
	internal := filepath.Join(scriptDir, "internal")
	LockAndReleaseRulesMkdir(t, internal, 0o755)
	original, err := os.ReadFile(filepath.Join(repo, "scripts", "nomad_acl_setup.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if count := strings.Count(string(original), "EUID != 0"); count != 1 {
		t.Fatalf("nomad_acl_setup.sh holds EUID != 0 %d time(s), want exactly once", count)
	}
	scriptBody := strings.Replace(string(original), "EUID != 0", "EUID != EUID", 1)
	setup := &LockAndReleaseRulesNomadSetup{
		Script:     filepath.Join(scriptDir, "nomad_acl_setup.sh"),
		Tool:       filepath.Join(internal, "nomad_acl.py"),
		Bin:        filepath.Join(workspace, "bin"),
		ACLDir:     filepath.Join(workspace, "acl"),
		ToolLog:    filepath.Join(workspace, "tool.log"),
		PythonLog:  filepath.Join(workspace, "python.log"),
		IDLog:      filepath.Join(workspace, "id.log"),
		InstallLog: filepath.Join(workspace, "install.log"),
	}
	LockAndReleaseRulesWriteFile(t, setup.Script, []byte(scriptBody), 0o755)
	const toolBody = `import os
import sys

with open(os.environ["FAKE_TOOL_LOG"], "a", encoding="utf-8") as handle:
    handle.write("\x1f".join(sys.argv[1:]) + "\n")
python_call = []
if sys.flags.isolated:
    python_call.append("-I")
python_call.append(os.path.abspath(sys.argv[0]))
python_call.extend(sys.argv[1:])
with open(os.environ["FAKE_PYTHON_LOG"], "a", encoding="utf-8") as handle:
    handle.write("\x1f".join(python_call) + "\n")
if sys.argv[1] == os.environ.get("FAKE_TOOL_FAIL", ""):
    sys.stderr.write("stand-in failed: " + sys.argv[1] + "\n")
    raise SystemExit(int(os.environ.get("FAKE_TOOL_FAIL_CODE", "7")))
`
	LockAndReleaseRulesWriteFile(t, setup.Tool, []byte(toolBody), 0o644)
	LockAndReleaseRulesMkdir(t, setup.Bin, 0o755)
	realPython, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	const installBody = `#!/bin/sh
printf '%s\037' "$@" >> "$FAKE_INSTALL_LOG"
printf '\n' >> "$FAKE_INSTALL_LOG"
if [ "${FAKE_INSTALL_FAIL:-}" = "1" ]; then
  printf 'stand-in install failed\n' >&2
  exit 9
fi
`
	const idBody = `#!/bin/sh
printf '%s\037' "$@" >> "$FAKE_ID_LOG"
printf '\n' >> "$FAKE_ID_LOG"
if [ "$1" = "-u" ]; then
  case "$2" in
    root)
      printf '0\n'
      ;;
    alice)
      printf '1001\n'
      ;;
    bob)
      printf '1002\n'
      ;;
    carol)
      printf '1003\n'
      ;;
    nogid)
      printf '1099\n'
      ;;
    *)
      printf 'id: no such user %s\n' "$2" >&2
      exit 1
      ;;
  esac
  exit 0
fi
if [ "$1" = "-g" ]; then
  case "$2" in
    root)
      printf '0\n'
      ;;
    alice)
      printf '2001\n'
      ;;
    bob)
      printf '2002\n'
      ;;
    carol)
      printf '2003\n'
      ;;
    *)
      printf 'id: no such group for %s\n' "$2" >&2
      exit 1
      ;;
  esac
  exit 0
fi
exit 64
`
	LockAndReleaseRulesWriteFile(t, filepath.Join(setup.Bin, "install"), []byte(installBody), 0o755)
	LockAndReleaseRulesWriteFile(t, filepath.Join(setup.Bin, "id"), []byte(idBody), 0o755)
	if err := os.Symlink(realPython, filepath.Join(setup.Bin, "python3")); err != nil {
		t.Fatal(err)
	}
	return setup
}

func LockAndReleaseRulesNomadSetupEnv(t *testing.T, setup *LockAndReleaseRulesNomadSetup, overrides ...string) []string {
	t.Helper()
	idFunction := `() {
printf '%s\037' "$@" >> "$FAKE_ID_LOG"
printf '\n' >> "$FAKE_ID_LOG"
if [ "$1" = "-u" ]; then
  case "$2" in
    root)
      printf '0\n'
      ;;
    alice)
      printf '1001\n'
      ;;
    bob)
      printf '1002\n'
      ;;
    carol)
      printf '1003\n'
      ;;
    nogid)
      printf '1099\n'
      ;;
    *)
      printf 'id: no such user %s\n' "$2" >&2
      return 1
      ;;
  esac
  return 0
fi
if [ "$1" = "-g" ]; then
  case "$2" in
    root)
      printf '0\n'
      ;;
    alice)
      printf '2001\n'
      ;;
    bob)
      printf '2002\n'
      ;;
    carol)
      printf '2003\n'
      ;;
    *)
      printf 'id: no such group for %s\n' "$2" >&2
      return 1
      ;;
  esac
  return 0
fi
return 64
}`
	installFunction := `() {
printf '%s\037' "$@" >> "$FAKE_INSTALL_LOG"
printf '\n' >> "$FAKE_INSTALL_LOG"
if [ "${FAKE_INSTALL_FAIL:-}" = "1" ]; then
  printf 'stand-in install failed\n' >&2
  return 9
fi
}`
	base := []string{
		"PATH=" + setup.Bin + string(os.PathListSeparator) + auditSafeScriptPath(t),
		"NOMAD_ACL_DIR=" + setup.ACLDir,
		"ES_USER=alice",
		"OBSERVER_USER=bob",
		"NOMAD_USER=carol",
		"FAKE_TOOL_LOG=" + setup.ToolLog,
		"FAKE_PYTHON_LOG=" + setup.PythonLog,
		"FAKE_ID_LOG=" + setup.IDLog,
		"FAKE_INSTALL_LOG=" + setup.InstallLog,
		"BASH_FUNC_id%%=" + idFunction,
		"BASH_FUNC_install%%=" + installFunction,
	}
	return auditControlledScriptEnv(t, append(base, overrides...)...)
}
func LockAndReleaseRulesNomadRun(t *testing.T, setup *LockAndReleaseRulesNomadSetup, overrides []string, args ...string) LockAndReleaseRulesResult {
	t.Helper()
	env := LockAndReleaseRulesNomadSetupEnv(t, setup, overrides...)
	return LockAndReleaseRulesRun(t, "/bin/bash", append([]string{setup.Script}, args...), "", env, "")
}

func LockAndReleaseRulesNomadCheckArgs(aclDir, addr, ca, nomadUID, esOwner, observerOwner string) []string {
	return []string{
		"check",
		"--addr", addr,
		"--ca-file", ca,
		"--nomad-uid", nomadUID,
		"--es-token-file", filepath.Join(aclDir, "es-token"),
		"--es-token-owner", esOwner,
		"--observer-token-file", filepath.Join(aclDir, "observer-token"),
		"--observer-token-owner", observerOwner,
		"--management-token-file", filepath.Join(aclDir, "management-token"),
	}
}

func LockAndReleaseRulesNomadProvisionArgs(aclDir, addr, ca, nomadUID, esOwner, observerOwner string, rotate bool) []string {
	args := []string{
		"provision",
		"--addr", addr,
		"--ca-file", ca,
		"--nomad-uid", nomadUID,
		"--management-token-file", filepath.Join(aclDir, "management-token"),
		"--es-token-file", filepath.Join(aclDir, "es-token"),
		"--es-token-owner", esOwner,
		"--observer-token-file", filepath.Join(aclDir, "observer-token"),
		"--observer-token-owner", observerOwner,
	}
	if rotate {
		args = append(args, "--rotate")
	}
	return args
}

func LockAndReleaseRulesNomadPlacementArgs(aclDir, addr, ca, nomadUID, esOwner, observerOwner, esConfig, freshAfter, waitSeconds string) []string {
	return []string{
		"placement",
		"--addr", addr,
		"--ca-file", ca,
		"--nomad-uid", nomadUID,
		"--es-token-file", filepath.Join(aclDir, "es-token"),
		"--es-token-owner", esOwner,
		"--observer-token-file", filepath.Join(aclDir, "observer-token"),
		"--observer-token-owner", observerOwner,
		"--es-config", esConfig,
		"--fresh-after", freshAfter,
		"--wait-seconds", waitSeconds,
	}
}

func LockAndReleaseRulesNomadPythonCalls(setup *LockAndReleaseRulesNomadSetup, calls [][]string) [][]string {
	result := make([][]string, len(calls))
	for index, call := range calls {
		result[index] = append([]string{"-I", setup.Tool}, call...)
	}
	return result
}

func LockAndReleaseRulesNomadInstallCalls(aclDir string) [][]string {
	return [][]string{{"-d", "-o", "root", "-g", "root", "-m", "0755", aclDir}}
}

// Without root the setup wrapper refuses before it resolves users, creates a directory or calls the tool.
func TestLockAndReleaseRulesNomadSetupRefusesToRunWithoutRoot(t *testing.T) {
	t.Run("without root", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("cannot observe the non-root refusal while running as root")
		}
		repo := executionPlatformRepoRoot(t)
		script := filepath.Join(repo, "scripts", "nomad_acl_setup.sh")
		workspace := t.TempDir()
		bin := filepath.Join(workspace, "bin")
		LockAndReleaseRulesMkdir(t, bin, 0o755)
		callLog := filepath.Join(workspace, "calls.log")
		aclDir := filepath.Join(workspace, "acl")
		successStub := `#!/bin/sh
printf '\037' >> "$ROOT_TEST_LOG"
exit 0
`
		idStub := `#!/bin/sh
printf '\037' >> "$ROOT_TEST_LOG"
printf '0\n'
exit 0
`
		LockAndReleaseRulesWriteFile(t, filepath.Join(bin, "install"), []byte(successStub), 0o755)
		LockAndReleaseRulesWriteFile(t, filepath.Join(bin, "python3"), []byte(successStub), 0o755)
		LockAndReleaseRulesWriteFile(t, filepath.Join(bin, "id"), []byte(idStub), 0o755)
		env := auditControlledScriptEnv(t,
			"PATH="+bin+string(os.PathListSeparator)+auditSafeScriptPath(t),
			"NOMAD_ACL_DIR="+aclDir,
			"ROOT_TEST_LOG="+callLog,
		)
		result := LockAndReleaseRulesRun(t, "/bin/bash", []string{script}, "", env, "")
		t.Logf("run without root: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
		if result.ExitCode != 1 {
			t.Fatalf("run without root exited %d, want 1", result.ExitCode)
		}
		if result.Stdout != "" {
			t.Fatalf("run without root wrote to stdout: %q", result.Stdout)
		}
		if !strings.Contains(result.Stderr, "run as root") {
			t.Fatalf("run without root did not say it needs root: %q", result.Stderr)
		}
		if got := LockAndReleaseRulesReadLogText(t, callLog); got != "" {
			t.Fatalf("run without root called a stand-in: %q", got)
		}
	})
}

// Help prints the operator documentation once on stdout; an unknown action prints the same text on stderr and exits 2.
func TestLockAndReleaseRulesNomadSetupPrintsUsageAndRefusesUnknownActions(t *testing.T) {
	t.Run("help and unknown action", func(t *testing.T) {
		setup := LockAndReleaseRulesNewNomadSetup(t)
		overrides := []string{"NOMAD_ACL_DIR=relative/acl", "ES_USER=ghost"}
		var expected string
		for _, arg := range []string{"-h", "--help", "help"} {
			result := LockAndReleaseRulesNomadRun(t, setup, overrides, arg)
			t.Logf("help %s: exit=%d stdout=%q stderr=%q", arg, result.ExitCode, result.Stdout, result.Stderr)
			if result.ExitCode != 0 || result.Stderr != "" {
				t.Fatalf("help %s: exit=%d stderr=%q, want exit 0 and no stderr", arg, result.ExitCode, result.Stderr)
			}
			lines := strings.Split(strings.TrimSuffix(result.Stdout, "\n"), "\n")
			if !strings.HasSuffix(result.Stdout, "\n") || len(lines) != 41 {
				t.Fatalf("help %s printed %d line(s): %q", arg, len(lines), result.Stdout)
			}
			if lines[0] != "Lock a host's Nomad so that only ES can submit jobs." {
				t.Fatalf("help %s starts with %q", arg, lines[0])
			}
			wantLast := "ES reads its token only at startup: restart ES after `rotate`."
			if lines[len(lines)-1] != wantLast {
				t.Fatalf("help %s ends with %q, want %q", arg, lines[len(lines)-1], wantLast)
			}
			if strings.Contains(result.Stdout, "set -euo pipefail") {
				t.Fatalf("help %s printed script code: %q", arg, result.Stdout)
			}
			if expected == "" {
				expected = result.Stdout
			} else if result.Stdout != expected {
				t.Fatalf("help %s output differs from -h output", arg)
			}
		}
		unknown := LockAndReleaseRulesNomadRun(t, setup, overrides, "unknown-action")
		t.Logf("unknown action: exit=%d stdout=%q stderr=%q", unknown.ExitCode, unknown.Stdout, unknown.Stderr)
		if unknown.ExitCode != 2 || unknown.Stdout != "" || unknown.Stderr != expected {
			t.Fatalf("unknown action: exit=%d stdout=%q stderr=%q, want exit 2 and the usage on stderr", unknown.ExitCode, unknown.Stdout, unknown.Stderr)
		}
		for name, path := range map[string]string{
			"python3": setup.PythonLog,
			"tool":    setup.ToolLog,
			"id":      setup.IDLog,
			"install": setup.InstallLog,
		} {
			LockAndReleaseRulesRequireCalls(t, LockAndReleaseRulesReadCalls(t, path), nil, name+" calls")
		}
	})
}

// A relative, root or whitespace NOMAD_ACL_DIR is refused before owner lookup or any stand-in call.
func TestLockAndReleaseRulesNomadSetupRefusesInvalidDirectoryBeforeAnyCall(t *testing.T) {
	cases := []struct {
		name  string
		value string
	}{
		{"relative path", "relative/acl"},
		{"root directory", "/"},
		{"space in path", "/tmp/acl with space"},
		{"tab in path", "/tmp/acl\twithtab"},
		{"newline in path", "/tmp/acl\nwithnewline"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			setup := LockAndReleaseRulesNewNomadSetup(t)
			result := LockAndReleaseRulesNomadRun(t, setup, []string{"NOMAD_ACL_DIR=" + test.value, "ES_USER=ghost"}, "provision")
			t.Logf("invalid directory: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
			if result.ExitCode != 1 || result.Stdout != "" {
				t.Fatalf("invalid directory: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
			}
			if !strings.Contains(result.Stderr, "NOMAD_ACL_DIR must be an absolute path") {
				t.Fatalf("invalid directory was refused for another reason: %q", result.Stderr)
			}
			if strings.Contains(result.Stderr, "does not exist") {
				t.Fatalf("owner lookup ran before directory validation: %q", result.Stderr)
			}
			for name, path := range map[string]string{
				"python3": setup.PythonLog,
				"tool":    setup.ToolLog,
				"id":      setup.IDLog,
				"install": setup.InstallLog,
			} {
				LockAndReleaseRulesRequireCalls(t, LockAndReleaseRulesReadCalls(t, path), nil, name+" calls")
			}
		})
	}
}

// A missing user, or a user whose group id cannot be resolved, is refused before any directory or tool call.
func TestLockAndReleaseRulesNomadSetupRefusesMissingUsersBeforeAnyCall(t *testing.T) {
	for _, test := range []struct {
		variable string
		user     string
	}{
		{"ES_USER", "ghost"},
		{"OBSERVER_USER", "nogid"},
		{"NOMAD_USER", "ghost"},
	} {
		t.Run(test.variable+" "+test.user, func(t *testing.T) {
			variable := test.variable
			user := test.user
			setup := LockAndReleaseRulesNewNomadSetup(t)
			result := LockAndReleaseRulesNomadRun(t, setup, []string{variable + "=" + user}, "check")
			t.Logf("missing user: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
			if result.ExitCode != 1 || result.Stdout != "" {
				t.Fatalf("missing user: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
			}
			if !strings.Contains(result.Stderr, "user "+user+" does not exist") {
				t.Fatalf("missing user was refused for another reason: %q", result.Stderr)
			}
			for name, path := range map[string]string{
				"python3": setup.PythonLog,
				"tool":    setup.ToolLog,
				"install": setup.InstallLog,
			} {
				LockAndReleaseRulesRequireCalls(t, LockAndReleaseRulesReadCalls(t, path), nil, name+" calls")
			}
		})
	}
}

// Check, rotate and placement pass the whole argument list in order, resolve owners and do not call install for check or placement.
func TestLockAndReleaseRulesNomadSetupActionsPassExactToolArguments(t *testing.T) {
	const (
		addr          = "https://nomad-rules.test:4647"
		ca            = "/srv/rules/nomad-ca.pem"
		esConfig      = "/srv/rules/es.json"
		freshAfter    = "1764022641"
		waitSeconds   = "121"
		esOwner       = "1001:2001"
		observerOwner = "1002:2002"
		nomadUID      = "1003"
	)
	common := []string{
		"NOMAD_ADDR=" + addr,
		"NOMAD_CACERT=" + ca,
		"ES_USER=alice",
		"OBSERVER_USER=bob",
		"NOMAD_USER=carol",
		"SUDO_USER=carol",
		"ES_CONFIG=" + esConfig,
		"NOMAD_STARTED_AT=" + freshAfter,
		"NOMAD_PLACEMENT_WAIT_SECONDS=" + waitSeconds,
	}
	for _, action := range []string{"check", "rotate", "placement"} {
		t.Run(action, func(t *testing.T) {
			setup := LockAndReleaseRulesNewNomadSetup(t)
			aclDir := setup.ACLDir
			result := LockAndReleaseRulesNomadRun(t, setup, common, action)
			if result.ExitCode != 0 || result.Stderr != "" {
				t.Fatalf("%s: exit=%d stderr=%q stdout=%q", action, result.ExitCode, result.Stderr, result.Stdout)
			}
			var toolCalls [][]string
			var installCalls [][]string
			wantNextSteps := false
			switch action {
			case "check":
				toolCalls = [][]string{LockAndReleaseRulesNomadCheckArgs(aclDir, addr, ca, nomadUID, esOwner, observerOwner)}
			case "rotate":
				toolCalls = [][]string{
					LockAndReleaseRulesNomadProvisionArgs(aclDir, addr, ca, nomadUID, esOwner, observerOwner, true),
					LockAndReleaseRulesNomadCheckArgs(aclDir, addr, ca, nomadUID, esOwner, observerOwner),
				}
				installCalls = LockAndReleaseRulesNomadInstallCalls(aclDir)
				wantNextSteps = true
			case "placement":
				toolCalls = [][]string{LockAndReleaseRulesNomadPlacementArgs(
					aclDir, addr, ca, nomadUID, esOwner, observerOwner, esConfig, freshAfter, waitSeconds,
				)}
			}
			LockAndReleaseRulesRequireCalls(t, LockAndReleaseRulesReadCalls(t, setup.ToolLog), toolCalls, "tool calls")
			LockAndReleaseRulesRequireCalls(t, LockAndReleaseRulesReadCalls(t, setup.PythonLog),
				LockAndReleaseRulesNomadPythonCalls(setup, toolCalls), "python3 calls")
			LockAndReleaseRulesRequireCalls(t, LockAndReleaseRulesReadCalls(t, setup.InstallLog), installCalls, "install calls")
			if wantNextSteps {
				if result.Stdout == "" || !strings.Contains(result.Stdout, "next:") {
					t.Fatalf("%s did not print next steps: %q", action, result.Stdout)
				}
				for _, want := range []string{
					"nomad.token_file to " + filepath.Join(aclDir, "es-token"),
					"NOMAD_TOKEN_FILE=" + filepath.Join(aclDir, "observer-token"),
					ca,
					"placement",
				} {
					if !strings.Contains(result.Stdout, want) {
						t.Fatalf("%s next steps lack %q: %q", action, want, result.Stdout)
					}
				}
			} else if result.Stdout != "" {
				t.Fatalf("%s wrote to stdout: %q", action, result.Stdout)
			}
		})
	}

}

// Defaults for the action, address, CA file, ACL directory, owners, ES config, start time and placement wait are passed to the tool.
func TestLockAndReleaseRulesNomadSetupUsesDocumentedDefaults(t *testing.T) {
	defaultOverrides := []string{
		"NOMAD_ADDR=",
		"NOMAD_CACERT=",
		"ES_USER=",
		"OBSERVER_USER=",
		"SUDO_USER=",
		"NOMAD_USER=",
		"ES_CONFIG=",
		"NOMAD_STARTED_AT=",
		"NOMAD_PLACEMENT_WAIT_SECONDS=",
	}
	t.Run("provision defaults, observer from SUDO_USER and existing directory", func(t *testing.T) {
		setup := LockAndReleaseRulesNewNomadSetup(t)
		LockAndReleaseRulesMkdir(t, setup.ACLDir, 0o755)
		overrides := append(append([]string{}, defaultOverrides...), "SUDO_USER=carol")
		result := LockAndReleaseRulesNomadRun(t, setup, overrides)
		if result.ExitCode != 0 || result.Stderr != "" {
			t.Fatalf("provision defaults: exit=%d stderr=%q stdout=%q", result.ExitCode, result.Stderr, result.Stdout)
		}
		aclDir := setup.ACLDir
		toolCalls := [][]string{
			LockAndReleaseRulesNomadProvisionArgs(aclDir, "https://127.0.0.1:4646", "/etc/nomad.d/tls/ca.pem", "0", "0:0", "1003:2003", false),
			LockAndReleaseRulesNomadCheckArgs(aclDir, "https://127.0.0.1:4646", "/etc/nomad.d/tls/ca.pem", "0", "0:0", "1003:2003"),
		}
		LockAndReleaseRulesRequireCalls(t, LockAndReleaseRulesReadCalls(t, setup.ToolLog), toolCalls, "tool calls")
		LockAndReleaseRulesRequireCalls(t, LockAndReleaseRulesReadCalls(t, setup.InstallLog), nil, "install calls")
		for _, want := range []string{
			"next:",
			"nomad.token_file to " + filepath.Join(aclDir, "es-token"),
			"NOMAD_TOKEN_FILE=" + filepath.Join(aclDir, "observer-token"),
			"/etc/nomad.d/tls/ca.pem",
			"placement",
		} {
			if !strings.Contains(result.Stdout, want) {
				t.Fatalf("provision next steps lack %q: %q", want, result.Stdout)
			}
		}
	})
	t.Run("placement defaults and default acl directory", func(t *testing.T) {
		setup := LockAndReleaseRulesNewNomadSetup(t)
		overrides := append([]string{"NOMAD_ACL_DIR="}, defaultOverrides...)
		result := LockAndReleaseRulesNomadRun(t, setup, overrides, "placement")
		if result.ExitCode != 0 || result.Stderr != "" {
			t.Fatalf("placement defaults: exit=%d stderr=%q stdout=%q", result.ExitCode, result.Stderr, result.Stdout)
		}
		aclDir := "/etc/execution-substrate/nomad-acl"
		toolCalls := [][]string{
			LockAndReleaseRulesNomadPlacementArgs(aclDir, "https://127.0.0.1:4646", "/etc/nomad.d/tls/ca.pem", "0", "0:0", "0:0",
				"/etc/execution-substrate/es.json", "0", "60"),
		}
		LockAndReleaseRulesRequireCalls(t, LockAndReleaseRulesReadCalls(t, setup.ToolLog), toolCalls, "tool calls")
		LockAndReleaseRulesRequireCalls(t, LockAndReleaseRulesReadCalls(t, setup.InstallLog), nil, "install calls")
	})

}

// A failed directory creation, provisioning or check stops the remaining steps and does not print the next steps.
func TestLockAndReleaseRulesNomadSetupStopsAfterFailedStep(t *testing.T) {
	t.Run("provision failure stops before check", func(t *testing.T) {
		setup := LockAndReleaseRulesNewNomadSetup(t)
		result := LockAndReleaseRulesNomadRun(t, setup, []string{"FAKE_TOOL_FAIL=provision"}, "provision")
		t.Logf("provision failure: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
		if result.ExitCode != 7 || result.Stdout != "" {
			t.Fatalf("provision failure: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
		}
		if !strings.Contains(result.Stderr, "stand-in failed: provision") {
			t.Fatalf("provision failure reported another error: %q", result.Stderr)
		}
		aclDir := setup.ACLDir
		toolCalls := [][]string{
			LockAndReleaseRulesNomadProvisionArgs(aclDir, "https://127.0.0.1:4646", "/etc/nomad.d/tls/ca.pem", "1003", "1001:2001", "1002:2002", false),
		}
		LockAndReleaseRulesRequireCalls(t, LockAndReleaseRulesReadCalls(t, setup.ToolLog), toolCalls, "tool calls")
		LockAndReleaseRulesRequireCalls(t, LockAndReleaseRulesReadCalls(t, setup.InstallLog),
			LockAndReleaseRulesNomadInstallCalls(aclDir), "install calls")
	})
	t.Run("check failure after provision stops next steps", func(t *testing.T) {
		setup := LockAndReleaseRulesNewNomadSetup(t)
		result := LockAndReleaseRulesNomadRun(t, setup, []string{"FAKE_TOOL_FAIL=check"}, "provision")
		t.Logf("check failure: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
		if result.ExitCode != 7 || result.Stdout != "" {
			t.Fatalf("check failure: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
		}
		if !strings.Contains(result.Stderr, "stand-in failed: check") {
			t.Fatalf("check failure reported another error: %q", result.Stderr)
		}
		aclDir := setup.ACLDir
		toolCalls := [][]string{
			LockAndReleaseRulesNomadProvisionArgs(aclDir, "https://127.0.0.1:4646", "/etc/nomad.d/tls/ca.pem", "1003", "1001:2001", "1002:2002", false),
			LockAndReleaseRulesNomadCheckArgs(aclDir, "https://127.0.0.1:4646", "/etc/nomad.d/tls/ca.pem", "1003", "1001:2001", "1002:2002"),
		}
		LockAndReleaseRulesRequireCalls(t, LockAndReleaseRulesReadCalls(t, setup.ToolLog), toolCalls, "tool calls")
	})
	t.Run("check action failure", func(t *testing.T) {
		setup := LockAndReleaseRulesNewNomadSetup(t)
		result := LockAndReleaseRulesNomadRun(t, setup, []string{"FAKE_TOOL_FAIL=check"}, "check")
		t.Logf("check action failure: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
		if result.ExitCode != 7 || result.Stdout != "" {
			t.Fatalf("check action failure: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
		}
		aclDir := setup.ACLDir
		toolCalls := [][]string{
			LockAndReleaseRulesNomadCheckArgs(aclDir, "https://127.0.0.1:4646", "/etc/nomad.d/tls/ca.pem", "1003", "1001:2001", "1002:2002"),
		}
		LockAndReleaseRulesRequireCalls(t, LockAndReleaseRulesReadCalls(t, setup.ToolLog), toolCalls, "tool calls")
	})
	t.Run("install failure stops before the tool", func(t *testing.T) {
		setup := LockAndReleaseRulesNewNomadSetup(t)
		result := LockAndReleaseRulesNomadRun(t, setup, []string{"FAKE_INSTALL_FAIL=1"}, "provision")
		t.Logf("install failure: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
		if result.ExitCode != 9 || result.Stdout != "" {
			t.Fatalf("install failure: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
		}
		if !strings.Contains(result.Stderr, "stand-in install failed") {
			t.Fatalf("install failure reported another error: %q", result.Stderr)
		}
		LockAndReleaseRulesRequireCalls(t, LockAndReleaseRulesReadCalls(t, setup.ToolLog), nil, "tool calls")
		LockAndReleaseRulesRequireCalls(t, LockAndReleaseRulesReadCalls(t, setup.PythonLog), nil, "python3 calls")
		LockAndReleaseRulesRequireCalls(t, LockAndReleaseRulesReadCalls(t, setup.InstallLog),
			LockAndReleaseRulesNomadInstallCalls(setup.ACLDir), "install calls")
	})
}

func LockAndReleaseRulesCopySpireHelper(t *testing.T, dir string) string {
	t.Helper()
	internal := filepath.Join(dir, "scripts", "internal")
	LockAndReleaseRulesMkdir(t, internal, 0o755)
	data := LockAndReleaseRulesReadFile(t, spireTestHelper(t))
	target := filepath.Join(internal, "spire_release.sh")
	LockAndReleaseRulesWriteFile(t, target, data, 0o755)
	return target
}

func LockAndReleaseRulesSpirePythonWrapper(t *testing.T) string {
	t.Helper()
	realPython := LockAndReleaseRulesPythonPath(t)
	dir := t.TempDir()
	body := `#!/bin/sh
second="-"
if [ "$2" = "-c" ]; then
  second="-c"
fi
last=""
for arg in "$@"; do
  last=$arg
done
printf '%s\037%s\037%s\n' "$1" "$second" "$last" >> "$FAKE_PYTHON_LOG"
exec "` + realPython + `" "$@"
`
	LockAndReleaseRulesWriteFile(t, filepath.Join(dir, "python3"), []byte(body), 0o755)
	return dir
}

// The pin file is found beside the helper, through a physical path, through a path containing spaces and without CDPATH redirecting it.
func TestLockAndReleaseRulesSpirePinFileIsReadBesideItsScript(t *testing.T) {
	const sum = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	t.Run("copied script and pin file in a folder with a space", func(t *testing.T) {
		helper := LockAndReleaseRulesCopySpireHelper(t, filepath.Join(t.TempDir(), "folder with space"))
		pins := filepath.Join(filepath.Dir(helper), "spire_release.sha256")
		spireTestWritePins(t, pins, sum+"  a.tar.gz\n")
		output, err := auditScriptSource(t, helper, "spire_release_pinned_sha256 a.tar.gz")
		if err != nil || string(output) != sum+"\n" {
			t.Fatalf("copied helper lookup: err=%v output=%q, want %s", err, output, sum)
		}
	})
	t.Run("symlinked script folder stays usable after the link is removed", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "real")
		helper := LockAndReleaseRulesCopySpireHelper(t, realDir)
		spireTestWritePins(t, filepath.Join(filepath.Dir(helper), "spire_release.sha256"), sum+"  a.tar.gz\n")
		linkDir := filepath.Join(root, "link")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatal(err)
		}
		linkedHelper := filepath.Join(linkDir, "scripts", "internal", "spire_release.sh")
		body := `rm -f "$LINK"
spire_release_pinned_sha256 a.tar.gz`
		output, err := auditScriptSource(t, linkedHelper, body, "LINK="+linkDir)
		if err != nil || string(output) != sum+"\n" {
			t.Fatalf("lookup through symlinked helper: err=%v output=%q, want %s", err, output, sum)
		}
	})
	t.Run("CDPATH does not redirect the pin file lookup", func(t *testing.T) {
		root := t.TempDir()
		work := filepath.Join(root, "work")
		scriptDir := filepath.Join(work, "scripts")
		helper := LockAndReleaseRulesCopySpireHelper(t, work)
		spireTestWritePins(t, filepath.Join(filepath.Dir(helper), "spire_release.sha256"), sum+"  a.tar.gz\n")
		decoy := filepath.Join(root, "decoy")
		LockAndReleaseRulesMkdir(t, filepath.Join(decoy, "internal"), 0o755)
		spireTestWritePins(t, filepath.Join(decoy, "internal", "spire_release.sha256"), strings.Repeat("f", 64)+"  a.tar.gz\n")
		body := "source internal/spire_release.sh\nspire_release_pinned_sha256 a.tar.gz"
		result := LockAndReleaseRulesRun(t, "/bin/bash", []string{"-c", body}, scriptDir,
			auditControlledScriptEnv(t, "CDPATH="+decoy), "")
		if result.ExitCode != 0 || result.Stderr != "" || result.Stdout != sum+"\n" {
			t.Fatalf("CDPATH lookup: exit=%d stdout=%q stderr=%q, want %s", result.ExitCode, result.Stdout, result.Stderr, sum)
		}
	})
}

// Pin list lines with leading space or tab, bad hash length or digits, extra spaces,
// a directory or an empty name are malformed; a backslash in a name is literal.
func TestLockAndReleaseRulesSpirePinListRefusesOtherLineForms(t *testing.T) {
	const sum = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cases := []struct {
		name  string
		pins  string
		asset string
	}{
		{"leading space", " " + sum + "  a.tar.gz\n", "a.tar.gz"},
		{"leading tab", "\t" + sum + "  a.tar.gz\n", "a.tar.gz"},
		{"non hexadecimal hash letter", strings.Repeat("0", 63) + "g  a.tar.gz\n", "a.tar.gz"},
		{"hash longer than 64 digits", sum + "0  a.tar.gz\n", "a.tar.gz"},
		{"three spaces before the name", sum + "   a.tar.gz\n", "a.tar.gz"},
		{"tab before the name", sum + "\ta.tar.gz\n", "a.tar.gz"},
		{"directory in a pinned name", sum + "  dir/a.tar.gz\n", "a.tar.gz"},
		{"empty pinned name", sum + "  \n", "a.tar.gz"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			pins := spireTestWritePins(t, filepath.Join(dir, "pins"), test.pins)
			body := `SPIRE_RELEASE_PIN_FILE="$TEST_PINS"
spire_release_pinned_sha256 "$ASSET"`
			output, err := auditScriptSource(t, spireTestHelper(t), body, "TEST_PINS="+pins, "ASSET="+test.asset)
			t.Logf("pins %q: err=%v output=%q", test.pins, err, output)
			if err == nil || !strings.Contains(string(output), "malformed line in ") || strings.Contains(string(output), sum+"\n") {
				t.Fatalf("pin list line was not refused as malformed: err=%v output=%q", err, output)
			}
		})
	}
	t.Run("backslash in a pinned name is read literally", func(t *testing.T) {
		asset := `a\b.tar.gz`
		dir := t.TempDir()
		pins := spireTestWritePins(t, filepath.Join(dir, "pins"), sum+"  "+asset+"\n")
		body := `SPIRE_RELEASE_PIN_FILE="$TEST_PINS"
spire_release_pinned_sha256 "$ASSET"`
		output, err := auditScriptSource(t, spireTestHelper(t), body, "TEST_PINS="+pins, "ASSET="+asset)
		if err != nil || string(output) != sum+"\n" {
			t.Fatalf("backslash name lookup: err=%v output=%q, want %s", err, output, sum)
		}
	})
}

// An asset name containing whitespace, a slash or nothing is refused before the pin file is checked.
func TestLockAndReleaseRulesSpireLookupRefusesInvalidAssetNamesFirst(t *testing.T) {
	for _, asset := range []string{"a\tb.tar.gz", "a\nb.tar.gz", "", "a/b.tar.gz"} {
		t.Run(strings.ReplaceAll(asset, "\n", " newline"), func(t *testing.T) {
			missing := filepath.Join(t.TempDir(), "absent")
			body := `SPIRE_RELEASE_PIN_FILE="$TEST_PINS"
spire_release_pinned_sha256 "$ASSET"`
			output, err := auditScriptSource(t, spireTestHelper(t), body, "TEST_PINS="+missing, "ASSET="+asset)
			t.Logf("asset %q: err=%v output=%q", asset, err, output)
			if err == nil || !strings.Contains(string(output), "invalid SPIRE release file name: ") {
				t.Fatalf("invalid asset name was not refused first: err=%v output=%q", err, output)
			}
			if strings.Contains(string(output), "pin file is not readable") {
				t.Fatalf("pin file was checked before the asset name: %q", output)
			}
		})
	}
}

// A directory or an unreadable file as the pin list is refused as unreadable.
func TestLockAndReleaseRulesSpirePinFileMustBeRegularAndReadable(t *testing.T) {
	const sum = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	body := `SPIRE_RELEASE_PIN_FILE="$TEST_PINS"
spire_release_pinned_sha256 a.tar.gz`
	t.Run("directory pin file", func(t *testing.T) {
		dir := t.TempDir()
		output, err := auditScriptSource(t, spireTestHelper(t), body, "TEST_PINS="+dir)
		t.Logf("directory pin file: err=%v output=%q", err, output)
		if err == nil || !strings.Contains(string(output), "SPIRE release pin file is not readable: ") {
			t.Fatalf("directory pin file was not refused as unreadable: err=%v output=%q", err, output)
		}
	})
	t.Run("unreadable pin file", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root can read a mode-000 file")
		}
		pins := spireTestWritePins(t, filepath.Join(t.TempDir(), "pins"), sum+"  a.tar.gz\n")
		if err := os.Chmod(pins, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.Chmod(pins, 0o600); err != nil {
				t.Errorf("restore pin file mode: %v", err)
			}
		})
		output, err := auditScriptSource(t, spireTestHelper(t), body, "TEST_PINS="+pins)
		t.Logf("unreadable pin file: err=%v output=%q", err, output)
		if err == nil || !strings.Contains(string(output), "SPIRE release pin file is not readable: ") {
			t.Fatalf("unreadable pin file was not refused as unreadable: err=%v output=%q", err, output)
		}
	})
}

// An invalid asset name writes its refusal to stderr and leaves stdout empty.
func TestLockAndReleaseRulesSpireRefusalsWriteNothingToStdout(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent")
	body := `source "$1"
SPIRE_RELEASE_PIN_FILE="$TEST_PINS"
spire_release_pinned_sha256 "$ASSET"`
	result := LockAndReleaseRulesRun(t, "/bin/bash",
		[]string{"-c", body, "bash", spireTestHelper(t)}, "",
		auditControlledScriptEnv(t, "TEST_PINS="+missing, "ASSET=../bad.tar.gz"), "")
	t.Logf("invalid asset: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
	if result.ExitCode != 1 || result.Stdout != "" || !strings.Contains(result.Stderr, "invalid SPIRE release file name: ") {
		t.Fatalf("invalid asset: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
	}
}

// Verify calls isolated python with the file and checks the pin before running python.
func TestLockAndReleaseRulesSpireVerifyUsesIsolatedPythonAndChecksPinFirst(t *testing.T) {
	wrapperDir := LockAndReleaseRulesSpirePythonWrapper(t)
	pathEnv := "PATH=" + wrapperDir + string(os.PathListSeparator) + auditSafeScriptPath(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "release.tar.gz")
	content := []byte{0x00, 0x01, 0x02, 0xff, 'a', 'b'}
	LockAndReleaseRulesWriteFile(t, file, content, 0o600)
	sum := sha256.Sum256(content)
	pins := spireTestWritePins(t, filepath.Join(dir, "pins"), hex.EncodeToString(sum[:])+"  a.tar.gz\n")
	body := `SPIRE_RELEASE_PIN_FILE="$TEST_PINS"
spire_release_verify "$TEST_FILE" a.tar.gz`
	t.Run("pinned file runs isolated python with the file", func(t *testing.T) {
		log := filepath.Join(t.TempDir(), "python.log")
		output, err := auditScriptSource(t, spireTestHelper(t), body,
			"TEST_PINS="+pins, "TEST_FILE="+file, pathEnv, "FAKE_PYTHON_LOG="+log)
		if err != nil || len(output) != 0 {
			t.Fatalf("pinned file: err=%v output=%q", err, output)
		}
		want := "-I\x1f-c\x1f" + file + "\n"
		if got := LockAndReleaseRulesReadLogText(t, log); got != want {
			t.Fatalf("python3 call = %q, want %q", got, want)
		}
	})
	for _, test := range []struct {
		name string
		pins string
		want string
	}{
		{"missing pin file", filepath.Join(dir, "absent"), "SPIRE release pin file is not readable: "},
		{"malformed pin file", spireTestWritePins(t, filepath.Join(dir, "malformed"), "bad line\n"), "malformed line in "},
	} {
		t.Run(test.name+" refuses before python", func(t *testing.T) {
			log := filepath.Join(t.TempDir(), "python.log")
			output, err := auditScriptSource(t, spireTestHelper(t), body,
				"TEST_PINS="+test.pins, "TEST_FILE="+file, pathEnv, "FAKE_PYTHON_LOG="+log)
			t.Logf("%s: err=%v output=%q", test.name, err, output)
			if err == nil || !strings.Contains(string(output), test.want) {
				t.Fatalf("%s was not refused by the pin check: err=%v output=%q", test.name, err, output)
			}
			if got := LockAndReleaseRulesReadLogText(t, log); got != "" {
				t.Fatalf("verify ran python after a pin failure: %q", got)
			}
		})
	}
}

// Verify hashes the whole file, not only its first block.
func TestLockAndReleaseRulesSpireVerifyHashesLargeFile(t *testing.T) {
	size := 2*1024*1024 + 17
	content := make([]byte, size)
	for index := range content {
		content[index] = byte((index*31 + index/251) % 256)
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "large-release.tar.gz")
	LockAndReleaseRulesWriteFile(t, file, content, 0o600)
	sum := sha256.Sum256(content)
	pins := spireTestWritePins(t, filepath.Join(dir, "pins"), hex.EncodeToString(sum[:])+"  a.tar.gz\n")
	body := `SPIRE_RELEASE_PIN_FILE="$TEST_PINS"
spire_release_verify "$TEST_FILE" a.tar.gz`
	output, err := auditScriptSource(t, spireTestHelper(t), body, "TEST_PINS="+pins, "TEST_FILE="+file)
	if err != nil || len(output) != 0 {
		t.Fatalf("large pinned file: err=%v output=%q", err, output)
	}
}

func LockAndReleaseRulesScript(t *testing.T, name string) string {
	t.Helper()
	return filepath.Join(executionPlatformRepoRoot(t), "scripts", name)
}

func LockAndReleaseRulesRunScript(t *testing.T, script string, args []string, dir string, stdin string, overrides ...string) LockAndReleaseRulesResult {
	t.Helper()
	python := LockAndReleaseRulesPythonPath(t)
	commandArgs := append([]string{"-I", script}, args...)
	return LockAndReleaseRulesRun(t, python, commandArgs, dir, auditControlledScriptEnv(t, overrides...), stdin)
}

func LockAndReleaseRulesPackageArchive(t *testing.T, source, output, arcname string, overrides ...string) LockAndReleaseRulesResult {
	t.Helper()
	script := LockAndReleaseRulesScript(t, "package_example_archive.py")
	return LockAndReleaseRulesRunScript(t, script, []string{source, output, arcname}, "", "", overrides...)
}

func LockAndReleaseRulesReadArchiveEntry(t *testing.T, path string) (tar.Header, []byte) {
	t.Helper()
	data := LockAndReleaseRulesReadFile(t, path)
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	archive := tar.NewReader(reader)
	header, err := archive.Next()
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(archive)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := archive.Next(); err != io.EOF {
		t.Fatalf("archive holds more than one entry: next err=%v", err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	return *header, body
}

// Package archive exits 2 with usage on stderr and creates nothing when the argument count is not three.
func TestLockAndReleaseRulesPackageExampleArchiveRefusesWrongArgumentCount(t *testing.T) {
	script := LockAndReleaseRulesScript(t, "package_example_archive.py")
	python := LockAndReleaseRulesPythonPath(t)
	cases := []struct {
		name string
		args []string
	}{
		{"no arguments", nil},
		{"source only", []string{"source"}},
		{"source and output", []string{"source", "out.tar.gz"}},
		{"extra argument", []string{"source", "out.tar.gz", "entrypoint", "extra"}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			workspace := t.TempDir()
			args := make([]string, 0, len(test.args)+2)
			args = append(args, "-I", script)
			for _, arg := range test.args {
				if arg == "source" {
					arg = filepath.Join(workspace, "source")
				}
				if arg == "out.tar.gz" {
					arg = filepath.Join(workspace, "out", "out.tar.gz")
				}
				args = append(args, arg)
			}
			result := LockAndReleaseRulesRun(t, python, args, "", auditControlledScriptEnv(t), "")
			t.Logf("arguments %v: exit=%d stdout=%q stderr=%q", test.args, result.ExitCode, result.Stdout, result.Stderr)
			if result.ExitCode != 2 || result.Stdout != "" {
				t.Fatalf("arguments %v: exit=%d stdout=%q stderr=%q", test.args, result.ExitCode, result.Stdout, result.Stderr)
			}
			if !strings.Contains(result.Stderr, "usage: package_example_archive.py") {
				t.Fatalf("usage was not printed on stderr: %q", result.Stderr)
			}
			if _, err := os.Lstat(filepath.Join(workspace, "out")); !os.IsNotExist(err) {
				t.Fatalf("wrong argument count created the output folder: %v", err)
			}
		})
	}
}

// A missing or directory source and absolute or parent archive names are refused with exit 1 before the output folder is made.
func TestLockAndReleaseRulesPackageExampleArchiveRefusesBadInputsWithoutCreatingOutput(t *testing.T) {
	root := t.TempDir()
	validSource := filepath.Join(root, "source")
	LockAndReleaseRulesWriteFile(t, validSource, []byte("payload\n"), 0o600)
	directorySource := filepath.Join(root, "directory")
	LockAndReleaseRulesMkdir(t, directorySource, 0o755)
	missingSource := filepath.Join(root, "missing")
	cases := []struct {
		name    string
		source  string
		arcname string
		want    string
	}{
		{"missing source", missingSource, "entrypoint", "source is not a file"},
		{"directory source", directorySource, "entrypoint", "source is not a file"},
		{"absolute archive name", validSource, "/entrypoint", "unsafe archive name"},
		{"parent archive name", validSource, "../entrypoint", "unsafe archive name"},
		{"nested parent archive name", validSource, "dir/../entrypoint", "unsafe archive name"},
		{"bare parent archive name", validSource, "..", "unsafe archive name"},
		{"trailing parent archive name", validSource, "dir/..", "unsafe archive name"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			workspace := t.TempDir()
			output := filepath.Join(workspace, "nested", "out.tar.gz")
			result := LockAndReleaseRulesPackageArchive(t, test.source, output, test.arcname)
			t.Logf("input %s: exit=%d stdout=%q stderr=%q", test.name, result.ExitCode, result.Stdout, result.Stderr)
			if result.ExitCode != 1 || result.Stdout != "" {
				t.Fatalf("input %s: exit=%d stdout=%q stderr=%q", test.name, result.ExitCode, result.Stdout, result.Stderr)
			}
			if !strings.Contains(result.Stderr, test.want) {
				t.Fatalf("input %s was refused for another reason: %q", test.name, result.Stderr)
			}
			if _, err := os.Lstat(filepath.Join(workspace, "nested")); !os.IsNotExist(err) {
				t.Fatalf("refused input created the output folder: %v", err)
			}
			entries, err := os.ReadDir(workspace)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("refused input left files in the workspace: %v", entries)
			}
		})
	}
}

// The archive has one entry with the exact name, size, mode and body, a fixed owner and time,
// a gzip header with no file name and zero time, and identical bytes across runs over equal files.
func TestLockAndReleaseRulesPackageExampleArchiveWritesDeterministicEntry(t *testing.T) {
	workspace := t.TempDir()
	source := filepath.Join(workspace, "source")
	content := []byte{0x00, 0x01, 'p', 'i', '\n', 0xff}
	LockAndReleaseRulesWriteFile(t, source, content, 0o640)
	oldTime := time.Unix(123456789, 0)
	if err := os.Chtimes(source, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	outputDir := filepath.Join(workspace, "nested", "out")
	output := filepath.Join(outputDir, "example.tar.gz")
	arcname := "dir/a..b/entrypoint"
	result := LockAndReleaseRulesPackageArchive(t, source, output, arcname)
	if result.ExitCode != 0 || result.Stderr != "" {
		t.Fatalf("package archive: exit=%d stderr=%q stdout=%q", result.ExitCode, result.Stderr, result.Stdout)
	}
	if result.Stdout != "Wrote "+output+"\n" {
		t.Fatalf("package archive stdout = %q, want Wrote %s", result.Stdout, output)
	}
	raw := LockAndReleaseRulesReadFile(t, output)
	if len(raw) < 10 || raw[0] != 0x1f || raw[1] != 0x8b || raw[2] != 8 {
		t.Fatalf("archive is not a gzip stream: %x", raw)
	}
	if raw[3]&0x08 != 0 {
		t.Fatalf("gzip header names a file: flags=%#x", raw[3])
	}
	if mtime := binary.LittleEndian.Uint32(raw[4:8]); mtime != 0 {
		t.Fatalf("gzip header mtime = %d, want 0", mtime)
	}
	header, body := LockAndReleaseRulesReadArchiveEntry(t, output)
	if header.Name != arcname || header.Typeflag != tar.TypeReg {
		t.Fatalf("archive entry = %q type %d, want regular %q", header.Name, header.Typeflag, arcname)
	}
	if header.Mode != 0o640 || header.Size != int64(len(content)) {
		t.Fatalf("archive entry mode=%#o size=%d, want 0640 and %d", header.Mode, header.Size, len(content))
	}
	if header.Uid != 0 || header.Gid != 0 || header.Uname != "" || header.Gname != "" {
		t.Fatalf("archive entry owner = %d:%d %q:%q, want 0:0 and empty names", header.Uid, header.Gid, header.Uname, header.Gname)
	}
	if !header.ModTime.Equal(time.Unix(0, 0)) {
		t.Fatalf("archive entry mtime = %v, want Unix epoch", header.ModTime)
	}
	if !bytes.Equal(body, content) {
		t.Fatalf("archive body = %x, want %x", body, content)
	}
	entries, err := os.ReadDir(outputDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "example.tar.gz" {
		t.Fatalf("output folder holds %v, want only the archive", entries)
	}
	secondWorkspace := t.TempDir()
	secondSource := filepath.Join(secondWorkspace, "another-source-name")
	LockAndReleaseRulesWriteFile(t, secondSource, content, 0o640)
	newTime := time.Unix(1764022641, 0)
	if err := os.Chtimes(secondSource, newTime, newTime); err != nil {
		t.Fatal(err)
	}
	secondOutput := filepath.Join(secondWorkspace, "other", "different-name.tar.gz")
	second := LockAndReleaseRulesPackageArchive(t, secondSource, secondOutput, arcname)
	if second.ExitCode != 0 || second.Stderr != "" {
		t.Fatalf("second package archive: exit=%d stderr=%q stdout=%q", second.ExitCode, second.Stderr, second.Stdout)
	}
	if secondRaw := LockAndReleaseRulesReadFile(t, secondOutput); !bytes.Equal(raw, secondRaw) {
		t.Fatalf("archives over equal files differ between runs")
	}
	for _, mode := range []os.FileMode{0o755, 0o604} {
		t.Run("permission bits are the source's "+mode.String(), func(t *testing.T) {
			modeSource := filepath.Join(t.TempDir(), "source")
			LockAndReleaseRulesWriteFile(t, modeSource, []byte("mode\n"), 0o600)
			if err := os.Chmod(modeSource, mode); err != nil {
				t.Fatal(err)
			}
			modeOutput := filepath.Join(t.TempDir(), "out.tar.gz")
			packed := LockAndReleaseRulesPackageArchive(t, modeSource, modeOutput, "entrypoint")
			if packed.ExitCode != 0 || packed.Stderr != "" {
				t.Fatalf("package archive: exit=%d stderr=%q stdout=%q", packed.ExitCode, packed.Stderr, packed.Stdout)
			}
			modeHeader, _ := LockAndReleaseRulesReadArchiveEntry(t, modeOutput)
			if modeHeader.Mode != int64(mode) {
				t.Fatalf("archive mode = %#o, want %#o", modeHeader.Mode, int64(mode))
			}
		})
	}
	t.Run("special permission bits are not stored", func(t *testing.T) {
		specialSource := filepath.Join(t.TempDir(), "source")
		LockAndReleaseRulesWriteFile(t, specialSource, []byte("mode\n"), 0o600)
		if err := os.Chmod(specialSource, 0o640|os.ModeSetuid|os.ModeSetgid|os.ModeSticky); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(specialSource)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != os.ModeSetuid|os.ModeSetgid|os.ModeSticky {
			t.Skip("file system does not preserve the special bits on files")
		}
		specialOutput := filepath.Join(t.TempDir(), "out.tar.gz")
		special := LockAndReleaseRulesPackageArchive(t, specialSource, specialOutput, "entrypoint")
		if special.ExitCode != 0 || special.Stderr != "" {
			t.Fatalf("special mode package archive: exit=%d stderr=%q stdout=%q", special.ExitCode, special.Stderr, special.Stdout)
		}
		specialHeader, _ := LockAndReleaseRulesReadArchiveEntry(t, specialOutput)
		if specialHeader.Mode != 0o640 {
			t.Fatalf("archive mode = %#o, want 0640 without special bits", specialHeader.Mode)
		}
	})
}

// The archive is written to a temp file in the output folder and replaced atomically; a failed replace keeps the old output and removes the temp file.
func TestLockAndReleaseRulesPackageExampleArchiveUsesTempFileBesideOutput(t *testing.T) {
	script := LockAndReleaseRulesScript(t, "package_example_archive.py")
	python := LockAndReleaseRulesPythonPath(t)
	t.Run("success replaces output through a temporary file in its folder", func(t *testing.T) {
		workspace := t.TempDir()
		source := filepath.Join(workspace, "source")
		LockAndReleaseRulesWriteFile(t, source, []byte("new archive payload\n"), 0o640)
		outputDir := filepath.Join(workspace, "out")
		LockAndReleaseRulesMkdir(t, outputDir, 0o755)
		output := filepath.Join(outputDir, "example.tar.gz")
		oldBytes := []byte("old file that differs from the new archive\n")
		LockAndReleaseRulesWriteFile(t, output, oldBytes, 0o600)
		tmpDir := filepath.Join(workspace, "tmp")
		LockAndReleaseRulesMkdir(t, tmpDir, 0o755)
		replaceLog := filepath.Join(workspace, "replace.log")
		harness := `import importlib.util
import os
import sys

spec = importlib.util.spec_from_file_location("package_example_archive", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
real_replace = os.replace
def recording_replace(source, destination):
    with open(sys.argv[4], "a", encoding="utf-8") as handle:
        handle.write(str(source) + "\x1f" + str(destination) + "\n")
    real_replace(source, destination)
module.os.replace = recording_replace
raise SystemExit(module.main(["package_example_archive.py", sys.argv[2], sys.argv[3], "entrypoint"]))
`
		result := LockAndReleaseRulesRun(t, python,
			[]string{"-I", "-c", harness, script, source, output, replaceLog}, "",
			auditControlledScriptEnv(t, "TMPDIR="+tmpDir), "")
		if result.ExitCode != 0 || result.Stderr != "" {
			t.Fatalf("package with recording replace: exit=%d stderr=%q stdout=%q", result.ExitCode, result.Stderr, result.Stdout)
		}
		calls := LockAndReleaseRulesReadCalls(t, replaceLog)
		if len(calls) != 1 || len(calls[0]) != 2 {
			t.Fatalf("replace calls = %q, want one call with temp and output", calls)
		}
		tempPath := calls[0][0]
		if filepath.Dir(tempPath) != outputDir || calls[0][1] != output {
			t.Fatalf("replace used %q -> %q, want a temp file in %s -> %s", tempPath, calls[0][1], outputDir, output)
		}
		if _, err := os.Lstat(tempPath); !os.IsNotExist(err) {
			t.Fatalf("successful replace left the temp file: %v", err)
		}
		if data := LockAndReleaseRulesReadFile(t, output); bytes.Equal(data, oldBytes) {
			t.Fatalf("output still holds the old bytes")
		}
		tmpEntries, err := os.ReadDir(tmpDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(tmpEntries) != 0 {
			t.Fatalf("temporary file was created in TMPDIR: %v", tmpEntries)
		}
	})
	t.Run("failure after writing keeps old output and removes the temp file", func(t *testing.T) {
		workspace := t.TempDir()
		source := filepath.Join(workspace, "source")
		LockAndReleaseRulesWriteFile(t, source, []byte("new archive payload that is not written\n"), 0o640)
		outputDir := filepath.Join(workspace, "out")
		LockAndReleaseRulesMkdir(t, outputDir, 0o755)
		output := filepath.Join(outputDir, "example.tar.gz")
		oldBytes := []byte("old file that differs from the new archive\n")
		LockAndReleaseRulesWriteFile(t, output, oldBytes, 0o600)
		tmpDir := filepath.Join(workspace, "tmp")
		LockAndReleaseRulesMkdir(t, tmpDir, 0o755)
		replaceLog := filepath.Join(workspace, "replace.log")
		harness := `import importlib.util
import os
import sys

spec = importlib.util.spec_from_file_location("package_example_archive", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
def failing_replace(source, destination):
    with open(sys.argv[4], "a", encoding="utf-8") as handle:
        handle.write(str(source) + "\x1f" + str(destination) + "\n")
    raise OSError("synthetic replace failure")
module.os.replace = failing_replace
raise SystemExit(module.main(["package_example_archive.py", sys.argv[2], sys.argv[3], "entrypoint"]))
`
		result := LockAndReleaseRulesRun(t, python,
			[]string{"-I", "-c", harness, script, source, output, replaceLog}, "",
			auditControlledScriptEnv(t, "TMPDIR="+tmpDir), "")
		t.Logf("synthetic replace failure: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
		if result.ExitCode != 1 || result.Stdout != "" {
			t.Fatalf("synthetic replace failure: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
		}
		if !strings.Contains(result.Stderr, "synthetic replace failure") {
			t.Fatalf("synthetic replace failure was not reported: %q", result.Stderr)
		}
		calls := LockAndReleaseRulesReadCalls(t, replaceLog)
		if len(calls) != 1 || len(calls[0]) != 2 {
			t.Fatalf("replace calls = %q, want one call with temp and output", calls)
		}
		tempPath := calls[0][0]
		if filepath.Dir(tempPath) != outputDir || calls[0][1] != output {
			t.Fatalf("replace used %q -> %q, want a temp file in %s -> %s", tempPath, calls[0][1], outputDir, output)
		}
		if _, err := os.Lstat(tempPath); !os.IsNotExist(err) {
			t.Fatalf("failed replace left the temp file: %v", err)
		}
		if data := LockAndReleaseRulesReadFile(t, output); !bytes.Equal(data, oldBytes) {
			t.Fatalf("failed replace changed the old output to %q", data)
		}
		entries, err := os.ReadDir(outputDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].Name() != "example.tar.gz" {
			t.Fatalf("failed replace left files in the output folder: %v", entries)
		}
		tmpEntries, err := os.ReadDir(tmpDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(tmpEntries) != 0 {
			t.Fatalf("temporary file was created in TMPDIR: %v", tmpEntries)
		}
	})
}

func LockAndReleaseRulesCanonicalize(t *testing.T, args []string, dir string, stdin string, overrides ...string) LockAndReleaseRulesResult {
	t.Helper()
	script := LockAndReleaseRulesScript(t, "canonicalize_json.py")
	return LockAndReleaseRulesRunScript(t, script, args, dir, stdin, overrides...)
}

// Bad subcommands, missing or extra inputs and unknown options exit 2 with usage; help exits 0.
func TestLockAndReleaseRulesCanonicalizeJSONRefusesBadInvocations(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
	}{
		{"no arguments", nil},
		{"unknown command", []string{"rewrite", "/dev/null"}},
		{"canonicalize without input", []string{"canonicalize"}},
		{"digest without input", []string{"digest"}},
		{"extra input", []string{"canonicalize", "/dev/null", "extra"}},
		{"unknown option", []string{"canonicalize", "--indent", "/dev/null"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := LockAndReleaseRulesCanonicalize(t, test.args, "", "")
			t.Logf("invocation %v: exit=%d stdout=%q stderr=%q", test.args, result.ExitCode, result.Stdout, result.Stderr)
			if result.ExitCode != 2 || result.Stdout != "" {
				t.Fatalf("invocation %v: exit=%d stdout=%q stderr=%q", test.args, result.ExitCode, result.Stdout, result.Stderr)
			}
			if !strings.Contains(result.Stderr, "usage:") {
				t.Fatalf("invocation %v did not print usage on stderr: %q", test.args, result.Stderr)
			}
		})
	}
	for _, args := range [][]string{{"--help"}, {"canonicalize", "--help"}, {"digest", "--help"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			result := LockAndReleaseRulesCanonicalize(t, args, "", "")
			if result.ExitCode != 0 || result.Stderr != "" || !strings.Contains(result.Stdout, "usage:") {
				t.Fatalf("help %v: exit=%d stdout=%q stderr=%q", args, result.ExitCode, result.Stdout, result.Stderr)
			}
		})
	}
}

// Canonicalize and digest read the named file, and read stdin for the name -, even when a file named - exists.
func TestLockAndReleaseRulesCanonicalizeJSONReadsFileOrStdin(t *testing.T) {
	work := t.TempDir()
	file := filepath.Join(work, "input.json")
	LockAndReleaseRulesWriteFile(t, file, []byte(`{ "b": 2, "a": 1 }`), 0o600)
	result := LockAndReleaseRulesCanonicalize(t, []string{"canonicalize", file}, work, `{"stdin":true}`)
	if result.ExitCode != 0 || result.Stderr != "" || result.Stdout != "{\"a\":1,\"b\":2}\n" {
		t.Fatalf("canonicalize file: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
	}
	dashFile := filepath.Join(work, "-")
	LockAndReleaseRulesWriteFile(t, dashFile, []byte(`{"file":true}`), 0o600)
	fromStdin := LockAndReleaseRulesCanonicalize(t, []string{"canonicalize", "-"}, work, `{"stdin":true}`)
	if fromStdin.ExitCode != 0 || fromStdin.Stderr != "" || fromStdin.Stdout != "{\"stdin\":true}\n" {
		t.Fatalf("canonicalize stdin: exit=%d stdout=%q stderr=%q", fromStdin.ExitCode, fromStdin.Stdout, fromStdin.Stderr)
	}
	canonical := `{"a":1,"b":2}`
	sum := sha256.Sum256([]byte(canonical))
	wantDigest := "sha256:" + hex.EncodeToString(sum[:]) + "\n"
	digestFile := LockAndReleaseRulesCanonicalize(t, []string{"digest", file}, work, "")
	if digestFile.ExitCode != 0 || digestFile.Stderr != "" || digestFile.Stdout != wantDigest {
		t.Fatalf("digest file: exit=%d stdout=%q stderr=%q, want %q", digestFile.ExitCode, digestFile.Stdout, digestFile.Stderr, wantDigest)
	}
	digestStdin := LockAndReleaseRulesCanonicalize(t, []string{"digest", "-"}, work, `{ "b": 2, "a": 1 }`)
	if digestStdin.ExitCode != 0 || digestStdin.Stderr != "" || digestStdin.Stdout != wantDigest {
		t.Fatalf("digest stdin: exit=%d stdout=%q stderr=%q, want %q", digestStdin.ExitCode, digestStdin.Stdout, digestStdin.Stderr, wantDigest)
	}
}

// Canonical text sorts keys, uses compact separators, keeps literal UTF-8, JSON escapes, exact numbers and one trailing newline.
func TestLockAndReleaseRulesCanonicalizeJSONProducesCanonicalText(t *testing.T) {
	cases := []LockAndReleaseRulesTextCase{
		{
			name:  "sorted nested keys and compact separators",
			input: `{ "b" : 1, "a" : { "d" : [ 2, 3 ], "c" : null } }`,
			want:  "{\"a\":{\"c\":null,\"d\":[2,3]},\"b\":1}\n",
		},
		{
			name:  "literal UTF-8 and JSON escapes",
			input: `{"π":"βéta","z":"line\n\t\"\\"}`,
			want:  "{\"z\":\"line\\n\\t\\\"\\\\\",\"π\":\"βéta\"}\n",
		},
		{
			name:  "exact numbers",
			input: `{"big":123456789012345678901234567890,"float":1.25,"negative":-0.0,"exp":1e3,"int":-1}`,
			want:  "{\"big\":123456789012345678901234567890,\"exp\":1000.0,\"float\":1.25,\"int\":-1,\"negative\":-0.0}\n",
		},
		{
			name:  "booleans null arrays objects",
			input: `[ true, false, null, { "b": [], "a": {} } ]`,
			want:  "[true,false,null,{\"a\":{},\"b\":[]}]\n",
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			work := t.TempDir()
			file := filepath.Join(work, "input.json")
			LockAndReleaseRulesWriteFile(t, file, []byte(test.input), 0o600)
			fromFile := LockAndReleaseRulesCanonicalize(t, []string{"canonicalize", file}, work, "")
			if fromFile.ExitCode != 0 || fromFile.Stderr != "" {
				t.Fatalf("canonicalize file: exit=%d stderr=%q stdout=%q", fromFile.ExitCode, fromFile.Stderr, fromFile.Stdout)
			}
			if fromFile.Stdout != test.want {
				t.Fatalf("canonicalize file = %q, want %q", fromFile.Stdout, test.want)
			}
			fromStdin := LockAndReleaseRulesCanonicalize(t, []string{"canonicalize", "-"}, "", test.input)
			if fromStdin.ExitCode != 0 || fromStdin.Stderr != "" || fromStdin.Stdout != test.want {
				t.Fatalf("canonicalize stdin: exit=%d stdout=%q stderr=%q, want %q", fromStdin.ExitCode, fromStdin.Stdout, fromStdin.Stderr, test.want)
			}
		})
	}
}

// A file is read and the text is written as UTF-8 also where Python's own default is another encoding.
func TestLockAndReleaseRulesCanonicalizeJSONIgnoresTheDefaultEncoding(t *testing.T) {
	file := filepath.Join(t.TempDir(), "input.json")
	LockAndReleaseRulesWriteFile(t, file, []byte(`{"π":"βéta"}`), 0o600)
	script := LockAndReleaseRulesScript(t, "canonicalize_json.py")
	result := LockAndReleaseRulesRun(t, LockAndReleaseRulesPythonPath(t),
		[]string{"-I", "-X", "utf8=0", script, "canonicalize", file}, "", auditControlledScriptEnv(t), "")
	if result.ExitCode != 0 || result.Stderr != "" || result.Stdout != "{\"π\":\"βéta\"}\n" {
		t.Fatalf("canonicalize without UTF-8 mode: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
	}
}

// Invalid JSON, trailing data, empty stdin, invalid UTF-8, a missing file and a directory exit 1 with no stdout.
func TestLockAndReleaseRulesCanonicalizeJSONRefusesInvalidInput(t *testing.T) {
	work := t.TempDir()
	invalidJSON := filepath.Join(work, "invalid.json")
	LockAndReleaseRulesWriteFile(t, invalidJSON, []byte(`{"a": 1,}`), 0o600)
	invalidUTF8 := filepath.Join(work, "latin1.json")
	LockAndReleaseRulesWriteFile(t, invalidUTF8, []byte{'{', '"', 's', '"', ':', '"', 'c', 'a', 'f', 0xe9, '"', '}'}, 0o600)
	missing := filepath.Join(work, "missing.json")
	cases := []struct {
		name  string
		args  []string
		stdin string
	}{
		{"invalid JSON file", []string{"canonicalize", invalidJSON}, ""},
		{"invalid JSON for digest", []string{"digest", invalidJSON}, ""},
		{"trailing data", []string{"canonicalize", "-"}, `{"a":1} extra`},
		{"empty stdin", []string{"canonicalize", "-"}, ""},
		{"invalid UTF-8 file", []string{"canonicalize", invalidUTF8}, ""},
		{"missing file", []string{"canonicalize", missing}, ""},
		{"directory input", []string{"canonicalize", work}, ""},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			result := LockAndReleaseRulesCanonicalize(t, test.args, work, test.stdin)
			t.Logf("invalid input %s: exit=%d stdout=%q stderr=%q", test.name, result.ExitCode, result.Stdout, result.Stderr)
			if result.ExitCode != 1 || result.Stdout != "" || result.Stderr == "" {
				t.Fatalf("invalid input %s: exit=%d stdout=%q stderr=%q", test.name, result.ExitCode, result.Stdout, result.Stderr)
			}
		})
	}
}

// Digest prints the labeled lowercase SHA-256 of the canonical bytes without the trailing output newline, from a file or stdin.
func TestLockAndReleaseRulesCanonicalizeJSONDigestMatchesCanonicalBytes(t *testing.T) {
	cases := []struct {
		name      string
		input     string
		canonical string
	}{
		{"sorted compact object", `{"b":2,"a":1}`, `{"a":1,"b":2}`},
		{
			name:      "unicode and numbers",
			input:     `{ "π": "βéta", "n": 123456789012345678901234567890, "f": 1.25 }`,
			canonical: "{\"f\":1.25,\"n\":123456789012345678901234567890,\"π\":\"βéta\"}",
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			work := t.TempDir()
			file := filepath.Join(work, "input.json")
			LockAndReleaseRulesWriteFile(t, file, []byte(test.input), 0o600)
			sum := sha256.Sum256([]byte(test.canonical))
			want := "sha256:" + hex.EncodeToString(sum[:]) + "\n"
			canonicalized := LockAndReleaseRulesCanonicalize(t, []string{"canonicalize", file}, work, "")
			if canonicalized.ExitCode != 0 || canonicalized.Stderr != "" || canonicalized.Stdout != test.canonical+"\n" {
				t.Fatalf("canonicalize: exit=%d stdout=%q stderr=%q", canonicalized.ExitCode, canonicalized.Stdout, canonicalized.Stderr)
			}
			digest := LockAndReleaseRulesCanonicalize(t, []string{"digest", file}, work, "")
			if digest.ExitCode != 0 || digest.Stderr != "" || digest.Stdout != want {
				t.Fatalf("digest: exit=%d stdout=%q stderr=%q, want %q", digest.ExitCode, digest.Stdout, digest.Stderr, want)
			}
			fromStdin := LockAndReleaseRulesCanonicalize(t, []string{"digest", "-"}, work, test.input)
			if fromStdin.ExitCode != 0 || fromStdin.Stderr != "" || fromStdin.Stdout != want {
				t.Fatalf("digest stdin: exit=%d stdout=%q stderr=%q, want %q", fromStdin.ExitCode, fromStdin.Stdout, fromStdin.Stderr, want)
			}
		})
	}
}

// With pipefail active, a failing sed in the help pipeline fails the script instead of reporting success.
func TestLockAndReleaseRulesNomadSetupFailsWhenUsagePipelineFails(t *testing.T) {
	setup := LockAndReleaseRulesNewNomadSetup(t)
	realSed, err := exec.LookPath("sed")
	if err != nil {
		t.Fatal(err)
	}
	sedBody := `#!/bin/sh
case "$*" in
  *-n*)
    exit 1
    ;;
esac
exec "` + realSed + `" "$@"
`
	LockAndReleaseRulesWriteFile(t, filepath.Join(setup.Bin, "sed"), []byte(sedBody), 0o755)
	result := LockAndReleaseRulesNomadRun(t, setup, nil, "--help")
	t.Logf("failing help pipeline: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
	if result.ExitCode != 1 || result.Stdout != "" {
		t.Fatalf("failing help pipeline: exit=%d stdout=%q stderr=%q, want exit 1 and no output", result.ExitCode, result.Stdout, result.Stderr)
	}
}
