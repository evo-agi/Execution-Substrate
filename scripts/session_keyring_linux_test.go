package scripts_test

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"execution-substrate/internal/testutil"
)

// sessionKey is a program that looks for a key in its session keyring, and the
// host for it. That keyring goes along to every program that a process starts,
// also past a change of the account.
type sessionKey struct {
	t *testing.T
	// Every account can read and enter this folder.
	dir string
	// look writes to the end of seen as whom it runs, and if it finds the key.
	look, seen string
}

// sessionKeyName is the name of the key.
const sessionKeyName = "scripts-test"

// newSessionKey puts the key into the keyring of the test.
func newSessionKey(t *testing.T) *sessionKey {
	t.Helper()
	// The keyring belongs to this thread and to what it starts. The thread is
	// never unlocked, so it ends with the test.
	runtime.LockOSThread()
	ring, err := unix.KeyctlJoinSessionKeyring(t.Name())
	if err == unix.ENOSYS {
		t.Skip("this kernel has no keyrings")
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unix.AddKey("user", sessionKeyName, []byte("x"), ring); err != nil {
		t.Fatal(err)
	}
	return newSessionKeyLook(t)
}

// newSessionKeyLook makes the program alone. It needs no kernel with keyrings.
func newSessionKeyLook(t *testing.T) *sessionKey {
	t.Helper()
	k := &sessionKey{t: t, dir: t.TempDir()}
	if err := os.Chmod(filepath.Dir(k.dir), 0o755); err != nil {
		t.Fatal(err)
	}
	k.seen = filepath.Join(k.dir, "seen")
	k.clear()
	k.look = k.program("look", fmt.Sprintf(`#!/usr/bin/python3 -I
import ctypes, os
found = ctypes.CDLL(None).syscall(%d, %d, %d, b"user", b"%s", 0) > 0
with open("%s", "a") as seen:
    print("as", os.getuid(), "with the key" if found else "without the key", file=seen)
`, unix.SYS_KEYCTL, unix.KEYCTL_SEARCH, unix.KEY_SPEC_SESSION_KEYRING, sessionKeyName, k.seen))
	return k
}

func (k *sessionKey) program(name, text string) string {
	k.t.Helper()
	path := filepath.Join(k.dir, name)
	testutil.WriteExecutable(k.t, path, []byte(text), 0o755)
	return path
}

// changed returns a copy of a script with one text in the place of another.
func (k *sessionKey) changed(script, old, new string) string {
	k.t.Helper()
	source := mustRead(k.t, script)
	if strings.Count(source, old) != 1 {
		k.t.Fatalf("%s has %q %d times, want once", script, old, strings.Count(source, old))
	}
	return k.program("changed-"+filepath.Base(script), strings.Replace(source, old, new, 1))
}

func (k *sessionKey) clear() {
	k.t.Helper()
	if err := os.WriteFile(k.seen, nil, 0o666); err != nil {
		k.t.Fatal(err)
	}
	if err := os.Chmod(k.seen, 0o666); err != nil {
		k.t.Fatal(err)
	}
}

// requireFound fails unless a program that this test starts with args before
// it finds the key. Without that, the tests here could pass without seeing any.
func (k *sessionKey) requireFound(uid int, args ...string) {
	k.t.Helper()
	args = append(args, k.look)
	command := exec.Command(args[0], args[1:]...)
	command.Dir = k.dir
	out, err := command.CombinedOutput()
	if want := fmt.Sprintf("as %d with the key\n", uid); err != nil || mustRead(k.t, k.seen) != want {
		k.t.Fatalf("the control says %q, %v: %s, want %q", mustRead(k.t, k.seen), err, out, want)
	}
	k.clear()
}

// accountPython is what the Python of a script runs first here. It knows the
// account UID as ds, and it runs look as soon as a process has another account.
// Without real, the process only acts as root and as the other account.
func (k *sessionKey) accountPython(uid int, real bool) string {
	names := map[bool]string{true: "True", false: "False"}
	return fmt.Sprintf(`import os, pathlib, pwd, subprocess
LOOK, UID, REAL = "%s", %d, %s
account, run, setuid, exists = pwd.getpwuid(UID), subprocess.run, os.setuid, pathlib.Path.exists
pwd.getpwnam = lambda name: account
pathlib.Path.exists = lambda self: str(self) == "/usr/bin/sudo" or exists(self)
if not REAL:
    os.geteuid = lambda: 0
    os.setgroups = os.setgid = lambda _: None
def look(uid):
    if REAL:
        setuid(uid)
    run([LOOK], check=True)
os.setuid = look
`, k.look, uid, names[real])
}

// fakes returns a folder with programs that stand in for the host's. This sudo
// runs look and then says no.
func (k *sessionKey) fakes(uid int, real bool) string {
	k.t.Helper()
	folder := filepath.Join(k.dir, "bin")
	if err := os.MkdirAll(folder, 0o755); err != nil {
		k.t.Fatal(err)
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		k.t.Fatal(err)
	}
	as := ""
	if real {
		as = fmt.Sprintf("setpriv --reuid=%d --regid=%d --clear-groups -- ", uid, uid)
	} else {
		k.program("bin/id", "#!/bin/sh\necho 0\n")
	}
	k.program("bin/sudo", fmt.Sprintf("#!/bin/sh\n%s%s\nexit 1\n", as, k.look))
	// This setpriv only becomes its arguments.
	k.program("setpriv", "#!/bin/sh\nwhile [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"\n")
	k.program("bin/python3", fmt.Sprintf(`#!%s -I
import os, sys
if sys.argv[1:3] != ["-I", "-"]:
    os.execv(%q, [%q, *sys.argv[1:]])
source = sys.stdin.read()
sys.argv = sys.argv[2:]
%s
exec(compile(source, "<stdin>", "exec"), {"__name__": "__main__"})
`, python, python, python, k.accountPython(uid, real)))
	return folder
}

func (k *sessionKey) run(env []string, args ...string) string {
	k.t.Helper()
	command := exec.Command(args[0], args[1:]...)
	command.Dir = k.dir
	command.Env = append(os.Environ(), env...)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	out, err := command.Output()
	if err != nil {
		k.t.Fatalf("%v: %v: %s", args[0], err, stderr.String())
	}
	return strings.TrimSpace(string(out))
}

// python loads the module script and runs code, which has it as mod.
func (k *sessionKey) python(script, code string, env []string, args ...string) string {
	k.t.Helper()
	return k.run(env, append([]string{"python3", "-I", "-B", "-c", `
import grp, importlib.util, os, pwd, subprocess, sys
spec = importlib.util.spec_from_file_location("mod", sys.argv[1])
sys.modules["mod"] = mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
look, uid = sys.argv[2], int(sys.argv[3])
account = pwd.getpwuid(uid)
` + code, script, k.look}, args...)...)
}

// bash runs one function of script, for a host where sudo and python3 are the
// fakes.
func (k *sessionKey) bash(script string, uid int, real bool, function ...string) string {
	k.t.Helper()
	env := []string{"PATH=" + k.fakes(uid, real) + ":" + os.Getenv("PATH"), "REPO_ROOT=" + executionSubstrateRepoRoot}
	return k.run(env, append([]string{"bash", "-c", `set -euo pipefail; source "$1"; shift; "$@"`, "bash", script}, function...)...)
}

func because(refusal string) func(string) string {
	return func(reason string) string { return refusal + reason }
}

func always(answer string) func(string) string {
	return func(string) string { return answer }
}

// accountChanges lists each script that starts a program, or a process, as
// another account. start runs the script's own code for that and returns its
// answer. Without real, which needs root, something stands in for the change of
// the account. The program is look, or something that runs it.
var accountChanges = []struct {
	name, script string
	start        func(k *sessionKey, script string, uid int, real bool) string
	// What start returns, and as whom look runs: uid, or the number here.
	answer string
	as     []int
	// What start returns when the join of a new keyring fails for reason.
	// Nothing may run as the other account then.
	refused func(reason string) string
}{
	{
		name: "SPIRE agent helper", script: "scripts/internal/remote_alpha_spire_agent.py",
		start: func(k *sessionKey, script string, uid int, real bool) string {
			setpriv := "/usr/bin/setpriv"
			if !real {
				k.fakes(uid, real)
				setpriv = filepath.Join(k.dir, "setpriv")
			}
			return k.python(script, `
layout = mod.Layout(setpriv_bin=sys.argv[4], spire_user=account.pw_name, spire_group=grp.getgrgid(account.pw_gid).gr_name)
try:
    print(mod.Runner(layout, mod.Report("status", False)).run([look], spire=True).returncode)
except mod.CommandError as exc:
    print(exc)
`, nil, strconv.Itoa(uid), setpriv)
		},
		answer: "0", as: []int{0},
		refused: because("look  exited 1: cannot join a new session keyring: "),
	},
	{
		name: "service upgrade", script: "scripts/internal/remote_alpha_upgrade_service.py",
		start: func(k *sessionKey, script string, uid int, real bool) string {
			if !real {
				k.fakes(uid, real)
			}
			return k.python(script, `
if sys.argv[4] != "real":
    mod.SETPRIV = sys.argv[4]
try:
    print(mod.run([look], account=(uid, account.pw_gid)).returncode)
except mod.Refusal as exc:
    print(str(exc).replace(look, "look"))
`, nil, strconv.Itoa(uid), map[bool]string{true: "real", false: filepath.Join(k.dir, "setpriv")}[real])
		},
		answer: "0", as: []int{0},
		refused: because("cannot run look: cannot join a new session keyring: "),
	},
	{
		name: "Vault setup", script: "scripts/internal/vault_setup.py",
		start: func(k *sessionKey, script string, uid int, real bool) string {
			return k.python(script, `
if sys.argv[4] != "real":
    os.geteuid = lambda: 0
    os.initgroups = os.setgid = os.setuid = lambda *_: None
try:
    print(mod.as_account(account, lambda: subprocess.run([look]).returncode))
except mod.Failure as exc:
    print(exc)
`, nil, strconv.Itoa(uid), map[bool]string{true: "real", false: "stand-in"}[real])
		},
		answer: "0", as: []int{0},
		refused: because("cannot join a new session keyring: "),
	},
	{
		name: "runtime identity summary", script: "scripts/remote_alpha_runtime_identity_helper_summary.sh",
		start: func(k *sessionKey, script string, uid int, real bool) string {
			fixture := remoteAlphaIdentityHelperRulesNewFixture(k.t)
			fixture.scriptPath = script
			if err := os.WriteFile(fixture.preamblePath, []byte(k.accountPython(uid, real)), 0o600); err != nil {
				k.t.Fatal(err)
			}
			result := runRemoteAlphaIdentityHelperRules(k.t, fixture,
				remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(k.t.TempDir(), "summary.json"), "--dry-run"),
				map[string]string{"PATH": fixture.binDir + ":" + k.fakes(uid, real) + ":" + os.Getenv("PATH")}, nil)
			checks := remoteAlphaIdentityHelperRulesObject(k.t, remoteAlphaIdentityHelperRulesDecode(k.t, []byte(result.stdout)), "exposure_checks")
			return fmt.Sprintf("%v %v %v", checks["uid_10000_direct_socket_access"], checks["passwordless_sudo_for_ds"], checks["ds_direct_socket_access"])
		},
		answer: "false false false", as: []int{10000, 0, 0},
		refused: always("unknown unknown unknown"),
	},
	{
		name: "AGS hardening", script: "scripts/internal/remote_alpha_harden_ags_service.sh",
		start: func(k *sessionKey, script string, uid int, real bool) string {
			return k.bash(script, uid, real, "remote_alpha_ags_hardening_passwordless_sudo_for_ds")
		},
		answer: "false", as: []int{0}, refused: always("unknown"),
	},
	{
		name: "ARS hardening", script: "scripts/internal/remote_alpha_harden_ars_service.sh",
		start: func(k *sessionKey, script string, uid int, real bool) string {
			return k.bash(script, uid, real, "remote_alpha_ars_hardening_passwordless_sudo_for_ds")
		},
		answer: "false", as: []int{0}, refused: always("unknown"),
	},
	{
		name: "EGS hardening", script: "scripts/internal/remote_alpha_harden_egs_service.sh",
		start: func(k *sessionKey, script string, uid int, real bool) string {
			return k.bash(script, uid, real, "remote_alpha_egs_hardening_passwordless_sudo_for_ds")
		},
		answer: "false", as: []int{0}, refused: always("unknown"),
	},
	{
		name: "ES config and TLS prep", script: "scripts/internal/remote_alpha_prepare_es_config_tls.sh",
		start: func(k *sessionKey, script string, uid int, real bool) string {
			return k.bash(script, uid, real, "remote_alpha_es_config_tls_prep_passwordless_sudo_for_ds")
		},
		answer: "false", as: []int{0}, refused: always("unknown"),
	},
	{
		name: "Vault and workload check, sudo", script: "scripts/internal/remote_alpha_vault_workload_auth_check.sh",
		start: func(k *sessionKey, script string, uid int, real bool) string {
			return k.bash(script, uid, real, "remote_alpha_vault_passwordless_sudo_for_ds")
		},
		answer: "false", as: []int{0}, refused: always("unknown"),
	},
	{
		name: "Vault and workload check, socket as ds", script: "scripts/internal/remote_alpha_vault_workload_auth_check.sh",
		start: func(k *sessionKey, script string, uid int, real bool) string {
			return k.bash(script, uid, real, "remote_alpha_vault_access_probe_for_user", filepath.Join(k.dir, "no.sock"), "ds", "NO_ANSWER_GIVEN")
		},
		answer: "false", as: []int{0}, refused: always("unknown"),
	},
	{
		name: "Vault and workload check, socket as 10000", script: "scripts/internal/remote_alpha_vault_workload_auth_check.sh",
		start: func(k *sessionKey, script string, uid int, real bool) string {
			return k.bash(script, uid, real, "remote_alpha_vault_access_probe_for_uid", filepath.Join(k.dir, "no.sock"), "10000", "10000", "NO_ANSWER_GIVEN")
		},
		answer: "false", as: []int{10000}, refused: always("unknown"),
	},
}

// Everything that a script starts as another account has a new, empty session
// keyring: none of the keys of the one who runs the script. Something stands in
// for the change of the account.
func TestScriptsStartAnotherAccountInANewSessionKeyring(t *testing.T) {
	t.Parallel()
	for _, change := range accountChanges {
		t.Run(change.name, func(t *testing.T) {
			t.Parallel()
			k := newSessionKey(t)
			uid := os.Getuid()
			k.requireFound(uid)

			// The join fails for real here: the kernel has no such operation.
			refuses := k.changed(change.script, "JOIN_SESSION_KEYRING = 1\n", "JOIN_SESSION_KEYRING = -1\n")
			if got, want := change.start(k, refuses, uid, false), change.refused("Operation not supported"); got != want {
				t.Errorf("without a new keyring the answer is %q, want %q", got, want)
			}
			if got := mustRead(t, k.seen); got != "" {
				t.Errorf("without a new keyring this ran: %q", got)
			}
			k.clear()

			script := filepath.Join(executionSubstrateRepoRoot, filepath.FromSlash(change.script))
			if got := change.start(k, script, uid, false); got != change.answer {
				t.Errorf("the answer is %q, want %q", got, change.answer)
			}
			want := strings.Repeat(fmt.Sprintf("as %d without the key\n", uid), len(change.as))
			if got := mustRead(t, k.seen); got != want {
				t.Errorf("what runs as the other account says %q, want %q", got, want)
			}
		})
	}
}

// Every failure of the join but one stops the script before the change of the
// account. A kernel without keyrings has none that could go along, so there the
// script goes on. This test needs no kernel with keyrings: it puts another
// system call in the place of the join.
func TestScriptsGoOnWithoutANewSessionKeyringOnlyWhereThereAreNone(t *testing.T) {
	t.Parallel()
	const numbers = `{("Linux", "x86_64"): 250, ("Linux", "aarch64"): 219}`
	for _, change := range accountChanges {
		t.Run(change.name, func(t *testing.T) {
			t.Parallel()
			k := newSessionKeyLook(t)
			uid := os.Getuid()
			// fchdir of a pipe fails on every kernel.
			other := k.changed(change.script, numbers, fmt.Sprintf(`{("Linux", "x86_64"): %[1]d, ("Linux", "aarch64"): %[1]d}`, unix.SYS_FCHDIR))
			if got, want := change.start(k, other, uid, false), change.refused("Not a directory"); got != want {
				t.Errorf("after another failure the answer is %q, want %q", got, want)
			}
			if got := mustRead(t, k.seen); got != "" {
				t.Errorf("after another failure this ran: %q", got)
			}
			k.clear()

			// The kernel answers each number that it doesn't know in the same way.
			none := k.changed(change.script, numbers, `{("Linux", "x86_64"): 99999, ("Linux", "aarch64"): 99999}`)
			if got := change.start(k, none, uid, false); got != change.answer {
				t.Errorf("on a kernel without keyrings the answer is %q, want %q", got, change.answer)
			}
			if got, want := mustRead(t, k.seen), strings.Repeat(fmt.Sprintf("as %d without the key\n", uid), len(change.as)); got != want {
				t.Errorf("on a kernel without keyrings what runs as the other account says %q, want %q", got, want)
			}
		})
	}
}

// What runs after a real change of the account has none of root's keys.
func TestScriptsGiveAnotherAccountNoKeyOfRootsAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root can run a program as another account")
	}
	t.Parallel()
	nobody, err := user.LookupId("65534")
	if err != nil {
		t.Skipf("needs an account with the number 65534: %v", err)
	}
	for _, change := range accountChanges {
		t.Run(change.name, func(t *testing.T) {
			t.Parallel()
			k := newSessionKey(t)
			k.requireFound(65534, "setpriv", "--reuid=65534", "--regid="+nobody.Gid, "--init-groups", "--")
			script := filepath.Join(executionSubstrateRepoRoot, filepath.FromSlash(change.script))
			if got := change.start(k, script, 65534, true); got != change.answer {
				t.Errorf("the answer is %q, want %q", got, change.answer)
			}
			want := ""
			for _, uid := range change.as {
				if uid == 0 {
					uid = 65534
				}
				want += fmt.Sprintf("as %d without the key\n", uid)
			}
			if got := mustRead(t, k.seen); got != want {
				t.Errorf("what runs as the other account says %q, want %q", got, want)
			}
		})
	}
}

// The tests above run every place that the check of the text knows.
func TestEachAccountChangeOfTheScriptsIsRun(t *testing.T) {
	runs := map[string]int{}
	for _, change := range accountChanges {
		runs[change.script] += len(change.as)
	}
	for script := range runs {
		if len(accountChangesAfterTheStep[script]) == 0 {
			t.Errorf("accountChangesAfterTheStep has no place in %s", script)
		}
	}
	for script, places := range accountChangesAfterTheStep {
		if runs[script] < len(places) {
			t.Errorf("accountChanges runs %d of the %d places in %s", runs[script], len(places), script)
		}
	}
}

// The service upgrade tells the config checker's own answer from a checker
// that never ran, and names the checker in both.
func TestServiceUpgradeKnowsAProgramThatNeverRanAsTheService(t *testing.T) {
	t.Parallel()
	k := newSessionKeyLook(t)
	k.fakes(os.Getuid(), false)
	setpriv, refuses := filepath.Join(k.dir, "setpriv"), k.program("refuses", "#!/bin/sh\necho 'setpriv: setresuid failed' >&2\nexit 127\n")
	for _, test := range []struct{ name, setpriv, program, want string }{
		{"an answer", setpriv, "#!/bin/sh\necho bad >&2\nexit 3\n", "3 b'bad\\n'"},
		{"setpriv refuses", refuses, "#!/bin/sh\nexit 0\n", "cannot run checker: setpriv: setresuid failed"},
		{"too much output", setpriv, "#!/bin/sh\nexec head -c 9000000 /dev/zero\n", "checker printed more than 4194304 bytes"},
	} {
		t.Run(test.name, func(t *testing.T) {
			k.program("checker", test.program)
			got := k.python(filepath.Join(executionSubstrateRepoRoot, "scripts/internal/remote_alpha_upgrade_service.py"), `
mod.SETPRIV = sys.argv[4]
checker = os.path.join(os.path.dirname(look), "checker")
try:
    done = mod.run([checker], account=(uid, account.pw_gid))
    print(done.returncode, done.stderr)
except mod.Refusal as exc:
    print(str(exc).replace(checker, "checker"))
`, nil, strconv.Itoa(os.Getuid()), test.setpriv)
			if got != test.want {
				t.Errorf("the answer is %q, want %q", got, test.want)
			}
		})
	}
}
