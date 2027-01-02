package scripts_test

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"unsafe"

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
	// It also says so when its keyring has a name: the next one who joins that
	// name gets the same keyring, so it would not be new. And it says so when it
	// has an inheritable capability.
	look, seen string
	// status is /proc/self/status for a process that something stands in for the
	// change of the account of. lie names a line of it that doesn't follow the
	// change.
	status, lie string
	// sudo is "" when ds may not become root, and else "may", "refuses" when
	// sudo itself doesn't start anything, or "no ds".
	sudo string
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
	k.seen, k.status = filepath.Join(k.dir, "seen"), filepath.Join(k.dir, "status")
	k.clear()
	k.look = k.program("look", fmt.Sprintf(`#!/usr/bin/python3 -I
import ctypes, os
keyctl, search, describe, mine = %d, %d, %d, %d
libc, about = ctypes.CDLL(None), ctypes.create_string_buffer(200)
found = libc.syscall(keyctl, search, mine, b"user", b"%s", 0) > 0
libc.syscall(keyctl, describe, mine, about, 200)
name = about.value.decode().rpartition(";")[2]
with open("/proc/self/status") as status:
    capability = " and with a capability" if int(status.read().partition("CapInh:")[2].split()[0], 16) else ""
with open("%s", "a") as seen:
    print("as", os.getuid(), ("with the key" if found else "without the key" if name == "_ses" else "in the keyring " + name) + capability, file=seen)
`, unix.SYS_KEYCTL, unix.KEYCTL_SEARCH, unix.KEYCTL_DESCRIBE, unix.KEY_SPEC_SESSION_KEYRING, sessionKeyName, k.seen))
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
func (k *sessionKey) requireFound(uid int, found string, args ...string) {
	k.t.Helper()
	args = append(args, k.look)
	command := exec.Command(args[0], args[1:]...)
	command.Dir = k.dir
	out, err := command.CombinedOutput()
	if want := fmt.Sprintf("as %d with %s\n", uid, found); err != nil || mustRead(k.t, k.seen) != want {
		k.t.Fatalf("the control says %q, %v: %s, want %q", mustRead(k.t, k.seen), err, out, want)
	}
	k.clear()
}

// standIn is Python text with the function stand_in. After that, a change of the
// account only changes what /proc/self/status says to this process. Each program
// with SEE before its own text sees that too.
func (k *sessionKey) standIn() string {
	see := fmt.Sprintf(`import builtins
def opening(path, *args, real=open, **options):
    return real(%q if path == "/proc/self/status" else path, *args, **options)
builtins.open = opening
`, k.status)
	return fmt.Sprintf(`import os
SEE = %q
def become(uid, gid, groups, inheritable="0" * 16):
    lines = {"Uid:": [uid] * 4, "Gid:": [gid] * 4, "Groups:": groups,
             "CapInh:": [inheritable], "CapPrm:": ["0" * 16], "CapEff:": ["0" * 16], "CapAmb:": ["0" * 16], %q: ["7"]}
    with open(%q, "w") as status:
        for name, values in lines.items():
            print(name, *values, file=status)
def stand_in():
    exec(SEE)
    new = {}
    os.geteuid = lambda: 0
    os.setgroups = lambda groups: new.update(groups=groups)
    os.initgroups = lambda name, gid: new.update(groups=os.getgrouplist(name, gid))
    os.setgid = lambda gid: new.update(gid=gid)
    os.setuid = lambda uid: become(uid, **new)
`, see, k.lie, k.status)
}

// accountPython is what the Python of a script runs first here. It knows the
// account UID as ds, and every socket runs look. Without real, something stands
// in for root and for the change of the account.
func (k *sessionKey) accountPython(uid int, real bool) string {
	end := ""
	if !real {
		end = "stand_in()\n"
	}
	return fmt.Sprintf(`import os, pathlib, pwd, socket, subprocess
LOOK = %q
account, run, exists = pwd.getpwuid(%d), subprocess.run, pathlib.Path.exists
pwd.getpwnam = lambda name: account
pathlib.Path.exists = lambda self: str(self) == "/usr/bin/sudo" or exists(self)
class Socket:
    def __init__(self, *kind):
        pass
    def connect(self, path):
        run([LOOK], check=True)
        raise OSError("nothing listens")
    settimeout = close = lambda *_: None
socket.socket = Socket
`, k.look, uid) + k.standIn() + end
}

// fakes returns a folder with programs that stand in for the host's. Its sudo
// starts a program as the account uid, and runs look when that one asks for
// root's rights. The setpriv beside the folder changes no account.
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
	account, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		k.t.Fatal(err)
	}
	setpriv := k.program("setpriv", "#!/usr/bin/python3 -I\nimport grp, pwd, sys\n"+k.standIn()+`
end = sys.argv.index("--")
options, command = dict(word.partition("=")[::2] for word in sys.argv[1:end]), sys.argv[end + 1:]
uid, gid = options["--reuid"], options["--regid"]
uid = int(uid) if uid.isdigit() else pwd.getpwnam(uid).pw_uid
gid = int(gid) if gid.isdigit() else grp.getgrnam(gid).gr_gid
become(uid, gid, os.getgrouplist(pwd.getpwuid(uid).pw_name, gid) if "--init-groups" in options else [],
       "0" * 16 if options.get("--inh-caps") == "-all" else "1" * 16)
text = command.index("-c") + 1
command[text] = SEE + command[text]
os.execvp(command[0], command)
`)
	options := `"--init-groups", "--inh-caps=-all"`
	if real {
		// Like sudo, this leaves the inheritable capabilities.
		setpriv, options = "/usr/bin/setpriv", `"--init-groups"`
	}
	k.program("bin/sudo", fmt.Sprintf("#!/usr/bin/python3 -I\nimport os, subprocess, sys\n"+`
LOOK, SETPRIV, HOW = %q, %q, %q
if HOW == "refuses":
    sys.exit(1)
if sys.argv[1:] == ["-n", "true"]:
    subprocess.run([LOOK], check=True)
    sys.exit(0 if HOW == "may" else 1)
assert sys.argv[1:4] == ["-u", "ds", "-H"], sys.argv
# A login shell would look for sudo in the host's own folders.
command = ["-c" if word == "-lc" else word for word in sys.argv[4:]]
`, k.look, setpriv, k.sudo)+fmt.Sprintf(`os.execv(SETPRIV, ["setpriv", "--reuid=%s", "--regid=%s", %s, "--", *command])
`, account.Uid, account.Gid, options))
	ds := fmt.Sprintf(`-u\ ds) echo %s ;; -g\ ds) echo %s ;;`, account.Uid, account.Gid)
	if k.sudo == "no ds" {
		ds = `*\ ds) exit 1 ;;`
	}
	k.program("bin/id", "#!/bin/sh\ncase \"$*\" in "+ds+" *) echo 0 ;; esac\n")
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
` + k.standIn() + code, script, k.look}, args...)...)
}

// bash runs one function of script, for a host where sudo and python3 are the
// fakes.
func (k *sessionKey) bash(script string, uid int, real bool, function ...string) string {
	k.t.Helper()
	env := []string{"PATH=" + k.fakes(uid, real) + ":" + os.Getenv("PATH"), "REPO_ROOT=" + executionSubstrateRepoRoot}
	return k.run(env, append([]string{"bash", "-c", `set -euo pipefail; source "$1"; shift; "$@"`, "bash", script}, function...)...)
}

func because(before string) func(string) string {
	return func(reason string) string { return before + reason }
}

func always(answer string) func(string) string {
	return func(string) string { return answer }
}

// accountChange is a script that starts a program, or a process, as another
// account. start runs the script's own code for that and returns its answer.
// Without real, which needs root, something stands in for the change of the
// account. The program is look, or something that runs it.
type accountChange struct {
	name, script string
	start        func(k *sessionKey, script string, uid int, real bool) string
	// What start returns, and as whom look runs: uid, or the number here.
	answer string
	as     []int
	// What start returns when the step stops for reason. Nothing may run as the
	// other account then.
	refused func(reason string) string
	// What start returns when it is this that sudo lets ds do.
	sudo func(answer string) string
}

var accountChanges = []accountChange{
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
		refused: because("look  exited 1: "),
	},
	{
		name: "ES upgrade", script: "scripts/internal/remote_alpha_upgrade_es.py",
		start: func(k *sessionKey, script string, uid int, real bool) string {
			var env []string
			if !real {
				k.fakes(uid, real)
				env = []string{"PATH=" + k.dir + ":" + os.Getenv("PATH")}
			}
			return k.python(script, `
done = mod.run_as_es(uid, account.pw_gid, "a step", [look], 60)
print(done.returncode, done.stderr.strip())
`, env, strconv.Itoa(uid))
		},
		answer: "0", as: []int{0},
		refused: func(reason string) string {
			return "1 " + regexp.MustCompile(`the account \d+`).ReplaceAllString(reason, "ES's user")
		},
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
		refused: because("cannot run look: "),
	},
	{
		name: "Vault setup", script: "scripts/internal/vault_setup.py",
		start: func(k *sessionKey, script string, uid int, real bool) string {
			return k.python(script, `
if sys.argv[4] != "real":
    stand_in()
try:
    print(mod.as_account(account, lambda: subprocess.run([look]).returncode))
except mod.Failure as exc:
    print(exc)
`, nil, strconv.Itoa(uid), map[bool]string{true: "real", false: "stand-in"}[real])
		},
		answer: "0", as: []int{0},
		refused: because(""),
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
		sudo:    func(answer string) string { return "false " + answer + " false" },
	},
	{
		name: "AGS hardening", script: "scripts/internal/remote_alpha_harden_ags_service.sh",
		start: func(k *sessionKey, script string, uid int, real bool) string {
			return k.bash(script, uid, real, "remote_alpha_ags_hardening_passwordless_sudo_for_ds")
		},
		answer: "false", as: []int{0}, refused: always("unknown"), sudo: because(""),
	},
	{
		name: "ARS hardening", script: "scripts/internal/remote_alpha_harden_ars_service.sh",
		start: func(k *sessionKey, script string, uid int, real bool) string {
			return k.bash(script, uid, real, "remote_alpha_ars_hardening_passwordless_sudo_for_ds")
		},
		answer: "false", as: []int{0}, refused: always("unknown"), sudo: because(""),
	},
	{
		name: "EGS hardening", script: "scripts/internal/remote_alpha_harden_egs_service.sh",
		start: func(k *sessionKey, script string, uid int, real bool) string {
			return k.bash(script, uid, real, "remote_alpha_egs_hardening_passwordless_sudo_for_ds")
		},
		answer: "false", as: []int{0}, refused: always("unknown"), sudo: because(""),
	},
	{
		name: "ES config and TLS prep", script: "scripts/internal/remote_alpha_prepare_es_config_tls.sh",
		start: func(k *sessionKey, script string, uid int, real bool) string {
			return k.bash(script, uid, real, "remote_alpha_es_config_tls_prep_passwordless_sudo_for_ds")
		},
		answer: "false", as: []int{0}, refused: always("unknown"), sudo: because(""),
	},
	{
		name: "Vault and workload check, sudo", script: "scripts/internal/remote_alpha_vault_workload_auth_check.sh",
		start: func(k *sessionKey, script string, uid int, real bool) string {
			return k.bash(script, uid, real, "remote_alpha_vault_passwordless_sudo_for_ds")
		},
		answer: "false", as: []int{0}, refused: always("unknown"), sudo: because(""),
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
			k.requireFound(uid, "the key")

			// The answers come from the kernel's keyrings: they have no such
			// operation, no name may start with a dot, and KEYCTL_SET_REQKEY_KEYRING
			// sets the default again and returns the old one, 0.
			for _, other := range []struct{ old, new, reason string }{
				{"JOIN_SESSION_KEYRING = 1\n", "JOIN_SESSION_KEYRING = -1\n", "Operation not supported"},
				{"(JOIN_SESSION_KEYRING), None)", "(JOIN_SESSION_KEYRING), b\".a\")", "Operation not permitted"},
				{"JOIN_SESSION_KEYRING = 1\n", "JOIN_SESSION_KEYRING = 14\n", "the answer is 0, which is no keyring's number"},
			} {
				k.requireRefused(change, k.changed(change.script, other.old, other.new), uid, "cannot join a new session keyring: "+other.reason)
			}

			k.requireAnswer(change, filepath.Join(executionSubstrateRepoRoot, filepath.FromSlash(change.script)), uid, false, change.answer)
			want := strings.Repeat(fmt.Sprintf("as %d without the key\n", uid), len(change.as))
			if got := mustRead(t, k.seen); got != want {
				t.Errorf("what runs as the other account says %q, want %q", got, want)
			}
		})
	}
}

func (k *sessionKey) requireAnswer(change accountChange, script string, uid int, real bool, want string) {
	k.t.Helper()
	if got := change.start(k, script, uid, real); got != want {
		k.t.Errorf("the answer is %q, want %q", got, want)
	}
}

// requireRefused fails unless script stops for reason, before it runs anything
// as the other account.
func (k *sessionKey) requireRefused(change accountChange, script string, uid int, reason string) {
	k.t.Helper()
	k.requireAnswer(change, script, uid, false, change.refused(reason))
	k.requireNothingRan(reason)
}

func (k *sessionKey) requireNothingRan(reason string) {
	k.t.Helper()
	if got := mustRead(k.t, k.seen); got != "" {
		k.t.Errorf("%s: this ran: %q", reason, got)
	}
	k.clear()
}

// withCall returns a copy of a script with another system call in the place of
// the join.
func (k *sessionKey) withCall(script string, call int) string {
	k.t.Helper()
	return k.changed(script, `{("Linux", "x86_64"): 250, ("Linux", "aarch64"): 219}`, fmt.Sprintf(`{("Linux", "x86_64"): %[1]d, ("Linux", "aarch64"): %[1]d}`, call))
}

// Every failure of the join stops the script before the change of the account.
// "No such call" doesn't show that the kernel has no keyrings: a system-call
// filter can say so too. This test needs no kernel with keyrings.
func TestScriptsStartNoOtherAccountWithoutANewSessionKeyring(t *testing.T) {
	t.Parallel()
	for _, change := range accountChanges {
		t.Run(change.name, func(t *testing.T) {
			t.Parallel()
			k := newSessionKeyLook(t)
			for _, other := range []struct {
				call   int
				reason string
			}{
				// The kernel answers each number that it doesn't know in the same way.
				{99999, "Function not implemented"},
				{unix.SYS_FCHDIR, "Not a directory"},
				{unix.SYS_SCHED_YIELD, "the answer is 0, which is no keyring's number"},
			} {
				k.requireRefused(change, k.withCall(change.script, other.call), os.Getuid(), "cannot join a new session keyring: "+other.reason)
			}
		})
	}
}

// Nothing runs unless /proc/self/status says that the process has exactly the
// rights of the other account. This test needs no kernel with keyrings: the
// script has the number of its process for the number of a new one.
func TestScriptsStartNothingThatIsNotExactlyTheOtherAccount(t *testing.T) {
	t.Parallel()
	for _, change := range accountChanges {
		t.Run(change.name, func(t *testing.T) {
			t.Parallel()
			k := newSessionKeyLook(t)
			script, uid := k.withCall(change.script, unix.SYS_GETPID), os.Getuid()
			// An account whose group has another number, where there is one.
			if games, err := user.Lookup("games"); err == nil {
				uid, _ = strconv.Atoi(games.Uid)
			}
			for _, k.lie = range []string{"Uid:", "Gid:", "Groups:", "CapInh:", "CapPrm:", "CapEff:", "CapAmb:"} {
				k.requireRefused(change, script, uid, fmt.Sprintf("not exactly the account %d, but %s 7", uid, k.lie))
			}
			k.lie = ""
			k.requireAnswer(change, script, uid, false, change.answer)
			if got := strings.Count(mustRead(t, k.seen), fmt.Sprintf("as %d ", os.Getuid())); got != len(change.as) {
				t.Errorf("with nothing wrong %d programs ran, want %d", got, len(change.as))
			}
		})
	}
}

// Whether ds can become root without a password is known only when ds's program
// ran to its end.
func TestScriptsSayWhetherDsCanBecomeRoot(t *testing.T) {
	t.Parallel()
	for _, change := range accountChanges {
		if change.sudo == nil {
			continue
		}
		t.Run(change.name, func(t *testing.T) {
			t.Parallel()
			k := newSessionKeyLook(t)
			script := k.withCall(change.script, unix.SYS_GETPID)
			for _, test := range []struct{ sudo, want string }{{"", "false"}, {"may", "true"}, {"refuses", "unknown"}, {"no ds", "unknown"}} {
				if k.sudo = test.sudo; k.sudo == "no ds" && strings.HasPrefix(change.name, "runtime") {
					continue // TestRemoteAlphaRuntimeIdentityHelperRules has this.
				}
				k.requireAnswer(change, script, os.Getuid(), false, change.sudo(test.want))
			}
		})
	}
}

// inheritCapabilities makes two capabilities of root's inheritable for what this
// test starts, and returns what /proc/self/status says then. They lie in the two
// halves of the kernel's set. The thread of the test is locked.
func inheritCapabilities(t *testing.T) string {
	t.Helper()
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var sets [2]unix.CapUserData
	if err := unix.Capget(&header, &sets[0]); err != nil {
		t.Fatal(err)
	}
	sets[0].Inheritable = 1 << unix.CAP_DAC_OVERRIDE
	// A container can lack this one.
	sets[1].Inheritable = sets[1].Permitted & (1 << (unix.CAP_WAKE_ALARM - 32))
	if err := unix.Capset(&header, &sets[0]); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%08x%08x", sets[1].Inheritable, sets[0].Inheritable)
}

// What runs after a real change of the account has none of root's keys, and no
// capability that root's command was started with.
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
			inheritCapabilities(t)
			k.requireFound(65534, "the key and with a capability", "setpriv", "--reuid=65534", "--regid="+nobody.Gid, "--init-groups", "--")
			k.requireAnswer(change, filepath.Join(executionSubstrateRepoRoot, filepath.FromSlash(change.script)), 65534, true, change.answer)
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

// answersForTheKernel puts a system-call filter around this test and what it
// starts. It answers 0 to one call, or two, and doesn't make them. The thread is
// never unlocked, so it ends with the test.
func answersForTheKernel(t *testing.T, calls ...uint32) {
	t.Helper()
	const load, equal, answer = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, unix.BPF_RET | unix.BPF_K
	filter := []unix.SockFilter{
		{Code: load},
		{Code: equal, Jt: 1, K: calls[0]},
		{Code: equal, Jf: 1, K: calls[len(calls)-1]},
		{Code: answer, K: unix.SECCOMP_RET_ERRNO},
		{Code: answer, K: unix.SECCOMP_RET_ALLOW},
	}
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if err := unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&program)), 0, 0); err != nil {
		t.Fatal(err)
	}
}

// A system-call filter can answer 0 to a call that changes the account, and not
// make it. Nothing runs with what root has left then.
func TestScriptsStartNothingWithARightOfRootsAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root can run a program as another account")
	}
	t.Parallel()
	if _, err := user.LookupId("65534"); err != nil {
		t.Skipf("needs an account with the number 65534: %v", err)
	}
	for _, change := range accountChanges {
		for left, calls := range map[string][]uint32{
			"Uid: 0":    {unix.SYS_SETUID, unix.SYS_SETRESUID},
			"Gid: 0":    {unix.SYS_SETGID, unix.SYS_SETRESGID},
			"Groups: 0": {unix.SYS_SETGROUPS},
			"CapInh: ":  {unix.SYS_CAPSET},
		} {
			t.Run(change.name+"/"+left, func(t *testing.T) {
				t.Parallel()
				k := newSessionKeyLook(t)
				runtime.LockOSThread()
				inherited := inheritCapabilities(t)
				if left == "CapInh: " {
					left += inherited
				}
				// Only this thread gets the group 0, and no other one.
				if _, _, err := unix.RawSyscall(unix.SYS_SETGROUPS, 1, uintptr(unsafe.Pointer(new(uint32))), 0); err != 0 {
					t.Fatal(err)
				}
				// So a change of the user alone takes no capability away.
				const noSetuidFixup = 1 << 2
				if err := unix.Prctl(unix.PR_SET_SECUREBITS, noSetuidFixup, 0, 0, 0); err != nil {
					t.Fatal(err)
				}
				answersForTheKernel(t, calls...)
				// Root's other capabilities can follow in the answer.
				got, want := change.start(k, k.withCall(change.script, unix.SYS_GETPID), 65534, true), change.refused("not exactly the account 65534, but "+left)
				if !strings.HasPrefix(got, want) {
					t.Errorf("the answer is %q, want %q", got, want)
				}
				k.requireNothingRan(left)
			})
		}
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
	setpriv, refuses := filepath.Join(k.dir, "setpriv"), k.program("refuses", "#!/bin/sh\necho 'setpriv: setresuid failed' >&2\nexit 127\n")
	for _, test := range []struct{ name, setpriv, lie, program, want string }{
		{"an answer", setpriv, "", "#!/bin/sh\necho bad >&2\nexit 3\n", "3 b'bad\\n'"},
		{"setpriv refuses", refuses, "", "#!/bin/sh\nexit 0\n", "cannot run checker: setpriv: setresuid failed"},
		{"another group", setpriv, "Gid:", "#!/bin/sh\nexit 0\n", fmt.Sprintf("cannot run checker: not exactly the account %d, but Gid: 7", os.Getuid())},
		{"no such program", setpriv, "", "#!/nowhere\n", "cannot run checker: FileNotFoundError: [Errno 2] No such file or directory"},
		{"too much output", setpriv, "", "#!/bin/sh\nexec head -c 9000000 /dev/zero\n", "checker printed more than 4194304 bytes"},
	} {
		t.Run(test.name, func(t *testing.T) {
			k.lie = test.lie
			k.fakes(os.Getuid(), false)
			k.program("checker", test.program)
			got := k.python(filepath.Join(executionSubstrateRepoRoot, "scripts/internal/remote_alpha_upgrade_service.py"), inNewSessionKeyringElsewhere+`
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

// The SPIRE helper looks up the account before it starts anything as it.
func TestSPIREHelperNamesAMissingAccount(t *testing.T) {
	t.Parallel()
	k := newSessionKeyLook(t)
	got := k.python(filepath.Join(executionSubstrateRepoRoot, "scripts/internal/remote_alpha_spire_agent.py"), `
try:
    mod.Runner(mod.Layout(setpriv_bin=look, spire_user="no-such-account"), mod.Report("status", False)).run([look], spire=True, check=False)
except mod.CommandError as exc:
    print(str(exc).replace(look, "look"))
`, nil, strconv.Itoa(os.Getuid()))
	if want := "cannot run look as no-such-account: getpwnam(): name not found: 'no-such-account'"; got != want || mustRead(t, k.seen) != "" {
		t.Errorf("the answer is %q and %q ran, want %q and nothing", got, mustRead(t, k.seen), want)
	}
}
