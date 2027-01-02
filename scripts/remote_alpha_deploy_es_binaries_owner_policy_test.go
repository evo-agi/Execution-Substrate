package scripts_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	esapp "execution-substrate/es/app"
	esconfig "execution-substrate/es/config"
	"execution-substrate/es/controlstate/controlstatetest"
	"execution-substrate/es/ownerpolicy/ownerpolicytest"
	"execution-substrate/internal/testutil"
)

// An ES without an owner policy does not start, and the deployment has no
// automatic rollback. So it installs nothing on a host without one, and it can
// finish the way out: the first policy is installed while es.service is stopped,
// and the old ES does not start after that
// (.docs/system_overview/remote_supported_host_alpha.md).

// ownerPolicyHost is a deployment whose payload holds the ES of this tree, for
// a host with an es.json that this ES takes.
type ownerPolicyHost struct {
	esBinary []byte
	config   map[string]any
}

func newOwnerPolicyHost(t *testing.T) ownerPolicyHost {
	t.Helper()
	out := filepath.Join(t.TempDir(), "es")
	build := exec.Command("go", "build", "-o", out, "execution-substrate/cmd/es")
	build.Dir = executionSubstrateRepoRoot
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build es: %v\n%s", err, output)
	}
	esBinary, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return ownerPolicyHostWith(t, esBinary)
}

// ownerPolicyHostWith is such a deployment with another program in the place of
// ES.
func ownerPolicyHostWith(t *testing.T, esBinary []byte) ownerPolicyHost {
	t.Helper()
	var example map[string]any
	if err := json.Unmarshal([]byte(testutil.Read(t, ".examples/config/es.json")), &example); err != nil {
		t.Fatal(err)
	}
	return ownerPolicyHost{esBinary: esBinary, config: testutil.WithFreshSigningKeys(t, example)}
}

// fakeSetpriv is the setpriv of a fixture whose folder of fake commands is dir.
func fakeSetpriv(t *testing.T, f esBinaryDeploymentFixture, script string) {
	t.Helper()
	writeExecutable(t, filepath.Join(filepath.Dir(f.StateDir), "bin"), "setpriv", script)
}

// setprivSaw is what the fake setpriv of prepare writes about the process it
// is: ES's program gets nothing of root's, neither the environment nor the
// terminal, which the standard input and the session would give it.
const setprivSaw = ` | {'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'} in / with /dev/null, a session of its own` + "\n"

// The look at the account and the path of Python are long, so it names them.
const setprivSees = `import os, stat, sys
words = ["python" if word == sys.executable else "(the look)" if "/proc/self/status" in word else word for word in sys.argv[1:]]
own = {name: value for name, value in os.environ.items() if name in ("PATH", "LC_ALL") or name.startswith("REMOTE_ALPHA")}
null = stat.S_ISCHR(os.fstat(0).st_mode) and os.fstat(0).st_rdev == os.stat("/dev/null").st_rdev
print(" ".join(words), "|", dict(sorted(own.items())), "in", os.getcwd(), "with", "/dev/null," if null else "another input,",
      "a session of its own" if os.getsid(0) == os.getppid() else "the session of the check")
`

// fakeESUser makes the account that runs the test the host's account es, for the
// deployment's own Python. On a kernel without session keyrings (macOS, and the
// closed room in which a change is tried before its review) that Python gets a
// step that only becomes its arguments.
const fakeESUser = `#!%[1]s -I
import grp, os, pwd, sys
if sys.argv[1:3] != ["-I", "-"]:
    os.execv(%[1]q, [%[1]q, *sys.argv[1:]])
def no_keyrings():
    if sys.platform != "linux":
        return True
    import ctypes, errno
    number, get_id, of_this_session = {"x86_64": 250, "aarch64": 219}[os.uname().machine], 0, -3
    libc = ctypes.CDLL(None, use_errno=True)
    return libc.syscall(*map(ctypes.c_long, (number, get_id, of_this_session, 0))) < 0 and ctypes.get_errno() == errno.ENOSYS
source = sys.stdin.read()
if "IN_NEW_SESSION_KEYRING = " in source and no_keyrings():
    before, step = source.split('IN_NEW_SESSION_KEYRING = ', 1)
    _, step, after = step.split('"""', 2)
    source = before + 'IN_NEW_SESSION_KEYRING = "import os, sys; os.execvp(sys.argv[1], sys.argv[1:])"' + after
user, group, named_user, named_group = pwd.getpwuid(%[2]d), grp.getgrgid(%[3]d), pwd.getpwnam, grp.getgrnam
pwd.getpwnam = lambda name: user if name == "es" else named_user(name)
grp.getgrnam = lambda name: group if name == "es" else named_group(name)
sys.argv = sys.argv[2:]
exec(compile(source, "<stdin>", "exec"), {"__name__": "__main__"})
`

// prepare puts the payload's es and es.json in place. The fake setpriv keeps
// its arguments and what it sees in the file that prepare returns, and runs the
// command as this user, without the look at the account.
func (h ownerPolicyHost) prepare(t *testing.T, f esBinaryDeploymentFixture) (setprivLog string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.PayloadDir, "es"), h.esBinary, 0o755); err != nil {
		t.Fatal(err)
	}
	config, err := jsonRoundTrip(h.config)
	if err != nil {
		t.Fatal(err)
	}
	config["http"].(map[string]any)["bind_address"] = "127.0.0.1"
	config["http"].(map[string]any)["port"] = 8445
	config["state"] = map[string]any{"dir": f.StateDir}
	h.write(t, f, config)
	setprivLog = filepath.Join(filepath.Dir(f.StateDir), "setpriv.log")
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	writeExecutable(t, filepath.Join(filepath.Dir(f.StateDir), "bin"), "python3", fmt.Sprintf(fakeESUser, python, os.Getuid(), os.Getgid()))
	sees := filepath.Join(filepath.Dir(f.StateDir), "setpriv.py")
	if err := os.WriteFile(sees, []byte(setprivSees), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeSetpriv(t, f, fmt.Sprintf(`#!/bin/sh
%q -I %q "$@" >> %q
while [ "$1" != "--" ]; do shift; done
shift 7
exec "$@"
`, python, sees, setprivLog))
	return setprivLog
}

func (h ownerPolicyHost) write(t *testing.T, f esBinaryDeploymentFixture, config map[string]any) {
	t.Helper()
	encoded, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.ConfigPath, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
}

// stateDatabase is the path of the installation database, which the deployment
// knows by the same name.
func (f esBinaryDeploymentFixture) stateDatabase() string {
	return filepath.Join(f.StateDir, "es-state.sqlite3")
}

// replaceStateDatabase puts what write makes in the place of the installation
// database.
func replaceStateDatabase(t *testing.T, f esBinaryDeploymentFixture, write func(path string)) {
	t.Helper()
	path := f.stateDatabase()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	write(path)
}

// initStateDatabase makes an installation database in dir as es state init does,
// so without an owner policy.
func initStateDatabase(t *testing.T, dir string) {
	t.Helper()
	if _, err := esapp.InitState(context.Background(), esconfig.Config{State: esconfig.StateConfig{Dir: dir}}, 0); err != nil {
		t.Fatal(err)
	}
}

// installFirstOwnerPolicy installs revision 1 in the installation database in dir.
func installFirstOwnerPolicy(t *testing.T, dir string) {
	t.Helper()
	ownerpolicytest.Install(t, dir, ownerpolicytest.PermitEverything)
}

// withoutOwnerPolicy gives the host a new installation database, as es state init
// makes it.
func withoutOwnerPolicy(t *testing.T, f esBinaryDeploymentFixture) {
	t.Helper()
	replaceStateDatabase(t, f, func(string) { initStateDatabase(t, f.StateDir) })
}

// stateDatabaseSum names the bytes of the installation database, if it is a file.
func stateDatabaseSum(t *testing.T, f esBinaryDeploymentFixture) string {
	t.Helper()
	path := f.stateDatabase()
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return "no file"
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(readIfExists(path))))
}

// unknownFact is a rule that goes by a fact that this ES does not give, as one
// for a later ES would.
var unknownFact = ownerpolicytest.Rule("gpu", "context.gpu_count <= 1", "run")

const firstOwnerPolicyAdvice = `install the first owner policy as .docs/system_overview/configuration.md says, ES, "The owner policy"`

func TestRemoteAlphaESBinaryDeploymentNamesAMissingOwnerPolicy(t *testing.T) {
	t.Parallel()
	host := newOwnerPolicyHost(t)
	olderFormat := func(format int64) func(*testing.T, esBinaryDeploymentFixture) {
		return func(t *testing.T, f esBinaryDeploymentFixture) {
			replaceStateDatabase(t, f, func(path string) { controlstatetest.Write(t, path, format) })
		}
	}
	content := func(data []byte) func(*testing.T, esBinaryDeploymentFixture) {
		return func(t *testing.T, f esBinaryDeploymentFixture) {
			replaceStateDatabase(t, f, func(path string) {
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
	untaken := func(t *testing.T, f esBinaryDeploymentFixture) {
		withoutOwnerPolicy(t, f)
		ownerpolicytest.InstallUntaken(t, f.StateDir, unknownFact)
	}
	configured := func(change func(map[string]any)) func(*testing.T, esBinaryDeploymentFixture) {
		return func(t *testing.T, f esBinaryDeploymentFixture) {
			var config map[string]any
			if err := json.Unmarshal([]byte(readIfExists(f.ConfigPath)), &config); err != nil {
				t.Fatal(err)
			}
			change(config)
			host.write(t, f, config)
		}
	}
	// laterFormat is a database of the format after this ES's own.
	laterFormat := func(t *testing.T, f esBinaryDeploymentFixture) {
		database := []byte(readIfExists(f.stateDatabase()))
		database[63]++
		if err := os.WriteFile(f.stateDatabase(), database, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// opens is a host whose running ES has another file open than the database
	// that es.json names, or that one by another name.
	opens := func(prepare func(*testing.T, esBinaryDeploymentFixture), open func(f esBinaryDeploymentFixture) error) func(*testing.T, esBinaryDeploymentFixture) {
		return func(t *testing.T, f esBinaryDeploymentFixture) {
			if prepare != nil {
				prepare(t, f)
			}
			if err := os.Remove(f.ProcDatabasePath); err != nil {
				t.Fatal(err)
			}
			if err := open(f); err != nil {
				t.Fatal(err)
			}
		}
	}
	nothing := func(esBinaryDeploymentFixture) error { return nil }
	const holds = "es.service has <database> open, as an ES that started under an owner policy does"
	const runsWithout = "es.service runs and is not seen to have <database> open, so the check cannot tell whether the new ES would start, " +
		"and nothing is installed: run the check again. When it says the same: if the ES on this host is from before the installation database, leave es.json as that ES reads it, without state: " +
		`it moves only together with AGS and EGS (.docs/system_overview/remote_supported_host_alpha.md, "Remote ES Binary Deployment Surface", step 3); ` +
		"otherwise stop es.service only once the new es policy show says that this ES takes the policy, and check once more"
	const tooNew = "<database> has format 5, and the new ES reads formats up to 4, so it would not start, and nothing is installed: deploy an ES that reads it"
	const noPolicy = "<database> has no owner policy, so the new ES would not start, and nothing is installed: " + firstOwnerPolicyAdvice
	// Whether the database is there is the question of the blocker state_database.
	const notSeen = "the installation database was not seen, so the owner policy was not looked for"
	const notADatabase = "<database> is not an installation database, so the new ES would not start, and nothing is installed"
	for name, tc := range map[string]struct {
		host func(*testing.T, esBinaryDeploymentFixture)
		// state is the unit's ActiveState and SubState; empty is active/running.
		state string
		env   []string
		// classification and summary are of the check; summary starts with this
		// text, or ends with what follows "...".
		classification, summary string
		// blockers are the scopes of all blockers.
		blockers string
		// asked says that the payload's es policy show ran.
		asked bool
	}{
		"a running ES from before the record of decisions": {host: olderFormat(1), classification: "blocker", summary: noPolicy, blockers: "owner_policy"},
		"a running ES from before the run records":         {host: olderFormat(2), classification: "blocker", summary: noPolicy, blockers: "owner_policy"},
		"a running ES from before the owner policy":        {host: olderFormat(3), classification: "blocker", summary: noPolicy, blockers: "owner_policy"},
		"a stopped ES from before the owner policy": {host: olderFormat(3), state: "inactive/dead", classification: "blocker", summary: noPolicy,
			blockers: "service_posture owner_policy"},
		"no installation database": {host: func(t *testing.T, f esBinaryDeploymentFixture) { replaceStateDatabase(t, f, func(string) {}) },
			classification: "not_observed", summary: notSeen, blockers: "state_database"},
		"a file that is no database": {host: content(bytes.Repeat([]byte("not a database "), 100)), classification: "blocker", summary: notADatabase, blockers: "owner_policy"},
		"an empty file":              {host: content(nil), classification: "blocker", summary: notADatabase, blockers: "owner_policy"},
		"a database of another program": {host: func(t *testing.T, f esBinaryDeploymentFixture) {
			path := f.stateDatabase()
			other := []byte(readIfExists(path))
			other[71] ^= 1
			if err := os.WriteFile(path, other, 0o600); err != nil {
				t.Fatal(err)
			}
		}, classification: "blocker", summary: notADatabase, blockers: "owner_policy"},
		"a file with the header of a database and another first byte": {host: func(t *testing.T, f esBinaryDeploymentFixture) {
			other := []byte(readIfExists(f.stateDatabase()))
			other[0] ^= 1
			if err := os.WriteFile(f.stateDatabase(), other, 0o600); err != nil {
				t.Fatal(err)
			}
		}, classification: "blocker", summary: notADatabase, blockers: "owner_policy"},
		"a folder in its place": {host: func(t *testing.T, f esBinaryDeploymentFixture) {
			replaceStateDatabase(t, f, func(path string) {
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			})
		}, classification: "not_observed", summary: notSeen, blockers: "state_database"},
		"a pipe in its place": {host: func(t *testing.T, f esBinaryDeploymentFixture) {
			replaceStateDatabase(t, f, func(path string) {
				if err := syscall.Mkfifo(path, 0o600); err != nil {
					t.Fatal(err)
				}
			})
		}, classification: "not_observed", summary: notSeen, blockers: "state_database"},
		"a link in its place": {host: func(t *testing.T, f esBinaryDeploymentFixture) {
			path := f.stateDatabase()
			if err := os.Rename(path, path+".moved"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(path+".moved", path); err != nil {
				t.Fatal(err)
			}
		}, classification: "not_observed", summary: notSeen, blockers: "state_database"},
		"a database that cannot be read": {host: func(t *testing.T, f esBinaryDeploymentFixture) {
			if os.Geteuid() == 0 {
				t.Skip("root reads every file")
			}
			if err := os.Chmod(f.stateDatabase(), 0); err != nil {
				t.Fatal(err)
			}
		}, classification: "blocker", summary: "could not read <database>, so nothing is installed: Permission denied", blockers: "owner_policy"},
		"no state.dir": {host: configured(func(config map[string]any) { delete(config, "state") }),
			classification: "not_observed", summary: notSeen, blockers: "state_database"},
		"a state.dir that is no text": {host: configured(func(config map[string]any) { config["state"] = map[string]any{"dir": 1} }),
			classification: "not_observed", summary: notSeen, blockers: "state_database"},
		"an es.json that cannot be read": {host: func(t *testing.T, f esBinaryDeploymentFixture) {
			if err := os.WriteFile(f.ConfigPath, []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, classification: "not_observed", summary: notSeen, blockers: "runtime_config"},
		"no es.json": {host: func(t *testing.T, f esBinaryDeploymentFixture) {
			if err := os.Remove(f.ConfigPath); err != nil {
				t.Fatal(err)
			}
		}, classification: "not_observed", summary: notSeen, blockers: "runtime_config"},
		"a stopped ES and no payload": {host: func(t *testing.T, f esBinaryDeploymentFixture) {
			if err := os.Remove(filepath.Join(f.PayloadDir, "es")); err != nil {
				t.Fatal(err)
			}
		}, state: "inactive/dead", classification: "not_observed", summary: "no payload, so the owner policy was not looked for",
			blockers: "local_payload service_posture"},
		// A running ES holds its database, so nothing is asked.
		"a running ES with a policy": {classification: "pass", summary: holds},
		"a running ES that opened its database by another name": {host: opens(nil, func(f esBinaryDeploymentFixture) error {
			if err := os.Link(f.stateDatabase(), f.stateDatabase()+".other"); err != nil {
				return err
			}
			return os.Symlink(f.stateDatabase()+".other", f.ProcDatabasePath)
		}), classification: "pass", summary: holds},
		// A file can be closed between the look at the folder and the look at it.
		"a running ES that closes other files": {host: func(t *testing.T, f esBinaryDeploymentFixture) {
			for i := 10; i < 40; i++ {
				if err := os.Symlink("closed", filepath.Join(filepath.Dir(f.ProcDatabasePath), fmt.Sprint(i))); err != nil {
					t.Fatal(err)
				}
			}
		}, classification: "pass", summary: holds},
		// es state init makes a database of the newest format without a policy. An
		// ES that does not use it, such as one from before it, runs on beside it.
		"a running ES beside a database that never had a policy": {host: opens(withoutOwnerPolicy, nothing), classification: "blocker", summary: runsWithout, blockers: "owner_policy"},
		"a running ES beside a database with a policy":           {host: opens(nil, nothing), classification: "blocker", summary: runsWithout, blockers: "owner_policy"},
		"a running ES that holds a database no longer in place": {host: opens(nil, func(f esBinaryDeploymentFixture) error {
			if err := os.Rename(f.stateDatabase(), f.ProcDatabasePath); err != nil {
				return err
			}
			return os.WriteFile(f.stateDatabase(), []byte(readIfExists(f.ProcDatabasePath)), 0o600)
		}), classification: "blocker", summary: runsWithout, blockers: "owner_policy"},
		"a running unit without a main process": {env: []string{"REMOTE_ALPHA_TEST_SYSTEMCTL_MAIN_PID=0"},
			classification: "blocker", summary: runsWithout, blockers: "owner_policy"},
		"a running ES with a database of a later ES": {host: laterFormat, classification: "blocker", summary: tooNew, blockers: "owner_policy"},
		"a stopped ES with a database of a later ES": {host: laterFormat, state: "inactive/dead", classification: "blocker", summary: tooNew,
			blockers: "service_posture owner_policy"},
		"a stopped ES with a policy": {state: "inactive/dead", classification: "pass",
			summary: "es policy show: revision 1 of the owner policy of installation ", asked: true},
		"a failed ES with a policy": {state: "failed/failed", classification: "pass",
			summary: "es policy show: revision 1 of the owner policy of installation ", asked: true},
		"a stopped ES that never had a policy": {host: withoutOwnerPolicy, state: "inactive/dead", classification: "blocker",
			summary:  "the new ES would not start, so nothing is installed: es policy show: no owner policy is installed: make revision 1 with es policy draft -installation ",
			blockers: "service_posture owner_policy", asked: true},
		"a stopped ES that lacks a later revision": {host: func(t *testing.T, f esBinaryDeploymentFixture) {
			config := esconfig.Config{State: esconfig.StateConfig{Dir: f.StateDir}}
			if _, err := esapp.MarkStateRestored(context.Background(), config, 0, 2, [32]byte{1}); err != nil {
				t.Fatal(err)
			}
		}, state: "inactive/dead", classification: "blocker", summary: "...; the newest one installed, but this ES does not start under it: the newest owner policy in state.dir <state.dir> is revision 1, " +
			"and this installation has had revision 2: install the revisions after 1 again with es policy install",
			blockers: "service_posture owner_policy", asked: true},
		// The policy is the newest one, but a start of the new ES refuses it.
		"a stopped ES with rules that the new ES does not take": {host: untaken, state: "inactive/dead", classification: "blocker",
			summary: "...: install a revision that this ES takes with es policy install", blockers: "service_posture owner_policy", asked: true},
		"es policy show cannot run": {host: func(t *testing.T, f esBinaryDeploymentFixture) {
			fakeSetpriv(t, f, "#!/bin/sh\necho \"setpriv: $2 refused\" >&2\nexit 127\n")
		}, state: "inactive/dead", classification: "blocker", summary: fmt.Sprintf("the new es policy show could not run, so nothing is installed: setpriv: --regid=%d refused", os.Getgid()),
			blockers: "service_posture owner_policy"},
		"setpriv says too much": {host: func(t *testing.T, f esBinaryDeploymentFixture) {
			fakeSetpriv(t, f, "#!/bin/sh\nprintf 'setpriv: cut%0600d' 1 >&2\nexit 127\n")
		}, state: "inactive/dead", classification: "blocker", summary: "the new es policy show could not run, so nothing is installed: " + strings.Repeat("0", 599) + "1",
			blockers: "service_posture owner_policy"},
		"es policy show says nothing": {host: func(t *testing.T, f esBinaryDeploymentFixture) {
			fakeSetpriv(t, f, "#!/bin/sh\nexit 0\n")
		}, state: "inactive/dead", classification: "blocker", summary: "the new ES would not start, so nothing is installed: es policy show ended with 0",
			blockers: "service_posture owner_policy"},
		"es policy show names a policy and fails": {host: func(t *testing.T, f esBinaryDeploymentFixture) {
			fakeSetpriv(t, f, "#!/bin/sh\necho 'revision 1; the newest one installed, and this ES takes it' >&2\nexit 1\n")
		}, state: "inactive/dead", classification: "blocker", summary: "the new ES would not start, so nothing is installed: revision 1; the newest one",
			blockers: "service_posture owner_policy"},
		"es policy show says too much": {host: func(t *testing.T, f esBinaryDeploymentFixture) {
			fakeSetpriv(t, f, "#!/bin/sh\nprintf 'cut%0600d' 1 >&2\nexit 1\n")
		}, state: "inactive/dead", classification: "blocker", summary: "the new ES would not start, so nothing is installed: " + strings.Repeat("0", 599) + "1",
			blockers: "service_posture owner_policy"},
		"setpriv cannot be started": {host: func(t *testing.T, f esBinaryDeploymentFixture) {
			fakeSetpriv(t, f, "no program")
		}, state: "inactive/dead", classification: "blocker", summary: "the new es policy show could not run, so nothing is installed: OSError: [Errno 8] Exec format error",
			blockers: "service_posture owner_policy"},
		"no account es": {host: func(t *testing.T, f esBinaryDeploymentFixture) {
			bin := filepath.Join(filepath.Dir(f.StateDir), "bin", "python3")
			writeExecutable(t, filepath.Dir(bin), "python3", strings.Replace(mustRead(t, bin), `user if name == "es"`, `named_user("no-such-account") if name == "es"`, 1))
		}, state: "inactive/dead", classification: "blocker", summary: `the new es policy show could not run, so nothing is installed: "getpwnam(): name not found: 'no-such-account'"`,
			blockers: "service_posture owner_policy"},
		// systemd is about to start ES again, which would then hold its database.
		"an ES between two starts": {state: "activating/auto-restart", classification: "not_observed",
			summary: "es.service neither runs nor is stopped, so the owner policy was not looked for", blockers: "service_posture"},
		// The stopped unit is let through only when that is its one fault.
		"a stopped ES of another user": {state: "inactive/dead", env: []string{"REMOTE_ALPHA_TEST_SYSTEMCTL_USER=root"},
			classification: "pass", summary: "es policy show: revision 1 ", blockers: "service_posture", asked: true},
		"a running ES of another user": {env: []string{"REMOTE_ALPHA_TEST_SYSTEMCTL_USER=root"},
			classification: "pass", summary: holds, blockers: "service_posture"},
		// Apply starts nothing when it has nothing to install.
		"a stopped ES that is the new one": {host: func(t *testing.T, f esBinaryDeploymentFixture) {
			for payload, live := range map[string]string{"es": f.LiveESBinaryPath, "es-runtime-support": f.LiveRuntimePath} {
				if err := os.WriteFile(live, []byte(readIfExists(filepath.Join(f.PayloadDir, payload))), 0o755); err != nil {
					t.Fatal(err)
				}
			}
		}, state: "inactive/dead", classification: "pass", summary: "es policy show: revision 1 ", blockers: "service_posture", asked: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var fixture esBinaryDeploymentFixture
			var before, setprivLog string
			payload := runESBinaryDeploymentCheckOnlyWith(t, func(f esBinaryDeploymentFixture) []string {
				fixture, setprivLog = f, host.prepare(t, f)
				if tc.host != nil {
					tc.host(t, f)
				}
				before = stateDatabaseSum(t, f)
				env := tc.env
				if active, sub, ok := strings.Cut(tc.state, "/"); ok {
					env = append(env, "REMOTE_ALPHA_TEST_SYSTEMCTL_ACTIVE_STATE="+active, "REMOTE_ALPHA_TEST_SYSTEMCTL_SUB_STATE="+sub)
				}
				return env
			})
			if stateDatabaseSum(t, fixture) != before {
				t.Fatal("the check changed the installation database")
			}
			database := fixture.stateDatabase()
			status := nestedMap(t, nestedMap(t, payload, "validation"), "owner_policy")
			summary := fmt.Sprint(status["summary"])
			want := strings.NewReplacer("<database>", database, "<state.dir>", fixture.StateDir).Replace(tc.summary)
			ending, isEnding := strings.CutPrefix(want, "...")
			if status["classification"] != tc.classification || (isEnding && !strings.HasSuffix(summary, ending)) || (!isEnding && !strings.HasPrefix(summary, want)) {
				t.Fatalf("the check says %v, want %s: %s", status, tc.classification, want)
			}
			var scopes []string
			for _, blocker := range payload["blockers"].([]any) {
				blocker := blocker.(map[string]any)
				scopes = append(scopes, fmt.Sprint(blocker["scope"]))
				switch blocker["scope"] {
				case "owner_policy":
					if blocker["summary"] != summary {
						t.Fatalf("the blocker says %q, and the check %q", blocker["summary"], summary)
					}
				case "service_posture":
					if says := fmt.Sprint(blocker["summary"]); says != "service is not active/running: "+tc.state && len(tc.env) == 0 {
						t.Fatalf("the unit's blocker says %q", says)
					}
				}
			}
			if got := strings.Join(scopes, " "); got != tc.blockers || nestedMap(t, payload, "plan")["apply_ready"] != (tc.blockers == "") {
				t.Fatalf("the blockers are %q, want %q\n%v", got, tc.blockers, payload["blockers"])
			}
			wantAsked := "<missing>"
			if tc.asked {
				wantAsked = fmt.Sprintf("--reuid=%[1]d --regid=%[2]d --init-groups --inh-caps=-all --no-new-privs -- python -I -c (the look) %[1]d %[2]d ", os.Getuid(), os.Getgid()) + filepath.Join(fixture.PayloadDir, "es") + " policy show -config " + fixture.ConfigPath + setprivSaw
			}
			if got := readIfExists(setprivLog); got != wantAsked {
				t.Fatalf("setpriv ran as %q, want %q", got, wantAsked)
			}
			// A stopped unit that apply starts is a warning.
			warned := strings.Contains(fmt.Sprint(payload["warnings"]), "es.service is stopped, and apply starts it with the new ES")
			posture := nestedMap(t, nestedMap(t, payload, "validation"), "es_service_posture")
			if lets := tc.state != "" && tc.blockers == ""; warned != lets || (lets && (posture["classification"] != "warning" || len(posture["blockers"].([]any)) != 0)) {
				t.Fatalf("the unit is %v, the warnings are %v", posture, payload["warnings"])
			}
		})
	}
}

// Apply on a host without a policy, or with one that the new ES does not start
// under, installs and restarts nothing, also beside a running ES that does not use
// the database. After the first policy it starts the stopped unit with the new ES.
func TestRemoteAlphaESBinaryDeploymentAppliesOnceTheOwnerPolicyIsInstalled(t *testing.T) {
	t.Parallel()
	host := newOwnerPolicyHost(t)
	apply := func(t *testing.T, state func(f esBinaryDeploymentFixture)) esBinaryDeploymentApplyRun {
		return runESBinaryDeploymentApply(t, "", func(f esBinaryDeploymentFixture) []string {
			host.prepare(t, f)
			state(f)
			return []string{"REMOTE_ALPHA_TEST_STOPPED_UNTIL=" + filepath.Join(filepath.Dir(f.StateDir), "restarted")}
		})
	}
	without := apply(t, func(f esBinaryDeploymentFixture) {
		replaceStateDatabase(t, f, func(path string) { controlstatetest.Write(t, path, 3) })
	})
	if without.err == nil || without.summary["overall_classification"] != "blocker" || !strings.Contains(fmt.Sprint(without.summary["blockers"]), firstOwnerPolicyAdvice) ||
		readIfExists(without.fixture.MutationLogPath) != "<missing>" || readIfExists(without.fixture.LiveESBinaryPath) != "old es live binary\n" {
		t.Fatalf("apply without an owner policy: %v\n%s", without.err, without.output)
	}
	refused := apply(t, func(f esBinaryDeploymentFixture) {
		withoutOwnerPolicy(t, f)
		ownerpolicytest.InstallUntaken(t, f.StateDir, unknownFact)
	})
	if refused.err == nil || refused.summary["overall_classification"] != "blocker" || !strings.Contains(fmt.Sprint(refused.summary["blockers"]), "but this ES does not start under it") ||
		readIfExists(refused.fixture.MutationLogPath) != "<missing>" || readIfExists(refused.fixture.LiveESBinaryPath) != "old es live binary\n" {
		t.Fatalf("apply under rules that the new ES does not take: %v\n%s", refused.err, refused.output)
	}
	running := runESBinaryDeploymentApply(t, "", func(f esBinaryDeploymentFixture) []string {
		host.prepare(t, f)
		withoutOwnerPolicy(t, f)
		if err := os.Remove(f.ProcDatabasePath); err != nil {
			t.Fatal(err)
		}
		return nil
	})
	if running.err == nil || running.summary["overall_classification"] != "blocker" || !strings.Contains(fmt.Sprint(running.summary["blockers"]), "otherwise stop es.service only once the new es policy show says that this ES takes the policy, and check once more") ||
		readIfExists(running.fixture.MutationLogPath) != "<missing>" || readIfExists(running.fixture.LiveESBinaryPath) != "old es live binary\n" {
		t.Fatalf("apply beside a running ES without the database: %v\n%s", running.err, running.output)
	}
	with := apply(t, func(esBinaryDeploymentFixture) {})
	if with.err != nil || with.summary["overall_classification"] != "pass" || strings.Join(with.calls, "\n") != strings.Join(esBinaryDeploymentApplyCalls(1), "\n") ||
		readIfExists(with.fixture.LiveESBinaryPath) != string(host.esBinary) {
		t.Fatalf("apply with an owner policy: %v, calls %q\n%s", with.err, with.calls, with.output)
	}
}
