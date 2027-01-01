package scripts_test

// Tests for scripts/remote_alpha_user_identity.sh and its Python core
// scripts/internal/remote_alpha_user_identity.py.
//
// The box is a temporary directory tree with the box's file layout, owned
// by the test user; systemd is a small fake systemctl that records every call
// and can be told to fail a restart; openssl is the host's real openssl. The
// end-to-end test serves the minted identity through the real ES and AGS API
// handlers (es/api, ags/api) and through internal/callerauth, behind TLS
// configurations built the way es/app and ags/app build theirs, from the
// configs the helper edited and loaded with es/config and ags/config.
//
// Box modes need OpenSSL 3, as on the box; on a host whose /usr/bin/openssl
// is something else (macOS LibreSSL) those tests skip and say so. The caller
// request test runs everywhere, so running it on the Mac checks the caller
// side against LibreSSL. REMOTE_ALPHA_USER_IDENTITY_CALLER_PYTHON names
// another interpreter for the caller modes (for example a Python 3.9, the
// Mac's version); the default is /usr/bin/python3.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	agsapi "execution-substrate/ags/api"
	agsconfig "execution-substrate/ags/config"
	"execution-substrate/ags/publish"
	"execution-substrate/es/admission"
	esapi "execution-substrate/es/api"
	esconfig "execution-substrate/es/config"
	"execution-substrate/internal/callerauth"
	"execution-substrate/internal/testutil"
)

var userIdentityModule = filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_user_identity.py")

const userIdentityBootstrapCN = "Bootstrap Root CA Example"

// userIdentityDriver imports the helper from its path and runs main with a
// Layout built from a JSON file, prints the default Layout, or applies one
// allowlist change to a config file and prints the edited text. With
// --with-fault it first replaces one step of the helper with a failing one,
// for the failures a test cannot cause from outside. Test code only.
const userIdentityDriver = `import dataclasses, errno, importlib.util, json, os, signal, stat, sys
spec = importlib.util.spec_from_file_location("ra_user_identity", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)
if sys.argv[2] == "--with-fault":
    fault = sys.argv[3]
    if fault == "restore-writes-other-bytes":
        # The rollback's restore writes one byte more than it read.
        def restore(self):
            mod.atomic_write(self.path, self.old + b" ", stat.S_IMODE(self.st.st_mode), self.st.st_uid, self.st.st_gid)
        mod.FileState.restore = restore
    elif fault == "finish-replacement-fails":
        def finish_replacement(self):
            raise OSError(errno.EIO, "Input/output error", self.next_dir)
        mod.UserCA.finish_replacement = finish_replacement
    elif fault == "backup-fails":
        def backup(self, mode, name):
            raise OSError(errno.ENOSPC, "No space left on device", self.ca.backups_dir)
        mod.Box.backup = backup
    elif fault.startswith("write-fails="):
        # Every replacement of one box file fails, as on a read-only or
        # immutable file or directory; the file keeps its bytes.
        base, write = fault.split("=", 1)[1], mod.atomic_write
        def atomic_write(path, *args, **kwargs):
            if os.path.basename(path) == base:
                raise OSError(errno.EROFS, "Read-only file system", path)
            return write(path, *args, **kwargs)
        mod.atomic_write = atomic_write
    elif fault.startswith("restore-fails="):
        # The rollback cannot put one box file back.
        base, restore = fault.split("=", 1)[1], mod.FileState.restore
        def restore_or_fail(self):
            if os.path.basename(self.path) == base:
                raise OSError(errno.EIO, "Input/output error", self.path)
            return restore(self)
        mod.FileState.restore = restore_or_fail
    elif fault.startswith("exit-after-writes="):
        # The process dies, as by SIGKILL or a power cut, right after its
        # Nth replacement of a service file (the registry not counted).
        limit, write, count = int(fault.split("=", 1)[1]), mod.atomic_write, [0]
        def atomic_write(path, *args, **kwargs):
            write(path, *args, **kwargs)
            if os.path.basename(path) != "registry.json":
                count[0] += 1
                if count[0] == limit:
                    os._exit(137)
        mod.atomic_write = atomic_write
    elif fault == "exit-at-ca-build":
        # The process dies, as by SIGKILL or a power cut, as the new CA's
        # build starts, before it has written anything.
        def make_ca_material(r, L, directory):
            os._exit(137)
        mod.make_ca_material = make_ca_material
    elif fault.startswith("signal-after-writes="):
        # SIGTERM arrives right after the Nth replacement of a service file
        # (the registry not counted).
        limit, write, count = int(fault.split("=", 1)[1]), mod.atomic_write, [0]
        def atomic_write(path, *args, **kwargs):
            write(path, *args, **kwargs)
            if os.path.basename(path) != "registry.json":
                count[0] += 1
                if count[0] == limit:
                    os.kill(os.getpid(), signal.SIGTERM)
        mod.atomic_write = atomic_write
    elif fault.startswith("owned-by-another-uid="):
        # One box file reads as owned by the next UID; its directory and
        # mode stay as they are. A test that is not root cannot chown.
        base, read = fault.split("=", 1)[1], mod.read_regular_file
        def read_regular_file(path, limit):
            found = read(path, limit)
            if found is None or os.path.basename(path) != base:
                return found
            st = tuple(found[1])
            return found[0], os.stat_result(st[:4] + (st[4] + 1,) + st[5:])
        mod.read_regular_file = read_regular_file
    else:
        sys.exit("unknown fault " + fault)
    del sys.argv[2:4]
if sys.argv[2] == "--dump-layout":
    print(json.dumps(dataclasses.asdict(mod.Layout()), sort_keys=True))
    sys.exit(0)
if sys.argv[2] == "--restart-probe":
    layout = mod.Layout(**json.load(open(sys.argv[3])))
    runner = mod.Runner(layout)
    mod.restart_and_confirm(runner, sys.argv[4])
    sys.exit(0)
if sys.argv[2] == "--allow-refusal-probe":
    layout = mod.Layout(**json.load(open(sys.argv[3])))
    class FakeCA:
        retired = False
        cert = {"sha256": "ab" * 32, "not_after": mod.utc_now() + 3600}
        def exists(self):
            return True
        def load(self):
            return None
        def entry(self, name):
            return {"state": "active"}
        def unexpired(self, name):
            return True
        def pending_revocations(self):
            return []
    class FakeConfig:
        label = "ES"
        def covering(self, prefix):
            return None
        def binding_problem(self, namespace, sha):
            return "binds 'user' to another CA"
    class FakeFile:
        path = "/tmp/fake-client-ca.pem"
    class FakeBox:
        ags = FakeConfig()
        es = FakeConfig()
        files = {"ags_ca": FakeFile(), "es_ca": FakeFile()}
        def require_topology(self):
            return None
        def strays(self):
            return []
        def ca_state(self):
            return "installed"
    real_ca = mod.UserCA
    real_box = mod.Box
    mod.UserCA = lambda layout: FakeCA()
    mod.Box = lambda layout, ca: FakeBox()
    try:
        mod.mode_allow(mod.Runner(layout), mod.Report("allow", False), False, "claude")
    except mod.Refusal as exc:
        print(str(exc))
        sys.exit(0)
    finally:
        mod.UserCA = real_ca
        mod.Box = real_box
    sys.exit(1)
if sys.argv[2] == "--render-with-key":
    # A report that would carry private key text, rendered as text and as
    # JSON. No mode puts a key in a report; this reaches the last guard.
    rep = mod.Report("status", False)
    label = "PRIVATE " + "KEY"
    rep.facts["leak"] = "-----BEGIN %s-----\nMIIB\n-----END %s-----" % (label, label)
    rep.result = "ok"
    print(json.dumps([rep.render(False), rep.render(True)]))
    sys.exit(0)
if sys.argv[2] == "--set-prefixes-tampered":
    # A faulty array edit: the real one, then one more replacement in its
    # result, so the checks after the edit have something to catch.
    for fname in ("array_with_added", "array_with_removed"):
        def tampered(*args, _real=getattr(mod, fname)):
            return _real(*args).replace(sys.argv[5], sys.argv[6], 1)
        setattr(mod, fname, tampered)
    sys.argv[2] = "--set-prefixes"
if sys.argv[2] == "--set-prefixes":
    data = open(sys.argv[3], "rb").read()
    try:
        config = mod.ServiceConfig("T", mod.FileState(sys.argv[3], data, os.stat(sys.argv[3])))
        config.set_prefixes(json.loads(sys.argv[4]))
        print(json.dumps({"ok": True, "text": config.file.new.decode("utf-8")}))
    except (mod.Refusal, mod.Failure) as exc:
        print(json.dumps({"ok": False, "reason": str(exc)}))
    sys.exit(0)
sys.exit(mod.main(sys.argv[3:], mod.Layout(**json.load(open(sys.argv[2])))))
`

// The fake systemctl logs each call. show prints a running unit with the PID
// in <unit>.pid (100 at first); restart moves to a new PID. Markers in its
// directory: <unit>.fail-next-restart makes the next restart exit 1 once;
// <unit>.dead-after-next-restart makes the next restart succeed but leave
// the unit failed, once; <unit>.fail-restarts makes every restart exit 1;
// <unit>.flapping gives the unit a new PID at every show;
// <unit>.reloading-after-next-restart makes the next restart succeed and the
// show after it report active/reload with a main PID, once;
// <unit>.block-after-next-restart, which holds a path, lets the next restart
// succeed and then moves that file to <path>.aside and puts a directory in its
// place, once, so that a later rename onto the path fails. Starts of a unit are
// counted in <unit>.starts and the sixth refuses until reset-failed clears the
// count; <unit>.reset-failed-fails makes reset-failed fail with a sentinel.
const userIdentityFakeSystemctl = `#!/usr/bin/python3
import json, os, sys
STATE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(STATE, "systemctl.log"), "a") as fh:
    fh.write(json.dumps(sys.argv[1:]) + "\n")
cmd, unit = sys.argv[1], sys.argv[2]
pidfile = os.path.join(STATE, unit + ".pid")
pid = int(open(pidfile).read()) if os.path.exists(pidfile) else 100
def marker(name):
    return os.path.join(STATE, unit + "." + name)
def take(name):
    if os.path.exists(marker(name)):
        os.unlink(marker(name))
        return True
    return False
def write_pid(value):
    new = pidfile + ".new"
    with open(new, "w") as fh:
        fh.write(value)
    os.replace(new, pidfile)
starts_file = os.path.join(STATE, unit + ".starts")
def read_starts():
    if not os.path.exists(starts_file):
        return 0
    return int(open(starts_file).read())
def write_starts(value):
    new = starts_file + ".new"
    with open(new, "w") as fh:
        fh.write(str(value))
    os.replace(new, starts_file)
if cmd == "reset-failed":
    if os.path.exists(marker("reset-failed-fails")):
        print("reset-failed sentinel: Unit %s not loaded." % unit)
        print("reset-failed sentinel: Unit %s not loaded." % unit, file=sys.stderr)
        sys.exit(1)
    if os.path.exists(starts_file):
        os.unlink(starts_file)
    sys.exit(0)
if cmd == "restart":
    count = read_starts()
    if count >= 5:
        write_pid("0")
        print("Job for %s failed because start of the service was attempted too often." % unit, file=sys.stderr)
        sys.exit(1)
    write_starts(count + 1)
    if take("fail-next-restart") or os.path.exists(marker("fail-restarts")):
        write_pid("0")
        sys.exit(1)
    if take("dead-after-next-restart"):
        write_pid("0")
        sys.exit(0)
    if take("reloading-after-next-restart"):
        # Active with a main process, but not running: the next show says so.
        open(marker("reloading"), "w").close()
    write_pid(str(max(pid, 100) + 1))
    if os.path.exists(marker("block-after-next-restart")):
        blocked = open(marker("block-after-next-restart")).read()
        os.unlink(marker("block-after-next-restart"))
        os.rename(blocked, blocked + ".aside")
        os.mkdir(blocked)
        open(os.path.join(blocked, "blocker"), "w").close()
    sys.exit(0)
if cmd == "show":
    if pid and os.path.exists(marker("flapping")):
        pid += 1
        write_pid(str(pid))
    if pid and take("reloading"):
        print("ActiveState=active\nSubState=reload\nMainPID=%d\nLoadState=loaded" % pid)
    elif pid == 0:
        print("ActiveState=failed\nSubState=failed\nMainPID=0\nLoadState=loaded")
    else:
        print("ActiveState=active\nSubState=running\nMainPID=%d\nLoadState=loaded" % pid)
    sys.exit(0)
sys.exit(3)
`

type userIdentityBox struct {
	t         *testing.T
	root      string
	etc       string
	agsConfig string
	esConfig  string
	arsConfig string
	egsConfig string
	agsCA     string
	esCA      string
	userCADir string
	units     string
	layout    string
	callers   string
	lock      string
	extCAPEM  []byte
	extCA     *x509.Certificate
	extCAKey  *rsa.PrivateKey
	python    string
}

func requireUserIdentityOpenSSL3(t *testing.T) {
	t.Helper()
	cmd := exec.Command("/usr/bin/openssl", "version")
	cmd.Dir = t.TempDir()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("/usr/bin/openssl version: %v", err)
	}
	if !strings.HasPrefix(string(out), "OpenSSL 3.") {
		t.Skipf("box modes need OpenSSL 3 as on the box; /usr/bin/openssl is %s", strings.TrimSpace(string(out)))
	}
}

func userIdentityCallerPython() string {
	if p := os.Getenv("REMOTE_ALPHA_USER_IDENTITY_CALLER_PYTHON"); p != "" {
		return p
	}
	return "/usr/bin/python3"
}

// newUserIdentityBox builds a box tree: an external client CA installed in
// both client CA files, and AGS and ES configs from the repository examples
// pointing at them, with the box's allowlists.
func newUserIdentityBox(t *testing.T) *userIdentityBox {
	t.Helper()
	root := t.TempDir()
	etc := filepath.Join(root, "etc", "execution-substrate")
	b := &userIdentityBox{
		t:         t,
		root:      root,
		etc:       etc,
		agsConfig: filepath.Join(etc, "ags.json"),
		esConfig:  filepath.Join(etc, "es.json"),
		arsConfig: filepath.Join(etc, "ars.json"),
		egsConfig: filepath.Join(etc, "egs.json"),
		agsCA:     filepath.Join(etc, "tls", "external-client-auth-ca.pem"),
		esCA:      filepath.Join(etc, "es-tls", "server-client-ca.pem"),
		userCADir: filepath.Join(etc, "user-ca"),
		units:     filepath.Join(root, "units"),
		layout:    filepath.Join(root, "layout.json"),
		callers:   filepath.Join(root, "callers"),
		lock:      filepath.Join(root, "run", "execution-substrate-remote-alpha-user-identity.lock"),
		python:    userIdentityCallerPython(),
	}
	// The lock is where the box keeps it, under the fixture root, so the ES
	// upgrade run with --host-root root takes the same lock.
	for _, dir := range []string{filepath.Join(etc, "tls"), filepath.Join(etc, "es-tls"), b.units, filepath.Join(root, "run")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{filepath.Join(root, "etc"), etc} {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	b.extCA, b.extCAKey, b.extCAPEM = userIdentityTestCA(t, "Remote Alpha External Client Auth CA")
	writeUserIdentityFile(t, b.agsCA, b.extCAPEM, 0o640)
	writeUserIdentityFile(t, b.esCA, b.extCAPEM, 0o640)
	// The box's AGS, an older build, still lists the one-segment "operator";
	// AGS and ES from ES PR #38 on refuse such a prefix at startup, and the flow
	// test loads these configs into today's AGS and ES, so the fixture uses two
	// segments. The helper leaves every other entry as it is either way.
	b.writeConfig("ags", b.agsConfig, b.agsCA, []string{"operator/local", "service/release-bot"})
	b.writeConfig("es", b.esConfig, b.esCA, []string{"operator/local", "service/release-bot"})
	// ARS and EGS, which allow checks for any use of the client CA files.
	for _, other := range []struct{ example, path string }{{"ars", b.arsConfig}, {"egs", b.egsConfig}} {
		writeUserIdentityFile(t, other.path, mustReadUserIdentityFile(t, filepath.Join(executionSubstrateRepoRoot, ".examples", "config", other.example+".json")), 0o640)
	}
	writeUserIdentityFile(t, filepath.Join(b.units, "systemctl"), []byte(userIdentityFakeSystemctl), 0o755)
	refused := 0
	if os.Geteuid() == 0 {
		refused = -1
	}
	b.writeLayout(map[string]any{
		"required_euid":         os.Geteuid(),
		"box_owner_uid":         os.Geteuid(),
		"ags_config":            b.agsConfig,
		"es_config":             b.esConfig,
		"ags_client_ca":         b.agsCA,
		"es_client_ca":          b.esCA,
		"other_service_configs": []string{b.arsConfig, b.egsConfig},
		"user_ca_dir":           b.userCADir,
		"lock_path":             b.lock,
		"systemctl_bin":         filepath.Join(b.units, "systemctl"),
		"settle_seconds":        0.05,
		"caller_root":           b.callers,
		"refused_caller_euid":   refused,
	})
	return b
}

func (b *userIdentityBox) writeLayout(fields map[string]any) {
	data, err := json.Marshal(fields)
	if err != nil {
		b.t.Fatal(err)
	}
	writeUserIdentityFile(b.t, b.layout, data, 0o600)
}

func (b *userIdentityBox) layoutFields() map[string]any {
	var fields map[string]any
	if err := json.Unmarshal(mustReadUserIdentityFile(b.t, b.layout), &fields); err != nil {
		b.t.Fatal(err)
	}
	return fields
}

func (b *userIdentityBox) writeConfig(example, path, clientCA string, prefixes []string) {
	b.t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(mustReadUserIdentityFile(b.t, filepath.Join(executionSubstrateRepoRoot, ".examples", "config", example+".json")), &doc); err != nil {
		b.t.Fatal(err)
	}
	// The examples carry known keys, which AGS and ES refuse at startup.
	testutil.WithFreshSigningKeys(b.t, doc)
	doc["tls"].(map[string]any)["client_ca_file"] = clientCA
	doc["authorization"].(map[string]any)["allowed_spiffe_path_prefixes"] = prefixes
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		b.t.Fatal(err)
	}
	writeUserIdentityFile(b.t, path, append(data, '\n'), 0o640)
}

// withFreshKeysInText swaps every signing key in text, an example AGS or ES
// config, for one generated for this test, keeping every other byte, so a test
// of a byte-exact edit can still load the result in the service's loader.
func withFreshKeysInText(t *testing.T, text string) string {
	t.Helper()
	var old, fresh map[string]any
	if err := json.Unmarshal([]byte(text), &old); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(text), &fresh); err != nil {
		t.Fatal(err)
	}
	testutil.WithFreshSigningKeys(t, fresh)
	swap := func(was, now map[string]any, field string) {
		before, _ := was[field].(string)
		after, _ := now[field].(string)
		if before == "" || after == "" {
			t.Fatalf("withFreshKeysInText: no %s", field)
		}
		text = strings.ReplaceAll(text, `"`+before+`"`, `"`+after+`"`)
	}
	if signer, ok := old["signer"].(map[string]any); ok {
		swap(signer, fresh["signer"].(map[string]any), "public_key_hex")
	}
	if verification, ok := old["verification"].(map[string]any); ok {
		for name, entry := range verification {
			swap(entry.(map[string]any), fresh["verification"].(map[string]any)[name].(map[string]any), "public_key_hex")
		}
	}
	return text
}

type userIdentityRun struct {
	code   int
	stdout string
	stderr string
	doc    map[string]any
}

func (r userIdentityRun) result() string {
	if r.doc == nil {
		return ""
	}
	s, _ := r.doc["result"].(string)
	return s
}

func (r userIdentityRun) message() string {
	if r.doc == nil {
		return ""
	}
	s, _ := r.doc["message"].(string)
	return s
}

func (r userIdentityRun) fact(name string) string {
	if r.doc == nil {
		return ""
	}
	facts, _ := r.doc["facts"].(map[string]any)
	s, _ := facts[name].(string)
	return s
}

func (r userIdentityRun) String() string {
	return fmt.Sprintf("exit %d\nstdout:\n%s\nstderr:\n%s", r.code, r.stdout, r.stderr)
}

func (b *userIdentityBox) runWith(python string, args ...string) userIdentityRun {
	b.t.Helper()
	return b.runDriver(python, []string{b.layout}, args...)
}

// boxWithFault runs a box mode with one step of the helper replaced by a
// failing one (see userIdentityDriver).
func (b *userIdentityBox) boxWithFault(fault string, args ...string) userIdentityRun {
	b.t.Helper()
	return b.runDriver("/usr/bin/python3", []string{"--with-fault", fault, b.layout}, append(args, "--json")...)
}

func (b *userIdentityBox) runDriver(python string, lead []string, args ...string) userIdentityRun {
	b.t.Helper()
	argv := append(append([]string{"-I", "-B", "-c", userIdentityDriver, userIdentityModule}, lead...), args...)
	cmd := exec.Command(python, argv...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Dir = b.root
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	run := userIdentityRun{stdout: stdout.String(), stderr: stderr.String()}
	if err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			b.t.Fatalf("run %v: %v", args, err)
		}
		run.code = exitErr.ExitCode()
	}
	if strings.Contains(run.stdout+run.stderr, "PRIVATE KEY") {
		b.t.Fatalf("helper output carries private key text:\n%s", run)
	}
	for _, arg := range args {
		// Exit 2 is a usage error and 137 a fault's simulated kill: neither
		// prints a report.
		if arg == "--json" && !((run.code == 2 || run.code == 137) && run.stdout == "") {
			var doc map[string]any
			if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
				b.t.Fatalf("run %v printed no JSON report: %v\n%s", args, err, run)
			}
			run.doc = doc
		}
	}
	return run
}

// box runs a box mode with /usr/bin/python3, the box's interpreter.
func (b *userIdentityBox) box(args ...string) userIdentityRun {
	b.t.Helper()
	return b.runWith("/usr/bin/python3", append(args, "--json")...)
}

// caller runs a caller mode with the caller interpreter.
func (b *userIdentityBox) caller(args ...string) userIdentityRun {
	b.t.Helper()
	return b.runWith(b.python, append(args, "--json")...)
}

func (b *userIdentityBox) mustOK(run userIdentityRun, what string) userIdentityRun {
	b.t.Helper()
	if run.code != 0 || (run.result() != "ok" && run.result() != "planned") {
		b.t.Fatalf("%s: want ok\n%s", what, run)
	}
	return run
}

func (b *userIdentityBox) callerDir(name string) string {
	return filepath.Join(b.callers, name)
}

// mint runs init-ca (if needed), request, issue and install for name and
// returns the issued certificate path on the "box".
func (b *userIdentityBox) mint(name string) string {
	b.t.Helper()
	if _, err := os.Lstat(b.userCADir); os.IsNotExist(err) {
		b.mustOK(b.box("init-ca", "--apply"), "init-ca")
	}
	b.mustOK(b.caller("request", "--name", name), "request")
	csr := filepath.Join(b.root, name+".csr")
	writeUserIdentityFile(b.t, csr, mustReadUserIdentityFile(b.t, filepath.Join(b.callerDir(name), "request.csr")), 0o644)
	out := filepath.Join(b.root, name+".crt")
	b.mustOK(b.box("issue", "--name", name, "--csr", csr, "--out", out, "--apply"), "issue")
	return out
}

func (b *userIdentityBox) systemctlCalls() []string {
	data, err := os.ReadFile(filepath.Join(b.units, "systemctl.log"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		b.t.Fatal(err)
	}
	// The fake systemctl may be writing its next line while a test polls:
	// read only lines that end in a newline.
	text := string(data)
	if i := strings.LastIndexByte(text, '\n'); i >= 0 {
		text = text[:i]
	} else {
		text = ""
	}
	var calls []string
	for _, line := range strings.Split(text, "\n") {
		if line == "" {
			continue
		}
		var argv []string
		if err := json.Unmarshal([]byte(line), &argv); err != nil {
			b.t.Fatal(err)
		}
		calls = append(calls, strings.Join(argv[:2], " "))
	}
	return calls
}

func (b *userIdentityBox) restarts() []string {
	var out []string
	for _, call := range b.systemctlCalls() {
		if strings.HasPrefix(call, "restart ") {
			out = append(out, strings.TrimPrefix(call, "restart "))
		}
	}
	return out
}

func (b *userIdentityBox) clearSystemctlLog() {
	_ = os.Remove(filepath.Join(b.units, "systemctl.log"))
}

func (b *userIdentityBox) seedStartCount(unit string, count int) {
	b.t.Helper()
	writeUserIdentityFile(b.t, filepath.Join(b.units, unit+".starts"), []byte(strconv.Itoa(count)), 0o644)
}

// requireResetFailedDirectlyBeforeRestarts checks that every restart call is
// directly preceded by reset-failed for the same unit.
func (b *userIdentityBox) requireResetFailedDirectlyBeforeRestarts() {
	b.t.Helper()
	calls := b.systemctlCalls()
	restarts := 0
	for i, call := range calls {
		fields := strings.Fields(call)
		if len(fields) != 2 || fields[0] != "restart" {
			continue
		}
		restarts++
		if i == 0 || calls[i-1] != "reset-failed "+fields[1] {
			b.t.Fatalf("restart %q was not directly preceded by reset-failed for its unit: %v", call, calls)
		}
	}
	if restarts == 0 {
		b.t.Fatalf("the run made no restart calls: %v", calls)
	}
}

func (b *userIdentityBox) marker(unit, name string) {
	writeUserIdentityFile(b.t, filepath.Join(b.units, unit+"."+name), nil, 0o644)
}

// blockRegistryAfterRestart makes the registry impossible to replace right
// after unit's next successful restart; unblockRegistry puts it back.
func (b *userIdentityBox) blockRegistryAfterRestart(unit string) {
	writeUserIdentityFile(b.t, filepath.Join(b.units, unit+".block-after-next-restart"), []byte(b.registryPath()), 0o644)
}

func (b *userIdentityBox) unblockRegistry() {
	b.t.Helper()
	path := b.registryPath()
	if err := os.Remove(filepath.Join(path, "blocker")); err != nil {
		b.t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		b.t.Fatal(err)
	}
	if err := os.Rename(path+".aside", path); err != nil {
		b.t.Fatal(err)
	}
}

func (b *userIdentityBox) registryPath() string {
	return filepath.Join(b.userCADir, "registry.json")
}

// registryState reads the registry state of name.
func (b *userIdentityBox) registryState(name string) string {
	b.t.Helper()
	var registry struct {
		Names map[string]struct {
			State string `json:"state"`
		} `json:"names"`
	}
	if err := json.Unmarshal(mustReadUserIdentityFile(b.t, b.registryPath()), &registry); err != nil {
		b.t.Fatal(err)
	}
	return registry.Names[name].State
}

// pendingRestarts reads the units the registry lists as still to restart
// for name, joined with commas.
func (b *userIdentityBox) pendingRestarts(name string) string {
	b.t.Helper()
	var registry struct {
		Names map[string]struct {
			PendingRestarts []string `json:"pending_restarts"`
		} `json:"names"`
	}
	if err := json.Unmarshal(mustReadUserIdentityFile(b.t, b.registryPath()), &registry); err != nil {
		b.t.Fatal(err)
	}
	return strings.Join(registry.Names[name].PendingRestarts, ",")
}

// snapshot records every entry under the box's /etc/execution-substrate:
// type, mode, owner and content digest.
func (b *userIdentityBox) snapshot() map[string]string {
	b.t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(b.etc, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		st := info.Sys().(*syscall.Stat_t)
		value := fmt.Sprintf("%v %d:%d", info.Mode(), st.Uid, st.Gid)
		if info.Mode().IsRegular() {
			sum := sha256.Sum256(mustReadUserIdentityFile(b.t, path))
			value += " " + hex.EncodeToString(sum[:])
		}
		rel, _ := filepath.Rel(b.etc, path)
		out[rel] = value
		return nil
	})
	if err != nil {
		b.t.Fatal(err)
	}
	return out
}

func requireSameUserIdentitySnapshot(t *testing.T, before, after map[string]string, what string) {
	t.Helper()
	var diffs []string
	for path, value := range before {
		if after[path] != value {
			diffs = append(diffs, fmt.Sprintf("%s: %q -> %q", path, value, after[path]))
		}
	}
	for path, value := range after {
		if _, ok := before[path]; !ok {
			diffs = append(diffs, fmt.Sprintf("%s: new %q", path, value))
		}
	}
	sort.Strings(diffs)
	if len(diffs) > 0 {
		t.Fatalf("%s changed the box:\n%s", what, strings.Join(diffs, "\n"))
	}
}

// withoutUserIdentityBackups drops the entries inside user-ca/backups.
func withoutUserIdentityBackups(snapshot map[string]string) map[string]string {
	out := map[string]string{}
	prefix := filepath.Join("user-ca", "backups") + string(filepath.Separator)
	for path, value := range snapshot {
		if !strings.HasPrefix(path, prefix) {
			out[path] = value
		}
	}
	return out
}

func writeUserIdentityFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func mustReadUserIdentityFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func userIdentityTestCA(t *testing.T, cn string) (*x509.Certificate, *rsa.PrivateKey, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(30 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func userIdentityServerCert(t *testing.T, ca *x509.Certificate, caKey *rsa.PrivateKey) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "server.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func parseUserIdentityPEMCert(t *testing.T, data []byte) *x509.Certificate {
	t.Helper()
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("not exactly one PEM certificate:\n%s", data)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// ---------------------------------------------------------------------------
// Real ES and AGS handlers behind the box's TLS shape

type userIdentityESStub struct {
	t *testing.T
}

func (s userIdentityESStub) Health(context.Context) admission.HealthSnapshot {
	return admission.HealthSnapshot{}
}

func (s userIdentityESStub) ProducerContract(context.Context) admission.ProducerContractDeclaration {
	return admission.ProducerContractDeclaration{}
}

func (s userIdentityESStub) unexpected(op string) *admission.Error {
	s.t.Errorf("ES %s must not be reached by the identity check", op)
	return &admission.Error{Status: http.StatusInternalServerError, Code: "unexpected", Message: op}
}

func (s userIdentityESStub) Prepare(context.Context, admission.PrepareRequest) (admission.PrepareResult, *admission.Error) {
	return admission.PrepareResult{}, s.unexpected("prepare")
}

func (s userIdentityESStub) Submit(context.Context, admission.PrepareRequest) (admission.SubmitResult, *admission.Error) {
	return admission.SubmitResult{}, s.unexpected("submit")
}

func (s userIdentityESStub) RefuseRequest(_ context.Context, operation string, _ *admission.Error) *admission.Error {
	return s.unexpected(operation + " with a body ES cannot read")
}

func (s userIdentityESStub) Status(context.Context, string) (admission.ExecutionStatusResult, *admission.Error) {
	return admission.ExecutionStatusResult{}, s.unexpected("status")
}

func (s userIdentityESStub) Logs(context.Context, string) (admission.ExecutionLogsResult, *admission.Error) {
	return admission.ExecutionLogsResult{}, s.unexpected("logs")
}

func (s userIdentityESStub) LogsAllowingIncomplete(context.Context, string) (admission.ExecutionLogsResult, *admission.Error) {
	return admission.ExecutionLogsResult{}, s.unexpected("logs")
}

func (s userIdentityESStub) Result(context.Context, string) (admission.ExecutionResultBundle, *admission.Error) {
	return admission.ExecutionResultBundle{}, s.unexpected("result")
}

func (s userIdentityESStub) Cancel(context.Context, string) (admission.ExecutionCancelResult, *admission.Error) {
	return admission.ExecutionCancelResult{}, s.unexpected("cancel")
}

type userIdentityAGSStub struct {
	publishCalls *atomic.Int32
}

func (s userIdentityAGSStub) Health(context.Context) publish.HealthSnapshot {
	return publish.HealthSnapshot{}
}

func (s userIdentityAGSStub) Publish(context.Context, publish.CallerIdentity, publish.PublishRequest) (publish.PublishResult, *publish.Error) {
	s.publishCalls.Add(1)
	return publish.PublishResult{}, &publish.Error{Status: http.StatusInternalServerError, Code: "unexpected", Message: "publish reached"}
}

type userIdentityServers struct {
	es           *httptest.Server
	ags          *httptest.Server
	whoami       *httptest.Server
	publishCalls atomic.Int32
}

func (s *userIdentityServers) Close() {
	s.es.Close()
	s.ags.Close()
	s.whoami.Close()
}

// serverTLS is the TLS configuration es/app and ags/app build: the client
// CA file read once, verified client certificates required.
func userIdentityServerTLS(t *testing.T, cert tls.Certificate, clientCAFile string) *tls.Config {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(mustReadUserIdentityFile(t, clientCAFile)) {
		t.Fatalf("no certificates in %s", clientCAFile)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}
}

// startUserIdentityServers loads the box configs with the services' own
// loaders, as a restart would, and serves the real handlers.
func startUserIdentityServers(t *testing.T, b *userIdentityBox, cert tls.Certificate) *userIdentityServers {
	t.Helper()
	esCfg, err := esconfig.Load(b.esConfig)
	if err != nil {
		t.Fatalf("es/config refuses the edited es.json: %v", err)
	}
	agsCfg, err := agsconfig.Load(b.agsConfig)
	if err != nil {
		t.Fatalf("ags/config refuses the edited ags.json: %v", err)
	}
	esIssuers, err := esCfg.Security.ParsedNamespaceIssuers()
	if err != nil {
		t.Fatal(err)
	}
	agsIssuers, err := agsCfg.Security.ParsedNamespaceIssuers()
	if err != nil {
		t.Fatal(err)
	}
	s := &userIdentityServers{}
	started := func() bool { return true }
	// ES serves as es/app serves it: callerauth.NewListener does each
	// connection's TLS handshake, and callerauth.ConnContext hands the
	// connection to the API, which reads its caller from that connection
	// only. A server Go's TLS listener starts gives the API no caller.
	s.es = httptest.NewUnstartedServer(esapi.NewServer(userIdentityESStub{t: t}, esCfg.Security.BootstrapIssuerCommonName, esCfg.Authorization.AllowedSPIFFEPathPrefixes, started, esIssuers...).Handler())
	s.es.Config.ConnContext = callerauth.ConnContext
	esListener, err := callerauth.NewListener(s.es.Listener, userIdentityServerTLS(t, cert, esCfg.TLS.ClientCAFile), s.es.Config)
	if err != nil {
		t.Fatal(err)
	}
	s.es.Listener = esListener
	s.es.Start()
	s.es.URL = "https://" + esListener.Addr().String()
	s.ags = httptest.NewUnstartedServer(agsapi.NewServer(userIdentityAGSStub{publishCalls: &s.publishCalls}, agsCfg.Security.BootstrapIssuerCommonName, agsCfg.Authorization.AllowedSPIFFEPathPrefixes, started, agsIssuers...).Handler())
	s.ags.TLS = userIdentityServerTLS(t, cert, agsCfg.TLS.ClientCAFile)
	s.ags.StartTLS()
	authenticator := callerauth.NewAuthenticator(esCfg.Security.BootstrapIssuerCommonName).WithNamespaceIssuers(esIssuers...)
	s.whoami = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if caller, ok := authenticator.Authenticate(w, r); ok {
			_, _ = io.WriteString(w, caller.ID().String())
		}
	}))
	s.whoami.TLS = userIdentityServerTLS(t, cert, esCfg.TLS.ClientCAFile)
	s.whoami.StartTLS()
	return s
}

// whoami calls the callerauth server with a Go client holding the caller's
// key and certificate.
func userIdentityWhoami(t *testing.T, s *userIdentityServers, serverCA []byte, certFile, keyFile string) (string, error) {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("Go cannot load the caller key pair: %v", err)
	}
	return userIdentityGet(s.whoami.URL, serverCA, pair)
}

// userIdentityGet calls GET url with a Go client holding pair and returns
// "<status> <body>".
func userIdentityGet(target string, serverCA []byte, pair tls.Certificate) (string, error) {
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(serverCA)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{pair}}}, Timeout: 60 * time.Second}
	defer client.CloseIdleConnections()
	resp, err := client.Get(target)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return fmt.Sprintf("%d %s", resp.StatusCode, body), nil
}

// userIdentityAGSPublishStatus posts an empty body to AGS publish with a Go
// client holding pair and returns the status code.
func userIdentityAGSPublishStatus(t *testing.T, agsURL string, serverCA []byte, pair tls.Certificate) int {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(serverCA)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{pair}}}, Timeout: 60 * time.Second}
	defer client.CloseIdleConnections()
	resp, err := client.Post(agsURL+"/v1/artifacts:publish", "application/json", strings.NewReader(""))
	if err != nil {
		t.Fatalf("AGS publish: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// userCASignedPair signs a client certificate for spiffe://execution.internal/
// <path> with the box's user CA key, as someone holding a copy of that key
// could, and returns it with its key.
func (b *userIdentityBox) userCASignedPair(path string) tls.Certificate {
	b.t.Helper()
	ca := parseUserIdentityPEMCert(b.t, mustReadUserIdentityFile(b.t, filepath.Join(b.userCADir, "ca-cert.pem")))
	keyBlock, _ := pem.Decode(mustReadUserIdentityFile(b.t, filepath.Join(b.userCADir, "ca-key.pem")))
	caKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		b.t.Fatal(err)
	}
	return b.signedPair(ca, caKey, path)
}

// extCASignedPair signs a client certificate for spiffe://execution.internal/
// <path> with the box's external client CA, as the operator's certificate
// is, and returns it with its key.
func (b *userIdentityBox) extCASignedPair(path string) tls.Certificate {
	b.t.Helper()
	return b.signedPair(b.extCA, b.extCAKey, path)
}

func (b *userIdentityBox) signedPair(ca *x509.Certificate, caKey any, path string) tls.Certificate {
	b.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.t.Fatal(err)
	}
	uri, _ := url.Parse("spiffe://execution.internal/" + path)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "forged"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true, URIs: []*url.URL{uri},
	}, ca, &key.PublicKey, caKey)
	if err != nil {
		b.t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// userCASHA256 is the SHA-256 of the box's user CA certificate, as
// security.namespace_issuers names it.
func (b *userIdentityBox) userCASHA256() string {
	b.t.Helper()
	sum := sha256.Sum256(parseUserIdentityPEMCert(b.t, mustReadUserIdentityFile(b.t, filepath.Join(b.userCADir, "ca-cert.pem"))).Raw)
	return hex.EncodeToString(sum[:])
}

// withUserBinding is a config text from writeConfig with the user CA's
// namespace binding added the way allow adds it.
func withUserBinding(text, sha string) string {
	return strings.Replace(text, `"bootstrap_issuer_common_name": "`+userIdentityBootstrapCN+`"`+"\n",
		`"bootstrap_issuer_common_name": "`+userIdentityBootstrapCN+`",`+"\n"+`    "namespace_issuers": [{"path_prefix": "user", "issuer_certificate_sha256": "`+sha+`"}]`+"\n", 1)
}

func (b *userIdentityBox) checkOutcome(name, service, serverURL string) userIdentityRun {
	b.t.Helper()
	return b.caller("check", "--name", name, "--url", serverURL, "--service", service)
}

// ---------------------------------------------------------------------------
// Tests

// TestUserIdentityFlowThroughRealESAndAGSHandlers mints user/claude, allows
// it, and calls the real ES and AGS handlers with it; then revokes it and
// removes the user CA, and checks each step's effect on those handlers.
func TestUserIdentityFlowThroughRealESAndAGSHandlers(t *testing.T) {
	t.Parallel()
	requireUserIdentityOpenSSL3(t)
	b := newUserIdentityBox(t)
	originalAGS := mustReadUserIdentityFile(t, b.agsConfig)
	originalES := mustReadUserIdentityFile(t, b.esConfig)

	serverCA, serverCAKey, serverCAPEM := userIdentityTestCA(t, "Remote Alpha Server CA")
	serverCert := userIdentityServerCert(t, serverCA, serverCAKey)
	serverCAFile := filepath.Join(b.root, "server-ca.pem")
	writeUserIdentityFile(t, serverCAFile, serverCAPEM, 0o644)

	issued := b.mint("claude")
	before := b.snapshot()
	install := b.mustOK(b.caller("install", "--name", "claude", "--cert", issued, "--server-ca", serverCAFile), "install")
	if install.fact("spiffe_id") != "spiffe://execution.internal/user/claude" {
		t.Fatalf("install reports %q", install.fact("spiffe_id"))
	}
	requireSameUserIdentitySnapshot(t, before, b.snapshot(), "install (a caller mode)")
	certFile := filepath.Join(b.callerDir("claude"), "cert.pem")
	keyFile := filepath.Join(b.callerDir("claude"), "key.pem")

	// Before allow: the services do not trust the user CA at all.
	servers := startUserIdentityServers(t, b, serverCert)
	for _, service := range []struct{ name, url string }{{"es", servers.es.URL}, {"ags", servers.ags.URL}} {
		run := b.checkOutcome("claude", service.name, service.url)
		if run.code != 1 || run.fact("outcome") != "client_certificate_refused" {
			t.Fatalf("check %s before allow: want client_certificate_refused\n%s", service.name, run)
		}
	}
	if got, err := userIdentityWhoami(t, servers, serverCAPEM, certFile, keyFile); err == nil {
		t.Fatalf("callerauth server accepted the user certificate before allow: %s", got)
	}
	servers.Close()

	// allow without --apply changes nothing.
	before = b.snapshot()
	plan := b.mustOK(b.box("allow", "--name", "claude"), "allow plan")
	if plan.result() != "planned" {
		t.Fatalf("allow without --apply: %s", plan)
	}
	requireSameUserIdentitySnapshot(t, before, b.snapshot(), "allow without --apply")
	if len(b.restarts()) != 0 {
		t.Fatalf("allow without --apply restarted %v", b.restarts())
	}

	b.mustOK(b.box("allow", "--name", "claude", "--apply"), "allow")
	if got := strings.Join(b.restarts(), ","); got != "ags.service,es.service" {
		t.Fatalf("allow restarted %q, want ags.service then es.service", got)
	}
	agsCA := mustReadUserIdentityFile(t, b.agsCA)
	if !bytes.Equal(agsCA, mustReadUserIdentityFile(t, b.esCA)) {
		t.Fatal("allow left the two client CA files different")
	}
	userCAPEM := mustReadUserIdentityFile(t, filepath.Join(b.userCADir, "ca-cert.pem"))
	if !bytes.Equal(agsCA, append(append([]byte(nil), b.extCAPEM...), userCAPEM...)) {
		t.Fatal("allow did not append exactly the user CA after the external client CA")
	}
	for _, f := range []struct {
		path string
		mode os.FileMode
	}{{b.agsCA, 0o640}, {b.esCA, 0o640}, {b.agsConfig, 0o640}, {b.esConfig, 0o640}} {
		info, err := os.Stat(f.path)
		if err != nil || info.Mode().Perm() != f.mode {
			t.Fatalf("%s mode after allow: %v %v", f.path, info.Mode(), err)
		}
	}
	for _, f := range []struct {
		path     string
		original []byte
		last     string
	}{{b.agsConfig, originalAGS, `"service/release-bot"`}, {b.esConfig, originalES, `"service/release-bot"`}} {
		want := strings.Replace(withUserBinding(string(f.original), b.userCASHA256()), "      "+f.last+"\n", "      "+f.last+",\n      \"user/claude\"\n", 1)
		if got := string(mustReadUserIdentityFile(t, f.path)); got != want {
			t.Fatalf("%s after allow is not the original with the namespace binding and one allowlist line added:\n%s", f.path, got)
		}
	}
	// A second allow has nothing to do.
	b.clearSystemctlLog()
	again := b.mustOK(b.box("allow", "--name", "claude", "--apply"), "second allow")
	if !strings.Contains(again.message(), "nothing to do") || len(b.restarts()) != 0 {
		t.Fatalf("second allow: %s, restarts %v", again, b.restarts())
	}

	servers = startUserIdentityServers(t, b, serverCert)
	es := b.checkOutcome("claude", "es", servers.es.URL)
	if es.code != 0 || es.fact("outcome") != "authorized" {
		t.Fatalf("check es after allow:\n%s", es)
	}
	ags := b.checkOutcome("claude", "ags", servers.ags.URL)
	if ags.code != 0 || ags.fact("outcome") != "authorized" {
		t.Fatalf("check ags after allow:\n%s", ags)
	}
	if n := servers.publishCalls.Load(); n != 0 {
		t.Fatalf("the AGS check reached the publish service %d times; it must stop at the body decode", n)
	}
	got, err := userIdentityWhoami(t, servers, serverCAPEM, certFile, keyFile)
	if err != nil || got != "200 spiffe://execution.internal/user/claude" {
		t.Fatalf("callerauth identity after allow: %q %v", got, err)
	}
	// The binding allow wrote holds the user CA to user/: a certificate its
	// key signs for the operator or the Control Plane is refused before
	// authorization by both real handlers, though both allowlists name them.
	for _, path := range []string{"operator/local", "service/release-bot"} {
		forged := b.userCASignedPair(path)
		for _, target := range []string{servers.es.URL + "/v1/executions:contract", servers.whoami.URL} {
			if got, err := userIdentityGet(target, serverCAPEM, forged); err != nil || got != "401 Authenticated caller identity required" {
				t.Fatalf("user CA certificate for %s at %s: %q %v", path, target, got, err)
			}
		}
		if code := userIdentityAGSPublishStatus(t, servers.ags.URL, serverCAPEM, forged); code != http.StatusUnauthorized {
			t.Fatalf("user CA certificate for %s at AGS publish: %d", path, code)
		}
	}
	servers.Close()

	// revoke: authenticated but no longer allowed.
	b.mustOK(b.box("revoke", "--name", "claude", "--apply"), "revoke")
	servers = startUserIdentityServers(t, b, serverCert)
	for _, service := range []struct{ name, url string }{{"es", servers.es.URL}, {"ags", servers.ags.URL}} {
		run := b.checkOutcome("claude", service.name, service.url)
		if run.code != 1 || run.fact("outcome") != "not_allowed" {
			t.Fatalf("check %s after revoke: want not_allowed\n%s", service.name, run)
		}
	}
	servers.Close()
	for _, f := range []struct {
		path     string
		original []byte
	}{{b.agsConfig, originalAGS}, {b.esConfig, originalES}} {
		if got := string(mustReadUserIdentityFile(t, f.path)); got != withUserBinding(string(f.original), b.userCASHA256()) {
			t.Fatalf("%s after revoke is not the original with only the namespace binding added:\n%s", f.path, got)
		}
	}

	// revoke --remove-ca: back to the external client CA alone.
	b.mustOK(b.box("revoke", "--name", "claude", "--remove-ca", "--apply"), "revoke --remove-ca")
	if !bytes.Equal(mustReadUserIdentityFile(t, b.agsCA), b.extCAPEM) || !bytes.Equal(mustReadUserIdentityFile(t, b.esCA), b.extCAPEM) {
		t.Fatal("revoke --remove-ca did not restore the external client CA bytes")
	}
	if !bytes.Equal(mustReadUserIdentityFile(t, b.agsConfig), originalAGS) || !bytes.Equal(mustReadUserIdentityFile(t, b.esConfig), originalES) {
		t.Fatal("revoke --remove-ca did not restore the original config bytes")
	}
	servers = startUserIdentityServers(t, b, serverCert)
	defer servers.Close()
	run := b.checkOutcome("claude", "es", servers.es.URL)
	if run.fact("outcome") != "client_certificate_refused" {
		t.Fatalf("check after --remove-ca: %s", run)
	}

	// --remove-ca retired the CA: nothing is issued or allowed under it.
	b.mustOK(b.caller("request", "--name", "claude", "--renew"), "request --renew")
	csr := filepath.Join(b.root, "claude-again.csr")
	writeUserIdentityFile(t, csr, mustReadUserIdentityFile(t, filepath.Join(b.callerDir("claude"), "pending", "request.csr")), 0o644)
	for _, args := range [][]string{
		{"issue", "--name", "claude", "--csr", csr, "--out", filepath.Join(b.root, "again.crt"), "--apply"},
		{"allow", "--name", "claude", "--apply"},
	} {
		run := b.box(args...)
		if run.code != 1 || run.result() != "refused" || !strings.Contains(run.message(), "retired by revoke --remove-ca") {
			t.Fatalf("%v under a retired CA: %s", args, run)
		}
	}

	var registry map[string]any
	if err := json.Unmarshal(mustReadUserIdentityFile(t, filepath.Join(b.userCADir, "registry.json")), &registry); err != nil {
		t.Fatal(err)
	}
	entry := registry["names"].(map[string]any)["claude"].(map[string]any)
	if entry["state"] != "revoked" || entry["spiffe_id"] != "spiffe://execution.internal/user/claude" {
		t.Fatalf("registry entry: %v", entry)
	}
	// revoke records the name revoked before it changes AGS and ES, then the
	// change with its backup; revoke --remove-ca on the revoked name records
	// only its change.
	var events []string
	for _, e := range registry["events"].([]any) {
		event := e.(map[string]any)
		events = append(events, event["mode"].(string)+":"+event["detail"].(string))
	}
	issuedSerial, _ := entry["certificates"].([]any)[0].(map[string]any)["serial"].(string)
	want := "init-ca:created the user CA,issue:serial " + issuedSerial + ",allow:user CA installed," +
		"revoke:marked revoked,revoke:service files updated,revoke:retired the user CA,revoke:user CA removed"
	if got := strings.Join(events, ","); got != want {
		t.Fatalf("registry events %q, want %q", got, want)
	}
}

// TestUserIdentityCertificatesMeetTheProfileInGo reads the user CA and a
// leaf with Go's x509 package, verifies the leaf for client auth the way the
// services do, and proves the CA's name constraint binds: a certificate the
// same CA key signs for another trust domain fails verification.
func TestUserIdentityCertificatesMeetTheProfileInGo(t *testing.T) {
	// This test times init-ca and issue to bound the certificates' validity.
	requireUserIdentityOpenSSL3(t)
	b := newUserIdentityBox(t)
	caStart := time.Now()
	b.mustOK(b.box("init-ca", "--apply"), "init-ca")
	caEnd := time.Now()
	issued := b.mint("claude")
	leafEnd := time.Now()
	ca := parseUserIdentityPEMCert(t, mustReadUserIdentityFile(t, filepath.Join(b.userCADir, "ca-cert.pem")))
	leaf := parseUserIdentityPEMCert(t, mustReadUserIdentityFile(t, issued))

	if !ca.IsCA || !ca.BasicConstraintsValid || ca.MaxPathLen != 0 || !ca.MaxPathLenZero {
		t.Fatalf("CA constraints: IsCA %v pathlen %d zero %v", ca.IsCA, ca.MaxPathLen, ca.MaxPathLenZero)
	}
	// clientAuth only: Go and OpenSSL refuse a chain to this CA for any
	// other purpose, such as a server certificate.
	if ca.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign || len(ca.ExtKeyUsage) != 1 ||
		ca.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(ca.UnknownExtKeyUsage) != 0 {
		t.Fatalf("CA usages: %v %v", ca.KeyUsage, ca.ExtKeyUsage)
	}
	if !ca.PermittedDNSDomainsCritical || strings.Join(ca.PermittedURIDomains, ",") != "execution.internal" ||
		len(ca.PermittedDNSDomains)+len(ca.ExcludedURIDomains)+len(ca.PermittedEmailAddresses)+len(ca.PermittedIPRanges) != 0 {
		t.Fatalf("CA name constraints: critical %v URIs %v", ca.PermittedDNSDomainsCritical, ca.PermittedURIDomains)
	}
	if ca.Subject.CommonName != "Execution Substrate Remote Alpha User CA" || ca.Subject.CommonName == userIdentityBootstrapCN {
		t.Fatalf("CA subject %v", ca.Subject)
	}
	if key, ok := ca.PublicKey.(*rsa.PublicKey); !ok || key.N.BitLen() != 3072 {
		t.Fatal("CA key is not RSA-3072")
	}
	if ca.SignatureAlgorithm != x509.SHA256WithRSA {
		t.Fatalf("CA signature %v", ca.SignatureAlgorithm)
	}
	requireUserIdentityValidity(t, "CA", ca, 400, caStart, caEnd)

	if leaf.IsCA || !leaf.BasicConstraintsValid || leaf.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Fatalf("leaf constraints: IsCA %v usage %v", leaf.IsCA, leaf.KeyUsage)
	}
	if len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(leaf.UnknownExtKeyUsage) != 0 {
		t.Fatalf("leaf EKU %v", leaf.ExtKeyUsage)
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != "spiffe://execution.internal/user/claude" ||
		len(leaf.DNSNames)+len(leaf.EmailAddresses)+len(leaf.IPAddresses) != 0 {
		t.Fatalf("leaf SANs: %v %v %v %v", leaf.URIs, leaf.DNSNames, leaf.EmailAddresses, leaf.IPAddresses)
	}
	if leaf.Subject.String() != "CN=claude" || !bytes.Equal(leaf.RawIssuer, ca.RawSubject) {
		t.Fatalf("leaf subject %v issuer %v", leaf.Subject, leaf.Issuer)
	}
	requireUserIdentityValidity(t, "leaf", leaf, 90, caEnd, leafEnd)
	if leaf.SerialNumber.BitLen() != 127 {
		t.Fatalf("leaf serial has %d bits, want 127", leaf.SerialNumber.BitLen())
	}
	if !bytes.Equal(leaf.AuthorityKeyId, ca.SubjectKeyId) || len(leaf.SubjectKeyId) == 0 {
		t.Fatal("leaf key identifiers do not chain to the CA")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("Go does not verify the leaf for client auth: %v", err)
	}
	caller, err := callerauth.CallerFromConnectionState(&tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf, ca}}}, time.Now())
	if err != nil || caller.ID().String() != "spiffe://execution.internal/user/claude" {
		t.Fatalf("callerauth reads %v, %v", caller.ID(), err)
	}

	// The same CA key signing an ID in another trust domain: Go refuses it.
	keyBlock, _ := pem.Decode(mustReadUserIdentityFile(t, filepath.Join(b.userCADir, "ca-key.pem")))
	caKeyAny, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	foreignKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	foreignURI, _ := url.Parse("spiffe://other.example/user/claude")
	foreignDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "claude"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true, URIs: []*url.URL{foreignURI},
	}, ca, &foreignKey.PublicKey, caKeyAny)
	if err != nil {
		t.Fatal(err)
	}
	foreign, _ := x509.ParseCertificate(foreignDER)
	if _, err := foreign.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("the user CA's name constraint did not stop a certificate for another trust domain")
	}
}

// requireUserIdentityValidity requires cert to run for days from the moment
// openssl signed it, between start and end. openssl req -x509 -days and
// openssl x509 -req -days read the clock once for notBefore and again for
// notAfter, so a certificate signed across a second boundary runs a second
// longer than its days (Sonnet re-check 12, R12-7); both reads fall inside
// the run, to the second, and the second is not earlier than the first.
func requireUserIdentityValidity(t *testing.T, what string, cert *x509.Certificate, days int, start, end time.Time) {
	t.Helper()
	first, last := start.UTC().Truncate(time.Second), end.UTC().Truncate(time.Second)
	notAfterRead := cert.NotAfter.Add(-time.Duration(days) * 24 * time.Hour)
	if cert.NotBefore.Before(first) || notAfterRead.Before(cert.NotBefore) || notAfterRead.After(last) {
		t.Fatalf("%s valid %v to %v: want notBefore, and notAfter less %d days, in that order between %v and %v",
			what, cert.NotBefore, cert.NotAfter, days, first, last)
	}
}

// TestUserIdentityApplyRollsBackToTheExactBytes makes each restart step fail
// in turn and requires the four service files, their modes and the registry
// to come back exactly, with the units that were restarted restarted again.
func TestUserIdentityApplyRollsBackToTheExactBytes(t *testing.T) {
	t.Parallel()
	requireUserIdentityOpenSSL3(t)
	cases := []struct {
		name         string
		unit, marker string
		wantRestarts string
		wantResult   string
		wantMessage  string
	}{
		{"AGS restart fails", "ags.service", "fail-next-restart", "ags.service,ags.service", "failed", "rolled back"},
		{"AGS dies after restart", "ags.service", "dead-after-next-restart", "ags.service,ags.service", "failed", "rolled back"},
		{"ES restart fails", "es.service", "fail-next-restart", "ags.service,es.service,ags.service,es.service", "failed", "rolled back"},
		{"ES dies after restart", "es.service", "dead-after-next-restart", "ags.service,es.service,ags.service,es.service", "failed", "rolled back"},
		{"ES is active but not running after restart", "es.service", "reloading-after-next-restart", "ags.service,es.service,ags.service,es.service", "failed", "es.service is active/reload after restart"},
		{"ES keeps changing PID", "es.service", "flapping", "ags.service,es.service,ags.service,es.service", "failed", "rollback incomplete"},
		{"ES never restarts", "es.service", "fail-restarts", "ags.service,es.service,ags.service,es.service", "failed", "rollback incomplete"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := newUserIdentityBox(t)
			b.mint("claude")
			before := b.snapshot()
			b.clearSystemctlLog()
			b.marker(tc.unit, tc.marker)
			run := b.box("allow", "--name", "claude", "--apply")
			if run.code != 1 || run.result() != tc.wantResult || !strings.Contains(run.message(), tc.wantMessage) {
				t.Fatalf("want %s with %q\n%s", tc.wantResult, tc.wantMessage, run)
			}
			// This allow adds the namespace binding, which an AGS or ES
			// older than it refuses at startup: the message says so.
			if !strings.Contains(run.message(), `unknown field "namespace_issuers"`) || !strings.Contains(run.message(), "redeploy AGS and ES from trunk_dev before allow") {
				t.Fatalf("a failed allow that added the binding does not name the old-build cause\n%s", run)
			}
			if got := strings.Join(b.restarts(), ","); got != tc.wantRestarts {
				t.Fatalf("restarts %q, want %q", got, tc.wantRestarts)
			}
			// The only new entries are the backup directory and its files.
			requireSameUserIdentitySnapshot(t, withoutUserIdentityBackups(before), withoutUserIdentityBackups(b.snapshot()), "a rolled-back allow")
		})
	}

	t.Run("revoke that fails keeps the removal and finishes when run again", func(t *testing.T) {
		t.Parallel()
		b := newUserIdentityBox(t)
		b.mint("claude")
		b.mustOK(b.box("allow", "--name", "claude", "--apply"), "allow")
		b.clearSystemctlLog()
		b.marker("es.service", "dead-after-next-restart")
		run := b.box("revoke", "--name", "claude", "--apply")
		if run.code != 1 || run.result() != "failed" || !strings.Contains(run.message(), "the revocation is not complete") ||
			!strings.Contains(run.message(), "nothing was put back") || !strings.Contains(run.message(), "run revoke again") {
			t.Fatalf("failed revoke: %s", run)
		}
		if got := strings.Join(b.restarts(), ","); got != "ags.service,es.service" {
			t.Fatalf("restarts %q, want each unit once and no rollback", got)
		}
		// Revoke is forward-only: the removal stays on disk, so ES starts
		// without the name whenever it starts.
		for _, path := range []string{b.agsConfig, b.esConfig} {
			if strings.Contains(string(mustReadUserIdentityFile(t, path)), `"user/claude"`) {
				t.Fatalf("%s still allows user/claude after a failed revoke", path)
			}
		}
		if got := b.registryState("claude"); got != "revoked" {
			t.Fatalf("registry state %q after a failed revoke, want revoked", got)
		}
		if got := b.pendingRestarts("claude"); got != "es.service" {
			t.Fatalf("pending restarts %q, want es.service", got)
		}
		status := b.box("status")
		if status.result() != "attention" || !strings.Contains(status.stdout, "es.service did not confirm a restart without it; run revoke again to finish") {
			t.Fatalf("status after a failed revoke does not show the unfinished restart:\n%s", status)
		}
		if again := b.box("allow", "--name", "claude", "--apply"); again.code != 1 || !strings.Contains(again.message(), "revoke") {
			t.Fatalf("allow after a failed revoke: %s", again)
		}
		// Running revoke again restarts only what is left and clears it.
		b.clearSystemctlLog()
		b.mustOK(b.box("revoke", "--name", "claude", "--apply"), "revoke again")
		if got := strings.Join(b.restarts(), ","); got != "es.service" {
			t.Fatalf("restarts on the second revoke %q, want es.service", got)
		}
		if got := b.pendingRestarts("claude"); got != "" {
			t.Fatalf("pending restarts %q after the second revoke, want none", got)
		}
		if final := b.box("revoke", "--name", "claude", "--apply"); final.code != 0 || !strings.Contains(final.message(), "nothing to do") {
			t.Fatalf("third revoke: %s", final)
		}
	})

	t.Run("allow whose registry save fails is rolled back", func(t *testing.T) {
		t.Parallel()
		b := newUserIdentityBox(t)
		b.mint("claude")
		before := b.snapshot()
		b.clearSystemctlLog()
		b.blockRegistryAfterRestart("es.service")
		run := b.box("allow", "--name", "claude", "--apply")
		if run.code != 1 || run.result() != "failed" || !strings.Contains(run.message(), "could not save") ||
			!strings.Contains(run.message(), "rolled back") {
			t.Fatalf("allow with a failing registry save: %s", run)
		}
		if got := strings.Join(b.restarts(), ","); got != "ags.service,es.service,ags.service,es.service" {
			t.Fatalf("restarts %q, want both units restarted again by the rollback", got)
		}
		b.unblockRegistry()
		requireSameUserIdentitySnapshot(t, withoutUserIdentityBackups(before), withoutUserIdentityBackups(b.snapshot()), "an allow whose registry save failed")
	})

	t.Run("revoke records the name revoked before AGS and ES change", func(t *testing.T) {
		t.Parallel()
		b := newUserIdentityBox(t)
		b.mint("claude")
		b.mustOK(b.box("allow", "--name", "claude", "--apply"), "allow")
		b.clearSystemctlLog()
		b.blockRegistryAfterRestart("es.service")
		run := b.box("revoke", "--name", "claude", "--apply")
		if run.code != 1 || run.result() != "attention" || !strings.Contains(run.message(), "is revoked in the registry and at AGS and ES") {
			t.Fatalf("revoke whose last registry save fails: %s", run)
		}
		if got := strings.Join(b.restarts(), ","); got != "ags.service,es.service" {
			t.Fatalf("restarts %q, want no rollback", got)
		}
		b.unblockRegistry()
		if got := b.registryState("claude"); got != "revoked" {
			t.Fatalf("registry state %q, want revoked", got)
		}
		if strings.Contains(string(mustReadUserIdentityFile(t, b.esConfig)), `"user/claude"`) ||
			strings.Contains(string(mustReadUserIdentityFile(t, b.agsConfig)), `"user/claude"`) {
			t.Fatal("user/claude is still allowed")
		}
		if again := b.box("allow", "--name", "claude", "--apply"); again.code != 1 || !strings.Contains(again.message(), "was revoked") {
			t.Fatalf("allow after revoke: %s", again)
		}
	})
}

func TestUserIdentityRestartsAfterUsedUpStartLimit(t *testing.T) {
	t.Parallel()
	requireUserIdentityOpenSSL3(t)
	t.Run("rollback after five starts", func(t *testing.T) {
		t.Parallel()
		b := newUserIdentityBox(t)
		b.mint("claude")
		before := b.snapshot()
		b.clearSystemctlLog()
		// The forward restarts are the fifth starts of the units; the
		// rollback's restarts would be their sixth without reset-failed.
		b.seedStartCount("ags.service", 4)
		b.seedStartCount("es.service", 4)
		b.blockRegistryAfterRestart("es.service")
		run := b.box("allow", "--name", "claude", "--apply")
		if run.code != 1 || run.result() != "failed" || !strings.Contains(run.message(), "could not save") ||
			!strings.Contains(run.message(), "rolled back") {
			t.Fatalf("allow whose registry save fails: %s", run)
		}
		t.Logf("refusal: %s", strings.TrimSpace(run.message()))
		if got := strings.Join(b.restarts(), ","); got != "ags.service,es.service,ags.service,es.service" {
			t.Fatalf("restarts %q, want both units restarted again by the rollback", got)
		}
		b.requireResetFailedDirectlyBeforeRestarts()
		b.unblockRegistry()
		requireSameUserIdentitySnapshot(t, withoutUserIdentityBackups(before), withoutUserIdentityBackups(b.snapshot()),
			"an allow whose rollback restarted after five starts")
	})
	t.Run("failing reset-failed is ignored", func(t *testing.T) {
		t.Parallel()
		b := newUserIdentityBox(t)
		b.mint("claude")
		b.clearSystemctlLog()
		b.marker("ags.service", "reset-failed-fails")
		b.marker("es.service", "reset-failed-fails")
		run := b.box("allow", "--name", "claude", "--apply")
		b.mustOK(run, "allow with reset-failed failing")
		if strings.Contains(run.stdout+run.stderr, "reset-failed sentinel") {
			t.Fatalf("allow printed reset-failed's own error:\n%s", run)
		}
		if got := strings.Join(b.restarts(), ","); got != "ags.service,es.service" {
			t.Fatalf("restarts %q, want ags.service then es.service", got)
		}
		b.requireResetFailedDirectlyBeforeRestarts()
	})
}

func userIdentityProbeLayout(t *testing.T, dir, systemctl string) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{"systemctl_bin": systemctl, "settle_seconds": 0})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "layout.json")
	writeUserIdentityFile(t, path, data, 0o600)
	return path
}

func runUserIdentityRestartProbe(t *testing.T, dir, layout, unit string) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", userIdentityDriver,
		userIdentityModule, "--restart-probe", layout, unit)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("restart probe timed out: %v\n%s", ctx.Err(), out)
	}
	return out, err
}

func requireUserIdentityProbeResetBeforeRestart(t *testing.T, dir, unit string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "systemctl.log"))
	if err != nil {
		t.Fatal(err)
	}
	var calls [][]string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var argv []string
		if err := json.Unmarshal([]byte(line), &argv); err != nil {
			t.Fatal(err)
		}
		calls = append(calls, argv)
	}
	for i := 0; i+1 < len(calls); i++ {
		if len(calls[i]) == 2 && calls[i][0] == "reset-failed" && calls[i][1] == unit &&
			len(calls[i+1]) == 2 && calls[i+1][0] == "restart" && calls[i+1][1] == unit {
			return
		}
	}
	t.Fatalf("restart of %s was not directly preceded by reset-failed for it: %v", unit, calls)
}

func TestUserIdentityRestartProbesResetFailed(t *testing.T) {
	t.Parallel()
	t.Run("restart after five starts", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		systemctl := filepath.Join(dir, "systemctl")
		writeUserIdentityFile(t, systemctl, []byte(userIdentityFakeSystemctl), 0o755)
		writeUserIdentityFile(t, filepath.Join(dir, "ags.service.starts"), []byte("5"), 0o644)
		layout := userIdentityProbeLayout(t, dir, systemctl)
		out, err := runUserIdentityRestartProbe(t, dir, layout, "ags.service")
		if err != nil {
			t.Fatalf("restart after five starts failed: %v\n%s", err, out)
		}
		requireUserIdentityProbeResetBeforeRestart(t, dir, "ags.service")
	})
	t.Run("failing reset-failed is ignored", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		systemctl := filepath.Join(dir, "systemctl")
		writeUserIdentityFile(t, systemctl, []byte(userIdentityFakeSystemctl), 0o755)
		writeUserIdentityFile(t, filepath.Join(dir, "ags.service.reset-failed-fails"), nil, 0o644)
		layout := userIdentityProbeLayout(t, dir, systemctl)
		out, err := runUserIdentityRestartProbe(t, dir, layout, "ags.service")
		if err != nil {
			t.Fatalf("restart with reset-failed failing failed: %v\n%s", err, out)
		}
		if strings.Contains(string(out), "reset-failed sentinel") {
			t.Fatalf("restart printed reset-failed's own error:\n%s", out)
		}
		requireUserIdentityProbeResetBeforeRestart(t, dir, "ags.service")
	})
}

func TestUserIdentityAllowBindingRefusalNamesRestartCommands(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	layoutPath := filepath.Join(dir, "layout.json")
	writeUserIdentityFile(t, layoutPath, []byte("{}"), 0o600)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", userIdentityDriver,
		userIdentityModule, "--allow-refusal-probe", layoutPath)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("refusal probe timed out: %v\n%s", ctx.Err(), out)
	}
	if err != nil {
		t.Fatalf("refusal probe failed: %v\n%s", err, out)
	}
	message := string(out)
	for _, want := range []string{
		"binds 'user' to another CA",
		"systemctl reset-failed ags.service es.service",
		"then `systemctl restart ags.service`, then `systemctl restart es.service`, and run allow again",
	} {
		if !strings.Contains(message, want) {
			t.Fatalf("allow binding refusal %q does not contain %q", message, want)
		}
	}
}

// TestUserIdentityRefusesAndChangesNothing covers every refusal: each leaves
// the box tree byte-for-byte unchanged and restarts nothing.
func TestUserIdentityRefusesAndChangesNothing(t *testing.T) {
	t.Parallel()
	requireUserIdentityOpenSSL3(t)

	type setup func(t *testing.T, b *userIdentityBox) []string
	edit := func(path string, change func(string) string) func(t *testing.T, b *userIdentityBox) {
		return func(t *testing.T, b *userIdentityBox) {
			info, _ := os.Stat(path)
			writeUserIdentityFile(t, path, []byte(change(string(mustReadUserIdentityFile(t, path)))), info.Mode().Perm())
		}
	}
	minted := func(t *testing.T, b *userIdentityBox) { b.mint("claude") }
	cases := []struct {
		name    string
		prepare setup
		code    int
		want    string
	}{
		{"issue before init-ca", func(t *testing.T, b *userIdentityBox) []string {
			return []string{"issue", "--name", "claude", "--csr", "/nonexistent.csr", "--out", "/nonexistent.crt"}
		}, 1, "run init-ca first"},
		{"init-ca twice", func(t *testing.T, b *userIdentityBox) []string {
			b.mustOK(b.box("init-ca", "--apply"), "init-ca")
			return []string{"init-ca", "--apply"}
		}, 1, "created once"},
		{"allow before issue", func(t *testing.T, b *userIdentityBox) []string {
			b.mustOK(b.box("init-ca", "--apply"), "init-ca")
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "run issue first"},
		{"AGS client CA path differs", func(t *testing.T, b *userIdentityBox) []string {
			minted(t, b)
			b.writeConfig("ags", b.agsConfig, filepath.Join(b.etc, "tls", "combined-service-ca-bundle.pem"), []string{"operator/local", "service/release-bot"})
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "AGS tls.client_ca_file"},
		{"client CA files differ", func(t *testing.T, b *userIdentityBox) []string {
			minted(t, b)
			_, _, other := userIdentityTestCA(t, "Other CA")
			writeUserIdentityFile(t, b.esCA, other, 0o640)
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "differ"},
		{"a bare user prefix already covers the name", func(t *testing.T, b *userIdentityBox) []string {
			minted(t, b)
			b.writeConfig("ags", b.agsConfig, b.agsCA, []string{"operator/local", "service/release-bot", "user"})
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "already authorizes user/claude"},
		{"a trailing-slash entry already covers the name", func(t *testing.T, b *userIdentityBox) []string {
			minted(t, b)
			b.writeConfig("es", b.esConfig, b.esCA, []string{"operator/local", "service/release-bot", "user/claude/"})
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "already authorizes user/claude"},
		{"duplicate JSON key", func(t *testing.T, b *userIdentityBox) []string {
			minted(t, b)
			edit(b.esConfig, func(s string) string {
				return strings.Replace(s, `"authorization": {`, `"authorization": {"allowed_spiffe_path_prefixes": ["operator/local"],`, 1)
			})(t, b)
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "duplicate key"},
		{"a case variant of a key Go would fold together", func(t *testing.T, b *userIdentityBox) []string {
			minted(t, b)
			edit(b.agsConfig, func(s string) string {
				return strings.Replace(s, "{\n", "{\n  \"Authorization\": {\"allowed_spiffe_path_prefixes\": [\"user\"]},\n", 1)
			})(t, b)
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "only lower-case ASCII keys"},
		{"a Kelvin-sign key Go would fold to k", func(t *testing.T, b *userIdentityBox) []string {
			minted(t, b)
			edit(b.esConfig, func(s string) string {
				return strings.Replace(s, "{\n", "{\n  \"tlsK\": 1,\n", 1)
			})(t, b)
			return []string{"revoke", "--name", "claude", "--apply"}
		}, 1, "only lower-case ASCII keys"},
		{"a non-certificate block in a client CA file", func(t *testing.T, b *userIdentityBox) []string {
			minted(t, b)
			junk := append(append([]byte(nil), b.extCAPEM...), []byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n")...)
			writeUserIdentityFile(t, b.agsCA, junk, 0o640)
			writeUserIdentityFile(t, b.esCA, junk, 0o640)
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "PUBLIC KEY block"},
		{"text outside PEM blocks in a client CA file", func(t *testing.T, b *userIdentityBox) []string {
			minted(t, b)
			junk := append([]byte("subject=CN = x\n"), b.extCAPEM...)
			writeUserIdentityFile(t, b.agsCA, junk, 0o640)
			writeUserIdentityFile(t, b.esCA, junk, 0o640)
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "outside PEM blocks"},
		{"user CA already present but not last", func(t *testing.T, b *userIdentityBox) []string {
			minted(t, b)
			userCA := mustReadUserIdentityFile(t, filepath.Join(b.userCADir, "ca-cert.pem"))
			_, _, other := userIdentityTestCA(t, "Later CA")
			data := bytes.Join([][]byte{b.extCAPEM, userCA, other}, nil)
			writeUserIdentityFile(t, b.agsCA, data, 0o640)
			writeUserIdentityFile(t, b.esCA, data, 0o640)
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "not as its byte-exact final block"},
		{"user CA first in the client CA files", func(t *testing.T, b *userIdentityBox) []string {
			minted(t, b)
			userCA := mustReadUserIdentityFile(t, filepath.Join(b.userCADir, "ca-cert.pem"))
			writeUserIdentityFile(t, b.agsCA, userCA, 0o640)
			writeUserIdentityFile(t, b.esCA, userCA, 0o640)
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "first certificate"},
		{"user CA twice at the end of the client CA files", func(t *testing.T, b *userIdentityBox) []string {
			minted(t, b)
			userCA := mustReadUserIdentityFile(t, filepath.Join(b.userCADir, "ca-cert.pem"))
			data := bytes.Join([][]byte{b.extCAPEM, userCA, userCA}, nil)
			writeUserIdentityFile(t, b.agsCA, data, 0o640)
			writeUserIdentityFile(t, b.esCA, data, 0o640)
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "more than once"},
		{"client CA file without a final newline", func(t *testing.T, b *userIdentityBox) []string {
			minted(t, b)
			data := bytes.TrimRight(b.extCAPEM, "\n")
			writeUserIdentityFile(t, b.agsCA, data, 0o640)
			writeUserIdentityFile(t, b.esCA, data, 0o640)
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "newline"},
		{"group-writable config", func(t *testing.T, b *userIdentityBox) []string {
			minted(t, b)
			if err := os.Chmod(b.esConfig, 0o660); err != nil {
				t.Fatal(err)
			}
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "not writable by group or others"},
		{"symlinked config", func(t *testing.T, b *userIdentityBox) []string {
			minted(t, b)
			moved := filepath.Join(b.root, "ags.json.real")
			if err := os.Rename(b.agsConfig, moved); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(moved, b.agsConfig); err != nil {
				t.Fatal(err)
			}
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "cannot open"},
		{"group-writable config directory", func(t *testing.T, b *userIdentityBox) []string {
			minted(t, b)
			if err := os.Chmod(filepath.Join(b.etc, "es-tls"), 0o775); err != nil {
				t.Fatal(err)
			}
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "not writable by group or others"},
		{"CA key readable by others", func(t *testing.T, b *userIdentityBox) []string {
			minted(t, b)
			if err := os.Chmod(filepath.Join(b.userCADir, "ca-key.pem"), 0o644); err != nil {
				t.Fatal(err)
			}
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "mode 0600"},
		{"registry for another CA", func(t *testing.T, b *userIdentityBox) []string {
			minted(t, b)
			path := filepath.Join(b.userCADir, "registry.json")
			edit(path, func(s string) string {
				var doc map[string]any
				_ = json.Unmarshal([]byte(s), &doc)
				doc["ca"].(map[string]any)["sha256"] = strings.Repeat("0", 64)
				out, _ := json.Marshal(doc)
				return string(out)
			})(t, b)
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "does not match"},
		{"--remove-ca while another name is active", func(t *testing.T, b *userIdentityBox) []string {
			minted(t, b)
			b.mint("second")
			b.mustOK(b.box("allow", "--name", "claude", "--apply"), "allow")
			return []string{"revoke", "--name", "claude", "--remove-ca", "--apply"}
		}, 1, "other names are active: second"},
		{"--remove-ca while other user entries remain", func(t *testing.T, b *userIdentityBox) []string {
			minted(t, b)
			b.mustOK(b.box("allow", "--name", "claude", "--apply"), "allow")
			b.writeConfig("ags", b.agsConfig, b.agsCA, []string{"operator/local", "service/release-bot", "user/claude", "user/ghost"})
			return []string{"revoke", "--name", "claude", "--remove-ca", "--apply"}
		}, 1, "user entries remain in the allowlists: user/ghost"},
		{"a CA that ends before a 90-day certificate", func(t *testing.T, b *userIdentityBox) []string {
			fields := b.layoutFields()
			fields["ca_days"] = 60
			b.writeLayout(fields)
			b.mustOK(b.box("init-ca", "--apply"), "init-ca")
			b.mustOK(b.caller("request", "--name", "claude"), "request")
			return []string{"issue", "--name", "claude", "--csr", filepath.Join(b.callerDir("claude"), "request.csr"), "--out", filepath.Join(b.root, "short.crt"), "--apply"}
		}, 1, "before a 90-day certificate would"},
		{"revoke of an unknown name", func(t *testing.T, b *userIdentityBox) []string {
			minted(t, b)
			return []string{"revoke", "--name", "nobody", "--apply"}
		}, 1, "not in the registry"},
		{"removing the only allowlist entry", func(t *testing.T, b *userIdentityBox) []string {
			minted(t, b)
			b.mustOK(b.box("allow", "--name", "claude", "--apply"), "allow")
			b.writeConfig("ags", b.agsConfig, b.agsCA, []string{"user/claude"})
			return []string{"revoke", "--name", "claude", "--apply"}
		}, 1, "would become empty"},
		// The refusal names every tool that takes this lock and the runbook's
		// hand edit, and how to find the holder; {lock} stands for the box's
		// lock path (re-check 18, O18-1; AR #29 audit, N29-1).
		{"lock held by another run", func(t *testing.T, b *userIdentityBox) []string {
			minted(t, b)
			fd, err := syscall.Open(b.lock, syscall.O_RDWR|syscall.O_CREAT|syscall.O_CLOEXEC, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { syscall.Close(fd) })
			if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
				t.Fatal(err)
			}
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "another run of this helper, the ES upgrade (scripts/remote_alpha_upgrade_es.sh), the service upgrade " +
			"(scripts/remote_alpha_upgrade_service.sh), the signing key rotation " +
			"(scripts/remote_alpha_rotate_signing_keys.sh), the host updates (scripts/remote_alpha_host_updates.sh), " +
			"the ES config/TLS preparation " +
			"(scripts/remote_alpha_prepare_es_config_tls.sh), the ARS or EGS hardening " +
			"(scripts/remote_alpha_harden_ars_service.sh, scripts/remote_alpha_harden_egs_service.sh) or the recovery " +
			"reissue, or a shell opened at step 6 of the " +
			"user identity runbook (Network access), holds the lock; run this again once it has finished (fuser -v " +
			"{lock} lists each process that has it open)"},
		{"box mode as another user", func(t *testing.T, b *userIdentityBox) []string {
			fields := b.layoutFields()
			fields["required_euid"] = os.Geteuid() + 1
			b.writeLayout(fields)
			return []string{"init-ca", "--apply"}
		}, 2, ""},
		{"caller mode as root", func(t *testing.T, b *userIdentityBox) []string {
			fields := b.layoutFields()
			fields["refused_caller_euid"] = os.Geteuid()
			b.writeLayout(fields)
			return []string{"request", "--name", "claude"}
		}, 2, ""},
	}
	for _, name := range []string{"Claude", "1claude", "claude-", "-claude", "cl.aude", "cl/aude", "cl_aude", strings.Repeat("a", 33), ""} {
		name := name
		cases = append(cases, struct {
			name    string
			prepare setup
			code    int
			want    string
		}{"bad name " + fmt.Sprintf("%q", name), func(t *testing.T, b *userIdentityBox) []string {
			return []string{"allow", "--name", name, "--apply"}
		}, 2, ""})
	}
	for _, args := range [][]string{
		{"status", "--apply"},
		{"allow", "--name", "claude", "--csr", "/x"},
		{"issue", "--name", "claude", "--csr", "/x"},
		{"request", "--name", "claude", "--apply"},
		{"check", "--name", "claude", "--service", "ags"},
		{"revoke", "--name", "claude", "--renew"},
		{"issue", "--name", "claude", "--csr", "relative.csr", "--out", "/x.crt"},
	} {
		args := args
		cases = append(cases, struct {
			name    string
			prepare setup
			code    int
			want    string
		}{"usage " + strings.Join(args, " "), func(t *testing.T, b *userIdentityBox) []string {
			if args[0] == "issue" {
				b.mustOK(b.box("init-ca", "--apply"), "init-ca")
			}
			return args
		}, 2, ""})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := newUserIdentityBox(t)
			args := tc.prepare(t, b)
			before := b.snapshot()
			b.clearSystemctlLog()
			run := b.runWith("/usr/bin/python3", append(args, "--json")...)
			if run.code != tc.code {
				t.Fatalf("want exit %d\n%s", tc.code, run)
			}
			if want := strings.ReplaceAll(tc.want, "{lock}", b.lock); want != "" && (run.doc == nil || run.result() != "refused" || !strings.Contains(run.message(), want)) {
				t.Fatalf("want refused with %q\n%s", want, run)
			}
			requireSameUserIdentitySnapshot(t, before, b.snapshot(), "a refused run")
			if r := b.restarts(); len(r) != 0 {
				t.Fatalf("a refused run restarted %v", r)
			}
		})
	}
}

// TestUserIdentityIssueChecksTheCSR covers what issue accepts and refuses in
// a CSR. CSRs made in Go stand in for other tools.
func TestUserIdentityIssueChecksTheCSR(t *testing.T) {
	t.Parallel()
	requireUserIdentityOpenSSL3(t)
	makeCSR := func(t *testing.T, key any, subject pkix.Name, extra []pkix.Extension) []byte {
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject, ExtraExtensions: extra}, key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	}
	rsaKey := func(bits int) *rsa.PrivateKey {
		key, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	ecKey := func(curve elliptic.Curve) *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	key3072 := rsaKey(3072)
	good := makeCSR(t, key3072, pkix.Name{CommonName: "claude"}, nil)
	tampered := func() []byte {
		block, _ := pem.Decode(makeCSR(t, rsaKey(3072), pkix.Name{CommonName: "claude"}, nil))
		der := append([]byte(nil), block.Bytes...)
		der[len(der)-5] ^= 0x01
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	}()
	sanExt := pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: []byte{0x30, 0x00}}

	cases := []struct {
		name string
		csr  []byte
		want string // "" = accepted
	}{
		{"RSA-3072", good, ""},
		{"EC P-256", makeCSR(t, ecKey(elliptic.P256()), pkix.Name{CommonName: "claude"}, nil), ""},
		{"EC P-384", makeCSR(t, ecKey(elliptic.P384()), pkix.Name{CommonName: "claude"}, nil), ""},
		{"RSA-2048", makeCSR(t, rsaKey(2048), pkix.Name{CommonName: "claude"}, nil), "3072 to 8192 bits"},
		{"EC P-521", makeCSR(t, ecKey(elliptic.P521()), pkix.Name{CommonName: "claude"}, nil), "P-256 or P-384"},
		{"another name", makeCSR(t, rsaKey(3072), pkix.Name{CommonName: "other"}, nil), "want exactly CN=claude"},
		{"extra subject attribute", makeCSR(t, rsaKey(3072), pkix.Name{CommonName: "claude", Organization: []string{"x"}}, nil), "want exactly CN=claude"},
		{"requested extensions", makeCSR(t, rsaKey(3072), pkix.Name{CommonName: "claude"}, []pkix.Extension{sanExt}), "requested extensions"},
		{"bad self-signature", tampered, "self-signature does not verify"},
		{"two blocks", append(append([]byte(nil), good...), good...), "exactly one CERTIFICATE REQUEST"},
		{"a certificate instead", nil, "exactly one CERTIFICATE REQUEST"},
	}
	b := newUserIdentityBox(t)
	b.mustOK(b.box("init-ca", "--apply"), "init-ca")
	// The cases share one box and build on each other, so they run in order.
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			csr := tc.csr
			if csr == nil {
				csr = b.extCAPEM
			}
			csrPath := filepath.Join(b.root, fmt.Sprintf("case%d.csr", i))
			out := filepath.Join(b.root, fmt.Sprintf("case%d.crt", i))
			writeUserIdentityFile(t, csrPath, csr, 0o644)
			before := b.snapshot()
			// Every case gets its own name for the accepted ones, so key reuse
			// is not what is tested here.
			run := b.box("issue", "--name", "claude", "--csr", csrPath, "--out", out, "--apply")
			if tc.want == "" {
				b.mustOK(run, "issue")
				leaf := parseUserIdentityPEMCert(t, mustReadUserIdentityFile(t, out))
				if leaf.URIs[0].String() != "spiffe://execution.internal/user/claude" {
					t.Fatalf("leaf URI %v", leaf.URIs)
				}
				return
			}
			if run.code != 1 || run.result() != "refused" || !strings.Contains(run.message(), tc.want) {
				t.Fatalf("want refused with %q\n%s", tc.want, run)
			}
			requireSameUserIdentitySnapshot(t, before, b.snapshot(), "a refused issue")
			if _, err := os.Lstat(out); !os.IsNotExist(err) {
				t.Fatalf("a refused issue wrote %s", out)
			}
		})
	}

	t.Run("the same key twice", func(t *testing.T) {
		csrPath := filepath.Join(b.root, "again.csr")
		writeUserIdentityFile(t, csrPath, good, 0o644)
		run := b.box("issue", "--name", "claude", "--csr", csrPath, "--out", filepath.Join(b.root, "again.crt"), "--apply")
		if run.code != 1 || !strings.Contains(run.message(), "already used") {
			t.Fatalf("key reuse: %s", run)
		}
	})
	t.Run("an existing output file", func(t *testing.T) {
		csrPath := filepath.Join(b.root, "fresh.csr")
		writeUserIdentityFile(t, csrPath, makeCSR(t, rsaKey(3072), pkix.Name{CommonName: "claude"}, nil), 0o644)
		out := filepath.Join(b.root, "exists.crt")
		writeUserIdentityFile(t, out, []byte("keep"), 0o644)
		run := b.box("issue", "--name", "claude", "--csr", csrPath, "--out", out, "--apply")
		if run.code != 1 || !strings.Contains(run.message(), "already exists") || string(mustReadUserIdentityFile(t, out)) != "keep" {
			t.Fatalf("existing --out: %s", run)
		}
	})
	t.Run("issue without --apply", func(t *testing.T) {
		csrPath := filepath.Join(b.root, "plan.csr")
		writeUserIdentityFile(t, csrPath, makeCSR(t, rsaKey(3072), pkix.Name{CommonName: "claude"}, nil), 0o644)
		before := b.snapshot()
		run := b.mustOK(b.box("issue", "--name", "claude", "--csr", csrPath, "--out", filepath.Join(b.root, "plan.crt")), "issue plan")
		if run.result() != "planned" || run.fact("csr_public_key_sha256") == "" {
			t.Fatalf("issue plan: %s", run)
		}
		requireSameUserIdentitySnapshot(t, before, b.snapshot(), "issue without --apply")
	})
}

// TestUserIdentityAllowlistEditKeepsEveryOtherByte pins the in-place array
// edit on several layouts, and that the edited example configs still load.
func TestUserIdentityAllowlistEditKeepsEveryOtherByte(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	editWith := func(t *testing.T, text string, prefixes []string, tamper ...string) (bool, string) {
		t.Helper()
		path := filepath.Join(dir, "config.json")
		writeUserIdentityFile(t, path, []byte(text), 0o600)
		list, _ := json.Marshal(prefixes)
		args := []string{"-I", "-B", "-c", userIdentityDriver, userIdentityModule, "--set-prefixes", path, string(list)}
		if len(tamper) == 2 {
			args[5] = "--set-prefixes-tampered"
			args = append(args, tamper...)
		}
		cmd := exec.Command("/usr/bin/python3", args...)
		cmd.Dir = t.TempDir()
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("driver: %v", err)
		}
		var result struct {
			OK     bool   `json:"ok"`
			Text   string `json:"text"`
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal(out, &result); err != nil {
			t.Fatalf("driver output %q: %v", out, err)
		}
		if result.OK {
			return true, result.Text
		}
		return false, result.Reason
	}
	edit := func(t *testing.T, text string, prefixes []string) (bool, string) {
		t.Helper()
		return editWith(t, text, prefixes)
	}
	const multi = "{\n  \"tls\": {\"client_ca_file\": \"/x\"},\n  \"authorization\": {\n    \"allowed_spiffe_path_prefixes\": [\n      \"operator/local\",\n      \"service/release-bot\"\n    ]\n  },\n  \"note\": \"caf\\u00e9 \\/ slash\"\n}\n"
	cases := []struct {
		name, text string
		prefixes   []string
		want       string
	}{
		{"add, multi-line", multi, []string{"operator/local", "service/release-bot", "user/claude"},
			strings.Replace(multi, "\"service/release-bot\"\n", "\"service/release-bot\",\n      \"user/claude\"\n", 1)},
		{"remove last, multi-line", strings.Replace(multi, "\"service/release-bot\"\n", "\"service/release-bot\",\n      \"user/claude\"\n", 1),
			[]string{"operator/local", "service/release-bot"}, multi},
		{"remove first, multi-line", multi, []string{"service/release-bot"},
			strings.Replace(multi, "\"operator/local\",\n      ", "", 1)},
		{"add, compact", `{"authorization":{"allowed_spiffe_path_prefixes":["a/b","c/d"]},"z":1}`, []string{"a/b", "c/d", "user/claude"},
			`{"authorization":{"allowed_spiffe_path_prefixes":["a/b","c/d","user/claude"]},"z":1}`},
		{"add to one element, one line", `{"authorization": {"allowed_spiffe_path_prefixes": ["a/b"]}}`, []string{"a/b", "user/claude"},
			`{"authorization": {"allowed_spiffe_path_prefixes": ["a/b", "user/claude"]}}`},
		{"add to one element, tabs", "{\n\t\"authorization\": {\n\t\t\"allowed_spiffe_path_prefixes\": [\n\t\t\t\"a/b\"\n\t\t]\n\t}\n}\n", []string{"a/b", "user/claude"},
			"{\n\t\"authorization\": {\n\t\t\"allowed_spiffe_path_prefixes\": [\n\t\t\t\"a/b\",\n\t\t\t\"user/claude\"\n\t\t]\n\t}\n}\n"},
		{"same key elsewhere is left alone", `{"allowed_spiffe_path_prefixes":["x/y"],"authorization":{"other":{"allowed_spiffe_path_prefixes":["q/r"]},"allowed_spiffe_path_prefixes":["a/b","c/d"]}}`,
			[]string{"a/b", "c/d", "user/claude"},
			`{"allowed_spiffe_path_prefixes":["x/y"],"authorization":{"other":{"allowed_spiffe_path_prefixes":["q/r"]},"allowed_spiffe_path_prefixes":["a/b","c/d","user/claude"]}}`},
		{"escaped existing entries keep their bytes", `{"authorization":{"allowed_spiffe_path_prefixes":["a\/b","c/d"]}}`, []string{"a/b", "c/d", "user/claude"},
			`{"authorization":{"allowed_spiffe_path_prefixes":["a\/b","c/d","user/claude"]}}`},
	}
	// The cases share one working directory and its config file, so they run in order.
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, got := edit(t, tc.text, tc.prefixes)
			if !ok || got != tc.want {
				t.Fatalf("edit:\n got %v %q\nwant %q", ok, got, tc.want)
			}
		})
	}
	for _, tc := range []struct{ name, text, want string }{
		{"duplicate key", `{"authorization":{"allowed_spiffe_path_prefixes":["a/b"],"allowed_spiffe_path_prefixes":["c/d","e/f"]}}`, "duplicate key"},
		{"duplicate key off the edited path", `{"x":{"y":1,"y":2},"authorization":{"allowed_spiffe_path_prefixes":["a/b","c/d"]}}`, "duplicate key"},
		{"NaN", `{"authorization":{"allowed_spiffe_path_prefixes":["a/b","c/d"]},"x":NaN}`, "not JSON"},
		{"trailing data", `{"authorization":{"allowed_spiffe_path_prefixes":["a/b","c/d"]}} {}`, "not strict JSON"},
		{"not a list of strings", `{"authorization":{"allowed_spiffe_path_prefixes":["a/b",1]}}`, "non-empty list of strings"},
		{"upper-case key", `{"Tls":{},"authorization":{"allowed_spiffe_path_prefixes":["a/b","c/d"]}}`, "lower-case ASCII"},
	} {
		t.Run("refuses "+tc.name, func(t *testing.T) {
			ok, reason := edit(t, tc.text, []string{"a/b", "c/d", "user/claude"})
			if ok || !strings.Contains(reason, tc.want) {
				t.Fatalf("want refusal with %q, got %v %q", tc.want, ok, reason)
			}
		})
	}

	// A faulty array edit is caught after it runs, whether it changes what
	// the document means or only bytes outside the array, adding or removing.
	added := []string{"operator/local", "service/release-bot", "user/claude"}
	withUser := strings.Replace(multi, "\"service/release-bot\"\n", "\"service/release-bot\",\n      \"user/claude\"\n", 1)
	for _, tc := range []struct {
		name, text string
		prefixes   []string
		old, new   string
		want       string
	}{
		{"meaning after the array", multi, added, "slash", "slosh", "allowlist edit check failed"},
		{"meaning after the array, removing", withUser, added[:2], "slash", "slosh", "allowlist edit check failed"},
		{"bytes before the array", multi, added, `{"client_ca_file": "/x"}`, `{"client_ca_file":"/x"}`, "allowlist edit changed bytes before the edited value"},
		{"bytes after the array", multi, added, `"note": `, `"note" : `, "allowlist edit changed bytes after the edited value"},
		{"bytes after the array, removing", withUser, added[:2], "\n}\n", "\n}\n\n", "allowlist edit changed bytes after the edited value"},
	} {
		t.Run("catches a faulty edit: "+tc.name, func(t *testing.T) {
			ok, reason := editWith(t, tc.text, tc.prefixes, tc.old, tc.new)
			if ok || !strings.Contains(reason, tc.want) {
				t.Fatalf("want failure with %q, got %v %q", tc.want, ok, reason)
			}
		})
	}

	// The repository's example configs, edited both ways, still load in the
	// services' own config loaders with exactly the expected allowlist.
	for _, example := range []string{"ags", "es"} {
		t.Run("example "+example, func(t *testing.T) {
			text := withFreshKeysInText(t, string(mustReadUserIdentityFile(t, filepath.Join(executionSubstrateRepoRoot, ".examples", "config", example+".json"))))
			var doc struct {
				Authorization struct {
					Prefixes []string `json:"allowed_spiffe_path_prefixes"`
				} `json:"authorization"`
			}
			if err := json.Unmarshal([]byte(text), &doc); err != nil {
				t.Fatal(err)
			}
			want := append(append([]string(nil), doc.Authorization.Prefixes...), "user/claude")
			ok, edited := edit(t, text, want)
			if !ok {
				t.Fatalf("edit refused: %s", edited)
			}
			path := filepath.Join(dir, example+".json")
			writeUserIdentityFile(t, path, []byte(edited), 0o600)
			var got []string
			if example == "es" {
				cfg, err := esconfig.Load(path)
				if err != nil {
					t.Fatalf("es/config refuses the edited example: %v", err)
				}
				got = cfg.Authorization.AllowedSPIFFEPathPrefixes
			} else {
				cfg, err := agsconfig.Load(path)
				if err != nil {
					t.Fatalf("ags/config refuses the edited example: %v", err)
				}
				got = cfg.Authorization.AllowedSPIFFEPathPrefixes
			}
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Fatalf("loaded allowlist %v, want %v", got, want)
			}
			ok, back := edit(t, edited, doc.Authorization.Prefixes)
			if !ok || back != text {
				t.Fatalf("removing the entry did not restore the example bytes: %v %q", ok, back)
			}
		})
	}
}

// TestUserIdentityRequestMakesAPrivateKeyAndAMatchingCSR is the caller side
// alone. It needs no OpenSSL 3, so on the Mac it checks LibreSSL.
func TestUserIdentityRequestMakesAPrivateKeyAndAMatchingCSR(t *testing.T) {
	t.Parallel()
	b := newUserIdentityBox(t)
	run := b.mustOK(b.caller("request", "--name", "claude"), "request")
	dir := b.callerDir("claude")
	for _, d := range []string{b.callers, dir} {
		info, err := os.Lstat(d)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Fatalf("%s: %v %v", d, info.Mode(), err)
		}
	}
	info, err := os.Lstat(filepath.Join(dir, "key.pem"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key.pem mode: %v %v", info.Mode(), err)
	}
	csrPEM := mustReadUserIdentityFile(t, filepath.Join(dir, "request.csr"))
	block, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("CSR signature: %v", err)
	}
	if csr.Subject.String() != "CN=claude" || len(csr.Extensions) != 0 || len(csr.URIs) != 0 {
		t.Fatalf("CSR subject %v extensions %v", csr.Subject, csr.Extensions)
	}
	if key, ok := csr.PublicKey.(*rsa.PublicKey); !ok || key.N.BitLen() != 3072 {
		t.Fatal("CSR key is not RSA-3072")
	}
	spki := sha256.Sum256(csr.RawSubjectPublicKeyInfo)
	if run.fact("public_key_sha256") != hex.EncodeToString(spki[:]) {
		t.Fatalf("request reports public key sha256 %q, CSR has %x", run.fact("public_key_sha256"), spki)
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "request.csr"), filepath.Join(dir, "key.pem"))
	_ = pair
	if err == nil {
		t.Fatal("a CSR loaded as a certificate")
	}
	keyBlock, _ := pem.Decode(mustReadUserIdentityFile(t, filepath.Join(dir, "key.pem")))
	if keyBlock == nil || !strings.HasSuffix(keyBlock.Type, "PRIVATE KEY") {
		t.Fatal("key.pem is not a PEM private key")
	}

	again := b.caller("request", "--name", "claude")
	if again.code != 1 || !strings.Contains(again.message(), "use --renew") {
		t.Fatalf("second request: %s", again)
	}
	renew := b.caller("request", "--name", "claude", "--renew")
	if renew.code != 1 || !strings.Contains(renew.message(), "installed key and certificate") {
		t.Fatalf("renew before install: %s", renew)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	open := b.caller("request", "--name", "other")
	if open.code != 0 {
		t.Fatalf("a second name: %s", open)
	}
	loose := b.caller("check", "--name", "claude")
	if loose.code != 1 || !strings.Contains(loose.message(), "chmod 700") {
		t.Fatalf("check with a group-readable key directory: %s", loose)
	}
}

// TestUserIdentityRenewalPromotesTheNewKey installs a renewal: the pending
// key becomes the key, the old pair moves to previous/, and both old and new
// certificates stay in the registry.
func TestUserIdentityRenewalPromotesTheNewKey(t *testing.T) {
	t.Parallel()
	requireUserIdentityOpenSSL3(t)
	b := newUserIdentityBox(t)
	first := b.mint("claude")
	b.mustOK(b.caller("install", "--name", "claude", "--cert", first), "install")
	dir := b.callerDir("claude")
	oldKey := mustReadUserIdentityFile(t, filepath.Join(dir, "key.pem"))

	b.mustOK(b.caller("request", "--name", "claude", "--renew"), "request --renew")
	if _, err := os.Lstat(filepath.Join(dir, "pending", "key.pem")); err != nil {
		t.Fatal(err)
	}
	csr := filepath.Join(b.root, "renew.csr")
	writeUserIdentityFile(t, csr, mustReadUserIdentityFile(t, filepath.Join(dir, "pending", "request.csr")), 0o644)
	second := filepath.Join(b.root, "renew.crt")
	b.mustOK(b.box("issue", "--name", "claude", "--csr", csr, "--out", second, "--apply"), "second issue")

	// A certificate for another name is refused and changes nothing.
	b.mint("other")
	wrong := b.caller("install", "--name", "claude", "--cert", filepath.Join(b.root, "other.crt"))
	if wrong.code != 1 || !strings.Contains(wrong.message(), "subject alternative names") {
		t.Fatalf("install of another name's certificate: %s", wrong)
	}

	b.mustOK(b.caller("install", "--name", "claude", "--cert", second), "install renewal")
	// The first certificate's key now lives in previous/: installing it again
	// is refused.
	stale := b.caller("install", "--name", "claude", "--cert", first)
	if stale.code != 1 || !strings.Contains(stale.message(), "does not match the local key") {
		t.Fatalf("install of the replaced certificate: %s", stale)
	}
	if !bytes.Equal(mustReadUserIdentityFile(t, filepath.Join(dir, "previous", "key.pem")), oldKey) {
		t.Fatal("the old key did not move to previous/")
	}
	if _, err := os.Lstat(filepath.Join(dir, "pending")); !os.IsNotExist(err) {
		t.Fatal("pending/ still exists after the renewal install")
	}
	check := b.mustOK(b.caller("check", "--name", "claude"), "check")
	if check.fact("certificate_sha256") == "" {
		t.Fatalf("check: %s", check)
	}
	cert := parseUserIdentityPEMCert(t, mustReadUserIdentityFile(t, filepath.Join(dir, "cert.pem")))
	if !bytes.Equal(cert.Raw, parseUserIdentityPEMCert(t, mustReadUserIdentityFile(t, second)).Raw) {
		t.Fatal("cert.pem is not the renewed certificate")
	}
	var registry struct {
		Names map[string]struct {
			Certificates []map[string]any `json:"certificates"`
		} `json:"names"`
	}
	if err := json.Unmarshal(mustReadUserIdentityFile(t, filepath.Join(b.userCADir, "registry.json")), &registry); err != nil {
		t.Fatal(err)
	}
	if n := len(registry.Names["claude"].Certificates); n != 2 {
		t.Fatalf("registry holds %d certificates for claude, want 2", n)
	}
	status := b.box("status")
	if status.code != 0 || status.result() != "ok" {
		t.Fatalf("status: %s", status)
	}
}

// TestUserIdentityStatusFlagsDrift reports an allowlist entry the registry
// does not know and an entry present in one service only.
func TestUserIdentityStatusFlagsDrift(t *testing.T) {
	t.Parallel()
	requireUserIdentityOpenSSL3(t)
	b := newUserIdentityBox(t)
	b.mint("claude")
	b.mustOK(b.box("allow", "--name", "claude", "--apply"), "allow")
	if run := b.box("status"); run.code != 0 || run.result() != "ok" {
		t.Fatalf("status after allow: %s", run)
	}
	// The rewritten es.json also lacks the namespace binding allow wrote.
	b.writeConfig("es", b.esConfig, b.esCA, []string{"operator/local", "service/release-bot", "user/claude", "user/ghost"})
	run := b.box("status")
	if run.code != 1 || run.result() != "attention" {
		t.Fatalf("status with drift: %s", run)
	}
	var details []string
	for _, c := range run.doc["checks"].([]any) {
		check := c.(map[string]any)
		if check["state"] != "ok" {
			details = append(details, fmt.Sprintf("%s: %s", check["name"], check["detail"]))
		}
	}
	got := strings.Join(details, "\n")
	for _, want := range []string{
		"allowlist user/ghost: in ES but not an active registry name",
		"ES namespace issuer: the user CA is trusted but user is not bound to it alone",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("status attention does not say %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "AGS namespace issuer") {
		t.Fatalf("status flags the AGS binding, which allow wrote and nothing changed:\n%s", got)
	}
	before := b.snapshot()
	b.box("status")
	requireSameUserIdentitySnapshot(t, before, b.snapshot(), "status")
}

// TestUserIdentityDefaultLayoutIsTheBox pins the box values in Layout and
// the wrapper's interpreter flags.
func TestUserIdentityDefaultLayoutIsTheBox(t *testing.T) {
	t.Parallel()
	cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-c", userIdentityDriver, userIdentityModule, "--dump-layout")
	cmd.Dir = t.TempDir()
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var layout map[string]any
	if err := json.Unmarshal(out, &layout); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"trust_domain":        "execution.internal",
		"path_namespace":      "user",
		"required_euid":       float64(0),
		"box_owner_uid":       float64(0),
		"refused_caller_euid": float64(0),
		"ags_config":          "/etc/execution-substrate/ags.json",
		"es_config":           "/etc/execution-substrate/es.json",
		"ags_client_ca":       "/etc/execution-substrate/tls/external-client-auth-ca.pem",
		"es_client_ca":        "/etc/execution-substrate/es-tls/server-client-ca.pem",
		"user_ca_dir":         "/etc/execution-substrate/user-ca",
		"ags_unit":            "ags.service",
		"es_unit":             "es.service",
		"openssl_bin":         "/usr/bin/openssl",
		"systemctl_bin":       "/usr/bin/systemctl",
		"ca_common_name":      "Execution Substrate Remote Alpha User CA",
		"ca_days":             float64(400),
		"ca_key_bits":         float64(3072),
		"leaf_days":           float64(90),
		"caller_root":         "",
		"caller_key_bits":     float64(3072),
	}
	for key, value := range want {
		if layout[key] != value {
			t.Errorf("Layout.%s = %v, want %v", key, layout[key], value)
		}
	}
	if got := fmt.Sprint(layout["other_service_configs"]); got != "[/etc/execution-substrate/ars.json /etc/execution-substrate/egs.json]" {
		t.Errorf("Layout.other_service_configs = %s, want ARS and EGS", got)
	}
	wrapper := string(mustReadUserIdentityFile(t, filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_user_identity.sh")))
	if !strings.Contains(wrapper, `exec /usr/bin/python3 -I -B "${SCRIPT_DIR}/internal/remote_alpha_user_identity.py" "$@"`) {
		t.Fatal("the wrapper no longer runs the module with /usr/bin/python3 -I -B")
	}
	info, err := os.Stat(filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_user_identity.sh"))
	if err != nil || info.Mode().Perm()&0o111 == 0 {
		t.Fatal("the wrapper is not executable")
	}
}

// userIdentityDirDigest names every entry under dir with its mode and, for a
// regular file, its SHA-256, so a refused run can be shown to change nothing.
func userIdentityDirDigest(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		value := info.Mode().String()
		if info.Mode().IsRegular() {
			sum := sha256.Sum256(mustReadUserIdentityFile(t, path))
			value += " " + hex.EncodeToString(sum[:])
		}
		rel, _ := filepath.Rel(dir, path)
		out[rel] = value
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func userIdentityPrivateKey(t *testing.T, path string) *rsa.PrivateKey {
	t.Helper()
	block, _ := pem.Decode(mustReadUserIdentityFile(t, path))
	if block == nil {
		t.Fatalf("%s holds no PEM block", path)
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if rsaKey, ok := key.(*rsa.PrivateKey); ok {
			return rsaKey
		}
		t.Fatalf("%s is not an RSA key", path)
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return key
}

// TestUserIdentityInstallRefusesCertificatesOffTheProfile signs, with the
// user CA's own key, certificates that each break one rule of the leaf
// profile. install refuses each with its reason and leaves the caller
// directory as it was, and check flags such a certificate once it is in
// place. A certificate on the profile, made the same way, is installed.
func TestUserIdentityInstallRefusesCertificatesOffTheProfile(t *testing.T) {
	t.Parallel()
	requireUserIdentityOpenSSL3(t)
	b := newUserIdentityBox(t)
	b.mint("claude")
	dir := b.callerDir("claude")
	ca := parseUserIdentityPEMCert(t, mustReadUserIdentityFile(t, filepath.Join(b.userCADir, "ca-cert.pem")))
	caKey := userIdentityPrivateKey(t, filepath.Join(b.userCADir, "ca-key.pem"))
	callerPub := userIdentityPrivateKey(t, filepath.Join(dir, "key.pem")).Public()
	id, _ := url.Parse("spiffe://execution.internal/user/claude")
	other, _ := url.Parse("spiffe://execution.internal/user/other")
	serial := int64(1000)
	sign := func(t *testing.T, edit func(*x509.Certificate), pub any) string {
		t.Helper()
		serial++
		template := &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: "claude"},
			NotBefore:             time.Now().Add(-time.Minute),
			NotAfter:              time.Now().Add(60 * 24 * time.Hour), // past check's 14-day warning
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			BasicConstraintsValid: true,
			URIs:                  []*url.URL{id},
		}
		if edit != nil {
			edit(template)
		}
		if pub == nil {
			pub = callerPub
		}
		der, err := x509.CreateCertificate(rand.Reader, template, ca, pub, caKey)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(b.root, fmt.Sprintf("profile-%d.crt", serial))
		writeUserIdentityFile(t, path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
		return path
	}
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	// The cases share one box and signer, so they run in order.
	for _, tc := range []struct {
		name string
		edit func(*x509.Certificate)
		pub  any
		want string
	}{
		{"serverAuth instead of clientAuth", func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }, nil,
			"extended key usage is not exactly clientAuth"},
		{"clientAuth and serverAuth", func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
		}, nil, "extended key usage is not exactly clientAuth"},
		{"no extended key usage", func(c *x509.Certificate) { c.ExtKeyUsage = nil }, nil, "extended key usage missing"},
		{"CA:TRUE", func(c *x509.Certificate) { c.IsCA = true }, nil, "basic constraints are not CA:FALSE"},
		{"no basic constraints", func(c *x509.Certificate) { c.BasicConstraintsValid = false }, nil, "basic constraints missing or not critical"},
		{"keyEncipherment too", func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageKeyEncipherment }, nil,
			"key usage is not exactly digitalSignature"},
		{"no key usage", func(c *x509.Certificate) { c.KeyUsage = 0 }, nil, "key usage missing or not critical"},
		{"an organization in the subject", func(c *x509.Certificate) { c.Subject.Organization = []string{"x"} }, nil, "subject is"},
		{"another name in the subject", func(c *x509.Certificate) { c.Subject.CommonName = "other" }, nil, "subject is"},
		{"a second URI", func(c *x509.Certificate) { c.URIs = []*url.URL{id, other} }, nil, "subject alternative names are not exactly"},
		{"a DNS name too", func(c *x509.Certificate) { c.DNSNames = []string{"claude.example"} }, nil, "subject alternative names are not exactly"},
		{"no subject alternative name", func(c *x509.Certificate) { c.URIs = nil }, nil, "subject alternative name missing"},
		{"an extra extension", func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Value: []byte{0x05, 0x00}}}
		}, nil, "unexpected extensions"},
		{"expired", func(c *x509.Certificate) {
			c.NotBefore, c.NotAfter = time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour)
		}, nil, "not valid now"},
		{"not yet valid", func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Hour) }, nil, "not valid now"},
		{"another key", nil, &otherKey.PublicKey, "does not match the local key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := sign(t, tc.edit, tc.pub)
			before := userIdentityDirDigest(t, dir)
			run := b.caller("install", "--name", "claude", "--cert", path)
			if run.code != 1 || run.result() != "refused" || !strings.Contains(run.message(), tc.want) {
				t.Fatalf("install: want refused with %q\n%s", tc.want, run)
			}
			requireSameUserIdentitySnapshot(t, before, userIdentityDirDigest(t, dir), "refused install")
		})
	}

	// check judges the installed certificate by the same profile.
	good := sign(t, nil, nil)
	b.mustOK(b.caller("install", "--name", "claude", "--cert", good), "install of a certificate on the profile")
	b.mustOK(b.caller("check", "--name", "claude"), "check")
	writeUserIdentityFile(t, filepath.Join(dir, "cert.pem"),
		mustReadUserIdentityFile(t, sign(t, func(c *x509.Certificate) { c.IsCA = true }, nil)), 0o644)
	run := b.caller("check", "--name", "claude")
	var detail string
	if run.doc != nil {
		for _, c := range run.doc["checks"].([]any) {
			if check := c.(map[string]any); check["name"] == "certificate" && check["state"] == "fail" {
				detail, _ = check["detail"].(string)
			}
		}
	}
	if run.code != 1 || !strings.Contains(detail, "basic constraints are not CA:FALSE") {
		t.Fatalf("check of a CA:TRUE certificate: %s", run)
	}
}

// TestUserIdentityRefusesACAOffTheProfile replaces the user CA certificate
// with one made from the same key but without the right name constraint,
// and updates the registry to name it, so only the CA profile check can stop
// it. Every box mode that reads the CA refuses, and nothing changes.
func TestUserIdentityRefusesACAOffTheProfile(t *testing.T) {
	t.Parallel()
	requireUserIdentityOpenSSL3(t)
	for _, tc := range []struct {
		name string
		edit func(*x509.Certificate)
		want string
	}{
		{"no name constraints", func(c *x509.Certificate) {}, "name constraints missing or not critical"},
		{"another trust domain", func(c *x509.Certificate) {
			c.PermittedURIDomains = []string{"other.example"}
			c.PermittedDNSDomainsCritical = true
		}, "name constraints do not permit exactly URI:execution.internal"},
		{"pathlen 1", func(c *x509.Certificate) {
			c.MaxPathLen, c.MaxPathLenZero = 1, false
			c.PermittedURIDomains = []string{"execution.internal"}
			c.PermittedDNSDomainsCritical = true
		}, "basic constraints are not CA:TRUE, pathlen:0"},
		{"no extended key usage", func(c *x509.Certificate) {
			c.ExtKeyUsage = nil
			c.PermittedURIDomains = []string{"execution.internal"}
			c.PermittedDNSDomainsCritical = true
		}, "extended key usage missing"},
		{"serverAuth too", func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
			c.PermittedURIDomains = []string{"execution.internal"}
			c.PermittedDNSDomainsCritical = true
		}, "extended key usage is not exactly clientAuth"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := newUserIdentityBox(t)
			b.mint("claude")
			certPath := filepath.Join(b.userCADir, "ca-cert.pem")
			old := parseUserIdentityPEMCert(t, mustReadUserIdentityFile(t, certPath))
			caKey := userIdentityPrivateKey(t, filepath.Join(b.userCADir, "ca-key.pem"))
			template := &x509.Certificate{
				SerialNumber:          big.NewInt(4242),
				Subject:               old.Subject,
				NotBefore:             old.NotBefore,
				NotAfter:              old.NotAfter,
				IsCA:                  true,
				BasicConstraintsValid: true,
				MaxPathLenZero:        true,
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
				ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
				SubjectKeyId:          old.SubjectKeyId,
			}
			tc.edit(template)
			der, err := x509.CreateCertificate(rand.Reader, template, template, &caKey.PublicKey, caKey)
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(certPath)
			if err != nil {
				t.Fatal(err)
			}
			writeUserIdentityFile(t, certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), info.Mode().Perm())
			registryPath := filepath.Join(b.userCADir, "registry.json")
			var registry map[string]any
			if err := json.Unmarshal(mustReadUserIdentityFile(t, registryPath), &registry); err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(der)
			registry["ca"].(map[string]any)["sha256"] = hex.EncodeToString(sum[:])
			data, err := json.MarshalIndent(registry, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			writeUserIdentityFile(t, registryPath, append(data, '\n'), 0o600)

			before := b.snapshot()
			csr := filepath.Join(b.root, "claude.csr")
			for _, args := range [][]string{
				{"allow", "--name", "claude", "--apply"},
				{"issue", "--name", "claude", "--csr", csr, "--out", filepath.Join(b.root, "again.crt"), "--apply"},
				{"revoke", "--name", "claude", "--apply"},
			} {
				run := b.box(args...)
				if run.code != 1 || run.result() != "refused" || !strings.Contains(run.message(), tc.want) {
					t.Fatalf("%v: want refused with %q\n%s", args, tc.want, run)
				}
			}
			requireSameUserIdentitySnapshot(t, before, b.snapshot(), "refused modes")
			if status := b.box("status"); status.code != 1 || !strings.Contains(status.stdout, tc.want) {
				t.Fatalf("status: want %q\n%s", tc.want, status)
			}
		})
	}
}

// TestUserIdentityCheckNamesEachOutcome serves fixed answers on the box's
// TLS shape and checks how check reads each one. Only ES 200, or AGS 400
// with the JSON code invalid_request (AGS's refusal of the empty publish
// body, which comes after authorization), counts as authorized.
func TestUserIdentityCheckNamesEachOutcome(t *testing.T) {
	t.Parallel()
	requireUserIdentityOpenSSL3(t)
	b := newUserIdentityBox(t)
	serverCA, serverCAKey, serverCAPEM := userIdentityTestCA(t, "Remote Alpha Server CA")
	serverCert := userIdentityServerCert(t, serverCA, serverCAKey)
	serverCAFile := filepath.Join(b.root, "server-ca.pem")
	writeUserIdentityFile(t, serverCAFile, serverCAPEM, 0o644)
	b.mustOK(b.caller("install", "--name", "claude", "--cert", b.mint("claude"), "--server-ca", serverCAFile), "install")

	const plain = "text/plain; charset=utf-8"
	// The cases share one installed box, so they run in order.
	for _, tc := range []struct {
		name, service, contentType, body, want string
		status                                 int
	}{
		{"ES returns its contract", "es", "application/json", `{}`, "authorized", 200},
		{"AGS refuses the empty body", "ags", "application/json", `{"code":"invalid_request","message":"empty body"}`, "authorized", 400},
		{"AGS 400 with another code", "ags", "application/json", `{"code":"payload_too_large"}`, "unexpected", 400},
		{"AGS 400 invalid_request not sent as JSON", "ags", plain, `{"code":"invalid_request"}`, "unexpected", 400},
		{"AGS 400 with no body", "ags", "", "", "unexpected", 400},
		{"ES 400 invalid_request", "es", "application/json", `{"code":"invalid_request"}`, "unexpected", 400},
		{"AGS 200", "ags", "application/json", `{}`, "unexpected", 200},
		{"not authenticated", "es", plain, "Unauthorized\n", "not_authenticated", 401},
		{"not on the allowlist", "ags", plain, "Caller not authorized for this operation\n", "not_allowed", 403},
		{"another refusal", "es", plain, "Forbidden\n", "refused", 403},
		{"server error", "es", plain, "internal error\n", "unexpected", 500},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantMethod, wantPath := http.MethodGet, "/v1/executions:contract"
			if tc.service == "ags" {
				wantMethod, wantPath = http.MethodPost, "/v1/artifacts:publish"
			}
			var requests atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				body, _ := io.ReadAll(r.Body)
				if r.Method != wantMethod || r.URL.Path != wantPath || len(body) != 0 || len(r.TLS.PeerCertificates) != 1 {
					t.Errorf("check sent %s %s with %d body bytes and %d client certificates", r.Method, r.URL.Path, len(body), len(r.TLS.PeerCertificates))
				}
				if tc.contentType != "" {
					w.Header().Set("Content-Type", tc.contentType)
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAnyClientCert}
			server.StartTLS()
			defer server.Close()

			run := b.checkOutcome("claude", tc.service, server.URL)
			wantCode := 1
			if tc.want == "authorized" {
				wantCode = 0
			}
			var status float64
			if facts, ok := run.doc["facts"].(map[string]any); ok {
				status, _ = facts["http_status"].(float64)
			}
			if run.code != wantCode || run.fact("outcome") != tc.want || int(status) != tc.status {
				t.Fatalf("want outcome %s, exit %d, HTTP %d\n%s", tc.want, wantCode, tc.status, run)
			}
			if n := requests.Load(); n != 1 {
				t.Fatalf("check made %d requests, want 1", n)
			}
		})
	}

	// A server's refusal text is cut at 200 characters.
	t.Run("a long refusal", func(t *testing.T) {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", plain)
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, strings.Repeat("x", 200)+strings.Repeat("y", 100))
		}))
		server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAnyClientCert}
		server.StartTLS()
		defer server.Close()
		run := b.checkOutcome("claude", "es", server.URL)
		if run.fact("outcome") != "refused" || !strings.Contains(run.stdout, "refused: "+strings.Repeat("x", 200)+"... (100 more)") ||
			strings.Contains(run.stdout, "xy") || strings.Contains(run.stdout, "yyyy") {
			t.Fatalf("a 403 with a 300-character body\n%s", run)
		}
	})
}

// TestUserIdentityReportNeverCarriesAPrivateKey hands the report renderer a
// report that holds private key text. As text and as JSON it comes out as
// the suppression notice instead. No mode puts a key in a report; this is
// the last guard behind that.
func TestUserIdentityReportNeverCarriesAPrivateKey(t *testing.T) {
	t.Parallel()
	cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-c", userIdentityDriver, userIdentityModule, "--render-with-key")
	cmd.Dir = t.TempDir()
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte("PRIVATE KEY")) {
		t.Fatalf("a rendered report carries private key text:\n%s", out)
	}
	var rendered []string
	if err := json.Unmarshal(out, &rendered); err != nil || len(rendered) != 2 {
		t.Fatalf("driver output %q: %v", out, err)
	}
	for i, text := range rendered {
		var doc map[string]any
		if err := json.Unmarshal([]byte(text), &doc); err != nil {
			t.Fatalf("rendering %d is not the JSON suppression notice: %v\n%s", i, err, text)
		}
		if doc["result"] != "failed" || doc["message"] != "report suppressed: it contained private key text" || doc["mode"] != "status" {
			t.Fatalf("rendering %d: %v", i, doc)
		}
		if _, ok := doc["facts"]; ok {
			t.Fatalf("rendering %d kept the facts: %v", i, doc)
		}
	}
}

// The fake openssl runs /usr/bin/openssl, except that when openssl.tamper
// sits next to it, it changes one thing in the signing call (x509 -req), so
// the certificate issue gets back is not the one it asked for.
const userIdentityTamperingOpenSSL = `#!/usr/bin/python3
import os, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
marker = os.path.join(HERE, "openssl.tamper")
if args[:2] == ["x509", "-req"] and os.path.exists(marker):
    tamper = open(marker).read().strip()
    if tamper == "days":
        args[args.index("-days") + 1] = "500"
    elif tamper == "serial":
        args[args.index("-set_serial") + 1] = "0x1234"
    elif tamper == "digest":
        args[args.index("-sha256")] = "-sha384"
    elif tamper == "server-auth":
        i = args.index("-extfile") + 1
        text = open(args[i]).read().replace("extendedKeyUsage = clientAuth", "extendedKeyUsage = clientAuth, serverAuth")
        args[i] = os.path.join(HERE, "tampered.cnf")
        open(args[i], "w").write(text)
    elif tamper == "key":
        # Sign another CSR, so the certificate carries another key.
        other = os.path.join(HERE, "other.csr")
        subprocess.run(["/usr/bin/openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-keyout", os.path.join(HERE, "other.key"), "-subj", "/CN=claude", "-out", other],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        args[args.index("-in") + 1] = other
    elif tamper in ("issuer", "same-subject-ca"):
        # Sign with another RSA CA: one with its own subject, or the user
        # CA's certificate signed again with another key, so the subject
        # and issuer names match and only the signature does not.
        key, ca = os.path.join(HERE, "other-ca.key"), os.path.join(HERE, "other-ca.pem")
        subprocess.run(["/usr/bin/openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", key],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if tamper == "issuer":
            make = ["req", "-x509", "-new", "-key", key, "-subj", "/CN=Another CA", "-days", "30", "-out", ca]
        else:
            make = ["x509", "-in", args[args.index("-CA") + 1], "-key", key, "-out", ca]
        subprocess.run(["/usr/bin/openssl"] + make, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        args[args.index("-CA") + 1], args[args.index("-CAkey") + 1] = ca, key
    else:
        sys.exit("unknown tamper " + tamper)
os.execv("/usr/bin/openssl", ["/usr/bin/openssl"] + args)
`

// TestUserIdentityIssueChecksWhatOpenSSLSigned makes openssl sign something
// other than what issue asked for, one change at a time. issue reads the
// result back, refuses to record it, and leaves every box file as it was.
// The same fake openssl with no change gives a certificate issue records.
func TestUserIdentityIssueChecksWhatOpenSSLSigned(t *testing.T) {
	t.Parallel()
	requireUserIdentityOpenSSL3(t)
	b := newUserIdentityBox(t)
	b.mustOK(b.box("init-ca", "--apply"), "init-ca")
	b.mustOK(b.caller("request", "--name", "claude"), "request")
	csr := filepath.Join(b.root, "claude.csr")
	writeUserIdentityFile(t, csr, mustReadUserIdentityFile(t, filepath.Join(b.callerDir("claude"), "request.csr")), 0o644)
	fake := filepath.Join(b.root, "fake-openssl")
	if err := os.Mkdir(fake, 0o755); err != nil {
		t.Fatal(err)
	}
	writeUserIdentityFile(t, filepath.Join(fake, "openssl"), []byte(userIdentityTamperingOpenSSL), 0o755)
	fields := b.layoutFields()
	fields["openssl_bin"] = filepath.Join(fake, "openssl")
	b.writeLayout(fields)
	out := filepath.Join(b.root, "claude.crt")

	// The cases share one box and fake openssl, so they run in order.
	for _, tc := range []struct{ tamper, want string }{
		{"days", "outlasts the CA"},
		{"days", "validity is not the expected window"},
		{"serial", "serial differs from the one requested"},
		{"digest", "not signed with sha256WithRSAEncryption"},
		{"server-auth", "extended key usage is not exactly clientAuth"},
		{"key", "public key differs from the CSR's"},
		{"issuer", "issuer is not the user CA"},
		{"same-subject-ca", "openssl does not verify it against the user CA for client use"},
	} {
		t.Run(tc.tamper+": "+tc.want, func(t *testing.T) {
			writeUserIdentityFile(t, filepath.Join(fake, "openssl.tamper"), []byte(tc.tamper), 0o644)
			before := b.snapshot()
			run := b.box("issue", "--name", "claude", "--csr", csr, "--out", out, "--apply")
			if run.code != 1 || run.result() != "failed" ||
				!strings.Contains(run.message(), "signed certificate check failed, nothing recorded") || !strings.Contains(run.message(), tc.want) {
				t.Fatalf("issue with openssl changing %s: want failed with %q\n%s", tc.tamper, tc.want, run)
			}
			requireSameUserIdentitySnapshot(t, before, b.snapshot(), "issue of a tampered certificate")
			if _, err := os.Lstat(out); !os.IsNotExist(err) {
				t.Fatalf("issue wrote %s: %v", out, err)
			}
		})
	}

	if err := os.Remove(filepath.Join(fake, "openssl.tamper")); err != nil {
		t.Fatal(err)
	}
	b.mustOK(b.box("issue", "--name", "claude", "--csr", csr, "--out", out, "--apply"), "issue through the fake openssl with no change")
	b.mustOK(b.caller("install", "--name", "claude", "--cert", out), "install")
}

// userIdentityLoadESConfig loads an es.json with ES's own loader, as ES does
// at startup.
func userIdentityLoadESConfig(path string) error {
	_, err := esconfig.Load(path)
	return err
}

// TestUserIdentityNetworkGrantFollowsTheRunbook follows "Network access" in
// step 6 of the runbook. allow adds no workload grant rule, and its plan
// names the step that adds one. The runbook's flock command makes a missing
// lock file 0600 under root's usual umask, and its lock ends with the shell
// it opens. While it holds the helper's lock, the helper refuses and changes
// nothing. The runbook's rule, added by hand after allow, loads in ES's own
// loader and status stays ok; before allow, ES refuses the same rule. revoke
// removes it, and ES loads what is left.
func TestUserIdentityNetworkGrantFollowsTheRunbook(t *testing.T) {
	t.Parallel()
	requireUserIdentityOpenSSL3(t)
	const lockPath = "/run/execution-substrate-remote-alpha-user-identity.lock"
	runbook := string(mustReadUserIdentityFile(t, filepath.Join(executionSubstrateRepoRoot, ".runbooks", "system",
		"Governed Execution ES Remote Alpha User Identity.md")))
	start, end := strings.Index(runbook, "### 6. Allow the identity"), strings.Index(runbook, "### 7. Check from the caller's machine")
	if start < 0 || end < start {
		t.Fatal("the runbook has no step 6 before step 7")
	}
	step6 := runbook[start:end]
	if !strings.Contains(step6, "**Network access, only if this caller's runs need it.**") {
		t.Fatal(`step 6 of the runbook has no "Network access" part`)
	}
	var lockLine string
	for _, line := range strings.Split(step6, "\n") {
		if line = strings.TrimSpace(line); strings.Contains(line, "flock ") && strings.Contains(line, " "+lockPath+" ") {
			if lockLine != "" {
				t.Fatalf("step 6 of the runbook gives two flock commands for %s", lockPath)
			}
			lockLine = line
		}
	}
	if lockLine == "" {
		t.Fatalf("step 6 of the runbook gives no flock command for %s", lockPath)
	}
	// The command whole: -n so that it returns at once while a tool holds
	// the lock (re-check 19, F19-2), -o so that a process its shell leaves
	// in the background does not keep the lock, umask 077 so that a lock
	// file it makes is 0600, and the parentheses so that exec replaces a
	// subshell, not the owner's own shell. The subtests below run it.
	if want := "(umask 077 && exec flock -n -o " + lockPath + " bash)"; lockLine != want {
		t.Fatalf("step 6 of the runbook gives the flock command %q, want %q", lockLine, want)
	}
	// startLocked runs the runbook's flock command with the lock at path, in
	// a bash with root's usual umask 022, and returns once the shell it
	// opens has run its first command. done ends that shell and waits for
	// the command to end.
	startLocked := func(t *testing.T, path string) (shell io.Writer, done func()) {
		t.Helper()
		held := exec.Command("/bin/bash", "-c", "umask 022; "+strings.Replace(lockLine, lockPath, userIdentityShellQuote(path), 1))
		held.Dir = t.TempDir()
		held.Env = []string{"PATH=/usr/bin:/bin"}
		in, err := held.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		held.Stdout, held.Stderr = &out, &out
		if err := held.Start(); err != nil {
			t.Fatalf("the runbook's flock command: %v", err)
		}
		marker := filepath.Join(held.Dir, "locked")
		if _, err := fmt.Fprintf(in, "touch %s\n", userIdentityShellQuote(marker)); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if _, err := os.Stat(marker); err == nil {
				break
			}
			if time.Now().After(deadline) {
				in.Close()
				_ = held.Wait()
				t.Fatalf("the shell the runbook's flock command opens did not run its first command: %s", out.String())
			}
		}
		return in, func() {
			t.Helper()
			in.Close()
			if err := held.Wait(); err != nil {
				t.Fatalf("the runbook's flock command: %v: %s", err, out.String())
			}
		}
	}
	lockHeld := func(t *testing.T, path string) bool {
		t.Helper()
		fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(fd)
		switch err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); {
		case err == nil:
			return false
		case errors.Is(err, syscall.EWOULDBLOCK):
			return true
		default:
			t.Fatal(err)
			return false
		}
	}

	// /run is emptied at every boot, so the runbook's command may be the
	// first to make the lock file. It makes it 0600 even under umask 022,
	// as the tools make it, so no other account can open it and hold the
	// lock (re-check 18, F18-1). Its lock ends when the shell ends, also
	// while a process started there in the background goes on.
	t.Run("the flock command where no lock file exists", func(t *testing.T) {
		t.Parallel()
		fresh := filepath.Join(t.TempDir(), "run", filepath.Base(lockPath))
		if err := os.Mkdir(filepath.Dir(fresh), 0o755); err != nil {
			t.Fatal(err)
		}
		shell, done := startLocked(t, fresh)
		info, err := os.Lstat(fresh)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("the lock file the runbook's command made: %v, %v; want a regular file with mode 0600", info, err)
		}
		if !lockHeld(t, fresh) {
			t.Fatal("the shell the runbook's command opens does not hold the lock")
		}
		pidFile := filepath.Join(filepath.Dir(fresh), "background.pid")
		if _, err := fmt.Fprintf(shell, "sleep 300 </dev/null >/dev/null 2>&1 & echo $! > %s\n", userIdentityShellQuote(pidFile)); err != nil {
			t.Fatal(err)
		}
		var pid int
		for deadline := time.Now().Add(60 * time.Second); pid == 0; time.Sleep(20 * time.Millisecond) {
			if text, err := os.ReadFile(pidFile); err == nil && strings.HasSuffix(string(text), "\n") {
				if pid, err = strconv.Atoi(strings.TrimSpace(string(text))); err != nil {
					t.Fatal(err)
				}
			} else if time.Now().After(deadline) {
				t.Fatal("the locked shell did not start its background process")
			}
		}
		t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
		done()
		if lockHeld(t, fresh) {
			t.Error("a process the locked shell left running in the background still holds the lock after the shell ended")
		}
	})
	// While another run holds the lock, the command returns at once with
	// exit status 1 and opens no shell, as step 6 says: a flock without -n
	// would wait for that run to end (re-check 19, F19-2).
	t.Run("the flock command while another run holds the lock", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		lock := filepath.Join(dir, filepath.Base(lockPath))
		fd, err := syscall.Open(lock, syscall.O_RDWR|syscall.O_CREAT|syscall.O_CLOEXEC, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(fd)
		if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(dir, "shell-ran")
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/bin/bash", "-c", "umask 022; "+strings.Replace(lockLine, lockPath, userIdentityShellQuote(lock), 1))
		cmd.Dir = dir
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		cmd.Stdin = strings.NewReader("touch " + userIdentityShellQuote(marker) + "\n")
		// On a timeout, end the whole process group: the subshell that runs
		// flock would otherwise keep waiting, and keep the pipes open.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		cmd.WaitDelay = 60 * time.Second
		out, err := cmd.CombinedOutput()
		if ctx.Err() != nil {
			t.Fatal("the runbook's flock command waited for the lock another run holds, where step 6 says it returns at once with exit status 1")
		}
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 {
			t.Fatalf("the runbook's flock command while another run holds the lock: %v, output %q; want exit status 1", err, out)
		}
		if _, err := os.Lstat(marker); err == nil {
			t.Fatal("the runbook's flock command opened its shell while another run held the lock")
		}
	})
	const fence = "```json\n"
	i := strings.Index(step6, fence)
	if i < 0 || strings.Count(step6, fence) != 1 {
		t.Fatal("step 6 of the runbook must give its rule in exactly one json block")
	}
	block := step6[i+len(fence):]
	block = strings.TrimSpace(block[:strings.Index(block, "```")])

	b := newUserIdentityBox(t)
	b.mint("claude")
	const claudeID = "spiffe://execution.internal/user/claude"
	plan := b.box("allow", "--name", "claude")
	for _, want := range []string{"add no network grant", "network_access_not_granted", "a rule naming " + claudeID + " to admission_policy.workload_grants.rules in " + b.esConfig, "step 6"} {
		if plan.result() != "planned" || !strings.Contains(plan.stdout, want) {
			t.Fatalf("allow's plan does not say %q:\n%s", want, plan)
		}
	}
	var doc struct {
		Verification struct {
			Provenance struct {
				KeyID string `json:"key_id"`
			} `json:"provenance"`
		} `json:"verification"`
	}
	if err := json.Unmarshal(mustReadUserIdentityFile(t, b.esConfig), &doc); err != nil || doc.Verification.Provenance.KeyID == "" {
		t.Fatalf("es.json has no verification.provenance.key_id: %v", err)
	}
	ruleText := strings.NewReplacer("<name>", "claude", "<provenance key ID>", doc.Verification.Provenance.KeyID).Replace(block)
	if strings.ContainsAny(ruleText, "<>") {
		t.Fatalf("the runbook's rule has a placeholder that step 6 does not name: %s", ruleText)
	}
	var rule map[string]any
	if err := json.Unmarshal([]byte(ruleText), &rule); err != nil {
		t.Fatalf("the runbook's rule is not one JSON object: %v\n%s", err, ruleText)
	}
	addRule := func() {
		handEditUserIdentityConfig(t, b.esConfig, func(doc map[string]any) {
			grants := doc["admission_policy"].(map[string]any)["workload_grants"].(map[string]any)
			grants["rules"] = append(grants["rules"].([]any), rule)
		})
	}

	// Before allow, ES refuses the rule at startup: the allowlist does not
	// admit its caller.
	before := mustReadUserIdentityFile(t, b.esConfig)
	addRule()
	if err := userIdentityLoadESConfig(b.esConfig); err == nil || !strings.Contains(err.Error(), "caller_principal must be a caller authorization.allowed_spiffe_path_prefixes admits") {
		t.Fatalf("es/config with the runbook's rule before allow: want the caller refused, got %v", err)
	}
	editUserIdentityFile(t, b.esConfig, func(string) string { return string(before) })

	b.mustOK(b.box("allow", "--name", "claude", "--apply"), "allow")
	if strings.Contains(string(mustReadUserIdentityFile(t, b.esConfig)), claudeID) {
		t.Fatal("allow wrote a workload grant rule naming user/claude")
	}

	// The runbook's flock command, with the fixture's lock path, opens a
	// shell that holds the lock; the edit is made while it does.
	_, done := startLocked(t, b.lock)
	snapshot := b.snapshot()
	if run := b.box("revoke", "--name", "claude", "--apply"); run.result() != "refused" || !strings.Contains(run.message(), "holds the lock") {
		t.Fatalf("revoke while the runbook's flock command holds the lock: want refused\n%s", run)
	}
	requireSameUserIdentitySnapshot(t, snapshot, b.snapshot(), "a revoke refused while the runbook's flock command holds the lock")
	addRule()
	done()

	if err := userIdentityLoadESConfig(b.esConfig); err != nil {
		t.Fatalf("es/config refuses es.json with the runbook's rule after allow: %v", err)
	}
	if s := b.box("status"); s.result() != "ok" {
		t.Fatalf("status with the runbook's rule for an active name:\n%s", s)
	}
	b.mustOK(b.box("revoke", "--name", "claude", "--apply"), "revoke")
	if strings.Contains(string(mustReadUserIdentityFile(t, b.esConfig)), claudeID) {
		t.Fatal("revoke left the runbook's rule for user/claude in es.json")
	}
	if err := userIdentityLoadESConfig(b.esConfig); err != nil {
		t.Fatalf("es/config refuses es.json after revoke: %v", err)
	}
	if s := b.box("status"); s.result() != "ok" {
		t.Fatalf("status after revoke:\n%s", s)
	}
}
