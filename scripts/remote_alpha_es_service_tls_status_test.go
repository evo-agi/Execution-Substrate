package scripts_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
)

func remoteAlphaESServiceTLSStatusCollectorPath() string {
	return filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_es_tls_status.py")
}

// The standard local boundary of the collector's process cleanup, as Python
// lines for a fixture that has loaded the collector as "module". The lines
// import what they use under names of their own, so they need nothing else
// of the fixture, and in particular no import of os.
//
// Every fixed command of the collector runs in its own PID namespace, which
// only root on the target can open. A fixture that is not a root test of the
// containment replaces the namespace by an object that does nothing, and the
// namespace part of the capability probe with it. The containment has its own
// tests, with a deterministic backend and, as root, with the real kernel.
const remoteAlphaESStatusLocalChildNamespace = `module.ChildNamespace=type("LocalChildNamespace",(),{"open":lambda self:None,"restore":lambda self:None,"end":lambda self,fixed_child:True,"close":lambda self:False})
module.validate_child_namespace=lambda: None
`

// The cleanup reaches the target's process table through three functions:
// scan_group_members lists /proc, signal_same_group_members uses pidfd_open
// and pidfd_send_signal, and read_proc_identity reads /proc/<pid>/stat and
// confirms absence with pidfd_open. A local fixture replaces all three
// together with the probe that would have proved them. Replacing only some of
// them leaves the rest reading the real host: beside invented identities
// where /proc exists, and without an end where neither /proc nor pidfd_open
// exists, because a listed process can then never be confirmed absent.
//
// With the stand-in scan, the only caller of read_proc_identity is the
// absence check after the reap, where the true answer is that no listed
// process is still present.
//
// Two further lines make a broken fixture fail instead of misleading or
// hanging. The two readers below read_proc_identity are target-only and
// unreachable here; a fixture that reaches one ends itself with status 97. A
// fixture that is still running after LOCAL_FIXTURE_BOUND seconds, 120 unless
// the fixture set the name before these lines, prints the stack of every
// thread and ends itself with status 98. The bound uses the real-time timer
// and SIGALRM, which the collector does not use, and no thread.
//
// TestRemoteAlphaESServiceTLSStatusLocalBoundary... hold these properties.
const remoteAlphaESStatusLocalProcessBoundary = `# Local generated fixtures inject the target-only process capability boundary.
import faulthandler as _faulthandler,os as _os,signal as _signal
module.validate_process_capability=lambda: None
module.PROCESS_CAPABILITY_READY=True
module.scan_group_members=lambda pgid: [(pgid,0)]
module.signal_same_group_members=lambda pgid,signum: _os.kill(pgid,signum)
module.read_proc_identity=lambda pid: None
` + remoteAlphaESStatusLocalChildNamespace + `def _target_only(name):
    def reached(*_args,**_kwargs):
        _os.write(2,("local fixture reached the target-only host path: "+name+"\n").encode());_os._exit(97)
    return reached
module.read_proc_stat_identity=_target_only("read_proc_stat_identity")
module.process_absent=_target_only("process_absent")
def _fixture_overdue(_signum,_frame):
    _os.write(2,b"local fixture exceeded its bound\n");_faulthandler.dump_traceback(all_threads=True);_os._exit(98)
_signal.signal(_signal.SIGALRM,_fixture_overdue)
_signal.setitimer(_signal.ITIMER_REAL,globals().get("LOCAL_FIXTURE_BOUND",120.0))
`

// This helper runs only a non-main parser fixture in a local Python child.
// It never invokes the collector entry point or a real OpenSSL child.
func runRemoteAlphaESServiceTLSStatusX509TextFixture(t *testing.T, probe string, stdin []byte, paths ...string) map[string]bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	args := append([]string{"-I", "-B", "-c", probe, remoteAlphaESServiceTLSStatusCollectorPath()}, paths...)
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", args...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	cmd.Stdin = bytes.NewReader(stdin)
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("local x509 text fixture timed out: %v", ctx.Err())
	}
	if err != nil {
		t.Fatalf("local x509 text fixture: %v\n%s", err, output)
	}
	var result map[string]bool
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatalf("local x509 text fixture JSON: %v\n%s", err, output)
	}
	return result
}

func TestRemoteAlphaESServiceTLSStatusCollectorSourceBoundary(t *testing.T) {
	source := mustRead(t, remoteAlphaESServiceTLSStatusCollectorPath())
	assertContainsAll(t, "dedicated status collector", source,
		"artifact-registry", "execution-governance",
		"es-service-tls-status-summary.json", "es-governance-tls-status-summary.json",
		"es-service-tls-status-summary.v1", "es-governance-tls-status-summary.v1",
		"finalized", "os.replace", "os._exit(0)",
	)
	assertContainsNone(t, "dedicated status collector forbidden renewal path", source,
		"remote_alpha_es_service_tls_renew", "--execute-renew", "systemctl", "curl",
		"private-backups", "shell=True", "subprocess.run(", "tempfile", "mkstemp", "/var/tmp/",
	)
}

// The collector writes where the docs and the operator's help say it does:
// its real folder walk goes from "/" through STATUS_ROOT and nowhere else, and
// STATUS_ROOT is the documented path. The walk runs with stand-ins for the
// file system calls, because the real folders are root's on the target.
func TestRemoteAlphaESServiceTLSStatusWalksTheDocumentedStatusFolder(t *testing.T) {
	const documented = "/var/lib/execution-substrate-remote-alpha/status"
	const probe = `
import importlib.util,json,sys
spec=importlib.util.spec_from_file_location("collector",sys.argv[1])
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
import os
opens=[];anchors=[];flags_seen=[];checked=[];modes=[];entries=[];infos=[]
class Info:
    def __init__(self,fd): self.fd=fd
def fake_open(path,flags,dir_fd=None):
    opens.append(path);anchors.append(dir_fd);flags_seen.append(flags);return 1000+len(opens)
def fake_check(fd,exact_mode=None):
    checked.append(fd);modes.append(exact_mode);return Info(fd)
def fake_same_entry(parent,name,info):
    entries.append("%d/%s"%(parent,name));infos.append(info.fd if isinstance(info,Info) else None)
m.os.open=fake_open
m.os.close=lambda fd:None
m.check_protected_dir=fake_check
m.same_entry=fake_same_entry
fd=m.open_status_dir()
print(json.dumps({"root":m.STATUS_ROOT,"opens":opens,"anchors":anchors,"checked":checked,"modes":modes,"entries":entries,"fd":fd,
                  "flags":flags_seen,"want_flags":os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,"infos":infos,
                  "summaries":sorted(scope["canonical"] for scope in m.SCOPES.values())}))
`
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", probe, remoteAlphaESServiceTLSStatusCollectorPath())
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("status walk probe: %v\n%s", err, output)
	}
	var got struct {
		Root      string   `json:"root"`
		Opens     []string `json:"opens"`
		Anchors   []*int   `json:"anchors"`
		Checked   []int    `json:"checked"`
		Modes     []*int   `json:"modes"`
		Entries   []string `json:"entries"`
		FD        int      `json:"fd"`
		Flags     []int    `json:"flags"`
		WantFlags int      `json:"want_flags"`
		Infos     []*int   `json:"infos"`
		Summaries []string `json:"summaries"`
	}
	if err := json.Unmarshal(output, &got); err != nil {
		t.Fatalf("status walk probe JSON: %v\n%s", err, output)
	}
	if got.Root != documented {
		t.Fatalf("STATUS_ROOT = %q, want the documented %q", got.Root, documented)
	}
	if want := []string{"/", "var", "lib", "execution-substrate-remote-alpha", "status"}; strings.Join(got.Opens, "|") != strings.Join(want, "|") {
		t.Fatalf("status walk opens %q, want %q", got.Opens, want)
	}
	if "/"+strings.Join(got.Opens[1:], "/") != got.Root || got.FD != 1000+len(got.Opens) {
		t.Fatalf("status walk ends at %q (fd %d), want STATUS_ROOT %q (fd %d)", "/"+strings.Join(got.Opens[1:], "/"), got.FD, got.Root, 1000+len(got.Opens))
	}
	// Each folder is opened from the one just checked, never by path, and
	// is checked to be the entry its parent names.
	var anchors []string
	for _, anchor := range got.Anchors {
		if anchor == nil {
			anchors = append(anchors, "none")
		} else {
			anchors = append(anchors, fmt.Sprint(*anchor))
		}
	}
	if want := "none 1001 1002 1003 1004"; strings.Join(anchors, " ") != want {
		t.Fatalf("status walk opens each folder from %q, want %q", strings.Join(anchors, " "), want)
	}
	if want := "[1001 1002 1003 1004 1005]"; fmt.Sprint(got.Checked) != want {
		t.Fatalf("status walk checks folders %v, want %s", got.Checked, want)
	}
	if want := "1001/var 1002/lib 1003/execution-substrate-remote-alpha 1004/status"; strings.Join(got.Entries, " ") != want {
		t.Fatalf("status walk confirms entries %q, want %q", strings.Join(got.Entries, " "), want)
	}
	// Each entry is compared with what checking the child folder it opened
	// returned, not with nothing or another folder's result.
	var infos []string
	for _, info := range got.Infos {
		if info == nil {
			infos = append(infos, "none")
		} else {
			infos = append(infos, fmt.Sprint(*info))
		}
	}
	if want := "1002 1003 1004 1005"; strings.Join(infos, " ") != want {
		t.Fatalf("status walk compares the entries with the checks of folders %q, want %q", strings.Join(infos, " "), want)
	}
	// Every open, "/" included, is read-only, of a folder, refuses to follow
	// a symbolic link, and closes on exec.
	if len(got.Flags) != len(got.Opens) {
		t.Fatalf("status walk recorded %d open flags for %d opens", len(got.Flags), len(got.Opens))
	}
	for i, flags := range got.Flags {
		if flags != got.WantFlags {
			t.Fatalf("status walk opens %q with flags %#x, want O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC (%#x)", got.Opens[i], flags, got.WantFlags)
		}
	}
	var modes []string
	for _, mode := range got.Modes {
		if mode == nil {
			modes = append(modes, "any")
		} else {
			modes = append(modes, fmt.Sprintf("%04o", *mode))
		}
	}
	if want := "any any any 0755 0755"; strings.Join(modes, " ") != want {
		t.Fatalf("status walk modes %q, want %q (\"/\", var and lib root-owned without group or other write; the two protected folders exact 0755)", strings.Join(modes, " "), want)
	}
	for _, doc := range []string{
		".docs/standing_rules/remote_alpha_operator_routes.md",
		".docs/system_overview/remote_supported_host_alpha.md",
		".docs/system_overview/artifact_hygiene.md",
	} {
		text := mustRead(t, filepath.Join(executionSubstrateRepoRoot, doc))
		assertContainsAll(t, doc+" status folder", text, got.Root)
		assertContainsNone(t, doc+" old status folder", text, "execution-substrate-remote-alpha/v1")
	}
	operator := mustRead(t, remoteAlphaOperatorScriptPath())
	for _, summary := range got.Summaries {
		assertContainsAll(t, "operator help names the summary under STATUS_ROOT", operator, got.Root+"/"+summary)
	}
	assertContainsNone(t, "operator old status folder", operator, "execution-substrate-remote-alpha/v1")
}

func TestRemoteAlphaESServiceTLSStatusRejectsUnsupportedCLI(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"--scope", "unknown"},
		{"--scope", "artifact-registry", "--execute-renew"},
		{"--scope", "execution-governance", "--summary-path", "/tmp/x"},
		{"--scope", "artifact-registry", "--config-path", "/tmp/x"},
	} {
		cmd := exec.Command("/usr/bin/python3", append([]string{"-I", "-B", remoteAlphaESServiceTLSStatusCollectorPath()}, args...)...)
		cmd.Dir = executionSubstrateRepoRoot
		cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
		output, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("unsupported args %q unexpectedly succeeded: %s", args, output)
		}
		if strings.Contains(string(output), "/tmp/x") {
			t.Fatalf("unsupported args echoed override path: %s", output)
		}
	}
}

func TestRemoteAlphaESServiceTLSStatusInputFIFORefusal(t *testing.T) {
	const probe = `
import importlib.util,json,os,pathlib,stat,sys
source,path,kind,previous=sys.argv[1:]
spec=importlib.util.spec_from_file_location("status_fifo",source)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
` + remoteAlphaESStatusLocalProcessBoundary + `module.check_extended=lambda _fd: None
module.check_input_ancestor=lambda info: None if stat.S_ISDIR(info.st_mode) else (_ for _ in ()).throw(module.Incomplete("ancestor"))
module.run_fixed=lambda *_a,**_k: (_ for _ in ()).throw(AssertionError("child started for FIFO"))
prior=pathlib.Path(previous).read_bytes()
try:
    if kind in ("required_config","optional_config"):
        module.CONFIG["fixture"]=path
        module.read_config("fixture",kind=="required_config")
    elif kind=="key":
        module.key_pair("fixture",{"public_key_sha256":"a"*64},path)
    else:
        module.cert_role(("fixture",path,"ca" if kind=="anchor" else "server",None,None))
    refused=False
except module.Incomplete:
    refused=True
print(json.dumps({"refused":refused,"previous_unchanged":pathlib.Path(previous).read_bytes()==prior,
                  "no_lock_or_pipe":not list(pathlib.Path(previous).parent.glob("*.lock")) and not list(pathlib.Path(previous).parent.glob("*.pipe"))}))
`
	for _, scope := range []string{"artifact-registry", "execution-governance"} {
		t.Run(scope, func(t *testing.T) {
			var f *remoteAlphaESServiceTLSFixture
			if scope == "artifact-registry" {
				f = setupRemoteAlphaESServiceTLSFixture(t, false)
			} else {
				f = setupRemoteAlphaESGovernanceTLSFixture(t, false)
			}
			base := f.arsTLSDir
			required, optional, cert, key := f.arsConfig, f.egsConfig, "ars-server-cert.pem", "ars-server-key.pem"
			if scope == "execution-governance" {
				base = f.egsTLSDir
				required, optional, cert, key = f.egsConfig, f.arsConfig, "egs-server-cert.pem", "egs-server-key.pem"
			}
			previous := filepath.Join(f.root, "previous-generation.json")
			writeFile(t, previous, []byte("previous generation\n"), 0o600)
			for _, tc := range []struct{ kind, path string }{
				{"required_config", required}, {"optional_config", optional},
				{"certificate", filepath.Join(base, cert)}, {"key", filepath.Join(base, key)},
				{"anchor", filepath.Join(base, "runtime-ca.pem")},
			} {
				t.Run(tc.kind, func(t *testing.T) {
					original, err := os.ReadFile(tc.path)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.Remove(tc.path); err != nil {
						t.Fatal(err)
					}
					if err := syscall.Mkfifo(tc.path, 0o600); err != nil {
						t.Fatal(err)
					}
					defer func() {
						_ = os.Remove(tc.path)
						_ = os.WriteFile(tc.path, original, 0o600)
					}()
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					defer cancel()
					cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", probe,
						remoteAlphaESServiceTLSStatusCollectorPath(), tc.path, tc.kind, previous)
					cmd.Dir = executionSubstrateRepoRoot
					cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
					output, err := cmd.CombinedOutput()
					if ctx.Err() != nil {
						t.Fatalf("FIFO leaf blocked without a writer: %v", ctx.Err())
					}
					if err != nil {
						t.Fatalf("FIFO probe: %v\n%s", err, output)
					}
					var result map[string]bool
					if err := json.Unmarshal(output, &result); err != nil {
						t.Fatalf("FIFO result: %v\n%s", err, output)
					}
					for label, ok := range result {
						if !ok {
							t.Errorf("%s false", label)
						}
					}
				})
			}
		})
	}
}

func TestRemoteAlphaESServiceTLSStatusLeafSwapToFIFORefusal(t *testing.T) {
	f := setupRemoteAlphaESServiceTLSFixture(t, false)
	const probe = `
import importlib.util,json,os,pathlib,stat,sys
source,path=sys.argv[1:]
spec=importlib.util.spec_from_file_location("status_fifo_swap",source)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
` + remoteAlphaESStatusLocalProcessBoundary + `module.check_extended=lambda _fd: None
module.check_input_ancestor=lambda info: None if stat.S_ISDIR(info.st_mode) else (_ for _ in ()).throw(module.Incomplete("ancestor"))
path=pathlib.Path(path);original=path.read_bytes();real_open=os.open;swapped=[False]
def swap_before_open(name,flags,*args,**kwargs):
    if name==path.name and flags & os.O_NONBLOCK and not swapped[0]:
        swapped[0]=True;path.unlink();os.mkfifo(path,0o600)
    return real_open(name,flags,*args,**kwargs)
module.os.open=swap_before_open
try:
    try: module.open_fixed_regular(str(path),module.MAX_INPUT);refused=False
    except module.Incomplete: refused=True
finally:
    module.os.open=real_open
    if path.exists(): path.unlink()
    path.write_bytes(original)
print(json.dumps({"swapped":swapped[0],"refused":refused,"restored":path.read_bytes()==original}))
`
	for _, path := range []string{f.arsConfig, filepath.Join(f.arsTLSDir, "runtime-ca.pem")} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", probe,
				remoteAlphaESServiceTLSStatusCollectorPath(), path)
			cmd.Dir = executionSubstrateRepoRoot
			cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
			output, err := cmd.CombinedOutput()
			if ctx.Err() != nil {
				t.Fatalf("swapped FIFO blocked without writer: %v", ctx.Err())
			}
			if err != nil {
				t.Fatalf("swapped FIFO probe: %v\n%s", err, output)
			}
			var result map[string]bool
			if err := json.Unmarshal(output, &result); err != nil {
				t.Fatalf("swapped FIFO result: %v\n%s", err, output)
			}
			for label, ok := range result {
				if !ok {
					t.Errorf("%s false", label)
				}
			}
		})
	}
}

// The generated fixture redirects only source-controlled fixed paths inside a
// private test tree. The production CLI has no fixture or path override.
func runRemoteAlphaESTLSFixture(t *testing.T, f *remoteAlphaESServiceTLSFixture, scope string, previous ...string) map[string]any {
	t.Helper()
	const harness = `
import datetime, importlib.util, json, os, pathlib, re, stat, sys
source, root, scope, previous = sys.argv[1:]
spec = importlib.util.spec_from_file_location("status_fixture", source)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
` + remoteAlphaESStatusLocalProcessBoundary + `root = pathlib.Path(root).resolve()
fixed = {
    "/etc/execution-substrate/ars-tls": str(root / "etc/execution-substrate/ars-tls"),
    "/etc/execution-substrate/egs-tls": str(root / "etc/execution-substrate/egs-tls"),
    "/etc/execution-substrate/es-tls": str(root / "etc/execution-substrate/es-tls"),
    "/etc/execution-substrate/tls": str(root / "etc/execution-substrate/tls"),
    "/etc/execution-substrate/": str(root / "etc/execution-substrate") + "/",
}
def relocate(value):
    if isinstance(value, str):
        for old, new in fixed.items():
            if value.startswith(old): return new + value[len(old):]
        return value
    if isinstance(value, tuple): return tuple(relocate(item) for item in value)
    if isinstance(value, dict): return {key: relocate(item) for key, item in value.items()}
    return value
module.SCOPES = relocate(module.SCOPES)
module.CONFIG = relocate(module.CONFIG)
module.check_extended = lambda _fd: None  # generated local fixture has no fd-xattr API
def fixture_ancestor(info):
    if not stat.S_ISDIR(info.st_mode): raise module.Incomplete("fixture_ancestor_unsafe")
    if info.st_uid not in (0, os.getuid()): raise module.Incomplete("fixture_ancestor_owner")
module.check_input_ancestor = fixture_ancestor
original_run_fixed = module.run_fixed
expected_ca = (root / "etc/execution-substrate" / ("ars-tls" if scope == "artifact-registry" else "egs-tls") / "runtime-ca.pem").read_bytes()
def fixture_run_fixed(argv, input_bytes=None, anchor_bytes=None):
    if len(argv) > 2 and argv[1] == "verify":
        expected = [module.OPENSSL, "verify", "-trusted", module.TRUST_FD_OPERAND, "-purpose"]
        assert list(argv[:5]) == expected and argv[-1] == "/dev/stdin"
        assert argv[5] in ("sslclient", "sslserver")
        assert (list(argv[6:-1]) == [] if argv[5] == "sslclient" else
                list(argv[6:-1]) == ["-verify_hostname", "server.artifact-registry.internal" if scope == "artifact-registry" else "server.execution-governance.internal"])
        assert isinstance(input_bytes, bytes) and isinstance(anchor_bytes, bytes)
        code, metadata, error = original_run_fixed((module.OPENSSL,"x509","-in","/dev/stdin","-noout","-subject","-issuer","-dates","-nameopt","RFC2253"), input_bytes)
        assert code == 0 and not error
        fields = metadata.decode().splitlines()
        subject = fields[0].split("CN=", 1)[1]
        before = module.parse_openssl_time(fields[2].split("=", 1)[1])
        after = module.parse_openssl_time(fields[3].split("=", 1)[1])
        now = datetime.datetime.now(datetime.timezone.utc)
        before_dt = datetime.datetime.strptime(before, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
        after_dt = datetime.datetime.strptime(after, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
        if now > after_dt:
            root_error = "CN = Remote Alpha Internal Runtime Root CA\nerror 10 at 1 depth lookup:certificate has expired\n"
            leaf_error = "CN = " + subject + "\nerror 10 at 0 depth lookup:certificate has expired\n"
            return 2, ((root_error * 3) + leaf_error + "/dev/stdin: verification failed: 10 (certificate has expired)\n").encode(), b""
        if now < before_dt:
            return 2, ("CN = " + subject + "\nerror 9 at 0 depth lookup:certificate is not yet valid\n/dev/stdin: verification failed: 9 (certificate is not yet valid)\n").encode(), b""
        if anchor_bytes != expected_ca:
            return 2, ("CN = " + subject + "\nerror 20 at 0 depth lookup:unable to get local issuer certificate\n/dev/stdin: verification failed: 20 (unable to get local issuer certificate)\n").encode(), b""
        if argv[5] == "sslserver":
            code, text, error = original_run_fixed((module.OPENSSL,"x509","-in","/dev/stdin","-noout","-text"), input_bytes)
            assert code == 0 and not error
            san = re.search(rb"X509v3 Subject Alternative Name:\s*\n\s*([^\n]+)", text)
            if san is None or argv[7].encode() not in san.group(1):
                return 2, b"", ("CN=" + subject + "\nerror 62 at 0 depth lookup: hostname mismatch\nerror /dev/stdin: verification failed\n").encode()
        return 0, b"/dev/stdin: OK\n", b""
    return original_run_fixed(argv, input_bytes, anchor_bytes)
module.run_fixed = fixture_run_fixed
if previous:
    original_token_hex=module.secrets.token_hex
    sequence=iter((previous,"f"*32))
    module.secrets.token_hex=lambda n: next(sequence) if n==16 else original_token_hex(n)
record = module.collect(scope, previous or None)
print(module.encode_document(record, scope).decode(), end="")
`
	prior := ""
	if len(previous) > 0 {
		prior = previous[0]
	}
	cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-c", harness,
		remoteAlphaESServiceTLSStatusCollectorPath(), f.root, scope, prior)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("status fixture %s failed: %v\n%s", scope, err, output)
	}
	var record map[string]any
	if err := json.Unmarshal(output, &record); err != nil {
		t.Fatalf("status fixture JSON: %v\n%s", err, output)
	}
	return record
}

func statusFixtureCodes(t *testing.T, record map[string]any) []string {
	t.Helper()
	items, ok := record["blockers"].([]any)
	if !ok {
		t.Fatalf("missing blocker array: %#v", record["blockers"])
	}
	codes := make([]string, 0, len(items))
	for _, item := range items {
		code, ok := item.(string)
		if !ok {
			t.Fatalf("non-string blocker: %#v", item)
		}
		codes = append(codes, code)
	}
	return codes
}

func TestRemoteAlphaESServiceTLSStatusCollectionArtifactRegistry(t *testing.T) {
	f := setupRemoteAlphaESServiceTLSFixture(t, false)
	record := runRemoteAlphaESTLSFixture(t, f, "artifact-registry")
	assertJSONPathEquals(t, record, "result.status", "pass")
	assertJSONPathEquals(t, record, "result.ok", true)
	assertJSONPathEquals(t, record, "finalized", true)
	assertJSONPathEquals(t, record, "scope", "artifact-registry")
	assertJSONPathEquals(t, record, "route", "es-service-tls-status")
	assertJSONPathEquals(t, record, "schema_version", "execution-substrate.remote-alpha.es-service-tls-status-summary.v1")
	assertJSONPathEquals(t, record, "collector_contract", "execution-substrate.remote-alpha.es-tls-status-collector/v1")
	if got := len(record["certificates"].([]any)); got != 6 {
		t.Fatalf("P0s cert role count %d", got)
	}
	if got := len(record["key_pairs"].([]any)); got != 3 {
		t.Fatalf("P0s key pair count %d", got)
	}
	if got := len(record["verification"].([]any)); got != 4 {
		t.Fatalf("P0s chain check count %d", got)
	}
	if len(statusFixtureCodes(t, record)) != 0 {
		t.Fatalf("valid P0s fixture blocked: %v", statusFixtureCodes(t, record))
	}
	roles := []string{}
	for _, item := range record["certificates"].([]any) {
		roles = append(roles, item.(map[string]any)["label"].(string))
	}
	wantRoles := []string{"ars_trusted_runtime_client_ca", "ars_server", "ags_artifact_registry_client", "ags_artifact_registry_root_ca", "es_artifact_registry_client", "es_artifact_registry_root_ca"}
	if !slices.Equal(roles, wantRoles) {
		t.Fatalf("P0s role labels %v", roles)
	}
	wantPaths := []string{filepath.Join(f.arsTLSDir, "runtime-ca.pem"), filepath.Join(f.arsTLSDir, "ars-server-cert.pem"), filepath.Join(f.agsTLSDir, "ags-client-cert.pem"), filepath.Join(f.agsTLSDir, "runtime-ca.pem"), filepath.Join(f.esTLSDir, "artifact-registry-client-cert.pem"), filepath.Join(f.esTLSDir, "artifact-registry-root-ca.pem")}
	for i, item := range record["certificates"].([]any) {
		if got := item.(map[string]any)["path"]; got != wantPaths[i] {
			t.Fatalf("P0s role path %d = %v, want %s", i, got, wantPaths[i])
		}
	}
	for _, item := range record["verification"].([]any) {
		check := item.(map[string]any)
		if check["purpose"] == "sslserver" && check["hostname"] != "server.artifact-registry.internal" {
			t.Fatalf("P0s server verification hostname %v", check["hostname"])
		}
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	assertContainsNone(t, "bounded status metadata", string(encoded), "-----BEGIN", "PRIVATE KEY", "BEGIN CERTIFICATE", "secret payload")
}

func TestRemoteAlphaESServiceTLSStatusCollectionExecutionGovernance(t *testing.T) {
	f := setupRemoteAlphaESGovernanceTLSFixture(t, false)
	record := runRemoteAlphaESTLSFixture(t, f, "execution-governance")
	assertJSONPathEquals(t, record, "result.status", "pass")
	assertJSONPathEquals(t, record, "result.ok", true)
	assertJSONPathEquals(t, record, "scope", "execution-governance")
	assertJSONPathEquals(t, record, "route", "es-governance-tls-status")
	assertJSONPathEquals(t, record, "schema_version", "execution-substrate.remote-alpha.es-governance-tls-status-summary.v1")
	if got := len(record["certificates"].([]any)); got != 4 {
		t.Fatalf("P0t cert role count %d", got)
	}
	if got := len(record["key_pairs"].([]any)); got != 2 {
		t.Fatalf("P0t key pair count %d", got)
	}
	if got := len(record["verification"].([]any)); got != 2 {
		t.Fatalf("P0t chain check count %d", got)
	}
	if len(statusFixtureCodes(t, record)) != 0 {
		t.Fatalf("valid P0t fixture blocked: %v", statusFixtureCodes(t, record))
	}
	roles := []string{}
	for _, item := range record["certificates"].([]any) {
		roles = append(roles, item.(map[string]any)["label"].(string))
	}
	wantRoles := []string{"egs_trusted_runtime_client_ca", "egs_server", "es_execution_governance_client", "es_execution_governance_root_ca"}
	if !slices.Equal(roles, wantRoles) {
		t.Fatalf("P0t role labels %v", roles)
	}
	wantPaths := []string{filepath.Join(f.egsTLSDir, "runtime-ca.pem"), filepath.Join(f.egsTLSDir, "egs-server-cert.pem"), filepath.Join(f.esTLSDir, "execution-governance-client-cert.pem"), filepath.Join(f.esTLSDir, "execution-governance-root-ca.pem")}
	for i, item := range record["certificates"].([]any) {
		if got := item.(map[string]any)["path"]; got != wantPaths[i] {
			t.Fatalf("P0t role path %d = %v, want %s", i, got, wantPaths[i])
		}
	}
	for _, item := range record["verification"].([]any) {
		check := item.(map[string]any)
		if check["purpose"] == "sslserver" && check["hostname"] != "server.execution-governance.internal" {
			t.Fatalf("P0t server verification hostname %v", check["hostname"])
		}
	}
}

func TestRemoteAlphaESServiceTLSStatusCollectionTypedFailures(t *testing.T) {
	for _, tc := range []struct {
		name        string
		scope       string
		makeFixture func(*testing.T) *remoteAlphaESServiceTLSFixture
		mutate      func(*testing.T, *remoteAlphaESServiceTLSFixture)
		code        string
	}{
		{"expired", "artifact-registry", func(t *testing.T) *remoteAlphaESServiceTLSFixture {
			return setupRemoteAlphaESServiceTLSFixture(t, true)
		}, nil, "certificate_expired"},
		{"missing cert", "artifact-registry", func(t *testing.T) *remoteAlphaESServiceTLSFixture {
			return setupRemoteAlphaESServiceTLSFixture(t, false)
		}, func(t *testing.T, f *remoteAlphaESServiceTLSFixture) {
			if err := os.Remove(filepath.Join(f.arsTLSDir, "ars-server-cert.pem")); err != nil {
				t.Fatal(err)
			}
		}, "certificate_missing"},
		{"malformed cert", "artifact-registry", func(t *testing.T) *remoteAlphaESServiceTLSFixture {
			return setupRemoteAlphaESServiceTLSFixture(t, false)
		}, func(t *testing.T, f *remoteAlphaESServiceTLSFixture) {
			writeFile(t, filepath.Join(f.arsTLSDir, "ars-server-cert.pem"), []byte("bad cert"), 0o640)
		}, "certificate_malformed"},
		{"missing key", "artifact-registry", func(t *testing.T) *remoteAlphaESServiceTLSFixture {
			return setupRemoteAlphaESServiceTLSFixture(t, false)
		}, func(t *testing.T, f *remoteAlphaESServiceTLSFixture) {
			if err := os.Remove(filepath.Join(f.arsTLSDir, "ars-server-key.pem")); err != nil {
				t.Fatal(err)
			}
		}, "key_missing"},
		{"key mismatch", "artifact-registry", func(t *testing.T) *remoteAlphaESServiceTLSFixture {
			return setupRemoteAlphaESServiceTLSFixture(t, false)
		}, func(t *testing.T, f *remoteAlphaESServiceTLSFixture) {
			data, err := os.ReadFile(filepath.Join(f.agsTLSDir, "ags-client-key.pem"))
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(f.arsTLSDir, "ars-server-key.pem"), data, 0o640)
		}, "key_mismatch"},
		{"malformed config", "artifact-registry", func(t *testing.T) *remoteAlphaESServiceTLSFixture {
			return setupRemoteAlphaESServiceTLSFixture(t, false)
		}, func(t *testing.T, f *remoteAlphaESServiceTLSFixture) { writeFile(t, f.arsConfig, []byte("{"), 0o600) }, "config_malformed"},
		{"topology mismatch", "artifact-registry", func(t *testing.T) *remoteAlphaESServiceTLSFixture {
			return setupRemoteAlphaESServiceTLSFixture(t, false)
		}, func(t *testing.T, f *remoteAlphaESServiceTLSFixture) {
			writeFile(t, f.arsConfig, []byte(`{"tls":{"cert_file":"/wrong"}}`), 0o600)
		}, "topology_mismatch"},
		{"AGS exclusion", "execution-governance", func(t *testing.T) *remoteAlphaESServiceTLSFixture {
			return setupRemoteAlphaESGovernanceTLSFixture(t, false)
		}, func(t *testing.T, f *remoteAlphaESServiceTLSFixture) {
			writeFile(t, f.agsConfig, []byte(`{"dependencies":{"execution_governance":{}}}`), 0o600)
		}, "ags_scope_present"},
		{"wrong CA", "artifact-registry", func(t *testing.T) *remoteAlphaESServiceTLSFixture {
			return setupRemoteAlphaESServiceTLSFixture(t, false)
		}, func(t *testing.T, f *remoteAlphaESServiceTLSFixture) {
			now := time.Now().UTC()
			ca, _, _ := remoteAlphaGenerateCA(t, now.Add(-time.Hour), now.Add(24*time.Hour))
			writeFile(t, filepath.Join(f.agsTLSDir, "runtime-ca.pem"), ca, 0o640)
		}, "chain_failed"},
		{"hostname mismatch", "artifact-registry", func(t *testing.T) *remoteAlphaESServiceTLSFixture {
			return setupRemoteAlphaESServiceTLSFixture(t, false)
		}, func(t *testing.T, f *remoteAlphaESServiceTLSFixture) {
			now := time.Now().UTC()
			ca, key, _ := remoteAlphaGenerateCA(t, now.Add(-time.Hour), now.Add(24*time.Hour))
			cert, private := remoteAlphaGenerateLeaf(t, ca, key, "wrong.internal", x509.ExtKeyUsageServerAuth, now.Add(-time.Hour), now.Add(24*time.Hour))
			writeFile(t, filepath.Join(f.arsTLSDir, "runtime-ca.pem"), ca, 0o640)
			writeFile(t, filepath.Join(f.agsTLSDir, "runtime-ca.pem"), ca, 0o640)
			writeFile(t, filepath.Join(f.esTLSDir, "artifact-registry-root-ca.pem"), ca, 0o640)
			writeFile(t, filepath.Join(f.arsTLSDir, "ars-server-cert.pem"), cert, 0o640)
			writeFile(t, filepath.Join(f.arsTLSDir, "ars-server-key.pem"), private, 0o640)
		}, "san_mismatch"},
		{"not yet valid", "artifact-registry", func(t *testing.T) *remoteAlphaESServiceTLSFixture {
			return setupRemoteAlphaESServiceTLSFixture(t, false)
		}, func(t *testing.T, f *remoteAlphaESServiceTLSFixture) {
			now := time.Now().UTC()
			ca, key, _ := remoteAlphaGenerateCA(t, now.Add(-time.Hour), now.Add(48*time.Hour))
			cert, private := remoteAlphaGenerateLeaf(t, ca, key, "server.artifact-registry.internal", x509.ExtKeyUsageServerAuth, now.Add(12*time.Hour), now.Add(48*time.Hour))
			writeFile(t, filepath.Join(f.arsTLSDir, "runtime-ca.pem"), ca, 0o640)
			writeFile(t, filepath.Join(f.agsTLSDir, "runtime-ca.pem"), ca, 0o640)
			writeFile(t, filepath.Join(f.esTLSDir, "artifact-registry-root-ca.pem"), ca, 0o640)
			writeFile(t, filepath.Join(f.arsTLSDir, "ars-server-cert.pem"), cert, 0o640)
			writeFile(t, filepath.Join(f.arsTLSDir, "ars-server-key.pem"), private, 0o640)
		}, "certificate_not_yet_valid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.makeFixture(t)
			if tc.mutate != nil {
				tc.mutate(t, f)
			}
			record := runRemoteAlphaESTLSFixture(t, f, tc.scope)
			assertJSONPathEquals(t, record, "result.status", "fail")
			assertJSONPathEquals(t, record, "result.ok", false)
			if !slices.Contains(statusFixtureCodes(t, record), tc.code) {
				t.Fatalf("missing %s blocker: %v", tc.code, statusFixtureCodes(t, record))
			}
			if tc.name == "hostname mismatch" && !slices.Contains(statusFixtureCodes(t, record), "chain_failed") {
				t.Fatalf("exact hostname verification failure was not typed: %v", statusFixtureCodes(t, record))
			}
		})
	}
}

func validateRemoteAlphaESTLSStatusDocument(t *testing.T, record map[string]any, scope, previous, root string) error {
	t.Helper()
	const probe = `
import importlib.util, json, sys
spec=importlib.util.spec_from_file_location("status_reader", sys.argv[1])
module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
` + remoteAlphaESStatusLocalProcessBoundary + `root=sys.argv[4]
prefix="/etc/execution-substrate/"
def relocate(value):
    if isinstance(value,str) and value.startswith(prefix): return root+"/etc/execution-substrate/"+value[len(prefix):]
    if isinstance(value,tuple): return tuple(relocate(item) for item in value)
    if isinstance(value,dict): return {key:relocate(item) for key,item in value.items()}
    return value
module.SCOPES=relocate(module.SCOPES)
try:
    record=json.loads(sys.stdin.read(), object_pairs_hook=module._unique_pairs)
    module.validate_document(record, sys.argv[2], sys.argv[3] or None)
except Exception as exc:
    reason=exc.args[0] if exc.args else ""
    print(type(exc).__name__+":"+str(reason))
    sys.exit(1)
`
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-c", probe,
		remoteAlphaESServiceTLSStatusCollectorPath(), scope, previous, root)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	cmd.Stdin = strings.NewReader(string(encoded))
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, output)
	}
	return nil
}

func copyRemoteAlphaESTLSRecord(t *testing.T, source map[string]any) map[string]any {
	t.Helper()
	encoded, err := json.Marshal(source)
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if err := json.Unmarshal(encoded, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestRemoteAlphaESServiceTLSStatusReaderDocumentAcceptance(t *testing.T) {
	passFixture := setupRemoteAlphaESServiceTLSFixture(t, false)
	failFixture := setupRemoteAlphaESServiceTLSFixture(t, true)
	pass := runRemoteAlphaESTLSFixture(t, passFixture, "artifact-registry")
	fail := runRemoteAlphaESTLSFixture(t, failFixture, "artifact-registry")
	if err := validateRemoteAlphaESTLSStatusDocument(t, pass, "artifact-registry", "", passFixture.root); err != nil {
		t.Fatalf("fresh pass refused: %v", err)
	}
	if err := validateRemoteAlphaESTLSStatusDocument(t, fail, "artifact-registry", "", failFixture.root); err != nil {
		t.Fatalf("fresh completed fail refused: %v", err)
	}
	cases := []struct {
		name     string
		mutate   func(map[string]any)
		scope    string
		previous string
	}{
		{"finalized missing", func(r map[string]any) { delete(r, "finalized") }, "artifact-registry", ""},
		{"finalized false", func(r map[string]any) { r["finalized"] = false }, "artifact-registry", ""},
		{"old generation", nil, "artifact-registry", pass["generation"].(string)},
		{"stale timestamp", func(r map[string]any) {
			r["checked_at"] = time.Now().UTC().Add(-6 * time.Minute).Format("2006-01-02T15:04:05Z")
		}, "artifact-registry", ""},
		{"future timestamp", func(r map[string]any) {
			r["checked_at"] = time.Now().UTC().Add(2 * time.Minute).Format("2006-01-02T15:04:05Z")
		}, "artifact-registry", ""},
		{"wrong schema", func(r map[string]any) { r["schema_version"] = "legacy" }, "artifact-registry", ""},
		{"wrong collector contract", func(r map[string]any) { r["collector_contract"] = "legacy" }, "artifact-registry", ""},
		{"wrong route", func(r map[string]any) { r["route"] = "es-governance-tls-status" }, "artifact-registry", ""},
		{"wrong scope", nil, "execution-governance", ""},
		{"malformed generation", func(r map[string]any) { r["generation"] = "short" }, "artifact-registry", ""},
		{"unknown field", func(r map[string]any) { r["extra"] = true }, "artifact-registry", ""},
		{"wrong role cardinality", func(r map[string]any) { r["certificates"] = r["certificates"].([]any)[:5] }, "artifact-registry", ""},
		{"wrong role label", func(r map[string]any) { r["certificates"].([]any)[0].(map[string]any)["label"] = "legacy" }, "artifact-registry", ""},
		{"reordered topology roles", func(r map[string]any) {
			topology := r["topology"].([]any)
			topology[0], topology[1] = topology[1], topology[0]
		}, "artifact-registry", ""},
		{"unknown code", func(r map[string]any) { r["topology"].([]any)[0].(map[string]any)["code"] = "unknown" }, "artifact-registry", ""},
		{"inconsistent result", func(r map[string]any) { r["result"].(map[string]any)["ok"] = false }, "artifact-registry", ""},
		{"renewal effect", func(r map[string]any) { r["non_effects"].(map[string]any)["renewal_attempted"] = true }, "artifact-registry", ""},
		{"unknown non-effect flag", func(r map[string]any) { r["non_effects"].(map[string]any)["extra"] = false }, "artifact-registry", ""},
		{"raw output flag", func(r map[string]any) { r["security"].(map[string]any)["raw_openssl_output_included"] = true }, "artifact-registry", ""},
		{"unknown security flag", func(r map[string]any) { r["security"].(map[string]any)["extra"] = false }, "artifact-registry", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			record := copyRemoteAlphaESTLSRecord(t, pass)
			if tc.mutate != nil {
				tc.mutate(record)
			}
			if err := validateRemoteAlphaESTLSStatusDocument(t, record, tc.scope, tc.previous, passFixture.root); err == nil {
				t.Fatalf("unsafe record accepted")
			}
		})
	}
	t.Run("unknown scope name", func(t *testing.T) {
		err := validateRemoteAlphaESTLSStatusDocument(t, pass, "unknown-scope", "", passFixture.root)
		if err == nil || !strings.Contains(err.Error(), "Incomplete:record_scope") {
			t.Fatalf("unknown scope refusal: %v", err)
		}
	})
	t.Run("unknown record status", func(t *testing.T) {
		record := copyRemoteAlphaESTLSRecord(t, pass)
		record["topology"].([]any)[0].(map[string]any)["status"] = "unknown"
		record["blockers"] = []any{"pass"}
		record["result"] = map[string]any{"status": "fail", "ok": false}
		err := validateRemoteAlphaESTLSStatusDocument(t, record, "artifact-registry", "", passFixture.root)
		if err == nil || !strings.Contains(err.Error(), "Incomplete:record_status") {
			t.Fatalf("unknown record status refusal: %v", err)
		}
	})
}

// remoteAlphaESTLSStatusReason is the reason the status reader refused a
// record, without the exit status that the stand-in prefix adds.
func remoteAlphaESTLSStatusReason(err error) string {
	reason := strings.TrimSpace(err.Error())
	if _, after, ok := strings.Cut(reason, "exit status 1: "); ok {
		return strings.TrimSpace(after)
	}
	return reason
}

func TestRemoteAlphaESServiceTLSStatusReaderSemanticConsistency(t *testing.T) {
	ars := setupRemoteAlphaESServiceTLSFixture(t, false)
	egs := setupRemoteAlphaESGovernanceTLSFixture(t, false)
	expired := setupRemoteAlphaESServiceTLSFixture(t, true)
	missing := setupRemoteAlphaESServiceTLSFixture(t, false)
	if err := os.Remove(filepath.Join(missing.arsTLSDir, "ars-server-cert.pem")); err != nil {
		t.Fatal(err)
	}
	arsPass := runRemoteAlphaESTLSFixture(t, ars, "artifact-registry")
	egsPass := runRemoteAlphaESTLSFixture(t, egs, "execution-governance")
	arsExpired := runRemoteAlphaESTLSFixture(t, expired, "artifact-registry")
	arsMissing := runRemoteAlphaESTLSFixture(t, missing, "artifact-registry")
	for _, tc := range []struct {
		name, scope, root string
		record            map[string]any
	}{
		{"P0s emitted pass", "artifact-registry", ars.root, arsPass},
		{"P0t emitted pass", "execution-governance", egs.root, egsPass},
		{"P0s emitted completed fail", "artifact-registry", expired.root, arsExpired},
		{"P0s emitted missing cert", "artifact-registry", missing.root, arsMissing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateRemoteAlphaESTLSStatusDocument(t, tc.record, tc.scope, "", tc.root); err != nil {
				t.Fatalf("collector-emitted record rejected: %v", err)
			}
		})
	}
	stamp := arsPass["checked_at"].(string)
	equality := copyRemoteAlphaESTLSRecord(t, arsPass)
	ca := equality["certificates"].([]any)[0].(map[string]any)
	ca["not_before"], ca["not_after"] = stamp, stamp
	if err := validateRemoteAlphaESTLSStatusDocument(t, equality, "artifact-registry", "", ars.root); err != nil {
		t.Fatalf("validity equality at checked_at refused: %v", err)
	}
	setFailure := func(record map[string]any, item map[string]any, code string) {
		item["status"], item["code"] = "fail", code
		record["blockers"] = []any{code}
		record["result"] = map[string]any{"status": "fail", "ok": false}
	}
	resettle := func(record map[string]any) {
		codes := map[string]bool{}
		for _, key := range []string{"topology", "certificates", "key_pairs", "verification"} {
			for _, item := range record[key].([]any) {
				rec := item.(map[string]any)
				if rec["status"] != "pass" {
					codes[rec["code"].(string)] = true
				}
			}
		}
		blockers := make([]string, 0, len(codes))
		for code := range codes {
			blockers = append(blockers, code)
		}
		sort.Strings(blockers)
		values := make([]any, len(blockers))
		for i, code := range blockers {
			values[i] = code
		}
		record["blockers"] = values
		record["result"] = map[string]any{"status": "pass", "ok": true}
		if len(blockers) != 0 {
			record["result"] = map[string]any{"status": "fail", "ok": false}
		}
	}
	cases := []struct {
		name   string
		base   map[string]any
		root   string
		mutate func(map[string]any)
		want   string
	}{
		{"expired date with false flag and aggregate pass", arsPass, ars.root, func(r map[string]any) {
			cert := r["certificates"].([]any)[0].(map[string]any)
			cert["not_before"], cert["not_after"] = "1999-01-01T00:00:00Z", "2000-01-01T00:00:00Z"
		}, "Incomplete:record_certificate_validity"},
		{"future not before with false flag", arsPass, ars.root, func(r map[string]any) {
			cert := r["certificates"].([]any)[0].(map[string]any)
			cert["not_before"], cert["not_after"] = "2099-01-01T00:00:00Z", "2100-01-01T00:00:00Z"
		}, "Incomplete:record_certificate_validity"},
		{"inverted interval", arsPass, ars.root, func(r map[string]any) {
			cert := r["certificates"].([]any)[0].(map[string]any)
			cert["not_before"], cert["not_after"] = "2099-01-01T00:00:00Z", "2000-01-01T00:00:00Z"
		}, "Incomplete:record_certificate_time"},
		{"fixed label wrong role", arsPass, ars.root, func(r map[string]any) {
			r["certificates"].([]any)[0].(map[string]any)["role"] = "server"
		}, "Incomplete:record_certificate_shape"},
		{"certificate with key code", arsPass, ars.root, func(r map[string]any) {
			setFailure(r, r["certificates"].([]any)[0].(map[string]any), "key_malformed")
		}, "Incomplete:record_code"},
		{"required config failure with passing bindings", arsPass, ars.root, func(r map[string]any) {
			for _, item := range r["topology"].([]any) {
				if rec := item.(map[string]any); rec["id"] == "ars_config" {
					rec["status"], rec["code"] = "fail", "config_missing"
				}
			}
			resettle(r)
		}, "Incomplete:record_topology_relationship"},
		{"malformed optional certificate hash", arsPass, ars.root, func(r map[string]any) {
			r["certificates"].([]any)[0].(map[string]any)["sha256"] = "not-a-hash"
		}, "Incomplete:record_certificate_hash"},
		{"certificate role flag on CA", arsPass, ars.root, func(r map[string]any) {
			r["certificates"].([]any)[0].(map[string]any)["eku_match"] = true
		}, "Incomplete:record_certificate_role_flag"},
		{"certificate with missing metadata hash", arsPass, ars.root, func(r map[string]any) {
			r["certificates"].([]any)[0].(map[string]any)["sha256"] = nil
			for _, item := range r["verification"].([]any)[:2] {
				rec := item.(map[string]any)
				rec["status"], rec["code"] = "fail", "certificate_unavailable"
			}
			resettle(r)
		}, "Incomplete:record_certificate_metadata"},
		{"certificate wrong failure code with matching status", arsPass, ars.root, func(r map[string]any) {
			cert := r["certificates"].([]any)[0].(map[string]any)
			cert["not_before"], cert["not_after"], cert["expired"] = "1999-01-01T00:00:00Z", "2000-01-01T00:00:00Z", true
			cert["status"], cert["code"] = "fail", "san_mismatch"
			resettle(r)
		}, "Incomplete:record_certificate_semantics"},
		{"expired time with false flag and typed code", arsPass, ars.root, func(r map[string]any) {
			cert := r["certificates"].([]any)[0].(map[string]any)
			cert["not_before"], cert["not_after"] = "1999-01-01T00:00:00Z", "2000-01-01T00:00:00Z"
			cert["status"], cert["code"] = "fail", "certificate_expired"
			resettle(r)
		}, "Incomplete:record_certificate_validity"},
		{"inverted interval with consistent flags", arsPass, ars.root, func(r map[string]any) {
			cert := r["certificates"].([]any)[0].(map[string]any)
			cert["not_before"], cert["not_after"] = "2099-01-01T00:00:00Z", "2000-01-01T00:00:00Z"
			cert["expired"], cert["not_yet_valid"] = true, true
			cert["status"], cert["code"] = "fail", "certificate_expired"
			resettle(r)
		}, "Incomplete:record_certificate_time"},
		{"trust anchor mismatch with reported metadata", arsPass, ars.root, func(r map[string]any) {
			setFailure(r, r["certificates"].([]any)[0].(map[string]any), "trust_anchor_count_mismatch")
		}, "Incomplete:record_certificate_absence"},
		{"trust anchor mismatch on non CA role", arsPass, ars.root, func(r map[string]any) {
			setFailure(r, r["certificates"].([]any)[1].(map[string]any), "trust_anchor_count_mismatch")
		}, "Incomplete:record_trust_anchor_role"},
		{"trust anchor mismatch on non CA role without metadata", arsPass, ars.root, func(r map[string]any) {
			cert := r["certificates"].([]any)[1].(map[string]any)
			setFailure(r, cert, "trust_anchor_count_mismatch")
			for _, key := range []string{"not_before", "not_after", "expired", "not_yet_valid", "sha256", "fingerprint_sha256", "public_key_sha256", "subject_sha256", "issuer_sha256", "san_match", "eku_match"} {
				cert[key] = nil
			}
			pair := r["key_pairs"].([]any)[0].(map[string]any)
			pair["status"], pair["code"], pair["matches"] = "fail", "certificate_unavailable", false
			for _, item := range r["verification"].([]any) {
				rec := item.(map[string]any)
				if strings.Contains(rec["label"].(string), "ars_server_cert") {
					rec["status"], rec["code"] = "fail", "certificate_unavailable"
				}
			}
			resettle(r)
		}, "Incomplete:record_trust_anchor_role"},
		{"trust anchor mismatch with verification pass", arsPass, ars.root, func(r map[string]any) {
			cert := r["certificates"].([]any)[0].(map[string]any)
			setFailure(r, cert, "trust_anchor_count_mismatch")
			for _, key := range []string{"not_before", "not_after", "expired", "not_yet_valid", "sha256", "fingerprint_sha256", "public_key_sha256", "subject_sha256", "issuer_sha256", "san_match", "eku_match"} {
				cert[key] = nil
			}
		}, "Incomplete:record_verification_relationship"},
		{"P0t only code in P0s disjoint check", arsPass, ars.root, func(r map[string]any) {
			for _, item := range r["topology"].([]any) {
				if check := item.(map[string]any); check["id"] == "related_service_tls_disjoint" {
					setFailure(r, check, "ags_scope_present")
					return
				}
			}
			t.Fatal("missing disjoint check")
		}, "Incomplete:record_topology_code"},
		{"disjoint malformed with valid related config", arsPass, ars.root, func(r map[string]any) {
			for _, item := range r["topology"].([]any) {
				if check := item.(map[string]any); check["id"] == "related_service_tls_disjoint" {
					setFailure(r, check, "related_config_malformed")
					return
				}
			}
			t.Fatal("missing disjoint check")
		}, "Incomplete:record_topology_relationship"},
		{"disjoint missing with all required configs present", arsPass, ars.root, func(r map[string]any) {
			for _, item := range r["topology"].([]any) {
				if check := item.(map[string]any); check["id"] == "related_service_tls_disjoint" {
					setFailure(r, check, "config_missing")
					return
				}
			}
			t.Fatal("missing disjoint check")
		}, "Incomplete:record_topology_relationship"},
		{"pass with failed child", arsExpired, expired.root, func(r map[string]any) {
			r["blockers"] = []any{}
			r["result"] = map[string]any{"status": "pass", "ok": true}
		}, "Incomplete:record_blockers"},
		{"fail with missing blockers", arsExpired, expired.root, func(r map[string]any) {
			r["blockers"] = []any{}
		}, "Incomplete:record_blockers"},
		{"fail with inconsistent blockers", arsExpired, expired.root, func(r map[string]any) {
			r["blockers"] = []any{"key_mismatch"}
		}, "Incomplete:record_blockers"},
		{"unknown nested certificate field", arsPass, ars.root, func(r map[string]any) {
			r["certificates"].([]any)[0].(map[string]any)["unexpected"] = true
		}, "Incomplete:record_certificate_shape"},
		{"invented exists field", arsMissing, missing.root, func(r map[string]any) {
			r["certificates"].([]any)[1].(map[string]any)["exists"] = false
		}, "Incomplete:record_certificate_shape"},
		{"missing certificate with digest", arsMissing, missing.root, func(r map[string]any) {
			r["certificates"].([]any)[1].(map[string]any)["sha256"] = strings.Repeat("a", 64)
		}, "Incomplete:record_certificate_absence"},
		{"pair unavailable with available cert", arsPass, ars.root, func(r map[string]any) {
			pair := r["key_pairs"].([]any)[0].(map[string]any)
			setFailure(r, pair, "certificate_unavailable")
			pair["matches"] = false
		}, "Incomplete:record_pair_relationship"},
		{"pair matches flag disagrees with status", arsPass, ars.root, func(r map[string]any) {
			r["key_pairs"].([]any)[0].(map[string]any)["matches"] = false
		}, "Incomplete:record_pair_consistency"},
		{"chain unavailable with available certs", arsPass, ars.root, func(r map[string]any) {
			setFailure(r, r["verification"].([]any)[0].(map[string]any), "certificate_unavailable")
		}, "Incomplete:record_verification_relationship"},
		{"topology record with extra field", arsPass, ars.root, func(r map[string]any) {
			r["topology"].([]any)[0].(map[string]any)["extra"] = true
		}, "Incomplete:record_topology_shape"},
		{"verification record with extra field", arsPass, ars.root, func(r map[string]any) {
			r["verification"].([]any)[0].(map[string]any)["extra"] = true
		}, "Incomplete:record_verification_shape"},
		{"key pair record with extra field", arsPass, ars.root, func(r map[string]any) {
			r["key_pairs"].([]any)[0].(map[string]any)["extra"] = true
		}, "Incomplete:record_pair_shape"},
		{"verification record names another purpose", arsPass, ars.root, func(r map[string]any) {
			r["verification"].([]any)[0].(map[string]any)["purpose"] = "sslserver"
		}, "Incomplete:record_verification_shape"},
		{"verification record names another hostname", arsPass, ars.root, func(r map[string]any) {
			r["verification"].([]any)[2].(map[string]any)["hostname"] = "other.artifact-registry.internal"
		}, "Incomplete:record_verification_shape"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			record := copyRemoteAlphaESTLSRecord(t, tc.base)
			tc.mutate(record)
			err := validateRemoteAlphaESTLSStatusDocument(t, record, "artifact-registry", "", tc.root)
			if err == nil || remoteAlphaESTLSStatusReason(err) != tc.want {
				t.Fatalf("contradictory record refused with %v, want %s", remoteAlphaESTLSStatusReason(err), tc.want)
			}
		})
	}
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{"document missing field reason", func(r map[string]any) { delete(r, "finalized") }, "Incomplete:record_shape"},
		{"topology record missing field reason", func(r map[string]any) {
			delete(r["topology"].([]any)[0].(map[string]any), "code")
		}, "Incomplete:record_topology_shape"},
		{"certificate record missing field reason", func(r map[string]any) {
			delete(r["certificates"].([]any)[0].(map[string]any), "san_match")
		}, "Incomplete:record_certificate_shape"},
		{"verification record missing field reason", func(r map[string]any) {
			delete(r["verification"].([]any)[0].(map[string]any), "hostname")
		}, "Incomplete:record_verification_shape"},
		{"key pair record missing field reason", func(r map[string]any) {
			delete(r["key_pairs"].([]any)[0].(map[string]any), "matches")
		}, "Incomplete:record_pair_shape"},
		{"key pair matches non-boolean reason", func(r map[string]any) {
			r["key_pairs"].([]any)[0].(map[string]any)["matches"] = 1
		}, "Incomplete:record_pair_shape"},
		{"result record extra field reason", func(r map[string]any) {
			r["result"].(map[string]any)["extra"] = true
		}, "Incomplete:record_result"},
		{"result record missing field reason", func(r map[string]any) {
			delete(r["result"].(map[string]any), "ok")
		}, "Incomplete:record_result"},
		{"non_effects missing field reason", func(r map[string]any) {
			delete(r["non_effects"].(map[string]any), "renewal_attempted")
		}, "Incomplete:record_effects"},
		{"security missing field reason", func(r map[string]any) {
			delete(r["security"].(map[string]any), "raw_config_included")
		}, "Incomplete:record_security"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			record := copyRemoteAlphaESTLSRecord(t, arsPass)
			tc.mutate(record)
			err := validateRemoteAlphaESTLSStatusDocument(t, record, "artifact-registry", "", ars.root)
			if err == nil || remoteAlphaESTLSStatusReason(err) != tc.want {
				t.Fatalf("shape refusal = %v, want %s", remoteAlphaESTLSStatusReason(err), tc.want)
			}
		})
	}
	t.Run("governance exclusion relationship", func(t *testing.T) {
		record := copyRemoteAlphaESTLSRecord(t, egsPass)
		for _, item := range record["topology"].([]any) {
			if rec := item.(map[string]any); rec["id"] == "ags_governance_exclusion" {
				setFailure(record, rec, "config_missing")
				break
			}
		}
		resettle(record)
		if err := validateRemoteAlphaESTLSStatusDocument(t, record, "execution-governance", "", egs.root); err == nil {
			t.Fatal("contradictory governance record accepted")
		}
	})
	t.Run("artifact-registry resettle control", func(t *testing.T) {
		record := copyRemoteAlphaESTLSRecord(t, arsPass)
		resettle(record)
		if err := validateRemoteAlphaESTLSStatusDocument(t, record, "artifact-registry", "", ars.root); err != nil {
			t.Fatalf("resettled pass record refused: %v", err)
		}
	})
	t.Run("execution-governance resettle control", func(t *testing.T) {
		record := copyRemoteAlphaESTLSRecord(t, egsPass)
		resettle(record)
		if err := validateRemoteAlphaESTLSStatusDocument(t, record, "execution-governance", "", egs.root); err != nil {
			t.Fatalf("resettled pass record refused: %v", err)
		}
	})
}

func TestRemoteAlphaESServiceTLSStatusBoundedChildRunner(t *testing.T) {
	const probe = `
import importlib.util, json, os, pathlib, signal, sys, threading, types
source, root = sys.argv[1:]
spec=importlib.util.spec_from_file_location("status_runner", source)
module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
` + remoteAlphaESStatusLocalProcessBoundary + `root=pathlib.Path(root)
child=root/"fake_openssl"
child.write_text('''#!/usr/bin/python3
import os, sys, time
mode=sys.argv[1]
if mode in ("timeout", "signal"):
    open(sys.argv[2], "w").write(str(os.getpid()))
    time.sleep(110)
    print("fake openssl timed out", file=sys.stderr)
    sys.exit(1)
elif mode == "stdout": sys.stdout.buffer.write(b"x"*70000)
elif mode == "stderr": sys.stderr.buffer.write(b"x"*9000)
elif mode == "stdout_limit": sys.stdout.buffer.write(b"x"*65536)
elif mode == "stdout_over": sys.stdout.buffer.write(b"x"*65537)
elif mode == "stderr_limit": sys.stderr.buffer.write(b"x"*8192)
elif mode == "stderr_over": sys.stderr.buffer.write(b"x"*8193)
elif mode == "ok": sys.stdout.write("fixed")
elif mode == "sink": sys.stdin.buffer.read()
elif mode == "close_stdout_sleep":
    sys.stdout.flush(); sys.stderr.flush(); os.close(1); os.close(2)
    time.sleep(0.4); os._exit(7)
elif mode == "checkfd":
    fd,dev,ino=map(int,sys.argv[2:5])
    try:
        info=os.fstat(fd)
        inherited=(info.st_dev,info.st_ino)==(dev,ino)
    except OSError: inherited=False
    sys.stdout.write("inherited" if inherited else "closed")
''')
child.chmod(0o700)
default_limits=(module.CHILD_TIMEOUT,module.CHILD_GRACE)
module.OPENSSL=str(child); module.CHILD_TIMEOUT=0.25; module.CHILD_GRACE=0.25
spawned=threading.Event(); processes=[]; original_popen=module.subprocess.Popen
def track_popen(*args, **kwargs):
    proc=original_popen(*args, **kwargs); processes.append(proc); spawned.set(); return proc
module.subprocess.Popen=track_popen
def interrupt_when_spawned():
    if spawned.wait(5):
        threading.Event().wait(0.05)
        os.kill(os.getpid(),signal.SIGTERM)
results={}
for mode in ("timeout", "stdout", "stderr", "signal"):
    module.CHILD_TIMEOUT=60.0 if mode in ("stdout", "stderr") else 0.25
    spawned.clear()
    pidfile=root/(mode+".pid")
    if mode == "signal":
        signal.signal(signal.SIGTERM,module._latch)
        timer=threading.Thread(target=interrupt_when_spawned); timer.start()
    try: module.run_fixed((str(child),mode,str(pidfile)))
    except module.Incomplete as exc: results[mode]=str(exc)
    else: results[mode]="unexpected_success"
    if mode == "signal": timer.join(); module.LATCHED_SIGNAL=None
    if mode in ("timeout", "signal"):
        pid=processes[-1].pid
        try: os.waitpid(pid,os.WNOHANG); results[mode+"_reaped"]=False
        except ChildProcessError: results[mode+"_reaped"]=True
lock=root/"lock"; lock.write_text("")
fd=os.open(lock,os.O_RDONLY); os.set_inheritable(fd,True)
info=os.fstat(fd)
# The checkfd child ends by itself; Python's start alone can exceed a short
# bound on a busy host, and the collector would stop it as overdue.
module.CHILD_TIMEOUT=60.0
code,out,_error=module.run_fixed((str(child),"checkfd",str(fd),str(info.st_dev),str(info.st_ino)))
results["lock_fd_closed"]=(code==0 and out==b"closed")
os.close(fd)
results["default_child_limits"]=(default_limits==(10.0,1.0))
module.CHILD_TIMEOUT=60.0
def limit_case(mode):
    try:
        code,out,err=module.run_fixed((str(child),mode))
        return ("ok",code,len(out),len(err))
    except module.Incomplete as exc:
        return ("refused",exc.args[0] if exc.args else None)
results["stdout_limit_accepted"]=(limit_case("stdout_limit")==("ok",0,65536,0))
results["stdout_over_refused"]=(limit_case("stdout_over")==("refused","child_output_overflow"))
results["stderr_limit_accepted"]=(limit_case("stderr_limit")==("ok",0,0,8192))
results["stderr_over_refused"]=(limit_case("stderr_over")==("refused","child_output_overflow"))
module.CHILD_TIMEOUT=60.0
code,out,err=module.run_fixed((str(child),"close_stdout_sleep"))
results["child_lifetime_wait"]=(code==7 and out==b"" and err==b"")
original_own=module.own_child_until_proved
original_namespace=module.ChildNamespace
class CloseUnproved:
    def __init__(self):self.ended=False
    def open(self):return None
    def restore(self):return None
    def end(self,child):self.ended=True; return True
    def close(self):return True
ns=CloseUnproved(); module.ChildNamespace=lambda:ns
ended_before=[]
def checking_own(proc):
    ended_before.append(ns.ended)
    return original_own(proc)
module.own_child_until_proved=checking_own
module.WITNESS_DISPOSITION_UNPROVED=False
try:
    module.run_fixed((str(child),"ok")); ns_completion=False
except module.Incomplete as exc:
    ns_completion=(exc.args==("child_namespace_unproved",))
results["namespace_close_after_completion_refused"]=ns_completion and module.WITNESS_DISPOSITION_UNPROVED
results["namespace_end_before_cleanup"]=(ended_before==[True])
real_popen=module.subprocess.Popen
def failing_popen(*args,**kwargs):raise OSError("spawn failure")
module.subprocess.Popen=failing_popen
module.WITNESS_DISPOSITION_UNPROVED=False
try:
    module.run_fixed((str(child),"ok")); ns_exception=False
except module.Incomplete as exc:
    ns_exception=(exc.args==("child_spawn_unproved",))
finally:
    module.subprocess.Popen=real_popen
results["namespace_close_on_exception_unproved"]=ns_exception and module.WITNESS_DISPOSITION_UNPROVED
module.ChildNamespace=original_namespace
module.own_child_until_proved=original_own
module.LATCHED_SIGNAL=None
def signal_own(proc):
    module.LATCHED_SIGNAL=signal.SIGTERM
    return False
module.own_child_until_proved=signal_own
try:
    module.run_fixed((str(child),"ok")); results["signal_after_child_exit_refused"]=False
except module.Incomplete as exc:
    results["signal_after_child_exit_refused"]=(exc.args==("interrupted",))
finally:
    module.own_child_until_proved=original_own
    module.LATCHED_SIGNAL=None
module.WITNESS_DISPOSITION_UNPROVED=False
def uncertain_own(proc):return True
module.own_child_until_proved=uncertain_own
try:
    module.run_fixed((str(child),"ok")); cleanup_refused=False; cleanup_reason=None
except module.Incomplete as exc:
    cleanup_refused=True; cleanup_reason=exc.args[0] if exc.args else None
finally:
    module.own_child_until_proved=original_own
results["cleanup_uncertain_refused"]=(cleanup_refused and cleanup_reason=="child_resource_unproved" and module.WITNESS_DISPOSITION_UNPROVED)
module.CHILD_TIMEOUT=60.0
code,out,err=module.run_fixed((str(child),"sink"),input_bytes=b"x"*module.MAX_INPUT)
results["run_input_limit_exact"]=(code==0)
try:
    module.run_fixed((str(child),"sink"),input_bytes=b"x"*(module.MAX_INPUT+1))
    results["run_input_limit_over_refused"]=False
except module.Incomplete as exc:
    results["run_input_limit_over_refused"]=(exc.args==("invalid_fixed_command",))
try:
    module.run_fixed((str(child),module.TRUST_FD_OPERAND));results["trust_fd_without_anchor_refused"]=False
except module.Incomplete as exc:
    results["trust_fd_without_anchor_refused"]=(exc.args==("invalid_fixed_command",))
try:
    module.run_fixed((str(child),"ok",module.TRUST_FD_OPERAND,module.TRUST_FD_OPERAND),
                     input_bytes=b"",anchor_bytes=b"x")
    results["two_trust_operands_refused"]=False
except module.Incomplete as exc:
    results["two_trust_operands_refused"]=(exc.args==("invalid_fixed_command",))
module.PROCESS_CAPABILITY_READY=False
try:
    module.run_fixed((str(child),"ok"));results["capability_guard_refused"]=False
except module.Incomplete as exc:
    results["capability_guard_refused"]=(exc.args==("process_capability_unavailable",))
finally:
    module.PROCESS_CAPABILITY_READY=True
real_selector=module.selectors.DefaultSelector
def failing_selector(*args,**kwargs):raise OSError("selector fault")
module.selectors.DefaultSelector=failing_selector
try:
    module.run_fixed((str(child),"ok"));setup_outcome="returned"
except module.Incomplete as exc:
    setup_outcome=exc.args[0] if exc.args else None
except BaseException as exc:
    setup_outcome=type(exc).__name__
finally:
    module.selectors.DefaultSelector=real_selector
results["child_setup_fault_incomplete"]=(setup_outcome=="child_run_unproved")
real_scan=module.scan_group_members;real_sleep=module.time.sleep
scan_calls=[0]
def fail_scan_once(pgid):
    scan_calls[0]+=1
    if scan_calls[0]==1:raise RuntimeError("transient scan fault")
    return []
module.scan_group_members=fail_scan_once;module.time.sleep=lambda _seconds:None
try:
    absence=module.prove_group_absent(4242)
    scan_calls[0]=0
    after_reap=module.own_child_until_proved(types.SimpleNamespace(_status_reaped=True,pid=4242))
finally:
    module.scan_group_members=real_scan;module.time.sleep=real_sleep
results["group_absence_uncertain_sticky"]=(absence is True)
results["own_reaped_absence_uncertain_sticky"]=(after_reap is True)
real_terminate=module.terminate_child
terminate_attempts=[0]
def transient_terminate(proc):
    terminate_attempts[0]+=1
    if terminate_attempts[0]==1:raise RuntimeError("transient cleanup fault")
    return False
module.terminate_child=transient_terminate
try:retried=module.own_child_until_proved(types.SimpleNamespace(_status_reaped=False))
finally:module.terminate_child=real_terminate
results["cleanup_retries_transient_fault"]=(terminate_attempts[0]==2 and retried is True)
real_killpg=module.os.killpg;real_reap=module.reap_child;real_prove=module.prove_group_absent
real_leader=module.leader_terminal;real_scan_members=module.scan_group_members;old_grace=module.CHILD_GRACE
proof_calls=[]
module.os.killpg=lambda pgid,signum:None
module.scan_group_members=lambda pgid:[(4242,1)]
module.leader_terminal=lambda proc:True
def reap_marks(proc):proc._status_reaped=True;return 0
module.reap_child=reap_marks
module.prove_group_absent=lambda pgid:(proof_calls.append(pgid) or True)
module.CHILD_GRACE=0.01
try:terminated=module.terminate_child(types.SimpleNamespace(pid=4242,_status_terminal=True,_status_reaped=False))
finally:
    module.os.killpg=real_killpg;module.reap_child=real_reap;module.prove_group_absent=real_prove
    module.leader_terminal=real_leader;module.scan_group_members=real_scan_members;module.CHILD_GRACE=old_grace
results["terminate_group_absence_proved"]=(terminated is True and proof_calls==[4242])
real_waitpid=module.os.waitpid
module.os.waitpid=lambda _pid,_options:(_ for _ in ()).throw(ChildProcessError())
try:
    module.reap_child(types.SimpleNamespace(pid=4242))
    results["reap_fault_reason"]="returned"
except module.Incomplete as exc:
    results["reap_fault_reason"]=exc.args[0] if exc.args else "Incomplete"
finally:
    module.os.waitpid=real_waitpid
module.open_fixed_regular=lambda *_args,**_kwargs: b"fixture"
module.run_fixed=lambda *_args,**_kwargs: (0,b"unexpected grammar",b"")
try: module.cert_metadata("/fixed/public-cert.pem"); results["unexpected_grammar_refused"]=False
except module.Incomplete: results["unexpected_grammar_refused"]=True
print(json.dumps(results,sort_keys=True))
`
	cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-c", probe,
		remoteAlphaESServiceTLSStatusCollectorPath(), t.TempDir())
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("bounded runner probe: %v\n%s", err, output)
	}
	var result map[string]any
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatalf("runner result: %v\n%s", err, output)
	}
	for key, want := range map[string]string{
		"timeout":           "child_timeout",
		"stdout":            "child_output_overflow",
		"stderr":            "child_output_overflow",
		"signal":            "child_interrupted",
		"reap_fault_reason": "child_reap_unproved",
	} {
		if result[key] != want {
			t.Fatalf("%s = %v, want %s", key, result[key], want)
		}
	}
	for _, key := range []string{
		"timeout_reaped", "signal_reaped", "lock_fd_closed", "unexpected_grammar_refused",
		"default_child_limits", "stdout_limit_accepted", "stdout_over_refused",
		"stderr_limit_accepted", "stderr_over_refused", "child_lifetime_wait",
		"namespace_close_after_completion_refused", "namespace_end_before_cleanup",
		"namespace_close_on_exception_unproved", "signal_after_child_exit_refused",
		"cleanup_uncertain_refused",
		"run_input_limit_exact", "run_input_limit_over_refused",
		"trust_fd_without_anchor_refused", "two_trust_operands_refused",
		"capability_guard_refused", "child_setup_fault_incomplete",
		"group_absence_uncertain_sticky", "own_reaped_absence_uncertain_sticky",
		"cleanup_retries_transient_fault", "terminate_group_absence_proved",
	} {
		if result[key] != true {
			t.Fatalf("%s = %v", key, result[key])
		}
	}
}

func TestRemoteAlphaESServiceTLSStatusChildNamespaceSkipsHomeNamespaceInReap(t *testing.T) {
	const probe = `
import importlib.util,json,sys
spec=importlib.util.spec_from_file_location("status_reap",sys.argv[1])
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Backend:
    def __init__(self):self.waited=[]
    def children(self):return [9001,4242]
    def pid_namespace(self,pid):return (1,1) if pid==9001 else (2,2)
    def waitpid(self,pid,options):self.waited.append((pid,options));return (pid,0)
backend=Backend();namespace=m.ChildNamespace(backend);namespace.home_ns=(1,1)
listed=namespace._reap_strays()
print(json.dumps({"listed":listed,"waited":[pid for pid,_ in backend.waited]}))
`
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", probe,
		remoteAlphaESServiceTLSStatusCollectorPath())
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("home namespace reap probe timed out: %v", ctx.Err())
	}
	if err != nil {
		t.Fatalf("home namespace reap probe: %v\n%s", err, output)
	}
	var got struct {
		Listed int   `json:"listed"`
		Waited []int `json:"waited"`
	}
	if err := json.Unmarshal(output, &got); err != nil {
		t.Fatalf("home namespace reap result: %v\n%s", err, output)
	}
	if got.Listed != 1 || !slices.Equal(got.Waited, []int{4242}) {
		t.Fatalf("strays reaped outside home namespace: %v", got)
	}
}

func TestRemoteAlphaESServiceTLSStatusChildNamespaceAnchorAndDescriptorRules(t *testing.T) {
	const probe = `
import errno,importlib.util,json,signal,sys
spec=importlib.util.spec_from_file_location("status_anchor",sys.argv[1])
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
results={}
real_listdir=m.os.listdir;real_close=m.os.close;real_fstat=m.os.fstat
def descriptor_case(initial,keep=None,stuck=None):
    open_fds=set(initial);closed=[]
    def fake_listdir(path):
        assert path=="/proc/self/fd"
        return [str(fd) for fd in sorted(open_fds)]
    def fake_close(fd):
        closed.append(fd)
        if fd!=stuck:open_fds.discard(fd)
    def fake_fstat(fd):
        if fd not in open_fds:raise OSError(errno.EBADF,"closed")
        return object()
    m.os.listdir=fake_listdir;m.os.close=fake_close;m.os.fstat=fake_fstat
    try:
        try:
            if keep is None:m._close_inherited_descriptors()
            else:m._close_inherited_descriptors(keep)
            outcome="return"
        except OSError as exc:
            outcome="ebadf" if exc.errno==errno.EBADF else "other"
    finally:
        m.os.listdir=real_listdir;m.os.close=real_close;m.os.fstat=real_fstat
    return outcome,closed,sorted(open_fds)
outcome,closed,left=descriptor_case({7,8},keep=8)
results["inherited_closes_unkept"]=(outcome=="return" and closed==[7] and left==[8])
outcome,closed,left=descriptor_case({7},stuck=7)
results["inherited_leak_refused"]=(outcome=="ebadf")
class ExitMarker(BaseException):
    def __init__(self,code):self.code=code
class FakePrctl:
    def __init__(self,ret):self.ret=ret
    def __call__(self,*args):return self.ret
class FakeCDLL:
    def __init__(self,ret):self.prctl=FakePrctl(ret)
real_cdll=m.ctypes.CDLL;real_exit=m.os._exit;real_write=m.os.write
real_os_close=m.os.close;real_read=m.os.read;real_waitpid=m.os.waitpid
real_select=m.select.select;real_close_inherited=m._close_inherited_descriptors
def run_anchor(prctl_ret,control):
    written=[0]
    def fake_exit(code):raise ExitMarker(code)
    def fake_write(fd,data):written[0]+=len(data);return len(data)
    def fake_read(fd,count):return control
    def fake_select(read,write,error,timeout):return ([read[0]],[],[])
    m.ctypes.CDLL=lambda *a,**k:FakeCDLL(prctl_ret)
    m.os._exit=fake_exit;m.os.write=fake_write;m.os.close=lambda fd:None
    m.os.read=fake_read;m.os.waitpid=lambda pid,options:(0,0)
    m.select.select=fake_select;m._close_inherited_descriptors=lambda *keep:None
    try:
        try:m._child_namespace_anchor(10,11);return None,written[0]
        except ExitMarker as marker:return marker.code,written[0]
    finally:
        m.ctypes.CDLL=real_cdll;m.os._exit=real_exit;m.os.write=real_write
        m.os.close=real_os_close;m.os.read=real_read;m.os.waitpid=real_waitpid
        m.select.select=real_select;m._close_inherited_descriptors=real_close_inherited
code,written=run_anchor(1,b"")
results["anchor_refuses_failed_parent_death_signal"]=(code==1 and written==0)
code,written=run_anchor(0,b"")
results["anchor_exits_zero_on_clean_end"]=(code==0 and written==1)
class EndBackend:
    def __init__(self):self.killed=[]
    def close(self,fd):pass
    def kill(self,pid,signum):self.killed.append((pid,signum))
    def terminal(self,fixed):return True
    def children(self):return []
    def pid_namespace(self,pid):return (1,1)
backend=EndBackend();namespace=m.ChildNamespace(backend)
namespace.anchor=1234;namespace.killed=False;namespace.reaped=False
namespace.control_read=-1;namespace.control_write=-1
released=namespace.end(4321)
results["namespace_end_kills_anchor_for_release"]=(released is True and backend.killed==[(1234,signal.SIGKILL)])
print(json.dumps(results,sort_keys=True))
`
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", probe,
		remoteAlphaESServiceTLSStatusCollectorPath())
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("anchor rule probe timed out: %v", ctx.Err())
	}
	if err != nil {
		t.Fatalf("anchor rule probe: %v\n%s", err, output)
	}
	var results map[string]bool
	if err := json.Unmarshal(output, &results); err != nil {
		t.Fatalf("anchor rule result: %v\n%s", err, output)
	}
	if len(results) != 5 {
		t.Fatalf("anchor rule checks missing: %v", results)
	}
	for key, ok := range results {
		if !ok {
			t.Errorf("%s failed", key)
		}
	}
}

func TestRemoteAlphaESServiceTLSStatusOpenSSLGrammar(t *testing.T) {
	const probe = `
import datetime, importlib.util, json, os, pathlib, sys
source, root = sys.argv[1:]
spec=importlib.util.spec_from_file_location("status_grammar", source)
module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
` + remoteAlphaESStatusLocalProcessBoundary + `root=pathlib.Path(root)
cert=root/"bad-cert.pem"; cert.write_bytes(b"bad cert")
key=root/"bad-key.pem"; key.write_bytes(b"bad key")
module.open_fixed_regular=lambda path,limit,read_content=True: pathlib.Path(path).read_bytes() if read_content else None
results={}
cert_argv=(module.OPENSSL,"x509","-in","/dev/stdin","-noout","-subject","-issuer","-dates","-fingerprint","-sha256","-nameopt","RFC2253")
key_argv=(module.OPENSSL,"pkey","-in","/dev/stdin","-pubout","-outform","DER")
cert_tuple=module.run_fixed(cert_argv,b"bad cert"); key_tuple=module.run_fixed(key_argv,b"bad key")
# Show what this host's openssl printed when the collector does not know it,
# so that a run on a new host says which form it met.
for kind, response in (("certificate",cert_tuple),("key",key_tuple)):
    if not module._known_malformed_pem(response[0],response[1],response[2],kind):
        sys.exit("the collector does not recognise this result of %s for a malformed %s: exit %r, stdout %r, stderr %r"
                 % (module.OPENSSL,kind,response[0],response[1],response[2]))
results["exact_malformed_certificate"]=(module.cert_metadata(str(cert))[0]["code"]=="certificate_malformed")
results["exact_malformed_key"]=(module.key_pair("fixture",{"public_key_sha256":"a"*64},str(key))["code"]=="key_malformed")
original=module.run_fixed
def incomplete(call):
    try: call(); return False
    except module.Incomplete: return True
for label, response in (
    ("unknown_nonzero_cert",(1,b"",b"unrecognized failure\n")),
    ("malformed_cert_plus_noise",(cert_tuple[0],cert_tuple[1],cert_tuple[2]+b"warning\n")),
    ("zero_cert_unexpected_output",(0,b"unexpected success\n",b"")),
    ("signal_cert",(-15,b"",b"")),
):
    module.run_fixed=lambda *_args, response=response, **_kwargs: response
    results[label]=incomplete(lambda:module.cert_metadata(str(cert)))
for label, response in (
    ("unknown_nonzero_key",(1,b"",b"unrecognized failure\n")),
    ("malformed_key_plus_noise",(key_tuple[0],key_tuple[1],key_tuple[2]+b"warning\n")),
    ("zero_key_unexpected_output",(0,b"unexpected success\n",b"")),
    ("signal_key",(-15,b"",b"")),
):
    module.run_fixed=lambda *_args, response=response, **_kwargs: response
    results[label]=incomplete(lambda:module.key_pair("fixture",{"public_key_sha256":"a"*64},str(key)))
metadata=(b"subject=CN=fixture\nissuer=CN=CA\n"
          b"notBefore=Jan  1 00:00:00 2020 GMT\n"
          b"notAfter=Jan  1 00:00:00 2035 GMT\n"
          b"sha256 Fingerprint="+b":".join([b"00"]*32)+b"\n")
def metadata_record(output,error=b"",observed=None):
    def fixed(argv,*_args,**_kwargs):
        if any("pubkey" in arg for arg in argv):return (0,b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",b"")
        if any("pubin" in arg for arg in argv):return (0,b"\x30\x81\x80"+b"\x00"*128,b"")
        return (0,output,error)
    module.run_fixed=fixed
    return module.cert_metadata(str(cert),observed)[0]
record=metadata_record(metadata)
results["metadata_valid_control"]=(record["code"]=="pass" and record["status"]=="pass")
results["metadata_stderr_refused"]=incomplete(lambda:metadata_record(metadata,b"warning\n"))
results["metadata_missing_lf_refused"]=incomplete(lambda:metadata_record(metadata[:-1]+b"\nextra=field"))
results["metadata_line_count_refused"]=incomplete(lambda:metadata_record(metadata+b"extra=field\n"))
results["metadata_empty_field_refused"]=incomplete(lambda:metadata_record(metadata.replace(b"subject=CN=fixture\n",b"subject=\n")))
results["metadata_fingerprint_refused"]=incomplete(lambda:metadata_record(metadata.replace(b"sha256 Fingerprint="+b":".join([b"00"]*32),b"sha256 Fingerprint="+b"a"*64)))
results["metadata_bad_date_refused"]=incomplete(lambda:metadata_record(metadata.replace(b"notBefore=Jan  1 00:00:00 2020 GMT",b"notBefore=Mon, 04 Nov 2026 00:00:00 GMT")))
record=metadata_record(metadata,observed=datetime.datetime(2035,1,1,tzinfo=datetime.timezone.utc))
results["metadata_expiry_equality"]=(record["expired"] is False and record["code"]=="pass")
record=metadata_record(metadata,observed=datetime.datetime(2020,1,1,tzinfo=datetime.timezone.utc))
results["metadata_not_yet_equality"]=(record["not_yet_valid"] is False and record["code"]=="pass")
future=metadata.replace(b"notBefore=Jan  1 00:00:00 2020 GMT",b"notBefore=Jan  1 00:00:00 2030 GMT")
record=metadata_record(future)
results["metadata_not_yet_status"]=(record["status"]=="fail" and record["code"]=="certificate_not_yet_valid")
inverted=metadata.replace(b"notBefore=Jan  1 00:00:00 2020 GMT",b"notBefore=Jan  1 00:00:00 2035 GMT").replace(b"notAfter=Jan  1 00:00:00 2035 GMT",b"notAfter=Jan  1 00:00:00 2020 GMT")
record=metadata_record(inverted)
results["metadata_precedence"]=(record["status"]=="fail" and record["code"]=="certificate_expired")
valid_der=b"\x30\x81\x80"+b"\x00"*128
results["der_valid_control"]=module._valid_der_sequence(valid_der)
results["der_trailing_refused"]=not module._valid_der_sequence(valid_der+b"x")
results["der_leading_zero_refused"]=not module._valid_der_sequence(b"\x30\x82\x00\x80"+b"\x00"*128)
results["der_short_length_refused"]=not module._valid_der_sequence(b"\x30\x81\x40"+b"\x00"*64)
ca={"sha256":"a"*64}; leaf={"sha256":"b"*64}
def verify(): return module.verify_chain("fixture",ca,leaf,b"selected anchor",b"leaf", "sslserver","fixture.internal")
success=(0,b"/dev/stdin: OK\n",b"")
failure=(2,b"CN = fixture.internal\nerror 20 at 0 depth lookup:unable to get local issuer certificate\n/dev/stdin: verification failed: 20 (unable to get local issuer certificate)\n",b"")
hostname=(2,b"",b"CN=fixture.internal\nerror 62 at 0 depth lookup: hostname mismatch\nerror /dev/stdin: verification failed\n")
module.run_fixed=lambda *_args, **_kwargs: success
results["verify_exact_success"]=(verify()["code"]=="pass")
module.run_fixed=lambda *_args, **_kwargs: failure
results["verify_exact_failure"]=(verify()["code"]=="chain_failed")
module.run_fixed=lambda *_args, **_kwargs: hostname
results["verify_hostname_mismatch"]=(verify()["code"]=="chain_failed")
for label, response in (
    ("verify_failure_plus_noise",(failure[0],failure[1]+b"warning\n",failure[2])),
    ("verify_unknown_nonzero",(2,b"unrelated error 20 at 0 depth lookup\n",b"")),
    ("verify_zero_extra_line",(0,success[1]+b"extra\n",b"")),
    ("verify_zero_stderr",(0,success[1],b"warning\n")),
    ("verify_hostname_warning",(hostname[0],hostname[1],hostname[2]+b"warning\n")),
    ("verify_usage",(1,b"",b"usage: verify\n")),
    ("verify_exit_one_with_admitted_output",(1,failure[1],failure[2])),
    ("verify_signal",(-15,b"",b"")),
):
    module.run_fixed=lambda *_args, response=response, **_kwargs: response
    results[label]=incomplete(verify)
def verify_refusal(purpose,hostname):
    try:
        module.verify_chain("fixture",ca,leaf,b"selected anchor",b"leaf",purpose,hostname)
        return None
    except module.Incomplete as exc:
        return exc.args[0] if exc.args else None
results["verify_unknown_purpose_refused"]=(verify_refusal("unknown","")=="invalid_verification_inputs")
results["verify_missing_hostname_refused"]=(verify_refusal("sslserver","")=="invalid_verification_inputs")
client_hostname=(2,b"",b"CN=fixture.internal\nerror 62 at 0 depth lookup: hostname mismatch\nerror /dev/stdin: verification failed\n")
module.run_fixed=lambda *_args, **_kwargs: client_hostname
results["verify_client_hostname_mismatch_refused"]=(verify_refusal("sslclient","")=="unexpected_openssl_grammar")
module.run_fixed=original
overflow=root/"overflow-openssl"
overflow.write_text('#!/usr/bin/python3\nimport sys\nsys.stdout.buffer.write(b"x"*70000)\n')
overflow.chmod(0o700)
module.OPENSSL=str(overflow)
results["output_limit"]=(incomplete(lambda:module.run_fixed((str(overflow),))) )
print(json.dumps(results,sort_keys=True))
`
	cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-c", probe,
		remoteAlphaESServiceTLSStatusCollectorPath(), t.TempDir())
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("OpenSSL grammar probe: %v\n%s", err, output)
	}
	var results map[string]bool
	if err := json.Unmarshal(output, &results); err != nil {
		t.Fatalf("OpenSSL grammar result: %v\n%s", err, output)
	}
	if len(results) != 40 {
		t.Fatalf("OpenSSL grammar checks missing: %v", results)
	}
	for name, ok := range results {
		if !ok {
			t.Errorf("OpenSSL grammar check %s failed", name)
		}
	}
}

// The malformed-PEM refusal of LibreSSL names the source file of the build
// that made /usr/bin/openssl, and that path changes from one Apple build to
// the next. The collector fixes the form of the path, not one build's path,
// and keeps every other part of the refusal exact.
func TestRemoteAlphaESServiceTLSStatusLibreSSLMalformedPEMLocation(t *testing.T) {
	const probe = `
import importlib.util,json,sys
spec=importlib.util.spec_from_file_location("status_libressl_location",sys.argv[1])
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
apple=(b"/AppleInternal/Library/BuildRoots/4~CVR0ugD7d_x9KkNiDhb6ZUdowAfhsgliSKtR7QU/Library/Caches/"
       b"com.apple.xbs/TemporaryDirectory.kapob0/Sources/libressl/libressl-3.3/crypto/pem/pem_lib.c:694")
other_root=apple.replace(b"4~CVR0ugD7d_x9KkNiDhb6ZUdowAfhsgliSKtR7QU",b"4~DmQ1xYz0Ab9CdEfGhIjKlMnOpQrStUvWxYz01").replace(b"kapob0",b"Xq3rT9")
def refusal(kind,location=apple,line=None,error=b"09FFF06C:PEM routines:CRYPTO_internal:no start line",expecting=None,thread=b"4336234112"):
    first=b"unable to load certificate\n" if kind=="certificate" else b"unable to load key\n"
    if expecting is None:
        expecting=b":Expecting: TRUSTED CERTIFICATE\n" if kind=="certificate" else b":Expecting: ANY PRIVATE KEY\n"
    return (first if line is None else line)+thread+b":error:"+error+b":"+location+expecting
cases=(
    ("pinned_build_certificate",True,"certificate",1,b"",refusal("certificate")),
    ("pinned_build_key",True,"key",1,b"",refusal("key")),
    ("other_build_root_certificate",True,"certificate",1,b"",refusal("certificate",other_root)),
    ("other_build_root_key",True,"key",1,b"",refusal("key",other_root)),
    ("other_libressl_folder",True,"certificate",1,b"",refusal("certificate",apple.replace(b"libressl-3.3",b"libressl-4.1"))),
    ("other_line_number",True,"certificate",1,b"",refusal("certificate",apple.replace(b":694",b":702"))),
    ("short_absolute_path",True,"certificate",1,b"",refusal("certificate",b"/crypto/pem/pem_lib.c:694")),
    ("non_decimal_thread_id",False,"certificate",1,b"",refusal("certificate",thread=b"0x1a2b")),
    ("missing_thread_id",False,"certificate",1,b"",refusal("certificate",thread=b"")),
    ("other_word_for_error",False,"certificate",1,b"",refusal("certificate").replace(b":error:",b":warning:")),
    ("other_error_code",False,"certificate",1,b"",refusal("certificate",error=b"0906D06C:PEM routines:CRYPTO_internal:no start line")),
    ("other_function",False,"certificate",1,b"",refusal("certificate",error=b"09FFF06C:PEM routines:PEM_read_bio:no start line")),
    ("other_reason",False,"certificate",1,b"",refusal("certificate",error=b"09FFF06C:PEM routines:CRYPTO_internal:bad end line")),
    ("missing_expecting",False,"certificate",1,b"",refusal("certificate",expecting=b"\n")),
    ("other_expected_object",False,"certificate",1,b"",refusal("certificate",expecting=b":Expecting: CERTIFICATE\n")),
    ("key_refusal_for_a_certificate",False,"certificate",1,b"",refusal("key")),
    ("certificate_refusal_for_a_key",False,"key",1,b"",refusal("certificate")),
    ("other_first_line",False,"certificate",1,b"",refusal("certificate",line=b"unable to load key\n")),
    ("missing_first_line",False,"certificate",1,b"",refusal("certificate",line=b"")),
    ("missing_second_line",False,"certificate",1,b"",b"unable to load certificate\n"),
    ("no_stderr",False,"certificate",1,b"",b""),
    ("certificate_first_line_for_a_key",False,"key",1,b"",refusal("key",line=b"unable to load certificate\n")),
    ("key_object_for_a_certificate",False,"certificate",1,b"",refusal("certificate",expecting=b":Expecting: ANY PRIVATE KEY\n")),
    ("certificate_object_for_a_key",False,"key",1,b"",refusal("key",expecting=b":Expecting: TRUSTED CERTIFICATE\n")),
    ("extra_line",False,"certificate",1,b"",refusal("certificate")+b"warning\n"),
    ("leading_line",False,"certificate",1,b"",b"warning\n"+refusal("certificate")),
    ("line_between_the_two",False,"certificate",1,b"",refusal("certificate",line=b"unable to load certificate\nwarning\n")),
    ("missing_newline",False,"certificate",1,b"",refusal("certificate")[:-1]),
    ("other_source_file",False,"certificate",1,b"",refusal("certificate",apple.replace(b"pem_lib.c",b"pem_info.c"))),
    ("other_source_folder",False,"certificate",1,b"",refusal("certificate",apple.replace(b"/crypto/pem/",b"/crypto/x509/"))),
    ("relative_path",False,"certificate",1,b"",refusal("certificate",b"crypto/pem/pem_lib.c:694")),
    ("relative_path_with_a_folder",False,"certificate",1,b"",refusal("certificate",b"build/crypto/pem/pem_lib.c:694")),
    ("relative_path_from_the_parent",False,"certificate",1,b"",refusal("certificate",b"../crypto/pem/pem_lib.c:694")),
    ("other_character_for_the_dot",False,"certificate",1,b"",refusal("certificate",apple.replace(b"pem_lib.c",b"pem_libXc"))),
    ("prefix_on_the_crypto_folder",False,"certificate",1,b"",refusal("certificate",apple.replace(b"/crypto/pem/",b"/xcrypto/pem/"))),
    ("other_case_of_the_suffix",False,"certificate",1,b"",refusal("certificate",apple.replace(b"/crypto/pem/pem_lib.c",b"/CRYPTO/PEM/PEM_LIB.C"))),
    ("missing_line_number",False,"certificate",1,b"",refusal("certificate",apple.replace(b":694",b":"))),
    ("missing_line",False,"certificate",1,b"",refusal("certificate",apple.replace(b":694",b""))),
    ("non_decimal_line_number",False,"certificate",1,b"",refusal("certificate",apple.replace(b":694",b":0x2b6"))),
    ("text_after_line_number",False,"certificate",1,b"",refusal("certificate",apple.replace(b":694",b":694x"))),
    ("newline_in_path",False,"certificate",1,b"",refusal("certificate",apple.replace(b"/Library/Caches/",b"/Library\nCaches/"))),
    ("colon_in_path",False,"certificate",1,b"",refusal("certificate",apple.replace(b"/Library/Caches/",b"/Library:Caches/"))),
    ("nul_in_path",False,"certificate",1,b"",refusal("certificate",apple.replace(b"/Library/Caches/",b"/Library\x00Caches/"))),
    ("carriage_return_in_path",False,"certificate",1,b"",refusal("certificate",apple.replace(b"/Library/Caches/",b"/Library\rCaches/"))),
    ("tab_in_path",False,"certificate",1,b"",refusal("certificate",apple.replace(b"/Library/Caches/",b"/Library\tCaches/"))),
    ("escape_in_path",False,"certificate",1,b"",refusal("certificate",apple.replace(b"/Library/Caches/",b"/Library\x1bCaches/"))),
    ("unit_separator_in_path",False,"certificate",1,b"",refusal("certificate",apple.replace(b"/Library/Caches/",b"/Library\x1fCaches/"))),
    ("delete_in_path",False,"certificate",1,b"",refusal("certificate",apple.replace(b"/Library/Caches/",b"/Library\x7fCaches/"))),
    ("other_exit_code",False,"certificate",2,b"",refusal("certificate",other_root)),
    ("stdout_output",False,"certificate",1,b"noise",refusal("certificate",other_root)),
    ("unknown_kind",False,"other",1,b"",refusal("key")),
)
results={}
for label,want,kind,code,stdout,stderr in cases:
    results[label]=(module._known_malformed_pem(code,stdout,stderr,kind) is want)
print(json.dumps(results,sort_keys=True))
`
	cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-c", probe, remoteAlphaESServiceTLSStatusCollectorPath())
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("LibreSSL location probe: %v\n%s", err, output)
	}
	var results map[string]bool
	if err := json.Unmarshal(output, &results); err != nil {
		t.Fatalf("LibreSSL location result: %v\n%s", err, output)
	}
	if len(results) != 51 {
		t.Fatalf("LibreSSL location checks missing: %v", results)
	}
	for name, ok := range results {
		if !ok {
			t.Errorf("LibreSSL location check %s failed", name)
		}
	}
}

func TestRemoteAlphaESServiceTLSStatusX509TextSignatureTails(t *testing.T) {
	const probe = `
import importlib.util,json,sys
spec=importlib.util.spec_from_file_location("status_x509_tail_fixture",sys.argv[1])
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
prefix=b"Certificate:\n    Data:\n"
algorithm=b"    Signature Algorithm: sha256WithRSAEncryption\n"
old=prefix+algorithm+b"         01:ab:ff\n"
new=prefix+algorithm+b"    Signature Value:\n        01:ab:ff\n"
cases={
 "legacy":old,
 "legacy_multiple":prefix+algorithm+b"         01:ab:\n         cd:ef\n",
 "openssl3":new,
 "openssl3_multiple":prefix+algorithm+b"    Signature Value:\n        01:ab:\n        cd:ef\n",
 "wrong_heading":prefix+algorithm+b"    Signature Values:\n        01:ab\n",
 "repeated_heading":prefix+algorithm+b"    Signature Value:\n    Signature Value:\n        01:ab\n",
 "heading_plus_nine":prefix+algorithm+b"    Signature Value:\n         01:ab\n",
 "no_heading_eight":prefix+algorithm+b"        01:ab\n",
 "mixed_indentation":prefix+algorithm+b"    Signature Value:\n        01:ab\n         cd:ef\n",
 "zero_rows":prefix+algorithm+b"    Signature Value:\n",
 "malformed_truncated_hex":prefix+algorithm+b"    Signature Value:\n        01:ab:f\n",
 "extra_trailing":new+b"extra\n",
 "carriage_return":new.replace(b"\n",b"\r\n"),
 "nul_control":new+b"\x00",
 "carriage_return_in_body":prefix+b"subject\r\n"+algorithm+b"    Signature Value:\n        01:ab\n",
 "nul_in_body":prefix+b"subject\x00\n"+algorithm+b"    Signature Value:\n        01:ab\n",
 "bad_prefix":b"Not a certificate:\n    Data:\n"+algorithm+b"    Signature Value:\n        01:ab\n",
 "uppercase_hex":prefix+algorithm+b"    Signature Value:\n        AB:CD\n",
}
print(json.dumps({name:module._valid_x509_text(value) for name,value in cases.items()},sort_keys=True))
`
	got := runRemoteAlphaESServiceTLSStatusX509TextFixture(t, probe, nil)
	want := map[string]bool{
		"legacy": true, "legacy_multiple": true,
		"openssl3": true, "openssl3_multiple": true,
		"wrong_heading": false, "repeated_heading": false,
		"heading_plus_nine": false, "no_heading_eight": false,
		"mixed_indentation": false, "zero_rows": false,
		"malformed_truncated_hex": false, "extra_trailing": false,
		"carriage_return": false, "nul_control": false,
		"carriage_return_in_body": false, "nul_in_body": false,
		"bad_prefix": false, "uppercase_hex": false,
	}
	if len(got) != len(want) {
		t.Fatalf("signature-tail case count = %d, want %d: %v", len(got), len(want), got)
	}
	for label, expected := range want {
		actual, present := got[label]
		if !present || actual != expected {
			t.Errorf("signature-tail %s = %t (present %t), want %t", label, actual, present, expected)
		}
	}
}

func TestRemoteAlphaESServiceTLSStatusX509TextNativeOpenSSL3Response(t *testing.T) {
	root := filepath.Join(executionSubstrateRepoRoot, "testdata", "remote_alpha_es_tls_status")
	text, err := os.ReadFile(filepath.Join(root, "openssl3_x509_text.stdout"))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := os.ReadFile(filepath.Join(root, "openssl3_public_cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if len(text) != 3059 || fmt.Sprintf("%x", sha256.Sum256(text)) != "b9b4211e036dee8819e68711e5d254db289abc20c6ae5bfbb2683fe4085087e4" {
		t.Fatal("retained synthetic OpenSSL 3 text identity changed")
	}
	if len(cert) != 1172 || fmt.Sprintf("%x", sha256.Sum256(cert)) != "a6f1256b5d7ce3485eeadd59e974637e49e3857b4aa159923a1bd0dd0a367c55" {
		t.Fatal("retained synthetic public certificate identity changed")
	}
	if !bytes.Contains(text, []byte("\n    Signature Value:\n        ")) ||
		!bytes.HasPrefix(cert, []byte("-----BEGIN CERTIFICATE-----\n")) {
		t.Fatal("retained synthetic fixture shape changed")
	}
	const probe = `
import importlib.util,json,sys
spec=importlib.util.spec_from_file_location("status_x509_native_fixture",sys.argv[1])
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
raw=sys.stdin.buffer.read(3060)
print(json.dumps({"accepted":module._valid_x509_text(raw),"input_bound":len(raw)==3059}))
`
	got := runRemoteAlphaESServiceTLSStatusX509TextFixture(t, probe, text)
	if len(got) != 2 || !got["accepted"] || !got["input_bound"] {
		t.Fatalf("retained synthetic OpenSSL 3 response was not admitted unchanged: %v", got)
	}
}

func TestRemoteAlphaESServiceTLSStatusX509TextRoleCompatibility(t *testing.T) {
	root := filepath.Join(executionSubstrateRepoRoot, "testdata", "remote_alpha_es_tls_status")
	textPath := filepath.Join(root, "openssl3_x509_text.stdout")
	certPath := filepath.Join(root, "openssl3_public_cert.pem")
	text, err := os.ReadFile(textPath)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(text)) != "b9b4211e036dee8819e68711e5d254db289abc20c6ae5bfbb2683fe4085087e4" ||
		fmt.Sprintf("%x", sha256.Sum256(cert)) != "a6f1256b5d7ce3485eeadd59e974637e49e3857b4aa159923a1bd0dd0a367c55" {
		t.Fatal("synthetic role witness fixture identity changed")
	}
	const probe = `
import datetime,importlib.util,json,os,pathlib,sys
source,text_path,cert_path=sys.argv[1:]
spec=importlib.util.spec_from_file_location("status_x509_role_fixture",source)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
native=pathlib.Path(text_path).read_bytes()
cert=pathlib.Path(cert_path).read_bytes()
now=datetime.datetime(2026,11,4,0,0,0,tzinfo=datetime.timezone.utc)
expected_argv=(module.OPENSSL,"x509","-in","/dev/stdin","-noout","-text")
results={}
def text_for(item,san_mode="ok",eku_mode="ok"):
    _label,_path,role,hostname,eku=item
    body=b"Certificate:\n    Data:\n"
    if hostname is not None and san_mode!="missing":
        name=hostname if san_mode=="ok" else "wrong.ge-p0t-parser-fixture.invalid"
        body+=b"            X509v3 Subject Alternative Name:\n                DNS:"+name.encode()+b"\n"
    if eku_mode!="missing":
        wanted="TLS Web Server Authentication" if eku=="server" else "TLS Web Client Authentication"
        if eku_mode=="wrong":
            wanted="TLS Web Client Authentication" if eku=="server" else "TLS Web Server Authentication"
        body+=b"            X509v3 Extended Key Usage:\n                "+wanted.encode()+b"\n"
    return body+b"    Signature Algorithm: sha256WithRSAEncryption\n    Signature Value:\n        01:ab:ff\n"
def invoke(item,text,response=None,status="pass",code="pass"):
    calls=[]
    def metadata(path,observed_at=None,single_trust_anchor=False):
        assert path==item[1] and observed_at==now
        assert single_trust_anchor==(item[2]=="ca")
        return {"status":status,"code":code,"not_before":"2026-11-03T00:00:00Z",
                "not_after":"2026-11-05T00:00:00Z","expired":code=="certificate_expired",
                "not_yet_valid":code=="certificate_not_yet_valid","sha256":"a"*64,
                "fingerprint_sha256":"b"*64,"public_key_sha256":"c"*64,
                "subject_sha256":"d"*64,"issuer_sha256":"e"*64},cert
    def fixed(argv,input_bytes=None,anchor_bytes=None):
        calls.append((tuple(argv),input_bytes,anchor_bytes))
        assert tuple(argv)==expected_argv and input_bytes==cert and anchor_bytes is None
        return response if response is not None else (0,text,b"")
    module.cert_metadata=metadata
    module.run_fixed=fixed
    try:
        record,returned=module.cert_role(item,now)
    except module.Incomplete as exc:
        return None,calls,str(exc)
    assert returned==cert
    return record,calls,None
counts={}
all_roles_pass=True
ca_no_child=True
argv_and_bytes_bound=True
for scope in ("artifact-registry","execution-governance"):
    counts[scope]={"ca":0,"non_ca":0}
    for item in module.SCOPES[scope]["certs"]:
        record,calls,error=invoke(item,text_for(item))
        if item[2]=="ca":
            counts[scope]["ca"]+=1
            ca_no_child=ca_no_child and error is None and calls==[] and record["san_match"] is None and record["eku_match"] is None
        else:
            counts[scope]["non_ca"]+=1
            all_roles_pass=all_roles_pass and error is None and record["status"]=="pass" and record["code"]=="pass"
            all_roles_pass=all_roles_pass and record["eku_match"] is True
            if item[3] is not None: all_roles_pass=all_roles_pass and record["san_match"] is True
            argv_and_bytes_bound=argv_and_bytes_bound and len(calls)==1 and calls[0]==(expected_argv,cert,None)
results["p0s_role_counts"]=counts["artifact-registry"]=={"ca":3,"non_ca":3}
results["p0t_role_counts"]=counts["execution-governance"]=={"ca":2,"non_ca":2}
results["both_scopes_non_ca_role_handling"]=all_roles_pass
results["ca_behavior_unchanged"]=ca_no_child
results["exact_argv_and_input_bytes"]=argv_and_bytes_bound
server=next(item for item in module.SCOPES["artifact-registry"]["certs"] if item[2]=="server")
client=next(item for item in module.SCOPES["execution-governance"]["certs"] if item[2]=="client")
record,_,error=invoke(server,text_for(server,san_mode="missing"))
results["san_missing"]=error is None and record["code"]=="san_missing"
record,_,error=invoke(server,text_for(server,san_mode="wrong"))
results["san_mismatch"]=error is None and record["code"]=="san_mismatch"
record,_,error=invoke(client,text_for(client,eku_mode="missing"))
results["eku_missing"]=error is None and record["code"]=="eku_missing"
record,_,error=invoke(client,text_for(client,eku_mode="wrong"))
results["eku_mismatch"]=error is None and record["code"]=="eku_mismatch"
record,_,error=invoke(server,text_for(server,san_mode="missing",eku_mode="missing"),status="fail",code="certificate_expired")
results["expired_precedence"]=error is None and record["code"]=="certificate_expired"
record,_,error=invoke(client,text_for(client,eku_mode="missing"),status="fail",code="certificate_not_yet_valid")
results["not_yet_valid_precedence"]=error is None and record["code"]=="certificate_not_yet_valid"
record,_,error=invoke(client,text_for(client),response=(1,b"",b""))
results["wrong_exit_incomplete"]=record is None and error=="unexpected_openssl_grammar"
record,_,error=invoke(client,text_for(client),response=(0,text_for(client),b"warning\n"))
results["nonempty_stderr_incomplete"]=record is None and error=="unexpected_openssl_grammar"
record,_,error=invoke(client,native)
results["native_text_reaches_role_checks"]=error is None and record["code"]=="eku_missing"
# The following pipeline fixture injects local /dev/null descriptors and a
# rejected cert-role response. It proves no encode/publish call on this path,
# not root custody, process capability, lock behavior, or live publication.
module.ES_TLS_STATUS_BOOTSTRAP_VERIFIED=True
module.ES_TLS_STATUS_BOOTSTRAP_INTERRUPTED=[False]
module.open_status_dir=lambda:os.open(os.devnull,os.O_RDONLY)
module.open_scope_lock=lambda _status,_name:os.open(os.devnull,os.O_RDONLY)
module.validate_process_capability=lambda:None
module.preexisting_generation=lambda _status,_scope:module._PriorSummarySnapshot(module._PriorSummaryState.ABSENT)
module.encode_document=lambda *_args:(_ for _ in ()).throw(AssertionError("encode reached"))
module.publish=lambda *_args:(_ for _ in ()).throw(AssertionError("publish reached"))
def failing_collect(_scope,_previous):
    record,calls,error=invoke(client,text_for(client),response=(0,b"unknown grammar\n",b""))
    if error is not None:raise module.Incomplete(error)
    return record
module.collect=failing_collect
results["rejected_tuple_no_publication"]=module.main(["--scope","execution-governance"])==1
print(json.dumps(results,sort_keys=True))
`
	got := runRemoteAlphaESServiceTLSStatusX509TextFixture(t, probe, nil, textPath, certPath)
	want := []string{
		"p0s_role_counts", "p0t_role_counts", "both_scopes_non_ca_role_handling",
		"ca_behavior_unchanged", "exact_argv_and_input_bytes",
		"san_missing", "san_mismatch", "eku_missing", "eku_mismatch",
		"expired_precedence", "not_yet_valid_precedence",
		"wrong_exit_incomplete", "nonempty_stderr_incomplete",
		"native_text_reaches_role_checks", "rejected_tuple_no_publication",
	}
	if len(got) != len(want) {
		t.Fatalf("x509 role witness count = %d, want %d: %v", len(got), len(want), got)
	}
	for _, label := range want {
		if !got[label] {
			t.Errorf("x509 role witness %s false or missing", label)
		}
	}
}

func TestRemoteAlphaESServiceTLSStatusChildSetupFailureReaps(t *testing.T) {
	const probe = `
import importlib.util,json,os,pathlib,sys
source,root,mode=sys.argv[1:]
spec=importlib.util.spec_from_file_location("status_setup",source)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
` + remoteAlphaESStatusLocalProcessBoundary + `root=pathlib.Path(root)
child=root/"fixture-openssl"
child.write_text('#!/usr/bin/python3\nimport sys,time\ntime.sleep(110)\nsys.stderr.write("fake openssl timed out\\n")\nsys.exit(1)\n')
child.chmod(0o700)
module.OPENSSL=str(child);module.CHILD_GRACE=0.5
canonical=root/"es-service-tls-status-summary.json";canonical.write_bytes(b"old_generation\n")
spawned=[];original_popen=module.subprocess.Popen;original_set_blocking=module.os.set_blocking
def track_popen(*args,**kwargs):
    proc=original_popen(*args,**kwargs);spawned.append(proc)
    if mode=="nonblocking":module.os.set_blocking=lambda *_args:(_ for _ in ()).throw(OSError("fixture set_blocking failure"))
    return proc
module.subprocess.Popen=track_popen
if mode=="construct":
    module.selectors.DefaultSelector=lambda:(_ for _ in ()).throw(OSError("fixture selector construction failure"))
elif mode=="register":
    original_selector=module.selectors.DefaultSelector
    class FailingSelector:
        def __init__(self):self.inner=original_selector()
        def register(self,*_args,**_kwargs):raise OSError("fixture selector registration failure")
        def close(self):self.inner.close()
    module.selectors.DefaultSelector=FailingSelector
called=[]
module.ES_TLS_STATUS_BOOTSTRAP_VERIFIED=True
module.ES_TLS_STATUS_BOOTSTRAP_INTERRUPTED=[False]
module.open_status_dir=lambda:os.open(root,os.O_RDONLY|os.O_DIRECTORY)
module.open_scope_lock=lambda _fd,_name:os.open(root/"fixture-lock",os.O_RDONLY|os.O_CREAT,0o600)
module.preexisting_generation=lambda _fd,_scope:module._PriorSummarySnapshot(module._PriorSummaryState.VALID,"0"*32)
module.collect=lambda _scope,_previous:module.run_fixed((str(child),))
module.publish=lambda *_args:called.append(True)
try:result=module.main(["--scope","artifact-registry"])
finally:module.os.set_blocking=original_set_blocking
reaped=False;gone=False
if spawned:
    proc=spawned[0]
    try:os.waitpid(proc.pid,os.WNOHANG)
    except ChildProcessError:reaped=True
    try:os.kill(proc.pid,0)
    except ProcessLookupError:gone=True
print(json.dumps({"exit_incomplete":result==1,"spawned_once":len(spawned)==1,"reaped":reaped,"gone":gone,"no_publication":not called and canonical.read_bytes()==b"old_generation\n","no_scratch":not any(p.suffix==".tmp" for p in root.iterdir())},sort_keys=True))
`
	for _, mode := range []string{"construct", "register", "nonblocking"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-c", probe,
				remoteAlphaESServiceTLSStatusCollectorPath(), t.TempDir(), mode)
			cmd.Dir = executionSubstrateRepoRoot
			cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("child setup probe: %v\n%s", err, output)
			}
			var result map[string]bool
			if err := json.Unmarshal(output, &result); err != nil {
				t.Fatalf("child setup result: %v\n%s", err, output)
			}
			if len(result) != 6 {
				t.Fatalf("child setup checks missing: %v", result)
			}
			for name, ok := range result {
				if !ok {
					t.Errorf("child setup check %s failed", name)
				}
			}
		})
	}
}

func TestRemoteAlphaESServiceTLSStatusRelatedConfigHandling(t *testing.T) {
	for _, tc := range []struct {
		name, scope, relatedID string
		fixture                func(*testing.T) *remoteAlphaESServiceTLSFixture
		optional               func(*remoteAlphaESServiceTLSFixture) string
		covered                func(*remoteAlphaESServiceTLSFixture) string
	}{
		{"P0s related EGS", "artifact-registry", "egs_related_config", func(t *testing.T) *remoteAlphaESServiceTLSFixture {
			return setupRemoteAlphaESServiceTLSFixture(t, false)
		}, func(f *remoteAlphaESServiceTLSFixture) string { return f.egsConfig }, func(f *remoteAlphaESServiceTLSFixture) string {
			return filepath.Join(f.arsTLSDir, "ars-server-cert.pem")
		}},
		{"P0t related ARS", "execution-governance", "ars_related_config", func(t *testing.T) *remoteAlphaESServiceTLSFixture {
			return setupRemoteAlphaESGovernanceTLSFixture(t, false)
		}, func(f *remoteAlphaESServiceTLSFixture) string { return f.arsConfig }, func(f *remoteAlphaESServiceTLSFixture) string {
			return filepath.Join(f.egsTLSDir, "egs-server-cert.pem")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			find := func(t *testing.T, record map[string]any, id string) map[string]any {
				t.Helper()
				for _, item := range record["topology"].([]any) {
					check := item.(map[string]any)
					if check["id"] == id {
						return check
					}
				}
				t.Fatalf("missing topology check %s", id)
				return nil
			}
			t.Run("valid disjoint", func(t *testing.T) {
				f := tc.fixture(t)
				r := runRemoteAlphaESTLSFixture(t, f, tc.scope)
				if r["result"].(map[string]any)["status"] != "pass" || find(t, r, tc.relatedID)["code"] != "pass" || find(t, r, "related_service_tls_disjoint")["code"] != "pass" {
					t.Fatalf("valid related config did not pass: %v", r["topology"])
				}
			})
			t.Run("absent", func(t *testing.T) {
				f := tc.fixture(t)
				if err := os.Remove(tc.optional(f)); err != nil {
					t.Fatal(err)
				}
				r := runRemoteAlphaESTLSFixture(t, f, tc.scope)
				if r["result"].(map[string]any)["status"] != "pass" || find(t, r, tc.relatedID)["code"] != "absent" {
					t.Fatalf("safe absence not explicit and passing: %v", r["topology"])
				}
			})
			for _, malformed := range []struct{ name, content string }{{"syntax malformed", "{"}, {"structure malformed", `{"tls":[]}`}, {"null tls", `{"tls":null}`}, {"null dependencies", `{"dependencies":null}`}} {
				t.Run(malformed.name, func(t *testing.T) {
					f := tc.fixture(t)
					writeFile(t, tc.optional(f), []byte(malformed.content), 0o600)
					r := runRemoteAlphaESTLSFixture(t, f, tc.scope)
					if r["result"].(map[string]any)["status"] != "fail" || find(t, r, tc.relatedID)["code"] != "related_config_malformed" || find(t, r, "related_service_tls_disjoint")["status"] != "fail" || !slices.Contains(statusFixtureCodes(t, r), "related_config_malformed") {
						t.Fatalf("malformed related config was downgraded: %v", r["topology"])
					}
				})
			}
			t.Run("valid overlap", func(t *testing.T) {
				f := tc.fixture(t)
				writeFile(t, tc.optional(f), []byte(fmt.Sprintf(`{"tls":{"cert_file":%q}}`, tc.covered(f))), 0o600)
				r := runRemoteAlphaESTLSFixture(t, f, tc.scope)
				if r["result"].(map[string]any)["status"] != "fail" || find(t, r, tc.relatedID)["code"] != "pass" || find(t, r, "related_service_tls_disjoint")["code"] != "topology_overlap" {
					t.Fatalf("related overlap was not typed: %v", r["topology"])
				}
			})
			t.Run("valid key overlap", func(t *testing.T) {
				f := tc.fixture(t)
				key := strings.TrimSuffix(tc.covered(f), "-cert.pem") + "-key.pem"
				writeFile(t, tc.optional(f), []byte(fmt.Sprintf(`{"tls":{"cert_file":%q}}`, key)), 0o600)
				r := runRemoteAlphaESTLSFixture(t, f, tc.scope)
				if r["result"].(map[string]any)["status"] != "fail" || find(t, r, tc.relatedID)["code"] != "pass" || find(t, r, "related_service_tls_disjoint")["code"] != "topology_overlap" {
					t.Fatalf("related key overlap was not typed: %v", r["topology"])
				}
			})
			t.Run("unsafe symlink incomplete", func(t *testing.T) {
				f := tc.fixture(t)
				optional := tc.optional(f)
				bytes, err := os.ReadFile(optional)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(optional); err != nil {
					t.Fatal(err)
				}
				target := optional + ".fixture-target"
				writeFile(t, target, bytes, 0o600)
				if err := os.Symlink(target, optional); err != nil {
					t.Fatal(err)
				}
				const probe = `
import importlib.util, os, pathlib, stat, sys
source, root, scope = sys.argv[1:]
spec=importlib.util.spec_from_file_location("related_config",source)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
` + remoteAlphaESStatusLocalProcessBoundary + `module.CONFIG={name:str(pathlib.Path(root)/"etc/execution-substrate"/(name+".json")) for name in module.CONFIG}
def fixture_read(path,limit,read_content=True):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size>limit: raise module.Incomplete("fixture_unsafe")
        if not read_content:return None
        return os.read(fd,limit+1)
    finally:os.close(fd)
module.open_fixed_regular=fixture_read
try:module.collect_topology(module.SCOPES[scope]);sys.exit(1)
except module.Incomplete:sys.exit(0)
`
				cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-c", probe, remoteAlphaESServiceTLSStatusCollectorPath(), f.root, tc.scope)
				cmd.Dir = executionSubstrateRepoRoot
				cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
				if output, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("unsafe related config did not fail incomplete: %v\n%s", err, output)
				}
			})
		})
	}
}

func TestRemoteAlphaESServiceTLSStatusPublicationBoundary(t *testing.T) {
	const probe = `
import importlib.util, os, pathlib, signal, stat, sys
source, root, mode = sys.argv[1:]
spec=importlib.util.spec_from_file_location("status_publish", source)
module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
` + remoteAlphaESStatusLocalProcessBoundary + `root=pathlib.Path(root); canonical=root/"es-service-tls-status-summary.json"
canonical.write_bytes(b"old_generation\n"); canonical.chmod(0o644)
module.check_extended=lambda _fd: None  # macOS test Python lacks os.listxattr(fd)
def root_meta(info):
    return os.stat_result((info.st_mode,info.st_ino,info.st_dev,info.st_nlink,0,0,
                           info.st_size,info.st_atime,info.st_mtime,info.st_ctime))
real_stat=os.stat
def root_stat(path,*args,**kwargs):
    info=real_stat(path,*args,**kwargs)
    return root_meta(info) if str(path)==canonical.name else info
module.os.stat=root_stat
def fixture_protected_file(fd, expected):
    info=os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_gid!=os.stat(root).st_gid or stat.S_IMODE(info.st_mode)!=expected or info.st_nlink!=1:
        raise module.Incomplete("fixture_unsafe_file")
    module.check_extended(fd)
    return root_meta(info)
module.check_protected_file=fixture_protected_file
if mode == "write":
    def fail_write(*_args,**_kwargs): raise OSError("write blocked")
    module.os.write=fail_write
elif mode == "fsync":
    def fail_fsync(*_args,**_kwargs): raise OSError("fsync blocked")
    module.os.fsync=fail_fsync
elif mode == "chmod":
    def fail_chmod(*_args,**_kwargs): raise OSError("chmod blocked")
    module.os.fchmod=fail_chmod
elif mode == "precommit":
    def fail_existing(*_args,**_kwargs): raise module.Incomplete("precommit validation blocked")
    module.check_existing=fail_existing
elif mode == "replace":
    def fail_replace(*_args,**_kwargs): raise OSError("replace blocked")
    module.os.replace=fail_replace
elif mode == "latched": module.LATCHED_SIGNAL=signal.SIGTERM
elif mode == "pending":
    signal.pthread_sigmask(signal.SIG_BLOCK,module.SIGNALS)
    os.kill(os.getpid(),signal.SIGTERM)
elif mode == "mask_failure":
    def fail_mask(*_args,**_kwargs):
        raise OSError("signal boundary blocked")
    module.signal.pthread_sigmask=fail_mask
elif mode == "creation_mode_changed":
    real_open=os.open
    def tamper_open(path,flags,*args,**kwargs):
        fd=real_open(path,flags,*args,**kwargs)
        if isinstance(path,str) and path.startswith(".") and path.endswith(".tmp"):
            os.fchmod(fd,0o644)
        return fd
    module.os.open=tamper_open
elif mode == "size_changed":
    real_chmod=os.fchmod
    def tamper_chmod(fd,permission):
        real_chmod(fd,permission)
        for entry in root.iterdir():
            if entry.name.endswith(".tmp"):
                with open(entry,"ab") as handle:handle.write(b"x")
    module.os.fchmod=tamper_chmod
elif mode == "temp_swapped":
    real_stat_os=module.os.stat
    swapped=[False]
    def swap_stat(path,*args,**kwargs):
        if isinstance(path,str) and path.startswith(".") and path.endswith(".tmp"):
            temp=root/path
            if not swapped[0]:
                swapped[0]=True
                temp.rename(root/"backup-temp")
                temp.write_bytes(b"attacker\n");temp.chmod(0o644)
            else:
                temp.unlink();(root/"backup-temp").rename(temp)
        return real_stat_os(path,*args,**kwargs)
    module.os.stat=swap_stat
elif mode == "cleanup_type_changed":
    def fail_existing(*_args,**_kwargs):
        raise module.Incomplete("precommit validation blocked")
    module.check_existing=fail_existing
    real_cleanup_stat=module.os.stat
    def fifo_temp_stat(path,*args,**kwargs):
        value=real_cleanup_stat(path,*args,**kwargs)
        if isinstance(path,str) and path.startswith(".") and path.endswith(".tmp"):
            temp_mode=stat.S_IFIFO|stat.S_IMODE(value.st_mode)
            return os.stat_result((temp_mode,value.st_ino,value.st_dev,value.st_nlink,
                                   value.st_uid,value.st_gid,value.st_size,
                                   value.st_atime,value.st_mtime,value.st_ctime))
        return value
    module.os.stat=fifo_temp_stat
elif mode == "existing_temp":
    temp_name=".es-service-tls-status-summary.json."+"a"*32+".tmp"
    (root/temp_name).write_bytes(b"preexisting\n");(root/temp_name).chmod(0o600)
    module.secrets.token_hex=lambda n:"a"*32
real_fsync=os.fsync;fsyncs=[0]
def checked_fsync(target):
    fsyncs[0]+=1
    if mode=="fsync":raise OSError("fsync blocked")
    return real_fsync(target)
module.os.fsync=checked_fsync
inner_replace=(fail_replace if mode=="replace" else os.replace)
def checked_replace(*args,**kwargs):
    if mode=="pass":
        mask=signal.pthread_sigmask(signal.SIG_BLOCK,set())
        if not set(module.SIGNALS)<=mask:raise OSError("signals not blocked before replace")
        if fsyncs[0]<2:raise OSError("fsync not called twice")
    return inner_replace(*args,**kwargs)
module.os.replace=checked_replace
fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
try:
    module.publish(fd,"artifact-registry",b"new_generation\n")
    (root/"postreplace_callback").write_text("unexpected")
except (module.Incomplete,OSError) as exc:
    if mode in ("pass", "mask_failure"):
        print(type(exc).__name__, str(exc))
    sys.exit(1)
finally:
    os.close(fd)
    if mode=="existing_temp":
        existing=root/(".es-service-tls-status-summary.json."+"a"*32+".tmp")
        if existing.exists():existing.unlink()
`
	for _, mode := range []string{
		"pass", "write", "fsync", "chmod", "precommit", "replace", "latched",
		"pending", "existing_temp", "creation_mode_changed", "size_changed",
		"temp_swapped", "mask_failure", "cleanup_type_changed",
	} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-c", probe,
				remoteAlphaESServiceTLSStatusCollectorPath(), root, mode)
			cmd.Dir = executionSubstrateRepoRoot
			cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
			output, err := cmd.CombinedOutput()
			if mode == "pass" && err != nil {
				t.Fatalf("publication failed: %v\n%s", err, output)
			}
			if mode != "pass" && err == nil {
				t.Fatalf("incomplete publication succeeded: %s", output)
			}
			if mode == "mask_failure" {
				if string(output) != "Incomplete signal_boundary_unproved\n" {
					t.Fatalf("signal boundary refusal = %q", output)
				}
			} else if len(output) != 0 {
				t.Fatalf("publication emitted output: %q", output)
			}
			canonical := filepath.Join(root, "es-service-tls-status-summary.json")
			data, err := os.ReadFile(canonical)
			if err != nil {
				t.Fatal(err)
			}
			want := "old_generation\n"
			if mode == "pass" {
				want = "new_generation\n"
			}
			if string(data) != want {
				t.Fatalf("canonical bytes = %q, want %q", data, want)
			}
			entries, err := os.ReadDir(root)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "cleanup_type_changed" {
				foundCanonical := false
				foundTemp := false
				for _, entry := range entries {
					if entry.Name() == "es-service-tls-status-summary.json" {
						foundCanonical = true
					}
					if strings.HasPrefix(entry.Name(), ".es-service-tls-status-summary.json.") &&
						strings.HasSuffix(entry.Name(), ".tmp") {
						foundTemp = true
					}
				}
				if len(entries) != 2 || !foundCanonical || !foundTemp {
					t.Fatalf("cleanup type probe entries: %v", entries)
				}
			} else if len(entries) != 1 || entries[0].Name() != "es-service-tls-status-summary.json" {
				t.Fatalf("publication left scratch or callback: %v", entries)
			}
		})
	}
}

func TestRemoteAlphaESServiceTLSStatusPublicationSetupFailure(t *testing.T) {
	const probe = `
import importlib.util,json,os,pathlib,stat,sys
source,root,mode=sys.argv[1:]
spec=importlib.util.spec_from_file_location("status_publish_setup",source)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
` + remoteAlphaESStatusLocalProcessBoundary + `root=pathlib.Path(root);canonical=root/"es-service-tls-status-summary.json"
canonical.write_bytes(b"old_generation\n");canonical.chmod(0o644)
module.check_extended=lambda _fd:None
real_fstat=os.fstat
def fixture_protected_file(fd,expected):
    info=real_fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=expected or info.st_nlink!=1:
        raise module.Incomplete("fixture_unsafe_file")
    return info
module.check_protected_file=fixture_protected_file
injected=[False]
def fail_first_fstat(fd):
    if not injected[0]:
        injected[0]=True
        if mode=="substitute":
            temps=[p for p in root.iterdir() if p.name.endswith(".tmp")]
            if len(temps)!=1:raise RuntimeError("temporary not created")
            temps[0].unlink();temps[0].write_bytes(b"substitute\n");temps[0].chmod(0o600)
        raise OSError("fixture initial fstat failure")
    if mode=="unprovable":raise OSError("fixture identity unprovable")
    return real_fstat(fd)
module.os.fstat=fail_first_fstat
status_fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
try:
    try:module.publish(status_fd,"artifact-registry",b"new_generation\n");failed=False
    except (module.Incomplete,OSError):failed=True
finally:
    os.close(status_fd);module.os.fstat=real_fstat
temps=[p for p in root.iterdir() if p.name.endswith(".tmp")]
owned_removed=(mode=="initial_fstat" and not temps)
substitute_kept=(mode=="substitute" and len(temps)==1 and temps[0].read_bytes()==b"substitute\n")
diagnostic_kept=(mode=="unprovable" and len(temps)==1 and stat.S_IMODE(temps[0].stat().st_mode)==0o600)
print(json.dumps({"failed":failed,"injected":injected[0],"canonical_unchanged":canonical.read_bytes()==b"old_generation\n","owned_removed":owned_removed,"substitute_kept":substitute_kept,"diagnostic_kept":diagnostic_kept,"temporary_count":len(temps)},sort_keys=True))
`
	for _, mode := range []string{"initial_fstat", "substitute", "unprovable"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-c", probe,
				remoteAlphaESServiceTLSStatusCollectorPath(), t.TempDir(), mode)
			cmd.Dir = executionSubstrateRepoRoot
			cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("publication setup probe: %v\n%s", err, output)
			}
			var result map[string]any
			if err := json.Unmarshal(output, &result); err != nil {
				t.Fatalf("publication setup result: %v\n%s", err, output)
			}
			for _, name := range []string{"failed", "injected", "canonical_unchanged"} {
				if result[name] != true {
					t.Errorf("%s = %v", name, result[name])
				}
			}
			wantCount := float64(0)
			wantFlag := "owned_removed"
			if mode == "substitute" {
				wantCount, wantFlag = 1, "substitute_kept"
			} else if mode == "unprovable" {
				wantCount, wantFlag = 1, "diagnostic_kept"
			}
			if result[wantFlag] != true || result["temporary_count"] != wantCount {
				t.Errorf("temporary disposition = %v", result)
			}
		})
	}
}

func runRemoteAlphaESStatusBootstrapCase(t *testing.T, mode string) map[string]bool {
	t.Helper()
	const probe = `
import hashlib,json,os,pathlib,pwd,re,secrets,shutil,subprocess,sys
source,root,mode=sys.argv[1:]
root=pathlib.Path(root)
parent=pathlib.Path("/private/tmp") if mode=="private_tmp" else root/"stage-parent"
if parent!=pathlib.Path("/private/tmp"):parent.mkdir();parent.chmod(0o1777)
assert parent.stat().st_mode & 0o7777 == 0o1777
shell=pathlib.Path(source).read_text()
marker="IFS= read -r -d '' bootstrap <<'REMOTE_ALPHA_ES_TLS_STATUS_BOOTSTRAP' || true\n"
start=shell.index(marker)+len(marker)
end=shell.index("\nREMOTE_ALPHA_ES_TLS_STATUS_BOOTSTRAP\n",start)
bootstrap=shell[start:end]
def replace_once(old,new):
    global bootstrap
    if bootstrap.count(old)!=1: raise RuntimeError("bootstrap fixture source drift: "+old)
    bootstrap=bootstrap.replace(old,new)
replace_once('r"/tmp/\\.es','r"'+re.escape(str(parent))+r'/\.es')
replace_once('os.open("/tmp",','os.open('+repr(str(parent))+',')
replace_once('parent.st_uid != 0 or parent.st_gid != 0',
             'parent.st_uid != '+str(parent.stat().st_uid)+' or parent.st_gid != '+str(parent.stat().st_gid))
replace_once('os.geteuid() != 0','os.geteuid() != os.getuid()')
replace_once('os.fchown(dir_fd, 0, 0)','os.fchmod(dir_fd, 0o700)')
replace_once('os.fstat(dir_fd).st_uid != 0','os.fstat(dir_fd).st_uid != operator_uid')
replace_once('os.fstat(dir_fd).st_gid != 0','os.fstat(dir_fd).st_gid != operator_gid')
replace_once('if any(attr not in ("security.selinux", "com.apple.provenance") for attr in os.listxattr(fd)):',
             'if False:')
name=".es-tls-status-"+secrets.token_hex(16)
stage=parent/name;stage.mkdir(mode=0o700);stage.chmod(0o700)
os.chown(stage,os.getuid(),os.getgid())
assert stage.stat().st_uid==os.getuid() and stage.stat().st_gid==os.getgid()
leaf=stage/"remote_alpha_es_tls_status.py"
payload=("import json,os,sys\n"
         "assert globals().get('ES_TLS_STATUS_BOOTSTRAP_VERIFIED') is True\n"
         "assert globals().get('ES_TLS_STATUS_BOOTSTRAP_INTERRUPTED') == [False]\n"
         "assert not os.path.exists("+repr(str(stage))+")\n"
         "print(json.dumps({'ran':'expected','scope':sys.argv[2]}))\n"
         "raise SystemExit(0)\n").encode()
alternate=payload.replace(b"expected",b"replaced")
assert len(payload)==len(alternate)
digest=hashlib.sha256(payload).hexdigest()
if mode in ("regular_swap","same_size","fifo","symlink"):
    leaf.write_bytes(payload);leaf.chmod(0o644)
    mode_marker="<<'REMOTE_ALPHA_ES_TLS_STATUS_MODE'\n"
    mode_start=shell.index(mode_marker)+len(mode_marker)
    mode_end=shell.index("\nREMOTE_ALPHA_ES_TLS_STATUS_MODE\n",mode_start)
    directory=stage.stat()
    verified=subprocess.run([sys.executable,"-I","-B","-",str(leaf),
                             str(directory.st_dev)+":"+str(directory.st_ino)],
                            input=shell[mode_start:mode_end].encode(),capture_output=True,timeout=60)
    if verified.returncode!=0:raise RuntimeError("pre-root stage verification failed")
    leaf.unlink()
if mode in ("fifo","safe"):
    replace_once('        entry = os.stat(basename, dir_fd=dir_fd, follow_symlinks=False)',
                 '        print("STAGED_LEAF_CHECK_REACHED",file=sys.stderr)\n'
                 '        entry = os.stat(basename, dir_fd=dir_fd, follow_symlinks=False)')
if mode=="fifo": os.mkfifo(leaf,0o600)
elif mode=="symlink":
    target=root/"alternate.py";target.write_bytes(alternate);leaf.symlink_to(target)
else:
    leaf.write_bytes(alternate if mode in ("regular_swap","same_size") else payload)
    leaf.chmod(0o600)
if leaf.is_file() and not leaf.is_symlink():
    os.chown(leaf,os.getuid(),os.getgid())
    assert leaf.stat().st_uid==os.getuid() and leaf.stat().st_gid==os.getgid()
if mode=="extra": (stage/"extra").write_bytes(b"unexpected")
if mode=="digest": digest=hashlib.sha256(alternate).hexdigest()
if mode=="post_open_swap":
    target=root/"replacement.py";target.write_bytes(alternate)
    old='            current = os.stat(basename, dir_fd=dir_fd, follow_symlinks=False)\n            if (os.fstat(dir_fd)'
    new=('            os.unlink(basename, dir_fd=dir_fd)\n'
         '            os.symlink('+repr(str(target))+', basename, dir_fd=dir_fd)\n'
         '            current = os.stat(basename, dir_fd=dir_fd, follow_symlinks=False)\n'
         '            if (os.fstat(dir_fd)')
    replace_once(old,new)
if mode=="cleanup_failure":
    replace_once('            os.unlink(basename, dir_fd=dir_fd)\n',
                 '            raise OSError("injected exact cleanup failure")\n')
info=stage.stat()
original=root/"renamed-original-stage"
def replace_stage():
    stage.rename(original)
    stage.mkdir(mode=0o700)
    os.chown(stage,os.getuid(),os.getgid())
    (stage/leaf.name).write_bytes(payload)
    (stage/leaf.name).chmod(0o600)
    os.chown(stage/leaf.name,os.getuid(),os.getgid())
if mode in ("stage_replace","stage_renamed"):
    replace_stage()
if mode=="stage_after_open_replace":
    old='        directory = os.fstat(dir_fd)\n        entry_dir = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)'
    new=('        directory = os.fstat(dir_fd)\n'
         '        os.rename('+repr(str(stage))+','+repr(str(original))+')\n'
         '        os.mkdir('+repr(str(stage))+',0o700)\n'
         '        open('+repr(str(leaf))+',"wb").write('+repr(payload)+')\n'
         '        os.chmod('+repr(str(leaf))+',0o600)\n'
         '        entry_dir = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)')
    replace_once(old,new)
if mode=="stage_before_remove_replace":
    old='            os.fchmod(dir_fd, 0o700)\n            current_dir = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)'
    new=('            os.fchmod(dir_fd, 0o700)\n'
         '            os.rename('+repr(str(stage))+','+repr(str(original))+')\n'
         '            os.mkdir('+repr(str(stage))+',0o700)\n'
         '            open('+repr(str(leaf))+',"wb").write('+repr(payload)+')\n'
         '            os.chmod('+repr(str(leaf))+',0o600)\n'
         '            current_dir = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)')
    replace_once(old,new)
env=os.environ.copy();env.update(SUDO_USER="ds",SUDO_UID=str(os.getuid()),
                                 SUDO_GID=str(os.getgid()),PYTHONDONTWRITEBYTECODE="1")
expected_dev=str(info.st_dev)
expected_ino=str(info.st_ino)
if mode=="device_mismatch":expected_dev=str(info.st_dev+1)
if mode=="inode_mismatch":expected_ino=str(info.st_ino+1)
if mode=="invalid_device":expected_dev="invalid"
if mode=="overflow_inode":expected_ino=str(2**64)
if mode=="gid_mismatch":env["SUDO_GID"]=str(os.getgid()+1)
try:
    try:
        child=subprocess.run([sys.executable,"-I","-B","-c",bootstrap,str(stage),leaf.name,digest,
                              "artifact-registry",expected_dev,expected_ino],
                             env=env,capture_output=True,timeout=60)
        bounded=True
        ran=b'"ran": "expected"' in child.stdout
        accepted=child.returncode==0
    except subprocess.TimeoutExpired:
        bounded=False;ran=False;accepted=False
    result={"bounded":bounded,"correct":(accepted and ran and not stage.exists()) if mode in ("safe","private_tmp") else
            (not accepted and not ran and stage.exists() and
             (original.exists() if mode.startswith("stage_") else True))}
    if mode in ("fifo","safe"):
        result["staged_leaf_check_reached"]=b"STAGED_LEAF_CHECK_REACHED" in child.stderr
    print(json.dumps(result,sort_keys=True))
finally:
    if stage.exists() or stage.is_symlink(): shutil.rmtree(stage)
    if original.exists():shutil.rmtree(original)
`
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", probe,
		remoteAlphaOperatorScriptPath(), t.TempDir(), mode)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("bootstrap %s timed out: %v", mode, ctx.Err())
	}
	if err != nil {
		t.Fatalf("bootstrap %s probe: %v\n%s", mode, err, output)
	}
	var result map[string]bool
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatalf("bootstrap %s result: %v\n%s", mode, err, output)
	}
	return result
}

func TestRemoteAlphaESServiceTLSStatusRootLoadedStageCustody(t *testing.T) {
	for _, mode := range []string{"safe", "private_tmp", "digest", "extra", "post_open_swap", "cleanup_failure", "device_mismatch", "inode_mismatch", "invalid_device", "overflow_inode", "gid_mismatch", "stage_replace", "stage_renamed", "stage_after_open_replace", "stage_before_remove_replace"} {
		t.Run(mode, func(t *testing.T) {
			for label, ok := range runRemoteAlphaESStatusBootstrapCase(t, mode) {
				if !ok {
					t.Errorf("%s failed", label)
				}
			}
		})
	}
}

func TestRemoteAlphaESServiceTLSStatusStageRegularScriptSubstitution(t *testing.T) {
	for _, mode := range []string{"regular_swap", "same_size", "symlink"} {
		t.Run(mode, func(t *testing.T) {
			for label, ok := range runRemoteAlphaESStatusBootstrapCase(t, mode) {
				if !ok {
					t.Errorf("%s failed", label)
				}
			}
		})
	}
}

func TestRemoteAlphaESServiceTLSStatusStageFIFOSubstitution(t *testing.T) {
	for label, ok := range runRemoteAlphaESStatusBootstrapCase(t, "fifo") {
		if !ok {
			t.Errorf("%s failed", label)
		}
	}
}

func TestRemoteAlphaESServiceTLSStatusDirectPathInvocationRefusal(t *testing.T) {
	cmd := exec.Command("/usr/bin/python3", "-I", "-B", remoteAlphaESServiceTLSStatusCollectorPath(),
		"--scope", "artifact-registry")
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	if output, err := cmd.CombinedOutput(); err == nil || len(output) != 0 {
		t.Fatalf("direct collector path did not refuse quietly: err=%v output=%q", err, output)
	}
}

func TestRemoteAlphaESServiceTLSStatusProtectedCustodyAndLocks(t *testing.T) {
	const probe = `
import importlib.util, json, os, pathlib, stat, sys, types
source, root = sys.argv[1:]
spec=importlib.util.spec_from_file_location("status_custody", source)
module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
` + remoteAlphaESStatusLocalProcessBoundary + `root=pathlib.Path(root); status=root/"status"; status.mkdir(mode=0o755); status.chmod(0o755)
original_check_extended=module.check_extended
module.check_extended=lambda _fd: None  # descriptor xattr API absent on test macOS
def ancestor_outcome(kind,uid):
    try:
        module.check_input_ancestor(types.SimpleNamespace(st_mode=kind,st_uid=uid))
        return "pass"
    except module.Incomplete as exc:
        return exc.args[0] if exc.args else None
real_fstat=os.fstat
wrong_owner_fd=os.open(status,os.O_RDONLY|os.O_DIRECTORY)
try:
    try: module.check_protected_dir(wrong_owner_fd,0o755); wrong_owner_refused=False
    except module.Incomplete: wrong_owner_refused=True
finally: os.close(wrong_owner_fd)
def root_metadata(fd):
    s=real_fstat(fd)
    return os.stat_result((s.st_mode,s.st_ino,s.st_dev,s.st_nlink,0,0,s.st_size,s.st_atime,s.st_mtime,s.st_ctime))
module.os.fstat=root_metadata
real_stat=os.stat
def root_stat(path,*args,**kwargs):
    s=real_stat(path,*args,**kwargs)
    if str(path)!="es-service-tls-status-summary.json": return s
    return os.stat_result((s.st_mode,s.st_ino,s.st_dev,s.st_nlink,0,0,s.st_size,s.st_atime,s.st_mtime,s.st_ctime))
module.os.stat=root_stat
results={}
results["ancestor_safe"]=ancestor_outcome(stat.S_IFDIR|0o755,0)=="pass"
results["ancestor_writable_refused"]=ancestor_outcome(stat.S_IFDIR|0o775,0)=="unsafe_input_ancestor"
results["ancestor_owner_refused"]=ancestor_outcome(stat.S_IFDIR|0o755,1)=="unsafe_input_ancestor"
results["ancestor_file_refused"]=ancestor_outcome(stat.S_IFREG|0o755,0)=="unsafe_input_ancestor"
results["ancestor_other_writable_refused"]=ancestor_outcome(stat.S_IFDIR|0o757,0)=="unsafe_input_ancestor"
had_listxattr=hasattr(module.os,"listxattr");saved_listxattr=getattr(module.os,"listxattr",None)
def acl_outcome(value):
    def fake(_fd):
        if isinstance(value,Exception):raise value
        return value
    module.os.listxattr=fake
    try:
        try:original_check_extended(123);return "pass"
        except module.Incomplete as exc:return exc.args[0] if exc.args else None
    finally:
        if had_listxattr:module.os.listxattr=saved_listxattr
        else:delattr(module.os,"listxattr")
results["acl_allowlist"]=(acl_outcome(["security.selinux","com.apple.provenance"])=="pass")
results["acl_unknown_refused"]=(acl_outcome(["user.secret"])=="extended_access_unproved")
results["acl_unavailable_refused"]=(acl_outcome(OSError("no xattr"))=="extended_access_unproved")
results["wrong_owner_refused"]=wrong_owner_refused
symlink=root/"status-link"; symlink.symlink_to(status)
try: os.open(symlink,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW); results["symlink_ancestor_refused"]=False
except OSError: results["symlink_ancestor_refused"]=True
try: os.open(root/"missing-status",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW); results["missing_dir_refused"]=False
except FileNotFoundError: results["missing_dir_refused"]=True
fd=os.open(status,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:
    module.check_protected_dir(fd,0o755); results["safe_dir"]=True
    def protected_dir_outcome(metadata,exact=None):
        saved_fstat=module.os.fstat
        module.os.fstat=lambda _fd: metadata
        try:
            try:module.check_protected_dir(1,exact);return "pass"
            except module.Incomplete as exc:return exc.args[0] if exc.args else None
        finally:module.os.fstat=saved_fstat
    results["protected_dir_writable_refused"]=(protected_dir_outcome(types.SimpleNamespace(st_mode=stat.S_IFDIR|0o775,st_uid=0,st_gid=0))=="unsafe_protected_ancestor")
    results["protected_dir_exact_mode_refused"]=(protected_dir_outcome(types.SimpleNamespace(st_mode=stat.S_IFDIR|0o755,st_uid=0,st_gid=0),0o775)=="unsafe_protected_ancestor")
    results["protected_dir_owner_refused"]=(protected_dir_outcome(types.SimpleNamespace(st_mode=stat.S_IFDIR|0o755,st_uid=1,st_gid=0))=="unsafe_protected_ancestor")
    protected_dir_other=types.SimpleNamespace(st_mode=stat.S_IFDIR|0o757,st_uid=0,st_gid=0)
    results["protected_dir_other_writable_refused"]=(protected_dir_outcome(protected_dir_other)=="unsafe_protected_ancestor")
    protected_dir_gid=types.SimpleNamespace(st_mode=stat.S_IFDIR|0o755,st_uid=0,st_gid=1)
    results["protected_dir_gid_refused"]=(protected_dir_outcome(protected_dir_gid)=="unsafe_protected_ancestor")
    protected_dir_file=types.SimpleNamespace(st_mode=stat.S_IFREG|0o755,st_uid=0,st_gid=0)
    results["protected_dir_not_directory_refused"]=(protected_dir_outcome(protected_dir_file)=="unsafe_protected_ancestor")
    def protected_file_outcome(metadata):
        saved_fstat=module.os.fstat
        module.os.fstat=lambda _fd: metadata
        try:
            try:
                module.check_protected_file(1,0o600)
                return "pass"
            except module.Incomplete as exc:
                return exc.args[0] if exc.args else None
        finally:
            module.os.fstat=saved_fstat
    protected_file_dir=types.SimpleNamespace(st_mode=stat.S_IFDIR|0o600,st_uid=0,st_gid=0,st_nlink=1)
    results["protected_file_not_regular_refused"]=(protected_file_outcome(protected_file_dir)=="unsafe_protected_file")
    protected_file_uid=types.SimpleNamespace(st_mode=stat.S_IFREG|0o600,st_uid=1,st_gid=0,st_nlink=1)
    results["protected_file_uid_refused"]=(protected_file_outcome(protected_file_uid)=="unsafe_protected_file")
    protected_file_gid=types.SimpleNamespace(st_mode=stat.S_IFREG|0o600,st_uid=0,st_gid=1,st_nlink=1)
    results["protected_file_gid_refused"]=(protected_file_outcome(protected_file_gid)=="unsafe_protected_file")
    acl_fds=[]
    protected_record=status/"protected-record"; protected_record.write_bytes(b""); protected_record.chmod(0o600)
    record_fd=os.open(protected_record,os.O_RDONLY)
    real_check_extended=module.check_extended
    module.check_extended=lambda target: acl_fds.append(target)
    try: module.check_protected_file(record_fd,0o600)
    finally:
        module.check_extended=real_check_extended
        os.close(record_fd)
        protected_record.unlink()
    results["protected_file_checks_acl"]=(acl_fds==[record_fd])
    protected_mode_file=status/"protected-mode";protected_mode_file.write_bytes(b"");protected_mode_file.chmod(0o640)
    mode_fd=os.open(protected_mode_file,os.O_RDONLY)
    try:
        try:module.check_protected_file(mode_fd,0o600);results["protected_file_mode_refused"]=False
        except module.Incomplete as exc:results["protected_file_mode_refused"]=(exc.args==("unsafe_protected_file",))
    finally:
        os.close(mode_fd);protected_mode_file.unlink()
    protected_link_file=status/"protected-link";protected_link_file.write_bytes(b"");protected_link_file.chmod(0o600)
    extra_link=root/"protected-extra-link";os.link(protected_link_file,extra_link)
    link_fd=os.open(protected_link_file,os.O_RDONLY)
    try:
        try:module.check_protected_file(link_fd,0o600);results["protected_file_nlink_refused"]=False
        except module.Incomplete as exc:results["protected_file_nlink_refused"]=(exc.args==("unsafe_protected_file",))
    finally:
        os.close(link_fd);extra_link.unlink();protected_link_file.unlink()
    sync_calls=[]; real_fsync=module.os.fsync
    module.os.fsync=lambda target:(sync_calls.append(target),real_fsync(target))[1]
    lock=module.open_scope_lock(fd,".es-service-tls-status.lock")
    module.os.fsync=real_fsync
    results["new_lock_fsynced"]=(len(sync_calls)==1)
    try:
        try: module.open_scope_lock(fd,".es-service-tls-status.lock"); results["same_scope_contended"]=False
        except module.Incomplete: results["same_scope_contended"]=True
        other=module.open_scope_lock(fd,".es-governance-tls-status.lock")
        results["different_scope_lock"]=True
        os.close(other)
    finally: os.close(lock)
    identity_lock=status/"identity-lock"; identity_lock.write_bytes(b""); identity_lock.chmod(0o600)
    real_stat_os=module.os.stat
    def changed_identity_stat(path,*args,**kwargs):
        value=real_stat_os(path,*args,**kwargs)
        if path=="identity-lock" and kwargs.get("dir_fd")==fd:
            return os.stat_result((value.st_mode,value.st_ino+1,value.st_dev,value.st_nlink,
                                   value.st_uid,value.st_gid,value.st_size,value.st_atime,
                                   value.st_mtime,value.st_ctime))
        return value
    module.os.stat=changed_identity_stat
    try:
        try:
            module.open_scope_lock(fd,"identity-lock"); results["lock_identity_refused"]=False
        except module.Incomplete as exc:
            results["lock_identity_refused"]=(exc.args==("lock_identity_changed",))
    finally:
        module.os.stat=real_stat_os
        identity_lock.unlink()
    lock_path=status/".es-service-tls-status.lock"; lock_path.unlink(); lock_path.symlink_to(root/"missing-lock")
    try: module.open_scope_lock(fd,lock_path.name); results["unsafe_lock_refused"]=False
    except module.Incomplete: results["unsafe_lock_refused"]=True
    lock_path.unlink()
    hardlink_lock=status/"hardlink-lock"
    hardlink_lock.write_bytes(b"")
    hardlink_lock.chmod(0o600)
    hardlink_extra=root/"hardlink-lock-extra"
    os.link(hardlink_lock,hardlink_extra)
    try:
        try:
            module.open_scope_lock(fd,hardlink_lock.name)
            results["hardlink_lock_refused"]=False
        except module.Incomplete as exc:
            results["hardlink_lock_refused"]=(exc.args==("unsafe_lock",))
    finally:
        hardlink_lock.unlink()
        hardlink_extra.unlink()
    target=status/"es-service-tls-status-summary.json"; target.write_text("fixture"); target.chmod(0o644)
    module.check_existing(fd,target.name); results["safe_target"]=True
    target.chmod(0o666)
    try: module.check_existing(fd,target.name); results["unsafe_mode_refused"]=False
    except module.Incomplete: results["unsafe_mode_refused"]=True
    target.chmod(0o644)
    link=root/"extra-link"; os.link(target,link)
    try: module.check_existing(fd,target.name); results["multiple_links_refused"]=False
    except module.Incomplete: results["multiple_links_refused"]=True
    link.unlink(); target.unlink(); target.symlink_to(root/"missing")
    try: module.check_existing(fd,target.name); results["symlink_target_refused"]=False
    except module.Incomplete: results["symlink_target_refused"]=True
    target.unlink()
    status.chmod(0o775)
    try: module.check_protected_dir(fd,0o755); results["writable_dir_refused"]=False
    except module.Incomplete: results["writable_dir_refused"]=True
    status.chmod(0o755)
    module.check_extended=lambda _fd: (_ for _ in ()).throw(module.Incomplete("unknown_acl"))
    try: module.check_protected_dir(fd,0o755); results["unproved_acl_refused"]=False
    except module.Incomplete: results["unproved_acl_refused"]=True
    p0t_name=".es-governance-tls-status.lock";p0t_path=status/p0t_name
    p0t_path.unlink(missing_ok=True)
    try: module.open_existing_scope_lock(fd); results["existing_lock_missing_reason"]=False
    except module.Incomplete as exc: results["existing_lock_missing_reason"]=(exc.args==("diagnostic_lock_missing",))
    p0t_path.write_bytes(b"");p0t_path.chmod(0o600)
    real_stat_open=module.os.stat
    def p0t_stat(path,*args,**kwargs):
        value=real_stat_open(path,*args,**kwargs)
        if path==p0t_name and kwargs.get("dir_fd")==fd:
            return os.stat_result((value.st_mode,value.st_ino,value.st_dev,value.st_nlink,0,0,
                                   value.st_size,value.st_atime,value.st_mtime,value.st_ctime))
        return value
    module.os.stat=p0t_stat
    real_check_file=module.check_protected_file;check_calls=[0]
    def changing_check_file(target_fd,mode):
        info=real_check_file(target_fd,mode);check_calls[0]+=1
        if check_calls[0]==2:
            return os.stat_result((info.st_mode,info.st_ino+1,info.st_dev,info.st_nlink,
                                   info.st_uid,info.st_gid,info.st_size,info.st_atime,
                                   info.st_mtime,info.st_ctime))
        return info
    module.check_protected_file=changing_check_file
    module.check_extended=lambda _fd:None
    try:
        try:module.open_existing_scope_lock(fd);results["existing_lock_identity_recheck"]=False
        except module.Incomplete as exc:results["existing_lock_identity_recheck"]=(exc.args==("diagnostic_lock_identity_unproved",))
    finally:
        module.check_protected_file=real_check_file;module.os.stat=real_stat_open
        p0t_path.unlink(missing_ok=True)
    p0t_path.write_bytes(b"")
    p0t_path.chmod(0o600)
    def existing_lock_outcome(mode=None,uid=0,gid=0,nlink=1,size=0):
        saved_stat=module.os.stat
        base=saved_stat(p0t_name,dir_fd=fd)
        entry_mode=base.st_mode if mode is None else mode
        entry=os.stat_result((entry_mode,base.st_ino,base.st_dev,nlink,uid,gid,size,
                              base.st_atime,base.st_mtime,base.st_ctime))
        def fake_stat(path,*args,**kwargs):
            if path==p0t_name and kwargs.get("dir_fd")==fd:
                return entry
            return saved_stat(path,*args,**kwargs)
        module.os.stat=fake_stat
        try:
            try:
                module.open_existing_scope_lock(fd)
                return "pass"
            except module.Incomplete as exc:
                return exc.args[0] if exc.args else None
        finally:
            module.os.stat=saved_stat
    results["existing_lock_type_refusal"]=(existing_lock_outcome(mode=stat.S_IFIFO|0o600)=="diagnostic_lock_unsafe")
    results["existing_lock_owner_refusal"]=(existing_lock_outcome(uid=1)=="diagnostic_lock_unsafe")
    results["existing_lock_group_refusal"]=(existing_lock_outcome(gid=1)=="diagnostic_lock_unsafe")
    results["existing_lock_mode_refusal"]=(existing_lock_outcome(mode=stat.S_IFREG|0o644)=="diagnostic_lock_unsafe")
    results["existing_lock_nlink_refusal"]=(existing_lock_outcome(nlink=2)=="diagnostic_lock_unsafe")
    results["existing_lock_size_refusal"]=(existing_lock_outcome(size=1)=="diagnostic_lock_unsafe")
    p0t_path.unlink(missing_ok=True)
    real_open_status=module.os.open;real_close_status=module.os.close;real_check_dir=module.check_protected_dir
    def fake_open_status(name,flags,dir_fd=None):
        if name=="/":return 50
        raise OSError("child open fault")
    def fake_close_status(target):
        if target==50:raise OSError("outer close fault")
        return real_close_status(target)
    module.os.open=fake_open_status;module.os.close=fake_close_status
    module.check_protected_dir=lambda _fd,_mode=None:types.SimpleNamespace()
    module.WITNESS_DISPOSITION_UNPROVED=False
    refusal="accepted"
    try:
        try:
            module.open_status_dir()
        except module.Incomplete as exc:
            refusal="Incomplete:"+str(exc)
        except OSError as exc:
            refusal="OSError:"+str(exc)
    finally:
        module.os.open=real_open_status;module.os.close=real_close_status;module.check_protected_dir=real_check_dir
    results["status_outer_close_unproved"]=refusal+"|unproved="+str(module.WITNESS_DISPOSITION_UNPROVED)
finally: os.close(fd)
print(json.dumps(results,sort_keys=True))
`
	cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-c", probe,
		remoteAlphaESServiceTLSStatusCollectorPath(), t.TempDir())
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("custody probe: %v\n%s", err, output)
	}
	var results map[string]any
	if err := json.Unmarshal(output, &results); err != nil {
		t.Fatalf("custody result: %v\n%s", err, output)
	}
	for key, value := range results {
		if key == "status_outer_close_unproved" {
			if value != "OSError:outer close fault|unproved=True" {
				t.Fatalf("custody check %s = %v", key, value)
			}
			continue
		}
		if value != true {
			t.Fatalf("custody check %s failed", key)
		}
	}
	if len(results) != 45 {
		t.Fatalf("custody probe skipped checks: %v", results)
	}
}

func TestRemoteAlphaESServiceTLSStatusGenerationDiffersFromPreRun(t *testing.T) {
	f := setupRemoteAlphaESServiceTLSFixture(t, false)
	first := runRemoteAlphaESTLSFixture(t, f, "artifact-registry")
	prior := first["generation"].(string)
	second := runRemoteAlphaESTLSFixture(t, f, "artifact-registry", prior)
	if second["generation"] == prior || second["generation"] != strings.Repeat("f", 32) {
		t.Fatalf("new generation was not chosen after forced prior collision")
	}
}

func runRemoteAlphaCanonicalSummaryCase(t *testing.T, scope, which, mode string) map[string]bool {
	t.Helper()
	const probe = `
import importlib.util,json,os,pathlib,stat,sys
source,root,scope,which,mode=sys.argv[1:]
spec=importlib.util.spec_from_file_location("canonical_summary_probe",source)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
root=pathlib.Path(root);status=root/"status";status.mkdir(mode=0o755)
name=module.SCOPES[scope]["canonical"];target=status/name
raw=json.dumps({"schema_version":module.SCOPES[scope]["schema"],"collector_contract":module.CONTRACT,
                "finalized":True,"generation":"a"*32,"scope":scope,"route":module.SCOPES[scope]["route"]}).encode()
target.write_bytes(raw);target.chmod(0o644)
module.check_extended=lambda _fd: None
module.open_status_dir=lambda:os.open(status,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
module.validate_document=lambda _document,_scope,_prior,_now: None
real_fstat=os.fstat;real_stat=os.stat;real_open=os.open;real_read=os.read
def root_meta(s):
    return os.stat_result((s.st_mode,s.st_ino,s.st_dev,s.st_nlink,0,0,s.st_size,s.st_atime,s.st_mtime,s.st_ctime))
def root_fstat(fd):return root_meta(real_fstat(fd))
def root_stat(path,*args,**kwargs):
    s=real_stat(path,*args,**kwargs)
    return root_meta(s) if str(path)==name else s
module.os.fstat=root_fstat;module.os.stat=root_stat
if which=="publish":
    def protected_file(fd,mode):
        info=root_fstat(fd)
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode)!=mode or info.st_nlink!=1:
            raise module.Incomplete("unsafe_fixture_file")
        return info
    module.check_protected_file=protected_file
if mode=="fifo":
    target.unlink();os.mkfifo(target,0o600)
if mode=="absent": target.unlink()
swapped=[False]
def swapping_open(path,flags,*args,**kwargs):
    if str(path)==name and flags & os.O_NONBLOCK and not swapped[0]:
        if mode in ("swap_fifo","swap_symlink","swap_regular"):
            swapped[0]=True;target.unlink()
            if mode=="swap_fifo": os.mkfifo(target,0o600)
            elif mode=="swap_symlink": target.symlink_to(root/"other")
            else: target.write_bytes(json.dumps({"generation":"b"*32}).encode());target.chmod(0o644)
    return real_open(path,flags,*args,**kwargs)
module.os.open=swapping_open
changed=[False]
def changing_read(fd,count):
    block=real_read(fd,count)
    if block and not changed[0] and mode in ("short","size","inode"):
        changed[0]=True
        if mode=="short":return block[:len(block)//2]
        if mode=="size":target.write_bytes(raw+b" ")
        if mode=="inode":target.unlink();target.write_bytes(raw);target.chmod(0o644)
    return block
module.os.read=changing_read
fd=real_open(status,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:
    try:
        if which=="check_existing": result=module.check_existing(fd,name)
        elif which=="preexisting_generation": result=module.preexisting_generation(fd,scope)
        elif which=="read_accepted_status": result=module.read_accepted_status(scope,"0"*32)
        elif which=="publish": result=module.publish(fd,scope,b"fresh generation\n")
        else: raise AssertionError("unknown function")
        accepted=True
    except (module.Incomplete,OSError,ValueError):
        accepted=False;result=None
finally:
    os.close(fd);module.os.open=real_open;module.os.read=real_read
expected=(accepted and (which!="preexisting_generation" or
          (result.state is module._PriorSummaryState.VALID and result.generation=="a"*32))) if mode=="valid" else (
    ((not accepted) if which=="read_accepted_status" else
     (accepted and (result.state is module._PriorSummaryState.ABSENT if which=="preexisting_generation" else result is None)))
     if mode=="absent" else not accepted)
print(json.dumps({"expected":expected,"swap_exercised":(swapped[0] if mode.startswith("swap_") else True),
                  "read_exercised":(changed[0] if mode in ("short","size","inode") else True),
                  "publication_preserved":((not target.is_file() or target.read_bytes()!=b"fresh generation\n") and
                    not list(status.glob("*.tmp"))) if which=="publish" else True},sort_keys=True))
`
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", probe,
		remoteAlphaESServiceTLSStatusCollectorPath(), t.TempDir(), scope, which, mode)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("canonical %s %s %s blocked: %v", scope, which, mode, ctx.Err())
	}
	if err != nil {
		t.Fatalf("canonical %s %s %s: %v\n%s", scope, which, mode, err, output)
	}
	var result map[string]bool
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatalf("canonical result: %v\n%s", err, output)
	}
	return result
}

func TestRemoteAlphaESServiceTLSStatusPublicationExistingTargetNonblockingSafety(t *testing.T) {
	for _, scope := range []string{"artifact-registry", "execution-governance"} {
		for _, mode := range []string{"fifo", "swap_fifo", "swap_symlink", "swap_regular", "short", "size", "inode"} {
			t.Run(scope+"/"+mode, func(t *testing.T) {
				for label, ok := range runRemoteAlphaCanonicalSummaryCase(t, scope, "publish", mode) {
					if !ok {
						t.Errorf("%s failed", label)
					}
				}
			})
		}
	}
}

func TestRemoteAlphaESServiceTLSStatusCanonicalSummaryFIFORefusal(t *testing.T) {
	for _, scope := range []string{"artifact-registry", "execution-governance"} {
		for _, which := range []string{"check_existing", "preexisting_generation", "read_accepted_status"} {
			t.Run(scope+"/"+which, func(t *testing.T) {
				for label, ok := range runRemoteAlphaCanonicalSummaryCase(t, scope, which, "fifo") {
					if !ok {
						t.Errorf("%s failed", label)
					}
				}
			})
		}
	}
}

func TestRemoteAlphaESServiceTLSStatusCanonicalSummarySubstitutionRefusal(t *testing.T) {
	for _, scope := range []string{"artifact-registry", "execution-governance"} {
		for _, which := range []string{"check_existing", "preexisting_generation", "read_accepted_status"} {
			for _, mode := range []string{"swap_fifo", "swap_symlink", "swap_regular", "short", "size", "inode"} {
				t.Run(scope+"/"+which+"/"+mode, func(t *testing.T) {
					for label, ok := range runRemoteAlphaCanonicalSummaryCase(t, scope, which, mode) {
						if !ok {
							t.Errorf("%s failed", label)
						}
					}
				})
			}
		}
	}
}

func TestRemoteAlphaESServiceTLSStatusPreRunGenerationSnapshotSafety(t *testing.T) {
	for _, scope := range []string{"artifact-registry", "execution-governance"} {
		for _, mode := range []string{"valid", "absent"} {
			t.Run(scope+"/"+mode, func(t *testing.T) {
				for label, ok := range runRemoteAlphaCanonicalSummaryCase(t, scope, "preexisting_generation", mode) {
					if !ok {
						t.Errorf("%s failed", label)
					}
				}
			})
		}
	}
}

func TestRemoteAlphaESServiceTLSStatusProtectedReaderNonblockingSafety(t *testing.T) {
	for _, scope := range []string{"artifact-registry", "execution-governance"} {
		for _, mode := range []string{"valid", "absent"} {
			t.Run(scope+"/"+mode, func(t *testing.T) {
				for label, ok := range runRemoteAlphaCanonicalSummaryCase(t, scope, "read_accepted_status", mode) {
					if !ok {
						t.Errorf("%s failed", label)
					}
				}
			})
		}
	}
}

func TestRemoteAlphaESServiceTLSStatusReaderProtectedFile(t *testing.T) {
	f := setupRemoteAlphaESServiceTLSFixture(t, false)
	record := runRemoteAlphaESTLSFixture(t, f, "artifact-registry")
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	const probe = `
import importlib.util,json,os,pathlib,stat,sys
source,root,fixture=sys.argv[1:]
spec=importlib.util.spec_from_file_location("status_reader_file",source)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
` + remoteAlphaESStatusLocalProcessBoundary + `prefix="/etc/execution-substrate/"
import datetime
def relocate(value):
    if isinstance(value,str) and value.startswith(prefix): return fixture+"/etc/execution-substrate/"+value[len(prefix):]
    if isinstance(value,tuple): return tuple(relocate(item) for item in value)
    if isinstance(value,dict): return {key:relocate(item) for key,item in value.items()}
    return value
module.SCOPES=relocate(module.SCOPES)
root=pathlib.Path(root);status=root/"status";status.mkdir(mode=0o755)
name=module.SCOPES["artifact-registry"]["canonical"]
target=status/name
record=json.loads(sys.stdin.read())
target.write_text(json.dumps(record));target.chmod(0o644)
module.check_extended=lambda _fd: None
real_fstat=os.fstat
def root_fstat(fd):
    s=real_fstat(fd)
    return os.stat_result((s.st_mode,s.st_ino,s.st_dev,s.st_nlink,0,0,s.st_size,s.st_atime,s.st_mtime,s.st_ctime))
module.os.fstat=root_fstat
real_stat=os.stat
def root_stat(path,*args,**kwargs):
    s=real_stat(path,*args,**kwargs)
    if str(path)!=name: return s
    return os.stat_result((s.st_mode,s.st_ino,s.st_dev,s.st_nlink,0,0,s.st_size,s.st_atime,s.st_mtime,s.st_ctime))
module.os.stat=root_stat
module.open_status_dir=lambda:os.open(status,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
results={}
def accepted():
    try: module.read_accepted_status("artifact-registry","0"*32);return True
    except (module.Incomplete,OSError,ValueError):return False
def refusal(previous="0"*32):
    try:
        module.read_accepted_status("artifact-registry",previous)
        return "accepted"
    except module.Incomplete as exc:
        return exc.args[0] if exc.args else "Incomplete"
    except OSError as exc:
        return type(exc).__name__
    except ValueError as exc:
        return type(exc).__name__
def entry_refusal(kind=stat.S_IFREG,uid=0,gid=0,nlink=1,permission=0o644):
    original_stat=module.os.stat
    base=real_stat(target)
    entry=os.stat_result((kind|permission,base.st_ino,base.st_dev,nlink,uid,gid,
                          base.st_size,base.st_atime,base.st_mtime,base.st_ctime))
    def fake_stat(path,*args,**kwargs):
        if str(path)==name:
            return entry
        return original_stat(path,*args,**kwargs)
    module.os.stat=fake_stat
    try:
        return refusal()
    finally:
        module.os.stat=original_stat
results["fresh_pass"]=accepted()
results["summary_entry_type_refusal"]=entry_refusal(kind=stat.S_IFDIR)
results["summary_entry_owner_refusal"]=entry_refusal(uid=1)
results["summary_entry_group_refusal"]=entry_refusal(gid=1)
results["summary_entry_mode_refusal"]=entry_refusal(permission=0o640)
generation=record["generation"]
other_generation="0"*32 if generation!="0"*32 else "1"*32
results["reused_generation_refusal"]=refusal(generation)
results["fresh_generation_accepted"]=refusal(other_generation)
checked_at=record["checked_at"]
record["checked_at"]=(datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(minutes=6)).strftime("%Y-%m-%dT%H:%M:%SZ")
target.write_text(json.dumps(record))
target.chmod(0o644)
results["stale_time_refusal"]=refusal(other_generation)
record["checked_at"]=checked_at
target.write_text(json.dumps(record))
target.chmod(0o644)
results["fresh_time_accepted"]=refusal(other_generation)
original_bytes=target.read_bytes();target.write_bytes(original_bytes+b" "*64)
real_read=os.read
def short_read(fd,count):return real_read(fd,count)[:len(original_bytes)]
module.os.read=short_read
results["short_read_refused"]=not accepted()
module.os.read=real_read;target.write_bytes(original_bytes)
queued=[False]
def changing_metadata_read(fd,count):
    block=real_read(fd,count)
    if not block and not queued[0]:
        queued[0]=True
        with open(target,"ab") as handle:handle.write(b" ")
    return block
target.write_bytes(original_bytes);target.chmod(0o644)
module.os.read=changing_metadata_read
results["after_read_metadata_refused"]=refusal()
module.os.read=real_read
target.write_bytes(original_bytes);target.chmod(0o644)
backup=root/"canonical-backup";swapped_read=[False]
def swapping_read(fd,count):
    block=real_read(fd,count)
    if block and not swapped_read[0]:
        swapped_read[0]=True
        target.rename(backup)
        target.write_bytes(original_bytes);target.chmod(0o644)
    return block
module.os.read=swapping_read
results["after_read_swap_refused"]=refusal()
module.os.read=real_read
if backup.exists():backup.unlink()
target.write_bytes(original_bytes);target.chmod(0o644)
target.chmod(0o666);results["unsafe_mode_refused"]=not accepted();target.chmod(0o644)
link=root/"hardlink";os.link(target,link);results["multiple_links_refused"]=not accepted();link.unlink()
summary_link=root/"summary-hardlink"
os.link(target,summary_link)
results["summary_hardlink_refusal"]=refusal()
summary_link.unlink()
module.check_extended=lambda _fd: (_ for _ in ()).throw(module.Incomplete("acl_unproved"))
results["acl_refused"]=not accepted();module.check_extended=lambda _fd: None
module.open_status_dir=lambda: (_ for _ in ()).throw(module.Incomplete("unsafe_ancestry"))
results["unsafe_ancestry_refused"]=not accepted()
module.open_status_dir=lambda:os.open(status,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
target.unlink();target.symlink_to(root/"legacy")
results["symlink_refused"]=not accepted();target.unlink()
status_fd=os.open(status,os.O_RDONLY|os.O_DIRECTORY)
def summary_read(raw):
    target.write_bytes(raw);target.chmod(0o644)
    try:return ("read",len(module.read_protected_summary_leaf(status_fd,name)))
    except module.Incomplete as exc:return exc.args[0] if exc.args else None
results["summary_limit_exact"]=(summary_read(b"x"*1048576)==("read",1048576))
results["summary_limit_over_error"]=summary_read(b"x"*1048577)
target.write_bytes(b"x"*1048576)
target.chmod(0o644)
growth_once=[False]
real_growth_read=os.read
def growth_read(fd,count):
    block=real_growth_read(fd,count)
    if block and not growth_once[0]:
        growth_once[0]=True
        with open(target,"ab") as handle:
            handle.write(b" ")
    return block
module.os.read=growth_read
results["after_stat_growth_refusal"]=refusal()
module.os.read=real_growth_read
os.close(status_fd)
target.unlink()
(root/"legacy").write_text(json.dumps(record))
results["legacy_fallback_absent"]=not accepted()
print(json.dumps(results,sort_keys=True))
`
	cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-c", probe,
		remoteAlphaESServiceTLSStatusCollectorPath(), t.TempDir(), f.root)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	cmd.Stdin = strings.NewReader(string(encoded))
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("protected reader probe: %v\n%s", err, output)
	}
	var result map[string]any
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatalf("protected reader result: %v\n%s", err, output)
	}
	wantStrings := map[string]string{
		"summary_limit_over_error":    "unsafe_existing_summary",
		"after_read_metadata_refused": "record_changed",
		"after_read_swap_refused":     "leaf_identity_changed",
		"summary_hardlink_refusal":    "unsafe_existing_summary",
		"after_stat_growth_refusal":   "record_size",
		"reused_generation_refusal":   "record_generation",
		"fresh_generation_accepted":   "accepted",
		"stale_time_refusal":          "record_freshness",
		"fresh_time_accepted":         "accepted",
		"summary_entry_type_refusal":  "unsafe_existing_summary",
		"summary_entry_owner_refusal": "unsafe_existing_summary",
		"summary_entry_group_refusal": "unsafe_existing_summary",
		"summary_entry_mode_refusal":  "unsafe_existing_summary",
	}
	for key, value := range result {
		if want, isString := wantStrings[key]; isString {
			if value != want {
				t.Fatalf("protected reader check %s = %v, want %s", key, value, want)
			}
			continue
		}
		if value != true {
			t.Fatalf("protected reader check %s failed", key)
		}
	}
	if len(result) != 22 {
		t.Fatalf("protected reader skipped checks: %v", result)
	}
}

func TestRemoteAlphaESServiceTLSStatusStrictJSONAndCanonicalPaths(t *testing.T) {
	for _, tc := range []struct{ scope, required, optional string }{
		{"artifact-registry", "ars", "egs"},
		{"execution-governance", "egs", "ars"},
	} {
		t.Run(tc.scope, func(t *testing.T) {
			var f *remoteAlphaESServiceTLSFixture
			if tc.scope == "artifact-registry" {
				f = setupRemoteAlphaESServiceTLSFixture(t, false)
			} else {
				f = setupRemoteAlphaESGovernanceTLSFixture(t, false)
			}
			const probe = `
import importlib.util,json,os,pathlib,stat,sys
source,root,scope,required,optional=sys.argv[1:]
spec=importlib.util.spec_from_file_location("status_strict",source)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
` + remoteAlphaESStatusLocalProcessBoundary + `root=pathlib.Path(root)
module.CONFIG={name:str(root/"etc/execution-substrate"/(name+".json")) for name in module.CONFIG}
module.check_extended=lambda _fd: None
module.check_input_ancestor=lambda info: None if stat.S_ISDIR(info.st_mode) else (_ for _ in ()).throw(module.Incomplete("ancestor"))
results={}
for name in (required,optional):
    path=pathlib.Path(module.CONFIG[name]); original=path.read_bytes()
    expected="config_malformed" if name==required else "related_config_malformed"
    for label,payload in (
        ("nan",b'{"ignored":NaN}'),("infinity",b'{"ignored":Infinity}'),
        ("negative_infinity",b'{"ignored":-Infinity}'),
        ("overflow",b'{"ignored":1e10000}'),
        ("negative_overflow",b'{"ignored":-1e10000}'),
        ("nested_overflow",b'{"ignored":{"deep":[0,{"value":1e10000}]}}'),
        ("duplicate",b'{"tls":{},"tls":{}}'),("array",b'[]'),
        ("invalid_utf8",b'{"x":"\xff"}'),("trailing",b'{} {}'),
        ("dependency_list",b'{"dependencies":{"artifact_registry":[]}}')):
        path.write_bytes(payload)
        if label=="dependency_list":
            results[name+"_"+label]=module.read_config(name,name==required)[1]
        else:
            results[name+"_"+label]=(module.read_config(name,name==required)[1]==expected)
    document=json.loads(original)
    document["finite_control"]={"integer":42,"decimal":1.25}
    path.write_text(json.dumps(document))
    results[name+"_finite_controls"]=(module.read_config(name,name==required)[1]=="pass")
    path.write_bytes(original)
    document=json.loads(original)
    section="tls"
    key="cert_file"
    base=document[section][key]
    aliases=(base.replace("/","/./",1),base.replace("/","/../",1),
             base.replace("/","//",1),base+"/",base+"\x00",base.lstrip("/"))
    for index,alias in enumerate(aliases):
        document[section][key]=alias
        path.write_text(json.dumps(document))
        results[name+"_alias_"+str(index)]=(module.read_config(name,name==required)[1]==expected)
    path.write_bytes(original)
optional_path=pathlib.Path(module.CONFIG[optional]);original=optional_path.read_bytes()
covered=module.SCOPES[scope]["certs"][0][1]
optional_path.write_text(json.dumps({"tls":{"cert_file":covered.replace("/etc/","/etc/./",1)}}))
topology=module.collect_topology(module.SCOPES[scope])
results["covered_alias_disjoint"]=next(item for item in topology if item["id"]=="related_service_tls_disjoint")["code"]=="related_config_malformed"
if scope=="execution-governance":
    optional_path.write_text(json.dumps({"dependencies":{"artifact_registry":{"client_cert_file":covered.replace("/etc/","/etc/./",1)}}}))
    topology=module.collect_topology(module.SCOPES[scope])
    results["covered_dependency_alias_disjoint"]=next(item for item in topology if item["id"]=="related_dependency_tls_disjoint")["code"]=="related_config_malformed"
    optional_path.write_text(json.dumps({"dependencies":{"artifact_registry":{"client_cert_file":covered}}}))
    topology=module.collect_topology(module.SCOPES[scope])
    results["dependency_overlap_refused"]=next(item for item in topology if item["id"]=="related_dependency_tls_disjoint")["code"]=="topology_overlap"
optional_path.write_bytes(original)
results["url_ok"]=module.fixed_url("https://127.0.0.1:8442",8442)
for label,bad in (
        ("scheme","http://127.0.0.1:8442"),
        ("host","https://example.internal:8442"),
        ("port","https://127.0.0.1:8443"),
        ("userinfo","https://user@127.0.0.1:8442"),
        ("password","https://user:pass@127.0.0.1:8442"),
        ("path","https://127.0.0.1:8442/x"),
        ("query","https://127.0.0.1:8442/?x=1"),
        ("fragment","https://127.0.0.1:8442/#x")):
    results["url_"+label+"_refused"]=not module.fixed_url(bad,8442)
es_path=pathlib.Path(module.CONFIG["es"]);es_original=es_path.read_bytes()
es_config=json.loads(es_original)
if scope=="artifact-registry":
    es_config.setdefault("dependencies",{}).setdefault("artifact_registry",{})["base_url"]="https://127.0.0.1:9999"
    url_check="es_ars_url"
else:
    es_config.setdefault("dependencies",{}).setdefault("execution_governance",{})["base_url"]="https://127.0.0.1:9999"
    url_check="es_egs_url"
es_path.write_text(json.dumps(es_config))
topology=module.collect_topology(module.SCOPES[scope])
results["bad_url_topology_refused"]=next(item for item in topology if item["id"]==url_check)["code"]=="topology_mismatch"
es_path.write_bytes(es_original)
required_path=pathlib.Path(module.CONFIG[required]);required_original=required_path.read_bytes()
required_path.unlink()
try: results["required_missing_reported"]=(module.read_config(required,True)[1]=="config_missing")
finally: required_path.write_bytes(required_original)
try:
    module.encode_document({},"artifact-registry")
    results["encode_rejects_invalid"]="accepted"
except module.Incomplete as exc:
    results["encode_rejects_invalid"]=exc.args[0] if exc.args else "Incomplete"
results["nested_non_dict_returns_none"]=(module.nested({"tls":5},("tls","cert_file")) is None)
print(json.dumps(results,sort_keys=True))
`
			cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-c", probe,
				remoteAlphaESServiceTLSStatusCollectorPath(), f.root, tc.scope, tc.required, tc.optional)
			cmd.Dir = executionSubstrateRepoRoot
			cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("strict JSON and paths probe: %v\n%s", err, output)
			}
			var results map[string]any
			if err := json.Unmarshal(output, &results); err != nil {
				t.Fatalf("strict JSON and paths result: %v\n%s", err, output)
			}
			want := 50
			if tc.scope == "execution-governance" {
				want = 52
			}
			if len(results) != want {
				t.Fatalf("missing strict cases: %v", results)
			}
			wantStrings := map[string]string{
				tc.required + "_dependency_list": "config_malformed",
				tc.optional + "_dependency_list": "related_config_malformed",
				"encode_rejects_invalid":         "record_shape",
			}
			for label, value := range results {
				if want, isString := wantStrings[label]; isString {
					if value != want {
						t.Fatalf("strict JSON check %s = %v, want %s", label, value, want)
					}
					continue
				}
				if value != true {
					t.Errorf("%s accepted malformed input", label)
				}
			}
		})
	}
}

func TestRemoteAlphaESServiceTLSStatusStrictJSONDepthPolicy(t *testing.T) {
	const probe = `
import importlib.util,json,os,pathlib,stat,sys
source,root,mode,scope,valid_path=sys.argv[1:]
spec=importlib.util.spec_from_file_location("status_depth",source)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
root=pathlib.Path(root);results={}
def nested(depth,kind):
    value="0"
    for index in range(depth):
        container=kind if kind!="mixed" else ("object" if index%2 else "array")
        value='{"x":'+value+'}' if container=="object" else '['+value+']'
    return value.encode()
def depth_rejected(raw):
    try: module.strict_json(raw)
    except module.StrictJSONDepthRejected: return True
    return False
def json_rejected(raw):
    try: module.strict_json(raw)
    except module.StrictJSONRejected: return True
    return False
if mode=="boundary":
    results["constant"]=(module.MAX_JSON_CONTAINER_DEPTH==64)
    for kind in ("object","array","mixed"):
        results[kind+"64"]=not depth_rejected(nested(64,kind))
        results[kind+"65"]=depth_rejected(nested(65,kind))
    results["nested994"]=depth_rejected(nested(994,"array"))
    results["nested3000"]=depth_rejected(nested(3000,"array"))
    results["shallow"]=(module.strict_json(b'{"tls":{}}')=={"tls":{}})
    results["finite_int_decimal"]=(module.strict_json(b'{"integer":42,"decimal":1.25}')=={"integer":42,"decimal":1.25})
    controls={
      "overflow_pos":b'{"x":1e10000}',"overflow_neg":b'{"x":-1e10000}',
      "nested_overflow":b'{"x":{"y":[1e10000]}}',
      "nan":b'{"x":NaN}',"inf":b'{"x":Infinity}',"neg_inf":b'{"x":-Infinity}',
      "duplicate":b'{"x":0,"x":1}',"invalid_utf8":b'{"x":"\xff"}',
      "trailing":b'{} {}'}
    for label,raw in controls.items(): results[label]=json_rejected(raw)
    def json_reason(raw):
        try:
            module.strict_json(raw)
            return "accepted"
        except module.StrictJSONRejected as exc:
            return exc.args[0] if exc.args else "rejected"
    results["nan_reason_constant"]=(json_reason(b'{"x":NaN}')=="non_json_constant")
    module.open_fixed_regular=lambda path,limit:b'[]'
    results["nonobject_config"]=(module.read_config("ags",True)[1]=="config_malformed")
elif mode=="config":
    chosen=module.SCOPES[scope]
    configs={name:{} for name in module.CONFIG}
    def put(name,keys,value):
        node=configs[name]
        for key in keys[:-1]: node=node.setdefault(key,{})
        node[keys[-1]]=value
    for _label,name,keys,value in chosen["bindings"]: put(name,keys,value)
    for _label,name,keys,port in chosen["urls"]: put(name,keys,"https://127.0.0.1:"+str(port))
    payloads={name:json.dumps(config).encode() for name,config in configs.items()}
    names={path:name for name,path in module.CONFIG.items()}
    module.open_fixed_regular=lambda path,limit:payloads[names[path]]
    baseline=module.collect_topology(chosen)
    results["baseline"]=all(item["status"]=="pass" for item in baseline)
    required="ags"
    payloads[required]=nested(65,"object")
    results["required_code"]=(module.read_config(required,True)[1]=="config_malformed")
    checks={item["id"]:item for item in module.collect_topology(chosen)}
    results["required_record"]=(checks[required+"_config"]["status"]=="fail" and checks[required+"_config"]["code"]=="config_malformed")
    results["required_dependent"]=(checks["related_service_tls_disjoint"]["code"]=="related_config_malformed")
    blockers={item["code"] for item in checks.values() if item["status"]=="fail"}
    results["required_blockers"]=("config_malformed" in blockers and "related_config_malformed" in blockers)
    results["required_no_pass"]=bool(blockers)
    payloads[required]=json.dumps(configs[required]).encode()
    optional=next(name for name in module.CONFIG if name not in chosen["required_config"])
    payloads[optional]=nested(65,"array")
    results["optional_code"]=(module.read_config(optional,False)[1]=="related_config_malformed")
    checks={item["id"]:item for item in module.collect_topology(chosen)}
    related=checks[optional+"_related_config"]
    results["optional_record"]=(related["status"]=="fail" and related["code"]=="related_config_malformed")
    results["optional_dependent"]=(checks["related_service_tls_disjoint"]["code"]=="related_config_malformed")
    results["optional_not_absent"]=(related["code"]!="absent")
    results["optional_no_pass"]=any(item["status"]=="fail" for item in checks.values())
    results["optional_dependency"]=(scope!="execution-governance" or checks["related_dependency_tls_disjoint"]["code"]=="related_config_malformed")
elif mode=="summary":
    status=root/"status";status.mkdir(mode=0o755)
    name=module.SCOPES[scope]["canonical"];target=status/name
    old_generation="a"*32
    old=b'{"generation":"'+old_generation.encode()+b'","padding":'+nested(64,"array")+b'}'
    target.write_bytes(old);target.chmod(0o644)
    old_inode=target.stat().st_ino
    module.check_extended=lambda fd:None
    real_fstat=os.fstat;real_stat=os.stat;real_open=os.open
    def root_meta(info):
        return os.stat_result((info.st_mode,info.st_ino,info.st_dev,info.st_nlink,0,0,info.st_size,info.st_atime,info.st_mtime,info.st_ctime))
    def root_fstat(fd):return root_meta(real_fstat(fd))
    def root_stat(path,*args,**kwargs):
        info=real_stat(path,*args,**kwargs)
        return root_meta(info) if str(path)==name else info
    module.os.fstat=root_fstat;module.os.stat=root_stat
    module.open_status_dir=lambda:real_open(status,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    module.open_scope_lock=lambda fd,name:real_open(status,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    module.validate_process_capability=lambda:None
    module.collect=lambda *args:(_ for _ in ()).throw(AssertionError("collection after depth rejection"))
    module.publish=lambda *args:(_ for _ in ()).throw(AssertionError("publication after depth rejection"))
    module.ES_TLS_STATUS_BOOTSTRAP_VERIFIED=True
    module.ES_TLS_STATUS_BOOTSTRAP_INTERRUPTED=[False]
    fd=real_open(status,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        snapshot=module.preexisting_generation(fd,scope)
        results["prior_rejected"]=(snapshot.state is module._PriorSummaryState.INVALID_OR_UNACCEPTED)
    finally: os.close(fd)
    results["main_incomplete"]=(module.main(["--scope",scope])==1)
    results["prior_bytes"]=(target.read_bytes()==old)
    results["prior_inode"]=(target.stat().st_ino==old_inode)
    results["no_replacement"]=(sorted(path.name for path in status.iterdir())==[name])
    try: module.read_accepted_status(scope,"0"*32);results["reader_rejected"]=False
    except module.Incomplete: results["reader_rejected"]=True
    # The exact production schema has no field that can carry 64 containers.
    # Isolate the protected reader's JSON layer, then restore semantic validation.
    depth64=b'{"generation":"'+old_generation.encode()+b'","padding":'+nested(63,"array")+b'}'
    target.write_bytes(depth64)
    real_validate=module.validate_document
    module.validate_document=lambda *args:None
    try:
        decoded=module.read_accepted_status(scope,"0"*32)
        results["reader_depth64_json_layer"]=(decoded["generation"]==old_generation and "padding" in decoded)
    finally: module.validate_document=real_validate
    fixture_root=pathlib.Path(valid_path).parent
    fixed={
      "/etc/execution-substrate/ars-tls":str(fixture_root/"etc/execution-substrate/ars-tls"),
      "/etc/execution-substrate/egs-tls":str(fixture_root/"etc/execution-substrate/egs-tls"),
      "/etc/execution-substrate/es-tls":str(fixture_root/"etc/execution-substrate/es-tls"),
      "/etc/execution-substrate/tls":str(fixture_root/"etc/execution-substrate/tls"),
      "/etc/execution-substrate/":str(fixture_root/"etc/execution-substrate")+"/"}
    def relocate(value):
        if isinstance(value,str):
            for old,new in fixed.items():
                if value.startswith(old):return new+value[len(old):]
            return value
        if isinstance(value,tuple):return tuple(relocate(item) for item in value)
        if isinstance(value,dict):return {key:relocate(item) for key,item in value.items()}
        return value
    module.SCOPES=relocate(module.SCOPES)
    valid=pathlib.Path(valid_path).read_bytes()
    target.write_bytes(valid)
    fd=real_open(status,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        snapshot=module.preexisting_generation(fd,scope)
        results["valid_snapshot"]=(snapshot.state is module._PriorSummaryState.VALID and
                                   snapshot.generation==json.loads(valid)["generation"])
    finally: os.close(fd)
    accepted=module.read_accepted_status(scope,"0"*32)
    results["valid_reader"]=(accepted["generation"]==json.loads(valid)["generation"])
    results["valid_schema"]=(accepted["schema_version"]==module.SCOPES[scope]["schema"])
    module.os.fstat=real_fstat;module.os.stat=real_stat
else: raise AssertionError("unknown mode")
print(json.dumps(results,sort_keys=True))
`
	run := func(t *testing.T, mode, scope, validPath string, expected []string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", probe,
			remoteAlphaESServiceTLSStatusCollectorPath(), t.TempDir(), mode, scope, validPath)
		cmd.Dir = executionSubstrateRepoRoot
		cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
		output, err := cmd.CombinedOutput()
		if ctx.Err() != nil {
			t.Fatalf("%s %s exceeded bounded completion: %v", mode, scope, ctx.Err())
		}
		if err != nil || strings.Contains(string(output), "Traceback") || strings.Contains(string(output), "RecursionError") {
			t.Fatalf("%s %s leaked or failed: %v\n%s", mode, scope, err, output)
		}
		var results map[string]bool
		if err := json.Unmarshal(output, &results); err != nil {
			t.Fatalf("%s %s result: %v\n%s", mode, scope, err, output)
		}
		if len(results) != len(expected) {
			t.Fatalf("%s %s skipped checks: %v", mode, scope, results)
		}
		for _, key := range expected {
			t.Run(key, func(t *testing.T) {
				if !results[key] {
					t.Errorf("%s %s %s failed", mode, scope, key)
				}
			})
		}
	}
	t.Run("boundary", func(t *testing.T) {
		run(t, "boundary", "-", "-", []string{
			"constant", "object64", "object65", "array64", "array65", "mixed64", "mixed65",
			"nested994", "nested3000", "shallow", "finite_int_decimal", "overflow_pos",
			"overflow_neg", "nested_overflow", "nan", "inf", "neg_inf", "duplicate",
			"invalid_utf8", "trailing", "nonobject_config", "nan_reason_constant",
		})
	})
	for _, scope := range []string{"artifact-registry", "execution-governance"} {
		t.Run(scope, func(t *testing.T) {
			t.Run("config", func(t *testing.T) {
				run(t, "config", scope, "-", []string{
					"baseline", "required_code", "required_record", "required_dependent",
					"required_blockers", "required_no_pass", "optional_code",
					"optional_record", "optional_dependent", "optional_not_absent",
					"optional_no_pass", "optional_dependency",
				})
			})
			t.Run("summary", func(t *testing.T) {
				var f *remoteAlphaESServiceTLSFixture
				if scope == "artifact-registry" {
					f = setupRemoteAlphaESServiceTLSFixture(t, false)
				} else {
					f = setupRemoteAlphaESGovernanceTLSFixture(t, false)
				}
				record := runRemoteAlphaESTLSFixture(t, f, scope)
				valid, err := json.Marshal(record)
				if err != nil {
					t.Fatal(err)
				}
				validPath := filepath.Join(f.root, "valid-summary.json")
				if err := os.WriteFile(validPath, valid, 0o600); err != nil {
					t.Fatal(err)
				}
				run(t, "summary", scope, validPath, []string{
					"prior_rejected", "main_incomplete", "prior_bytes", "prior_inode",
					"no_replacement", "reader_rejected", "reader_depth64_json_layer", "valid_snapshot",
					"valid_reader", "valid_schema",
				})
			})
		})
	}
}

func TestRemoteAlphaESServiceTLSStatusPriorSummaryInvalidPrecedence(t *testing.T) {
	const probe = `
import copy,datetime as dt,importlib.util,json,os,pathlib,stat,sys
source,root,scope_name=sys.argv[1:]
spec=importlib.util.spec_from_file_location("prior_precedence_fixture",source)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
root=pathlib.Path(root);status=root/"status";status.mkdir(mode=0o755)
scope=module.SCOPES[scope_name];name=scope["canonical"];target=status/name
old_generation="a"*32;new_generation="b"*32;hash64="c"*64
module.check_extended=lambda _fd:None
real_fstat=os.fstat;real_stat=os.stat;real_open=os.open
def root_meta(info):
    return os.stat_result((info.st_mode,info.st_ino,info.st_dev,info.st_nlink,0,0,
                           info.st_size,info.st_atime,info.st_mtime,info.st_ctime))
module.os.fstat=lambda fd:root_meta(real_fstat(fd))
def root_stat(path,*args,**kwargs):
    info=real_stat(path,*args,**kwargs)
    return root_meta(info) if str(path)==name else info
module.os.stat=root_stat
module.open_status_dir=lambda:real_open(status,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
module.open_scope_lock=lambda _fd,_name:real_open(status,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
module.validate_process_capability=lambda:None
module.ES_TLS_STATUS_BOOTSTRAP_VERIFIED=True
module.ES_TLS_STATUS_BOOTSTRAP_INTERRUPTED=[False]
module.collect_topology=lambda chosen:[{"id":identifier,"status":"pass","code":"pass"}
                                       for identifier in module.expected_topology_ids(chosen)]
def valid_cert(item,observed):
    label,path,role,_,_=item
    before=(observed-dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    after=(observed+dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return ({"label":label,"path":path,"role":role,"status":"pass","code":"pass",
             "not_before":before,"not_after":after,"expired":False,"not_yet_valid":False,
             "sha256":hash64,"fingerprint_sha256":hash64,"public_key_sha256":hash64,
             "subject_sha256":hash64,"issuer_sha256":hash64,
             "san_match":True if role=="server" else None,
             "eku_match":None if role=="ca" else True},b"fixture")
def missing_cert(item,_observed):
    label,path,role,_,_=item
    record={"label":label,"path":path,"role":role,"status":"fail","code":"certificate_missing"}
    record.update({field:None for field in
                   ("not_before","not_after","expired","not_yet_valid","sha256",
                    "fingerprint_sha256","public_key_sha256","subject_sha256",
                    "issuer_sha256","san_match","eku_match")})
    return record,None
module.cert_role=valid_cert
module.key_pair=lambda label,_cert,_path:{"label":label,"status":"pass","code":"pass","matches":True}
module.verify_chain=lambda label,_ca,_cert,_cab,_certb,purpose,hostname:{
    "label":label,"status":"pass","code":"pass","purpose":purpose,"hostname":hostname}
module.secrets.token_hex=lambda _n:old_generation
pass_record=module.collect(scope_name)
pass_raw=module.encode_document(pass_record,scope_name)
module.cert_role=missing_cert
module.key_pair=lambda label,_cert,_path:{"label":label,"status":"fail","code":"certificate_unavailable","matches":False}
module.verify_chain=lambda label,_ca,_cert,_cab,_certb,purpose,hostname:{
    "label":label,"status":"fail","code":"certificate_unavailable","purpose":purpose,"hostname":hostname}
fail_record=module.collect(scope_name)
fail_raw=module.encode_document(fail_record,scope_name)
module.cert_role=valid_cert
module.key_pair=lambda label,_cert,_path:{"label":label,"status":"pass","code":"pass","matches":True}
module.verify_chain=lambda label,_ca,_cert,_cab,_certb,purpose,hostname:{
    "label":label,"status":"pass","code":"pass","purpose":purpose,"hostname":hostname}
def changed(**fields):
    record=copy.deepcopy(pass_record);record.update(fields)
    return json.dumps(record,sort_keys=True,separators=(",",":")).encode()
def extra(raw,*fields):
    return raw.rstrip()[:-1]+b","+b",".join(fields)+b"}"
deep=b"["*64+b"0"+b"]"*64
decoder_deep=b"["*3000+b"0"+b"]"*3000
stale=changed(checked_at="2020-01-01T00:00:00Z")
missing_generation=copy.deepcopy(pass_record);del missing_generation["generation"]
missing_generation=json.dumps(missing_generation,sort_keys=True,separators=(",",":")).encode()
wrong_schema=changed(schema_version="wrong.schema")
cases=[
    ("absent",None,"ABSENT"),
    ("valid",pass_raw,"VALID"),
    ("stale",stale,"VALID"),
    ("completed_fail",fail_raw,"VALID"),
    ("depth65",extra(pass_raw,b'"deep":'+deep),"INVALID_OR_UNACCEPTED"),
    ("overflow_positive",extra(pass_raw,b'"overflow":1e10000'),"INVALID_OR_UNACCEPTED"),
    ("overflow_negative",extra(pass_raw,b'"overflow":-1e10000'),"INVALID_OR_UNACCEPTED"),
    ("literal_nan",extra(pass_raw,b'"constant":NaN'),"INVALID_OR_UNACCEPTED"),
    ("literal_infinity",extra(pass_raw,b'"constant":Infinity'),"INVALID_OR_UNACCEPTED"),
    ("literal_negative_infinity",extra(pass_raw,b'"constant":-Infinity'),"INVALID_OR_UNACCEPTED"),
    ("duplicate",extra(pass_raw,b'"duplicate":0',b'"duplicate":1'),"INVALID_OR_UNACCEPTED"),
    ("invalid_utf8",extra(pass_raw,b'"bad":"\xff"'),"INVALID_OR_UNACCEPTED"),
    ("trailing",pass_raw+b" {}","INVALID_OR_UNACCEPTED"),
    ("nonobject",b"[]","INVALID_OR_UNACCEPTED"),
    ("decoder_exhaustion",extra(pass_raw,b'"deep":'+decoder_deep),"INVALID_OR_UNACCEPTED"),
    ("missing_generation",missing_generation,"INVALID_OR_UNACCEPTED"),
    ("malformed_generation",changed(generation=42),"INVALID_OR_UNACCEPTED"),
    ("malformed_generation_text",changed(generation="short"),"INVALID_OR_UNACCEPTED"),
    ("wrong_schema",wrong_schema,"INVALID_OR_UNACCEPTED"),
    ("wrong_scope",changed(scope="wrong-scope"),"INVALID_OR_UNACCEPTED"),
    ("wrong_collector",changed(collector_contract="wrong-collector"),"INVALID_OR_UNACCEPTED"),
    ("wrong_route",changed(route="wrong-route"),"INVALID_OR_UNACCEPTED"),
    ("not_finalized",changed(finalized=False),"INVALID_OR_UNACCEPTED"),
    ("depth_then_overflow",extra(pass_raw,b'"deep":'+deep,b'"overflow":1e10000'),"INVALID_OR_UNACCEPTED"),
    ("overflow_then_depth",extra(pass_raw,b'"overflow":1e10000',b'"deep":'+deep),"INVALID_OR_UNACCEPTED"),
    ("duplicate_before_depth",extra(pass_raw,b'"duplicate":0',b'"duplicate":1',b'"deep":'+deep),"INVALID_OR_UNACCEPTED"),
    ("duplicate_after_depth",extra(pass_raw,b'"deep":'+deep,b'"duplicate":0',b'"duplicate":1'),"INVALID_OR_UNACCEPTED"),
    ("depth_then_trailing",extra(pass_raw,b'"deep":'+deep)+b" {}","INVALID_OR_UNACCEPTED"),
    ("overflow_bad_generation",extra(changed(generation="z"*32),b'"overflow":1e10000'),"INVALID_OR_UNACCEPTED"),
    ("wrong_schema_depth",extra(wrong_schema,b'"deep":'+deep),"INVALID_OR_UNACCEPTED"),
]
real_collect=module.collect
module.subprocess.Popen=lambda *_args,**_kwargs:(_ for _ in ()).throw(AssertionError("OpenSSL spawn"))
results={}
for label,raw,expected_state in cases:
    if target.exists():target.unlink()
    if raw is not None:
        target.write_bytes(raw);target.chmod(0o644)
        before=target.stat()
    else:before=None
    fd=real_open(status,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:snapshot=module.preexisting_generation(fd,scope_name)
    finally:os.close(fd)
    state_ok=(snapshot.state.name==expected_state and
              snapshot.generation==(old_generation if expected_state=="VALID" else None))
    if expected_state=="INVALID_OR_UNACCEPTED":
        state_ok=state_ok and bool(snapshot.reason_class)
    events=[];published=[]
    def track_collect(name,previous):
        events.append(("collect",previous))
        if expected_state=="INVALID_OR_UNACCEPTED":
            raise AssertionError("real collection entry reached after invalid prior summary")
        return real_collect(name,previous)
    def track_publish(_fd,_name,payload):
        events.append(("publish",None));published.append(json.loads(payload))
    module.collect=track_collect;module.publish=track_publish
    tokens=iter((old_generation,new_generation))
    module.secrets.token_hex=lambda _n:next(tokens)
    exit_code=module.main(["--scope",scope_name])
    after=target.stat() if target.exists() else None
    unchanged=(before is None and after is None) or (
        before is not None and after is not None and target.read_bytes()==raw and
        (before.st_dev,before.st_ino,before.st_mode,before.st_size,before.st_mtime_ns)==
        (after.st_dev,after.st_ino,after.st_mode,after.st_size,after.st_mtime_ns))
    no_temporary=not any(path.name.endswith(".tmp") for path in status.iterdir())
    if expected_state=="INVALID_OR_UNACCEPTED":
        lifecycle=(not events and not published)
    else:
        prior=old_generation if expected_state=="VALID" else None
        lifecycle=(events==[("collect",prior),("publish",None)] and len(published)==1 and
                   published[0]["generation"]!=prior)
    results[label]=(state_ok and exit_code==1 and unchanged and no_temporary and lifecycle)
    module.collect=real_collect
print(json.dumps(results,sort_keys=True))
`
	expected := []string{
		"absent", "valid", "stale", "completed_fail",
		"depth65", "overflow_positive", "overflow_negative", "literal_nan",
		"literal_infinity", "literal_negative_infinity", "duplicate", "invalid_utf8",
		"trailing", "nonobject", "decoder_exhaustion", "missing_generation",
		"malformed_generation", "malformed_generation_text", "wrong_schema", "wrong_scope", "wrong_collector",
		"wrong_route", "not_finalized", "depth_then_overflow", "overflow_then_depth",
		"duplicate_before_depth", "duplicate_after_depth", "depth_then_trailing",
		"overflow_bad_generation", "wrong_schema_depth",
	}
	for _, scope := range []string{"artifact-registry", "execution-governance"} {
		t.Run(scope, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", probe,
				remoteAlphaESServiceTLSStatusCollectorPath(), t.TempDir(), scope)
			cmd.Dir = executionSubstrateRepoRoot
			cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
			output, err := cmd.CombinedOutput()
			if ctx.Err() != nil || err != nil || strings.Contains(string(output), "Traceback") ||
				strings.Contains(string(output), "RecursionError") {
				t.Fatalf("%s prior-summary precedence probe failed: %v %v\n%s", scope, ctx.Err(), err, output)
			}
			var results map[string]bool
			if err := json.Unmarshal(output, &results); err != nil {
				t.Fatalf("%s prior-summary precedence result: %v\n%s", scope, err, output)
			}
			if len(results) != len(expected) {
				t.Fatalf("%s prior-summary precedence omitted cases: %v", scope, results)
			}
			for _, label := range expected {
				t.Run(label, func(t *testing.T) {
					if !results[label] {
						t.Errorf("%s prior-summary precedence failed", label)
					}
				})
			}
		})
	}
}

func TestRemoteAlphaESServiceTLSStatusSafeAbsenceUnsafeAncestry(t *testing.T) {
	const probe = `
import importlib.util,json,os,pathlib,stat,sys,types
source,root=sys.argv[1:]
spec=importlib.util.spec_from_file_location("status_ancestry",source)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
` + remoteAlphaESStatusLocalProcessBoundary + `root=pathlib.Path(root);safe=root/"safe";safe.mkdir();(safe/"good.pem").write_bytes(b"fixture")
module.check_extended=lambda _fd: None
module.check_input_ancestor=lambda info: None if stat.S_ISDIR(info.st_mode) else (_ for _ in ()).throw(module.Incomplete("ancestor"))
def result(path):
    try: module.open_fixed_regular(str(path),module.MAX_INPUT);return "read"
    except module._VerifiedFinalLeafAbsent:return "missing"
    except module.Incomplete:return "incomplete"
    except OSError:return "incomplete"
def refusal(path):
    try: module.open_fixed_regular(str(path),module.MAX_INPUT);return None
    except module._VerifiedFinalLeafAbsent:return "_VerifiedFinalLeafAbsent"
    except module.Incomplete as exc:return exc.args[0] if exc.args else None
    except OSError as exc:return type(exc).__name__
results={"safe_leaf_absent":result(safe/"absent.pem")=="missing"}
(safe/"leaf-link.pem").symlink_to(safe/"good.pem")
results["symlink_leaf"]=result(safe/"leaf-link.pem")=="incomplete"
(root/"ancestor-link").symlink_to(safe)
results["symlink_ancestor"]=result(root/"ancestor-link"/"absent.pem")=="incomplete"
(root/"not-directory").write_bytes(b"x")
results["non_directory_ancestor"]=result(root/"not-directory"/"absent.pem")=="incomplete"
open_calls=[];real_open=module.os.open
def tracking_open(name,flags,*args,**kwargs):
    if name=="good.pem":open_calls.append(flags)
    return real_open(name,flags,*args,**kwargs)
module.os.open=tracking_open
results["leaf_read"]=result(safe/"good.pem")=="read"
module.os.open=real_open
results["file_open_flags"]=(
    len(open_calls)==1 and
    bool(open_calls[0]&os.O_NONBLOCK) and bool(open_calls[0]&os.O_NOFOLLOW) and
    bool(open_calls[0]&os.O_CLOEXEC))
exact=safe/"exact.bin";exact.write_bytes(b"x"*1048576)
over=safe/"over.bin";over.write_bytes(b"x"*1048577)
results["input_limit_exact"]=result(exact)=="read"
results["input_limit_over"]=result(over)=="incomplete"
results["input_limit_over_refusal"]=refusal(over)
results["symlink_leaf_refusal"]=refusal(safe/"leaf-link.pem")
negative=safe/"negative.bin"
negative.write_bytes(b"x")
real_stat_leaf=module.os.stat
def negative_size_stat(name,dir_fd=None,follow_symlinks=True):
    value=real_stat_leaf(name,dir_fd=dir_fd,follow_symlinks=follow_symlinks)
    if name=="negative.bin":
        return os.stat_result((value.st_mode,value.st_ino,value.st_dev,value.st_nlink,
                               value.st_uid,value.st_gid,-1,value.st_atime,
                               value.st_mtime,value.st_ctime))
    return value
module.os.stat=negative_size_stat
try:
    results["negative_size_refusal"]=refusal(negative)
finally:
    module.os.stat=real_stat_leaf
hardlink=safe/"hardlink.pem";os.link(safe/"good.pem",hardlink)
results["hardlink_refusal"]=refusal(hardlink)
def ident(**kw):
    values=dict(st_dev=1,st_ino=2,st_mode=stat.S_IFREG|0o600,st_uid=0,st_gid=0,
                st_nlink=1,st_size=3,st_mtime_ns=4,st_ctime_ns=5)
    values.update(kw);return types.SimpleNamespace(**values)
base=ident()
results["file_identity_binds_device"]=(module.file_identity(base)!=module.file_identity(ident(st_dev=2)))
results["leaf_identity_binds_mode"]=(module.leaf_identity(base)!=module.leaf_identity(ident(st_mode=stat.S_IFREG|0o640)))
results["leaf_identity_binds_type"]=(module.leaf_identity(base)!=module.leaf_identity(ident(st_mode=stat.S_IFIFO|0o600)))
results["leaf_identity_binds_owner"]=(module.leaf_identity(base)!=module.leaf_identity(ident(st_uid=1)))
results["leaf_identity_binds_group"]=(module.leaf_identity(base)!=module.leaf_identity(ident(st_gid=1)))
results["leaf_identity_binds_nlink"]=(module.leaf_identity(base)!=module.leaf_identity(ident(st_nlink=2)))
race=safe/"race.pem";race.write_bytes(b"a")
dir_fd=os.open(safe,os.O_RDONLY|os.O_DIRECTORY)
try:
    info=os.stat("race.pem",dir_fd=dir_fd,follow_symlinks=False)
    race.chmod(0o640)
    try:module.same_leaf(dir_fd,"race.pem",info);same_leaf_detects=False
    except module.Incomplete as exc:same_leaf_detects=exc.args==("leaf_identity_changed",)
    try:module.same_entry(dir_fd,"race.pem",info);same_entry_binds=True
    except module.Incomplete:same_entry_binds=False
finally:os.close(dir_fd)
results["same_leaf_detects_metadata"]=same_leaf_detects
results["same_entry_binds_inode_only"]=same_entry_binds
reval=root/"reval";anc=reval/"anc";anc.mkdir(parents=True);(anc/"leaf").write_bytes(b"x")
real_same_entry=module.same_entry;entry_calls=[0];swapped_dir=[False]
def reval_same_entry(parent,name,info):
    if name=="anc":
        entry_calls[0]+=1
        if entry_calls[0]==2 and not swapped_dir[0]:
            swapped_dir[0]=True;anc.rename(reval/"anc-old");anc.mkdir()
    return real_same_entry(parent,name,info)
module.same_entry=reval_same_entry
try:
    try:module.open_fixed_regular(str(anc/"leaf"),module.MAX_INPUT);reval_out="read"
    except module.Incomplete as exc:reval_out=exc.args[0] if exc.args else None
finally:module.same_entry=real_same_entry
results["revalidation_checks_ancestor_entry"]=(reval_out=="entry_identity_changed")
mode_target=safe/"mode-change.pem";mode_target.write_bytes(b"mode")
def changing_open(name,flags,*args,**kwargs):
    fd=real_open(name,flags,*args,**kwargs)
    if name=="mode-change.pem":os.chmod(mode_target,0o640)
    return fd
module.os.open=changing_open
try:results["leaf_mode_change_refused"]=(refusal(mode_target)=="fixed_input_changed")
finally:module.os.open=real_open
short_target=safe/"short-read.pem";short_target.write_bytes(b"abcdef")
real_read=module.os.read;read_calls=[0]
def short_read(fd,count):
    read_calls[0]+=1
    return b"abc" if read_calls[0]==1 else b""
module.os.read=short_read
try:results["short_read_refused"]=(refusal(short_target)=="fixed_input_changed")
finally:module.os.read=real_read
after_target=safe/"after-read.pem";after_target.write_bytes(b"abcdef")
after_changed=[False]
def changing_read(fd,count):
    block=real_read(fd,count)
    if block and not after_changed[0]:
        after_changed[0]=True;os.chmod(after_target,0o640)
    return block
module.os.read=changing_read
try:results["after_read_change_refused"]=(refusal(after_target)=="fixed_input_changed")
finally:module.os.read=real_read
original=module.check_input_ancestor
module.check_input_ancestor=lambda _info: (_ for _ in ()).throw(module.Incomplete("metadata"))
results["metadata_failure"]=result(safe/"good.pem")=="incomplete"
module.check_input_ancestor=original
original_same=module.same_entry
module.same_entry=lambda *_args: (_ for _ in ()).throw(module.Incomplete("race"))
results["race"]=result(safe/"good.pem")=="incomplete"
print(json.dumps(results,sort_keys=True))
`
	cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-c", probe,
		remoteAlphaESServiceTLSStatusCollectorPath(), t.TempDir())
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("safe absence probe: %v\n%s", err, output)
	}
	var results map[string]any
	if err := json.Unmarshal(output, &results); err != nil {
		t.Fatalf("safe absence result: %v\n%s", err, output)
	}
	if len(results) != 26 {
		t.Fatalf("missing safe absence cases: %v", results)
	}
	wantStrings := map[string]string{
		"hardlink_refusal":         "unsafe_fixed_input",
		"input_limit_over_refusal": "unsafe_fixed_input",
		"symlink_leaf_refusal":     "unsafe_fixed_input",
		"negative_size_refusal":    "unsafe_fixed_input",
	}
	for label, ok := range results {
		if want, isString := wantStrings[label]; isString {
			if ok != want {
				t.Fatalf("%s = %v, want %s", label, ok, want)
			}
			continue
		}
		if ok != true {
			t.Errorf("%s had wrong absence semantics", label)
		}
	}
}

func TestRemoteAlphaESServiceTLSStatusExactOpenSSLArgvAndSelectedAnchor(t *testing.T) {
	const probe = `
import importlib.util,json,os,pathlib,sys
source,root=sys.argv[1:]
spec=importlib.util.spec_from_file_location("status_exact_verify",source)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
` + remoteAlphaESStatusLocalProcessBoundary + `root=pathlib.Path(root);child=root/"fake-openssl";log=root/"child.json"
child.write_text('''#!/usr/bin/python3
import json,os,sys
argv=sys.argv[1:]
ca=open(argv[2],"rb").read(); leaf=sys.stdin.buffer.read()
with open('''+repr(str(log))+''',"w") as output:
    json.dump({"argv":argv,"env":dict(os.environ),"ca":ca.decode(),"leaf":leaf.decode()},output)
if ca == b"selected CA" and leaf == b"selected leaf":
    sys.stdout.write("/dev/stdin: OK\\n")
else:
    sys.stderr.write("CN=fixture.internal\\nerror 20 at 0 depth lookup: unable to get local issuer certificate\\nerror /dev/stdin: verification failed\\n")
    sys.exit(2)
''')
child.chmod(0o700)
module.OPENSSL=str(child)
os.environ["SSL_CERT_FILE"]="/hostile/default/ca.pem";os.environ["SSL_CERT_DIR"]="/hostile/default/ca-dir"
os.environ["OPENSSL_MODULES"]="/hostile/modules";os.environ["OPENSSL_ENGINES"]="/hostile/engines"
original_popen=module.subprocess.Popen;spawn_env=[]
def capture_popen(*args,**kwargs):
    spawn_env.append(dict(kwargs["env"]))
    return original_popen(*args,**kwargs)
module.subprocess.Popen=capture_popen
ca={"sha256":"a"*64};leaf={"sha256":"b"*64}
good=module.verify_chain("fixture",ca,leaf,b"selected CA",b"selected leaf","sslserver","fixture.internal")
seen=json.loads(log.read_text())
expected=["verify","-trusted",seen["argv"][2],"-purpose","sslserver","-verify_hostname","fixture.internal","/dev/stdin"]
results={"exact_argv":seen["argv"]==expected and seen["argv"][2].startswith("/dev/fd/"),
         "exact_bytes":seen["ca"]=="selected CA" and seen["leaf"]=="selected leaf",
         "fixed_environment":spawn_env==[module.CHILD_ENV],
         "ambient_excluded":not any(key in seen["env"] for key in ("SSL_CERT_FILE","SSL_CERT_DIR","OPENSSL_MODULES","OPENSSL_ENGINES")),
         "selected_success":good["code"]=="pass"}
wrong=module.verify_chain("fixture",ca,leaf,b"wrong CA",b"selected leaf","sslserver","fixture.internal")
results["wrong_selected_anchor_fails"]=wrong["code"]=="chain_failed" and spawn_env==[module.CHILD_ENV,module.CHILD_ENV]
print(json.dumps(results,sort_keys=True))
`
	cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-c", probe,
		remoteAlphaESServiceTLSStatusCollectorPath(), t.TempDir())
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("exact OpenSSL argv probe: %v\n%s", err, output)
	}
	var results map[string]bool
	if err := json.Unmarshal(output, &results); err != nil {
		t.Fatalf("exact OpenSSL argv result: %v\n%s", err, output)
	}
	if len(results) != 6 {
		t.Fatalf("missing exact OpenSSL checks: %v", results)
	}
	for label, ok := range results {
		if !ok {
			t.Errorf("%s failed", label)
		}
	}
}

func TestRemoteAlphaESServiceTLSStatusMaterialByteBinding(t *testing.T) {
	f := setupRemoteAlphaESServiceTLSFixture(t, false)
	const probe = `
import hashlib,importlib.util,json,os,pathlib,stat,sys
source,root=sys.argv[1:]
spec=importlib.util.spec_from_file_location("status_binding",source)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
` + remoteAlphaESStatusLocalProcessBoundary + `root=pathlib.Path(root);ars=root/"etc/execution-substrate/ars-tls";ags=root/"etc/execution-substrate/tls"
module.check_extended=lambda _fd: None
cert=ars/"ars-server-cert.pem";key=ars/"ars-server-key.pem"
old_cert=cert.read_bytes();new_cert=(ags/"ags-client-cert.pem").read_bytes()
old_key=key.read_bytes();new_key=(ags/"ags-client-key.pem").read_bytes()
module.check_input_ancestor=lambda info: None if stat.S_ISDIR(info.st_mode) else (_ for _ in ()).throw(module.Incomplete("ancestor"))
original=module.open_fixed_regular;swapped=set()
def read_then_swap(path,limit,read_content=True):
    raw=original(path,limit,read_content)
    if path==str(cert) and path not in swapped:
        cert.write_bytes(new_cert);swapped.add(path)
    if path==str(key) and path not in swapped:
        key.write_bytes(new_key);swapped.add(path)
    return raw
module.open_fixed_regular=read_then_swap
record,raw=module.cert_role(("ars_server",str(cert),"server","server.artifact-registry.internal","server"))
pair=module.key_pair("ars_server",record,str(key))
results={"certificate_swapped":cert.read_bytes()==new_cert,
         "hash_bound":record["sha256"]==hashlib.sha256(old_cert).hexdigest() and raw==old_cert,
         "role_bound":record["san_match"] is True and record["eku_match"] is True,
         "key_swapped":key.read_bytes()==new_key,
         "key_bound":pair["code"]=="pass"}
print(json.dumps(results,sort_keys=True))
`
	cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-c", probe,
		remoteAlphaESServiceTLSStatusCollectorPath(), f.root)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("byte binding probe: %v\n%s", err, output)
	}
	var results map[string]bool
	if err := json.Unmarshal(output, &results); err != nil {
		t.Fatalf("byte binding result: %v\n%s", err, output)
	}
	if len(results) != 5 {
		t.Fatalf("missing byte binding checks: %v", results)
	}
	for label, ok := range results {
		if !ok {
			t.Errorf("%s failed", label)
		}
	}
}

// The fixed child of this fixture exits at once and leaves one descendant in
// its process group. The collector's cleanup holds until no process of that
// group is visible, and a killed process stays visible until its parent reaps
// it. So the descendant keeps a parent of its own: a keeper that leaves the
// group before the cleanup can start, because it holds the child's output
// pipes until then. As an orphan the descendant would wait for whatever
// process adopts orphans on the host, and a host that reaps them on a slow
// timer would decide the result.
// The descendant ignores SIGTERM before it closes those pipes, so that the
// cleanup always has to go on to SIGKILL.
//
// The keeper reaps the killed descendant only when the fixture lets it: it
// waits until the fixture closes its end of a FIFO. Until then the killed
// descendant stays in the group, where the host shows a dead process that has
// not been reaped. The fixture lets go once it has seen the cleanup wait for
// that process. Three things must have happened in this order: a SIGKILL was
// delivered to the descendant; the cleanup left the bounded wait behind that
// SIGKILL, which shows when it delivers a further signal or reaps the fixed
// child; and the cleanup then read the descendant's identity twice and found
// it in the group both times. The reads inside the bounded wait do not count,
// because a cleanup that trusts a delivered SIGKILL makes them too and stops
// waiting right after them. When the fixture lets go, the cleanup must not
// have returned and must still hold its lock. A cleanup that returns sooner
// leaves the descendant held and in the group, which fails the case, so no
// result depends on how long a step takes. Where the host does not show such
// a process, the cleanup has nothing to wait for and the case runs as it
// would with a keeper that reaps at once. In either case the fixture checks
// that the keeper still held the descendant when it let go.
func runRemoteAlphaESStatusGroupFailureCase(t *testing.T, mode string) map[string]bool {
	t.Helper()
	const probe = `
import fcntl,importlib.util,json,os,pathlib,signal,subprocess,sys,threading,time
source,root,mode=sys.argv[1:]
spec=importlib.util.spec_from_file_location("group_failure_fixture",source)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
` + remoteAlphaESStatusLocalChildNamespace + `root=pathlib.Path(root);child=root/"fixed-openssl";pidfile=root/"desc.pid";canonical=root/"canonical.json"
canonical.write_bytes(b"previous generation\n")
child.write_text("#!/usr/bin/python3\nimport os,signal,sys,time\n"
                 "def close_std():\n    for fd in (0,1,2):\n        try:os.close(fd)\n        except OSError:pass\n"
                 "if os.fork()==0:\n    pid=os.fork()\n    if pid==0:\n"
                 "        signal.signal(signal.SIGTERM,signal.SIG_IGN);close_std();time.sleep(110);os._exit(1)\n"
                 "    os.setpgid(0,0);signal.signal(signal.SIGALRM,lambda *_args:os._exit(1));signal.alarm(118);hold=os.open(sys.argv[1]+'.release',os.O_RDONLY|os.O_NONBLOCK);os.set_blocking(hold,True)\n"
                 "    open(sys.argv[1],'w').write(str(pid));close_std()\n"
                 "    try:os.read(hold,1)\n    except OSError:pass\n"
                 "    try:os.waitpid(pid,0)\n    except OSError:pass\n"
                 "    os._exit(0)\n")
# The fixed child ends by itself; Python's start alone can exceed a short
# bound on a busy host, and the collector would stop it as overdue.
child.chmod(0o700);module.OPENSSL=str(child);module.CHILD_TIMEOUT=60.0;module.CHILD_GRACE=.15
module.validate_process_capability=lambda: None
module.PROCESS_CAPABILITY_READY=True
real_popen=module.subprocess.Popen;real_killpg=os.killpg;real_listdir=os.listdir
unrelated=real_popen([sys.executable,"-I","-B","-c","import sys,time;time.sleep(110);sys.exit(1)"],start_new_session=True)
spawned=[];signaled=[];pins={};post_reap=[False];gate=threading.Event();transient=[False];identity_reads=[0];poll_faults=[0]
stage=[0];looks=[0];waiting=[False];early=[False];kept=[None];released=[False];seen=threading.Event();release_lock=threading.Lock()
release_path=str(pidfile)+".release";os.mkfifo(release_path,0o600)
reader=os.open(release_path,os.O_RDONLY|os.O_NONBLOCK);release_fd=os.open(release_path,os.O_WRONLY);os.close(reader)
if mode=="poll_hold":
    class FaultTime:
        monotonic=staticmethod(time.monotonic)
        @staticmethod
        def sleep(seconds):
            if not gate.is_set():
                poll_faults[0]+=1
                raise RuntimeError("persistent cleanup polling failure")
            time.sleep(seconds)
    module.time=FaultTime
def track(*args,**kwargs):
    proc=real_popen(*args,**kwargs);spawned.append(proc);return proc
module.subprocess.Popen=track
def descendant():return int(pidfile.read_text()) if pidfile.exists() else -1
def identity(pid):
    if mode=="identity_once" and pid==descendant():
        identity_reads[0]+=1
        if identity_reads[0]==2:raise RuntimeError("one-shot identity revalidation failure")
    if spawned and pid==spawned[0].pid and not getattr(spawned[0],"_status_reaped",False):
        return spawned[0].pid,1  # WNOWAIT reserves the fixture leader
    try:return os.getpgid(pid),1
    except ProcessLookupError:return None
def in_group(pid):
    try:return pid>0 and bool(spawned) and os.getpgid(pid)==spawned[0].pid
    except ProcessLookupError:return False
def unreaped(pid):
    if pid<=0:return False
    try:os.kill(pid,0)
    except OSError:return False
    return True
def release():
    with release_lock:
        if not released[0]:
            kept[0]=unreaped(descendant());released[0]=True;os.close(release_fd)
def delivered(signum):
    # 0: no SIGKILL delivered yet. 1: the first one was. 2: the cleanup has
    # left the bounded wait behind it.
    if stage[0]>=1:stage[0]=2
    elif signum==signal.SIGKILL:stage[0]=1
def collector_identity(pid):
    result=identity(pid)
    if stage[0]==1 and spawned and getattr(spawned[0],"_status_reaped",False):stage[0]=2
    if pid==descendant() and stage[0]==2 and not released[0] and spawned and result==(spawned[0].pid,1):
        looks[0]+=1
        if looks[0]>=2:waiting[0]=True;seen.set()
    return result
module.read_proc_identity=collector_identity
def listdir(path):
    if path=="/proc":
        if mode in ("scan_once","scan_plain_once") and not transient[0]:
            transient[0]=True;raise RuntimeError("one-shot membership scan failure")
        if mode=="post_reap_scan_once" and spawned and getattr(spawned[0],"_status_reaped",False) and not transient[0]:
            transient[0]=True;raise RuntimeError("one-shot post-reap membership scan failure")
        if mode=="scan_hold" and not gate.is_set():
            raise RuntimeError("persistent membership scan failure")
        if not spawned:return []
        if mode=="member_error_continue":return [str(spawned[0].pid),str(descendant()),str(unrelated.pid)]
        return [str(descendant()),str(spawned[0].pid),str(unrelated.pid)]
    return real_listdir(path)
module.os.listdir=listdir
def pidfd_open(pid,flags=0):
    if mode=="pidfd_once" and pid==descendant() and not transient[0]:
        transient[0]=True;raise RuntimeError("one-shot pidfd acquisition failure")
    if identity(pid) is None:raise ProcessLookupError()
    fd=os.open("/dev/null",os.O_RDONLY|os.O_CLOEXEC);pins[fd]=(pid,identity(pid));return fd
def pidfd_signal(fd,signum,_info=None,_flags=0):
    pid,observed=pins[fd]
    if identity(pid)!=observed:raise ProcessLookupError()
    if spawned and getattr(spawned[0],"_status_reaped",False):post_reap[0]=True
    if pid==spawned[0].pid and module.leader_terminal(spawned[0]):
        if mode=="member_error_continue":raise OSError("terminal leader pidfd signal error")
        raise ProcessLookupError()
    if mode in ("hold","poll_hold") and not gate.is_set():raise OSError("member signal unavailable")
    if mode=="transient" and not transient[0]:transient[0]=True;raise OSError("transient member failure")
    signaled.append(pid);os.kill(pid,signum)
    if pid==descendant():delivered(signum)
module.os.pidfd_open=pidfd_open;module.signal.pidfd_send_signal=pidfd_signal
real_prove_absent=module.prove_group_absent
def prove_absent(pgid):
    if mode=="report_once" and not transient[0]:
        transient[0]=True;raise RuntimeError("one-shot cleanup-state reporting failure")
    return real_prove_absent(pgid)
module.prove_group_absent=prove_absent
def killpg(pgid,signum):
    if signum in (signal.SIGTERM,signal.SIGKILL):
        if spawned and getattr(spawned[0],"_status_reaped",False):post_reap[0]=True
        if mode=="term" and signum==signal.SIGTERM:raise OSError("group TERM failure")
        if mode in ("both","transient","hold","poll_hold","member_error_continue","scan_once","scan_hold","pidfd_once","identity_once","report_once"):raise OSError("group signal failure")
    result=real_killpg(pgid,signum)
    delivered(signum)
    return result
module.os.killpg=killpg
outcome=[None]
lock_path=root/"scope.lock"
def run():
    lock_fd=os.open(lock_path,os.O_RDWR|os.O_CREAT,0o600)
    fcntl.flock(lock_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    try:
        try:module.run_fixed((str(child),str(pidfile)));outcome[0]="complete"
        except module.Incomplete:outcome[0]="incomplete"
        except BaseException as exc:outcome[0]=type(exc).__name__
        with release_lock:early[0]=not released[0] and in_group(descendant())
    finally:os.close(lock_fd);seen.set()
thread=threading.Thread(target=run,daemon=True)
try:
    thread.start();deadline=time.monotonic()+60
    while not pidfile.exists() and time.monotonic()<deadline:time.sleep(.01)
    if not pidfile.exists():raise RuntimeError("descendant did not spawn; outcome="+str(outcome[0])+" spawned="+str(len(spawned)))
    if mode in ("hold","scan_hold","poll_hold"):
        time.sleep(.35);held=thread.is_alive() and outcome[0] is None and canonical.read_bytes()==b"previous generation\n"
        observer=os.open(lock_path,os.O_RDWR)
        try:
            try:fcntl.flock(observer,fcntl.LOCK_EX|fcntl.LOCK_NB);lock_held=False
            except BlockingIOError:lock_held=True
        finally:os.close(observer)
        gate.set()
    else:held=True;lock_held=True
    seen.wait(2);still=locked=True
    if waiting[0]:
        still=thread.is_alive() and outcome[0] is None
        observer=os.open(lock_path,os.O_RDWR)
        try:
            try:fcntl.flock(observer,fcntl.LOCK_EX|fcntl.LOCK_NB);locked=False
            except BlockingIOError:locked=True
        finally:os.close(observer)
        release()
    thread.join(2)
    pid=descendant()
    # A briefly reparented zombie can answer kill(pid, 0) after its fixed
    # process group is gone. Check the identity-backed group disposition.
    remaining=identity(pid)
    gone=remaining is None or remaining[0]!=spawned[0].pid
    release()
    try:os.waitpid(spawned[0].pid,os.WNOHANG);reaped=False
    except ChildProcessError:reaped=True
    print(json.dumps({"returned":not thread.is_alive() and outcome[0]=="incomplete", "held":held,
        "lock_held":lock_held,
        "descendant_gone":gone,"leader_reaped":reaped,
        "keeper_held_descendant":kept[0] is True,
        "no_return_while_member_visible":not early[0] and (not waiting[0] or (still and locked)),
        "member_fallback":(pid in signaled)==(mode not in ("scan_plain_once","post_reap_scan_once")),
        "only_same_group":unrelated.pid not in signaled,"no_post_reap_signal":not post_reap[0],
        "prior_unchanged":canonical.read_bytes()==b"previous generation\n",
        "bounded_fault_retries":poll_faults[0]<30},sort_keys=True))
finally:
    gate.set()
    if pidfile.exists() and spawned:
        try:
            pid=descendant()
            if os.getpgid(pid)==spawned[0].pid:os.kill(pid,signal.SIGKILL)
        except ProcessLookupError:pass
    release()
    unrelated.terminate();unrelated.wait(timeout=2)
`
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", probe,
		remoteAlphaESServiceTLSStatusCollectorPath(), t.TempDir(), mode)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("group %s fixture timed out: %v", mode, ctx.Err())
	}
	if err != nil {
		t.Fatalf("group %s fixture: %v\n%s", mode, err, output)
	}
	var result map[string]bool
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatalf("group %s result: %v\n%s", mode, err, output)
	}
	return result
}

func TestRemoteAlphaESServiceTLSStatusCombinedGroupSignalFailureLiveDescendant(t *testing.T) {
	for _, mode := range []string{"term", "both", "transient", "member_error_continue"} {
		t.Run(mode, func(t *testing.T) {
			for label, ok := range runRemoteAlphaESStatusGroupFailureCase(t, mode) {
				if !ok {
					t.Errorf("%s failed", label)
				}
			}
		})
	}
}

func TestRemoteAlphaESServiceTLSStatusUnresolvedCleanupHold(t *testing.T) {
	for _, mode := range []string{"hold", "scan_hold", "poll_hold"} {
		t.Run(mode, func(t *testing.T) {
			for label, ok := range runRemoteAlphaESStatusGroupFailureCase(t, mode) {
				if !ok {
					t.Errorf("%s failed", label)
				}
			}
		})
	}
}

func TestRemoteAlphaESServiceTLSStatusCleanupRuntimeExceptionHold(t *testing.T) {
	for _, mode := range []string{"scan_once", "scan_plain_once", "pidfd_once", "identity_once", "report_once", "post_reap_scan_once"} {
		t.Run(mode, func(t *testing.T) {
			for label, ok := range runRemoteAlphaESStatusGroupFailureCase(t, mode) {
				if !ok {
					t.Errorf("%s failed", label)
				}
			}
		})
	}
}

func TestRemoteAlphaESServiceTLSStatusProcessCapabilityUnavailableBeforeSpawn(t *testing.T) {
	const probe = `
import importlib.util,json,sys
spec=importlib.util.spec_from_file_location("status_capability",sys.argv[1])
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
spawned=[False]
module.validate_process_capability=lambda: (_ for _ in ()).throw(module.Incomplete("capability_unavailable"))
module.subprocess.Popen=lambda *_a,**_k: spawned.__setitem__(0,True)
try:module.run_fixed((module.OPENSSL,"version"));refused=False
except module.Incomplete:refused=True
print(json.dumps({"refused":refused,"not_spawned":not spawned[0]}))
`
	cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-c", probe,
		remoteAlphaESServiceTLSStatusCollectorPath())
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("capability probe: %v\n%s", err, output)
	}
	var result map[string]bool
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatalf("capability result: %v\n%s", err, output)
	}
	for label, ok := range result {
		if !ok {
			t.Errorf("%s failed", label)
		}
	}
}

func TestRemoteAlphaESServiceTLSStatusFixedCapabilityProbe(t *testing.T) {
	const probe = `
import importlib.util,json,os,signal,sys
spec=importlib.util.spec_from_file_location("status_capability_backend",sys.argv[1])
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
` + remoteAlphaESStatusLocalChildNamespace + `# The namespace part of the probe has its own tests. Here it is counted: it
# must run once after a first part that succeeded, and never after one that
# did not.
namespace_part=[]
module.validate_child_namespace=lambda: namespace_part.append(True)
class Backend:
    def __init__(self,mode):
        self.mode=mode;self.pid=123456;self.live=False;self.reaped=False
        self.forked=0;self.waited=0;self.nonreaping=0;self.signaled=0;self.identity_reads=0
        self.wnowait=None if mode=="missing_wnowait" else 0x1000000
        self.p_pid=1;self.wexited=4;self.wnohang=1
        self.pidfd_open=None if mode=="missing_pidfd" else self.open_pidfd
        self.pidfd_send_signal=self.send_pidfd
        self.terminal=None if mode=="missing_waitid" else self.waitid_terminal
    def pipe(self):return (10,11)
    def close(self,fd):pass
    def write(self,fd,raw):return len(raw)
    def read(self,fd,size):return b"x"
    def fork(self):self.forked+=1;self.live=True;return self.pid
    def open_pidfd(self,pid,flags=0):
        assert pid==self.pid and self.live
        return 12
    def send_pidfd(self,fd,signum,info=None,flags=0):
        assert fd==12 and signum in (0,signal.SIGKILL)
        self.signaled+=1
        if signum==signal.SIGKILL:self.live=False
    def read_identity(self,pid):
        assert pid==self.pid
        self.identity_reads+=1
        if self.mode=="bad_identity":return (7,0)
        if self.mode=="identity_changed":return (7,9) if self.identity_reads==1 else (7,10)
        return (7,9) if self.live else None
    def scan_members(self,pgid):
        assert pgid==7
        if self.mode=="not_member":return []
        if self.mode=="bad_identity":return [(self.pid,0)]
        return [(self.pid,9)] if self.live else []
    def waitid_terminal(self,pid):
        assert pid==self.pid
        self.nonreaping+=1
        if self.mode=="broken_nonreaping":self.live=False
        return True
    def waitpid(self,pid,flags):
        assert pid==self.pid
        self.waited+=1
        if self.mode=="broken_nonreaping":raise ChildProcessError()
        if self.mode=="reap_failure" and self.waited==1:raise RuntimeError("first reap failed")
        if self.mode=="wrong_waitpid" and self.waited==1:return (0,0)
        if self.mode=="nonzero_exit":self.live=False;self.reaped=True;return (pid,256)
        self.live=False;self.reaped=True
        return (pid,0)
    def kill(self,pid,signum):
        assert pid==self.pid and signum==signal.SIGKILL
        self.signaled+=1
        self.live=False
results={}
expected_uncertain={"broken_nonreaping"}
for mode in ("success","missing_waitid","missing_wnowait","missing_pidfd",
             "broken_nonreaping","reap_failure","bad_identity","identity_changed",
             "not_member","nonzero_exit","wrong_waitpid"):
    backend=Backend(mode);del namespace_part[:];module.WITNESS_DISPOSITION_UNPROVED=False
    try:module.validate_process_capability(backend);accepted=True
    except module.Incomplete:accepted=False
    results[mode]=(accepted==(mode=="success") and
                   len(namespace_part)==(1 if mode=="success" else 0) and
                   (backend.reaped or not backend.forked or mode=="broken_nonreaping") and
                   (backend.nonreaping>0 if mode=="success" else True) and
                   (backend.signaled>0 if mode=="success" else True) and
                   (module.WITNESS_DISPOSITION_UNPROVED==(mode in expected_uncertain)))
    if mode=="missing_pidfd":
        original=module.validate_process_capability
        module.validate_process_capability=lambda: original(backend)
        spawned=[False]
        module.subprocess.Popen=lambda *_a,**_k: spawned.__setitem__(0,True)
        try:module.run_fixed((module.OPENSSL,"version"));results["failed_preflight_no_openssl"]=False
        except module.Incomplete:results["failed_preflight_no_openssl"]=not spawned[0]
        module.validate_process_capability=original
class Marker(BaseException):
    def __init__(self,code):self.code=code
class ChildBackend(Backend):
    def fork(self):return 0
real_listdir=module.os.listdir;real_exit=module.os._exit
module.os.listdir=lambda _path:[]
module.os._exit=lambda code:(_ for _ in ()).throw(Marker(code))
try:
    module.validate_process_capability(ChildBackend("success"))
    results["process_probe_child_ready_byte"]=False
except Marker as marker:
    results["process_probe_child_ready_byte"]=(marker.code==0)
finally:
    module.os.listdir=real_listdir;module.os._exit=real_exit
print(json.dumps(results,sort_keys=True))
`
	cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-c", probe,
		remoteAlphaESServiceTLSStatusCollectorPath())
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("fixed capability probe: %v\n%s", err, output)
	}
	var results map[string]bool
	if err := json.Unmarshal(output, &results); err != nil {
		t.Fatalf("fixed capability result: %v\n%s", err, output)
	}
	if len(results) != 13 {
		t.Fatalf("missing capability cases: %v", results)
	}
	for label, ok := range results {
		if !ok {
			t.Errorf("%s failed", label)
		}
	}
}

func TestRemoteAlphaESServiceTLSStatusInvocationCapabilityPreflightCardinality(t *testing.T) {
	const probe = `
import importlib.util,json,os,pathlib,sys
source,root=sys.argv[1:]
spec=importlib.util.spec_from_file_location("status_invocation_probe",source)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
module.ES_TLS_STATUS_BOOTSTRAP_VERIFIED=True
module.ES_TLS_STATUS_BOOTSTRAP_INTERRUPTED=[False]
module.open_status_dir=lambda:os.open(root,os.O_RDONLY|os.O_DIRECTORY)
module.open_scope_lock=lambda _fd,_name:os.open(os.devnull,os.O_RDONLY)
events=[]
module.preexisting_generation=lambda _fd,_scope:(events.append("summary_read") or module._PriorSummarySnapshot(module._PriorSummaryState.ABSENT))
module.encode_document=lambda _record,_scope:b"{}"
module.publish=lambda *_args:(_ for _ in ()).throw(module.Incomplete("fixture_stop_before_publication"))
original_run_fixed=module.run_fixed
spawns=[]
module.subprocess.Popen=lambda *_a,**_k:spawns.append(True)
results={}
try:original_run_fixed((module.OPENSSL,"version"));results["guard_without_state"]=False
except module.Incomplete:results["guard_without_state"]=not spawns
for scope in ("artifact-registry","execution-governance"):
    for mode in ("success","failure"):
        events.clear();spawns.clear();probes=[0]
        def validate():
            probes[0]+=1;events.append("probe")
            if mode=="failure":raise module.Incomplete("probe_failed")
        def fixed(_argv,*_args):
            if not module.PROCESS_CAPABILITY_READY:raise AssertionError("missing invocation state")
            events.append("openssl")
            return 0,b"",b""
        module.validate_process_capability=validate
        module.run_fixed=fixed
        module.collect=lambda _scope,_previous:(module.run_fixed((module.OPENSSL,"one")),module.run_fixed((module.OPENSSL,"two")),{})[-1]
        before=len(os.listdir("/dev/fd"))
        status=module.main(["--scope",scope])
        after=len(os.listdir("/dev/fd"))
        key=scope+"_"+mode
        if mode=="success":
            results[key]=(status==1 and events==["probe","summary_read","openssl","openssl"] and probes==[1] and not module.PROCESS_CAPABILITY_READY and not spawns and before==after)
        else:
            results[key]=(status==1 and events==["probe"] and probes==[1] and not module.PROCESS_CAPABILITY_READY and not spawns and before==after)
print(json.dumps(results,sort_keys=True))
`
	cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-c", probe,
		remoteAlphaESServiceTLSStatusCollectorPath(), t.TempDir())
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("invocation preflight fixture: %v\n%s", err, output)
	}
	var results map[string]bool
	if err := json.Unmarshal(output, &results); err != nil {
		t.Fatalf("preflight result: %v\n%s", err, output)
	}
	if len(results) != 5 {
		t.Fatalf("missing preflight scenarios: %v", results)
	}
	for label, ok := range results {
		if !ok {
			t.Errorf("%s failed", label)
		}
	}
}

func TestRemoteAlphaESServiceTLSStatusSignalingWaitFailureCleanup(t *testing.T) {
	const probe = `
import importlib.util,json,os,pathlib,signal,subprocess,sys
source,root,mode=sys.argv[1:]
spec=importlib.util.spec_from_file_location("status_signaling",source)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
` + remoteAlphaESStatusLocalProcessBoundary + `root=pathlib.Path(root);child=root/"sleep-openssl";canonical=root/"canonical.json"
canonical.write_bytes(b"old generation\n")
child.write_text('#!/usr/bin/python3\nimport signal,sys,time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\ntime.sleep(110)\nsys.stderr.write("fake openssl timed out\\n")\nsys.exit(1)\n')
child.chmod(0o700);module.OPENSSL=str(child);module.CHILD_TIMEOUT=0.2;module.CHILD_GRACE=0.2
spawned=[];original_popen=module.subprocess.Popen;original_killpg=module.os.killpg
post_reap_signal=[False]
def track(*args,**kwargs):
    proc=original_popen(*args,**kwargs);spawned.append(proc)
    if mode=="wait":
        original=proc.wait;seen=[False]
        def bad_wait(*a,**k):
            if not seen[0]:seen[0]=True;raise OSError("injected wait")
            return original(*a,**k)
        proc.wait=bad_wait
    if mode=="poll":proc.poll=lambda: (_ for _ in ()).throw(OSError("injected poll"))
    return proc
module.subprocess.Popen=track
def tracked_killpg(pid,sig):
    if sig in (signal.SIGTERM,signal.SIGKILL) and spawned and spawned[0].returncode is not None:
        post_reap_signal[0]=True
    if mode in ("term","kill") and sig==(signal.SIGTERM if mode=="term" else signal.SIGKILL):
        raise OSError("injected signal")
    return original_killpg(pid,sig)
module.os.killpg=tracked_killpg
try:
    try:module.run_fixed((str(child),));incomplete=False
    except module.Incomplete:incomplete=True
finally:module.os.killpg=original_killpg
reaped=False;gone=False;group_gone=False
if spawned:
    proc=spawned[0]
    try:os.waitpid(proc.pid,os.WNOHANG)
    except ChildProcessError:reaped=True
    try:os.kill(proc.pid,0)
    except ProcessLookupError:gone=True
    try:os.killpg(proc.pid,0)
    except ProcessLookupError:group_gone=True
print(json.dumps({"incomplete":incomplete,"spawned_once":len(spawned)==1,"reaped":reaped,"gone":gone,"group_gone":group_gone,"no_post_reap_signal":not post_reap_signal[0],"previous_generation":canonical.read_bytes()==b"old generation\n"},sort_keys=True))
`
	for _, mode := range []string{"term", "kill", "wait", "poll"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-c", probe,
				remoteAlphaESServiceTLSStatusCollectorPath(), t.TempDir(), mode)
			cmd.Dir = executionSubstrateRepoRoot
			cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("signaling cleanup probe: %v\n%s", err, output)
			}
			var results map[string]bool
			if err := json.Unmarshal(output, &results); err != nil {
				t.Fatalf("signaling cleanup result: %v\n%s", err, output)
			}
			for label, ok := range results {
				if !ok {
					t.Errorf("%s failed", label)
				}
			}
		})
	}
}

func TestRemoteAlphaESServiceTLSStatusPostExitDescendantContainment(t *testing.T) {
	const probe = `
import importlib.util,json,os,pathlib,signal,subprocess,sys,time
source,root,mode=sys.argv[1:]
spec=importlib.util.spec_from_file_location("status_descendant",source)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
` + remoteAlphaESStatusLocalChildNamespace + `# Local generated fixtures inject the target-only process capability boundary.
module.validate_process_capability=lambda: None
module.PROCESS_CAPABILITY_READY=True
module.signal_same_group_members=lambda pgid,signum: os.kill(pgid,signum)
root=pathlib.Path(root);child=root/"fake-openssl";descendant=root/"descendant.pid";canonical=root/"canonical.json"
canonical.write_bytes(b"previous generation\n")
def fixture_identity(pid):
    if spawned and pid==spawned[0].pid:
        return (pid,1) if not getattr(spawned[0],"_status_reaped",False) else None
    try:group=os.getpgid(pid)
    except ProcessLookupError:return None
    if spawned and pid!=spawned[0].pid:
        state=subprocess.run(["/bin/ps","-o","stat=","-p",str(pid)],
                             capture_output=True,timeout=1).stdout.strip()
        if not state or state.startswith(b"Z"):return None
    return group,1
def fixture_members(pgid):
    pids=[pgid]
    if descendant.exists():pids.append(int(descendant.read_text()))
    return [(pid,1) for pid in pids if fixture_identity(pid)==(pgid,1)]
module.read_proc_identity=fixture_identity
module.scan_group_members=fixture_members
child.write_text('''#!/usr/bin/python3
import os,sys,time
pid=os.fork()
if pid==0:
    for fd in (0,1,2):
        try: os.close(fd)
        except OSError: pass
    time.sleep(110)
    os._exit(1)
open(sys.argv[1],"w").write(str(pid))
''')
# The fixed child ends by itself; Python's start alone can exceed a short
# bound on a busy host, and the collector would stop it as overdue.
child.chmod(0o700);module.OPENSSL=str(child);module.CHILD_TIMEOUT=60.0;module.CHILD_GRACE=.3
spawned=[];calls=[];injected=[False];post_reap_signal=[False]
original_popen=module.subprocess.Popen;original_killpg=module.os.killpg
def track_popen(*args,**kwargs):
    proc=original_popen(*args,**kwargs);spawned.append(proc);return proc
module.subprocess.Popen=track_popen
original_terminal=module.leader_terminal
def fail_after_exit(proc):
    terminal=original_terminal(proc)
    if mode=="post_exit" and terminal and not injected[0]:
        injected[0]=True
        proc.returncode=0  # observed terminal status must not skip group disposition
        raise OSError("injected post-exit lifecycle failure")
    return terminal
module.leader_terminal=fail_after_exit
original_reap=module.reap_child
def fail_after_reap(proc):
    code=original_reap(proc)
    if mode=="post_reap" and not injected[0]:
        injected[0]=True
        raise OSError("injected post-reap wait failure")
    return code
module.reap_child=fail_after_reap
def track_group(pgid,signum):
    calls.append((pgid,signum))
    if not spawned or pgid!=spawned[0].pid:
        raise AssertionError("nonfixture process group targeted")
    if signum in (signal.SIGTERM,signal.SIGKILL) and getattr(spawned[0],"_status_reaped",False):
        post_reap_signal[0]=True
    return original_killpg(pgid,signum)
module.os.killpg=track_group
try:
    try: module.run_fixed((str(child),str(descendant)));incomplete=False
    except module.Incomplete: incomplete=True
finally:
    module.os.killpg=original_killpg
pid=int(descendant.read_text())
gone=fixture_identity(pid)!=(spawned[0].pid,1)
if not gone:
    os.kill(pid,signal.SIGKILL)  # only the fixture-owned descendant
reaped=False
try: os.waitpid(spawned[0].pid,os.WNOHANG)
except ChildProcessError: reaped=True
print(json.dumps({"incomplete":incomplete,"injected":injected[0],"only_fixture_group":all(p==spawned[0].pid for p,_ in calls),
                  "group_disposition_attempted":any(s in (signal.SIGTERM,signal.SIGKILL) for _,s in calls),
                  "descendant_gone":gone,"leader_reaped":reaped,"no_post_reap_signal":not post_reap_signal[0],
                  "previous_unchanged":canonical.read_bytes()==b"previous generation\n"},sort_keys=True))
`
	for _, mode := range []string{"post_exit", "post_reap"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", probe,
				remoteAlphaESServiceTLSStatusCollectorPath(), t.TempDir(), mode)
			cmd.Dir = executionSubstrateRepoRoot
			cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
			output, err := cmd.CombinedOutput()
			if ctx.Err() != nil {
				t.Fatalf("descendant fixture timed out: %v", ctx.Err())
			}
			if err != nil {
				t.Fatalf("descendant fixture: %v\n%s", err, output)
			}
			var result map[string]bool
			if err := json.Unmarshal(output, &result); err != nil {
				t.Fatalf("descendant result: %v\n%s", err, output)
			}
			for label, ok := range result {
				if !ok {
					t.Errorf("%s false", label)
				}
			}
		})
	}
}

func TestRemoteAlphaESServiceTLSStatusZombieLeaderGroupDisposition(t *testing.T) {
	const probe = `
import importlib.util,json,os,pathlib,signal,sys
source,root=sys.argv[1:]
spec=importlib.util.spec_from_file_location("status_zombie_group",source)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
` + remoteAlphaESStatusLocalProcessBoundary + `child=pathlib.Path(root)/"fake-openssl"
child.write_text('#!/usr/bin/python3\nimport sys\nsys.stdout.write("fixed output")\n')
child.chmod(0o700);module.OPENSSL=str(child);module.CHILD_GRACE=.2
spawned=[];signals=[];original_popen=module.subprocess.Popen;original_killpg=module.os.killpg
def track_popen(*args,**kwargs):
    proc=original_popen(*args,**kwargs);spawned.append(proc);return proc
module.subprocess.Popen=track_popen
def zombie_visible(pgid,signum):
    if not spawned or pgid!=spawned[0].pid: raise AssertionError("wrong group")
    if signum==0 and spawned[0].returncode is None:
        return None  # fixture for a kernel that reports the zombie leader as a group member
    if signum in (signal.SIGTERM,signal.SIGKILL):
        signals.append(spawned[0].returncode is None)
    return original_killpg(pgid,signum)
module.os.killpg=zombie_visible
try:
    code,out,err=module.run_fixed((str(child),))
finally:
    module.os.killpg=original_killpg
print(json.dumps({"completed":(code,out,err)==(0,b"fixed output",b""),
                  "signals_before_reap":bool(signals) and all(signals),
                  "leader_reaped":spawned[0].returncode==0},sort_keys=True))
`
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", probe,
		remoteAlphaESServiceTLSStatusCollectorPath(), t.TempDir())
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("zombie group fixture timed out: %v", ctx.Err())
	}
	if err != nil {
		t.Fatalf("zombie group fixture: %v\n%s", err, output)
	}
	var result map[string]bool
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatalf("zombie group result: %v\n%s", err, output)
	}
	for label, ok := range result {
		if !ok {
			t.Errorf("%s false", label)
		}
	}
}

func TestRemoteAlphaESServiceTLSStatusSelectedAnchorOnlyTrust(t *testing.T) {
	f := setupRemoteAlphaESServiceTLSFixture(t, false)
	now := time.Now().UTC()
	wrongCA, _, _ := remoteAlphaGenerateCA(t, now.Add(-time.Hour), now.Add(24*time.Hour))
	wrongPath := filepath.Join(f.root, "wrong-selected-ca.pem")
	writeFile(t, wrongPath, wrongCA, 0o600)
	const probe = `
import importlib.util,json,os,pathlib,sys
source,root,wrong=sys.argv[1:]
spec=importlib.util.spec_from_file_location("status_trust",source)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
` + remoteAlphaESStatusLocalProcessBoundary + `root=pathlib.Path(root)
correct=(root/"etc/execution-substrate/ars-tls/runtime-ca.pem").read_bytes()
client=(root/"etc/execution-substrate/tls/ags-client-cert.pem").read_bytes()
wrong=pathlib.Path(wrong).read_bytes()
argv=(module.OPENSSL,"verify","-trusted",module.TRUST_FD_OPERAND,"-purpose","sslclient","/dev/stdin")
os.environ["SSL_CERT_FILE"]=str(root/"etc/execution-substrate/ars-tls/runtime-ca.pem")
os.environ["SSL_CERT_DIR"]=str(root/"etc/execution-substrate/ars-tls")
good=module.run_fixed(argv,client,correct)
bad=module.run_fixed(argv,client,wrong)
module.CHILD_ENV=module.CHILD_ENV | {"SSL_CERT_FILE":os.environ["SSL_CERT_FILE"],"SSL_CERT_DIR":os.environ["SSL_CERT_DIR"]}
ambient=module.run_fixed(argv,client,wrong)
print(json.dumps({"good_selected_anchor":good==(0,b"/dev/stdin: OK\n",b""),
                  "wrong_selected_anchor":bad[0]!=0 and b"/dev/stdin: OK" not in bad[1],
                  "hostile_ambient_cannot_rescue":ambient[0]!=0 and b"/dev/stdin: OK" not in ambient[1]},sort_keys=True))
`
	cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-c", probe,
		remoteAlphaESServiceTLSStatusCollectorPath(), f.root, wrongPath)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("selected-anchor trust probe: %v\n%s", err, output)
	}
	var results map[string]bool
	if err := json.Unmarshal(output, &results); err != nil {
		t.Fatalf("selected-anchor trust result: %v\n%s", err, output)
	}
	if len(results) != 3 {
		t.Fatalf("missing trust checks: %v", results)
	}
	for label, ok := range results {
		if !ok {
			t.Errorf("%s failed", label)
		}
	}
}

func TestRemoteAlphaESServiceTLSStatusSingleSelectedTrustAnchorCardinality(t *testing.T) {
	const probe = `
import importlib.util,json,os,pathlib,stat,sys
source,selected,wrong,key,leaf=sys.argv[1:]
spec=importlib.util.spec_from_file_location("status_single_anchor",source)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
` + remoteAlphaESStatusLocalProcessBoundary + `module.check_extended=lambda _fd: None
module.check_input_ancestor=lambda info: None if stat.S_ISDIR(info.st_mode) else (_ for _ in ()).throw(module.Incomplete("ancestor"))
selected=pathlib.Path(selected);correct=selected.read_bytes();wrong=pathlib.Path(wrong).read_bytes();key=pathlib.Path(key).read_bytes()
cases={"single":correct,"surrounding_whitespace":b" \t\r\n"+correct+b"\v\f ",
       "first_wrong_second_correct":wrong+correct,"first_correct_second_wrong":correct+wrong,
       "duplicate":correct+correct,"certificate_plus_key":correct+key,
       "trailing_text":correct+b"not whitespace", "zero_anchor":b" \t\n"}
results={}
for name,content in cases.items():
    selected.write_bytes(content)
    record,raw=module.cert_role(("fixture",str(selected),"ca",None,None))
    if name in ("single","surrounding_whitespace"):
        results[name]=record["code"]=="pass" and raw==content and record["sha256"] is not None
    else:
        results[name]=(record["code"]=="trust_anchor_count_mismatch" and record["status"]=="fail" and
                       raw is None and all(record[k] is None for k in ("sha256","fingerprint_sha256","public_key_sha256","not_before","not_after")))
selected.write_bytes(correct)
print(json.dumps(results,sort_keys=True))
`
	for _, scope := range []string{"artifact-registry", "execution-governance"} {
		t.Run(scope, func(t *testing.T) {
			var f *remoteAlphaESServiceTLSFixture
			base, leaf := "ars-tls", "tls/ags-client-cert.pem"
			if scope == "artifact-registry" {
				f = setupRemoteAlphaESServiceTLSFixture(t, false)
			} else {
				f = setupRemoteAlphaESGovernanceTLSFixture(t, false)
				base, leaf = "egs-tls", "es-tls/execution-governance-client-cert.pem"
			}
			selected := filepath.Join(f.root, "etc", "execution-substrate", base, "runtime-ca.pem")
			correct, err := os.ReadFile(selected)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			wrong, _, _ := remoteAlphaGenerateCA(t, now.Add(-time.Hour), now.Add(24*time.Hour))
			wrongPath := filepath.Join(f.root, "wrong-ca.pem")
			keyPath := filepath.Join(f.root, "etc", "execution-substrate", base, strings.TrimSuffix(strings.ReplaceAll(base, "-tls", ""), "")+"-server-key.pem")
			if scope == "execution-governance" {
				keyPath = filepath.Join(f.egsTLSDir, "egs-server-key.pem")
			}
			writeFile(t, wrongPath, wrong, 0o600)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", probe,
				remoteAlphaESServiceTLSStatusCollectorPath(), selected, wrongPath, keyPath,
				filepath.Join(f.root, "etc", "execution-substrate", leaf))
			cmd.Dir = executionSubstrateRepoRoot
			cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
			output, err := cmd.CombinedOutput()
			if ctx.Err() != nil {
				t.Fatalf("anchor probe timed out: %v", ctx.Err())
			}
			if err != nil {
				t.Fatalf("anchor probe: %v\n%s", err, output)
			}
			var results map[string]bool
			if err := json.Unmarshal(output, &results); err != nil {
				t.Fatalf("anchor result: %v\n%s", err, output)
			}
			if len(results) != 8 {
				t.Fatalf("anchor case count %d: %v", len(results), results)
			}
			for label, ok := range results {
				if !ok {
					t.Errorf("%s failed", label)
				}
			}
			writeFile(t, selected, append(append([]byte{}, wrong...), correct...), 0o600)
			record := runRemoteAlphaESTLSFixture(t, f, scope)
			if !slices.Contains(statusFixtureCodes(t, record), "trust_anchor_count_mismatch") {
				t.Fatalf("missing cardinality blocker: %v", statusFixtureCodes(t, record))
			}
			if record["result"].(map[string]any)["ok"] != false {
				t.Fatalf("multi-anchor collection passed: %v", record["result"])
			}
			if record["certificates"].([]any)[0].(map[string]any)["sha256"] != nil ||
				record["verification"].([]any)[0].(map[string]any)["code"] != "certificate_unavailable" {
				t.Fatalf("multi-anchor verification or metadata accepted")
			}
			writeFile(t, selected, correct, 0o600)
		})
	}
}

func TestRemoteAlphaESServiceTLSStatusUnsupportedExactCommand(t *testing.T) {
	const probe = `
import importlib.util,json,pathlib,sys
source,root=sys.argv[1:]
spec=importlib.util.spec_from_file_location("status_unsupported",source)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
root=pathlib.Path(root)
canonical=root/"canonical.json";canonical.write_bytes(b"previous generation\n")
ca=b"fixed selected anchor";leaf=b"fixed leaf"
metadata={"sha256":"a"*64}
seen=[]
def fake_unsupported(argv,input_bytes=None,anchor_bytes=None):
    seen.append((argv,input_bytes,anchor_bytes))
    return (1,b"",b"usage: verify: unsupported option\n")
module.run_fixed=fake_unsupported
try:
    module.verify_chain("fixture",metadata,metadata,ca,leaf,"sslserver","server.artifact-registry.internal")
    incomplete=False
except module.Incomplete:
    incomplete=True
expected=(module.OPENSSL,"verify","-trusted",module.TRUST_FD_OPERAND,"-purpose",
          "sslserver","-verify_hostname","server.artifact-registry.internal","/dev/stdin")
print(json.dumps({"unsupported_exact_server_command_is_incomplete":incomplete,
                  "exact_argv":len(seen)==1 and seen[0][0]==expected,
                  "selected_bytes":len(seen)==1 and seen[0][1:]==(leaf,ca),
                  "previous_generation_unchanged":canonical.read_bytes()==b"previous generation\n"}))
`
	cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-c", probe,
		remoteAlphaESServiceTLSStatusCollectorPath(), t.TempDir())
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("unsupported exact command probe: %v\n%s", err, output)
	}
	var results map[string]bool
	if err := json.Unmarshal(output, &results); err != nil {
		t.Fatalf("unsupported exact command result: %v\n%s", err, output)
	}
	if len(results) != 4 {
		t.Fatalf("missing deterministic unsupported-command checks: %v", results)
	}
	for label, ok := range results {
		if !ok {
			t.Errorf("%s failed", label)
		}
	}
}
