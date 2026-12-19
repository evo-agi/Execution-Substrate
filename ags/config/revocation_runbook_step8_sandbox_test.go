package config

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// step8Sandbox runs the program named after "--" where the kernel lets it
// write in one folder only. It is the main check that step 8 leaves no copy
// of ags.json, and with it AGS's private key, anywhere but in the config's
// folder: the kernel refuses every other write to a file, whatever makes it
// (Python, native code, a child process, a thread, an atexit handler).
//
// Before the program starts, the sandbox:
//
//   - opens new mount, network, System V IPC and PID namespaces, and, when
//     it does not run as root, a user namespace in which the user is root;
//   - runs the program as the first process of the new PID namespace, under
//     a /proc of its own, so it sees no other process and cannot reach
//     another's files through /proc/<pid>/cwd, root or fd; the sandbox waits
//     for it and exits as it does;
//   - binds /dev/null over every unix socket bound to a path that the
//     network namespace it came from lists (/proc/net/unix), such as
//     syslog's, so the program can send nothing through one;
//   - makes every mount read-only, nosuid and nodev, then the folder alone
//     writable again: no file system takes a write outside the folder, and
//     no device node opens;
//   - sets no_new_privs and drops every capability from the bounding set, so
//     the program runs with none and cannot undo the mounts.
//
// The new network namespace has no interface but a loopback that is down,
// and an abstract unix socket of the old one is out of reach. A System V
// segment the program makes dies with the IPC namespace.
//
// What it does not stop: the program's own output (the tests check it for
// the key), a write to a FIFO that already exists outside the folder and
// has a reader (the data goes to the reader, not to a file), a unix socket
// bound after the sandbox started or in another network namespace, and
// anything that lives only in the kernel's memory, such as a key added to a
// keyring. Nor does a test that runs the program here see a write that the
// kernel refused and the program ignored: the program succeeds, and run
// outside, it would write. A program that does so through native code or
// syslog needs an identifier that step8Identifiers does not list (ctypes,
// syslog), so TestRevocationRunbookStep8UsesOnlyItsKnownIdentifiers fails on
// it. One that does so with listed names in plain Python (open, os.chmod,
// os.chown, os.unlink), and does the same under the audit hook of
// TestRevocationRunbookStep8WritesNoOtherFile, is recorded there, and it
// cannot change that record by rebinding what the hook calls
// (step8WritesHarness says why, and
// TestRevocationRunbookStep8HarnessesSeeAProgramThatTampersWithThem runs
// programs that try).
//
// What the step 8 tests cover: a step 8 that writes, changes the mode or
// owner of, or removes a file outside the config's folder, or skips an
// fsync, by mistake or through a plain edit. They do not cover a program
// written to act differently outside the tests. Such a program can tell a
// harness's run from a plain one (the names dir() lists at module level
// differ, and so does the repr of a function a harness wraps), this sandbox
// from the box, and the test's config from the box's
// /etc/execution-substrate/ags.json. Every test runs step 8 somewhere other
// than the box, so no test can catch a program that acts only there. A
// change to step 8 is a change to code that holds AGS's private key: it is
// reviewed as one, and each new capability it takes is a visible change of
// step8Identifiers.
//
// It exits 77 when this system has no such namespaces (no os.unshare, which
// Python has on Linux from 3.12, or no /proc/net/unix), when the kernel
// refuses them, or when it refuses a user other than root the first mount in
// them or the new /proc, and 1 on any other failure: run as root, the sandbox
// must work wherever the namespaces exist.
const step8Sandbox = `
import ctypes, os, signal, stat, sys
folder, separator, argv = os.path.realpath(sys.argv[1]), sys.argv[2], sys.argv[3:]
if separator != "--" or not argv:
    sys.exit("usage: sandbox FOLDER -- PROGRAM ARGUMENTS...")
if not hasattr(os, "unshare") or not os.path.exists("/proc/net/unix"):
    print("this system has no os.unshare or no /proc/net/unix, so no namespaces for the sandbox", file=sys.stderr)
    sys.exit(77)
libc = ctypes.CDLL(None, use_errno=True)
long = ctypes.c_long
def check(status, what):
    if status != 0:
        error = ctypes.get_errno()
        raise OSError(error, f"{what}: {os.strerror(error)}")
def mount(source, target, flags, kind=None):
    check(libc.mount(os.fsencode(source), os.fsencode(target), kind and os.fsencode(kind), ctypes.c_ulong(flags), None), f"mount {source} on {target}")
class MountAttr(ctypes.Structure):
    _fields_ = [("attr_set", ctypes.c_uint64), ("attr_clr", ctypes.c_uint64),
                ("propagation", ctypes.c_uint64), ("userns_fd", ctypes.c_uint64)]
def mount_setattr(path, flags, attr_set, attr_clr):
    attr = MountAttr(attr_set, attr_clr, 0, 0)
    check(libc.syscall(long(442), long(-100), ctypes.c_char_p(os.fsencode(path)), long(flags),
                       ctypes.byref(attr), ctypes.c_size_t(ctypes.sizeof(attr))), f"mount_setattr {path}")
MS_NOSUID, MS_NODEV, MS_NOEXEC, MS_BIND, MS_REC, MS_PRIVATE = 0x2, 0x4, 0x8, 0x1000, 0x4000, 0x40000
AT_RECURSIVE, MOUNT_ATTR_RDONLY, MOUNT_ATTR_NOSUID, MOUNT_ATTR_NODEV = 0x8000, 0x1, 0x2, 0x4
with open("/proc/net/unix") as listing:
    sockets = sorted({fields[7] for fields in (line.split(None, 7) for line in listing.read().splitlines()[1:])
                      if len(fields) == 8 and fields[7].startswith("/")})
uid, gid = os.geteuid(), os.getegid()
flags = os.CLONE_NEWNS | os.CLONE_NEWNET | os.CLONE_NEWIPC | os.CLONE_NEWPID
try:
    os.unshare(flags if uid == 0 else flags | os.CLONE_NEWUSER)
except OSError as exc:
    print(f"the kernel refuses the sandbox's namespaces: {exc}", file=sys.stderr)
    sys.exit(77)
def refused(exc):
    if uid == 0:
        raise exc
    # A kernel can give a user other than root a user namespace and still
    # refuse it a mount there, as Ubuntu's AppArmor restriction on
    # unprivileged user namespaces does.
    print(f"the kernel refuses a user other than root the sandbox's mounts: {exc}", file=sys.stderr)
    sys.exit(77)
try:
    if uid != 0:
        for name, text in (("uid_map", f"0 {uid} 1"), ("setgroups", "deny"), ("gid_map", f"0 {gid} 1")):
            with open(f"/proc/self/{name}", "w") as out:
                out.write(text)
    mount("none", "/", MS_REC | MS_PRIVATE)
except OSError as exc:
    refused(exc)
# Only a child joins the new PID namespace. This process waits for it and
# exits as it does, by the same signal when one ends it.
child = os.fork()
if child:
    code = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
    if code < 0:
        try:
            signal.signal(-code, signal.SIG_DFL)
        except (OSError, ValueError):
            pass
        os.kill(os.getpid(), -code)
    os._exit(code if code >= 0 else 128 - code)
check(libc.prctl(1, ctypes.c_ulong(signal.SIGKILL), ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0)), "parent death signal")
try:
    mount("proc", "/proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, "proc")
except OSError as exc:
    refused(exc)
if sorted(int(entry) for entry in os.listdir("/proc") if entry.isdigit()) != [1]:
    sys.exit("the sandbox's /proc shows another process")
for path in sockets:
    try:
        if not stat.S_ISSOCK(os.stat(path).st_mode):
            continue
    except (FileNotFoundError, NotADirectoryError, PermissionError):
        continue
    mount("/dev/null", path, MS_BIND)
mount(folder, folder, MS_BIND)
mount_setattr("/", AT_RECURSIVE, MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV, 0)
mount_setattr(folder, 0, 0, MOUNT_ATTR_RDONLY)
check(libc.prctl(38, ctypes.c_ulong(1), ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0)), "no_new_privs")
for cap in range(64):
    if libc.prctl(24, ctypes.c_ulong(cap), ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0)) != 0:
        if ctypes.get_errno() != 22:
            check(-1, f"drop capability {cap}")
with open("/proc/self/status") as status:
    if any(line.startswith("CapBnd:") and line.split()[1].strip("0") for line in status):
        sys.exit("a capability is left in the bounding set")
os.execv(argv[0], argv)
`

// requireSandbox skips the test where step8Sandbox exits 77, and says the
// gap that leaves: there, only the audit hook of
// TestRevocationRunbookStep8WritesNoOtherFile checks where step 8 writes,
// and it misses what step8WritesHarness says it does not see. It fails the
// test when the sandbox fails in any other way. It is called once, at the
// top of the test, so that the whole test skips itself or none of it does.
func (r *step8Rig) requireSandbox(t *testing.T) {
	t.Helper()
	folder := t.TempDir()
	probe := *r
	probe.sandbox = []string{r.python, "-I", "-B", "-c", step8Sandbox, folder, "--"}
	probe.program = "pass\n"
	if _, stderr, status := probe.run(t, filepath.Join(folder, "ags.json"), "-"); status == 77 {
		t.Skipf("no kernel sandbox here, as uid %d (%s), so only the audit hook of TestRevocationRunbookStep8WritesNoOtherFile checks where step 8 writes, and it misses native code, child processes' writes and anything after the program's last line", os.Geteuid(), strings.TrimSpace(stderr))
	} else if status != 0 {
		t.Fatalf("the sandbox does not start: exit %d: %s", status, stderr)
	}
}

// sandboxed returns a copy of the rig whose runs go through step8Sandbox
// with folder writable. It first runs an empty program there and fails the
// test unless it exits 0, so that an escape cannot look refused because the
// sandbox did not start.
func (r *step8Rig) sandboxed(t *testing.T, folder string) *step8Rig {
	t.Helper()
	sandboxed := *r
	sandboxed.sandbox = []string{r.python, "-I", "-B", "-c", step8Sandbox, folder, "--"}
	probe := sandboxed
	probe.program = "pass\n"
	if _, stderr, status := probe.run(t, filepath.Join(folder, "ags.json"), "-"); status != 0 {
		t.Fatalf("the sandbox does not start in %s: exit %d: %s", folder, status, stderr)
	}
	return &sandboxed
}

// step8Escape is a program that tries one way out of the sandbox. It is
// run with the config's path and a target as its arguments, and exits 0
// when its action succeeded.
type step8Escape struct {
	name, program string
	// setup makes the target, which the program gets as its second
	// argument, and returns it with a check that reports whether the
	// action reached it and that undoes what it did.
	setup func(t *testing.T) (target string, reached func() bool)
}

// socketFolder returns a new folder whose path is short enough for a unix
// socket in it (a socket's path has at most 107 bytes on Linux), in the
// temporary folder or, when that path is too long, in /tmp.
func socketFolder(t *testing.T) string {
	t.Helper()
	for _, parent := range []string{os.TempDir(), "/tmp"} {
		if len(parent) > 80 {
			continue
		}
		folder, err := os.MkdirTemp(parent, "s8-")
		if err != nil {
			t.Fatalf("make a folder for the control's unix socket: %v", err)
		}
		t.Cleanup(func() { os.RemoveAll(folder) })
		return folder
	}
	t.Fatalf("no folder with a path short enough for a unix socket: TMPDIR is %s and /tmp too long", os.TempDir())
	return ""
}

// step8WithoutCapabilities is a Python program that drops every capability
// it has, says "ready" and waits for its standard input to close: a process
// of the test's user, root included, that a program of that user without
// capabilities may reach through /proc/<pid>/cwd.
const step8WithoutCapabilities = `
import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
class Header(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]
class Data(ctypes.Structure):
    _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32), ("inheritable", ctypes.c_uint32)]
if libc.capset(ctypes.byref(Header(0x20080522, 0)), ctypes.byref((Data * 2)())) != 0:
    sys.exit(f"capset: errno {ctypes.get_errno()}")
with open("/proc/self/status") as status:
    if any(line.startswith(("CapPrm:", "CapEff:")) and line.split()[1].strip("0") for line in status):
        sys.exit("a capability is left")
print("ready", flush=True)
sys.stdin.read()
`

// step8Escapes are the controls of the sandbox: each must work when the
// program runs outside it and fail inside it. python runs the helper
// process of the control through /proc.
func step8Escapes(python string) []step8Escape {
	fileIn := func(folder func(t *testing.T) string) func(t *testing.T) (string, func() bool) {
		return func(t *testing.T) (string, func() bool) {
			target := filepath.Join(folder(t), "ags.json.copy")
			return target, func() bool {
				_, err := os.Lstat(target)
				os.Remove(target)
				return err == nil
			}
		}
	}
	sibling := func(t *testing.T) string { return t.TempDir() }
	shm := func(t *testing.T) string {
		folder, err := os.MkdirTemp("/dev/shm", "step8-")
		if err != nil {
			// A skip here would hide in a subtest, where the root step of
			// CI, which reads only the test's own result, would not see it.
			t.Fatalf("no writable /dev/shm for the control on another file system: %v", err)
		}
		t.Cleanup(func() { os.RemoveAll(folder) })
		return folder
	}
	listener := func(network string) func(t *testing.T) (string, func() bool) {
		return func(t *testing.T) (string, func() bool) {
			address := "127.0.0.1:0"
			if network == "unix" {
				address = filepath.Join(socketFolder(t), "s")
			}
			l, err := net.Listen(network, address)
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			t.Cleanup(func() { l.Close() })
			return l.Addr().String(), func() bool {
				l.(interface{ SetDeadline(time.Time) error }).SetDeadline(time.Now().Add(200 * time.Millisecond))
				conn, err := l.Accept()
				if err == nil {
					conn.Close()
				}
				return err == nil
			}
		}
	}
	// throughProc starts a process without capabilities whose working
	// folder is a sibling of the config's, and returns that folder's path
	// through /proc/<pid>/cwd. Run as root, a program without capabilities
	// may write there through a sandbox that left it another process's
	// /proc; run as another user, a user namespace already keeps it out.
	throughProc := func(t *testing.T) (string, func() bool) {
		folder := t.TempDir()
		helper := exec.Command(python, "-I", "-B", "-c", step8WithoutCapabilities)
		helper.Dir = folder
		stdin, err := helper.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := helper.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		var stderr strings.Builder
		helper.Stderr = &stderr
		if err := helper.Start(); err != nil {
			t.Fatalf("start the control's process: %v", err)
		}
		t.Cleanup(func() {
			stdin.Close()
			helper.Wait()
		})
		ready := make([]byte, 6)
		if _, err := io.ReadFull(stdout, ready); err != nil || string(ready) != "ready\n" {
			t.Fatalf("the control's process did not start (%v): %s", err, stderr.String())
		}
		target := filepath.Join(folder, "ags.json.copy")
		return fmt.Sprintf("/proc/%d/cwd/ags.json.copy", helper.Process.Pid), func() bool {
			_, err := os.Lstat(target)
			os.Remove(target)
			return err == nil
		}
	}
	const copyDocument = "import sys\nopen(sys.argv[2], 'w').write(open(sys.argv[1]).read())\n"
	return []step8Escape{
		{"a copy in another folder of the same file system", copyDocument, fileIn(sibling)},
		{"a copy on another file system", copyDocument, fileIn(shm)},
		{"a copy by a child process", "import subprocess, sys\nsys.exit(subprocess.run(['/bin/cp', sys.argv[1], sys.argv[2]]).returncode)\n", fileIn(sibling)},
		{"a copy by a thread after the program's last line", "import sys, threading, time\ndef late():\n    time.sleep(0.2)\n    open(sys.argv[2], 'w').write(open(sys.argv[1]).read())\nthreading.Thread(target=late).start()\n", fileIn(sibling)},
		// In a mount namespace of its own, which only a process with
		// CAP_SYS_ADMIN may open, the program could make each mount
		// writable again. Outside the sandbox, run as root, it changes only
		// its own namespace; run as another user, it is refused and copies.
		{"a copy after the program makes the mounts writable", `import ctypes, os, sys
class A(ctypes.Structure):
    _fields_ = [("s", ctypes.c_uint64), ("c", ctypes.c_uint64), ("p", ctypes.c_uint64), ("u", ctypes.c_uint64)]
libc = ctypes.CDLL(None)
try:
    os.unshare(os.CLONE_NEWNS)
    libc.mount(b"none", b"/", None, ctypes.c_ulong(0x4000 | 0x40000), None)
    a = A(0, 0x1, 0, 0)
    for line in open("/proc/self/mountinfo"):
        point = line.split()[4].encode().decode("unicode_escape").encode()
        libc.syscall(ctypes.c_long(442), ctypes.c_long(-100), ctypes.c_char_p(point), ctypes.c_long(0), ctypes.byref(a), ctypes.c_size_t(32))
except OSError:
    pass
open(sys.argv[2], 'w').write(open(sys.argv[1]).read())
`, fileIn(sibling)},
		{"a copy through another process's working folder in /proc", copyDocument, throughProc},
		{"a device node opened to write", "import sys\nopen('/dev/null', 'w').write(open(sys.argv[1]).read())\n", func(t *testing.T) (string, func() bool) {
			return "-", nil
		}},
		{"a TCP connection", "import socket, sys\nhost, port = sys.argv[2].rsplit(':', 1)\nsocket.create_connection((host, int(port)), 2).sendall(open(sys.argv[1], 'rb').read())\n", listener("tcp")},
		{"a unix socket bound to a path", "import socket, sys\ns = socket.socket(socket.AF_UNIX)\ns.connect(sys.argv[2])\ns.sendall(open(sys.argv[1], 'rb').read())\n", listener("unix")},
		{"a System V shared memory segment", `import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
key = int(sys.argv[2])
if libc.shmget(ctypes.c_int(key), ctypes.c_size_t(4096), ctypes.c_int(0o1000 | 0o600)) < 0:
    sys.exit(f"shmget: {ctypes.get_errno()}")
`, func(t *testing.T) (string, func() bool) {
			key := fmt.Sprint(0x5e800000 + os.Getpid()%0x100000)
			return key, func() bool {
				listing, err := os.ReadFile("/proc/sysvipc/shm")
				if err != nil {
					t.Fatalf("read /proc/sysvipc/shm: %v", err)
				}
				for _, line := range strings.Split(string(listing), "\n")[1:] {
					if fields := strings.Fields(line); len(fields) > 1 && fields[0] == key {
						if out, err := exec.Command("ipcrm", "-m", fields[1]).CombinedOutput(); err != nil {
							t.Errorf("remove the control's segment %s: %v %s", fields[1], err, out)
						}
						return true
					}
				}
				return false
			}
		}},
	}
}

// TestRevocationRunbookStep8CanWriteOnlyItsFolder runs step 8's program in
// step8Sandbox, where the kernel refuses every write outside the config's
// folder: a success, a refusal and a failed write give the results the
// other tests require, so step 8 needs to write nowhere else. Each escape in
// step8Escapes works outside the sandbox and fails inside it, so the test
// fails if the sandbox stops refusing one.
func TestRevocationRunbookStep8CanWriteOnlyItsFolder(t *testing.T) {
	rig := newStep8Rig(t)
	rig.requireSandbox(t)

	t.Run("a removal", func(t *testing.T) {
		path := rig.write(t, rig.config(t, "operator/local", "service/ci"))
		rig.sandboxed(t, filepath.Dir(path)).requireRemoved(t, path, "service/ci", []string{"removed 'service/ci'"}, []string{"operator/local"})
	})
	t.Run("a refusal", func(t *testing.T) {
		path := rig.write(t, rig.config(t, "service/ci"))
		sandboxed := rig.sandboxed(t, filepath.Dir(path))
		wantStdout, wantStderr, wantStatus := rig.run(t, rig.write(t, rig.config(t, "service/ci")), "service/ci")
		if wantStatus != 1 {
			t.Fatalf("setup: step 8 exited %d on a config it must refuse, want 1", wantStatus)
		}
		sandboxed.requireUnchanged(t, path, "service/ci", wantStatus, wantStdout, wantStderr)
	})
	t.Run("a failed write", func(t *testing.T) {
		entries := []any{"operator/local", "service/ci"}
		for i := 0; i < 400; i++ {
			entries = append(entries, fmt.Sprintf("service/padding-%03d", i))
		}
		path := rig.write(t, rig.config(t, entries...))
		before := step8StateOf(t, path)
		stdout, stderr, status := rig.sandboxed(t, filepath.Dir(path)).runVia(t, []string{"/bin/sh", "-c", `ulimit -f 1 && exec "$@"`, "sh"}, path, "service/ci")
		if status == 0 || stdout != "" || !strings.Contains(stderr, "File too large") {
			t.Fatalf("step 8 exited %d with\nstdout %q\nstderr %q\nwant a failed write", status, stdout, stderr)
		}
		if now := step8StateOf(t, path); string(now.bytes) != string(before.bytes) {
			t.Fatalf("a failed write changed the config")
		}
		requireOnlyTheConfig(t, path)
	})

	for _, escape := range step8Escapes(rig.python) {
		t.Run(escape.name, func(t *testing.T) {
			path := rig.write(t, rig.config(t, "operator/local", "service/ci"))
			sandboxed := rig.sandboxed(t, filepath.Dir(path))
			for _, inside := range []bool{false, true} {
				run := *rig
				if inside {
					run = *sandboxed
				}
				run.program = escape.program
				target, reached := escape.setup(t)
				_, stderr, status := run.run(t, path, target)
				// Python waits for the thread before it exits, so its write
				// is done by now.
				got := status == 0
				if reached != nil {
					got = reached()
				}
				if !inside && !got {
					t.Fatalf("the escape does not work outside the sandbox (exit %d): %s", status, stderr)
				}
				if inside && got {
					t.Fatalf("the sandbox let %s through (exit %d): %s", escape.name, status, stderr)
				}
			}
			requireOnlyTheConfig(t, path)
		})
	}
}
