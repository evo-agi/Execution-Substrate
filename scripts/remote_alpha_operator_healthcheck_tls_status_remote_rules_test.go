package scripts_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const HealthcheckTLSRemoteRulesPythonChecks = `def refuse(label, call, error_type, expected_text):
    try:
        call()
    except error_type as exc:
        text = str(exc)
        if expected_text is not None and expected_text not in text:
            raise AssertionError(
                label + ": got " + repr(text) + ", want " + repr(expected_text)
            ) from None
        print(label + ": refused with " + type(exc).__name__ + ": " + text)
        return
    except BaseException as exc:
        raise AssertionError(label + ": earlier error " + repr(exc)) from None
    raise AssertionError(label + ": was not refused")


def refuse_none(label, value):
    if value is None:
        print(label + ": refused")
        return
    raise AssertionError(label + ": expected refusal, got " + repr(value))


def expect(label, condition, detail):
    if condition:
        return
    raise AssertionError(label + ": " + repr(detail))
`

// HealthcheckTLSRemoteRulesPythonHeader loads the remote collector and defines
// the refusal helpers the test bodies share.
const HealthcheckTLSRemoteRulesPythonHeader = `import ctypes
import datetime as dt
import errno
import hashlib
import importlib.util
import json
import os
import pathlib
import resource
import selectors
import signal
import subprocess
import sys
import tempfile
import types

spec = importlib.util.spec_from_file_location("remote_rules", %q)
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)
` + HealthcheckTLSRemoteRulesPythonChecks

// HealthcheckTLSRemoteRulesRunPython runs one Python body against the remote
// collector with a fixed 60-second bound, returns its output and requires the
// body to finish with the final line ok. A refusal row prints the error it saw
// once before the body checks it.
func HealthcheckTLSRemoteRulesRunPython(t *testing.T, body string) string {
	t.Helper()
	header := fmt.Sprintf(HealthcheckTLSRemoteRulesPythonHeader, p0vRemoteCollectorPath())
	return HealthcheckTLSRemoteRulesRunPythonCommand(t, header+body)
}

// HealthcheckTLSRemoteRulesRunPythonCommand runs a complete Python program
// with a fixed 60-second bound and requires it to finish with the line ok.
func HealthcheckTLSRemoteRulesRunPythonCommand(t *testing.T, command string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-I", "-S", "-B", "-c", command)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("python rules snippet timed out: %v\n%s", ctx.Err(), output)
	}
	if err != nil {
		t.Fatalf("python rules snippet failed: %v\n%s", err, output)
	}
	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	if len(lines) == 0 || lines[len(lines)-1] != "ok" {
		t.Fatalf("python rules snippet did not finish with ok: %s", output)
	}
	return string(output)
}

// HealthcheckTLSRemoteRulesRunDescendantPython runs one body after the shared
// deterministic descendant model, with the collector path as argv[1] and the
// supplied arguments after it. It uses the same 60-second bound.
func HealthcheckTLSRemoteRulesRunDescendantPython(t *testing.T, body string, args ...string) string {
	t.Helper()
	command := HealthcheckTLSRemoteRulesPythonChecks + remoteCollectorDescendantLoader + remoteCollectorDescendantModel + body
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	argv := append([]string{"-I", "-B", "-c", command, p0vRemoteCollectorPath()}, args...)
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", argv...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("descendant rules snippet timed out: %v\n%s", ctx.Err(), output)
	}
	if err != nil {
		t.Fatalf("descendant rules snippet failed: %v\n%s", err, output)
	}
	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	if len(lines) == 0 || lines[len(lines)-1] != "ok" {
		t.Fatalf("descendant rules snippet did not finish with ok: %s", output)
	}
	return string(output)
}

func TestHealthcheckTLSRemoteRulesParseArgsAcceptsOnlyTheFixedInvocation(t *testing.T) {
	body := `valid = m.parse_args(["--protocol", m.PROTOCOL_VERSION, "--collector-sha256", "a" * 64])
assert valid == (m.PROTOCOL_VERSION, "a" * 64), valid
refuse(
    "too few arguments",
    lambda: m.parse_args(["--protocol", m.PROTOCOL_VERSION, "--collector-sha256"]),
    ValueError,
    None,
)
refuse(
    "too many arguments",
    lambda: m.parse_args(
        ["--protocol", m.PROTOCOL_VERSION, "--collector-sha256", "a" * 64, "extra"]
    ),
    ValueError,
    None,
)
refuse(
    "another protocol",
    lambda: m.parse_args(
        ["--protocol", m.PROTOCOL_VERSION + "x", "--collector-sha256", "a" * 64]
    ),
    ValueError,
    None,
)
refuse(
    "collector hash shorter than 64 hex",
    lambda: m.parse_args(
        ["--protocol", m.PROTOCOL_VERSION, "--collector-sha256", "a" * 63]
    ),
    ValueError,
    None,
)
refuse(
    "collector hash longer than 64 hex",
    lambda: m.parse_args(
        ["--protocol", m.PROTOCOL_VERSION, "--collector-sha256", "a" * 65]
    ),
    ValueError,
    None,
)
refuse(
    "collector hash uppercase",
    lambda: m.parse_args(
        ["--protocol", m.PROTOCOL_VERSION, "--collector-sha256", "A" * 64]
    ),
    ValueError,
    None,
)
refuse(
    "collector hash not hex",
    lambda: m.parse_args(
        ["--protocol", m.PROTOCOL_VERSION, "--collector-sha256", "g" * 64]
    ),
    ValueError,
    None,
)
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesChildLifecycleFallsBackToReturncode(t *testing.T) {
	body := `class PollFailsExitKnown:
    returncode = 7

    def poll(self):
        raise RuntimeError("poll unavailable")


class PollFailsExitUnknown:
    returncode = None

    def poll(self):
        raise RuntimeError("poll unavailable")


class PollFailsNoAttribute:
    def poll(self):
        raise RuntimeError("poll unavailable")


class NoReturncode:
    pass


assert m.child_has_exited(PollFailsExitKnown()) is True
assert m.child_has_exited(PollFailsExitUnknown()) is False
assert m.child_has_exited(PollFailsNoAttribute()) is False
assert m.child_returncode(NoReturncode()) is None
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesProcessGroupSignalsUseTheirFallbackSignal(t *testing.T) {
	body := `class Proc:
    pid = 42

    def __init__(self):
        self.terminated = 0
        self.killed = 0

    def terminate(self):
        self.terminated += 1

    def kill(self):
        self.killed += 1


original_killpg = m.os.killpg


def refused_killpg(pid, sig):
    raise PermissionError(errno.EPERM, "not permitted")


def missing_killpg(pid, sig):
    raise ProcessLookupError(errno.ESRCH, "no process")


try:
    m.os.killpg = refused_killpg
    proc = Proc()
    m.request_process_group_termination(proc)
    expect(
        "termination falls back to terminate",
        proc.terminated == 1 and proc.killed == 0,
        (proc.terminated, proc.killed),
    )
    proc = Proc()
    m.request_process_group_kill(proc)
    expect(
        "kill falls back to kill",
        proc.killed == 1 and proc.terminated == 0,
        (proc.terminated, proc.killed),
    )
    m.os.killpg = missing_killpg
    proc = Proc()
    m.request_process_group_termination(proc)
    m.request_process_group_kill(proc)
    expect(
        "a missing group needs no fallback",
        proc.terminated == 0 and proc.killed == 0,
        (proc.terminated, proc.killed),
    )
finally:
    m.os.killpg = original_killpg
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesPrctlCallsUseTheFixedArguments(t *testing.T) {
	body := `class FakePrctl:
    def __init__(self, result, error_number):
        self.result = result
        self.error_number = error_number
        self.calls = []
        self.libc = types.SimpleNamespace(prctl=self.call)

    def call(self, *args):
        self.calls.append(tuple(getattr(arg, "value", arg) for arg in args))
        m.ctypes.get_errno = lambda: self.error_number
        return self.result


original_cdll = m.ctypes.CDLL
original_get_errno = m.ctypes.get_errno
try:
    fake = FakePrctl(0, 0)
    m.ctypes.CDLL = lambda *args, **kwargs: fake.libc
    m._set_child_subreaper()
    expect(
        "subreaper prctl arguments",
        fake.calls == [(m.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)],
        fake.calls,
    )
    fake = FakePrctl(-1, errno.EINVAL)
    m.ctypes.CDLL = lambda *args, **kwargs: fake.libc
    try:
        m._set_child_subreaper()
    except OSError as exc:
        expect("subreaper refusal is OSError EINVAL", exc.errno == errno.EINVAL, exc)
        print("refused child subreaper: " + str(exc))
    else:
        raise AssertionError("a failed child subreaper prctl was accepted")
    fake = FakePrctl(0, 0)
    m.ctypes.CDLL = lambda *args, **kwargs: fake.libc
    request = m._parent_death_request()
    expect("parent-death request succeeds", request() == 0, fake.calls)
    want = [(m.PR_SET_PDEATHSIG, int(signal.SIGKILL), 0, 0, 0)]
    expect("parent-death prctl arguments", fake.calls == want, fake.calls)
finally:
    m.ctypes.CDLL = original_cdll
    m.ctypes.get_errno = original_get_errno
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesReadChildrenFileUsesCloseOnExecAndAscii(t *testing.T) {
	tmpDir := t.TempDir()
	asciiPath := filepath.Join(tmpDir, "children")
	writeFile(t, asciiPath, []byte("1 7 "), 0o600)
	nonAsciiPath := filepath.Join(tmpDir, "children-non-ascii")
	writeFile(t, nonAsciiPath, []byte{0xc3, 0xa9}, 0o600)
	body := fmt.Sprintf(`original_open = m.os.open
seen = {}


def recording_open(path, flags):
    seen["flags"] = flags
    return original_open(path, flags)


m.os.open = recording_open
try:
    contents = m._read_children_file(%q)
finally:
    m.os.open = original_open
assert contents == "1 7 ", contents
expect("children list opened with O_CLOEXEC", bool(seen["flags"] & os.O_CLOEXEC), seen)
try:
    m._read_children_file(%q)
except UnicodeDecodeError as exc:
    print("refused non-ascii children list: " + str(exc))
else:
    raise AssertionError("non-ascii children list was accepted")
print("ok")
`, asciiPath, nonAsciiPath)
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesOwnChildrenAcceptsPositiveProcessIDs(t *testing.T) {
	body := `class Backend:
    def listdir(self, path):
        return ["100"]

    def read_children(self, path):
        return "1 7 "


assert m.own_children(Backend()) == {1, 7}


class ZeroBackend:
    def listdir(self, path):
        return ["100"]

    def read_children(self, path):
        return "0 "


refuse("process ID zero", lambda: m.own_children(ZeroBackend()), ValueError, None)
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesReapEndedChildUsesItsHandleAndRefusesFailedReap(t *testing.T) {
	body := `class Direct:
    pid = 20
    returncode = None

    def __init__(self):
        self.polls = 0

    def poll(self):
        self.polls += 1
        self.returncode = 0
        return 0


class Backend:
    def __init__(self):
        self.waitpid_calls = []

    def waitpid(self, pid, options):
        self.waitpid_calls.append((pid, options))
        return (pid, 0)


direct = Direct()
backend = Backend()
expect(
    "direct handle reap", m._reap_ended_child(20, direct, backend) is True, direct.polls
)
expect("direct handle poll once", direct.polls == 1, direct.polls)
expect(
    "direct handle avoids raw waitpid",
    backend.waitpid_calls == [],
    backend.waitpid_calls,
)


class FailingBackend:
    def waitpid(self, pid, options):
        raise OSError(errno.EIO, "wait failed")


expect(
    "failed waitpid is not a reap",
    m._reap_ended_child(5, None, FailingBackend()) is False,
    "unexpected reap",
)
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesDrainStopsAtTheBoundary(t *testing.T) {
	body := `class Backend:
    def __init__(self):
        self.monotonic_calls = 0
        self.kills = []
        self.sleeps = []

    def monotonic(self):
        self.monotonic_calls += 1
        if self.monotonic_calls == 1:
            return 0.0
        if self.monotonic_calls == 2:
            return m.DESCENDANT_DRAIN_SECONDS
        return m.DESCENDANT_DRAIN_SECONDS + 1.0

    def sleep(self, seconds):
        self.sleeps.append(seconds)

    def waitid(self, idtype, ident, options):
        return None

    def listdir(self, path):
        return ["100"]

    def read_children(self, path):
        return "40 "

    def kill(self, pid, sig):
        self.kills.append((pid, sig))


backend = Backend()
expect(
    "drain at bound is unproved",
    m.drain_descendants(None, backend) is False,
    backend.kills,
)
expect(
    "drain kills once at bound", backend.kills == [(40, signal.SIGKILL)], backend.kills
)
expect("drain does not sleep past bound", backend.sleeps == [], backend.sleeps)
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesProbeMemberClosesAndReadsTheFixedEnds(t *testing.T) {
	body := `class Exited(BaseException):
    pass


class Backend:
    def __init__(self):
        self.events = []

    def fork(self):
        self.events.append(("fork",))
        return 0

    def close(self, fd):
        self.events.append(("close", fd))

    def read(self, fd, size):
        self.events.append(("read", fd, size))
        return b"x"

    def exit(self, code):
        self.events.append(("exit", code))
        raise Exited()


backend = Backend()
try:
    m._descendant_probe_member(101, 202, backend)
except Exited:
    pass
want = [("fork",), ("close", 101), ("read", 202, 1)]
expect("probe member fixed ends", backend.events[:3] == want, backend.events)
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesProbeReadsTheWholeGrandchildReport(t *testing.T) {
	body := `k = Kernel(report=b"41010")
base_read = k.read


def limited_read(fd, size):
    return base_read(fd, size)[:size]


k.read = limited_read
failure = probe(k)
expect("five digit report fails adoption", failure == "not_adopted", failure)
print("ok")
`
	HealthcheckTLSRemoteRulesRunDescendantPython(t, body)
}

func TestHealthcheckTLSRemoteRulesFailedProbeCleansTheFixedResources(t *testing.T) {
	body := `k = Kernel(fork=OSError(errno.EAGAIN, "no process"))
failure = probe(k)
expect("fork failure is probe_failed", failure == "probe_failed", failure)
expect("fork failure closes all descriptors", k.descriptors == set(), k.descriptors)
k = Kernel(set_child_subreaper=OSError(errno.EINVAL, "invalid"))
failure = probe(k)
expect("subreaper failure is probe_failed", failure == "probe_failed", failure)
expect(
    "failure before fork does not drain",
    names(k) == ["waitid", "set_child_subreaper"],
    names(k),
)
print("ok")
`
	HealthcheckTLSRemoteRulesRunDescendantPython(t, body)
}

func TestHealthcheckTLSRemoteRulesWaitForChildExitRespectsTheGraceBoundary(t *testing.T) {
	body := `class Proc:
    def poll(self):
        return None


class ShortClock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        if seconds <= 0:
            raise AssertionError("zero sleep")
        self.sleeps.append(seconds)
        self.now += seconds


clock = ShortClock()
original_time = m.time
m.time = clock
try:
    exited = m.wait_for_child_exit(Proc(), 0.01)
finally:
    m.time = original_time
expect("wait does not exit early", exited is False, exited)
expect(
    "wait sleeps no longer than remaining grace", clock.sleeps == [0.01], clock.sleeps
)


class BoundaryClock:
    def __init__(self):
        self.times = iter([0.0, 1.0, 1.1])
        self.sleeps = []

    def monotonic(self):
        return next(self.times)

    def sleep(self, seconds):
        if seconds <= 0:
            raise AssertionError("zero sleep")
        self.sleeps.append(seconds)


clock = BoundaryClock()
m.time = clock
try:
    exited = m.wait_for_child_exit(Proc(), 1.0)
finally:
    m.time = original_time
expect("wait stops at exact deadline", exited is False, exited)
expect("wait does not sleep at exact deadline", clock.sleeps == [], clock.sleeps)
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesReapChildReportsUnresolvedWaitStates(t *testing.T) {
	body := `class TimedOutProc:
    returncode = None

    def __init__(self):
        self.timeouts = []

    def wait(self, timeout=None):
        self.timeouts.append(timeout)
        if timeout != 0:
            return 0
        raise subprocess.TimeoutExpired("fake", timeout)


proc = TimedOutProc()
result = m.reap_child(proc)
expect(
    "timed out reap unresolved",
    result.resolved is False and result.returncode is None,
    result,
)
expect("reap waits with timeout zero", proc.timeouts == [0], proc.timeouts)


class ErrorProc:
    returncode = None

    def wait(self, timeout=None):
        raise RuntimeError("wait failed")


result = m.reap_child(ErrorProc())
expect(
    "failed reap unresolved",
    result.resolved is False and result.returncode is None,
    result,
)
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesRemoveRegisteredFileobjRemovesItOnce(t *testing.T) {
	body := `class Item:
    pass


first = Item()
second = Item()
items = [first, second]
m.remove_registered_fileobj(items, first)
expect("stream removed from list", items == [second], items)
m.remove_registered_fileobj(items, first)
expect("second removal keeps list", items == [second], items)
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesReadPipeChunkClassifiesErrorsAndEndOfFile(t *testing.T) {
	body := `class FakeFile:
    def fileno(self):
        return 7


original_read = m.os.read
fileobj = FakeFile()


def raise_from(exc):
    def failing_read(fd, size):
        raise exc

    return failing_read


try:
    m.os.read = raise_from(BlockingIOError(errno.EAGAIN, "again"))
    expect(
        "EAGAIN transient",
        m.read_pipe_chunk(fileobj, 8).status == "transient",
        "EAGAIN",
    )
    m.os.read = raise_from(BlockingIOError(errno.EWOULDBLOCK, "would block"))
    expect(
        "EWOULDBLOCK transient",
        m.read_pipe_chunk(fileobj, 8).status == "transient",
        "EWOULDBLOCK",
    )
    m.os.read = raise_from(BlockingIOError(errno.EINVAL, "bad"))
    expect(
        "other BlockingIOError failed",
        m.read_pipe_chunk(fileobj, 8).status == "failed",
        "EINVAL",
    )
    m.os.read = raise_from(InterruptedError("interrupted"))
    expect(
        "InterruptedError transient",
        m.read_pipe_chunk(fileobj, 8).status == "transient",
        "InterruptedError",
    )
    m.os.read = raise_from(OSError(errno.EIO, "io"))
    expect("OSError failed", m.read_pipe_chunk(fileobj, 8).status == "failed", "EIO")
    m.os.read = lambda fd, size: b""
    expect("empty read is EOF", m.read_pipe_chunk(fileobj, 8).status == "eof", "empty")
    m.os.read = lambda fd, size: b"ab"
    chunk = m.read_pipe_chunk(fileobj, 8)
    expect("data chunk kept", chunk.status == "data" and chunk.data == b"ab", chunk)
finally:
    m.os.read = original_read
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesRunCommandTakesARaisingDrainAsAFailure(t *testing.T) {
	body := `class RaisingBackend:
    def parent_death_request(self):
        return lambda: 0

    def monotonic(self):
        raise RuntimeError("drain failed")


assert probe(Kernel()) is None
m.DescendantBackend = lambda: RaisingBackend()
result = m.run_command((sys.executable, "-c", "print('ok')"))
expect(
    "raising drain runtime failure",
    result.runtime_failed and result.returncode == 125,
    result,
)
expect(
    "raising drain clears flag",
    m.DESCENDANT_CAPABILITY_READY is False,
    m.DESCENDANT_CAPABILITY_READY,
)
print("ok")
`
	HealthcheckTLSRemoteRulesRunDescendantPython(t, body)
}

func TestHealthcheckTLSRemoteRulesSelectorFailureResolvesTheSpawnedChild(t *testing.T) {
	body := `class FakeProc:
    def __init__(self):
        self.pid = 55
        self.returncode = None
        self.waits = 0
        self.stdin = None
        self.stdout = None
        self.stderr = None

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.waits += 1
        return 0


class RaisingSelector:
    def __init__(self):
        raise RuntimeError("selector unavailable")


proc = FakeProc()
signals = []


def fake_killpg(pid, sig):
    signals.append((pid, sig))
    proc.returncode = 0


assert probe(Kernel()) is None
kernel = Kernel()
m.DescendantBackend = lambda: kernel
original_popen = m.subprocess.Popen
original_killpg = m.os.killpg
original_selector = m.selectors.DefaultSelector
try:
    m.subprocess.Popen = lambda *args, **kwargs: proc
    m.os.killpg = fake_killpg
    m.selectors.DefaultSelector = RaisingSelector
    result = m.run_command((m.OPENSSL, "version"))
finally:
    m.subprocess.Popen = original_popen
    m.os.killpg = original_killpg
    m.selectors.DefaultSelector = original_selector
expect(
    "selector failure is runtime failure",
    result.returncode == 125 and result.runtime_failed,
    result,
)
expect(
    "selector failure output empty",
    result.stdout == b"" and result.stderr == b"",
    result,
)
expect("selector failure resolves child", signals == [(55, signal.SIGTERM)], signals)
expect("selector failure reaps child", proc.waits == 1, proc.waits)
print("ok")
`
	HealthcheckTLSRemoteRulesRunDescendantPython(t, body)
}

func TestHealthcheckTLSRemoteRulesRegistrationFailureClosesRegisteredStreams(t *testing.T) {
	body := `class EventFile:
    def __init__(self, name, fd):
        self.name = name
        self.fd = fd
        self.closed = False

    def fileno(self):
        return self.fd

    def close(self):
        self.closed = True


class FakeProc:
    def __init__(self):
        self.pid = 77
        self.returncode = None
        self.waits = 0
        self.stdin = EventFile("stdin", 10)
        self.stdout = EventFile("stdout", 11)
        self.stderr = EventFile("stderr", 12)

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.waits += 1
        return 0


class FakeSelector:
    def __init__(self):
        self.registered = []
        self.closed = False

    def register(self, fileobj, events, data):
        if data == "stdout":
            raise RuntimeError("register failed")
        self.registered.append(fileobj)

    def unregister(self, fileobj):
        self.registered.remove(fileobj)

    def close(self):
        self.closed = True


selector = FakeSelector()
proc = FakeProc()


def fake_killpg(pid, sig):
    proc.returncode = 0


assert probe(Kernel()) is None
kernel = Kernel()
m.DescendantBackend = lambda: kernel
original_popen = m.subprocess.Popen
original_killpg = m.os.killpg
original_selector = m.selectors.DefaultSelector
original_set_blocking = m.os.set_blocking
try:
    m.subprocess.Popen = lambda *args, **kwargs: proc
    m.os.killpg = fake_killpg
    m.os.set_blocking = lambda fd, flag: None
    m.selectors.DefaultSelector = lambda: selector
    result = m.run_command((m.OPENSSL, "version"))
finally:
    m.subprocess.Popen = original_popen
    m.os.killpg = original_killpg
    m.selectors.DefaultSelector = original_selector
    m.os.set_blocking = original_set_blocking
expect(
    "registration failure is runtime failure",
    result.returncode == 125 and result.runtime_failed,
    result,
)
expect(
    "registration failure closes streams",
    proc.stdin.closed is True and selector.closed is True,
    (proc.stdin.closed, selector.closed),
)
expect(
    "registration failure unregisters streams",
    selector.registered == [],
    selector.registered,
)
print("ok")
`
	HealthcheckTLSRemoteRulesRunDescendantPython(t, body)
}

func TestHealthcheckTLSRemoteRulesSuperviseRegistersStreamDirections(t *testing.T) {
	body := `class SetupBackend:
    def parent_death_request(self):
        return lambda: 0


class FakeFile:
    def __init__(self, name, fd):
        self.name = name
        self.fd = fd
        self.closed = False

    def fileno(self):
        return self.fd

    def close(self):
        self.closed = True


class FakeProc:
    def __init__(self):
        self.pid = 88
        self.returncode = None
        self.stdin = FakeFile("stdin", 20)
        self.stdout = FakeFile("stdout", 21)
        self.stderr = FakeFile("stderr", 22)

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        return 0


class FakeSelector:
    def __init__(self):
        self.registers = []
        self.files = {}

    def register(self, fileobj, events, data):
        self.registers.append((data, events))
        self.files[fileobj.fileno()] = fileobj

    def unregister(self, fileobj):
        self.files.pop(fileobj.fileno(), None)

    def select(self, timeout):
        proc.returncode = 0
        return []

    def close(self):
        pass


proc = FakeProc()
selector = FakeSelector()
blocking = []
original_backend = m.DescendantBackend
original_popen = m.subprocess.Popen
original_selector = m.selectors.DefaultSelector
original_set_blocking = m.os.set_blocking
original_read = m.os.read
try:
    m.DescendantBackend = lambda: SetupBackend()
    m.subprocess.Popen = lambda *args, **kwargs: proc
    m.selectors.DefaultSelector = lambda: selector
    m.os.set_blocking = lambda fd, flag: blocking.append((fd, flag))
    m.os.read = lambda fd, size: b""
    spawned = []
    result = m.supervise_fixed_child((m.OPENSSL, "version"), b"", spawned)
finally:
    m.DescendantBackend = original_backend
    m.subprocess.Popen = original_popen
    m.selectors.DefaultSelector = original_selector
    m.os.set_blocking = original_set_blocking
    m.os.read = original_read
expect("supervise returns zero", result.returncode == 0, result)
expect(
    "all streams nonblocking",
    all(flag is False for fd, flag in blocking) and len(blocking) == 3,
    blocking,
)
expected = [
    ("stdin", selectors.EVENT_WRITE),
    ("stdout", selectors.EVENT_READ),
    ("stderr", selectors.EVENT_READ),
]
expect("stream selector directions", selector.registers == expected, selector.registers)
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesSuperviseReadsAllOutputBeforeNormalCompletion(t *testing.T) {
	body := `class SetupBackend:
    def parent_death_request(self):
        return lambda: 0


class FakeFile:
    def __init__(self, name, fd):
        self.name = name
        self.fd = fd
        self.closed = False

    def fileno(self):
        return self.fd

    def close(self):
        self.closed = True


class FakeProc:
    def __init__(self):
        self.pid = 89
        self.returncode = 0
        self.stdout_reads = 0
        self.stdin = FakeFile("stdin", 30)
        self.stdout = FakeFile("stdout", 31)
        self.stderr = FakeFile("stderr", 32)

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        return 0


class Key:
    def __init__(self, fileobj, data):
        self.fileobj = fileobj
        self.data = data


class FakeSelector:
    def __init__(self):
        self.batches = [
            [(Key(proc.stderr, "stderr"), None)],
            [(Key(proc.stdout, "stdout"), None)],
            [(Key(proc.stdout, "stdout"), None)],
        ]

    def register(self, fileobj, events, data):
        pass

    def unregister(self, fileobj):
        pass

    def select(self, timeout):
        if not self.batches:
            raise AssertionError("unexpected extra select")
        return self.batches.pop(0)

    def close(self):
        pass


proc = FakeProc()
selector = FakeSelector()
files = {31: proc.stdout, 32: proc.stderr}


def fake_read(fd, size):
    fileobj = files[fd]
    if fileobj.name == "stderr":
        return b""
    proc.stdout_reads += 1
    if proc.stdout_reads == 1:
        return b"out"
    return b""


original_backend = m.DescendantBackend
original_popen = m.subprocess.Popen
original_selector = m.selectors.DefaultSelector
original_set_blocking = m.os.set_blocking
original_read = m.os.read
try:
    m.DescendantBackend = lambda: SetupBackend()
    m.subprocess.Popen = lambda *args, **kwargs: proc
    m.selectors.DefaultSelector = lambda: selector
    m.os.set_blocking = lambda fd, flag: None
    m.os.read = fake_read
    spawned = []
    result = m.supervise_fixed_child((m.OPENSSL, "version"), b"", spawned)
finally:
    m.DescendantBackend = original_backend
    m.subprocess.Popen = original_popen
    m.selectors.DefaultSelector = original_selector
    m.os.set_blocking = original_set_blocking
    m.os.read = original_read
expect(
    "normal completion keeps all stdout",
    result.stdout == b"out" and result.stderr == b"",
    result,
)
expect("normal completion closes stdin", proc.stdin.closed is True, proc.stdin.closed)
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesSuperviseTerminatesChildOnIncompleteLoop(t *testing.T) {
	body := `class SetupBackend:
    def parent_death_request(self):
        return lambda: 0


class FakeFile:
    def __init__(self, fd):
        self.fd = fd

    def fileno(self):
        return self.fd

    def close(self):
        pass


class FakeProc:
    def __init__(self):
        self.pid = 90
        self.returncode = None
        self.waits = 0
        self.stdin = None
        self.stdout = FakeFile(41)
        self.stderr = FakeFile(42)

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.waits += 1
        if self.returncode is None:
            raise subprocess.TimeoutExpired("fake", timeout)
        return self.returncode


class InterruptSelector:
    def register(self, fileobj, events, data):
        pass

    def unregister(self, fileobj):
        pass

    def select(self, timeout):
        raise KeyboardInterrupt()

    def close(self):
        pass


proc = FakeProc()
signals = []


def fake_killpg(pid, sig):
    signals.append((pid, sig))
    proc.returncode = 0


original_backend = m.DescendantBackend
original_popen = m.subprocess.Popen
original_selector = m.selectors.DefaultSelector
original_set_blocking = m.os.set_blocking
original_killpg = m.os.killpg
try:
    m.DescendantBackend = lambda: SetupBackend()
    m.subprocess.Popen = lambda *args, **kwargs: proc
    m.selectors.DefaultSelector = lambda: InterruptSelector()
    m.os.set_blocking = lambda fd, flag: None
    m.os.killpg = fake_killpg
    spawned = []
    try:
        m.supervise_fixed_child((m.OPENSSL, "version"), None, spawned)
    except KeyboardInterrupt:
        pass
    else:
        raise AssertionError("KeyboardInterrupt was swallowed")
finally:
    m.DescendantBackend = original_backend
    m.subprocess.Popen = original_popen
    m.selectors.DefaultSelector = original_selector
    m.os.set_blocking = original_set_blocking
    m.os.killpg = original_killpg
expect("incomplete loop terminates child", signals == [(90, signal.SIGTERM)], signals)
expect("incomplete loop reaps child", proc.waits == 1, proc.waits)
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesDirectFileShaHashesOnlyFixedFilesWithinTheBound(t *testing.T) {
	body := `with tempfile.TemporaryDirectory() as tmp:
    paths = m.Paths(
        os.path.join(tmp, "cert"), os.path.join(tmp, "key"), os.path.join(tmp, "ca")
    )
    pathlib.Path(paths.cert).write_bytes(b"certificate")
    pathlib.Path(paths.key).write_bytes(b"key")
    pathlib.Path(paths.ca).write_bytes(b"ca")
    expect(
        "certificate hash",
        m.direct_file_sha256(paths.cert, paths=paths)
        == hashlib.sha256(b"certificate").hexdigest(),
        "cert",
    )
    expect(
        "key hash",
        m.direct_file_sha256(paths.key, paths=paths)
        == hashlib.sha256(b"key").hexdigest(),
        "key",
    )
    expect(
        "ca hash",
        m.direct_file_sha256(paths.ca, paths=paths)
        == hashlib.sha256(b"ca").hexdigest(),
        "ca",
    )
    expect(
        "outside path refused",
        m.direct_file_sha256(os.path.join(tmp, "other"), paths=paths) is None,
        "other",
    )
    expect(
        "missing path refused",
        m.direct_file_sha256(os.path.join(tmp, "missing"), paths=paths) is None,
        "missing",
    )
    os.mkdir(os.path.join(tmp, "missing-dir"))
    refuse_none(
        "directory path",
        m.direct_file_sha256(os.path.join(tmp, "missing-dir"), paths=paths),
    )
    missing_paths = m.Paths(
        os.path.join(tmp, "absent-cert"), paths.key, paths.ca
    )
    expect(
        "fixed missing stat refusal",
        m.direct_file_sha256(missing_paths.cert, paths=missing_paths) is None,
        "fixed missing",
    )
    directory_paths = m.Paths(
        os.path.join(tmp, "missing-dir"), paths.key, paths.ca
    )
    refuse_none(
        "fixed directory read refusal",
        m.direct_file_sha256(directory_paths.cert, paths=directory_paths),
    )
    pathlib.Path(paths.cert).write_bytes(b"x" * 1048576)
    expect(
        "exact file bound hashed",
        m.direct_file_sha256(paths.cert, paths=paths)
        == hashlib.sha256(b"x" * 1048576).hexdigest(),
        "exact",
    )
    pathlib.Path(paths.cert).write_bytes(b"x" * 1048577)
    expect(
        "over file bound refused",
        m.direct_file_sha256(paths.cert, paths=paths) is None,
        "over",
    )


class GrowingStat:
    st_size = 0


class GrowingHandle:
    def __init__(self, data):
        self.data = data
        self.offset = 0

    def read(self, size):
        chunk = self.data[self.offset : self.offset + size]
        self.offset += len(chunk)
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False


grow_size = [m.MAX_FIXED_TLS_FILE_BYTES + 1]


class GrowingPath:
    def __init__(self, path):
        self.path = path

    def stat(self):
        return GrowingStat()

    def open(self, mode):
        return GrowingHandle(b"x" * grow_size[0])


original_path = m.Path
m.Path = GrowingPath
try:
    expect(
        "growing file bound refused",
        m.direct_file_sha256(paths.cert, paths=paths) is None,
        "growing",
    )
    grow_size[0] = m.MAX_FIXED_TLS_FILE_BYTES
    expect(
        "growing exact bound hashed",
        m.direct_file_sha256(paths.cert, paths=paths) is not None,
        "growing exact",
    )
finally:
    m.Path = original_path
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesDirectStatLabelChecksEveryGroupAndOtherBit(t *testing.T) {
	body := `with tempfile.TemporaryDirectory() as tmp:
    path = os.path.join(tmp, "cert")
    pathlib.Path(path).write_bytes(b"x")
    modes = [
        (0o600, "owner_only_or_root_controlled"),
        (0o700, "owner_only_or_root_controlled"),
        (0o640, "readable_by_group_or_other"),
        (0o620, "readable_by_group_or_other"),
        (0o610, "readable_by_group_or_other"),
        (0o604, "readable_by_group_or_other"),
        (0o602, "readable_by_group_or_other"),
        (0o601, "readable_by_group_or_other"),
    ]
    for mode, expected in modes:
        os.chmod(path, mode)
        got = m.direct_stat_label(path)
        expect("mode %o" % mode, got == expected, (got, expected))
    expect(
        "missing path unavailable",
        m.direct_stat_label(os.path.join(tmp, "missing")) == "unavailable",
        "missing",
    )
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesSudoAllowlistIsTheFixedClosedSet(t *testing.T) {
	body := `paths = m.Paths("/cert-placeholder", "/key-placeholder", "/ca-placeholder")
expected = {
    ("/usr/bin/openssl", "x509", "-in", paths.cert, "-noout", "-dates"),
    (
        "/usr/bin/openssl",
        "x509",
        "-in",
        paths.cert,
        "-noout",
        "-fingerprint",
        "-sha256",
    ),
    ("/usr/bin/openssl", "x509", "-in", paths.cert, "-pubkey", "-noout"),
    (
        "/usr/bin/openssl",
        "x509",
        "-in",
        paths.cert,
        "-noout",
        "-subject",
        "-issuer",
        "-nameopt",
        "RFC2253",
    ),
    ("/usr/bin/openssl", "x509", "-in", paths.cert, "-outform", "DER"),
    ("/usr/bin/openssl", "verify", "-CAfile", paths.ca, paths.cert),
    ("/usr/bin/openssl", "pkey", "-in", paths.key, "-pubout", "-outform", "DER"),
    ("/usr/bin/sha256sum", paths.cert),
    ("/usr/bin/stat", "-c", "%a:%u:%g:%F", paths.cert),
    ("/usr/bin/stat", "-c", "%a:%u:%g:%F", paths.key),
    ("/usr/bin/stat", "-c", "%a:%u:%g:%F", paths.ca),
}
got = m.sudo_allowlist(paths)
expect("closed allowlist", got == expected, got)
defaults = m.Paths()
expect(
    "default cert path",
    defaults.cert == "/etc/execution-substrate/tls/operator-client-cert.pem",
    defaults.cert,
)
expect(
    "default key path",
    defaults.key == "/etc/execution-substrate/tls/operator-client-key.pem",
    defaults.key,
)
expect(
    "default ca path",
    defaults.ca == "/etc/execution-substrate/es-tls/server-client-ca.pem",
    defaults.ca,
)
expect(
    "expected uri label", m.EXPECTED_URI_LABEL == "operator/local", m.EXPECTED_URI_LABEL
)
expect(
    "fixed executables",
    (m.OPENSSL, m.SHA256SUM, m.STAT, m.SUDO)
    == ("/usr/bin/openssl", "/usr/bin/sha256sum", "/usr/bin/stat", "/usr/bin/sudo"),
    (m.OPENSSL, m.SHA256SUM, m.STAT, m.SUDO),
)
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesRunFixedBoundsAndPrivilegeFallback(t *testing.T) {
	body := `class Runner:
    def __init__(self, results):
        self.results = list(results)
        self.calls = []

    def __call__(self, args, input_bytes):
        self.calls.append((tuple(args), input_bytes))
        if not self.results:
            raise AssertionError("unexpected runner call")
        return self.results.pop(0)


with tempfile.TemporaryDirectory() as tmp:
    paths = m.Paths(
        os.path.join(tmp, "cert"), os.path.join(tmp, "key"), os.path.join(tmp, "ca")
    )
    dates = (m.OPENSSL, "x509", "-in", paths.cert, "-noout", "-dates")
    der = (m.OPENSSL, "x509", "-in", paths.cert, "-outform", "DER")

    runner = Runner([m.CommandResult(0, b"ok")])
    result = m.run_fixed(dates, paths=paths, runner=runner)
    expect(
        "direct success",
        result.ok
        and result.stdout == b"ok"
        and result.fixed_sudo_used is False
        and result.noninteractive_auth_required is False,
        result,
    )

    runner = Runner([])
    result = m.run_fixed(dates, paths=paths, runner=runner, input_bytes=b"x" * 65537)
    expect(
        "oversized input refused",
        result.unavailable is True and result.ok is False and runner.calls == [],
        result,
    )
    runner = Runner([m.CommandResult(0, b"ok")])
    result = m.run_fixed(dates, paths=paths, runner=runner, input_bytes=b"x" * 65536)
    expect("exact input accepted", result.ok is True and len(runner.calls) == 1, result)

    runner = Runner([m.CommandResult(0, b"bad", timed_out=True)])
    result = m.run_fixed(dates, paths=paths, runner=runner)
    expect(
        "direct timeout unavailable",
        result.unavailable is True and result.ok is False and result.stdout == b"",
        result,
    )
    runner = Runner([m.CommandResult(0, b"bad", overflow=True)])
    result = m.run_fixed(dates, paths=paths, runner=runner)
    expect(
        "direct overflow unavailable",
        result.unavailable is True and result.ok is False and result.stdout == b"",
        result,
    )

    runner = Runner([m.CommandResult(127, b"bad")])
    result = m.run_fixed(dates, paths=paths, runner=runner)
    expect(
        "direct unavailable code",
        result.unavailable is True and result.ok is False and len(runner.calls) == 1,
        result,
    )

    runner = Runner([m.CommandResult(1, b"denied"), m.CommandResult(0, b"sudo")])
    result = m.run_fixed(der, paths=paths, runner=runner, input_bytes=b"x")
    expect(
        "input bearing command never uses sudo",
        result.unavailable is True and len(runner.calls) == 1,
        (result, runner.calls),
    )

    runner = Runner([m.CommandResult(1, b"denied"), m.CommandResult(0, b"sudo")])
    result = m.run_fixed((m.OPENSSL, "version"), paths=paths, runner=runner)
    expect(
        "unlisted command never uses sudo",
        result.unavailable is True and len(runner.calls) == 1,
        (result, runner.calls),
    )

    runner = Runner([m.CommandResult(1, b"denied"), m.CommandResult(0, b"dates")])
    result = m.run_fixed(dates, paths=paths, runner=runner)
    expect(
        "sudo success flags",
        result.ok
        and result.stdout == b"dates"
        and result.fixed_sudo_used is True
        and result.noninteractive_auth_required is False,
        result,
    )
    expect(
        "sudo argv has -n",
        runner.calls[1] == ((m.SUDO, "-n") + dates, None),
        runner.calls,
    )

    for label, sudo_result in [
        ("sudo timeout", m.CommandResult(0, b"bad", timed_out=True)),
        ("sudo overflow", m.CommandResult(0, b"bad", overflow=True)),
    ]:
        runner = Runner([m.CommandResult(1, b"denied"), sudo_result])
        result = m.run_fixed(dates, paths=paths, runner=runner)
        expect(
            label,
            result.unavailable is True and result.ok is False and result.stdout == b"",
            result,
        )

    runner = Runner([m.CommandResult(1, b"denied"), m.CommandResult(127, b"missing")])
    result = m.run_fixed(dates, paths=paths, runner=runner)
    expect(
        "sudo unavailable",
        result.unavailable is True and result.noninteractive_auth_required is False,
        result,
    )

    runner = Runner([m.CommandResult(1, b"denied"), m.CommandResult(1, b"password")])
    result = m.run_fixed(dates, paths=paths, runner=runner)
    expect(
        "sudo refusal auth required",
        result.noninteractive_auth_required is True
        and result.unavailable is False
        and result.ok is False
        and result.stdout == b"",
        result,
    )
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesSha256SumOperationAndParser(t *testing.T) {
	body := `class Runner:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def __call__(self, args, input_bytes):
        self.calls.append((tuple(args), input_bytes))
        return self.result


with tempfile.TemporaryDirectory() as tmp:
    paths = m.Paths(
        os.path.join(tmp, "cert"), os.path.join(tmp, "key"), os.path.join(tmp, "ca")
    )
    pathlib.Path(paths.cert).write_bytes(b"certificate")
    digest = hashlib.sha256(b"certificate").hexdigest()
    runner = Runner(m.CommandResult(125, b"", runtime_failed=True))
    result = m.sha256sum_operation(paths.cert, paths=paths, runner=runner)
    expect(
        "direct hash output has newline",
        result.ok and result.stdout == (digest + "\n").encode("ascii"),
        result,
    )
    expect("direct hash avoids runner", runner.calls == [], runner.calls)
    runner = Runner(m.CommandResult(0, ("b" * 64 + "  file\n").encode("ascii")))
    result = m.sha256sum_operation(
        os.path.join(tmp, "missing"), paths=paths, runner=runner
    )
    expect(
        "missing file falls back to sha256sum",
        result.ok and result.stdout == ("b" * 64 + "  file\n").encode("ascii"),
        result,
    )
    expect(
        "fallback command fixed",
        runner.calls == [((m.SHA256SUM, os.path.join(tmp, "missing")), None)],
        runner.calls,
    )

assert m.parse_sha256sum((b"a" * 64 + b"  file\n")) == "a" * 64
assert m.parse_sha256sum((b"x" + b"a" * 64 + b"\n")) is None
assert m.parse_sha256sum((b"A" * 64 + b"\n")) is None
assert m.parse_sha256sum(b"x" * 64 + b"\n") is None
assert m.parse_sha256sum(b"a" * 64 + b"  " + b"b" * 64 + b"\n") == "a" * 64
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesOpenSSLDateAndFingerprintParsers(t *testing.T) {
	body := `assert m.parse_openssl_date("Jan  1 00:00:00 2026 GMT") == "2026-01-01T00:00:00Z"
assert (
    m.parse_openssl_date("notBefore=Jan  1 00:00:00 2026 GMT") == "2026-01-01T00:00:00Z"
)
assert m.parse_openssl_date("Jan  1 00:00:00 2026") == "2026-01-01T00:00:00Z"
assert m.parse_openssl_date("Thu, 01 Jan 2026 02:00:00 +0200") == "2026-01-01T00:00:00Z"
assert m.parse_openssl_date("notBefore=a=Jan  1 00:00:00 2026 GMT") is None
assert m.parse_openssl_date("not a date") is None

normal = b"notBefore=Jan  1 00:00:00 2026 GMT\nnotAfter=Jan  1 00:00:00 2027 GMT\n"
assert m.parse_dates(normal) == ("2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z")
prefixed = b"x notBefore=Jan  1 00:00:00 2026 GMT\nnotAfter=Jan  1 00:00:00 2027 GMT\n"
expect(
    "prefixed date ignored",
    m.parse_dates(prefixed) == (None, "2027-01-01T00:00:00Z"),
    m.parse_dates(prefixed),
)
noisy = b"notBefore=Jan  1 00:00:00 2026 GMT\n\xff\nnotAfter=Jan  1 00:00:00 2027 GMT\n"
expect(
    "non utf8 date line ignored",
    m.parse_dates(noisy) == ("2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z"),
    m.parse_dates(noisy),
)

fp = ("sha256 Fingerprint=" + "AA:" * 31 + "AA").encode("ascii")
assert m.parse_fingerprint(fp) == "a" * 64
assert m.parse_fingerprint(b"no equals here") is None
assert (
    m.parse_fingerprint(
        ("sha256 Fingerprint=" + "a" * 64 + " trailing").encode("ascii")
    )
    is None
)
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesControlAndRFC2253Parsers(t *testing.T) {
	body := `assert m.contains_control("a\tb\nc") is False
assert m.contains_control("a\x01b") is True
assert m.contains_control("a\x7fb") is True
assert m.split_rfc2253_components("OU=ops,CN=client.operator") == [
    "OU=ops",
    "CN=client.operator",
]
assert m.split_rfc2253_components("CN=x\\") is None
assert m.split_rfc2253_components("CN") is None
assert m.split_rfc2253_components("CN=a\\,b,OU=ops") == ["CN=a\\,b", "OU=ops"]
assert m.rfc2253_component_values("CN", "CN") is None
assert m.rfc2253_component_values("CN=client.operator=evil", "CN") == [
    "client.operator=evil"
]
assert m.rfc2253_component_values("CN = client.operator ", "CN") == ["client.operator"]
assert m.rfc2253_component_values("OU=ops,CN=client.operator,CN=second", "CN") == [
    "client.operator",
    "second",
]
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesSuperviseChunksInputAndHandlesBackpressure(t *testing.T) {
	body := `class SetupBackend:
    def parent_death_request(self):
        return lambda: 0


class FakeFile:
    def __init__(self, name, fd):
        self.name = name
        self.fd = fd
        self.closed = False

    def fileno(self):
        return self.fd

    def close(self):
        self.closed = True


class FakeProc:
    def __init__(self):
        self.pid = 91
        self.returncode = 0
        self.stdin = FakeFile("stdin", 50)
        self.stdout = FakeFile("stdout", 51)
        self.stderr = FakeFile("stderr", 52)

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        return 0


class Key:
    def __init__(self, fileobj, data):
        self.fileobj = fileobj
        self.data = data


class FakeSelector:
    def __init__(self, mode):
        self.mode = mode
        self.calls = 0
        self.closed = False

    def register(self, fileobj, events, data):
        pass

    def unregister(self, fileobj):
        pass

    def select(self, timeout):
        self.calls += 1
        if self.mode == "chunks":
            if not proc.stdin.closed:
                return [(Key(proc.stdin, "stdin"), None)]
            return [
                (Key(proc.stdout, "stdout"), None),
                (Key(proc.stderr, "stderr"), None),
            ]
        if self.calls == 1:
            return [
                (Key(proc.stdin, "stdin"), None),
                (Key(proc.stdout, "stdout"), None),
            ]
        if not proc.stdout_read:
            raise AssertionError("stdout event was skipped")
        return [
            (Key(proc.stdin, "stdin"), None),
            (Key(proc.stdout, "stdout"), None),
            (Key(proc.stderr, "stderr"), None),
        ]

    def close(self):
        self.closed = True


def run_case(mode, payload):
    global proc
    proc = FakeProc()
    proc.stdout_read = False
    selector = FakeSelector(mode)
    files = {50: proc.stdin, 51: proc.stdout, 52: proc.stderr}
    writes = []
    written = []
    first_block = [True]

    def fake_write(fd, data):
        writes.append(len(data))
        if mode == "backpressure" and first_block[0]:
            first_block[0] = False
            raise BlockingIOError(errno.EAGAIN, "again")
        written.append(data)
        return len(data)

    def fake_read(fd, size):
        fileobj = files[fd]
        if fileobj.name == "stdout":
            if mode == "chunks":
                return b""
            if not proc.stdout_read:
                proc.stdout_read = True
                return b"out"
            return b""
        return b""

    original_backend = m.DescendantBackend
    original_popen = m.subprocess.Popen
    original_selector = m.selectors.DefaultSelector
    original_set_blocking = m.os.set_blocking
    original_read = m.os.read
    original_write = m.os.write
    try:
        m.DescendantBackend = lambda: SetupBackend()
        m.subprocess.Popen = lambda *args, **kwargs: proc
        m.selectors.DefaultSelector = lambda: selector
        m.os.set_blocking = lambda fd, flag: None
        m.os.read = fake_read
        m.os.write = fake_write
        spawned = []
        result = m.supervise_fixed_child((m.OPENSSL, "version"), payload, spawned)
    finally:
        m.DescendantBackend = original_backend
        m.subprocess.Popen = original_popen
        m.selectors.DefaultSelector = original_selector
        m.os.set_blocking = original_set_blocking
        m.os.read = original_read
        m.os.write = original_write
    return result, writes, b"".join(written)


payload = b"x" * 20000
result, writes, sent = run_case("chunks", payload)
expect("chunked write success", result.returncode == 0, result)
expect("first chunk is 16384 bytes", writes == [16384, 3616], writes)
expect("all input delivered", sent == payload, len(sent))
payload = b"abc"
result, writes, sent = run_case("backpressure", payload)
expect(
    "backpressure command succeeds",
    result.returncode == 0 and result.stdout == b"out",
    result,
)
expect(
    "backpressure retried input", sent == payload and writes == [3, 3], (writes, sent)
)
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

var (
	HealthcheckTLSRemoteRulesSANOID              = []byte{0x55, 0x1d, 0x11}
	HealthcheckTLSRemoteRulesBasicConstraintsOID = []byte{0x55, 0x1d, 0x13}
	HealthcheckTLSRemoteRulesKeyUsageOID         = []byte{0x55, 0x1d, 0x0f}
	HealthcheckTLSRemoteRulesExtKeyUsageOID      = []byte{0x55, 0x1d, 0x25}
	HealthcheckTLSRemoteRulesClientAuthOID       = []byte{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02}
	HealthcheckTLSRemoteRulesAnyUsageOID         = []byte{0x55, 0x1d, 0x25, 0x00}
)

func HealthcheckTLSRemoteRulesDER(tag byte, content []byte) []byte {
	length := len(content)
	var encoded []byte
	if length < 0x80 {
		encoded = append([]byte{byte(length)}, content...)
	} else {
		var octets []byte
		remaining := length
		for remaining > 0 {
			octets = append([]byte{byte(remaining)}, octets...)
			remaining >>= 8
		}
		encoded = append([]byte{0x80 | byte(len(octets))}, octets...)
		encoded = append(encoded, content...)
	}
	out := []byte{tag}
	return append(out, encoded...)
}

func HealthcheckTLSRemoteRulesExtension(oid []byte, value []byte, critical []byte) []byte {
	body := append([]byte{}, HealthcheckTLSRemoteRulesDER(0x06, oid)...)
	if critical != nil {
		body = append(body, HealthcheckTLSRemoteRulesDER(0x01, critical)...)
	}
	body = append(body, HealthcheckTLSRemoteRulesDER(0x04, value)...)
	return HealthcheckTLSRemoteRulesDER(0x30, body)
}

func HealthcheckTLSRemoteRulesGeneralName(tag byte, content []byte) []byte {
	return HealthcheckTLSRemoteRulesDER(tag, content)
}

func HealthcheckTLSRemoteRulesSAN(names ...[]byte) []byte {
	body := []byte{}
	for _, name := range names {
		body = append(body, name...)
	}
	return HealthcheckTLSRemoteRulesExtension(HealthcheckTLSRemoteRulesSANOID, HealthcheckTLSRemoteRulesDER(0x30, body), nil)
}

func HealthcheckTLSRemoteRulesBasicConstraints(fields []byte, critical []byte) []byte {
	return HealthcheckTLSRemoteRulesExtension(HealthcheckTLSRemoteRulesBasicConstraintsOID, HealthcheckTLSRemoteRulesDER(0x30, fields), critical)
}

func HealthcheckTLSRemoteRulesKeyUsage(bits []byte) []byte {
	return HealthcheckTLSRemoteRulesExtension(HealthcheckTLSRemoteRulesKeyUsageOID, HealthcheckTLSRemoteRulesDER(0x03, bits), nil)
}

func HealthcheckTLSRemoteRulesExtendedKeyUsage(oids ...[]byte) []byte {
	body := []byte{}
	for _, oid := range oids {
		body = append(body, HealthcheckTLSRemoteRulesDER(0x06, oid)...)
	}
	return HealthcheckTLSRemoteRulesExtension(HealthcheckTLSRemoteRulesExtKeyUsageOID, HealthcheckTLSRemoteRulesDER(0x30, body), nil)
}

func HealthcheckTLSRemoteRulesCertificate(extensions ...[]byte) []byte {
	version := HealthcheckTLSRemoteRulesDER(0xA0, HealthcheckTLSRemoteRulesDER(0x02, []byte{0x02}))
	oid := HealthcheckTLSRemoteRulesDER(0x06, []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b})
	algorithm := HealthcheckTLSRemoteRulesDER(0x30, append(oid, HealthcheckTLSRemoteRulesDER(0x05, nil)...))
	commonName := HealthcheckTLSRemoteRulesDER(0x06, []byte{0x55, 0x04, 0x03})
	attribute := HealthcheckTLSRemoteRulesDER(0x30, append(commonName, HealthcheckTLSRemoteRulesDER(0x0c, []byte("client.operator"))...))
	name := HealthcheckTLSRemoteRulesDER(0x30, HealthcheckTLSRemoteRulesDER(0x31, attribute))
	validity := HealthcheckTLSRemoteRulesDER(0x30, append(
		HealthcheckTLSRemoteRulesDER(0x17, []byte("260101000000Z")),
		HealthcheckTLSRemoteRulesDER(0x17, []byte("270101000000Z"))...,
	))
	spki := HealthcheckTLSRemoteRulesDER(0x30, append(append([]byte{}, algorithm...), HealthcheckTLSRemoteRulesDER(0x03, []byte{0x00, 0x01})...))
	tbsBody := append([]byte{}, version...)
	tbsBody = append(tbsBody, HealthcheckTLSRemoteRulesDER(0x02, []byte{0x01})...)
	tbsBody = append(tbsBody, algorithm...)
	tbsBody = append(tbsBody, name...)
	tbsBody = append(tbsBody, validity...)
	tbsBody = append(tbsBody, name...)
	tbsBody = append(tbsBody, spki...)
	if len(extensions) > 0 {
		body := []byte{}
		for _, extension := range extensions {
			body = append(body, extension...)
		}
		block := HealthcheckTLSRemoteRulesDER(0xA3, HealthcheckTLSRemoteRulesDER(0x30, body))
		tbsBody = append(tbsBody, block...)
	}
	tbs := HealthcheckTLSRemoteRulesDER(0x30, tbsBody)
	signature := HealthcheckTLSRemoteRulesDER(0x03, []byte{0x00, 0x73, 0x69, 0x67})
	body := append([]byte{}, tbs...)
	body = append(body, algorithm...)
	body = append(body, signature...)
	return HealthcheckTLSRemoteRulesDER(0x30, body)
}

const HealthcheckTLSRemoteRulesCollectPrelude = `VALID_DER = pathlib.Path(%q).read_bytes()
WRONG_URI_DER = pathlib.Path(%q).read_bytes()
NOW = dt.datetime(2026, 7, 27, tzinfo=dt.timezone.utc)
CERT_BYTES = b"certificate-bytes"
CERT_HASH = hashlib.sha256(CERT_BYTES).hexdigest()
FP = "a" * 64
SHARED_PUBLIC = hashlib.sha256(b"shared-public-der").hexdigest()
DIFFERENT_PUBLIC = hashlib.sha256(b"different-public-der").hexdigest()
ISSUER_DIGEST = hashlib.sha256(b"CN=operator-ca").hexdigest()


class CollectRunner:
    def __init__(self, overrides=None, sudo_op=None, auth_op=None):
        self.overrides = overrides or {}
        self.sudo_op = sudo_op
        self.auth_op = auth_op
        self.calls = []

    def __call__(self, args, input_bytes=None):
        args = tuple(args)
        self.calls.append((args, input_bytes))
        via_sudo = args[0] == m.SUDO
        actual = args[2:] if via_sudo else args
        op = self.op_of(actual)
        if self.auth_op == op:
            return m.CommandResult(1, b"denied")
        if self.sudo_op == op:
            if not via_sudo:
                return m.CommandResult(1, b"denied")
            return self.success(op)
        if via_sudo:
            raise AssertionError("unexpected sudo call for " + op)
        if op in self.overrides:
            result = self.overrides[op]
            return result(actual, input_bytes) if callable(result) else result
        return self.success(op)

    def op_of(self, args):
        if args[0] == m.SHA256SUM:
            return "sha256sum"
        if args[0] == m.OPENSSL:
            if args[1] == "verify":
                return "trust"
            if args[1] == "pkey":
                return "cert_pubkey_der" if "-pubin" in args else "key_pubkey"
            if args[1] == "x509":
                if "-dates" in args:
                    return "dates"
                if "-fingerprint" in args:
                    return "fingerprint"
                if "-pubkey" in args:
                    return "cert_pubkey"
                if "-subject" in args:
                    return "subject"
                if "-outform" in args and "DER" in args:
                    return "identity"
        raise AssertionError("unknown command " + repr(args))

    def success(self, op):
        if op == "sha256sum":
            return m.CommandResult(0, (CERT_HASH + "  cert\n").encode("ascii"))
        if op == "dates":
            return m.CommandResult(
                0,
                b"notBefore=Jan  1 00:00:00 2026 GMT\nnotAfter=Jan  1 00:00:00 2027 GMT\n",
            )
        if op == "fingerprint":
            return m.CommandResult(
                0,
                ("sha256 Fingerprint=" + ":".join(["AA"] * 32) + "\n").encode("ascii"),
            )
        if op == "cert_pubkey":
            return m.CommandResult(0, b"public-key-text")
        if op == "cert_pubkey_der":
            return m.CommandResult(0, b"shared-public-der")
        if op == "key_pubkey":
            return m.CommandResult(0, b"shared-public-der")
        if op == "subject":
            return m.CommandResult(
                0, b"subject=CN=client.operator\nissuer=CN=operator-ca\n"
            )
        if op == "identity":
            return m.CommandResult(0, VALID_DER)
        if op == "trust":
            return m.CommandResult(0, b"ok\n")
        raise AssertionError("unknown operation " + op)


def run_collect(
    runner,
    cert_present=True,
    now_value=NOW,
    cert_mode=0o600,
    key_mode=0o600,
    ca_mode=0o600,
):
    with tempfile.TemporaryDirectory() as tmp:
        cert = os.path.join(tmp, "cert")
        key = os.path.join(tmp, "key")
        ca = os.path.join(tmp, "ca")
        if cert_present:
            pathlib.Path(cert).write_bytes(CERT_BYTES)
            os.chmod(cert, cert_mode)
        pathlib.Path(key).write_bytes(b"key-bytes")
        pathlib.Path(ca).write_bytes(b"ca-bytes")
        os.chmod(key, key_mode)
        os.chmod(ca, ca_mode)
        paths = m.Paths(cert, key, ca)
        return m.collect_status(paths=paths, runner=runner, now=lambda: now_value)


def accept_op_result(payload, op):
    expect(
        op + " sudo flag",
        payload["auth_posture"]["fixed_sudo_used"] is True,
        payload["auth_posture"],
    )
    expect(
        op + " auth flag",
        payload["auth_posture"]["noninteractive_auth_required"] is False,
        payload["auth_posture"],
    )
    expect(
        op + " direct read",
        payload["auth_posture"]["direct_read_succeeded"] is False,
        payload["auth_posture"],
    )


def refuse_op_result(payload, op):
    expect(
        op + " auth flag",
        payload["auth_posture"]["noninteractive_auth_required"] is True,
        payload["auth_posture"],
    )
    expect(
        op + " sudo flag",
        payload["auth_posture"]["fixed_sudo_used"] is False,
        payload["auth_posture"],
    )
    expect(
        op + " failure",
        payload["result"]["failure_class"] == "noninteractive_auth_required",
        payload["result"],
    )
    expect(
        op + " status",
        payload["result"]["status"] == "not_available"
        and payload["result"]["ok"] is False,
        payload["result"],
    )
    expect(
        op + " exit",
        payload["helper_exit_code"] == 1 and payload["status_available"] is False,
        payload,
    )
`

func HealthcheckTLSRemoteRulesRunCollectPython(t *testing.T, body string, validDER, wrongDER []byte) string {
	t.Helper()
	tmpDir := t.TempDir()
	validPath := filepath.Join(tmpDir, "valid.der")
	wrongPath := filepath.Join(tmpDir, "wrong.der")
	writeFile(t, validPath, validDER, 0o600)
	writeFile(t, wrongPath, wrongDER, 0o600)
	prelude := fmt.Sprintf(HealthcheckTLSRemoteRulesCollectPrelude, validPath, wrongPath)
	return HealthcheckTLSRemoteRulesRunPython(t, prelude+body)
}

func TestHealthcheckTLSRemoteRulesCollectStatusKeepsItsReportAndPrivilegePosture(t *testing.T) {
	expectedURI := "spiffe://execution.internal/operator/local"
	valid := HealthcheckTLSRemoteRulesCertificate(
		HealthcheckTLSRemoteRulesSAN(HealthcheckTLSRemoteRulesGeneralName(0x86, []byte(expectedURI))),
	)
	wrong := HealthcheckTLSRemoteRulesCertificate(
		HealthcheckTLSRemoteRulesSAN(HealthcheckTLSRemoteRulesGeneralName(0x86, []byte("spiffe://execution.internal/other"))),
	)
	body := `runner = CollectRunner()
payload = run_collect(runner)
expect(
    "valid result",
    payload["result"]
    == {
        "status": "pass",
        "ok": True,
        "summary_label": "remote_status_passed",
        "failure_class": None,
    },
    payload["result"],
)
expect(
    "valid exit",
    payload["helper_exit_code"] == 0 and payload["status_available"] is True,
    payload,
)
expect(
    "protocol version",
    payload["protocol_version"] == m.PROTOCOL_VERSION
    and payload["collector_sha256"] == "",
    payload,
)
cert = payload["certificate"]
expect(
    "certificate dates",
    cert["not_before"] == "2026-01-01T00:00:00Z"
    and cert["not_after"] == "2027-01-01T00:00:00Z",
    cert,
)
expect(
    "certificate flags",
    cert["expired"] is False
    and cert["not_yet_valid"] is False
    and cert["status"] == "pass"
    and cert["failure_class"] is None,
    cert,
)
expect(
    "certificate digests",
    cert["public_fingerprint_sha256"] == FP
    and cert["file_sha256"] == CERT_HASH
    and cert["public_key_sha256"] == SHARED_PUBLIC,
    cert,
)
expect(
    "certificate names",
    cert["subject_label"] == "client_operator"
    and cert["issuer_label"] == "issuer_present"
    and cert["issuer_digest_sha256"] == ISSUER_DIGEST,
    cert,
)
expect(
    "key pair report",
    payload["key_pair"]
    == {
        "status": "pass",
        "public_key_match": True,
        "cert_public_key_sha256": SHARED_PUBLIC,
        "key_public_key_sha256": SHARED_PUBLIC,
        "failure_class": None,
    },
    payload["key_pair"],
)
identity = payload["identity"]
expect(
    "identity report",
    identity
    == {
        "status": "pass",
        "expected_uri_label": "operator/local",
        "matches_expected": True,
        "legacy_operator_uri_present": False,
        "classification": "expected_operator_local_identity",
        "failure_class": None,
    },
    identity,
)
expect(
    "trust report",
    payload["trust_chain"]
    == {
        "status": "pass",
        "classification": "trusted_by_fixed_ca",
        "issuer_digest_sha256": ISSUER_DIGEST,
        "failure_class": None,
    },
    payload["trust_chain"],
)
auth = payload["auth_posture"]
expect(
    "auth posture",
    auth["fixed_sudo_used"] is False
    and auth["noninteractive_auth_required"] is False
    and auth["direct_read_succeeded"] is True
    and auth["sudo_prompt_allowed"] is False,
    auth,
)
redaction = payload["redaction"]
expect(
    "redaction all false",
    len(redaction) == 11 and all(value is False for value in redaction.values()),
    redaction,
)

original_geteuid = m.os.geteuid
try:
    m.os.geteuid = lambda: 0
    root_payload = run_collect(CollectRunner())
    expect(
        "root posture true",
        root_payload["auth_posture"]["runs_as_root"] is True,
        root_payload["auth_posture"],
    )
    m.os.geteuid = lambda: 1000
    user_payload = run_collect(CollectRunner())
    expect(
        "nonroot posture false",
        user_payload["auth_posture"]["runs_as_root"] is False,
        user_payload["auth_posture"],
    )
finally:
    m.os.geteuid = original_geteuid

before_payload = run_collect(
    CollectRunner(), now_value=dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
)
expect(
    "exact notBefore valid",
    before_payload["certificate"]["not_yet_valid"] is False
    and before_payload["result"]["ok"] is True,
    before_payload["certificate"],
)
after_payload = run_collect(
    CollectRunner(), now_value=dt.datetime(2027, 1, 1, tzinfo=dt.timezone.utc)
)
expect(
    "exact notAfter valid",
    after_payload["certificate"]["expired"] is False
    and after_payload["result"]["ok"] is True,
    after_payload["certificate"],
)

modes_payload = run_collect(
    CollectRunner(), cert_mode=0o600, key_mode=0o640, ca_mode=0o604
)
posture = modes_payload["file_posture"]
expect(
    "file labels",
    posture["certificate"] == "owner_only_or_root_controlled"
    and posture["key"] == "readable_by_group_or_other"
    and posture["trust_bundle"] == "readable_by_group_or_other",
    posture,
)
expect(
    "safe labels",
    posture["safe_mode_labels"]
    == [
        "fixed_operator_cert_path",
        "fixed_operator_key_path",
        "fixed_server_client_ca_path",
    ],
    posture,
)
print("ok")
`
	HealthcheckTLSRemoteRulesRunCollectPython(t, body, valid, wrong)
}

func TestHealthcheckTLSRemoteRulesCollectStatusPropagatesEverySudoAndAuthFlag(t *testing.T) {
	expectedURI := "spiffe://execution.internal/operator/local"
	valid := HealthcheckTLSRemoteRulesCertificate(
		HealthcheckTLSRemoteRulesSAN(HealthcheckTLSRemoteRulesGeneralName(0x86, []byte(expectedURI))),
	)
	wrong := HealthcheckTLSRemoteRulesCertificate(
		HealthcheckTLSRemoteRulesSAN(HealthcheckTLSRemoteRulesGeneralName(0x86, []byte("spiffe://execution.internal/other"))),
	)
	body := `ops = [
    "sha256sum",
    "dates",
    "fingerprint",
    "cert_pubkey",
    "key_pubkey",
    "subject",
    "identity",
    "trust",
]
for op in ops:
    runner = CollectRunner(sudo_op=op)
    payload = run_collect(runner, cert_present=(op != "sha256sum"))
    accept_op_result(payload, op)
    expect(
        op + " sudo result",
        payload["result"]["ok"] is True and payload["result"]["failure_class"] is None,
        payload["result"],
    )
    expect(
        op + " sudo direct read",
        payload["auth_posture"]["direct_read_succeeded"] is False,
        payload["auth_posture"],
    )
for op in ops:
    runner = CollectRunner(auth_op=op)
    payload = run_collect(runner, cert_present=(op != "sha256sum"))
    refuse_op_result(payload, op)
    if op in ("sha256sum", "dates", "fingerprint", "cert_pubkey"):
        expect(
            op + " certificate auth precedence",
            payload["certificate"]["failure_class"] == "noninteractive_auth_required",
            payload["certificate"],
        )
    if op == "cert_pubkey":
        expect(
            "cert_pubkey auth key pair class",
            payload["key_pair"]["failure_class"] == "noninteractive_auth_required",
            payload["key_pair"],
        )
    if op == "identity":
        expect(
            "identity auth certificate unavailable",
            payload["certificate"]["failure_class"] == "noninteractive_auth_required"
            and payload["certificate"]["status"] == "not_available",
            payload["certificate"],
        )
print("ok")
`
	HealthcheckTLSRemoteRulesRunCollectPython(t, body, valid, wrong)
}

func TestHealthcheckTLSRemoteRulesCollectStatusRefusesMissingEvidenceAndOrdersFailures(t *testing.T) {
	expectedURI := "spiffe://execution.internal/operator/local"
	valid := HealthcheckTLSRemoteRulesCertificate(
		HealthcheckTLSRemoteRulesSAN(HealthcheckTLSRemoteRulesGeneralName(0x86, []byte(expectedURI))),
	)
	wrong := HealthcheckTLSRemoteRulesCertificate(
		HealthcheckTLSRemoteRulesSAN(HealthcheckTLSRemoteRulesGeneralName(0x86, []byte("spiffe://execution.internal/other"))),
	)
	body := `def unavailable(*args):
    return m.CommandResult(127, b"", b"missing")


missing_before = run_collect(
    CollectRunner(
        overrides={"dates": m.CommandResult(0, b"notAfter=Jan  1 00:00:00 2027 GMT\n")}
    )
)
cert = missing_before["certificate"]
expect(
    "missing notBefore",
    cert["not_before"] is None
    and cert["not_after"] == "2027-01-01T00:00:00Z"
    and cert["status"] == "not_available"
    and cert["failure_class"] == "remote_status_unavailable",
    cert,
)
expect(
    "missing notBefore result",
    missing_before["result"]["failure_class"] == "remote_status_unavailable"
    and missing_before["result"]["ok"] is False,
    missing_before["result"],
)

missing_after = run_collect(
    CollectRunner(
        overrides={"dates": m.CommandResult(0, b"notBefore=Jan  1 00:00:00 2026 GMT\n")}
    )
)
cert = missing_after["certificate"]
expect(
    "missing notAfter",
    cert["not_before"] == "2026-01-01T00:00:00Z"
    and cert["not_after"] is None
    and cert["status"] == "not_available"
    and cert["failure_class"] == "remote_status_unavailable",
    cert,
)

missing_fp = run_collect(
    CollectRunner(overrides={"fingerprint": m.CommandResult(0, b"not a fingerprint\n")})
)
cert = missing_fp["certificate"]
expect(
    "missing fingerprint",
    cert["public_fingerprint_sha256"] is None
    and cert["status"] == "not_available"
    and cert["failure_class"] == "remote_status_unavailable",
    cert,
)
expect(
    "missing fingerprint result",
    missing_fp["result"]["failure_class"] == "remote_status_unavailable",
    missing_fp["result"],
)

missing_hash = run_collect(
    CollectRunner(overrides={"sha256sum": unavailable}), cert_present=False
)
cert = missing_hash["certificate"]
expect(
    "missing file hash",
    cert["file_sha256"] is None
    and cert["status"] == "not_available"
    and cert["failure_class"] == "remote_status_unavailable",
    cert,
)
expect(
    "missing file hash posture",
    missing_hash["auth_posture"]["direct_read_succeeded"] is False
    and missing_hash["auth_posture"]["fixed_sudo_used"] is False,
    missing_hash["auth_posture"],
)
expect(
    "missing file hash result",
    missing_hash["result"]["failure_class"] == "remote_status_unavailable",
    missing_hash["result"],
)

missing_pubkey = run_collect(CollectRunner(overrides={"cert_pubkey": unavailable}))
cert = missing_pubkey["certificate"]
expect(
    "missing cert public key",
    cert["public_key_sha256"] is None
    and cert["status"] == "not_available"
    and cert["failure_class"] == "remote_status_unavailable",
    cert,
)
key_pair = missing_pubkey["key_pair"]
expect(
    "one side missing key pair",
    key_pair["status"] == "not_available"
    and key_pair["public_key_match"] is None
    and key_pair["failure_class"] == "remote_status_unavailable",
    key_pair,
)

missing_dates = run_collect(CollectRunner(overrides={"dates": unavailable}))
cert = missing_dates["certificate"]
expect(
    "unavailable dates None",
    cert["not_before"] is None
    and cert["not_after"] is None
    and cert["expired"] is None
    and cert["not_yet_valid"] is None,
    cert,
)
expect(
    "unavailable dates status",
    cert["status"] == "not_available"
    and cert["failure_class"] == "remote_status_unavailable",
    cert,
)

reversed_dates = run_collect(
    CollectRunner(
        overrides={
            "dates": m.CommandResult(
                0,
                b"notBefore=Jan  1 00:00:00 2030 GMT\nnotAfter=Jan  1 00:00:00 2020 GMT\n",
            )
        }
    )
)
cert = reversed_dates["certificate"]
expect(
    "reversed dates both flags",
    cert["expired"] is True and cert["not_yet_valid"] is True,
    cert,
)
expect(
    "expired wins over not yet valid",
    reversed_dates["result"]["failure_class"] == "cert_metadata_expired",
    reversed_dates["result"],
)

mismatch = run_collect(
    CollectRunner(overrides={"key_pubkey": m.CommandResult(0, b"different-public-der")})
)
key_pair = mismatch["key_pair"]
expect(
    "mismatch report",
    key_pair
    == {
        "status": "fail",
        "public_key_match": False,
        "cert_public_key_sha256": SHARED_PUBLIC,
        "key_public_key_sha256": DIFFERENT_PUBLIC,
        "failure_class": "key_pair_mismatch",
    },
    key_pair,
)
expect(
    "mismatch result",
    mismatch["result"]["failure_class"] == "key_pair_mismatch"
    and mismatch["result"]["status"] == "fail"
    and mismatch["result"]["ok"] is False,
    mismatch["result"],
)
expect(
    "mismatch status available",
    mismatch["status_available"] is True and mismatch["helper_exit_code"] == 1,
    mismatch,
)

expired_and_mismatch = run_collect(
    CollectRunner(
        overrides={
            "dates": m.CommandResult(
                0,
                b"notBefore=Jan  1 00:00:00 2024 GMT\nnotAfter=Jan  1 00:00:00 2025 GMT\n",
            ),
            "key_pubkey": m.CommandResult(0, b"different-public-der"),
        }
    )
)
expect(
    "certificate failure first",
    expired_and_mismatch["result"]["failure_class"] == "cert_metadata_expired",
    expired_and_mismatch["result"],
)

wrong_identity = run_collect(
    CollectRunner(overrides={"identity": m.CommandResult(0, WRONG_URI_DER)})
)
expect(
    "wrong identity report",
    wrong_identity["identity"]["classification"] == "identity_mismatch"
    and wrong_identity["identity"]["matches_expected"] is False,
    wrong_identity["identity"],
)
expect(
    "wrong identity result",
    wrong_identity["result"]["failure_class"] == "identity_mismatch"
    and wrong_identity["result"]["status"] == "fail"
    and wrong_identity["status_available"] is True,
    wrong_identity,
)

identity_and_trust = run_collect(
    CollectRunner(
        overrides={
            "identity": m.CommandResult(0, WRONG_URI_DER),
            "trust": m.CommandResult(2, b"", b"verify failed"),
        }
    )
)
expect(
    "identity failure first",
    identity_and_trust["result"]["failure_class"] == "identity_mismatch",
    identity_and_trust["result"],
)
expect(
    "identity failure status available",
    identity_and_trust["status_available"] is True
    and identity_and_trust["result"]["status"] == "fail",
    identity_and_trust,
)

trust_unavailable = run_collect(CollectRunner(overrides={"trust": unavailable}))
expect(
    "trust unavailable report",
    trust_unavailable["trust_chain"]["status"] == "not_available"
    and trust_unavailable["trust_chain"]["failure_class"] == "trust_chain_unavailable",
    trust_unavailable["trust_chain"],
)
expect(
    "trust unavailable result",
    trust_unavailable["result"]["failure_class"] == "trust_chain_unavailable"
    and trust_unavailable["status_available"] is True
    and trust_unavailable["result"]["status"] == "fail",
    trust_unavailable,
)

print("ok")
`
	HealthcheckTLSRemoteRulesRunCollectPython(t, body, valid, wrong)
}

func TestHealthcheckTLSRemoteRulesCommandUnavailableChecksEveryFailureForm(t *testing.T) {
	body := `forms = [
    m.CommandResult(0, b"", timed_out=True),
    m.CommandResult(0, b"", overflow=True),
    m.CommandResult(0, b"", runtime_failed=True),
    m.CommandResult(124, b""),
    m.CommandResult(125, b""),
    m.CommandResult(126, b""),
    m.CommandResult(127, b""),
]
for index, result in enumerate(forms):
    expect("unavailable form %d" % index, m.command_unavailable(result) is True, result)
expect(
    "ordinary failure available",
    m.command_unavailable(m.CommandResult(1, b"")) is False,
    "1",
)
expect(
    "ordinary success available",
    m.command_unavailable(m.CommandResult(0, b"ok")) is False,
    "0",
)
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesCertificateDecoderBoundaries(t *testing.T) {
	expectedURI := "spiffe://execution.internal/operator/local"
	baseURI := []byte(expectedURI)
	delURI := append([]byte{}, baseURI...)
	delURI[len(delURI)-1] = 0x7f
	long256 := []byte(expectedURI + strings.Repeat("a", 256-len(expectedURI)))
	long257 := []byte(expectedURI + strings.Repeat("a", 257-len(expectedURI)))
	expectedCert := HealthcheckTLSRemoteRulesCertificate(
		HealthcheckTLSRemoteRulesSAN(HealthcheckTLSRemoteRulesGeneralName(0x86, baseURI)),
	)
	delCert := HealthcheckTLSRemoteRulesCertificate(
		HealthcheckTLSRemoteRulesSAN(HealthcheckTLSRemoteRulesGeneralName(0x86, delURI)),
	)
	uri256Cert := HealthcheckTLSRemoteRulesCertificate(
		HealthcheckTLSRemoteRulesSAN(HealthcheckTLSRemoteRulesGeneralName(0x86, long256)),
	)
	uri257Cert := HealthcheckTLSRemoteRulesCertificate(
		HealthcheckTLSRemoteRulesSAN(HealthcheckTLSRemoteRulesGeneralName(0x86, long257)),
	)
	badOIDContent := []byte{0x2b, 0x88, 0x80, 0x81, 0x81, 0x06}
	badOIDCert := HealthcheckTLSRemoteRulesCertificate(
		HealthcheckTLSRemoteRulesSAN(HealthcheckTLSRemoteRulesGeneralName(0x86, baseURI)),
		HealthcheckTLSRemoteRulesExtension(badOIDContent, HealthcheckTLSRemoteRulesDER(0x05, nil), nil),
	)
	files := map[string][]byte{
		"expected.der": expectedCert,
		"del-uri.der":  delCert,
		"uri-256.der":  uri256Cert,
		"uri-257.der":  uri257Cert,
		"bad-oid.der":  badOIDCert,
	}
	tmpDir := t.TempDir()
	for name, data := range files {
		writeFile(t, filepath.Join(tmpDir, name), data, 0o600)
	}
	body := fmt.Sprintf(`root = pathlib.Path(%q)


def decoded(name):
    return m.decode_client_certificate((root / name).read_bytes())


assert decoded("expected.der") == {
    "uri_sans": ["spiffe://execution.internal/operator/local"],
    "end_entity": True,
    "client_auth": True,
}
refuse_none("DEL byte in URI", decoded("del-uri.der"))
expect(
    "256 byte URI accepted",
    decoded("uri-256.der")["uri_sans"]
    == [
        "spiffe://execution.internal/operator/local"
        + "a" * (256 - len("spiffe://execution.internal/operator/local"))
    ],
    decoded("uri-256.der"),
)
refuse_none("257 byte URI refused", decoded("uri-257.der"))
refuse_none("non-minimal high subidentifier refused", decoded("bad-oid.der"))
print("ok")
`, tmpDir)
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesPublicKeyDigestFromCertificateRules(t *testing.T) {
	body := `paths = m.Paths("/cert-placeholder", "/key-placeholder", "/ca-placeholder")


class Runner:
    def __init__(self, results):
        self.results = list(results)
        self.calls = []

    def __call__(self, args, input_bytes):
        self.calls.append((tuple(args), input_bytes))
        if not self.results:
            raise AssertionError("unexpected runner call")
        return self.results.pop(0)


runner = Runner(
    [m.CommandResult(0, b"PUBLIC KEY TEXT"), m.CommandResult(0, b"DER PUBLIC KEY")]
)
digest, sudo_used, auth_required = m.public_key_digest_from_cert(
    paths=paths, runner=runner
)
expect(
    "cert pubkey digest",
    digest == hashlib.sha256(b"DER PUBLIC KEY").hexdigest(),
    digest,
)
expect(
    "cert pubkey flags",
    sudo_used is False and auth_required is False,
    (sudo_used, auth_required),
)
expect(
    "cert pubkey commands",
    runner.calls[0]
    == ((m.OPENSSL, "x509", "-in", paths.cert, "-pubkey", "-noout"), None),
    runner.calls,
)
expect(
    "cert pubkey feeds pkey",
    runner.calls[1]
    == ((m.OPENSSL, "pkey", "-pubin", "-outform", "DER"), b"PUBLIC KEY TEXT"),
    runner.calls,
)

runner = Runner([m.CommandResult(1, b"denied"), m.CommandResult(1, b"denied")])
digest, sudo_used, auth_required = m.public_key_digest_from_cert(
    paths=paths, runner=runner
)
expect(
    "cert pubkey failure flags",
    digest is None and sudo_used is False and auth_required is True,
    (digest, sudo_used, auth_required),
)

runner = Runner(
    [
        m.CommandResult(1, b"denied"),
        m.CommandResult(0, b"PUBLIC KEY TEXT"),
        m.CommandResult(1, b"denied"),
    ]
)
digest, sudo_used, auth_required = m.public_key_digest_from_cert(
    paths=paths, runner=runner
)
expect(
    "cert pubkey keeps sudo flag",
    digest is None and sudo_used is True and auth_required is False,
    (digest, sudo_used, auth_required),
)


class FakeRunFixed:
    def __init__(self, results):
        self.results = list(results)
        self.calls = []

    def __call__(self, args, *, paths, runner, input_bytes=None):
        self.calls.append((tuple(args), input_bytes))
        return self.results.pop(0)


fake = FakeRunFixed(
    [
        m.OperationResult(
            ok=True,
            stdout=b"PUBLIC KEY TEXT",
            fixed_sudo_used=False,
            noninteractive_auth_required=False,
        ),
        m.OperationResult(
            ok=True,
            stdout=b"DER PUBLIC KEY",
            fixed_sudo_used=True,
            noninteractive_auth_required=False,
        ),
    ]
)
original_run_fixed = m.run_fixed
m.run_fixed = fake
try:
    digest, sudo_used, auth_required = m.public_key_digest_from_cert(
        paths=paths, runner=lambda args, input_bytes: None
    )
finally:
    m.run_fixed = original_run_fixed
expect(
    "cert pubkey combines pkey sudo",
    digest == hashlib.sha256(b"DER PUBLIC KEY").hexdigest()
    and sudo_used is True
    and auth_required is False,
    (digest, sudo_used, auth_required),
)
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesPublicKeyDigestFromKeyRules(t *testing.T) {
	body := `paths = m.Paths("/cert-placeholder", "/key-placeholder", "/ca-placeholder")


class Runner:
    def __init__(self, results):
        self.results = list(results)
        self.calls = []

    def __call__(self, args, input_bytes):
        self.calls.append((tuple(args), input_bytes))
        if not self.results:
            raise AssertionError("unexpected runner call")
        return self.results.pop(0)


key_args = (m.OPENSSL, "pkey", "-in", paths.key, "-pubout", "-outform", "DER")
runner = Runner([m.CommandResult(0, b"KEY DER")])
digest, sudo_used, auth_required = m.public_key_digest_from_key(
    paths=paths, runner=runner
)
expect("key pubkey digest", digest == hashlib.sha256(b"KEY DER").hexdigest(), digest)
expect(
    "key pubkey flags",
    sudo_used is False and auth_required is False,
    (sudo_used, auth_required),
)
expect("key pubkey exact command", runner.calls == [(key_args, None)], runner.calls)

runner = Runner([m.CommandResult(1, b"denied"), m.CommandResult(1, b"denied")])
digest, sudo_used, auth_required = m.public_key_digest_from_key(
    paths=paths, runner=runner
)
expect(
    "key pubkey failure flags",
    digest is None and sudo_used is False and auth_required is True,
    (digest, sudo_used, auth_required),
)

runner = Runner([m.CommandResult(0, b"OTHER KEY")])
digest, sudo_used, auth_required = m.public_key_digest_from_key(
    paths=paths, runner=runner
)
expect(
    "key pubkey computes its output hash",
    digest == hashlib.sha256(b"OTHER KEY").hexdigest(),
    digest,
)
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesClassifySubjectAndIssuerRules(t *testing.T) {
	body := `paths = m.Paths("/cert-placeholder", "/key-placeholder", "/ca-placeholder")


class Runner:
    def __init__(self, results):
        self.results = list(results)
        self.calls = []

    def __call__(self, args, input_bytes):
        self.calls.append((tuple(args), input_bytes))
        if not self.results:
            raise AssertionError("unexpected runner call")
        return self.results.pop(0)


def classify_lines(lines, extra_results=None):
    results = [m.CommandResult(0, lines)]
    if extra_results:
        results.extend(extra_results)
    runner = Runner(results)
    return m.classify_subject_and_issuer(paths=paths, runner=runner), runner


result, runner = classify_lines(b"subject=CN=client.operator\nissuer=CN=operator-ca\n")
subject, issuer, digest, sudo_used, auth_required = result
expect(
    "subject command",
    runner.calls
    == [
        (
            (
                m.OPENSSL,
                "x509",
                "-in",
                paths.cert,
                "-noout",
                "-subject",
                "-issuer",
                "-nameopt",
                "RFC2253",
            ),
            None,
        )
    ],
    runner.calls,
)
expect(
    "subject report",
    subject == "client_operator"
    and issuer == "issuer_present"
    and digest == hashlib.sha256(b"CN=operator-ca").hexdigest()
    and sudo_used is False
    and auth_required is False,
    result,
)
result, runner = classify_lines(
    b"subject=OU=ops,CN=client.operator\nissuer=CN=operator-ca\n"
)
expect("subject after comma", result[0] == "client_operator", result)
result, runner = classify_lines(
    b"subject=CN=client.operator.evil\nissuer=CN=operator-ca\n"
)
expect("subject spoof other", result[0] == "other_subject", result)
result, runner = classify_lines(b"subjects=CN=client.operator\nissuer=CN=operator-ca\n")
expect("prefixed subject line ignored", result[0] == "subject_unavailable", result)
result, runner = classify_lines(b"issuer=CN=operator-ca\n")
expect(
    "missing subject unavailable",
    result[0] == "subject_unavailable"
    and result[2] == hashlib.sha256(b"CN=operator-ca").hexdigest(),
    result,
)
result, runner = classify_lines(b"subject=CN=client.operator\n")
expect(
    "missing issuer unavailable",
    result[1] == "issuer_unavailable" and result[2] is None,
    result,
)
result, runner = classify_lines(b"subject=CN=client.operator\nissuer=CN\n")
expect("malformed issuer", result[1] == "issuer_malformed", result)
result, runner = classify_lines(b"\xff")
expect(
    "invalid utf8 output",
    result[0] == "subject_malformed"
    and result[1] == "issuer_malformed"
    and result[2] is None
    and result[3] is False
    and result[4] is False,
    result,
)

runner = Runner([m.CommandResult(1, b"denied"), m.CommandResult(1, b"denied")])
result = m.classify_subject_and_issuer(paths=paths, runner=runner)
expect("subject refusal flags", result == (None, None, None, False, True), result)

runner = Runner(
    [
        m.CommandResult(1, b"denied"),
        m.CommandResult(0, b"subject=CN=client.operator\nissuer=CN=operator-ca\n"),
    ]
)
result = m.classify_subject_and_issuer(paths=paths, runner=runner)
expect(
    "subject sudo flag",
    result[0] == "client_operator" and result[3] is True and result[4] is False,
    result,
)
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesClassifyTrustRules(t *testing.T) {
	body := `paths = m.Paths("/cert-placeholder", "/key-placeholder", "/ca-placeholder")
digest = "b" * 64
verify = (m.OPENSSL, "verify", "-CAfile", paths.ca, paths.cert)


class Runner:
    def __init__(self, results):
        self.results = list(results)
        self.calls = []

    def __call__(self, args, input_bytes):
        self.calls.append((tuple(args), input_bytes))
        if not self.results:
            raise AssertionError("unexpected runner call")
        return self.results.pop(0)


def classify(results):
    runner = Runner(results)
    return m.classify_trust(issuer_digest=digest, paths=paths, runner=runner), runner


result, runner = classify([m.CommandResult(0, b"ok\n")])
expect(
    "direct trust pass",
    result
    == (
        {
            "status": "pass",
            "classification": "trusted_by_fixed_ca",
            "issuer_digest_sha256": digest,
            "failure_class": None,
        },
        False,
        False,
    ),
    result,
)
expect(
    "direct verify argv",
    runner.calls == [((m.OPENSSL, "verify", "-CAfile", paths.ca, paths.cert), None)],
    runner.calls,
)

for label, command_result in [
    ("direct timeout zero", m.CommandResult(0, b"", timed_out=True)),
    ("direct overflow zero", m.CommandResult(0, b"", overflow=True)),
]:
    result, runner = classify([command_result])
    expect(
        label,
        result[0]["status"] == "not_available"
        and result[0]["classification"] == "trust_verification_unavailable"
        and result[0]["failure_class"] == "trust_chain_unavailable"
        and result[1] is False
        and result[2] is False,
        result,
    )

result, runner = classify([m.CommandResult(2, b"", timed_out=True)])
expect(
    "timed out direct failure unavailable",
    result[0]["status"] == "not_available"
    and result[0]["failure_class"] == "trust_chain_unavailable",
    result,
)
result, runner = classify([m.CommandResult(2, b"", b"verify failed")])
expect(
    "direct trust failure",
    result[0]
    == {
        "status": "fail",
        "classification": "trust_verification_failed",
        "issuer_digest_sha256": digest,
        "failure_class": "trust_chain_failed",
    }
    and result[1] is False
    and result[2] is False,
    result,
)
result, runner = classify([m.CommandResult(127, b"", b"missing")])
expect(
    "direct unavailable flags",
    result[0]["status"] == "not_available"
    and result[0]["failure_class"] == "trust_chain_unavailable"
    and result[1] is False
    and result[2] is False,
    result,
)

result, runner = classify([m.CommandResult(1, b"denied"), m.CommandResult(0, b"ok\n")])
expect(
    "sudo trust pass",
    result
    == (
        {
            "status": "pass",
            "classification": "trusted_by_fixed_ca",
            "issuer_digest_sha256": digest,
            "failure_class": None,
        },
        True,
        False,
    ),
    result,
)
expect(
    "sudo verify argv", runner.calls[1] == ((m.SUDO, "-n") + verify, None), runner.calls
)

result, runner = classify(
    [m.CommandResult(1, b"denied"), m.CommandResult(2, b"", b"verify failed")]
)
expect(
    "sudo trust failure",
    result[0]["status"] == "fail"
    and result[0]["classification"] == "trust_verification_failed"
    and result[0]["failure_class"] == "trust_chain_failed"
    and result[1] is True
    and result[2] is False,
    result,
)

for label, sudo_result in [
    ("sudo timeout zero", m.CommandResult(0, b"", timed_out=True)),
    ("sudo overflow zero", m.CommandResult(0, b"", overflow=True)),
]:
    result, runner = classify([m.CommandResult(1, b"denied"), sudo_result])
    expect(
        label,
        result[0]["status"] == "not_available"
        and result[0]["failure_class"] == "trust_chain_unavailable"
        and result[1] is False
        and result[2] is False,
        result,
    )
result, runner = classify(
    [m.CommandResult(1, b"denied"), m.CommandResult(2, b"", timed_out=True)]
)
expect(
    "timed out sudo failure unavailable",
    result[0]["status"] == "not_available"
    and result[0]["failure_class"] == "trust_chain_unavailable",
    result,
)
result, runner = classify(
    [m.CommandResult(1, b"denied"), m.CommandResult(127, b"", b"missing")]
)
expect(
    "sudo unavailable flags",
    result[0]["status"] == "not_available"
    and result[0]["failure_class"] == "trust_chain_unavailable"
    and result[1] is False
    and result[2] is False,
    result,
)
result, runner = classify(
    [m.CommandResult(1, b"denied"), m.CommandResult(1, b"password")]
)
expect(
    "sudo refusal auth required",
    result[0]
    == {
        "status": "not_available",
        "classification": "trust_noninteractive_auth_required",
        "issuer_digest_sha256": digest,
        "failure_class": "noninteractive_auth_required",
    }
    and result[1] is False
    and result[2] is True,
    result,
)
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesClassifyIdentityRules(t *testing.T) {
	expectedURI := "spiffe://execution.internal/operator/local"
	valid := HealthcheckTLSRemoteRulesCertificate(
		HealthcheckTLSRemoteRulesSAN(HealthcheckTLSRemoteRulesGeneralName(0x86, []byte(expectedURI))),
	)
	wrong := HealthcheckTLSRemoteRulesCertificate(
		HealthcheckTLSRemoteRulesSAN(HealthcheckTLSRemoteRulesGeneralName(0x86, []byte("spiffe://execution.internal/operator"))),
	)
	tmpDir := t.TempDir()
	validPath := filepath.Join(tmpDir, "valid.der")
	legacyPath := filepath.Join(tmpDir, "legacy.der")
	writeFile(t, validPath, valid, 0o600)
	writeFile(t, legacyPath, wrong, 0o600)
	body := fmt.Sprintf(`VALID_DER = pathlib.Path(%q).read_bytes()
LEGACY_DER = pathlib.Path(%q).read_bytes()
paths = m.Paths("/cert-placeholder", "/key-placeholder", "/ca-placeholder")


def classify_identity_with(op_result):
    original = m.run_fixed

    def fake_run_fixed(args, *, paths, runner):
        return op_result

    m.run_fixed = fake_run_fixed
    try:
        return m.classify_identity(paths=paths, runner=lambda args, input_bytes: None)
    finally:
        m.run_fixed = original


report, sudo_used, auth_required = classify_identity_with(
    m.OperationResult(
        ok=False, stdout=b"", fixed_sudo_used=False, noninteractive_auth_required=True
    )
)
expect(
    "unavailable report",
    report
    == {
        "status": "not_available",
        "expected_uri_label": "operator/local",
        "matches_expected": None,
        "legacy_operator_uri_present": None,
        "classification": "identity_unavailable",
        "failure_class": "remote_status_unavailable",
    },
    report,
)
expect(
    "unavailable flags",
    sudo_used is False and auth_required is True,
    (sudo_used, auth_required),
)

report, sudo_used, auth_required = classify_identity_with(
    m.OperationResult(
        ok=True,
        stdout=b"not der",
        fixed_sudo_used=True,
        noninteractive_auth_required=False,
    )
)
expect(
    "malformed report",
    report
    == {
        "status": "fail",
        "expected_uri_label": "operator/local",
        "matches_expected": False,
        "legacy_operator_uri_present": False,
        "classification": "identity_malformed",
        "failure_class": "identity_mismatch",
    },
    report,
)
expect(
    "malformed flags",
    sudo_used is True and auth_required is False,
    (sudo_used, auth_required),
)

report, sudo_used, auth_required = classify_identity_with(
    m.OperationResult(
        ok=True,
        stdout=VALID_DER,
        fixed_sudo_used=True,
        noninteractive_auth_required=False,
    )
)
expect(
    "expected identity report",
    report
    == {
        "status": "pass",
        "expected_uri_label": "operator/local",
        "matches_expected": True,
        "legacy_operator_uri_present": False,
        "classification": "expected_operator_local_identity",
        "failure_class": None,
    },
    report,
)
expect(
    "expected identity flags",
    sudo_used is True and auth_required is False,
    (sudo_used, auth_required),
)

report, sudo_used, auth_required = classify_identity_with(
    m.OperationResult(
        ok=True,
        stdout=LEGACY_DER,
        fixed_sudo_used=False,
        noninteractive_auth_required=False,
    )
)
expect(
    "legacy identity report",
    report["status"] == "fail"
    and report["matches_expected"] is False
    and report["legacy_operator_uri_present"] is True
    and report["classification"] == "legacy_operator_identity"
    and report["failure_class"] == "identity_mismatch",
    report,
)
print("ok")
`, validPath, legacyPath)
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesForbiddenPayloadPatternsAndSafeFailurePayload(t *testing.T) {
	body := `def forbidden(value):
    try:
        m.scan_payload({"value": value})
    except ValueError as exc:
        print("forbidden material refused: " + str(exc))
        return
    raise AssertionError("forbidden material accepted: " + repr(value))


forbidden("prefix -----BEGIN body")
forbidden("prefix PRIVATE KEY body")
forbidden("prefix BEGIN CERTIFICATE body")
forbidden("/etc/execution-substrate/tls/operator-client-cert.pem")
forbidden("hvs." + "a" * 20)
forbidden("sk-" + "a" * 20)
m.scan_payload({"value": "plain safe value"})

redaction_false = {
    "private_key_pem_bodies_included": False,
    "certificate_pem_bodies_included": False,
    "raw_stdout_retained": False,
    "raw_stderr_retained": False,
    "raw_logs_retained": False,
    "env_values_included": False,
    "remote_paths_included": False,
    "endpoint_secrets_included": False,
    "raw_openssl_output_included": False,
    "raw_exceptions_included": False,
    "command_strings_included": False,
}

original_geteuid = m.os.geteuid
m.os.geteuid = lambda: 1000
try:
    payload = m.safe_failure_payload("b" * 64, "remote_status_unavailable")
finally:
    m.os.geteuid = original_geteuid
expect(
    "safe failure top",
    payload["protocol_version"] == m.PROTOCOL_VERSION
    and payload["collector_sha256"] == "b" * 64
    and payload["helper_exit_code"] == 1
    and payload["status_available"] is False,
    payload,
)
expect(
    "safe failure result",
    payload["result"]
    == {
        "status": "not_available",
        "ok": False,
        "summary_label": "remote_status_blocked",
        "failure_class": "remote_status_unavailable",
    },
    payload["result"],
)
expect(
    "safe failure auth",
    payload["auth_posture"]
    == {
        "runs_as_root": False,
        "fixed_sudo_used": False,
        "noninteractive_auth_required": False,
        "direct_read_succeeded": False,
        "sudo_prompt_allowed": False,
    },
    payload["auth_posture"],
)
expect(
    "safe failure certificate",
    payload["certificate"]
    == {
        "status": "not_available",
        "not_before": None,
        "not_after": None,
        "expired": None,
        "not_yet_valid": None,
        "public_fingerprint_sha256": None,
        "file_sha256": None,
        "public_key_sha256": None,
        "subject_label": None,
        "issuer_label": None,
        "issuer_digest_sha256": None,
        "failure_class": "remote_status_unavailable",
    },
    payload["certificate"],
)
expect(
    "safe failure key pair",
    payload["key_pair"]
    == {
        "status": "not_available",
        "public_key_match": None,
        "cert_public_key_sha256": None,
        "key_public_key_sha256": None,
        "failure_class": "remote_status_unavailable",
    },
    payload["key_pair"],
)
expect(
    "safe failure identity",
    payload["identity"]
    == {
        "status": "not_available",
        "expected_uri_label": "operator/local",
        "matches_expected": None,
        "legacy_operator_uri_present": None,
        "classification": "identity_unavailable",
        "failure_class": "remote_status_unavailable",
    },
    payload["identity"],
)
expect(
    "safe failure trust",
    payload["trust_chain"]
    == {
        "status": "not_available",
        "classification": "trust_unavailable",
        "issuer_digest_sha256": None,
        "failure_class": "remote_status_unavailable",
    },
    payload["trust_chain"],
)
expect(
    "safe failure posture",
    payload["file_posture"]
    == {
        "certificate": "unavailable",
        "key": "unavailable",
        "trust_bundle": "unavailable",
        "safe_mode_labels": [],
    },
    payload["file_posture"],
)
expect(
    "safe failure redaction",
    payload["redaction"] == redaction_false,
    payload["redaction"],
)

auth_payload = m.safe_failure_payload("c" * 64, "noninteractive_auth_required")
expect(
    "safe failure auth flag",
    auth_payload["auth_posture"]["noninteractive_auth_required"] is True,
    auth_payload["auth_posture"],
)
expect(
    "safe failure auth result",
    auth_payload["result"]["failure_class"] == "noninteractive_auth_required"
    and auth_payload["certificate"]["failure_class"] == "noninteractive_auth_required"
    and auth_payload["key_pair"]["failure_class"] == "noninteractive_auth_required"
    and auth_payload["identity"]["failure_class"] == "noninteractive_auth_required"
    and auth_payload["trust_chain"]["failure_class"] == "noninteractive_auth_required",
    auth_payload,
)
expect(
    "safe failure trust label",
    auth_payload["trust_chain"]["classification"] == "trust_unavailable",
    auth_payload["trust_chain"],
)
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesEmitWritesCompactSortedJsonAfterScanning(t *testing.T) {
	body := `import io

buffer = io.StringIO()
original_stdout = m.sys.stdout
m.sys.stdout = buffer
try:
    code = m.emit({"helper_exit_code": 2, "z": 1, "a": {"b": 2, "a": 1}})
finally:
    m.sys.stdout = original_stdout
raw = buffer.getvalue()
expect("emit returns helper code", code == 2, code)
expect(
    "emit compact sorted line",
    raw == '{"a":{"a":1,"b":2},"helper_exit_code":2,"z":1}\n',
    raw,
)

buffer = io.StringIO()
m.sys.stdout = buffer
error = None
try:
    try:
        m.emit({"helper_exit_code": 0, "x": "-----BEGIN"})
    except ValueError as exc:
        error = exc
finally:
    m.sys.stdout = original_stdout
expect(
    "emit refuses forbidden payload",
    error is not None and buffer.getvalue() == "",
    (error, buffer.getvalue()),
)
print("emit refused forbidden payload: " + str(error))
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesMainReportsUsageAndEntryPointFailures(t *testing.T) {
	body := `import io

args = ["--protocol", m.PROTOCOL_VERSION]
buffer = io.StringIO()
original_stdout = m.sys.stdout
m.sys.stdout = buffer
try:
    code = m.main(args)
finally:
    m.sys.stdout = original_stdout
payload = json.loads(buffer.getvalue())
expect("usage exit code", code == 1 and payload["helper_exit_code"] == 1, code)
expect(
    "usage failure class",
    payload["result"]["failure_class"] == "remote_status_unavailable"
    and payload["collector_sha256"] == ""
    and payload["status_available"] is False,
    payload,
)
print("main refused usage: " + payload["result"]["failure_class"])
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesMainSetsCollectorHashAndHandlesCollectionFailure(t *testing.T) {
	body := `import io

collected = []


def collect_ok():
    return {"helper_exit_code": 0, "collector_sha256": ""}


def collect_bad():
    raise RuntimeError("collection failed")


current = {"kernel": Kernel()}
m.DescendantBackend = lambda: current["kernel"]
args = ["--protocol", m.PROTOCOL_VERSION, "--collector-sha256", "a" * 64]

m.collect_status = collect_ok
buffer = io.StringIO()
original_stdout = m.sys.stdout
m.sys.stdout = buffer
try:
    code = m.main(args)
finally:
    m.sys.stdout = original_stdout
payload = json.loads(buffer.getvalue())
expect(
    "main sets collector hash",
    code == 0 and payload["collector_sha256"] == "a" * 64,
    payload,
)

m.collect_status = collect_bad
current["kernel"] = Kernel()
buffer = io.StringIO()
m.sys.stdout = buffer
try:
    code = m.main(args)
finally:
    m.sys.stdout = original_stdout
payload = json.loads(buffer.getvalue())
expect(
    "main collection failure",
    code == 1
    and payload["collector_sha256"] == "a" * 64
    and payload["result"]["failure_class"] == "remote_status_unavailable"
    and payload["status_available"] is False,
    payload,
)
expect(
    "main collection failure safe document",
    payload["identity"]["expected_uri_label"] == "operator/local"
    and payload["file_posture"]["safe_mode_labels"] == [],
    payload,
)
print("ok")
`
	HealthcheckTLSRemoteRulesRunDescendantPython(t, body)
}

func TestHealthcheckTLSRemoteRulesChildOutputAndInputStreamLimits(t *testing.T) {
	body := `current = {"kernel": Kernel()}
m.DescendantBackend = lambda: current["kernel"]
assert probe(Kernel()) is None
current["kernel"] = Kernel()
m.DescendantBackend = lambda: current["kernel"]

stdout_code = "import sys\nsys.stdout.buffer.write(b'x' * 65536)"
stdout_exact = m.run_command((sys.executable, "-c", stdout_code))
expect(
    "stdout exact accepted",
    stdout_exact.returncode == 0
    and len(stdout_exact.stdout) == 65536
    and stdout_exact.overflow is False,
    stdout_exact,
)
stdout_over_code = "import sys\nsys.stdout.buffer.write(b'x' * 65537)"
stdout_over = m.run_command((sys.executable, "-c", stdout_over_code))
expect(
    "stdout over refused",
    stdout_over.overflow is True
    and stdout_over.returncode == 125
    and stdout_over.stdout == b""
    and stdout_over.stderr == b"",
    stdout_over,
)
stderr_code = "import sys\nsys.stderr.buffer.write(b'x' * 8192)"
stderr_exact = m.run_command((sys.executable, "-c", stderr_code))
expect(
    "stderr exact accepted",
    stderr_exact.returncode == 0
    and len(stderr_exact.stderr) == 8192
    and stderr_exact.overflow is False,
    stderr_exact,
)
stderr_over_code = "import sys\nsys.stderr.buffer.write(b'x' * 8193)"
stderr_over = m.run_command((sys.executable, "-c", stderr_over_code))
expect(
    "stderr over refused",
    stderr_over.overflow is True
    and stderr_over.returncode == 125
    and stderr_over.stdout == b""
    and stderr_over.stderr == b"",
    stderr_over,
)
stdin_read_code = "import sys\ndata=sys.stdin.buffer.read()\nsys.stdout.write(str(len(data)))"
stdin_exact = m.run_command((sys.executable, "-c", stdin_read_code), b"x" * 65536)
expect(
    "stdin exact accepted",
    stdin_exact.returncode == 0
    and stdin_exact.stdout == b"65536"
    and stdin_exact.overflow is False,
    stdin_exact,
)
stdin_over_code = "import sys\nsys.stdin.buffer.read()"
stdin_over = m.run_command((sys.executable, "-c", stdin_over_code), b"x" * 65537)
expect(
    "stdin over refused",
    stdin_over.overflow is True
    and stdin_over.returncode == 125
    and stdin_over.stdout == b"",
    stdin_over,
)
print("ok")
`
	HealthcheckTLSRemoteRulesRunDescendantPython(t, body)
}

func TestHealthcheckTLSRemoteRulesDefaultTimeoutAndGraceAndChildLimit(t *testing.T) {
	body := `class SetupBackend:
    def parent_death_request(self):
        return lambda: 0


class FakeProc:
    def __init__(self):
        self.pid = 95
        self.returncode = 0
        self.stdin = None
        self.stdout = None
        self.stderr = None

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        return self.returncode


class FakeSelector:
    def register(self, fileobj, events, data):
        pass

    def unregister(self, fileobj):
        pass

    def select(self, timeout):
        raise AssertionError("select should not run")

    def close(self):
        pass


class Clock:
    def __init__(self, times):
        self.times = list(times)

    def monotonic(self):
        if not self.times:
            raise AssertionError("too many monotonic calls")
        return self.times.pop(0)

    def sleep(self, seconds):
        raise AssertionError("unexpected sleep")


original_backend = m.DescendantBackend
original_popen = m.subprocess.Popen
original_selector = m.selectors.DefaultSelector
original_set_blocking = m.os.set_blocking
original_time = m.time
m.DescendantBackend = lambda: SetupBackend()
m.subprocess.Popen = lambda *args, **kwargs: FakeProc()
m.selectors.DefaultSelector = lambda: FakeSelector()
m.os.set_blocking = lambda fd, flag: None
try:
    for second, want_timeout in [(9.5, False), (10.0, True)]:
        m.time = Clock([0.0, second])
        result = m.supervise_fixed_child((m.OPENSSL, "version"), None, [])
        expect(
            "timeout boundary %s" % second,
            result.timed_out is want_timeout
            and result.returncode == (124 if want_timeout else 0),
            result,
        )
finally:
    m.time = original_time
    m.DescendantBackend = original_backend
    m.subprocess.Popen = original_popen
    m.selectors.DefaultSelector = original_selector
    m.os.set_blocking = original_set_blocking

seen_graces = []


class HangingProc:
    pid = 96
    returncode = None

    def poll(self):
        return None

    def wait(self, timeout=None):
        raise subprocess.TimeoutExpired("fake", timeout)


original_wait = m.wait_for_child_exit
original_killpg = m.os.killpg


def fake_wait(proc, grace):
    seen_graces.append(grace)
    return len(seen_graces) == 2


m.wait_for_child_exit = fake_wait
m.os.killpg = lambda pid, sig: None
try:
    m.resolve_child_lifecycle(HangingProc(), terminate_required=True)
finally:
    m.wait_for_child_exit = original_wait
    m.os.killpg = original_killpg
expect("default grace used twice", seen_graces == [1.0, 1.0], seen_graces)

limit_calls = []
original_setrlimit = m.resource.setrlimit
original_getppid = m.os.getppid
m.resource.setrlimit = lambda resource_id, limits: limit_calls.append(
    (resource_id, limits)
)
m.os.getppid = lambda: 123
m.DescendantBackend = lambda: SetupBackend()
try:
    setup = m.fixed_child_setup(123)
    setup()
finally:
    m.resource.setrlimit = original_setrlimit
    m.os.getppid = original_getppid
    m.DescendantBackend = original_backend
expect(
    "fixed child process limit",
    limit_calls == [(m.resource.RLIMIT_NPROC, (0, 0))],
    limit_calls,
)
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesSuperviseStdinWriteErrorClosesOnce(t *testing.T) {
	body := `class SetupBackend:
    def parent_death_request(self):
        return lambda: 0


class FakeFile:
    def __init__(self, name, fd):
        self.name = name
        self.fd = fd
        self.close_count = 0

    def fileno(self):
        return self.fd

    def close(self):
        self.close_count += 1


class FakeProc:
    def __init__(self):
        self.pid = 97
        self.returncode = 0
        self.waits = 0
        self.stdin = FakeFile("stdin", 60)
        self.stdout = FakeFile("stdout", 61)
        self.stderr = FakeFile("stderr", 62)

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.waits += 1
        return 0


class Key:
    def __init__(self, fileobj, data):
        self.fileobj = fileobj
        self.data = data


class FakeSelector:
    def __init__(self):
        self.calls = 0
        self.unregistered = []
        self.closed = False

    def register(self, fileobj, events, data):
        pass

    def unregister(self, fileobj):
        self.unregistered.append(fileobj.name)

    def select(self, timeout):
        self.calls += 1
        if self.calls == 1:
            return [(Key(proc.stdin, "stdin"), None)]
        return [(Key(proc.stdout, "stdout"), None), (Key(proc.stderr, "stderr"), None)]

    def close(self):
        self.closed = True


proc = FakeProc()
selector = FakeSelector()
write_errors = []


def failing_write(fd, data):
    error = OSError(errno.EPIPE, "broken pipe")
    write_errors.append(error)
    raise error


files = {61: proc.stdout, 62: proc.stderr}


def fake_read(fd, size):
    return b""


original_backend = m.DescendantBackend
original_popen = m.subprocess.Popen
original_selector = m.selectors.DefaultSelector
original_set_blocking = m.os.set_blocking
original_read = m.os.read
original_write = m.os.write
try:
    m.DescendantBackend = lambda: SetupBackend()
    m.subprocess.Popen = lambda *args, **kwargs: proc
    m.selectors.DefaultSelector = lambda: selector
    m.os.set_blocking = lambda fd, flag: None
    m.os.read = fake_read
    m.os.write = failing_write
    spawned = []
    result = m.supervise_fixed_child((m.OPENSSL, "version"), b"abc", spawned)
finally:
    m.DescendantBackend = original_backend
    m.subprocess.Popen = original_popen
    m.selectors.DefaultSelector = original_selector
    m.os.set_blocking = original_set_blocking
    m.os.read = original_read
    m.os.write = original_write
expect("stdin write error once", len(write_errors) == 1 and write_errors[0].errno == errno.EPIPE, write_errors)
print("refused stdin write: " + str(write_errors[0]))
expect("stdin write error result", result.returncode == 0 and result.stdout == b"" and result.stderr == b"", result)
expect("stdin closed once", proc.stdin.close_count == 1, proc.stdin.close_count)
expect("stdin unregistered once", selector.unregistered.count("stdin") == 1, selector.unregistered)
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesDERElementRefusesFiveLengthOctets(t *testing.T) {
	data := []byte{0x30, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00}
	tmpDir := t.TempDir()
	dataPath := filepath.Join(tmpDir, "five-length-octets.der")
	writeFile(t, dataPath, data, 0o600)
	body := fmt.Sprintf(`data = pathlib.Path(%q).read_bytes()
end = len(data) + (1 << 32)
result = m.der_element(data, 0, end)
expect("five length octets refused", result is None, result)
print("refused five length octets: " + repr(result))
print("ok")
`, dataPath)
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesClassifySubjectKeepsMalformedOutputAuthFlagFalse(t *testing.T) {
	body := `paths = m.Paths("/cert-placeholder", "/key-placeholder", "/ca-placeholder")
original_run_fixed = m.run_fixed


def fake_run_fixed(args, *, paths, runner):
    return m.OperationResult(
        ok=True,
        stdout=b"\xff",
        fixed_sudo_used=True,
        noninteractive_auth_required=True,
    )


m.run_fixed = fake_run_fixed
try:
    result = m.classify_subject_and_issuer(
        paths=paths, runner=lambda args, input_bytes: None
    )
finally:
    m.run_fixed = original_run_fixed
expect(
    "malformed utf8 auth flag false",
    result == ("subject_malformed", "issuer_malformed", None, True, False),
    result,
)
print("refused malformed UTF-8 subject output: " + repr(result))
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesClassifyIdentityRequiresTrueFlags(t *testing.T) {
	body := `paths = m.Paths("/cert-placeholder", "/key-placeholder", "/ca-placeholder")
original_run_fixed = m.run_fixed
original_decode = m.decode_client_certificate


def fake_run_fixed(args, *, paths, runner):
    return m.OperationResult(
        ok=True,
        stdout=b"certificate",
        fixed_sudo_used=False,
        noninteractive_auth_required=False,
    )


def decode_end_entity_one(der):
    return {
        "uri_sans": [m.EXPECTED_OPERATOR_URI],
        "end_entity": 1,
        "client_auth": True,
    }


def decode_client_auth_one(der):
    return {
        "uri_sans": [m.EXPECTED_OPERATOR_URI],
        "end_entity": True,
        "client_auth": 1,
    }


m.run_fixed = fake_run_fixed
try:
    m.decode_client_certificate = decode_end_entity_one
    report, sudo_used, auth_required = m.classify_identity(
        paths=paths, runner=lambda args, input_bytes: None
    )
    expect(
        "end entity integer one refused",
        report["status"] == "fail"
        and report["classification"] == "identity_not_end_entity"
        and report["failure_class"] == "identity_mismatch"
        and sudo_used is False
        and auth_required is False,
        report,
    )
    print("refused non-boolean end_entity fact: " + repr(report))
    m.decode_client_certificate = decode_client_auth_one
    report, sudo_used, auth_required = m.classify_identity(
        paths=paths, runner=lambda args, input_bytes: None
    )
    expect(
        "client auth integer one refused",
        report["status"] == "fail"
        and report["classification"] == "identity_not_for_client_auth"
        and report["failure_class"] == "identity_mismatch"
        and sudo_used is False
        and auth_required is False,
        report,
    )
    print("refused non-boolean client_auth fact: " + repr(report))
finally:
    m.run_fixed = original_run_fixed
    m.decode_client_certificate = original_decode
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}

func TestHealthcheckTLSRemoteRulesFirstFailureKeepsEmptyString(t *testing.T) {
	body := `result = m.first_failure("", "later")
expect("empty string is a failure", result == "", result)
print("empty failure kept: " + repr(result))
result = m.first_failure(None, "")
expect("empty string before none is kept", result == "", result)
print("empty failure before none kept: " + repr(result))
expect("no failure is None", m.first_failure(None, None) is None, None)
print("ok")
`
	HealthcheckTLSRemoteRulesRunPython(t, body)
}
