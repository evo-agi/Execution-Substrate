package scripts_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The command writes its own and its child's pid, then lets the child write
// target after a short time. mode "leave" makes the parent exit after the
// child has started and left the process's pipes, so only the child is left;
// mode "sleep" keeps both alive for a timeout test. The child waits clearly
// longer than the 0.25 seconds that Python gives a command after Ctrl-C, and
// the parent keeps its end of the pipe open, so that the child can't end by
// itself: what ends it is what the test looks at.
const signalStartCommand = `import os, sys, time

pidfile, childfile, target, mode = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
with open(pidfile, "w", encoding="utf-8") as handle:
    handle.write(str(os.getpid()))
notify_r, notify_w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(notify_r)
    if mode == "leave":
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, 1)
        os.dup2(devnull, 2)
        os.close(devnull)
    with open(childfile, "w", encoding="utf-8") as handle:
        handle.write(str(os.getpid()))
    os.write(notify_w, b"x")
    os.close(notify_w)
    delay = 30 if mode == "sleep" else 2
    time.sleep(delay)
    with open(target, "w", encoding="utf-8") as handle:
        handle.write("x")
    os._exit(0)
os.close(notify_w)
if mode == "leave":
    os.read(notify_r, 1)
    os.close(notify_r)
    os._exit(0)
if mode == "sleep":
    time.sleep(30)
os.waitpid(pid, 0)
`

const signalStartDriverHead = `import errno, json, os, signal, subprocess, sys, time

pidfile, childfile, target, resultfile = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
command = [sys.executable, "-I", sys.argv[6], pidfile, childfile, target]
if len(sys.argv) > 7:
    command.append(sys.argv[7])
timeout = float(sys.argv[8]) if len(sys.argv) > 8 else 60
pids = []

def remember(pid):
    if isinstance(pid, int) and pid > 0:
        pids.append(pid)

def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True

def group_alive(pid):
    try:
        os.killpg(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True

def read_pid(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return [int(handle.read().strip())]
    except (OSError, ValueError):
        return []
`

const signalStartHandlerSetup = `
for signum in m.INTERRUPT_SIGNALS:
    signal.signal(signum, m.raise_interrupted)
`

const signalStartDriverTail = `
outcome = ""
message = ""
error_type = ""
detail = None
try:
    completed = m.run(command, timeout=timeout)
    outcome = "returned"
    detail = completed.returncode
except m.Interrupted as exc:
    outcome = "interrupted"
    message = str(exc)
except BaseException as exc:
    outcome = "error"
    error_type = type(exc).__name__
    message = str(exc)
pids.extend(read_pid(pidfile))
pids.extend(read_pid(childfile))
live = []
groups = []
for pid in pids:
    if alive(pid):
        live.append(pid)
    if group_alive(pid):
        groups.append(pid)
target_exists = os.path.exists(target)
with open(resultfile, "w", encoding="utf-8") as handle:
    json.dump({"outcome": outcome, "message": message, "error_type": error_type,
               "detail": detail, "live": live, "groups": groups,
               "target": target_exists}, handle)
`

const signalStartWaitStopHook = `
real_stop = m.stop_process_group
second_sent = False

def stop_group(proc):
    global second_sent
    if not second_sent:
        second_sent = True
        os.kill(os.getpid(), signal.SIGHUP)
    real_stop(proc)

m.stop_process_group = stop_group
`

const signalStartHookBeforeCommand = `
real_execute = subprocess.Popen._execute_child
hooked = False

def execute_child(self, args, *a, **kw):
    global hooked
    if not hooked:
        hooked = True
        os.kill(os.getpid(), signal.SIGTERM)
    real_execute(self, args, *a, **kw)
    remember(self.pid)

subprocess.Popen._execute_child = execute_child
`

const signalStartHookWhileStarts = `
real_execute = subprocess.Popen._execute_child
hooked = False

def execute_child(self, args, *a, **kw):
    global hooked
    real_execute(self, args, *a, **kw)
    remember(self.pid)
    if not hooked:
        hooked = True
        os.kill(os.getpid(), signal.SIGTERM)

subprocess.Popen._execute_child = execute_child
`

const signalStartHookAfterPopen = `
real_popen = subprocess.Popen
hooked = False

def popen(*a, **kw):
    global hooked
    proc = real_popen(*a, **kw)
    remember(proc.pid)
    if not hooked:
        hooked = True
        os.kill(os.getpid(), signal.SIGTERM)
    return proc

subprocess.Popen = popen
`

const signalStartHookSecondWhileHeld = `
real_raise = m.raise_interrupted
first_marker = os.path.join(os.path.dirname(pidfile), "first-handled")

def handled(signum, frame):
    if not os.path.exists(first_marker):
        with open(first_marker, "w", encoding="utf-8") as handle:
            handle.write(str(signum))
    real_raise(signum, frame)

for signum in m.INTERRUPT_SIGNALS:
    signal.signal(signum, handled)
real_execute = subprocess.Popen._execute_child

def execute_child(self, args, *a, **kw):
    real_execute(self, args, *a, **kw)
    remember(self.pid)
    os.kill(os.getpid(), signal.SIGTERM)
    deadline = time.monotonic() + 110
    while not os.path.exists(first_marker) and time.monotonic() < deadline:
        time.sleep(0.001)
    if not os.path.exists(first_marker):
        sys.stderr.write("second signal hook timed out waiting for first-handled\n")
        raise SystemExit(1)
    os.kill(os.getpid(), signal.SIGHUP)

subprocess.Popen._execute_child = execute_child
`

const signalStartHookNormalExitStop = `
real_stop = m.stop_process_group
hooked = False

def stop_group(proc):
    global hooked
    if not hooked:
        hooked = True
        remember(proc.pid)
        os.kill(os.getpid(), signal.SIGTERM)
    real_stop(proc)

m.stop_process_group = stop_group
`

type signalStartResult struct {
	Outcome   string `json:"outcome"`
	Message   string `json:"message"`
	ErrorType string `json:"error_type"`
	Detail    *int   `json:"detail"`
	Live      []int  `json:"live"`
	Groups    []int  `json:"groups"`
	Target    bool   `json:"target"`
}

func signalStartCommandFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "command.py")
	if err := os.WriteFile(path, []byte(signalStartCommand), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func signalStartDriver(script, hook string, handlers bool) string {
	driver := upgradeProbePrelude + signalStartDriverHead
	if handlers {
		driver += signalStartHandlerSetup
	}
	return driver + hook + signalStartDriverTail
}

func signalStartReadResult(t *testing.T, path string) signalStartResult {
	t.Helper()
	var result signalStartResult
	if err := json.Unmarshal([]byte(mustRead(t, path)), &result); err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return result
}

func signalStartCheckInterrupted(t *testing.T, result signalStartResult, target string) {
	t.Helper()
	if result.Outcome != "interrupted" {
		t.Fatalf("run outcome %q (%s: %s), want interrupted", result.Outcome, result.ErrorType, result.Message)
	}
	t.Logf("interrupted: %s", result.Message)
	want := fmt.Sprintf("signal %d", int(syscall.SIGTERM))
	if result.Message != want {
		t.Fatalf("interrupted message %q, want %q", result.Message, want)
	}
	if len(result.Live) != 0 || len(result.Groups) != 0 {
		t.Fatalf("processes still alive when Interrupted left run: live %v groups %v", result.Live, result.Groups)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("the command wrote %s after the signal: %v", target, err)
	}
	if result.Target {
		t.Fatalf("result says %s appeared", target)
	}
}

func TestRemoteAlphaUpgradeESSignalEndsCommandAtEveryMoment(t *testing.T) {
	t.Parallel()
	command := signalStartCommandFile(t)
	moments := []struct {
		name string
		hook string
		mode string
	}{
		{"before the command exists", signalStartHookBeforeCommand, "wait"},
		{"while the command starts", signalStartHookWhileStarts, "wait"},
		{"right after Popen returns", signalStartHookAfterPopen, "wait"},
		{"while the command is left after a normal exit", signalStartHookNormalExitStop, "leave"},
	}
	for _, moment := range moments {
		moment := moment
		t.Run(moment.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			pidfile := filepath.Join(dir, "command.pid")
			childfile := filepath.Join(dir, "child.pid")
			target := filepath.Join(dir, "changed-host")
			resultfile := filepath.Join(dir, "result.json")
			driver := signalStartDriver(upgradeESPython, moment.hook, true)
			ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
			defer cancel()
			args := []string{"-I", "-B", "-c", driver, repoPath(upgradeESPython),
				pidfile, childfile, target, resultfile, command, moment.mode}
			cmd := exec.CommandContext(ctx, "python3", args...)
			cmd.Dir = dir
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			if err != nil {
				t.Fatalf("signal driver exited %v\nstdout %s\nstderr %s", err, stdout.String(), stderr.String())
			}
			result := signalStartReadResult(t, resultfile)
			signalStartCheckInterrupted(t, result, target)
		})
	}
	t.Run("while a timed-out command is ended", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		pidfile := filepath.Join(dir, "command.pid")
		childfile := filepath.Join(dir, "child.pid")
		target := filepath.Join(dir, "changed-host")
		resultfile := filepath.Join(dir, "result.json")
		driver := signalStartDriver(upgradeESPython, signalStartHookNormalExitStop, true)
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		args := []string{"-I", "-B", "-c", driver, repoPath(upgradeESPython),
			pidfile, childfile, target, resultfile, command, "sleep", "0.5"}
		cmd := exec.CommandContext(ctx, "python3", args...)
		cmd.Dir = dir
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("signal driver exited %v\nstdout %s\nstderr %s", err, stdout.String(), stderr.String())
		}
		result := signalStartReadResult(t, resultfile)
		signalStartCheckInterrupted(t, result, target)
	})
	t.Run("while the command is waited for", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		pidfile := filepath.Join(dir, "command.pid")
		childfile := filepath.Join(dir, "child.pid")
		target := filepath.Join(dir, "changed-host")
		resultfile := filepath.Join(dir, "result.json")
		driver := signalStartDriver(upgradeESPython, "", true)
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		args := []string{"-I", "-B", "-c", driver, repoPath(upgradeESPython),
			pidfile, childfile, target, resultfile, command, "wait"}
		cmd := exec.CommandContext(ctx, "python3", args...)
		cmd.Dir = dir
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		esRulesWaitForFile(t, cmd, childfile, &stdout, &stderr)
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("signal driver exited %v\nstdout %s\nstderr %s", err, stdout.String(), stderr.String())
		}
		result := signalStartReadResult(t, resultfile)
		signalStartCheckInterrupted(t, result, target)
	})
}

func TestRemoteAlphaUpgradeESSignalEndsCommandWithSecondSignal(t *testing.T) {
	t.Parallel()
	command := signalStartCommandFile(t)
	t.Run("at the start", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		pidfile := filepath.Join(dir, "command.pid")
		childfile := filepath.Join(dir, "child.pid")
		target := filepath.Join(dir, "changed-host")
		resultfile := filepath.Join(dir, "result.json")
		driver := signalStartDriver(upgradeESPython, signalStartHookWhileStarts+signalStartWaitStopHook, true)
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		args := []string{"-I", "-B", "-c", driver, repoPath(upgradeESPython),
			pidfile, childfile, target, resultfile, command, "wait"}
		cmd := exec.CommandContext(ctx, "python3", args...)
		cmd.Dir = dir
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("signal driver exited %v\nstdout %s\nstderr %s", err, stdout.String(), stderr.String())
		}
		result := signalStartReadResult(t, resultfile)
		signalStartCheckInterrupted(t, result, target)
	})
	t.Run("while the first is still held at the start", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		pidfile := filepath.Join(dir, "command.pid")
		childfile := filepath.Join(dir, "child.pid")
		target := filepath.Join(dir, "changed-host")
		resultfile := filepath.Join(dir, "result.json")
		driver := signalStartDriver(upgradeESPython, signalStartHookSecondWhileHeld, true)
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		args := []string{"-I", "-B", "-c", driver, repoPath(upgradeESPython),
			pidfile, childfile, target, resultfile, command, "wait"}
		cmd := exec.CommandContext(ctx, "python3", args...)
		cmd.Dir = dir
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("signal driver exited %v\nstdout %s\nstderr %s", err, stdout.String(), stderr.String())
		}
		result := signalStartReadResult(t, resultfile)
		signalStartCheckInterrupted(t, result, target)
	})
	t.Run("during the wait", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		pidfile := filepath.Join(dir, "command.pid")
		childfile := filepath.Join(dir, "child.pid")
		target := filepath.Join(dir, "changed-host")
		resultfile := filepath.Join(dir, "result.json")
		driver := signalStartDriver(upgradeESPython, signalStartWaitStopHook, true)
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		args := []string{"-I", "-B", "-c", driver, repoPath(upgradeESPython),
			pidfile, childfile, target, resultfile, command, "wait"}
		cmd := exec.CommandContext(ctx, "python3", args...)
		cmd.Dir = dir
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		esRulesWaitForFile(t, cmd, childfile, &stdout, &stderr)
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("signal driver exited %v\nstdout %s\nstderr %s", err, stdout.String(), stderr.String())
		}
		result := signalStartReadResult(t, resultfile)
		signalStartCheckInterrupted(t, result, target)
	})
}

const signalStartSettingsScript = `import json, signal

def status_masks():
    try:
        with open("/proc/self/status", encoding="utf-8") as handle:
            lines = handle.readlines()
    except OSError:
        return None
    masks = {}
    for line in lines:
        if line.startswith(("SigBlk:", "SigIgn:", "SigCgt:")):
            key, _, value = line.partition(":")
            masks[key] = value.strip()
    return masks

blocked = [int(signum) for signum in signal.pthread_sigmask(signal.SIG_BLOCK, [])]
ignored = []
caught = []
for signum in range(1, signal.NSIG):
    try:
        handler = signal.getsignal(signum)
    except (OSError, ValueError):
        continue
    if handler == signal.SIG_IGN:
        ignored.append(signum)
    elif callable(handler):
        caught.append(signum)
print(json.dumps({"blocked": sorted(blocked), "ignored": sorted(ignored),
                  "caught": sorted(caught), "status": status_masks()}))
`

func TestRemoteAlphaUpgradeESCommandSignalSettingsMatchBaseline(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	settings := filepath.Join(dir, "settings.py")
	if err := os.WriteFile(settings, []byte(signalStartSettingsScript), 0o600); err != nil {
		t.Fatal(err)
	}
	driver := upgradeProbePrelude + `
import signal as sig
import subprocess

for signum in m.INTERRUPT_SIGNALS:
    sig.signal(signum, m.raise_interrupted)
sig.signal(sig.SIGUSR1, sig.SIG_IGN)
sig.pthread_sigmask(sig.SIG_BLOCK, [sig.SIGUSR2])
baseline = subprocess.run([sys.executable, "-I", sys.argv[2]], capture_output=True, text=True, check=True)
through_run = m.run([sys.executable, "-I", sys.argv[2]], timeout=60)
print(json.dumps({"baseline": json.loads(baseline.stdout), "through_run": json.loads(through_run.stdout)}))
`
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-I", "-B", "-c", driver, repoPath(upgradeESPython), settings)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("settings driver exited %v\nstdout %s\nstderr %s", err, stdout.String(), stderr.String())
	}
	type view struct {
		Blocked []int             `json:"blocked"`
		Ignored []int             `json:"ignored"`
		Caught  []int             `json:"caught"`
		Status  map[string]string `json:"status"`
	}
	var got struct {
		Baseline   view `json:"baseline"`
		ThroughRun view `json:"through_run"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("settings output: %v: %s", err, stdout.String())
	}
	if fmt.Sprint(got.Baseline.Blocked) != fmt.Sprint(got.ThroughRun.Blocked) {
		t.Fatalf("blocked signals changed: baseline %v, run %v", got.Baseline.Blocked, got.ThroughRun.Blocked)
	}
	if fmt.Sprint(got.Baseline.Ignored) != fmt.Sprint(got.ThroughRun.Ignored) {
		t.Fatalf("ignored signals changed: baseline %v, run %v", got.Baseline.Ignored, got.ThroughRun.Ignored)
	}
	if fmt.Sprint(got.Baseline.Caught) != fmt.Sprint(got.ThroughRun.Caught) {
		t.Fatalf("caught signals changed: baseline %v, run %v", got.Baseline.Caught, got.ThroughRun.Caught)
	}
	for _, signum := range []int{int(syscall.SIGTERM), int(syscall.SIGHUP), int(syscall.SIGINT)} {
		for _, blocked := range got.ThroughRun.Blocked {
			if blocked == signum {
				t.Fatalf("the command has signal %d blocked", signum)
			}
		}
		for _, ignored := range got.ThroughRun.Ignored {
			if ignored == signum {
				t.Fatalf("the command has signal %d ignored", signum)
			}
		}
	}
	if runtime.GOOS == "linux" {
		if len(got.Baseline.Status) == 0 || len(got.ThroughRun.Status) == 0 {
			t.Fatal("Linux /proc/self/status gave no signal masks")
		}
		for key, value := range got.Baseline.Status {
			if got.ThroughRun.Status[key] != value {
				t.Fatalf("%s changed: baseline %q, run %q", key, value, got.ThroughRun.Status[key])
			}
		}
	}
}

func TestRemoteAlphaUpgradeESApplySignalDuringCommandStartRollsBack(t *testing.T) {
	t.Parallel()
	helper := filepath.Join(t.TempDir(), "esconfigcheck")
	if err := os.WriteFile(helper, []byte(esRulesShellConfigCheck), 0o755); err != nil {
		t.Fatal(err)
	}
	h := newUpgradeHost(t, helper)
	realSystemctl := filepath.Join(h.bin, "systemctl-real")
	if err := os.Rename(filepath.Join(h.bin, "systemctl"), realSystemctl); err != nil {
		t.Fatal(err)
	}
	wrapper := fmt.Sprintf(`#!/usr/bin/env bash
set -u
s="$FAKE_STATE"
if [[ "$1 $2" == "stop es" && ! -e "$s/stop-es-armed" ]]
then
    touch "$s/stop-es-armed"
    (
        exec python3 -I -c '
import os, signal, sys, time
signal.signal(signal.SIGTERM, signal.SIG_DFL)
release = os.path.join(os.environ["FAKE_STATE"], "let-systemctl-go")
deadline = time.monotonic() + 110
while not os.path.exists(release) and time.monotonic() < deadline:
    time.sleep(0.01)
if not os.path.exists(release):
    sys.stderr.write("systemctl stop stand-in timed out waiting for let-systemctl-go\n")
    raise SystemExit(1)
path = os.path.join(os.environ["FAKE_HOST_ROOT"], "etc/execution-substrate/command-changed-host")
with open(path, "w", encoding="utf-8") as handle:
    handle.write("x")
'
    ) >/dev/null 2>&1 &
    touch "$s/stop-es-ready"
fi
exec %q "$@"
`, realSystemctl)
	if err := os.WriteFile(filepath.Join(h.bin, "systemctl"), []byte(wrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	before := h.snapshot()
	driver := upgradeProbePrelude + `
import os
import signal
import subprocess
import time

real_execute = subprocess.Popen._execute_child
fired = False

def execute_child(self, args, *a, **kw):
    global fired
    real_execute(self, args, *a, **kw)
    if not fired and len(args) > 2 and os.path.basename(str(args[0])) == "systemctl":
        if args[1] == "stop" and args[2] == "es":
            fired = True
            ready = os.path.join(os.environ["FAKE_STATE"], "stop-es-ready")
            deadline = time.monotonic() + 110
            while not os.path.exists(ready) and time.monotonic() < deadline:
                time.sleep(0.001)
            if not os.path.exists(ready):
                sys.stderr.write("systemctl stop hook timed out waiting for stop-es-ready\n")
                raise SystemExit(1)
            pidfile = os.path.join(os.environ["FAKE_STATE"], "signalled-child.pid")
            with open(pidfile, "w", encoding="utf-8") as handle:
                handle.write(str(self.pid))
            os.kill(os.getpid(), signal.SIGTERM)

subprocess.Popen._execute_child = execute_child
raise SystemExit(m.main(sys.argv[2:]))
`
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-I", "-B", "-c", driver, repoPath(upgradeESPython),
		"--host-root", h.root, "apply", "--payload", h.payload, "--commit", h.commit)
	cmd.Dir = h.state
	cmd.Env = h.environ()
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 1 || !strings.Contains(stderr.String(), "result rolled_back") {
		t.Fatalf("apply after the signal: %v\nstdout %s\nstderr %s", err, stdout.String(), stderr.String())
	}
	t.Logf("refusal: %s", strings.TrimSpace(stderr.String()))
	assertRestored(t, before, h.snapshot())
	_, summary := readSummary(t, h)
	if summary["result"] != "rolled_back" || !strings.Contains(fmt.Sprint(summary["failure"]), "Interrupted") {
		t.Fatalf("summary result %v, failure %v", summary["result"], summary["failure"])
	}
	pidData := mustRead(t, filepath.Join(h.state, "signalled-child.pid"))
	pid, err := strconv.Atoi(strings.TrimSpace(pidData))
	if err != nil {
		t.Fatal(err)
	}
	release := filepath.Join(h.state, "let-systemctl-go")
	if err := os.WriteFile(release, []byte("go"), 0o600); err != nil {
		t.Fatal(err)
	}
	changed := h.path("etc/execution-substrate/command-changed-host")
	_, statErr := os.Stat(changed)
	groupErr := syscall.Kill(-pid, 0)
	if groupErr == nil || (groupErr != nil && !errors.Is(groupErr, syscall.ESRCH)) || statErr == nil {
		t.Fatalf("the signalled command went on: process group %d kill %v, host file %s stat %v",
			pid, groupErr, changed, statErr)
	}
}

func TestRemoteAlphaUpgradeESRunUnstartableAndOutsideApply(t *testing.T) {
	t.Parallel()
	t.Run("a missing command fails as before", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		missing := filepath.Join(dir, "missing-command")
		driver := upgradeProbePrelude + `
import subprocess

def describe(exc):
    return {"type": type(exc).__name__, "errno": getattr(exc, "errno", None),
            "filename": os.fsdecode(getattr(exc, "filename", "") or ""), "text": str(exc)}

direct = None
try:
    subprocess.Popen([sys.argv[2]])
except BaseException as exc:
    direct = describe(exc)
run = None
try:
    m.run([sys.argv[2]], timeout=60)
except BaseException as exc:
    run = describe(exc)
print(json.dumps({"direct": direct, "run": run}))
`
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "python3", "-I", "-B", "-c", driver, repoPath(upgradeESPython), missing)
		cmd.Dir = dir
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("missing command driver exited %v\nstdout %s\nstderr %s", err, stdout.String(), stderr.String())
		}
		var got struct {
			Direct map[string]any `json:"direct"`
			Run    map[string]any `json:"run"`
		}
		if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
			t.Fatalf("missing command output: %v: %s", err, stdout.String())
		}
		t.Logf("missing command: %v", got.Run)
		if fmt.Sprint(got.Direct) != fmt.Sprint(got.Run) {
			t.Fatalf("m.run failure %v differs from subprocess.Popen failure %v", got.Run, got.Direct)
		}
	})
	t.Run("a signal while a missing command fails is not lost", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		missing := filepath.Join(dir, "missing-command")
		driver := upgradeProbePrelude + `
import signal
import subprocess

for signum in m.INTERRUPT_SIGNALS:
    signal.signal(signum, m.raise_interrupted)
real_execute = subprocess.Popen._execute_child

def execute_child(self, args, *a, **kw):
    try:
        return real_execute(self, args, *a, **kw)
    finally:
        os.kill(os.getpid(), signal.SIGTERM)

subprocess.Popen._execute_child = execute_child
outcome = "returned"
message = ""
error_type = ""
try:
    m.run([sys.argv[2]], timeout=60)
except m.Interrupted as exc:
    outcome = "interrupted"
    message = str(exc)
except BaseException as exc:
    outcome = "error"
    error_type = type(exc).__name__
    message = str(exc)
print(json.dumps({"outcome": outcome, "message": message, "error_type": error_type}))
`
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "python3", "-I", "-B", "-c", driver, repoPath(upgradeESPython), missing)
		cmd.Dir = dir
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("failed start driver exited %v\nstdout %s\nstderr %s", err, stdout.String(), stderr.String())
		}
		var got struct {
			Outcome   string `json:"outcome"`
			Message   string `json:"message"`
			ErrorType string `json:"error_type"`
		}
		if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
			t.Fatalf("failed start output: %v: %s", err, stdout.String())
		}
		t.Logf("interrupted: %s", got.Message)
		want := fmt.Sprintf("signal %d", int(syscall.SIGTERM))
		if got.Outcome != "interrupted" || got.Message != want {
			t.Fatalf("outcome %q message %q (%s), want interrupted with %q", got.Outcome, got.Message, got.ErrorType, want)
		}
	})
	command := signalStartCommandFile(t)
	t.Run("Ctrl-C outside apply", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		pidfile := filepath.Join(dir, "command.pid")
		childfile := filepath.Join(dir, "child.pid")
		target := filepath.Join(dir, "changed-host")
		resultfile := filepath.Join(dir, "result.json")
		driver := upgradeProbePrelude + `
import json
import os
import signal
import subprocess
import time

# Python leaves Ctrl-C ignored when the test itself was started that way.
signal.signal(signal.SIGINT, signal.default_int_handler)
pidfile, childfile, target, resultfile = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
command = [sys.executable, "-I", sys.argv[6], pidfile, childfile, target, "wait"]
outcome = "returned"
message = ""
try:
    m.run(command, timeout=60)
except KeyboardInterrupt:
    outcome = "keyboard_interrupt"
    message = "keyboard interrupt"
except BaseException as exc:
    outcome = "error"
    message = type(exc).__name__ + ": " + str(exc)
def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True
pids = []
for path in (pidfile, childfile):
    try:
        with open(path, encoding="utf-8") as handle:
            pids.append(int(handle.read().strip()))
    except (OSError, ValueError):
        pass
live = [pid for pid in pids if alive(pid)]
with open(resultfile, "w", encoding="utf-8") as handle:
    json.dump({"outcome": outcome, "message": message, "live": live,
               "target": os.path.exists(target)}, handle)
`
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		args := []string{"-I", "-B", "-c", driver, repoPath(upgradeESPython),
			pidfile, childfile, target, resultfile, command}
		cmd := exec.CommandContext(ctx, "python3", args...)
		cmd.Dir = dir
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		esRulesWaitForFile(t, cmd, childfile, &stdout, &stderr)
		if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("Ctrl-C driver exited %v\nstdout %s\nstderr %s", err, stdout.String(), stderr.String())
		}
		var got struct {
			Outcome string `json:"outcome"`
			Message string `json:"message"`
			Live    []int  `json:"live"`
			Target  bool   `json:"target"`
		}
		if err := json.Unmarshal([]byte(mustRead(t, resultfile)), &got); err != nil {
			t.Fatal(err)
		}
		t.Logf("Ctrl-C: %s", got.Message)
		if got.Outcome != "keyboard_interrupt" || len(got.Live) != 0 || got.Target {
			t.Fatalf("Ctrl-C outside apply: %+v", got)
		}
	})
	t.Run("a time limit outside apply", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		pidfile := filepath.Join(dir, "command.pid")
		childfile := filepath.Join(dir, "child.pid")
		target := filepath.Join(dir, "changed-host")
		resultfile := filepath.Join(dir, "result.json")
		driver := signalStartDriver(upgradeESPython, "", false)
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		args := []string{"-I", "-B", "-c", driver, repoPath(upgradeESPython),
			pidfile, childfile, target, resultfile, command, "sleep", "0.5"}
		cmd := exec.CommandContext(ctx, "python3", args...)
		cmd.Dir = dir
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("timeout driver exited %v\nstdout %s\nstderr %s", err, stdout.String(), stderr.String())
		}
		result := signalStartReadResult(t, resultfile)
		t.Logf("time limit: %s: %s", result.ErrorType, result.Message)
		if result.Outcome != "error" || result.ErrorType != "Refusal" || !strings.HasSuffix(result.Message, " did not finish within 0.5 s") {
			t.Fatalf("time limit result %+v", result)
		}
		if len(result.Live) != 0 || len(result.Groups) != 0 || result.Target {
			t.Fatalf("time limit left processes or wrote target: %+v", result)
		}
	})
	t.Run("children left after a normal exit outside apply", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		pidfile := filepath.Join(dir, "command.pid")
		childfile := filepath.Join(dir, "child.pid")
		target := filepath.Join(dir, "changed-host")
		resultfile := filepath.Join(dir, "result.json")
		driver := signalStartDriver(upgradeESPython, "", false)
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		args := []string{"-I", "-B", "-c", driver, repoPath(upgradeESPython),
			pidfile, childfile, target, resultfile, command, "leave"}
		cmd := exec.CommandContext(ctx, "python3", args...)
		cmd.Dir = dir
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("leftover driver exited %v\nstdout %s\nstderr %s", err, stdout.String(), stderr.String())
		}
		result := signalStartReadResult(t, resultfile)
		if result.Outcome != "returned" || result.Detail == nil || *result.Detail != 0 {
			t.Fatalf("leftover run result %+v", result)
		}
		if len(result.Live) != 0 || len(result.Groups) != 0 {
			t.Fatalf("leftover children alive after run returned: live %v groups %v", result.Live, result.Groups)
		}
		if result.Target {
			t.Fatalf("a left child wrote %s", target)
		}
	})
}
