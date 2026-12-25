package scripts_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const waitingStatusMktempStandIn = `#!/usr/bin/env python3
import os
import sys
import time

if any("client-run-request-status" in arg for arg in sys.argv[1:]):
    with open(os.environ["STUB_MKTEMP_WAIT_MARKER"], "w", encoding="utf-8") as handle:
        handle.write("waiting\n")
    release = os.environ["STUB_MKTEMP_RELEASE"]
    deadline = time.monotonic() + 50
    while not os.path.exists(release) and time.monotonic() < deadline:
        time.sleep(0.02)
    if not os.path.exists(release):
        sys.exit(1)
real = os.environ["STUB_REAL_MKTEMP"]
os.execv(real, [real] + sys.argv[1:])
`

const signalIgnoringStatusMktempStandIn = `#!/usr/bin/env python3
import os
import signal
import subprocess
import sys
import time

args = sys.argv[1:]
if any("client-run-request-status" in arg for arg in args):
    marker = os.environ["STUB_MKTEMP_WAIT_MARKER"]
    skip = int(os.environ.get("STUB_MKTEMP_SKIP", "0"))
    count_path = marker + ".count"
    seen = 0
    if os.path.exists(count_path):
        with open(count_path, encoding="utf-8") as handle:
            seen = int(handle.read().strip() or "0")
    if seen < skip:
        with open(count_path, "w", encoding="utf-8") as handle:
            handle.write(str(seen + 1))
    else:
        real = os.environ["STUB_REAL_MKTEMP"]
        result = subprocess.run([real] + args, capture_output=True, text=True)
        if result.returncode != 0:
            sys.exit(result.returncode)
        sys.stdout.write(result.stdout)
        sys.stdout.flush()
        got_signal = [False]
        def on_signal(signum, frame):
            got_signal[0] = True
        signal.signal(signal.SIGINT, on_signal)
        with open(marker, "w", encoding="utf-8") as handle:
            handle.write("waiting\n")
        deadline = time.monotonic() + 50
        while not got_signal[0] and time.monotonic() < deadline:
            time.sleep(0.02)
        if not got_signal[0]:
            sys.exit(1)
        sys.exit(0)
real = os.environ["STUB_REAL_MKTEMP"]
os.execv(real, [real] + sys.argv[1:])
`

const requestPIDFolderMktempStandIn = `#!/usr/bin/env python3
import os
import subprocess
import sys

args = sys.argv[1:]
real = os.environ["STUB_REAL_MKTEMP"]
if "-d" in args:
    result = subprocess.run([real] + args, capture_output=True, text=True)
    if result.returncode != 0:
        sys.stderr.write(result.stderr)
        sys.exit(result.returncode)
    folder = result.stdout.strip()
    os.mkdir(os.path.join(folder, "request.pid"))
    sys.stdout.write(result.stdout)
    sys.exit(0)
os.execv(real, [real] + args)
`

type waitingStatusMktempCase struct {
	name   string
	script string
	args   func(t *testing.T, ws clientStubWorkspace) []string
	extra  func(t *testing.T, ws clientStubWorkspace) map[string]string
}

func waitingStatusMktempCases() []waitingStatusMktempCase {
	return []waitingStatusMktempCase{
		{
			name:   "submit",
			script: "scripts/40_submit.sh",
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"SUBMIT_JSON": writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`)}
			},
		},
		{
			name:   "lifecycle",
			script: "scripts/50_lifecycle.sh",
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"RUN_ID": "run-0123456789abcdef"}
			},
		},
		{
			name:   "execute_loop",
			script: "scripts/60_execute_loop.sh",
			args: func(t *testing.T, ws clientStubWorkspace) []string {
				return []string{"--artifact-digest", stubRunDigest, executeLoopSpec(t, t.TempDir(), false)}
			},
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": ""}
			},
		},
	}
}

// A signal during the status mktemp of client_run_request must leave neither
// an empty status file nor a temporary folder.
func TestClientRunRequestLeavesNoStatusFileWhenSignalArrivesAtMktemp(t *testing.T) {
	for _, tc := range waitingStatusMktempCases() {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			realMktemp, err := exec.LookPath("mktemp")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(ws.bin, "mktemp"), []byte(waitingStatusMktempStandIn), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(ws.log, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(ws.dir, "mktemp-waiting")
			release := filepath.Join(ws.dir, "mktemp-release")
			outputPath := filepath.Join(ws.dir, "helper-output.txt")
			outputFile, err := os.Create(outputPath)
			if err != nil {
				t.Fatal(err)
			}
			defer outputFile.Close()
			extra := map[string]string{
				"STUB_MKTEMP_WAIT_MARKER": marker,
				"STUB_MKTEMP_RELEASE":     release,
				"STUB_REAL_MKTEMP":        realMktemp,
			}
			for name, value := range tc.extra(t, ws) {
				extra[name] = value
			}
			args := []string(nil)
			if tc.args != nil {
				args = tc.args(t, ws)
			}
			cmd := exec.Command("bash", append([]string{repoPath(tc.script)}, args...)...)
			cmd.Dir = executionSubstrateRepoRoot
			cmd.Env = ws.env(extra)
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			cmd.Stdout = outputFile
			cmd.Stderr = outputFile
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			pgid := cmd.Process.Pid
			defer func() {
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
			}()
			done := make(chan error, 1)
			go func() {
				done <- cmd.Wait()
			}()
			const limit = 60 * time.Second
			deadline := time.Now().Add(limit)
			for {
				if _, err := os.Stat(marker); err == nil {
					break
				} else if !errors.Is(err, os.ErrNotExist) {
					t.Fatal(err)
				}
				select {
				case err := <-done:
					t.Fatalf("%s ended before status mktemp waited: %v\n%s", tc.script, err, readTestFile(t, outputPath))
				default:
				}
				if time.Now().After(deadline) {
					t.Fatalf("%s did not reach status mktemp within %s", tc.script, limit)
				}
				time.Sleep(10 * time.Millisecond)
			}
			if err := syscall.Kill(cmd.Process.Pid, syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(release, []byte("release\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			var waitErr error
			timer := time.NewTimer(limit)
			select {
			case waitErr = <-done:
				timer.Stop()
			case <-timer.C:
				t.Fatalf("%s did not end within %s after SIGTERM", tc.script, limit)
			}
			exitErr, ok := waitErr.(*exec.ExitError)
			if !ok {
				t.Fatalf("%s ended without a signal: %v", tc.script, waitErr)
			}
			status, ok := exitErr.Sys().(syscall.WaitStatus)
			if !ok || !status.Signaled() || status.Signal() != syscall.SIGTERM {
				t.Fatalf("%s ended with %v, want termination by SIGTERM:\n%s", tc.script, status, readTestFile(t, outputPath))
			}
			wantNoLeftoverTempFiles(t, ws.dir)
		})
	}
}

// A SIGINT that arrives while the status mktemp runs must end the script by
// SIGINT even when mktemp ignores the signal and ends with 0, and must not
// send the submit request or leave a file behind.
func TestClientRunRequestEndsBySIGINTWhenStatusMktempIgnoresIt(t *testing.T) {
	for _, tc := range []struct {
		name      string
		script    string
		args      func(t *testing.T, ws clientStubWorkspace) []string
		extra     func(t *testing.T, ws clientStubWorkspace) map[string]string
		skip      string
		wantCalls string
	}{
		{
			name:   "submit",
			script: "scripts/40_submit.sh",
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"SUBMIT_JSON": writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`)}
			},
		},
		{
			name:   "execute_loop",
			script: "scripts/60_execute_loop.sh",
			args: func(t *testing.T, ws clientStubWorkspace) []string {
				return []string{"--artifact-digest", stubRunDigest, executeLoopSpec(t, t.TempDir(), false)}
			},
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": ""}
			},
			skip:      "1",
			wantCalls: "POST /v1/executions:prepare",
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			realMktemp, err := exec.LookPath("mktemp")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(ws.bin, "mktemp"), []byte(signalIgnoringStatusMktempStandIn), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(ws.log, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(ws.dir, "mktemp-waiting")
			outputPath := filepath.Join(ws.dir, "helper-output.txt")
			outputFile, err := os.Create(outputPath)
			if err != nil {
				t.Fatal(err)
			}
			defer outputFile.Close()
			extra := map[string]string{
				"STUB_MKTEMP_WAIT_MARKER": marker,
				"STUB_REAL_MKTEMP":        realMktemp,
			}
			if tc.skip != "" {
				extra["STUB_MKTEMP_SKIP"] = tc.skip
			}
			for name, value := range tc.extra(t, ws) {
				extra[name] = value
			}
			args := []string(nil)
			if tc.args != nil {
				args = tc.args(t, ws)
			}
			cmd := exec.Command("bash", append([]string{repoPath(tc.script)}, args...)...)
			cmd.Dir = executionSubstrateRepoRoot
			cmd.Env = ws.env(extra)
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			cmd.Stdout = outputFile
			cmd.Stderr = outputFile
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			pgid := cmd.Process.Pid
			defer func() {
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
			}()
			done := make(chan error, 1)
			go func() {
				done <- cmd.Wait()
			}()
			const limit = 60 * time.Second
			deadline := time.Now().Add(limit)
			for {
				if _, err := os.Stat(marker); err == nil {
					break
				} else if !errors.Is(err, os.ErrNotExist) {
					t.Fatal(err)
				}
				select {
				case err := <-done:
					t.Fatalf("%s ended before status mktemp waited: %v\n%s", tc.script, err, readTestFile(t, outputPath))
				default:
				}
				if time.Now().After(deadline) {
					t.Fatalf("%s did not reach status mktemp within %s", tc.script, limit)
				}
				time.Sleep(10 * time.Millisecond)
			}
			if err := syscall.Kill(-pgid, syscall.SIGINT); err != nil {
				t.Fatal(err)
			}
			var waitErr error
			timer := time.NewTimer(limit)
			select {
			case waitErr = <-done:
				timer.Stop()
			case <-timer.C:
				t.Fatalf("%s did not end within %s after SIGINT", tc.script, limit)
			}
			exitErr, ok := waitErr.(*exec.ExitError)
			if !ok {
				t.Fatalf("%s ended without a signal: %v", tc.script, waitErr)
			}
			status, ok := exitErr.Sys().(syscall.WaitStatus)
			if !ok || !status.Signaled() || status.Signal() != syscall.SIGINT {
				t.Fatalf("%s ended with %v, want termination by SIGINT:\n%s", tc.script, status, readTestFile(t, outputPath))
			}
			calls := readStubCurlCalls(t, ws.log)
			if got := strings.Join(stubCallPaths(calls), "\n"); got != tc.wantCalls {
				t.Fatalf("%s requests\n  %s\nwant\n  %s\n%s", tc.script, got, tc.wantCalls, readTestFile(t, outputPath))
			}
			wantNoLeftoverTempFiles(t, ws.dir)
		})
	}
}

// The cleanup only removes this run's own temporary folder, not a folder
// another program or an earlier process left under a similar name.
func TestClientScriptsKeepForeignTemporaryFolders(t *testing.T) {
	for _, tc := range []struct {
		name   string
		signal syscall.Signal
	}{
		{name: "normal_end"},
		{name: "SIGTERM", signal: syscall.SIGTERM},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			if err := os.WriteFile(ws.log, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			wrapper := "mkdir \"$TMPDIR/tmp.$$.other\"\n" +
				"mkdir \"$TMPDIR/execution-substrate-client.$(( $$ + 1 )).other\"\n" +
				"printf 'keep\\n' > \"$TMPDIR/tmp.$$.other/file\"\n" +
				"printf 'keep\\n' > \"$TMPDIR/execution-substrate-client.$(( $$ + 1 )).other/file\"\n" +
				"exec bash \"$1\"\n"
			extra := map[string]string{
				"SUBMIT_JSON": writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`),
			}
			waitMarker := filepath.Join(ws.dir, "submit-waiting")
			if tc.signal != 0 {
				extra["STUB_SUBMIT_WAIT_MARKER"] = waitMarker
			}
			outputPath := filepath.Join(ws.dir, "helper-output.txt")
			outputFile, err := os.Create(outputPath)
			if err != nil {
				t.Fatal(err)
			}
			defer outputFile.Close()
			const limit = 60 * time.Second
			ctx, cancel := context.WithTimeout(context.Background(), limit)
			defer cancel()
			cmd := exec.CommandContext(ctx, "bash", "-c", wrapper, "foreign-folders", repoPath("scripts/40_submit.sh"))
			cmd.Dir = executionSubstrateRepoRoot
			cmd.Env = ws.env(extra)
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			cmd.Cancel = func() error {
				return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
			cmd.WaitDelay = limit
			cmd.Stdout = outputFile
			cmd.Stderr = outputFile
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			pgid := cmd.Process.Pid
			defer func() {
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
			}()
			done := make(chan error, 1)
			go func() {
				done <- cmd.Wait()
			}()
			var waitErr error
			if tc.signal != 0 {
				deadline := time.Now().Add(limit)
				for {
					if _, err := os.Stat(waitMarker); err == nil {
						break
					} else if !errors.Is(err, os.ErrNotExist) {
						t.Fatal(err)
					}
					select {
					case err := <-done:
						t.Fatalf("submit ended before its request waited: %v\n%s", err, readTestFile(t, outputPath))
					default:
					}
					if time.Now().After(deadline) {
						t.Fatalf("submit did not reach its request within %s", limit)
					}
					time.Sleep(10 * time.Millisecond)
				}
				if err := syscall.Kill(cmd.Process.Pid, tc.signal); err != nil {
					t.Fatal(err)
				}
				timer := time.NewTimer(limit)
				select {
				case waitErr = <-done:
					timer.Stop()
				case <-timer.C:
					t.Fatalf("submit did not end within %s after %s", limit, tc.signal)
				}
				exitErr, ok := waitErr.(*exec.ExitError)
				if !ok {
					t.Fatalf("submit ended without a signal: %v", waitErr)
				}
				status, ok := exitErr.Sys().(syscall.WaitStatus)
				if !ok || !status.Signaled() || status.Signal() != tc.signal {
					t.Fatalf("submit ended with %v, want signal %s", status, tc.signal)
				}
			} else {
				timer := time.NewTimer(limit)
				select {
				case waitErr = <-done:
					timer.Stop()
				case <-timer.C:
					t.Fatalf("submit did not end within %s", limit)
				}
				if waitErr != nil {
					t.Fatalf("submit ended with %v:\n%s", waitErr, readTestFile(t, outputPath))
				}
			}
			pid := cmd.Process.Pid
			foreign := []string{
				filepath.Join(ws.dir, "tmp."+strconv.Itoa(pid)+".other"),
				filepath.Join(ws.dir, "execution-substrate-client."+strconv.Itoa(pid+1)+".other"),
			}
			for _, folder := range foreign {
				body, err := os.ReadFile(filepath.Join(folder, "file"))
				if err != nil {
					t.Fatalf("foreign folder is gone: %v", err)
				}
				if string(body) != "keep\n" {
					t.Errorf("foreign folder file %s holds %q, want keep", folder, body)
				}
			}
			entries, err := os.ReadDir(ws.dir)
			if err != nil {
				t.Fatal(err)
			}
			ownPrefix := "execution-substrate-client." + strconv.Itoa(pid) + "."
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), ownPrefix) {
					t.Errorf("left this run's temporary folder %s", entry.Name())
				}
			}
		})
	}
}

// A run folder whose request.pid cannot be written must be a temporary-file
// failure with exit 125 and no request, not curl's own exit 1 or 2.
func TestClientScriptsReportUnwritableRequestPIDAsTemporaryFailure(t *testing.T) {
	t.Run("submit", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		realMktemp, err := exec.LookPath("mktemp")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ws.bin, "mktemp"), []byte(requestPIDFolderMktempStandIn), 0o700); err != nil {
			t.Fatal(err)
		}
		submitPath := writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`)
		run := ws.run(t, "bash", "scripts/40_submit.sh", nil, map[string]string{
			"SUBMIT_JSON":      submitPath,
			"STUB_REAL_MKTEMP": realMktemp,
		})
		want := clientRequestLine(t, ws, "POST", "https://es.stub.test:8445/v1/executions:submit", submitPath) +
			temporaryFileFailureReport("submit", ws.dir)
		if run.exitCode != temporaryFileExitCode || len(run.calls) != 0 || run.output != want {
			t.Fatalf("exit code %d with requests %v, want %d and none:\n%s\nwant:\n%s",
				run.exitCode, stubCallPaths(run.calls), temporaryFileExitCode, run.output, want)
		}
		wantNoLeftoverTempFiles(t, ws.dir)
	})
	t.Run("execute_loop", func(t *testing.T) {
		ws := newClientStubWorkspace(t)
		realMktemp, err := exec.LookPath("mktemp")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ws.bin, "mktemp"), []byte(requestPIDFolderMktempStandIn), 0o700); err != nil {
			t.Fatal(err)
		}
		spec := executeLoopSpec(t, t.TempDir(), false)
		run := ws.run(t, "bash", "scripts/60_execute_loop.sh",
			[]string{"--artifact-digest", stubRunDigest, spec},
			map[string]string{
				"WORKDIR_BASE":     filepath.Join(ws.dir, "workdirs"),
				"AGS_URL":          "",
				"STUB_REAL_MKTEMP": realMktemp,
			})
		if run.exitCode != temporaryFileExitCode || len(run.calls) != 0 {
			t.Fatalf("exit code %d with requests %v, want %d and none:\n%s",
				run.exitCode, stubCallPaths(run.calls), temporaryFileExitCode, run.output)
		}
		if len(run.workdirs) != 1 {
			t.Fatalf("expected one workdir, found %v:\n%s", run.workdirs, run.output)
		}
		want := "workdir=" + run.workdirs[0] + "\n" +
			"publish: skipped artifact_digest=" + stubRunDigest + "\n" +
			temporaryFileFailureReport("prepare", ws.dir)
		if run.output != want {
			t.Fatalf("output\ngot:\n%s\nwant:\n%s", run.output, want)
		}
		summary := readExecuteLoopSummary(t, run)
		if summary.OK ||
			summary.FailedPhase != "prepare" ||
			summary.FailureCategory != temporaryFileCategory ||
			summary.ErrorCode != temporaryFileError ||
			summary.Message != "cannot create a temporary file in "+ws.dir {
			t.Fatalf("summary %+v, want temporary-file failure before prepare", summary)
		}
		wantNoLeftoverTempFiles(t, ws.dir)
	})
}
