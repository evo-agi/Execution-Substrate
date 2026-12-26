package scripts_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

const waitingSleepStandIn = `#!/usr/bin/env python3
import os
import sys
import time

with open(os.environ["STUB_SLEEP_STARTED_MARKER"], "w", encoding="utf-8") as handle:
    handle.write("sleeping\n")
release = os.environ["STUB_SLEEP_RELEASE"]
deadline = time.monotonic() + 50
while not os.path.exists(release) and time.monotonic() < deadline:
    time.sleep(0.02)
if not os.path.exists(release):
    sys.stderr.write("stand-in sleep timed out waiting for its release file\n")
    raise SystemExit(1)
`

// A SIGINT sent to the loop alone used to end its sleep and let the loop go
// on. It must end the loop with the signal, as Ctrl-C does when it reaches
// the whole group.
func TestExecuteLoopEndsOnSIGINTDuringSleep(t *testing.T) {
	ws := newClientStubWorkspace(t)
	if err := os.WriteFile(filepath.Join(ws.bin, "sleep"), []byte(waitingSleepStandIn), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ws.log, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	started := filepath.Join(ws.dir, "sleep-started")
	release := filepath.Join(ws.dir, "sleep-release")
	outputPath := filepath.Join(ws.dir, "helper-output.txt")
	outputFile, err := os.Create(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	defer outputFile.Close()
	extra := map[string]string{
		"WORKDIR_BASE":                 filepath.Join(ws.dir, "workdirs"),
		"AGS_URL":                      "",
		"POLL_INTERVAL_SECONDS":        "1",
		"STUB_STATUS_SUBMITTED_MARKER": filepath.Join(ws.dir, "submitted-status-answered"),
		"STUB_SLEEP_STARTED_MARKER":    started,
		"STUB_SLEEP_RELEASE":           release,
	}
	spec := executeLoopSpec(t, t.TempDir(), false)
	cmd := exec.Command("bash", repoPath("scripts/60_execute_loop.sh"), "--artifact-digest", stubRunDigest, spec)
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
		if _, err := os.Stat(started); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			t.Fatalf("loop ended before its sleep: %v\n%s", err, readTestFile(t, outputPath))
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("loop did not reach its sleep within %s", limit)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := syscall.Kill(cmd.Process.Pid, syscall.SIGINT); err != nil {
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
		t.Fatalf("loop did not end within %s after SIGINT during its sleep", limit)
	}
	exitErr, ok := waitErr.(*exec.ExitError)
	if !ok {
		t.Fatalf("loop ended without a signal: %v", waitErr)
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGINT {
		t.Fatalf("loop ended with %v, want termination by SIGINT:\n%s", status, readTestFile(t, outputPath))
	}
	calls := readStubCurlCalls(t, ws.log)
	if len(calls) != 3 {
		t.Fatalf("loop made %d requests, want prepare, submit and one status:\n%s", len(calls), readTestFile(t, outputPath))
	}
	if got, want := calls[2].Method+" "+calls[2].Path, "GET /v1/executions/run-0123456789abcdef/status"; got != want {
		t.Fatalf("last request %q, want %q", got, want)
	}
	entries, err := os.ReadDir(filepath.Join(ws.dir, "workdirs"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("workdirs %v, want one", entries)
	}
	workdir := filepath.Join(ws.dir, "workdirs", entries[0].Name())
	summary := readExecuteLoopSummary(t, clientScriptRun{
		output:   readTestFile(t, outputPath),
		workdirs: []string{workdir},
	})
	if summary.OK || summary.FailedPhase != "execution" || summary.Message != stoppedAfterAcceptedMessage {
		t.Fatalf("summary %+v, want an execution failure after the accepted run", summary)
	}
}
