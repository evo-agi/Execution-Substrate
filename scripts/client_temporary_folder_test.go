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
