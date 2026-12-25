package scripts_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// stoppingCurlStandIn waits at the request for a release sign, records the
// output path it was given, and on a stop signal writes a marker and waits
// again before it writes its answer. A script that stops the curl and waits
// for it keeps the answer path until the stand-in ends; one that removes the
// files first lets the late answer create the path again.
const stoppingCurlStandIn = `#!/usr/bin/env python3
import os
import signal
import sys
import time

args = sys.argv[1:]
output = None
method = "GET"
url = None
index = 0
while index < len(args):
    arg = args[index]
    if arg in ("--output", "--write-out", "-X", "--data", "--cacert", "--cert",
               "--key", "--resolve", "-H", "--connect-timeout", "--max-time"):
        value = args[index + 1]
        if arg == "--output":
            output = value
        elif arg == "-X":
            method = value
        index += 2
        continue
    if not arg.startswith("-"):
        url = arg
    index += 1

def write_file(path, text):
    if path:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)

def wait_for(path, limit):
    if not path:
        return True
    deadline = time.monotonic() + limit
    while not os.path.exists(path) and time.monotonic() < deadline:
        time.sleep(0.02)
    return os.path.exists(path)

write_file(os.environ.get("STUB_CURL_OUTPUT_RECORD"), output or "")
write_file(os.environ.get("STUB_CURL_STARTED_MARKER"), "started\n")

def answer():
    body = os.environ.get("STUB_CURL_ANSWER", '{"success":true}')
    if output is not None:
        with open(output, "wb") as handle:
            handle.write(body.encode("utf-8"))
    write_out = os.environ.get("STUB_CURL_WRITE_OUT", "%{http_code}")
    status = os.environ.get("STUB_CURL_STATUS", "200")
    sys.stdout.buffer.write(write_out.replace("%{http_code}", status).encode("utf-8"))

stop_marker = os.environ.get("STUB_CURL_STOPPED_MARKER")
release = os.environ.get("STUB_CURL_RELEASE")
ignore_stop = os.environ.get("STUB_CURL_IGNORE_STOP") == "1"
wait_limit = int(os.environ.get("STUB_CURL_WAIT_SECONDS", "50"))

def on_stop(signum, frame):
    if ignore_stop:
        return
    write_file(stop_marker, "stopped\n")
    if not wait_for(release, wait_limit):
        os._exit(1)
    answer()
    os._exit(128 + signum)

signal.signal(signal.SIGINT, on_stop)
signal.signal(signal.SIGTERM, on_stop)
signal.signal(signal.SIGHUP, on_stop)

if not wait_for(release, wait_limit):
    write_file(stop_marker, "timed out waiting for release\n")
    sys.exit(1)
answer()
`

type stoppingCurlRun struct {
	script string
	args   func(t *testing.T, ws clientStubWorkspace) []string
	extra  func(t *testing.T, ws clientStubWorkspace, paths stoppingCurlPaths) map[string]string
	signal syscall.Signal
	ignore bool
}

type stoppingCurlPaths struct {
	started string
	stopped string
	release string
	output  string
}

func (tc stoppingCurlRun) run(t *testing.T) clientScriptRun {
	t.Helper()
	ws := newClientStubWorkspace(t)
	if err := os.WriteFile(filepath.Join(ws.bin, "curl"), []byte(stoppingCurlStandIn), 0o700); err != nil {
		t.Fatal(err)
	}
	paths := stoppingCurlPaths{
		started: filepath.Join(ws.dir, "curl-started"),
		stopped: filepath.Join(ws.dir, "curl-stopped"),
		release: filepath.Join(ws.dir, "curl-release"),
		output:  filepath.Join(ws.dir, "curl-output-path"),
	}
	extra := map[string]string{
		"STUB_CURL_STARTED_MARKER": paths.started,
		"STUB_CURL_STOPPED_MARKER": paths.stopped,
		"STUB_CURL_RELEASE":        paths.release,
		"STUB_CURL_OUTPUT_RECORD":  paths.output,
	}
	if tc.ignore {
		extra["STUB_CURL_IGNORE_STOP"] = "1"
		extra["STUB_CURL_RELEASE"] = filepath.Join(ws.dir, "curl-never-released")
		extra["STUB_CURL_WAIT_SECONDS"] = "300"
	}
	for name, value := range tc.extra(t, ws, paths) {
		extra[name] = value
	}
	args := []string(nil)
	if tc.args != nil {
		args = tc.args(t, ws)
	}
	outputFile, err := os.Create(filepath.Join(ws.dir, "helper-output.txt"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", append([]string{repoPath(tc.script)}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = ws.env(extra)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout = outputFile
	cmd.Stderr = outputFile
	if err := cmd.Start(); err != nil {
		outputFile.Close()
		t.Fatal(err)
	}
	pgid := cmd.Process.Pid
	defer func() {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		_ = outputFile.Close()
	}()
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()
	const limit = 60 * time.Second
	waitFor := func(path string, what string) {
		t.Helper()
		deadline := time.Now().Add(limit)
		for {
			if _, err := os.Stat(path); err == nil {
				return
			} else if !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				t.Fatalf("%s ended before %s: %v\n%s", tc.script, what, err, readTestFile(t, filepath.Join(ws.dir, "helper-output.txt")))
			default:
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s did not reach %s within %s", tc.script, what, limit)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitFor(paths.started, "its request")
	answerPath := strings.TrimSpace(readTestFile(t, paths.output))
	if answerPath == "" {
		t.Fatal("the curl stand-in recorded no output path")
	}
	answerFolder := filepath.Dir(answerPath)
	if answerFolder == ws.dir || !strings.HasPrefix(answerFolder, ws.dir+string(os.PathSeparator)) {
		t.Fatalf("the answer file %s is not in a private temporary folder", answerPath)
	}
	answerFolderInfo, err := os.Lstat(answerFolder)
	if err != nil {
		t.Fatal(err)
	}
	if !answerFolderInfo.IsDir() || answerFolderInfo.Mode().Perm() != 0o700 {
		t.Fatalf("the temporary folder %s has mode %v, want a folder with mode 0700", answerFolder, answerFolderInfo.Mode())
	}
	if err := syscall.Kill(cmd.Process.Pid, tc.signal); err != nil {
		t.Fatal(err)
	}
	if tc.ignore {
		var waitErr error
		timer := time.NewTimer(limit)
		select {
		case waitErr = <-done:
			timer.Stop()
		case <-timer.C:
			t.Fatalf("%s did not end within %s after a curl that ignores the stop signal", tc.script, limit)
		}
		exitErr, ok := waitErr.(*exec.ExitError)
		if !ok {
			t.Fatalf("%s ended without a signal: %v", tc.script, waitErr)
		}
		status, ok := exitErr.Sys().(syscall.WaitStatus)
		if !ok || !status.Signaled() || status.Signal() != tc.signal {
			t.Fatalf("%s ended with %v, want signal %s", tc.script, status, tc.signal)
		}
		wantNoLeftoverTempFiles(t, ws.dir)
		return clientScriptRun{exitCode: exitErr.ExitCode(), output: readTestFile(t, filepath.Join(ws.dir, "helper-output.txt"))}
	}
	deadline := time.Now().Add(limit)
	for {
		if _, err := os.Stat(paths.stopped); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			t.Fatalf("%s ended before it stopped curl: %v\n%s", tc.script, err, readTestFile(t, filepath.Join(ws.dir, "helper-output.txt")))
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s did not stop curl within %s", tc.script, limit)
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case err := <-done:
		t.Fatalf("%s ended before its curl ended: %v", tc.script, err)
	default:
	}
	if _, err := os.Stat(answerPath); err != nil {
		t.Fatalf("the answer file is gone before curl ended: %v", err)
	}
	if err := os.WriteFile(paths.release, []byte("release\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var waitErr error
	timer := time.NewTimer(limit)
	select {
	case waitErr = <-done:
		timer.Stop()
	case <-timer.C:
		t.Fatalf("%s did not end within %s after curl was released", tc.script, limit)
	}
	exitErr, ok := waitErr.(*exec.ExitError)
	if !ok {
		t.Fatalf("%s ended without a signal: %v", tc.script, waitErr)
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != tc.signal {
		t.Fatalf("%s ended with %v, want signal %s", tc.script, status, tc.signal)
	}
	if _, err := os.Stat(answerPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the answer file is still there after the helper ended: %v", err)
	}
	wantNoLeftoverTempFiles(t, ws.dir)
	return clientScriptRun{exitCode: exitErr.ExitCode(), output: readTestFile(t, filepath.Join(ws.dir, "helper-output.txt"))}
}

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestClientScriptsStopAndWaitForCurlBeforeCleanup(t *testing.T) {
	for _, tc := range []struct {
		name   string
		script string
		signal syscall.Signal
		args   func(t *testing.T, ws clientStubWorkspace) []string
		extra  func(t *testing.T, ws clientStubWorkspace, paths stoppingCurlPaths) map[string]string
	}{
		{
			name:   "publish",
			script: "scripts/20_publish.sh",
			signal: syscall.SIGTERM,
			extra: func(t *testing.T, ws clientStubWorkspace, paths stoppingCurlPaths) map[string]string {
				return map[string]string{"PUBLISH_JSON": writeClientRequest(t, ws, "publish.json", `{"artifact_type":"static-script"}`)}
			},
		},
		{
			name:   "prepare",
			script: "scripts/30_prepare.sh",
			signal: syscall.SIGHUP,
			extra: func(t *testing.T, ws clientStubWorkspace, paths stoppingCurlPaths) map[string]string {
				return map[string]string{"PREPARE_JSON": writeClientRequest(t, ws, "prepare.json", `{"invocation":{}}`)}
			},
		},
		{
			name:   "submit",
			script: "scripts/40_submit.sh",
			signal: syscall.SIGTERM,
			extra: func(t *testing.T, ws clientStubWorkspace, paths stoppingCurlPaths) map[string]string {
				return map[string]string{"SUBMIT_JSON": writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`)}
			},
		},
		{
			name:   "lifecycle",
			script: "scripts/50_lifecycle.sh",
			signal: syscall.SIGHUP,
			extra: func(t *testing.T, ws clientStubWorkspace, paths stoppingCurlPaths) map[string]string {
				return map[string]string{"RUN_ID": "run-0123456789abcdef"}
			},
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			run := stoppingCurlRun{
				script: tc.script,
				args:   tc.args,
				extra:  tc.extra,
				signal: tc.signal,
			}.run(t)
			if tc.name == "submit" {
				wantInterruptedSubmitOutput(t, run)
			}
		})
	}
}

func TestClientScriptsKillCurlThatDoesNotStop(t *testing.T) {
	run := stoppingCurlRun{
		script: "scripts/40_submit.sh",
		signal: syscall.SIGTERM,
		ignore: true,
		extra: func(t *testing.T, ws clientStubWorkspace, paths stoppingCurlPaths) map[string]string {
			return map[string]string{"SUBMIT_JSON": writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`)}
		},
	}.run(t)
	wantInterruptedSubmitOutput(t, run)
}

// A signal that arrives just as the lifecycle helper's curl starts must not
// let the late answer create its output file after the handler removed it.
func TestLifecycleLeavesNoFilesWhenSignalArrivesAsCurlStarts(t *testing.T) {
	stoppingCurlRun{
		script: "scripts/50_lifecycle.sh",
		signal: syscall.SIGTERM,
		extra: func(t *testing.T, ws clientStubWorkspace, paths stoppingCurlPaths) map[string]string {
			return map[string]string{"RUN_ID": "run-0123456789abcdef"}
		},
	}.run(t)
}

// After curl has ended and before the report is printed, a stop signal must
// still leave the submit report (and, for the loop, a matching summary.json).
func TestSubmitReportsAfterCurlEndsWhenSignalArrivesBeforeReport(t *testing.T) {
	for _, signal := range []struct {
		name string
		sig  syscall.Signal
	}{
		{"SIGTERM", syscall.SIGTERM},
		{"SIGHUP", syscall.SIGHUP},
	} {
		signal := signal
		t.Run("submit_"+signal.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			isolateMktemp(t, ws)
			run := ws.runSignalAtScriptCommand(t,
				"scripts/40_submit.sh",
				nil,
				map[string]string{
					"SUBMIT_JSON":        writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`),
					"STUB_SUBMIT_STATUS": "503",
					"STUB_SUBMIT_BODY":   unconfirmedSubmitBody,
				},
				"client_print_failure_report ",
				0,
				signal.sig,
				false,
			)
			if !run.signaled || run.signal != signal.sig {
				t.Fatalf("script did not end by %s: exit code %d signal %v\n%s",
					signal.sig, run.exitCode, run.signal, run.output)
			}
			wantSubmitReport(t, clientScriptRun{output: run.output}, unhandledAnswerReport("503"), false)
			wantNoLeftoverTempFiles(t, ws.dir)
		})
		t.Run("execute_loop_"+signal.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			spec := executeLoopSpec(t, t.TempDir(), false)
			run := ws.runSignalAtScriptCommand(t,
				"scripts/60_execute_loop.sh",
				[]string{"--artifact-digest", stubRunDigest, spec},
				map[string]string{
					"WORKDIR_BASE":       filepath.Join(ws.dir, "workdirs"),
					"AGS_URL":            "",
					"STUB_SUBMIT_STATUS": "503",
					"STUB_SUBMIT_BODY":   unconfirmedSubmitBody,
				},
				"client_print_failure_report ",
				0,
				signal.sig,
				false,
			)
			if !run.signaled || run.signal != signal.sig {
				t.Fatalf("loop did not end by %s: exit code %d signal %v\n%s",
					signal.sig, run.exitCode, run.signal, run.output)
			}
			wantSubmitReport(t, clientScriptRun{output: run.output}, unconfirmedSubmitReport(), false)
			summary := readExecuteLoopSummary(t, clientScriptRun{output: run.output, workdirs: run.workdirs})
			if summary.OK || summary.FailedPhase != "submit" || summary.FailureCategory != substrateCategory {
				t.Fatalf("summary %+v, want the recorded submit failure", summary)
			}
		})
	}
}
