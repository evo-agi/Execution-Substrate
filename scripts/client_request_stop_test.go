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

const stoppingShellStandIn = `#!/bin/sh
if [ "${1:-}" != "-c" ]; then
  exec /bin/sh "$@"
fi
: > "${STUB_SH_STARTED}"
deadline=$(( $(date +%s) + 110 ))
while [ ! -e "${STUB_SH_RELEASE}" ] && [ "$(date +%s)" -lt "${deadline}" ]; do sleep 0.02; done
if [ ! -e "${STUB_SH_RELEASE}" ]; then
  printf 'stand-in sh timed out waiting for its release file\n' >&2
  exit 1
fi
if ! printf '%s\n' "$$" 2>/dev/null > "$4"; then
  printf 'write-failed\n' > "${STUB_SH_RESULT}"
  exit 125
fi
printf 'wrote-pid\n' > "${STUB_SH_RESULT}"
exec /bin/sh "$@"
`

// A signal that arrives after sh started and before it wrote its PID marks
// the PID path with a directory, so sh cannot write there and ends with 125;
// the exit handler keeps the temporary folder and its files until it is done.
func TestClientStopKeepsFolderWhileEarlyShellCannotWrite(t *testing.T) {
	ws := newClientStubWorkspace(t)
	if err := os.WriteFile(filepath.Join(ws.bin, "sh"), []byte(stoppingShellStandIn), 0o700); err != nil {
		t.Fatal(err)
	}
	installWaitingStatus(t, ws)
	if err := os.WriteFile(ws.log, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	started := filepath.Join(ws.dir, "sh-started")
	result := filepath.Join(ws.dir, "sh-result")
	shRelease := filepath.Join(ws.dir, "sh-release")
	rmMarker := filepath.Join(ws.dir, "rm-waiting")
	rmRelease := filepath.Join(ws.dir, "rm-release")
	armed := filepath.Join(ws.dir, "rm-armed")
	outputPath := filepath.Join(ws.dir, "helper-output.txt")
	outputFile, err := os.Create(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	defer outputFile.Close()
	extra := map[string]string{
		"SUBMIT_JSON":            writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`),
		"STUB_SH_STARTED":        started,
		"STUB_SH_RESULT":         result,
		"STUB_SH_RELEASE":        shRelease,
		"STUB_RM_WAIT_MARKER":    rmMarker,
		"STUB_RM_RELEASE":        rmRelease,
		"STUB_RM_ARMED":          armed,
		"STUB_RM_ARMED_CONTAINS": "tmp.",
	}
	cmd := exec.Command("bash", repoPath("scripts/40_submit.sh"))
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
	waitFor := func(path string, what string) string {
		t.Helper()
		deadline := time.Now().Add(limit)
		for {
			if data, err := os.ReadFile(path); err == nil {
				return string(data)
			} else if !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				t.Fatalf("submit ended before %s: %v\n%s", what, err, readTestFile(t, outputPath))
			default:
			}
			if time.Now().After(deadline) {
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
				<-done
				t.Fatalf("submit did not reach %s within %s", what, limit)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitFor(started, "the pid-writing shell")
	if err := os.WriteFile(armed, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(cmd.Process.Pid, syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	waitFor(rmMarker, "the exit cleanup after stopping the request")
	folders, err := filepath.Glob(filepath.Join(ws.dir, "execution-substrate-client.*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(folders) != 1 {
		t.Errorf("the temporary folder was removed before the exit handler finished: %v", folders)
	}
	if err := os.WriteFile(shRelease, []byte("release\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := waitFor(result, "the pid-writing shell to finish"); got != "write-failed\n" {
		t.Fatalf("the pid-writing shell said %q, want write-failed", got)
	}
	if err := os.WriteFile(rmRelease, []byte("release\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var waitErr error
	timer := time.NewTimer(limit)
	select {
	case waitErr = <-done:
		timer.Stop()
	case <-timer.C:
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		<-done
		t.Fatalf("submit did not end within %s after cleanup was released", limit)
	}
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		t.Fatalf("submit ended without a signal: %v", waitErr)
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGTERM {
		t.Fatalf("submit ended with %v, want termination by SIGTERM\n%s", status, readTestFile(t, outputPath))
	}
	output := readTestFile(t, outputPath)
	if strings.Contains(strings.ToLower(output), "is a directory") {
		t.Errorf("the stop tried to read the directory it made:\n%s", output)
	}
	if calls := readStubCurlCalls(t, ws.log); len(calls) != 0 {
		t.Fatalf("curl requests went out after the interrupted shell started: %v", stubCallPaths(calls))
	}
	wantNoLeftoverTempFiles(t, ws.dir)
}

// A number written just before the stop is read from the opened file and
// the program it names is stopped; the folder itself stays for the exit
// handler.
func TestClientStopActiveRequestStopsPIDWrittenBeforeStop(t *testing.T) {
	ws := newClientStubWorkspace(t)
	folder := filepath.Join(ws.dir, "private")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(folder, "request.pid")
	script := "source scripts/internal/client_failures.sh\n" +
		"sleep 60 &\n" +
		"child_pid=$!\n" +
		"printf '%s\\n' \"${child_pid}\" > \"${PID_FILE}\"\n" +
		"CLIENT_TEMPORARY_FOLDER=\"${FOLDER}\"\n" +
		"CLIENT_REQUEST_PID_FILE=\"${PID_FILE}\"\n" +
		"client_stop_active_request\n" +
		"printf 'stop_rc=%s\\n' \"$?\"\n" +
		"if kill -0 \"${child_pid}\" 2>/dev/null; then printf 'child=alive\\n'; else printf 'child=stopped\\n'; fi\n" +
		"if [[ -e \"${PID_FILE}\" ]]; then printf 'pid_file=present\\n'; else printf 'pid_file=gone\\n'; fi\n" +
		"if [[ -d \"${FOLDER}\" ]]; then printf 'folder=present\\n'; else printf 'folder=gone\\n'; fi\n" +
		"wait \"${child_pid}\" 2>/dev/null || true\n"
	run := runClientFailuresScript(t, ws, script, map[string]string{
		"FOLDER":   folder,
		"PID_FILE": pidFile,
	})
	if run.exitCode != 0 {
		t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
	}
	for _, want := range []string{"stop_rc=0\n", "child=stopped\n", "pid_file=gone\n", "folder=present\n"} {
		if !strings.Contains(run.output, want) {
			t.Errorf("stop output lacks %q:\n%s", want, run.output)
		}
	}
}

// When the temporary folder is gone already, the stop has nothing to do and
// says nothing.
func TestClientStopActiveRequestIsQuietWithoutItsFolder(t *testing.T) {
	ws := newClientStubWorkspace(t)
	script := "source scripts/internal/client_failures.sh\n" +
		"CLIENT_REQUEST_PID_FILE=\"${PID_FILE}\"\n" +
		"client_stop_active_request\n" +
		"printf 'stop_rc=%s\\n' \"$?\"\n"
	run := runClientFailuresScript(t, ws, script, map[string]string{
		"PID_FILE": filepath.Join(ws.dir, "gone", "request.pid"),
	})
	if run.exitCode != 0 || run.output != "stop_rc=0\n" {
		t.Fatalf("exit code %d, output %q, want 0 and only the status line", run.exitCode, run.output)
	}
}

const openingShellStandIn = `#!/bin/sh
if [ "${1:-}" != "-c" ]; then
  exec /bin/sh "$@"
fi
trap '' TERM
pidfile=$4
exec 3>"$pidfile"
: > "${STUB_SH_OPENED}"
deadline=$(( $(date +%s) + 110 ))
while [ ! -e "${STUB_SH_RELEASE}" ] && [ "$(date +%s)" -lt "${deadline}" ]; do sleep 0.02; done
if [ ! -e "${STUB_SH_RELEASE}" ]; then
  printf 'stand-in sh timed out waiting for its release file\n' >&2
  exit 1
fi
printf '%s\n' "$$" >&3
exec 3>&-
first='if ! printf "%s\n" "$$" 2>/dev/null > "$1"; then exit 125; fi;'
case "$2" in
  "$first"*) rest=${2#"$first"} ;;
  *) exit 1 ;;
esac
shift 2
/bin/sh -c "true; ${rest}" "$@"
rc=$?
printf '%s\n' "${rc}" > "${STUB_SH_RESULT}"
exit "${rc}"
`

// The shell can have opened its PID file and not written its number yet.
// The stop opens the file, removes its name, and reads the number the shell
// writes after the release; the shell then sees its file is gone and ends
// with 125 instead of starting curl.
func TestClientStopReadsPIDBeforeShellWritesIt(t *testing.T) {
	ws := newClientStubWorkspace(t)
	if err := os.WriteFile(filepath.Join(ws.bin, "sh"), []byte(openingShellStandIn), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ws.log, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	opened := filepath.Join(ws.dir, "sh-opened")
	release := filepath.Join(ws.dir, "sh-release")
	result := filepath.Join(ws.dir, "sh-result")
	outputPath := filepath.Join(ws.dir, "helper-output.txt")
	outputFile, err := os.Create(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	defer outputFile.Close()
	extra := map[string]string{
		"SUBMIT_JSON":     writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`),
		"STUB_SH_OPENED":  opened,
		"STUB_SH_RELEASE": release,
		"STUB_SH_RESULT":  result,
	}
	cmd := exec.Command("bash", repoPath("scripts/40_submit.sh"))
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
	waitForOpened := time.Now().Add(limit)
	for {
		if _, err := os.Stat(opened); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			t.Fatalf("submit ended before the shell opened its PID file: %v\n%s", err, readTestFile(t, outputPath))
		default:
		}
		if time.Now().After(waitForOpened) {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			<-done
			t.Fatalf("submit did not reach the opened PID file within %s", limit)
		}
		time.Sleep(10 * time.Millisecond)
	}
	pidFiles, err := filepath.Glob(filepath.Join(ws.dir, "execution-substrate-client.*", "request.pid"))
	if err != nil {
		t.Fatal(err)
	}
	if len(pidFiles) != 1 {
		t.Fatalf("PID files %v, want one opened by the shell", pidFiles)
	}
	pidFile := pidFiles[0]
	if err := syscall.Kill(cmd.Process.Pid, syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	waitForGone := time.Now().Add(limit)
	for {
		if _, err := os.Stat(pidFile); errors.Is(err, os.ErrNotExist) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			t.Fatalf("submit ended before the stop removed the PID file: %v\n%s", err, readTestFile(t, outputPath))
		default:
		}
		if time.Now().After(waitForGone) {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			<-done
			t.Fatalf("the stop did not remove the PID file within %s", limit)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := os.WriteFile(release, []byte("release\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resultDeadline := time.Now().Add(limit)
	for {
		if _, err := os.Stat(result); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if time.Now().After(resultDeadline) {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			t.Fatalf("the pid-writing shell did not finish within %s after its release", limit)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := readTestFile(t, result); got != "125\n" {
		t.Fatalf("the shell after writing its PID exited %q, want 125", got)
	}
	if calls := readStubCurlCalls(t, ws.log); len(calls) != 0 {
		t.Fatalf("curl requests went out after the shell opened its PID file late: %v", stubCallPaths(calls))
	}
	var waitErr error
	timer := time.NewTimer(limit)
	select {
	case waitErr = <-done:
		timer.Stop()
	case <-timer.C:
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		<-done
		t.Fatalf("submit did not end within %s after the shell was released", limit)
	}
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		t.Fatalf("submit ended without a signal: %v", waitErr)
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGTERM {
		t.Fatalf("submit ended with %v, want termination by SIGTERM\n%s", status, readTestFile(t, outputPath))
	}
	wantNoLeftoverTempFiles(t, ws.dir)
}

const fifoShellStandIn = `#!/bin/sh
if [ "${1:-}" != "-c" ]; then
  exec /bin/sh "$@"
fi
trap '' TERM
pidfile=$4
rm -f "$pidfile"
mkfifo "$pidfile"
: > "${STUB_FIFO_MADE}"
exec 3>"$pidfile"
: > "${STUB_FIFO_OPENED}"
deadline=$(( $(date +%s) + 110 ))
while [ ! -e "${STUB_FIFO_RELEASE}" ] && [ "$(date +%s)" -lt "${deadline}" ]; do sleep 0.02; done
if [ ! -e "${STUB_FIFO_RELEASE}" ]; then
  exit 1
fi
printf '%s\n' "$$" >&3
exec 3>&-
first='if ! printf "%s\n" "$$" 2>/dev/null > "$1"; then exit 125; fi;'
case "$2" in
  "$first"*) rest=${2#"$first"} ;;
  *) exit 1 ;;
esac
shift 2
exec /bin/sh -c "true; ${rest}" "$@"
`

// Removing the PID file's name must happen before the stop blocks reading the
// opened file, so a shell that has opened its file sees the name gone.
func TestClientStopRemovesPIDNameBeforeReadingIt(t *testing.T) {
	ws := newClientStubWorkspace(t)
	if err := os.WriteFile(filepath.Join(ws.bin, "sh"), []byte(fifoShellStandIn), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ws.log, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	made := filepath.Join(ws.dir, "fifo-made")
	opened := filepath.Join(ws.dir, "fifo-opened")
	release := filepath.Join(ws.dir, "fifo-release")
	outputPath := filepath.Join(ws.dir, "helper-output.txt")
	outputFile, err := os.Create(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	defer outputFile.Close()
	extra := map[string]string{
		"SUBMIT_JSON":       writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`),
		"STUB_FIFO_MADE":    made,
		"STUB_FIFO_OPENED":  opened,
		"STUB_FIFO_RELEASE": release,
	}
	cmd := exec.Command("bash", repoPath("scripts/40_submit.sh"))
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
	wait := time.Now().Add(limit)
	for {
		if _, err := os.Stat(made); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			t.Fatalf("submit ended before the shell made its FIFO: %v\n%s", err, readTestFile(t, outputPath))
		default:
		}
		if time.Now().After(wait) {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			<-done
			t.Fatalf("the shell did not make its FIFO within %s", limit)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := syscall.Kill(cmd.Process.Pid, syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	pidFiles, err := filepath.Glob(filepath.Join(ws.dir, "execution-substrate-client.*", "request.pid"))
	if err != nil {
		t.Fatal(err)
	}
	if len(pidFiles) != 1 {
		t.Fatalf("PID paths %v, want the FIFO", pidFiles)
	}
	pidFile := pidFiles[0]
	wait = time.Now().Add(limit)
	for {
		if _, err := os.Stat(pidFile); errors.Is(err, os.ErrNotExist) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			t.Fatalf("submit ended before the stop removed the PID name: %v\n%s", err, readTestFile(t, outputPath))
		default:
		}
		if time.Now().After(wait) {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			<-done
			t.Fatalf("the stop did not remove the PID name within %s before reading", limit)
		}
		time.Sleep(10 * time.Millisecond)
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
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		<-done
		t.Fatalf("submit did not end within %s after the FIFO shell was released", limit)
	}
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		t.Fatalf("submit ended without a signal: %v", waitErr)
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGTERM {
		t.Fatalf("submit ended with %v, want termination by SIGTERM\n%s", status, readTestFile(t, outputPath))
	}
	if calls := readStubCurlCalls(t, ws.log); len(calls) != 0 {
		t.Fatalf("curl requests went out after the shell opened its PID FIFO late: %v", stubCallPaths(calls))
	}
	wantNoLeftoverTempFiles(t, ws.dir)
}

// A signal in the moment after curl ended, while request.pid is removed and
// before CLIENT_REQUEST_PID_FILE is cleared, must not lose ES's accepted
// answer: 40 saves it and both helpers name the run.
func TestClientSignalsAfterCurlKeepAcceptedAnswer(t *testing.T) {
	signals := []struct {
		name string
		sig  syscall.Signal
	}{
		{"SIGTERM", syscall.SIGTERM},
		{"SIGINT", syscall.SIGINT},
		{"SIGHUP", syscall.SIGHUP},
	}
	for _, script := range []struct {
		name      string
		script    string
		args      func(t *testing.T, ws clientStubWorkspace) []string
		extra     func(t *testing.T, ws clientStubWorkspace) map[string]string
		wantCalls string
	}{
		{
			name:   "40_submit",
			script: "scripts/40_submit.sh",
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{
					"SUBMIT_JSON":     writeClientRequest(t, ws, "submit.json", `{"invocation":{}}`),
					"SUBMIT_RESPONSE": filepath.Join(ws.dir, "saved-submit-response.json"),
				}
			},
			wantCalls: "POST /v1/executions:submit",
		},
		{
			name:   "60_execute_loop",
			script: "scripts/60_execute_loop.sh",
			args: func(t *testing.T, ws clientStubWorkspace) []string {
				return []string{"--artifact-digest", stubRunDigest, executeLoopSpec(t, t.TempDir(), false)}
			},
			extra: func(t *testing.T, ws clientStubWorkspace) map[string]string {
				return map[string]string{"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"), "AGS_URL": ""}
			},
			wantCalls: "POST /v1/executions:prepare\nPOST /v1/executions:submit",
		},
	} {
		script := script
		for _, signal := range signals {
			signal := signal
			t.Run(script.name+"_"+signal.name, func(t *testing.T) {
				ws := newClientStubWorkspace(t)
				realRm, err := exec.LookPath("rm")
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(ws.bin, "rm"), []byte(signalingPidRm(realRm)), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(ws.log, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				marker := filepath.Join(ws.dir, "rm-signaled")
				folderMarker := filepath.Join(ws.dir, "rm-kept-folder")
				extra := script.extra(t, ws)
				extra["STUB_REAL_RM"] = realRm
				extra["STUB_RM_SIGNAL_MARKER"] = marker
				extra["STUB_RM_SIGNAL"] = signal.name
				extra["STUB_RM_FOLDER_MARKER"] = folderMarker
				args := []string(nil)
				if script.args != nil {
					args = script.args(t, ws)
				}
				const limit = 60 * time.Second
				ctx, cancel := context.WithTimeout(context.Background(), limit)
				defer cancel()
				cmd := exec.CommandContext(ctx, "bash", append([]string{repoPath(script.script)}, args...)...)
				cmd.Dir = executionSubstrateRepoRoot
				cmd.Env = ws.env(extra)
				cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
				cmd.Cancel = func() error {
					return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				}
				cmd.WaitDelay = limit
				output, err := cmd.CombinedOutput()
				if ctx.Err() != nil {
					t.Fatalf("%s did not end within %s (%v):\n%s", script.name, limit, err, output)
				}
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) {
					t.Fatalf("%s ended without a signal: %v\n%s", script.name, err, output)
				}
				status, ok := exitErr.Sys().(syscall.WaitStatus)
				if !ok || !status.Signaled() || status.Signal() != signal.sig {
					t.Fatalf("%s ended with %v, want termination by %s:\n%s", script.name, status, signal.name, output)
				}
				if !strings.Contains(string(output), "run-0123456789abcdef") {
					t.Errorf("%s output does not name the run:\n%s", script.name, output)
				}
				if got := strings.Join(stubCallPaths(readStubCurlCalls(t, ws.log)), "\n"); got != script.wantCalls {
					t.Fatalf("%s requests\n  %s\nwant\n  %s\n%s", script.name, got, script.wantCalls, output)
				}
				if _, err := os.Stat(folderMarker); err != nil {
					t.Fatalf("%s removed the temporary folder before its exit handler could use it: %v", script.name, err)
				}
				if script.name == "40_submit" {
					saved, err := os.ReadFile(filepath.Join(ws.dir, "saved-submit-response.json"))
					if err != nil {
						t.Fatalf("40_submit did not save the accepted answer: %v\n%s", err, output)
					}
					if !strings.Contains(string(saved), `"run_id": "run-0123456789abcdef"`) {
						t.Errorf("saved submit answer lacks the run ID: %q", saved)
					}
				}
			})
		}
	}
}

func signalingPidRm(realRm string) string {
	return `#!/usr/bin/env python3
import os
import signal
import sys

args = sys.argv[1:]
marker = os.environ.get("STUB_RM_SIGNAL_MARKER", "")
log = os.environ.get("STUB_CURL_LOG", "")
targets = [arg for arg in args if arg.endswith("/request.pid")]
trigger = False
folder_marker = os.environ.get("STUB_RM_FOLDER_MARKER", "")
if folder_marker and marker and os.path.exists(marker) and not os.path.exists(folder_marker) and "-rf" in args:
    for arg in args:
        name = os.path.basename(arg)
        if os.path.isdir(arg) and name.startswith("execution-substrate-client.") and ".stopping." not in name:
            with open(folder_marker, "w", encoding="utf-8") as handle:
                handle.write("kept\n")
            sys.exit(0)
if marker and targets and not os.path.exists(marker):
    try:
        with open(log, encoding="utf-8") as handle:
            trigger = '"/v1/executions:submit"' in handle.read()
    except OSError:
        trigger = False
if trigger:
    with open(marker, "w", encoding="utf-8") as handle:
        handle.write("signaled\n")
    for path in targets:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
    os.kill(os.getppid(), getattr(signal, os.environ["STUB_RM_SIGNAL"]))
    sys.exit(0)
real = os.environ["STUB_REAL_RM"]
os.execv(real, [real] + args)
`
}
