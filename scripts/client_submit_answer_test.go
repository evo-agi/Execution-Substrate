package scripts_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	submitAnswerRequestBody  = `{"invocation":{},"mode":"async"}`
	submitAnswerGoodBody     = `{"run_id":"run-0123456789abcdef","status":"submitted"}`
	submitAnswerMissingRunID = "ES accepted the submit, but its answer names no run_id that can be read, so ES may have started this run." +
		" Do not submit again yet: that can start a second run. Ask the operator to check Nomad for a new exec-run-... job first."
	submitAnswerPartialAnswer = "The answer to submit did not arrive in full or could not be saved, so ES may have started this run." +
		" Do not submit again yet: that can start a second run. Ask the operator to check Nomad for a new exec-run-... job first."
	submitAnswerGenericAmbiguity = "ES may have started this run, because it could not confirm whether Nomad took the job." +
		" Do not submit again yet: that can start a second run. Ask the operator to check Nomad for a new exec-run-... job first."
	runtimeConfigCategory = "runtime-config reference or blob failure"
)

type answerRequest struct {
	Method  string
	Path    string
	RawBody string
	Headers map[string]string
}

type answerServer struct {
	listener net.Listener
	stop     chan struct{}
	once     sync.Once

	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	requests []answerRequest
	handler  func(net.Conn, answerRequest, <-chan struct{})
}

func startAnswerServer(t *testing.T, handler func(net.Conn, answerRequest, <-chan struct{})) *answerServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &answerServer{
		listener: listener,
		stop:     make(chan struct{}),
		conns:    map[net.Conn]struct{}{},
		handler:  handler,
	}
	go server.serve()
	t.Cleanup(server.Close)
	return server
}

func (s *answerServer) URL() string {
	return "http://" + s.listener.Addr().String()
}

func (s *answerServer) Close() {
	s.once.Do(func() {
		close(s.stop)
		_ = s.listener.Close()
		s.mu.Lock()
		for conn := range s.conns {
			_ = conn.Close()
		}
		s.mu.Unlock()
	})
}

func (s *answerServer) serve() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		go s.serveConnection(conn)
	}
}

func (s *answerServer) serveConnection(conn net.Conn) {
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()
	request, err := readAnswerRequest(conn)
	if err != nil {
		return
	}
	s.mu.Lock()
	s.requests = append(s.requests, request)
	s.mu.Unlock()
	s.handler(conn, request, s.stop)
}

func (s *answerServer) clearRequests() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = nil
}

func (s *answerServer) requestsSnapshot() []answerRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]answerRequest(nil), s.requests...)
}

func readAnswerRequest(conn net.Conn) (answerRequest, error) {
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil {
		return answerRequest{}, err
	}
	parts := strings.SplitN(strings.TrimSpace(line), " ", 3)
	if len(parts) < 2 {
		return answerRequest{}, fmt.Errorf("malformed request line %q", line)
	}
	request := answerRequest{
		Method:  parts[0],
		Path:    strings.SplitN(parts[1], "?", 2)[0],
		Headers: map[string]string{},
	}
	for {
		headerLine, err := reader.ReadString('\n')
		if err != nil {
			return answerRequest{}, err
		}
		headerLine = strings.TrimRight(headerLine, "\r\n")
		if headerLine == "" {
			break
		}
		name, value, found := strings.Cut(headerLine, ":")
		if found {
			request.Headers[strings.ToLower(strings.TrimSpace(name))] = strings.TrimSpace(value)
		}
	}
	if strings.EqualFold(request.Headers["expect"], "100-continue") {
		if _, err := io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return answerRequest{}, err
		}
	}
	length := 0
	if rawLength := request.Headers["content-length"]; rawLength != "" {
		length, err = strconv.Atoi(rawLength)
		if err != nil {
			return answerRequest{}, err
		}
	}
	if length > 0 {
		body := make([]byte, length)
		if _, err := io.ReadFull(reader, body); err != nil {
			return answerRequest{}, err
		}
		request.RawBody = string(body)
	}
	return request, nil
}

func writeAnswer(conn net.Conn, status int, body string) {
	header := fmt.Sprintf(
		"HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
		status,
		http.StatusText(status),
		len(body),
	)
	_, _ = io.WriteString(conn, header)
	_, _ = io.WriteString(conn, body)
}

func writeRawAnswer(conn net.Conn, raw string) {
	_, _ = io.WriteString(conn, raw)
}

func startSubmitAnswerServer(t *testing.T, answer func(net.Conn)) *answerServer {
	t.Helper()
	return startAnswerServer(t, func(conn net.Conn, request answerRequest, stop <-chan struct{}) {
		switch request.Path {
		case "/v1/executions:prepare":
			writeAnswer(conn, http.StatusOK, `{"success":true}`)
		case "/v1/executions:submit":
			answer(conn)
		case "/v1/executions/run-0123456789abcdef/status":
			writeAnswer(conn, http.StatusOK, `{"status":"terminal","terminal":true,"exit_code":0}`)
		case "/v1/executions/run-0123456789abcdef/logs":
			writeAnswer(conn, http.StatusOK, "STUB-WORKLOAD-LOG\n")
		default:
			writeAnswer(conn, http.StatusNotFound, `{"code":"not_found"}`)
		}
	})
}

type answerWorkspace struct {
	dir    string
	tmpDir string
	binDir string
}

func newAnswerWorkspace(t *testing.T) answerWorkspace {
	t.Helper()
	dir := t.TempDir()
	ws := answerWorkspace{
		dir:    dir,
		tmpDir: filepath.Join(dir, "tmp"),
		binDir: filepath.Join(dir, "bin"),
	}
	if err := os.Mkdir(ws.tmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(ws.binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ca.pem", "caller-cert.pem", "caller-key.pem"} {
		content := []byte("stand-in\n")
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return ws
}

func (ws answerWorkspace) writeFile(t *testing.T, name string, content string) string {
	t.Helper()
	path := filepath.Join(ws.dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func (ws answerWorkspace) env(serverURL string, extra map[string]string) []string {
	values := map[string]string{
		"PATH":        ws.binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME":        ws.dir,
		"TMPDIR":      ws.tmpDir,
		"LANG":        "C",
		"ES_URL":      serverURL,
		"CA_CERT":     filepath.Join(ws.dir, "ca.pem"),
		"CALLER_CERT": filepath.Join(ws.dir, "caller-cert.pem"),
		"CALLER_KEY":  filepath.Join(ws.dir, "caller-key.pem"),
	}
	for name, value := range extra {
		values[name] = value
	}
	var env []string
	for name, value := range values {
		if value != "" {
			env = append(env, name+"="+value)
		}
	}
	return env
}

type answerRun struct {
	exitCode int
	signaled bool
	stdout   string
	stderr   string
	workdirs []string
	requests []answerRequest
}

func (r answerRun) output() string {
	return r.stdout + r.stderr
}

type answerSummary struct {
	OK              bool   `json:"ok"`
	FailedPhase     string `json:"failed_phase"`
	FailureCategory string `json:"failure_category"`
	Message         string `json:"message"`
	ErrorCode       string `json:"error_code"`
	HTTPStatus      *int   `json:"http_status"`
	NextStep        string `json:"next_step"`
	RunID           string `json:"run_id"`
}

func (r answerRun) readSummary(t *testing.T) answerSummary {
	t.Helper()
	if len(r.workdirs) != 1 {
		t.Fatalf("expected one workdir, found %v:\n%s", r.workdirs, r.output())
	}
	body, err := os.ReadFile(filepath.Join(r.workdirs[0], "summary.json"))
	if err != nil {
		t.Fatalf("read summary: %v\n%s", err, r.output())
	}
	var summary answerSummary
	if err := json.Unmarshal(body, &summary); err != nil {
		t.Fatalf("decode summary %s: %v", body, err)
	}
	return summary
}

func (ws answerWorkspace) workdirsFor(extra map[string]string) []string {
	base, ok := extra["WORKDIR_BASE"]
	if !ok {
		return nil
	}
	entries, err := os.ReadDir(base)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var dirs []string
	for _, entry := range entries {
		dirs = append(dirs, filepath.Join(base, entry.Name()))
	}
	return dirs
}

func (ws answerWorkspace) runAnswerScript(t *testing.T, server *answerServer, script string, args []string, extra map[string]string) answerRun {
	t.Helper()
	server.clearRequests()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", append([]string{repoPath(script)}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = ws.env(server.URL(), extra)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 60 * time.Second
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("%s did not end within 60s: %v\n%s%s", script, err, stdout.String(), stderr.String())
	}
	run := answerRun{
		stdout:   stdout.String(),
		stderr:   stderr.String(),
		workdirs: ws.workdirsFor(extra),
		requests: server.requestsSnapshot(),
	}
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("%s: %v\n%s", script, err, run.output())
		}
		if status, ok := exitErr.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			run.signaled = true
			run.exitCode = -1
		} else {
			run.exitCode = exitErr.ExitCode()
		}
	}
	return run
}

type submitTarget struct {
	name   string
	script string
	setup  func(t *testing.T, ws answerWorkspace) ([]string, map[string]string)
}

func submitAnswerTargets() []submitTarget {
	return []submitTarget{
		{
			name:   "40_submit",
			script: "scripts/40_submit.sh",
			setup: func(t *testing.T, ws answerWorkspace) ([]string, map[string]string) {
				extra := map[string]string{}
				extra["SUBMIT_JSON"] = ws.writeFile(t, "submit.json", submitAnswerRequestBody)
				return nil, extra
			},
		},
		{
			name:   "60_execute_loop",
			script: "scripts/60_execute_loop.sh",
			setup: func(t *testing.T, ws answerWorkspace) ([]string, map[string]string) {
				spec := executeLoopSpec(t, t.TempDir(), false)
				args := []string{"--artifact-digest", stubRunDigest, spec}
				extra := map[string]string{}
				extra["WORKDIR_BASE"] = filepath.Join(ws.dir, "workdirs")
				return args, extra
			},
		},
	}
}

func runSubmitAnswerTargets(t *testing.T, server *answerServer, extraFor func(t *testing.T, ws answerWorkspace) map[string]string) map[string]answerRun {
	t.Helper()
	runs := map[string]answerRun{}
	for _, target := range submitAnswerTargets() {
		ws := newAnswerWorkspace(t)
		args, extra := target.setup(t, ws)
		if extraFor != nil {
			for name, value := range extraFor(t, ws) {
				extra[name] = value
			}
		}
		runs[target.name] = ws.runAnswerScript(t, server, target.script, args, extra)
	}
	return runs
}

func requireNoTraceback(t *testing.T, name string, run answerRun) {
	t.Helper()
	if strings.Contains(run.output(), "Traceback") {
		t.Fatalf("%s printed a Python traceback:\n%s", name, run.output())
	}
}

func requireSubmitFailure(
	t *testing.T,
	name string,
	run answerRun,
	wantCategory string,
	wantCode string,
	wantMessage string,
	wantNext string,
	wantHTTPStatus int,
) {
	t.Helper()
	wants := []string{
		"submit: failed\n",
		"failure category: " + wantCategory + "\n",
		"message: " + wantMessage + "\n",
		"next: " + wantNext + "\n",
	}
	if wantCode != "" {
		wants = append(wants, "service code: "+wantCode+"\n")
	}
	if wantHTTPStatus != 0 {
		wants = append(wants, "http status: "+strconv.Itoa(wantHTTPStatus)+"\n")
	}
	for _, want := range wants {
		if !strings.Contains(run.stderr, want) {
			t.Fatalf("%s lacks %q:\n%s", name, want, run.output())
		}
	}
	if strings.Count(run.stderr, "submit: failed\n") != 1 {
		t.Fatalf("%s does not print its failure report once:\n%s", name, run.output())
	}
	if strings.Count(run.stderr, "next: "+wantNext+"\n") != 1 {
		t.Fatalf("%s does not print its next step once:\n%s", name, run.output())
	}
}

func requireFailureSummary(
	t *testing.T,
	name string,
	run answerRun,
	wantCategory string,
	wantCode string,
	wantMessage string,
	wantNext string,
	wantHTTPStatus int,
) {
	t.Helper()
	if name != "60_execute_loop" {
		return
	}
	summary := run.readSummary(t)
	if summary.OK || summary.FailedPhase != "submit" || summary.FailureCategory != wantCategory ||
		summary.ErrorCode != wantCode || summary.Message != wantMessage || summary.NextStep != wantNext {
		t.Fatalf("%s summary %+v, want failed submit with category %q, code %q, message %q, next %q", name, summary, wantCategory, wantCode, wantMessage, wantNext)
	}
	if wantHTTPStatus == 0 {
		if summary.HTTPStatus != nil {
			t.Fatalf("%s summary http_status %v, want null", name, *summary.HTTPStatus)
		}
		return
	}
	if summary.HTTPStatus == nil || *summary.HTTPStatus != wantHTTPStatus {
		t.Fatalf("%s summary http_status %v, want %d", name, summary.HTTPStatus, wantHTTPStatus)
	}
}

func failureReportHeader(stderr string) string {
	index := strings.Index(stderr, "response:\n")
	if index < 0 {
		return stderr
	}
	return stderr[:index]
}

func TestSubmitAnswerWithoutReadableRunIDFailsInBothScripts(t *testing.T) {
	wantNext := submitAnswerMissingRunID + clientFailureAdviceEnd("readiness")
	for _, tc := range []struct {
		name string
		body string
	}{
		{"empty body", ""},
		{"cut-off JSON body", `{"run_id":`},
		{"body that is not JSON", "not json"},
		{"JSON body that is not an object", "[]"},
		{"missing run_id", `{"status":"submitted"}`},
		{"empty run_id", `{"run_id":"","status":"submitted"}`},
		{"run_id that is not a string", `{"run_id":7,"status":"submitted"}`},
		{"run_id that is an object", `{"run_id":{"value":"run-0123456789abcdef"},"status":"submitted"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := startSubmitAnswerServer(t, func(conn net.Conn) {
				writeAnswer(conn, http.StatusAccepted, tc.body)
			})
			runs := runSubmitAnswerTargets(t, server, nil)
			for _, name := range []string{"40_submit", "60_execute_loop"} {
				run := runs[name]
				if run.exitCode != 1 || run.signaled {
					t.Fatalf("%s exit code %d signaled %t, want 1:\n%s", name, run.exitCode, run.signaled, run.output())
				}
				requireNoTraceback(t, name, run)
				if strings.Contains(run.stdout, "submit: accepted") {
					t.Fatalf("%s printed submit: accepted for an unreadable 202:\n%s", name, run.output())
				}
				requireSubmitFailure(t, name, run, readinessCategory, "invalid_submit_response", "submit response omitted run_id", wantNext, http.StatusAccepted)
				requireFailureSummary(t, name, run, readinessCategory, "invalid_submit_response", "submit response omitted run_id", wantNext, http.StatusAccepted)
			}
			report40 := failureReportHeader(runs["40_submit"].stderr)
			report60 := failureReportHeader(runs["60_execute_loop"].stderr)
			if report40 != report60 {
				t.Fatalf("40_submit failure report\n%s\nwant the same as 60_execute_loop\n%s", report40, report60)
			}
		})
	}
}

func TestSubmitAnswerWithRunIDIsAcceptedByBothScripts(t *testing.T) {
	server := startSubmitAnswerServer(t, func(conn net.Conn) {
		writeAnswer(conn, http.StatusAccepted, submitAnswerGoodBody)
	})
	runs := runSubmitAnswerTargets(t, server, nil)
	run40 := runs["40_submit"]
	if run40.exitCode != 0 || run40.signaled {
		t.Fatalf("40_submit exit code %d signaled %t, want 0:\n%s", run40.exitCode, run40.signaled, run40.output())
	}
	requireNoTraceback(t, "40_submit", run40)
	if run40.stderr != "" {
		t.Fatalf("40_submit wrote stderr for an accepted run:\n%s", run40.stderr)
	}
	for _, want := range []string{
		"submit: accepted\n",
		"RUN_ID=run-0123456789abcdef\n",
		"STATUS=submitted\n",
		"note: submit acceptance does not prove runtime success. Use RUN_ID with scripts/50_lifecycle.sh.\n",
	} {
		if !strings.Contains(run40.stdout, want) {
			t.Fatalf("40_submit lacks %q:\n%s", want, run40.output())
		}
	}
	if strings.Index(run40.stdout, "submit: accepted\n") > strings.Index(run40.stdout, "RUN_ID=run-0123456789abcdef\n") {
		t.Fatalf("40_submit printed RUN_ID before submit: accepted:\n%s", run40.output())
	}
	var submitRequest *answerRequest
	for index := range run40.requests {
		request := run40.requests[index]
		if request.Method == http.MethodPost && request.Path == "/v1/executions:submit" {
			submitRequest = &request
		}
	}
	if submitRequest == nil {
		t.Fatalf("40_submit did not send a submit request:\n%s", run40.output())
	}
	if submitRequest.RawBody != submitAnswerRequestBody {
		t.Fatalf("40_submit sent raw body %q, want %q", submitRequest.RawBody, submitAnswerRequestBody)
	}

	run60 := runs["60_execute_loop"]
	if run60.exitCode != 0 || run60.signaled {
		t.Fatalf("60_execute_loop exit code %d signaled %t, want 0:\n%s", run60.exitCode, run60.signaled, run60.output())
	}
	requireNoTraceback(t, "60_execute_loop", run60)
	summary := run60.readSummary(t)
	if !summary.OK || summary.FailedPhase != "" || summary.FailureCategory != "" || summary.RunID != "run-0123456789abcdef" {
		t.Fatalf("60_execute_loop summary %+v, want an accepted run", summary)
	}
	savedResponse, err := os.ReadFile(filepath.Join(run60.workdirs[0], "submit-response.json"))
	if err != nil || string(savedResponse) != submitAnswerGoodBody {
		t.Fatalf("60_execute_loop saved response %q (error %v), want raw body %q", savedResponse, err, submitAnswerGoodBody)
	}
	wantPaths := []string{
		"/v1/executions:prepare",
		"/v1/executions:submit",
		"/v1/executions/run-0123456789abcdef/status",
		"/v1/executions/run-0123456789abcdef/logs",
	}
	if got := len(run60.requests); got != len(wantPaths) {
		t.Fatalf("60_execute_loop made %d requests, want %d:\n%s", got, len(wantPaths), run60.output())
	}
	for index, wantPath := range wantPaths {
		if run60.requests[index].Path != wantPath {
			t.Fatalf("60_execute_loop request %d path %q, want %q", index, run60.requests[index].Path, wantPath)
		}
	}
}

func TestSubmitScriptKeepsFailureReportWhenOnlyStdoutHasNoReader(t *testing.T) {
	for _, tc := range []struct {
		name         string
		status       int
		body         string
		wantExit     int
		wantCategory string
		wantCode     string
	}{
		{
			name:         "503 submission_failed with SUBMIT_RESPONSE",
			status:       http.StatusServiceUnavailable,
			body:         `{"success":false,"error":"execution submission failed","code":"submission_failed"}`,
			wantExit:     22,
			wantCategory: substrateCategory,
			wantCode:     "submission_failed",
		},
		{
			name:         "403 artifact_revoked with SUBMIT_RESPONSE",
			status:       http.StatusForbidden,
			body:         `{"success":false,"error":"revoked","code":"artifact_revoked"}`,
			wantExit:     22,
			wantCategory: trustCategory,
			wantCode:     "artifact_revoked",
		},
		{
			name:         "202 without run_id with SUBMIT_RESPONSE",
			status:       http.StatusAccepted,
			body:         `{"status":"submitted"}`,
			wantExit:     1,
			wantCategory: readinessCategory,
			wantCode:     "invalid_submit_response",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer := func(conn net.Conn) {
				writeAnswer(conn, tc.status, tc.body)
			}
			readerWS := newAnswerWorkspace(t)
			_, readerExtra := submitAnswerTargets()[0].setup(t, readerWS)
			readerResponse := filepath.Join(readerWS.dir, "submit-response.json")
			readerExtra["SUBMIT_RESPONSE"] = readerResponse
			reader := readerWS.runAnswerScript(t, startSubmitAnswerServer(t, answer), "scripts/40_submit.sh", nil, readerExtra)

			closedWS := newAnswerWorkspace(t)
			_, closedExtra := submitAnswerTargets()[0].setup(t, closedWS)
			closedResponse := filepath.Join(closedWS.dir, "submit-response.json")
			closedExtra["SUBMIT_RESPONSE"] = closedResponse
			closedServer, seen, release := startGatedSubmitAnswerServer(t, answer)
			closed := closedWS.runAnswerScriptWithClosedStdout(t, closedServer, "scripts/40_submit.sh", nil, closedExtra, seen, release)

			if reader.exitCode != tc.wantExit || closed.exitCode != tc.wantExit || reader.signaled || closed.signaled {
				t.Fatalf("exit codes: with reader %d, without stdout reader %d; want %d:\n%s",
					reader.exitCode, closed.exitCode, tc.wantExit, closed.output())
			}
			if closed.stderr != reader.stderr {
				t.Fatalf("failure report without stdout reader\n%s\nwant the same as with a reader\n%s", closed.stderr, reader.stderr)
			}
			if strings.Contains(closed.stderr, interruptedSubmitMessage) || !strings.Contains(closed.stderr, "submit: failed\n") {
				t.Fatalf("stderr lacks the refusal report or calls it interrupted:\n%s", closed.stderr)
			}
			for _, want := range []string{"failure category: " + tc.wantCategory + "\n", "service code: " + tc.wantCode + "\n"} {
				if !strings.Contains(closed.stderr, want) {
					t.Fatalf("stderr lacks %q:\n%s", want, closed.stderr)
				}
			}
			for _, path := range []string{readerResponse, closedResponse} {
				body, err := os.ReadFile(path)
				if err != nil || string(body) != tc.body {
					t.Fatalf("saved response %s holds %q (error %v), want raw body %q", path, body, err, tc.body)
				}
			}
			requireEmptyTempDir(t, closedWS.tmpDir)
		})
	}
}

func TestSubmitScriptReportsAcceptedRunWhenOnlyStdoutHasNoReader(t *testing.T) {
	for _, withResponse := range []bool{false, true} {
		name := "without SUBMIT_RESPONSE"
		if withResponse {
			name = "with SUBMIT_RESPONSE"
		}
		t.Run(name, func(t *testing.T) {
			answer := func(conn net.Conn) {
				writeAnswer(conn, http.StatusAccepted, submitAnswerGoodBody)
			}
			readerWS := newAnswerWorkspace(t)
			_, readerExtra := submitAnswerTargets()[0].setup(t, readerWS)
			readerResponse := ""
			if withResponse {
				readerResponse = filepath.Join(readerWS.dir, "submit-response.json")
				readerExtra["SUBMIT_RESPONSE"] = readerResponse
			}
			reader := readerWS.runAnswerScript(t, startSubmitAnswerServer(t, answer), "scripts/40_submit.sh", nil, readerExtra)
			if reader.exitCode != 0 || reader.signaled {
				t.Fatalf("40_submit with reader exit code %d signaled %t, want 0:\n%s", reader.exitCode, reader.signaled, reader.output())
			}
			wants := []string{}
			if withResponse {
				wants = append(wants, "saved submit response to "+readerResponse+"\n")
			}
			wants = append(wants,
				"submit: accepted\n",
				"RUN_ID=run-0123456789abcdef\n",
				"STATUS=submitted\n",
				"note: submit acceptance does not prove runtime success. Use RUN_ID with scripts/50_lifecycle.sh.\n",
			)
			last := -1
			for _, want := range wants {
				index := strings.Index(reader.stdout, want)
				if index < 0 {
					t.Fatalf("40_submit stdout lacks %q:\n%s", want, reader.output())
				}
				if index <= last {
					t.Fatalf("40_submit printed %q out of order:\n%s", want, reader.output())
				}
				last = index
			}
			if withResponse {
				savedLine := "saved submit response to " + readerResponse + "\n"
				if count := strings.Count(reader.stdout, savedLine); count != 1 {
					t.Fatalf("40_submit printed the saved line %d times, want 1:\n%s", count, reader.output())
				}
				body, err := os.ReadFile(readerResponse)
				if err != nil || string(body) != submitAnswerGoodBody {
					t.Fatalf("saved response %s holds %q (error %v), want raw body %q", readerResponse, body, err, submitAnswerGoodBody)
				}
			}

			closedWS := newAnswerWorkspace(t)
			_, closedExtra := submitAnswerTargets()[0].setup(t, closedWS)
			closedResponse := ""
			if withResponse {
				closedResponse = filepath.Join(closedWS.dir, "submit-response.json")
				closedExtra["SUBMIT_RESPONSE"] = closedResponse
			}
			closedServer, seen, release := startGatedSubmitAnswerServer(t, answer)
			closed := closedWS.runAnswerScriptWithClosedStdout(t, closedServer, "scripts/40_submit.sh", nil, closedExtra, seen, release)
			if closed.exitCode != 1 || closed.signaled {
				t.Fatalf("40_submit without stdout reader exit code %d signaled %t, want 1:\n%s",
					closed.exitCode, closed.signaled, closed.output())
			}
			wantLine := "submit: ES accepted the submit, so the run goes on. Do not submit it again. " +
				"Follow it with RUN_ID=run-0123456789abcdef scripts/50_lifecycle.sh.\n"
			if closed.stderr != wantLine {
				t.Fatalf("40_submit stderr without stdout reader = %q, want %q", closed.stderr, wantLine)
			}
			if strings.Contains(closed.stderr, "interrupted") || strings.Contains(closed.stderr, "submit: failed") {
				t.Fatalf("40_submit reported a failure or an interrupt for an accepted run:\n%s", closed.stderr)
			}
			if withResponse {
				body, err := os.ReadFile(closedResponse)
				if err != nil || string(body) != submitAnswerGoodBody {
					t.Fatalf("saved response %s holds %q (error %v), want raw body %q", closedResponse, body, err, submitAnswerGoodBody)
				}
			}
			requireEmptyTempDir(t, closedWS.tmpDir)
		})
	}
}

func installFailingCat(t *testing.T, ws answerWorkspace, failAt int) {
	t.Helper()
	realCat, err := exec.LookPath("cat")
	if err != nil {
		t.Fatal(err)
	}
	callsFile := filepath.Join(ws.dir, "cat-calls")
	script := "#!/bin/sh\n" +
		"count=0\n" +
		"if [ -f " + shellQuote(callsFile) + " ]; then\n" +
		"  IFS= read -r count < " + shellQuote(callsFile) + "\n" +
		"fi\n" +
		"count=$((count + 1))\n" +
		"printf '%s\\n' \"${count}\" > " + shellQuote(callsFile) + "\n" +
		"if [ \"${count}\" -eq " + strconv.Itoa(failAt) + " ]; then\n" +
		"  " + shellQuote(realCat) + " >/dev/null\n" +
		"  exit 1\n" +
		"fi\n" +
		"exec " + shellQuote(realCat) + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(ws.binDir, "cat"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestSubmitScriptReportsAcceptedRunWhenStdoutWriteFailsLater(t *testing.T) {
	wantLine := "submit: ES accepted the submit, so the run goes on. Do not submit it again. " +
		"Follow it with RUN_ID=run-0123456789abcdef scripts/50_lifecycle.sh.\n"
	for _, tc := range []struct {
		name     string
		failAt   int
		wantExit int
	}{
		{name: "saved response line is ignored", failAt: 1, wantExit: 0},
		{name: "payload line", failAt: 3, wantExit: 1},
		{name: "blank line", failAt: 4, wantExit: 1},
		{name: "RUN_ID line", failAt: 5, wantExit: 1},
		{name: "STATUS line", failAt: 6, wantExit: 1},
		{name: "note line", failAt: 7, wantExit: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := newAnswerWorkspace(t)
			installFailingCat(t, ws, tc.failAt)
			_, extra := submitAnswerTargets()[0].setup(t, ws)
			responsePath := filepath.Join(ws.dir, "submit-response.json")
			extra["SUBMIT_RESPONSE"] = responsePath
			server := startSubmitAnswerServer(t, func(conn net.Conn) {
				writeAnswer(conn, http.StatusAccepted, submitAnswerGoodBody)
			})
			run := ws.runAnswerScript(t, server, "scripts/40_submit.sh", nil, extra)
			if run.exitCode != tc.wantExit || run.signaled {
				t.Fatalf("40_submit exit code %d signaled %t, want %d:\n%s",
					run.exitCode, run.signaled, tc.wantExit, run.output())
			}
			if tc.wantExit == 0 {
				if run.stderr != "" {
					t.Fatalf("40_submit stderr = %q, want empty when only the saved line failed", run.stderr)
				}
				if strings.Contains(run.stdout, "saved submit response to") {
					t.Fatalf("40_submit said it saved the response although that line failed:\n%s", run.output())
				}
				for _, want := range []string{
					"submit: accepted\n",
					"RUN_ID=run-0123456789abcdef\n",
					"STATUS=submitted\n",
					"note: submit acceptance does not prove runtime success. Use RUN_ID with scripts/50_lifecycle.sh.\n",
				} {
					if !strings.Contains(run.stdout, want) {
						t.Fatalf("40_submit stdout lacks %q:\n%s", want, run.output())
					}
				}
			} else if run.stderr != wantLine {
				t.Fatalf("40_submit stderr = %q, want %q", run.stderr, wantLine)
			}
			body, err := os.ReadFile(responsePath)
			if err != nil || string(body) != submitAnswerGoodBody {
				t.Fatalf("saved response %s holds %q (error %v), want raw body %q", responsePath, body, err, submitAnswerGoodBody)
			}
			requireEmptyTempDir(t, ws.tmpDir)
		})
	}
}

func TestSubmitScriptReportsUnwritableResponseFile(t *testing.T) {
	for _, tc := range []struct {
		name string
		path func(t *testing.T, ws answerWorkspace) string
	}{
		{
			name: "missing folder",
			path: func(t *testing.T, ws answerWorkspace) string {
				return filepath.Join(ws.dir, "missing-folder", "submit-response.json")
			},
		},
		{
			name: "existing directory",
			path: func(t *testing.T, ws answerWorkspace) string {
				path := filepath.Join(ws.dir, "response-directory")
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
				return path
			},
		},
	} {
		t.Run("accepted run reports save failure after accepted and RUN_ID/"+tc.name, func(t *testing.T) {
			server := startSubmitAnswerServer(t, func(conn net.Conn) {
				writeAnswer(conn, http.StatusAccepted, submitAnswerGoodBody)
			})
			ws := newAnswerWorkspace(t)
			args, extra := submitAnswerTargets()[0].setup(t, ws)
			unwritable := tc.path(t, ws)
			extra["SUBMIT_RESPONSE"] = unwritable
			run := ws.runAnswerScript(t, server, "scripts/40_submit.sh", args, extra)
			if run.exitCode != 1 || run.signaled {
				t.Fatalf("40_submit exit code %d signaled %t, want 1:\n%s", run.exitCode, run.signaled, run.output())
			}
			requireNoTraceback(t, "40_submit", run)
			for _, want := range []string{"submit: accepted\n", "RUN_ID=run-0123456789abcdef\n"} {
				if !strings.Contains(run.stdout, want) {
					t.Fatalf("40_submit stdout lacks %q:\n%s", want, run.output())
				}
			}
			if strings.Contains(run.stdout, "saved submit response to") {
				t.Fatalf("40_submit said it saved the response:\n%s", run.output())
			}
			for _, want := range []string{"could not save", "run goes on", unwritable} {
				if !strings.Contains(run.stderr, want) {
					t.Fatalf("40_submit stderr lacks %q:\n%s", want, run.output())
				}
			}
			if strings.Index(run.stdout, "submit: accepted\n") > strings.Index(run.stdout, "RUN_ID=run-0123456789abcdef\n") {
				t.Fatalf("40_submit printed RUN_ID before submit: accepted:\n%s", run.output())
			}
			entries, err := os.ReadDir(filepath.Join(ws.dir, "missing-folder"))
			if !errors.Is(err, os.ErrNotExist) && len(entries) != 0 {
				t.Fatalf("40_submit wrote into the missing folder: %v", entries)
			}
			if info, err := os.Stat(unwritable); err == nil && !info.IsDir() {
				t.Fatalf("40_submit created a response file at %s", unwritable)
			}
		})
	}

	t.Run("60_execute_loop keeps its own accepted response file", func(t *testing.T) {
		server := startSubmitAnswerServer(t, func(conn net.Conn) {
			writeAnswer(conn, http.StatusAccepted, submitAnswerGoodBody)
		})
		ws := newAnswerWorkspace(t)
		target := submitAnswerTargets()[1]
		args, extra := target.setup(t, ws)
		extra["SUBMIT_RESPONSE"] = filepath.Join(ws.dir, "missing-folder", "submit-response.json")
		run := ws.runAnswerScript(t, server, target.script, args, extra)
		if run.exitCode != 0 || run.signaled {
			t.Fatalf("60_execute_loop exit code %d signaled %t, want 0:\n%s", run.exitCode, run.signaled, run.output())
		}
		requireNoTraceback(t, "60_execute_loop", run)
		if strings.Contains(run.output(), "could not save") {
			t.Fatalf("60_execute_loop complained about an unused SUBMIT_RESPONSE:\n%s", run.output())
		}
		summary := run.readSummary(t)
		if !summary.OK || summary.RunID != "run-0123456789abcdef" {
			t.Fatalf("60_execute_loop summary %+v, want an accepted run", summary)
		}
	})

	for _, tc := range []struct {
		name         string
		answer       func(conn net.Conn)
		wantExit     int
		wantNext     string
		wantCategory string
		wantCode     string
		wantMessage  string
		wantStatus   int
		reportEnd    string
	}{
		{
			name: "HTTP failure report before save failure",
			answer: func(conn net.Conn) {
				writeAnswer(conn, http.StatusServiceUnavailable, `{"success":false,"error":"execution submission failed","code":"submission_failed"}`)
			},
			wantExit:     22,
			wantNext:     submitAnswerGenericAmbiguity + clientFailureAdviceEnd("substrate"),
			wantCategory: substrateCategory,
			wantCode:     "submission_failed",
			wantMessage:  "execution submission failed",
			wantStatus:   http.StatusServiceUnavailable,
			reportEnd:    "response:\n",
		},
		{
			name: "unreadable 202 report before save failure",
			answer: func(conn net.Conn) {
				writeAnswer(conn, http.StatusAccepted, `{"status":"submitted"}`)
			},
			wantExit:     1,
			wantNext:     submitAnswerMissingRunID + clientFailureAdviceEnd("readiness"),
			wantCategory: readinessCategory,
			wantCode:     "invalid_submit_response",
			wantMessage:  "submit response omitted run_id",
			wantStatus:   http.StatusAccepted,
			reportEnd:    "response:\n",
		},
		{
			name: "partial answer report before save failure",
			answer: func(conn net.Conn) {
				writeRawAnswer(conn, "HTTP/1.1 202 Accepted\r\nContent-Length: 80\r\nConnection: close\r\n\r\n{\"run_id\":\"run-")
			},
			wantExit:     18,
			wantNext:     submitAnswerPartialAnswer + clientFailureAdviceEnd("readiness"),
			wantCategory: readinessCategory,
			wantCode:     "curl_error",
			wantMessage:  "curl: (18)",
			wantStatus:   0,
			reportEnd:    "curl stderr:\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := startSubmitAnswerServer(t, tc.answer)
			ws := newAnswerWorkspace(t)
			args, extra := submitAnswerTargets()[0].setup(t, ws)
			unwritable := filepath.Join(ws.dir, "missing-folder", "submit-response.json")
			extra["SUBMIT_RESPONSE"] = unwritable
			run := ws.runAnswerScript(t, server, "scripts/40_submit.sh", args, extra)
			if run.exitCode != tc.wantExit || run.signaled {
				t.Fatalf("40_submit exit code %d signaled %t, want %d:\n%s", run.exitCode, run.signaled, tc.wantExit, run.output())
			}
			requireNoTraceback(t, "40_submit", run)
			if tc.wantCode == "curl_error" {
				for _, want := range []string{
					"submit: failed\n",
					"failure category: " + tc.wantCategory + "\n",
					"message: " + tc.wantMessage,
					"next: " + tc.wantNext + "\n",
				} {
					if !strings.Contains(run.stderr, want) {
						t.Fatalf("40_submit lacks %q:\n%s", want, run.output())
					}
				}
				if strings.Count(run.stderr, "submit: failed\n") != 1 {
					t.Fatalf("40_submit does not print its failure report once:\n%s", run.output())
				}
				if strings.Count(run.stderr, "next: "+tc.wantNext+"\n") != 1 {
					t.Fatalf("40_submit does not print its next step once:\n%s", run.output())
				}
			} else {
				requireSubmitFailure(t, "40_submit", run, tc.wantCategory, tc.wantCode, tc.wantMessage, tc.wantNext, tc.wantStatus)
			}
			reportIndex := strings.Index(run.stderr, tc.reportEnd)
			if reportIndex < 0 {
				t.Fatalf("40_submit lacks report marker %q:\n%s", tc.reportEnd, run.output())
			}
			complaint := "submit: could not save the response to " + unwritable
			complaintIndex := strings.Index(run.stderr, complaint)
			if complaintIndex < 0 {
				t.Fatalf("40_submit lacks the save complaint %q:\n%s", complaint, run.output())
			}
			if complaintIndex < reportIndex {
				t.Fatalf("40_submit complained about saving before its failure report:\n%s", run.output())
			}
			if _, err := os.Stat(unwritable); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unwritable response path exists or stat failed: %v", err)
			}
		})
	}

	t.Run("transport failure with directory response path reports save failure after its report", func(t *testing.T) {
		server := startSubmitAnswerServer(t, func(conn net.Conn) {
			writeRawAnswer(conn, "HTTP/1.1 202 Accepted\r\nContent-Length: 80\r\nConnection: close\r\n\r\n{\"run_id\":\"run-")
		})
		ws := newAnswerWorkspace(t)
		args, extra := submitAnswerTargets()[0].setup(t, ws)
		responseDir := filepath.Join(ws.dir, "response-directory")
		if err := os.Mkdir(responseDir, 0o700); err != nil {
			t.Fatal(err)
		}
		extra["SUBMIT_RESPONSE"] = responseDir
		run := ws.runAnswerScript(t, server, "scripts/40_submit.sh", args, extra)
		if run.exitCode != 18 || run.signaled {
			t.Fatalf("40_submit exit code %d signaled %t, want 18:\n%s", run.exitCode, run.signaled, run.output())
		}
		requireNoTraceback(t, "40_submit", run)
		complaint := "submit: could not save the response to " + responseDir
		reportIndex := strings.Index(run.stderr, "curl stderr:\n")
		complaintIndex := strings.Index(run.stderr, complaint)
		if reportIndex < 0 || complaintIndex < 0 || complaintIndex < reportIndex {
			t.Fatalf("40_submit did not report before its save complaint:\n%s", run.output())
		}
		entries, err := os.ReadDir(responseDir)
		if err != nil || len(entries) != 0 {
			t.Fatalf("40_submit wrote into the response directory: %v (%v)", entries, err)
		}
	})
}

func installUnwritableSubmitOutputWrapper(t *testing.T, ws answerWorkspace) {
	t.Helper()
	realCurl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\n" +
		"output=\"\"\n" +
		"previous=\"\"\n" +
		"last=\"\"\n" +
		"for arg in \"$@\"; do\n" +
		"  if [ \"${previous}\" = \"--output\" ]; then output=\"${arg}\"; fi\n" +
		"  previous=\"${arg}\"\n" +
		"  last=\"${arg}\"\n" +
		"done\n" +
		"case \"${last}\" in\n" +
		"  *:submit)\n" +
		"    if [ -n \"${output}\" ]; then\n" +
		"      rm -f \"${output}\" 2>/dev/null || true\n" +
		"      : > \"${output}\" 2>/dev/null || true\n" +
		"      chmod 0400 \"${output}\" 2>/dev/null || true\n" +
		"    fi\n" +
		"    ;;\n" +
		"esac\n" +
		"exec " + shellQuote(realCurl) + " \"$@\"\n"
	path := filepath.Join(ws.binDir, "curl")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func TestSubmitPartialOrUnsavedAnswerAdvice(t *testing.T) {
	wantNext := submitAnswerPartialAnswer + clientFailureAdviceEnd("readiness")
	for _, tc := range []struct {
		name        string
		answer      func(conn net.Conn)
		installBase func(t *testing.T, ws answerWorkspace)
	}{
		{
			name: "curl exit 18 with Content-Length larger than the body",
			answer: func(conn net.Conn) {
				writeRawAnswer(conn, "HTTP/1.1 202 Accepted\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{\"run_id\":\"run-")
			},
		},
		{
			name: "curl exit 18 when the server closes after the headers",
			answer: func(conn net.Conn) {
				writeRawAnswer(conn, "HTTP/1.1 202 Accepted\r\nContent-Length: 64\r\nConnection: close\r\n\r\n")
			},
		},
		{
			name: "curl exit 23 when the answer cannot be written",
			answer: func(conn net.Conn) {
				writeAnswer(conn, http.StatusAccepted, submitAnswerGoodBody)
			},
			installBase: func(t *testing.T, ws answerWorkspace) {
				installUnwritableSubmitOutputWrapper(t, ws)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := startSubmitAnswerServer(t, tc.answer)
			for _, target := range submitAnswerTargets() {
				ws := newAnswerWorkspace(t)
				if tc.installBase != nil {
					tc.installBase(t, ws)
				}
				args, extra := target.setup(t, ws)
				run := ws.runAnswerScript(t, server, target.script, args, extra)
				wantExit := 1
				if target.name == "40_submit" {
					if strings.Contains(tc.name, "exit 18") {
						wantExit = 18
					} else {
						wantExit = 23
					}
				}
				if run.exitCode != wantExit || run.signaled {
					t.Fatalf("%s exit code %d signaled %t, want %d:\n%s", target.name, run.exitCode, run.signaled, wantExit, run.output())
				}
				requireNoTraceback(t, target.name, run)
				if strings.Contains(run.output(), "No answer to submit arrived") {
					t.Fatalf("%s still uses the lost-answer sentence:\n%s", target.name, run.output())
				}
				curlExit := "18"
				if !strings.Contains(tc.name, "exit 18") {
					curlExit = "23"
				}
				wantMessage := "curl: (" + curlExit + ")"
				for _, want := range []string{
					"submit: failed\n",
					"failure category: " + readinessCategory + "\n",
					"message: " + wantMessage,
					"next: " + wantNext + "\n",
				} {
					if !strings.Contains(run.stderr, want) {
						t.Fatalf("%s lacks %q:\n%s", target.name, want, run.output())
					}
				}
				if strings.Count(run.stderr, "submit: failed\n") != 1 {
					t.Fatalf("%s does not print its failure report once:\n%s", target.name, run.output())
				}
				if strings.Count(run.stderr, "next: "+wantNext+"\n") != 1 {
					t.Fatalf("%s does not print its next step once:\n%s", target.name, run.output())
				}
				if target.name == "60_execute_loop" {
					summary := run.readSummary(t)
					if summary.OK || summary.FailedPhase != "submit" || summary.FailureCategory != readinessCategory ||
						summary.ErrorCode != "curl_error" || !strings.Contains(summary.Message, wantMessage) ||
						summary.NextStep != wantNext || summary.HTTPStatus != nil {
						t.Fatalf("60_execute_loop summary %+v, want a curl transport failure with next %q", summary, wantNext)
					}
				}
			}
		})
	}
}

func TestSubmitHTTPAnswerAdvice(t *testing.T) {
	type answerCase struct {
		name           string
		status         int
		body           string
		mayHaveStarted bool
		category       string
		categoryKey    string
		code           string
		message40      string
		message60      string
	}
	cases := []answerCase{
		{
			name:           "503 submission_failed stays may-have-started",
			status:         http.StatusServiceUnavailable,
			body:           `{"success":false,"error":"execution submission failed","code":"submission_failed"}`,
			mayHaveStarted: true,
			category:       substrateCategory,
			categoryKey:    "substrate",
			code:           "submission_failed",
			message40:      "execution submission failed",
			message60:      "execution submission failed",
		},
		{
			name:        "500 submission_failed keeps its ordinary retry",
			status:      http.StatusInternalServerError,
			body:        `{"success":false,"error":"derive execution host context failed","code":"submission_failed"}`,
			category:    substrateCategory,
			categoryKey: "substrate",
			code:        "submission_failed",
			message40:   "derive execution host context failed",
			message60:   "derive execution host context failed",
		},
		{
			name:        "503 execution_runtime_unavailable keeps its ordinary retry",
			status:      http.StatusServiceUnavailable,
			body:        `{"success":false,"error":"execution runtime is unavailable","code":"execution_runtime_unavailable"}`,
			category:    substrateCategory,
			categoryKey: "substrate",
			code:        "execution_runtime_unavailable",
			message40:   "execution runtime is unavailable",
			message60:   "execution runtime is unavailable",
		},
		{
			name:        "503 artifact_evidence_unavailable keeps its ordinary retry",
			status:      http.StatusServiceUnavailable,
			body:        `{"success":false,"error":"artifact evidence is unavailable","code":"artifact_evidence_unavailable"}`,
			category:    readinessCategory,
			categoryKey: "readiness",
			code:        "artifact_evidence_unavailable",
			message40:   "artifact evidence is unavailable",
			message60:   "artifact evidence is unavailable",
		},
		{
			name:        "503 payload_unavailable keeps its ordinary retry",
			status:      http.StatusServiceUnavailable,
			body:        `{"success":false,"error":"artifact payload read failed","code":"payload_unavailable"}`,
			category:    readinessCategory,
			categoryKey: "readiness",
			code:        "payload_unavailable",
			message40:   "artifact payload read failed",
			message60:   "artifact payload read failed",
		},
		{
			name:        "503 trust_model_unavailable keeps its ordinary retry",
			status:      http.StatusServiceUnavailable,
			body:        `{"success":false,"error":"trust model is unavailable","code":"trust_model_unavailable"}`,
			category:    readinessCategory,
			categoryKey: "readiness",
			code:        "trust_model_unavailable",
			message40:   "trust model is unavailable",
			message60:   "trust model is unavailable",
		},
		{
			name:        "503 workload_zone_vault_unavailable keeps its ordinary retry",
			status:      http.StatusServiceUnavailable,
			body:        `{"success":false,"error":"artifact registry workload-zone vault blob is unavailable","code":"workload_zone_vault_unavailable"}`,
			category:    runtimeConfigCategory,
			categoryKey: "runtime-config",
			code:        "workload_zone_vault_unavailable",
			message40:   "artifact registry workload-zone vault blob is unavailable",
			message60:   "artifact registry workload-zone vault blob is unavailable",
		},
		{
			name:           "503 unknown service code may have started the run",
			status:         http.StatusServiceUnavailable,
			body:           `{"success":false,"error":"something new","code":"new_service_code"}`,
			mayHaveStarted: true,
			category:       substrateCategory,
			categoryKey:    "substrate",
			code:           "new_service_code",
			message40:      "something new",
			message60:      "something new",
		},
		{
			name:           "502 unknown service code may have started the run",
			status:         http.StatusBadGateway,
			body:           `{"success":false,"error":"bad gateway code","code":"new_proxy_code"}`,
			mayHaveStarted: true,
			category:       substrateCategory,
			categoryKey:    "substrate",
			code:           "new_proxy_code",
			message40:      "bad gateway code",
			message60:      "bad gateway code",
		},
		{
			name:           "200 answer may have started the run",
			status:         http.StatusOK,
			body:           submitAnswerGoodBody,
			mayHaveStarted: true,
			category:       readinessCategory,
			categoryKey:    "readiness",
			code:           "",
			message40:      "unexpected HTTP 200 response",
			message60:      "submit request failed",
		},
		{
			name:           "201 answer may have started the run",
			status:         http.StatusCreated,
			body:           submitAnswerGoodBody,
			mayHaveStarted: true,
			category:       readinessCategory,
			categoryKey:    "readiness",
			code:           "",
			message40:      "unexpected HTTP 201 response",
			message60:      "submit request failed",
		},
		{
			name:           "204 answer may have started the run",
			status:         http.StatusNoContent,
			body:           "",
			mayHaveStarted: true,
			category:       readinessCategory,
			categoryKey:    "readiness",
			code:           "",
			message40:      "unexpected HTTP 204 response",
			message60:      "submit request failed",
		},
		{
			name:           "206 answer may have started the run",
			status:         http.StatusPartialContent,
			body:           submitAnswerGoodBody,
			mayHaveStarted: true,
			category:       readinessCategory,
			categoryKey:    "readiness",
			code:           "",
			message40:      "unexpected HTTP 206 response",
			message60:      "submit request failed",
		},
		{
			name:        "lone surrogate in message is printed as its escape",
			status:      http.StatusServiceUnavailable,
			body:        `{"success":false,"error":"bad\ud800message","code":"payload_unavailable"}`,
			category:    readinessCategory,
			categoryKey: "readiness",
			code:        "payload_unavailable",
			message40:   `bad\ud800message`,
			message60:   `bad\ud800message`,
		},
		{
			name:           "lone surrogate in service code is printed as its escape",
			status:         http.StatusServiceUnavailable,
			body:           `{"success":false,"error":"refused","code":"bad\ud800code"}`,
			mayHaveStarted: true,
			category:       substrateCategory,
			categoryKey:    "substrate",
			code:           `bad\ud800code`,
			message40:      "refused",
			message60:      "refused",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := startSubmitAnswerServer(t, func(conn net.Conn) {
				writeAnswer(conn, tc.status, tc.body)
			})
			runs := runSubmitAnswerTargets(t, server, nil)
			wantNext := ""
			if tc.mayHaveStarted {
				wantNext = submitAnswerGenericAmbiguity + clientFailureAdviceEnd(tc.categoryKey)
			} else {
				var err error
				wantNext, err = runClientFailuresFunction(t, "client_next_step_for_category", tc.category, "submit", tc.code)
				if err != nil {
					t.Fatalf("expected ordinary next step: %v %s", err, wantNext)
				}
			}
			for _, name := range []string{"40_submit", "60_execute_loop"} {
				run := runs[name]
				wantExit := 1
				if name == "40_submit" {
					wantExit = 22
				}
				if run.exitCode != wantExit || run.signaled {
					t.Fatalf("%s exit code %d signaled %t, want %d:\n%s", name, run.exitCode, run.signaled, wantExit, run.output())
				}
				requireNoTraceback(t, name, run)
				if strings.Contains(run.output(), "submit: accepted") {
					t.Fatalf("%s printed submit: accepted for HTTP %d:\n%s", name, tc.status, run.output())
				}
				wantMessage := tc.message40
				if name == "60_execute_loop" {
					wantMessage = tc.message60
				}
				requireSubmitFailure(t, name, run, tc.category, tc.code, wantMessage, wantNext, tc.status)
				if tc.mayHaveStarted {
					if strings.Contains(run.stderr, "before retrying submit.") {
						t.Fatalf("%s still offers an ordinary submit retry:\n%s", name, run.output())
					}
				} else {
					if strings.Contains(run.stderr, "may have started this run") {
						t.Fatalf("%s advice says the run may have started:\n%s", name, run.output())
					}
				}
				requireFailureSummary(t, name, run, tc.category, tc.code, wantMessage, wantNext, tc.status)
				if tc.code != "" && !strings.Contains(tc.code, `\ud800`) {
					if !strings.Contains(run.stderr, "service code: "+tc.code+"\n") {
						t.Fatalf("%s lacks its service code %q:\n%s", name, tc.code, run.output())
					}
				}
				if strings.Contains(tc.code, `\ud800`) && !strings.Contains(run.stderr, `service code: bad\ud800code`+"\n") {
					t.Fatalf("%s did not print the service code escape:\n%s", name, run.output())
				}
				if strings.Contains(tc.message40, `\ud800`) && !strings.Contains(run.stderr, `message: bad\ud800message`+"\n") {
					t.Fatalf("%s did not print the message escape:\n%s", name, run.output())
				}
			}
		})
	}
}

func TestClientScriptsCleanUpWhenOutputPipeCloses(t *testing.T) {
	runID := "run-0123456789abcdef"
	t.Run("20_publish", func(t *testing.T) {
		release := make(chan struct{})
		server := startAnswerServer(t, func(conn net.Conn, request answerRequest, stop <-chan struct{}) {
			select {
			case <-release:
			case <-stop:
				return
			}
			if request.Path == "/v1/artifacts:publish" {
				writeAnswer(conn, http.StatusOK, `{"artifact_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}`)
				return
			}
			writeAnswer(conn, http.StatusNotFound, `{"code":"not_found"}`)
		})
		ws := newAnswerWorkspace(t)
		extra := map[string]string{
			"AGS_URL":      server.URL(),
			"PUBLISH_JSON": ws.writeFile(t, "publish.json", `{"artifact_type":"static-script"}`),
		}
		cleanupRunWithClosedPipe(t, ws, server, "scripts/20_publish.sh", nil, extra, release, nil)
	})
	t.Run("30_prepare", func(t *testing.T) {
		release := make(chan struct{})
		server := startAnswerServer(t, func(conn net.Conn, request answerRequest, stop <-chan struct{}) {
			select {
			case <-release:
			case <-stop:
				return
			}
			if request.Path == "/v1/executions:prepare" {
				writeAnswer(conn, http.StatusOK, `{"success":true}`)
				return
			}
			writeAnswer(conn, http.StatusNotFound, `{"code":"not_found"}`)
		})
		ws := newAnswerWorkspace(t)
		extra := map[string]string{
			"ES_URL":       server.URL(),
			"PREPARE_JSON": ws.writeFile(t, "prepare.json", `{"invocation":{}}`),
		}
		cleanupRunWithClosedPipe(t, ws, server, "scripts/30_prepare.sh", nil, extra, release, nil)
	})
	t.Run("50_lifecycle", func(t *testing.T) {
		logsSeen := make(chan struct{})
		release := make(chan struct{})
		var logsOnce sync.Once
		server := startAnswerServer(t, func(conn net.Conn, request answerRequest, stop <-chan struct{}) {
			switch request.Path {
			case "/v1/executions/" + runID + "/status":
				writeAnswer(conn, http.StatusOK, `{"status":"running","terminal":false,"exit_code":null}`)
			case "/v1/executions/" + runID + "/logs":
				logsOnce.Do(func() {
					close(logsSeen)
				})
				select {
				case <-release:
				case <-stop:
					return
				}
				writeAnswer(conn, http.StatusConflict, `{"success":false,"error":"execution logs are not available","code":"logs_unavailable"}`)
			default:
				writeAnswer(conn, http.StatusNotFound, `{"code":"not_found"}`)
			}
		})
		ws := newAnswerWorkspace(t)
		extra := map[string]string{
			"ES_URL": server.URL(),
			"RUN_ID": runID,
		}
		waitBeforeClose := func() {
			select {
			case <-logsSeen:
			case <-time.After(60 * time.Second):
				t.Fatal("50_lifecycle did not request logs within 60s")
			}
		}
		cleanupRunWithClosedPipe(t, ws, server, "scripts/50_lifecycle.sh", nil, extra, release, waitBeforeClose)
	})
}

func TestSubmitHTTPFailureAdviceTreats202AsOrdinary(t *testing.T) {
	responsePath := writeClientFailureTextFile(t, "response.json", `{}`)
	output, err := runClientFailuresFunction(t, "client_report_http_failure", "submit", "202", responsePath)
	if err != nil {
		t.Fatalf("report: %v\n%s", err, output)
	}
	if strings.Contains(clientFailureNextStep(t, output), "may have started this run") {
		t.Fatalf("a 202 HTTP failure was treated as a run that may have started:\n%s", output)
	}
}

func TestPartialAnswerAdviceIsOnlyForSubmit(t *testing.T) {
	for _, curlExit := range []string{"18", "23"} {
		t.Run("exit_"+curlExit, func(t *testing.T) {
			stderrPath := writeClientFailureTextFile(t, "curl.stderr", "curl: ("+curlExit+") failed\n")
			output, err := runClientFailuresFunction(
				t,
				"client_report_transport_failure",
				"prepare",
				curlExit,
				stderrPath,
				"https://es.stub.test:8445/v1/executions:prepare",
			)
			if err != nil {
				t.Fatalf("report: %v\n%s", err, output)
			}
			next := clientFailureNextStep(t, output)
			if strings.Contains(next, "did not arrive in full") || strings.Contains(next, "may have started this run") {
				t.Fatalf("prepare after curl exit %s took the submit ambiguity path: %s", curlExit, next)
			}
			if !strings.Contains(next, "before retrying prepare.") {
				t.Fatalf("prepare next step lacks its ordinary retry: %s", next)
			}
		})
	}
}

func TestSubmitResponseHelpersJudgeFieldsWithoutTracebacks(t *testing.T) {
	for _, tc := range []struct {
		name   string
		body   string
		want   string
		wantOK bool
	}{
		{"good run_id", `{"run_id":"run-0123456789abcdef"}`, "run-0123456789abcdef", true},
		{"missing run_id", `{"status":"submitted"}`, "", false},
		{"empty run_id", `{"run_id":""}`, "", false},
		{"number run_id", `{"run_id":7}`, "", false},
		{"object run_id", `{"run_id":{"value":"run-0123456789abcdef"}}`, "", false},
		{"JSON array", `[]`, "", false},
		{"malformed JSON", `{"run_id":`, "", false},
		{"surrogate run_id", `{"run_id":"bad\ud800run_id"}`, "", false},
	} {
		t.Run("run_id/"+tc.name, func(t *testing.T) {
			path := writeClientFailureTextFile(t, "response.json", tc.body)
			got, err := runClientFailuresFunction(t, "client_submit_response_run_id", path)
			if strings.Contains(got, "Traceback") {
				t.Fatalf("printed a Python traceback:\n%s", got)
			}
			if tc.wantOK {
				if err != nil || got != tc.want {
					t.Fatalf("got %q (error %v), want %q", got, err, tc.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("accepted unreadable run_id, got %q", got)
			}
		})
	}
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"submitted status", `{"status":"submitted"}`, "submitted"},
		{"missing status", `{}`, ""},
		{"JSON array", `[]`, ""},
		{"numeric status", `{"status":7}`, "7"},
		{"falsy status", `{"status":0}`, ""},
		{"surrogate status", `{"status":"bad\ud800status"}`, `bad\ud800status`},
		{"malformed JSON", `{"status":`, ""},
	} {
		t.Run("status/"+tc.name, func(t *testing.T) {
			path := writeClientFailureTextFile(t, "response.json", tc.body)
			got, err := runClientFailuresFunction(t, "client_submit_response_status", path)
			if err != nil {
				t.Fatalf("status helper failed: %v\n%s", err, got)
			}
			if strings.Contains(got, "Traceback") {
				t.Fatalf("printed a Python traceback:\n%s", got)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSubmitResponseRunIDStrictRefusesESErrorAnswerFields(t *testing.T) {
	const runID = "run-0123456789abcdef"
	acceptedBody := `{"success":true,"submitted":true,"run_id":"` + runID + `","status":"submitted"}`
	path := writeClientFailureTextFile(t, "response.json", acceptedBody)
	for _, args := range [][]string{{path, "strict"}, {path}} {
		got, err := runClientFailuresFunction(t, "client_submit_response_run_id", args...)
		if err != nil || got != runID {
			t.Fatalf("full ES accepted answer with %v: got %q (error %v), want %q", args, got, err, runID)
		}
	}
	for _, tc := range []struct {
		name string
		body string
	}{
		{"success false", `{"success":false,"run_id":"` + runID + `"}`},
		{"success number one", `{"success":1,"run_id":"` + runID + `"}`},
		{"success string true", `{"success":"true","run_id":"` + runID + `"}`},
		{"success null", `{"success":null,"run_id":"` + runID + `"}`},
		{"error field", `{"error":"refused","run_id":"` + runID + `"}`},
		{"message field", `{"message":"refused","run_id":"` + runID + `"}`},
		{"code field", `{"code":"submission_failed","run_id":"` + runID + `"}`},
		{"all error fields", `{"success":false,"error":"refused","code":"submission_failed","message":"refused","run_id":"` + runID + `"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeClientFailureTextFile(t, "response.json", tc.body)
			got, err := runClientFailuresFunction(t, "client_submit_response_run_id", path, "strict")
			if err == nil {
				t.Fatalf("strict form accepted a refusal body, got %q", got)
			}
			if strings.Contains(got, "Traceback") {
				t.Fatalf("strict form printed a Python traceback:\n%s", got)
			}
			got, err = runClientFailuresFunction(t, "client_submit_response_run_id", path)
			if err != nil || got != runID {
				t.Fatalf("ordinary caller got %q (error %v), want %q", got, err, runID)
			}
		})
	}
	shortPath := writeClientFailureTextFile(t, "response.json", `{"run_id":"`+runID+`"}`)
	for _, args := range [][]string{{shortPath, "strict"}, {shortPath}} {
		got, err := runClientFailuresFunction(t, "client_submit_response_run_id", args...)
		if err != nil || got != runID {
			t.Fatalf("short run_id answer with %v: got %q (error %v), want %q", args, got, err, runID)
		}
	}
}

func TestExecuteLoopCutsALongSummaryMessage(t *testing.T) {
	longMessage := strings.Repeat("x", 200000)
	server := startAnswerServer(t, func(conn net.Conn, request answerRequest, stop <-chan struct{}) {
		switch request.Path {
		case "/v1/executions:prepare":
			writeAnswer(conn, http.StatusOK, `{"success":true}`)
		case "/v1/executions:submit":
			writeAnswer(conn, http.StatusAccepted, submitAnswerGoodBody)
		case "/v1/executions/run-0123456789abcdef/status":
			writeAnswer(conn, http.StatusServiceUnavailable, `{"code":"execution_runtime_unavailable","message":"`+longMessage+`"}`)
		default:
			writeAnswer(conn, http.StatusNotFound, `{"code":"not_found"}`)
		}
	})
	ws := newAnswerWorkspace(t)
	args, extra := submitAnswerTargets()[1].setup(t, ws)
	run := ws.runAnswerScript(t, server, "scripts/60_execute_loop.sh", args, extra)
	if run.exitCode != 1 || run.signaled {
		t.Fatalf("60_execute_loop exit code %d signaled %t, want 1:\n%s", run.exitCode, run.signaled, run.output())
	}
	requireNoTraceback(t, "60_execute_loop", run)
	summary := run.readSummary(t)
	if !strings.HasPrefix(summary.Message, strings.Repeat("x", 1000)) {
		t.Errorf("summary message does not start with the service message: %.80q", summary.Message)
	}
	if len(summary.Message) >= len(longMessage) {
		t.Errorf("summary message has %d characters, want it cut below %d", len(summary.Message), len(longMessage))
	}
	for _, want := range []string{"truncated", "cut"} {
		if !strings.Contains(summary.Message, want) {
			t.Errorf("summary message does not say it was %s: %.200q", want, summary.Message)
		}
	}
	if !strings.Contains(run.stderr, "message: "+summary.Message+"\n") {
		t.Errorf("failure report does not carry the same cut message as summary.json")
	}
	entries, err := os.ReadDir(run.workdirs[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tmp") {
			t.Errorf("workdir left temporary file %s", entry.Name())
		}
	}
}

// startGatedSubmitAnswerServer answers submit only after release is called,
// and closes requestSeen when the submit request arrives.
func startGatedSubmitAnswerServer(t *testing.T, answer func(net.Conn)) (*answerServer, <-chan struct{}, func()) {
	t.Helper()
	seen := make(chan struct{})
	release := make(chan struct{})
	var seenOnce sync.Once
	var releaseOnce sync.Once
	releaseNow := func() {
		releaseOnce.Do(func() {
			close(release)
		})
	}
	server := startAnswerServer(t, func(conn net.Conn, request answerRequest, stop <-chan struct{}) {
		if request.Path != "/v1/executions:submit" {
			writeAnswer(conn, http.StatusNotFound, `{"code":"not_found"}`)
			return
		}
		seenOnce.Do(func() {
			close(seen)
		})
		select {
		case <-release:
		case <-stop:
			return
		}
		answer(conn)
	})
	t.Cleanup(releaseNow)
	return server, seen, releaseNow
}

// runAnswerScriptWithClosedStdout starts a client helper with only stdout on
// a pipe, waits for the gated submit request to arrive, closes the pipe's
// reading end, releases the answer, and returns the helper's stderr, exit
// code and received requests.
func (ws answerWorkspace) runAnswerScriptWithClosedStdout(
	t *testing.T,
	server *answerServer,
	script string,
	args []string,
	extra map[string]string,
	requestSeen <-chan struct{},
	release func(),
) answerRun {
	t.Helper()
	server.clearRequests()
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", append([]string{repoPath(script)}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = ws.env(server.URL(), extra)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 60 * time.Second
	cmd.Stdout = writeEnd
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		writeEnd.Close()
		readEnd.Close()
		t.Fatal(err)
	}
	if err := writeEnd.Close(); err != nil {
		readEnd.Close()
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()
	const limit = 60 * time.Second
	select {
	case <-requestSeen:
	case err := <-done:
		readEnd.Close()
		t.Fatalf("%s ended before its submit request arrived: %v\n%s", script, err, stderr.String())
	case <-time.After(limit):
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		readEnd.Close()
		<-done
		t.Fatalf("%s did not send its submit request within %s", script, limit)
	}
	if err := readEnd.Close(); err != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		t.Fatal(err)
	}
	release()
	var waitErr error
	timer := time.NewTimer(limit)
	select {
	case waitErr = <-done:
		timer.Stop()
	case <-timer.C:
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-done
		t.Fatalf("%s did not end within %s after its stdout reader left", script, limit)
	}
	if ctx.Err() != nil {
		t.Fatalf("%s did not end within 60s: %v\n%s", script, ctx.Err(), stderr.String())
	}
	run := answerRun{
		stderr:   stderr.String(),
		requests: server.requestsSnapshot(),
	}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(waitErr, &exitErr) {
			t.Fatalf("%s: %v\n%s", script, waitErr, run.output())
		}
		if status, ok := exitErr.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			run.signaled = true
			run.exitCode = -1
		} else {
			run.exitCode = exitErr.ExitCode()
		}
	}
	return run
}

func requireEmptyTempDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("left temporary files in %s: %v", dir, entries)
	}
}

func cleanupRunWithClosedPipe(
	t *testing.T,
	ws answerWorkspace,
	server *answerServer,
	script string,
	args []string,
	extra map[string]string,
	release chan struct{},
	waitBeforeClose func(),
) {
	t.Helper()
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", append([]string{repoPath(script)}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = ws.env(server.URL(), extra)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 60 * time.Second
	cmd.Stdout = writeEnd
	cmd.Stderr = writeEnd
	if err := cmd.Start(); err != nil {
		writeEnd.Close()
		readEnd.Close()
		t.Fatal(err)
	}
	defer func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}()
	writeEnd.Close()
	lineCh := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(readEnd).ReadString('\n')
		lineCh <- line
	}()
	select {
	case line := <-lineCh:
		if line == "" {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			t.Fatalf("%s ended before printing a line", script)
		}
	case <-time.After(60 * time.Second):
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		t.Fatalf("%s did not print a line within 60s", script)
	}
	if waitBeforeClose != nil {
		waitBeforeClose()
	}
	if err := readEnd.Close(); err != nil {
		t.Fatal(err)
	}
	if release != nil {
		close(release)
	}
	err = cmd.Wait()
	if ctx.Err() != nil {
		t.Fatalf("%s did not end within 60s after its output reader left: %v", script, err)
	}
	if err == nil {
		t.Fatalf("%s exited 0 after its output could not be written", script)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("%s after its output reader left: %v", script, err)
	}
	if status, ok := exitErr.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		t.Fatalf("%s was terminated by %s after its output reader left", script, status.Signal())
	}
	entries, err := os.ReadDir(ws.tmpDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		t.Errorf("%s left temporary file %s", script, entry.Name())
	}
}
