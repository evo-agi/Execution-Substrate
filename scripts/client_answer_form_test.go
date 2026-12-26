package scripts_test

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

const callerCertificateAdvice = "If this keeps happening, check that CALLER_CERT is valid and signed by the CA that the service trusts."

func startPublishAnswerServer(t *testing.T, publishBody string) *answerServer {
	t.Helper()
	return startAnswerServer(t, func(conn net.Conn, request answerRequest, stop <-chan struct{}) {
		switch request.Path {
		case "/v1/artifacts:publish":
			writeAnswer(conn, http.StatusOK, publishBody)
		case "/v1/executions:prepare":
			writeAnswer(conn, http.StatusOK, `{"success":true}`)
		case "/v1/executions:submit":
			writeAnswer(conn, http.StatusAccepted, submitAnswerGoodBody)
		case "/v1/executions/run-0123456789abcdef/status":
			writeAnswer(conn, http.StatusOK, `{"status":"terminal","terminal":true,"exit_code":0}`)
		case "/v1/executions/run-0123456789abcdef/logs":
			writeAnswer(conn, http.StatusOK, "STUB-WORKLOAD-LOG\n")
		default:
			writeAnswer(conn, http.StatusNotFound, `{"code":"not_found"}`)
		}
	})
}

func answerFieldBody(t *testing.T, field string, value any) string {
	t.Helper()
	encoded, err := json.Marshal(map[string]any{field: value, "status": "submitted"})
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func answerRequestLines(requests []answerRequest) []string {
	lines := make([]string, 0, len(requests))
	for _, request := range requests {
		lines = append(lines, request.Method+" "+request.Path)
	}
	return lines
}

func requireNoControlCharacters(t *testing.T, label string, text string) {
	t.Helper()
	for _, character := range text {
		if character < 0x20 || character == 0x7f {
			t.Fatalf("%s contains control character U+%04X: %q", label, character, text)
		}
	}
}

func requireNoTracebackInStderr(t *testing.T, name string, run answerRun) {
	t.Helper()
	if strings.Contains(run.stderr, "Traceback") {
		t.Fatalf("%s printed a Python traceback on stderr:\n%s", name, run.stderr)
	}
}

func readAnswerLoopSummary(t *testing.T, run answerRun) executeLoopSummary {
	t.Helper()
	if len(run.workdirs) != 1 {
		t.Fatalf("expected one workdir, found %v:\n%s", run.workdirs, run.output())
	}
	body, err := os.ReadFile(filepath.Join(run.workdirs[0], "summary.json"))
	if err != nil {
		t.Fatalf("read summary: %v\n%s", err, run.output())
	}
	var summary executeLoopSummary
	if err := json.Unmarshal(body, &summary); err != nil {
		t.Fatalf("decode summary %s: %v", body, err)
	}
	return summary
}

func TestExecuteLoopRefusesUnusableArtifactDigestInPublishAnswer(t *testing.T) {
	t.Parallel()
	goodHex := strings.Repeat("a", 64)
	longValue := "sha256:" + strings.Repeat("a", 93) + "TAILMARKER"
	controlValue := "sha256:" + strings.Repeat("a", 20) + "\t\x1b\x00"
	const messagePrefix = "AGS publish answer is not usable: artifact_digest must be sha256: and 64 lower-case hex characters: "
	for _, tc := range []struct {
		name        string
		value       any
		rawBody     string
		wantDisplay string
	}{
		{"upper-case hex", "sha256:" + strings.Repeat("A", 64), "", "sha256:" + strings.Repeat("A", 64)},
		{"63 hex characters", "sha256:" + strings.Repeat("a", 63), "", "sha256:" + strings.Repeat("a", 63)},
		{"65 hex characters", "sha256:" + strings.Repeat("a", 65), "", "sha256:" + strings.Repeat("a", 65)},
		{"another algorithm", "sha512:" + strings.Repeat("a", 64), "", "sha512:" + strings.Repeat("a", 64)},
		{"space at end", "sha256:" + goodHex + " ", "", "sha256:" + goodHex + " "},
		{"line break", "sha256:" + goodHex + "\n", "", "sha256:" + goodHex + `\n`},
		{"not a string", 7, "", "7"},
		{"artifact_digest is a list", []any{"sha256:" + goodHex}, "", "[\"sha256:" + goodHex + "\"]"},
		{"artifact_digest is false", false, "", "false"},
		{"artifact_digest is 0", 0, "", "0"},
		{"artifact_digest is an object", map[string]any{"a": 1}, "", `{"a": 1}`},
		{"artifact_digest has a lone surrogate", nil, "{\"artifact_digest\":\"sha256:" + goodHex + "\\ud800\"}", "sha256:" + goodHex + `\ud800`},
		{"artifact_digest has a NUL character", "sha256:" + goodHex + "\x00", "", "sha256:" + goodHex + `\x00`},
		{"60 control characters", strings.Repeat("\x01", 60), "", strings.Repeat(`\x01`, 25)},
		{"long value", longValue, "", "sha256:" + strings.Repeat("a", 93)},
		{"control characters", controlValue, "", "sha256:" + strings.Repeat("a", 20) + `\t\x1b\x00`},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			body := tc.rawBody
			if body == "" {
				body = answerFieldBody(t, "artifact_digest", tc.value)
			}
			server := startPublishAnswerServer(t, body)
			ws := newAnswerWorkspace(t)
			extra := map[string]string{
				"AGS_URL":      server.URL(),
				"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"),
			}
			spec := executeLoopSpec(t, t.TempDir(), true)
			run := ws.runAnswerScript(t, server, "scripts/60_execute_loop.sh", []string{spec}, extra)
			if run.exitCode != 1 || run.signaled {
				t.Fatalf("60_execute_loop exit code %d signaled %t, want 1:\n%s", run.exitCode, run.signaled, run.output())
			}
			requireNoTraceback(t, "60_execute_loop", run)
			requireNoTracebackInStderr(t, "60_execute_loop", run)
			if got, want := strings.Join(answerRequestLines(run.requests), "\n"), "POST /v1/artifacts:publish"; got != want {
				t.Fatalf("requests\n  %s\nwant\n  %s", got, want)
			}
			wantMessage := messagePrefix + tc.wantDisplay
			summary := run.readSummary(t)
			if summary.OK ||
				summary.FailedPhase != "publish" ||
				summary.FailureCategory != readinessCategory ||
				summary.ErrorCode != "invalid_publish_response" ||
				summary.Message != wantMessage ||
				summary.HTTPStatus == nil ||
				*summary.HTTPStatus != http.StatusOK {
				t.Fatalf("summary %+v, want failed publish with message %q and HTTP 200", summary, wantMessage)
			}
			requireNoControlCharacters(t, "summary message", summary.Message)
			if got := strings.Count(run.stderr, "message: "+wantMessage+"\n"); got != 1 {
				t.Fatalf("failure message printed %d times, want 1:\n%s", got, run.stderr)
			}
			if got := strings.Count(run.stderr, "publish: failed\n"); got != 1 {
				t.Fatalf("publish failure printed %d times, want 1:\n%s", got, run.stderr)
			}
			if strings.Contains(run.output(), "publish: success") {
				t.Fatalf("unusable publish digest was reported as a success:\n%s", run.output())
			}
			saved, err := os.ReadFile(filepath.Join(run.workdirs[0], "publish-response.json"))
			if err != nil || string(saved) != body {
				t.Fatalf("saved publish response %q (error %v), want raw body %q", saved, err, body)
			}
		})
	}
}

func TestExecuteLoopRefusesUnreadablePublishAnswer(t *testing.T) {
	t.Parallel()
	const wantMessage = "AGS answer to publish is not usable because it is not a JSON object"
	for _, tc := range []struct {
		name string
		body string
	}{
		{"not JSON", "not json"},
		{"empty body", ""},
		{"JSON array", "[]"},
		{"JSON null", "null"},
		{"JSON string", `"not an object"`},
		{"JSON number", "7"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			server := startPublishAnswerServer(t, tc.body)
			ws := newAnswerWorkspace(t)
			extra := map[string]string{
				"AGS_URL":      server.URL(),
				"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"),
			}
			spec := executeLoopSpec(t, t.TempDir(), true)
			run := ws.runAnswerScript(t, server, "scripts/60_execute_loop.sh", []string{spec}, extra)
			if run.exitCode != 1 || run.signaled {
				t.Fatalf("60_execute_loop exit code %d signaled %t, want 1:\n%s", run.exitCode, run.signaled, run.output())
			}
			requireNoTraceback(t, "60_execute_loop", run)
			requireNoTracebackInStderr(t, "60_execute_loop", run)
			if got, want := strings.Join(answerRequestLines(run.requests), "\n"), "POST /v1/artifacts:publish"; got != want {
				t.Fatalf("requests\n  %s\nwant\n  %s", got, want)
			}
			summary := run.readSummary(t)
			if summary.OK ||
				summary.FailedPhase != "publish" ||
				summary.FailureCategory != readinessCategory ||
				summary.ErrorCode != "invalid_publish_response" ||
				summary.Message != wantMessage ||
				summary.HTTPStatus == nil ||
				*summary.HTTPStatus != http.StatusOK {
				t.Fatalf("summary %+v, want failed publish with message %q and HTTP 200", summary, wantMessage)
			}
			if !strings.Contains(summary.NextStep, "before retrying publish.") {
				t.Fatalf("next step lacks the ordinary publish retry: %s", summary.NextStep)
			}
			if got := strings.Count(run.stderr, "message: "+wantMessage+"\n"); got != 1 {
				t.Fatalf("failure message printed %d times, want 1:\n%s", got, run.stderr)
			}
			saved, err := os.ReadFile(filepath.Join(run.workdirs[0], "publish-response.json"))
			if err != nil || string(saved) != tc.body {
				t.Fatalf("saved publish response %q (error %v), want raw body %q", saved, err, tc.body)
			}
		})
	}
}

func TestExecuteLoopReportsPythonFailureWhileReadingPublishAnswer(t *testing.T) {
	t.Parallel()
	const wantMessage = "AGS answer to publish could not be read because the JSON reader failed"
	digest := "sha256:" + strings.Repeat("0123456789abcdef", 4)
	body := `{"artifact_digest":"` + digest + `"}`
	server := startPublishAnswerServer(t, body)
	ws := newAnswerWorkspace(t)
	realPython, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	wrapper := "#!/bin/sh\n" +
		"last=\"\"\n" +
		"for arg in \"$@\"; do last=\"$arg\"; done\n" +
		"case \"${last}\" in\n" +
		"  */publish-response.json)\n" +
		"    exit 127\n" +
		"    ;;\n" +
		"esac\n" +
		"exec " + shellQuote(realPython) + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(ws.binDir, "python3"), []byte(wrapper), 0o700); err != nil {
		t.Fatal(err)
	}
	extra := map[string]string{
		"AGS_URL":      server.URL(),
		"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"),
	}
	spec := executeLoopSpec(t, t.TempDir(), true)
	run := ws.runAnswerScript(t, server, "scripts/60_execute_loop.sh", []string{spec}, extra)
	if run.exitCode != 1 || run.signaled {
		t.Fatalf("60_execute_loop exit code %d signaled %t, want 1:\n%s", run.exitCode, run.signaled, run.output())
	}
	requireNoTraceback(t, "60_execute_loop", run)
	requireNoTracebackInStderr(t, "60_execute_loop", run)
	if got, want := strings.Join(answerRequestLines(run.requests), "\n"), "POST /v1/artifacts:publish"; got != want {
		t.Fatalf("requests\n  %s\nwant\n  %s", got, want)
	}
	summary := run.readSummary(t)
	if summary.OK ||
		summary.FailedPhase != "publish" ||
		summary.FailureCategory != readinessCategory ||
		summary.ErrorCode != "invalid_publish_response" ||
		summary.Message != wantMessage ||
		summary.HTTPStatus == nil ||
		*summary.HTTPStatus != http.StatusOK {
		t.Fatalf("summary %+v, want failed publish with message %q and HTTP 200", summary, wantMessage)
	}
	if got := strings.Count(run.stderr, "message: "+wantMessage+"\n"); got != 1 {
		t.Fatalf("failure message printed %d times, want 1:\n%s", got, run.stderr)
	}
	saved, err := os.ReadFile(filepath.Join(run.workdirs[0], "publish-response.json"))
	if err != nil || string(saved) != body {
		t.Fatalf("saved publish response %q (error %v), want raw body %q", saved, err, body)
	}
}

func TestExecuteLoopAcceptsUsableArtifactDigestInPublishAnswer(t *testing.T) {
	t.Parallel()
	digest := "sha256:" + strings.Repeat("0123456789abcdef", 4)
	body := `{"artifact_digest":"` + digest + `"}`
	server := startPublishAnswerServer(t, body)
	ws := newAnswerWorkspace(t)
	extra := map[string]string{
		"AGS_URL":      server.URL(),
		"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"),
	}
	spec := executeLoopSpec(t, t.TempDir(), true)
	run := ws.runAnswerScript(t, server, "scripts/60_execute_loop.sh", []string{spec}, extra)
	if run.exitCode != 0 || run.signaled {
		t.Fatalf("60_execute_loop exit code %d signaled %t, want 0:\n%s", run.exitCode, run.signaled, run.output())
	}
	requireNoTraceback(t, "60_execute_loop", run)
	summary := readAnswerLoopSummary(t, run)
	if !summary.OK || summary.FailedPhase != "" || summary.ArtifactDigest != digest {
		t.Fatalf("summary %+v, want an accepted run with artifact_digest %q", summary, digest)
	}
	wantPaths := []string{
		"POST /v1/artifacts:publish",
		"POST /v1/executions:prepare",
		"POST /v1/executions:submit",
		"GET /v1/executions/run-0123456789abcdef/status",
		"GET /v1/executions/run-0123456789abcdef/logs",
	}
	if got := strings.Join(answerRequestLines(run.requests), "\n"); got != strings.Join(wantPaths, "\n") {
		t.Fatalf("requests\n  %s\nwant\n  %s", got, strings.Join(wantPaths, "\n  "))
	}
	saved, err := os.ReadFile(filepath.Join(run.workdirs[0], "publish-response.json"))
	if err != nil || string(saved) != body {
		t.Fatalf("saved publish response %q (error %v), want raw body %q", saved, err, body)
	}
	if !strings.Contains(run.requests[1].RawBody, `"artifact_digest": "`+digest+`"`) {
		t.Fatalf("prepare request body does not carry artifact_digest %q: %s", digest, run.requests[1].RawBody)
	}
}

func TestExecuteLoopReportsMissingArtifactDigestInPublishAnswer(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		body string
	}{
		{"missing field", `{"status":"submitted"}`},
		{"empty string", `{"artifact_digest":""}`},
		{"null field", `{"artifact_digest":null}`},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			server := startPublishAnswerServer(t, tc.body)
			ws := newAnswerWorkspace(t)
			extra := map[string]string{
				"AGS_URL":      server.URL(),
				"WORKDIR_BASE": filepath.Join(ws.dir, "workdirs"),
			}
			spec := executeLoopSpec(t, t.TempDir(), true)
			run := ws.runAnswerScript(t, server, "scripts/60_execute_loop.sh", []string{spec}, extra)
			if run.exitCode != 1 || run.signaled {
				t.Fatalf("60_execute_loop exit code %d signaled %t, want 1:\n%s", run.exitCode, run.signaled, run.output())
			}
			requireNoTraceback(t, "60_execute_loop", run)
			if got, want := strings.Join(answerRequestLines(run.requests), "\n"), "POST /v1/artifacts:publish"; got != want {
				t.Fatalf("requests\n  %s\nwant\n  %s", got, want)
			}
			const wantMessage = "publish response did not include artifact_digest"
			summary := run.readSummary(t)
			if summary.OK ||
				summary.FailedPhase != "publish" ||
				summary.FailureCategory != readinessCategory ||
				summary.ErrorCode != "invalid_publish_response" ||
				summary.Message != wantMessage {
				t.Fatalf("summary %+v, want failed publish with message %q", summary, wantMessage)
			}
			if got := strings.Count(run.stderr, "message: "+wantMessage+"\n"); got != 1 {
				t.Fatalf("failure message printed %d times, want 1:\n%s", got, run.stderr)
			}
		})
	}
}

func requireUnusableRunIDAnswerRefused(t *testing.T, runs map[string]answerRun, answerBody string) {
	t.Helper()
	wantNext := submitAnswerMissingRunID + clientFailureAdviceEnd("readiness")
	for _, target := range submitAnswerTargets() {
		name := target.name
		run, ok := runs[name]
		if !ok {
			t.Fatalf("%s did not run", name)
		}
		if run.exitCode != 1 || run.signaled {
			t.Fatalf("%s exit code %d signaled %t, want 1:\n%s", name, run.exitCode, run.signaled, run.output())
		}
		requireNoTraceback(t, name, run)
		requireNoTracebackInStderr(t, name, run)
		if strings.Contains(run.output(), "submit: accepted") {
			t.Fatalf("%s printed submit: accepted for an unusable run_id:\n%s", name, run.output())
		}
		requireSubmitFailure(t, name, run, readinessCategory, "invalid_submit_response", "submit response omitted run_id", wantNext, http.StatusAccepted)
		requireFailureSummary(t, name, run, readinessCategory, "invalid_submit_response", "submit response omitted run_id", wantNext, http.StatusAccepted)
		if got := strings.Count(run.stderr, "message: submit response omitted run_id\n"); got != 1 {
			t.Fatalf("%s printed the refusal message %d times, want 1:\n%s", name, got, run.stderr)
		}
		wantPaths := "POST /v1/executions:submit"
		if name == "60_execute_loop" {
			wantPaths = "POST /v1/executions:prepare\nPOST /v1/executions:submit"
		}
		if got := strings.Join(answerRequestLines(run.requests), "\n"); got != wantPaths {
			t.Fatalf("%s requests\n  %s\nwant\n  %s", name, got, wantPaths)
		}
		if name == "40_submit" {
			if len(run.requests) != 1 || run.requests[0].RawBody != submitAnswerRequestBody {
				t.Fatalf("40_submit sent raw body %q, want %q", run.requests[0].RawBody, submitAnswerRequestBody)
			}
		}
		if name == "60_execute_loop" {
			saved, err := os.ReadFile(filepath.Join(run.workdirs[0], "submit-response.json"))
			if err != nil || string(saved) != answerBody {
				t.Fatalf("%s saved response %q (error %v), want raw body %q", name, saved, err, answerBody)
			}
			summary := run.readSummary(t)
			if summary.RunID != "" {
				t.Fatalf("%s summary run_id = %q, want empty", name, summary.RunID)
			}
		}
	}
}

func TestSubmitScriptsTreatUnusableRunIDInAnswerLikeMissing(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		value      any
		rawBody    string
		useRawBody bool
	}{
		{"15 hex characters", "run-0123456789abcde", "", false},
		{"17 hex characters", "run-0123456789abcdef0", "", false},
		{"upper-case hex", "run-0123456789abcdeF", "", false},
		{"another beginning", "exec-0123456789abcdef", "", false},
		{"path traversal", "run-0123456789ab/../", "", false},
		{"space at end", "run-0123456789abcdef ", "", false},
		{"line break at end", "run-0123456789abcdef\n", "", false},
		{"number instead of string", 123, "", false},
		{"run_id with NUL character", "run-0123456789abcdef\x00", "", false},
		{"body not JSON", nil, "not json", true},
		{"empty body", nil, "", true},
		{"JSON array", nil, "[]", true},
		{"run_id with lone surrogate", nil, `{"run_id":"run-0123456789abcdef\ud800","status":"submitted"}`, true},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			body := tc.rawBody
			if !tc.useRawBody {
				body = answerFieldBody(t, "run_id", tc.value)
			}
			server := startSubmitAnswerServer(t, func(conn net.Conn) {
				writeAnswer(conn, http.StatusAccepted, body)
			})
			runs := runSubmitAnswerTargets(t, server, nil)
			requireUnusableRunIDAnswerRefused(t, runs, body)
		})
	}
}

func TestSubmitScriptsRefuseNonASCIIRunIDInAnswerInAUTF8Locale(t *testing.T) {
	t.Parallel()
	const locale = "en_US.UTF-8"
	nonASCII := []string{"٣", "０", "²"}
	for _, ch := range nonASCII {
		probe := exec.Command("bash", "-c", `printf %s "${#1}"; if [[ "$1" =~ ^[0-9a-f]$ ]]; then printf ' matches'; fi`, "_", ch)
		probe.Dir = t.TempDir()
		probe.Env = []string{"LC_ALL=" + locale, "PATH=" + os.Getenv("PATH")}
		out, err := probe.Output()
		switch {
		case err != nil || !strings.HasPrefix(string(out), "1"):
			t.Fatalf("bash does not run in a multibyte %s locale here (length of %q: %q, %v)", locale, ch, out, err)
		case string(out) == "1 matches":
		case runtime.GOOS == "linux":
			t.Fatalf("bash in %s takes %q for [0-9a-f] here (%q), so these rows would prove nothing", locale, ch, out)
		default:
			t.Logf("bash in %s on %s does not take %q for [0-9a-f]; its rows check only the refusal", locale, runtime.GOOS, ch)
		}
	}
	for _, variable := range []string{"LC_ALL", "LANG"} {
		for _, ch := range nonASCII {
			for _, runID := range []string{"run-" + ch + "123456789abcdef", "run-0123456789abcde" + ch} {
				variable, runID := variable, runID
				t.Run(variable+"/"+runID, func(t *testing.T) {
					t.Parallel()
					body := answerFieldBody(t, "run_id", runID)
					server := startSubmitAnswerServer(t, func(conn net.Conn) {
						writeAnswer(conn, http.StatusAccepted, body)
					})
					extra := func(t *testing.T, ws answerWorkspace) map[string]string {
						return map[string]string{variable: locale}
					}
					runs := runSubmitAnswerTargets(t, server, extra)
					requireUnusableRunIDAnswerRefused(t, runs, body)
				})
			}
		}
	}
}

func TestCurlCallerCertificateAdviceForExits52_55_56(t *testing.T) {
	t.Parallel()
	suffix := " " + callerCertificateAdvice
	for _, curlExit := range []string{"52", "55", "56"} {
		curlExit := curlExit
		t.Run("submit_"+curlExit, func(t *testing.T) {
			t.Parallel()
			stderrPath := writeClientFailureTextFile(t, "curl.stderr", "curl: ("+curlExit+") connection failed\n")
			url := "https://es.stub.test:8445/v1/executions:submit"
			output, err := runClientFailuresFunction(t, "client_report_transport_failure", "submit", curlExit, stderrPath, url)
			if err != nil {
				t.Fatalf("report: %v\n%s", err, output)
			}
			if !strings.Contains(output, "failure category: "+readinessCategory+"\n") {
				t.Fatalf("output does not name readiness:\n%s", output)
			}
			next := clientFailureNextStep(t, output)
			if !strings.HasPrefix(next, submitLostAnswerAdvice+clientFailureAdviceEnd("readiness")+suffix) {
				t.Fatalf("next step does not keep the submit warning in front and end with the certificate advice: %s", next)
			}
			if got := strings.Count(next, callerCertificateAdvice); got != 1 {
				t.Fatalf("next step holds the certificate advice %d times, want 1: %s", got, next)
			}
		})
		t.Run("prepare_"+curlExit, func(t *testing.T) {
			t.Parallel()
			stderrPath := writeClientFailureTextFile(t, "curl.stderr", "curl: ("+curlExit+") connection failed\n")
			url := "https://es.stub.test:8445/v1/executions:prepare"
			output, err := runClientFailuresFunction(t, "client_report_transport_failure", "prepare", curlExit, stderrPath, url)
			if err != nil {
				t.Fatalf("report: %v\n%s", err, output)
			}
			if !strings.Contains(output, "failure category: "+readinessCategory+"\n") {
				t.Fatalf("output does not name readiness:\n%s", output)
			}
			next := clientFailureNextStep(t, output)
			if !strings.Contains(next, "before retrying prepare.") {
				t.Fatalf("next step lacks the prepare retry: %s", next)
			}
			if !strings.HasSuffix(next, suffix) {
				t.Fatalf("next step does not end with the certificate advice: %s", next)
			}
			if got := strings.Count(next, callerCertificateAdvice); got != 1 {
				t.Fatalf("next step holds the certificate advice %d times, want 1: %s", got, next)
			}
		})
	}
	for _, curlExit := range []string{"28", "51", "60", "77"} {
		curlExit := curlExit
		t.Run("no_advice_"+curlExit, func(t *testing.T) {
			t.Parallel()
			stderrPath := writeClientFailureTextFile(t, "curl.stderr", "curl: ("+curlExit+") failed\n")
			url := "https://es.stub.test:8445/v1/executions:prepare"
			output, err := runClientFailuresFunction(t, "client_report_transport_failure", "prepare", curlExit, stderrPath, url)
			if err != nil {
				t.Fatalf("report: %v\n%s", err, output)
			}
			if strings.Contains(clientFailureNextStep(t, output), callerCertificateAdvice) {
				t.Fatalf("curl exit %s got the caller-certificate advice:\n%s", curlExit, output)
			}
		})
	}
	for _, curlExit := range []string{"52", "55", "56"} {
		curlExit := curlExit
		t.Run("40_submit_"+curlExit, func(t *testing.T) {
			t.Parallel()
			ws := newClientStubWorkspace(t)
			run := ws.run(t, "bash", "scripts/40_submit.sh", nil, map[string]string{
				"SUBMIT_JSON":           writeClientRequest(t, ws, "submit.json", submitAnswerRequestBody),
				"STUB_SUBMIT_CURL_EXIT": curlExit,
				"STUB_SUBMIT_STDERR":    "curl: (" + curlExit + ") connection failed\n",
			})
			if strconv.Itoa(run.exitCode) != curlExit {
				t.Fatalf("40_submit exit code %d, want %s:\n%s", run.exitCode, curlExit, run.output)
			}
			next := clientFailureNextStep(t, run.output)
			if !strings.HasPrefix(next, submitLostAnswerAdvice+clientFailureAdviceEnd("readiness")+suffix) {
				t.Fatalf("next step does not keep the submit warning in front and end with the certificate advice: %s", next)
			}
		})
	}
}
