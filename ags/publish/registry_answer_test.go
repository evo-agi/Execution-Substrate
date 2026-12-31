package publish

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"execution-substrate/internal/observability"
)

// requireRegistryRefusalMessage checks the message of a 503 for a registry
// that answered status to the step that starts with operationPrefix: it names
// the step and the status, says what to do, and carries nothing of the
// registry's answer.
func requireRegistryRefusalMessage(t *testing.T, message string, status int, operationPrefix string, answer string) {
	t.Helper()
	prefix := "the artifact registry answered " + strconv.Itoa(status) + " to " + operationPrefix
	if !strings.HasPrefix(message, prefix) || !strings.HasSuffix(message, "; publish again once the artifact registry is healthy") {
		t.Fatalf("message %q, want %q...; publish again once the artifact registry is healthy", message, prefix)
	}
	requireNoRegistryAnswer(t, message, answer)
}

// requireNoRegistryAnswer fails when message carries the registry's answer
// or any piece of it that is not a digest AGS computed itself.
func requireNoRegistryAnswer(t *testing.T, message string, answer string) {
	t.Helper()
	for _, part := range []string{"{", "}", `"`, "error", "refused", "body", "unexpected status"} {
		if strings.Contains(message, part) {
			t.Fatalf("message %q carries %q of the registry's answer %q", message, part, answer)
		}
	}
}

// captureLog sends the standard logger's output to a buffer for the rest of
// the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buffer bytes.Buffer
	previousWriter, previousFlags := log.Writer(), log.Flags()
	log.SetOutput(&buffer)
	t.Cleanup(func() {
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
	})
	return &buffer
}

// registryFailureEvents returns every artifact_registry_failure event in the
// captured log, in order.
func registryFailureEvents(t *testing.T, buffer *bytes.Buffer) []map[string]any {
	t.Helper()
	var events []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buffer.String()), "\n") {
		start := strings.Index(line, "{")
		if start < 0 {
			continue
		}
		var event map[string]any
		if err := json.Unmarshal([]byte(line[start:]), &event); err != nil {
			t.Fatalf("log line %q is not one JSON event: %v", line, err)
		}
		if event["event"] == "artifact_registry_failure" {
			events = append(events, event)
		}
	}
	return events
}

const (
	registryInternalDetail = "registry-internal-detail /var/lib/ars/sha256/ab"
	registryAnswerDigest   = "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	registryAnswerExtra    = "registry-answer-extra-field"
)

// Red-team O09-3 on PR #98: AGS put ARS's raw answer into every 503
// message, so a publish caller read the registry's internals. The caller now
// gets the step and the status. The operator finds the error and digest of
// ARS's answer in AGS's log, with the inbound request's trace ID, but not the
// answer itself: the observability contract forbids logging response bodies.
func TestRegistryRefusalsNameTheStepAndStatusButNotTheAnswer(t *testing.T) {
	answer := `{"error":"` + registryInternalDetail + `","digest":"` + registryAnswerDigest + `","extra":"` + registryAnswerExtra + `"}`
	for _, refusal := range []struct {
		name                     string
		blobStatus, registerCode int
		status                   int
		operationPrefix          string
	}{
		{"blob upload", http.StatusInternalServerError, http.StatusCreated, http.StatusInternalServerError, "the upload of blob sha256:"},
		{"registration", http.StatusCreated, http.StatusInternalServerError, http.StatusInternalServerError, "the registration of discovery record sha256:"},
		{"registration blob failure", http.StatusCreated, http.StatusConflict, http.StatusConflict, "the registration of discovery record sha256:"},
	} {
		buffer := captureLog(t)
		registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			status := refusal.blobStatus
			if r.URL.Path == "/v1/artifacts:register" {
				status = refusal.registerCode
			}
			w.WriteHeader(status)
			if status >= 300 {
				_, _ = w.Write([]byte(answer + "\n"))
			}
		}))
		publishErr, _ := publishToRegistryURL(t, registry.URL, registry.Client())
		registry.Close()
		if publishErr == nil || publishErr.Status != http.StatusServiceUnavailable || publishErr.Code != codeDependencyError {
			t.Fatalf("%s: got %+v, want 503 artifact_registry_unavailable", refusal.name, publishErr)
		}
		requireRegistryRefusalMessage(t, publishErr.Message, refusal.status, refusal.operationPrefix, answer)
		if strings.Contains(publishErr.Message, "registry-internal-detail") || strings.Contains(publishErr.Message, "/var/lib") {
			t.Fatalf("%s: message %q carries the registry's answer", refusal.name, publishErr.Message)
		}

		events := registryFailureEvents(t, buffer)
		if len(events) != 1 {
			t.Fatalf("%s: logged %d artifact_registry_failure events, want 1: %q", refusal.name, len(events), buffer.String())
		}
		event := events[0]
		operation, _ := event["operation"].(string)
		if event["service"] != "artifact-governance" || event["dependency"] != "artifact-registry" || !strings.HasPrefix(operation, refusal.operationPrefix) || !strings.Contains(publishErr.Message, operation) ||
			event["status"] != float64(refusal.status) || event["registry_error"] != registryInternalDetail || event["registry_digest"] != registryAnswerDigest ||
			event["answer_bytes"] != float64(len(answer)+1) || event["answer_truncated"] != nil || event["error"] != nil {
			t.Fatalf("%s: logged %v, want the step, status %d, and the error and digest of the answer %q", refusal.name, event, refusal.status, answer)
		}
		if strings.Contains(buffer.String(), registryAnswerExtra) {
			t.Fatalf("%s: the log carries the registry's answer beyond its error and digest: %q", refusal.name, buffer.String())
		}
	}

	// An answer that is not ARS's JSON error, such as a proxy's page, is
	// logged by its size alone; so is a digest field that is not a digest.
	for _, other := range []string{"<html>proxy page " + registryAnswerExtra + "</html>", `{"error":"refused","digest":"` + registryAnswerExtra + `"}`} {
		buffer := captureLog(t)
		publishErr, _ := publishAgainstRegistry(t, http.StatusCreated, http.StatusBadGateway, other)
		requireRegistryRefusalMessage(t, publishErr.Message, http.StatusBadGateway, "the registration of discovery record sha256:", other)
		if strings.Contains(buffer.String(), registryAnswerExtra) {
			t.Fatalf("answer %q: the log carries it: %q", other, buffer.String())
		}
		events := registryFailureEvents(t, buffer)
		if len(events) != 1 || events[0]["answer_bytes"] != float64(len(other)) || events[0]["registry_digest"] != nil {
			t.Fatalf("answer %q: logged %v, want its size and no digest", other, events)
		}
	}
}

// A digest field with a blank before or after it is not a digest: AGS leaves
// registry_digest out of the log line, while still logging the status, the
// registry's error text and the number of answer bytes.
func TestRegistryFailureLeavesOutADigestPaddedWithABlank(t *testing.T) {
	for name, digest := range map[string]string{
		"blank before": " " + registryAnswerDigest,
		"blank after":  registryAnswerDigest + " ",
	} {
		t.Run(name, func(t *testing.T) {
			buffer := captureLog(t)
			answer := `{"error":"` + registryInternalDetail + `","digest":"` + digest + `"}`
			publishErr, _ := publishAgainstRegistry(t, http.StatusCreated, http.StatusBadGateway, answer)
			requireRegistryRefusalMessage(t, publishErr.Message, http.StatusBadGateway, "the registration of discovery record sha256:", answer)
			events := registryFailureEvents(t, buffer)
			if len(events) != 1 {
				t.Fatalf("logged %d artifact_registry_failure events, want 1: %q", len(events), buffer.String())
			}
			event := events[0]
			if event["status"] != float64(http.StatusBadGateway) || event["registry_error"] != registryInternalDetail ||
				event["answer_bytes"] != float64(len(answer)) || event["answer_truncated"] != nil || event["registry_digest"] != nil {
				t.Fatalf("logged %v, want status %d, error %q, %d bytes and no registry_digest", event, http.StatusBadGateway, registryInternalDetail, len(answer))
			}
			if strings.Contains(buffer.String(), registryAnswerDigest) {
				t.Fatalf("the log carries the digest %q: %q", registryAnswerDigest, buffer.String())
			}
		})
	}
}

// A registry that does not answer: the message says so and names the step,
// but not the registry's address or the transport error, which go to AGS's
// log.
func TestAnUnansweredRegistryRequestNamesTheStepButNotTheTransportError(t *testing.T) {
	buffer := captureLog(t)
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL, client := closed.URL, closed.Client()
	closed.Close()
	address := strings.TrimPrefix(closedURL, "http://")

	publishErr, _ := publishToRegistryURL(t, closedURL, client)
	if publishErr == nil || publishErr.Status != http.StatusServiceUnavailable || publishErr.Code != codeDependencyError {
		t.Fatalf("unreachable registry: got %+v, want 503 artifact_registry_unavailable", publishErr)
	}
	const prefix = "the artifact registry did not answer the upload of blob sha256:"
	if !strings.HasPrefix(publishErr.Message, prefix) || !strings.HasSuffix(publishErr.Message, "; publish again once the artifact registry is reachable") {
		t.Fatalf("message %q, want %q...; publish again once the artifact registry is reachable", publishErr.Message, prefix)
	}
	for _, part := range []string{address, "127.0.0.1", "dial", "refused", "Put", "http"} {
		if strings.Contains(publishErr.Message, part) {
			t.Fatalf("message %q carries %q of the transport error", publishErr.Message, part)
		}
	}
	events := registryFailureEvents(t, buffer)
	if len(events) != 1 {
		t.Fatalf("logged %d artifact_registry_failure events, want 1: %q", len(events), buffer.String())
	}
	logged, _ := events[0]["error"].(string)
	operation, _ := events[0]["operation"].(string)
	if !strings.Contains(logged, address) || !strings.HasPrefix(operation, "the upload of blob sha256:") || !strings.Contains(publishErr.Message, operation) || events[0]["status"] != nil || events[0]["answer_bytes"] != nil {
		t.Fatalf("logged %v, want the step and the transport error naming %s", events[0], address)
	}
}

// The log line carries the inbound request's trace ID, so the operator can
// match it to AGS's inbound_request_complete event. Each character of the
// registry's error that is not printable ASCII is escaped, so the registry
// cannot forge another log line or bring a terminal command into the log, and
// a long error is cut. The same holds for the reason why there is no answer.
func TestRegistryFailureEventCarriesTheTraceAndEscapesTheError(t *testing.T) {
	buffer := captureLog(t)
	ctx := observability.WithTraceContext(context.Background(), observability.TraceContext{TraceID: "0123456789abcdef0123456789abcdef", RequestID: "0123456789abcdef"})
	forged := "first line\x1b[2J\u009b\u202e\x7f\n{\"event\":\"artifact_registry_failure\",\"forged\":true}"
	answer, err := json.Marshal(map[string]string{"error": forged})
	if err != nil {
		t.Fatal(err)
	}
	publishErr := registryUnavailable(ctx, &registryStatusError{operation: "the upload of blob sha256:00", status: http.StatusInternalServerError, body: string(answer), bodyBytes: len(answer)})
	if publishErr.Status != http.StatusServiceUnavailable || publishErr.Message != "the artifact registry answered 500 to the upload of blob sha256:00; publish again once the artifact registry is healthy" {
		t.Fatalf("error = %+v", publishErr)
	}
	if lines := strings.Count(strings.TrimSpace(buffer.String()), "\n") + 1; lines != 1 {
		t.Fatalf("logged %d lines, want 1: %q", lines, buffer.String())
	}
	events := registryFailureEvents(t, buffer)
	if len(events) != 1 || events[0]["trace_id"] != "0123456789abcdef0123456789abcdef" || events[0]["request_id"] != "0123456789abcdef" || events[0]["registry_error"] != observability.LogText(forged) || events[0]["forged"] != nil {
		t.Fatalf("logged %v, want one event with the trace and the registry's error as one string", events)
	}
	registryUnavailable(ctx, &registryRequestError{operation: "x", err: errors.New(forged)})
	registryUnavailable(ctx, errors.New(forged))
	if events = registryFailureEvents(t, buffer); len(events) != 3 || events[1]["error"] != observability.LogText(forged) || events[2]["error"] != observability.LogText(forged) {
		t.Fatalf("logged %v, want the reason why there is no answer as one string", events)
	}
	if strings.ContainsFunc(strings.ReplaceAll(buffer.String(), "\n", ""), func(character rune) bool { return character < ' ' || character > '~' }) {
		t.Fatalf("logged %q, want printable ASCII only", buffer.String())
	}

	buffer.Reset()
	long := strings.Repeat("e", 3*maxLogFieldBytes)
	answer, err = json.Marshal(map[string]string{"error": long})
	if err != nil {
		t.Fatal(err)
	}
	registryUnavailable(ctx, &registryStatusError{operation: "x", status: http.StatusInternalServerError, body: string(answer), bodyBytes: len(answer)})
	registryUnavailable(ctx, &registryRequestError{operation: "x", err: errors.New(long)})
	events = registryFailureEvents(t, buffer)
	if len(events) != 2 || events[0]["registry_error"] != long[:maxLogFieldBytes] || events[1]["error"] != long[:maxLogFieldBytes] {
		t.Fatalf("logged %v, want each long field cut at %d bytes", events, maxLogFieldBytes)
	}
}

// endlessAnswer is a response body of size bytes that counts what AGS reads.
type endlessAnswer struct {
	content []byte
	read    int
}

func newEndlessAnswer(prefix string, size int) *endlessAnswer {
	content := bytes.Repeat([]byte(" "), size)
	copy(content, prefix)
	return &endlessAnswer{content: content}
}

func (a *endlessAnswer) Read(p []byte) (int, error) {
	if a.read >= len(a.content) {
		return 0, io.EOF
	}
	n := copy(p, a.content[a.read:])
	a.read += n
	return n, nil
}

func (a *endlessAnswer) Close() error { return nil }

// answeringTransport answers every request with the status the route gets,
// and with body as the answer to the route named answered.
type answeringTransport struct {
	statuses map[string]int
	answered string
	body     *endlessAnswer
}

func (a *answeringTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	route := request.Method + " " + request.URL.Path
	if strings.HasPrefix(request.URL.Path, "/v1/blobs/") {
		route = request.Method + " /v1/blobs/"
	}
	status, ok := a.statuses[route]
	if !ok {
		status = http.StatusTeapot
	}
	body := io.NopCloser(strings.NewReader(""))
	if route == a.answered {
		body = a.body
	}
	return &http.Response{StatusCode: status, Body: body, ContentLength: -1, Header: http.Header{}, Request: request}, nil
}

// Red-team O09-4 on PR #98: AGS read the registry's refusals with an
// unbounded io.ReadAll. It now reads at most maxRegistryAnswerBytes of any
// answer: the two refusals, which it logs cut at that size, and the health
// answer, which it does not accept when it is longer.
func TestRegistryAnswersAreReadWithinTheBound(t *testing.T) {
	const size = 4 * maxRegistryAnswerBytes
	for _, route := range []string{"PUT /v1/blobs/", "POST /v1/artifacts:register"} {
		buffer := captureLog(t)
		answer := newEndlessAnswer(`{"error":"`+registryInternalDetail, size)
		transport := &answeringTransport{
			statuses: map[string]int{"PUT /v1/blobs/": http.StatusCreated, "POST /v1/artifacts:register": http.StatusCreated},
			answered: route,
			body:     answer,
		}
		transport.statuses[route] = http.StatusInternalServerError
		publishErr, _ := publishToRegistryURL(t, "https://registry.invalid", &http.Client{Transport: transport})
		if publishErr == nil || publishErr.Status != http.StatusServiceUnavailable {
			t.Fatalf("%s answering %d bytes: got %+v, want 503", route, size, publishErr)
		}
		if answer.read > maxRegistryAnswerBytes+1 {
			t.Fatalf("%s: AGS read %d bytes of the answer, want at most %d", route, answer.read, maxRegistryAnswerBytes+1)
		}
		events := registryFailureEvents(t, buffer)
		if len(events) != 1 {
			t.Fatalf("%s: logged %d artifact_registry_failure events, want 1", route, len(events))
		}
		if events[0]["answer_truncated"] != true || events[0]["answer_bytes"] != float64(maxRegistryAnswerBytes) || events[0]["registry_error"] != nil {
			t.Fatalf("%s: logged %v, want %d bytes read, truncated, and no error read from a cut answer", route, events[0], maxRegistryAnswerBytes)
		}
	}

	// A health answer is decoded from at most maxRegistryAnswerBytes: one
	// whose JSON starts after that many bytes of white space is not read to
	// its end and does not count as healthy.
	padded := newEndlessAnswer("", size+64)
	copy(padded.content[size:], `{"status":"healthy","ready":true}`)
	client := &dependencyClient{
		baseURL: mustParseURL(t, "https://registry.invalid"),
		client:  &http.Client{Timeout: time.Minute, Transport: &answeringTransport{statuses: map[string]int{"GET /health": http.StatusOK}, answered: "GET /health", body: padded}},
	}
	if client.checkReady(context.Background()) {
		t.Fatal("a health answer longer than the bound counts as healthy")
	}
	if padded.read > maxRegistryAnswerBytes+1 {
		t.Fatalf("AGS read %d bytes of the health answer, want at most %d", padded.read, maxRegistryAnswerBytes+1)
	}
	// The same answer within the bound is healthy, so the check above has
	// power.
	short := newEndlessAnswer(`{"status":"healthy","ready":true}`, 64)
	client.client = &http.Client{Timeout: time.Minute, Transport: &answeringTransport{statuses: map[string]int{"GET /health": http.StatusOK}, answered: "GET /health", body: short}}
	if !client.checkReady(context.Background()) {
		t.Fatal("a short healthy answer does not count as healthy")
	}
}

// The bound is exact: a refusal of exactly maxRegistryAnswerBytes is read
// whole and logged as not cut, one byte more is cut; a health answer that
// ends exactly at the bound is decoded, one that ends a byte later is not.
func TestTheRegistryAnswerBoundIsExact(t *testing.T) {
	for _, extra := range []int{0, 1} {
		buffer := captureLog(t)
		answer := newEndlessAnswer(`{"error":"x"`, maxRegistryAnswerBytes+extra)
		transport := &answeringTransport{
			statuses: map[string]int{"PUT /v1/blobs/": http.StatusInternalServerError, "POST /v1/artifacts:register": http.StatusCreated},
			answered: "PUT /v1/blobs/",
			body:     answer,
		}
		if publishErr, _ := publishToRegistryURL(t, "https://registry.invalid", &http.Client{Transport: transport}); publishErr == nil {
			t.Fatalf("answer of %d bytes: the publish succeeded", maxRegistryAnswerBytes+extra)
		}
		events := registryFailureEvents(t, buffer)
		if len(events) != 1 {
			t.Fatalf("answer of %d bytes: events = %v", maxRegistryAnswerBytes+extra, events)
		}
		truncated, _ := events[0]["answer_truncated"].(bool)
		if truncated != (extra == 1) || events[0]["answer_bytes"] != float64(maxRegistryAnswerBytes) {
			t.Fatalf("answer of %d bytes: logged %v, want %d bytes, cut only when longer", maxRegistryAnswerBytes+extra, events[0], maxRegistryAnswerBytes)
		}
	}

	healthy := `{"status":"healthy","ready":true}`
	for _, extra := range []int{0, 1} {
		padded := newEndlessAnswer("", maxRegistryAnswerBytes+extra)
		copy(padded.content[maxRegistryAnswerBytes+extra-len(healthy):], healthy)
		client := &dependencyClient{
			baseURL: mustParseURL(t, "https://registry.invalid"),
			client:  &http.Client{Timeout: time.Minute, Transport: &answeringTransport{statuses: map[string]int{"GET /health": http.StatusOK}, answered: "GET /health", body: padded}},
		}
		if got := client.checkReady(context.Background()); got != (extra == 0) {
			t.Fatalf("health answer of %d bytes: healthy = %v, want %v", maxRegistryAnswerBytes+extra, got, extra == 0)
		}
	}
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

// Each text field of the artifact_registry_failure event is cut at exactly
// maxLogFieldBytes (observability.md section 3): a field of that length is
// logged whole, and one byte more is cut there.
func TestTheLogFieldCutIsExact(t *testing.T) {
	for _, extra := range []int{0, 1} {
		buffer := captureLog(t)
		value := strings.Repeat("e", maxLogFieldBytes+extra)
		registryUnavailable(context.Background(), &registryRequestError{operation: "x", err: errors.New(value)})
		events := registryFailureEvents(t, buffer)
		if len(events) != 1 || events[0]["error"] != value[:maxLogFieldBytes] {
			t.Fatalf("field of %d bytes: logged %v, want it whole up to %d bytes and cut there", len(value), events, maxLogFieldBytes)
		}
	}
}

// contracts.md section 5: AGS does not read the fields of a refusal longer
// than maxRegistryAnswerBytes, and a health answer counts as healthy only when
// it is no longer and holds one JSON document with nothing after it but white
// space. Red-team E on #117 (RT117-3) found both read from the first part of
// a longer answer: ARS's conflict document followed by padding was answered
// 409, and its error and digest were logged; a healthy document followed by
// padding counted as healthy.
func TestAGSReadsNoFieldOfALongerRegistryAnswer(t *testing.T) {
	artifactDigest := registrationTestArtifactDigest(t)
	conflict := alreadyRegisteredAnswer(artifactDigest)
	for _, extra := range []int{0, 1} {
		answer := conflict + strings.Repeat(" ", maxRegistryAnswerBytes-len(conflict)+extra)
		buffer := captureLog(t)
		publishErr, _ := publishAgainstRegistry(t, http.StatusCreated, http.StatusConflict, answer)
		events := registryFailureEvents(t, buffer)
		if extra == 0 {
			if publishErr == nil || publishErr.Status != http.StatusConflict || publishErr.Code != codeArtifactConflict {
				t.Fatalf("conflict answer of exactly %d bytes: got %+v, want 409 %s", len(answer), publishErr, codeArtifactConflict)
			}
			continue
		}
		if publishErr == nil || publishErr.Status != http.StatusServiceUnavailable || publishErr.Code != codeDependencyError {
			t.Fatalf("conflict answer of %d bytes: got %+v, want 503 %s", len(answer), publishErr, codeDependencyError)
		}
		if len(events) != 1 || events[0]["answer_truncated"] != true || events[0]["registry_error"] != nil || events[0]["registry_digest"] != nil {
			t.Fatalf("conflict answer of %d bytes: logged %v, want it cut and no field read", len(answer), events)
		}
	}

	// An upload refusal whose error and digest come first, then padding past
	// the bound: neither is logged. The same refusal within the bound logs
	// both, so the check has power.
	refusal := `{"error":"` + registryInternalDetail + `","digest":"` + registryAnswerDigest + `"}`
	for _, extra := range []int{0, 1} {
		buffer := captureLog(t)
		transport := &answeringTransport{
			statuses: map[string]int{"PUT /v1/blobs/": http.StatusInternalServerError, "POST /v1/artifacts:register": http.StatusCreated},
			answered: "PUT /v1/blobs/",
			body:     newEndlessAnswer(refusal, maxRegistryAnswerBytes+extra),
		}
		if publishErr, _ := publishToRegistryURL(t, "https://registry.invalid", &http.Client{Transport: transport}); publishErr == nil || publishErr.Status != http.StatusServiceUnavailable {
			t.Fatalf("upload refusal of %d bytes: got %+v, want 503", maxRegistryAnswerBytes+extra, publishErr)
		}
		events := registryFailureEvents(t, buffer)
		read := events[0]["registry_error"] == registryInternalDetail && events[0]["registry_digest"] == registryAnswerDigest
		if len(events) != 1 || read != (extra == 0) {
			t.Fatalf("upload refusal of %d bytes: logged %v, want its fields only when it is not longer than %d bytes", maxRegistryAnswerBytes+extra, events, maxRegistryAnswerBytes)
		}
	}

	healthy := `{"status":"healthy","ready":true}`
	for name, c := range map[string]struct {
		body    string
		healthy bool
	}{
		"healthy document, white space up to the bound":     {healthy + strings.Repeat(" ", maxRegistryAnswerBytes-len(healthy)), true},
		"healthy document, white space past the bound":      {healthy + strings.Repeat(" ", maxRegistryAnswerBytes-len(healthy)+1), false},
		"healthy document, then text that is not JSON":      {healthy + " not json", false},
		"healthy document, then a second document":          {healthy + healthy, false},
		"healthy document, then a newline":                  {healthy + "\n", true},
		"healthy document, then a closing brace":            {healthy + "}", false},
		"healthy document, then a closing bracket":          {healthy + " ]", false},
		"healthy document, then a brace between newlines":   {healthy + "\n}\n", false},
		"healthy document, padding, then text past bound":   {healthy + strings.Repeat(" ", 70<<10) + "not json", false},
		"healthy document, padding, then text within bound": {healthy + strings.Repeat(" ", 1<<10) + "not json", false},
		"healthy fields, then a ready of the wrong type":    {`{"status":"healthy","ready":true,"ready":"yes"}`, false},
		"healthy status, not ready":                         {`{"status":"healthy","ready":false}`, false},
		"not healthy status, ready":                         {`{"status":"degraded","ready":true}`, false},
	} {
		client := &dependencyClient{
			baseURL: mustParseURL(t, "https://registry.invalid"),
			client:  &http.Client{Timeout: time.Minute, Transport: &answeringTransport{statuses: map[string]int{"GET /health": http.StatusOK}, answered: "GET /health", body: newEndlessAnswer(c.body, len(c.body))}},
		}
		if got := client.checkReady(context.Background()); got != c.healthy {
			t.Fatalf("%s (%d bytes): healthy = %v, want %v", name, len(c.body), got, c.healthy)
		}
	}
}

// cutAnswer is a response body that ends with err after content, as an
// answer does whose connection is cut before its declared length.
type cutAnswer struct {
	content *strings.Reader
	err     error
}

func (a *cutAnswer) Read(p []byte) (int, error) {
	if a.content.Len() == 0 {
		return 0, a.err
	}
	return a.content.Read(p)
}

func (a *cutAnswer) Close() error { return nil }

// cutTransport answers GET /health with 200 and body.
type cutTransport struct{ body io.ReadCloser }

func (c *cutTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: c.body, ContentLength: -1, Header: http.Header{}, Request: request}, nil
}

// A health answer that AGS could not read to its end does not count as
// healthy, even when what arrived is a whole healthy document: the registry
// did not finish its answer. The same document read to its end is healthy.
func TestAHealthAnswerCutShortIsNotHealthy(t *testing.T) {
	healthy := `{"status":"healthy","ready":true}`
	for _, c := range []struct {
		err     error
		healthy bool
	}{
		{io.ErrUnexpectedEOF, false},
		{errors.New("connection reset by peer"), false},
		{io.EOF, true},
	} {
		client := &dependencyClient{
			baseURL: mustParseURL(t, "https://registry.invalid"),
			client:  &http.Client{Timeout: time.Minute, Transport: &cutTransport{body: &cutAnswer{content: strings.NewReader(healthy), err: c.err}}},
		}
		if got := client.checkReady(context.Background()); got != c.healthy {
			t.Fatalf("a healthy document followed by %v: healthy = %v, want %v", c.err, got, c.healthy)
		}
	}
}
