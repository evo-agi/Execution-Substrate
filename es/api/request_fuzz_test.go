package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"execution-substrate/es/admission"
	"execution-substrate/internal/callerauth/callerauthtest"
)

const requestFuzzAcceptedPrepareBody = "{\"success\":true}\n"

const requestFuzzInvalidRequestBody = "{\"success\":false,\"error\":\"invalid request body\",\"code\":\"invalid_request\"}\n"

// requestFuzzSeed is one first input of FuzzExecutionRequestReader.
type requestFuzzSeed struct {
	body []byte
	path string
}

func requestFuzzRequest(ctx context.Context, method string, target string, body []byte) *http.Request {
	request := httptest.NewRequest(method, target, bytes.NewReader(body))
	return request.WithContext(ctx)
}

func requestFuzzLifecycleRequest(ctx context.Context, method string, path string) *http.Request {
	request := requestFuzzRequest(ctx, method, "/", nil)
	request.URL.Path = path
	request.URL.RawPath = ""
	return request
}

func requestFuzzTooLargeResponseBody() string {
	return fmt.Sprintf(
		"{\"success\":false,\"error\":\"the run request is longer than the %d bytes ES reads of one; "+
			"pass large inputs in the artifact payload or a mount, not in argv, env or annotations\",\"code\":\"request_too_large\"}\n",
		admission.MaxRunRequestBytes,
	)
}

// requestFuzzUnknownBody appends an unknown top-level field to a JSON object.
func requestFuzzUnknownBody(encoded []byte) []byte {
	withoutClose := encoded[:len(encoded)-1]
	unknown := append([]byte(nil), withoutClose...)
	unknown = append(unknown, []byte(`,"fuzz_unknown_field":1}`)...)
	return unknown
}

// requestFuzzNestedUnknownBody adds an unknown field inside invocation.
func requestFuzzNestedUnknownBody(encoded []byte) ([]byte, bool) {
	const invocation = `"invocation":{`
	at := bytes.Index(encoded, []byte(invocation))
	if at < 0 {
		return nil, false
	}
	replaceAt := at + len(invocation)
	result := make([]byte, 0, len(encoded)+24)
	result = append(result, encoded[:replaceAt]...)
	result = append(result, []byte(`"fuzz_unknown_field":1,`)...)
	result = append(result, encoded[replaceAt:]...)
	return result, true
}

func requestFuzzCheckBodyRefusal(t *testing.T, recorder *httptest.ResponseRecorder, localCalls int, body []byte) {
	t.Helper()
	want := ""
	switch recorder.Code {
	case http.StatusBadRequest:
		want = requestFuzzInvalidRequestBody
	case http.StatusRequestEntityTooLarge:
		want = requestFuzzTooLargeResponseBody()
	default:
		t.Fatalf("refused body %q answered %d %q; want 400 or 413", body, recorder.Code, recorder.Body.String())
	}
	if recorder.Body.String() != want {
		t.Fatalf("refused body %q answered %d raw body %q, want %q", body, recorder.Code, recorder.Body.String(), want)
	}
	if localCalls != 0 {
		t.Fatalf("refused body %q asked the service %d times", body, localCalls)
	}
}

func requestFuzzAllocatedBytes() uint64 {
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.TotalAlloc
}

func requestFuzzAllocationLimit(inputLen int) uint64 {
	return uint64(32<<20) + 128*uint64(inputLen)
}

// requestFuzzWriteStats records the seed-run counters while fuzzing when
// ES_FUZZ_ACCEPT_STATS names a directory for the report's accepted share.
func requestFuzzWriteStats(total *atomic.Uint64, acceptedBody *atomic.Uint64, acceptedPath *atomic.Uint64) {
	dir := os.Getenv("ES_FUZZ_ACCEPT_STATS")
	if dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "request fuzz stats directory: %v\n", err)
		return
	}
	path := filepath.Join(dir, fmt.Sprintf("request-%d.stats", os.Getpid()))
	write := func() {
		text := fmt.Sprintf("total=%d accepted_body=%d accepted_path=%d\n", total.Load(), acceptedBody.Load(), acceptedPath.Load())
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "request fuzz stats file: %v\n", err)
		}
	}
	write()
	go func() {
		for {
			time.Sleep(100 * time.Millisecond)
			write()
		}
	}()
}

func requestFuzzSeeds() []requestFuzzSeed {
	validBody := []byte(`{"schema_version":"v1","invocation":{"schema_version":"v1","artifact_digest":"sha256:` +
		strings.Repeat("a", 64) + `","derivation_spec_digest":"sha256:` + strings.Repeat("b", 64) +
		`","output_id":"runtime","argv":["/bin/true"],"env":{"K":"V"},"mounts":[{"source":{"artifact_digest":"sha256:` +
		strings.Repeat("c", 64) + `"},"target_path":"/execution/mounts/data","read_only":true}],"annotations":{"a":"b"}},"mode":"async","timeout_seconds":30,"resources":{"cpu":100,"memory_mb":128}}`)
	emptyContainers := []byte(`{"schema_version":"v1","invocation":{"schema_version":"v1","argv":[],"env":{},"mounts":[],"annotations":{}}}`)
	longBody := append([]byte(`{"schema_version":"v1","invocation":{"schema_version":"v1"},`),
		bytes.Repeat([]byte{' '}, int(admission.MaxRunRequestBytes))...)
	longBody = append(longBody, '}')
	validPath := "/v1/executions/run-0123456789abcdef/status"
	return []requestFuzzSeed{
		{body: validBody, path: validPath},
		{body: []byte(`{}`), path: "/v1/executions/run-1/logs"},
		{body: []byte(`null`), path: "/v1/executions/run-1/result"},
		{body: []byte(`{"invocation":{}}`), path: "/v1/executions/run-1:cancel"},
		{body: []byte(`{"schema_version":"v1","invocation":{"schema_version":"v1"},"mode":"sync"}`), path: "/v1/executions/run-1/status"},
		{body: []byte(`{"schema_version":"v1","invocation":{"schema_version":"v1"},"extra":1}`), path: "/v1/executions/run-1/status"},
		{body: []byte(`{"schema_version":"v1"}{"schema_version":"v1"}`), path: "/v1/executions//status"},
		{body: []byte(`{"schema_version":"v1"} trailing`), path: "/v1/executions/status"},
		{body: []byte(`[]`), path: "/v1/executions/run-1/cancel"},
		{body: []byte(`{`), path: "/v1/executions/run-1/unknown"},
		{body: emptyContainers, path: "/v1/executions/run-1/status"},
		{body: longBody, path: "/v1/executions/run-1/logs"},
		{body: []byte(`{"SCHEMA_VERSION":"v1","INVOCATION":{"SCHEMA_VERSION":"v1"}}`), path: "/v1/executions/run-1/extra/status"},
		{body: []byte(` {"schema_version":"v1","invocation":{"schema_version":"v1"}} `), path: "/other/run/status"},
		{body: []byte(`{"schema_version":"v1","invocation":{"schema_version":"v1","annotations":{}}}`), path: "/v1/executions/run-1/status/credentials"},
	}
}

// requestFuzzWithoutEmptyContainers makes two decoded requests comparable by
// their values. Their JSON can't be compared: a writer that loses a field
// loses it on both sides. An empty list or map becomes a missing one, because
// the writer leaves both out.
func requestFuzzWithoutEmptyContainers(request admission.PrepareRequest) admission.PrepareRequest {
	if len(request.Invocation.Argv) == 0 {
		request.Invocation.Argv = nil
	}
	if len(request.Invocation.Env) == 0 {
		request.Invocation.Env = nil
	}
	if len(request.Invocation.Mounts) == 0 {
		request.Invocation.Mounts = nil
	}
	if len(request.Invocation.Annotations) == 0 {
		request.Invocation.Annotations = nil
	}
	return request
}

// FuzzExecutionRequestReader checks the execution request body reader and the
// lifecycle path reader of ES's API:
//
//   - no body or path makes them panic, hang or allocate out of proportion to
//     the input and the 256 KiB request limit;
//   - a body with a field ES does not know, or with anything after its JSON
//     value, is refused;
//   - a refused body or path gets a status outside 200 to 299 and asks the
//     service behind the API nothing;
//   - an accepted lifecycle path returns the run ID and action that build the
//     same path back.
func FuzzExecutionRequestReader(f *testing.F) {
	credential, err := callerauthtest.IssueCredentialOrError(callerauthtest.RuntimeIssuer, callerauthtest.LeafProfile{}, callerauthtest.SPIFFEID("operator/local"))
	if err != nil {
		f.Fatalf("issue caller credential: %v", err)
	}
	authCtx, err := callerauthtest.ConnectionContext(context.Background(), credential)
	if err != nil {
		f.Fatalf("connection context: %v", err)
	}

	prepareCalls, submitCalls, statusCalls, logsCalls, resultCalls, cancelCalls := 0, 0, 0, 0, 0, 0
	var captured admission.PrepareRequest
	service := fakeLifecycleService{
		prepareResult:      admission.PrepareResult{Success: true},
		submitResult:       admission.SubmitResult{Success: true, Submitted: true, RunID: "run-fuzz", Status: "submitted"},
		statusResult:       admission.ExecutionStatusResult{Success: true, RunID: "run-fuzz", Status: "submitted"},
		logsResult:         admission.ExecutionLogsResult{Payload: []byte("fuzz-logs")},
		resultBundle:       admission.ExecutionResultBundle{MediaType: "application/gzip", Payload: []byte("fuzz-result")},
		cancelResult:       admission.ExecutionCancelResult{Success: true, RunID: "run-fuzz", Status: "cancel_requested"},
		prepareCalls:       &prepareCalls,
		submitCalls:        &submitCalls,
		statusCalls:        &statusCalls,
		logsCalls:          &logsCalls,
		resultCalls:        &resultCalls,
		cancelCalls:        &cancelCalls,
		prepareRequestSink: &captured,
	}
	server := NewServer(service, "bootstrap", []string{"operator/local"}, func() bool { return true })
	localCalls := func() int {
		return prepareCalls + submitCalls + statusCalls + logsCalls + resultCalls + cancelCalls
	}
	resetCalls := func() {
		prepareCalls, submitCalls, statusCalls, logsCalls, resultCalls, cancelCalls = 0, 0, 0, 0, 0, 0
		captured = admission.PrepareRequest{}
	}
	acceptsBody := func(body []byte) bool {
		resetCalls()
		recorder := httptest.NewRecorder()
		request := requestFuzzRequest(authCtx, http.MethodPost, "/v1/executions:prepare", body)
		_, _, ok := server.decodeAuthorizedExecutionRequest(recorder, request)
		return ok
	}

	seeds := requestFuzzSeeds()
	acceptedBodies, acceptedPaths := 0, 0
	for _, seed := range seeds {
		f.Add(seed.body, seed.path)
		if acceptsBody(seed.body) {
			acceptedBodies++
		}
		if _, _, ok := parseLifecycleRequest(seed.path); ok {
			acceptedPaths++
		}
	}
	if acceptedBodies == 0 {
		f.Fatal("no first request body was accepted")
	}
	if acceptedPaths == 0 {
		f.Fatal("no first lifecycle path was accepted")
	}

	var totalInputs atomic.Uint64
	var acceptedBodyInputs atomic.Uint64
	var acceptedPathInputs atomic.Uint64
	requestFuzzWriteStats(&totalInputs, &acceptedBodyInputs, &acceptedPathInputs)
	f.Fuzz(func(t *testing.T, body []byte, path string) {
		totalInputs.Add(1)
		before := requestFuzzAllocatedBytes()
		bodyAccepted := false
		expectRefusedBody := func(input []byte) {
			resetCalls()
			recorder := httptest.NewRecorder()
			request := requestFuzzRequest(authCtx, http.MethodPost, "/v1/executions:prepare", input)
			server.handlePrepare(recorder, request)
			requestFuzzCheckBodyRefusal(t, recorder, localCalls(), input)
		}

		resetCalls()
		recorder := httptest.NewRecorder()
		request := requestFuzzRequest(authCtx, http.MethodPost, "/v1/executions:prepare", body)
		server.handlePrepare(recorder, request)
		if recorder.Code >= http.StatusOK && recorder.Code < http.StatusMultipleChoices {
			if recorder.Code != http.StatusOK || recorder.Body.String() != requestFuzzAcceptedPrepareBody {
				t.Fatalf("accepted body %q answered %d raw body %q, want 200 raw body %q",
					body, recorder.Code, recorder.Body.String(), requestFuzzAcceptedPrepareBody)
			}
			if prepareCalls != 1 || localCalls() != 1 {
				t.Fatalf("accepted body %q asked prepare %d times and the service %d times, want 1", body, prepareCalls, localCalls())
			}
			bodyAccepted = true
			firstRequest := captured

			encoded, err := json.Marshal(firstRequest)
			if err != nil {
				t.Fatalf("accepted body %q could not be written as JSON: %v", body, err)
			}
			resetCalls()
			baseRecorder := httptest.NewRecorder()
			baseRequest := requestFuzzRequest(authCtx, http.MethodPost, "/v1/executions:prepare", encoded)
			server.handlePrepare(baseRecorder, baseRequest)
			if baseRecorder.Code != http.StatusOK || prepareCalls != 1 || baseRecorder.Body.String() != requestFuzzAcceptedPrepareBody {
				t.Fatalf("written body %q for accepted body %q answered %d %q with %d prepare calls",
					encoded, body, baseRecorder.Code, baseRecorder.Body.String(), prepareCalls)
			}
			first, second := requestFuzzWithoutEmptyContainers(firstRequest), requestFuzzWithoutEmptyContainers(captured)
			if !reflect.DeepEqual(second, first) {
				t.Fatalf("written body %q for accepted body %q decoded to %+v, want the first request %+v",
					encoded, body, second, first)
			}
			expectRefusedBody(requestFuzzUnknownBody(encoded))
			if nested, ok := requestFuzzNestedUnknownBody(encoded); ok {
				expectRefusedBody(nested)
			} else {
				t.Fatalf("written body %q for accepted body %q has no invocation object", encoded, body)
			}
			trailing := append(append([]byte(nil), encoded...), []byte(" {}")...)
			expectRefusedBody(trailing)
		} else {
			requestFuzzCheckBodyRefusal(t, recorder, localCalls(), body)
		}

		runID, action, ok := parseLifecycleRequest(path)
		if ok {
			wantPath := ""
			switch action {
			case "status":
				wantPath = "/v1/executions/" + runID + "/status"
			case "logs":
				wantPath = "/v1/executions/" + runID + "/logs"
			case "result":
				wantPath = "/v1/executions/" + runID + "/result"
			case "cancel":
				wantPath = "/v1/executions/" + runID + ":cancel"
			default:
				t.Fatalf("accepted path %q gave unknown action %q", path, action)
			}
			if wantPath != path {
				t.Fatalf("accepted path %q gave run ID %q and action %q, which builds %q", path, runID, action, wantPath)
			}
			resetCalls()
			lifecycleRecorder := httptest.NewRecorder()
			if action == "cancel" {
				lifecycleRequest := requestFuzzLifecycleRequest(authCtx, http.MethodPost, path)
				server.handleLifecyclePost(lifecycleRecorder, lifecycleRequest)
				if lifecycleRecorder.Code != http.StatusOK || cancelCalls != 1 || localCalls() != 1 {
					t.Fatalf("accepted cancel path %q answered %d with %d cancel calls and %d service calls",
						path, lifecycleRecorder.Code, cancelCalls, localCalls())
				}
			} else {
				lifecycleRequest := requestFuzzLifecycleRequest(authCtx, http.MethodGet, path)
				server.handleLifecycleGet(lifecycleRecorder, lifecycleRequest)
				if lifecycleRecorder.Code != http.StatusOK || localCalls() != 1 {
					t.Fatalf("accepted path %q answered %d with %d service calls",
						path, lifecycleRecorder.Code, localCalls())
				}
				if action == "logs" && lifecycleRecorder.Body.String() != "fuzz-logs" {
					t.Fatalf("accepted logs path %q raw body %q, want %q", path, lifecycleRecorder.Body.String(), "fuzz-logs")
				}
				if action == "result" && lifecycleRecorder.Body.String() != "fuzz-result" {
					t.Fatalf("accepted result path %q raw body %q, want %q", path, lifecycleRecorder.Body.String(), "fuzz-result")
				}
			}
		} else {
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				resetCalls()
				refusedRecorder := httptest.NewRecorder()
				refusedRequest := requestFuzzLifecycleRequest(authCtx, method, path)
				if method == http.MethodGet {
					server.handleLifecycleGet(refusedRecorder, refusedRequest)
				} else {
					server.handleLifecyclePost(refusedRecorder, refusedRequest)
				}
				if refusedRecorder.Code != http.StatusNotFound || refusedRecorder.Body.String() != "404 page not found\n" || localCalls() != 0 {
					t.Fatalf("refused path %q %s answered %d %q with %d service calls",
						path, method, refusedRecorder.Code, refusedRecorder.Body.String(), localCalls())
				}
			}
		}

		allocated := requestFuzzAllocatedBytes() - before
		if allowed := requestFuzzAllocationLimit(len(body) + len(path)); allocated > allowed {
			t.Fatalf("reading a %d-byte body and %d-byte path allocated %d bytes, more than %d",
				len(body), len(path), allocated, allowed)
		}
		if bodyAccepted {
			acceptedBodyInputs.Add(1)
		}
		if ok {
			acceptedPathInputs.Add(1)
		}
	})
}
