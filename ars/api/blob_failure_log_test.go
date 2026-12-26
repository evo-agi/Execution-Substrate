package api_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"execution-substrate/ars/api"
	"execution-substrate/ars/contract"
	"execution-substrate/ars/store"
	"execution-substrate/internal/callerauth/callerauthtest"
)

const (
	blobDataMarker    = "blob-data-marker-must-not-be-logged"
	blobHeaderName    = "X-Only-Header-Marker"
	blobHeaderValue   = "header-value-marker-must-not-be-logged"
	testCorruptDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
)

// blobStoreStub returns the test's errors from Read and Write and counts
// every call of the store. Read also returns data when it fails, so a test
// can tell that neither the answer nor the log carries it.
type blobStoreStub struct {
	calls    int
	readData []byte
	readErr  error
	writeErr error
}

func (s *blobStoreStub) RootDir() string { return "" }

func (s *blobStoreStub) Exists(string) (bool, error) {
	s.calls++
	return false, nil
}

func (s *blobStoreStub) Read(string) ([]byte, error) {
	s.calls++
	return s.readData, s.readErr
}

func (s *blobStoreStub) Write(string, []byte) (bool, error) {
	s.calls++
	return false, s.writeErr
}

// captureBlobLog sends the standard logger's output to a buffer for the rest
// of the test.
func captureBlobLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buffer bytes.Buffer
	previousWriter := log.Writer()
	previousFlags := log.Flags()
	log.SetOutput(&buffer)
	t.Cleanup(func() {
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
	})
	return &buffer
}

func blobErrorBody(code string, digest string) string {
	return `{"error":"` + code + `","digest":"` + digest + "\"}\n"
}

func serveBlobRequest(
	t *testing.T,
	handler http.Handler,
	method string,
	target string,
	body []byte,
	declaredLength int64,
) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(method, target, bytes.NewReader(body))
	if declaredLength > 0 {
		request.ContentLength = declaredLength
	}
	callerPath := "service/execution"
	if method == http.MethodPut {
		callerPath = "service/artifact-governance"
	}
	certificate := callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID(callerPath))
	request.TLS = callerauthtest.State(certificate)
	request.Header.Set(blobHeaderName, blobHeaderValue)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func blobFailureEvents(t *testing.T, logged string) []map[string]any {
	t.Helper()
	var events []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logged), "\n") {
		if line == "" {
			continue
		}
		start := strings.Index(line, "{")
		if start < 0 {
			t.Fatalf("log line %q has no JSON event: %q", line, logged)
		}
		var event map[string]any
		if err := json.Unmarshal([]byte(line[start:]), &event); err != nil {
			t.Fatalf("log line %q is not one JSON event: %v", line, err)
		}
		if event["event"] == "blob_store_failure" {
			events = append(events, event)
		}
	}
	return events
}

// ARS logs one blob_store_failure event for each blob request that its blob
// store fails without an answer of its own, including a damaged blob. The
// caller's answer stays the same byte for byte, and the line carries neither
// blob bytes nor request headers.
func TestARSLogsBlobStoreFailuresForBlobRequests(t *testing.T) {
	buffer := captureBlobLog(t)
	genericErr := errors.New("read existing blob: the stored blob is unreadable")
	corruptErr := store.BlobCorruptError{Digest: testDigest, Actual: testCorruptDigest}
	routes := []struct {
		name      string
		operation string
		method    string
		target    string
		body      []byte
	}{
		{"read bytes", "read", http.MethodGet, "/v1/blobs/" + testDigest + ":bytes", nil},
		{"read json", "read", http.MethodGet, "/v1/blobs/" + testDigest + ":json", nil},
		{"exists", "exists", http.MethodHead, "/v1/blobs/" + testDigest, nil},
		{"upload", "upload", http.MethodPut, "/v1/blobs/" + testDigest, []byte(blobDataMarker)},
	}
	failures := []struct {
		name     string
		err      error
		wantCode string
	}{
		{"unexpected store error", genericErr, "internal server error"},
		{"damaged blob", corruptErr, "stored blob digest mismatch"},
	}
	for _, route := range routes {
		for _, failure := range failures {
			name := route.name + " " + failure.name
			stub := &blobStoreStub{
				readData: []byte(blobDataMarker),
				readErr:  failure.err,
				writeErr: failure.err,
			}
			server := api.NewServer(
				stub,
				countingIndex{calls: &counter{}},
				[]string{"service/execution"},
				testBootstrapIssuer,
				func() bool { return true },
			)
			buffer.Reset()
			response := serveBlobRequest(t, server.Handler(), route.method, route.target, route.body, 0)
			wantBody := blobErrorBody(failure.wantCode, testDigest)
			if route.operation == "exists" {
				wantBody = ""
			}
			if response.Code != http.StatusInternalServerError || response.Body.String() != wantBody {
				t.Fatalf("%s: answer = %d %q, want 500 %q", name, response.Code, response.Body.String(), wantBody)
			}
			if stub.calls != 1 {
				t.Fatalf("%s: blob store calls = %d, want 1", name, stub.calls)
			}
			lines := strings.Split(strings.TrimSpace(buffer.String()), "\n")
			if len(lines) != 2 {
				t.Fatalf("%s: logged %d lines, want the failure line and the request completion line: %q", name, len(lines), buffer.String())
			}
			events := blobFailureEvents(t, buffer.String())
			if len(events) != 1 {
				t.Fatalf("%s: logged %d blob_store_failure events, want 1: %q", name, len(events), buffer.String())
			}
			event := events[0]
			if len(event) != 5 {
				t.Fatalf("%s: logged event %v, want only event, service, operation, digest and error", name, event)
			}
			if event["event"] != "blob_store_failure" ||
				event["service"] != "artifact-registry" ||
				event["operation"] != route.operation ||
				event["digest"] != testDigest ||
				event["error"] != failure.err.Error() {
				t.Fatalf(
					"%s: logged event %v, want operation %q, digest %q and error %q",
					name,
					event,
					route.operation,
					testDigest,
					failure.err.Error(),
				)
			}
			for _, marker := range []string{blobDataMarker, blobHeaderName, blobHeaderValue} {
				if strings.Contains(buffer.String(), marker) {
					t.Fatalf("%s: log carries %q: %q", name, marker, buffer.String())
				}
			}
		}
	}
}

// A blob answer that the store explains itself gets no blob_store_failure
// line: a blob not found, an invalid digest, an upload whose digest does not
// match its bytes, a body too large, and a JSON read whose blob is not JSON.
func TestARSLogsNoBlobStoreFailureForAnswersTheStoreExplains(t *testing.T) {
	buffer := captureBlobLog(t)
	mismatchErr := store.BlobDigestMismatchError{Digest: testDigest, Actual: testCorruptDigest}
	invalidErr := store.InvalidDigestError{Digest: testDigest}
	rows := []struct {
		name           string
		method         string
		target         string
		body           []byte
		declaredLength int64
		readData       []byte
		readErr        error
		writeErr       error
		wantStatus     int
		wantBody       string
		wantStoreCalls int
	}{
		{
			name:           "read bytes not found",
			method:         http.MethodGet,
			target:         "/v1/blobs/" + testDigest + ":bytes",
			readData:       []byte(blobDataMarker),
			readErr:        store.ErrBlobNotFound,
			wantStatus:     http.StatusNotFound,
			wantBody:       blobErrorBody("blob not found", testDigest),
			wantStoreCalls: 1,
		},
		{
			name:           "read json not found",
			method:         http.MethodGet,
			target:         "/v1/blobs/" + testDigest + ":json",
			readData:       []byte(blobDataMarker),
			readErr:        store.ErrBlobNotFound,
			wantStatus:     http.StatusNotFound,
			wantBody:       blobErrorBody("blob not found", testDigest),
			wantStoreCalls: 1,
		},
		{
			name:           "exists not found",
			method:         http.MethodHead,
			target:         "/v1/blobs/" + testDigest,
			readData:       []byte(blobDataMarker),
			readErr:        store.ErrBlobNotFound,
			wantStatus:     http.StatusNotFound,
			wantBody:       "",
			wantStoreCalls: 1,
		},
		{
			name:           "read bytes invalid digest",
			method:         http.MethodGet,
			target:         "/v1/blobs/" + testDigest + ":bytes",
			readData:       []byte(blobDataMarker),
			readErr:        invalidErr,
			wantStatus:     http.StatusBadRequest,
			wantBody:       blobErrorBody("invalid digest", testDigest),
			wantStoreCalls: 1,
		},
		{
			name:           "exists invalid digest",
			method:         http.MethodHead,
			target:         "/v1/blobs/" + testDigest,
			readData:       []byte(blobDataMarker),
			readErr:        invalidErr,
			wantStatus:     http.StatusBadRequest,
			wantBody:       "",
			wantStoreCalls: 1,
		},
		{
			name:           "read json invalid document",
			method:         http.MethodGet,
			target:         "/v1/blobs/" + testDigest + ":json",
			readData:       []byte("not json"),
			wantStatus:     http.StatusBadRequest,
			wantBody:       blobErrorBody("blob is not valid JSON", testDigest),
			wantStoreCalls: 1,
		},
		{
			name:           "upload digest mismatch",
			method:         http.MethodPut,
			target:         "/v1/blobs/" + testDigest,
			body:           []byte(blobDataMarker),
			writeErr:       mismatchErr,
			wantStatus:     http.StatusConflict,
			wantBody:       blobErrorBody("blob digest does not match request path", testDigest),
			wantStoreCalls: 1,
		},
		{
			name:           "upload invalid digest",
			method:         http.MethodPut,
			target:         "/v1/blobs/" + testDigest,
			body:           []byte(blobDataMarker),
			writeErr:       invalidErr,
			wantStatus:     http.StatusBadRequest,
			wantBody:       blobErrorBody("invalid digest", testDigest),
			wantStoreCalls: 1,
		},
		{
			name:           "upload blob too large",
			method:         http.MethodPut,
			target:         "/v1/blobs/" + testDigest,
			body:           nil,
			declaredLength: contract.MaxBlobBytes + 1,
			wantStatus:     http.StatusRequestEntityTooLarge,
			wantBody:       blobErrorBody("blob too large", testDigest),
			wantStoreCalls: 0,
		},
	}
	for _, row := range rows {
		stub := &blobStoreStub{
			readData: row.readData,
			readErr:  row.readErr,
			writeErr: row.writeErr,
		}
		server := api.NewServer(
			stub,
			countingIndex{calls: &counter{}},
			[]string{"service/execution"},
			testBootstrapIssuer,
			func() bool { return true },
		)
		buffer.Reset()
		response := serveBlobRequest(t, server.Handler(), row.method, row.target, row.body, row.declaredLength)
		if response.Code != row.wantStatus || response.Body.String() != row.wantBody {
			t.Fatalf("%s: answer = %d %q, want %d %q", row.name, response.Code, response.Body.String(), row.wantStatus, row.wantBody)
		}
		if stub.calls != row.wantStoreCalls {
			t.Fatalf("%s: blob store calls = %d, want %d", row.name, stub.calls, row.wantStoreCalls)
		}
		events := blobFailureEvents(t, buffer.String())
		if len(events) != 0 {
			t.Fatalf("%s: logged %d blob_store_failure events, want none: %q", row.name, len(events), buffer.String())
		}
		lines := strings.Split(strings.TrimSpace(buffer.String()), "\n")
		if len(lines) != 1 {
			t.Fatalf("%s: logged %d lines, want only the request completion line: %q", row.name, len(lines), buffer.String())
		}
		for _, marker := range []string{blobDataMarker, blobHeaderName, blobHeaderValue} {
			if strings.Contains(buffer.String(), marker) {
				t.Fatalf("%s: log carries %q: %q", row.name, marker, buffer.String())
			}
		}
	}
}
