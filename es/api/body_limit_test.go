package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"execution-substrate/es/admission"
)

// countedBody counts what ES reads of a request body.
type countedBody struct {
	reader io.Reader
	read   int64
}

func (b *countedBody) Read(p []byte) (int, error) {
	n, err := b.reader.Read(p)
	b.read += int64(n)
	return n, err
}

func (b *countedBody) Close() error { return nil }

// ES reads a run request of up to admission.MaxRunRequestBytes, the 256 KiB
// it gives each JSON answer from the artifact registry and EGS, and refuses a
// longer one with 413 request_too_large before admission sees it: a declared
// longer body before ES reads any of it, a chunked one as soon as it passes
// the limit. Prepare and submit read their request the same way.
func TestRunRequestIsBoundedByMaxRunRequestBytes(t *testing.T) {
	if admission.MaxRunRequestBytes != 256<<10 {
		t.Fatalf("MaxRunRequestBytes = %d, want 256 KiB", admission.MaxRunRequestBytes)
	}
	document := []byte(`{"schema_version":"v1","invocation":{"schema_version":"v1"},"mode":"async"}`)
	padded := func(size int64) []byte {
		return append(append([]byte(nil), document...), bytes.Repeat([]byte{' '}, int(size)-len(document))...)
	}
	wantMessage := fmt.Sprintf("the run request is longer than the %d bytes ES reads of one; pass large inputs in the artifact payload or a mount, not in argv, env or annotations", admission.MaxRunRequestBytes)

	for _, route := range []string{"prepare", "submit"} {
		prepareCalls, submitCalls := 0, 0
		service := fakeLifecycleService{
			prepareResult: admission.PrepareResult{Success: true},
			submitResult:  admission.SubmitResult{Success: true, Submitted: true, RunID: "run-0123456789abcdef", Status: "submitted"},
			prepareCalls:  &prepareCalls,
			submitCalls:   &submitCalls,
		}
		handler := NewServer(service, "bootstrap", []string{"operator/local"}, func() bool { return true }).Handler()
		send := func(body []byte, declared bool) (*httptest.ResponseRecorder, *countedBody) {
			request := authorizedLifecycleRequest(http.MethodPost, "/v1/executions:"+route)
			counted := &countedBody{reader: bytes.NewReader(body)}
			request.Body = counted
			request.ContentLength = -1
			if declared {
				request.ContentLength = int64(len(body))
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			return response, counted
		}
		calls := func() int { return prepareCalls + submitCalls }

		for _, declared := range []bool{true, false} {
			before := calls()
			response, _ := send(padded(admission.MaxRunRequestBytes), declared)
			if response.Code == http.StatusRequestEntityTooLarge || response.Code == http.StatusBadRequest || calls() != before+1 {
				t.Fatalf("%s, declared %v: a request of exactly MaxRunRequestBytes answered %d %q", route, declared, response.Code, response.Body.String())
			}
		}

		for _, declared := range []bool{true, false} {
			before := calls()
			response, counted := send(padded(admission.MaxRunRequestBytes+1), declared)
			var answer admission.ErrorResponse
			if err := json.Unmarshal(response.Body.Bytes(), &answer); err != nil {
				t.Fatalf("%s, declared %v: answer %q: %v", route, declared, response.Body.String(), err)
			}
			if response.Code != http.StatusRequestEntityTooLarge || answer != (admission.ErrorResponse{Success: false, Error: wantMessage, Code: "request_too_large"}) {
				t.Fatalf("%s, declared %v: a request one byte over MaxRunRequestBytes answered %d %+v", route, declared, response.Code, answer)
			}
			if calls() != before {
				t.Fatalf("%s, declared %v: a refused request reached admission", route, declared)
			}
			if declared && counted.read != 0 {
				t.Fatalf("%s: ES read %d bytes of a request it refused by its declared length", route, counted.read)
			}
			if counted.read > admission.MaxRunRequestBytes+1 {
				t.Fatalf("%s, declared %v: ES read %d bytes, more than one past MaxRunRequestBytes", route, declared, counted.read)
			}
		}
	}
}
