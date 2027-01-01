package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"execution-substrate/es/admission"
	"execution-substrate/internal/callerauth/callerauthtest"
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

// spaces is an endless run of white space, made as it is read.
type spaces struct{}

func (spaces) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	return len(p), nil
}

// ES checks the caller before it reads any of a run request: a refused
// caller's prepare or submit request one byte over
// admission.MaxRunRequestBytes, declared or chunked, gets the caller's 401 or
// 403, with no byte of the body read and nothing reaching admission, not the
// 413 that would tell it the limit.
func TestRunRequestRefusesTheCallerBeforeItReadsTheBody(t *testing.T) {
	document := `{"schema_version":"v1","invocation":{"schema_version":"v1"},"mode":"async"}`
	credential := func(issuer, path string) *callerauthtest.Credential {
		t.Helper()
		return callerauthtest.IssueCredential(t, issuer, callerauthtest.LeafProfile{}, callerauthtest.SPIFFEID(path))
	}
	callers := []struct {
		name       string
		credential *callerauthtest.Credential
		wantStatus int
		wantBody   string
	}{
		{"no_identity", nil, http.StatusUnauthorized, callerauthtest.UnauthenticatedBody},
		{"bootstrap_issuer", credential("bootstrap", "operator/local"), http.StatusForbidden, callerauthtest.BootstrapIssuerBody},
		{"not_allowed", credential(callerauthtest.RuntimeIssuer, "operator/other"), http.StatusForbidden, "Caller not authorized for this operation"},
	}

	for _, route := range []string{"prepare", "submit"} {
		prepareCalls, submitCalls := 0, 0
		service := fakeLifecycleService{
			prepareResult: admission.PrepareResult{Success: true},
			submitResult:  admission.SubmitResult{Success: true, Submitted: true, RunID: "run-0123456789abcdef", Status: "submitted"},
			prepareCalls:  &prepareCalls,
			submitCalls:   &submitCalls,
		}
		handler := NewServer(service, "bootstrap", []string{"operator/local"}, func() bool { return true }).Handler()
		for _, caller := range callers {
			for _, declared := range []bool{true, false} {
				counted := &countedBody{reader: io.MultiReader(strings.NewReader(document), io.LimitReader(spaces{}, admission.MaxRunRequestBytes+1-int64(len(document))))}
				request := httptest.NewRequest(http.MethodPost, "/v1/executions:"+route, nil)
				request.Body = counted
				request.ContentLength = -1
				if declared {
					request.ContentLength = admission.MaxRunRequestBytes + 1
				}
				ctx, err := callerauthtest.ConnectionContext(request.Context(), caller.credential)
				if err != nil {
					t.Fatalf("%s: %v", caller.name, err)
				}
				request = request.WithContext(ctx)
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, request)
				if response.Code != caller.wantStatus || response.Body.String() != caller.wantBody {
					t.Fatalf("%s, %s, declared %v: a request over MaxRunRequestBytes answered %d %q, want %d %q", route, caller.name, declared, response.Code, response.Body.String(), caller.wantStatus, caller.wantBody)
				}
				if counted.read != 0 {
					t.Fatalf("%s, %s, declared %v: ES read %d bytes of a refused caller's request", route, caller.name, declared, counted.read)
				}
				if prepareCalls+submitCalls != 0 {
					t.Fatalf("%s, %s, declared %v: a refused caller's request reached admission", route, caller.name, declared)
				}
			}
		}
	}
}

// A :prepare or :submit whose body ES cannot read as a request is a refusal,
// and goes into the record of admission decisions through RefuseRequest, with
// its operation and its caller. The server answers with what RefuseRequest
// returns, which is another refusal when the record could not take the entry.
// A caller that ES does not serve leaves nothing there.
func TestARefusalOfAnUnreadableRequestGoesThroughTheRecord(t *testing.T) {
	tooLong := string(bytes.Repeat([]byte{' '}, int(admission.MaxRunRequestBytes)+1))
	unrecorded := &admission.Error{Status: http.StatusServiceUnavailable, Code: "decision_record_unavailable", Message: "not recorded"}
	for _, route := range []string{"prepare", "submit"} {
		for _, test := range []struct {
			name, body string
			status     int
			code       string
			refuseWith *admission.Error
		}{
			{"malformed", `{"schema_version":`, http.StatusBadRequest, "invalid_request", nil},
			{"unknown field", `{"surprise":1}`, http.StatusBadRequest, "invalid_request", nil},
			{"too long", tooLong, http.StatusRequestEntityTooLarge, "request_too_large", nil},
			{"malformed, not recorded", `{"schema_version":`, http.StatusBadRequest, "invalid_request", unrecorded},
			{"too long, not recorded", tooLong, http.StatusRequestEntityTooLarge, "request_too_large", unrecorded},
		} {
			t.Run(route+"/"+test.name, func(t *testing.T) {
				var refusals []fakeRefusal
				calls := 0
				service := fakeLifecycleService{refusals: &refusals, refuseWith: test.refuseWith, prepareCalls: &calls, submitCalls: &calls}
				handler := NewServer(service, "bootstrap", []string{"operator/local"}, func() bool { return true }).Handler()
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, authorizedLifecycleRequestWithBody(http.MethodPost, "/v1/executions:"+route, test.body))
				if len(refusals) != 1 || refusals[0].operation != route || refusals[0].refusal.Status != test.status || refusals[0].refusal.Code != test.code {
					t.Fatalf("the service was handed %+v, want one refusal of %s with %d %s", refusals, route, test.status, test.code)
				}
				if got := admission.AuthenticatedCallerPrincipal(refusals[0].ctx); got != "spiffe://execution.internal/operator/local" {
					t.Fatalf("the refusal names the caller %q", got)
				}
				want := refusals[0].refusal
				if test.refuseWith != nil {
					want = *test.refuseWith
				}
				var answer admission.ErrorResponse
				if err := json.Unmarshal(response.Body.Bytes(), &answer); err != nil || response.Code != want.Status || answer != (admission.ErrorResponse{Error: want.Message, Code: want.Code}) {
					t.Fatalf("answer %d %q (%v), want %+v", response.Code, response.Body.String(), err, want)
				}
				if calls != 0 {
					t.Fatal("an unreadable request reached admission")
				}

				refusals = nil
				response = httptest.NewRecorder()
				handler.ServeHTTP(response, lifecycleRequestWithCallerAndBody(http.MethodPost, "/v1/executions:"+route, "service/other", test.body))
				if response.Code != http.StatusForbidden || len(refusals) != 0 {
					t.Fatalf("a caller ES does not serve: status %d, refusals %+v", response.Code, refusals)
				}
			})
		}
	}
}
