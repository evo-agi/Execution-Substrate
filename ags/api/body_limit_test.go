package api_test

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"execution-substrate/ags/api"
	"execution-substrate/ags/publish"
	arscontract "execution-substrate/ars/contract"
	"execution-substrate/internal/callerauth/callerauthtest"
)

// countedBody counts what AGS reads of a request body.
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

// paddedPublishRequest is a publish request document of exactly size bytes:
// valid JSON, padded with white space after the document's one field.
func paddedPublishRequest(size int64) []byte {
	document := []byte(`{"artifact_payload_b64":""}`)
	return append(document, bytes.Repeat([]byte{' '}, int(size)-len(document))...)
}

// AGS reads a publish request of up to publish.MaxRequestBytes, room for a
// payload of arscontract.MaxBlobBytes in base64 and as much again for the
// rest, and refuses a longer one with 413 request_too_large before the
// publish service sees it: a declared longer body before AGS reads any of it,
// a chunked one as soon as it passes the limit.
func TestAGSPublishRequestIsBoundedByMaxRequestBytes(t *testing.T) {
	if want := int64(base64.StdEncoding.EncodedLen(int(arscontract.MaxBlobBytes))) + arscontract.MaxBlobBytes; publish.MaxRequestBytes != want {
		t.Fatalf("MaxRequestBytes = %d, want the base64 length of MaxBlobBytes plus MaxBlobBytes, %d", publish.MaxRequestBytes, want)
	}

	publisher := &recordingPublisher{}
	handler := api.NewServer(publisher, testBootstrapIssuer, []string{"operator/local"}, func() bool { return true }).Handler()
	state := callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID("operator/local")))
	send := func(body []byte, declared bool) (*httptest.ResponseRecorder, *countedBody) {
		counted := &countedBody{reader: bytes.NewReader(body)}
		request := httptest.NewRequest(http.MethodPost, "/v1/artifacts:publish", nil)
		request.Body = counted
		request.ContentLength = -1
		if declared {
			request.ContentLength = int64(len(body))
		}
		request.TLS = state
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response, counted
	}

	for _, declared := range []bool{true, false} {
		before := publisher.count()
		response, _ := send(paddedPublishRequest(publish.MaxRequestBytes), declared)
		if response.Code != http.StatusOK || publisher.count() != before+1 {
			t.Fatalf("declared %v: a request of exactly MaxRequestBytes answered %d %q", declared, response.Code, response.Body.String())
		}
	}

	wantMessage := fmt.Sprintf("the publish request is longer than the %d bytes AGS reads of one, which leave room for an artifact payload of at most %d bytes; publish a smaller payload", publish.MaxRequestBytes, arscontract.MaxBlobBytes)
	for _, declared := range []bool{true, false} {
		before := publisher.count()
		response, counted := send(paddedPublishRequest(publish.MaxRequestBytes+1), declared)
		var answer api.ErrorResponse
		if err := json.Unmarshal(response.Body.Bytes(), &answer); err != nil {
			t.Fatalf("declared %v: answer %q: %v", declared, response.Body.String(), err)
		}
		if response.Code != http.StatusRequestEntityTooLarge || answer != (api.ErrorResponse{Success: false, Error: wantMessage, Code: "request_too_large"}) {
			t.Fatalf("declared %v: a request one byte over MaxRequestBytes answered %d %+v", declared, response.Code, answer)
		}
		if publisher.count() != before {
			t.Fatalf("declared %v: a refused request reached the publish service", declared)
		}
		if declared && counted.read != 0 {
			t.Fatalf("AGS read %d bytes of a request it refused by its declared length", counted.read)
		}
		if counted.read > publish.MaxRequestBytes+1 {
			t.Fatalf("declared %v: AGS read %d bytes, more than one past MaxRequestBytes", declared, counted.read)
		}
	}

	// A malformed request within the limit is still invalid, not too large.
	response, _ := send([]byte(`{"artifact_payload_b64":`), true)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("a malformed request answered %d %q, want 400", response.Code, response.Body.String())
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

// AGS checks the caller before it reads any of a publish request: a refused
// caller's request one byte over publish.MaxRequestBytes, declared or
// chunked, gets the caller's 401 or 403, with no byte of the body read and
// nothing published, not the 413 that would tell it the limit.
func TestAGSPublishRefusesTheCallerBeforeItReadsTheBody(t *testing.T) {
	publisher := &recordingPublisher{}
	handler := api.NewServer(publisher, testBootstrapIssuer, []string{"operator/local"}, func() bool { return true }).Handler()
	document := `{"artifact_payload_b64":""}`
	callers := []struct {
		name       string
		state      *tls.ConnectionState
		wantStatus int
		wantBody   string
	}{
		{"no_identity", nil, http.StatusUnauthorized, callerauthtest.UnauthenticatedBody},
		{"bootstrap_issuer", callerauthtest.State(callerauthtest.Certificate(t, testBootstrapIssuer, callerauthtest.SPIFFEID("operator/local"))), http.StatusForbidden, callerauthtest.BootstrapIssuerBody},
		{"not_allowed", callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID("operator/other"))), http.StatusForbidden, "Caller not authorized for this operation"},
	}
	for _, caller := range callers {
		for _, declared := range []bool{true, false} {
			counted := &countedBody{reader: io.MultiReader(strings.NewReader(document), io.LimitReader(spaces{}, publish.MaxRequestBytes+1-int64(len(document))))}
			request := httptest.NewRequest(http.MethodPost, "/v1/artifacts:publish", nil)
			request.Body = counted
			request.ContentLength = -1
			if declared {
				request.ContentLength = publish.MaxRequestBytes + 1
			}
			request.TLS = caller.state
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != caller.wantStatus || response.Body.String() != caller.wantBody {
				t.Fatalf("%s, declared %v: a request over MaxRequestBytes answered %d %q, want %d %q", caller.name, declared, response.Code, response.Body.String(), caller.wantStatus, caller.wantBody)
			}
			if counted.read != 0 {
				t.Fatalf("%s, declared %v: AGS read %d bytes of a refused caller's request", caller.name, declared, counted.read)
			}
			if publisher.count() != 0 {
				t.Fatalf("%s, declared %v: a refused caller's request reached the publish service", caller.name, declared)
			}
		}
	}
}
