package api_test

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"execution-substrate/ars/api"
	"execution-substrate/ars/contract"
	"execution-substrate/internal/callerauth/callerauthtest"
)

// recordingStore records the size of every blob ARS hands it to write.
type recordingStore struct {
	countingStore
	written *[]int
}

func (s recordingStore) Write(_ string, data []byte) (bool, error) {
	*s.written = append(*s.written, len(data))
	return true, nil
}

// countedBody counts what ARS reads of a request body.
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

// writerRequest returns a request from AGS's writer identity whose body is
// size bytes of fill and declares that size, or no size (as a chunked body
// does) when declared is false.
func writerRequest(t *testing.T, method, target string, body []byte, declared bool) (*http.Request, *countedBody) {
	t.Helper()
	counted := &countedBody{reader: bytes.NewReader(body)}
	request := httptest.NewRequest(method, target, nil)
	request.Body = counted
	request.ContentLength = -1
	if declared {
		request.ContentLength = int64(len(body))
	}
	request.TLS = callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID("service/artifact-governance")))
	return request, counted
}

// ARS stores a blob of up to contract.MaxBlobBytes and refuses a longer one
// with 413 before it writes anything: a declared longer body before ARS reads
// any of it, a chunked one as soon as it passes the limit.
func TestARSBlobUploadIsBoundedByMaxBlobBytes(t *testing.T) {
	calls := &counter{}
	var written []int
	server := api.NewServer(recordingStore{countingStore{calls}, &written}, countingIndex{calls}, nil, testBootstrapIssuer, func() bool { return true })
	handler := server.Handler()

	for _, declared := range []bool{true, false} {
		written = nil
		request, _ := writerRequest(t, http.MethodPut, "/v1/blobs/"+testDigest, bytes.Repeat([]byte{'x'}, int(contract.MaxBlobBytes)), declared)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusCreated || len(written) != 1 || written[0] != int(contract.MaxBlobBytes) {
			t.Fatalf("declared %v: a blob of exactly MaxBlobBytes answered %d %q and wrote %v", declared, response.Code, response.Body.String(), written)
		}
	}

	for _, declared := range []bool{true, false} {
		written = nil
		request, counted := writerRequest(t, http.MethodPut, "/v1/blobs/"+testDigest, bytes.Repeat([]byte{'x'}, int(contract.MaxBlobBytes)+1), declared)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		var answer contract.BlobErrorResponse
		if err := json.Unmarshal(response.Body.Bytes(), &answer); err != nil {
			t.Fatalf("declared %v: answer %q: %v", declared, response.Body.String(), err)
		}
		if response.Code != http.StatusRequestEntityTooLarge || answer != (contract.BlobErrorResponse{Error: "blob too large", Digest: testDigest}) {
			t.Fatalf("declared %v: a blob one byte over MaxBlobBytes answered %d %+v", declared, response.Code, answer)
		}
		if len(written) != 0 {
			t.Fatalf("declared %v: ARS wrote %v of a blob it refused", declared, written)
		}
		if declared && counted.read != 0 {
			t.Fatalf("ARS read %d bytes of a blob it refused by its declared length", counted.read)
		}
		if counted.read > contract.MaxBlobBytes+1 {
			t.Fatalf("declared %v: ARS read %d bytes, more than one past MaxBlobBytes", declared, counted.read)
		}
	}
	if calls.count() != 0 {
		t.Fatalf("uploads reached the store's other methods or the index %d times", calls.count())
	}
}

// ARS reads a registration request up to contract.MaxBlobBytes as well, and
// refuses a longer one with 413 before it looks at the index.
func TestARSRegistrationRequestIsBoundedByMaxBlobBytes(t *testing.T) {
	calls := &counter{}
	server := api.NewServer(countingStore{calls}, countingIndex{calls}, nil, testBootstrapIssuer, func() bool { return true })
	handler := server.Handler()

	document := `{"discovery_digest":"` + testDigest + `"}`
	padding := strings.Repeat(" ", int(contract.MaxBlobBytes)-len(document))
	request, _ := writerRequest(t, http.MethodPost, "/v1/artifacts:register", []byte(document+padding), true)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code == http.StatusRequestEntityTooLarge || response.Code == http.StatusBadRequest || calls.count() == 0 {
		t.Fatalf("a registration of exactly MaxBlobBytes answered %d %q without reaching the store (%d calls)", response.Code, response.Body.String(), calls.count())
	}

	for _, declared := range []bool{true, false} {
		before := calls.count()
		request, counted := writerRequest(t, http.MethodPost, "/v1/artifacts:register", []byte(document+padding+" "), declared)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		var answer contract.ArtifactErrorResponse
		if err := json.Unmarshal(response.Body.Bytes(), &answer); err != nil {
			t.Fatalf("declared %v: answer %q: %v", declared, response.Body.String(), err)
		}
		if response.Code != http.StatusRequestEntityTooLarge || answer != (contract.ArtifactErrorResponse{Error: "registration request too large"}) {
			t.Fatalf("declared %v: a registration one byte over MaxBlobBytes answered %d %+v", declared, response.Code, answer)
		}
		if calls.count() != before {
			t.Fatalf("declared %v: a refused registration reached the store or index", declared)
		}
		if declared && counted.read != 0 {
			t.Fatalf("ARS read %d bytes of a registration it refused by its declared length", counted.read)
		}
	}
}

// repeated is an endless run of one byte, made as it is read.
type repeated byte

func (b repeated) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(b)
	}
	return len(p), nil
}

// ARS checks the caller before it reads any of a blob upload or a
// registration request: a refused caller's body one byte over
// contract.MaxBlobBytes, declared or chunked, gets the caller's 401 or 403,
// with no byte of it read and nothing reaching the store or the index, not
// the 413 that would tell it the limit. A reader ARS serves is refused too:
// only AGS's writer identity uploads or registers.
func TestARSRefusesTheCallerBeforeItReadsTheBody(t *testing.T) {
	calls := &counter{}
	var written []int
	handler := api.NewServer(recordingStore{countingStore{calls}, &written}, countingIndex{calls}, []string{"operator/local"}, testBootstrapIssuer, func() bool { return true }).Handler()
	document := `{"discovery_digest":"` + testDigest + `"}`
	routes := []struct {
		method, target string
		body           func() io.Reader
	}{
		{http.MethodPut, "/v1/blobs/" + testDigest, func() io.Reader { return io.LimitReader(repeated('x'), contract.MaxBlobBytes+1) }},
		{http.MethodPost, "/v1/artifacts:register", func() io.Reader {
			return io.MultiReader(strings.NewReader(document), io.LimitReader(repeated(' '), contract.MaxBlobBytes+1-int64(len(document))))
		}},
	}
	state := func(issuer, path string) *tls.ConnectionState {
		return callerauthtest.State(callerauthtest.Certificate(t, issuer, callerauthtest.SPIFFEID(path)))
	}
	callers := []struct {
		name       string
		state      *tls.ConnectionState
		wantStatus int
		wantBody   string
	}{
		{"no_identity", nil, http.StatusUnauthorized, callerauthtest.UnauthenticatedBody},
		{"bootstrap_issuer", state(testBootstrapIssuer, "service/artifact-governance"), http.StatusForbidden, callerauthtest.BootstrapIssuerBody},
		{"allowed_reader", state(callerauthtest.RuntimeIssuer, "operator/local"), http.StatusForbidden, "Caller not authorized for this operation"},
		{"not_allowed", state(callerauthtest.RuntimeIssuer, "operator/other"), http.StatusForbidden, "Caller not authorized for this operation"},
	}
	for _, route := range routes {
		for _, caller := range callers {
			for _, declared := range []bool{true, false} {
				counted := &countedBody{reader: route.body()}
				request := httptest.NewRequest(route.method, route.target, nil)
				request.Body = counted
				request.ContentLength = -1
				if declared {
					request.ContentLength = contract.MaxBlobBytes + 1
				}
				request.TLS = caller.state
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, request)
				if response.Code != caller.wantStatus || response.Body.String() != caller.wantBody {
					t.Fatalf("%s %s, %s, declared %v: a body over MaxBlobBytes answered %d %q, want %d %q", route.method, route.target, caller.name, declared, response.Code, response.Body.String(), caller.wantStatus, caller.wantBody)
				}
				if counted.read != 0 {
					t.Fatalf("%s %s, %s, declared %v: ARS read %d bytes of a refused caller's body", route.method, route.target, caller.name, declared, counted.read)
				}
				if len(written) != 0 || calls.count() != 0 {
					t.Fatalf("%s %s, %s, declared %v: a refused caller's body reached the store or the index (wrote %v, %d other calls)", route.method, route.target, caller.name, declared, written, calls.count())
				}
			}
		}
	}
}
