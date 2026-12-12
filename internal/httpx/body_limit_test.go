package httpx

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// countingBody counts what a handler reads of a request body.
type countingBody struct {
	reader io.Reader
	read   int64
}

func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.reader.Read(p)
	b.read += int64(n)
	return n, err
}

func (b *countingBody) Close() error { return nil }

// bodyRequest returns a POST whose body is body and which declares
// contentLength (-1: no length, as a chunked body).
func bodyRequest(body string, contentLength int64) (*http.Request, *countingBody) {
	counted := &countingBody{reader: strings.NewReader(body)}
	request := httptest.NewRequest(http.MethodPost, "/", nil)
	request.Body = counted
	request.ContentLength = contentLength
	return request, counted
}

func TestReadBodyReadsABodyOfExactlyTheLimit(t *testing.T) {
	t.Parallel()

	for _, declared := range []bool{true, false} {
		body := strings.Repeat("x", 64)
		length := int64(-1)
		if declared {
			length = int64(len(body))
		}
		request, _ := bodyRequest(body, length)
		data, err := ReadBody(httptest.NewRecorder(), request, 64)
		if err != nil || string(data) != body {
			t.Fatalf("declared length %v: ReadBody = %q, %v; want the whole body", declared, data, err)
		}
	}
}

// A request that declares a body longer than the limit is refused before
// any of it is read.
func TestReadBodyRefusesADeclaredLongerBodyBeforeReadingIt(t *testing.T) {
	t.Parallel()

	request, counted := bodyRequest(strings.Repeat("x", 65), 65)
	data, err := ReadBody(httptest.NewRecorder(), request, 64)
	if !BodyTooLarge(err) || data != nil {
		t.Fatalf("ReadBody = %q, %v; want a too-large refusal", data, err)
	}
	var tooLarge *http.MaxBytesError
	if !errors.As(err, &tooLarge) || tooLarge.Limit != 64 {
		t.Fatalf("refusal %v does not name the limit 64", err)
	}
	if counted.read != 0 {
		t.Fatalf("ReadBody read %d bytes of a body it refused by its declared length", counted.read)
	}
}

// A body that declares no length, or a shorter one than it has, is refused
// as soon as it passes the limit, having read at most one byte past it.
func TestReadBodyRefusesALongerBodyWithoutADeclaredLengthOnceItPassesTheLimit(t *testing.T) {
	t.Parallel()

	for _, length := range []int64{-1, 10} {
		request, counted := bodyRequest(strings.Repeat("x", 1<<20), length)
		data, err := ReadBody(httptest.NewRecorder(), request, 64)
		if !BodyTooLarge(err) {
			t.Fatalf("declared %d: ReadBody = %d bytes, %v; want a too-large refusal", length, len(data), err)
		}
		if counted.read > 65 {
			t.Fatalf("declared %d: ReadBody read %d bytes of a body limited to 64", length, counted.read)
		}
	}
}

func TestDecodeStrictJSONBodyIsBoundedLikeReadBody(t *testing.T) {
	t.Parallel()

	var target struct {
		Name string `json:"name"`
	}
	document := `{"name":"ok"}`

	request, _ := bodyRequest(document, int64(len(document)))
	if err := DecodeStrictJSONBody(httptest.NewRecorder(), request, int64(len(document)), &target); err != nil || target.Name != "ok" {
		t.Fatalf("a document of exactly the limit: %v, %+v", err, target)
	}

	request, counted := bodyRequest(document, int64(len(document)))
	err := DecodeStrictJSONBody(httptest.NewRecorder(), request, int64(len(document))-1, &target)
	if !BodyTooLarge(err) || counted.read != 0 {
		t.Fatalf("a declared body one byte over the limit: %v after reading %d bytes", err, counted.read)
	}

	// The limit cuts the document: the decoder sees the refusal, not
	// malformed JSON.
	request, _ = bodyRequest(`{"name":"`+strings.Repeat("x", 1<<20)+`"}`, -1)
	if err := DecodeStrictJSONBody(httptest.NewRecorder(), request, 64, &target); !BodyTooLarge(err) {
		t.Fatalf("a document cut by the limit: %v, want a too-large refusal", err)
	}

	// A complete document followed by more than the limit allows is too long,
	// not trailing data.
	request, _ = bodyRequest(document+strings.Repeat(" ", 1<<20), -1)
	if err := DecodeStrictJSONBody(httptest.NewRecorder(), request, 64, &target); !BodyTooLarge(err) {
		t.Fatalf("a document with trailing bytes past the limit: %v, want a too-large refusal", err)
	}

	// Within the limit, malformed JSON and trailing data stay what they are:
	// trailing data, a document or not, is reported as trailing data.
	for _, body := range []string{`{"name":`, `{"other":1}`} {
		request, _ = bodyRequest(body, -1)
		err := DecodeStrictJSONBody(httptest.NewRecorder(), request, 64, &target)
		if err == nil || BodyTooLarge(err) {
			t.Fatalf("%q: %v, want a decode error that is not a too-large refusal", body, err)
		}
	}
	for _, body := range []string{`{"name":"ok"}{}`, `{"name":"ok"} x`} {
		request, _ = bodyRequest(body, -1)
		err := DecodeStrictJSONBody(httptest.NewRecorder(), request, 64, &target)
		if err == nil || err.Error() != "trailing data after first JSON document" {
			t.Fatalf("%q: %v, want the trailing data error", body, err)
		}
	}
}

func TestBodyTooLargeIsOnlyTheLimitsRefusal(t *testing.T) {
	t.Parallel()

	for _, err := range []error{nil, io.ErrUnexpectedEOF, errors.New("http: request body too large")} {
		if BodyTooLarge(err) {
			t.Fatalf("BodyTooLarge(%v) = true", err)
		}
	}
	_, err := io.ReadAll(http.MaxBytesReader(httptest.NewRecorder(), io.NopCloser(bytes.NewReader(make([]byte, 2))), 1))
	if !BodyTooLarge(err) {
		t.Fatalf("BodyTooLarge(%v) = false for http.MaxBytesReader's refusal", err)
	}
}

// readCountingListener counts the bytes the server reads from its
// connections.
type readCountingListener struct {
	net.Listener
	read *atomic.Int64
}

func (l readCountingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return readCountingConn{Conn: conn, read: l.read}, nil
}

type readCountingConn struct {
	net.Conn
	read *atomic.Int64
}

func (c readCountingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read.Add(int64(n))
	return n, err
}

// wrappedWriter wraps the server's ResponseWriter as the services' request
// logging does, which hides it from http.MaxBytesReader.
type wrappedWriter struct {
	http.ResponseWriter
}

// Over a real connection, as the services serve it (behind a wrapped
// ResponseWriter), a client that sends a body longer than the limit gets the
// handler's answer rather than an error from a connection the server stopped
// reading, both for a body that declares its length and for a chunked one.
// What the server reads of a refused body stays bounded: the handler reads
// at most one byte past the limit, and net/http (Go 1.26) reads no more of a
// declared body that has more than 256 KiB left, and otherwise at most
// 256 KiB and one byte more as it writes the answer and 256 KiB more as it
// finishes the request, and then closes the connection.
func TestARefusedBodyGetsItsAnswerAndTheServerReadsABoundedPartOfIt(t *testing.T) {
	t.Parallel()

	const (
		limit = 64 << 10
		// What net/http reads of a refused chunked body after the handler
		// (twice its maxPostHandlerReadBytes, and one byte), and room for
		// the request line, headers, chunk framing and the server's 4 KiB
		// read buffer.
		afterHandler = 2*(256<<10) + 1
		slack        = 16 << 10
	)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w = wrappedWriter{ResponseWriter: w}
		if _, err := ReadBody(w, r, limit); BodyTooLarge(err) {
			WriteText(w, http.StatusRequestEntityTooLarge, "too large")
			return
		}
		WriteText(w, http.StatusOK, "read")
	}))
	var read atomic.Int64
	server.Listener = readCountingListener{Listener: server.Listener, read: &read}
	server.Start()
	t.Cleanup(server.Close)

	for _, tc := range []struct {
		name    string
		size    int
		chunked bool
		status  int
		maxRead int64
	}{
		{"declared at the limit", limit, false, http.StatusOK, limit + slack},
		{"chunked at the limit", limit, true, http.StatusOK, limit + slack},
		{"declared one byte over the limit", limit + 1, false, http.StatusRequestEntityTooLarge, limit + 1 + slack},
		{"chunked one byte over the limit", limit + 1, true, http.StatusRequestEntityTooLarge, limit + 1 + slack},
		{"declared far over the limit", 64 << 20, false, http.StatusRequestEntityTooLarge, slack},
		{"chunked far over the limit", 64 << 20, true, http.StatusRequestEntityTooLarge, limit + 1 + afterHandler + slack},
	} {
		var body io.Reader = bytes.NewReader(make([]byte, tc.size))
		if tc.chunked {
			body = io.MultiReader(body) // hides the length, so the client sends it chunked
		}
		request, err := http.NewRequest(http.MethodPut, server.URL, body)
		if err != nil {
			t.Fatal(err)
		}
		before := read.Load()
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		answer, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != tc.status {
			t.Fatalf("%s: %d %q, want %d", tc.name, response.StatusCode, answer, tc.status)
		}
		if tc.chunked != (request.ContentLength <= 0) {
			t.Fatalf("%s: request sent with length %d", tc.name, request.ContentLength)
		}
		if got := read.Load() - before; got > tc.maxRead {
			t.Fatalf("%s: the server read %d bytes of the request, want at most %d", tc.name, got, tc.maxRead)
		}
	}
}
