package httpx

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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
	wrapped := fmt.Errorf("reading body: %w", &http.MaxBytesError{Limit: 1})
	if !BodyTooLarge(wrapped) {
		t.Fatalf("BodyTooLarge(%v) = false for a wrapped refusal", wrapped)
	}
}

// countingListener hands each connection it accepts to the test, which
// counts the bytes the server reads from it and sees when the server closes
// it.
type countingListener struct {
	net.Listener
	accepted chan *countingConn
}

func (l countingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	counted := &countingConn{Conn: conn, closed: make(chan struct{})}
	select {
	case l.accepted <- counted:
	default:
	}
	return counted, nil
}

type countingConn struct {
	net.Conn
	read   atomic.Int64
	once   sync.Once
	closed chan struct{}
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read.Add(int64(n))
	return n, err
}

func (c *countingConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// CloseWrite lets net/http half-close the connection before it closes it, as
// it does on the services' own connections.
func (c *countingConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return nil
}

// wrappedWriter wraps the server's ResponseWriter as the services' request
// logging does, which hides it from http.MaxBytesReader.
type wrappedWriter struct {
	http.ResponseWriter
}

// refuseHeader makes the test's handler refuse the request before it reads
// any of the body, as a service refuses a caller it does not allow.
const refuseHeader = "Refuse-Caller"

// sendUntilRefused sends a PUT with a body of size bytes on a new
// connection to addr, declaring its length or chunked, and refused by the
// handler before it reads the body when refuse is true, and keeps sending
// until the body ends or the server stops taking it. It returns the answer's
// status and the server's side of the connection, once the server has read
// all it will: when closes is true, after the server closed the connection
// on its own while the client was still sending; otherwise after the client
// closed it.
func sendUntilRefused(t *testing.T, addr string, accepted chan *countingConn, size int, chunked, refuse, closes bool) (int, *countingConn) {
	t.Helper()
	for len(accepted) > 0 {
		<-accepted
	}
	client, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var server *countingConn
	select {
	case server = <-accepted:
	case <-time.After(10 * time.Second):
		t.Fatal("the server did not accept the connection")
	}

	sent := make(chan struct{})
	go func() {
		defer close(sent)
		head := "PUT / HTTP/1.1\r\nHost: test\r\n"
		if refuse {
			head += refuseHeader + ": yes\r\n"
		}
		if chunked {
			head += "Transfer-Encoding: chunked\r\n\r\n"
		} else {
			head += fmt.Sprintf("Content-Length: %d\r\n\r\n", size)
		}
		if _, err := io.WriteString(client, head); err != nil {
			return
		}
		piece := make([]byte, 32<<10)
		for left := size; left > 0; left -= len(piece) {
			if left < len(piece) {
				piece = piece[:left]
			}
			out := piece
			if chunked {
				out = append([]byte(fmt.Sprintf("%x\r\n", len(piece))), append(piece, "\r\n"...)...)
			}
			if _, err := client.Write(out); err != nil {
				return
			}
		}
		if chunked {
			_, _ = io.WriteString(client, "0\r\n\r\n")
		}
	}()

	response, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if closes {
		select {
		case <-server.closed:
		case <-time.After(10 * time.Second):
			t.Fatalf("the server answered %d and kept the connection open while the client was still sending", response.StatusCode)
		}
	}
	client.Close()
	<-sent
	select {
	case <-server.closed:
	case <-time.After(10 * time.Second):
		t.Fatal("the server did not close the connection after the client did")
	}
	return response.StatusCode, server
}

// Over a real connection, as the services serve it (behind a wrapped
// ResponseWriter), a client that sends a body longer than the limit gets the
// handler's answer rather than an error from a connection the server stopped
// reading, both for a body that declares its length and for a chunked one.
// What the server reads of a refused body stays bounded: the handler reads
// at most one byte past the limit, and net/http reads no more of a declared
// body that has more than 256 KiB left, and otherwise at most 256 KiB and one
// byte more as it writes the answer and, in Go 1.26.5, 256 KiB more as it
// finishes the request (Go 1.26.12 reads nothing more then), and then closes
// the connection. The bound is the larger, Go 1.26.5's. A handler that
// refuses the request before it reads any of the body, as a service refuses
// a caller, gets the same bound from net/http, which then also reads all of
// a declared body under 256 KiB. The client keeps sending until the server
// closes the connection, so a server that read on would be counted.
func TestARefusedBodyGetsItsAnswerAndTheServerReadsABoundedPartOfIt(t *testing.T) {
	t.Parallel()

	const (
		limit = 64 << 10
		// The most net/http reads of a refused chunked body after the
		// handler (twice its maxPostHandlerReadBytes, and one byte), and room for
		// the request line, headers, chunk framing and the server's 4 KiB
		// read buffer.
		afterHandler = 2*(256<<10) + 1
		slack        = 16 << 10
	)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(refuseHeader) != "" {
			WriteText(wrappedWriter{ResponseWriter: w}, http.StatusForbidden, "refused")
			return
		}
		w = wrappedWriter{ResponseWriter: w}
		if _, err := ReadBody(w, r, limit); BodyTooLarge(err) {
			WriteText(w, http.StatusRequestEntityTooLarge, "too large")
			return
		}
		WriteText(w, http.StatusOK, "read")
	}))
	accepted := make(chan *countingConn, 16)
	server.Listener = countingListener{Listener: server.Listener, accepted: accepted}
	server.Start()
	t.Cleanup(server.Close)

	for _, tc := range []struct {
		name    string
		size    int
		chunked bool
		status  int
		maxRead int64
		refuse  bool
		closes  bool
	}{
		{"declared at the limit", limit, false, http.StatusOK, limit + slack, false, false},
		{"chunked at the limit", limit, true, http.StatusOK, limit + slack, false, false},
		{"declared one byte over the limit", limit + 1, false, http.StatusRequestEntityTooLarge, limit + 1 + slack, false, false},
		{"chunked one byte over the limit", limit + 1, true, http.StatusRequestEntityTooLarge, limit + 1 + slack, false, false},
		{"declared far over the limit", 64 << 20, false, http.StatusRequestEntityTooLarge, slack, false, true},
		{"chunked far over the limit", 64 << 20, true, http.StatusRequestEntityTooLarge, limit + 1 + afterHandler + slack, false, true},
		// A refused caller: the handler reads none of the body, and
		// net/http reads all of a declared body under 256 KiB, none of a
		// longer one, and of a chunked one the same as after a size
		// refusal.
		{"refused caller, declared under 256 KiB", 100 << 10, false, http.StatusForbidden, 100<<10 + slack, true, false},
		{"refused caller, declared far over", 64 << 20, false, http.StatusForbidden, slack, true, true},
		{"refused caller, chunked far over", 64 << 20, true, http.StatusForbidden, afterHandler + slack, true, true},
	} {
		// Go's own client gets the answer.
		var body io.Reader = bytes.NewReader(make([]byte, tc.size))
		if tc.chunked {
			body = io.MultiReader(body) // hides the length, so the client sends it chunked
		}
		request, err := http.NewRequest(http.MethodPut, server.URL, body)
		if err != nil {
			t.Fatal(err)
		}
		if tc.refuse {
			request.Header.Set(refuseHeader, "yes")
		}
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

		// A client that keeps sending: what the server reads in all.
		status, conn := sendUntilRefused(t, server.Listener.Addr().String(), accepted, tc.size, tc.chunked, tc.refuse, tc.closes)
		if status != tc.status {
			t.Fatalf("%s: a client that keeps sending got %d, want %d", tc.name, status, tc.status)
		}
		got := conn.read.Load()
		if got > tc.maxRead {
			t.Fatalf("%s: the server read %d bytes of the request, want at most %d", tc.name, got, tc.maxRead)
		}
		t.Logf("%s: the server read %d bytes of the request (at most %d)", tc.name, got, tc.maxRead)
	}
}
