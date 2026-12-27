package callerauth_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"execution-substrate/internal/callerauth"
)

// moreDataRequest is one request that a moreDataServer is answering.
type moreDataRequest struct {
	path   string
	ctx    context.Context
	answer chan struct{}
}

// moreDataServer serves, over connections ES's server would accept, a handler
// that takes UntilMoreData's context, reads the body, hands both to the test
// and answers 200 with its path once the test says so. It returns the
// requests and a connected client.
func moreDataServer(t *testing.T) (<-chan moreDataRequest, *tls.Conn) {
	t.Helper()
	root := newRootCA(t)
	leaf, leafKey := clientLeaf(t, &root, "spiffe://execution.internal/operator/local")
	serverCert := newServerCertificate(t)
	requests := make(chan moreDataRequest)
	addr, _ := listenerServer(t, serverConfig(serverCert, root), func(server *http.Server) {
		server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, stop := callerauth.UntilMoreData(r)
			defer stop()
			if _, err := io.ReadAll(r.Body); err != nil {
				t.Errorf("%s: read the body: %v", r.URL.Path, err)
			}
			request := moreDataRequest{path: r.URL.Path, ctx: ctx, answer: make(chan struct{})}
			requests <- request
			<-request.answer
			_, _ = io.WriteString(w, r.URL.Path)
		})
	})
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, &tls.Config{
		RootCAs:      serverCert.roots,
		Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.der}, PrivateKey: leafKey}},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return requests, conn
}

func sendText(t *testing.T, conn net.Conn, texts ...string) {
	t.Helper()
	for _, text := range texts {
		if _, err := io.WriteString(conn, text); err != nil {
			t.Fatal(err)
		}
	}
}

func nextRequest(t *testing.T, requests <-chan moreDataRequest, path string) moreDataRequest {
	t.Helper()
	select {
	case request := <-requests:
		if request.path != path {
			t.Fatalf("the server is answering %s, want %s", request.path, path)
		}
		return request
	case <-time.After(20 * time.Second):
		t.Fatalf("the server did not get %s within 20 s", path)
	}
	return moreDataRequest{}
}

func assertEndsWith(t *testing.T, ctx context.Context, want error) {
	t.Helper()
	select {
	case <-ctx.Done():
	case <-time.After(20 * time.Second):
		t.Fatalf("the context did not end within 20 s, want %v", want)
	}
	if cause := context.Cause(ctx); cause != want {
		t.Fatalf("the context ended with %v, want %v", cause, want)
	}
}

func assertGoesOn(t *testing.T, ctx context.Context) {
	t.Helper()
	select {
	case <-ctx.Done():
		t.Fatalf("the context ended with %v", context.Cause(ctx))
	case <-time.After(200 * time.Millisecond):
	}
}

func assertAnswer(t *testing.T, reader *bufio.Reader, want string) {
	t.Helper()
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatalf("read the answer to %s: %v", want, err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK || string(body) != want {
		t.Fatalf("answer %d %q, %v; want 200 %q", response.StatusCode, body, err, want)
	}
}

const (
	postHead = "POST /one HTTP/1.1\r\nHost: es\r\nContent-Length: 4\r\n\r\n"
	postNext = "POST /two HTTP/1.1\r\nHost: es\r\nContent-Length: 4\r\n\r\nbody"
)

// What a caller sends after its request ends the request's context at once,
// also when it stays to read the answer, which it still gets. The connection
// then serves its next request, whose context is its own.
func TestUntilMoreDataEndsWhenTheCallerSendsMore(t *testing.T) {
	requests, conn := moreDataServer(t)
	reader := bufio.NewReader(conn)
	sendText(t, conn, postHead, "body")
	first := nextRequest(t, requests, "/one")
	assertGoesOn(t, first.ctx)
	sendText(t, conn, postNext[:1])
	assertEndsWith(t, first.ctx, callerauth.ErrMoreData)
	close(first.answer)
	assertAnswer(t, reader, "/one")

	sendText(t, conn, postNext[1:])
	second := nextRequest(t, requests, "/two")
	assertGoesOn(t, second.ctx)
	sendText(t, conn, postNext[:1])
	assertEndsWith(t, second.ctx, callerauth.ErrMoreData)
	close(second.answer)
	assertAnswer(t, reader, "/two")
}

// However the body arrives, it is the request, not more.
func TestUntilMoreDataDoesNotEndWithTheBody(t *testing.T) {
	const chunked = "POST /one HTTP/1.1\r\nHost: es\r\nTransfer-Encoding: chunked\r\n\r\n"
	for name, texts := range map[string][]string{
		"with the headers":             {postHead + "body"},
		"in single bytes":              {postHead, "b", "o", "d", "y"},
		"in chunks":                    {chunked, "1\r\nb\r\n", "3\r\nody\r\n", "0\r\n", "\r\n"},
		"in chunks, in single bytes":   {chunked, "1", "\r", "\n", "b", "\r", "\n", "0", "\r", "\n", "\r", "\n"},
		"longer than one read of 4096": {"POST /one HTTP/1.1\r\nHost: es\r\nContent-Length: 4097\r\n\r\n", string(make([]byte, 4096)), "x"},
	} {
		t.Run(name, func(t *testing.T) {
			requests, conn := moreDataServer(t)
			sendText(t, conn, texts...)
			request := nextRequest(t, requests, "/one")
			assertGoesOn(t, request.ctx)
			close(request.answer)
			assertAnswer(t, bufio.NewReader(conn), "/one")
		})
	}
}

// A byte sent together with the end of the body can go unnoticed: Go's HTTP
// server reads the end of a short body through its buffer, and the byte stays
// there. It reads the end of a long body straight from the TLS connection,
// where the byte is then the first thing it finds, and the context ends.
func TestUntilMoreDataCanEndWithAByteSentWithTheBody(t *testing.T) {
	requests, conn := moreDataServer(t)
	sendText(t, conn, "POST /one HTTP/1.1\r\nHost: es\r\nContent-Length: 40000\r\n\r\n"+string(make([]byte, 40000))+"\n")
	request := nextRequest(t, requests, "/one")
	assertEndsWith(t, request.ctx, callerauth.ErrMoreData)
	close(request.answer)
	assertAnswer(t, bufio.NewReader(conn), "/one")
}

// A caller who leaves ends the context, also when it sent a byte too many
// before: with a short body, where Go's HTTP server reads it together with
// the body and goes on watching, or after it.
func TestUntilMoreDataEndsWhenTheCallerLeaves(t *testing.T) {
	for name, test := range map[string]struct {
		texts []string
		want  error
	}{
		"nothing more":              {[]string{postHead, "body"}, context.Canceled},
		"one byte with the body":    {[]string{postHead, "body\n"}, context.Canceled},
		"one byte after the body":   {[]string{postHead, "body", "\n"}, callerauth.ErrMoreData},
		"a request after the body":  {[]string{postHead, "body", postNext}, callerauth.ErrMoreData},
		"one byte after everything": {[]string{postHead + "body", "\n"}, callerauth.ErrMoreData},
	} {
		t.Run(name, func(t *testing.T) {
			requests, conn := moreDataServer(t)
			sendText(t, conn, test.texts...)
			request := nextRequest(t, requests, "/one")
			defer close(request.answer)
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			assertEndsWith(t, request.ctx, test.want)
		})
	}
}

// A request that came over no connection of ConnContext has its own context,
// and stop ends what UntilMoreData returned.
func TestUntilMoreDataOfAnotherConnectionIsTheRequestsContext(t *testing.T) {
	parent, leave := context.WithCancel(t.Context())
	defer leave()
	request := httptest.NewRequestWithContext(parent, http.MethodPost, "/", nil)
	ctx, stop := callerauth.UntilMoreData(request)
	if err := ctx.Err(); err != nil {
		t.Fatal(err)
	}
	stop()
	assertEndsWith(t, ctx, context.Canceled)
	if err := parent.Err(); err != nil {
		t.Fatalf("stop ended the request's own context: %v", err)
	}
	ctx, stop = callerauth.UntilMoreData(request)
	defer stop()
	leave()
	assertEndsWith(t, ctx, context.Canceled)
}
