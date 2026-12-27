package callerauth_test

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"execution-substrate/internal/callerauth"
)

// listenerServer serves, through callerauth.NewListener with config and
// callerauth.ConnContext as ES does, a handler that answers 200 with the
// caller AuthenticateConnection reads. timeouts, when not nil, sets the
// server's timeouts before NewListener. It returns the address, and the
// server's error log.
func listenerServer(t *testing.T, config *tls.Config, timeouts func(*http.Server)) (string, *lockedBuffer) {
	t.Helper()
	inner := tcpListener(t)
	logged := &lockedBuffer{}
	auth := callerauth.NewAuthenticator("callerauth-listener-bootstrap")
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if caller, ok := auth.AuthenticateConnection(w, r); ok {
				io.WriteString(w, caller.ID().String())
			}
		}),
		ConnContext: callerauth.ConnContext,
		ErrorLog:    log.New(logged, "es-http: ", 0),
	}
	if timeouts != nil {
		timeouts(server)
	}
	listener, err := callerauth.NewListener(inner, config, server)
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })
	return inner.Addr().String(), logged
}

// clientLeaf issues a client certificate for id from ca.
func clientLeaf(t *testing.T, ca *testCA, id string) (testCA, *ecdsa.PrivateKey) {
	t.Helper()
	key := newTestKey(t)
	return issue(t, &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "callerauth-listener-leaf"},
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:                  []*url.URL{mustURL(t, id)},
	}, key, ca), key
}

// serverConfig is a configuration ES's server setup could write: it
// requires and verifies a client certificate from root.
func serverConfig(serverCert serverCertificate, root testCA) *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(root.cert)
	return &tls.Config{
		Certificates: []tls.Certificate{serverCert.pair},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS12,
	}
}

// No connection that NewListener accepted resumes a TLS session, whatever
// the configuration says about tickets: a resumed connection's verified
// chains come from the ticket, which Go re-checks only for validity and,
// on Linux, for ending in a trusted CA, not for signatures, so a session a
// stored or leaked ticket key opens could name any caller (audit 35,
// R35-1). A client that keeps sessions makes three connections, over TLS
// 1.2 and 1.3, to a server whose configuration turns tickets on with a
// fixed key; each connection is a full handshake and reads the client's
// own caller.
func TestNewListenerNeverResumesASession(t *testing.T) {
	root := newRootCA(t)
	leaf, leafKey := clientLeaf(t, &root, "spiffe://execution.internal/operator/local")
	serverCert := newServerCertificate(t)
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		for name, tickets := range map[string]func(*tls.Config){
			"SessionTicketKey":     func(c *tls.Config) { c.SessionTicketKey = [32]byte{1, 2, 3} },
			"SetSessionTicketKeys": func(c *tls.Config) { c.SetSessionTicketKeys([][32]byte{{4, 5, 6}}) },
		} {
			t.Run(tls.VersionName(version)+"/"+name, func(t *testing.T) {
				config := serverConfig(serverCert, root)
				config.SessionTicketsDisabled = false
				tickets(config)
				addr, _ := listenerServer(t, config, nil)
				client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
					TLSClientConfig: &tls.Config{
						RootCAs:            serverCert.roots,
						Certificates:       []tls.Certificate{{Certificate: [][]byte{leaf.der}, PrivateKey: leafKey}},
						MinVersion:         version,
						MaxVersion:         version,
						ClientSessionCache: tls.NewLRUClientSessionCache(4),
					},
					DisableKeepAlives: true,
				}}
				defer client.CloseIdleConnections()
				for i := 0; i < 3; i++ {
					response, err := client.Get("https://" + addr + "/")
					if err != nil {
						t.Fatalf("connection %d: %v", i, err)
					}
					body, _ := io.ReadAll(response.Body)
					response.Body.Close()
					if response.TLS.DidResume {
						t.Fatalf("connection %d resumed a TLS session", i)
					}
					if response.StatusCode != http.StatusOK || string(body) != "spiffe://execution.internal/operator/local" {
						t.Fatalf("connection %d: %d %q, want 200 with the client's own caller", i, response.StatusCode, body)
					}
				}
			})
		}
	}
}

// NewListener keeps its own copy of the CA pool that config.ClientCAs
// names: a CA added to that pool after NewListener returned is not trusted
// by the listener, so its client gets no connection (audit 35, O35-1).
func TestNewListenerKeepsItsOwnCopyOfTheClientCAs(t *testing.T) {
	root := newRootCA(t)
	other := issue(t, &x509.Certificate{
		SerialNumber:          big.NewInt(5),
		Subject:               pkix.Name{CommonName: "callerauth-listener-other-ca"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, newTestKey(t), nil)
	leaf, leafKey := clientLeaf(t, &other, "spiffe://execution.internal/operator/local")
	serverCert := newServerCertificate(t)
	config := serverConfig(serverCert, root)
	pool := config.ClientCAs
	addr, _ := listenerServer(t, config, nil)
	pool.AddCert(other.cert)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs:      serverCert.roots,
		Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.der}, PrivateKey: leafKey}},
		MinVersion:   tls.VersionTLS12,
	}}}
	defer client.CloseIdleConnections()
	response, err := client.Get("https://" + addr + "/")
	if err == nil {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("a client of a CA added to the pool after NewListener got %d %q", response.StatusCode, body)
	}
}

// A handshake NewListener's connection refuses is logged to the ErrorLog of
// the server it was given, and a client that sends plain HTTP gets a 400
// response, as Go's HTTP server does for the TLS handshakes it runs itself
// (audit 35, O35-3 and R34-1).
func TestNewListenerLogsARefusedHandshake(t *testing.T) {
	root := newRootCA(t)
	serverCert := newServerCertificate(t)
	t.Run("no client certificate", func(t *testing.T) {
		addr, logged := listenerServer(t, serverConfig(serverCert, root), nil)
		client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: serverCert.roots, MinVersion: tls.VersionTLS12}}}
		defer client.CloseIdleConnections()
		if response, err := client.Get("https://" + addr + "/"); err == nil {
			response.Body.Close()
			t.Fatalf("a client without a certificate got %d", response.StatusCode)
		}
		logged.waitFor(t, "es-http: http: TLS handshake error from 127.0.0.1:")
	})
	t.Run("plain HTTP", func(t *testing.T) {
		addr, logged := listenerServer(t, serverConfig(serverCert, root), nil)
		conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: es\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		status, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if status != "HTTP/1.0 400 Bad Request\r\n" {
			t.Fatalf("plain HTTP got %q, want a 400 status line", status)
		}
		logged.waitFor(t, "client sent an HTTP request to an HTTPS server")
		logged.waitFor(t, "es-http: http: TLS handshake error from "+conn.LocalAddr().String()+":")
	})
	t.Run("plain HTTP on the connection itself", func(t *testing.T) {
		logged := &lockedBuffer{}
		listener, err := callerauth.NewListener(tcpListener(t), serverConfig(serverCert, root), &http.Server{ErrorLog: log.New(logged, "", 0)})
		if err != nil {
			t.Fatal(err)
		}
		conn, client := acceptOne(t, listener)
		client.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.WriteString(client, "GET / HTTP/1.1\r\nHost: es\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Read(make([]byte, 1)); err == nil {
			t.Fatal("the connection read a plain HTTP request as TLS")
		}
		// The connection itself answers and closes, as Go's HTTP server
		// does, without waiting for its user to close it.
		response, err := io.ReadAll(client)
		if err != nil || string(response) != "HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n" {
			t.Fatalf("a plain HTTP client read %q, %v, want the 400 response and the end of the connection", response, err)
		}
		logged.waitFor(t, "http: TLS handshake error from 127.0.0.1:")
	})
}

// A handshake on a connection NewListener accepted must end within the
// smallest positive of the server's ReadHeaderTimeout, ReadTimeout and
// WriteTimeout, as Go's HTTP server bounds the handshakes it runs itself
// (audit 35, R34-1): a client that connects and sends nothing is cut off
// then, and the refusal is logged. Nothing else sets a deadline on these
// connections, so only the listener's bound ends the handshake.
func TestNewListenerBoundsAHandshakeByTheServersTimeouts(t *testing.T) {
	for name, server := range map[string]*http.Server{
		"ReadHeaderTimeout":          {ReadHeaderTimeout: time.Second, ReadTimeout: time.Hour, WriteTimeout: time.Hour},
		"ReadTimeout":                {ReadHeaderTimeout: time.Hour, ReadTimeout: time.Second, WriteTimeout: time.Hour},
		"WriteTimeout":               {ReadHeaderTimeout: time.Hour, ReadTimeout: time.Hour, WriteTimeout: time.Second},
		"only the positive timeouts": {ReadHeaderTimeout: -time.Second, WriteTimeout: time.Second},
		"ReadHeaderTimeout alone":    {ReadHeaderTimeout: time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			logged := &lockedBuffer{}
			server.ErrorLog = log.New(logged, "", 0)
			listener, err := callerauth.NewListener(tcpListener(t), &tls.Config{ClientCAs: x509.NewCertPool()}, server)
			if err != nil {
				t.Fatal(err)
			}
			conn, _ := acceptOne(t, listener)
			start := time.Now()
			done := make(chan error, 1)
			go func() { _, err := conn.Read(make([]byte, 1)); done <- err }()
			select {
			case err := <-done:
				if elapsed := time.Since(start); elapsed < 900*time.Millisecond {
					t.Errorf("the handshake ended after %v, before the one-second bound", elapsed)
				}
				if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
					t.Errorf("the handshake of a silent client ended with %v, want a timeout", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("the handshake of a silent client was not cut off at the one-second bound")
			}
			logged.waitFor(t, "http: TLS handshake error from 127.0.0.1:")
		})
	}
}

func TestNewListenerAConnectionDeadlineAfterTheBoundDoesNotExtendTheHandshake(t *testing.T) {
	logged := &lockedBuffer{}
	listener, err := callerauth.NewListener(tcpListener(t), &tls.Config{ClientCAs: x509.NewCertPool()}, &http.Server{WriteTimeout: time.Second, ErrorLog: log.New(logged, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	conn, _ := acceptOne(t, listener)
	if err := conn.SetDeadline(time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	done := make(chan error, 1)
	go func() { _, err := conn.Read(make([]byte, 1)); done <- err }()
	select {
	case err := <-done:
		if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
			t.Errorf("the handshake of a silent client ended with %v, want a timeout", err)
		}
		if elapsed := time.Since(start); elapsed < 900*time.Millisecond || elapsed > 3*time.Second {
			t.Errorf("the handshake ended after %v, want the one-second server bound, not the hour-long connection deadline", elapsed)
		}
	case <-time.After(3 * time.Second):
		conn.Close()
		t.Fatal("a connection deadline after the server's bound extended the handshake")
	}
	logged.waitFor(t, "http: TLS handshake error from 127.0.0.1:")
}

// After a bounded handshake, the deadlines set on the connection before it
// apply again, as Go's HTTP server restores them after the handshakes it
// runs itself; behind Go's HTTP server, the deadline set before the
// handshake is the read deadline of the first request. A client that waits
// past the bound after its handshake can still send, and be sent, data,
// and a read past the deadline set before the handshake times out.
func TestNewListenerRestoresTheConnectionsDeadlinesAfterAHandshake(t *testing.T) {
	serverCert := newServerCertificate(t)
	config := &tls.Config{Certificates: []tls.Certificate{serverCert.pair}, ClientCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS12}
	listener, err := callerauth.NewListener(tcpListener(t), config, &http.Server{WriteTimeout: time.Second, ErrorLog: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	conn, clientConn := acceptOne(t, listener)
	deadline := time.Now().Add(4 * time.Second)
	if err := conn.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetWriteDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	read := make(chan error, 1)
	go func() {
		b := make([]byte, 1)
		_, err := io.ReadFull(conn, b)
		if err == nil && b[0] != 'x' {
			err = errors.New("read " + string(b))
		}
		read <- err
	}()
	client := tls.Client(clientConn, &tls.Config{RootCAs: serverCert.roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12})
	client.SetDeadline(time.Now().Add(10 * time.Second))
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second)
	if _, err := client.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := <-read; err != nil {
		t.Fatalf("a read two seconds after the handshake, past its one-second bound: %v", err)
	}
	if _, err := conn.Write([]byte("y")); err != nil {
		t.Fatalf("a write two seconds after the handshake, past its one-second bound: %v", err)
	}
	b := make([]byte, 1)
	if _, err := io.ReadFull(client, b); err != nil || b[0] != 'y' {
		t.Fatalf("the client read %q, %v, want \"y\"", b, err)
	}
	go func() { _, err := conn.Read(make([]byte, 1)); read <- err }()
	select {
	case err := <-read:
		if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
			t.Errorf("a read with nothing to read ended with %v, want a timeout", err)
		}
		if time.Now().Before(deadline) {
			t.Errorf("a read with nothing to read ended before the deadline set before the handshake")
		}
	case <-time.After(6 * time.Second):
		t.Fatal("a read past the deadline set before the handshake did not time out")
	}
}

// Behind Go's HTTP server, with ES's kind of timeouts (a read timeout and
// a write timeout, no ReadHeaderTimeout), a client that connects and sends
// nothing is cut off at the smaller of the two, as Go's HTTP server does
// with a *tls.Conn; a client that completes its handshake and then sends
// nothing is cut off at the read timeout; and a client that completes its
// handshake and then waits past the handshake's bound still gets its
// answer.
func TestNewListenerBoundsTheHandshakeBehindGosHTTPServer(t *testing.T) {
	root := newRootCA(t)
	leaf, leafKey := clientLeaf(t, &root, "spiffe://execution.internal/operator/local")
	serverCert := newServerCertificate(t)
	timeouts := func(s *http.Server) { s.ReadTimeout, s.WriteTimeout = 4*time.Second, time.Second }
	t.Run("a silent client", func(t *testing.T) {
		t.Parallel()
		addr, logged := listenerServer(t, serverConfig(serverCert, root), timeouts)
		conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		start := time.Now()
		if _, err := conn.Read(make([]byte, 1)); err == nil {
			t.Fatal("a silent client read data")
		}
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("a silent client was cut off after %v, want the one-second write timeout, not the four-second read timeout", elapsed)
		}
		logged.waitFor(t, "es-http: http: TLS handshake error from 127.0.0.1:")
	})
	t.Run("a client that completes its handshake and sends nothing", func(t *testing.T) {
		t.Parallel()
		addr, _ := listenerServer(t, serverConfig(serverCert, root), timeouts)
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, &tls.Config{
			RootCAs:      serverCert.roots,
			Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.der}, PrivateKey: leafKey}},
			MinVersion:   tls.VersionTLS12,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		start := time.Now()
		conn.SetDeadline(start.Add(10 * time.Second))
		_, err = conn.Read(make([]byte, 1))
		if ne, ok := err.(net.Error); err == nil || ok && ne.Timeout() {
			t.Fatalf("a client that sent no request after its handshake read %v, want the server to end the connection at its read timeout", err)
		}
		if elapsed := time.Since(start); elapsed < 2500*time.Millisecond {
			t.Fatalf("a client that sent no request after its handshake was cut off after %v, want the four-second read timeout, not the handshake's one-second bound", elapsed)
		}
	})
	t.Run("a client that waits after its handshake", func(t *testing.T) {
		t.Parallel()
		addr, _ := listenerServer(t, serverConfig(serverCert, root), timeouts)
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, &tls.Config{
			RootCAs:      serverCert.roots,
			Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.der}, PrivateKey: leafKey}},
			MinVersion:   tls.VersionTLS12,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		time.Sleep(2 * time.Second)
		if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: es\r\nConnection: close\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		response, err := io.ReadAll(conn)
		if !strings.HasPrefix(string(response), "HTTP/1.1 200 OK\r\n") || !strings.HasSuffix(string(response), "spiffe://execution.internal/operator/local") {
			t.Fatalf("a request two seconds after the handshake got %q, %v, want 200 with the client's own caller", response, err)
		}
	})
}

// One refused handshake leaves exactly one line in the server's error log,
// however often the connection is read or written afterwards: Go's HTTP
// server logs a failed handshake once, and reads and writes the connection
// again after its first read failed (audit 37, R37-1).
func TestNewListenerLogsARefusedHandshakeExactlyOnce(t *testing.T) {
	root := newRootCA(t)
	serverCert := newServerCertificate(t)
	logged := &lockedBuffer{}
	listener, err := callerauth.NewListener(tcpListener(t), serverConfig(serverCert, root), &http.Server{ErrorLog: log.New(logged, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	conn, clientConn := acceptOne(t, listener)
	go func() {
		client := tls.Client(clientConn, &tls.Config{ServerName: "127.0.0.1", InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
		client.SetDeadline(time.Now().Add(10 * time.Second))
		client.Handshake()
		client.Read(make([]byte, 1))
	}()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	for i := 0; i < 2; i++ {
		if _, err := conn.Read(make([]byte, 1)); err == nil {
			t.Fatal("a client without a certificate was read")
		}
	}
	if _, err := conn.Write([]byte("x")); err == nil {
		t.Fatal("a refused connection was written")
	}
	// The connection logs before its first read returns.
	if got := strings.Count(logged.String(), "http: TLS handshake error from"); got != 1 {
		t.Fatalf("%d log lines for one refused handshake, want exactly 1:\n%s", got, logged.String())
	}
}

// A connection whose first call is a Write handshakes within the same bound,
// and logs the same refusal, as one whose first call is a Read (audit 37,
// R37-1).
func TestNewListenerBoundsAHandshakeThatStartsWithAWrite(t *testing.T) {
	logged := &lockedBuffer{}
	listener, err := callerauth.NewListener(tcpListener(t), &tls.Config{ClientCAs: x509.NewCertPool()}, &http.Server{WriteTimeout: time.Second, ErrorLog: log.New(logged, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	conn, _ := acceptOne(t, listener)
	start := time.Now()
	done := make(chan error, 1)
	go func() { _, err := conn.Write([]byte("x")); done <- err }()
	select {
	case err := <-done:
		if elapsed := time.Since(start); elapsed < 900*time.Millisecond {
			t.Errorf("the handshake ended after %v, before the one-second bound", elapsed)
		}
		if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
			t.Errorf("a write to a silent client ended with %v, want a timeout", err)
		}
	case <-time.After(3 * time.Second):
		conn.Close()
		t.Fatal("a write before any read started a handshake that the server's bound did not end")
	}
	logged.waitFor(t, "http: TLS handshake error from")
}

// oneConnListener hands out the connections sent on conns until it is
// closed.
type oneConnListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *oneConnListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *oneConnListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }

// deafConn never reads what its peer writes.
type deafConn struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (c *deafConn) Read([]byte) (int, error) { <-c.closed; return 0, io.EOF }
func (c *deafConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// The bound covers the handshake's writes too: a client that sends its hello
// and then reads nothing leaves the server's first flight unwritten (a pipe
// has no buffer), and the server ends the handshake at the bound (audit 37,
// R37-1).
func TestNewListenerBoundsAHandshakeThatCannotWrite(t *testing.T) {
	root := newRootCA(t)
	serverCert := newServerCertificate(t)
	inner := &oneConnListener{conns: make(chan net.Conn, 1), done: make(chan struct{})}
	listener, err := callerauth.NewListener(inner, serverConfig(serverCert, root), &http.Server{WriteTimeout: time.Second, ErrorLog: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	serverSide, clientSide := net.Pipe()
	deaf := &deafConn{Conn: clientSide, closed: make(chan struct{})}
	t.Cleanup(func() { deaf.Close(); serverSide.Close() })
	inner.conns <- serverSide
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		client := tls.Client(deaf, &tls.Config{ServerName: "127.0.0.1", InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
		client.Handshake() // writes its hello, then waits for a read that never comes
	}()
	start := time.Now()
	done := make(chan error, 1)
	go func() { _, err := conn.Read(make([]byte, 1)); done <- err }()
	select {
	case err := <-done:
		if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
			t.Errorf("a handshake that could not write ended with %v, want a timeout", err)
		}
		if elapsed := time.Since(start); elapsed < 900*time.Millisecond || elapsed > 2500*time.Millisecond {
			t.Errorf("the handshake ended after %v, want the one-second bound", elapsed)
		}
	case <-time.After(4 * time.Second):
		conn.Close()
		t.Fatal("a handshake whose writes cannot finish was not ended by the server's bound")
	}
}

// A write deadline set on the connection before its handshake, earlier than
// the server's bound, ends a handshake that cannot write, as an earlier read
// deadline ends one that cannot read (audit 39, observation O39b-1).
func TestNewListenerAnEarlierWriteDeadlineEndsAHandshakeThatCannotWrite(t *testing.T) {
	root := newRootCA(t)
	serverCert := newServerCertificate(t)
	inner := &oneConnListener{conns: make(chan net.Conn, 1), done: make(chan struct{})}
	listener, err := callerauth.NewListener(inner, serverConfig(serverCert, root), &http.Server{WriteTimeout: time.Minute, ErrorLog: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	serverSide, clientSide := net.Pipe()
	deaf := &deafConn{Conn: clientSide, closed: make(chan struct{})}
	t.Cleanup(func() { deaf.Close(); serverSide.Close() })
	inner.conns <- serverSide
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	go func() {
		client := tls.Client(deaf, &tls.Config{ServerName: "127.0.0.1", InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
		client.Handshake() // writes its hello, then waits for a read that never comes
	}()
	start := time.Now()
	done := make(chan error, 1)
	go func() { _, err := conn.Read(make([]byte, 1)); done <- err }()
	select {
	case err := <-done:
		if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
			t.Errorf("a handshake that could not write ended with %v, want a timeout", err)
		}
		if elapsed := time.Since(start); elapsed < 900*time.Millisecond || elapsed > 2500*time.Millisecond {
			t.Errorf("the handshake ended after %v, want the connection's one-second write deadline, not the server's one-minute bound", elapsed)
		}
	case <-time.After(4 * time.Second):
		conn.Close()
		t.Fatal("a handshake whose writes cannot finish was not ended by the write deadline set on the connection")
	}
}

// After a bounded handshake, the connection beneath holds again what each
// deadline setter set before it, on the side or sides that setter sets, and
// no deadline on a side nobody set (audit 37, R37-1).
func TestNewListenerRestoresEachDeadlineThatWasSet(t *testing.T) {
	serverCert := newServerCertificate(t)
	config := &tls.Config{Certificates: []tls.Certificate{serverCert.pair}, ClientCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS12}
	for _, step := range []struct {
		name        string
		set         func(net.Conn, time.Time) error
		read, write bool
	}{
		{"SetDeadline", func(c net.Conn, t time.Time) error { return c.SetDeadline(t) }, true, true},
		{"SetReadDeadline", func(c net.Conn, t time.Time) error { return c.SetReadDeadline(t) }, true, false},
		{"SetWriteDeadline", func(c net.Conn, t time.Time) error { return c.SetWriteDeadline(t) }, false, true},
	} {
		t.Run(step.name, func(t *testing.T) {
			inner := &recordingListener{Listener: tcpListener(t), conns: make(chan *recordingConn, 1)}
			listener, err := callerauth.NewListener(inner, config, &http.Server{WriteTimeout: time.Second, ErrorLog: log.New(io.Discard, "", 0)})
			if err != nil {
				t.Fatal(err)
			}
			conn, clientConn := acceptOne(t, listener)
			under := <-inner.conns
			when := time.Now().Add(time.Hour)
			if err := step.set(conn, when); err != nil {
				t.Fatal(err)
			}
			read := make(chan error, 1)
			go func() { _, err := io.ReadFull(conn, make([]byte, 1)); read <- err }()
			client := tls.Client(clientConn, &tls.Config{RootCAs: serverCert.roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12})
			client.SetDeadline(time.Now().Add(10 * time.Second))
			if err := client.Handshake(); err != nil {
				t.Fatal(err)
			}
			if _, err := client.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
			if err := <-read; err != nil {
				t.Fatal(err)
			}
			calls, times := under.since(0)
			last := map[string]time.Time{}
			for i, name := range calls {
				if name == "SetReadDeadline" || name == "SetWriteDeadline" {
					last[name] = times[i]
				}
			}
			for _, side := range []struct {
				name string
				set  bool
			}{{"SetReadDeadline", step.read}, {"SetWriteDeadline", step.write}} {
				got, ok := last[side.name]
				switch {
				case !ok:
					t.Errorf("the handshake never restored the %s side (calls %v)", side.name, calls)
				case side.set && !got.Equal(when):
					t.Errorf("after the handshake the connection beneath holds %s(%v), want the deadline set before it, %v", side.name, got, when)
				case !side.set && !got.IsZero():
					t.Errorf("after the handshake the connection beneath holds %s(%v), want no deadline on the side nobody set", side.name, got)
				}
			}
		})
	}
}

// Go's HTTP server answers a client in the clear with a 400, and logs it as
// such, only when its first five bytes are "GET /", "HEAD ", "POST ", "PUT /"
// or "OPTIO"; any other first bytes, a request line that starts with GET or PUT
// among them, are only a bad TLS record, with no answer (audit 37, R37-1;
// audit 39, R39-1).
func TestNewListenerAnswersPlainHTTPAsGosHTTPServerDoes(t *testing.T) {
	serverCert := newServerCertificate(t)
	for _, tc := range []struct {
		request string
		is400   bool
	}{
		{"GET / HTTP/1.1\r\nHost: es\r\n\r\n", true},
		{"HEAD / HTTP/1.1\r\nHost: es\r\n\r\n", true},
		{"POST /x HTTP/1.1\r\nHost: es\r\nContent-Length: 0\r\n\r\n", true},
		{"PUT /x HTTP/1.1\r\nHost: es\r\nContent-Length: 0\r\n\r\n", true},
		{"OPTIONS * HTTP/1.1\r\nHost: es\r\n\r\n", true},
		{"DELETE /x HTTP/1.1\r\nHost: es\r\n\r\n", false},
		{"PATCH /x HTTP/1.1\r\nHost: es\r\n\r\n", false},
		{"CONNECT es:443 HTTP/1.1\r\nHost: es\r\n\r\n", false},
		{"TRACE / HTTP/1.1\r\nHost: es\r\n\r\n", false},
		{"GET x HTTP/1.1\r\nHost: es\r\n\r\n", false},
		{"PUT * HTTP/1.1\r\nHost: es\r\n\r\n", false},
		{"get / HTTP/1.1\r\nHost: es\r\n\r\n", false},
	} {
		method := strings.SplitN(tc.request, " ", 2)[0]
		t.Run(method, func(t *testing.T) {
			logged := &lockedBuffer{}
			config := &tls.Config{Certificates: []tls.Certificate{serverCert.pair}, ClientCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS12}
			listener, err := callerauth.NewListener(tcpListener(t), config, &http.Server{ErrorLog: log.New(logged, "", 0)})
			if err != nil {
				t.Fatal(err)
			}
			conn, client := acceptOne(t, listener)
			client.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.WriteString(client, tc.request); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Read(make([]byte, 1)); err == nil {
				t.Fatal("the connection read plain HTTP as TLS")
			}
			conn.Close() // Go's HTTP server closes a refused connection; here the test does
			response, _ := io.ReadAll(client)
			want := ""
			reason := "tls: first record does not look like a TLS handshake"
			if tc.is400 {
				want = "HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n"
				reason = "client sent an HTTP request to an HTTPS server"
			}
			if string(response) != want {
				t.Errorf("a %s in the clear got %q, want %q", method, response, want)
			}
			logged.waitFor(t, reason)
		})
	}
}

// NewListener refuses a configuration without client CAs whatever its
// ClientAuth says, since Go would verify client certificates against the
// host's roots (audit 37, R37-1).
func TestNewListenerRefusesNoClientCAsInEveryClientAuthMode(t *testing.T) {
	serverCert := newServerCertificate(t)
	for name, mode := range map[string]tls.ClientAuthType{
		"NoClientCert":               tls.NoClientCert,
		"RequestClientCert":          tls.RequestClientCert,
		"RequireAnyClientCert":       tls.RequireAnyClientCert,
		"VerifyClientCertIfGiven":    tls.VerifyClientCertIfGiven,
		"RequireAndVerifyClientCert": tls.RequireAndVerifyClientCert,
	} {
		t.Run(name, func(t *testing.T) {
			listener, err := callerauth.NewListener(tcpListener(t), &tls.Config{Certificates: []tls.Certificate{serverCert.pair}, ClientAuth: mode}, nil)
			if err == nil {
				listener.Close()
				t.Fatalf("NewListener accepted a configuration with no client CAs under ClientAuth %s", name)
			}
		})
	}
}

// recordingConn records the deadlines set on the connection beneath a
// connection NewListener accepted, and whether it was closed.
type recordingConn struct {
	net.Conn
	mu    sync.Mutex
	calls []string
	times []time.Time
}

func (c *recordingConn) note(name string, t time.Time) {
	c.mu.Lock()
	c.calls = append(c.calls, name)
	c.times = append(c.times, t)
	c.mu.Unlock()
}

func (c *recordingConn) since(n int) ([]string, []time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.calls[n:]...), append([]time.Time(nil), c.times[n:]...)
}

func (c *recordingConn) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.calls)
}

func (c *recordingConn) Close() error { c.note("Close", time.Time{}); return c.Conn.Close() }
func (c *recordingConn) SetDeadline(t time.Time) error {
	c.note("SetDeadline", t)
	return c.Conn.SetDeadline(t)
}
func (c *recordingConn) SetReadDeadline(t time.Time) error {
	c.note("SetReadDeadline", t)
	return c.Conn.SetReadDeadline(t)
}
func (c *recordingConn) SetWriteDeadline(t time.Time) error {
	c.note("SetWriteDeadline", t)
	return c.Conn.SetWriteDeadline(t)
}

type recordingListener struct {
	net.Listener
	conns chan *recordingConn
}

func (l *recordingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	rc := &recordingConn{Conn: c}
	l.conns <- rc
	return rc, nil
}

// A connection NewListener accepted passes the three deadline setters,
// Close and both addresses to the connection beneath it: Go's HTTP server
// enforces ReadTimeout and WriteTimeout, and ends a request's background
// read, with the setters (audit 35, R34-2).
func TestNewListenerConnectionsForwardDeadlinesAndAddresses(t *testing.T) {
	inner := &recordingListener{Listener: tcpListener(t), conns: make(chan *recordingConn, 1)}
	listener, err := callerauth.NewListener(inner, &tls.Config{ClientCAs: x509.NewCertPool()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn, client := acceptOne(t, listener)
	under := <-inner.conns
	if got, want := conn.RemoteAddr().String(), client.LocalAddr().String(); got != want {
		t.Errorf("RemoteAddr = %s, want the client's %s", got, want)
	}
	if got, want := conn.LocalAddr().String(), listener.Addr().String(); got != want {
		t.Errorf("LocalAddr = %s, want the listener's %s", got, want)
	}
	when := time.Now().Add(time.Hour)
	for _, step := range []struct {
		name string
		set  func(time.Time) error
	}{
		{"SetDeadline", conn.SetDeadline},
		{"SetReadDeadline", conn.SetReadDeadline},
		{"SetWriteDeadline", conn.SetWriteDeadline},
	} {
		before := under.count()
		if err := step.set(when); err != nil {
			t.Errorf("%s: %v", step.name, err)
		}
		if got, times := under.since(before); len(got) != 1 || got[0] != step.name || !times[0].Equal(when) {
			t.Errorf("%s reached the connection beneath as %v %v, want exactly %s(%v)", step.name, got, times, step.name, when)
		}
	}
	before := under.count()
	conn.Close()
	if got, _ := under.since(before); !slices.Contains(got, "Close") {
		t.Errorf("Close reached the connection beneath as %v, want Close", got)
	}
}

// A read deadline in the past ends a blocked read with a timeout, and wins
// over the handshake's bound when it is earlier; the refused handshake is
// logged to the server's ErrorLog, or to the standard logger with no
// server.
func TestNewListenerConnectionReadDeadlineEndsABlockedRead(t *testing.T) {
	for name, withServer := range map[string]bool{"no server": false, "a server with hour-long timeouts": true} {
		t.Run(name, func(t *testing.T) {
			logged := &lockedBuffer{}
			var server *http.Server
			if withServer {
				server = &http.Server{ReadTimeout: time.Hour, WriteTimeout: time.Hour, ErrorLog: log.New(logged, "server: ", 0)}
			} else {
				previous, flags := log.Writer(), log.Flags()
				log.SetOutput(logged)
				log.SetFlags(0)
				defer func() { log.SetOutput(previous); log.SetFlags(flags) }()
			}
			listener, err := callerauth.NewListener(tcpListener(t), &tls.Config{ClientCAs: x509.NewCertPool()}, server)
			if err != nil {
				t.Fatal(err)
			}
			conn, _ := acceptOne(t, listener)
			if err := conn.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { _, err := conn.Read(make([]byte, 1)); done <- err }()
			select {
			case err := <-done:
				if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
					t.Errorf("Read after a past read deadline returned %v, want a timeout", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Read after a past read deadline did not return")
			}
			want := "http: TLS handshake error from 127.0.0.1:"
			if withServer {
				want = "server: " + want
			}
			logged.waitFor(t, want)
			logged.waitFor(t, "http: TLS handshake error from "+conn.RemoteAddr().String()+":")
		})
	}
}

type closeErrorListener struct {
	net.Listener
	err    error
	closed bool
}

func (l *closeErrorListener) Close() error {
	l.closed = true
	return l.err
}

func TestNewListenerCloseClosesTheInnerListenerAndReturnsItsError(t *testing.T) {
	sentinel := errors.New("inner close failed")
	inner := &closeErrorListener{Listener: tcpListener(t), err: sentinel}
	listener, err := callerauth.NewListener(inner, &tls.Config{ClientCAs: x509.NewCertPool()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := listener.Close(); !errors.Is(err, sentinel) {
		t.Fatalf("Close() = %v, want %v", err, sentinel)
	}
	if !inner.closed {
		t.Fatalf("Close did not close the inner listener")
	}
}

func TestNewListenerAcceptPropagatesTheInnerError(t *testing.T) {
	inner := &oneConnListener{conns: make(chan net.Conn, 1), done: make(chan struct{})}
	inner.Close()
	listener, err := callerauth.NewListener(inner, &tls.Config{ClientCAs: x509.NewCertPool()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if conn, err := listener.Accept(); !errors.Is(err, net.ErrClosed) || conn != nil {
		t.Fatalf("Accept() = %v, %v; want nil, %v", conn, err, net.ErrClosed)
	}
}

type deadlineErrorConn struct {
	net.Conn
	err error
}

func (c deadlineErrorConn) SetDeadline(time.Time) error      { return c.err }
func (c deadlineErrorConn) SetReadDeadline(time.Time) error  { return c.err }
func (c deadlineErrorConn) SetWriteDeadline(time.Time) error { return c.err }

func TestNewListenerConnectionsPropagateDeadlineErrors(t *testing.T) {
	sentinel := errors.New("deadline failed")
	inner := &oneConnListener{conns: make(chan net.Conn, 1), done: make(chan struct{})}
	listener, err := callerauth.NewListener(inner, &tls.Config{ClientCAs: x509.NewCertPool()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	serverSide, clientSide := net.Pipe()
	t.Cleanup(func() { serverSide.Close(); clientSide.Close() })
	inner.conns <- deadlineErrorConn{Conn: serverSide, err: sentinel}
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	for name, set := range map[string]func(time.Time) error{
		"SetDeadline":      conn.SetDeadline,
		"SetReadDeadline":  conn.SetReadDeadline,
		"SetWriteDeadline": conn.SetWriteDeadline,
	} {
		if err := set(time.Now().Add(time.Hour)); !errors.Is(err, sentinel) {
			t.Errorf("%s returned %v, want %v", name, err, sentinel)
		}
	}
}

// After a completed handshake, CloseWrite ends what the peer reads: Go's
// HTTP server calls it before it closes a connection whose response said
// "Connection: close".
func TestNewListenerConnectionCloseWriteReachesThePeer(t *testing.T) {
	serverCert := newServerCertificate(t)
	config := &tls.Config{Certificates: []tls.Certificate{serverCert.pair}, ClientCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS12}
	listener, err := callerauth.NewListener(tcpListener(t), config, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn, clientConn := acceptOne(t, listener)
	served := make(chan error, 1)
	go func() { _, err := conn.Read(make([]byte, 1)); served <- err }()
	client := tls.Client(clientConn, &tls.Config{RootCAs: serverCert.roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12})
	client.SetDeadline(time.Now().Add(10 * time.Second))
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-served:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server side never completed its handshake")
	}
	closer, ok := conn.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("the accepted connection has no CloseWrite")
	}
	if err := closer.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	if _, err := client.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("after CloseWrite the peer's read returned %v, want io.EOF", err)
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// waitFor waits until the buffer holds want: the server logs after the
// client has seen the refusal.
func (b *lockedBuffer) waitFor(t *testing.T, want string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(b.String(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("the error log holds %q, want %q", b.String(), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
