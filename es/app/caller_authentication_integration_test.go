package app_test

import (
	"bufio"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// The shared caller authentication rule holds over a real mutual-TLS
// connection: ES refuses a certificate with two URI SANs, and a path that
// only reads as allowed when trailing parts are trimmed, with 401.
func TestProducerContractCallerAuthenticationOverMutualTLS(t *testing.T) {
	stack := startStack(t, stackOptions{})

	tests := []struct {
		name       string
		uris       []string
		wantStatus int
	}{
		{name: "one conforming URI SAN", uris: []string{"spiffe://execution.internal/operator/local"}, wantStatus: http.StatusOK},
		{name: "two URI SANs", uris: []string{"spiffe://execution.internal/operator/local", "spiffe://execution.internal/service/deployment"}, wantStatus: http.StatusUnauthorized},
		{name: "trailing slash", uris: []string{"spiffe://execution.internal/operator/local/"}, wantStatus: http.StatusUnauthorized},
		{name: "query after slash", uris: []string{"spiffe://execution.internal/operator/local/?x=1"}, wantStatus: http.StatusUnauthorized},
		{name: "foreign trust domain", uris: []string{"spiffe://other.internal/operator/local"}, wantStatus: http.StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			response := doJSONRequest(t, stack.es.Addr(), http.MethodGet, "/v1/executions:contract", stack.fixture.clientTLSConfigWithURIs(t, stack.fixture.esServerName, tt.uris...), nil)
			defer response.Body.Close()
			body := strings.TrimSpace(string(mustReadBody(t, response.Body)))
			if response.StatusCode != tt.wantStatus {
				t.Fatalf("expected %d, got %d body=%s", tt.wantStatus, response.StatusCode, body)
			}
			if tt.wantStatus == http.StatusUnauthorized && body != "Authenticated caller identity required" {
				t.Fatalf("unexpected 401 body: %q", body)
			}
		})
	}
}

func (f *tlsFixture) clientTLSConfigWithURIs(t *testing.T, serverName string, uris ...string) *tls.Config {
	t.Helper()

	cfg := f.clientTLSConfigForServer(t, serverName, "", false)
	parsed := make([]*url.URL, 0, len(uris))
	for _, uri := range uris {
		parsed = append(parsed, mustSPIFFEURL(t, uri))
	}
	clientCertPEM, clientKeyPEM := createLeafCertificate(t, f.runtimeCA, f.runtimeCAKey, "client.callerauth", parsed)
	certificate, err := tls.X509KeyPair(clientCertPEM, clientKeyPEM)
	if err != nil {
		t.Fatalf("load client key pair: %v", err)
	}
	cfg.Certificates = []tls.Certificate{certificate}
	return cfg
}

// ES treats a TLS handshake that its listener refuses as Go's HTTP server
// treats the handshakes it runs itself: it logs the refusal to its HTTP
// server's error log, answers a client that sent plain HTTP with 400, and
// cuts off a client that sends nothing at the smaller of its read and
// write timeouts (audit 35, R34-1).
func TestESLogsAndBoundsTheTLSHandshakesItRefuses(t *testing.T) {
	logged := &syncBuffer{}
	stack := startStack(t, stackOptions{ReadTimeoutSeconds: 4, WriteTimeoutSeconds: 1, ESErrorLog: log.New(logged, "es-http: ", 0)})

	t.Run("no client certificate", func(t *testing.T) {
		response, err := doJSONRequestWithError(stack.es.Addr(), http.MethodGet, "/v1/executions:contract", stack.fixture.clientTLSConfig(t, "", false), nil)
		if err == nil {
			response.Body.Close()
			t.Fatalf("a client without a certificate got %d", response.StatusCode)
		}
		logged.waitFor(t, "es-http: http: TLS handshake error from 127.0.0.1:")
	})

	t.Run("plain HTTP", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", stack.es.Addr(), 10*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.WriteString(conn, "GET /v1/executions:contract HTTP/1.1\r\nHost: es\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		status, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil || status != "HTTP/1.0 400 Bad Request\r\n" {
			t.Fatalf("plain HTTP got %q, %v, want a 400 status line", status, err)
		}
		logged.waitFor(t, "client sent an HTTP request to an HTTPS server")
	})

	t.Run("a silent client", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", stack.es.Addr(), 10*time.Second)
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
			t.Fatalf("a silent client was cut off after %v, want ES's one-second write timeout, not its four-second read timeout", elapsed)
		}
	})
}

type syncBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// waitFor waits until the buffer holds want: the server logs after the
// client has seen the refusal.
func (b *syncBuffer) waitFor(t *testing.T, want string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(b.String(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("the error log holds %q, want %q", b.String(), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
