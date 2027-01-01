package observability

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestWithoutServerTextQuotesNoServer(t *testing.T) {
	const secret = "the-secret"
	address := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
	named := &x509.Certificate{DNSNames: []string{secret}, Subject: pkix.Name{CommonName: secret}}
	untrusted := func(err error) error {
		return &tls.CertificateVerificationError{UnverifiedCertificates: []*x509.Certificate{named}, Err: err}
	}
	const unread, late = "the server's answer cannot be read", "there was no answer in time"
	for _, test := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("malformed HTTP response %q", secret), unread},
		{&net.OpError{Op: "read", Net: "tcp", Addr: address, Err: syscall.ECONNRESET}, "read tcp 127.0.0.1:443: connection reset by peer"},
		{fmt.Errorf("%s: %w", secret, &net.OpError{Op: "remote error", Err: tls.AlertError(42)}), "remote error: tls: bad certificate"},
		{context.DeadlineExceeded, late},
		{&net.DNSError{Err: secret}, unread}, // a net.Error, but no limit
		{fmt.Errorf("%s: %w", secret, context.Canceled), "the request was given up"},
		{untrusted(x509.HostnameError{Certificate: named, Host: "127.0.0.1"}), "the server's certificate is for another name"},
		{untrusted(x509.UnknownAuthorityError{Cert: named}), "the server's certificate is not from a trusted issuer"},
		{untrusted(x509.CertificateInvalidError{Cert: named, Reason: x509.Expired, Detail: secret}), "the server's certificate has ended or is not valid yet"},
		{untrusted(x509.CertificateInvalidError{Cert: named, Reason: x509.CANotAuthorizedForThisName, Detail: secret}), "the server's certificate cannot be trusted"},
		{fmt.Errorf("%s: %w", secret, io.EOF), "the connection ended before the whole answer was there"},
		{fmt.Errorf("%s: %w", secret, io.ErrUnexpectedEOF), "the connection ended before the whole answer was there"},
	} {
		err := WithoutServerText(test.err)
		if err.Error() != test.want || fmt.Sprintf("%+v", err) != test.want {
			t.Errorf("%v: %v, want %s", test.err, err, test.want)
		}
		if !errors.Is(err, test.err) {
			t.Errorf("%v: errors.Is does not find it", test.err)
		}
	}
}

// The words that LogOutput looks for are net/http's own. So the line comes from
// net/http here, and a Go that changes them fails this test.
func TestTheLogQuotesNoAnswerThatNobodyAskedFor(t *testing.T) {
	const secret = "the-secret"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		connection, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer connection.Close()
		for range 2 {
			_, _ = fmt.Fprintf(connection, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(secret), secret)
		}
	}))
	defer server.Close()
	lines := make(chan string, 1)
	defer log.SetOutput(log.Writer())
	log.SetOutput(LogOutput(writerFunc(func(line []byte) (int, error) {
		lines <- string(line)
		return len(line), nil
	})))

	response, err := server.Client().Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if body, err := io.ReadAll(response.Body); err != nil || string(body) != secret {
		t.Fatalf("%q, %v", body, err)
	}
	select {
	case line := <-lines:
		if !strings.HasSuffix(line, " Unsolicited response received on idle HTTP channel (its text is left out)\n") {
			t.Errorf("the log says %q", line)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("net/http wrote nothing into the log")
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(line []byte) (int, error) { return f(line) }

func TestLogOutputIsAWriter(t *testing.T) {
	var logged bytes.Buffer
	const line = "2027/01/01 12:00:00 a line\nand one more\n"
	if n, err := LogOutput(&logged).Write([]byte(line)); n != len(line) || err != nil || logged.String() != line {
		t.Errorf("%d, %v: %q", n, err, logged.String())
	}
	quote := []byte(unsolicited + " starting with \"the-secret\"\n")
	if n, err := LogOutput(io.Discard).Write(quote); n != len(quote) || err != nil {
		t.Errorf("a shortened line: %d of %d, %v", n, len(quote), err)
	}
	reader, writer := io.Pipe()
	reader.Close()
	if n, err := LogOutput(writer).Write([]byte(line)); n != 0 || err == nil {
		t.Errorf("a log that cannot be written: %d, %v", n, err)
	}
}
