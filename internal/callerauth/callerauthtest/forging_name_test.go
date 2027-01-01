package callerauthtest

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"
	"testing"
)

// Both ways of sending the certificate bring its whole name into the reason
// that Go gives, so a log that takes the reason as it is gets it.
func TestTheReasonForRefusingTheCertificateQuotesItsWholeName(t *testing.T) {
	quoted := fmt.Sprintf("%q", ForgingName())

	t.Run("client", func(t *testing.T) {
		listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			Certificates: []tls.Certificate{CertificateNaming(t, "server.callerauthtest", "any")},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    x509.NewCertPool(),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		reason := make(chan error, 1)
		go func() {
			conn, err := listener.Accept()
			if err == nil {
				err = conn.(*tls.Conn).Handshake()
				_ = conn.Close()
			}
			reason <- err
		}()
		SendCertificateNaming(t, listener.Addr().String(), ForgingName())
		if err := <-reason; err == nil || !strings.Contains(err.Error(), quoted) {
			t.Fatalf("the server's reason is %.300v, want one that quotes the name", err)
		}
	})

	t.Run("server", func(t *testing.T) {
		const serverName = "server.callerauthtest"
		address := ServeCertificateNaming(t, serverName, ForgingName())
		for range 2 {
			conn, err := tls.Dial("tcp", address, &tls.Config{RootCAs: x509.NewCertPool(), ServerName: serverName})
			if err == nil {
				_ = conn.Close()
			}
			if err == nil || !strings.Contains(err.Error(), quoted) {
				t.Fatalf("the client's reason is %.300v, want one that quotes the name", err)
			}
		}
	})
}

// reports is a testing.TB that counts what a check reports.
type reports struct {
	testing.TB
	count int
}

func (r *reports) Helper()               {}
func (r *reports) Errorf(string, ...any) { r.count++ }

func TestCheckRefusalLineReportsEachFault(t *testing.T) {
	const (
		refusal = "svc-http: refused 127.0.0.1:1: certificate signed by unknown authority"
		event   = `2026/12/28 00:00:00 {"event":"x","duration":"1µs"}`
	)
	padded := func(length int) string { return refusal + strings.Repeat(" ", length-len(refusal)) }
	for _, row := range []struct {
		name   string
		logged string
		want   int
	}{
		{"one refusal", event + "\n" + refusal + "\nanother line ~\n", 0},
		{"as long as it may be", padded(8<<10) + "\n", 0},
		{"too long", padded(8<<10+1) + "\n", 1},
		{"no refusal", event + "\n", 1},
		{"two refusals", refusal + "\n" + refusal + "\n", 1},
		{"another prefix", "x" + refusal + "\n", 1},
		{"another client", strings.Replace(refusal, "127.0.0.1", "127.0.0.2", 1) + "\n", 1},
		{"a forged line", refusal + "\n" + ForgedLogLine + "\n", 1},
		{"a control character", refusal + "\x1b\n", 1},
		{"DEL", refusal + "\x7f\n", 1},
		{"beyond ASCII", refusal + "\u202e\n", 1},
	} {
		got := &reports{TB: t}
		if CheckRefusalLine(got, row.logged, "svc-http: ", "refused 127.0.0.1:"); got.count != row.want {
			t.Errorf("%s: %d faults reported, want %d", row.name, got.count, row.want)
		}
	}
}
