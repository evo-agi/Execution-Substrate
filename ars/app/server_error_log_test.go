package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"execution-substrate/internal/callerauth/callerauthtest"
)

// ARS's HTTP server logs a client certificate that it refused in one short
// line of printable ASCII, whatever names the client put into it. The tests
// of the other three services check the same beside their default error log.
func TestARefusedCertificateCannotShapeARSsLog(t *testing.T) {
	fixture := newStartRulesTLSFixture(t)
	cfg := newStartRulesConfig(t, fixture, newStartRulesStorage(t))
	path := filepath.Join(t.TempDir(), "stderr")
	stderr, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer stderr.Close()
	previous := os.Stderr
	os.Stderr = stderr
	service, err := New(cfg)
	os.Stderr = previous
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	callerauthtest.SendCertificateNaming(t, service.Addr(), callerauthtest.ForgingName())
	var logged string
	for deadline := time.Now().Add(10 * time.Second); !strings.HasSuffix(logged, "\n") && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		logged = string(content)
	}
	if err := service.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	callerauthtest.CheckRefusalLine(t, logged, "ars-http: ", "http: TLS handshake error from 127.0.0.1:")
}
