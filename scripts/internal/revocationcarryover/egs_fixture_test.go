package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	egsapp "execution-substrate/egs/app"
	egsconfig "execution-substrate/egs/config"
)

// The fixture runs a real EGS (egs/app) from its egs.json, so EGS serves the
// list it loaded when it started, as on the host, and a stand-in systemctl
// that reports the units' state the fixture sets. restartEGS and restartES
// are step 3 of the Revoke runbook.

const (
	egsServerName      = "server.execution-governance.internal"
	esCallerID         = "spiffe://execution.internal/service/execution"
	otherCallerID      = "spiffe://execution.internal/service/control-plane"
	bootstrapIssuerCN  = "carry-over test bootstrap CA"
	runtimeCAName      = "carry-over test runtime CA"
	egsSignerKeyID     = "egs-key"
	egsPublicationRevs = 1
)

// runningEGS is the EGS the fixture runs (an *egsapp.App).
type runningEGS interface {
	Addr() string
	Shutdown(context.Context) error
}

// pki is the fixture's TLS material: a CA, EGS's server certificate, ES's
// client certificate, the client certificate of a caller EGS refuses, and a
// second CA, which issued none of them.
type pki struct {
	caPath, egsCertPath, egsKeyPath, esCertPath, esKeyPath, otherCertPath, otherKeyPath, otherCAPath string
}

func writePKI(t *testing.T, dir string) pki {
	t.Helper()
	newCA := func(name string, path string) (*x509.Certificate, *ecdsa.PrivateKey) {
		caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		caTemplate := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: name},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		ca, err := x509.ParseCertificate(caDER)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
		return ca, caKey
	}
	p := pki{caPath: filepath.Join(dir, "ca.pem"), otherCAPath: filepath.Join(dir, "other-ca.pem")}
	ca, caKey := newCA(runtimeCAName, p.caPath)
	newCA(runtimeCAName, p.otherCAPath)
	leaf := func(name string, serial int64, template *x509.Certificate) (string, string) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template.SerialNumber = big.NewInt(serial)
		template.NotBefore = time.Now().Add(-time.Hour)
		template.NotAfter = time.Now().Add(24 * time.Hour)
		template.KeyUsage = x509.KeyUsageDigitalSignature
		der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		certPath, keyPath := filepath.Join(dir, name+"-cert.pem"), filepath.Join(dir, name+"-key.pem")
		writeFile(t, certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		writeFile(t, keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
		return certPath, keyPath
	}
	client := func(id string) *x509.Certificate {
		uri, err := url.Parse(id)
		if err != nil {
			t.Fatal(err)
		}
		return &x509.Certificate{Subject: pkix.Name{CommonName: id}, URIs: []*url.URL{uri}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	}
	p.egsCertPath, p.egsKeyPath = leaf("egs-server", 2, &x509.Certificate{Subject: pkix.Name{CommonName: egsServerName}, DNSNames: []string{egsServerName}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	p.esCertPath, p.esKeyPath = leaf("es-client", 3, client(esCallerID))
	p.otherCertPath, p.otherKeyPath = leaf("other-client", 4, client(otherCallerID))
	return p
}

// writeRevoked writes egs.json, as EGS reads it, with EGS's private key
// marker and the given revoked artifact digests. EGS does not read it until
// restartEGS.
func (f *fixture) writeRevoked(digests ...string) {
	f.t.Helper()
	writeJSON(f.t, f.egsPath, map[string]any{
		"http":     map[string]any{"bind_address": "127.0.0.1", "port": 0, "read_timeout_seconds": 5, "write_timeout_seconds": 5, "shutdown_timeout_seconds": 5},
		"tls":      map[string]any{"cert_file": f.pki.egsCertPath, "key_file": f.pki.egsKeyPath, "client_ca_file": f.pki.caPath},
		"security": map[string]any{"bootstrap_issuer_common_name": bootstrapIssuerCN},
		"signer":   map[string]any{"algorithm": "ed25519", "key_id": egsSignerKeyID, "private_key_hex": egsPrivateKeyMarker, "public_key_hex": egsPublicKeyHex(f.t)},
		"runtime_trust": map[string]any{
			"signer_policy":   map[string]any{"allowed_signers": []string{f.keyID}, "revoked_signers": []string{}},
			"artifact_policy": map[string]any{"revoked_artifacts": append([]string{}, digests...)},
		},
		"publication": map[string]any{"version": "1.0.0", "update_revision": egsPublicationRevs},
	})
}

// egsPublicKeyHex is the public key of EGS's signing key in egs.json.
func egsPublicKeyHex(t *testing.T) string {
	t.Helper()
	seed, err := hex.DecodeString(egsPrivateKeyMarker)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
}

// revoke is steps 2 and 3 of the Revoke runbook: it writes the revoked
// artifact digests into egs.json and restarts EGS and then ES.
func (f *fixture) revoke(digests ...string) {
	f.t.Helper()
	f.writeRevoked(digests...)
	f.restartEGS()
	f.restartES()
}

// restartEGS stops the running EGS and starts one from egs.json as it is
// now, and tells es.json where it listens.
func (f *fixture) restartEGS() {
	f.t.Helper()
	f.stopEGS()
	cfg, err := egsconfig.Load(f.egsPath)
	if err != nil {
		f.t.Fatalf("EGS refuses the fixture's egs.json: %v", err)
	}
	if f.egsPort != 0 {
		cfg.HTTP.Port = f.egsPort
	}
	app, err := egsapp.New(cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	addr, err := app.Start(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	f.egs = app
	f.setEGSURL("https://" + addr)
	f.setUnit(egsUnit, "active")
}

// keepEGSPort makes every later start of EGS listen on the port the running
// EGS listens on, as EGS does on the host, so that a client that read es.json
// before a restart reaches the new EGS.
func (f *fixture) keepEGSPort() {
	f.t.Helper()
	if f.egs == nil {
		f.t.Fatal("keepEGSPort needs a running EGS")
	}
	_, port, err := net.SplitHostPort(f.egs.Addr())
	if err != nil {
		f.t.Fatal(err)
	}
	if f.egsPort, err = strconv.Atoi(port); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) stopEGS() {
	f.t.Helper()
	if f.egs == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := f.egs.Shutdown(ctx); err != nil {
		f.t.Fatal(err)
	}
	f.egs = nil
}

// restartES records that ES started now.
func (f *fixture) restartES() {
	f.t.Helper()
	f.setUnit(esUnit, "active")
}

// setUnit makes the stand-in systemctl report the unit in activeState,
// started now on the fixture's monotonic clock.
func (f *fixture) setUnit(unit, activeState string) {
	f.t.Helper()
	f.clock++
	f.writeUnit(unit, fmt.Sprintf("ActiveState=%s\nExecMainStartTimestampMonotonic=%d\n", activeState, f.clock))
}

func (f *fixture) writeUnit(unit, answer string) {
	f.t.Helper()
	writeFile(f.t, filepath.Join(f.dir, "units", unit), []byte(answer))
}

// installSystemctl writes the stand-in systemctl and points the command at
// it. The stand-in logs its arguments, counts the calls for each unit, and
// prints the file of the unit named last, using only shell builtins (and
// sleep while paused). On the call pauseAfter names, once it has printed
// the unit's state, it waits until the test resumes it; on the call failOn
// names, it fails as systemctl does when it cannot reach systemd.
func (f *fixture) installSystemctl() {
	f.t.Helper()
	for _, sub := range []string{"pause", "fail", "calls"} {
		if err := os.MkdirAll(filepath.Join(f.dir, sub), 0o755); err != nil {
			f.t.Fatal(err)
		}
	}
	pause, fail, calls := filepath.Join(f.dir, "pause")+"/", filepath.Join(f.dir, "fail")+"/", filepath.Join(f.dir, "calls")+"/"
	script := "#!/bin/sh\n" +
		"for unit; do :; done\n" +
		"printf '%s\\n' \"$*\" >>'" + filepath.Join(f.dir, "systemctl.log") + "'\n" +
		"n=0\n" +
		"if [ -e '" + calls + "'\"$unit\" ]; then read -r n <'" + calls + "'\"$unit\"; fi\n" +
		"n=$((n + 1))\n" +
		"printf '%s\\n' \"$n\" >'" + calls + "'\"$unit\"\n" +
		"if [ -e '" + fail + "'\"$unit\" ]; then\n" +
		"  read -r want <'" + fail + "'\"$unit\"\n" +
		"  if [ \"$n\" = \"$want\" ]; then echo 'Failed to connect to bus: No such file or directory' >&2; exit 1; fi\n" +
		"fi\n" +
		"while IFS= read -r line; do printf '%s\\n' \"$line\"; done <'" + filepath.Join(f.dir, "units") + "/'\"$unit\"\n" +
		"if [ -e '" + pause + "'\"$unit\" ]; then\n" +
		"  read -r want <'" + pause + "'\"$unit\"\n" +
		"  if [ \"$n\" = \"$want\" ]; then\n" +
		"    : >'" + pause + "'\"$unit.waiting\"\n" +
		"    while [ -e '" + pause + "'\"$unit\" ]; do sleep 0.01; done\n" +
		"  fi\n" +
		"fi\n"
	path := filepath.Join(f.dir, "bin", "systemctl")
	writeFile(f.t, path, []byte(script))
	if err := os.Chmod(path, 0o755); err != nil {
		f.t.Fatal(err)
	}
	previous := systemctlPath
	systemctlPath = path
	f.t.Cleanup(func() { systemctlPath = previous })
}

// pauseAfter makes the stand-in systemctl wait, once it has printed unit's
// state for the nth time from now, until resume is called. waitPaused
// returns once it waits.
func (f *fixture) pauseAfter(unit string, nth int) (waitPaused, resume func()) {
	f.t.Helper()
	hold := filepath.Join(f.dir, "pause", unit)
	waiting := hold + ".waiting"
	writeFile(f.t, hold, []byte(fmt.Sprintf("%d\n", f.systemctlCalls(unit)+nth)))
	waitPaused = func() {
		f.t.Helper()
		deadline := time.Now().Add(30 * time.Second)
		for {
			if _, err := os.Stat(waiting); err == nil {
				return
			}
			if time.Now().After(deadline) {
				f.t.Fatalf("systemctl was never asked for %s", unit)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	resume = func() {
		f.t.Helper()
		if err := os.Remove(hold); err != nil {
			f.t.Fatal(err)
		}
	}
	return waitPaused, resume
}

// failOn makes the stand-in systemctl fail on its nth call for unit from
// now.
func (f *fixture) failOn(unit string, nth int) {
	f.t.Helper()
	writeFile(f.t, filepath.Join(f.dir, "fail", unit), []byte(fmt.Sprintf("%d\n", f.systemctlCalls(unit)+nth)))
}

// systemctlCalls is how many times the stand-in systemctl has been asked
// for unit.
func (f *fixture) systemctlCalls(unit string) int {
	f.t.Helper()
	data, err := os.ReadFile(filepath.Join(f.dir, "calls", unit))
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		f.t.Fatal(err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		f.t.Fatal(err)
	}
	return n
}

// runWhilePaused runs the command, waits until the stand-in systemctl
// pauses, calls during, and returns the command's exit status and output.
// during must resume the stand-in.
func (f *fixture) runWhilePaused(waitPaused, during func()) (int, string, string) {
	f.t.Helper()
	type result struct {
		code        int
		out, errOut string
	}
	done := make(chan result, 1)
	args := f.args()
	go func() {
		var stdout, stderr bytes.Buffer
		code := run(args, &stdout, &stderr)
		done <- result{code, stdout.String(), stderr.String()}
	}()
	waitPaused()
	during()
	r := <-done
	f.requireNoPrivateKey(r.out, r.errOut)
	return r.code, r.out, r.errOut
}

// setEGSURL sets dependencies.execution_governance.base_url in es.json.
func (f *fixture) setEGSURL(baseURL string) {
	f.t.Helper()
	f.changeESConfig(func(egs map[string]any) { egs["base_url"] = baseURL })
}

// changeESConfig changes dependencies.execution_governance in es.json.
func (f *fixture) changeESConfig(change func(egs map[string]any)) {
	f.t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(mustRead(f.t, f.esPath), &doc); err != nil {
		f.t.Fatal(err)
	}
	change(doc["dependencies"].(map[string]any)["execution_governance"].(map[string]any))
	writeJSON(f.t, f.esPath, doc)
}

// egsDependencyConfig is dependencies.execution_governance as the fixture
// writes it: ES's client certificate, and the running EGS's address.
func (f *fixture) egsDependencyConfig() map[string]any {
	baseURL := "https://127.0.0.1:1"
	if f.egs != nil {
		baseURL = "https://" + f.egs.Addr()
	}
	return map[string]any{
		"base_url":         baseURL,
		"server_name":      egsServerName,
		"client_cert_file": f.pki.esCertPath,
		"client_key_file":  f.pki.esKeyPath,
		"root_ca_file":     f.pki.caPath,
		"timeout_seconds":  5,
	}
}

// serveAsEGS stops EGS and answers EGS's address with handler instead,
// behind EGS's TLS settings, so a test can send answers EGS never sends.
func (f *fixture) serveAsEGS(handler http.HandlerFunc) {
	f.t.Helper()
	f.stopEGS()
	certificate, err := tls.LoadX509KeyPair(f.pki.egsCertPath, f.pki.egsKeyPath)
	if err != nil {
		f.t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(mustRead(f.t, f.pki.caPath)) {
		f.t.Fatal("no CA")
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	f.t.Cleanup(server.Close)
	f.setEGSURL(server.URL)
}
