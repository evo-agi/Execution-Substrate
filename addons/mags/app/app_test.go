package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"execution-substrate/addons/mags/activeruns"
	"execution-substrate/addons/mags/config"
	"execution-substrate/addons/mags/door"
	"execution-substrate/addons/mags/modelapi"
	"execution-substrate/addons/mags/spend"
	"execution-substrate/addons/mags/vendorclient"
	"execution-substrate/addons/mags/vendorclient/standin"
	"execution-substrate/internal/secretstore/secretstoretest"
)

const (
	runID    = "run-0123456789abcdef"
	identity = "signed.identity.of-the-tests"
	key      = "sk-ant-api00-stand-in-key-for-tests"

	body   = `{"model":"claude-sonnet-5-5","messages":[],"max_tokens":1000,"stream":true}`
	answer = "event: message_start\n" + `data: {"type":"message_start","message":{"model":"claude-sonnet-5-5","usage":{"input_tokens":100}}}` + "\n\n" +
		"event: message_delta\n" + `data: {"type":"message_delta","delta":{},"usage":{"output_tokens":20}}` + "\n\n" +
		"event: message_stop\n" + `data: {"type":"message_stop"}` + "\n\n"
)

// now is a clock that starts on a day on which the models have a price, so that
// the tests do not end with their prices.
func now() time.Time {
	return time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC).Add(time.Since(started))
}

var started = time.Now()

// issuer signs the certificates of MAGS, of its callers and of the platform.
type issuer struct {
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	i := &issuer{}
	i.certificate, i.key = i.sign(t, &x509.Certificate{Subject: pkix.Name{CommonName: "runtime-ca"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign})
	return i
}

func (i *issuer) sign(t *testing.T, template *x509.Certificate) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template.SerialNumber = big.NewInt(time.Now().UnixNano())
	template.NotBefore, template.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	parent, parentKey := i.certificate, i.key
	if parent == nil {
		parent, parentKey = template, key
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return certificate, key
}

// caller is an HTTP client with the identity of a service, or without a
// certificate.
func (i *issuer) caller(t *testing.T, path string) *http.Client {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(i.certificate)
	settings := &tls.Config{RootCAs: roots, ServerName: "mags.internal", MinVersion: tls.VersionTLS12}
	if path != "" {
		leaf, key := i.sign(t, &x509.Certificate{
			URIs: []*url.URL{{Scheme: "spiffe", Host: "execution.internal", Path: path}}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		})
		settings.Certificates = []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}}
	}
	transport := &http.Transport{TLSClientConfig: settings, DisableKeepAlives: true}
	return &http.Client{Transport: transport}
}

// platform answers what MAGS asks about runs, and stands for the platform that
// runs them. It knows the caller by its certificate.
type platform struct {
	server *httptest.Server

	mu      sync.Mutex
	active  bool
	expires time.Time
}

func newPlatform(t *testing.T, issuer *issuer) *platform {
	t.Helper()
	p := &platform{active: true, expires: now().Add(time.Hour)}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/executions:lookup", p.answer)
	p.server = httptest.NewUnstartedServer(mux)
	leaf, key := issuer.sign(t, &x509.Certificate{DNSNames: []string{"platform.internal"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	clients := x509.NewCertPool()
	clients.AddCert(issuer.certificate)
	p.server.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}},
		ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: clients,
	}
	p.server.StartTLS()
	t.Cleanup(func() {
		p.server.CloseClientConnections()
		p.server.Close()
	})
	return p
}

func (p *platform) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.active = false
}

func (p *platform) answer(w http.ResponseWriter, r *http.Request) {
	active := func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.active && r.PostFormValue("token") == identity
	}
	wait, _ := strconv.Atoi(r.PostFormValue("wait"))
	for end := time.Now().Add(time.Duration(wait) * time.Second); active() && time.Now().Before(end) && r.Context().Err() == nil; {
		time.Sleep(20 * time.Millisecond)
	}
	if !active() {
		_, _ = io.WriteString(w, `{"active":false}`)
		return
	}
	fmt.Fprintf(w, `{"active":true,"run":{"id":%q},"scope":"agents","expires_at":%q}`, runID, p.expires.Format("2006-01-02T15:04:05Z"))
}

func writeFile(t *testing.T, path, kind string, content []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: content}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// writePair signs a certificate and writes it with its key.
func (i *issuer) writePair(t *testing.T, certificatePath, keyPath string, template *x509.Certificate) {
	t.Helper()
	leaf, key := i.sign(t, template)
	encodedKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, certificatePath, "CERTIFICATE", leaf.Raw)
	writeFile(t, keyPath, "PRIVATE KEY", encodedKey)
}

// fixture is everything that MAGS needs around it but the vendor.
type fixture struct {
	config.Config
	issuer   *issuer
	platform *platform
	keys     *secretstoretest.Memory
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	issuer := newIssuer(t)
	platform, store := newPlatform(t, issuer), secretstoretest.NewServer(t, "mags")
	store.Memory.PutSecret("agent-runs", key)
	folder := t.TempDir()
	in := func(name string) string { return filepath.Join(folder, name) }
	access := []config.ModelAPIConfig{{API: "anthropic-messages", KeyName: "agent-runs", Models: []string{"claude-sonnet-5-5"}}}
	cfg := config.Config{
		HTTP: config.HTTPConfig{BindAddress: "127.0.0.1", Port: anyPort, ReadTimeoutSeconds: 10, WriteTimeoutSeconds: 10, ShutdownTimeoutSeconds: 1},
		TLS:  config.TLSConfig{CertFile: in("server.pem"), KeyFile: in("server.key"), ClientCAFile: in("runtime-ca.pem")},
		RunLookup: config.RunLookupConfig{
			URL: platform.server.URL + "/v1/executions:lookup", ServerName: "platform.internal",
			ClientCertFile: in("client.pem"), ClientKeyFile: in("client.key"), RootCAFile: in("runtime-ca.pem"), TimeoutSeconds: 5,
		},
		SecretStore: store.Config(),
		Scopes: []config.ScopeConfig{
			{Name: "agents", BindAddress: "10.0.1.1", Port: anyPort, ClientSubnet: "127.0.0.0/8", ModelAPIs: access, MaxRunSpendUSD: "5.00"},
			{Name: "elsewhere", BindAddress: "10.0.2.1", Port: anyPort, ClientSubnet: "10.0.2.0/24", ModelAPIs: access, MaxRunSpendUSD: "5.00"},
		},
		State: config.StateConfig{Dir: in("state"), MaxBytes: 1 << 30},
	}
	writeFile(t, cfg.TLS.ClientCAFile, "CERTIFICATE", issuer.certificate.Raw)
	issuer.writePair(t, cfg.TLS.CertFile, cfg.TLS.KeyFile, &x509.Certificate{DNSNames: []string{"mags.internal"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	issuer.writePair(t, cfg.RunLookup.ClientCertFile, cfg.RunLookup.ClientKeyFile, &x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err := os.Mkdir(cfg.State.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return &fixture{Config: cfg, issuer: issuer, platform: platform, keys: store.Memory}
}

// start runs MAGS with a stand-in as its vendor.
func (f *fixture) start(t *testing.T, vendor http.HandlerFunc) (*App, Addresses) {
	t.Helper()
	return f.startAt(t, vendor, now)
}

// anyPort stands for a free port in the config of a test, which must name one.
const anyPort = 1

// listenHere listens on this host in place of an address that it does not have.
func listenHere(network, address string) (net.Listener, error) {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if port == strconv.Itoa(anyPort) {
		port = "0"
	}
	return net.Listen(network, net.JoinHostPort("127.0.0.1", port))
}

func (f *fixture) startAt(t *testing.T, vendor http.HandlerFunc, now func() time.Time) (*App, Addresses) {
	t.Helper()
	app, err := newApp(f.Config, outside{vendor: standin.Start(t, standin.Host, vendor).Client(), modelAPIs: modelAPIs, now: now})
	if err != nil {
		t.Fatal(err)
	}
	app.listen = listenHere
	addresses, err := app.Start()
	if err != nil {
		t.Fatal(err)
	}
	return app, addresses
}

// build makes an App without a vendor.
func (f *fixture) build() (*App, error) {
	return newApp(f.Config, outside{vendor: new(vendorclient.Client), modelAPIs: modelAPIs, now: now})
}

func shutdown(t *testing.T, app *App, limit time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	if err := app.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
}

func send(t *testing.T, client *http.Client, method, url string, content []byte, header map[string]string) (int, string) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), method, url, bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range header {
		request.Header.Set(name, value)
	}
	return do(client, request)
}

func do(client *http.Client, request *http.Request) (int, string) {
	response, err := client.Do(request)
	if err != nil {
		return 0, err.Error()
	}
	defer response.Body.Close()
	text, err := io.ReadAll(response.Body)
	if err != nil {
		return response.StatusCode, "broken off: " + err.Error()
	}
	return response.StatusCode, string(text)
}

func ask(t *testing.T, address string) (int, string) {
	t.Helper()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DisableCompression: true}}
	return do(client, request(t, "http://"+address))
}

// request is a request of a run to a model.
func request(t *testing.T, door string) *http.Request {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, door+"/v1/messages?beta=true", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"X-Api-Key": identity, "Content-Type": "application/json", "Anthropic-Version": "2023-06-01"} {
		request.Header.Set(name, value)
	}
	return request
}

func (f *fixture) ledgerPath() string { return filepath.Join(f.State.Dir, runID+".jsonl") }

func (f *fixture) ledger(t *testing.T) string {
	t.Helper()
	content, err := os.ReadFile(f.ledgerPath())
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func TestARunFromItsFirstRequestToItsLedger(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	vendor := func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, answer) }
	app, addresses := f.start(t, vendor)
	health := func() (int, string) {
		return send(t, f.issuer.caller(t, "/service/execution"), http.MethodGet, "https://"+addresses.Control+"/health", nil, nil)
	}
	if status, text := health(); status != 200 || !strings.Contains(text, `"ready":true`) {
		t.Fatalf("health: %d %s", status, text)
	}
	// The mutual TLS of the health address holds, and the door of a scope is
	// no way to it.
	if status, text := send(t, f.issuer.caller(t, ""), http.MethodGet, "https://"+addresses.Control+"/health", nil, nil); status != 0 {
		t.Errorf("a caller without a certificate: %d %s", status, text)
	}
	old := f.issuer.caller(t, "/service/execution")
	old.Transport.(*http.Transport).TLSClientConfig.MaxVersion = tls.VersionTLS12
	if status, text := send(t, old, http.MethodGet, "https://"+addresses.Control+"/health", nil, nil); status != 0 {
		t.Errorf("a caller with TLS 1.2 only: %d %s", status, text)
	}
	if status, _ := send(t, http.DefaultClient, http.MethodGet, "http://"+addresses.Scopes[0]+"/health", nil, nil); status != 403 {
		t.Errorf("health at the door of a scope: %d", status)
	}

	if status, text := ask(t, addresses.Scopes[0]); status != 200 || text != answer {
		t.Fatalf("%d %s", status, text)
	}
	if status, text := ask(t, addresses.Scopes[1]); status != 0 {
		t.Errorf("a client from outside the scope's network: %d %s", status, text)
	}
	if text := f.ledger(t); strings.Count(text, "\n") != 3 || !strings.Contains(text, `"charged_usd":"0.000400000"`) {
		t.Errorf("ledger %s", text)
	}
	if status, text := health(); status != 200 ||
		!strings.Contains(text, `"scopes":[{"name":"agents","refused_run_identities":1},{"name":"elsewhere","refused_run_identities":0}]`) {
		t.Errorf("health: %d %s", status, text)
	}
	shutdown(t, app, 10*time.Second)
	if app.started.Load() {
		t.Error("it says that it runs")
	}
	for _, address := range append(addresses.Scopes, addresses.Control) {
		if connection, err := net.Dial("tcp", address); err == nil {
			connection.Close()
			t.Errorf("%s still listens", address)
		}
	}

	// A new MAGS on the same folder goes on where the first one stopped.
	app, addresses = f.start(t, vendor)
	if status, _ := ask(t, addresses.Scopes[0]); status != 200 {
		t.Errorf("after a restart: %d", status)
	}
	if text := f.ledger(t); strings.Count(text, "\n") != 5 {
		t.Errorf("ledger %s", text)
	}
	if err := app.store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := app.Shutdown(t.Context()); !errors.Is(err, os.ErrClosed) {
		t.Errorf("Shutdown = %v", err)
	}
}

// The way from the platform and from the secret store to a run, over the real
// connections: a run that is stopped is cut off, and a replaced key goes out
// with the next request.
func TestWhatChangesWhileMAGSRuns(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	var got atomic.Value
	hold := make(chan struct{}, 1)
	app, addresses := f.start(t, func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.Header.Get("X-Api-Key"))
		select {
		case <-hold:
			_, _ = io.WriteString(w, answer[:50])
			_ = http.NewResponseController(w).Flush()
			time.AfterFunc(1500*time.Millisecond, f.platform.stop)
			<-r.Context().Done()
		default:
			_, _ = io.WriteString(w, answer)
		}
	})
	for _, want := range []string{key, key + "-2"} {
		f.keys.PutSecret("agent-runs", want)
		if status, text := ask(t, addresses.Scopes[0]); status != 200 || got.Load() != want {
			t.Errorf("%d %s with the key %v, want %s", status, text, got.Load(), want)
		}
	}
	hold <- struct{}{}
	start := time.Now()
	if _, text := ask(t, addresses.Scopes[0]); !strings.HasPrefix(text, "broken off: ") {
		t.Errorf("a stopped run got %q", text)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("it was cut off after %v", took)
	}
	if status, text := ask(t, addresses.Scopes[0]); status != 403 || !strings.Contains(text, "run_identity_refused") {
		t.Errorf("a stopped run: %d %s", status, text)
	}
	shutdown(t, app, 10*time.Second)
}

func TestHealthWithoutAKey(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	app, addresses := f.start(t, http.NotFound)
	f.keys.PutSecret("agent-runs", "no key")
	if status, text := send(t, f.issuer.caller(t, "/service/execution"), http.MethodGet, "https://"+addresses.Control+"/health", nil, nil); status != 200 ||
		!strings.Contains(text, `"ready":false`) || !strings.Contains(text, `"vendor_keys":"unavailable"`) {
		t.Errorf("health: %d %s", status, text)
	}
	shutdown(t, app, 10*time.Second)
}

// Who starts runs has to hear that none can be served, before one starts for
// nothing. In both cases MAGS could serve runs when it started.
func TestHealthWhileNoNewRunCanBeServed(t *testing.T) {
	t.Parallel()

	vendor := func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, answer) }
	for _, test := range []struct {
		name, refusal, readiness string
		// maxBytes is state.max_bytes, and later is what time it is from the
		// change on.
		maxBytes int64
		later    time.Duration
		change   func(t *testing.T, f *fixture)
	}{
		{"no room for a ledger", "503 ", `"vendor_keys":"ready","spend_records":"unavailable","model_prices":"ready"`, spend.MaxLedgerBytes + 1<<20, 10 * time.Second, func(t *testing.T, f *fixture) {
			if err := os.WriteFile(filepath.Join(f.State.Dir, "run-1111111111111111.jsonl"), make([]byte, 2<<20), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"the prices have ended", "403 ", `"vendor_keys":"ready","spend_records":"ready","model_prices":"unavailable"`, 1 << 30, 200 * 24 * time.Hour, func(*testing.T, *fixture) {}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			f.State.MaxBytes = test.maxBytes
			f.platform.expires = now().Add(300 * 24 * time.Hour)
			var ahead atomic.Int64
			app, addresses := f.startAt(t, vendor, func() time.Time { return now().Add(time.Duration(ahead.Load())) })
			health := func(want string) {
				t.Helper()
				if status, text := send(t, f.issuer.caller(t, "/service/execution"), http.MethodGet, "https://"+addresses.Control+"/health", nil, nil); status != 200 || !strings.Contains(text, want) {
					t.Errorf("health: %d %s, want %s", status, text, want)
				}
			}
			health(`{"status":"healthy","ready":true,`)
			test.change(t, f)
			ahead.Store(int64(test.later))
			health(`{"status":"unhealthy","ready":false,`)
			health(test.readiness)
			if status, text := ask(t, addresses.Scopes[0]); !strings.HasPrefix(fmt.Sprint(status, " "), test.refusal) {
				t.Errorf("a new run: %d %s, want %s", status, text, test.refusal)
			}
			shutdown(t, app, 10*time.Second)
		})
	}
}

// One scope without a price is enough to be not ready. One model without a
// price isn't.
func TestEveryScopeNeedsAModelWithAPrice(t *testing.T) {
	t.Parallel()

	api := modelAPIs[0]
	with := func(models ...string) door.Scope {
		return door.Scope{ModelAPIs: []door.Access{{API: api, Models: models}}}
	}
	both := door.Scope{ModelAPIs: append(with("old").ModelAPIs, with("claude-sonnet-5-5").ModelAPIs...)}
	for name, test := range map[string]struct {
		scopes []door.Scope
		want   bool
	}{
		"a price":                       {[]door.Scope{with("claude-sonnet-5-5")}, true},
		"one of two models":             {[]door.Scope{with("old", "claude-sonnet-5-5")}, true},
		"the second model API":          {[]door.Scope{both}, true},
		"none":                          {[]door.Scope{with("old")}, false},
		"none on the second scope":      {[]door.Scope{with("claude-sonnet-5-5"), with("old")}, false},
		"none on the first of two":      {[]door.Scope{with("old"), with("claude-sonnet-5-5")}, false},
		"a scope without any model API": {[]door.Scope{{}}, false},
	} {
		if got := havePrices(test.scopes, now()); got != test.want {
			t.Errorf("%s: %v, want %v", name, got, test.want)
		}
	}
}

func TestShutdownLetsARequestEnd(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	arrived := make(chan struct{})
	app, addresses := f.start(t, func(w http.ResponseWriter, _ *http.Request) {
		close(arrived)
		time.Sleep(300 * time.Millisecond)
		_, _ = io.WriteString(w, answer)
	})
	done := make(chan string)
	go func() {
		_, text := ask(t, addresses.Scopes[0])
		done <- text
	}()
	<-arrived
	shutdown(t, app, 20*time.Second)
	if text := <-done; text != answer {
		t.Errorf("answer %q", text)
	}
	if text := f.ledger(t); !strings.Contains(text, `"charged_usd":"0.000400000"`) {
		t.Errorf("ledger %s", text)
	}
	// Nobody is asked about a run any more.
	if _, err := app.runs.Begin(t.Context(), "another.identity", activeruns.Scope{Name: "agents"}, netip.Addr{}); err != activeruns.ErrNoAnswer {
		t.Errorf("after the end: %v", err)
	}
}

func TestShutdownCutsOffARequestThatDoesNotEnd(t *testing.T) {
	t.Parallel()
	// Go does not notice that a connection is gone once the run has sent a
	// byte after its request.
	for name, more := range map[string]string{"a run that waits": "", "a run that sends more": "P"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			shutdownCutsOff(t, more)
		})
	}
}

func shutdownCutsOff(t *testing.T, more string) {
	f := newFixture(t)
	arrived := make(chan struct{})
	// The settlement asks for the time, and takes long here.
	var stopping atomic.Bool
	now := func() time.Time {
		if stopping.Load() {
			time.Sleep(300 * time.Millisecond)
		}
		return now()
	}
	app, addresses := f.startAt(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, answer[:50])
		_ = http.NewResponseController(w).Flush()
		close(arrived)
		select {
		case <-r.Context().Done():
		case <-t.Context().Done():
		}
	}, now)
	connection, err := net.Dial("tcp", addresses.Scopes[0])
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if err := request(t, "http://"+addresses.Scopes[0]).Write(connection); err != nil {
		t.Fatal(err)
	}
	<-arrived
	if _, err := io.WriteString(connection, more); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // The server reads it.
	// Another MAGS can use the folder once the ledger has its last line, and
	// not before.
	free := make(chan string, 1)
	go func() {
		for t.Context().Err() == nil {
			if next, err := spend.Open(f.State.Dir, f.State.MaxBytes, now); err == nil {
				content, _ := os.ReadFile(f.ledgerPath())
				free <- string(content)
				next.Close()
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	stopping.Store(true)
	shutdown(t, app, 300*time.Millisecond)
	for name, text := range map[string]string{"when Shutdown returns": f.ledger(t), "when the folder is free": <-free} {
		if strings.Count(text, "\n") != 3 || strings.Contains(text, `"tokens"`) {
			t.Errorf("ledger %s: %s", name, text)
		}
	}
	response, err := http.ReadResponse(bufio.NewReader(connection), nil)
	if err != nil {
		t.Fatal(err)
	}
	if text, err := io.ReadAll(response.Body); err == nil {
		t.Errorf("the answer looks whole: %q", text)
	}
}

func TestStartListensForEveryoneOrNobody(t *testing.T) {
	t.Parallel()

	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	port := taken.Addr().(*net.TCPAddr).Port
	f := newFixture(t)
	app, err := f.build()
	if err != nil {
		t.Fatal(err)
	}
	defer app.store.Close()
	var opened []net.Listener
	app.listen = func(network, address string) (net.Listener, error) {
		listener, err := listenHere(network, address)
		if err == nil {
			opened = append(opened, listener)
		}
		return listener, err
	}
	fails := func(want string, others int) {
		t.Helper()
		opened = nil
		addresses, err := app.Start()
		if err == nil || !strings.HasPrefix(err.Error(), want) || addresses.Control != "" || addresses.Scopes != nil || len(opened) != others {
			t.Fatalf("Start = %v, %v, with %d listeners before it", addresses, err, len(opened))
		}
		if app.started.Load() {
			t.Error("it says that it has started")
		}
		for _, listener := range opened {
			if err := listener.Close(); !errors.Is(err, net.ErrClosed) {
				t.Errorf("%s still listens: %v", listener.Addr(), err)
			}
		}
	}
	app.cfg.HTTP.Port = port
	fails("listen for http: ", 0)
	app.cfg.HTTP.Port, app.cfg.Scopes[1].Port = anyPort, port
	fails("listen for scope elsewhere: ", 2)
}

func TestTheScopesFollowTheConfig(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	age := 7
	f.Scopes[1].MaxAnswerAgeSeconds, f.Scopes[1].MaxRunSpendUSD = &age, "0.25"
	f.Scopes[1].ModelAPIs = []config.ModelAPIConfig{{API: "anthropic-messages", KeyName: "research", Models: []string{"claude-sonnet-5-5", "claude-haiku-5-5"}}}
	got, err := scopesOf(f.Config, modelAPIs, now())
	api := modelAPIs[0]
	want := []door.Scope{
		{Name: "agents", MaxRunSpend: 5_000_000_000, MaxAnswerAge: 5 * time.Minute, ModelAPIs: []door.Access{{API: api, KeyName: "agent-runs", Models: []string{"claude-sonnet-5-5"}}}},
		{Name: "elsewhere", MaxRunSpend: 250_000_000, MaxAnswerAge: 7 * time.Second, ModelAPIs: []door.Access{{API: api, KeyName: "research", Models: []string{"claude-sonnet-5-5", "claude-haiku-5-5"}}}},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v, %v", got, err)
	}
}

func TestTheServersFollowTheConfig(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.HTTP.ReadTimeoutSeconds, f.HTTP.WriteTimeoutSeconds = 7, 8
	app, err := f.build()
	if err != nil {
		t.Fatal(err)
	}
	defer app.store.Close()
	if app.control.ReadTimeout != 7*time.Second || app.control.WriteTimeout != 8*time.Second || app.control.ErrorLog.Prefix() != "mags-http: " {
		t.Errorf("the server for health has %v, %v and %q", app.control.ReadTimeout, app.control.WriteTimeout, app.control.ErrorLog.Prefix())
	}
	for i, scope := range f.Scopes {
		if got := app.scopes[i].ErrorLog.Prefix(); got != "mags-scope-"+scope.Name+": " {
			t.Errorf("the log of scope %s starts with %q", scope.Name, got)
		}
	}
}

// Without t.Parallel, no other test writes to the log.
func TestAServerThatFailsIsInTheLog(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener.Close()
	server := &http.Server{}
	serve(server, listener)
	if !strings.Contains(logged.String(), "mags serve error: accept tcp") {
		t.Errorf("the log says %q", logged.String())
	}
	logged.Reset()
	server.Close()
	serve(server, listener)
	if logged.Len() != 0 {
		t.Errorf("after a stop the log says %q", logged.String())
	}
}

func TestWhatKeepsMAGSFromStarting(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		change func(*fixture) error
		want   string
	}{
		"an invalid config": {func(f *fixture) error { f.Scopes = nil; return nil }, "scopes must name"},
		"a model API that it does not know": {func(f *fixture) error {
			f.Scopes[1].ModelAPIs = []config.ModelAPIConfig{{API: "other", KeyName: "agent-runs", Models: []string{"m"}}}
			return nil
		}, `scopes[1].model_apis[0].api "other" is not known: use one of ["anthropic-messages"]`},
		"a model without a price": {func(f *fixture) error {
			f.Scopes[1].ModelAPIs = []config.ModelAPIConfig{{API: "anthropic-messages", KeyName: "agent-runs", Models: []string{"claude-sonnet-5-5", "claude-other"}}}
			return nil
		}, `scopes[1].model_apis[0].models: model "claude-other" is not in the price table`},
		"no folder for ledgers":                      {func(f *fixture) error { return os.Remove(f.State.Dir) }, "state.dir"},
		"a folder for ledgers that others can write": {func(f *fixture) error { return os.Chmod(f.State.Dir, 0o777) }, "state.dir"},
		"a folder with the login's key that others can write": {func(f *fixture) error {
			return os.Chmod(filepath.Dir(f.SecretStore.ClientKeyFile), 0o777)
		}, "secret_store."},
		"a folder with a certificate that others can write": {func(f *fixture) error {
			open := filepath.Join(filepath.Dir(f.State.Dir), "open")
			f.RunLookup.ClientKeyFile = filepath.Join(open, "client.key")
			return errors.Join(os.Mkdir(open, 0o700), os.WriteFile(f.RunLookup.ClientKeyFile, nil, 0o600), os.Chmod(open, 0o777))
		}, "run_lookup.client_key_file"},
		"no certificate for its questions": {func(f *fixture) error {
			return os.WriteFile(f.RunLookup.ClientCertFile, nil, 0o600)
		}, "load run_lookup.client_cert_file and client_key_file: "},
		"no certificate for the secret store": {func(f *fixture) error {
			return os.WriteFile(f.SecretStore.ClientCertFile, nil, 0o600)
		}, "secret_store.client_cert_file"},
		"a secret store that does not answer": {func(f *fixture) error { f.keys.SetAvailable(false); return nil }, "read the vendor keys: "},
		"a key that is not there": {func(f *fixture) error {
			f.Scopes[1].ModelAPIs = []config.ModelAPIConfig{{API: "anthropic-messages", KeyName: "missing", Models: []string{"claude-sonnet-5-5"}}}
			return nil
		}, `"missing"`},
		"a key that is none": {func(f *fixture) error { f.keys.PutSecret("agent-runs", "x"); return nil }, `the secret "agent-runs" is no key for anthropic-messages`},
	} {
		f := newFixture(t)
		if err := test.change(f); err != nil {
			t.Fatal(err)
		}
		if app, err := f.build(); err == nil {
			app.store.Close()
			t.Errorf("%s: it starts", name)
		} else if !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	f := newFixture(t)
	first, err := f.build()
	if err != nil {
		t.Fatal(err)
	}
	defer first.store.Close()
	if second, err := f.build(); err == nil || !strings.Contains(err.Error(), "another process uses this folder") {
		t.Errorf("a second MAGS on one folder: %v, %v", second, err)
	}
	first.listen = listenHere
	for _, test := range []struct {
		change func() error
		want   string
	}{
		{func() error { return os.WriteFile(f.TLS.ClientCAFile, []byte("x"), 0o600) }, "append client ca file: "},
		{func() error { return os.Remove(f.TLS.ClientCAFile) }, "read client ca file: "},
		{func() error { return os.Remove(f.TLS.CertFile) }, "load tls key pair: "},
	} {
		if err := test.change(); err != nil {
			t.Fatal(err)
		}
		if _, err := first.Start(); err == nil || !strings.HasPrefix(err.Error(), test.want) {
			t.Errorf("Start: %v, want %s", err, test.want)
		}
	}
}

// A price that ends while MAGS is stopped keeps it from starting, so that the
// owner learns of it before a run does.
func TestTheEndOfThePricesKeepsMAGSFromStarting(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	if app, err := New(f.Config, func() time.Time { return now().AddDate(10, 0, 0) }); err == nil || !strings.Contains(err.Error(), "use a MAGS with a newer price table") {
		t.Errorf("%v, %v", app, err)
	}
}

// New uses the vendor client of production. Everything else is newApp.
func TestNewUsesTheRealVendor(t *testing.T) {
	t.Parallel()

	app, err := New(newFixture(t).Config, now)
	if err != nil {
		t.Fatal(err)
	}
	app.store.Close()
}

// The model APIs of production are each known once.
func TestTheModelAPIs(t *testing.T) {
	t.Parallel()

	names := map[string]modelapi.API{}
	for _, api := range modelAPIs {
		names[api.Name()] = api
	}
	if len(names) != len(modelAPIs) || names["anthropic-messages"] == nil {
		t.Errorf("model APIs %v", names)
	}
}
