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
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"execution-substrate/es/contract"
	"execution-substrate/addons/mags/config"
	"execution-substrate/addons/mags/modelapi"
	"execution-substrate/addons/mags/spend"
	"execution-substrate/addons/mags/vendorclient/standin"
	"execution-substrate/addons/mags/vendorkeys"
)

const (
	runID  = "run-0123456789abcdef"
	body   = `{"model":"claude-sonnet-5-5","messages":[],"max_tokens":1000,"stream":true}`
	answer = `data: {"type":"message_start","message":{"model":"claude-sonnet-5-5","usage":{"input_tokens":100}}}` + "\n\n" +
		`data: {"type":"message_delta","usage":{"output_tokens":20}}` + "\n\n" + `data: {"type":"message_stop"}` + "\n\n"
)

// now is a clock that starts on a day on which the models have a price, so that
// the tests do not end with their prices.
func now() time.Time {
	return time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC).Add(time.Since(started))
}

var started = time.Now()

// issuer signs the certificates of MAGS and of its callers.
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

func writeFile(t *testing.T, path, kind string, content []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: content}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func testConfig(t *testing.T, issuer *issuer) config.Config {
	t.Helper()
	folder := t.TempDir()
	cfg := config.Config{
		HTTP:     config.HTTPConfig{BindAddress: "127.0.0.1", ReadTimeoutSeconds: 10, WriteTimeoutSeconds: 10, ShutdownTimeoutSeconds: 1},
		TLS:      config.TLSConfig{CertFile: filepath.Join(folder, "server.pem"), KeyFile: filepath.Join(folder, "server.key"), ClientCAFile: filepath.Join(folder, "clients.pem")},
		Security: config.SecurityConfig{BootstrapIssuerCommonName: "bootstrap-ca"},
		Lanes: []config.LaneConfig{
			{Name: "agents", BindAddress: "10.0.1.1", ClientSubnet: "127.0.0.0/8"},
			{Name: "elsewhere", BindAddress: "10.0.2.1", ClientSubnet: "10.0.2.0/24"},
		},
		State:      config.StateConfig{Dir: filepath.Join(folder, "state"), MaxBytes: 1 << 30},
		VendorKeys: config.VendorKeysConfig{Dir: filepath.Join(folder, "keys")},
	}
	leaf, key := issuer.sign(t, &x509.Certificate{DNSNames: []string{"mags.internal"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	encodedKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, cfg.TLS.CertFile, "CERTIFICATE", leaf.Raw)
	writeFile(t, cfg.TLS.KeyFile, "PRIVATE KEY", encodedKey)
	writeFile(t, cfg.TLS.ClientCAFile, "CERTIFICATE", issuer.certificate.Raw)
	if _, err := vendorkeys.New(cfg.VendorKeys.Dir).Import(modelapi.AnthropicMessages, "dev", strings.NewReader("sk-ant-api00-stand-in-key-for-tests")); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// start runs MAGS with a stand-in as its vendor.
func start(t *testing.T, cfg config.Config, vendor http.HandlerFunc) (*App, Addresses) {
	t.Helper()
	return startAt(t, cfg, vendor, now)
}

// listenHere listens on this host in place of an address that it does not have.
func listenHere(network, address string) (net.Listener, error) {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	return net.Listen(network, net.JoinHostPort("127.0.0.1", port))
}

func startAt(t *testing.T, cfg config.Config, vendor http.HandlerFunc, now func() time.Time) (*App, Addresses) {
	t.Helper()
	app, err := newApp(cfg, standin.Start(t, standin.Host, vendor).Client(), now)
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

func shutdown(t *testing.T, app *App, limit time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	if err := app.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
}

// allow gives the run an allowance, as ES does, and returns the run token.
func allow(t *testing.T, client *http.Client, address, lane string) string {
	t.Helper()
	token, err := contract.NewRunToken(runID)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := contract.Allowance{
		Schema: contract.AllowanceSchema, Run: contract.Run{ID: runID, TokenDigest: contract.RunTokenDigest(token)}, Lane: lane,
		DoorSettings: []byte(`{"model_apis":[{"api":"anthropic-messages","key_name":"dev","models":["claude-sonnet-5-5"]}],"max_run_spend_usd":"5.00"}`),
		EndsAt:       contract.FormatTime(now().Add(time.Hour)),
	}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if status, text := send(t, client, http.MethodPut, "https://"+address+"/v1/allowances/"+runID, encoded, nil); status != http.StatusCreated {
		t.Fatalf("PUT: %d %s", status, text)
	}
	return token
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

func ask(t *testing.T, address, token string) (int, string) {
	t.Helper()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DisableCompression: true}}
	return do(client, request(t, "http://"+address, token))
}

// request is a request of a run to a model.
func request(t *testing.T, door, token string) *http.Request {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, door+"/v1/messages?beta=true", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"X-Api-Key": token, "Content-Type": "application/json", "Anthropic-Version": "2023-06-01"} {
		request.Header.Set(name, value)
	}
	return request
}

func ledgerPath(cfg config.Config) string {
	return filepath.Join(cfg.State.Dir, "runs", runID, "ledger.jsonl")
}

func ledger(t *testing.T, cfg config.Config) string {
	t.Helper()
	content, err := os.ReadFile(ledgerPath(cfg))
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func TestARunFromItsAllowanceToItsLedger(t *testing.T) {
	t.Parallel()

	issuer := newIssuer(t)
	cfg := testConfig(t, issuer)
	app, addresses := start(t, cfg, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, answer) })
	es := issuer.caller(t, "/service/execution")

	if status, text := send(t, es, http.MethodGet, "https://"+addresses.Control+"/health", nil, nil); status != 200 || !strings.Contains(text, `"ready":true`) {
		t.Fatalf("health: %d %s", status, text)
	}
	// The mutual TLS of the control API holds, and the door of a lane is no
	// way into it.
	if status, text := send(t, issuer.caller(t, ""), http.MethodGet, "https://"+addresses.Control+"/health", nil, nil); status != 0 {
		t.Errorf("a caller without a certificate: %d %s", status, text)
	}
	if status, text := send(t, issuer.caller(t, "/service/deployment"), http.MethodPut, "https://"+addresses.Control+"/v1/allowances/"+runID, nil, nil); status != 403 {
		t.Errorf("another service: %d %s", status, text)
	}
	if status, _ := send(t, http.DefaultClient, http.MethodPut, "http://"+addresses.Lanes[0]+"/v1/allowances/"+runID, nil, nil); status != 403 {
		t.Errorf("an allowance at the door of a lane: %d", status)
	}

	token := allow(t, es, addresses.Control, "agents")
	if status, text := ask(t, addresses.Lanes[0], token); status != 200 || text != answer {
		t.Fatalf("%d %s", status, text)
	}
	if status, text := ask(t, addresses.Lanes[1], token); status != 0 {
		t.Errorf("a client from outside the lane's network: %d %s", status, text)
	}
	if text := ledger(t, cfg); strings.Count(text, "\n") != 3 || !strings.Contains(text, `"charged_usd":"0.000400000"`) {
		t.Errorf("ledger %s", text)
	}
	if status, text := send(t, es, http.MethodGet, "https://"+addresses.Control+"/health", nil, nil); status != 200 ||
		!strings.Contains(text, `"lanes":[{"name":"agents","refused_run_tokens":1},{"name":"elsewhere","refused_run_tokens":0}]`) {
		t.Errorf("health: %d %s", status, text)
	}
	shutdown(t, app, 10*time.Second)
	if app.started.Load() {
		t.Error("it says that it runs")
	}
	for _, address := range append(addresses.Lanes, addresses.Control) {
		if connection, err := net.Dial("tcp", address); err == nil {
			connection.Close()
			t.Errorf("%s still listens", address)
		}
	}

	// A new MAGS on the same folder goes on where the first one stopped.
	app, addresses = start(t, cfg, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, answer) })
	if status, _ := ask(t, addresses.Lanes[0], token); status != 200 {
		t.Errorf("after a restart: %d", status)
	}
	if text := ledger(t, cfg); strings.Count(text, "\n") != 5 {
		t.Errorf("ledger %s", text)
	}
	if err := app.store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := app.Shutdown(t.Context()); !errors.Is(err, os.ErrClosed) {
		t.Errorf("Shutdown = %v", err)
	}
}

func TestShutdownLetsARequestEnd(t *testing.T) {
	t.Parallel()

	issuer := newIssuer(t)
	cfg := testConfig(t, issuer)
	arrived := make(chan struct{})
	app, addresses := start(t, cfg, func(w http.ResponseWriter, _ *http.Request) {
		close(arrived)
		time.Sleep(300 * time.Millisecond)
		_, _ = io.WriteString(w, answer)
	})
	token := allow(t, issuer.caller(t, "/service/execution"), addresses.Control, "agents")
	done := make(chan string)
	go func() {
		_, text := ask(t, addresses.Lanes[0], token)
		done <- text
	}()
	<-arrived
	shutdown(t, app, 20*time.Second)
	if text := <-done; text != answer {
		t.Errorf("answer %q", text)
	}
	if text := ledger(t, cfg); !strings.Contains(text, `"charged_usd":"0.000400000"`) {
		t.Errorf("ledger %s", text)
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
	issuer := newIssuer(t)
	cfg := testConfig(t, issuer)
	arrived := make(chan struct{})
	// The settlement asks for the time, and takes long here.
	var stopping atomic.Bool
	now := func() time.Time {
		if stopping.Load() {
			time.Sleep(300 * time.Millisecond)
		}
		return now()
	}
	app, addresses := startAt(t, cfg, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, answer[:50])
		_ = http.NewResponseController(w).Flush()
		close(arrived)
		select {
		case <-r.Context().Done():
		case <-t.Context().Done():
		}
	}, now)
	token := allow(t, issuer.caller(t, "/service/execution"), addresses.Control, "agents")
	connection, err := net.Dial("tcp", addresses.Lanes[0])
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if err := request(t, "http://"+addresses.Lanes[0], token).Write(connection); err != nil {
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
			if next, err := spend.Open(cfg.State.Dir, cfg.State.MaxBytes, now); err == nil {
				content, _ := os.ReadFile(ledgerPath(cfg))
				free <- string(content)
				next.Close()
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	stopping.Store(true)
	shutdown(t, app, 300*time.Millisecond)
	for name, text := range map[string]string{"when Shutdown returns": ledger(t, cfg), "when the folder is free": <-free} {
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
	cfg := testConfig(t, newIssuer(t))
	app, err := newApp(cfg, nil, now)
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
		if err == nil || !strings.HasPrefix(err.Error(), want) || addresses.Control != "" || addresses.Lanes != nil || len(opened) != others {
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
	app.cfg.HTTP.Port, app.cfg.Lanes[1].Port = 0, port
	fails("listen for lane elsewhere: ", 2)
}

func TestTheServersFollowTheConfig(t *testing.T) {
	t.Parallel()

	cfg := testConfig(t, newIssuer(t))
	cfg.HTTP.ReadTimeoutSeconds, cfg.HTTP.WriteTimeoutSeconds = 7, 8
	app, err := newApp(cfg, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	defer app.store.Close()
	if app.control.ReadTimeout != 7*time.Second || app.control.WriteTimeout != 8*time.Second || app.control.ErrorLog.Prefix() != "mags-http: " {
		t.Errorf("the server for ES has %v, %v and %q", app.control.ReadTimeout, app.control.WriteTimeout, app.control.ErrorLog.Prefix())
	}
	for i, lane := range cfg.Lanes {
		if got := app.lanes[i].ErrorLog.Prefix(); got != "mags-lane-"+lane.Name+": " {
			t.Errorf("the log of lane %s starts with %q", lane.Name, got)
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

	issuer := newIssuer(t)
	for name, test := range map[string]struct {
		change func(*config.Config) error
		want   string
	}{
		"an invalid config": {func(c *config.Config) error { c.Lanes = nil; return nil }, "lanes must name"},
		"a state folder that others can write": {func(c *config.Config) error {
			return errors.Join(os.Mkdir(c.State.Dir, 0o700), os.Chmod(c.State.Dir, 0o777))
		}, "state.dir"},
		"a state folder that others can make first": {func(c *config.Config) error {
			open := filepath.Join(filepath.Dir(c.State.Dir), "open")
			c.State.Dir = filepath.Join(open, "state")
			return errors.Join(os.Mkdir(open, 0o700), os.Chmod(open, 0o777|os.ModeSticky))
		}, "before MAGS starts"},
		"a key folder that others can write": {func(c *config.Config) error { return os.Chmod(c.VendorKeys.Dir, 0o777) }, "vendor_keys.dir"},
	} {
		cfg := testConfig(t, issuer)
		if err := test.change(&cfg); err != nil {
			t.Fatal(err)
		}
		if app, err := newApp(cfg, nil, now); err == nil {
			app.store.Close()
			t.Errorf("%s: it starts", name)
		} else if !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	cfg := testConfig(t, issuer)
	first, err := newApp(cfg, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	defer first.store.Close()
	if second, err := newApp(cfg, nil, now); err == nil || !strings.Contains(err.Error(), "another process uses this folder") {
		t.Errorf("a second MAGS on one folder: %v, %v", second, err)
	}
	first.listen = listenHere
	for _, test := range []struct {
		change func() error
		want   string
	}{
		{func() error { return os.WriteFile(cfg.TLS.ClientCAFile, []byte("x"), 0o600) }, "append client ca file: "},
		{func() error { return os.Remove(cfg.TLS.ClientCAFile) }, "read client ca file: "},
		{func() error { return os.Remove(cfg.TLS.CertFile) }, "load tls key pair: "},
	} {
		if err := test.change(); err != nil {
			t.Fatal(err)
		}
		if _, err := first.Start(); err == nil || !strings.HasPrefix(err.Error(), test.want) {
			t.Errorf("Start: %v, want %s", err, test.want)
		}
	}
}

// New uses the vendor client of production. Everything else is newApp.
func TestNewUsesTheRealVendor(t *testing.T) {
	t.Parallel()

	app, err := New(testConfig(t, newIssuer(t)))
	if err != nil {
		t.Fatal(err)
	}
	app.store.Close()
}
