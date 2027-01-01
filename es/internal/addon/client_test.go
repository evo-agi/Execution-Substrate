package addon

import (
	"bufio"
	"bytes"
	"compress/gzip"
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
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	esconfig "execution-substrate/es/config"
)

const (
	addonTestSPIFFEID           = "spiffe://execution.internal/service/example"
	addonTestOtherSPIFFEID      = "spiffe://execution.internal/service/other"
	addonTestClientSPIFFEID     = "spiffe://execution.internal/service/execution"
	addonTestName               = "example"
	addonTestAnswerMarker       = "addon-answer-marker"
	addonTestLongTimeoutSeconds = 60
	addonTestReadyBody          = `{"status":"healthy","ready":true}`
)

var addonTestSerial atomic.Int64

type addonTestCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newAddonTestCA(t *testing.T) *addonTestCA {
	t.Helper()
	return newAddonTestCAWithName(t, "addon test root")
}

func newAddonTestCAWithName(t *testing.T, commonName string) *addonTestCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(addonTestSerial.Add(1)),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &addonTestCA{
		cert: cert,
		key:  key,
		pem:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
}

type addonTestCertSpec struct {
	issuer      *addonTestCA
	uris        []string
	dnsNames    []string
	ipAddresses []net.IP
	notBefore   time.Time
	notAfter    time.Time
	extKeyUsage []x509.ExtKeyUsage
	isCA        bool
	keyUsage    x509.KeyUsage
}

type addonTestIssuedCert struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	tlsCert tls.Certificate
	certPEM []byte
	keyPEM  []byte
}

func (ca *addonTestCA) issue(t *testing.T, spec addonTestCertSpec) *addonTestIssuedCert {
	t.Helper()
	if spec.issuer == nil {
		spec.issuer = ca
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	notBefore := spec.notBefore
	if notBefore.IsZero() {
		notBefore = now.Add(-time.Hour)
	}
	notAfter := spec.notAfter
	if notAfter.IsZero() {
		notAfter = now.Add(time.Hour)
	}
	extKeyUsage := spec.extKeyUsage
	if len(extKeyUsage) == 0 && !spec.isCA {
		extKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	keyUsage := x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	if spec.keyUsage != 0 {
		keyUsage = spec.keyUsage
	} else if spec.isCA {
		keyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(addonTestSerial.Add(1)),
		Subject:               pkix.Name{CommonName: "addon test certificate"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  spec.isCA,
		BasicConstraintsValid: true,
		KeyUsage:              keyUsage,
		ExtKeyUsage:           extKeyUsage,
		DNSNames:              spec.dnsNames,
		IPAddresses:           spec.ipAddresses,
	}
	for _, raw := range spec.uris {
		parsed, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		template.URIs = append(template.URIs, parsed)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, spec.issuer.cert, &key.PublicKey, spec.issuer.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return &addonTestIssuedCert{
		cert:    cert,
		key:     key,
		tlsCert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert},
		certPEM: certPEM,
		keyPEM:  keyPEM,
	}
}

type addonTestFixture struct {
	ca             *addonTestCA
	otherCA        *addonTestCA
	dir            string
	rootCAFile     string
	clientCertFile string
	clientKeyFile  string
	clientCert     *x509.Certificate
}

func newAddonTestFixture(t *testing.T) *addonTestFixture {
	t.Helper()
	dir := t.TempDir()
	ca := newAddonTestCA(t)
	otherCA := newAddonTestCA(t)
	rootCAFile := filepath.Join(dir, "root-ca.pem")
	if err := os.WriteFile(rootCAFile, ca.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	client := ca.issue(t, addonTestCertSpec{
		uris:        []string{addonTestClientSPIFFEID},
		extKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	clientCertFile := filepath.Join(dir, "client-cert.pem")
	clientKeyFile := filepath.Join(dir, "client-key.pem")
	if err := os.WriteFile(clientCertFile, client.certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clientKeyFile, client.keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return &addonTestFixture{
		ca:             ca,
		otherCA:        otherCA,
		dir:            dir,
		rootCAFile:     rootCAFile,
		clientCertFile: clientCertFile,
		clientKeyFile:  clientKeyFile,
		clientCert:     client.cert,
	}
}

func (f *addonTestFixture) settings(t *testing.T, healthURL string, timeoutSeconds int) esconfig.AddonConfig {
	t.Helper()
	return esconfig.AddonConfig{
		Name:           addonTestName,
		HealthURL:      healthURL,
		SPIFFEID:       addonTestSPIFFEID,
		ClientCertFile: f.clientCertFile,
		ClientKeyFile:  f.clientKeyFile,
		RootCAFile:     f.rootCAFile,
		TimeoutSeconds: timeoutSeconds,
	}
}

func (f *addonTestFixture) serverTLSConfig(t *testing.T, issued *addonTestIssuedCert, clientAuth tls.ClientAuthType) *tls.Config {
	t.Helper()
	config := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{issued.tlsCert},
	}
	if clientAuth != tls.NoClientCert {
		clientCAs := x509.NewCertPool()
		clientCAs.AddCert(f.ca.cert)
		config.ClientAuth = clientAuth
		config.ClientCAs = clientCAs
	}
	return config
}

func (f *addonTestFixture) defaultServerCert(t *testing.T) *addonTestIssuedCert {
	t.Helper()
	return f.ca.issue(t, addonTestCertSpec{uris: []string{addonTestSPIFFEID}})
}

func startAddonTestHTTPServer(t *testing.T, tlsConfig *tls.Config, handler http.Handler) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler, TLSConfig: tlsConfig}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(tls.NewListener(listener, tlsConfig))
	}()
	t.Cleanup(func() {
		_ = server.Close()
		_ = listener.Close()
		<-done
	})
	return "https://" + listener.Addr().String() + "/health"
}

func startAddonTestTLSServer(t *testing.T, f *addonTestFixture, handler http.Handler) string {
	t.Helper()
	issued := f.defaultServerCert(t)
	return startAddonTestHTTPServer(t, f.serverTLSConfig(t, issued, tls.RequireAndVerifyClientCert), handler)
}

func newAddonTestClient(t *testing.T, f *addonTestFixture, healthURL string, timeoutSeconds int) *Client {
	t.Helper()
	client, err := New(f.settings(t, healthURL, timeoutSeconds))
	if err != nil {
		t.Fatalf("New(%s): %v", healthURL, err)
	}
	return client
}

func checkAddonTestError(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("CheckReady returned nil, want an error containing %q", want)
	}
	t.Logf("error: %v", err)
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q does not contain %q", err.Error(), want)
	}
	if !strings.Contains(err.Error(), addonTestName) {
		t.Fatalf("error %q does not name the add-on %q", err.Error(), addonTestName)
	}
	if strings.ContainsAny(err.Error(), "\r\n") {
		t.Fatalf("error %q is not one line", err.Error())
	}
}

func TestNewReadsFilesAndAsksNothing(t *testing.T) {
	f := newAddonTestFixture(t)
	var calls atomic.Int32
	healthURL := startAddonTestTLSServer(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
	}))
	client, err := New(f.settings(t, healthURL, addonTestLongTimeoutSeconds))
	if err != nil || client == nil {
		t.Fatalf("New: client=%v err=%v", client != nil, err)
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("New made %d request(s), want none", got)
	}
}

func TestNewRefusesUnreadableOrWrongTypeFiles(t *testing.T) {
	f := newAddonTestFixture(t)
	missing := filepath.Join(f.dir, "missing")
	directory := filepath.Join(f.dir, "directory")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	emptyRootCA := filepath.Join(f.dir, "empty-root-ca.pem")
	if err := os.WriteFile(emptyRootCA, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	badRootCA := filepath.Join(f.dir, "bad-root-ca.pem")
	if err := os.WriteFile(badRootCA, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	healthURL := "https://127.0.0.1:1/health"
	tests := []struct {
		name string
		want string
		edit func(*esconfig.AddonConfig)
	}{
		{"empty client certificate", "client_cert_file is required", func(c *esconfig.AddonConfig) { c.ClientCertFile = "" }},
		{"missing client certificate", "load client certificate", func(c *esconfig.AddonConfig) { c.ClientCertFile = missing }},
		{"directory as client certificate", "load client certificate", func(c *esconfig.AddonConfig) { c.ClientCertFile = directory }},
		{"missing client key", "load client certificate", func(c *esconfig.AddonConfig) { c.ClientKeyFile = missing }},
		{"empty client key", "client_key_file is required", func(c *esconfig.AddonConfig) { c.ClientKeyFile = "" }},
		{"missing root CA", "read root ca", func(c *esconfig.AddonConfig) { c.RootCAFile = missing }},
		{"directory as root CA", "read root ca", func(c *esconfig.AddonConfig) { c.RootCAFile = directory }},
		{"empty root CA", "no valid certificates found", func(c *esconfig.AddonConfig) { c.RootCAFile = emptyRootCA }},
		{"bad root CA", "no valid certificates found", func(c *esconfig.AddonConfig) { c.RootCAFile = badRootCA }},
		{"empty health url", "health_url is required", func(c *esconfig.AddonConfig) { c.HealthURL = "" }},
		{"malformed health url", "health_url must be an absolute https URL", func(c *esconfig.AddonConfig) { c.HealthURL = "http://example" }},
		{"missing spiffe id", "spiffe_id is required", func(c *esconfig.AddonConfig) { c.SPIFFEID = "" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			settings := f.settings(t, healthURL, addonTestLongTimeoutSeconds)
			test.edit(&settings)
			client, err := New(settings)
			if err == nil || client != nil {
				t.Fatalf("New accepted %s: client=%v", test.name, client != nil)
			}
			t.Logf("%s: %v", test.name, err)
			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf("New() = %v, want an error containing %q", err, test.want)
			}
		})
	}
}

func TestCheckReadyAcceptsReadyAnswerAndSendsClientCertificate(t *testing.T) {
	f := newAddonTestFixture(t)
	seen := make(chan []byte, 1)
	healthURL := startAddonTestTLSServer(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/health" || r.URL.RawQuery != "" {
			t.Errorf("request = %s %s?%s", r.Method, r.URL.Path, r.URL.RawQuery)
		}
		if got := r.Header.Get("Accept-Encoding"); got != "" {
			t.Errorf("Accept-Encoding = %q, want empty (no decompression)", got)
		}
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			t.Error("server saw no client certificate")
		} else {
			seen <- r.TLS.PeerCertificates[0].Raw
		}
		_, _ = io.WriteString(w, addonTestReadyBody)
	}))
	client := newAddonTestClient(t, f, healthURL, addonTestLongTimeoutSeconds)
	if err := client.CheckReady(context.Background()); err != nil {
		t.Fatalf("CheckReady: %v", err)
	}
	select {
	case got := <-seen:
		if !bytes.Equal(got, f.clientCert.Raw) {
			t.Fatal("server saw a client certificate other than the entry's")
		}
	case <-time.After(60 * time.Second):
		t.Fatal("server did not report the client certificate")
	}
}

func TestCheckReadyAcceptsOtherFieldsAndWhitespace(t *testing.T) {
	f := newAddonTestFixture(t)
	body := " \n{\"status\":\"healthy\",\"ready\":true,\"extra\":{\"a\":[1,true,null]}}\n "
	healthURL := startAddonTestTLSServer(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	client := newAddonTestClient(t, f, healthURL, addonTestLongTimeoutSeconds)
	if err := client.CheckReady(context.Background()); err != nil {
		t.Fatalf("CheckReady: %v", err)
	}
}

func TestCheckReadyRefusesBadAnswerBodies(t *testing.T) {
	f := newAddonTestFixture(t)
	gzipBody := func(t *testing.T) []byte {
		t.Helper()
		var buffer bytes.Buffer
		writer := gzip.NewWriter(&buffer)
		writer.Name = addonTestAnswerMarker
		body := `{"status":"healthy","ready":true,"marker":"` + addonTestAnswerMarker + `"}`
		if _, err := writer.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return buffer.Bytes()
	}(t)
	wantError := func(text string) string {
		return "add-on " + addonTestName + " is not ready: " + text
	}
	wantStatus := wantError(`health answer status is not "healthy"`)
	wantReady := wantError("health answer ready is not true")
	wantNoStatus := wantError("health answer has no status")
	wantNoReady := wantError("health answer has no ready")
	wantRepeated := wantError("health answer body repeats a key")
	wantNotObject := wantError("health answer body is not one JSON object")
	tests := []struct {
		name   string
		body   []byte
		header http.Header
		want   string
	}{
		{"status another word",
			[]byte(`{"status":"unhealthy","ready":true,"marker":"` + addonTestAnswerMarker + `"}`), nil, wantStatus},
		{"status wrong type",
			[]byte(`{"status":1,"ready":true,"marker":"` + addonTestAnswerMarker + `"}`), nil, wantStatus},
		{"ready false",
			[]byte(`{"status":"healthy","ready":false,"marker":"` + addonTestAnswerMarker + `"}`), nil, wantReady},
		{"ready string true",
			[]byte(`{"status":"healthy","ready":"true","marker":"` + addonTestAnswerMarker + `"}`), nil, wantReady},
		{"ready number one",
			[]byte(`{"status":"healthy","ready":1,"marker":"` + addonTestAnswerMarker + `"}`), nil, wantReady},
		{"status missing",
			[]byte(`{"ready":true,"marker":"` + addonTestAnswerMarker + `"}`), nil, wantNoStatus},
		{"ready missing",
			[]byte(`{"status":"healthy","marker":"` + addonTestAnswerMarker + `"}`), nil, wantNoReady},
		{"status in another case",
			[]byte(`{"Status":"healthy","ready":true,"marker":"` + addonTestAnswerMarker + `"}`), nil, wantNoStatus},
		{"ready in another case",
			[]byte(`{"status":"healthy","Ready":true,"marker":"` + addonTestAnswerMarker + `"}`), nil, wantNoReady},
		{"status twice",
			[]byte(`{"status":"healthy","status":"healthy","ready":true,"marker":"` + addonTestAnswerMarker + `"}`),
			nil, wantRepeated},
		{"ready twice",
			[]byte(`{"status":"healthy","ready":true,"ready":true,"marker":"` + addonTestAnswerMarker + `"}`),
			nil, wantRepeated},
		{"list instead of object",
			[]byte(`[{"status":"healthy","ready":true,"marker":"` + addonTestAnswerMarker + `"}]`), nil, wantNotObject},
		{"scalar instead of object", []byte(`"` + addonTestAnswerMarker + `"`), nil, wantNotObject},
		{"nothing", nil, nil, wantNotObject},
		{"two objects",
			[]byte(`{"status":"healthy","ready":true,"marker":"` + addonTestAnswerMarker + `"}` + addonTestReadyBody),
			nil, wantNotObject},
		{"truncated object",
			[]byte(`{"status":"healthy","ready":true,"marker":"` + addonTestAnswerMarker + `"`), nil, wantNotObject},
		{"trailing garbage",
			[]byte(`{"status":"healthy","ready":true,"marker":"` + addonTestAnswerMarker + `"} ` + addonTestAnswerMarker),
			nil, wantNotObject},
		{"broken JSON", []byte(`{"marker":"` + addonTestAnswerMarker + `","status":`), nil, wantNotObject},
		{"non-string key", []byte(`{1:"` + addonTestAnswerMarker + `"}`), nil, wantNotObject},
		{"gzip body is not decompressed", gzipBody, http.Header{"Content-Encoding": {"gzip"}}, wantNotObject},
		{
			"refusal does not repeat status bytes",
			[]byte(`{"status":"` + addonTestAnswerMarker + `","ready":true}`),
			nil,
			wantStatus,
		},
		{
			"refusal does not repeat key bytes",
			[]byte(`{"status":"healthy","ready":true,"` + addonTestAnswerMarker + `":1,"` +
				addonTestAnswerMarker + `":2}`),
			nil,
			wantRepeated,
		},
		{
			"nested key twice",
			[]byte(`{"status":"healthy","ready":true,"marker":"` + addonTestAnswerMarker +
				`","extra":{"a":1,"a":2}}`),
			nil,
			wantRepeated,
		},
		{
			"deeper nested key twice",
			[]byte(`{"status":"healthy","ready":true,"marker":"` + addonTestAnswerMarker +
				`","extra":{"inner":{"a":1,"a":2}}}`),
			nil,
			wantRepeated,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			healthURL := startAddonTestTLSServer(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Addon-Answer-Marker", addonTestAnswerMarker)
				for key, values := range test.header {
					for _, value := range values {
						w.Header().Add(key, value)
					}
				}
				_, _ = w.Write(test.body)
			}))
			client := newAddonTestClient(t, f, healthURL, addonTestLongTimeoutSeconds)
			err := client.CheckReady(context.Background())
			if err == nil {
				t.Fatalf("CheckReady accepted %s", test.name)
			}
			t.Logf("%s: %v", test.name, err)
			if err.Error() != test.want {
				t.Fatalf("CheckReady() = %q, want %q", err.Error(), test.want)
			}
			if strings.Contains(err.Error(), addonTestAnswerMarker) {
				t.Fatalf("error repeats answer bytes: %q", err.Error())
			}
		})
	}
}

func readyBodyOfSize(t *testing.T, size int) []byte {
	t.Helper()
	prefix := []byte(`{"status":"healthy","ready":true,"pad":"`)
	suffix := []byte(`"}`)
	if size < len(prefix)+len(suffix) {
		t.Fatalf("size %d is too small", size)
	}
	body := append([]byte(nil), prefix...)
	body = append(body, bytes.Repeat([]byte("x"), size-len(prefix)-len(suffix))...)
	body = append(body, suffix...)
	if len(body) != size {
		t.Fatalf("built body length %d, want %d", len(body), size)
	}
	return body
}

func TestCheckReadyBoundsTheBodyAt64KiB(t *testing.T) {
	f := newAddonTestFixture(t)
	healthURL := startAddonTestTLSServer(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(readyBodyOfSize(t, 64*1024))
	}))
	client := newAddonTestClient(t, f, healthURL, addonTestLongTimeoutSeconds)
	if err := client.CheckReady(context.Background()); err != nil {
		t.Fatalf("64 KiB answer refused: %v", err)
	}

	healthURL = startAddonTestTLSServer(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(readyBodyOfSize(t, 64*1024+1))
	}))
	client = newAddonTestClient(t, f, healthURL, addonTestLongTimeoutSeconds)
	err := client.CheckReady(context.Background())
	checkAddonTestError(t, err, "larger than 64 KiB")
}

func TestCheckReadyRefusesUnexpectedStatusCodes(t *testing.T) {
	f := newAddonTestFixture(t)
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{"201", http.StatusCreated, addonTestReadyBody},
		{"204", http.StatusNoContent, ""},
		{"503", http.StatusServiceUnavailable, addonTestReadyBody},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			healthURL := startAddonTestTLSServer(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(test.status)
				_, _ = io.WriteString(w, test.body)
			}))
			client := newAddonTestClient(t, f, healthURL, addonTestLongTimeoutSeconds)
			err := client.CheckReady(context.Background())
			checkAddonTestError(t, err, fmt.Sprintf("status is %d, want 200", test.status))
		})
	}
}

func TestCheckReadyDoesNotFollowRedirect(t *testing.T) {
	f := newAddonTestFixture(t)
	var goodCalls atomic.Int32
	goodURL := startAddonTestTLSServer(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		goodCalls.Add(1)
		_, _ = io.WriteString(w, addonTestReadyBody)
	}))
	var redirectCalls atomic.Int32
	redirectURL := startAddonTestTLSServer(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectCalls.Add(1)
		w.Header().Set("Location", goodURL)
		w.WriteHeader(http.StatusMovedPermanently)
	}))
	client := newAddonTestClient(t, f, redirectURL, addonTestLongTimeoutSeconds)
	err := client.CheckReady(context.Background())
	checkAddonTestError(t, err, "status is 301, want 200")
	if got := redirectCalls.Load(); got != 1 {
		t.Fatalf("redirecting server called %d times, want 1", got)
	}
	if got := goodCalls.Load(); got != 0 {
		t.Fatalf("redirect destination called %d times, want 0", got)
	}
}

func TestCheckReadyRefusesWrongServerCertificate(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name string
		spec addonTestCertSpec
		want string
	}{
		{"another SPIFFE ID", addonTestCertSpec{uris: []string{addonTestOtherSPIFFEID}}, "SPIFFE ID"},
		{"two SPIFFE IDs", addonTestCertSpec{uris: []string{addonTestSPIFFEID, addonTestOtherSPIFFEID}}, "SPIFFE ID"},
		{
			"no URI SAN but right host name",
			addonTestCertSpec{dnsNames: []string{"localhost"}, ipAddresses: []net.IP{net.ParseIP("127.0.0.1")}},
			"SPIFFE ID",
		},
		{
			"another CA with the right identity",
			addonTestCertSpec{issuer: nil, uris: []string{addonTestSPIFFEID}},
			"unknown authority",
		},
		{
			"certificate has ended",
			addonTestCertSpec{uris: []string{addonTestSPIFFEID}, notBefore: now.Add(-2 * time.Hour), notAfter: now.Add(-time.Hour)},
			"expired or is not yet valid",
		},
		{
			"certificate is not valid yet",
			addonTestCertSpec{uris: []string{addonTestSPIFFEID}, notBefore: now.Add(time.Hour), notAfter: now.Add(2 * time.Hour)},
			"expired or is not yet valid",
		},
		{
			"certificate for clients only",
			addonTestCertSpec{uris: []string{addonTestSPIFFEID}, extKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}},
			"key usage",
		},
		{
			"server certificate is a CA",
			addonTestCertSpec{
				uris:        []string{addonTestSPIFFEID},
				isCA:        true,
				extKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				keyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			},
			"server certificate is a CA certificate",
		},
		{
			"server certificate has keyCertSign",
			addonTestCertSpec{
				uris:     []string{addonTestSPIFFEID},
				keyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
			},
			"server certificate is a CA certificate",
		},
		{
			"server certificate has cRLSign",
			addonTestCertSpec{
				uris:     []string{addonTestSPIFFEID},
				keyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCRLSign,
			},
			"server certificate is a CA certificate",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newAddonTestFixture(t)
			spec := test.spec
			if test.name == "another CA with the right identity" {
				spec.issuer = f.otherCA
			}
			issued := f.ca.issue(t, spec)
			healthURL := startAddonTestHTTPServer(t, f.serverTLSConfig(t, issued, tls.RequireAndVerifyClientCert),
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.WriteString(w, addonTestReadyBody)
				}))
			client := newAddonTestClient(t, f, healthURL, addonTestLongTimeoutSeconds)
			err := client.CheckReady(context.Background())
			checkAddonTestError(t, err, test.want)
		})
	}
}

func TestCheckReadyRefusesServerWithoutTLS13(t *testing.T) {
	f := newAddonTestFixture(t)
	issued := f.defaultServerCert(t)
	config := f.serverTLSConfig(t, issued, tls.NoClientCert)
	config.MinVersion = tls.VersionTLS12
	config.MaxVersion = tls.VersionTLS12
	var calls atomic.Int32
	healthURL := startAddonTestHTTPServer(t, config, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.WriteString(w, addonTestReadyBody)
	}))
	client := newAddonTestClient(t, f, healthURL, addonTestLongTimeoutSeconds)
	err := client.CheckReady(context.Background())
	checkAddonTestError(t, err, "protocol version")
	if got := calls.Load(); got != 0 {
		t.Fatalf("TLS 1.2 server received %d request(s), want 0", got)
	}
}

func TestCheckReadyVerifiesIntermediateCertificateChain(t *testing.T) {
	f := newAddonTestFixture(t)
	intermediateIssued := f.ca.issue(t, addonTestCertSpec{isCA: true})
	intermediate := &addonTestCA{cert: intermediateIssued.cert, key: intermediateIssued.key, pem: intermediateIssued.certPEM}
	leafIssued := f.ca.issue(t, addonTestCertSpec{issuer: intermediate, uris: []string{addonTestSPIFFEID}})
	leafIssued.tlsCert.Certificate = [][]byte{leafIssued.cert.Raw, intermediateIssued.cert.Raw}
	healthURL := startAddonTestHTTPServer(t, f.serverTLSConfig(t, leafIssued, tls.RequireAndVerifyClientCert),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, addonTestReadyBody)
		}))
	client := newAddonTestClient(t, f, healthURL, addonTestLongTimeoutSeconds)
	if err := client.CheckReady(context.Background()); err != nil {
		t.Fatalf("CheckReady through intermediate certificate: %v", err)
	}
}

type addonTestRawServer struct {
	url    string
	closed <-chan struct{}
}

func startAddonTestRawServer(t *testing.T, f *addonTestFixture, serve func(net.Conn)) addonTestRawServer {
	t.Helper()
	issued := f.defaultServerCert(t)
	config := f.serverTLSConfig(t, issued, tls.RequireAndVerifyClientCert)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var connections []net.Conn
	var wait sync.WaitGroup
	active := 0
	closed := make(chan struct{})
	var closeOnce sync.Once
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			conn := tls.Server(raw, config)
			mu.Lock()
			connections = append(connections, conn)
			active++
			mu.Unlock()
			wait.Add(1)
			go func() {
				defer wait.Done()
				defer conn.Close()
				defer func() {
					mu.Lock()
					active--
					idle := active == 0
					mu.Unlock()
					if idle {
						closeOnce.Do(func() { close(closed) })
					}
				}()
				if err := conn.Handshake(); err != nil {
					return
				}
				serve(conn)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-acceptDone
		mu.Lock()
		for _, conn := range connections {
			_ = conn.Close()
		}
		mu.Unlock()
		wait.Wait()
	})
	return addonTestRawServer{url: "https://" + listener.Addr().String() + "/health", closed: closed}
}

func waitForAddonTestConnectionClosed(t *testing.T, closed <-chan struct{}) {
	t.Helper()
	select {
	case <-closed:
	case <-time.After(60 * time.Second):
		t.Fatal("server connection stayed open after CheckReady returned")
	}
}

func TestRawServerHelperClosesAfterFailedHandshake(t *testing.T) {
	f := newAddonTestFixture(t)
	server := startAddonTestRawServer(t, f, func(conn net.Conn) {
		_, _ = io.Copy(io.Discard, conn)
	})
	settings := f.settings(t, server.url, addonTestLongTimeoutSeconds)
	settings.SPIFFEID = addonTestOtherSPIFFEID
	client, err := New(settings)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	err = client.CheckReady(context.Background())
	checkAddonTestError(t, err, "SPIFFE ID")
	waitForAddonTestConnectionClosed(t, server.closed)
}

func startAddonTestRawResponseServer(t *testing.T, f *addonTestFixture, response []byte) addonTestRawServer {
	t.Helper()
	return startAddonTestRawServer(t, f, func(conn net.Conn) {
		reader := bufio.NewReader(conn)
		if _, err := http.ReadRequest(reader); err != nil {
			return
		}
		_, _ = conn.Write(response)
	})
}

func TestCheckReadyEndsAtTheTimeoutAndClosesTheConnection(t *testing.T) {
	wantAnswered := "add-on " + addonTestName + " is not ready: " +
		"health answer did not end before the context did: context deadline exceeded"
	tests := []struct {
		name  string
		serve func(net.Conn)
		want  string
	}{
		{
			"accepts and says nothing",
			func(conn net.Conn) {
				_, _ = io.Copy(io.Discard, conn)
			},
			"",
		},
		{
			"stops after the headers",
			func(conn net.Conn) {
				reader := bufio.NewReader(conn)
				if _, err := http.ReadRequest(reader); err != nil {
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
				_, _ = io.Copy(io.Discard, conn)
			},
			wantAnswered,
		},
		{
			"sends its body slowly",
			func(conn net.Conn) {
				reader := bufio.NewReader(conn)
				if _, err := http.ReadRequest(reader); err != nil {
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
				deadline := time.Now().Add(60 * time.Second)
				for time.Now().Before(deadline) {
					if _, err := conn.Write([]byte("x")); err != nil {
						return
					}
					time.Sleep(20 * time.Millisecond)
				}
			},
			wantAnswered,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newAddonTestFixture(t)
			server := startAddonTestRawServer(t, f, test.serve)
			client := newAddonTestClient(t, f, server.url, 1)
			start := time.Now()
			err := client.CheckReady(context.Background())
			elapsed := time.Since(start)
			if err == nil {
				t.Fatal("CheckReady returned nil for a server that never answered")
			}
			t.Logf("%s: %v in %s", test.name, err, elapsed)
			if !strings.Contains(err.Error(), addonTestName) {
				t.Fatalf("error %q does not name the add-on", err.Error())
			}
			if test.want != "" && err.Error() != test.want {
				t.Fatalf("CheckReady() = %q, want %q", err.Error(), test.want)
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("error %v does not wrap context.DeadlineExceeded", err)
			}
			if elapsed > 10*time.Second {
				t.Fatalf("CheckReady took %s, want at most 10s", elapsed)
			}
			if elapsed < 500*time.Millisecond {
				t.Fatalf("CheckReady took %s, want it to wait for the 1s timeout", elapsed)
			}
			waitForAddonTestConnectionClosed(t, server.closed)
		})
	}
}

func TestCheckReadyEndsWithContextAndClosesTheConnection(t *testing.T) {
	f := newAddonTestFixture(t)
	arrived := make(chan struct{})
	var arrivedOnce sync.Once
	server := startAddonTestRawServer(t, f, func(conn net.Conn) {
		reader := bufio.NewReader(conn)
		if _, err := http.ReadRequest(reader); err != nil {
			return
		}
		arrivedOnce.Do(func() { close(arrived) })
		_, _ = io.Copy(io.Discard, conn)
	})
	client := newAddonTestClient(t, f, server.url, addonTestLongTimeoutSeconds)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- client.CheckReady(ctx)
	}()
	select {
	case <-arrived:
	case <-time.After(60 * time.Second):
		cancel()
		t.Fatal("server did not receive the request")
	}
	start := time.Now()
	cancel()
	select {
	case err := <-result:
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("CheckReady returned nil after context cancellation")
		}
		t.Logf("context canceled: %v in %s", err, elapsed)
		if !strings.Contains(err.Error(), addonTestName) {
			t.Fatalf("error %q does not name the add-on", err.Error())
		}
		if strings.ContainsAny(err.Error(), "\r\n") {
			t.Fatalf("error %q is not one line", err.Error())
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error %v does not wrap context.Canceled", err)
		}
		if elapsed > 30*time.Second {
			t.Fatalf("CheckReady took %s, want it to end within 30s", elapsed)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("CheckReady did not end within 30s after context cancellation")
	}
	waitForAddonTestConnectionClosed(t, server.closed)

	canceled, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	var calls atomic.Int32
	readyURL := startAddonTestTLSServer(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.WriteString(w, addonTestReadyBody)
	}))
	client = newAddonTestClient(t, f, readyURL, addonTestLongTimeoutSeconds)
	err := client.CheckReady(canceled)
	if err == nil {
		t.Fatal("CheckReady accepted a canceled context")
	}
	t.Logf("canceled context: %v", err)
	if got := calls.Load(); got != 0 {
		t.Fatalf("canceled CheckReady made %d request(s), want 0", got)
	}
}

func TestCheckReadyEndsAtTheTimeoutDuringTLSHandshake(t *testing.T) {
	f := newAddonTestFixture(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	var closeOnce sync.Once
	done := func() { closeOnce.Do(func() { close(closed) }) }
	var mu sync.Mutex
	var connections []net.Conn
	var wait sync.WaitGroup
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			connections = append(connections, conn)
			mu.Unlock()
			wait.Add(1)
			go func() {
				defer wait.Done()
				defer conn.Close()
				buffer := make([]byte, 1024)
				for {
					if _, err := conn.Read(buffer); err != nil {
						done()
						return
					}
				}
			}()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-acceptDone
		mu.Lock()
		for _, conn := range connections {
			_ = conn.Close()
		}
		mu.Unlock()
		wait.Wait()
	})
	healthURL := "https://" + listener.Addr().String() + "/health"
	client := newAddonTestClient(t, f, healthURL, 1)
	start := time.Now()
	err = client.CheckReady(context.Background())
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("CheckReady returned nil for a server that never completes the handshake")
	}
	t.Logf("TLS handshake stall: %v in %s", err, elapsed)
	if !strings.Contains(err.Error(), addonTestName) {
		t.Fatalf("error %q does not name the add-on", err.Error())
	}
	if elapsed > 10*time.Second {
		t.Fatalf("CheckReady took %s, want at most 10s", elapsed)
	}
	if elapsed < 500*time.Millisecond {
		t.Fatalf("CheckReady took %s, want it to wait for the 1s timeout", elapsed)
	}
	waitForAddonTestConnectionClosed(t, closed)
}

func TestCheckReadyRefusesBrokenRawAnswers(t *testing.T) {
	f := newAddonTestFixture(t)
	wantBroken := "add-on " + addonTestName + " is not ready: health answer is broken or ends too early"
	wantStatus := func(code int) string {
		return fmt.Sprintf("add-on %s is not ready: health answer status is %d, want 200", addonTestName, code)
	}
	tests := []struct {
		name     string
		response string
		want     string
	}{
		{
			"bad HTTP version",
			"HTTP/" + addonTestAnswerMarker + " 200 OK\r\nContent-Length: 0\r\n\r\n",
			wantBroken,
		},
		{
			"bad status code",
			"HTTP/1.1 " + addonTestAnswerMarker + " OK\r\nContent-Length: 0\r\n\r\n",
			wantBroken,
		},
		{
			"header without colon",
			"HTTP/1.1 200 OK\r\n" + addonTestAnswerMarker + "\r\nContent-Length: 0\r\n\r\n",
			wantBroken,
		},
		{
			"bad Content-Length",
			"HTTP/1.1 200 OK\r\nContent-Length: " + addonTestAnswerMarker + "\r\n\r\n",
			wantBroken,
		},
		{
			"unknown Transfer-Encoding",
			"HTTP/1.1 200 OK\r\nTransfer-Encoding: " + addonTestAnswerMarker + "\r\n\r\n",
			wantBroken,
		},
		{
			"broken trailer",
			"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X\r\n\r\n0\r\n" +
				addonTestAnswerMarker + "\r\n\r\n",
			wantBroken,
		},
		{
			"301 with unreadable Location",
			"HTTP/1.1 301 Moved Permanently\r\nLocation: https://example.test/%zz-" +
				addonTestAnswerMarker + "\r\nContent-Length: 0\r\n\r\n",
			wantStatus(http.StatusMovedPermanently),
		},
		{
			"answer that is no HTTP",
			addonTestAnswerMarker + "\r\n\r\n",
			wantBroken,
		},
		{
			"bad chunk length",
			"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + addonTestAnswerMarker + "\r\n",
			wantBroken,
		},
		{
			"body ends too early",
			"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + addonTestAnswerMarker,
			wantBroken,
		},
		{
			"503 with marked reason",
			"HTTP/1.1 503 " + addonTestAnswerMarker + "\r\nContent-Length: 0\r\n\r\n",
			wantStatus(http.StatusServiceUnavailable),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := startAddonTestRawResponseServer(t, f, []byte(test.response))
			client := newAddonTestClient(t, f, server.url, addonTestLongTimeoutSeconds)
			err := client.CheckReady(context.Background())
			if err == nil {
				t.Fatalf("CheckReady returned nil for %s", test.name)
			}
			t.Logf("%s: %v", test.name, err)
			if err.Error() != test.want {
				t.Fatalf("CheckReady() = %q, want %q", err.Error(), test.want)
			}
			if strings.Contains(err.Error(), addonTestAnswerMarker) {
				t.Fatalf("error repeats answer bytes: %q", err.Error())
			}
		})
	}
}

func TestNewTransportUsesNoProxyAndNoDecompression(t *testing.T) {
	f := newAddonTestFixture(t)
	readyURL := startAddonTestTLSServer(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, addonTestReadyBody)
	}))
	client := newAddonTestClient(t, f, readyURL, addonTestLongTimeoutSeconds)
	unwrapper := client.transport.(interface{ Unwrap() http.RoundTripper })
	transport := unwrapper.Unwrap().(*http.Transport)
	if err := client.CheckReady(context.Background()); err != nil {
		t.Fatalf("CheckReady: %v", err)
	}
	if transport.Proxy != nil {
		t.Fatal("transport.Proxy is set, want nil so no proxy is used")
	}
	wantTimeout := time.Duration(addonTestLongTimeoutSeconds) * time.Second
	if client.timeout != wantTimeout || client.dialer == nil || client.dialer.Timeout != wantTimeout {
		t.Fatalf("client timeout = %s, dialer = %+v, want %s for both", client.timeout, client.dialer, wantTimeout)
	}
	if transport.TLSHandshakeTimeout != wantTimeout {
		t.Fatalf("transport TLS handshake timeout = %s, want %s", transport.TLSHandshakeTimeout, wantTimeout)
	}
	if !transport.DisableCompression {
		t.Fatal("transport.DisableCompression is false, want true")
	}
	if !transport.DisableKeepAlives {
		t.Fatal("transport.DisableKeepAlives is false, want true")
	}
	if transport.TLSClientConfig == nil || transport.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("TLS minimum version is not TLS 1.3: %+v", transport.TLSClientConfig)
	}
	if !transport.TLSClientConfig.InsecureSkipVerify || transport.TLSClientConfig.VerifyConnection == nil {
		t.Fatal("TLS verification must skip only the host name check and run VerifyConnection")
	}
	if err := transport.TLSClientConfig.VerifyConnection(tls.ConnectionState{}); err == nil {
		t.Fatal("VerifyConnection accepted a connection state without a server certificate")
	}
}

func TestCheckReadyLogsCallWithAddonDependency(t *testing.T) {
	f := newAddonTestFixture(t)
	healthURL := startAddonTestTLSServer(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, addonTestReadyBody)
	}))
	var buffer bytes.Buffer
	oldWriter := log.Writer()
	log.SetOutput(&buffer)
	t.Cleanup(func() { log.SetOutput(oldWriter) })
	client := newAddonTestClient(t, f, healthURL, addonTestLongTimeoutSeconds)
	if err := client.CheckReady(context.Background()); err != nil {
		t.Fatalf("CheckReady: %v", err)
	}
	output := buffer.String()
	t.Logf("log: %s", strings.TrimSpace(output))
	for _, want := range []string{
		`"event":"outbound_dependency_complete"`,
		`"service":"execution"`,
		`"dependency":"addon-example"`,
		`"status":"success"`,
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("log output %q lacks %s", output, want)
		}
	}
}

func TestCheckReadyConnectionErrorUsesLogTextError(t *testing.T) {
	f := newAddonTestFixture(t)
	longName := strings.Repeat("A", 2600)
	rootCA := newAddonTestCAWithName(t, longName)
	issuerCA := newAddonTestCAWithName(t, longName)
	rootFile := filepath.Join(f.dir, "long-root-ca.pem")
	if err := os.WriteFile(rootFile, rootCA.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	issued := f.ca.issue(t, addonTestCertSpec{issuer: issuerCA, uris: []string{addonTestSPIFFEID}})
	healthURL := startAddonTestHTTPServer(t, f.serverTLSConfig(t, issued, tls.RequireAndVerifyClientCert),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, addonTestReadyBody)
		}))
	settings := f.settings(t, healthURL, addonTestLongTimeoutSeconds)
	settings.RootCAFile = rootFile
	client, err := New(settings)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	err = client.CheckReady(context.Background())
	checkAddonTestError(t, err, "unknown authority")
	if len(err.Error()) >= 2400 {
		t.Fatalf("error length %d, want it bounded by LogTextError", len(err.Error()))
	}
}

func TestAddonSettingsRejectInvalidURLBeforeNetwork(t *testing.T) {
	f := newAddonTestFixture(t)
	settings := f.settings(t, "https://127.0.0.1:1/health", addonTestLongTimeoutSeconds)
	settings.HealthURL = "https://127.0.0.1:1/"
	client, err := New(settings)
	if err == nil || client != nil {
		t.Fatalf("New accepted a root health URL: client=%v", client != nil)
	}
	t.Logf("root health URL: %v", err)
	if !strings.Contains(err.Error(), "health_url") {
		t.Fatalf("error %v does not name health_url", err)
	}
}

func TestCheckNoRepeatedKeysRefusesMalformedJSON(t *testing.T) {
	for _, raw := range []string{"", "{", "[", `{"a"`, `{"a":`, `{"a":1,`, `[1,`} {
		err := checkNoRepeatedKeys([]byte(raw))
		if err == nil {
			t.Fatalf("checkNoRepeatedKeys(%q) returned nil", raw)
		}
		t.Logf("checkNoRepeatedKeys(%q): %v", raw, err)
		if strings.ContainsAny(err.Error(), "\r\n") {
			t.Fatalf("error %q is not one line", err.Error())
		}
	}
}
