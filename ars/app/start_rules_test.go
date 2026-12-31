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
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"execution-substrate/ars/config"
	"execution-substrate/ars/store"
)

const (
	StartRulesBootstrapIssuer = "bootstrap-ca"
	StartRulesHoldSyncsEnv    = "START_RULES_HOLD_SYNCS"
)

type StartRulesTLSFixture struct {
	dir          string
	certFile     string
	keyFile      string
	clientCAFile string
	caCert       *x509.Certificate
	caKey        *ecdsa.PrivateKey
	caPEM        []byte
}

type StartRulesStorage struct {
	rootDir    string
	indexDir   string
	indexFile  string
	runtimeDir string
}

type StartRulesLogWriter struct {
	mu    sync.Mutex
	data  bytes.Buffer
	wrote chan struct{}
}

func newStartRulesLogWriter() *StartRulesLogWriter {
	return &StartRulesLogWriter{wrote: make(chan struct{}, 8)}
}

func (w *StartRulesLogWriter) Write(data []byte) (int, error) {
	w.mu.Lock()
	_, err := w.data.Write(data)
	w.mu.Unlock()
	select {
	case w.wrote <- struct{}{}:
	default:
	}
	return len(data), err
}

func (w *StartRulesLogWriter) StartRulesText() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.data.String()
}

type StartRulesProcessLog struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (w *StartRulesProcessLog) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.data.Write(data)
}

func (w *StartRulesProcessLog) StartRulesText() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.data.String()
}

func newStartRulesTLSFixture(t *testing.T) StartRulesTLSFixture {
	t.Helper()
	dir := t.TempDir()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "start rules runtime ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "artifact-registry"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	serverKeyDER, err := x509.MarshalECPrivateKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	fixture := StartRulesTLSFixture{
		dir:          dir,
		certFile:     filepath.Join(dir, "server.pem"),
		keyFile:      filepath.Join(dir, "server-key.pem"),
		clientCAFile: filepath.Join(dir, "client-ca.pem"),
		caCert:       caCert,
		caKey:        caKey,
		caPEM:        caPEM,
	}
	if err := os.WriteFile(fixture.certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: serverKeyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.clientCAFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func newStartRulesStorage(t *testing.T) StartRulesStorage {
	t.Helper()
	base := t.TempDir()
	rootDir := filepath.Join(base, "blobs")
	indexDir := filepath.Join(base, "state")
	runtimeDir := filepath.Join(base, "run")
	if err := os.Mkdir(rootDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(indexDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(indexDir, "index.json")
	if err := os.WriteFile(indexPath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return StartRulesStorage{
		rootDir:    rootDir,
		indexDir:   indexDir,
		indexFile:  indexPath,
		runtimeDir: runtimeDir,
	}
}

func newStartRulesConfig(t *testing.T, fixture StartRulesTLSFixture, storage StartRulesStorage) config.Config {
	t.Helper()
	return config.Config{
		HTTP: config.HTTPConfig{
			BindAddress:            "127.0.0.1",
			Port:                   0,
			ReadTimeoutSeconds:     10,
			WriteTimeoutSeconds:    10,
			ShutdownTimeoutSeconds: 10,
		},
		TLS: config.TLSConfig{
			CertFile:     fixture.certFile,
			KeyFile:      fixture.keyFile,
			ClientCAFile: fixture.clientCAFile,
		},
		Security: config.SecurityConfig{BootstrapIssuerCommonName: StartRulesBootstrapIssuer},
		Authorization: config.AuthorizationConfig{
			AllowedSPIFFEPathPrefixes: []string{"service/execution", "service/artifact-governance"},
		},
		Storage: config.StorageConfig{
			RootDir:    storage.rootDir,
			IndexFile:  storage.indexFile,
			RuntimeDir: storage.runtimeDir,
		},
	}
}

func writeStartRulesConfig(t *testing.T, cfg config.Config) string {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ars.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newStartRulesClientTLSConfig(
	t *testing.T,
	rootPEM []byte,
	caCert *x509.Certificate,
	caKey *ecdsa.PrivateKey,
	spiffePath string,
	minVersion uint16,
	maxVersion uint16,
) *tls.Config {
	t.Helper()
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse("spiffe://execution.internal/" + spiffePath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "client"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{uri},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &clientKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		t.Fatal("no root certificate in server CA PEM")
	}
	return &tls.Config{
		RootCAs:      roots,
		ServerName:   "localhost",
		MinVersion:   minVersion,
		MaxVersion:   maxVersion,
		Certificates: []tls.Certificate{certificate},
	}
}

func newStartRulesRuntimeClientTLSConfig(t *testing.T, fixture StartRulesTLSFixture, spiffePath string) *tls.Config {
	t.Helper()
	return newStartRulesClientTLSConfig(t, fixture.caPEM, fixture.caCert, fixture.caKey, spiffePath, tls.VersionTLS12, tls.VersionTLS13)
}

func newStartRulesUntrustedClientTLSConfig(t *testing.T, fixture StartRulesTLSFixture, spiffePath string) *tls.Config {
	t.Helper()
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "other ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &otherKey.PublicKey, otherKey)
	if err != nil {
		t.Fatal(err)
	}
	otherCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return newStartRulesClientTLSConfig(t, fixture.caPEM, otherCert, otherKey, spiffePath, tls.VersionTLS12, tls.VersionTLS13)
}

func newStartRulesHTTPClient(tlsConfig *tls.Config) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig,
			DialContext:     (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		},
		Timeout: 30 * time.Second,
	}
}

func getStartRulesHealthBody(t *testing.T, addr string, tlsConfig *tls.Config) (int, string) {
	t.Helper()
	response, err := newStartRulesHTTPClient(tlsConfig).Get("https://" + addr + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, string(body)
}

func newStartRulesFreePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

func startStartRulesApp(t *testing.T, cfg config.Config) *App {
	t.Helper()
	service, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := service.Shutdown(ctx); err != nil {
			t.Errorf("shutdown app: %v", err)
		}
	})
	return service
}

func runStartRulesCommand(t *testing.T, binary string, args ...string) (string, string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, args...)
	command.Dir = t.TempDir()
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	if ctx.Err() != nil {
		t.Fatalf("command did not finish within 60s: %v stderr %q", ctx.Err(), stderr.String())
	}
	if err == nil {
		return stdout.String(), stderr.String(), 0
	}
	exit, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("command failed: %v stderr %q", err, stderr.String())
	}
	return stdout.String(), stderr.String(), exit.ExitCode()
}

func newStartRulesBinary(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot find this test file")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	binary := filepath.Join(t.TempDir(), "ars")
	command := exec.Command("go", "build", "-o", binary, "./cmd/ars")
	command.Dir = root
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/ars: %v\n%s", err, output)
	}
	return binary
}

func TestStartRulesConfigLoadErrorsAndValidation(t *testing.T) {
	_, err := config.Load(filepath.Join(t.TempDir(), "missing.json"))
	if err == nil {
		t.Fatal("missing config Load returned nil error")
	}
	t.Logf("missing config error: %v", err)
	if !strings.HasPrefix(err.Error(), "open config: ") {
		t.Fatalf("missing config error = %q, want the open config prefix", err.Error())
	}
	base := map[string]any{
		"http": map[string]any{
			"bind_address":             "127.0.0.1",
			"port":                     8442,
			"read_timeout_seconds":     11,
			"write_timeout_seconds":    22,
			"shutdown_timeout_seconds": 33,
		},
		"tls": map[string]any{
			"cert_file":      "/etc/ars/tls/server.pem",
			"key_file":       "/etc/ars/tls/server-key.pem",
			"client_ca_file": "/etc/ars/tls/client-ca.pem",
		},
		"security":      map[string]any{"bootstrap_issuer_common_name": "bootstrap-ca"},
		"authorization": map[string]any{"allowed_spiffe_path_prefixes": []string{"operator/local", "service/execution"}},
		"storage":       map[string]any{"root_dir": "/var/lib/ars/blobs", "index_file": "/var/lib/ars/index.json", "runtime_dir": "/run/ars"},
	}
	writeConfig := func(t *testing.T, data []byte) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "ars.json")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	validData, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	validPath := writeConfig(t, append(validData, []byte("\n\t")...))
	if _, err := config.Load(validPath); err != nil {
		t.Fatalf("valid config with trailing white space: %v", err)
	}
	trailingMalformed := writeConfig(t, append(validData, []byte("\nx")...))
	_, err = config.Load(trailingMalformed)
	if err == nil {
		t.Fatal("config with malformed trailing data loaded")
	}
	t.Logf("malformed trailing data error: %v", err)
	if !strings.Contains(err.Error(), "trailing data after first JSON document") {
		t.Fatalf("malformed trailing data error = %q, want trailing data refusal", err.Error())
	}
	for _, tc := range []struct {
		name     string
		prefixes []string
		contains []string
	}{
		{"empty", nil, []string{"authorization.allowed_spiffe_path_prefixes", "is required"}},
		{"one segment", []string{"service"}, []string{"authorization.allowed_spiffe_path_prefixes", "at least 2 path segments"}},
		{"workload", []string{"Workload/codex"}, []string{"authorization.allowed_spiffe_path_prefixes", "workload"}},
	} {
		doc := map[string]any{}
		for key, value := range base {
			doc[key] = value
		}
		auth := map[string]any{"allowed_spiffe_path_prefixes": tc.prefixes}
		doc["authorization"] = auth
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		_, err = config.Load(writeConfig(t, data))
		if err == nil {
			t.Fatalf("%s: invalid prefixes loaded", tc.name)
		}
		t.Logf("%s: %v", tc.name, err)
		for _, want := range tc.contains {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("%s: error %q does not contain %q", tc.name, err.Error(), want)
			}
		}
	}
	cfg := newStartRulesConfig(t, newStartRulesTLSFixture(t), newStartRulesStorage(t))
	cfg.Authorization.AllowedSPIFFEPathPrefixes = []string{"operator/local"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid config Validate: %v", err)
	}
	for _, tc := range []struct {
		name   string
		change func(*config.HTTPConfig)
		field  string
	}{
		{"read max", func(h *config.HTTPConfig) { h.ReadTimeoutSeconds = 3600 }, ""},
		{"write max", func(h *config.HTTPConfig) { h.WriteTimeoutSeconds = 3600 }, ""},
		{"shutdown max", func(h *config.HTTPConfig) { h.ShutdownTimeoutSeconds = 3600 }, ""},
		{"read over max", func(h *config.HTTPConfig) { h.ReadTimeoutSeconds = 3601 }, "http.read_timeout_seconds"},
		{"write over max", func(h *config.HTTPConfig) { h.WriteTimeoutSeconds = 3601 }, "http.write_timeout_seconds"},
		{"shutdown over max", func(h *config.HTTPConfig) { h.ShutdownTimeoutSeconds = 3601 }, "http.shutdown_timeout_seconds"},
	} {
		tcCfg := cfg
		tc.change(&tcCfg.HTTP)
		err := tcCfg.Validate()
		if tc.field == "" {
			if err != nil {
				t.Fatalf("%s: Validate() = %v, want nil", tc.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.field) {
			t.Fatalf("%s: Validate() = %v, want refusal naming %s", tc.name, err, tc.field)
		}
	}
}

func TestStartRulesConfigTrustedPaths(t *testing.T) {
	cfg := newStartRulesConfig(t, newStartRulesTLSFixture(t), newStartRulesStorage(t))
	paths := cfg.TrustedPaths()
	want := []struct {
		name   string
		value  string
		folder bool
	}{
		{"tls.cert_file", cfg.TLS.CertFile, false},
		{"tls.key_file", cfg.TLS.KeyFile, false},
		{"tls.client_ca_file", cfg.TLS.ClientCAFile, false},
		{"storage.root_dir", cfg.Storage.RootDir, true},
		{"storage.index_file", cfg.Storage.IndexFile, false},
		{"the folder of storage.index_file", filepath.Dir(cfg.Storage.IndexFile), true},
		{config.RuntimeDirPath, cfg.Storage.RuntimeDir, true},
	}
	if len(paths) != len(want) {
		t.Fatalf("TrustedPaths has %d entries, want %d: %+v", len(paths), len(want), paths)
	}
	for i, path := range paths {
		if path.Name != want[i].name || path.Value != want[i].value || path.Folder != want[i].folder {
			t.Fatalf("TrustedPaths[%d] = %+v, want name %s value %s folder %v", i, path, want[i].name, want[i].value, want[i].folder)
		}
	}
}

func TestStartRulesNewValidatesBeforePathsAndIndexErrors(t *testing.T) {
	fixture := newStartRulesTLSFixture(t)
	storage := newStartRulesStorage(t)
	cfg := newStartRulesConfig(t, fixture, storage)
	cfg.HTTP.BindAddress = ""
	_, err := New(cfg)
	if err == nil {
		t.Fatal("New with an invalid config succeeded")
	}
	t.Logf("invalid config error: %v", err)
	if err.Error() != "http.bind_address is required" {
		t.Fatalf("New invalid config error = %q, want http.bind_address is required", err.Error())
	}
	if entries, err := os.ReadDir(storage.runtimeDir); err != nil || len(entries) != 0 {
		t.Fatalf("New wrote runtime entries %v (%v) before validating config", entries, err)
	}
	if _, err := os.Lstat(filepath.Join(storage.rootDir, ".ars-running")); !os.IsNotExist(err) {
		t.Fatalf("New wrote a run mark before validating config: %v", err)
	}
	indexData, err := os.ReadFile(storage.indexFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(indexData) != "{}\n" {
		t.Fatalf("index changed before config validation: %q", string(indexData))
	}

	corrupt := newStartRulesStorage(t)
	if err := os.WriteFile(corrupt.indexFile, []byte("broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	corruptCfg := newStartRulesConfig(t, fixture, corrupt)
	_, err = New(corruptCfg)
	if err == nil {
		t.Fatal("New with a corrupt index succeeded")
	}
	t.Logf("corrupt index error: %v", err)
	if !strings.Contains(err.Error(), "decode artifact index") {
		t.Fatalf("corrupt index error = %q, want a decode artifact index refusal", err.Error())
	}
}

func TestStartRulesNewRecordsSyncStateAndPropagatesLockErrors(t *testing.T) {
	fixture := newStartRulesTLSFixture(t)
	storage := newStartRulesStorage(t)
	cfg := newStartRulesConfig(t, fixture, storage)
	if _, err := New(cfg); err != nil {
		t.Fatalf("New clean config: %v", err)
	}
	if err := store.SyncFailure(); err != nil {
		t.Fatalf("New clean config left writes stopped: %v", err)
	}
	recordPath := filepath.Join(storage.runtimeDir, "ars-sync-state")
	info, err := os.Stat(recordPath)
	if err != nil {
		t.Fatalf("runtime record: %v", err)
	}
	if info.Size() != 4096 {
		t.Fatalf("runtime record size = %d, want 4096", info.Size())
	}
	if _, err := os.Stat(filepath.Join(storage.rootDir, ".ars-running")); err != nil {
		t.Fatalf("run mark in storage root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(storage.rootDir, "ars-sync-state")); !os.IsNotExist(err) {
		t.Fatalf("New put the runtime record in the storage root: %v", err)
	}

	locked := newStartRulesStorage(t)
	lockedRecord := filepath.Join(locked.runtimeDir, "ars-sync-state")
	lockFile, err := os.OpenFile(lockedRecord, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	lockedCfg := newStartRulesConfig(t, fixture, locked)
	_, err = New(lockedCfg)
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err := lockFile.Close(); err != nil {
		t.Fatal(err)
	}
	if err == nil {
		t.Fatal("New succeeded on a locked runtime record")
	}
	t.Logf("locked runtime record error: %v", err)
	if !strings.Contains(err.Error(), "another ARS process or a storage check holds it") {
		t.Fatalf("locked runtime record error = %q, want the lock refusal", err.Error())
	}
}

func TestStartRulesAppLifecycleAddressAndHealth(t *testing.T) {
	fixture := newStartRulesTLSFixture(t)
	storage := newStartRulesStorage(t)
	cfg := newStartRulesConfig(t, fixture, storage)
	cfg.HTTP.ReadTimeoutSeconds = 7
	cfg.HTTP.WriteTimeoutSeconds = 11
	service, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if service.Started() {
		t.Fatal("New reported Started before Start")
	}
	if service.Addr() != "" {
		t.Fatalf("New Addr() = %q before Start, want empty", service.Addr())
	}
	if service.httpServer.ReadTimeout != cfg.ReadTimeout() {
		t.Fatalf("ReadTimeout = %v, want %v", service.httpServer.ReadTimeout, cfg.ReadTimeout())
	}
	if service.httpServer.WriteTimeout != cfg.WriteTimeout() {
		t.Fatalf("WriteTimeout = %v, want %v", service.httpServer.WriteTimeout, cfg.WriteTimeout())
	}
	if service.httpServer.ErrorLog.Prefix() != "ars-http: " {
		t.Fatalf("ErrorLog prefix = %q, want %q", service.httpServer.ErrorLog.Prefix(), "ars-http: ")
	}
	if service.httpServer.ErrorLog.Flags() != log.LstdFlags {
		t.Fatalf("ErrorLog flags = %d, want %d", service.httpServer.ErrorLog.Flags(), log.LstdFlags)
	}
	handler := service.httpServer.Handler
	before := getStartRulesHandlerHealth(t, handler)
	beforeBody := "{\"status\":\"unhealthy\",\"ready\":false,\"service\":\"artifact-registry\"," +
		"\"additional_properties\":{\"dependencies\":{\"storage\":\"healthy\",\"index\":\"healthy\"}," +
		"\"readiness\":{\"storage\":\"ready\",\"index\":\"ready\",\"server_started\":\"missing\"}}}\n"
	if before != beforeBody {
		t.Fatalf("health before Start = %q, want %q", before, beforeBody)
	}
	addr, err := service.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !service.Started() {
		t.Fatal("Started() is false after Start")
	}
	if service.Addr() == "" || addr != service.Addr() {
		t.Fatalf("Start returned %q and Addr() = %q, want equal nonempty", addr, service.Addr())
	}
	if addr == service.httpServer.Addr {
		t.Fatalf("Start returned the configured address %q instead of the bound address", addr)
	}
	clientTLS := newStartRulesRuntimeClientTLSConfig(t, fixture, "service/execution")
	status, healthyBody := getStartRulesHealthBody(t, addr, clientTLS)
	wantHealthy := "{\"status\":\"healthy\",\"ready\":true,\"service\":\"artifact-registry\"," +
		"\"additional_properties\":{\"dependencies\":{\"storage\":\"healthy\",\"index\":\"healthy\"}," +
		"\"readiness\":{\"storage\":\"ready\",\"index\":\"ready\",\"server_started\":\"ready\"}}}\n"
	if status != http.StatusOK || healthyBody != wantHealthy {
		t.Fatalf("health after Start = %d %q, want 200 %q", status, healthyBody, wantHealthy)
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := service.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if service.Started() {
		t.Fatal("Started() is true after Shutdown")
	}
	after := getStartRulesHandlerHealth(t, handler)
	if after != beforeBody {
		t.Fatalf("health after Shutdown = %q, want %q", after, beforeBody)
	}
}

func TestStartRulesStartAddressAndListenErrors(t *testing.T) {
	fixture := newStartRulesTLSFixture(t)
	storage := newStartRulesStorage(t)
	var service *App
	var addr string
	var port int
	var startErr error
	var err error
	port = newStartRulesFreePort(t)
	address := fmt.Sprintf("127.0.0.1:%d", port)
	// A parallel test can fork while a closed listener's socket is still open;
	// the child keeps a copy of the listening socket until exec closes it.
	const retryInterval = 200 * time.Millisecond
	deadline := time.Now().Add(10 * time.Second)
	for {
		cfg := newStartRulesConfig(t, fixture, storage)
		cfg.HTTP.Port = port
		service, err = New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		addr, startErr = service.Start(context.Background())
		if startErr == nil {
			break
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		if shutErr := service.Shutdown(ctx); shutErr != nil {
			cancel()
			t.Fatalf("shutdown failed-start app: %v", shutErr)
		}
		cancel()
		if !errors.Is(startErr, syscall.EADDRINUSE) {
			t.Fatalf("Start on configured port %s: %v", address, startErr)
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			t.Fatalf("Start on configured port %s: %v", address, startErr)
		}
		if remaining > retryInterval {
			remaining = retryInterval
		}
		time.Sleep(remaining)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := service.Shutdown(ctx); err != nil {
			t.Errorf("shutdown configured port app: %v", err)
		}
	})
	wantAddr := fmt.Sprintf("127.0.0.1:%d", port)
	if addr != wantAddr || service.Addr() != wantAddr {
		t.Fatalf("Start on configured port returned %q Addr %q, want %q", addr, service.Addr(), wantAddr)
	}

	ipv6Cfg := newStartRulesConfig(t, fixture, newStartRulesStorage(t))
	ipv6Cfg.HTTP.BindAddress = "::1"
	ipv6Cfg.HTTP.Port = 8443
	ipv6Service, err := New(ipv6Cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := ipv6Service.httpServer.Addr; got != "[::1]:8443" {
		t.Fatalf("IPv6 configured address = %q, want [::1]:8443", got)
	}

	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	busyPort := blocker.Addr().(*net.TCPAddr).Port
	busyCfg := newStartRulesConfig(t, fixture, newStartRulesStorage(t))
	busyCfg.HTTP.Port = busyPort
	busyService, err := New(busyCfg)
	if err != nil {
		t.Fatal(err)
	}
	_, startErr = busyService.Start(context.Background())
	if startErr == nil {
		t.Fatal("Start on a busy port succeeded")
	}
	t.Logf("busy port error: %v", startErr)
	if !strings.HasPrefix(startErr.Error(), "listen: ") {
		t.Fatalf("busy port error = %q, want listen prefix", startErr.Error())
	}
	if busyService.Started() || busyService.Addr() != "" {
		t.Fatalf("failed Start left Started %v Addr %q", busyService.Started(), busyService.Addr())
	}
}

func getStartRulesHandlerHealth(t *testing.T, handler http.Handler) string {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, "/health", nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("health handler answered %d", recorder.Code)
	}
	return recorder.Body.String()
}

func TestStartRulesTLSPathsAndMinimumVersion(t *testing.T) {
	fixture := newStartRulesTLSFixture(t)
	storage := newStartRulesStorage(t)
	cfg := newStartRulesConfig(t, fixture, storage)
	if err := os.WriteFile(fixture.keyFile, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	service, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.Start(context.Background())
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		if shutErr := service.Shutdown(ctx); shutErr != nil {
			cancel()
			t.Fatalf("shutdown app after unexpected Start: %v", shutErr)
		}
		cancel()
		t.Fatal("Start with a broken key succeeded")
	}
	t.Logf("broken key error: %v", err)
	if !strings.HasPrefix(err.Error(), "load tls key pair: ") {
		t.Fatalf("broken key error = %q, want load tls key pair prefix", err.Error())
	}
	if service.Started() || service.Addr() != "" {
		t.Fatalf("failed TLS Start left Started %v Addr %q", service.Started(), service.Addr())
	}
	invalidCA := newStartRulesTLSFixture(t)
	if err := os.WriteFile(invalidCA.clientCAFile, []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	caService, err := New(newStartRulesConfig(t, invalidCA, newStartRulesStorage(t)))
	if err != nil {
		t.Fatal(err)
	}
	_, err = caService.Start(context.Background())
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		if shutErr := caService.Shutdown(ctx); shutErr != nil {
			cancel()
			t.Fatalf("shutdown app after unexpected Start: %v", shutErr)
		}
		cancel()
		t.Fatal("Start with an invalid client CA succeeded")
	}
	t.Logf("invalid client CA error: %v", err)
	if err.Error() != "append client ca file: no valid certificates found" {
		t.Fatalf("invalid client CA error = %q, want append client ca file refusal", err.Error())
	}
	if caService.Started() || caService.Addr() != "" {
		t.Fatalf("invalid client CA Start left Started %v Addr %q", caService.Started(), caService.Addr())
	}

	missingCA := newStartRulesTLSFixture(t)
	caPath := missingCA.clientCAFile
	missingService, err := New(newStartRulesConfig(t, missingCA, newStartRulesStorage(t)))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(caPath); err != nil {
		t.Fatal(err)
	}
	_, err = missingService.Start(context.Background())
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		if shutErr := missingService.Shutdown(ctx); shutErr != nil {
			cancel()
			t.Fatalf("shutdown app after unexpected Start: %v", shutErr)
		}
		cancel()
		t.Fatal("Start with a missing client CA succeeded")
	}
	t.Logf("missing client CA error: %v", err)
	if !strings.HasPrefix(err.Error(), "read client ca file: ") {
		t.Fatalf("missing client CA error = %q, want read client ca file prefix", err.Error())
	}

	validFixture := newStartRulesTLSFixture(t)
	validCfg := newStartRulesConfig(t, validFixture, newStartRulesStorage(t))
	validService := startStartRulesApp(t, validCfg)
	addr := validService.Addr()
	tls12 := newStartRulesClientTLSConfig(t, validFixture.caPEM, validFixture.caCert, validFixture.caKey, "service/execution", tls.VersionTLS12, tls.VersionTLS12)
	status12, _ := getStartRulesHealthBody(t, addr, tls12)
	if status12 != http.StatusOK {
		t.Fatalf("TLS 1.2 client health = %d, want 200", status12)
	}
	oldTLS := newStartRulesClientTLSConfig(t, validFixture.caPEM, validFixture.caCert, validFixture.caKey, "service/execution", tls.VersionTLS10, tls.VersionTLS11)
	_, oldErr := newStartRulesHTTPClient(oldTLS).Get("https://" + addr + "/health")
	if oldErr == nil {
		t.Fatal("TLS 1.1 client completed a request, want handshake refusal")
	}
	t.Logf("TLS 1.1 client error: %v", oldErr)
	untrusted := newStartRulesUntrustedClientTLSConfig(t, validFixture, "service/execution")
	_, untrustedErr := newStartRulesHTTPClient(untrusted).Get("https://" + addr + "/health")
	if untrustedErr == nil {
		t.Fatal("client certificate from another CA completed a request, want handshake refusal")
	}
	t.Logf("untrusted client error: %v", untrustedErr)
}

func TestStartRulesServeErrorLogging(t *testing.T) {
	oldWriter := log.Writer()
	oldFlags := log.Flags()
	oldPrefix := log.Prefix()
	defer log.SetOutput(oldWriter)
	defer log.SetFlags(oldFlags)
	defer log.SetPrefix(oldPrefix)
	writer := newStartRulesLogWriter()
	log.SetOutput(writer)
	log.SetFlags(0)
	log.SetPrefix("")
	service := startStartRulesApp(t, newStartRulesConfig(t, newStartRulesTLSFixture(t), newStartRulesStorage(t)))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := service.Shutdown(ctx); err != nil {
		cancel()
		t.Fatalf("Shutdown: %v", err)
	}
	cancel()
	select {
	case <-writer.wrote:
		t.Fatalf("normal Shutdown logged a serve error: %q", writer.StartRulesText())
	case <-time.After(2 * time.Second):
	}
	if strings.Contains(writer.StartRulesText(), "ars serve error") {
		t.Fatalf("normal Shutdown logged a serve error: %q", writer.StartRulesText())
	}

	second := startStartRulesApp(t, newStartRulesConfig(t, newStartRulesTLSFixture(t), newStartRulesStorage(t)))
	if err := second.listener.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-writer.wrote:
	case <-time.After(5 * time.Second):
		t.Fatal("closing the listener did not log a serve error")
	}
	if !strings.Contains(writer.StartRulesText(), "ars serve error:") {
		t.Fatalf("closed listener log = %q, want a serve error", writer.StartRulesText())
	}
}

func TestStartRulesCommandExitCodes(t *testing.T) {
	binary := newStartRulesBinary(t)
	stdout, stderr, code := runStartRulesCommand(t, binary)
	t.Logf("no config: exit %d stdout %q stderr %q", code, stdout, stderr)
	if code != 2 || stdout != "" || stderr != "-config is required\n" {
		t.Fatalf("without -config: exit %d stdout %q stderr %q, want exit 2 and requirement message", code, stdout, stderr)
	}
	stdout, stderr, code = runStartRulesCommand(t, binary, "-config", "")
	t.Logf("with empty -config: exit %d stdout %q stderr %q", code, stdout, stderr)
	if code != 2 || stdout != "" || stderr != "-config is required\n" {
		t.Fatalf("with empty -config: exit %d stdout %q stderr %q, want exit 2 and requirement message", code, stdout, stderr)
	}
	folder := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(folder, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(folder, 0o775); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(folder, "ars.json")
	if err := os.WriteFile(configPath, []byte(`{"http":{"bind_address":"127.0.0.1"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code = runStartRulesCommand(t, binary, "-config", configPath)
	t.Logf("refused folder: exit %d stdout %q stderr %q", code, stdout, stderr)
	if code != 1 || stdout != "" || !strings.HasPrefix(stderr, "load config: ") ||
		!strings.Contains(stderr, "above the config file") || strings.Contains(stderr, "build app:") {
		t.Fatalf("config in shared folder: exit %d stdout %q stderr %q, want exit 1 and path refusal", code, stdout, stderr)
	}
	trusted := filepath.Join(t.TempDir(), "etc")
	if err := os.Mkdir(trusted, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		file  string
		data  string
		write bool
		want  string
	}{
		{
			name:  "missing config file",
			file:  "missing.json",
			write: false,
			want:  "no such file or directory",
		},
		{
			name:  "text that is no JSON",
			file:  "no-json.json",
			data:  "this is not JSON",
			write: true,
			want:  "decode config: invalid character 'h' in literal true (expecting 'r')",
		},
		{
			name:  "field the config does not know",
			file:  "unknown-field.json",
			data:  `{"unknown_field": true}`,
			write: true,
			want:  `decode config: json: unknown field "unknown_field"`,
		},
		{
			name:  "JSON that ends in the middle",
			file:  "truncated.json",
			data:  `{"http":`,
			write: true,
			want:  "decode config: unexpected EOF",
		},
		{
			name:  "empty file",
			file:  "empty.json",
			data:  "",
			write: true,
			want:  "decode config: EOF\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(trusted, tc.file)
			if tc.write {
				if err := os.WriteFile(path, []byte(tc.data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			stdout, stderr, code := runStartRulesCommand(t, binary, "-config", path)
			t.Logf("%s: exit %d stdout %q stderr %q", tc.name, code, stdout, stderr)
			if code != 1 || stdout != "" || !strings.Contains(stderr, "load config:") ||
				!strings.Contains(stderr, tc.want) || strings.Contains(stderr, "build app:") {
				t.Fatalf("%s: exit %d stdout %q stderr %q, want load config refusal naming %q",
					tc.name, code, stdout, stderr, tc.want)
			}
		})
	}
}

const StartRulesHoldSyncsSource = `package store

import (
	"os"
	"time"
)

func init() {
	hold := os.Getenv("` + StartRulesHoldSyncsEnv + `")
	held := func() bool { _, err := os.Stat(hold); return err == nil }
	sync := syncFile
	syncFile = func(file *os.File) error {
		started, err := os.OpenFile(hold+".started", os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		if err != nil {
			return err
		}
		if _, err := started.WriteString(file.Name() + "\n"); err != nil {
			return err
		}
		started.Close()
		if held() {
			if err := os.WriteFile(hold+".under-way", []byte(file.Name()), 0o600); err != nil {
				return err
			}
			for held() {
				time.Sleep(5 * time.Millisecond)
			}
		}
		return sync(file)
	}
}
`

func newStartRulesHeldSyncBinary(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot find this test file")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	dir := t.TempDir()
	source := filepath.Join(dir, "start_rules_hold_syncs.go")
	if err := os.WriteFile(source, []byte(StartRulesHoldSyncsSource), 0o600); err != nil {
		t.Fatal(err)
	}
	overlay, err := json.Marshal(map[string]map[string]string{
		"Replace": {filepath.Join(root, "ars", "store", "start_rules_hold_syncs.go"): source},
	})
	if err != nil {
		t.Fatal(err)
	}
	overlayPath := filepath.Join(dir, "overlay.json")
	if err := os.WriteFile(overlayPath, overlay, 0o600); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(dir, "ars")
	command := exec.Command("go", "build", "-overlay", overlayPath, "-o", binary, "./cmd/ars")
	command.Dir = root
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/ars with held syncs: %v\n%s", err, output)
	}
	return binary
}

func TestStartRulesCommandShutdownTimeoutUsesConfiguredValue(t *testing.T) {
	binary := newStartRulesHeldSyncBinary(t)
	fixture := newStartRulesTLSFixture(t)
	storage := newStartRulesStorage(t)
	cfg := newStartRulesConfig(t, fixture, storage)
	cfg.HTTP.ShutdownTimeoutSeconds = 60
	cfg.HTTP.ReadTimeoutSeconds = 60
	cfg.HTTP.WriteTimeoutSeconds = 60
	configPath := writeStartRulesConfig(t, cfg)
	hold := filepath.Join(t.TempDir(), "hold")
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	processLog := &StartRulesProcessLog{}
	lines := make(chan string, 128)
	command := exec.Command(binary, "-config", configPath)
	command.Dir = t.TempDir()
	command.Env = append(os.Environ(), StartRulesHoldSyncsEnv+"="+hold)
	command.Stdout = pw
	command.Stderr = pw
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	if err := pw.Close(); err != nil {
		t.Fatal(err)
	}
	go func() {
		scanner := bufio.NewScanner(pr)
		for scanner.Scan() {
			line := scanner.Text() + "\n"
			_, _ = processLog.Write([]byte(line))
			lines <- line
		}
		_ = pr.Close()
	}()
	exited := make(chan struct{})
	go func() {
		_ = command.Wait()
		close(exited)
	}()
	t.Cleanup(func() {
		_ = command.Process.Kill()
		<-exited
	})
	var address string
	lineTimeout := time.After(60 * time.Second)
	for address == "" {
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatalf("ARS ended before listening:\n%s", processLog.StartRulesText())
			}
			match := regexp.MustCompile(`artifact-registry listening on (\S+)`).FindStringSubmatch(line)
			if match != nil {
				address = match[1]
			}
		case <-lineTimeout:
			t.Fatalf("ARS did not log its address:\n%s", processLog.StartRulesText())
		}
	}
	if err := os.WriteFile(hold, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	content := []byte("an upload held during shutdown")
	digest := store.DigestBytes(content)
	clientTLS := newStartRulesRuntimeClientTLSConfig(t, fixture, "service/artifact-governance")
	uploaded := make(chan int, 1)
	go func() {
		request, err := http.NewRequest(http.MethodPut, "https://"+address+"/v1/blobs/"+digest, bytes.NewReader(content))
		if err != nil {
			uploaded <- 0
			return
		}
		response, err := newStartRulesHTTPClient(clientTLS).Do(request)
		if err != nil {
			uploaded <- 0
			return
		}
		_, _ = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		uploaded <- response.StatusCode
	}()
	deadline := time.After(60 * time.Second)
	for {
		data, readErr := os.ReadFile(hold + ".under-way")
		if readErr == nil && len(data) > 0 {
			break
		}
		select {
		case <-exited:
			t.Fatalf("ARS ended before holding its sync:\n%s", processLog.StartRulesText())
		case <-time.After(5 * time.Millisecond):
		case <-deadline:
			t.Fatalf("no sync under way to hold:\n%s", processLog.StartRulesText())
		}
	}
	if err := command.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Second)
	if err := os.Remove(hold); err != nil {
		t.Fatal(err)
	}
	if status := <-uploaded; status != http.StatusCreated {
		t.Fatalf("held upload status = %d, want 201:\n%s", status, processLog.StartRulesText())
	}
	select {
	case <-exited:
	case <-time.After(60 * time.Second):
		t.Fatalf("ARS did not end:\n%s", processLog.StartRulesText())
	}
	if code := command.ProcessState.ExitCode(); code != 0 {
		t.Fatalf("ARS exit code = %d, want 0:\n%s", code, processLog.StartRulesText())
	}
	if strings.Contains(processLog.StartRulesText(), "shutdown app:") {
		t.Fatalf("orderly shutdown logged a shutdown error:\n%s", processLog.StartRulesText())
	}
	if _, err := os.Lstat(filepath.Join(storage.rootDir, ".ars-running")); !os.IsNotExist(err) {
		t.Fatalf("run mark left after orderly shutdown: %v", err)
	}
	record, err := os.ReadFile(filepath.Join(storage.runtimeDir, "ars-sync-state"))
	if err != nil {
		t.Fatal(err)
	}
	if len(record) != 4096 || strings.TrimSpace(string(record)) != "" {
		t.Fatalf("runtime record after orderly shutdown = %q", string(record))
	}
}
