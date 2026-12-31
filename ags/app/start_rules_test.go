package app_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	agsapp "execution-substrate/ags/app"
	agsconfig "execution-substrate/ags/config"
	"execution-substrate/internal/callerauth/callerauthtest"
)

func StartRulesCaptureStderr(t *testing.T) (func(want ...string) string, func() string) {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldStderr := os.Stderr
	oldLogWriter := log.Writer()
	os.Stderr = writer
	log.SetOutput(writer)
	var mu sync.Mutex
	var buffer strings.Builder
	readDone := make(chan error, 1)
	go func() {
		data := make([]byte, 4096)
		for {
			n, readErr := reader.Read(data)
			if n > 0 {
				mu.Lock()
				buffer.Write(data[:n])
				mu.Unlock()
			}
			if readErr != nil {
				if errors.Is(readErr, io.EOF) {
					readDone <- nil
				} else {
					readDone <- readErr
				}
				return
			}
		}
	}()
	var once sync.Once
	var result string
	finish := func() string {
		once.Do(func() {
			log.SetOutput(oldLogWriter)
			os.Stderr = oldStderr
			if closeErr := writer.Close(); closeErr != nil {
				t.Errorf("close captured stderr writer: %v", closeErr)
			}
			if copyErr := <-readDone; copyErr != nil {
				t.Errorf("read captured stderr: %v", copyErr)
			}
			if closeErr := reader.Close(); closeErr != nil {
				t.Errorf("close captured stderr reader: %v", closeErr)
			}
			mu.Lock()
			result = buffer.String()
			mu.Unlock()
		})
		return result
	}
	wait := func(wants ...string) string {
		deadline := time.Now().Add(10 * time.Second)
		for {
			mu.Lock()
			text := buffer.String()
			mu.Unlock()
			all := true
			for _, want := range wants {
				if !strings.Contains(text, want) {
					all = false
					break
				}
			}
			if all {
				return text
			}
			if time.Now().After(deadline) {
				t.Fatalf("captured stderr %q lacks %q", text, strings.Join(wants, ", "))
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	t.Cleanup(func() {
		finish()
	})
	return wait, finish
}

func StartRulesAGSConfig(fixture *tlsFixture) agsconfig.Config {
	return agsconfig.Config{
		HTTP: agsconfig.HTTPConfig{
			BindAddress:            "127.0.0.1",
			Port:                   0,
			ReadTimeoutSeconds:     5,
			WriteTimeoutSeconds:    5,
			ShutdownTimeoutSeconds: 5,
		},
		TLS: agsconfig.TLSConfig{
			CertFile:     fixture.agsServerCertPath,
			KeyFile:      fixture.agsServerKeyPath,
			ClientCAFile: fixture.clientCAPath,
		},
		Security: agsconfig.SecurityConfig{
			BootstrapIssuerCommonName: fixture.bootstrapCACN,
		},
		Authorization: agsconfig.AuthorizationConfig{
			AllowedSPIFFEPathPrefixes: []string{operatorCallerPath},
		},
		Dependencies: agsconfig.DependenciesConfig{
			ArtifactRegistry: agsconfig.DependencyConfig{
				BaseURL:        "https://127.0.0.1:1",
				ServerName:     fixture.arsServerName,
				ClientCertFile: fixture.agsClientCertPath,
				ClientKeyFile:  fixture.agsClientKeyPath,
				RootCAFile:     fixture.runtimeCAPath,
				TimeoutSeconds: 1,
			},
		},
		Signer: agsconfig.SignerConfig{
			Algorithm:    "ed25519",
			KeyID:        fixture.agsKeyID,
			KeyName:      "ags-signing-1",
			PublicKeyHex: fixture.agsPublicKeyHex,
		},
		SecretStore: fixture.agsStore.Config(),
	}
}

func StartRulesWriteFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func StartRulesWriteConfig(t *testing.T, cfg agsconfig.Config) string {
	t.Helper()
	payload, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ags.json")
	StartRulesWriteFile(t, path, payload)
	return path
}

func StartRulesHTTPSRequest(t *testing.T, addr string, method string, path string, body []byte, tlsConfig *tls.Config) (int, []byte, error) {
	t.Helper()
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsConfig},
	}
	request, err := http.NewRequest(method, "https://"+addr+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	payload, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	return response.StatusCode, payload, nil
}

func StartRulesStartAGS(t *testing.T, cfg agsconfig.Config) *agsapp.App {
	t.Helper()
	service, err := agsapp.New(cfg)
	if err != nil {
		t.Fatalf("build ags app: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := service.Start(ctx); err != nil {
		t.Fatalf("start ags app: %v", err)
	}
	t.Cleanup(func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shutdownCancel()
		if err := service.Shutdown(shutdownCtx); err != nil {
			t.Errorf("shutdown ags app: %v", err)
		}
	})
	return service
}

func StartRulesAGSClientTLSWithOtherCA(t *testing.T, fixture *tlsFixture) *tls.Config {
	t.Helper()
	otherCA, otherKey, _ := createCertificateAuthority(t, "other-ca")
	certPEM, keyPEM := createLeafCertificate(
		t,
		otherCA,
		otherKey,
		"client.other",
		[]*url.URL{mustSPIFFEURL(t, "spiffe://execution.internal/"+operatorCallerPath)},
	)
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(fixture.runtimeCA)
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		RootCAs:      roots,
		ServerName:   fixture.agsServerName,
		Certificates: []tls.Certificate{certificate},
	}
}

func TestStartRulesAGSTLSBoundary(t *testing.T) {
	t.Parallel()
	fixture := newTLSFixture(t)
	cfg := StartRulesAGSConfig(fixture)
	service := StartRulesStartAGS(t, cfg)

	clientTLS := fixture.clientTLSConfigForServer(t, fixture.agsServerName, operatorCallerPath, false)
	clientTLS.MinVersion = tls.VersionTLS12
	clientTLS.MaxVersion = tls.VersionTLS12
	status, body, err := StartRulesHTTPSRequest(t, service.Addr(), http.MethodPost, "/v1/artifacts:publish", []byte("{"), clientTLS)
	if err != nil {
		t.Fatalf("valid TLS 1.2 caller request: %v", err)
	}
	wantBody := "{\"success\":false,\"error\":\"invalid request body\",\"code\":\"invalid_request\"}"
	if status != http.StatusBadRequest || strings.TrimSpace(string(body)) != wantBody {
		t.Fatalf("valid TLS 1.2 caller request: status %d raw body %q, want 400 %q", status, string(body), wantBody)
	}

	for _, row := range []struct {
		name      string
		tlsConfig *tls.Config
	}{
		{
			name:      "TLS 1.1",
			tlsConfig: StartRulesAGSClientTLSWithTLSVersion(t, fixture, tls.VersionTLS11, tls.VersionTLS11),
		},
		{
			name:      "no client certificate",
			tlsConfig: fixture.clientTLSConfigForServer(t, fixture.agsServerName, "", false),
		},
		{
			name:      "client certificate from another CA",
			tlsConfig: StartRulesAGSClientTLSWithOtherCA(t, fixture),
		},
	} {
		t.Run(row.name, func(t *testing.T) {
			_, _, err := StartRulesHTTPSRequest(t, service.Addr(), http.MethodPost, "/v1/artifacts:publish", []byte("{"), row.tlsConfig)
			if err == nil {
				t.Fatalf("request with %s succeeded, want a TLS handshake refusal", row.name)
			}
			t.Logf("TLS refusal: %v", err)
		})
	}
}

func StartRulesAGSClientTLSWithTLSVersion(t *testing.T, fixture *tlsFixture, minVersion uint16, maxVersion uint16) *tls.Config {
	t.Helper()
	cfg := fixture.clientTLSConfigForServer(t, fixture.agsServerName, operatorCallerPath, false)
	cfg.MinVersion = minVersion
	cfg.MaxVersion = maxVersion
	return cfg
}

func TestStartRulesAGSTLSSetupRefusals(t *testing.T) {
	t.Parallel()
	fixture := newTLSFixture(t)
	for _, row := range []struct {
		name      string
		configure func(t *testing.T, cfg *agsconfig.Config)
		wantErr   func(t *testing.T, err error)
		// refusedByNew: the check of the TLS paths refuses the file before there is an app to start.
		refusedByNew bool
	}{
		{
			name:         "missing server certificate",
			refusedByNew: true,
			configure: func(t *testing.T, cfg *agsconfig.Config) {
				cfg.TLS.CertFile = filepath.Join(t.TempDir(), "missing-cert.pem")
			},
			wantErr: func(t *testing.T, err error) {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("missing certificate error %v, want os.ErrNotExist", err)
				}
			},
		},
		{
			name:         "missing client CA file",
			refusedByNew: true,
			configure: func(t *testing.T, cfg *agsconfig.Config) {
				cfg.TLS.ClientCAFile = filepath.Join(t.TempDir(), "missing-ca.pem")
			},
			wantErr: func(t *testing.T, err error) {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("missing client CA error %v, want os.ErrNotExist", err)
				}
			},
		},
		{
			name: "client CA file with no certificate",
			configure: func(t *testing.T, cfg *agsconfig.Config) {
				path := filepath.Join(t.TempDir(), "bad-ca.pem")
				StartRulesWriteFile(t, path, []byte("not a certificate\n"))
				cfg.TLS.ClientCAFile = path
			},
			wantErr: func(t *testing.T, err error) {
				if err == nil {
					t.Fatal("client CA file with no certificate was accepted")
				}
			},
		},
		{
			name: "public key of another signing key",
			configure: func(t *testing.T, cfg *agsconfig.Config) {
				*cfg = StartRulesAGSConfigWithMismatchedSigner(fixture)
			},
			wantErr: func(t *testing.T, err error) {
				if err == nil || !strings.HasPrefix(err.Error(), "check the signing key: ") || !strings.Contains(err.Error(), "does not verify under the configured public key") {
					t.Fatalf("public key of another signing key: error %v, want the refusal of a signature that does not verify", err)
				}
			},
		},
		{
			name: "occupied listen port",
			configure: func(t *testing.T, cfg *agsconfig.Config) {
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if closeErr := listener.Close(); closeErr != nil {
						t.Errorf("close occupied port listener: %v", closeErr)
					}
				})
				cfg.HTTP.Port = listener.Addr().(*net.TCPAddr).Port
			},
			wantErr: func(t *testing.T, err error) {
				if err == nil || !strings.HasPrefix(err.Error(), "listen: ") {
					t.Fatalf("occupied listen port error %v, want a listen: refusal", err)
				}
			},
		},
	} {
		t.Run(row.name, func(t *testing.T) {
			cfg := StartRulesAGSConfig(fixture)
			row.configure(t, &cfg)
			service, err := agsapp.New(cfg)
			if row.refusedByNew {
				row.wantErr(t, err)
				return
			}
			if err != nil {
				t.Fatalf("build ags app: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, startErr := service.Start(ctx)
			if startErr == nil {
				shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer shutdownCancel()
				if shutdownErr := service.Shutdown(shutdownCtx); shutdownErr != nil {
					t.Fatalf("shutdown after unexpected start: %v", shutdownErr)
				}
				t.Fatalf("%s: ags app started", row.name)
			}
			t.Logf("start refusal: %v", startErr)
			row.wantErr(t, startErr)
			if service.Started() {
				t.Fatalf("%s: app reports Started after a failed start", row.name)
			}
			if service.Addr() != "" {
				t.Fatalf("%s: app reports address %q after a failed start", row.name, service.Addr())
			}
		})
	}
}

func StartRulesAGSConfigWithMismatchedSigner(fixture *tlsFixture) agsconfig.Config {
	cfg := StartRulesAGSConfig(fixture)
	cfg.Signer.PublicKeyHex = fixture.egsPublicKeyHex
	return cfg
}

func TestStartRulesAGSAddressStartedAndShutdown(t *testing.T) {
	t.Parallel()
	fixture := newTLSFixture(t)
	cfg := StartRulesAGSConfig(fixture)
	service := StartRulesAGSConfigAndNew(t, cfg)
	if service.Started() {
		t.Fatal("a new ags app reports Started before Start")
	}
	if service.Addr() != "" {
		t.Fatalf("a new ags app reports address %q before Start", service.Addr())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	addr, err := service.Start(ctx)
	if err != nil {
		t.Fatalf("start ags app: %v", err)
	}
	if !service.Started() {
		t.Fatal("ags app does not report Started after Start")
	}
	if addr == "" || addr != service.Addr() {
		t.Fatalf("Start address %q, Addr %q; want the same non-empty address", addr, service.Addr())
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	if host != cfg.HTTP.BindAddress {
		t.Fatalf("Start address host %q, want configured bind address %q", host, cfg.HTTP.BindAddress)
	}
	conn, err := tls.Dial("tcp", addr, fixture.clientTLSConfigForServer(t, fixture.agsServerName, operatorCallerPath, false))
	if err != nil {
		t.Fatalf("dial ags app before Shutdown: %v", err)
	}
	if closeErr := conn.Close(); closeErr != nil {
		t.Fatalf("close ags app connection before Shutdown: %v", closeErr)
	}
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	if err := service.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("shutdown ags app: %v", err)
	}
	if service.Started() {
		t.Fatal("ags app reports Started after Shutdown")
	}
	startRulesAGSRequireStopped(t, addr)
}

func StartRulesAGSConfigAndNew(t *testing.T, cfg agsconfig.Config) *agsapp.App {
	t.Helper()
	service, err := agsapp.New(cfg)
	if err != nil {
		t.Fatalf("build ags app: %v", err)
	}
	return service
}

func TestStartRulesAGSIPv6BindAddress(t *testing.T) {
	t.Parallel()
	fixture := newTLSFixture(t)
	cfg := StartRulesAGSConfig(fixture)
	cfg.HTTP.BindAddress = "::1"
	service := StartRulesStartAGS(t, cfg)
	host, _, err := net.SplitHostPort(service.Addr())
	if err != nil {
		t.Fatal(err)
	}
	if host != "::1" {
		t.Fatalf("IPv6 address host %q, want ::1", host)
	}
}

func TestStartRulesAGSTimeoutsAndLogs(t *testing.T) {
	t.Run("read timeout", func(t *testing.T) {
		t.Parallel()
		fixture := newTLSFixture(t)
		cfg := StartRulesAGSConfig(fixture)
		cfg.HTTP.ReadTimeoutSeconds = 1
		cfg.HTTP.WriteTimeoutSeconds = 60
		service := StartRulesStartAGS(t, cfg)
		conn, err := tls.Dial("tcp", service.Addr(), fixture.clientTLSConfigForServer(t, fixture.agsServerName, operatorCallerPath, false))
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if closeErr := conn.Close(); closeErr != nil {
				t.Errorf("close timed out connection: %v", closeErr)
			}
		}()
		if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, "GET /health HTTP/1.1\r\nHost: ags\r\n"); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Read(make([]byte, 1)); err == nil {
			t.Fatal("partial request read a byte, want the connection closed by the read timeout")
		} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			t.Fatalf("partial request stayed open until the test deadline, want the one-second read timeout: %v", err)
		}
	})

	t.Run("write timeout", func(t *testing.T) {
		t.Parallel()
		fixture := newTLSFixture(t)
		cfg := StartRulesAGSConfig(fixture)
		cfg.HTTP.ReadTimeoutSeconds = 60
		cfg.HTTP.WriteTimeoutSeconds = 1
		service := StartRulesStartAGS(t, cfg)
		conn, err := net.DialTimeout("tcp", service.Addr(), 10*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if closeErr := conn.Close(); closeErr != nil {
				t.Errorf("close timed out connection: %v", closeErr)
			}
		}()
		if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Read(make([]byte, 1)); err == nil {
			t.Fatal("silent client read a byte, want the connection closed by the write timeout")
		} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			t.Fatalf("silent client stayed open until the test deadline, want the one-second write timeout: %v", err)
		}
	})

	t.Run("default error log and clean stop", func(t *testing.T) {
		fixture := newTLSFixture(t)
		cfg := StartRulesAGSConfig(fixture)
		waitForLog, finish := StartRulesCaptureStderr(t)
		service := StartRulesStartAGS(t, cfg)
		conn, err := net.DialTimeout("tcp", service.Addr(), 10*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, "GET /health HTTP/1.1\r\nHost: ags\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		if closeErr := conn.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		waitForLog("ags-http: ", "http: TLS handshake error from ")
		callerauthtest.SendCertificateNaming(t, service.Addr(), callerauthtest.ForgingName())
		waitForLog("certificate signed by unknown authority")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := service.Shutdown(shutdownCtx); err != nil {
			t.Fatalf("shutdown ags app: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
		captured := finish()
		callerauthtest.CheckRefusalLine(t, captured, "ags-http: ", "http: TLS handshake error from 127.0.0.1:")
		if strings.Contains(captured, "ags serve error") {
			t.Fatalf("clean shutdown logged a serve error: %q", captured)
		}
	})
}

type startRulesLogWriter struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (w *startRulesLogWriter) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.data.Write(data)
}

func (w *startRulesLogWriter) Text() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.data.String()
}

// startRulesServeGoroutines finds the goroutines whose stack contains symbol, so
// the serve tests can wait until the serving goroutine has ended, not for a fixed time.
func startRulesServeGoroutines(t *testing.T, symbol string) map[uint64]bool {
	t.Helper()
	buffer := make([]byte, 1<<20)
	var stack string
	for {
		size := runtime.Stack(buffer, true)
		if size < len(buffer) {
			stack = string(buffer[:size])
			break
		}
		buffer = make([]byte, len(buffer)*2)
	}
	found := make(map[uint64]bool)
	for _, block := range strings.Split(stack, "\n\n") {
		if !strings.Contains(block, symbol) {
			continue
		}
		line, _, _ := strings.Cut(block, "\n")
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "goroutine" {
			t.Fatalf("unexpected goroutine stack header %q", line)
		}
		id, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			t.Fatalf("parse goroutine header %q: %v", line, err)
		}
		found[id] = true
	}
	return found
}

func startRulesWaitForNewServeGoroutine(t *testing.T, symbol string, before map[uint64]bool) map[uint64]bool {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		current := startRulesServeGoroutines(t, symbol)
		added := make(map[uint64]bool)
		for id := range current {
			if !before[id] {
				added[id] = true
			}
		}
		if len(added) > 0 {
			return added
		}
		if time.Now().After(deadline) {
			t.Fatalf("no goroutine for %s within 60s", symbol)
		}
		time.Sleep(time.Millisecond)
	}
}

func startRulesWaitForServeGoroutinesEnd(t *testing.T, symbol string, ids map[uint64]bool) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		current := startRulesServeGoroutines(t, symbol)
		alive := false
		for id := range ids {
			if current[id] {
				alive = true
				break
			}
		}
		if !alive {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("serve goroutine %s did not end within 60s", symbol)
		}
		time.Sleep(time.Millisecond)
	}
}

func startRulesAppListener(t *testing.T, service any) net.Listener {
	t.Helper()
	field := reflect.ValueOf(service).Elem().FieldByName("listener")
	if !field.IsValid() || field.Kind() != reflect.Interface || field.IsNil() {
		t.Fatalf("%T has no started listener", service)
	}
	value := reflect.NewAt(field.Type(), field.Addr().UnsafePointer()).Elem()
	listener, ok := value.Interface().(net.Listener)
	if !ok || listener == nil {
		t.Fatalf("%T has no net.Listener", service)
	}
	return listener
}

func TestStartRulesServeErrorLogging(t *testing.T) {
	oldWriter := log.Writer()
	oldFlags := log.Flags()
	oldPrefix := log.Prefix()
	defer log.SetOutput(oldWriter)
	defer log.SetFlags(oldFlags)
	defer log.SetPrefix(oldPrefix)
	writer := &startRulesLogWriter{}
	log.SetOutput(writer)
	log.SetFlags(0)
	log.SetPrefix("")
	const symbol = "execution-substrate/ags/app.(*App).Start.func1"
	fixture := newTLSFixture(t)
	before := startRulesServeGoroutines(t, symbol)
	service := StartRulesStartAGS(t, StartRulesAGSConfig(fixture))
	served := startRulesWaitForNewServeGoroutine(t, symbol, before)
	beforeShutdown := writer.Text()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	if err := service.Shutdown(shutdownCtx); err != nil {
		cancel()
		t.Fatalf("Shutdown: %v", err)
	}
	cancel()
	startRulesWaitForServeGoroutinesEnd(t, symbol, served)
	if logged := strings.TrimPrefix(writer.Text(), beforeShutdown); logged != "" {
		t.Fatalf("normal Shutdown logged %q", logged)
	}

	before = startRulesServeGoroutines(t, symbol)
	second := StartRulesStartAGS(t, StartRulesAGSConfig(newTLSFixture(t)))
	served = startRulesWaitForNewServeGoroutine(t, symbol, before)
	addr := second.Addr()
	if err := startRulesAppListener(t, second).Close(); err != nil {
		t.Fatal(err)
	}
	startRulesWaitForServeGoroutinesEnd(t, symbol, served)
	want := "ags serve error: accept tcp " + addr + ": use of closed network connection"
	if !strings.Contains(writer.Text(), want) {
		t.Fatalf("closed listener log = %q, want %q", writer.Text(), want)
	}
}

func TestStartRulesAGSShutdownDrainAndErrors(t *testing.T) {
	t.Parallel()
	t.Run("drains in-flight publish request", func(t *testing.T) {
		fixture := newTLSFixture(t)
		cfg := StartRulesAGSConfig(fixture)
		service := StartRulesStartAGS(t, cfg)
		conn, err := tls.Dial("tcp", service.Addr(), fixture.clientTLSConfigForServer(t, fixture.agsServerName, operatorCallerPath, false))
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if closeErr := conn.Close(); closeErr != nil {
				t.Errorf("close publish connection: %v", closeErr)
			}
		}()
		if err := conn.SetDeadline(time.Now().Add(60 * time.Second)); err != nil {
			t.Fatal(err)
		}
		head := "POST /v1/artifacts:publish HTTP/1.1\r\nHost: ags\r\nContent-Type: application/json\r\nContent-Length: 2\r\nExpect: 100-continue\r\n\r\n"
		if _, err := io.WriteString(conn, head); err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(conn)
		request := &http.Request{Method: http.MethodPost}
		continueResponse, err := http.ReadResponse(reader, request)
		if err != nil {
			t.Fatalf("read 100-continue: %v", err)
		}
		if continueResponse.StatusCode != http.StatusContinue {
			t.Fatalf("status %d before the body, want 100 Continue", continueResponse.StatusCode)
		}
		if closeErr := continueResponse.Body.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		shutdownDone := make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			shutdownDone <- service.Shutdown(ctx)
		}()
		StartRulesWaitForStartedFalse(t, service)
		select {
		case err := <-shutdownDone:
			t.Fatalf("Shutdown returned %v while a publish request body was still unfinished", err)
		default:
		}
		if _, err := io.WriteString(conn, "{x"); err != nil {
			t.Fatalf("write the rest of the in-flight request: %v", err)
		}
		response, err := http.ReadResponse(reader, request)
		if err != nil {
			t.Fatalf("read in-flight response: %v", err)
		}
		body, err := io.ReadAll(response.Body)
		closeErr := response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if closeErr != nil {
			t.Fatal(closeErr)
		}
		if response.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "\"code\":\"invalid_request\"") {
			t.Fatalf("in-flight request answer: status %d raw body %q", response.StatusCode, string(body))
		}
		select {
		case err := <-shutdownDone:
			if err != nil {
				t.Fatalf("Shutdown after draining the request: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("Shutdown did not return after the in-flight request finished")
		}
	})

	t.Run("canceled context returns error and closes listener", func(t *testing.T) {
		fixture := newTLSFixture(t)
		cfg := StartRulesAGSConfig(fixture)
		service := StartRulesStartAGS(t, cfg)
		conn, err := tls.Dial("tcp", service.Addr(), fixture.clientTLSConfigForServer(t, fixture.agsServerName, operatorCallerPath, false))
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if closeErr := conn.Close(); closeErr != nil {
				t.Errorf("close held connection: %v", closeErr)
			}
		}()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := service.Shutdown(ctx); err == nil {
			t.Fatal("Shutdown with a canceled context returned nil")
		}
		if service.Started() {
			t.Fatal("ags app reports Started after Shutdown")
		}
		startRulesAGSRequireStopped(t, service.Addr())
	})
}

func StartRulesWaitForStartedFalse(t *testing.T, service *agsapp.App) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for service.Started() {
		if time.Now().After(deadline) {
			t.Fatal("Shutdown did not clear Started")
		}
		time.Sleep(time.Millisecond)
	}
}

func StartRulesHealthHandlerAnswer(t *testing.T, service any, host string) string {
	t.Helper()
	field := reflect.ValueOf(service).Elem().FieldByName("httpServer")
	if !field.IsValid() || field.IsNil() {
		t.Fatalf("%T has no HTTP server for the health handler", service)
	}
	server := (*http.Server)(field.UnsafePointer())
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "http://"+host+"/health", nil)
	server.Handler.ServeHTTP(recorder, request)
	body := strings.TrimSpace(recorder.Body.String())
	t.Logf("%s health answer while Started is false: %s", host, body)
	return body
}

func TestStartRulesAGSHealthWhileNotStarted(t *testing.T) {
	t.Parallel()
	fixture := newTLSFixture(t)
	service := StartRulesAGSConfigAndNew(t, StartRulesAGSConfig(fixture))
	if service.Started() {
		t.Fatal("a new ags app reports Started before Start")
	}
	raw := StartRulesHealthHandlerAnswer(t, service, "ags")
	for _, want := range []string{
		`"status":"unhealthy"`,
		`"ready":false`,
		`"server_started":"not_started"`,
		`"signer":"ready"`,
	} {
		if !strings.Contains(raw, want) {
			t.Fatalf("ags health answer while Started is false %q lacks %s", raw, want)
		}
	}
}

func StartRulesRepoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve test file path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func StartRulesBuildBinary(t *testing.T, pkg string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "service")
	command := exec.Command("go", "build", "-o", bin, pkg)
	command.Dir = StartRulesRepoRoot(t)
	command.Env = append(os.Environ(), "CGO_ENABLED=0")
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("build %s: %v\n%s", pkg, err, output)
	}
	return bin
}

func StartRulesRunCommand(t *testing.T, bin string, args ...string) (string, string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, bin, args...)
	command.Dir = StartRulesRepoRoot(t)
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
		t.Fatalf("run command: %v", err)
	}
	return stdout.String(), stderr.String(), exit.ExitCode()
}

type StartRulesRunningProcess struct {
	cmd      *exec.Cmd
	stdout   func() string
	stderr   func() string
	waitDone chan struct{}
	waitErr  error
	readErr  error
}

func StartRulesKillProcess(t *testing.T, process *StartRulesRunningProcess) {
	t.Helper()
	if err := process.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		t.Errorf("kill command process: %v", err)
	}
}

func StartRulesStartProcess(t *testing.T, bin string, args ...string) *StartRulesRunningProcess {
	t.Helper()
	command := exec.Command(bin, args...)
	command.Dir = StartRulesRepoRoot(t)
	outReader, outWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errReader, errWriter, err := os.Pipe()
	if err != nil {
		if closeErr := outReader.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		if closeErr := outWriter.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		t.Fatal(err)
	}
	command.Stdout = outWriter
	command.Stderr = errWriter
	if err := command.Start(); err != nil {
		if closeErr := outReader.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		if closeErr := outWriter.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		if closeErr := errReader.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		if closeErr := errWriter.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		t.Fatal(err)
	}
	if err := outWriter.Close(); err != nil {
		t.Error(err)
	}
	if err := errWriter.Close(); err != nil {
		t.Error(err)
	}
	var outMu, errMu sync.Mutex
	var outBuf, errBuf strings.Builder
	outDone := make(chan error, 1)
	errDone := make(chan error, 1)
	readPipe := func(file *os.File, mu *sync.Mutex, builder *strings.Builder, done chan<- error) {
		data := make([]byte, 4096)
		for {
			n, readErr := file.Read(data)
			if n > 0 {
				mu.Lock()
				builder.Write(data[:n])
				mu.Unlock()
			}
			if readErr != nil {
				if errors.Is(readErr, io.EOF) {
					done <- nil
				} else {
					done <- readErr
				}
				return
			}
		}
	}
	go readPipe(outReader, &outMu, &outBuf, outDone)
	go readPipe(errReader, &errMu, &errBuf, errDone)
	process := &StartRulesRunningProcess{
		cmd: command,
		stdout: func() string {
			outMu.Lock()
			defer outMu.Unlock()
			return outBuf.String()
		},
		stderr: func() string {
			errMu.Lock()
			defer errMu.Unlock()
			return errBuf.String()
		},
		waitDone: make(chan struct{}),
	}
	go func() {
		process.waitErr = command.Wait()
		outErr := <-outDone
		errErr := <-errDone
		if errErr != nil {
			process.readErr = errErr
		} else if outErr != nil {
			process.readErr = outErr
		}
		if closeErr := outReader.Close(); closeErr != nil && !errors.Is(closeErr, os.ErrClosed) {
			if process.readErr == nil {
				process.readErr = closeErr
			}
		}
		if closeErr := errReader.Close(); closeErr != nil && !errors.Is(closeErr, os.ErrClosed) {
			if process.readErr == nil {
				process.readErr = closeErr
			}
		}
		close(process.waitDone)
	}()
	t.Cleanup(func() {
		select {
		case <-process.waitDone:
		default:
			StartRulesKillProcess(t, process)
			<-process.waitDone
		}
	})
	return process
}

func (p *StartRulesRunningProcess) StartRulesWait(t *testing.T, timeout time.Duration) error {
	t.Helper()
	select {
	case <-p.waitDone:
		if p.readErr != nil {
			t.Errorf("read command output: %v", p.readErr)
		}
		return p.waitErr
	case <-time.After(timeout):
		StartRulesKillProcess(t, p)
		<-p.waitDone
		t.Fatalf("process did not exit within %v; stderr %q", timeout, p.stderr())
		return nil
	}
}

func StartRulesAGSWaitListening(t *testing.T, process *StartRulesRunningProcess, marker string) string {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		select {
		case <-process.waitDone:
			t.Fatalf("process exited before it logged %q: %v; stdout %q stderr %q", marker, process.waitErr, process.stdout(), process.stderr())
		default:
		}
		if strings.Contains(process.stdout(), marker) {
			t.Fatalf("%q was printed to stdout, want stderr", marker)
		}
		stderr := process.stderr()
		if index := strings.Index(stderr, marker); index >= 0 {
			rest := stderr[index+len(marker):]
			if newline := strings.IndexByte(rest, '\n'); newline >= 0 {
				return strings.TrimSpace(rest[:newline])
			}
		}
		if strings.Contains(stderr, " listening on ") && !strings.Contains(stderr, marker) {
			t.Fatalf("stderr has another listening line, want %q: %q", marker, stderr)
		}
		if time.Now().After(deadline) {
			StartRulesKillProcess(t, process)
			<-process.waitDone
			t.Fatalf("process did not log %q within 60s; stdout %q stderr %q", marker, process.stdout(), process.stderr())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestStartRulesAGSCommand(t *testing.T) {
	t.Parallel()
	bin := StartRulesBuildBinary(t, "execution-substrate/cmd/ags")
	fixture := newTLSFixture(t)

	t.Run("missing config flag", func(t *testing.T) {
		stdout, stderr, code := StartRulesRunCommand(t, bin)
		if code != 2 || stdout != "" || !strings.Contains(stderr, "-config is required") {
			t.Fatalf("no -config: exit %d stdout %q stderr %q, want exit 2 and -config is required", code, stdout, stderr)
		}
	})

	t.Run("missing config file", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "missing.json")
		stdout, stderr, code := StartRulesRunCommand(t, bin, "-config", missing)
		t.Logf("missing config file: exit %d stdout %q stderr %q", code, stdout, stderr)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "load config:") ||
			!strings.Contains(stderr, "no such file or directory") || strings.Contains(stderr, "build app:") {
			t.Fatalf("missing config file: exit %d stdout %q stderr %q, want load config refusal", code, stdout, stderr)
		}
	})
	for _, tc := range []struct {
		name string
		data string
		want string
	}{
		{
			name: "text that is no JSON",
			data: "this is not JSON",
			want: "decode config: invalid character 'h' in literal true (expecting 'r')",
		},
		{
			name: "field the config does not know",
			data: `{"unknown_field": true}`,
			want: `decode config: json: unknown field "unknown_field"`,
		},
		{
			name: "JSON that ends in the middle",
			data: `{"http":`,
			want: "decode config: unexpected EOF",
		},
		{
			name: "empty file",
			data: "",
			want: "decode config: EOF\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			StartRulesWriteFile(t, path, []byte(tc.data))
			stdout, stderr, code := StartRulesRunCommand(t, bin, "-config", path)
			t.Logf("%s: exit %d stdout %q stderr %q", tc.name, code, stdout, stderr)
			if code != 1 || stdout != "" || !strings.Contains(stderr, "load config:") ||
				!strings.Contains(stderr, tc.want) || strings.Contains(stderr, "build app:") {
				t.Fatalf("%s: exit %d stdout %q stderr %q, want load config refusal naming %q",
					tc.name, code, stdout, stderr, tc.want)
			}
		})
	}

	t.Run("app build error", func(t *testing.T) {
		cfg := StartRulesAGSConfig(fixture)
		cfg.TLS.CertFile = filepath.Join(t.TempDir(), "missing-cert.pem")
		path := StartRulesWriteConfig(t, cfg)
		stdout, stderr, code := StartRulesRunCommand(t, bin, "-config", path)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "build app:") {
			t.Fatalf("missing server cert file: exit %d stdout %q stderr %q, want build app refusal", code, stdout, stderr)
		}
	})

	t.Run("signing key error", func(t *testing.T) {
		path := StartRulesWriteConfig(t, StartRulesAGSConfigWithMismatchedSigner(fixture))
		stdout, stderr, code := StartRulesRunCommand(t, bin, "-config", path)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "start app: check the signing key: ") || !strings.Contains(stderr, "does not verify under the configured public key") {
			t.Fatalf("public key of another signing key: exit %d stdout %q stderr %q, want the refusal of a signature that does not verify", code, stdout, stderr)
		}
	})

	t.Run("app start error", func(t *testing.T) {
		cfg := StartRulesAGSConfig(fixture)
		cfg.TLS.CertFile = filepath.Join(t.TempDir(), "bad-cert.pem")
		StartRulesWriteFile(t, cfg.TLS.CertFile, []byte("not a certificate\n"))
		path := StartRulesWriteConfig(t, cfg)
		stdout, stderr, code := StartRulesRunCommand(t, bin, "-config", path)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "start app:") {
			t.Fatalf("server cert file with no certificate: exit %d stdout %q stderr %q, want start app refusal", code, stdout, stderr)
		}
	})

	t.Run("signal stops cleanly", func(t *testing.T) {
		for _, signal := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
			t.Run(signal.String(), func(t *testing.T) {
				cfg := StartRulesAGSConfig(fixture)
				cfg.HTTP.ShutdownTimeoutSeconds = 1
				path := StartRulesWriteConfig(t, cfg)
				process := StartRulesStartProcess(t, bin, "-config", path)
				addr := StartRulesAGSWaitListening(t, process, "artifact-governance listening on ")
				clientTLS := fixture.clientTLSConfigForServer(t, fixture.agsServerName, operatorCallerPath, false)
				status, _, err := StartRulesHTTPSRequest(t, addr, http.MethodPost, "/v1/artifacts:publish", []byte("{"), clientTLS)
				if err != nil || status != http.StatusBadRequest {
					t.Fatalf("serving before signal: status %d error %v", status, err)
				}
				if err := process.cmd.Process.Signal(signal); err != nil {
					t.Fatal(err)
				}
				if err := process.StartRulesWait(t, 60*time.Second); err != nil {
					t.Fatalf("exit after %s: %v; stdout %q stderr %q", signal, err, process.stdout(), process.stderr())
				}
				if process.stdout() != "" {
					t.Fatalf("stdout %q, want empty", process.stdout())
				}
			})
		}
	})

	t.Run("shutdown error", func(t *testing.T) {
		cfg := StartRulesAGSConfig(fixture)
		cfg.HTTP.ShutdownTimeoutSeconds = 1
		path := StartRulesWriteConfig(t, cfg)
		process := StartRulesStartProcess(t, bin, "-config", path)
		addr := StartRulesAGSWaitListening(t, process, "artifact-governance listening on ")
		conn, err := tls.Dial("tcp", addr, fixture.clientTLSConfigForServer(t, fixture.agsServerName, operatorCallerPath, false))
		if err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		if err := process.cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		waitErr := process.StartRulesWait(t, 60*time.Second)
		elapsed := time.Since(started)
		if closeErr := conn.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		if waitErr == nil {
			t.Fatalf("exit 0 on shutdown error; stderr %q", process.stderr())
		}
		exit, ok := waitErr.(*exec.ExitError)
		if !ok || exit.ExitCode() != 1 {
			t.Fatalf("shutdown error exit %v, want exit 1; stderr %q", waitErr, process.stderr())
		}
		if !strings.Contains(process.stderr(), "shutdown app:") {
			t.Fatalf("stderr %q lacks shutdown app refusal", process.stderr())
		}
		if elapsed < 500*time.Millisecond {
			t.Fatalf("shutdown error after %v, want the configured one-second shutdown timeout", elapsed)
		}
	})
}

// startRulesAGSRequireStopped fails when addr still answers ten seconds
// after the ags app has closed its listener. A parallel test can fork while the
// listener is still open; until the new program runs, it keeps a copy of the
// listening socket, so the port can answer for a moment after Shutdown.
func startRulesAGSRequireStopped(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			return
		}
		_ = conn.Close()
		if !time.Now().Before(deadline) {
			t.Fatal("ags listener still accepts after Shutdown")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
