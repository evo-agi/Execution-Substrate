package app_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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

	esapp "execution-substrate/es/app"
	esconfig "execution-substrate/es/config"
	"execution-substrate/es/controlstate"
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

func StartRulesWriteFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func StartRulesMkdir(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Mkdir(path, mode); err != nil {
		t.Fatal(err)
	}
}

func StartRulesWriteESConfig(t *testing.T, cfg esconfig.Config) string {
	t.Helper()
	payload, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "es.json")
	StartRulesWriteFile(t, path, payload)
	return path
}

func StartRulesWriteExampleESConfig(t *testing.T, stateDir string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(executionPlatformRepoRoot(t), ".examples", "config", "es.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	fresh := map[string]string{}
	for name, entry := range doc["verification"].(map[string]any) {
		object := entry.(map[string]any)
		id, ok := object["key_id"].(string)
		if !ok || id == "" {
			t.Fatalf("verification.%s has no key_id", name)
		}
		if fresh[id] == "" {
			public, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("verification.%s: %v", name, err)
			}
			fresh[id] = hex.EncodeToString(public)
		}
		object["public_key_hex"] = fresh[id]
	}
	doc["state"] = map[string]any{"dir": stateDir}
	encoded, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "es.json")
	StartRulesWriteFile(t, path, encoded)
	return path
}

func StartRulesHTTPSRequest(t *testing.T, addr string, method string, path string, tlsConfig *tls.Config) (int, []byte, error) {
	t.Helper()
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsConfig},
	}
	request, err := http.NewRequest(method, "https://"+addr+path, nil)
	if err != nil {
		t.Fatal(err)
	}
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

func StartRulesNewES(t *testing.T, cfg esconfig.Config) *esapp.App {
	t.Helper()
	service, err := esapp.New(cfg)
	if err != nil {
		t.Fatalf("build es app: %v", err)
	}
	return service
}

func StartRulesStartES(t *testing.T, cfg esconfig.Config) *esapp.App {
	t.Helper()
	service := StartRulesNewES(t, cfg)
	if service.Started() {
		t.Fatal("a new es app reports Started before Start")
	}
	if service.Addr() != "" {
		t.Fatalf("a new es app reports address %q before Start", service.Addr())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	addr, err := service.Start(ctx)
	if err != nil {
		if closeErr := service.Close(); closeErr != nil {
			t.Errorf("close es app after failed start: %v", closeErr)
		}
		t.Fatalf("start es app: %v", err)
	}
	if addr == "" || addr != service.Addr() {
		t.Fatalf("Start address %q, Addr %q; want the same non-empty address", addr, service.Addr())
	}
	t.Cleanup(func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shutdownCancel()
		if err := service.Shutdown(shutdownCtx); err != nil {
			t.Errorf("shutdown es app: %v", err)
		}
	})
	return service
}

func StartRulesWaitForESStartedFalse(t *testing.T, service *esapp.App) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for service.Started() {
		if time.Now().After(deadline) {
			t.Fatal("Shutdown did not clear Started")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestStartRulesStateErrorsAndLines(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("generic init error is not an existing database", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "missing-state")
		cfg := esconfig.Config{State: esconfig.StateConfig{Dir: missing}, AdmissionPolicy: nil}
		line, err := esapp.InitState(ctx, cfg, 5)
		if line != "" || err == nil {
			t.Fatalf("InitState in missing folder: line %q err %v, want error", line, err)
		}
		if !errors.Is(err, controlstate.ErrUnsafe) {
			t.Fatalf("InitState in missing folder: %v, want controlstate.ErrUnsafe", err)
		}
		wantPrefix := "make the installation database in " + missing + ": "
		if !strings.HasPrefix(err.Error(), wantPrefix) {
			t.Fatalf("InitState error %v does not start with %q", err, wantPrefix)
		}
		if strings.Contains(err.Error(), "es state restore applies the restore rule") {
			t.Fatalf("InitState in missing folder used the existing-database message: %v", err)
		}
	})

	t.Run("printed installation id, epoch and floor", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "es-state")
		StartRulesMkdir(t, dir, 0o700)
		cfg := esconfig.Config{State: esconfig.StateConfig{Dir: dir}, AdmissionPolicy: nil}
		line, err := esapp.InitState(ctx, cfg, 5)
		if err != nil {
			t.Fatalf("InitState: %v", err)
		}
		store, err := controlstate.Open(ctx, dir)
		if err != nil {
			t.Fatal(err)
		}
		installation, err := store.Installation(ctx)
		if closeErr := store.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if err != nil {
			t.Fatal(err)
		}
		wantInit := fmt.Sprintf("es state init: installation %x, epoch %d, trust floor sequence 5; "+
			"ES accepts only EGS trust under a sequence above 5", installation.ID[:8], installation.Epoch)
		if line != wantInit {
			t.Fatalf("init line %q, want %q", line, wantInit)
		}
		line, err = esapp.RestoreState(ctx, cfg, 9)
		if err != nil {
			t.Fatalf("RestoreState: %v", err)
		}
		wantRestore := fmt.Sprintf("es state restore: installation %x, epoch 1 to 2, trust floor sequence 9 (restored 5, given 9); "+
			"ES accepts only EGS trust under a sequence above 9: set EGS's update_revision above it and restart EGS before you start ES",
			installation.ID[:8])
		if line != wantRestore {
			t.Fatalf("restore line %q, want %q", line, wantRestore)
		}
	})

	t.Run("unknown flag is a usage error", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "missing.json")
		var stdout, stderr bytes.Buffer
		code := esapp.RunState([]string{"init", "-config", missing, "-trust-floor", "4", "-unknown"}, &stdout, &stderr)
		if code != 2 || stdout.String() != "" || !strings.Contains(stderr.String(), "-unknown") {
			t.Fatalf("unknown flag: exit %d stdout %q stderr %q, want exit 2 and flag error", code, stdout.String(), stderr.String())
		}
	})
}

func StartRulesESClientTLSWithOtherCA(t *testing.T, fixture *tlsFixture) *tls.Config {
	t.Helper()
	otherCA, otherKey, _ := createCertificateAuthority(t, "other-ca")
	certPEM, keyPEM := createLeafCertificate(
		t,
		otherCA,
		otherKey,
		"client.other",
		[]*url.URL{mustSPIFFEURL(t, "spiffe://execution.internal/operator/local")},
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
		ServerName:   fixture.esServerName,
		Certificates: []tls.Certificate{certificate},
	}
}

func StartRulesESClientTLSWithTLSVersion(t *testing.T, fixture *tlsFixture, minVersion uint16, maxVersion uint16) *tls.Config {
	t.Helper()
	cfg := fixture.clientTLSConfig(t, "operator/local", false)
	cfg.MinVersion = minVersion
	cfg.MaxVersion = maxVersion
	return cfg
}

func TestStartRulesESAppTLSBoundaryAndRefusals(t *testing.T) {
	t.Parallel()
	stack := startDependencyStack(t, stackOptions{})
	defer stack.shutdownAll(t)

	t.Run("TLS boundary", func(t *testing.T) {
		cfg := buildESConfig(stack, func(cfg *esconfig.Config) {
			cfg.State.Dir = newESStateFolder(t)
		})
		service := StartRulesStartES(t, cfg)
		if !service.Started() {
			t.Fatal("es app does not report Started after Start")
		}
		addr := service.Addr()
		if addr == "" {
			t.Fatal("es app reports an empty address after Start")
		}
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatal(err)
		}
		if host != cfg.HTTP.BindAddress {
			t.Fatalf("bound host %q, want configured bind address %q", host, cfg.HTTP.BindAddress)
		}
		clientTLS := StartRulesESClientTLSWithTLSVersion(t, stack.fixture, tls.VersionTLS12, tls.VersionTLS12)
		status, body, err := StartRulesHTTPSRequest(t, addr, http.MethodGet, "/health", clientTLS)
		if err != nil {
			t.Fatalf("valid TLS 1.2 health request: %v", err)
		}
		wantHealth := "{\"status\":\"healthy\",\"ready\":true,\"service\":\"execution\"," +
			"\"additional_properties\":{\"dependencies\":{\"artifact_registry\":\"healthy\"}," +
			"\"readiness\":{\"server_started\":\"started\",\"trust_model\":\"loaded\",\"decision_record\":\"available\"}}}"
		if status != http.StatusOK || strings.TrimSpace(string(body)) != wantHealth {
			t.Fatalf("health raw body %q (status %d), want %q", string(body), status, wantHealth)
		}
		for _, row := range []struct {
			name      string
			tlsConfig *tls.Config
		}{
			{
				name:      "TLS 1.1",
				tlsConfig: StartRulesESClientTLSWithTLSVersion(t, stack.fixture, tls.VersionTLS11, tls.VersionTLS11),
			},
			{
				name:      "no client certificate",
				tlsConfig: stack.fixture.clientTLSConfig(t, "", false),
			},
			{
				name:      "client certificate from another CA",
				tlsConfig: StartRulesESClientTLSWithOtherCA(t, stack.fixture),
			},
		} {
			t.Run(row.name, func(t *testing.T) {
				_, _, err := StartRulesHTTPSRequest(t, addr, http.MethodGet, "/v1/executions:contract", row.tlsConfig)
				if err == nil {
					t.Fatalf("request with %s succeeded, want a TLS handshake refusal", row.name)
				}
				t.Logf("TLS refusal: %v", err)
			})
		}
	})

	for _, row := range []struct {
		name      string
		configure func(t *testing.T, cfg *esconfig.Config)
		wantErr   func(t *testing.T, err error)
		// refusedByNew: the check of the TLS paths refuses the file before there is an app to start.
		refusedByNew bool
	}{
		{
			name:         "missing server certificate",
			refusedByNew: true,
			configure: func(t *testing.T, cfg *esconfig.Config) {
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
			configure: func(t *testing.T, cfg *esconfig.Config) {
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
			configure: func(t *testing.T, cfg *esconfig.Config) {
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
			name: "occupied listen port",
			configure: func(t *testing.T, cfg *esconfig.Config) {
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
			cfg := buildESConfig(stack, func(cfg *esconfig.Config) {
				cfg.State.Dir = newESStateFolder(t)
				row.configure(t, cfg)
			})
			if row.refusedByNew {
				_, err := esapp.New(cfg)
				row.wantErr(t, err)
				return
			}
			service := StartRulesNewES(t, cfg)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, startErr := service.Start(ctx)
			if startErr == nil {
				shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer shutdownCancel()
				if shutdownErr := service.Shutdown(shutdownCtx); shutdownErr != nil {
					t.Fatalf("shutdown after unexpected start: %v", shutdownErr)
				}
				t.Fatalf("%s: es app started", row.name)
			}
			t.Logf("start refusal: %v", startErr)
			row.wantErr(t, startErr)
			if service.Started() {
				t.Fatalf("%s: app reports Started after a failed start", row.name)
			}
			if service.Addr() != "" {
				t.Fatalf("%s: app reports address %q after a failed start", row.name, service.Addr())
			}
			if err := service.Close(); err != nil {
				t.Fatalf("close app after failed start: %v", err)
			}
		})
	}

	t.Run("IPv6 bind address", func(t *testing.T) {
		cfg := buildESConfig(stack, func(cfg *esconfig.Config) {
			cfg.State.Dir = newESStateFolder(t)
			cfg.HTTP.BindAddress = "::1"
		})
		service := StartRulesStartES(t, cfg)
		host, _, err := net.SplitHostPort(service.Addr())
		if err != nil {
			t.Fatal(err)
		}
		if host != "::1" {
			t.Fatalf("IPv6 address host %q, want ::1", host)
		}
	})
}

type StartRulesHeldListener struct {
	listener  net.Listener
	accepted  chan struct{}
	acceptOne sync.Once
	closeOne  sync.Once
	mu        sync.Mutex
	conns     []net.Conn
}

func StartRulesHoldTCP(t *testing.T, addr string) *StartRulesHeldListener {
	t.Helper()
	// A parallel test can fork while a stopped service's listener is still open;
	// the child keeps a copy of the listening socket until exec closes it.
	const retryInterval = 200 * time.Millisecond
	deadline := time.Now().Add(10 * time.Second)
	var listener net.Listener
	for {
		candidate, err := net.Listen("tcp", addr)
		if err == nil {
			listener = candidate
			break
		}
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatal(err)
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			t.Fatalf("listen on %s: %v", addr, err)
		}
		if remaining > retryInterval {
			remaining = retryInterval
		}
		time.Sleep(remaining)
	}
	held := &StartRulesHeldListener{listener: listener, accepted: make(chan struct{})}
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			held.acceptOne.Do(func() {
				close(held.accepted)
			})
			held.mu.Lock()
			held.conns = append(held.conns, conn)
			held.mu.Unlock()
		}
	}()
	return held
}

func (h *StartRulesHeldListener) StartRulesAccepted() <-chan struct{} {
	return h.accepted
}

func (h *StartRulesHeldListener) StartRulesClose(t *testing.T) {
	t.Helper()
	h.closeOne.Do(func() {
		if err := h.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("close held listener: %v", err)
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		for _, conn := range h.conns {
			if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Errorf("close held connection: %v", err)
			}
		}
	})
}

func TestStartRulesESAppStartOrder(t *testing.T) {
	t.Parallel()
	stack := startDependencyStack(t, stackOptions{EGSPort: reserveTCPPort(t)})
	defer stack.shutdownAll(t)
	stack.stopEGS(t)
	holder := StartRulesHoldTCP(t, stack.egs.Addr())
	defer holder.StartRulesClose(t)
	cfg := buildESConfig(stack, func(cfg *esconfig.Config) {
		cfg.State.Dir = newESStateFolder(t)
		cfg.HTTP.BindAddress = "127.0.0.1"
		cfg.HTTP.Port = reserveTCPPort(t)
	})
	service := StartRulesNewES(t, cfg)
	started := make(chan error, 1)
	go func() {
		_, err := service.Start(context.Background())
		started <- err
	}()
	select {
	case <-holder.StartRulesAccepted():
	case <-time.After(10 * time.Second):
		t.Fatal("ES Start did not ask EGS for the trust model")
	}
	port := net.JoinHostPort(cfg.HTTP.BindAddress, strconv.Itoa(cfg.HTTP.Port))
	if conn, err := net.DialTimeout("tcp", port, 2*time.Second); err == nil {
		if closeErr := conn.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		t.Fatal("ES listened before Initialize finished")
	}
	holder.StartRulesClose(t)
	select {
	case err := <-started:
		if err == nil {
			t.Fatal("Start succeeded while EGS never answered the trust model")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Start did not return after the EGS connection closed")
	}
	if service.Started() {
		t.Fatal("app reports Started after a failed start")
	}
	if service.Addr() != "" {
		t.Fatalf("app reports address %q after a failed start", service.Addr())
	}
	if err := service.Close(); err != nil {
		t.Fatalf("close app after failed start: %v", err)
	}
	listener, err := net.Listen("tcp", port)
	if err != nil {
		t.Fatalf("failed start left the configured port held: %v", err)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestStartRulesESAppShutdown(t *testing.T) {
	t.Parallel()
	stack := startDependencyStack(t, stackOptions{})
	defer stack.shutdownAll(t)

	t.Run("drains in-flight prepare request before closing database", func(t *testing.T) {
		cfg := buildESConfig(stack, func(cfg *esconfig.Config) {
			cfg.State.Dir = newESStateFolder(t)
		})
		service := StartRulesStartES(t, cfg)
		conn, err := tls.Dial("tcp", service.Addr(), stack.fixture.clientTLSConfig(t, "operator/local", false))
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = conn.Close()
		}()
		if err := conn.SetDeadline(time.Now().Add(60 * time.Second)); err != nil {
			t.Fatal(err)
		}
		head := "POST /v1/executions:prepare HTTP/1.1\r\nHost: es\r\nContent-Type: application/json\r\nContent-Length: 2\r\nExpect: 100-continue\r\n\r\n"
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
		StartRulesWaitForESStartedFalse(t, service)
		select {
		case err := <-shutdownDone:
			t.Fatalf("Shutdown returned %v while a prepare request body was still unfinished", err)
		default:
		}
		second, err := esapp.New(cfg)
		if err == nil {
			if closeErr := second.Close(); closeErr != nil {
				t.Errorf("close second app: %v", closeErr)
			}
			t.Fatal("installation database was released before HTTP shutdown drained")
		}
		if !errors.Is(err, controlstate.ErrHeld) {
			t.Fatalf("second app while Shutdown drains: %v, want controlstate.ErrHeld", err)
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
		if service.Started() {
			t.Fatal("es app reports Started after Shutdown")
		}
		third, err := esapp.New(cfg)
		if err != nil {
			t.Fatalf("app after Shutdown: %v, want installation database released", err)
		}
		if err := third.Close(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("canceled context returns error and closes database", func(t *testing.T) {
		cfg := buildESConfig(stack, func(cfg *esconfig.Config) {
			cfg.State.Dir = newESStateFolder(t)
		})
		service := StartRulesStartES(t, cfg)
		conn, err := tls.Dial("tcp", service.Addr(), stack.fixture.clientTLSConfig(t, "operator/local", false))
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = conn.Close()
		}()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := service.Shutdown(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("Shutdown with a canceled context: %v, want context.Canceled", err)
		}
		if service.Started() {
			t.Fatal("es app reports Started after Shutdown")
		}
		startRulesESRequireStopped(t, service.Addr())
		second, err := esapp.New(cfg)
		if err != nil {
			t.Fatalf("app after failed Shutdown: %v, want installation database released", err)
		}
		if err := second.Close(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestStartRulesESAppDefaultErrorLog(t *testing.T) {
	stack := startDependencyStack(t, stackOptions{})
	defer stack.shutdownAll(t)
	cfg := buildESConfig(stack, func(cfg *esconfig.Config) {
		cfg.State.Dir = newESStateFolder(t)
	})
	waitForLog, finish := StartRulesCaptureStderr(t)
	service := StartRulesStartES(t, cfg)
	conn, err := net.DialTimeout("tcp", service.Addr(), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "GET /health HTTP/1.1\r\nHost: es\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if closeErr := conn.Close(); closeErr != nil {
		t.Error(closeErr)
	}
	waitForLog("es-http: ", "http: TLS handshake error from ")
	callerauthtest.SendCertificateNaming(t, service.Addr(), callerauthtest.ForgingName())
	waitForLog("certificate signed by unknown authority")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := service.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("shutdown es app: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	captured := finish()
	callerauthtest.CheckRefusalLine(t, captured, "es-http: ", "http: TLS handshake error from 127.0.0.1:")
	if strings.Contains(captured, "es serve error") {
		t.Fatalf("clean shutdown logged a serve error: %q", captured)
	}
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
	stack := startDependencyStack(t, stackOptions{})
	defer stack.shutdownAll(t)
	const symbol = "execution-substrate/es/app.(*App).Start.func1"
	before := startRulesServeGoroutines(t, symbol)
	service := StartRulesStartES(t, buildESConfig(stack, func(cfg *esconfig.Config) {
		cfg.State.Dir = newESStateFolder(t)
	}))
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
	second := StartRulesStartES(t, buildESConfig(stack, func(cfg *esconfig.Config) {
		cfg.State.Dir = newESStateFolder(t)
	}))
	served = startRulesWaitForNewServeGoroutine(t, symbol, before)
	addr := second.Addr()
	if err := startRulesAppListener(t, second).Close(); err != nil {
		t.Fatal(err)
	}
	startRulesWaitForServeGoroutinesEnd(t, symbol, served)
	want := "es serve error: accept tcp " + addr + ": use of closed network connection"
	if !strings.Contains(writer.Text(), want) {
		t.Fatalf("closed listener log = %q, want %q", writer.Text(), want)
	}
}

func TestStartRulesESAppReadTimeout(t *testing.T) {
	t.Parallel()
	stack := startDependencyStack(t, stackOptions{})
	defer stack.shutdownAll(t)
	cfg := buildESConfig(stack, func(cfg *esconfig.Config) {
		cfg.State.Dir = newESStateFolder(t)
		cfg.HTTP.ReadTimeoutSeconds = 1
		cfg.HTTP.WriteTimeoutSeconds = 60
	})
	service := StartRulesStartES(t, cfg)
	conn, err := tls.Dial("tcp", service.Addr(), stack.fixture.clientTLSConfig(t, "operator/local", false))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := conn.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("close timed out connection: %v", closeErr)
		}
	}()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "GET /health HTTP/1.1\r\nHost: es\r\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("partial request read a byte, want the connection closed by the read timeout")
	} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		t.Fatalf("partial request stayed open until the test deadline, want the one-second read timeout: %v", err)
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

func TestStartRulesESHealthWhileNotStarted(t *testing.T) {
	t.Parallel()
	stack := startDependencyStack(t, stackOptions{})
	defer stack.shutdownAll(t)
	cfg := buildESConfig(stack, func(cfg *esconfig.Config) {
		cfg.State.Dir = newESStateFolder(t)
	})
	service := StartRulesNewES(t, cfg)
	if service.Started() {
		t.Fatal("a new es app reports Started before Start")
	}
	raw := StartRulesHealthHandlerAnswer(t, service, "es")
	for _, want := range []string{
		`"status":"unhealthy"`,
		`"ready":false`,
		`"server_started":"not_started"`,
		`"trust_model":"loaded"`,
	} {
		if !strings.Contains(raw, want) {
			t.Fatalf("es health answer while Started is false %q lacks %s", raw, want)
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

func StartRulesESWaitListening(t *testing.T, process *StartRulesRunningProcess, marker string) string {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		select {
		case <-process.waitDone:
			t.Fatalf("process exited before it printed %q: %v; stdout %q stderr %q", marker, process.waitErr, process.stdout(), process.stderr())
		default:
		}
		if strings.Contains(process.stderr(), marker) {
			t.Fatalf("%q was printed to stderr, want stdout", marker)
		}
		stdout := process.stdout()
		if index := strings.Index(stdout, marker); index >= 0 {
			rest := stdout[index+len(marker):]
			if newline := strings.IndexByte(rest, '\n'); newline >= 0 {
				return strings.TrimSpace(rest[:newline])
			}
		}
		if time.Now().After(deadline) {
			StartRulesKillProcess(t, process)
			<-process.waitDone
			t.Fatalf("process did not print %q within 60s; stdout %q stderr %q", marker, process.stdout(), process.stderr())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestStartRulesESCommand(t *testing.T) {
	t.Parallel()
	bin := StartRulesBuildBinary(t, "execution-substrate/cmd/es")
	stack := startDependencyStack(t, stackOptions{})
	defer stack.shutdownAll(t)
	fixture := stack.fixture

	t.Run("state subcommands", func(t *testing.T) {
		stateDir := filepath.Join(t.TempDir(), "es-state")
		StartRulesMkdir(t, stateDir, 0o700)
		path := StartRulesWriteExampleESConfig(t, stateDir)
		stdout, stderr, code := StartRulesRunCommand(t, bin, "state", "init", "-config", path, "-trust-floor", "0")
		if code != 0 || stderr != "" || !strings.Contains(stdout, "es state init: installation ") ||
			!strings.HasSuffix(stdout, "trust floor sequence 0; ES accepts only EGS trust under a sequence above 0\n") {
			t.Fatalf("state init: exit %d stdout %q stderr %q", code, stdout, stderr)
		}
		stdout, stderr, code = StartRulesRunCommand(t, bin, "state", "restore", "-config", path, "-trust-floor", "3")
		if code != 0 || stderr != "" || !strings.Contains(stdout, "es state restore: installation ") ||
			!strings.Contains(stdout, "epoch 1 to 2, trust floor sequence 3") {
			t.Fatalf("state restore: exit %d stdout %q stderr %q", code, stdout, stderr)
		}
		stdout, stderr, code = StartRulesRunCommand(t, bin, "state")
		if code != 2 || stdout != "" || !strings.Contains(stderr, "usage: es state init|restore") {
			t.Fatalf("state without subcommand: exit %d stdout %q stderr %q", code, stdout, stderr)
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
		missingState := filepath.Join(t.TempDir(), "missing-state")
		path := StartRulesWriteExampleESConfig(t, missingState)
		stdout, stderr, code := StartRulesRunCommand(t, bin, "-config", path)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "build app:") {
			t.Fatalf("missing state database: exit %d stdout %q stderr %q, want build app refusal", code, stdout, stderr)
		}
	})

	t.Run("app start error", func(t *testing.T) {
		cfg := buildESConfig(stack, func(cfg *esconfig.Config) {
			cfg.State.Dir = newESStateFolder(t)
			cfg.TLS.CertFile = filepath.Join(t.TempDir(), "bad-cert.pem")
			StartRulesWriteFile(t, cfg.TLS.CertFile, []byte("not a certificate\n"))
		})
		path := StartRulesWriteESConfig(t, cfg)
		stdout, stderr, code := StartRulesRunCommand(t, bin, "-config", path)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "start app:") {
			t.Fatalf("server cert file with no certificate: exit %d stdout %q stderr %q, want start app refusal", code, stdout, stderr)
		}
	})

	// Whoever answers at EGS's address cannot shape the line that says why ES
	// did not start.
	t.Run("another server at the address of EGS", func(t *testing.T) {
		cfg := buildESConfig(stack, func(cfg *esconfig.Config) {
			cfg.State.Dir = newESStateFolder(t)
			cfg.Dependencies.ExecutionGovernance.BaseURL = "https://" + callerauthtest.ServeCertificateNaming(t, fixture.egsServerName, callerauthtest.ForgingName())
		})
		stdout, stderr, code := StartRulesRunCommand(t, bin, "-config", StartRulesWriteESConfig(t, cfg))
		if code != 1 || stdout != "" {
			t.Fatalf("exit %d stdout %q, want a refusal to start", code, stdout)
		}
		callerauthtest.CheckRefusalLine(t, stderr, "", "start app: fetch trust model v2: ")
	})

	t.Run("signal stops cleanly", func(t *testing.T) {
		for _, signal := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
			t.Run(signal.String(), func(t *testing.T) {
				cfg := buildESConfig(stack, func(cfg *esconfig.Config) {
					cfg.State.Dir = newESStateFolder(t)
				})
				path := StartRulesWriteESConfig(t, cfg)
				process := StartRulesStartProcess(t, bin, "-config", path)
				addr := StartRulesESWaitListening(t, process, "execution listening on ")
				if _, _, err := net.SplitHostPort(addr); err != nil {
					t.Fatalf("listening line address %q: %v", addr, err)
				}
				clientTLS := fixture.clientTLSConfig(t, "operator/local", false)
				status, _, err := StartRulesHTTPSRequest(t, addr, http.MethodGet, "/v1/executions:contract", clientTLS)
				if err != nil || status != http.StatusOK {
					t.Fatalf("serving before signal: status %d error %v", status, err)
				}
				if err := process.cmd.Process.Signal(signal); err != nil {
					t.Fatal(err)
				}
				if err := process.StartRulesWait(t, 60*time.Second); err != nil {
					t.Fatalf("exit after %s: %v; stdout %q stderr %q", signal, err, process.stdout(), process.stderr())
				}
			})
		}
	})

	t.Run("shutdown error", func(t *testing.T) {
		cfg := buildESConfig(stack, func(cfg *esconfig.Config) {
			cfg.State.Dir = newESStateFolder(t)
			cfg.HTTP.ShutdownTimeoutSeconds = 1
		})
		path := StartRulesWriteESConfig(t, cfg)
		process := StartRulesStartProcess(t, bin, "-config", path)
		addr := StartRulesESWaitListening(t, process, "execution listening on ")
		conn, err := tls.Dial("tcp", addr, fixture.clientTLSConfig(t, "operator/local", false))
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

// startRulesESRequireStopped fails when addr still answers ten seconds
// after the es app has closed its listener. A parallel test can fork while the
// listener is still open; until the new program runs, it keeps a copy of the
// listening socket, so the port can answer for a moment after Shutdown.
func startRulesESRequireStopped(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			return
		}
		_ = conn.Close()
		if !time.Now().Before(deadline) {
			t.Fatal("es listener still accepts after Shutdown")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
