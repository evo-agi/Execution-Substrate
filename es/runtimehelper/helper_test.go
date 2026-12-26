package runtimehelper

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestRuntimePathsFromEnvironmentDerivesWorkspaceAndInternalPaths(t *testing.T) {
	const endpointURI = "unix:///run/es-runtime-identity/run-0123456789abcdef/public.sock"
	t.Setenv("EXEC_WORKLOAD_IDENTITY_ENDPOINT", endpointURI)

	paths, err := runtimePathsFromEnvironment()
	if err != nil {
		t.Fatalf("runtime paths from environment: %v", err)
	}
	if paths.endpointPath != "/run/es-runtime-identity/run-0123456789abcdef/public.sock" {
		t.Fatalf("unexpected endpoint path %q", paths.endpointPath)
	}
	if paths.workspaceDir != "/run/es-runtime-identity/run-0123456789abcdef" {
		t.Fatalf("unexpected workspace dir %q", paths.workspaceDir)
	}
	if paths.endpointURI != endpointURI || paths.workspaceRoot != "/run/es-runtime-identity" ||
		paths.internalDir != "/run/es-runtime-identity/run-0123456789abcdef/internal" ||
		paths.spireSourceDir != "/run/es-runtime-identity/run-0123456789abcdef/internal/source" ||
		paths.spireSocket != "/run/es-runtime-identity/run-0123456789abcdef/internal/spire-agent.sock" {
		t.Fatalf("unexpected runtime paths %+v", paths)
	}
}

func TestRuntimePathsFromEnvironmentRejectsNonUnixEndpoint(t *testing.T) {
	t.Setenv(identityEndpointEnvKey, "https://vault.internal/token")

	_, err := runtimePathsFromEnvironment()
	if err == nil {
		t.Fatalf("expected non-unix endpoint to fail validation")
	}
	if !strings.Contains(err.Error(), "must use unix://") {
		t.Fatalf("expected unix endpoint validation error, got %v", err)
	}
}

func TestRequireEnvReadsTrimmedValueAndRefusesMissingOrBlank(t *testing.T) {
	const key = "EXEC_RUNTIMEHELPER_TEST_REQUIRE_ENV"
	t.Setenv(key, "")
	value, err := requireEnv(key)
	requireRefusal(t, err, "missing required environment variable: "+key)
	if value != "" {
		t.Fatalf("expected empty value on refusal, got %q", value)
	}
	t.Setenv(key, " \t\n ")
	value, err = requireEnv(key)
	requireRefusal(t, err, "missing required environment variable: "+key)
	if value != "" {
		t.Fatalf("expected empty value on blank refusal, got %q", value)
	}
	t.Setenv(key, " present ")
	if err := os.Unsetenv(key); err != nil {
		t.Fatal(err)
	}
	value, err = requireEnv(key)
	requireRefusal(t, err, "missing required environment variable: "+key)
	if value != "" {
		t.Fatalf("expected empty value on missing refusal, got %q", value)
	}
	t.Setenv(key, " \tpadded value\n ")
	value, err = requireEnv(key)
	if err != nil || value != "padded value" {
		t.Fatalf("expected trimmed value, got %q err %v", value, err)
	}
}

func TestRuntimePathsFromEnvironmentValidatesEndpointValues(t *testing.T) {
	const key = "EXEC_WORKLOAD_IDENTITY_ENDPOINT"
	for _, tc := range []struct {
		name, value, wantErr string
	}{
		{"missing", "", "missing required environment variable"},
		{"blank", "   ", "missing required environment variable"},
		{"non-unix scheme", "https://vault.internal/token", "must use unix://"},
		{"empty path", "unix://", "must include a unix socket path"},
		{"malformed URL", "unix://%zz", "parse EXEC_WORKLOAD_IDENTITY_ENDPOINT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(key, tc.value)
			_, err := runtimePathsFromEnvironment()
			requireRefusal(t, err, tc.wantErr)
		})
	}
	t.Run("white space around value", func(t *testing.T) {
		const endpoint = "unix:///run/es-runtime-identity/run-0123456789abcdef/public.sock"
		t.Setenv(key, "  "+endpoint+" \t")
		paths, err := runtimePathsFromEnvironment()
		if err != nil || paths.endpointURI != endpoint || paths.endpointPath != "/run/es-runtime-identity/run-0123456789abcdef/public.sock" {
			t.Fatalf("expected trimmed endpoint %q, got %+v err %v", endpoint, paths, err)
		}
	})
	t.Run("white space in decoded path", func(t *testing.T) {
		t.Setenv(key, "unix:///run/es-runtime-identity/run-0123456789abcdef/public.sock%20")
		paths, err := runtimePathsFromEnvironment()
		if err != nil || paths.endpointPath != "/run/es-runtime-identity/run-0123456789abcdef/public.sock" {
			t.Fatalf("expected decoded path whitespace trimmed, got %q err %v", paths.endpointPath, err)
		}
	})
}

func TestHelperServerHandleConnectionReturnsCachedJWTForSupportedRequest(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() {
		_ = clientConn.Close()
	})

	expiry := time.Now().Add(time.Hour).In(time.FixedZone("offset", 2*60*60))
	wantExpiry := expiry.UTC().Format(time.RFC3339)
	server := &helperServer{token: cachedToken{jwt: "header.payload.signature", expiry: expiry}}
	go server.handleConnection(serverConn)

	if _, err := clientConn.Write([]byte("{\"kind\":\"jwt_svid\",\"target\":\"workload_vault\"}\n")); err != nil {
		t.Fatalf("write request: %v", err)
	}
	reader := bufio.NewReader(clientConn)
	responseLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read response: %v", err)
	}

	var response endpointResponse
	if err := json.Unmarshal([]byte(strings.TrimSpace(responseLine)), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(responseLine)), &raw); err != nil {
		t.Fatalf("decode raw response: %v", err)
	}
	if response.JWT != "header.payload.signature" || response.ExpiresAt != wantExpiry || response.Error != "" {
		t.Fatalf("unexpected cached jwt response %#v", response)
	}
	if raw["jwt"] != "header.payload.signature" || raw["expires_at"] != wantExpiry {
		t.Fatalf("unexpected endpoint wire fields %#v", raw)
	}
	_ = clientConn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := reader.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected endpoint to close connection after response, got %v", err)
	}
}

func TestHelperServerHandleConnectionRejectsUnsupportedRequest(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() {
		_ = clientConn.Close()
	})

	server := &helperServer{
		token: cachedToken{
			jwt:    "header.payload.signature",
			expiry: time.Now().Add(time.Minute),
		},
	}
	go server.handleConnection(serverConn)

	if _, err := clientConn.Write([]byte("{\"kind\":\"jwt_svid\",\"target\":\"unexpected\"}\n")); err != nil {
		t.Fatalf("write request: %v", err)
	}
	responseLine, err := bufio.NewReader(clientConn).ReadString('\n')
	if err != nil {
		t.Fatalf("read response: %v", err)
	}

	var response endpointResponse
	if err := json.Unmarshal([]byte(strings.TrimSpace(responseLine)), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.Error != "unsupported_request" {
		t.Fatalf("expected unsupported_request error, got %#v", response)
	}
}

// A workload may give up because a request got no token. A token that comes
// after that must not hide it from the supervisor, which asks last.
func TestARefusedRequestMeansThatNoLaterOneGetsAToken(t *testing.T) {
	valid := cachedToken{jwt: "header.payload.signature", expiry: time.Now().Add(time.Minute)}
	expired := cachedToken{jwt: "header.payload.signature", expiry: time.Now().Add(-time.Second)}
	ask := func(server *helperServer) string {
		serverConn, clientConn := net.Pipe()
		defer clientConn.Close()
		go server.handleConnection(serverConn)
		if _, err := clientConn.Write([]byte("{\"kind\":\"jwt_svid\",\"target\":\"workload_vault\"}\n")); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(clientConn).ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		var response endpointResponse
		if err := json.Unmarshal([]byte(line), &response); err != nil {
			t.Fatal(err)
		}
		return response.JWT + response.Error
	}

	server := &helperServer{token: expired}
	if got := ask(server); got != "identity_unavailable" {
		t.Fatalf("an expired token: %q", got)
	}
	if err := server.storeToken(valid); err == nil {
		t.Fatal("the helper goes on with a new token, so the run would not end")
	}
	if got := ask(server); got != "identity_unavailable" {
		t.Fatalf("a request after a refused one: %q", got)
	}

	// Nobody asked while there was no token, so nobody went without.
	server = &helperServer{token: expired}
	if err := server.storeToken(valid); err != nil {
		t.Fatal(err)
	}
	if got := ask(server); got != valid.jwt {
		t.Fatalf("a request after a new token: %q", got)
	}
}

func TestHelperServerHandleConnectionReportsMalformedRequestsAndUnavailableIdentity(t *testing.T) {
	validRequest := "{\"kind\":\"jwt_svid\",\"target\":\"workload_vault\"}\n"
	validToken := cachedToken{jwt: "header.payload.signature", expiry: time.Now().Add(time.Minute)}
	for _, tc := range []struct {
		request   string
		token     cachedToken
		wantError string
	}{
		{"not-json\n", validToken, "invalid_json"},
		{"{\"kind\":\"other\",\"target\":\"workload_vault\"}\n", validToken, "unsupported_request"},
		{validRequest, cachedToken{jwt: "   ", expiry: time.Now().Add(time.Minute)}, "identity_unavailable"},
		{validRequest, cachedToken{jwt: "header.payload.signature", expiry: time.Now().Add(-time.Second)}, "identity_unavailable"},
	} {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() { _ = clientConn.Close() })
		go (&helperServer{token: tc.token}).handleConnection(serverConn)
		_ = clientConn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = clientConn.Write([]byte(tc.request))
		reader := bufio.NewReader(clientConn)
		line, err := reader.ReadString('\n')
		var response endpointResponse
		if err != nil || json.Unmarshal([]byte(strings.TrimSpace(line)), &response) != nil ||
			response.Error != tc.wantError || (tc.wantError == "identity_unavailable" && (response.JWT != "" || response.ExpiresAt != "")) {
			t.Fatalf("request %q: expected %q error, got %q err %v", tc.request, tc.wantError, line, err)
		}
		if _, err := reader.ReadByte(); !errors.Is(err, io.EOF) {
			t.Fatalf("request %q: expected closed connection after %q response, got %v", tc.request, tc.wantError, err)
		}
	}
}

func startHandleConnectionEndpoint(t *testing.T, server *helperServer) string {
	t.Helper()
	socketPath := filepath.Join(shortUnixTempDir(t), "identity.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen on identity socket: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go server.handleConnection(connection)
		}
	}()
	return socketPath
}

func TestHelperServerHandleConnectionReportsReadFailureAndCloses(t *testing.T) {
	server := &helperServer{token: cachedToken{jwt: "header.payload.signature", expiry: time.Now().Add(time.Minute)}}
	for _, tc := range []struct {
		name    string
		request []byte
	}{
		{"sends nothing", nil},
		{"breaks off mid request", []byte("{\"kind\":")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			socketPath := startHandleConnectionEndpoint(t, server)
			connection, err := net.Dial("unix", socketPath)
			if err != nil {
				t.Fatalf("dial identity socket: %v", err)
			}
			defer connection.Close()
			if len(tc.request) > 0 {
				if _, err := connection.Write(tc.request); err != nil {
					t.Fatalf("write partial request: %v", err)
				}
			}
			if err := connection.(*net.UnixConn).CloseWrite(); err != nil {
				t.Fatalf("close write side: %v", err)
			}
			_ = connection.SetReadDeadline(time.Now().Add(2 * time.Second))
			reader := bufio.NewReader(connection)
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatalf("read refusal: %v", err)
			}
			var response endpointResponse
			if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &response); err != nil {
				t.Fatalf("decode refusal: %v", err)
			}
			t.Logf("refusal: %s", response.Error)
			if response.Error != "read_failed" {
				t.Fatalf("expected read_failed refusal, got %q", response.Error)
			}
			if _, err := reader.ReadByte(); !errors.Is(err, io.EOF) {
				t.Fatalf("expected closed connection after read_failed, got %v", err)
			}
		})
	}
}

func TestHelperServerHandleConnectionDropsIdleClientAtReadDeadline(t *testing.T) {
	server := &helperServer{token: cachedToken{jwt: "header.payload.signature", expiry: time.Now().Add(time.Minute)}}
	socketPath := startHandleConnectionEndpoint(t, server)
	connection, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("dial identity socket: %v", err)
	}
	defer connection.Close()
	_ = connection.SetReadDeadline(time.Now().Add(7 * time.Second))
	reader := bufio.NewReader(connection)
	line, err := reader.ReadString('\n')
	t.Logf("refusal: %v", err)
	if line != "" || !errors.Is(err, io.EOF) {
		t.Fatalf("expected closed connection after idle read deadline, got line %q err %v", line, err)
	}
}

func TestHelperServerCurrentTokenHonorsExpiryBoundary(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		expiry := time.Now()
		for _, tc := range []struct {
			name    string
			expiry  time.Time
			wantErr string
		}{
			{"one step before expiry", expiry.Add(time.Nanosecond), ""},
			{"at expiry", expiry, "token expired"},
			{"one step after expiry", expiry.Add(-time.Nanosecond), "token expired"},
		} {
			server := &helperServer{token: cachedToken{jwt: "header.payload.signature", expiry: tc.expiry}}
			token, err := server.currentToken()
			if tc.wantErr != "" {
				requireRefusal(t, err, tc.wantErr)
				if token.jwt != "" || !token.expiry.IsZero() {
					t.Fatalf("%s: expected zero cached token, got %+v", tc.name, token)
				}
				continue
			}
			if err != nil || token.jwt != "header.payload.signature" || !token.expiry.Equal(tc.expiry) {
				t.Fatalf("%s: expected valid token, got %+v err %v", tc.name, token, err)
			}
		}
	})
}

func TestWaitForHelperReadinessReturnsHelpfulHelperFailure(t *testing.T) {
	helperErrCh := make(chan error, 1)
	helperErrCh <- fmt.Errorf("boom")

	err := waitForHelperReadiness(filepath.Join(t.TempDir(), "missing.sock"), helperErrCh)
	if err == nil {
		t.Fatalf("expected helper readiness to fail when helper exits early")
	}
	if !strings.Contains(err.Error(), "failed before readiness") {
		t.Fatalf("expected helper failure context, got %v", err)
	}
}

func TestWaitForHelperReadinessReturnsWhenEndpointServesJWT(t *testing.T) {
	rootDir, err := os.MkdirTemp("/tmp", "es-runtimehelper-")
	if err != nil {
		t.Fatalf("mkdir temp root: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(rootDir)
	})

	socketPath := filepath.Join(rootDir, "identity.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen on unix socket: %v", err)
	}
	defer listener.Close()

	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer connection.Close()
		_, _ = bufio.NewReader(connection).ReadString('\n')
		_, _ = connection.Write(appendJSONLine(endpointResponse{
			JWT:       "header.payload.signature",
			ExpiresAt: time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
		}))
	}()

	if err := waitForHelperReadiness(socketPath, make(chan error)); err != nil {
		t.Fatalf("wait for helper readiness: %v", err)
	}
}

// Whatever is not a token means that there is none.
func TestAskIdentityEndpointForTokenWantsAToken(t *testing.T) {
	folder, err := os.MkdirTemp("/tmp", "es-runtimehelper-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(folder) })
	if err := askIdentityEndpointForToken(filepath.Join(folder, "missing.sock")); err == nil {
		t.Error("a token without an endpoint")
	}
	for i, test := range []struct {
		answer string
		token  bool
	}{
		{"{\"jwt\":\"header.payload.signature\"}\n", true},
		{"{\"error\":\"identity_unavailable\"}\n", false},
		{"{\"jwt\":\"\"}\n", false},
		{"{}\n", false},
		{"", false},
	} {
		path := filepath.Join(folder, fmt.Sprintf("%d.sock", i))
		listener, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			defer connection.Close()
			_, _ = bufio.NewReader(connection).ReadString('\n')
			_, _ = connection.Write([]byte(test.answer))
		}()
		if err := askIdentityEndpointForToken(path); (err == nil) != test.token {
			t.Errorf("the answer %q: %v, want a token: %t", test.answer, err, test.token)
		}
		_ = listener.Close()
	}
}

func TestWaitForSPIRESocketReadyFailsClosedWhenSocketNeverAppears(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()

	socketPath := filepath.Join(t.TempDir(), "missing.sock")
	err := waitForSPIRESocketReady(ctx, socketPath)
	if err == nil {
		t.Fatal("expected wait for missing SPIRE socket to fail")
	}
	if !strings.Contains(err.Error(), "missing.sock") {
		t.Fatalf("expected last dial error naming socket path, got %v", err)
	}
}

func TestRuntimeProcessesRejectArgumentsAndNonRootIdentity(t *testing.T) {
	requireErrorContaining(t, runHelper([]string{"unexpected"}), "does not accept positional arguments")
	if os.Geteuid() == 0 && os.Getegid() == 0 {
		t.Skip("running as 0:0; cannot observe non-root helper start refusal")
	}
	requireErrorContaining(t, runHelper(nil), "must start as 0:0")
	requireErrorContaining(t, runSupervisor([]string{"--payload-archive", "/payload", "--work-dir", "/work", "--result-dir", "/result", "--entrypoint", "/entrypoint"}), "must start as 0:0")
}
