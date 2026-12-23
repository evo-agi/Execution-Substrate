package runtimehelper

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
		go (&helperServer{token: tc.token}).handleConnection(serverConn)
		_ = clientConn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = clientConn.Write([]byte(tc.request))
		line, err := bufio.NewReader(clientConn).ReadString('\n')
		_ = clientConn.Close()
		var response endpointResponse
		if err != nil || json.Unmarshal([]byte(strings.TrimSpace(line)), &response) != nil ||
			response.Error != tc.wantError || (tc.wantError == "identity_unavailable" && (response.JWT != "" || response.ExpiresAt != "")) {
			t.Fatalf("request %q: expected %q error, got %q err %v", tc.request, tc.wantError, line, err)
		}
	}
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
