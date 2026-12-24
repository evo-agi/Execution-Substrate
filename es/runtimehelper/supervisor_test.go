package runtimehelper

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func requireErrorContaining(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("expected error containing %q, got %v", want, err)
	}
}

func requireMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if info.Mode().Perm() != want {
		t.Fatalf("path %s mode %o, want %o", path, info.Mode().Perm(), want)
	}
}

func shortUnixTempDir(t *testing.T) string {
	t.Helper()
	rootDir, err := os.MkdirTemp("/tmp", "es-runtimehelper-")
	if err != nil {
		t.Fatalf("mkdir temp root: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(rootDir) })
	return rootDir
}

func newSPIRESourcePaths(t *testing.T) (runtimePaths, string) {
	t.Helper()
	internalDir := filepath.Join(shortUnixTempDir(t), "internal")
	sourceDir := filepath.Join(internalDir, "source")
	if err := os.MkdirAll(sourceDir, 0o700); err != nil {
		t.Fatalf("mkdir source dir: %v", err)
	}
	return runtimePaths{internalDir: internalDir, spireSourceDir: sourceDir, spireSocket: filepath.Join(internalDir, spireSocketName)}, sourceDir
}

func listenSPIRESourceSocket(t *testing.T, sourceDir string, name string) {
	t.Helper()
	listener, err := net.Listen("unix", filepath.Join(sourceDir, name))
	if err != nil {
		t.Fatalf("listen on source socket %s: %v", name, err)
	}
	t.Cleanup(func() {
		_ = listener.Close()
	})
}

func startTestIdentityEndpoint(t *testing.T, serve func(conn net.Conn, call int)) string {
	t.Helper()
	socketPath := filepath.Join(shortUnixTempDir(t), "endpoint.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen on endpoint socket: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	var calls atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			call := int(calls.Add(1))
			go func() {
				defer conn.Close()
				if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
					return
				}
				serve(conn, call)
			}()
		}
	}()
	return socketPath
}

func callIdentityEndpointWithin(t *testing.T, endpointPath string, request endpointRequest, limit time.Duration) (endpointResponse, error) {
	t.Helper()
	type result struct {
		response endpointResponse
		err      error
	}
	resultCh := make(chan result, 1)
	go func() {
		response, err := callIdentityEndpoint(endpointPath, request)
		resultCh <- result{response: response, err: err}
	}()
	select {
	case result := <-resultCh:
		return result.response, result.err
	case <-time.After(limit):
		t.Fatalf("callIdentityEndpoint did not return within %v", limit)
	}
	return endpointResponse{}, nil
}

func waitForHelperReadinessWithin(t *testing.T, endpointPath string, helperErrCh <-chan error, limit time.Duration) error {
	t.Helper()
	resultCh := make(chan error, 1)
	go func() {
		resultCh <- waitForHelperReadiness(endpointPath, helperErrCh)
	}()
	select {
	case err := <-resultCh:
		return err
	case <-time.After(limit):
		t.Fatalf("waitForHelperReadiness did not return within %v", limit)
	}
	return nil
}

func TestMaterializeHelperPrivateSPIRESocketCreatesStableAliasForMountedSourceDir(t *testing.T) {
	rootDir, err := os.MkdirTemp("/tmp", "es-runtimehelper-")
	if err != nil {
		t.Fatalf("mkdir temp root: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(rootDir)
	})
	internalDir := filepath.Join(rootDir, "internal")
	if err := os.MkdirAll(internalDir, 0o700); err != nil {
		t.Fatalf("mkdir internal dir: %v", err)
	}
	sourceDir := filepath.Join(internalDir, "source")
	if err := os.MkdirAll(sourceDir, 0o700); err != nil {
		t.Fatalf("mkdir source dir: %v", err)
	}

	sourceSocket := filepath.Join(sourceDir, "api.sock")
	listener, err := net.Listen("unix", sourceSocket)
	if err != nil {
		t.Fatalf("listen on source socket: %v", err)
	}
	defer listener.Close()

	paths := runtimePaths{
		internalDir:    internalDir,
		spireSourceDir: sourceDir,
		spireSocket:    filepath.Join(internalDir, spireSocketName),
	}
	if err := materializeHelperPrivateSPIRESocket(paths); err != nil {
		t.Fatalf("materialize helper-private spire socket: %v", err)
	}

	linkTarget, err := os.Readlink(paths.spireSocket)
	if err != nil {
		t.Fatalf("read helper-private spire socket symlink: %v", err)
	}
	if linkTarget != sourceSocket {
		t.Fatalf("expected helper-private spire socket link target %q, got %q", sourceSocket, linkTarget)
	}

	info, err := os.Stat(paths.spireSocket)
	if err != nil {
		t.Fatalf("stat helper-private spire socket alias: %v", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("expected helper-private alias to resolve to a unix socket, got mode %v", info.Mode())
	}
}

func TestMaterializeHelperPrivateSPIRESocketFailsClosedWhenMountedSourceDirHasNoSocket(t *testing.T) {
	rootDir := t.TempDir()
	internalDir := filepath.Join(rootDir, "internal")
	if err := os.MkdirAll(internalDir, 0o700); err != nil {
		t.Fatalf("mkdir internal dir: %v", err)
	}
	sourceDir := filepath.Join(internalDir, "source")
	if err := os.MkdirAll(sourceDir, 0o700); err != nil {
		t.Fatalf("mkdir source dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sourceDir, "note.txt"), []byte("not a socket"), 0o600); err != nil {
		t.Fatalf("write source file: %v", err)
	}

	err := materializeHelperPrivateSPIRESocket(runtimePaths{
		internalDir:    internalDir,
		spireSourceDir: sourceDir,
		spireSocket:    filepath.Join(internalDir, spireSocketName),
	})
	if err == nil {
		t.Fatal("expected missing SPIRE socket source to fail")
	}
	if got := err.Error(); got == "" || !strings.Contains(got, "does not contain a unix socket") {
		t.Fatalf("expected explicit missing-socket error, got %v", err)
	}
}

func TestMaterializeHelperPrivateSPIRESocketAppliesStableNameAmbiguityAndReplacementRules(t *testing.T) {
	paths, sourceDir := newSPIRESourcePaths(t)
	listenSPIRESourceSocket(t, sourceDir, "api.sock")
	listenSPIRESourceSocket(t, sourceDir, spireSocketName)
	if err := materializeHelperPrivateSPIRESocket(paths); err != nil {
		t.Fatalf("materialize helper-private spire socket: %v", err)
	}
	if target, err := os.Readlink(paths.spireSocket); err != nil || target != filepath.Join(sourceDir, spireSocketName) {
		t.Fatalf("expected stable spire socket alias, got target %q err %v", target, err)
	}

	paths, sourceDir = newSPIRESourcePaths(t)
	listenSPIRESourceSocket(t, sourceDir, "b.sock")
	listenSPIRESourceSocket(t, sourceDir, "a.sock")
	requireErrorContaining(t, materializeHelperPrivateSPIRESocket(paths), "a.sock, b.sock")

	paths, sourceDir = newSPIRESourcePaths(t)
	listenSPIRESourceSocket(t, sourceDir, "api.sock")
	if err := os.WriteFile(paths.spireSocket, []byte("stale"), 0o600); err != nil {
		t.Fatalf("write stale spire socket path: %v", err)
	}
	if err := materializeHelperPrivateSPIRESocket(paths); err != nil {
		t.Fatalf("replace stale helper-private spire socket: %v", err)
	}
}

func TestMaterializeHelperPrivateSPIRESocketIgnoresDanglingEntriesAndRejectsMissingSourceDir(t *testing.T) {
	paths, sourceDir := newSPIRESourcePaths(t)
	listenSPIRESourceSocket(t, sourceDir, "api.sock")
	if err := os.Symlink(filepath.Join(sourceDir, "absent.sock"), filepath.Join(sourceDir, "dangling.sock")); err != nil {
		t.Fatal(err)
	}
	if err := materializeHelperPrivateSPIRESocket(paths); err != nil {
		t.Fatalf("materialize helper-private spire socket with dangling entry: %v", err)
	}
	if target, err := os.Readlink(paths.spireSocket); err != nil || target != filepath.Join(sourceDir, "api.sock") {
		t.Fatalf("expected alias to real socket, got target %q err %v", target, err)
	}
	missing := paths
	missing.spireSourceDir = filepath.Join(paths.internalDir, "missing")
	requireRefusal(t, materializeHelperPrivateSPIRESocket(missing), "read mounted spire source dir")
}

func TestHelperServerServeStopsOnCancellationAndReturnsAcceptError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	errCh := make(chan error, 1)
	go func() { errCh <- (&helperServer{}).serve(ctx, listener) }()
	cancel()
	_ = listener.Close()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("expected nil on cancelled serve, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("serve did not return after cancellation")
	}
	listener, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { errCh <- (&helperServer{}).serve(context.Background(), listener) }()
	_ = listener.Close()
	select {
	case err := <-errCh:
		requireRefusal(t, err, "accept runtime identity endpoint")
	case <-time.After(2 * time.Second):
		t.Fatal("serve did not return after listener close")
	}
}

func TestCallIdentityEndpointHandlesRepliesAndRefusals(t *testing.T) {
	request := endpointRequest{Kind: endpointRequestKindJWTSVID, Target: endpointRequestTargetWorkload}
	for _, tc := range []struct {
		name, reply, wantJWT, wantErr string
	}{
		{"success", "{\"jwt\":\"j.w.t\",\"expires_at\":\"2026-01-02T03:04:05Z\"}\n", "j.w.t", ""},
		{"error reply", "{\"error\":\"identity_unavailable\"}\n", "", "identity_unavailable"},
		{"blank error ignored", "{\"jwt\":\"j.w.t\",\"error\":\"   \"}\n", "j.w.t", ""},
		{"malformed reply", "not-json\n", "", "invalid character"},
		{"cut off reply", "{\"jwt\":\"j.w.t\"", "", "EOF"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			endpointPath := startTestIdentityEndpoint(t, func(conn net.Conn, _ int) {
				_, _ = conn.Write([]byte(tc.reply))
			})
			response, err := callIdentityEndpointWithin(t, endpointPath, request, 5*time.Second)
			if tc.wantErr != "" {
				requireRefusal(t, err, tc.wantErr)
				return
			}
			if err != nil || response.JWT != tc.wantJWT {
				t.Fatalf("expected response jwt %q, got %#v err %v", tc.wantJWT, response, err)
			}
		})
	}
}

func TestCallIdentityEndpointTimesOutWhenEndpointNeverAnswers(t *testing.T) {
	endpointPath := startTestIdentityEndpoint(t, func(conn net.Conn, _ int) {
		time.Sleep(2300 * time.Millisecond)
	})
	response, err := callIdentityEndpointWithin(t, endpointPath, endpointRequest{Kind: endpointRequestKindJWTSVID, Target: endpointRequestTargetWorkload}, 5*time.Second)
	if err == nil {
		t.Fatalf("expected timeout refusal, got response %#v", response)
	}
	t.Logf("refusal: %v", err)
	if !os.IsTimeout(err) {
		t.Fatalf("expected timeout refusal")
	}
}

func TestWaitForHelperReadinessRejectsEarlyHelperExit(t *testing.T) {
	for _, tc := range []struct {
		name      string
		helperErr error
		wantErr   string
	}{
		{"without error", nil, "exited before readiness"},
		{"with error", errors.New("helper failed"), "failed before readiness"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			helperErrCh := make(chan error, 1)
			helperErrCh <- tc.helperErr
			err := waitForHelperReadinessWithin(t, filepath.Join(t.TempDir(), "missing.sock"), helperErrCh, 5*time.Second)
			requireRefusal(t, err, tc.wantErr)
		})
	}
}

func TestWaitForHelperReadinessRetriesUnreadyReplies(t *testing.T) {
	validReply := "{\"jwt\":\"j.w.t\",\"expires_at\":\"2026-01-02T03:04:05Z\"}\n"
	for _, tc := range []struct {
		name       string
		firstReply string
	}{
		{"error reply", "{\"error\":\"identity_unavailable\"}\n"},
		{"empty token", "{\"jwt\":\"\"}\n"},
		{"blank token", "{\"jwt\":\"   \"}\n"},
		{"cut off reply", "{\"jwt\":\"j.w.t\""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secondServed := make(chan struct{}, 1)
			endpointPath := startTestIdentityEndpoint(t, func(conn net.Conn, call int) {
				if call == 1 {
					_, _ = conn.Write([]byte(tc.firstReply))
					return
				}
				secondServed <- struct{}{}
				_, _ = conn.Write([]byte(validReply))
			})
			if err := waitForHelperReadinessWithin(t, endpointPath, make(chan error), 5*time.Second); err != nil {
				t.Fatalf("wait for helper readiness: %v", err)
			}
			select {
			case <-secondServed:
			case <-time.After(time.Second):
				t.Fatal("readiness accepted first unready reply without retrying")
			}
		})
	}
}

func TestWaitForHelperReadinessDoesNotAcceptUnansweredEndpoint(t *testing.T) {
	endpointPath := startTestIdentityEndpoint(t, func(conn net.Conn, _ int) {
		time.Sleep(2300 * time.Millisecond)
	})
	helperErrCh := make(chan error, 1)
	go func() {
		time.Sleep(100 * time.Millisecond)
		helperErrCh <- errors.New("helper stopped")
	}()
	err := waitForHelperReadinessWithin(t, endpointPath, helperErrCh, 5*time.Second)
	requireRefusal(t, err, "failed before readiness")
}

func TestTerminateProcessSendsSIGTERMThenKillsAfterTimeout(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", `trap 'echo term' TERM; echo ready; while :; do read line; done`)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
	})
	lines := bufio.NewReader(stdout)
	if ready, err := lines.ReadString('\n'); err != nil || ready != "ready\n" {
		t.Fatalf("child did not arm SIGTERM trap before test: ready=%q err=%v", ready, err)
	}
	started := time.Now()
	terminateProcess(cmd.Process)
	termCh := make(chan error, 1)
	go func() {
		_, err := lines.ReadString('\n')
		termCh <- err
	}()
	select {
	case err := <-termCh:
		if err != nil {
			t.Fatalf("expected SIGTERM before kill timeout, got %v", err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("process did not receive SIGTERM")
	}
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()
	select {
	case err := <-waitCh:
		exitErr, ok := err.(*exec.ExitError)
		if !ok || exitErr.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
			t.Fatalf("expected SIGKILL after timeout, got %v", err)
		}
		if elapsed := time.Since(started); elapsed < processKillTimeout/2 {
			t.Fatalf("process was killed after %v, before the kill timeout", elapsed)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("process was not killed after SIGTERM timeout")
	}
	terminateProcess(nil)
}
