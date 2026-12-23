package runtimehelper

import (
	"bufio"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

func newSPIRESourcePaths(t *testing.T) (runtimePaths, string) {
	t.Helper()
	rootDir, err := os.MkdirTemp("/tmp", "es-runtimehelper-")
	if err != nil {
		t.Fatalf("mkdir temp root: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(rootDir) })
	internalDir := filepath.Join(rootDir, "internal")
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
