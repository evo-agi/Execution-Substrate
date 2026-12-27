package scripts_test

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"execution-substrate/internal/testutil"
)

// TestBringupDownOfAnotherUsersProcess checks with a real kill -0 that down
// running as an ordinary user refuses a root-owned process named by a pid
// file, and that down running as root then stops it. The ordinary user is
// uid and gid 65534 with no supplementary groups; the scripts and the
// workspace are copies in the test's own folder.
func TestBringupDownOfAnotherUsersProcess(t *testing.T) {
	if !testutil.ContinueAsRoot(t) {
		return
	}
	workspace, err := os.MkdirTemp("/tmp", "execution-substrate-bringup-other-user-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(workspace) })
	workspace, err = filepath.EvalSymlinks(workspace)
	if err != nil {
		t.Fatal(err)
	}
	scriptsDir := filepath.Join(workspace, "scripts")
	internalDir := filepath.Join(scriptsDir, "internal")
	binDir := filepath.Join(workspace, "bin")
	tmpDir := filepath.Join(workspace, "tmp")
	bringupDir := filepath.Join(workspace, "bringup")
	pidsDir := filepath.Join(bringupDir, "pids")
	for _, dir := range []string{scriptsDir, internalDir, binDir, bringupDir, pidsDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(workspace, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(tmpDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tmpDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(pidsDir, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pidsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, copy := range []struct {
		source string
		target string
		mode   os.FileMode
	}{
		{repoPath("scripts/01_bringup.sh"), filepath.Join(scriptsDir, "01_bringup.sh"), 0o755},
		{repoPath("scripts/internal/bringup.sh"), filepath.Join(internalDir, "bringup.sh"), 0o644},
		{repoPath("scripts/internal/control_plane.sh"), filepath.Join(internalDir, "control_plane.sh"), 0o644},
		{repoPath("scripts/internal/nomad_acl.sh"), filepath.Join(internalDir, "nomad_acl.sh"), 0o644},
	} {
		data, err := os.ReadFile(copy.source)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(copy.target, data, copy.mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(copy.target, copy.mode); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"python3", "dirname", "tr", "rm", "sleep"} {
		target, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(binDir, name)); err != nil {
			t.Fatal(err)
		}
	}
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Fatal(err)
	}
	sleepPath, err := exec.LookPath("sleep")
	if err != nil {
		t.Fatal(err)
	}
	dockerLog := filepath.Join(workspace, "docker.log")
	if err := os.WriteFile(dockerLog, nil, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dockerLog, 0o666); err != nil {
		t.Fatal(err)
	}
	const dockerBody = `#!/bin/sh
printf '%s\n' "$*" >> "$DOCKER_LOG"
case "$1 $2" in
  "container inspect") exit 1 ;;
  "container ls") exit 0 ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(binDir, "docker"), []byte(dockerBody), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(binDir, "docker"), 0o755); err != nil {
		t.Fatal(err)
	}
	process := exec.Command(sleepPath, "60")
	process.Dir = workspace
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() {
		_ = process.Wait()
		close(ended)
	}()
	t.Cleanup(func() {
		_ = process.Process.Kill()
		select {
		case <-ended:
		case <-time.After(60 * time.Second):
		}
	})
	pid := strconv.Itoa(process.Process.Pid)
	pidFile := filepath.Join(pidsDir, "es.pid")
	if err := os.WriteFile(pidFile, []byte(pid+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pidFile, 0o644); err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Join(scriptsDir, "01_bringup.sh")
	env := []string{
		"PATH=" + binDir + ":/usr/bin:/bin",
		"HOME=" + workspace,
		"TMPDIR=" + tmpDir,
		"LC_ALL=C",
		"PYTHONDONTWRITEBYTECODE=1",
		"BRINGUP_DIR=" + bringupDir,
		"DOCKER_LOG=" + dockerLog,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, bashPath, scriptPath, "down")
	command.Dir = workspace
	command.Env = env
	command.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}},
	}
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	err = command.Run()
	if ctx.Err() != nil {
		t.Fatalf("down as another user timed out: %v", ctx.Err())
	}
	exitError, ok := err.(*exec.ExitError)
	if !ok || exitError.ExitCode() != 1 {
		t.Fatalf("down as another user: err=%v stdout=%q stderr=%q, want exit 1",
			err, stdout.String(), stderr.String())
	}
	wantDenied := "cannot stop es: pid " + pid + " belongs to another user; if it is the service, " +
		"run scripts/01_bringup.sh down as that user, and if it isn't, remove " + pidFile + "\n" +
		"not all bring-up processes stopped\n"
	if stdout.String() != "" || stderr.String() != wantDenied {
		t.Fatalf("down as another user: stdout=%q stderr=%q, want stdout empty and stderr %q",
			stdout.String(), stderr.String(), wantDenied)
	}
	select {
	case <-ended:
		t.Fatal("down as another user ended the sleeping program")
	default:
	}
	data, err := os.ReadFile(pidFile)
	if err != nil || string(data) != pid+"\n" {
		t.Fatalf("pid file = %q (err=%v), want it left as it was", data, err)
	}
	logData, err := os.ReadFile(dockerLog)
	if err != nil {
		t.Fatal(err)
	}
	stopped := map[string]bool{}
	removed := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(logData), "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		last := fields[len(fields)-1]
		switch fields[0] {
		case "stop":
			stopped[last] = true
		case "rm":
			removed[last] = true
		}
	}
	for name := range stopped {
		if strings.HasSuffix(name, "-es") {
			t.Fatalf("down changed the es container of the process it could not signal: docker log %q", logData)
		}
	}
	for _, service := range []string{"ags", "egs", "ars"} {
		foundStop, foundRemove := false, false
		for name := range stopped {
			if strings.HasSuffix(name, "-"+service) {
				foundStop = true
			}
		}
		for name := range removed {
			if strings.HasSuffix(name, "-"+service) {
				foundRemove = true
			}
		}
		if !foundStop || !foundRemove {
			t.Fatalf("down did not go on to %s: docker log %q", service, logData)
		}
	}
	rootCommand := exec.CommandContext(ctx, bashPath, scriptPath, "down")
	rootCommand.Dir = workspace
	rootCommand.Env = env
	var rootStdout, rootStderr bytes.Buffer
	rootCommand.Stdout, rootCommand.Stderr = &rootStdout, &rootStderr
	if err := rootCommand.Run(); err != nil {
		t.Fatalf("down as root: %v stdout=%q stderr=%q", err, rootStdout.String(), rootStderr.String())
	}
	if ctx.Err() != nil {
		t.Fatalf("down as root timed out: %v", ctx.Err())
	}
	wantRootStdout := "==> stopping es (pid " + pid + ")\nbring-up processes stopped\n"
	if rootStdout.String() != wantRootStdout || rootStderr.String() != "" {
		t.Fatalf("down as root: stdout=%q stderr=%q, want stdout %q and no stderr",
			rootStdout.String(), rootStderr.String(), wantRootStdout)
	}
	select {
	case <-ended:
	case <-time.After(60 * time.Second):
		t.Fatal("the sleeping program did not end after down as root")
	}
	if _, err := os.Stat(pidFile); !os.IsNotExist(err) {
		t.Fatalf("down as root left the pid file: %v", err)
	}
}
