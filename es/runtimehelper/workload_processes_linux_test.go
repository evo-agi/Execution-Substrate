//go:build linux

package runtimehelper

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const endFirstThreadEnvKey = "ES_TEST_END_FIRST_THREAD"

// init runs on the first thread of the process. In the program that
// TestAProcessWhoseFirstThreadHasEndedStillRuns starts, it ends that thread
// alone, and the threads of the Go runtime go on.
func init() {
	if os.Getenv(endFirstThreadEnvKey) != "" {
		_, _, _ = unix.RawSyscall(unix.SYS_EXIT, 0, 0, 0)
	}
}

// The supervisor waits until the workload's processes are gone. A process that
// has ended and was not reaped is gone: it holds no file open any more.
func TestReadProcessStatusTellsARunningProcessFromAnEndedOne(t *testing.T) {
	if status, err := readProcessStatus(os.Getpid()); err != nil || status.ended || status.ofWorkloadUser != (os.Getuid() == workloadUID) {
		t.Fatalf("this process: %+v, %v", status, err)
	}

	command := exec.Command("/bin/sh", "-c", "exit 0")
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		status, err := readProcessStatus(command.Process.Pid)
		if err != nil {
			t.Fatal(err)
		}
		if status.ended {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a process that ended and was not reaped still counts as running")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := command.Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := readProcessStatus(command.Process.Pid); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a process that is gone: %v", err)
	}
}

// A thread that is left can still write, although the kernel then calls the
// process a zombie.
func TestAProcessWhoseFirstThreadHasEndedStillRuns(t *testing.T) {
	command := exec.Command(os.Args[0])
	command.Env = append(os.Environ(), endFirstThreadEnvKey+"=1")
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = command.Process.Kill()
		_ = command.Wait()
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", command.Process.Pid))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "\nState:\tZ") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the first thread did not end:\n%s", data)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if status, err := readProcessStatus(command.Process.Pid); err != nil || status.ended {
		t.Fatalf("a process with threads that still run: %+v, %v", status, err)
	}
}

// The files are handed back only when no process of the workload is left, so
// one that the supervisor cannot read must not count as gone.
func TestWorkloadProcessesLeftReadsEveryProcess(t *testing.T) {
	status := func(state string, uid int, threads int) string {
		return fmt.Sprintf("Name:\tprogram\nState:\t%s\nUid:\t%d\t%d\t%d\t%d\nThreads:\t%d\n", state, uid, uid, uid, uid, threads)
	}
	other := status("S (sleeping)", 0, 1)
	running := status("S (sleeping)", workloadUID, 1)
	for name, test := range map[string]struct {
		processes map[string]string
		left      bool
		wantError bool
	}{
		"none of the workload":                 {map[string]string{"1": other}, false, false},
		"one runs":                             {map[string]string{"1": other, "7": running}, true, false},
		"one has ended and was not reaped":     {map[string]string{"1": other, "7": status("Z (zombie)", workloadUID, 1)}, false, false},
		"one runs on without its first thread": {map[string]string{"1": other, "7": status("Z (zombie)", workloadUID, 2)}, true, false},
		"one is gone before it is read":        {map[string]string{"1": other, "7": ""}, false, false},
		"one cannot be read":                   {map[string]string{"1": other, "7": "Name:\tprogram\n"}, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			restore := processFolder
			defer func() { processFolder = restore }()
			processFolder = t.TempDir()
			for pid, content := range test.processes {
				if err := os.Mkdir(filepath.Join(processFolder, pid), 0o700); err != nil {
					t.Fatal(err)
				}
				if content == "" {
					continue
				}
				if err := os.WriteFile(filepath.Join(processFolder, pid, "status"), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if left, err := workloadProcessesLeft(); left != test.left || (err != nil) != test.wantError {
				t.Fatalf("left %t, %v, want %t and an error: %t", left, err, test.left, test.wantError)
			}
		})
	}
}

// Only root can take the workload user. Without it nothing is signalled, and
// the supervisor must not go on as if it was.
func TestSignalWorkloadProcessesFailsWithoutRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root this would signal every process of the workload user on this host")
	}
	if err := signalWorkloadProcesses(0); err == nil {
		t.Fatal("the workload was signalled without root")
	}
}
