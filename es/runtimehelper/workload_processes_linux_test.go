//go:build linux

package runtimehelper

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"testing"
	"time"
)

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
