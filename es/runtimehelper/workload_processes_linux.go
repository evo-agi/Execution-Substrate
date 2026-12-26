//go:build linux

package runtimehelper

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// signalSenderUID is the real user ID a thread of the supervisor has while it
// signals the workload. A process may signal a thread whose real or saved user
// ID is its own, so the workload could stop or freeze the supervisor in that
// moment if this were the workload's user ID. It is not root's either, or the
// signal would reach root's processes.
const signalSenderUID = 65534

// processFolder is where the kernel lists the processes.
var processFolder = "/proc"

// signalWorkloadProcesses sends sig to every process of the workload user, and
// to no other. One thread takes the workload's effective user ID for a single
// kill(-1), so the kernel picks the processes in one step and none can escape
// by forking. That needs no new process, which a container at its process
// limit could not start. No process to signal is not an error.
func signalWorkloadProcesses(sig syscall.Signal) error {
	result := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		// Raw calls change this thread's user IDs only; the syscall package
		// would change every thread's.
		if _, _, errno := unix.RawSyscall(unix.SYS_SETRESUID, signalSenderUID, workloadUID, 0); errno != 0 {
			runtime.UnlockOSThread()
			result <- fmt.Errorf("take the workload user to signal its processes: %w", errno)
			return
		}
		_, _, killErrno := unix.RawSyscall(unix.SYS_KILL, ^uintptr(0), uintptr(sig), 0)
		if _, _, errno := unix.RawSyscall(unix.SYS_SETRESUID, 0, 0, 0); errno != 0 {
			// The thread stays locked, so it ends with this goroutine and
			// nothing else ever runs on it.
			result <- fmt.Errorf("give up the workload user after signalling: %w", errno)
			return
		}
		runtime.UnlockOSThread()
		if killErrno != 0 && killErrno != unix.ESRCH {
			result <- fmt.Errorf("signal the workload's processes: %w", killErrno)
			return
		}
		result <- nil
	}()
	return <-result
}

// workloadProcessesLeft says whether a process of the workload user is left
// that can still write. A process that has ended but was not reaped has closed
// its files, so it does not count.
func workloadProcessesLeft() (bool, error) {
	entries, err := os.ReadDir(processFolder)
	if err != nil {
		return false, fmt.Errorf("list processes: %w", err)
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		process, err := readProcessStatus(pid)
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ESRCH) {
			continue
		}
		if err != nil {
			return false, err
		}
		if process.ofWorkloadUser && !process.ended {
			return true, nil
		}
	}
	return false, nil
}

type processStatus struct {
	// ofWorkloadUser says that one of the process's user IDs is the
	// workload's.
	ofWorkloadUser bool
	// ended says that every thread of the process has ended.
	ended bool
}

func readProcessStatus(pid int) (processStatus, error) {
	path := filepath.Join(processFolder, strconv.Itoa(pid), "status")
	file, err := os.Open(path)
	if err != nil {
		return processStatus{}, err
	}
	defer file.Close()

	var status processStatus
	var firstThreadEnded bool
	threads := -1
	userIDs := 0
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		key, value, _ := strings.Cut(scanner.Text(), ":")
		fields := strings.Fields(value)
		switch {
		case key == "State" && len(fields) > 0:
			firstThreadEnded = fields[0] == "Z" || fields[0] == "X"
		case key == "Uid":
			for _, field := range fields {
				uid, err := strconv.Atoi(field)
				if err != nil {
					return processStatus{}, fmt.Errorf("read %s: user ID %q is not a number", path, field)
				}
				userIDs++
				status.ofWorkloadUser = status.ofWorkloadUser || uid == workloadUID
			}
		case key == "Threads" && len(fields) == 1:
			if threads, err = strconv.Atoi(fields[0]); err != nil {
				return processStatus{}, fmt.Errorf("read %s: thread count %q is not a number", path, fields[0])
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return processStatus{}, fmt.Errorf("read %s: %w", path, err)
	}
	if userIDs != 4 || threads < 0 {
		return processStatus{}, fmt.Errorf("read %s: no user IDs or thread count", path)
	}
	// The first thread can end before the others, which can then still write.
	status.ended = firstThreadEnded && threads <= 1
	return status, nil
}
