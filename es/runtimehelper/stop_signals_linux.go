//go:build linux

package runtimehelper

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// waitForSignalsUnderWay returns once every stop signal that had reached this
// process before the call is in the channels that asked for it. A signal gets
// there in three steps: the kernel keeps it until a thread takes it, that
// thread's handler gives it to the Go runtime, and a goroutine of os/signal
// sends it on. Each step needs CPU time, and the workload's processes can use
// up the run's. So no wait of a fixed length is enough. A signal that Docker's
// init process has not passed on yet has not reached this process.
func waitForSignalsUnderWay() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	self := filepath.Join(processFolder, "self")
	for {
		process, err := readSignalStatus(self)
		if err != nil {
			return err
		}
		stops := false
		for _, stop := range stopSignals {
			stops = stops || process.forProcess.has(stop.(syscall.Signal))
		}
		if !stops {
			break
		}
		time.Sleep(signalPollInterval)
	}

	// The thread that took a signal runs its handler, or will. It does not sleep
	// before the handler has ended. The Go runtime blocks all other signals of
	// the thread until then, so a thread that takes one that it gets now is past
	// that handler. The runtime itself sends SIGURG to its threads at any time,
	// and nothing else comes of it. One thread can block it for good, with
	// GODEBUG=asyncpreemptoff=1, so a thread that sleeps later is waited for no
	// longer either. The thread that runs this is past its handlers.
	entries, err := os.ReadDir(filepath.Join(self, "task"))
	if err != nil {
		return fmt.Errorf("list the supervisor's threads: %w", err)
	}
	var awake []string
	for _, entry := range entries {
		if entry.Name() == strconv.Itoa(unix.Gettid()) {
			continue
		}
		folder := filepath.Join(self, "task", entry.Name())
		thread, err := readSignalStatus(folder)
		if threadIsGone(err) || err == nil && thread.sleeps {
			continue
		}
		if err != nil {
			return err
		}
		id, err := strconv.Atoi(entry.Name())
		if err != nil {
			return fmt.Errorf("list the supervisor's threads: %w", err)
		}
		if err := unix.Tgkill(os.Getpid(), id, unix.SIGURG); err != nil && !threadIsGone(err) {
			return fmt.Errorf("signal the supervisor's thread %d: %w", id, err)
		}
		awake = append(awake, folder)
	}
	for _, folder := range awake {
		for {
			thread, err := readSignalStatus(folder)
			if threadIsGone(err) || err == nil && (thread.sleeps || !thread.forThread.has(unix.SIGURG)) {
				break
			}
			if err != nil {
				return err
			}
			time.Sleep(signalPollInterval)
		}
	}

	// signal.Stop returns only when that goroutine has sent on every signal that
	// a handler gave to the runtime before, to every channel.
	last := make(chan os.Signal, 1)
	signal.Notify(last, stopSignals...)
	signal.Stop(last)
	return nil
}

func threadIsGone(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ESRCH)
}

// signalStatus is what the kernel's status file of a thread says about its
// signals. That of a process is the one of its first thread.
type signalStatus struct {
	sleeps bool
	// forProcess holds the signals that no thread has taken yet, and forThread
	// those that only this thread can take.
	forProcess, forThread signalSet
}

type signalSet uint64

func (set signalSet) has(sig syscall.Signal) bool { return set&(1<<(sig-1)) != 0 }

func readSignalStatus(folder string) (signalStatus, error) {
	path := filepath.Join(folder, "status")
	data, err := os.ReadFile(path)
	if err != nil {
		return signalStatus{}, err
	}
	var status signalStatus
	sets := 0
	for line := range strings.Lines(string(data)) {
		name, value, _ := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		into := &status.forThread
		switch name {
		case "State":
			status.sleeps = strings.HasPrefix(value, "S")
			continue
		case "SigPnd":
		case "ShdPnd":
			into = &status.forProcess
		default:
			continue
		}
		set, err := strconv.ParseUint(value, 16, 64)
		if err != nil {
			return signalStatus{}, fmt.Errorf("read %s: %s %q is no set of signals", path, name, value)
		}
		*into = signalSet(set)
		sets++
	}
	if sets != 2 {
		return signalStatus{}, fmt.Errorf("read %s: no sets of signals", path)
	}
	return status, nil
}
