//go:build linux

package runtimehelper

import (
	"bufio"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// kernelStatus gives waitForSignalsUnderWay a folder in place of /proc. In it
// the supervisor has one thread, and the kernel holds the two sets of signals.
// Every signal is in the sets that it must not go by.
func kernelStatus(t *testing.T) (setPending func(process, thread string)) {
	t.Helper()
	restore := processFolder
	t.Cleanup(func() { processFolder = restore })
	processFolder = t.TempDir()
	thread := filepath.Join(processFolder, "self", "task", strconv.Itoa(os.Getpid()))
	if err := os.MkdirAll(thread, 0o700); err != nil {
		t.Fatal(err)
	}
	return func(process, pending string) {
		t.Helper()
		for path, content := range map[string]string{
			filepath.Join(processFolder, "self", "status"): "Name:\tes\nSigPnd:\tffffffffffffffff\n" + process + "SigBlk:\tffffffffffffffff\n",
			filepath.Join(thread, "status"):                "Name:\tes\n" + pending + "ShdPnd:\tffffffffffffffff\n",
		} {
			// The reader never sees half a file.
			if err := os.WriteFile(path+".new", []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path+".new", path); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// A thread can need a long time before it takes a signal from the kernel, or
// before it ends the handler of an earlier one.
func TestTheSupervisorWaitsForTheSignalsThatTheKernelHolds(t *testing.T) {
	pending := func(name string, sig syscall.Signal) string {
		return fmt.Sprintf("%s:\t%016x\n", name, uint64(1)<<(sig-1))
	}
	nothingFor := func(name string) string { return name + ":\t0000000000000000\n" }
	setPending := kernelStatus(t)
	taken := func() { setPending(nothingFor("ShdPnd"), nothingFor("SigPnd")) }
	ends := func(within time.Duration) bool {
		done := make(chan error, 1)
		go func() { done <- waitForSignalsUnderWay() }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			return true
		case <-time.After(within):
		}
		taken()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the supervisor still waits after every signal was taken")
		}
		return false
	}
	for _, stop := range stopSignals {
		setPending(pending("ShdPnd", stop.(syscall.Signal)), nothingFor("SigPnd"))
		if ends(50 * time.Millisecond) {
			t.Errorf("the supervisor did not wait for a thread to take %v", stop)
		}
	}
	setPending(nothingFor("ShdPnd"), pending("SigPnd", syscall.SIGURG))
	if ends(50 * time.Millisecond) {
		t.Error("the supervisor did not wait for the handler that runs on its thread")
	}
	// A thread that sleeps has ended its handlers, and can sleep for long.
	setPending(nothingFor("ShdPnd"), "State:\tS (sleeping)\n"+pending("SigPnd", syscall.SIGURG))
	if !ends(10 * time.Second) {
		t.Error("the supervisor waited for a thread that sleeps")
	}
	for _, state := range []string{"R (running)", "D (disk sleep)", "T (stopped)", "t (tracing stop)"} {
		setPending(nothingFor("ShdPnd"), "State:\t"+state+"\n"+pending("SigPnd", syscall.SIGURG))
		if ends(50 * time.Millisecond) {
			t.Errorf("the supervisor did not wait for a thread in state %s", state)
		}
	}
	setPending(pending("ShdPnd", syscall.SIGCHLD), pending("SigPnd", syscall.SIGCHLD))
	if !ends(10 * time.Second) {
		t.Error("the supervisor waited for a signal that does not stop a run")
	}

	// A thread can end at any time. Its handlers have ended before.
	task := filepath.Join(processFolder, "self", "task")
	addThread := func(name string, status string) {
		t.Helper()
		if err := os.Mkdir(filepath.Join(task, name), 0o700); err != nil {
			t.Fatal(err)
		}
		if status == "" {
			return
		}
		if err := os.WriteFile(filepath.Join(task, name, "status"), []byte(status), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	removeThread := func(name string) {
		t.Helper()
		if err := os.RemoveAll(filepath.Join(task, name)); err != nil {
			t.Fatal(err)
		}
	}
	// No thread has a number this high.
	const ended = "1073741824"
	taken()
	addThread(ended, "")
	if !ends(10 * time.Second) {
		t.Error("the supervisor waited for a thread that has ended")
	}
	removeThread(ended)
	addThread(ended, nothingFor("SigPnd")+nothingFor("ShdPnd"))
	if !ends(10 * time.Second) {
		t.Error("the supervisor waited for a thread that ended before its signal")
	}
	removeThread(ended)
	setPending(nothingFor("ShdPnd"), pending("SigPnd", syscall.SIGURG))
	taken = func() { removeThread(strconv.Itoa(os.Getpid())) }
	if ends(50 * time.Millisecond) {
		t.Error("the supervisor did not wait for a thread that ends later")
	}
	addThread(strconv.Itoa(os.Getpid()), "")

	// It cannot rule a stop out here, so there was one.
	for i, broken := range []func(){
		func() { setPending("", nothingFor("SigPnd")) },
		func() { setPending("ShdPnd:\tnone\n", nothingFor("SigPnd")) },
		func() { setPending(nothingFor("ShdPnd"), "") },
		func() { setPending(nothingFor("ShdPnd"), "SigPnd:\tnone\n") },
		func() {
			setPending(nothingFor("ShdPnd"), nothingFor("SigPnd"))
			addThread("no-thread", nothingFor("SigPnd")+nothingFor("ShdPnd"))
		},
		func() {
			removeThread("no-thread")
			addThread("0", nothingFor("SigPnd")+nothingFor("ShdPnd"))
		},
		func() {
			removeThread("0")
			if err := os.RemoveAll(task); err != nil {
				t.Fatal(err)
			}
		},
		func() { processFolder = filepath.Join(processFolder, "missing") },
	} {
		broken()
		if !toldToStopWithin(make(chan os.Signal), 0) {
			t.Errorf("case %d: the supervisor says that there was no stop, and cannot know it", i)
		}
	}
}

// A signal that came before the call counts. Without the wait most of them are
// not in the channel yet.
func TestAStopBeforeTheCallCounts(t *testing.T) {
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, stopSignals...)
	defer signal.Stop(stop)
	for round := range 500 {
		sig := stopSignals[round%len(stopSignals)].(syscall.Signal)
		if err := syscall.Kill(os.Getpid(), sig); err != nil {
			t.Fatal(err)
		}
		if !toldToStopWithin(stop, 0) {
			t.Fatalf("round %d: %v came before the call and did not count", round, sig)
		}
	}
}

// A signal that comes during the wait counts too, also when a thread takes it
// only after that.
func TestAStopDuringTheWaitCounts(t *testing.T) {
	setPending := kernelStatus(t)
	setPending("ShdPnd:\t0\n", "SigPnd:\t0\n")
	stop := make(chan os.Signal, 1)
	told := make(chan bool, 1)
	go func() { told <- toldToStopWithin(stop, 200*time.Millisecond) }()
	time.Sleep(50 * time.Millisecond)
	setPending(fmt.Sprintf("ShdPnd:\t%x\n", 1<<(syscall.SIGTERM-1)), "SigPnd:\t0\n")
	select {
	case <-told:
		t.Fatal("the supervisor did not wait for a thread to take the signal")
	case <-time.After(400 * time.Millisecond):
	}
	stop <- syscall.SIGTERM
	setPending("ShdPnd:\t0\n", "SigPnd:\t0\n")
	if !<-told {
		t.Error("the supervisor says that there was no stop")
	}
}

// A handler has given the signal to the Go runtime, and the goroutine that sends
// it on has had no CPU time since.
func TestAStopThatAHandlerTookCounts(t *testing.T) {
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, stopSignals...)
	defer signal.Stop(stop)
	kernelStatus(t)("ShdPnd:\t0\n", "SigPnd:\t0\n")
	before := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(before)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	for round := range 500 {
		sig := stopSignals[round%len(stopSignals)].(syscall.Signal)
		// The handler runs on this thread, before this returns.
		if err := unix.Tgkill(os.Getpid(), unix.Gettid(), sig); err != nil {
			t.Fatal(err)
		}
		if err := waitForSignalsUnderWay(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-stop:
		default:
			t.Fatalf("round %d: %v is not in the channel", round, sig)
		}
	}
}

const askForAStopEnvKey = "ES_TEST_ASK_FOR_A_STOP"

// TestAskForAStop is the program that TestAStopThatAThreadHoldsCounts starts.
func TestAskForAStop(t *testing.T) {
	if os.Getenv(askForAStopEnvKey) == "" {
		t.Skip("another test starts this one as a program")
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, stopSignals...)
	reserveThreads()
	fmt.Println("ready")
	if _, err := io.ReadFull(os.Stdin, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	fmt.Println("told to stop:", toldToStopWithin(stop, 0))
	select {}
}

// A thread can take a stop signal from the kernel and then get no CPU time
// before its handler runs. The kernel holds the signal no more then, and the
// Go runtime does not know it yet. This test holds a thread there, as a debugger
// does. The supervisor must not say in that time that there was no stop.
func TestAStopThatAThreadHoldsCounts(t *testing.T) {
	// All requests to a traced thread have to come from one thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// The kernel prefers the first thread of a program for a signal.
	for _, firstThread := range []bool{true, false} {
		program := exec.Command(os.Args[0], "-test.run=^TestAskForAStop$")
		program.Env = append(os.Environ(), askForAStopEnvKey+"=1")
		program.Stderr = os.Stderr
		ask, err := program.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		output, err := program.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := program.Start(); err != nil {
			t.Fatal(err)
		}
		pid := program.Process.Pid
		lines := make(chan string, 10)
		go func() {
			defer close(lines)
			for scanner := bufio.NewScanner(output); scanner.Scan(); {
				lines <- scanner.Text()
			}
		}()
		if line := <-lines; line != "ready" {
			t.Fatalf("the program says %q", line)
		}

		entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
		if err != nil {
			t.Fatal(err)
		}
		threads := make(map[int]bool)
		for _, entry := range entries {
			thread, err := strconv.Atoi(entry.Name())
			if err != nil {
				t.Fatal(err)
			}
			if err := unix.PtraceSeize(thread); err != nil {
				t.Fatalf("trace thread %d: %v", thread, err)
			}
			threads[thread] = true
		}
		held := 0
		// follow lets the program run until one of its threads holds SIGTERM, or
		// it says something, or the time is over.
		follow := func(limit time.Duration) string {
			for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(100 * time.Microsecond) {
				select {
				case line := <-lines:
					return line
				default:
				}
				for _, thread := range slices.Collect(maps.Keys(threads)) {
					var status unix.WaitStatus
					got, err := unix.Wait4(thread, &status, unix.WNOHANG|unix.WALL, nil)
					if got == 0 && err == nil {
						continue
					}
					if err != nil || !status.Stopped() {
						delete(threads, thread)
						continue
					}
					if status.StopSignal() == syscall.SIGTERM && held == 0 {
						held = thread
						return ""
					}
					if err := unix.PtraceCont(thread, int(status.StopSignal())); err != nil {
						t.Fatal(err)
					}
				}
			}
			return ""
		}
		if !firstThread {
			if err := unix.PtraceInterrupt(pid); err != nil {
				t.Fatal(err)
			}
			if _, err := unix.Wait4(pid, nil, unix.WALL, nil); err != nil {
				t.Fatal(err)
			}
		}
		if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		follow(10 * time.Second)
		if held == 0 || (held == pid) != firstThread {
			t.Fatalf("thread %d of %d took the signal, want the first one: %t", held, pid, firstThread)
		}
		if !firstThread {
			if err := unix.PtraceCont(pid, 0); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := ask.Write([]byte{'?'}); err != nil {
			t.Fatal(err)
		}
		if said := follow(300 * time.Millisecond); said != "" {
			t.Errorf("first thread %t: the program says %q while a thread holds the signal", firstThread, said)
		} else {
			if err := unix.PtraceCont(held, int(syscall.SIGTERM)); err != nil {
				t.Fatal(err)
			}
			if said := follow(10 * time.Second); said != "told to stop: true" {
				t.Errorf("first thread %t: the program says %q after the signal came through", firstThread, said)
			}
		}
		if err := program.Process.Kill(); err != nil {
			t.Error(err)
		}
		// The first thread is gone only after all others.
		delete(threads, pid)
		for _, thread := range append(slices.Collect(maps.Keys(threads)), pid) {
			_, _ = unix.Wait4(thread, nil, unix.WALL, nil)
		}
		_ = program.Wait()
	}
}

// Every stop signal has a place in the kernel's set of 64.
func TestStopSignalsAreNumbersOfTheKernel(t *testing.T) {
	for _, stop := range stopSignals {
		if sig, ok := stop.(syscall.Signal); !ok || sig < 1 || sig > 64 {
			t.Errorf("%v is no signal of the kernel: %s", stop, strings.TrimSpace(stop.String()))
		}
	}
}
