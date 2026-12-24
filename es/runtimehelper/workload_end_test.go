package runtimehelper

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"

	"execution-substrate/es/internal/ownershipnorm"
)

// A workload that a signal ended did not finish by itself, whoever sent the
// signal. Any exit code of its own is an end by itself, also one that looks
// like a signal's.
func TestWorkloadEndedByItselfTellsAnExitFromASignal(t *testing.T) {
	for script, want := range map[string]ownershipnorm.WorkloadEnd{
		"exit 0":        ownershipnorm.WorkloadExited,
		"exit 7":        ownershipnorm.WorkloadExited,
		"exit 124":      ownershipnorm.WorkloadExited,
		"exit 137":      ownershipnorm.WorkloadExited,
		"kill -9 $$":    ownershipnorm.WorkloadKilled,
		"kill -TERM $$": ownershipnorm.WorkloadKilled,
	} {
		if got := workloadEndedByItself(exec.Command("/bin/sh", "-c", script).Run()); got != want {
			t.Errorf("%s: %q, want %q", script, got, want)
		}
	}
}

// endOfAnEndedWorkload asks waitForWorkloadEnd often, because a select picks any
// of several ready cases. The workload has ended with exit code 7, and before
// adds what else the supervisor can learn at that moment.
func endOfAnEndedWorkload(t *testing.T, before func(helper chan error, signal chan os.Signal, timeout chan time.Time), check func(end ownershipnorm.WorkloadEnd, stopped bool, outcome error) error) {
	t.Helper()
	ended := exec.Command("/bin/sh", "-c", "exit 7")
	workloadErr := ended.Run()
	failures := make(chan error, 100)
	var asked sync.WaitGroup
	for range cap(failures) {
		asked.Add(1)
		go func() {
			defer asked.Done()
			workload := make(chan error, 1)
			helper, signal, timeout := make(chan error, 1), make(chan os.Signal, 1), make(chan time.Time, 1)
			workload <- workloadErr
			before(helper, signal, timeout)
			if err := check(waitForWorkloadEnd(supervisorConfig{}, ended.Process, workload, helper, signal, timeout)); err != nil {
				failures <- err
			}
		}()
	}
	asked.Wait()
	close(failures)
	for err := range failures {
		t.Fatal(err)
	}
}

// The supervisor can learn at the same moment that the workload has ended and
// that it would have to stop it. The workload then ended by itself: its result
// is complete.
func TestAWorkloadThatHadEndedBeforeItsLimitEndedByItself(t *testing.T) {
	for name, before := range map[string]func(helper chan error, signal chan os.Signal, timeout chan time.Time){
		"nothing else":              func(chan error, chan os.Signal, chan time.Time) {},
		"the identity helper ended": func(helper chan error, _ chan os.Signal, _ chan time.Time) { helper <- errors.New("helper") },
		"time limit":                func(_ chan error, _ chan os.Signal, timeout chan time.Time) { timeout <- time.Now() },
	} {
		t.Run(name, func(t *testing.T) {
			endOfAnEndedWorkload(t, before, func(end ownershipnorm.WorkloadEnd, stopped bool, outcome error) error {
				var exit *exitError
				if end != ownershipnorm.WorkloadExited || stopped || !errors.As(outcome, &exit) || exit.code != 7 {
					return fmt.Errorf("the workload's end is %q with outcome %v, stopped %t, want exited with its own exit code 7", end, outcome, stopped)
				}
				return nil
			})
		})
	}
}

// Whoever stops a whole host tells the workload and the supervisor at once.
// The supervisor can then learn first that the workload has ended, but that
// workload had not finished its work.
func TestAWorkloadThatEndsWhenTheRunIsToldToStopIsStopped(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root this would signal every process of the workload user on this host")
	}
	later := func(send func()) { time.AfterFunc(stopNoticeTime/3, send) }
	for name, before := range map[string]func(helper chan error, signal chan os.Signal, timeout chan time.Time){
		"at the same moment": func(_ chan error, signal chan os.Signal, _ chan time.Time) { signal <- syscall.SIGTERM },
		"a moment later": func(_ chan error, signal chan os.Signal, _ chan time.Time) {
			later(func() { signal <- syscall.SIGTERM })
		},
		"a moment later, by the image's own signal": func(_ chan error, signal chan os.Signal, _ chan time.Time) {
			later(func() { signal <- syscall.SIGQUIT })
		},
		"with the identity helper": func(helper chan error, signal chan os.Signal, _ chan time.Time) {
			helper <- errors.New("helper")
			later(func() { signal <- syscall.SIGTERM })
		},
		"at its time limit": func(_ chan error, signal chan os.Signal, timeout chan time.Time) {
			timeout <- time.Now()
			later(func() { signal <- syscall.SIGTERM })
		},
	} {
		t.Run(name, func(t *testing.T) {
			endOfAnEndedWorkload(t, before, func(end ownershipnorm.WorkloadEnd, stopped bool, outcome error) error {
				var exit *exitError
				if end != ownershipnorm.WorkloadStopped || !stopped || !errors.As(outcome, &exit) || exit.code != 143 {
					return fmt.Errorf("the workload's end is %q with outcome %v, stopped %t, want stopped with exit code 143", end, outcome, stopped)
				}
				return nil
			})
		})
	}
}

// A supervisor that got no CPU time for a while finds its wait over and the
// signal there at once. The signal counts.
func TestToldToStopWithinTakesASignalThatIsThereAtTheEndOfItsWait(t *testing.T) {
	for range 100 {
		signal := make(chan os.Signal, 1)
		signal <- syscall.SIGTERM
		if !toldToStopWithin(signal, 0) {
			t.Fatal("the signal was there and did not count")
		}
	}
	if toldToStopWithin(make(chan os.Signal), 0) {
		t.Fatal("a stop without a signal")
	}
}

// The number of threads that the supervisor needs must not grow with the
// host's CPUs. The run of a container at its process limit, in es/app, counts
// the threads that it reserves.
func TestReserveThreadsLimitsTheThreadsThatRunAtATime(t *testing.T) {
	before := runtime.GOMAXPROCS(4)
	t.Cleanup(func() { runtime.GOMAXPROCS(before) })
	reserveThreads()
	if got := runtime.GOMAXPROCS(0); got != supervisorProcs {
		t.Fatalf("%d threads may run at a time, want %d", got, supervisorProcs)
	}
}
