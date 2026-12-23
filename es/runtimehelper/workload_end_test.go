package runtimehelper

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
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

// The supervisor can learn at the same moment that the workload has ended and
// that it has to stop it. The workload then ended by itself: its result is
// complete.
func TestAWorkloadThatHadEndedBeforeTheStopEndedByItself(t *testing.T) {
	ended := exec.Command("/bin/sh", "-c", "exit 7")
	workloadErr := ended.Run()
	for name, stop := range map[string]func(helper chan error, signal chan os.Signal, timeout chan time.Time){
		"the identity helper ended": func(helper chan error, _ chan os.Signal, _ chan time.Time) { helper <- errors.New("helper") },
		"told to stop":              func(_ chan error, signal chan os.Signal, _ chan time.Time) { signal <- syscall.SIGTERM },
		"time limit":                func(_ chan error, _ chan os.Signal, timeout chan time.Time) { timeout <- time.Now() },
	} {
		t.Run(name, func(t *testing.T) {
			// A select picks any of several ready cases, so ask often.
			for range 100 {
				workload := make(chan error, 1)
				helper, signal, timeout := make(chan error, 1), make(chan os.Signal, 1), make(chan time.Time, 1)
				workload <- workloadErr
				stop(helper, signal, timeout)
				end, stopped, outcome := waitForWorkloadEnd(supervisorConfig{}, ended.Process, workload, helper, signal, timeout)
				var exit *exitError
				if end != ownershipnorm.WorkloadExited || !errors.As(outcome, &exit) || exit.code != 7 {
					t.Fatalf("the workload's end is %q with outcome %v, want exited with its own exit code 7", end, outcome)
				}
				// Nomad kills the container soon after it told it to stop,
				// however the workload ended. A signal that is still in the
				// channel tells whoever waits next.
				if told := len(signal) == 0 && name == "told to stop"; stopped != told {
					t.Fatalf("stopped = %t, want %t", stopped, told)
				}
			}
		})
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
