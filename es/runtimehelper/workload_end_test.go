package runtimehelper

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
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

// replaceSignalWorkload has the supervisor call signal until the test ends, in
// place of a signal to every process of the workload user on this host.
func replaceSignalWorkload(t *testing.T, signal func(syscall.Signal) error) {
	t.Helper()
	restore := signalWorkload
	t.Cleanup(func() { signalWorkload = restore })
	signalWorkload = signal
}

// endOfAnEndedWorkload asks waitForWorkloadEnd often, because a select picks any
// of several ready cases. The workload has ended with exit code 7, and before
// adds what else the supervisor can learn at that moment. It returns how often
// the supervisor killed what is left of the workload, and the shortest time it
// took to answer.
func endOfAnEndedWorkload(t *testing.T, askForToken func() error, before func(helper chan error, signal chan os.Signal, timeout chan time.Time), check func(end ownershipnorm.WorkloadEnd, stopped bool, outcome error) error) (kills int, quickest time.Duration) {
	t.Helper()
	var killed atomic.Int64
	replaceSignalWorkload(t, func(sig syscall.Signal) error {
		if sig == syscall.SIGKILL {
			killed.Add(1)
		}
		return nil
	})
	ended := exec.Command("/bin/sh", "-c", "exit 7")
	workloadErr := ended.Run()
	failures := make(chan error, 100)
	took := make(chan time.Duration, cap(failures))
	var asked sync.WaitGroup
	for range cap(failures) {
		asked.Add(1)
		go func() {
			defer asked.Done()
			workload := make(chan error, 1)
			helper, signal, timeout := make(chan error, 1), make(chan os.Signal, 1), make(chan time.Time, 1)
			workload <- workloadErr
			from := time.Now()
			before(helper, signal, timeout)
			end, stopped, outcome := waitForWorkloadEnd(supervisorConfig{}, ended.Process, workload, askForToken, helper, signal, timeout)
			took <- time.Since(from)
			if err := check(end, stopped, outcome); err != nil {
				failures <- err
			}
		}()
	}
	asked.Wait()
	close(failures)
	for err := range failures {
		t.Fatal(err)
	}
	quickest = <-took
	for range cap(took) - 1 {
		quickest = min(quickest, <-took)
	}
	return int(killed.Load()), quickest
}

// The supervisor can learn at the same moment that the workload has ended and
// that it would have to stop it. The workload then ended by itself: its result
// is complete.
func TestAWorkloadThatHadEndedBeforeItsLimitEndedByItself(t *testing.T) {
	nothingElse := func(chan error, chan os.Signal, chan time.Time) {}
	timeLimit := func(_ chan error, _ chan os.Signal, timeout chan time.Time) { timeout <- time.Now() }
	for name, test := range map[string]struct {
		askForToken func() error
		before      func(helper chan error, signal chan os.Signal, timeout chan time.Time)
	}{
		"nothing else":                   {nil, nothingElse},
		"time limit":                     {nil, timeLimit},
		"nothing else, with an identity": {func() error { return nil }, nothingElse},
		"time limit, with an identity":   {func() error { return nil }, timeLimit},
	} {
		t.Run(name, func(t *testing.T) {
			endOfAnEndedWorkload(t, test.askForToken, test.before, func(end ownershipnorm.WorkloadEnd, stopped bool, outcome error) error {
				var exit *exitError
				if end != ownershipnorm.WorkloadExited || stopped || !errors.As(outcome, &exit) || exit.code != 7 {
					return fmt.Errorf("the workload's end is %q with outcome %v, stopped %t, want exited with its own exit code 7", end, outcome, stopped)
				}
				return nil
			})
		})
	}
}

// A workload that gets no token any more can end before the supervisor learns
// that the identity is lost, or at the same moment. It had not finished its
// work, whatever its exit code says.
func TestAWorkloadThatEndsWithoutItsIdentityLostIt(t *testing.T) {
	for name, before := range map[string]func(helper chan error, signal chan os.Signal, timeout chan time.Time){
		"nothing else":              func(chan error, chan os.Signal, chan time.Time) {},
		"the identity helper ended": func(helper chan error, _ chan os.Signal, _ chan time.Time) { helper <- errors.New("helper") },
		"time limit":                func(_ chan error, _ chan os.Signal, timeout chan time.Time) { timeout <- time.Now() },
	} {
		t.Run(name, func(t *testing.T) {
			endOfAnEndedWorkload(t, func() error { return errors.New("no token") }, before, func(end ownershipnorm.WorkloadEnd, stopped bool, outcome error) error {
				var exit *exitError
				if end != ownershipnorm.WorkloadIdentityLost || stopped || outcome == nil || errors.As(outcome, &exit) {
					return fmt.Errorf("the workload's end is %q with outcome %v, stopped %t, want identity_lost with the supervisor's exit code 1", end, outcome, stopped)
				}
				return nil
			})
		})
	}
}

// Whoever stops a whole host tells the workload and the supervisor at once.
// The supervisor can then learn first that the workload has ended, but that
// workload had not finished its work. What is left of it then has its time to
// finish, so nothing is killed before.
func TestAWorkloadThatEndsWhenTheRunIsToldToStopIsStopped(t *testing.T) {
	stopAfter := func(wait time.Duration, sig os.Signal) func(chan error, chan os.Signal, chan time.Time) {
		return func(_ chan error, signal chan os.Signal, _ chan time.Time) {
			time.AfterFunc(wait, func() { signal <- sig })
		}
	}
	noToken := func() error { return errors.New("no token") }
	for name, test := range map[string]struct {
		askForToken func() error
		before      func(helper chan error, signal chan os.Signal, timeout chan time.Time)
	}{
		"at the same moment":                        {nil, func(_ chan error, signal chan os.Signal, _ chan time.Time) { signal <- syscall.SIGTERM }},
		"a moment later":                            {nil, stopAfter(stopNoticeTime/3, syscall.SIGTERM)},
		"a moment later, by the image's own signal": {nil, stopAfter(stopNoticeTime/3, syscall.SIGQUIT)},
		"at its time limit": {nil, func(_ chan error, signal chan os.Signal, timeout chan time.Time) {
			timeout <- time.Now()
			stopAfter(stopNoticeTime/3, syscall.SIGTERM)(nil, signal, nil)
		}},
		"with the identity helper": {noToken, func(helper chan error, signal chan os.Signal, _ chan time.Time) {
			helper <- errors.New("helper")
			stopAfter(stopNoticeTime/3, syscall.SIGTERM)(nil, signal, nil)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			kills, quickest := endOfAnEndedWorkload(t, test.askForToken, test.before, func(end ownershipnorm.WorkloadEnd, stopped bool, outcome error) error {
				var exit *exitError
				if end != ownershipnorm.WorkloadStopped || !stopped || !errors.As(outcome, &exit) || exit.code != 143 {
					return fmt.Errorf("the workload's end is %q with outcome %v, stopped %t, want stopped with exit code 143", end, outcome, stopped)
				}
				return nil
			})
			if kills > 0 {
				t.Fatalf("what is left of the workload was killed %d times before it was asked to finish", kills)
			}
			// A busy machine delays some of the answers. What delays every one
			// costs each stopped run that time.
			if quickest > 2*time.Second {
				t.Fatalf("the supervisor took %s or more to act on the stop", quickest)
			}
		})
	}
}

// The question for a token can last seconds, which a run that is told to stop
// does not have. A stop at any time of the question ends it. What is left of the
// workload has been killed before the supervisor asks.
func TestAStopEndsTheWaitForAToken(t *testing.T) {
	kills, killsBefore := 0, 0
	replaceSignalWorkload(t, func(sig syscall.Signal) error {
		if sig == syscall.SIGKILL {
			kills++
		}
		return nil
	})
	ended := exec.Command("/bin/sh", "-c", "exit 7")
	workload, stop := make(chan error, 1), make(chan os.Signal, 1)
	workload <- ended.Run()
	over := make(chan struct{})
	t.Cleanup(func() { close(over) })
	var answered atomic.Bool
	askForToken := func() error {
		killsBefore = kills
		time.Sleep(2 * stopNoticeTime)
		stop <- syscall.SIGTERM
		select {
		case <-over:
		case <-time.After(4 * time.Second):
			answered.Store(true)
		}
		return errors.New("no token")
	}
	end, stopped, outcome := waitForWorkloadEnd(supervisorConfig{}, ended.Process, workload, askForToken, nil, stop, nil)
	if end != ownershipnorm.WorkloadStopped || !stopped || outcome != errToldToStop {
		t.Errorf("the run's end is %q with outcome %v, stopped %t, want stopped", end, outcome, stopped)
	}
	if answered.Load() {
		t.Error("the supervisor went on waiting for a token after the stop")
	}
	if killsBefore != 1 {
		t.Errorf("what is left of the workload was killed %d times before the supervisor asked for a token, want once", killsBefore)
	}
}

// The identity helper can end first when a whole host stops. Without a stop, its
// end is the cause of the run's.
func TestAnIdentityHelperThatEndsWhenTheRunIsToldToStop(t *testing.T) {
	replaceSignalWorkload(t, func(syscall.Signal) error { return nil })
	for _, told := range []bool{true, false} {
		program := exec.Command("sleep", "60")
		if err := program.Start(); err != nil {
			t.Fatal(err)
		}
		workload, helper, signal := make(chan error, 1), make(chan error, 1), make(chan os.Signal, 1)
		go func() { workload <- program.Wait() }()
		helper <- errors.New("helper")
		if told {
			time.AfterFunc(stopNoticeTime/3, func() { signal <- syscall.SIGTERM })
		}
		end, stopped, outcome := waitForWorkloadEnd(supervisorConfig{}, program.Process, workload, func() error { return nil }, helper, signal, nil)
		var exit *exitError
		switch {
		case told && (end != ownershipnorm.WorkloadStopped || !stopped || outcome != errToldToStop):
			t.Errorf("the run's end is %q with outcome %v, stopped %t, want stopped", end, outcome, stopped)
		case !told && (end != ownershipnorm.WorkloadIdentityLost || stopped || outcome == nil || errors.As(outcome, &exit)):
			t.Errorf("the run's end is %q with outcome %v, stopped %t, want identity_lost with the supervisor's exit code 1", end, outcome, stopped)
		}
	}
}

// contracts.md promises this time in words.
func TestTheContractNamesTheStopNoticeTime(t *testing.T) {
	contract, err := os.ReadFile(filepath.Join("..", "..", ".docs", "execution_lifecycle", "contracts.md"))
	if err != nil {
		t.Fatal(err)
	}
	const words = "or within a quarter of a second after it, is"
	if !strings.Contains(strings.Join(strings.Fields(string(contract)), " "), words) || stopNoticeTime != time.Second/4 {
		t.Fatalf("a stop counts for %s after the workload's end, and contracts.md must say %q", stopNoticeTime, words)
	}
}

// A stop ends the preparation of a run at once, also when a step of it never
// ends.
func TestAStopEndsThePreparationOfARun(t *testing.T) {
	broken := errors.New("broken")
	never := make(chan struct{})
	t.Cleanup(func() { close(never) })
	for name, test := range map[string]struct {
		told    bool
		prepare func() error
		want    error
	}{
		"not told to stop":                {false, func() error { return nil }, nil},
		"not told to stop, a step fails":  {false, func() error { return broken }, broken},
		"told to stop, a step never ends": {true, func() error { <-never; return nil }, errToldToStop},
	} {
		t.Run(name, func(t *testing.T) {
			signal := make(chan os.Signal, 1)
			if test.told {
				signal <- syscall.SIGTERM
			}
			if err := unlessToldToStop(signal, test.prepare); !errors.Is(err, test.want) {
				t.Fatalf("%v, want %v", err, test.want)
			}
		})
	}
	// When the step ends at the same moment, the stop is not lost: the
	// supervisor learns of it here or from the channel later.
	for range 1000 {
		signal := make(chan os.Signal, 1)
		signal <- syscall.SIGTERM
		if err := unlessToldToStop(signal, func() error { return nil }); !errors.Is(err, errToldToStop) && len(signal) == 0 {
			t.Fatal("the stop is lost")
		}
	}
	var exit *exitError
	if !errors.As(errToldToStop, &exit) || exit.code != 143 {
		t.Fatalf("%v has no exit code 143", errToldToStop)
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
