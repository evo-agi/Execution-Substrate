package runwatch

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// scheduler answers like Nomad: at once when its state is newer than asked for,
// and otherwise when it changes or after half a minute.
type scheduler struct {
	mu      sync.Mutex
	index   uint64
	running map[string]struct{}
	changed chan struct{}
	broken  error
	// open is how many questions are under way, and asked how many there were.
	open, mostOpen, asked int
	// delay is how long an answer is on its way.
	delay time.Duration
}

func newScheduler(index uint64, running ...string) *scheduler {
	s := &scheduler{index: index, running: map[string]struct{}{}, changed: make(chan struct{})}
	for _, id := range running {
		s.running[id] = struct{}{}
	}
	return s
}

func (s *scheduler) change(edit func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.index++
	edit()
	close(s.changed)
	s.changed = make(chan struct{})
}

func (s *scheduler) place(id string) { s.change(func() { s.running[id] = struct{}{} }) }
func (s *scheduler) end(id string)   { s.change(func() { delete(s.running, id) }) }
func (s *scheduler) fail(err error)  { s.change(func() { s.broken = err }) }

func (s *scheduler) ask(ctx context.Context, after uint64) (Running, error) {
	s.mu.Lock()
	s.asked++
	s.open++
	s.mostOpen = max(s.mostOpen, s.open)
	defer func() { s.open--; s.mu.Unlock() }()
	for limit := time.After(30 * time.Second); s.broken == nil && after > 0 && s.index <= after; {
		changed := s.changed
		s.mu.Unlock()
		select {
		case <-changed:
			s.mu.Lock()
			continue
		case <-ctx.Done():
			s.mu.Lock()
			return Running{}, ctx.Err()
		case <-limit:
			s.mu.Lock()
		}
		break
	}
	if s.broken != nil {
		return Running{}, s.broken
	}
	answer := Running{Index: s.index, Allocations: map[string]struct{}{}}
	for id := range s.running {
		answer.Allocations[id] = struct{}{}
	}
	if s.delay > 0 {
		s.mu.Unlock()
		time.Sleep(s.delay)
		s.mu.Lock()
	}
	return answer, nil
}

func (s *scheduler) counts() (open, asked int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.open, s.asked
}

func runOf(id string, placed uint64) Run {
	return Run{JobID: "job-of-" + id, AllocationID: id, Placed: placed}
}

// wait calls Wait and returns how it ended and after how long.
func wait(ctx context.Context, watch *Watch, run Run) <-chan string {
	answer, began := make(chan string, 1), time.Now()
	go func() {
		err := watch.Wait(ctx, run)
		answer <- fmt.Sprintf("%v after %v", err, time.Since(began))
	}()
	return answer
}

func expect(t *testing.T, what string, answer <-chan string, want string) {
	t.Helper()
	synctest.Wait()
	select {
	case got := <-answer:
		if got != want {
			t.Errorf("%s: %s, want %s", what, got, want)
		}
	default:
		t.Errorf("%s: no answer, want %s", what, want)
	}
}

func expectNone(t *testing.T, what string, answer <-chan string) {
	t.Helper()
	synctest.Wait()
	select {
	case got := <-answer:
		t.Errorf("%s: %s, want no answer yet", what, got)
	default:
	}
}

func TestEverybodyWhoWaitsLearnsOfTheEndOfTheirRunAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nomad := newScheduler(10, "a", "b")
		watch := New(nomad.ask)
		first, second, other := wait(t.Context(), watch, runOf("a", 7)), wait(t.Context(), watch, runOf("a", 7)), wait(t.Context(), watch, runOf("b", 8))
		time.Sleep(5 * time.Second)
		nomad.place("c")
		expectNone(t, "another run began", first)
		time.Sleep(time.Second)
		nomad.end("a")
		expect(t, "the first who waits for a", first, "<nil> after 6s")
		expect(t, "the second who waits for a", second, "<nil> after 6s")
		expectNone(t, "who waits for b", other)
		time.Sleep(time.Hour)
		expectNone(t, "who waits for b, an hour later", other)
		nomad.end("b")
		expect(t, "who waits for b", other, "<nil> after 1h0m6s")
		time.Sleep(time.Second)
		if open, _ := nomad.counts(); open != 0 || nomad.mostOpen != 1 {
			t.Errorf("%d questions are still under way, at most %d were at a time; want 0 and 1", open, nomad.mostOpen)
		}
	})
}

// The question under way asks for what changes after the answer before it. So
// an end that came just before somebody began to wait changes nothing any more.
func TestAnEndJustBeforeTheWaitIsNotMissed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nomad := newScheduler(10, "a", "b")
		watch := New(nomad.ask)
		other := wait(t.Context(), watch, runOf("b", 8))
		time.Sleep(time.Second)
		nomad.end("a")
		time.Sleep(time.Second)
		expect(t, "a had ended already", wait(t.Context(), watch, runOf("a", 7)), "<nil> after 0s")
		expectNone(t, "who waits for b", other)
		nomad.end("b")
		expect(t, "who waits for b", other, "<nil> after 2s")
	})
}

// An answer from before the run began does not have it, which is no end.
func TestAnAnswerFromBeforeTheRunIsNotTakenForItsEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nomad := newScheduler(10, "b")
		nomad.delay = 100 * time.Millisecond
		watch := New(nomad.ask)
		other := wait(t.Context(), watch, runOf("b", 8))
		time.Sleep(50 * time.Millisecond)
		nomad.place("a") // as state 11, while the answer of state 10 is on its way
		answer := wait(t.Context(), watch, runOf("a", 11))
		time.Sleep(time.Second)
		expectNone(t, "the run goes on", answer)
		nomad.end("a")
		time.Sleep(nomad.delay)
		expect(t, "the run has ended", answer, "<nil> after 1.1s")
		nomad.end("b")
		time.Sleep(nomad.delay)
		expect(t, "the other one", other, "<nil> after 1.25s")
	})
}

func TestARunThatTheFirstAnswerDoesNotShowHasEnded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		watch := New(newScheduler(10).ask)
		expect(t, "a run placed in the newest state", wait(t.Context(), watch, runOf("a", 10)), "<nil> after 0s")
	})
}

func TestEverybodyIsToldWhenTheSchedulerNoLongerAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nomad := newScheduler(10, "a", "b")
		watch := New(nomad.ask)
		first, second := wait(t.Context(), watch, runOf("a", 7)), wait(t.Context(), watch, runOf("b", 8))
		time.Sleep(time.Second)
		nomad.fail(errors.New("no answer"))
		expect(t, "who waits for a", first, ErrUnknown.Error()+" after 1s")
		expect(t, "who waits for b", second, ErrUnknown.Error()+" after 1s")
		time.Sleep(time.Minute)
		if open, asked := nomad.counts(); open != 0 || asked != 2 {
			t.Errorf("nobody waits any more: %d questions under way, %d asked, want 0 and 2", open, asked)
		}
		expect(t, "while it is silent", wait(t.Context(), watch, runOf("a", 7)), ErrUnknown.Error()+" after 0s")
		nomad.fail(nil)
		again := wait(t.Context(), watch, runOf("a", 7))
		time.Sleep(time.Second)
		expectNone(t, "it answers again", again)
		nomad.end("a")
		expect(t, "the run has ended", again, "<nil> after 1s")
	})
}

func TestTheWatchStopsWhenNobodyWaitsAndBeginsAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nomad := newScheduler(10, "a", "b")
		watch := New(nomad.ask)
		short, leave := context.WithTimeout(t.Context(), 3*time.Second)
		defer leave()
		first, second := wait(short, watch, runOf("a", 7)), wait(t.Context(), watch, runOf("b", 8))
		time.Sleep(3 * time.Second)
		expect(t, "whose time is over", first, context.DeadlineExceeded.Error()+" after 3s")
		if open, _ := nomad.counts(); open != 1 {
			t.Errorf("one still waits, but %d questions are under way", open)
		}
		nomad.end("b")
		expect(t, "the other one", second, "<nil> after 3s")
		time.Sleep(time.Second)
		if open, _ := nomad.counts(); open != 0 {
			t.Errorf("nobody waits, but %d questions are under way", open)
		}

		last, leave := context.WithCancel(t.Context())
		third := wait(last, watch, runOf("a", 7))
		time.Sleep(time.Second)
		leave()
		expect(t, "who left", third, context.Canceled.Error()+" after 1s")
		if open, _ := nomad.counts(); open != 0 {
			t.Errorf("the last one left, but %d questions are under way", open)
		}
		// What the watch knew before is forgotten: the scheduler can have begun
		// anew meanwhile, with smaller numbers.
		*nomad = *newScheduler(3, "d")
		fourth := wait(t.Context(), watch, runOf("d", 2))
		time.Sleep(time.Second)
		expectNone(t, "a run of the new scheduler", fourth)
		nomad.end("d")
		expect(t, "it has ended", fourth, "<nil> after 1s")
	})
}

func TestAStoppedRunEndsForThoseWhoWaitBeforeTheSchedulerShowsIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nomad := newScheduler(10, "a", "b")
		watch := New(nomad.ask)
		first, other := wait(t.Context(), watch, runOf("a", 7)), wait(t.Context(), watch, runOf("b", 8))
		time.Sleep(time.Second)
		watch.Ended("job-of-a")
		expect(t, "who waits for the stopped run", first, "<nil> after 1s")
		expectNone(t, "who waits for another run", other)
		watch.Ended("job-of-b")
		expect(t, "who waits for the other run", other, "<nil> after 1s")
		watch.Ended("job-of-nobody")
		synctest.Wait()
		if open, _ := nomad.counts(); open != 0 {
			t.Errorf("nobody waits, but %d questions are under way", open)
		}
	})
}

func TestCloseAnswersEverybodyNowAndLater(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nomad := newScheduler(10, "a")
		watch := New(nomad.ask)
		waiting := wait(t.Context(), watch, runOf("a", 7))
		time.Sleep(time.Second)
		watch.Close()
		expect(t, "who waits", waiting, ErrUnknown.Error()+" after 1s")
		expect(t, "who comes later", wait(t.Context(), watch, runOf("a", 7)), ErrUnknown.Error()+" after 0s")
		watch.Close()
		if open, asked := nomad.counts(); open != 0 || asked != 2 {
			t.Errorf("%d questions under way, %d asked, want 0 and 2", open, asked)
		}
	})
}

func TestABusySchedulerIsAskedTwentyTimesASecondAtMost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nomad := newScheduler(10, "a")
		watch := New(nomad.ask)
		waiting := wait(t.Context(), watch, runOf("a", 7))
		for i := range 5000 {
			time.Sleep(time.Millisecond)
			nomad.place(fmt.Sprint("run-", i))
		}
		if _, asked := nomad.counts(); asked < 90 || asked > 102 {
			t.Errorf("Nomad was asked %d times in 5 s, want about 100", asked)
		}
		time.Sleep(10 * time.Millisecond)
		nomad.end("a")
		time.Sleep(40 * time.Millisecond)
		expect(t, "the run has ended", waiting, "<nil> after 5.05s")
	})
}

// Whoever leaves at the moment of its answer takes the answer no more, and
// needs the lock that the one who answers holds.
func TestAnAnswerToSomebodyWhoLeavesBlocksNobody(t *testing.T) {
	watch := New(newScheduler(7, "a").ask)
	ctx, leave := context.WithCancel(t.Context())
	left := make(chan error, 1)
	go func() { left <- watch.Wait(ctx, runOf("a", 7)) }()
	for waiting := 0; waiting == 0; time.Sleep(time.Millisecond) {
		watch.mu.Lock()
		waiting = len(watch.waiting)
		watch.mu.Unlock()
	}

	watch.mu.Lock()
	leave()
	time.Sleep(20 * time.Millisecond) // it wants the lock now
	answered := make(chan struct{})
	go func() {
		watch.answerLocked(func(Run) bool { return true }, nil)
		watch.mu.Unlock()
		close(answered)
	}()
	select {
	case <-answered:
	case <-time.After(5 * time.Second):
		t.Fatal("the answer waits for somebody who has left")
	}
	if err := <-left; !errors.Is(err, context.Canceled) {
		t.Errorf("%v, want %v", err, context.Canceled)
	}
}

func TestManyWhoComeAndGoAtTheSameTime(t *testing.T) {
	nomad := newScheduler(10, "a")
	watch := New(nomad.ask)
	var group sync.WaitGroup
	for i := range 64 {
		group.Go(func() {
			for round := range 50 {
				ctx, leave := context.WithTimeout(t.Context(), time.Duration((i*round)%5)*time.Millisecond)
				if err := watch.Wait(ctx, runOf("a", 7)); !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("the run goes on, but: %v", err)
				}
				leave()
			}
		})
	}
	group.Wait()
	last := make(chan error, 1)
	go func() { last <- watch.Wait(t.Context(), runOf("a", 7)) }()
	time.Sleep(20 * time.Millisecond)
	nomad.end("a")
	if err := <-last; err != nil {
		t.Errorf("the run has ended, but: %v", err)
	}
}
