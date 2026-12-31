// Package runwatch tells everybody who waits for the end of a run when it has
// ended. It asks the scheduler one question for all of them together, because a
// scheduler takes only so many at a time from one address.
package runwatch

import (
	"context"
	"errors"
	"sync"
	"time"
)

// pause is the shortest time from one question to the next, however often
// something changes.
const pause = 50 * time.Millisecond

// ErrUnknown says that ES can no longer tell whether the run goes on.
var ErrUnknown = errors.New("the scheduler does not say whether the run goes on")

// Running is what the scheduler answers: the allocations that still run, and
// the state of the scheduler, as a number that grows, in which that was so.
type Running struct {
	Index       uint64
	Allocations map[string]struct{}
}

// showsEndOf reports whether the answer shows that the run has ended. One that is
// older than the allocation does not know it yet.
func (r Running) showsEndOf(run Run) bool {
	_, runs := r.Allocations[run.AllocationID]
	return !runs && r.Index >= run.Placed
}

// Run is a run whose end somebody waits for. Placed is the state of the
// scheduler in which it made the allocation.
type Run struct {
	JobID        string
	AllocationID string
	Placed       uint64
}

// Watch asks only while somebody waits. Its methods can be called from several
// goroutines at once.
type Watch struct {
	ask func(ctx context.Context, after uint64) (Running, error)

	mu      sync.Mutex
	waiting map[*waiter]struct{}
	stop    context.CancelFunc // of the questions under way, nil when there are none
	newest  Running            // the last answer, empty when no question is under way
	closed  bool
}

type waiter struct {
	run    Run
	answer chan error
}

// New returns a Watch. ask returns what runs as soon as the scheduler's state is
// newer than after, or after a while without a change. After zero it returns at
// once.
func New(ask func(ctx context.Context, after uint64) (Running, error)) *Watch {
	return &Watch{ask: ask, waiting: map[*waiter]struct{}{}}
}

// Wait returns nil when the run has ended, ErrUnknown when that can no longer be
// told, and the error of ctx when ctx ends first.
func (w *Watch) Wait(ctx context.Context, run Run) error {
	one := &waiter{run: run, answer: make(chan error, 1)}
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return ErrUnknown
	}
	// The question under way asks for what changes after the last answer, so
	// an end that this answer already shows would go unnoticed.
	if w.newest.showsEndOf(run) {
		w.mu.Unlock()
		return nil
	}
	w.waiting[one] = struct{}{}
	if w.stop == nil {
		var questions context.Context
		questions, w.stop = context.WithCancel(context.Background())
		go w.watch(questions)
	}
	w.mu.Unlock()

	select {
	case err := <-one.answer:
		return err
	case <-ctx.Done():
		w.mu.Lock()
		defer w.mu.Unlock()
		delete(w.waiting, one)
		w.stopWhenNobodyWaits()
		return ctx.Err()
	}
}

// Ended tells everybody who waits for the run of the job that it has ended.
func (w *Watch) Ended(jobID string) {
	w.answer(func(run Run) bool { return run.JobID == jobID }, nil)
}

// Close answers ErrUnknown to everybody who waits, and to everybody who comes
// later.
func (w *Watch) Close() {
	w.mu.Lock()
	w.closed = true
	w.mu.Unlock()
	w.answer(func(Run) bool { return true }, ErrUnknown)
}

func (w *Watch) answer(to func(Run) bool, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.answerLocked(to, err)
}

func (w *Watch) answerLocked(to func(Run) bool, err error) {
	for one := range w.waiting {
		if to(one.run) {
			one.answer <- err
			delete(w.waiting, one)
		}
	}
	w.stopWhenNobodyWaits()
}

func (w *Watch) stopWhenNobodyWaits() {
	if len(w.waiting) == 0 && w.stop != nil {
		w.stop()
		w.stop, w.newest = nil, Running{}
	}
}

// watch asks until nobody waits any more, which ends ctx.
func (w *Watch) watch(ctx context.Context) {
	for after := uint64(0); ctx.Err() == nil; {
		asked := time.Now()
		running, err := w.ask(ctx, after)
		w.mu.Lock()
		switch {
		case ctx.Err() != nil:
		case err != nil:
			w.answerLocked(func(Run) bool { return true }, ErrUnknown)
		default:
			w.newest, after = running, running.Index
			w.answerLocked(running.showsEndOf, nil)
		}
		w.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-time.After(time.Until(asked.Add(pause))):
		}
	}
}
