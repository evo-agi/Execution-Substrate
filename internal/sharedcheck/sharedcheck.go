// Package sharedcheck gives everybody who asks at about the same time what one
// check found.
//
// GET /health answers every client whose certificate the server accepts, also
// one that may ask for nothing else. What it finds out makes other services
// work, down to a signature in the secret store. Made once for each request, it
// would let such a client keep them from everything else.
package sharedcheck

import (
	"context"
	"sync"
	"time"
)

// Interval is the shortest time from the begin of one check to that of the
// next.
const Interval = 250 * time.Millisecond

// Check makes one check at a time. Its methods can be called from several
// goroutines at once.
type Check[T any] struct {
	run func(ctx context.Context) T

	mu sync.Mutex
	// newest is the check that began last, and next the one that has yet to
	// begin, which callers can still join.
	newest, next *finding[T]
}

// finding is one check. value is set before done is closed.
type finding[T any] struct {
	began time.Time
	done  chan struct{}
	value T
}

// New returns a Check that calls run. The ctx of run has the values of the
// caller that waited longest for this check, and does not end when that caller
// goes, because others wait for the same check. So run has to end by itself.
func New[T any](run func(ctx context.Context) T) *Check[T] { return &Check[T]{run: run} }

// Do returns what a check found that began after the call of Do, so it never
// gives out what was true only before. The check begins when the one before it
// has ended and Interval has passed since that one began. Everybody who calls
// Do until then gets what it finds. A caller that joins a check gets the zero
// value when its ctx ends first.
func (c *Check[T]) Do(ctx context.Context) T {
	c.mu.Lock()
	if check := c.next; check != nil {
		c.mu.Unlock()
		select {
		case <-check.done:
			return check.value
		case <-ctx.Done():
			var none T
			return none
		}
	}
	check, before := &finding[T]{done: make(chan struct{})}, c.newest
	c.next = check
	c.mu.Unlock()

	// Also after a panic of run, or the others would wait for ever.
	defer close(check.done)
	if before != nil {
		<-before.done
		time.Sleep(time.Until(before.began.Add(Interval)))
	}
	c.mu.Lock()
	check.began = time.Now()
	c.newest, c.next = check, nil
	c.mu.Unlock()
	check.value = c.run(context.WithoutCancel(ctx))
	return check.value
}
