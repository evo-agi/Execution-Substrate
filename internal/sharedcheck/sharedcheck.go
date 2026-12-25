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

// Kept is how long the finding of a check is given out after the check ended.
const Kept = time.Second

// Check makes one check at a time. Its methods can be called from several
// goroutines at once.
type Check[T any] struct {
	run func(ctx context.Context) T

	mu     sync.Mutex
	newest *finding[T]
}

// finding is one check. Its other fields are set before done is closed.
type finding[T any] struct {
	done  chan struct{}
	value T
	ended time.Time
}

// New returns a Check that calls run. The ctx of run has the values of the
// caller that started it, and does not end when that caller goes, because
// others may wait for the same check. So run has to end by itself.
func New[T any](run func(ctx context.Context) T) *Check[T] { return &Check[T]{run: run} }

// Do returns what the check that is being made finds, or what one found that
// ended less than Kept ago. When there is neither, it makes one. A caller that
// waits for the check of another gets the zero value when its ctx ends first.
func (c *Check[T]) Do(ctx context.Context) T {
	c.mu.Lock()
	if check := c.newest; check != nil && !check.old() {
		c.mu.Unlock()
		select {
		case <-check.done:
			return check.value
		case <-ctx.Done():
			var none T
			return none
		}
	}
	check := &finding[T]{done: make(chan struct{})}
	c.newest = check
	c.mu.Unlock()

	// Also after a panic of run, or the others would wait for ever.
	defer func() {
		check.ended = time.Now()
		close(check.done)
	}()
	check.value = c.run(context.WithoutCancel(ctx))
	return check.value
}

// old reports whether the check ended, and that Kept ago or longer.
func (f *finding[T]) old() bool {
	select {
	case <-f.done:
		return time.Since(f.ended) >= Kept
	default:
		return false
	}
}
