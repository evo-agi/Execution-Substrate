package door

import (
	"context"
	"sync"
)

// checks gives out the places in which MAGS checks bodies: one to a run at a
// time, and a fixed number to all runs together. A request that waits for the
// place of its run keeps none from another run.
type checks struct {
	all  chan struct{}
	mu   sync.Mutex
	runs map[string]*turn
}

// turn is the one place of a run.
type turn struct {
	taken    chan struct{}
	requests int // that have it or wait for it
}

func newChecks(places int) *checks {
	return &checks{all: make(chan struct{}, places), runs: map[string]*turn{}}
}

// begin waits for a place for the run, which end gives back. It reports false
// when ctx is done first.
func (c *checks) begin(ctx context.Context, run string) (end func(), ok bool) {
	t := c.join(run)
	var has []chan struct{}
	end = func() {
		for _, place := range has {
			<-place
		}
		c.leave(run, t)
	}
	for _, place := range []chan struct{}{t.taken, c.all} {
		select {
		case place <- struct{}{}:
			has = append(has, place)
		case <-ctx.Done():
			end()
			return nil, false
		}
	}
	return end, true
}

func (c *checks) join(run string) *turn {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.runs[run]
	if t == nil {
		t = &turn{taken: make(chan struct{}, 1)}
		c.runs[run] = t
	}
	t.requests++
	return t
}

func (c *checks) leave(run string, t *turn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if t.requests--; t.requests == 0 {
		delete(c.runs, run)
	}
}
