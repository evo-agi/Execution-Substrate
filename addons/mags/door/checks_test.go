package door

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"execution-substrate/addons/mags/anthropicmessages"
	"execution-substrate/addons/mags/modelapi"
)

func TestTheRunsShareThePlacesForChecks(t *testing.T) {
	t.Parallel()

	const places = 3
	c := newChecks(places)
	began := make(chan func(), 20)
	begin := func(run string) {
		go func() {
			if end, ok := c.begin(t.Context(), run); ok {
				began <- end
			}
		}()
	}
	next := func(what string) func() {
		t.Helper()
		select {
		case end := <-began:
			return end
		case <-time.After(10 * time.Second):
			t.Fatalf("no check begins: %s", what)
			return nil
		}
	}
	none := func(what string) {
		t.Helper()
		select {
		case <-began:
			t.Fatalf("a check begins: %s", what)
		case <-time.After(50 * time.Millisecond):
		}
	}
	for range 8 {
		begin("a")
	}
	first := next("the first of a run")
	none("the second of a run that has a place")
	begin("b")
	second := next("another run beside one with eight requests")
	begin("c")
	third := next("a third run")
	begin("d")
	none("one more than there are places")
	second()
	fourth := next("a place is free again")
	fourth()
	third()
	none("two places are free, and all who wait are of one run")
	first()
	for range 7 {
		next("the next one of the run")()
	}
	if len(c.all) != 0 || len(c.runs) != 0 {
		t.Errorf("%d places are taken, by %d runs", len(c.all), len(c.runs))
	}
}

// Whoever gives up leaves nothing behind, whatever it was waiting for.
func TestAWaitForACheckThatEnds(t *testing.T) {
	t.Parallel()

	c := newChecks(1)
	end, ok := c.begin(t.Context(), "a")
	if !ok {
		t.Fatal("no place")
	}
	for _, run := range []string{"a", "b"} {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		if _, ok := c.begin(ctx, run); ok {
			t.Errorf("%s has a second place", run)
		}
		cancel()
	}
	if len(c.runs) != 1 || c.runs["a"].requests != 1 {
		t.Errorf("the runs are %v", c.runs)
	}
	end()
	for _, run := range []string{"a", "b"} {
		if end, ok := c.begin(t.Context(), run); ok {
			end()
		}
	}
	if len(c.all) != 0 || len(c.runs) != 0 {
		t.Errorf("%d places are taken, by %d runs", len(c.all), len(c.runs))
	}
}

// counting says how many checks go on at the same time.
type counting struct {
	anthropicmessages.API
	now, most, all atomic.Int64
}

func (c *counting) Check(r *http.Request, body []byte) (modelapi.Request, error) {
	now := c.now.Add(1)
	defer c.now.Add(-1)
	for most := c.most.Load(); now > most && !c.most.CompareAndSwap(most, now); most = c.most.Load() {
	}
	c.all.Add(1)
	time.Sleep(50 * time.Millisecond)
	return c.API.Check(r, body)
}

func TestTheDoorChecksOneBodyOfARunAtATime(t *testing.T) {
	t.Parallel()

	api := &counting{}
	f := newFixture(t, func(f *fixture) { f.scope.ModelAPIs[0].API = api })
	done := make(chan error)
	for range 8 {
		go func() {
			status, _, body, err := f.do(f.request(strings.NewReader(smallBody)))
			if err == nil && status != 200 {
				err = fmt.Errorf("%d %s", status, body)
			}
			done <- err
		}()
	}
	for range 8 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	if api.most.Load() != 1 || api.all.Load() != 8 {
		t.Errorf("%d of %d checks at the same time", api.most.Load(), api.all.Load())
	}
}
