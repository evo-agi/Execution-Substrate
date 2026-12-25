package sharedcheck_test

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"execution-substrate/internal/sharedcheck"
)

// counter is a check that takes a while and finds out how often it was made.
type counter struct {
	takes time.Duration
	made  int
}

func (c *counter) run(context.Context) int {
	c.made++
	made := c.made
	time.Sleep(c.takes)
	return made
}

func TestManyCallersShareOneCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		counter := &counter{takes: 3 * time.Second}
		check := sharedcheck.New(counter.run)
		found := make(chan int, 100)
		for i := range 100 {
			go func() {
				time.Sleep(time.Duration(i) * 20 * time.Millisecond)
				found <- check.Do(t.Context())
			}()
		}
		for range 100 {
			if got := <-found; got != 1 {
				t.Fatalf("a caller got what check %d found, want the first", got)
			}
		}
		if counter.made != 1 {
			t.Fatalf("100 callers made %d checks, want 1", counter.made)
		}
	})
}

func TestAFindingIsKeptForASecondAfterItsCheckEnded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		check := sharedcheck.New((&counter{takes: 5 * time.Second}).run)
		for _, step := range []struct {
			wait time.Duration
			want int
		}{
			{0, 1},
			{time.Second - time.Nanosecond, 1},
			{time.Nanosecond, 2},
			{time.Hour, 3},
		} {
			time.Sleep(step.wait)
			if got := check.Do(t.Context()); got != step.want {
				t.Fatalf("%v later a caller got what check %d found, want %d", step.wait, got, step.want)
			}
		}
	})
}

// The caller that starts a check can go away, and the others still get what
// it finds. The check has the values of that caller's context.
func TestACheckGoesOnWithoutTheCallerThatStartedIt(t *testing.T) {
	type key struct{}
	synctest.Test(t, func(t *testing.T) {
		check := sharedcheck.New(func(ctx context.Context) string {
			select {
			case <-time.After(2 * time.Second):
				return ctx.Value(key{}).(string)
			case <-ctx.Done():
				return "the check ended with its caller"
			}
		})
		ctx, leave := context.WithCancel(context.WithValue(t.Context(), key{}, "of the first caller"))
		go check.Do(ctx)
		synctest.Wait()
		leave()
		if got := check.Do(t.Context()); got != "of the first caller" {
			t.Fatalf("the second caller got %q", got)
		}
	})
}

func TestACallerDoesNotWaitLongerThanItsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		check := sharedcheck.New((&counter{takes: time.Minute}).run)
		go check.Do(t.Context())
		synctest.Wait()
		ctx, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		begun := time.Now()
		if got := check.Do(ctx); got != 0 || time.Since(begun) != time.Second {
			t.Errorf("got %d after %v, want nothing after a second", got, time.Since(begun))
		}
		time.Sleep(time.Minute)
	})
}

// net/http goes on after a panic in a handler, so a check has to as well.
func TestACheckThatPanicsHoldsUpNobody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		panics := true
		check := sharedcheck.New(func(context.Context) bool {
			time.Sleep(time.Second)
			if panics {
				panic("a fault in the check")
			}
			return true
		})
		var group sync.WaitGroup
		group.Go(func() {
			defer func() {
				if recover() == nil {
					t.Error("the caller that made the check did not get its panic")
				}
			}()
			check.Do(t.Context())
		})
		synctest.Wait()
		if check.Do(t.Context()) {
			t.Error("a caller that waited for the check was told that it went well")
		}
		group.Wait()
		panics = false
		time.Sleep(sharedcheck.Kept)
		if !check.Do(t.Context()) {
			t.Error("no check after the one that panicked")
		}
	})
}
