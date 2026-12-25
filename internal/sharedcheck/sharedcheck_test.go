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

// Whoever asks while a check is being made gets what the next one finds, so
// nobody is told what was true only before they asked.
func TestAnAnswerIsFromACheckThatBeganAfterTheQuestion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		state := "before"
		check := sharedcheck.New(func(context.Context) string {
			seen := state
			time.Sleep(3 * time.Second)
			return seen
		})
		first := make(chan string, 1)
		go func() { first <- check.Do(t.Context()) }()
		synctest.Wait()
		state = "after"
		if got := check.Do(t.Context()); got != "after" {
			t.Errorf("a caller got what was true %s its question", got)
		}
		if got := <-first; got != "before" {
			t.Errorf("the first caller got %q", got)
		}
		state = "at the end"
		if got := check.Do(t.Context()); got != "at the end" {
			t.Errorf("right after a check, a caller got what was true %s", got)
		}
	})
}

func TestCallersShareTheNextCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		counter := &counter{takes: 3 * time.Second}
		check := sharedcheck.New(counter.run)
		go check.Do(t.Context())
		synctest.Wait()
		found := make(chan int, 100)
		for i := range 100 {
			go func() {
				time.Sleep(time.Duration(i) * 20 * time.Millisecond)
				found <- check.Do(t.Context())
			}()
		}
		for range 100 {
			if got := <-found; got != 2 {
				t.Fatalf("a caller got what check %d found, want the second", got)
			}
		}
		if counter.made != 2 {
			t.Fatalf("101 callers made %d checks, want 2", counter.made)
		}
	})
}

func TestChecksBeginAtMostEveryInterval(t *testing.T) {
	for _, step := range []struct {
		name               string
		takes, later, want time.Duration
	}{
		{"asked again at once", time.Millisecond, 0, sharedcheck.Interval},
		{"asked again a little later", time.Millisecond, sharedcheck.Interval / 2, sharedcheck.Interval},
		{"asked again after the interval", time.Millisecond, sharedcheck.Interval, sharedcheck.Interval + time.Millisecond},
		{"after a check that took longer", time.Second, 0, time.Second},
	} {
		t.Run(step.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var began []time.Time
				check := sharedcheck.New(func(context.Context) bool {
					began = append(began, time.Now())
					time.Sleep(step.takes)
					return true
				})
				asked := time.Now()
				check.Do(t.Context())
				time.Sleep(step.later)
				check.Do(t.Context())
				if len(began) != 2 || began[0] != asked || began[1].Sub(began[0]) != step.want {
					t.Fatalf("checks began at %v, want the first at once and the second %v later", began, step.want)
				}
			})
		})
	}
}

// The caller that makes a check can go away, before it begins or while it is
// made, and the others still get what it finds. The check has the values of
// that caller's context.
func TestACheckGoesOnWithoutTheCallerThatMakesIt(t *testing.T) {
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
		for _, leaves := range []time.Duration{0, 3 * time.Second} {
			go check.Do(context.WithValue(t.Context(), key{}, "of the check before"))
			synctest.Wait()
			ctx, leave := context.WithCancel(context.WithValue(t.Context(), key{}, "of the caller that left"))
			go check.Do(ctx)
			synctest.Wait()
			time.AfterFunc(leaves, leave)
			if got := check.Do(context.WithValue(t.Context(), key{}, "of the caller that stayed")); got != "of the caller that left" {
				t.Fatalf("the caller that stayed got %q", got)
			}
			time.Sleep(sharedcheck.Interval)
		}
	})
}

func TestACallerDoesNotWaitLongerThanItsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		check := sharedcheck.New((&counter{takes: time.Minute}).run)
		go check.Do(t.Context())
		synctest.Wait()
		go check.Do(t.Context())
		synctest.Wait()
		ctx, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		begun := time.Now()
		if got := check.Do(ctx); got != 0 || time.Since(begun) != time.Second {
			t.Errorf("got %d after %v, want nothing after a second", got, time.Since(begun))
		}
		time.Sleep(2 * time.Minute)
	})
}

// net/http goes on after a panic in a handler, so a check has to as well.
func TestACheckThatPanicsHoldsUpNobody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		made := 0
		check := sharedcheck.New(func(context.Context) int {
			made++
			this := made
			time.Sleep(time.Second)
			if this == 2 {
				panic("a fault in the check")
			}
			return this
		})
		go check.Do(t.Context())
		synctest.Wait()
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
		if got := check.Do(t.Context()); got != 0 {
			t.Errorf("a caller that waited for the check that panicked got %d", got)
		}
		group.Wait()
		if got := check.Do(t.Context()); got != 3 {
			t.Errorf("after the check that panicked a caller got what check %d found, want the third", got)
		}
	})
}
