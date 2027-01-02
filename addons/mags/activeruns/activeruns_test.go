package activeruns

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"execution-substrate/addons/mags/runlookup"
)

const identity = "signed.identity.of-the-tests"

var (
	coding    = Scope{Name: "coding", MaxAnswerAge: 5 * time.Minute}
	other     = Scope{Name: "research", MaxAnswerAge: 5 * time.Minute}
	address   = netip.MustParseAddr("172.31.1.2")
	elsewhere = netip.MustParseAddr("172.31.9.9")

	errAway = errors.New("nobody answers")
)

// platform stands for the platform that runs the agents. It answers as the
// contract says: at once, or with a wait once the wait is over or the answer
// is another one.
type platform struct {
	mu       sync.Mutex
	runs     map[string]runlookup.Answer // by identity
	err      error                       // instead of an answer
	latency  time.Duration
	noWait   bool // it does not know wait
	places   int  // how many questions it takes at a time, 0 for any number
	changed  chan struct{}
	asked    []time.Duration // the wait of each question
	about    map[string]int  // the number of questions about each identity
	at       []time.Time
	underWay int
	// waiting is how many questions with a wait are open, and most how many
	// there have been at once.
	waiting, most int
}

// begin returns a platform with one run, of the scope coding, for an hour.
func begin(t *testing.T) (*platform, *Runs) {
	t.Helper()
	p := &platform{runs: map[string]runlookup.Answer{}, changed: make(chan struct{}), about: map[string]int{}}
	p.start(identity, "run-1", coding.Name, time.Hour)
	runs := New(p, time.Now)
	t.Cleanup(runs.Close)
	return p, runs
}

func (p *platform) set(change func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	change()
	close(p.changed)
	p.changed = make(chan struct{})
}

func (p *platform) start(identity, run, scope string, length time.Duration) {
	p.set(func() {
		p.runs[identity] = runlookup.Answer{Active: true, RunID: run, Scope: scope, ExpiresAt: time.Now().Add(length)}
	})
}

func (p *platform) stop(identity string) { p.set(func() { delete(p.runs, identity) }) }
func (p *platform) away()                { p.set(func() { p.err = errAway }) }
func (p *platform) back()                { p.set(func() { p.err = nil }) }

func (p *platform) slow(latency time.Duration) { p.set(func() { p.latency = latency }) }

func (p *platform) questions() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.asked)
}

// open is how many questions have no answer yet.
func (p *platform) open() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.underWay
}

// waits are how many questions wait, and how many at most did so at once.
func (p *platform) waits() (now, most int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.waiting, p.most
}

func (p *platform) Ask(ctx context.Context, identity string, wait time.Duration) (runlookup.Answer, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked, p.at = append(p.asked, wait), append(p.at, time.Now())
	p.about[identity]++
	if p.places > 0 && p.underWay >= p.places {
		return runlookup.Answer{}, errAway
	}
	p.underWay++
	defer func() { p.underWay-- }()
	if wait > 0 {
		p.waiting++
		p.most = max(p.most, p.waiting)
		defer func() { p.waiting-- }()
	}
	if p.noWait {
		wait = 0
	}
	sleep := func(d time.Duration, changed <-chan struct{}) bool {
		p.mu.Unlock()
		defer p.mu.Lock()
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-timer.C:
			return false
		case <-changed:
			return true
		case <-ctx.Done():
			return false
		}
	}
	if p.latency > 0 {
		sleep(p.latency, nil)
	}
	for end := time.Now().Add(wait); ctx.Err() == nil; {
		answer := p.runs[identity]
		if p.err != nil {
			return runlookup.Answer{}, p.err
		}
		if left := min(time.Until(end), time.Until(answer.ExpiresAt)); !answer.Active || left <= 0 || !sleep(left, p.changed) {
			if time.Now().Before(answer.ExpiresAt) {
				return answer, ctx.Err()
			}
			return runlookup.Answer{}, ctx.Err()
		}
	}
	return runlookup.Answer{}, ctx.Err()
}

// follow does what the door does when the request came from the run itself.
func follow(use *Use, err error) (*Use, error) {
	if err != nil {
		return nil, err
	}
	use.Follow()
	return use, nil
}

// serves begins a use and expects it.
func serves(t *testing.T, runs *Runs, scope Scope) *Use {
	t.Helper()
	use, err := follow(runs.Begin(t.Context(), identity, scope, address))
	if err != nil {
		t.Fatal(err)
	}
	return use
}

// refuses expects that no use begins.
func refuses(t *testing.T, runs *Runs, identity string, scope Scope, want error) {
	t.Helper()
	if use, err := runs.Begin(t.Context(), identity, scope, address); err != want || use != nil {
		t.Errorf("%v, want %v", err, want)
	}
}

func alive(t *testing.T, use *Use, why string) {
	t.Helper()
	synctest.Wait()
	if use.Err() != nil || use.Context().Err() != nil {
		t.Errorf("%s: cut off: %v", why, use.Err())
	}
}

func cut(t *testing.T, use *Use, why string, want error) {
	t.Helper()
	synctest.Wait()
	if use.Err() != want || use.Context().Err() == nil {
		t.Errorf("%s: %v, want %v", why, use.Err(), want)
	}
}

func inBubble(t *testing.T, test func(t *testing.T)) {
	t.Helper()
	t.Parallel()
	synctest.Test(t, test)
}

// The rules of addons.md, section 7, in its order.

func TestARunIsServedOnlyOnThePlatformsWord(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		use := serves(t, runs, coding)
		if use.Run.RunID != "run-1" || use.Run.Scope != "coding" || !use.Run.ExpiresAt.Equal(time.Now().Add(time.Hour)) {
			t.Errorf("%+v", use.Run)
		}
		use.End()

		refuses(t, runs, "another.identity", coding, ErrRefused)
		refuses(t, runs, identity, other, ErrRefused)
		time.Sleep(time.Second + time.Nanosecond)
		p.start("second.identity", "run-2", other.Name, time.Hour)
		refuses(t, runs, "second.identity", coding, ErrRefused)

		time.Sleep(time.Hour - time.Second - 2*time.Nanosecond)
		serves(t, runs, coding).End()
		time.Sleep(time.Nanosecond)
		refuses(t, runs, identity, coding, ErrRefused)
	})
}

// A platform whose clock is behind calls a run active at its end. Its word is
// not enough then.
func TestTheEndOfARunNeedsNoAnswer(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		_, runs := begin(t)
		runs.asker = says(func() (runlookup.Answer, error) {
			return runlookup.Answer{Active: true, RunID: "run-1", Scope: coding.Name, ExpiresAt: time.Now()}, nil
		})
		refuses(t, runs, identity, coding, ErrRefused)
	})
}

type says func() (runlookup.Answer, error)

func (s says) Ask(context.Context, string, time.Duration) (runlookup.Answer, error) { return s() }

func TestAnAnswerIsFreshForFifteenSeconds(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		serves(t, runs, coding).End()
		p.stop(identity)
		time.Sleep(15 * time.Second)
		serves(t, runs, coding).End()
		if got := p.questions(); got != 1 {
			t.Errorf("%d questions", got)
		}
		time.Sleep(time.Nanosecond)
		refuses(t, runs, identity, coding, ErrRefused)
	})
}

// A run that is killed is cut off at once, also when nothing moves on its
// connection.
func TestAStoppedRunIsCutOffAtOnce(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		first, second := serves(t, runs, coding), serves(t, runs, coding)
		for range 40 {
			time.Sleep(time.Second)
			alive(t, first, "while it is active")
		}
		start := time.Now()
		p.stop(identity)
		cut(t, first, "stopped", ErrRefused)
		cut(t, second, "stopped", ErrRefused)
		if took := time.Since(start); took != 0 {
			t.Errorf("after %v", took)
		}
		refuses(t, runs, identity, coding, ErrRefused)
		// Nothing brings a stopped run back.
		p.start(identity, "run-1", coding.Name, time.Hour)
		time.Sleep(time.Minute)
		refuses(t, runs, identity, coding, ErrRefused)
	})
}

// Two questions can be under way, and the answer to the earlier one can come
// last.
func TestALateAnswerBringsNoRunBack(t *testing.T) {
	t.Parallel()

	now := time.Now()
	active := runlookup.Answer{Active: true, RunID: "run-1", Scope: coding.Name, ExpiresAt: now.Add(time.Hour)}
	e := &entry{}
	e.take(active, nil, now)
	if err := e.judge(coding, now); err != nil {
		t.Fatal(err)
	}
	e.take(runlookup.Answer{}, nil, now)
	e.take(active, nil, now)
	if err := e.judge(coding, now); err != ErrRefused {
		t.Errorf("%v", err)
	}
}

func TestNobodyAsksAboutAnEndedRunAgain(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		platform, runs := begin(t)
		serves(t, runs, coding).End()
		platform.stop(identity)
		time.Sleep(freshFor + time.Second)
		refuses(t, runs, identity, coding, ErrRefused)
		asked := platform.questions()
		time.Sleep(freshFor + time.Second)
		refuses(t, runs, identity, coding, ErrRefused)
		if platform.questions() != asked {
			t.Errorf("%d questions more", platform.questions()-asked)
		}
	})
}

func TestARunIsCutOffAtItsEnd(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		p.start(identity, "run-1", coding.Name, 20*time.Second)
		use := serves(t, runs, coding)
		// The end needs no answer.
		p.slow(time.Hour)
		time.Sleep(20*time.Second - time.Nanosecond)
		alive(t, use, "before its end")
		time.Sleep(time.Nanosecond)
		cut(t, use, "at its end", ErrRefused)
	})
}

// While something goes on for a run, a question is open, and no two begin
// within one second. A request that comes when the last answer has just become
// too old asks a question of its own, so the next long one opens a second later.
func TestAQuestionStaysOpen(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		defer serves(t, runs, coding).End()
		none := 0
		for range 1000 {
			time.Sleep(100 * time.Millisecond)
			serves(t, runs, coding).End()
			synctest.Wait()
			if none++; p.open() > 0 {
				none = 0
			}
			if none > 10 {
				t.Fatal("no question is open for more than a second")
			}
		}
		if got := p.questions(); got > 15 {
			t.Errorf("%d questions in 100 seconds", got)
		}
		p.spread(t)
	})
}

// A platform that does not know wait answers at once.
func TestAPlatformWithoutWaitIsAskedOnceASecond(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		p.set(func() { p.noWait = true })
		use := serves(t, runs, coding)
		time.Sleep(100 * time.Second)
		alive(t, use, "with answers")
		if got := p.questions(); got != 101 {
			t.Errorf("%d questions in 100 seconds", got)
		}
		p.spread(t)
		p.stop(identity)
		time.Sleep(time.Second)
		cut(t, use, "stopped", ErrRefused)
	})
}

// spread checks that no two questions began within a second.
func (p *platform) spread(t *testing.T) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.at[1:] {
		if gap := p.at[i+1].Sub(p.at[i]); gap < time.Second {
			t.Errorf("two questions within %v", gap)
		}
	}
	if p.asked[0] != 0 || !slices.Contains(p.asked, runlookup.MaxWait) {
		t.Errorf("the waits are %v", p.asked)
	}
}

func TestNobodyIsAskedForNothing(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		use := serves(t, runs, coding)
		time.Sleep(time.Minute)
		use.End()
		time.Sleep(runlookup.MaxWait)
		synctest.Wait()
		asked := p.questions()
		time.Sleep(10 * time.Minute)
		if got, open := p.questions(), p.open(); got != asked || open != 0 {
			t.Errorf("%d more questions, and %d are open", got-asked, open)
		}
		runs.mu.Lock()
		defer runs.mu.Unlock()
		for _, e := range runs.entries {
			if e.watched {
				t.Error("a run without a use is still watched")
			}
		}
	})
}

func TestNobodyAsksForARunThatWasCutOff(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		use := serves(t, runs, coding)
		defer use.End()
		time.Sleep(time.Minute)
		p.stop(identity)
		cut(t, use, "stopped", ErrRefused)
		asked := p.questions()
		time.Sleep(10 * time.Minute)
		if got := p.questions(); got != asked {
			t.Errorf("%d more questions", got-asked)
		}
	})
}

// A question with a wait can be slow, while a new request gets a quick answer.
func TestOneQuestionWaitsAtATime(t *testing.T) {
	for _, during := range []bool{true, false} {
		t.Run(fmt.Sprintf("with a request in progress %v", during), func(t *testing.T) {
			inBubble(t, func(t *testing.T) {
				p, runs := begin(t)
				p.slow(10 * time.Second)
				use := serves(t, runs, coding)
				time.Sleep(2 * time.Second)
				p.slow(0)
				if !during {
					use.End()
				}
				time.Sleep(freshFor)
				defer serves(t, runs, coding).End()
				time.Sleep(time.Minute)
				use.End()
				if _, most := p.waits(); most != 1 {
					t.Errorf("%d questions waited at once", p.most)
				}
			})
		})
	}
}

// Requests of one run that come together wait for one answer.
func TestRequestsShareAQuestion(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		// Longer than the pause between two questions.
		p.slow(5 * time.Second)
		var wait sync.WaitGroup
		for i := range 50 {
			wait.Go(func() {
				time.Sleep(time.Duration(i) * 50 * time.Millisecond)
				use, err := follow(runs.Begin(t.Context(), identity, coding, address))
				if err != nil {
					t.Error(err)
					return
				}
				use.End()
			})
		}
		wait.Wait()
		p.set(func() {
			// The one with a wait is of the requests in progress.
			if atOnce := slices.DeleteFunc(slices.Clone(p.asked), func(wait time.Duration) bool { return wait > 0 }); len(atOnce) != 1 {
				t.Errorf("questions %v", p.asked)
			}
		})
	})
}

func TestARefusedIdentityIsAskedAboutOnceASecond(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		for range 40 {
			refuses(t, runs, "another.identity", coding, ErrRefused)
			time.Sleep(100 * time.Millisecond)
		}
		if got := p.questions(); got != 4 {
			t.Errorf("%d questions in 4 seconds", got)
		}
		// A run can be known to the platform a moment later.
		p.start("another.identity", "run-2", coding.Name, time.Hour)
		if _, err := runs.Begin(t.Context(), "another.identity", coding, address); err != nil {
			t.Error(err)
		}
	})
}

func TestWithoutAnAnswer(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		use := serves(t, runs, coding)
		time.Sleep(21 * time.Second)
		synctest.Wait()
		// The last answer came 5 seconds ago: a question began after the first
		// second and was open for 15.
		p.away()
		refuses(t, runs, "another.identity", coding, ErrNoAnswer)
		time.Sleep(coding.MaxAnswerAge - 5*time.Second - time.Nanosecond)
		alive(t, use, "within the time that the owner has set")
		late := serves(t, runs, coding)
		time.Sleep(time.Nanosecond)
		cut(t, use, "after it", ErrNoAnswer)
		cut(t, late, "after it", ErrNoAnswer)
		refuses(t, runs, identity, coding, ErrNoAnswer)

		// With an answer, everything goes on.
		p.back()
		time.Sleep(time.Second)
		serves(t, runs, coding).End()
	})
}

// The time is counted from the last answer also for a run that did nothing in
// between, and an answer starts it again.
func TestTheTimeWithoutAnAnswerBeginsWithTheLast(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		serves(t, runs, coding).End()
		p.away()
		time.Sleep(coding.MaxAnswerAge - time.Nanosecond)
		serves(t, runs, coding).End()
		time.Sleep(time.Nanosecond)
		refuses(t, runs, identity, coding, ErrNoAnswer)
		p.back()
		time.Sleep(time.Second)
		use := serves(t, runs, coding)
		defer use.End()
		p.away()
		time.Sleep(coding.MaxAnswerAge - time.Nanosecond)
		alive(t, use, "after a new answer")
	})
}

func TestAnOwnerWhoAllowsNoTimeWithoutAnAnswer(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		strict := Scope{Name: coding.Name}
		use, patient := serves(t, runs, strict), serves(t, runs, coding)
		time.Sleep(time.Minute)
		alive(t, use, "with answers")
		p.away()
		cut(t, use, "without one", ErrNoAnswer)
		alive(t, patient, "without one")
		patient.End()
		refuses(t, runs, identity, strict, ErrNoAnswer)
	})
}

// The owner's time counts only once a question got no answer, so a run can go on
// for longer than a short one. These are the limits in
// model_access_governance.md, section 3: what begins while the last answer is
// fresh asks a question that may be held back, and waits for that answer.
func TestHowLongARunGoesOnWhileNobodyAnswers(t *testing.T) {
	const timeout = 5 * time.Second // run_lookup.timeout_seconds
	longest := freshFor + runlookup.MaxWait + timeout
	if longest != 30*time.Second+timeout {
		t.Fatalf("the page says 30 seconds and the time limit, and here it is %v", longest)
	}
	for _, test := range []struct{ owner, want time.Duration }{
		{0, longest}, {10 * time.Second, longest}, {longest, longest}, {longest + time.Second, longest + time.Second}, {5 * time.Minute, 5 * time.Minute},
	} {
		t.Run(test.owner.String(), func(t *testing.T) {
			inBubble(t, func(t *testing.T) {
				p, _ := begin(t)
				runs := New(timed{p, timeout}, time.Now)
				defer runs.Close()
				scope := Scope{Name: coding.Name, MaxAnswerAge: test.owner}
				serves(t, runs, scope).End()
				synctest.Wait()
				p.stop(identity)
				p.slow(2 * time.Hour)
				time.Sleep(freshFor)
				use := serves(t, runs, scope)
				defer use.End()
				time.Sleep(test.want - freshFor - time.Nanosecond)
				alive(t, use, "a moment before")
				time.Sleep(time.Nanosecond)
				cut(t, use, "at the end", ErrNoAnswer)
				refuses(t, runs, identity, scope, ErrNoAnswer)
			})
		})
	}
}

// timed gives up a question as runlookup.Client does: after its wait and the
// time limit of an answer.
type timed struct {
	*platform
	timeout time.Duration
}

func (p timed) Ask(ctx context.Context, identity string, wait time.Duration) (runlookup.Answer, error) {
	ctx, cancel := context.WithTimeout(ctx, wait+p.timeout)
	defer cancel()
	return p.platform.Ask(ctx, identity, wait)
}

// The end of a run counts also while nobody answers.
func TestTheEndComesBeforeTheOwnersTime(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		p.start(identity, "run-1", coding.Name, time.Minute)
		use := serves(t, runs, coding)
		p.away()
		time.Sleep(time.Minute - time.Nanosecond)
		alive(t, use, "before its end")
		time.Sleep(time.Nanosecond)
		cut(t, use, "at its end", ErrRefused)
		refuses(t, runs, identity, coding, ErrRefused)
	})
}

// A question that nobody answers for a long time does not make a run wait for
// longer than its own question takes.
func TestASlowAnswerCutsOffInTime(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		use := serves(t, runs, coding)
		time.Sleep(20 * time.Second)
		synctest.Wait()
		p.slow(2 * time.Hour)
		time.Sleep(30 * time.Second)
		p.slow(0)
		p.stop(identity)
		// The question that is open does not come back, and a request asks
		// its own.
		refuses(t, runs, identity, coding, ErrRefused)
		cut(t, use, "after the answer to another question", ErrRefused)
	})
}

// A request can begin while a question of an earlier one is still open, and
// while nothing goes on for the run. It ends in time as well, whether that
// question comes back or not.
func TestALaterRequestEndsInTime(t *testing.T) {
	for _, c := range []struct {
		name          string
		length, limit time.Duration // of the run, and what the owner allows without an answer
		err           error         // instead of the last answer
		want          error
	}{
		{"at the end of the run", 20 * time.Second, time.Hour, nil, ErrRefused},
		{"at the end of the owner's time", time.Hour, 20 * time.Second, errAway, ErrNoAnswer},
	} {
		t.Run(c.name, func(t *testing.T) {
			inBubble(t, func(t *testing.T) {
				p, runs := begin(t)
				p.start(identity, "run-1", coding.Name, c.length)
				scope := Scope{Name: coding.Name, MaxAnswerAge: c.limit}
				first := serves(t, runs, scope)
				p.slow(24 * time.Hour)
				time.Sleep(2 * time.Second)
				first.End()
				if open := p.open(); open != 1 {
					t.Fatalf("%d questions are open", open)
				}

				// The answer to this one comes when nothing goes on for the run.
				time.Sleep(14 * time.Second)
				p.set(func() { p.latency, p.err = 200*time.Millisecond, c.err })
				gone, hangUp := context.WithTimeout(t.Context(), 100*time.Millisecond)
				defer hangUp()
				if _, err := runs.Begin(gone, identity, scope, address); !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("a request that hangs up: %v", err)
				}
				time.Sleep(400 * time.Millisecond)
				asked := p.questions()
				use := serves(t, runs, scope)
				if p.questions() != asked || p.open() != 1 {
					t.Fatalf("%d questions, and %d are open", p.questions()-asked, p.open())
				}
				time.Sleep(3500*time.Millisecond - time.Nanosecond)
				alive(t, use, "before "+c.name)
				time.Sleep(time.Nanosecond)
				cut(t, use, c.name, c.want)
			})
		})
	}
}

// The question that is open when the owner's time ends need not come back.
func TestTheOwnersTimeEndsWithoutAnotherAnswer(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		use := serves(t, runs, coding)
		defer use.End()
		time.Sleep(10 * time.Second)
		p.away()
		time.Sleep(10 * time.Second)
		p.slow(time.Hour)
		time.Sleep(coding.MaxAnswerAge - 20*time.Second - time.Millisecond)
		alive(t, use, "before the end of the owner's time")
		time.Sleep(time.Millisecond)
		cut(t, use, "at the end of the owner's time", ErrNoAnswer)
	})
}

func TestQuestionsAboutUnknownIdentitiesAreLimited(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		serves(t, runs, coding).End()
		time.Sleep(time.Second + time.Nanosecond)
		p.slow(10 * time.Second)
		var wait sync.WaitGroup
		number := 0
		ask := func(scope Scope, address string, want error) {
			t.Helper()
			number++
			identity := fmt.Sprintf("identity.%d", number)
			wait.Go(func() {
				if _, err := runs.Begin(t.Context(), identity, scope, netip.MustParseAddr(address)); err != want {
					t.Errorf("identity %s from %s: %v, want %v", identity, address, err, want)
				}
			})
			synctest.Wait()
		}
		for i := range 4 {
			from := fmt.Sprintf("172.31.1.%d", 10+i)
			ask(coding, from, ErrRefused)
			ask(coding, from, ErrRefused)
			ask(coding, from, ErrTooManyQuestions)
		}
		ask(coding, "172.31.1.20", ErrTooManyQuestions)
		ask(other, "172.31.1.10", ErrRefused)
		if got := p.open(); got != 9 {
			t.Errorf("%d questions are open", got)
		}
		// A run that MAGS knows is not counted.
		serves(t, runs, coding).End()
		wait.Wait()
		p.slow(0)
		ask(coding, "172.31.1.20", ErrRefused)
		wait.Wait()
		time.Sleep(time.Second)
		synctest.Wait()
		if len(runs.asking) != 0 {
			t.Errorf("still counted: %v", runs.asking)
		}
	})
}

func TestARunHasQuestionsAboutTwoIdentitiesAtATime(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		p.start("second", "run-1", coding.Name, time.Hour)
		p.start("third", "run-1", coding.Name, time.Hour)
		p.start("other", "run-2", coding.Name, time.Hour)
		start := func(identity string) *Use {
			t.Helper()
			use, err := follow(runs.Begin(t.Context(), identity, coding, address))
			if err != nil {
				t.Fatalf("%s: %v", identity, err)
			}
			return use
		}
		const moment = time.Millisecond
		first, second := start(identity), start("second")
		time.Sleep(pause + moment)
		refuses(t, runs, "third", coding, ErrTooManyIdentities)
		start(identity).End()
		time.Sleep(pause + moment)
		start("other").End()

		// While it is refused, MAGS asks nothing about it.
		time.Sleep(time.Minute)
		alive(t, first, "beside a third identity")
		alive(t, second, "beside a third identity")
		asked := p.about["third"]
		refuses(t, runs, "third", coding, ErrTooManyIdentities)
		if asked != 1 || p.about["third"] != 1 {
			t.Errorf("%d and %d questions about the third identity, want 1", asked, p.about["third"])
		}

		// The last question about another one makes room with its end. The end of
		// the last request does not, because its question is still waiting.
		first.End()
		refuses(t, runs, "third", coding, ErrTooManyIdentities)
		time.Sleep(runlookup.MaxWait + moment)
		start("third").End()
		second.End()

		// Questions whose answers come at once count too.
		time.Sleep(time.Minute)
		p.slow(time.Second)
		results := make(chan error, 3)
		for _, identity := range []string{identity, "second", "third"} {
			go func() {
				use, err := follow(runs.Begin(t.Context(), identity, coding, address))
				if err == nil {
					defer use.End()
				}
				results <- err
			}()
		}
		synctest.Wait()
		if open := p.open(); open != 2 {
			t.Errorf("%d questions about three identities of one run, want 2", open)
		}
		refused := 0
		for range 3 {
			if err := <-results; err == ErrTooManyIdentities {
				refused++
			} else if err != nil {
				t.Error(err)
			}
		}
		if refused != 1 {
			t.Errorf("%d of three identities refused, want 1", refused)
		}
	})
}

// Somebody who has other identities of a run shows them from another address,
// without a pause, while the platform takes its time. The run does not notice.
func TestWhatIsShownElsewhereKeepsNoRunOut(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		p.slow(4900 * time.Millisecond)
		stop, done := context.WithCancel(t.Context())
		var others sync.WaitGroup
		defer others.Wait()
		defer done()
		for _, identity := range []string{"second", "third"} {
			p.start(identity, "run-1", coding.Name, time.Hour)
			others.Go(func() {
				for stop.Err() == nil {
					if use, err := runs.Begin(stop, identity, coding, elsewhere); err == nil {
						use.End()
					}
					time.Sleep(50 * time.Millisecond)
				}
			})
		}
		for range 120 {
			serves(t, runs, coding).End()
			time.Sleep(5 * time.Second)
		}
	})
}

// Nothing keeps a question waiting before it is certain that the request came
// from the run itself. So whoever else has identities of a run causes a quick
// question about each, and no more.
func TestOnlyWhatIsFollowedKeepsAQuestionWaiting(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		looks := func(identity string) *Use {
			t.Helper()
			use, err := runs.Begin(t.Context(), identity, coding, elsewhere)
			if err != nil {
				t.Fatalf("%s: %v", identity, err)
			}
			return use
		}
		for i := range 24 {
			identity := fmt.Sprintf("shown.%d", i)
			p.start(identity, "run-1", coding.Name, time.Hour)
			looks(identity).End()
			time.Sleep(pause)
		}
		long := looks(identity)
		time.Sleep(time.Minute)
		if _, most := p.waits(); most != 0 || p.questions() != 25 {
			t.Errorf("%d questions waited at once, and there were %d in all, want 0 and 25", most, p.questions())
		}
		long.Follow()
		time.Sleep(pause)
		alive(t, long, "followed after a minute")
		if waiting, _ := p.waits(); waiting != 1 {
			t.Errorf("%d questions wait for the use that is followed, want 1", waiting)
		}

		// A question that waits for the run itself keeps no place elsewhere.
		also := looks(identity)
		defer also.End()
		time.Sleep(runlookup.MaxWait)
		long.End()
		time.Sleep(runlookup.MaxWait)
		synctest.Wait()
		if open := p.open(); open != 0 {
			t.Errorf("%d questions wait for a use that nobody follows", open)
		}
	})
}

// What ended a run before its use is followed counts at once then.
func TestFollowSeesWhatEndedTheRunBefore(t *testing.T) {
	for name, c := range map[string]struct {
		happens func(t *testing.T, p *platform, runs *Runs)
		want    error
	}{
		"its end": {func(*testing.T, *platform, *Runs) { time.Sleep(time.Hour) }, ErrRefused},
		"no stop": {func(*testing.T, *platform, *Runs) { time.Sleep(time.Minute) }, nil},
		"a stop": {func(t *testing.T, p *platform, runs *Runs) {
			time.Sleep(time.Minute)
			p.stop(identity)
			refuses(t, runs, identity, coding, ErrRefused) // whoever asked has heard it
		}, ErrRefused},
	} {
		t.Run(name, func(t *testing.T) {
			inBubble(t, func(t *testing.T) {
				p, runs := begin(t)
				use, err := runs.Begin(t.Context(), identity, coding, address)
				if err != nil {
					t.Fatal(err)
				}
				defer use.End()
				c.happens(t, p, runs)
				asked := p.questions()
				use.Follow()
				if got := use.Err(); got != c.want {
					t.Errorf("%v, want %v", got, c.want)
				}
				time.Sleep(pause)
				synctest.Wait()
				// One that has an answer at once, and one that waits for the end.
				if more := p.questions() - asked; more != 2 && c.want == nil || more != 0 && c.want != nil {
					t.Errorf("%d more questions", more)
				}
			})
		})
	}
}

// A use that has ended is followed in vain.
func TestFollowAfterTheEnd(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		use, err := runs.Begin(t.Context(), identity, coding, address)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		use.End()
		use.Follow()
		time.Sleep(time.Minute)
		if got := p.questions(); got != 1 {
			t.Errorf("%d questions, want 1", got)
		}
	})
}

// Between Begin and Follow nobody hears of the end of a run, and the last answer
// gets older. So Follow asks again when that took a pause or longer, or when the
// answer is older than one may be for something new.
func TestFollowAsksAgainAfterAWait(t *testing.T) {
	const timeout = 5 * time.Second
	silent := func(p *platform) { p.slow(2 * time.Hour) }
	ends := func(p *platform) { p.stop(identity) }
	for _, c := range []struct {
		name      string
		age, wait time.Duration // from the last answer to Begin, and from there to Follow
		meanwhile func(*platform)
		owner     time.Duration
		want      error
		asks      int           // the questions of Follow that wait for nothing
		takes     time.Duration // how long Follow takes
	}{
		{"a moment", 0, pause - 1, nil, 0, nil, 0, 0},
		{"a pause", 0, pause, nil, 0, nil, 1, 0},
		{"the answer is as old as it may be", freshFor - time.Millisecond, time.Millisecond, nil, 0, nil, 0, 0},
		{"the answer gets too old", freshFor - time.Millisecond, 2 * time.Millisecond, nil, 0, nil, 1, 0},
		{"the run ends", 0, pause, ends, time.Hour, ErrRefused, 1, 0},
		{"nobody answers any more", 0, pause, silent, 0, ErrNoAnswer, 1, timeout},
		{"nobody answers, and the owner allows it", 0, pause, silent, time.Minute, nil, 1, timeout},
		{"nobody answers for longer than the owner allows", 0, time.Minute - timeout, silent, time.Minute, ErrNoAnswer, 1, timeout},
	} {
		t.Run(c.name, func(t *testing.T) {
			inBubble(t, func(t *testing.T) {
				p, _ := begin(t)
				runs := New(timed{p, timeout}, time.Now)
				defer runs.Close()
				scope := Scope{Name: coding.Name, MaxAnswerAge: c.owner}
				for range 2 {
					use, err := runs.Begin(t.Context(), identity, scope, address)
					if err != nil {
						t.Fatal(err)
					}
					defer use.End()
					if p.questions() != 1 {
						t.Fatalf("%d questions", p.questions())
					}
					if c.age > 0 {
						time.Sleep(c.age)
						c.age = 0
						continue
					}
					if c.meanwhile != nil {
						c.meanwhile(p)
					}
					time.Sleep(c.wait)
					began := time.Now()
					use.Follow()
					if got := use.Err(); got != c.want {
						t.Errorf("%v, want %v", got, c.want)
					}
					if took := time.Since(began); took != c.takes {
						t.Errorf("it took %v, want %v", took, c.takes)
					}
					p.mu.Lock()
					asked := slices.DeleteFunc(slices.Clone(p.asked), func(wait time.Duration) bool { return wait > 0 })
					p.mu.Unlock()
					if len(asked)-1 != c.asks {
						t.Errorf("%d questions, want %d", len(asked)-1, c.asks)
					}
					return
				}
			})
		})
	}
}

// Follow does not wait for an answer that nobody needs any more.
func TestHangingUpWhileFollowAsks(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		ctx, hangUp := context.WithCancel(t.Context())
		use, err := runs.Begin(ctx, identity, coding, address)
		if err != nil {
			t.Fatal(err)
		}
		defer use.End()
		p.slow(3 * time.Second)
		time.Sleep(pause)
		time.AfterFunc(time.Second, hangUp)
		began := time.Now()
		use.Follow()
		if took := time.Since(began); took != time.Second || use.Context().Err() == nil {
			t.Errorf("it took %v, %v", took, use.Context().Err())
		}
	})
}

// Requests that are followed while a question is open wait for its answer.
func TestFollowSharesAQuestion(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		uses := make([]*Use, 2)
		for i := range uses {
			var err error
			if uses[i], err = runs.Begin(t.Context(), identity, coding, address); err != nil {
				t.Fatal(err)
			}
			defer uses[i].End()
		}
		p.slow(3 * time.Second)
		time.Sleep(pause)
		began := time.Now()
		var all sync.WaitGroup
		for i, use := range uses {
			all.Go(func() {
				time.Sleep(time.Duration(i) * 2 * time.Second)
				use.Follow()
				if took := time.Since(began); took != 3*time.Second || use.Err() != nil {
					t.Errorf("request %d: %v after %v", i, use.Err(), took)
				}
				if got := p.questions(); got > 3 { // the two before, and one that waits for the end
					t.Errorf("request %d: %d questions", i, got)
				}
			})
		}
		all.Wait()
	})
}

// told keeps when the platform was last asked about each identity, and when it
// last called its run active.
type told struct {
	timed
	way         time.Duration // how long an answer is on its way
	mu          sync.Mutex
	asked, last map[string]time.Time
}

func (p *told) Ask(ctx context.Context, identity string, wait time.Duration) (runlookup.Answer, error) {
	p.mu.Lock()
	p.asked[identity] = time.Now()
	p.mu.Unlock()
	answer, err := p.timed.Ask(ctx, identity, wait)
	if err == nil {
		time.Sleep(p.way)
		if answer.Active {
			p.mu.Lock()
			p.last[identity] = time.Now()
			p.mu.Unlock()
		}
	}
	return answer, err
}

// Random histories of three runs with two identities each, which others show
// too, on a host whose disk holds requests up before they are followed. One run
// ends, and in one history of two nobody answers from some time on.
func TestHistoriesWithWaitsBeforeFollow(t *testing.T) {
	t.Parallel()

	const timeout, length = 5 * time.Second, 3 * time.Minute
	const longest = freshFor + runlookup.MaxWait + timeout // model_access_governance.md, section 3
	scope := Scope{Name: coding.Name}                      // its owner allows no time without an answer
	var faults []string                                    // a failure within a bubble would end the test
	followed, refused, waited := 0, 0, 0
	for seed := range uint64(150) {
		synctest.Test(t, func(t *testing.T) {
			random := rand.New(rand.NewPCG(seed, 9))
			upTo := func(d time.Duration) time.Duration { return time.Duration(random.Int64N(int64(d))) }
			p, _ := begin(t)
			p.slow(upTo(400 * time.Millisecond))
			platform := &told{timed: timed{p, timeout}, way: upTo(300 * time.Millisecond), asked: map[string]time.Time{}, last: map[string]time.Time{}}
			runs := New(platform, time.Now)
			start := time.Now()
			ends, silence := start.Add(upTo(length)), start.Add(2*length)
			if seed%2 == 0 {
				silence = start.Add(upTo(length))
			}
			var mu sync.Mutex // for what follows, and for random from here on
			roll := func(d time.Duration) time.Duration {
				mu.Lock()
				defer mu.Unlock()
				return upTo(d)
			}
			fault := func(format string, arguments ...any) {
				mu.Lock()
				defer mu.Unlock()
				faults = append(faults, fmt.Sprintf("history %d: ", seed)+fmt.Sprintf(format, arguments...))
			}
			// request is one of a run, or of somebody else who shows its identity.
			request := func(run int, from netip.Addr, own bool) {
				identity := fmt.Sprintf("identity.%d.%d", run, roll(2))
				use, err := runs.Begin(t.Context(), identity, scope, from)
				over := run == 0 && !time.Now().Before(ends)
				if err != nil {
					if !over && time.Now().Before(silence) {
						fault("an active run is refused: %v", err)
					}
					return
				}
				defer use.End()
				began := time.Now()
				if time.Sleep(roll(20 * time.Millisecond)); roll(4) == 0 {
					time.Sleep(roll(time.Minute))
				}
				if !own {
					return
				}
				asks := time.Now()
				platform.mu.Lock()
				before := asks.Sub(platform.asked[identity])
				platform.mu.Unlock()
				use.Follow()
				err = use.Err()
				over = run == 0 && !time.Now().Before(ends)
				mu.Lock()
				if followed++; err != nil {
					refused++
				}
				if asks.Sub(began) >= pause {
					waited++
				}
				mu.Unlock()
				switch {
				case err != nil && !over && time.Now().Before(silence):
					fault("an active run is not followed: %v", err)
				case err != nil:
					return
				case run == 0 && asks.Sub(began) >= pause && before >= pause && asks.Sub(ends) > 0:
					fault("followed %v after the end of the run", asks.Sub(ends))
				}
				select {
				case <-time.After(roll(50 * time.Second)):
				case <-use.Context().Done():
				}
				platform.mu.Lock()
				age := time.Since(platform.last[identity])
				platform.mu.Unlock()
				if age > longest+platform.way {
					fault("the last answer is %v old", age)
				}
			}
			var all sync.WaitGroup
			for run := range 3 {
				for i := range 2 {
					p.start(fmt.Sprintf("identity.%d.%d", run, i), fmt.Sprintf("run-%d", run), coding.Name, 24*time.Hour)
				}
				for actor := range 5 { // three requests of the run at a time, and two of others
					own := actor < 3
					from := netip.AddrFrom4([4]byte{10, 0, 0, byte(run)})
					if !own {
						from = netip.AddrFrom4([4]byte{10, 0, byte(1 + actor), byte(run)})
					}
					all.Go(func() {
						for time.Since(start) < length {
							time.Sleep(roll(6 * time.Second))
							request(run, from, own)
						}
					})
				}
			}
			all.Go(func() {
				time.Sleep(time.Until(ends))
				p.set(func() { delete(p.runs, "identity.0.0"); delete(p.runs, "identity.0.1") })
			})
			if seed%2 == 0 {
				all.Go(func() {
					time.Sleep(time.Until(silence))
					p.slow(24 * time.Hour)
				})
			}
			all.Wait()
			runs.Close()
			if _, most := p.waits(); most > 6 {
				fault("%d questions of three runs waited at once", most)
			}
		})
	}
	if len(faults) > 0 {
		t.Errorf("%d faults, the first: %s", len(faults), strings.Join(faults[:min(len(faults), 5)], "\n"))
	}
	t.Logf("%d requests, %d of them after a pause or more, %d refused then", followed, waited, refused)
	if followed < 3000 || waited < 500 || refused < 50 {
		t.Errorf("only %d requests, %d of them after a pause or more, and %d refused then", followed, waited, refused)
	}
}

// Each address has two places for the identities of a run.
func TestTwoIdentitiesOfARunForEachAddress(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		for _, identity := range []string{"second", "third", "fourth", "fifth"} {
			p.start(identity, "run-1", coding.Name, time.Hour)
		}
		from := func(at netip.Addr, identity string, want error) *Use {
			t.Helper()
			use, err := follow(runs.Begin(t.Context(), identity, coding, at))
			if err != want {
				t.Fatalf("%s from %s: %v, want %v", identity, at, err, want)
			}
			time.Sleep(pause + time.Millisecond)
			return use
		}
		from(elsewhere, "second", nil)
		from(elsewhere, "third", nil)
		from(elsewhere, "fourth", ErrTooManyIdentities)
		first := from(address, identity, nil)
		shared := from(address, "second", nil)
		// Also one that is in use elsewhere needs a place here.
		from(address, "third", ErrTooManyIdentities)
		from(elsewhere, identity, ErrTooManyIdentities)

		// The last use from here keeps its place until the question ends that
		// was sent for it. The use elsewhere does not keep it any longer.
		time.Sleep(runlookup.MaxWait)
		shared.End()
		from(address, "fourth", ErrTooManyIdentities)
		time.Sleep(runlookup.MaxWait)
		from(address, "fourth", nil)
		first.End()
		from(address, "fifth", ErrTooManyIdentities)
		time.Sleep(runlookup.MaxWait)
		from(address, "fifth", nil)
	})
}

// The platform takes 256 questions at a time from MAGS, for all runs of all
// scopes. However many identities one run has, 254 others get their answers.
func TestOneRunTakesNoQuestionsOfTheOthers(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		p.places = 256
		strict := Scope{Name: coding.Name} // cut off as soon as one answer is missing
		served := 0
		for i := range 300 {
			identity := fmt.Sprintf("greedy.%d", i)
			p.start(identity, "run-greedy", coding.Name, time.Hour)
			if use, err := follow(runs.Begin(t.Context(), identity, strict, address)); err == nil {
				defer use.End()
				served++
			} else if err != ErrTooManyIdentities {
				t.Fatalf("identity %d: %v", i, err)
			}
			time.Sleep(pause + time.Millisecond)
		}
		if served != 2 {
			t.Errorf("%d identities of one run served at a time, want 2", served)
		}
		var uses []*Use
		for i := range 254 {
			identity := fmt.Sprintf("other.%d", i)
			p.start(identity, fmt.Sprintf("run-other-%d", i), coding.Name, time.Hour)
			use, err := follow(runs.Begin(t.Context(), identity, strict, netip.AddrFrom4([4]byte{172, 31, 2, byte(i)})))
			if err != nil {
				t.Fatalf("run %d beside the greedy one: %v", i, err)
			}
			defer use.End()
			uses = append(uses, use)
			time.Sleep(pause / 4)
		}
		time.Sleep(time.Minute)
		for _, use := range uses {
			alive(t, use, use.Run.RunID)
		}
	})
}

// Each question costs the platform work and a line in the log, so quick answers
// do not make room for more of them.
func TestQuickAnswersMakeNoRoomForAFlood(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		number := 0
		flood := func(address string) {
			// A place that is free from this moment on is free first.
			synctest.Wait()
			number++
			_, _ = runs.Begin(t.Context(), fmt.Sprintf("identity.%d", number), coding, netip.MustParseAddr(address))
		}
		for range 100 {
			flood("172.31.1.2")
			time.Sleep(100 * time.Millisecond)
		}
		if got := p.questions(); got != 20 {
			t.Errorf("one address causes %d questions in 10 seconds", got)
		}
		time.Sleep(time.Second)
		for i := range 1000 {
			flood(fmt.Sprintf("172.31.2.%d", i%20))
			time.Sleep(10 * time.Millisecond)
		}
		if got := p.questions() - 20; got != 80 {
			t.Errorf("one scope causes %d questions in 10 seconds", got)
		}
	})
}

// Hanging up ends the wait, but not the question, so that a run cannot cause
// one question after the other.
func TestHangingUpEndsNoQuestion(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		p.slow(10 * time.Second)
		gone := errors.New("the run has hung up")
		for i := range 5 {
			ctx, cancel := context.WithCancelCause(t.Context())
			time.AfterFunc(time.Second, func() { cancel(gone) })
			want, asked := gone, i+1
			if i >= maxQuestionsPerClient {
				want, asked = ErrTooManyQuestions, maxQuestionsPerClient
			}
			if _, err := runs.Begin(ctx, fmt.Sprintf("identity.%d", i), coding, address); err != want {
				t.Errorf("%v, want %v", err, want)
			}
			if got := p.open(); got != asked {
				t.Errorf("%d questions are open, want %d", got, asked)
			}
		}
	})
}

func TestAUseEndsWithItsContext(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		_, runs := begin(t)
		ctx, cancel := context.WithCancel(t.Context())
		use, err := follow(runs.Begin(ctx, identity, coding, address))
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		if use.Context().Err() == nil || use.Err() != nil {
			t.Errorf("after its context: %v, %v", use.Context().Err(), use.Err())
		}
		use.End()
		use = serves(t, runs, coding)
		use.End()
		if use.Context().Err() == nil || use.Err() != nil {
			t.Errorf("after End: %v, %v", use.Context().Err(), use.Err())
		}
	})
}

func TestAnIdentityNamesOneRunForGood(t *testing.T) {
	for name, change := range map[string]func(p *platform){
		"another run":   func(p *platform) { p.start(identity, "run-2", coding.Name, time.Hour) },
		"another scope": func(p *platform) { p.start(identity, "run-1", other.Name, time.Hour) },
	} {
		t.Run(name, func(t *testing.T) {
			inBubble(t, func(t *testing.T) {
				p, runs := begin(t)
				use := serves(t, runs, coding)
				change(p)
				time.Sleep(runlookup.MaxWait + time.Second)
				cut(t, use, name, ErrRefused)
				refuses(t, runs, identity, coding, ErrRefused)
				refuses(t, runs, identity, other, ErrRefused)
			})
		})
	}
}

// A platform can move the end of a run.
func TestANewEndCounts(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		p.start(identity, "run-1", coding.Name, 20*time.Second)
		use := serves(t, runs, coding)
		p.start(identity, "run-1", coding.Name, 40*time.Second)
		time.Sleep(40*time.Second - time.Nanosecond)
		alive(t, use, "before the new end")
		time.Sleep(time.Nanosecond)
		cut(t, use, "at the new end", ErrRefused)
	})
}

// An identity that is forgotten too soon would be asked about twice.
func TestNothingIsForgottenTooSoon(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		about := func(identity string) (n int) {
			p.set(func() { n = p.about[identity] })
			return n
		}
		// first is asked about, and the sweep after that comes in a second.
		refuses(t, runs, "first", coding, ErrRefused)
		time.Sleep(600 * time.Millisecond)
		refuses(t, runs, "second", coding, ErrRefused)
		time.Sleep(600 * time.Millisecond)
		refuses(t, runs, "third", coding, ErrRefused)
		refuses(t, runs, "second", coding, ErrRefused)
		if n := about("second"); n != 1 {
			t.Errorf("%d questions about one identity within a second", n)
		}

		// A question that takes long is under way.
		time.Sleep(2 * time.Second)
		p.slow(10 * time.Second)
		var wait sync.WaitGroup
		wait.Go(func() { refuses(t, runs, "slow", coding, ErrRefused) })
		time.Sleep(3 * time.Second)
		wait.Go(func() { refuses(t, runs, "another", coding, ErrRefused) })
		synctest.Wait()
		wait.Go(func() { refuses(t, runs, "slow", coding, ErrRefused) })
		wait.Wait()
		if n := about("slow"); n != 1 {
			t.Errorf("%d questions about one identity under way", n)
		}
	})
}

func TestTheMemoryDoesNotGrow(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		serves(t, runs, coding).End()
		time.Sleep(time.Second + time.Nanosecond)
		for i := range 100 {
			refuses(t, runs, fmt.Sprintf("identity.%d", i), coding, ErrRefused)
			time.Sleep(501 * time.Millisecond)
		}
		if got := len(runs.entries); got > 6 {
			t.Errorf("%d identities after 100 others", got)
		}
		time.Sleep(time.Minute)
		refuses(t, runs, "one.more", coding, ErrRefused)
		// The run that is active stays known, for the time without an answer.
		if got := len(runs.entries); got != 2 {
			t.Errorf("%d identities after a minute", got)
		}
		p.away()
		serves(t, runs, coding).End()
		p.back()
		time.Sleep(time.Hour)
		refuses(t, runs, "the.last", coding, ErrRefused)
		if got := len(runs.entries); got != 1 {
			t.Errorf("%d identities after the end of the run", got)
		}
	})
}

func TestCloseEndsEveryQuestion(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		p, runs := begin(t)
		use := serves(t, runs, coding)
		defer use.End()
		p.slow(time.Hour)
		go func() { _, _ = runs.Begin(t.Context(), "another.identity", coding, address) }()
		time.Sleep(2 * time.Second)
		start := time.Now()
		runs.Close()
		if took := time.Since(start); took != 0 || p.open() != 0 {
			t.Errorf("after %v, and %d questions are open", took, p.open())
		}
	})
}

// Without t.Parallel, no other test writes to the log.
func TestWhatOnlyTheLogSays(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)

	const unknown = "no answer about a run that MAGS does not know: nobody answers\n"
	synctest.Test(t, func(t *testing.T) {
		p, runs := begin(t)
		says := func(when string, want ...string) {
			t.Helper()
			synctest.Wait()
			var lines []string
			for line := range strings.Lines(logged.String()) {
				_, line, _ = strings.Cut(line, " mags: ")
				lines = append(lines, line)
			}
			if !slices.Equal(lines, want) {
				t.Errorf("%s, the log says %q, want %q", when, lines, want)
			}
			logged.Reset()
		}
		p.away()
		refuses(t, runs, "first.identity", coding, ErrNoAnswer)
		refuses(t, runs, "second.identity", coding, ErrNoAnswer)
		says("after two questions at the same time", unknown)
		time.Sleep(time.Second + time.Millisecond)
		refuses(t, runs, "first.identity", coding, ErrNoAnswer)
		says("a second later", unknown)

		p.back()
		use := serves(t, runs, coding)
		time.Sleep(1500 * time.Millisecond)
		says("with answers")
		p.away()
		says("without an answer about a run in progress", "no answer about run-1: nobody answers\n")
		p.back()
		p.start(identity, "run-2", coding.Name, time.Hour)
		time.Sleep(runlookup.MaxWait + 1500*time.Millisecond)
		says("with another run", "the identity of run-1 stands for run-2 of scope coding now, so MAGS refuses it\n")
		cut(t, use, "with another run", ErrRefused)

		p.start("third.identity", "run-3", coding.Name, time.Hour)
		if _, err := follow(runs.Begin(t.Context(), "third.identity", coding, address)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(1500 * time.Millisecond)
		p.slow(time.Minute)
		var wait sync.WaitGroup
		wait.Go(func() { refuses(t, runs, "fourth.identity", coding, ErrNoAnswer) })
		synctest.Wait()
		if p.open() != 2 {
			t.Fatalf("%d questions are open", p.open())
		}
		runs.Close()
		wait.Wait()
		says("after the end of MAGS")
	})
}
