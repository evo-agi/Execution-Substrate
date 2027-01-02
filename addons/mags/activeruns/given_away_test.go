package activeruns

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"execution-substrate/addons/mags/runlookup"
	"execution-substrate/internal/testutil"
)

const addonsPage = ".docs/system_overview/addons.md"

// remote is a platform whose answers are on their way for a while. A question
// lasts as long as the client of the lookup lets it: its wait and the time limit
// for an answer.
type remote struct {
	*platform
	takes, limit time.Duration
	looked       func() // before the answer leaves
}

func (r remote) Ask(ctx context.Context, identity string, wait time.Duration) (runlookup.Answer, error) {
	ctx, cancel := context.WithTimeout(ctx, wait+r.limit)
	defer cancel()
	answer, err := r.platform.Ask(ctx, identity, wait)
	r.looked()
	timer := time.NewTimer(r.takes)
	defer timer.Stop()
	select {
	case <-timer.C:
		return answer, err
	case <-ctx.Done():
		return runlookup.Answer{}, ctx.Err()
	}
}

// afterTheEnd is what happens once ES has looked at the run for the first time.
type afterTheEnd struct {
	takes, limit time.Duration // of each answer of ES
	allowed      time.Duration // without an answer, by the owner
	silent       bool          // ES gives no other answer
	expires      time.Duration // the run ends then, and 0 if it ends at once
}

// longest is the longest time that the identity works after the end of the run.
// It tries a request at every second, alone and after an earlier one that is over
// while its question to ES is still open.
func (a afterTheEnd) longest(t *testing.T) time.Duration {
	t.Helper()
	const never = -24 * time.Hour
	most := never
	for at := time.Duration(0); at <= a.allowed+2*a.limit+time.Minute; at += time.Second {
		for _, earlier := range []bool{false, true} {
			synctest.Test(t, func(t *testing.T) {
				p := &platform{runs: map[string]runlookup.Answer{}, changed: make(chan struct{}), about: map[string]int{}}
				end := time.Now().Add(a.expires)
				p.start(identity, "run-1", coding.Name, time.Hour)
				if a.expires > 0 {
					p.start(identity, "run-1", coding.Name, a.expires)
				}
				runs := New(remote{p, a.takes, a.limit, sync.OnceFunc(func() {
					if a.expires == 0 {
						p.stop(identity)
					}
					if a.silent {
						p.slow(24 * time.Hour)
					}
				})}, time.Now)
				var others sync.WaitGroup
				defer runs.Close()
				defer others.Wait()
				scope := Scope{Name: coding.Name, MaxAnswerAge: a.allowed}

				// This request hangs up. The answer to its question stays.
				gone, hangUp := context.WithCancel(t.Context())
				hangUp()
				if _, err := runs.Begin(gone, identity, scope, address); err == nil {
					t.Fatal("a request that hangs up is served")
				}
				if earlier {
					others.Go(func() {
						time.Sleep(at - a.limit - 5*time.Second)
						if use, err := runs.Begin(t.Context(), identity, scope, address); err == nil {
							use.Follow()
							time.Sleep(2 * time.Second)
							use.End()
						}
					})
				}
				time.Sleep(at)
				use, err := runs.Begin(t.Context(), identity, scope, address)
				if err != nil {
					return
				}
				defer use.End()
				// The vendor gets nothing when the run is over by then.
				if use.Follow(); use.Err() != nil {
					return
				}
				<-use.Context().Done()
				most = max(most, time.Since(end))
			})
		}
	}
	if most == never {
		t.Error("no request was served")
	}
	return most
}

// The contract page says how long the identity of a run works after the run has
// ended.
func TestHowLongAnIdentityOutlivesItsRun(t *testing.T) {
	page := testutil.Read(t, addonsPage)
	table := testutil.Section(t, page, "| After the first run has ended | The identity still works |\n| --- | --- |\n", "\n\n")
	rows := strings.Split(table, "\n")[2:]
	if len(rows) != 2 {
		t.Fatalf("the page has %d lines, and this test two", len(rows))
	}
	seconds := func(row, before, after string) time.Duration {
		t.Helper()
		_, rest, _ := strings.Cut(row, before)
		number, _, found := strings.Cut(rest, after)
		n, err := strconv.Atoi(number)
		if !found || err != nil {
			t.Fatalf("no number between %q and %q in %q", before, after, row)
		}
		return time.Duration(n) * time.Second
	}
	answered := seconds(rows[0], "for up to ", " seconds and twice the longest time that an answer of ES takes")
	shortest := seconds(rows[1], "allows less than ", " seconds and the time that the add-on waits for an answer")
	if !strings.Contains(rows[1], "Its age counts from when it came ") {
		t.Error("the page no longer says from when the age of an answer counts")
	}
	if !strings.Contains(page, "It never works past the `expires_at` of the first run.") {
		t.Error("the page no longer says that nothing goes on past expires_at")
	}

	for _, limit := range []time.Duration{5 * time.Second, time.Minute} {
		try := func(name string, a afterTheEnd, says time.Duration) {
			a.limit = limit
			t.Run(fmt.Sprintf("%s, limit %v, allowed %v", name, limit, a.allowed), func(t *testing.T) {
				t.Parallel()
				if got := a.longest(t); got != says {
					t.Errorf("%v; the page says %v", got, says)
				}
			})
		}
		for _, allowed := range []time.Duration{0, 20 * time.Second, 5 * time.Minute} {
			for _, takes := range []time.Duration{0, time.Second, limit - time.Second} {
				try("each answer takes "+takes.String(), afterTheEnd{takes: takes, allowed: allowed}, answered+2*takes)
				// ES looked at the run before its last answer was on the way.
				try("no answer, and the last one takes "+takes.String(), afterTheEnd{takes: takes, silent: true, allowed: allowed}, takes+max(allowed, shortest+limit))
			}
		}
		try("no answer, and expires_at comes first", afterTheEnd{silent: true, allowed: 5 * time.Minute, expires: 3*limit + 25*time.Second}, 0)
	}
}
