package activeruns

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"execution-substrate/addons/mags/runlookup"
	"execution-substrate/internal/testutil"
)

const addonsPage = ".docs/system_overview/addons.md"

// silent takes every question and gives no answer, so each lasts as long as the
// client of the lookup lets it: its wait and the time limit for an answer.
type silent struct {
	*platform
	limit time.Duration
}

func (s silent) Ask(ctx context.Context, identity string, wait time.Duration) (runlookup.Answer, error) {
	ctx, cancel := context.WithTimeout(ctx, wait+s.limit)
	defer cancel()
	return s.platform.Ask(ctx, identity, wait)
}

// The contract page says how long the identity of a run works after the run has
// ended. This is the longest time over requests that begin at any second.
func TestHowLongAnIdentityOutlivesItsRun(t *testing.T) {
	longest := func(t *testing.T, answers bool, limit, allowed time.Duration) time.Duration {
		t.Helper()
		var most time.Duration
		for after := time.Duration(0); after <= allowed+time.Minute; after += time.Second {
			synctest.Test(t, func(t *testing.T) {
				p := &platform{runs: map[string]runlookup.Answer{}, changed: make(chan struct{}), about: map[string]int{}}
				p.start(identity, "run-1", coding.Name, time.Hour)
				runs := New(silent{p, limit}, time.Now)
				defer runs.Close()
				scope := Scope{Name: coding.Name, MaxAnswerAge: allowed}
				serves(t, runs, scope).End()
				synctest.Wait()

				end := time.Now()
				p.stop(identity)
				if !answers {
					p.slow(24 * time.Hour)
				}
				time.Sleep(after)
				use, err := runs.Begin(t.Context(), identity, scope, address)
				if err != nil {
					return
				}
				defer use.End()
				<-use.Context().Done()
				most = max(most, time.Since(end))
			})
		}
		return most
	}

	table := testutil.Section(t, testutil.Read(t, addonsPage), "| After the first run has ended | The identity still works |\n| --- | --- |\n", "\n\n")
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

	t.Run("with an answer", func(t *testing.T) {
		t.Parallel()
		says := seconds(rows[0], "for up to ", " seconds")
		if got := longest(t, true, 5*time.Second, 5*time.Minute); got != says {
			t.Errorf("%v; the page says %v", got, says)
		}
	})
	for _, limit := range []time.Duration{5 * time.Second, time.Minute} {
		for _, allowed := range []time.Duration{0, 20 * time.Second, 5 * time.Minute} {
			t.Run("without an answer, limit "+limit.String()+", allowed "+allowed.String(), func(t *testing.T) {
				t.Parallel()
				says := max(allowed, seconds(rows[1], "allows less than ", " seconds and the time that the add-on waits for an answer")+limit)
				if got := longest(t, false, limit, allowed); got != says {
					t.Errorf("%v; the page says %v", got, says)
				}
			})
		}
	}
}
