package spend

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"

	"execution-substrate/addons/mags/money"
)

// sumOf reads a ledger on its own, without the code under test, and checks after
// every line that the charges and the open reservations stay within the cap. over
// says that a charge above its reservation is part of the history.
func sumOf(t *testing.T, text string, most money.Amount, over bool) (spent, open money.Amount, ended bool) {
	t.Helper()
	reserved := map[int]money.Amount{}
	closed := map[int]bool{}
	parse := func(s string) money.Amount {
		var whole, part int64
		if _, err := fmt.Sscanf(s, "%d.%09d", &whole, &part); err != nil {
			t.Fatalf("amount %q: %v", s, err)
		}
		return money.Amount(whole*1_000_000_000 + part)
	}
	for number, raw := range strings.Split(strings.TrimSpace(text), "\n") {
		if number == 0 {
			continue
		}
		var l struct {
			Event    string `json:"event"`
			Request  int    `json:"request"`
			Reserved string `json:"reserved_usd"`
			Charged  string `json:"charged_usd"`
			Ends     string `json:"ends_budget"`
		}
		if err := json.Unmarshal([]byte(raw), &l); err != nil {
			t.Fatal(err)
		}
		switch l.Event {
		case "reserved":
			if _, twice := reserved[l.Request]; twice || closed[l.Request] {
				t.Fatalf("request %d is reserved twice", l.Request)
			}
			if ended {
				t.Fatalf("request %d is reserved after the budget ended", l.Request)
			}
			reserved[l.Request] = parse(l.Reserved)
			open += parse(l.Reserved)
		case "ended":
			if closed[l.Request] {
				t.Fatalf("request %d is charged twice", l.Request)
			}
			was, ok := reserved[l.Request]
			if !ok {
				t.Fatalf("request %d ends without a reservation", l.Request)
			}
			delete(reserved, l.Request)
			closed[l.Request] = true
			open -= was
			spent += parse(l.Charged)
			ended = ended || l.Ends != ""
		}
		if !over && spent+open > most {
			t.Fatalf("line %d: %v spent and %v reserved pass the cap %v", number+1, spent, open, most)
		}
	}
	return spent, open, ended
}

// Random histories of one run next to a model of its budget: reservations, ends,
// refusals, restarts, crashes, and a disk that fails for a while. A request that
// is open at a restart or a crash ends the budget. The seeds are fixed, so a
// history that fails fails again.
func TestRandomHistoriesKeepTheCap(t *testing.T) {
	const histories, steps = 150, 80
	var granted, refusedByCap, restarts, crashes, outages, endedBudgets, unrecorded int
	for seed := range uint64(histories) {
		rng := rand.New(rand.NewPCG(seed, 7))
		f := newFixture(t)
		type sent struct {
			request *Request
			amount  money.Amount
		}
		var open []sent
		var spent money.Amount
		ended, over := false, false
		committed := func() money.Amount {
			sum := spent
			for _, s := range open {
				sum += s.amount
			}
			return sum
		}
		// stop is what a stop leaves. Before most of them every request ends, or
		// no history would go on for long.
		stop := func() {
			keep := rng.IntN(8) == 0
			for _, s := range open {
				if keep {
					ended = true
				} else {
					s.request.End(Outcome{Status: 200, Charge: s.amount})
				}
				s.request.Close()
				spent += s.amount
			}
			if keep && len(open) > 0 {
				unrecorded++
			}
			open = nil
		}
		for step := range steps {
			switch pick := rng.IntN(20); {
			case pick < 10 && len(open) < MaxConcurrentRequests:
				amount := money.Amount(rng.Int64N(int64(budget) / 3))
				request, err := f.store.Begin(f.run, budget)
				if ended {
					if !errors.Is(err, ErrBudgetEnded) {
						t.Fatalf("seed %d step %d: an ended budget gives %v", seed, step, err)
					}
					if request != nil {
						request.Close()
					}
					continue
				}
				if err != nil {
					t.Fatalf("seed %d step %d: Begin = %v", seed, step, err)
				}
				err = request.Reserve(asked, amount)
				fits := amount <= budget-committed()
				switch {
				case fits && err == nil:
					granted++
					open = append(open, sent{request, amount})
				case !fits && errors.Is(err, ErrSpendLimit):
					refusedByCap++
					request.Refuse(asked, 403, "spend_limit_reached")
					request.Close()
				default:
					t.Fatalf("seed %d step %d: Reserve(%v) with %v committed = %v", seed, step, amount, committed(), err)
				}
			case pick < 16 && len(open) > 0:
				at := rng.IntN(len(open))
				one := open[at]
				outcome := Outcome{Status: 200, Charge: money.Amount(rng.Int64N(int64(one.amount) + 1))}
				if rng.IntN(25) == 0 {
					outcome.Charge, outcome.EndsBudget = one.amount+1, "charge above reservation"
					ended, over = true, true
					endedBudgets++
				}
				var repair func()
				if rng.IntN(4) == 0 && f.store.runs[runID] != nil && f.store.runs[runID].ledger != nil {
					outages++
					repair = f.breakDisk()
				}
				one.request.End(outcome)
				one.request.Close()
				if repair != nil {
					repair()
				}
				open = append(open[:at], open[at+1:]...)
				spent += outcome.Charge
			case pick == 16:
				restarts++
				stop()
				f.restart()
			case pick == 17:
				// A crash: nothing is settled, the lock goes with the process.
				// Ends are on disk unless the disk failed, so settle the model's
				// view first by one more request.
				if request, _ := f.store.Begin(f.run, budget); request != nil {
					request.Close()
				}
				crashes++
				stop()
				f.crash()
			}
		}
		if request, _ := f.store.Begin(f.run, budget); request != nil {
			request.Close()
		}
		gotSpent, gotOpen, gotEnded := sumOf(t, f.ledger(), budget, over)
		if gotSpent != spent || gotSpent+gotOpen != committed() || gotEnded != ended {
			t.Fatalf("seed %d: the ledger says %v spent, %v open, ended %v; the model %v, %v, %v", seed, gotSpent, gotOpen, gotEnded, spent, committed()-spent, ended)
		}
		stop()
		f.restart()
		request, err := f.store.Begin(f.run, budget)
		if ended != errors.Is(err, ErrBudgetEnded) {
			t.Fatalf("seed %d: after the last restart Begin = %v, ended %v", seed, err, ended)
		}
		if !ended {
			left := budget - committed()
			if err := request.Reserve(asked, left+1); !errors.Is(err, ErrSpendLimit) {
				t.Fatalf("seed %d: one more than what is left: %v", seed, err)
			}
			if err := request.Reserve(asked, left); err != nil {
				t.Fatalf("seed %d: all that is left: %v", seed, err)
			}
		}
	}
	t.Logf("%d histories: %d granted, %d refused by the cap, %d restarts, %d crashes, %d outages, %d budgets ended by an answer and %d by a stop", histories, granted, refusedByCap, restarts, crashes, outages, endedBudgets, unrecorded)
	if granted == 0 || refusedByCap == 0 || restarts == 0 || crashes == 0 || outages == 0 || endedBudgets == 0 || unrecorded == 0 {
		t.Error("a kind of step never happened")
	}
}

// Many requests of one run at once: every line of the ledger keeps the cap, and
// every grant has exactly one reservation and one end.
func TestParallelRequestsKeepTheCap(t *testing.T) {
	f := newFixture(t)
	var mu sync.Mutex
	granted, charged := 0, money.Amount(0)
	var wait sync.WaitGroup
	for worker := range 8 {
		wait.Go(func() {
			rng := rand.New(rand.NewPCG(uint64(worker), 11))
			for range 120 {
				request, err := f.store.Begin(f.run, budget)
				if err != nil {
					t.Errorf("Begin = %v", err)
					return
				}
				amount := money.Amount(rng.Int64N(int64(budget) / 4))
				if err := request.Reserve(asked, amount); err == nil {
					charge := amount / 50
					request.End(Outcome{Status: 200, Charge: charge})
					mu.Lock()
					granted++
					charged += charge
					mu.Unlock()
				} else if !errors.Is(err, ErrSpendLimit) {
					t.Errorf("Reserve = %v", err)
				}
				request.Close()
			}
		})
	}
	wait.Wait()
	spent, open, _ := sumOf(t, f.ledger(), budget, false)
	if spent != charged || open != 0 || strings.Count(f.ledger(), `"event":"reserved"`) != granted {
		t.Errorf("the ledger says %v spent and %v open for %d grants; want %v and 0", spent, open, granted, charged)
	}
	t.Logf("%d grants, %v spent of %v", granted, spent, budget)
}
