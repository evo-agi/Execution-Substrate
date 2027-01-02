// Package activeruns decides which run a request is of, and for how long MAGS
// may work for it. The platform that runs the agents says so, and this package
// asks it by the rules of .docs/system_overview/addons.md, section 7.
package activeruns

import (
	"context"
	"crypto/sha256"
	"errors"
	"log"
	"net/netip"
	"slices"
	"sync"
	"time"

	"execution-substrate/addons/mags/runlookup"
	"execution-substrate/internal/observability"
)

const (
	// freshFor is how old an answer may be when something new starts for a
	// run.
	freshFor = 15 * time.Second
	// pause is the shortest time between two questions about one run.
	pause = time.Second
	// maxQuestions is how many questions about identities that MAGS does not
	// know one scope may cause that are open or began within the last pause,
	// and maxQuestionsPerClient how many of them one address may cause.
	maxQuestions          = 8
	maxQuestionsPerClient = 2
	// maxIdentitiesPerRun is for how many identities of one run MAGS has
	// questions at a time because of one address. The platform takes a number
	// of questions from MAGS for all runs together, and one run must not take
	// those of the others. A run has one identity, and a second one for a while
	// if its runtime renews it. What another address shows does not count for
	// the run's own, or it could keep the run out.
	maxIdentitiesPerRun = 2
	// logPause is the shortest time between two log lines about questions
	// without an answer. A run can cause such questions.
	logPause = time.Second
)

var (
	// ErrRefused says that the run may not go on: nobody calls it active, or
	// not for this scope, or its end has come.
	ErrRefused = errors.New("no active run of this scope has this run identity")
	// ErrNoAnswer says that nobody says whether the run may go on, and that
	// MAGS may not go on without an answer.
	ErrNoAnswer = errors.New("there is no answer about this run")
	// ErrTooManyQuestions refuses an identity that MAGS does not know while
	// too many others are asked about.
	ErrTooManyQuestions = errors.New("too many questions about unknown run identities")
	// ErrTooManyIdentities refuses an identity of a run while there are
	// questions about maxIdentitiesPerRun others of it from the same address.
	ErrTooManyIdentities = errors.New("too many identities of one run at the same time")
)

// Asker asks about a run (runlookup.Client).
type Asker interface {
	Ask(ctx context.Context, identity string, wait time.Duration) (runlookup.Answer, error)
}

// Scope is what the owner says about the runs of one address.
type Scope struct {
	Name string
	// MaxAnswerAge is for how long a run that was active goes on without an
	// answer.
	MaxAnswerAge time.Duration
}

// digest stands for an identity, which is a secret.
type digest [sha256.Size]byte

// Runs are the runs that MAGS knows, in memory only. Its methods can be called
// from several goroutines at once.
type Runs struct {
	asker Asker
	now   func() time.Time

	open  context.Context // ends with Close
	close context.CancelFunc
	wait  sync.WaitGroup // for every goroutine

	mu        sync.Mutex
	entries   map[digest]*entry
	asking    map[client]int // what counts for maxQuestions
	nextSweep time.Time
	nextLog   time.Time
}

// client is an address within a scope. Without the address, it stands for the
// whole scope.
type client struct {
	scope   string
	address netip.Addr
}

// New returns a Runs that knows no run.
func New(asker Asker, now func() time.Time) *Runs {
	open, cancel := context.WithCancel(context.Background())
	return &Runs{asker: asker, now: now, open: open, close: cancel, entries: map[digest]*entry{}, asking: map[client]int{}}
}

// Close gives up every question and waits for the end of each. No Use may begin
// after it.
func (r *Runs) Close() {
	r.close()
	r.wait.Wait()
}

// entry is what MAGS knows about one identity. Runs.mu guards it.
type entry struct {
	// run is the last answer that called the run active. It is empty while
	// there has been none.
	run      runlookup.Answer
	answered time.Time // when that answer came
	asked    time.Time // when the last question was sent
	// over says that the answer after it was that the run is not active, and
	// failed that there was none.
	over, failed bool

	question chan struct{} // closed at the end of the question that a request waits for
	uses     map[*Use]struct{}
	watched  bool // watch runs
	// askedFor is where the request came from that caused question, and
	// watchedFor the same for the requests that the last one of watch was sent
	// for. It is empty once watch has ended.
	askedFor   netip.Addr
	watchedFor []netip.Addr
	changed    chan struct{} // wakes watch
}

func (e *entry) known() bool { return e.run.Active }

// wake makes watch look at the entry again.
func (e *entry) wake() {
	select {
	case e.changed <- struct{}{}:
	default: // it will look already
	}
}

// worksFor reports whether the identity has a use from an address, or a question
// because of one.
func (e *entry) worksFor(address netip.Addr) bool {
	for use := range e.uses {
		if use.address == address {
			return true
		}
	}
	return e.question != nil && e.askedFor == address || slices.Contains(e.watchedFor, address)
}

// followed are the addresses of the uses for which a question waits.
func (e *entry) followed() []netip.Addr {
	var all []netip.Addr
	for use := range e.uses {
		if use.followed && !slices.Contains(all, use.address) {
			all = append(all, use.address)
		}
	}
	return all
}

// final reports whether no answer changes anything about the entry any more.
func (e *entry) final(now time.Time) bool {
	return e.known() && (e.over || !now.Before(e.run.ExpiresAt))
}

// stale reports whether something new for the run needs a question first. began
// is when the work for it began: once that has waited for a pause, an answer
// from before does not count.
func (e *entry) stale(now, began time.Time) bool {
	return !e.final(now) && now.Sub(e.asked) >= pause && (!e.known() || now.Sub(e.answered) > freshFor || now.Sub(began) >= pause)
}

// judge says whether the run may do something in scope now.
func (e *entry) judge(scope Scope, now time.Time) error {
	switch {
	case e.over || e.known() && (e.final(now) || e.run.Scope != scope.Name):
		return ErrRefused
	case !e.known() || e.failed && now.Sub(e.answered) >= scope.MaxAnswerAge:
		return ErrNoAnswer
	default:
		return nil
	}
}

// take puts an answer into the entry.
func (e *entry) take(answer runlookup.Answer, err error, now time.Time) {
	switch {
	case e.final(now):
	case err != nil:
		e.failed = true
	case !answer.Active:
		e.over = true
	case e.known() && (answer.RunID != e.run.RunID || answer.Scope != e.run.Scope):
		// An identity names one run for good.
		log.Printf("mags: the identity of %s stands for %s of scope %s now, so MAGS refuses it", e.run.RunID, answer.RunID, answer.Scope)
		e.over = true
	default:
		e.run, e.answered, e.over, e.failed = answer, now, false, false
	}
}

// Use is something that MAGS does for a run.
type Use struct {
	// Run is the run, as the platform named it.
	Run runlookup.Answer

	scope    Scope
	address  netip.Addr // where its request came from
	ctx      context.Context
	cancel   context.CancelCauseFunc
	runs     *Runs
	entry    *entry
	identity string
	began    time.Time
	followed bool // Runs.mu guards it
}

// Context ends when the run may not go on, when the context that Begin got
// ends, and with End.
func (u *Use) Context() context.Context { return u.ctx }

// Err is ErrRefused or ErrNoAnswer once the run may not go on, and nil before.
func (u *Use) Err() error {
	if cause := context.Cause(u.ctx); errors.Is(cause, ErrRefused) || errors.Is(cause, ErrNoAnswer) {
		return cause
	}
	return nil
}

// End says that MAGS is done.
func (u *Use) End() {
	u.runs.mu.Lock()
	defer u.runs.mu.Unlock()
	delete(u.entry.uses, u)
	u.cancel(nil)
}

// Follow keeps a question about the run waiting until End, so that the use ends
// as soon as the run may not go on. Call it once it is certain that the request
// came from the run itself. Whoever else has an identity of the run could
// otherwise keep questions waiting, of which the platform takes only a number.
//
// What nobody watched since Begin can have ended. So Follow first asks again when
// the last answer is too old by now, or when Begin was a pause ago, and waits
// for the answer. When such a question is open already, it waits for the answer
// of that one, however long ago the question began.
func (u *Use) Follow() {
	r, e := u.runs, u.entry
	r.mu.Lock()
	defer r.mu.Unlock()
	if now := r.now(); u.ctx.Err() == nil && e.question == nil && e.stale(now, u.began) {
		// The run is known, so no limit refuses this question.
		_ = r.ask(e, u.identity, u.scope, u.address, now)
	}
	_ = r.await(u.ctx, e)
	u.followed = true
	r.cutOff(e, r.now())
	if !e.watched {
		e.watched = true
		r.wait.Go(func() { r.watch(e, u.identity) })
	}
	e.wake()
}

// Begin finds out which run an identity stands for and whether it may do
// something in scope. address is where the request came from. What takes longer
// than a look at the run needs Use.Follow, which looks again. An error is one of
// this package, or the cause for which ctx ended.
func (r *Runs) Begin(ctx context.Context, identity string, scope Scope, address netip.Addr) (*Use, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	name := digest(sha256.Sum256([]byte(identity)))
	e := r.entries[name]
	if e == nil {
		r.sweep(now)
		e = &entry{uses: map[*Use]struct{}{}, changed: make(chan struct{}, 1)}
	}
	if e.question == nil && e.stale(now, now) {
		if !r.hasPlace(e, address) {
			return nil, ErrTooManyIdentities
		}
		if err := r.ask(e, identity, scope, address, now); err != nil {
			return nil, err
		}
		r.entries[name] = e
	}
	if err := r.await(ctx, e); err != nil {
		return nil, err
	}
	if err := e.judge(scope, r.now()); err != nil {
		return nil, err
	}
	if !r.hasPlace(e, address) {
		return nil, ErrTooManyIdentities
	}
	use := &Use{Run: e.run, scope: scope, address: address, runs: r, entry: e, identity: identity, began: r.now()}
	use.ctx, use.cancel = context.WithCancelCause(ctx)
	e.uses[use] = struct{}{}
	return use, nil
}

// await waits for the answer of the question that a request waits for, if there
// is one. It gives r.mu back while it waits. An error is the cause for which ctx
// ended meanwhile.
func (r *Runs) await(ctx context.Context, e *entry) error {
	question := e.question
	if question == nil {
		return nil
	}
	r.mu.Unlock()
	defer r.mu.Lock()
	select {
	case <-question:
	case <-ctx.Done():
	}
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	return nil
}

// hasPlace reports whether the run of the entry leaves room for questions about
// this identity of it because of an address.
func (r *Runs) hasPlace(e *entry, address netip.Addr) bool {
	if !e.known() || e.worksFor(address) {
		return true
	}
	others := 0
	for _, other := range r.entries {
		if other.known() && other.run.RunID == e.run.RunID && other.worksFor(address) {
			others++
		}
	}
	return others < maxIdentitiesPerRun
}

// ask sends a question whose answer comes at once. It goes on when the request
// that caused it is gone, because others can wait for it, and because a run
// must not get a new question by hanging up.
func (r *Runs) ask(e *entry, identity string, scope Scope, address netip.Addr, now time.Time) error {
	done := func() {}
	unknown := !e.known()
	if unknown {
		whole, one := client{scope: scope.Name}, client{scope: scope.Name, address: address}
		if r.asking[whole] >= maxQuestions || r.asking[one] >= maxQuestionsPerClient {
			return ErrTooManyQuestions
		}
		r.asking[whole]++
		r.asking[one]++
		done = func() {
			for _, c := range []client{whole, one} {
				if r.asking[c]--; r.asking[c] == 0 {
					delete(r.asking, c)
				}
			}
		}
	}
	question := make(chan struct{})
	e.question, e.asked, e.askedFor = question, now, address
	r.wait.Go(func() {
		answer, err := r.asker.Ask(r.open, identity, 0)
		r.mu.Lock()
		r.take(e, answer, err)
		e.question = nil
		close(question)
		e.wake() // it can be news for the requests in progress
		r.mu.Unlock()
		if !unknown {
			return
		}
		// Quick answers must not make room for a flood of questions.
		timer := time.NewTimer(pause - r.now().Sub(now))
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-r.open.Done():
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		done()
	})
	return nil
}

// take is entry.take, with a line in the log when there is no answer.
func (r *Runs) take(e *entry, answer runlookup.Answer, err error) {
	now := r.now()
	if err != nil && r.open.Err() == nil && !now.Before(r.nextLog) {
		r.nextLog = now.Add(logPause)
		run := "a run that MAGS does not know"
		if e.known() {
			run = e.run.RunID
		}
		log.Printf("mags: no answer about %s: %v", run, observability.LogTextError(err))
	}
	e.take(answer, err, now)
}

// watch keeps one question about a run open while a use is followed, and ends
// every use as soon as the run may not go on. A question that is open when the
// last one ends stays until its answer comes, so that the next use finds it
// there.
func (r *Runs) watch(e *entry, identity string) {
	type result struct {
		answer runlookup.Answer
		err    error
	}
	results := make(chan result, 1)
	pending := false
	for {
		r.mu.Lock()
		now := r.now()
		next := r.cutOff(e, now)
		followed := e.followed()
		if len(followed) == 0 && !pending || r.open.Err() != nil {
			e.watched, e.watchedFor = false, nil
			r.mu.Unlock()
			return
		}
		if !pending {
			if from := e.asked.Add(pause); now.Before(from) {
				next = min(next, from.Sub(now))
			} else {
				pending, e.asked, e.watchedFor = true, now, followed
				r.wait.Go(func() {
					answer, err := r.asker.Ask(r.open, identity, runlookup.MaxWait)
					results <- result{answer, err}
				})
			}
		}
		r.mu.Unlock()

		timer := time.NewTimer(next)
		select {
		case result := <-results:
			pending = false
			r.mu.Lock()
			r.take(e, result.answer, result.err)
			r.mu.Unlock()
		case <-e.changed:
		case <-timer.C:
		case <-r.open.Done():
		}
		timer.Stop()
	}
}

// cutOff ends every use of a run that may not go on. It returns the time until
// it has to look again when no answer comes.
func (r *Runs) cutOff(e *entry, now time.Time) time.Duration {
	next := time.Hour
	for use := range e.uses {
		if err := e.judge(use.scope, now); err != nil {
			delete(e.uses, use)
			use.cancel(err)
			continue
		}
		next = min(next, e.run.ExpiresAt.Sub(now))
		if e.failed {
			next = min(next, e.answered.Add(use.scope.MaxAnswerAge).Sub(now))
		}
	}
	return next
}

// sweep forgets every identity that a question would tell as much about.
func (r *Runs) sweep(now time.Time) {
	if now.Before(r.nextSweep) {
		return
	}
	r.nextSweep = now.Add(pause)
	for name, e := range r.entries {
		// An identity that no run is known for has the end of no run.
		if ended := !now.Before(e.run.ExpiresAt); ended && e.question == nil && now.Sub(e.asked) >= pause {
			delete(r.entries, name)
		}
	}
}
