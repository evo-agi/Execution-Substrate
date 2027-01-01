package spend

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"net/netip"
	"os"
	"slices"
	"sync"
	"syscall"
	"time"

	"execution-substrate/addons/mags/durable"
	"execution-substrate/addons/mags/modelapi"
	"execution-substrate/addons/mags/money"
)

// run is one run with a budget. Its account always comes from its ledger:
// after a write that failed, MAGS reads the ledger again, as after a restart.
// Only the ends that are not in the ledger yet stay in memory.
type run struct {
	Run
	store *Store

	mu        sync.Mutex
	forgotten bool     // the store has dropped this run
	seen      bool     // there has been a ledger since MAGS started
	ledger    *os.File // nil until it is read, and again after a failed write
	account   *account
	damage    *RecordError // why the ledger can never be used again
	ends      []line       // ends of requests that are not in the ledger yet
	failures  int          // requests that MAGS refused because of the ledger
	active    int          // requests begun and not closed
	stranger  bool         // a request came from another address
}

func (r *run) closeLedger() {
	_ = r.ledger.Close() // When there is none, this does nothing.
	r.ledger = nil
}

// load makes the account current: it reads the ledger unless it is open, and
// it writes the ends that are not there yet. So nothing is decided on without
// them, however long the disk has failed.
func (r *run) load() error {
	if err := r.open(); err != nil {
		return err
	}
	for ; len(r.ends) > 0; r.ends = r.ends[1:] {
		// A write that failed can still have put the whole line there.
		if _, open := r.account.open[r.ends[0].Request]; !open {
			continue
		}
		if err := r.write(r.ends[0]); err != nil {
			return err
		}
	}
	return nil
}

// settle writes the ends that are not in the ledger yet. It reports whether
// none is left to write later.
func (r *run) settle() bool {
	if len(r.ends) == 0 {
		return true
	}
	if err := r.load(); err != nil {
		log.Printf("mags: the end of %d request(s) is not in the ledger: %v", len(r.ends), err)
	}
	if r.damage != nil {
		r.ends = nil
	}
	return len(r.ends) == 0
}

// open reads the ledger unless it is open. It writes no end.
func (r *run) open() error {
	switch {
	case r.damage != nil:
		return r.damage
	case r.ledger == nil:
		return r.read()
	default:
		return nil
	}
}

// read opens the ledger and adds it up. It puts the lines that count into a
// new file first, so that what MAGS decides on is on disk, whatever an earlier
// failed write left behind. Without a ledger, this is the first request of the
// run, and its ledger begins.
func (r *run) read() error {
	path := r.store.ledgerPath(r.ID)
	content, err := readFile(path, MaxLedgerBytes+MaxLineBytes)
	if errors.Is(err, fs.ErrNotExist) {
		if r.seen {
			return r.damaged(errors.New("it is missing"))
		}
		if err := r.store.beginLedger(r.Run); err != nil {
			return &RecordError{err: fmt.Errorf("begin the ledger of %s: %w", r.ID, err)}
		}
		content, err = readFile(path, MaxLedgerBytes+MaxLineBytes)
	}
	if errors.Is(err, errForeignFile) {
		return r.damaged(err)
	}
	if err != nil {
		return &RecordError{err: fmt.Errorf("read the ledger of %s: %w", r.ID, err)}
	}
	r.seen = true
	sums, whole, err := readLedger(content, r.ID, r.Scope)
	if err != nil {
		return r.damaged(err)
	}
	if err := durable.ReplaceFile(path, whole); err != nil {
		return &RecordError{err: fmt.Errorf("write the ledger of %s: %w", r.ID, err)}
	}
	ledger, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return &RecordError{err: fmt.Errorf("open the ledger of %s: %w", r.ID, err)}
	}
	if r.account == nil && len(sums.open) > 0 {
		log.Printf("mags: the budget of %s ends: the end of %d request(s) is not in the ledger", r.ID, len(sums.open))
		r.ends = unrecordedEnds(sums)
	}
	r.ledger, r.account = ledger, sums
	return nil
}

// unrecordedEnds are the ends of the requests that were open when an earlier
// MAGS stopped. Nobody knows whether the answer would have ended the budget, so
// each of them does.
func unrecordedEnds(sums *account) []line {
	var ends []line
	for _, number := range slices.Sorted(maps.Keys(sums.open)) {
		reserved := sums.open[number]
		ends = append(ends, line{Event: eventEnded, Request: number, ChargedUSD: &reserved, EndsBudget: "end not recorded"})
	}
	return ends
}

// failed counts a request that MAGS refuses because it cannot read or write the
// ledger now. While the disk fails, nobody can keep MAGS at that forever: after
// MaxRequests of them it gives the ledger up. That is no end of the budget, and
// the run does not hear that it is.
func (r *run) failed(err error) error {
	if r.failures++; r.failures >= MaxRequests && r.damage == nil {
		_ = r.damaged(fmt.Errorf("MAGS could not read or write it %d times", MaxRequests))
	}
	return err
}

func (r *run) damaged(reason error) error {
	r.damage = &RecordError{Permanent: true, err: fmt.Errorf("the ledger of %s is damaged: %w", r.ID, reason)}
	log.Printf("mags: %v", r.damage)
	return r.damage
}

// write puts one line on disk and then into the account.
func (r *run) write(l line) error {
	encoded, err := encodeLine(l)
	if err != nil {
		return err
	}
	if _, err = r.ledger.Write(encoded); err == nil {
		err = r.store.sync(r.ledger)
	}
	if err != nil {
		r.closeLedger()
		return &RecordError{err: fmt.Errorf("write the ledger of %s: %w", r.ID, err)}
	}
	return r.account.apply(l)
}

func (r *run) begin(from netip.Addr, most money.Amount) (*Request, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.forgotten {
		return nil, ErrExpired
	}
	// Whose request it is comes before every count. Otherwise another run that
	// has the identity of this one could use up its requests. This one would
	// then hear that its budget has ended, and no log would name the addresses.
	// It also comes before the ends of an earlier MAGS, which are the run's own.
	if r.account == nil {
		if err := r.open(); err != nil {
			return nil, r.failed(err)
		}
	}
	if r.account.address != from {
		if !r.stranger {
			r.stranger = true
			log.Printf("mags: the identity of %s came from %s, but the run is at %s, so MAGS refuses it there", r.ID, from, r.account.address)
		}
		return nil, ErrOtherAddress
	}
	if err := r.load(); err != nil {
		return nil, r.failed(err)
	}
	if r.account.full() {
		return nil, ErrBudgetEnded
	}
	r.active++
	request := &Request{run: r, most: most, start: r.store.now()}
	switch {
	case r.account.ended:
		return request, ErrBudgetEnded
	case r.active > MaxConcurrentRequests:
		return request, ErrTooManyRequests
	default:
		return request, nil
	}
}

// Request is one request of a run, from its begin to its last line.
type Request struct {
	run    *run
	most   money.Amount // the budget of the run
	start  time.Time
	number int // its number in the ledger, once it has a reservation there
	closed bool
}

// Close ends the request for the count of requests at the same time.
func (q *Request) Close() {
	q.run.mu.Lock()
	defer q.run.mu.Unlock()
	if !q.closed {
		q.closed = true
		q.run.active--
	}
}

// Asked is what a request asked for. Each value is set only when the closed
// list, or the scope, holds it.
type Asked struct {
	ModelAPI string
	Path     string
	Model    string
	Bytes    int64 // of the request's body
}

func (q *Request) firstLine(event string, asked Asked) line {
	return line{
		Event: event, Request: q.run.account.requests + 1,
		StartedAt: formatTime(q.start),
		ModelAPI:  asked.ModelAPI, Path: asked.Path, Model: asked.Model, RequestBytes: &asked.Bytes,
	}
}

func (q *Request) duration() *int64 {
	elapsed := max(q.run.store.now().Sub(q.start), 0).Milliseconds()
	return &elapsed
}

// Refuse records a request that MAGS refused before it reserved anything. The
// refusal stands when the line cannot be written; the log then says so.
func (q *Request) Refuse(asked Asked, status int, refusal string) {
	r := q.run
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.load(); err != nil {
		log.Printf("mags: a refused request leaves no line: %v", err)
		return
	}
	if r.account.full() {
		return // Others took the last lines since this request began.
	}
	refused := q.firstLine(eventRefused, asked)
	refused.DurationMS, refused.Status, refused.Refusal = q.duration(), status, refusal
	if err := r.write(refused); err != nil {
		log.Printf("mags: a refused request leaves no line: %v", err)
	}
}

// Reserve takes the most that the request can cost out of the run's cap. When
// it returns nil, the reservation is on disk and the request may go out.
func (q *Request) Reserve(asked Asked, amount money.Amount) error {
	r := q.run
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.load(); err != nil {
		return r.failed(err)
	}
	if r.account.ended || r.account.full() {
		return ErrBudgetEnded
	}
	if amount > q.most-r.account.committed() {
		return ErrSpendLimit
	}
	reserved := q.firstLine(eventReserved, asked)
	reserved.ReservedUSD = &amount
	if err := r.write(reserved); err != nil {
		return r.failed(err)
	}
	q.number = reserved.Request
	return nil
}

// Outcome is how a request with a reservation ended.
type Outcome struct {
	Status          int
	Refusal         string // MAGS's own code, when the answer was MAGS's
	Bytes           int64  // of the vendor's answer
	VendorModel     string
	VendorRequestID string
	// Tokens are the vendor's counts, or nil when they are missing.
	Tokens *modelapi.TokenCounts
	Charge money.Amount
	// EndsBudget is the reason for which the run gets no further request, or
	// empty.
	EndsBudget string
}

// End replaces the reservation by the charge. When the line cannot be written
// now, MAGS writes it before it decides anything else about the run. If it gets
// lost before that, the budget ends with the next start (unrecordedEnds).
func (q *Request) End(outcome Outcome) {
	r := q.run
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ends = append(r.ends, line{
		Event: eventEnded, Request: q.number,
		DurationMS: q.duration(), Status: outcome.Status, Refusal: outcome.Refusal, ResponseBytes: &outcome.Bytes,
		Vendor: recordableVendor(outcome.VendorModel, outcome.VendorRequestID),
		Tokens: outcome.Tokens, ChargedUSD: &outcome.Charge, EndsBudget: outcome.EndsBudget,
	})
	r.settle()
}
