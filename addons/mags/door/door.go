// Package door answers the requests of runs. It is the only thing that a run
// reaches here, and it takes the steps of
// .docs/system_overview/model_access_governance.md, section 5, in the order of
// that section.
package door

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"execution-substrate/addons/mags/activeruns"
	"execution-substrate/addons/mags/modelapi"
	"execution-substrate/addons/mags/money"
	"execution-substrate/addons/mags/runlookup"
	"execution-substrate/addons/mags/spend"
	"execution-substrate/addons/mags/vendorclient"
	"execution-substrate/addons/mags/vendorkeys"
	"execution-substrate/internal/httpx"
	"execution-substrate/internal/observability"
	"execution-substrate/internal/secretstore"
)

const (
	// maxBodyBytes is the longest body of a request.
	maxBodyBytes = 8 << 20
	// maxChecks is how many bodies MAGS checks at the same time, over all
	// runs, and never two of one run. A check needs many times the memory of
	// the body, and the run has paid nothing for it.
	maxChecks = 4
)

// limits are the times that the parts of a request may take.
type limits struct {
	body    time.Duration // to send the body, once MAGS has the ledger and has looked at the run again
	request time.Duration // from the start of the request to the end of its answer
	write   time.Duration // for the run to accept the next piece of the answer
}

// The run has as long to take a piece as the vendor has to send one.
var defaultLimits = limits{body: 60 * time.Second, request: time.Hour, write: 5 * time.Minute}

// The codes that a refusal starts with.
const (
	runIdentityRefused     = "run_identity_refused"
	runLookupUnavailable   = "run_lookup_unavailable"
	modelNotAllowed        = "model_not_allowed"
	spendLimitReached      = "spend_limit_reached"
	requestNotSupported    = "request_not_supported"
	requestTooLarge        = "request_too_large"
	tooManyRequests        = "too_many_requests"
	vendorUnreachable      = "vendor_unreachable"
	vendorKeyUnavailable   = "vendor_key_unavailable"
	spendRecordUnavailable = "spend_record_unavailable"
)

// Parts are what the doors of all scopes share.
type Parts struct {
	Runs   *activeruns.Runs
	Store  *spend.Store
	Keys   *vendorkeys.Keys
	Vendor *vendorclient.Client
	Now    func() time.Time
}

// Doors is all doors together.
type Doors struct {
	Parts
	limits limits
	checks *checks
	// open is the context of every request until Close.
	open  context.Context
	close context.CancelFunc
	// inUse is read-locked by every request.
	inUse sync.RWMutex
}

// New returns the doors, without any scope yet.
func New(parts Parts) *Doors {
	open, cancel := context.WithCancel(context.Background())
	return &Doors{Parts: parts, limits: defaultLimits, checks: newChecks(maxChecks), open: open, close: cancel}
}

// Close cuts off the requests in progress, waits for them to settle and lets no
// other begin. Their connections must be closed already.
func (d *Doors) Close() {
	d.close()
	d.inUse.Lock()
}

// Scope is what the owner lets the runs of one address do.
type Scope struct {
	Name string
	// ModelAPIs has at least one, and each once.
	ModelAPIs []Access
	// MaxRunSpend is the most that one run may spend, over all of ModelAPIs.
	MaxRunSpend money.Amount
	// MaxAnswerAge is for how long a run that was active goes on while nobody
	// says whether it still is.
	MaxAnswerAge time.Duration
}

// Access is the part of a scope for one model API.
type Access struct {
	API     modelapi.API
	KeyName string
	Models  []string
}

// Door is the door of one scope.
type Door struct {
	*Doors
	scope   Scope
	refused atomic.Int64
}

// Door returns the door of a scope.
func (d *Doors) Door(scope Scope) *Door { return &Door{Doors: d, scope: scope} }

// RefusedRunIdentities is how many requests the door has refused since MAGS
// started because it did not know that their run is active. They leave no line
// in any ledger.
func (d *Door) RefusedRunIdentities() int64 { return d.refused.Load() }

// access finds the model API that a request is for, by the closed lists. For a
// request on none of them it is the first that finds a run identity in it, so
// that the refusal comes in a form that the run understands.
func (d *Door) access(r *http.Request) Access {
	all := d.scope.ModelAPIs
	for _, fits := range []func(Access) bool{
		func(a Access) bool { _, err := a.API.OnList(r); return err == nil },
		func(a Access) bool { _, ok := a.API.Identity(r.Header); return ok },
	} {
		if at := slices.IndexFunc(all, fits); at >= 0 {
			return all[at]
		}
	}
	return all[0]
}

// refusal is an answer of MAGS itself.
type refusal struct {
	status  int
	code    string // empty for a plain HTTP error
	message string
	// noLine says that no ledger takes a line about it.
	noLine bool
}

func refuse(status int, code, format string, values ...any) *refusal {
	return &refusal{status: status, code: code, message: fmt.Sprintf(format, values...)}
}

func (f *refusal) write(w http.ResponseWriter, api modelapi.API) {
	if f.code == "" {
		http.Error(w, f.message, f.status)
		return
	}
	api.WriteError(w, f.status, f.code+": "+f.message)
}

func tookTooLong() *refusal {
	return refuse(http.StatusRequestTimeout, "", "the request took too long")
}

// refusedRun is the refusal of a request whose run may not go on, and counts
// it. err is of package activeruns.
func (d *Door) refusedRun(err error) *refusal {
	d.refused.Add(1)
	var no *refusal
	switch {
	case errors.Is(err, activeruns.ErrNoAnswer):
		no = refuse(http.StatusServiceUnavailable, runLookupUnavailable, "MAGS cannot find out now whether this run may go on; try again later")
	case errors.Is(err, activeruns.ErrTooManyQuestions):
		no = refuse(http.StatusTooManyRequests, tooManyRequests, "MAGS is already finding out about too many runs; try again in a second")
	case errors.Is(err, activeruns.ErrTooManyIdentities):
		no = refuse(http.StatusTooManyRequests, tooManyRequests, "this run uses too many run identities at the same time; use one of them")
	case errors.Is(err, spend.ErrOtherAddress):
		no = refuse(http.StatusForbidden, runIdentityRefused, "the run of this identity is known at another address; use the identity only in its own run, or start a new run")
	default:
		no = refuse(http.StatusForbidden, runIdentityRefused, "no active run of this scope has this run identity; start a new run")
	}
	no.noLine = true
	return no
}

// refusedByStore is the refusal for an error of the store. reservation is what
// the request asked for, if it came that far.
func (d *Door) refusedByStore(err error, reservation money.Amount) *refusal {
	var record *spend.RecordError
	var no *refusal
	switch {
	case errors.Is(err, spend.ErrTooManyRequests):
		return refuse(http.StatusTooManyRequests, tooManyRequests, "this run already has %d requests in progress; wait for one to end", spend.MaxConcurrentRequests)
	case errors.Is(err, spend.ErrSpendLimit):
		return refuse(http.StatusForbidden, spendLimitReached, "the most this request can cost, %s US dollars, does not fit under what is left of the run's cap; ask for less output or start a run with a higher cap", reservation)
	case errors.Is(err, spend.ErrBudgetEnded):
		return refuse(http.StatusForbidden, spendLimitReached, "the budget of this run has ended; start a new run")
	case errors.Is(err, spend.ErrExpired), errors.Is(err, spend.ErrOtherAddress):
		return d.refusedRun(err)
	case errors.As(err, &record) && record.Permanent:
		// The log of spend says so once for a damaged ledger. A run that comes
		// back with another scope has no line there.
		no = refuse(http.StatusForbidden, spendRecordUnavailable, "the spend record of this run cannot be used; start a new run")
	default:
		log.Printf("mags: %v", err)
		no = refuse(http.StatusServiceUnavailable, spendRecordUnavailable, "the spend record of this run cannot be read or written now; try again later")
	}
	no.noLine = true
	return no
}

// past is a deadline that ends a read or a write at once.
var past = time.Unix(1, 0)

// answerWriter gives the run a limited time to take each piece of an answer.
type answerWriter struct {
	http.ResponseWriter
	control *http.ResponseController
	limit   time.Duration
	// until ends every write, if it is set.
	until context.Context
}

func (w answerWriter) WriteHeader(status int) {
	w.extend()
	w.ResponseWriter.WriteHeader(status)
}

func (w answerWriter) Write(piece []byte) (int, error) {
	w.extend()
	return w.ResponseWriter.Write(piece)
}

func (w answerWriter) extend() {
	// An error means that the connection is gone, which the write reports.
	_ = w.control.SetWriteDeadline(time.Now().Add(w.limit))
	// endWith sets its deadline once, which can be just before this one.
	if w.until != nil && w.until.Err() != nil {
		_ = w.control.SetWriteDeadline(past)
	}
}

// endWith returns a writer whose writes end with ctx, the one in progress
// included, which can wait for a run that does not read. stop ends that link.
func (w answerWriter) endWith(ctx context.Context) (_ answerWriter, stop func() bool) {
	w.until = ctx
	return w, context.AfterFunc(ctx, func() { _ = w.control.SetWriteDeadline(past) })
}

func (d *Door) ServeHTTP(plain http.ResponseWriter, r *http.Request) {
	d.inUse.RLock()
	defer d.inUse.RUnlock()
	start := time.Now()
	control := http.NewResponseController(plain)
	w := answerWriter{ResponseWriter: plain, control: control, limit: d.limits.write}
	// This also bounds what the server reads of a body that MAGS refuses.
	limitBody := func() {
		if err := control.SetReadDeadline(time.Now().Add(d.limits.body)); err != nil {
			panic(fmt.Sprintf("mags: a door needs a connection with deadlines: %v", err))
		}
	}
	limitBody()
	// An older version cannot show that an answer was cut off.
	if !r.ProtoAtLeast(1, 1) {
		refuse(http.StatusHTTPVersionNotSupported, "", "use HTTP/1.1").write(w, nil)
		return
	}
	access := d.access(r)
	use, address, err := d.begin(r, access.API)
	if err != nil {
		if r.Context().Err() != nil {
			panic(http.ErrAbortHandler) // Nobody is there to answer.
		}
		d.refusedRun(err).write(w, access.API)
		return
	}
	defer use.End()

	run := use.Run
	request, err := d.Store.Begin(spend.Run{ID: run.RunID, Scope: run.Scope, ExpiresAt: run.ExpiresAt, Address: address}, d.scope.MaxRunSpend)
	if request != nil {
		defer request.Close()
	}
	ctx, cancel := context.WithDeadline(use.Context(), start.Add(d.limits.request))
	defer cancel()
	var asked spend.Asked
	var order order
	var no *refusal
	if err == nil {
		// The ledger has compared the address, so the request is the run's own.
		// It can have waited for the disk, and the run can have ended meanwhile.
		use.Follow()
		limitBody() // All this has taken a part of the time.
		// A run that may not go on must not keep MAGS waiting for its body.
		stop := context.AfterFunc(use.Context(), func() { _ = control.SetReadDeadline(past) })
		order, no = d.prepare(ctx, plain, r, run.RunID, access, &asked)
		stop()
		if cut := use.Err(); cut != nil {
			no = d.refusedRun(cut)
		}
		if no == nil {
			err = request.Reserve(asked, order.reservation)
		}
	}
	if err != nil {
		no = d.refusedByStore(err, order.reservation)
	}
	if no != nil {
		if request != nil && !no.noLine {
			request.Refuse(asked, no.status, no.code)
		}
		no.write(w, access.API)
		return
	}
	d.pass(ctx, w, use, request, order)
}

// begin finds out which run sends the request, from which address, and that it
// may go on. An error is of package activeruns, or the end of the request's
// context.
func (d *Door) begin(r *http.Request, api modelapi.API) (*activeruns.Use, netip.Addr, error) {
	identity, ok := api.Identity(r.Header)
	if !ok || runlookup.CheckIdentity(identity) != nil {
		return nil, netip.Addr{}, activeruns.ErrRefused
	}
	client, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return nil, netip.Addr{}, fmt.Errorf("%w: %w", activeruns.ErrRefused, err)
	}
	address := client.Addr().Unmap()
	use, err := d.Runs.Begin(r.Context(), identity, activeruns.Scope{Name: d.scope.Name, MaxAnswerAge: d.scope.MaxAnswerAge}, address)
	return use, address, err
}

// order is a request that may go to the vendor once its reservation is
// written.
type order struct {
	api         modelapi.API
	model       string
	price       modelapi.ModelPrice
	reservation money.Amount
	url         string
	header      http.Header // with the vendor key
	body        []byte
}

// prepare takes the steps from the request's target to the vendor key. It fills
// asked with what the ledger may hold about the request.
func (d *Door) prepare(ctx context.Context, w http.ResponseWriter, r *http.Request, runID string, access Access, asked *spend.Asked) (order, *refusal) {
	path, err := access.API.OnList(r)
	if err != nil {
		return order{}, refuse(http.StatusBadRequest, requestNotSupported, "%v", err)
	}
	asked.ModelAPI, asked.Path = access.API.Name(), path

	body, err := httpx.ReadBody(w, r, maxBodyBytes)
	asked.Bytes = int64(len(body))
	switch {
	case err == nil:
	case httpx.BodyTooLarge(err):
		return order{}, refuse(http.StatusRequestEntityTooLarge, requestTooLarge, "the body is longer than %d bytes; send a shorter one", maxBodyBytes)
	default:
		// The server closes a connection with a body that is not read whole.
		return order{}, refuse(http.StatusRequestTimeout, "", "the body did not arrive whole and in time")
	}
	// From here on the server waits for the end of the connection, without a
	// deadline, and then ends the context of the request.

	checked, no := d.check(ctx, r, runID, access.API, body)
	if no != nil {
		return order{}, no
	}
	if !slices.Contains(access.Models, checked.Model) {
		return order{}, refuse(http.StatusForbidden, modelNotAllowed, "this run may not use the model it asked for; use one of %q", access.Models)
	}
	asked.Model = checked.Model
	price, err := access.API.PriceOf(checked.Model, d.Now())
	if err != nil {
		log.Printf("mags: %v", err)
		return order{}, refuse(http.StatusForbidden, modelNotAllowed, "the model %s has no current price; use another model", checked.Model)
	}
	if checked.MaxOutputTokens > price.MaxOutputTokens {
		return order{}, refuse(http.StatusBadRequest, requestNotSupported, "the request asks for more than %d tokens of output, the most that %s can write; ask for less", price.MaxOutputTokens, checked.Model)
	}

	key, err := d.Keys.Read(ctx, vendorkeys.Use{API: access.API, Name: access.KeyName})
	switch {
	case err == nil:
	case ctx.Err() != nil:
		return order{}, tookTooLong()
	case errors.Is(err, secretstore.ErrUnavailable):
		log.Printf("mags: the vendor key %q cannot be read now: %v", access.KeyName, err)
		return order{}, refuse(http.StatusServiceUnavailable, vendorKeyUnavailable, "MAGS cannot read the vendor key %s now; try again later", access.KeyName)
	default:
		log.Printf("mags: the vendor key %q cannot be used: %v", access.KeyName, err)
		return order{}, refuse(http.StatusForbidden, vendorKeyUnavailable, "MAGS has no vendor key %s that it can use; ask the owner to store one", access.KeyName)
	}
	header := checked.Header.Clone()
	access.API.SetKey(header, key)
	return order{
		api: access.API, model: checked.Model, price: price, url: checked.URL, header: header, body: body,
		reservation: price.Reservation(checked.TextBytes, checked.Tools, checked.MaxOutputTokens),
	}, nil
}

// check holds a request to the closed list as soon as there is a place for a
// check of its run.
func (d *Door) check(ctx context.Context, r *http.Request, runID string, api modelapi.API, body []byte) (modelapi.Request, *refusal) {
	end, ok := d.checks.begin(ctx, runID)
	if !ok {
		return modelapi.Request{}, tookTooLong()
	}
	defer end()
	checked, err := api.Check(r, body)
	if err != nil {
		return modelapi.Request{}, refuse(http.StatusBadRequest, requestNotSupported, "%v; send only what the closed list holds", err)
	}
	return checked, nil
}

// pass sends the order to the vendor, passes the answer back as it arrives
// and settles the cost. The full reservation is charged unless something here
// says otherwise.
func (d *Door) pass(ctx context.Context, w answerWriter, use *activeruns.Use, request *spend.Request, order order) {
	outcome := spend.Outcome{Charge: order.reservation}
	var meter modelapi.Meter // of an answer that can say what it costs
	whole := false           // the vendor ended its answer, and it did not break off
	settled := false
	settle := func() {
		if settled {
			return
		}
		settled = true
		if meter != nil {
			price(&outcome, order, meter.Reading(), whole, use.Run.RunID)
		}
		request.End(outcome)
	}
	defer settle()

	answer, err := d.Vendor.Post(ctx, order.url, order.header, order.body)
	if err != nil {
		var notSent *vendorclient.NotSentError
		if errors.As(err, &notSent) {
			outcome.Charge = 0
		}
		if use.Context().Err() != nil {
			// The run hung up, or may not go on. There is no status then.
			panic(http.ErrAbortHandler)
		}
		log.Printf("mags: request to %s: %v", order.api.Name(), observability.LogTextError(err))
		outcome.Status, outcome.Refusal = http.StatusBadGateway, vendorUnreachable
		settle()
		refuse(http.StatusBadGateway, vendorUnreachable, "the vendor could not be reached or gave no answer in time; try again later").write(w, order.api)
		return
	}
	defer answer.Body.Close()
	outcome.VendorRequestID = order.api.RequestID(answer.Header)
	if encoding := answer.Header.Get("Content-Encoding"); answer.StatusCode < http.StatusOK || (encoding != "" && encoding != "identity") {
		log.Printf("mags: %s answered with status %d and with a content encoding: %v; MAGS cannot pass that on", order.api.Name(), answer.StatusCode, encoding != "")
		outcome.Status, outcome.Refusal = http.StatusBadGateway, vendorUnreachable
		settle()
		refuse(http.StatusBadGateway, vendorUnreachable, "the vendor gave an answer that MAGS cannot read; try again later").write(w, order.api)
		return
	}
	w, stop := w.endWith(ctx)
	defer stop()
	outcome.Status = answer.StatusCode
	for name, values := range order.api.AnswerHeader(answer.Header) {
		w.Header()[name] = values
	}
	w.WriteHeader(answer.StatusCode)

	if answer.StatusCode == http.StatusOK {
		meter = order.api.NewMeter(order.model)
	}
	piece := make([]byte, 32<<10)
	var held []byte // what the run has not seen yet
	for {
		n, err := answer.Body.Read(piece)
		outcome.Bytes += int64(n)
		held = append(held, piece[:n]...)
		if meter != nil {
			_, _ = meter.Write(piece[:n])
		}
		switch {
		case err != nil:
			// The cost is settled before the run sees the end of the answer,
			// so the money is back when it asks again.
			whole = err == io.EOF
			settle()
		case meter != nil && meter.AtEnd():
			// More can follow, and then the counts do not stand. A byte more
			// ends this wait.
			continue
		}
		if len(held) > 0 {
			_, writeErr := w.Write(held)
			if writeErr == nil {
				writeErr = w.control.Flush()
			}
			if writeErr != nil {
				err = writeErr
			}
			held = held[:0]
		}
		if err == io.EOF {
			return
		}
		if err != nil {
			log.Printf("mags: an answer of %s did not pass whole: %v", order.api.Name(), err)
			// The run must not take a part of the answer for all of it. This
			// drops its connection.
			panic(http.ErrAbortHandler)
		}
	}
}

// price puts what an answer says about its cost into the outcome, which holds
// the full reservation as the charge. whole says that the vendor ended the
// answer there.
func price(outcome *spend.Outcome, order order, reading modelapi.Reading, whole bool, runID string) {
	if !whole {
		reading.Complete = false
		reading.Unclear = cmp.Or(reading.Unclear, "the answer broke off")
	}
	outcome.VendorModel = reading.VendorModel
	cost := order.price.Charge(reading.Tokens)
	// The counts of an answer that broke off are not its last ones. They go
	// into the ledger only when the charge comes from them.
	if reading.Complete || cost > order.reservation {
		outcome.Tokens = &reading.Tokens
	}
	if reading.Unclear != "" {
		log.Printf("mags: a request of %s costs at least its reservation: %s", runID, reading.Unclear)
	}
	switch {
	case reading.UnknownPrice != "":
		outcome.Charge = max(cost, order.reservation)
		outcome.EndsBudget = "unknown price: " + reading.UnknownPrice
	case cost > order.reservation:
		outcome.Charge = cost
		outcome.EndsBudget = "charge above reservation"
	case reading.Unclear == "":
		outcome.Charge = cost
	}
	if outcome.EndsBudget != "" {
		log.Printf("mags: the budget of %s ends: %s", runID, outcome.EndsBudget)
	}
}
