// Package door answers the requests of runs. It is the only thing that a run
// on a lane reaches, and it takes the steps of
// .docs/system_overview/egress_lanes.md, section 8, in the order of that
// section.
package door

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"execution-substrate/internal/httpx"
	"execution-substrate/addons/mags/anthropicmessages"
	"execution-substrate/addons/mags/modelapi"
	"execution-substrate/addons/mags/money"
	"execution-substrate/addons/mags/spend"
	"execution-substrate/addons/mags/vendorclient"
	"execution-substrate/addons/mags/vendorkeys"
)

const (
	// maxBodyBytes is the longest body of a request.
	maxBodyBytes = 8 << 20
	// maxChecks is how many bodies MAGS checks at the same time, over all
	// runs. A check needs many times the memory of the body.
	maxChecks = 4
)

// limits are the times that the parts of a request may take.
type limits struct {
	body    time.Duration // to send the body, from the start of the request
	request time.Duration // from the start of the request to the end of its answer
	write   time.Duration // for the run to accept the next piece of the answer
}

// The run has as long to take a piece as the vendor has to send one.
var defaultLimits = limits{body: 60 * time.Second, request: time.Hour, write: 5 * time.Minute}

// The codes that a refusal starts with.
const (
	runTokenRefused        = "run_token_refused"
	modelNotAllowed        = "model_not_allowed"
	spendLimitReached      = "spend_limit_reached"
	requestNotSupported    = "request_not_supported"
	requestTooLarge        = "request_too_large"
	tooManyRequests        = "too_many_requests"
	vendorUnreachable      = "vendor_unreachable"
	vendorKeyUnavailable   = "vendor_key_unavailable"
	spendRecordUnavailable = "spend_record_unavailable"
)

// Doors is what the doors of all lanes share.
type Doors struct {
	store  *spend.Store
	keys   *vendorkeys.Store
	vendor *vendorclient.Client
	now    func() time.Time
	limits limits
	checks chan struct{}
	// open is the context of every request until Close.
	open  context.Context
	close context.CancelFunc
	// inUse is read-locked by every request.
	inUse sync.RWMutex
}

// Close cuts off the requests in progress, waits for them to settle and lets no
// other begin. Their connections must be closed already.
func (d *Doors) Close() {
	d.close()
	d.inUse.Lock()
}

// New returns the doors to one vendor client.
func New(store *spend.Store, keys *vendorkeys.Store, client *vendorclient.Client, now func() time.Time) *Doors {
	open, cancel := context.WithCancel(context.Background())
	return &Doors{
		store: store, keys: keys, vendor: client, now: now, limits: defaultLimits, checks: make(chan struct{}, maxChecks),
		open: open, close: cancel,
	}
}

// Door is the door of one lane.
type Door struct {
	*Doors
	lane          string
	refusedTokens atomic.Int64
}

// Lane returns the door of a lane.
func (d *Doors) Lane(name string) *Door { return &Door{Doors: d, lane: name} }

// RefusedTokens is how many requests the door has refused for their run token
// since MAGS started. They leave no line in any ledger.
func (d *Door) RefusedTokens() int64 { return d.refusedTokens.Load() }

// refusal is an answer of MAGS itself.
type refusal struct {
	status  int
	code    string // empty for a plain HTTP error
	message string
	// noLine says that the ledger of the run takes no line about it.
	noLine bool
}

func refuse(status int, code, format string, values ...any) *refusal {
	return &refusal{status: status, code: code, message: fmt.Sprintf(format, values...)}
}

func (f *refusal) write(w http.ResponseWriter) {
	if f.code == "" {
		http.Error(w, f.message, f.status)
		return
	}
	anthropicmessages.WriteError(w, f.status, f.code+": "+f.message)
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
	case errors.Is(err, spend.ErrRunToken):
		d.refusedTokens.Add(1)
		no = refuse(http.StatusForbidden, runTokenRefused, "no allowance in force on this lane has this run token; start a new run")
	case errors.As(err, &record) && record.Permanent:
		// spend has logged it, once.
		no = refuse(http.StatusForbidden, spendRecordUnavailable, "the spend record of this run is damaged; start a new run")
	default:
		log.Printf("mags: %v", err)
		no = refuse(http.StatusServiceUnavailable, spendRecordUnavailable, "the spend record of this run cannot be read or written now; try again later")
	}
	no.noLine = true
	return no
}

// answerWriter gives the run a limited time to take each piece of an answer.
type answerWriter struct {
	http.ResponseWriter
	control *http.ResponseController
	limit   time.Duration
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
}

func (d *Door) ServeHTTP(plain http.ResponseWriter, r *http.Request) {
	d.inUse.RLock()
	defer d.inUse.RUnlock()
	control := http.NewResponseController(plain)
	w := answerWriter{ResponseWriter: plain, control: control, limit: d.limits.write}
	// This also bounds what the server reads of a body that MAGS refuses.
	if err := control.SetReadDeadline(time.Now().Add(d.limits.body)); err != nil {
		panic(fmt.Sprintf("mags: a door needs a connection with deadlines: %v", err))
	}
	// An older version cannot show that an answer was cut off.
	if !r.ProtoAtLeast(1, 1) {
		refuse(http.StatusHTTPVersionNotSupported, "", "use HTTP/1.1").write(w)
		return
	}
	token, _ := anthropicmessages.RunToken(r.Header)
	request, err := d.store.Begin(token, d.lane)
	if request != nil {
		defer request.Close()
	}
	ctx := r.Context()
	var asked spend.Asked
	var order order
	var no *refusal
	if err == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, min(d.limits.request, request.EndsAt().Sub(request.Start())))
		defer cancel()
		if order, no = d.prepare(ctx, plain, r, request, &asked); no == nil {
			err = request.Reserve(asked, order.reservation)
		}
	}
	if err != nil {
		no = d.refusedByStore(err, order.reservation)
	}
	if no != nil {
		if !no.noLine {
			request.Refuse(asked, no.status, no.code)
		}
		no.write(w)
		return
	}
	d.pass(ctx, w, r, request, order)
}

// order is a request that may go to the vendor once its reservation is
// written.
type order struct {
	model       string
	price       modelapi.ModelPrice
	reservation money.Amount
	header      http.Header // with the vendor key
	body        []byte
}

// prepare takes the steps from the request's target to its price. It fills
// asked with what the ledger may hold about the request.
func (d *Door) prepare(ctx context.Context, w http.ResponseWriter, r *http.Request, request *spend.Request, asked *spend.Asked) (order, *refusal) {
	if err := anthropicmessages.OnList(r); err != nil {
		return order{}, refuse(http.StatusBadRequest, requestNotSupported, "%v", err)
	}
	asked.ModelAPI, asked.Path = anthropicmessages.API, anthropicmessages.Path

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

	select {
	case d.checks <- struct{}{}:
	case <-ctx.Done():
		return order{}, refuse(http.StatusRequestTimeout, "", "the request took too long")
	}
	checked, err := anthropicmessages.Check(r, body)
	<-d.checks
	if err != nil {
		return order{}, refuse(http.StatusBadRequest, requestNotSupported, "%v; send only what the closed list holds", err)
	}

	access, _ := request.Access().To(anthropicmessages.API)
	if !slices.Contains(access.Models, checked.Model) {
		return order{}, refuse(http.StatusForbidden, modelNotAllowed, "this run may not use the model it asked for; use one of %q", access.Models)
	}
	asked.Model = checked.Model
	price, err := modelapi.PriceOf(anthropicmessages.API, checked.Model, d.now())
	if err != nil {
		log.Printf("mags: %v", err)
		return order{}, refuse(http.StatusForbidden, modelNotAllowed, "the model %s has no current price; use another model", checked.Model)
	}
	if checked.MaxOutputTokens > price.MaxOutputTokens {
		return order{}, refuse(http.StatusBadRequest, requestNotSupported, "max_tokens is above %d, the most that %s can write; ask for less", price.MaxOutputTokens, checked.Model)
	}
	key, err := d.keys.Read(anthropicmessages.API, access.KeyName)
	if err != nil {
		log.Printf("mags: the vendor key %s/%s is unavailable: %v", anthropicmessages.API, access.KeyName, err)
		return order{}, refuse(http.StatusForbidden, vendorKeyUnavailable, "MAGS cannot use the vendor key %s; import it again", access.KeyName)
	}
	return order{
		model: checked.Model, price: price, body: body,
		reservation: price.Reservation(checked.TextBytes, checked.Tools, checked.MaxOutputTokens),
		header:      anthropicmessages.WithVendorKey(checked.Header, key),
	}, nil
}

// pass sends the order to the vendor, passes the answer back as it arrives
// and settles the cost. The full reservation is charged unless something here
// says otherwise.
func (d *Door) pass(ctx context.Context, w answerWriter, r *http.Request, request *spend.Request, order order) {
	outcome := spend.Outcome{Charge: order.reservation}
	var meter *anthropicmessages.Meter // of an answer that can say what it costs
	settled := false
	settle := func() {
		if settled {
			return
		}
		settled = true
		if meter != nil {
			price(&outcome, order, meter.Reading(), request.RunID())
		}
		request.End(outcome)
	}
	defer settle()

	answer, err := d.vendor.Post(ctx, anthropicmessages.VendorURL, order.header, order.body)
	if err != nil {
		var notSent *vendorclient.NotSentError
		if errors.As(err, &notSent) {
			outcome.Charge = 0
		}
		if r.Context().Err() != nil {
			// The run hung up, so there is no status and nobody to answer.
			panic(http.ErrAbortHandler)
		}
		log.Printf("mags: request to %s: %v", anthropicmessages.API, err)
		outcome.Status, outcome.Refusal = http.StatusBadGateway, vendorUnreachable
		settle()
		refuse(http.StatusBadGateway, vendorUnreachable, "the vendor could not be reached or gave no answer in time; try again later").write(w)
		return
	}
	defer answer.Body.Close()
	outcome.VendorRequestID = answer.Header.Get("request-id")
	if encoding := answer.Header.Get("Content-Encoding"); answer.StatusCode < http.StatusOK || (encoding != "" && encoding != "identity") {
		log.Printf("mags: %s answered with status %d and content encoding %q, which MAGS cannot pass on", anthropicmessages.API, answer.StatusCode, encoding)
		outcome.Status, outcome.Refusal = http.StatusBadGateway, vendorUnreachable
		settle()
		refuse(http.StatusBadGateway, vendorUnreachable, "the vendor gave an answer that MAGS cannot read; try again later").write(w)
		return
	}
	outcome.Status = answer.StatusCode
	for name, values := range anthropicmessages.AnswerHeader(answer.Header) {
		w.Header()[name] = values
	}
	w.WriteHeader(answer.StatusCode)

	if answer.StatusCode == http.StatusOK {
		meter = anthropicmessages.NewMeter(order.model)
	}
	piece := make([]byte, 32<<10)
	for {
		n, err := answer.Body.Read(piece)
		outcome.Bytes += int64(n)
		if meter != nil {
			_, _ = meter.Write(piece[:n])
		}
		// The cost is settled before the run sees the end of the answer, so
		// the money is back when it asks again.
		if err != nil || meter != nil && meter.Complete() {
			settle()
		}
		if n > 0 {
			_, writeErr := w.Write(piece[:n])
			if writeErr == nil {
				writeErr = w.control.Flush()
			}
			if writeErr != nil {
				err = writeErr
			}
		}
		if err == io.EOF {
			return
		}
		if err != nil {
			log.Printf("mags: an answer of %s did not pass whole: %v", anthropicmessages.API, err)
			// The run must not take a part of the answer for all of it. This
			// drops its connection.
			panic(http.ErrAbortHandler)
		}
	}
}

// price puts what an answer says about its cost into the outcome, which holds
// the full reservation as the charge.
func price(outcome *spend.Outcome, order order, reading anthropicmessages.Reading, runID string) {
	outcome.VendorModel = reading.VendorModel
	cost := order.price.Charge(reading.Tokens)
	// The counts of an answer that broke off are not its last ones. They go
	// into the ledger only when the charge comes from them.
	if reading.Complete || cost > order.reservation {
		outcome.Tokens = &reading.Tokens
	}
	switch {
	case reading.UnknownPrice != "":
		outcome.Charge = max(cost, order.reservation)
		outcome.EndsAllowance = "unknown price: " + reading.UnknownPrice
	case cost > order.reservation:
		outcome.Charge = cost
		outcome.EndsAllowance = "charge above reservation"
	case reading.Unclear == "":
		outcome.Charge = cost
	default:
		log.Printf("mags: a request of %s is charged in full: %s", runID, reading.Unclear)
	}
	if outcome.EndsAllowance != "" {
		log.Printf("mags: the allowance of %s ends: %s", runID, outcome.EndsAllowance)
	}
}
