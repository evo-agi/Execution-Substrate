package door

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"execution-substrate/es/contract"
	"execution-substrate/addons/mags/modelapi"
	"execution-substrate/addons/mags/spend"
	"execution-substrate/addons/mags/vendorclient"
	"execution-substrate/addons/mags/vendorclient/standin"
	"execution-substrate/addons/mags/vendorkeys"
)

const (
	runID = "run-0123456789abcdef"
	model = "claude-sonnet-5-5"
	// vendorKey has the form of a key and is none.
	vendorKey = "sk-ant-api00-stand-in-key-for-tests"

	smallBody = `{"model":"claude-sonnet-5-5","messages":[{"role":"user","content":"Hello"}],"max_tokens":1000,"stream":true}`
	// reserved is the reservation for smallBody: its 108 bytes and the 4096
	// tokens of the vendor at 2.5 millionths of a dollar, and 1000 tokens of
	// output at 10.
	reserved = "0.020510000"

	startEvent = `data: {"type":"message_start","message":{"model":"claude-sonnet-5-5","usage":{"input_tokens":100,"output_tokens":1}}}` + "\n\n"
	deltaEvent = `data: {"type":"message_delta","usage":{"output_tokens":20}}` + "\n\n"
	stopEvent  = `data: {"type":"message_stop"}` + "\n\n"
	// charged is the cost of those counts: 100 at 2 and 20 at 10.
	charged = "0.000400000"
)

// fixture is a door on a port of this host, with a stand-in as the vendor and
// the allowance of one run.
type fixture struct {
	t       *testing.T
	folder  string
	doors   *Doors
	door    *Door
	keys    *vendorkeys.Store
	store   *spend.Store
	address string
	token   string

	mu     sync.Mutex
	clock  func() time.Time
	vendor http.HandlerFunc
	seen   []*http.Request
	bodies []string
}

// now is a clock that starts on a day on which the models have a price, so that
// the tests do not end with their prices.
func now() time.Time {
	return time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC).Add(time.Since(started))
}

var started = time.Now()

func settings(cap string) []byte {
	return []byte(`{"model_apis":[{"api":"anthropic-messages","key_name":"dev","models":["` + model + `","claude-haiku-5-5"]}],"max_run_spend_usd":"` + cap + `"}`)
}

func newFixture(t *testing.T, change ...func(*contract.Allowance)) *fixture {
	t.Helper()
	f := &fixture{t: t, folder: t.TempDir(), clock: now, vendor: streams(startEvent + deltaEvent + stopEvent)}
	service := standin.Start(t, standin.Host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.seen = append(f.seen, r)
		f.bodies = append(f.bodies, string(body))
		handler := f.vendor
		f.mu.Unlock()
		handler(w, r)
	}))
	store, err := spend.Open(filepath.Join(f.folder, "state"), 1<<40, f.time)
	if err != nil {
		t.Fatal(err)
	}
	f.store = store
	f.keys = vendorkeys.New(filepath.Join(f.folder, "keys"))
	if _, err := f.keys.Import(modelapi.AnthropicMessages, "dev", strings.NewReader(vendorKey)); err != nil {
		t.Fatal(err)
	}
	token, err := contract.NewRunToken(runID)
	if err != nil {
		t.Fatal(err)
	}
	f.token = token
	allowance := contract.Allowance{
		Schema: contract.AllowanceSchema, Run: contract.Run{ID: runID, TokenDigest: contract.RunTokenDigest(token)}, Lane: "agents",
		DoorSettings: settings("5.00"), EndsAt: contract.FormatTime(now().Add(time.Hour)),
	}
	for _, change := range change {
		change(&allowance)
	}
	if _, err := store.Put(allowance, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	f.use(service.Client())
	return f
}

func (f *fixture) time() time.Time {
	f.mu.Lock()
	clock := f.clock
	f.mu.Unlock()
	return clock()
}

// settleSlowly makes every settlement from now on take a while, because it
// asks for the time.
func (f *fixture) settleSlowly() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clock = func() time.Time {
		time.Sleep(300 * time.Millisecond)
		return now()
	}
}

// use starts the door with a client.
func (f *fixture) use(client *vendorclient.Client) {
	f.t.Helper()
	f.doors = New(f.store, f.keys, client, f.time)
	f.door = f.doors.Lane("agents")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.t.Fatal(err)
	}
	f.address = listener.Addr().String()
	server := NewServer(f.door)
	go server.Serve(Limit(listener, netip.MustParsePrefix("127.0.0.0/8")))
	f.t.Cleanup(func() { server.Close() })
}

func streams(text string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Request-Id", "req_1")
		w.Header().Set("Set-Cookie", "a=b")
		_, _ = io.WriteString(w, text)
	}
}

func (f *fixture) answerWith(handler http.HandlerFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.vendor = handler
}

func (f *fixture) requests() []*http.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*http.Request(nil), f.seen...)
}

func (f *fixture) request(body io.Reader) *http.Request {
	f.t.Helper()
	r, err := http.NewRequestWithContext(f.t.Context(), http.MethodPost, "http://"+f.address+"/v1/messages?beta=true", body)
	if err != nil {
		f.t.Fatal(err)
	}
	r.Header.Set("X-Api-Key", f.token)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Anthropic-Version", "2023-06-01")
	return r
}

// do sends a request over a connection of its own.
func (f *fixture) do(r *http.Request) (int, http.Header, string, error) {
	f.t.Helper()
	transport := &http.Transport{DisableCompression: true}
	defer transport.CloseIdleConnections()
	answer, err := transport.RoundTrip(r)
	if err != nil {
		return 0, nil, "", err
	}
	defer answer.Body.Close()
	body, err := io.ReadAll(answer.Body)
	return answer.StatusCode, answer.Header, string(body), err
}

// refuses sends a request and wants it refused with a code, without a request
// to the vendor.
func (f *fixture) refuses(name string, r *http.Request, status int, kind, code string) string {
	f.t.Helper()
	before := len(f.requests())
	got, _, body, err := f.do(r)
	if err != nil {
		f.t.Errorf("%s: %v", name, err)
		return ""
	}
	var answer struct {
		Type  string
		Error struct{ Type, Message string }
	}
	if err := json.Unmarshal([]byte(body), &answer); err != nil || got != status || answer.Type != "error" || answer.Error.Type != kind || !strings.HasPrefix(answer.Error.Message, code+": ") {
		f.t.Errorf("%s: %d %s; want %d, %s, %s", name, got, body, status, kind, code)
	}
	if strings.Contains(answer.Error.Message, "\n") || strings.Contains(body, vendorKey) || strings.Contains(body, f.token) {
		f.t.Errorf("%s: %s", name, body)
	}
	if after := len(f.requests()); after != before {
		f.t.Errorf("%s: %d requests went to the vendor", name, after-before)
	}
	return answer.Error.Message
}

// record is what a test reads of a ledger's line.
type record struct {
	Event         string
	Request       int
	ModelAPI      string `json:"model_api"`
	Path, Model   string
	RequestBytes  int64  `json:"request_bytes"`
	ReservedUSD   string `json:"reserved_usd"`
	Status        int
	Refusal       string
	ResponseBytes int64 `json:"response_bytes"`
	Vendor        struct {
		Model     string
		RequestID string `json:"request_id"`
	}
	Tokens        *modelapi.TokenCounts
	ChargedUSD    string `json:"charged_usd"`
	EndsAllowance string `json:"ends_allowance"`
}

func (f *fixture) ledger() []record {
	f.t.Helper()
	content, err := os.ReadFile(filepath.Join(f.folder, "state", "runs", runID, "ledger.jsonl"))
	if err != nil {
		f.t.Fatal(err)
	}
	if strings.Contains(string(content), vendorKey) || strings.Contains(string(content), f.token) || strings.Contains(string(content), "Hello") {
		f.t.Errorf("the ledger holds a key, a token or a body: %s", content)
	}
	var records []record
	for _, line := range strings.Split(strings.TrimSpace(string(content)), "\n")[1:] {
		var next record
		if err := json.Unmarshal([]byte(line), &next); err != nil {
			f.t.Fatal(err)
		}
		records = append(records, next)
	}
	return records
}

// last waits for the ledger's last line to be an end, or a refusal, of
// request number, because an answer can reach the run before its line.
func (f *fixture) last(number int) record {
	f.t.Helper()
	for range 200 {
		if records := f.ledger(); len(records) > 0 {
			if last := records[len(records)-1]; last.Request == number && last.Event != "reserved" {
				return last
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	f.t.Fatalf("request %d has no end: %+v", number, f.ledger())
	return record{}
}

func TestARequestGoesThrough(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	const text = startEvent + deltaEvent + stopEvent
	r := f.request(strings.NewReader(smallBody))
	r.Header.Del("X-Api-Key")
	r.Header.Set("Authorization", "Bearer "+f.token)
	r.Header.Set("Accept-Encoding", "gzip")
	r.Header.Set("X-App", "cli")
	status, header, body, err := f.do(r)
	if err != nil || status != 200 || body != text {
		t.Fatalf("%d %q, %v", status, body, err)
	}
	delete(header, "Date")
	if len(header) != 2 || header.Get("Content-Type") != "text/event-stream; charset=utf-8" || header.Get("Request-Id") != "req_1" {
		t.Errorf("header %v", header)
	}

	sent := f.requests()
	if len(sent) != 1 {
		t.Fatalf("%d requests", len(sent))
	}
	want := map[string]string{
		"X-Api-Key": vendorKey, "Content-Type": "application/json", "Anthropic-Version": "2023-06-01", "X-App": "cli", "User-Agent": "Go-http-client/1.1",
		"Accept-Encoding": "identity", "Connection": "close", "Content-Length": fmt.Sprint(len(smallBody)),
	}
	for name, values := range sent[0].Header {
		if len(values) != 1 || values[0] != want[name] {
			t.Errorf("the vendor got %s: %q", name, values)
		}
		delete(want, name)
	}
	if len(want) != 0 {
		t.Errorf("the vendor did not get %v", want)
	}
	if sent[0].Host != standin.Host || sent[0].RequestURI != "/v1/messages?beta=true" || f.bodies[0] != smallBody {
		t.Errorf("the vendor got %s at %s with %s", sent[0].RequestURI, sent[0].Host, f.bodies[0])
	}

	records := f.ledger()
	if len(records) != 2 {
		t.Fatalf("ledger %+v", records)
	}
	if got := records[0]; got.Event != "reserved" || got.ModelAPI != "anthropic-messages" || got.Path != "/v1/messages" || got.Model != model || got.RequestBytes != int64(len(smallBody)) || got.ReservedUSD != reserved {
		t.Errorf("first line %+v", got)
	}
	got := records[1]
	if got.Event != "ended" || got.Request != 1 || got.Status != 200 || got.Refusal != "" || got.ResponseBytes != int64(len(text)) || got.Vendor.Model != model ||
		got.Vendor.RequestID != "req_1" || got.ChargedUSD != charged || got.EndsAllowance != "" || got.Tokens == nil || *got.Tokens != (modelapi.TokenCounts{Input: 100, Output: 20}) {
		t.Errorf("second line %+v", got)
	}
}

// The door sends each piece on before the vendor sends the next, and the money
// is back before the run sees the end of the answer.
func TestAnAnswerPassesInPiecesAndSettlesBeforeItsEnd(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	next := make(chan struct{})
	pieces := []string{startEvent, ":", " ping\n\n", deltaEvent + stopEvent}
	f.answerWith(func(w http.ResponseWriter, r *http.Request) {
		for _, piece := range pieces {
			_, _ = io.WriteString(w, piece)
			_ = http.NewResponseController(w).Flush()
			select {
			case <-next:
			case <-r.Context().Done():
			}
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	answer, err := http.DefaultTransport.RoundTrip(f.request(strings.NewReader(smallBody)).WithContext(ctx))
	if err != nil {
		t.Fatal(err)
	}
	defer answer.Body.Close()
	for i, piece := range pieces {
		got := make([]byte, len(piece))
		if _, err := io.ReadFull(answer.Body, got); err != nil || string(got) != piece {
			t.Fatalf("piece %d: %q, %v", i, got, err)
		}
		if records := f.ledger(); (len(records) == 2) != (i == len(pieces)-1) {
			t.Fatalf("after piece %d the ledger has %d lines", i, len(records))
		}
		f.settleSlowly()
		next <- struct{}{}
	}
	if rest, err := io.ReadAll(answer.Body); err != nil || len(rest) != 0 {
		t.Fatalf("rest %q, %v", rest, err)
	}
	if got := f.ledger()[1]; got.ChargedUSD != charged {
		t.Fatalf("charged %+v", got)
	}
}

func TestRefusalsBeforeTheReservation(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	type refusal struct {
		name   string
		change func(*http.Request)
		body   string
		status int
		kind   string
		code   string
		asked  bool // the ledger names the model API and the path
		model  string
	}
	number := 0
	for _, test := range []refusal{
		{"a method", func(r *http.Request) { r.Method = "PUT" }, smallBody, 400, "invalid_request_error", requestNotSupported, false, ""},
		{"a path", func(r *http.Request) { r.URL.Path = "/v1/files" }, smallBody, 400, "invalid_request_error", requestNotSupported, false, ""},
		{"a query", func(r *http.Request) { r.URL.RawQuery = "" }, smallBody, 400, "invalid_request_error", requestNotSupported, false, ""},
		{"a header", func(r *http.Request) { r.Header.Set("X-New", "1") }, smallBody, 400, "invalid_request_error", requestNotSupported, true, ""},
		{"not JSON", nil, "{", 400, "invalid_request_error", requestNotSupported, true, ""},
		{"a field", nil, strings.Replace(smallBody, "{", `{"service_tier":"auto",`, 1), 400, "invalid_request_error", requestNotSupported, true, ""},
		{"another model", nil, strings.Replace(smallBody, model, "claude-opus-5-6", 1), 403, "permission_error", modelNotAllowed, true, ""},
		{"an endless name as model", nil, strings.Replace(smallBody, model, strings.Repeat("m", 5000), 1), 403, "permission_error", modelNotAllowed, true, ""},
		{"too much output", nil, strings.Replace(smallBody, "1000", "128001", 1), 400, "invalid_request_error", requestNotSupported, true, model},
	} {
		r := f.request(strings.NewReader(test.body))
		if test.change != nil {
			test.change(r)
		}
		f.refuses(test.name, r, test.status, test.kind, test.code)
		number++
		got := f.last(number)
		if got.Event != "refused" || got.Status != test.status || got.Refusal != test.code || got.Model != test.model || (got.Path != "") != test.asked || (got.ModelAPI != "") != test.asked {
			t.Errorf("%s: ledger line %+v", test.name, got)
		}
		if test.asked && got.RequestBytes != int64(len(test.body)) {
			t.Errorf("%s: %d bytes in the ledger", test.name, got.RequestBytes)
		}
	}
}

func TestTheMostOutputOfAModel(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	if status, _, body, err := f.do(f.request(strings.NewReader(strings.Replace(smallBody, "1000", "128000", 1)))); err != nil || status != 200 {
		t.Errorf("%d %s, %v", status, body, err)
	}
}

func TestAModelWithoutACurrentPrice(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.doors.now = func() time.Time { return now().AddDate(10, 0, 0) }
	f.refuses("an old price", f.request(strings.NewReader(smallBody)), 403, "permission_error", modelNotAllowed)
	if got := f.last(1); got.Event != "refused" || got.Model != model {
		t.Errorf("ledger line %+v", got)
	}
}

func TestAnAnswerMaySayThatItIsNotCompressed(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.answerWith(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "identity")
		streams(startEvent+deltaEvent+stopEvent)(w, r)
	})
	if status, _, body, err := f.do(f.request(strings.NewReader(smallBody))); err != nil || status != 200 || body != startEvent+deltaEvent+stopEvent {
		t.Errorf("%d %s, %v", status, body, err)
	}
}

func TestARunTokenThatIsRefusedLeavesACount(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	other, err := contract.NewRunToken(runID)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(http.Header){
		"none":         func(h http.Header) { h.Del("X-Api-Key") },
		"another":      func(h http.Header) { h.Set("X-Api-Key", other) },
		"twice":        func(h http.Header) { h.Add("X-Api-Key", f.token) },
		"in two forms": func(h http.Header) { h.Set("Authorization", "Bearer "+f.token) },
	} {
		r := f.request(strings.NewReader(smallBody))
		change(r.Header)
		f.refuses(name, r, 403, "permission_error", runTokenRefused)
	}
	if got := f.door.RefusedTokens(); got != 4 {
		t.Errorf("%d refused tokens", got)
	}
	if records := f.ledger(); len(records) != 0 {
		t.Errorf("ledger %+v", records)
	}
}

func TestAnotherLaneRefusesTheToken(t *testing.T) {
	t.Parallel()

	f := newFixture(t, func(a *contract.Allowance) { a.Lane = "research" })
	f.refuses("a token of another lane", f.request(strings.NewReader(smallBody)), 403, "permission_error", runTokenRefused)
}

func TestTheCapRefusesARequest(t *testing.T) {
	t.Parallel()

	f := newFixture(t, func(a *contract.Allowance) { a.DoorSettings = settings("0.03") })
	// The first is charged in full, and what is left does not hold a second.
	f.answerWith(streams(startEvent))
	if _, _, _, err := f.do(f.request(strings.NewReader(smallBody))); err != nil {
		t.Fatal(err)
	}
	if got := f.last(1); got.ChargedUSD != reserved || got.Tokens != nil {
		t.Fatalf("ledger line %+v", got)
	}
	message := f.refuses("over the cap", f.request(strings.NewReader(smallBody)), 403, "permission_error", spendLimitReached)
	if !strings.Contains(message, reserved) {
		t.Errorf("message %q", message)
	}
	if got := f.last(2); got.Event != "refused" || got.Status != 403 || got.Refusal != spendLimitReached || got.Model != model {
		t.Errorf("ledger line %+v", got)
	}
}

func TestAnAllowanceThatHasEnded(t *testing.T) {
	t.Parallel()

	f := newFixture(t, func(a *contract.Allowance) { a.EndsAt = contract.FormatTime(now().Add(-time.Second)) })
	f.refuses("after the end", f.request(strings.NewReader(smallBody)), 403, "permission_error", runTokenRefused)
}

func TestARequestIsCutOffAtTheEndOfItsAllowance(t *testing.T) {
	t.Parallel()

	f := newFixture(t, func(a *contract.Allowance) { a.EndsAt = contract.FormatTime(now().Add(3 * time.Second)) })
	f.answerWith(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, startEvent)
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	})
	start := time.Now()
	_, _, body, err := f.do(f.request(strings.NewReader(smallBody)))
	if err == nil || body != startEvent {
		t.Errorf("%q, %v", body, err)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("the request took %v", took)
	}
	if got := f.last(1); got.ChargedUSD != reserved || got.Status != 200 {
		t.Errorf("ledger line %+v", got)
	}
}

func TestAKeyThatIsGone(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	if err := os.Remove(filepath.Join(f.folder, "keys", modelapi.AnthropicMessages, "dev")); err != nil {
		t.Fatal(err)
	}
	f.refuses("no key", f.request(strings.NewReader(smallBody)), 403, "permission_error", vendorKeyUnavailable)
	if got := f.last(1); got.Event != "refused" || got.Refusal != vendorKeyUnavailable {
		t.Errorf("ledger line %+v", got)
	}
	const second = vendorKey + "-2"
	if _, err := f.keys.Import(modelapi.AnthropicMessages, "dev", strings.NewReader(second)); err != nil {
		t.Fatal(err)
	}
	if status, _, _, err := f.do(f.request(strings.NewReader(smallBody))); err != nil || status != 200 {
		t.Fatalf("%d, %v", status, err)
	}
	if got := f.requests()[0].Header.Get("X-Api-Key"); got != second {
		t.Errorf("the vendor got the key %q", got)
	}
}

func TestADamagedLedger(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	path := filepath.Join(f.folder, "state", "runs", runID, "ledger.jsonl")
	if err := os.WriteFile(path, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.refuses("a damaged ledger", f.request(strings.NewReader(smallBody)), 403, "permission_error", spendRecordUnavailable)
}

func TestALedgerThatCannotBeWritten(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	// The ledger is read into a new file, whose place is taken.
	path := filepath.Join(f.folder, "state", "runs", runID, "ledger.jsonl.new")
	if err := os.MkdirAll(filepath.Join(path, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	f.refuses("a ledger that cannot be written", f.request(strings.NewReader(smallBody)), 503, "api_error", spendRecordUnavailable)
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if status, _, _, err := f.do(f.request(strings.NewReader(smallBody))); err != nil || status != 200 {
		t.Fatalf("%d, %v", status, err)
	}
}

func TestNineRequestsAtTheSameTime(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	arrived, end := make(chan struct{}), make(chan struct{})
	f.answerWith(func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-end
		streams(startEvent+deltaEvent+stopEvent)(w, r)
	})
	var wait sync.WaitGroup
	for range 8 {
		wait.Go(func() {
			if status, _, _, err := f.do(f.request(strings.NewReader(smallBody))); err != nil || status != 200 {
				t.Errorf("%d, %v", status, err)
			}
		})
	}
	for range 8 {
		<-arrived
	}
	f.refuses("the ninth", f.request(strings.NewReader(smallBody)), 429, "rate_limit_error", tooManyRequests)
	if records := f.ledger(); records[len(records)-1].Refusal != tooManyRequests || records[len(records)-1].Status != 429 {
		t.Errorf("ledger %+v", records)
	}
	close(end)
	wait.Wait()
	f.answerWith(streams(startEvent + deltaEvent + stopEvent))
	if status, _, _, err := f.do(f.request(strings.NewReader(smallBody))); err != nil || status != 200 {
		t.Errorf("after they ended: %d, %v", status, err)
	}
}

// Every answer that does not settle its own cost is charged in full.
func TestAnswersThatAreChargedInFull(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name    string
		vendor  http.HandlerFunc
		status  int
		body    string
		broken  bool // the run's connection breaks off
		refusal string
		ends    string
	}{
		{"an error of the vendor", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(529)
			_, _ = io.WriteString(w, `{"type":"error"}`)
		}, 529, `{"type":"error"}`, false, "", ""},
		{"an error in pieces", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(500)
			for range 2 {
				_, _ = io.WriteString(w, "piece")
				_ = http.NewResponseController(w).Flush()
				time.Sleep(20 * time.Millisecond)
			}
		}, 500, "piecepiece", false, "", ""},
		{"an error with counts", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(400)
			_, _ = io.WriteString(w, startEvent+deltaEvent+stopEvent)
		}, 400, startEvent + deltaEvent + stopEvent, false, "", ""},
		{"a redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://example.com/", 307)
		}, 307, "", false, "", ""},
		{"an end without counts", streams(startEvent), 200, startEvent, false, "", ""},
		{"an error in the stream", streams(startEvent + "data: {\"type\":\"error\"}\n\n"), 200, startEvent + "data: {\"type\":\"error\"}\n\n", false, "", ""},
		{"no stream", streams(`{"usage":{"input_tokens":1,"output_tokens":1}}`), 200, `{"usage":{"input_tokens":1,"output_tokens":1}}`, false, "", ""},
		{"a broken answer", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, startEvent)
			_ = http.NewResponseController(w).Flush()
			panic(http.ErrAbortHandler)
		}, 200, startEvent, true, "", ""},
		{"a broken answer of another model", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, strings.Replace(startEvent, model, "claude-opus-5-6", 1))
			_ = http.NewResponseController(w).Flush()
			panic(http.ErrAbortHandler)
		}, 200, strings.Replace(startEvent, model, "claude-opus-5-6", 1), true, "", "unknown price: model"},
		{"no answer", func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, 502, "", false, vendorUnreachable, ""},
		{"a compressed answer", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = io.WriteString(w, "x")
		}, 502, "", false, vendorUnreachable, ""},
		{"a change of protocol", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Connection", "Upgrade")
			w.Header().Set("Upgrade", "x")
			w.WriteHeader(http.StatusSwitchingProtocols)
		}, 502, "", false, vendorUnreachable, ""},
		{"an unknown price", streams(strings.Replace(startEvent, `"usage":{`, `"usage":{"service_tier":"priority",`, 1) + deltaEvent + stopEvent), 200, strings.Replace(startEvent, `"usage":{`, `"usage":{"service_tier":"priority",`, 1) + deltaEvent + stopEvent, false, "", "unknown price: service_tier"},
		{"another model", streams(strings.Replace(startEvent, model, "claude-opus-5-6", 1) + deltaEvent + stopEvent), 200, strings.Replace(startEvent, model, "claude-opus-5-6", 1) + deltaEvent + stopEvent, false, "", "unknown price: model"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			f.answerWith(test.vendor)
			status, header, body, err := f.do(f.request(strings.NewReader(smallBody)))
			if (err != nil) != test.broken || status != test.status {
				t.Fatalf("%d %q, %v", status, body, err)
			}
			if test.refusal != "" {
				if !json.Valid([]byte(body)) || !strings.Contains(body, `"message":"`+test.refusal+`: `) {
					t.Errorf("body %s", body)
				}
			} else if test.name != "a redirect" && body != test.body {
				t.Errorf("body %q, want %q", body, test.body)
			}
			if header.Get("Location") != "" || (test.status == 529) != (header.Get("Retry-After") == "7") {
				t.Errorf("header %v", header)
			}
			got := f.last(1)
			if got.ChargedUSD != reserved || got.Status != test.status || got.Refusal != test.refusal || got.EndsAllowance != test.ends {
				t.Errorf("ledger line %+v", got)
			}
			// Counts that are not the last ones do not explain a charge.
			if complete := test.status == 200 && strings.HasSuffix(test.body, stopEvent); complete != (got.Tokens != nil) {
				t.Errorf("tokens %+v in the ledger", got.Tokens)
			}
			vendorModel := ""
			if test.status == 200 && strings.Contains(test.body, "message_start") {
				_, vendorModel, _ = strings.Cut(test.body, `"model":"`)
				vendorModel, _, _ = strings.Cut(vendorModel, `"`)
			}
			if got.Vendor.Model != vendorModel {
				t.Errorf("the model of the vendor is %q in the ledger, want %q", got.Vendor.Model, vendorModel)
			}
			if len(f.requests()) != 1 {
				t.Errorf("%d requests went to the vendor", len(f.requests()))
			}
			if test.ends != "" {
				f.refuses("the next request", f.request(strings.NewReader(smallBody)), 403, "permission_error", runTokenRefused)
			}
		})
	}
}

func TestAChargeAboveTheReservationEndsTheAllowance(t *testing.T) {
	t.Parallel()

	for start, ends := range map[string]string{
		startEvent: "charge above reservation",
		strings.Replace(startEvent, `"usage":{`, `"usage":{"service_tier":"priority",`, 1): "unknown price: service_tier",
	} {
		f := newFixture(t)
		f.answerWith(streams(start + strings.Replace(deltaEvent, "20", "20000", 1) + stopEvent))
		if status, _, _, err := f.do(f.request(strings.NewReader(smallBody))); err != nil || status != 200 {
			t.Fatalf("%d, %v", status, err)
		}
		if got := f.last(1); got.ChargedUSD != "0.200200000" || got.EndsAllowance != ends {
			t.Errorf("ledger line %+v, want the end %q", got, ends)
		}
		f.refuses("the next request", f.request(strings.NewReader(smallBody)), 403, "permission_error", runTokenRefused)
	}
}

// What the vendor has counted is owed, however the answer goes on. Otherwise a
// run that hangs up after the counts would never pay for a bound that is wrong.
func TestCountsAboveTheReservationStandWithoutTheEnd(t *testing.T) {
	t.Parallel()

	costly := strings.Replace(startEvent, `"input_tokens":100`, `"input_tokens":1000000`, 1)
	breaksOff := func(start string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, start)
			_ = http.NewResponseController(w).Flush()
			panic(http.ErrAbortHandler)
		}
	}
	for _, test := range []struct {
		name    string
		vendor  http.HandlerFunc
		charged string
		ends    string
	}{
		{"the vendor breaks off", breaksOff(costly), "2.000010000", "charge above reservation"},
		{"the vendor ends too early", streams(costly), "2.000010000", "charge above reservation"},
		{"an error in the stream", streams(costly + "data: {\"type\":\"error\"}\n\n"), "2.000010000", "charge above reservation"},
		{"an event that MAGS cannot read", streams(costly + "data: x\n\n" + deltaEvent + stopEvent), "2.000010000", "charge above reservation"},
		{"a count that MAGS cannot read", streams(strings.Replace(costly, `"usage":{`, `"usage":{"new_tokens":1,`, 1) + deltaEvent + stopEvent), "2.000200000", "charge above reservation"},
		{"a price that MAGS does not know", breaksOff(strings.Replace(costly, `"usage":{`, `"usage":{"service_tier":"priority",`, 1)), "2.000010000", "unknown price: service_tier"},
		{"the run hangs up", func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, costly)
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
		}, "2.000010000", "charge above reservation"},
		// 4200 cache writes at 2.5 and 1001 tokens of output at 10.
		{"exactly the reservation", breaksOff(strings.Replace(strings.Replace(startEvent, `"input_tokens":100`, `"input_tokens":0,"cache_creation_input_tokens":4200`, 1), `"output_tokens":1`, `"output_tokens":1001`, 1)), reserved, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			f.answerWith(test.vendor)
			if test.name == "the run hangs up" {
				connection, err := net.Dial("tcp", f.address)
				if err != nil {
					t.Fatal(err)
				}
				defer connection.Close()
				if err := f.request(strings.NewReader(smallBody)).Write(connection); err != nil {
					t.Fatal(err)
				}
				if err := connection.SetReadDeadline(time.Now().Add(20 * time.Second)); err != nil {
					t.Fatal(err)
				}
				if _, err := bufio.NewReader(connection).ReadString('}'); err != nil {
					t.Fatal(err)
				}
				connection.Close()
			} else {
				_, _, _, _ = f.do(f.request(strings.NewReader(smallBody)))
			}
			got := f.last(1)
			if got.ChargedUSD != test.charged || got.EndsAllowance != test.ends || (got.Tokens != nil) != (test.ends != "") {
				t.Fatalf("ledger line %+v", got)
			}
			if test.ends != "" {
				if got.Tokens.Input != 1_000_000 {
					t.Errorf("tokens %+v in the ledger", got.Tokens)
				}
				f.refuses("the next request", f.request(strings.NewReader(smallBody)), 403, "permission_error", runTokenRefused)
			}
		})
	}
}

func TestAChargeOfTheWholeReservationEndsNothing(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	// 4204 cache writes at 2.5 and 1000 tokens of output at 10.
	f.answerWith(streams(strings.Replace(startEvent, `"input_tokens":100`, `"input_tokens":0,"cache_creation_input_tokens":4204`, 1) + strings.Replace(deltaEvent, "20", "1000", 1) + stopEvent))
	for number := range 2 {
		if status, _, _, err := f.do(f.request(strings.NewReader(smallBody))); err != nil || status != 200 {
			t.Fatalf("%d, %v", status, err)
		}
		if got := f.last(number + 1); got.ChargedUSD != reserved || got.Tokens == nil || got.EndsAllowance != "" {
			t.Errorf("ledger line %+v", got)
		}
	}
}

// An allowance can end between the start of a request and its reservation.
func TestAnotherRequestEndsTheAllowanceFirst(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.answerWith(streams(startEvent + strings.Replace(deltaEvent, "20", "20000", 1) + stopEvent))
	var began atomic.Bool
	// The door asks for the time when it looks up the price.
	f.doors.now = func() time.Time {
		if began.CompareAndSwap(false, true) {
			if status, _, _, err := f.do(f.request(strings.NewReader(smallBody))); err != nil || status != 200 {
				t.Errorf("the other request: %d, %v", status, err)
			}
		}
		return now()
	}
	status, _, body, err := f.do(f.request(strings.NewReader(smallBody)))
	if err != nil || status != 403 || !strings.Contains(body, runTokenRefused+": no allowance in force ") {
		t.Errorf("%d %s, %v", status, body, err)
	}
	if records := f.ledger(); f.door.RefusedTokens() != 1 || len(f.requests()) != 1 || len(records) != 2 {
		t.Errorf("%d refused tokens, %d requests to the vendor, ledger %+v", f.door.RefusedTokens(), len(f.requests()), records)
	}
}

func TestNothingIsChargedWhenNothingWasSent(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.use(standin.Start(t, "api.example.com", http.NotFoundHandler()).Client())
	f.refuses("a vendor with another name", f.request(strings.NewReader(smallBody)), 502, "api_error", vendorUnreachable)
	if got := f.last(1); got.Event != "ended" || got.ChargedUSD != "0.000000000" || got.Status != 502 || got.Refusal != vendorUnreachable {
		t.Errorf("ledger line %+v", got)
	}
}

func TestARunThatHangsUpPaysInFull(t *testing.T) {
	t.Parallel()

	for name, first := range map[string]string{"before the answer": "", "in the middle of it": startEvent} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			arrived, gone := make(chan struct{}), make(chan struct{})
			f.answerWith(func(w http.ResponseWriter, r *http.Request) {
				if first != "" {
					_, _ = io.WriteString(w, first)
					_ = http.NewResponseController(w).Flush()
				}
				close(arrived)
				<-r.Context().Done()
				close(gone)
			})
			connection, err := net.Dial("tcp", f.address)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.request(strings.NewReader(smallBody)).Write(connection); err != nil {
				t.Fatal(err)
			}
			<-arrived
			if first != "" {
				if _, err := io.ReadFull(connection, make([]byte, 200)); err != nil {
					t.Fatal(err)
				}
			}
			connection.Close()
			// The door hangs up at the vendor too.
			select {
			case <-gone:
			case <-time.After(20 * time.Second):
				t.Fatal("the request to the vendor goes on")
			}
			got := f.last(1)
			if got.ChargedUSD != reserved || got.Refusal != "" || (first == "") != (got.Status == 0) || (first == "") != (got.Vendor.Model == "") {
				t.Errorf("ledger line %+v", got)
			}
		})
	}
}

func TestABodyOverItsLimit(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	exact := strings.Replace(smallBody, "Hello", strings.Repeat(" ", maxBodyBytes-len(smallBody)+len("Hello")), 1)
	if status, _, _, err := f.do(f.request(strings.NewReader(exact))); err != nil || status != 200 {
		t.Fatalf("a body of the limit: %d, %v", status, err)
	}
	r := f.request(strings.NewReader(exact + " "))
	r.Header.Set("Expect", "100-continue")
	f.refuses("one byte more, declared", r, 413, "request_too_large", requestTooLarge)
	if got := f.last(2); got.Status != 413 || got.Refusal != requestTooLarge {
		t.Errorf("ledger line %+v", got)
	}
}

func TestABodyThatComesTooSlowly(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.doors.limits.body = 300 * time.Millisecond
	connection, err := net.Dial("tcp", f.address)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	fmt.Fprintf(connection, "POST /v1/messages?beta=true HTTP/1.1\r\nHost: x\r\nX-Api-Key: %s\r\nContent-Type: application/json\r\nAnthropic-Version: 2023-06-01\r\nContent-Length: %d\r\n\r\n%s", f.token, len(smallBody), smallBody[:10])
	answer, err := http.ReadResponse(bufio.NewReader(connection), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer answer.Body.Close()
	if body, _ := io.ReadAll(answer.Body); answer.StatusCode != 408 || !answer.Close || answer.Header.Get("Content-Type") != "text/plain; charset=utf-8" || string(body) != "the body did not arrive whole and in time\n" {
		t.Errorf("%d %v %s", answer.StatusCode, answer.Header, body)
	}
	if got := f.last(1); got.Event != "refused" || got.Status != 408 || got.Refusal != "" {
		t.Errorf("ledger line %+v", got)
	}
}

// The time for the body does not cut a request that takes longer than that.
func TestAnAnswerMayTakeLongerThanTheBody(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.doors.limits.body = time.Second
	f.answerWith(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(1500 * time.Millisecond)
		streams(startEvent+deltaEvent+stopEvent)(w, r)
	})
	if status, _, _, err := f.do(f.request(strings.NewReader(smallBody))); err != nil || status != 200 {
		t.Fatalf("%d, %v", status, err)
	}
}

func TestARequestThatWaitsTooLongForItsCheck(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.doors.limits.request = 300 * time.Millisecond
	for range cap(f.doors.checks) {
		f.doors.checks <- struct{}{}
	}
	status, header, body, err := f.do(f.request(strings.NewReader(smallBody)))
	if err != nil || status != 408 || header.Get("Content-Type") != "text/plain; charset=utf-8" || body != "the request took too long\n" {
		t.Errorf("%d %v %s, %v", status, header, body, err)
	}
	if got := f.last(1); got.Event != "refused" || got.Status != 408 || got.Refusal != "" || got.RequestBytes != int64(len(smallBody)) {
		t.Errorf("ledger line %+v", got)
	}
	<-f.doors.checks
	if status, _, _, err := f.do(f.request(strings.NewReader(smallBody))); err != nil || status != 200 {
		t.Errorf("with a place for its check: %d, %v", status, err)
	}
}

func TestARequestHasALongestTime(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.doors.limits.request = 500 * time.Millisecond
	f.answerWith(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	status, _, body, err := f.do(f.request(strings.NewReader(smallBody)))
	if err != nil || status != 502 || !strings.Contains(body, vendorUnreachable) {
		t.Fatalf("%d %s, %v", status, body, err)
	}
	if got := f.last(1); got.ChargedUSD != reserved {
		t.Errorf("ledger line %+v", got)
	}
}

func TestARunThatDoesNotReadItsAnswer(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.doors.limits.write = 300 * time.Millisecond
	gone := make(chan struct{})
	f.answerWith(func(w http.ResponseWriter, _ *http.Request) {
		defer close(gone)
		for {
			if _, err := io.WriteString(w, strings.Repeat(": ping\n\n", 1000)); err != nil {
				return
			}
		}
	})
	connection, err := net.Dial("tcp", f.address)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if err := f.request(strings.NewReader(smallBody)).Write(connection); err != nil {
		t.Fatal(err)
	}
	select {
	case <-gone:
	case <-time.After(20 * time.Second):
		t.Fatal("the answer goes on")
	}
	if got := f.last(1); got.ChargedUSD != reserved {
		t.Errorf("ledger line %+v", got)
	}
}

// A connection serves the next request whatever the times of the one before.
func TestAConnectionServesRequestsOneAfterAnother(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.doors.limits.write = time.Second
	f.doors.limits.body = time.Second
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	for i := range 3 {
		reused := false
		r := f.request(strings.NewReader(smallBody))
		r = r.WithContext(httptrace.WithClientTrace(r.Context(), &httptrace.ClientTrace{
			GotConn: func(connection httptrace.GotConnInfo) { reused = connection.Reused },
		}))
		answer, err := transport.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(answer.Body)
		answer.Body.Close()
		if err != nil || answer.StatusCode != 200 || !strings.HasSuffix(string(body), stopEvent) {
			t.Fatalf("request %d: %d %s, %v", i+1, answer.StatusCode, body, err)
		}
		if reused != (i > 0) {
			t.Fatalf("request %d: the connection is used again: %v", i+1, reused)
		}
		time.Sleep(1200 * time.Millisecond)
	}
}

func TestDefaultLimits(t *testing.T) {
	t.Parallel()

	doors := New(nil, nil, nil, now)
	if doors.limits != (limits{body: time.Minute, request: time.Hour, write: 5 * time.Minute}) || maxBodyBytes != 8<<20 || cap(doors.checks) != 4 {
		t.Errorf("%+v, %d bytes, %d checks", doors.limits, maxBodyBytes, cap(doors.checks))
	}
	server := NewServer(doors.Lane("agents"))
	if server.ReadHeaderTimeout != 10*time.Second || server.IdleTimeout != 2*time.Minute || server.MaxHeaderBytes+4096 != 32<<10 || server.ReadTimeout != 0 || server.WriteTimeout != 0 {
		t.Errorf("server %+v", server)
	}
}

func TestHeadersOverTheirLimit(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	r := f.request(strings.NewReader(smallBody))
	r.Header.Set("User-Agent", strings.Repeat("a", 26<<10))
	if status, _, body, err := f.do(r); err != nil || status != 200 {
		t.Fatalf("headers under the limit: %d %s, %v", status, body, err)
	}
	r = f.request(strings.NewReader(smallBody))
	r.Header.Set("User-Agent", strings.Repeat("a", 33<<10))
	// The server closes the connection with the rest of the headers unread,
	// which can reset it after the answer.
	if status, _, _, err := f.do(r); status != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("headers over the limit: %d, %v", status, err)
	}
	if got := len(f.requests()); got != 1 {
		t.Errorf("%d requests went to the vendor", got)
	}
}

func TestOptionsAreRefusedLikeEverythingElse(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	connection, err := net.Dial("tcp", f.address)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	fmt.Fprint(connection, "OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n")
	answer, err := http.ReadResponse(bufio.NewReader(connection), nil)
	if err != nil {
		t.Fatal(err)
	}
	answer.Body.Close()
	if answer.StatusCode != 403 || f.door.RefusedTokens() != 1 {
		t.Errorf("status %d, %d refused tokens", answer.StatusCode, f.door.RefusedTokens())
	}
}

func TestCloseWaitsForRequests(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	arrived := make(chan struct{})
	f.answerWith(func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		<-r.Context().Done()
	})
	go f.do(f.request(strings.NewReader(smallBody)))
	<-arrived
	f.settleSlowly()
	f.doors.Close()
	if records := f.ledger(); len(records) != 2 {
		t.Errorf("ledger %+v", records)
	}
}

// Go does not notice that a connection is gone once the run has sent a byte
// after its request.
func TestCloseCutsOffARunThatSendsMore(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	arrived, gone := make(chan struct{}), make(chan struct{})
	f.answerWith(func(_ http.ResponseWriter, r *http.Request) {
		close(arrived)
		<-r.Context().Done()
		close(gone)
	})
	connection, err := net.Dial("tcp", f.address)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.request(strings.NewReader(smallBody)).Write(connection); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(connection, "P"); err != nil {
		t.Fatal(err)
	}
	<-arrived
	// The server has read the byte by now, or reads it before the end.
	time.Sleep(100 * time.Millisecond)
	connection.Close()
	closed := make(chan struct{})
	go func() {
		f.doors.Close()
		close(closed)
	}()
	for _, end := range []<-chan struct{}{closed, gone} {
		select {
		case <-end:
		case <-time.After(20 * time.Second):
			t.Fatal("the request goes on")
		}
	}
	if records := f.ledger(); len(records) != 2 || records[1].ChargedUSD != reserved || records[1].Status != 0 {
		t.Errorf("ledger %+v", records)
	}
}

// Over HTTP/1.0 a run could take a part of an answer for all of it.
func TestAnOldVersionOfHTTP(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	connection, err := net.Dial("tcp", f.address)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	var request bytes.Buffer
	if err := f.request(strings.NewReader(smallBody)).Write(&request); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(connection, strings.Replace(request.String(), "HTTP/1.1", "HTTP/1.0", 1)); err != nil {
		t.Fatal(err)
	}
	answer, err := http.ReadResponse(bufio.NewReader(connection), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer answer.Body.Close()
	if body, err := io.ReadAll(answer.Body); answer.StatusCode != 505 || string(body) != "use HTTP/1.1\n" {
		t.Errorf("%d %q, %v", answer.StatusCode, body, err)
	}
	if len(f.requests()) != 0 || len(f.ledger()) != 0 || f.door.RefusedTokens() != 0 {
		t.Errorf("%d requests to the vendor, ledger %+v, %d refused tokens", len(f.requests()), f.ledger(), f.door.RefusedTokens())
	}
}

// Without t.Parallel, no other test writes to the log.
func TestWhatOnlyTheLogSays(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)

	hello := func(f *fixture) { _, _, _, _ = f.do(f.request(strings.NewReader(smallBody))) }
	for _, test := range []struct {
		name string
		do   func(*fixture)
		want []string // how each line of MAGS starts, in order
	}{
		{"a ledger that cannot be written", func(f *fixture) {
			if err := os.MkdirAll(filepath.Join(f.folder, "state", "runs", runID, "ledger.jsonl.new", "x"), 0o700); err != nil {
				t.Fatal(err)
			}
			hello(f)
		}, []string{"write the ledger of " + runID + ": "}},
		{"no current price", func(f *fixture) {
			f.doors.now = func() time.Time { return now().AddDate(10, 0, 0) }
			hello(f)
		}, []string{"the price of model \"" + model + "\" was valid until "}},
		{"no key", func(f *fixture) {
			if err := os.Remove(filepath.Join(f.folder, "keys", modelapi.AnthropicMessages, "dev")); err != nil {
				t.Fatal(err)
			}
			hello(f)
		}, []string{"the vendor key anthropic-messages/dev is unavailable: "}},
		{"no answer", func(f *fixture) {
			f.answerWith(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
			hello(f)
		}, []string{"request to anthropic-messages: "}},
		{"a compressed answer", func(f *fixture) {
			f.answerWith(func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Content-Encoding", "gzip") })
			hello(f)
		}, []string{`anthropic-messages answered with status 200 and content encoding "gzip", which MAGS cannot pass on`}},
		{"a broken answer", func(f *fixture) {
			f.answerWith(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, startEvent)
				_ = http.NewResponseController(w).Flush()
				panic(http.ErrAbortHandler)
			})
			hello(f)
		}, []string{"a request of " + runID + " is charged in full: the answer broke off", "an answer of anthropic-messages did not pass whole: unexpected EOF"}},
		{"an unknown price", func(f *fixture) {
			f.answerWith(streams(strings.Replace(startEvent, model, "claude-opus-5-6", 1) + deltaEvent + stopEvent))
			hello(f)
		}, []string{"the allowance of " + runID + " ends: unknown price: model"}},
		{"a request that goes well", hello, nil},
	} {
		f := newFixture(t)
		test.do(f)
		f.doors.Close()
		text := logged.String()
		logged.Reset()
		if strings.Contains(text, vendorKey) || strings.Contains(text, f.token) || strings.Contains(text, "Hello") {
			t.Errorf("%s: the log holds a key, a token or a body: %s", test.name, text)
		}
		var got []string
		for line := range strings.Lines(text) {
			if _, line, ok := strings.Cut(line, " mags: "); ok {
				got = append(got, line)
			}
		}
		if len(got) != len(test.want) {
			t.Errorf("%s: the log says %q, want %q", test.name, got, test.want)
			continue
		}
		for i, want := range test.want {
			if !strings.HasPrefix(got[i], want) {
				t.Errorf("%s: the log says %q, want %q", test.name, got[i], want)
			}
		}
	}
}

// deadlines is an answer that notes its write deadlines.
type deadlines struct {
	http.ResponseWriter
	set []time.Time
}

func (d *deadlines) SetWriteDeadline(deadline time.Time) error {
	d.set = append(d.set, deadline)
	return nil
}

func TestEveryPieceGetsItsOwnTime(t *testing.T) {
	t.Parallel()

	noted := &deadlines{ResponseWriter: httptest.NewRecorder()}
	w := answerWriter{ResponseWriter: noted, control: http.NewResponseController(noted), limit: time.Hour}
	before := time.Now()
	w.WriteHeader(200)
	for range 2 {
		if _, err := w.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if len(noted.set) != 3 {
		t.Fatalf("%d deadlines", len(noted.set))
	}
	for _, deadline := range noted.set {
		if left := deadline.Sub(before); left < time.Hour || left > time.Hour+time.Minute {
			t.Errorf("a deadline in %v", left)
		}
	}
}

func TestADoorNeedsDeadlines(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	defer func() {
		if recover() == nil {
			t.Error("a door serves a connection without deadlines")
		}
	}()
	f.door.ServeHTTP(httptest.NewRecorder(), f.request(strings.NewReader(smallBody)))
}

func TestAnyErrorOfTheRecordIsTemporaryUnlessItSaysSo(t *testing.T) {
	t.Parallel()

	if got := new(Doors).Lane("agents").refusedByStore(errors.New("x"), 0); got.status != 503 || !got.noLine {
		t.Errorf("%+v", got)
	}
}
