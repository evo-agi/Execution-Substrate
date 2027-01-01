package spend

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"execution-substrate/addons/mags/modelapi"
	"execution-substrate/addons/mags/money"
)

const (
	runID = "run-0123456789abcdef"
	model = "claude-sonnet-5-5"
	room  = 1 << 40
)

// home is where the runs of the tests are, and away is another place.
var (
	home = netip.MustParseAddr("10.0.0.7")
	away = netip.MustParseAddr("10.0.0.8")
)

var asked = Asked{ModelAPI: "anthropic-messages", Path: "/v1/messages", Model: model, Bytes: 100}

// clock is a time that a test moves.
type clock struct {
	mu   sync.Mutex
	time time.Time
}

func newClock() *clock { return &clock{time: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)} }

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.time
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.time = c.time.Add(d)
}

// fixture is a store with the ledger of one run, which has 5 dollars and an
// hour.
type fixture struct {
	t      *testing.T
	folder string
	clock  *clock
	store  *Store
	run    Run
}

const budget = 5 * usd

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, folder: t.TempDir(), clock: newClock()}
	f.run = Run{ID: runID, Scope: "agents", ExpiresAt: f.clock.now().Add(time.Hour), Address: home}
	f.open()
	t.Cleanup(func() { f.store.Close() })
	// The first request begins the ledger. The restart takes the run out of
	// memory, so that a test can change the file.
	f.begin().Close()
	f.restart()
	return f
}

func (f *fixture) open() {
	f.t.Helper()
	store, err := Open(f.folder, room, f.clock.now)
	if err != nil {
		f.t.Fatal(err)
	}
	f.store = store
}

// restart is a new MAGS on the same folder.
func (f *fixture) restart() {
	f.t.Helper()
	if err := f.store.Close(); err != nil {
		f.t.Fatal(err)
	}
	f.open()
}

// path is the file of the ledger.
func (f *fixture) path() string { return filepath.Join(f.folder, runID+".jsonl") }

func (f *fixture) ledger() string {
	f.t.Helper()
	content, err := os.ReadFile(f.path())
	if err != nil {
		f.t.Fatal(err)
	}
	return string(content)
}

func (f *fixture) begin() *Request {
	f.t.Helper()
	request, err := f.store.Begin(f.run, budget)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(request.Close)
	return request
}

func (f *fixture) reserve(amount money.Amount) *Request {
	f.t.Helper()
	request := f.begin()
	if err := request.Reserve(asked, amount); err != nil {
		f.t.Fatal(err)
	}
	return request
}

// hasEnded checks that a request made the budget end. The next one can leave a
// line, and that is all.
func (f *fixture) hasEnded(why string) {
	f.t.Helper()
	request, err := f.store.Begin(f.run, budget)
	if !errors.Is(err, ErrBudgetEnded) || request == nil {
		f.t.Fatalf("%s: Begin = %v, %v", why, request, err)
	}
	defer request.Close()
	if err := request.Reserve(asked, 0); !errors.Is(err, ErrBudgetEnded) {
		f.t.Fatalf("%s: Reserve = %v", why, err)
	}
}

// hasNoRequestLeft checks that the run has made all its requests.
func (f *fixture) hasNoRequestLeft(why string) {
	f.t.Helper()
	if request, err := f.store.Begin(f.run, budget); !errors.Is(err, ErrBudgetEnded) || request != nil {
		f.t.Fatalf("%s: Begin = %v, %v", why, request, err)
	}
}

// useUp gives the run a ledger with all requests but those that are left, and
// restarts MAGS.
func (f *fixture) useUp(left int) {
	f.t.Helper()
	var ledger bytes.Buffer
	ledger.WriteString(f.ledger())
	size := int64(1)
	for number := strings.Count(f.ledger(), "\n"); number <= MaxRequests-left; number++ {
		encoded, err := encodeLine(line{Event: eventRefused, Request: number, Status: 400, RequestBytes: &size})
		if err != nil {
			f.t.Fatal(err)
		}
		ledger.Write(encoded)
	}
	if err := os.WriteFile(f.path(), ledger.Bytes(), 0o600); err != nil {
		f.t.Fatal(err)
	}
	f.restart()
}

const usd = money.Amount(1_000_000_000)

func TestTheLinesOfALedger(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	first := f.begin()
	f.clock.add(1500 * time.Millisecond)
	if err := first.Reserve(asked, 2*usd); err != nil {
		t.Fatal(err)
	}
	f.clock.add(time.Second)
	first.End(Outcome{
		Status: 200, Bytes: 321, VendorModel: model + "-20261001", VendorRequestID: "req_1",
		Tokens: &modelapi.TokenCounts{Input: 1, CacheWrite5m: 2, CacheWrite1h: 3, CacheRead: 4, Output: 5}, Charge: usd / 4,
	})
	second := f.begin()
	second.Refuse(Asked{}, 400, "request_not_supported")
	third := f.reserve(usd)
	third.End(Outcome{Status: 502, Refusal: "vendor_unreachable", Charge: usd, EndsBudget: "a reason"})

	want := `{"schema":{"name":"model-access-governance.spend-ledger","version":"v1"},"run":{"id":"run-0123456789abcdef","address":"10.0.0.7"},"scope":"agents","expires_at":"2026-12-23T13:00:00Z"}
{"event":"reserved","request":1,"started_at":"2026-12-23T12:00:00Z","model_api":"anthropic-messages","path":"/v1/messages","model":"claude-sonnet-5-5","request_bytes":100,"reserved_usd":"2.000000000"}
{"event":"ended","request":1,"duration_ms":2500,"status":200,"response_bytes":321,"vendor":{"model":"claude-sonnet-5-5-20261001","request_id":"req_1"},"tokens":{"input_tokens":1,"cache_write_5m_tokens":2,"cache_write_1h_tokens":3,"cache_read_tokens":4,"output_tokens":5},"charged_usd":"0.250000000"}
{"event":"refused","request":2,"started_at":"2026-12-23T12:00:02Z","duration_ms":0,"request_bytes":0,"status":400,"refusal":"request_not_supported"}
{"event":"reserved","request":3,"started_at":"2026-12-23T12:00:02Z","model_api":"anthropic-messages","path":"/v1/messages","model":"claude-sonnet-5-5","request_bytes":100,"reserved_usd":"1.000000000"}
{"event":"ended","request":3,"duration_ms":0,"status":502,"refusal":"vendor_unreachable","response_bytes":0,"charged_usd":"1.000000000","ends_budget":"a reason"}
`
	if got := f.ledger(); got != want {
		t.Fatalf("ledger:\n%s\nwant:\n%s", got, want)
	}
	if info, err := os.Lstat(f.path()); err != nil || info.Mode() != 0o600 {
		t.Errorf("%v, %v", info, err)
	}
	f.hasEnded("after a request that ended the budget")
	f.restart()
	f.hasEnded("after that and a restart")
}

func TestAClockThatIsSetBack(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	request := f.reserve(usd)
	f.clock.add(-time.Minute)
	request.End(Outcome{Status: 200, Charge: usd})
	if got := f.ledger(); !strings.Contains(got, `{"event":"ended","request":1,"duration_ms":0,`) {
		t.Fatalf("ledger: %s", got)
	}
}

func TestAnotherRequestDoesNotReviveABudget(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	first, second, third := f.reserve(usd), f.reserve(usd), f.begin()
	first.End(Outcome{Status: 200, Charge: usd, EndsBudget: "a reason"})
	second.End(Outcome{Status: 200, Charge: usd})
	if err := third.Reserve(asked, 1); !errors.Is(err, ErrBudgetEnded) {
		t.Fatalf("Reserve = %v", err)
	}
	f.hasEnded("after the end of another request")
	f.restart()
	f.hasEnded("after that and a restart")
}

func TestTheCapHoldsForWhatIsSpentAndReserved(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	refuses := func(amount money.Amount) {
		t.Helper()
		request := f.begin()
		defer request.Close()
		before := f.ledger()
		if err := request.Reserve(asked, amount); !errors.Is(err, ErrSpendLimit) {
			t.Fatalf("Reserve(%s) = %v", amount, err)
		}
		if f.ledger() != before {
			t.Fatal("a refused reservation is in the ledger")
		}
	}
	refuses(5*usd + 1)
	first := f.reserve(3 * usd)
	refuses(2*usd + 1)
	second := f.reserve(2 * usd)
	refuses(1)
	first.End(Outcome{Status: 200, Charge: usd})
	// 1 spent and 2 reserved.
	refuses(2*usd + 1)
	second.End(Outcome{Status: 200, Charge: 2 * usd})
	f.restart()
	// What is spent stays spent after a restart.
	refuses(2*usd + 1)
	f.reserve(2 * usd).End(Outcome{Status: 200, Charge: 0})
	refuses(2*usd + 1)
	f.reserve(2 * usd)
	refuses(1)
}

func TestAChargeAboveTheReservationCounts(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.reserve(usd).End(Outcome{Status: 200, Charge: 7 * usd})
	if err := f.begin().Reserve(asked, 0); !errors.Is(err, ErrSpendLimit) {
		t.Fatalf("Reserve = %v", err)
	}
}

func TestTwoRequestsCannotTakeTheSameMoney(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	var accepted, refused int
	var mu sync.Mutex
	var wait sync.WaitGroup
	for range MaxConcurrentRequests {
		request := f.begin()
		wait.Go(func() {
			err := request.Reserve(asked, usd)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				accepted++
			case errors.Is(err, ErrSpendLimit):
				refused++
			default:
				t.Error(err)
			}
		})
	}
	wait.Wait()
	if accepted != 5 || refused != 3 {
		t.Fatalf("%d accepted, %d refused", accepted, refused)
	}
}

// A ledger belongs to the run that the platform named, and to one scope.
func TestTheFirstRequestOfARunBeginsItsLedger(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	for _, id := range []string{"", "../x", "a/b", ".", "run-0123456789abcdef.jsonl", "Run-1", "run-1\x00", strings.Repeat("x", 64)} {
		if request, err := f.store.Begin(Run{ID: id, Scope: "agents", ExpiresAt: f.run.ExpiresAt, Address: home}, budget); err == nil || request != nil {
			t.Errorf("a run called %q: %v, %v", id, request, err)
		}
	}
	files := func() (names []string) {
		entries, err := os.ReadDir(f.folder)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		return names
	}
	if got := files(); !slices.Equal(got, []string{"lock", runID + ".jsonl"}) {
		t.Fatalf("files %q", got)
	}
	other := Run{ID: "run-1", Scope: "research", ExpiresAt: f.clock.now().Add(time.Minute), Address: home}
	for range 2 {
		request, err := f.store.Begin(other, budget)
		if err != nil {
			t.Fatal(err)
		}
		request.Close()
	}
	content, err := os.ReadFile(filepath.Join(f.folder, "run-1.jsonl"))
	if want := `{"schema":{"name":"model-access-governance.spend-ledger","version":"v1"},"run":{"id":"run-1","address":"10.0.0.7"},"scope":"research","expires_at":"2026-12-23T12:01:00Z"}` + "\n"; err != nil || string(content) != want {
		t.Errorf("ledger %s, %v", content, err)
	}

	// The same run in another scope is refused, whether MAGS has it in memory
	// or only its ledger, and the ledger stays as it is.
	other.Scope = "agents"
	isPermanent := func() {
		t.Helper()
		var record *RecordError
		if request, err := f.store.Begin(other, budget); !errors.As(err, &record) || !record.Permanent || request != nil || !strings.Contains(err.Error(), "scope") {
			t.Errorf("%v, %v", request, err)
		}
	}
	isPermanent()
	f.restart()
	isPermanent()
	if after, err := os.ReadFile(filepath.Join(f.folder, "run-1.jsonl")); err != nil || string(after) != string(content) {
		t.Errorf("ledger %s, %v", after, err)
	}
}

// The identity of a run is no use at another address, and what comes from there
// takes nothing from the run.
func TestARunIsServedAtOneAddress(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	stranger := f.run
	stranger.Address = away
	isRefused := func(when string) {
		t.Helper()
		for range MaxRequests + 1 {
			if request, err := f.store.Begin(stranger, budget); !errors.Is(err, ErrOtherAddress) || request != nil {
				t.Fatalf("%s: %v, %v", when, request, err)
			}
		}
	}
	for range MaxConcurrentRequests {
		f.begin()
	}
	before := f.ledger()
	isRefused("while the run is busy")
	f.restart()
	isRefused("first after a restart")
	if after := f.ledger(); after != before {
		t.Errorf("ledger: %s", after)
	}
	// Before MAGS has read the ledger, it cannot tell.
	f.restart()
	blocked := f.path() + ".new"
	if err := os.MkdirAll(filepath.Join(blocked, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	var record *RecordError
	if _, err := f.store.Begin(stranger, budget); !errors.As(err, &record) || record.Permanent {
		t.Fatal(err)
	}
	if err := os.RemoveAll(blocked); err != nil {
		t.Fatal(err)
	}
	isRefused("once the disk is well")
	f.reserve(budget).End(Outcome{Status: 200, Charge: 0, EndsBudget: "test"})
	isRefused("after the end of the budget")
	f.hasEnded("at home")
	// Once MAGS has read the ledger, it can tell also while the disk fails.
	f = newFixture(t)
	f.begin().Close()
	f.breakDisk()
	request := f.begin()
	request.Refuse(asked, 400, "x") // Now MAGS notices that the disk fails.
	request.Close()
	isRefused("while the disk fails")
	if failures := f.store.runs[runID].failures; failures != 0 {
		t.Errorf("%d requests from elsewhere count as failures of the run", failures)
	}
	// What an earlier MAGS left open ends with the run's own next request, also
	// when one from elsewhere comes first, and whether the disk works or not.
	for _, fails := range []bool{false, true} {
		f = newFixture(t)
		f.reserve(usd)
		f.crash()
		before := f.ledger()
		if fails {
			f.store.sync = func(*os.File) error { return errors.New("a broken disk") }
		}
		isRefused("first after a crash")
		if after := f.ledger(); after != before {
			t.Errorf("a request from elsewhere changed the ledger to %s", after)
		}
		if failures := f.store.runs[runID].failures; failures != 0 {
			t.Errorf("after a crash, %d requests from elsewhere count as failures of the run", failures)
		}
		f.store.sync = (*os.File).Sync
		f.hasEnded("at home after a crash")
	}
	// Another run that came first with the identity can use up the requests.
	// What comes from elsewhere still hears why it is refused.
	f = newFixture(t)
	f.useUp(0)
	isRefused("after the last request")
	f.hasNoRequestLeft("at home")

	// It is the first address, not a fixed one, and each run has its own.
	stranger.ID = "run-1"
	request, err := f.store.Begin(stranger, budget)
	if err != nil {
		t.Fatal(err)
	}
	request.Close()
	stranger.Address = home
	isRefused("at the address of another run")
}

// A changed cap counts for a run in progress, and what it has spent stays
// spent.
func TestTheCapComesFromTheScope(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.reserve(3 * usd).End(Outcome{Status: 200, Charge: 3 * usd})
	for _, test := range []struct{ most, fits money.Amount }{{8 * usd, 5 * usd}, {4 * usd, usd}, {2 * usd, -1}} {
		f.restart()
		request, err := f.store.Begin(f.run, test.most)
		if err != nil {
			t.Fatal(err)
		}
		if err := request.Reserve(asked, test.fits+1); !errors.Is(err, ErrSpendLimit) {
			t.Errorf("with a cap of %s, %s: %v", test.most, test.fits+1, err)
		}
		if test.fits >= 0 {
			if err := request.Reserve(asked, test.fits); err != nil {
				t.Errorf("with a cap of %s, %s: %v", test.most, test.fits, err)
			}
			request.End(Outcome{Status: 200, Charge: 0})
		}
		request.Close()
	}
}

func TestARunEndsWithItsTime(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	isOver := func(why string) {
		t.Helper()
		if request, err := f.store.Begin(f.run, budget); !errors.Is(err, ErrExpired) || request != nil {
			t.Fatalf("%s: Begin = %v, %v", why, request, err)
		}
	}
	f.clock.add(time.Hour - time.Nanosecond)
	late := f.reserve(usd)
	f.clock.add(time.Nanosecond)
	isOver("at the end")
	// A request that was sent in time is still settled.
	late.End(Outcome{Status: 200, Charge: 1})
	if !strings.Contains(f.ledger(), `"event":"ended","request":1`) {
		t.Fatalf("ledger: %s", f.ledger())
	}
	// No ledger begins for a run that has ended, also when the owner has
	// removed the first one.
	f.restart()
	if err := os.Remove(f.path()); err != nil {
		t.Fatal(err)
	}
	isOver("at the end, after a restart")
	if _, err := os.Lstat(f.path()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the ledger: %v", err)
	}
}

func TestARequestThatWaitedForTheEndCannotReserve(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	waiting := f.begin()
	f.reserve(usd).End(Outcome{Status: 200, Charge: 2 * usd, EndsBudget: "a reason"})
	if err := waiting.Reserve(asked, 1); !errors.Is(err, ErrBudgetEnded) {
		t.Fatalf("Reserve = %v", err)
	}
}

func TestEightRequestsAtTheSameTime(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	var open []*Request
	for range 8 {
		open = append(open, f.begin())
	}
	extra, err := f.store.Begin(f.run, budget)
	if !errors.Is(err, ErrTooManyRequests) || extra == nil {
		t.Fatalf("the ninth request: %v, %v", extra, err)
	}
	extra.Refuse(Asked{}, 429, "too_many_requests")
	if !strings.Contains(f.ledger(), `"refusal":"too_many_requests"`) {
		t.Fatalf("ledger: %s", f.ledger())
	}
	// The refused one still counts until it is closed.
	open[0].Close()
	open[0].Close()
	if again, err := f.store.Begin(f.run, budget); !errors.Is(err, ErrTooManyRequests) {
		t.Fatalf("with eight in progress: %v", err)
	} else {
		again.Close()
	}
	extra.Close()
	f.begin()
}

func TestARunHasAllItsRequestsOnce(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.useUp(2)
	f.begin().Refuse(Asked{}, 400, "x")
	// Only a line counts, so that a restart changes nothing.
	f.begin().Close()
	// Three requests at the same time, and one line is left.
	late, refused, last := f.begin(), f.begin(), f.begin()
	if err := last.Reserve(asked, usd); err != nil {
		t.Fatal(err)
	}
	full := f.ledger()
	if err := late.Reserve(asked, 0); !errors.Is(err, ErrBudgetEnded) {
		t.Fatalf("Reserve = %v", err)
	}
	refused.Refuse(Asked{}, 400, "x")
	if f.ledger() != full {
		t.Fatal("there is a line after the last request")
	}
	f.hasNoRequestLeft("after the last request")
	last.End(Outcome{Status: 200, Charge: 1})
	if len(f.ends()) != 1 {
		t.Errorf("ends in the ledger: %q", f.ends())
	}
	f.hasNoRequestLeft("after its end")
	f.restart()
	f.hasNoRequestLeft("after a restart")
}

func TestALineThatACrashCutOffIsDropped(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.reserve(3 * usd).End(Outcome{Status: 200, Charge: 3 * usd})
	before := f.ledger()
	f.reserve(2 * usd).End(Outcome{Status: 200, Charge: 0})
	whole := f.ledger()
	for cut := len(before); cut < len(whole); cut++ {
		if err := os.WriteFile(f.path(), []byte(whole[:cut]), 0o600); err != nil {
			t.Fatal(err)
		}
		f.restart()
		end := strings.LastIndexByte(whole[:cut], '\n') + 1
		// The second reservation is there, and its end is not.
		if strings.Contains(whole[:end], `"request":2`) {
			f.hasEnded(fmt.Sprintf("cut at %d", cut))
			if got := f.ledger(); got != whole[:end]+`{"event":"ended","request":2,"charged_usd":"2.000000000","ends_budget":"end not recorded"}`+"\n" {
				t.Fatalf("cut at %d: ledger %s", cut, got)
			}
			continue
		}
		request := f.begin()
		request.Refuse(Asked{}, 400, "x")
		request.Close()
		if got := f.ledger(); !strings.HasPrefix(got, whole[:end]+`{"event":"refused"`) || strings.Count(got, "\n") != strings.Count(whole[:end], "\n")+1 {
			t.Fatalf("cut at %d: ledger %s", cut, got)
		}
		left := 2 * usd
		request = f.begin()
		if err := request.Reserve(asked, left+1); !errors.Is(err, ErrSpendLimit) {
			t.Fatalf("cut at %d: more than %s is left: %v", cut, left, err)
		}
		if err := request.Reserve(asked, left); err != nil {
			t.Fatalf("cut at %d: %s is not left: %v", cut, left, err)
		}
		request.Close()
	}
}

func TestADamagedLedgerRefusesItsRun(t *testing.T) {
	t.Parallel()

	base := newFixture(t)
	base.reserve(usd).End(Outcome{Status: 200, Charge: usd})
	base.reserve(usd)
	whole := base.ledger()
	lines := strings.SplitAfter(whole, "\n")
	for name, change := range map[string]string{
		"empty":                     "",
		"no first line":             strings.Join(lines[1:], ""),
		"only a cut-off first line": lines[0][:20],
		"another format":            strings.Replace(whole, `"version":"v1"`, `"version":"v2"`, 1),
		"another format name":       strings.Replace(whole, ".spend-ledger", ".other-ledger", 1),
		"another run":               strings.Replace(whole, runID, "run-ffffffffffffffff", 1),
		"another scope":             strings.Replace(whole, `"scope":"agents"`, `"scope":"other"`, 1),
		"no address of the run":     strings.Replace(whole, `,"address":"10.0.0.7"`, ``, 1),
		"an empty address":          strings.Replace(whole, `"address":"10.0.0.7"`, `"address":""`, 1),
		"an address with a port":    strings.Replace(whole, `"address":"10.0.0.7"`, `"address":"10.0.0.7:80"`, 1),
		"another form of address":   strings.Replace(whole, `"address":"10.0.0.7"`, `"address":"FD00::7"`, 1),
		"an end that is no time":    strings.Replace(whole, `"expires_at":"2026-12-23T13:00:00Z"`, `"expires_at":"2026-12-23 13:00"`, 1),
		"an end with a fraction":    strings.Replace(whole, `"expires_at":"2026-12-23T13:00:00Z"`, `"expires_at":"2026-12-23T13:00:00.5Z"`, 1),
		"a missing line":            lines[0] + lines[2] + lines[3],
		"a line twice":              whole + lines[3],
		"an end twice":              lines[0] + lines[1] + lines[2] + lines[2],
		"an end before its start":   lines[0] + lines[2],
		"a gap in the numbers":      strings.Replace(whole, `"request":2`, `"request":3`, 1),
		"a changed amount form":     strings.Replace(whole, `"1.000000000"`, `"1.0"`, 1),
		"a negative amount":         strings.Replace(whole, `"charged_usd":"1`, `"charged_usd":"-1`, 1),
		"no reserved amount":        lines[0] + lines[1] + lines[2] + strings.Replace(lines[3], `,"reserved_usd":"1.000000000"`, ``, 1),
		"no charge":                 strings.Replace(whole, `,"charged_usd":"1.000000000"`, ``, 1),
		"an unknown event":          strings.Replace(whole, `"ended"`, `"other"`, 1),
		"an unknown field":          strings.Replace(whole, `"request":2`, `"request":2,"x":1`, 1),
		"a repeated field":          strings.Replace(whole, `"request":2`, `"request":1,"request":2`, 1),
		"an empty line":             whole + "\n",
		"zeros at the end":          whole + strings.Repeat("\x00", 100) + "\n",
		"a long line without end":   whole + strings.Repeat("x", MaxLineBytes),
		"a long line":               strings.Replace(whole, `"status":200`, `"status":200,"refusal":"`+strings.Repeat("x", MaxLineBytes)+`"`, 1),
	} {
		f := newFixture(t)
		if change == whole {
			t.Fatalf("%s: nothing changed", name)
		}
		if err := os.WriteFile(f.path(), []byte(change), 0o600); err != nil {
			t.Fatal(err)
		}
		f.isDamaged(name)
		if f.ledger() != change {
			t.Errorf("%s: the damaged ledger was changed", name)
		}
		// It stays refused when somebody mends the file while MAGS runs.
		if err := os.WriteFile(f.path(), []byte(whole), 0o600); err != nil {
			t.Fatal(err)
		}
		f.isDamaged(name + ", mended")
	}

	for name, change := range map[string]func(path string) error{
		"a link": func(path string) error {
			return errors.Join(os.Rename(path, path+"x"), os.Symlink(path+"x", path))
		},
		"a folder": func(path string) error { return errors.Join(os.Remove(path), os.Mkdir(path, 0o700)) },
		"too long": func(path string) error { return os.Truncate(path, MaxLedgerBytes+MaxLineBytes+1) },
		// The first line is right but for a space.
		"another spelling": func(path string) error {
			return os.WriteFile(path, []byte(strings.Replace(whole, `"scope":`, `"scope": `, 1)), 0o600)
		},
	} {
		f := newFixture(t)
		if err := change(f.path()); err != nil {
			t.Fatal(err)
		}
		f.isDamaged(name)
	}
}

func (f *fixture) isDamaged(name string) {
	f.t.Helper()
	request, err := f.store.Begin(f.run, budget)
	var record *RecordError
	if !errors.As(err, &record) || !record.Permanent || request != nil {
		f.t.Errorf("%s: %v, %v", name, request, err)
	}
}

// Without its ledger, a run looks like one that never called. MAGS sees the
// difference only while it runs.
func TestALedgerThatGoesMissing(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.reserve(usd)
	// As after a write that failed.
	f.store.runs[runID].closeLedger()
	if err := os.Remove(f.path()); err != nil {
		t.Fatal(err)
	}
	f.isDamaged("missing")
	f.isDamaged("missing, again")
	if _, err := os.Lstat(f.path()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a new ledger: %v", err)
	}
	f.restart()
	f.begin()
	if strings.Count(f.ledger(), "\n") != 1 {
		t.Errorf("ledger: %s", f.ledger())
	}
}

func TestAFileIsReadWholeOrNotAtAll(t *testing.T) {
	t.Parallel()

	if content, err := readAll(strings.NewReader("12345"), 5); err != nil || string(content) != "12345" {
		t.Errorf("as long as it may be: %q, %v", content, err)
	}
	if content, err := readAll(strings.NewReader("123456"), 5); !errors.Is(err, errForeignFile) || content != nil {
		t.Errorf("a byte longer: %q, %v", content, err)
	}
	broken := io.MultiReader(strings.NewReader("12"), iotest.ErrReader(syscall.EIO))
	if content, err := readAll(broken, 5); !errors.Is(err, syscall.EIO) || content != nil {
		t.Errorf("a disk that fails: %q, %v", content, err)
	}
}

// A ledger that cannot be written now refuses requests now. Root writes
// everywhere, so the tests break the disk by closing the file and by putting
// a folder in the way of the next one.
func TestALedgerThatCannotBeWrittenNow(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	first := f.begin()
	second := f.begin()
	sent := f.reserve(usd)
	before := f.ledger()

	blocked := f.path() + ".new"
	if err := os.MkdirAll(filepath.Join(blocked, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	f.store.runs[runID].ledger.Close()

	isTemporary := func(want string, err error) {
		t.Helper()
		var record *RecordError
		if !errors.As(err, &record) || record.Permanent || !strings.Contains(err.Error(), want+" the ledger of "+runID+": ") {
			t.Errorf("%s: %v", want, err)
		}
	}
	isTemporary("write", first.Reserve(asked, usd))
	isTemporary("write", first.Reserve(asked, usd))
	_, err := f.store.Begin(f.run, budget)
	isTemporary("write", err)
	second.Refuse(Asked{}, 400, "x")
	sent.End(Outcome{Status: 200, Charge: 0})
	if f.ledger() != before {
		t.Fatalf("ledger: %s", f.ledger())
	}

	if err := os.RemoveAll(blocked); err != nil {
		t.Fatal(err)
	}

	// A file in place of the folder: the ledger is not missing, and cannot be
	// opened.
	if err := errors.Join(os.Rename(f.folder, f.folder+"x"), os.WriteFile(f.folder, nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	isTemporary("read", first.Reserve(asked, usd))
	if err := errors.Join(os.Remove(f.folder), os.Rename(f.folder+"x", f.folder)); err != nil {
		t.Fatal(err)
	}

	// The sent request cost nothing, and its end is in the ledger now.
	if err := first.Reserve(asked, 5*usd+1); !errors.Is(err, ErrSpendLimit) {
		t.Fatalf("Reserve = %v", err)
	}
	if err := first.Reserve(asked, 5*usd); err != nil {
		t.Fatal(err)
	}
	// Each request that MAGS refused because of the ledger counts.
	if got := f.store.runs[runID].failures; got != 4 {
		t.Errorf("%d failures, want 4", got)
	}
}

// breakDisk keeps the ledger from being written until the function that it
// returns has run.
func (f *fixture) breakDisk() (repair func()) {
	f.t.Helper()
	blocked := f.path() + ".new"
	if err := os.MkdirAll(filepath.Join(blocked, "x"), 0o700); err != nil {
		f.t.Fatal(err)
	}
	f.store.runs[runID].ledger.Close()
	return func() {
		f.t.Helper()
		if err := os.RemoveAll(blocked); err != nil {
			f.t.Fatal(err)
		}
	}
}

// ends are the lines of ends in the ledger.
func (f *fixture) ends() []string {
	f.t.Helper()
	var ends []string
	for line := range strings.Lines(f.ledger()) {
		if strings.HasPrefix(line, `{"event":"ended"`) {
			ends = append(ends, line)
		}
	}
	return ends
}

// A disk that was full for a while brings no money and no budget back.
func TestAnEndThatTheDiskRefusedComesBeforeAnythingElse(t *testing.T) {
	t.Parallel()

	for name, next := range map[string]func(*fixture, *Request) error{
		"another request": func(f *fixture, _ *Request) error {
			_, err := f.store.Begin(f.run, budget)
			return err
		},
		"a request that waited": func(_ *fixture, waiting *Request) error { return waiting.Reserve(asked, 1) },
	} {
		f := newFixture(t)
		waiting, first, second := f.begin(), f.reserve(usd), f.reserve(usd)
		repair := f.breakDisk()
		first.End(Outcome{Status: 200, Charge: usd / 2})
		second.End(Outcome{Status: 200, Charge: 2 * usd, EndsBudget: "a reason"})
		var record *RecordError
		if err := next(f, waiting); !errors.As(err, &record) || record.Permanent {
			t.Errorf("%s, while the disk fails: %v", name, err)
		}
		repair()
		if err := next(f, waiting); !errors.Is(err, ErrBudgetEnded) {
			t.Errorf("%s, after that: %v", name, err)
		}
		ends := f.ends()
		if len(ends) != 2 || !strings.Contains(ends[0], `"request":1,`) || !strings.Contains(ends[0], `"charged_usd":"0.500000000"}`) ||
			!strings.Contains(ends[1], `"request":2,`) || !strings.Contains(ends[1], `"charged_usd":"2.000000000","ends_budget":"a reason"}`) {
			t.Errorf("%s: ends in the ledger: %q", name, ends)
		}
		f.restart()
		f.hasEnded(name + ", after a restart")
	}
}

// When only the sync fails, the line is in the file, and it stays the only one
// of its request.
func TestAnEndIsWrittenOnce(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	first, second := f.reserve(usd), f.reserve(usd)
	f.store.sync = func(*os.File) error { return syscall.EIO }
	first.End(Outcome{Status: 200, Charge: 1})
	second.End(Outcome{Status: 200, Charge: 2})
	f.store.sync = (*os.File).Sync
	request := f.begin()
	if ends := f.ends(); len(ends) != 2 {
		t.Errorf("ends in the ledger: %q", ends)
	}
	if err := request.Reserve(asked, 5*usd-2); !errors.Is(err, ErrSpendLimit) {
		t.Errorf("Reserve = %v", err)
	}
	if err := request.Reserve(asked, 5*usd-3); err != nil {
		t.Error(err)
	}
}

// crash is a new MAGS after one that wrote nothing at its end.
func (f *fixture) crash() {
	f.t.Helper()
	if err := f.store.lock.Close(); err != nil {
		f.t.Fatal(err)
	}
	f.open()
}

// MAGS writes such an end when it stops, too.
func TestAnEndThatTheDiskRefusedAndAStop(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	first, second := f.reserve(usd), f.reserve(usd)
	repair := f.breakDisk()
	first.End(Outcome{Status: 200, Charge: 1})
	second.End(Outcome{Status: 200, Charge: 2})
	repair()
	f.restart()
	// The budget goes on with what is left.
	request := f.begin()
	if err := request.Reserve(asked, 5*usd-2); !errors.Is(err, ErrSpendLimit) {
		t.Errorf("Reserve = %v", err)
	}
	if err := request.Reserve(asked, 5*usd-3); err != nil {
		t.Error(err)
	}
}

// Whatever keeps the end of a request out of the ledger, a budget that it ended
// stays ended. After a start MAGS cannot tell such a request from one that
// ended well, so the budget ends with each.
func TestABudgetThatHasEndedStaysEnded(t *testing.T) {
	t.Parallel()

	const lost = `{"event":"ended","request":1,"charged_usd":"1.000000000","ends_budget":"end not recorded"}` + "\n"
	ends := Outcome{Status: 200, Charge: 2 * usd, EndsBudget: "a reason"}
	for name, c := range map[string]struct {
		next func(f *fixture, sent *Request)
		end  string // what the ledger says in the end, if it is not lost
	}{
		"a stop in good order": {func(f *fixture, sent *Request) {
			sent.End(ends)
			f.restart()
		}, `"charged_usd":"2.000000000","ends_budget":"a reason"}` + "\n"},
		"a disk that works again before the stop": {func(f *fixture, sent *Request) {
			repair := f.breakDisk()
			sent.End(ends)
			repair()
			f.restart()
		}, `"charged_usd":"2.000000000","ends_budget":"a reason"}` + "\n"},
		"a stop in good order while the disk still fails": {func(f *fixture, sent *Request) {
			repair := f.breakDisk()
			sent.End(ends)
			f.restart()
			repair()
		}, ""},
		"a second stop like this": {func(f *fixture, sent *Request) {
			repair := f.breakDisk()
			sent.End(ends)
			f.restart()
			var record *RecordError
			if _, err := f.store.Begin(f.run, budget); !errors.As(err, &record) || record.Permanent {
				f.t.Errorf("while the disk fails: %v", err)
			}
			f.restart()
			repair()
		}, ""},
		"a crash while the disk fails": {func(f *fixture, sent *Request) {
			repair := f.breakDisk()
			sent.End(ends)
			repair()
			f.crash()
		}, ""},
		"a crash before the end": {func(f *fixture, _ *Request) { f.crash() }, ""},
		"a crash right after a start": {func(f *fixture, _ *Request) {
			f.crash()
			// The line is not safe on disk when the sync fails.
			f.store.sync = func(*os.File) error { return syscall.EIO }
			if _, err := f.store.Begin(f.run, budget); !errors.Is(err, syscall.EIO) {
				f.t.Errorf("while the disk fails: %v", err)
			}
			f.crash()
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			c.next(f, f.reserve(usd))
			f.hasEnded("the next request")
			if c.end == "" {
				c.end = lost
			}
			if got := f.ends(); len(got) != 1 || !strings.HasSuffix(got[0], c.end) {
				t.Errorf("ends in the ledger: %q", got)
			}
			f.restart()
			f.hasEnded("after another restart")
			f.crash()
			f.hasEnded("after another crash")
		})
	}
}

// Every request without an end counts as spent after a start.
func TestReservationsThatAreOpenAfterAStartAreSpent(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.reserve(usd).End(Outcome{Status: 200, Charge: 1})
	f.reserve(usd)
	f.reserve(2 * usd)
	f.crash()
	f.hasEnded("after a crash")
	if spent, open, ended := sumOf(t, f.ledger(), budget, false); spent != 3*usd+1 || open != 0 || !ended {
		t.Errorf("the ledger says %v spent, %v open, ended %v", spent, open, ended)
	}
}

func TestAReservationIsOnDiskBeforeItIsGiven(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	request := f.begin()
	var synced money.Amount
	f.store.sync = func(file *os.File) error {
		// The whole line is written by now.
		sums, whole, err := readLedger([]byte(f.ledger()), runID, "agents")
		if err != nil || file.Name() != f.path() || len(whole) != len(f.ledger()) {
			t.Errorf("%s: %+v, %v", file.Name(), sums, err)
		}
		synced = sums.committed()
		return file.Sync()
	}
	if err := request.Reserve(asked, 3*usd); err != nil || synced != 3*usd {
		t.Fatalf("%s is on disk, %v", synced, err)
	}

	// When it is unknown whether it is on disk, the request does not go out,
	// and what the ledger then holds counts.
	f.store.sync = func(*os.File) error { return syscall.EIO }
	var record *RecordError
	if err := request.Reserve(asked, usd); !errors.As(err, &record) || record.Permanent || !errors.Is(err, syscall.EIO) {
		t.Fatalf("Reserve = %v", err)
	}
	f.store.sync = (*os.File).Sync
	if err := request.Reserve(asked, usd+1); !errors.Is(err, ErrSpendLimit) {
		t.Fatalf("Reserve = %v", err)
	}
	if err := request.Reserve(asked, usd); err != nil {
		t.Fatal(err)
	}
}

// The sync says nothing about bytes that never reached the file.
func TestALineThatIsNotWrittenIsNoReservation(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	request := f.begin()
	f.store.sync = func(*os.File) error { return nil }
	request.run.ledger.Close()
	var record *RecordError
	if err := request.Reserve(asked, usd); !errors.As(err, &record) || record.Permanent {
		t.Fatalf("Reserve = %v", err)
	}
	if err := request.Reserve(asked, usd); err != nil {
		t.Fatalf("after the ledger was opened anew: %v", err)
	}
	if got := strings.Count(f.ledger(), "\n"); got != 2 {
		t.Errorf("the ledger has %d lines", got)
	}
}

// A ledger that is open is not read again, so no request of a long run waits
// for a ledger of many megabytes.
func TestALedgerIsReadOnce(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.reserve(usd)
	before, err := os.Lstat(f.path())
	if err != nil {
		t.Fatal(err)
	}
	f.reserve(usd)
	if after, err := os.Lstat(f.path()); err != nil || !os.SameFile(before, after) {
		t.Fatalf("the ledger was written anew: %v", err)
	}
}

// Without t.Parallel, no other test writes to the log.
func TestWhatOnlyTheLogSays(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	says := func(want string) {
		t.Helper()
		if !strings.Contains(logged.String(), want) || strings.Count(logged.String(), "\n") != 1 {
			t.Errorf("the log says %q, want %q", logged.String(), want)
		}
		logged.Reset()
	}

	f := newFixture(t)
	stranger := f.run
	stranger.Address = away
	for range 2 {
		if _, err := f.store.Begin(stranger, budget); !errors.Is(err, ErrOtherAddress) {
			t.Fatal(err)
		}
	}
	says("mags: the identity of " + runID + " came from 10.0.0.8, but the run is at 10.0.0.7, so MAGS refuses it there")

	refused, sent := f.begin(), f.reserve(usd)
	f.store.sync = func(*os.File) error { return syscall.EIO }
	refused.Refuse(Asked{}, 400, "x")
	says("mags: a refused request leaves no line: write the ledger of " + runID + ": input/output error")
	sent.End(Outcome{Status: 200})
	says("mags: the end of 1 request(s) is not in the ledger: write the ledger of " + runID + ": input/output error")

	if err := os.WriteFile(f.path(), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.isDamaged("ledger")
	f.store.runs[runID].failures = MaxRequests
	f.isDamaged("ledger, again")
	says("mags: the ledger of " + runID + " is damaged: it has no first line")
	refused.Refuse(Asked{}, 400, "x")
	says("mags: a refused request leaves no line: the ledger of " + runID + " is damaged: it has no first line")
	sent.End(Outcome{Status: 200})
	says("mags: the end of 2 request(s) is not in the ledger: the ledger of " + runID + " is damaged: it has no first line")

	f = newFixture(t)
	f.reserve(usd)
	f.crash()
	f.hasEnded("after a crash")
	f.hasEnded("again")
	says("mags: the budget of " + runID + " ends: the end of 1 request(s) is not in the ledger")
}

func TestVendorTextThatIsNotPlainIsLeftOut(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.reserve(usd).End(Outcome{Status: 200, VendorModel: "a\"b", VendorRequestID: strings.Repeat("r", 129)})
	f.reserve(usd).End(Outcome{Status: 200, VendorModel: strings.Repeat("m", 128), VendorRequestID: "req_A-1.b:2"})
	lines := strings.Split(f.ledger(), "\n")
	if strings.Contains(lines[2], "vendor") {
		t.Errorf("line: %s", lines[2])
	}
	if !strings.Contains(lines[4], `"vendor":{"model":"`+strings.Repeat("m", 128)+`","request_id":"req_A-1.b:2"}`) {
		t.Errorf("line: %s", lines[4])
	}
}

// The longest line that a request can leave fits, so a ledger stays under
// its limit.
func TestTheLongestLineFits(t *testing.T) {
	t.Parallel()

	most := money.Amount(999_999_999_999_999_999)
	bytes, duration := int64(1)<<62, int64(1)<<62
	for _, l := range []line{
		{Event: eventReserved, Request: MaxRequests, StartedAt: "2026-12-23T12:00:00Z", ModelAPI: "anthropic-messages", Path: "/v1/messages", Model: strings.Repeat("m", 128), RequestBytes: &bytes, ReservedUSD: &most},
		{
			Event: eventEnded, Request: MaxRequests, DurationMS: &duration, Status: 999, Refusal: "spend_record_unavailable", ResponseBytes: &bytes,
			Vendor:     &vendorAnswer{Model: strings.Repeat("m", 128), RequestID: strings.Repeat("r", 128)},
			Tokens:     &modelapi.TokenCounts{Input: 1e9, CacheWrite5m: 1e9, CacheWrite1h: 1e9, CacheRead: 1e9, Output: 1e9},
			ChargedUSD: &most, EndsBudget: "unknown price: server_tool_use",
		},
	} {
		if encoded, err := encodeLine(l); err != nil || len(encoded) > MaxLineBytes/2 {
			t.Errorf("%d bytes, %v", len(encoded), err)
		}
	}
	// Each request can have two lines, after the first one.
	if MaxLedgerBytes != 20_001*2_048 {
		t.Errorf("a ledger can take %d bytes", MaxLedgerBytes)
	}
	// The quotes and the newline are 3 bytes.
	if encoded, err := encodeLine(strings.Repeat("x", MaxLineBytes-3)); err != nil || len(encoded) != MaxLineBytes {
		t.Errorf("the longest line has %d bytes, %v", len(encoded), err)
	}
	if encoded, err := encodeLine(strings.Repeat("x", MaxLineBytes-2)); err == nil || encoded != nil {
		t.Errorf("a longer line has %d bytes", len(encoded))
	}
}

// A ledger that cannot begin refuses the request now, and each try counts.
func TestALedgerThatCannotBegin(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	other := Run{ID: "run-1", Scope: "agents", ExpiresAt: f.run.ExpiresAt, Address: home}
	path := filepath.Join(f.folder, "run-1.jsonl")
	fails := func(why, want string) {
		t.Helper()
		var record *RecordError
		request, err := f.store.Begin(other, budget)
		if request != nil || !errors.As(err, &record) || record.Permanent || !strings.HasPrefix(err.Error(), "begin the ledger of run-1: ") || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: Begin = %v, %v", why, request, err)
		}
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: the ledger: %v", why, err)
		}
	}
	if err := os.MkdirAll(filepath.Join(path+".new", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	fails("a folder in the way", "exists")
	if err := os.RemoveAll(path + ".new"); err != nil {
		t.Fatal(err)
	}
	f.store.maxBytes = 1
	fails("no room", "state.max_bytes")
	f.store.maxBytes = room
	// MAGS does not know yet whose requests these were, so the run has all of
	// its own left.
	request, err := f.store.Begin(other, budget)
	if err != nil {
		t.Fatal(err)
	}
	request.Close()
	if got := f.store.runs["run-1"].account.requests; got != 0 {
		t.Errorf("%d requests count, want none", got)
	}
}

// While the disk fails, nobody can keep MAGS reading a ledger forever. That is
// no end of a budget, and the run does not hear that it is.
func TestALedgerThatNeverBegins(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.store.maxBytes = 1
	other := Run{ID: "run-1", Scope: "agents", ExpiresAt: f.run.ExpiresAt, Address: home}
	isRefused := func(permanent bool, why string) {
		t.Helper()
		var record *RecordError
		request, err := f.store.Begin(other, budget)
		if request != nil || !errors.As(err, &record) || record.Permanent != permanent || !strings.Contains(err.Error(), why) {
			t.Fatalf("Begin = %v, %v", request, err)
		}
	}
	for range MaxRequests {
		isRefused(false, "state.max_bytes")
	}
	f.store.maxBytes = room
	isRefused(true, "MAGS could not read or write it 10000 times")
	if _, err := os.Lstat(filepath.Join(f.folder, "run-1.jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the ledger: %v", err)
	}
	// It is no end of the budget, so a new start of MAGS may forget it.
	f.restart()
	request, err := f.store.Begin(other, budget)
	if err != nil {
		t.Fatal(err)
	}
	request.Close()
}

// The same for a ledger that MAGS has read before, in each step of a request.
func TestALedgerThatIsNeverWrittenAgain(t *testing.T) {
	t.Parallel()

	another := func(f *fixture, _ *Request) error { _, err := f.store.Begin(f.run, budget); return err }
	waited := func(_ *fixture, waiting *Request) error { return waiting.Reserve(asked, 0) }
	for name, c := range map[string]struct {
		fail func(f *fixture)
		next func(f *fixture, waiting *Request) error
	}{
		"another request":       {func(f *fixture) { f.breakDisk() }, another},
		"a request that waited": {func(f *fixture) { f.breakDisk() }, waited},
		// The disk takes the whole ledger, and no line after it.
		"only the reservation": {func(f *fixture) { f.store.sync = func(*os.File) error { return syscall.EIO } }, waited},
	} {
		f := newFixture(t)
		waiting := f.begin()
		c.fail(f)
		var record *RecordError
		if err := waiting.Reserve(asked, 0); !errors.As(err, &record) || record.Permanent {
			t.Fatalf("%s: %v", name, err)
		}
		r := f.store.runs[runID]
		r.failures += MaxRequests - 4
		for range 3 {
			if err := c.next(f, waiting); !errors.As(err, &record) || record.Permanent {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if err := c.next(f, waiting); !errors.As(err, &record) || !record.Permanent || !strings.Contains(err.Error(), "MAGS could not read or write it 10000 times") {
			t.Errorf("%s, after the last time: %v", name, err)
		}
	}
}

func TestANewLedgerNeedsToSeeTheRoomThatIsTaken(t *testing.T) {
	t.Parallel()

	if os.Geteuid() == 0 {
		t.Skip("root can read every folder")
	}
	f := newFixture(t)
	if err := os.Chmod(f.folder, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(f.folder, 0o700) })
	other := Run{ID: "run-1", Scope: "agents", ExpiresAt: f.run.ExpiresAt, Address: home}
	if request, err := f.store.Begin(other, budget); request != nil || !errors.Is(err, os.ErrPermission) {
		t.Errorf("Begin = %v, %v", request, err)
	}
}

func TestTheRoomForLedgersIsBounded(t *testing.T) {
	t.Parallel()

	clock := newClock()
	folder := t.TempDir()
	// Room for the lock, exactly two runs in progress and one that has ended.
	const inProgress = MaxLedgerBytes + 4<<10
	first := int64(len(`{"schema":{"name":"model-access-governance.spend-ledger","version":"v1"},"run":{"id":"run-0123456789abcdef","address":"10.0.0.7"},"scope":"agents","expires_at":"2026-12-23T13:00:00Z"}` + "\n"))
	store, err := Open(folder, 4<<10+2*inProgress+4<<10+first, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ends := map[int]time.Time{}
	begin := func(number int) error {
		if ends[number].IsZero() {
			ends[number] = clock.now().Add(time.Hour)
		}
		request, err := store.Begin(Run{ID: fmt.Sprintf("run-%016x", number), Scope: "agents", ExpiresAt: ends[number], Address: home}, budget)
		if err == nil {
			request.Close()
		}
		return err
	}
	for number := range 2 {
		if err := begin(number); err != nil {
			t.Fatal(err)
		}
	}
	if err := begin(2); !errors.Is(err, errFull) {
		t.Fatalf("a third run in progress: %v", err)
	}
	if err := begin(1); err != nil {
		t.Fatalf("a run that has its ledger: %v", err)
	}
	clock.add(time.Hour)
	if err := begin(3); err != nil {
		t.Fatalf("a third run after two have ended: %v", err)
	}
	if err := begin(4); !errors.Is(err, errFull) {
		t.Fatalf("a fourth run: %v", err)
	}
	if err := os.Remove(filepath.Join(folder, "run-0000000000000000.jsonl")); err != nil {
		t.Fatal(err)
	}
	if err := begin(4); err != nil {
		t.Fatalf("a fourth run after the owner removed one: %v", err)
	}
}

// Runs that begin at the same time cannot take the same room.
func TestTwoLedgersCannotTakeTheSameRoom(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	// Room for four, and a megabyte: MAGS writes a ledger anew before it goes
	// on, so for a moment some of them are there twice.
	f.store.maxBytes = 1<<20 + 4*(MaxLedgerBytes+4<<10)
	var begun, full atomic.Int32
	var wait sync.WaitGroup
	for number := range 20 {
		wait.Go(func() {
			request, err := f.store.Begin(Run{ID: fmt.Sprintf("run-%d", number), Scope: "agents", ExpiresAt: f.run.ExpiresAt, Address: home}, budget)
			switch {
			case err == nil:
				begun.Add(1)
				request.Close()
			case errors.Is(err, errFull):
				full.Add(1)
			default:
				t.Error(err)
			}
		})
	}
	wait.Wait()
	// The run of the fixture has a ledger already.
	if begun.Load() != 3 || full.Load() != 17 {
		t.Errorf("%d ledgers begun, and no room for %d", begun.Load(), full.Load())
	}
}

// Whoever starts runs learns that no new one would get a ledger, before one
// comes for nothing.
func TestWhetherOneMoreRunHasRoom(t *testing.T) {
	t.Parallel()

	clock := newClock()
	folder := t.TempDir()
	const inProgress = MaxLedgerBytes + 4<<10
	store, err := Open(folder, 4<<10+2*inProgress, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	is := func(want bool, when string) {
		t.Helper()
		if got := store.HasRoom(); got != want {
			t.Errorf("%s: %v, want %v", when, got, want)
		}
	}
	begin := func(id string) error {
		request, err := store.Begin(Run{ID: id, Scope: "agents", ExpiresAt: clock.now().Add(time.Hour), Address: home}, budget)
		if err == nil {
			request.Close()
		}
		return err
	}
	is(true, "an empty folder")
	if err := begin("run-1"); err != nil {
		t.Fatal(err)
	}
	is(true, "room for one more")
	store.maxBytes--
	clock.add(lookInterval)
	is(false, "one byte too little")
	store.maxBytes++
	clock.add(lookInterval)
	is(true, "exactly enough")
	if err := begin("run-2"); err != nil {
		t.Fatal(err)
	}
	is(false, "as soon as the last room is taken")
	if err := os.Remove(filepath.Join(folder, "run-1.jsonl")); err != nil {
		t.Fatal(err)
	}
	clock.add(lookInterval - time.Nanosecond)
	is(false, "the owner has removed a ledger, a moment before the next look")
	clock.add(time.Nanosecond)
	is(true, "the next look")

	// What takes the room need not be a ledger of MAGS.
	if err := os.WriteFile(filepath.Join(folder, "large"), make([]byte, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	is(true, "something else takes the room, before the next look")
	if err := begin("run-3"); !errors.Is(err, errFull) {
		t.Errorf("a run without room: %v", err)
	}
	is(false, "a run found none")

	// A folder that MAGS cannot look at has none.
	if err := os.Remove(filepath.Join(folder, "large")); err != nil {
		t.Fatal(err)
	}
	clock.add(lookInterval)
	is(true, "room again")
	store.folder = filepath.Join(folder, "missing")
	clock.add(lookInterval)
	is(false, "the folder is missing")
}

// The owner's limit can be larger than what the disk has left.
func TestADiskWithoutRoomForOneMoreRun(t *testing.T) {
	t.Parallel()

	clock := newClock()
	folder := t.TempDir()
	store, err := Open(folder, room, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	// The disk of a system folder has no room for anybody.
	full := map[string]string{"linux": "/sys", "darwin": "/dev"}[runtime.GOOS]
	store.folder, store.maxBytes = full, math.MaxInt64
	if err := store.checkRoom(); !errors.Is(err, errDiskFull) {
		t.Errorf("the room in %s: %v", full, err)
	}
	store.folder, store.maxBytes = folder, room

	left, broken := int64(MaxLedgerBytes+4<<10), error(nil)
	store.hasSpace = func(of string, bytes int64, _ uint64) (bool, error) {
		if of != folder {
			t.Errorf("asked about %s", of)
		}
		return bytes <= left, broken
	}
	begin := func() error {
		request, err := store.Begin(Run{ID: "run-1", Scope: "agents", ExpiresAt: clock.now().Add(time.Hour), Address: home}, budget)
		if err == nil {
			request.Close()
		}
		return err
	}
	is := func(want bool, when string) {
		t.Helper()
		if got := store.HasRoom(); got != want {
			t.Errorf("%s: %v, want %v", when, got, want)
		}
	}
	is(true, "exactly enough")
	left--
	is(true, "one byte too little, before the next look")
	clock.add(lookInterval)
	is(false, "one byte too little")
	if err := begin(); !errors.Is(err, errDiskFull) {
		t.Errorf("a run without room: %v", err)
	}
	left++
	is(true, "after a run found none, as soon as there is some")
	broken = errors.New("a broken disk")
	clock.add(lookInterval)
	is(false, "a disk that does not say how much is left")
	if err := begin(); !errors.Is(err, broken) {
		t.Errorf("a run at a broken disk: %v", err)
	}
	if files, err := filepath.Glob(filepath.Join(folder, "run-1*")); err != nil || len(files) != 0 {
		t.Errorf("the refused run left %v, %v", files, err)
	}
	broken = nil
	if err := begin(); err != nil {
		t.Errorf("a run with room: %v", err)
	}
	left = 0
	if err := begin(); err != nil {
		t.Errorf("a run that has its ledger: %v", err)
	}
}

// MAGS is ready exactly when a new run can begin, however few places for files
// the disk has. A run that has its ledger needs one place.
func TestADiskWithFewPlacesForFilesAsRoot(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("needs root on Linux to make a disk with few places")
	}
	for places := range 4 {
		folder := t.TempDir()
		mount := exec.Command("mount", "-t", "tmpfs", "-o", "size=200m,nr_inodes=20", "tmpfs", folder)
		mount.Dir = "/"
		if output, err := mount.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, output)
		}
		unmount := exec.Command("umount", "--lazy", folder)
		unmount.Dir = "/"
		t.Cleanup(func() { _ = unmount.Run() })
		f := newFixture(t) // with a run that has its ledger
		content := f.ledger()
		f.folder = folder
		if err := os.WriteFile(f.path(), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		f.restart()
		f.store.maxBytes = math.MaxInt64
		for taken := 0; ; taken++ {
			var disk syscall.Statfs_t
			if err := syscall.Statfs(folder, &disk); err != nil {
				t.Fatal(err)
			}
			if disk.Ffree == uint64(places) {
				break
			}
			if err := os.WriteFile(filepath.Join(folder, fmt.Sprint("other-", taken)), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		begin := func(id string) error {
			run := f.run
			run.ID = id
			request, err := f.store.Begin(run, budget)
			if err == nil {
				request.Close()
			}
			return err
		}
		if err := begin(runID); (err == nil) != (places >= 1) {
			t.Errorf("%d places: a run with a ledger gets %v", places, err)
		}
		ready := f.store.HasRoom()
		if err := begin("run-1"); ready != (places >= 2) || (err == nil) != ready {
			t.Errorf("%d places: ready %v, and a new run gets %v", places, ready, err)
		}
	}
}

// What a file of the folder counts for, by what is in it. The lock counts for
// one block.
func TestTheRoomOfOneFile(t *testing.T) {
	t.Parallel()

	const block, longest = 4 << 10, 4<<10 + MaxLedgerBytes
	for name, test := range map[string]struct {
		change func(f *fixture) error
		want   int64
	}{
		"in progress":  {func(*fixture) error { return nil }, longest},
		"a tick early": {func(f *fixture) error { f.clock.add(time.Hour - time.Nanosecond); return nil }, longest},
		"ended": {func(f *fixture) error {
			f.clock.add(time.Hour)
			return os.WriteFile(f.path(), []byte(f.ledger()+strings.Repeat("x", 5000)), 0o600)
		}, block + 5000 + int64(len(`{"schema":{"name":"model-access-governance.spend-ledger","version":"v1"},"run":{"id":"run-0123456789abcdef","address":"10.0.0.7"},"scope":"agents","expires_at":"2026-12-23T13:00:00Z"}`+"\n"))},
		"removed": {func(f *fixture) error { return os.Remove(f.path()) }, 0},
		"damaged": {func(f *fixture) error { f.clock.add(time.Hour); return os.WriteFile(f.path(), []byte("x\n"), 0o600) }, longest},
		"empty":   {func(f *fixture) error { f.clock.add(time.Hour); return os.WriteFile(f.path(), nil, 0o600) }, longest},
		"a link to one that has ended": {func(f *fixture) error {
			f.clock.add(time.Hour)
			elsewhere := filepath.Join(t.TempDir(), "ledger")
			return errors.Join(os.Rename(f.path(), elsewhere), os.Symlink(elsewhere, f.path()))
		}, longest},
		"longer than ever": {func(f *fixture) error { return os.Truncate(f.path(), MaxLedgerBytes+9) }, longest + 9},
		"what a crash left": {func(f *fixture) error {
			return errors.Join(os.Remove(f.path()), os.WriteFile(f.path()+".new", make([]byte, 7000), 0o600))
		}, block + 7000},
	} {
		f := newFixture(t)
		if err := test.change(f); err != nil {
			t.Fatal(err)
		}
		if got, err := f.store.usedBytes(); err != nil || got != block+test.want {
			t.Errorf("%s: %d bytes, %v, want %d", name, got, err, block+test.want)
		}
	}
}

// A folder that MAGS cannot look at does not count as an empty one.
func TestNoLedgerBeginsWithoutALookAtTheRoom(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.store.folder = filepath.Join(f.folder, "missing")
	if used, err := f.store.usedBytes(); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("%d bytes, %v", used, err)
	}
	if err := f.store.beginLedger(f.run); !errors.Is(err, fs.ErrNotExist) || !strings.HasPrefix(err.Error(), "open ") {
		t.Errorf("a ledger begins: %v", err)
	}
}

func TestEndedRunsLeaveMemory(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	held := f.begin()
	begin := func(id string) {
		t.Helper()
		request, err := f.store.Begin(Run{ID: id, Scope: "agents", ExpiresAt: f.clock.now().Add(time.Hour), Address: home}, budget)
		if err != nil {
			t.Fatal(err)
		}
		request.Close()
	}
	begin("run-idle")
	f.clock.add(time.Hour)
	begin("run-next")
	delete(f.store.runs, "run-next")
	// A run with a request in progress stays, so that it can be settled.
	if _, ok := f.store.runs[runID]; !ok || len(f.store.runs) != 1 {
		t.Fatalf("runs in memory: %v", f.store.runs)
	}
	held.Refuse(Asked{}, 400, "x")
	if !strings.Contains(f.ledger(), `"event":"refused"`) {
		t.Fatal("the last request left no line")
	}

	// A request can find its run just before the store drops it.
	found := f.store.runs[runID]
	held.Close()
	f.store.forgetEnded()
	if request, err := found.begin(home, budget); !errors.Is(err, ErrExpired) || len(f.store.runs) != 0 {
		t.Fatalf("begin = %v, %v, with %d runs in memory", request, err, len(f.store.runs))
	}
	if found.ledger != nil {
		t.Fatal("the ledger of an ended run stays open")
	}
}

// An ended run also stays until its last end is in the ledger, or never can be.
func TestAnEndedRunLeavesMemoryWithAWholeLedger(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	sent := f.reserve(usd)
	repair := f.breakDisk()
	sent.End(Outcome{Status: 200, Charge: usd})
	sent.Close()
	f.clock.add(time.Hour)
	f.store.forgetEnded()
	if len(f.store.runs) != 1 || len(f.ends()) != 0 {
		t.Fatalf("%d runs in memory, ends in the ledger: %q", len(f.store.runs), f.ends())
	}
	repair()
	f.store.forgetEnded()
	if len(f.store.runs) != 0 || len(f.ends()) != 1 {
		t.Fatalf("%d runs in memory, ends in the ledger: %q", len(f.store.runs), f.ends())
	}

	damaged := newFixture(t)
	sent = damaged.reserve(usd)
	damaged.breakDisk()()
	if err := os.WriteFile(damaged.path(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	sent.End(Outcome{Status: 200, Charge: usd})
	sent.Close()
	damaged.clock.add(time.Hour)
	damaged.store.forgetEnded()
	if len(damaged.store.runs) != 0 {
		t.Fatal("a run with a damaged ledger stays in memory")
	}
}

// MAGS never makes the folder: it may be missing because it was lost, and then
// every run in progress would get its cap once more.
func TestAFolderThatCannotBeUsed(t *testing.T) {
	t.Parallel()

	folder := t.TempDir()
	missing, file := filepath.Join(folder, "missing"), filepath.Join(folder, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	below := filepath.Join(file, "x")
	for path, want := range map[string]string{
		missing: missing + " is missing: make it before the first start, or bring it back with its ledgers",
		file:    file + " is not a folder",
		below:   "stat " + below + ": not a directory",
	} {
		if store, err := Open(path, room, time.Now); store != nil || err == nil || err.Error() != want {
			t.Errorf("%v, %v", store, err)
		}
	}
	if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the folder is there now: %v", err)
	}
}

func TestOneStoreForAFolder(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	if second, err := Open(f.folder, room, f.clock.now); err == nil {
		second.Close()
		t.Fatal("two stores on one folder")
	} else if !strings.Contains(err.Error(), "another process uses this folder") {
		t.Fatal(err)
	}
}
