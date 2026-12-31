package spend

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"execution-substrate/es/contract"
	"execution-substrate/addons/mags/modelapi"
	"execution-substrate/addons/mags/money"
)

const (
	runID = "run-0123456789abcdef"
	model = "claude-sonnet-5-5"
	room  = 1 << 40
)

var asked = Asked{ModelAPI: modelapi.AnthropicMessages, Path: "/v1/messages", Model: model, Bytes: 100}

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

// fixture is a store with the allowance of one run: 5 dollars for an hour.
type fixture struct {
	t      *testing.T
	folder string
	clock  *clock
	store  *Store
	token  string
}

// settings let a run spend 5 dollars on the model of these tests.
const settings = `{"model_apis":[{"api":"anthropic-messages","key_name":"dev","models":["` + model + `"]}],"max_run_spend_usd":"5.00"}`

func allowanceFor(t *testing.T, id string) (contract.Allowance, string) {
	t.Helper()
	token, err := contract.NewRunToken(id)
	if err != nil {
		t.Fatal(err)
	}
	return contract.Allowance{
		Schema: contract.AllowanceSchema, Run: contract.Run{ID: id, TokenDigest: contract.RunTokenDigest(token)}, Lane: "agents",
		DoorSettings: []byte(settings), EndsAt: "2026-12-23T13:00:00Z",
	}, token
}

// fits is the check of an allowance that MAGS can serve.
func fits() error { return nil }

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, folder: filepath.Join(t.TempDir(), "state"), clock: newClock()}
	f.open()
	t.Cleanup(func() { f.store.Close() })
	allowance, token := allowanceFor(t, runID)
	if created, err := f.store.Put(allowance, fits); err != nil || !created {
		t.Fatalf("Put = %v, %v", created, err)
	}
	f.token = token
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

func (f *fixture) path(name string) string { return filepath.Join(f.folder, "runs", runID, name) }

func (f *fixture) ledger() string {
	f.t.Helper()
	content, err := os.ReadFile(f.path(ledgerFile))
	if err != nil {
		f.t.Fatal(err)
	}
	return string(content)
}

func (f *fixture) begin() *Request {
	f.t.Helper()
	request, err := f.store.Begin(f.token, "agents")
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

func (f *fixture) refusesToken(why string) {
	f.t.Helper()
	if request, err := f.store.Begin(f.token, "agents"); !errors.Is(err, ErrRunToken) || request != nil {
		f.t.Fatalf("%s: Begin = %v, %v", why, request, err)
	}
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
	third.End(Outcome{Status: 502, Refusal: "vendor_unreachable", Charge: usd, EndsAllowance: "a reason"})

	want := `{"schema":{"name":"execution-substrate.model-spend-ledger","version":"v1"},"run":{"id":"run-0123456789abcdef"},"lane":"agents"}
{"event":"reserved","request":1,"started_at":"2026-12-23T12:00:00Z","model_api":"anthropic-messages","path":"/v1/messages","model":"claude-sonnet-5-5","request_bytes":100,"reserved_usd":"2.000000000"}
{"event":"ended","request":1,"duration_ms":2500,"status":200,"response_bytes":321,"vendor":{"model":"claude-sonnet-5-5-20261001","request_id":"req_1"},"tokens":{"input_tokens":1,"cache_write_5m_tokens":2,"cache_write_1h_tokens":3,"cache_read_tokens":4,"output_tokens":5},"charged_usd":"0.250000000"}
{"event":"refused","request":2,"started_at":"2026-12-23T12:00:02Z","duration_ms":0,"request_bytes":0,"status":400,"refusal":"request_not_supported"}
{"event":"reserved","request":3,"started_at":"2026-12-23T12:00:02Z","model_api":"anthropic-messages","path":"/v1/messages","model":"claude-sonnet-5-5","request_bytes":100,"reserved_usd":"1.000000000"}
{"event":"ended","request":3,"duration_ms":0,"status":502,"refusal":"vendor_unreachable","response_bytes":0,"charged_usd":"1.000000000","ends_allowance":"a reason"}
`
	if got := f.ledger(); got != want {
		t.Fatalf("ledger:\n%s\nwant:\n%s", got, want)
	}
	for name, mode := range map[string]os.FileMode{"": os.ModeDir | 0o700, "ledger.jsonl": 0o600, "allowance.json": 0o600} {
		if info, err := os.Lstat(f.path(name)); err != nil || info.Mode() != mode {
			t.Errorf("%s: %v, %v", name, info, err)
		}
	}
	f.refusesToken("after a request that ended the allowance")
	f.restart()
	f.refusesToken("after that and a restart")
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

func TestAnotherRequestDoesNotReviveAnAllowance(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	first, second, third := f.reserve(usd), f.reserve(usd), f.begin()
	first.End(Outcome{Status: 200, Charge: usd, EndsAllowance: "a reason"})
	second.End(Outcome{Status: 200, Charge: usd})
	if err := third.Reserve(asked, 1); !errors.Is(err, ErrRunToken) {
		t.Fatalf("Reserve = %v", err)
	}
	f.refusesToken("after the end of another request")
	f.restart()
	f.refusesToken("after that and a restart")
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
	f.restart()
	// The open reservation counts after a restart.
	refuses(2*usd + 1)
	third := f.reserve(2 * usd)
	third.End(Outcome{Status: 200, Charge: 0})
	// Its request ends with the store that is gone, and nothing comes back.
	_ = second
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

func TestWhichTokenIsAccepted(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	other, err := contract.NewRunToken(runID)
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := contract.NewRunToken("run-ffffffffffffffff")
	if err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct{ token, lane string }{
		"no token":                {"", "agents"},
		"another secret":          {other, "agents"},
		"another run":             {unknown, "agents"},
		"another lane":            {f.token, "research"},
		"no lane":                 {f.token, ""},
		"the digest as the token": {contract.RunTokenDigest(f.token), "agents"},
	} {
		if request, err := f.store.Begin(test.token, test.lane); !errors.Is(err, ErrRunToken) || request != nil {
			t.Errorf("%s: %v, %v", name, request, err)
		}
	}
	request := f.begin()
	if api, ok := request.Access().To(modelapi.AnthropicMessages); !ok || api.KeyName != "dev" || request.RunID() != runID || !request.Start().Equal(f.clock.now()) || !request.EndsAt().Equal(f.clock.now().Add(time.Hour)) {
		t.Errorf("request of %s with %+v from %v to %v", request.RunID(), request.Access(), request.Start(), request.EndsAt())
	}
	if strings.Count(f.ledger(), "\n") != 1 {
		t.Errorf("a refused token left a line: %s", f.ledger())
	}
}

func TestAnAllowanceEndsWithItsTime(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.clock.add(time.Hour - time.Nanosecond)
	late := f.reserve(usd)
	f.clock.add(time.Nanosecond)
	f.refusesToken("at the end")
	// A request that was sent in time is still settled.
	late.End(Outcome{Status: 200, Charge: 1})
	if !strings.Contains(f.ledger(), `"event":"ended","request":1`) {
		t.Fatalf("ledger: %s", f.ledger())
	}
	f.restart()
	f.refusesToken("at the end, after a restart")
	// The end does not move when the clock does.
	f.clock.add(-time.Hour)
	f.begin()
}

func TestARequestThatWaitedForTheEndCannotReserve(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	waiting := f.begin()
	f.reserve(usd).End(Outcome{Status: 200, Charge: 2 * usd, EndsAllowance: "a reason"})
	if err := waiting.Reserve(asked, 1); !errors.Is(err, ErrRunToken) {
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
	extra, err := f.store.Begin(f.token, "agents")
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
	if again, err := f.store.Begin(f.token, "agents"); !errors.Is(err, ErrTooManyRequests) {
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
	// A ledger with all requests but two.
	var ledger bytes.Buffer
	ledger.WriteString(f.ledger())
	size := int64(1)
	for number := 1; number <= MaxRequests-2; number++ {
		encoded, err := encodeLine(line{Event: eventRefused, Request: number, Status: 400, RequestBytes: &size})
		if err != nil {
			t.Fatal(err)
		}
		ledger.Write(encoded)
	}
	if err := os.WriteFile(f.path(ledgerFile), ledger.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	f.begin().Refuse(Asked{}, 400, "x")
	// This one leaves no line, and counts all the same.
	f.begin()
	f.refusesToken("after the last request")
	f.refusesToken("and again")
	f.restart()
	f.begin().Refuse(Asked{}, 400, "x")
	f.refusesToken("after the last line, too")
	f.restart()
	f.refusesToken("after another restart")
}

func TestALineThatACrashCutOffIsDropped(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.reserve(3 * usd)
	reserved := f.ledger()
	f.reserve(2 * usd).End(Outcome{Status: 200, Charge: 0})
	whole := f.ledger()
	for cut := len(reserved); cut < len(whole); cut++ {
		if err := os.WriteFile(f.path(ledgerFile), []byte(whole[:cut]), 0o600); err != nil {
			t.Fatal(err)
		}
		f.restart()
		request := f.begin()
		request.Refuse(Asked{}, 400, "x")
		request.Close()
		end := strings.LastIndexByte(whole[:cut], '\n') + 1
		if got := f.ledger(); !strings.HasPrefix(got, whole[:end]+`{"event":"refused"`) || strings.Count(got, "\n") != strings.Count(whole[:end], "\n")+1 {
			t.Fatalf("cut at %d: ledger %s", cut, got)
		}
		// The second reservation counts when its line is whole and its end is
		// not there.
		left := 2 * usd
		if strings.Contains(whole[:end], `"request":2`) {
			left = 0
		}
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
		"another format name":       strings.Replace(whole, "model-spend-ledger", "other-ledger", 1),
		"another run":               strings.Replace(whole, runID, "run-ffffffffffffffff", 1),
		"another lane":              strings.Replace(whole, `"lane":"agents"`, `"lane":"other"`, 1),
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
		if err := os.WriteFile(f.path(ledgerFile), []byte(change), 0o600); err != nil {
			t.Fatal(err)
		}
		f.isDamaged(name)
		if f.ledger() != change {
			t.Errorf("%s: the damaged ledger was changed", name)
		}
		// It stays refused when somebody mends the file while MAGS runs.
		if err := os.WriteFile(f.path(ledgerFile), []byte(whole), 0o600); err != nil {
			t.Fatal(err)
		}
		f.isDamaged(name + ", mended")
	}

	for name, change := range map[string]func(path string) error{
		"missing": func(path string) error { return os.Remove(path) },
		"a link": func(path string) error {
			return errors.Join(os.Rename(path, path+"x"), os.Symlink(path+"x", path))
		},
		"a folder": func(path string) error { return errors.Join(os.Remove(path), os.Mkdir(path, 0o700)) },
		"too long": func(path string) error { return os.Truncate(path, MaxLedgerBytes+MaxLineBytes+1) },
		// The first line is right but for a space.
		"another spelling": func(path string) error {
			return os.WriteFile(path, []byte(strings.Replace(whole, `"lane":`, `"lane": `, 1)), 0o600)
		},
	} {
		f := newFixture(t)
		if err := change(f.path(ledgerFile)); err != nil {
			t.Fatal(err)
		}
		f.isDamaged(name)
	}
}

func (f *fixture) isDamaged(name string) {
	f.t.Helper()
	request, err := f.store.Begin(f.token, "agents")
	var record *RecordError
	if !errors.As(err, &record) || !record.Permanent || request != nil {
		f.t.Errorf("%s: %v, %v", name, request, err)
	}
}

func TestADamagedAllowanceRefusesItsRun(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		change func(path string, encoded []byte) error
		want   string
	}{
		"cut off": {func(path string, encoded []byte) error { return os.WriteFile(path, encoded[:len(encoded)-1], 0o600) }, "not JSON"},
		"empty":   {func(path string, _ []byte) error { return os.WriteFile(path, nil, 0o600) }, "not JSON"},
		"another format": {func(path string, encoded []byte) error {
			return os.WriteFile(path, bytes.Replace(encoded, []byte(`"v1"`), []byte(`"v2"`), 1), 0o600)
		}, "/v2 is not"},
		"settings that MAGS does not have": {func(path string, encoded []byte) error {
			return os.WriteFile(path, bytes.Replace(encoded, []byte("max_run_spend_usd"), []byte("max_run_spend_eur"), 1), 0o600)
		}, `door_settings: unknown key "max_run_spend_eur"`},
		"another run": {func(path string, encoded []byte) error {
			return os.WriteFile(path, bytes.Replace(encoded, []byte(runID), []byte("run-ffffffffffffffff"), 1), 0o600)
		}, "it is for another run"},
		"a higher cap, written by hand": {func(path string, encoded []byte) error {
			return os.WriteFile(path, append(bytes.Replace(encoded, []byte("5.00"), []byte("500.00"), 1), '\n'), 0o600)
		}, "one accepted encoding"},
		"too long": {func(path string, _ []byte) error { return os.Truncate(path, contract.MaxAllowanceBytes+1) }, "it is longer than 16384 bytes"},
		"a link": {func(path string, _ []byte) error {
			return errors.Join(os.Rename(path, path+"x"), os.Symlink(path+"x", path))
		}, "it is a link"},
		"a folder": {func(path string, _ []byte) error {
			return errors.Join(os.Remove(path), os.Mkdir(path, 0o700))
		}, "it is not a regular file"},
	} {
		f := newFixture(t)
		encoded, err := os.ReadFile(f.path(allowanceFile))
		if err != nil {
			t.Fatal(err)
		}
		if err := test.change(f.path(allowanceFile), encoded); err != nil {
			t.Fatal(err)
		}
		f.isDamaged(name)
		f.isDamaged(name + ", again")
		if reason := f.store.runs[runID].unreadable.Error(); !strings.Contains(reason, "the allowance of "+runID+" is damaged: ") || !strings.Contains(reason, test.want) {
			t.Errorf("%s: %s", name, reason)
		}
		if used, err := f.store.usedBytes(); err != nil || used != folderBytes+MaxLedgerBytes {
			t.Errorf("%s: %d bytes in use, %v", name, used, err)
		}
		// Damage never gives the run a second budget.
		before := f.ledger()
		allowance, _, err := contract.DecodeAllowance(encoded)
		if err != nil {
			t.Fatal(err)
		}
		if created, err := f.store.Put(allowance, fits); err == nil || created || f.ledger() != before {
			t.Errorf("%s: stored again: %v, %v", name, created, err)
		}
	}
}

func TestAnAllowanceThatCannotBeReadNow(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	folder := f.path("")
	if err := errors.Join(os.Rename(folder, folder+"x"), os.WriteFile(folder, nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	var record *RecordError
	if request, err := f.store.Begin(f.token, "agents"); request != nil || !errors.As(err, &record) || record.Permanent || !strings.HasPrefix(err.Error(), "read the allowance of "+runID+": ") {
		t.Fatalf("Begin = %v, %v", request, err)
	}
	if err := errors.Join(os.Remove(folder), os.Rename(folder+"x", folder)); err != nil {
		t.Fatal(err)
	}
	f.begin()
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

	blocked := f.path(ledgerFile + ".new")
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
	_, err := f.store.Begin(f.token, "agents")
	isTemporary("write", err)
	second.Refuse(Asked{}, 400, "x")
	sent.End(Outcome{Status: 200, Charge: 0})
	if f.ledger() != before {
		t.Fatalf("ledger: %s", f.ledger())
	}

	if err := os.RemoveAll(blocked); err != nil {
		t.Fatal(err)
	}

	// A file in place of the run's folder: the ledger is not missing, and
	// cannot be opened.
	folder := f.path("")
	if err := errors.Join(os.Rename(folder, folder+"x"), os.WriteFile(folder, nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	isTemporary("read", first.Reserve(asked, usd))
	// Requests that MAGS cannot record come to an end too.
	begun := f.store.runs[runID].begun
	f.store.runs[runID].begun = MaxRequests
	f.refusesToken("after the last request, without a ledger")
	f.store.runs[runID].begun = begun
	if err := errors.Join(os.Remove(folder), os.Rename(folder+"x", folder)); err != nil {
		t.Fatal(err)
	}

	// The sent request cost nothing, and its end is in the ledger now.
	if err := first.Reserve(asked, 5*usd+1); !errors.Is(err, ErrSpendLimit) {
		t.Fatalf("Reserve = %v", err)
	}
	if err := first.Reserve(asked, 5*usd); err != nil {
		t.Fatal(err)
	}
	// Each request that could not begin counts.
	if got := f.store.runs[runID].begun; got != 4 {
		t.Errorf("%d requests begun, want 4", got)
	}
}

// breakDisk keeps the ledger from being written until the function that it
// returns has run.
func (f *fixture) breakDisk() (repair func()) {
	f.t.Helper()
	blocked := f.path(ledgerFile + ".new")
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

// A disk that was full for a while brings no money and no allowance back.
func TestAnEndThatTheDiskRefusedComesBeforeAnythingElse(t *testing.T) {
	t.Parallel()

	for name, next := range map[string]func(*fixture, *Request) error{
		"another request": func(f *fixture, _ *Request) error {
			_, err := f.store.Begin(f.token, "agents")
			return err
		},
		"a request that waited": func(_ *fixture, waiting *Request) error { return waiting.Reserve(asked, 1) },
	} {
		f := newFixture(t)
		waiting, first, second := f.begin(), f.reserve(usd), f.reserve(usd)
		repair := f.breakDisk()
		first.End(Outcome{Status: 200, Charge: usd / 2})
		second.End(Outcome{Status: 200, Charge: 2 * usd, EndsAllowance: "a reason"})
		var record *RecordError
		if err := next(f, waiting); !errors.As(err, &record) || record.Permanent {
			t.Errorf("%s, while the disk fails: %v", name, err)
		}
		repair()
		if err := next(f, waiting); !errors.Is(err, ErrRunToken) {
			t.Errorf("%s, after that: %v", name, err)
		}
		ends := f.ends()
		if len(ends) != 2 || !strings.Contains(ends[0], `"request":1,`) || !strings.Contains(ends[0], `"charged_usd":"0.500000000"}`) ||
			!strings.Contains(ends[1], `"request":2,`) || !strings.Contains(ends[1], `"charged_usd":"2.000000000","ends_allowance":"a reason"}`) {
			t.Errorf("%s: ends in the ledger: %q", name, ends)
		}
		f.restart()
		f.refusesToken(name + ", after a restart")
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

// MAGS writes such an end when it stops, too. A crash loses it: then the
// reservation counts as spent, as for any request without an end.
func TestAnEndThatTheDiskRefusedAndAStop(t *testing.T) {
	t.Parallel()

	stopped := newFixture(t)
	sent := stopped.reserve(usd)
	repair := stopped.breakDisk()
	sent.End(Outcome{Status: 200, Charge: usd, EndsAllowance: "a reason"})
	repair()
	stopped.restart()
	stopped.refusesToken("after a stop")

	crashed := newFixture(t)
	sent = crashed.reserve(usd)
	repair = crashed.breakDisk()
	sent.End(Outcome{Status: 200, Charge: 0})
	repair()
	if err := crashed.store.lock.Close(); err != nil {
		t.Fatal(err)
	}
	crashed.open()
	request := crashed.begin()
	if err := request.Reserve(asked, 4*usd+1); !errors.Is(err, ErrSpendLimit) {
		t.Errorf("Reserve = %v", err)
	}
	if err := request.Reserve(asked, 4*usd); err != nil {
		t.Error(err)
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
		if err != nil || file.Name() != f.path(ledgerFile) || len(whole) != len(f.ledger()) {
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
	before, err := os.Lstat(f.path(ledgerFile))
	if err != nil {
		t.Fatal(err)
	}
	f.reserve(usd)
	if after, err := os.Lstat(f.path(ledgerFile)); err != nil || !os.SameFile(before, after) {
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
	refused, sent := f.begin(), f.reserve(usd)
	f.store.sync = func(*os.File) error { return syscall.EIO }
	refused.Refuse(Asked{}, 400, "x")
	says("mags: a refused request leaves no line: write the ledger of " + runID + ": input/output error")
	sent.End(Outcome{Status: 200})
	says("mags: the end of 1 request(s) is not in the ledger: write the ledger of " + runID + ": input/output error")

	if err := os.WriteFile(f.path(ledgerFile), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.isDamaged("ledger")
	f.isDamaged("ledger, again")
	says("mags: the ledger of " + runID + " is damaged: it has no first line")
	refused.Refuse(Asked{}, 400, "x")
	says("mags: a refused request leaves no line: the ledger of " + runID + " is damaged: it has no first line")
	sent.End(Outcome{Status: 200})
	says("mags: the end of 2 request(s) is not in the ledger: the ledger of " + runID + " is damaged: it has no first line")

	if err := os.WriteFile(f.path(allowanceFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f.restart()
	f.isDamaged("allowance")
	f.isDamaged("allowance, again")
	says("mags: the allowance of " + runID + " is damaged: ")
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
		{Event: eventReserved, Request: MaxRequests, StartedAt: "2026-12-23T12:00:00Z", ModelAPI: modelapi.AnthropicMessages, Path: "/v1/messages", Model: strings.Repeat("m", 128), RequestBytes: &bytes, ReservedUSD: &most},
		{
			Event: eventEnded, Request: MaxRequests, DurationMS: &duration, Status: 999, Refusal: "spend_record_unavailable", ResponseBytes: &bytes,
			Vendor:     &vendorAnswer{Model: strings.Repeat("m", 128), RequestID: strings.Repeat("r", 128)},
			Tokens:     &modelapi.TokenCounts{Input: 1e9, CacheWrite5m: 1e9, CacheWrite1h: 1e9, CacheRead: 1e9, Output: 1e9},
			ChargedUSD: &most, EndsAllowance: "unknown price: server_tool_use",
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

func TestPutTakesOneAllowanceForARun(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.reserve(usd)
	before := f.ledger()
	encoded, err := f.store.Lookup(runID)
	if err != nil {
		t.Fatal(err)
	}
	same, _, err := contract.DecodeAllowance(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if created, err := f.store.Put(same, fits); err != nil || created {
		t.Fatalf("the same again: %v, %v", created, err)
	}
	other := same
	other.DoorSettings = bytes.Replace(same.DoorSettings, []byte(`"5.00"`), []byte(`"50.00"`), 1)
	if created, err := f.store.Put(other, fits); !errors.Is(err, ErrDiffers) || created {
		t.Fatalf("another one: %v, %v", created, err)
	}
	invalid := same
	invalid.Run.ID = "../x"
	if created, err := f.store.Put(invalid, fits); err == nil || created {
		t.Fatalf("an invalid one: %v, %v", created, err)
	}
	if after, err := f.store.Lookup(runID); err != nil || !bytes.Equal(after, encoded) || f.ledger() != before {
		t.Fatalf("the allowance or the ledger changed: %s, %v", after, err)
	}
	// Only a run ID leads to a folder.
	if err := os.CopyFS(filepath.Join(f.folder, "other"), os.DirFS(f.path(""))); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"run-ffffffffffffffff", "../other", "../runs/" + runID, ""} {
		if encoded, err := f.store.Lookup(id); encoded != nil || err != nil {
			t.Errorf("Lookup(%q) = %s, %v", id, encoded, err)
		}
	}
}

func TestOnlyANewAllowanceIsChecked(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	allowance, _ := allowanceFor(t, "run-00000000000000aa")
	unfit := errors.New("MAGS cannot serve it")
	if created, err := f.store.Put(allowance, func() error { return unfit }); !errors.Is(err, unfit) || created {
		t.Fatalf("a new one that does not fit: %v, %v", created, err)
	}
	if _, err := os.Lstat(filepath.Join(f.folder, "runs", allowance.Run.ID)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("it left a folder: %v", err)
	}
	if created, err := f.store.Put(allowance, fits); err != nil || !created {
		t.Fatalf("a new one that fits: %v, %v", created, err)
	}
	if created, err := f.store.Put(allowance, func() error { return unfit }); err != nil || created {
		t.Fatalf("the same again: %v, %v", created, err)
	}
}

func TestAPutThatACrashCutOffCanBeSentAgain(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	allowance, token := allowanceFor(t, "run-00000000000000aa")
	// The ledger is there and the allowance is not.
	folder := filepath.Join(f.folder, "runs", allowance.Run.ID)
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, ledgerFile), []byte("cut o"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Begin(token, "agents"); !errors.Is(err, ErrRunToken) {
		t.Fatalf("a run without an allowance: %v", err)
	}
	if created, err := f.store.Put(allowance, fits); err != nil || !created {
		t.Fatalf("Put = %v, %v", created, err)
	}
	request, err := f.store.Begin(token, "agents")
	if err != nil {
		t.Fatal(err)
	}
	request.Close()
}

func TestAPutThatFailsLeavesNoAllowance(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	allowance, token := allowanceFor(t, "run-00000000000000aa")
	folder := filepath.Join(f.folder, "runs", allowance.Run.ID)
	fails := func(name string) {
		t.Helper()
		if created, err := f.store.Put(allowance, fits); err == nil || created {
			t.Errorf("%s: Put = %v, %v", name, created, err)
		}
		if _, err := os.Stat(filepath.Join(folder, "allowance.json")); err == nil {
			t.Errorf("%s: the allowance is there", name)
		}
	}
	if err := os.WriteFile(folder, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fails("a file in place of the folder")
	if err := os.Remove(folder); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ledger.jsonl", "allowance.json"} {
		blocked := filepath.Join(folder, name+".new")
		if err := os.MkdirAll(filepath.Join(blocked, "x"), 0o700); err != nil {
			t.Fatal(err)
		}
		fails(name)
		if err := os.RemoveAll(blocked); err != nil {
			t.Fatal(err)
		}
	}
	if created, err := f.store.Put(allowance, fits); err != nil || !created {
		t.Fatalf("Put = %v, %v", created, err)
	}
	request, err := f.store.Begin(token, "agents")
	if err != nil {
		t.Fatal(err)
	}
	request.Close()
}

func TestAPutNeedsToSeeTheRoomThatIsTaken(t *testing.T) {
	t.Parallel()

	if os.Geteuid() == 0 {
		t.Skip("root can read every folder")
	}
	f := newFixture(t)
	runs := filepath.Join(f.folder, "runs")
	if err := os.Chmod(runs, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(runs, 0o700) })
	allowance, _ := allowanceFor(t, "run-00000000000000aa")
	if created, err := f.store.Put(allowance, fits); created || !errors.Is(err, os.ErrPermission) {
		t.Errorf("Put = %v, %v", created, err)
	}
	if _, err := os.Stat(filepath.Join(runs, allowance.Run.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the folder of the run: %v", err)
	}
}

func TestTheRoomForLedgersIsBounded(t *testing.T) {
	t.Parallel()

	if folderBytes != 32<<10 {
		t.Errorf("a run counts for %d bytes besides its ledger", folderBytes)
	}
	clock := newClock()
	folder := filepath.Join(t.TempDir(), "state")
	// Room for exactly two runs in force and one that has ended.
	first := int64(len(`{"schema":{"name":"execution-substrate.model-spend-ledger","version":"v1"},"run":{"id":"run-0123456789abcdef"},"lane":"agents"}` + "\n"))
	store, err := Open(folder, 2*(folderBytes+MaxLedgerBytes)+folderBytes+first, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	known := map[int]contract.Allowance{}
	put := func(number int, end time.Duration) error {
		allowance, ok := known[number]
		if !ok {
			allowance, _ = allowanceFor(t, fmt.Sprintf("run-%016x", number))
			allowance.EndsAt = contract.FormatTime(clock.now().Add(end))
			known[number] = allowance
		}
		created, err := store.Put(allowance, fits)
		if created != (err == nil && !ok) {
			t.Errorf("run %d: created is %v, with %v", number, created, err)
		}
		return err
	}
	for number := range 2 {
		if err := put(number, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if err := put(2, time.Hour); !errors.Is(err, ErrFull) {
		t.Fatalf("a third run in force: %v", err)
	}
	if err := put(1, time.Hour); err != nil {
		t.Fatalf("an allowance that is there already: %v", err)
	}
	clock.add(time.Hour)
	if err := put(3, time.Hour); err != nil {
		t.Fatalf("a third run after two have ended: %v", err)
	}
	delete(known, 4)
	if err := put(4, time.Hour); !errors.Is(err, ErrFull) {
		t.Fatalf("a fourth run: %v", err)
	}
	delete(known, 4)
	if err := os.RemoveAll(filepath.Join(folder, "runs", "run-0000000000000000")); err != nil {
		t.Fatal(err)
	}
	if err := put(4, time.Hour); err != nil {
		t.Fatalf("a fourth run after the owner removed one: %v", err)
	}
}

// What a run's folder counts for, by what is in it.
func TestTheRoomOfOneLedger(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		change func(f *fixture) error
		want   int64
	}{
		"in force": {func(*fixture) error { return nil }, folderBytes + MaxLedgerBytes},
		"ended": {func(f *fixture) error {
			f.clock.add(time.Hour)
			return os.WriteFile(f.path(ledgerFile), make([]byte, 5000), 0o600)
		}, folderBytes + 5000},
		"ended, without a ledger":       {func(f *fixture) error { f.clock.add(time.Hour); return os.Remove(f.path(ledgerFile)) }, folderBytes},
		"a damaged allowance":           {func(f *fixture) error { return os.WriteFile(f.path(allowanceFile), []byte("x"), 0o600) }, folderBytes + MaxLedgerBytes},
		"an allowance that is too long": {func(f *fixture) error { return os.Truncate(f.path(allowanceFile), 1<<20) }, folderBytes + MaxLedgerBytes},
		"a ledger without an allowance": {func(f *fixture) error {
			return errors.Join(os.Remove(f.path(allowanceFile)), os.WriteFile(f.path(ledgerFile), make([]byte, 7), 0o600))
		}, folderBytes + 7},
		"a file in place of the folder": {func(f *fixture) error {
			return errors.Join(os.RemoveAll(f.path("")), os.WriteFile(f.path(""), nil, 0o600))
		}, folderBytes + MaxLedgerBytes},
		"another folder and file": {func(f *fixture) error {
			runs := filepath.Join(f.folder, "runs")
			return errors.Join(os.RemoveAll(f.path("")), os.Mkdir(filepath.Join(runs, "lost+found"), 0o700), os.WriteFile(filepath.Join(runs, ".DS_Store"), make([]byte, 9), 0o600))
		}, 0},
	} {
		f := newFixture(t)
		if err := test.change(f); err != nil {
			t.Fatal(err)
		}
		if got, err := f.store.usedBytes(); err != nil || got != test.want {
			t.Errorf("%s: %d bytes, %v, want %d", name, got, err, test.want)
		}
	}

	f := newFixture(t)
	if err := os.RemoveAll(filepath.Join(f.folder, "runs")); err != nil {
		t.Fatal(err)
	}
	allowance, _ := allowanceFor(t, "run-00000000000000aa")
	if created, err := f.store.Put(allowance, fits); !errors.Is(err, os.ErrNotExist) || created {
		t.Errorf("without a folder of runs: %v, %v", created, err)
	}
}

func TestEndedRunsLeaveMemory(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	held := f.begin()
	idle, token := allowanceFor(t, "run-00000000000000bb")
	if _, err := f.store.Put(idle, fits); err != nil {
		t.Fatal(err)
	}
	request, err := f.store.Begin(token, "agents")
	if err != nil {
		t.Fatal(err)
	}
	request.Close()
	f.clock.add(time.Hour)
	next, _ := allowanceFor(t, "run-00000000000000cc")
	next.EndsAt = "2026-12-23T14:00:00Z"
	if _, err := f.store.Put(next, fits); err != nil {
		t.Fatal(err)
	}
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
	if request, err := found.begin(); !errors.Is(err, ErrRunToken) || len(f.store.runs) != 0 {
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
	if err := os.WriteFile(damaged.path(ledgerFile), nil, 0o600); err != nil {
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

func TestAFolderThatCannotBeUsed(t *testing.T) {
	t.Parallel()

	folder := t.TempDir()
	// MAGS makes no folder around its own.
	if store, err := Open(filepath.Join(folder, "missing", "state"), room, time.Now); store != nil || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%v, %v", store, err)
	}
	state := filepath.Join(folder, "state")
	runs := filepath.Join(state, "runs")
	if err := errors.Join(os.Mkdir(state, 0o700), os.WriteFile(runs, nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	if store, err := Open(state, room, time.Now); store != nil || err == nil {
		t.Errorf("%v, %v", store, err)
	}
	// It did not keep the lock.
	if err := os.Remove(runs); err != nil {
		t.Fatal(err)
	}
	store, err := Open(state, room, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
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
