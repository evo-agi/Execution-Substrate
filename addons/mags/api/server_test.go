package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"execution-substrate/es/contract"
	"execution-substrate/internal/callerauth/callerauthtest"
	"execution-substrate/addons/mags/modelapi"
	"execution-substrate/addons/mags/spend"
	"execution-substrate/addons/mags/vendorkeys"
)

const (
	bootstrapIssuer = "bootstrap-ca"
	runID           = "run-0123456789abcdef"
	target          = "/v1/allowances/" + runID
)

var testNow = time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC)

type fixture struct {
	t       *testing.T
	folder  string
	store   *spend.Store
	keys    *vendorkeys.Store
	handler http.Handler
	started atomic.Bool
	// asked counts how often the server asked for the time, which it does
	// only to judge a new allowance.
	asked atomic.Int64
	now   time.Time
}

func newFixture(t *testing.T, maxBytes int64) *fixture {
	t.Helper()
	f := &fixture{t: t, folder: t.TempDir(), now: testNow}
	store, err := spend.Open(filepath.Join(f.folder, "state"), maxBytes, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	f.store = store
	f.keys = vendorkeys.New(filepath.Join(f.folder, "keys"))
	if _, err := f.keys.Import(modelapi.AnthropicMessages, "dev", strings.NewReader("sk-ant-api00-stand-in-key-for-tests")); err != nil {
		t.Fatal(err)
	}
	f.started.Store(true)
	lanes := []Lane{{Name: "agents", RefusedTokens: func() int64 { return 7 }}, {Name: "research", RefusedTokens: func() int64 { return 0 }}}
	f.handler = NewServer(store, f.keys, lanes, func() time.Time {
		f.asked.Add(1)
		return f.now
	}, bootstrapIssuer, f.started.Load).Handler()
	return f
}

func allowance(change ...func(*contract.Allowance)) string {
	a := contract.Allowance{
		Schema: contract.AllowanceSchema, Run: contract.Run{ID: runID, TokenDigest: "sha256:" + strings.Repeat("0a", 32)}, Lane: "agents",
		DoorSettings: []byte(`{"model_apis":[{"api":"anthropic-messages","key_name":"dev","models":["claude-sonnet-5-5"]}],"max_run_spend_usd":"5.00"}`),
		EndsAt:       contract.FormatTime(testNow.Add(time.Hour)),
	}
	for _, change := range change {
		change(&a)
	}
	encoded, err := json.Marshal(a)
	if err != nil {
		panic(err)
	}
	return string(encoded)
}

// settings changes one text in the door settings of an allowance.
func settings(old, new string) func(*contract.Allowance) {
	return func(a *contract.Allowance) {
		if bytes.Count(a.DoorSettings, []byte(old)) != 1 {
			panic("the settings do not have this once: " + old)
		}
		a.DoorSettings = bytes.Replace(a.DoorSettings, []byte(old), []byte(new), 1)
	}
}

func (f *fixture) put(path, body string) (int, string) {
	f.t.Helper()
	state := callerauthtest.State(callerauthtest.Certificate(f.t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID("service/execution")))
	response := callerauthtest.Serve(f.t, f.handler, http.MethodPut, path, body, state)
	return response.Code, strings.TrimSpace(response.Body.String())
}

func (f *fixture) stored() string {
	f.t.Helper()
	encoded, err := f.store.Lookup(runID)
	if err != nil {
		f.t.Fatal(err)
	}
	return string(encoded)
}

func TestTheRouteAppliesTheSharedCallerAuthenticationRule(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 1<<40)
	callerauthtest.CheckRoute(t, f.handler, callerauthtest.Route{
		Name: "allowances", Method: http.MethodPut, Target: target, AllowedPath: "service/execution",
		// An allowance that has ended is refused after the caller is known.
		Body: allowance(func(a *contract.Allowance) { a.EndsAt = contract.FormatTime(testNow.Add(-time.Hour)) }),
	}, bootstrapIssuer, func() int { return int(f.asked.Load()) })
}

func TestOnlyESStoresAnAllowance(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 1<<40)
	for _, path := range []string{"operator/local", "service/execution/sub", "service/deployment", "service"} {
		state := callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID(path)))
		response := callerauthtest.Serve(t, f.handler, http.MethodPut, target, allowance(), state)
		if response.Code != http.StatusForbidden || response.Body.String() != "Caller not authorized for this operation" {
			t.Errorf("%s: %d %q", path, response.Code, response.Body.String())
		}
	}
	if f.stored() != "" {
		t.Errorf("stored %s", f.stored())
	}
}

func TestAnAllowanceIsStoredOnce(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 1<<40)
	if status, body := f.put(target, allowance()); status != http.StatusCreated || body != "" {
		t.Fatalf("%d %s", status, body)
	}
	if f.stored() != allowance() {
		t.Fatalf("stored %s", f.stored())
	}
	// Sent again after a lost answer, it is accepted even when a new one like
	// it would not be: the key is gone and its end has passed.
	if err := os.RemoveAll(filepath.Join(f.folder, "keys")); err != nil {
		t.Fatal(err)
	}
	f.now = testNow.Add(2 * time.Hour)
	if status, body := f.put(target, allowance()); status != http.StatusOK || body != "" {
		t.Fatalf("%d %s", status, body)
	}
	status, body := f.put(target, allowance(settings("5.00", "50.00")))
	if status != http.StatusConflict || !strings.Contains(body, "already has another allowance") {
		t.Fatalf("%d %s", status, body)
	}
	if f.stored() != allowance() {
		t.Fatalf("stored %s", f.stored())
	}
}

func TestAnAllowanceThatMAGSCannotServe(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		path, body, want string
		status           int
	}{
		"not an allowance":  {target, `{}`, "schema", 400},
		"not JSON":          {target, `x`, "not JSON", 400},
		"another spelling":  {target, " " + allowance(), "one accepted encoding", 400},
		"another run":       {"/v1/allowances/run-ffffffffffffffff", allowance(), "names another run", 400},
		"too long":          {target, allowance() + strings.Repeat(" ", contract.MaxAllowanceBytes), "longer than 16384 bytes: shorten door_settings", 413},
		"ends now":          {target, allowance(func(a *contract.Allowance) { a.EndsAt = contract.FormatTime(testNow) }), "has passed", 400},
		"ends too late":     {target, allowance(func(a *contract.Allowance) { a.EndsAt = contract.FormatTime(testNow.Add(7*24*time.Hour + time.Second)) }), "more than 7 days away", 400},
		"an unknown lane":   {target, allowance(func(a *contract.Allowance) { a.Lane = "other" }), `no lane \"other\"`, 400},
		"an unknown API":    {target, allowance(settings("anthropic-messages", "other")), `does not know the model API \"other\": use one of [\"anthropic-messages\"]`, 400},
		"an unknown model":  {target, allowance(settings(`-5-5"`, `-5-5","other"`)), `\"other\"`, 400},
		"a key that is not": {target, allowance(settings(`"dev"`, `"other"`)), `no key \"other\"`, 400},
		"no settings":       {target, allowance(func(a *contract.Allowance) { a.DoorSettings = []byte("{}") }), "model_apis is empty", 400},
		"a field unknown":   {target, allowance(settings(`{"model_apis"`, `{"tools":[],"model_apis"`)), `door_settings: unknown key \"tools\"`, 400},
	} {
		f := newFixture(t, 1<<40)
		status, body := f.put(test.path, test.body)
		if want := `{"error":"`; status != test.status || !strings.HasPrefix(body, want) || strings.Count(body, "{") != 1 || !strings.Contains(body, test.want) {
			t.Errorf("%s: %d %s", name, status, body)
		}
		if folders, err := os.ReadDir(filepath.Join(f.folder, "state", "runs")); err != nil || len(folders) != 0 {
			t.Errorf("%s: stored %v, %v", name, folders, err)
		}
	}

	f := newFixture(t, 1<<40)
	if status, body := f.put(target, allowance(func(a *contract.Allowance) { a.EndsAt = contract.FormatTime(testNow.Add(7 * 24 * time.Hour)) })); status != http.StatusCreated {
		t.Errorf("an end in 7 days: %d %s", status, body)
	}

	f = newFixture(t, 1<<40)
	if err := os.Chmod(filepath.Join(f.folder, "keys", modelapi.AnthropicMessages, "dev"), 0o644); err != nil {
		t.Fatal(err)
	}
	if status, body := f.put(target, allowance()); status != 400 || !strings.Contains(body, `cannot use the key \"dev\"`) {
		t.Errorf("a key that others can read: %d %s", status, body)
	}
}

func TestAnAllowanceThatCannotBeStoredNow(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 1)
	if status, body := f.put(target, allowance()); status != http.StatusServiceUnavailable || !strings.Contains(body, "state.max_bytes") {
		t.Errorf("no room: %d %s", status, body)
	}
	f = newFixture(t, 1<<40)
	if err := os.WriteFile(filepath.Join(f.folder, "state", "runs", runID), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if status, body := f.put(target, allowance()); status != http.StatusServiceUnavailable || body != `{"error":"the allowance cannot be stored: see the log of MAGS"}` {
		t.Errorf("a file in the way: %d %s", status, body)
	}
	// MAGS does not know whether the run has this allowance already, so it
	// does not judge it.
	f.now = testNow.Add(2 * time.Hour)
	if status, body := f.put(target, allowance()); status != http.StatusServiceUnavailable {
		t.Errorf("a file in the way, later: %d %s", status, body)
	}
}

func TestABodyThatDoesNotArriveWhole(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 1<<40)
	request := httptest.NewRequest(http.MethodPut, target, io.MultiReader(strings.NewReader(allowance()), iotest.ErrReader(io.ErrUnexpectedEOF)))
	request.TLS = callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID("service/execution")))
	response := httptest.NewRecorder()
	f.handler.ServeHTTP(response, request)
	if want := `{"error":"the body did not arrive whole: send it again"}`; response.Code != http.StatusBadRequest || strings.TrimSpace(response.Body.String()) != want {
		t.Errorf("%d %s", response.Code, response.Body)
	}
	if f.stored() != "" {
		t.Errorf("stored %s", f.stored())
	}
}

// Without t.Parallel, no other test writes to the log.
func TestWhatOnlyTheLogSays(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)

	f := newFixture(t, 1<<40)
	run := filepath.Join(f.folder, "state", "runs", runID)
	if err := os.WriteFile(run, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f.put(target, allowance())
	if err := errors.Join(os.Remove(run), os.Chmod(filepath.Join(f.folder, "keys", modelapi.AnthropicMessages, "dev"), 0o644)); err != nil {
		t.Fatal(err)
	}
	f.put(target, allowance())
	for _, want := range []string{"mags: store the allowance of " + runID + ": ", "mags: the vendor key anthropic-messages/dev is unavailable: "} {
		if !strings.Contains(logged.String(), want) {
			t.Errorf("the log does not say %q: %s", want, logged.String())
		}
	}
}

func TestHealth(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 1<<40)
	for started, want := range map[bool]string{true: `"status":"healthy","ready":true`, false: `"status":"unhealthy","ready":false`} {
		f.started.Store(started)
		response := callerauthtest.Serve(t, f.handler, http.MethodGet, "/health", "", nil)
		wantBody := `{` + want + `,"service":"model-access-governance","additional_properties":{"lanes":[{"name":"agents","refused_run_tokens":7},{"name":"research","refused_run_tokens":0}]}}`
		if response.Code != http.StatusOK || strings.TrimSpace(response.Body.String()) != wantBody {
			t.Errorf("started %v: %d %s", started, response.Code, response.Body)
		}
	}
}

func TestThereAreNoOtherRoutes(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 1<<40)
	state := callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID("service/execution")))
	for _, route := range []string{"GET " + target, "DELETE " + target, "POST /v1/allowances", "GET /v1/allowances", "POST /v1/messages", "GET /"} {
		method, path, _ := strings.Cut(route, " ")
		if response := callerauthtest.Serve(t, f.handler, method, path, "", state); response.Code != http.StatusNotFound && response.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: %d", route, response.Code)
		}
	}
}
