package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"execution-substrate/es/admission"
	"execution-substrate/internal/callerauth/callerauthtest"
)

const (
	testAddonPath  = "service/model-access-governance"
	secondAddon    = "service/tool-box"
	testLookupPath = "/v1/executions:lookup"
)

type lookupCall struct {
	addon, identity string
	wait            time.Duration
}

// fakeLookups answers with answer, and holds the answer to a question with a
// wait until release is closed or the question's time is over.
type fakeLookups struct {
	calls   atomic.Int64
	last    atomic.Pointer[lookupCall]
	answer  admission.RunLookup
	err     *admission.Error
	release chan struct{}
	ended   chan error
}

func (f *fakeLookups) LookupRun(ctx context.Context, addon, identity string, wait time.Duration) (admission.RunLookup, *admission.Error) {
	f.last.Store(&lookupCall{addon, identity, wait})
	f.calls.Add(1)
	if f.release != nil {
		select {
		case <-f.release:
		case <-ctx.Done():
			if f.ended != nil {
				f.ended <- ctx.Err()
			}
			return admission.RunLookup{}, &admission.Error{Status: http.StatusServiceUnavailable, Code: "execution_runtime_unavailable", Message: "time is over"}
		}
	}
	return f.answer, f.err
}

func lookupServer(lookups *fakeLookups, allowed ...string) *Server {
	return NewServer(fakeLifecycleService{}, "bootstrap-ca", append(allowed, "service/release-bot"), func() bool { return true }).WithAddons(lookups,
		Addon{Name: "mags", SPIFFEID: callerauthtest.SPIFFEID(testAddonPath)}, Addon{Name: "tools", SPIFFEID: callerauthtest.SPIFFEID(secondAddon)})
}

// ask sends one question as the caller with the given path.
func ask(t testing.TB, handler http.Handler, caller, target, contentType, body string) *httptest.ResponseRecorder {
	t.Helper()
	request := lifecycleRequestWithCallerAndBody(http.MethodPost, target, caller, body)
	request.Header.Del("Content-Type")
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	recorder := timedRecorder{httptest.NewRecorder()}
	handler.ServeHTTP(recorder, request)
	return recorder.ResponseRecorder
}

// timedRecorder takes the time limits that a handler sets on its connection.
type timedRecorder struct{ *httptest.ResponseRecorder }

func (timedRecorder) SetReadDeadline(time.Time) error  { return nil }
func (timedRecorder) SetWriteDeadline(time.Time) error { return nil }

const formType = "application/x-www-form-urlencoded"

func TestTheAnswerAboutARunHasTheFormOfTheContract(t *testing.T) {
	active := admission.RunLookup{Active: true, RunID: "run-0123456789abcdef", Scope: "anthropic-coding",
		ExpiresAt: time.Date(2027, 1, 2, 17, 4, 5, 0, time.FixedZone("", 7200))}
	for _, tc := range []struct {
		name, want string
		lookups    *fakeLookups
		status     int
	}{
		{"active", `{"active":true,"run":{"id":"run-0123456789abcdef"},"scope":"anthropic-coding","expires_at":"2027-01-02T15:04:05Z"}`, &fakeLookups{answer: active}, 200},
		{"not active", `{"active":false}`, &fakeLookups{}, 200},
		{"not active, whatever else is known", `{"active":false}`, &fakeLookups{answer: admission.RunLookup{RunID: "run-0123456789abcdef", Scope: "x", ExpiresAt: time.Now()}}, 200},
		{"no answer", `{"success":false,"error":"it is away","code":"execution_runtime_unavailable"}`, &fakeLookups{answer: active, err: &admission.Error{Status: 503, Code: "execution_runtime_unavailable", Message: "it is away"}}, 503},
	} {
		got := ask(t, lookupServer(tc.lookups).Handler(), testAddonPath, testLookupPath, formType, "token=a.b.c")
		if got.Code != tc.status || strings.TrimSpace(got.Body.String()) != tc.want {
			t.Errorf("%s: %d %s, want %d %s", tc.name, got.Code, got.Body.String(), tc.status, tc.want)
		}
		if cache, kind := got.Header().Get("Cache-Control"), got.Header().Get("Content-Type"); cache != "no-store" || !strings.HasPrefix(kind, "application/json") {
			t.Errorf("%s: Cache-Control %q, Content-Type %q", tc.name, cache, kind)
		}
	}
}

func TestOnlyAQuestionOfTheContractsFormIsAsked(t *testing.T) {
	secret := "eyJ-secret.part.signature"
	defer log.SetOutput(log.Writer())
	longest := "token=" + strings.Repeat("a", 65536-len("token="))
	for _, tc := range []struct {
		name, target, contentType, body string
		want                            *lookupCall
	}{
		{"a token", "", formType, "token=" + secret, &lookupCall{"mags", secret, 0}},
		{"a wait of one second", "", formType, "token=" + secret + "&wait=1", &lookupCall{"mags", secret, time.Second}},
		{"a wait of 15 seconds, sent first", "", formType, "wait=15&token=" + secret, &lookupCall{"mags", secret, 15 * time.Second}},
		{"a charset", "", formType + "; charset=utf-8", "token=" + secret, &lookupCall{"mags", secret, 0}},
		{"escaped characters", "", formType, "token=a%2Bb%3D%3D+c", &lookupCall{"mags", "a+b== c", 0}},
		{"64 KiB", "", formType, longest, &lookupCall{"mags", longest[len("token="):], 0}},

		{"one byte more", "", formType, longest + "a", nil},
		{"nothing", "", formType, "", nil},
		{"no token", "", formType, "wait=15", nil},
		{"an empty token", "", formType, "token=", nil},
		{"two tokens", "", formType, "token=" + secret + "&token=" + secret, nil},
		{"two waits", "", formType, "token=" + secret + "&wait=1&wait=1", nil},
		{"another field", "", formType, "token=" + secret + "&token_type_hint=x", nil},
		{"a field without a name", "", formType, "token=" + secret + "&=x", nil},
		{"the name in capitals", "", formType, "Token=" + secret, nil},
		{"a semicolon", "", formType, "token=" + secret + ";wait=1", nil},
		{"a broken escape", "", formType, "token=" + secret + "%zz", nil},
		{"a good token beside a part that cannot be read", "", formType, "token=" + secret + "&wait%zz=1", nil},
		{"a wait of nothing", "", formType, "token=" + secret + "&wait=", nil},
		{"a wait of 0", "", formType, "token=" + secret + "&wait=0", nil},
		{"a wait of 16", "", formType, "token=" + secret + "&wait=16", nil},
		{"a negative wait", "", formType, "token=" + secret + "&wait=-1", nil},
		{"a wait with a sign", "", formType, "token=" + secret + "&wait=%2B5", nil},
		{"a wait with a zero in front", "", formType, "token=" + secret + "&wait=05", nil},
		{"half a second", "", formType, "token=" + secret + "&wait=1.5", nil},
		{"a wait with its unit", "", formType, "token=" + secret + "&wait=5s", nil},
		{"a wait that is no number", "", formType, "token=" + secret + "&wait=99999999999999999999", nil},
		{"the token in the address", "?token=" + secret, formType, "", nil},
		{"the wait in the address", "?wait=5", formType, "token=" + secret, nil},
		{"an empty query", "?", formType, "token=" + secret, nil},
		{"JSON", "", "application/json", `{"token":"` + secret + `"}`, nil},
		{"a form that says it is JSON", "", "application/json", "token=" + secret, nil},
		{"no content type", "", "", "token=" + secret, nil},
		{"a content type that cannot be read", "", formType + "; charset", "token=" + secret, nil},
	} {
		var lookups fakeLookups
		var logged bytes.Buffer
		log.SetOutput(&logged)
		got := ask(t, lookupServer(&lookups).Handler(), testAddonPath, testLookupPath+tc.target, tc.contentType, tc.body)
		if tc.want != nil {
			if last := lookups.last.Load(); got.Code != http.StatusOK || last == nil || *last != *tc.want {
				t.Errorf("%s: %d %s, asked with %+v, want %+v", tc.name, got.Code, got.Body.String(), last, tc.want)
			}
		} else {
			var refusal admission.ErrorResponse
			if err := json.Unmarshal(got.Body.Bytes(), &refusal); err != nil || got.Code != http.StatusBadRequest || refusal.Code != "invalid_request" || refusal.Error == "" || strings.Contains(refusal.Error, "\n") {
				t.Errorf("%s: %d %s, want 400 invalid_request", tc.name, got.Code, got.Body.String())
			}
			if calls := lookups.calls.Load(); calls != 0 {
				t.Errorf("%s: it was asked all the same", tc.name)
			}
			if got.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("%s: the answer may be stored", tc.name)
			}
		}
		if strings.Contains(got.Body.String(), "secret") || strings.Contains(logged.String(), "secret") {
			t.Errorf("%s: the identity is in the answer or in the log: %s %s", tc.name, got.Body.String(), logged.String())
		}
	}
}

// The route takes the add-ons that it was given and nobody else, and every
// other route refuses them, also when the owner's allowlist admits them.
func TestOnlyAnAddonAsksAndAnAddonDoesNothingElse(t *testing.T) {
	calls := 0
	service := fakeLifecycleService{producerContractCalls: &calls, prepareCalls: &calls, submitCalls: &calls, statusCalls: &calls, logsCalls: &calls, resultCalls: &calls, cancelCalls: &calls}
	var lookups fakeLookups
	handler := lookupServer(&lookups, testAddonPath, "operator/local").Handler()
	other := NewServer(service, "bootstrap-ca", []string{testAddonPath, "operator/local"}, func() bool { return true })
	routes := other.WithAddons(&lookups, Addon{Name: "mags", SPIFFEID: callerauthtest.SPIFFEID(testAddonPath)}).Handler()

	for _, caller := range []string{"operator/local", "service/release-bot", testAddonPath + "/sub", "service", "service/model-access"} {
		if got := ask(t, handler, caller, testLookupPath, formType, "token=x"); got.Code != http.StatusForbidden || got.Body.String() != "Caller not authorized for this operation" || lookups.calls.Load() != 0 {
			t.Errorf("a question of %s: %d %s, want 403", caller, got.Code, got.Body.String())
		}
	}
	for path, name := range map[string]string{testAddonPath: "mags", secondAddon: "tools"} {
		if got := ask(t, handler, path, testLookupPath, formType, "token=x"); got.Code != http.StatusOK || lookups.last.Load().addon != name {
			t.Errorf("a question of %s: %d, asked as %+v, want as %s", path, got.Code, lookups.last.Load(), name)
		}
	}
	for _, route := range []struct{ method, target, body string }{
		{http.MethodGet, "/v1/executions:contract", ""}, {http.MethodPost, "/v1/executions:prepare", "{}"}, {http.MethodPost, "/v1/executions:submit", "{}"},
		{http.MethodGet, "/v1/executions/run-1/status", ""}, {http.MethodGet, "/v1/executions/run-1/logs", ""}, {http.MethodGet, "/v1/executions/run-1/result", ""},
		{http.MethodPost, "/v1/executions/run-1:cancel", ""},
	} {
		recorder := httptest.NewRecorder()
		routes.ServeHTTP(recorder, lifecycleRequestWithCallerAndBody(route.method, route.target, testAddonPath, route.body))
		if recorder.Code != http.StatusForbidden || calls != 0 {
			t.Errorf("%s %s as an add-on: %d %s, want 403", route.method, route.target, recorder.Code, recorder.Body.String())
		}
		recorder = httptest.NewRecorder()
		routes.ServeHTTP(recorder, lifecycleRequestWithCallerAndBody(route.method, route.target, "operator/local", route.body))
		if recorder.Code == http.StatusForbidden || calls == 0 && route.body == "" {
			t.Errorf("%s %s as an operator: %d %s", route.method, route.target, recorder.Code, recorder.Body.String())
		}
		calls = 0
	}

	// Without a list there is nobody who may ask.
	none := NewServer(service, "bootstrap-ca", []string{testAddonPath}, func() bool { return true }).Handler()
	if got := ask(t, none, testAddonPath, testLookupPath, formType, "token=x"); got.Code != http.StatusForbidden {
		t.Errorf("a server without add-ons: %d %s, want 403", got.Code, got.Body.String())
	}
}

func TestTheLookupAppliesTheSharedCallerAuthenticationRule(t *testing.T) {
	var lookups fakeLookups
	handler := lookupServer(&lookups).Handler()
	form := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Content-Type", formType)
		handler.ServeHTTP(w, r)
	})
	callerauthtest.CheckConnectionRoute(t, form, callerauthtest.Route{Name: "lookup", Method: http.MethodPost, Target: testLookupPath, Body: "token=x", AllowedPath: testAddonPath},
		"bootstrap-ca", func() int { return int(lookups.calls.Load()) })
}

// lookupsOverHTTP serves the lookup over plain connections with short time
// limits. The caller is the add-on with the given path.
func lookupsOverHTTP(t *testing.T, lookups *fakeLookups, limit time.Duration) func(ctx context.Context, caller, form string) (int, string, error) {
	t.Helper()
	handler := lookupServer(lookups).Handler()
	callers := map[string]context.Context{
		testAddonPath: lifecycleRequestWithCaller(http.MethodPost, "/", testAddonPath).Context(),
		secondAddon:   lifecycleRequestWithCaller(http.MethodPost, "/", secondAddon).Context(),
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r.WithContext(connectionContext{Context: r.Context(), caller: callers[r.Header.Get("Test-Caller")]}))
	}))
	server.Config.ReadTimeout, server.Config.WriteTimeout = limit, limit
	server.Start()
	t.Cleanup(server.Close)
	return func(ctx context.Context, caller, form string) (int, string, error) {
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+testLookupPath, strings.NewReader(form))
		if err != nil {
			return 0, "", err
		}
		request.Header.Set("Content-Type", formType)
		request.Header.Set("Test-Caller", caller)
		response, err := server.Client().Do(request)
		if err != nil {
			return 0, "", err
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		return response.StatusCode, strings.TrimSpace(string(body)), err
	}
}

// The server closes a connection after its time limits, which are shorter than
// an answer may be held back. Neither may cut a held answer off, and the next
// question on the connection has the usual limits again.
func TestAHeldAnswerOutlivesTheServersTimeLimits(t *testing.T) {
	const limit = 5 * time.Second
	// Whoever answers has the wait and four fifths of the usual limit, so that
	// the caller learns that there is no answer. After the whole limit the server
	// closes the connection without a word.
	noAnswer := func(t *testing.T, question func(context.Context, string, string) (int, string, error), form string, want time.Duration) {
		began := time.Now()
		status, body, err := question(t.Context(), testAddonPath, form)
		if after := time.Since(began); err != nil || status != http.StatusServiceUnavailable || after < want {
			t.Errorf("%s: %d %s, %v after %v, want 503 after %v", form, status, body, err, after, want)
		}
	}
	t.Run("longer than the limits, and then a usual question", func(t *testing.T) {
		t.Parallel()
		lookups := &fakeLookups{release: make(chan struct{})}
		question := lookupsOverHTTP(t, lookups, limit)
		began := time.Now()
		time.AfterFunc(limit+time.Second, func() { close(lookups.release) })
		status, body, err := question(t.Context(), testAddonPath, "token=x&wait=10")
		if err != nil || status != http.StatusOK || body != `{"active":false}` || time.Since(began) < limit+time.Second {
			t.Errorf("a held answer: %d %s, %v after %v", status, body, err, time.Since(began))
		}
		lookups.release = make(chan struct{})
		noAnswer(t, question, "token=x", limit*4/5)
	})
	t.Run("no answer when the wait is over", func(t *testing.T) {
		t.Parallel()
		question := lookupsOverHTTP(t, &fakeLookups{release: make(chan struct{})}, limit)
		noAnswer(t, question, "token=x&wait=1", time.Second+limit*4/5)
	})
}

// Where the time limits of a connection cannot be moved, an answer that is held
// back would be cut off without a word.
func TestAnAnswerThatCannotBeHeldBackIsRefused(t *testing.T) {
	var lookups fakeLookups
	recorder := httptest.NewRecorder() // it knows no time limits
	request := lifecycleRequestWithCallerAndBody(http.MethodPost, testLookupPath, testAddonPath, "token=x&wait=5")
	request.Header.Set("Content-Type", formType)
	lookupServer(&lookups).Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusInternalServerError || recorder.Body.String() != "The answer cannot be held back" || lookups.calls.Load() != 0 {
		t.Errorf("%d %s, asked %d times", recorder.Code, recorder.Body.String(), lookups.calls.Load())
	}
}

func TestAnAddonThatLeavesEndsItsQuestion(t *testing.T) {
	t.Parallel()
	lookups := &fakeLookups{release: make(chan struct{}), ended: make(chan error, 1)}
	question := lookupsOverHTTP(t, lookups, 300*time.Millisecond)
	ctx, leave := context.WithCancel(t.Context())
	time.AfterFunc(time.Second, leave)
	began := time.Now()
	if _, _, err := question(ctx, testAddonPath, "token=x&wait=15"); err == nil {
		t.Error("the add-on left and has an answer")
	}
	select {
	case err := <-lookups.ended:
		if after := time.Since(began); err != context.Canceled || after < time.Second {
			t.Errorf("the question ended with %v after %v", err, after)
		}
	case <-time.After(5 * time.Second):
		t.Error("the question goes on")
	}
}

func TestAnAddonHas256QuestionsUnderWayAtMost(t *testing.T) {
	t.Parallel()
	const most = 256
	lookups := &fakeLookups{release: make(chan struct{})}
	question := lookupsOverHTTP(t, lookups, 10*time.Second)
	answers := make(chan string, most)
	for range most {
		go func() {
			status, body, err := question(t.Context(), testAddonPath, "token=x&wait=15")
			answers <- fmt.Sprint(status, " ", body, " ", err)
		}()
	}
	for began := time.Now(); lookups.calls.Load() < most; time.Sleep(5 * time.Millisecond) {
		if time.Since(began) > 8*time.Second {
			t.Fatalf("only %d questions arrived", lookups.calls.Load())
		}
	}
	status, body, err := question(t.Context(), testAddonPath, "token=x")
	if err != nil || status != http.StatusTooManyRequests || body != `{"success":false,"error":"256 questions of this add-on are under way: ask again when one of them has its answer","code":"too_many_requests"}` || lookups.calls.Load() != most {
		t.Errorf("one more question: %d %s, %v; want 429 too_many_requests", status, body, err)
	}
	other := make(chan int, 1)
	go func() { status, _, _ := question(t.Context(), secondAddon, "token=x&wait=15"); other <- status }()
	for began := time.Now(); lookups.calls.Load() < most+1; time.Sleep(5 * time.Millisecond) {
		if time.Since(began) > 5*time.Second {
			t.Fatal("the question of another add-on did not arrive")
		}
	}
	close(lookups.release)
	for range most {
		if answer := <-answers; answer != `200 {"active":false} <nil>` {
			t.Fatalf("a question under way: %s", answer)
		}
	}
	if status := <-other; status != http.StatusOK {
		t.Errorf("the other add-on's question: %d", status)
	}
	for range 3 {
		if status, body, err := question(t.Context(), testAddonPath, "token=x"); err != nil || status != http.StatusOK {
			t.Errorf("after them: %d %s, %v", status, body, err)
		}
	}
}
