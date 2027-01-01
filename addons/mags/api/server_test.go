package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func scopes() []Scope {
	return []Scope{
		{Name: "coding", RefusedRunIdentities: func() int64 { return 7 }},
		{Name: "research", RefusedRunIdentities: func() int64 { return 0 }},
	}
}

func always(is bool) func() bool { return func() bool { return is } }

// checks are true all four, but for those that a test changes.
func checks(change ...func(*Checks)) Checks {
	all := Checks{IsStarted: always(true), HasKeys: func(context.Context) bool { return true }, HasRoom: always(true), HasPrices: always(true)}
	for _, one := range change {
		one(&all)
	}
	return all
}

func TestHealth(t *testing.T) {
	t.Parallel()

	const counts = `"scopes":[{"name":"coding","refused_run_identities":7},{"name":"research","refused_run_identities":0}]`
	const ready, not = `{"status":"healthy","ready":true`, `{"status":"unhealthy","ready":false`
	for _, test := range []struct {
		name, answer, readiness string
		change                  func(*Checks)
	}{
		{"all is there", ready, `"server_started":true,"vendor_keys":"ready","spend_records":"ready","model_prices":"ready"`, func(*Checks) {}},
		{"not started", not, `"server_started":false,"vendor_keys":"ready","spend_records":"ready","model_prices":"ready"`, func(c *Checks) { c.IsStarted = always(false) }},
		{"a key is missing", not, `"server_started":true,"vendor_keys":"unavailable","spend_records":"ready","model_prices":"ready"`, func(c *Checks) { c.HasKeys = func(context.Context) bool { return false } }},
		{"no room for a ledger", not, `"server_started":true,"vendor_keys":"ready","spend_records":"unavailable","model_prices":"ready"`, func(c *Checks) { c.HasRoom = always(false) }},
		{"no current price", not, `"server_started":true,"vendor_keys":"ready","spend_records":"ready","model_prices":"unavailable"`, func(c *Checks) { c.HasPrices = always(false) }},
	} {
		response := httptest.NewRecorder()
		NewServer(scopes(), checks(test.change)).Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/health", nil))
		want := test.answer + `,"service":"model-access-governance","additional_properties":{"readiness":{` + test.readiness + `},` + counts + `}}`
		if got := strings.TrimSpace(response.Body.String()); response.Code != 200 || got != want {
			t.Errorf("%s: %d %s, want %s", test.name, response.Code, got, want)
		}
	}
}

func TestThereIsNoOtherRoute(t *testing.T) {
	t.Parallel()

	handler := NewServer(scopes(), checks()).Handler()
	for target, want := range map[string]int{
		"POST /health": 405, "GET /": 404, "GET /health/": 404, "PUT /v1/allowances/run-0123456789abcdef": 404, "POST /v1/messages": 404,
	} {
		method, path, _ := strings.Cut(target, " ")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(method, path, nil))
		if response.Code != want {
			t.Errorf("%s: %d, want %d", target, response.Code, want)
		}
	}
}

// A secret store that says nothing must not cost the caller the answer.
func TestHealthAnswersBeforeTheServerGivesUp(t *testing.T) {
	t.Parallel()

	server := httptest.NewUnstartedServer(NewServer(scopes(), checks(func(c *Checks) {
		c.HasKeys = func(ctx context.Context) bool { <-ctx.Done(); return false }
	})).Handler())
	server.Config.WriteTimeout = time.Second
	server.Start()
	defer server.Close()
	response, err := http.Get(server.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var health HealthResponse
	if err := json.NewDecoder(response.Body).Decode(&health); err != nil || health.Ready || health.AdditionalProperties.Readiness.VendorKeys != "unavailable" {
		t.Errorf("%+v, %v", health, err)
	}
}

// What one caller finds out counts for the next, so a caller that hangs up does
// not end the look at the keys.
func TestACallerThatHangsUpEndsNothing(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	response := httptest.NewRecorder()
	NewServer(scopes(), checks(func(c *Checks) { c.HasKeys = func(ctx context.Context) bool { return ctx.Err() == nil } })).Handler().
		ServeHTTP(response, httptest.NewRequestWithContext(ctx, http.MethodGet, "/health", nil))
	if !strings.Contains(response.Body.String(), `"ready":true`) {
		t.Errorf("%s", response.Body)
	}
}
