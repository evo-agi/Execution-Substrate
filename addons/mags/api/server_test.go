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

func always(is bool) func() bool                     { return func() bool { return is } }
func alwaysReady(is bool) func(context.Context) bool { return func(context.Context) bool { return is } }

func TestHealth(t *testing.T) {
	t.Parallel()

	const counts = `"scopes":[{"name":"coding","refused_run_identities":7},{"name":"research","refused_run_identities":0}]`
	for _, test := range []struct {
		started, keys bool
		want          string
	}{
		{true, true, `{"status":"healthy","ready":true,"service":"model-access-governance","additional_properties":{"readiness":{"server_started":true,"vendor_keys":"ready"},` + counts + `}}`},
		{true, false, `{"status":"unhealthy","ready":false,"service":"model-access-governance","additional_properties":{"readiness":{"server_started":true,"vendor_keys":"unavailable"},` + counts + `}}`},
		{false, true, `{"status":"unhealthy","ready":false,"service":"model-access-governance","additional_properties":{"readiness":{"server_started":false,"vendor_keys":"ready"},` + counts + `}}`},
	} {
		response := httptest.NewRecorder()
		NewServer(scopes(), alwaysReady(test.keys), always(test.started)).Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/health", nil))
		if got := strings.TrimSpace(response.Body.String()); response.Code != 200 || got != test.want {
			t.Errorf("started %v, keys %v: %d %s", test.started, test.keys, response.Code, got)
		}
	}
}

func TestThereIsNoOtherRoute(t *testing.T) {
	t.Parallel()

	handler := NewServer(scopes(), alwaysReady(true), always(true)).Handler()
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

	server := httptest.NewUnstartedServer(NewServer(scopes(), func(ctx context.Context) bool {
		<-ctx.Done()
		return false
	}, always(true)).Handler())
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
	NewServer(scopes(), func(ctx context.Context) bool { return ctx.Err() == nil }, always(true)).Handler().
		ServeHTTP(response, httptest.NewRequestWithContext(ctx, http.MethodGet, "/health", nil))
	if !strings.Contains(response.Body.String(), `"ready":true`) {
		t.Errorf("%s", response.Body)
	}
}
