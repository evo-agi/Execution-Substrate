package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestESRoutesAnswerOnlyTheirDocumentedMethodsAndPaths(t *testing.T) {
	calls := 0
	service := fakeLifecycleService{
		healthCalls: &calls, producerContractCalls: &calls, prepareCalls: &calls,
		submitCalls: &calls, statusCalls: &calls, logsCalls: &calls,
		resultCalls: &calls, cancelCalls: &calls,
	}
	handler := NewServer(service, "bootstrap", []string{"operator/local"}, func() bool { return true }).Handler()
	routes := []struct{ pattern, body, other, documented, longer string }{
		{"GET /health", "", http.MethodPost, "/health", ""},
		{"GET /v1/executions:contract", "", http.MethodPost, "/v1/executions:contract", ""},
		{"POST /v1/executions:prepare", "{}", http.MethodGet, "/v1/executions:prepare", ""},
		{"POST /v1/executions:submit", "{}", http.MethodGet, "/v1/executions:submit", ""},
		{"GET /v1/executions/", "", http.MethodPost, "/v1/executions/run-1/status", "/v1/executions/run-1/extra/status"},
		{"POST /v1/executions/", "", http.MethodGet, "/v1/executions/run-1:cancel", "/v1/executions/run-1/extra:cancel"},
	}
	type check struct {
		name, method, target string
		want                 int
	}
	var patterns []string
	for _, route := range routes {
		patterns = append(patterns, route.pattern)
		method, path, _ := strings.Cut(route.pattern, " ")
		checks := []check{{"documented", method, route.documented, 0}}
		if strings.HasSuffix(path, "/") {
			checks = append(checks, []check{
				{"unknown action", method, "/v1/executions/run-1/unknown", http.StatusNotFound},
				{"longer path", method, route.documented + "/x", http.StatusNotFound},
				{"longer path with extra segment", method, route.longer, http.StatusNotFound},
				{"another registered method", route.other, route.documented, http.StatusNotFound},
				{"unregistered method", http.MethodPut, route.documented, http.StatusMethodNotAllowed},
				{"path with /x added", method, path + "/x", http.StatusTemporaryRedirect},
				{"path with x added", method, path + "x", http.StatusNotFound},
			}...)
		} else {
			checks = append(checks, []check{
				{"another method", route.other, path, http.StatusMethodNotAllowed},
				{"path with /x added", method, path + "/x", http.StatusNotFound},
				{"path with x added", method, path + "x", http.StatusNotFound},
			}...)
		}
		for _, check := range checks {
			before := calls
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, lifecycleRequestWithCallerAndBody(check.method, check.target, "operator/local", route.body))
			if check.want == 0 {
				if recorder.Code == http.StatusNotFound || recorder.Code == http.StatusMethodNotAllowed {
					t.Errorf("%s %s %s: %d %q", route.pattern, check.name, check.method, recorder.Code, recorder.Body.String())
				}
				continue
			}
			if recorder.Code != check.want || calls != before {
				t.Errorf("%s %s %s: %d %q, service calls %d, want %d and no call", route.pattern, check.name, check.method, recorder.Code, recorder.Body.String(), calls-before, check.want)
			}
		}
	}
	if got := serverRoutePatterns(t); !slices.Equal(got, patterns) {
		t.Fatalf("server.go registers routes %v, table has %v", got, patterns)
	}
}

// Every route of ES is on exactly one of these lists: the routes that only
// read something, and the routes that change something. A route that changes
// something must be POST: http.CrossOriginProtection always lets GET, HEAD
// and OPTIONS pass, and a browser adds ES its client certificate by itself.
func TestEveryESRouteThatChangesSomethingIsPost(t *testing.T) {
	readOnlyRoutes := []string{
		"GET /health",
		"GET /v1/executions:contract",
		"GET /v1/executions/",
	}
	changingRoutes := []string{
		"POST /v1/executions:prepare",
		"POST /v1/executions:submit",
		"POST /v1/executions/",
	}
	patterns := serverRoutePatterns(t)
	for _, pattern := range patterns {
		readOnly := slices.Contains(readOnlyRoutes, pattern)
		changing := slices.Contains(changingRoutes, pattern)
		if readOnly == changing {
			t.Errorf("route %q must be on exactly one of the read-only or changing routes lists", pattern)
			continue
		}
		if readOnly {
			continue
		}
		method, _, ok := strings.Cut(pattern, " ")
		if !ok || method != http.MethodPost {
			t.Errorf("route %q changes something and must be POST, because CrossOriginProtection always allows GET, HEAD and OPTIONS", pattern)
		}
	}
	for _, pattern := range readOnlyRoutes {
		if !slices.Contains(patterns, pattern) {
			t.Errorf("read-only route %q is not registered in server.go", pattern)
		}
	}
	for _, pattern := range changingRoutes {
		if !slices.Contains(patterns, pattern) {
			t.Errorf("changing route %q is not registered in server.go", pattern)
		}
	}
}

func serverRoutePatterns(t *testing.T) []string {
	t.Helper()
	source, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	matches := regexp.MustCompile(`(?m)^[ \t]*mux\.HandleFunc\("([^"]+)"`).FindAllStringSubmatch(text, -1)
	if handles := strings.Count(text, "mux.Handle"); handles != len(matches) {
		t.Fatalf("server.go has %d mux.Handle route registrations but only %d are written as mux.HandleFunc(\"METHOD /path\", ...); write every route that way and add it to the table", handles, len(matches))
	}
	patterns := make([]string, len(matches))
	for i, match := range matches {
		patterns[i] = match[1]
	}
	return patterns
}
