package api_test

import (
	"net/http"
	"os"
	"regexp"
	"slices"
	"testing"

	"execution-substrate/cgs/api"
	"execution-substrate/internal/callerauth/callerauthtest"
)

func TestCGSRoutesAnswerOnlyTheirDocumentedMethodAndPath(t *testing.T) {
	handler := &jsonCounter{handler: api.NewServer(loadTestPolicy(t), testBootstrapIssuer).Handler()}
	state := callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, "spiffe://execution.internal/service/execution"))
	body := authorizeBody("spiffe://execution.internal/service/execution")
	routes := []struct{ method, path, other, body string }{
		{http.MethodPost, "/v1/credential/authorize", http.MethodGet, body},
	}
	var patterns []string
	for _, route := range routes {
		patterns = append(patterns, route.method+" "+route.path)
		for _, check := range []struct {
			name, method, target string
			want                 int
		}{
			{"documented", route.method, route.path, 0},
			{"another method", route.other, route.path, http.StatusMethodNotAllowed},
			{"path with /x added", route.method, route.path + "/x", http.StatusNotFound},
			{"path with x added", route.method, route.path + "x", http.StatusNotFound},
		} {
			before := handler.count()
			response := callerauthtest.Serve(t, handler, check.method, check.target, route.body, state)
			if check.want == 0 {
				if response.Code == http.StatusNotFound || response.Code == http.StatusMethodNotAllowed {
					t.Errorf("%s %s %s: %d %q", route.path, check.name, check.method, response.Code, response.Body.String())
				}
				continue
			}
			if response.Code != check.want || handler.count() != before {
				t.Errorf("%s %s %s: %d %q, JSON responses %d, want %d and none", route.path, check.name, check.method, response.Code, response.Body.String(), handler.count()-before, check.want)
			}
		}
	}
	if got := serverRoutePatterns(t); !slices.Equal(got, patterns) {
		t.Fatalf("server.go registers routes %v, table has %v", got, patterns)
	}
}

func serverRoutePatterns(t *testing.T) []string {
	t.Helper()
	source, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	matches := regexp.MustCompile(`(?m)^[ \t]*mux\.HandleFunc\("([^"]+)"`).FindAllStringSubmatch(string(source), -1)
	patterns := make([]string, len(matches))
	for i, match := range matches {
		patterns[i] = match[1]
	}
	return patterns
}
