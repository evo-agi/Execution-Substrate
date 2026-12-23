package api_test

import (
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"execution-substrate/ags/api"
	"execution-substrate/internal/callerauth/callerauthtest"
)

func TestAGSRoutesAnswerOnlyTheirDocumentedMethodAndPath(t *testing.T) {
	publisher := &recordingPublisher{}
	handler := api.NewServer(publisher, testBootstrapIssuer, []string{"operator/local"}, func() bool { return true }).Handler()
	state := callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID("operator/local")))
	routes := []struct{ method, path, other, body string }{
		{http.MethodGet, "/health", http.MethodPost, ""},
		{http.MethodPost, "/v1/artifacts:publish", http.MethodGet, "{}"},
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
			before := publisher.count()
			response := callerauthtest.Serve(t, handler, check.method, check.target, route.body, state)
			if check.want == 0 {
				if response.Code == http.StatusNotFound || response.Code == http.StatusMethodNotAllowed {
					t.Errorf("%s %s %s: %d %q", route.path, check.name, check.method, response.Code, response.Body.String())
				}
				continue
			}
			if response.Code != check.want || publisher.count() != before {
				t.Errorf("%s %s %s: %d %q, publish calls %d, want %d and no call", route.path, check.name, check.method, response.Code, response.Body.String(), publisher.count()-before, check.want)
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
