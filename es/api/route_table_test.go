package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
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
		t.Fatalf("the package registers routes %v, table has %v", got, patterns)
	}
}

func serverRoutePatterns(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var patterns []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		failAt := func(pos token.Pos, reason string) {
			t.Fatalf("%s: %s; write the route as mux.HandleFunc(\"METHOD /path\", ...) and add it to the table", fset.PositionFor(pos, false), reason)
		}
		direct := make(map[*ast.SelectorExpr]bool)
		var selectors []*ast.SelectorExpr
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				if selector, ok := node.(*ast.SelectorExpr); ok {
					selectors = append(selectors, selector)
				}
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			direct[selector] = true
			if selector.Sel.Name != "Handle" && selector.Sel.Name != "HandleFunc" {
				return true
			}
			if len(call.Args) == 0 {
				failAt(call.Pos(), "route registration has no pattern")
				return true
			}
			literal, ok := call.Args[0].(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				failAt(call.Pos(), "route pattern must be a string literal")
				return true
			}
			pattern, err := strconv.Unquote(literal.Value)
			if err != nil {
				failAt(call.Pos(), "route pattern must be a valid string literal")
				return true
			}
			method, path, ok := strings.Cut(pattern, " ")
			if !ok || method == "" || path == "" || strings.Count(pattern, " ") != 1 {
				failAt(call.Pos(), "route pattern must have a method, one space and a path")
				return true
			}
			patterns = append(patterns, pattern)
			return true
		})
		for _, selector := range selectors {
			if selector.Sel.Name != "Handle" && selector.Sel.Name != "HandleFunc" {
				continue
			}
			if !direct[selector] {
				failAt(selector.Pos(), "Handle or HandleFunc must be called directly to register a route")
			}
		}
	}
	return patterns
}
