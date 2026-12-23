package api_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"execution-substrate/egs/api"
	"execution-substrate/egs/contract"
	"execution-substrate/internal/callerauth/callerauthtest"
)

func TestEGSRoutesAnswerOnlyTheirDocumentedMethodAndPath(t *testing.T) {
	signer := &countingSigner{}
	handler := api.NewServer(contract.RuntimeTrustPolicy{}, contract.PublicationMetadata{UpdateRevision: 1}, signer, testBootstrapIssuer, func() bool { return true }).Handler()
	state := callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID("service/execution")))
	routes := []struct{ method, path, target, other string }{
		{http.MethodGet, "/health", "/health", http.MethodPost},
		{http.MethodGet, "/v1/trust-model", "/v1/trust-model", http.MethodPost},
		{http.MethodGet, "/v2/trust-model", "/v2/trust-model?nonce=" + testNonce, http.MethodPost},
	}
	var patterns []string
	for _, route := range routes {
		patterns = append(patterns, route.method+" "+route.path)
		for _, check := range []struct {
			name, method, target string
			want                 int
		}{
			{"documented", route.method, route.target, 0},
			{"another method", route.other, route.path, http.StatusMethodNotAllowed},
			{"path with /x added", route.method, route.path + "/x", http.StatusNotFound},
			{"path with x added", route.method, route.path + "x", http.StatusNotFound},
		} {
			before := signer.count()
			response := callerauthtest.Serve(t, handler, check.method, check.target, "", state)
			if check.want == 0 {
				if response.Code == http.StatusNotFound || response.Code == http.StatusMethodNotAllowed {
					t.Errorf("%s %s %s: %d %q", route.path, check.name, check.method, response.Code, response.Body.String())
				}
				continue
			}
			if response.Code != check.want || signer.count() != before {
				t.Errorf("%s %s %s: %d %q, signer calls %d, want %d and no call", route.path, check.name, check.method, response.Code, response.Body.String(), signer.count()-before, check.want)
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
