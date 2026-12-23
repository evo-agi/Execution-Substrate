package api_test

import (
	"fmt"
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
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := muxHandoff(fset, file, src); err != nil {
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

func walkMuxNames(node ast.Node, visit func(string)) {
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Ident:
			visit(x.Name)
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "NewServeMux" {
				visit(sel.Sel.Name)
			}
			return false
		}
		return true
	})
}

func muxHandoff(fset *token.FileSet, file *ast.File, src []byte) error {
	obs := ""
	for _, spec := range file.Imports {
		if path, _ := strconv.Unquote(spec.Path.Value); path == "execution-substrate/internal/observability" {
			obs = "observability"
			if spec.Name != nil {
				obs = spec.Name.Name
			}
		}
	}
	mux := make(map[string]bool)
	mark := func(expr ast.Expr) {
		walkMuxNames(expr, func(name string) { mux[name] = true })
	}
	mentions := func(node ast.Node) bool {
		found := false
		walkMuxNames(node, func(name string) {
			if mux[name] || name == "NewServeMux" || name == "ServeMux" {
				found = true
			}
		})
		return found
	}
	var calls []*ast.CallExpr
	ast.Inspect(file, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.Field:
			if mentions(n.Type) {
				for _, name := range n.Names {
					mux[name.Name] = true
				}
			}
		case *ast.AssignStmt:
			for i, lhs := range n.Lhs {
				if mentions(n.Rhs[min(i, len(n.Rhs)-1)]) {
					mark(lhs)
				}
			}
		case *ast.CallExpr:
			calls = append(calls, n)
		}
		return true
	})
	for _, call := range calls {
		if _, ok := call.Fun.(*ast.Ident); ok {
			continue
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && sel.Sel.Name == "WrapHandler" && id.Name == obs {
				continue
			}
		}
		for _, arg := range call.Args {
			if !mentions(arg) {
				continue
			}
			pos, end := fset.PositionFor(call.Pos(), false), fset.PositionFor(call.End(), false)
			return fmt.Errorf("%s: %s gives the mux to another package; only observability.WrapHandler may receive it", pos, strings.Join(strings.Fields(string(src[pos.Offset:end.Offset])), " "))
		}
	}
	return nil
}

func TestMuxHandoff(t *testing.T) {
	rows := []struct{ name, src, refuse string }{
		{"the exception", `package api; import ("net/http"; "execution-substrate/internal/observability"); func f() http.Handler { router := http.NewServeMux(); router.HandleFunc("GET /health", nil); wrapped := observability.WrapHandler("service", router); return http.HandlerFunc(wrapped.ServeHTTP) }`, ""},
		{"the exception under another import name", `package api; import ("net/http"; obs "execution-substrate/internal/observability"); func f(mux *http.ServeMux) http.Handler { return obs.WrapHandler("service", mux) }`, ""},
		{"another function of the same package path", `package api; import ("net/http"; "execution-substrate/internal/observability"); func f(mux *http.ServeMux) { observability.Other(mux) }`, "observability.Other(mux)"},
		{"a function of another package", `package api; import ("net/http"; "example.com/extraroutes"); func f(mux *http.ServeMux) { extraroutes.Add(mux) }`, "extraroutes.Add(mux)"},
		{"a local name for another package", `package api; import ("net/http"; observability "example.com/extraroutes"); func f(mux *http.ServeMux) { observability.WrapHandler("service", mux) }`, `observability.WrapHandler("service", mux)`},
		{"the mux inside a struct handed over", `package api; import ("net/http"; "example.com/extraroutes"); type holder struct { handler *http.ServeMux }; func makeHolder() holder { return holder{handler: http.NewServeMux()} }; func f() { h := makeHolder(); extraroutes.Add(h.handler) }`, "extraroutes.Add(h.handler)"},
		{"the mux inside a slice handed over", `package api; import ("net/http"; "example.com/extraroutes"); func f() { router := http.NewServeMux(); extraroutes.Add([]http.Handler{router}) }`, "extraroutes.Add([]http.Handler{router})"},
		{"the mux handed to a function of the own package", `package api; import "net/http"; type holder struct { mux *http.ServeMux }; func addRoutes(mux *http.ServeMux) { mux.HandleFunc("GET /health", nil) }; func f() { h := holder{mux: http.NewServeMux()}; addRoutes(h.mux) }`, ""},
	}
	for _, row := range rows {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "row.go", row.src, 0)
		if err != nil {
			t.Fatal(err)
		}
		err = muxHandoff(fset, file, []byte(row.src))
		if row.refuse == "" && err != nil || row.refuse != "" && (err == nil || !strings.HasPrefix(err.Error(), "row.go:") || !strings.Contains(err.Error(), row.refuse)) {
			t.Fatalf("%s: got %v, want a row.go position naming %q", row.name, err, row.refuse)
		}
		if err != nil {
			t.Logf("%s: refused: %v", row.name, err)
		}
	}
}
