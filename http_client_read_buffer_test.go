package executionsubstrate_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"execution-substrate/internal/observability"
)

// TestEveryHTTPClientHasTheSmallReadBuffer holds each HTTP client of the
// programs to observability.ClientReadBufferBytes, also one that is added
// later (.docs/system_overview/observability.md, section 3).
func TestEveryHTTPClientHasTheSmallReadBuffer(t *testing.T) {
	transports := 0
	for _, folder := range []string{"ags", "ars", "cmd", "egs", "es", "internal", "scripts"} {
		err := filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			found, faults, err := httpClientReadBuffers(path, nil)
			transports += found
			for _, fault := range faults {
				t.Error(fault)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// AGS to ARS, ES to ARS and EGS, ES to Nomad (two), the services to the
	// secret store, WrapRoundTripper's default, and revocationcarryover.
	if transports < 7 {
		t.Errorf("found %d HTTP transports with the small read buffer, want at least 7", transports)
	}
	assertContainsAll(t, "observability.md HTTP clients", compactText(mustRead(t, ".docs/system_overview/observability.md")),
		"Go's HTTP client writes to a service's log too, when a server sends something that no request asked for: `Unsolicited response received on idle HTTP channel starting with ...`, with what the client's read buffer holds as a quoted text. Every HTTP client of a service has a read buffer of 2,048 bytes (`ClientReadBufferBytes` in `internal/observability`), so that this line stays below 16 KiB, where Docker cuts long lines.",
	)
	if observability.ClientReadBufferBytes != 2048 {
		t.Errorf("ClientReadBufferBytes = %d, observability.md says 2,048", observability.ClientReadBufferBytes)
	}
}

// httpClientReadBuffers returns how many transports of net/http the Go file
// at path makes with the small read buffer, and a line for each use of
// net/http that breaks one of these rules:
//   - a literal http.Transport sets ReadBufferSize to ClientReadBufferBytes;
//   - a function that names http.DefaultTransport sets a ReadBufferSize to
//     ClientReadBufferBytes too;
//   - a literal http.Client names its Transport, and not nil;
//   - http.DefaultClient, http.Get, http.Head, http.Post, http.PostForm and a
//     dot import are not used, and http.Transport and http.Client stand only
//     in a literal or behind a pointer's star.
//
// It doesn't see a client that another package makes, a transport that is
// changed after it was made, or the elements of a map or list of pointers
// that are written without their type.
func httpClientReadBuffers(path string, source any) (int, []string, error) {
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, path, source, parser.SkipObjectResolution)
	if err != nil {
		return 0, nil, err
	}
	name := ""
	for _, spec := range file.Imports {
		if imported, _ := strconv.Unquote(spec.Path.Value); imported == "net/http" {
			name = "http"
			if spec.Name != nil {
				name = spec.Name.Name
			}
		}
	}
	if name == "" || name == "_" {
		return 0, nil, nil
	}

	var faults []string
	refuse := func(node ast.Node, why string) {
		faults = append(faults, fmt.Sprintf("%s: %s", files.PositionFor(node.Pos(), false), why))
	}
	if name == "." {
		refuse(file, "imports net/http with a dot, so this test cannot see its HTTP clients")
	}
	uses := func(expression ast.Expr, member string) bool {
		selector, ok := expression.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		pkg, ok := selector.X.(*ast.Ident)
		return ok && pkg.Name == name && selector.Sel.Name == member
	}
	small := func(value ast.Expr) bool {
		if selector, ok := value.(*ast.SelectorExpr); ok {
			value = selector.Sel
		}
		size, ok := value.(*ast.Ident)
		return ok && size.Name == "ClientReadBufferBytes"
	}
	field := func(literal *ast.CompositeLit, key string) ast.Expr {
		for _, element := range literal.Elts {
			if pair, ok := element.(*ast.KeyValueExpr); ok {
				if ident, ok := pair.Key.(*ast.Ident); ok && ident.Name == key {
					return pair.Value
				}
			}
		}
		return nil
	}
	setsBuffer := func(node ast.Node) bool {
		sets := false
		ast.Inspect(node, func(node ast.Node) bool {
			assignment, ok := node.(*ast.AssignStmt)
			if ok && len(assignment.Lhs) == 1 && len(assignment.Rhs) == 1 && small(assignment.Rhs[0]) {
				target, ok := assignment.Lhs[0].(*ast.SelectorExpr)
				sets = sets || ok && target.Sel.Name == "ReadBufferSize"
			}
			return !sets
		})
		return sets
	}

	found := 0
	allowed := map[ast.Node]bool{}
	for _, declaration := range file.Decls {
		ast.Inspect(declaration, func(node ast.Node) bool {
			switch node := node.(type) {
			case *ast.CompositeLit:
				switch {
				case uses(node.Type, "Transport"):
					allowed[node.Type] = true
					if small(field(node, "ReadBufferSize")) {
						found++
					} else {
						refuse(node, "an http.Transport without ReadBufferSize: observability.ClientReadBufferBytes")
					}
				case uses(node.Type, "Client"):
					allowed[node.Type] = true
					transport := field(node, "Transport")
					if value, ok := transport.(*ast.Ident); transport == nil || ok && value.Name == "nil" {
						refuse(node, "an http.Client without a Transport, so with Go's read buffer")
					}
				}
			case *ast.StarExpr:
				// The type of a pointer makes no transport and no client.
				allowed[node.X] = uses(node.X, "Transport") || uses(node.X, "Client")
			case *ast.SelectorExpr:
				switch {
				case allowed[node]:
				case uses(node, "DefaultTransport"):
					if setsBuffer(declaration) {
						found++
					} else {
						refuse(node, "http.DefaultTransport without a ReadBufferSize of observability.ClientReadBufferBytes")
					}
				case slices.ContainsFunc([]string{"Transport", "Client", "DefaultClient", "Get", "Head", "Post", "PostForm"}, func(member string) bool { return uses(node, member) }):
					refuse(node, "http."+node.Sel.Name+" gives an HTTP client with Go's read buffer; name an http.Client and its http.Transport")
				}
			}
			return true
		})
	}
	return found, faults, nil
}

func TestHTTPClientReadBuffersReportsEachFault(t *testing.T) {
	const small = "ReadBufferSize: observability.ClientReadBufferBytes"
	for _, row := range []struct {
		name, imported, code string
		found, faults        int
	}{
		{"a transport with the small buffer", `"net/http"`, `var c = &http.Client{Transport: &http.Transport{` + small + `}}`, 1, 0},
		{"a transport under a wrapper", `"net/http"`, `var c = http.Client{Transport: wrap(&http.Transport{` + small + `})}`, 1, 0},
		{"a transport without a size", `"net/http"`, `var t = &http.Transport{}`, 0, 1},
		{"a transport with another size", `"net/http"`, `var t = &http.Transport{ReadBufferSize: 4096}`, 0, 1},
		{"another field with that size", `"net/http"`, `var t = &http.Transport{WriteBufferSize: observability.ClientReadBufferBytes}`, 0, 1},
		{"a renamed import", `web "net/http"`, `var t = &web.Transport{}`, 0, 1},
		{"a dot import", `. "net/http"`, `var t = &Transport{}`, 0, 1},
		{"another package", `"example.com/http"`, `var t = &http.Transport{}`, 0, 0},
		{"the default transport as it is", `"net/http"`, `var c = &http.Client{Transport: http.DefaultTransport}`, 0, 1},
		{"a clone with the small buffer", `"net/http"`, `func f() *http.Transport { t := http.DefaultTransport.(*http.Transport).Clone(); t.ReadBufferSize = observability.ClientReadBufferBytes; return t }`, 1, 0},
		{"a clone without a size", `"net/http"`, `func f() *http.Transport { return http.DefaultTransport.(*http.Transport).Clone() }`, 0, 1},
		{"a clone with another field set", `"net/http"`, `func f() *http.Transport { t := http.DefaultTransport.(*http.Transport).Clone(); t.WriteBufferSize = observability.ClientReadBufferBytes; return t }`, 0, 1},
		{"a client that names no transport", `"net/http"`, `var c = &http.Client{}`, 0, 1},
		{"a client with no transport", `"net/http"`, `var c = &http.Client{Transport: nil}`, 0, 1},
		{"the default client", `"net/http"`, `var c = http.DefaultClient`, 0, 1},
		{"a copy of the default client", `"net/http"`, `var c = *http.DefaultClient`, 0, 1},
		{"a call without a client", `"net/http"`, `func f() { http.Get("x"); http.Head("x"); http.Post("x", "", nil); http.PostForm("x", nil) }`, 0, 4},
		{"new", `"net/http"`, `var t, c = new(http.Transport), new(http.Client)`, 0, 2},
		{"a variable", `"net/http"`, `var t http.Transport`, 0, 1},
		{"another name for the type", `"net/http"`, `type transport = http.Transport`, 0, 1},
		{"pointers and other names", `"net/http"`, `type s struct { c *http.Client; t *http.Transport; h http.Handler }`, 0, 0},
	} {
		found, faults, err := httpClientReadBuffers(row.name, "package p\nimport "+row.imported+"\n"+row.code+"\n")
		if err != nil {
			t.Fatalf("%s: %v", row.name, err)
		}
		if found != row.found || len(faults) != row.faults {
			t.Errorf("%s: %d transports with the small buffer and the faults %q, want %d and %d", row.name, found, faults, row.found, row.faults)
		}
	}
}
