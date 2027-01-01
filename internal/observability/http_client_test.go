package observability

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"execution-substrate/internal/testutil"
)

// TestEveryHTTPClientHasTheSmallReadBuffer holds each HTTP client in the
// repository's Go code, tests aside, to ClientReadBufferBytes, also one that
// is added later (.docs/system_overview/observability.md, section 3).
func TestEveryHTTPClientHasTheSmallReadBuffer(t *testing.T) {
	transports := 0
	err := filepath.WalkDir(testutil.Root, func(file string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		// Go builds nothing in these folders.
		if name := entry.Name(); entry.IsDir() && file != testutil.Root && (name == "testdata" || name[0] == '.' || name[0] == '_') {
			return filepath.SkipDir
		}
		if entry.IsDir() || !strings.HasSuffix(file, ".go") || strings.HasSuffix(file, "_test.go") {
			return nil
		}
		relative, err := filepath.Rel(testutil.Root, file)
		if err != nil {
			return err
		}
		found, faults, err := httpClientReadBuffers(filepath.ToSlash(relative), testutil.Read(t, relative))
		transports += found
		for _, fault := range faults {
			t.Error(fault)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	// AGS to ARS, ES to ARS and EGS, ES to Nomad (two), the services to the
	// secret store, WrapRoundTripper's default, and revocationcarryover.
	if transports < 7 {
		t.Errorf("found %d HTTP transports with the small read buffer, want at least 7", transports)
	}
}

// httpClientReadBuffers returns how many transports of net/http the Go file
// makes with the small read buffer, and a line for each use of net/http that
// is not one of the forms an HTTP client has in this repository:
//   - &http.Transport{...} that sets ReadBufferSize to ClientReadBufferBytes
//     of this package;
//   - t := http.DefaultTransport.(*http.Transport).Clone(), and in the same
//     block t.ReadBufferSize = ClientReadBufferBytes;
//   - &http.Client{...} whose Transport is a call of WrapRoundTripper, a
//     literal http.Transport, or a variable that the same function sets once,
//     to one of the two above.
//
// It refuses another form where it recognizes one. It is no proof: it reads
// the text of one file at a time, without the types. So it doesn't see, for
// example, a client that another package makes (httputil.ReverseProxy), or a
// size that is changed through a pointer.
func httpClientReadBuffers(name, source string) (int, []string, error) {
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, name, source, parser.SkipObjectResolution)
	if err != nil {
		return 0, nil, err
	}
	var faults []string
	refuse := func(node ast.Node, why string) {
		faults = append(faults, fmt.Sprintf("%s: %s", files.PositionFor(node.Pos(), false), why))
	}

	var web, own string // what the file calls net/http and this package
	for _, spec := range file.Imports {
		imported, _ := strconv.Unquote(spec.Path.Value)
		called := path.Base(imported)
		if spec.Name != nil {
			called = spec.Name.Name
		}
		switch imported {
		case "net/http":
			if web != "" || called == "." {
				refuse(spec, "import net/http once, and not with a dot, so that this test sees its HTTP clients")
			}
			web = called
		case "execution-substrate/internal/observability":
			own = called + "."
		}
	}
	if web == "" {
		return 0, faults, nil
	}
	is := func(node ast.Expr, text string) bool { return node != nil && types.ExprString(node) == text }
	small := func(value ast.Expr) bool {
		return own != "" && is(value, own+"ClientReadBufferBytes") ||
			path.Dir(name) == "internal/observability" && is(value, "ClientReadBufferBytes")
	}
	field := func(literal *ast.CompositeLit, key string) ast.Expr {
		for _, element := range literal.Elts {
			if pair, ok := element.(*ast.KeyValueExpr); ok && is(pair.Key, key) {
				return pair.Value
			}
		}
		return nil
	}
	isTransport := func(value ast.Expr) bool {
		pointer, ok := value.(*ast.UnaryExpr)
		if !ok {
			return false
		}
		literal, ok := pointer.X.(*ast.CompositeLit)
		return ok && is(literal.Type, web+".Transport")
	}

	found := 0
	for _, declaration := range file.Decls {
		fine := map[ast.Node]bool{} // uses of net/http that stand in one of the forms
		sets := map[string]int{}    // how often the function sets a variable
		transport := map[string]bool{}
		ast.Inspect(declaration, func(node ast.Node) bool {
			switch node := node.(type) {
			case *ast.AssignStmt:
				for i, target := range node.Lhs {
					sets[types.ExprString(target)]++
					if len(node.Lhs) == len(node.Rhs) && isTransport(node.Rhs[i]) {
						transport[types.ExprString(target)] = true
					}
				}
			case *ast.BlockStmt:
				for i, statement := range node.List {
					clone, ok := statement.(*ast.AssignStmt)
					if !ok || len(clone.Rhs) != 1 || !is(clone.Rhs[0], web+".DefaultTransport.(*"+web+".Transport).Clone()") {
						continue
					}
					variable := types.ExprString(clone.Lhs[0])
					if slices.ContainsFunc(node.List[i+1:], func(statement ast.Stmt) bool {
						size, ok := statement.(*ast.AssignStmt)
						return ok && len(size.Rhs) == 1 && is(size.Lhs[0], variable+".ReadBufferSize") && small(size.Rhs[0])
					}) {
						found++
						transport[variable] = true
						ast.Inspect(clone, func(node ast.Node) bool { fine[node] = true; return true })
					}
				}
			}
			return true
		})

		ast.Inspect(declaration, func(node ast.Node) bool {
			switch node := node.(type) {
			case *ast.AssignStmt:
				for i, target := range node.Lhs {
					member, ok := target.(*ast.SelectorExpr)
					if ok && (member.Sel.Name == "Transport" || member.Sel.Name == "ReadBufferSize" && (len(node.Lhs) != len(node.Rhs) || !small(node.Rhs[i]))) {
						refuse(node, "set "+member.Sel.Name+" where the HTTP client is made, the read buffer to observability.ClientReadBufferBytes")
					}
				}
			case *ast.CompositeLit:
				switch {
				case is(node.Type, web+".Transport"):
					fine[node.Type] = true
					if !small(field(node, "ReadBufferSize")) {
						refuse(node, "an http.Transport without ReadBufferSize: observability.ClientReadBufferBytes")
						break
					}
					found++
				case is(node.Type, web+".Client"):
					fine[node.Type] = true
					value := field(node, "Transport")
					call, _ := value.(*ast.CallExpr)
					variable, _ := value.(*ast.Ident)
					if !isTransport(value) && (call == nil || own == "" || !is(call.Fun, own+"WrapRoundTripper")) &&
						(variable == nil || !transport[variable.Name] || sets[variable.Name] != 1) {
						refuse(node, "an http.Client whose Transport is not observability.WrapRoundTripper(...), an http.Transport or a variable that this function sets to one")
					}
				case node.Type != nil && (strings.HasSuffix(types.ExprString(node.Type), "]*"+web+".Transport") || strings.HasSuffix(types.ExprString(node.Type), "]*"+web+".Client")):
					refuse(node, "a list or map of pointers can make its elements without naming their type; make each HTTP client in a variable")
				}
			case *ast.StarExpr:
				// The type of a pointer makes no transport and no client.
				fine[node.X] = fine[node.X] || is(node.X, web+".Transport") || is(node.X, web+".Client")
			case *ast.CallExpr:
				if is(node.Fun, "(*"+web+".Transport)") || is(node.Fun, "(*"+web+".Client)") {
					refuse(node, "a conversion to a pointer of net/http; name an http.Client and its http.Transport")
				}
			case *ast.SelectorExpr:
				if !fine[node] && slices.ContainsFunc([]string{"Transport", "Client", "DefaultTransport", "DefaultClient", "Get", "Head", "Post", "PostForm"}, func(member string) bool { return is(node, web+"."+member) }) {
					refuse(node, "http."+node.Sel.Name+" gives an HTTP client with Go's read buffer; name an http.Client and its http.Transport with ReadBufferSize: observability.ClientReadBufferBytes")
				}
			}
			return true
		})
	}
	return found, faults, nil
}

func TestHTTPClientReadBuffersReportsEachFault(t *testing.T) {
	const (
		size  = "observability.ClientReadBufferBytes"
		small = "ReadBufferSize: " + size
		clone = "http.DefaultTransport.(*http.Transport).Clone()"
	)
	for _, row := range []struct {
		name, code    string
		found, faults int
	}{
		{"a transport with the small buffer", `var c = &http.Client{Transport: &http.Transport{` + small + `}}`, 1, 0},
		{"a transport under the wrapper", `var c = http.Client{Transport: observability.WrapRoundTripper("a", "b", true, &http.Transport{` + small + `})}`, 1, 0},
		{"a transport in a variable", `func f() *http.Client { t := &http.Transport{` + small + `}; return &http.Client{Transport: t} }`, 1, 0},
		{"a clone with the small buffer", `func f() *http.Transport { t := ` + clone + `; t.Proxy = nil; t.ReadBufferSize = ` + size + `; return t }`, 1, 0},
		{"a clone in a variable", `func f() *http.Client { t := ` + clone + `; t.ReadBufferSize = ` + size + `; return &http.Client{Transport: t} }`, 1, 0},
		{"pointers and other names", `type s struct { c *http.Client; t *http.Transport; h http.Handler }`, 0, 0},

		{"a transport without a size", `var t = &http.Transport{}`, 0, 1},
		{"a transport with another size", `var t = &http.Transport{ReadBufferSize: 4096}`, 0, 1},
		{"a size of another name", `var t = &http.Transport{ReadBufferSize: observability.MaxLogTextBytes}`, 0, 1},
		{"a constant of its own with that name", `const ClientReadBufferBytes = 4096; var t = &http.Transport{ReadBufferSize: ClientReadBufferBytes}`, 0, 1},
		{"another package's constant with that name", `var t = &http.Transport{ReadBufferSize: sizes.ClientReadBufferBytes}`, 0, 1},
		{"another field with that size", `var t = &http.Transport{WriteBufferSize: ` + size + `}`, 0, 1},
		{"a size that is changed later", `func f() *http.Transport { t := &http.Transport{` + small + `}; t.ReadBufferSize = 0; return t }`, 1, 1},
		{"a size that is changed with another field", `func f(t *http.Transport) { t.MaxIdleConns, t.ReadBufferSize = 1, 0 }`, 0, 1},

		{"the default transport as it is", `var c = &http.Client{Transport: http.DefaultTransport}`, 0, 2},
		{"a clone without a size", `func f() *http.Transport { return ` + clone + ` }`, 0, 1},
		{"a clone with another size", `func f() *http.Transport { t := ` + clone + `; t.ReadBufferSize = 4096; return t }`, 0, 2},
		{"a clone after the size is set", `func f(t *http.Transport) *http.Transport { t.ReadBufferSize = ` + size + `; t = ` + clone + `; return t }`, 0, 1},
		{"a clone with another field set", `func f() *http.Transport { t := ` + clone + `; t.WriteBufferSize = ` + size + `; return t }`, 0, 1},
		{"two clones, and one has the size", `func f() (a, b *http.Transport) { a = ` + clone + `; b = ` + clone + `; a.ReadBufferSize = ` + size + `; return a, b }`, 1, 1},
		{"a clone that has the size in one branch", `func f(x bool) *http.Transport { t := ` + clone + `; if x { t.ReadBufferSize = ` + size + ` }; return t }`, 0, 1},

		{"a client that names no transport", `var c = &http.Client{}`, 0, 1},
		{"a client with no transport", `var c = &http.Client{Transport: nil}`, 0, 1},
		{"no transport in brackets", `var c = &http.Client{Transport: (nil)}`, 0, 1},
		{"no transport of a type", `var c = &http.Client{Transport: http.RoundTripper(nil)}`, 0, 1},
		{"a transport from the caller", `func f(t http.RoundTripper) *http.Client { return &http.Client{Transport: t} }`, 0, 1},
		{"a variable without a transport", `func f() *http.Client { var t http.RoundTripper; return &http.Client{Transport: t} }`, 0, 1},
		{"a variable that is set again", `func f() *http.Client { var t http.RoundTripper; t = &http.Transport{` + small + `}; t = nil; return &http.Client{Transport: t} }`, 1, 1},
		{"a client that loses its transport", `func f(c *http.Client) { c.Transport = nil }`, 0, 1},

		{"the default client", `var c = http.DefaultClient`, 0, 1},
		{"a copy of the default client", `var c = *http.DefaultClient`, 0, 1},
		{"a call without a client", `func f() { http.Get("x"); http.Head("x"); http.Post("x", "", nil); http.PostForm("x", nil) }`, 0, 4},
		{"new", `var t, c = new(http.Transport), new(http.Client)`, 0, 2},
		{"a variable of the type", `var t http.Transport`, 0, 1},
		{"another name for the type", `type transport = http.Transport`, 0, 1},
		{"a list of transports", `var t = []*http.Transport{{}}`, 0, 1},
		{"a map of clients", `var c = map[string]*http.Client{"a": {}}`, 0, 1},
		{"a pointer that is converted", `var t = zero((*http.Transport)(nil))`, 0, 1},
	} {
		found, faults, err := httpClientReadBuffers("es/p.go", "package p\nimport \"net/http\"\nimport \"execution-substrate/internal/observability\"\n"+row.code+"\n")
		if err != nil {
			t.Fatalf("%s: %v", row.name, err)
		}
		if found != row.found || len(faults) != row.faults {
			t.Errorf("%s: %d transports with the small buffer and the faults %q, want %d and %d", row.name, found, faults, row.found, row.faults)
		}
	}
	for _, row := range []struct {
		name, file, source string
		found, faults      int
	}{
		{"a renamed import", "es/p.go", `import web "net/http"; var t = &web.Transport{}`, 0, 1},
		{"a dot import", "es/p.go", `import . "net/http"; var t = &Transport{}`, 0, 1},
		{"two imports", "es/p.go", `import web "net/http"; import "net/http"; var t = &web.Transport{}; var h http.Handler`, 0, 1},
		{"a second import without a name", "es/p.go", `import "net/http"; import _ "net/http"; var h http.Handler`, 0, 1},
		{"another package", "es/p.go", `import "example.com/http"; var t = &http.Transport{}`, 0, 0},
		{"this package's own constant", "internal/observability/p.go", `import "net/http"; var t = &http.Transport{ReadBufferSize: ClientReadBufferBytes}`, 1, 0},
	} {
		found, faults, err := httpClientReadBuffers(row.file, "package p\n"+row.source+"\n")
		if err != nil {
			t.Fatalf("%s: %v", row.name, err)
		}
		if found != row.found || len(faults) != row.faults {
			t.Errorf("%s: %d transports with the small buffer and the faults %q, want %d and %d", row.name, found, faults, row.found, row.faults)
		}
	}
}
