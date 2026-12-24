package httpx

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"execution-substrate/internal/testutil"
)

// clientLimits names, for each type that makes connections, the fields that
// every literal of it sets. A zero value has no limit.
var clientLimits = map[string][]string{
	"net/http.Transport": {"DialContext", "TLSHandshakeTimeout"},
	"net.Dialer":         {"Timeout"},
}

// TestEveryClientLimitsItsConnections: net/http goes on making a connection
// after the request that wanted it has ended, so the Timeout of an
// http.Client does not limit it (.docs/system_overview/configuration.md,
// "Shared Conventions"). Outside the tests, each http.Transport and
// net.Dialer therefore sets a limit for a connection where it is made.
//
// Not claimed: the size of a limit, a limit taken away after the literal or on
// a copy of http.DefaultTransport, a DialContext that uses no net.Dialer, a
// DialTLSContext, which net/http uses instead of both limits, and connections
// made in another way, such as net.Dial.
func TestEveryClientLimitsItsConnections(t *testing.T) {
	found := map[string]int{}
	err := filepath.WalkDir(testutil.Root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if name := entry.Name(); path != testutil.Root && (strings.HasPrefix(name, ".") || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(testutil.Root, path)
		if err != nil {
			return err
		}
		problems, literals, err := clientLimitProblems(filepath.ToSlash(rel), string(source))
		if err != nil {
			return err
		}
		for _, problem := range problems {
			t.Error(problem)
		}
		for _, literal := range literals {
			found[literal]++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for name := range clientLimits {
		if found[name] == 0 {
			t.Errorf("no file makes a %s: this test looks in the wrong place", name)
		}
	}
	testutil.ContainsAll(t, "configuration.md", testutil.Compact(testutil.Read(t, ".docs/system_overview/configuration.md")),
		"Its `timeout_seconds` limits each request, and each connection that is being made: once for the connection and once for its TLS handshake. A connection needs limits of its own, because it can go on after the request that wanted it has ended.")
}

// clientLimitProblems returns what a Go file does against clientLimits, and
// the types of clientLimits that it makes, once for each time.
func clientLimitProblems(name, source string) (problems, made []string, err error) {
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, name, source, parser.SkipObjectResolution)
	if err != nil {
		return nil, nil, err
	}
	packages := map[string]string{}
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return nil, nil, err
		}
		if path != "net" && path != "net/http" {
			continue
		}
		local := path[strings.LastIndex(path, "/")+1:]
		if spec.Name != nil {
			local = spec.Name.Name
		}
		if local == "." {
			problems = append(problems, fmt.Sprintf("%s imports %s with a dot, which hides its names from this test", name, path))
		}
		packages[local] = path
	}
	// typeName is the type of clientLimits that expr names, or "".
	typeName := func(expr ast.Expr) string {
		if selector, ok := expr.(*ast.SelectorExpr); ok {
			if local, ok := selector.X.(*ast.Ident); ok {
				if full := packages[local.Name] + "." + selector.Sel.Name; clientLimits[full] != nil {
					return full
				}
			}
		}
		return ""
	}
	// good holds the places where a type is named and nothing without a limit
	// is made: a literal that sets the fields, and a pointer to the type.
	good := map[ast.Expr]bool{}
	// elements holds the element types of lists and maps: []*net.Dialer{{}}
	// makes a net.Dialer without naming it where it is made.
	elements := map[ast.Expr]bool{}
	ast.Inspect(file, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.ArrayType:
			elements[node.Elt] = true
		case *ast.MapType:
			elements[node.Key], elements[node.Value] = true, true
		case *ast.StarExpr:
			if !elements[node] {
				good[node.X] = true
			}
		case *ast.CompositeLit:
			literal := typeName(node.Type)
			if literal == "" {
				break
			}
			good[node.Type] = true
			made = append(made, literal)
			var set []string
			for _, element := range node.Elts {
				if pair, ok := element.(*ast.KeyValueExpr); ok {
					if key, ok := pair.Key.(*ast.Ident); ok {
						set = append(set, key.Name)
					}
				}
			}
			for _, field := range clientLimits[literal] {
				if !slices.Contains(set, field) {
					problems = append(problems, fmt.Sprintf("%s:%d: this %s sets no %s, so nothing limits a connection that it makes", name, files.PositionFor(node.Pos(), false).Line, literal, field))
				}
			}
		case *ast.SelectorExpr:
			if named := typeName(node); named != "" && !good[node] {
				problems = append(problems, fmt.Sprintf("%s:%d: make a %s as a literal that sets %s", name, files.PositionFor(node.Pos(), false).Line, named, strings.Join(clientLimits[named], " and ")))
			}
		}
		return true
	})
	return problems, made, nil
}

func TestClientLimitProblemsFindsEachKind(t *testing.T) {
	for name, test := range map[string]struct {
		body string
		want []string
	}{
		"limits":                        {"_ = &http.Transport{DialContext: (&net.Dialer{Timeout: 1}).DialContext, TLSHandshakeTimeout: 1}", nil},
		"a pointer":                     {"var _ *http.Transport; _ = http.DefaultTransport.(*http.Transport).Clone()", nil},
		"another type":                  {"_ = http.Client{}; _ = net.TCPAddr{}", nil},
		"no limit for a handshake":      {"_ = &http.Transport{DialContext: nil}", []string{"a.go:10: this net/http.Transport sets no TLSHandshakeTimeout, so nothing limits a connection that it makes"}},
		"no limit for a connection":     {"_ = http.Transport{TLSHandshakeTimeout: 1}", []string{"a.go:10: this net/http.Transport sets no DialContext, so nothing limits a connection that it makes"}},
		"a dialer without a limit":      {"_ = net.Dialer{KeepAlive: 1}", []string{"a.go:10: this net.Dialer sets no Timeout, so nothing limits a connection that it makes"}},
		"another name of the package":   {"_ = web.Transport{TLSHandshakeTimeout: 1}", []string{"a.go:10: this net/http.Transport sets no DialContext, so nothing limits a connection that it makes"}},
		"new":                           {"_ = new(http.Transport)", []string{"a.go:10: make a net/http.Transport as a literal that sets DialContext and TLSHandshakeTimeout"}},
		"a variable":                    {"var d net.Dialer; _ = d", []string{"a.go:10: make a net.Dialer as a literal that sets Timeout"}},
		"a type of its own":             {"type transport http.Transport", []string{"a.go:10: make a net/http.Transport as a literal that sets DialContext and TLSHandshakeTimeout"}},
		"literals without their type":   {"_ = []net.Dialer{{KeepAlive: 1}}", []string{"a.go:10: make a net.Dialer as a literal that sets Timeout"}},
		"a list of pointers":            {"_ = []*net.Dialer{{KeepAlive: 1}}", []string{"a.go:10: make a net.Dialer as a literal that sets Timeout"}},
		"a map of pointers":             {"_ = map[string]*http.Transport{\"a\": {}}", []string{"a.go:10: make a net/http.Transport as a literal that sets DialContext and TLSHandshakeTimeout"}},
		"a map with pointers as keys":   {"_ = map[*net.Dialer]string{{}: \"\"}", []string{"a.go:10: make a net.Dialer as a literal that sets Timeout"}},
		"a named list of pointers":      {"type list []*net.Dialer; _ = list{{}}", []string{"a.go:10: make a net.Dialer as a literal that sets Timeout"}},
		"a literal inside another type": {"_ = struct{ d *net.Dialer }{&net.Dialer{}}", []string{"a.go:10: this net.Dialer sets no Timeout, so nothing limits a connection that it makes"}},
	} {
		source := "package a\n\nimport (\n\t\"net\"\n\t\"net/http\"\n\tweb \"net/http\"\n)\n\nfunc f() {\n" + test.body + "\n}\n"
		problems, _, err := clientLimitProblems("a.go", source)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !slices.Equal(problems, test.want) {
			t.Errorf("%s:\n%s\nwant\n%s", name, strings.Join(problems, "\n"), strings.Join(test.want, "\n"))
		}
	}
	problems, _, err := clientLimitProblems("a.go", "package a\n\nimport . \"net/http\"\n\nvar _ = Transport{}\n")
	if want := []string{"a.go imports net/http with a dot, which hides its names from this test"}; err != nil || !slices.Equal(problems, want) {
		t.Errorf("a dot import: %q, %v; want %q", problems, err, want)
	}
}
