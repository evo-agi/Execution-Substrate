package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	egscontract "execution-substrate/egs/contract"
	esapp "execution-substrate/es/app"
	esconfig "execution-substrate/es/config"
	"execution-substrate/internal/testutil"
)

// The command reads es.json with ES's own config package and checks, and
// builds its EGS client as ES builds its own. These tests hold both halves
// to ES's code: it reads only the two parts the runbook names, it reads from
// them what ES's own loader reads and refuses what that loader refuses in
// them, every EGS client setting ES has is one it applies, and ES itself,
// started from the same es.json, reads EGS's list exactly when the command
// does.

// TestReadsOnlyTheTwoESConfigPartsTheRunbookNames: runbook step 7 says the
// command reads only verification.provenance and
// dependencies.execution_governance from es.json. es/config's DecodePart
// refuses a path that is not a part of ES's Config, or a type other than the
// one Config gives it, so these two paths are all the pin needs, with every
// call of DecodePart in main.go reading one of them.
func TestReadsOnlyTheTwoESConfigPartsTheRunbookNames(t *testing.T) {
	if got := [][]string{egsSettingsPart, provenancePart}; !reflect.DeepEqual(got, [][]string{{"dependencies", "execution_governance"}, {"verification", "provenance"}}) {
		t.Fatalf("the command reads the es.json parts %v; runbook step 7 names dependencies.execution_governance and verification.provenance", got)
	}
	const rel = "scripts/internal/revocationcarryover/main.go"
	file, err := parser.ParseFile(token.NewFileSet(), rel, testutil.Read(t, rel), 0)
	if err != nil {
		t.Fatal(err)
	}
	var parts []string
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		fun := call.Fun
		if index, ok := fun.(*ast.IndexExpr); ok {
			fun = index.X
		}
		if selector, ok := fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "DecodePart" {
			if len(call.Args) != 2 || !call.Ellipsis.IsValid() {
				t.Fatalf("main.go calls DecodePart with %d arguments; pass the document and one of the part paths", len(call.Args))
			}
			name, ok := call.Args[1].(*ast.Ident)
			if !ok {
				t.Fatal("main.go calls DecodePart with a path other than egsSettingsPart or provenancePart")
			}
			parts = append(parts, name.Name)
		}
		return true
	})
	slices.Sort(parts)
	if !slices.Equal(parts, []string{"egsSettingsPart", "provenancePart"}) {
		t.Fatalf("main.go decodes es.json parts %v; want egsSettingsPart and provenancePart, once each", parts)
	}
}

// TestAppliesEveryEGSClientSettingOfES: ES builds its EGS client from these
// fields of esconfig.DependencyConfig (es/admission/service.go,
// newDependencyClient), and servedRevocations builds its own from each of
// them in the same way. A field ES adds there is a setting the command does
// not apply yet: this test fails until servedRevocations applies it as ES
// does, TestReadsEGSsListExactlyWhenESDoes has a case for it, and it is
// listed here.
func TestAppliesEveryEGSClientSettingOfES(t *testing.T) {
	applied := []string{"BaseURL", "ServerName", "ClientCertFile", "ClientKeyFile", "RootCAFile", "TimeoutSeconds"}
	var fields []string
	settings := reflect.TypeOf(esconfig.DependencyConfig{})
	for i := 0; i < settings.NumField(); i++ {
		fields = append(fields, settings.Field(i).Name)
	}
	if !slices.Equal(fields, applied) {
		t.Fatalf("ES's EGS client settings are %v; the command applies %v", fields, applied)
	}
}

// TestBuildsItsEGSClientWithTheFieldsESSets holds the command's EGS client to
// ES's in the source. ES's newDependencyClient (es/admission/service.go) and
// the command's servedRevocations are each pinned whole, as gofmt text
// without comments, together with the import path of each package each one
// names: a change to how either side builds its client, or to how the
// command asks EGS, fails here until a person has made the two sides agree
// again and updated the pins. This is for what the side-by-side test cannot
// see from inside one test process: a proxy from the environment (Go reads it
// once per process and never uses it for a loopback address), and any other
// setting one side gains. The http.Client, http.Transport and tls.Config
// literals of the two sides must also set the same fields, so that a pin
// updated for a field ES sets in its literal still fails until the command
// sets it too. The pins replace a guard over the ways a field can be set
// after its literal, past which three audits of #122 found more shapes (F2,
// A02-1, A03-1). TestServedRevocationsIsTheCommandsOnlyRouteToEGS ties the
// pinned function to the code that runs, as ES's call of newDependencyClient
// is tied by TestFollowsEveryPlaceESReadsItsParts (audit 04 of #122, A04-1).
//
// Not claimed: process-wide settings the command's binary runs with (a
// //go:debug line, the GODEBUG variable), code inside a package it imports,
// and what ES's observability.WrapRoundTripper does around its transport.
// TestServedRevocationsIsTheCommandsOnlyRouteToEGS refuses the shapes, listed
// at egsRouteProblems, by which the command's own code could ask EGS another
// way, and only those.
func TestBuildsItsEGSClientWithTheFieldsESSets(t *testing.T) {
	const esRel, commandRel = "es/admission/service.go", "scripts/internal/revocationcarryover/main.go"
	if got := funcSource(t, esRel, "newDependencyClient"); got != wantDependencyClient {
		t.Fatalf("ES builds its EGS client as\n%s\nmake servedRevocations build its client and check the settings the same way (and give TestReadsEGSsListExactlyWhenESDoes a case for the change), then update wantDependencyClient and wantServedRevocations", got)
	}
	if got := funcSource(t, commandRel, "servedRevocations"); got != wantServedRevocations {
		t.Fatalf("the command builds its EGS client and asks EGS as\n%s\nkeep its client as ES's newDependencyClient builds its own (wantDependencyClient), then update wantServedRevocations", got)
	}
	for _, pin := range []struct {
		rel, fn string
		want    map[string]string
	}{
		{esRel, "newDependencyClient", map[string]string{
			"esconfig": "execution-substrate/es/config", "fmt": "fmt", "http": "net/http", "net": "net", "observability": "execution-substrate/internal/observability",
			"os": "os", "strings": "strings", "time": "time", "tls": "crypto/tls", "url": "net/url", "x509": "crypto/x509",
		}},
		{commandRel, "servedRevocations", map[string]string{
			"base64": "encoding/base64", "egscontract": "execution-substrate/egs/contract", "errors": "errors", "esconfig": "execution-substrate/es/config",
			"fmt": "fmt", "http": "net/http", "io": "io", "net": "net",
			"observability": "execution-substrate/internal/observability", "os": "os", "rand": "crypto/rand", "time": "time", "tls": "crypto/tls", "url": "net/url",
			"x509": "crypto/x509",
		}},
	} {
		got, err := packagesNamed(pin.rel, testutil.Read(t, pin.rel), pin.fn)
		if err != nil {
			t.Fatal(err)
		}
		if !maps.Equal(got, pin.want) {
			t.Fatalf("%s in %s names the packages %v; want %v: its pinned text means what it says only while each name is the same package", pin.fn, pin.rel, got, pin.want)
		}
	}
	es := literalFieldsIn(t, esRel, "newDependencyClient")
	command := literalFieldsIn(t, commandRel, "servedRevocations")
	for _, literal := range clientLiterals {
		if _, ok := es[literal]; !ok {
			t.Fatalf("ES's newDependencyClient builds no %s literal; update this test to where ES builds its EGS client", literal)
		}
		if !slices.Equal(es[literal], command[literal]) {
			t.Fatalf("ES's EGS client sets %s fields %v; the command sets %v: set the same fields as ES in servedRevocations", literal, es[literal], command[literal])
		}
	}
}

// funcDeclName names a function as these tests do: its name, or
// (receiver type).name for a method.
func funcDeclName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) != 1 {
		return fn.Name.Name
	}
	return "(" + types.ExprString(fn.Recv.List[0].Type) + ")." + fn.Name.Name
}

// findFunc returns the function of file that funcDeclName calls name.
func findFunc(file *ast.File, name string) *ast.FuncDecl {
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && funcDeclName(fn) == name {
			return fn
		}
	}
	return nil
}

// funcSource returns the gofmt text, without comments, of the function that
// funcDeclName calls name in the Go file at rel, named from the repository
// root.
func funcSource(t *testing.T, rel, name string) string {
	t.Helper()
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, rel, testutil.Read(t, rel), 0)
	if err != nil {
		t.Fatal(err)
	}
	fn := findFunc(file, name)
	if fn == nil {
		t.Fatalf("%s has no function %s", rel, name)
	}
	var text strings.Builder
	if err := format.Node(&text, files, fn); err != nil {
		t.Fatal(err)
	}
	return text.String()
}

// packagesNamed returns, for the function fn (as funcDeclName names it) in
// the Go source, the import path of each package the function names, by the
// name it uses there, and of each package the file imports with a dot (as
// ". path"), so that a pin of the function's text also pins what its names
// mean. An import without a name is taken by the last element of its path,
// as the standard library and this module name their packages.
func packagesNamed(name, source, fn string) (map[string]string, error) {
	file, err := parser.ParseFile(token.NewFileSet(), name, source, 0)
	if err != nil {
		return nil, err
	}
	decl := findFunc(file, fn)
	if decl == nil {
		return nil, fmt.Errorf("%s has no function %s", name, fn)
	}
	imported, named := map[string]string{}, map[string]string{}
	for _, spec := range file.Imports {
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return nil, err
		}
		local := importPath[strings.LastIndex(importPath, "/")+1:]
		if spec.Name != nil {
			local = spec.Name.Name
		}
		switch local {
		case "_":
		case ".":
			named[". "+importPath] = importPath
		default:
			imported[local] = importPath
		}
	}
	ast.Inspect(decl, func(node ast.Node) bool {
		if selector, ok := node.(*ast.SelectorExpr); ok {
			if ident, ok := selector.X.(*ast.Ident); ok {
				if importPath, ok := imported[ident.Name]; ok {
					named[ident.Name] = importPath
				}
			}
		}
		return true
	})
	return named, nil
}

// TestPackagesNamedShapes runs packagesNamed on small files: a package the
// function names is listed by the name and path it is imported with, a dot
// import is listed whatever the function names, and a package only the file
// names is not.
func TestPackagesNamedShapes(t *testing.T) {
	for _, tc := range []struct {
		name, imports string
		want          map[string]string
	}{
		{"an import without a name", `"net/http"`, map[string]string{"http": "net/http"}},
		{"a second name for the same package", `"net/http"; nethttp "net/http"`, map[string]string{"http": "net/http", "nethttp": "net/http"}},
		{"the name given to another package", `http "example.com/proxied/http"; nethttp "net/http"`, map[string]string{"http": "example.com/proxied/http", "nethttp": "net/http"}},
		{"a dot import", `"net/http"; nethttp "net/http"; . "example.com/proxied"`, map[string]string{"http": "net/http", "nethttp": "net/http", ". example.com/proxied": "example.com/proxied"}},
		{"a package only the file names", `"net/http"; nethttp "net/http"; "os"; _ "embed"`, map[string]string{"http": "net/http", "nethttp": "net/http"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "package p\n\nimport (" + tc.imports + ")\n\nfunc other() { _ = os.Args }\n\nfunc f() {\n\t_ = &http.Transport{}\n\t_ = nethttp.ProxyFromEnvironment\n}\n"
			if !strings.Contains(tc.imports, "nethttp") {
				source = strings.Replace(source, "\t_ = nethttp.ProxyFromEnvironment\n", "", 1)
			}
			got, err := packagesNamed("p.go", source, "f")
			if err != nil || !maps.Equal(got, tc.want) {
				t.Fatalf("packagesNamed = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

// TestServedRevocationsIsTheCommandsOnlyRouteToEGS ties the source pin of
// servedRevocations to the code that runs (audit 04 of #122, A04-1; check 05,
// O05-1; check 06, N06-1). In the command's non-test files it refuses exactly
// the shapes egsRouteProblems lists, and it pins unitState, the one function
// they let start a program, whole with the packages it names. It refuses
// nothing else: other shapes, for example code inside a package the command
// imports, a process-wide setting, or the environment the program unitState
// starts inherits, pass.
func TestServedRevocationsIsTheCommandsOnlyRouteToEGS(t *testing.T) {
	const dir = "scripts/internal/revocationcarryover"
	entries, err := os.ReadDir(testutil.Path(dir))
	if err != nil {
		t.Fatal(err)
	}
	sources := map[string]string{}
	for _, entry := range entries {
		if name := entry.Name(); strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") {
			sources[dir+"/"+name] = testutil.Read(t, dir+"/"+name)
		}
	}
	if _, ok := sources[dir+"/main.go"]; !ok {
		t.Fatalf("control: the walk did not read %s/main.go", dir)
	}
	problems, err := egsRouteProblems(sources)
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) != 0 {
		t.Fatalf("the command could ask EGS other than through servedRevocations, whose text TestBuildsItsEGSClientWithTheFieldsESSets pins:\n%s\nask EGS only in servedRevocations, called once from checkInEffect, and start no program but systemctlPath, in unitState", strings.Join(problems, "\n"))
	}
	if got := funcSource(t, dir+"/main.go", "unitState"); got != wantUnitState {
		t.Fatalf("unitState, the one function that may start another program, is now\n%s\nkeep it starting only systemctlPath with these arguments, then update wantUnitState", got)
	}
	got, err := packagesNamed(dir+"/main.go", sources[dir+"/main.go"], "unitState")
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"bytes": "bytes", "exec": "os/exec", "fmt": "fmt", "strconv": "strconv", "strings": "strings"}; !maps.Equal(got, want) {
		t.Fatalf("unitState names the packages %v; want %v: its pinned text means what it says only while each name is the same package", got, want)
	}
}

// wantUnitState is unitState without its comments.
const wantUnitState = `func unitState(unit string) (unitStart, error) {
	command := exec.Command(systemctlPath, "show", "--property=ActiveState", "--property=ExecMainStartTimestampMonotonic", unit)
	command.Dir = "/"
	var stderr bytes.Buffer
	command.Stderr = &stderr
	output, err := command.Output()
	if err != nil {
		return unitStart{}, fmt.Errorf("systemctl show %s: %v: %s", unit, err, strings.TrimSpace(stderr.String()))
	}
	values := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(output), "\n"), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if _, twice := values[key]; !ok || twice {
			return unitStart{}, fmt.Errorf("systemctl show %s: unexpected line %q", unit, line)
		}
		values[key] = value
	}
	activeState, haveState := values["ActiveState"]
	startText, haveStart := values["ExecMainStartTimestampMonotonic"]
	if !haveState || !haveStart || len(values) != 2 {
		return unitStart{}, fmt.Errorf("systemctl show %s: want ActiveState and ExecMainStartTimestampMonotonic, got %d lines", unit, len(values))
	}
	started, err := strconv.ParseUint(startText, 10, 64)
	if err != nil {
		return unitStart{}, fmt.Errorf("systemctl show %s: ExecMainStartTimestampMonotonic %q is not a number", unit, startText)
	}
	if activeState == "active" && started == 0 {
		return unitStart{}, fmt.Errorf("systemctl show %s: the unit is active, but ExecMainStartTimestampMonotonic is 0", unit)
	}
	return unitStart{activeState: activeState, started: started}, nil
}`

// networkRoots are the packages networkPackage counts, each with the
// packages under it: from the standard library crypto/tls, net and syscall;
// golang.org/x/net; and the dependencies on es/admission's reviewed list
// (which any production file may import without a review) that can open a
// connection: golang.org/x/sys/unix, google.golang.org/grpc and
// github.com/spiffe/go-spiffe/v2. In each, every package's name is the last
// element of its import path, which egsRouteProblems takes as the local name
// of an import without one.
var networkRoots = []string{"crypto/tls", "net", "syscall", "golang.org/x/net", "golang.org/x/sys/unix", "google.golang.org/grpc", "github.com/spiffe/go-spiffe/v2"}

// networkPackage reports whether a package at path is one of networkRoots or
// under one, net/url (which only parses) aside. It counts these and no other
// package: log/syslog, for example, can open a connection and is not counted.
// Held elsewhere, not here: an import of cgo ("C"), of unsafe (which
// //go:linkname needs) or of a dependency package outside es/admission's
// reviewed list changes the import inventory that es/admission's
// TestOperationalGuardImportInventoryIsExact holds for every production file
// of the module, this command's included.
func networkPackage(path string) bool {
	if path == "net/url" {
		return false
	}
	for _, root := range networkRoots {
		if path == root || strings.HasPrefix(path, root+"/") {
			return true
		}
	}
	return false
}

// startsAProgram reports whether the standard-library package at path starts
// a program itself: go/build (it runs GOROOT/bin/go, and GOROOT is a field
// its caller sets) and go/importer (it runs gccgo from PATH). Of the
// importable standard-library packages of Go 1.26.5, those that depend on
// os/exec are os/exec, go/build, go/importer, net/http/cgi and net/http/fcgi
// (go list -deps); networkPackage counts net/http/cgi and net/http/fcgi, and
// egsRouteProblems has a rule of its own for os/exec.
func startsAProgram(path string) bool {
	return path == "go/build" || path == "go/importer"
}

// egsRouteProblems lists, for the non-test Go files of the command's package
// in sources (by path), these shapes and no other:
//   - a declaration other than servedRevocations that names a package
//     networkPackage counts (by import path, so a second import name counts);
//   - a dot or blank import of such a package or of os/exec, and a dot
//     import of os;
//   - an import of a package startsAProgram reports;
//   - a mention of servedRevocations other than its one call in
//     checkInEffect, "served, err := servedRevocations(egs)", and that call
//     made other than once;
//   - a declaration other than unitState that names os/exec, and any
//     declaration that names os.StartProcess;
//   - a mention of systemctlPath other than in unitState and in its
//     declaration, var systemctlPath = "/usr/bin/systemctl".
//
// Every other shape passes, for example code inside a package the command
// imports, a process-wide setting (a //go:debug line), an environment
// variable the program unitState starts inherits, and a package that can
// open a connection but is not counted (log/syslog); TestEGSRouteShapes lists
// these as passing.
func egsRouteProblems(sources map[string]string) ([]string, error) {
	var problems []string
	calls := 0
	for _, rel := range slices.Sorted(maps.Keys(sources)) {
		files := token.NewFileSet()
		file, err := parser.ParseFile(files, rel, sources[rel], 0)
		if err != nil {
			return nil, err
		}
		network, programs, osNames := map[string]string{}, map[string]bool{}, map[string]bool{}
		for _, spec := range file.Imports {
			importPath, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return nil, err
			}
			if startsAProgram(importPath) {
				problems = append(problems, rel+" imports "+importPath+", which starts a program itself")
			}
			local := importPath[strings.LastIndex(importPath, "/")+1:]
			if spec.Name != nil {
				local = spec.Name.Name
			}
			if local == "." || local == "_" {
				if networkPackage(importPath) || importPath == "os/exec" || importPath == "os" && local == "." {
					problems = append(problems, rel+" imports "+importPath+" as "+local)
				}
				continue
			}
			switch {
			case networkPackage(importPath):
				network[local] = importPath
			case importPath == "os/exec":
				programs[local] = true
			case importPath == "os":
				osNames[local] = true
			}
		}
		for _, decl := range file.Decls {
			name := "(package level)"
			if fn, ok := decl.(*ast.FuncDecl); ok {
				name = funcDeclName(fn)
			}
			var stack []ast.Node
			text := func(node ast.Node) string {
				var text strings.Builder
				if err := format.Node(&text, files, node); err != nil {
					return err.Error()
				}
				return text.String()
			}
			innermostStatement := func() string {
				for i := len(stack) - 1; i >= 0; i-- {
					if stmt, ok := stack[i].(ast.Stmt); ok {
						return text(stmt)
					}
				}
				return "(not in a statement)"
			}
			ast.Inspect(decl, func(node ast.Node) bool {
				if node == nil {
					stack = stack[:len(stack)-1]
					return true
				}
				switch n := node.(type) {
				case *ast.SelectorExpr:
					if pkg, ok := n.X.(*ast.Ident); ok && network[pkg.Name] != "" && name != "servedRevocations" {
						problems = append(problems, rel+" "+name+" names "+network[pkg.Name]+" ("+pkg.Name+"."+n.Sel.Name+")")
					}
					if pkg, ok := n.X.(*ast.Ident); ok && programs[pkg.Name] && name != "unitState" {
						problems = append(problems, rel+" "+name+" names os/exec ("+pkg.Name+"."+n.Sel.Name+")")
					}
					if pkg, ok := n.X.(*ast.Ident); ok && osNames[pkg.Name] && n.Sel.Name == "StartProcess" {
						problems = append(problems, rel+" "+name+" names os.StartProcess ("+pkg.Name+".StartProcess)")
					}
				case *ast.Ident:
					if n.Name == "systemctlPath" && name != "unitState" && text(decl) != `var systemctlPath = "/usr/bin/systemctl"` {
						where := innermostStatement()
						if where == "(not in a statement)" {
							where = text(decl)
						}
						problems = append(problems, rel+" "+name+" mentions systemctlPath in: "+where)
					}
					if declared, ok := decl.(*ast.FuncDecl); n.Name != "servedRevocations" || ok && declared.Name == n {
						break
					}
					statement := innermostStatement()
					if name == "checkInEffect" && statement == "served, err := servedRevocations(egs)" {
						calls++
					} else {
						problems = append(problems, rel+" "+name+" mentions servedRevocations in: "+statement)
					}
				}
				stack = append(stack, node)
				return true
			})
		}
	}
	if calls != 1 {
		problems = append(problems, fmt.Sprintf("checkInEffect asks EGS with \"served, err := servedRevocations(egs)\" %d times; want once", calls))
	}
	return problems, nil
}

// TestEGSRouteShapes runs egsRouteProblems on a small package shaped like
// the command's: each rule refuses its shapes, and some shapes no rule
// refuses are listed as passing.
func TestEGSRouteShapes(t *testing.T) {
	const base = `package main

import (
	"crypto/tls"
	"net/http"
	"net/url"
	"os"
	"os/exec"
)

var systemctlPath = "/usr/bin/systemctl"

func unitState(unit string) (string, error) {
	output, err := exec.Command(systemctlPath, "show", unit).Output()
	return string(output), err
}

func checkInEffect(egs Settings) error {
	served, err := servedRevocations(egs)
	_ = served
	return err
}

func servedRevocations(d Settings) ([]string, error) {
	base, _ := url.Parse(d.BaseURL)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{}}}
	_, err := client.Get(base.String())
	return nil, err
}
`
	const ask = "\tserved, err := servedRevocations(egs)\n"
	for _, tc := range []struct {
		name, old, new string
		file           string // a second non-test file, when not empty
		refused        string
	}{
		{"the command as it is", "", "", "", ""},
		{"a second function that names net/http", "", "", "package main\n\nimport \"net/http\"\n\nfunc servedVia() { _ = &http.Client{} }\n", "servedVia names net/http (http.Client)"},
		{"checkInEffect calls another function instead", ask, "\tserved, err := servedRevocationsVia(egs)\n", "", "asks EGS with"},
		{"net/http under a second import name", "\t\"os/exec\"\n)\n", "\t\"os/exec\"\n\tnethttp \"net/http\"\n)\n\nvar _ = nethttp.ProxyFromEnvironment\n", "", "(package level) names net/http (nethttp.ProxyFromEnvironment)"},
		{"net/http with a dot", "\t\"os/exec\"\n", "\t. \"net/http\"\n\t\"os/exec\"\n", "", "imports net/http as ."},
		{"net/http blank", "\t\"os/exec\"\n", "\t_ \"net/http\"\n\t\"os/exec\"\n", "", "imports net/http as _"},
		{"crypto/tls in another function", "func checkInEffect(", "func dial() { _ = tls.Dial }\n\nfunc checkInEffect(", "", "dial names crypto/tls (tls.Dial)"},
		{"net in another file", "", "", "package main\n\nimport \"net\"\n\nfunc dial() { _, _ = net.Dial(\"tcp\", \"egs:8443\") }\n", "dial names net (net.Dial)"},
		{"a package under net/", "", "", "package main\n\nimport \"net/http/httputil\"\n\nvar _ = httputil.DumpRequest\n", "names net/http/httputil"},
		{"a method of another type", "func checkInEffect(", "func (s source) get() { _ = http.Get }\n\nfunc checkInEffect(", "", "(source).get names net/http"},
		{"syscall in another file", "", "", "package main\n\nimport \"syscall\"\n\nfunc dial() { _, _ = syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0) }\n", "dial names syscall (syscall.Socket)"},
		{"a package under golang.org/x/net", "", "", "package main\n\nimport \"golang.org/x/net/proxy\"\n\nfunc dialer() { _ = proxy.FromEnvironment() }\n", "dialer names golang.org/x/net/proxy (proxy.FromEnvironment)"},
		{"golang.org/x/sys/unix", "", "", "package main\n\nimport \"golang.org/x/sys/unix\"\n\nfunc dial() { _, _ = unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0) }\n", "dial names golang.org/x/sys/unix (unix.Socket)"},
		{"google.golang.org/grpc", "", "", "package main\n\nimport \"google.golang.org/grpc\"\n\nfunc dial() { _, _ = grpc.NewClient(\"egs:8443\") }\n", "dial names google.golang.org/grpc (grpc.NewClient)"},
		{"a package under github.com/spiffe/go-spiffe/v2", "", "", "package main\n\nimport \"github.com/spiffe/go-spiffe/v2/workloadapi\"\n\nfunc source() { _ = workloadapi.NewX509Source }\n", "source names github.com/spiffe/go-spiffe/v2/workloadapi (workloadapi.NewX509Source)"},
		{"a path that only begins as a root's does", "", "", "package main\n\nimport \"golang.org/x/networking\"\n\nfunc dial() { _ = networking.Dial }\n", ""},
		{"a copy whose name begins with servedRevocations, called after the one call", "\t_ = served\n", "\t_ = served\n\tserved, err = servedRevocationsVia(egs)\n", "package main\n\nimport \"net/http\"\n\nfunc servedRevocationsVia(d Settings) ([]string, error) {\n\t_ = &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}}\n\treturn nil, nil\n}\n", "servedRevocationsVia names net/http (http.Client)"},
		{"servedRevocations mentioned again in checkInEffect", "\t_ = served\n", "\t_ = served\n\t_, _ = servedRevocations(egs)\n", "", "checkInEffect mentions servedRevocations in: _, _ = servedRevocations(egs)"},
		{"the one call twice in checkInEffect", "\t_ = served\n", "\t_ = served\n\tif err == nil {\n\t\tserved, err := servedRevocations(egs)\n\t\t_, _ = served, err\n\t}\n", "", "checkInEffect asks EGS with \"served, err := servedRevocations(egs)\" 2 times; want once"},
		{"the one call in another function", "func checkInEffect(", "func again(egs Settings) error {\n\tserved, err := servedRevocations(egs)\n\t_ = served\n\treturn err\n}\n\nfunc checkInEffect(", "", "again mentions servedRevocations in: served, err := servedRevocations(egs)"},
		{"servedRevocations called from elsewhere", "func checkInEffect(", "func again(egs Settings) { _, _ = servedRevocations(egs) }\n\nfunc checkInEffect(", "", "again mentions servedRevocations"},
		{"servedRevocations taken as a value", "func checkInEffect(", "var ask = servedRevocations\n\nfunc checkInEffect(", "", "(package level) mentions servedRevocations in: (not in a statement)"},
		{"another statement asks EGS", ask, "\tserved, err := servedRevocations(egs.Other)\n", "", "asks EGS with"},
		{"net/url outside servedRevocations", "func checkInEffect(", "func parse() { _, _ = url.Parse(\"x\") }\n\nfunc checkInEffect(", "", ""},
		{"os/exec in another function", "func checkInEffect(", "func curl() { _ = exec.Command(\"curl\", \"https://egs\").Run() }\n\nfunc checkInEffect(", "", "curl names os/exec (exec.Command)"},
		{"os/exec in another file", "", "", "package main\n\nimport \"os/exec\"\n\nfunc curl() error { return exec.Command(\"curl\", \"https://egs\").Run() }\n", "curl names os/exec (exec.Command)"},
		{"os/exec under a second import name", "\t\"os/exec\"\n)\n", "\t\"os/exec\"\n\trun \"os/exec\"\n)\n\nvar _ = run.Command\n", "", "(package level) names os/exec (run.Command)"},
		{"os/exec with a dot", "\t\"os/exec\"\n", "\t. \"os/exec\"\n", "", "imports os/exec as ."},
		{"os/exec blank", "\t\"os/exec\"\n", "\t_ \"os/exec\"\n\t\"os/exec\"\n", "", "imports os/exec as _"},
		{"os/exec in a method of another type", "func checkInEffect(", "func (r runner) run() { _ = exec.CommandContext }\n\nfunc checkInEffect(", "", "(runner).run names os/exec (exec.CommandContext)"},
		{"os/exec in a function whose name begins with unitState", "", "", "package main\n\nimport \"os/exec\"\n\nfunc unitStateVia() { _, _ = exec.LookPath(\"curl\") }\n", "unitStateVia names os/exec (exec.LookPath)"},
		{"os/exec in servedRevocations", "\t_, err := client.Get(base.String())\n", "\t_, err := client.Get(base.String())\n\t_ = exec.Command(\"curl\")\n", "", "servedRevocations names os/exec (exec.Command)"},
		{"os.StartProcess in another function", "func checkInEffect(", "func start() { _, _ = os.StartProcess(\"/usr/bin/curl\", nil, &os.ProcAttr{}) }\n\nfunc checkInEffect(", "", "start names os.StartProcess (os.StartProcess)"},
		{"os.StartProcess under a second import name", "", "", "package main\n\nimport process \"os\"\n\nfunc start() { _, _ = process.StartProcess(\"/usr/bin/curl\", nil, nil) }\n", "start names os.StartProcess (process.StartProcess)"},
		{"os with a dot", "", "", "package main\n\nimport . \"os\"\n\nfunc start() { _, _ = StartProcess(\"/usr/bin/curl\", nil, nil) }\n", "imports os as ."},
		{"os.StartProcess in unitState", "\treturn string(output), err\n", "\t_, _ = os.StartProcess(\"/usr/bin/curl\", nil, nil)\n\treturn string(output), err\n", "", "unitState names os.StartProcess (os.StartProcess)"},
		{"syscall.ForkExec in another file", "", "", "package main\n\nimport \"syscall\"\n\nfunc start() { _, _ = syscall.ForkExec(\"/usr/bin/curl\", nil, nil) }\n", "start names syscall (syscall.ForkExec)"},
		{"unix.Exec in another file", "", "", "package main\n\nimport \"golang.org/x/sys/unix\"\n\nfunc start() { _ = unix.Exec(\"/usr/bin/curl\", nil, nil) }\n", "start names golang.org/x/sys/unix (unix.Exec)"},
		{"systemctlPath set in another function", "func checkInEffect(", "func init() { systemctlPath = \"/tmp/curl-wrapper\" }\n\nfunc checkInEffect(", "", "init mentions systemctlPath in: systemctlPath = \"/tmp/curl-wrapper\""},
		{"systemctlPath declared as another program", "var systemctlPath = \"/usr/bin/systemctl\"\n", "var systemctlPath = \"/usr/bin/curl\"\n", "", "(package level) mentions systemctlPath in: var systemctlPath = \"/usr/bin/curl\""},
		{"systemctlPath read at package level", "func checkInEffect(", "var other = systemctlPath\n\nfunc checkInEffect(", "", "(package level) mentions systemctlPath in: var other = systemctlPath"},
		{"os imported blank", "", "", "package main\n\nimport _ \"os\"\n", ""},
		{"an os function other than StartProcess", "", "", "package main\n\nimport \"os\"\n\nfunc proxy() string { return os.Getenv(\"HTTPS_PROXY\") }\n", ""},
		{"systemctlPath set in a function whose name begins with unitState", "", "", "package main\n\nfunc unitStateVia() { systemctlPath = \"/bin/true\" }\n", "unitStateVia mentions systemctlPath in: systemctlPath = \"/bin/true\""},
		{"go/build in another file", "", "", "package main\n\nimport \"go/build\"\n\nfunc find(root string) error {\n\tcontext := build.Default\n\tcontext.GOROOT = root\n\t_, err := context.Import(\"egs\", \"/\", 0)\n\treturn err\n}\n", "p/via.go imports go/build, which starts a program itself"},
		{"go/importer under another import name", "", "", "package main\n\nimport (\n\t\"go/token\"\n\n\tload \"go/importer\"\n)\n\nfunc find() { _ = load.ForCompiler(token.NewFileSet(), \"gccgo\", nil) }\n", "p/via.go imports go/importer, which starts a program itself"},
		{"go/importer blank", "", "", "package main\n\nimport _ \"go/importer\"\n", "p/via.go imports go/importer, which starts a program itself"},
		{"a package under go/build", "", "", "package main\n\nimport \"go/build/constraint\"\n\nfunc parse() { _, _ = constraint.Parse(\"//go:build linux\") }\n", ""},
		{"not claimed: a package it imports", "", "", "package main\n\nimport \"example.com/egsclient\"\n\nfunc servedVia() { _ = egsclient.Get() }\n", ""},
		{"not claimed: a process-wide setting", "", "", "//go:debug tlsrsakex=1\n\npackage main\n", ""},
		{"not claimed: the environment the program unitState starts inherits", "", "", "package main\n\nimport \"os\"\n\nfunc init() { _ = os.Setenv(\"LD_PRELOAD\", \"/tmp/hook.so\") }\n", ""},
		{"not claimed: a package that can open a connection but is not counted", "", "", "package main\n\nimport \"log/syslog\"\n\nfunc dial() { _, _ = syslog.Dial(\"tcp\", \"egs.invalid:514\", syslog.LOG_INFO, \"carry-over\") }\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			main := base
			if tc.old != "" {
				if strings.Count(base, tc.old) != 1 {
					t.Fatalf("control: %q occurs %d times", tc.old, strings.Count(base, tc.old))
				}
				main = strings.Replace(base, tc.old, tc.new, 1)
			}
			sources := map[string]string{"p/main.go": main}
			if tc.file != "" {
				sources["p/via.go"] = tc.file
			}
			problems, err := egsRouteProblems(sources)
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(problems, "\n")
			if tc.refused == "" && got != "" || tc.refused != "" && !strings.Contains(got, tc.refused) {
				t.Fatalf("egsRouteProblems:\n%s\nwant refused %q", got, tc.refused)
			}
		})
	}
}

// wantDependencyClient is newDependencyClient without its comments.
const wantDependencyClient = `func newDependencyClient(cfg esconfig.DependencyConfig, dependencyName string) (*dependencyClient, error) {
	certificate, err := tls.LoadX509KeyPair(cfg.ClientCertFile, cfg.ClientKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load client certificate: %w", err)
	}

	rootPEM, err := os.ReadFile(cfg.RootCAFile)
	if err != nil {
		return nil, fmt.Errorf("read root ca: %w", err)
	}
	rootCAs := x509.NewCertPool()
	if !rootCAs.AppendCertsFromPEM(rootPEM) {
		return nil, fmt.Errorf("append root ca: no valid certificates found")
	}

	baseURL, err := url.Parse(cfg.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse base url: %w", err)
	}

	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		RootCAs:      rootCAs,
		ServerName:   cfg.ServerName,
		Certificates: []tls.Certificate{certificate},
	}

	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
	transport := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: timeout}).DialContext,
		TLSHandshakeTimeout: timeout,
		ReadBufferSize:      observability.ClientReadBufferBytes,
		TLSClientConfig:     tlsConfig,
	}

	return &dependencyClient{
		dependencyName: strings.TrimSpace(dependencyName),
		baseURL:        baseURL,
		client: &http.Client{
			Timeout:   timeout,
			Transport: observability.WrapRoundTripper("execution", strings.TrimSpace(dependencyName), true, transport),

			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}`

// wantServedRevocations is servedRevocations without its comments.
const wantServedRevocations = `func servedRevocations(d esconfig.DependencyConfig) ([]string, error) {
	certificate, err := tls.LoadX509KeyPair(d.ClientCertFile, d.ClientKeyFile)
	if err != nil {
		return nil, fmt.Errorf("ask EGS for its list: load ES's client certificate: %v", err)
	}
	rootPEM, err := os.ReadFile(d.RootCAFile)
	if err != nil {
		return nil, fmt.Errorf("ask EGS for its list: read the root CA: %v", err)
	}
	rootCAs := x509.NewCertPool()
	if !rootCAs.AppendCertsFromPEM(rootPEM) {
		return nil, fmt.Errorf("ask EGS for its list: %s holds no certificate", d.RootCAFile)
	}
	base, err := url.Parse(d.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("ask EGS for its list: %v", err)
	}
	timeout := time.Duration(d.TimeoutSeconds) * time.Second
	transport := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: timeout}).DialContext,
		TLSHandshakeTimeout: timeout,
		ReadBufferSize:      observability.ClientReadBufferBytes,
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			RootCAs:      rootCAs,
			ServerName:   d.ServerName,
			Certificates: []tls.Certificate{certificate},
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	var drawn [egscontract.NoncedTrustModelNonceBytes]byte
	if _, err := rand.Read(drawn[:]); err != nil {
		return nil, fmt.Errorf("ask EGS for its list: draw a nonce: %v", err)
	}
	nonce := base64.RawURLEncoding.EncodeToString(drawn[:])
	query := url.Values{egscontract.NoncedTrustModelNonceParameter: {nonce}}
	response, err := client.Get(base.ResolveReference(&url.URL{Path: egscontract.NoncedTrustModelPath, RawQuery: query.Encode()}).String())
	if err != nil {
		return nil, fmt.Errorf("ask EGS for its list: cannot reach EGS at %s://%s: %s", base.Scheme, base.Host, observability.ConnectionProblem(err, "EGS"))
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("ask EGS for its list: EGS does not serve GET %s (it answered 404); upgrade EGS to a build that serves it, then run the command again", egscontract.NoncedTrustModelPath)
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ask EGS for its list: EGS answered %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxTrustModelBytes+1))
	if err != nil {
		return nil, fmt.Errorf("ask EGS for its list: read the answer: %v", err)
	}
	if len(body) > maxTrustModelBytes {
		return nil, fmt.Errorf("ask EGS for its list: the answer is larger than %d bytes", maxTrustModelBytes)
	}
	var answer struct {
		TrustModel egscontract.NoncedTrustModel ` + "`" + `json:"trust_model"` + "`" + `
		Algorithm  string                       ` + "`" + `json:"algorithm"` + "`" + `
		KeyID      string                       ` + "`" + `json:"key_id"` + "`" + `
		Signature  string                       ` + "`" + `json:"signature"` + "`" + `
	}
	if err := decodeStrict(body, &answer); err != nil {
		return nil, fmt.Errorf("ask EGS for its list: decode the answer: %v", err)
	}
	if answer.TrustModel.Nonce != nonce {
		return nil, errors.New("ask EGS for its list: EGS answered another nonce")
	}
	if _, err := answer.TrustModel.CanonicalBytes(); err != nil {
		return nil, fmt.Errorf("ask EGS for its list: %v", err)
	}
	return answer.TrustModel.RuntimeTrust.Normalized().ArtifactPolicy.RevokedArtifacts, nil
}`

// TestLiteralFieldsShapes runs literalFields on small sources: it lists the
// fields set in each literal of the three types, in function literals too,
// and refuses a type built twice or with an unkeyed field. A field set after
// its literal is not its concern: the source pins see that.
func TestLiteralFieldsShapes(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       map[string][]string
		refused    string
	}{
		{"one literal of each type", `_ = &http.Client{Timeout: 1, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: nil, MinVersion: 1}}}`,
			map[string][]string{"http.Client": {"Timeout", "Transport"}, "http.Transport": {"TLSClientConfig"}, "tls.Config": {"MinVersion", "RootCAs"}}, ""},
		{"a literal in a function literal", `build := func() *tls.Config { return &tls.Config{ServerName: "egs"} }; _ = build()`,
			map[string][]string{"tls.Config": {"ServerName"}}, ""},
		{"a field set after its literal", `transport := &http.Transport{}; transport.Proxy = nil`,
			map[string][]string{"http.Transport": {}}, ""},
		{"a literal built twice", `_ = &tls.Config{}; _ = &tls.Config{}`, nil, "builds tls.Config twice"},
		{"an unkeyed field", `_ = http.Client{nil, nil, nil, 0}`, nil, "unkeyed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := literalFields("p.go", "package p\n\nfunc f() {\n\t"+tc.body+"\n}\n", "f")
			if tc.refused != "" {
				if err == nil || !strings.Contains(err.Error(), tc.refused) {
					t.Fatalf("literalFields: %v; want refused %q", err, tc.refused)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("literalFields = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

var clientLiterals = []string{"http.Client", "http.Transport", "tls.Config"}

// partKeys are the JSON keys of the two parts and of the objects that hold
// them.
var partKeys = map[string]bool{"verification": true, "provenance": true, "dependencies": true, "execution_governance": true}

// literalFieldsIn is literalFields on the Go file at rel, named from the
// repository root, and fails the test on its error.
func literalFieldsIn(t *testing.T, rel, fn string) map[string][]string {
	t.Helper()
	fields, err := literalFields(rel, testutil.Read(t, rel), fn)
	if err != nil {
		t.Fatal(err)
	}
	return fields
}

// literalFields returns, for the function named fn in source, the sorted
// field names set in each http.Client, http.Transport and tls.Config
// composite literal in it (function literals included). It refuses one of
// those types built twice, or with an unkeyed field, so that each type has
// one list to compare. It is not a guard: the source pins are.
func literalFields(name, source, fn string) (map[string][]string, error) {
	file, err := parser.ParseFile(token.NewFileSet(), name, source, 0)
	if err != nil {
		return nil, err
	}
	decl := findFunc(file, fn)
	if decl == nil {
		return nil, fmt.Errorf("%s has no function %s", name, fn)
	}
	fields := map[string][]string{}
	var refused error
	ast.Inspect(decl.Body, func(node ast.Node) bool {
		literal, ok := node.(*ast.CompositeLit)
		if !ok || refused != nil {
			return refused == nil
		}
		selector, ok := literal.Type.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, ok := selector.X.(*ast.Ident)
		if !ok || !slices.Contains(clientLiterals, pkg.Name+"."+selector.Sel.Name) {
			return true
		}
		typeName := pkg.Name + "." + selector.Sel.Name
		if _, seen := fields[typeName]; seen {
			refused = fmt.Errorf("%s builds %s twice in %s", fn, typeName, name)
			return false
		}
		names := []string{}
		for _, element := range literal.Elts {
			pair, ok := element.(*ast.KeyValueExpr)
			if !ok {
				refused = fmt.Errorf("%s builds %s in %s with an unkeyed field", fn, typeName, name)
				return false
			}
			names = append(names, pair.Key.(*ast.Ident).Name)
		}
		slices.Sort(names)
		fields[typeName] = names
		return true
	})
	return fields, refused
}

// TestFollowsEveryPlaceESReadsItsParts pins every place where code that
// imports ES's config package names verification.provenance or
// dependencies.execution_governance, and what it does there (partReadSites
// says exactly what is pinned). The command reads both parts as ES's loader
// does, checks them with their own Validate and builds its provenance key and
// EGS client as ES builds its own; a check made anywhere else would leave it
// accepting what ES refuses, as the copy of the checks did before this test
// (audits 01, 02 and 03 of #122, F4, A02-2 and A03-2). A change fails this
// test until the command does the same and the list here is updated. The one
// function ES gives part of a part that the command does not call itself,
// validateAgainstConfig, is pinned by its source (audit 03 of #122, O1).
func TestFollowsEveryPlaceESReadsItsParts(t *testing.T) {
	if got := funcSource(t, "es/config/workload_grants.go", "(WorkloadGrantsConfig).validateAgainstConfig"); got != wantValidateAgainstConfig {
		t.Fatalf("ES checks verification.provenance.key_id against its workload grants as\n%s\nif it now refuses a key ID that provenanceKey accepts, make the command refuse it too, then update wantValidateAgainstConfig", got)
	}
	want := []string{
		"es/admission/reliable_submit_operational_admission.go (*Service).confirmOperationalAdmission uses .egsClient in: s.egsClient",
		"es/admission/reliable_submit_operational_admission.go (*Service).confirmOperationalAdmission uses .egsClient in: s.egsClient.client",
		"es/admission/reliable_submit_operational_admission.go (*Service).operationalAdmissionContent uses .provenanceVerifier in: s.provenanceVerifier",
		"es/admission/reliable_submit_operational_admission.go (*Service).operationalAdmissionContent uses .provenanceVerifier in: s.provenanceVerifier",
		"es/admission/service.go (*Service).fetchVerifiedNoncedTrustModel uses .egsClient in: s.egsClient",
		"es/admission/service.go (*Service).fetchVerifiedNoncedTrustModel uses .egsClient in: s.egsClient.client",
		"es/admission/service.go (*Service).fetchVerifiedNoncedTrustModel uses .egsClient in: s.egsClient.client.Timeout",
		"es/admission/service.go (*Service).fetchVerifiedNoncedTrustModel uses .egsClient in: s.egsClient.getWithQuery(requestCtx, egscontract.NoncedTrustModelPath, url.Values{…})",
		"es/admission/service.go (*Service).prepareArtifactFromEvidenceRecord uses .provenanceVerifier in: s.provenanceVerifier.algorithm",
		"es/admission/service.go (*Service).prepareArtifactFromEvidenceRecord uses .provenanceVerifier in: s.provenanceVerifier.keyID",
		"es/admission/service.go (*Service).prepareArtifactFromEvidenceRecord uses .provenanceVerifier in: s.provenanceVerifier.publicKey",
		"es/admission/service.go NewService reads cfg.Dependencies.ExecutionGovernance in: egsClient, err := newDependencyClient(cfg.Dependencies.ExecutionGovernance, \"execution-governance\")",
		"es/admission/service.go NewService reads cfg.Verification.Provenance in: provenanceVerifier, err := newEd25519Verifier(cfg.Verification.Provenance)",
		"es/admission/service.go NewService uses egsClient in: Service{egsClient: egsClient}",
		"es/admission/service.go NewService uses provenanceVerifier in: Service{provenanceVerifier: provenanceVerifier}",
		// The files that ES holds to the parent-folder rule when it starts
		// (internal/pathtrust). An es.json that names a file the rule refuses
		// has no running ES, which checkInEffect reports. The command does not
		// repeat the rule: it judges by the user that runs it, and this
		// command runs as root, not as ES's user, so it would refuse folders
		// that ES accepts.
		"es/config/config.go (Config).TrustedPaths reads c.Dependencies.ExecutionGovernance in: paths := []pathtrust.Path{",
		"es/config/config.go (Config).TrustedPaths reads c.Dependencies.ExecutionGovernance in: paths := []pathtrust.Path{",
		"es/config/config.go (Config).TrustedPaths reads c.Dependencies.ExecutionGovernance in: paths := []pathtrust.Path{",
		"es/config/config.go (Config).TrustedPaths uses paths in: paths = append(paths, pathtrust.Path{Name: \"environment variable SSL_CERT_FILE\", Value: c.SystemCABundleFile})",
		"es/config/config.go (Config).TrustedPaths uses paths in: return append(paths,",
		"es/config/config.go (Config).TrustedPaths uses paths in: return paths",
		"es/config/config.go (Config).Validate reads c.Dependencies.ExecutionGovernance in: egsAndNomadTimeout := uint64(c.Dependencies.ExecutionGovernance.TimeoutSeconds) + uint64(c.Nomad.TimeoutSeconds)",
		"es/config/config.go (Config).Validate reads c.Dependencies.ExecutionGovernance in: err := c.Dependencies.ExecutionGovernance.validateFields(\"dependencies.execution_governance\")",
		"es/config/config.go (Config).Validate reads c.Dependencies.ExecutionGovernance in: err := c.Dependencies.ExecutionGovernance.validateTimeoutLimit(\"dependencies.execution_governance\")",
		// The limit on the EGS timeout plus nomad.timeout_seconds (SEC-1,
		// the revocation runbook's two-minute wait): an es.json above it has
		// no running ES, which checkInEffect reports. The command reads no
		// Nomad setting and asks EGS once, so the limit changes nothing it
		// reads.
		"es/config/config.go (Config).Validate reads c.Dependencies.ExecutionGovernance in: if c.Nomad.TimeoutSeconds > MaxEGSAndNomadTimeoutSeconds-c.Dependencies.ExecutionGovernance.TimeoutSeconds {",
		"es/config/config.go (Config).Validate reads c.Verification.Provenance in: err := c.AdmissionPolicy.WorkloadGrants.validateAgainstConfig(\"admission_policy.workload_grants\", c.Verification.Provenance.KeyID, c.Authorization.AllowedSPIFFEPathPrefixes)",
		"es/config/config.go (Config).Validate reads c.Verification.Provenance in: err := c.Verification.Provenance.Validate(\"verification.provenance\")",
		"es/config/config.go (Config).Validate uses egsAndNomadTimeout in: return fmt.Errorf(\"dependencies.execution_governance.timeout_seconds plus nomad.timeout_seconds is %d, above the limit of %d: lower one of them\", egsAndNomadTimeout, MaxEGSAndNomadTimeoutSeconds)",
		"es/config/config.go (package level) tags Dependencies DependenciesConfig `json:\"dependencies\"`",
		"es/config/config.go (package level) tags ExecutionGovernance DependencyConfig `json:\"execution_governance\"`",
		"es/config/config.go (package level) tags Provenance SignerVerifierConfig `json:\"provenance\"`",
		"es/config/config.go (package level) tags Verification VerificationConfig `json:\"verification\"`",
	}
	sources := esConfigImporterSources(t)
	for _, rel := range []string{"cmd/es/main.go", "es/admission/service.go", "es/app/app.go", "es/config/config.go"} {
		if _, ok := sources[rel]; !ok {
			t.Fatalf("control: the walk did not read %s", rel)
		}
	}
	got, err := partReadSites(sources)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ES names verification.provenance or dependencies.execution_governance, or uses what it builds from them, at\n%s\nwant\n%s\nmake the carry-over command read and check the part as each changed place does, then update this list", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// wantValidateAgainstConfig is WorkloadGrantsConfig.validateAgainstConfig
// without its comments.
const wantValidateAgainstConfig = `func (c WorkloadGrantsConfig) validateAgainstConfig(field string, provenanceKeyID string, allowedCallerPrefixes []string) error {
	provenanceKeyID = strings.TrimSpace(provenanceKeyID)
	for i, rule := range c.Rules {
		if rule.SignerKeyID != provenanceKeyID {
			return fmt.Errorf("%s.rules[%d].signer_key_id must be verification.provenance.key_id, the only key ES admits artifact evidence from", field, i)
		}
		caller, err := callerauth.ParseSPIFFEID(rule.CallerPrincipal)
		if err != nil || !callerallowlist.MatchesAny(caller, allowedCallerPrefixes) {
			return fmt.Errorf("%s.rules[%d].caller_principal must be a caller authorization.allowed_spiffe_path_prefixes admits", field, i)
		}
	}
	return nil
}`

// TestPartReadSiteShapes runs partReadSites on a small package shaped like
// ES's (a part read where a verifier is built, the verifier kept in a field
// and used elsewhere): each change partReadSites claims changes its list,
// and each change it does not claim is listed as leaving it the same
// (audits 02 and 03 of #122, A02-2 and A03-2).
func TestPartReadSiteShapes(t *testing.T) {
	const base = `package p

func NewService(cfg Config) (*Service, error) {
	verifier, err := newVerifier(cfg.Verification.Provenance)
	if err != nil {
		return nil, err
	}
	return &Service{verifier: verifier}, nil
}

func newVerifier(c SignerConfig) (*Verifier, error) {
	return &Verifier{keyID: c.KeyID}, nil
}

func (s *Service) check(record Record) bool {
	if s.verifier == nil {
		return false
	}
	verifier := s.verifier
	return record.KeyID == verifier.keyID
}
`
	wantBase := []string{
		"p/p.go (*Service).check uses .verifier in: s.verifier",
		"p/p.go (*Service).check uses .verifier in: s.verifier",
		"p/p.go NewService reads cfg.Verification.Provenance in: verifier, err := newVerifier(cfg.Verification.Provenance)",
		"p/p.go NewService uses verifier in: Service{verifier: verifier}",
	}
	got, err := partReadSites(map[string]string{"p/p.go": base})
	if err != nil || !slices.Equal(got, wantBase) {
		t.Fatalf("partReadSites on the base: %v\n%s", err, strings.Join(got, "\n"))
	}
	for _, tc := range []struct {
		name, old, new string
		claimed        bool
	}{
		{"a new read of a part", "\treturn &Service{verifier: verifier}, nil", "\t_ = cfg.Dependencies.ExecutionGovernance.BaseURL\n\treturn &Service{verifier: verifier}, nil", true},
		{"a part handed on whole", "\treturn &Service{verifier: verifier}, nil", "\tcheckAll(cfg.Verification)\n\treturn &Service{verifier: verifier}, nil", true},
		{"a local copy at a listed place", "\tverifier, err := newVerifier(cfg.Verification.Provenance)", "\tprovenance := cfg.Verification.Provenance\n\tverifier, err := newVerifier(provenance)", true},
		{"a check at a listed place", "newVerifier(cfg.Verification.Provenance)", "newVerifier(checked(cfg.Verification.Provenance))", true},
		{"a check on the built value", "\treturn &Service{verifier: verifier}, nil", "\tif verifier.keyID == \"\" {\n\t\treturn nil, nil\n\t}\n\treturn &Service{verifier: verifier}, nil", true},
		{"the built value kept in another field", "&Service{verifier: verifier}", "&Service{verifier: verifier, backup: verifier}", true},
		{"a new use of the field", "func (s *Service) check(", "func (s *Service) refuse() bool { return s.verifier == nil }\n\nfunc (s *Service) check(", true},
		{"another selector of the field", "verifier := s.verifier\n", "verifier := s.verifier.primary\n", true},
		{"the field handed on", "return record.KeyID == verifier.keyID", "return record.KeyID == verifier.keyID && verify(s.verifier)", true},
		{"a package-level read", "func newVerifier(", "var defaultKeyID = loaded.Verification.Provenance.KeyID\n\nfunc newVerifier(", true},
		{"a read through DecodePart", "\treturn &Service{verifier: verifier}, nil", "\t_, _ = config.DecodePart[config.SignerVerifierConfig](document, \"verification\", \"provenance\")\n\treturn &Service{verifier: verifier}, nil", true},
		{"a read through DecodePart with a path not written as keys", "\treturn &Service{verifier: verifier}, nil", "\t_, _ = DecodePart[SignerConfig](document, strings.Split(path, \".\")...)\n\treturn &Service{verifier: verifier}, nil", true},
		{"DecodePart taken as a value", "\treturn &Service{verifier: verifier}, nil", "\tdecode := config.DecodePart[config.DependencyConfig]\n\t_ = decode\n\treturn &Service{verifier: verifier}, nil", true},
		{"a part named by its key in a map", "\treturn &Service{verifier: verifier}, nil", "\t_ = document[\"execution_governance\"]\n\treturn &Service{verifier: verifier}, nil", true},
		{"a struct field tagged with a part's key", "func newVerifier(", "type signer struct {\n\tKey SignerConfig `json:\"provenance,omitempty\"`\n}\n\nfunc newVerifier(", true},
		{"not claimed: a check inside a function given the part", "\treturn &Verifier{keyID: c.KeyID}, nil", "\tif c.KeyID == \"\" {\n\t\treturn nil, nil\n\t}\n\treturn &Verifier{keyID: c.KeyID}, nil", false},
		{"not claimed: a change around a use of the field", "\tverifier := s.verifier\n", "\tif record.KeyID == \"\" {\n\t\treturn false\n\t}\n\tverifier := s.verifier\n", false},
		{"not claimed: a check on a local copy of the field", "return record.KeyID == verifier.keyID", "return verifier.keyID != \"\" && record.KeyID == verifier.keyID", false},
		{"not claimed: a key inside a longer text", "\treturn &Service{verifier: verifier}, nil", "\t_ = `{\"verification\":{\"provenance\":{}}}`\n\treturn &Service{verifier: verifier}, nil", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Count(base, tc.old) != 1 {
				t.Fatalf("control: %q occurs %d times", tc.old, strings.Count(base, tc.old))
			}
			changed, err := partReadSites(map[string]string{"p/p.go": strings.Replace(base, tc.old, tc.new, 1)})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(changed, wantBase) != tc.claimed {
				t.Fatalf("claimed %t, but partReadSites lists\n%s", tc.claimed, strings.Join(changed, "\n"))
			}
		})
	}
	// What a read through DecodePart assigns is followed as what a field
	// read assigns is: a new use of it changes the list.
	read := strings.Replace(base, "\treturn &Service{verifier: verifier}, nil", "\tpart, err := DecodePart[SignerConfig](document, path...)\n\treturn &Service{verifier: verifier}, nil", 1)
	used := strings.Replace(read, "&Service{verifier: verifier}", "&Service{verifier: verifier, keyID: part.KeyID}", 1)
	before, err := partReadSites(map[string]string{"p/p.go": read})
	if err != nil {
		t.Fatal(err)
	}
	after, err := partReadSites(map[string]string{"p/p.go": used})
	if err != nil || read == base || used == read || slices.Equal(before, after) {
		t.Fatalf("a use of what DecodePart read is not followed: %v\n%s", err, strings.Join(after, "\n"))
	}
}

// esConfigImporterSources returns, by path from the repository root, the
// non-test Go files of every package that imports ES's config package (ES's
// own packages, cmd/es and other tools), with es/config itself and without
// this command.
func esConfigImporterSources(t *testing.T) map[string]string {
	t.Helper()
	root := testutil.Path(".")
	byDir := map[string][]string{}
	importers := map[string]bool{"es/config": true}
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if name := entry.Name(); path != root && (strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		dir := filepath.ToSlash(filepath.Dir(rel))
		byDir[dir] = append(byDir[dir], rel)
		file, err := parser.ParseFile(token.NewFileSet(), rel, mustRead(t, path), parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			if spec.Path.Value == strconv.Quote("execution-substrate/es/config") {
				importers[dir] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	delete(importers, "scripts/internal/revocationcarryover")
	sources := map[string]string{}
	for dir := range importers {
		for _, rel := range byDir[dir] {
			sources[rel] = testutil.Read(t, rel)
		}
	}
	return sources
}

// partReadSites lists, sorted, for the Go files in sources (by path):
//   - each place that names one of the parts, or an object that holds one,
//     with the statement it is in, so that a local copy taken there or
//     another use of it in that statement changes the entry: a read of a
//     Provenance or ExecutionGovernance field, a Verification or Dependencies
//     value used whole, any mention of DecodePart (which names a part by its
//     keys), a string that is one of the four JSON keys (partKeys), and a
//     struct field whose json tag names one;
//   - each use, in the same function, of a variable that statement assigns
//     (other than err), such as the verifier or client built from the part,
//     with the statement it is in, or the field of the composite literal
//     that keeps it;
//   - each selector of such a field anywhere in the files of the same
//     package, with the selector chain or call it is in.
//
// It does not claim what happens inside a function given one of these values
// (newEd25519Verifier, newDependencyClient and validateAgainstConfig are
// pinned by their own source instead), a check on a local copy of such a
// field, a change around an entry that leaves its text the same, nor a key
// written inside a longer text: TestPartReadSiteShapes lists these.
func partReadSites(sources map[string]string) ([]string, error) {
	files := token.NewFileSet()
	parsed := map[string]*ast.File{}
	paths := slices.Sorted(maps.Keys(sources))
	for _, rel := range paths {
		file, err := parser.ParseFile(files, rel, sources[rel], 0)
		if err != nil {
			return nil, err
		}
		parsed[rel] = file
	}
	firstLine := func(node ast.Node) string {
		var text strings.Builder
		if err := format.Node(&text, files, node); err != nil {
			return fmt.Sprintf("<%v>", err)
		}
		line, _, _ := strings.Cut(text.String(), "\n")
		return strings.TrimSpace(line)
	}
	funcName := func(decl ast.Decl) string {
		if fn, ok := decl.(*ast.FuncDecl); ok {
			return funcDeclName(fn)
		}
		return "(package level)"
	}
	// walk calls visit with each node and the nodes around it, innermost last.
	walk := func(root ast.Node, visit func(node ast.Node, stack []ast.Node)) {
		var stack []ast.Node
		ast.Inspect(root, func(node ast.Node) bool {
			if node == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			visit(node, stack)
			stack = append(stack, node)
			return true
		})
	}
	innermostStmt := func(stack []ast.Node) ast.Stmt {
		for i := len(stack) - 1; i >= 0; i-- {
			if stmt, ok := stack[i].(ast.Stmt); ok {
				return stmt
			}
		}
		return nil
	}
	var records []string
	followed := map[string]map[string]bool{} // package directory -> field names
	follow := func(rel, field string) {
		dir := filepath.ToSlash(filepath.Dir(rel))
		if followed[dir] == nil {
			followed[dir] = map[string]bool{}
		}
		followed[dir][field] = true
	}
	for _, rel := range paths {
		for _, decl := range parsed[rel].Decls {
			name := funcName(decl)
			selected := map[ast.Expr]bool{}
			ast.Inspect(decl, func(node ast.Node) bool {
				if selector, ok := node.(*ast.SelectorExpr); ok {
					selected[selector.X] = true
				}
				return true
			})
			built := map[string]bool{}
			walk(decl, func(node ast.Node, stack []ast.Node) {
				verb, read := "reads", ""
				switch n := node.(type) {
				case *ast.SelectorExpr:
					switch n.Sel.Name {
					case "Provenance", "ExecutionGovernance":
						read = types.ExprString(n)
					case "Verification", "Dependencies":
						if !selected[n] {
							read = types.ExprString(n) + " (whole)"
						}
					}
				case *ast.Ident:
					// DecodePart names a part by its keys, which need not be
					// written where it is called (audit 03 of #122, A03-2).
					if declared, ok := stack[len(stack)-1].(*ast.FuncDecl); n.Name == "DecodePart" && !(ok && declared.Name == n) {
						read = "through DecodePart"
					}
				case *ast.BasicLit:
					text, err := strconv.Unquote(n.Value)
					if n.Kind != token.STRING || err != nil {
						return
					}
					if field, ok := stack[len(stack)-1].(*ast.Field); ok && field.Tag == n {
						if key, _, _ := strings.Cut(reflect.StructTag(text).Get("json"), ","); partKeys[key] {
							var names []string
							for _, ident := range field.Names {
								names = append(names, ident.Name)
							}
							verb, read = "tags", strings.Join(append(names, types.ExprString(field.Type), n.Value), " ")
						}
					} else if partKeys[text] {
						read = n.Value
					}
				}
				if read == "" {
					return
				}
				stmt := innermostStmt(stack)
				if stmt == nil {
					records = append(records, rel+" "+name+" "+verb+" "+read)
					return
				}
				records = append(records, rel+" "+name+" "+verb+" "+read+" in: "+firstLine(stmt))
				if assign, ok := stmt.(*ast.AssignStmt); ok {
					for _, target := range assign.Lhs {
						if ident, ok := target.(*ast.Ident); ok && ident.Name != "_" && ident.Name != "err" {
							built[ident.Name] = true
						}
					}
				}
				if pair, ok := stack[len(stack)-1].(*ast.KeyValueExpr); ok && ast.Node(pair.Value) == node {
					if key, ok := pair.Key.(*ast.Ident); ok {
						follow(rel, key.Name)
					}
				}
			})
			if len(built) == 0 {
				continue
			}
			walk(decl, func(node ast.Node, stack []ast.Node) {
				ident, ok := node.(*ast.Ident)
				if !ok || !built[ident.Name] || len(stack) == 0 {
					return
				}
				parent := stack[len(stack)-1]
				if assign, ok := parent.(*ast.AssignStmt); ok && slices.Contains(assign.Lhs, ast.Expr(ident)) {
					return // the statement that builds it
				}
				if pair, ok := parent.(*ast.KeyValueExpr); ok {
					if pair.Key == ast.Expr(ident) {
						return // a field named like it
					}
					if key, ok := pair.Key.(*ast.Ident); ok && len(stack) > 1 {
						if literal, ok := stack[len(stack)-2].(*ast.CompositeLit); ok {
							records = append(records, rel+" "+name+" uses "+ident.Name+" in: "+types.ExprString(literal.Type)+"{"+key.Name+": "+ident.Name+"}")
							follow(rel, key.Name)
							return
						}
					}
				}
				if selector, ok := parent.(*ast.SelectorExpr); ok && selector.Sel == ident {
					return // a field or method named like it
				}
				stmt := innermostStmt(stack)
				if stmt == nil {
					records = append(records, rel+" "+name+" uses "+ident.Name)
					return
				}
				records = append(records, rel+" "+name+" uses "+ident.Name+" in: "+firstLine(stmt))
			})
		}
	}
	for _, rel := range paths {
		fields := followed[filepath.ToSlash(filepath.Dir(rel))]
		if len(fields) == 0 {
			continue
		}
		for _, decl := range parsed[rel].Decls {
			name := funcName(decl)
			walk(decl, func(node ast.Node, stack []ast.Node) {
				selector, ok := node.(*ast.SelectorExpr)
				if !ok || !fields[selector.Sel.Name] {
					return
				}
				var chain ast.Node = selector
				for i := len(stack) - 1; i >= 0; i-- {
					if outer, ok := stack[i].(*ast.SelectorExpr); ok && outer.X == chain {
						chain = outer
						continue
					}
					if call, ok := stack[i].(*ast.CallExpr); ok && call.Fun == chain {
						chain = call
					}
					break
				}
				records = append(records, rel+" "+name+" uses ."+selector.Sel.Name+" in: "+types.ExprString(chain.(ast.Expr)))
			})
		}
	}
	slices.Sort(records)
	return records, nil
}

// TestBuildsItsVerifierAndReadsEGSsAnswerAsESDoes pins the two other places
// the command follows ES's code: ES's verifier is built from es/config's
// Ed25519Key, which provenanceKey also uses, with nothing changed on the
// way; and the command decodes EGS's v2 answer into the same fields as ES's
// signedNoncedTrustModelResponse (es/admission/service.go). A change on ES's
// side fails here until the command follows it.
func TestBuildsItsVerifierAndReadsEGSsAnswerAsESDoes(t *testing.T) {
	const esRel, commandRel = "es/admission/service.go", "scripts/internal/revocationcarryover/main.go"
	esFiles := token.NewFileSet()
	esFile, err := parser.ParseFile(esFiles, esRel, testutil.Read(t, esRel), 0)
	if err != nil {
		t.Fatal(err)
	}
	var verifierBody string
	var esAnswer *ast.StructType
	for _, decl := range esFile.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil && d.Name.Name == "newEd25519Verifier" {
				var text strings.Builder
				if err := format.Node(&text, esFiles, d); err != nil {
					t.Fatal(err)
				}
				verifierBody = text.String()
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				if typeSpec, ok := spec.(*ast.TypeSpec); ok && typeSpec.Name.Name == "signedNoncedTrustModelResponse" {
					esAnswer, _ = typeSpec.Type.(*ast.StructType)
				}
			}
		}
	}
	const wantVerifier = `func newEd25519Verifier(cfg esconfig.SignerVerifierConfig) (*ed25519Verifier, error) {
	keyID, publicKey, err := cfg.Ed25519Key()
	if err != nil {
		return nil, err
	}
	return &ed25519Verifier{
		algorithm: "ed25519",
		keyID:     keyID,
		publicKey: publicKey,
	}, nil
}`
	if verifierBody != wantVerifier {
		t.Fatalf("ES builds its verifiers as\n%s\nnot as provenanceKey does; make provenanceKey build its key the same way, then update this test", verifierBody)
	}

	commandFile, err := parser.ParseFile(token.NewFileSet(), commandRel, testutil.Read(t, commandRel), 0)
	if err != nil {
		t.Fatal(err)
	}
	var commandAnswer *ast.StructType
	ast.Inspect(commandFile, func(node ast.Node) bool {
		if fn, ok := node.(*ast.FuncDecl); ok && fn.Name.Name != "servedRevocations" {
			return false
		}
		if spec, ok := node.(*ast.ValueSpec); ok && len(spec.Names) == 1 && spec.Names[0].Name == "answer" {
			commandAnswer, _ = spec.Type.(*ast.StructType)
		}
		return true
	})
	if esAnswer == nil || commandAnswer == nil {
		t.Fatalf("found ES's signedNoncedTrustModelResponse: %t, the command's answer struct: %t", esAnswer != nil, commandAnswer != nil)
	}
	fields := func(st *ast.StructType) []string {
		var out []string
		for _, field := range st.Fields.List {
			for _, name := range field.Names {
				out = append(out, name.Name+" "+types.ExprString(field.Type)+" "+field.Tag.Value)
			}
		}
		return out
	}
	if !slices.Equal(fields(esAnswer), fields(commandAnswer)) {
		t.Fatalf("ES decodes EGS's answer into\n%s\nthe command into\n%s\ndecode the same fields in servedRevocations", strings.Join(fields(esAnswer), "\n"), strings.Join(fields(commandAnswer), "\n"))
	}
}

// TestReadsTheSamePartsAsESsLoader runs ES's own loader (esconfig.Load) and
// the command's reader on the same es.json and requires the same EGS
// settings, and the same provenance key ID and key ES verifies with. The values carry white space
// that ES's checks and ES's verifier trim, as a hand-edited es.json can.
func TestReadsTheSamePartsAsESsLoader(t *testing.T) {
	f := newFixture(t)
	for name, change := range map[string]func(doc map[string]any){
		"es.json as the fixture writes it": func(map[string]any) {},
		"values with white space ES trims": func(doc map[string]any) {
			provenance := doc["verification"].(map[string]any)["provenance"].(map[string]any)
			provenance["algorithm"], provenance["key_id"] = " ed25519\t", " "+f.keyID+" "
			provenance["public_key_hex"] = " " + f.keyHex + "\n"
			egs := doc["dependencies"].(map[string]any)["execution_governance"].(map[string]any)
			egs["server_name"] = egs["server_name"].(string) + " "
		},
	} {
		t.Run(name, func(t *testing.T) {
			f.writeESConfig(f.esPath, f.keyID, f.keyHex)
			var doc map[string]any
			if err := json.Unmarshal(mustRead(t, f.esPath), &doc); err != nil {
				t.Fatal(err)
			}
			change(doc)
			writeJSON(t, f.esPath, doc)
			cfg, err := esconfig.Load(f.esPath)
			if err != nil {
				t.Fatalf("ES's loader refuses the fixture's es.json: %v", err)
			}
			key, egs, err := loadHostESConfig(f.esPath)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(egs, cfg.Dependencies.ExecutionGovernance) {
				t.Fatalf("the command reads dependencies.execution_governance as %+v, ES as %+v", egs, cfg.Dependencies.ExecutionGovernance)
			}
			esKeyID, esKey, err := cfg.Verification.Provenance.Ed25519Key()
			if err != nil {
				t.Fatal(err)
			}
			if key.keyID != esKeyID || !key.publicKey.Equal(esKey) || key.algorithm != "ed25519" {
				t.Fatalf("the command verifies with key %q %x, ES with %q %x", key.keyID, []byte(key.publicKey), esKeyID, []byte(esKey))
			}
			if key.keyID != f.keyID || fmt.Sprintf("%x", []byte(key.publicKey)) != f.keyHex {
				t.Fatalf("provenance key %q %x, want %q %s", key.keyID, []byte(key.publicKey), f.keyID, f.keyHex)
			}
		})
	}
}

// TestReadsItsPartsOfAnESConfigTodaysLoaderRefuses: a signing key backup's
// es.json is the file of an earlier ES, and before the ES upgrade and after
// an ES rollback the host's es.json is the file of another ES than the one
// the command is built from. Today's loader refuses such a file for a field
// another ES required or no longer knows (here an unknown key, and a
// required http setting missing); the command still reads the two parts it
// uses, which mean the same to both, and checks them as ES does.
func TestReadsItsPartsOfAnESConfigTodaysLoaderRefuses(t *testing.T) {
	another := func(path string) {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal(mustRead(t, path), &doc); err != nil {
			t.Fatal(err)
		}
		doc["a_key_another_es_knows"] = true
		delete(doc["http"].(map[string]any), "bind_address")
		writeJSON(t, path, doc)
		if _, err := esconfig.Load(path); err == nil {
			t.Fatalf("control: today's ES loader accepts %s", path)
		}
	}
	f := newFixture(t)
	f.revoke(carriedOverRevocations...)
	another(f.esPath)
	if code, out, errOut := f.run(); code != 0 || errOut != "" {
		t.Fatalf("host es.json of another ES: exit %d, stderr %q:\n%s", code, errOut, out)
	}

	// The backup's record is checked with the backup's key: a backup whose
	// es.json today's loader refuses is still read, and its key is checked
	// as ES checks one.
	f = newFixture(t)
	backup := retireIndexIntoBackup(t, f)
	another(filepath.Join(backup, backupESConfigName))
	f.revoke(operatorV1Digest, operatorV2Digest)
	if code, out, errOut := f.run(); code != 0 || !strings.Contains(out, "carried over: "+operatorV1Digest+" -> "+operatorV2Digest) {
		t.Fatalf("backup es.json of another ES: exit %d, stderr %q:\n%s", code, errOut, out)
	}
}

// TestRefusesWhatESsLoaderRefusesInItsParts runs ES's own loader
// (esconfig.Load, which ES runs when it starts) and the command's readers on
// the same es.json texts, each the fixture's es.json with one change. A
// change inside the two parts, or on the keys that lead to them, must be
// refused by both, with ES's own message; a change elsewhere is refused by
// today's loader only, since a backup's es.json and the host's in the runs
// before the ES upgrade and after an ES rollback belong to another ES. The
// host's es.json is read for both parts and a backup's for its provenance
// key only, so a change to the EGS settings is one elsewhere for a backup.
func TestRefusesWhatESsLoaderRefusesInItsParts(t *testing.T) {
	f := newFixture(t)
	f.writeESConfig(f.esPath, f.keyID, f.keyHex)
	base := strings.TrimSuffix(string(mustRead(t, f.esPath)), "\n")
	provenance := `"provenance":{"algorithm":"ed25519","key_id":"` + f.keyID + `","public_key_hex":"` + f.keyHex + `"}`
	egsStart := `"execution_governance":{"base_url":"`
	egsObject := regexp.MustCompile(`"execution_governance":\{[^{}]*\}`).FindString(base)
	for _, control := range []string{provenance, provenance + ",", egsStart, "," + egsObject, `"dependencies":{`, `"verification":{`, `"trust_model":{`, `"artifact_registry":{`} {
		if strings.Count(base, control) != 1 {
			t.Fatalf("control: the fixture's es.json holds %q %d times", control, strings.Count(base, control))
		}
	}
	replace := func(old, new string) func(string) string {
		return func(doc string) string { return strings.Replace(doc, old, new, 1) }
	}
	inProvenance := func(old, new string) func(string) string {
		return replace(provenance, strings.Replace(provenance, old, new, 1))
	}
	// moved takes a part out of its own place and puts it in front of the
	// text at, so that it is absent at its own path.
	moved := func(part, at, put string) func(string) string {
		return func(doc string) string {
			if part == provenance {
				doc = strings.Replace(doc, provenance+",", ``, 1)
			} else {
				doc = strings.Replace(doc, ","+egsObject, ``, 1)
			}
			return strings.Replace(doc, at, put, 1)
		}
	}
	// asText returns a value's JSON as a string, and reshaped applies change
	// to the decoded document and encodes it again.
	asText := func(value any) any {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	reshaped := func(change func(doc map[string]any)) func(string) string {
		return func(text string) string {
			var doc map[string]any
			if err := json.Unmarshal([]byte(text), &doc); err != nil {
				t.Fatal(err)
			}
			change(doc)
			return asText(doc).(string)
		}
	}
	object := func(doc map[string]any, key string) map[string]any { return doc[key].(map[string]any) }
	// knownWith makes the provenance key a known key and changes old to new
	// in the same part.
	knownWith := func(old, new string) func(string) string {
		return replace(provenance, strings.Replace(strings.Replace(provenance, f.keyHex, knownAGSKeyHex, 1), old, new, 1))
	}
	unchanged := filepath.Join(t.TempDir(), "es.json")
	writeFile(t, unchanged, []byte(reshaped(func(map[string]any) {})(base)+"\n"))
	if _, err := esconfig.Load(unchanged); err != nil {
		t.Fatalf("control: the fixture's es.json, decoded and encoded again: %v", err)
	}
	if _, _, err := loadHostESConfig(unchanged); err != nil {
		t.Fatalf("control: the fixture's es.json, decoded and encoded again: %v", err)
	}
	kelvin, longS := string(rune(0x212a)), string(rune(0x17f))
	type part int
	const (
		provenancePartOnly part = iota // refused by both, for the host and a backup
		anyoneCanSign                  // refused by both; a backup's refusal names the backup and says to move it out (RT122-1)
		egsPartOnly                    // refused by both for the host; elsewhere for a backup
		elsewhere                      // refused by today's loader only
		accepted                       // accepted by both
	)
	cases := []struct {
		name        string
		change      func(string) string
		where       part
		sameMessage bool
	}{
		// Keys on the way to a part and inside it (audit 01 of #122, F1).
		{"verification.Provenance", replace(`"provenance":{`, `"Provenance":{`), provenancePartOnly, true},
		{"Verification at the top level", replace(`"verification":{`, `"Verification":{`), provenancePartOnly, true},
		{"Dependencies at the top level", replace(`"dependencies":{`, `"Dependencies":{`), egsPartOnly, true},
		{"dependencies.Execution_Governance", replace(egsStart, `"Execution_Governance":{"base_url":"`), egsPartOnly, true},
		{"dependencieſ, with a long s", replace(`"dependencies":{`, `"dependencie`+longS+`":{`), egsPartOnly, true},
		{"provenance.PUBLIC_KEY_HEX", inProvenance(`"public_key_hex"`, `"PUBLIC_KEY_HEX"`), provenancePartOnly, true},
		{"provenance key_id with a Kelvin sign", inProvenance(`"key_id"`, `"`+kelvin+`ey_id"`), provenancePartOnly, true},
		{"execution_governance.Base_URL", replace(egsStart, `"execution_governance":{"Base_URL":"`), egsPartOnly, true},
		{"provenance twice, the first a known key", replace(`"verification":{`, `"verification":{"provenance":{"algorithm":"ed25519","key_id":"`+f.keyID+`","public_key_hex":"`+knownAGSKeyHex+`"},`), provenancePartOnly, true},
		{"execution_governance twice, the first where nothing listens", replace(`"dependencies":{`, `"dependencies":{"execution_governance":{"base_url":"https://127.0.0.1:1"},`), egsPartOnly, true},
		{"verification twice", replace(`"verification":{`, `"verification":{},"verification":{`), provenancePartOnly, true},
		{"dependencies twice", replace(`"dependencies":{`, `"dependencies":{},"dependencies":{`), egsPartOnly, true},
		{"key_id twice in provenance", inProvenance(`"key_id":`, `"key_id":"another","key_id":`), provenancePartOnly, true},
		{"an unknown field in provenance", inProvenance(`"algorithm"`, `"extra":true,"algorithm"`), provenancePartOnly, true},
		{"an unknown field in execution_governance", replace(egsStart, `"execution_governance":{"extra":true,"base_url":"`), egsPartOnly, true},
		{"provenance not an object", replace(provenance, `"provenance":5`), provenancePartOnly, false},
		{"verification not an object", replace(`"verification":{`, `"verification":5,"zz":{`), provenancePartOnly, false},
		{"provenance null", replace(provenance, `"provenance":null`), provenancePartOnly, true},
		// Not an object, though it holds the object: an array of one, or a
		// string holding its JSON (audit 03 of #122, A03-3).
		{"es.json an array of one object", func(doc string) string { return "[" + doc + "]" }, provenancePartOnly, false},
		{"es.json a string holding its JSON", func(doc string) string { return asText(doc).(string) }, provenancePartOnly, false},
		{"verification an array of one object", reshaped(func(doc map[string]any) { doc["verification"] = []any{doc["verification"]} }), provenancePartOnly, false},
		{"verification a string holding its JSON", reshaped(func(doc map[string]any) { doc["verification"] = asText(doc["verification"]) }), provenancePartOnly, false},
		{"provenance an array of one object", reshaped(func(doc map[string]any) {
			object(doc, "verification")["provenance"] = []any{object(doc, "verification")["provenance"]}
		}), provenancePartOnly, false},
		{"provenance a string holding its JSON", reshaped(func(doc map[string]any) {
			object(doc, "verification")["provenance"] = asText(object(doc, "verification")["provenance"])
		}), provenancePartOnly, false},
		{"dependencies an array of one object", reshaped(func(doc map[string]any) { doc["dependencies"] = []any{doc["dependencies"]} }), egsPartOnly, false},
		{"dependencies a string holding its JSON", reshaped(func(doc map[string]any) { doc["dependencies"] = asText(doc["dependencies"]) }), egsPartOnly, false},
		{"execution_governance an array of one object", reshaped(func(doc map[string]any) {
			object(doc, "dependencies")["execution_governance"] = []any{object(doc, "dependencies")["execution_governance"]}
		}), egsPartOnly, false},
		{"execution_governance a string holding its JSON", reshaped(func(doc map[string]any) {
			object(doc, "dependencies")["execution_governance"] = asText(object(doc, "dependencies")["execution_governance"])
		}), egsPartOnly, false},
		// A part at another nesting level, absent at its own path, is not
		// read (audit 02 of #122, A02-3).
		{"provenance at the top level, verification renamed", moved(provenance, `"verification":{`, provenance+`,"verification_moved":{`), provenancePartOnly, false},
		{"provenance at the top level beside verification", moved(provenance, `"verification":{`, provenance+`,"verification":{`), provenancePartOnly, false},
		{"provenance in dependencies", moved(provenance, `"dependencies":{`, `"dependencies":{`+provenance+`,`), provenancePartOnly, false},
		{"provenance one level down in trust_model", moved(provenance, `"trust_model":{`, `"trust_model":{`+provenance+`,`), provenancePartOnly, false},
		{"execution_governance at the top level, dependencies renamed", moved(egsObject, `"dependencies":{`, egsObject+`,"dependencies_moved":{`), egsPartOnly, false},
		{"execution_governance in verification", moved(egsObject, `"verification":{`, `"verification":{`+egsObject+`,`), egsPartOnly, false},
		{"execution_governance one level down in artifact_registry", moved(egsObject, `"artifact_registry":{`, `"artifact_registry":{`+egsObject+`,`), egsPartOnly, false},
		{"no provenance", replace(provenance+",", ``), provenancePartOnly, true},
		{"a timeout given as text", func(doc string) string {
			return regexp.MustCompile(`("execution_governance":\{[^}]*"timeout_seconds":)(\d+)`).ReplaceAllString(doc, `$1"$2"`)
		}, egsPartOnly, false},
		// Values inside a part.
		// A key anyone can sign with: a backup's refusal says what to do with
		// the backup, whatever else ES refuses in it (RT122-1).
		{"a known provenance key", inProvenance(f.keyHex, knownAGSKeyHex), anyoneCanSign, true},
		{"a known provenance key in upper case", inProvenance(f.keyHex, strings.ToUpper(knownAGSKeyHex)), anyoneCanSign, true},
		{"a known provenance key with algorithm Ed25519", knownWith(`"ed25519"`, `"Ed25519"`), anyoneCanSign, true},
		{"a known provenance key with a blank key ID", knownWith(`"key_id":"`+f.keyID+`"`, `"key_id":" "`), anyoneCanSign, true},
		{"a small-order provenance key", inProvenance(f.keyHex, strings.Repeat("00", 32)), anyoneCanSign, true},
		{"a 31-byte provenance key", inProvenance(f.keyHex, f.keyHex[:62]), provenancePartOnly, true},
		{"provenance algorithm Ed25519", inProvenance(`"ed25519"`, `"Ed25519"`), provenancePartOnly, true},
		{"a blank provenance key ID", inProvenance(`"key_id":"`+f.keyID+`"`, `"key_id":" "`), provenancePartOnly, true},
		{"an http EGS URL", replace(egsStart+`https://`, egsStart+`http://`), egsPartOnly, true},
		{"an EGS timeout of 0", func(doc string) string {
			return regexp.MustCompile(`("execution_governance":\{[^}]*"timeout_seconds":)\d+`).ReplaceAllString(doc, `${1}0`)
		}, egsPartOnly, true},
		// Elsewhere: today's loader refuses, the command reads its parts.
		{"an unknown top-level key", replace(`"dependencies":{`, `"a_key_another_es_knows":true,"dependencies":{`), elsewhere, false},
		{"HTTP at the top level", replace(`"http":{`, `"HTTP":{`), elsewhere, false},
		{"http twice", replace(`"http":{`, `"http":{},"http":{`), elsewhere, false},
		{"no http.bind_address", replace(`"bind_address":"127.0.0.1",`, ``), elsewhere, false},
		{"artifact_registry twice", replace(`"dependencies":{`, `"dependencies":{"artifact_registry":{},`), elsewhere, false},
		{"verification.Trust_Model", replace(`"trust_model":{`, `"Trust_Model":{`), elsewhere, false},
		{"an unknown field in trust_model", replace(`"trust_model":{`, `"trust_model":{"extra":true,`), elsewhere, false},
		// Accepted: a key that decodes to ES's exact spelling.
		{"provenance spelled with an escape", replace(`"provenance":{`, `"\u0070rovenance":{`), accepted, false},
		{"execution_governance spelled with an escape", replace(egsStart, `"\u0065xecution_governance":{"base_url":"`), accepted, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := tc.change(base)
			if doc == base {
				t.Fatal("control: the change did not apply")
			}
			path := filepath.Join(t.TempDir(), "es.json")
			writeFile(t, path, []byte(doc+"\n"))
			_, loadErr := esconfig.Load(path)
			if (loadErr == nil) != (tc.where == accepted) {
				t.Fatalf("control: ES's loader: %v", loadErr)
			}
			_, _, hostErr := loadHostESConfig(path)
			_, backupErr := loadProvenanceKey(path)
			for _, read := range []struct {
				name    string
				err     error
				refused bool
			}{
				{"the host's es.json", hostErr, tc.where == provenancePartOnly || tc.where == anyoneCanSign || tc.where == egsPartOnly},
				{"a backup's es.json", backupErr, tc.where == provenancePartOnly || tc.where == anyoneCanSign},
			} {
				if (read.err != nil) != read.refused {
					t.Errorf("%s: the command's reader: %v; ES's loader: %v", read.name, read.err, loadErr)
					continue
				}
				if read.refused && tc.where == anyoneCanSign && read.name == "a backup's es.json" {
					folder := filepath.Dir(path)
					if want := "signing key backup " + folder + ": its es.json trusts a key anyone can sign with, so no record in it can be checked; move that folder out of " + filepath.Dir(folder) + " and run this again"; read.err.Error() != want {
						t.Errorf("%s: the command refuses with %q, want %q", read.name, read.err, want)
					}
					continue
				}
				if read.refused && tc.sameMessage && read.err.Error() != path+": "+loadErr.Error() {
					t.Errorf("%s: the command refuses with %q, ES with %q", read.name, read.err, loadErr)
				}
			}
		})
	}
}

// TestReadsOnlyTheProvenanceKeyOfABackup: the command reads a signing key
// backup's es.json for the key that sealed the backup's records and nothing
// else, so a backup whose es.json has no EGS settings, or EGS settings ES
// would refuse, still carries its records over (audit 01 of #122, F3).
func TestReadsOnlyTheProvenanceKeyOfABackup(t *testing.T) {
	for name, change := range map[string]func(doc map[string]any){
		"no dependencies": func(doc map[string]any) { delete(doc, "dependencies") },
		"no EGS settings": func(doc map[string]any) {
			delete(doc["dependencies"].(map[string]any), "execution_governance")
		},
		"EGS settings a key rule refuses": func(doc map[string]any) {
			egs := doc["dependencies"].(map[string]any)["execution_governance"].(map[string]any)
			egs["Timeout_Seconds"] = 0
		},
		"EGS settings Validate refuses": func(doc map[string]any) {
			egs := doc["dependencies"].(map[string]any)["execution_governance"].(map[string]any)
			egs["base_url"] = "http://egs.internal"
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			backup := retireIndexIntoBackup(t, f)
			path := filepath.Join(backup, backupESConfigName)
			var doc map[string]any
			if err := json.Unmarshal(mustRead(t, path), &doc); err != nil {
				t.Fatal(err)
			}
			change(doc)
			writeJSON(t, path, doc)
			if _, _, err := loadHostESConfig(path); err == nil {
				t.Fatal("control: the backup's es.json would pass as a host's")
			}
			f.revoke(operatorV1Digest, operatorV2Digest)
			if code, out, errOut := f.run(); code != 0 || !strings.Contains(out, "carried over: "+operatorV1Digest+" -> "+operatorV2Digest) {
				t.Fatalf("exit %d, stderr %q:\n%s", code, errOut, out)
			}
		})
	}
}

// retireIndexIntoBackup is a signing key rotation's step 5 on the fixture:
// it moves ARS's index into a backup folder with the es.json that names the
// key that sealed its records, and leaves an empty index and an es.json
// with a new key in place. It returns the backup folder.
func retireIndexIntoBackup(t *testing.T, f *fixture) string {
	t.Helper()
	backup := filepath.Join(f.backups, "20261201T120000Z-ags-rotated")
	writeFile(t, filepath.Join(backup, backupIndexName), mustRead(t, f.indexPath))
	f.writeESConfig(filepath.Join(backup, backupESConfigName), f.keyID, f.keyHex)
	writeFile(t, f.indexPath, []byte("{}\n"))
	f.writeESConfig(f.esPath, "ags-rotated", otherVerificationKeyHex)
	return backup
}

// TestReadsEGSsListExactlyWhenESDoes starts ES itself (es/app, from the
// host's es.json, with ES's own loader and EGS client) and runs the command
// on the same es.json against the same EGS, for each way the two clients
// could part: the settings in es.json, where and how EGS answers, and what
// it answers. ES does not start without fetching and accepting EGS's list
// (es/admission/service.go, Initialize), so ES started exactly when it read
// the list. The command must read the list in exactly the same cases: where
// it read a list ES cannot, it could report as in effect a list ES never
// held; where ES reads one the command cannot, it stops (exit 2) on a host
// that is fine.
func TestReadsEGSsListExactlyWhenESDoes(t *testing.T) {
	type egsCase struct {
		name   string
		change func(f *fixture)
		reads  bool
	}
	setEGS := func(key string, value any) func(f *fixture) {
		return func(f *fixture) { f.changeESConfig(func(egs map[string]any) { egs[key] = value }) }
	}
	// signed is the running EGS's own answer to a request, signed for that
	// request's nonce: a v2 answer cannot be replayed under another nonce, so
	// each stand-in asks EGS again for each request it answers.
	type signed func(r *http.Request) []byte
	// standIn answers EGS's address with handler, beside the running EGS, and
	// points es.json at it with the given timeout.
	standIn := func(timeoutSeconds int, handler func(f *fixture, answer signed) http.HandlerFunc) func(f *fixture) {
		return func(f *fixture) {
			answer := func(r *http.Request) []byte {
				return f.signedEGSAnswer(r.URL.Query().Get(egscontract.NoncedTrustModelNonceParameter))
			}
			url := f.serveBesideEGS(handler(f, answer), tls.VersionTLS12, 0)
			f.changeESConfig(func(egs map[string]any) { egs["base_url"], egs["timeout_seconds"] = url, timeoutSeconds })
		}
	}
	// speaking answers with EGS's own signed answer over only the TLS
	// versions from minVersion to maxVersion.
	speaking := func(minVersion, maxVersion uint16) func(f *fixture) {
		return func(f *fixture) {
			url := f.serveBesideEGS(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(f.signedEGSAnswer(r.URL.Query().Get(egscontract.NoncedTrustModelNonceParameter)))
			}, minVersion, maxVersion)
			f.changeESConfig(func(egs map[string]any) { egs["base_url"] = url })
		}
	}
	serve := func(answer signed, contentLength bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != egscontract.NoncedTrustModelPath {
				http.NotFound(w, r)
				return
			}
			body := answer(r)
			w.Header().Set("Content-Type", "application/json")
			if contentLength {
				w.Header().Set("Content-Length", strconv.Itoa(len(body)))
				_, _ = w.Write(body)
				return
			}
			// A flush before the rest sends the answer chunked, with no length.
			_, _ = w.Write(body[:1])
			w.(http.Flusher).Flush()
			_, _ = w.Write(body[1:])
		}
	}
	padded := func(answer signed, size int) signed {
		return func(r *http.Request) []byte {
			body := answer(r)
			return append(body, strings.Repeat(" ", size-len(body))...)
		}
	}
	slow := func(delay time.Duration) func(f *fixture, answer signed) http.HandlerFunc {
		return func(f *fixture, answer signed) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				time.Sleep(delay)
				serve(answer, true)(w, r)
			}
		}
	}
	cases := []egsCase{
		{"es.json as the host has it", func(*fixture) {}, true},
		{"a base URL with a path", func(f *fixture) { setEGS("base_url", "https://"+f.egs.Addr()+"/egs/v9/")(f) }, true},
		{"a base URL with a query", func(f *fixture) { setEGS("base_url", "https://"+f.egs.Addr()+"/?route=elsewhere")(f) }, true},
		{"a base URL with a dot path", func(f *fixture) { setEGS("base_url", "https://"+f.egs.Addr()+"/a/../b/")(f) }, true},
		{"an http base URL", func(f *fixture) { setEGS("base_url", "http://"+f.egs.Addr())(f) }, false},
		{"a base URL where nothing listens", setEGS("base_url", "https://127.0.0.1:1"), false},
		{"a server name EGS's certificate does not hold", setEGS("server_name", "server.artifact-registry.internal"), false},
		{"a server name with white space", func(f *fixture) { setEGS("server_name", egsServerName+" ")(f) }, false},
		{"a root CA that did not issue EGS's certificate", func(f *fixture) { setEGS("root_ca_file", f.pki.otherCAPath)(f) }, false},
		{"a root CA file without a certificate", func(f *fixture) { setEGS("root_ca_file", f.pki.esKeyPath)(f) }, false},
		{"the client certificate of a caller EGS refuses", func(f *fixture) {
			f.changeESConfig(func(egs map[string]any) {
				egs["client_cert_file"], egs["client_key_file"] = f.pki.otherCertPath, f.pki.otherKeyPath
			})
		}, false},
		{"a client key that is not the certificate's", func(f *fixture) { setEGS("client_key_file", f.pki.otherKeyPath)(f) }, false},
		{"no client key file", func(f *fixture) { setEGS("client_key_file", filepath.Join(f.dir, "missing-key.pem"))(f) }, false},
		{"a timeout of 0", setEGS("timeout_seconds", 0), false},
		{"an EGS that speaks only TLS 1.2", speaking(tls.VersionTLS12, tls.VersionTLS12), true},
		{"an EGS that speaks only TLS 1.1", speaking(tls.VersionTLS10, tls.VersionTLS11), false},
		{"an answer within the timeout", standIn(4, slow(2500*time.Millisecond)), true},
		{"an answer slower than the timeout", standIn(1, slow(1500*time.Millisecond)), false},
		{"an EGS that takes connections and says nothing", (*fixture).pointAtASilentEGS, false},
		{"a redirect to EGS", standIn(5, func(f *fixture, _ signed) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "https://"+f.egs.Addr()+egscontract.NoncedTrustModelPath+"?"+r.URL.RawQuery, http.StatusTemporaryRedirect)
			}
		}), false},
		{"an answer with another status", standIn(5, func(f *fixture, answer signed) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				body := answer(r)
				w.WriteHeader(http.StatusNonAuthoritativeInfo)
				_, _ = w.Write(body)
			}
		}), false},
		{"an answer of exactly 256 KiB", standIn(5, func(f *fixture, answer signed) http.HandlerFunc {
			return serve(padded(answer, maxTrustModelBytes), true)
		}), true},
		{"an answer of exactly 256 KiB, chunked", standIn(5, func(f *fixture, answer signed) http.HandlerFunc {
			return serve(padded(answer, maxTrustModelBytes), false)
		}), true},
		{"an answer one byte over 256 KiB", standIn(5, func(f *fixture, answer signed) http.HandlerFunc {
			return serve(padded(answer, maxTrustModelBytes+1), true)
		}), false},
		{"an answer one byte over 256 KiB, chunked", standIn(5, func(f *fixture, answer signed) http.HandlerFunc {
			return serve(padded(answer, maxTrustModelBytes+1), false)
		}), false},
		{"an answer with a field ES does not read", standIn(5, func(f *fixture, answer signed) http.HandlerFunc {
			return serve(func(r *http.Request) []byte { return append([]byte(`{"revoked_artifacts":[],`), answer(r)[1:]...) }, true)
		}), false},
		{"an answer with trailing data", standIn(5, func(f *fixture, answer signed) http.HandlerFunc {
			return serve(func(r *http.Request) []byte { return append(answer(r), []byte("{}")...) }, true)
		}), false},
		// EGS's own signed answer, to a nonce the request did not send.
		{"an answer to another nonce", standIn(5, func(f *fixture, _ signed) http.HandlerFunc {
			return serve(func(*http.Request) []byte { return f.signedEGSAnswer(strings.Repeat("A", 43)) }, true)
		}), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.revoke(carriedOverRevocations...)
			tc.change(f)
			esErr := esStartsFrom(t, f.esPath)
			code, out, errOut := f.run()
			t.Logf("ES: %v; the command: exit %d, stderr %q", esErr, code, errOut)
			commandReads := code != 2
			if commandReads && errOut != "" || !commandReads && !strings.HasPrefix(errOut, "revocationcarryover: ") {
				t.Fatalf("exit %d with stderr %q", code, errOut)
			}
			if esReads := esErr == nil; esReads != tc.reads || commandReads != tc.reads {
				t.Fatalf("ES read EGS's list: %v (%v); the command: %v (exit %d, stderr %q); want both %v\n%s", esReads, esErr, commandReads, code, errOut, tc.reads, out)
			}
			if commandReads && code != 0 {
				t.Fatalf("the command read EGS's list but exits %d:\n%s", code, out)
			}
		})
	}
}

// pointAtASilentEGS points es.json at an address that takes connections and
// says nothing, with a timeout of 1 second. When the test ends, both ES and
// the command must have asked there, and none of their connections may have
// stayed: net/http goes on making a connection after the request that wanted
// it has ended.
func (f *fixture) pointAtASilentEGS() {
	f.t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.t.Fatal(err)
	}
	stayed := make(chan error)
	go func() {
		defer close(stayed)
		var connections sync.WaitGroup
		defer connections.Wait()
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Go(func() {
				defer connection.Close()
				_ = connection.SetReadDeadline(time.Now().Add(10 * time.Second))
				_, err := io.Copy(io.Discard, connection)
				stayed <- err
			})
		}
	}()
	f.t.Cleanup(func() {
		_ = listener.Close()
		count := 0
		for err := range stayed {
			count++
			if err != nil {
				f.t.Errorf("a connection was still there after 10 seconds, with a timeout of 1: %v", err)
			}
		}
		if count < 2 {
			f.t.Errorf("%d connections, want one of ES and one of the command", count)
		}
	})
	f.changeESConfig(func(egs map[string]any) {
		egs["base_url"], egs["timeout_seconds"] = "https://"+listener.Addr().String(), 1
	})
}

// esStartsFrom starts ES in-process from the es.json at path, as es.service
// does on the host: ES's own loader (esconfig.Load), its app, its EGS
// client. It returns nil when ES started, which it does only once it has
// fetched and accepted EGS's list, and otherwise why it did not. A failure
// after ES accepted the list (its own listener) fails the test.
func esStartsFrom(t *testing.T, path string) error {
	t.Helper()
	cfg, err := esconfig.Load(path)
	if err != nil {
		return fmt.Errorf("es.json refused: %w", err)
	}
	// Each start is that of a new host: a new installation database whose
	// trust floor is 0.
	if cfg.State.Dir == "" {
		cfg.State.Dir = newESStateFolder(t)
	}
	app, err := esapp.New(cfg)
	if err != nil {
		return fmt.Errorf("ES not built: %w", err)
	}
	defer app.Close()
	if _, err := app.Start(context.Background()); err != nil {
		if strings.Contains(err.Error(), "listen") || strings.Contains(err.Error(), "tls key pair") {
			t.Fatalf("ES did not start after it read EGS's list: %v", err)
		}
		return fmt.Errorf("ES did not start: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := app.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	return nil
}

// signedEGSAnswer is the running EGS's v2 answer to a request with nonce, as
// EGS signed it.
func (f *fixture) signedEGSAnswer(nonce string) []byte {
	f.t.Helper()
	certificate, err := tls.LoadX509KeyPair(f.pki.esCertPath, f.pki.esKeyPath)
	if err != nil {
		f.t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(mustRead(f.t, f.pki.caPath)) {
		f.t.Fatal("no CA")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: egsServerName, Certificates: []tls.Certificate{certificate}}}
	defer transport.CloseIdleConnections()
	response, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Get("https://" + f.egs.Addr() + egscontract.NoncedTrustModelPath + "?" +
		url.Values{egscontract.NoncedTrustModelNonceParameter: {nonce}}.Encode())
	if err != nil {
		f.t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || len(body) < 2 || body[0] != '{' {
		f.t.Fatalf("EGS's answer: %d %q %v", response.StatusCode, body, err)
	}
	return body
}

// serveBesideEGS answers with handler behind EGS's certificate and client
// CA, over the TLS versions from minVersion to maxVersion (0: Go's highest),
// beside the running EGS, and returns its URL. es.json is left as it is.
func (f *fixture) serveBesideEGS(handler http.HandlerFunc, minVersion, maxVersion uint16) string {
	f.t.Helper()
	certificate, err := tls.LoadX509KeyPair(f.pki.egsCertPath, f.pki.egsKeyPath)
	if err != nil {
		f.t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(mustRead(f.t, f.pki.caPath)) {
		f.t.Fatal("no CA")
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: minVersion, MaxVersion: maxVersion}
	server.StartTLS()
	f.t.Cleanup(server.Close)
	return server.URL
}
