package executionsubstrate_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"slices"
	"strings"
	"testing"
)

// TestServicesDiagnoseWhatTheyStartWith: `<service> diagnose` is worth something
// only while a start does nothing more that can fail, except for listening.
func TestServicesDiagnoseWhatTheyStartWith(t *testing.T) {
	for _, service := range []string{"ags", "egs"} {
		path := service + "/app/app.go"
		file, err := parser.ParseFile(token.NewFileSet(), path, mustRead(t, path), 0)
		if err != nil {
			t.Fatal(err)
		}
		for method, want := range map[string][]string{
			"Diagnose": {"a.prepare(ctx)"},
			"Start":    {"a.prepare(ctx)", `net.Listen("tcp", a.httpServer.Addr)`},
		} {
			if got := callsWithAnError(file, method); !slices.Equal(got, want) {
				t.Errorf("%s: %s takes an error from %q, want %q: a new step of the start belongs in prepare, where `%s diagnose` runs it too",
					path, method, got, want, service)
			}
		}

		// The program goes the same way to both, too: the diagnosis stands right
		// before the start.
		main, err := parser.ParseFile(token.NewFileSet(), "main.go", mustRead(t, "cmd/"+service+"/main.go"), 0)
		if err != nil {
			t.Fatal(err)
		}
		statements := main.Scope.Lookup("run").Decl.(*ast.FuncDecl).Body.List
		start := slices.IndexFunc(statements, func(s ast.Stmt) bool {
			assign, ok := s.(*ast.AssignStmt)
			return ok && types.ExprString(assign.Rhs[0]) == "service.Start(ctx)"
		})
		var diagnoses []int
		for i, s := range statements {
			if branch, ok := s.(*ast.IfStmt); ok && types.ExprString(branch.Cond) == "diagnose" {
				diagnoses = append(diagnoses, i)
			}
		}
		if len(diagnoses) != 2 || start < 1 || diagnoses[1] != start-1 {
			t.Errorf("cmd/%s/main.go: the statements %v of run ask for diagnose, and %d starts the service; want two, the last one right before the start", service, diagnoses, start)
		}
	}
}

// callsWithAnError are the calls in a method of App whose error the method
// takes, in their order. A call in a function that it starts does not count.
func callsWithAnError(file *ast.File, method string) []string {
	var calls []string
	for _, decl := range file.Decls {
		f, ok := decl.(*ast.FuncDecl)
		if !ok || f.Name.Name != method || f.Recv == nil {
			continue
		}
		ast.Inspect(f.Body, func(n ast.Node) bool {
			if _, ok := n.(*ast.FuncLit); ok {
				return false
			}
			assign, ok := n.(*ast.AssignStmt)
			if !ok {
				return true
			}
			for _, left := range assign.Lhs {
				if name, ok := left.(*ast.Ident); ok && strings.HasPrefix(strings.ToLower(name.Name), "err") {
					calls = append(calls, types.ExprString(assign.Rhs[0]))
				}
			}
			return true
		})
	}
	return calls
}

func TestAskingAServiceBeforeItStartsIsDocumented(t *testing.T) {
	section := compactText(docSection(t, mustRead(t, ".docs/system_overview/configuration.md"), "## Ask a service before it starts", "## Callers the repository's configs allow"))
	assertContainsAll(t, "configuration.md, Ask a service before it starts", section,
		"`ags diagnose -config <ags.json>` and `egs diagnose -config <egs.json>` say whether AGS or EGS can start with a configuration. The command does what a start does until it would listen, with the same code: it reads the file, looks at every path that the service trusts, loads the TLS files, logs in to the secret store and has the store sign once. Then it ends.",
		"- Exit status 0, and one line on stdout: the service can start. 1: it cannot, and the last line on stderr is the one that a start writes. 2: the arguments are wrong.",
		"- It takes no request and doesn't touch the configured address and port, so it can run beside the service. Whether they are free, only a start shows.",
		"- The answer holds for the user, the folders and the network that the command runs with, and for that moment. A store that is sealed later stops the next start all the same.",
		"- `diagnose` stands before the options. An older build that doesn't have the command then ends with `-config is required`, and does not start. Behind the options the word is refused.",
		"ARS and ES don't have the command.")
}
