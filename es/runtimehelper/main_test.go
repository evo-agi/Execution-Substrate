package runtimehelper

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func runMainCaptured(t *testing.T, args []string) (int, string) {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	originalStderr := os.Stderr
	os.Stderr = writer
	code := Main(args)
	os.Stderr = originalStderr
	_ = writer.Close()
	stderr, err := io.ReadAll(reader)
	_ = reader.Close()
	if err != nil {
		t.Fatal(err)
	}
	return code, string(stderr)
}

func TestMainMapsSubcommandOutcomesToExitCodesAndStderr(t *testing.T) {
	for _, tc := range []struct {
		args       []string
		wantCode   int
		wantStderr string
	}{
		{nil, 2, "usage: es-runtime-support"},
		{[]string{"unknown"}, 2, "unknown subcommand: unknown"},
		{[]string{"helper", "unexpected"}, 1, "does not accept positional arguments"},
		{[]string{"supervisor"}, 1, "--payload-archive is required"},
		{[]string{"exec-workload", "--unknown"}, 1, "flag provided but not defined"},
		{[]string{"exec-workload", "--work-dir", "/tmp"}, 1, "--entrypoint is required"},
		{[]string{"exec-workload", "--entrypoint", "/bin/true"}, 1, "--work-dir is required"},
	} {
		code, stderr := runMainCaptured(t, tc.args)
		if code != tc.wantCode || !strings.Contains(stderr, tc.wantStderr) {
			t.Fatalf("Main(%q) = %d stderr %q, want code %d containing %q", tc.args, code, stderr, tc.wantCode, tc.wantStderr)
		}
	}
}

func TestMainPassesOnlyArgumentsAfterSubcommand(t *testing.T) {
	if os.Geteuid() == 0 && os.Getegid() == 0 {
		t.Skip("running as 0:0; cannot observe non-root start refusal")
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"helper", []string{"helper"}},
		{"supervisor", []string{"supervisor", "--payload-archive", "/payload.tar.gz", "--work-dir", "/work", "--result-dir", "/result", "--entrypoint", "/work/entrypoint"}},
	} {
		code, stderr := runMainCaptured(t, tc.args)
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		if code != 1 || !strings.Contains(stderr, "must start as 0:0") ||
			strings.Contains(stderr, "does not accept positional arguments") ||
			strings.Contains(stderr, "--payload-archive is required") {
			t.Fatalf("%s: Main(%q) = %d stderr %q", tc.name, tc.args, code, stderr)
		}
	}
}

type writtenChunks struct {
	chunks []string
}

func (writer *writtenChunks) Write(payload []byte) (int, error) {
	writer.chunks = append(writer.chunks, string(payload))
	return len(payload), nil
}

func captureStdoutAndStderr(t *testing.T, action func()) (string, string) {
	t.Helper()
	directory := t.TempDir()
	stdoutPath := filepath.Join(directory, "stdout")
	stderrPath := filepath.Join(directory, "stderr")
	stdoutFile, err := os.Create(stdoutPath)
	if err != nil {
		t.Fatal(err)
	}
	stderrFile, err := os.Create(stderrPath)
	if err != nil {
		closeErr := stdoutFile.Close()
		t.Fatalf("create stderr: %v; close stdout: %v", err, closeErr)
	}
	originalStdout := os.Stdout
	originalStderr := os.Stderr
	os.Stdout = stdoutFile
	os.Stderr = stderrFile
	defer func() {
		os.Stdout = originalStdout
		os.Stderr = originalStderr
	}()
	action()
	os.Stdout = originalStdout
	os.Stderr = originalStderr
	stdoutContent, err := os.ReadFile(stdoutPath)
	if err != nil {
		t.Fatal(err)
	}
	stderrContent, err := os.ReadFile(stderrPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := stdoutFile.Close(); err != nil {
		t.Fatal(err)
	}
	if err := stderrFile.Close(); err != nil {
		t.Fatal(err)
	}
	return string(stdoutContent), string(stderrContent)
}

func starterLineFixture() (privilegeSnapshot, string, string) {
	snapshot := privilegeSnapshot{
		CapEff:     "0000000000000000",
		CapPrm:     "0000000000000000",
		CapAmb:     "0000000000000000",
		CapBnd:     "0000000000000000",
		NoNewPrivs: true,
		SuppGroups: []int{},
	}
	const endpointPath = "/run/es-runtime-identity/run-0123456789abcdef/endpoint"
	helperLines := helperCapsLogPrefix +
		" cap_eff=0000000000000000 cap_prm=0000000000000000 cap_amb=0000000000000000 cap_bnd=0000000000000000 no_new_privs=true\n" +
		helperReadyLogMarker + " endpoint=" + endpointPath + " target=" + endpointRequestTargetWorkload + "\n"
	boundaryLine := fmt.Sprintf(
		"%s uid=%d gid=%d groups=[] cap_eff=0000000000000000 cap_prm=0000000000000000 cap_amb=0000000000000000 cap_bnd=0000000000000000 no_new_privs=true\n",
		workloadBoundaryLogPrefix, os.Geteuid(), os.Getegid())
	return snapshot, endpointPath, helperLines + boundaryLine
}

func TestStarterLinesGoToStderrAndNotStdout(t *testing.T) {
	snapshot, endpointPath, wantStderr := starterLineFixture()
	stdout, stderr := captureStdoutAndStderr(t, func() {
		reportHelperStarterLines(snapshot, endpointPath)
		reportWorkloadBoundaryLine(snapshot)
	})
	if stdout != "" {
		t.Fatalf("standard output holds %q, want nothing", stdout)
	}
	if stderr != wantStderr {
		t.Fatalf("standard error holds %q, want %q", stderr, wantStderr)
	}
}

func TestStarterLinesAreOneWriteEach(t *testing.T) {
	snapshot, endpointPath, wanted := starterLineFixture()
	helperWriter := &writtenChunks{}
	writeHelperStarterLines(helperWriter, snapshot, endpointPath)
	wantHelper := []string{
		helperCapsLogPrefix + " cap_eff=0000000000000000 cap_prm=0000000000000000 cap_amb=0000000000000000 cap_bnd=0000000000000000 no_new_privs=true\n",
		helperReadyLogMarker + " endpoint=" + endpointPath + " target=" + endpointRequestTargetWorkload + "\n",
	}
	if !reflect.DeepEqual(helperWriter.chunks, wantHelper) {
		t.Fatalf("helper writes = %q, want %q", helperWriter.chunks, wantHelper)
	}
	boundaryWriter := &writtenChunks{}
	writeWorkloadBoundaryLine(boundaryWriter, snapshot)
	wantBoundary := strings.TrimPrefix(wanted, strings.Join(wantHelper, ""))
	if !reflect.DeepEqual(boundaryWriter.chunks, []string{wantBoundary}) {
		t.Fatalf("workload boundary writes = %q, want %q", boundaryWriter.chunks, []string{wantBoundary})
	}
}

func requireFunctionCall(t *testing.T, file *ast.File, functionName string, callee string) {
	t.Helper()
	var function *ast.FuncDecl
	for _, declaration := range file.Decls {
		candidate, ok := declaration.(*ast.FuncDecl)
		if ok && candidate.Name.Name == functionName {
			function = candidate
			break
		}
	}
	if function == nil {
		t.Fatalf("%s has no function %s", file.Name.Name, functionName)
	}
	found := false
	ast.Inspect(function.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		identifier, ok := call.Fun.(*ast.Ident)
		if ok && identifier.Name == callee {
			found = true
		}
		return true
	})
	if !found {
		t.Errorf("%s does not call %s", functionName, callee)
	}
}

func TestStarterLinesUseStderrAtTheirCallSites(t *testing.T) {
	files := token.NewFileSet()
	sources, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	stdoutUses := 0
	for _, name := range sources {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(files, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		switch name {
		case "helper.go":
			requireFunctionCall(t, file, "runHelper", "reportHelperStarterLines")
		case "supervisor.go":
			requireFunctionCall(t, file, "runExecWorkload", "reportWorkloadBoundaryLine")
		}
		ast.Inspect(file, func(node ast.Node) bool {
			selector, ok := node.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			identifier, ok := selector.X.(*ast.Ident)
			if ok && identifier.Name == "os" && selector.Sel.Name == "Stdout" {
				stdoutUses++
			}
			return true
		})
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			callee := types.ExprString(call.Fun)
			switch callee {
			case "fmt.Print", "fmt.Printf", "fmt.Println":
				t.Errorf("%s calls %s, which writes to standard output", file.Name.Name, callee)
			case "fmt.Fprint", "fmt.Fprintf", "fmt.Fprintln":
				if len(call.Args) > 0 && types.ExprString(call.Args[0]) == "os.Stdout" {
					t.Errorf("%s calls %s on standard output", file.Name.Name, callee)
				}
			}
			return true
		})
	}
	if stdoutUses != 1 {
		t.Errorf("runtimehelper production code mentions os.Stdout %d times, want only startStdoutRelay(os.Stdout)", stdoutUses)
	}
	supervisorSource, err := os.ReadFile("supervisor.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(supervisorSource), "startStdoutRelay(os.Stdout)") {
		t.Error("supervisor.go does not pass os.Stdout to startStdoutRelay")
	}
}
