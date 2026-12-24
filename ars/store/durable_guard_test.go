package store

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// durableWriteFile is the one ARS file that may create, write or rename a
// file: everything ARS writes goes through WriteFileAtomically, which syncs
// before ARS answers. It is relative to the repository root.
const durableWriteFile = "ars/store/durable.go"

// durableGuardDirs are the directories, relative to the repository root, that
// hold ARS's non-test code: the service and its program.
var durableGuardDirs = []string{"ars", "cmd/ars"}

// osFileWriters are the functions of package os that create or write a file,
// change a file's name, or hand out a handle that can: os.Root's methods
// create, open for writing and rename files, and os.NewFile wraps any
// descriptor. Directories may be created elsewhere (os.Mkdir, os.MkdirAll):
// WriteFileAtomically syncs every directory up to the sync root, so a
// directory created on the way to a file reaches the disk with the file.
var osFileWriters = map[string]bool{
	"Create": true, "CreateTemp": true, "OpenFile": true, "WriteFile": true,
	"Rename": true, "Link": true, "Symlink": true, "Truncate": true,
	"NewFile": true, "OpenRoot": true, "OpenInRoot": true, "CopyFS": true,
}

// durableWriteSyscallNames are the names of package syscall that the file at
// durableWriteFile may use, and no others: O_NOFOLLOW opens the runtime record
// without following a link, and the rest take its exclusive lock. None of
// them creates, writes or renames a file.
var durableWriteSyscallNames = map[string]bool{
	"O_NOFOLLOW": true, "Flock": true, "LOCK_EX": true, "LOCK_NB": true, "EWOULDBLOCK": true,
}

// durableWriteViolations returns, for one Go source file, every way it could
// write a file without WriteFileAtomically: a use of one of osFileWriters,
// also through an import alias or as a function value; a dot import of os,
// which hides those uses; any import of io/ioutil, whose WriteFile and
// TempFile write files; and any use of syscall or golang.org/x/sys/unix other
// than a signal constant (SIG...), which reach the system calls directly.
// A file at durableWriteFile may use os's writers and durableWriteSyscallNames.
func durableWriteViolations(t *testing.T, rel string, src []byte) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), rel, src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse %s: %v", rel, err)
	}
	var violations []string
	osNames := map[string]bool{}
	rawNames := map[string]string{}
	for _, spec := range file.Imports {
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			t.Fatalf("%s: import %s: %v", rel, spec.Path.Value, err)
		}
		name := ""
		if spec.Name != nil {
			name = spec.Name.Name
		}
		switch importPath {
		case "os":
			if name == "." {
				violations = append(violations, rel+": dot import of os")
			} else if name == "" {
				osNames["os"] = true
			} else if name != "_" {
				osNames[name] = true
			}
		case "io/ioutil":
			violations = append(violations, rel+": imports io/ioutil")
		case "syscall", "golang.org/x/sys/unix":
			if name == "." {
				violations = append(violations, rel+": dot import of "+importPath)
			} else if name == "" {
				rawNames[filepath.Base(importPath)] = importPath
			} else if name != "_" {
				rawNames[name] = importPath
			}
		}
	}
	ast.Inspect(file, func(node ast.Node) bool {
		selector, ok := node.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		ident, ok := selector.X.(*ast.Ident)
		if !ok {
			return true
		}
		if osNames[ident.Name] && osFileWriters[selector.Sel.Name] && rel != durableWriteFile {
			violations = append(violations, rel+": uses os."+selector.Sel.Name)
		}
		if importPath, ok := rawNames[ident.Name]; ok && !strings.HasPrefix(selector.Sel.Name, "SIG") && !(rel == durableWriteFile && importPath == "syscall" && durableWriteSyscallNames[selector.Sel.Name]) {
			violations = append(violations, rel+": uses "+importPath+"."+selector.Sel.Name)
		}
		return true
	})
	return violations
}

func durableGuardRepoRoot(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot find this test file")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
}

// TestEveryARSWriteGoesThroughTheDurableWriter holds the rule in durable.go:
// no ARS code but WriteFileAtomically creates, writes or renames a file, so no
// ARS write path can skip its syncs. The rule reads source text, so it pins
// the ordinary ways to write a file from Go; a write inside a package outside
// ars/ that ARS calls is not checked (today ARS imports only internal/callerauth,
// internal/callerallowlist, internal/httpx, internal/observability and
// internal/pathtrust, and none writes files).
func TestEveryARSWriteGoesThroughTheDurableWriter(t *testing.T) {
	root := durableGuardRepoRoot(t)
	var files []string
	for _, dir := range durableGuardDirs {
		err := filepath.WalkDir(filepath.Join(root, filepath.FromSlash(dir)), func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !entry.IsDir() && strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	sort.Strings(files)
	var violations []string
	seen := map[string]bool{}
	for _, path := range files {
		rel, err := filepath.Rel(root, path)
		if err != nil {
			t.Fatal(err)
		}
		rel = filepath.ToSlash(rel)
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		seen[rel] = true
		if rel == durableWriteFile {
			// The guard has to recognize the writes it allows here, or it
			// would pass by recognizing nothing.
			if got := durableWriteViolations(t, "ars/store/elsewhere.go", src); len(got) < 2 {
				t.Fatalf("the guard finds %d file writes in %s, want at least os.CreateTemp and os.Rename: %v", len(got), durableWriteFile, got)
			}
		}
		violations = append(violations, durableWriteViolations(t, rel, src)...)
	}
	for _, want := range []string{durableWriteFile, "ars/store/filesystem.go", "ars/index/fileindex.go", "ars/api/server.go", "cmd/ars/main.go"} {
		if !seen[want] {
			t.Fatalf("the walk of %s did not find %s; the guard is not reading ARS", root, want)
		}
	}
	if len(violations) > 0 {
		t.Fatalf("ARS code writes files without store.WriteFileAtomically, which syncs before ARS answers:\n%s", strings.Join(violations, "\n"))
	}
}

// TestDurableWriteGuardRefusesTheWaysAroundIt checks the guard on sources it
// writes itself, so that it cannot pass by accepting everything.
func TestDurableWriteGuardRefusesTheWaysAroundIt(t *testing.T) {
	refused := map[string]string{
		"os.WriteFile":    "package p\nimport \"os\"\nfunc f() { _ = os.WriteFile(\"x\", nil, 0o600) }\n",
		"os.Rename":       "package p\nimport \"os\"\nfunc f() { _ = os.Rename(\"x\", \"y\") }\n",
		"os.OpenFile":     "package p\nimport \"os\"\nfunc f() { _, _ = os.OpenFile(\"x\", os.O_WRONLY, 0) }\n",
		"os.Create":       "package p\nimport \"os\"\nfunc f() { _, _ = os.Create(\"x\") }\n",
		"os.CreateTemp":   "package p\nimport \"os\"\nfunc f() { _, _ = os.CreateTemp(\"\", \"x\") }\n",
		"os.OpenRoot":     "package p\nimport \"os\"\nfunc f() { _, _ = os.OpenRoot(\"x\") }\n",
		"os.NewFile":      "package p\nimport \"os\"\nfunc f() { _ = os.NewFile(3, \"x\") }\n",
		"alias":           "package p\nimport fs \"os\"\nfunc f() { _ = fs.Rename(\"x\", \"y\") }\n",
		"function value":  "package p\nimport \"os\"\nvar rename = os.Rename\n",
		"dot import":      "package p\nimport . \"os\"\nfunc f() { _ = Rename(\"x\", \"y\") }\n",
		"io/ioutil":       "package p\nimport \"io/ioutil\"\nfunc f() { _ = ioutil.WriteFile(\"x\", nil, 0o600) }\n",
		"syscall":         "package p\nimport \"syscall\"\nfunc f() { _ = syscall.Rename(\"x\", \"y\") }\n",
		"syscall alias":   "package p\nimport sc \"syscall\"\nfunc f() { _, _ = sc.Open(\"x\", sc.O_WRONLY, 0) }\n",
		"unix":            "package p\nimport \"golang.org/x/sys/unix\"\nfunc f() { _ = unix.Fsync(3) }\n",
		"unix dot import": "package p\nimport . \"golang.org/x/sys/unix\"\nfunc f() { _ = Fsync(3) }\n",
	}
	for name, src := range refused {
		if got := durableWriteViolations(t, "ars/elsewhere.go", []byte(src)); len(got) == 0 {
			t.Errorf("%s: the guard accepted %q", name, src)
		}
	}
	accepted := map[string]string{
		"reads":          "package p\nimport \"os\"\nfunc f() { _, _ = os.ReadFile(\"x\"); _, _ = os.Open(\"x\"); _, _ = os.Stat(\"x\") }\n",
		"directories":    "package p\nimport \"os\"\nfunc f() { _ = os.MkdirAll(\"x\", 0o755) }\n",
		"signal":         "package p\nimport (\n\"os\"\n\"syscall\"\n)\nvar signals = []os.Signal{os.Interrupt, syscall.SIGTERM}\n",
		"blank os":       "package p\nimport _ \"os\"\n",
		"other selector": "package p\nimport \"strings\"\nfunc f() { _ = strings.NewReplacer(\"a\", \"b\").Replace(\"a\") }\n",
	}
	for name, src := range accepted {
		if got := durableWriteViolations(t, "ars/elsewhere.go", []byte(src)); len(got) != 0 {
			t.Errorf("%s: the guard refused %q: %v", name, src, got)
		}
	}
	allowed := "package store\nimport (\n\"os\"\n\"syscall\"\n)\nfunc f() { _ = os.Rename(\"x\", \"y\"); _, _ = os.OpenFile(\"x\", os.O_RDWR|syscall.O_NOFOLLOW, 0o600) }\n"
	if got := durableWriteViolations(t, durableWriteFile, []byte(allowed)); len(got) != 0 {
		t.Errorf("the guard refused os.Rename or syscall.O_NOFOLLOW in %s: %v", durableWriteFile, got)
	}
	// Each syscall name durable.go may use is accepted from syscall, in
	// durable.go only, and durable.go uses it: no exemption is left over.
	durable, err := os.ReadFile(filepath.Join(durableGuardRepoRoot(t), filepath.FromSlash(durableWriteFile)))
	if err != nil {
		t.Fatal(err)
	}
	for name := range durableWriteSyscallNames {
		fromSyscall := []byte("package p\nimport \"syscall\"\nvar used = syscall." + name + "\n")
		if got := durableWriteViolations(t, durableWriteFile, fromSyscall); len(got) != 0 {
			t.Errorf("the guard refused syscall.%s in %s: %v", name, durableWriteFile, got)
		}
		if got := durableWriteViolations(t, "ars/store/elsewhere.go", fromSyscall); len(got) != 1 {
			t.Errorf("syscall.%s outside %s: the guard found %v, want exactly one refusal", name, durableWriteFile, got)
		}
		fromUnix := []byte("package store\nimport \"golang.org/x/sys/unix\"\nvar used = unix." + name + "\n")
		if got := durableWriteViolations(t, durableWriteFile, fromUnix); len(got) != 1 {
			t.Errorf("unix.%s in %s: the guard found %v, want exactly one refusal", name, durableWriteFile, got)
		}
		if !regexp.MustCompile(`\bsyscall\.` + name + `\b`).Match(durable) {
			t.Errorf("%s does not use syscall.%s; remove it from durableWriteSyscallNames", durableWriteFile, name)
		}
	}
	for name, src := range map[string]string{
		"another syscall name": "package store\nimport \"syscall\"\nfunc f() { _ = syscall.Rename(\"x\", \"y\") }\n",
		"another O_ name":      "package store\nimport \"syscall\"\nvar flag = syscall.O_TRUNC\n",
		"another lock call":    "package store\nimport \"syscall\"\nfunc f() error { return syscall.FcntlFlock(3, 0, nil) }\n",
	} {
		if got := durableWriteViolations(t, durableWriteFile, []byte(src)); len(got) != 1 {
			t.Errorf("%s: the guard found %v in %s, want exactly one refusal", name, got, durableWriteFile)
		}
	}
}
