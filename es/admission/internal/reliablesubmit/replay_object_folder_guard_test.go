package reliablesubmit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// Replay custody still keeps its objects in objects/v1/, a folder whose name
// carries a version. David's rule (2026-12-08) is that no folder name carries
// a version, and he approved objects/<64 hex> instead. Moving them needs a
// SQLite migration (the CHECK constraints and the 75-byte ref rule name
// objects/v1/) and a move of the object files, so the move rides the change
// that gives replay custody its first caller outside tests, before any real
// custody root exists. This guard is that trigger: while objects/v1/ remains
// in the code, the custody openers may have no caller beyond the ones listed
// here. Once objects/v1/ is gone, the guard fails until it is deleted.

// replayCustodyOpeners are the functions that open a custody root, and so
// create or read objects/v1/ on disk.
var replayCustodyOpeners = map[string]bool{
	"openReplayCustody":                 true,
	"OpenPrivateReplayCustody":          true,
	"OpenPrivateReplayProgressCustody":  true,
	"OpenProvisionedOperationalCustody": true,
}

// allowedReplayCustodyOpenerUses are the uses outside tests today: the
// openers calling each other inside this package.
var allowedReplayCustodyOpenerUses = []string{
	"es/admission/internal/reliablesubmit/operational_handoff.go:OpenProvisionedOperationalCustody uses openReplayCustody",
	"es/admission/internal/reliablesubmit/replay_custody_file.go:OpenPrivateReplayCustody uses openReplayCustody",
	"es/admission/internal/reliablesubmit/replay_custody_file.go:OpenPrivateReplayProgressCustody uses OpenPrivateReplayCustody",
}

// replayGuardModuleRoot is the module root, four folders above this file.
// (Package testutil would give it too, but importing testutil puts this
// package's other tests under its path rules.)
func replayGuardModuleRoot(t *testing.T) string {
	t.Helper()
	_, source, _, ok := runtime.Caller(0)
	if !ok || !filepath.IsAbs(source) {
		t.Fatal("cannot resolve this test file's path")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", "..", "..", ".."))
	module, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil || !strings.HasPrefix(string(module), "module execution-substrate\n") {
		t.Fatalf("%s is not the root of module execution-substrate: %v", root, err)
	}
	return root
}

func TestReplayObjectFolderMovesBeforeCustodyGetsACaller(t *testing.T) {
	root := replayGuardModuleRoot(t)
	sources := map[string][]byte{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := entry.Name()
		if entry.IsDir() {
			if path != root && (strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		sources[filepath.ToSlash(relative)] = raw
		return nil
	})
	if err != nil {
		t.Fatalf("list the module's Go files: %v", err)
	}

	stillVersioned := false
	for path, raw := range sources {
		if strings.HasPrefix(path, "es/admission/internal/reliablesubmit/") && strings.Contains(string(raw), "objects/v1/") {
			stillVersioned = true
		}
	}
	if !stillVersioned {
		t.Fatal("replay objects no longer live in objects/v1/: delete replay_object_folder_guard_test.go")
	}

	uses, err := replayCustodyOpenerUses(sources)
	if err != nil {
		t.Fatal(err)
	}
	if extra := missingFrom(uses, allowedReplayCustodyOpenerUses); len(extra) != 0 {
		t.Fatalf("replay custody gets a caller while its objects still live in objects/v1/ (%s): move them to objects/<64 hex> with a migration in the same change", strings.Join(extra, "; "))
	}
	if gone := missingFrom(allowedReplayCustodyOpenerUses, uses); len(gone) != 0 {
		t.Fatalf("allowed replay custody opener use no longer found (%s): update allowedReplayCustodyOpenerUses", strings.Join(gone, "; "))
	}
}

// The guard has to notice a new caller anywhere in the module, also one that
// takes an opener as a function value, and has to ignore the declarations.
func TestReplayObjectFolderGuardSeesEveryUse(t *testing.T) {
	sources := map[string][]byte{
		"es/app/wiring.go": []byte("package app\n\nimport rs \"execution-substrate/es/admission/internal/reliablesubmit\"\n\n" +
			"func start() { _, _ = rs.OpenProvisionedOperationalCustody(nil, \"/root\") }\n" +
			"var open = rs.OpenPrivateReplayProgressCustody\n"),
		"es/admission/internal/reliablesubmit/decl.go": []byte("package reliablesubmit\n\n" +
			"func OpenPrivateReplayCustody() { openReplayCustody() }\n"),
	}
	uses, err := replayCustodyOpenerUses(sources)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"es/admission/internal/reliablesubmit/decl.go:OpenPrivateReplayCustody uses openReplayCustody",
		"es/app/wiring.go:open uses OpenPrivateReplayProgressCustody",
		"es/app/wiring.go:start uses OpenProvisionedOperationalCustody",
	}
	if strings.Join(uses, "\n") != strings.Join(want, "\n") {
		t.Fatalf("uses:\n%s\nwant:\n%s", strings.Join(uses, "\n"), strings.Join(want, "\n"))
	}
}

// replayCustodyOpenerUses lists every mention of a custody opener that is not
// its declaration, as "<file>:<enclosing declaration> uses <opener>", sorted.
func replayCustodyOpenerUses(sources map[string][]byte) ([]string, error) {
	var uses []string
	fset := token.NewFileSet()
	for path, raw := range sources {
		file, err := parser.ParseFile(fset, path, raw, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		for _, decl := range file.Decls {
			owner := ""
			switch d := decl.(type) {
			case *ast.FuncDecl:
				owner = d.Name.Name
			case *ast.GenDecl:
				var names []string
				for _, spec := range d.Specs {
					if value, ok := spec.(*ast.ValueSpec); ok {
						for _, name := range value.Names {
							names = append(names, name.Name)
						}
					}
				}
				owner = strings.Join(names, ",")
			}
			ast.Inspect(decl, func(node ast.Node) bool {
				if fn, ok := node.(*ast.FuncDecl); ok {
					// Walk the body and signature, not the declared name.
					if fn.Type != nil {
						ast.Inspect(fn.Type, func(n ast.Node) bool { return collectOpenerUse(n, path, owner, &uses) })
					}
					if fn.Body != nil {
						ast.Inspect(fn.Body, func(n ast.Node) bool { return collectOpenerUse(n, path, owner, &uses) })
					}
					return false
				}
				return collectOpenerUse(node, path, owner, &uses)
			})
		}
	}
	sort.Strings(uses)
	return uses, nil
}

func collectOpenerUse(node ast.Node, path, owner string, uses *[]string) bool {
	if ident, ok := node.(*ast.Ident); ok && replayCustodyOpeners[ident.Name] {
		*uses = append(*uses, path+":"+owner+" uses "+ident.Name)
	}
	return true
}

// missingFrom returns the entries of have that are not in want.
func missingFrom(have, want []string) []string {
	set := map[string]bool{}
	for _, entry := range want {
		set[entry] = true
	}
	var missing []string
	for _, entry := range have {
		if !set[entry] {
			missing = append(missing, entry)
		}
	}
	return missing
}
