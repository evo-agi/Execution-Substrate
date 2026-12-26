package reliablesubmit

import (
	"fmt"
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
// that gives replay custody, or its SQLite claim store, its first caller
// outside tests, before any real custody root or claim database exists. This
// guard is that trigger: while objects/v1/ remains in the code, the functions
// that open that state may have no caller beyond the ones listed here. The
// folder shows up in two forms, the text objects/v1/ and the "v1" segment that
// unix.Openat opens under objects; the move is done only when both are gone,
// and then the guard fails until it is deleted.

// replayStateOpeners are the functions that create or read state naming
// objects/v1/: the custody openers, which open a custody root, the SQLite
// claim store openers, whose schema checks envelope refs against
// objects/v1/, openGate, the store method that runs those migrations, and
// migrateSQLite, the method that applies them, which openGate calls.
var replayStateOpeners = map[string]bool{
	"openReplayCustody":                                  true,
	"OpenPrivateReplayCustody":                           true,
	"OpenPrivateReplayProgressCustody":                   true,
	"OpenProvisionedOperationalCustody":                  true,
	"openReplayClaimStore":                               true,
	"openSQLiteClaimStore":                               true,
	"openProvisionedOperationalSQLite":                   true,
	"openProvisionedOperationalSQLiteWithIntegrityCheck": true,
	"openGate":      true,
	"migrateSQLite": true,
}

// allowedReplayStateOpenerUses are the uses outside tests today: the openers
// calling each other inside this package.
var allowedReplayStateOpenerUses = []string{
	"es/admission/internal/reliablesubmit/operational_handoff.go:OpenProvisionedOperationalCustody uses openReplayCustody",
	"es/admission/internal/reliablesubmit/replay_custody_file.go:OpenPrivateReplayCustody uses openReplayCustody",
	"es/admission/internal/reliablesubmit/replay_custody_file.go:OpenPrivateReplayProgressCustody uses OpenPrivateReplayCustody",
	"es/admission/internal/reliablesubmit/replay_custody_file.go:openReplayCustody uses openReplayClaimStore",
	"es/admission/internal/reliablesubmit/sqlite_replay_allocation.go:openReplayClaimStore uses openProvisionedOperationalSQLite",
	"es/admission/internal/reliablesubmit/sqlite_replay_allocation.go:openReplayClaimStore uses openSQLiteClaimStore",
	"es/admission/internal/reliablesubmit/sqlite_operational_turn.go:openProvisionedOperationalSQLite uses openProvisionedOperationalSQLiteWithIntegrityCheck",
	"es/admission/internal/reliablesubmit/sqlite_store.go:openGate uses migrateSQLite",
	"es/admission/internal/reliablesubmit/sqlite_store.go:openSQLiteClaimStore uses openGate",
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
	if err := checkReplayObjectFolder(replayGuardSources(t), allowedReplayStateOpenerUses); err != nil {
		t.Fatal(err)
	}
}

// replayGuardSources reads every non-test Go file of the module, keyed by its
// slash-separated path from the module root.
func replayGuardSources(t *testing.T) map[string][]byte {
	t.Helper()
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
	return sources
}

// checkReplayObjectFolder is the guard's decision. It fails when the replay
// objects have left objects/v1/ (the guard has done its job), when an opener
// of replay state has a use outside allowed, and when an allowed use is gone.
func checkReplayObjectFolder(sources map[string][]byte, allowed []string) error {
	stillVersioned := false
	for path, raw := range sources {
		if strings.HasPrefix(path, "es/admission/internal/reliablesubmit/") &&
			(strings.Contains(string(raw), "objects/v1/") || strings.Contains(string(raw), `"v1"`)) {
			stillVersioned = true
		}
	}
	if !stillVersioned {
		return fmt.Errorf("replay objects no longer live in objects/v1/: delete replay_object_folder_guard_test.go")
	}
	uses, err := replayStateOpenerUses(sources)
	if err != nil {
		return err
	}
	if extra := missingFrom(uses, allowed); len(extra) != 0 {
		return fmt.Errorf("replay custody or its claim store gets a caller while its objects still live in objects/v1/ (%s): move them to objects/<64 hex> with a migration in the same change", strings.Join(extra, "; "))
	}
	if gone := missingFrom(allowed, uses); len(gone) != 0 {
		return fmt.Errorf("allowed replay state opener use no longer found (%s): update allowedReplayStateOpenerUses", strings.Join(gone, "; "))
	}
	return nil
}

func TestCheckReplayObjectFolderFailsOnEachProblem(t *testing.T) {
	const custody = "es/admission/internal/reliablesubmit/custody.go"
	versioned := "package reliablesubmit\n\n" +
		"func ref() string { return \"objects/v1/\" }\n" +
		"func OpenPrivateReplayCustody() { openReplayCustody() }\n"
	openatOnly := "package reliablesubmit\n\n" +
		"func parent() { _, _ = unix.Openat(0, \"v1\", 0, 0) }\n" +
		"func OpenPrivateReplayCustody() { openReplayCustody() }\n"
	moved := "package reliablesubmit\n\n" +
		"func ref() string { return \"objects/\" }\n" +
		"func OpenPrivateReplayCustody() { openReplayCustody() }\n"
	allowed := []string{custody + ":OpenPrivateReplayCustody uses openReplayCustody"}
	for _, tc := range []struct {
		name    string
		sources map[string]string
		allowed []string
		want    string
	}{
		{"only the allowed uses", map[string]string{custody: versioned}, allowed, ""},
		{"v1 segment still opened after the text is gone", map[string]string{custody: openatOnly}, allowed, ""},
		{"a new custody caller", map[string]string{custody: versioned, "es/app/wiring.go": "package app\n\nfunc start() { rs.OpenPrivateReplayCustody() }\n"}, allowed,
			"replay custody or its claim store gets a caller while its objects still live in objects/v1/ (es/app/wiring.go:start uses OpenPrivateReplayCustody): move them to objects/<64 hex> with a migration in the same change"},
		{"a new claim store caller", map[string]string{custody: versioned + "func OpenAdmissionClaimStore() { openSQLiteClaimStore() }\n"}, allowed,
			"replay custody or its claim store gets a caller while its objects still live in objects/v1/ (" + custody + ":OpenAdmissionClaimStore uses openSQLiteClaimStore): move them to objects/<64 hex> with a migration in the same change"},
		{"a new caller of the migrations past openGate", map[string]string{custody: versioned + "func (s *sqliteClaimStore) MigrateAgain() { _ = s.migrateSQLite(nil, nil, nil) }\n"}, allowed,
			"replay custody or its claim store gets a caller while its objects still live in objects/v1/ (" + custody + ":MigrateAgain uses migrateSQLite): move them to objects/<64 hex> with a migration in the same change"},
		{"an allowed use gone", map[string]string{custody: versioned}, append([]string{custody + ":gone uses openReplayCustody"}, allowed...),
			"allowed replay state opener use no longer found (" + custody + ":gone uses openReplayCustody): update allowedReplayStateOpenerUses"},
		{"objects moved", map[string]string{custody: moved}, allowed,
			"replay objects no longer live in objects/v1/: delete replay_object_folder_guard_test.go"},
		{"versioned text only outside reliablesubmit", map[string]string{custody: moved, "es/app/old.go": "package app\n\nconst old = \"objects/v1/\"\n"}, allowed,
			"replay objects no longer live in objects/v1/: delete replay_object_folder_guard_test.go"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sources := map[string][]byte{}
			for path, text := range tc.sources {
				sources[path] = []byte(text)
			}
			got := ""
			if err := checkReplayObjectFolder(sources, tc.allowed); err != nil {
				got = err.Error()
			}
			if got != tc.want {
				t.Fatalf("checkReplayObjectFolder() = %q, want %q", got, tc.want)
			}
		})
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
			"func OpenPrivateReplayCustody() { openReplayCustody() }\n" +
			"func openSQLiteClaimStore() {}\n" +
			"func openProvisionedOperationalSQLite() {}\n" +
			"func OpenAdmissionClaimStore() { openSQLiteClaimStore() }\n" +
			"var openOperational = openProvisionedOperationalSQLite\n" +
			"func (s *store) migrateSQLite() error { return nil }\n" +
			"func (s *store) Recover() error { return s.migrateSQLite() }\n"),
	}
	uses, err := replayStateOpenerUses(sources)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"es/admission/internal/reliablesubmit/decl.go:OpenAdmissionClaimStore uses openSQLiteClaimStore",
		"es/admission/internal/reliablesubmit/decl.go:OpenPrivateReplayCustody uses openReplayCustody",
		"es/admission/internal/reliablesubmit/decl.go:Recover uses migrateSQLite",
		"es/admission/internal/reliablesubmit/decl.go:openOperational uses openProvisionedOperationalSQLite",
		"es/app/wiring.go:open uses OpenPrivateReplayProgressCustody",
		"es/app/wiring.go:start uses OpenProvisionedOperationalCustody",
	}
	if strings.Join(uses, "\n") != strings.Join(want, "\n") {
		t.Fatalf("uses:\n%s\nwant:\n%s", strings.Join(uses, "\n"), strings.Join(want, "\n"))
	}
}

// replayStateOpenerUses lists every mention of a replay state opener that is
// not its declaration, as "<file>:<enclosing declaration> uses <opener>", sorted.
func replayStateOpenerUses(sources map[string][]byte) ([]string, error) {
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
	if ident, ok := node.(*ast.Ident); ok && replayStateOpeners[ident.Name] {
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
