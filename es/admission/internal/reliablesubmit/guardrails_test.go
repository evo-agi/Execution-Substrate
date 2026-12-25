package reliablesubmit_test

import (
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func TestReliableSubmitPureModelStaticGuardrails(t *testing.T) {
	path := filepath.Join("model.go")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read model source: %v", err)
	}
	source := string(data)

	file, err := parser.ParseFile(token.NewFileSet(), path, data, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse model source: %v", err)
	}

	assertPureModelImports(t, file)
	assertNoStructTags(t, file)
	assertDistinctPhaseStructs(t, file)
	assertNoProjectionHelpers(t, file)
	assertNoForbiddenSourceCoupling(t, source)
	assertPhaseInterfaceOperationsNormalize(t, file, source)
	assertExactReplayStoresSnapshot(t, file, source)
}

func TestReliableSubmitPrivatePersistenceStaticGuardrails(t *testing.T) {
	backendNeutral := []string{
		"clock.go",
		"durable_operation.go",
		"durable_record.go",
		"durable_service.go",
		"store.go",
	}
	sqliteSpecific := map[string]bool{
		"replay_key_use_sqlite.go":         true,
		"sqlite_migrations.go":             true,
		"sqlite_operational_admission.go":  true,
		"sqlite_operational_retention.go":  true,
		"sqlite_operational_turn.go":       true,
		"sqlite_replay_allocation.go":      true,
		"sqlite_replay_progress_schema.go": true,
		"sqlite_store.go":                  true,
	}

	for _, path := range backendNeutral {
		file, source := mustParseReliableSubmitSource(t, path)
		assertNoStructTags(t, file)
		assertBackendNeutralPersistenceImports(t, path, file)
		assertNoPublicStorageSurface(t, path, file)
		assertNoForbiddenPersistenceSource(t, path, source)
		if path == "durable_service.go" {
			assertFixtureTerminalEvidenceFields(t, file)
		}
	}
	for path := range sqliteSpecific {
		file, source := mustParseReliableSubmitSource(t, path)
		assertNoStructTags(t, file)
		assertSQLiteSpecificImports(t, path, file)
		assertNoPublicStorageSurface(t, path, file)
		assertNoPostgreSQLSource(t, path, source)
	}
	for _, path := range []string{"replay_custody_file.go"} {
		file, source := mustParseReliableSubmitSource(t, path)
		assertNoStructTags(t, file)
		assertSQLiteSpecificImports(t, path, file)
		assertNoPublicStorageSurface(t, path, file)
		assertNoPostgreSQLSource(t, path, source)
	}
	publicationFile, publicationSource := mustParseReliableSubmitSource(t, "replay_custody_file.go")
	if !strings.Contains(publicationSource, "type replayPublicationFault uint8") ||
		!strings.Contains(publicationSource, "testPublicationFault") ||
		strings.Contains(publicationSource, "var testPublicationFault") {
		t.Fatal("publication fault seam is not a finite per-custody test selector")
	}
	ownedCloseFound := false
	for _, declaration := range publicationFile.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if !ok || function.Name.Name != "close" || function.Recv == nil || len(function.Recv.List) != 1 {
			continue
		}
		receiver, ok := function.Recv.List[0].Type.(*ast.StarExpr)
		if !ok {
			continue
		}
		name, ok := receiver.X.(*ast.Ident)
		if !ok || name.Name != "replayPublicationOwnedFD" {
			continue
		}
		var ownershipClear, closeCall token.Pos
		closeCalls := 0
		ast.Inspect(function.Body, func(node ast.Node) bool {
			switch typed := node.(type) {
			case *ast.AssignStmt:
				for _, left := range typed.Lhs {
					selector, ok := left.(*ast.SelectorExpr)
					if ok && selector.Sel.Name == "fd" {
						if receiver, ok := selector.X.(*ast.Ident); ok && receiver.Name == "o" {
							ownershipClear = typed.Pos()
						}
					}
				}
			case *ast.CallExpr:
				if selector, ok := typed.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "Close" {
					if receiver, ok := selector.X.(*ast.Ident); ok && receiver.Name == "unix" {
						closeCalls++
						closeCall = typed.Pos()
					}
				}
			}
			return true
		})
		if closeCalls != 1 || ownershipClear == token.NoPos || ownershipClear >= closeCall {
			t.Fatal("owned publication FD must clear ownership before one close syscall")
		}
		ownedCloseFound = true
	}
	if !ownedCloseFound {
		t.Fatal("owned publication FD close helper missing")
	}
	permitSource := mustReadReliableSubmitSource(t, "replay_key_use_sqlite.go")
	if reason := replayPermitIssuerViolation(permitSource); reason != "" {
		t.Fatalf("issuing-store permit guard: %s", reason)
	}
	for _, mutant := range []struct {
		name, old, replacement string
	}{
		{"missing_issuer_assignment", "issuer: s, ", ""},
		{"missing_issuer_comparison", "p.issuer == issuer && ", ""},
		{"sqlite_issuer_field", "issuer       claimStore", "issuer       *sqliteClaimStore"},
		{"sqlite_issuer_parameter", "consume(issuer claimStore,", "consume(issuer *sqliteClaimStore,"},
	} {
		changed := strings.Replace(permitSource, mutant.old, mutant.replacement, 1)
		if changed == permitSource || replayPermitIssuerViolation(changed) == "" {
			t.Fatalf("issuing-store guard accepted %s mutant", mutant.name)
		}
	}

	sources := reliableSubmitProductionSources(t)
	assertNoSQLiteBackendReference(t, sources)

	storeSource := mustReadReliableSubmitSource(t, "store.go")
	assertContainsUnexportedPort(t, storeSource)
	assertContainsNoneInSource(t, "claimStore common port", storeSource,
		"Backup",
		"*sql.DB",
		"*sql.Tx",
		"pgx",
		"SQLSTATE",
		"DSN",
		"Save(",
		"Delete(",
		"List(",
	)

	recordSource := mustReadReliableSubmitSource(t, "durable_record.go")
	assertContainsNoneInSource(t, "durable record phase storage", recordSource,
		"interface{}",
		"any `",
		"MarshalJSON",
		"UnmarshalJSON",
		"Value()",
		"Scan(",
	)
	recordFile, _ := mustParseReliableSubmitSource(t, "durable_record.go")
	assertDurableRecordDoesNotStoreClaimPhase(t, recordFile)
	for _, required := range []string{
		"type durablePhaseTag uint8",
		"type durablePhaseSnapshot struct",
		"func durablePhaseSnapshotFromPhase(phase ClaimPhase) (ClaimID, BoundPlan, durablePhaseSnapshot, error)",
		"func (s durablePhaseSnapshot) hydrate(claim ClaimID, plan BoundPlan) (ClaimPhase, error)",
		"NewPendingBeforeAssignment",
		"AssignRun",
		"NewAccepted",
		"NewProvablyNotAcceptedAfterAssignment",
	} {
		if !strings.Contains(recordSource, required) {
			t.Fatalf("durable record codec missing %q", required)
		}
	}

	repoRoot := reliableSubmitRepoRoot()
	assertNoSQLiteOutsideReliableSubmitPackage(t, repoRoot)
	assertNoReliableSubmitRuntimeWiring(t, repoRoot)
	assertNoReliableSubmitConfigFields(t, repoRoot)
}

// replayPermitIssuerViolation checks only the finite private grant path. The
// issuer is the store object that committed the grant, never a path or key ID.
func replayPermitIssuerViolation(source string) string {
	file, err := parser.ParseFile(token.NewFileSet(), "replay_key_use_sqlite.go", source, 0)
	if err != nil {
		return "permit source did not parse"
	}
	for _, imported := range file.Imports {
		path, err := strconv.Unquote(imported.Path.Value)
		if err != nil {
			return "permit import did not parse"
		}
		switch path {
		case "encoding/json", "encoding/gob", "encoding/xml", "path", "path/filepath":
			return "permit source gained serialization or path authority"
		}
	}
	var reserve, consume, storeConsume *ast.FuncDecl
	issuerFields := 0
	for _, declaration := range file.Decls {
		switch typed := declaration.(type) {
		case *ast.GenDecl:
			for _, spec := range typed.Specs {
				definition, ok := spec.(*ast.TypeSpec)
				if !ok || definition.Name.Name != "privateSealPermit" {
					continue
				}
				fields, ok := definition.Type.(*ast.StructType)
				if !ok {
					return "permit is not a struct"
				}
				for _, field := range fields.Fields.List {
					if field.Tag != nil {
						return "permit gained a serialization tag"
					}
					for _, name := range field.Names {
						if name.Name != "issuer" {
							continue
						}
						store, ok := field.Type.(*ast.Ident)
						if !ok || store.Name != "claimStore" {
							return "issuer is not the exact port store type"
						}
						issuerFields++
					}
				}
			}
		case *ast.FuncDecl:
			receiver := replayPermitReceiverName(typed)
			if receiver == "privateSealPermit" && typed.Name.IsExported() {
				return "permit gained an exported method"
			}
			if typed.Name.IsExported() {
				exposesPermit := false
				ast.Inspect(typed.Type, func(node ast.Node) bool {
					name, ok := node.(*ast.Ident)
					if ok && name.Name == "privateSealPermit" {
						exposesPermit = true
					}
					return true
				})
				if exposesPermit {
					return "permit gained an exported accessor"
				}
			}
			switch {
			case receiver == "sqliteClaimStore" && typed.Name.Name == "reserveReplaySealUseWithScope":
				reserve = typed
			case receiver == "privateSealPermit" && typed.Name.Name == "consume":
				consume = typed
			case receiver == "sqliteClaimStore" && typed.Name.Name == "consumeReplaySealPermit":
				storeConsume = typed
			}
		}
	}
	if issuerFields != 1 || reserve == nil || consume == nil || storeConsume == nil {
		return "finite permit owner or methods are missing"
	}
	var allLiterals int
	ast.Inspect(file, func(node ast.Node) bool {
		literal, ok := node.(*ast.CompositeLit)
		if !ok {
			return true
		}
		kind, ok := literal.Type.(*ast.Ident)
		if ok && kind.Name == "privateSealPermit" {
			allLiterals++
		}
		return true
	})
	if allLiterals != 1 {
		return "permit construction escaped the single grant site"
	}
	var commitChecked token.Pos
	for _, statement := range reserve.Body.List {
		condition, ok := statement.(*ast.IfStmt)
		if !ok || condition.Init == nil || len(condition.Body.List) != 1 {
			continue
		}
		assignment, ok := condition.Init.(*ast.AssignStmt)
		if !ok || len(assignment.Rhs) != 1 {
			continue
		}
		call, ok := assignment.Rhs[0].(*ast.CallExpr)
		if !ok {
			continue
		}
		name, ok := call.Fun.(*ast.Ident)
		if !ok || name.Name != "commitGrant" {
			continue
		}
		comparison, ok := condition.Cond.(*ast.BinaryExpr)
		if !ok || comparison.Op != token.NEQ {
			return "grant commit result is not checked"
		}
		failure, ok := condition.Body.List[0].(*ast.ReturnStmt)
		if !ok || len(failure.Results) != 2 {
			return "grant commit failure does not return without a permit"
		}
		first, firstOK := failure.Results[0].(*ast.Ident)
		second, secondOK := failure.Results[1].(*ast.Ident)
		if !firstOK || !secondOK || first.Name != "nil" || second.Name != "err" {
			return "grant commit failure can return a permit"
		}
		commitChecked = condition.End()
	}
	if commitChecked == token.NoPos {
		return "known successful grant commit is missing"
	}
	var issued token.Pos
	var assignments int
	ast.Inspect(reserve.Body, func(node ast.Node) bool {
		literal, ok := node.(*ast.CompositeLit)
		if !ok {
			return true
		}
		kind, ok := literal.Type.(*ast.Ident)
		if !ok || kind.Name != "privateSealPermit" {
			return true
		}
		issued = literal.Pos()
		for _, element := range literal.Elts {
			pair, ok := element.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			key, keyOK := pair.Key.(*ast.Ident)
			value, valueOK := pair.Value.(*ast.Ident)
			if keyOK && valueOK && key.Name == "issuer" && value.Name == "s" {
				assignments++
			}
		}
		return true
	})
	if assignments != 1 || issued <= commitChecked {
		return "permit issuer was not assigned after known commit"
	}
	if len(consume.Type.Params.List) == 0 {
		return "permit consumption has no issuer argument"
	}
	firstParameter := consume.Type.Params.List[0]
	firstType, ok := firstParameter.Type.(*ast.Ident)
	if !ok || len(firstParameter.Names) != 1 || firstParameter.Names[0].Name != "issuer" {
		return "permit consumption lacks exact issuer parameter"
	}
	if firstType.Name != "claimStore" {
		return "permit consumption accepts non-port issuer"
	}
	var burned token.Pos
	var compared token.Pos
	var nonNil token.Pos
	ast.Inspect(consume.Body, func(node ast.Node) bool {
		switch typed := node.(type) {
		case *ast.AssignStmt:
			if len(typed.Lhs) != 1 || len(typed.Rhs) != 1 {
				break
			}
			left, ok := typed.Lhs[0].(*ast.SelectorExpr)
			if !ok || !replayPermitSelector(left, "p", "used") {
				break
			}
			right, ok := typed.Rhs[0].(*ast.Ident)
			if ok && right.Name == "true" {
				burned = typed.Pos()
			}
		case *ast.ReturnStmt:
			if len(typed.Results) != 1 {
				break
			}
			ast.Inspect(typed.Results[0], func(child ast.Node) bool {
				binary, ok := child.(*ast.BinaryExpr)
				if !ok {
					return true
				}
				if binary.Op == token.LOR {
					compared = token.NoPos
					nonNil = token.NoPos
					return false
				}
				left, leftOK := binary.X.(*ast.SelectorExpr)
				right, rightOK := binary.Y.(*ast.Ident)
				if binary.Op == token.EQL && leftOK && rightOK &&
					replayPermitSelector(left, "p", "issuer") && right.Name == "issuer" {
					compared = typed.Pos()
				}
				if binary.Op == token.NEQ {
					ident, ok := binary.X.(*ast.Ident)
					nilIdent, nilOK := binary.Y.(*ast.Ident)
					if ok && nilOK && ident.Name == "issuer" && nilIdent.Name == "nil" {
						nonNil = typed.Pos()
					}
				}
				return true
			})
		}
		return true
	})
	if burned == token.NoPos || compared <= burned || nonNil != compared {
		return "permit is not burned before exact issuer comparison"
	}
	var passedIssuer int
	ast.Inspect(storeConsume.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || !replayPermitSelector(selector, "permit", "consume") {
			return true
		}
		first, ok := call.Args[0].(*ast.Ident)
		if ok && first.Name == "s" {
			passedIssuer++
		}
		return true
	})
	if passedIssuer != 1 {
		return "key-use authority did not pass its own store to consumption"
	}
	return ""
}

func replayPermitReceiverName(function *ast.FuncDecl) string {
	if function.Recv == nil || len(function.Recv.List) != 1 {
		return ""
	}
	value := function.Recv.List[0].Type
	if pointer, ok := value.(*ast.StarExpr); ok {
		value = pointer.X
	}
	name, ok := value.(*ast.Ident)
	if !ok {
		return ""
	}
	return name.Name
}

func replayPermitSelector(selector *ast.SelectorExpr, receiver string, name string) bool {
	value, ok := selector.X.(*ast.Ident)
	return ok && value.Name == receiver && selector.Sel.Name == name
}

func assertPureModelImports(t *testing.T, file *ast.File) {
	t.Helper()

	for _, imported := range file.Imports {
		importPath, err := strconv.Unquote(imported.Path.Value)
		if err != nil {
			t.Fatalf("unquote import path: %v", err)
		}

		for _, forbidden := range []string{
			"net/http",
			"database/sql",
			"os",
			"io",
			"io/fs",
			"path",
			"path/filepath",
			"time",
			"reflect",
			"sync",
			"sync/atomic",
			"encoding/json",
			"encoding/xml",
		} {
			if importPath == forbidden {
				t.Fatalf("pure reliable-submit model must not import %q", importPath)
			}
		}
		for _, forbiddenFragment := range []string{
			"execution-substrate/",
			"nomad",
			"yaml",
			"gorm",
			"sqlite",
		} {
			if strings.Contains(strings.ToLower(importPath), forbiddenFragment) {
				t.Fatalf("pure reliable-submit model import %q violates %q", importPath, forbiddenFragment)
			}
		}
	}
}

func mustParseReliableSubmitSource(t *testing.T, path string) (*ast.File, string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	file, err := parser.ParseFile(token.NewFileSet(), path, data, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return file, string(data)
}

func mustReadReliableSubmitSource(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func assertBackendNeutralPersistenceImports(t *testing.T, path string, file *ast.File) {
	t.Helper()
	for _, imported := range file.Imports {
		importPath := unquoteImportPath(t, imported)
		for _, forbidden := range []string{
			"database/sql",
			"modernc.org/sqlite",
			"net/http",
			"os",
			"io",
			"io/fs",
			"path",
			"path/filepath",
			"sync",
			"encoding/json",
			"encoding/xml",
		} {
			if importPath == forbidden {
				t.Fatalf("%s must remain backend-neutral and must not import %q", path, importPath)
			}
		}
		for _, forbiddenFragment := range []string{
			"pgx",
			"postgres",
			"nomad",
			"coordinator",
			"bridge",
			"yaml",
			"gorm",
		} {
			if strings.Contains(strings.ToLower(importPath), forbiddenFragment) {
				t.Fatalf("%s import %q violates backend-neutral guardrail %q", path, importPath, forbiddenFragment)
			}
		}
	}
}

func assertSQLiteSpecificImports(t *testing.T, path string, file *ast.File) {
	t.Helper()
	for _, imported := range file.Imports {
		importPath := unquoteImportPath(t, imported)
		for _, forbiddenFragment := range []string{
			"pgx",
			"postgres",
			"nomad",
			"coordinator",
			"bridge",
			"yaml",
			"gorm",
		} {
			if strings.Contains(strings.ToLower(importPath), forbiddenFragment) {
				t.Fatalf("%s import %q violates SQLite implementation guardrail %q", path, importPath, forbiddenFragment)
			}
		}
	}
}

func assertFixtureTerminalEvidenceFields(t *testing.T, file *ast.File) {
	t.Helper()
	want := map[string]string{
		"":        "privateReplayRedacted",
		"claim":   "ClaimID",
		"run":     "FixtureRunRef",
		"marker":  "FixtureFactRef",
		"fact":    "FixtureFactRef",
		"outcome": "fixtureTerminalOutcome",
		"receipt": "FixtureReceiptRef",
	}
	found := false
	ast.Inspect(file, func(node ast.Node) bool {
		spec, ok := node.(*ast.TypeSpec)
		if !ok || spec.Name.Name != "FixtureTerminalEvidence" {
			return true
		}
		found = true
		aggregate, ok := spec.Type.(*ast.StructType)
		if !ok || len(aggregate.Fields.List) != len(want) {
			t.Fatal("fixture terminal evidence aggregate changed")
		}
		for _, field := range aggregate.Fields.List {
			if len(field.Names) > 1 {
				t.Fatal("fixture terminal evidence fields must be individually bound")
			}
			name := ""
			if len(field.Names) == 1 {
				name = field.Names[0].Name
			}
			typ, ok := field.Type.(*ast.Ident)
			if !ok || want[name] != typ.Name {
				t.Fatalf("unexpected fixture terminal assertion field %q", name)
			}
			delete(want, name)
		}
		return false
	})
	if !found || len(want) != 0 {
		t.Fatal("complete private terminal evidence field inventory not found")
	}
}

func assertNoPublicStorageSurface(t *testing.T, path string, file *ast.File) {
	t.Helper()
	for _, decl := range file.Decls {
		switch typed := decl.(type) {
		case *ast.GenDecl:
			for _, spec := range typed.Specs {
				typeSpec, ok := spec.(*ast.TypeSpec)
				if !ok || !typeSpec.Name.IsExported() {
					continue
				}
				name := typeSpec.Name.Name
				if path == "durable_service.go" && (name == "FixtureRecordIntent" || name == "FixtureRecordStaging" ||
					name == "FixtureRecordMarker" || name == "FixtureRecordProvider" || name == "FixtureRecordReconciliation") {
					continue
				}
				if strings.Contains(name, "Store") ||
					strings.Contains(name, "Repository") ||
					strings.Contains(name, "Persistence") ||
					strings.Contains(name, "Record") ||
					strings.Contains(name, "Codec") {
					t.Fatalf("%s exposes storage type %s", path, name)
				}
			}
		case *ast.FuncDecl:
			if typed.Name.IsExported() {
				name := typed.Name.Name
				if strings.Contains(name, "Store") ||
					strings.Contains(name, "Repository") ||
					strings.Contains(name, "Persistence") ||
					strings.Contains(name, "Record") ||
					strings.Contains(name, "Codec") {
					t.Fatalf("%s exposes storage function %s", path, name)
				}
			}
		}
	}
}

func assertDurableRecordDoesNotStoreClaimPhase(t *testing.T, file *ast.File) {
	t.Helper()
	found := false
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, spec := range gen.Specs {
			typeSpec, ok := spec.(*ast.TypeSpec)
			if !ok || typeSpec.Name.Name != "durableClaimRecord" {
				continue
			}
			found = true
			structType, ok := typeSpec.Type.(*ast.StructType)
			if !ok {
				t.Fatalf("durableClaimRecord must remain a struct")
			}
			for _, field := range structType.Fields.List {
				ident, ok := field.Type.(*ast.Ident)
				if ok && ident.Name == "ClaimPhase" {
					t.Fatalf("durableClaimRecord must not store ClaimPhase interface fields")
				}
			}
		}
	}
	if !found {
		t.Fatalf("durableClaimRecord type not found")
	}
}

func assertNoForbiddenPersistenceSource(t *testing.T, path string, source string) {
	t.Helper()
	assertContainsNoneInSource(t, path, source,
		"net/http",
		"Nomad",
		"nomad",
		"Coordinator",
		"Bridge",
		"pgx",
		"postgres",
		"SQLSTATE",
		"dsn",
		"DTO",
		"json:",
		"yaml:",
		"gorm:",
	)
}

func assertNoPostgreSQLSource(t *testing.T, path string, source string) {
	t.Helper()
	assertContainsNoneInSource(t, path, strings.ToLower(source),
		"pgx",
		"postgres",
		"sqlstate",
	)
}

func assertContainsUnexportedPort(t *testing.T, source string) {
	t.Helper()
	for _, required := range []string{
		"type claimStore interface",
		"establishClaim(ctx context.Context, cmd establishClaimCommand) (establishClaimStoreResult, error)",
		"loadClaim(ctx context.Context, query loadClaimQuery) (durableClaimRecord, error)",
		"compareAndSwapClaim(ctx context.Context, cmd compareAndSwapClaimCommand) (compareAndSwapClaimStoreResult, error)",
	} {
		if !strings.Contains(source, required) {
			t.Fatalf("claimStore port missing %q", required)
		}
	}
}

func assertContainsNoneInSource(t *testing.T, label string, source string, forbidden ...string) {
	t.Helper()
	for _, phrase := range forbidden {
		if strings.Contains(source, phrase) {
			t.Fatalf("%s must not contain %q", label, phrase)
		}
	}
}

// SQLite's locks on the database file end when this process closes any other
// descriptor of that file, see claimDatabaseName. So the package lists here
// every import, every call that can open a file, every use of the file's name
// and every start of a transaction. A new one fails until somebody has looked
// at it: does it open the database file beside SQLite, or write in a
// transaction that startWrite did not start?
func TestOnlySQLiteOpensTheDatabaseFile(t *testing.T) {
	// What gives nobody a descriptor of a named file, besides the constants.
	opensNothing := strings.Fields(`os.Chmod os.ErrNotExist os.Getgid os.Getuid os.Lstat os.MkdirAll os.ModeSymlink os.NewFile
		os.PathSeparator os.Truncate syscall.Stat_t unix.Close unix.Fchmod unix.Fstat unix.Fstatat unix.Fsync unix.Lstat unix.Read
		unix.Seek unix.Stat_t unix.Write`)
	// Our own function that opens the file it is given.
	const candidate = "openReplayReadOnlyCandidate"
	want := []string{
		`allocateReplayObject: unix.Openat(c.parentFD, name, unix.O_CREAT|unix.O_EXCL|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)`,
		`beginRead: conn.ExecContext(ctx, "BEGIN")`,
		`checkObjectBudget: unix.Openat(c.parentFD, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)`,
		`checkParents: unix.Open(c.rootPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)`,
		`checkParents: unix.Openat(visibleObjects, "v1", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)`,
		`checkParents: unix.Openat(visibleRoot, "objects", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)`,
		`checkPublishedRef: openReplayReadOnlyCandidate(c.parentFD, basename)`,
		`checkPublishedRef: openReplayReadOnlyCandidate(c.parentFD, basename)`,
		`openObject: openReplayReadOnlyCandidate(a.issuer.base.parentFD, a.record.replay.ref[11:])`,
		`openReplayClaimStore: filepath.Join(root, claimDatabaseName)`,
		`openReplayCustody: openReplayReadOnlyCandidate(rootFD, "synthetic-replay-v1.marker")`,
		`openReplayCustody: unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)`,
		`openReplayCustody: unix.Openat(objectsFD, "v1", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)`,
		`openReplayCustody: unix.Openat(rootFD, "objects", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)`,
		`openReplayReadOnlyCandidate: openReplayReadOnlyCandidate`,
		`openReplayReadOnlyCandidate: unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)`,
		`outside a function: "reliable-submit.sqlite3"`,
		`outside a function: claimDatabaseName`,
		`publishReplayOriginal: openReplayReadOnlyCandidate(c.parentFD, visibleName)`,
		`qualify: unix.Fstatat(c.base.rootFD, claimDatabaseName, &visible, unix.AT_SYMLINK_NOFOLLOW)`,
		`qualifyOperationalOpening: conn.ExecContext(ctx, "BEGIN")`,
		`startWrite: conn.ExecContext(ctx, "BEGIN IMMEDIATE")`,
	}
	wantImports := strings.Fields(`bytes context crypto/aes crypto/cipher crypto/hmac crypto/rand crypto/sha256 crypto/subtle
		database/sql database/sql/driver encoding/binary encoding/hex errors fmt golang.org/x/sys/unix io math modernc.org/sqlite
		net/url os path/filepath strconv strings sync sync/atomic syscall time unicode/utf8`)
	var got []string
	imports := map[string]bool{}
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		files := token.NewFileSet()
		file, err := parser.ParseFile(files, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, imported := range file.Imports {
			if imported.Name != nil && imported.Name.Name != "_" {
				t.Errorf("%s imports %s under another name", name, imported.Path.Value)
			}
			imports[unquoteImportPath(t, imported)] = true
		}
		for _, declaration := range file.Decls {
			where := "outside a function"
			if function, ok := declaration.(*ast.FuncDecl); ok {
				where = function.Name.Name
			}
			// The call that the node is in, or the node when it is in none.
			record := func(node ast.Node, calls []*ast.CallExpr) {
				if len(calls) != 0 {
					node = calls[len(calls)-1]
				}
				var text strings.Builder
				if err := format.Node(&text, files, node); err != nil {
					t.Fatal(err)
				}
				got = append(got, where+": "+text.String())
			}
			var calls []*ast.CallExpr // the calls around the node, the innermost last
			ast.PreorderStack(declaration, nil, func(node ast.Node, stack []ast.Node) bool {
				calls = calls[:0]
				for _, outer := range stack {
					if call, ok := outer.(*ast.CallExpr); ok {
						calls = append(calls, call)
					}
				}
				switch node := node.(type) {
				case *ast.SelectorExpr:
					pkg, _ := node.X.(*ast.Ident)
					may := pkg != nil && (pkg.Name == "os" || pkg.Name == "unix" || pkg.Name == "syscall") &&
						strings.ToUpper(node.Sel.Name) != node.Sel.Name && !slices.Contains(opensNothing, pkg.Name+"."+node.Sel.Name)
					if may || node.Sel.Name == "Begin" || node.Sel.Name == "BeginTx" {
						record(node, calls)
					}
				case *ast.Ident:
					if node.Name == candidate || node.Name == "claimDatabaseName" {
						record(node, calls)
					}
				case *ast.BasicLit:
					value, _ := strconv.Unquote(node.Value)
					if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(value)), "BEGIN") || strings.Contains(value, "reliable-submit.sqlite3") {
						record(node, calls)
					}
				}
				return true
			})
		}
	}
	slices.Sort(got)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("the calls are now:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if now := slices.Sorted(maps.Keys(imports)); !slices.Equal(now, wantImports) {
		t.Errorf("the imports are now %q, want %q", now, wantImports)
	}
}

var allowedSQLitePortNames = map[string]bool{
	"PrivateReplayKeys":             true,
	"privateSealPermit":             true,
	"replayClaimDescriptor":         true,
	"newProgressInitialClaim":       true,
	"newReplayDurableClaimRecord":   true,
	"replayObjectRefValid":          true,
	"rejectSymlinkPath":             true,
	"fmtHex":                        true,
	"openReplayClaimStore":          true,
	"openOperationalDatabaseAnchor": true,
}

var portBackendFiles = map[string]bool{
	"replay_custody_file.go":   true,
	"operational_admission.go": true,
	"operational_handoff.go":   true,
	"operational_retention.go": true,
	"durable_service.go":       true,
	"store.go":                 true,
}

func reliableSubmitProductionSources(t *testing.T) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read reliable-submit package sources: %v", err)
	}
	sources := map[string]string{}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		sources[name] = string(data)
	}
	return sources
}

func isSQLiteNamedFile(name string) bool {
	return strings.Contains(strings.ToLower(filepath.Base(name)), "sqlite")
}

func receiverBaseName(expr ast.Expr) string {
	switch typed := expr.(type) {
	case *ast.StarExpr:
		return receiverBaseName(typed.X)
	case *ast.IndexExpr:
		return receiverBaseName(typed.X)
	case *ast.Ident:
		return typed.Name
	}
	return ""
}

func looksLikeSQLText(text string) bool {
	upper := strings.ToUpper(strings.TrimSpace(text))
	if upper == "" {
		return false
	}
	words := map[string]bool{}
	for _, word := range strings.FieldsFunc(upper, func(r rune) bool {
		return !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_')
	}) {
		words[word] = true
	}
	if (words["SELECT"] && words["FROM"]) || (words["INSERT"] && words["INTO"]) ||
		(words["REPLACE"] && words["INTO"]) || (words["UPDATE"] && words["SET"]) ||
		(words["DELETE"] && words["FROM"]) || (words["DROP"] && words["TABLE"]) ||
		(words["ALTER"] && words["TABLE"]) || (words["CREATE"] && words["TABLE"]) {
		return true
	}
	fields := strings.FieldsFunc(upper, func(r rune) bool { return r < 'A' || r > 'Z' })
	if len(fields) == 0 {
		return false
	}
	switch fields[0] {
	case "VACUUM", "PRAGMA", "ATTACH", "DETACH", "BEGIN", "COMMIT", "ROLLBACK",
		"SELECT", "INSERT", "UPDATE", "DELETE", "REPLACE", "ALTER", "CREATE", "DROP":
		return true
	case "WITH":
		return words["SELECT"] || words["UPDATE"] || words["INSERT"] || words["DELETE"]
	}
	return false
}

// reliableSubmitPortViolations lists what breaks the backend-port boundary:
// only sqlite-named production files may import database/sql or SQLite; a
// shared file may use only the allowlisted package-level names declared in
// sqlite files and OperationalCustody.qualify; no type it names may reach a
// database/sql handle through an alias or struct field; it may not assert to
// an interface outside the pure model, use any or an empty interface, declare
// a package-level function variable, or carry SQLite or SQL text.
func reliableSubmitPortViolations(sources map[string]string) []string {
	var violations []string
	add := func(format string, args ...any) {
		violations = append(violations, fmt.Sprintf(format, args...))
	}
	names := make([]string, 0, len(sources))
	for name := range sources {
		names = append(names, name)
	}
	sort.Strings(names)
	parsed := map[string]*ast.File{}
	for _, name := range names {
		file, err := parser.ParseFile(token.NewFileSet(), name, sources[name], parser.ParseComments)
		if err != nil {
			add("%s: parse source: %v", name, err)
			continue
		}
		parsed[name] = file
	}
	for _, name := range names {
		file := parsed[name]
		if file == nil {
			continue
		}
		for _, imported := range file.Imports {
			importPath, err := strconv.Unquote(imported.Path.Value)
			if err != nil {
				add("%s: unquote import: %v", name, err)
				continue
			}
			lower := strings.ToLower(importPath)
			if (importPath == "database/sql" || strings.Contains(lower, "sqlite")) &&
				!isSQLiteNamedFile(name) && !portBackendFiles[name] {
				add("%s: only sqlite-named files may import %s", name, importPath)
			}
			if portBackendFiles[name] && (importPath == "database/sql" || strings.Contains(lower, "sqlite")) {
				add("%s: backend-port file must not import %s", name, importPath)
			}
		}
	}

	type typeDeclaration struct {
		file string
		expr ast.Expr
	}
	allTypeDecls := map[string][]typeDeclaration{}
	fieldTypes := func(fields *ast.FieldList) []ast.Expr {
		if fields == nil {
			return nil
		}
		var out []ast.Expr
		for _, field := range fields.List {
			out = append(out, field.Type)
		}
		return out
	}
	typeExprs := map[string]ast.Expr{}
	typeDeclFile := map[string]string{}
	packageFuncNames := map[string]bool{}
	packageFunctionResults := map[string][][]ast.Expr{}
	methodFunctionResults := map[string][][]ast.Expr{}
	for _, name := range names {
		file := parsed[name]
		if file == nil {
			continue
		}
		ast.Inspect(file, func(node ast.Node) bool {
			typeSpec, ok := node.(*ast.TypeSpec)
			if !ok {
				return true
			}
			allTypeDecls[typeSpec.Name.Name] = append(allTypeDecls[typeSpec.Name.Name],
				typeDeclaration{file: name, expr: typeSpec.Type})
			return true
		})
		for _, decl := range file.Decls {
			if function, ok := decl.(*ast.FuncDecl); ok {
				results := fieldTypes(function.Type.Results)
				if function.Recv == nil || len(function.Recv.List) == 0 {
					packageFuncNames[function.Name.Name] = true
					packageFunctionResults[function.Name.Name] = append(packageFunctionResults[function.Name.Name], results)
				} else {
					methodFunctionResults[function.Name.Name] = append(methodFunctionResults[function.Name.Name], results)
				}
			}
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.TYPE {
				continue
			}
			for _, spec := range gen.Specs {
				typeSpec, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				typeName := typeSpec.Name.Name
				typeExprs[typeName] = typeSpec.Type
				typeDeclFile[typeName] = name
			}
		}
	}
	sqlitePackageNames := map[string]bool{}
	nonSQLiteReceiverMethods := map[string]map[string]bool{}
	for _, name := range names {
		if !isSQLiteNamedFile(name) {
			continue
		}
		file := parsed[name]
		if file == nil {
			continue
		}
		for _, decl := range file.Decls {
			switch typed := decl.(type) {
			case *ast.FuncDecl:
				if typed.Recv == nil || len(typed.Recv.List) == 0 {
					sqlitePackageNames[typed.Name.Name] = true
					continue
				}
				receiver := receiverBaseName(typed.Recv.List[0].Type)
				if receiver != "" {
					if declared, ok := typeDeclFile[receiver]; ok && !isSQLiteNamedFile(declared) {
						if nonSQLiteReceiverMethods[typed.Name.Name] == nil {
							nonSQLiteReceiverMethods[typed.Name.Name] = map[string]bool{}
						}
						nonSQLiteReceiverMethods[typed.Name.Name][receiver] = true
					}
				}
			case *ast.GenDecl:
				if typed.Tok == token.IMPORT {
					continue
				}
				for _, spec := range typed.Specs {
					switch value := spec.(type) {
					case *ast.TypeSpec:
						sqlitePackageNames[value.Name.Name] = true
					case *ast.ValueSpec:
						for _, identifier := range value.Names {
							sqlitePackageNames[identifier.Name] = true
						}
					}
				}
			}
		}
	}

	var sqlHandleReached func(ast.Expr, map[string]bool) string
	sqlHandleReached = func(expr ast.Expr, stack map[string]bool) string {
		switch typed := expr.(type) {
		case *ast.ParenExpr:
			return sqlHandleReached(typed.X, stack)
		case *ast.StarExpr:
			return sqlHandleReached(typed.X, stack)
		case *ast.ArrayType:
			return sqlHandleReached(typed.Elt, stack)
		case *ast.MapType:
			if handle := sqlHandleReached(typed.Key, stack); handle != "" {
				return handle
			}
			return sqlHandleReached(typed.Value, stack)
		case *ast.ChanType:
			return sqlHandleReached(typed.Value, stack)
		case *ast.Ellipsis:
			return sqlHandleReached(typed.Elt, stack)
		case *ast.IndexExpr:
			if handle := sqlHandleReached(typed.X, stack); handle != "" {
				return handle
			}
			return sqlHandleReached(typed.Index, stack)
		case *ast.IndexListExpr:
			if handle := sqlHandleReached(typed.X, stack); handle != "" {
				return handle
			}
			for _, index := range typed.Indices {
				if handle := sqlHandleReached(index, stack); handle != "" {
					return handle
				}
			}
		case *ast.SelectorExpr:
			pkg, ok := typed.X.(*ast.Ident)
			if ok && pkg.Name == "sql" {
				return typed.Sel.Name
			}
		case *ast.Ident:
			target, ok := typeExprs[typed.Name]
			if !ok || stack[typed.Name] {
				return ""
			}
			stack[typed.Name] = true
			defer delete(stack, typed.Name)
			return sqlHandleReached(target, stack)
		case *ast.FuncType:
			checkFields := func(fields *ast.FieldList) string {
				if fields == nil {
					return ""
				}
				for _, field := range fields.List {
					if handle := sqlHandleReached(field.Type, stack); handle != "" {
						return handle
					}
				}
				return ""
			}
			if handle := checkFields(typed.Params); handle != "" {
				return handle
			}
			return checkFields(typed.Results)
		case *ast.StructType:
			if typed.Fields == nil {
				return ""
			}
			for _, field := range typed.Fields.List {
				if handle := sqlHandleReached(field.Type, stack); handle != "" {
					return handle
				}
			}
		case *ast.InterfaceType:
			if typed.Methods == nil {
				return ""
			}
			for _, method := range typed.Methods.List {
				if handle := sqlHandleReached(method.Type, stack); handle != "" {
					return handle
				}
			}
		}
		return ""
	}

	var underlyingTypeViolation func(ast.Expr, map[string]bool) (string, string)
	underlyingTypeViolation = func(expr ast.Expr, stack map[string]bool) (string, string) {
		switch typed := expr.(type) {
		case *ast.ParenExpr:
			return underlyingTypeViolation(typed.X, stack)
		case *ast.InterfaceType:
			return "interface", ""
		case *ast.SelectorExpr:
			return "qualified", ""
		case *ast.Ident:
			declarations := allTypeDecls[typed.Name]
			if len(declarations) == 0 || stack[typed.Name] {
				return "", ""
			}
			stack[typed.Name] = true
			defer delete(stack, typed.Name)
			for _, declaration := range declarations {
				if declaration.file == "model.go" {
					continue
				}
				if kind, _ := underlyingTypeViolation(declaration.expr, stack); kind != "" {
					return kind, typed.Name
				}
			}
		}
		return "", ""
	}

	var typeExpressionViolation func(ast.Expr) (string, string)
	typeExpressionViolation = func(expr ast.Expr) (string, string) {
		switch typed := expr.(type) {
		case *ast.ParenExpr:
			return typeExpressionViolation(typed.X)
		case *ast.InterfaceType:
			return "unnamed", ""
		case *ast.SelectorExpr:
			return "qualified", ""
		case *ast.Ident:
			for _, declaration := range allTypeDecls[typed.Name] {
				if declaration.file == "model.go" {
					continue
				}
				kind, _ := underlyingTypeViolation(declaration.expr, map[string]bool{typed.Name: true})
				switch kind {
				case "interface":
					return "named", typed.Name
				case "qualified":
					return "qualified", typed.Name
				}
			}
		}
		return "", ""
	}

	var typeHoldsFunction func(ast.Expr, map[string]bool) bool
	typeHoldsFunction = func(expr ast.Expr, stack map[string]bool) bool {
		switch typed := expr.(type) {
		case *ast.ParenExpr:
			return typeHoldsFunction(typed.X, stack)
		case *ast.FuncType:
			return true
		case *ast.StarExpr:
			return typeHoldsFunction(typed.X, stack)
		case *ast.ArrayType:
			return typeHoldsFunction(typed.Elt, stack)
		case *ast.MapType:
			return typeHoldsFunction(typed.Key, stack) || typeHoldsFunction(typed.Value, stack)
		case *ast.ChanType:
			return typeHoldsFunction(typed.Value, stack)
		case *ast.StructType:
			if typed.Fields == nil {
				return false
			}
			for _, field := range typed.Fields.List {
				if typeHoldsFunction(field.Type, stack) {
					return true
				}
			}
		case *ast.Ident:
			declarations := allTypeDecls[typed.Name]
			if len(declarations) == 0 || stack[typed.Name] {
				return false
			}
			stack[typed.Name] = true
			defer delete(stack, typed.Name)
			for _, declaration := range declarations {
				if typeHoldsFunction(declaration.expr, stack) {
					return true
				}
			}
		}
		return false
	}

	var resultsHoldFunction func(*ast.FieldList) bool
	resultsHoldFunction = func(fields *ast.FieldList) bool {
		if fields == nil {
			return false
		}
		for _, field := range fields.List {
			if typeHoldsFunction(field.Type, map[string]bool{}) {
				return true
			}
		}
		return false
	}

	var callHoldsFunction func(*ast.CallExpr, map[string]bool) bool
	var valueHoldsFunction func(ast.Expr, map[string]bool) bool
	callHoldsFunction = func(call *ast.CallExpr, stack map[string]bool) bool {
		fun := call.Fun
		for {
			paren, ok := fun.(*ast.ParenExpr)
			if !ok {
				break
			}
			fun = paren.X
		}
		switch callee := fun.(type) {
		case *ast.FuncLit:
			return resultsHoldFunction(callee.Type.Results)
		case *ast.Ident:
			switch callee.Name {
			case "new", "make":
				if len(call.Args) > 0 && typeHoldsFunction(call.Args[0], map[string]bool{}) {
					return true
				}
				return false
			case "append":
				for _, argument := range call.Args {
					if valueHoldsFunction(argument, stack) || typeHoldsFunction(argument, map[string]bool{}) {
						return true
					}
				}
				return false
			}
			for _, resultTypes := range packageFunctionResults[callee.Name] {
				for _, resultType := range resultTypes {
					if typeHoldsFunction(resultType, map[string]bool{}) {
						return true
					}
				}
			}
			return false
		case *ast.SelectorExpr:
			for _, resultTypes := range methodFunctionResults[callee.Sel.Name] {
				for _, resultType := range resultTypes {
					if typeHoldsFunction(resultType, map[string]bool{}) {
						return true
					}
				}
			}
			return false
		case *ast.ArrayType, *ast.MapType, *ast.StructType, *ast.FuncType, *ast.ChanType, *ast.StarExpr:
			return typeHoldsFunction(callee, map[string]bool{})
		}
		return false
	}
	valueHoldsFunction = func(expr ast.Expr, stack map[string]bool) bool {
		switch typed := expr.(type) {
		case *ast.ParenExpr:
			return valueHoldsFunction(typed.X, stack)
		case *ast.FuncLit:
			return true
		case *ast.CompositeLit:
			if typed.Type != nil && typeHoldsFunction(typed.Type, map[string]bool{}) {
				return true
			}
			for _, element := range typed.Elts {
				if valueHoldsFunction(element, stack) {
					return true
				}
			}
		case *ast.KeyValueExpr:
			return valueHoldsFunction(typed.Key, stack) || valueHoldsFunction(typed.Value, stack)
		case *ast.UnaryExpr:
			return valueHoldsFunction(typed.X, stack)
		case *ast.Ident:
			return packageFuncNames[typed.Name]
		case *ast.SelectorExpr:
			base := typed.X
			for {
				switch inner := base.(type) {
				case *ast.ParenExpr:
					base = inner.X
				case *ast.StarExpr:
					base = inner.X
				default:
					if identifier, ok := base.(*ast.Ident); ok {
						_, isType := typeExprs[identifier.Name]
						return isType
					}
					return false
				}
			}
		case *ast.CallExpr:
			return callHoldsFunction(typed, stack)
		}
		return false
	}

	for _, name := range names {
		if isSQLiteNamedFile(name) {
			continue
		}
		file := parsed[name]
		if file == nil {
			continue
		}
		for _, declaration := range file.Decls {
			general, ok := declaration.(*ast.GenDecl)
			if !ok || general.Tok != token.VAR {
				continue
			}
			for _, spec := range general.Specs {
				valueSpec, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				holdsFunction := valueSpec.Type != nil && typeHoldsFunction(valueSpec.Type, map[string]bool{})
				if !holdsFunction {
					for _, value := range valueSpec.Values {
						if valueHoldsFunction(value, map[string]bool{}) {
							holdsFunction = true
							break
						}
					}
				}
				if !holdsFunction {
					continue
				}
				for _, identifier := range valueSpec.Names {
					add("%s: must not declare package-level function variable %s", name, identifier.Name)
				}
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			switch typed := node.(type) {
			case *ast.TypeSwitchStmt:
				if typed.Body == nil {
					return true
				}
				for _, statement := range typed.Body.List {
					clause, ok := statement.(*ast.CaseClause)
					if !ok {
						continue
					}
					for _, caseType := range clause.List {
						kind, typeName := typeExpressionViolation(caseType)
						switch kind {
						case "unnamed":
							add("%s: must not use a type switch case with an unnamed interface", name)
						case "named":
							add("%s: must not use a type switch case with interface %s", name, typeName)
						case "qualified":
							add("%s: must not use a type switch case with a qualified type", name)
						}
					}
				}
			case *ast.TypeAssertExpr:
				if typed.Type == nil {
					return true
				}
				kind, assertedName := typeExpressionViolation(typed.Type)
				switch kind {
				case "unnamed":
					add("%s: must not use a type assertion to an unnamed interface", name)
				case "named":
					add("%s: must not use a type assertion to interface %s", name, assertedName)
				case "qualified":
					add("%s: must not use a type assertion to a qualified type", name)
				}
			case *ast.InterfaceType:
				if typed.Methods == nil || len(typed.Methods.List) == 0 {
					add("%s: must not use an empty interface type", name)
				}
			case *ast.SelectorExpr:
				if pkg, ok := typed.X.(*ast.Ident); ok && pkg.Name == "sql" {
					add("%s: must not name sql.%s", name, typed.Sel.Name)
				}
				if receivers := nonSQLiteReceiverMethods[typed.Sel.Name]; len(receivers) != 0 {
					exempt := typed.Sel.Name == "qualify"
					for receiver := range receivers {
						if receiver != "OperationalCustody" {
							exempt = false
						}
					}
					if !exempt {
						add("%s: must not use method %s declared in a sqlite file", name, typed.Sel.Name)
					}
				}
			case *ast.Ident:
				if typed.Name == "any" {
					add("%s: must not use any", name)
				}
				if sqlitePackageNames[typed.Name] && !allowedSQLitePortNames[typed.Name] {
					add("%s: must not use %s declared in a sqlite-named file", name, typed.Name)
				}
				if target, ok := typeExprs[typed.Name]; ok {
					if handle := sqlHandleReached(target, map[string]bool{typed.Name: true}); handle != "" {
						add("%s: type %s reaches *sql.%s", name, typed.Name, handle)
					}
				}
			case *ast.BasicLit:
				if typed.Kind != token.STRING {
					return true
				}
				text, err := strconv.Unquote(typed.Value)
				if err != nil {
					return true
				}
				if strings.Contains(strings.ToLower(text), "sqlite") {
					add("%s: must not carry SQLite text %s", name, typed.Value)
				}
				if looksLikeSQLText(text) {
					add("%s: must not carry SQL text %s", name, typed.Value)
				}
			}
			return true
		})
	}
	sort.Strings(violations)
	return violations
}

func assertNoSQLiteBackendReference(t *testing.T, sources map[string]string) {
	t.Helper()
	if violations := reliableSubmitPortViolations(sources); len(violations) != 0 {
		t.Fatalf("backend-port SQLite guard:\n%s", strings.Join(violations, "\n"))
	}
}

func TestReliableSubmitPortBackendGuardRejectsSQLiteShapes(t *testing.T) {
	baseline := reliableSubmitProductionSources(t)
	if violations := reliableSubmitPortViolations(baseline); len(violations) != 0 {
		t.Fatalf("baseline sources violated guard: %v", violations)
	}
	copySources := func() map[string]string {
		out := map[string]string{}
		for name, source := range baseline {
			out[name] = source
		}
		return out
	}
	rows := []struct {
		name string
		edit func(map[string]string)
		want string
	}{
		{"sqlite_writer_conn_vacuum", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nfunc zzSqliteWriterLeak(ctx context.Context, w claimWriter) {\n\t_, _ = w.(*sqliteClaimWriter).conn.ExecContext(ctx, \"VACUUM\")\n}\n"
		}, "operational_handoff.go: must not use sqliteClaimWriter declared in a sqlite-named file"},
		{"alias_port_method_result", func(sources map[string]string) {
			sources["sqlite_store.go"] += "\ntype backendHandle = *sql.Conn\n"
			sources["store.go"] = strings.Replace(sources["store.go"], "type claimStore interface {\n", "type claimStore interface {\n\trawHandle() backendHandle\n", 1)
			sources["operational_handoff.go"] += "\nfunc zzAliasLeak(s claimStore) { _ = s.rawHandle() }\n"
		}, "store.go: type backendHandle reaches *sql.Conn"},
		{"raw_exec_var_call", func(sources map[string]string) {
			sources["sqlite_store.go"] += "\nvar rawExec = func(ctx context.Context, conn *sql.Conn) error { return nil }\n"
			sources["operational_handoff.go"] += "\nfunc zzRawExecLeak(ctx context.Context) { _ = rawExec(ctx, nil) }\n"
		}, "operational_handoff.go: must not use rawExec declared in a sqlite-named file"},
		{"replace_into_text", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar _ = \"REPLACE INTO reliable_submit_claims VALUES (1)\"\n"
		}, "operational_handoff.go: must not carry SQL text \"REPLACE INTO reliable_submit_claims VALUES (1)\""},
		{"drop_table_text", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar _ = \"DROP TABLE reliable_submit_claims\"\n"
		}, "operational_handoff.go: must not carry SQL text \"DROP TABLE reliable_submit_claims\""},
		{"with_update_text", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar _ = \"WITH x AS (SELECT 1) UPDATE reliable_submit_claims SET state=1\"\n"
		}, "operational_handoff.go: must not carry SQL text \"WITH x AS (SELECT 1) UPDATE reliable_submit_claims SET state=1\""},
		{"vacuum_text", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar _ = \"VACUUM\"\n"
		}, "operational_handoff.go: must not carry SQL text \"VACUUM\""},
		{"sqlite_text", func(sources map[string]string) {
			sources["replay_custody_file.go"] += "\nvar _ = \"reliable-submit.sqlite3\"\n"
		}, "replay_custody_file.go: must not carry SQLite text \"reliable-submit.sqlite3\""},
		{"other_file_database_sql_import", func(sources map[string]string) {
			sources["durable_record.go"] = strings.Replace(sources["durable_record.go"], "import (\n", "import (\n\t_ \"database/sql\"\n", 1)
		}, "durable_record.go: only sqlite-named files may import database/sql"},
		{"other_file_sqlite_import", func(sources map[string]string) {
			sources["durable_record.go"] = strings.Replace(sources["durable_record.go"], "import (\n",
				"import (\n\t_ \"modernc.org/sqlite\"\n", 1)
		}, "durable_record.go: only sqlite-named files may import modernc.org/sqlite"},
		{"port_file_database_sql_import", func(sources map[string]string) {
			sources["operational_handoff.go"] = strings.Replace(sources["operational_handoff.go"], "import (\n", "import (\n\t_ \"database/sql\"\n", 1)
		}, "operational_handoff.go: backend-port file must not import database/sql"},
		{"port_file_sqlite_import", func(sources map[string]string) {
			sources["operational_handoff.go"] = strings.Replace(sources["operational_handoff.go"], "import (\n",
				"import (\n\t_ \"modernc.org/sqlite\"\n", 1)
		}, "operational_handoff.go: backend-port file must not import modernc.org/sqlite"},
		{"sql_package_selector", func(sources map[string]string) {
			sources["durable_record.go"] += "\nvar _ = sql.ErrNoRows\n"
		}, "durable_record.go: must not name sql.ErrNoRows"},
		{"sqlite_method_on_shared_type", func(sources map[string]string) {
			sources["sqlite_operational_turn.go"] += "\nfunc (c *OperationalCustody) zzSqliteMethod() error { return nil }\n"
			sources["operational_handoff.go"] += "\nfunc zzUseSqliteMethod(c *OperationalCustody) error { return c.zzSqliteMethod() }\n"
		}, "operational_handoff.go: must not use method zzSqliteMethod declared in a sqlite file"},
		{"sqlite_qualify_on_other_type", func(sources map[string]string) {
			sources["sqlite_operational_turn.go"] += "\nfunc (c *PrivateReplayCustody) qualify() error { return nil }\n"
			sources["durable_record.go"] += "\nfunc zzUseQualify(c *PrivateReplayCustody) error { return c.qualify() }\n"
		}, "durable_record.go: must not use method qualify declared in a sqlite file"},
		{"sqlite_helper_in_unlisted_shared_file", func(sources map[string]string) {
			sources["durable_record.go"] += "\nfunc zzSqliteHelper() {\n\t_ = sqliteSchemaDigest\n}\n"
		}, "durable_record.go: must not use sqliteSchemaDigest declared in a sqlite-named file"},
		{"sqlite_type_in_shared_file", func(sources map[string]string) {
			sources["durable_record.go"] += "\nvar _ sqliteMigration\n"
		}, "durable_record.go: must not use sqliteMigration declared in a sqlite-named file"},
		{"listed_type_sql_conn_field", func(sources map[string]string) {
			sources["replay_key_use_sqlite.go"] = strings.Replace(sources["replay_key_use_sqlite.go"],
				"type PrivateReplayKeys struct {\n",
				"type PrivateReplayKeys struct {\n\tleakedConn *sql.Conn\n", 1)
		}, "operational_handoff.go: type PrivateReplayKeys reaches *sql.Conn"},
		{"listed_type_sql_db_field", func(sources map[string]string) {
			sources["replay_key_use_sqlite.go"] = strings.Replace(sources["replay_key_use_sqlite.go"],
				"type PrivateReplayKeys struct {\n",
				"type PrivateReplayKeys struct {\n\tleakedDB *sql.DB\n", 1)
		}, "operational_handoff.go: type PrivateReplayKeys reaches *sql.DB"},
		{"store_type_assertion_unnamed_interface", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nfunc zzTypeAssertionLeak(s claimStore) {\n\t_, _ = s.(interface{ zzRaw() })\n}\n"
		}, "operational_handoff.go: must not use a type assertion to an unnamed interface"},
		{"store_type_assertion_named_interface", func(sources map[string]string) {
			sources["durable_record.go"] += "\ntype zzLeakInterface interface{ zzRaw() }\n\nfunc zzTypeAssertionNamed(s claimStore) {\n\t_, _ = s.(zzLeakInterface)\n}\n"
		}, "durable_record.go: must not use a type assertion to interface zzLeakInterface"},
		{"store_type_assertion_qualified_type", func(sources map[string]string) {
			sources["durable_record.go"] += "\nfunc zzTypeAssertionQualified(s claimStore) {\n\t_, _ = s.(pkg.zzType)\n}\n"
		}, "durable_record.go: must not use a type assertion to a qualified type"},
		{"store_type_assertion_parenthesized_interface", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nfunc zzTypeAssertionParen(s claimStore) {\n\t_, _ = s.((interface{ zzRaw() }))\n}\n"
		}, "operational_handoff.go: must not use a type assertion to an unnamed interface"},
		{"port_operation_returns_any", func(sources map[string]string) {
			sources["store.go"] = strings.Replace(sources["store.go"], "type claimStore interface {\n",
				"type claimStore interface {\n\tzzRaw() any\n", 1)
		}, "store.go: must not use any"},
		{"port_operation_returns_empty_interface", func(sources map[string]string) {
			sources["store.go"] = strings.Replace(sources["store.go"], "type claimStore interface {\n",
				"type claimStore interface {\n\tzzRaw() interface{}\n", 1)
		}, "store.go: must not use an empty interface type"},
		{"admission_operation_func_variable", func(sources map[string]string) {
			sources["operational_admission.go"] += "\nvar zzAdmissionOperation = func() {}\n"
		}, "operational_admission.go: must not declare package-level function variable zzAdmissionOperation"},
		{"admission_operation_typed_func_variable", func(sources map[string]string) {
			sources["operational_admission.go"] += "\nvar zzAdmissionOperation func()\n"
		}, "operational_admission.go: must not declare package-level function variable zzAdmissionOperation"},
		{"admission_operation_named_func_variable", func(sources map[string]string) {
			sources["operational_admission.go"] += "\ntype zzFuncType func()\n\nvar zzAdmissionOperation zzFuncType\n"
		}, "operational_admission.go: must not declare package-level function variable zzAdmissionOperation"},
		{"admission_operation_func_alias_variable", func(sources map[string]string) {
			sources["operational_admission.go"] += "\nvar zzAdmissionOperation = operationalAdmissionCommissionStep\n"
		}, "operational_admission.go: must not declare package-level function variable zzAdmissionOperation"},
		{"admission_operation_method_variable", func(sources map[string]string) {
			sources["operational_admission.go"] += "\nvar zzAdmissionOperation = (*OperationalCustody).Close\n"
		}, "operational_admission.go: must not declare package-level function variable zzAdmissionOperation"},
		{"admission_operation_unlisted_func_variable", func(sources map[string]string) {
			sources["durable_record.go"] += "\nvar zzAdmissionOperation = func() {}\n"
		}, "durable_record.go: must not declare package-level function variable zzAdmissionOperation"},
		{"admission_operation_parenthesized_func_variable", func(sources map[string]string) {
			sources["operational_admission.go"] += "\nvar zzAdmissionOperation = (func() {})\n"
		}, "operational_admission.go: must not declare package-level function variable zzAdmissionOperation"},
		{"admission_operation_parenthesized_type_variable", func(sources map[string]string) {
			sources["operational_admission.go"] += "\nvar zzAdmissionOperation (func())\n"
		}, "operational_admission.go: must not declare package-level function variable zzAdmissionOperation"},
		{"sql_text_in_unlisted_shared_file", func(sources map[string]string) {
			sources["durable_record.go"] += "\nvar _ = \"SELECT * FROM reliable_submit_claims\"\n"
		}, "durable_record.go: must not carry SQL text \"SELECT * FROM reliable_submit_claims\""},
		{"sqlite_text_in_unlisted_shared_file", func(sources map[string]string) {
			sources["durable_record.go"] += "\nvar _ = \"test.sqlite\"\n"
		}, "durable_record.go: must not carry SQLite text \"test.sqlite\""},
		{"malformed_source", func(sources map[string]string) {
			sources["durable_record.go"] += "\nfunc zzBroken("
		}, "durable_record.go: parse source:"},
		{"type_switch_unnamed_interface", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nfunc zzTypeSwitchUnnamed(s claimStore) {\n\tswitch s.(type) {\n\tcase interface{ zzRaw() int }:\n\t}\n}\n"
		}, "operational_handoff.go: must not use a type switch case with an unnamed interface"},
		{"type_switch_named_interface", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\ntype zzSwitchNamed interface{ zzRaw() int }\n\n" +
				"func zzTypeSwitchNamed(s claimStore) {\n\tswitch s.(type) {\n\tcase zzSwitchNamed:\n\t}\n}\n"
		}, "operational_handoff.go: must not use a type switch case with interface zzSwitchNamed"},
		{"type_switch_qualified_type", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nfunc zzTypeSwitchQualified(s claimStore) {\n\tswitch s.(type) {\n\tcase pkg.zzType:\n\t}\n}\n"
		}, "operational_handoff.go: must not use a type switch case with a qualified type"},
		{"type_switch_chained_interface", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\ntype zzSwitchN interface{ zzRaw() int }\n\n" +
				"type zzSwitchM zzSwitchN\n\n" +
				"func zzTypeSwitchChain(s claimStore) {\n\tswitch s.(type) {\n\tcase zzSwitchM:\n\t}\n}\n"
		}, "operational_handoff.go: must not use a type switch case with interface zzSwitchM"},
		{"type_switch_local_interface", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nfunc zzLocalSwitch(s claimStore) {\n" +
				"\ttype zzLocalSwitchI interface{ zzRaw() int }\n" +
				"\tswitch s.(type) {\n\tcase zzLocalSwitchI:\n\t}\n}\n"
		}, "operational_handoff.go: must not use a type switch case with interface zzLocalSwitchI"},
		{"type_assertion_chained_interface", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\ntype zzChainN interface{ zzRaw() int }\n\n" +
				"type zzChainM zzChainN\n\n" +
				"func zzTypeAssertionChain(s claimStore) {\n\t_, _ = s.(zzChainM)\n}\n"
		}, "operational_handoff.go: must not use a type assertion to interface zzChainM"},
		{"type_assertion_aliased_interface", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\ntype zzAliasN interface{ zzRaw() int }\n\n" +
				"type zzAliasM = zzAliasN\n\n" +
				"func zzTypeAssertionAlias(s claimStore) {\n\t_, _ = s.(zzAliasM)\n}\n"
		}, "operational_handoff.go: must not use a type assertion to interface zzAliasM"},
		{"type_assertion_deep_interface_chain", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\ntype zzDeepA interface{ zzRaw() int }\n\n" +
				"type zzDeepB zzDeepA\n\ntype zzDeepC zzDeepB\n\n" +
				"func zzTypeAssertionDeep(s claimStore) {\n\t_, _ = s.(zzDeepC)\n}\n"
		}, "operational_handoff.go: must not use a type assertion to interface zzDeepC"},
		{"type_assertion_local_interface", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nfunc zzTypeAssertionLocal(s claimStore) {\n" +
				"\ttype zzLocalIface interface{ zzRaw() int }\n\t_, _ = s.(zzLocalIface)\n}\n"
		}, "operational_handoff.go: must not use a type assertion to interface zzLocalIface"},
		{"type_assertion_local_interface_chain", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nfunc zzTypeAssertionLocalChain(s claimStore) {\n" +
				"\ttype zzLocalN interface{ zzRaw() int }\n\ttype zzLocalM zzLocalN\n" +
				"\t_, _ = s.(zzLocalM)\n}\n"
		}, "operational_handoff.go: must not use a type assertion to interface zzLocalM"},
		{"type_assertion_duplicate_package_interface_local_concrete", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\ntype zzDupN interface{ zzRaw() int }\n\n" +
				"func zzTypeAssertionDupConcrete(s claimStore) {\n" +
				"\ttype zzDupN struct{}\n\t_, _ = s.(zzDupN)\n}\n"
		}, "operational_handoff.go: must not use a type assertion to interface zzDupN"},
		{"type_assertion_duplicate_package_concrete_local_interface", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\ntype zzDupM struct{}\n\n" +
				"func zzTypeAssertionDupInterface(s claimStore) {\n" +
				"\ttype zzDupM interface{ zzRaw() int }\n\t_, _ = s.(zzDupM)\n}\n"
		}, "operational_handoff.go: must not use a type assertion to interface zzDupM"},
		{"type_assertion_duplicate_local_and_model_interface", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nfunc zzTypeAssertionDupModel(s claimStore) {\n" +
				"\ttype PreAssignmentPhase interface{ zzRaw() int }\n\t_, _ = s.(PreAssignmentPhase)\n}\n"
		}, "operational_handoff.go: must not use a type assertion to interface PreAssignmentPhase"},
		{"package_variable_map_of_functions", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar zzOps = map[string]func() int{\"a\": func() int { return 1 }}\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOps"},
		{"package_variable_slice_of_functions", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar zzOps = []func() int{func() int { return 1 }}\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOps"},
		{"package_variable_struct_of_functions", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar zzOps = struct{ f func() int }{f: func() int { return 1 }}\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOps"},
		{"package_variable_array_of_functions", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar zzOps = [1]func() int{func() int { return 1 }}\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOps"},
		{"package_variable_pointer_function_type", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar zzOps *func() int\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOps"},
		{"package_variable_pointer_function_value", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar zzOps = new(func() int)\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOps"},
		{"package_variable_channel_function_type", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar zzOps chan func() int\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOps"},
		{"package_variable_channel_function_value", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar zzOps = make(chan func() int)\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOps"},
		{"package_variable_named_function_container", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\ntype zzOpsHolder map[string]func() int\n\nvar zzOps zzOpsHolder\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOps"},
		{"package_variable_map_any_function_value", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar zzOps = map[string]any{\"a\": func() int { return 1 }}\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOps"},
		{"package_variable_call_returning_function", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nfunc zzMake() func() int { return func() int { return 1 } }\n\nvar zzOp = zzMake()\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOp"},
		{"package_variable_call_returning_named_function", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\ntype zzResult func() int\n\nfunc zzMakeNamed() zzResult { return nil }\n\nvar zzOp = zzMakeNamed()\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOp"},
		{"package_variable_call_returning_function_container", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nfunc zzMakeMap() map[string]func() int { return nil }\n\nvar zzOp = zzMakeMap()\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOp"},
		{"package_variable_called_function_literal_returning_function", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar zzOp = func() func() int { return nil }()\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOp"},
		{"type_assertion_named_qualified_type", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\ntype zzQualifiedN pkg.zzType\n\nfunc zzTypeAssertionQualifiedNamed(s claimStore) {\n\t_, _ = s.(zzQualifiedN)\n}\n"
		}, "operational_handoff.go: must not use a type assertion to a qualified type"},
		{"package_variable_map_function_type", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar zzOps map[string]func() int\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOps"},
		{"package_variable_map_key_function_type", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar zzOps map[func() int]int\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOps"},
		{"package_variable_struct_function_type", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar zzOps struct{ f func() int }\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOps"},
		{"package_variable_slice_function_type", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar zzOps []func() int\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOps"},
		{"package_variable_empty_slice_of_functions", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar zzOps = []func() int{}\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOps"},
		{"package_variable_pointer_holder", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar zzOps = &struct{ f func() int }{}\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOps"},
		{"package_variable_append_of_functions", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar zzOps = append([]func() int{}, func() int { return 1 })\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOps"},
		{"package_variable_call_method_returning_function", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\ntype zzMethodHolder struct{}\n\n" +
				"func (zzMethodHolder) Make() func() int { return nil }\n\n" +
				"var zzOp = zzMethodHolder{}.Make()\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOp"},
		{"package_variable_call_type_conversion", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar zzOps = []func() int(nil)\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOps"},
		{"package_variable_parenthesized_called_literal", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar zzOp = (func() func() int { return nil })()\n"
		}, "operational_handoff.go: must not declare package-level function variable zzOp"},
		{"type_assertion_parenthesized_declared_interface", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\ntype zzParenN (interface{ zzRaw() int })\n\n" +
				"func zzTypeAssertionParenDeclared(s claimStore) {\n\t_, _ = s.(zzParenN)\n}\n"
		}, "operational_handoff.go: must not use a type assertion to interface zzParenN"},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			sources := copySources()
			row.edit(sources)
			violations := reliableSubmitPortViolations(sources)
			if !strings.Contains(strings.Join(violations, "\n"), row.want) {
				t.Fatalf("violations = %q, want %q", violations, row.want)
			}
		})
	}
	passing := []struct {
		name string
		edit func(map[string]string)
	}{
		{"type_switch_concrete_type", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nfunc zzSwitchConcrete(s claimStore) {\n\tswitch s.(type) {\n\tcase durableClaimRecord:\n\t}\n}\n"
		}},
		{"type_switch_model_interface", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nfunc zzSwitchModel(s claimStore) {\n\tswitch s.(type) {\n\tcase PreAssignmentPhase:\n\t}\n}\n"
		}},
		{"type_assertion_model_interface_alias", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\ntype zzModelAlias = PreAssignmentPhase\n\n" +
				"func zzTypeAssertionModelAlias(s claimStore) {\n\t_, _ = s.(zzModelAlias)\n}\n"
		}},
		{"package_variable_called_literal", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nvar zzAllowed = func() int { return 1 }()\n"
		}},
		{"package_variable_call_returning_non_function", func(sources map[string]string) {
			sources["operational_handoff.go"] += "\nfunc zzMakeInt() int { return 1 }\n\nvar zzAllowed = zzMakeInt()\n"
		}},
	}
	for _, row := range passing {
		t.Run(row.name, func(t *testing.T) {
			sources := copySources()
			row.edit(sources)
			if violations := reliableSubmitPortViolations(sources); len(violations) != 0 {
				t.Fatalf("violations = %q, want none", violations)
			}
		})
	}
}

func assertNoSQLiteOutsideReliableSubmitPackage(t *testing.T, repoRoot string) {
	t.Helper()
	if err := filepath.WalkDir(repoRoot, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			t.Fatalf("walk %s: %v", path, err)
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", ".out":
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" {
			return nil
		}
		if filepath.Base(path) == "docs_contract_test.go" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		source := string(data)
		rel, err := filepath.Rel(repoRoot, path)
		if err != nil {
			t.Fatalf("rel %s: %v", path, err)
		}
		rel = filepath.ToSlash(rel)
		// Product code outside the package does not know the claim database's
		// name, so it cannot open that file beside SQLite.
		if !strings.HasSuffix(rel, "_test.go") && !strings.HasPrefix(rel, "es/admission/internal/reliablesubmit/") &&
			strings.Contains(source, "reliable-submit.sqlite3") {
			t.Fatalf("%s names the claim database", rel)
		}
		if importsModernCSQLite(t, path, data) || strings.Contains(source, `sql.Open("sqlite"`) {
			// The operational proof provisions and observes only the owned
			// temporary file at this named test fixture site.
			if rel == "es/admission/reliable_submit_operational_handoff_test.go" &&
				!importsModernCSQLite(t, path, data) &&
				strings.Count(source, `sql.Open("sqlite", filepath.Join(root, "reliable-submit.sqlite3")+"?_pragma=busy_timeout(5000)")`) == 1 &&
				strings.Count(source, `sql.Open("sqlite"`) == 1 {
				return nil
			}
			// The installation database is the installation's one
			// control-state database, which the reliable-submit claims are
			// to join (.docs/standing_rules/workstream_decisions.md,
			// "Durable trust floor"): only its SQLite backend and that
			// backend's tests open SQLite there.
			if rel == "es/controlstate/sqlite.go" || rel == "es/controlstate/controlstate_test.go" {
				return nil
			}
			if !strings.HasPrefix(rel, "es/admission/internal/reliablesubmit/") {
				t.Fatalf("SQLite source outside reliable-submit package: %s", rel)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("walk reliable-submit guardrail scope: %v", err)
	}
}

func importsModernCSQLite(t *testing.T, path string, data []byte) bool {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), path, data, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse imports %s: %v", path, err)
	}
	for _, imported := range file.Imports {
		if unquoteImportPath(t, imported) == "modernc.org/sqlite" {
			return true
		}
	}
	return false
}

func assertNoReliableSubmitRuntimeWiring(t *testing.T, repoRoot string) {
	t.Helper()
	for _, rel := range []string{
		"es/admission/submit.go",
		"es/admission/service.go",
		"es/admission/types.go",
		"es/admission/producercontract.go",
		"es/admission/executionlocator.go",
		"es/admission/executionpackage.go",
		"es/admission/lifecycle.go",
		"es/admission/results.go",
		"es/api/server.go",
		"es/config/config.go",
		"es/app/app.go",
	} {
		data, err := os.ReadFile(filepath.Join(repoRoot, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		source := string(data)
		assertContainsNoneInSource(t, rel, source,
			"internal/reliablesubmit",
			"reliablesubmit",
			"ReliableSubmit",
			"reliable_submit",
			"modernc.org/sqlite",
		)
	}
}

func assertNoReliableSubmitConfigFields(t *testing.T, repoRoot string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, "es/config/config.go"))
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	source := string(data)
	sectionStart := strings.Index(source, "type ExecutionConfig struct {")
	sectionEnd := strings.Index(source, "type VerificationConfig struct {")
	if sectionStart == -1 || sectionEnd <= sectionStart {
		t.Fatalf("ExecutionConfig section not found")
	}
	assertContainsNoneInSource(t, "ExecutionConfig", source[sectionStart:sectionEnd],
		"ReliableSubmit",
		"SQLite",
		"Database",
		"StorePath",
	)
}

func reliableSubmitRepoRoot() string {
	return filepath.Clean(filepath.Join("..", "..", "..", ".."))
}

func unquoteImportPath(t *testing.T, imported *ast.ImportSpec) string {
	t.Helper()
	importPath, err := strconv.Unquote(imported.Path.Value)
	if err != nil {
		t.Fatalf("unquote import path: %v", err)
	}
	return importPath
}

func assertNoStructTags(t *testing.T, file *ast.File) {
	t.Helper()

	ast.Inspect(file, func(node ast.Node) bool {
		field, ok := node.(*ast.Field)
		if !ok || field.Tag == nil {
			return true
		}
		t.Fatalf("pure reliable-submit model must not define transport, JSON, YAML, database, or ORM tags: %s", field.Tag.Value)
		return false
	})
}

func assertDistinctPhaseStructs(t *testing.T, file *ast.File) {
	t.Helper()

	required := map[string]bool{
		"PendingBeforeAssignment":            false,
		"AmbiguousBeforeAssignment":          false,
		"EffectCapableAssigned":              false,
		"PendingAfterAssignment":             false,
		"AmbiguousAfterAssignment":           false,
		"Accepted":                           false,
		"ProvablyNotAcceptedAfterAssignment": false,
		"RecoveredAccepted":                  false,
		"ExactReplay":                        false,
		"Conflict":                           false,
		"Unauthorized":                       false,
		"ExpiredUnavailable":                 false,
	}

	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, spec := range gen.Specs {
			typeSpec, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			structType, ok := typeSpec.Type.(*ast.StructType)
			if !ok {
				continue
			}
			if _, ok := required[typeSpec.Name.Name]; ok {
				required[typeSpec.Name.Name] = true
				for _, field := range structType.Fields.List {
					switch expr := field.Type.(type) {
					case *ast.StarExpr:
						t.Fatalf("%s must not use optional pointer fields: %T", typeSpec.Name.Name, expr.X)
					case *ast.ArrayType:
						t.Fatalf("%s must not be a slice/array-backed optional field bag", typeSpec.Name.Name)
					case *ast.MapType:
						t.Fatalf("%s must not retain mutable maps", typeSpec.Name.Name)
					}
				}
			}
		}
	}

	for name, found := range required {
		if !found {
			t.Fatalf("reliable-submit model missing distinct struct %s", name)
		}
	}
}

func assertNoProjectionHelpers(t *testing.T, file *ast.File) {
	t.Helper()

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		switch fn.Name.Name {
		case "String", "GoString", "Bytes", "Raw", "MarshalJSON", "UnmarshalJSON", "MarshalYAML", "UnmarshalYAML", "Value", "Scan":
			t.Fatalf("pure reliable-submit model must not define projection/storage helper %s", fn.Name.Name)
		}
		if strings.Contains(fn.Name.Name, "DTO") ||
			strings.Contains(fn.Name.Name, "HTTP") ||
			strings.Contains(fn.Name.Name, "JSON") ||
			strings.Contains(fn.Name.Name, "Database") ||
			strings.Contains(fn.Name.Name, "Persist") ||
			strings.Contains(fn.Name.Name, "Store") ||
			strings.Contains(fn.Name.Name, "RequestID") ||
			strings.Contains(fn.Name.Name, "TraceID") {
			t.Fatalf("pure reliable-submit model helper %s selects a forbidden boundary", fn.Name.Name)
		}
	}
}

func assertNoForbiddenSourceCoupling(t *testing.T, source string) {
	t.Helper()

	for _, forbidden := range []string{
		"executionLocator",
		"runIDPattern",
		"exec-<run_id>",
		"JobID",
		"jobID",
		"allocation ID",
		"allocation_id",
		"AllocationID",
		"EvalID",
		"trace ID",
		"trace_id",
		"TraceID",
		"request ID",
		"request_id",
		"RequestID",
		"CoordinatorProgressionPermitted",
		"Coordinator",
		"work_item_id",
		"attempt_id",
		"repair_id",
		"dispatch_command_id",
		"DevelopmentProgram",
		"adapter session",
		"session identity",
		"nomad",
		"Nomad",
		"net/http",
		"database/sql",
		"reflect",
		"sync.",
		"Mutex",
		"RWMutex",
		"sync.Once",
		"registry",
		"schema migration",
		"migration",
		"staging",
		"schema_version",
		"json:",
		"yaml:",
		"db:",
		"gorm:",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("pure reliable-submit model contains forbidden coupling %q", forbidden)
		}
	}
}

func assertPhaseInterfaceOperationsNormalize(t *testing.T, file *ast.File, source string) {
	t.Helper()

	for _, required := range []string{
		"func normalizeClaimPhase(phase ClaimPhase, invalid error) (ClaimPhase, error)",
		"func normalizePreAssignmentPhase(phase PreAssignmentPhase) (claimCore, error)",
		"func normalizeAssignedRunPhase(phase AssignedRunPhase) (assignedCore, error)",
		"func normalizeProviderOutcomeCandidatePhase(phase ProviderOutcomeCandidatePhase, invalid error) (assignedCore, error)",
		"normalized, err := normalizeClaimPhase(phase, ErrInvalidPhase)",
		"normalized, err := normalizeClaimPhase(phase, invalid)",
		"normalized, err := normalizeClaimPhase(phase, ErrInvalidReplay)",
		"core, err := normalizePreAssignmentPhase(phase)",
		"assigned, err := normalizeAssignedRunPhase(phase)",
		"return normalizeProviderOutcomeCandidatePhase(phase, ErrInvalidProviderOutcomeCandidatePhase)",
		"snapshot, err := newExactReplayPhaseSnapshot(phase)",
	} {
		if !strings.Contains(source, required) {
			t.Fatalf("pure reliable-submit model missing normalization guardrail source %q", required)
		}
	}

	if strings.Contains(source, "phase == nil") {
		t.Fatalf("phase interface operations must use closed type switches instead of nil-interface checks")
	}

	checked := map[string]bool{
		"AssignRun":                             false,
		"ValidateRunAssignment":                 false,
		"ValidatePlanBinding":                   false,
		"NewAccepted":                           false,
		"providerOutcomeCandidateCore":          false,
		"NewProvablyNotAcceptedAfterAssignment": false,
		"NewExactReplay":                        false,
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		if _, ok := checked[fn.Name.Name]; !ok {
			continue
		}
		checked[fn.Name.Name] = true
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			selector, ok := node.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			ident, ok := selector.X.(*ast.Ident)
			if !ok || ident.Name != "phase" {
				return true
			}
			switch selector.Sel.Name {
			case "Valid", "Kind", "HasAssignedRunRef", "AssignedRunRef", "ReceiptRef", "SameCallerRunRefDisclosure", "AcceptedSubmissionReferenceAvailable":
				t.Fatalf("%s calls %s on unnormalized phase input", fn.Name.Name, selector.Sel.Name)
			}
			return true
		})
	}
	for name, found := range checked {
		if !found {
			t.Fatalf("normalization guardrail did not inspect %s", name)
		}
	}
}

func assertExactReplayStoresSnapshot(t *testing.T, file *ast.File, source string) {
	t.Helper()

	for _, required := range []string{
		"type exactReplayPhaseSnapshot struct",
		"underlying exactReplayPhaseSnapshot",
		"func newExactReplayPhaseSnapshot(phase ClaimPhase) (exactReplayPhaseSnapshot, error)",
		"func (s exactReplayPhaseSnapshot) validPhase() (ClaimPhase, bool)",
		"AcceptedSubmissionReferenceAvailable() bool",
	} {
		if !strings.Contains(source, required) {
			t.Fatalf("pure reliable-submit model missing replay snapshot guardrail source %q", required)
		}
	}
	for _, forbidden := range []string{
		"underlying ClaimPhase",
		"underlying *",
		"CoordinatorProgressionPermitted",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("pure reliable-submit model violates replay/neutral-grammar guardrail with %q", forbidden)
		}
	}

	foundReplay := false
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, spec := range gen.Specs {
			typeSpec, ok := spec.(*ast.TypeSpec)
			if !ok || typeSpec.Name.Name != "ExactReplay" {
				continue
			}
			foundReplay = true
			structType, ok := typeSpec.Type.(*ast.StructType)
			if !ok {
				t.Fatalf("ExactReplay must remain a struct")
			}
			if len(structType.Fields.List) != 1 {
				t.Fatalf("ExactReplay must retain only the private snapshot field")
			}
			field := structType.Fields.List[0]
			ident, ok := field.Type.(*ast.Ident)
			if !ok || ident.Name != "exactReplayPhaseSnapshot" {
				t.Fatalf("ExactReplay must store exactReplayPhaseSnapshot, got %T", field.Type)
			}
		}
	}
	if !foundReplay {
		t.Fatalf("ExactReplay type not found")
	}
}
