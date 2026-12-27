package executionsubstrate_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
)

type versionFieldKey struct {
	file  string
	owner string
	field string
}

type versionFieldOccurrence struct {
	key    versionFieldKey
	line   int
	reason string
}

type payloadSchemaFile struct {
	path    string
	dir     string
	syntax  *ast.File
	imports map[string]string
}

type payloadSchemaIndex struct {
	packageTypes map[string]map[string]ast.Expr
}

// refusedVersionFieldNames lists JSON field names that name a format or its
// version outside the schema object (.docs/system_overview/naming.md,
// sections 5 and 8).
var refusedVersionFieldNames = map[string]bool{
	"schema_version":     true,
	"format_version":     true,
	"contract_version":   true,
	"protocol_version":   true,
	"collector_contract": true,
	"contract":           true,
	"format":             true,
}

// allowedExistingVersionFields lists every existing struct field outside a
// schema object that names a format or its version in a legacy JSON field
// (.docs/system_overview/naming.md, sections 5 and 8). Each entry is counted,
// so adding another field with the same file, owner and JSON name fails, and
// removing an existing field fails until its entry is removed here too.
var allowedExistingVersionFields = []versionFieldKey{
	{file: "ars/contract/types.go", owner: "ArtifactDiscovery", field: "schema_version"},
	{file: "ars/contract/types.go", owner: "ArtifactDescriptor", field: "schema_version"},
	{file: "egs/contract/nonced_trust_model.go", owner: "NoncedTrustModel", field: "format"},
	{file: "egs/contract/nonced_trust_model.go", owner: "NoncedTrustModel.CanonicalBytes", field: "format"},
	{file: "egs/contract/nonced_trust_model.go", owner: "SequencedTrustBytes", field: "format"},
	{file: "egs/contract/trustmodel.go", owner: "PublicationMetadata", field: "version"},
	{file: "es/admission/reliable_submit_contract.go", owner: "reliableSubmitWireMarker", field: "contract"},
	{file: "es/admission/reliable_submit_contract.go", owner: "reliableSubmitWireRequest", field: "schema_version"},
	{file: "es/admission/types.go", owner: "PrepareRequest", field: "schema_version"},
	{file: "es/admission/types.go", owner: "ArtifactInvocation", field: "schema_version"},
	{file: "es/admission/types.go", owner: "ProducerContractDeclaration", field: "schema_version"},
	{file: "es/admission/types.go", owner: "GovernedExecutionProducerContractDeclaration", field: "contract"},
	{file: "es/internal/ownershipnorm/marker.go", owner: "Marker", field: "schema_version"},
	{file: "internal/contracts/evidence/claims.go", owner: "Claims", field: "schema_version"},
	{file: "internal/contracts/evidence/claims.go", owner: "canonicalClaims", field: "schema_version"},
	{file: "internal/contracts/evidence/package_claims.go", owner: "packageIdentityProjection", field: "schema_version"},
	{file: "scripts/internal/revocationcarryover/main.go", owner: "deriveV1ArtifactDigest", field: "schema_version"},
}

func TestNoNewVersionFieldsOutsideSchemaObject(t *testing.T) {
	t.Parallel()
	files, _ := repositoryFiles(t)
	if err := checkPayloadSchemaFields(files, os.ReadFile, allowedExistingVersionFields); err != nil {
		t.Fatal(err)
	}
}

// checkPayloadSchemaFields parses every non-test Go file in files, finds every
// struct field whose JSON name names a format or its version outside a schema
// object or whose JSON name is "schema" but whose type is not a struct with
// JSON fields "name" and "version", refuses any occurrence not covered by
// allowed, and refuses any entry in allowed that is no longer present.
func checkPayloadSchemaFields(files []string, read func(string) ([]byte, error), allowed []versionFieldKey) error {
	sortedFiles := append([]string(nil), files...)
	sort.Strings(sortedFiles)

	fset := token.NewFileSet()
	var parsedFiles []payloadSchemaFile
	dirPackages := make(map[string]string)
	for _, file := range sortedFiles {
		if !strings.HasSuffix(file, ".go") || strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := read(file)
		if err != nil {
			return fmt.Errorf("read %s for the payload schema field check: %v", file, err)
		}
		syntax, err := parser.ParseFile(fset, file, source, parser.SkipObjectResolution)
		if err != nil {
			return fmt.Errorf("parse %s for the payload schema field check: %v", file, err)
		}
		dir := path.Dir(file)
		parsedFiles = append(parsedFiles, payloadSchemaFile{
			path:   file,
			dir:    dir,
			syntax: syntax,
		})
		dirPackages[dir] = syntax.Name.Name
	}
	if len(parsedFiles) == 0 {
		return fmt.Errorf("the repository file list holds no non-test Go file: the payload schema field check would pass without looking at anything")
	}

	index := payloadSchemaIndexForFiles(parsedFiles, dirPackages)

	var occurrences []versionFieldOccurrence
	for i := range parsedFiles {
		parsed := &parsedFiles[i]
		walker := &versionFieldWalker{
			fset:     fset,
			file:     parsed.path,
			index:    index,
			fileInfo: parsed,
		}
		walker.walkChildren(parsed.syntax)
		if walker.err != nil {
			return walker.err
		}
		occurrences = append(occurrences, walker.findings...)
	}

	allowedCounts := make(map[versionFieldKey]int, len(allowed))
	for _, entry := range allowed {
		allowedCounts[entry]++
	}

	seenCounts := make(map[versionFieldKey]int, len(occurrences))
	var problems []string
	for _, occ := range occurrences {
		seenCounts[occ.key]++
		if seenCounts[occ.key] > allowedCounts[occ.key] {
			problems = append(problems, fmt.Sprintf(
				"%s:%d: struct field JSON name %q in %s %s: use a \"schema\" object with \"name\" and \"version\" (.docs/system_overview/naming.md, section 5)",
				occ.key.file, occ.line, occ.key.field, occ.key.owner, occ.reason,
			))
		}
	}

	var missingKeys []versionFieldKey
	for key, wantCount := range allowedCounts {
		if seenCounts[key] < wantCount {
			missingKeys = append(missingKeys, key)
		}
	}
	sort.Slice(missingKeys, func(i, j int) bool {
		if missingKeys[i].file != missingKeys[j].file {
			return missingKeys[i].file < missingKeys[j].file
		}
		if missingKeys[i].owner != missingKeys[j].owner {
			return missingKeys[i].owner < missingKeys[j].owner
		}
		return missingKeys[i].field < missingKeys[j].field
	})
	for _, key := range missingKeys {
		found := seenCounts[key]
		want := allowedCounts[key]
		if found == 0 {
			problems = append(problems, fmt.Sprintf(
				"%s: listed field %q in %s is gone: remove it from allowedExistingVersionFields",
				key.file, key.field, key.owner,
			))
		} else {
			problems = append(problems, fmt.Sprintf(
				"%s: listed field %q in %s appears %d time(s), expected %d: remove the extra entry from allowedExistingVersionFields",
				key.file, key.field, key.owner, found, want,
			))
		}
	}

	if len(problems) > 0 {
		return fmt.Errorf("payload schema field check failed:\n%s", strings.Join(problems, "\n"))
	}
	return nil
}

func payloadSchemaIndexForFiles(parsedFiles []payloadSchemaFile, dirPackages map[string]string) *payloadSchemaIndex {
	index := &payloadSchemaIndex{
		packageTypes: make(map[string]map[string]ast.Expr),
	}
	for dir := range dirPackages {
		index.packageTypes[dir] = make(map[string]ast.Expr)
	}
	for i := range parsedFiles {
		parsed := &parsedFiles[i]
		types := index.packageTypes[parsed.dir]
		for _, decl := range parsed.syntax.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, spec := range gen.Specs {
				typeSpec, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				types[typeSpec.Name.Name] = typeSpec.Type
			}
		}
	}
	for i := range parsedFiles {
		parsed := &parsedFiles[i]
		parsed.imports = make(map[string]string)
		for _, spec := range parsed.syntax.Imports {
			importPath, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				continue
			}
			dir := payloadSchemaImportDir(importPath)
			qualifier := dirPackages[dir]
			if spec.Name != nil {
				qualifier = spec.Name.Name
			}
			parsed.imports[qualifier] = dir
		}
	}
	return index
}

func payloadSchemaImportDir(importPath string) string {
	return path.Clean(strings.TrimPrefix(importPath, "execution-substrate/"))
}

type versionFieldWalker struct {
	fset       *token.FileSet
	file       string
	index      *payloadSchemaIndex
	fileInfo   *payloadSchemaFile
	localTypes map[string]ast.Expr
	typeStack  []string
	funcName   string
	varName    string
	findings   []versionFieldOccurrence
	err        error
}

func (w *versionFieldWalker) currentOwner() string {
	if len(w.typeStack) > 0 {
		return w.typeStack[len(w.typeStack)-1]
	}
	if w.funcName != "" {
		return w.funcName
	}
	if w.varName != "" {
		return w.varName
	}
	return "<anonymous>"
}

func (w *versionFieldWalker) walkChildren(parent ast.Node) {
	ast.Inspect(parent, func(n ast.Node) bool {
		if w.err != nil || n == nil || n == parent {
			return w.err == nil
		}
		switch n.(type) {
		case *ast.FuncDecl, *ast.TypeSpec, *ast.ValueSpec, *ast.StructType:
			w.walk(n)
			return false
		default:
			return true
		}
	})
}

func (w *versionFieldWalker) walk(n ast.Node) {
	if n == nil || w.err != nil {
		return
	}
	switch node := n.(type) {
	case *ast.FuncDecl:
		prev := w.funcName
		prevLocal := w.localTypes
		w.funcName = funcDeclName(node)
		w.localTypes = collectLocalTypes(node.Body)
		w.walkChildren(node)
		w.localTypes = prevLocal
		w.funcName = prev
	case *ast.TypeSpec:
		w.typeStack = append(w.typeStack, node.Name.Name)
		w.walkChildren(node)
		w.typeStack = w.typeStack[:len(w.typeStack)-1]
	case *ast.ValueSpec:
		if w.funcName == "" && len(w.typeStack) == 0 {
			prev := w.varName
			if node.Type != nil {
				w.varName = valueSpecName(node.Names)
				w.walk(node.Type)
			}
			for i, value := range node.Values {
				if i < len(node.Names) {
					w.varName = "var " + node.Names[i].Name
				} else {
					w.varName = valueSpecName(node.Names)
				}
				w.walk(value)
			}
			w.varName = prev
			return
		}
		w.walkChildren(node)
	case *ast.StructType:
		w.checkStruct(node)
		w.walkChildren(node)
	default:
		w.walkChildren(node)
	}
}

func (w *versionFieldWalker) checkStruct(st *ast.StructType) {
	if st == nil || st.Fields == nil {
		return
	}
	schemaObj := isSchemaObject(st)
	for _, field := range st.Fields.List {
		tagName, hasTag, ignored, err := parseJSONTag(field.Tag)
		if err != nil {
			w.err = fmt.Errorf("parse struct tag at %s:%d: %v", w.file, w.fset.PositionFor(field.Tag.Pos(), false).Line, err)
			return
		}
		if !hasTag || ignored || tagName == "" {
			continue
		}
		reason := w.refusedVersionFieldReason(tagName, field.Type, schemaObj)
		if reason == "" {
			continue
		}
		count := len(field.Names)
		if count == 0 {
			count = 1
		}
		line := w.fset.PositionFor(field.Pos(), false).Line
		for range count {
			w.findings = append(w.findings, versionFieldOccurrence{
				key: versionFieldKey{
					file:  w.file,
					owner: w.currentOwner(),
					field: tagName,
				},
				line:   line,
				reason: reason,
			})
		}
	}
}

func (w *versionFieldWalker) refusedVersionFieldReason(tagName string, fieldType ast.Expr, inSchemaObject bool) string {
	if refusedVersionFieldNames[tagName] {
		return "is not allowed"
	}
	if tagName == "version" && !inSchemaObject {
		return "is not allowed outside a schema object"
	}
	if tagName == "schema" && !w.isSchemaObjectType(fieldType) {
		return "is not a struct whose JSON fields are \"name\" and \"version\""
	}
	return ""
}

func collectLocalTypes(body ast.Node) map[string]ast.Expr {
	types := make(map[string]ast.Expr)
	ast.Inspect(body, func(n ast.Node) bool {
		typeSpec, ok := n.(*ast.TypeSpec)
		if !ok {
			return true
		}
		types[typeSpec.Name.Name] = typeSpec.Type
		return true
	})
	return types
}

func (w *versionFieldWalker) isSchemaObjectType(expr ast.Expr) bool {
	return w.isSchemaObjectExpr(expr, make(map[ast.Expr]bool))
}

func (w *versionFieldWalker) isSchemaObjectExpr(expr ast.Expr, seen map[ast.Expr]bool) bool {
	for {
		switch t := expr.(type) {
		case *ast.ParenExpr:
			expr = t.X
		case *ast.StarExpr:
			expr = t.X
		default:
			goto resolved
		}
	}
resolved:
	switch t := expr.(type) {
	case *ast.StructType:
		return isSchemaObject(t)
	case *ast.Ident:
		if rhs, ok := w.localTypes[t.Name]; ok {
			return w.followSchemaType(rhs, seen)
		}
		if rhs, ok := w.index.packageTypes[w.fileInfo.dir][t.Name]; ok {
			return w.followSchemaType(rhs, seen)
		}
		return false
	case *ast.SelectorExpr:
		ident, ok := t.X.(*ast.Ident)
		if !ok {
			return false
		}
		pkgKey, ok := w.fileInfo.imports[ident.Name]
		if !ok {
			return false
		}
		rhs, ok := w.index.packageTypes[pkgKey][t.Sel.Name]
		if !ok {
			return false
		}
		return w.followSchemaType(rhs, seen)
	default:
		return false
	}
}

func (w *versionFieldWalker) followSchemaType(rhs ast.Expr, seen map[ast.Expr]bool) bool {
	if seen[rhs] {
		return false
	}
	seen[rhs] = true
	return w.isSchemaObjectExpr(rhs, seen)
}

func isSchemaObject(st *ast.StructType) bool {
	if st == nil || st.Fields == nil {
		return false
	}
	var names []string
	for _, field := range st.Fields.List {
		tagName, hasTag, ignored, err := parseJSONTag(field.Tag)
		if err != nil {
			return false
		}
		if ignored {
			continue
		}
		if len(field.Names) == 0 {
			return false
		}
		for _, ident := range field.Names {
			if !ast.IsExported(ident.Name) {
				continue
			}
			if hasTag && tagName != "" {
				names = append(names, tagName)
			} else {
				names = append(names, ident.Name)
			}
		}
	}
	if len(names) != 2 {
		return false
	}
	return (names[0] == "name" && names[1] == "version") || (names[0] == "version" && names[1] == "name")
}

func parseJSONTag(tagLit *ast.BasicLit) (name string, hasTag bool, ignored bool, err error) {
	if tagLit == nil {
		return "", false, false, nil
	}
	unquoted, err := strconv.Unquote(tagLit.Value)
	if err != nil {
		return "", false, false, err
	}
	raw, ok := reflect.StructTag(unquoted).Lookup("json")
	if !ok {
		return "", false, false, nil
	}
	if raw == "-" {
		return "", true, true, nil
	}
	name, _, _ = strings.Cut(raw, ",")
	return name, true, false, nil
}

func funcDeclName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	if recv := receiverTypeName(fn.Recv.List[0].Type); recv != "" {
		return recv + "." + fn.Name.Name
	}
	return fn.Name.Name
}

func receiverTypeName(expr ast.Expr) string {
	for {
		switch t := expr.(type) {
		case *ast.ParenExpr:
			expr = t.X
		case *ast.StarExpr:
			expr = t.X
		case *ast.IndexExpr:
			expr = t.X
		case *ast.IndexListExpr:
			expr = t.X
		case *ast.Ident:
			return t.Name
		default:
			return ""
		}
	}
}

func valueSpecName(names []*ast.Ident) string {
	if len(names) == 0 {
		return "<anonymous>"
	}
	parts := make([]string, len(names))
	for i, ident := range names {
		parts[i] = ident.Name
	}
	return "var " + strings.Join(parts, ",")
}

func TestCheckPayloadSchemaFields(t *testing.T) {
	t.Parallel()

	const advice = `use a "schema" object with "name" and "version" (.docs/system_overview/naming.md, section 5)`

	for _, tc := range []struct {
		name    string
		files   []string
		sources map[string]string
		allowed []versionFieldKey
		want    string
	}{
		{
			name: "empty file list",
			want: "the repository file list holds no non-test Go file: the payload schema field check would pass without looking at anything",
		},
		{
			name:    "only test Go files",
			files:   []string{"a/x_test.go"},
			sources: map[string]string{"a/x_test.go": "package a\ntype T struct { SchemaVersion string `json:\"schema_version\"` }\n"},
			want:    "the repository file list holds no non-test Go file: the payload schema field check would pass without looking at anything",
		},
		{
			name:  "unreadable Go file",
			files: []string{"a/x.go"},
			want:  "read a/x.go for the payload schema field check: no file a/x.go",
		},
		{
			name:    "Go file that does not parse",
			files:   []string{"a/x.go"},
			sources: map[string]string{"a/x.go": "packag a\n"},
			want:    "parse a/x.go for the payload schema field check: a/x.go:1:1: expected 'package', found packag",
		},
		{
			name:    "refuses schema_version",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype Payload struct {\n\tSchemaVersion string `json:\"schema_version\"`\n}\n"},
			want:    "payload schema field check failed:\na/p.go:4: struct field JSON name \"schema_version\" in Payload is not allowed: " + advice,
		},
		{
			name:    "refuses format_version",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype Payload struct {\n\tFormatVersion string `json:\"format_version\"`\n}\n"},
			want:    "payload schema field check failed:\na/p.go:4: struct field JSON name \"format_version\" in Payload is not allowed: " + advice,
		},
		{
			name:    "refuses contract_version",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype Payload struct {\n\tContractVersion string `json:\"contract_version\"`\n}\n"},
			want:    "payload schema field check failed:\na/p.go:4: struct field JSON name \"contract_version\" in Payload is not allowed: " + advice,
		},
		{
			name:    "refuses protocol_version",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype Payload struct {\n\tProtocolVersion string `json:\"protocol_version\"`\n}\n"},
			want:    "payload schema field check failed:\na/p.go:4: struct field JSON name \"protocol_version\" in Payload is not allowed: " + advice,
		},
		{
			name:    "refuses collector_contract",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype Payload struct {\n\tCollectorContract string `json:\"collector_contract\"`\n}\n"},
			want:    "payload schema field check failed:\na/p.go:4: struct field JSON name \"collector_contract\" in Payload is not allowed: " + advice,
		},
		{
			name:    "refuses contract",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype Payload struct {\n\tContract string `json:\"contract\"`\n}\n"},
			want:    "payload schema field check failed:\na/p.go:4: struct field JSON name \"contract\" in Payload is not allowed: " + advice,
		},
		{
			name:    "refuses format",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype Payload struct {\n\tFormat string `json:\"format\"`\n}\n"},
			want:    "payload schema field check failed:\na/p.go:4: struct field JSON name \"format\" in Payload is not allowed: " + advice,
		},
		{
			name:    "refuses version outside schema object",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype Payload struct {\n\tVersion string `json:\"version\"`\n}\n"},
			want:    "payload schema field check failed:\na/p.go:4: struct field JSON name \"version\" in Payload is not allowed outside a schema object: " + advice,
		},
		{
			name:    "refuses version when struct has extra JSON field",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype NotSchema struct {\n\tName    string `json:\"name\"`\n\tVersion string `json:\"version\"`\n\tExtra   string `json:\"extra\"`\n}\n"},
			want:    "payload schema field check failed:\na/p.go:5: struct field JSON name \"version\" in NotSchema is not allowed outside a schema object: " + advice,
		},
		{
			name:    "refuses version when struct has untagged exported field",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype NotSchema struct {\n\tName    string `json:\"name\"`\n\tVersion string `json:\"version\"`\n\tExtra   string\n}\n"},
			want:    "payload schema field check failed:\na/p.go:5: struct field JSON name \"version\" in NotSchema is not allowed outside a schema object: " + advice,
		},
		{
			name:    "refuses version when struct embeds another type",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype Base struct{}\n\ntype NotSchema struct {\n\tBase\n\tName    string `json:\"name\"`\n\tVersion string `json:\"version\"`\n}\n"},
			want:    "payload schema field check failed:\na/p.go:8: struct field JSON name \"version\" in NotSchema is not allowed outside a schema object: " + advice,
		},
		{
			name:    "refuses embedded struct field with refused tag",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype Embedded struct{}\n\ntype Payload struct {\n\tEmbedded `json:\"contract\"`\n}\n"},
			want:    "payload schema field check failed:\na/p.go:6: struct field JSON name \"contract\" in Payload is not allowed: " + advice,
		},
		{
			name:    "refuses nested anonymous struct inside a named struct",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype Outer struct {\n\tInner struct {\n\t\tSchemaVersion string `json:\"schema_version\"`\n\t} `json:\"inner\"`\n}\n"},
			want:    "payload schema field check failed:\na/p.go:5: struct field JSON name \"schema_version\" in Outer is not allowed: " + advice,
		},
		{
			name:    "refuses schema field of type string",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype Payload struct {\n\tSchema string `json:\"schema\"`\n}\n"},
			want:    "payload schema field check failed:\na/p.go:4: struct field JSON name \"schema\" in Payload is not a struct whose JSON fields are \"name\" and \"version\": " + advice,
		},
		{
			name:    "refuses schema field of type pointer to string",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype Payload struct {\n\tSchema *string `json:\"schema,omitempty\"`\n}\n"},
			want:    "payload schema field check failed:\na/p.go:4: struct field JSON name \"schema\" in Payload is not a struct whose JSON fields are \"name\" and \"version\": " + advice,
		},
		{
			name:    "refuses schema field of named string type",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype FormatName string\n\ntype Payload struct {\n\tSchema FormatName `json:\"schema\"`\n}\n"},
			want:    "payload schema field check failed:\na/p.go:6: struct field JSON name \"schema\" in Payload is not a struct whose JSON fields are \"name\" and \"version\": " + advice,
		},
		{
			name:    "refuses schema field of type byte slice",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype Payload struct {\n\tSchema []byte `json:\"schema\"`\n}\n"},
			want:    "payload schema field check failed:\na/p.go:4: struct field JSON name \"schema\" in Payload is not a struct whose JSON fields are \"name\" and \"version\": " + advice,
		},
		{
			name:    "refuses schema field of type any",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype Payload struct {\n\tSchema any `json:\"schema\"`\n}\n"},
			want:    "payload schema field check failed:\na/p.go:4: struct field JSON name \"schema\" in Payload is not a struct whose JSON fields are \"name\" and \"version\": " + advice,
		},
		{
			name:    "refuses schema field whose struct is missing version",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype Payload struct {\n\tSchema struct {\n\t\tName string `json:\"name\"`\n\t} `json:\"schema\"`\n}\n"},
			want:    "payload schema field check failed:\na/p.go:4: struct field JSON name \"schema\" in Payload is not a struct whose JSON fields are \"name\" and \"version\": " + advice,
		},
		{
			name:    "refuses schema field whose named type is cyclic",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype First Second\ntype Second First\n\ntype Payload struct {\n\tSchema First `json:\"schema\"`\n}\n"},
			want:    "payload schema field check failed:\na/p.go:7: struct field JSON name \"schema\" in Payload is not a struct whose JSON fields are \"name\" and \"version\": " + advice,
		},
		{
			name:    "refuses schema field whose type comes from outside the repository",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\nimport \"fmt\"\n\ntype Payload struct {\n\tSchema fmt.Stringer `json:\"schema\"`\n}\n"},
			want:    "payload schema field check failed:\na/p.go:6: struct field JSON name \"schema\" in Payload is not a struct whose JSON fields are \"name\" and \"version\": " + advice,
		},
		{
			name:    "refuses schema field whose imported type is missing",
			files:   []string{"a/p.go", "b/schema.go"},
			sources: map[string]string{"a/p.go": "package a\n\nimport \"execution-substrate/b\"\n\ntype Payload struct {\n\tSchema b.Missing `json:\"schema\"`\n}\n", "b/schema.go": "package b\n\ntype Schema struct {\n\tName    string `json:\"name\"`\n\tVersion string `json:\"version\"`\n}\n"},
			want:    "payload schema field check failed:\na/p.go:6: struct field JSON name \"schema\" in Payload is not a struct whose JSON fields are \"name\" and \"version\": " + advice,
		},
		{
			name:    "refuses tag with option such as omitempty",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype Payload struct {\n\tSchemaVersion string `json:\"schema_version,omitempty\"`\n}\n"},
			want:    "payload schema field check failed:\na/p.go:4: struct field JSON name \"schema_version\" in Payload is not allowed: " + advice,
		},
		{
			name:    "refuses struct without a name inside a function",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\nfunc encode() any {\n\treturn struct {\n\t\tFormat string `json:\"format\"`\n\t}{}\n}\n"},
			want:    "payload schema field check failed:\na/p.go:5: struct field JSON name \"format\" in encode is not allowed: " + advice,
		},
		{
			name:    "refuses struct without a name inside a method",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype Box struct{}\n\nfunc (b *Box) encode() any {\n\treturn struct {\n\t\tSchemaVersion string `json:\"schema_version\"`\n\t}{}\n}\n"},
			want:    "payload schema field check failed:\na/p.go:7: struct field JSON name \"schema_version\" in Box.encode is not allowed: " + advice,
		},
		{
			name:    "refuses named struct inside a function",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\nfunc parse() {\n\ttype wire struct {\n\t\tContract string `json:\"contract\"`\n\t}\n\t_ = wire{}\n}\n"},
			want:    "payload schema field check failed:\na/p.go:5: struct field JSON name \"contract\" in wire is not allowed: " + advice,
		},
		{
			name:    "refuses struct without a name at package level",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\nvar envelope = struct {\n\tFormat string `json:\"format\"`\n}{}\n"},
			want:    "payload schema field check failed:\na/p.go:4: struct field JSON name \"format\" in var envelope is not allowed: " + advice,
		},
		{
			name:  "accepts schema object named and anonymous and policy_version and skips test files",
			files: []string{"a/p.go", "a/p_test.go"},
			sources: map[string]string{
				"a/p.go":      "package a\n\ntype Schema struct {\n\tName    string `json:\"name\"`\n\tVersion string `json:\"version\"`\n\tIgnored string `json:\"-\"`\n\tlocal   int\n}\n\ntype Payload struct {\n\tSchema        Schema `json:\"schema\"`\n\tPolicyVersion string `json:\"policy_version\"`\n\tInline        struct {\n\t\tVersion string `json:\"version\"`\n\t\tName    string `json:\"name\"`\n\t} `json:\"inline\"`\n}\n",
				"a/p_test.go": "package a\n\ntype TestOnly struct {\n\tSchemaVersion string `json:\"schema_version\"`\n}\n",
			},
		},
		{
			name:  "accepts schema field holding anonymous struct with name and version",
			files: []string{"a/p.go"},
			sources: map[string]string{
				"a/p.go": "package a\n\ntype Payload struct {\n\tSchema struct {\n\t\tName    string `json:\"name\"`\n\t\tVersion string `json:\"version\"`\n\t} `json:\"schema\"`\n}\n",
			},
		},
		{
			name:  "accepts schema field of pointer to named schema object",
			files: []string{"a/p.go"},
			sources: map[string]string{
				"a/p.go": "package a\n\ntype Schema struct {\n\tName    string `json:\"name\"`\n\tVersion string `json:\"version\"`\n}\n\ntype Payload struct {\n\tSchema *Schema `json:\"schema\"`\n}\n",
			},
		},
		{
			name:  "accepts schema field of parenthesized pointer to named schema object",
			files: []string{"a/p.go"},
			sources: map[string]string{
				"a/p.go": "package a\n\ntype Schema struct {\n\tName    string `json:\"name\"`\n\tVersion string `json:\"version\"`\n}\n\ntype Payload struct {\n\tSchema (*Schema) `json:\"schema\"`\n}\n",
			},
		},
		{
			name:  "accepts schema field whose named schema object is in another file",
			files: []string{"a/p.go", "a/schema.go"},
			sources: map[string]string{
				"a/p.go":      "package a\n\ntype Payload struct {\n\tSchema Schema `json:\"schema\"`\n}\n",
				"a/schema.go": "package a\n\ntype Schema struct {\n\tName    string `json:\"name\"`\n\tVersion string `json:\"version\"`\n}\n",
			},
		},
		{
			name:  "accepts schema field whose named schema object is declared in the function",
			files: []string{"a/p.go"},
			sources: map[string]string{
				"a/p.go": "package a\n\nfunc encode() any {\n\ttype schema struct {\n\t\tName    string `json:\"name\"`\n\t\tVersion string `json:\"version\"`\n\t}\n\treturn struct {\n\t\tSchema schema `json:\"schema\"`\n\t}{}\n}\n",
			},
		},
		{
			name:  "accepts schema field whose named schema object is in an imported package",
			files: []string{"a/p.go", "b/schema.go"},
			sources: map[string]string{
				"a/p.go":      "package a\n\nimport \"execution-substrate/b\"\n\ntype Payload struct {\n\tSchema b.Schema `json:\"schema\"`\n}\n",
				"b/schema.go": "package b\n\ntype Schema struct {\n\tName    string `json:\"name\"`\n\tVersion string `json:\"version\"`\n}\n",
			},
		},
		{
			name:  "accepts schema field whose named schema object is imported under an alias",
			files: []string{"a/p.go", "b/schema.go"},
			sources: map[string]string{
				"a/p.go":      "package a\n\nimport s \"execution-substrate/b\"\n\ntype Payload struct {\n\tSchema s.Schema `json:\"schema\"`\n}\n",
				"b/schema.go": "package b\n\ntype Schema struct {\n\tName    string `json:\"name\"`\n\tVersion string `json:\"version\"`\n}\n",
			},
		},
		{
			name:    "accepts listed field",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype Legacy struct {\n\tSchemaVersion string `json:\"schema_version\"`\n}\n"},
			allowed: []versionFieldKey{{file: "a/p.go", owner: "Legacy", field: "schema_version"}},
		},
		{
			name:  "accepts two listed duplicate fields in same owner",
			files: []string{"a/p.go"},
			sources: map[string]string{
				"a/p.go": "package a\n\nfunc encode() {\n\t_ = struct {\n\t\tFormat string `json:\"format\"`\n\t}{}\n\t_ = struct {\n\t\tFormat string `json:\"format\"`\n\t}{}\n}\n",
			},
			allowed: []versionFieldKey{
				{file: "a/p.go", owner: "encode", field: "format"},
				{file: "a/p.go", owner: "encode", field: "format"},
			},
		},
		{
			name:  "counts duplicate fields in same owner so one more fails",
			files: []string{"a/p.go"},
			sources: map[string]string{
				"a/p.go": "package a\n\nfunc encode() {\n\t_ = struct {\n\t\tFormat string `json:\"format\"`\n\t}{}\n\t_ = struct {\n\t\tFormat string `json:\"format\"`\n\t}{}\n}\n",
			},
			allowed: []versionFieldKey{{file: "a/p.go", owner: "encode", field: "format"}},
			want:    "payload schema field check failed:\na/p.go:8: struct field JSON name \"format\" in encode is not allowed: " + advice,
		},
		{
			name:    "fails when listed field is gone",
			files:   []string{"a/p.go"},
			sources: map[string]string{"a/p.go": "package a\n\ntype Migrated struct {\n\tID string `json:\"id\"`\n}\n"},
			allowed: []versionFieldKey{{file: "a/p.go", owner: "Migrated", field: "schema_version"}},
			want:    "payload schema field check failed:\na/p.go: listed field \"schema_version\" in Migrated is gone: remove it from allowedExistingVersionFields",
		},
		{
			name:  "fails when one of two listed duplicate fields is gone",
			files: []string{"a/p.go"},
			sources: map[string]string{
				"a/p.go": "package a\n\nfunc encode() {\n\t_ = struct {\n\t\tFormat string `json:\"format\"`\n\t}{}\n}\n",
			},
			allowed: []versionFieldKey{
				{file: "a/p.go", owner: "encode", field: "format"},
				{file: "a/p.go", owner: "encode", field: "format"},
			},
			want: "payload schema field check failed:\na/p.go: listed field \"format\" in encode appears 1 time(s), expected 2: remove the extra entry from allowedExistingVersionFields",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := ""
			if err := checkPayloadSchemaFields(tc.files, goNameSources(tc.sources), tc.allowed); err != nil {
				got = err.Error()
			}
			if got != tc.want {
				t.Fatalf("checkPayloadSchemaFields() =\n%s\nwant:\n%s", got, tc.want)
			}
		})
	}
}
