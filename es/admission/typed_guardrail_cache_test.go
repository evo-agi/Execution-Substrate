package admission

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
)

// typedPackageAnalysis holds a read-only index of one loaded package. Every
// guard query over a package reads the same syntax trees and types.Info, so
// the parent links, identifier uses and method identities are computed once
// per package instead of once per query. Packages the tests build themselves
// have no analysis and use the direct walkers below.
type typedPackageAnalysis struct {
	pkg *typedProductionPackage

	parentsOnce sync.Once
	parents     map[string]map[ast.Node]ast.Node

	indexOnce           sync.Once
	objects             []types.Object
	usesByObject        map[types.Object][]typedGuardIdentUse
	functionsByIdentity map[string][]*types.Func
	dynamicById         map[string][]typedGuardDynamicSite

	mu                   sync.Mutex
	referencesByIdentity map[string][]typedReference
	referencesToTarget   map[types.Object][]typedReference
	dynamicCache         map[typedGuardDynamicCacheKey][]typedReference
}

type typedGuardIdentUse struct {
	fileName   string
	identifier *ast.Ident
}

type typedGuardDynamicSite struct {
	fileName   string
	identifier *ast.Ident
	object     *types.Func
	kind       string
}

type typedGuardDynamicCacheKey struct {
	identity string
	excluded *types.Func
}

func newTypedPackageAnalysis(pkg *typedProductionPackage) *typedPackageAnalysis {
	return &typedPackageAnalysis{pkg: pkg}
}

func (pkg *typedProductionPackage) guardAnalysis() *typedPackageAnalysis {
	return pkg.analysis
}

func (pkg *typedProductionPackage) guardParents(fileName string, file *ast.File) map[ast.Node]ast.Node {
	if pkg.analysis != nil {
		pkg.analysis.ensureParents()
		if parents, ok := pkg.analysis.parents[fileName]; ok {
			return parents
		}
	}
	return astParentMap(file)
}

func (analysis *typedPackageAnalysis) ensureParents() {
	analysis.parentsOnce.Do(func() {
		analysis.parents = make(map[string]map[ast.Node]ast.Node, len(analysis.pkg.files))
		for fileName, file := range analysis.pkg.files {
			analysis.parents[fileName] = astParentMap(file)
		}
	})
}

// typedGuardAbstractMethod reports whether a method is declared by an
// interface or a type parameter constraint. Such a method is an occurrence
// any concrete method of the same name can be reached through.
func typedGuardAbstractMethod(function *types.Func) bool {
	signature, ok := function.Type().(*types.Signature)
	return ok && signature.Recv() != nil && types.IsInterface(signature.Recv().Type())
}

func (analysis *typedPackageAnalysis) ensureIndex() {
	analysis.ensureParents()
	analysis.indexOnce.Do(func() {
		analysis.usesByObject = make(map[types.Object][]typedGuardIdentUse)
		analysis.functionsByIdentity = make(map[string][]*types.Func)
		analysis.dynamicById = make(map[string][]typedGuardDynamicSite)
		seenFunction := make(map[*types.Func]bool)
		addFunction := func(function *types.Func) {
			if seenFunction[function] {
				return
			}
			seenFunction[function] = true
			identity := planQualifiedFunction(function)
			analysis.functionsByIdentity[identity] = append(analysis.functionsByIdentity[identity], function)
		}
		fileNames := make([]string, 0, len(analysis.pkg.files))
		for fileName := range analysis.pkg.files {
			fileNames = append(fileNames, fileName)
		}
		sort.Strings(fileNames)
		for _, fileName := range fileNames {
			file := analysis.pkg.files[fileName]
			ast.Inspect(file, func(node ast.Node) bool {
				identifier, ok := node.(*ast.Ident)
				if !ok {
					return true
				}
				if object := analysis.pkg.info.Uses[identifier]; object != nil {
					if _, recorded := analysis.usesByObject[object]; !recorded {
						analysis.objects = append(analysis.objects, object)
					}
					analysis.usesByObject[object] = append(analysis.usesByObject[object], typedGuardIdentUse{
						fileName:   fileName,
						identifier: identifier,
					})
					if function, ok := object.(*types.Func); ok {
						addFunction(function)
					}
				}
				if function, ok := analysis.pkg.info.Defs[identifier].(*types.Func); ok && typedGuardAbstractMethod(function) {
					id := function.Id()
					analysis.dynamicById[id] = append(analysis.dynamicById[id], typedGuardDynamicSite{
						fileName:   fileName,
						identifier: identifier,
						object:     function,
						kind:       "interface-method",
					})
				} else if function, ok := analysis.pkg.info.Uses[identifier].(*types.Func); ok && typedGuardAbstractMethod(function) {
					id := function.Id()
					analysis.dynamicById[id] = append(analysis.dynamicById[id], typedGuardDynamicSite{
						fileName:   fileName,
						identifier: identifier,
						object:     function,
						kind:       "interface-selection",
					})
				}
				return true
			})
		}
		analysis.referencesByIdentity = make(map[string][]typedReference)
		analysis.referencesToTarget = make(map[types.Object][]typedReference)
		analysis.dynamicCache = make(map[typedGuardDynamicCacheKey][]typedReference)
	})
}

func typedGuardReference(pkg *typedProductionPackage, fileName string, parents map[ast.Node]ast.Node, identifier *ast.Ident, identity string) typedReference {
	parent := parents[identifier]
	expression := ast.Expr(identifier)
	methodExpression := false
	if selector, ok := parent.(*ast.SelectorExpr); ok && selector.Sel == identifier {
		expression = selector
		if selection := pkg.info.Selections[selector]; selection != nil && selection.Kind() == types.MethodExpr {
			methodExpression = true
		}
	}
	call, directCall := parents[expression].(*ast.CallExpr)
	directCall = directCall && call.Fun == expression
	referenceKind := "reference"
	if directCall {
		referenceKind = "direct-call"
	}
	if methodExpression {
		referenceKind = "method-expression"
	}
	insideLiteral := insideFunctionLiteral(parents, identifier)
	accessKind := typedReferenceAccessKind(pkg.info, parents, expression)
	if insideLiteral {
		referenceKind += "+closure"
	}
	return typedReference{
		packagePath:       pkg.importPath,
		site:              typedFunctionSite(fileName, enclosingFunction(parents, identifier)),
		objectIdentity:    identity,
		referenceKind:     referenceKind,
		accessKind:        accessKind,
		directCall:        directCall,
		methodExpression:  methodExpression,
		insideFuncLiteral: insideLiteral,
		position:          guardPosition(pkg.fset, identifier.Pos()),
	}
}

func sortTypedGuardReferences(references []typedReference) {
	sort.Slice(references, func(left int, right int) bool {
		if references[left].site != references[right].site {
			return references[left].site < references[right].site
		}
		return references[left].position.Offset < references[right].position.Offset
	})
}

func clipTypedReferences(references []typedReference) []typedReference {
	return references[:len(references):len(references)]
}

func (analysis *typedPackageAnalysis) referencesForObject(object types.Object) []typedReference {
	uses := analysis.usesByObject[object]
	if len(uses) == 0 {
		return nil
	}
	identity := planObjectIdentity(object)
	references := make([]typedReference, 0, len(uses))
	for _, use := range uses {
		parents := analysis.parents[use.fileName]
		references = append(references, typedGuardReference(analysis.pkg, use.fileName, parents, use.identifier, identity))
	}
	sortTypedGuardReferences(references)
	return clipTypedReferences(references)
}

func (analysis *typedPackageAnalysis) referencesMatching(matches func(types.Object) bool) []typedReference {
	analysis.ensureIndex()
	var references []typedReference
	for _, object := range analysis.objects {
		if matches(object) {
			references = append(references, analysis.referencesForObject(object)...)
		}
	}
	sortTypedGuardReferences(references)
	return references
}

func (analysis *typedPackageAnalysis) referencesForFunctionIdentity(identity string) []typedReference {
	analysis.ensureIndex()
	analysis.mu.Lock()
	if references, ok := analysis.referencesByIdentity[identity]; ok {
		analysis.mu.Unlock()
		return references
	}
	analysis.mu.Unlock()
	var references []typedReference
	for _, function := range analysis.functionsByIdentity[identity] {
		references = append(references, analysis.referencesForObject(function)...)
	}
	sortTypedGuardReferences(references)
	references = clipTypedReferences(references)
	analysis.mu.Lock()
	if existing, ok := analysis.referencesByIdentity[identity]; ok {
		analysis.mu.Unlock()
		return existing
	}
	analysis.referencesByIdentity[identity] = references
	analysis.mu.Unlock()
	return references
}

func (analysis *typedPackageAnalysis) dynamicReferences(target *types.Func) []typedReference {
	signature, ok := target.Type().(*types.Signature)
	if !ok || signature.Recv() == nil {
		return nil
	}
	analysis.ensureIndex()
	id := target.Id()
	sites := analysis.dynamicById[id]
	if len(sites) == 0 {
		return nil
	}
	identity := planObjectIdentity(target)
	excluded := false
	for _, site := range sites {
		if site.object == target {
			excluded = true
			break
		}
	}
	key := typedGuardDynamicCacheKey{identity: identity}
	if excluded {
		key.excluded = target
	}
	analysis.mu.Lock()
	if references, ok := analysis.dynamicCache[key]; ok {
		analysis.mu.Unlock()
		return references
	}
	analysis.mu.Unlock()
	var references []typedReference
	for _, site := range sites {
		if site.object == target {
			continue
		}
		parents := analysis.parents[site.fileName]
		references = append(references, typedReference{
			packagePath:       analysis.pkg.importPath,
			site:              typedFunctionSite(site.fileName, enclosingFunction(parents, site.identifier)),
			objectIdentity:    identity,
			referenceKind:     site.kind,
			accessKind:        site.kind,
			insideFuncLiteral: insideFunctionLiteral(parents, site.identifier),
			position:          guardPosition(analysis.pkg.fset, site.identifier.Pos()),
		})
	}
	sortTypedReferences(references)
	references = clipTypedReferences(references)
	analysis.mu.Lock()
	if existing, ok := analysis.dynamicCache[key]; ok {
		analysis.mu.Unlock()
		return existing
	}
	analysis.dynamicCache[key] = references
	analysis.mu.Unlock()
	return references
}

func (pkg *typedProductionPackage) referencesToWithAnalysis(analysis *typedPackageAnalysis, target types.Object) []typedReference {
	analysis.ensureIndex()
	analysis.mu.Lock()
	if references, ok := analysis.referencesToTarget[target]; ok {
		analysis.mu.Unlock()
		return references
	}
	analysis.mu.Unlock()
	references := pkg.referencesMatching(func(object types.Object) bool { return object == target })
	if method, ok := target.(*types.Func); ok {
		if dynamic := pkg.dynamicMethodReferences(method); len(dynamic) != 0 {
			combined := make([]typedReference, 0, len(references)+len(dynamic))
			combined = append(combined, references...)
			combined = append(combined, dynamic...)
			sortTypedReferences(combined)
			references = combined
		}
	}
	if field, ok := target.(*types.Var); ok && field.IsField() {
		if owner := pkg.structDeclaring(field); owner != nil {
			extra := pkg.wholeValueReferences(owner, field, planObjectIdentity(field))
			combined := make([]typedReference, 0, len(references)+len(extra))
			combined = append(combined, references...)
			combined = append(combined, extra...)
			sortTypedReferences(combined)
			references = combined
		}
	}
	references = clipTypedReferences(references)
	analysis.mu.Lock()
	if existing, ok := analysis.referencesToTarget[target]; ok {
		analysis.mu.Unlock()
		return existing
	}
	analysis.referencesToTarget[target] = references
	analysis.mu.Unlock()
	return references
}

const typedGuardPatternsSeparator = "\x00"

type typedGuardTargetKey struct {
	repositoryRoot string
	target         productionBuildTarget
}

type typedGuardLoadKey struct {
	repositoryRoot string
	target         productionBuildTarget
	patterns       string
}

type typedGuardPackageKey struct {
	importPath string
	dir        string
	files      string
}

type typedGuardParseKey struct {
	path   string
	digest [32]byte
}

type typedGuardSourceFile struct {
	relative string
	absolute string
	raw      string
}

type typedGuardTargetCache struct {
	repositoryRoot string
	target         productionBuildTarget
	fset           *token.FileSet

	mu           sync.Mutex
	exportPaths  map[string]string
	importer     types.Importer
	parseCache   map[typedGuardParseKey]*ast.File
	sourceCache  map[typedGuardPackageKey][]typedGuardSourceFile
	packageCache map[typedGuardPackageKey]*typedProductionPackage
}

type typedGuardLockedImporter struct {
	mu       sync.Mutex
	importer types.Importer
}

func (guarded *typedGuardLockedImporter) Import(importPath string) (*types.Package, error) {
	guarded.mu.Lock()
	defer guarded.mu.Unlock()
	return guarded.importer.Import(importPath)
}

func (guarded *typedGuardLockedImporter) ImportFrom(importPath string, srcDir string, mode types.ImportMode) (*types.Package, error) {
	guarded.mu.Lock()
	defer guarded.mu.Unlock()
	if from, ok := guarded.importer.(types.ImporterFrom); ok {
		return from.ImportFrom(importPath, srcDir, mode)
	}
	return guarded.importer.Import(importPath)
}

var typedGuardCaches = struct {
	mu       sync.Mutex
	metadata map[typedGuardLoadKey]*typedProductionMetadata
	views    map[typedGuardLoadKey]typedProductionView
	targets  map[typedGuardTargetKey]*typedGuardTargetCache
}{
	metadata: make(map[typedGuardLoadKey]*typedProductionMetadata),
	views:    make(map[typedGuardLoadKey]typedProductionView),
	targets:  make(map[typedGuardTargetKey]*typedGuardTargetCache),
}

func typedGuardProductionTargets() []productionBuildTarget {
	return []productionBuildTarget{
		{goos: "darwin", goarch: "arm64"},
		{goos: "linux", goarch: "amd64"},
		{goos: "linux", goarch: "arm64"},
	}
}

func typedGuardPatternsKey(patterns []string) string {
	return strings.Join(patterns, typedGuardPatternsSeparator)
}

func newTypedGuardTargetCache(repositoryRoot string, target productionBuildTarget) *typedGuardTargetCache {
	return &typedGuardTargetCache{
		repositoryRoot: repositoryRoot,
		target:         target,
		fset:           token.NewFileSet(),
		exportPaths:    make(map[string]string),
		parseCache:     make(map[typedGuardParseKey]*ast.File),
		sourceCache:    make(map[typedGuardPackageKey][]typedGuardSourceFile),
		packageCache:   make(map[typedGuardPackageKey]*typedProductionPackage),
	}
}

func typedGuardTargetCacheFor(repositoryRoot string, target productionBuildTarget) *typedGuardTargetCache {
	key := typedGuardTargetKey{repositoryRoot: repositoryRoot, target: target}
	typedGuardCaches.mu.Lock()
	defer typedGuardCaches.mu.Unlock()
	cache := typedGuardCaches.targets[key]
	if cache == nil {
		cache = newTypedGuardTargetCache(repositoryRoot, target)
		typedGuardCaches.targets[key] = cache
	}
	return cache
}

func typedGuardPackageKeyOf(item goListProductionPackage) typedGuardPackageKey {
	return typedGuardPackageKey{
		importPath: item.ImportPath,
		dir:        item.Dir,
		files:      strings.Join(item.GoFiles, typedGuardPatternsSeparator),
	}
}

func (cache *typedGuardTargetCache) registerExports(packages map[string]goListProductionPackage) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	for importPath, item := range packages {
		if item.Export != "" {
			cache.exportPaths[importPath] = item.Export
		}
	}
}

func (cache *typedGuardTargetCache) lookupExport(importPath string) (io.ReadCloser, error) {
	cache.mu.Lock()
	export := cache.exportPaths[importPath]
	cache.mu.Unlock()
	if export == "" {
		return nil, fmt.Errorf("export data is unavailable for %s", importPath)
	}
	return os.Open(export)
}

func (cache *typedGuardTargetCache) sharedImporter() types.Importer {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.importer == nil {
		cache.importer = &typedGuardLockedImporter{importer: importer.ForCompiler(cache.fset, "gc", cache.lookupExport)}
	}
	return cache.importer
}

func (cache *typedGuardTargetCache) packageSources(item goListProductionPackage) ([]typedGuardSourceFile, error) {
	key := typedGuardPackageKeyOf(item)
	cache.mu.Lock()
	if files, ok := cache.sourceCache[key]; ok {
		cache.mu.Unlock()
		return files, nil
	}
	cache.mu.Unlock()
	files := make([]typedGuardSourceFile, 0, len(item.GoFiles))
	for _, fileName := range item.GoFiles {
		absolutePath := filepath.Join(item.Dir, fileName)
		repositoryRelativePath, err := filepath.Rel(cache.repositoryRoot, absolutePath)
		if err != nil || repositoryRelativePath == ".." || strings.HasPrefix(repositoryRelativePath, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("normalize production source path %s: %v", absolutePath, err)
		}
		repositoryRelativePath = filepath.ToSlash(repositoryRelativePath)
		raw, err := os.ReadFile(absolutePath)
		if err != nil {
			return nil, fmt.Errorf("read production source %s: %v", absolutePath, err)
		}
		files = append(files, typedGuardSourceFile{
			relative: repositoryRelativePath,
			absolute: absolutePath,
			raw:      string(raw),
		})
	}
	cache.mu.Lock()
	if existing, ok := cache.sourceCache[key]; ok {
		cache.mu.Unlock()
		return existing, nil
	}
	cache.sourceCache[key] = files
	cache.mu.Unlock()
	return files, nil
}

func (cache *typedGuardTargetCache) parseFile(absolutePath string, raw []byte) (*ast.File, error) {
	key := typedGuardParseKey{path: absolutePath, digest: sha256.Sum256(raw)}
	cache.mu.Lock()
	if file, ok := cache.parseCache[key]; ok {
		cache.mu.Unlock()
		return file, nil
	}
	cache.mu.Unlock()
	file, err := parser.ParseFile(cache.fset, absolutePath, raw, parser.AllErrors)
	if err != nil {
		return nil, err
	}
	cache.mu.Lock()
	if existing, ok := cache.parseCache[key]; ok {
		cache.mu.Unlock()
		return existing, nil
	}
	cache.parseCache[key] = file
	cache.mu.Unlock()
	return file, nil
}

func (cache *typedGuardTargetCache) typeCheckPackage(item goListProductionPackage, overlay map[string]string,
	typeErrors *[]string) (*typedProductionPackage, error) {
	key := typedGuardPackageKeyOf(item)
	if overlay == nil && typeErrors == nil {
		cache.mu.Lock()
		if pkg, ok := cache.packageCache[key]; ok {
			cache.mu.Unlock()
			return pkg, nil
		}
		cache.mu.Unlock()
	}
	sourceFiles, err := cache.packageSources(item)
	if err != nil {
		return nil, err
	}
	parsed := make(map[string]*ast.File, len(sourceFiles))
	sources := make(map[string]string, len(sourceFiles))
	files := make([]*ast.File, 0, len(sourceFiles))
	replaced := 0
	for _, sourceFile := range sourceFiles {
		raw := []byte(sourceFile.raw)
		if replacement, ok := overlay[sourceFile.relative]; ok {
			raw = []byte(replacement)
			replaced++
		}
		file, err := cache.parseFile(sourceFile.absolute, raw)
		if err != nil {
			return nil, fmt.Errorf("parse production source %s: %v", sourceFile.absolute, err)
		}
		parsed[sourceFile.relative] = file
		sources[sourceFile.relative] = string(raw)
		files = append(files, file)
	}
	if replaced != len(overlay) {
		return nil, fmt.Errorf("overlay for %s names %d files, %d of them belong to the package", item.ImportPath, len(overlay), replaced)
	}
	info := &types.Info{
		Defs:       make(map[*ast.Ident]types.Object),
		Uses:       make(map[*ast.Ident]types.Object),
		Types:      make(map[ast.Expr]types.TypeAndValue),
		Selections: make(map[*ast.SelectorExpr]*types.Selection),
		Instances:  make(map[*ast.Ident]types.Instance),
	}
	config := types.Config{
		Importer: cache.sharedImporter(),
		Sizes:    types.SizesFor("gc", cache.target.goarch),
	}
	if typeErrors != nil {
		config.Error = func(err error) {
			var typeError types.Error
			if !errors.As(err, &typeError) {
				*typeErrors = append(*typeErrors, err.Error())
				return
			}
			position := guardPosition(typeError.Fset, typeError.Pos)
			name := position.Filename
			if relative, relErr := filepath.Rel(cache.repositoryRoot, name); relErr == nil {
				name = filepath.ToSlash(relative)
			}
			*typeErrors = append(*typeErrors, fmt.Sprintf("%s:%d: %s", name, position.Line, typeError.Msg))
		}
		_, _ = config.Check(item.ImportPath, cache.fset, files, info)
		return nil, nil
	}
	typedPackage, err := config.Check(item.ImportPath, cache.fset, files, info)
	if err != nil {
		return nil, fmt.Errorf("type-check production package %s: %v", item.ImportPath, err)
	}
	result := &typedProductionPackage{
		dir:        item.Dir,
		importPath: item.ImportPath,
		fset:       cache.fset,
		files:      parsed,
		sources:    sources,
		info:       info,
		pkg:        typedPackage,
	}
	result.analysis = newTypedPackageAnalysis(result)
	if overlay == nil && typeErrors == nil {
		cache.mu.Lock()
		if existing, ok := cache.packageCache[key]; ok {
			cache.mu.Unlock()
			return existing, nil
		}
		cache.packageCache[key] = result
		cache.mu.Unlock()
	}
	return result, nil
}

func loadTypedProductionMetadataForTarget(repositoryRoot string, target productionBuildTarget, patterns []string,
	guard *typedGuardTargetCache) (*typedProductionMetadata, error) {
	moduleCache, err := guardModuleCache(repositoryRoot, target)
	if err != nil {
		return nil, fmt.Errorf("read the go environment for %s: %v", target, err)
	}
	args := append([]string{"list", "-deps", "-export", "-json"}, patterns...)
	goBinary := filepath.Join(runtime.GOROOT(), "bin", "go")
	command := exec.Command(goBinary, args...)
	command.Dir = repositoryRoot
	command.Env = productionGoListEnvironment(target)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("load typed production package metadata for %s: %v: %s", target, err, stderr.String())
	}
	packages := make(map[string]goListProductionPackage)
	decoder := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	for {
		var item goListProductionPackage
		err := decoder.Decode(&item)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("decode go list metadata: %v", err)
		}
		if item.Error != nil {
			return nil, fmt.Errorf("go list package %s: %s", item.ImportPath, item.Error.Err)
		}
		packages[item.ImportPath] = item
	}
	selected, err := selectCompiledRepositoryPackages(repositoryRoot, moduleCache, packages)
	if err != nil {
		return nil, fmt.Errorf("select production packages for %s: %v", target, err)
	}
	if len(selected) == 0 {
		return nil, fmt.Errorf("no production packages selected for %v", patterns)
	}
	if guard != nil {
		guard.registerExports(packages)
	}
	return &typedProductionMetadata{
		repositoryRoot: repositoryRoot,
		target:         target,
		packages:       packages,
		selected:       selected,
		guardTarget:    guard,
	}, nil
}

func loadTypedProductionMetadataCached(repositoryRoot string, target productionBuildTarget, patterns []string) (*typedProductionMetadata, error) {
	key := typedGuardLoadKey{repositoryRoot: repositoryRoot, target: target, patterns: typedGuardPatternsKey(patterns)}
	typedGuardCaches.mu.Lock()
	if metadata, ok := typedGuardCaches.metadata[key]; ok {
		typedGuardCaches.mu.Unlock()
		return metadata, nil
	}
	typedGuardCaches.mu.Unlock()
	guard := typedGuardTargetCacheFor(repositoryRoot, target)
	metadata, err := loadTypedProductionMetadataForTarget(repositoryRoot, target, patterns, guard)
	if err != nil {
		return nil, err
	}
	typedGuardCaches.mu.Lock()
	if existing, ok := typedGuardCaches.metadata[key]; ok {
		typedGuardCaches.mu.Unlock()
		return existing, nil
	}
	typedGuardCaches.metadata[key] = metadata
	typedGuardCaches.mu.Unlock()
	return metadata, nil
}

func loadTypedProductionViewsForRoot(repositoryRoot string, patterns []string, cacheable bool) ([]typedProductionView, error) {
	targets := typedGuardProductionTargets()
	patternsKey := typedGuardPatternsKey(patterns)
	views := make([]typedProductionView, len(targets))
	loaded := make([]bool, len(targets))
	errs := make([]error, len(targets))
	if cacheable {
		typedGuardCaches.mu.Lock()
		for index, target := range targets {
			key := typedGuardLoadKey{repositoryRoot: repositoryRoot, target: target, patterns: patternsKey}
			if view, ok := typedGuardCaches.views[key]; ok {
				views[index] = view
				loaded[index] = true
			}
		}
		typedGuardCaches.mu.Unlock()
	}
	var wait sync.WaitGroup
	for index, target := range targets {
		if loaded[index] {
			continue
		}
		wait.Add(1)
		go func(index int, target productionBuildTarget) {
			defer wait.Done()
			var metadata *typedProductionMetadata
			var err error
			if cacheable {
				metadata, err = loadTypedProductionMetadataCached(repositoryRoot, target, patterns)
			} else {
				guard := newTypedGuardTargetCache(repositoryRoot, target)
				metadata, err = loadTypedProductionMetadataForTarget(repositoryRoot, target, patterns, guard)
			}
			if err != nil {
				errs[index] = err
				return
			}
			packages, err := metadata.typeCheckSelectedResult()
			if err != nil {
				errs[index] = err
				return
			}
			view := typedProductionView{target: target, packages: packages, metadata: metadata}
			if cacheable {
				typedGuardCaches.mu.Lock()
				typedGuardCaches.views[typedGuardLoadKey{repositoryRoot: repositoryRoot, target: target, patterns: patternsKey}] = view
				typedGuardCaches.mu.Unlock()
			}
			views[index] = view
		}(index, target)
	}
	wait.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return views, nil
}

func loadTypedAdmissionTestPackageViews(repositoryRoot string) ([]typedProductionView, error) {
	targets := typedGuardProductionTargets()
	views := make([]typedProductionView, len(targets))
	errs := make([]error, len(targets))
	var wait sync.WaitGroup
	for index, target := range targets {
		wait.Add(1)
		go func(index int, target productionBuildTarget) {
			defer wait.Done()
			pkg, err := loadTypedAdmissionTestPackageViewForTarget(repositoryRoot, target)
			if err != nil {
				errs[index] = err
				return
			}
			views[index] = typedProductionView{
				target:   target,
				packages: []*typedProductionPackage{pkg},
			}
		}(index, target)
	}
	wait.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return views, nil
}

func loadTypedAdmissionTestPackageViewForTarget(repositoryRoot string, target productionBuildTarget) (*typedProductionPackage, error) {
	const admissionImportPath = "execution-substrate/es/admission"
	goBinary := filepath.Join(runtime.GOROOT(), "bin", "go")
	command := exec.Command(goBinary, "list", "-deps", "-test", "-export", "-json", "./es/admission")
	command.Dir = repositoryRoot
	command.Env = productionGoListEnvironment(target)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("load typed admission test metadata for %s: %v: %s", target, err, stderr.String())
	}
	metadata := make(map[string]goListProductionPackage)
	var selected *goListProductionPackage
	decoder := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	for {
		var item goListProductionPackage
		err := decoder.Decode(&item)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("decode admission test go list metadata: %v", err)
		}
		if item.Error != nil {
			return nil, fmt.Errorf("go list package %s: %s", item.ImportPath, item.Error.Err)
		}
		metadata[item.ImportPath] = item
		if item.ForTest == admissionImportPath && strings.HasPrefix(item.ImportPath, admissionImportPath+" [") &&
			len(item.TestGoFiles) != 0 {
			copy := item
			selected = &copy
		}
	}
	if selected == nil {
		return nil, fmt.Errorf("admission internal-test package was not selected for %s", target)
	}
	fset := token.NewFileSet()
	parsed := make(map[string]*ast.File, len(selected.GoFiles))
	sources := make(map[string]string, len(selected.GoFiles))
	files := make([]*ast.File, 0, len(selected.GoFiles))
	for _, fileName := range selected.GoFiles {
		absolutePath := filepath.Join(selected.Dir, fileName)
		repositoryRelativePath, err := filepath.Rel(repositoryRoot, absolutePath)
		if err != nil || repositoryRelativePath == ".." || strings.HasPrefix(repositoryRelativePath, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("normalize admission test source path %s: %v", absolutePath, err)
		}
		repositoryRelativePath = filepath.ToSlash(repositoryRelativePath)
		raw, err := os.ReadFile(absolutePath)
		if err != nil {
			return nil, fmt.Errorf("read admission test source %s: %v", absolutePath, err)
		}
		file, err := parser.ParseFile(fset, absolutePath, raw, parser.AllErrors)
		if err != nil {
			return nil, fmt.Errorf("parse admission test source %s: %v", absolutePath, err)
		}
		parsed[repositoryRelativePath] = file
		sources[repositoryRelativePath] = string(raw)
		files = append(files, file)
	}
	info := &types.Info{
		Defs:       make(map[*ast.Ident]types.Object),
		Uses:       make(map[*ast.Ident]types.Object),
		Types:      make(map[ast.Expr]types.TypeAndValue),
		Selections: make(map[*ast.SelectorExpr]*types.Selection),
		Instances:  make(map[*ast.Ident]types.Instance),
	}
	lookup := func(importPath string) (io.ReadCloser, error) {
		dependency, ok := metadata[importPath]
		if !ok || dependency.Export == "" {
			return nil, fmt.Errorf("export data is unavailable for %s", importPath)
		}
		return os.Open(dependency.Export)
	}
	config := types.Config{
		Importer: importer.ForCompiler(fset, "gc", lookup),
		Sizes:    types.SizesFor("gc", target.goarch),
	}
	typedPackage, err := config.Check(admissionImportPath, fset, files, info)
	if err != nil {
		return nil, fmt.Errorf("type-check admission test package for %s: %v", target, err)
	}
	return &typedProductionPackage{
		dir:        selected.Dir,
		importPath: admissionImportPath,
		fset:       fset,
		files:      parsed,
		sources:    sources,
		info:       info,
		pkg:        typedPackage,
	}, nil
}
