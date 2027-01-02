package executionsubstrate_test

import (
	"fmt"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// This file holds the layout rules that README.md states under "Repo
// Structure". Every service directory has the same shape:
//
//	<svc>/api/        the HTTP adapter
//	<svc>/app/        wiring, used by cmd/<svc> and by in-process tests
//	<svc>/config/     the config file and its loader
//	<svc>/contract/   only when another service's code needs this service's
//	                  types: wire types and their canonical form, and no
//	                  import of any service package
//	<svc>/<domain>/   packages named for what they do
//	<svc>/internal/   packages private to the service
//
// An optional add-on has that shape too, in addons/<name>/, with its programs in
// addons/<name>/cmd/.
//
// Apart from the repository-wide tests at the repository root, Go code
// lives only in the service directories, addons/, cmd/, internal/ and scripts/.
// Code of one service reaches another service only through that service's
// contract package. A test may also start another service
// in-process through its app and config packages. Anything else is listed by
// file in layoutCrossServiceExceptions, with its reason. No code at all
// reaches into an add-on from outside it, and no exception can allow that.

// layoutServices are the services of this repository.
var layoutServices = []string{"ags", "ars", "egs", "es"}

// layoutAddOns are the optional add-ons, by their folder. Everything else
// builds without them.
var layoutAddOns = []string{"addons/mags"}

// layoutRequiredPackages are the packages every service has.
var layoutRequiredPackages = []string{"api", "app", "config"}

// layoutGenericPackageNames say nothing about what a package holds. No
// package directory under a service may have one of these names.
var layoutGenericPackageNames = map[string]bool{
	"common": true, "helper": true, "helpers": true, "lib": true, "misc": true,
	"model": true, "models": true, "shared": true, "types": true, "util": true,
	"utils": true,
}

// layoutOtherTopDirectories are the top-level directories besides the
// services and addons/ that may hold Go code.
var layoutOtherTopDirectories = map[string]bool{"cmd": true, "internal": true, "scripts": true}

// layoutCommandService names, for each program under cmd/, the one service
// whose packages it may import.
var layoutCommandService = map[string]string{
	"ags":                  "ags",
	"ars":                  "ars",
	"egs":                  "egs",
	"es":                   "es",
	"es-runtime-support":   "es",
	"es-workload-api-mock": "es",
}

// layoutImport is one import in one file. Both paths are relative to the
// repository root and the module path.
type layoutImport struct {
	file     string
	imported string
}

// layoutCrossServiceExceptions are the only imports of another service's
// package that the rules above do not allow. Each must still be in use: an
// entry that no file needs any more fails the test, so the list only
// shrinks.
var layoutCrossServiceExceptions = map[layoutImport]string{
	{"ags/app/app_integration_test.go", "ars/index"}:                   "reads ARS's on-disk index of an in-process ARS",
	{"ags/app/app_integration_test.go", "ars/store"}:                   "reads ARS's on-disk blob store of an in-process ARS",
	{"ags/app/app_integration_test.go", "es/admission"}:                "builds ES prepare requests, whose types live in es/admission, and names ES's run request limit for the wire limit test",
	{"es/admission/trust_model_real_egs_test.go", "egs/api"}:           "drives ES's v2 trust model fetch through the real EGS handler, so ES's query and answer names are checked against EGS's code",
	{"es/admission/trust_model_real_egs_test.go", "egs/sign"}:          "signs that handler's answers with EGS's own signer",
	{"es/app/app_integration_test.go", "ars/index"}:                    "writes ARS's on-disk index for an in-process ARS",
	{"es/app/app_integration_test.go", "ars/store"}:                    "writes ARS's on-disk blob store for an in-process ARS",
	{"es/app/submit_integration_test.go", "ars/index"}:                 "reads ARS's on-disk index of an in-process ARS",
	{"es/app/submit_integration_test.go", "ars/store"}:                 "reads ARS's on-disk blob store of an in-process ARS",
	{"scripts/internal/revocationcarryover/main.go", "ars/index"}:      "carries revocations over to claims schema v2 by reading ARS's on-disk index with ARS's own reader",
	{"scripts/internal/revocationcarryover/main.go", "ars/store"}:      "reads the records ARS holds with ARS's own blob reader, which checks each blob's digest",
	{"scripts/internal/revocationcarryover/main.go", "es/config"}:      "reads the two parts of es.json it uses in ES's own config types, checked with their own Validate",
	{"scripts/internal/revocationcarryover/main_test.go", "ars/store"}: "writes ARS's on-disk blob store for the carry-over's fixtures",
	{"scripts/internal/esconfigcheck/main.go", "es/config"}:            "the ES upgrade script checks a config with ES's own loader",
	{"scripts/internal/agsconfigcheck/main.go", "ags/config"}:          "the ES binary deployment checks the AGS config with AGS's own loader",
	{"scripts/internal/egsconfigcheck/main.go", "egs/config"}:          "the ES binary deployment checks the EGS config with EGS's own loader",
	{"scripts/internal/arsconfigcheck/main.go", "ars/config"}:          "the service upgrade checks the ARS config with ARS's own loader",
	{"scripts/remote_alpha_user_identity_test.go", "ags/api"}:          "serves the minted identity through the real AGS handlers",
	{"scripts/remote_alpha_user_identity_test.go", "ags/publish"}:      "stubs the AGS publish service behind those handlers, whose types live in ags/publish",
	{"scripts/remote_alpha_user_identity_test.go", "es/admission"}:     "stubs the ES admission service behind the ES handlers, whose types live in es/admission",
	{"scripts/remote_alpha_user_identity_test.go", "es/api"}:           "serves the minted identity through the real ES handlers",
}

// layoutOwner splits a repository-relative path into the folder of the service
// or add-on that holds it and what comes below that folder. The folder is
// empty when neither holds it.
func layoutOwner(path string) (owner string, below []string) {
	for _, folder := range slices.Concat(layoutServices, layoutAddOns) {
		if rest, inside := strings.CutPrefix(path, folder+"/"); inside {
			return folder, strings.Split(rest, "/")
		}
	}
	return "", nil
}

// layoutGoFileVisible reports whether the go command builds or tests the
// file at this repository-relative path: a .go file outside testdata and
// outside any file or directory whose name starts with "." or "_".
func layoutGoFileVisible(file string) bool {
	if !strings.HasSuffix(file, ".go") {
		return false
	}
	for _, segment := range strings.Split(file, "/") {
		if segment == "testdata" || strings.HasPrefix(segment, ".") || strings.HasPrefix(segment, "_") {
			return false
		}
	}
	return true
}

// serviceLayoutViolations checks the layout rules against files, which maps
// each Go file's repository-relative path to the import paths it declares.
// It returns one line per violation, sorted.
func serviceLayoutViolations(module string, files map[string][]string, exceptions map[layoutImport]string) []string {
	var violations []string
	topPackages := make(map[string]map[string]bool)
	used := make(map[layoutImport]bool, len(exceptions))
	programs := make(map[string]bool)

	for file, imports := range files {
		segments := strings.Split(file, "/")
		owner, below := layoutOwner(file)
		// program is the folder of the program that the file belongs to, and
		// programOwner the one service or add-on whose packages it may import.
		program, programOwner := "", ""
		switch {
		case owner != "":
			if len(below) < 2 {
				violations = append(violations, fmt.Sprintf("%s: the directory of a service or add-on holds packages, not Go files", file))
				continue
			}
			if topPackages[owner] == nil {
				topPackages[owner] = make(map[string]bool)
			}
			topPackages[owner][below[0]] = true
			for _, directory := range below[:len(below)-1] {
				if layoutGenericPackageNames[directory] {
					violations = append(violations, fmt.Sprintf("%s: package directory %q has a generic name; name it for what it holds", file, directory))
				}
			}
			if below[0] == "cmd" {
				if !slices.Contains(layoutAddOns, owner) || len(below) < 3 {
					violations = append(violations, fmt.Sprintf("%s: a program is in cmd/<program>/, or in addons/<add-on>/cmd/<program>/", file))
					continue
				}
				program, programOwner = owner+"/cmd/"+below[1], owner
			}
		case segments[0] == "cmd" && len(segments) >= 3:
			service, known := layoutCommandService[segments[1]]
			if !known {
				violations = append(violations, fmt.Sprintf("%s: program cmd/%s is not in layoutCommandService", file, segments[1]))
			}
			program, programOwner = "cmd/"+segments[1], service
		case segments[0] == "addons":
			violations = append(violations, fmt.Sprintf("%s: addons/ holds only the add-ons in layoutAddOns", file))
		case len(segments) >= 2 && !layoutOtherTopDirectories[segments[0]]:
			violations = append(violations, fmt.Sprintf("%s: top-level directory %s/ holds Go code but is not a service in layoutServices, addons/, cmd/, internal/ or scripts/", file, segments[0]))
		}
		if program != "" {
			programs[program] = true
		}
		test := strings.HasSuffix(file, "_test.go")
		contract := owner != "" && below[0] == "contract"

		for _, imported := range imports {
			relative, ok := strings.CutPrefix(imported, module+"/")
			if !ok {
				continue
			}
			target, targetBelow := layoutOwner(relative)
			if target == "" {
				continue
			}
			if target != owner && slices.Contains(layoutAddOns, target) {
				violations = append(violations, fmt.Sprintf("%s imports %s: %s is an optional add-on, so nothing outside it may need it", file, relative, target))
				continue
			}
			if contract && !test {
				violations = append(violations, fmt.Sprintf("%s imports %s: a contract package imports no service package", file, relative))
				continue
			}
			if program != "" {
				if programOwner != target {
					violations = append(violations, fmt.Sprintf("%s imports %s: %s may import only %s", file, relative, program, programOwner))
				}
				continue
			}
			if target == owner {
				continue
			}
			allowed := false
			if len(targetBelow) == 1 {
				switch targetBelow[0] {
				case "contract":
					// Shared code in internal/ sits below every service and
					// depends on none of them.
					allowed = test || segments[0] != "internal"
				case "app", "config":
					allowed = test
				}
			}
			if allowed {
				continue
			}
			key := layoutImport{file: file, imported: relative}
			if _, listed := exceptions[key]; listed {
				used[key] = true
				continue
			}
			violations = append(violations, fmt.Sprintf("%s imports %s: another service is reached only through its contract package (and, from a test, its app or config package)", file, relative))
		}
	}

	for command, service := range layoutCommandService {
		if !slices.Contains(layoutServices, service) {
			violations = append(violations, fmt.Sprintf("program cmd/%s belongs to %s, which is not in layoutServices", command, service))
		}
	}
	required := make(map[string]string, len(layoutServices)+len(layoutAddOns)) // the program of each
	for _, service := range layoutServices {
		required[service] = "cmd/" + service
	}
	for _, addOn := range layoutAddOns {
		required[addOn] = addOn + "/cmd/" + path.Base(addOn)
	}
	for owner, program := range required {
		for _, name := range layoutRequiredPackages {
			if !topPackages[owner][name] {
				violations = append(violations, fmt.Sprintf("%s has no %s/ package", owner, name))
			}
		}
		if !programs[program] {
			violations = append(violations, fmt.Sprintf("%s has no %s program", owner, program))
		}
	}
	for key := range exceptions {
		if !used[key] {
			violations = append(violations, fmt.Sprintf("exception %s imports %s is no longer needed; remove it from layoutCrossServiceExceptions", key.file, key.imported))
		}
	}
	sort.Strings(violations)
	return violations
}

// repositoryGoImports parses the imports of every Go file the go command
// sees in this repository.
func repositoryGoImports(t *testing.T) map[string][]string {
	t.Helper()
	files, _ := repositoryFiles(t)
	result := make(map[string][]string)
	for _, file := range files {
		if !layoutGoFileVisible(file) {
			continue
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, source, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse imports of %s: %v", file, err)
		}
		imports := make([]string, 0, len(parsed.Imports))
		for _, spec := range parsed.Imports {
			imported, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatalf("%s: %v", file, err)
			}
			imports = append(imports, imported)
		}
		result[path.Clean(file)] = imports
	}
	if len(result) < 100 {
		t.Fatalf("found only %d Go files", len(result))
	}
	return result
}

func repositoryModulePath(t *testing.T) string {
	t.Helper()
	for _, line := range strings.Split(mustRead(t, "go.mod"), "\n") {
		if module, ok := strings.CutPrefix(strings.TrimSpace(line), "module "); ok {
			return strings.TrimSpace(module)
		}
	}
	t.Fatal("go.mod names no module")
	return ""
}

func TestServiceLayout(t *testing.T) {
	violations := serviceLayoutViolations(repositoryModulePath(t), repositoryGoImports(t), layoutCrossServiceExceptions)
	if len(violations) > 0 {
		t.Fatalf("service layout rules broken (see README.md, Repo Structure, and service_layout_test.go):\n%s", strings.Join(violations, "\n"))
	}
}

// TestServiceLayoutRefusals shows that each rule fails when broken, starting
// from a small repository that keeps every rule.
func TestServiceLayoutRefusals(t *testing.T) {
	const module = "example"
	valid := func() map[string][]string {
		files := map[string][]string{
			"ars/contract/types.go":              nil,
			"ars/index/index.go":                 nil,
			"ars/store/store.go":                 nil,
			"es/admission/service.go":            {"example/ars/contract", "example/es/config", "example/internal/httpx"},
			"es/app/app_test.go":                 {"example/ars/app", "example/ars/config", "example/ars/contract"},
			"es/internal/staticarchive/a.go":     nil,
			"internal/httpx/httpx.go":            nil,
			"internal/callerallowlist/a_test.go": {"example/es/config"},
			"scripts/a_test.go":                  {"example/es/config"},
			"cmd/es-runtime-support/main.go":     {"example/es/runtimehelper"},
		}
		for _, service := range layoutServices {
			for _, required := range layoutRequiredPackages {
				files[service+"/"+required+"/"+required+".go"] = nil
			}
			files["cmd/"+service+"/main.go"] = []string{"example/" + service + "/app", "example/" + service + "/config"}
		}
		for _, required := range layoutRequiredPackages {
			files["addons/mags/"+required+"/"+required+".go"] = nil
		}
		files["addons/mags/api/server.go"] = []string{"example/ars/contract", "example/internal/httpx", "example/addons/mags/config"}
		files["addons/mags/app/app_test.go"] = []string{"example/es/app", "example/es/config", "example/addons/mags/app"}
		files["addons/mags/cmd/mags/main.go"] = []string{"example/addons/mags/app", "example/addons/mags/config"}
		files["ars/api/server.go"] = []string{"example/ars/contract", "example/ars/index", "example/ars/store"}
		return files
	}
	if got := serviceLayoutViolations(module, valid(), nil); len(got) != 0 {
		t.Fatalf("the valid repository is refused: %v", got)
	}

	for name, test := range map[string]struct {
		change     func(map[string][]string)
		exceptions map[layoutImport]string
		want       string
	}{
		"production code reaching another service's store": {
			change: func(f map[string][]string) {
				f["es/admission/service.go"] = append(f["es/admission/service.go"], "example/ars/store")
			},
			want: "es/admission/service.go imports ars/store",
		},
		"production code reaching another service's api": {
			change: func(f map[string][]string) {
				f["es/admission/service.go"] = append(f["es/admission/service.go"], "example/ars/api")
			},
			want: "es/admission/service.go imports ars/api",
		},
		"production code reaching another service's app": {
			change: func(f map[string][]string) {
				f["es/admission/service.go"] = append(f["es/admission/service.go"], "example/ars/app")
			},
			want: "es/admission/service.go imports ars/app",
		},
		"production code reaching below another service's contract": {
			change: func(f map[string][]string) {
				f["es/admission/service.go"] = append(f["es/admission/service.go"], "example/ars/contract/v2")
			},
			want: "es/admission/service.go imports ars/contract/v2",
		},
		"a test reaching another service's store": {
			change: func(f map[string][]string) {
				f["es/app/app_test.go"] = append(f["es/app/app_test.go"], "example/ars/store")
			},
			want: "es/app/app_test.go imports ars/store",
		},
		"shared internal code depending on a service": {
			change: func(f map[string][]string) { f["internal/httpx/httpx.go"] = []string{"example/es/contract"} },
			want:   "internal/httpx/httpx.go imports es/contract",
		},
		"code outside the services reaching a service's config": {
			change: func(f map[string][]string) { f["scripts/tool/main.go"] = []string{"example/es/config"} },
			want:   "scripts/tool/main.go imports es/config",
		},
		"a contract package importing its own service's store": {
			change: func(f map[string][]string) { f["ars/contract/types.go"] = []string{"example/ars/store"} },
			want:   "ars/contract/types.go imports ars/store: a contract package",
		},
		"a contract package importing another service's contract": {
			change: func(f map[string][]string) { f["ars/contract/types.go"] = []string{"example/egs/contract"} },
			want:   "ars/contract/types.go imports egs/contract: a contract package",
		},
		"a program importing another service": {
			change: func(f map[string][]string) { f["cmd/es/main.go"] = append(f["cmd/es/main.go"], "example/ars/app") },
			want:   "cmd/es/main.go imports ars/app: cmd/es may import only es",
		},
		"an unknown program": {
			change: func(f map[string][]string) { f["cmd/zz/main.go"] = nil },
			want:   "program cmd/zz is not in layoutCommandService",
		},
		"a generic package name": {
			change: func(f map[string][]string) { f["egs/model/trustmodel.go"] = nil },
			want:   `package directory "model" has a generic name`,
		},
		"a generic name deeper down": {
			change: func(f map[string][]string) { f["es/admission/internal/util/a.go"] = nil },
			want:   `package directory "util" has a generic name`,
		},
		"a Go file directly in a service directory": {
			change: func(f map[string][]string) { f["egs/main.go"] = nil },
			want:   "egs/main.go: the directory of a service or add-on holds packages",
		},
		"a service without a config package": {
			change: func(f map[string][]string) { delete(f, "egs/config/config.go") },
			want:   "egs has no config/ package",
		},
		"a service without a program": {
			change: func(f map[string][]string) { delete(f, "cmd/egs/main.go") },
			want:   "egs has no cmd/egs program",
		},
		"a program inside a core service": {
			change: func(f map[string][]string) { f["es/cmd/es/main.go"] = nil },
			want:   "es/cmd/es/main.go: a program is in cmd/<program>/, or in addons/<add-on>/cmd/<program>/",
		},
		"a service reaching an add-on": {
			change: func(f map[string][]string) {
				f["es/admission/service.go"] = append(f["es/admission/service.go"], "example/addons/mags/contract")
			},
			want: "es/admission/service.go imports addons/mags/contract: addons/mags is an optional add-on",
		},
		"a contract package reaching an add-on": {
			change: func(f map[string][]string) { f["ars/contract/record.go"] = []string{"example/addons/mags/money"} },
			want:   "ars/contract/record.go imports addons/mags/money: addons/mags is an optional add-on",
		},
		"a program reaching an add-on": {
			change: func(f map[string][]string) {
				f["cmd/es/main.go"] = append(f["cmd/es/main.go"], "example/addons/mags/app")
			},
			want: "cmd/es/main.go imports addons/mags/app: addons/mags is an optional add-on",
		},
		"shared internal code reaching an add-on": {
			change: func(f map[string][]string) { f["internal/httpx/httpx.go"] = []string{"example/addons/mags/config"} },
			want:   "internal/httpx/httpx.go imports addons/mags/config: addons/mags is an optional add-on",
		},
		"a tool reaching an add-on": {
			change: func(f map[string][]string) { f["scripts/tool/main.go"] = []string{"example/addons/mags/config"} },
			want:   "scripts/tool/main.go imports addons/mags/config: addons/mags is an optional add-on",
		},
		"a test reaching an add-on, although it is listed": {
			change: func(f map[string][]string) {
				f["es/app/app_test.go"] = append(f["es/app/app_test.go"], "example/addons/mags/app")
			},
			exceptions: map[layoutImport]string{{"es/app/app_test.go", "addons/mags/app"}: "wanted"},
			want:       "es/app/app_test.go imports addons/mags/app: addons/mags is an optional add-on",
		},
		"a test at the root reaching an add-on": {
			change: func(f map[string][]string) { f["a_test.go"] = []string{"example/addons/mags/config"} },
			want:   "a_test.go imports addons/mags/config: addons/mags is an optional add-on",
		},
		"an add-on reaching a service's store": {
			change: func(f map[string][]string) {
				f["addons/mags/api/server.go"] = append(f["addons/mags/api/server.go"], "example/ars/store")
			},
			want: "addons/mags/api/server.go imports ars/store: another service",
		},
		"a program of an add-on importing a service": {
			change: func(f map[string][]string) {
				f["addons/mags/cmd/mags/main.go"] = append(f["addons/mags/cmd/mags/main.go"], "example/es/contract")
			},
			want: "addons/mags/cmd/mags/main.go imports es/contract: addons/mags/cmd/mags may import only addons/mags",
		},
		"an unknown add-on": {
			change: func(f map[string][]string) { f["addons/zz/api/a.go"] = nil },
			want:   "addons/zz/api/a.go: addons/ holds only the add-ons in layoutAddOns",
		},
		"a Go file directly in addons/": {
			change: func(f map[string][]string) { f["addons/a.go"] = nil },
			want:   "addons/a.go: addons/ holds only the add-ons in layoutAddOns",
		},
		"a Go file directly in an add-on": {
			change: func(f map[string][]string) { f["addons/mags/a.go"] = nil },
			want:   "addons/mags/a.go: the directory of a service or add-on holds packages",
		},
		"a Go file directly in the cmd/ of an add-on": {
			change: func(f map[string][]string) { f["addons/mags/cmd/main.go"] = nil },
			want:   "addons/mags/cmd/main.go: a program is in",
		},
		"a generic name in an add-on": {
			change: func(f map[string][]string) { f["addons/mags/models/a.go"] = nil },
			want:   `package directory "models" has a generic name`,
		},
		"an add-on without a config package": {
			change: func(f map[string][]string) { delete(f, "addons/mags/config/config.go") },
			want:   "addons/mags has no config/ package",
		},
		"an add-on without a program": {
			change: func(f map[string][]string) { delete(f, "addons/mags/cmd/mags/main.go") },
			want:   "addons/mags has no addons/mags/cmd/mags program",
		},
		"an exception nothing needs any more": {
			change:     func(map[string][]string) {},
			exceptions: map[layoutImport]string{{"es/app/app_test.go", "ars/store"}: "gone"},
			want:       "exception es/app/app_test.go imports ars/store is no longer needed",
		},
	} {
		t.Run(name, func(t *testing.T) {
			files := valid()
			test.change(files)
			got := serviceLayoutViolations(module, files, test.exceptions)
			found := false
			for _, violation := range got {
				found = found || strings.Contains(violation, test.want)
			}
			if !found {
				t.Fatalf("got %q, want a violation containing %q", got, test.want)
			}
		})
	}

	// Each entry of the rule lists is held here twice: the lists must equal
	// these, and every entry is shown to refuse what it names. Dropping an
	// entry from a list, which would let a rule lapse without failing any
	// other test, fails here.
	wantServices := []string{"ags", "ars", "egs", "es"}
	wantAddOns := []string{"addons/mags"}
	wantRequired := []string{"api", "app", "config"}
	wantGeneric := []string{"common", "helper", "helpers", "lib", "misc", "model", "models", "shared", "types", "util", "utils"}
	gotGeneric := make([]string, 0, len(layoutGenericPackageNames))
	for name := range layoutGenericPackageNames {
		gotGeneric = append(gotGeneric, name)
	}
	sort.Strings(gotGeneric)
	for _, list := range []struct {
		name      string
		got, want []string
	}{
		{"layoutServices", layoutServices, wantServices},
		{"layoutAddOns", layoutAddOns, wantAddOns},
		{"layoutRequiredPackages", layoutRequiredPackages, wantRequired},
		{"layoutGenericPackageNames", gotGeneric, wantGeneric},
	} {
		if strings.Join(list.got, " ") != strings.Join(list.want, " ") {
			t.Fatalf("%s is %q, want %q: change the rule and this test together", list.name, list.got, list.want)
		}
	}
	refuses := func(t *testing.T, files map[string][]string, want string) {
		t.Helper()
		got := serviceLayoutViolations(module, files, nil)
		for _, violation := range got {
			if strings.Contains(violation, want) {
				return
			}
		}
		t.Fatalf("got %q, want a violation containing %q", got, want)
	}
	for _, service := range wantServices {
		other := "es"
		if service == "es" {
			other = "ars"
		}
		t.Run("service "+service+" reached from production code", func(t *testing.T) {
			files := valid()
			files[service+"/store/store.go"] = nil
			files[other+"/zz/zz.go"] = []string{"example/" + service + "/store"}
			refuses(t, files, other+"/zz/zz.go imports "+service+"/store: another service")
		})
		t.Run("service "+service+" reached from a test", func(t *testing.T) {
			files := valid()
			files[service+"/store/store.go"] = nil
			files[other+"/zz/zz_test.go"] = []string{"example/" + service + "/store"}
			refuses(t, files, other+"/zz/zz_test.go imports "+service+"/store: another service")
		})
		t.Run("service "+service+" with a generic package name", func(t *testing.T) {
			files := valid()
			files[service+"/util/util.go"] = nil
			refuses(t, files, service+`/util/util.go: package directory "util" has a generic name`)
		})
		for _, required := range wantRequired {
			t.Run("service "+service+" without "+required, func(t *testing.T) {
				files := valid()
				for file := range files {
					if strings.HasPrefix(file, service+"/"+required+"/") {
						delete(files, file)
					}
				}
				refuses(t, files, service+" has no "+required+"/ package")
			})
		}
	}
	for _, name := range wantGeneric {
		t.Run("generic name "+name, func(t *testing.T) {
			files := valid()
			files["egs/"+name+"/a.go"] = nil
			refuses(t, files, fmt.Sprintf("package directory %q has a generic name", name))
		})
	}
	t.Run("a top-level directory that is not a service", func(t *testing.T) {
		files := valid()
		files["pkg/thing/thing.go"] = nil
		refuses(t, files, "pkg/thing/thing.go: top-level directory pkg/ holds Go code")
	})
	t.Run("a Go file directly in a top-level directory that is not a service", func(t *testing.T) {
		files := valid()
		files["pkg/leak.go"] = nil
		refuses(t, files, "pkg/leak.go: top-level directory pkg/ holds Go code")
	})
	t.Run("a test file at the repository root is allowed", func(t *testing.T) {
		files := valid()
		files["zz_docs_contract_test.go"] = []string{"example/es/config"}
		if got := serviceLayoutViolations(module, files, nil); len(got) != 0 {
			t.Fatalf("a root test file is refused: %v", got)
		}
	})
	t.Run("a program of a service that is not listed", func(t *testing.T) {
		saved := layoutCommandService["es-workload-api-mock"]
		layoutCommandService["es-workload-api-mock"] = "zz"
		defer func() { layoutCommandService["es-workload-api-mock"] = saved }()
		refuses(t, valid(), "program cmd/es-workload-api-mock belongs to zz, which is not in layoutServices")
	})

	// A listed exception allows exactly its own file and import.
	files := valid()
	files["es/app/app_test.go"] = append(files["es/app/app_test.go"], "example/ars/store")
	exceptions := map[layoutImport]string{{"es/app/app_test.go", "ars/store"}: "reason"}
	if got := serviceLayoutViolations(module, files, exceptions); len(got) != 0 {
		t.Fatalf("a listed exception is refused: %v", got)
	}
	files["es/app/other_test.go"] = []string{"example/ars/store"}
	if got := serviceLayoutViolations(module, files, exceptions); len(got) != 1 || !strings.Contains(got[0], "es/app/other_test.go imports ars/store") {
		t.Fatalf("an exception for one file allowed another: %v", got)
	}
}

// serviceListDocs are the documents whose lists of the Go services
// serviceListViolations checks.
var serviceListDocs = []string{
	"README.md",
	"PLANS.md",
	".docs/system_overview/boundaries.md",
	".docs/system_overview/contracts.md",
}

// serviceListViolations checks the places where docs, which maps each of
// serviceListDocs to its text, list or count the Go services against
// services. It returns one line per violation.
func serviceListViolations(docs map[string]string, services []string) []string {
	numbers := []string{"zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"}
	serviceName := regexp.MustCompile(`[A-Za-z]+`)
	want := strings.Join(services, " ")
	var violations []string
	check := func(place, list string) {
		var names []string
		for _, name := range serviceName.FindAllString(list, -1) {
			if name != "and" {
				names = append(names, strings.ToLower(name))
			}
		}
		sort.Strings(names)
		if got := strings.Join(names, " "); got != want {
			violations = append(violations, fmt.Sprintf("%s names the services %q, want %q", place, got, want))
		}
	}
	for _, sentence := range []struct{ file, place, pattern string }{
		{"README.md", "the mutual TLS sentence", `Each of the (?P<count>\S+) services in this repository \((?P<list>[^)]*)\)`},
		{"README.md", "the sentence under the Components table", `(?m)^(?P<list>[^.]*) are the Go services in this repository\.`},
		{"README.md", "the first line of the Repo Structure list", `(?m)^- (?P<list>.*) for the (?P<count>\S+) Go services, one folder each$`},
		{"README.md", "the sentence on where Go code lives", `Go code lives only in the (?P<count>\S+) service folders, `},
		{"PLANS.md", "the list of folders that show the architecture", `(?P<list>(?:- \x60[a-z]+/\x60\n)+)- \x60\.docs/system_overview/\x60\n`},
		{"PLANS.md", "the sentence on the current services", `(?m)^- The repository currently implements (?P<count>\S+) primary service boundaries: (?P<list>[^.]*)\.$`},
		{"PLANS.md", "the sentence on caller authentication", `(?m)^- (?P<list>[^.]*) authenticate callers through the one shared package`},
		{".docs/system_overview/boundaries.md", "the internal/callerauth row", `Cross-cutting caller authentication for (?P<list>[^:]*): `},
		{".docs/system_overview/contracts.md", "the purpose of section 3A", `for every\s+current service boundary: (?P<list>[^.]*)\.`},
		{".docs/system_overview/contracts.md", "the sentence on caller authentication", `(?m)^- (?P<list>[^.]*) authenticate the caller of every route`},
	} {
		pattern := regexp.MustCompile(sentence.pattern)
		place := sentence.file + ": " + sentence.place
		matches := pattern.FindAllStringSubmatch(docs[sentence.file], -1)
		if len(matches) != 1 {
			violations = append(violations, fmt.Sprintf("%s is there %d times, want once", place, len(matches)))
			continue
		}
		if i := pattern.SubexpIndex("list"); i > 0 {
			check(place, matches[0][i])
		}
		if i := pattern.SubexpIndex("count"); i > 0 && matches[0][i] != numbers[len(services)] {
			violations = append(violations, fmt.Sprintf("%s counts %q services, want %q", place, matches[0][i], numbers[len(services)]))
		}
	}
	// A row of the Components table is a service's when its first cell is a
	// short name with the long name in parentheses. The table of the add-ons
	// comes after it.
	components, addOns, _ := strings.Cut(docs["README.md"], "\n| Add-on | What it does |\n")
	names := func(table string) string {
		var rows []string
		for _, row := range regexp.MustCompile(`(?m)^\| ([A-Z]+) \([^|]*\) \|`).FindAllStringSubmatch(table, -1) {
			rows = append(rows, row[1])
		}
		return strings.Join(rows, " ")
	}
	check("README.md: the Components table", names(components))
	var folders []string
	for _, folder := range layoutAddOns {
		folders = append(folders, strings.ToUpper(path.Base(folder)))
	}
	if got, want := names(addOns), strings.Join(folders, " "); got != want {
		violations = append(violations, fmt.Sprintf("README.md: the table of add-ons names %q, want %q", got, want))
	}
	return violations
}

// TestDocsNameTheServices ties the documents' lists of services to
// layoutServices, so that a service that comes or goes changes both.
func TestDocsNameTheServices(t *testing.T) {
	docs := map[string]string{}
	for _, file := range serviceListDocs {
		docs[file] = mustRead(t, file)
	}
	if violations := serviceListViolations(docs, layoutServices); len(violations) > 0 {
		t.Fatalf("the documents do not match the services in service_layout_test.go:\n%s", strings.Join(violations, "\n"))
	}
	const (
		plans      = "PLANS.md"
		boundaries = ".docs/system_overview/boundaries.md"
		contracts  = ".docs/system_overview/contracts.md"
	)
	for name, test := range map[string]struct{ file, from, to, want string }{
		"the mutual TLS sentence names another service":               {"README.md", "(ARS, AGS, EGS and ES)", "(ARS, AGS, EGS, ZGS and ES)", `the mutual TLS sentence names the services "ags ars egs es zgs"`},
		"the mutual TLS sentence counts another number":               {"README.md", "Each of the four services", "Each of the five services", `the mutual TLS sentence counts "five"`},
		"the mutual TLS sentence names the wrong service":             {"README.md", "(ARS, AGS, EGS and ES)", "(ARS, AGS, ZGS and ES)", `the mutual TLS sentence names the services "ags ars es zgs"`},
		"the mutual TLS sentence is gone":                             {"README.md", "Each of the four services in this repository", "Each service", "the mutual TLS sentence is there 0 times"},
		"the sentence under the table leaves one out":                 {"README.md", "ARS, AGS, EGS and ES are the Go services", "ARS, AGS and ES are the Go services", `the sentence under the Components table names the services "ags ars es"`},
		"the folder list names another folder":                        {"README.md", "`egs/`, `es/` for the four", "`egs/`, `zgs/`, `es/` for the four", `the first line of the Repo Structure list names the services "ags ars egs es zgs"`},
		"the folder list counts another number":                       {"README.md", "for the four Go services", "for the five Go services", `the first line of the Repo Structure list counts "five"`},
		"the sentence on Go code counts another number":               {"README.md", "in the four service folders", "in the five service folders", `the sentence on where Go code lives counts "five"`},
		"the Components table has a row for a new service":            {"README.md", "\n| Nomad |", "\n| ZGS (Zebra Governance Service) | Stripes. |\n| Nomad |", `the Components table names the services "ags ars egs es zgs"`},
		"the table of add-ons has a row for an unknown one":           {"README.md", "\n| MAGS (", "\n| ZAGS (Zebra Add-on) | Stripes. |\n| MAGS (", `the table of add-ons names "ZAGS MAGS"`},
		"the Components table has no row for a service":               {"README.md", "\n| EGS (Execution Governance Service) |", "\n| Trust |", `the Components table names the services "ags ars es"`},
		"the plan's folder list has another folder":                   {plans, "- `es/`\n", "- `es/`\n- `zgs/`\n", `the list of folders that show the architecture names the services "ags ars egs es zgs"`},
		"the plan counts another number":                              {plans, "implements four primary", "implements five primary", `the sentence on the current services counts "five"`},
		"the plan names another service":                              {plans, "boundaries: ARS, AGS, EGS, and ES.", "boundaries: ARS, AGS, EGS, ZGS, and ES.", `the sentence on the current services names the services "ags ars egs es zgs"`},
		"the plan leaves a service out of caller authentication":      {plans, "- ARS, AGS, EGS, and ES authenticate callers", "- ARS, AGS, and ES authenticate callers", `the sentence on caller authentication names the services "ags ars es"`},
		"the boundaries leave a service out of caller authentication": {boundaries, "authentication for ARS, AGS, EGS, and ES: ", "authentication for ARS, AGS, and ES: ", `the internal/callerauth row names the services "ags ars es"`},
		"the contract's purpose names another service":                {contracts, "boundary: ARS, AGS, EGS, and ES.", "boundary: ARS, AGS, EGS, ZGS, and ES.", `the purpose of section 3A names the services "ags ars egs es zgs"`},
		"the contract leaves a service out of caller authentication":  {contracts, "- ARS, AGS, EGS, and ES authenticate the caller", "- ARS, AGS, and ES authenticate the caller", `the sentence on caller authentication names the services "ags ars es"`},
	} {
		t.Run(name, func(t *testing.T) {
			changed := maps.Clone(docs)
			changed[test.file] = strings.Replace(docs[test.file], test.from, test.to, 1)
			if changed[test.file] == docs[test.file] {
				t.Fatalf("%s has no %q to change", test.file, test.from)
			}
			got := serviceListViolations(changed, layoutServices)
			if want := test.file + ": " + test.want; len(got) != 1 || !strings.HasPrefix(got[0], want) {
				t.Fatalf("got %q, want one violation that starts with %q", got, want)
			}
		})
	}
}

func TestLayoutGoFileVisible(t *testing.T) {
	for file, want := range map[string]bool{
		"es/admission/service.go":                   true,
		"es/admission/service_test.go":              true,
		"es/admission/testdata/fixture.go":          false,
		"es/_x/a.go":                                false,
		"es/.x/a.go":                                false,
		"es/admission/_scratch.go":                  false,
		"es/admission/README.md":                    false,
		".examples/runtime_identity_reference/a.go": false,
	} {
		if got := layoutGoFileVisible(file); got != want {
			t.Errorf("layoutGoFileVisible(%q) = %v, want %v", file, got, want)
		}
	}
}
