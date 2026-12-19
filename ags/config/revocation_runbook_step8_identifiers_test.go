package config

import (
	"encoding/json"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// step8Identifiers are the only identifiers step 8's program may use: every
// name, attribute, argument, keyword, import and other identifier of its
// syntax tree, with a dotted import name cut at its dots, and "**" if it
// unpacks keywords into a call. Python reaches native code, another module
// or another kind of output only through an identifier (ctypes, syslog,
// getattr, __import__, exec, os.system) or an import (step8Imports), so a
// step 8 that tried one of those, even one whose failure it ignores, fails
// TestRevocationRunbookStep8UsesOnlyItsKnownIdentifiers until this list is
// changed with it. A change of this list is a change of what step 8 may do:
// check it as one. The list says nothing of what the program does with the
// identifiers it has (a write it tries and ignores with open or os.chmod, a
// module attribute it rebinds); for a mistake or a plain edit the other
// tests check that, and
// TestRevocationRunbookStep8HarnessesSeeAProgramThatTampersWithThem runs
// such programs. A program written to act differently outside the tests is
// outside what they cover (step8Sandbox says why).
var step8Identifiers = []string{
	"BaseException", "O_RDONLY", "_", "add", "all", "any", "argv", "auth",
	"caller", "casefold", "chmod", "chown", "close", "dfd", "dict", "dir",
	"dirname", "doc", "dump", "encoding", "entries", "entry", "exists", "exit",
	"fd", "fdopen", "fh", "fileno", "flush", "folder", "fsync", "fullmatch",
	"get", "indent", "isinstance", "islink", "join", "json", "kept",
	"lets_publish", "list", "load", "mkstemp", "name", "no_constant",
	"object_pairs_hook", "one_spelling", "open", "os", "out", "pairs",
	"parse_constant", "part", "path", "prefix", "print", "re", "removed",
	"replace", "repr", "seen", "segment", "set", "split", "st", "st_gid",
	"st_mode", "st_uid", "startswith", "stat", "str", "sys", "tempfile", "tmp",
	"unlink", "write",
}

// step8Imports are the only modules step 8's program may import: those of
// its import line. A module whose name is also a listed identifier (stat,
// an attribute of os) would otherwise pass the list.
var step8Imports = []string{"json", "os", "re", "sys", "tempfile"}

// step8IdentifierLister prints, as JSON, every identifier of the Python
// program on its standard input, sorted: each string field of each node of
// its syntax tree but a constant's value, a type comment and a string's
// kind, with a dotted name cut at its dots, and "**" for a call's keyword
// unpacking (f(**d)), whose keywords are a dict's keys, so constants: it
// would reach any keyword, such as dir_fd or print's file, without naming
// it. It also prints the modules the program imports, sorted: each import's
// whole name, and a from import's module, with a dot for each level of a
// relative one. A program that Python cannot parse makes it fail.
const step8IdentifierLister = `
import ast, json, sys
names, imports = set(), set()
for node in ast.walk(ast.parse(sys.stdin.read())):
    if isinstance(node, ast.Constant):
        continue
    if isinstance(node, ast.Import):
        imports.update(alias.name for alias in node.names)
    if isinstance(node, ast.ImportFrom):
        imports.add("." * node.level + (node.module or ""))
    if isinstance(node, ast.keyword) and node.arg is None:
        names.add("**")
    for field, value in ast.iter_fields(node):
        if field in ("type_comment", "kind"):
            continue
        for item in value if isinstance(value, list) else [value]:
            if isinstance(item, str):
                names.update(item.split("."))
print(json.dumps({"names": sorted(names), "imports": sorted(imports)}))
`

// identifiers returns the identifiers of program and the modules it
// imports, as step8IdentifierLister lists them.
func (r *step8Rig) identifiers(t *testing.T, program string) (names, imports []string) {
	t.Helper()
	cmd := exec.Command(r.python, "-I", "-B", "-c", step8IdentifierLister)
	cmd.Stdin = strings.NewReader(program)
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("list the identifiers of step 8's program: %v", err)
	}
	var listed struct{ Names, Imports []string }
	if err := json.Unmarshal(output, &listed); err != nil {
		t.Fatalf("read the identifiers of step 8's program: %v", err)
	}
	return listed.Names, listed.Imports
}

// step8IdentifierProblems names each identifier of names that allowed does
// not list, and each module of imports that allowedImports does not list.
func step8IdentifierProblems(names, imports, allowed, allowedImports []string) []string {
	var problems []string
	for _, name := range names {
		if !slices.Contains(allowed, name) {
			problems = append(problems, "step 8's program uses "+name+", which step8Identifiers does not list")
		}
	}
	for _, module := range imports {
		if !slices.Contains(allowedImports, module) {
			problems = append(problems, "step 8's program imports "+module+", which step8Imports does not list")
		}
	}
	return problems
}

// step8IdentifierListProblems says how the lists allowed and allowedImports
// differ from exactly the identifiers and imports of step 8's program: one
// it uses that they do not list, one they list that it no longer uses, or a
// list that is not sorted with each name once.
func step8IdentifierListProblems(names, imports, allowed, allowedImports []string) []string {
	problems := step8IdentifierProblems(names, imports, allowed, allowedImports)
	for _, name := range allowed {
		if !slices.Contains(names, name) {
			problems = append(problems, "step8Identifiers lists "+name+", which step 8's program no longer uses: take it off the list")
		}
	}
	for _, module := range allowedImports {
		if !slices.Contains(imports, module) {
			problems = append(problems, "step8Imports lists "+module+", which step 8's program no longer imports: take it off the list")
		}
	}
	for _, list := range [][]string{allowed, allowedImports} {
		if !slices.IsSorted(list) || len(slices.Compact(slices.Clone(list))) != len(list) {
			problems = append(problems, "step8Identifiers and step8Imports must be sorted, each name once")
		}
	}
	return problems
}

// requireOnlyListedIdentifiers fails the test when program uses an
// identifier or imports a module that the lists do not hold: a control
// that only the identifier test would stop shows nothing of another check.
func requireOnlyListedIdentifiers(t *testing.T, rig *step8Rig, program string) {
	t.Helper()
	names, imports := rig.identifiers(t, program)
	if problems := step8IdentifierProblems(names, imports, step8Identifiers, step8Imports); len(problems) != 0 {
		t.Fatalf("setup: the control needs more than the listed identifiers: %q", problems)
	}
}

// TestRevocationRunbookStep8UsesOnlyItsKnownIdentifiers requires step 8's
// program to use exactly the identifiers of step8Identifiers and import
// exactly the modules of step8Imports: none outside them, and every one in
// them, so that the lists cannot keep a name the program no longer needs.
// It also checks the check on programs that reach native code, another
// module or another output each way the lists are there to stop, and on
// lists with a name too many or out of order.
func TestRevocationRunbookStep8UsesOnlyItsKnownIdentifiers(t *testing.T) {
	rig := newStep8Rig(t)
	names, imports := rig.identifiers(t, rig.program)
	for _, problem := range step8IdentifierListProblems(names, imports, step8Identifiers, step8Imports) {
		t.Error(problem)
	}

	// The check refuses a program that adds each of these.
	anchor := "\nimport json, os, re, sys, tempfile\n"
	if strings.Count("\n"+rig.program, anchor) != 1 {
		t.Fatalf("setup: step 8's program does not start with its import line %q", strings.TrimSpace(anchor))
	}
	for name, line := range map[string]string{
		"ctypes":                          "import ctypes",
		"a dotted import":                 "import os.path as p",
		"syslog through from":             "from syslog import syslog",
		"a listed name from a new module": "from shutil import chown",
		"a module that is a listed name":  "import stat",
		"a relative import":               "from . import json",
		"a new attribute of an allowed":   "os.system('true')",
		"getattr":                         "getattr(os, 'system')('true')",
		"__import__":                      "__import__('ctypes')",
		"exec":                            "exec('import ctypes')",
		"eval":                            "eval('1')",
		"a new keyword argument":          "print('x', file=sys.stderr)",
		"keyword unpacking":               "print('x', **{'end': ''})",
		"a new function":                  "def late():\n    pass",
		"a new exception name":            "try:\n    pass\nexcept OSError:\n    pass",
		"a lambda argument":               "(lambda key: key)(1)",
		"a global":                        "global hidden",
		"a class pattern keyword":         "match 1:\n    case str(real=_):\n        pass",
		"a match capture":                 "match 1:\n    case caught:\n        pass",
		"a mapping pattern's rest":        "match {}:\n    case {**rest}:\n        pass",
		"a sequence pattern's rest":       "match []:\n    case [*rest]:\n        pass",
		"a comprehension target":          "[x for x in []]",
		"a class":                         "class Late:\n    pass",
	} {
		edited := strings.Replace("\n"+rig.program, anchor, anchor+line+"\n", 1)[1:]
		names, imports := rig.identifiers(t, edited)
		if problems := step8IdentifierListProblems(names, imports, step8Identifiers, step8Imports); len(problems) == 0 {
			t.Errorf("the identifier check misses %s added to step 8's program", name)
		}
	}
	// Nothing in a string counts: a string can only reach code through an
	// identifier, which the check sees.
	edited := strings.Replace("\n"+rig.program, anchor, anchor+"'ctypes syslog getattr'\n", 1)[1:]
	if names, imports := rig.identifiers(t, edited); len(step8IdentifierListProblems(names, imports, step8Identifiers, step8Imports)) != 0 {
		t.Errorf("the identifier check counts the words of a string: %q", step8IdentifierListProblems(names, imports, step8Identifiers, step8Imports))
	}
	// The check refuses lists that are not exactly the program's.
	for name, lists := range map[string][2][]string{
		"a name it no longer uses":      {append(slices.Clone(step8Identifiers), "zz_stale"), step8Imports},
		"a module it no longer imports": {step8Identifiers, append(slices.Clone(step8Imports), "zz_stale")},
		"names out of order":            {append(slices.Clone(step8Identifiers[1:]), step8Identifiers[0]), step8Imports},
		"a name twice":                  {append(slices.Clone(step8Identifiers), step8Identifiers[len(step8Identifiers)-1]), step8Imports},
		"modules out of order":          {step8Identifiers, append(slices.Clone(step8Imports[1:]), step8Imports[0])},
	} {
		if problems := step8IdentifierListProblems(names, imports, lists[0], lists[1]); len(problems) == 0 {
			t.Errorf("the identifier check accepts lists with %s", name)
		}
	}
}
