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
// syntax tree, with a dotted import name cut at its dots. Python reaches
// native code, another module or another kind of output only through an
// identifier (ctypes, syslog, getattr, __import__, exec, os.system), so a
// step 8 that tried one of those, even one whose failure it ignores, fails
// TestRevocationRunbookStep8UsesOnlyItsKnownIdentifiers until this list is
// changed with it. A change of this list is a change of what step 8 may do:
// check it as one. The list says nothing of what the program does with the
// identifiers it has; the other tests check that.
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

// step8IdentifierLister prints, as a sorted JSON list, every identifier of
// the Python program on its standard input: each string field of each node
// of its syntax tree but a constant's value, a type comment and a string's
// kind, with a dotted name cut at its dots. A program that Python cannot
// parse makes it fail.
const step8IdentifierLister = `
import ast, json, sys
names = set()
for node in ast.walk(ast.parse(sys.stdin.read())):
    if isinstance(node, ast.Constant):
        continue
    for field, value in ast.iter_fields(node):
        if field in ("type_comment", "kind"):
            continue
        for item in value if isinstance(value, list) else [value]:
            if isinstance(item, str):
                names.update(item.split("."))
print(json.dumps(sorted(names)))
`

// identifiers returns the identifiers of program as step8IdentifierLister
// lists them.
func (r *step8Rig) identifiers(t *testing.T, program string) []string {
	t.Helper()
	cmd := exec.Command(r.python, "-I", "-B", "-c", step8IdentifierLister)
	cmd.Stdin = strings.NewReader(program)
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("list the identifiers of step 8's program: %v", err)
	}
	var names []string
	if err := json.Unmarshal(output, &names); err != nil {
		t.Fatalf("read the identifiers of step 8's program: %v", err)
	}
	return names
}

// step8IdentifierProblems names each identifier of names that is not in
// step8Identifiers.
func step8IdentifierProblems(names []string) []string {
	var problems []string
	for _, name := range names {
		if !slices.Contains(step8Identifiers, name) {
			problems = append(problems, "step 8's program uses "+name+", which step8Identifiers does not list")
		}
	}
	return problems
}

// TestRevocationRunbookStep8UsesOnlyItsKnownIdentifiers requires step 8's
// program to use exactly the identifiers of step8Identifiers: none outside
// it, and every one in it, so that the list cannot keep a name the program
// no longer needs. It also checks the check on programs that reach native
// code, another module or another output each way the list is there to stop.
func TestRevocationRunbookStep8UsesOnlyItsKnownIdentifiers(t *testing.T) {
	rig := newStep8Rig(t)
	names := rig.identifiers(t, rig.program)
	for _, problem := range step8IdentifierProblems(names) {
		t.Error(problem)
	}
	for _, name := range step8Identifiers {
		if !slices.Contains(names, name) {
			t.Errorf("step8Identifiers lists %s, which step 8's program no longer uses: take it off the list", name)
		}
	}
	if !slices.IsSorted(step8Identifiers) || len(slices.Compact(slices.Clone(step8Identifiers))) != len(step8Identifiers) {
		t.Errorf("step8Identifiers must be sorted, each name once")
	}

	// The check refuses a program that adds each of these.
	anchor := "\nimport json, os, re, sys, tempfile\n"
	if strings.Count("\n"+rig.program, anchor) != 1 {
		t.Fatalf("setup: step 8's program does not start with its import line %q", strings.TrimSpace(anchor))
	}
	for name, line := range map[string]string{
		"ctypes":                        "import ctypes",
		"a dotted import":               "import os.path as p",
		"syslog through from":           "from syslog import syslog",
		"a new attribute of an allowed": "os.system('true')",
		"getattr":                       "getattr(os, 'system')('true')",
		"__import__":                    "__import__('ctypes')",
		"exec":                          "exec('import ctypes')",
		"eval":                          "eval('1')",
		"a new keyword argument":        "print('x', file=sys.stderr)",
		"a new function":                "def late():\n    pass",
		"a new exception name":          "try:\n    pass\nexcept OSError:\n    pass",
		"a lambda argument":             "(lambda key: key)(1)",
		"a global":                      "global hidden",
		"a class pattern keyword":       "match 1:\n    case str(real=_):\n        pass",
		"a match capture":               "match 1:\n    case caught:\n        pass",
		"a comprehension target":        "[x for x in []]",
		"a class":                       "class Late:\n    pass",
	} {
		edited := strings.Replace("\n"+rig.program, anchor, anchor+line+"\n", 1)[1:]
		if problems := step8IdentifierProblems(rig.identifiers(t, edited)); len(problems) == 0 {
			t.Errorf("the identifier check misses %s added to step 8's program", name)
		}
	}
	// Nothing in a string counts: a string can only reach code through an
	// identifier, which the check sees.
	edited := strings.Replace("\n"+rig.program, anchor, anchor+"'ctypes syslog getattr'\n", 1)[1:]
	if problems := step8IdentifierProblems(rig.identifiers(t, edited)); len(problems) != 0 {
		t.Errorf("the identifier check counts the words of a string: %q", problems)
	}
}
