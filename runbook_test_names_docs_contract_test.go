package executionsubstrate_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var (
	// goTestFuncName matches a top-level Go test function name: "Test"
	// followed by an upper-case ASCII letter and identifier characters.
	goTestFuncName = regexp.MustCompile(`^Test[A-Z][A-Za-z0-9_]*$`)

	// runbookTestNameSpan matches a Go test name in a Markdown code span:
	// "Test" followed by an upper-case ASCII letter and identifier
	// characters, optionally followed by one or more "/<subtest>" segments.
	// Longer commands (such as `go test ./es/app -run TestFoo -count=1` or
	// `TestFoo -v`) contain spaces and do not match.
	runbookTestNameSpan = regexp.MustCompile(`^Test[A-Z][A-Za-z0-9_]*(?:/[^/\s]+)*$`)
)

type runbookTestMention struct {
	line     int
	mention  string
	testName string
}

// inlineCodeSpans returns the contents of the inline backtick code spans on
// one Markdown line, scanned left to right. A run of n backticks closes only
// at the next run of exactly n backticks on the same line, so plain text
// sitting between two unrelated code spans (such as `a`TestMissing`b`) is
// never mistaken for a code span.
func inlineCodeSpans(line string) []string {
	var spans []string
	for i := 0; i < len(line); {
		if line[i] != '`' {
			i++
			continue
		}
		openEnd := i
		for openEnd < len(line) && line[openEnd] == '`' {
			openEnd++
		}
		ticks := openEnd - i
		j := openEnd
		closed := false
		for j < len(line) {
			if line[j] != '`' {
				j++
				continue
			}
			closeEnd := j
			for closeEnd < len(line) && line[closeEnd] == '`' {
				closeEnd++
			}
			if closeEnd-j == ticks {
				content := line[openEnd:j]
				if len(content) >= 2 && content[0] == ' ' && content[len(content)-1] == ' ' && strings.Trim(content, " ") != "" {
					content = content[1 : len(content)-1]
				}
				spans = append(spans, content)
				i = closeEnd
				closed = true
				break
			}
			j = closeEnd
		}
		if !closed {
			i = openEnd
		}
	}
	return spans
}

// runbookTestMentions returns every Go test name written in a backtick code
// span outside fenced code blocks in markdown, with its 1-based line number.
//
// Subtest names such as `TestA/some_case` are checked by their top-level test
// function (`TestA`, the part before the first "/"): subtest names after "/"
// are often constructed at run time in table loops and cannot be verified
// reliably from file syntax alone, while checking the top-level test name
// still catches a renamed or deleted test.
func runbookTestMentions(markdown string) []runbookTestMention {
	var mentions []runbookTestMention
	fence := ""
	for i, rawLine := range strings.Split(markdown, "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		match := fenceLine.FindStringSubmatch(line)
		if fence != "" {
			if match != nil && match[1][0] == fence[0] && len(match[1]) >= len(fence) && strings.TrimSpace(match[2]) == "" {
				fence = ""
			}
			continue
		}
		if match != nil && !(match[1][0] == '`' && strings.Contains(match[2], "`")) {
			fence = match[1]
			continue
		}
		for _, span := range inlineCodeSpans(line) {
			if !runbookTestNameSpan.MatchString(span) {
				continue
			}
			testName := span
			if slash := strings.IndexByte(span, '/'); slash >= 0 {
				testName = span[:slash]
			}
			mentions = append(mentions, runbookTestMention{
				line:     i + 1,
				mention:  span,
				testName: testName,
			})
		}
	}
	return mentions
}

// goTestFunctions parses the syntax of every visible *_test.go file in files
// and returns the set of top-level `func Test…(` names it declares. Parsing
// file syntax directly includes build-tagged test files (such as _linux_test.go,
// _darwin_test.go, and files with //go:build tags) regardless of the host OS,
// and ignores comments, string literals, and methods with receivers.
func goTestFunctions(files map[string][]byte) (map[string]bool, error) {
	names := make([]string, 0, len(files))
	for name := range files {
		if strings.HasSuffix(name, "_test.go") && layoutGoFileVisible(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	fset := token.NewFileSet()
	tests := map[string]bool{}
	for _, name := range names {
		parsed, err := parser.ParseFile(fset, name, files[name], parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}
		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Name == nil {
				continue
			}
			if goTestFuncName.MatchString(fn.Name.Name) {
				tests[fn.Name.Name] = true
			}
		}
	}
	return tests, nil
}

// missingRunbookTestMentions checks every Markdown file under .runbooks/ in
// files against the top-level Go test functions declared in visible *_test.go
// files. It returns the count of checked test mentions and one message per
// missing test naming the runbook, 1-based line number, and missing test.
func missingRunbookTestMentions(files map[string][]byte) (int, []string, error) {
	tests, err := goTestFunctions(files)
	if err != nil {
		return 0, nil, err
	}
	if len(tests) == 0 {
		return 0, nil, fmt.Errorf("found no top-level func Test…( declarations in *_test.go files")
	}

	runbooks := make([]string, 0)
	for name := range files {
		if strings.HasPrefix(name, ".runbooks/") && strings.HasSuffix(name, ".md") {
			runbooks = append(runbooks, name)
		}
	}
	sort.Strings(runbooks)

	checked := 0
	var missing []string
	for _, runbook := range runbooks {
		for _, m := range runbookTestMentions(string(files[runbook])) {
			checked++
			if tests[m.testName] {
				continue
			}
			if m.mention == m.testName {
				missing = append(missing, fmt.Sprintf("%s:%d: %s", runbook, m.line, m.mention))
			} else {
				missing = append(missing, fmt.Sprintf("%s:%d: %s (missing %s)", runbook, m.line, m.mention, m.testName))
			}
		}
	}
	return checked, missing, nil
}

// TestRunbookTestMentionsExist requires every Go test named in backticks in a
// Markdown file under .runbooks/ to have a matching top-level `func Test…(`
// declaration in the repository's *_test.go files (including build-tagged
// test files). Subtest mentions such as `TestA/some_case` are checked by
// their top-level test function (`TestA`), because subtest names after "/"
// may be computed at run time and cannot be verified statically. Names inside
// fenced code blocks, longer commands, Python tests, and documents outside
// .runbooks/ are out of scope.
func TestRunbookTestMentionsExist(t *testing.T) {
	files := repositoryTextFiles(t)
	checked, missing, err := missingRunbookTestMentions(files)
	if err != nil {
		t.Fatal(err)
	}
	if checked == 0 {
		t.Fatal("found no Go test names in backticks under .runbooks/; the pattern no longer matches")
	}
	if len(missing) > 0 {
		t.Fatalf("Go tests named in .runbooks/ that do not exist in *_test.go:\n%s", strings.Join(missing, "\n"))
	}
}

func TestMissingRunbookTestMentions(t *testing.T) {
	baseTestFiles := map[string][]byte{
		"pkg/example_test.go": []byte(`package pkg_test

import "testing"

type suite struct{}

func (suite) TestMethodOnly(t *testing.T) {}

// func TestInComment(t *testing.T) {}

const fakeTest = "func TestInString(t *testing.T) {}"

func TestAlpha(t *testing.T) {}

func TestAlphaBeta(t *testing.T) {}

func TestStep8_Case(t *testing.T) {}
`),
		"pkg/helper.go": []byte(`package pkg

import "testing"

func TestInNonTestGoFile(t *testing.T) {}
`),
		"pkg/linux_only_test.go": []byte(`//go:build linux

package pkg_test

import "testing"

func TestLinuxTagged(t *testing.T) {}
`),
		"pkg/macos_only_darwin_test.go": []byte(`package pkg_test

import "testing"

func TestDarwinSuffix(t *testing.T) {}
`),
		"pkg/testdata/fixture_test.go": []byte(`package fixture_test

import "testing"

func TestInTestdata(t *testing.T) {}
`),
	}

	withRunbooks := func(extra map[string]string) map[string][]byte {
		files := make(map[string][]byte, len(baseTestFiles)+len(extra))
		for k, v := range baseTestFiles {
			files[k] = v
		}
		for k, v := range extra {
			files[k] = []byte(v)
		}
		return files
	}

	// Built from parts, so TestRunbookPathMentionsExist does not read them as
	// runbooks that must exist.
	runbook := ".runbooks/system/" + "a.md"
	nonMarkdown := ".runbooks/system/" + "notes.txt"

	cases := []struct {
		name        string
		files       map[string][]byte
		wantChecked int
		wantMissing []string
		wantErr     bool
	}{
		{
			name: "real test name is accepted",
			files: withRunbooks(map[string]string{
				runbook: "Runs `TestAlpha`, `TestAlphaBeta`, and `TestStep8_Case`.\n",
			}),
			wantChecked: 3,
		},
		{
			name: "missing test name is caught with runbook line and name",
			files: withRunbooks(map[string]string{
				runbook: "Line one.\nRuns `TestMissing` and `TestStep9_Missing` here.\n",
			}),
			wantChecked: 2,
			wantMissing: []string{
				runbook + ":2: TestMissing",
				runbook + ":2: TestStep9_Missing",
			},
		},
		{
			name: "prefix of a real test name is caught",
			files: withRunbooks(map[string]string{
				runbook: "Runs `TestAlph` and `TestAlphaBet`.\n",
			}),
			wantChecked: 2,
			wantMissing: []string{
				runbook + ":1: TestAlph",
				runbook + ":1: TestAlphaBet",
			},
		},
		{
			name: "build-tagged and OS-suffixed test files count",
			files: withRunbooks(map[string]string{
				runbook: "Runs `TestLinuxTagged` and `TestDarwinSuffix`.\n",
			}),
			wantChecked: 2,
		},
		{
			name: "subtest checks top-level test name",
			files: withRunbooks(map[string]string{
				runbook: "Real `TestAlpha/some_case`, nested `TestAlpha/a/b`, missing `TestMissing/some_case`, prefix `TestAlph/some_case`.\n",
			}),
			wantChecked: 4,
			wantMissing: []string{
				runbook + ":1: TestMissing/some_case (missing TestMissing)",
				runbook + ":1: TestAlph/some_case (missing TestAlph)",
			},
		},
		{
			name: "comments strings methods non-test files and testdata do not satisfy a mention",
			files: withRunbooks(map[string]string{
				runbook: "Checks `TestInComment`, `TestInString`, `TestMethodOnly`, `TestInNonTestGoFile`, and `TestInTestdata`.\n",
			}),
			wantChecked: 5,
			wantMissing: []string{
				runbook + ":1: TestInComment",
				runbook + ":1: TestInString",
				runbook + ":1: TestMethodOnly",
				runbook + ":1: TestInNonTestGoFile",
				runbook + ":1: TestInTestdata",
			},
		},
		{
			name: "out of scope mentions are ignored and line numbers stay accurate after fences",
			files: withRunbooks(map[string]string{
				runbook: strings.Join([]string{
					"```bash",
					"echo `TestInBacktickFence`",
					"~~~",
					"`TestStillInBacktickFence`",
					"```",
					"~~~text",
					"`TestInTildeFence`",
					"~~~",
					"Commands `go test ./pkg -run TestInCommand -count=1` and `TestInCommand -v`.",
					"Other `Testing`, `Test`, `Test_lower`, `test_python`, `a`TestBetweenSpans`b`, `` `TestInDoubleTicks` ``, `TestTrailingSlash/`, TestBare.",
					"Real `TestAlpha`, double-tick ``a ` b``, and missing `TestAfterFences`.",
				}, "\n"),
				nonMarkdown:        "Ignored `TestInNonMarkdown`.\n",
				".docs/outside.md": "Ignored `TestOutsideRunbooks`.\n",
			}),
			wantChecked: 2,
			wantMissing: []string{runbook + ":11: TestAfterFences"},
		},
		{
			name: "no mentions yields zero checked so callers can fail",
			files: withRunbooks(map[string]string{
				runbook: "No test names here.\n",
			}),
			wantChecked: 0,
		},
		{
			name: "no Go test functions returns an error",
			files: map[string][]byte{
				"pkg/empty_test.go": []byte("package pkg_test\n"),
				runbook:             []byte("Runs `TestAlpha`.\n"),
			},
			wantErr: true,
		},
		{
			name: "unparseable test file returns an error",
			files: map[string][]byte{
				"pkg/broken_test.go": []byte("not valid go"),
				runbook:              []byte("Runs `TestAlpha`.\n"),
			},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			checked, missing, err := missingRunbookTestMentions(tc.files)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("missingRunbookTestMentions() succeeded (checked=%d, missing=%q), want error", checked, missing)
				}
				return
			}
			if err != nil {
				t.Fatalf("missingRunbookTestMentions() unexpected error: %v", err)
			}
			if checked != tc.wantChecked {
				t.Errorf("checked = %d, want %d", checked, tc.wantChecked)
			}
			if strings.Join(missing, "\n") != strings.Join(tc.wantMissing, "\n") {
				t.Errorf("missing =\n%s\nwant:\n%s", strings.Join(missing, "\n"), strings.Join(tc.wantMissing, "\n"))
			}
		})
	}
}
