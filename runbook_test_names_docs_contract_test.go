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

	// malformedRunbookTestSpanStart matches a Go test name written in another
	// form: optional package or file prefixes ending in a dot, then a test
	// function name ("Test" and an upper-case ASCII letter).
	malformedRunbookTestSpanStart = regexp.MustCompile(`^(?:[A-Za-z0-9_./-]+\.)?Test[A-Z]`)

	// beginRunbookTestName matches the text after an unmatched opening
	// backtick that can begin a Go test name, with or without a package or
	// file prefix ending in a dot.
	beginRunbookTestName = regexp.MustCompile(`^(?:[A-Za-z0-9_./-]+\.)?(?:T(?:e(?:s(?:t(?:[A-Z][^ \t]*)?)?)?)?)?$`)
)

type runbookTestMention struct {
	line      int
	mention   string
	testName  string
	malformed bool
}

// trimCodeSpanSpace removes one leading and one trailing space from a code
// span's content when both are present and the content is not all spaces, as
// CommonMark does.
func trimCodeSpanSpace(content string) string {
	if len(content) >= 2 && content[0] == ' ' && content[len(content)-1] == ' ' && strings.Trim(content, " ") != "" {
		return content[1 : len(content)-1]
	}
	return content
}

// closingBacktickRun returns the start and end of the first run of exactly
// ticks backticks at or after start in line, or -1, 0 when there is none.
func closingBacktickRun(line string, start, ticks int) (int, int) {
	for j := start; j < len(line); {
		if line[j] != '`' {
			j++
			continue
		}
		end := j
		for end < len(line) && line[end] == '`' {
			end++
		}
		if end-j == ticks {
			return j, end
		}
		j = end
	}
	return -1, 0
}

// backtickRunEnd returns the end of the run of backticks at start in line.
func backtickRunEnd(line string, start int) int {
	end := start
	for end < len(line) && line[end] == '`' {
		end++
	}
	return end
}

// lineCodeSpans returns the contents of the complete inline backtick code
// spans on one Markdown line, scanned left to right. A run of n backticks
// closes only at the next run of exactly n backticks on the same line, so
// plain text sitting between two unrelated code spans (such as
// `a`TestMissing`b`) is never mistaken for a code span.
func lineCodeSpans(line string) []string {
	var spans []string
	for pos := 0; pos < len(line); {
		if line[pos] != '`' {
			pos++
			continue
		}
		openEnd := backtickRunEnd(line, pos)
		ticks := openEnd - pos
		closeStart, closeEnd := closingBacktickRun(line, openEnd, ticks)
		if closeStart < 0 {
			pos = openEnd
			continue
		}
		spans = append(spans, trimCodeSpanSpace(line[openEnd:closeStart]))
		pos = closeEnd
	}
	return spans
}

type unmatchedBacktick struct {
	ticks int
	rest  string
}

// unmatchedBacktickRuns returns the opening backtick runs on one line that
// have no closing run of the same length later on the line, with the text
// after each run through the end of the line. A complete pair on the line is
// skipped as a span, so a backtick inside a complete span is not returned.
func unmatchedBacktickRuns(line string) []unmatchedBacktick {
	var unmatched []unmatchedBacktick
	for pos := 0; pos < len(line); {
		if line[pos] != '`' {
			pos++
			continue
		}
		openEnd := backtickRunEnd(line, pos)
		ticks := openEnd - pos
		closeStart, closeEnd := closingBacktickRun(line, openEnd, ticks)
		if closeStart >= 0 {
			pos = closeEnd
			continue
		}
		unmatched = append(unmatched, unmatchedBacktick{ticks: ticks, rest: line[openEnd:]})
		pos = openEnd
	}
	return unmatched
}

// canBeginRunbookTestName reports whether text, the part of a line after an
// unmatched opening backtick through the end of the line, can be the
// beginning of a Go test name with or without a package or file prefix.
func canBeginRunbookTestName(text string) bool {
	return beginRunbookTestName.MatchString(text)
}

// wrappedSpanContent returns the content of the code span that opens with
// ticks backticks before rest on line start and closes in a later line of the
// same paragraph (lines start through end-1), keeping the line breaks between
// its parts. It returns the empty string when no line closes the span.
func wrappedSpanContent(lines []string, start, end, ticks int, rest string) string {
	var content strings.Builder
	content.WriteString(rest)
	for j := start + 1; j < end; j++ {
		closeStart, _ := closingBacktickRun(lines[j], 0, ticks)
		content.WriteByte('\n')
		if closeStart < 0 {
			content.WriteString(lines[j])
			continue
		}
		content.WriteString(lines[j][:closeStart])
		return trimCodeSpanSpace(content.String())
	}
	return ""
}

// malformedRunbookTestSpan reports whether a code span writes a Go test name
// in another form: a call (`TestX()`), a package-qualified name
// (`scripts.TestX`), a pattern (`TestX|TestY`), a trailing slash without a
// subtest, or a name wrapped over lines of a paragraph. Such a span starts
// with a test function name (optionally after a package or file prefix),
// holds no space or tab, and is not a plain name matched by
// runbookTestNameSpan. Commands and prose spans hold spaces and stay out of
// scope.
func malformedRunbookTestSpan(span string) bool {
	if strings.ContainsAny(span, " \t") {
		return false
	}
	return malformedRunbookTestSpanStart.MatchString(strings.ReplaceAll(span, "\n", ""))
}

// runbookTestMentionForSpan classifies the content of one code span.
func runbookTestMentionForSpan(line int, content string) (runbookTestMention, bool) {
	if runbookTestNameSpan.MatchString(content) {
		testName := content
		if slash := strings.IndexByte(testName, '/'); slash >= 0 {
			testName = testName[:slash]
		}
		return runbookTestMention{line: line, mention: content, testName: testName}, true
	}
	if malformedRunbookTestSpan(content) {
		return runbookTestMention{line: line, mention: content, malformed: true}, true
	}
	return runbookTestMention{}, false
}

// runbookTestMentions returns every code span outside fenced code blocks in
// markdown that is a plain Go test name or a malformed test-name mention,
// with its 1-based opening line number. A plain name is matched by
// runbookTestNameSpan; a malformed mention is recognized by
// malformedRunbookTestSpan and is reported with how to write it.
//
// Complete code spans on each line are scanned independently of other lines,
// so a stray backtick elsewhere changes nothing for them. A malformed test
// name wrapped over two or three lines of one paragraph is found by a second
// pass, which considers an unmatched opening backtick only when its text to
// the end of the line can begin a test name, with or without a prefix.
//
// Subtest names such as `TestA/some_case` are checked by their top-level test
// function (`TestA`, the part before the first "/"): subtest names after "/"
// are often constructed at run time in table loops and cannot be verified
// reliably from file syntax alone, while checking the top-level test name
// still catches a renamed or deleted test.
func runbookTestMentions(markdown string) []runbookTestMention {
	lines := strings.Split(markdown, "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	active := make([]bool, len(lines))
	fence := ""
	for i, line := range lines {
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
		active[i] = true
	}
	var mentions []runbookTestMention
	for i, line := range lines {
		if !active[i] {
			continue
		}
		for _, content := range lineCodeSpans(line) {
			if mention, ok := runbookTestMentionForSpan(i+1, content); ok {
				mentions = append(mentions, mention)
			}
		}
		for _, opener := range unmatchedBacktickRuns(line) {
			if !canBeginRunbookTestName(opener.rest) {
				continue
			}
			end := i + 1
			for end < len(lines) && active[end] && strings.TrimSpace(lines[end]) != "" {
				end++
			}
			content := wrappedSpanContent(lines, i, end, opener.ticks, opener.rest)
			if mention, ok := runbookTestMentionForSpan(i+1, content); ok {
				mentions = append(mentions, mention)
			}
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

// malformedRunbookTestMentionMessage returns the failure message for a code
// span that writes a Go test name in another form, saying how to write it as
// a plain name.
func malformedRunbookTestMentionMessage(runbook string, line int, mention string) string {
	return fmt.Sprintf("%s:%d: %q is not a plain Go test name; "+
		"write only the test name in backticks, such as `TestAlpha` or `TestAlpha/some_case`, "+
		"without `()`, a package prefix, `|` or a line break",
		runbook, line, mention)
}

// missingRunbookTestMentions checks every Markdown file under .runbooks/ in
// files against the top-level Go test functions declared in visible *_test.go
// files. It returns the count of checked test mentions and one message per
// missing test or malformed mention, each naming the runbook, 1-based line
// number, and the missing test or how to write the mention.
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
			if m.malformed {
				missing = append(missing, malformedRunbookTestMentionMessage(runbook, m.line, m.mention))
				continue
			}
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
// .runbooks/ are out of scope. A code span that looks like a Go test name
// written in another form (a call, a package prefix, a pattern, a trailing
// slash without a subtest, or a name wrapped over two lines) fails too, with a
// message saying how to write each test name.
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
	malformedMessage := func(line int, mention string) string {
		return fmt.Sprintf("%s:%d: %q is not a plain Go test name; "+
			"write only the test name in backticks, such as `TestAlpha` or `TestAlpha/some_case`, "+
			"without `()`, a package prefix, `|` or a line break",
			runbook, line, mention)
	}

	cases := []struct {
		name            string
		files           map[string][]byte
		wantChecked     int
		wantMissing     []string
		wantErr         bool
		wantErrContains string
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
			name: "a test name that differs only in letter case is missing",
			files: withRunbooks(map[string]string{
				runbook: "Runs `TestALPHA`.\n",
			}),
			wantChecked: 1,
			wantMissing: []string{runbook + ":1: TestALPHA"},
		},
		{
			name: "a call form of a test name is refused with advice",
			files: withRunbooks(map[string]string{
				runbook: "Runs `TestAlpha()`.\n",
			}),
			wantChecked: 1,
			wantMissing: []string{malformedMessage(1, "TestAlpha()")},
		},
		{
			name: "a package-prefixed test name is refused with advice",
			files: withRunbooks(map[string]string{
				runbook: "Runs `scripts.TestAlpha`.\n",
			}),
			wantChecked: 1,
			wantMissing: []string{malformedMessage(1, "scripts.TestAlpha")},
		},
		{
			name: "a pattern of test names is refused with advice",
			files: withRunbooks(map[string]string{
				runbook: "Runs `TestAlpha|TestAlphaBeta`.\n",
			}),
			wantChecked: 1,
			wantMissing: []string{malformedMessage(1, "TestAlpha|TestAlphaBeta")},
		},
		{
			name: "a test name wrapped over two lines is refused with advice",
			files: withRunbooks(map[string]string{
				runbook: "Runs `TestAl\nphaBeta`.\n",
			}),
			wantChecked: 1,
			wantMissing: []string{malformedMessage(1, "TestAl\nphaBeta")},
		},
		{
			name: "a test name on the second line of a wrapped span is refused with advice",
			files: withRunbooks(map[string]string{
				runbook: "Runs `\nTestAlphaBeta`.\n",
			}),
			wantChecked: 1,
			wantMissing: []string{malformedMessage(1, "\nTestAlphaBeta")},
		},
		{
			name: "a test name wrapped after Test is refused with advice",
			files: withRunbooks(map[string]string{
				runbook: "Runs `Test\nAlphaBeta`.\n",
			}),
			wantChecked: 1,
			wantMissing: []string{malformedMessage(1, "Test\nAlphaBeta")},
		},
		{
			name: "a test name wrapped over three lines is refused with advice",
			files: withRunbooks(map[string]string{
				runbook: "Runs `TestAl\npha\nBeta`.\n",
			}),
			wantChecked: 1,
			wantMissing: []string{malformedMessage(1, "TestAl\npha\nBeta")},
		},
		{
			name: "a package-prefixed test name wrapped over two lines is refused with advice",
			files: withRunbooks(map[string]string{
				runbook: "Runs `scripts.TestAl\npha`.\n",
			}),
			wantChecked: 1,
			wantMissing: []string{malformedMessage(1, "scripts.TestAl\npha")},
		},
		{
			name: "a test name with a trailing slash is refused with advice",
			files: withRunbooks(map[string]string{
				runbook: "Runs `TestTrailingSlash/`.\n",
			}),
			wantChecked: 1,
			wantMissing: []string{malformedMessage(1, "TestTrailingSlash/")},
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
					"Other `Testing`, `Test`, `Test_lower`, `test_python`, `a`TestBetweenSpans`b`, `` `TestInDoubleTicks` ``, TestBare.",
					"Real `TestAlpha`, double-tick ``a ` b``, and missing `TestAfterFences`.",
				}, "\n"),
				nonMarkdown:        "Ignored `TestInNonMarkdown`.\n",
				".docs/outside.md": "Ignored `TestOutsideRunbooks`.\n",
			}),
			wantChecked: 2,
			wantMissing: []string{runbook + ":11: TestAfterFences"},
		},
		{
			name: "a test name after a single unclosed backtick is ignored",
			files: withRunbooks(map[string]string{
				runbook: "Runs `TestMissing\n",
			}),
			wantChecked: 0,
		},
		{
			name: "a test name after a single-backtick span is checked",
			files: withRunbooks(map[string]string{
				runbook: "Runs `code` then `TestMissing`.\n",
			}),
			wantChecked: 1,
			wantMissing: []string{runbook + ":1: TestMissing"},
		},
		{
			name: "a code span padded with spaces is checked as its trimmed name",
			files: withRunbooks(map[string]string{
				runbook: "Runs ` TestMissing `.\n",
			}),
			wantChecked: 1,
			wantMissing: []string{runbook + ":1: TestMissing"},
		},
		{
			name: "a test name after a three-backtick inline span is checked",
			files: withRunbooks(map[string]string{
				runbook: "Runs ```code``` then `TestMissing`.\n",
			}),
			wantChecked: 1,
			wantMissing: []string{runbook + ":1: TestMissing"},
		},
		{
			name: "a test name in a three-backtick inline span at line start is checked",
			files: withRunbooks(map[string]string{
				runbook: "```TestMissing```\n",
			}),
			wantChecked: 1,
			wantMissing: []string{runbook + ":1: TestMissing"},
		},
		{
			name: "test mentions in a file with CRLF line ends keep their lines",
			files: withRunbooks(map[string]string{
				runbook: "Runs `TestAlpha`.\r\nRuns `TestMissing`.\r\nStarts `TestAl\r\npha`.\r\n",
			}),
			wantChecked: 3,
			wantMissing: []string{
				runbook + ":2: TestMissing",
				malformedMessage(3, "TestAl\npha"),
			},
		},
		{
			name: "a stray single backtick before a blank line does not hide a later name",
			files: withRunbooks(map[string]string{
				runbook: "Costs ` a lot.\n\nRuns `TestMissing`.\n",
			}),
			wantChecked: 1,
			wantMissing: []string{runbook + ":3: TestMissing"},
		},
		{
			name: "a stray single backtick in the same paragraph does not hide a later name",
			files: withRunbooks(map[string]string{
				runbook: "Costs ` a lot.\nRuns `TestMissing`.\n",
			}),
			wantChecked: 1,
			wantMissing: []string{runbook + ":2: TestMissing"},
		},
		{
			name: "a stray single backtick in a heading does not hide a later name",
			files: withRunbooks(map[string]string{
				runbook: "# A ` title\nRuns `TestMissing`.\n",
			}),
			wantChecked: 1,
			wantMissing: []string{runbook + ":2: TestMissing"},
		},
		{
			name: "a stray single backtick in a list item does not hide a later name",
			files: withRunbooks(map[string]string{
				runbook: "- one ` item\n- Runs `TestMissing`.\n",
			}),
			wantChecked: 1,
			wantMissing: []string{runbook + ":2: TestMissing"},
		},
		{
			name: "a stray single backtick before a fenced block does not hide a later name",
			files: withRunbooks(map[string]string{
				runbook: "One ` tick\n```bash\necho `x`\n```\nRuns `TestMissing`.\n",
			}),
			wantChecked: 1,
			wantMissing: []string{runbook + ":5: TestMissing"},
		},
		{
			name: "a stray single backtick in a table row does not hide a later name",
			files: withRunbooks(map[string]string{
				runbook: "| a ` | b |\n| Runs `TestMissing` | c |\n",
			}),
			wantChecked: 1,
			wantMissing: []string{runbook + ":2: TestMissing"},
		},
		{
			name: "a stray double backtick before a blank line does not hide a later name",
			files: withRunbooks(map[string]string{
				runbook: "A `` pair\n\nRuns `TestMissing`.\n",
			}),
			wantChecked: 1,
			wantMissing: []string{runbook + ":3: TestMissing"},
		},
		{
			name: "a wrapped test name after a stray backtick in an earlier paragraph is refused with advice",
			files: withRunbooks(map[string]string{
				runbook: "Costs ` a lot.\n\nRuns `TestAl\npha`.\n",
			}),
			wantChecked: 1,
			wantMissing: []string{malformedMessage(3, "TestAl\npha")},
		},
		{
			name: "a test name split across two paragraphs is not a wrapped mention",
			files: withRunbooks(map[string]string{
				runbook: "Runs `TestAl\n\npha`.\n",
			}),
			wantChecked: 0,
		},
		{
			name: "a test name split by a fenced block is not a wrapped mention",
			files: withRunbooks(map[string]string{
				runbook: "Runs `TestAl\n```\npha`.\n",
			}),
			wantChecked: 0,
		},
		{
			name: "a complete double-backtick span is not an unmatched wrapped-span opener",
			files: withRunbooks(map[string]string{
				runbook: "Runs ``TestAlpha``.\n``.\n",
			}),
			wantChecked: 1,
		},
		{
			name: "an opening backtick whose line text is not a test-name beginning opens nothing",
			files: withRunbooks(map[string]string{
				runbook: "Runs `Testa\n.TestAlpha`.\n",
			}),
			wantChecked: 0,
		},
		{
			name: "a fence closes only on a run of the same length without text",
			files: withRunbooks(map[string]string{
				runbook: strings.Join([]string{
					"```bash",
					"echo `TestBeforeFakeClose`",
					"```bash",
					"echo `TestAfterFakeClose`",
					"```",
					"Runs `TestMissing`.",
				}, "\n") + "\n",
			}),
			wantChecked: 1,
			wantMissing: []string{runbook + ":6: TestMissing"},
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
			wantErr:         true,
			wantErrContains: "found no top-level func Test",
		},
		{
			name: "unparseable test file returns an error",
			files: map[string][]byte{
				"pkg/broken_test.go": []byte("not valid go"),
				runbook:              []byte("Runs `TestAlpha`.\n"),
			},
			wantErr:         true,
			wantErrContains: "parse pkg/broken_test.go",
		},
		{
			name: "an unparseable test file beside a parseable one returns an error",
			files: withRunbooks(map[string]string{
				"pkg/zz_broken_test.go": "not valid go",
				runbook:                 "Runs `TestAlpha`.\n",
			}),
			wantErr:         true,
			wantErrContains: "parse pkg/zz_broken_test.go",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			checked, missing, err := missingRunbookTestMentions(tc.files)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("missingRunbookTestMentions() succeeded (checked=%d, missing=%q), want error", checked, missing)
				}
				t.Logf("missingRunbookTestMentions() error: %v", err)
				if !strings.Contains(err.Error(), tc.wantErrContains) {
					t.Fatalf("missingRunbookTestMentions() error = %q, want it to contain %q", err, tc.wantErrContains)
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
