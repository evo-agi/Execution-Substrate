package scripts_test

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"execution-substrate/internal/testutil"
)

// A bash regular expression (=~) is matched by the C library, where a range
// such as [0-9] or [A-Za-z] follows the locale's collation order: under
// en_US.UTF-8 on glibc, [0-9] also matches digits such as "٣" and "²", and
// [A-Za-z] letters such as "á". Every =~ in the repository's bash therefore
// runs in the C locale, in one of the shapes bashRegexLocaleProblems accepts.
//
// A check that refuses a value when the match fails OR an arithmetic test
// says so ([[ ! $v =~ re ]] || (( v > max ))) lets the value through when the
// arithmetic fails: (( 08 > 9 )) is an error, not true, and so is
// [[ 08 -gt 9 ]], because bash reads a leading 0 as octal. A range check is
// therefore written with the arithmetic as the condition that takes the
// value, ! { (LC_ALL=C; [[ $v =~ re ]]) && (( 10#$v <= max )); }, so that an
// arithmetic error refuses it, and with 10#, so that a leading 0 is decimal.
//
// A match in a subshell sets BASH_REMATCH only in that subshell. So where a
// function, a heredoc or the top level reads BASH_REMATCH, its matches run
// under its own C locale (local LC_ALL=C in a function) and not in the
// subshell form.
// (backlog SCRIPT-LOCALE-2; strategy/duet-wave5-6-reports-triage.md §3.2.)
func TestEveryBashRegexMatchRunsInTheCLocale(t *testing.T) {
	t.Parallel()
	sitesByFile := map[string]int{}
	err := filepath.WalkDir(executionSubstrateRepoRoot, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if name := entry.Name(); name == ".git" || name == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".sh") || !entry.Type().IsRegular() {
			return nil
		}
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(executionSubstrateRepoRoot, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		sites, problems := bashRegexLocaleProblems(string(source))
		sitesByFile[rel] = sites
		for _, problem := range problems {
			t.Errorf("%s:%d: %s: %s", rel, problem.line, problem.why, problem.text)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// The scan sees the checks this rule was written for, so it does not pass
	// by reading nothing.
	for _, rel := range []string{
		"scripts/06_start_nomad.sh",
		"scripts/72_supported_local_setup.sh",
		"scripts/internal/remote_alpha_host_firewall.sh",
		"scripts/internal/remote_alpha_deploy_es_binaries.sh",
		"scripts/remote_alpha_operator.sh",
	} {
		if sitesByFile[rel] == 0 {
			t.Errorf("the scan found no =~ in %s, which has range checks", rel)
		}
	}
}

// The shapes the scan claims to judge, each with the verdict it gives. It is
// a text scan, not a bash parser: a =~ inside a quoted string or an eval is
// judged as code, and a variable that holds an operator is not seen. Of the
// quotes it reads only those around a C-locale opening.
func TestBashRegexLocaleScanJudgesItsShapes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, source string
		sites        int
		problems     []string // the why of each problem, in line order
	}{
		{"a bare match at the top level", `[[ $v =~ ^[0-9]+$ ]] || exit 1`, 1, []string{bashRegexOutsideCLocale}},
		{"a bare match in a function", "f() {\n  [[ $v =~ ^[0-9]+$ ]]\n}", 1, []string{bashRegexOutsideCLocale}},
		{"a match in a C-locale subshell", `(LC_ALL=C; [[ $v =~ ^[0-9]+$ ]]) || exit 1`, 1, nil},
		{"a negated match in a C-locale subshell", `if ! (LC_ALL=C; [[ $v =~ ^[0-9]+$ ]]); then exit 1; fi`, 1, nil},
		{"two matches in one C-locale subshell", `(LC_ALL=C; [[ ! $a =~ ^[0-9]+$ || ! $b =~ ^[0-9]+$ ]])`, 2, nil},
		{"a second match after the subshell closes", `(LC_ALL=C; [[ $a =~ ^[0-9]+$ ]]) && [[ $b =~ ^[0-9]+$ ]]`, 2, []string{bashRegexOutsideCLocale}},
		{"a second match after a subshell closed with a blank before the parenthesis", `(LC_ALL=C; [[ $a =~ ^x$ ]] ) && [[ $b =~ ^[0-9]+$ ]]`, 2, []string{bashRegexOutsideCLocale}},
		{"a second match after a subshell closed with a tab before the parenthesis", "(LC_ALL=C; [[ $a =~ ^x$ ]]\t) && [[ $b =~ ^[0-9]+$ ]]", 2, []string{bashRegexOutsideCLocale}},
		{"a second match after a subshell that runs a command after its test", `(LC_ALL=C; [[ $a =~ ^x$ ]] || exit 1) && [[ $b =~ ^[0-9]+$ ]]`, 2, []string{bashRegexOutsideCLocale}},
		{"a match in the first test of a subshell closed with a blank", `(LC_ALL=C; [[ $a =~ ^x$ ]] ) || exit 1`, 1, nil},
		{"two subshells on one line", `(LC_ALL=C; [[ $a =~ ^x$ ]]) && (LC_ALL=C; [[ $b =~ ^[0-9]+$ ]])`, 2, nil},
		// The subshell's C locale reaches the rest of it too, but the scan
		// takes only the first test as proven: a later test, or a match after
		// a bracket expression that ends in ]], is refused. Such a match is
		// written as a test of its own.
		{"a match in a second test of the same subshell", `(LC_ALL=C; [[ -n $a ]] && [[ $b =~ ^[0-9]+$ ]])`, 1, []string{bashRegexOutsideCLocale}},
		{"a match after a bracket expression in the same test", `(LC_ALL=C; [[ $a =~ [[:space:]] || $b =~ ^x$ ]])`, 2, []string{bashRegexOutsideCLocale}},
		// The opening counts only as code: one that is text in a string opens
		// no subshell for a match after the string.
		{"a match after a double-quoted opening", `echo "(LC_ALL=C; [["; [[ $b =~ ^[0-9]+$ ]]`, 1, []string{bashRegexOutsideCLocale}},
		{"a match in a test that compares with a quoted opening", `[[ $s == '(LC_ALL=C; [[' && $b =~ ^[0-9]+$ ]]`, 1, []string{bashRegexOutsideCLocale}},
		{"a match after the last line of a string that ends in an opening", "echo \"a\n(LC_ALL=C; [[\"; [[ $b =~ ^[0-9]+$ ]]", 1, []string{bashRegexOutsideCLocale}},
		{"a match after a quoted opening and an escaped quote", `echo "\"(LC_ALL=C; [[ \""; [[ $b =~ ^[0-9]+$ ]]`, 1, []string{bashRegexOutsideCLocale}},
		{"a match after a single-quoted opening and a backslash", `echo '(LC_ALL=C; [[ \'; [[ $b =~ ^[0-9]+$ ]]`, 1, []string{bashRegexOutsideCLocale}},
		{"a match after an escaped opening", `echo \(LC_ALL=C; [[ $b =~ ^[0-9]+$ ]]`, 1, []string{bashRegexOutsideCLocale}},
		{"a quoted value before the match", `(LC_ALL=C; [[ "$v" =~ ^[0-9]+$ && 'a' == "$w" ]])`, 1, nil},
		{"a string before the subshell", `echo "it's" && (LC_ALL=C; [[ $v =~ ^[0-9]+$ ]])`, 1, nil},
		{"an escaped quote before the subshell", `echo \" && (LC_ALL=C; [[ $v =~ ^[0-9]+$ ]])`, 1, nil},
		{"a subshell in a single-quoted script", `ssh host '(LC_ALL=C; [[ "$v" =~ ^[0-9]+$ ]])'`, 1, nil},
		{"a subshell in a double-quoted script", `ssh host "(LC_ALL=C; [[ \"\$v\" =~ ^[0-9]+\$ ]])"`, 1, nil},
		{"a subshell in a quoted command substitution", `v="$( (LC_ALL=C; [[ $v =~ ^[0-9]+$ ]]) && echo yes)"`, 1, nil},
		// Refused although it works: the scan takes the inner quotes for the
		// ends of the outer ones.
		{"a quoted value in a quoted command substitution", `v="$( (LC_ALL=C; [[ "$v" =~ ^[0-9]+$ ]]) && echo yes)"`, 1, []string{bashRegexOutsideCLocale}},
		{"another locale in the subshell", `(LC_ALL=C.UTF-8; [[ $v =~ ^[0-9]+$ ]])`, 1, []string{bashRegexOutsideCLocale}},
		{"LC_ALL=C only as a command prefix", `LC_ALL=C [[ $v =~ ^[0-9]+$ ]]`, 1, []string{bashRegexOutsideCLocale}},
		// A plain assignment would change the locale for the rest of the
		// script, so the scan wants the subshell.
		{"LC_ALL=C set without a subshell", `LC_ALL=C; [[ $v =~ ^[0-9]+$ ]]`, 1, []string{bashRegexOutsideCLocale}},
		{"a comment after a bare match", `[[ $v =~ ^[0-9]+$ ]] # checked`, 1, []string{bashRegexOutsideCLocale}},
		{"a function with local LC_ALL=C first", "f() {\n  local LC_ALL=C\n  [[ $v =~ ^([0-9]+)$ ]] && echo \"${BASH_REMATCH[1]}\"\n}", 1, nil},
		{"local LC_ALL=C among other locals", "f() {\n  local a=1 LC_ALL=C b\n  [[ $v =~ ^[0-9]+$ ]]\n}", 1, nil},
		{"local LC_ALL=C.UTF-8", "f() {\n  local LC_ALL=C.UTF-8\n  [[ $v =~ ^[0-9]+$ ]]\n}", 1, []string{bashRegexOutsideCLocale}},
		{"a function declared with the function keyword", "function f {\n  local LC_ALL=C\n  [[ $v =~ ^[0-9]+$ ]]\n}", 1, nil},
		{"a function whose name holds -, . and :", "a-b.c:d() {\n  local LC_ALL=C\n  [[ $v =~ ^[0-9]+$ ]]\n}", 1, nil},
		{"a function opened at the start of a line inside another", "f() {\n  local LC_ALL=C\ng() {\n  [[ $v =~ ^[0-9]+$ ]]\n}\n}", 1, []string{bashRegexOutsideCLocale}},
		{"an inner function does not end the local's reach", "f() {\n  local LC_ALL=C\n  inner() {\n    :\n  }\n  [[ $v =~ ^[0-9]+$ ]]\n}", 1, nil},
		{"a top-level match after a function with local LC_ALL=C", "f() {\n  local LC_ALL=C\n}\n[[ $v =~ ^[0-9]+$ ]]", 1, []string{bashRegexOutsideCLocale}},
		{"a top-level match after a function closed with a redirection", "f() {\n  local LC_ALL=C\n} >/dev/null 2>&1\n[[ $v =~ ^[0-9]+$ ]]", 1, []string{bashRegexOutsideCLocale}},
		{"local LC_ALL=C after the match", "f() {\n  [[ $v =~ ^[0-9]+$ ]]\n  local LC_ALL=C\n}", 1, []string{bashRegexOutsideCLocale}},
		{"local LC_ALL=C in an earlier function", "f() {\n  local LC_ALL=C\n}\ng() {\n  [[ $v =~ ^[0-9]+$ ]]\n}", 1, []string{bashRegexOutsideCLocale}},
		{"local LC_ALL=C in a comment", "f() {\n  # local LC_ALL=C\n  [[ $v =~ ^[0-9]+$ ]]\n}", 1, []string{bashRegexOutsideCLocale}},
		{"a match in a heredoc under the function's local", "f() {\n  local LC_ALL=C\n  ssh host bash <<'EOF'\n[[ $v =~ ^[0-9]+$ ]]\nEOF\n}", 1, []string{bashRegexOutsideCLocale}},
		{"a match in a heredoc in a C-locale subshell", "f() {\n  ssh host bash <<'EOF'\n(LC_ALL=C; [[ $v =~ ^[0-9]+$ ]])\nEOF\n}", 1, nil},
		{"a match in a heredoc after export LC_ALL=C", "cat <<EOF\nexport LC_ALL=C\n[[ $v =~ ^[0-9]+$ ]]\nEOF", 1, nil},
		{"a match in a heredoc after LC_ALL=C", "cat <<EOF\nLC_ALL=C\n[[ $v =~ ^[0-9]+$ ]]\nEOF", 1, nil},
		{"a match in a heredoc after an indented export LC_ALL=C", "cat <<EOF\n  export LC_ALL=C\n  [[ $v =~ ^[0-9]+$ ]]\nEOF", 1, nil},
		{"a match in a heredoc after export LC_ALL=C.UTF-8", "cat <<EOF\nexport LC_ALL=C.UTF-8\n[[ $v =~ ^[0-9]+$ ]]\nEOF", 1, []string{bashRegexOutsideCLocale}},
		{"a heredoc's export LC_ALL=C ends with it", "cat <<A\nexport LC_ALL=C\nA\ncat <<B\n[[ $v =~ ^[0-9]+$ ]]\nB", 1, []string{bashRegexOutsideCLocale}},
		{"a tab-indented tag does not end a plain heredoc", "f() {\n  local LC_ALL=C\n  cat <<EOF\n\tEOF\n[[ $v =~ ^[0-9]+$ ]]\nEOF\n}", 1, []string{bashRegexOutsideCLocale}},
		{"a here-string is not a heredoc", "f() {\n  local LC_ALL=C\n  grep -q x <<<word\n  [[ $v =~ ^[0-9]+$ ]]\n}", 1, nil},
		{"a match after a tab-stripped heredoc ends", "f() {\n  local LC_ALL=C\n  cat <<-EOF\n\tx\n\tEOF\n  [[ $v =~ ^[0-9]+$ ]]\n}", 1, nil},
		{"a comment that shows a match", `# [[ $v =~ ^[0-9]+$ ]] || (( v > 9 ))`, 0, nil},
		{"OR joined to (( ))", `(LC_ALL=C; [[ ! $v =~ ^[0-9]+$ ]]) || (( v > 9 ))`, 1, []string{bashRegexOrArithmetic}},
		{"OR joined to (( )) on the next line", "(LC_ALL=C; [[ ! $v =~ ^[0-9]+$ ]]) \\\n  || (( v > 9 ))", 1, []string{bashRegexOrArithmetic}},
		{"OR joined to -gt inside the brackets", `(LC_ALL=C; [[ ! $v =~ ^[0-9]+$ || $v -gt 9 ]])`, 1, []string{bashRegexOrArithmetic}},
		{"OR joined to -le in another test", `(LC_ALL=C; [[ ! $v =~ ^[0-9]+$ ]]) || [[ $v -le 9 ]]`, 1, []string{bashRegexOrArithmetic}},
		{"OR joined to -eq", `(LC_ALL=C; [[ ! $v =~ ^[0-9]+$ ]]) || [[ $v -eq 9 ]]`, 1, []string{bashRegexOrArithmetic}},
		{"OR joined to -ne", `(LC_ALL=C; [[ ! $v =~ ^[0-9]+$ ]]) || [[ $v -ne 9 ]]`, 1, []string{bashRegexOrArithmetic}},
		{"OR joined to -lt", `(LC_ALL=C; [[ ! $v =~ ^[0-9]+$ ]]) || [[ $v -lt 9 ]]`, 1, []string{bashRegexOrArithmetic}},
		{"OR joined to -ge", `(LC_ALL=C; [[ ! $v =~ ^[0-9]+$ ]]) || [[ $v -ge 9 ]]`, 1, []string{bashRegexOrArithmetic}},
		{"a bare match OR joined to (( ))", `[[ ! $v =~ ^[0-9]+$ ]] || (( v > 9 ))`, 1, []string{bashRegexOutsideCLocale, bashRegexOrArithmetic}},
		{"arithmetic that takes the value", `if ! { (LC_ALL=C; [[ $v =~ ^[0-9]{1,3}$ ]]) && (( 10#$v <= 9 )); }; then exit 1; fi`, 1, nil},
		{"a match AND an arithmetic test", `(LC_ALL=C; [[ $v =~ ^[0-9]+$ && $v -gt 0 ]])`, 1, nil},
		{"OR joined to a string test", `(LC_ALL=C; [[ ! $p =~ ^/[a-z]+$ || $p == */.. ]])`, 1, nil},
		{"OR joined to a refusal", `(LC_ALL=C; [[ $v =~ ^[0-9]+$ ]]) || die "bad"`, 1, nil},
		{"arithmetic in the next command", `(LC_ALL=C; [[ $v =~ ^[0-9]+$ ]]) || die "bad"; (( n += 1 ))`, 1, nil},
		{"arithmetic after && in the same list", `(LC_ALL=C; [[ $v =~ ^[0-9]+$ ]]) || die "bad" && (( n += 1 ))`, 1, nil},
		{"an OR-joined arithmetic test before the match", `[[ -n $a ]] || (( n = 1 )); (LC_ALL=C; [[ $v =~ ^[0-9]+$ ]])`, 1, nil},
		{"a subshell match whose BASH_REMATCH its function reads", "f() {\n  if (LC_ALL=C; [[ ! $v =~ ^([0-9]+)$ ]]); then return 1; fi\n  echo \"${BASH_REMATCH[1]}\"\n}", 1, []string{bashRegexSubshellRematch}},
		{"a subshell match whose BASH_REMATCH the top level reads", "(LC_ALL=C; [[ $v =~ ^([0-9]+)$ ]]) || exit 1\necho \"${BASH_REMATCH[1]}\"", 1, []string{bashRegexSubshellRematch}},
		{"a subshell match under local LC_ALL=C whose BASH_REMATCH is read", "f() {\n  local LC_ALL=C\n  (LC_ALL=C; [[ $v =~ ^([0-9]+)$ ]]) || return 1\n  echo \"${BASH_REMATCH[1]}\"\n}", 1, []string{bashRegexSubshellRematch}},
		{"BASH_REMATCH read above the subshell match in a loop", "while read -r v; do\n  echo \"${BASH_REMATCH[1]}\"\n  (LC_ALL=C; [[ $v =~ ^([0-9]+)$ ]]) || exit 1\ndone", 1, []string{bashRegexSubshellRematch}},
		{"a subshell match and a BASH_REMATCH read in one heredoc", "cat <<EOF\n(LC_ALL=C; [[ $v =~ ^([0-9]+)$ ]])\necho \"${BASH_REMATCH[1]}\"\nEOF", 1, []string{bashRegexSubshellRematch}},
		{"two subshell matches in a function that reads BASH_REMATCH", "f() {\n  (LC_ALL=C; [[ $a =~ ^[0-9]+$ ]]) || return 1\n  (LC_ALL=C; [[ $b =~ ^([0-9]+)$ ]]) || return 1\n  echo \"${BASH_REMATCH[1]}\"\n}", 2, []string{bashRegexSubshellRematch, bashRegexSubshellRematch}},
		{"BASH_REMATCH read in another function", "f() {\n  (LC_ALL=C; [[ $v =~ ^[0-9]+$ ]])\n}\ng() {\n  echo \"${BASH_REMATCH[1]}\"\n}", 1, nil},
		{"BASH_REMATCH read in a comment", "f() {\n  (LC_ALL=C; [[ $v =~ ^[0-9]+$ ]])\n  # BASH_REMATCH is not read here\n}", 1, nil},
		{"a heredoc reads BASH_REMATCH, its function matches in a subshell", "f() {\n  (LC_ALL=C; [[ $v =~ ^[0-9]+$ ]])\n  ssh host bash <<'EOF'\necho \"${BASH_REMATCH[1]}\"\nEOF\n}", 1, nil},
		{"a function reads BASH_REMATCH, its heredoc matches in a subshell", "f() {\n  ssh host bash <<'EOF'\n(LC_ALL=C; [[ $v =~ ^[0-9]+$ ]])\nEOF\n  echo \"${BASH_REMATCH[1]}\"\n}", 1, nil},
		{"a function closed with a redirection ends what it reads", "f() {\n  (LC_ALL=C; [[ $v =~ ^[0-9]+$ ]])\n} >/dev/null\necho \"${BASH_REMATCH[1]}\"", 1, nil},
		{"a function opened inside another starts a new scope", "f() {\n  (LC_ALL=C; [[ $v =~ ^[0-9]+$ ]])\ng() {\n  echo \"${BASH_REMATCH[1]}\"\n}\n}", 1, nil},
		{"a subshell match in one heredoc, a BASH_REMATCH read in the next", "cat <<A\n(LC_ALL=C; [[ $v =~ ^[0-9]+$ ]])\nA\ncat <<B\necho \"${BASH_REMATCH[1]}\"\nB", 1, nil},
		{"a function that the source does not close", "f() {\n  (LC_ALL=C; [[ $v =~ ^([0-9]+)$ ]])\n  echo \"${BASH_REMATCH[1]}\"", 1, []string{bashRegexSubshellRematch}},
		{"a heredoc that the source does not close", "cat <<EOF\n(LC_ALL=C; [[ $v =~ ^([0-9]+)$ ]])\necho \"${BASH_REMATCH[1]}\"", 1, []string{bashRegexSubshellRematch}},
		{"problems in line order across scopes", "(LC_ALL=C; [[ $v =~ ^([0-9]+)$ ]])\necho \"${BASH_REMATCH[1]}\"\n[[ $w =~ ^[0-9]+$ ]]", 2, []string{bashRegexSubshellRematch, bashRegexOutsideCLocale}},
		// What the scan does not see: a read of BASH_REMATCH inside the same
		// subshell is refused although it works, and a read in another scope
		// after a call is not seen.
		{"BASH_REMATCH read inside the same subshell", "(LC_ALL=C; [[ $v =~ ^([0-9]+)$ ]] && echo \"${BASH_REMATCH[1]}\")", 1, []string{bashRegexSubshellRematch}},
		{"BASH_REMATCH read at the top level after a call", "f() {\n  (LC_ALL=C; [[ $v =~ ^([0-9]+)$ ]])\n}\nf\necho \"${BASH_REMATCH[1]}\"", 1, nil},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sites, problems := bashRegexLocaleProblems(tc.source)
			var whys []string
			for _, problem := range problems {
				whys = append(whys, problem.why)
			}
			if sites != tc.sites || !slices.Equal(whys, tc.problems) {
				t.Fatalf("got %d sites and problems %q, want %d and %q", sites, whys, tc.sites, tc.problems)
			}
		})
	}
}

const (
	bashRegexOutsideCLocale  = "=~ outside the C locale"
	bashRegexOrArithmetic    = "a =~ check OR-joined to an arithmetic test, which an arithmetic error lets through"
	bashRegexSubshellRematch = "a =~ in a C-locale subshell where the same function, heredoc or top level reads BASH_REMATCH, which the subshell sets only for itself: use local LC_ALL=C"
)

type bashRegexLocaleProblem struct {
	line      int
	text, why string
}

var (
	bashFunctionStart  = regexp.MustCompile(`^(function\s+)?[A-Za-z_][A-Za-z0-9_:.-]*\s*(\(\))?\s*\{\s*$`)
	bashLocalCLocale   = regexp.MustCompile(`^\s*local(\s+[A-Za-z_][A-Za-z0-9_]*(=\S*)?)*\s+LC_ALL=C(\s|$)`)
	bashExportCLocale  = regexp.MustCompile(`^\s*(export\s+)?LC_ALL=C\s*$`)
	bashHeredocStart   = regexp.MustCompile(`<<(-?)\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?`)
	bashOrArithmetic   = regexp.MustCompile(`\|\|[^|&;]*?(\(\(|\s-(eq|ne|lt|le|gt|ge)\s)`)
	bashCLocaleOpening = "(LC_ALL=C; [["
)

// bashRegexLocaleProblems returns how many =~ the source holds outside
// comments and what is wrong with them. A =~ is in the C locale when, on its
// own line, it stands in the first test of a "(LC_ALL=C; [[" opening, that
// is, no "]]" comes between that opening and it (the subshell cannot close
// inside its first test, however the line goes on after it) and the opening
// is not text in a string that ends before it (bashOpeningIsText); or,
// outside a heredoc, when an earlier line of the same function (opened at
// the start of a line, closed by a line that starts with "}") is a local
// that sets LC_ALL=C; or, inside a heredoc, when an earlier line of the same
// heredoc is "LC_ALL=C" or "export LC_ALL=C". A heredoc's body is a script of its
// own, often run on another host, so the function's local does not reach
// it.
//
// A line with a =~ in the subshell form is also a problem when the scope it
// is in reads BASH_REMATCH on any line that is not a comment, before or
// after it. A scope is a function (as above), the body of one heredoc, or
// the top level outside both; the problems come back in line order.
func bashRegexLocaleProblems(source string) (int, []bashRegexLocaleProblem) {
	lines := strings.Split(source, "\n")
	var problems []bashRegexLocaleProblem
	sites := 0
	// For each scope: the lines whose =~ is in the subshell form, and
	// whether the scope reads BASH_REMATCH.
	type rematchScope struct {
		subshell []bashRegexLocaleProblem
		reads    bool
	}
	var topScope, functionScope, heredocScope rematchScope
	endScope := func(scope *rematchScope) {
		if scope.reads {
			problems = append(problems, scope.subshell...)
		}
		*scope = rematchScope{}
	}
	inFunction, functionCLocale := false, false
	var heredocs []struct {
		tag   string
		strip bool
	}
	heredocCLocale := false
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		inHeredoc := len(heredocs) > 0
		if inHeredoc {
			end := line
			if heredocs[0].strip {
				end = strings.TrimLeft(end, "\t")
			}
			if end == heredocs[0].tag {
				heredocs = heredocs[1:]
				heredocCLocale = false
				endScope(&heredocScope)
				continue
			}
			if bashExportCLocale.MatchString(line) {
				heredocCLocale = true
			}
		} else {
			switch {
			case bashFunctionStart.MatchString(line):
				endScope(&functionScope)
				inFunction, functionCLocale = true, false
			case strings.HasPrefix(line, "}"):
				endScope(&functionScope)
				inFunction, functionCLocale = false, false
			case inFunction && bashLocalCLocale.MatchString(line):
				functionCLocale = true
			}
			for _, match := range bashHeredocStart.FindAllStringSubmatchIndex(line, -1) {
				if match[0] > 0 && line[match[0]-1] == '<' {
					continue // a here-string, <<<
				}
				heredocs = append(heredocs, struct {
					tag   string
					strip bool
				}{line[match[4]:match[5]], match[3] > match[2]})
			}
		}
		scope := &topScope
		switch {
		case inHeredoc:
			scope = &heredocScope
		case inFunction:
			scope = &functionScope
		}
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if strings.Contains(line, "BASH_REMATCH") {
			scope.reads = true
		}
		if !strings.Contains(line, "=~") {
			continue
		}
		logical := line
		for j := i; strings.HasSuffix(lines[j], "\\") && j+1 < len(lines); j++ {
			logical = strings.TrimSuffix(logical, "\\") + lines[j+1]
		}
		scopeCLocale := functionCLocale
		if inHeredoc {
			scopeCLocale = heredocCLocale
		}
		outside, subshell := false, false
		for rest, offset := line, 0; ; {
			at := strings.Index(rest, "=~")
			if at < 0 {
				break
			}
			sites++
			before := line[:offset+at]
			open := strings.LastIndex(before, bashCLocaleOpening)
			inSubshell := open >= 0 && !strings.Contains(before[open:], "]]") && !bashOpeningIsText(before, open)
			if !scopeCLocale && !inSubshell {
				outside = true
			}
			if inSubshell {
				subshell = true
			}
			offset += at + 2
			rest = line[offset:]
		}
		if outside {
			problems = append(problems, bashRegexLocaleProblem{i + 1, strings.TrimSpace(line), bashRegexOutsideCLocale})
		}
		if subshell {
			scope.subshell = append(scope.subshell, bashRegexLocaleProblem{i + 1, strings.TrimSpace(line), bashRegexSubshellRematch})
		}
		if first := strings.Index(logical, "=~"); bashOrArithmetic.MatchString(logical[first:]) {
			problems = append(problems, bashRegexLocaleProblem{i + 1, strings.TrimSpace(logical), bashRegexOrArithmetic})
		}
	}
	endScope(&functionScope)
	endScope(&heredocScope)
	endScope(&topScope)
	slices.SortStableFunc(problems, func(a, b bashRegexLocaleProblem) int { return a.line - b.line })
	return sites, problems
}

// bashOpeningIsText reports whether the C-locale opening at line[open:] is
// text for whatever stands at the end of line, and so opens no subshell for
// it: its parenthesis is escaped, the quote it stands in closes before the
// end, or a quote that opens after it is still open there, as on the last
// line of a longer string. An opening and a match in one quoted string are a
// script for another shell and stay together. It reads one line and knows
// only ', " and \: it takes the inner quotes of "$( … "$v" … )" for the ends
// of the outer ones.
func bashOpeningIsText(line string, open int) bool {
	if open > 0 && line[open-1] == '\\' {
		return true
	}
	var quote byte
	quoted := false // the quote that is open now holds the opening
	for i := 0; i < len(line); i++ {
		if i == open {
			quoted = quote != 0
		}
		switch c := line[i]; {
		case c == '\\' && quote != '\'':
			i++
		case quote == 0 && (c == '\'' || c == '"'):
			quote = c
		case c == quote && quoted:
			return true
		case c == quote:
			quote = 0
		}
	}
	return quote != 0 && !quoted
}

// The four range checks that took a value when their arithmetic failed now
// refuse a value with a non-ASCII digit, in the C locale and in a UTF-8
// one, read a leading 0 as decimal, and hand later steps a plain decimal
// number where they used the value as written. Before, under LC_ALL=C,
// 0009, 059 and 08 passed the host firewall's 60-1800 s rollback check and
// 08 passed the Nomad CPU override; under en_US.UTF-8, "١٢٠" passed the
// rollback check and "²" the supported-local Nomad port.
func TestRangeChecksRefuseNonASCIIDigitsAndReadLeadingZerosAsDecimal(t *testing.T) {
	t.Parallel()
	const utf8Locale = "en_US.UTF-8"
	// The UTF-8 rows mean something only where bash's =~ outside the C locale
	// takes these digits for [0-9]: on Linux, whose C library is glibc, that
	// must hold; elsewhere (macOS answers no) the rows check only the
	// refusal.
	for _, digits := range []string{"١٢٠", "²", "٣", "０"} {
		probe := exec.Command("bash", "-c", `if [[ "$1" =~ ^[0-9]{1,4}$ ]]; then printf matches; fi`, "_", digits)
		probe.Dir = t.TempDir()
		probe.Env = []string{"LC_ALL=" + utf8Locale, "PATH=" + os.Getenv("PATH")}
		out, err := probe.Output()
		switch {
		case err != nil:
			t.Fatalf("bash probe in %s: %v", utf8Locale, err)
		case string(out) == "matches":
		case runtime.GOOS == "linux":
			t.Fatalf("bash in %s does not take %q for [0-9] here (is the locale installed?), so the UTF-8 rows would prove nothing", utf8Locale, digits)
		default:
			t.Logf("bash in %s on %s does not take %q for [0-9]; its rows check only the refusal", utf8Locale, runtime.GOOS, digits)
		}
	}

	nomadConfig := filepath.Join(t.TempDir(), "nomad.hcl")
	if err := os.WriteFile(nomadConfig, []byte("# test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fakeBin := t.TempDir()
	testutil.WriteExecutable(t, filepath.Join(fakeBin, "nomad"), []byte("#!/bin/sh\nexit 0\n"), 0o755)
	type check struct {
		name string
		// run returns what the check took (the value later steps use) and
		// whether it took it at all.
		run      func(t *testing.T, locale, value string) (string, bool)
		accepted map[string]string // value -> what later steps get
		refused  []string
	}
	sourced := func(script string, extraEnv ...string) func(t *testing.T, locale, value string) (string, bool) {
		return func(t *testing.T, locale, value string) (string, bool) {
			t.Helper()
			cmd := exec.Command("bash", "-c", script, "_", value)
			cmd.Dir = t.TempDir()
			cmd.Env = append([]string{"LC_ALL=" + locale, "PATH=" + os.Getenv("PATH"), "REPO_ROOT=" + executionSubstrateRepoRoot,
				"HOME=" + cmd.Dir}, extraEnv...)
			out, err := cmd.CombinedOutput()
			// Only the script's last printf writes "took "; bash's own error
			// messages may come before it.
			if at := strings.LastIndex(string(out), "took "); err == nil && at >= 0 {
				return string(out)[at+len("took "):], true
			}
			if _, exited := err.(*exec.ExitError); !exited {
				t.Fatalf("%v\n%s", err, out)
			}
			return string(out), false
		}
	}
	checks := []check{
		{
			name: "host firewall rollback seconds",
			run: sourced(`set -euo pipefail
source "${REPO_ROOT}/scripts/internal/remote_alpha_host_firewall.sh"
remote_alpha_host_firewall_defaults
REMOTE_ALPHA_HOST_FIREWALL_ROLLBACK_SECONDS=$1
remote_alpha_host_firewall_validate_numbers || exit 3
printf 'took %s' "${REMOTE_ALPHA_HOST_FIREWALL_ROLLBACK_SECONDS}"`),
			accepted: map[string]string{"60": "60", "0060": "60", "0180": "180", "180": "180", "1800": "1800"},
			refused:  []string{"0009", "059", "08", "0059", "59", "1801", "18000", "00060", "", "١٢٠", "١٢٠٠", "٦٠", "６０"},
		},
		{
			name: "ES binary deployment health wait",
			run: sourced(`set -euo pipefail
source "${REPO_ROOT}/scripts/internal/remote_alpha_deploy_es_binaries.sh"
remote_alpha_deploy_es_binaries_health_wait_seconds=$1
remote_alpha_deploy_es_binaries_require_health_wait || exit 3
printf 'took %s' "$1"`),
			accepted: map[string]string{"0": "0", "00": "00", "059": "059", "60": "60"},
			refused:  []string{"61", "061", "0061", "0060", "", "١٢", "٣", "０", "²"},
		},
		{
			name: "supported-local Nomad port",
			run: sourced(`set -euo pipefail
source "${REPO_ROOT}/scripts/72_supported_local_setup.sh"
SUPPORTED_LOCAL_NOMAD_PORT=$1
SUPPORTED_LOCAL_NOMAD_CACERT=relative
preflight_supported_local_setup_nomad_acl "$PWD" 2>err || true
if grep -q 'must be a TCP port number' err; then exit 3; fi
printf 'took %s' "$1"`),
			accepted: map[string]string{"4646": "4646", "65535": "65535", "1": "1"},
			refused:  []string{"0", "08", "65536", "", "²", "٣٣", "٤٦٤٦", "０"},
		},
		{
			name: "Nomad client CPU override",
			run: func(t *testing.T, locale, value string) (string, bool) {
				t.Helper()
				dir := t.TempDir()
				cmd := exec.Command("bash", repoPath("scripts/06_start_nomad.sh"))
				cmd.Dir = dir
				cmd.Env = []string{"LC_ALL=" + locale, "PATH=" + fakeBin + ":" + os.Getenv("PATH"), "NOMAD_CONFIG=" + nomadConfig,
					"NOMAD_CLIENT_CPU_TOTAL_COMPUTE=" + value, "BRINGUP_DIR=" + dir}
				out, err := cmd.CombinedOutput()
				if err != nil {
					if _, exited := err.(*exec.ExitError); !exited {
						t.Fatalf("%v\n%s", err, out)
					}
					if !strings.Contains(string(out), "NOMAD_CLIENT_CPU_TOTAL_COMPUTE must be a positive integer when set") {
						t.Fatalf("refused for another reason:\n%s", out)
					}
					return string(out), false
				}
				override, err := os.ReadFile(filepath.Join(dir, "nomad-client-overrides.hcl"))
				if err != nil {
					t.Fatalf("no override written: %v\n%s", err, out)
				}
				got, ok := strings.CutPrefix(string(override), "client {\n  cpu_total_compute = ")
				got, ok2 := strings.CutSuffix(got, "\n}\n")
				if !ok || !ok2 {
					t.Fatalf("override %q", override)
				}
				return got, true
			},
			accepted: map[string]string{"8": "8", "08": "8", "010": "10", "2000": "2000", "999999999": "999999999"},
			refused:  []string{"0", "00", "-1", "1e3", "1234567890", "٣", "٣٠٠٠", "²", "０"},
		},
	}
	for _, c := range checks {
		for _, locale := range []string{"C", utf8Locale} {
			t.Run(c.name+"/"+locale, func(t *testing.T) {
				t.Parallel()
				for value, want := range c.accepted {
					if got, ok := c.run(t, locale, value); !ok || got != want {
						t.Errorf("%q: took=%v, later steps get %q; want it taken as %q", value, ok, got, want)
					}
				}
				for _, value := range c.refused {
					if got, ok := c.run(t, locale, value); ok {
						t.Errorf("%q was taken (later steps get %q); want it refused", value, got)
					}
				}
			})
		}
	}
}
