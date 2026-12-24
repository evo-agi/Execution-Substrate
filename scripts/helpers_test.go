package scripts_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"execution-substrate/internal/testutil"
)

// The tests here start the repository's scripts with bash and Python. A
// developer's shell can name a locale the machine does not have, and bash
// then warns on standard error before the script's own output, which fails a
// test that reads the first line or parses the combined output although
// nothing is wrong with the script. Set LC_ALL=C only when bash prints such a
// warning with the test process's environment: a normal user and CI run in
// C.UTF-8 or en_US.UTF-8, where bash and Python treat ranges such as [a-z],
// upper and lower case and characters outside ASCII differently, so always
// using C would hide faults that show only there. A test that is about a
// locale sets LC_ALL or LANG for its own child.
func init() {
	if !testBashWarnsOnLocale() {
		return
	}
	if err := os.Setenv("LC_ALL", "C"); err != nil {
		panic(err)
	}
}

// testBashWarnsOnLocale starts "bash -c :" once with the environment of the
// test process and a time limit of 60 seconds, and reports whether it printed
// anything to standard error.
func testBashWarnsOnLocale() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var stderr bytes.Buffer
	command := exec.CommandContext(ctx, "bash", "-c", ":")
	command.Dir = testPackageDir
	command.Stderr = &stderr
	_ = command.Run()
	return stderr.Len() > 0
}

const localeChildReportVariable = "SCRIPTS_TEST_LOCALE_REPORT"

type localeChildReport struct {
	LC_ALLSet bool   `json:"lc_all_set"`
	LC_ALL    string `json:"lc_all"`
}

// localeFreeEnvironment returns the test process environment without any
// locale variables, so a test row controls the locale its child starts with.
func localeFreeEnvironment() []string {
	var env []string
	for _, entry := range os.Environ() {
		key, _, ok := strings.Cut(entry, "=")
		if !ok || key == "LC_ALL" || key == "LANG" || key == "LANGUAGE" || strings.HasPrefix(key, "LC_") {
			continue
		}
		env = append(env, entry)
	}
	return env
}

// environmentWithValues replaces or adds the given entries in env.
func environmentWithValues(env []string, overrides ...string) []string {
	keys := map[string]bool{}
	for _, entry := range overrides {
		key, _, ok := strings.Cut(entry, "=")
		if ok {
			keys[key] = true
		}
	}
	out := make([]string, 0, len(env)+len(overrides))
	for _, entry := range env {
		key, _, ok := strings.Cut(entry, "=")
		if ok && keys[key] {
			continue
		}
		out = append(out, entry)
	}
	return append(out, overrides...)
}

// listedUTF8Locale returns a UTF-8 locale that "locale -a" lists, or "C" when
// it lists none.
func listedUTF8Locale(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "locale", "-a")
	command.Dir = t.TempDir()
	output, err := command.Output()
	if err != nil {
		t.Fatalf("locale -a: %v", err)
	}
	for _, line := range strings.Split(string(output), "\n") {
		locale := strings.TrimSpace(line)
		lower := strings.ToLower(locale)
		if locale != "" && (strings.Contains(lower, "utf-8") || strings.Contains(lower, "utf8")) {
			return locale
		}
	}
	return "C"
}

func writeLocaleChildReport(t *testing.T, path string) {
	t.Helper()
	value, set := os.LookupEnv("LC_ALL")
	encoded, err := json.Marshal(localeChildReport{LC_ALLSet: set, LC_ALL: value})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
}

func runLocaleChildTest(t *testing.T, env []string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0],
		"-test.run=^TestMissingLocaleFallsBackToCLocale$", "-test.count=1", "-test.v")
	command.Dir = testPackageDir
	command.Env = env
	output, err := command.CombinedOutput()
	if ctx.Err() != nil {
		return string(output), ctx.Err()
	}
	return string(output), err
}

// TestMissingLocaleFallsBackToCLocale starts this test binary as a child in
// three rows. The missing locale row sets LC_ALL=xx_XX.UTF-8 and checks that
// the child sees LC_ALL=C. The listed UTF-8 locale row sets LC_ALL to a UTF-8
// locale that "locale -a" lists, or to C when it lists none, and checks that
// the child sees that locale unchanged. The no LC_ALL and LANG=C row unsets
// LC_ALL, sets LANG=C and checks that the child sees no LC_ALL. When bash on
// this machine prints no warning for xx_XX.UTF-8, a bash in front of the
// child's PATH prints one and then starts the real bash, so the first row
// works everywhere.
func TestMissingLocaleFallsBackToCLocale(t *testing.T) {
	if path := os.Getenv(localeChildReportVariable); path != "" {
		writeLocaleChildReport(t, path)
		return
	}
	const missingLocale = "xx_XX.UTF-8"
	base := localeFreeEnvironment()
	realBash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatalf("find bash: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	var stderr bytes.Buffer
	probe := exec.CommandContext(ctx, realBash, "-c", ":")
	probe.Dir = testPackageDir
	probe.Env = environmentWithValues(base, "LC_ALL="+missingLocale)
	probe.Stderr = &stderr
	err = probe.Run()
	cancel()
	if err != nil && stderr.Len() == 0 {
		t.Fatalf("bash -c : with LC_ALL=%s: %v", missingLocale, err)
	}
	var fakeBin string
	if stderr.Len() == 0 {
		fakeBin = t.TempDir()
		writeExecutable(t, fakeBin, "bash",
			"#!/bin/sh\necho 'bash: warning: setlocale: LC_ALL: cannot change locale' >&2\nexec "+
				userIdentityShellQuote(realBash)+" \"$@\"\n")
	}
	utf8Locale := listedUTF8Locale(t)
	missingEnv := environmentWithValues(base, "LC_ALL="+missingLocale)
	if fakeBin != "" {
		missingEnv = environmentWithValues(missingEnv,
			"PATH="+fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))
	}
	rows := []struct {
		name    string
		env     []string
		wantSet bool
		want    string
	}{
		{"missing locale", missingEnv, true, "C"},
		{"listed UTF-8 locale", environmentWithValues(base, "LC_ALL="+utf8Locale), true, utf8Locale},
		{"no LC_ALL and LANG=C", environmentWithValues(base, "LANG=C"), false, ""},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			reportPath := filepath.Join(t.TempDir(), "locale-report.json")
			env := append(append([]string(nil), row.env...), localeChildReportVariable+"="+reportPath)
			output, err := runLocaleChildTest(t, env)
			if err != nil {
				t.Fatalf("child run: %v\n%s", err, output)
			}
			data, err := os.ReadFile(reportPath)
			if err != nil {
				t.Fatalf("child wrote no report: %v\n%s", err, output)
			}
			var report localeChildReport
			if err := json.Unmarshal(data, &report); err != nil {
				t.Fatal(err)
			}
			if report.LC_ALLSet != row.wantSet || (row.wantSet && report.LC_ALL != row.want) {
				t.Fatalf("child LC_ALL: set=%t value=%q, want set=%t value=%q",
					report.LC_ALLSet, report.LC_ALL, row.wantSet, row.want)
			}
		})
	}
}

// go test runs these tests in this directory, not at the repository root.
// They name repository files through the helpers below, which resolve a
// relative path against the repository root, and the commands they start
// run at the repository root. See package testutil.

// executionSubstrateRepoRoot is the absolute path of the repository root.
var executionSubstrateRepoRoot = testutil.Root

func remoteAlphaOperatorRepoRoot() string {
	return testutil.Root
}

// testPackageDir is the absolute path of this directory, which holds the
// test sources that some tests read.
var testPackageDir = mustTestPackageDir()

func mustTestPackageDir() string {
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok || !filepath.IsAbs(sourceFile) {
		panic("cannot resolve an absolute path for the scripts test sources")
	}
	return filepath.Dir(sourceFile)
}

// repoPath returns an absolute path. A relative path names a file of the
// repository.
func repoPath(path string) string {
	return testutil.Path(path)
}

// standingRouteRulesPath holds the Remote Alpha operator route rules (P0i
// to P0v) that moved out of PLANS.md unreworded. They keep PLANS.md's rank
// in the AGENTS.md authority hierarchy. Checks of those rules read it.
const standingRouteRulesPath = ".docs/standing_rules/remote_alpha_operator_routes.md"

// standingHostRuntimePath holds the host and runtime boundary slice rules,
// among them the Remote Alpha host network boundary slice, which moved out
// of PLANS.md the same way. Its last section is that slice.
const standingHostRuntimePath = ".docs/standing_rules/host_and_runtime_boundary.md"

// mustRead, compactText, docSection, compactDocSection, assertContainsAll
// and assertContainsNone are the helpers of package testutil, under the
// names these tests use. The tests at the repository root use them too.

func mustRead(t *testing.T, path string) string {
	t.Helper()
	return testutil.Read(t, path)
}

func compactText(text string) string {
	return testutil.Compact(text)
}

func docSection(t *testing.T, doc string, start string, end string) string {
	t.Helper()
	return testutil.Section(t, doc, start, end)
}

func compactDocSection(t *testing.T, doc string, start string, end string) string {
	t.Helper()
	return testutil.CompactSection(t, doc, start, end)
}

func assertContainsAll(t *testing.T, label string, text string, required ...string) {
	t.Helper()
	testutil.ContainsAll(t, label, text, required...)
}

func assertContainsNone(t *testing.T, label string, text string, forbidden ...string) {
	t.Helper()
	testutil.ContainsNone(t, label, text, forbidden...)
}

// Every script in scripts/ is started by name by a runbook or another
// script, so each top-level shell script must be an executable regular file,
// both in the checkout and in Git (mode 100755), and the mode a source
// archive keeps is the one the checkout has.
func TestEveryTopLevelShellScriptIsExecutable(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join(testPackageDir, "*.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("no scripts/*.sh found: the executable check would pass without looking at anything")
	}
	want := map[string]bool{}
	for _, path := range paths {
		name := filepath.Base(path)
		want[name] = true
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0o755 {
			t.Errorf("scripts/%s has mode %s, want a regular file with mode 0755", name, info.Mode())
		}
	}
	if _, err := os.Lstat(filepath.Join(executionSubstrateRepoRoot, ".git")); os.IsNotExist(err) {
		return
	} else if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", "ls-files", "-s", "--", "scripts")
	cmd.Dir = executionSubstrateRepoRoot
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("git ls-files scripts: %v", err)
	}
	checked := 0
	for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 4 || !strings.HasPrefix(fields[3], "scripts/") || strings.Count(fields[3], "/") != 1 || !strings.HasSuffix(fields[3], ".sh") {
			continue
		}
		name := strings.TrimPrefix(fields[3], "scripts/")
		if !want[name] {
			continue
		}
		checked++
		if fields[0] != "100755" {
			t.Errorf("scripts/%s is committed with mode %s, want 100755", name, fields[0])
		}
	}
	if checked != len(paths) {
		t.Errorf("git tracks %d of the %d scripts/*.sh files, want all of them", checked, len(paths))
	}
}

func standInLoopIsBounded(block string) bool {
	for _, token := range []string{
		"deadline", "time.monotonic", "time.time", "SECONDS", "alarm(",
		"break", "return", "raise", "exit", "_exit", " -lt ", " -le ", " -gt ", " -ge ",
	} {
		if strings.Contains(block, token) {
			return true
		}
	}
	return false
}

// standInLoopFault reports an endless loop in a stand-in program: a shell
// loop over true or :, a shell loop that waits for a file, a Python while
// True, or a Python loop that waits for a path to appear or disappear,
// without a limit or another end in its body.
func standInLoopFault(text string) string {
	lines := strings.Split(text, "\n")
	trimmed := func(line string) string { return strings.TrimSpace(line) }
	comment := func(line string) bool {
		s := trimmed(line)
		return strings.HasPrefix(s, "#") || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "*")
	}
	for i, line := range lines {
		if comment(line) {
			continue
		}
		s := trimmed(line)
		// Shell loops and Python loops at the start of a line; a shell loop
		// can also sit after "(" or ";" in a one-line command.
		python := strings.HasPrefix(s, "while ")
		shell := strings.HasPrefix(s, "while ") || strings.Contains(s, "(while ") || strings.Contains(s, "; while ")
		if !python && !shell {
			continue
		}
		fault := ""
		switch {
		case shell && (strings.Contains(s, "while true") || strings.Contains(s, "while :")):
			fault = "shell loop without a limit"
		case shell && strings.Contains(s, "while") &&
			(strings.Contains(s, "! -e ") || strings.Contains(s, "! -s ") || strings.Contains(s, "! -f ")):
			fault = "shell wait for a file without a limit"
		case python && (strings.Contains(s, "while True:") || strings.Contains(s, "while 1:")):
			fault = "Python loop without a limit"
		case python && strings.Contains(s, "while ") &&
			(strings.Contains(s, "os.path.exists(") || strings.Contains(s, "os.path.lexists(") || strings.Contains(s, ".exists()")):
			fault = "Python wait for a file without a limit"
		}
		if fault == "" {
			continue
		}
		block := line
		if python {
			indent := len(line) - len(strings.TrimLeft(line, " \t"))
			for j := i + 1; j < len(lines); j++ {
				next := lines[j]
				if trimmed(next) == "" {
					continue
				}
				nextIndent := len(next) - len(strings.TrimLeft(next, " \t"))
				if nextIndent <= indent {
					break
				}
				block += "\n" + next
			}
		} else {
			if !strings.Contains(s, "done") {
				for j := i + 1; j < len(lines); j++ {
					block += "\n" + lines[j]
					if strings.Contains(trimmed(lines[j]), "done") {
						break
					}
				}
			}
		}
		if !standInLoopIsBounded(block) {
			return fmt.Sprintf("%s at line %d", fault, i+1)
		}
	}
	return ""
}

// TestStandInLoopsHaveALimit reads every string expression in the scripts
// test files and refuses a stand-in loop with no limit. The shapes are the
// ones this package's stand-ins had; the repaired forms are the ones the
// stand-ins use now. It cannot read a blocking open or read (for example of a
// named pipe), a sleep's duration, or a wait outside these loop forms; those
// stand-ins are bounded by hand and listed in the report.
func TestStandInLoopsHaveALimit(t *testing.T) {
	scripts, unresolved := remoteAlphaESStatusFixtureScripts(t)
	scanned, sawLoop := 0, 0
	for _, script := range append(scripts, unresolved...) {
		if script.file == "helpers_test.go" {
			continue
		}
		scanned++
		if strings.Contains(script.text, "\nwhile ") {
			sawLoop++
		}
		if fault := standInLoopFault(script.text); fault != "" {
			t.Errorf("%s: %s", script, fault)
		}
	}
	if scanned == 0 || sawLoop == 0 {
		t.Fatalf("read %d scripts test string expressions and saw %d loops", scanned, sawLoop)
	}

	for _, tc := range []struct {
		name, text, want string
	}{
		{"shell loop over true", "#!/bin/sh\nwhile true\ndo\n    sleep 1\ndone\n", "shell loop without a limit"},
		{"shell loop over colon", "#!/bin/sh\nwhile :; do sleep 1; done\n", "shell loop without a limit"},
		{"shell wait for a file", "#!/bin/sh\nwhile [ ! -e release ]; do sleep 0.05; done\n", "shell wait for a file without a limit"},
		{"shell wait for a file with doubled brackets", "#!/bin/bash\nwhile [[ ! -e release ]]\ndo\n    sleep 0.01\ndone\n", "shell wait for a file without a limit"},
		{"shell wait for a non-empty file", "#!/bin/sh\nwhile [ ! -s pidfile ]\ndo\n    sleep 0.01\ndone\n", "shell wait for a file without a limit"},
		{"Python loop over True", "import time\nwhile True:\n    time.sleep(1)\n", "Python loop without a limit"},
		{"Python wait for a path to appear", "import os, time\nwhile not os.path.exists(release):\n    time.sleep(0.02)\n", "Python wait for a file without a limit"},
		{"Python wait for a release or a path", "import os, time\nwhile not release or not os.path.exists(release):\n    time.sleep(0.02)\n", "Python wait for a file without a limit"},
		{"Python wait for a command argument path", "import os, time\nwhile not os.path.exists(sys.argv[3]):\n    time.sleep(0.01)\n", "Python wait for a file without a limit"},
		{"Python wait for a path to disappear", "import os, time\nwhile os.path.exists(hold):\n    time.sleep(0.05)\n", "Python wait for a file without a limit"},
		{"shell repaired loop", "#!/bin/sh\ni=0\nwhile [ \"$i\" -lt 1100 ]\ndo\n    sleep 0.1\n    i=$((i + 1))\ndone\nexit 1\n", ""},
		{"shell repaired wait", "#!/bin/sh\ndeadline=$(( $(date +%s) + 110 ))\nwhile [ ! -e release ] && [ \"$(date +%s)\" -lt \"$deadline\" ]; do sleep 0.05; done\nexit 1\n", ""},
		{"shell repaired wait with SECONDS", "#!/bin/bash\nstart=$SECONDS\nwhile [[ ! -e release ]] && (( SECONDS - start < 110 )); do sleep 0.05; done\nexit 1\n", ""},
		{"Python repaired loop", "import time\ndeadline = time.monotonic() + 110\nwhile time.monotonic() < deadline:\n    time.sleep(1)\nraise SystemExit(1)\n", ""},
		{"Python repaired wait", "import os, time\ndeadline = time.monotonic() + 110\nwhile not os.path.exists(release) and time.monotonic() < deadline:\n    time.sleep(0.02)\nif not os.path.exists(release):\n    raise SystemExit(1)\n", ""},
		{"Python loop that ends on a condition", "import os\nwhile True:\n    if os.path.exists(release):\n        break\n", ""},
		{"Python argument scan loop", "import sys\nwhile index < len(sys.argv):\n    index += 1\n", ""},
		{"shell input loop", "#!/bin/sh\nwhile IFS= read -r line; do echo \"$line\"; done\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := standInLoopFault(tc.text)
			if (tc.want == "") != (got == "") || (tc.want != "" && !strings.Contains(got, tc.want)) {
				t.Fatalf("loop fault = %q, want %q", got, tc.want)
			}
		})
	}
}
