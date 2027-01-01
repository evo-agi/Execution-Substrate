package scripts_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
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

func writeExecutable(t *testing.T, dir, name, content string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func readJSONFile(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var payload map[string]any
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatalf("unmarshal %s: %v", path, err)
	}
	return payload
}

func jsonMap(t *testing.T, value any) map[string]any {
	t.Helper()
	payload, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("expected map, got %T", value)
	}
	return payload
}

func jsonStringSlice(t *testing.T, value any) []string {
	t.Helper()
	values, ok := value.([]any)
	if !ok {
		t.Fatalf("expected []any, got %T", value)
	}
	result := make([]string, 0, len(values))
	for _, item := range values {
		text, ok := item.(string)
		if !ok {
			t.Fatalf("expected string slice entry, got %T", item)
		}
		result = append(result, text)
	}
	return result
}

func envWithPath(fakeBin string, extra ...string) []string {
	values := map[string]string{}
	for _, entry := range os.Environ() {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		values[key] = value
	}
	values["PATH"] = fakeBin + string(os.PathListSeparator) + values["PATH"]
	for _, entry := range extra {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		values[key] = value
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	env := make([]string, 0, len(keys))
	for _, key := range keys {
		env = append(env, key+"="+values[key])
	}
	return env
}
