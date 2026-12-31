package scripts_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Gap 8 (David, 2026-12-06): CALLER_CERT and CALLER_KEY replace
// OPERATOR_CERT and OPERATOR_KEY in the client helpers, with no fallback to
// the old names and no message about them. The Remote Alpha box tools that
// read the operator's own certificate from
// /etc/execution-substrate/healthcheck.env keep OPERATOR_CERT; no client
// helper is one of them.

var retiredClientCredentialName = regexp.MustCompile(`\bOPERATOR_(?:CERT|KEY)\b`)

// datedHistoryEntry is the start of an entry of a runbook's History section.
var datedHistoryEntry = regexp.MustCompile(`^- \*\*\d{4}-\d{2}-\d{2}:\*\*`)

func TestClientHelpersReadOnlyTheCallerCredentialNames(t *testing.T) {
	t.Parallel()
	scripts := clientScriptsForMacOSBash(t)
	for rel := range macOSBashOnlyScripts {
		scripts = append(scripts, rel)
	}
	sort.Strings(scripts)
	for _, rel := range scripts {
		body, err := os.ReadFile(repoPath(rel))
		if err != nil {
			t.Fatal(err)
		}
		for number, line := range strings.Split(string(body), "\n") {
			if retiredClientCredentialName.MatchString(line) {
				t.Errorf("%s:%d names a retired client credential variable; the client helpers read CALLER_CERT and CALLER_KEY: %s", rel, number+1, strings.TrimSpace(line))
			}
		}
	}
}

// The documents may name the old variables only in a dated History entry
// that records their replacement, so a reader who still sets them finds out
// why the helpers ignore them.
func TestDocsNameTheRetiredClientCredentialOnlyInHistory(t *testing.T) {
	t.Parallel()
	docs := []string{repoPath("README.md")}
	for _, dir := range []string{".docs", ".runbooks"} {
		err := filepath.WalkDir(repoPath(dir), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !entry.IsDir() && strings.HasSuffix(path, ".md") {
				docs = append(docs, path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(docs) < 50 {
		t.Fatalf("found %d documents, want the repository's docs and runbooks", len(docs))
	}
	recorded := 0
	for _, path := range docs {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		rel, err := filepath.Rel(executionSubstrateRepoRoot, path)
		if err != nil {
			t.Fatal(err)
		}
		for number, line := range strings.Split(string(body), "\n") {
			if !retiredClientCredentialName.MatchString(line) {
				continue
			}
			if datedHistoryEntry.MatchString(line) && strings.Contains(line, "`CALLER_CERT` and `CALLER_KEY`, which replace `OPERATOR_CERT` and `OPERATOR_KEY`") {
				recorded++
				continue
			}
			t.Errorf("%s:%d names OPERATOR_CERT or OPERATOR_KEY outside a History entry that records their replacement by CALLER_CERT and CALLER_KEY: %s", filepath.ToSlash(rel), number+1, strings.TrimSpace(line))
		}
	}
	// The Bring-Up and Static Script runbooks record the replacement.
	if recorded != 2 {
		t.Errorf("found %d History entries that record the replacement, want 2 (Bring-Up and Static Script runbooks)", recorded)
	}
}

// The shapes the two matchers above claim to catch, and the neighbours they
// must leave alone.
func TestRetiredClientCredentialMatchersCatchTheirShapes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		line string
		want bool
	}{
		{`export OPERATOR_CERT="/abs/operator.pem"`, true},
		{`export OPERATOR_KEY="/abs/operator-key.pem"`, true},
		{`--cert "${OPERATOR_CERT}" --key "${OPERATOR_KEY:-}"`, true},
		{`echo $OPERATOR_CERT`, true},
		{"`OPERATOR_KEY`", true},
		{`values.get("OPERATOR_CERT", "")`, true},
		// Box tools' own names and other neighbours stay.
		{`REMOTE_ALPHA_OPERATOR_CERT_PATH=/etc/x`, false},
		{`OPERATOR_CERT_PATH = "/etc/x"`, false},
		{`MY_OPERATOR_KEY=1`, false},
		{`OPERATOR_CERTIFICATE=1`, false},
		{`CALLER_CERT and CALLER_KEY`, false},
	} {
		if got := retiredClientCredentialName.MatchString(tc.line); got != tc.want {
			t.Errorf("retired-name matcher on %q: %v, want %v", tc.line, got, tc.want)
		}
	}
	for _, tc := range []struct {
		line string
		want bool
	}{
		{"- **2026-12-11:** the helpers read", true},
		{"- **2026-12-11** the helpers read", false},
		{"  - **2026-12-11:** nested", false},
		{"Since 2026-12-11 the helpers read", false},
		{"- **26-12-11:** short year", false},
	} {
		if got := datedHistoryEntry.MatchString(tc.line); got != tc.want {
			t.Errorf("History entry matcher on %q: %v, want %v", tc.line, got, tc.want)
		}
	}
}
