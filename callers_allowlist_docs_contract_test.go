package executionsubstrate_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"testing/fstest"
)

// callersSectionHeading opens the one list, in configuration.md, of the
// callers each repo-owned config, script and runbook puts in the AGS and ES
// allowlists (authorization.allowed_spiffe_path_prefixes).
const callersSectionHeading = "## Callers the repository's configs allow\n"

// callersPointer is the sentence that the contracts docs carry, word for
// word, where they say which callers the repo's configs allow. It only
// points: it names no script and no caller, so the list's facts live in one
// place (check 02 of PR #159, N1).
const callersPointer = "`.docs/system_overview/configuration.md`, section \"Callers the repository's configs allow\", lists every repo-owned config, script and runbook that adds a caller to the AGS and ES allowlists, and the callers each adds"

// callersPointerPlaces says how often each doc carries callersPointer: once
// for each place that says which callers the default example configs allow.
var callersPointerPlaces = []struct {
	path  string
	count int
}{
	{".docs/execution_lifecycle/contracts.md", 1},
	{".docs/system_overview/contracts.md", 3},
}

// callersPointerLines are the other lines that say which callers the
// repo's configs allow and point to the list, each pinned whole.
var callersPointerLines = []struct{ path, line string }{
	{".docs/system_overview/boundaries.md", "- Bounded publish caller authorization through configured SPIFFE path-prefix allowlists; `configuration.md`, section \"Callers the repository's configs allow\", lists the callers each repo-owned config, script and runbook puts in them"},
	{configurationDocPath, "- the caller allowlist is deployment-configured rather than hard-coded in AGS; section \"Callers the repository's configs allow\" below lists the callers each repo-owned config, script and runbook puts in it"},
	{configurationDocPath, "- the caller allowlist is deployment-configured rather than hard-coded in ES; section \"Callers the repository's configs allow\" above lists the callers each repo-owned config, script and runbook puts in it"},
	{configurationDocPath, "  - the default example configs (`.examples/config/ags.json` and `es.json`) and the bring-up configs copied from them keep `authorization.allowed_spiffe_path_prefixes=[\"operator/local\"]` for AGS and ES, even though caller authorization is now deployment-configured rather than hard-coded in those services; section \"Callers the repository's configs allow\" above lists the configs, scripts and runbooks that add callers"},
}

// callersDefaultExamples are the default example configs: the list's
// ["operator/local"] bullet names them so.
var callersDefaultExamples = []string{".examples/config/ags.json", ".examples/config/es.json"}

// callersDefaultClaims are the places outside the list that say the default
// example configs allow only operator/local, each pinned whole. The check
// refuses a default example config that allows another caller, so a change
// there also brings these places back to a reader.
var callersDefaultClaims = []struct{ path, text string }{
	{".docs/execution_lifecycle/contracts.md", "- The default example configs keep that allowlist operator-only:\n  - `spiffe://execution.internal/operator/local`\n"},
	{".docs/system_overview/contracts.md", "- The default example configs keep that AGS caller allowlist operator-only:\n  - `spiffe://execution.internal/operator/local`\n"},
	{".docs/system_overview/contracts.md", "  - the default example configs still keep those allowlists operator-only:\n    - `spiffe://execution.internal/operator/local`\n"},
	{".docs/system_overview/contracts.md", "- The default example configs keep that ES caller allowlist operator-only:\n  - `spiffe://execution.internal/operator/local`\n"},
	{configurationDocPath, "  - the default example configs (`.examples/config/ags.json` and `es.json`) and the bring-up configs copied from them keep `authorization.allowed_spiffe_path_prefixes=[\"operator/local\"]` for AGS and ES"},
	{".runbooks/system/Governed Execution ES System Bring-Up.md", "The default AGS and ES example configs (`.examples/config/ags.json` and `es.json`) keep `authorization.allowed_spiffe_path_prefixes=[\"operator/local\"]`"},
}

// callersScriptDefaults are the lines of the scripts that decide which
// callers a supported-local setup or proof allows, each with the bullet of
// the list (its allowlist, as written there) that must name the script and
// the words that bullet must say about it. A change to one of these lines
// fails the test until the list says what the new line does.
var callersScriptDefaults = []struct {
	path, line, bullet, says string
}{
	{"scripts/72_supported_local_setup.sh", `ALLOW_CONTROL_PLANE_CALLER="${SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE:-0}"`, `["operator/local"]`, "`scripts/72_supported_local_setup.sh setup`\n    writes when `SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE` is unset or `0`"},
	{"scripts/72_supported_local_setup.sh", `allow_control_plane = os.environ.get("SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE", "0").strip().lower() in {"1", "true", "yes"}`, `["operator/local"]`, "`scripts/72_supported_local_setup.sh setup`\n    writes when `SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE` is unset or `0`"},
	{"scripts/72_supported_local_setup.sh", `operator_and_maybe_control_plane = ["operator/local"]`, `["operator/local"]`, "`scripts/72_supported_local_setup.sh setup`"},
	{"scripts/72_supported_local_setup.sh", `    operator_and_maybe_control_plane.append("service/control-plane")`, `["operator/local", "service/control-plane"]`, "`scripts/72_supported_local_setup.sh setup` writes with\n    `SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE=1`"},
	{"scripts/72_supported_local_setup.sh", `        for prefix in operator_and_maybe_control_plane`, `["operator/local", "service/control-plane"]`, "With `1` the setup also writes\n    the ES workload grants for `service/control-plane`"},
	{"scripts/72_supported_local_setup.sh", `    prefixes = json.load(handle)["authorization"]["allowed_spiffe_path_prefixes"]`, `["operator/local", "service/control-plane"]`, "puts that caller in\n    the rules of the owner policy it signs"},
	{"scripts/72_supported_local_setup.sh", `    make_leaf_certificate "${PROOF_DIR}/tls" "${PROOF_DIR}/tls/runtime-ca.pem" "${PROOF_DIR}/tls/runtime-ca-key.pem" "control-plane-client" "client.control-plane" "DNS:client.control-plane,URI:spiffe://execution.internal/service/control-plane"`, `["operator/local", "service/control-plane"]`, "makes that caller's client certificate"},
	{"scripts/73_supported_local_proof.sh", `    "SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE=${SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE:-1}"`, `["operator/local", "service/control-plane"]`, "`scripts/73_supported_local_proof.sh` runs: it hands the setup\n    `SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE=1` when that variable is unset or\n    empty, and passes your value on otherwise"},
	{"scripts/internal/remote_alpha_upgrade_ags.py", `ALLOWLIST_MOVES = {"operator": "operator/local"}`, "", "the AGS upgrade\nchanges only a single-segment `operator` entry, which it turns into\n`operator/local`"},
}

// callersDecidingNames are the names whose lines decide which callers a
// supported-local setup or proof allows: the config key that holds the
// allowlist and the key above it, the setup's two variables and the
// environment variable. Every line of the scripts in callersDecidingLines
// that holds one of them must be one of that script's lines there, as often
// as listed, so a new or changed line that names one of them fails until the
// list in configuration.md says what it does. A line that adds a caller
// without naming any of them, such as a key built from parts or keys copied
// from another config by a filter, is not caught.
var callersDecidingNames = []string{"authorization", "allowed_spiffe_path_prefixes", "operator_and_maybe_control_plane", "allow_control_plane", "ALLOW_CONTROL_PLANE_CALLER", "SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE"}

var callersDecidingLines = map[string]map[string]int{
	"scripts/72_supported_local_setup.sh": {
		`ALLOW_CONTROL_PLANE_CALLER="${SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE:-0}"`:                                                   1,
		`  SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE=1`:                                                                                  1, // the usage text
		`allow_control_plane = os.environ.get("SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE", "0").strip().lower() in {"1", "true", "yes"}`: 1,
		`operator_and_maybe_control_plane = ["operator/local"]`:                                                                    1,
		`if allow_control_plane:`: 1,
		`    operator_and_maybe_control_plane.append("service/control-plane")`:                                                           1,
		`    "authorization": {"allowed_spiffe_path_prefixes": ["service/execution", "service/artifact-governance", "operator/local"]},`: 1, // ARS's own allowlist
		`    "authorization": {"allowed_spiffe_path_prefixes": operator_and_maybe_control_plane},`:                                       2, // AGS and ES
		`    prefixes = json.load(handle)["authorization"]["allowed_spiffe_path_prefixes"]`:                                              1, // the callers of ES's config, for the owner policy's rules
		`        for prefix in operator_and_maybe_control_plane`:                                                                         1,
		`  if [[ "${ALLOW_CONTROL_PLANE_CALLER}" == "1" ]]; then`:                                                                        2, // env file, certificate
	},
	"scripts/73_supported_local_proof.sh": {
		`    "SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE=${SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE:-1}"`: 1,
	},
}

// callersDecidingLineProblems checks every line of the scripts that names one
// of callersDecidingNames against callersDecidingLines.
func callersDecidingLineProblems(scripts map[string]string) []string {
	var problems []string
	var paths []string
	for path := range callersDecidingLines {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		want := callersDecidingLines[path]
		got := map[string]int{}
		for _, line := range strings.Split(scripts[path], "\n") {
			for _, name := range callersDecidingNames {
				if strings.Contains(line, name) {
					got[line]++
					break
				}
			}
		}
		var lines []string
		for line := range got {
			lines = append(lines, line)
		}
		for line := range want {
			if _, ok := got[line]; !ok {
				lines = append(lines, line)
			}
		}
		sort.Strings(lines)
		for _, line := range lines {
			if got[line] != want[line] {
				problems = append(problems, fmt.Sprintf("%s: the line %q, which decides which callers it allows, is there %d times, want %d; say in %s, section %q, what the script does now", path, line, got[line], want[line], configurationDocPath, strings.TrimSpace(strings.TrimPrefix(callersSectionHeading, "## "))))
			}
		}
	}
	return problems
}

// callersAllowlistMentions are the files outside tests and test data, under
// scripts/, .examples/ and .runbooks/, that name allowed_spiffe_path_prefixes,
// with how often each does and why the list in configuration.md covers it.
// The AGS and ES example configs are not here: the list names each of them
// under its allowlist. A new file, or a new
// mention in one of these, fails the test until someone has checked whether
// it adds a caller and, if it does, put it in the list.
var callersAllowlistMentions = map[string]struct {
	count int
	why   string
}{
	"scripts/72_supported_local_setup.sh":                                    {4, "listed: the supported-local setup, which also reads ES's allowlist back for the rules it signs"},
	"scripts/internal/client_failures.sh":                                    {1, "an error message that names the setting"},
	"scripts/internal/remote_alpha_upgrade_ags.py":                           {5, "listed: moves `operator` to `operator/local` (ALLOWLIST_MOVES)"},
	"scripts/internal/remote_alpha_upgrade_es.py":                            {5, "listed: reads the allowlist for today's workload grants and checks its keys; writes no entry"},
	"scripts/internal/remote_alpha_user_identity.py":                         {4, "listed: adds and removes one user/<name>"},
	".examples/config/ars.json":                                              {1, "ARS's own allowlist, of the callers of ARS, which the list does not cover"},
	".runbooks/system/Governed Execution ES Remote Alpha User Identity.md":   {1, "listed: \"Revoke by hand\" takes a user/<name> out of both allowlists"},
	".runbooks/system/Governed Execution ES System Bring-Up.md":              {2, "says the default configs keep operator/local (callersDefaultClaims), and a failure row that names the setting; adds no caller"},
	".runbooks/system/Governed Execution ES Revoke An Artifact Or Signer.md": {5, "step 8 removes the entries that let one caller publish; adds no caller"},
}

// callersSection returns the list's bullets: each top-level bullet's
// allowlist, as its first backticked text writes it, with the bullet's text
// and its sub-bullets.
func callersSection(doc string) (map[string]string, string, error) {
	if strings.Count(doc, callersSectionHeading) != 1 {
		return nil, "", fmt.Errorf("want one %q", strings.TrimSpace(callersSectionHeading))
	}
	section := doc[strings.Index(doc, callersSectionHeading)+len(callersSectionHeading):]
	if end := strings.Index(section, "\n## "); end >= 0 {
		section = section[:end+1]
	}
	bullets := map[string]string{}
	key := ""
	for _, line := range strings.Split(section, "\n") {
		switch {
		case strings.HasPrefix(line, "- `"):
			end := strings.Index(line[3:], "`")
			if end < 0 {
				return nil, "", fmt.Errorf("bullet %q has no closing backtick", line)
			}
			key = line[3 : 3+end]
			if _, dup := bullets[key]; dup {
				return nil, "", fmt.Errorf("two bullets for %s", key)
			}
			bullets[key] = line + "\n"
		case strings.HasPrefix(line, "- "):
			return nil, "", fmt.Errorf("bullet %q does not start with its allowlist in backticks", line)
		case strings.HasPrefix(line, "  ") && key != "":
			bullets[key] += line + "\n"
		default:
			key = ""
		}
	}
	return bullets, section, nil
}

// exampleAllowlist writes an example config's AGS or ES allowlist the way
// the list's bullets do: ["a", "b"].
func exampleAllowlist(raw []byte) (string, error) {
	var config struct {
		Authorization struct {
			AllowedSPIFFEPathPrefixes []string `json:"allowed_spiffe_path_prefixes"`
		} `json:"authorization"`
	}
	if err := json.Unmarshal(raw, &config); err != nil {
		return "", err
	}
	if len(config.Authorization.AllowedSPIFFEPathPrefixes) == 0 {
		return "", fmt.Errorf("no authorization.allowed_spiffe_path_prefixes")
	}
	quoted := make([]string, 0, len(config.Authorization.AllowedSPIFFEPathPrefixes))
	for _, prefix := range config.Authorization.AllowedSPIFFEPathPrefixes {
		quoted = append(quoted, fmt.Sprintf("%q", prefix))
	}
	return "[" + strings.Join(quoted, ", ") + "]", nil
}

// callersListProblems checks the list in configuration.md against the AGS
// and ES example configs (path to content) and the scripts (path to
// content).
func callersListProblems(doc string, examples, scripts map[string]string) []string {
	bullets, section, err := callersSection(doc)
	if err != nil {
		return []string{configurationDocPath + ": " + err.Error()}
	}
	var problems []string
	var paths []string
	for path := range examples {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		allowlist, err := exampleAllowlist([]byte(examples[path]))
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", path, err))
			continue
		}
		if n := strings.Count(section, "`"+path+"`"); n != 1 {
			problems = append(problems, fmt.Sprintf("%s: the callers list names %s %d times, want once, under %s", configurationDocPath, path, n, allowlist))
			continue
		}
		bullet, ok := bullets[allowlist]
		if !ok {
			problems = append(problems, fmt.Sprintf("%s: %s allows %s, and the callers list has no bullet for that allowlist", configurationDocPath, path, allowlist))
			continue
		}
		if !strings.Contains(bullet, "`"+path+"`") {
			problems = append(problems, fmt.Sprintf("%s: the callers list names %s under another allowlist; it allows %s", configurationDocPath, path, allowlist))
		}
	}
	for _, path := range callersDefaultExamples {
		text, ok := examples[path]
		if !ok {
			problems = append(problems, fmt.Sprintf("%s: no such default example config", path))
			continue
		}
		if allowlist, err := exampleAllowlist([]byte(text)); err == nil && allowlist != `["operator/local"]` {
			problems = append(problems, fmt.Sprintf("%s allows %s, but %d places say the default example configs allow only operator/local (callersDefaultClaims): change them and the list", path, allowlist, len(callersDefaultClaims)))
		}
	}
	for _, named := range strings.Split(section, "`")[1:] {
		if isCallersExampleConfig(named) {
			if _, ok := examples[named]; !ok {
				problems = append(problems, fmt.Sprintf("%s: the callers list names %s, which is no AGS or ES example config", configurationDocPath, named))
			}
		}
	}
	// A script is named only under the bullets its lines decide, as each
	// example config is named only under its own: naming it under another
	// bullet too would say that it also keeps or adds other callers.
	scriptBullets := map[string]map[string]bool{}
	for _, want := range callersScriptDefaults {
		if want.bullet != "" {
			if scriptBullets[want.path] == nil {
				scriptBullets[want.path] = map[string]bool{}
			}
			scriptBullets[want.path][want.bullet] = true
		}
	}
	var keys []string
	for key := range bullets {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var scriptPaths []string
	for path := range scriptBullets {
		scriptPaths = append(scriptPaths, path)
	}
	sort.Strings(scriptPaths)
	for _, path := range scriptPaths {
		for _, key := range keys {
			if strings.Contains(bullets[key], "`"+path) && !scriptBullets[path][key] {
				problems = append(problems, fmt.Sprintf("%s: the callers list names %s under %s, which none of its deciding lines writes", configurationDocPath, path, key))
			}
		}
	}
	for _, want := range callersScriptDefaults {
		lines := 0
		for _, line := range strings.Split(scripts[want.path], "\n") {
			if line == want.line {
				lines++
			}
		}
		if lines != 1 {
			problems = append(problems, fmt.Sprintf("%s: want the line %q once, found it %d times; say in %s, section %q, what the script does now", want.path, want.line, lines, configurationDocPath, strings.TrimSpace(strings.TrimPrefix(callersSectionHeading, "## "))))
			continue
		}
		where := section
		if want.bullet != "" {
			where = bullets[want.bullet]
		}
		if !strings.Contains(where, want.says) {
			problems = append(problems, fmt.Sprintf("%s: the callers list does not say, under %q, %q, which %s does", configurationDocPath, want.bullet, want.says, want.path))
		}
	}
	return append(problems, callersDecidingLineProblems(scripts)...)
}

// isCallersExampleConfig reports whether path, anywhere under .examples/,
// is an AGS or ES example config: the list names each of them.
func isCallersExampleConfig(file string) bool {
	name := path.Base(file)
	return strings.HasPrefix(file, ".examples/") && strings.HasSuffix(name, ".json") && (strings.HasPrefix(name, "ags") || strings.HasPrefix(name, "es"))
}

// callersExampleConfigs reads every AGS and ES example config under
// .examples/ in fsys.
func callersExampleConfigs(fsys fs.FS) (map[string]string, error) {
	examples := map[string]string{}
	err := fs.WalkDir(fsys, ".examples", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !isCallersExampleConfig(path) {
			return err
		}
		body, err := fs.ReadFile(fsys, path)
		examples[path] = string(body)
		return err
	})
	return examples, err
}

// callersAllowlistMentionCounts counts, in each path in files under scripts/,
// .examples/ or .runbooks/, the mentions of allowed_spiffe_path_prefixes,
// reading each file from fsys. Listed files missing from fsys (such as a
// tracked file deleted on disk), tests, test data and the AGS and ES example
// configs, which the list names, are left out.
func callersAllowlistMentionCounts(fsys fs.FS, files []string) (map[string]int, error) {
	found := map[string]int{}
	for _, file := range files {
		if !strings.HasPrefix(file, "scripts/") && !strings.HasPrefix(file, ".examples/") && !strings.HasPrefix(file, ".runbooks/") {
			continue
		}
		name := path.Base(file)
		if isTestData(file) || strings.HasSuffix(name, "_test.go") || strings.HasPrefix(name, "test_") || isCallersExampleConfig(file) {
			continue
		}
		body, err := fs.ReadFile(fsys, file)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, err
		}
		if n := strings.Count(string(body), "allowed_spiffe_path_prefixes"); n > 0 {
			found[file] = n
		}
	}
	return found, nil
}

// TestCallersReadersFindEveryExampleConfigAndMention runs the two readers
// on a small tree in memory: callersExampleConfigs walks .examples/, while
// callersAllowlistMentionCounts reads only the paths in the list it is
// given. An example config outside .examples/config/, a script under
// .examples/ and a runbook count; tests, test data, unlisted files, missing
// listed files and the AGS and ES example configs do not.
func TestCallersReadersFindEveryExampleConfigAndMention(t *testing.T) {
	key := `{"authorization": {"allowed_spiffe_path_prefixes": ["operator/local"]}}`
	// Built from parts, so TestRunbookPathMentionsExist does not read it as
	// a runbook that must exist.
	runbook := ".runbooks/system/" + "a.md"
	fsys := fstest.MapFS{
		".examples/config/es.json":       {Data: []byte(key)},
		".examples/other/ags.extra.json": {Data: []byte(key)},
		".examples/config/ars.json":      {Data: []byte(key)},
		".examples/control/run.sh":       {Data: []byte("jq .authorization.allowed_spiffe_path_prefixes\n")},
		".examples/config/notes.md":      {Data: []byte("no key here\n")},
		runbook:                          {Data: []byte("add it to allowed_spiffe_path_prefixes and allowed_spiffe_path_prefixes\n")},
		"scripts/x.sh":                   {Data: []byte("allowed_spiffe_path_prefixes\n")},
		"scripts/unlisted.sh":            {Data: []byte("allowed_spiffe_path_prefixes\n")},
		"scripts/x_test.go":              {Data: []byte("allowed_spiffe_path_prefixes\n")},
		"scripts/test_x.py":              {Data: []byte("allowed_spiffe_path_prefixes\n")},
		"scripts/testdata/x.json":        {Data: []byte(key)},
		"scripts/testdata/sub/y.json":    {Data: []byte(key)},
		"scripts_extra/x.sh":             {Data: []byte("allowed_spiffe_path_prefixes\n")},
		"docs/es.json":                   {Data: []byte(key)},
	}
	examples, err := callersExampleConfigs(fsys)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for path := range examples {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	if got, want := strings.Join(paths, " "), ".examples/config/es.json .examples/other/ags.extra.json"; got != want {
		t.Errorf("example configs %q, want %q", got, want)
	}
	var listed []string
	for name := range fsys {
		if name != "scripts/unlisted.sh" {
			listed = append(listed, name)
		}
	}
	listed = append(listed, "scripts/deleted.sh")
	sort.Strings(listed)
	found, err := callersAllowlistMentionCounts(fsys, listed)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := fmt.Sprint(found), "map[.examples/config/ars.json:1 .examples/control/run.sh:1 "+runbook+":2 scripts/x.sh:1]"; got != want {
		t.Errorf("mentions %s, want %s", got, want)
	}
}

// TestCallersAllowlistMentionCountsReadsRepositoryFiles checks that
// callersAllowlistMentionCounts paired with repositoryFilesIn reads only
// tracked files in a Git checkout (ignoring untracked, gitignored and
// deleted-on-disk tracked files), still works in a source tree without .git
// while skipping generated byproducts, and returns read errors other than a
// missing file.
func TestCallersAllowlistMentionCountsReadsRepositoryFiles(t *testing.T) {
	// Built from parts, so TestRunbookPathMentionsExist does not read it as
	// a runbook that must exist.
	runbook := ".runbooks/system/" + "a.md"
	writeFiles := func(t *testing.T, root string, files map[string]string) {
		t.Helper()
		for name, content := range files {
			full := filepath.Join(root, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	git := func(t *testing.T, root string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, output)
		}
	}

	t.Run("git checkout reads only tracked files", func(t *testing.T) {
		root := t.TempDir()
		writeFiles(t, root, map[string]string{
			".gitignore":                         "__pycache__/\n*.pyc\nignored.sh\n",
			"scripts/tracked.sh":                 "allowed_spiffe_path_prefixes\n",
			"scripts/deleted.sh":                 "allowed_spiffe_path_prefixes\n",
			"scripts/untracked.sh":               "allowed_spiffe_path_prefixes\n",
			"scripts/ignored.sh":                 "allowed_spiffe_path_prefixes\n",
			"scripts/internal/__pycache__/x.pyc": "allowed_spiffe_path_prefixes\n",
			".examples/control/run.sh":           "allowed_spiffe_path_prefixes\n",
			runbook:                              "allowed_spiffe_path_prefixes\n",
		})
		git(t, root, "init", "-q")
		git(t, root, "add", ".gitignore", "scripts/tracked.sh", "scripts/deleted.sh", ".examples/control/run.sh", runbook)
		if err := os.Remove(filepath.Join(root, "scripts", "deleted.sh")); err != nil {
			t.Fatal(err)
		}
		files, tracked, err := repositoryFilesIn(root)
		if err != nil {
			t.Fatal(err)
		}
		if !tracked {
			t.Fatal("repositoryFilesIn reported tracked=false in a Git checkout")
		}
		if !slices.Contains(files, "scripts/deleted.sh") {
			t.Fatalf("expected git ls-files to still list deleted tracked file scripts/deleted.sh; got %v", files)
		}
		found, err := callersAllowlistMentionCounts(os.DirFS(root), files)
		if err != nil {
			t.Fatal(err)
		}
		want := "map[.examples/control/run.sh:1 " + runbook + ":1 scripts/tracked.sh:1]"
		if got := fmt.Sprint(found); got != want {
			t.Fatalf("mentions = %s, want %s", got, want)
		}
	})

	t.Run("source tree without .git skips generated byproducts", func(t *testing.T) {
		root := t.TempDir()
		writeFiles(t, root, map[string]string{
			"scripts/tracked.sh":                 "allowed_spiffe_path_prefixes\n",
			"scripts/internal/__pycache__/x.pyc": "allowed_spiffe_path_prefixes\n",
			".examples/control/run.sh":           "allowed_spiffe_path_prefixes\n",
			runbook:                              "allowed_spiffe_path_prefixes\n",
		})
		files, tracked, err := repositoryFilesIn(root)
		if err != nil {
			t.Fatal(err)
		}
		if tracked {
			t.Fatal("repositoryFilesIn reported tracked=true without .git")
		}
		found, err := callersAllowlistMentionCounts(os.DirFS(root), files)
		if err != nil {
			t.Fatal(err)
		}
		want := "map[.examples/control/run.sh:1 " + runbook + ":1 scripts/tracked.sh:1]"
		if got := fmt.Sprint(found); got != want {
			t.Fatalf("mentions = %s, want %s", got, want)
		}
	})

	t.Run("read errors other than missing file fail", func(t *testing.T) {
		fsys := fstest.MapFS{
			"scripts/as_dir": {Mode: fs.ModeDir},
		}
		if _, err := callersAllowlistMentionCounts(fsys, []string{"scripts/as_dir"}); err == nil {
			t.Fatal("expected a read error for a directory in files, got nil")
		}
	})
}

func readCallersInputs(t *testing.T) (string, map[string]string, map[string]string) {
	t.Helper()
	examples, err := callersExampleConfigs(os.DirFS("."))
	if err != nil {
		t.Fatal(err)
	}
	if len(examples) == 0 {
		t.Fatal("no AGS or ES example configs found")
	}
	scripts := map[string]string{}
	for _, want := range callersScriptDefaults {
		scripts[want.path] = mustRead(t, want.path)
	}
	for path := range callersDecidingLines {
		scripts[path] = mustRead(t, path)
	}
	return mustRead(t, configurationDocPath), examples, scripts
}

func TestCallersListNamesEveryExampleConfigAndScriptDefault(t *testing.T) {
	doc, examples, scripts := readCallersInputs(t)
	for _, problem := range callersListProblems(doc, examples, scripts) {
		t.Error(problem)
	}
}

// TestCallersListCheckRefusesEachDrift changes one config, script line or
// bullet at a time and wants the check to refuse each change.
func TestCallersListCheckRefusesEachDrift(t *testing.T) {
	doc, examples, scripts := readCallersInputs(t)
	if problems := callersListProblems(doc, examples, scripts); len(problems) != 0 {
		t.Fatalf("the repository does not pass the check: %v", problems)
	}
	replaced := func(text, old, new string) string {
		if strings.Count(text, old) != 1 {
			t.Fatalf("want %q once", old)
		}
		return strings.Replace(text, old, new, 1)
	}
	withExample := func(path, content string) map[string]string {
		changed := map[string]string{}
		for p, text := range examples {
			changed[p] = text
		}
		changed[path] = content
		return changed
	}
	withScript := func(path, old, new string) map[string]string {
		changed := map[string]string{}
		for p, text := range scripts {
			changed[p] = text
		}
		changed[path] = replaced(changed[path], old, new)
		return changed
	}
	const widened = `"allowed_spiffe_path_prefixes": ["operator/local", "service/control-plane"]`
	esExample := examples[".examples/config/es.json"]
	esWidened := strings.Replace(esExample, `"operator/local"`, `"operator/local", "service/control-plane"`, 1)
	for _, test := range []struct {
		name     string
		doc      string
		examples map[string]string
		scripts  map[string]string
		want     string
	}{
		{"a default example config gains the Control Plane caller", doc, withExample(".examples/config/es.json", esWidened), scripts, "names .examples/config/es.json under another allowlist"},
		{"a default example config gains a caller, the list follows, the default claims do not", replaced(replaced(doc, "`.examples/config/ags.json` and\n    `.examples/config/es.json`, and the bring-up", "`.examples/config/ags.json`, and the bring-up"), "    `.examples/config/es.operator_and_control_plane.json`, which\n", "    `.examples/config/es.operator_and_control_plane.json` and\n    `.examples/config/es.json`, which\n"), withExample(".examples/config/es.json", esWidened), scripts, "say the default example configs allow only operator/local"},
		{"a new example config the list does not name", doc, withExample(".examples/config/es.user_demo.json", `{"authorization": {`+widened+`}}`), scripts, "names .examples/config/es.user_demo.json 0 times"},
		{"an example config with an allowlist no bullet holds", doc, withExample(".examples/config/ags.json", `{"authorization": {"allowed_spiffe_path_prefixes": ["operator/local", "user/alice"]}}`), scripts, "has no bullet for that allowlist"},
		{"the list names an example config that does not exist", replaced(doc, "  - the default example configs `.examples/config/ags.json` and", "  - the default example configs `.examples/config/ags.json`, `.examples/config/es.gone.json` and"), examples, scripts, "es.gone.json, which is no AGS or ES example config"},
		{"the list names an example config twice", replaced(doc, "  - the default example configs `.examples/config/ags.json` and", "  - the default example configs `.examples/config/ags.json`, `.examples/config/es.json` and"), examples, scripts, "names .examples/config/es.json 2 times"},
		{"the list moves the Control Plane configs to the operator bullet", replaced(replaced(doc, "  - the Control Plane example configs\n    `.examples/config/ags.operator_and_control_plane.json` and\n    `.examples/config/es.operator_and_control_plane.json`, which\n", "  - the Control Plane example configs, which\n"), "    from them;\n", "    from them, and `.examples/config/ags.operator_and_control_plane.json` and `.examples/config/es.operator_and_control_plane.json`;\n"), examples, scripts, "under another allowlist"},
		{"the proof's default turns to 0", doc, examples, withScript("scripts/73_supported_local_proof.sh", "${SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE:-1}", "${SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE:-0}"), "scripts/73_supported_local_proof.sh: want the line"},
		{"the proof passes the variable twice", doc, examples, withScript("scripts/73_supported_local_proof.sh", "    \"SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE=${SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE:-1}\"\n", "    \"SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE=${SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE:-1}\"\n    \"SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE=${SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE:-1}\"\n"), "found it 2 times"},
		{"the two bullets swap their allowlists", replaced(replaced(replaced(doc, "- `[\"operator/local\"]`, the operator alone:", "- `SWAP`, the operator alone:"), "- `[\"operator/local\", \"service/control-plane\"]`, the operator and the Control", "- `[\"operator/local\"]`, the operator and the Control"), "- `SWAP`, the operator alone:", "- `[\"operator/local\", \"service/control-plane\"]`, the operator alone:"), examples, scripts, "does not say, under"},
		{"the setup's default turns to 1", doc, examples, withScript("scripts/72_supported_local_setup.sh", `"${SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE:-0}"`, `"${SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE:-1}"`), "scripts/72_supported_local_setup.sh: want the line"},
		{"the setup's Python default turns to 1", doc, examples, withScript("scripts/72_supported_local_setup.sh", `os.environ.get("SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE", "0")`, `os.environ.get("SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE", "1")`), "scripts/72_supported_local_setup.sh: want the line"},
		{"the setup adds a caller by default", doc, examples, withScript("scripts/72_supported_local_setup.sh", `operator_and_maybe_control_plane = ["operator/local"]`, `operator_and_maybe_control_plane = ["operator/local", "user/demo"]`), "scripts/72_supported_local_setup.sh: want the line"},
		{"the AGS upgrade moves another entry", doc, examples, withScript("scripts/internal/remote_alpha_upgrade_ags.py", `ALLOWLIST_MOVES = {"operator": "operator/local"}`, `ALLOWLIST_MOVES = {"operator": "operator/local", "service": "service/control-plane"}`), "remote_alpha_upgrade_ags.py: want the line"},
		{"the list stops saying the proof adds the Control Plane caller", replaced(doc, "`scripts/73_supported_local_proof.sh` runs: it hands the setup\n    `SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE=1` when that variable is unset or\n    empty, and passes your value on otherwise", "`scripts/73_supported_local_proof.sh` runs with\n    `SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE=1`"), examples, scripts, "which scripts/73_supported_local_proof.sh does"},
		{"the list says the setup's default allows the Control Plane caller", replaced(doc, "writes when `SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE` is unset or `0`", "writes when `SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE` is `0`"), examples, scripts, "which scripts/72_supported_local_setup.sh does"},
		{"a script's line moved into a paragraph after the list's bullet", replaced(doc, "    from them;\n  - the AGS and ES configs that `scripts/72_supported_local_setup.sh setup`\n    writes when `SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE` is unset or `0`.\n", "    from them.\n\nAlso:\n  the AGS and ES configs that `scripts/72_supported_local_setup.sh setup`\n    writes when `SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE` is unset or `0`.\n\n"), examples, scripts, "which scripts/72_supported_local_setup.sh does"},
		{"two bullets for one allowlist", replaced(doc, "- `user/<name>`, one entry more on the Remote Alpha box", "- `[\"operator/local\"]`, one entry more on the Remote Alpha box"), examples, scripts, "two bullets for [\"operator/local\"]"},
		{"a bullet that names no allowlist", replaced(doc, "- `user/<name>`, one entry more on the Remote Alpha box", "- On the Remote Alpha box, one `user/<name>`"), examples, scripts, "does not start with its allowlist in backticks"},
		{"no section", replaced(doc, callersSectionHeading, "## Callers\n"), examples, scripts, "want one"},
		{"the setup appends the Control Plane caller whatever the variable says", doc, examples, withScript("scripts/72_supported_local_setup.sh", "if allow_control_plane:\n", "if True:\n"), "\"if allow_control_plane:\", which decides which callers it allows, is there 0 times"},
		{"the setup writes one more caller into ES's allowlist", doc, examples, withScript("scripts/72_supported_local_setup.sh", "    \"authorization\": {\"allowed_spiffe_path_prefixes\": operator_and_maybe_control_plane},\n    \"dependencies\": {\n        \"artifact_registry\": {\n            \"base_url\": f\"https://127.0.0.1:{ars_port}\",\n            \"server_name\": ars_host,\n            \"client_cert_file\": str(tls_dir / \"execution-client-cert.pem\"),\n", "    \"authorization\": {\"allowed_spiffe_path_prefixes\": operator_and_maybe_control_plane + [\"user/demo\"]},\n    \"dependencies\": {\n        \"artifact_registry\": {\n            \"base_url\": f\"https://127.0.0.1:{ars_port}\",\n            \"server_name\": ars_host,\n            \"client_cert_file\": str(tls_dir / \"execution-client-cert.pem\"),\n"), "is there 1 times, want 2"},
		{"the proof sets the variable again after the operator's value", doc, examples, withScript("scripts/73_supported_local_proof.sh", "  cmd+=(bash -s -- setup)\n", "  cmd+=(\"SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE=1\")\n  cmd+=(bash -s -- setup)\n"), "is there 1 times, want 0"},
		{"the certificate's condition changes", doc, examples, withScript("scripts/72_supported_local_setup.sh", "  if [[ \"${ALLOW_CONTROL_PLANE_CALLER}\" == \"1\" ]]; then\n    make_leaf_certificate", "  if [[ \"${ALLOW_CONTROL_PLANE_CALLER}\" != \"0\" ]]; then\n    make_leaf_certificate"), "is there 1 times, want 2"},
		{"the setup gives AGS a second authorization key", doc, examples, withScript("scripts/72_supported_local_setup.sh", "    \"signer\": ags_signer,\n}\n", "    \"signer\": ags_signer,\n    \"authorization\": dict(ars_cfg[\"authorization\"]),\n}\n"), "is there 1 times, want 0"},
		{"the setup replaces ES's authorization before it writes the configs", doc, examples, withScript("scripts/72_supported_local_setup.sh", "# ags.json and egs.json hold this install's private signing keys, so every\n", "es_cfg[\"authorization\"] = ars_cfg[\"authorization\"]\n# ags.json and egs.json hold this install's private signing keys, so every\n"), "is there 1 times, want 0"},
		{"the operator bullet names the proof too", replaced(doc, "  - the default example configs `.examples/config/ags.json` and\n", "  - the configs of each proof that `scripts/73_supported_local_proof.sh` runs;\n  - the default example configs `.examples/config/ags.json` and\n"), examples, scripts, "names scripts/73_supported_local_proof.sh under [\"operator/local\"]"},
		{"the user bullet names the setup", replaced(doc, "- `user/<name>`, ", "- `user/<name>`, as `scripts/72_supported_local_setup.sh setup` writes it, "), examples, scripts, "names scripts/72_supported_local_setup.sh under user/<name>"},
		{"a bullet without its closing backtick", replaced(doc, "- `user/<name>`, one entry more", "- `user/<name>, one entry more"), examples, scripts, "has no closing backtick"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.doc == doc && fmt.Sprint(test.examples) == fmt.Sprint(examples) && fmt.Sprint(test.scripts) == fmt.Sprint(scripts) {
				t.Fatal("the change did not apply")
			}
			problems := callersListProblems(test.doc, test.examples, test.scripts)
			if len(problems) == 0 {
				t.Fatal("the check accepts the change")
			}
			if !strings.Contains(strings.Join(problems, "\n"), test.want) {
				t.Fatalf("the check refuses the change for another reason; want %q in %v", test.want, problems)
			}
		})
	}
}

// TestDocsPointToTheCallersList wants each contracts doc to carry the
// pointer sentence where it says which callers the default example configs
// allow, each of callersPointerLines once, and no doc to say again that the
// proofs or the generated helper configs allow only the operator.
func TestDocsPointToTheCallersList(t *testing.T) {
	for _, place := range callersPointerPlaces {
		// Each copy is a whole bullet, so no fact can come back next to it.
		text := mustRead(t, place.path)
		lines := 0
		for _, line := range strings.Split(text, "\n") {
			if strings.TrimLeft(line, " ") == "- "+callersPointer {
				lines++
			}
		}
		if n := strings.Count(text, callersPointer); n != place.count || lines != place.count {
			t.Errorf("%s: carries the callers-list pointer %d times, %d of them as a bullet of its own, want %d, each a bullet of its own", place.path, n, lines, place.count)
		}
	}
	for _, place := range callersPointerLines {
		n := 0
		for _, line := range strings.Split(mustRead(t, place.path), "\n") {
			if line == place.line {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s: holds the line %q %d times, want once", place.path, place.line, n)
		}
	}
	for _, claim := range callersDefaultClaims {
		if n := strings.Count(mustRead(t, claim.path), claim.text); n != 1 {
			t.Errorf("%s: holds %q %d times, want once", claim.path, claim.text, n)
		}
	}
	// The sentences check 01 of PR #159 found false: the supported-local
	// proof adds service/control-plane by default. And the old pointer's
	// copies of the list's facts (check 02, N1).
	retired := []string{
		"and so by default each proof that",
		"adds one named caller, `spiffe://execution.internal/user/<name>`, to the AGS and ES allowlists",
		"proofs, generated helper configs and default example configs",
		"The proofs and helper scripts remain operator-only",
		"with the current repo-owned configs remaining operator-only",
		"`es.json`), proofs, and bring-up configs keep",
	}
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", ".out", "testdata", "history":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".md") {
			return nil
		}
		text := mustRead(t, path)
		for _, sentence := range retired {
			if strings.Contains(text, sentence) {
				t.Errorf("%s: says %q again; point to configuration.md, section \"Callers the repository's configs allow\"", filepath.ToSlash(path), sentence)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestFilesThatNameTheCallerAllowlistAreKnown reads the repository's files
// (from repositoryFiles) under scripts/, .examples/ and .runbooks/ and fails
// when a file starts to name allowed_spiffe_path_prefixes, or names it more
// or less often, so someone checks whether it now adds a caller the list in
// configuration.md does not name.
func TestFilesThatNameTheCallerAllowlistAreKnown(t *testing.T) {
	files, _ := repositoryFiles(t)
	found, err := callersAllowlistMentionCounts(os.DirFS("."), files)
	if err != nil {
		t.Fatal(err)
	}
	for path, n := range found {
		known, ok := callersAllowlistMentions[path]
		switch {
		case !ok:
			t.Errorf("%s names allowed_spiffe_path_prefixes %d times and is not in callersAllowlistMentions: check whether it adds a caller to AGS or ES, list it in %s, section \"Callers the repository's configs allow\", if it does, and add it here with why", path, n, configurationDocPath)
		case n != known.count:
			t.Errorf("%s names allowed_spiffe_path_prefixes %d times, want %d (%s): check whether the change adds a caller the callers list does not name, then update the count", path, n, known.count, known.why)
		}
	}
	for path := range callersAllowlistMentions {
		if _, ok := found[path]; !ok {
			t.Errorf("%s no longer names allowed_spiffe_path_prefixes: drop it from callersAllowlistMentions, and from the callers list if it is there", path)
		}
	}
}
