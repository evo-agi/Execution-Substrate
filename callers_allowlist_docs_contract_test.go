package executionsubstrate_test

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// callersSectionHeading opens the one list, in configuration.md, of the
// callers each repo-owned config, script and runbook puts in the AGS and ES
// allowlists (authorization.allowed_spiffe_path_prefixes).
const callersSectionHeading = "## Callers the repository's configs allow\n"

// callersPointer is the sentence that the contracts docs carry, word for
// word, where they say which callers the repo's configs allow, so the list
// itself lives in one place.
const callersPointer = "The Control Plane example configs, `scripts/72_supported_local_setup.sh` run with `SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE=1`, and so by default each proof that `scripts/73_supported_local_proof.sh` runs, add `spiffe://execution.internal/service/control-plane` to the AGS and ES allowlists; " +
	"step 6 of the Remote Alpha User Identity runbook (`.runbooks/system/Governed Execution ES Remote Alpha User Identity.md`) adds one named caller, `spiffe://execution.internal/user/<name>`, to the AGS and ES allowlists of the Remote Alpha box, and its step 9 removes it. " +
	"`.docs/system_overview/configuration.md`, section \"Callers the repository's configs allow\", lists every repo-owned config, script and runbook with the callers it allows"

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
	{"scripts/72_supported_local_setup.sh", `    make_leaf_certificate "${PROOF_DIR}/tls" "${PROOF_DIR}/tls/runtime-ca.pem" "${PROOF_DIR}/tls/runtime-ca-key.pem" "control-plane-client" "client.control-plane" "DNS:client.control-plane,URI:spiffe://execution.internal/service/control-plane"`, `["operator/local", "service/control-plane"]`, "makes that\n    caller's client certificate"},
	{"scripts/73_supported_local_proof.sh", `    "SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE=${SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE:-1}"`, `["operator/local", "service/control-plane"]`, "`scripts/73_supported_local_proof.sh` runs: it hands the setup\n    `SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE=1` when that variable is unset or\n    empty, and passes your value on otherwise"},
	{"scripts/internal/remote_alpha_upgrade_ags.py", `ALLOWLIST_MOVES = {"operator": "operator/local"}`, "", "the AGS upgrade\nchanges only a single-segment `operator` entry, which it turns into\n`operator/local`"},
}

// callersAllowlistMentions are the files outside tests and test data, under
// scripts/, that name allowed_spiffe_path_prefixes, with how often each does
// and why the list in configuration.md covers it. A new file, or a new
// mention in one of these, fails the test until someone has checked whether
// it adds a caller and, if it does, put it in the list.
var callersAllowlistMentions = map[string]struct {
	count int
	why   string
}{
	"scripts/72_supported_local_setup.sh":            {3, "listed: the supported-local setup"},
	"scripts/internal/client_failures.sh":            {1, "an error message that names the setting"},
	"scripts/internal/remote_alpha_upgrade_ags.py":   {5, "listed: moves `operator` to `operator/local` (ALLOWLIST_MOVES)"},
	"scripts/internal/remote_alpha_upgrade_es.py":    {5, "listed: reads the allowlist for today's workload grants and checks its keys; writes no entry"},
	"scripts/internal/remote_alpha_user_identity.py": {4, "listed: adds and removes one user/<name>"},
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
	for _, named := range strings.Split(section, "`")[1:] {
		if strings.HasPrefix(named, ".examples/config/") && (strings.HasPrefix(named, ".examples/config/ags") || strings.HasPrefix(named, ".examples/config/es")) {
			if _, ok := examples[named]; !ok {
				problems = append(problems, fmt.Sprintf("%s: the callers list names %s, which is no AGS or ES example config", configurationDocPath, named))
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
	return problems
}

func readCallersInputs(t *testing.T) (string, map[string]string, map[string]string) {
	t.Helper()
	examples := map[string]string{}
	for _, pattern := range []string{".examples/config/ags*.json", ".examples/config/es*.json"} {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range matches {
			examples[filepath.ToSlash(path)] = mustRead(t, path)
		}
	}
	if len(examples) == 0 {
		t.Fatal("no AGS or ES example configs found")
	}
	scripts := map[string]string{}
	for _, want := range callersScriptDefaults {
		scripts[want.path] = mustRead(t, want.path)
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
		{"a new example config the list does not name", doc, withExample(".examples/config/es.user_demo.json", `{"authorization": {`+widened+`}}`), scripts, "names .examples/config/es.user_demo.json 0 times"},
		{"an example config with an allowlist no bullet holds", doc, withExample(".examples/config/ags.json", `{"authorization": {"allowed_spiffe_path_prefixes": ["operator/local", "user/alice"]}}`), scripts, "has no bullet for that allowlist"},
		{"the list names an example config that does not exist", replaced(doc, "`.examples/config/es.json` and", "`.examples/config/es.json`, `.examples/config/es.gone.json` and"), examples, scripts, "es.gone.json, which is no AGS or ES example config"},
		{"the list names an example config twice", replaced(doc, "`.examples/config/es.json` and", "`.examples/config/es.json`, `.examples/config/es.json` and"), examples, scripts, "names .examples/config/es.json 2 times"},
		{"the list moves the Control Plane configs to the operator bullet", replaced(replaced(doc, "  - the Control Plane example configs\n    `.examples/config/ags.operator_and_control_plane.json` and\n    `.examples/config/es.operator_and_control_plane.json`, which\n", "  - the Control Plane example configs, which\n"), "    bring-up configs an operator copies from them;\n", "    bring-up configs an operator copies from them, and `.examples/config/ags.operator_and_control_plane.json` and `.examples/config/es.operator_and_control_plane.json`;\n"), examples, scripts, "under another allowlist"},
		{"the proof's default turns to 0", doc, examples, withScript("scripts/73_supported_local_proof.sh", "${SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE:-1}", "${SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE:-0}"), "scripts/73_supported_local_proof.sh: want the line"},
		{"the proof passes the variable twice", doc, examples, withScript("scripts/73_supported_local_proof.sh", "    \"SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE=${SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE:-1}\"\n", "    \"SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE=${SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE:-1}\"\n    \"SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE=${SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE:-1}\"\n"), "found it 2 times"},
		{"the two bullets swap their allowlists", replaced(replaced(replaced(doc, "- `[\"operator/local\"]`, the operator alone:", "- `SWAP`, the operator alone:"), "- `[\"operator/local\", \"service/control-plane\"]`, the operator and the Control", "- `[\"operator/local\"]`, the operator and the Control"), "- `SWAP`, the operator alone:", "- `[\"operator/local\", \"service/control-plane\"]`, the operator alone:"), examples, scripts, "does not say, under"},
		{"the setup's default turns to 1", doc, examples, withScript("scripts/72_supported_local_setup.sh", `"${SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE:-0}"`, `"${SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE:-1}"`), "scripts/72_supported_local_setup.sh: want the line"},
		{"the setup's Python default turns to 1", doc, examples, withScript("scripts/72_supported_local_setup.sh", `os.environ.get("SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE", "0")`, `os.environ.get("SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE", "1")`), "scripts/72_supported_local_setup.sh: want the line"},
		{"the setup adds a caller by default", doc, examples, withScript("scripts/72_supported_local_setup.sh", `operator_and_maybe_control_plane = ["operator/local"]`, `operator_and_maybe_control_plane = ["operator/local", "user/demo"]`), "scripts/72_supported_local_setup.sh: want the line"},
		{"the AGS upgrade moves another entry", doc, examples, withScript("scripts/internal/remote_alpha_upgrade_ags.py", `ALLOWLIST_MOVES = {"operator": "operator/local"}`, `ALLOWLIST_MOVES = {"operator": "operator/local", "service": "service/control-plane"}`), "remote_alpha_upgrade_ags.py: want the line"},
		{"the list stops saying the proof adds the Control Plane caller", replaced(doc, "`scripts/73_supported_local_proof.sh` runs: it hands the setup\n    `SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE=1` when that variable is unset or\n    empty, and passes your value on otherwise", "`scripts/73_supported_local_proof.sh` runs with\n    `SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE=1`"), examples, scripts, "which scripts/73_supported_local_proof.sh does"},
		{"the list says the setup's default allows the Control Plane caller", replaced(doc, "writes when `SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE` is unset or `0`", "writes when `SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE` is `0`"), examples, scripts, "which scripts/72_supported_local_setup.sh does"},
		{"a script's line moved into a paragraph after the list's bullet", replaced(doc, "    bring-up configs an operator copies from them;\n  - the AGS and ES configs that `scripts/72_supported_local_setup.sh setup`\n    writes when `SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE` is unset or `0`.\n", "    bring-up configs an operator copies from them.\n\nAlso:\n  the AGS and ES configs that `scripts/72_supported_local_setup.sh setup`\n    writes when `SUPPORTED_LOCAL_ALLOW_CONTROL_PLANE` is unset or `0`.\n\n"), examples, scripts, "which scripts/72_supported_local_setup.sh does"},
		{"two bullets for one allowlist", replaced(doc, "- `user/<name>`, one entry more on the Remote Alpha box", "- `[\"operator/local\"]`, one entry more on the Remote Alpha box"), examples, scripts, "two bullets for [\"operator/local\"]"},
		{"a bullet that names no allowlist", replaced(doc, "- `user/<name>`, one entry more on the Remote Alpha box", "- On the Remote Alpha box, one `user/<name>`"), examples, scripts, "does not start with its allowlist in backticks"},
		{"no section", replaced(doc, callersSectionHeading, "## Callers\n"), examples, scripts, "want one"},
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
		if n := strings.Count(mustRead(t, place.path), callersPointer); n != place.count {
			t.Errorf("%s: carries the callers-list pointer %d times, want %d", place.path, n, place.count)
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
	// The sentences check 01 of PR #159 found false: the supported-local
	// proof adds service/control-plane by default.
	retired := []string{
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

// TestScriptsThatNameTheCallerAllowlistAreKnown fails when a script starts
// to name allowed_spiffe_path_prefixes, or names it more often, so someone
// checks whether it now adds a caller the list in configuration.md does not
// name.
func TestScriptsThatNameTheCallerAllowlistAreKnown(t *testing.T) {
	found := map[string]int{}
	err := filepath.WalkDir("scripts", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if entry.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		name := entry.Name()
		if strings.HasSuffix(name, "_test.go") || strings.HasPrefix(name, "test_") {
			return nil
		}
		if n := strings.Count(mustRead(t, path), "allowed_spiffe_path_prefixes"); n > 0 {
			found[filepath.ToSlash(path)] = n
		}
		return nil
	})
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
