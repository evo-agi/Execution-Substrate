package executionsubstrate_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// agentVendorNames are names of agents and of the companies and models behind
// them, in lower case. ES admits any vendor's agent, so none of its formats
// has a field, a record or a value that only one of them fills.
var agentVendorNames = []string{
	"anthropic", "chatgpt", "claude", "codex", "copilot", "deepseek",
	"gemini", "grok", "llama", "mistral", "openai", "qwen",
}

// agentVendorNamesAllowed are the places in the services' code that hold one
// of agentVendorNames, each with how often it does and why no format gets it.
var agentVendorNamesAllowed = map[string]struct {
	count int
	why   string
}{
	`es/admission/service.go: "CODEX_"`:  {1, "a prefix of environment keys a caller may not set"},
	`es/admission/service.go: "OPENAI_"`: {1, "a prefix of environment keys a caller may not set"},

	`addons/mags/app/app.go: "execution-substrate/addons/mags/anthropicmessages"`: {1, "the import of agentVendorPackage"},
	`addons/mags/app/app.go: anthropicmessages`:                                   {1, "its entry in the list of model APIs that MAGS knows"},
	`addons/mags/vendorclient/standin/standin.go: "api.anthropic.com"`:            {1, "the name on the certificate of the vendor of tests"},
	`.examples/config/mags.json: "name": "anthropic-coding",`:                     {1, "a name that the owner of the example chose"},
	`.examples/config/mags.json: "api": "anthropic-messages",`:                    {1, "a model API is one vendor's, and the owner says which"},
	`.examples/config/mags.json: "models": ["claude-sonnet-5-5"]`:                 {1, "a model of that vendor"},
}

// agentVendorPackage is the one package that is about a vendor: MAGS's code for
// its model API. The rest of MAGS sees it through an interface.
const agentVendorPackage = "addons/mags/anthropicmessages/"

// isServiceCode reports whether the file name builds into a service: Go code
// outside scripts/ and tests. An example config is one too, because ES's
// config is a format.
func isServiceCode(name string) bool {
	if strings.HasPrefix(name, "scripts/") || strings.HasSuffix(name, "_test.go") || strings.Contains(name, "/testdata/") {
		return false
	}
	return strings.HasSuffix(name, ".go") || strings.HasPrefix(name, ".examples/config/")
}

func namesAgentVendor(text string) bool {
	text = strings.ToLower(text)
	for _, vendor := range agentVendorNames {
		if strings.Contains(text, vendor) {
			return true
		}
	}
	return false
}

// agentVendorMentions counts the identifiers, struct tags and strings of a Go
// file, and the lines of any other file, that hold one of agentVendorNames.
// A comment does not count: it is no part of a format.
func agentVendorMentions(name string, body []byte) (map[string]int, error) {
	found := map[string]int{}
	if !strings.HasSuffix(name, ".go") {
		for _, line := range strings.Split(string(body), "\n") {
			if namesAgentVendor(line) {
				found[name+": "+strings.TrimSpace(line)]++
			}
		}
		return found, nil
	}
	file, err := parser.ParseFile(token.NewFileSet(), name, body, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	ast.Inspect(file, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.Ident:
			if namesAgentVendor(node.Name) {
				found[name+": "+node.Name]++
			}
		case *ast.BasicLit:
			if node.Kind != token.STRING {
				return true
			}
			value, err := strconv.Unquote(node.Value)
			if err != nil || namesAgentVendor(value) {
				found[name+": "+node.Value]++
			}
		}
		return true
	})
	return found, nil
}

// TestServiceFormatsNameNoAgentVendor keeps the names of agents and their
// vendors out of what the services store, send and read: the authority
// handoff, the reliable-submit records and their replay format, the public
// API and the configs. It reads all of the services' code rather than a list
// of formats, so a format added later is covered too.
func TestServiceFormatsNameNoAgentVendor(t *testing.T) {
	found := map[string]int{}
	goFiles, configs, ofVendor := 0, 0, 0
	for name, body := range repositoryTextFiles(t) {
		if !isServiceCode(name) {
			continue
		}
		if strings.HasPrefix(name, agentVendorPackage) {
			ofVendor++
			continue
		}
		if strings.HasSuffix(name, ".go") {
			goFiles++
		} else {
			configs++
		}
		mentions, err := agentVendorMentions(name, body)
		if err != nil {
			t.Fatal(err)
		}
		for place, count := range mentions {
			found[place] = count
		}
	}
	if goFiles == 0 || configs == 0 || ofVendor == 0 {
		t.Fatalf("read %d Go files and %d example configs, and found %d files in %s, want some of each", goFiles, configs, ofVendor, agentVendorPackage)
	}
	for _, problem := range agentVendorProblems(found) {
		t.Error(problem)
	}
}

// agentVendorProblems compares the mentions found with
// agentVendorNamesAllowed: each place exactly as often as it is allowed, and
// each allowed place still there.
func agentVendorProblems(found map[string]int) []string {
	var problems []string
	for place, count := range found {
		if count != agentVendorNamesAllowed[place].count {
			problems = append(problems, fmt.Sprintf("%s names an agent or its vendor %d times, want %d: ES's formats serve every vendor's agent; name what the field holds instead, or add the place to agentVendorNamesAllowed if no format gets it", place, count, agentVendorNamesAllowed[place].count))
		}
	}
	for place := range agentVendorNamesAllowed {
		if found[place] == 0 {
			problems = append(problems, place+" is gone: take it out of agentVendorNamesAllowed")
		}
	}
	sort.Strings(problems)
	return problems
}

// TestAgentVendorProblemsFindsEachDifference shows that the guard above
// refuses a new place, a second mention in an allowed place, and an allowed
// place that is gone.
func TestAgentVendorProblemsFindsEachDifference(t *testing.T) {
	const codex, openai = `es/admission/service.go: "CODEX_"`, `es/admission/service.go: "OPENAI_"`
	allowed := map[string]int{}
	for place, allowance := range agentVendorNamesAllowed {
		allowed[place] = allowance.count
	}
	if problems := agentVendorProblems(allowed); len(problems) != 0 {
		t.Errorf("problems with the allowed places alone: %q", problems)
	}
	for _, tc := range []struct {
		place string
		count int
		want  string
	}{
		{"es/api/server.go: ClaudeRun", 1, "es/api/server.go: ClaudeRun names an agent or its vendor 1 times, want 0"},
		{codex, 2, codex + " names an agent or its vendor 2 times, want 1"},
		{openai, 0, openai + " is gone"},
	} {
		found := maps.Clone(allowed)
		if found[tc.place] = tc.count; tc.count == 0 {
			delete(found, tc.place)
		}
		if problems := agentVendorProblems(found); len(problems) != 1 || !strings.HasPrefix(problems[0], tc.want) {
			t.Errorf("%s %d times gives %q, want one that starts with %q", tc.place, tc.count, problems, tc.want)
		}
	}
}

// TestAgentVendorMentionsFindsEachPlace shows what the guard above reads:
// each shape through which the retired Codex fields reached a format.
func TestAgentVendorMentionsFindsEachPlace(t *testing.T) {
	const source = `package p

// Codex in a comment is not a mention.
type handoff struct {
	CodexLocation string
	Location      string ` + "`json:\"codex_location,omitempty\"`" + `
}

const (
	bindingCodexRecord = 7
	key                = "EXEC_CODEX_CLI_PATH"
	escaped            = "\x63odex"
	schema             = ` + "`CREATE TABLE t (openai_key TEXT)`" + `
	plain              = "agent"
)

func f(h handoff) string { return h.CodexLocation }
`
	mentions, err := agentVendorMentions("p.go", []byte(source))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{
		"p.go: CodexLocation":                       2,
		"p.go: `json:\"codex_location,omitempty\"`": 1,
		"p.go: bindingCodexRecord":                  1,
		`p.go: "EXEC_CODEX_CLI_PATH"`:               1,
		`p.go: "\x63odex"`:                          1,
		"p.go: `CREATE TABLE t (openai_key TEXT)`":  1,
	}
	if fmt.Sprint(mentions) != fmt.Sprint(want) {
		t.Errorf("mentions %v, want %v", mentions, want)
	}
	config, err := agentVendorMentions(".examples/config/es.json", []byte("{\n  \"codex_cli_path\": \"/usr/local/bin/codex\",\n  \"image\": \"x\"\n}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if want := `map[.examples/config/es.json: "codex_cli_path": "/usr/local/bin/codex",:1]`; fmt.Sprint(config) != want {
		t.Errorf("config mentions %v, want %s", config, want)
	}
	for _, vendor := range agentVendorNames {
		if mentions, err := agentVendorMentions("p.go", []byte("package p\n\nvar "+strings.ToUpper(vendor)+"Key string\n")); err != nil || len(mentions) != 1 {
			t.Errorf("an identifier with %q gives %v (%v), want one mention", vendor, mentions, err)
		}
	}
	for name, want := range map[string]bool{
		"es/admission/types.go": true, "internal/httpx/a.go": true, "cmd/es/main.go": true, ".examples/config/es.json": true,
		"es/admission/types_test.go": false, "scripts/internal/x/main.go": false, "es/admission/testdata/a.go": false,
		".examples/execution_loop/a.json": false, "README.md": false,
	} {
		if got := isServiceCode(name); got != want {
			t.Errorf("isServiceCode(%q) = %v, want %v", name, got, want)
		}
	}
}
