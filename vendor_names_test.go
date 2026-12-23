package executionsubstrate_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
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
}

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
	goFiles, configs := 0, 0
	for name, body := range repositoryTextFiles(t) {
		if !isServiceCode(name) {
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
	if goFiles == 0 || configs == 0 {
		t.Fatalf("read %d Go files and %d example configs, want some of each", goFiles, configs)
	}
	var places []string
	for place := range found {
		places = append(places, place)
	}
	sort.Strings(places)
	for _, place := range places {
		if found[place] != agentVendorNamesAllowed[place].count {
			t.Errorf("%s names an agent or its vendor %d times, want %d: ES's formats serve every vendor's agent; name what the field holds instead, or add the place to agentVendorNamesAllowed if no format gets it", place, found[place], agentVendorNamesAllowed[place].count)
		}
	}
	for place := range agentVendorNamesAllowed {
		if found[place] == 0 {
			t.Errorf("%s is gone: take it out of agentVendorNamesAllowed", place)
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
