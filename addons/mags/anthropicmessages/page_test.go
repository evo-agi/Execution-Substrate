package anthropicmessages

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"execution-substrate/addons/mags/closedlist"
	"execution-substrate/internal/testutil"
)

const page = ".docs/system_overview/model_access_governance.md"

var quoted = regexp.MustCompile("`([^`]*)`")

// namesIn returns what a piece of the page writes as code, once each.
func namesIn(text string) []string {
	names := map[string]bool{}
	for _, match := range quoted.FindAllStringSubmatch(text, -1) {
		names[match[1]] = true
	}
	return slices.Sorted(maps.Keys(names))
}

// namesOf returns the fields of the shapes, their types, and the values of
// the fields that allow only some.
func namesOf(shapes ...closedlist.Shape) []string {
	var names []string
	add := func(fields map[string]closedlist.Shape) {
		for name, shape := range fields {
			names = append(names, name)
			if values, ok := shape.(closedlist.OneOf); ok {
				names = append(names, values...)
			}
		}
	}
	for _, shape := range shapes {
		switch shape := shape.(type) {
		case closedlist.Object:
			add(shape.Fields)
		case closedlist.Tagged:
			names = append(names, "type")
			names = slices.AppendSeq(names, maps.Keys(shape.Types))
			add(shape.Fields)
		}
	}
	return names
}

// The closed list is on the contract page part by part, with nothing more and
// nothing less.
func TestTheContractPageHoldsTheClosedList(t *testing.T) {
	t.Parallel()

	section := testutil.Section(t, testutil.Read(t, page), "### The first closed list", "### Limits")
	same := func(name, text string, want ...string) {
		t.Helper()
		slices.Sort(want)
		if got := namesIn(text); !slices.Equal(got, slices.Compact(want)) {
			t.Errorf("%s: the page has %q, and the code %q", name, got, want)
		}
	}
	row := func(start string) string { return testutil.Section(t, section, "| "+start, "\n") }

	same("request", row("Request |"), "POST "+target)
	headers := []string{"application/json", version, "x-stainless-"}
	for name := range passedHeaders {
		headers = append(headers, strings.TrimPrefix(name, "x-stainless-"))
	}
	same("headers", row("Headers"), headers...)
	same("body", row("Body |"), append(namesOf(body), "true")...)
	same("messages", row("`messages`, each"), append(namesOf(message), "messages")...)
	same("content", row("Block of `content`"), namesOf(contentBlock)...)
	same("system", row("Block of `system`"), append(namesOf(systemBlock), "system")...)
	same("cache_control", row("`cache_control`"), append(namesOf(cacheControl), "cache_control")...)
	same("tools", row("`tools`, each"), append(namesOf(tool), "tools", "type")...)
	same("metadata", row("`metadata`"), append(namesOf(body.Fields["metadata"]), "metadata")...)
	same("thinking", row("`thinking`"), append(namesOf(body.Fields["thinking"]), "thinking")...)
	same("output_config", row("`output_config`"), append(namesOf(outputConfig), "output_config")...)
	same("context_management", row("`context_management`"), append(namesOf(body.Fields["context_management"], contextEdit), "context_management")...)

	_, values, _ := strings.Cut(testutil.Section(t, section, "| Value of `anthropic-beta` |", "\n\n"), "| --- | --- |\n")
	var listed []string
	for line := range strings.Lines(values) {
		first := namesIn(strings.SplitN(line, "|", 3)[1])
		if len(first) != 1 || !slices.Contains(betaValues, first[0]) {
			t.Errorf("the page lists the value %q", first)
		}
		listed = append(listed, first...)
	}
	for _, value := range betaValues {
		if !slices.Contains(listed, value) {
			t.Errorf("the page does not list %s", value)
		}
	}
	same("answer headers", testutil.Section(t, section, "- These headers of the vendor's answer", "\n- "), answerHeaders...)
}
