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

// sameNames compares what a piece of the page writes as code with the names in
// the code.
func sameNames(t *testing.T, name, text string, want ...string) {
	t.Helper()
	want = slices.Sorted(slices.Values(want))
	if got := namesIn(text); !slices.Equal(got, slices.Compact(want)) {
		t.Errorf("%s: the page has %q, and the code %q", name, got, want)
	}
}

// The closed list is on the contract page part by part, with nothing more and
// nothing less.
func TestTheContractPageHoldsTheClosedList(t *testing.T) {
	t.Parallel()

	section := testutil.Section(t, testutil.Read(t, page), "### The first closed list", "### The closed form of an answer")
	same := func(name, text string, want ...string) { sameNames(t, name, text, want...) }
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

// So is the closed form of an answer.
func TestTheContractPageHoldsTheClosedFormOfAnAnswer(t *testing.T) {
	t.Parallel()

	section := testutil.Section(t, testutil.Read(t, page), "### The closed form of an answer", "### Limits")
	table := testutil.Section(t, section, "| Part | In the form |", "\n\n")
	rows := map[string]string{}
	for line := range strings.Lines(table) {
		part, form, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(line), "| "), " | ")
		rows[part] = form
	}
	delete(rows, "Part")
	delete(rows, "---")
	same := func(part string, want ...string) {
		t.Helper()
		sameNames(t, part, rows[part], want...)
		delete(rows, part)
	}
	with := func(names []string, more ...string) []string { return slices.Concat(names, more) }

	same("Event", "event:", "data:", "type")
	same("Order", "message_start", "content_block_start", "content_block_delta", "content_block_stop", "message_delta", "message_stop", "ping")
	same("`message_start`", startFields...)
	same("`message`", messageFields...)
	same("`content_block_start`", with(blockTypes, "content_block", "type")...)
	same("`content_block_delta`", with(changeTypes, "delta", "type")...)
	same("`content_block_stop`")
	same("`message_delta`", with(endingFields, with(countsFields, outputTokens)...)...)
	same("`message_stop` and `ping`", onlyType...)
	same("`usage`", usageFields...)
	same("`cache_creation`", with(lifetimes, cacheWriteTokens)...)
	same("`output_tokens_details`", with(outputParts, outputTokens)...)
	same("`iterations`, each", with(iterationFields, "message", "usage")...)
	same("`server_tool_use`", toolUses...)
	same("`service_tier` and `speed`", standard...)
	same("`inference_geo`", slices.DeleteFunc(slices.Clone(anyRegion), func(name string) bool { return name == "" })...)
	same("`container` and `fallback_credit`", "null")
	if len(rows) > 0 {
		t.Errorf("the page has parts that the code does not have: %q", slices.Sorted(maps.Keys(rows)))
	}
	sameNames(t, "no counts", testutil.Section(t, section, "- Counts stand in", "\n- "), with(notCounted, "usage", "message", "message_delta", "_tokens")...)
	testutil.ContainsAll(t, page, testutil.Section(t, testutil.Read(t, page), "### Limits", "\n### "), "| One line of an answer | 2 MiB. ")
}
