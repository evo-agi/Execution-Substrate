package executionsubstrate_test

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestARSFailureLineDocsContract holds what the system pages say about the
// line that ARS logs for each answer 500: observability.md names every event
// and operation of the code and no other event, contracts.md every event, and
// both say which answers have the line and what it never carries.
// ars/api/failure_line_test.go holds the code to the same.
func TestARSFailureLineDocsContract(t *testing.T) {
	const observabilityPath = ".docs/system_overview/observability.md"
	observability := mustRead(t, observabilityPath)
	arsSection := compactText(systemOverviewContractSection(t, "## 6. ARS Storage And Discoverability Contract", "## 7. ES Admission And Execution Contract"))

	names := func(text string, pattern string) []string {
		var found []string
		for _, match := range regexp.MustCompile(pattern).FindAllStringSubmatch(text, -1) {
			found = append(found, match[1])
		}
		slices.Sort(found)
		return found
	}
	server := mustRead(t, "ars/api/server.go")
	events := names(server, `(?m)^\t\w+Failure\s+= "(\w+)"$`)
	operations := names(server, `(?m)^\toperation\w+\s+= "(\w+)"$`)
	if len(events) == 0 || len(operations) == 0 {
		t.Fatalf("ars/api/server.go: found the failure events %q and operations %q, want both", events, operations)
	}
	if listed := names(observability, "(?m)^- `(\\w+_failure)`: "); !slices.Equal(listed, events) {
		t.Errorf("%s lists the failure events %q, ars/api/server.go has %q", observabilityPath, listed, events)
	}
	start := strings.Index(observability, "ARS logs one more JSON event, its failure line,")
	if start < 0 {
		t.Fatalf("%s must introduce ARS's failure line", observabilityPath)
	}
	list, _, _ := strings.Cut(observability[start:], "\n\nThe event carries")
	for _, operation := range operations {
		if !strings.Contains(list, "`"+operation+"`") {
			t.Errorf("%s does not say when a failure line has the operation %q", observabilityPath, operation)
		}
	}
	for _, event := range events {
		if !strings.Contains(arsSection, "`"+event+"`") {
			t.Errorf("contracts.md section 6 does not name the failure event %q", event)
		}
	}

	assertContainsAll(t, "observability.md ARS failure line", compactText(observability),
		"ARS logs one more JSON event, its failure line, for each request that it answers `500`, whatever its route, and for each registration that it refuses with `409` because a blob it needs is damaged.",
		"The event carries `event`, `service`, `operation`, `digest` and `error`, and nothing else.",
		"it carries no blob bytes and nothing from the request's headers or trailers. The caller's answer does not carry it.",
		"The text of an `ARS stopped writing` line also stands in the `error` of the failure line (above) of each upload and registration that ARS then refuses because its writes are stopped",
	)
	assertContainsAll(t, "contracts.md section 6 ARS failure line", arsSection,
		"For each request that ARS answers `500`, whatever its route, ARS logs one failure line, a JSON event that says why:",
		"A registration that ARS refuses with `409` because a blob it needs is damaged leaves a `blob_store_failure` line too. The line carries the operation, the digest and the error, no blob bytes, and nothing from the request's headers or trailers; the caller's answer does not carry that error.",
	)
}
