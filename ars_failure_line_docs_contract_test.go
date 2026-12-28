package executionsubstrate_test

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"execution-substrate/internal/observability"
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
		"No other answer leaves a failure line:",
		"it carries no blob bytes and nothing from the request's headers or trailers. The caller's answer does not carry it.",
		"The text of an `ARS stopped writing` line also stands in the `error` of the failure line (above) of each upload and registration that ARS then refuses because its writes are stopped",
	)
	assertContainsAll(t, "contracts.md section 6 ARS failure line", arsSection,
		"For each request that ARS answers `500`, whatever its route, ARS logs one failure line, a JSON event that says why:",
		"A registration that ARS refuses with `409` because a blob it needs is damaged leaves a `blob_store_failure` line too. The line carries the operation, the digest and the error, no blob bytes, and nothing from the request's headers or trailers; the caller's answer does not carry that error. No other answer leaves a failure line",
		"ARS answers an upload to a path that names no digest `400` without reading its body.",
		"checking digest syntax, also that the discovery record and the descriptor write no digest, and no name of a supporting blob, with white space around it (`400`)",
	)
}

// TestCallerTextInLogsDocsContract pins what observability.md says about text
// that a caller chose, against the code: the limit, and that the HTTP server
// of each service uses the one error log that keeps to it.
func TestCallerTextInLogsDocsContract(t *testing.T) {
	assertContainsAll(t, "observability.md caller text in logs", compactText(mustRead(t, ".docs/system_overview/observability.md")),
		"Text that a caller chose stands in a service's log only as short printable ASCII: every other character is written as an escape, such as `\\n` or `\\u202e`, and a text that is longer than 4,096 bytes then is cut there, or just before an escape that does not fit, and ends with `...`",
		"So such a text cannot begin a log line of its own, not even in a journal that cuts long lines after 48 KiB, and it brings no terminal command with it. This holds for `route`, for `digest` and `error` in ARS's failure line (below), and for the error log of each service's HTTP server",
		"The rule holds too for the reason why a request of ES to EGS for the trust model failed, which ES logs after `fetch trust model v2:` and which can quote a name from the certificate of whoever answers at EGS's address.",
	)
	if observability.MaxLogTextBytes != 4096 {
		t.Errorf("LogText keeps %d bytes, observability.md says 4,096", observability.MaxLogTextBytes)
	}
	for _, service := range []string{"ars", "ags", "egs", "es"} {
		assertContainsAll(t, service+"/app/app.go error log", mustRead(t, service+"/app/app.go"), `observability.NewServerErrorLog("`+service+`-http: ")`)
	}
}
