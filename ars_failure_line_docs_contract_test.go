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
		"`blob_store_failure`: ARS's blob store failed, or a stored blob is damaged (`store.BlobCorruptError`).",
		"or a registered artifact leads to a blob that is not valid JSON or, for its discovery record or descriptor, holds a value of the wrong type (`read`).",
		"ARS could not read the body of an upload to its end (`upload`), for example because the connection broke.",
		"The event carries `event`, `service`, `operation`, `digest` and `error`, and nothing else. `digest` is the blob's, or for `register` the artifact's.",
		"it carries no blob bytes and nothing from the request's headers or trailers. The caller's answer does not carry it. No other answer leaves a failure line: a blob that is not there, a digest that is not valid or does not match the uploaded bytes, a body larger than the limit, a registration that ARS refuses for what its caller sent, or a read of a registered artifact whose discovery record or descriptor is of another schema version or names another artifact.",
		"The text of an `ARS stopped writing` line also stands in the `error` of the failure line (above) of each upload and registration that ARS then refuses because its writes are stopped",
	)
	assertContainsAll(t, "contracts.md section 6 ARS failure line", arsSection,
		"For each request that ARS answers `500`, whatever its route, ARS logs one failure line, a JSON event that says why: `blob_store_failure` when its blob store failed or a stored blob is damaged (`store.BlobCorruptError`), `artifact_index_failure` when its index could not take a registration or a registered artifact leads to a blob that ARS cannot decode as JSON,",
		"A registration that ARS refuses with `409` because a blob it needs is damaged leaves a `blob_store_failure` line too. The line carries the operation, the digest and the error, no blob bytes, and nothing from the request's headers or trailers; the caller's answer does not carry that error. No other answer leaves a failure line",
		"ARS answers an upload to a path that names no digest `400` and reads none of its body itself; Go's HTTP server may read and discard some of it before the answer goes out, all of a declared body under 256 KiB, as for any refused request (section 3A).",
		"checking digest syntax, also that the discovery record and the descriptor write no digest, and no name of a supporting blob, with white space around it (`400`)",
	)
}

// TestCallerTextInLogsDocsContract pins what observability.md says about text
// that a caller or another service chose, against the code: the limit, and
// that the HTTP server of each service uses the one error log that keeps to
// it.
func TestCallerTextInLogsDocsContract(t *testing.T) {
	assertContainsAll(t, "observability.md caller text in logs", compactText(mustRead(t, ".docs/system_overview/observability.md")),
		"Text that a caller chose stands in a service's log only as short printable ASCII: every other character is written as an escape, such as `\\n` or `\\u202e`, and a text that is longer than 2,048 bytes then is cut there, or just before an escape that does not fit, and ends with `...`",
		"So such a text cannot begin a log line of its own, not even where long lines are cut, by Docker after 16 KiB or by journald after 48 KiB, and it brings no terminal command with it. This holds for `route`, for `digest` and `error` in ARS's failure line (below), and for the error log of each service's HTTP server",
		"where Go says why it refused a connection and can quote a name from the client's certificate. In that error log each further line of one message, as in the stack trace of a panic, begins with `| `.",
		"The rule holds too in two places where a service logs what another one sent. ES logs why it got no valid trust model from EGS, after `trust model unavailable:` or, when it does not start, after `start app:`, and that reason can quote whoever answers at EGS's address: a name from the certificate, or a part of the answer. The text fields of AGS's `artifact_registry_failure` (below) can quote ARS in the same way.",
	)
	if observability.MaxLogTextBytes != 2048 {
		t.Errorf("LogText keeps %d bytes, observability.md says 2,048", observability.MaxLogTextBytes)
	}
	for _, service := range []string{"ars", "ags", "egs", "es"} {
		assertContainsAll(t, service+"/app/app.go error log", mustRead(t, service+"/app/app.go"), `observability.NewServerErrorLog("`+service+`-http: ")`)
	}
}
