package executionsubstrate_test

import (
	"testing"

	"execution-substrate/internal/observability"
)

// TestHTTPClientReadBufferDocsContract keeps the size that observability.md
// gives equal to the code's. That every HTTP client has it, and what the size
// does to the line, is checked in internal/observability.
func TestHTTPClientReadBufferDocsContract(t *testing.T) {
	assertContainsAll(t, "observability.md HTTP clients", compactText(mustRead(t, ".docs/system_overview/observability.md")),
		"Go's HTTP client writes to a service's log too, when a server sends something that no request asked for: `Unsolicited response received on idle HTTP channel starting with ...`, with what the client's read buffer holds as a quoted text. Every HTTP client of a service has a read buffer of 2,048 bytes (`ClientReadBufferBytes` in `internal/observability`), so that this line stays below 16 KiB, where Docker cuts long lines. Go writes it past `LogText`: letters outside ASCII stay as they are in it, and it can have about 8,300 bytes.",
	)
	if observability.ClientReadBufferBytes != 2048 {
		t.Errorf("ClientReadBufferBytes = %d, observability.md says 2,048", observability.ClientReadBufferBytes)
	}
}
