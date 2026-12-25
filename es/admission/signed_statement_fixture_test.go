package admission

import (
	"crypto/sha256"
	"encoding/hex"
)

// statementAbout is the message AGS and EGS sign about a document, written
// out here so that these tests don't take it from the code under test
// (contracts.md §3).
func statementAbout(kind string, document []byte) []byte {
	digest := sha256.Sum256(document)
	return []byte(`{"schema":{"name":"execution-substrate.signed-statement","version":"v1"},"document":{"kind":"` + kind +
		`","digest":"sha256:` + hex.EncodeToString(digest[:]) + `"}}`)
}
