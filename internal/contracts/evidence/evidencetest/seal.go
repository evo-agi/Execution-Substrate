// Package evidencetest seals evidence records in tests, as AGS does.
package evidencetest

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"

	"execution-substrate/internal/contracts/evidence"
)

// Seal returns the seal of a record with these canonical bytes.
func Seal(t testing.TB, canonical []byte, keyID string, key ed25519.PrivateKey) evidence.Seal {
	t.Helper()
	signed, err := evidence.SignedBytes(canonical)
	if err != nil {
		t.Fatal(err)
	}
	return evidence.NewSeal(canonical, keyID, "ed25519", base64.StdEncoding.EncodeToString(ed25519.Sign(key, signed)))
}
