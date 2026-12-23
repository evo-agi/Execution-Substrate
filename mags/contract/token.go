package contract

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

const runTokenRandomBytes = 32

// NewRunToken makes the run token of a run: its run ID, a dot, and 256 random
// bits. MAGS finds the run's allowance by the run ID and compares the digest
// of the whole token.
func NewRunToken(runID string) (string, error) {
	if !ValidRunID(runID) {
		return "", fmt.Errorf("run_id %q is not a run ID of ES", runID)
	}
	random := make([]byte, runTokenRandomBytes)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	return runID + "." + base64.RawURLEncoding.EncodeToString(random), nil
}

// RunIDOfToken returns the run ID that a run token names. It says nothing
// about whether the token is the right one for that run.
func RunIDOfToken(token string) (string, bool) {
	runID, random, found := strings.Cut(token, ".")
	if !found || !ValidRunID(runID) || len(random) != base64.RawURLEncoding.EncodedLen(runTokenRandomBytes) {
		return "", false
	}
	return runID, true
}

// RunTokenDigest is the digest of a run token as an allowance holds it.
func RunTokenDigest(token string) string {
	digest := sha256.Sum256([]byte(token))
	return "sha256:" + hex.EncodeToString(digest[:])
}
