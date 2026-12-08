package app_test

import (
	"encoding/json"
	"net/http"
	"testing"
)

// controlPlaneCallerPathForCarryOver is the second publisher, the
// repository's first non-operator AGS caller.
const controlPlaneCallerPathForCarryOver = "service/control-plane"

// carriedOverOperatorArtifact is the claims schema v2 artifact digest that
// scripts/internal/revocationcarryover derives for the claims schema v1
// artifact sha256:0b9d943b… that the AGS of trunk_dev f173058 published for
// operator/local from buildPublishRequestBody's request
// (TestCarriesOverRecordsTheBaseAGSSealed there pins the same value). It is
// the SHA-256 of {"schema_version":"v2","payload_digest":"sha256:ea109919…",
// "artifact_type":"static-service","intent_digest":"sha256:aaaa…",
// "publisher_principal":"spiffe://execution.internal/operator/local"}.
const carriedOverOperatorArtifact = "sha256:51ba4c081a7f2c2ec56653c0e5ba2494861a6be7dd0a1c4c7338bd57765d960e"

// TestARevokedArtifactCarriedOverStaysRevokedWhenPublishedAgain is the end of
// the claims schema v2 revocation carry-over: once the digest the carry-over
// prints is revoked, the same publisher publishing the same artifact again
// through AGS gets exactly that digest, and ES refuses it. Another
// publisher's copy of the same request is a different artifact, which that
// revocation does not name (the Revoke runbook says so).
func TestARevokedArtifactCarriedOverStaysRevokedWhenPublishedAgain(t *testing.T) {
	stack := startDependencyStackWithTrust(t, []string{operatorCallerPath, controlPlaneCallerPathForCarryOver}, nil, []string{carriedOverOperatorArtifact})
	publishArtifact(t, stack)
	if stack.publishResponse.ArtifactDigest != carriedOverOperatorArtifact {
		t.Fatalf("operator/local republished the artifact as %s, want the carried-over digest %s", stack.publishResponse.ArtifactDigest, carriedOverOperatorArtifact)
	}
	startES(t, stack)
	assertPrepareError(t, stack, http.StatusForbidden, "artifact_revoked")

	response := publishArtifactRequest(t, stack, controlPlaneCallerPathForCarryOver, false, nil)
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("another publisher's publish: expected 200, got %d body=%s", response.StatusCode, mustReadBody(t, response.Body))
	}
	stack.publishResponseBody = mustReadBody(t, response.Body)
	stack.publishResponse = publishResponse{}
	if err := json.Unmarshal(stack.publishResponseBody, &stack.publishResponse); err != nil {
		t.Fatalf("decode publish response: %v", err)
	}
	if stack.publishResponse.ArtifactDigest == carriedOverOperatorArtifact {
		t.Fatalf("another publisher got the operator's artifact digest %s", carriedOverOperatorArtifact)
	}
	assertPrepareSuccess(t, stack)
}
