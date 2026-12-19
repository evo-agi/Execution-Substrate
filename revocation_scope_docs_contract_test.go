package executionsubstrate_test

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

const revocationRunbook = ".runbooks/system/Governed Execution ES Revoke An Artifact Or Signer.md"

// revocationScopeSentences are the sentences of the revocation runbook that
// say what an artifact revocation does not cover: the same payload bytes
// published again as another artifact. Each must appear exactly once.
var revocationScopeSentences = []string{
	"A revocation names one artifact digest, not the payload bytes, and ES has no revocation by payload digest.",
	"AGS derives the artifact digest from the payload digest, the artifact type, the intent digest and the publisher ([.docs/system_overview/contracts.md](../../.docs/system_overview/contracts.md), section 3), so the same bytes published again under another intent digest or artifact type, by the same publisher or another one, are a new artifact that this revocation does not name, and ES admits it.",
	"To stop a publisher from doing that, take away its right to publish: remove its entry from AGS's `authorization.allowed_spiffe_path_prefixes`, or for a `user/<name>` caller revoke the name with step 9 of [.runbooks/system/Governed Execution ES Remote Alpha User Identity.md](Governed%20Execution%20ES%20Remote%20Alpha%20User%20Identity.md).",
	"Then revoke with step 2 each copy it already published.",
	"Revoking the AGS signer stops every artifact at once.",
}

var trustModelRevokedField = regexp.MustCompile("`json:\"(revoked_[a-z_]+)\"`")

// TestRevocationRunbookSaysWhatARevocationDoesNotCover keeps the revocation
// runbook's limit true: the runbook says a revocation does not cover the same
// bytes published as another artifact, the facts it relies on hold (the
// inputs of the artifact digest, AGS's publish allowlist, the user revoke
// step), and EGS's trust model still has no revocation list other than
// artifacts and signers. A new list, such as one for payload digests, fails
// here until the runbook says what it covers.
func TestRevocationRunbookSaysWhatARevocationDoesNotCover(t *testing.T) {
	runbook := compactText(mustRead(t, revocationRunbook))
	for _, sentence := range revocationScopeSentences {
		if count := strings.Count(runbook, sentence); count != 1 {
			t.Errorf("%s carries %q %d times, want once", revocationRunbook, sentence, count)
		}
	}
	assertContainsAll(t, "artifact digest inputs", compactText(mustRead(t, ".docs/system_overview/contracts.md")),
		"AGS derives `artifact_digest` separately from deterministic package identity inputs: `payload_digest`, `artifact_type`, `intent_digest`, and the publisher, which AGS takes from the verified caller identity of the publish request and never from the request body (claims schema `v2`, section 3).")
	assertContainsAll(t, "AGS publish allowlist", compactText(mustRead(t, ".docs/system_overview/configuration.md")),
		"`authorization.allowed_spiffe_path_prefixes` must contain the SPIFFE path prefixes allowed to call `POST /v1/artifacts:publish`")
	userIdentity := compactText(mustRead(t, ".runbooks/system/Governed Execution ES Remote Alpha User Identity.md"))
	assertContainsAll(t, "user revoke step", userIdentity,
		"### 9. Revoke",
		"removes every entry for `user/$NAME` from both allowlists")

	var fields []string
	for _, match := range trustModelRevokedField.FindAllStringSubmatch(mustRead(t, "egs/contract/trustmodel.go"), -1) {
		fields = append(fields, match[1])
	}
	slices.Sort(fields)
	fields = slices.Compact(fields)
	if got, want := strings.Join(fields, ","), "revoked_artifacts,revoked_signers"; got != want {
		t.Errorf("EGS's trust model has the revocation lists %s, want %s; a new list changes what a revocation covers, so update the revocation runbook's limit with it", got, want)
	}
}
