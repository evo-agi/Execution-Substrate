package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	evidencev1 "execution-substrate/internal/contracts/evidence/v1"
	"execution-substrate/internal/testutil"
)

// TestClaimsSchemaMoveRollbackWarningGivesTheSchemaV1Digest holds the rollback
// paragraph of "Claims Schema v2 Move" in
// .docs/system_overview/remote_supported_host_alpha.md (audit 01 of PR #99,
// F99-3): a rollback to schema v1 drops every revocation added after the move,
// so before a rollback the schema v1 digest of each artifact revoked since
// then has to be revoked, or the rollback must not happen. The paragraph
// gives the schema v1 digest as a formula an operator follows by hand. The
// test fills it in with the payload digest, artifact type and intent digest
// of the two records that the AGS of trunk_dev f173058 (claims schema v1)
// sealed in testdata/claims-v1-registry, and requires the digests that AGS
// gave them.
func TestClaimsSchemaMoveRollbackWarningGivesTheSchemaV1Digest(t *testing.T) {
	section := testutil.Section(t, testutil.Read(t, ".docs/system_overview/remote_supported_host_alpha.md"), "## Claims Schema v2 Move\n", "\n## ")
	testutil.ContainsAll(t, "Claims Schema v2 Move", testutil.Compact(section),
		"A rollback also drops every revocation added after the move.",
		"So before you roll back, add to `revoked_artifacts` the schema `v1` digest of each artifact revoked since the move, and restart EGS and then ES.",
		"That digest is `sha256:` and the lower-case hex SHA-256 of `{",
		"}`, in that order and without spaces, with the three values from the artifact's schema `v2` record.",
		"If you cannot derive it for every such artifact, do not roll back.",
	)
	formulas := regexp.MustCompile("`(\\{\"schema_version\":[^`]*\\})`").FindAllStringSubmatch(section, -1)
	if len(formulas) != 1 {
		t.Fatalf("Claims Schema v2 Move gives %d digest formulas, want 1", len(formulas))
	}
	formula := formulas[0][1]

	f := newFixture(t)
	entries := f.index()
	for _, want := range []string{operatorV1Digest, controlPlaneV1Digest} {
		discovery := f.readJSONBlob(entries[want].DiscoveryDigest)
		evidence := f.readJSONBlob(discovery["evidence"].(map[string]any)["digest"].(string))
		var claims evidencev1.Claims
		if err := json.Unmarshal(mustMarshal(t, evidence["claims"]), &claims); err != nil {
			t.Fatal(err)
		}
		id := claims.Package.Identity
		filled := formula
		for placeholder, value := range map[string]string{
			"<payload digest>": id.PayloadDigest,
			"<artifact type>":  id.ArtifactType,
			"<intent digest>":  id.IntentDigest,
		} {
			if strings.Count(filled, `"`+placeholder+`"`) != 1 {
				t.Fatalf("the formula %s does not name %s exactly once, as a JSON string", formula, placeholder)
			}
			filled = strings.Replace(filled, `"`+placeholder+`"`, string(mustMarshal(t, value)), 1)
		}
		sum := sha256.Sum256([]byte(filled))
		if got := "sha256:" + hex.EncodeToString(sum[:]); got != want {
			t.Errorf("the formula gives %s for the record AGS sealed under schema v1 as %s", got, want)
		}
	}
}
