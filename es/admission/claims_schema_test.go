package admission

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"execution-substrate/internal/contracts/evidence"
)

// v1CanonicalClaims is the canonical claims form AGS signed before claims
// schema v2, written out here: schema_version "v1" and an identity without
// publisher_principal whose artifact digest is derived from the payload, the
// artifact type and the intent alone.
func v1CanonicalClaims(t *testing.T, record evidence.ArtifactEvidence) (string, string) {
	t.Helper()
	identity := record.Claims.Package.Identity
	projection := fmt.Sprintf(`{"schema_version":"v1","payload_digest":%q,"artifact_type":%q,"intent_digest":%q}`, identity.PayloadDigest, identity.ArtifactType, identity.IntentDigest)
	sum := sha256.Sum256([]byte(projection))
	v1Digest := "sha256:" + hex.EncodeToString(sum[:])
	v2Canonical, err := record.Claims.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	canonical := string(v2Canonical)
	for _, change := range [][2]string{
		{`{"schema_version":"v2",`, `{"schema_version":"v1",`},
		{`"artifact_digest":"` + identity.ArtifactDigest + `"`, `"artifact_digest":"` + v1Digest + `"`},
		{`,"publisher_principal":"` + identity.PublisherPrincipal + `"},`, `},`},
	} {
		if strings.Count(canonical, change[0]) != 1 {
			t.Fatalf("canonical claims no longer hold %s: %s", change[0], canonical)
		}
		canonical = strings.Replace(canonical, change[0], change[1], 1)
	}
	return canonical, v1Digest
}

// An artifact AGS published before claims schema v2 has a record signed by
// the trusted key, but its artifact digest does not name the publisher. ES
// refuses it with a message that says why and what to do, and before it uses
// anything the record says. Every other schema version gets the plain
// refusal.
func TestPrepareRefusesARecordOfTheRetiredClaimsSchemaV1(t *testing.T) {
	fixture := newPreparedArtifactFixture(t)
	service := fixture.service()

	canonical, v1Digest := v1CanonicalClaims(t, fixture.evidence)
	retired := fixture.evidence
	retired.Claims.SchemaVersion = "v1"
	retired.Claims.Package.Identity.ArtifactDigest = v1Digest
	retired.Claims.Package.Identity.PublisherPrincipal = ""
	retired.Seal = evidence.NewSeal([]byte(canonical), fixture.keyID, "ed25519", base64.StdEncoding.EncodeToString(ed25519.Sign(fixture.privateKey, []byte(canonical))))
	discovery := fixture.discovery
	discovery.Artifact.ArtifactDigest = v1Digest
	request := fixture.prepareRequest()
	request.Invocation.ArtifactDigest = v1Digest

	_, err := service.prepareArtifactFromDiscovery(t.Context(), request, fixture.trustModel, discoveredArtifactWithEvidence(t, discovery, retired))
	if err == nil || err.Status != http.StatusForbidden || err.Code != codeArtifactEvidenceInvalid {
		t.Fatalf("a schema v1 record must be refused as invalid evidence, got %+v", err)
	}
	// The text David approved (2026-12-07): what is wrong and the one thing
	// to do next; the background is in .docs/system_overview/contracts.md.
	if want := "artifact evidence uses retired claims schema v1: publish the artifact again and request it by its new artifact digest"; err.Message != want {
		t.Fatalf("the refusal of a schema v1 record says %q, want %q", err.Message, want)
	}

	for _, version := range []string{"", "v3", "V1", " v1x"} {
		other := fixture.evidence
		other.Claims.SchemaVersion = version
		_, err := service.prepareArtifactFromDiscovery(t.Context(), fixture.prepareRequest(), fixture.trustModel, discoveredArtifactWithEvidence(t, fixture.discovery, other))
		if err == nil || err.Code != codeArtifactEvidenceInvalid || err.Message != "artifact evidence is structurally invalid" {
			t.Fatalf("schema_version %q must get the plain refusal, got %+v", version, err)
		}
	}

	// Control: the same fixture in schema v2 prepares.
	if _, err := service.prepareArtifactFromDiscovery(t.Context(), fixture.prepareRequest(), fixture.trustModel, discoveredArtifactWithEvidence(t, fixture.discovery, fixture.evidence)); err != nil {
		t.Fatalf("the schema v2 fixture must prepare: %+v", err)
	}
}
