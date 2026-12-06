package evidencev1

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestCanonicalBytesNormalizeSlicesAndVerifySeal(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	identity, err := NewArtifactIdentity(
		"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"static-script",
		"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		"spiffe://execution.internal/operator/local",
	)
	if err != nil {
		t.Fatalf("new artifact identity: %v", err)
	}

	record := ArtifactEvidence{
		Claims: Claims{
			SchemaVersion: Version,
			Package: PackageClaims{
				Identity: identity,
				Publication: Publication{
					BuilderService: "artifact-governance",
					Invoker: Invoker{
						Service:   "operator/local",
						Principal: "spiffe://execution.internal/operator/local",
					},
					PolicyDecisions: []PolicyDecision{
						{Rule: "z-last", Result: "allow"},
						{Rule: "a-first", Result: "allow"},
					},
					BuildLogDigest: "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
				},
			},
			Admission: AdmissionClaims{
				Authorization: AuthorizationClaims{
					Derivation: DerivationAuthorization{
						DerivationSpecDigest: "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
						OutputID:             "runtime",
					},
				},
				Execution: ExecutionClaims{
					Runtime: ExecutionRuntime{
						EnvironmentVariables: []string{"APP_MODE", "API_URL"},
						RequiredCapabilities: []string{"b", "a"},
					},
					Workload: ExecutionWorkload{
						TargetPlatform: "docker",
					},
					Access: ExecutionAccess{
						NetworkAccess: true,
					},
				},
			},
		},
	}

	canonical, err := record.CanonicalBytes()
	if err != nil {
		t.Fatalf("canonicalize record: %v", err)
	}

	signed := record
	signed.Seal = NewSeal(canonical, "ags-artifact-signer", "ed25519", base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, canonical)))

	if err := Verify(signed, "ags-artifact-signer", "ed25519", publicKey); err != nil {
		t.Fatalf("verify record: %v", err)
	}

	canonicalString := string(canonical)
	if strings.Index(canonicalString, `"rule":"a-first"`) > strings.Index(canonicalString, `"rule":"z-last"`) {
		t.Fatalf("expected policy decisions to be sorted in canonical bytes: %s", canonicalString)
	}
	if strings.Index(canonicalString, `"required_capabilities":["a","b"]`) == -1 {
		t.Fatalf("expected required_capabilities to be sorted in canonical bytes: %s", canonicalString)
	}
	if !strings.Contains(canonicalString, `"authorization":{"derivation"`) {
		t.Fatalf("expected canonical bytes to encode admission authorization claims: %s", canonicalString)
	}
	if strings.Contains(canonicalString, `"workload_binding"`) {
		t.Fatalf("expected canonical bytes to omit workload binding from authorization claims: %s", canonicalString)
	}
	if strings.Contains(canonicalString, `"producer_run_id"`) || strings.Contains(canonicalString, `"policy_version"`) || strings.Contains(canonicalString, `"expected_artifact_type"`) || strings.Contains(canonicalString, `"constraints"`) {
		t.Fatalf("expected canonical bytes to omit removed authorization residue: %s", canonicalString)
	}
	if !strings.Contains(canonicalString, `"execution":{"runtime"`) {
		t.Fatalf("expected canonical bytes to encode admission execution claims: %s", canonicalString)
	}
	if strings.Contains(canonicalString, `"parameters"`) || strings.Contains(canonicalString, `"workload_identity_id"`) || strings.Contains(canonicalString, `"service_name"`) || strings.Contains(canonicalString, `"artifact_class"`) || strings.Contains(canonicalString, `"workload_type"`) || strings.Contains(canonicalString, `"description"`) {
		t.Fatalf("expected canonical bytes to omit removed execution metadata: %s", canonicalString)
	}
	if strings.Contains(canonicalString, `"admission":{"runtime"`) {
		t.Fatalf("expected canonical bytes to omit the old mixed admission runtime shape: %s", canonicalString)
	}
}

func TestValidateRejectsMissingAuthorizationOutputID(t *testing.T) {
	identity, err := NewArtifactIdentity(
		"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"static-script",
		"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		"spiffe://execution.internal/operator/local",
	)
	if err != nil {
		t.Fatalf("new artifact identity: %v", err)
	}

	record := ArtifactEvidence{
		Claims: Claims{
			SchemaVersion: Version,
			Package: PackageClaims{
				Identity: identity,
				Publication: Publication{
					BuilderService: "artifact-governance",
					Invoker: Invoker{
						Service:   "operator/local",
						Principal: "spiffe://execution.internal/operator/local",
					},
					BuildLogDigest: "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
				},
			},
			Admission: AdmissionClaims{
				Authorization: AuthorizationClaims{
					Derivation: DerivationAuthorization{
						DerivationSpecDigest: "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
					},
				},
				Execution: ExecutionClaims{
					Workload: ExecutionWorkload{
						TargetPlatform: "docker",
					},
				},
			},
		},
		Seal: Seal{
			Algorithm:     "ed25519",
			KeyID:         "ags-artifact-signer",
			ContentDigest: "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
			Signature:     "ZmFrZQ==",
		},
	}

	if err := record.Validate(); err == nil || !strings.Contains(err.Error(), "output_id") {
		t.Fatalf("expected missing output_id error, got %v", err)
	}
}

func TestDeriveArtifactDigestUsesPackageIdentityOnly(t *testing.T) {
	payloadDigest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	intentDigest := "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	publisher := "spiffe://execution.internal/user/alice"
	first, err := DeriveArtifactDigest(
		payloadDigest,
		"static-script",
		intentDigest,
		publisher,
	)
	if err != nil {
		t.Fatalf("derive artifact digest: %v", err)
	}
	if first == payloadDigest {
		t.Fatalf("expected artifact_digest to be package identity, not the payload_digest shortcut %q", first)
	}

	second, err := DeriveArtifactDigest(
		payloadDigest,
		"static-script",
		intentDigest,
		publisher,
	)
	if err != nil {
		t.Fatalf("derive artifact digest again: %v", err)
	}
	if first != second {
		t.Fatalf("expected identical package identity inputs to produce stable artifact digests, got %q and %q", first, second)
	}

	changedIntent, err := DeriveArtifactDigest(
		payloadDigest,
		"static-script",
		"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		publisher,
	)
	if err != nil {
		t.Fatalf("derive artifact digest with changed intent: %v", err)
	}
	if first == changedIntent {
		t.Fatalf("expected intent digest to affect artifact identity, both were %q", first)
	}

	changedPayload, err := DeriveArtifactDigest(
		"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
		"static-script",
		intentDigest,
		publisher,
	)
	if err != nil {
		t.Fatalf("derive artifact digest with changed payload: %v", err)
	}
	if first == changedPayload {
		t.Fatalf("expected payload digest to affect artifact identity, both were %q", first)
	}

	changedArtifactType, err := DeriveArtifactDigest(
		payloadDigest,
		"archive/static-script",
		intentDigest,
		publisher,
	)
	if err != nil {
		t.Fatalf("derive artifact digest with changed artifact type: %v", err)
	}
	if first == changedArtifactType {
		t.Fatalf("expected artifact_type to affect artifact identity, both were %q", first)
	}

	// The same payload, type and intent from another publisher is another
	// artifact (claims schema v2): no publisher can take or block another
	// publisher's artifact digest.
	otherPublisher, err := DeriveArtifactDigest(payloadDigest, "static-script", intentDigest, "spiffe://execution.internal/user/mallory")
	if err != nil {
		t.Fatalf("derive artifact digest with another publisher: %v", err)
	}
	if first == otherPublisher {
		t.Fatalf("expected the publisher to affect artifact identity, both were %q", first)
	}
	for _, missing := range []string{"", "   "} {
		if _, err := DeriveArtifactDigest(payloadDigest, "static-script", intentDigest, missing); err == nil || !strings.Contains(err.Error(), "publisher_principal is required") {
			t.Fatalf("publisher %q: expected publisher_principal is required, got %v", missing, err)
		}
	}
	padded, err := DeriveArtifactDigest(payloadDigest, "static-script", intentDigest, "  "+publisher+"\n")
	if err != nil || padded != first {
		t.Fatalf("surrounding space must not change the publisher: %q %v, want %q", padded, err, first)
	}
}

// TestDeriveArtifactDigestPinsTheSchemaV2Rule pins the rule byte for byte, from
// a projection written out here rather than produced by the code under test:
// the SHA-256 of the compact JSON object with schema_version "v2",
// payload_digest, artifact_type, intent_digest and publisher_principal, in
// that order. The carry-over of revocations computes v2 digests with the same
// function, and contracts section 5 states this rule.
func TestDeriveArtifactDigestPinsTheSchemaV2Rule(t *testing.T) {
	projection := `{"schema_version":"v2","payload_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","artifact_type":"static-script","intent_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","publisher_principal":"spiffe://execution.internal/user/alice"}`
	sum := sha256.Sum256([]byte(projection))
	want := "sha256:" + hex.EncodeToString(sum[:])
	got, err := DeriveArtifactDigest(
		"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"static-script",
		"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"spiffe://execution.internal/user/alice",
	)
	if err != nil || got != want {
		t.Fatalf("schema v2 artifact digest = %q %v, want %q", got, err, want)
	}
}

func TestValidateRefusesARetiredSchemaV1Record(t *testing.T) {
	record := mountTargetsTestRecord(t, nil)
	record.Claims.SchemaVersion = "v1"
	err := record.Claims.Validate()
	if !errors.Is(err, ErrRetiredClaimsSchema) {
		t.Fatalf("a schema v1 record must be refused as retired, got %v", err)
	}
	if !strings.Contains(err.Error(), "publish the artifact again") {
		t.Fatalf("the refusal must say what to do: %v", err)
	}
	for _, other := range []string{"", "v3", "V2", "v2.0"} {
		record.Claims.SchemaVersion = other
		err := record.Claims.Validate()
		if err == nil || errors.Is(err, ErrRetiredClaimsSchema) || !strings.Contains(err.Error(), "schema_version must be v2") {
			t.Fatalf("schema_version %q: expected the plain version refusal, got %v", other, err)
		}
	}
}

func TestValidateRequiresTheIdentityPublisherToBeTheInvoker(t *testing.T) {
	record := mountTargetsTestRecord(t, nil)
	if err := record.Claims.Validate(); err != nil {
		t.Fatalf("fixture must validate: %v", err)
	}

	// Another invoker with an identity derived for the operator: the
	// identity names a publisher the record does not attribute.
	record.Claims.Package.Publication.Invoker = Invoker{Service: "user/mallory", Principal: "spiffe://execution.internal/user/mallory"}
	if err := record.Claims.Validate(); err == nil || !strings.Contains(err.Error(), "publisher_principal must equal claims.package.publication.invoker.principal") {
		t.Fatalf("an identity publisher other than the invoker must be refused, got %v", err)
	}

	// Rewriting only the identity's publisher breaks the derived digest.
	record = mountTargetsTestRecord(t, nil)
	record.Claims.Package.Identity.PublisherPrincipal = "spiffe://execution.internal/user/mallory"
	if err := record.Claims.Validate(); err == nil || !strings.Contains(err.Error(), "artifact_digest must match the derived package identity digest") {
		t.Fatalf("a publisher the digest was not derived from must be refused, got %v", err)
	}

	// Both rewritten, digest re-derived for the new publisher: a consistent
	// record of another artifact, with another digest.
	original := record.Claims.Package.Identity.ArtifactDigest
	mallory := "spiffe://execution.internal/user/mallory"
	identity, err := NewArtifactIdentity(record.Claims.Package.Identity.PayloadDigest, record.Claims.Package.Identity.ArtifactType, record.Claims.Package.Identity.IntentDigest, mallory)
	if err != nil {
		t.Fatal(err)
	}
	record = mountTargetsTestRecord(t, nil)
	record.Claims.Package.Identity = identity
	record.Claims.Package.Publication.Invoker = Invoker{Service: "user/mallory", Principal: mallory}
	if err := record.Claims.Validate(); err != nil {
		t.Fatalf("a consistent record for another publisher must validate: %v", err)
	}
	if identity.ArtifactDigest == original {
		t.Fatal("another publisher's record must carry another artifact digest")
	}

	// No publisher at all.
	record.Claims.Package.Identity.PublisherPrincipal = ""
	if err := record.Claims.Validate(); err == nil || !strings.Contains(err.Error(), "publisher_principal is required") {
		t.Fatalf("a record without an identity publisher must be refused, got %v", err)
	}
}

func TestWorkstreamBPackageIdentityKeepsPayloadAndArtifactDigestDistinct(t *testing.T) {
	payloadDigest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	identity, err := NewArtifactIdentity(
		payloadDigest,
		"static-script",
		"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"spiffe://execution.internal/operator/local",
	)
	if err != nil {
		t.Fatalf("new artifact identity: %v", err)
	}

	if identity.PayloadDigest != payloadDigest {
		t.Fatalf("expected identity to preserve payload digest %q, got %+v", payloadDigest, identity)
	}
	if identity.ArtifactDigest == identity.PayloadDigest {
		t.Fatalf("artifact_digest and payload_digest must not collapse into %q", identity.ArtifactDigest)
	}
}
