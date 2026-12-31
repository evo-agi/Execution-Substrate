package evidence

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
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
	signed.Seal = sealed(t, canonical, "ags-artifact-signer", privateKey)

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
	record.Claims.Admission.Authorization.Derivation.OutputID = "   "
	if err := record.Validate(); err == nil || !strings.Contains(err.Error(), "output_id") {
		t.Fatalf("expected whitespace-only output_id error, got %v", err)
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
	record.Claims.SchemaVersion = " v1 "
	if err := record.Claims.Validate(); !errors.Is(err, ErrRetiredClaimsSchema) {
		t.Fatalf("a padded schema v1 record must be refused as retired, got %v", err)
	}
	record.Claims.SchemaVersion = " v1 "
	if _, err := record.Claims.CanonicalBytes(); !errors.Is(err, ErrRetiredClaimsSchema) {
		t.Fatalf("CanonicalBytes must refuse a retired record, got %v", err)
	}
	record.Claims.SchemaVersion = " v2 "
	if err := record.Claims.Validate(); err != nil {
		t.Fatalf("a padded schema v2 version must validate: %v", err)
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

func TestPackageIdentityKeepsPayloadAndArtifactDigestDistinct(t *testing.T) {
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

func requireNoError(t *testing.T, err error, context string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", context, err)
	}
}

func requireError(t *testing.T, err error, want, context string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("%s: got %v, want error containing %q", context, err, want)
	}
}

// sealed is evidencetest.Seal, which this package can't import from its own
// tests.
func sealed(t testing.TB, canonical []byte, keyID string, key ed25519.PrivateKey) Seal {
	t.Helper()
	signed, err := SignedBytes(canonical)
	if err != nil {
		t.Fatal(err)
	}
	return NewSeal(canonical, keyID, "ed25519", base64.StdEncoding.EncodeToString(ed25519.Sign(key, signed)))
}

func signedMountTargetsTestRecord(t *testing.T) (ArtifactEvidence, ed25519.PublicKey) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	requireNoError(t, err, "generate key")
	record := mountTargetsTestRecord(t, nil)
	canonical, err := record.CanonicalBytes()
	requireNoError(t, err, "canonicalize record")
	record.Seal = sealed(t, canonical, "ags-artifact-signer", privateKey)
	return record, publicKey
}

// The signature is over the statement about the record. A signature by the same
// key over anything else that speaks of the record is refused, and one over the
// record itself, as AGS signed before, has its own error.
func TestVerifyTakesASignatureOverTheStatementOnly(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	requireNoError(t, err, "generate key")
	_, otherKey, err := ed25519.GenerateKey(nil)
	requireNoError(t, err, "generate another key")
	record := mountTargetsTestRecord(t, nil)
	canonical, err := record.CanonicalBytes()
	requireNoError(t, err, "canonicalize record")
	digest := ContentDigest(canonical)
	statement := `{"schema":{"name":"execution-substrate.signed-statement","version":"v1"},"document":{"kind":"artifact-evidence","digest":"` + digest + `"}}`
	verify := func(key ed25519.PrivateKey, message string) error {
		record.Seal = NewSeal(canonical, "ags-artifact-signer", "ed25519", base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(message))))
		return Verify(record, "ags-artifact-signer", "ed25519", publicKey)
	}
	requireNoError(t, verify(privateKey, statement), "the statement")
	if err := verify(privateKey, string(canonical)); !errors.Is(err, ErrRetiredSeal) {
		t.Errorf("the record itself: got %v, want ErrRetiredSeal", err)
	}
	for name, c := range map[string]struct {
		key     ed25519.PrivateKey
		message string
	}{
		"the statement, by another key":     {otherKey, statement},
		"the record itself, by another key": {otherKey, string(canonical)},
		"a statement of another kind":       {privateKey, strings.Replace(statement, "artifact-evidence", "trust-model", 1)},
		"a statement of another version":    {privateKey, strings.Replace(statement, `"v1"`, `"v2"`, 1)},
		"the digest alone":                  {privateKey, digest},
		"a statement about another record":  {privateKey, strings.Replace(statement, digest, ContentDigest([]byte("{}")), 1)},
	} {
		if err := verify(c.key, c.message); err == nil || errors.Is(err, ErrRetiredSeal) || err.Error() != "signature verification failed" {
			t.Errorf("%s: got %v, want the plain refusal", name, err)
		}
	}
	// A record changed after it was sealed the old way is refused plainly, also
	// when its content digest was changed to fit.
	_ = verify(privateKey, string(canonical))
	record.Claims.Admission.Execution.Access.NetworkAccess = !record.Claims.Admission.Execution.Access.NetworkAccess
	requireError(t, Verify(record, "ags-artifact-signer", "ed25519", publicKey), "content digest mismatch", "a changed record")
	changed, err := record.CanonicalBytes()
	requireNoError(t, err, "canonicalize the changed record")
	record.Seal.ContentDigest = ContentDigest(changed)
	requireError(t, Verify(record, "ags-artifact-signer", "ed25519", publicKey), "signature verification failed", "a changed record with its own digest")
}

func TestArtifactEvidenceValidateRequiresEverySealField(t *testing.T) {
	record, _ := signedMountTargetsTestRecord(t)
	requireNoError(t, record.Validate(), "fixture")
	for _, field := range []struct {
		name string
		set  func(*Seal, string)
	}{
		{"algorithm", func(s *Seal, value string) { s.Algorithm = value }},
		{"key_id", func(s *Seal, value string) { s.KeyID = value }},
		{"content_digest", func(s *Seal, value string) { s.ContentDigest = value }},
		{"signature", func(s *Seal, value string) { s.Signature = value }},
	} {
		for _, value := range []string{"", "   "} {
			candidate := record
			field.set(&candidate.Seal, value)
			requireError(t, candidate.Validate(), "seal."+field.name+" is required", field.name+" "+strconv.Quote(value))
		}
	}
	for _, digest := range []string{
		strings.Repeat("a", 64),
		"not-a-digest",
		"sha256:" + strings.Repeat("a", 62),
		"sha256:" + strings.Repeat("a", 66),
		"sha256:" + strings.Repeat("g", 64),
	} {
		candidate := record
		candidate.Seal.ContentDigest = digest
		requireError(t, candidate.Validate(), "seal.content_digest", digest)
	}
}

func TestNewSealAndVerifyNormalizeSurroundingSpace(t *testing.T) {
	record, publicKey := signedMountTargetsTestRecord(t)
	canonical, err := record.CanonicalBytes()
	requireNoError(t, err, "canonicalize record")
	if record.Seal.ContentDigest != ContentDigest(canonical) {
		t.Fatalf("seal digest = %q, want %q", record.Seal.ContentDigest, ContentDigest(canonical))
	}
	seal := NewSeal(canonical, "  ags-artifact-signer\n", "\t ed25519 ", "  "+record.Seal.Signature+"  ")
	if seal.KeyID != "ags-artifact-signer" || seal.Algorithm != "ed25519" || seal.Signature != record.Seal.Signature || seal.ContentDigest != record.Seal.ContentDigest {
		t.Fatalf("NewSeal did not trim and digest its inputs: %+v", seal)
	}
	padded := record
	padded.Seal = Seal{Algorithm: "  ed25519 ", KeyID: " ags-artifact-signer ", ContentDigest: " " + record.Seal.ContentDigest + "\n", Signature: "  " + record.Seal.Signature + " "}
	requireNoError(t, padded.Validate(), "padded seal fields")
	requireNoError(t, Verify(padded, "ags-artifact-signer\n", "ed25519 ", publicKey), "padded seal verify")
}

func TestVerifyRefusesMismatchedSealAndInvalidClaims(t *testing.T) {
	record, publicKey := signedMountTargetsTestRecord(t)
	requireNoError(t, Verify(record, "ags-artifact-signer", "ed25519", publicKey), "fixture")
	for _, test := range []struct {
		name, keyID, algorithm string
		mutate                 func(*ArtifactEvidence)
	}{
		{"wrong key id", "other-signer", "ed25519", nil},
		{"wrong algorithm", "ags-artifact-signer", "rsa", nil},
		{"wrong content digest", "ags-artifact-signer", "ed25519", func(e *ArtifactEvidence) { e.Seal.ContentDigest = ContentDigest([]byte("other bytes")) }},
		{"malformed signature", "ags-artifact-signer", "ed25519", func(e *ArtifactEvidence) { e.Seal.Signature = "not base64!" }},
		{"wrong signature", "ags-artifact-signer", "ed25519", func(e *ArtifactEvidence) {
			e.Seal.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
		}},
	} {
		candidate := record
		if test.mutate != nil {
			test.mutate(&candidate)
		}
		if err := Verify(candidate, test.keyID, test.algorithm, publicKey); err == nil {
			t.Fatalf("%s: Verify accepted the evidence", test.name)
		}
	}
	invalidClaims := record
	invalidClaims.Claims.SchemaVersion = "v1"
	if err := Verify(invalidClaims, "ags-artifact-signer", "ed25519", publicKey); !errors.Is(err, ErrRetiredClaimsSchema) {
		t.Fatalf("invalid claims: expected ErrRetiredClaimsSchema, got %v", err)
	}
}

func TestValidateRejectsMalformedDigestsAndRequiredFields(t *testing.T) {
	for _, test := range []struct {
		name string
		set  func(*Claims)
	}{
		{"derivation_spec_digest", func(c *Claims) { c.Admission.Authorization.Derivation.DerivationSpecDigest = "sha256:short" }},
		{"build_log_digest", func(c *Claims) { c.Package.Publication.BuildLogDigest = "not-a-digest" }},
	} {
		record := mountTargetsTestRecord(t, nil)
		test.set(&record.Claims)
		if err := record.Claims.Validate(); err == nil {
			t.Fatalf("%s: malformed digest accepted", test.name)
		}
	}
	for _, test := range []struct {
		field, value string
		set          func(*Claims, string)
	}{
		{"claims.package.publication.builder_service", "", func(c *Claims, v string) { c.Package.Publication.BuilderService = v }},
		{"claims.package.publication.builder_service", "   ", func(c *Claims, v string) { c.Package.Publication.BuilderService = v }},
		{"claims.package.publication.invoker.service", "", func(c *Claims, v string) { c.Package.Publication.Invoker.Service = v }},
		{"claims.package.publication.invoker.service", "   ", func(c *Claims, v string) { c.Package.Publication.Invoker.Service = v }},
	} {
		record := mountTargetsTestRecord(t, nil)
		test.set(&record.Claims, test.value)
		requireError(t, record.Claims.Validate(), test.field, "missing "+test.field+" "+strconv.Quote(test.value))
	}
}

func TestClaimsValidateAcceptsOnlyEmptyOrDockerTargetPlatform(t *testing.T) {
	for _, test := range []struct {
		value string
		valid bool
	}{
		{"", true}, {"docker", true}, {" docker ", true},
		{"kubernetes", false}, {"Docker", false}, {"docker2", false},
	} {
		record := mountTargetsTestRecord(t, nil)
		record.Claims.Admission.Execution.Workload.TargetPlatform = test.value
		err := record.Claims.Validate()
		if test.valid && err != nil {
			t.Fatalf("target_platform %q: expected valid, got %v", test.value, err)
		}
		if !test.valid {
			requireError(t, err, "target_platform", "target_platform "+strconv.Quote(test.value))
		}
	}
}

func TestCanonicalBytesTrimsAndNormalizesPaddedClaims(t *testing.T) {
	clean := mountTargetsTestRecord(t, []string{"/execution/mounts/a"})
	want, err := clean.CanonicalBytes()
	requireNoError(t, err, "canonicalize clean record")
	padded := mountTargetsTestRecord(t, []string{" /execution/mounts/a "})
	claims := &padded.Claims
	claims.SchemaVersion = "  " + Version + "  "
	claims.Package.Identity.ArtifactDigest = " " + claims.Package.Identity.ArtifactDigest + " "
	claims.Package.Identity.PayloadDigest = " " + claims.Package.Identity.PayloadDigest + "\n"
	claims.Package.Identity.ArtifactType = " " + claims.Package.Identity.ArtifactType + " "
	claims.Package.Identity.IntentDigest = " " + claims.Package.Identity.IntentDigest + "\t"
	claims.Package.Identity.PublisherPrincipal = " " + claims.Package.Identity.PublisherPrincipal + " "
	claims.Package.Publication.BuilderService = " " + claims.Package.Publication.BuilderService + " "
	claims.Package.Publication.Invoker.Service = "\t" + claims.Package.Publication.Invoker.Service + " "
	claims.Package.Publication.Invoker.Principal = claims.Package.Publication.Invoker.Principal + "\n"
	claims.Package.Publication.BuildLogDigest = " " + claims.Package.Publication.BuildLogDigest + " "
	claims.Package.Publication.PolicyDecisions = []PolicyDecision{{Rule: " allow ", Result: " applied "}}
	claims.Admission.Authorization.Derivation.DerivationSpecDigest = " " + claims.Admission.Authorization.Derivation.DerivationSpecDigest + " "
	claims.Admission.Authorization.Derivation.OutputID = "  " + claims.Admission.Authorization.Derivation.OutputID + " "
	claims.Admission.Execution.Workload.TargetPlatform = " " + claims.Admission.Execution.Workload.TargetPlatform + " "
	got, err := padded.CanonicalBytes()
	requireNoError(t, err, "padded record must validate")
	if string(got) != string(want) {
		t.Fatalf("padded record canonical bytes differ:\n got %s\nwant %s", got, want)
	}
}

func TestCanonicalBytesCarriesRuntimeFactsAndOmitsEmptyTargetPlatform(t *testing.T) {
	record := mountTargetsTestRecord(t, nil)
	record.Claims.Admission.Execution.Runtime.EnvironmentVariables = []string{" B ", "A"}
	record.Claims.Admission.Execution.Workload.TargetPlatform = "docker"
	record.Claims.Admission.Execution.Access.NetworkAccess = true
	canonical, err := record.CanonicalBytes()
	requireNoError(t, err, "canonicalize record")
	for _, want := range []string{`"environment_variables":["A","B"]`, `"target_platform":"docker"`, `"network_access":true`} {
		if !strings.Contains(string(canonical), want) {
			t.Fatalf("canonical bytes lack %s: %s", want, canonical)
		}
	}

	record = mountTargetsTestRecord(t, nil)
	record.Claims.Admission.Execution.Workload.TargetPlatform = ""
	record.Claims.Admission.Execution.Access.NetworkAccess = false
	canonical, err = record.CanonicalBytes()
	requireNoError(t, err, "canonicalize record without target platform")
	if strings.Contains(string(canonical), `"target_platform"`) {
		t.Fatalf("an empty target_platform must be omitted from canonical bytes: %s", canonical)
	}
	if !strings.Contains(string(canonical), `"network_access":false`) {
		t.Fatalf("canonical bytes lack network_access false: %s", canonical)
	}
}

func TestCanonicalBytesNormalizesPolicyDecisions(t *testing.T) {
	empty := mountTargetsTestRecord(t, nil)
	empty.Claims.Package.Publication.PolicyDecisions = nil
	canonical, err := empty.CanonicalBytes()
	requireNoError(t, err, "canonicalize record without policy decisions")
	if !strings.Contains(string(canonical), `"policy_decisions":[]`) {
		t.Fatalf("a record without policy decisions must encode an empty array: %s", canonical)
	}
	for _, test := range []struct {
		name      string
		decisions []PolicyDecision
		order     []string
	}{
		{"rules by trimmed rule", []PolicyDecision{{Rule: "a", Result: "allow"}, {Rule: " z", Result: "allow"}}, []string{`"rule":"a"`, `"rule":"z"`}},
		{"rules by trimmed rule reversed", []PolicyDecision{{Rule: " z", Result: "allow"}, {Rule: "a", Result: "allow"}}, []string{`"rule":"a"`, `"rule":"z"`}},
		{"same rule by trimmed result", []PolicyDecision{{Rule: "r", Result: " z"}, {Rule: "r", Result: "a"}}, []string{`"result":"a"`, `"result":"z"`}},
	} {
		record := mountTargetsTestRecord(t, nil)
		record.Claims.Package.Publication.PolicyDecisions = test.decisions
		canonical, err := record.CanonicalBytes()
		requireNoError(t, err, test.name)
		text, last := string(canonical), -1
		for _, want := range test.order {
			at := strings.Index(text, want)
			if at <= last {
				t.Fatalf("%s: canonical bytes do not order policy decisions as %q: %s", test.name, test.order, text)
			}
			last = at
		}
	}
}

func TestCanonicalBytesDoesNotModifyInputSlices(t *testing.T) {
	mounts := []string{"/mnt/b", "/mnt/a"}
	decisions := []PolicyDecision{{Rule: "z", Result: "allow"}, {Rule: "a", Result: "deny"}}
	env, capabilities := []string{"B", " A "}, []string{"b", "a"}
	record := mountTargetsTestRecord(t, mounts)
	record.Claims.Package.Publication.PolicyDecisions = decisions
	record.Claims.Admission.Execution.Runtime.EnvironmentVariables = env
	record.Claims.Admission.Execution.Runtime.RequiredCapabilities = capabilities
	wantMounts := append([]string(nil), mounts...)
	wantDecisions := append([]PolicyDecision(nil), decisions...)
	wantEnv := append([]string(nil), env...)
	wantCapabilities := append([]string(nil), capabilities...)
	_, err := record.CanonicalBytes()
	requireNoError(t, err, "canonicalize record")
	if !slices.Equal(record.Claims.Admission.Execution.Runtime.MountTargets, wantMounts) ||
		!slices.Equal(record.Claims.Package.Publication.PolicyDecisions, wantDecisions) ||
		!slices.Equal(record.Claims.Admission.Execution.Runtime.EnvironmentVariables, wantEnv) ||
		!slices.Equal(record.Claims.Admission.Execution.Runtime.RequiredCapabilities, wantCapabilities) {
		t.Fatalf("CanonicalBytes modified its input slices")
	}
}

func TestArtifactIdentityValidatesAndTrimsItsInputs(t *testing.T) {
	payloadDigest := "sha256:" + strings.Repeat("a", 64)
	intentDigest := "sha256:" + strings.Repeat("b", 64)
	artifactType, publisher := "static-script", "spiffe://execution.internal/user/alice"
	want, err := DeriveArtifactDigest(payloadDigest, artifactType, intentDigest, publisher)
	requireNoError(t, err, "derive artifact digest")
	for _, test := range []struct {
		name, payload, artifactType, intent, publisher, wantErr string
	}{
		{"invalid payload digest", "not-a-digest", artifactType, intentDigest, publisher, "payload_digest"},
		{"empty artifact type", payloadDigest, "", intentDigest, publisher, "artifact_type"},
		{"whitespace artifact type", payloadDigest, "   ", intentDigest, publisher, "artifact_type"},
		{"invalid intent digest", payloadDigest, artifactType, "not-a-digest", publisher, "intent_digest"},
	} {
		got, err := DeriveArtifactDigest(test.payload, test.artifactType, test.intent, test.publisher)
		if err == nil || got != "" {
			t.Fatalf("%s: got %q %v, want an error", test.name, got, err)
		}
		requireError(t, err, test.wantErr, test.name)
	}
	for _, test := range []struct {
		name, payload, artifactType, intent, publisher string
	}{
		{"payload", " " + payloadDigest + " ", artifactType, intentDigest, publisher},
		{"artifact type", payloadDigest, " " + artifactType + " ", intentDigest, publisher},
		{"intent", payloadDigest, artifactType, " " + intentDigest + "\t", publisher},
	} {
		got, err := DeriveArtifactDigest(test.payload, test.artifactType, test.intent, test.publisher)
		if err != nil || got != want {
			t.Fatalf("padded %s: got %q %v, want %q", test.name, got, err, want)
		}
	}
	if identity, err := NewArtifactIdentity("not-a-digest", artifactType, intentDigest, publisher); err == nil || identity != (ArtifactIdentity{}) {
		t.Fatalf("invalid payload digest: got %+v %v, want zero identity and an error", identity, err)
	}
	identity, err := NewArtifactIdentity(" "+payloadDigest+" ", " "+artifactType+" ", " "+intentDigest+" ", "\t"+publisher+"\n")
	requireNoError(t, err, "new artifact identity with padded inputs")
	if identity.ArtifactDigest != want || identity.PayloadDigest != payloadDigest || identity.ArtifactType != artifactType || identity.IntentDigest != intentDigest || identity.PublisherPrincipal != publisher {
		t.Fatalf("NewArtifactIdentity did not trim and derive its fields: %+v", identity)
	}
}
