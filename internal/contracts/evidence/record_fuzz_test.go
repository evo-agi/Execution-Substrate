package evidence

// FuzzArtifactEvidenceRecord checks the artifact evidence record against
// arbitrary JSON and against mutations of each signed claims field:
//
//   - no reader, validator, canonicalizer or verifier panics or hangs on any
//     input;
//   - what the JSON reader accepts, written out and read again, is the same
//     value;
//   - the signed bytes depend only on the signed value: the same value gives
//     the same bytes each time, and a value changed in any signed field gives
//     other bytes;
//   - a signed record whose signed field changed is refused, and a signed
//     record that did not change is accepted.
//
// The signed bytes exclude the seal (see ArtifactEvidence.CanonicalBytes).
// Values that differ only in white space around a normalized string or in
// the order of a normalized list are the same signed value, so the mutation
// compares the normalized field content rather than the raw spelling.
//
// To fuzz:
//   go test ./internal/contracts/evidence/ -run '^$' -fuzz '^FuzzArtifactEvidenceRecord$' -fuzztime 10m

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

var (
	fuzzEvidencePrivateKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	fuzzEvidencePublicKey  = fuzzEvidencePrivateKey.Public().(ed25519.PublicKey)
)

const (
	fuzzEvidenceKeyID     = "artifact-evidence-fuzz-signer"
	fuzzEvidenceAlgorithm = "ed25519"
)

const (
	fuzzEvidencePayloadDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	fuzzEvidenceIntentDigest  = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	fuzzEvidenceBuildDigest   = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
	fuzzEvidenceDerivDigest   = "sha256:4444444444444444444444444444444444444444444444444444444444444444"
)

func fuzzEvidenceBaseRecord(tb testing.TB) ArtifactEvidence {
	tb.Helper()
	const principal = "spiffe://execution.internal/operator/local"
	identity, err := NewArtifactIdentity(fuzzEvidencePayloadDigest, "static-script", fuzzEvidenceIntentDigest, principal)
	if err != nil {
		tb.Fatalf("new artifact identity: %v", err)
	}
	return ArtifactEvidence{Claims: Claims{
		SchemaVersion: Version,
		Package: PackageClaims{
			Identity: identity,
			Publication: Publication{
				BuilderService:  "artifact-governance",
				Invoker:         Invoker{Service: "operator/local", Principal: principal},
				PolicyDecisions: []PolicyDecision{{Rule: "allow", Result: "applied"}},
				BuildLogDigest:  fuzzEvidenceBuildDigest,
			},
		},
		Admission: AdmissionClaims{
			Authorization: AuthorizationClaims{Derivation: DerivationAuthorization{
				DerivationSpecDigest: fuzzEvidenceDerivDigest,
				OutputID:             "runtime",
			}},
			Execution: ExecutionClaims{
				Runtime: ExecutionRuntime{
					EnvironmentVariables: []string{"APP_MODE"},
					RequiredCapabilities: []string{"capability-a"},
					MountTargets:         []string{"/execution/mounts/a"},
				},
				Workload: ExecutionWorkload{TargetPlatform: "docker"},
				Access:   ExecutionAccess{NetworkAccess: true},
			},
		},
	}}
}

func fuzzEvidenceSignedRecord(tb testing.TB, record ArtifactEvidence) ArtifactEvidence {
	tb.Helper()
	canonical, err := record.CanonicalBytes()
	if err != nil {
		tb.Fatalf("canonical bytes of the base record: %v", err)
	}
	record.Seal = NewSeal(canonical, fuzzEvidenceKeyID, fuzzEvidenceAlgorithm,
		base64.StdEncoding.EncodeToString(ed25519.Sign(fuzzEvidencePrivateKey, canonical)))
	if err := Verify(record, fuzzEvidenceKeyID, fuzzEvidenceAlgorithm, fuzzEvidencePublicKey); err != nil {
		tb.Fatalf("verify the signed base record: %v", err)
	}
	return record
}

func fuzzDigestOf(content string) string {
	return ContentDigest([]byte(content))
}

func fuzzNonBlank(content string, fallback string) string {
	if strings.TrimSpace(content) != "" {
		return content
	}
	return fallback
}

func fuzzAppendUniqueString(values []string, content string) []string {
	candidate := strings.TrimSpace(content)
	used := func(value string) bool {
		for _, existing := range values {
			if strings.TrimSpace(existing) == value {
				return true
			}
		}
		return false
	}
	for used(candidate) {
		candidate += "-x"
	}
	out := append([]string(nil), values...)
	return append(out, candidate)
}

func fuzzRedriveArtifactDigest(record *ArtifactEvidence) {
	identity := record.Claims.Package.Identity
	digest, err := DeriveArtifactDigest(identity.PayloadDigest, identity.ArtifactType, identity.IntentDigest, identity.PublisherPrincipal)
	if err == nil {
		record.Claims.Package.Identity.ArtifactDigest = digest
	}
}

func fuzzPolicyDecisionsEqual(left, right []PolicyDecision) bool {
	leftNormalized := normalizePolicyDecisions(left)
	rightNormalized := normalizePolicyDecisions(right)
	if len(leftNormalized) != len(rightNormalized) {
		return false
	}
	for i := range leftNormalized {
		if strings.TrimSpace(leftNormalized[i].Rule) != strings.TrimSpace(rightNormalized[i].Rule) ||
			strings.TrimSpace(leftNormalized[i].Result) != strings.TrimSpace(rightNormalized[i].Result) {
			return false
		}
	}
	return true
}

// evidenceFuzzMutation changes one signed claims field and reports whether
// the field's normalized content changed. A mutation that leaves the
// normalized content equal is an unchanged signed value.
type evidenceFuzzMutation struct {
	name   string
	mutate func(*ArtifactEvidence, string) bool
}

var evidenceFuzzMutations = []evidenceFuzzMutation{
	{"claims.schema_version", func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.SchemaVersion)
		e.Claims.SchemaVersion = content
		return strings.TrimSpace(content) != before
	}},
	{"claims.package.identity.artifact_digest", func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Package.Identity.ArtifactDigest)
		e.Claims.Package.Identity.ArtifactDigest = fuzzDigestOf(content)
		return strings.TrimSpace(e.Claims.Package.Identity.ArtifactDigest) != before
	}},
	{"claims.package.identity.payload_digest", func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Package.Identity.PayloadDigest)
		e.Claims.Package.Identity.PayloadDigest = fuzzDigestOf(content)
		fuzzRedriveArtifactDigest(e)
		return strings.TrimSpace(e.Claims.Package.Identity.PayloadDigest) != before
	}},
	{"claims.package.identity.artifact_type", func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Package.Identity.ArtifactType)
		e.Claims.Package.Identity.ArtifactType = fuzzNonBlank(content, before+"-fuzz")
		fuzzRedriveArtifactDigest(e)
		return strings.TrimSpace(e.Claims.Package.Identity.ArtifactType) != before
	}},
	{"claims.package.identity.intent_digest", func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Package.Identity.IntentDigest)
		e.Claims.Package.Identity.IntentDigest = fuzzDigestOf(content)
		fuzzRedriveArtifactDigest(e)
		return strings.TrimSpace(e.Claims.Package.Identity.IntentDigest) != before
	}},
	{"claims.package.identity.publisher_principal", func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Package.Identity.PublisherPrincipal)
		next := fuzzNonBlank(content, before+"-fuzz")
		e.Claims.Package.Identity.PublisherPrincipal = next
		e.Claims.Package.Publication.Invoker.Principal = next
		fuzzRedriveArtifactDigest(e)
		return strings.TrimSpace(next) != before
	}},
	{"claims.package.publication.builder_service", func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Package.Publication.BuilderService)
		e.Claims.Package.Publication.BuilderService = fuzzNonBlank(content, before+"-fuzz")
		return strings.TrimSpace(e.Claims.Package.Publication.BuilderService) != before
	}},
	{"claims.package.publication.invoker.service", func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Package.Publication.Invoker.Service)
		e.Claims.Package.Publication.Invoker.Service = fuzzNonBlank(content, before+"-fuzz")
		return strings.TrimSpace(e.Claims.Package.Publication.Invoker.Service) != before
	}},
	{"claims.package.publication.invoker.principal", func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Package.Publication.Invoker.Principal)
		next := fuzzNonBlank(content, before+"-fuzz")
		e.Claims.Package.Publication.Invoker.Principal = next
		e.Claims.Package.Identity.PublisherPrincipal = next
		fuzzRedriveArtifactDigest(e)
		return strings.TrimSpace(next) != before
	}},
	{"claims.package.publication.policy_decisions", func(e *ArtifactEvidence, content string) bool {
		before := e.Claims.Package.Publication.PolicyDecisions
		e.Claims.Package.Publication.PolicyDecisions = []PolicyDecision{{Rule: content, Result: content}}
		return !fuzzPolicyDecisionsEqual(before, e.Claims.Package.Publication.PolicyDecisions)
	}},
	{"claims.package.publication.build_log_digest", func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Package.Publication.BuildLogDigest)
		e.Claims.Package.Publication.BuildLogDigest = fuzzDigestOf(content)
		return strings.TrimSpace(e.Claims.Package.Publication.BuildLogDigest) != before
	}},
	{"claims.admission.authorization.derivation.derivation_spec_digest", func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Admission.Authorization.Derivation.DerivationSpecDigest)
		e.Claims.Admission.Authorization.Derivation.DerivationSpecDigest = fuzzDigestOf(content)
		return strings.TrimSpace(e.Claims.Admission.Authorization.Derivation.DerivationSpecDigest) != before
	}},
	{"claims.admission.authorization.derivation.output_id", func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Admission.Authorization.Derivation.OutputID)
		e.Claims.Admission.Authorization.Derivation.OutputID = fuzzNonBlank(content, before+"-fuzz")
		return strings.TrimSpace(e.Claims.Admission.Authorization.Derivation.OutputID) != before
	}},
	{"claims.admission.execution.runtime.environment_variables", func(e *ArtifactEvidence, content string) bool {
		before := e.Claims.Admission.Execution.Runtime.EnvironmentVariables
		e.Claims.Admission.Execution.Runtime.EnvironmentVariables = fuzzAppendUniqueString(before, content)
		return true
	}},
	{"claims.admission.execution.runtime.required_capabilities", func(e *ArtifactEvidence, content string) bool {
		before := e.Claims.Admission.Execution.Runtime.RequiredCapabilities
		e.Claims.Admission.Execution.Runtime.RequiredCapabilities = fuzzAppendUniqueString(before, content)
		return true
	}},
	{"claims.admission.execution.runtime.mount_targets", func(e *ArtifactEvidence, content string) bool {
		before := e.Claims.Admission.Execution.Runtime.MountTargets
		e.Claims.Admission.Execution.Runtime.MountTargets = fuzzAppendUniqueString(before, content)
		return true
	}},
	{"claims.admission.execution.workload.target_platform", func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Admission.Execution.Workload.TargetPlatform)
		e.Claims.Admission.Execution.Workload.TargetPlatform = content
		return strings.TrimSpace(content) != before
	}},
	{"claims.admission.execution.access.network_access", func(e *ArtifactEvidence, _ string) bool {
		e.Claims.Admission.Execution.Access.NetworkAccess = !e.Claims.Admission.Execution.Access.NetworkAccess
		return true
	}},
}

// nilIfEmptySlice maps an empty slice to nil so that a JSON round trip
// compares an absent and an empty list as the same value. The evidence
// record treats an absent and an empty list alike (mount_targets is omitted
// when empty and an empty or absent list admits no mount).
func nilIfEmptySlice[T any](values []T) []T {
	if len(values) == 0 {
		return nil
	}
	return values
}

func fuzzEvidenceComparable(e ArtifactEvidence) ArtifactEvidence {
	e.Claims.Package.Publication.PolicyDecisions = nilIfEmptySlice(e.Claims.Package.Publication.PolicyDecisions)
	e.Claims.Admission.Execution.Runtime.EnvironmentVariables = nilIfEmptySlice(e.Claims.Admission.Execution.Runtime.EnvironmentVariables)
	e.Claims.Admission.Execution.Runtime.RequiredCapabilities = nilIfEmptySlice(e.Claims.Admission.Execution.Runtime.RequiredCapabilities)
	e.Claims.Admission.Execution.Runtime.MountTargets = nilIfEmptySlice(e.Claims.Admission.Execution.Runtime.MountTargets)
	return e
}

func FuzzArtifactEvidenceRecord(f *testing.F) {
	base := fuzzEvidenceBaseRecord(f)
	signed := fuzzEvidenceSignedRecord(f, base)
	validJSON, err := json.Marshal(signed)
	if err != nil {
		f.Fatalf("marshal the valid seed record: %v", err)
	}
	for _, seed := range [][]byte{
		validJSON,
		[]byte{},
		[]byte(`{}`),
		[]byte(`null`),
		[]byte(`[]`),
		[]byte(`"x"`),
		[]byte(`{"claims":{},"seal":{}}`),
		[]byte(`{"claims":{"schema_version":"v1"},"seal":{}}`),
		[]byte(" {\n} "),
		[]byte(`{"claims":{"unknown":true},"seal":{"extra":1}}`),
		[]byte(`{"claims":{"schema_version":"v2","package":{"identity":{}},"admission":{}},"seal":{"signature":"!!!"}}`),
	} {
		f.Add(seed, uint8(0), "changed")
	}
	for i := range evidenceFuzzMutations {
		f.Add(validJSON, uint8(i), "mutated-"+evidenceFuzzMutations[i].name)
	}
	f.Add(validJSON, uint8(0), Version) // an unchanged signed value
	f.Fuzz(func(t *testing.T, raw []byte, field uint8, content string) {
		// Statements 1 and 2: arbitrary JSON through every function and the
		// JSON reader/writer round trip.
		text := string(raw)
		_ = validateDigest(text)
		_, _ = DeriveArtifactDigest(text, text, text, text)
		_, _ = NewArtifactIdentity(text, text, text, text)
		_ = ContentDigest(raw)
		_ = normalizeStringSet([]string{text})
		_ = normalizePolicyDecisions([]PolicyDecision{{Rule: text, Result: text}})
		_ = NewSeal(raw, text, text, text)

		var decoded ArtifactEvidence
		if err := json.Unmarshal(raw, &decoded); err == nil {
			_ = decoded.Validate()
			_ = decoded.Claims.Validate()
			_, _ = decoded.Claims.CanonicalBytes()
			_ = Verify(decoded, fuzzEvidenceKeyID, fuzzEvidenceAlgorithm, fuzzEvidencePublicKey)
			if canonical, canonicalErr := decoded.CanonicalBytes(); canonicalErr == nil {
				again, againErr := decoded.CanonicalBytes()
				if againErr != nil || !bytes.Equal(canonical, again) {
					t.Fatalf("canonical bytes are not deterministic for %q: %v vs %v", raw, canonical, again)
				}
			}
			encoded, marshalErr := json.Marshal(decoded)
			if marshalErr != nil {
				t.Fatalf("the reader accepted %q but marshaling failed: %v", raw, marshalErr)
			}
			var reread ArtifactEvidence
			if rereadErr := json.Unmarshal(encoded, &reread); rereadErr != nil {
				t.Fatalf("the reader accepted %q, which was written as %q but could not be read again: %v", raw, encoded, rereadErr)
			}
			if !reflect.DeepEqual(fuzzEvidenceComparable(decoded), fuzzEvidenceComparable(reread)) {
				t.Fatalf("the reader accepted %q, written out and read again gave another value:\n before %+v\n after  %+v", raw, decoded, reread)
			}
			// The reread value must keep the same canonical bytes when valid.
			if first, firstErr := decoded.CanonicalBytes(); firstErr == nil {
				if second, secondErr := reread.CanonicalBytes(); secondErr != nil || !bytes.Equal(first, second) {
					t.Fatalf("rereading %q changed its canonical bytes: %q then %q (%v)", raw, first, second, secondErr)
				}
			}
		}

		// Statements 3 and 4: sign one valid record, then change one signed
		// field to the content the fuzzer chose.
		baseCanonical, err := signed.CanonicalBytes()
		if err != nil {
			t.Fatalf("canonical bytes of the signed base record: %v", err)
		}
		if deterministic, err := signed.CanonicalBytes(); err != nil || !bytes.Equal(baseCanonical, deterministic) {
			t.Fatalf("canonical bytes of the same record differ: %q then %q (%v)", baseCanonical, deterministic, err)
		}
		mutation := evidenceFuzzMutations[int(field)%len(evidenceFuzzMutations)]
		mutated := signed
		changed := mutation.mutate(&mutated, content)
		mutatedCanonical, canonicalErr := mutated.CanonicalBytes()
		if canonicalErr == nil {
			if changed && bytes.Equal(baseCanonical, mutatedCanonical) {
				t.Fatalf("changed signed field %s to %q but the signed bytes stayed %s", mutation.name, content, baseCanonical)
			}
			if !changed && !bytes.Equal(baseCanonical, mutatedCanonical) {
				t.Fatalf("unchanged signed field %s gave other signed bytes %s, want %s", mutation.name, mutatedCanonical, baseCanonical)
			}
			if deterministic, err := mutated.CanonicalBytes(); err != nil || !bytes.Equal(mutatedCanonical, deterministic) {
				t.Fatalf("canonical bytes after changing %s differ between calls: %q then %q (%v)", mutation.name, mutatedCanonical, deterministic, err)
			}
		}
		verifyErr := Verify(mutated, fuzzEvidenceKeyID, fuzzEvidenceAlgorithm, fuzzEvidencePublicKey)
		if changed {
			if verifyErr == nil {
				t.Fatalf("a record signed with %s and changed in %s to %q was accepted", fuzzEvidenceKeyID, mutation.name, content)
			}
			if canonicalErr == nil && verifyErr.Error() != "content digest mismatch" {
				t.Fatalf("a record signed and changed in %s to %q was refused by %v, want content digest mismatch", mutation.name, content, verifyErr)
			}
		} else if verifyErr != nil {
			t.Fatalf("a signed record whose %s did not change was refused: %v", mutation.name, verifyErr)
		}

		// The untouched signed record must be accepted every time.
		if err := Verify(signed, fuzzEvidenceKeyID, fuzzEvidenceAlgorithm, fuzzEvidencePublicKey); err != nil {
			t.Fatalf("the signed record does not verify: %v", err)
		}
	})
}
