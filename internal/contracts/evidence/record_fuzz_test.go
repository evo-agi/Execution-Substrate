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
//   - a signed record whose signed field changed is refused (by its content
//     digest, and by its signature when the digest is updated), and a signed
//     record that did not change is accepted.
//
// The signed bytes exclude the seal (see ArtifactEvidence.CanonicalBytes).
// Values that differ only in white space around a normalized string or in
// the order of a normalized list are the same signed value, so the mutation
// compares the normalized field content rather than the raw spelling.
//
// To fuzz:
//   go test ./internal/contracts/evidence/ -run '^$' -fuzz '^FuzzArtifactEvidenceRecord$' -fuzztime 10m -fuzzminimizetime 1s
//
// A fuzz run minimizes interesting inputs by default; without a short
// -fuzzminimizetime a run can spend most of its time making one input smaller.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

var (
	fuzzEvidencePrivateKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	fuzzEvidencePublicKey  = fuzzEvidencePrivateKey.Public().(ed25519.PublicKey)
)

const (
	fuzzEvidenceKeyID          = "artifact-evidence-fuzz-signer"
	fuzzEvidenceOtherKeyID     = "artifact-evidence-fuzz-other-signer"
	fuzzEvidenceAlgorithm      = "ed25519"
	fuzzEvidenceOtherAlgorithm = "rsa"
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
				BuilderService: "artifact-governance",
				Invoker:        Invoker{Service: "operator/local", Principal: principal},
				PolicyDecisions: []PolicyDecision{
					{Rule: "allow", Result: "applied"},
					{Rule: "audit", Result: "recorded"},
					{Rule: "deny", Result: "refused"},
				},
				BuildLogDigest: fuzzEvidenceBuildDigest,
			},
		},
		Admission: AdmissionClaims{
			Authorization: AuthorizationClaims{Derivation: DerivationAuthorization{
				DerivationSpecDigest: fuzzEvidenceDerivDigest,
				OutputID:             "runtime",
			}},
			Execution: ExecutionClaims{
				Runtime: ExecutionRuntime{
					EnvironmentVariables: []string{"app_mode", "api_url", "log_level"},
					RequiredCapabilities: []string{"capability-a", "capability-b", "capability-c"},
					MountTargets: []string{
						"/execution/mounts/a",
						"/execution/mounts/b",
						"/execution/mounts/c",
					},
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

func fuzzFirstString(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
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

func fuzzSetPolicyDecisionAt(e *ArtifactEvidence, content string, changeRule bool, index int) bool {
	decisions := append([]PolicyDecision(nil), e.Claims.Package.Publication.PolicyDecisions...)
	if index < 0 || index >= len(decisions) {
		return false
	}
	if changeRule {
		before := strings.TrimSpace(decisions[index].Rule)
		next := fuzzNonBlank(content, before+"-fuzz")
		decisions[index].Rule = next
		e.Claims.Package.Publication.PolicyDecisions = decisions
		return strings.TrimSpace(next) != before
	}
	before := strings.TrimSpace(decisions[index].Result)
	next := fuzzNonBlank(content, before+"-fuzz")
	decisions[index].Result = next
	e.Claims.Package.Publication.PolicyDecisions = decisions
	return strings.TrimSpace(next) != before
}

func fuzzSetPolicyDecision(e *ArtifactEvidence, content string, changeRule bool) bool {
	return fuzzSetPolicyDecisionAt(e, content, changeRule, 0)
}

func fuzzSetLastPolicyDecision(e *ArtifactEvidence, content string, changeRule bool) bool {
	decisions := e.Claims.Package.Publication.PolicyDecisions
	if len(decisions) == 0 {
		return false
	}
	return fuzzSetPolicyDecisionAt(e, content, changeRule, len(decisions)-1)
}

func fuzzSetPolicyRule(e *ArtifactEvidence, content string) bool {
	return fuzzSetPolicyDecision(e, content, true)
}

func fuzzSetPolicyResult(e *ArtifactEvidence, content string) bool {
	return fuzzSetPolicyDecision(e, content, false)
}

func fuzzSetLastPolicyRule(e *ArtifactEvidence, content string) bool {
	return fuzzSetLastPolicyDecision(e, content, true)
}

func fuzzSetLastPolicyResult(e *ArtifactEvidence, content string) bool {
	return fuzzSetLastPolicyDecision(e, content, false)
}

// evidenceFuzzMutation changes one signed claims field and reports whether
// the field's normalized content changed. A mutation that leaves the
// normalized content equal is an unchanged signed value.
type evidenceFuzzMutation struct {
	name   string
	good   func(ArtifactEvidence) string
	mutate func(*ArtifactEvidence, string) bool
}

var evidenceFuzzMutations = []evidenceFuzzMutation{
	{"claims.schema_version", func(e ArtifactEvidence) string {
		return e.Claims.SchemaVersion
	}, func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.SchemaVersion)
		e.Claims.SchemaVersion = content
		return strings.TrimSpace(content) != before
	}},
	{"claims.package.identity.artifact_digest", func(e ArtifactEvidence) string {
		return e.Claims.Package.Identity.ArtifactDigest
	}, func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Package.Identity.ArtifactDigest)
		e.Claims.Package.Identity.ArtifactDigest = fuzzDigestOf(content)
		return strings.TrimSpace(e.Claims.Package.Identity.ArtifactDigest) != before
	}},
	{"claims.package.identity.payload_digest", func(e ArtifactEvidence) string {
		return e.Claims.Package.Identity.PayloadDigest
	}, func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Package.Identity.PayloadDigest)
		e.Claims.Package.Identity.PayloadDigest = fuzzDigestOf(content)
		fuzzRedriveArtifactDigest(e)
		return strings.TrimSpace(e.Claims.Package.Identity.PayloadDigest) != before
	}},
	{"claims.package.identity.artifact_type", func(e ArtifactEvidence) string {
		return e.Claims.Package.Identity.ArtifactType
	}, func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Package.Identity.ArtifactType)
		e.Claims.Package.Identity.ArtifactType = fuzzNonBlank(content, before+"-fuzz")
		fuzzRedriveArtifactDigest(e)
		return strings.TrimSpace(e.Claims.Package.Identity.ArtifactType) != before
	}},
	{"claims.package.identity.intent_digest", func(e ArtifactEvidence) string {
		return e.Claims.Package.Identity.IntentDigest
	}, func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Package.Identity.IntentDigest)
		e.Claims.Package.Identity.IntentDigest = fuzzDigestOf(content)
		fuzzRedriveArtifactDigest(e)
		return strings.TrimSpace(e.Claims.Package.Identity.IntentDigest) != before
	}},
	{"claims.package.identity.publisher_principal", func(e ArtifactEvidence) string {
		return e.Claims.Package.Identity.PublisherPrincipal
	}, func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Package.Identity.PublisherPrincipal)
		next := fuzzNonBlank(content, before+"-fuzz")
		e.Claims.Package.Identity.PublisherPrincipal = next
		e.Claims.Package.Publication.Invoker.Principal = next
		fuzzRedriveArtifactDigest(e)
		return strings.TrimSpace(next) != before
	}},
	{"claims.package.publication.builder_service", func(e ArtifactEvidence) string {
		return e.Claims.Package.Publication.BuilderService
	}, func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Package.Publication.BuilderService)
		e.Claims.Package.Publication.BuilderService = fuzzNonBlank(content, before+"-fuzz")
		return strings.TrimSpace(e.Claims.Package.Publication.BuilderService) != before
	}},
	{"claims.package.publication.invoker.service", func(e ArtifactEvidence) string {
		return e.Claims.Package.Publication.Invoker.Service
	}, func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Package.Publication.Invoker.Service)
		e.Claims.Package.Publication.Invoker.Service = fuzzNonBlank(content, before+"-fuzz")
		return strings.TrimSpace(e.Claims.Package.Publication.Invoker.Service) != before
	}},
	{"claims.package.publication.invoker.principal", func(e ArtifactEvidence) string {
		return e.Claims.Package.Publication.Invoker.Principal
	}, func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Package.Publication.Invoker.Principal)
		next := fuzzNonBlank(content, before+"-fuzz")
		e.Claims.Package.Publication.Invoker.Principal = next
		e.Claims.Package.Identity.PublisherPrincipal = next
		fuzzRedriveArtifactDigest(e)
		return strings.TrimSpace(next) != before
	}},
	{"claims.package.publication.policy_decisions[0].rule", func(e ArtifactEvidence) string {
		if len(e.Claims.Package.Publication.PolicyDecisions) == 0 {
			return ""
		}
		return e.Claims.Package.Publication.PolicyDecisions[0].Rule
	}, func(e *ArtifactEvidence, content string) bool {
		return fuzzSetPolicyRule(e, content)
	}},
	{"claims.package.publication.policy_decisions[0].result", func(e ArtifactEvidence) string {
		if len(e.Claims.Package.Publication.PolicyDecisions) == 0 {
			return ""
		}
		return e.Claims.Package.Publication.PolicyDecisions[0].Result
	}, func(e *ArtifactEvidence, content string) bool {
		return fuzzSetPolicyResult(e, content)
	}},
	{"claims.package.publication.policy_decisions[last].rule", func(e ArtifactEvidence) string {
		if len(e.Claims.Package.Publication.PolicyDecisions) == 0 {
			return ""
		}
		return e.Claims.Package.Publication.PolicyDecisions[len(e.Claims.Package.Publication.PolicyDecisions)-1].Rule
	}, func(e *ArtifactEvidence, content string) bool {
		return fuzzSetLastPolicyRule(e, content)
	}},
	{"claims.package.publication.policy_decisions[last].result", func(e ArtifactEvidence) string {
		if len(e.Claims.Package.Publication.PolicyDecisions) == 0 {
			return ""
		}
		return e.Claims.Package.Publication.PolicyDecisions[len(e.Claims.Package.Publication.PolicyDecisions)-1].Result
	}, func(e *ArtifactEvidence, content string) bool {
		return fuzzSetLastPolicyResult(e, content)
	}},
	{"claims.package.publication.build_log_digest", func(e ArtifactEvidence) string {
		return e.Claims.Package.Publication.BuildLogDigest
	}, func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Package.Publication.BuildLogDigest)
		e.Claims.Package.Publication.BuildLogDigest = fuzzDigestOf(content)
		return strings.TrimSpace(e.Claims.Package.Publication.BuildLogDigest) != before
	}},
	{"claims.admission.authorization.derivation.derivation_spec_digest", func(e ArtifactEvidence) string {
		return e.Claims.Admission.Authorization.Derivation.DerivationSpecDigest
	}, func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Admission.Authorization.Derivation.DerivationSpecDigest)
		e.Claims.Admission.Authorization.Derivation.DerivationSpecDigest = fuzzDigestOf(content)
		return strings.TrimSpace(e.Claims.Admission.Authorization.Derivation.DerivationSpecDigest) != before
	}},
	{"claims.admission.authorization.derivation.output_id", func(e ArtifactEvidence) string {
		return e.Claims.Admission.Authorization.Derivation.OutputID
	}, func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Admission.Authorization.Derivation.OutputID)
		e.Claims.Admission.Authorization.Derivation.OutputID = fuzzNonBlank(content, before+"-fuzz")
		return strings.TrimSpace(e.Claims.Admission.Authorization.Derivation.OutputID) != before
	}},
	{"claims.admission.execution.runtime.environment_variables", func(e ArtifactEvidence) string {
		return fuzzFirstString(e.Claims.Admission.Execution.Runtime.EnvironmentVariables)
	}, func(e *ArtifactEvidence, content string) bool {
		before := e.Claims.Admission.Execution.Runtime.EnvironmentVariables
		e.Claims.Admission.Execution.Runtime.EnvironmentVariables = fuzzAppendUniqueString(before, content)
		return true
	}},
	{"claims.admission.execution.runtime.required_capabilities", func(e ArtifactEvidence) string {
		return fuzzFirstString(e.Claims.Admission.Execution.Runtime.RequiredCapabilities)
	}, func(e *ArtifactEvidence, content string) bool {
		before := e.Claims.Admission.Execution.Runtime.RequiredCapabilities
		e.Claims.Admission.Execution.Runtime.RequiredCapabilities = fuzzAppendUniqueString(before, content)
		return true
	}},
	{"claims.admission.execution.runtime.mount_targets", func(e ArtifactEvidence) string {
		return fuzzFirstString(e.Claims.Admission.Execution.Runtime.MountTargets)
	}, func(e *ArtifactEvidence, content string) bool {
		before := e.Claims.Admission.Execution.Runtime.MountTargets
		e.Claims.Admission.Execution.Runtime.MountTargets = fuzzAppendUniqueString(before, content)
		return true
	}},
	{"claims.admission.execution.workload.target_platform", func(e ArtifactEvidence) string {
		return e.Claims.Admission.Execution.Workload.TargetPlatform
	}, func(e *ArtifactEvidence, content string) bool {
		before := strings.TrimSpace(e.Claims.Admission.Execution.Workload.TargetPlatform)
		e.Claims.Admission.Execution.Workload.TargetPlatform = content
		return strings.TrimSpace(content) != before
	}},
	{"claims.admission.execution.access.network_access", func(e ArtifactEvidence) string {
		return strconv.FormatBool(e.Claims.Admission.Execution.Access.NetworkAccess)
	}, func(e *ArtifactEvidence, _ string) bool {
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
	env := e.Claims.Admission.Execution.Runtime.EnvironmentVariables
	e.Claims.Admission.Execution.Runtime.EnvironmentVariables = nilIfEmptySlice(env)
	caps := e.Claims.Admission.Execution.Runtime.RequiredCapabilities
	e.Claims.Admission.Execution.Runtime.RequiredCapabilities = nilIfEmptySlice(caps)
	mounts := e.Claims.Admission.Execution.Runtime.MountTargets
	e.Claims.Admission.Execution.Runtime.MountTargets = nilIfEmptySlice(mounts)
	return e
}

func fuzzExpectRefusal(t *testing.T, err error, want string, what string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: err == nil, want %q", what, want)
	}
	if got := err.Error(); got != want {
		t.Fatalf("%s: err = %q, want %q", what, got, want)
	}
}

func fuzzEvidenceAllocatedBytes() uint64 {
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.TotalAlloc
}

func fuzzEvidenceAllocationLimit(inputLen int) uint64 {
	// An evidence record of 101,554 bytes allocates 16,759,504 bytes,
	// the largest ratio of the three fuzz limits at 165 bytes per input byte.
	return uint64(1<<20) + uint64(inputLen)*256
}

func FuzzArtifactEvidenceRecord(f *testing.F) {
	base := fuzzEvidenceBaseRecord(f)
	signed := fuzzEvidenceSignedRecord(f, base)
	validJSON, err := json.Marshal(signed)
	if err != nil {
		f.Fatalf("marshal the valid seed record: %v", err)
	}
	var decodedBase ArtifactEvidence
	if err := json.Unmarshal(validJSON, &decodedBase); err != nil {
		f.Fatalf("read the base record: %v", err)
	}
	if got, want := fuzzEvidenceComparable(decodedBase), fuzzEvidenceComparable(signed); !reflect.DeepEqual(got, want) {
		f.Fatalf("the written base record read again = %+v, want %+v", got, want)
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
		if evidenceFuzzMutations[i].name == "claims.admission.execution.workload.target_platform" {
			f.Add(validJSON, uint8(i), "")
		}
	}
	for i := range evidenceFuzzMutations {
		mutation := evidenceFuzzMutations[i]
		good := mutation.good(base)
		f.Add(validJSON, uint8(i), "mutated-"+mutation.name)
		f.Add(validJSON, uint8(i), strings.ToUpper(good))
		f.Add(validJSON, uint8(i), good+"x")
	}
	f.Add(validJSON, uint8(0), Version) // an unchanged signed value
	f.Fuzz(func(t *testing.T, raw []byte, field uint8, content string) {
		before := fuzzEvidenceAllocatedBytes()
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
				t.Fatalf("the reader accepted %q, written as %q, but could not read it again: %v", raw, encoded, rereadErr)
			}
			if got, want := fuzzEvidenceComparable(reread), fuzzEvidenceComparable(decoded); !reflect.DeepEqual(got, want) {
				t.Fatalf("the reader accepted %q, written out and read again gave another value: got %+v, want %+v", raw, got, want)
			}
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
			if canonicalErr == nil {
				if got, want := verifyErr.Error(), "content digest mismatch"; got != want {
					t.Fatalf("a record signed and changed in %s to %q was refused with %q, want %q", mutation.name, content, got, want)
				}
				wrongSignature := mutated
				wrongSignature.Seal.ContentDigest = ContentDigest(mutatedCanonical)
				signatureErr := Verify(wrongSignature, fuzzEvidenceKeyID, fuzzEvidenceAlgorithm, fuzzEvidencePublicKey)
				fuzzExpectRefusal(t, signatureErr, "signature verification failed",
					"a record signed and changed in "+mutation.name+" to "+strconv.Quote(content))
			}
		} else if verifyErr != nil {
			t.Fatalf("a signed record whose %s did not change was refused with %q, want err == nil", mutation.name, verifyErr.Error())
		}

		fuzzExpectRefusal(t, Verify(signed, fuzzEvidenceOtherKeyID, fuzzEvidenceAlgorithm, fuzzEvidencePublicKey),
			"unexpected signing key id", "the signed record under another key id")
		fuzzExpectRefusal(t, Verify(signed, fuzzEvidenceKeyID, fuzzEvidenceOtherAlgorithm, fuzzEvidencePublicKey),
			"unexpected signing algorithm", "the signed record under another algorithm")
		if err := Verify(signed, fuzzEvidenceKeyID, fuzzEvidenceAlgorithm, fuzzEvidencePublicKey); err != nil {
			t.Fatalf("the signed record does not verify: err = %v, want nil", err)
		}
		allocated := fuzzEvidenceAllocatedBytes() - before
		if allowed := fuzzEvidenceAllocationLimit(len(raw) + len(content)); allocated > allowed {
			t.Fatalf("reading a record of %d bytes allocated %d bytes, more than %d",
				len(raw), allocated, allowed)
		}
	})
}
