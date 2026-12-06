package evidencev1

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// recordSignedBeforeMountTargetsCanonical is the canonical form of
// mountTargetsTestRecord as ES produced it at trunk_dev 39e19de, before
// mount_targets existed and in claims schema v1. It stays as the history
// that the schema v2 form below is checked against.
const recordSignedBeforeMountTargetsCanonical = `{"schema_version":"v1","package":{"identity":{"artifact_digest":"sha256:7735524be4bd651a9422520067371e1c52e2a8d889d359c139c6b7ef86eaedb2","payload_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","artifact_type":"static-script","intent_digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},"publication":{"builder_service":"artifact-governance","invoker":{"service":"operator/local","principal":"spiffe://execution.internal/operator/local"},"policy_decisions":[{"rule":"allow","result":"applied"}],"build_log_digest":"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"}},"admission":{"authorization":{"derivation":{"derivation_spec_digest":"sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","output_id":"runtime"}},"execution":{"runtime":{"environment_variables":[],"required_capabilities":[]},"workload":{"target_platform":"docker"},"access":{"network_access":true}}}}`

// recordWithoutMountTargetsCanonical is the claims schema v2 form of the same
// record. Schema v2 changes three things and nothing else: the schema version,
// the identity's publisher_principal after intent_digest, and the artifact
// digest derived with it (pinned from a written-out projection in
// TestDeriveArtifactDigestPinsTheSchemaV2Rule's way).
var recordWithoutMountTargetsCanonical = func() string {
	projection := `{"schema_version":"v2","payload_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","artifact_type":"static-script","intent_digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","publisher_principal":"spiffe://execution.internal/operator/local"}`
	sum := sha256.Sum256([]byte(projection))
	v2Digest := "sha256:" + hex.EncodeToString(sum[:])
	record := recordSignedBeforeMountTargetsCanonical
	for _, change := range [][2]string{
		{`{"schema_version":"v1",`, `{"schema_version":"v2",`},
		{`"artifact_digest":"sha256:7735524be4bd651a9422520067371e1c52e2a8d889d359c139c6b7ef86eaedb2"`, `"artifact_digest":"` + v2Digest + `"`},
		{`"intent_digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},`, `"intent_digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","publisher_principal":"spiffe://execution.internal/operator/local"},`},
	} {
		if strings.Count(record, change[0]) != 1 {
			panic("recordSignedBeforeMountTargetsCanonical no longer holds " + change[0])
		}
		record = strings.Replace(record, change[0], change[1], 1)
	}
	return record
}()

func mountTargetsTestRecord(t *testing.T, mountTargets []string) ArtifactEvidence {
	t.Helper()
	identity, err := NewArtifactIdentity(
		"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"static-script",
		"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		"spiffe://execution.internal/operator/local",
	)
	if err != nil {
		t.Fatal(err)
	}
	return ArtifactEvidence{Claims: Claims{
		SchemaVersion: Version,
		Package: PackageClaims{
			Identity: identity,
			Publication: Publication{
				BuilderService:  "artifact-governance",
				Invoker:         Invoker{Service: "operator/local", Principal: "spiffe://execution.internal/operator/local"},
				PolicyDecisions: []PolicyDecision{{Rule: "allow", Result: "applied"}},
				BuildLogDigest:  "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
			},
		},
		Admission: AdmissionClaims{
			Authorization: AuthorizationClaims{Derivation: DerivationAuthorization{
				DerivationSpecDigest: "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
				OutputID:             "runtime",
			}},
			Execution: ExecutionClaims{
				Runtime: ExecutionRuntime{
					EnvironmentVariables: []string{},
					RequiredCapabilities: []string{},
					MountTargets:         mountTargets,
				},
				Workload: ExecutionWorkload{TargetPlatform: "docker"},
				Access:   ExecutionAccess{NetworkAccess: true},
			},
		},
	}}
}

func TestRecordWithoutMountTargetsKeepsItsCanonicalBytes(t *testing.T) {
	for name, targets := range map[string][]string{"absent": nil, "empty": {}} {
		canonical, err := mountTargetsTestRecord(t, targets).CanonicalBytes()
		if err != nil {
			t.Fatal(err)
		}
		if string(canonical) != recordWithoutMountTargetsCanonical {
			t.Fatalf("%s mount_targets changed the canonical bytes of a record that declares none:\n got %s\nwant %s", name, canonical, recordWithoutMountTargetsCanonical)
		}
	}
	// The served record of an artifact that declares no mount target has no
	// mount_targets key; it must decode and canonicalize the same.
	var decoded ArtifactEvidence
	served, err := json.Marshal(mountTargetsTestRecord(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(served), "mount_targets") {
		t.Fatalf("a record without mount targets serializes the key: %s", served)
	}
	if err := json.Unmarshal(served, &decoded); err != nil {
		t.Fatal(err)
	}
	canonical, err := decoded.CanonicalBytes()
	if err != nil || string(canonical) != recordWithoutMountTargetsCanonical {
		t.Fatalf("decoded record without mount targets canonicalizes differently: %s %v", canonical, err)
	}
}

func TestMountTargetsAreSignedAsATrimmedSortedSet(t *testing.T) {
	canonical, err := mountTargetsTestRecord(t, []string{" /execution/mounts/b", "/execution/mounts/a "}).CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	want := `"runtime":{"environment_variables":[],"required_capabilities":[],"mount_targets":["/execution/mounts/a","/execution/mounts/b"]}`
	if !strings.Contains(string(canonical), want) {
		t.Fatalf("canonical bytes lack %s: %s", want, canonical)
	}
	other, err := mountTargetsTestRecord(t, []string{"/execution/mounts/a"}).CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	if ContentDigest(other) == ContentDigest(canonical) || string(other) == recordWithoutMountTargetsCanonical {
		t.Fatal("a change to the declared mount targets must change the signed content digest")
	}
}
