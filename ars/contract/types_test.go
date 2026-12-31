package contract

import (
	"encoding/json"
	"strings"
	"testing"
)

func assertJSON(t *testing.T, value any, want string) {
	t.Helper()
	got, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("JSON = %s, want %s", got, want)
	}
}

func TestWireTypesKeepTheirJSONShape(t *testing.T) {
	identity := ArtifactIdentity{ArtifactDigest: "sha256:artifact", ArtifactType: "static-script", IntentDigest: "sha256:intent"}
	evidence := ArtifactBlobRef{Digest: "sha256:evidence", MediaType: "application/json"}
	payload := ArtifactBlobRef{Digest: "sha256:payload"}
	assertJSON(t, ArtifactDiscovery{
		SchemaVersion: ArtifactDiscoverySchemaVersion,
		Artifact:      identity,
		Evidence:      evidence,
		Payload:       payload,
	}, `{"schema_version":"v1","artifact":{"artifact_digest":"sha256:artifact","artifact_type":"static-script","intent_digest":"sha256:intent"},"evidence":{"digest":"sha256:evidence","media_type":"application/json"},"payload":{"digest":"sha256:payload"}}`)
	assertJSON(t, ArtifactDescriptor{
		SchemaVersion: ArtifactDescriptorSchemaVersion,
		Artifact:      identity,
		Package: ArtifactPackage{
			Evidence: evidence,
			Payload:  payload,
			Supporting: []ArtifactSupportRef{
				{Name: "manifest", Digest: "sha256:manifest", MediaType: "application/json"},
				{Name: "note", Digest: "sha256:note"},
			},
		},
	}, `{"schema_version":"v1","artifact":{"artifact_digest":"sha256:artifact","artifact_type":"static-script","intent_digest":"sha256:intent"},"package":{"evidence":{"digest":"sha256:evidence","media_type":"application/json"},"payload":{"digest":"sha256:payload"},"supporting":[{"name":"manifest","digest":"sha256:manifest","media_type":"application/json"},{"name":"note","digest":"sha256:note"}]}}`)
	assertJSON(t, ArtifactPackage{Evidence: evidence, Payload: payload},
		`{"evidence":{"digest":"sha256:evidence","media_type":"application/json"},"payload":{"digest":"sha256:payload"}}`)
	assertJSON(t, BlobErrorResponse{Error: "refused", Digest: "sha256:blob"}, `{"error":"refused","digest":"sha256:blob"}`)
	assertJSON(t, ArtifactErrorResponse{Error: "refused", ArtifactDigest: "sha256:artifact"}, `{"error":"refused","artifact_digest":"sha256:artifact"}`)
	assertJSON(t, ArtifactErrorResponse{Error: "refused", ArtifactDigest: "sha256:artifact", Digest: "sha256:blob"}, `{"error":"refused","artifact_digest":"sha256:artifact","digest":"sha256:blob"}`)
	assertJSON(t, RegisterArtifactRequest{DiscoveryDigest: "sha256:discovery"}, `{"discovery_digest":"sha256:discovery"}`)
	assertJSON(t, RegisterArtifactRequest{DiscoveryDigest: "sha256:discovery", DescriptorDigest: "sha256:descriptor"}, `{"discovery_digest":"sha256:discovery","descriptor_digest":"sha256:descriptor"}`)
	assertJSON(t, RegisterArtifactResponse{Registered: true, Created: false, ArtifactDigest: "sha256:artifact", DiscoveryDigest: "sha256:discovery", DescriptorDigest: "sha256:descriptor"}, `{"registered":true,"created":false,"artifact_digest":"sha256:artifact","discovery_digest":"sha256:discovery","descriptor_digest":"sha256:descriptor"}`)
	assertJSON(t, HealthResponse{
		Status:  "healthy",
		Ready:   true,
		Service: "artifact-registry",
		AdditionalProperties: HealthAdditionalProperties{
			Dependencies: HealthDependencies{Storage: "storage-state", Index: "index-state"},
			Readiness:    HealthReadiness{Storage: "storage-ready", Index: "index-ready", ServerStarted: "server-started"},
		},
	}, `{"status":"healthy","ready":true,"service":"artifact-registry","additional_properties":{"dependencies":{"storage":"storage-state","index":"index-state"},"readiness":{"storage":"storage-ready","index":"index-ready","server_started":"server-started"}}}`)
}

func TestBlobLimitsAreTheDocumentedSizes(t *testing.T) {
	if MaxBlobBytes != 32<<20 || MaxJSONBlobBytes != 256<<10 {
		t.Fatalf("blob limits = %d and %d, want 32 MiB and 256 KiB", MaxBlobBytes, MaxJSONBlobBytes)
	}
}

func TestValidateArtifactType(t *testing.T) {
	const wantError = "artifact.artifact_type must be 1 to 128 characters from A-Z, a-z, 0-9, \".\", \"_\", \"+\", \"/\" and \"-\""
	if MaxArtifactTypeBytes != 128 {
		t.Fatalf("MaxArtifactTypeBytes = %d, want 128", MaxArtifactTypeBytes)
	}
	for _, valid := range []string{
		"a",
		"static-script",
		"AZaz09._+/-",
		strings.Repeat("t", 128),
	} {
		if err := ValidateArtifactType(valid); err != nil {
			t.Errorf("ValidateArtifactType(%q) = %v, want nil", valid, err)
		}
	}
	for _, invalid := range []struct {
		name  string
		value string
	}{
		{"empty", ""},
		{"one character over", strings.Repeat("t", 129)},
		{"leading space", " static-script"},
		{"control character", "static\x00script"},
		{"control character at the end", "static-script\x00"},
		{"line break in the middle", "static\nscript"},
		{"space in the middle", "static script"},
		{"character that is not ASCII", "static-é"},
		{"quote", `static"script`},
	} {
		err := ValidateArtifactType(invalid.value)
		t.Logf("%s: %v", invalid.name, err)
		if err == nil || err.Error() != wantError {
			t.Errorf("%s: ValidateArtifactType = %v, want %q", invalid.name, err, wantError)
		}
	}
}
