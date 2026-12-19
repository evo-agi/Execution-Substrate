package contract

type BlobErrorResponse struct {
	Error  string `json:"error"`
	Digest string `json:"digest"`
}

type ArtifactErrorResponse struct {
	Error          string `json:"error"`
	ArtifactDigest string `json:"artifact_digest"`
	Digest         string `json:"digest,omitempty"`
}

// ArtifactAlreadyRegisteredError is the error value of ARS's 409 answer to
// POST /v1/artifacts:register when its index already holds the artifact
// digest with another discovery or descriptor record. It is the one 409 of
// that route that is about the artifact itself: the route's other 409
// answers are about a referenced blob (missing, not matching its digest, or
// not JSON). ARS writes it and AGS reads it from this one definition.
const ArtifactAlreadyRegisteredError = "artifact already registered with different digests"

// MaxBlobBytes is the largest blob ARS stores and AGS uploads: 32 MiB, the
// largest artifact payload ES runs (ES reads a primary payload up to this
// size and refuses a longer one). ARS reads no request body longer than this,
// and AGS uploads no blob longer than this. Each of the three holds a whole
// blob in memory, so a larger limit needs them to stream blobs first.
const MaxBlobBytes int64 = 32 << 20

// MaxJSONBlobBytes is the largest JSON blob AGS uploads: 256 KiB for each of
// the evidence, manifest, discovery record and descriptor it builds for an
// artifact. ES reads an artifact's evidence and discovery record up to this
// size, so AGS publishes no artifact whose records ES cannot read. ARS stores
// a JSON blob up to MaxBlobBytes like any other.
const MaxJSONBlobBytes int64 = 256 << 10

const (
	ArtifactDiscoverySchemaVersion  = "v1"
	ArtifactDescriptorSchemaVersion = "v1"
)

type ArtifactDiscovery struct {
	SchemaVersion string           `json:"schema_version"`
	Artifact      ArtifactIdentity `json:"artifact"`
	Evidence      ArtifactBlobRef  `json:"evidence"`
	Payload       ArtifactBlobRef  `json:"payload"`
}

type ArtifactDescriptor struct {
	SchemaVersion string           `json:"schema_version"`
	Artifact      ArtifactIdentity `json:"artifact"`
	Package       ArtifactPackage  `json:"package"`
}

type ArtifactIdentity struct {
	ArtifactDigest string `json:"artifact_digest"`
	ArtifactType   string `json:"artifact_type"`
	IntentDigest   string `json:"intent_digest"`
}

type ArtifactPackage struct {
	Evidence   ArtifactBlobRef      `json:"evidence"`
	Payload    ArtifactBlobRef      `json:"payload"`
	Supporting []ArtifactSupportRef `json:"supporting,omitempty"`
}

type ArtifactBlobRef struct {
	Digest    string `json:"digest"`
	MediaType string `json:"media_type,omitempty"`
}

type ArtifactSupportRef struct {
	Name      string `json:"name"`
	Digest    string `json:"digest"`
	MediaType string `json:"media_type,omitempty"`
}

type RegisterArtifactRequest struct {
	DiscoveryDigest  string `json:"discovery_digest"`
	DescriptorDigest string `json:"descriptor_digest,omitempty"`
}

type RegisterArtifactResponse struct {
	Registered       bool   `json:"registered"`
	Created          bool   `json:"created"`
	ArtifactDigest   string `json:"artifact_digest"`
	DiscoveryDigest  string `json:"discovery_digest"`
	DescriptorDigest string `json:"descriptor_digest"`
}

type HealthResponse struct {
	Status               string                     `json:"status"`
	Ready                bool                       `json:"ready"`
	Service              string                     `json:"service"`
	AdditionalProperties HealthAdditionalProperties `json:"additional_properties"`
}

type HealthAdditionalProperties struct {
	Dependencies HealthDependencies `json:"dependencies"`
	Readiness    HealthReadiness    `json:"readiness"`
}

type HealthDependencies struct {
	Storage string `json:"storage"`
	Index   string `json:"index"`
}

type HealthReadiness struct {
	Storage       string `json:"storage"`
	Index         string `json:"index"`
	ServerStarted string `json:"server_started"`
}
