package contract

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"execution-substrate/internal/contracts/signedstatement"
)

// MaxTrustModelResponseBytes is the largest trust model answer body ES reads
// and EGS sends: 256 KiB. It bounds the whole body of GET /v2/trust-model
// and GET /v1/trust-model, lists, nonce, key ID, signature and all other
// fields included, as EGS writes them.
const MaxTrustModelResponseBytes int64 = 256 << 10

// SignedRuntimeTrustResponse is the answer of GET /v1/trust-model.
type SignedRuntimeTrustResponse struct {
	RuntimeTrust  RuntimeTrustPolicy  `json:"runtime_trust"`
	Algorithm     string              `json:"algorithm"`
	KeyID         string              `json:"key_id"`
	PayloadDigest string              `json:"payload_digest"`
	Signature     string              `json:"signature"`
	Publication   PublicationMetadata `json:"publication"`
}

// SignedNoncedTrustModelResponse is the answer of GET /v2/trust-model
// (.docs/system_overview/contracts.md, section 8).
type SignedNoncedTrustModelResponse struct {
	TrustModel NoncedTrustModel `json:"trust_model"`
	Algorithm  string           `json:"algorithm"`
	KeyID      string           `json:"key_id"`
	Signature  string           `json:"signature"`
}

// TrustModelResponseLengths returns the length in bytes of the bodies EGS
// sends for GET /v1/trust-model and GET /v2/trust-model with runtimeTrust,
// publication and keyID. It encodes the response types with encoding/json's
// Encoder, with HTML escaping on and the trailing newline Encode writes,
// exactly as httpx.WriteJSON writes them for handleTrustModel and
// handleNoncedTrustModel, with the configured key ID (the one every answer
// for this EGS carries and the only key ID that can occur, escaped the same
// way), the longest nonce (43 characters, the only length a valid nonce has),
// the longest Ed25519 signature (88 characters in standard base64) and the
// longest payload digest (71 characters) that can occur. None of the nonce,
// signature or payload digest characters is escaped by the JSON encoder, and
// the lists, publication and sequence are the same values a real answer
// carries, so the measured length cannot be shorter than a real answer (with
// the same values it is the same length).
func TrustModelResponseLengths(
	runtimeTrust RuntimeTrustPolicy,
	publication PublicationMetadata,
	keyID string,
) (v1Bytes int64, v2Bytes int64) {
	normalizedTrust := runtimeTrust.Normalized()
	normalizedPublication := publication.Normalized()
	trimmedKeyID := strings.TrimSpace(keyID)
	nonce := base64.RawURLEncoding.EncodeToString(make([]byte, NoncedTrustModelNonceBytes))
	signature := base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	payloadDigest := "sha256:" + strings.Repeat("0", 64)
	v1 := SignedRuntimeTrustResponse{
		RuntimeTrust:  normalizedTrust,
		Algorithm:     "ed25519",
		KeyID:         trimmedKeyID,
		PayloadDigest: payloadDigest,
		Signature:     signature,
		Publication:   normalizedPublication,
	}
	v2 := SignedNoncedTrustModelResponse{
		TrustModel: NoncedTrustModel{
			Format:       NoncedTrustModelFormat,
			Nonce:        nonce,
			RuntimeTrust: normalizedTrust,
			Sequence:     int64(normalizedPublication.UpdateRevision),
		},
		Algorithm: "ed25519",
		KeyID:     trimmedKeyID,
		Signature: signature,
	}
	return responseBodyLength(v1), responseBodyLength(v2)
}

func responseBodyLength(payload any) int64 {
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(true)
	_ = encoder.Encode(payload)
	return int64(body.Len())
}

// RuntimeTrustPolicy is the signed runtime trust payload that EGS publishes
// and ES enforces. It intentionally carries only signer and artifact trust
// policy, not broader publication metadata.
type RuntimeTrustPolicy struct {
	SignerPolicy   SignerPolicy   `json:"signer_policy"`
	ArtifactPolicy ArtifactPolicy `json:"artifact_policy"`
}

// PublicationMetadata is EGS-owned control-plane metadata published alongside
// runtime trust. It is intentionally outside the signed runtime trust payload.
// The v2 trust model (nonced_trust_model.go) signs UpdateRevision as its
// sequence; the v1 response serves it unsigned.
type PublicationMetadata struct {
	Version        string `json:"version"`
	UpdateRevision int    `json:"update_revision"`
}

type SignerPolicy struct {
	AllowedSigners []string `json:"allowed_signers"`
	RevokedSigners []string `json:"revoked_signers"`
}

type ArtifactPolicy struct {
	RevokedArtifacts []string `json:"revoked_artifacts"`
}

func (m RuntimeTrustPolicy) Validate() error {
	if err := validateUniqueStrings("runtime_trust.signer_policy.allowed_signers", m.SignerPolicy.AllowedSigners); err != nil {
		return err
	}
	if err := validateUniqueStrings("runtime_trust.signer_policy.revoked_signers", m.SignerPolicy.RevokedSigners); err != nil {
		return err
	}
	if err := validateUniqueStrings("runtime_trust.artifact_policy.revoked_artifacts", m.ArtifactPolicy.RevokedArtifacts); err != nil {
		return err
	}
	for _, digest := range m.ArtifactPolicy.RevokedArtifacts {
		if !isLabeledSHA256Digest(digest) {
			return fmt.Errorf("runtime_trust.artifact_policy.revoked_artifacts must contain labeled sha256 digests in lower-case hex (sha256: and 64 lower-case hex characters); got %q", digest)
		}
	}
	return nil
}

func (m RuntimeTrustPolicy) Normalized() RuntimeTrustPolicy {
	return RuntimeTrustPolicy{
		SignerPolicy: SignerPolicy{
			AllowedSigners: normalizeStrings(m.SignerPolicy.AllowedSigners),
			RevokedSigners: normalizeStrings(m.SignerPolicy.RevokedSigners),
		},
		ArtifactPolicy: ArtifactPolicy{
			RevokedArtifacts: normalizeStrings(m.ArtifactPolicy.RevokedArtifacts),
		},
	}
}

// SignedBytes returns what EGS signs: the statement about the payload's
// canonical bytes.
func (m RuntimeTrustPolicy) SignedBytes() ([]byte, error) {
	canonical, err := m.CanonicalBytes()
	if err != nil {
		return nil, err
	}
	return signedstatement.Bytes(signedstatement.RuntimeTrust, canonical)
}

// CanonicalBytes returns the runtime trust payload that EGS vouches for.
// EGS-owned publication metadata is intentionally excluded.
func (m RuntimeTrustPolicy) CanonicalBytes() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}

	normalized := m.Normalized()
	payload := struct {
		ArtifactPolicy struct {
			RevokedArtifacts []string `json:"revoked_artifacts"`
		} `json:"artifact_policy"`
		SignerPolicy struct {
			AllowedSigners []string `json:"allowed_signers"`
			RevokedSigners []string `json:"revoked_signers"`
		} `json:"signer_policy"`
	}{}
	payload.ArtifactPolicy.RevokedArtifacts = append([]string(nil), normalized.ArtifactPolicy.RevokedArtifacts...)
	payload.SignerPolicy.AllowedSigners = append([]string(nil), normalized.SignerPolicy.AllowedSigners...)
	payload.SignerPolicy.RevokedSigners = append([]string(nil), normalized.SignerPolicy.RevokedSigners...)

	return json.Marshal(payload)
}

func (m RuntimeTrustPolicy) PayloadDigest() (string, error) {
	canonical, err := m.CanonicalBytes()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func (m PublicationMetadata) Validate() error {
	if strings.TrimSpace(m.Version) == "" {
		return fmt.Errorf("publication.version is required")
	}
	if m.UpdateRevision <= 0 {
		return fmt.Errorf("publication.update_revision must be greater than 0")
	}
	// The v2 trust model signs update_revision as its sequence, so it must
	// fit that model's range.
	if int64(m.UpdateRevision) > MaxTrustModelSequence {
		return fmt.Errorf("publication.update_revision must be at most %d", int64(MaxTrustModelSequence))
	}
	return nil
}

func (m PublicationMetadata) Normalized() PublicationMetadata {
	return PublicationMetadata{
		Version:        strings.TrimSpace(m.Version),
		UpdateRevision: m.UpdateRevision,
	}
}

func normalizeStrings(values []string) []string {
	if len(values) == 0 {
		return []string{}
	}

	normalized := make([]string, 0, len(values))
	for _, value := range values {
		normalized = append(normalized, strings.TrimSpace(value))
	}
	slices.Sort(normalized)
	return normalized
}

func validateUniqueStrings(field string, values []string) error {
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			return fmt.Errorf("%s cannot contain empty values", field)
		}
		if _, exists := seen[trimmed]; exists {
			return fmt.Errorf("%s cannot contain duplicate values", field)
		}
		seen[trimmed] = struct{}{}
	}
	return nil
}

// labeledSHA256Digest is the only digest spelling ES accepts in a request
// (es/admission/service.go). A revoked-artifact entry in any other spelling,
// upper-case hex included, would never equal a request's digest, so it would
// revoke nothing; EGS refuses it instead of normalizing it, so that the
// operator sees the mistake.
var labeledSHA256Digest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func isLabeledSHA256Digest(value string) bool {
	return labeledSHA256Digest.MatchString(value)
}
