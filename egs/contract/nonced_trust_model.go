package contract

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"execution-substrate/internal/contracts/signedstatement"
)

// The v2 trust model is EGS's signed answer to one request of ES: the runtime
// trust lists of the v1 payload, the publication's sequence and the nonce ES
// sent. It is a separately versioned route beside the unchanged v1 route
// (.docs/system_overview/contracts.md, section 8); its v2 is the version of
// the trust-model resource, not Workstream D's EGS v2 design. The sequence
// lets ES keep a floor and refuse older trust; the nonce makes a recorded
// answer useless for any later request.
const (
	// NoncedTrustModelPath is the EGS route that serves a v2 trust model.
	NoncedTrustModelPath = "/v2/trust-model"
	// NoncedTrustModelNonceParameter is the one query parameter of that route.
	NoncedTrustModelNonceParameter = "nonce"
	// NoncedTrustModelFormat names the canonical bytes and their rules.
	NoncedTrustModelFormat = "execution-substrate.egs-trust-model/v2"
	// NoncedTrustModelNonceBytes is the size of the random nonce ES sends.
	NoncedTrustModelNonceBytes = 32
	// MaxTrustModelSequence is the largest sequence a v2 trust model may
	// carry: the largest integer every JSON reader holds exactly.
	MaxTrustModelSequence = 1<<53 - 1
)

// noncedTrustModelNonceLength is the length of a nonce in unpadded base64url.
var noncedTrustModelNonceLength = base64.RawURLEncoding.EncodedLen(NoncedTrustModelNonceBytes)

// NoncedTrustModel is the signed object of the v2 trust model route.
type NoncedTrustModel struct {
	Format       string             `json:"format"`
	Nonce        string             `json:"nonce"`
	RuntimeTrust RuntimeTrustPolicy `json:"runtime_trust"`
	Sequence     int64              `json:"sequence"`
}

// ValidNoncedTrustModelNonce reports whether value is a nonce in its one
// spelling: NoncedTrustModelNonceBytes bytes in unpadded base64url, canonically
// encoded. Strict decoding refuses a last character with nonzero unused bits,
// the one other spelling of the same bytes at this length.
func ValidNoncedTrustModelNonce(value string) bool {
	if len(value) != noncedTrustModelNonceLength {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(decoded) == NoncedTrustModelNonceBytes
}

// ValidTrustModelSequence reports whether sequence is a sequence a v2
// trust model may carry.
func ValidTrustModelSequence(sequence int64) bool {
	return sequence >= 1 && sequence <= MaxTrustModelSequence
}

// Validate refuses a v2 trust model that is not of this format, whose nonce or
// sequence is outside its rules, or whose trust lists the v1 payload would
// refuse.
func (s NoncedTrustModel) Validate() error {
	if s.Format != NoncedTrustModelFormat {
		return fmt.Errorf("trust model format must be %q", NoncedTrustModelFormat)
	}
	if !ValidNoncedTrustModelNonce(s.Nonce) {
		return fmt.Errorf("trust model nonce must be %d random bytes in unpadded base64url", NoncedTrustModelNonceBytes)
	}
	if !ValidTrustModelSequence(s.Sequence) {
		return fmt.Errorf("trust model sequence must be between 1 and %d", int64(MaxTrustModelSequence))
	}
	return s.RuntimeTrust.Validate()
}

// SignedBytes returns what EGS signs and ES verifies: the statement about the
// model's canonical bytes.
func (s NoncedTrustModel) SignedBytes() ([]byte, error) {
	canonical, err := s.CanonicalBytes()
	if err != nil {
		return nil, err
	}
	return signedstatement.Bytes(signedstatement.TrustModel, canonical)
}

// CanonicalBytes returns the model as the one document it is: compact JSON
// with the keys in this order, the trust lists normalized and encoded exactly
// as the v1 payload's CanonicalBytes encodes them.
func (s NoncedTrustModel) CanonicalBytes() ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	trust, err := s.RuntimeTrust.CanonicalBytes()
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Format       string          `json:"format"`
		Nonce        string          `json:"nonce"`
		RuntimeTrust json.RawMessage `json:"runtime_trust"`
		Sequence     int64           `json:"sequence"`
	}{Format: s.Format, Nonce: s.Nonce, RuntimeTrust: trust, Sequence: s.Sequence})
}

// SequencedTrustBytes names trust at one sequence independently of any
// request: the v2 trust model's canonical bytes without the nonce. Two
// answers of the same lists at the same sequence have equal sequenced trust
// bytes.
func SequencedTrustBytes(trust RuntimeTrustPolicy, sequence int64) ([]byte, error) {
	if !ValidTrustModelSequence(sequence) {
		return nil, fmt.Errorf("trust model sequence must be between 1 and %d", int64(MaxTrustModelSequence))
	}
	canonical, err := trust.CanonicalBytes()
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Format       string          `json:"format"`
		RuntimeTrust json.RawMessage `json:"runtime_trust"`
		Sequence     int64           `json:"sequence"`
	}{Format: NoncedTrustModelFormat, RuntimeTrust: canonical, Sequence: sequence})
}

// SequencedTrustDigest is the SHA-256 of SequencedTrustBytes.
func SequencedTrustDigest(trust RuntimeTrustPolicy, sequence int64) ([32]byte, error) {
	sequenced, err := SequencedTrustBytes(trust, sequence)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(sequenced), nil
}
