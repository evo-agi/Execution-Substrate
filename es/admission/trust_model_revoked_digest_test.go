package admission

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	egscontract "execution-substrate/egs/contract"
)

// An EGS older than the lower-case rule accepts a revoked-artifact digest in
// upper-case hex and signs it. Such an entry would never match a request's
// digest, so it would revoke nothing. ES's own check refuses it, whatever EGS
// accepts. These cases serve a correctly signed v2 trust model from a
// synthetic EGS and check that ES refuses it before an admission uses it.
func TestCurrentTrustModelRefusesARevokedArtifactNotInLowerCaseHex(t *testing.T) {
	lower := "sha256:" + strings.Repeat("abcdef0123456789", 4)
	cases := []struct {
		name  string
		entry string
	}{
		{"upper-case hex", "sha256:" + strings.ToUpper(strings.TrimPrefix(lower, "sha256:"))},
		{"one upper-case hex", lower[:len(lower)-1] + "F"},
		{"upper-case label", "SHA256:" + strings.TrimPrefix(lower, "sha256:")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newRevokedDigestTrustModelService(t, tc.entry)
			_, err := s.currentTrustModel(context.Background())
			want := "validate trust model v2: " + egscontract.RuntimeTrustPolicy{ArtifactPolicy: egscontract.ArtifactPolicy{RevokedArtifacts: []string{tc.entry}}}.Validate().Error()
			if err == nil || err.Error() != want {
				t.Fatalf("currentTrustModel() = %v, want %q", err, want)
			}
			if s.trustModel != nil || s.trustSequence != 0 {
				t.Fatalf("a refused trust model was kept: %+v under sequence %d", s.trustModel, s.trustSequence)
			}
		})
	}

	// Control: the same construction with a lower-case entry verifies and is
	// accepted, so the refusals above come from the spelling check and not
	// from the signature.
	t.Run("lower-case hex is accepted", func(t *testing.T) {
		got, err := newRevokedDigestTrustModelService(t, lower).currentTrustModel(context.Background())
		if err != nil {
			t.Fatalf("currentTrustModel() = %v, want nil", err)
		}
		if len(got.ArtifactPolicy.RevokedArtifacts) != 1 || got.ArtifactPolicy.RevokedArtifacts[0] != lower {
			t.Fatalf("revoked artifacts = %q, want [%q]", got.ArtifactPolicy.RevokedArtifacts, lower)
		}
	})
}

// newRevokedDigestTrustModelService returns a Service whose EGS serves a v2
// trust model that revokes entry, signed the way an EGS that accepts entry
// would sign it. CanonicalBytes refuses an entry the contract refuses, so the
// bytes the signature is about are built here in the same shape; for a
// lower-case entry the test checks that they equal CanonicalBytes.
func newRevokedDigestTrustModelService(t *testing.T, entry string) *Service {
	t.Helper()
	const sequence = 3
	trust := egscontract.RuntimeTrustPolicy{
		SignerPolicy:   egscontract.SignerPolicy{AllowedSigners: []string{"k1"}, RevokedSigners: []string{}},
		ArtifactPolicy: egscontract.ArtifactPolicy{RevokedArtifacts: []string{entry}},
	}
	lists := struct {
		ArtifactPolicy struct {
			RevokedArtifacts []string `json:"revoked_artifacts"`
		} `json:"artifact_policy"`
		SignerPolicy struct {
			AllowedSigners []string `json:"allowed_signers"`
			RevokedSigners []string `json:"revoked_signers"`
		} `json:"signer_policy"`
	}{}
	lists.ArtifactPolicy.RevokedArtifacts = []string{entry}
	lists.SignerPolicy.AllowedSigners = []string{"k1"}
	canonicalLists, err := json.Marshal(lists)
	if err != nil {
		t.Fatalf("marshal canonical lists: %v", err)
	}
	canonical := func(nonce string) []byte {
		t.Helper()
		bytes, err := json.Marshal(struct {
			Format       string          `json:"format"`
			Nonce        string          `json:"nonce"`
			RuntimeTrust json.RawMessage `json:"runtime_trust"`
			Sequence     int64           `json:"sequence"`
		}{egscontract.NoncedTrustModelFormat, nonce, canonicalLists, sequence})
		if err != nil {
			t.Fatalf("marshal canonical bytes: %v", err)
		}
		if trust.Validate() == nil {
			want, err := egscontract.NoncedTrustModel{Format: egscontract.NoncedTrustModelFormat, Nonce: nonce,
				RuntimeTrust: trust, Sequence: sequence}.CanonicalBytes()
			if err != nil || string(want) != string(bytes) {
				t.Errorf("test canonical bytes %s differ from CanonicalBytes %s (%v)", bytes, want, err)
			}
		}
		return bytes
	}

	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	service := &Service{trustModelVerifier: &ed25519Verifier{algorithm: "ed25519", keyID: "synthetic-egs", publicKey: public}}
	service.egsClient = newResolvedPlanDependencyClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonce, ok := strings.CutPrefix(r.URL.RawQuery, egscontract.NoncedTrustModelNonceParameter+"=")
		if r.URL.Path != egscontract.NoncedTrustModelPath || !ok {
			http.NotFound(w, r)
			return
		}
		body, err := json.Marshal(signedNoncedTrustModelResponse{
			TrustModel: egscontract.NoncedTrustModel{Format: egscontract.NoncedTrustModelFormat, Nonce: nonce,
				RuntimeTrust: trust, Sequence: sequence},
			Algorithm: "ed25519",
			KeyID:     "synthetic-egs",
			Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(private, statementAbout("trust-model", canonical(nonce)))),
		})
		if err != nil {
			t.Errorf("marshal trust model response: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	service.egsClient.client.Timeout = 5 * time.Second
	return service
}
