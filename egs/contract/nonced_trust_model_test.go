package contract_test

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"execution-substrate/egs/contract"
)

const modelTestNonce = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"

func modelTestTrust() contract.RuntimeTrustPolicy {
	return contract.RuntimeTrustPolicy{
		SignerPolicy:   contract.SignerPolicy{AllowedSigners: []string{" b", "a"}, RevokedSigners: []string{"c"}},
		ArtifactPolicy: contract.ArtifactPolicy{RevokedArtifacts: []string{validDigest}},
	}
}

func validModel() contract.NoncedTrustModel {
	return contract.NoncedTrustModel{Format: contract.NoncedTrustModelFormat, Nonce: modelTestNonce,
		RuntimeTrust: modelTestTrust(), Sequence: 7}
}

// The signed bytes are pinned in full: the key order, the nonce and the
// sequence, and the trust lists byte for byte as the v1 payload's canonical
// bytes (.docs/system_overview/contracts.md, section 8).
func TestNoncedTrustModelCanonicalBytesArePinned(t *testing.T) {
	model := validModel()
	got, err := model.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	trust, err := model.RuntimeTrust.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"format":"execution-substrate.egs-trust-model/v2","nonce":"` + modelTestNonce +
		`","runtime_trust":` + string(trust) + `,"sequence":7}`
	if string(got) != want {
		t.Fatalf("canonical bytes\n got %s\nwant %s", got, want)
	}
	const pinnedTrust = `{"artifact_policy":{"revoked_artifacts":["` + validDigest + `"]},"signer_policy":{"allowed_signers":["a","b"],"revoked_signers":["c"]}}`
	if string(trust) != pinnedTrust {
		t.Fatalf("v1 canonical trust bytes changed: %s", trust)
	}
	// Respelled equal trust signs the same bytes.
	respelled := model
	respelled.RuntimeTrust.SignerPolicy.AllowedSigners = []string{"a ", "\tb"}
	again, err := respelled.CanonicalBytes()
	if err != nil || !bytes.Equal(again, got) {
		t.Fatalf("respelled trust signs other bytes: %s %v", again, err)
	}
}

func TestSequencedTrustBytesLeaveOutOnlyTheNonce(t *testing.T) {
	model := validModel()
	sequenced, err := contract.SequencedTrustBytes(model.RuntimeTrust, model.Sequence)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := model.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(string(canonical), `"nonce":"`+modelTestNonce+`",`, "", 1); string(sequenced) != want {
		t.Fatalf("sequenced trust bytes\n got %s\nwant %s", sequenced, want)
	}
	digest, err := contract.SequencedTrustDigest(model.RuntimeTrust, model.Sequence)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*contract.NoncedTrustModel){
		"sequence":         func(s *contract.NoncedTrustModel) { s.Sequence++ },
		"allowed signer":   func(s *contract.NoncedTrustModel) { s.RuntimeTrust.SignerPolicy.AllowedSigners = []string{"a"} },
		"revoked signer":   func(s *contract.NoncedTrustModel) { s.RuntimeTrust.SignerPolicy.RevokedSigners = nil },
		"revoked artifact": func(s *contract.NoncedTrustModel) { s.RuntimeTrust.ArtifactPolicy.RevokedArtifacts = nil },
	} {
		changed := validModel()
		change(&changed)
		other, err := contract.SequencedTrustDigest(changed.RuntimeTrust, changed.Sequence)
		if err != nil || other == digest {
			t.Errorf("%s: sequenced trust digest did not change (%v)", name, err)
		}
	}
	otherNonce := validModel()
	otherNonce.Nonce = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, contract.NoncedTrustModelNonceBytes))
	if again, _ := contract.SequencedTrustDigest(otherNonce.RuntimeTrust, otherNonce.Sequence); again != digest {
		t.Fatal("the nonce changed the sequenced trust digest")
	}
	if _, err := contract.SequencedTrustBytes(model.RuntimeTrust, 0); err == nil {
		t.Fatal("sequenced trust bytes with sequence 0")
	}
}

func TestNoncedTrustModelValidateRefuses(t *testing.T) {
	for name, change := range map[string]func(*contract.NoncedTrustModel){
		"other format":           func(s *contract.NoncedTrustModel) { s.Format = "execution-substrate.egs-trust-model/v1" },
		"empty format":           func(s *contract.NoncedTrustModel) { s.Format = "" },
		"no nonce":               func(s *contract.NoncedTrustModel) { s.Nonce = "" },
		"padded nonce":           func(s *contract.NoncedTrustModel) { s.Nonce += "=" },
		"standard alphabet":      func(s *contract.NoncedTrustModel) { s.Nonce = strings.Repeat("+", 43) },
		"31-byte nonce":          func(s *contract.NoncedTrustModel) { s.Nonce = base64.RawURLEncoding.EncodeToString(make([]byte, 31)) },
		"33-byte nonce":          func(s *contract.NoncedTrustModel) { s.Nonce = base64.RawURLEncoding.EncodeToString(make([]byte, 33)) },
		"noncanonical last char": func(s *contract.NoncedTrustModel) { s.Nonce = s.Nonce[:42] + "j" },
		"sequence 0":             func(s *contract.NoncedTrustModel) { s.Sequence = 0 },
		"negative sequence":      func(s *contract.NoncedTrustModel) { s.Sequence = -1 },
		"sequence above 2^53-1":  func(s *contract.NoncedTrustModel) { s.Sequence = contract.MaxTrustModelSequence + 1 },
		"invalid trust":          func(s *contract.NoncedTrustModel) { s.RuntimeTrust.SignerPolicy.AllowedSigners = []string{"a", "a"} },
	} {
		model := validModel()
		change(&model)
		if err := model.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := model.CanonicalBytes(); err == nil {
			t.Errorf("%s: canonical bytes without validation", name)
		}
	}
	model := validModel()
	model.Sequence = contract.MaxTrustModelSequence
	if err := model.Validate(); err != nil {
		t.Fatalf("largest sequence refused: %v", err)
	}
	model.Sequence = 1
	if err := model.Validate(); err != nil {
		t.Fatalf("sequence 1 refused: %v", err)
	}
}

func TestValidNoncedTrustModelNonceAcceptsOnlyTheOneSpelling(t *testing.T) {
	if !contract.ValidNoncedTrustModelNonce(modelTestNonce) {
		t.Fatal("canonical nonce refused")
	}
	// The last character carries 2 unused bits: a spelling with either of
	// them set decodes to the same bytes, and only the canonical one, with
	// both zero, is accepted.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for i, last := range alphabet {
		if got := contract.ValidNoncedTrustModelNonce(modelTestNonce[:42] + string(last)); got != (i%4 == 0) {
			t.Errorf("last character %q: accepted %t", last, got)
		}
	}
	for _, other := range []string{"", modelTestNonce[:42], modelTestNonce + "A", modelTestNonce[:42] + "+", modelTestNonce[:42] + "/", " " + modelTestNonce[1:]} {
		if contract.ValidNoncedTrustModelNonce(other) {
			t.Errorf("%q accepted", other)
		}
	}
}

// update_revision is the v2 trust model's sequence, so EGS refuses to start
// with one outside that model's range.
func TestPublicationUpdateRevisionFitsTheTrustModelSequenceRange(t *testing.T) {
	ok := contract.PublicationMetadata{Version: "v1", UpdateRevision: contract.MaxTrustModelSequence}
	if err := ok.Validate(); err != nil {
		t.Fatalf("largest update_revision refused: %v", err)
	}
	over := contract.PublicationMetadata{Version: "v1", UpdateRevision: contract.MaxTrustModelSequence + 1}
	if err := over.Validate(); err == nil || err.Error() != "publication.update_revision must be at most 9007199254740991" {
		t.Fatalf("update_revision above 2^53-1: %v", err)
	}
}
