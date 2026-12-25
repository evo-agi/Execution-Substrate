package sign

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"execution-substrate/egs/contract"
	"execution-substrate/internal/contracts/signedstatement"
)

// TestNewEd25519SignerRefusesA64ByteKeyWhoseHalvesDoNotBelongTogether: a
// 64-byte Ed25519 private key is a seed followed by its public key. Go signs
// with the seed and hashes the second half into every signature, and
// PrivateKey.Public returns the second half as it is. A key whose halves do
// not belong together signs nothing that verifies, and its signatures reveal
// the seed as soon as the same bytes are signed again under the right public
// key, so the signer refuses it (red-team RT75-2 of ES PR #75).
func TestNewEd25519SignerRefusesA64ByteKeyWhoseHalvesDoNotBelongTogether(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seedHex := hex.EncodeToString(private.Seed())

	// Both honest spellings of one key are accepted, and sign what verifies
	// under its public key.
	message := []byte("canonical bytes")
	for name, privateHex := range map[string]string{"seed": seedHex, "seed and its public key": hex.EncodeToString(private)} {
		signer, err := NewEd25519Signer("key", privateHex, hex.EncodeToString(public))
		if err != nil {
			t.Fatalf("%s refused: %v", name, err)
		}
		if !ed25519.Verify(public, message, ed25519.Sign(signer.privateKey, message)) {
			t.Fatalf("%s: the signature does not verify under its public key", name)
		}
	}
	// The seed followed by another public key is refused, whichever public
	// key signer.public_key_hex names.
	mismatched := seedHex + hex.EncodeToString(otherPublic)
	for name, publicHex := range map[string]string{"the stored half": hex.EncodeToString(otherPublic), "the seed's own public key": hex.EncodeToString(public)} {
		_, err := NewEd25519Signer("key", mismatched, publicHex)
		if err == nil || !strings.Contains(err.Error(), "second half is not the public key of its first half") {
			t.Errorf("signer.public_key_hex = %s: got %v, want the refusal of a key whose halves do not belong together", name, err)
		}
	}
}

func newTestSigner(t *testing.T) (ed25519.PublicKey, *Ed25519Signer) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewEd25519Signer("key", hex.EncodeToString(private), hex.EncodeToString(public))
	if err != nil {
		t.Fatal(err)
	}
	return public, signer
}

func TestNewEd25519SignerRefusesInvalidConfiguration(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seed := private.Seed()
	seedHex := hex.EncodeToString(seed)
	publicHex := hex.EncodeToString(public)
	longerPublic := append(append([]byte{}, public...), 0)
	cases := []struct {
		name                         string
		keyID, privateHex, publicHex string
		want                         string
	}{
		{"empty key ID", "", seedHex, publicHex, "signer.key_id is required"},
		{"whitespace key ID", " \t ", seedHex, publicHex, "signer.key_id is required"},
		{"private key not hex", "key", "zz", publicHex, "decode signer.private_key_hex"},
		{"private key of 31 bytes", "key", hex.EncodeToString(seed[:31]), publicHex, "must be a 32-byte seed or 64-byte private key"},
		{"public key not hex", "key", seedHex, "zz", "decode signer.public_key_hex"},
		{"public key of 31 bytes", "key", seedHex, hex.EncodeToString(public[:31]), "must be a 32-byte public key"},
		{"public key of 33 bytes", "key", seedHex, hex.EncodeToString(longerPublic), "must be a 32-byte public key"},
		{"public key of another key pair", "key", seedHex, hex.EncodeToString(otherPublic), "signer public key does not match private key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewEd25519Signer(tc.keyID, tc.privateHex, tc.publicHex); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("NewEd25519Signer() error = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestNewEd25519SignerTrimsPaddedConfigurationAndExposesItsPublicKey(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewEd25519Signer(" key ", " "+hex.EncodeToString(private.Seed())+"\n", "\t"+hex.EncodeToString(public)+" ")
	if err != nil {
		t.Fatalf("padded configuration refused: %v", err)
	}
	if signer.Algorithm() != "ed25519" || signer.KeyID() != "key" {
		t.Fatalf("Algorithm() = %q, KeyID() = %q, want ed25519 and key", signer.Algorithm(), signer.KeyID())
	}
	if got := signer.PublicKey(); string(got) != string(public) {
		t.Fatalf("PublicKey() = %x, want %x", got, public)
	}
	key := signer.PublicKey()
	key[0] ^= 0xff
	if string(signer.PublicKey()) != string(public) {
		t.Fatal("PublicKey() shares its slice with the signer")
	}
}

func TestSignReturnsAVerifiableNormalizedResult(t *testing.T) {
	public, signer := newTestSigner(t)
	trust := contract.RuntimeTrustPolicy{
		SignerPolicy: contract.SignerPolicy{
			AllowedSigners: []string{" b", "a"},
			RevokedSigners: []string{" z", "y "},
		},
	}
	canonical, err := trust.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	statement, err := signedstatement.Bytes(signedstatement.RuntimeTrust, canonical)
	if err != nil {
		t.Fatal(err)
	}
	result, err := signer.Sign(trust)
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	if result.Algorithm != "ed25519" || result.KeyID != "key" {
		t.Fatalf("Algorithm = %q, KeyID = %q, want ed25519 and key", result.Algorithm, result.KeyID)
	}
	if got := strings.Join(result.RuntimeTrust.SignerPolicy.AllowedSigners, ","); got != "a,b" {
		t.Errorf("AllowedSigners = %q, want normalized a,b", got)
	}
	if got := strings.Join(result.RuntimeTrust.SignerPolicy.RevokedSigners, ","); got != "y,z" {
		t.Errorf("RevokedSigners = %q, want normalized y,z", got)
	}
	sum := sha256.Sum256(canonical)
	if want := "sha256:" + hex.EncodeToString(sum[:]); result.PayloadDigest != want {
		t.Errorf("PayloadDigest = %q, want %q", result.PayloadDigest, want)
	}
	signature, err := base64.StdEncoding.DecodeString(result.Signature)
	if err != nil || !ed25519.Verify(public, statement, signature) {
		t.Fatalf("Signature does not verify over the statement about the canonical bytes: %v", err)
	}
}

func TestSignRefusesInvalidTrust(t *testing.T) {
	_, signer := newTestSigner(t)
	invalid := contract.RuntimeTrustPolicy{SignerPolicy: contract.SignerPolicy{AllowedSigners: []string{"a", "a"}}}
	if result, err := signer.Sign(invalid); err == nil {
		t.Fatalf("Sign() = %+v, want error for invalid trust", result)
	}
}

func TestSignNoncedTrustModelSignsNormalizedModel(t *testing.T) {
	public, signer := newTestSigner(t)
	nonce := base64.RawURLEncoding.EncodeToString(make([]byte, contract.NoncedTrustModelNonceBytes))
	model := contract.NoncedTrustModel{
		Format:   contract.NoncedTrustModelFormat,
		Nonce:    nonce,
		Sequence: 7,
		RuntimeTrust: contract.RuntimeTrustPolicy{
			SignerPolicy: contract.SignerPolicy{
				AllowedSigners: []string{" b", "a"},
				RevokedSigners: []string{" z", "y "},
			},
		},
	}
	canonical, err := model.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	statement, err := signedstatement.Bytes(signedstatement.TrustModel, canonical)
	if err != nil {
		t.Fatal(err)
	}
	result, err := signer.SignNoncedTrustModel(model)
	if err != nil {
		t.Fatalf("SignNoncedTrustModel() error = %v", err)
	}
	if result.Algorithm != "ed25519" || result.KeyID != "key" {
		t.Fatalf("Algorithm = %q, KeyID = %q, want ed25519 and key", result.Algorithm, result.KeyID)
	}
	if result.TrustModel.Format != model.Format || result.TrustModel.Nonce != nonce || result.TrustModel.Sequence != model.Sequence {
		t.Fatalf("TrustModel loses request fields: %+v", result.TrustModel)
	}
	if got := strings.Join(result.TrustModel.RuntimeTrust.SignerPolicy.AllowedSigners, ","); got != "a,b" {
		t.Errorf("AllowedSigners = %q, want normalized a,b", got)
	}
	if got := strings.Join(result.TrustModel.RuntimeTrust.SignerPolicy.RevokedSigners, ","); got != "y,z" {
		t.Errorf("RevokedSigners = %q, want normalized y,z", got)
	}
	if again, err := result.TrustModel.CanonicalBytes(); err != nil || string(again) != string(canonical) {
		t.Fatalf("returned model canonical bytes = %s, %v; want %s", again, err, canonical)
	}
	signature, err := base64.StdEncoding.DecodeString(result.Signature)
	if err != nil || !ed25519.Verify(public, statement, signature) {
		t.Fatalf("Signature does not verify over the statement about the canonical bytes: %v", err)
	}
}

func TestSignNoncedTrustModelRefusesInvalidModel(t *testing.T) {
	_, signer := newTestSigner(t)
	if result, err := signer.SignNoncedTrustModel(contract.NoncedTrustModel{}); err == nil {
		t.Fatalf("SignNoncedTrustModel() = %+v, want error for invalid model", result)
	}
}
