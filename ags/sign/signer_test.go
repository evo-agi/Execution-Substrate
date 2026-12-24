package sign

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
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

func TestSignDetachedSignsExactBytes(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewEd25519Signer("key", hex.EncodeToString(private), hex.EncodeToString(public))
	if err != nil {
		t.Fatal(err)
	}
	for _, canonical := range [][]byte{[]byte(`{"a":1}`), nil} {
		signature, err := signer.SignDetached(canonical)
		if err != nil {
			t.Fatalf("SignDetached(%q) error = %v", canonical, err)
		}
		decoded, err := base64.StdEncoding.DecodeString(signature)
		if err != nil || !ed25519.Verify(public, canonical, decoded) {
			t.Fatalf("SignDetached(%q) signature = %q does not verify: %v", canonical, signature, err)
		}
	}
	one, err := signer.SignDetached([]byte("one"))
	if err != nil {
		t.Fatal(err)
	}
	two, err := signer.SignDetached([]byte("two"))
	if err != nil {
		t.Fatal(err)
	}
	if one == two {
		t.Fatal("SignDetached signed two messages identically")
	}
}
