package config

import (
	"crypto/sha256"
	"os"
	"testing"
)

// DocumentDigest is the SHA-256 of the file's exact bytes, so that an owner
// can compare it with sha256sum of a copy of es.json. Two files with the same
// meaning and other white space have other digests.
func TestDocumentDigestIsTheHashOfTheExactFile(t *testing.T) {
	seen := map[[sha256.Size]byte]bool{}
	for _, document := range []string{validTestConfigJSON(), validTestConfigJSON() + "\n"} {
		path := writeTempConfig(t, document)
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		onDisk, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		digest, ok := cfg.DocumentDigest()
		if !ok || digest != sha256.Sum256(onDisk) {
			t.Fatalf("digest %x (%t), want %x", digest, ok, sha256.Sum256(onDisk))
		}
		seen[digest] = true
	}
	if len(seen) != 2 {
		t.Fatal("two files with other bytes have the same digest")
	}
	if digest, ok := (Config{}).DocumentDigest(); ok || digest != [sha256.Size]byte{} {
		t.Fatalf("a configuration that no file gave has the digest %x", digest)
	}
}
