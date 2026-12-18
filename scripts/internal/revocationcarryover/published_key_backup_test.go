package main

// Red-team D of PR #122 (RT122-1): the backup a host's first signing key
// rotation leaves trusts the AGS key the repository's example
// configurations published (seed 0x11 repeated), and holds the records
// sealed under it. The command reads that backup's es.json as ES would,
// except that it accepts that known key, and says on each of the backup's
// lines that the publisher is not authenticated: the digest is still
// checked, the publisher is not. Before this change the command stopped
// with exit 2 on that backup, and only a lapse could end the run. Adopted
// from the red-team's probe rt_d_published_key_backup_test.go.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"execution-substrate/internal/contracts/evidence"
)

// TestCarriesOverABackupThatTrustsThePublishedKey: an artifact published
// and revoked while AGS signed with the published key, then a rotation that
// moved the index and the es.json trusting that key into its backup.
func TestCarriesOverABackupThatTrustsThePublishedKey(t *testing.T) {
	f := newFixture(t)
	backup, publishedHex := f.rotateFromThePublishedKey(t)
	f.revoke(operatorV1Digest)

	const registryNote = "registry 20261120T120000Z-ags-host, publisher not authenticated)"
	code, out, errOut := f.run()
	if code != 1 || errOut != "" ||
		!strings.Contains(out, "registry 20261120T120000Z-ags-host: "+filepath.Join(backup, backupIndexName)+", 1 records, AGS key ags-published, publisher not authenticated: its es.json trusts a known key, so anyone could have sealed its records\n") ||
		!strings.Contains(out, "to add: "+operatorV2Digest+" (carries over "+operatorV1Digest+", publisher "+operatorPrincipal+", "+registryNote+"\n") {
		t.Fatalf("the backup in place: exit %d, want 1 with the backup's registry line and a to add line, each marked\nstdout:\n%sstderr: %s", code, out, errOut)
	}
	f.revoke(operatorV1Digest, operatorV2Digest)
	code, out, errOut = f.run()
	if code != 0 || !strings.Contains(out, "carried over: "+operatorV1Digest+" -> "+operatorV2Digest+" (publisher "+operatorPrincipal+", "+registryNote+"\n") {
		t.Fatalf("with the digest added: exit %d, want 0 and a marked carried over line\nstdout:\n%sstderr: %s", code, out, errOut)
	}

	// The host's own es.json may not trust the published key: ES refuses to
	// start with it, and so does the command.
	f.writeESConfig(f.esPath, "ags-published", publishedHex)
	if code, out, errOut = f.run(); code != 2 || !strings.Contains(errOut, f.esPath+": verification.provenance.public_key_hex is a known key") {
		t.Fatalf("the host's es.json trusting the published key: exit %d, want 2\nstdout:\n%sstderr: %s", code, out, errOut)
	}
}

// rotateFromThePublishedKey makes f the host a first signing key rotation
// leaves: the operator's schema v1 record sealed again with the published
// AGS key, in the backup 20261120T120000Z-ags-host with an es.json that
// trusts that key, and the host with an empty index and its own key. It
// returns the backup folder and the published key in hex.
func (f *fixture) rotateFromThePublishedKey(t *testing.T) (string, string) {
	t.Helper()
	publishedPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, ed25519.SeedSize))
	publishedHex := hex.EncodeToString(publishedPrivate.Public().(ed25519.PublicKey))
	if publishedHex != "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737" {
		t.Fatalf("control: the published AGS key is %s", publishedHex)
	}
	entries := f.index()
	discovery := f.readJSONBlob(entries[operatorV1Digest].DiscoveryDigest)
	evidenceMap := f.readJSONBlob(discovery["evidence"].(map[string]any)["digest"].(string))
	var claims evidence.Claims
	if err := json.Unmarshal(mustMarshal(t, evidenceMap["claims"]), &claims); err != nil {
		t.Fatal(err)
	}
	// The bytes AGS sealed under claims schema v1, built as the package's own
	// two-publisher test builds them: the v2 bytes with the three v2 changes undone.
	v2claims := claims
	v2claims.SchemaVersion = "v2"
	v2claims.Package.Identity.ArtifactDigest = operatorV2Digest
	v2claims.Package.Identity.PublisherPrincipal = operatorPrincipal
	v2bytes, err := v2claims.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	canonical := string(v2bytes)
	for _, c := range [][2]string{
		{`{"schema_version":"v2",`, `{"schema_version":"v1",`},
		{`"artifact_digest":"` + operatorV2Digest + `"`, `"artifact_digest":"` + operatorV1Digest + `"`},
		{`,"publisher_principal":"` + operatorPrincipal + `"`, ``},
	} {
		if strings.Count(canonical, c[0]) != 1 {
			t.Fatalf("control: canonical bytes lack %s", c[0])
		}
		canonical = strings.Replace(canonical, c[0], c[1], 1)
	}
	seal := evidence.NewSeal([]byte(canonical), "ags-published", "ed25519", base64.StdEncoding.EncodeToString(ed25519.Sign(publishedPrivate, []byte(canonical))))
	var sealMap map[string]any
	if err := json.Unmarshal(mustMarshal(t, seal), &sealMap); err != nil {
		t.Fatal(err)
	}
	evidenceMap["seal"] = sealMap
	discovery["evidence"].(map[string]any)["digest"] = f.writeBlob(mustMarshal(t, evidenceMap))
	entry := entries[operatorV1Digest]
	entry.DiscoveryDigest = f.writeBlob(mustMarshal(t, discovery))

	// The rotation: the index and the es.json that trusted the published key
	// go into the backup; the host gets an empty index and its own key.
	backup := filepath.Join(f.backups, "20261120T120000Z-ags-host")
	if err := os.MkdirAll(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	writeJSON(t, filepath.Join(backup, backupIndexName), map[string]indexEntry{operatorV1Digest: entry})
	f.writeESConfig(filepath.Join(backup, backupESConfigName), "ags-published", publishedHex)
	hostPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.writeESConfig(f.esPath, "ags-host", hex.EncodeToString(hostPublic))
	f.writeIndex(map[string]indexEntry{})
	return backup, publishedHex
}
