package main

// Red-team D of PR #122 (RT122-1): the backup a host's first signing key
// rotation leaves trusts the AGS key the repository's example
// configurations published (seed 0x11 repeated), and holds the records
// sealed under it. Anyone could have sealed a record under that key, so the
// command refuses the backup, as ES refuses the key. Before this change the
// refusal was ES's own, which says to give the host its own key: no step for
// a backup. The refusal now names the backup and says to move it out; the
// revocations only that backup held are then "not found", which step 7 of
// the Revoke runbook resolves. Check 02 of PR #150 found that no known host
// keeps such a backup (the box's was deleted on 2026-12-04, before its
// Claims Schema v2 Move on 2026-12-12), so the command keeps no exception
// for one. Adopted from the red-team's probe rt_d_published_key_backup_test.go.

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

// TestRefusesABackupThatTrustsAKeyAnyoneCanSignWith: an artifact published
// and revoked while AGS signed with the published key, then a rotation that
// moved the index and the es.json trusting that key into its backup.
func TestRefusesABackupThatTrustsAKeyAnyoneCanSignWith(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  string
	}{
		{"the published AGS key (0x11)", knownKeyHex(0x11)},
		{"another known key (0x33)", knownKeyHex(0x33)},
		{"the published AGS key in upper case", strings.ToUpper(knownKeyHex(0x11))},
		{"a point of small order", strings.Repeat("00", 32)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			backup, _ := f.rotateFromThePublishedKey(t)
			f.writeESConfig(filepath.Join(backup, backupESConfigName), "ags-published", tc.key)
			f.revoke(operatorV1Digest)
			want := "revocationcarryover: signing key backup " + backup + ": its es.json trusts a key anyone can sign with, so no record in it can be checked; move that folder out of " + f.backups + " and run this again\n"
			for _, extra := range [][]string{nil, {"-rollback"}} {
				if code, out, errOut := f.run(extra...); code != 2 || out != "" || errOut != want {
					t.Fatalf("%v: exit %d, want 2 and only\n%s\nstdout:\n%sstderr: %s", extra, code, want, out, errOut)
				}
			}
		})
	}

	// The step the refusal names: with the backup moved out, the revocation
	// only it held is not found, and accepting its lapse ends the run.
	f := newFixture(t)
	backup, publishedHex := f.rotateFromThePublishedKey(t)
	f.revoke(operatorV1Digest)
	if err := os.Rename(backup, filepath.Join(t.TempDir(), filepath.Base(backup))); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := f.run()
	if code != 1 || errOut != "" || !strings.Contains(out, "not found: "+operatorV1Digest+" is in no registry index read, so no claims schema v2 digest can be derived for it\n") {
		t.Fatalf("the backup moved out: exit %d, want 1 and a not found line\nstdout:\n%sstderr: %s", code, out, errOut)
	}
	if code, out, errOut = f.run("-allow-lapse", operatorV1Digest); code != 0 || errOut != "" || !strings.Contains(out, "lapse allowed: "+operatorV1Digest+" ") {
		t.Fatalf("its lapse accepted: exit %d, want 0\nstdout:\n%sstderr: %s", code, out, errOut)
	}

	// The host's own es.json may not trust the published key either: ES
	// refuses to start with it, and the command refuses it with ES's words,
	// which say to give the host its own key.
	f.writeESConfig(f.esPath, "ags-published", publishedHex)
	if code, out, errOut = f.run(); code != 2 || !strings.Contains(errOut, f.esPath+": verification.provenance.public_key_hex is a known key") || !strings.Contains(errOut, "give this host its own key") {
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
	publishedHex := knownKeyHex(0x11)
	if publishedHex != knownAGSKeyHex {
		t.Fatalf("control: the published AGS key is %s", publishedHex)
	}
	return f.sealV1InKnownKeyBackup(t), publishedHex
}

// knownKey is the Ed25519 key of the seed made of b repeated: each of the
// 256 is a key internal/knownkeys refuses.
func knownKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

func knownKeyHex(b byte) string {
	return hex.EncodeToString(knownKey(b).Public().(ed25519.PublicKey))
}

// sealV1InKnownKeyBackup seals the operator's schema v1 record again with the
// published AGS key, as AGS sealed it under claims schema v1, and does a first
// rotation's step 5 on f: the index goes into the backup
// 20261120T120000Z-ags-host with an es.json that trusts that key, and the host
// gets an empty index and its own key. It returns the backup folder.
func (f *fixture) sealV1InKnownKeyBackup(t *testing.T) string {
	t.Helper()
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
	seal := evidence.NewSeal([]byte(canonical), "ags-published", "ed25519", base64.StdEncoding.EncodeToString(ed25519.Sign(knownKey(0x11), []byte(canonical))))
	var sealMap map[string]any
	if err := json.Unmarshal(mustMarshal(t, seal), &sealMap); err != nil {
		t.Fatal(err)
	}
	evidenceMap["seal"] = sealMap
	discovery["evidence"].(map[string]any)["digest"] = f.writeBlob(mustMarshal(t, evidenceMap))
	entry := entries[operatorV1Digest]
	entry.DiscoveryDigest = f.writeBlob(mustMarshal(t, discovery))
	f.writeIndex(map[string]indexEntry{operatorV1Digest: entry})

	backup := filepath.Join(f.backups, "20261120T120000Z-ags-host")
	if err := os.MkdirAll(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(backup, backupIndexName), mustRead(t, f.indexPath))
	f.writeESConfig(filepath.Join(backup, backupESConfigName), "ags-published", knownKeyHex(0x11))
	hostPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.writeESConfig(f.esPath, "ags-host", hex.EncodeToString(hostPublic))
	f.writeIndex(map[string]indexEntry{})
	return backup
}
