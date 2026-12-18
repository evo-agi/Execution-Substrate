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
	publishedHex := knownKeyHex(0x11)
	if publishedHex != knownAGSKeyHex {
		t.Fatalf("control: the published AGS key is %s", publishedHex)
	}
	return f.sealV1InKnownKeyBackup(t, operatorV1Digest, 0x11, 0x11, false), publishedHex
}

// knownKey is the Ed25519 key of the seed made of b repeated: each of the
// 256 is a key internal/knownkeys refuses.
func knownKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

func knownKeyHex(b byte) string {
	return hex.EncodeToString(knownKey(b).Public().(ed25519.PublicKey))
}

// knownKeyBackup is a first rotation's step 5 on f: the index goes into the
// backup 20261120T120000Z-ags-host with an es.json that trusts the known
// key of trustSeed, and the host gets an empty index and its own key. It
// returns the backup folder.
func (f *fixture) knownKeyBackup(t *testing.T, trustSeed byte) string {
	t.Helper()
	backup := filepath.Join(f.backups, "20261120T120000Z-ags-host")
	if err := os.MkdirAll(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(backup, backupIndexName), mustRead(t, f.indexPath))
	f.writeESConfig(filepath.Join(backup, backupESConfigName), "ags-published", knownKeyHex(trustSeed))
	hostPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.writeESConfig(f.esPath, "ags-host", hex.EncodeToString(hostPublic))
	f.writeIndex(map[string]indexEntry{})
	return backup
}

// sealV1InKnownKeyBackup seals the operator's schema v1 record again with the
// known key of sealSeed, as AGS sealed it under claims schema v1, and moves it
// into a backup whose es.json trusts the known key of trustSeed. The record
// claims the artifact digest claimed, in its evidence, its discovery record
// and the index; with publisherInV1 its claims keep a publisher_principal,
// which no claims schema v1 record has. The seal is always over the bytes the
// command rebuilds: the v1 digest derived from the record, never the one it
// claims.
func (f *fixture) sealV1InKnownKeyBackup(t *testing.T, claimed string, sealSeed, trustSeed byte, publisherInV1 bool) string {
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
	undo := [][2]string{
		{`{"schema_version":"v2",`, `{"schema_version":"v1",`},
		{`"artifact_digest":"` + operatorV2Digest + `"`, `"artifact_digest":"` + operatorV1Digest + `"`},
	}
	if !publisherInV1 {
		undo = append(undo, [2]string{`,"publisher_principal":"` + operatorPrincipal + `"`, ``})
	}
	for _, c := range undo {
		if strings.Count(canonical, c[0]) != 1 {
			t.Fatalf("control: canonical bytes lack %s", c[0])
		}
		canonical = strings.Replace(canonical, c[0], c[1], 1)
	}
	seal := evidence.NewSeal([]byte(canonical), "ags-published", "ed25519", base64.StdEncoding.EncodeToString(ed25519.Sign(knownKey(sealSeed), []byte(canonical))))
	var sealMap map[string]any
	if err := json.Unmarshal(mustMarshal(t, seal), &sealMap); err != nil {
		t.Fatal(err)
	}
	evidenceMap["seal"] = sealMap
	identity := evidenceMap["claims"].(map[string]any)["package"].(map[string]any)["identity"].(map[string]any)
	identity["artifact_digest"] = claimed
	if publisherInV1 {
		identity["publisher_principal"] = operatorPrincipal
	}
	discovery["evidence"].(map[string]any)["digest"] = f.writeBlob(mustMarshal(t, evidenceMap))
	discovery["artifact"].(map[string]any)["artifact_digest"] = claimed
	entry := entries[operatorV1Digest]
	entry.DiscoveryDigest = f.writeBlob(mustMarshal(t, discovery))
	entry.ArtifactDigest = claimed
	f.writeIndex(map[string]indexEntry{claimed: entry})
	return f.knownKeyBackup(t, trustSeed)
}

// sealV2InKnownKeyBackup seals a claims schema v2 record for the operator
// with the known key of sealSeed, as an AGS on schema v2 would, lets change
// edit its evidence and discovery record and the digest the index files it
// under, and moves it into a backup whose es.json trusts the known key of
// trustSeed. It returns the record's digest as the index names it and the
// claims schema v1 digest of its payload, type and intent.
func (f *fixture) sealV2InKnownKeyBackup(t *testing.T, sealSeed, trustSeed byte, change func(e, d map[string]any) string) (string, string) {
	t.Helper()
	f.writeIndex(map[string]indexEntry{})
	identity := f.addV2Record(knownKey(sealSeed), "ags-published", rollbackPayloadDigest, "static-script", rollbackIntentDigest, operatorPrincipal, "operator/local")
	digest := identity.ArtifactDigest
	if change != nil {
		entries := f.index()
		entry := entries[digest]
		discovery := f.readJSONBlob(entry.DiscoveryDigest)
		evidenceMap := f.readJSONBlob(discovery["evidence"].(map[string]any)["digest"].(string))
		claimed := change(evidenceMap, discovery)
		discovery["evidence"].(map[string]any)["digest"] = f.writeBlob(mustMarshal(t, evidenceMap))
		entry.DiscoveryDigest = f.writeBlob(mustMarshal(t, discovery))
		entry.ArtifactDigest = claimed
		f.writeIndex(map[string]indexEntry{claimed: entry})
		digest = claimed
	}
	f.knownKeyBackup(t, trustSeed)
	return digest, deriveV1ArtifactDigest(rollbackPayloadDigest, "static-script", rollbackIntentDigest)
}

// TestABackupThatTrustsAKnownKeyStillChecksEachRecord is check 01 of PR #150
// (F1): option (b) of RT122-1 is safe only because a record under a backup's
// known key still has its seal, its digest and its shape checked, so a record
// anyone could have sealed can lie about its publisher but cannot tie a
// revoked digest to another artifact. Each refused case must give a refused
// line for the backup's record, no to add line and exit 1; the controls are
// honest records under two different known keys, in both directions.
// Adopted from the checker's probe zz_check01_known_key_record_checks_test.go,
// with the schema v2 rows a -rollback run reads.
func TestABackupThatTrustsAKnownKeyStillChecksEachRecord(t *testing.T) {
	const registry = "registry 20261120T120000Z-ags-host"
	identityOf := func(e map[string]any) map[string]any {
		return e["claims"].(map[string]any)["package"].(map[string]any)["identity"].(map[string]any)
	}
	notTheDigest := "sha256:" + strings.Repeat("ab", 32)
	for _, tc := range []struct {
		name string
		// make builds the host and returns the revoked digest, the digest
		// an honest record carries it to, and the run's extra arguments.
		make func(t *testing.T, f *fixture) (string, string, []string)
		want string
	}{
		{"control: an honest v1 record under the published key (0x11)", func(t *testing.T, f *fixture) (string, string, []string) {
			f.rotateFromThePublishedKey(t)
			return operatorV1Digest, operatorV2Digest, nil
		}, ""},
		{"control: an honest v1 record under another known key (0x33)", func(t *testing.T, f *fixture) (string, string, []string) {
			f.sealV1InKnownKeyBackup(t, operatorV1Digest, 0x33, 0x33, false)
			return operatorV1Digest, operatorV2Digest, nil
		}, ""},
		{"a v1 record sealed by another known key than the backup trusts", func(t *testing.T, f *fixture) (string, string, []string) {
			f.sealV1InKnownKeyBackup(t, operatorV1Digest, 0x11, 0x33, false)
			return operatorV1Digest, operatorV2Digest, nil
		}, "signature verification failed"},
		{"a v1 record that claims a digest that is not its v1 digest", func(t *testing.T, f *fixture) (string, string, []string) {
			f.sealV1InKnownKeyBackup(t, notTheDigest, 0x11, 0x11, false)
			return notTheDigest, operatorV2Digest, nil
		}, "artifact digest " + notTheDigest + " is not the claims schema v1 digest of its payload digest, artifact type and intent digest"},
		{"a v1 record that carries a publisher_principal", func(t *testing.T, f *fixture) (string, string, []string) {
			f.sealV1InKnownKeyBackup(t, operatorV1Digest, 0x11, 0x11, true)
			return operatorV1Digest, operatorV2Digest, nil
		}, "a claims schema v1 record carries no publisher_principal"},
		{"control: an honest v2 record under a known key, carried back", func(t *testing.T, f *fixture) (string, string, []string) {
			from, to := f.sealV2InKnownKeyBackup(t, 0x33, 0x33, nil)
			return from, to, []string{"-rollback"}
		}, ""},
		{"a v2 record sealed by another known key than the backup trusts", func(t *testing.T, f *fixture) (string, string, []string) {
			from, to := f.sealV2InKnownKeyBackup(t, 0x11, 0x33, nil)
			return from, to, []string{"-rollback"}
		}, "signature verification failed"},
		{"a v2 record that claims a digest that is not its v2 digest", func(t *testing.T, f *fixture) (string, string, []string) {
			from, to := f.sealV2InKnownKeyBackup(t, 0x11, 0x11, func(e, d map[string]any) string {
				identityOf(e)["artifact_digest"] = notTheDigest
				d["artifact"].(map[string]any)["artifact_digest"] = notTheDigest
				return notTheDigest
			})
			return from, to, []string{"-rollback"}
		}, "claims.package.identity.artifact_digest must match the derived package identity digest"},
		{"a v2 record whose invoker is not its publisher", func(t *testing.T, f *fixture) (string, string, []string) {
			from, to := f.sealV2InKnownKeyBackup(t, 0x11, 0x11, func(e, d map[string]any) string {
				e["claims"].(map[string]any)["package"].(map[string]any)["publication"].(map[string]any)["invoker"].(map[string]any)["principal"] = "spiffe://execution.internal/user/mallory"
				return identityOf(e)["artifact_digest"].(string)
			})
			return from, to, []string{"-rollback"}
		}, "claims.package.identity.publisher_principal must equal claims.package.publication.invoker.principal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			from, to, extra := tc.make(t, f)
			f.revoke(from)
			code, out, errOut := f.run(extra...)
			if tc.want == "" {
				direction := "carries over "
				if len(extra) > 0 {
					direction = "carries back "
				}
				if code != 1 || errOut != "" || !strings.Contains(out, "to add: "+to+" ("+direction+from+", publisher "+operatorPrincipal+", "+registry+", publisher not authenticated)\n") {
					t.Fatalf("control: exit %d, want 1 and a marked to add line\nstdout:\n%sstderr: %s", code, out, errOut)
				}
				return
			}
			if code != 1 || errOut != "" || strings.Contains("\n"+out, "\nto add: ") || strings.Contains(out, to) ||
				!strings.Contains(out, "refused: "+from+" in "+registry+": ") || !strings.Contains(out, tc.want) {
				t.Fatalf("exit %d, want 1, a refused line for the backup's record naming %q, and no to add line\nstdout:\n%sstderr: %s", code, tc.want, out, errOut)
			}
		})
	}
}
