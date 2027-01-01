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
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRefusesABackupThatTrustsAKeyAnyoneCanSignWith: a revoked artifact
// whose record a rotation moved into its backup, beside an es.json that
// trusts a key anyone can sign with.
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
			want := "revocationcarryover: signing key backup " + backup + ": its es.json trusts a key anyone can sign with, so no record in it can be checked; move that folder out of " + f.backups + " and run this again\n" + stopped + "\n"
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
// leaves: the host's index in the backup 20261120T120000Z-ags-host with an
// es.json that trusts the published AGS key, and the host with an empty
// index and its own key. The command refuses that backup before it reads a
// record in it, so the records are the fixture's as they are. It returns
// the backup folder and the published key in hex.
func (f *fixture) rotateFromThePublishedKey(t *testing.T) (string, string) {
	t.Helper()
	publishedHex := knownKeyHex(0x11)
	if publishedHex != knownAGSKeyHex {
		t.Fatalf("control: the published AGS key is %s", publishedHex)
	}
	backup := filepath.Join(f.backups, "20261120T120000Z-ags-host")
	if err := os.MkdirAll(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(backup, backupIndexName), mustRead(t, f.indexPath))
	f.writeESConfig(filepath.Join(backup, backupESConfigName), "ags-published", publishedHex)
	hostPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.writeESConfig(f.esPath, "ags-host", hex.EncodeToString(hostPublic))
	f.writeIndex(map[string]indexEntry{})
	return backup, publishedHex
}

// knownKeyHex is the public key, in hex, of the Ed25519 key whose seed is b
// repeated: each of the 256 is a key internal/knownkeys refuses.
func knownKeyHex(b byte) string {
	return hex.EncodeToString(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize)).Public().(ed25519.PublicKey))
}
