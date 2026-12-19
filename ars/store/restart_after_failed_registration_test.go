package store_test

import (
	"os"
	"path/filepath"
	"testing"

	"execution-substrate/ars/index"
	"execution-substrate/ars/store"
)

// The sync of the index directory fails after a registration's new index was
// renamed into place, or ARS cannot open the directory to sync it, which
// counts as a failed sync: ARS answers that registration with a failure, and
// the same process does not serve it, but the index on disk holds it. An ARS
// restarted in the same boot, with its writes still stopped, does not serve
// it either, and serves every registration answered with success, even once
// the directory can be synced again. After a reboot ARS writes again and
// serves what the disk holds, the registration included: what a failed sync
// did not write is unknown.
func TestARestartInTheSameBootDoesNotServeARegistrationAnsweredWithAFailure(t *testing.T) {
	for _, trigger := range []string{syncFails, cannotOpen} {
		t.Run(trigger, func(t *testing.T) {
			restartAfterAFailedRegistration(t, trigger)
		})
	}
}

// The two ways the index directory cannot be synced after the rename.
const (
	syncFails  = "its sync fails"
	cannotOpen = "ARS cannot open it to sync it"
)

func restartAfterAFailedRegistration(t *testing.T, trigger string) {
	if trigger == cannotOpen && os.Geteuid() == 0 {
		t.Skip("root opens a directory without read permission anyway")
	}
	const (
		bootA     = "11111111-2222-3333-4444-555555555555"
		bootB     = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
		held      = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
		failed    = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
		discovery = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
	)
	store.UseBootIDForTest(t, bootA)
	runtimeDir, storageRoot, indexDir := t.TempDir(), t.TempDir(), t.TempDir()
	indexPath := filepath.Join(indexDir, "index.json")
	if err := os.WriteFile(indexPath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	failing := false
	store.FailSyncsForTest(t, func(name string, isDir bool) bool {
		return trigger == syncFails && failing && isDir && filepath.Clean(name) == filepath.Clean(indexDir)
	})
	t.Cleanup(func() { _ = os.Chmod(indexDir, 0o700) })
	fail := func(on bool) {
		t.Helper()
		failing = on
		if trigger == cannotOpen {
			mode := os.FileMode(0o700)
			if on {
				mode = 0o300
			}
			if err := os.Chmod(indexDir, mode); err != nil {
				t.Fatal(err)
			}
		}
	}
	start := func() *index.FileIndex {
		t.Helper()
		if err := store.RestartARSForTest(t, runtimeDir, storageRoot, indexDir); err != nil {
			t.Fatal(err)
		}
		loaded, err := index.Load(indexPath)
		if err != nil {
			t.Fatal(err)
		}
		return loaded
	}
	serves := func(fileIndex *index.FileIndex, artifactDigest string) bool {
		t.Helper()
		_, found, err := fileIndex.Lookup(artifactDigest)
		if err != nil {
			t.Fatal(err)
		}
		return found
	}

	first := start()
	if _, err := first.Register(index.Entry{ArtifactDigest: held, DiscoveryDigest: discovery}); err != nil {
		t.Fatal(err)
	}
	fail(true)
	if created, err := first.Register(index.Entry{ArtifactDigest: failed, DiscoveryDigest: discovery}); err == nil || created {
		t.Fatalf("Register with a failed index directory sync = %v, %v, want a failure", created, err)
	}
	fail(false)
	if serves(first, failed) {
		t.Fatal("the process whose sync failed serves the registration it answered with a failure")
	}
	if onDisk, err := index.Load(indexPath); err != nil || onDisk.Count() != 2 {
		t.Fatalf("index on disk = %v, %v, want it to hold both registrations, as the rename put it there", onDisk, err)
	}

	restarted := start()
	if store.SyncFailure() == nil {
		t.Fatal("an ARS restarted in the same boot writes again")
	}
	if serves(restarted, failed) || !serves(restarted, held) {
		t.Fatalf("restarted in the same boot: serves the failed registration %v, the held one %v; want only the held one", serves(restarted, failed), serves(restarted, held))
	}

	store.UseBootIDForTest(t, bootB)
	rebooted := start()
	if store.SyncFailure() != nil || !serves(rebooted, failed) || !serves(rebooted, held) {
		t.Fatalf("after a reboot: SyncFailure() = %v, serves the failed registration %v, the held one %v; want writes and both served", store.SyncFailure(), serves(rebooted, failed), serves(rebooted, held))
	}
}
