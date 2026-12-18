package store_test

import (
	"os"
	"path/filepath"
	"testing"

	"execution-substrate/ars/index"
	"execution-substrate/ars/store"
)

// The sync of the index directory fails after a registration's new index was
// renamed into place: ARS answers that registration with a failure, and the
// same process does not serve it, but the index on disk holds it. An ARS
// restarted in the same boot, with its writes still stopped, does not serve
// it either, and serves every registration answered with success. After a
// reboot ARS writes again and serves what the disk holds, the registration
// included: what a failed sync did not write is unknown.
func TestARestartInTheSameBootDoesNotServeARegistrationAnsweredWithAFailure(t *testing.T) {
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
		return failing && isDir && filepath.Clean(name) == filepath.Clean(indexDir)
	})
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
	failing = true
	if created, err := first.Register(index.Entry{ArtifactDigest: failed, DiscoveryDigest: discovery}); err == nil || created {
		t.Fatalf("Register with a failed index directory sync = %v, %v, want a failure", created, err)
	}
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
	failing = false
	rebooted := start()
	if store.SyncFailure() != nil || !serves(rebooted, failed) || !serves(rebooted, held) {
		t.Fatalf("after a reboot: SyncFailure() = %v, serves the failed registration %v, the held one %v; want writes and both served", store.SyncFailure(), serves(rebooted, failed), serves(rebooted, held))
	}
}
