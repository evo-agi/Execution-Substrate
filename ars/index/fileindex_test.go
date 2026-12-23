package index

import (
	"errors"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"execution-substrate/ars/store"
)

const (
	testArtifactDigest  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	testDiscoveryDigest = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	testOtherDigest     = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
)

type indexSyncCall struct {
	path, prefix, root string
}

type indexWriteCall struct {
	indexSyncCall
	data string
	// registration is the artifact digest the write says its index adds.
	registration string
}

func writeEmptyIndex(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "index.json")
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// replaceIndexWrite makes writeIndexFile record its calls, then do what it
// did, or fail when fail is set, for the rest of the test.
func replaceIndexWrite(t *testing.T, fail bool) *[]indexWriteCall {
	t.Helper()
	var calls []indexWriteCall
	previous := writeIndexFile
	t.Cleanup(func() { writeIndexFile = previous })
	writeIndexFile = func(path string, data []byte, prefix, root, registration string) error {
		calls = append(calls, indexWriteCall{indexSyncCall: indexSyncCall{path: path, prefix: prefix, root: root}, data: string(data), registration: registration})
		if fail {
			return errors.New("synthetic write failure")
		}
		return previous(path, data, prefix, root, registration)
	}
	return &calls
}

// An earlier ARS process may have renamed a new index into place and stopped
// before syncing it, or its sync may have failed, and a sync of the file
// found could succeed without writing it. Load therefore writes the bytes it
// read and validated again, as a new index renamed into place through the
// durable write, before ARS serves it; it refuses to start when it cannot,
// and writes nothing when the index is not valid.
func TestLoadWritesTheIndexAgainBeforeServing(t *testing.T) {
	path := writeEmptyIndex(t)
	first, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.Register(Entry{ArtifactDigest: testArtifactDigest, DiscoveryDigest: testDiscoveryDigest}); err != nil {
		t.Fatal(err)
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	calls := replaceIndexWrite(t, false)
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	want := indexWriteCall{indexSyncCall: indexSyncCall{path: path, prefix: ".artifact-index-", root: filepath.Dir(path)}, data: string(stored)}
	if len(*calls) != 1 || (*calls)[0] != want {
		t.Fatalf("writes = %+v, want %+v", *calls, want)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, after) {
		t.Fatal("the index is the same file after Load, want a new file renamed into place")
	}
	if now, err := os.ReadFile(path); err != nil || string(now) != string(stored) {
		t.Fatalf("index after Load = %q, %v, want the same bytes %q", now, err, stored)
	}
	if _, found, err := loaded.Lookup(testArtifactDigest); err != nil || !found {
		t.Fatalf("Lookup = %v, %v, want the stored entry", found, err)
	}

	replaceIndexWrite(t, true)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "write artifact index again: synthetic write failure") {
		t.Fatalf("Load with a failing write = %v, want a refusal", err)
	}

	calls = replaceIndexWrite(t, false)
	if err := os.WriteFile(path, []byte("{\"not\": a valid index"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load of an invalid index succeeded")
	}
	if len(*calls) != 0 {
		t.Fatalf("writes = %+v for an invalid index, want none", *calls)
	}
}

// Read gives a command that is not ARS the entries Load would serve, refuses
// what Load refuses, and writes nothing.
func TestReadReturnsTheEntriesAndWritesNothing(t *testing.T) {
	path := writeEmptyIndex(t)
	index, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	entry := Entry{ArtifactDigest: testArtifactDigest, DiscoveryDigest: testDiscoveryDigest, CreatedAt: "2026-12-23T00:00:00Z"}
	if _, err := index.Register(entry); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	calls := replaceIndexWrite(t, false)
	entries, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[testArtifactDigest] != entry {
		t.Fatalf("Read = %+v, want the one entry %+v", entries, entry)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 0 || !os.SameFile(before, after) || !after.ModTime().Equal(before.ModTime()) {
		t.Fatalf("Read wrote the index (writes %+v), want it left alone", *calls)
	}

	for _, invalid := range []string{
		`{"not": a valid index`,
		`{} {}`,
		`{"` + testArtifactDigest + `": {"artifact_digest": "` + testDiscoveryDigest + `"}}`,
		`{"` + testArtifactDigest + `": {"unknown": 1}}`,
	} {
		if err := os.WriteFile(path, []byte(invalid), 0o600); err != nil {
			t.Fatal(err)
		}
		_, loadErr := Load(path)
		if _, err := Read(path); err == nil || loadErr == nil || err.Error() != loadErr.Error() {
			t.Fatalf("Read of %s = %v, want Load's refusal %v", invalid, err, loadErr)
		}
	}
}

// A registration reaches the disk through the durable write, with the index's
// own directory as the sync root. When that write fails, the registration
// fails and this ARS does not serve the entry.
func TestRegisterWritesTheIndexDurably(t *testing.T) {
	path := writeEmptyIndex(t)
	fileIndex, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	calls := replaceIndexWrite(t, false)
	created, err := fileIndex.Register(Entry{ArtifactDigest: testArtifactDigest, DiscoveryDigest: testDiscoveryDigest})
	if err != nil || !created {
		t.Fatalf("Register = %v, %v", created, err)
	}
	want := indexSyncCall{path: path, prefix: ".artifact-index-", root: filepath.Dir(path)}
	if len(*calls) != 1 || (*calls)[0].indexSyncCall != want || (*calls)[0].registration != testArtifactDigest {
		t.Fatalf("writes = %+v, want %+v adding the registration of %s", *calls, want, testArtifactDigest)
	}
	reloaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, found, err := reloaded.Lookup(testArtifactDigest); err != nil || !found {
		t.Fatalf("reloaded Lookup = %v, %v, want the registered entry", found, err)
	}

	replaceIndexWrite(t, true)
	other := Entry{ArtifactDigest: testOtherDigest, DiscoveryDigest: testDiscoveryDigest}
	if created, err := fileIndex.Register(other); err == nil || created || !strings.Contains(err.Error(), "commit artifact index: synthetic write failure") {
		t.Fatalf("Register with a failing write = %v, %v, want a failure", created, err)
	}
	if _, found, err := fileIndex.Lookup(testOtherDigest); err != nil || found {
		t.Fatalf("Lookup after a failed write = %v, %v, want no entry", found, err)
	}
}

// stopWrites makes the index see ARS's writes stopped by a failed sync for
// the rest of the test.
func stopWrites(t *testing.T) {
	t.Helper()
	previous := syncFailure
	t.Cleanup(func() { syncFailure = previous })
	syncFailure = func() error {
		return store.EarlierSyncFailedError{Err: errors.New("synthetic sync failure")}
	}
}

// Once a sync has failed, ARS starts without writing the index again and
// serves it for reading, and it answers no registration with success, not
// even one it already holds, whose index rename may never have reached the
// disk. The index reads ars/store's own record of that failure.
func TestTheIndexWritesNothingOnceWritesStopped(t *testing.T) {
	if reflect.ValueOf(syncFailure).Pointer() != reflect.ValueOf(store.SyncFailure).Pointer() {
		t.Fatal("the index does not read store.SyncFailure")
	}
	path := writeEmptyIndex(t)
	first, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	held := Entry{ArtifactDigest: testArtifactDigest, DiscoveryDigest: testDiscoveryDigest}
	if _, err := first.Register(held); err != nil {
		t.Fatal(err)
	}

	stopWrites(t)
	calls := replaceIndexWrite(t, false)
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load with writes stopped = %v, want the index served for reading", err)
	}
	if len(*calls) != 0 {
		t.Fatalf("writes = %+v with writes stopped, want none", *calls)
	}
	if _, found, err := loaded.Lookup(testArtifactDigest); err != nil || !found {
		t.Fatalf("Lookup = %v, %v, want the held entry readable", found, err)
	}
	var refusal store.EarlierSyncFailedError
	for name, entry := range map[string]Entry{
		"held":  held,
		"other": {ArtifactDigest: testOtherDigest, DiscoveryDigest: testDiscoveryDigest},
	} {
		created, err := loaded.Register(entry)
		if created || !errors.As(err, &refusal) {
			t.Fatalf("Register of the %s entry with writes stopped = %v, %v, want the refusal", name, created, err)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("writes = %+v with writes stopped, want none", *calls)
	}
}

// withholdRegistrations makes the index see digests as the registrations that
// the records of the failed sync name, for the rest of the test.
func withholdRegistrations(t *testing.T, digests ...string) {
	t.Helper()
	previous := withheldRegistrations
	t.Cleanup(func() { withheldRegistrations = previous })
	withheldRegistrations = func() []string { return digests }
}

// An ARS process whose sync failed while it wrote the index for a
// registration answered that registration with a failure, but the index it
// renamed into place may hold it. An ARS started with its writes stopped
// cannot write the index again, so it serves the index without the
// registrations the records name, and keeps every other one; it logs each
// one it withholds. The index reads ars/store's own list.
func TestAStoppedIndexDoesNotServeARegistrationAnsweredWithAFailure(t *testing.T) {
	if reflect.ValueOf(withheldRegistrations).Pointer() != reflect.ValueOf(store.WithheldRegistrations).Pointer() {
		t.Fatal("the index does not read store.WithheldRegistrations")
	}
	path := writeEmptyIndex(t)
	first, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, digest := range []string{testArtifactDigest, testOtherDigest} {
		if _, err := first.Register(Entry{ArtifactDigest: digest, DiscoveryDigest: testDiscoveryDigest}); err != nil {
			t.Fatal(err)
		}
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var logged strings.Builder
	previousWriter, previousFlags := log.Writer(), log.Flags()
	log.SetOutput(&logged)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
	})
	stopWrites(t)
	notHeld := "sha256:4444444444444444444444444444444444444444444444444444444444444444"
	withholdRegistrations(t, testArtifactDigest, notHeld)
	calls := replaceIndexWrite(t, false)
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load with writes stopped = %v", err)
	}
	if _, found, err := loaded.Lookup(testArtifactDigest); err != nil || found {
		t.Fatalf("Lookup of the withheld registration = %v, %v, want none", found, err)
	}
	if _, found, err := loaded.Lookup(testOtherDigest); err != nil || !found {
		t.Fatalf("Lookup of another registration = %v, %v, want it served", found, err)
	}
	if loaded.Count() != 1 {
		t.Fatalf("Count = %d, want 1", loaded.Count())
	}
	if len(*calls) != 0 {
		t.Fatalf("writes = %+v with writes stopped, want none", *calls)
	}
	if now, err := os.ReadFile(path); err != nil || string(now) != string(stored) {
		t.Fatalf("index after Load = %q, %v, want it untouched", now, err)
	}
	want := "ARS does not serve the registration of " + testArtifactDigest + ", which it did not answer with success before its writes stopped; publish it again once the host rebooted\n"
	if logged.String() != want {
		t.Fatalf("log = %q, want only %q", logged.String(), want)
	}

	// With writes not stopped the list is empty in ars/store; the index
	// writes what it read again and serves every entry it holds.
	syncFailure = store.SyncFailure
	withholdRegistrations(t)
	if again, err := Load(path); err != nil || again.Count() != 2 {
		t.Fatalf("Load with writes not stopped = %v, %v, want both entries", again, err)
	}
}
