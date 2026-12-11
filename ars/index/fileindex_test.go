package index

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testArtifactDigest  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	testDiscoveryDigest = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	testOtherDigest     = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
)

type indexSyncCall struct {
	path, prefix, root string
}

func writeEmptyIndex(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "index.json")
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// replaceIndexSync makes syncIndexInPlace record its calls, then do what it
// did, or fail when fail is set, for the rest of the test.
func replaceIndexSync(t *testing.T, fail bool) *[]indexSyncCall {
	t.Helper()
	var calls []indexSyncCall
	previous := syncIndexInPlace
	t.Cleanup(func() { syncIndexInPlace = previous })
	syncIndexInPlace = func(path, root string) error {
		calls = append(calls, indexSyncCall{path: path, root: root})
		if fail {
			return errors.New("synthetic sync failure")
		}
		return previous(path, root)
	}
	return &calls
}

// replaceIndexWrite makes writeIndexFile record its calls, then do what it
// did, or fail when fail is set, for the rest of the test.
func replaceIndexWrite(t *testing.T, fail bool) *[]indexSyncCall {
	t.Helper()
	var calls []indexSyncCall
	previous := writeIndexFile
	t.Cleanup(func() { writeIndexFile = previous })
	writeIndexFile = func(path string, data []byte, prefix, root string) error {
		calls = append(calls, indexSyncCall{path: path, prefix: prefix, root: root})
		if fail {
			return errors.New("synthetic write failure")
		}
		return previous(path, data, prefix, root)
	}
	return &calls
}

// An earlier ARS process may have renamed a new index into place and stopped
// before syncing it. Load syncs the index and its directory before ARS serves
// it, and refuses to start when it cannot.
func TestLoadSyncsTheIndexAndItsDirectoryBeforeServing(t *testing.T) {
	path := writeEmptyIndex(t)
	calls := replaceIndexSync(t, false)
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
	want := []indexSyncCall{{path: path, root: filepath.Dir(path)}}
	if len(*calls) != 1 || (*calls)[0] != want[0] {
		t.Fatalf("syncs = %+v, want %+v", *calls, want)
	}

	replaceIndexSync(t, true)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "sync artifact index: synthetic sync failure") {
		t.Fatalf("Load with a failing sync = %v, want a refusal", err)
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
	if len(*calls) != 1 || (*calls)[0] != want {
		t.Fatalf("writes = %+v, want %+v", *calls, want)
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
