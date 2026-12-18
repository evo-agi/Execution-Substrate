package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const (
	registrationA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	registrationB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// requireFailedRegistration checks that the runtime record in runtimeDir and
// the marker in each of dirs hold a failure that names want as the failed
// registration ("" for none).
func requireFailedRegistration(t *testing.T, want string, runtimeDir string, dirs ...string) {
	t.Helper()
	if marker, found := readRuntimeRecord(t, runtimeDir); !found || marker.FailedRegistration != want {
		t.Fatalf("runtime record = %+v, %v, want a failure with failed registration %q", marker, found, want)
	}
	for _, dir := range dirs {
		if marker, found := readMarker(t, dir); !found || marker.FailedRegistration != want {
			t.Fatalf("marker in %s = %+v, %v, want a failure with failed registration %q", dir, marker, found, want)
		}
	}
}

// indexWriteLayout is an index directory beside a storage root, with ARS's
// records opened in a runtime directory of its own, as ARS opens them at
// startup.
func indexWriteLayout(t *testing.T) (runtimeDir, storageRoot, indexDir string) {
	t.Helper()
	runtimeDir, storageRoot, indexDir = t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(indexDir, "index.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return runtimeDir, storageRoot, indexDir
}

// When the sync of the index directory fails after the new index was renamed
// into place, the index on disk holds the registration that ARS answers with
// a failure. The records name it, so that an ARS restarted in the same boot,
// whose writes stay stopped, withholds it; the same holds when the new index
// itself could not be synced. An ARS started after a reboot withholds
// nothing: it writes again and serves what the disk holds.
func TestAFailedIndexWriteRecordsTheRegistrationItWasWriting(t *testing.T) {
	for name, failsDir := range map[string]bool{"index directory": true, "new index": false} {
		t.Run(name, func(t *testing.T) {
			useBootID(t, bootA)
			runtimeDir, storageRoot, indexDir := indexWriteLayout(t)
			indexPath := filepath.Join(indexDir, "index.json")
			recordSyncs(t, indexPath, func(name string, isDir bool) bool { return isDir == failsDir })
			if err := OpenSyncFailureRecords(runtimeDir, storageRoot, indexDir); err != nil {
				t.Fatal(err)
			}
			err := WriteIndexAtomically(indexPath, []byte("{\"new\": true}\n"), ".artifact-index-", indexDir, registrationA)
			if err == nil {
				t.Fatal("the index write with a failed sync succeeded")
			}
			if renamed := readOrAbsent(t, indexPath) == "{\"new\": true}\n"; renamed != failsDir {
				t.Fatalf("index on disk holds the new content: %v, want %v", renamed, failsDir)
			}
			requireFailedRegistration(t, registrationA, runtimeDir, storageRoot, indexDir)

			if err := restartARS(t, runtimeDir, storageRoot, indexDir); err != nil {
				t.Fatal(err)
			}
			if SyncFailure() == nil || !reflect.DeepEqual(WithheldRegistrations(), []string{registrationA}) {
				t.Fatalf("after a restart in the same boot: SyncFailure() = %v, withheld %v, want stopped and %v withheld", SyncFailure(), WithheldRegistrations(), []string{registrationA})
			}

			useBootID(t, bootB)
			if err := restartARS(t, runtimeDir, storageRoot, indexDir); err != nil {
				t.Fatal(err)
			}
			if SyncFailure() != nil || len(WithheldRegistrations()) != 0 {
				t.Fatalf("after a reboot: SyncFailure() = %v, withheld %v, want writes and nothing withheld", SyncFailure(), WithheldRegistrations())
			}
		})
	}
}

// A sync of another write can fail while an index write is between the sync
// of its new index and the rename: the index write then renames, its
// directory sync is refused, and the index on disk holds a registration ARS
// answers with a failure. The failed sync records the registration under way
// whichever write's sync failed.
func TestAFailureOfAnotherWriteRecordsTheRegistrationUnderWay(t *testing.T) {
	useBootID(t, bootA)
	runtimeDir, storageRoot, indexDir := indexWriteLayout(t)
	indexPath := filepath.Join(indexDir, "index.json")
	recordSyncs(t, indexPath, nil)
	captureLog(t)
	if err := OpenSyncFailureRecords(runtimeDir, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	synced := syncFile
	syncFile = func(f *os.File) error {
		if err := synced(f); err != nil {
			return err
		}
		if info, err := f.Stat(); err == nil && !info.IsDir() && strings.HasPrefix(filepath.Base(f.Name()), ".artifact-index-") {
			// A blob write's sync fails right after the new index was synced
			// (syncLock is held here, as it is around stopWrites).
			stopWrites(errors.New("synthetic failure of a blob sync"))
		}
		return nil
	}
	var refusal EarlierSyncFailedError
	if err := WriteIndexAtomically(indexPath, []byte("{\"new\": true}\n"), ".artifact-index-", indexDir, registrationA); !errors.As(err, &refusal) {
		t.Fatalf("index write = %v, want its directory sync refused", err)
	}
	if readOrAbsent(t, indexPath) != "{\"new\": true}\n" {
		t.Fatal("the index write did not rename its new index into place")
	}
	requireFailedRegistration(t, registrationA, runtimeDir, storageRoot, indexDir)
}

// Once an index write's last sync succeeded, its registration is on the
// disk and answered with success: a sync that fails later, in a blob write,
// records no registration. A write without a registration (a blob, or the
// index written again at startup) records none either, and an index write
// that fails before its rename, for a reason other than a sync, leaves none
// for a later failure to record.
func TestOnlyAnIndexWriteUnderWayIsRecorded(t *testing.T) {
	for name, before := range map[string]func(t *testing.T, indexDir string){
		"after a confirmed registration": func(t *testing.T, indexDir string) {
			if err := WriteIndexAtomically(filepath.Join(indexDir, "index.json"), []byte("{\"new\": true}\n"), ".artifact-index-", indexDir, registrationA); err != nil {
				t.Fatal(err)
			}
		},
		"after the index written again at startup": func(t *testing.T, indexDir string) {
			if err := WriteIndexAtomically(filepath.Join(indexDir, "index.json"), []byte("{}\n"), ".artifact-index-", indexDir, ""); err != nil {
				t.Fatal(err)
			}
		},
		"after an index write that failed before its rename": func(t *testing.T, indexDir string) {
			if err := WriteIndexAtomically(filepath.Join(indexDir, "index.json"), []byte("{\"new\": true}\n"), ".artifact-index-", filepath.Join(indexDir, "not-an-ancestor"), registrationA); err == nil {
				t.Fatal("an index write with a wrong sync root succeeded")
			}
			missing := filepath.Join(indexDir, "missing", "index.json")
			if err := WriteIndexAtomically(missing, []byte("{\"new\": true}\n"), ".artifact-index-", filepath.Dir(missing), registrationB); err == nil {
				t.Fatal("an index write into a missing directory succeeded")
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			useBootID(t, bootA)
			runtimeDir, storageRoot, indexDir := indexWriteLayout(t)
			failing := false
			recordSyncs(t, filepath.Join(storageRoot, "watched"), func(string, bool) bool { return failing })
			if err := OpenSyncFailureRecords(runtimeDir, storageRoot, indexDir); err != nil {
				t.Fatal(err)
			}
			before(t, indexDir)
			failing = true
			if err := WriteFileAtomically(filepath.Join(storageRoot, "blob"), []byte("blob\n"), ".ars-upload-", storageRoot); err == nil {
				t.Fatal("the blob write with a failed sync succeeded")
			}
			requireFailedRegistration(t, "", runtimeDir, storageRoot, indexDir)
			if err := restartARS(t, runtimeDir, storageRoot, indexDir); err != nil {
				t.Fatal(err)
			}
			if SyncFailure() == nil || len(WithheldRegistrations()) != 0 {
				t.Fatalf("after a restart: SyncFailure() = %v, withheld %v, want stopped and nothing withheld", SyncFailure(), WithheldRegistrations())
			}
		})
	}
}

// At startup ARS withholds the failed registration of every record that keeps
// its writes stopped, each once: the runtime record and the markers of this
// boot, and a record that names no boot ID; not one of an earlier boot,
// whose markers ARS removes before it writes again.
func TestTheRecordsThatStopWritesNameTheWithheldRegistrations(t *testing.T) {
	useBootID(t, bootA)
	runtimeDir, storageRoot, indexDir := t.TempDir(), t.TempDir(), t.TempDir()
	captureLog(t)
	clearSyncFailure(t)
	place := func(dir string, marker syncFailureMarker) {
		payload, err := json.Marshal(marker)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, syncFailureMarkerName), payload, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeRuntimeRecordAt(t, runtimeDir, runtimeRecordPage(syncFailureMarker{BootID: bootA, Error: "e", FailedRegistration: registrationA}))
	place(storageRoot, syncFailureMarker{BootID: bootA, Error: "e", FailedRegistration: registrationA})
	place(indexDir, syncFailureMarker{Error: "no boot ID", FailedRegistration: registrationB})
	if err := restartARS(t, runtimeDir, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	if want := []string{registrationA, registrationB}; SyncFailure() == nil || !reflect.DeepEqual(WithheldRegistrations(), want) {
		t.Fatalf("SyncFailure() = %v, withheld %v, want stopped and %v", SyncFailure(), WithheldRegistrations(), want)
	}

	writeRuntimeRecordAt(t, runtimeDir, runtimeRecordPage(syncFailureMarker{BootID: bootB, Error: "e", FailedRegistration: registrationA}))
	place(storageRoot, syncFailureMarker{BootID: bootB, Error: "e", FailedRegistration: registrationA})
	place(indexDir, syncFailureMarker{BootID: bootA, Error: "e"})
	if err := restartARS(t, runtimeDir, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	if SyncFailure() == nil || len(WithheldRegistrations()) != 0 {
		t.Fatalf("earlier boot's records beside one of this boot naming none: SyncFailure() = %v, withheld %v, want stopped and nothing withheld", SyncFailure(), WithheldRegistrations())
	}
}

// The runtime record keeps the failed registration whole when it cuts a long
// error to fit.
func TestTheRuntimeRecordKeepsTheFailedRegistrationWhole(t *testing.T) {
	long := syncFailureMarker{BootID: bootA, Error: strings.Repeat("e", 3*runtimeRecordSize), FailedRegistration: registrationA}
	var decoded syncFailureMarker
	if page := runtimeRecordPage(long); len(page) != runtimeRecordSize || json.Unmarshal(page, &decoded) != nil {
		t.Fatalf("record of %d bytes does not decode", len(page))
	}
	if decoded.FailedRegistration != registrationA || decoded.BootID != bootA || decoded.Error == "" || !strings.HasPrefix(long.Error, decoded.Error) {
		t.Fatalf("record holds %+v, want the boot ID and the failed registration whole and a start of the error", decoded)
	}
}

// The registration stays recorded until the sync of the sync root, the last
// one: an index write whose sync root is above the index directory records
// it when only that last sync fails. (ARS syncs the index up to its own
// directory, so there the first directory sync is the last.)
func TestTheRegistrationStaysRecordedUntilTheLastDirectorySync(t *testing.T) {
	useBootID(t, bootA)
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	root := t.TempDir()
	indexDir := filepath.Join(root, "index")
	if err := os.Mkdir(indexDir, 0o700); err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(indexDir, "index.json")
	recordSyncs(t, indexPath, func(name string, isDir bool) bool { return isDir && filepath.Clean(name) == filepath.Clean(root) })
	if err := OpenSyncFailureRecords(runtimeDir, storageRoot); err != nil {
		t.Fatal(err)
	}
	if err := WriteIndexAtomically(indexPath, []byte("{}\n"), ".artifact-index-", root, registrationA); err == nil {
		t.Fatal("the index write with a failed sync of its sync root succeeded")
	}
	requireFailedRegistration(t, registrationA, runtimeDir, storageRoot)
}

// A blob write that starts and ends while an index write is under way leaves
// that write's registration as it is: only the index write's own last sync
// clears it. A failure after the blob write still records it.
func TestABlobWriteLeavesTheRegistrationUnderWayAlone(t *testing.T) {
	useBootID(t, bootA)
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	failing := false
	recordSyncs(t, filepath.Join(storageRoot, "watched"), func(string, bool) bool { return failing })
	if err := OpenSyncFailureRecords(runtimeDir, storageRoot); err != nil {
		t.Fatal(err)
	}
	setPendingRegistration(registrationA)
	if err := WriteFileAtomically(filepath.Join(storageRoot, "blob"), []byte("blob\n"), ".ars-upload-", storageRoot); err != nil {
		t.Fatal(err)
	}
	failing = true
	if err := WriteFileAtomically(filepath.Join(storageRoot, "other"), []byte("other\n"), ".ars-upload-", storageRoot); err == nil {
		t.Fatal("the blob write with a failed sync succeeded")
	}
	requireFailedRegistration(t, registrationA, runtimeDir, storageRoot)
}

// The last sync of an index write clears the registration in the same hold
// of syncLock in which it succeeds: a sync of another write that fails right
// after it, before the index write has returned and cleared the registration
// again, does not record a registration that is already on the disk and that
// ARS answers as registered.
func TestTheLastSyncOfAnIndexWriteClearsTheRegistration(t *testing.T) {
	useBootID(t, bootA)
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	failing := false
	recordSyncs(t, filepath.Join(storageRoot, "watched"), func(string, bool) bool { return failing })
	if err := OpenSyncFailureRecords(runtimeDir, storageRoot); err != nil {
		t.Fatal(err)
	}
	setPendingRegistration(registrationA)
	directory, err := os.Open(storageRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	if err := syncOne(directory, true); err != nil {
		t.Fatal(err)
	}

	failing = true
	if err := WriteFileAtomically(filepath.Join(storageRoot, "blob"), []byte("blob\n"), ".ars-upload-", storageRoot); err == nil {
		t.Fatal("the blob write with a failed sync succeeded")
	}
	requireFailedRegistration(t, "", runtimeDir, storageRoot)
}
