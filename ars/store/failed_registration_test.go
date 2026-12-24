package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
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
	var synced string
	recorded := syncFile
	syncFile = func(f *os.File) error {
		synced = f.Name()
		return recorded(f)
	}
	overwrite := overwriteRuntimeRecord
	t.Cleanup(func() { overwriteRuntimeRecord = overwrite })
	overwriteRuntimeRecord = func(record *os.File, page []byte) (int, error) {
		n, err := overwrite(record, page)
		if strings.HasPrefix(filepath.Base(synced), ".artifact-index-") && bytes.Equal(page, blankRuntimeRecord()) {
			// A blob write's sync fails right after the new index was synced
			// and its mark cleared (syncLock is held here, as it is around
			// stopWrites).
			synced = ""
			stopWrites(errors.New("synthetic failure of a blob sync"))
		}
		return n, err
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

// A directory that ARS cannot open to sync it after a write renamed a new
// file into place, here because it lost its read permission (the temporary
// file and the rename need only write and search permission), cannot be
// synced: what the rename did may not survive a crash. ARS treats that as a
// failed sync. It stops writes, records the registration under way, and logs
// the operating system's error for the open, so that an ARS restarted in the
// same boot withholds a registration the disk holds and ARS answered with a
// failure, even once the directory is readable again. Before, the write only
// failed: writes went on, nothing was recorded, and a restarted ARS served
// that registration (check 01 of ES #144, F1).
func TestADirectoryARSCannotOpenToSyncStopsWrites(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens a directory without read permission anyway")
	}
	for _, test := range []struct {
		name             string
		underWay         string // a registration another index write has under way
		write            func(storageRoot, indexDir string) error
		unreadable       func(storageRoot, indexDir string) string
		wantRegistration string
		wantRenamed      func(storageRoot, indexDir string) string
	}{
		{
			name: "the index directory, after the new index was renamed into place",
			write: func(_, indexDir string) error {
				return WriteIndexAtomically(filepath.Join(indexDir, "index.json"), []byte("{\"new\": true}\n"), ".artifact-index-", indexDir, registrationA)
			},
			unreadable:       func(_, indexDir string) string { return indexDir },
			wantRegistration: registrationA,
			wantRenamed:      func(_, indexDir string) string { return filepath.Join(indexDir, "index.json") },
		},
		{
			name: "a storage directory, with no index write under way",
			write: func(storageRoot, _ string) error {
				return WriteFileAtomically(filepath.Join(storageRoot, "blob"), []byte("{\"new\": true}\n"), ".ars-upload-", storageRoot)
			},
			unreadable:       func(storageRoot, _ string) string { return storageRoot },
			wantRegistration: "",
			wantRenamed:      func(storageRoot, _ string) string { return filepath.Join(storageRoot, "blob") },
		},
		{
			name:     "a storage directory, while an index write is under way",
			underWay: registrationB,
			write: func(storageRoot, _ string) error {
				return WriteFileAtomically(filepath.Join(storageRoot, "blob"), []byte("{\"new\": true}\n"), ".ars-upload-", storageRoot)
			},
			unreadable:       func(storageRoot, _ string) string { return storageRoot },
			wantRegistration: registrationB,
			wantRenamed:      func(storageRoot, _ string) string { return filepath.Join(storageRoot, "blob") },
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			useBootID(t, bootA)
			clearSyncFailure(t)
			logged := captureLog(t)
			runtimeDir, storageRoot, indexDir := indexWriteLayout(t)
			if err := OpenSyncFailureRecords(runtimeDir, storageRoot, indexDir); err != nil {
				t.Fatal(err)
			}
			if test.underWay != "" {
				setPendingRegistration(test.underWay)
			}
			unreadable := test.unreadable(storageRoot, indexDir)
			if err := os.Chmod(unreadable, 0o300); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(unreadable, 0o700) })
			err := test.write(storageRoot, indexDir)
			if chmodErr := os.Chmod(unreadable, 0o700); chmodErr != nil {
				t.Fatal(chmodErr)
			}
			if err == nil || !errors.Is(err, os.ErrPermission) || !strings.Contains(err.Error(), "open directory "+unreadable+" to sync it") {
				t.Fatalf("the write = %v, want the failure to open %s to sync it", err, unreadable)
			}
			if got := readOrAbsent(t, test.wantRenamed(storageRoot, indexDir)); got != "{\"new\": true}\n" {
				t.Fatalf("the new file is not in place (%q): the directory sync is not what failed", got)
			}
			if SyncFailure() == nil {
				t.Fatal("ARS writes on after a directory it could not open to sync it")
			}
			if again := WriteFileAtomically(filepath.Join(storageRoot, "later"), []byte("later\n"), ".ars-upload-", storageRoot); again == nil {
				t.Fatal("a later write succeeded")
			}
			requireFailedRegistration(t, test.wantRegistration, runtimeDir, storageRoot, indexDir)
			if want := "ARS stopped writing after a sync of its storage failed (open " + unreadable + ": permission denied); reboot the host, then restart ARS"; !strings.Contains(logged.String(), want) {
				t.Fatalf("log = %q, want %q", logged.String(), want)
			}

			setPendingRegistration("")
			if err := restartARS(t, runtimeDir, storageRoot, indexDir); err != nil {
				t.Fatal(err)
			}
			var wantWithheld []string
			if test.wantRegistration != "" {
				wantWithheld = []string{test.wantRegistration}
			}
			if SyncFailure() == nil || !reflect.DeepEqual(WithheldRegistrations(), wantWithheld) {
				t.Fatalf("after a restart in the same boot: SyncFailure() = %v, withheld %v, want stopped and %v withheld", SyncFailure(), WithheldRegistrations(), wantWithheld)
			}
		})
	}
}

// The second cause contracts.md section 6 names for a directory ARS cannot
// open to sync it: the process ran out of file descriptors. The test lowers
// the soft descriptor limit, takes every free descriptor, and syncs the index
// directory as the last sync of an index write would after the rename. That
// stops writes like a failed sync, records the registration under way in
// the runtime record, and a restart in the same boot withholds it. Under
// real exhaustion ARS cannot write the markers either, but the record names
// the boot, whose ID ARS read at startup, so that a reboot alone clears it.
// Adopted from check 02 of ES #144 (C02-N1). It needs no root and no /proc,
// so it runs on macOS too.
func TestADirectoryARSCannotOpenForWantOfDescriptorsStopsWrites(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	captureLog(t)
	runtimeDir, storageRoot, indexDir := indexWriteLayout(t)
	if err := OpenSyncFailureRecords(runtimeDir, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	setPendingRegistration(registrationA)
	defer setPendingRegistration("")

	var saved syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &saved); err != nil {
		t.Fatal(err)
	}
	// A low soft limit, then every free descriptor below it taken, so that
	// the next open fails whatever this process already holds.
	lowered := saved
	if lowered.Cur > 256 {
		lowered.Cur = 256
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lowered); err != nil {
		t.Fatal(err)
	}
	var fillers []*os.File
	release := func() {
		for _, f := range fillers {
			_ = f.Close()
		}
		fillers = nil
		_ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &saved)
	}
	defer release()
	for {
		f, err := os.Open(os.DevNull)
		if err != nil {
			if !errors.Is(err, syscall.EMFILE) {
				t.Fatalf("filling descriptors: %v", err)
			}
			break
		}
		fillers = append(fillers, f)
	}
	syncErr := syncDirectory(indexDir, true)
	release()

	if !errors.Is(syncErr, syscall.EMFILE) {
		t.Fatalf("syncDirectory = %v, want the failure to open it for want of descriptors", syncErr)
	}
	if SyncFailure() == nil {
		t.Fatal("ARS writes on after a directory it could not open for want of descriptors")
	}
	if marker, found := readRuntimeRecord(t, runtimeDir); !found || marker.BootID != bootA || marker.FailedRegistration != registrationA {
		t.Fatalf("runtime record = %+v, %v, want a failure naming boot %s and registration %s", marker, found, bootA, registrationA)
	}

	setPendingRegistration("")
	if err := restartARS(t, runtimeDir, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	if SyncFailure() == nil || !reflect.DeepEqual(WithheldRegistrations(), []string{registrationA}) {
		t.Fatalf("after a restart in the same boot: SyncFailure() = %v, withheld %v, want stopped and [%s]", SyncFailure(), WithheldRegistrations(), registrationA)
	}
	useBootID(t, bootB)
	if err := restartARS(t, runtimeDir, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	if SyncFailure() != nil {
		t.Fatalf("after a reboot: SyncFailure() = %v, want none", SyncFailure())
	}
}

// A directory ARS cannot open once its writes stopped records nothing: the
// records keep the first failure and the registration it found under way,
// although another registration is under way by then.
func TestADirectoryARSCannotOpenAfterWritesStoppedRecordsNothing(t *testing.T) {
	useBootID(t, bootA)
	runtimeDir, storageRoot, indexDir := indexWriteLayout(t)
	indexPath := filepath.Join(indexDir, "index.json")
	recordSyncs(t, indexPath, func(_ string, isDir bool) bool { return isDir })
	if err := OpenSyncFailureRecords(runtimeDir, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	if err := WriteIndexAtomically(indexPath, []byte("{\"new\": true}\n"), ".artifact-index-", indexDir, registrationA); err == nil {
		t.Fatal("the index write with a failed sync succeeded")
	}
	first := SyncFailure()
	before, _ := readRuntimeRecord(t, runtimeDir)

	setPendingRegistration(registrationB)
	defer setPendingRegistration("")
	missing := filepath.Join(storageRoot, "missing")
	if err := syncDirectory(missing, false); err == nil || err.Error() != first.Error() {
		t.Fatalf("syncDirectory of a directory that cannot be opened after writes stopped = %v, want the first failure %v", err, first)
	}
	if after, _ := readRuntimeRecord(t, runtimeDir); after != before {
		t.Fatalf("runtime record = %+v, want it unchanged: %+v", after, before)
	}
	requireFailedRegistration(t, registrationA, runtimeDir, storageRoot, indexDir)
}

// A directory ARS cannot open is recorded under syncLock, as a failed sync
// is: while another write's sync holds the lock it waits, and when that sync
// fails it returns that failure and records nothing of its own, so the
// records name one failure and the registration that failure found.
func TestADirectoryARSCannotOpenWaitsForASyncUnderWay(t *testing.T) {
	useBootID(t, bootA)
	runtimeDir, storageRoot, indexDir := indexWriteLayout(t)
	missing := filepath.Join(storageRoot, "missing")
	var opened error
	done := make(chan struct{})
	recordSyncs(t, filepath.Join(storageRoot, "blob"), func(_ string, isDir bool) bool {
		if isDir {
			return false
		}
		go func() {
			opened = syncDirectory(missing, false)
			close(done)
		}()
		select {
		case <-done:
			t.Error("a directory ARS could not open was recorded while another write's sync held syncLock")
		case <-time.After(200 * time.Millisecond):
		}
		return true
	})
	if err := OpenSyncFailureRecords(runtimeDir, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomically(filepath.Join(storageRoot, "blob"), []byte("blob\n"), ".ars-upload-", storageRoot); err == nil {
		t.Fatal("the blob write with a failed sync succeeded")
	}
	<-done
	var earlier EarlierSyncFailedError
	if !errors.As(opened, &earlier) || !strings.Contains(earlier.Error(), "synthetic sync failure") {
		t.Fatalf("the directory ARS could not open = %v, want the blob's failed sync", opened)
	}
	if marker, found := readRuntimeRecord(t, runtimeDir); !found || marker.Error != "synthetic sync failure" {
		t.Fatalf("runtime record = %+v, %v, want only the blob's failed sync", marker, found)
	}
}

// On a host whose boot ID ARS cannot read (macOS for an ARS run there
// directly), a record keeps writes stopped and the registration it names is
// withheld too (check 01 of ES #144, N1).
func TestAHostWithoutABootIDWithholdsTheFailedRegistration(t *testing.T) {
	useBootID(t, "")
	runtimeDir, storageRoot, indexDir := t.TempDir(), t.TempDir(), t.TempDir()
	captureLog(t)
	clearSyncFailure(t)
	writeRuntimeRecordAt(t, runtimeDir, runtimeRecordPage(syncFailureMarker{BootID: bootA, Error: "e", FailedRegistration: registrationA}))
	if err := restartARS(t, runtimeDir, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	if SyncFailure() == nil || !reflect.DeepEqual(WithheldRegistrations(), []string{registrationA}) {
		t.Fatalf("host without a boot ID: SyncFailure() = %v, withheld %v, want stopped and [%s]", SyncFailure(), WithheldRegistrations(), registrationA)
	}
}
