package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// syncRecord is one call of syncFile: what was synced, and what the final
// path held at that moment.
type syncRecord struct {
	name  string
	isDir bool
	// final is the content of the watched path when the sync ran, or
	// "<absent>" when it did not exist.
	final string
}

const absent = "<absent>"

// recordSyncs replaces syncFile for the rest of the test with one that
// records every call and then syncs for real, so the real sync of files and
// directories runs on this platform too. fail, when set, decides which calls
// fail instead of syncing.
func recordSyncs(t *testing.T, watched string, fail func(name string, isDir bool) bool) *[]syncRecord {
	t.Helper()
	clearSyncFailure(t)
	if fail != nil {
		captureLog(t)
	}
	var records []syncRecord
	previous := syncFile
	t.Cleanup(func() { syncFile = previous })
	syncFile = func(f *os.File) error {
		info, err := f.Stat()
		if err != nil {
			t.Fatalf("stat %s while syncing it: %v", f.Name(), err)
		}
		final := absent
		if data, err := os.ReadFile(watched); err == nil {
			final = string(data)
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("read %s: %v", watched, err)
		}
		records = append(records, syncRecord{name: filepath.Clean(f.Name()), isDir: info.IsDir(), final: final})
		if fail != nil && fail(f.Name(), info.IsDir()) {
			return errors.New("synthetic sync failure")
		}
		return f.Sync()
	}
	return &records
}

// clearSyncFailure starts the test as a new ARS process would, with no failed
// sync, and leaves the next test the same way.
func clearSyncFailure(t *testing.T) {
	t.Helper()
	firstSyncFailure.Store(nil)
	previousDirs := markerDirs
	markerDirs = nil
	t.Cleanup(func() {
		firstSyncFailure.Store(nil)
		markerDirs = previousDirs
	})
}

// useBootID makes the host's boot ID id for the rest of the test, or makes
// it unreadable when id is "".
func useBootID(t *testing.T, id string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "boot_id")
	if id != "" {
		if err := os.WriteFile(path, []byte(id+"\n"), 0o444); err != nil {
			t.Fatal(err)
		}
	}
	previous := bootIDPath
	bootIDPath = path
	t.Cleanup(func() { bootIDPath = previous })
}

const (
	bootA = "11111111-2222-3333-4444-555555555555"
	bootB = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
)

// restartARS forgets this process's stopped writes, as a new ARS process
// starts without them, and opens the markers in dirs as ARS does at startup.
func restartARS(t *testing.T, dirs ...string) error {
	t.Helper()
	firstSyncFailure.Store(nil)
	return OpenSyncFailureMarkers(dirs...)
}

func readMarker(t *testing.T, dir string) (syncFailureMarker, bool) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, syncFailureMarkerName))
	if errors.Is(err, os.ErrNotExist) {
		return syncFailureMarker{}, false
	}
	if err != nil {
		t.Fatal(err)
	}
	var marker syncFailureMarker
	if err := json.Unmarshal(data, &marker); err != nil {
		t.Fatalf("marker in %s: %v", dir, err)
	}
	return marker, true
}

// failOneSync makes a write's file sync fail, as recordSyncs does, in a
// process whose markers are in dirs, and returns what it logged.
func failOneSync(t *testing.T, dirs ...string) *bytes.Buffer {
	t.Helper()
	recordSyncs(t, filepath.Join(dirs[0], "watched"), func(name string, isDir bool) bool { return !isDir })
	logged := captureLog(t)
	if err := OpenSyncFailureMarkers(dirs...); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomically(filepath.Join(dirs[0], "file"), []byte("content\n"), ".write-test-", dirs[0]); err == nil {
		t.Fatal("the write with a failed sync succeeded")
	}
	return logged
}

// captureLog sends the standard logger's output to a buffer for the rest of
// the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buffer bytes.Buffer
	previousWriter, previousFlags := log.Writer(), log.Flags()
	log.SetOutput(&buffer)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
	})
	return &buffer
}

func dirRecord(name, final string) syncRecord {
	return syncRecord{name: filepath.Clean(name), isDir: true, final: final}
}

// requireTemporaryFileRecord checks that record is the sync of a new file in
// dir whose name starts with prefix, taken while the final path still held
// before, and returns the record so the rest can be compared exactly.
func requireTemporaryFileRecord(t *testing.T, record syncRecord, dir, prefix, before string) {
	t.Helper()
	if record.isDir || filepath.Dir(record.name) != filepath.Clean(dir) || !strings.HasPrefix(filepath.Base(record.name), prefix) {
		t.Fatalf("first sync = %+v, want the new file %s* in %s", record, prefix, dir)
	}
	if record.final != before {
		t.Fatalf("the new file was synced when the final path held %q, want %q: the file must be synced before it is renamed into place", record.final, before)
	}
}

func requireNoTemporaryFiles(t *testing.T, dir, prefix string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), prefix) {
			t.Fatalf("%s still holds the temporary file %s", dir, entry.Name())
		}
	}
}

func readOrAbsent(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return absent
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// A power loss right after ARS answered must not take the write away: the
// new file is synced before the rename, and after the rename every directory
// from the file's own up to the sync root, bottom up, so that each name on the
// way is on the disk too. The same holds when the write replaces a file.
func TestWriteFileAtomicallySyncsTheFileBeforeTheRenameAndEveryDirectoryAfter(t *testing.T) {
	for _, before := range []string{absent, "old content\n"} {
		root := t.TempDir()
		dir := filepath.Join(root, "a", "b")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "file")
		if before != absent {
			if err := os.WriteFile(path, []byte(before), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		records := recordSyncs(t, path, nil)

		if err := WriteFileAtomically(path, []byte("new content\n"), ".write-test-", root); err != nil {
			t.Fatalf("before %q: %v", before, err)
		}

		if len(*records) != 4 {
			t.Fatalf("before %q: syncs = %+v, want the new file, then %s, %s and %s", before, *records, dir, filepath.Dir(dir), root)
		}
		requireTemporaryFileRecord(t, (*records)[0], dir, ".write-test-", before)
		wantDirs := []syncRecord{
			dirRecord(dir, "new content\n"),
			dirRecord(filepath.Dir(dir), "new content\n"),
			dirRecord(root, "new content\n"),
		}
		if got := (*records)[1:]; !reflect.DeepEqual(got, wantDirs) {
			t.Fatalf("before %q: directory syncs = %+v, want %+v: each directory up to the sync root, after the rename", before, got, wantDirs)
		}
		if got := readOrAbsent(t, path); got != "new content\n" {
			t.Fatalf("before %q: path holds %q", before, got)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("before %q: mode %v, want 0600", before, info.Mode().Perm())
		}
		requireNoTemporaryFiles(t, dir, ".write-test-")
	}
}

// ARS's files are 0600 whatever the umask: os.CreateTemp creates 0600 less
// the umask, and a umask that takes the owner's write bit would leave a file
// ARS could not write again.
func TestWriteFileAtomicallyWritesMode0600UnderANarrowUmask(t *testing.T) {
	clearSyncFailure(t)
	root := t.TempDir()
	path := filepath.Join(root, "file")
	previous := syscall.Umask(0o277)
	err := WriteFileAtomically(path, []byte("content\n"), ".write-test-", root)
	syscall.Umask(previous)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v under umask 0277, want 0600", info.Mode().Perm())
	}
}

// When the new file cannot be synced, nothing is renamed: the path keeps what
// it held, the new file is removed, and no directory is synced.
func TestWriteFileAtomicallyLeavesThePathAsItWasWhenTheFileCannotBeSynced(t *testing.T) {
	for _, before := range []string{absent, "old content\n"} {
		root := t.TempDir()
		path := filepath.Join(root, "file")
		if before != absent {
			if err := os.WriteFile(path, []byte(before), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		records := recordSyncs(t, path, func(name string, isDir bool) bool { return !isDir })

		err := WriteFileAtomically(path, []byte("new content\n"), ".write-test-", root)
		if err == nil || !strings.Contains(err.Error(), "sync temporary file") {
			t.Fatalf("before %q: error = %v, want the failed sync of the new file", before, err)
		}
		if len(*records) != 1 {
			t.Fatalf("before %q: syncs = %+v, want only the failed sync of the new file", before, *records)
		}
		if got := readOrAbsent(t, path); got != before {
			t.Fatalf("before %q: path holds %q after a failed sync", before, got)
		}
		requireNoTemporaryFiles(t, root, ".write-test-")
	}
}

// When a directory cannot be synced, the write is reported as failed: the
// rename may not survive a power loss.
func TestWriteFileAtomicallyReportsADirectoryThatCannotBeSynced(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "a")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "file")
	for _, failing := range []string{dir, root} {
		recordSyncs(t, path, func(name string, isDir bool) bool { return isDir && filepath.Clean(name) == failing })
		err := WriteFileAtomically(path, []byte("new content\n"), ".write-test-", root)
		if err == nil || !strings.Contains(err.Error(), "sync directory "+failing) {
			t.Fatalf("failing sync of %s: error = %v, want that directory's failed sync", failing, err)
		}
	}
}

// A sync root that is not an ancestor of the file is refused before anything
// is written, so a mistake cannot leave a renamed file whose directories were
// never synced.
func TestWriteFileAtomicallyRefusesASyncRootThatIsNotAnAncestor(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "a")
	other := filepath.Join(root, "b")
	for _, made := range []string{dir, other} {
		if err := os.Mkdir(made, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "file")
	records := recordSyncs(t, path, nil)
	for _, syncRoot := range []string{other, filepath.Join(dir, "below")} {
		err := WriteFileAtomically(path, []byte("new content\n"), ".write-test-", syncRoot)
		if err == nil || !strings.Contains(err.Error(), "is not "+dir+" or one of its ancestors") {
			t.Fatalf("sync root %s: error = %v, want a refused sync root", syncRoot, err)
		}
		if got := readOrAbsent(t, path); got != absent {
			t.Fatalf("sync root %s: path holds %q", syncRoot, got)
		}
		requireNoTemporaryFiles(t, dir, ".write-test-")
	}
	if len(*records) != 0 {
		t.Fatalf("syncs = %+v, want none", *records)
	}
}

// After a failed sync Linux may drop what it could not write and report the
// error only once, so a later sync of the same directory can succeed although
// the earlier rename never reached the disk. The first failed sync, of the new
// file or of any directory, therefore stops every later write of this ARS
// process, without touching the disk, and is logged once with what the
// operator has to do.
func TestAFailedSyncStopsEveryLaterWrite(t *testing.T) {
	for _, failingFile := range []bool{true, false} {
		root := t.TempDir()
		dir := filepath.Join(root, "a")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "file")
		failed := false
		records := recordSyncs(t, path, func(name string, isDir bool) bool {
			if failed || isDir == failingFile || (isDir && filepath.Clean(name) != root) {
				return false
			}
			failed = true
			return true
		})
		logged := captureLog(t)

		if err := WriteFileAtomically(path, []byte("first\n"), ".write-test-", root); err == nil {
			t.Fatalf("failing file %v: the write with a failed sync succeeded", failingFile)
		}
		if !failed {
			t.Fatalf("failing file %v: no sync failed", failingFile)
		}
		var refusal EarlierSyncFailedError
		if err := SyncFailure(); !errors.As(err, &refusal) || refusal.Err == nil || refusal.Err.Error() != "synthetic sync failure" {
			t.Fatalf("failing file %v: SyncFailure() = %v, want the first failed sync", failingFile, err)
		}
		wantLog := "ARS stopped writing after a sync of its storage failed (synthetic sync failure); reboot the host, then restart ARS\n"
		if logged.String() != wantLog {
			t.Fatalf("failing file %v: log = %q, want %q", failingFile, logged.String(), wantLog)
		}

		syncsBefore := len(*records)
		other := filepath.Join(dir, "other")
		for _, target := range []string{path, other, filepath.Join(root, "missing", "file")} {
			err := WriteFileAtomically(target, []byte("second\n"), ".write-test-", root)
			if !errors.As(err, &refusal) || !strings.Contains(err.Error(), "reboot the host, then restart ARS") {
				t.Fatalf("failing file %v: write of %s after a failed sync = %v, want the refusal", failingFile, target, err)
			}
		}
		if len(*records) != syncsBefore {
			t.Fatalf("failing file %v: syncs after the failure = %+v, want none", failingFile, (*records)[syncsBefore:])
		}
		if got := readOrAbsent(t, other); got != absent {
			t.Fatalf("failing file %v: %s holds %q after the refusal", failingFile, other, got)
		}
		if failingFile {
			if got := readOrAbsent(t, path); got != absent {
				t.Fatalf("failing file %v: %s holds %q", failingFile, path, got)
			}
		} else if got := readOrAbsent(t, path); got != "first\n" {
			t.Fatalf("failing file %v: %s holds %q, want the renamed first write", failingFile, path, got)
		}
		requireNoTemporaryFiles(t, dir, ".write-test-")
		if logged.String() != wantLog {
			t.Fatalf("failing file %v: log after the refusals = %q, want the one line %q", failingFile, logged.String(), wantLog)
		}
	}
}

// A sync that was about to start when another write's sync failed is
// refused too: the check runs under the same lock as the sync, so a write
// that began before the failure cannot finish on a sync that ran after it.
func TestASyncThatStartsAfterAFailureIsRefused(t *testing.T) {
	root := t.TempDir()
	records := recordSyncs(t, filepath.Join(root, "watched"), func(name string, isDir bool) bool { return true })
	logged := captureLog(t)
	directory, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	if err := syncOne(directory); err == nil || err.Error() != "synthetic sync failure" {
		t.Fatalf("first sync = %v, want the synthetic failure", err)
	}
	var refusal EarlierSyncFailedError
	if err := syncOne(directory); !errors.As(err, &refusal) {
		t.Fatalf("sync after the failure = %v, want the refusal", err)
	}
	if len(*records) != 1 {
		t.Fatalf("syncs = %+v, want only the failed one", *records)
	}
	if lines := strings.Count(logged.String(), "\n"); lines != 1 {
		t.Fatalf("log = %q, want only the first failure logged", logged.String())
	}
}

// Syncs run one at a time, so that no sync starts while another may still
// fail. Writes that run at once still all succeed.
func TestSyncsRunOneAtATime(t *testing.T) {
	clearSyncFailure(t)
	var inFlight, most atomic.Int32
	previous := syncFile
	t.Cleanup(func() { syncFile = previous })
	syncFile = func(f *os.File) error {
		now := inFlight.Add(1)
		for {
			seen := most.Load()
			if now <= seen || most.CompareAndSwap(seen, now) {
				break
			}
		}
		time.Sleep(2 * time.Millisecond)
		inFlight.Add(-1)
		return nil
	}

	root := t.TempDir()
	var group sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		dir := filepath.Join(root, string(rune('a'+i)))
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		group.Add(1)
		go func() {
			defer group.Done()
			errs <- WriteFileAtomically(filepath.Join(dir, "file"), []byte("content\n"), ".write-test-", root)
		}()
	}
	group.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := most.Load(); got != 1 {
		t.Fatalf("at most %d syncs ran at once, want 1", got)
	}
}

// A new blob is synced, and so is every directory from its shard directory up
// to the storage root, because the upload may just have created the shard
// directories.
func TestFilesystemStoreWriteSyncsANewBlobUpToTheStorageRoot(t *testing.T) {
	root := t.TempDir()
	blobStore, err := NewFilesystemStore(root)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("blob bytes\n")
	digest := DigestBytes(data)
	blobPath, err := ResolvePath(root, digest)
	if err != nil {
		t.Fatal(err)
	}
	records := recordSyncs(t, blobPath, nil)

	created, err := blobStore.Write(digest, data)
	if err != nil || !created {
		t.Fatalf("Write = %v, %v, want a created blob", created, err)
	}

	shard := filepath.Dir(blobPath)
	if len(*records) != 5 {
		t.Fatalf("syncs = %+v, want the new file, then four directories up to %s", *records, root)
	}
	requireTemporaryFileRecord(t, (*records)[0], shard, ".ars-upload-", absent)
	wantDirs := []syncRecord{
		dirRecord(shard, string(data)),
		dirRecord(filepath.Dir(shard), string(data)),
		dirRecord(filepath.Join(root, "sha256"), string(data)),
		dirRecord(root, string(data)),
	}
	if got := (*records)[1:]; !reflect.DeepEqual(got, wantDirs) {
		t.Fatalf("directory syncs = %+v, want %+v", got, wantDirs)
	}
	if got, err := blobStore.Read(digest); err != nil || string(got) != string(data) {
		t.Fatalf("Read = %q, %v", got, err)
	}
}

// A blob that cannot be synced is not stored, and the upload fails.
func TestFilesystemStoreWriteFailsWhenANewBlobCannotBeSynced(t *testing.T) {
	root := t.TempDir()
	blobStore, err := NewFilesystemStore(root)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("blob bytes\n")
	digest := DigestBytes(data)
	blobPath, err := ResolvePath(root, digest)
	if err != nil {
		t.Fatal(err)
	}
	recordSyncs(t, blobPath, func(name string, isDir bool) bool { return !isDir })
	if created, err := blobStore.Write(digest, data); err == nil || created {
		t.Fatalf("Write = %v, %v, want a failure", created, err)
	}
	if exists, err := blobStore.Exists(digest); err != nil || exists {
		t.Fatalf("Exists = %v, %v after a failed sync, want no blob", exists, err)
	}
	requireNoTemporaryFiles(t, filepath.Dir(blobPath), ".ars-upload-")
}

// A blob that is already stored is written again from the uploaded bytes,
// as a new file renamed into place, before ARS reports it as stored: an
// earlier ARS process may have renamed it into place and stopped before
// syncing it, or its sync may have failed, and a sync of the stored file
// could then succeed without writing it. When the new write fails, the
// upload fails.
func TestFilesystemStoreWritesAStoredBlobAgainBeforeReportingIt(t *testing.T) {
	root := t.TempDir()
	blobStore, err := NewFilesystemStore(root)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("blob bytes\n")
	digest := DigestBytes(data)
	clearSyncFailure(t)
	if created, err := blobStore.Write(digest, data); err != nil || !created {
		t.Fatalf("first Write = %v, %v", created, err)
	}
	blobPath, err := ResolvePath(root, digest)
	if err != nil {
		t.Fatal(err)
	}
	shard := filepath.Dir(blobPath)
	stored, err := os.Stat(blobPath)
	if err != nil {
		t.Fatal(err)
	}

	records := recordSyncs(t, blobPath, nil)
	created, err := blobStore.Write(digest, data)
	if err != nil || created {
		t.Fatalf("second Write = %v, %v, want an existing blob", created, err)
	}
	if len(*records) != 5 {
		t.Fatalf("syncs = %+v, want a new file, then four directories up to %s", *records, root)
	}
	requireTemporaryFileRecord(t, (*records)[0], shard, ".ars-upload-", string(data))
	wantDirs := []syncRecord{
		dirRecord(shard, string(data)),
		dirRecord(filepath.Dir(shard), string(data)),
		dirRecord(filepath.Join(root, "sha256"), string(data)),
		dirRecord(root, string(data)),
	}
	if got := (*records)[1:]; !reflect.DeepEqual(got, wantDirs) {
		t.Fatalf("directory syncs = %+v, want %+v", got, wantDirs)
	}
	rewritten, err := os.Stat(blobPath)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(stored, rewritten) {
		t.Fatal("the stored blob is the same file after the second upload, want a new file renamed into place")
	}
	if got, err := blobStore.Read(digest); err != nil || string(got) != string(data) {
		t.Fatalf("Read = %q, %v", got, err)
	}
	requireNoTemporaryFiles(t, shard, ".ars-upload-")

	captureLog(t)
	for _, failing := range []string{"the new file", shard, root} {
		recordSyncs(t, blobPath, func(name string, isDir bool) bool {
			if failing == "the new file" {
				return !isDir
			}
			return filepath.Clean(name) == failing
		})
		if created, err := blobStore.Write(digest, data); err == nil || created {
			t.Fatalf("failing sync of %s: Write = %v, %v, want a failure", failing, created, err)
		}
	}
}

// The case the stop exists for: an upload whose rename is done but whose
// directory sync failed is answered with a failure, and its retry is
// answered with a failure too, although the blob is there to read, until ARS
// restarts. A sync now could succeed without writing the earlier rename.
func TestARetriedUploadAfterAFailedDirectorySyncIsNotReportedStored(t *testing.T) {
	root := t.TempDir()
	blobStore, err := NewFilesystemStore(root)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("blob bytes\n")
	digest := DigestBytes(data)
	blobPath, err := ResolvePath(root, digest)
	if err != nil {
		t.Fatal(err)
	}
	shard := filepath.Dir(blobPath)
	records := recordSyncs(t, blobPath, func(name string, isDir bool) bool { return isDir && filepath.Clean(name) == shard })
	captureLog(t)

	if created, err := blobStore.Write(digest, data); err == nil || created {
		t.Fatalf("first Write = %v, %v, want the failed directory sync", created, err)
	}
	if exists, err := blobStore.Exists(digest); err != nil || !exists {
		t.Fatalf("Exists = %v, %v, want the renamed blob in place", exists, err)
	}
	syncsBefore := len(*records)
	created, err := blobStore.Write(digest, data)
	var refusal EarlierSyncFailedError
	if created || !errors.As(err, &refusal) {
		t.Fatalf("retried Write = %v, %v, want the refusal", created, err)
	}
	if len(*records) != syncsBefore {
		t.Fatalf("the retry synced %+v, want nothing", (*records)[syncsBefore:])
	}
}

// A failed sync leaves a marker with the host's boot ID and the error in the
// storage root and in the index directory, written whole through a rename,
// so that a restart of ARS in the same boot still refuses to write. Each
// directory is named once.
func TestAFailedSyncLeavesAMarkerWithTheBootID(t *testing.T) {
	useBootID(t, bootA)
	storageRoot, indexDir := t.TempDir(), t.TempDir()
	failOneSync(t, storageRoot, indexDir, storageRoot)
	if !reflect.DeepEqual(markerDirs, []string{storageRoot, indexDir}) {
		t.Fatalf("marker directories = %v, want %v once each", markerDirs, []string{storageRoot, indexDir})
	}
	for _, dir := range []string{storageRoot, indexDir} {
		marker, found := readMarker(t, dir)
		if !found || marker.BootID != bootA || !strings.Contains(marker.Error, "synthetic sync failure") {
			t.Fatalf("marker in %s = %+v, %v, want boot ID %s and the failed sync", dir, marker, found, bootA)
		}
		requireNoTemporaryFiles(t, dir, syncFailureMarkerName+"-")
	}
	if err := SyncFailure(); err == nil || !strings.HasSuffix(err.Error(), "; reboot the host, then restart ARS") {
		t.Fatalf("SyncFailure() = %v, want the refusal that a reboot clears", err)
	}
}

// An ARS started in the boot that wrote the marker starts with its writes
// stopped, says so once in its log, and keeps the marker; one started after
// a reboot removes the marker and writes again.
func TestTheMarkerStopsWritesUntilTheHostReboots(t *testing.T) {
	useBootID(t, bootA)
	storageRoot, indexDir := t.TempDir(), t.TempDir()
	failOneSync(t, storageRoot, indexDir)

	logged := captureLog(t)
	if err := restartARS(t, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	var refusal EarlierSyncFailedError
	err := WriteFileAtomically(filepath.Join(indexDir, "index.json"), []byte("{}\n"), ".write-test-", indexDir)
	if !errors.As(err, &refusal) || len(refusal.Remove) != 0 {
		t.Fatalf("write after a restart in the same boot = %v, want the refusal a reboot clears", err)
	}
	wantLog := "ARS stopped writing after a sync of its storage failed (recorded by an earlier ARS process since the host started: synthetic sync failure); reboot the host, then restart ARS\n"
	if logged.String() != wantLog {
		t.Fatalf("log = %q, want the one line %q, each failure named once", logged.String(), wantLog)
	}
	for _, dir := range []string{storageRoot, indexDir} {
		if _, found := readMarker(t, dir); !found {
			t.Fatalf("the marker in %s is gone after a restart in the same boot", dir)
		}
	}

	useBootID(t, bootB)
	if err := restartARS(t, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	if err := SyncFailure(); err != nil {
		t.Fatalf("SyncFailure() after a reboot = %v, want none", err)
	}
	for _, dir := range []string{storageRoot, indexDir} {
		if _, found := readMarker(t, dir); found {
			t.Fatalf("the marker in %s is still there after a reboot", dir)
		}
	}
	recordSyncs(t, filepath.Join(indexDir, "index.json"), nil)
	if err := OpenSyncFailureMarkers(storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomically(filepath.Join(indexDir, "index.json"), []byte("{}\n"), ".write-test-", indexDir); err != nil {
		t.Fatalf("write after a reboot: %v", err)
	}
}

// Where ARS cannot read a boot ID, it cannot see a reboot: the refusal names
// the markers, which only the operator removes after rebooting, and a
// restart, however many, keeps writes stopped until they are gone. A marker
// that names no boot ID, or that is not one ARS wrote, does the same on a
// host that has one.
func TestWithoutABootIDTheOperatorRemovesTheMarkers(t *testing.T) {
	useBootID(t, "")
	storageRoot, indexDir := t.TempDir(), t.TempDir()
	logged := failOneSync(t, storageRoot, indexDir)
	markers := []string{filepath.Join(storageRoot, syncFailureMarkerName), filepath.Join(indexDir, syncFailureMarkerName)}
	wantAction := "; reboot the host, then remove " + markers[0] + " and " + markers[1] + " and restart ARS"
	if err := SyncFailure(); err == nil || !strings.HasSuffix(err.Error(), wantAction) {
		t.Fatalf("SyncFailure() = %v, want it to end %q", err, wantAction)
	}
	if !strings.HasSuffix(logged.String(), wantAction+"\n") {
		t.Fatalf("log = %q, want the line to end %q", logged.String(), wantAction)
	}
	if marker, _ := readMarker(t, storageRoot); marker.BootID != "" {
		t.Fatalf("marker = %+v, want no boot ID", marker)
	}

	for restart := 0; restart < 2; restart++ {
		if err := restartARS(t, storageRoot, indexDir); err != nil {
			t.Fatal(err)
		}
		if err := SyncFailure(); err == nil || !strings.HasSuffix(err.Error(), wantAction) || !strings.Contains(err.Error(), "(recorded by an earlier ARS process: ") {
			t.Fatalf("restart %d: SyncFailure() = %v, want it to end %q", restart, err, wantAction)
		}
	}
	for _, marker := range markers {
		if err := os.Remove(marker); err != nil {
			t.Fatal(err)
		}
	}
	if err := restartARS(t, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	if err := SyncFailure(); err != nil {
		t.Fatalf("SyncFailure() once the markers are removed = %v, want none", err)
	}

	payload, err := json.Marshal(syncFailureMarker{BootID: bootA, Error: "sync x: input/output error"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(markers[0], payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := restartARS(t, storageRoot); err != nil {
		t.Fatal(err)
	}
	if err := SyncFailure(); err == nil || !strings.HasSuffix(err.Error(), "; reboot the host, then remove "+markers[0]+" and restart ARS") {
		t.Fatalf("a marker with a boot ID on a host without one: SyncFailure() = %v, want the operator to remove it", err)
	}
	if err := os.Remove(markers[0]); err != nil {
		t.Fatalf("the marker with a boot ID is gone on a host without one: %v", err)
	}

	useBootID(t, bootA)
	for name, content := range map[string]string{
		"no boot ID":       `{"boot_id":"","error":"sync x: input/output error"}`,
		"not a boot ID":    `{"boot_id":"yesterday","error":"sync x: input/output error"}`,
		"not ARS's marker": `{"boot_id":`,
	} {
		path := filepath.Join(storageRoot, syncFailureMarkerName)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := restartARS(t, storageRoot); err != nil {
			t.Fatal(err)
		}
		if err := SyncFailure(); err == nil || !strings.HasSuffix(err.Error(), "; reboot the host, then remove "+path+" and restart ARS") {
			t.Fatalf("%s: SyncFailure() = %v, want the operator to remove %s", name, err, path)
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("%s: the marker is gone: %v", name, err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}

// With markers from two boots, the one from before the reboot is removed and
// the one from this boot keeps writes stopped. A marker that cannot be read
// keeps them stopped too.
func TestTheMarkerFromThisBootWinsOverAnOlderOne(t *testing.T) {
	useBootID(t, bootB)
	older, current := t.TempDir(), t.TempDir()
	for dir, bootID := range map[string]string{older: bootA, current: bootB} {
		payload, err := json.Marshal(syncFailureMarker{BootID: bootID, Error: "sync " + dir + ": input/output error"})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, syncFailureMarkerName), payload, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	captureLog(t)
	clearSyncFailure(t)
	if err := OpenSyncFailureMarkers(older, current); err != nil {
		t.Fatal(err)
	}
	if _, found := readMarker(t, older); found {
		t.Fatal("the marker from before the reboot is still there")
	}
	if err := SyncFailure(); err == nil || !strings.Contains(err.Error(), "sync "+current+": input/output error") || strings.Contains(err.Error(), older) {
		t.Fatalf("SyncFailure() = %v, want only this boot's failure", err)
	}

	unreadable := t.TempDir()
	if err := os.Mkdir(filepath.Join(unreadable, syncFailureMarkerName), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := restartARS(t, unreadable); err != nil {
		t.Fatal(err)
	}
	if err := SyncFailure(); err == nil || !strings.Contains(err.Error(), "cannot read "+filepath.Join(unreadable, syncFailureMarkerName)) {
		t.Fatalf("SyncFailure() = %v, want the unreadable marker to stop writes", err)
	}
}

// A marker that cannot be written is said on a line of its own, so that the
// operator knows a restart would not stop writes by itself; the markers that
// were written still are.
func TestAMarkerThatCannotBeWrittenIsLogged(t *testing.T) {
	useBootID(t, "")
	root := t.TempDir()
	missing := filepath.Join(root, "missing")
	logged := failOneSync(t, root, missing)
	lines := strings.Split(strings.TrimSuffix(logged.String(), "\n"), "\n")
	written := filepath.Join(root, syncFailureMarkerName)
	if len(lines) != 2 || !strings.HasSuffix(lines[0], "; reboot the host, then remove "+written+" and restart ARS") ||
		!strings.HasPrefix(lines[1], "ARS could not record its stopped writes in "+filepath.Join(missing, syncFailureMarkerName)+" (") ||
		!strings.HasSuffix(lines[1], "); reboot the host before ARS restarts") {
		t.Fatalf("log = %q, want the refusal naming only %s, then the marker it could not write", logged.String(), written)
	}
}

// A marker from before the reboot that ARS cannot remove stops it from
// starting, since it could not write there either.
func TestAnOlderMarkerThatCannotBeRemovedStopsStartup(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes the marker from a read-only directory")
	}
	useBootID(t, bootB)
	dir := t.TempDir()
	payload, err := json.Marshal(syncFailureMarker{BootID: bootA, Error: "sync x: input/output error"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, syncFailureMarkerName), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	clearSyncFailure(t)
	if err := OpenSyncFailureMarkers(dir); err == nil || !strings.Contains(err.Error(), "which an ARS process left before the host rebooted") {
		t.Fatalf("OpenSyncFailureMarkers = %v, want the marker it could not remove", err)
	}
}

// ARS reads the boot ID in the kernel's form only; anything else, or no
// file, means it cannot see a reboot. The host's own file, where there is
// one, has that form.
func TestCurrentBootIDReadsTheKernelForm(t *testing.T) {
	for content, want := range map[string]string{
		bootA + "\n":           bootA,
		"  " + bootA + " ":     bootA,
		"not-a-boot-id\n":      "",
		strings.ToUpper(bootB): "",
		"":                     "",
	} {
		path := filepath.Join(t.TempDir(), "boot_id")
		if err := os.WriteFile(path, []byte(content), 0o444); err != nil {
			t.Fatal(err)
		}
		previous := bootIDPath
		bootIDPath = path
		got := currentBootID()
		bootIDPath = previous
		if got != want {
			t.Fatalf("boot ID file %q: currentBootID() = %q, want %q", content, got, want)
		}
	}
	useBootID(t, "")
	if got := currentBootID(); got != "" {
		t.Fatalf("currentBootID() without the file = %q", got)
	}
	bootIDPath = "/proc/sys/kernel/random/boot_id"
	if got := currentBootID(); got != "" && !bootIDPattern.MatchString(got) {
		t.Fatalf("the host's boot ID %q is not in the kernel's form", got)
	}
}
