package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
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
	forgetRecords := func() {
		firstSyncFailure.Store(nil)
		markerDirs, runMarkPath = nil, ""
		recordBootID, pendingRegistration, withheldRegistrations = "", "", nil
		if runtimeRecord != nil {
			_ = runtimeRecord.Close()
		}
		runtimeRecord, runtimeRecordPath = nil, ""
	}
	forgetRecords()
	t.Cleanup(forgetRecords)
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
// starts without them, and opens the runtime record in runtimeDir and the
// markers in dirs as ARS does at startup.
func restartARS(t *testing.T, runtimeDir string, dirs ...string) error {
	t.Helper()
	firstSyncFailure.Store(nil)
	return startARS(runtimeDir, dirs...)
}

// startARS opens the records as ARS does at startup, with the real sync for
// the run mark: a test that replaced syncFile asks about the syncs after it.
func startARS(runtimeDir string, dirs ...string) error {
	replaced := syncFile
	syncFile = (*os.File).Sync
	defer func() { syncFile = replaced }()
	return OpenSyncFailureRecords(runtimeDir, dirs...)
}

// readRuntimeRecord returns the marker that the runtime record in dir holds,
// and false while it holds none (spaces only). The record always has its
// fixed size once ARS opened it.
func readRuntimeRecord(t *testing.T, dir string) (syncFailureMarker, bool) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, runtimeRecordName))
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != runtimeRecordSize {
		t.Fatalf("the runtime record in %s has %d bytes, want %d", dir, len(data), runtimeRecordSize)
	}
	if len(bytes.TrimRight(data, " ")) == 0 {
		return syncFailureMarker{}, false
	}
	var marker syncFailureMarker
	if err := json.Unmarshal(data, &marker); err != nil {
		t.Fatalf("runtime record in %s: %v", dir, err)
	}
	return marker, true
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
// process whose runtime record is in runtimeDir and whose markers are in
// dirs, and returns what it logged.
func failOneSync(t *testing.T, runtimeDir string, dirs ...string) *bytes.Buffer {
	t.Helper()
	recordSyncs(t, filepath.Join(dirs[0], "watched"), func(name string, isDir bool) bool { return !isDir })
	logged := captureLog(t)
	if err := startARS(runtimeDir, dirs...); err != nil {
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
	if err := syncOne(directory, false); err == nil || err.Error() != "synthetic sync failure" {
		t.Fatalf("first sync = %v, want the synthetic failure", err)
	}
	var refusal EarlierSyncFailedError
	if err := syncOne(directory, false); !errors.As(err, &refusal) {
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

func writeDamagedBlobAt(t *testing.T, root string, digest string, damaged []byte) string {
	t.Helper()
	blobPath, err := ResolvePath(root, digest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(blobPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blobPath, damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	return blobPath
}

func requireDamagedBlobReplacedEvent(t *testing.T, logged string, digest string, actualDigest string) {
	t.Helper()
	want := `{"event":"damaged_blob_replaced","service":"artifact-registry","digest":"` + digest +
		`","actual_digest":"` + actualDigest + `"}` + "\n"
	if logged != want {
		t.Fatalf("log = %q, want only %q", logged, want)
	}
}

// A stored blob whose bytes no longer match its digest is replaced by
// uploading the right bytes again: ARS writes a new file into its place with
// the same syncs as a sound stored blob, returns the existing-blob answer, and
// logs the replacement only after the new file is in place.
func TestFilesystemStoreReplacesADamagedBlobAndLogsItAfterTheNewFileIsInPlace(t *testing.T) {
	clearSyncFailure(t)
	root := t.TempDir()
	blobStore, err := NewFilesystemStore(root)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("the right blob bytes, not a prefix of any digest\n")
	digest := DigestBytes(data)
	damaged := []byte("the damaged bytes that were there before the upload\n")
	damagedDigest := DigestBytes(damaged)
	blobPath := writeDamagedBlobAt(t, root, digest, damaged)
	damagedInfo, err := os.Stat(blobPath)
	if err != nil {
		t.Fatal(err)
	}

	before, err := blobStore.Read(digest)
	var corrupt BlobCorruptError
	if !errors.As(err, &corrupt) || before != nil || corrupt.Digest != digest || corrupt.Actual != damagedDigest {
		t.Fatalf("Read before replacement = %q, %v, want BlobCorruptError with %s and %s", before, err, digest, damagedDigest)
	}

	logged := captureLog(t)
	var records []syncRecord
	previous := syncFile
	t.Cleanup(func() { syncFile = previous })
	syncFile = func(f *os.File) error {
		if logged.Len() != 0 {
			t.Fatalf("ARS logged %q during a sync, before the new file was in place", logged.String())
		}
		info, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		final := absent
		if content, err := os.ReadFile(blobPath); err == nil {
			final = string(content)
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		records = append(records, syncRecord{name: filepath.Clean(f.Name()), isDir: info.IsDir(), final: final})
		return f.Sync()
	}

	created, err := blobStore.Write(digest, data)
	if err != nil || created {
		t.Fatalf("Write = %v, %v, want the damaged blob replaced as an existing blob", created, err)
	}
	requireDamagedBlobReplacedEvent(t, logged.String(), digest, damagedDigest)

	shard := filepath.Dir(blobPath)
	if len(records) != 5 {
		t.Fatalf("syncs = %+v, want a new file, then four directories up to %s", records, root)
	}
	requireTemporaryFileRecord(t, records[0], shard, ".ars-upload-", string(damaged))
	wantDirs := []syncRecord{
		dirRecord(shard, string(data)),
		dirRecord(filepath.Dir(shard), string(data)),
		dirRecord(filepath.Join(root, "sha256"), string(data)),
		dirRecord(root, string(data)),
	}
	if got := records[1:]; !reflect.DeepEqual(got, wantDirs) {
		t.Fatalf("directory syncs = %+v, want %+v", got, wantDirs)
	}
	repairedInfo, err := os.Stat(blobPath)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(damagedInfo, repairedInfo) {
		t.Fatal("the repaired blob is the same file as the damaged one, want a new file renamed into place")
	}
	got, err := blobStore.Read(digest)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("Read after replacement = %q, %v, want the uploaded bytes", got, err)
	}
	requireNoTemporaryFiles(t, shard, ".ars-upload-")

	logged.Reset()
	created, err = blobStore.Write(digest, data)
	if err != nil || created {
		t.Fatalf("Write of the sound blob = %v, %v, want the existing-blob answer", created, err)
	}
	if logged.Len() != 0 {
		t.Fatalf("log for the sound blob rewrite = %q, want no damaged blob replacement event", logged.String())
	}
}

// A stored file that ARS cannot read, here because its mode forbids reading,
// is not replaced: every upload fails, the file stays as it is, and no repair
// is logged.
func TestFilesystemStoreAnUnreadableStoredFileIsNotReplaced(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a file whatever its mode")
	}
	clearSyncFailure(t)
	root := t.TempDir()
	blobStore, err := NewFilesystemStore(root)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("the bytes an upload would store\n")
	digest := DigestBytes(data)
	stored := []byte("the stored bytes that cannot be read\n")
	blobPath := writeDamagedBlobAt(t, root, digest, stored)
	file, err := os.Open(blobPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(blobPath, 0o000); err != nil {
		t.Fatal(err)
	}
	infoBefore, err := os.Stat(blobPath)
	if err != nil {
		t.Fatal(err)
	}
	records := recordSyncs(t, blobPath, nil)
	logged := captureLog(t)

	created, err := blobStore.Write(digest, data)
	if err == nil || created || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("Write over an unreadable stored file = %v, %v, want a permission error", created, err)
	}
	t.Logf("Write over an unreadable stored file: %v", err)
	infoAfter, err := os.Stat(blobPath)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(infoBefore, infoAfter) || infoAfter.Mode() != infoBefore.Mode() {
		t.Fatalf("stored file changed: before %v, after %v", infoBefore.Mode(), infoAfter.Mode())
	}
	got, err := io.ReadAll(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, stored) {
		t.Fatalf("stored bytes after the refused upload = %q, want %q", got, stored)
	}
	if logged.Len() != 0 {
		t.Fatalf("log = %q, want no repair logged", logged.String())
	}
	if len(*records) != 0 {
		t.Fatalf("syncs = %+v, want none", *records)
	}
}

// Bytes that do not have the requested digest are refused before ARS looks at
// the stored file, even when that file is a link that its path check refuses.
func TestFilesystemStoreRefusesWrongBytesBeforeLookingAtADamagedBlob(t *testing.T) {
	for _, onLink := range []bool{false, true} {
		name := "damaged regular file"
		if onLink {
			name = "link in place of the blob"
		}
		t.Run(name, func(t *testing.T) {
			clearSyncFailure(t)
			root := t.TempDir()
			blobStore, err := NewFilesystemStore(root)
			if err != nil {
				t.Fatal(err)
			}
			data := []byte("the right bytes for the requested digest\n")
			digest := DigestBytes(data)
			damaged := []byte("damaged bytes that are there\n")
			blobPath := writeDamagedBlobAt(t, root, digest, damaged)
			aside := blobPath + "-aside"
			if onLink {
				if err := os.Rename(blobPath, aside); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(aside, blobPath); err != nil {
					t.Fatal(err)
				}
			}
			wrong := []byte("bytes that have another digest\n")
			wrongDigest := DigestBytes(wrong)
			records := recordSyncs(t, blobPath, nil)
			logged := captureLog(t)

			created, err := blobStore.Write(digest, wrong)
			var mismatch BlobDigestMismatchError
			if !errors.As(err, &mismatch) || created || mismatch.Digest != digest || mismatch.Actual != wrongDigest {
				t.Fatalf("Write with bytes of another digest = %v, %v, want BlobDigestMismatchError", created, err)
			}
			if logged.Len() != 0 {
				t.Fatalf("log = %q, want no damaged blob replacement event", logged.String())
			}
			if len(*records) != 0 {
				t.Fatalf("syncs = %+v, want none", *records)
			}
			if onLink {
				target, err := os.Readlink(blobPath)
				if err != nil || target != aside {
					t.Fatalf("link at the blob path = %q, %v, want it unchanged to %q", target, err, aside)
				}
			}
			keptPath := blobPath
			if onLink {
				keptPath = aside
			}
			content, err := os.ReadFile(keptPath)
			if err != nil || !bytes.Equal(content, damaged) {
				t.Fatalf("stored bytes after the refusal = %q, %v, want the damaged bytes", content, err)
			}
		})
	}
}

// A failed replacement leaves the damaged file as it was and logs no
// replacement; after the failure stopped ARS's writes, a later upload of the
// right bytes still replaces nothing and logs no replacement.
func TestFilesystemStoreAFailedDamagedBlobReplacementLeavesTheDamagedFile(t *testing.T) {
	clearSyncFailure(t)
	root := t.TempDir()
	blobStore, err := NewFilesystemStore(root)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("the right bytes after the damage\n")
	digest := DigestBytes(data)
	damaged := []byte("damaged bytes before the failed upload\n")
	damagedDigest := DigestBytes(damaged)
	blobPath := writeDamagedBlobAt(t, root, digest, damaged)
	records := recordSyncs(t, blobPath, func(name string, isDir bool) bool { return !isDir })
	logged := captureLog(t)

	created, err := blobStore.Write(digest, data)
	if err == nil || created || !strings.Contains(err.Error(), "synthetic sync failure") {
		t.Fatalf("Write with a failed file sync = %v, %v, want the failed sync", created, err)
	}
	content, err := os.ReadFile(blobPath)
	if err != nil || !bytes.Equal(content, damaged) {
		t.Fatalf("blob file after the failed replacement = %q, %v, want the damaged bytes kept", content, err)
	}
	before, err := blobStore.Read(digest)
	var corrupt BlobCorruptError
	if !errors.As(err, &corrupt) || before != nil || corrupt.Digest != digest || corrupt.Actual != damagedDigest {
		t.Fatalf("Read after the failed replacement = %q, %v, want BlobCorruptError", before, err)
	}
	if strings.Contains(logged.String(), "damaged_blob_replaced") {
		t.Fatalf("log = %q, want no damaged blob replacement event", logged.String())
	}
	requireNoTemporaryFiles(t, filepath.Dir(blobPath), ".ars-upload-")

	logged.Reset()
	syncsBefore := len(*records)
	var refusal EarlierSyncFailedError
	created, err = blobStore.Write(digest, data)
	if created || !errors.As(err, &refusal) {
		t.Fatalf("Write after the stop = %v, %v, want the refusal", created, err)
	}
	if len(*records) != syncsBefore {
		t.Fatalf("syncs after the stop = %+v, want none", (*records)[syncsBefore:])
	}
	content, err = os.ReadFile(blobPath)
	if err != nil || !bytes.Equal(content, damaged) {
		t.Fatalf("blob file after the stopped upload = %q, %v, want the damaged bytes kept", content, err)
	}
	if logged.Len() != 0 {
		t.Fatalf("log after the stopped upload = %q, want none", logged.String())
	}
}

// A damaged blob replacement whose directory sync fails keeps the new file
// that was renamed into place, as a sound stored blob's rewrite does, and is
// answered with the failure.
func TestFilesystemStoreADamagedBlobReplacementWithAFailedDirectorySyncKeepsTheNewFile(t *testing.T) {
	clearSyncFailure(t)
	root := t.TempDir()
	blobStore, err := NewFilesystemStore(root)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("the right bytes that reached the path\n")
	digest := DigestBytes(data)
	damaged := []byte("damaged bytes that were replaced\n")
	blobPath := writeDamagedBlobAt(t, root, digest, damaged)
	shard := filepath.Dir(blobPath)
	recordSyncs(t, blobPath, func(name string, isDir bool) bool {
		return isDir && filepath.Clean(name) == shard
	})
	logged := captureLog(t)

	created, err := blobStore.Write(digest, data)
	if err == nil || created || !strings.Contains(err.Error(), "synthetic sync failure") {
		t.Fatalf("Write with a failed directory sync = %v, %v, want the failed sync", created, err)
	}
	content, err := os.ReadFile(blobPath)
	if err != nil || !bytes.Equal(content, data) {
		t.Fatalf("blob file after the failed directory sync = %q, %v, want the new bytes in place", content, err)
	}
	got, err := blobStore.Read(digest)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("Read after the failed directory sync = %q, %v, want the new bytes", got, err)
	}
	if strings.Contains(logged.String(), "damaged_blob_replaced") {
		t.Fatalf("log = %q, want no damaged blob replacement event for the failed upload", logged.String())
	}
}

// Two uploads of the same digest at once over a damaged blob both end well,
// and the file holds the uploaded bytes afterwards.
func TestFilesystemStoreConcurrentUploadsReplaceADamagedBlob(t *testing.T) {
	clearSyncFailure(t)
	root := t.TempDir()
	blobStore, err := NewFilesystemStore(root)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("concurrently uploaded blob bytes\n")
	digest := DigestBytes(data)
	damaged := []byte("damaged bytes before the concurrent uploads\n")
	blobPath := writeDamagedBlobAt(t, root, digest, damaged)
	captureLog(t)
	for attempt := 0; attempt < 5; attempt++ {
		if err := os.WriteFile(blobPath, damaged, 0o600); err != nil {
			t.Fatal(err)
		}
		type result struct {
			created bool
			err     error
		}
		start := make(chan struct{})
		results := make(chan result, 2)
		var group sync.WaitGroup
		for i := 0; i < 2; i++ {
			group.Add(1)
			go func() {
				defer group.Done()
				<-start
				created, err := blobStore.Write(digest, data)
				results <- result{created: created, err: err}
			}()
		}
		close(start)
		group.Wait()
		close(results)
		for res := range results {
			if res.err != nil || res.created {
				t.Fatalf("attempt %d: concurrent Write = %v, %v, want the existing-blob answer", attempt, res.created, res.err)
			}
		}
		got, err := blobStore.Read(digest)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("attempt %d: Read after concurrent uploads = %q, %v, want the uploaded bytes", attempt, got, err)
		}
		requireNoTemporaryFiles(t, filepath.Dir(blobPath), ".ars-upload-")
	}
}

// writeMarkerAt writes a marker with bootID and a failed sync of dir into
// dir, as an ARS process would have.
func writeMarkerAt(t *testing.T, dir, bootID string) string {
	t.Helper()
	path := filepath.Join(dir, syncFailureMarkerName)
	payload, err := json.Marshal(syncFailureMarker{BootID: bootID, Error: "sync " + dir + ": input/output error"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// writeRuntimeRecordAt writes content as the runtime record in dir.
func writeRuntimeRecordAt(t *testing.T, dir string, content []byte) string {
	t.Helper()
	path := filepath.Join(dir, runtimeRecordName)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// At startup ARS creates its runtime record, a fixed-size file of spaces, and
// keeps it open. A failed sync then records the boot ID and the error in it
// first, in place (the same file), and after it in a marker in the storage
// root and in the index directory, each written whole through a rename, so
// that a restart of ARS in the same boot still refuses to write. Each
// directory is named once.
func TestAFailedSyncIsRecordedInTheRuntimeRecordFirstThenInTheMarkers(t *testing.T) {
	useBootID(t, bootA)
	runtimeDir, storageRoot, indexDir := t.TempDir(), t.TempDir(), t.TempDir()
	recordSyncs(t, filepath.Join(storageRoot, "watched"), func(name string, isDir bool) bool { return !isDir })
	captureLog(t)
	if err := startARS(runtimeDir, storageRoot, indexDir, storageRoot); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(markerDirs, []string{storageRoot, indexDir}) {
		t.Fatalf("marker directories = %v, want %v once each", markerDirs, []string{storageRoot, indexDir})
	}
	if _, found := readRuntimeRecord(t, runtimeDir); found {
		t.Fatal("the runtime record of a new ARS holds a failure")
	}
	recordPath := filepath.Join(runtimeDir, runtimeRecordName)
	before, err := os.Stat(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	var atEachMarker []bool
	previous := writeMarkerFile
	t.Cleanup(func() { writeMarkerFile = previous })
	writeMarkerFile = func(path string, payload []byte) error {
		marker, found := readRuntimeRecord(t, runtimeDir)
		atEachMarker = append(atEachMarker, found && marker.BootID == bootA)
		return previous(path, payload)
	}

	if err := WriteFileAtomically(filepath.Join(storageRoot, "file"), []byte("content\n"), ".write-test-", storageRoot); err == nil {
		t.Fatal("the write with a failed sync succeeded")
	}
	if !reflect.DeepEqual(atEachMarker, []bool{true, true}) {
		t.Fatalf("runtime record already written when each marker was = %v, want it before both", atEachMarker)
	}
	marker, found := readRuntimeRecord(t, runtimeDir)
	if !found || marker.BootID != bootA || !strings.Contains(marker.Error, "synthetic sync failure") {
		t.Fatalf("runtime record = %+v, %v, want boot ID %s and the failed sync", marker, found, bootA)
	}
	after, err := os.Stat(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("the failed sync replaced the runtime record instead of writing it in place")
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

// The records of a failed sync name the boot ID that ARS read at startup, so
// a reboot clears them even when ARS could not read the ID at the moment of
// the failure.
func TestAFailedSyncIsRecordedWithTheBootIDReadAtStartup(t *testing.T) {
	useBootID(t, bootA)
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	recordSyncs(t, filepath.Join(storageRoot, "watched"), func(string, bool) bool { return true })
	if err := startARS(runtimeDir, storageRoot); err != nil {
		t.Fatal(err)
	}
	useBootID(t, "")
	if err := WriteFileAtomically(filepath.Join(storageRoot, "file"), []byte("content\n"), ".write-test-", storageRoot); err == nil {
		t.Fatal("the write with a failed sync succeeded")
	}
	record, _ := readRuntimeRecord(t, runtimeDir)
	marker, _ := readMarker(t, storageRoot)
	if record.BootID != bootA || marker.BootID != bootA {
		t.Fatalf("runtime record = %+v, marker = %+v, want both to name boot %s", record, marker, bootA)
	}
	if err := SyncFailure(); err == nil || !strings.HasSuffix(err.Error(), "; reboot the host, then restart ARS") {
		t.Fatalf("SyncFailure() = %v, want the refusal that a reboot clears", err)
	}
	useBootID(t, bootB)
	if err := restartARS(t, runtimeDir, storageRoot); err != nil {
		t.Fatal(err)
	}
	if err := SyncFailure(); err != nil {
		t.Fatalf("SyncFailure() after a reboot = %v, want none", err)
	}
}

// Writing the runtime record in place needs no permission on its directory,
// so the record holds the failure even when the directory became read-only.
func TestTheRuntimeRecordIsWrittenWithoutTouchingItsDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only directory anyway")
	}
	useBootID(t, bootA)
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	recordSyncs(t, filepath.Join(storageRoot, "watched"), func(name string, isDir bool) bool { return !isDir })
	logged := captureLog(t)
	if err := startARS(runtimeDir, storageRoot); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(runtimeDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(runtimeDir, 0o700) })
	if err := WriteFileAtomically(filepath.Join(storageRoot, "file"), []byte("content\n"), ".write-test-", storageRoot); err == nil {
		t.Fatal("the write with a failed sync succeeded")
	}
	if marker, found := readRuntimeRecord(t, runtimeDir); !found || marker.BootID != bootA {
		t.Fatalf("runtime record = %+v, %v, want the failure", marker, found)
	}
	if strings.Contains(logged.String(), "could not record") {
		t.Fatalf("log = %q, want every place recorded", logged.String())
	}
}

// An ARS started in the boot that recorded the failure starts with its
// writes stopped, says so once in its log, and keeps the records; one started
// after a reboot removes the markers, empties the runtime record (a runtime
// directory that a reboot does not clear) and writes again.
func TestTheRecordsStopWritesUntilTheHostReboots(t *testing.T) {
	useBootID(t, bootA)
	runtimeDir, storageRoot, indexDir := t.TempDir(), t.TempDir(), t.TempDir()
	failOneSync(t, runtimeDir, storageRoot, indexDir)

	logged := captureLog(t)
	if err := restartARS(t, runtimeDir, storageRoot, indexDir); err != nil {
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
	if _, found := readRuntimeRecord(t, runtimeDir); !found {
		t.Fatal("the runtime record lost the failure after a restart in the same boot")
	}
	for _, dir := range []string{storageRoot, indexDir} {
		if _, found := readMarker(t, dir); !found {
			t.Fatalf("the marker in %s is gone after a restart in the same boot", dir)
		}
	}

	useBootID(t, bootB)
	if err := restartARS(t, runtimeDir, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	if err := SyncFailure(); err != nil {
		t.Fatalf("SyncFailure() after a reboot = %v, want none", err)
	}
	if _, found := readRuntimeRecord(t, runtimeDir); found {
		t.Fatal("the runtime record still holds the failure after a reboot")
	}
	for _, dir := range []string{storageRoot, indexDir} {
		if _, found := readMarker(t, dir); found {
			t.Fatalf("the marker in %s is still there after a reboot", dir)
		}
	}
	recordSyncs(t, filepath.Join(indexDir, "index.json"), nil)
	if err := OpenSyncFailureRecords(runtimeDir, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomically(filepath.Join(indexDir, "index.json"), []byte("{}\n"), ".write-test-", indexDir); err != nil {
		t.Fatalf("write after a reboot: %v", err)
	}
}

// When no marker can be written, as when the storage's disk is full or its
// directories changed hands, the runtime record alone keeps a restart in the
// same boot from writing; each marker that could not be written is logged.
func TestTheRuntimeRecordAloneKeepsWritesStopped(t *testing.T) {
	useBootID(t, bootA)
	runtimeDir, root := t.TempDir(), t.TempDir()
	storageRoot, indexDir := filepath.Join(root, "storage"), filepath.Join(root, "index")
	if err := os.Mkdir(storageRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	recordSyncs(t, filepath.Join(root, "watched"), func(name string, isDir bool) bool { return !isDir })
	logged := captureLog(t)
	if err := startARS(runtimeDir, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(storageRoot); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomically(filepath.Join(root, "file"), []byte("content\n"), ".write-test-", root); err == nil {
		t.Fatal("the write with a failed sync succeeded")
	}
	lines := strings.Split(strings.TrimSuffix(logged.String(), "\n"), "\n")
	if len(lines) != 3 || !strings.HasSuffix(lines[0], "; reboot the host, then restart ARS") ||
		!strings.HasPrefix(lines[1], "ARS could not record its stopped writes in "+filepath.Join(storageRoot, syncFailureMarkerName)+" (") ||
		!strings.HasPrefix(lines[2], "ARS could not record its stopped writes in "+filepath.Join(indexDir, syncFailureMarkerName)+" (") {
		t.Fatalf("log = %q, want the refusal, then the two markers it could not write", logged.String())
	}
	if err := restartARS(t, runtimeDir, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	if err := SyncFailure(); err == nil || !strings.Contains(err.Error(), "recorded by an earlier ARS process since the host started: synthetic sync failure") {
		t.Fatalf("SyncFailure() after a restart in the same boot = %v, want writes stopped by the runtime record", err)
	}
}

// When nothing can be recorded, the process keeps its writes stopped and
// logs each place it could not write; every line says to reboot the host
// before ARS restarts. A record that was lost before the sync takes no mark,
// so that sync does not start and cannot fail; one lost while the sync runs
// leaves a failed sync that no record names. A restart in the same boot is
// stopped all the same where the record is missing, by the run mark that the
// failed process left. Where someone put another record in its place that
// looks filled by ARS, the restart writes again: ARS cannot tell it from the
// lost one.
func TestAFailureNothingRecordedStopsARestartUnlessTheRecordWasReplaced(t *testing.T) {
	useBootID(t, bootA)
	remove := func(t *testing.T, recordPath string) {
		if err := os.Remove(recordPath); err != nil {
			t.Fatal(err)
		}
	}
	replace := func(t *testing.T, recordPath string) {
		remove(t, recordPath)
		if err := os.WriteFile(recordPath, bytes.Repeat([]byte{' '}, runtimeRecordSize), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		lose       func(t *testing.T, recordPath string)
		duringSync bool
		stops      bool
	}{
		"removed before the sync":  {remove, false, true},
		"replaced before the sync": {replace, false, false},
		"removed during the sync":  {remove, true, true},
		"replaced during the sync": {replace, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			runtimeDir, storageRoot := t.TempDir(), t.TempDir()
			writeMarkerNormally := writeMarkerFile
			t.Cleanup(func() { writeMarkerFile = writeMarkerNormally })
			writeMarkerFile = func(string, []byte) error { return errors.New("synthetic marker failure") }
			recordPath := filepath.Join(runtimeDir, runtimeRecordName)
			syncs := recordSyncs(t, filepath.Join(storageRoot, "watched"), func(name string, isDir bool) bool {
				if c.duringSync {
					c.lose(t, recordPath)
				}
				return !isDir
			})
			logged := captureLog(t)
			if err := startARS(runtimeDir, storageRoot); err != nil {
				t.Fatal(err)
			}
			wantSyncs, wantFailure := 1, "synthetic sync failure"
			if !c.duringSync {
				c.lose(t, recordPath)
				wantSyncs, wantFailure = 0, "cannot mark the sync of "
			}
			if err := WriteFileAtomically(filepath.Join(storageRoot, "file"), []byte("content\n"), ".write-test-", storageRoot); err == nil || !strings.Contains(err.Error(), wantFailure) {
				t.Fatalf("write = %v, want it to fail with %q", err, wantFailure)
			}
			if len(*syncs) != wantSyncs {
				t.Fatalf("syncs = %+v, want %d", *syncs, wantSyncs)
			}
			if err := SyncFailure(); err == nil || !strings.Contains(err.Error(), wantFailure) {
				t.Fatalf("SyncFailure() = %v, want %q although nothing recorded it", err, wantFailure)
			}
			lines := strings.Split(strings.TrimSuffix(logged.String(), "\n"), "\n")
			if len(lines) != 3 || !strings.HasPrefix(lines[1], "ARS could not record its stopped writes in "+recordPath+" (") ||
				!strings.HasSuffix(lines[1], "); reboot the host before ARS restarts") ||
				!strings.HasPrefix(lines[2], "ARS could not record its stopped writes in "+filepath.Join(storageRoot, syncFailureMarkerName)+" (") {
				t.Fatalf("log = %q, want the refusal, then the runtime record and the marker it could not write", logged.String())
			}
			if err := restartARS(t, runtimeDir, storageRoot); err != nil {
				t.Fatal(err)
			}
			if !c.stops {
				if err := SyncFailure(); err != nil {
					t.Fatalf("SyncFailure() after a restart = %v; this test pins that nothing holds the stop then", err)
				}
				return
			}
			var lost EarlierSyncInterruptedError
			if err := SyncFailure(); !errors.As(err, &lost) || lost.LostRecord != recordPath {
				t.Fatalf("SyncFailure() after a restart = %v, want writes stopped for want of %s", err, recordPath)
			}
		})
	}
}

// ARS does not start without a runtime record it can read and write: none
// configured, a directory that is missing or that its identity cannot write
// in, or a record it cannot read. Nothing is stopped then, since nothing was
// written.
func TestARSDoesNotStartWithoutItsRuntimeRecord(t *testing.T) {
	useBootID(t, bootA)
	missing := filepath.Join(t.TempDir(), "missing")
	unreadable := t.TempDir()
	if err := os.Mkdir(filepath.Join(unreadable, runtimeRecordName), 0o700); err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct{ dir, want string }{
		"not configured": {"  ", "ARS has no runtime directory to record a failed sync in; set storage.runtime_dir"},
		"missing":        {missing, "ARS cannot open its runtime record " + filepath.Join(missing, runtimeRecordName) + " ("},
		"not a file":     {unreadable, "ARS cannot "},
	}
	// A FIFO opens for reading and writing, but it is not a regular file:
	// a write into it holds nothing for a later start.
	fifo := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(fifo, runtimeRecordName), 0o600); err != nil {
		t.Fatal(err)
	}
	cases["FIFO"] = struct{ dir, want string }{fifo, "ARS cannot use its runtime record " + filepath.Join(fifo, runtimeRecordName) + " (not a regular file)"}
	// A device, which only root can make: a copy of /dev/null takes every
	// write and holds none.
	if os.Geteuid() == 0 {
		var null syscall.Stat_t
		if err := syscall.Stat("/dev/null", &null); err != nil {
			t.Fatal(err)
		}
		device := t.TempDir()
		if err := syscall.Mknod(filepath.Join(device, runtimeRecordName), syscall.S_IFCHR|0o600, int(null.Rdev)); err != nil {
			t.Fatal(err)
		}
		cases["device"] = struct{ dir, want string }{device, "ARS cannot use its runtime record " + filepath.Join(device, runtimeRecordName) + " (not a regular file)"}
	}
	if os.Geteuid() != 0 {
		readOnly := t.TempDir()
		if err := os.Chmod(readOnly, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(readOnly, 0o700) })
		cases["read-only"] = struct{ dir, want string }{readOnly, "ARS cannot open its runtime record " + filepath.Join(readOnly, runtimeRecordName) + " ("}
	}
	for name, c := range cases {
		clearSyncFailure(t)
		storageRoot := t.TempDir()
		// A record that an earlier start in this process opened is not
		// kept by a start that is refused.
		if err := OpenSyncFailureRecords(t.TempDir(), storageRoot); err != nil {
			t.Fatal(err)
		}
		err := OpenSyncFailureRecords(c.dir, storageRoot)
		if err == nil || !strings.HasPrefix(err.Error(), c.want) {
			t.Fatalf("%s: OpenSyncFailureRecords = %v, want it to start %q", name, err, c.want)
		}
		if name != "not configured" && !strings.HasSuffix(err.Error(), "); if an ARS ran since the host started, reboot the host first; give ARS's identity a directory there that only a reboot clears") {
			t.Fatalf("%s: OpenSyncFailureRecords = %v, want the one next action", name, err)
		}
		if runtimeRecord != nil || SyncFailure() != nil {
			t.Fatalf("%s: a runtime record was kept or writes stopped", name)
		}
	}
}

// ARS does not start when its runtime record is a symbolic link, wherever it
// points: written through a link to /dev/null the record would take a failure
// without holding it, and a dangling link would make ARS create a file at
// another path. ARS opens the record without following a link and leaves the
// link and its target as they were.
func TestARuntimeRecordThatIsALinkStopsStartup(t *testing.T) {
	useBootID(t, bootA)
	storageRoot := t.TempDir()
	elsewhere := t.TempDir()
	target := filepath.Join(elsewhere, "regular")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(elsewhere, "missing")
	for name, linkTo := range map[string]string{
		"link to /dev/null":      "/dev/null",
		"link to a regular file": target,
		"dangling link":          missing,
	} {
		clearSyncFailure(t)
		runtimeDir := t.TempDir()
		recordPath := filepath.Join(runtimeDir, runtimeRecordName)
		if err := os.Symlink(linkTo, recordPath); err != nil {
			t.Fatal(err)
		}
		err := OpenSyncFailureRecords(runtimeDir, storageRoot)
		want := "ARS cannot open its runtime record " + recordPath + " ("
		if err == nil || !strings.HasPrefix(err.Error(), want) || !strings.HasSuffix(err.Error(), "); if an ARS ran since the host started, reboot the host first; give ARS's identity a directory there that only a reboot clears") {
			t.Fatalf("%s: OpenSyncFailureRecords = %v, want it to start %q and end with the one next action", name, err, want)
		}
		if runtimeRecord != nil || SyncFailure() != nil {
			t.Fatalf("%s: a runtime record was kept or writes stopped", name)
		}
		if got, err := os.Readlink(recordPath); err != nil || got != linkTo {
			t.Fatalf("%s: the link now reads %q (%v), want it left pointing at %q", name, got, err, linkTo)
		}
	}
	if data, err := os.ReadFile(target); err != nil || len(data) != 0 {
		t.Fatalf("the link's target holds %q (%v), want it left empty", data, err)
	}
	if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the dangling link's target: %v, want it still missing", err)
	}
}

// ARS does not start when group or others can write its runtime directory or
// its runtime record: another account could then clear a failure ARS
// recorded, and a restart in the same boot would write again. Each write bit
// is refused alone, and the other bits are not: read and search by group or
// others, and the sticky bit, which a directory such as /tmp has but which
// still lets others create files there. A directory reached through a link is
// judged as the directory it names. A refused record is left as it was.
func TestARSDoesNotStartWhenGroupOrOthersCanWriteItsRuntimeRecord(t *testing.T) {
	useBootID(t, bootA)
	storageRoot := t.TempDir()
	dirWithMode := func(mode os.FileMode) string {
		dir := filepath.Join(t.TempDir(), "runtime")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	for _, mode := range []os.FileMode{0o720, 0o702, 0o777, 0o777 | os.ModeSticky} {
		clearSyncFailure(t)
		dir := dirWithMode(mode)
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(dir, link); err != nil {
			t.Fatal(err)
		}
		for _, configured := range []string{dir, link} {
			err := OpenSyncFailureRecords(configured, storageRoot)
			want := "ARS cannot use its runtime directory " + configured + " (group or others can write it); if an ARS ran since the host started, reboot the host first; give ARS's identity a directory there that only it can write and only a reboot clears"
			if err == nil || err.Error() != want {
				t.Fatalf("directory %v: OpenSyncFailureRecords(%s) = %v, want %q", mode, configured, err, want)
			}
			if runtimeRecord != nil || SyncFailure() != nil {
				t.Fatalf("directory %v: a runtime record was kept or writes stopped", mode)
			}
		}
		if _, err := os.Lstat(filepath.Join(dir, runtimeRecordName)); !os.IsNotExist(err) {
			t.Fatalf("directory %v: the refused start created its runtime record (%v)", mode, err)
		}
	}
	for _, mode := range []os.FileMode{0o755, 0o711, 0o750, 0o705, 0o700, 0o755 | os.ModeSticky, 0o700 | os.ModeSticky} {
		clearSyncFailure(t)
		dir := dirWithMode(mode)
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(dir, link); err != nil {
			t.Fatal(err)
		}
		for _, configured := range []string{dir, link} {
			if err := OpenSyncFailureRecords(configured, storageRoot); err != nil {
				t.Fatalf("directory %v: OpenSyncFailureRecords(%s) = %v, want ARS to start", mode, configured, err)
			}
		}
	}

	held := runtimeRecordPage(syncFailureMarker{BootID: bootA, Error: "sync x: input/output error"})
	for _, mode := range []os.FileMode{0o620, 0o602, 0o666} {
		clearSyncFailure(t)
		dir := t.TempDir()
		path := writeRuntimeRecordAt(t, dir, held)
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		err := OpenSyncFailureRecords(dir, storageRoot)
		want := "ARS cannot use its runtime record " + path + " (group or others can write it); remove the group and other write permission from it"
		if err == nil || err.Error() != want {
			t.Fatalf("record %v: OpenSyncFailureRecords = %v, want %q", mode, err, want)
		}
		if runtimeRecord != nil || SyncFailure() != nil {
			t.Fatalf("record %v: a runtime record was kept or writes stopped", mode)
		}
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, held) {
			t.Fatalf("record %v: the refused start changed the record (err=%v)", mode, err)
		}
	}
	// A record that only its owner can write is used: here it holds a failed
	// sync from this boot, which keeps writes stopped.
	for _, mode := range []os.FileMode{0o644, 0o604, 0o640, 0o600} {
		clearSyncFailure(t)
		dir := t.TempDir()
		path := writeRuntimeRecordAt(t, dir, held)
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if err := OpenSyncFailureRecords(dir, storageRoot); err != nil || SyncFailure() == nil {
			t.Fatalf("record %v: OpenSyncFailureRecords = %v, SyncFailure() = %v, want ARS to start with writes stopped", mode, err, SyncFailure())
		}
	}
}

// On Linux an access ACL that grants another account write on the runtime
// directory shows in its group bits, which then hold the ACL mask, so ARS
// refuses it; a grant without write does not.
func TestARSDoesNotStartWhenAnACLLetsAnotherAccountWriteItsRuntimeDirectory(t *testing.T) {
	setfacl, err := exec.LookPath("setfacl")
	if err != nil {
		t.Skip("needs setfacl to give the runtime directory an access ACL")
	}
	useBootID(t, bootA)
	storageRoot := t.TempDir()
	for entry, refused := range map[string]bool{"u:4242:rwx": true, "u:4242:r-x": false} {
		clearSyncFailure(t)
		dir := t.TempDir()
		command := exec.Command(setfacl, "-m", entry, dir)
		command.Dir = dir
		if output, err := command.CombinedOutput(); err != nil {
			t.Skipf("setfacl -m %s: %v: %s", entry, err, output)
		}
		err := OpenSyncFailureRecords(dir, storageRoot)
		want := "ARS cannot use its runtime directory " + dir + " (group or others can write it); if an ARS ran since the host started, reboot the host first; give ARS's identity a directory there that only it can write and only a reboot clears"
		if refused && (err == nil || err.Error() != want) {
			t.Fatalf("ACL %s: OpenSyncFailureRecords = %v, want %q", entry, err, want)
		}
		if !refused && err != nil {
			t.Fatalf("ACL %s: OpenSyncFailureRecords = %v, want ARS to start", entry, err)
		}
	}
}

// ARS does not start when it cannot look at its runtime record. An open
// regular file fails a stat or a read only on a failing device, so the test
// fails the call itself.
func TestARSDoesNotStartWhenItCannotStatItsRuntimeRecord(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	original := statRuntimeRecord
	statRuntimeRecord = func(*os.File) (os.FileInfo, error) { return nil, errors.New("input/output error") }
	t.Cleanup(func() { statRuntimeRecord = original })
	runtimeDir := t.TempDir()
	recordPath := filepath.Join(runtimeDir, runtimeRecordName)
	err := OpenSyncFailureRecords(runtimeDir, t.TempDir())
	want := "ARS cannot read its runtime record " + recordPath + " (input/output error); if an ARS ran since the host started, reboot the host first; give ARS's identity a directory there that only a reboot clears"
	if err == nil || err.Error() != want {
		t.Fatalf("OpenSyncFailureRecords = %v, want %q", err, want)
	}
	if runtimeRecord != nil || SyncFailure() != nil {
		t.Fatal("a runtime record was kept or writes stopped")
	}
}

func TestARSDoesNotStartWhenItCannotReadItsRuntimeRecord(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	failure := errors.New("input/output error")
	original := readRuntimeRecordAt
	readRuntimeRecordAt = func(*os.File, []byte) (int, error) { return 0, failure }
	t.Cleanup(func() { readRuntimeRecordAt = original })
	runtimeDir := t.TempDir()
	recordPath := filepath.Join(runtimeDir, runtimeRecordName)
	err := OpenSyncFailureRecords(runtimeDir, t.TempDir())
	want := "ARS cannot read its runtime record " + recordPath + " (input/output error); if an ARS ran since the host started, reboot the host first; give ARS's identity a directory there that only a reboot clears"
	if err == nil || err.Error() != want {
		t.Fatalf("OpenSyncFailureRecords = %v, want %q", err, want)
	}
	if runtimeRecord != nil || SyncFailure() != nil {
		t.Fatal("a runtime record was kept or writes stopped")
	}
	// The end of the record is not a failure: an empty record is clean.
	readRuntimeRecordAt = func(*os.File, []byte) (int, error) { return 0, io.EOF }
	if err := OpenSyncFailureRecords(runtimeDir, t.TempDir()); err != nil {
		t.Fatalf("OpenSyncFailureRecords at the end of an empty record = %v, want a clean start", err)
	}
}

const runtimeRecordWriteChild = "ARS_STORE_RUNTIME_RECORD_WRITE_CHILD"

// ARS does not start when it cannot write the blank page into a new runtime
// record. A file size limit below one page makes that write fail; the limit
// holds for the whole process, so a child process runs the start.
func TestARSDoesNotStartWhenItCannotWriteItsRuntimeRecord(t *testing.T) {
	if runtimeDir := os.Getenv(runtimeRecordWriteChild); runtimeDir != "" {
		var limit syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
			t.Fatal(err)
		}
		limit.Cur = runtimeRecordSize / 4
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
			t.Fatal(err)
		}
		recordPath := filepath.Join(runtimeDir, runtimeRecordName)
		err := OpenSyncFailureRecords(runtimeDir, t.TempDir())
		want := "ARS cannot write its runtime record " + recordPath + " ("
		if err == nil || !strings.HasPrefix(err.Error(), want) || !strings.HasSuffix(err.Error(), "); if an ARS ran since the host started, reboot the host first; give ARS's identity a directory there that only a reboot clears") {
			t.Fatalf("OpenSyncFailureRecords = %v, want it to start %q and end with the one next action", err, want)
		}
		if runtimeRecord != nil || SyncFailure() != nil {
			t.Fatal("a runtime record was kept or writes stopped")
		}
		return
	}
	runtimeDir := t.TempDir()
	command := exec.Command(os.Args[0], "-test.run=^TestARSDoesNotStartWhenItCannotWriteItsRuntimeRecord$", "-test.count=1", "-test.v")
	command.Dir = t.TempDir()
	command.Env = append(os.Environ(), runtimeRecordWriteChild+"="+runtimeDir)
	output, err := command.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "--- PASS: TestARSDoesNotStartWhenItCannotWriteItsRuntimeRecord ") {
		t.Fatalf("child process: %v\n%s", err, output)
	}
	// The child got as far as the write: the record exists and holds the
	// part of the page the limit let through.
	info, err := os.Stat(filepath.Join(runtimeDir, runtimeRecordName))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != runtimeRecordSize/4 {
		t.Fatalf("runtime record holds %d bytes, want the %d the limit let through", info.Size(), runtimeRecordSize/4)
	}
}

// A runtime record that is not one ARS wrote keeps writes stopped until the
// operator removes it, as a marker does: a record of another size, even one
// that holds an earlier boot's marker, or one that is not a marker padded
// with spaces. ARS leaves it as it is.
func TestARuntimeRecordThatIsNotARSsKeepsWritesStopped(t *testing.T) {
	useBootID(t, bootA)
	captureLog(t)
	notJSON := bytes.Repeat([]byte{' '}, runtimeRecordSize)
	copy(notJSON, "{\"boot_id\":")
	long := append(bytes.Repeat([]byte{' '}, runtimeRecordSize), ' ')
	unpadded, err := json.Marshal(syncFailureMarker{BootID: bootB, Error: "sync x: input/output error"})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		content []byte
		reason  string
	}{
		"short":    {[]byte("x"), " is not a record ARS wrote"},
		"long":     {long, " is not a record ARS wrote"},
		"not JSON": {notJSON, " is not a marker ARS wrote"},
		"unpadded": {unpadded, " is not a record ARS wrote"},
	} {
		content := c.content
		runtimeDir := t.TempDir()
		path := writeRuntimeRecordAt(t, runtimeDir, content)
		clearSyncFailure(t)
		if err := OpenSyncFailureRecords(runtimeDir, t.TempDir()); err != nil {
			t.Fatal(err)
		}
		if err := SyncFailure(); err == nil || !strings.HasSuffix(err.Error(), "; reboot the host, then remove "+path+" and restart ARS") || !strings.Contains(err.Error(), ": "+path+c.reason+")") {
			t.Fatalf("%s: SyncFailure() = %v, want %s%s and the operator to remove it", name, err, path, c.reason)
		}
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, content) {
			t.Fatalf("%s: the record changed: %q, %v", name, got, err)
		}
	}
}

// The runtime record of an earlier boot, in a runtime directory that a
// reboot did not clear, is emptied and does not stop writes; one of this
// boot does.
func TestTheRuntimeRecordFollowsTheBootID(t *testing.T) {
	useBootID(t, bootB)
	captureLog(t)
	for bootID, wantStopped := range map[string]bool{bootA: false, bootB: true} {
		runtimeDir := t.TempDir()
		writeRuntimeRecordAt(t, runtimeDir, runtimeRecordPage(syncFailureMarker{BootID: bootID, Error: "sync x: input/output error"}))
		clearSyncFailure(t)
		if err := OpenSyncFailureRecords(runtimeDir, t.TempDir()); err != nil {
			t.Fatal(err)
		}
		_, found := readRuntimeRecord(t, runtimeDir)
		if stopped := SyncFailure() != nil; stopped != wantStopped || found != wantStopped {
			t.Fatalf("record of boot %s: writes stopped %v, record kept %v, want %v", bootID, stopped, found, wantStopped)
		}
	}
}

// A long error is cut short so that the runtime record keeps its size, at a
// character boundary, and still holds a failure; a short one is kept whole.
func TestTheRuntimeRecordHoldsALongErrorCutShort(t *testing.T) {
	short := syncFailureMarker{BootID: bootA, Error: "sync /x: input/output error"}
	page := runtimeRecordPage(short)
	var decoded syncFailureMarker
	if len(page) != runtimeRecordSize || json.Unmarshal(page, &decoded) != nil || decoded != short {
		t.Fatalf("short record = %q, want the whole marker padded to %d bytes", page, runtimeRecordSize)
	}
	for _, unit := range []string{"a", "é", "<"} {
		long := syncFailureMarker{BootID: bootA, Error: strings.Repeat(unit, 3*runtimeRecordSize)}
		page := runtimeRecordPage(long)
		decoded = syncFailureMarker{}
		if len(page) != runtimeRecordSize || json.Unmarshal(page, &decoded) != nil {
			t.Fatalf("%q: record of %d bytes does not decode", unit, len(page))
		}
		if decoded.BootID != bootA || decoded.Error == "" || !strings.HasPrefix(long.Error, decoded.Error) || !utf8.ValidString(decoded.Error) {
			t.Fatalf("%q: record holds %+v, want a non-empty start of the error", unit, decoded)
		}
		if payload, _ := json.Marshal(syncFailureMarker{BootID: bootA, Error: decoded.Error + unit}); len(payload) <= runtimeRecordSize {
			t.Fatalf("%q: the error was cut by more than needed (%d bytes would fit)", unit, len(payload))
		}
	}
}

// Where ARS cannot read a boot ID, it cannot see a reboot: the refusal names
// the runtime record and the markers, which only the operator removes after
// rebooting, and a restart, however many, keeps writes stopped until they
// are gone. A marker that names no boot ID, or that is not one ARS wrote,
// does the same on a host that has one.
func TestWithoutABootIDTheOperatorRemovesTheMarkers(t *testing.T) {
	useBootID(t, "")
	runtimeDir, storageRoot, indexDir := t.TempDir(), t.TempDir(), t.TempDir()
	logged := failOneSync(t, runtimeDir, storageRoot, indexDir)
	records := []string{filepath.Join(runtimeDir, runtimeRecordName), filepath.Join(storageRoot, syncFailureMarkerName), filepath.Join(indexDir, syncFailureMarkerName), filepath.Join(storageRoot, runMarkName)}
	wantAction := "; reboot the host, then remove " + strings.Join(records, " and ") + " and restart ARS"
	if err := SyncFailure(); err == nil || !strings.HasSuffix(err.Error(), wantAction) {
		t.Fatalf("SyncFailure() = %v, want it to end %q", err, wantAction)
	}
	if !strings.HasSuffix(logged.String(), wantAction+"\n") {
		t.Fatalf("log = %q, want the line to end %q", logged.String(), wantAction)
	}
	if marker, _ := readMarker(t, storageRoot); marker.BootID != "" {
		t.Fatalf("marker = %+v, want no boot ID", marker)
	}
	if marker, found := readRuntimeRecord(t, runtimeDir); !found || marker.BootID != "" {
		t.Fatalf("runtime record = %+v, %v, want the failure without a boot ID", marker, found)
	}

	for restart := 0; restart < 2; restart++ {
		if err := restartARS(t, runtimeDir, storageRoot, indexDir); err != nil {
			t.Fatal(err)
		}
		if err := SyncFailure(); err == nil || !strings.HasSuffix(err.Error(), wantAction) || !strings.Contains(err.Error(), "(recorded by an earlier ARS process: ") {
			t.Fatalf("restart %d: SyncFailure() = %v, want it to end %q", restart, err, wantAction)
		}
	}
	for _, record := range records {
		if err := os.Remove(record); err != nil {
			t.Fatal(err)
		}
	}
	if err := restartARS(t, runtimeDir, storageRoot, indexDir); err != nil {
		t.Fatal(err)
	}
	if err := SyncFailure(); err != nil {
		t.Fatalf("SyncFailure() once the records are removed = %v, want none", err)
	}

	writeMarkerAt(t, storageRoot, bootA)
	if err := restartARS(t, runtimeDir, storageRoot); err != nil {
		t.Fatal(err)
	}
	if err := SyncFailure(); err == nil || !strings.HasSuffix(err.Error(), "; reboot the host, then remove "+records[1]+" and "+records[3]+" and restart ARS") {
		t.Fatalf("a marker with a boot ID on a host without one: SyncFailure() = %v, want the operator to remove it", err)
	}
	for _, record := range []string{records[1], records[3]} {
		if err := os.Remove(record); err != nil {
			t.Fatalf("a record is gone on a host without a boot ID: %v", err)
		}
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
		if err := restartARS(t, runtimeDir, storageRoot); err != nil {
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
	writeMarkerAt(t, older, bootA)
	writeMarkerAt(t, current, bootB)
	captureLog(t)
	clearSyncFailure(t)
	if err := OpenSyncFailureRecords(t.TempDir(), older, current); err != nil {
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
	if err := restartARS(t, t.TempDir(), unreadable); err != nil {
		t.Fatal(err)
	}
	if err := SyncFailure(); err == nil || !strings.Contains(err.Error(), "cannot read "+filepath.Join(unreadable, syncFailureMarkerName)) {
		t.Fatalf("SyncFailure() = %v, want the unreadable marker to stop writes", err)
	}
}

// A marker that cannot be written is said on a line of its own, so that the
// operator knows a restart would not stop writes by itself; the places that
// were written still are.
func TestAMarkerThatCannotBeWrittenIsLogged(t *testing.T) {
	useBootID(t, "")
	runtimeDir, root := t.TempDir(), t.TempDir()
	missing := filepath.Join(root, "missing")
	logged := failOneSync(t, runtimeDir, root, missing)
	lines := strings.Split(strings.TrimSuffix(logged.String(), "\n"), "\n")
	record, written, runMarkAt := filepath.Join(runtimeDir, runtimeRecordName), filepath.Join(root, syncFailureMarkerName), filepath.Join(root, runMarkName)
	if len(lines) != 2 || !strings.HasSuffix(lines[0], "; reboot the host, then remove "+record+" and "+written+" and "+runMarkAt+" and restart ARS") ||
		!strings.HasPrefix(lines[1], "ARS could not record its stopped writes in "+filepath.Join(missing, syncFailureMarkerName)+" (") ||
		!strings.HasSuffix(lines[1], "); reboot the host before ARS restarts") {
		t.Fatalf("log = %q, want the refusal naming only %s, %s and %s, then the marker it could not write", logged.String(), record, written, runMarkAt)
	}
}

// A marker from before the reboot that ARS cannot remove stops it from
// starting, since it could not write there either. A marker of this boot in
// another directory has stopped writes already when that error returns.
func TestAnOlderMarkerThatCannotBeRemovedStopsStartup(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes the marker from a read-only directory")
	}
	useBootID(t, bootB)
	captureLog(t)
	dir, current := t.TempDir(), t.TempDir()
	writeMarkerAt(t, dir, bootA)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	clearSyncFailure(t)
	if err := OpenSyncFailureRecords(t.TempDir(), dir); err == nil || !strings.Contains(err.Error(), "which an ARS process left before the host rebooted") {
		t.Fatalf("OpenSyncFailureRecords = %v, want the marker it could not remove", err)
	}
	if runtimeRecord != nil {
		t.Fatal("a refused start kept its runtime record open")
	}

	writeMarkerAt(t, current, bootB)
	clearSyncFailure(t)
	if err := OpenSyncFailureRecords(t.TempDir(), dir, current); err == nil {
		t.Fatal("OpenSyncFailureRecords succeeded with a marker it could not remove")
	}
	if err := SyncFailure(); err == nil || !strings.Contains(err.Error(), "sync "+current+": input/output error") {
		t.Fatalf("SyncFailure() = %v, want this boot's marker to have stopped writes", err)
	}
}

// The boot ID pattern holds both ends, each group's length and its character
// class, for the host's ID and for a marker's.
func TestBootIDPatternPinsEveryPart(t *testing.T) {
	variants := []string{bootA + "x", "x" + bootA, "0" + bootA, "g" + bootA[1:]}
	for _, content := range variants {
		path := filepath.Join(t.TempDir(), "boot_id")
		if err := os.WriteFile(path, []byte(content+"\n"), 0o444); err != nil {
			t.Fatal(err)
		}
		previous := bootIDPath
		bootIDPath = path
		got := currentBootID()
		bootIDPath = previous
		if got != "" {
			t.Errorf("boot ID file %q: currentBootID() = %q, want none", content, got)
		}
	}
	useBootID(t, bootB)
	captureLog(t)
	for _, markerID := range variants {
		dir := t.TempDir()
		path := writeMarkerAt(t, dir, bootA)
		payload, _ := json.Marshal(syncFailureMarker{BootID: markerID, Error: "sync x: input/output error"})
		if err := os.WriteFile(path, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		clearSyncFailure(t)
		if err := OpenSyncFailureRecords(t.TempDir(), dir); err != nil {
			t.Fatal(err)
		}
		if err := SyncFailure(); err == nil || !strings.HasSuffix(err.Error(), "remove "+path+" and restart ARS") {
			t.Errorf("marker boot ID %q: SyncFailure() = %v, want writes stopped until the operator removes it", markerID, err)
		}
		if _, err := os.Stat(path); err != nil {
			t.Errorf("marker boot ID %q: the marker was removed: %v", markerID, err)
		}
	}
}

// A marker that does not decode whole is not ARS's, even when its boot_id
// names another boot: writes stay stopped and it is kept.
func TestAPartlyDecodedMarkerIsNotTakenForAnOlderBoot(t *testing.T) {
	useBootID(t, bootB)
	captureLog(t)
	dir := t.TempDir()
	path := filepath.Join(dir, syncFailureMarkerName)
	if err := os.WriteFile(path, []byte(`{"boot_id":"`+bootA+`","error":5}`), 0o600); err != nil {
		t.Fatal(err)
	}
	clearSyncFailure(t)
	if err := OpenSyncFailureRecords(t.TempDir(), dir); err != nil {
		t.Fatal(err)
	}
	if err := SyncFailure(); err == nil || !strings.Contains(err.Error(), path+" is not a marker ARS wrote") {
		t.Fatalf("SyncFailure() = %v: a marker with a wrongly typed field was taken for an older boot's", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the marker was removed: %v", err)
	}
}

// A marker that cannot be renamed into place leaves no temporary file.
func TestAMarkerThatCannotBeRenamedLeavesNoTemporaryFile(t *testing.T) {
	useBootID(t, bootA)
	dir := t.TempDir()
	recordSyncs(t, filepath.Join(dir, "watched"), func(string, bool) bool { return true })
	captureLog(t)
	if err := startARS(t.TempDir(), dir); err != nil {
		t.Fatal(err)
	}
	// A directory at the marker's name makes the rename fail after the
	// temporary file was written.
	if err := os.Mkdir(filepath.Join(dir, syncFailureMarkerName), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomically(filepath.Join(dir, "file"), []byte("x"), ".write-test-", dir); err == nil {
		t.Fatal("the write with a failed sync succeeded")
	}
	requireNoTemporaryFiles(t, dir, syncFailureMarkerName+"-")
}

// Once writes are stopped, an upload of a new blob changes nothing on the
// disk, not even its shard directories.
func TestAStoppedStoreCreatesNoShardDirectory(t *testing.T) {
	root := t.TempDir()
	blobStore, err := NewFilesystemStore(root)
	if err != nil {
		t.Fatal(err)
	}
	recordSyncs(t, filepath.Join(root, "watched"), func(string, bool) bool { return true })
	if err := WriteFileAtomically(filepath.Join(root, "file"), []byte("x"), ".write-test-", root); err == nil {
		t.Fatal("the write with a failed sync succeeded")
	}
	data := []byte("a blob uploaded after the stop")
	digest := DigestBytes(data)
	blobPath, err := ResolvePath(root, digest)
	if err != nil {
		t.Fatal(err)
	}
	var refusal EarlierSyncFailedError
	if _, err := blobStore.Write(digest, data); !errors.As(err, &refusal) {
		t.Fatalf("Write after the stop = %v, want the refusal", err)
	}
	for dir := filepath.Dir(blobPath); dir != root; dir = filepath.Dir(dir) {
		if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the stopped store created %s (%v)", dir, err)
		}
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
