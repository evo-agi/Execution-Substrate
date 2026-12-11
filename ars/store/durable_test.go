package store

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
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
		err = SyncInPlace(filepath.Join(dir, "missing"), syncRoot)
		if err == nil || !strings.Contains(err.Error(), "is not "+dir+" or one of its ancestors") {
			t.Fatalf("SyncInPlace with sync root %s: error = %v, want a refused sync root", syncRoot, err)
		}
	}
	if len(*records) != 0 {
		t.Fatalf("syncs = %+v, want none", *records)
	}
}

// SyncInPlace syncs an existing file and then every directory up to the sync
// root, bottom up, and reports the first sync that fails.
func TestSyncInPlaceSyncsTheFileThenEveryDirectory(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "a", "b")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "file")
	if err := os.WriteFile(path, []byte("content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	records := recordSyncs(t, path, nil)
	if err := SyncInPlace(path, root); err != nil {
		t.Fatal(err)
	}
	want := []syncRecord{
		{name: path, isDir: false, final: "content\n"},
		dirRecord(dir, "content\n"),
		dirRecord(filepath.Dir(dir), "content\n"),
		dirRecord(root, "content\n"),
	}
	if !reflect.DeepEqual(*records, want) {
		t.Fatalf("syncs = %+v, want %+v", *records, want)
	}

	for _, failing := range []string{path, dir, root} {
		recordSyncs(t, path, func(name string, isDir bool) bool { return filepath.Clean(name) == failing })
		err := SyncInPlace(path, root)
		if err == nil || !strings.Contains(err.Error(), failing) || !strings.Contains(err.Error(), "synthetic sync failure") {
			t.Fatalf("failing sync of %s: error = %v, want that sync's failure", failing, err)
		}
	}
	if err := SyncInPlace(filepath.Join(dir, "missing"), root); err == nil {
		t.Fatal("SyncInPlace of a missing file succeeded")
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

// A blob that is already stored is synced, with its directories, before ARS
// reports it as stored: an earlier ARS process may have renamed it into place
// and stopped before syncing it. When that sync fails, the upload fails.
func TestFilesystemStoreWriteSyncsAStoredBlobBeforeReportingIt(t *testing.T) {
	root := t.TempDir()
	blobStore, err := NewFilesystemStore(root)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("blob bytes\n")
	digest := DigestBytes(data)
	if created, err := blobStore.Write(digest, data); err != nil || !created {
		t.Fatalf("first Write = %v, %v", created, err)
	}
	blobPath, err := ResolvePath(root, digest)
	if err != nil {
		t.Fatal(err)
	}
	shard := filepath.Dir(blobPath)

	records := recordSyncs(t, blobPath, nil)
	created, err := blobStore.Write(digest, data)
	if err != nil || created {
		t.Fatalf("second Write = %v, %v, want an existing blob", created, err)
	}
	want := []syncRecord{
		{name: blobPath, isDir: false, final: string(data)},
		dirRecord(shard, string(data)),
		dirRecord(filepath.Dir(shard), string(data)),
		dirRecord(filepath.Join(root, "sha256"), string(data)),
		dirRecord(root, string(data)),
	}
	if !reflect.DeepEqual(*records, want) {
		t.Fatalf("syncs = %+v, want %+v", *records, want)
	}

	for _, failing := range []string{blobPath, root} {
		recordSyncs(t, blobPath, func(name string, isDir bool) bool { return filepath.Clean(name) == failing })
		if created, err := blobStore.Write(digest, data); err == nil || created {
			t.Fatalf("failing sync of %s: Write = %v, %v, want a failure", failing, created, err)
		}
	}
}
