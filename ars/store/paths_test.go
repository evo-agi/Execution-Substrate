package store

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"execution-substrate/internal/pathtrust"
	"execution-substrate/internal/testutil"
)

const nobody = 65534

// returnsSoon runs f and fails the test when f does not return: nobody
// opens the other end of the named pipes below.
func returnsSoon(t *testing.T, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("ARS waits for someone to open the other end of a named pipe")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// storedBlob returns a store with one blob, its digest and its file.
func storedBlob(t *testing.T, content string) (store *FilesystemStore, digest, path string) {
	t.Helper()
	clearSyncFailure(t)
	store, err := NewFilesystemStore(t.TempDir())
	must(t, err)
	digest = DigestBytes([]byte(content))
	_, err = store.Write(digest, []byte(content))
	must(t, err)
	path, err = ResolvePath(store.RootDir(), digest)
	must(t, err)
	return store, digest, path
}

func requireRefusal(t *testing.T, what string, err error, want string) {
	t.Helper()
	if !errors.As(err, new(pathtrust.Refusal)) || !strings.HasSuffix(err.Error(), want) {
		t.Errorf("%s: %v, want a refusal that ends in %q", what, err, want)
	}
}

// ARS looks at each folder that can hold blobs, at all three levels, and at
// nothing else below its storage root.
func TestCheckFoldersHoldsEveryBlobFolderToTheRule(t *testing.T) {
	empty, err := NewFilesystemStore(t.TempDir())
	must(t, err)
	if err := empty.CheckFolders(); err != nil {
		t.Fatalf("a storage root without a blob: %v", err)
	}

	store, _, blob := storedBlob(t, "blob\n")
	second := filepath.Dir(blob)
	first := filepath.Dir(second)
	top := filepath.Dir(first)
	if filepath.Dir(top) != store.RootDir() {
		t.Fatalf("the blob %s does not lie three folders below %s", blob, store.RootDir())
	}
	// No digest leads to one of these.
	for _, other := range []string{store.RootDir() + "/other", top + "/abc", top + "/AB", top + "/a", top + "/.x", second + "/ab"} {
		must(t, os.Symlink("/", other))
	}
	if err := store.CheckFolders(); err != nil {
		t.Fatalf("the folders as ARS made them: %v", err)
	}

	for _, folder := range []string{top, first, second} {
		aside := folder + "-aside"
		for _, test := range []struct {
			name string
			make func() error
			want string
		}{
			{"its group can write it", func() error { return os.Chmod(folder, 0o775) },
				"the blob folder " + folder + " has mode 0775: remove its group and other write permission (chmod go-w)"},
			{"others can write it, with the sticky bit", func() error { return os.Chmod(folder, 0o757|fs.ModeSticky) },
				"the blob folder " + folder + " is a folder that other users can write, and its sticky bit does not protect the state in it: name a folder that other users cannot write"},
			{"a link", func() error { return errors.Join(os.Rename(folder, aside), os.Symlink(aside, folder)) },
				"the blob folder " + folder + " is a link: name what it points to, by a path with no link"},
			{"a file", func() error { return errors.Join(os.Rename(folder, aside), os.WriteFile(folder, nil, 0o600)) },
				"the blob folder " + folder + " is not a folder: name a folder"},
		} {
			must(t, test.make())
			requireRefusal(t, folder+": "+test.name, store.CheckFolders(), test.want)
			if _, err := os.Lstat(aside); err == nil {
				must(t, errors.Join(os.Remove(folder), os.Rename(aside, folder)))
			}
			must(t, os.Chmod(folder, 0o755))
		}
	}
	if err := store.CheckFolders(); err != nil {
		t.Fatalf("the folders as they were: %v", err)
	}
}

// ARS holds a bad blob folder beside a sound one to the rule, at the first
// level and one level lower, after it has accepted the sound one.
func TestCheckFoldersLooksAtEveryBlobFolderBesideASoundOne(t *testing.T) {
	for _, test := range []struct {
		name  string
		lower bool
		kind  string
	}{
		{"a link at the first level", false, "link"},
		{"a writable folder at the first level", false, "write"},
		{"a link one level lower", true, "link"},
		{"a writable folder one level lower", true, "write"},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, err := NewFilesystemStore(t.TempDir())
			must(t, err)
			parent := filepath.Join(store.RootDir(), "sha256")
			if test.lower {
				parent = filepath.Join(parent, "aa")
			}
			sound, bad := filepath.Join(parent, "aa"), filepath.Join(parent, "bb")
			if test.lower {
				sound, bad = filepath.Join(parent, "cc"), filepath.Join(parent, "dd")
			}
			must(t, os.MkdirAll(sound, 0o755))
			var want string
			switch test.kind {
			case "link":
				must(t, os.Symlink(sound, bad))
				want = "the blob folder " + bad + " is a link: name what it points to, by a path with no link"
			case "write":
				must(t, os.Mkdir(bad, 0o755))
				must(t, os.Chmod(bad, 0o757))
				want = "the blob folder " + bad + " has mode 0757: remove its group and other write permission (chmod go-w)"
			}
			requireRefusal(t, test.name, store.CheckFolders(), want)
		})
	}
}

// ARS reports a blob folder that it may not list.
func TestCheckFoldersRefusesABlobFolderItCannotList(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can list a folder whose mode is 0300")
	}
	store, err := NewFilesystemStore(t.TempDir())
	must(t, err)
	folder := filepath.Join(store.RootDir(), "sha256", "aa")
	must(t, os.MkdirAll(folder, 0o755))
	must(t, os.Chmod(folder, 0o300))
	t.Cleanup(func() {
		must(t, os.Chmod(folder, 0o755))
	})
	err = store.CheckFolders()
	want := "list the blob folder: open " + folder + ": permission denied"
	if err == nil || err.Error() != want {
		t.Fatalf("CheckFolders = %v, want %s", err, want)
	}
	if !errors.Is(err, fs.ErrPermission) {
		t.Errorf("CheckFolders error %v does not wrap permission denied", err)
	}
}

// requireNoBlob says that ARS neither finds, serves nor accepts the blob at
// path again, each with a refusal that ends in want.
func requireNoBlob(t *testing.T, name string, store *FilesystemStore, digest string, content []byte, want string) {
	t.Helper()
	returnsSoon(t, func() {
		exists, err := store.Exists(digest)
		requireRefusal(t, name+": Exists", err, want)
		data, readErr := store.Read(digest)
		requireRefusal(t, name+": Read", readErr, want)
		written, writeErr := store.Write(digest, content)
		requireRefusal(t, name+": Write", writeErr, want)
		if exists || data != nil || written {
			t.Errorf("%s: Exists = %v, Read = %q, Write = %v", name, exists, data, written)
		}
	})
}

// What was left in the place of a blob is not served, whatever it holds, and
// does not make ARS wait.
func TestTheStoreHoldsEachBlobToTheRule(t *testing.T) {
	content := []byte("blob\n")
	store, digest, path := storedBlob(t, string(content))
	aside := path + "-aside"
	for _, test := range []struct {
		name string
		make func() error
		want string
	}{
		{"others can write it", func() error { return os.Chmod(path, 0o602) },
			"the blob " + path + " has mode 0602: remove its group and other write permission (chmod go-w)"},
		{"a link to the same bytes", func() error { return errors.Join(os.Rename(path, aside), os.Symlink(aside, path)) },
			"the blob " + path + " is a link: name what it points to, by a path with no link"},
		{"a named pipe", func() error { return errors.Join(os.Rename(path, aside), syscall.Mkfifo(path, 0o600)) },
			"the blob " + path + " is not a regular file: name a regular file"},
	} {
		must(t, test.make())
		requireNoBlob(t, test.name, store, digest, content, test.want)
		if _, err := os.Lstat(aside); err == nil {
			must(t, errors.Join(os.Remove(path), os.Rename(aside, path)))
		}
		must(t, os.Chmod(path, 0o600))
	}
	exists, err := store.Exists(digest)
	data, readErr := store.Read(digest)
	if err != nil || readErr != nil || !exists || string(data) != string(content) {
		t.Fatalf("the blob as it was: Exists = %v, %v; Read = %q, %v", exists, err, data, readErr)
	}
}

// requireMarkerKept says that a start with the marker at path keeps it and
// ARS's writes stopped, and names it to the operator.
func requireMarkerKept(t *testing.T, name, path, want string) {
	t.Helper()
	runtimeDir := t.TempDir()
	returnsSoon(t, func() {
		if err := restartARS(t, runtimeDir, filepath.Dir(path)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	})
	err := SyncFailure()
	if err == nil || !strings.Contains(err.Error(), "cannot read "+path+": the record of a failed sync "+path+want) ||
		!strings.HasSuffix(err.Error(), "; reboot the host, then remove "+path+" and restart ARS") {
		t.Errorf("%s: SyncFailure() = %v, want writes stopped because of %q", name, err, want)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Errorf("%s: the marker is gone: %v", name, err)
	}
}

// A marker that ARS would clear after a reboot, because of what it says, is
// one that ARS wrote. Anything else in its place keeps writes stopped.
func TestAMarkerThatOthersCanWriteIsNotBelieved(t *testing.T) {
	useBootID(t, bootB)
	captureLog(t)
	clearSyncFailure(t)
	for _, test := range []struct {
		name string
		make func(path string) error
		want string
	}{
		{"others can write it", func(path string) error { return os.Chmod(path, 0o606) }, " has mode 0606: "},
		{"a link", func(path string) error {
			return errors.Join(os.Rename(path, path+"-aside"), os.Symlink(path+"-aside", path))
		}, " is a link: "},
		{"a named pipe", func(path string) error { return errors.Join(os.Remove(path), syscall.Mkfifo(path, 0o600)) }, " is not a regular file: "},
	} {
		path := writeMarkerAt(t, t.TempDir(), bootA)
		must(t, test.make(path))
		requireMarkerKept(t, test.name, path, test.want)
	}
}

// A marker that ARS does not believe stops writes until the operator removes
// it. A mark of a sync that an ARS was killed in still stops them then, until
// the reboot.
func TestAMarkOutlastsAMarkerARSDoesNotBelieve(t *testing.T) {
	useBootID(t, bootA)
	clearSyncFailure(t)
	captureLog(t)
	runtimeDir, storageRoot := t.TempDir(), t.TempDir()
	writeRuntimeRecordAt(t, runtimeDir, runtimeRecordPage(syncFailureMarker{BootID: bootA, SyncUnderWay: storageRoot}))
	marker := writeMarkerAt(t, storageRoot, bootA)
	must(t, os.Chmod(marker, 0o606))

	must(t, restartARS(t, runtimeDir, storageRoot))
	var failed EarlierSyncFailedError
	if err := SyncFailure(); !errors.As(err, &failed) || !strings.Contains(err.Error(), marker+" has mode 0606") {
		t.Fatalf("with a marker others can write: SyncFailure() = %v", err)
	}
	must(t, os.Remove(marker))
	must(t, restartARS(t, runtimeDir, storageRoot))
	var interrupted EarlierSyncInterruptedError
	if err := SyncFailure(); !errors.As(err, &interrupted) || interrupted.Path != storageRoot {
		t.Fatalf("once the marker is gone: SyncFailure() = %v, want the interrupted sync of %s", err, storageRoot)
	}
	useBootID(t, bootB)
	must(t, restartARS(t, runtimeDir, storageRoot))
	if err := SyncFailure(); err != nil {
		t.Fatalf("after the reboot: SyncFailure() = %v", err)
	}
}

// The owner rule for what lies in ARS's storage. Giving a file or folder
// away needs root, so ARS's user is root here, and nobody is someone else.
func TestARSRefusesWhatAnotherUserLeftInItsStorage(t *testing.T) {
	if !testutil.ContinueAsRoot(t) {
		return
	}
	const belongs = " belongs to user 65534: it must belong to root or to ARS's user 0"
	content := []byte("blob\n")
	store, digest, blob := storedBlob(t, string(content))
	for folder := filepath.Dir(blob); folder != store.RootDir(); folder = filepath.Dir(folder) {
		must(t, os.Chown(folder, nobody, nobody))
		requireRefusal(t, folder, store.CheckFolders(), "the blob folder "+folder+belongs)
		must(t, os.Chown(folder, 0, 0))
	}
	if err := store.CheckFolders(); err != nil {
		t.Fatalf("folders of root: %v", err)
	}
	must(t, os.Chown(blob, nobody, nobody))
	requireNoBlob(t, "a blob of another user", store, digest, content, "the blob "+blob+belongs)

	useBootID(t, bootB)
	captureLog(t)
	marker := writeMarkerAt(t, t.TempDir(), bootA)
	must(t, os.Chown(marker, nobody, nobody))
	requireMarkerKept(t, "a marker of another user", marker, belongs)

	runtimeDir := t.TempDir()
	must(t, restartARS(t, runtimeDir, t.TempDir()))
	record := filepath.Join(runtimeDir, runtimeRecordName)
	must(t, os.Chown(record, nobody, nobody))
	requireRefusal(t, "a runtime record of another user", restartARS(t, runtimeDir, t.TempDir()), "ARS's runtime record "+record+belongs+"; do not remove it, because it may hold a failed or interrupted sync")
}
