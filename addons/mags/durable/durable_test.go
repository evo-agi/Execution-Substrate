package durable

import (
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func TestReplaceFileLeavesOneWholePrivateFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "file")
	// What a crash and another account can leave behind.
	if err := os.WriteFile(path+".new", []byte("a longer rest of an earlier try"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, content := range []string{"first, which is longer", "second", ""} {
		if err := ReplaceFile(path, []byte(content)); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != content {
			t.Fatalf("the file holds %q, %v; want %q", got, err, content)
		}
		info, err := os.Lstat(path)
		if err != nil || info.Mode() != 0o600 {
			t.Fatalf("mode %v, %v", info.Mode(), err)
		}
	}
	if _, err := os.Lstat(path + ".new"); !os.IsNotExist(err) {
		t.Fatalf("the temporary file is still there: %v", err)
	}
}

func TestReplaceFileWritesThroughNoLink(t *testing.T) {
	t.Parallel()

	folder := t.TempDir()
	other, path := filepath.Join(folder, "other"), filepath.Join(folder, "file")
	if err := os.WriteFile(other, []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, link := range []string{path, path + ".new"} {
		if err := os.Symlink(other, link); err != nil {
			t.Fatal(err)
		}
	}
	if err := ReplaceFile(path, []byte("content")); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(other); err != nil || string(got) != "other" {
		t.Fatalf("the other file holds %q, %v", got, err)
	}
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("the path is still a link: %v", err)
	}
}

func TestReplaceFileKeepsTheOldFileWhenItFails(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "file")
	if err := ReplaceFile(path, []byte("old")); err != nil {
		t.Fatal(err)
	}
	// A folder that is not empty in place of the temporary file.
	if err := os.MkdirAll(filepath.Join(path+".new", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ReplaceFile(path, []byte("new")); err == nil {
		t.Fatal("no error")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "old" {
		t.Fatalf("the file holds %q, %v", got, err)
	}
}

// errDisk is what a disk that fails says.
var errDisk = errors.New("the disk failed")

// onSync calls seen before each time that a file or a folder goes on disk,
// which then fails with what seen returns. Its test must not be parallel.
func onSync(t *testing.T, seen func(name string) error) {
	t.Cleanup(func() { syncFile = (*os.File).Sync })
	syncFile = func(file *os.File) error {
		if err := seen(file.Name()); err != nil {
			return err
		}
		return file.Sync()
	}
}

func TestReplaceFileIsOnDiskWhenItReturns(t *testing.T) {
	folder := t.TempDir()
	path := filepath.Join(folder, "file")
	content := func(path string) string {
		content, _ := os.ReadFile(path)
		return string(content)
	}
	if err := ReplaceFile(path, []byte("old")); err != nil {
		t.Fatal(err)
	}
	var synced []string
	onSync(t, func(name string) error {
		synced = append(synced, fmt.Sprintf("%s: %s, then %s", filepath.Base(name), content(path), content(path+".new")))
		return nil
	})
	if err := ReplaceFile(path, []byte("new")); err != nil {
		t.Fatal(err)
	}
	// The content is on disk before it takes the name, and then the name is.
	want := []string{"file.new: old, then new", filepath.Base(folder) + ": new, then "}
	if !slices.Equal(synced, want) {
		t.Errorf("on disk: %q, want %q", synced, want)
	}

	onSync(t, func(name string) error {
		if strings.HasSuffix(name, ".new") {
			return errDisk
		}
		return nil
	})
	if err := ReplaceFile(path, []byte("lost")); !errors.Is(err, errDisk) || content(path) != "new" {
		t.Errorf("a file that does not reach the disk: %v, and the file holds %q", err, content(path))
	}
	nothingIsLeft(t, path)
	onSync(t, func(name string) error {
		if name == folder {
			return errDisk
		}
		return nil
	})
	if err := ReplaceFile(path, []byte("newer")); !errors.Is(err, errDisk) {
		t.Errorf("a name that does not reach the disk: %v", err)
	}
}

func TestReplaceFileOnAFullDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	if err := ReplaceFile(path, []byte("old")); err != nil {
		t.Fatal(err)
	}
	// No file of this process may grow over 4 bytes for now.
	var before syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &before); err != nil {
		t.Fatal(err)
	}
	limit := before
	limit.Cur = 4
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		t.Fatal(err)
	}
	// Syncing what does not fit would only hold the last room for longer.
	onSync(t, func(name string) error {
		t.Errorf("%s goes on disk although it is not whole", name)
		return nil
	})
	err := ReplaceFile(path, []byte("too long"))
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &before); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(err, syscall.EFBIG) {
		t.Errorf("a file that does not fit: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "old" {
		t.Errorf("the file holds %q, %v", got, err)
	}
	nothingIsLeft(t, path)
}

// A file that does not fit is not begun, so the last room stays for others.
func TestReplaceFileBeginsNoFileThatDoesNotFit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	// What a crash left behind takes room too, so it goes first.
	if err := os.WriteFile(path+".new", []byte("left behind"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { hasRoom = HasSpace })
	fits := false
	hasRoom = func(folder string, bytes int64, files uint64) (bool, error) {
		nothingIsLeft(t, path)
		if folder != filepath.Dir(path) || bytes != 7 || files != 1 {
			t.Errorf("room for %d bytes and %d files in %s", bytes, files, folder)
		}
		return fits, nil
	}
	if err := ReplaceFile(path, []byte("content")); !errors.Is(err, syscall.ENOSPC) {
		t.Errorf("without room: %v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("without room, a file is there: %v", err)
	}
	fits = true
	if err := ReplaceFile(path, []byte("content")); err != nil {
		t.Errorf("with room: %v", err)
	}
}

// nothingIsLeft fails the test when a try that failed left its file behind. On
// a full disk that file would take the last room from all others.
func nothingIsLeft(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path + ".new"); !os.IsNotExist(err) {
		t.Errorf("the temporary file is still there: %v", err)
	}
}

func TestReplaceFileNeedsAFileThere(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "folder")
	if err := os.MkdirAll(filepath.Join(path, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ReplaceFile(path, []byte("content")); err == nil {
		t.Error("a file replaced a folder")
	}
	nothingIsLeft(t, path)
}

func TestOneHolderOfAFolder(t *testing.T) {
	t.Parallel()

	folder := t.TempDir()
	lock, err := LockFolder(folder)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(filepath.Join(folder, "lock")); err != nil || info.Mode() != 0o600 {
		t.Fatalf("the lock: %v, %v", info, err)
	}
	if lock, err := LockFolder(filepath.Join(folder, "missing")); err == nil {
		lock.Close()
		t.Fatal("a lock on a folder that is not there")
	}
	if second, err := LockFolder(folder); err == nil {
		second.Close()
		t.Fatal("two holders")
	} else if err.Error() != "another process uses this folder: stop it first" {
		t.Fatal(err)
	}
	lock.Close()
	again, err := LockFolder(folder)
	if err != nil {
		t.Fatal(err)
	}
	again.Close()
}

// Without t.Parallel: for a moment the process that becomes df holds every file
// of this one, so also the lock of a test that runs beside it.
func TestHasSpace(t *testing.T) {
	folder := t.TempDir()
	// What another program of the machine says is left, in blocks of 1 KiB.
	output, err := exec.Command("df", "-Pk", folder).Output()
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	left, err := strconv.ParseInt(strings.Fields(lines[len(lines)-1])[3], 10, 64)
	if err != nil {
		t.Fatalf("%s: %v", output, err)
	}
	full := map[string]string{"linux": "/sys", "darwin": "/dev"}[runtime.GOOS]
	// Other programs write to the disk too, so the bounds are wide.
	for _, test := range []struct {
		folder string
		bytes  int64
		want   bool
	}{
		{folder, 1, true}, {folder, left << 9, true}, {folder, left << 11, false}, {folder, math.MaxInt64, false},
		{full, 1, false}, // the disk of a system folder has no room for anybody
	} {
		if got, err := HasSpace(test.folder, test.bytes, 1); got != test.want || err != nil {
			t.Errorf("room for %d bytes in %s, where %d KiB are left: %v, %v", test.bytes, test.folder, left, got, err)
		}
	}
	if got, err := HasSpace(filepath.Join(folder, "missing"), 1, 1); got || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing folder: %v, %v", got, err)
	}
}

// A disk can have many bytes left and no place for one more file. This one has
// so many places in all, and the files of the folder take theirs.
func TestADiskWithFewPlacesForFiles(t *testing.T) {
	folder, path := "", ""
	places := 0
	t.Cleanup(func() { statfs = syscall.Statfs })
	statfs = func(_ string, disk *syscall.Statfs_t) error {
		files, err := os.ReadDir(folder)
		*disk = syscall.Statfs_t{Files: 100, Ffree: uint64(places - len(files)), Bavail: 1 << 40}
		return err
	}
	onSync(t, func(string) error {
		files, err := os.ReadDir(folder)
		if len(files) > places {
			t.Errorf("%d files on a disk with %d places", len(files), places)
		}
		return err
	})
	for places = range 4 {
		folder = t.TempDir()
		path = filepath.Join(folder, "file")
		fits, err := HasSpace(folder, 1, 2)
		if err != nil {
			t.Fatal(err)
		}
		// A new file takes one place. To replace it takes another for a moment.
		err = ReplaceFile(path, []byte("new"))
		if err == nil {
			err = ReplaceFile(path, []byte("newer"))
		}
		if want := places >= 2; fits != want || (err == nil) != want || err != nil && !errors.Is(err, syscall.ENOSPC) {
			t.Errorf("%d places: %v before, then %v", places, fits, err)
		}
	}
	if !hasSpace(&syscall.Statfs_t{Bavail: 1 << 40}, 1, 2) {
		t.Error("a disk that does not count files has no room")
	}
}
