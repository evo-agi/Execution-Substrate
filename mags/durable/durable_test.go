package durable

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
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
	onSync(t, func(name string) error {
		if name == folder {
			return errDisk
		}
		return nil
	})
	if err := ReplaceFile(path, []byte("newer")); !errors.Is(err, errDisk) {
		t.Errorf("a name that does not reach the disk: %v", err)
	}
	if err := MakeFolder(filepath.Join(folder, "folder")); !errors.Is(err, errDisk) {
		t.Errorf("a folder that does not reach the disk: %v", err)
	}
	// It may be there because an earlier try failed, so it counts again.
	if err := MakeFolder(filepath.Join(folder, "folder")); !errors.Is(err, errDisk) {
		t.Errorf("a folder that is there and may not be on disk: %v", err)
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
}

func TestMakeFolder(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "folder")
	for range 2 {
		if err := MakeFolder(path); err != nil {
			t.Fatal(err)
		}
	}
	if info, err := os.Lstat(path); err != nil || info.Mode() != os.ModeDir|0o700 {
		t.Fatalf("%v, %v", info, err)
	}
	if err := MakeFolder(filepath.Join(path, "missing", "folder")); err == nil {
		t.Fatal("a folder without the one above it")
	}
	file := filepath.Join(path, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MakeFolder(filepath.Join(file, "folder")); err == nil {
		t.Fatal("a folder inside a file")
	}
	if err := MakeFolder(file); err == nil {
		t.Fatal("a file passes for a folder")
	}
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
