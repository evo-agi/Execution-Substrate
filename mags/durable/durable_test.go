package durable

import (
	"os"
	"path/filepath"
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
}

func TestOneHolderOfAFolder(t *testing.T) {
	t.Parallel()

	folder := t.TempDir()
	lock, err := LockFolder(folder)
	if err != nil {
		t.Fatal(err)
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
