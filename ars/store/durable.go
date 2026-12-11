package store

import (
	"fmt"
	"os"
	"path/filepath"
)

// ARS answers a write with success only once what it wrote survives a crash
// or a power loss: a blob upload once the blob's bytes and every directory
// entry from its shard directory up to the storage root are on stable
// storage, a registration once the new index and the index directory's entry
// for it are. A renamed file is not enough, because the kernel may keep both
// the file's bytes and the rename in memory for many seconds, so a power loss
// can leave an empty or missing blob behind an index entry that names it.
//
// WriteFileAtomically is the only ARS code that creates, writes or renames a
// file; durable_guard_test.go in this package holds that rule.

// syncFile asks the kernel to put an open file's or directory's content and
// metadata on stable storage. It is the one call that does, so tests replace
// it to see what ARS syncs and in which order. On macOS, os.File.Sync uses
// F_FULLFSYNC, which also flushes the drive's write cache.
var syncFile = (*os.File).Sync

// WriteFileAtomically replaces path with a new file of mode 0600 that holds
// data. It writes data to a new file in path's directory whose name starts
// with tempPrefix, syncs that file, renames it over path, and then syncs
// every directory from path's directory up to and including syncRoot, which
// must be path's directory or one of its ancestors. Once it returns nil, the
// content and every name on the way to it survive a crash. When the file
// cannot be written or synced it removes the new file and leaves path as it
// was. When a directory cannot be synced, path already holds data but may not
// survive a crash; the caller reports a failure, and a later SyncInPlace of
// path syncs the same directories again.
func WriteFileAtomically(path string, data []byte, tempPrefix string, syncRoot string) error {
	dir := filepath.Dir(path)
	if err := checkSyncRoot(dir, syncRoot); err != nil {
		return err
	}

	tempFile, err := os.CreateTemp(dir, tempPrefix+"*")
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	tempPath := tempFile.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tempFile.Close()
			_ = os.Remove(tempPath)
		}
	}()

	if _, err := tempFile.Write(data); err != nil {
		return fmt.Errorf("write temporary file: %w", err)
	}
	if err := tempFile.Chmod(0o600); err != nil {
		return fmt.Errorf("chmod temporary file: %w", err)
	}
	if err := syncFile(tempFile); err != nil {
		return fmt.Errorf("sync temporary file: %w", err)
	}
	if err := tempFile.Close(); err != nil {
		return fmt.Errorf("close temporary file: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("rename temporary file into place: %w", err)
	}
	committed = true

	return syncDirectoriesUpTo(dir, syncRoot)
}

// SyncInPlace syncs the existing file at path, and then every directory from
// path's directory up to and including syncRoot, which must be path's
// directory or one of its ancestors. ARS calls it before it relies on a file
// that it did not just write and sync itself: a blob an earlier upload
// stored, and the index at startup. An ARS process that stopped after a
// rename but before its syncs leaves a file that every later reader sees but
// that a power loss can still take away; syncing it first means ARS never
// reports such a file as stored.
func SyncInPlace(path string, syncRoot string) error {
	dir := filepath.Dir(path)
	if err := checkSyncRoot(dir, syncRoot); err != nil {
		return err
	}
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open %s to sync it: %w", path, err)
	}
	syncErr := syncFile(file)
	closeErr := file.Close()
	if syncErr != nil {
		return fmt.Errorf("sync %s: %w", path, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close %s: %w", path, closeErr)
	}
	return syncDirectoriesUpTo(dir, syncRoot)
}

// syncDirectoriesUpTo syncs dir and then each parent of dir up to and
// including root, so that every directory entry on the way from root to dir
// is on stable storage. A directory is opened for reading to be synced, so
// ARS needs read permission on each of them.
func syncDirectoriesUpTo(dir string, root string) error {
	dir = filepath.Clean(dir)
	root = filepath.Clean(root)
	for {
		if err := syncDirectory(dir); err != nil {
			return err
		}
		if dir == root {
			return nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return fmt.Errorf("sync directories: %s is not below %s", dir, root)
		}
		dir = parent
	}
}

func syncDirectory(dir string) error {
	directory, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open directory %s to sync it: %w", dir, err)
	}
	syncErr := syncFile(directory)
	closeErr := directory.Close()
	if syncErr != nil {
		return fmt.Errorf("sync directory %s: %w", dir, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close directory %s: %w", dir, closeErr)
	}
	return nil
}

// checkSyncRoot refuses a syncRoot that is neither dir nor one of its
// ancestors, before anything is written, so that a wrong root cannot leave a
// renamed file whose directories were never synced.
func checkSyncRoot(dir string, syncRoot string) error {
	root := filepath.Clean(syncRoot)
	for current := filepath.Clean(dir); current != root; {
		parent := filepath.Dir(current)
		if parent == current {
			return fmt.Errorf("sync root %s is not %s or one of its ancestors", syncRoot, filepath.Clean(dir))
		}
		current = parent
	}
	return nil
}
