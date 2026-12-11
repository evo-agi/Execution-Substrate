package store

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
)

// ARS answers a write with success only once what it wrote survives a crash
// or a power loss: a blob upload once the blob's bytes and every directory
// entry from its shard directory up to the storage root are on stable
// storage, a registration once the new index and the index directory's entry
// for it are. A renamed file is not enough, because the kernel may keep both
// the file's bytes and the rename in memory for many seconds, so a power loss
// can leave an empty or missing blob behind an index entry that names it.
//
// A sync that succeeds only proves what was still waiting to be written when
// it ran. After a failed sync Linux may drop the pages it could not write and
// report the error once, so a later sync of the same file or directory can
// succeed although the data never reached the disk. ARS therefore never syncs
// a file it did not just write: when it needs a stored blob or the index on
// stable storage, it writes a new file and renames it into place again. And
// after the first failed sync it refuses every later write until it restarts,
// because a directory above the one it renamed into may hold what that sync
// failed to write.
//
// WriteFileAtomically is the only ARS code that creates, writes or renames a
// file; durable_guard_test.go in this package holds that rule.

// syncFile asks the kernel to put an open file's or directory's content and
// metadata on stable storage. It is the one call that does, so tests replace
// it to see what ARS syncs and in which order. On macOS, os.File.Sync uses
// F_FULLFSYNC, which also flushes the drive's write cache.
var syncFile = (*os.File).Sync

// syncLock is held for every sync, and firstSyncFailure holds the first sync
// that failed in this ARS process. Because a sync starts only under the lock
// and only while no sync has failed, a write that returns nil ran all of its
// syncs before any sync of this process failed, even when writes run at once.
var (
	syncLock         sync.Mutex
	firstSyncFailure atomic.Pointer[failedSync]
)

type failedSync struct {
	err error
}

// EarlierSyncFailedError is the refusal of a write after a sync of this ARS
// process has failed.
type EarlierSyncFailedError struct {
	Err error
}

func (e EarlierSyncFailedError) Error() string {
	return fmt.Sprintf("ARS stopped writing after a sync of its storage failed (%v); reboot the host, then restart ARS", e.Err)
}

func (e EarlierSyncFailedError) Unwrap() error {
	return e.Err
}

// SyncFailure returns the refusal that every write of this ARS process now
// gets, or nil while no sync has failed. It does not wait for a sync that is
// running, so a health check can call it while the disk hangs.
func SyncFailure() error {
	if failed := firstSyncFailure.Load(); failed != nil {
		return EarlierSyncFailedError{Err: failed.err}
	}
	return nil
}

// syncOne syncs one open file or directory under syncLock, or refuses to once
// a sync of this process has failed. The first failure is logged once, with
// the one thing the operator has to do.
func syncOne(file *os.File) error {
	syncLock.Lock()
	defer syncLock.Unlock()
	if err := SyncFailure(); err != nil {
		return err
	}
	if err := syncFile(file); err != nil {
		firstSyncFailure.Store(&failedSync{err: err})
		log.Print(EarlierSyncFailedError{Err: err}.Error())
		return err
	}
	return nil
}

// WriteFileAtomically replaces path with a new file of mode 0600 that holds
// data. It writes data to a new file in path's directory whose name starts
// with tempPrefix, syncs that file, renames it over path, and then syncs
// every directory from path's directory up to and including syncRoot, which
// must be path's directory or one of its ancestors. Once it returns nil, the
// content and every name on the way to it survive a crash. When the file
// cannot be written or synced it removes the new file and leaves path as it
// was. When a directory cannot be synced, path already holds data but may not
// survive a crash; the caller reports a failure, and no later write of this
// process succeeds. Once a sync of this process has failed it refuses to
// write at all.
func WriteFileAtomically(path string, data []byte, tempPrefix string, syncRoot string) error {
	if err := SyncFailure(); err != nil {
		return err
	}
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
	if err := syncOne(tempFile); err != nil {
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
	syncErr := syncOne(directory)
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
