package durable

import (
	"os"
	"syscall"
)

// filesAtOnce is how many files ReplaceFile has for a moment: the old one, and
// the new one beside it.
const filesAtOnce = 2

// HasSpace reports whether the disk of a folder has room now for one more file
// of so many bytes that ReplaceFile writes and then replaces, for an account
// without special rights.
func HasSpace(folder string, bytes int64) (bool, error) {
	var disk syscall.Statfs_t
	if err := syscall.Statfs(folder, &disk); err != nil {
		return false, &os.PathError{Op: "statfs", Path: folder, Err: err}
	}
	return hasSpace(&disk, bytes), nil
}

func hasSpace(disk *syscall.Statfs_t, bytes int64) bool {
	// A file system without a limit for the number of its files says 0 of 0.
	hasPlace := disk.Files == 0 || disk.Ffree >= filesAtOnce
	return hasPlace && disk.Bavail > uint64(bytes)/max(1, blockSize(disk))
}
