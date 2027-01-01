package durable

import (
	"os"
	"syscall"
)

// HasSpace reports whether the disk of a folder has room now for so many more
// bytes and so many more files, for an account without special rights.
func HasSpace(folder string, bytes int64, files uint64) (bool, error) {
	var disk syscall.Statfs_t
	if err := statfs(folder, &disk); err != nil {
		return false, &os.PathError{Op: "statfs", Path: folder, Err: err}
	}
	return hasSpace(&disk, bytes, files), nil
}

// A test replaces statfs to have a disk with few places for files.
var statfs = syscall.Statfs

func hasSpace(disk *syscall.Statfs_t, bytes int64, files uint64) bool {
	// A file system without a limit for the number of its files says 0 of 0.
	hasPlace := disk.Files == 0 || disk.Ffree >= files
	return hasPlace && disk.Bavail > uint64(bytes)/max(1, blockSize(disk))
}
