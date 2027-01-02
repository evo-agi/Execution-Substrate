package controlstate

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// openFilesFolder lists the files that this process has open, by their numbers.
const openFilesFolder = "/proc/self/fd"

// fileSystemOf reads the file system that holds path with statfs.
func fileSystemOf(path string) (fileSystem, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return fileSystem{}, err
	}
	// f_type is a long, of 32 bits on some architectures; every magic
	// number fits in 32 bits.
	return linuxFileSystem(uint32(stat.Type)), nil
}

// renameToFreeName renames from to the name to, and fails with fs.ErrExist
// when something has that name.
func renameToFreeName(from, to string) error {
	return unix.Renameat2(unix.AT_FDCWD, from, unix.AT_FDCWD, to, unix.RENAME_NOREPLACE)
}
