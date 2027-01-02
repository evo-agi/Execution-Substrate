package controlstate

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// openFilesFolder lists the files that this process has open, by their numbers.
const openFilesFolder = "/dev/fd"

// fileSystemOf reads the file system that holds path with statfs.
func fileSystemOf(path string) (fileSystem, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return fileSystem{}, err
	}
	name := make([]byte, 0, len(stat.Fstypename))
	for _, c := range stat.Fstypename {
		if c == 0 {
			break
		}
		name = append(name, byte(c))
	}
	return darwinFileSystem(string(name)), nil
}

// renameToFreeName renames from to the name to, and fails with fs.ErrExist
// when something has that name.
func renameToFreeName(from, to string) error {
	return unix.RenameatxNp(unix.AT_FDCWD, from, unix.AT_FDCWD, to, unix.RENAME_EXCL)
}
