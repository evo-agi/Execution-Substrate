package controlstate

import "syscall"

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
