package durable

import "syscall"

// blockSize is the unit in which macOS counts the blocks of a disk.
func blockSize(disk *syscall.Statfs_t) uint64 { return uint64(disk.Bsize) }
