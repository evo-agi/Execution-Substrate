package durable

import "syscall"

// blockSize is the unit in which Linux counts the blocks of a disk. Bsize can be
// larger.
func blockSize(disk *syscall.Statfs_t) uint64 { return uint64(disk.Frsize) }
