//go:build !linux

package pathtrust

import (
	"io/fs"
	"os"
)

// checkMounts accepts every path: macOS has no bind mounts.
func (s Service) checkMounts(string, string, string, []uint64, map[uint64]bool) error { return nil }

// look returns what stands at path, not following a link.
func look(path string) (fs.FileInfo, uint64, error) {
	info, err := os.Lstat(path)
	return info, 0, lookError(err)
}
