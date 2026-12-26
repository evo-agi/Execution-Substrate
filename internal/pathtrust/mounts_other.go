//go:build !linux

package pathtrust

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// checkMounts accepts every path: macOS has no bind mounts.
func (s Service) checkMounts(string, string, string, []sight, map[uint64]bool) error { return nil }

// look returns what stands at path, not following a link. It goes into a
// folder before it looks at it, as mounts_linux.go does and for its reason.
// That this user may not go in says nothing about what is there.
func look(path string) (fs.FileInfo, uint64, error) {
	info, err := os.Lstat(path)
	if err == nil && info.IsDir() {
		if _, err := os.Lstat(path + "/."); err != nil && !errors.Is(err, fs.ErrPermission) {
			// Something is there: %v, so that the error does not say that
			// nothing is.
			return nil, 0, fmt.Errorf("look at %s: %v", path, err)
		}
		info, err = os.Lstat(path)
	}
	return info, 0, lookError(err)
}
