//go:build !linux && !darwin

package controlstate

import "runtime"

// fileSystemOf cannot tell on this operating system whether path is on a
// local disk, so the database is refused there.
func fileSystemOf(path string) (fileSystem, error) {
	return fileSystem{name: "a file system whose type ES cannot read on " + runtime.GOOS}, nil
}
