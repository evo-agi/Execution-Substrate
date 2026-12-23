//go:build !linux

package pathtrust

// checkMounts accepts every path: macOS has no bind mounts.
func (s Service) checkMounts(string, string, string, map[uint64]bool) error { return nil }
