//go:build linux

package pathtrust

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"execution-substrate/internal/mountinfo"
)

// checkMounts holds the mounts on the way to path to the rule. A bind mount
// shows a folder or file under a second name, so the folders above its first
// name, its source, are held to the rule as well: whoever can write one of
// them can put something else there for the next mount to take. And a FUSE
// file system shows the owners and modes that the user who runs it chooses,
// so that user must be root or the service's user. That goes for a FUSE file
// system that hides a source too.
//
// The table of mounts does not always show the source: a container sees the
// folders bound into it and not the host's. The launchers' check looks at
// those on the host (scripts/internal/service_paths_host_check.py).
//
// called is what a refusal calls path, as in checkFoldersAbove. followed holds
// the mounts whose source is already being looked at.
func (s Service) checkMounts(name, called, path string, followed map[uint64]bool) error {
	mounts, table, err := mountsAbove(path)
	if err != nil {
		return err
	}
	for _, mount := range mounts {
		if followed[mount.ID] {
			continue
		}
		followed[mount.ID] = true
		if err := s.checkFUSE(name, called, mount); err != nil {
			return err
		}
		source, hidden, err := sourceOf(mount, table)
		if err != nil {
			return err
		}
		if source != "" {
			if err := s.checkFoldersAbove(name, source+", which "+name+" is mounted from", source, followed); err != nil {
				return err
			}
			continue
		}
		for _, place := range hidden {
			covers, _, err := mountsAbove(place)
			if err != nil {
				return err
			}
			for _, cover := range covers {
				if err := s.checkFUSE(name, place+", which "+name+" is mounted from", cover); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// checkFUSE refuses mount when it is a FUSE file system that a user runs who
// is neither root nor the service's.
func (s Service) checkFUSE(name, called string, mount mountinfo.Record) error {
	if mount.Type != "fuseblk" && mount.Type != "fuse" && !strings.HasPrefix(mount.Type, "fuse.") {
		return nil
	}
	user, err := fuseUser(mount)
	if err != nil {
		return err
	}
	if !s.trusts(user) {
		return refuse("%s, on the way to %s, is a FUSE file system that user %d runs: that user decides what it shows, so name %s on another file system", mount.MountPoint, called, user, name)
	}
	return nil
}

// mountsAbove returns the mount of path, when that exists, and of each folder
// above it, and the table of all mounts. The table can change while it is
// read, so it is read again when it lacks one of them.
func mountsAbove(path string) ([]mountinfo.Record, []mountinfo.Record, error) {
	var ids []uint64
	for place := path; ; place = filepath.Dir(place) {
		id, err := mountID(place)
		switch {
		case notThere(err): // a folder that the service makes, or a source that is hidden
		case err != nil:
			return nil, nil, err
		default:
			ids = append(ids, id)
		}
		if place == filepath.Dir(place) {
			break
		}
	}
	for attempt := 1; ; attempt++ {
		table, err := readMountTable()
		if err != nil {
			return nil, nil, err
		}
		var mounts []mountinfo.Record
		for _, id := range ids {
			for _, record := range table {
				if record.ID == id {
					mounts = append(mounts, record)
				}
			}
		}
		if len(mounts) == len(ids) {
			return mounts, table, nil
		}
		if attempt == 3 {
			return nil, nil, fmt.Errorf("%s has no complete record of the mounts on the way to %s", mountTable, path)
		}
	}
}

// mountID is the ID of the mount that holds what path names, not following a
// link. The kernel knows it, so whoever serves the file system is not asked.
func mountID(path string) (uint64, error) {
	var stat unix.Statx_t
	if err := statx(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW|unix.AT_STATX_DONT_SYNC, unix.STATX_MNT_ID, &stat); err != nil {
		return 0, &fs.PathError{Op: "statx", Path: path, Err: err}
	}
	if stat.Mask&unix.STATX_MNT_ID == 0 {
		return 0, fmt.Errorf("this kernel does not say which mount holds %s: Linux 5.8 or later does", path)
	}
	return stat.Mnt_id, nil
}

const mountTable = "/proc/self/mountinfo"

// These are variables for the tests.
var (
	statx         = unix.Statx
	readTableFile = func() ([]byte, error) { return os.ReadFile(mountTable) }
)

// readMountTable leaves out a record it cannot read, such as that of a mount
// whose source was removed. mountsAbove refuses when it needs that record.
func readMountTable() ([]mountinfo.Record, error) {
	content, err := readTableFile()
	if err != nil {
		return nil, err
	}
	var table []mountinfo.Record
	for _, line := range strings.Split(string(content), "\n") {
		if record, err := mountinfo.ParseRecord(line); err == nil {
			table = append(table, record)
		}
	}
	return table, nil
}

// fuseUser is the user who mounted a FUSE file system and runs its server.
func fuseUser(mount mountinfo.Record) (uint32, error) {
	for _, option := range strings.Split(mount.Options, ",") {
		if value, found := strings.CutPrefix(option, "user_id="); found {
			user, err := strconv.ParseUint(value, 10, 32)
			return uint32(user), err
		}
	}
	return 0, fmt.Errorf("%s does not say which user runs the file system on %s", mountTable, mount.MountPoint)
}

// sourceOf returns the first name of what mount shows, when mount is a bind
// mount and another mount shows more of the same file system. Of several, it
// takes the one that shows the most. It returns "" when nothing shows the
// source, and when mount shows a whole file system: that comes from its
// device, and not from a folder that someone could replace. hidden are the
// names that the source has by the table and where another mount hides it.
func sourceOf(mount mountinfo.Record, table []mountinfo.Record) (source string, hidden []string, err error) {
	if mount.Root == "/" {
		return "", nil, nil
	}
	here, err := os.Lstat(mount.MountPoint)
	if err != nil {
		return "", nil, err
	}
	shown := ""
	for _, other := range table {
		below, inside := strings.CutPrefix(mount.Root, strings.TrimSuffix(other.Root, "/")+"/")
		if !inside || other.Major != mount.Major || other.Minor != mount.Minor || (source != "" && len(other.Root) >= len(shown)) {
			continue
		}
		candidate := filepath.Join(other.MountPoint, below)
		there, err := os.Lstat(candidate)
		if err != nil && !notThere(err) {
			return "", nil, fmt.Errorf("look at %s, which is mounted on %s: %w", candidate, mount.MountPoint, err)
		}
		if err == nil && os.SameFile(here, there) {
			source, shown = candidate, other.Root
		} else {
			hidden = append(hidden, candidate)
		}
	}
	return source, hidden, nil
}

// notThere says that nothing has the name that err is about.
func notThere(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ENOTDIR)
}
