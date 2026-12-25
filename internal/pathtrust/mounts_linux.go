//go:build linux

package pathtrust

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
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
// called is what a refusal calls path, as in checkPlace, and ids are the
// mounts of path and of the folders above it. followed holds the mounts whose
// source is already being looked at.
func (s Service) checkMounts(name, called, path string, ids []uint64, followed map[uint64]bool) error {
	mounts, table, err := recordsOf(ids, path)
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
		source, missing, err := sourceOf(mount, table)
		if err != nil {
			return err
		}
		if source != "" {
			if _, err := s.checkPlace(name, source+", which "+name+" is mounted from", source, followed); err != nil {
				return err
			}
			continue
		}
		for _, place := range missing {
			if err := s.checkHidden(name, place, table); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkHidden accepts the source of a mount that is not where the table has it
// when another mount hides it there. It goes from the root folder down to the
// source. As long as the mounts that lead there hold what it finds, each
// folder must follow the rule: below one that does not, a missing source
// proves nothing. The first thing that another mount holds hides the rest.
func (s Service) checkHidden(name string, source place, table []mountinfo.Record) error {
	called := source.path + ", which " + name + " is mounted from"
	for _, step := range wayTo(source.path) {
		info, id, err := look(step)
		if notThere(err) {
			break
		}
		if err != nil {
			return err
		}
		shows, err := source.mountOf(step, table)
		if err != nil {
			return err
		}
		holds := []mountinfo.Record{shows}
		if id != shows.ID {
			if holds, _, err = recordsOf([]uint64{id}, source.path); err != nil {
				return err
			}
		}
		if err := s.checkFUSE(name, called, holds[0]); err != nil || id != shows.ID {
			return err
		}
		if step == source.path {
			break
		}
		if err := s.checkFolder(name, called, step, info); err != nil {
			return err
		}
	}
	return refuse("%s, is not there, and no other mount hides it: start %s again when nobody moves it", called, s)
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

// recordsOf returns the records of the mounts ids, which hold path or folders
// above it, and the table of all mounts. The table can change while it is
// read, so it is read again when it lacks one of them. The kernel gives the ID
// of a mount that is gone to a new one, which then lies elsewhere.
func recordsOf(ids []uint64, path string) (mounts, table []mountinfo.Record, err error) {
	for range 3 {
		if table, err = readMountTable(); err != nil {
			return nil, nil, err
		}
		mounts = nil
		for _, id := range ids {
			for _, record := range table {
				if record.ID == id && isAt(record.MountPoint, path) {
					mounts = append(mounts, record)
					break
				}
			}
		}
		if len(mounts) == len(ids) {
			return mounts, table, nil
		}
	}
	return nil, nil, fmt.Errorf("%s has no complete record of the mounts on the way to %s", mountTable, path)
}

// isAt says that path is folder or lies below it.
func isAt(folder, path string) bool {
	return folder == path || strings.HasPrefix(path, strings.TrimSuffix(folder, "/")+"/")
}

// wayTo returns the root folder, each folder below it on the way to path, and
// path.
func wayTo(path string) []string {
	way := []string{path}
	for path != filepath.Dir(path) {
		path = filepath.Dir(path)
		way = append(way, path)
	}
	slices.Reverse(way)
	return way
}

// look returns what stands at path, not following a link, and the ID of the
// mount that holds it. Both are of the same moment, because they are asked of
// the one thing that the open finds. The kernel knows the ID, so whoever
// serves the file system is not asked for it.
func look(path string) (fs.FileInfo, uint64, error) {
	file, err := os.OpenFile(path, unix.O_PATH|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, 0, lookError(err)
	}
	defer file.Close()
	var stat unix.Statx_t
	err = statx(int(file.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_STATX_DONT_SYNC, unix.STATX_MNT_ID, &stat)
	if err == nil && stat.Mask&unix.STATX_MNT_ID == 0 {
		return nil, 0, fmt.Errorf("this kernel does not say which mount holds %s: Linux 5.8 or later does", path)
	}
	var info fs.FileInfo
	if err == nil {
		info, err = file.Stat()
	}
	if err != nil {
		// Something is there, whatever its file system says: %v, so that the
		// error does not say that nothing is.
		return nil, 0, fmt.Errorf("look at %s: %v", path, err)
	}
	return info, stat.Mnt_id, nil
}

const (
	mountTable = "/proc/self/mountinfo"
	// The most that is read of it, as in es/admission.
	mountTableLimit = 8 << 20
)

// These are variables for the tests.
var (
	statx         = unix.Statx
	lstat         = func(path string) (fs.FileInfo, error) { return os.Lstat(path) }
	tablePath     = mountTable
	readTableFile = func() ([]byte, error) {
		file, err := os.Open(tablePath)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		return mountinfo.ReadTable(file, mountTableLimit)
	}
)

// readMountTable leaves out the record of a mount whose source was removed, and
// one that it cannot read. recordsOf refuses when it needs one of them.
func readMountTable() ([]mountinfo.Record, error) {
	content, err := readTableFile()
	if err != nil {
		return nil, err
	}
	var table []mountinfo.Record
	for _, line := range strings.Split(string(content), "\n") {
		if record, err := mountinfo.ParseRecord(line); err == nil && record.Root != "" {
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

// place is where the table has something: its path, and the mount that shows
// it there.
type place struct {
	path  string
	mount mountinfo.Record
}

// mountOf is the mount that holds step when the way to p leads through the
// mounts that the table has p in. step is p.path or a folder above it.
func (p place) mountOf(step string, table []mountinfo.Record) (mountinfo.Record, error) {
	mount := p.mount
	for range table {
		if isAt(mount.MountPoint, step) {
			return mount, nil
		}
		parent := slices.IndexFunc(table, func(other mountinfo.Record) bool { return other.ID == mount.ParentID })
		if parent < 0 {
			break
		}
		mount = table[parent]
	}
	return mountinfo.Record{}, fmt.Errorf("%s has no complete record of the mounts on the way to %s", mountTable, p.path)
}

// sourceOf returns the first name of what mount shows, when mount is a bind
// mount and another mount shows more of the same file system. Of several, it
// takes the one that shows the most. It returns "" when nothing shows the
// source, and when mount shows a whole file system: that comes from its
// device, and not from a folder that someone could replace. missing are the
// places where the table has the source and where something else is, or
// nothing.
func sourceOf(mount mountinfo.Record, table []mountinfo.Record) (source string, missing []place, err error) {
	if mount.Root == "/" {
		return "", nil, nil
	}
	here, err := lstat(mount.MountPoint)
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
		there, err := lstat(candidate)
		if err != nil && !notThere(err) {
			return "", nil, fmt.Errorf("look at %s, which is mounted on %s: %w", candidate, mount.MountPoint, err)
		}
		if err == nil && os.SameFile(here, there) {
			source, shown = candidate, other.Root
		} else {
			missing = append(missing, place{candidate, other})
		}
	}
	return source, missing, nil
}
