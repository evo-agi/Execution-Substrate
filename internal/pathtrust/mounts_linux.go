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
// so that user must be root or the service's user.
//
// The table of mounts does not always show the source: a container sees the
// folders bound into it and not the host's. The launchers' check looks at
// those on the host (scripts/internal/service_paths_host_check.py).
//
// called is what a refusal calls path, and seen is what the check found on the
// way to it, as in checkAbove. followed holds the mounts whose source is
// already being looked at.
func (s Service) checkMounts(name, called, path string, seen []sight, followed map[uint64]bool) error {
	var ids []uint64
	first := map[uint64]sight{} // of each mount, what the check saw first
	for _, at := range slices.Backward(seen) {
		ids, first[at.mount] = append(ids, at.mount), at
	}
	mounts, table, err := recordsOf(ids, path)
	if err != nil {
		return err
	}
	for _, mount := range mounts {
		// A mount that came after the look at its mount point shows a root
		// folder there that the check has not seen.
		if first[mount.ID].path != mount.MountPoint {
			return refuse("%s, on the way to %s, was mounted during the check: start %s again", mount.MountPoint, called, s)
		}
		shown := first[mount.ID].info
		if followed[mount.ID] {
			continue
		}
		followed[mount.ID] = true
		if err := s.checkMount(name, called, mount, table); err != nil {
			return err
		}
		source, missing, err := sourceOf(mount, shown, table)
		if err != nil {
			return err
		}
		if source != "" {
			if err := s.checkSource(name, source, shown, followed); err != nil {
				return err
			}
			continue
		}
		for _, place := range missing {
			if err := s.checkHidden(name, place, table, followed); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkSource holds the folders above source to the rule. shown is what the
// mount shows: when the way down from the root folder leads to something
// else, source was moved since sourceOf found it.
func (s Service) checkSource(name, source string, shown fs.FileInfo, followed map[uint64]bool) error {
	called := source + ", which " + name + " is mounted from"
	seen, err := lookAlong(source)
	if err != nil && !notThere(err) {
		return err
	}
	if err != nil || !os.SameFile(shown, seen[len(seen)-1].info) {
		return refuse("%s, was moved during the check: start %s again when nobody moves it", called, s)
	}
	return s.checkAbove(name, called, source, seen, followed)
}

// checkHidden accepts the source of a mount that is not where the table has it
// when another mount hides it there. The next mount from there takes what the
// name then leads to. So the whole way to that name is held to the rule as it
// is now, through what hides the source, and nobody else may be able to put a
// link or folder of their own in its place. Only a whole file system may hide
// it: a bind mount can itself come from below what it hides, or from the mount
// whose source this is, and then the next one is made without it.
func (s Service) checkHidden(name string, source place, table []mountinfo.Record, followed map[uint64]bool) error {
	called := source.path + ", which " + name + " is mounted from"
	seen, missed := lookAlong(source.path)
	if missed != nil && !notThere(missed) {
		return missed
	}
	if err := s.checkAbove(name, called, source.path, seen, followed); err != nil {
		return err
	}
	hidden := false
	for _, at := range seen {
		shows, err := source.mountOf(at.path, table)
		if err != nil {
			return err
		}
		if at.mount == shows.ID {
			continue
		}
		hidden = true
		by := withID(table, at.mount)
		if by < 0 || !isAt(table[by].MountPoint, at.path) {
			return noRecord(source.path)
		}
		if table[by].Root != "/" {
			return refuse("%s, is hidden by the mount on %s, which shows %s of its file system: unmount one of them", called, table[by].MountPoint, table[by].Root)
		}
	}
	if !hidden {
		return refuse("%s, is not there, and no other mount hides it: start %s again when nobody moves it", called, s)
	}
	return s.checkPlace(name, called, seen, missed == nil)
}

// checkPlace refuses the end of the way to a hidden source when another user
// can decide what is there: in a folder with the sticky bit, anyone can make
// what is missing, and who owns what is there can replace it. there says that
// the last one seen is at the source's place, and not a folder above it. A link
// leads to where the check did not look.
func (s Service) checkPlace(name, called string, seen []sight, there bool) error {
	folder, last := seen[len(seen)-1], seen[len(seen)-1]
	if there {
		folder = seen[len(seen)-2]
		if last.info.Mode()&fs.ModeSymlink != 0 {
			return refuse("%s, is hidden by another mount, and a link has its name there: name %s by a path with no link", called, name)
		}
	}
	if !groupOrOthersCanWrite(folder.info.Mode()) {
		return nil
	}
	if there {
		owner, err := ownerOf(last.path, last.info)
		if err != nil || s.trusts(owner) {
			return err
		}
	}
	return refuse("%s, above %s, is a folder that other users can write, and its sticky bit does not protect the place of a source that another mount hides: name %s elsewhere", folder.path, called, name)
}

// checkMount refuses mount when another user decides what it shows, or can make
// it go away. It goes when what it was mounted on is removed. In a folder,
// checkPoint sees to that. When it was mounted on another mount at the same
// place, only the root of a whole file system is sure to stay.
func (s Service) checkMount(name, called string, mount mountinfo.Record, table []mountinfo.Record) error {
	if err := s.checkFUSE(name, called, mount); err != nil {
		return err
	}
	for range table {
		on := withID(table, mount.ParentID)
		switch {
		case on < 0 && mount.MountPoint != "/": // what holds the root folder can be out of sight
			return noRecord(mount.MountPoint)
		case on < 0 || table[on].ID == mount.ID || table[on].MountPoint != mount.MountPoint:
			return nil
		}
		mount = table[on]
		if err := s.checkFUSE(name, called, mount); err != nil {
			return err
		}
		if mount.Root != "/" {
			return refuse("%s, on the way to %s, holds two mounts, one over the other, and the lower one shows %s of its file system: unmount one of them", mount.MountPoint, called, mount.Root)
		}
	}
	return nil
}

func noRecord(path string) error {
	return fmt.Errorf("%s has no complete record of the mounts on the way to %s", mountTable, path)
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
	return nil, nil, noRecord(path)
}

// withID is the index of the mount id in table, or -1.
func withID(table []mountinfo.Record, id uint64) int {
	return slices.IndexFunc(table, func(record mountinfo.Record) bool { return record.ID == id })
}

// isAt says that path is folder or lies below it.
func isAt(folder, path string) bool {
	return folder == path || strings.HasPrefix(path, strings.TrimSuffix(folder, "/")+"/")
}

// look returns what stands at path, not following a link, and the ID of the
// mount that holds it. Both are of the same moment, because they are asked of
// the one thing that the open finds. The kernel knows the ID, so whoever
// serves the file system is not asked for it.
//
// An automount mounts its file system on a folder when someone goes into that
// folder. look goes in, as the service will, so it finds what the service will
// find there. An open does that with O_DIRECTORY, and fails on anything else
// than a folder.
func look(path string) (fs.FileInfo, uint64, error) {
	const flags = unix.O_PATH | unix.O_NOFOLLOW
	file, err := openFile(path, flags)
	if err != nil {
		return nil, 0, lookError(err)
	}
	inside, notInside := openFile(path, flags|unix.O_DIRECTORY)
	if notInside == nil {
		file.Close()
		file = inside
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
	if err == nil && info.IsDir() {
		err = notInside
	}
	if err != nil {
		// Something is there, whatever its file system says: %v, so that the
		// error does not say that nothing is.
		return nil, 0, fmt.Errorf("look at %s: %v", path, err)
	}
	return info, stat.Mnt_id, nil
}

const mountTable = "/proc/self/mountinfo"

// These are variables for the tests.
var (
	openFile      = func(path string, flags int) (*os.File, error) { return os.OpenFile(path, flags, 0) }
	statx         = unix.Statx
	lstat         = func(path string) (fs.FileInfo, error) { return os.Lstat(path) }
	readTableFile = func() ([]byte, error) { return os.ReadFile(mountTable) }
)

// readMountTable leaves out a record it cannot read, such as that of a mount
// whose source was removed. recordsOf refuses when it needs that record.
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
		parent := withID(table, mount.ParentID)
		if parent < 0 {
			break
		}
		mount = table[parent]
	}
	return mountinfo.Record{}, noRecord(p.path)
}

// sourceOf returns the first name of what mount shows, when mount is a bind
// mount and another mount shows more of the same file system. Of several, it
// takes the one that shows the most. It returns "" when nothing shows the
// source, and when mount shows a whole file system: that comes from its
// device, and not from a folder that someone could replace. missing are the
// places where the table has the source and where something else is, or
// nothing. here is what mount shows.
func sourceOf(mount mountinfo.Record, here fs.FileInfo, table []mountinfo.Record) (source string, missing []place, err error) {
	if mount.Root == "/" {
		return "", nil, nil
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
