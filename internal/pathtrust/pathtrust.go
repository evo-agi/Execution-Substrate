// Package pathtrust holds the parent-folder rule: a service does not start
// when someone other than root and its own user could replace a secret, a
// trust anchor, its state or code it runs, through one of the folders above
// it (.docs/system_overview/configuration.md, "Paths a service trusts").
//
// Every folder above such a path, up to the root folder, must be a folder,
// not a link, that belongs to root or to the service's user, and that its
// group and others cannot write unless it has the sticky bit. ES, ARS, EGS
// and AGS check the paths of their configs with Check when they start, and
// es/controlstate checks the folders above state.dir with CheckAbove. The
// launchers apply the same rule to the host's folders before they start a
// service in a container (scripts/internal/service_paths_host_check.py).
//
// On Linux the rule follows a bind mount on the way to the path to its
// source, and refuses a FUSE file system that another user runs
// (checkMounts).
//
// A check learns the owner, the mode and the mount of a file or folder in one
// look at it (look), and a verdict rests only on what lies below folders that
// it found to follow the rule: nobody else can change that.
//
// A check looks at the path once, before the service opens it. ES makes it
// again for the two files that it reads for every run, and ARS looks with
// CheckItself at what an earlier owner of its storage could have left there.
// Otherwise once is enough because of what the check refuses: on an accepted
// path only root and the service's user can put something else there
// afterwards, as long as what is there stays. The sticky bit keeps others from replacing what exists;
// once root or the service's user removes it, anyone can make it again.
package pathtrust

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// Service is the name of a service in the refusals of its checks: "ES".
type Service string

// Path is one path that a service trusts.
type Path struct {
	// Name is what a refusal calls the path: the field of the config that
	// holds it, such as "tls.key_file", or where else it comes from.
	Name string
	// Value is the path exactly as the service opens it.
	Value string
	// Folder says that the path names a folder that holds state. It is then
	// itself one of the folders above that state, so it is held to their
	// rule, without the exception for the sticky bit.
	Folder bool
	// MadeAtStart says that the service makes the folder when it is missing.
	// The folder that would hold the first missing one must then be one that
	// only root and the service's user can write, sticky bit or not.
	MadeAtStart bool
}

// Refusal is a path that someone other than root and the service's user
// could replace. Its text is one line: what is wrong and what to do.
type Refusal struct{ text string }

func (r Refusal) Error() string { return r.text }

func refuse(format string, args ...any) error {
	return Refusal{fmt.Sprintf(format, args...)}
}

// Check returns the first refusal of the parent-folder rule for paths, in
// their order, or the error that kept it from looking at one of them.
func (s Service) Check(paths ...Path) error {
	for _, path := range paths {
		if err := s.check(path); err != nil {
			return err
		}
	}
	return nil
}

// CheckItself holds paths to the part of the rule that is about the path
// itself: its form, its kind, its owner and its mode. It is for what lies in
// a folder that Check has accepted, where another user may have left
// something when that folder was still theirs to write.
func (s Service) CheckItself(paths ...Path) error {
	for _, path := range paths {
		if _, err := s.checkItself(path); err != nil {
			return err
		}
	}
	return nil
}

func (s Service) check(p Path) error {
	mount, err := s.checkItself(p)
	if p.MadeAtStart && errors.Is(err, fs.ErrNotExist) {
		return s.checkMissing(p)
	}
	if err != nil {
		return err
	}
	return s.checkAbove(p.Name, p.Value, []uint64{mount})
}

// checkItself returns the mount that holds p too, as look does.
func (s Service) checkItself(p Path) (mount uint64, err error) {
	if !filepath.IsAbs(p.Value) || filepath.Clean(p.Value) != p.Value {
		return 0, refuse("%s %q is not an absolute path in its shortest form: write it from / without a trailing slash, a doubled slash, . or ..", p.Name, p.Value)
	}
	info, mount, err := look(p.Value)
	if err != nil {
		return 0, fmt.Errorf("check %s: %w", p.Name, err)
	}
	mode := info.Mode()
	if mode&fs.ModeSymlink != 0 {
		return 0, refuse("%s %s is a link: name what it points to, by a path with no link", p.Name, p.Value)
	}
	if p.Folder {
		if !mode.IsDir() {
			return 0, refuse("%s %s is not a folder: name a folder", p.Name, p.Value)
		}
		if err := s.checkOwner(p.Name, p.Value, info); err != nil {
			return 0, err
		}
	} else {
		if !mode.IsRegular() {
			return 0, refuse("%s %s is not a regular file: name a regular file", p.Name, p.Value)
		}
		// Whoever owns a file can change it. ES that runs as root is the one
		// exception: in supported-local it reads the files of the operator,
		// whom it does not know, and the launcher has judged them on the
		// host. Even then it judges the owner of a file that lies directly
		// in a folder others can write, who can also put another one there.
		judged := s != "ES" || os.Geteuid() != 0
		if !judged {
			folder, err := os.Lstat(filepath.Dir(p.Value))
			if err != nil {
				return 0, fmt.Errorf("check %s: %w", p.Name, err)
			}
			judged = groupOrOthersCanWrite(folder.Mode())
		}
		if judged {
			if err := s.checkOwner(p.Name, p.Value, info); err != nil {
				return 0, err
			}
		}
	}
	if groupOrOthersCanWrite(mode) {
		if p.Folder && mode&fs.ModeSticky != 0 {
			return 0, refuse("%s %s is a folder that other users can write, and its sticky bit does not protect the state in it: name a folder that other users cannot write", p.Name, p.Value)
		}
		return 0, refuse("%s %s has mode %04o: remove its group and other write permission (chmod go-w)", p.Name, p.Value, mode.Perm())
	}
	return mount, nil
}

// checkAbove is checkFoldersAbove for a configured path, with its name in an
// error of the file system too.
func (s Service) checkAbove(name, path string, mounts []uint64) error {
	err := s.checkFoldersAbove(name, name, path, mounts, map[uint64]bool{})
	if err == nil || errors.As(err, new(Refusal)) {
		return err
	}
	return fmt.Errorf("check %s: %w", name, err)
}

// checkMissing accepts a missing folder that the service makes when the
// folder that will hold the first missing one is on an accepted path and
// only its owner can write it: anyone who may write it could otherwise make
// the missing one first.
func (s Service) checkMissing(p Path) error {
	missing := p.Value
	for {
		folder := filepath.Dir(missing)
		info, err := os.Lstat(folder)
		if errors.Is(err, fs.ErrNotExist) {
			missing = folder
			continue
		}
		if err != nil {
			return fmt.Errorf("check %s: %w", p.Name, err)
		}
		if err := s.checkAbove(p.Name, missing, nil); err != nil {
			return err
		}
		if groupOrOthersCanWrite(info.Mode()) {
			return refuse("%s %s does not exist, and other users can make it first in %s: make it yourself before %s starts, or name a folder elsewhere", p.Name, p.Value, folder, s)
		}
		return nil
	}
}

func (s Service) checkOwner(name, path string, info fs.FileInfo) error {
	owner, err := ownerOf(path, info)
	if err != nil {
		return err
	}
	if !s.trusts(owner) {
		return refuse("%s %s belongs to user %d: it must belong to root or to %s's user %d", name, path, owner, s, os.Geteuid())
	}
	return nil
}

// CheckAbove accepts the folders above path, up to the root folder, when
// each is a folder, not a link, that belongs to root or to this process's
// effective user, and that its group and others cannot write unless the
// sticky bit is set, as on /tmp, so that they cannot rename what they do not
// own. Whoever could write one of them could put something else in path's
// place. On Linux it holds the mounts on the way to path to the rule too
// (checkMounts). name is what a refusal calls path. An error that is not a
// Refusal is one of the file system.
//
// itself is what stands at path, for the caller to judge, or nil when nothing
// does. It is there beside a Refusal too. What another look at path finds is
// not covered by the verdict.
func (s Service) CheckAbove(name, path string) (itself fs.FileInfo, err error) {
	return s.checkPlace(name, name, path, map[uint64]bool{})
}

// checkPlace is CheckAbove for the path of name and for the source of a mount
// on the way to it. called is what a refusal calls the one it looks at: name,
// or the source by its path.
func (s Service) checkPlace(name, called, path string, followed map[uint64]bool) (fs.FileInfo, error) {
	info, mount, err := look(path)
	mounts := []uint64{mount}
	if err != nil {
		mounts = nil
	}
	if above := s.checkFoldersAbove(name, called, path, mounts, followed); above != nil || notThere(err) {
		return info, above
	}
	return info, err
}

// checkFoldersAbove is checkPlace once path itself was looked at. mounts holds
// the ID of its mount, or nothing when nothing stands there.
func (s Service) checkFoldersAbove(name, called, path string, mounts []uint64, followed map[uint64]bool) error {
	for folder := filepath.Dir(path); ; folder = filepath.Dir(folder) {
		info, mount, err := look(folder)
		if err != nil {
			return err
		}
		if err := s.checkFolder(name, called, folder, info); err != nil {
			return err
		}
		mounts = append(mounts, mount)
		if folder == filepath.Dir(folder) {
			return s.checkMounts(name, called, path, mounts, followed)
		}
	}
}

// checkFolder holds one folder above called to the rule. info is what was
// seen there.
func (s Service) checkFolder(name, called, folder string, info fs.FileInfo) error {
	switch {
	case info.Mode()&fs.ModeSymlink != 0:
		return refuse("%s, above %s, is a link: name %s by a path with no link", folder, called, name)
	case !info.IsDir():
		return refuse("%s, above %s, is not a folder", folder, called)
	}
	owner, err := ownerOf(folder, info)
	if err != nil {
		return err
	}
	if !s.trusts(owner) {
		return refuse("%s, above %s, belongs to user %d: every folder above it must belong to root or to %s's user %d", folder, called, owner, s, os.Geteuid())
	}
	if groupOrOthersCanWrite(info.Mode()) && info.Mode()&fs.ModeSticky == 0 {
		return refuse("%s, above %s, has mode %04o: its group and others must not write it", folder, called, info.Mode().Perm())
	}
	return nil
}

// lookError gives an error of look the same text on every system.
func lookError(err error) error {
	var at *fs.PathError
	if errors.As(err, &at) {
		at.Op = "look at"
	}
	return err
}

// notThere says that nothing has the name that err is about.
func notThere(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

func (s Service) trusts(owner uint32) bool {
	return owner == 0 || int(owner) == os.Geteuid()
}

func groupOrOthersCanWrite(mode fs.FileMode) bool { return mode.Perm()&0o022 != 0 }

func ownerOf(path string, info fs.FileInfo) (uint32, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, refuse("cannot read the owner of %s", path)
	}
	return stat.Uid, nil
}
