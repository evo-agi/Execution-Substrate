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
// source, refuses a FUSE file system that another user runs, and refuses a
// mount that is not sure to stay where it is (checkMounts, checkPoint).
//
// A check learns the owner, the mode and the mount of a file or folder in one
// look at it (look), and goes from the root folder down (lookAlong): below
// folders that follow the rule nobody else can change what it finds next.
//
// A check looks at the path once, before the service opens it. ES makes it
// again for the two files that it reads for every run, and ARS looks with
// CheckItself at what an earlier owner of its storage could have left there.
// Otherwise once is enough because of what the check refuses: on an accepted
// path only root and the service's user can put something else there
// afterwards, as long as what is there stays. The sticky bit keeps others
// from replacing what exists; once root or the service's user removes it,
// anyone can make it again.
package pathtrust

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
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
		if err := s.checkItself(path); err != nil {
			return err
		}
	}
	return nil
}

func (s Service) check(p Path) error {
	if err := checkForm(p); err != nil {
		return err
	}
	seen, err := lookAlong(p.Value)
	missing := p.MadeAtStart && len(seen) > 0 && errors.Is(err, fs.ErrNotExist)
	if err != nil && !missing {
		return fmt.Errorf("check %s: %w", p.Name, err)
	}
	last := seen[len(seen)-1]
	if !missing {
		if err := s.judge(p, last.info, seen[max(len(seen)-2, 0)].info); err != nil {
			return err
		}
	}
	if err := s.checkAbove(p.Name, p.Name, p.Value, seen, map[uint64]bool{}); errors.As(err, new(Refusal)) {
		return err
	} else if err != nil {
		return fmt.Errorf("check %s: %w", p.Name, err)
	}
	// Anyone who may write the folder that will hold the first missing one
	// could make that one before the service does.
	if missing && groupOrOthersCanWrite(last.info.Mode()) {
		return refuse("%s %s does not exist, and other users can make it first in %s: make it yourself before %s starts, or name a folder elsewhere", p.Name, p.Value, last.path, s)
	}
	return nil
}

func (s Service) checkItself(p Path) error {
	if err := checkForm(p); err != nil {
		return err
	}
	holder, _, err := look(filepath.Dir(p.Value))
	var info fs.FileInfo
	if err == nil {
		info, _, err = look(p.Value)
	}
	if err != nil {
		return fmt.Errorf("check %s: %w", p.Name, err)
	}
	return s.judge(p, info, holder)
}

func checkForm(p Path) error {
	if !filepath.IsAbs(p.Value) || filepath.Clean(p.Value) != p.Value {
		return refuse("%s %q is not an absolute path in its shortest form: write it from / without a trailing slash, a doubled slash, . or ..", p.Name, p.Value)
	}
	return nil
}

// judge holds what stands at p to the rule, without the folders above it.
// holder is the folder that it lies in.
func (s Service) judge(p Path, info, holder fs.FileInfo) error {
	mode := info.Mode()
	if mode&fs.ModeSymlink != 0 {
		return refuse("%s %s is a link: name what it points to, by a path with no link", p.Name, p.Value)
	}
	if p.Folder {
		if !mode.IsDir() {
			return refuse("%s %s is not a folder: name a folder", p.Name, p.Value)
		}
		if err := s.checkOwner(p.Name, p.Value, info); err != nil {
			return err
		}
	} else {
		if !mode.IsRegular() {
			return refuse("%s %s is not a regular file: name a regular file", p.Name, p.Value)
		}
		// Whoever owns a file can change it. ES that runs as root is the one
		// exception: in supported-local it reads the files of the operator,
		// whom it does not know, and the launcher has judged them on the
		// host. Even then it judges the owner of a file that lies directly
		// in a folder others can write, who can also put another one there.
		if s != "ES" || os.Geteuid() != 0 || groupOrOthersCanWrite(holder.Mode()) {
			if err := s.checkOwner(p.Name, p.Value, info); err != nil {
				return err
			}
		}
	}
	if groupOrOthersCanWrite(mode) {
		if p.Folder && mode&fs.ModeSticky != 0 {
			return refuse("%s %s is a folder that other users can write, and its sticky bit does not protect the state in it: name a folder that other users cannot write", p.Name, p.Value)
		}
		return refuse("%s %s has mode %04o: remove its group and other write permission (chmod go-w)", p.Name, p.Value, mode.Perm())
	}
	return nil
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
	seen, missed := lookAlong(path)
	switch {
	case missed == nil:
		itself = seen[len(seen)-1].info
	case len(seen) == 0 || seen[len(seen)-1].path != filepath.Dir(path):
		return nil, missed
	case notThere(missed):
		missed = nil
	}
	if err := s.checkAbove(name, name, path, seen, map[uint64]bool{}); err != nil {
		return itself, err
	}
	return itself, missed
}

// checkAbove holds the folders above path to the rule, and the mounts on the
// way to it. path is the one of name or the source of a mount on the way to
// it, and called is what a refusal calls it: name, or the source by its path.
// seen is what lookAlong found, without path when nothing stands there.
func (s Service) checkAbove(name, called, path string, seen []sight, followed map[uint64]bool) error {
	for i, at := range slices.Backward(seen) {
		if at.path == path {
			continue
		}
		if err := s.checkFolder(name, called, at.path, at.info); err != nil {
			return err
		}
		if i+1 < len(seen) {
			if err := checkPoint(name, called, at, seen[i+1]); err != nil {
				return err
			}
		}
	}
	return s.checkMounts(name, called, path, seen, followed)
}

// checkPoint refuses a mount directly in a folder that others can write. A
// mount goes where the file or folder goes that it was mounted on. The sticky
// bit leaves that one to its owner, whom nobody can see below the mount.
func checkPoint(name, called string, folder, at sight) error {
	if at.mount == folder.mount || !groupOrOthersCanWrite(folder.info.Mode()) {
		return nil
	}
	return refuse("%s, above %s, is a folder that other users can write, and its sticky bit does not protect %s, which is mounted in it: name %s elsewhere", folder.path, called, at.path, name)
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

// sight is what a look found: what stands at path, and the ID of the mount
// that holds it.
type sight struct {
	path  string
	info  fs.FileInfo
	mount uint64
}

// lookAlong looks at the root folder, then at each folder below it on the way
// to path, and at path last. In that order, what it finds below folders that
// follow the rule stays, and the folders can be held to the rule afterwards.
// It ends at the first one that it cannot look at.
func lookAlong(path string) (seen []sight, err error) {
	for _, step := range wayTo(path) {
		info, mount, err := look(step)
		if err != nil {
			return seen, err
		}
		seen = append(seen, sight{step, info, mount})
	}
	return seen, nil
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
