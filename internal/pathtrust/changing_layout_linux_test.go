//go:build linux

package pathtrust

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// A path below a folder of another user is refused, also when the layout is
// not the same from one look of a check to the next. The test changes it
// between a check's looks: once, twice and three times, at every choice of
// moments, in the services' check and in the launchers'.
func TestCheckRefusesALayoutThatChanges(t *testing.T) {
	if !withOwnMounts(t) {
		return
	}
	for _, test := range []struct {
		name string
		// arrange returns the path to check. home belongs to another user.
		arrange func(m mountTest, home string) string
		// how is what changes: u and v in home change names (rename), a file
		// system that owner runs comes and goes over home (cover), or home and
		// the folder "open" beside it change names, once (swap).
		how   string
		owner int
	}{
		{"the folder that holds the source of a mount has two names", func(m mountTest, home string) string {
			m.mkdir(home + "/u/kept")
			m.bind(home+"/u/kept", m.one)
			return m.one
		}, "rename", 0},
		{"a folder and a link have two names", func(m mountTest, home string) string {
			m.mkdir(home + "/u/kept")
			if err := os.Symlink(m.own, home+"/v"); err != nil {
				m.t.Fatal(err)
			}
			m.bind(home+"/u/kept", m.one)
			return m.one
		}, "rename", 0},
		{"the folder that holds the mount that shows the source has two names", func(m mountTest, home string) string {
			m.mkdir(home + "/u/disk")
			m.tmpfs(home + "/u/disk")
			m.mkdir(home + "/u/disk/kept")
			chmod(m.t, home+"/u/disk", 0o755)
			m.bind(home+"/u/disk/kept", m.one)
			return m.one
		}, "rename", 0},
		{"another file system lies over the source", func(m mountTest, home string) string {
			m.mkdir(home + "/u/kept")
			m.bind(home+"/u/kept", m.one)
			return m.one
		}, "cover", nobody},
		{"another file system lies over the path", func(_ mountTest, home string) string {
			return home
		}, "cover", nobody},
		{"a file system of root lies over the source, in a folder that others can write", func(m mountTest, home string) string {
			chmod(m.t, m.two, 0o777|fs.ModeSticky)
			m.mkdir(home + "/u/kept")
			m.bind(home+"/u/kept", m.one)
			return m.one
		}, "cover", 0},
		{"a file system of root lies over the path, in a folder that others can write", func(m mountTest, home string) string {
			chmod(m.t, m.two, 0o777|fs.ModeSticky)
			return home + "/u/kept"
		}, "cover", 0},
		{"the folder that holds the path becomes one with the sticky bit", func(m mountTest, home string) string {
			chmod(m.t, m.two, 0o777|fs.ModeSticky)
			m.mkdir(home + "/kept")
			return home + "/kept"
		}, "swap", 0},
		{"the folder that holds the source becomes one with the sticky bit", func(m mountTest, home string) string {
			chmod(m.t, m.two, 0o777|fs.ModeSticky)
			m.mkdir(home + "/kept")
			m.bind(home+"/kept", m.one)
			return m.one
		}, "swap", 0},
		{"the source becomes a folder of the other user", func(m mountTest, home string) string {
			chmod(m.t, m.two, 0o777|fs.ModeSticky)
			m.mkdir(home + "/kept")
			m.bind(home+"/kept", m.one)
			m.mkdir(m.two + "/open/kept")
			if err := os.Chown(m.two+"/open/kept", nobody, nobody); err != nil {
				m.t.Fatal(err)
			}
			return m.one
		}, "swap", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			m := newMountTest(t)
			m.tmpfs(m.two)
			chmod(t, m.two, 0o755)
			home := m.two + "/home"
			m.mkdir(home)
			path := test.arrange(m, home)
			if err := os.Chown(home, nobody, nobody); err != nil {
				t.Fatal(err)
			}
			m.mkdir(m.two + "/open")
			chmod(t, m.two+"/open", 0o777|fs.ModeSticky)
			refusesMoves(t, home, test.how, test.owner, folder(path))
		})
	}
}

// The owner, the mode and the mount of a folder are of one look: of two folders
// that each break the rule in another way, no mixture is accepted.
func TestCheckLooksOnceAtAFolder(t *testing.T) {
	home := newLayout(t).folder
	for _, folder := range []string{home + "/u/kept", home + "/v/kept"} {
		if err := os.MkdirAll(folder, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	chmod(t, home+"/u", 0o775)
	setup := withSaidMounts(t, saidMount{holds: home + "/v", point: home + "/u", facts: fmt.Sprintf("fuse.x x rw,user_id=%d", nobody)})
	refusesMoves(t, home, "rename", 0, folder(home+"/u/kept"), setup)
}

// The check goes from the root folder down: what it finds in a folder that
// breaks the rule does not count for another folder that takes its name.
func TestCheckLooksFromTheRootFolderDown(t *testing.T) {
	for _, test := range []struct {
		name string
		// arrange returns the path. home is a folder that others can write,
		// and "open" beside it one with the sticky bit too.
		arrange func(t *testing.T, l layout, home string) (path Path, setup string)
	}{
		{"the folder that holds the path", func(t *testing.T, _ layout, home string) (Path, string) {
			if err := os.Mkdir(home+"/kept", 0o755); err != nil {
				t.Fatal(err)
			}
			return folder(home + "/kept"), ""
		}},
		{"the folder that holds the source", func(t *testing.T, l layout, home string) (Path, string) {
			return file(l.secret), withSourceOf(t, l.secret, home+"/kept")
		}},
		{"the folder that holds the source, and a file has its name", func(t *testing.T, l layout, home string) (Path, string) {
			if err := os.WriteFile(l.folder+"/open/kept", nil, 0o600); err != nil {
				t.Fatal(err)
			}
			return file(l.secret), withSourceOf(t, l.secret, home+"/kept")
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			l := newLayout(t)
			home := l.folder + "/home"
			for folder, mode := range map[string]fs.FileMode{home: 0o777, l.folder + "/open": 0o777 | fs.ModeSticky} {
				if err := os.Mkdir(folder, 0o755); err != nil {
					t.Fatal(err)
				}
				chmod(t, folder, mode)
			}
			path, setup := test.arrange(t, l, home)
			refusesMoves(t, home, "swap", 0, path, setup)
		})
	}
}

// withSourceOf makes source a second name of file, and says that file is
// mounted from there.
func withSourceOf(t *testing.T, file, source string) (hostSetup string) {
	t.Helper()
	if err := os.Link(file, source); err != nil {
		t.Fatal(err)
	}
	return withSaidMounts(t, saidMount{holds: file, point: file, shows: source, facts: "ext4 disk rw"})
}

// refusesMoves fails the test when a service, or the host check, accepts path
// while home changes. how and owner are as in TestCheckRefusesALayoutThatChanges.
func refusesMoves(t *testing.T, home, how string, owner int, path Path, hostSetup ...string) {
	t.Helper()
	most := 3
	if how == "swap" {
		most = 1
	}
	moves := map[string]func(){"rename": func() { rename(t, home) }, "cover": func() { cover(t, home) }, "swap": func() { swap(t, home) }}
	tryMoves(t, moves[how], most, owner, func() error { return Service("ARS").Check(path) })
	setup := strings.Join(hostSetup, "") + fmt.Sprintf(hostMoves, home, coverSource, owner, path.Name, path.Value, path.Folder, os.Geteuid(), how, most)
	if got, want := hostVerdict(t, setup, path.Value, os.Geteuid()), "every check refused"; got != want {
		t.Errorf("the host check: %s", got)
	}
}

// rename exchanges the names u and v in home. One of them can be missing.
func rename(t *testing.T, home string) {
	t.Helper()
	for _, step := range [][2]string{{"u", "spare"}, {"v", "u"}, {"spare", "v"}} {
		if err := os.Rename(home+"/"+step[0], home+"/"+step[1]); err != nil && !notThere(err) {
			t.Fatal(err)
		}
	}
}

// swap exchanges the names of home and of the folder "open" beside it.
func swap(t *testing.T, home string) {
	t.Helper()
	if err := unix.Renameat2(unix.AT_FDCWD, home, unix.AT_FDCWD, filepath.Dir(home)+"/open", unix.RENAME_EXCHANGE); err != nil {
		t.Fatal(err)
	}
}

// coverSource is the source of the file systems that cover mounts. The test's
// table of mounts calls them FUSE file systems of the test's owner.
const coverSource = "theirs"

// cover mounts a file system that shows only folders of root over home, or
// takes it away again.
func cover(t *testing.T, home string) {
	t.Helper()
	if unix.Unmount(home, unix.MNT_DETACH) == nil {
		return
	}
	if err := unix.Mount(coverSource, home, "tmpfs", 0, "mode=755"); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(home+"/u/kept", 0o755); err != nil {
		t.Fatal(err)
	}
}

// tryMoves runs check with move at each choice of up to most moments: before
// it, or after one of its looks. owner is the user who runs what covers
// something. hostMoves is the same for the host check.
func tryMoves(t *testing.T, move func(), most, owner int, check func() error) {
	t.Helper()
	moment, moments := 0, []int(nil)
	look := func() {
		for _, at := range moments {
			if at == moment {
				move()
			}
		}
		moment++
	}
	realStatx, realLstat, realTable := statx, lstat, readTableFile
	defer func() { statx, lstat, readTableFile = realStatx, realLstat, realTable }()
	statx = func(at int, path string, flags int, mask int, stat *unix.Statx_t) error {
		look() // between the open and the questions about what it found
		defer look()
		return realStatx(at, path, flags, mask, stat)
	}
	lstat = func(path string) (fs.FileInfo, error) {
		defer look()
		return realLstat(path)
	}
	readTableFile = func() ([]byte, error) {
		defer look()
		content, err := realTable()
		return []byte(strings.ReplaceAll(string(content), " - tmpfs "+coverSource+" rw", fmt.Sprintf(" - fuse.x %s rw,user_id=%d", coverSource, owner))), err
	}
	var try func(first int)
	try = func(first int) {
		moment = 0
		look() // the moment before the check
		err := check()
		looks := moment
		if err == nil {
			t.Errorf("accepted with a move at the moments %v", moments)
		}
		done := 0
		for _, at := range moments {
			if at < looks {
				done++
			}
		}
		if done%2 == 1 {
			move()
		}
		if len(moments) == most {
			return
		}
		for next := first; next < looks; next++ {
			moments = append(moments, next)
			try(next + 1)
			moments = moments[:len(moments)-1]
		}
	}
	try(0)
}

// hostMoves is tryMoves in Python, for hostVerdict's setup. It wants home,
// coverSource, the owner, the path's name and value and whether it is a
// folder, the service's user, the name of the move, and how many at most.
const hostMoves = `
import ctypes, os
home, theirs, user, name, value, folder, uid = %q, %q, %d, %q, %q, "%t" == "true", %d
libc = ctypes.CDLL(None, use_errno=True)
real_open, real_lstat, real_file = os.open, os.lstat, check.get("open", open)

def rename():
    for one, two in (("u", "spare"), ("v", "u"), ("spare", "v")):
        try:
            os.rename(f"{home}/{one}", f"{home}/{two}")
        except FileNotFoundError:
            pass

def cover():
    if libc.umount2(home.encode(), 2) == 0:
        return
    if libc.mount(theirs.encode(), home.encode(), b"tmpfs", 0, b"mode=755") != 0:
        raise OSError(ctypes.get_errno(), "mount")
    os.makedirs(home + "/u/kept", 0o755)

def swap():
    os.rename(home, home + ".other")
    os.rename(os.path.dirname(home) + "/open", home)
    os.rename(home + ".other", os.path.dirname(home) + "/open")

move, most, moment, moments = %s, %d, 0, []
def look():
    global moment
    if moment in moments:
        move()
    moment += 1

class Table:
    def __enter__(self):
        return self
    def __exit__(self, *_):
        pass
    def read(self, size=-1):
        with real_file(check["MOUNT_TABLE"], encoding="utf-8", errors="surrogateescape") as table:
            content = table.read()
        look()
        return content.replace(f" - tmpfs {theirs} rw", f" - fuse.x {theirs} rw,user_id={user}")

def then_look(real):
    def ask(*given, **named):
        try:
            return real(*given, **named)
        finally:
            look()
    return ask

os.open, os.lstat = then_look(real_open), then_look(real_lstat)
check["open"] = lambda name, *given, **named: Table() if name == check["MOUNT_TABLE"] else real_file(name, *given, **named)
trusted = check["TrustedPath"](name, value, folder, check["owners_for"]("ars", uid, uid), uid)
checks, accepted = 0, []
def attempt(first):
    global moment, checks
    moment = 0
    look()
    try:
        check["check"](trusted)
        accepted.append(list(moments))
    except check["Refusal"]:
        pass
    looks, checks = moment, checks + 1
    if sum(at < looks for at in moments) %% 2:
        move()
    if len(moments) == most:
        return
    for at in range(first, looks):
        moments.append(at)
        attempt(at + 1)
        moments.pop()
attempt(0)
if accepted:
    print(f"accepted {len(accepted)} of {checks} times, first with a move at the moments {accepted[0]}")
else:
    print("every check refused")
raise SystemExit
`
