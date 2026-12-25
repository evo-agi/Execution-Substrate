//go:build linux

package pathtrust

import (
	"fmt"
	"io/fs"
	"os"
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
		// covers says that a mount over home comes and goes. Otherwise u and
		// v in home change names.
		covers bool
	}{
		{"the folder that holds the source of a mount has two names", func(m mountTest, home string) string {
			m.mkdir(home + "/u/kept")
			m.bind(home+"/u/kept", m.one)
			return m.one
		}, false},
		{"a folder and a link have two names", func(m mountTest, home string) string {
			m.mkdir(home + "/u/kept")
			if err := os.Symlink(m.own, home+"/v"); err != nil {
				m.t.Fatal(err)
			}
			m.bind(home+"/u/kept", m.one)
			return m.one
		}, false},
		{"the folder that holds the mount that shows the source has two names", func(m mountTest, home string) string {
			m.mkdir(home + "/u/disk")
			m.tmpfs(home + "/u/disk")
			m.mkdir(home + "/u/disk/kept")
			chmod(m.t, home+"/u/disk", 0o755)
			m.bind(home+"/u/disk/kept", m.one)
			return m.one
		}, false},
		{"another file system lies over the source", func(m mountTest, home string) string {
			m.mkdir(home + "/u/kept")
			m.bind(home+"/u/kept", m.one)
			return m.one
		}, true},
		{"another file system lies over the path", func(_ mountTest, home string) string {
			return home
		}, true},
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
			move := "rename"
			if test.covers {
				move = "cover"
			}
			tryMoves(t, func() {
				if test.covers {
					cover(t, home)
				} else {
					rename(t, home)
				}
			}, func() error { return Service("ARS").Check(folder(path)) })
			if got, want := hostVerdict(t, fmt.Sprintf(hostMoves, home, coverSource, nobody, path, os.Geteuid(), move), path, os.Geteuid()), "every check refused"; got != want {
				t.Errorf("the host check: %s", got)
			}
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
	path := home + "/u/kept"
	tryMoves(t, func() { rename(t, home) }, func() error { return Service("ARS").Check(folder(path)) })
	if got, want := hostVerdict(t, setup+fmt.Sprintf(hostMoves, home, coverSource, nobody, path, os.Geteuid(), "rename"), path, os.Geteuid()), "every check refused"; got != want {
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

// coverSource is the source of the file systems that cover mounts. The test's
// table of mounts calls them FUSE file systems of the other user.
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

// tryMoves runs check with move at each choice of up to three moments: before
// it, or after one of its looks. hostMoves is the same for the host check.
func tryMoves(t *testing.T, move func(), check func() error) {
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
		return []byte(strings.ReplaceAll(string(content), " - tmpfs "+coverSource+" rw", fmt.Sprintf(" - fuse.x %s rw,user_id=%d", coverSource, nobody))), err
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
		if len(moments) == 3 {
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
// coverSource, the user, the path, the service's user and the name of the move.
const hostMoves = `
import ctypes, os
home, theirs, user, value, uid = %q, %q, %d, %q, %d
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

move, moment, moments = %s, 0, []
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
trusted = check["TrustedPath"]("storage.root_dir", value, True, check["owners_for"]("ars", uid, uid), uid)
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
    if len(moments) == 3:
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
