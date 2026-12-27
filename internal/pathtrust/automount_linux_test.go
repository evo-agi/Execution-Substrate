//go:build linux

package pathtrust

import (
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"execution-substrate/internal/mountinfo"
)

// An automount mounts its file system when someone goes into its folder. The
// check goes in as the service will, so its first verdict is already about
// that file system. The kernel has an automount of its own: debugfs mounts
// tracefs on its folder "tracing". The test changes nothing in either.
func TestCheckFindsWhatAnAutomountMounts(t *testing.T) {
	if !withOwnMounts(t) {
		return
	}
	m := newMountTest(t)
	if err := syscall.Mount("none", m.one, "debugfs", 0, ""); err != nil {
		t.Skipf("this kernel has no debugfs to try: %v", err)
	}
	defer syscall.Unmount(m.one, syscall.MNT_DETACH)
	auto := m.one + "/tracing"
	mounted := func() bool {
		table, err := readMountTable()
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(table, func(mount mountinfo.Record) bool { return mount.MountPoint == auto })
	}
	leave := func() {
		if err := syscall.Unmount(auto, syscall.MNT_DETACH); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.ReadDir(auto); err != nil || !mounted() {
		t.Skipf("this kernel does not mount tracefs in debugfs: %v", err)
	}
	leave()

	// To the check, tracefs can be a file system that another user runs.
	const ours, theirs = " - tracefs tracefs rw", " - fuse.x tracefs rw,user_id=65534"
	real := readTableFile
	defer func() { readTableFile = real }()
	setup := fmt.Sprintf(`
import io
real = open
def said(name, *given, **named):
    if name != check["MOUNT_TABLE"]:
        return real(name, *given, **named)
    with real(name, *given, **named) as table:
        return io.StringIO(table.read().replace(%q, %q))
check["open"] = said
`, ours, theirs)
	for _, path := range []string{auto, auto + "/instances"} {
		for _, runs := range []struct{ who, want, setup string }{
			{who: "root"},
			{"another user", auto + ", on the way to {path}, is a FUSE file system that user 65534 runs: that user decides what it shows, so name storage.root_dir on another file system", setup},
		} {
			t.Run(strings.TrimPrefix(path, m.one)+", which "+runs.who+" runs", func(t *testing.T) {
				readTableFile = func() ([]byte, error) {
					content, err := real()
					if runs.setup != "" {
						content = []byte(strings.ReplaceAll(string(content), ours, theirs))
					}
					return content, err
				}
				for who, ask := range map[string]func() string{
					"storage.root_dir":                           func() string { return verdict(Service("ARS").Check(folder(path))) },
					"storage.root_dir " + path + " on this host": func() string { return hostVerdict(t, runs.setup, path, os.Geteuid()) },
				} {
					if mounted() {
						t.Fatal("the file system is mounted before the check")
					}
					if got, want := ask(), strings.ReplaceAll(runs.want, "{path}", who); got != want {
						t.Errorf("%s: got  %s\nwant %s", who, got, want)
					}
					if !mounted() {
						t.Fatal("the check did not go in")
					}
					leave()
				}
			})
		}
	}
}

// The same without a real automount, and so without root: to go into a folder
// leads to another one, which its group can write.
func TestCheckJudgesTheFolderThatItWentInto(t *testing.T) {
	l := newLayout(t)
	inside := l.folder + "/inside"
	if err := os.Mkdir(inside, 0o755); err != nil {
		t.Fatal(err)
	}
	chmod(t, inside, 0o775)
	real := openFile
	defer func() { openFile = real }()
	for _, test := range []struct{ name, auto, want, host string }{
		{"above the path", l.folder,
			", above storage.root_dir, has mode 0775: its group and others must not write it",
			", above storage.root_dir {path} on this host, has mode 0775: remove its group and other write permission, or move storage.root_dir"},
		{"the path itself", l.state,
			" has mode 0775: remove its group and other write permission (chmod go-w)",
			" on this host has mode 0775: remove its group and other write permission (chmod go-w)"},
	} {
		t.Run(test.name, func(t *testing.T) {
			called := test.auto
			if called == l.state {
				called = "storage.root_dir " + called
			}
			openFile = func(name string, flags int) (*os.File, error) {
				if name == test.auto && flags&unix.O_DIRECTORY != 0 {
					name = inside
				}
				return real(name, flags)
			}
			if got, want := verdict(Service("ARS").Check(folder(l.state))), called+test.want; got != want {
				t.Errorf("the service: got  %s\nwant %s", got, want)
			}
			setup := fmt.Sprintf(`
import os
auto, inside, real = %q, %q, os.open
def go_in(name, flags, *given, **named):
    return real(inside if name == auto and flags & os.O_DIRECTORY else name, flags, *given, **named)
os.open = go_in
`, test.auto, inside)
			if got, want := hostVerdict(t, setup, l.state, os.Geteuid()), called+strings.ReplaceAll(test.host, "{path}", l.state); got != want {
				t.Errorf("the host check: got  %s\nwant %s", got, want)
			}
		})
	}
}

// A mount that comes after the look at its mount point shows a root folder
// there that the check has not seen. Here that folder breaks the rule.
func TestCheckRefusesAMountThatComesDuringTheCheck(t *testing.T) {
	if !withOwnMounts(t) {
		return
	}
	place := newMountTest(t).own + "/kept"
	path := place + "/below"
	came := false
	come := func(next string) { // before the first look below place
		if next != path || came {
			return
		}
		came = true
		if err := unix.Mount("tmpfs", place, "tmpfs", 0, "mode=777"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	real := openFile
	defer func() { openFile = real }()
	openFile = func(name string, flags int) (*os.File, error) {
		come(name)
		return real(name, flags)
	}
	setup := fmt.Sprintf(`
import ctypes, os
place, below, real, came = %q, %q, os.open, []
def come(name, *given, **named):
    if name == below and not came:
        came.append(True)
        if ctypes.CDLL(None).mount(b"tmpfs", place.encode(), b"tmpfs", 0, b"mode=777") != 0:
            raise SystemExit("cannot mount")
        os.mkdir(below, 0o755)
    return real(name, *given, **named)
os.open = come
`, place, path)
	for _, test := range []struct {
		name            string
		ask             func(setup string) string
		first, nextTime string
	}{
		{"the service", func(string) string { return verdict(Service("ARS").Check(folder(path))) },
			place + ", on the way to storage.root_dir, was mounted during the check: start ARS again",
			place + ", above storage.root_dir, has mode 0777: its group and others must not write it"},
		{"the host check", func(setup string) string { return hostVerdict(t, setup, path, os.Geteuid()) },
			place + ", on the way to storage.root_dir " + path + " on this host, was mounted during the check: start the service again",
			place + ", above storage.root_dir " + path + " on this host, has mode 0777: remove its group and other write permission, or move storage.root_dir"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := test.ask(setup); got != test.first {
				t.Errorf("got  %s\nwant %s", got, test.first)
			}
			if got := test.ask(""); got != test.nextTime {
				t.Errorf("the next time: got  %s\nwant %s", got, test.nextTime)
			}
			if err := unix.Unmount(place, unix.MNT_DETACH); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// The same without a real mount, and so without root: the table has the mount
// on the folder above the one where the check first saw it.
func TestCheckNeedsToSeeAMountWhereItBegins(t *testing.T) {
	l := newLayout(t)
	setup := withSaidMounts(t, saidMount{holds: l.state, point: l.folder, facts: "ext4 disk rw"})
	if got, want := verdict(Service("ARS").Check(folder(l.state))), l.folder+", on the way to storage.root_dir, was mounted during the check: start ARS again"; got != want {
		t.Errorf("the service: got  %s\nwant %s", got, want)
	}
	if got, want := hostVerdict(t, setup, l.state, os.Geteuid()), l.folder+", on the way to storage.root_dir "+l.state+" on this host, was mounted during the check: start the service again"; got != want {
		t.Errorf("the host check: got  %s\nwant %s", got, want)
	}
}

// A folder that the check cannot go into is not one that ARS will make, and
// not one that it can judge: an automount may have failed there.
func TestCheckNeedsToGoIntoAFolder(t *testing.T) {
	state := newLayout(t).state
	real := openFile
	defer func() { openFile = real }()
	openFile = func(name string, flags int) (*os.File, error) {
		if name == state && flags&unix.O_DIRECTORY != 0 {
			return nil, &fs.PathError{Op: "open", Path: name, Err: syscall.ENOENT}
		}
		return real(name, flags)
	}
	if got, want := verdict(Service("ARS").Check(made(state))), "check execution.staging_root_dir: look at "+state+": open "+state+": no such file or directory"; got != want {
		t.Errorf("the service: got  %s\nwant %s", got, want)
	}
	setup := fmt.Sprintf(`
import os
real = os.open
def fails(name, flags, *given, **named):
    if name == %q and flags & os.O_DIRECTORY:
        raise FileNotFoundError(2, "No such file or directory", name)
    return real(name, flags, *given, **named)
os.open = fails
`, state)
	if got, want := hostVerdict(t, setup, state, os.Geteuid()), "cannot check storage.root_dir on this host: cannot look at "+state+": No such file or directory"; got != want {
		t.Errorf("the host check: got  %s\nwant %s", got, want)
	}
}

// A source that the check fails to look at is not one that another mount
// hides, whatever keeps the check from looking.
func TestCheckReportsAHiddenSourceItCannotLookAt(t *testing.T) {
	l := newLayout(t)
	place := l.folder + "/other"
	if err := os.Mkdir(place, 0o755); err != nil {
		t.Fatal(err)
	}
	withSaidMounts(t, saidMount{holds: l.state, point: l.state, shows: place + "/kept", facts: "ext4 disk rw"})
	said := statx
	for _, broken := range []syscall.Errno{syscall.EIO, syscall.ENOENT} {
		statx = func(at int, path string, flags int, mask int, stat *unix.Statx_t) error {
			if seen, _ := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", at)); seen == place {
				return broken
			}
			return said(at, path, flags, mask, stat)
		}
		if got, want := verdict(Service("ARS").Check(folder(l.state))), "check storage.root_dir: look at "+place+": "+broken.Error(); got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	}
}

// Two file systems that share only one of the two numbers of a device are not
// the same one.
func TestASourceIsOfTheSameDevice(t *testing.T) {
	l := newLayout(t)
	here, _, err := look(l.state)
	if err != nil {
		t.Fatal(err)
	}
	mount := mountinfo.Record{ID: 3, Major: 8, Minor: 1, Root: l.state, MountPoint: "/mnt"}
	for _, test := range []struct {
		major, minor uint32
		want         string
	}{{8, 1, l.state}, {9, 1, ""}, {8, 2, ""}} {
		source, missing, err := sourceOf(mount, here, []mountinfo.Record{{ID: 2, Major: test.major, Minor: test.minor, Root: "/", MountPoint: "/"}})
		if source != test.want || len(missing) != 0 || err != nil {
			t.Errorf("device %d:%d: %q, %v, %v, want %q", test.major, test.minor, source, missing, err, test.want)
		}
	}
}
