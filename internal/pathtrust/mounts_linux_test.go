//go:build linux

package pathtrust

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"execution-substrate/internal/mountinfo"
	"execution-substrate/internal/testutil"
)

// mountTest is a set of folders, all of root and mode 0755 but shared (0775),
// in a mount namespace of the test's own:
//
//	<top>/shared/kept/{secret,below/secret}
//	<top>/own/kept/{secret,below/secret}
//	<top>/at/{one,two}, empty, and the empty file <top>/at/file
type mountTest struct {
	t                *testing.T
	top, shared, own string
	one, two, file   string
}

// withOwnMounts reports whether the calling test may go on in this process:
// as root and in a mount namespace of its own, so that no mount it makes
// outlives it or shows elsewhere. Otherwise the same test runs again so.
func withOwnMounts(t *testing.T) bool {
	t.Helper()
	if !testutil.ContinueAsRoot(t) {
		return false
	}
	const inside = "PATHTRUST_TEST_OWN_MOUNTS"
	if os.Getenv(inside) != "" {
		return true
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	again := exec.Command(self, "-test.run", "^"+t.Name()+"$", "-test.v", "-test.count=1")
	again.Dir = t.TempDir()
	again.Env = append(os.Environ(), inside+"=yes")
	again.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS}
	output, err := again.CombinedOutput()
	t.Logf("the same test with its own mounts:\n%s", output)
	if err != nil {
		t.Fatalf("the test failed with its own mounts: %v", err)
	}
	if !strings.Contains(string(output), "--- PASS: "+t.Name()) {
		t.Fatal("the test did not run with its own mounts")
	}
	return false
}

func newMountTest(t *testing.T) mountTest {
	t.Helper()
	top, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := mountTest{t: t, top: top, shared: top + "/shared", own: top + "/own", one: top + "/at/one", two: top + "/at/two", file: top + "/at/file"}
	for _, folder := range []string{m.shared + "/kept/below", m.own + "/kept/below", m.one, m.two} {
		if err := os.MkdirAll(folder, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{m.shared + "/kept/secret", m.shared + "/kept/below/secret", m.own + "/kept/secret", m.own + "/kept/below/secret", m.file} {
		if err := os.WriteFile(name, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	chmod(t, m.shared, 0o775)
	return m
}

func (m mountTest) mount(source, target, kind string, flags uintptr, options ...string) {
	m.t.Helper()
	if err := syscall.Mount(source, target, kind, flags, strings.Join(options, ",")); err != nil {
		m.t.Fatalf("mount %s on %s: %v", source, target, err)
	}
	m.t.Cleanup(func() {
		if err := syscall.Unmount(target, syscall.MNT_DETACH); err != nil {
			m.t.Errorf("unmount %s: %v", target, err)
		}
	})
}

func (m mountTest) bind(source, target string) {
	m.t.Helper()
	m.mount(source, target, "", syscall.MS_BIND)
}

// tmpfs mounts an empty file system whose root folder only root can write.
func (m mountTest) tmpfs(target string) {
	m.t.Helper()
	m.mount("tmpfs", target, "tmpfs", 0, "mode=755")
}

func (m mountTest) mkdir(path string) {
	m.t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		m.t.Fatal(err)
	}
}

// The folders above the source of a bind mount are held to the rule, in the
// services and in the launchers' host check. The test's user is root, which
// changes nothing here: the rule is about who else can write.
func TestCheckFollowsABindMountToItsSource(t *testing.T) {
	if !withOwnMounts(t) {
		return
	}
	const unseen = "the mount table shows no source, which is accepted"
	const odd = "/a b\\c\td\ne"
	const noPlace = "is a folder that other users can write, and its sticky bit does not protect the place of a source that another mount hides: name storage.root_dir elsewhere"
	for _, test := range []struct {
		name    string
		arrange func(m mountTest) Path
		// want is what a service says, and host what the host check says
		// before its hint; both empty when they accept the path. {path} is
		// the path itself.
		want, host string
	}{
		{"a folder mounted from a folder that only root can write", func(m mountTest) Path {
			m.bind(m.own+"/kept", m.one)
			return folder(m.one)
		}, "", ""},
		{"a file mounted from a folder that only root can write", func(m mountTest) Path {
			m.bind(m.own+"/kept/secret", m.file)
			return file(m.file)
		}, "", ""},
		{"a folder mounted from below a folder that its group can write", func(m mountTest) Path {
			m.bind(m.shared+"/kept", m.one)
			return folder(m.one)
		}, "{shared}, above {shared}/kept, which storage.root_dir is mounted from, has mode 0775: its group and others must not write it",
			"{shared}, above {shared}/kept, which storage.root_dir {path} is mounted from on this host, has mode 0775: remove its group and other write permission, or move storage.root_dir"},
		{"a file mounted from below a folder that its group can write", func(m mountTest) Path {
			m.bind(m.shared+"/kept/secret", m.file)
			return file(m.file)
		}, "{shared}, above {shared}/kept/secret, which tls.key_file is mounted from, has mode 0775: its group and others must not write it",
			"{shared}, above {shared}/kept/secret, which tls.key_file {path} is mounted from on this host, has mode 0775: remove its group and other write permission, or move tls.key_file"},
		{"a file two folders below a mount", func(m mountTest) Path {
			m.bind(m.shared+"/kept", m.one)
			return file(m.one + "/below/secret")
		}, "{shared}, above {shared}/kept, which tls.key_file is mounted from, has mode 0775: its group and others must not write it",
			"{shared}, above {shared}/kept, which tls.key_file {path} is mounted from on this host, has mode 0775: remove its group and other write permission, or move tls.key_file"},
		{"a file two folders below a mount from a folder that only root can write", func(m mountTest) Path {
			m.bind(m.own+"/kept", m.one)
			return file(m.one + "/below/secret")
		}, "", ""},
		{"a source below a folder of another user", func(m mountTest) Path {
			if err := os.Chown(m.own, nobody, nobody); err != nil {
				m.t.Fatal(err)
			}
			m.bind(m.own+"/kept", m.one)
			return folder(m.one)
		}, "{own}, above {own}/kept, which storage.root_dir is mounted from, belongs to user 65534: every folder above it must belong to root or to ARS's user 0",
			"{own}, above {own}/kept, which storage.root_dir {path} is mounted from on this host, belongs to user 65534: give it to root"},
		{"a source below a folder with the sticky bit", func(m mountTest) Path {
			chmod(m.t, m.shared, 0o777|os.ModeSticky)
			m.bind(m.shared+"/kept", m.one)
			return folder(m.one)
		}, "", ""},
		{"a source in a file system mounted elsewhere", func(m mountTest) Path {
			m.tmpfs(m.two)
			m.mkdir(m.two + "/shared/kept")
			chmod(m.t, m.two+"/shared", 0o757)
			m.bind(m.two+"/shared/kept", m.one)
			return folder(m.one)
		}, "{two}/shared, above {two}/shared/kept, which storage.root_dir is mounted from, has mode 0757: its group and others must not write it",
			"{two}/shared, above {two}/shared/kept, which storage.root_dir {path} is mounted from on this host, has mode 0757: remove its group and other write permission, or move storage.root_dir"},
		{"a source that lies in a bind mount itself", func(m mountTest) Path {
			// two shows shared/kept, and holds the file system that one's
			// source lies in.
			m.bind(m.shared+"/kept", m.two)
			m.tmpfs(m.two + "/below")
			m.mkdir(m.two + "/below/kept")
			m.bind(m.two+"/below/kept", m.one)
			return folder(m.one)
		}, "{shared}, above {shared}/kept, which storage.root_dir is mounted from, has mode 0775: its group and others must not write it",
			"{shared}, above {shared}/kept, which storage.root_dir {path} is mounted from on this host, has mode 0775: remove its group and other write permission, or move storage.root_dir"},
		{"a mount whose source several mounts show", func(m mountTest) Path {
			// The one that shows the least comes last in the table.
			m.bind(m.shared+"/kept/below", m.one)
			m.bind(m.shared+"/kept", m.two)
			return folder(m.one)
		}, "{shared}, above {shared}/kept/below, which storage.root_dir is mounted from, has mode 0775: its group and others must not write it",
			"{shared}, above {shared}/kept/below, which storage.root_dir {path} is mounted from on this host, has mode 0775: remove its group and other write permission, or move storage.root_dir"},
		{"a mount whose source later mounts show better", func(m mountTest) Path {
			m.tmpfs(m.own)
			m.mkdir(m.own + "/x/below")
			chmod(m.t, m.own+"/x", 0o775)
			m.bind(m.own+"/x/below", m.one)
			m.bind(m.own+"/x", m.two)
			m.mkdir(m.top + "/at/last")
			m.bind(m.own, m.top+"/at/last")
			m.tmpfs(m.own)
			return folder(m.one)
		}, "{last}/x, above {last}/x/below, which storage.root_dir is mounted from, has mode 0775: its group and others must not write it",
			"{last}/x, above {last}/x/below, which storage.root_dir {path} is mounted from on this host, has mode 0775: remove its group and other write permission, or move storage.root_dir"},
		{"a missing folder that the service makes below a mount", func(m mountTest) Path {
			m.bind(m.shared+"/kept", m.one)
			return made(m.one + "/new")
		}, "{shared}, above {shared}/kept, which execution.staging_root_dir is mounted from, has mode 0775: its group and others must not write it", "-"},
		{"a folder mounted on itself", func(m mountTest) Path {
			m.bind(m.own+"/kept", m.own+"/kept")
			return folder(m.own + "/kept")
		}, "", ""},
		{"a source with characters that the table escapes", func(m mountTest) Path {
			m.mkdir(m.shared + odd)
			m.bind(m.shared+odd, m.one)
			return folder(m.one)
		}, "{shared}, above {shared}" + odd + ", which storage.root_dir is mounted from, has mode 0775: its group and others must not write it",
			"{shared}, above {shared}" + odd + ", which storage.root_dir {path} is mounted from on this host, has mode 0775: remove its group and other write permission, or move storage.root_dir"},
		{"a whole file system, which comes from its device", func(m mountTest) Path {
			m.tmpfs(m.shared + "/kept")
			chmod(m.t, m.shared+"/kept", 0o755)
			m.bind(m.shared+"/kept", m.one)
			return folder(m.one)
		}, "", ""},
		{"mounts that lie on the way to each other's sources", func(m mountTest) Path {
			first, second := m.shared+"/kept", m.own+"/kept"
			m.tmpfs(first)
			m.mkdir(first + "/x/there")
			m.tmpfs(second)
			m.mkdir(second + "/y/there")
			chmod(m.t, first, 0o755)
			chmod(m.t, second, 0o755)
			m.bind(first+"/x", m.one)
			m.bind(second+"/y", m.two)
			m.bind(first, m.two+"/there")
			m.bind(second, m.one+"/there")
			m.tmpfs(m.shared)
			m.tmpfs(m.own)
			return folder(m.one)
		}, "", ""},
		{"mounts that lie on the way to each other's hidden sources", func(m mountTest) Path {
			first, second := m.shared+"/kept", m.own+"/kept"
			m.tmpfs(first)
			m.mkdir(first + "/x/there")
			m.tmpfs(second)
			m.mkdir(second + "/y/there")
			chmod(m.t, first, 0o755)
			chmod(m.t, second, 0o755)
			m.bind(first+"/x", m.one)
			m.bind(second+"/y", m.two)
			m.bind(first, m.two+"/there")
			m.bind(second, m.one+"/there")
			m.tmpfs(m.two + "/there/x")
			m.tmpfs(m.one + "/there/y")
			m.tmpfs(m.shared)
			m.tmpfs(m.own)
			return folder(m.one)
		}, "", ""},
		{unseen + ": a mount of a folder whose name only starts alike", func(m mountTest) Path {
			m.mkdir(m.top + "/shar/ed/kept")
			m.bind(m.shared+"/kept", m.one)
			m.bind(m.top+"/shar", m.two)
			m.bind(m.shared+"/kept", m.two+"/ed/kept")
			chmod(m.t, m.two+"/ed", 0o775)
			m.tmpfs(m.shared)
			return folder(m.one)
		}, "", ""},
		{unseen + ": a mount of another device", func(m mountTest) Path {
			m.tmpfs(m.own)
			m.mkdir(m.own + "/x")
			m.tmpfs(m.two)
			m.mkdir(m.two + "/x")
			chmod(m.t, m.two, 0o775)
			m.bind(m.own+"/x", m.one)
			m.bind(m.own+"/x", m.two+"/x")
			m.tmpfs(m.own)
			return folder(m.one)
		}, "", ""},
		{unseen + ": another mount hides it", func(m mountTest) Path {
			m.bind(m.shared+"/kept", m.one)
			m.tmpfs(m.shared)
			return folder(m.one)
		}, "", ""},
		{unseen + ": something else has its name", func(m mountTest) Path {
			m.bind(m.shared+"/kept", m.one)
			m.tmpfs(m.shared)
			m.mkdir(m.shared + "/kept")
			return folder(m.one)
		}, "", ""},
		{unseen + ": something else has its name in a folder with the sticky bit", func(m mountTest) Path {
			m.bind(m.shared+"/kept", m.one)
			m.tmpfs(m.shared)
			m.mkdir(m.shared + "/kept")
			chmod(m.t, m.shared, 0o777|os.ModeSticky)
			return folder(m.one)
		}, "", ""},
		{"a hidden source whose name another user has in a folder with the sticky bit", func(m mountTest) Path {
			m.bind(m.shared+"/kept", m.one)
			m.tmpfs(m.shared)
			m.mkdir(m.shared + "/kept")
			chmod(m.t, m.shared, 0o777|os.ModeSticky)
			if err := os.Chown(m.shared+"/kept", nobody, nobody); err != nil {
				m.t.Fatal(err)
			}
			return folder(m.one)
		}, "{shared}, above {shared}/kept, which storage.root_dir is mounted from, " + noPlace, "{shared}, above {shared}/kept, which storage.root_dir {path} is mounted from on this host, " + noPlace},
		{"a hidden source whose name nothing has in a folder with the sticky bit", func(m mountTest) Path {
			m.bind(m.shared+"/kept", m.one)
			m.mount("tmpfs", m.shared, "tmpfs", 0) // The root folder is like /tmp.
			return folder(m.one)
		}, "{shared}, above {shared}/kept, which storage.root_dir is mounted from, " + noPlace, "{shared}, above {shared}/kept, which storage.root_dir {path} is mounted from on this host, " + noPlace},
		{"a hidden source whose name a link has", func(m mountTest) Path {
			m.bind(m.shared+"/kept", m.one)
			m.tmpfs(m.shared)
			symlink(m.t, m.own+"/kept", m.shared+"/kept")
			return folder(m.one)
		}, "{shared}/kept, which storage.root_dir is mounted from, is hidden by another mount, and a link has its name there: name storage.root_dir by a path with no link",
			"{shared}/kept, which storage.root_dir {path} is mounted from on this host, is hidden by another mount, and a link has its name there: name storage.root_dir by a path with no link in it"},
		{"a source that a folder hides that its group can write", func(m mountTest) Path {
			m.bind(m.own+"/kept", m.one)
			m.bind(m.shared, m.own)
			return folder(m.one)
		}, "{own}, above {own}/kept, which storage.root_dir is mounted from, has mode 0775: its group and others must not write it",
			"{own}, above {own}/kept, which storage.root_dir {path} is mounted from on this host, has mode 0775: remove its group and other write permission, or move storage.root_dir"},
		{"a source that a folder of another user hides", func(m mountTest) Path {
			m.bind(m.shared+"/kept", m.one)
			m.tmpfs(m.shared)
			if err := os.Chown(m.shared, nobody, nobody); err != nil {
				m.t.Fatal(err)
			}
			return folder(m.one)
		}, "{shared}, above {shared}/kept, which storage.root_dir is mounted from, belongs to user 65534: every folder above it must belong to root or to ARS's user 0",
			"{shared}, above {shared}/kept, which storage.root_dir {path} is mounted from on this host, belongs to user 65534: give it to root"},
		{"a mount of a folder below its own place, which hides its source", func(m mountTest) Path {
			m.bind(m.own+"/kept/below", m.own+"/kept")
			return folder(m.own + "/kept")
		}, "{own}/kept/below, which storage.root_dir is mounted from, is hidden by the mount on {own}/kept, which shows {root}/own/kept/below of its file system: unmount one of them",
			"{own}/kept/below, which storage.root_dir {path} is mounted from on this host, is hidden by the mount on {own}/kept, which shows {root}/own/kept/below of its file system: unmount one of them"},
		{"a source that a mount of another folder hides", func(m mountTest) Path {
			m.bind(m.own+"/kept", m.one)
			m.bind(m.two, m.own)
			return folder(m.one)
		}, "{own}/kept, which storage.root_dir is mounted from, is hidden by the mount on {own}, which shows {root}/at/two of its file system: unmount one of them",
			"{own}/kept, which storage.root_dir {path} is mounted from on this host, is hidden by the mount on {own}, which shows {root}/at/two of its file system: unmount one of them"},
		{"a mount that hides the source of the mount it comes from", func(m mountTest) Path {
			m.bind(m.own+"/kept", m.two)
			m.bind(m.two+"/below", m.own) // This one's source shows through the first.
			return folder(m.own)
		}, "{own}/kept, which storage.root_dir is mounted from, is hidden by the mount on {own}, which shows {root}/own/kept/below of its file system: unmount one of them",
			"{own}/kept, which storage.root_dir {path} is mounted from on this host, is hidden by the mount on {own}, which shows {root}/own/kept/below of its file system: unmount one of them"},
		{"a hidden source, where a file has the name of a folder above it", func(m mountTest) Path {
			m.bind(m.shared+"/kept/below", m.one)
			m.tmpfs(m.shared)
			if err := os.WriteFile(m.shared+"/kept", nil, 0o600); err != nil {
				m.t.Fatal(err)
			}
			return folder(m.one)
		}, "{shared}/kept, above {shared}/kept/below, which storage.root_dir is mounted from, is not a folder",
			"{shared}/kept, above {shared}/kept/below, which storage.root_dir {path} is mounted from on this host, is not a folder: name storage.root_dir by a path of folders only"},
		{"a source that another mount hides below a folder that its group can write", func(m mountTest) Path {
			m.bind(m.shared+"/kept", m.one)
			m.tmpfs(m.shared + "/kept")
			return folder(m.one)
		}, "{shared}, above {shared}/kept, which storage.root_dir is mounted from, has mode 0775: its group and others must not write it",
			"{shared}, above {shared}/kept, which storage.root_dir {path} is mounted from on this host, has mode 0775: remove its group and other write permission, or move storage.root_dir"},
		{"a hidden source that lies in a bind mount itself", func(m mountTest) Path {
			m.bind(m.shared+"/kept", m.two)
			m.tmpfs(m.two + "/below")
			m.mkdir(m.two + "/below/kept")
			chmod(m.t, m.two+"/below", 0o755)
			m.bind(m.two+"/below/kept", m.one)
			m.tmpfs(m.two + "/below/kept")
			return folder(m.one)
		}, "{shared}, above {shared}/kept, which storage.root_dir is mounted from, has mode 0775: its group and others must not write it",
			"{shared}, above {shared}/kept, which storage.root_dir {path} is mounted from on this host, has mode 0775: remove its group and other write permission, or move storage.root_dir"},
		{"a mount in a folder with the sticky bit", func(m mountTest) Path {
			chmod(m.t, m.shared, 0o777|os.ModeSticky)
			m.tmpfs(m.shared + "/kept")
			m.mkdir(m.shared + "/kept/below")
			chmod(m.t, m.shared+"/kept", 0o755)
			return folder(m.shared + "/kept/below")
		}, "{shared}, above storage.root_dir, is a folder that other users can write, and its sticky bit does not protect {shared}/kept, which is mounted in it: name storage.root_dir elsewhere",
			"{shared}, above storage.root_dir {path} on this host, is a folder that other users can write, and its sticky bit does not protect {shared}/kept, which is mounted in it: name storage.root_dir elsewhere"},
		{"a mount over another one that shows a folder", func(m mountTest) Path {
			m.bind(m.shared+"/kept", m.one)
			m.bind(m.own+"/kept", m.one)
			return folder(m.one)
		}, "{path}, on the way to storage.root_dir, holds two mounts, one over the other, and the lower one shows {shown} of its file system: unmount one of them",
			"{path}, on the way to storage.root_dir {path} on this host, holds two mounts, one over the other, and the lower one shows {shown} of its file system: unmount one of them"},
		{"a mount over a whole file system", func(m mountTest) Path {
			m.tmpfs(m.one)
			m.bind(m.own+"/kept", m.one)
			return folder(m.one)
		}, "", ""},
		{"a source that was removed", func(m mountTest) Path {
			m.mkdir(m.own + "/gone")
			m.bind(m.own+"/gone", m.one)
			if err := os.Remove(m.own + "/gone"); err != nil {
				m.t.Fatal(err)
			}
			return folder(m.one)
		}, "check storage.root_dir: /proc/self/mountinfo has no complete record of the mounts on the way to {path}",
			"cannot check storage.root_dir on this host: /proc/self/mountinfo has no complete record of the mounts on the way to {path}"},
		{"a source that a removed folder hides", func(m mountTest) Path {
			m.bind(m.shared+"/kept", m.one)
			m.mkdir(m.own + "/gone")
			m.bind(m.own+"/gone", m.shared)
			if err := os.Remove(m.own + "/gone"); err != nil {
				m.t.Fatal(err)
			}
			return folder(m.one)
		}, "check storage.root_dir: /proc/self/mountinfo has no complete record of the mounts on the way to {shared}/kept",
			"cannot check storage.root_dir on this host: /proc/self/mountinfo has no complete record of the mounts on the way to {shared}/kept"},
	} {
		t.Run(test.name, func(t *testing.T) {
			m := newMountTest(t)
			root := rootOf(t, m.top)
			path := test.arrange(m)
			fill := strings.NewReplacer("{root}", root, "{shared}", m.shared, "{own}", m.own, "{two}", m.two, "{last}", m.top+"/at/last", "{path}", path.Value, "{shown}", shownBelow(t, path.Value)).Replace
			if got, want := fmt.Sprint(Service("ARS").Check(path)), fill(test.want); got != want && (want != "" || got != "<nil>") {
				t.Errorf("the service: got  %s\nwant %s", got, want)
			}
			if strings.HasPrefix(test.want, "{") {
				// CheckAbove looks at the path itself and says the same.
				if _, err := Service("ARS").CheckAbove(path.Name, path.Value); fmt.Sprint(err) != fill(test.want) {
					t.Errorf("CheckAbove: got  %v\nwant %s", err, fill(test.want))
				}
			}
			if test.host == "-" {
				return // The launcher makes the folder before it checks.
			}
			output, code := HostCheck(t, "ars", configOf(t, path), "0", "0")
			if want := fill(test.host); want == "" {
				if output != "" || code != 0 {
					t.Errorf("the host check: exit %d, %s", code, output)
				}
			} else if want = "ARS start refused: " + want + ` (.docs/system_overview/configuration.md, "Paths a service trusts")` + "\n"; output != want || code != 1 {
				t.Errorf("the host check: exit %d\ngot  %swant %s", code, output, want)
			}
		})
	}
}

// shownBelow is the root field of the first of several mounts at place, or "".
func shownBelow(t *testing.T, place string) string {
	t.Helper()
	table, err := readMountTable()
	if err != nil {
		t.Fatal(err)
	}
	var at []string
	for _, record := range table {
		if record.MountPoint == place {
			at = append(at, record.Root)
		}
	}
	if len(at) < 2 {
		return ""
	}
	return at[0]
}

// rootOf is the path of folder in its file system.
func rootOf(t *testing.T, folder string) string {
	t.Helper()
	holder, err := mountID(folder)
	if err != nil {
		t.Fatal(err)
	}
	records, _, err := recordsOf([]uint64{holder}, folder)
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(records[0].Root, strings.TrimPrefix(folder, records[0].MountPoint))
}

// configOf writes an ars.json that names path and nothing else.
func configOf(t *testing.T, path Path) string {
	t.Helper()
	group, field, _ := strings.Cut(path.Name, ".")
	config := filepath.Join(t.TempDir(), "ars.json")
	if err := os.WriteFile(config, []byte(fmt.Sprintf(`{%q: {%q: %q}}`, group, field, path.Value)), 0o600); err != nil {
		t.Fatal(err)
	}
	return config
}

// mountID is the ID of the mount that holds path.
func mountID(path string) (uint64, error) {
	_, id, err := look(path)
	return id, err
}

// withTable changes what a service reads in the table of mounts for the rest
// of the test. change is given the lines, the index of the one for the mount
// that holds place, where that mount is, and how often the table was read.
// hostSetup does the same to the host check (hostVerdict).
func withTable(t *testing.T, place string, change func(lines []string, held int, mount string, read int) []string) (hostSetup, mount string) {
	t.Helper()
	id, err := mountID(place)
	if err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(mountTable)
	if err != nil {
		t.Fatal(err)
	}
	lines, held := strings.Split(string(content), "\n"), -1
	for i, line := range lines {
		if strings.HasPrefix(line, fmt.Sprintf("%d ", id)) {
			held, mount = i, strings.Fields(line)[4]
		}
	}
	if held < 0 {
		t.Fatalf("%s has no mount %d", mountTable, id)
	}
	const most = 5
	var tables []string
	for read := 1; read <= most; read++ {
		tables = append(tables, strings.Join(change(slices.Clone(lines), held, mount, read), "\n"))
	}
	reads, real := 0, readTableFile
	readTableFile = func() ([]byte, error) {
		reads++
		if reads > most {
			t.Fatal("the table of mounts is read again and again")
		}
		return []byte(tables[reads-1]), nil
	}
	t.Cleanup(func() { readTableFile = real })
	quoted, err := json.Marshal(tables)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf(`
import io, json
tables = iter(json.loads(%q))
real = open
check["open"] = lambda name, *given, **named: io.StringIO(next(tables)) if name == check["MOUNT_TABLE"] else real(name, *given, **named)
`, quoted), mount
}

// saidMount is a mount that is only in what the kernel says to a check, so a
// test that needs no real one needs no root.
type saidMount struct {
	// holds is a folder that the mount holds, with all that is in it, and
	// point is where the table has the mount.
	holds, point string
	// shows is the folder that a bind mount shows, or "" for a whole file
	// system.
	shows string
	// facts are the type, the source and the options.
	facts string
	// over is the mount at the same place that this one was mounted on, if
	// there is one. Of that one only shows, facts and over count, and the
	// table lacks it when it has no facts.
	over *saidMount
}

// withSaidMounts adds mounts to what a service is told for the rest of the
// test. One that lies in a folder that an earlier one holds was mounted on
// that one, and one that shows such a folder is of its file system. hostSetup
// does the same to the host check (hostVerdict).
func withSaidMounts(t *testing.T, mounts ...saidMount) (hostSetup string) {
	t.Helper()
	below, err := mountID(filepath.Dir(mounts[0].holds))
	if err != nil {
		t.Fatal(err)
	}
	records, _, err := recordsOf([]uint64{below}, mounts[0].holds)
	if err != nil {
		t.Fatal(err)
	}
	type disk struct {
		id                  uint64
		device, root, point string
	}
	disks := []disk{{below, fmt.Sprintf("%d:%d", records[0].Major, records[0].Minor), records[0].Root, records[0].MountPoint}}
	holder := func(path string) disk {
		for _, one := range slices.Backward(disks) {
			if isAt(one.point, path) {
				return one
			}
		}
		t.Fatalf("no mount holds %s", path)
		return disk{}
	}
	rows, heldBy := "", map[uint64]uint64{}
	for i, mount := range mounts {
		id := uint64(900000001 + 100*i)
		own := disk{id, fmt.Sprintf("0:%d", 900001+i), "/", mount.point}
		parent := holder(mount.point).id
		for at, on := id, &mount; on != nil; at, on = at+1, on.over {
			shown, lower := own, parent
			if on.shows != "" {
				shown = holder(on.shows)
				shown.root = filepath.Join(shown.root, strings.TrimPrefix(on.shows, shown.point))
			}
			if on.over != nil {
				lower = at + 1
			}
			if on.facts != "" {
				rows += fmt.Sprintf("%d %d %s %s %s rw - %s\n", at, lower, shown.device, shown.root, mount.point, on.facts)
			}
			if on == &mount {
				own.device, own.root = shown.device, shown.root
			}
		}
		disks = append(disks, own)
		if err := filepath.WalkDir(mount.holds, func(path string, _ fs.DirEntry, err error) error {
			var stat unix.Stat_t
			if err == nil {
				err = unix.Lstat(path, &stat)
			}
			heldBy[stat.Ino] = id
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	realTable := readTableFile
	t.Cleanup(func() { statx, readTableFile = unix.Statx, realTable })
	statx = func(at int, path string, flags int, mask int, stat *unix.Statx_t) error {
		err := unix.Statx(at, path, flags, mask|unix.STATX_INO, stat)
		if id, said := heldBy[stat.Ino]; err == nil && said {
			stat.Mnt_id = id
		}
		return err
	}
	readTableFile = func() ([]byte, error) {
		content, err := realTable()
		return append(content, rows...), err
	}
	quoted, err := json.Marshal(heldBy)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf(`
import io, json, os
held_by, rows, unchanged = json.loads(%q), %q, open
def said(name, *given, **named):
    if name == check["MOUNT_TABLE"]:
        with unchanged(name, *given, **named) as table:
            return io.StringIO(table.read() + rows)
    if name.startswith("/proc/self/fdinfo/"):
        held = held_by.get(str(os.fstat(int(os.path.basename(name))).st_ino))
        if held:
            return io.StringIO(f"mnt_id:\t{held}\n")
    return unchanged(name, *given, **named)
check["open"] = said
`, quoted, rows)
}

// hostVerdict is what the host check says about a folder that a service with
// this process's user trusts: "" when it accepts it. It asks the script's own
// functions, because the config file would lie on the same file system and is
// judged first. setup is Python that changes check, the script's globals.
func hostVerdict(t *testing.T, setup, folder string, launcher int) string {
	t.Helper()
	ask := fmt.Sprintf(`import runpy
check = runpy.run_path(%q)["check"].__globals__
%s
path = check["TrustedPath"]("storage.root_dir", %q, True, check["owners_for"]("ars", %d, %d), %d)
try:
    check["check"](path)
except check["Refusal"] as refusal:
    print(refusal)
`, testutil.Path("scripts/internal/service_paths_host_check.py"), setup, folder, os.Geteuid(), launcher, os.Geteuid())
	command := exec.Command("python3", "-I", "-c", ask)
	command.Dir = t.TempDir()
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, output)
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(output), "\n"), ` (.docs/system_overview/configuration.md, "Paths a service trusts")`)
}

func verdict(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// A FUSE file system shows what the user who runs it wants, so that user
// must be root or the service's own. The test changes what the table of
// mounts says about the file system it runs on, so it needs no FUSE.
func TestCheckRefusesAFileSystemThatAnotherUserRuns(t *testing.T) {
	me, other := os.Geteuid(), os.Geteuid()+1
	for _, test := range []struct {
		name, kind, options string
		// launcher is the user who starts the service, when it is not the
		// service's own.
		launcher int
		// want is "", "refused" or "unknown".
		want string
	}{
		{"root's", "fuse.sshfs", "rw,user_id=0,group_id=0,allow_other", me, ""},
		{"the service's own user's", "fuse.sshfs", fmt.Sprintf("rw,user_id=%d,group_id=0", me), me, ""},
		{"another user's", "fuse.sshfs", fmt.Sprintf("rw,user_id=%d,group_id=0,allow_other", other), me, "refused"},
		{"another user's, with the option first", "fuse", fmt.Sprintf("user_id=%d,rw", other), me, "refused"},
		{"another user's, with the option last", "fuseblk", fmt.Sprintf("rw,user_id=%d", other), me, "refused"},
		{"the user's who starts the service", "fuse", fmt.Sprintf("rw,user_id=%d", other), other, "refused"},
		{"a user it does not name", "fuse", "rw,group_id=0,max_user_id=0", me, "unknown"},
		{"a type that only starts alike", "fusectl", fmt.Sprintf("rw,user_id=%d", other), me, ""},
		{"a type that only ends alike", "notfuse", fmt.Sprintf("rw,user_id=%d", other), me, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			state := newLayout(t).state
			setup, mount := withTable(t, state, func(lines []string, held int, _ string, _ int) []string {
				before, _, _ := strings.Cut(lines[held], " - ")
				lines[held] = before + " - " + test.kind + " source " + test.options
				// A record that cannot be read hides no other.
				return append([]string{"no record", ""}, lines...)
			})
			refusal := fmt.Sprintf("is a FUSE file system that user %d runs: that user decides what it shows, so name storage.root_dir on another file system", other)
			unknown := "/proc/self/mountinfo does not say which user runs the file system on " + mount
			want := map[string]string{
				"refused": mount + ", on the way to storage.root_dir, " + refusal,
				"unknown": "check storage.root_dir: " + unknown,
			}[test.want]
			host := map[string]string{
				"refused": mount + ", on the way to storage.root_dir " + state + " on this host, " + refusal,
				"unknown": "cannot check storage.root_dir on this host: " + unknown,
			}[test.want]
			if got := verdict(Service("ARS").Check(folder(state))); got != want {
				t.Errorf("the service: got  %s\nwant %s", got, want)
			}
			if got := hostVerdict(t, setup, state, test.launcher); got != host {
				t.Errorf("the host check: got  %s\nwant %s", got, host)
			}
		})
	}
}

// A FUSE file system that hides the source of a bind mount is held to the same
// rule as one on the way to the path. The test mounts tmpfs in its place and
// changes what the table of mounts says about it, so it needs no FUSE.
func TestCheckRefusesAFileSystemThatHidesASource(t *testing.T) {
	if !withOwnMounts(t) {
		return
	}
	const other = 1001
	for _, test := range []struct {
		name string
		// arrange returns the path, and where the file system is mounted that
		// the table calls a FUSE file system of user.
		arrange func(m mountTest) (path, fuse string)
		user    int
		// want is what {fuse} is on the way to, or "" when the path is
		// accepted. {host} is what the host check adds.
		want string
	}{
		{"over the folder above the source", func(m mountTest) (string, string) {
			m.bind(m.shared+"/kept", m.one)
			m.tmpfs(m.shared)
			return m.one, m.shared
		}, other, "{shared}/kept, which storage.root_dir{host} is mounted from"},
		{"over the source itself", func(m mountTest) (string, string) {
			m.bind(m.own+"/kept", m.one)
			m.tmpfs(m.own + "/kept")
			return m.one, m.own + "/kept"
		}, other, "{own}/kept, which storage.root_dir{host} is mounted from"},
		{"with something else by the source's name", func(m mountTest) (string, string) {
			m.bind(m.shared+"/kept", m.one)
			m.tmpfs(m.shared)
			m.mkdir(m.shared + "/kept")
			return m.one, m.shared
		}, other, "{shared}/kept, which storage.root_dir{host} is mounted from"},
		{"without a folder above the source", func(m mountTest) (string, string) {
			m.bind(m.shared+"/kept/below", m.one)
			m.tmpfs(m.shared)
			return m.one, m.shared
		}, other, "{shared}/kept/below, which storage.root_dir{host} is mounted from"},
		{"inside root's own file system, which hides the source", func(m mountTest) (string, string) {
			m.bind(m.shared+"/kept/below", m.one)
			m.tmpfs(m.shared)
			m.mkdir(m.shared + "/kept")
			m.tmpfs(m.shared + "/kept")
			return m.one, m.shared + "/kept"
		}, other, "{shared}/kept/below, which storage.root_dir{host} is mounted from"},
		{"with root's own file system by the source's name", func(m mountTest) (string, string) {
			m.bind(m.shared+"/kept", m.one)
			m.tmpfs(m.shared)
			m.mkdir(m.shared + "/kept")
			m.tmpfs(m.shared + "/kept")
			return m.one, m.shared
		}, other, "{shared}/kept, which storage.root_dir{host} is mounted from"},
		{"over the source of the source", func(m mountTest) (string, string) {
			m.bind(m.own+"/kept", m.two)
			m.bind(m.two+"/below", m.one)
			m.tmpfs(m.own)
			return m.one, m.own
		}, other, "{own}/kept, which storage.root_dir{host} is mounted from"},
		{"over one of two names of the source, when nothing shows the other", func(m mountTest) (string, string) {
			m.tmpfs(m.own)
			m.mkdir(m.own + "/x")
			m.bind(m.own+"/x", m.one)
			m.bind(m.own, m.two)
			m.tmpfs(m.own)
			m.tmpfs(m.two)
			return m.one, m.two
		}, other, "{two}/x, which storage.root_dir{host} is mounted from"},
		{"over one of two names of the source, when the other shows it", func(m mountTest) (string, string) {
			m.tmpfs(m.own)
			m.mkdir(m.own + "/x")
			m.bind(m.own+"/x", m.one)
			m.bind(m.own, m.two)
			m.tmpfs(m.own)
			return m.one, m.own
		}, other, ""},
		{"of root", func(m mountTest) (string, string) {
			m.bind(m.shared+"/kept", m.one)
			m.tmpfs(m.shared)
			return m.one, m.shared
		}, 0, ""},
		{"and one that hides nothing but lies above the source", func(m mountTest) (string, string) {
			m.tmpfs(m.two)
			m.mkdir(m.two + "/disk")
			m.tmpfs(m.two + "/disk")
			m.mkdir(m.two + "/disk/kept")
			chmod(m.t, m.two, 0o755)
			chmod(m.t, m.two+"/disk", 0o755)
			m.bind(m.two+"/disk/kept", m.one)
			return m.one, m.two
		}, other, "{two}/disk/kept, which storage.root_dir{host} is mounted from"},
	} {
		t.Run(test.name, func(t *testing.T) {
			m := newMountTest(t)
			path, fuse := test.arrange(m)
			setup, mount := withTable(t, fuse, func(lines []string, held int, _ string, _ int) []string {
				before, _, _ := strings.Cut(lines[held], " - ")
				lines[held] = before + " - fuse.sshfs source " + fmt.Sprintf("rw,user_id=%d,group_id=0,allow_other", test.user)
				return lines
			})
			if mount != fuse {
				t.Fatalf("the test changed the record of %s, not of %s", mount, fuse)
			}
			refusal := func(host, end string) string {
				if test.want == "" {
					return ""
				}
				way := strings.NewReplacer("{shared}", m.shared, "{own}", m.own, "{two}", m.two, "{host}", host).Replace(test.want)
				return fmt.Sprintf("%s, on the way to %s%s, is a FUSE file system that user %d runs: that user decides what it shows, so name storage.root_dir on another file system", fuse, way, end, test.user)
			}
			if got, want := verdict(Service("ARS").Check(folder(path))), refusal("", ""); got != want {
				t.Errorf("the service: got  %s\nwant %s", got, want)
			}
			if got, want := hostVerdict(t, setup, path, os.Geteuid()), refusal(" "+path, " on this host"); got != want {
				t.Errorf("the host check: got  %s\nwant %s", got, want)
			}
		})
	}
}

// The table can change while it is read, so it is read up to three times
// until it has each mount on the way. A source that cannot be looked at is an
// error, and not a source that something hides.
func TestCheckNeedsTheWholeTableOfMounts(t *testing.T) {
	var beside string
	without := func(reads int) func([]string, int, string, int) []string {
		return func(lines []string, held int, _ string, read int) []string {
			if read <= reads {
				return slices.Delete(lines, held, held+1)
			}
			return lines
		}
	}
	// The kernel gives the ID of a mount that is gone to a new one. This one
	// lies beside the path and is another user's.
	elsewhere := func(reads int) func([]string, int, string, int) []string {
		return func(lines []string, held int, _ string, read int) []string {
			if read <= reads {
				fields := strings.Fields(lines[held])
				lines[held] = strings.Join(append(fields[:4], beside, "rw", "-", "fuse.x", "x", "rw,user_id=65534"), " ")
			}
			return lines
		}
	}
	tooLong := "/" + strings.Repeat("x", 300)
	for _, test := range []struct {
		name   string
		change func(lines []string, held int, mount string, read int) []string
		// {state} is the path, and {mount} the mount that holds it.
		want, host string
	}{
		{"the third read has it", without(2), "", ""},
		{"no read has it", without(3),
			"check storage.root_dir: /proc/self/mountinfo has no complete record of the mounts on the way to {state}",
			"cannot check storage.root_dir on this host: /proc/self/mountinfo has no complete record of the mounts on the way to {state}"},
		{"the third read has its ID where it is", elsewhere(2), "", ""},
		{"every read has its ID elsewhere", elsewhere(3),
			"check storage.root_dir: /proc/self/mountinfo has no complete record of the mounts on the way to {state}",
			"cannot check storage.root_dir on this host: /proc/self/mountinfo has no complete record of the mounts on the way to {state}"},
		{"what holds the root folder was mounted on itself", func(lines []string, _ int, _ string, _ int) []string {
			for i, line := range lines {
				if fields := strings.Fields(line); len(fields) > 4 && fields[4] == "/" {
					fields[1], fields[2], fields[3] = fields[0], "0:999999", "/some/folder"
					lines[i] = strings.Join(fields, " ")
				}
			}
			return lines
		}, "", ""},
		{"a source that cannot be looked at", func(lines []string, held int, _ string, _ int) []string {
			fields := strings.Fields(lines[held])
			fields[3] = "/a/b"
			lines[held] = strings.Join(fields, " ")
			fields[0], fields[3], fields[4] = "999999999", "/a", tooLong
			return append(lines, strings.Join(fields, " "))
		}, "check storage.root_dir: look at " + tooLong + "/b, which is mounted on {mount}: lstat " + tooLong + "/b: file name too long",
			"cannot check storage.root_dir on this host: [Errno 36] File name too long: '" + tooLong + "/b'"},
	} {
		t.Run(test.name, func(t *testing.T) {
			state := newLayout(t).state
			beside = state[:len(state)-1]
			setup, mount := withTable(t, state, test.change)
			fill := strings.NewReplacer("{state}", state, "{mount}", mount).Replace
			if got, want := verdict(Service("ARS").Check(folder(state))), fill(test.want); got != want {
				t.Errorf("the service: got  %s\nwant %s", got, want)
			}
			if got, want := hostVerdict(t, setup, state, os.Geteuid()), fill(test.host); got != want {
				t.Errorf("the host check: got  %s\nwant %s", got, want)
			}
		})
	}
}

// A read of the table counts alone: records of an earlier one don't add up
// with it.
func TestCheckReadsTheTableAgain(t *testing.T) {
	state := newLayout(t).state
	withSaidMounts(t, saidMount{holds: state, point: state, facts: "tmpfs tmpfs rw"})
	whole, reads := readTableFile, 0
	readTableFile = func() ([]byte, error) {
		content, err := whole()
		if reads++; reads == 1 {
			content = []byte(strings.ReplaceAll(string(content), " "+state+" ", " "+state+"/elsewhere "))
		}
		return content, err
	}
	if err := Service("ARS").Check(folder(state)); err != nil || reads != 2 {
		t.Errorf("%v after %d reads, want nil after 2", err, reads)
	}
}

// A source that is not where the table has it is accepted only when another
// mount hides it, below folders that follow the rule.
func TestCheckGoesDownToAHiddenSource(t *testing.T) {
	const notThere = ", is not there, and no other mount hides it: start "
	const noPlace = "is a folder that other users can write, and its sticky bit does not protect the place of a source that another mount hides: name storage.root_dir elsewhere"
	for _, test := range []struct {
		name string
		// source is where the table has it, below a folder that holds the
		// folder "other", the file "secret", "open/other", where the group
		// can write "open", "sticky/other", where "sticky" is like /tmp, and
		// "links/other", a link.
		// cover is where another mount lies, if one does.
		source, cover string
		// want is what a service says, and host what the host check says;
		// both empty when they accept the path. {source} is what they call
		// the source, and {root} is folder in its file system.
		want, host string
	}{
		{"nothing is there", "none", "", "{source}" + notThere + "ARS again when nobody moves it", "{source}" + notThere + "the service again when nobody moves it"},
		{"the folder that would hold it is missing", "none/kept", "", "{source}" + notThere + "ARS again when nobody moves it", "{source}" + notThere + "the service again when nobody moves it"},
		{"another folder is there", "other", "", "{source}" + notThere + "ARS again when nobody moves it", "{source}" + notThere + "the service again when nobody moves it"},
		{"a file is there", "secret", "", "{source}" + notThere + "ARS again when nobody moves it", "{source}" + notThere + "the service again when nobody moves it"},
		{"another mount hides it", "other", "other", "", ""},
		{"another mount hides the folder that would hold it", "other/kept", "other", "", ""},
		{"another mount hides it below a folder that its group can write", "open/other", "open/other",
			"{folder}/open, above {source}, has mode 0775: its group and others must not write it",
			"{folder}/open, above {source}, has mode 0775: remove its group and other write permission, or move storage.root_dir"},
		{"another mount with a folder that its group can write hides it", "open/other", "open",
			"{folder}/open, above {source}, has mode 0775: its group and others must not write it",
			"{folder}/open, above {source}, has mode 0775: remove its group and other write permission, or move storage.root_dir"},
		{"another mount without a folder above it hides it", "other/none/kept", "other", "", ""},
		{"another mount hides it in a folder with the sticky bit", "sticky/other/kept", "sticky/other",
			"{folder}/sticky, above {source}, is a folder that other users can write, and its sticky bit does not protect {folder}/sticky/other, which is mounted in it: name storage.root_dir elsewhere",
			"{folder}/sticky, above {source}, is a folder that other users can write, and its sticky bit does not protect {folder}/sticky/other, which is mounted in it: name storage.root_dir elsewhere"},
		{"another mount hides it with what the service's user has in a folder with the sticky bit", "sticky/other", "sticky", "", ""},
		{"another mount hides it with nothing in a folder with the sticky bit", "sticky/none", "sticky", "{folder}/sticky, above {source}, " + noPlace, "{folder}/sticky, above {source}, " + noPlace},
		{"another mount hides it with a link", "links/other", "links",
			"{source}, is hidden by another mount, and a link has its name there: name storage.root_dir by a path with no link",
			"{source}, is hidden by another mount, and a link has its name there: name storage.root_dir by a path with no link in it"},
		{"the mount of a folder below its own place hides it", "state/below", "",
			"{source}, is hidden by the mount on {folder}/state, which shows {root}/state/below of its file system: unmount one of them",
			"{source}, is hidden by the mount on {folder}/state, which shows {root}/state/below of its file system: unmount one of them"},
	} {
		t.Run(test.name, func(t *testing.T) {
			l := newLayout(t)
			for _, folder := range []string{"/other", "/open", "/open/other", "/sticky", "/sticky/other", "/links"} {
				if err := os.Mkdir(l.folder+folder, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			symlink(t, l.folder+"/other", l.folder+"/links/other")
			chmod(t, l.folder+"/open", 0o775)
			chmod(t, l.folder+"/sticky", 0o777|fs.ModeSticky)
			source := l.folder + "/" + test.source
			mounts := []saidMount{{holds: l.state, point: l.state, shows: source, facts: "ext4 disk rw"}}
			if test.cover != "" {
				cover := l.folder + "/" + test.cover
				mounts = append(mounts, saidMount{holds: cover, point: cover, facts: "tmpfs tmpfs rw"})
			}
			root := rootOf(t, l.folder)
			setup := withSaidMounts(t, mounts...)
			called := source + ", which storage.root_dir"
			fill := strings.NewReplacer("{root}", root, "{folder}", l.folder, "{source}", called+" is mounted from").Replace
			if got, want := verdict(Service("ARS").Check(folder(l.state))), fill(test.want); got != want {
				t.Errorf("the service: got  %s\nwant %s", got, want)
			}
			fill = strings.NewReplacer("{root}", root, "{folder}", l.folder, "{source}", called+" "+l.state+" is mounted from on this host").Replace
			if got, want := hostVerdict(t, setup, l.state, os.Geteuid()), fill(test.host); got != want {
				t.Errorf("the host check: got  %s\nwant %s", got, want)
			}
		})
	}
}

// The mounts that lead to a source are held to the rule as well, however many
// there are, and the table must have each of them.
func TestCheckGoesThroughTheMountsThatShowASource(t *testing.T) {
	for _, test := range []struct {
		name string
		// facts are those of the mounts on a, a/b and a/b/c, which holds the
		// source. lost says that the table lacks what the first lies on, and
		// below is what a mount shows that the last one lies over.
		facts      [3]string
		lost       bool
		below      string
		want, host string
	}{
		{"three file systems of root", [3]string{"ext4 x rw", "ext4 x rw", "ext4 x rw"}, false, "",
			"{folder}/a/b/c/none, which storage.root_dir is mounted from, is not there, and no other mount hides it: start ARS again when nobody moves it",
			"{folder}/a/b/c/none, which storage.root_dir {state} is mounted from on this host, is not there, and no other mount hides it: start the service again when nobody moves it"},
		{"the last is another user's", [3]string{"ext4 x rw", "ext4 x rw", "fuse.x x rw,user_id=65534"}, false, "",
			"{folder}/a/b/c, on the way to {folder}/a/b/c/none, which storage.root_dir is mounted from, is a FUSE file system that user 65534 runs: that user decides what it shows, so name storage.root_dir on another file system",
			"{folder}/a/b/c, on the way to {folder}/a/b/c/none, which storage.root_dir {state} is mounted from on this host, is a FUSE file system that user 65534 runs: that user decides what it shows, so name storage.root_dir on another file system"},
		{"the table lacks one", [3]string{"ext4 x rw", "ext4 x rw", "ext4 x rw"}, true, "",
			"check storage.root_dir: /proc/self/mountinfo has no complete record of the mounts on the way to {folder}/a",
			"cannot check storage.root_dir on this host: /proc/self/mountinfo has no complete record of the mounts on the way to {folder}/a"},
		{"the last lies over one that shows a folder", [3]string{"ext4 x rw", "ext4 x rw", "ext4 x rw"}, false, "/a/shown",
			"{folder}/a/b/c, on the way to {folder}/a/b/c/none, which storage.root_dir is mounted from, holds two mounts, one over the other, and the lower one shows /shown of its file system: unmount one of them",
			"{folder}/a/b/c, on the way to {folder}/a/b/c/none, which storage.root_dir {state} is mounted from on this host, holds two mounts, one over the other, and the lower one shows /shown of its file system: unmount one of them"},
	} {
		t.Run(test.name, func(t *testing.T) {
			l := newLayout(t)
			if err := os.MkdirAll(l.folder+"/a/b/c", 0o755); err != nil {
				t.Fatal(err)
			}
			var mounts []saidMount
			for i, folder := range []string{"/a", "/a/b", "/a/b/c"} {
				mounts = append(mounts, saidMount{holds: l.folder + folder, point: l.folder + folder, facts: test.facts[i]})
			}
			if test.lost {
				mounts[0].over = &saidMount{}
			}
			if test.below != "" {
				mounts[2].over = &saidMount{shows: l.folder + test.below, facts: "ext4 x rw"}
			}
			setup := withSaidMounts(t, append(mounts, saidMount{holds: l.state, point: l.state, shows: l.folder + "/a/b/c/none", facts: "ext4 x rw"})...)
			fill := strings.NewReplacer("{folder}", l.folder, "{state}", l.state).Replace
			if got, want := verdict(Service("ARS").Check(folder(l.state))), fill(test.want); got != want {
				t.Errorf("the service: got  %s\nwant %s", got, want)
			}
			if got, want := hostVerdict(t, setup, l.state, os.Geteuid()), fill(test.host); got != want {
				t.Errorf("the host check: got  %s\nwant %s", got, want)
			}
		})
	}
}

// A mount on the way to a hidden source has a source too, and the folders above
// that one are held to the rule.
func TestCheckFollowsTheMountsThatLeadToAHiddenSource(t *testing.T) {
	for _, test := range []struct {
		name       string
		mode       fs.FileMode // of the folder that holds the source of the mount on the way
		want, host string
	}{
		{"only its owner can write", 0o755, "", ""},
		{"its group can write", 0o775,
			"{folder}/from, above {folder}/from/kept, which storage.root_dir is mounted from, has mode 0775: its group and others must not write it",
			"{folder}/from, above {folder}/from/kept, which storage.root_dir {state} is mounted from on this host, has mode 0775: remove its group and other write permission, or move storage.root_dir"},
	} {
		t.Run(test.name, func(t *testing.T) {
			l := newLayout(t)
			for _, folder := range []string{"/from/kept", "/at/disk/source"} {
				if err := os.MkdirAll(l.folder+folder, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			chmod(t, l.folder+"/from", test.mode)
			at := func(folder, shows, facts string) saidMount {
				return saidMount{holds: l.folder + folder, point: l.folder + folder, shows: shows, facts: facts}
			}
			setup := withSaidMounts(t,
				at("/at", l.folder+"/from/kept", "ext4 disk rw"),
				at("/at/disk", "", "ext4 other rw"),
				saidMount{holds: l.state, point: l.state, shows: l.folder + "/at/disk/source", facts: "ext4 other rw"},
				at("/at/disk/source", "", "tmpfs tmpfs rw"), // hides the source
				at("/from/kept", "", "tmpfs tmpfs rw"))
			fill := strings.NewReplacer("{folder}", l.folder, "{state}", l.state).Replace
			if got, want := verdict(Service("ARS").Check(folder(l.state))), fill(test.want); got != want {
				t.Errorf("the service: got  %s\nwant %s", got, want)
			}
			if got, want := hostVerdict(t, setup, l.state, os.Geteuid()), fill(test.host); got != want {
				t.Errorf("the host check: got  %s\nwant %s", got, want)
			}
		})
	}
}

// A mount goes away or moves with what it was mounted on, so that must not be
// for another user to remove or to rename.
func TestCheckNeedsAMountToStay(t *testing.T) {
	const twoMounts = "{state}, on the way to {called}, holds two mounts, one over the other, and the lower one shows {folder}/theirs of its file system: unmount one of them"
	const stranger = "{state}, on the way to {called}, is a FUSE file system that user 65534 runs: that user decides what it shows, so name storage.root_dir on another file system"
	whole := func(over *saidMount) *saidMount { return &saidMount{facts: "ext4 disk rw", over: over} }
	for _, test := range []struct {
		name string
		mode fs.FileMode // of the folder that holds the mount
		over *saidMount
		// hides says that the mount hides the source of another one, which
		// holds the path. Otherwise it holds the path itself.
		hides bool
		want  string
	}{
		{"in a folder that only its owner can write", 0o755, nil, false, ""},
		{"in a folder with the sticky bit", 0o777 | fs.ModeSticky, nil, false,
			"{folder}, above {called}, is a folder that other users can write, and its sticky bit does not protect {state}, which is mounted in it: name storage.root_dir elsewhere"},
		{"in a folder with the sticky bit that its group can write", 0o775 | fs.ModeSticky, nil, false,
			"{folder}, above {called}, is a folder that other users can write, and its sticky bit does not protect {state}, which is mounted in it: name storage.root_dir elsewhere"},
		{"in a folder with the sticky bit that only its owner can write", 0o755 | fs.ModeSticky, nil, false, ""},
		{"over a whole file system", 0o755, whole(nil), false, ""},
		{"over a folder", 0o755, &saidMount{shows: "theirs", facts: "ext4 disk rw"}, false, twoMounts},
		{"over a whole file system over a folder", 0o755, whole(&saidMount{shows: "theirs", facts: "ext4 disk rw"}), false, twoMounts},
		{"over a file system that another user runs", 0o755, &saidMount{facts: "fuse.x x rw,user_id=65534"}, false, stranger},
		{"over a folder, and hides a source", 0o755, &saidMount{shows: "theirs", facts: "ext4 disk rw"}, true, twoMounts},
		{"over a whole file system, and hides a source", 0o755, whole(nil), true, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			l := newLayout(t)
			for on := test.over; on != nil; on = on.over {
				if on.shows != "" {
					on.shows = l.folder + "/" + on.shows
				}
			}
			path, mounts := l.state, []saidMount{{holds: l.state, point: l.state, facts: "ext4 disk rw", over: test.over}}
			called, host := "storage.root_dir", " "+path+" on this host"
			if test.hides {
				path = l.folder + "/shown"
				if err := os.Mkdir(path, 0o755); err != nil {
					t.Fatal(err)
				}
				mounts = []saidMount{{holds: path, point: path, shows: l.state + "/kept", facts: "ext4 disk rw"}, mounts[0]}
				called = l.state + "/kept, which storage.root_dir"
				host = " " + path + " is mounted from on this host"
			}
			chmod(t, l.folder, test.mode)
			setup := withSaidMounts(t, mounts...)
			fill := func(called string) string {
				records, err := readMountTable()
				if err != nil {
					t.Fatal(err)
				}
				shown := l.folder
				for _, record := range records {
					if below, found := strings.CutSuffix(record.Root, "/theirs"); found {
						shown = below
					}
				}
				want := strings.ReplaceAll(test.want, "{folder}/theirs", shown+"/theirs")
				return strings.NewReplacer("{folder}", l.folder, "{state}", l.state, "{called}", called).Replace(want)
			}
			service := called
			if test.hides {
				service += " is mounted from"
			}
			if got, want := verdict(Service("ARS").Check(folder(path))), fill(service); got != want {
				t.Errorf("the service: got  %s\nwant %s", got, want)
			}
			if got, want := hostVerdict(t, setup, path, os.Geteuid()), fill(called+host); got != want {
				t.Errorf("the host check: got  %s\nwant %s", got, want)
			}
		})
	}
}

// A source that was there and that a check then fails to look at is an error,
// and not one that was moved.
func TestCheckReportsASourceItCannotLookAt(t *testing.T) {
	l := newLayout(t)
	setup := withSourceOf(t, l.secret, l.folder+"/kept")
	real, broken := statx, false
	defer func() { lstat = func(path string) (fs.FileInfo, error) { return os.Lstat(path) } }()
	lstat = func(path string) (fs.FileInfo, error) { broken = true; return os.Lstat(path) }
	statx = func(at int, path string, flags int, mask int, stat *unix.Statx_t) error {
		if broken {
			return syscall.EIO
		}
		return real(at, path, flags, mask, stat)
	}
	if got, want := verdict(Service("ARS").Check(file(l.secret))), "check tls.key_file: look at /: input/output error"; got != want {
		t.Errorf("the service: got  %s\nwant %s", got, want)
	}
	setup += `
import os
look_first, open_first = os.lstat, os.open
def then_broken(path):
    def broken(*given):
        raise OSError(5, "Input/output error", given[0])
    os.open = broken
    return look_first(path)
os.lstat = then_broken
path = check["TrustedPath"]("tls.key_file", ` + fmt.Sprintf("%q", l.secret) + `, False, check["owners_for"]("ars", os.geteuid()), os.geteuid())
try:
    check["check"](path)
except check["Refusal"] as refusal:
    print(refusal)
raise SystemExit
`
	if got, want := hostVerdict(t, setup, l.secret, os.Geteuid()), "cannot check tls.key_file on this host: [Errno 5] Input/output error: '/'"; got != want {
		t.Errorf("the host check: got  %s\nwant %s", got, want)
	}
}

// A record that names what the mount was mounted on, when the table lacks that
// one, does not say that the mount stays.
func TestCheckNeedsTheRecordOfTheMountBelow(t *testing.T) {
	state := newLayout(t).state
	setup := withSaidMounts(t, saidMount{holds: state, point: state, facts: "ext4 disk rw", over: &saidMount{}})
	const want = "/proc/self/mountinfo has no complete record of the mounts on the way to "
	if got := verdict(Service("ARS").Check(folder(state))); got != "check storage.root_dir: "+want+state {
		t.Errorf("the service: got  %s", got)
	}
	if got := hostVerdict(t, setup, state, os.Geteuid()); got != "cannot check storage.root_dir on this host: "+want+state {
		t.Errorf("the host check: got  %s", got)
	}
}

// What hides a source must be in the table, at its place: the table can be
// older than the look.
func TestCheckNeedsTheRecordOfTheMountThatHidesASource(t *testing.T) {
	l := newLayout(t)
	withSaidMounts(t, saidMount{holds: l.state, point: l.state, facts: "tmpfs tmpfs rw"})
	table, err := readMountTable()
	if err != nil {
		t.Fatal(err)
	}
	hides := len(table) - 1
	shows, elsewhere := table[withID(table, table[hides].ParentID)], slices.Clone(table)
	elsewhere[hides].MountPoint = l.folder + "/elsewhere"
	for _, test := range []struct {
		name  string
		table []mountinfo.Record
		want  string
	}{
		{"it is there", table, "accepted"},
		{"it is not there", table[:hides], "refused"},
		{"another mount has its ID", elsewhere, "refused"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, want := "accepted", test.want
			if want != got {
				want = "/proc/self/mountinfo has no complete record of the mounts on the way to " + l.state + "/kept"
			}
			if err := Service("ARS").checkHidden("k", place{l.state + "/kept", shows}, test.table, map[uint64]bool{}); err != nil {
				got = err.Error()
			}
			if got != want {
				t.Errorf("got  %s\nwant %s", got, want)
			}
		})
	}
}

// The host check also takes no source for hidden that it only fails to read.
func TestHostCheckNeedsToReadASource(t *testing.T) {
	state := newLayout(t).state
	setup, _ := withTable(t, state, func(lines []string, held int, _ string, _ int) []string {
		fields := strings.Fields(lines[held])
		fields[3] = "/a/b"
		lines[held] = strings.Join(fields, " ")
		fields[0], fields[3], fields[4] = "999999999", "/a", "/"
		return append(lines, strings.Join(fields, " "))
	})
	setup += `
import os
lstat = os.lstat
def broken(path):
    if path == "/b":
        raise OSError(5, "Input/output error", path)
    return lstat(path)
os.lstat = broken
`
	want := "cannot check storage.root_dir on this host: [Errno 5] Input/output error: '/b'"
	if got := hostVerdict(t, setup, state, os.Geteuid()); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// A link is held by the mount it lies in, and not by that of its target.
func TestTheMountOfALinkIsItsOwn(t *testing.T) {
	top := t.TempDir()
	link := filepath.Join(top, "link")
	if err := os.Symlink("/proc", link); err != nil {
		t.Fatal(err)
	}
	here, err := mountID(top)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := mountID(link); err != nil || got != here {
		t.Errorf("the service: mount %d, %v, want %d", got, err, here)
	}
	asked := fmt.Sprintf("print(check['look'](%q)[1], end='')\nraise SystemExit\n", link)
	if got, want := hostVerdict(t, asked, top, 0), fmt.Sprint(here); got != want {
		t.Errorf("the host check: mount %s, want %s", got, want)
	}
}

// Without the kernel's answer the check does not pass.
func TestCheckNeedsTheKernelToNameTheMounts(t *testing.T) {
	state := newLayout(t).state
	real := readTableFile
	t.Cleanup(func() { statx, readTableFile = unix.Statx, real })
	readTableFile = func() ([]byte, error) { return nil, syscall.EACCES }
	if got, want := verdict(Service("ARS").Check(folder(state))), "check storage.root_dir: permission denied"; got != want {
		t.Errorf("no table: got %s, want %s", got, want)
	}
	readTableFile = real
	statx = func(int, string, int, int, *unix.Statx_t) error { return syscall.EPERM }
	if got, want := verdict(Service("ARS").Check(folder(state))), "check storage.root_dir: look at /: operation not permitted"; got != want {
		t.Errorf("no statx: got %s, want %s", got, want)
	}
	// The open found something, so this is not a folder that ARS will make.
	statx = func(at int, path string, flags int, mask int, stat *unix.Statx_t) error {
		if opened, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", at)); err != nil || opened == state {
			return syscall.ENOENT
		}
		return unix.Statx(at, path, flags, mask, stat)
	}
	made := Path{Name: "storage.root_dir", Value: state, Folder: true, MadeAtStart: true}
	if got, want := verdict(Service("ARS").Check(made)), "check storage.root_dir: look at "+state+": no such file or directory"; got != want {
		t.Errorf("a file system that denies what is there: got %s, want %s", got, want)
	}
	statx = func(_ int, _ string, _ int, _ int, stat *unix.Statx_t) error {
		stat.Mask = ^uint32(unix.STATX_MNT_ID)
		return nil
	}
	if got, want := verdict(Service("ARS").Check(folder(state))), "check storage.root_dir: this kernel does not say which mount holds /: Linux 5.8 or later does"; got != want {
		t.Errorf("no mount ID: got %s, want %s", got, want)
	}
	statx = func(at int, path string, flags int, mask int, stat *unix.Statx_t) error {
		defer unix.Close(at)
		return unix.Statx(at, path, flags, mask, stat)
	}
	if got, want := verdict(Service("ARS").Check(folder(state))), "check storage.root_dir: look at /: stat /: bad file descriptor"; got != want {
		t.Errorf("no owner and mode: got %s, want %s", got, want)
	}
	// A file system's server may answer what it likes, so only the kernel is
	// asked.
	statx = func(at int, path string, flags int, mask int, stat *unix.Statx_t) error {
		if flags&unix.AT_STATX_DONT_SYNC == 0 {
			return syscall.ENOENT
		}
		return unix.Statx(at, path, flags, mask, stat)
	}
	if id, err := mountID(state); err != nil || id == 0 {
		t.Errorf("a server that hides its folder: mount %d, %v", id, err)
	}
}
