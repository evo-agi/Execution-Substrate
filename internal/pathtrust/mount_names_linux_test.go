//go:build linux

package pathtrust

import (
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"execution-substrate/internal/mountinfo"
	"execution-substrate/internal/testutil"
)

// rawName holds characters that the kernel writes into the table of mounts as
// they are, among them spaces and line ends of Unicode and Python.
const rawName = "/a\u00a0b\u2003c\u0085d\u2028e\rf\x01g\x1ch\x7fi"

// The rule follows a bind mount to its source also when a name in the table
// holds characters that the kernel does not escape, and whatever the source of
// a mount is called.
func TestCheckFollowsABindMountWhateverTheNamesAre(t *testing.T) {
	if !withOwnMounts(t) {
		return
	}
	tests := map[string]func(m mountTest) (source string){
		"the source's own name": func(m mountTest) string {
			m.mkdir(m.top + rawName + "/kept")
			return m.top + rawName
		},
		"the name of the mount that shows the source": func(m mountTest) string {
			m.mkdir(m.top + rawName)
			m.tmpfs(m.top + rawName)
			m.mkdir(m.top + rawName + "/kept")
			return m.top + rawName
		},
	}
	for _, device := range []string{"", "-", "- -", "a\u00a0b", "a\rb", "a\x01b", "#", `\040`} {
		tests[fmt.Sprintf("a mount of %q shows the source", device)] = func(m mountTest) string {
			m.mount(device, m.shared, "tmpfs", 0)
			m.mkdir(m.shared + "/kept")
			return m.shared
		}
	}
	for name, arrange := range tests {
		t.Run(name, func(t *testing.T) {
			m := newMountTest(t)
			source := arrange(m)
			m.bind(source+"/kept", m.one)
			path := folder(m.one)
			for mode, accepted := range map[os.FileMode]bool{0o755: true, 0o775: false} {
				chmod(t, source, mode)
				got := fmt.Sprint(Service("ARS").Check(path))
				want := source + ", above " + source + "/kept, which storage.root_dir is mounted from, has mode 0775: its group and others must not write it"
				if accepted {
					want = "<nil>"
				}
				if got != want {
					t.Errorf("mode %04o: the service: got  %q\nwant %q", mode, got, want)
				}
				output, code := HostCheck(t, "ars", configOf(t, path), "0", "0")
				if accepted && (output != "" || code != 0) || !accepted && (code != 1 || !strings.Contains(output, "/kept, which storage.root_dir "+m.one+" is mounted from on this host, has mode 0775: ")) {
					t.Errorf("mode %04o: the host check: exit %d, %q", mode, code, output)
				}
			}
		})
	}
}

// The launchers' check ends a record only at a line end, like the services.
func TestHostCheckReadsEveryNameInTheTable(t *testing.T) {
	table := filepath.Join(t.TempDir(), "mountinfo")
	content := "36 35 8:1 / / rw - ext4 /dev/root rw\n" +
		"57 36 0:43 / /srv" + rawName + "\xff rw - fuse.x a\rb rw,user_id=1000\n" +
		"58 36 8:1 /x" + rawName + " /srv/b rw - ext4 - rw\n59 36 0:45 / /srv/c rw - tmpfs  rw\n"
	if err := os.WriteFile(table, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("python3", "-I", "-c", fmt.Sprintf(`import os, runpy
check = runpy.run_path(%q)["mount_table"].__globals__
check["MOUNT_TABLE"] = %q
for mount in check["mount_table"]():
    print(mount.id, os.fsencode(mount.root).hex(), os.fsencode(mount.point).hex(), mount.type, mount.options)
`, testutil.Path("scripts/internal/service_paths_host_check.py"), table))
	command.Dir = t.TempDir()
	output, err := command.CombinedOutput()
	want := fmt.Sprintf("36 %x %x ext4 rw\n57 %x %x fuse.x rw,user_id=1000\n58 %x %x ext4 rw\n59 %x %x tmpfs rw\n",
		"/", "/", "/", "/srv"+rawName+"\xff", "/x"+rawName, "/srv/b", "/", "/srv/c")
	if err != nil || string(output) != want {
		t.Fatalf("%v\ngot  %s\nwant %s", err, output, want)
	}
}

// What the parser says of a real table is what was mounted. The names are
// random ones of the characters that a reader could take for something else.
func TestTheTableSaysWhatWasMounted(t *testing.T) {
	if !withOwnMounts(t) {
		return
	}
	pieces := []string{" ", "\t", "\n", `\`, `\040`, "-", "#", "\r", "\v", "\x01", "\x1c", "\x7f", "\u0085", "\u00a0", "\u2003", "\u2028", "\u3000", "\x85", "\xa0", "\xff", "a", "0"}
	seed := rand.Int63()
	t.Logf("seed %d", seed)
	random := rand.New(rand.NewSource(seed))
	name := func(least int) string {
		var out strings.Builder
		for range least + random.Intn(6) {
			out.WriteString(pieces[random.Intn(len(pieces))])
		}
		return out.String()
	}
	m := newMountTest(t)
	base := m.top + "/names"
	m.mkdir(base)
	want := map[uint64]mountinfo.Record{}
	expect := func(place, root, kind string) {
		id, err := mountID(place)
		if err != nil {
			t.Fatal(err)
		}
		want[id] = mountinfo.Record{ID: id, Root: root, MountPoint: place, Type: kind}
	}
	for index := range 40 {
		// The number keeps the names apart and off "." and "..".
		place := fmt.Sprintf("%s/%d%s", base, index, name(1))
		m.mkdir(place)
		m.mount(name(0), place, "tmpfs", 0)
		expect(place, "/", "tmpfs")
		inner := fmt.Sprintf("/%s%d", name(1), index)
		m.mkdir(place + inner)
		view := fmt.Sprintf("%s/%dview%s", base, index, name(1))
		m.mkdir(view)
		m.bind(place+inner, view)
		expect(view, inner, "tmpfs")
	}
	table, err := readMountTable()
	if err != nil {
		t.Fatal(err)
	}
	for _, got := range table {
		wanted, mine := want[got.ID]
		if !mine {
			continue
		}
		delete(want, got.ID)
		if got.Root != wanted.Root || got.MountPoint != wanted.MountPoint || got.Type != wanted.Type || !strings.HasPrefix(got.Options, "rw") {
			t.Errorf("got  %+q\nwant %+q", fmt.Sprint(got), fmt.Sprint(wanted))
		}
	}
	for _, missing := range want {
		t.Errorf("no record of %q", missing.MountPoint)
	}
}
