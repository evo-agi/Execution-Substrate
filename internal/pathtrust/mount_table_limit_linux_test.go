//go:build linux

package pathtrust

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// hostVerdictOn is what the launchers' check says of path when it reads table
// for the table of mounts.
func hostVerdictOn(t *testing.T, path, table string) string {
	t.Helper()
	return hostVerdict(t, fmt.Sprintf("check[\"MOUNT_TABLE\"] = %q\n", table), path, os.Geteuid())
}

// A table that is too long is refused, and not read into memory.
func TestCheckRefusesATableOfMountsThatIsTooLong(t *testing.T) {
	state := newLayout(t).state
	real, err := os.ReadFile(mountTable)
	if err != nil {
		t.Fatal(err)
	}
	table := filepath.Join(t.TempDir(), "mountinfo")
	tablePath = table
	t.Cleanup(func() { tablePath = mountTable })
	longest := func(length int) string {
		start, end := "18446744073709551615 1 0:52 / /srv/x", " rw - fuse.x x rw,user_id=1000"
		return start + strings.Repeat("n", length-len(start)-len(end)) + end
	}
	shown := func(record, quote, unit string) string {
		if len(record) <= 200 {
			return quote + record + quote
		}
		return fmt.Sprintf("%[1]s%[2]s%[1]s ... %[1]s%[3]s%[1]s (%[4]d %[5]s)", quote, record[:200], record[len(record)-200:], len(record), unit)
	}
	fits := longest(mountTableLimit - len(real) - 1)
	short := longest(190)
	for name, test := range map[string]struct {
		table, longest string
	}{
		"as long as the limit":            {string(real) + fits + "\n", ""},
		"one byte more":                   {string(real) + strings.Replace(fits, "n", "nn", 1) + "\n", strings.Replace(fits, "n", "nn", 1)},
		"twice the limit":                 {string(real) + longest(2*mountTableLimit) + "\n" + string(real), longest(2 * mountTableLimit)},
		"the longest is before the limit": {longest(5000) + "\n" + strings.Repeat(short+"\n", mountTableLimit/len(short)), longest(5000)},
		"no long record":                  {strings.Repeat(short+"\n", mountTableLimit/len(short)), short},
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(table, []byte(test.table), 0o600); err != nil {
				t.Fatal(err)
			}
			want, host := "", ""
			if test.longest != "" {
				want, host = shown(test.longest, `"`, "bytes"), shown(test.longest, "'", "characters")
				want = "check storage.root_dir: the table of mounts is longer than 8388608 bytes: unmount what its longest record names, " + want
				host = "cannot check storage.root_dir on this host: the table of mounts is longer than 8388608 characters: unmount what its longest record names, " + host
			}
			if got := verdict(Service("ARS").Check(folder(state))); got != want {
				t.Errorf("the service: got  %s\nwant %s", got, want)
			}
			if got := hostVerdictOn(t, state, table); got != host {
				t.Errorf("the host check: got  %s\nwant %s", got, host)
			}
		})
	}
}

// Without the table the check accepts nothing.
func TestCheckNeedsToOpenTheTableOfMounts(t *testing.T) {
	state := newLayout(t).state
	tablePath = filepath.Join(t.TempDir(), "mountinfo")
	t.Cleanup(func() { tablePath = mountTable })
	want := "check storage.root_dir: open " + tablePath + ": no such file or directory"
	if got := verdict(Service("ARS").Check(folder(state))); got != want {
		t.Errorf("the service: got  %s\nwant %s", got, want)
	}
	want = "cannot check storage.root_dir on this host: [Errno 2] No such file or directory: '" + tablePath + "'"
	if got := hostVerdictOn(t, state, tablePath); got != want {
		t.Errorf("the host check: got  %s\nwant %s", got, want)
	}
}

// The same with a real table.
func TestCheckRefusesALongMountRecord(t *testing.T) {
	if !withOwnMounts(t) {
		return
	}
	m := newMountTest(t)
	before := fmt.Sprint(Service("ARS").Check(folder(m.own)))
	m.mkdir(m.top + "/long")
	view := lengthenMountTable(t, m.top+"/long", mountTableLimit)
	const says = "the table of mounts is longer than 8388608 "
	if got := fmt.Sprint(Service("ARS").Check(folder(m.own))); before != "<nil>" || !strings.Contains(got, says) || !strings.Contains(got, view+" rw") {
		t.Errorf("the service: got %s, and without the long record %s", got, before)
	}
	if output, code := HostCheck(t, "ars", configOf(t, folder(m.own)), "0", "0"); code != 1 || !strings.Contains(output, says) || !strings.Contains(output, view+" rw") {
		t.Errorf("the host check: exit %d, %s", code, output)
	}
}

// lengthenMountTable makes one mount whose record in the table of mounts is
// longer than size bytes: a folder that is mounted elsewhere moves to the end of
// a deep path. It returns where the folder is mounted, below the empty folder
// top. The caller has mounts of its own (withOwnMounts).
func lengthenMountTable(t *testing.T, top string, size int) string {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	mount := func(source, target, kind string, flags uintptr) {
		t.Helper()
		must(os.Mkdir(target, 0o755))
		must(syscall.Mount(source, target, kind, flags, ""))
		t.Cleanup(func() {
			if err := syscall.Unmount(target, syscall.MNT_DETACH); err != nil {
				t.Error(err)
			}
		})
	}
	deep, view := top+"/deep", top+"/view"
	mount("tmpfs", deep, "tmpfs", 0)
	must(os.Mkdir(deep+"/moved", 0o755))
	mount(deep+"/moved", view, "", syscall.MS_BIND)
	start, err := unix.Open(deep, unix.O_PATH|unix.O_CLOEXEC, 0)
	must(err)
	defer unix.Close(start)
	name, folder := strings.Repeat("n", 255), start
	for range size/len(name) + 1 {
		must(unix.Mkdirat(folder, name, 0o755))
		below, err := unix.Openat(folder, name, unix.O_PATH|unix.O_CLOEXEC, 0)
		must(err)
		if folder != start {
			unix.Close(folder)
		}
		folder = below
	}
	defer unix.Close(folder)
	must(unix.Renameat(start, "moved", folder, "moved"))
	return view
}
