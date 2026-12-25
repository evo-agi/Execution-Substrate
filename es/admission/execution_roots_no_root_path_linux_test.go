//go:build linux

package admission

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The kernel gives these roots to a mount whose source was removed and to one
// of a cgroup outside this process's own.
var rootsThatAreNoPath = []string{"/home/u/key//deleted", "/..", "/../../user.slice"}

// A mount whose root is no path counts for everything but the one thing that
// needs a path: where an execution root comes from.
func TestLinuxMountInfoKeepsAMountWhoseRootIsNoPath(t *testing.T) {
	const top = "1 1 8:1 / / rw - ext4 /dev/root rw\n"
	for _, root := range rootsThatAreNoPath {
		row := "2 1 8:1 " + root + " /view/staging/key rw - ext4 /dev/root rw\n"
		records, err := parseLinuxMountInfo([]byte(top + row + "3 2 8:1 / /view/staging/key/below rw - ext4 /dev/root rw\n"))
		if err != nil || len(records) != 3 {
			t.Fatalf("%s: records=%v err=%v", root, records, err)
		}
		if records[1].root != (linuxMountInfoRoot{kind: linuxMountInfoRootNoPath}) || records[1].mountPoint != "/view/staging/key" {
			t.Errorf("%s: got %+v", root, records[1])
		}
		if !linuxHasDescendantMount("/view/staging", records[1:2]) || linuxHasDescendantMount("/view/results", records) {
			t.Errorf("%s: the mount does not count where it is mounted", root)
		}
		for name, payload := range map[string]string{
			"a second record of its ID":  top + row + strings.Replace(top, "1 1", "2 1", 1),
			"a cycle through it":         top + strings.Replace(row, "2 1", "2 3", 1) + "3 2 8:1 / /other rw - ext4 /dev/root rw\n",
			"its own parent":             top + strings.Replace(row, "2 1", "2 2", 1),
			"a mount point that is none": top + strings.Replace(row, "/view/staging/key", "/view//deleted", 1),
			"an escape that is none":     top + strings.Replace(row, root, root+`\999`, 1),
		} {
			if records, err := parseLinuxMountInfo([]byte(payload)); err == nil {
				t.Errorf("%s, %s: accepted as %v", root, name, records)
			}
		}
	}
}

// ES refuses when such a mount holds an execution root or lies below one, and
// not because the host has one elsewhere.
func TestExecutionRootsBesideAMountWhoseRootIsNoPath(t *testing.T) {
	parent := physicalTestTempDir(t)
	staging, results := filepath.Join(parent, "staging"), filepath.Join(parent, "results")
	for _, root := range []string{staging, results} {
		if err := os.Mkdir(root, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	roots, err := qualifyExecutionRoots(staging, results, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer roots.close()
	snapshot, err := readStableLinuxMountInfo()
	if err != nil {
		t.Fatal(err)
	}
	var identity unix.Statx_t
	if err := unix.Statx(roots.staging.existingFD, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &identity); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(snapshot), "\n")
	holds := slices.IndexFunc(lines, func(line string) bool { return strings.HasPrefix(line, fmt.Sprintf("%d ", identity.Mnt_id)) })
	if holds < 0 {
		t.Fatalf("the table does not have mount %d", identity.Mnt_id)
	}
	with := func(root, place string) string {
		return string(snapshot) + "18446744073709551615 1 8:1 " + root + " " + strings.ReplaceAll(place, " ", `\040`) + " rw - ext4 /dev/root rw\n"
	}
	for _, root := range rootsThatAreNoPath {
		held := slices.Clone(lines)
		fields := strings.SplitN(held[holds], " ", 5)
		fields[3] = root
		held[holds] = strings.Join(fields, " ")
		for name, test := range map[string]struct{ table, want string }{
			"beside the roots": {with(root, parent+"/other"), ""},
			"below one":        {with(root, staging+"/below"), "execution root contains a descendant mountpoint"},
			"holds them":       {strings.Join(held, "\n"), "selected mountinfo root is not path-coordinate eligible"},
		} {
			records, err := parseLinuxMountInfo([]byte(test.table))
			if err != nil {
				t.Fatalf("%s, %s: %v", root, name, err)
			}
			before := roots.staging.platform
			got := ""
			if err := observeLinuxExecutionRoot(roots.staging, records); err != nil {
				got = err.Error()
			}
			if got != test.want || roots.staging.platform != before {
				t.Errorf("%s, %s: got %q and %+v\nwant %q and %+v", root, name, got, roots.staging.platform, test.want, before)
			}
		}
	}
}

// The same with a real mount: the file that is mounted is replaced, as when a
// certificate is renewed.
func TestExecutionRootsBesideAMountWhoseSourceWasReplaced(t *testing.T) {
	requireTestMountPrivilege(t)
	parent := physicalTestTempDir(t)
	staging, results := filepath.Join(parent, "staging"), filepath.Join(parent, "results")
	for _, root := range []string{staging, results} {
		if err := os.Mkdir(root, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	key, renewed, view := filepath.Join(parent, "key"), filepath.Join(parent, "key.new"), filepath.Join(parent, "view")
	for _, file := range []string{key, renewed, view} {
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mountTestFileSystem(t, view, "--bind", key, view)
	if err := os.Rename(renewed, key); err != nil {
		t.Fatal(err)
	}
	if table, err := os.ReadFile("/proc/self/mountinfo"); err != nil || !strings.Contains(string(table), "/key//deleted "+view+" ") {
		t.Fatalf("the table does not have the mount as expected: %v\n%s", err, table)
	}
	roots, err := qualifyExecutionRoots(staging, results, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := roots.close(); err != nil {
		t.Fatal(err)
	}
}
