package controlstate

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// SQLite has both files of the database open once ES has opened it, before any
// write and also on a disk that takes none. So nothing that comes to the path later
// is opened by its name, and the operator finds both files to save.
func TestESHasBothFilesOpenFromItsStart(t *testing.T) {
	closed := func(t *testing.T) string {
		dir := newFolder(t)
		initAt(t, dir, 3)
		store := openAt(t, dir)
		appendTo(t, store, refused("before the stop"))
		mustDo(t, store.Close())
		return dir
	}
	opened := func(t *testing.T, dir string) int {
		_ = openAt(t, dir)
		return os.Getpid()
	}
	for name, test := range map[string]struct {
		make func(t *testing.T) string
		open func(t *testing.T, dir string) (pid int)
	}{
		"a new database": {func(t *testing.T) string {
			dir := newFolder(t)
			initAt(t, dir, 3)
			return dir
		}, opened},
		"after a stop":  {closed, opened},
		"after a crash": {crashedDatabase, opened},
		"on a disk that takes no write": {closed, func(t *testing.T, dir string) int {
			child := startChild(t, "no room", dir)
			t.Cleanup(func() { child.kill(t) })
			return child.cmd.Process.Pid
		}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := test.make(t)
			folder := fmt.Sprintf("/proc/%d/fd", test.open(t, dir))
			entries, err := os.ReadDir(folder)
			if err != nil {
				t.Fatal(err)
			}
			var open []string
			for _, entry := range entries {
				if target, err := os.Readlink(filepath.Join(folder, entry.Name())); err == nil && filepath.Dir(target) == dir {
					open = append(open, filepath.Base(target))
				}
			}
			slices.Sort(open)
			if want := []string{FileName, FileName + "-journal"}; !slices.Equal(open, want) {
				t.Fatalf("ES has %v open, want %v", open, want)
			}
		})
	}
}

// The file that a running ES has open can be saved as configuration.md says,
// "state", also once it has no name any more, and the copy is the whole
// database: another program lists the numbers under which ES has the database
// and its -journal file open and copies each under its own name.
func TestTheFileThatESHasOpenCanBeSaved(t *testing.T) {
	for how, change := range map[string]func(t *testing.T, dir string){
		"another database took both names": func(t *testing.T, dir string) { exchanges["both files"](t, crashedDatabase(t), dir) },
		"another file took the name": func(t *testing.T, dir string) {
			mustDo(t, os.Rename(filepath.Join(crashedDatabase(t), FileName), filepath.Join(dir, FileName)))
		},
		"both files were removed": func(t *testing.T, dir string) {
			mustDo(t, os.Remove(filepath.Join(dir, FileName)))
			mustDo(t, os.Remove(filepath.Join(dir, FileName+"-journal")))
		},
	} {
		t.Run(how, func(t *testing.T) {
			ctx := context.Background()
			dir, saved := newFolder(t), newFolder(t)
			initAt(t, dir, 0)
			store := openAt(t, dir)
			raised, err := store.RaiseFloor(ctx, FloorTrustSequence, floorOf(t, store).Revision, 99, digestOf(99))
			if err != nil {
				t.Fatal(err)
			}
			stored := appendTo(t, store, refused("newest"))
			change(t, dir)

			list, err := exec.Command("sh", "-c", fmt.Sprintf("ls -l /proc/%d/fd | grep %s", os.Getpid(), filepath.Join(dir, FileName))).Output()
			if err != nil {
				t.Fatalf("list the open files: %v", err)
			}
			for _, line := range strings.Split(strings.TrimSpace(string(list)), "\n") {
				link, target, _ := strings.Cut(line, " -> ")
				number := link[strings.LastIndex(link, " ")+1:]
				name := filepath.Base(strings.TrimSuffix(target, " (deleted)"))
				if out, err := exec.Command("cp", fmt.Sprintf("/proc/%d/fd/%s", os.Getpid(), number), filepath.Join(saved, name)).CombinedOutput(); err != nil {
					t.Fatalf("save %s: %v: %s", name, err, out)
				}
				mustDo(t, os.Chmod(filepath.Join(saved, name), 0o600))
			}
			if got := folderContent(t, saved); len(got) != 2 {
				t.Fatalf("%d files were saved from\n%s", len(got), list)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			again := openAt(t, saved)
			if floor := floorOf(t, again); floor != raised {
				t.Fatalf("the saved database holds the floor %+v, want %+v", floor, raised)
			}
			if held := decisionsOf(t, again, 0); len(held) != 1 || held[0].Hash != stored.Hash {
				t.Fatalf("the saved database holds the entries %+v", held)
			}
		})
	}
}
