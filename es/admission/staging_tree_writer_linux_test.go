package admission

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// ES opens each folder of a mount once while it stages, and the mount's
// contents once, however many entries lie below them and in whatever order
// the archive names them. Before, it walked from the run root to the folder of
// each file three times, so that a deep archive within every limit took longer
// than its caller waits. The kernel counts here: it reports each open of a
// folder from the moment ES has created it.
func TestMountStagingOpensEachFolderOnce(t *testing.T) {
	custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), "run-0123456789abcdef")
	const contents = "mounts/00/contents"
	if err := custody.ensureDirectory(contents, governedMountDirMode); err != nil {
		t.Fatal(err)
	}
	inotify, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(inotify) }()
	watched := map[uint32]string{}
	watch := func(path string, name string) {
		descriptor, err := unix.InotifyAddWatch(inotify, path, unix.IN_OPEN|unix.IN_CLOSE_NOWRITE|unix.IN_ONLYDIR)
		if err != nil {
			t.Fatal(err)
		}
		watched[uint32(descriptor)] = name
	}
	watch(layout.stageRootDir+"/"+contents, contents)
	beforeStagingChildRegistrationStatForTest = func(path string, fd int, directory bool) {
		if directory {
			watch(fmt.Sprintf("/proc/self/fd/%d", fd), path)
		}
	}
	defer func() { beforeStagingChildRegistrationStatForTest = nil }()

	// Plain string order would put x-y between x and what lies below x.
	entries := []validatedMountEntry{{name: "x", directory: true}}
	deep := strings.Repeat("d/", 20)
	for index := range 40 {
		for _, folder := range []string{"x/", "y/", "x-y/"} {
			entries = append(entries, validatedMountEntry{name: fmt.Sprintf("%s%sfile-%02d", folder, deep, index), mode: governedMountFileMode})
		}
		entries = append(entries, validatedMountEntry{name: "x/" + deep + "d", directory: true})
	}
	if err := materializeValidatedMountEntries(t.Context(), custody, contents, entries); err != nil {
		t.Fatal(err)
	}

	opens, closes := map[string]int{}, map[string]int{}
	for buffer := make([]byte, 1<<20); ; {
		n, err := unix.Read(inotify, buffer)
		if err == unix.EAGAIN {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		for offset := 0; offset < n; {
			event := buffer[offset:]
			descriptor, mask, length := binary.NativeEndian.Uint32(event), binary.NativeEndian.Uint32(event[4:]), int(binary.NativeEndian.Uint32(event[12:]))
			offset += unix.SizeofInotifyEvent + length
			if mask&unix.IN_Q_OVERFLOW != 0 {
				t.Fatal("the kernel dropped reports")
			}
			// A report that names a child is about the child.
			if length != 0 {
				continue
			}
			if mask&unix.IN_OPEN != 0 {
				opens[watched[descriptor]]++
			}
			if mask&unix.IN_CLOSE_NOWRITE != 0 {
				closes[watched[descriptor]]++
			}
		}
	}
	// contents, x, y and x-y with 20 folders each, and the folder in x.
	if len(watched) != 1+3*21+1 {
		t.Fatalf("control: watched %d folders, want 65", len(watched))
	}
	for _, name := range watched {
		// ES opened a folder it created before the watch began.
		want := 0
		if name == contents {
			want = 1
		}
		if opens[name] != want || closes[name] != 1 {
			t.Errorf("%s: opened %d times and closed %d times after the watch began, want %d and 1", name, opens[name], closes[name], want)
		}
	}
	if _, err := os.Stat(layout.stageRootDir + "/" + contents + "/x-y/" + deep + "file-39"); err != nil {
		t.Fatal(err)
	}
}
