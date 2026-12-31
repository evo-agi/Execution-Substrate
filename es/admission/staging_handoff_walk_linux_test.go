package admission

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The handoff validation opens a directory to enter it and once more to list
// it, however deep the tree below it is. Before it walked down, it opened every
// directory above each directory again, so that a deep archive cost the square
// of its depth. The kernel counts here: it reports each open and close of the
// directory, and joins only equal reports that follow each other.
func TestHandoffValidationOpensADirectoryAsOftenInADeepTreeAsInAFlatOne(t *testing.T) {
	const top = "a"
	reports := func(depth int) int {
		t.Helper()
		custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), "run-0123456789abcdef")
		if err := custody.ensureDirectory(top+strings.Repeat("/d", depth), stableStageDirMode); err != nil {
			t.Fatal(err)
		}
		watch, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = unix.Close(watch) }()
		if _, err := unix.InotifyAddWatch(watch, filepath.Join(layout.stageRootDir, top), unix.IN_OPEN|unix.IN_CLOSE_NOWRITE); err != nil {
			t.Fatal(err)
		}
		if err := custody.revalidateBeforeHandoff(t.Context()); err != nil {
			t.Fatal(err)
		}
		count, buffer := 0, make([]byte, 1<<20)
		for {
			n, err := unix.Read(watch, buffer)
			if err == unix.EAGAIN {
				return count
			}
			if err != nil {
				t.Fatal(err)
			}
			for offset := 0; offset < n; offset += unix.SizeofInotifyEvent + int(binary.NativeEndian.Uint32(buffer[offset+12:])) {
				// A report that names a child is about the child.
				if binary.NativeEndian.Uint32(buffer[offset+12:]) == 0 {
					count++
				}
			}
		}
	}
	shallow, deep := reports(1), reports(200)
	if shallow == 0 {
		t.Fatal("control: the kernel reported no open of the directory")
	}
	if deep != shallow {
		t.Fatalf("the validation opened and closed the top directory %d times with 200 directories below it and %d times with one", deep, shallow)
	}
}

// A change made while the validation lists a directory leaves no trace in the
// list when it is undone at once. The directory's state from before the list
// still shows it. The kernel says when the listing has begun, and the
// context's second question says whether the change came in time.
func TestHandoffValidationRefusesAChangeUndoneWhileItListsADirectory(t *testing.T) {
	for range 50 {
		custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), "run-0123456789abcdef")
		for index := range 300 {
			if err := custody.writeFile(fmt.Sprintf("wide/f%03d", index), nil, stableStageFileMode); err != nil {
				t.Fatal(err)
			}
		}
		wide := filepath.Join(layout.stageRootDir, "wide")
		watch, err := unix.InotifyInit1(unix.IN_CLOEXEC)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = unix.Close(watch) }()
		if _, err := unix.InotifyAddWatch(watch, wide, unix.IN_ACCESS|unix.IN_ONLYDIR); err != nil {
			t.Fatal(err)
		}
		// File systems keep times in ticks of a few milliseconds.
		time.Sleep(20 * time.Millisecond)
		var changed atomic.Bool
		finished := make(chan error, 1)
		go func() {
			if _, err := unix.Read(watch, make([]byte, 4096)); err != nil {
				finished <- err
				return
			}
			extra := filepath.Join(wide, "extra")
			err := os.WriteFile(extra, nil, 0o600)
			if err == nil {
				err = os.Remove(extra)
			}
			changed.Store(true)
			finished <- err
		}()
		inTime := false
		ctx := &steppedContext{Context: t.Context(), step: func(call int) error {
			if call == 2 {
				inTime = changed.Load()
			}
			return nil
		}}
		validationErr := custody.revalidateBeforeHandoff(ctx)
		// If the validation never listed the directory, this lets the change go ahead.
		_, _ = os.ReadDir(wide)
		if err := <-finished; err != nil {
			t.Fatal(err)
		}
		if !inTime {
			continue // the change came too late, or the list saw it
		}
		if want := "staging directory changed during handoff validation"; validationErr == nil || validationErr.Error() != want {
			t.Fatalf("got %v, want %q", validationErr, want)
		}
		return
	}
	t.Fatal("in 50 runs, no change came while the validation listed the directory")
}
