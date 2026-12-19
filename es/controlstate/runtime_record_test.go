package controlstate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unicode/utf8"
)

const (
	testBootA = "11111111-2222-4333-8444-555555555555"
	testBootB = "66666666-7777-4888-9999-aaaaaaaaaaaa"
)

// bootAs points bootIDPath at a file that holds id ("" for no file) until
// the test ends.
func bootAs(t *testing.T, id string) {
	t.Helper()
	saved := bootIDPath
	t.Cleanup(func() { bootIDPath = saved })
	bootIDPath = filepath.Join(t.TempDir(), "boot_id")
	if id != "" {
		if err := os.WriteFile(bootIDPath, []byte(id+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func testInstallation(first byte) Installation {
	var installation Installation
	for i := range installation.ID {
		installation.ID[i] = first + byte(i)
	}
	installation.Epoch = 1
	return installation
}

func openRecordAt(t *testing.T, dir string, installation Installation) *RuntimeRecord {
	t.Helper()
	record, err := OpenRuntimeRecord(dir, installation)
	if err != nil {
		t.Fatalf("open the runtime record: %v", err)
	}
	t.Cleanup(func() { _ = record.Close() })
	return record
}

func recordContent(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func inode(t *testing.T, path string) uint64 {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Sys().(*syscall.Stat_t).Ino
}

var blankRecord = strings.Repeat(" ", runtimeRecordSize)

func testMark(boot string, value int64) string {
	mark := fmt.Sprintf(`{"boot_id":%q,"floor":"egs_trust_sequence","value":%d,"error":"the outcome of the write is unknown: disk I/O error"}`, boot, value)
	return mark + strings.Repeat(" ", runtimeRecordSize-len(mark))
}

var testUnknown = fmt.Errorf("%w: disk I/O error", ErrCommitUnknown)

// A new record is 4096 spaces of mode 0600 in a file named for its
// installation. A mark overwrites it in place with the boot, the floor, the
// value and the error, padded to the same size; a record opened again in
// the same boot holds it, and a clear writes the spaces again, in place.
func TestRuntimeRecordHoldsAWriteOfUnknownOutcomeUntilAWriteCommits(t *testing.T) {
	bootAs(t, testBootA)
	dir := newFolder(t)
	installation := testInstallation(1)
	path := filepath.Join(dir, "es-write-outcome-0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
	record := openRecordAt(t, dir, installation)
	if record.Path() != path || record.Unconfirmed() || recordContent(t, path) != blankRecord {
		t.Fatalf("a new record: path %s, unconfirmed %t, content %q", record.Path(), record.Unconfirmed(), strings.TrimSpace(recordContent(t, path)))
	}
	if info, err := os.Lstat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("a new record's mode: %v %v", info.Mode(), err)
	}
	if RuntimeRecordName(installation) != filepath.Base(path) {
		t.Fatalf("RuntimeRecordName = %s", RuntimeRecordName(installation))
	}
	created := inode(t, path)
	if err := record.Clear(); err != nil || recordContent(t, path) != blankRecord {
		t.Fatalf("a clear of an unmarked record: %v", err)
	}

	if err := record.Mark(FloorTrustSequence, 7, testUnknown); err != nil {
		t.Fatalf("mark: %v", err)
	}
	if !record.Unconfirmed() || recordContent(t, path) != testMark(testBootA, 7) || inode(t, path) != created {
		t.Fatalf("a marked record: unconfirmed %t, content %q, same file %t", record.Unconfirmed(), strings.TrimSpace(recordContent(t, path)), inode(t, path) == created)
	}
	if err := record.Close(); err != nil {
		t.Fatal(err)
	}
	if err := record.Mark(FloorTrustSequence, 8, testUnknown); !errors.Is(err, ErrClosed) {
		t.Fatalf("a mark after Close: %v", err)
	}
	again := openRecordAt(t, dir, installation)
	want := "the write of egs_trust_sequence 7 ended with an unknown outcome: the outcome of the write is unknown: disk I/O error"
	if !again.Unconfirmed() || again.Recorded() != want || recordContent(t, path) != testMark(testBootA, 7) {
		t.Fatalf("a marked record opened again in the same boot: unconfirmed %t, recorded %q", again.Unconfirmed(), again.Recorded())
	}
	if err := again.Clear(); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if again.Unconfirmed() || again.Recorded() != "" || recordContent(t, path) != blankRecord || inode(t, path) != created {
		t.Fatalf("a cleared record: unconfirmed %t, content %q", again.Unconfirmed(), strings.TrimSpace(recordContent(t, path)))
	}
	_ = again.Close()
	if third := openRecordAt(t, dir, installation); third.Unconfirmed() {
		t.Fatal("a cleared record opened again is unconfirmed")
	}
}

// A mark names the boot it was made in. One of another boot is cleared when
// the record is opened, since that reboot dropped whatever the kernel held.
// Where either boot is unknown, because the kernel offers no boot ID in its
// form or the mark names none, a reboot cannot be told and the mark stays.
func TestRuntimeRecordClearsOnlyAMarkOfAnotherKnownBoot(t *testing.T) {
	for _, test := range []struct {
		name, markBoot, openBoot string
		cleared                  bool
	}{
		{"same boot", testBootA, testBootA, false},
		{"another boot", testBootA, testBootB, true},
		{"no boot ID now", testBootA, "", false},
		{"a boot ID not in the kernel's form now", testBootA, strings.ToUpper(testBootB), false},
		{"a mark made without a boot ID", "", testBootB, false},
		{"a mark whose boot ID is not in the kernel's form", "not-a-boot", testBootB, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := newFolder(t)
			installation := testInstallation(9)
			path := filepath.Join(dir, RuntimeRecordName(installation))
			bootAs(t, test.markBoot)
			if test.markBoot == "not-a-boot" {
				if err := os.WriteFile(bootIDPath, []byte("not-a-boot\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			record := openRecordAt(t, dir, installation)
			if err := record.Mark(FloorTrustSequence, 3, testUnknown); err != nil {
				t.Fatal(err)
			}
			marked := recordContent(t, path)
			if test.markBoot == "not-a-boot" {
				// currentBootID refuses an ID not in the kernel's form; write
				// one into the mark by hand.
				marked = testMark("not-a-boot", 3)
				if err := os.WriteFile(path, []byte(marked), 0o600); err != nil {
					t.Fatal(err)
				}
			} else if marked != testMark(test.markBoot, 3) {
				t.Fatalf("the mark holds %q", strings.TrimSpace(marked))
			}
			_ = record.Close()
			bootAs(t, test.openBoot)
			if strings.ToUpper(testBootB) == test.openBoot {
				if err := os.WriteFile(bootIDPath, []byte(test.openBoot+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			again := openRecordAt(t, dir, installation)
			switch {
			case test.cleared && (again.Unconfirmed() || recordContent(t, path) != blankRecord):
				t.Fatalf("unconfirmed %t, content %q; want it cleared", again.Unconfirmed(), strings.TrimSpace(recordContent(t, path)))
			case !test.cleared && (!again.Unconfirmed() || recordContent(t, path) != marked):
				t.Fatalf("unconfirmed %t, content %q; want the mark kept", again.Unconfirmed(), strings.TrimSpace(recordContent(t, path)))
			}
		})
	}
}

// Anything but 4096 spaces or a whole mark of ES's is held as a mark, so
// that a record ES cannot read keeps the floor unconfirmed; a clear writes
// exactly 4096 spaces, a record longer than that cut to its size.
func TestRuntimeRecordHoldsWhatItCannotReadAsAMark(t *testing.T) {
	bootAs(t, testBootA)
	for _, test := range []struct{ name, content string }{
		{"one byte", "x"},
		{"4095 spaces", strings.Repeat(" ", runtimeRecordSize-1)},
		{"4097 spaces", blankRecord + " "},
		{"a mark and one byte more", testMark(testBootB, 1) + "x"},
		{"a mark with a byte after its end", testMark(testBootB, 1)[:runtimeRecordSize-1] + "}"},
		{"no JSON", "#" + blankRecord[1:]},
		{"spaces then a byte", blankRecord[1:] + "x"},
		{"a mark of another boot cut short", strings.TrimRight(testMark(testBootB, 1), " ")},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := newFolder(t)
			installation := testInstallation(3)
			path := filepath.Join(dir, RuntimeRecordName(installation))
			if err := os.WriteFile(path, []byte(test.content), 0o600); err != nil {
				t.Fatal(err)
			}
			record := openRecordAt(t, dir, installation)
			if !record.Unconfirmed() || record.Recorded() != "it holds no mark ES wrote" || recordContent(t, path) != test.content {
				t.Fatalf("unconfirmed %t, recorded %q", record.Unconfirmed(), record.Recorded())
			}
			if err := record.Clear(); err != nil || recordContent(t, path) != blankRecord {
				t.Fatalf("clear: %v, %d bytes", err, len(recordContent(t, path)))
			}
		})
	}
}

// Each installation has a record of its own, so that a runtime folder that
// two installations share keeps each one's mark.
func TestRuntimeRecordsOfTwoInstallationsStayApart(t *testing.T) {
	bootAs(t, testBootA)
	dir := newFolder(t)
	one, other := testInstallation(1), testInstallation(2)
	first := openRecordAt(t, dir, one)
	second := openRecordAt(t, dir, other)
	if err := first.Mark(FloorTrustSequence, 4, testUnknown); err != nil {
		t.Fatal(err)
	}
	if err := second.Clear(); err != nil {
		t.Fatal(err)
	}
	if recordContent(t, filepath.Join(dir, RuntimeRecordName(one))) != testMark(testBootA, 4) ||
		recordContent(t, filepath.Join(dir, RuntimeRecordName(other))) != blankRecord {
		t.Fatal("one installation's record reached the other's")
	}
}

// A mark whose error would not fit is cut, at a character boundary, to the
// longest start that does: the record stays 4096 bytes of a whole mark.
func TestRuntimeRecordCutsALongErrorToFit(t *testing.T) {
	bootAs(t, testBootA)
	dir := newFolder(t)
	installation := testInstallation(5)
	path := filepath.Join(dir, RuntimeRecordName(installation))
	record := openRecordAt(t, dir, installation)
	long := strings.Repeat("é\x01", 3000)
	if err := record.Mark(FloorTrustSequence, 11, errors.New(long)); err != nil {
		t.Fatal(err)
	}
	content := recordContent(t, path)
	var mark runtimeMark
	if len(content) != runtimeRecordSize || json.Unmarshal([]byte(strings.TrimRight(content, " ")), &mark) != nil {
		t.Fatalf("a long mark: %d bytes, not a whole mark", len(content))
	}
	if mark.BootID != testBootA || mark.Value != 11 || !strings.HasPrefix(long, mark.Error) || !utf8.ValidString(mark.Error) || len(mark.Error) < 100 {
		t.Fatalf("a long mark holds %+v", mark)
	}
	// One more character would not fit.
	_, size := utf8.DecodeRuneInString(long[len(mark.Error):])
	longer, err := json.Marshal(runtimeMark{BootID: mark.BootID, Floor: mark.Floor, Value: mark.Value, Error: long[:len(mark.Error)+size]})
	if err != nil || len(longer) <= runtimeRecordSize {
		t.Fatalf("the error was cut to %d bytes although one more character fits: %v", len(mark.Error), err)
	}
	_ = record.Close()
	if again := openRecordAt(t, dir, installation); !again.Unconfirmed() {
		t.Fatal("a long mark opened again is not held")
	}
}

// A record whose path names another file after it was opened, as after a
// rename, cannot carry the mark to a later ES: the mark reports it.
func TestRuntimeRecordMarkChecksItsPathStillNamesIt(t *testing.T) {
	bootAs(t, testBootA)
	dir := newFolder(t)
	installation := testInstallation(6)
	path := filepath.Join(dir, RuntimeRecordName(installation))
	record := openRecordAt(t, dir, installation)
	if err := os.Rename(path, path+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(blankRecord), 0o600); err != nil {
		t.Fatal(err)
	}
	err := record.Mark(FloorTrustSequence, 2, testUnknown)
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), path+" names another file now") || !record.Unconfirmed() {
		t.Fatalf("a mark through a moved record: %v, unconfirmed %t", err, record.Unconfirmed())
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := record.Clear(); !errors.Is(err, ErrUnavailable) || !record.Unconfirmed() {
		t.Fatalf("a clear through a moved record: %v, unconfirmed %t", err, record.Unconfirmed())
	}
}

// The runtime folder is held to the state folder's rules, and the record to
// those of the database's files: another account that could write either
// could clear a mark, and a link or a special file would take a mark
// without holding it for a later ES.
func TestRuntimeRecordRefusesAnUnsafeFolderOrFile(t *testing.T) {
	bootAs(t, testBootA)
	installation := testInstallation(7)
	refused := func(t *testing.T, dir string, want error, text string) {
		t.Helper()
		record, err := OpenRuntimeRecord(dir, installation)
		if err == nil || record != nil || !errors.Is(err, want) || !strings.Contains(err.Error(), text) {
			t.Fatalf("open: %v, want %v with %q", err, want, text)
		}
	}
	t.Run("a missing folder", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "runtime")
		refused(t, dir, ErrUnsafe, "the folder "+dir+" does not exist")
	})
	t.Run("a relative path", func(t *testing.T) {
		refused(t, "runtime", ErrUnsafe, `"runtime" is not an absolute, clean path`)
	})
	t.Run("a folder its group can enter", func(t *testing.T) {
		dir := newFolder(t)
		if err := os.Chmod(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		refused(t, dir, ErrUnsafe, dir+" has mode 0750; its group and others must have no access")
	})
	t.Run("a folder above it that its group can write", func(t *testing.T) {
		parent := filepath.Join(t.TempDir(), "open")
		if err := os.Mkdir(parent, 0o770); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(parent, 0o770); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(parent, "runtime")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		refused(t, dir, ErrUnsafe, parent+", above the runtime folder, has mode 0770: its group and others must not write it")
	})
	t.Run("a link above it", func(t *testing.T) {
		real := newFolder(t)
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(filepath.Dir(real), link); err != nil {
			t.Fatal(err)
		}
		refused(t, filepath.Join(link, filepath.Base(real)), ErrUnsafe, link+", above the runtime folder, is a link: name the runtime folder by a path with no link")
	})
	t.Run("a record that is a link", func(t *testing.T) {
		dir := newFolder(t)
		target := filepath.Join(t.TempDir(), "target")
		if err := os.WriteFile(target, []byte(testMark(testBootA, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, RuntimeRecordName(installation))); err != nil {
			t.Fatal(err)
		}
		refused(t, dir, ErrUnsafe, "is a link")
		if recordContent(t, target) != testMark(testBootA, 1) {
			t.Fatal("the link's target changed")
		}
	})
	t.Run("a record that is a link to /dev/null", func(t *testing.T) {
		dir := newFolder(t)
		if err := os.Symlink("/dev/null", filepath.Join(dir, RuntimeRecordName(installation))); err != nil {
			t.Fatal(err)
		}
		refused(t, dir, ErrUnsafe, "is a link")
	})
	t.Run("a record that is a FIFO", func(t *testing.T) {
		dir := newFolder(t)
		if err := syscall.Mkfifo(filepath.Join(dir, RuntimeRecordName(installation)), 0o600); err != nil {
			t.Fatal(err)
		}
		refused(t, dir, ErrUnsafe, "is not a regular file")
	})
	t.Run("a record that is a folder", func(t *testing.T) {
		dir := newFolder(t)
		if err := os.Mkdir(filepath.Join(dir, RuntimeRecordName(installation)), 0o700); err != nil {
			t.Fatal(err)
		}
		refused(t, dir, ErrUnavailable, "is a directory")
	})
	t.Run("a record with a second name", func(t *testing.T) {
		dir := newFolder(t)
		path := filepath.Join(dir, RuntimeRecordName(installation))
		if err := os.WriteFile(path, []byte(blankRecord), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(path, filepath.Join(dir, "second")); err != nil {
			t.Fatal(err)
		}
		refused(t, dir, ErrUnsafe, "has more than one name")
	})
	for _, mode := range []os.FileMode{0o640, 0o604, 0o620, 0o602, 0o700} {
		t.Run(fmt.Sprintf("a record of mode %04o", mode), func(t *testing.T) {
			dir := newFolder(t)
			path := filepath.Join(dir, RuntimeRecordName(installation))
			if err := os.WriteFile(path, []byte(blankRecord), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
			if mode == 0o700 {
				// Execute alone is no access for group or others: accepted.
				if record := openRecordAt(t, dir, installation); record.Unconfirmed() {
					t.Fatal("a blank record of mode 0700 is unconfirmed")
				}
				return
			}
			refused(t, dir, ErrUnsafe, fmt.Sprintf("%s has mode %04o; its group and others must have no access", path, mode))
		})
	}
}
