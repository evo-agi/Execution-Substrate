package mountinfo

import (
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"
)

// The tests of ES's execution roots (es/admission) hold ParseRecord to the
// kernel's form, field by field. This one is about what a record says.
func TestParseRecordReadsEveryField(t *testing.T) {
	for line, want := range map[string]Record{
		`36 35 98:7 /a\040b /mnt/c\134d rw,noatime master:1 - ext3 /dev/root rw,errors=continue`: {
			ID: 36, ParentID: 35, Major: 98, Minor: 7, Root: "/a b", MountPoint: `/mnt/c\d`, Type: "ext3", Options: "rw,errors=continue"},
		`41 36 0:52 / /srv/remote rw,nosuid,nodev shared:9 master:2 - fuse.sshfs host: rw,user_id=1000,group_id=1000`: {
			ID: 41, ParentID: 36, Minor: 52, Root: "/", MountPoint: "/srv/remote", Type: "fuse.sshfs", Options: "rw,user_id=1000,group_id=1000"},
		`42 36 0:4 net:[4026531833] /run/netns/x rw - nsfs nsfs rw`: {
			ID: 42, ParentID: 36, Minor: 4, Root: "net:[4026531833]", MountPoint: "/run/netns/x", Type: "nsfs", Options: "rw"},
	} {
		got, err := ParseRecord(line)
		if err != nil || got != want {
			t.Errorf("%s:\ngot  %+v, %v\nwant %+v", line, got, err, want)
		}
		if got.IsNamespace() != (want.Type == "nsfs") {
			t.Errorf("%s: IsNamespace() = %v", line, got.IsNamespace())
		}
	}
}

// The kernel writes roots like these, as Linux 6.18 did here, and no folder has
// such a path. The mount is one like any other all the same.
func TestParseRecordKeepsAMountWhoseRootIsNoPath(t *testing.T) {
	for _, root := range []string{"/a//deleted", `/a\040b//deleted`, "/..", "/../..", "/../../user.slice"} {
		want := Record{ID: 43, ParentID: 36, Major: 98, Minor: 7, MountPoint: "/mnt/a b", Type: "ext3", Options: "rw,x=1"}
		if got, err := ParseRecord(`43 36 98:7 ` + root + ` /mnt/a\040b rw - ext3 /dev/root rw,x=1`); err != nil || got != want {
			t.Errorf("%s:\ngot  %+v, %v\nwant %+v", root, got, err, want)
		}
	}
}

func TestReadTable(t *testing.T) {
	const limit = 1000
	line := func(id, length int) string {
		start, end := fmt.Sprintf("%d 1 0:52 / /srv/", id), " rw - fuse.x x rw,user_id=1000"
		return start + strings.Repeat("n", length-len(start)-len(end)) + end
	}
	whole := line(2, 499) + "\n" + line(3, 499) + "\n"
	const refusal = "the table of mounts is longer than 1000 bytes: unmount what its longest record names, "
	long := func(id, length int) string {
		record := line(id, length)
		return fmt.Sprintf("%s%q ... %q (%d bytes)", refusal, record[:200], record[length-200:], length)
	}
	for name, test := range map[string]struct{ table, refusal string }{
		"empty":                           {"", ""},
		"as long as the limit":            {whole, ""},
		"without a line end":              {whole[:limit-1], ""},
		"one byte more":                   {whole + "\n", long(2, 499)},
		"the first record is the longest": {line(2, 600) + "\n" + line(3, 599) + "\n" + line(4, 900) + "\n", long(2, 600)},
		"the limit cuts the longest":      {line(2, 600) + "\n" + line(3, 601) + "\n" + line(4, 900) + "\n", long(3, 601)},
		"one record of a megabyte":        {line(2, 600) + "\n" + line(3, 1<<20) + "\n" + line(4, 2<<20) + "\n", long(3, 1<<20)},
		"no line end after the longest":   {line(2, 1<<20), long(2, 1<<20)},
		"many short records":              {strings.Repeat(line(2, 99)+"\n", 11), refusal + fmt.Sprintf("%q", line(2, 99))},
		"characters of a terminal":        {"2 \x1b[2J\r\u2028 " + strings.Repeat("\n", limit), refusal + `"2 \x1b[2J\r\u2028 "`},
	} {
		t.Run(name, func(t *testing.T) {
			for how, table := range map[string]io.Reader{"at once": strings.NewReader(test.table), "byte by byte": iotest.OneByteReader(strings.NewReader(test.table))} {
				got, err := ReadTable(table, limit)
				if test.refusal == "" && (err != nil || string(got) != test.table) {
					t.Errorf("%s: got %d bytes, %v, want the whole table", how, len(got), err)
				}
				if test.refusal != "" && (err == nil || err.Error() != test.refusal || got != nil) {
					t.Errorf("%s: got  %d bytes, %v\nwant %s", how, len(got), err, test.refusal)
				}
			}
		})
	}
	for _, before := range []string{"", whole[:700], whole + line(4, 600)} {
		fault := errors.New("fault")
		if got, err := ReadTable(io.MultiReader(strings.NewReader(before), iotest.ErrReader(fault)), limit); err != fault || got != nil {
			t.Errorf("after %d bytes: got %d bytes, %v, want the fault", len(before), len(got), err)
		}
	}
}

// endless is a record of this many bytes, and most is the memory in use when a
// reader was at its end.
type endless struct {
	left int
	most uint64
}

func (e *endless) Read(into []byte) (int, error) {
	if e.left == 0 {
		runtime.GC()
		var memory runtime.MemStats
		runtime.ReadMemStats(&memory)
		e.most = memory.HeapAlloc
		return 0, io.EOF
	}
	count := min(len(into), e.left)
	for index := range into[:count] {
		into[index] = 'n'
	}
	e.left -= count
	return count, nil
}

func TestReadTableDoesNotKeepALongRecordInMemory(t *testing.T) {
	read := func(size int) uint64 {
		record := &endless{left: size}
		if got, err := ReadTable(record, 1000); err == nil || !strings.HasSuffix(err.Error(), fmt.Sprintf("(%d bytes)", size)) || got != nil {
			t.Fatalf("got %d bytes, %v", len(got), err)
		}
		return record.most
	}
	if short, long := read(5000), read(64<<20); long > short+4<<20 {
		t.Fatalf("%d bytes in use at the end of a record of 64 MiB, and %d of one of 5000 bytes", long, short)
	}
}
