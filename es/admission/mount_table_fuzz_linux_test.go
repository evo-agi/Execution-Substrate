//go:build linux

package admission

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type mountTableFuzzExpected struct {
	mountID        uint64
	parentID       uint64
	major          uint32
	minor          uint32
	rootKind       linuxMountInfoRootKind
	rootValue      string
	mountPoint     string
	filesystemType string
}

func mountTableFuzzByte(data []byte, at *int) byte {
	if *at >= len(data) {
		return 0
	}
	value := data[*at]
	*at = *at + 1
	return value
}

func mountTableFuzzToken(data []byte, at *int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789:._/,-+"
	length := 1 + int(mountTableFuzzByte(data, at)%8)
	var token strings.Builder
	token.WriteByte('t')
	for i := 0; i < length; i++ {
		index := int(mountTableFuzzByte(data, at)) % len(alphabet)
		token.WriteByte(alphabet[index])
	}
	return token.String()
}

func mountTableFuzzNSFSRoot(data []byte, at *int) string {
	kinds := [...]string{"mnt", "net", "uts", "ipc", "pid", "user", "cgroup", "time"}
	kind := kinds[int(mountTableFuzzByte(data, at))%len(kinds)]
	switch int(mountTableFuzzByte(data, at)) % 6 {
	case 0:
		return kind + ":[0]"
	case 1:
		return kind + ":[1]"
	case 2:
		return kind + ":[10]"
	case 3:
		return kind + ":[4096]"
	case 4:
		return fmt.Sprintf("%s:[%d]", kind, 123456789+int(mountTableFuzzByte(data, at)))
	default:
		return kind + ":[999999999999]"
	}
}

// mountTableFuzzEscapedPath returns an escaped mountinfo path token and the
// path it decodes to. The path is absolute and component-clean; its names may
// hold spaces, tabs, newlines and backslashes, written as \040, \011, \012 and
// \134.
func mountTableFuzzEscapedPath(data []byte, at *int) (string, string) {
	const firstAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.- \\\t\n"
	depth := 1 + int(mountTableFuzzByte(data, at)%3)
	components := make([]string, 0, depth)
	for d := 0; d < depth; d++ {
		length := 1 + int(mountTableFuzzByte(data, at)%6)
		var component strings.Builder
		for j := 0; j < length; j++ {
			if j == 0 {
				index := int(mountTableFuzzByte(data, at)) % len(firstAlphabet)
				component.WriteByte(firstAlphabet[index])
				continue
			}
			index := int(mountTableFuzzByte(data, at)) % len(alphabet)
			component.WriteByte(alphabet[index])
		}
		components = append(components, component.String())
	}
	decoded := "/" + strings.Join(components, "/")
	var encoded strings.Builder
	for index := 0; index < len(decoded); index++ {
		switch decoded[index] {
		case ' ':
			encoded.WriteString(`\040`)
		case '\t':
			encoded.WriteString(`\011`)
		case '\n':
			encoded.WriteString(`\012`)
		case '\\':
			encoded.WriteString(`\134`)
		default:
			encoded.WriteByte(decoded[index])
		}
	}
	return encoded.String(), decoded
}

// mountTableFuzzTable builds a valid mount table and the fields that must come
// back from parseLinuxMountInfo.
func mountTableFuzzTable(data []byte) ([]byte, []mountTableFuzzExpected, []string) {
	at := 0
	count := 1 + int(mountTableFuzzByte(data, &at)%6)
	lines := make([]string, 0, count)
	expected := make([]mountTableFuzzExpected, 0, count)
	for index := 0; index < count; index++ {
		mountID := uint64(index + 1)
		parentID := mountID
		if index > 0 {
			parentID = 1000 + uint64(mountTableFuzzByte(data, &at))
			if mountTableFuzzByte(data, &at)%4 != 0 {
				parentID = 1 + uint64(mountTableFuzzByte(data, &at))%uint64(index)
			}
		}
		major := uint32(mountTableFuzzByte(data, &at))<<8 | uint32(mountTableFuzzByte(data, &at))
		minor := uint32(mountTableFuzzByte(data, &at))<<8 | uint32(mountTableFuzzByte(data, &at))
		mountPointToken, mountPoint := "/", "/"
		if index > 0 {
			mountPointToken, mountPoint = mountTableFuzzEscapedPath(data, &at)
		}
		var rootToken, rootValue, filesystemType string
		var rootKind linuxMountInfoRootKind
		if mountTableFuzzByte(data, &at)%5 == 0 {
			rootToken = mountTableFuzzNSFSRoot(data, &at)
			rootValue = rootToken
			rootKind = linuxMountInfoRootNamespaceObject
			filesystemType = "nsfs"
		} else {
			rootToken, rootValue = mountTableFuzzEscapedPath(data, &at)
			rootKind = linuxMountInfoRootPathname
			filesystemType = mountTableFuzzToken(data, &at)
		}
		mountOptions := mountTableFuzzToken(data, &at)
		optionalCount := int(mountTableFuzzByte(data, &at) % 3)
		fields := []string{
			fmt.Sprintf("%d", mountID),
			fmt.Sprintf("%d", parentID),
			fmt.Sprintf("%d:%d", major, minor),
			rootToken,
			mountPointToken,
			mountOptions,
		}
		for optional := 0; optional < optionalCount; optional++ {
			fields = append(fields, mountTableFuzzToken(data, &at))
		}
		fields = append(fields, "-", filesystemType, mountTableFuzzToken(data, &at), mountTableFuzzToken(data, &at))
		lines = append(lines, strings.Join(fields, " "))
		expected = append(expected, mountTableFuzzExpected{
			mountID:        mountID,
			parentID:       parentID,
			major:          major,
			minor:          minor,
			rootKind:       rootKind,
			rootValue:      rootValue,
			mountPoint:     mountPoint,
			filesystemType: filesystemType,
		})
	}
	return []byte(strings.Join(lines, "\n") + "\n"), expected, lines
}

func mountTableFuzzCheckRecords(t *testing.T, payload []byte, records []linuxMountInfoRecord, expected []mountTableFuzzExpected) {
	t.Helper()
	if len(records) != len(expected) {
		t.Fatalf("valid generated table of %d bytes gave %d records, want %d: %q", len(payload), len(records), len(expected), payload)
	}
	for index := range expected {
		want := expected[index]
		got := records[index]
		if got.mountID != want.mountID || got.parentID != want.parentID || got.major != want.major || got.minor != want.minor {
			t.Fatalf("valid table record %d identity = %+v, want %+v: %q", index, got, want, payload)
		}
		if got.root.kind != want.rootKind || got.root.value != want.rootValue || got.mountPoint != want.mountPoint || got.filesystemType != want.filesystemType {
			t.Fatalf("valid table record %d fields = %+v, want %+v: %q", index, got, want, payload)
		}
	}
}

func mountTableFuzzExpectRefusal(t *testing.T, payload []byte, label string, wantSubstring string) {
	t.Helper()
	records, err := parseLinuxMountInfo(payload)
	if err == nil {
		t.Fatalf("%s mutation of %q was accepted with %d records", label, payload, len(records))
	}
	if strings.Contains(err.Error(), wantSubstring) {
		return
	}
	t.Fatalf("%s mutation of %q refused with %q, want %q", label, payload, err.Error(), wantSubstring)
}

func mountTableFuzzSeeds() [][]byte {
	return [][]byte{
		[]byte("1 1 8:1 / / rw - ext4 /dev/root rw\n"),
		[]byte("1 1 8:1 /source\\040space /view\\040space rw - ext4 /dev/root rw\n2 1 8:1 /source\\011tab /view\\012newline shared:1 - ext4 /dev/root rw\n"),
		[]byte("1 1 8:1 /source\\134slash /view\\134040literal rw - ext4 /dev/root rw\n"),
		[]byte("1 1 0:4 mnt:[101] /run/ns/mnt rw - nsfs nsfs rw\n2 1 0:4 net:[0] /run/ns/net rw - nsfs nsfs rw\n"),
		[]byte("1 1 8:1 / / rw - ext4 /dev/root\n"),
		[]byte("1 1 8:1 / / rw - ext4 /dev/root rw -\n"),
		[]byte("1 1 8:1 / / rw - ext4 /dev/root rw\n1 1 8:1 / /other rw - ext4 /dev/root rw\n"),
		[]byte("1 1 8:1 / / rw - ext4 /dev/root rw"),
		[]byte("1 1 8:1 /bad\\999 / rw - ext4 /dev/root rw\n"),
		[]byte("1 1 8:1 / / rw - ext4 /dev/\x00root rw\n"),
		[]byte("abc def ghi\n"),
		[]byte(""),
	}
}

func mountTableFuzzAllocatedBytes() uint64 {
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.TotalAlloc
}

func mountTableFuzzAllocationLimit(inputLen int) uint64 {
	return uint64(64<<20) + 256*uint64(inputLen)
}

// mountTableFuzzWriteStats records the fuzz counters while fuzzing when
// ES_FUZZ_ACCEPT_STATS names a directory for the report's accepted share.
func mountTableFuzzWriteStats(total *atomic.Uint64, acceptedRaw *atomic.Uint64, acceptedGenerated *atomic.Uint64) {
	dir := os.Getenv("ES_FUZZ_ACCEPT_STATS")
	if dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "mount table fuzz stats directory: %v\n", err)
		return
	}
	path := filepath.Join(dir, fmt.Sprintf("table-%d.stats", os.Getpid()))
	write := func() {
		text := fmt.Sprintf("total=%d accepted_raw=%d accepted_generated=%d\n",
			total.Load(), acceptedRaw.Load(), acceptedGenerated.Load())
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "mount table fuzz stats file: %v\n", err)
		}
	}
	write()
	go func() {
		for {
			time.Sleep(100 * time.Millisecond)
			write()
		}
	}()
}

// FuzzMountTableReader checks the Linux mount table reader on arbitrary bytes
// and on valid tables built from the fuzzer's bytes whose names hold spaces
// and other escaped characters:
//
//   - no input makes parseLinuxMountInfo panic, hang or allocate out of
//     proportion to the input and the mount table limits;
//   - what is accepted has the fields that were put into the generated table;
//   - a generated table changed by dropping a field, adding a second separator
//     or repeating a mount ID is refused for that reason.
func FuzzMountTableReader(f *testing.F) {
	seeds := mountTableFuzzSeeds()
	acceptedRaw, acceptedGenerated := 0, 0
	for _, seed := range seeds {
		f.Add(seed)
		if _, err := parseLinuxMountInfo(seed); err == nil {
			acceptedRaw++
		}
		payload, expected, _ := mountTableFuzzTable(seed)
		if records, err := parseLinuxMountInfo(payload); err == nil && len(records) == len(expected) {
			acceptedGenerated++
		}
	}
	if acceptedRaw == 0 {
		f.Fatal("no first mount table was accepted as raw input")
	}
	if acceptedGenerated == 0 {
		f.Fatal("no first generated mount table was accepted")
	}

	var totalInputs atomic.Uint64
	var acceptedRawInputs atomic.Uint64
	var acceptedGeneratedInputs atomic.Uint64
	mountTableFuzzWriteStats(&totalInputs, &acceptedRawInputs, &acceptedGeneratedInputs)
	f.Fuzz(func(t *testing.T, data []byte) {
		totalInputs.Add(1)
		before := mountTableFuzzAllocatedBytes()
		_, rawErr := parseLinuxMountInfo(data)
		if rawErr == nil {
			acceptedRawInputs.Add(1)
		}
		payload, expected, lines := mountTableFuzzTable(data)
		records, err := parseLinuxMountInfo(payload)
		if err != nil {
			t.Fatalf("valid generated table was refused: %v: %q", err, payload)
		}
		acceptedGeneratedInputs.Add(1)
		mountTableFuzzCheckRecords(t, payload, records, expected)

		lastIndex := len(lines) - 1
		fields := strings.Fields(lines[lastIndex])
		missingFields := append([]string(nil), fields[:len(fields)-1]...)
		missingLines := append([]string(nil), lines...)
		missingLines[lastIndex] = strings.Join(missingFields, " ")
		missingPayload := []byte(strings.Join(missingLines, "\n") + "\n")
		mountTableFuzzExpectRefusal(t, missingPayload, "missing-field", "missing mandatory fields")

		twoSeparatorLines := append([]string(nil), lines...)
		twoSeparatorLines[lastIndex] = lines[lastIndex] + " -"
		twoSeparatorPayload := []byte(strings.Join(twoSeparatorLines, "\n") + "\n")
		mountTableFuzzExpectRefusal(t, twoSeparatorPayload, "two-separators", "multiple separators")

		duplicatePayload := []byte(strings.Join(append(append([]string(nil), lines...), lines[lastIndex]), "\n") + "\n")
		mountTableFuzzExpectRefusal(t, duplicatePayload, "duplicate-id", "duplicate mount ID")

		allocated := mountTableFuzzAllocatedBytes() - before
		if allowed := mountTableFuzzAllocationLimit(len(data)); allocated > allowed {
			t.Fatalf("reading %d input bytes allocated %d bytes, more than %d", len(data), allocated, allowed)
		}
	})
}
