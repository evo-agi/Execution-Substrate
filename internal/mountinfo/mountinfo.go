// Package mountinfo reads the records of /proc/self/mountinfo, the table in
// which Linux lists every mount a process can see (proc_pid_mountinfo(5)).
// es/admission proves with them that ES's execution roots do not overlap,
// and internal/pathtrust follows a mount to the folder it comes from.
package mountinfo

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
)

// Record is one mount.
type Record struct {
	ID       uint64
	ParentID uint64
	// Major and Minor are the device of the file system that is mounted.
	Major uint32
	Minor uint32
	// Root is what is mounted: a folder or file of that file system, by its
	// path in it. "/" is the whole file system; a bind mount of something
	// below it shows another path. An nsfs mount holds no path but a
	// namespace, and Root is then its label, such as "net:[4026531833]".
	//
	// Root is empty when the kernel writes a path that nothing has: once the
	// source of a bind mount was removed or replaced ("/a//deleted"), and for a
	// cgroup outside the one that this process sees as the root ("/..").
	Root string
	// MountPoint is where the mount is, by its path for this process.
	MountPoint string
	// Type is the type of the file system, and Options are its own options,
	// separated by commas. Both are as the kernel writes them, with its
	// escapes.
	Type    string
	Options string
}

// IsNamespace says that Root is the label of a namespace and not a path.
func (r Record) IsNamespace() bool { return r.Type == "nsfs" }

// ParseRecord reads one line of the table, without its line end, and refuses
// a line that the kernel does not write so (show_mountinfo in its
// fs/proc_namespace.c). One space stands between two fields. In a name the
// kernel escapes a space, tab, line end and backslash, and leaves every other
// byte as it is, control bytes and the spaces of Unicode among them.
func ParseRecord(line string) (Record, error) {
	if line == "" {
		return Record{}, fmt.Errorf("mountinfo contains an empty record")
	}
	if strings.ContainsAny(line, "\x00\t\n") {
		return Record{}, fmt.Errorf("mountinfo contains an invalid control byte")
	}
	fields := strings.Split(line, " ")
	// Optional fields, none of them "-", follow the sixth field. The first
	// "-" after it ends them: the source, further on, can be "-" too.
	separator := 6
	for separator < len(fields) && fields[separator] != "-" {
		separator++
	}
	if len(fields) != separator+4 {
		return Record{}, fmt.Errorf("mountinfo record is missing mandatory fields")
	}
	// A mount can have an empty source, and no other field is ever empty.
	source := separator + 2
	for index, field := range fields {
		if field == "" && index != source {
			return Record{}, fmt.Errorf("mountinfo record has an empty field")
		}
	}
	record := Record{Type: fields[separator+1], Options: fields[separator+3]}
	var err error
	if record.ID, err = parseNumber(fields[0], 64); err != nil || record.ID == 0 {
		return Record{}, fmt.Errorf("mountinfo record has an invalid mount ID")
	}
	if record.ParentID, err = parseNumber(fields[1], 64); err != nil || record.ParentID == 0 {
		return Record{}, fmt.Errorf("mountinfo record has an invalid parent ID")
	}
	if record.Major, record.Minor, err = parseDevice(fields[2]); err != nil {
		return Record{}, err
	}
	if record.MountPoint, err = unescape(fields[4]); err != nil {
		return Record{}, err
	}
	if !isPath(record.MountPoint) {
		return Record{}, errNoPath
	}
	if record.IsNamespace() {
		if !isNamespaceLabel(fields[3]) {
			return Record{}, fmt.Errorf("mountinfo nsfs root is not a supported namespace-object label")
		}
		record.Root = fields[3]
		return record, nil
	}
	if record.Root, err = unescape(fields[3]); err != nil {
		return Record{}, err
	}
	if !strings.HasPrefix(record.Root, "/") {
		return Record{}, errNoPath
	}
	if !isPath(record.Root) {
		record.Root = ""
	}
	return record, nil
}

func isNamespaceLabel(value string) bool {
	for _, kind := range [...]string{"mnt", "net", "uts", "ipc", "pid", "user", "cgroup", "time"} {
		label, found := strings.CutPrefix(value, kind+":[")
		if !found {
			continue
		}
		digits, closed := strings.CutSuffix(label, "]")
		if !closed || digits == "" || (len(digits) > 1 && digits[0] == '0') {
			return false
		}
		for index := 0; index < len(digits); index++ {
			if digits[index] < '0' || digits[index] > '9' {
				return false
			}
		}
		return true
	}
	return false
}

func parseDevice(value string) (uint32, uint32, error) {
	first, second, _ := strings.Cut(value, ":")
	major, majorErr := parseNumber(first, 32)
	minor, minorErr := parseNumber(second, 32)
	if majorErr != nil || minorErr != nil {
		return 0, 0, fmt.Errorf("mountinfo record has an invalid device")
	}
	return uint32(major), uint32(minor), nil
}

// parseNumber reads a number of at most so many bits in the one way that the
// kernel writes it: without a sign and without a zero in front.
func parseNumber(value string, bits int) (uint64, error) {
	number, err := strconv.ParseUint(value, 10, bits)
	if err != nil {
		return 0, err
	}
	if strconv.FormatUint(number, 10) != value {
		return 0, strconv.ErrSyntax
	}
	return number, nil
}

var errNoPath = errors.New("mountinfo path is not absolute and component-clean")

func isPath(value string) bool {
	return strings.HasPrefix(value, "/") && path.Clean(value) == value
}

// unescape undoes the kernel's four escapes.
func unescape(value string) (string, error) {
	var decoded strings.Builder
	decoded.Grow(len(value))
	for index := 0; index < len(value); index++ {
		if value[index] != '\\' {
			decoded.WriteByte(value[index])
			continue
		}
		if index+3 >= len(value) {
			return "", fmt.Errorf("mountinfo path contains a truncated escape")
		}
		escape := value[index : index+4]
		switch escape {
		case `\040`:
			decoded.WriteByte(' ')
		case `\011`:
			decoded.WriteByte('\t')
		case `\012`:
			decoded.WriteByte('\n')
		case `\134`:
			decoded.WriteByte('\\')
		default:
			return "", fmt.Errorf("mountinfo path contains an unsupported escape")
		}
		index += 3
	}
	return decoded.String(), nil
}

// ReadTable reads the whole table, and refuses one of more than limit bytes: a
// path in it can be of any length. The refusal shows the longest record, so
// that an operator finds that mount.
func ReadTable(table io.Reader, limit int) ([]byte, error) {
	var content []byte
	var record, longest ends
	for reader := bufio.NewReader(table); ; {
		part, err := reader.ReadSlice('\n')
		if len(content) <= limit {
			content = append(content, part...)
		}
		record.add(bytes.TrimSuffix(part, []byte("\n")))
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil && err != io.EOF {
			return nil, err
		}
		if record.length > longest.length {
			longest = record
		}
		record = ends{}
		if len(content) > limit {
			return nil, fmt.Errorf("the table of mounts is longer than %d bytes: unmount what its longest record names, %s", limit, longest)
		}
		if err == io.EOF {
			return content, nil
		}
	}
}

// ends are the length of a text and its first and last bytes.
type ends struct {
	length      int
	first, last []byte
}

func (e *ends) add(part []byte) {
	const most = 200
	e.length += len(part)
	e.first = append(e.first, part[:min(len(part), most-len(e.first))]...)
	e.last = append(e.last, part...)
	e.last = e.last[max(0, len(e.last)-most):]
}

func (e ends) String() string {
	if e.length == len(e.first) {
		return fmt.Sprintf("%q", e.first)
	}
	return fmt.Sprintf("%q ... %q (%d bytes)", e.first, e.last, e.length)
}
