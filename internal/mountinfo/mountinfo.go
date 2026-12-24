// Package mountinfo reads the records of /proc/self/mountinfo, the table in
// which Linux lists every mount a process can see (proc_pid_mountinfo(5)).
// es/admission proves with them that ES's execution roots do not overlap,
// and internal/pathtrust follows a mount to the folder it comes from.
package mountinfo

import (
	"fmt"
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
	Root string
	// MountPoint is where the mount is, by its path for this process.
	MountPoint string
	// Type is the type of the file system, and Options are its own options,
	// separated by commas.
	Type    string
	Options string
}

// IsNamespace says that Root is the label of a namespace and not a path.
func (r Record) IsNamespace() bool { return r.Type == "nsfs" }

// ParseRecord reads one line of the table, without its line end. It refuses
// a line in any other form than the kernel's.
func ParseRecord(line string) (Record, error) {
	if line == "" {
		return Record{}, fmt.Errorf("mountinfo contains an empty record")
	}
	for index := 0; index < len(line); index++ {
		if line[index] < ' ' || line[index] == 0x7f {
			return Record{}, fmt.Errorf("mountinfo contains an invalid control byte")
		}
	}
	fields := strings.Fields(line)
	separator := -1
	for index, field := range fields {
		if field == "-" {
			if separator >= 0 {
				return Record{}, fmt.Errorf("mountinfo record contains multiple separators")
			}
			separator = index
		}
	}
	if separator < 6 || len(fields)-separator-1 != 3 {
		return Record{}, fmt.Errorf("mountinfo record is missing mandatory fields")
	}
	record := Record{Type: fields[separator+1], Options: fields[separator+3]}
	var err error
	if record.ID, err = strconv.ParseUint(fields[0], 10, 64); err != nil || record.ID == 0 {
		return Record{}, fmt.Errorf("mountinfo record has an invalid mount ID")
	}
	if record.ParentID, err = strconv.ParseUint(fields[1], 10, 64); err != nil || record.ParentID == 0 {
		return Record{}, fmt.Errorf("mountinfo record has an invalid parent ID")
	}
	if record.Major, record.Minor, err = parseDevice(fields[2]); err != nil {
		return Record{}, err
	}
	if record.MountPoint, err = decodePath(fields[4]); err != nil {
		return Record{}, err
	}
	for _, token := range append(append([]string{fields[5]}, fields[6:separator]...), fields[separator+1:]...) {
		if !validToken(token) {
			return Record{}, fmt.Errorf("mountinfo contains an invalid bounded token")
		}
	}
	if record.IsNamespace() {
		if !isNamespaceLabel(fields[3]) {
			return Record{}, fmt.Errorf("mountinfo nsfs root is not a supported namespace-object label")
		}
		record.Root = fields[3]
		return record, nil
	}
	if record.Root, err = decodePath(fields[3]); err != nil {
		return Record{}, err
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

func validToken(value string) bool {
	if value == "" {
		return false
	}
	for index := 0; index < len(value); index++ {
		if value[index] <= ' ' || value[index] == 0x7f {
			return false
		}
	}
	return true
}

func parseDevice(value string) (uint32, uint32, error) {
	parts := strings.Split(value, ":")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return 0, 0, fmt.Errorf("mountinfo record has an invalid device")
	}
	major, err := strconv.ParseUint(parts[0], 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("mountinfo record has an invalid device")
	}
	minor, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("mountinfo record has an invalid device")
	}
	return uint32(major), uint32(minor), nil
}

// decodePath undoes the kernel's escapes. A mount whose source was removed
// has a root that ends in "//deleted", which is no path, so it is refused.
func decodePath(value string) (string, error) {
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
	result := decoded.String()
	if strings.IndexByte(result, 0) >= 0 || !strings.HasPrefix(result, "/") || path.Clean(result) != result {
		return "", fmt.Errorf("mountinfo path is not absolute and component-clean")
	}
	return result, nil
}
