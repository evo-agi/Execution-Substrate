package mountinfo

import (
	"fmt"
	"math/rand"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// These lines are as Linux 6.18 wrote them, but for the IDs and folders.
func TestParseRecordReadsNamesAsTheKernelWritesThem(t *testing.T) {
	for line, want := range map[string]Record{
		"58 28 0:44 / /srv/a\u00a0b rw,nosuid - fuse /src rw,user_id=1000": {
			ID: 58, ParentID: 28, Minor: 44, Root: "/", MountPoint: "/srv/a\u00a0b", Type: "fuse", Options: "rw,user_id=1000"},
		"81 28 254:0 /x\u2003y\u0085z /srv/c rw - ext4 /dev/vda rw": {
			ID: 81, ParentID: 28, Major: 254, Root: "/x\u2003y\u0085z", MountPoint: "/srv/c", Type: "ext4", Options: "rw"},
		"70 28 0:56 / /srv/c rw - fuse a\u00a0b rw,user_id=1000": {
			ID: 70, ParentID: 28, Minor: 56, Root: "/", MountPoint: "/srv/c", Type: "fuse", Options: "rw,user_id=1000"},
		"68 28 0:54 / /srv/c rw - fuse.s\u2003t /src rw,user_id=1000": {
			ID: 68, ParentID: 28, Minor: 54, Root: "/", MountPoint: "/srv/c", Type: "fuse.s\u2003t", Options: "rw,user_id=1000"},
		"62 28 0:48 /\x02 /srv/m\x01\r\v\x1f\x7fx rw - fuse a\x01\rb rw,user_id=1000": {
			ID: 62, ParentID: 28, Minor: 48, Root: "/\x02", MountPoint: "/srv/m\x01\r\v\x1f\x7fx", Type: "fuse", Options: "rw,user_id=1000"},
		"67 28 0:53 / /srv/m\xa0\xff rw - fuse /src rw,user_id=1000": {
			ID: 67, ParentID: 28, Minor: 53, Root: "/", MountPoint: "/srv/m\xa0\xff", Type: "fuse", Options: "rw,user_id=1000"},
		`74 28 0:60 / /srv/#\134040\011\012 rw - fuse a\043\040b rw,user_id=1000`: {
			ID: 74, ParentID: 28, Minor: 60, Root: "/", MountPoint: "/srv/#\\040\t\n", Type: "fuse", Options: "rw,user_id=1000"},
		"71 28 0:57 / /srv/- rw shared:7 master:3 - fuse - rw,user_id=1000": {
			ID: 71, ParentID: 28, Minor: 57, Root: "/", MountPoint: "/srv/-", Type: "fuse", Options: "rw,user_id=1000"},
		"77 28 0:63 / /srv/c rw,relatime - tmpfs  rw": {
			ID: 77, ParentID: 28, Minor: 63, Root: "/", MountPoint: "/srv/c", Type: "tmpfs", Options: "rw"},
	} {
		if got, err := ParseRecord(line); err != nil || got != want {
			t.Errorf("%q:\ngot  %+v, %v\nwant %+v", line, got, err, want)
		}
	}
}

func TestParseRecordRefusesWhatTheKernelDoesNotWrite(t *testing.T) {
	const good = "36 35 98:7 /a /mnt/c rw shared:1 - ext3 /dev/root rw"
	if _, err := ParseRecord(good); err != nil {
		t.Fatal(err)
	}
	fields := strings.Split(good, " ")
	with := func(index int, value string) string {
		changed := slices.Clone(fields)
		changed[index] = value
		return strings.Join(changed, " ")
	}
	const (
		control   = "mountinfo contains an invalid control byte"
		mandatory = "mountinfo record is missing mandatory fields"
		empty     = "mountinfo record has an empty field"
		unclean   = "mountinfo path is not absolute and component-clean"
		escape    = "mountinfo path contains an unsupported escape"
		truncated = "mountinfo path contains a truncated escape"
	)
	refused := func(line, want string) {
		t.Helper()
		if got, err := ParseRecord(line); err == nil || err.Error() != want || got != (Record{}) {
			t.Errorf("%q: got %+v, %v\nwant %s", line, got, err, want)
		}
	}
	refused("", "mountinfo contains an empty record")
	refused(" "+good, empty)
	refused(good+" ", mandatory)
	refused(strings.Replace(good, "rw shared", "rw  shared", 1), empty)
	refused(strings.Replace(good, "- ext3", "-  ext3", 1), mandatory)
	refused(with(7, "x"), mandatory)                               // no separator
	refused("36 35 98:7 /a /mnt/c - ext3 /dev/root rw", mandatory) // no mount options
	refused(strings.TrimSuffix(good, " rw"), mandatory)            // no options of the file system
	refused(good+" rw", mandatory)                                 // one field too many
	refused(good+" - ext3 /dev/root rw", mandatory)                // twice
	for index := range fields {
		switch index {
		case 7: // the separator
			refused(with(index, ""), mandatory)
		case 9: // the source, which can be empty
		default:
			refused(with(index, ""), empty)
		}
		for _, char := range []string{"\x00", "\t", "\n"} {
			refused(with(index, fields[index]+char), control)
			refused(with(index, char+fields[index]), control)
		}
	}
	for _, number := range []string{"0", "036", "+36", "-36", "3_6", "0x24", "36.", "\u0663", "18446744073709551616"} {
		refused(with(0, number), "mountinfo record has an invalid mount ID")
		refused(with(1, number), "mountinfo record has an invalid parent ID")
	}
	for _, device := range []string{"98", "98:", ":7", ":", "98:7:", "98:7:1", "098:7", "98:07", "00:7", "+98:7", "98:+7", "-98:7", "4294967296:7", "98:4294967296"} {
		refused(with(2, device), "mountinfo record has an invalid device")
	}
	for _, name := range []string{"//a", "/a/", "/a//b", "/a/.", "/a/../b", "/a//deleted"} {
		refused(with(4, name), unclean)
	}
	for _, index := range []int{3, 4} {
		for name, want := range map[string]string{
			"a": unclean, "./a": unclean, "../a": unclean, "a//deleted": unclean,
			`/a\043`: escape, `/a\400`: escape, `/a\x20`: escape, `\057a`: escape, `/a\0400\`: truncated, `/a\04`: truncated, `/a\`: truncated,
		} {
			refused(with(index, name), want)
		}
	}
	for index, largest := range map[int]string{0: "18446744073709551615", 1: "18446744073709551615", 2: "4294967295:4294967295"} {
		if _, err := ParseRecord(with(index, largest)); err != nil {
			t.Errorf("field %d %s: %v", index, largest, err)
		}
	}
}

// kernelEscape writes text as the kernel's seq_escape and mangle_path do.
func kernelEscape(text, which string) string {
	var out strings.Builder
	for index := 0; index < len(text); index++ {
		if strings.IndexByte(which, text[index]) >= 0 {
			fmt.Fprintf(&out, `\%03o`, text[index])
		} else {
			out.WriteByte(text[index])
		}
	}
	return out.String()
}

// pieces are what a name can hold that a reader could take for something else.
var pieces = []string{" ", "\t", "\n", `\`, `\040`, "040", "-", " - ", "#", "\r", "\v", "\f", "\x01", "\x1c", "\x1f", "\x7f",
	"\u0085", "\u00a0", "\u1680", "\u2003", "\u2028", "\u2029", "\u202f", "\u205f", "\u3000", "\ufeff", "\x85", "\xa0", "\xff", "a", "B", ".", ",", ":", "[", "0", "7"}

func randomText(random *rand.Rand, most int) string {
	var out strings.Builder
	for range random.Intn(most + 1) {
		out.WriteString(pieces[random.Intn(len(pieces))])
	}
	return out.String()
}

func randomPath(random *rand.Rand) string {
	result := "/"
	for range random.Intn(4) {
		if name := randomText(random, 5); name != "" {
			result = path.Join(result, name)
		}
	}
	return result
}

// randomRecord is a record and the line that the kernel's show_mountinfo
// writes for it.
func randomRecord(random *rand.Rand) (Record, string) {
	record := Record{
		ID: 1 + random.Uint64()>>random.Intn(64), ParentID: 1 + random.Uint64()>>random.Intn(64),
		Major: random.Uint32() >> random.Intn(33), Minor: random.Uint32() >> random.Intn(33),
		Root: randomPath(random), MountPoint: randomPath(random), Options: "rw",
	}
	const inPath = " \t\n\\"
	inSource := inPath
	if random.Intn(2) == 0 {
		inSource += "#" // since Linux 6.1
	}
	root := kernelEscape(record.Root, inPath)
	switch random.Intn(6) { // a root that is no path
	case 0:
		root, record.Root = root+"//deleted", ""
	case 1:
		root, record.Root = "/.."+root, ""
	}
	switch random.Intn(3) {
	case 0:
		record.Type = "ext4"
	case 1:
		record.Type = "fuse." + kernelEscape(randomText(random, 4), inSource)
		record.Options += fmt.Sprintf(",user_id=%d", random.Intn(3000))
	case 2:
		record.Type, record.Root = "nsfs", fmt.Sprintf("net:[%d]", random.Uint32())
		root = record.Root
	}
	options, optional := [...]string{"rw", "ro,nosuid"}[random.Intn(2)], [...]string{"", " shared:1", " shared:12 master:3 propagate_from:2", " unbindable"}[random.Intn(4)]
	return record, fmt.Sprintf("%d %d %d:%d %s %s %s%s - %s %s %s", record.ID, record.ParentID, record.Major, record.Minor,
		root, kernelEscape(record.MountPoint, inPath), options, optional, record.Type, kernelEscape(randomText(random, 5), inSource), record.Options)
}

// kernelLine is the form of a line, written down a second time and apart from
// ParseRecord: the reference that the tests below hold it to.
var kernelLine = func() *regexp.Regexp {
	const (
		number   = `(0|[1-9][0-9]*)`
		token    = `[^ \t\n\x00]+`
		pathname = `((?:[^ \t\n\x00\\]|\\040|\\011|\\012|\\134)+)`
		optional = `(?: (?:[^ \t\n\x00-][^ \t\n\x00]*|-` + token + `))*`
	)
	return regexp.MustCompile(`^` + number + ` ` + number + ` ` + number + `:` + number + ` ` + pathname + ` ` + pathname +
		` ` + token + optional + ` - (` + token + `) [^ \t\n\x00]* (` + token + `)$`)
}()

var kernelLabel = regexp.MustCompile(`^(mnt|net|uts|ipc|pid|user|cgroup|time):\[(0|[1-9][0-9]*)\]$`)

func referenceRecord(line string) (Record, bool) {
	found := kernelLine.FindStringSubmatch(line)
	if found == nil {
		return Record{}, false
	}
	var numbers [4]uint64
	for index, bits := range [4]int{64, 64, 32, 32} {
		var err error
		if numbers[index], err = strconv.ParseUint(found[1+index], 10, bits); err != nil {
			return Record{}, false
		}
	}
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace
	clean := func(name string) bool {
		if name == "/" {
			return true
		}
		parts := strings.Split(name, "/")
		return len(parts) > 1 && parts[0] == "" && !slices.ContainsFunc(parts[1:], func(part string) bool { return part == "" || part == "." || part == ".." })
	}
	record := Record{ID: numbers[0], ParentID: numbers[1], Major: uint32(numbers[2]), Minor: uint32(numbers[3]),
		Root: unescape(found[5]), MountPoint: unescape(found[6]), Type: found[7], Options: found[8]}
	rootFits := record.Root[0] == '/'
	if record.Type == "nsfs" {
		record.Root, rootFits = found[5], kernelLabel.MatchString(found[5])
	} else if !clean(record.Root) {
		record.Root = ""
	}
	return record, record.ID != 0 && record.ParentID != 0 && rootFits && clean(record.MountPoint)
}

func agreesWithTheReference(t *testing.T, line string) (accepted bool) {
	t.Helper()
	want, accepted := referenceRecord(line)
	if !accepted {
		want = Record{}
	}
	if got, err := ParseRecord(line); got != want || (err == nil) != accepted {
		t.Fatalf("%q:\ngot  %+v, %v\nwant %+v, accepted: %v", line, got, err, want, accepted)
	}
	return accepted
}

// ParseRecord gives back what the kernel wrote, whatever the names are, and
// says the same as the reference about lines that are nearly the kernel's.
func TestParseRecordAgreesWithTheReferenceOnRandomLines(t *testing.T) {
	seed := rand.Int63()
	t.Logf("seed %d", seed)
	random := rand.New(rand.NewSource(seed))
	accepted, refused := 0, 0
	for range 40000 {
		want, line := randomRecord(random)
		if got, err := ParseRecord(line); err != nil || got != want {
			t.Fatalf("%q:\ngot  %+v, %v\nwant %+v", line, got, err, want)
		}
		if !agreesWithTheReference(t, line) {
			t.Fatalf("the reference refuses the kernel's own line %q", line)
		}
		for range 1 + random.Intn(3) {
			from := random.Intn(len(line) + 1)
			to := min(len(line), from+random.Intn(3))
			line = line[:from] + randomText(random, 1) + line[to:]
		}
		if agreesWithTheReference(t, line) {
			accepted++
		} else {
			refused++
		}
	}
	if accepted < 1000 || refused < 1000 {
		t.Fatalf("%d changed lines accepted and %d refused: too few of one kind to show anything", accepted, refused)
	}
}

func FuzzParseRecordAgreesWithTheReference(f *testing.F) {
	random := rand.New(rand.NewSource(1))
	for range 50 {
		_, line := randomRecord(random)
		f.Add(line)
	}
	f.Fuzz(func(t *testing.T, line string) { agreesWithTheReference(t, line) })
}
