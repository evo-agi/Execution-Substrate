package mountinfo

import (
	"fmt"
	"strings"
	"testing"
)

func SharedTrustRulesEscapePath(path string) string {
	return strings.NewReplacer(`\`, `\134`, " ", `\040`, "\t", `\011`, "\n", `\012`).Replace(path)
}

func SharedTrustRulesFormatRecord(record Record) string {
	root := record.Root
	switch {
	case root == "":
		root = "//deleted" // no path: any root of that kind reads back the same
	case !record.IsNamespace():
		root = SharedTrustRulesEscapePath(root)
	}
	mountPoint := SharedTrustRulesEscapePath(record.MountPoint)
	return fmt.Sprintf("%d %d %d:%d %s %s rw - %s none %s",
		record.ID, record.ParentID, record.Major, record.Minor, root, mountPoint, record.Type, record.Options)
}

func SharedTrustRulesParseRefusal(t *testing.T, line, want string) {
	t.Helper()
	got, err := ParseRecord(line)
	if err == nil {
		t.Fatalf("ParseRecord(%q) = %+v, want a refusal", line, got)
	}
	t.Logf("refusal of %q: %v", line, err)
	if got != (Record{}) {
		t.Fatalf("ParseRecord(%q) returned %+v with its error, want the zero record", line, got)
	}
	if want == "" {
		return
	}
	if err.Error() != want {
		t.Fatalf("ParseRecord(%q) refused with another error; want %q", line, want)
	}
}

func TestSharedTrustRulesParseRecordAcceptsKernelForm(t *testing.T) {
	cases := []struct {
		name string
		line string
		want Record
	}{
		{
			"minimal record",
			"1 1 8:1 / / rw - ext4 /dev/root rw",
			Record{ID: 1, ParentID: 1, Major: 8, Minor: 1, Root: "/", MountPoint: "/", Type: "ext4", Options: "rw"},
		},
		{
			"largest ids and device numbers",
			"4294967297 4294967296 4294967295:4294967295 / / rw - ext4 none rw",
			Record{ID: 4294967297, ParentID: 4294967296, Major: 4294967295, Minor: 4294967295,
				Root: "/", MountPoint: "/", Type: "ext4", Options: "rw"},
		},
		{
			"all four escapes and optional fields",
			`36 35 98:7 /a\040b\011c\012d\134e /mnt/x\040y rw,noatime shared:1 - ext3 /dev/root rw,errors=continue`,
			Record{ID: 36, ParentID: 35, Major: 98, Minor: 7, Root: "/a b\tc\nd\\e", MountPoint: "/mnt/x y",
				Type: "ext3", Options: "rw,errors=continue"},
		},
		{
			"escapes at the end of both paths",
			`36 35 98:7 /a\040 /mnt/b\134 rw - ext3 /dev/root rw`,
			Record{ID: 36, ParentID: 35, Major: 98, Minor: 7, Root: "/a ", MountPoint: `/mnt/b\`,
				Type: "ext3", Options: "rw"},
		},
		{
			"unknown bounded optional fields",
			"7 99 8:1 / / rw shared:1 future:value - ext4 /dev/root rw",
			Record{ID: 7, ParentID: 99, Major: 8, Minor: 1, Root: "/", MountPoint: "/", Type: "ext4", Options: "rw"},
		},
		{
			"fuse file system with a zero major",
			"41 36 0:52 / /srv/remote rw,nosuid,nodev shared:9 master:2 - fuse.sshfs host: rw,user_id=1000",
			Record{ID: 41, ParentID: 36, Major: 0, Minor: 52, Root: "/", MountPoint: "/srv/remote",
				Type: "fuse.sshfs", Options: "rw,user_id=1000"},
		},
		{
			"removed source",
			"43 36 98:7 /a//deleted /mnt/a rw - ext3 /dev/root rw",
			Record{ID: 43, ParentID: 36, Major: 98, Minor: 7, MountPoint: "/mnt/a", Type: "ext3", Options: "rw"},
		},
		{
			"root with doubled slash",
			"1 1 8:1 /a//b / rw - ext4 /dev/root rw",
			Record{ID: 1, ParentID: 1, Major: 8, Minor: 1, MountPoint: "/", Type: "ext4", Options: "rw"},
		},
		{
			"root with dot",
			"1 1 8:1 /a/./b / rw - ext4 /dev/root rw",
			Record{ID: 1, ParentID: 1, Major: 8, Minor: 1, MountPoint: "/", Type: "ext4", Options: "rw"},
		},
		{
			"root with dotdot",
			"1 1 8:1 /a/../b / rw - ext4 /dev/root rw",
			Record{ID: 1, ParentID: 1, Major: 8, Minor: 1, MountPoint: "/", Type: "ext4", Options: "rw"},
		},
	}
	for _, test := range cases {
		t.Run("SharedTrustRules "+test.name, func(t *testing.T) {
			got, err := ParseRecord(test.line)
			if err != nil {
				t.Fatalf("ParseRecord(%q): %v", test.line, err)
			}
			if got != test.want {
				t.Fatalf("ParseRecord(%q) = %+v, want %+v", test.line, got, test.want)
			}
			written := SharedTrustRulesFormatRecord(got)
			again, err := ParseRecord(written)
			if err != nil || again != got {
				t.Fatalf("round trip of %q through %q = %+v, %v; want %+v", test.line, written, again, err, got)
			}
		})
	}
}

func TestSharedTrustRulesParseRecordAcceptsEveryNamespaceLabel(t *testing.T) {
	labels := []string{
		"mnt:[101]", "net:[202]", "uts:[303]", "ipc:[404]", "pid:[505]",
		"user:[606]", "cgroup:[707]", "time:[808]", "mnt:[190]", "mnt:[0]",
	}
	for _, label := range labels {
		t.Run("SharedTrustRules "+label, func(t *testing.T) {
			line := "42 36 0:4 " + label + ` /run/ns/x\040y rw - nsfs nsfs rw`
			got, err := ParseRecord(line)
			if err != nil {
				t.Fatalf("ParseRecord(%q): %v", line, err)
			}
			want := Record{ID: 42, ParentID: 36, Minor: 4, Root: label, MountPoint: "/run/ns/x y", Type: "nsfs", Options: "rw"}
			if got != want {
				t.Fatalf("ParseRecord(%q) = %+v, want %+v", line, got, want)
			}
			if !got.IsNamespace() {
				t.Fatalf("ParseRecord(%q).IsNamespace() = false", line)
			}
			written := SharedTrustRulesFormatRecord(got)
			again, err := ParseRecord(written)
			if err != nil || again != got {
				t.Fatalf("round trip of %q through %q = %+v, %v; want %+v", line, written, again, err, got)
			}
		})
	}
}

func TestSharedTrustRulesParseRecordRefusesMalformedLines(t *testing.T) {
	const (
		control     = "mountinfo contains an invalid control byte"
		mandatory   = "mountinfo record is missing mandatory fields"
		badID       = "mountinfo record has an invalid mount ID"
		badParent   = "mountinfo record has an invalid parent ID"
		badDevice   = "mountinfo record has an invalid device"
		badPath     = "mountinfo path is not absolute and component-clean"
		truncated   = "mountinfo path contains a truncated escape"
		unsupported = "mountinfo path contains an unsupported escape"
		badLabel    = "mountinfo nsfs root is not a supported namespace-object label"
	)
	cases := []struct {
		name string
		line string
		want string
	}{
		{"empty line", "", ""},
		{"NUL in root", "36 35 98:7 /a\x00b / rw - ext3 /dev/root rw", control},
		{"trailing tab", "36 35 98:7 / / rw - ext3 /dev/root rw\t", control},
		{"leading tab", "\t36 35 98:7 / / rw - ext3 /dev/root rw", control},
		{"newline before end", "36 35 98:7 / / rw - ext3 /dev/root rw\n", control},
		{"missing separator", "36 35 98:7 / / rw ext3 /dev/root rw", mandatory},
		{"cut after separator", "36 35 98:7 / / rw -", mandatory},
		{"two fields after separator", "36 35 98:7 / / rw - ext3 /dev/root", mandatory},
		{"four fields after separator", "36 35 98:7 / / rw - ext3 /dev/root rw extra", mandatory},
		{"five fields after separator", "36 35 98:7 / / rw - ext3 /dev/root rw extra extra", mandatory},
		{"separator at the sixth field", "36 35 98:7 / / - ext3 /dev/root rw", mandatory},
		{"zero mount id", "0 1 8:1 / / rw - ext4 /dev/root rw", badID},
		{"signed mount id", "+1 1 8:1 / / rw - ext4 /dev/root rw", badID},
		{"negative mount id", "-1 1 8:1 / / rw - ext4 /dev/root rw", badID},
		{"non-numeric mount id", "x 1 8:1 / / rw - ext4 /dev/root rw", badID},
		{"overflowing mount id", "18446744073709551616 1 8:1 / / rw - ext4 /dev/root rw", badID},
		{"zero parent id", "1 0 8:1 / / rw - ext4 /dev/root rw", badParent},
		{"overflowing parent id", "1 18446744073709551616 8:1 / / rw - ext4 /dev/root rw", badParent},
		{"signed parent id", "1 +2 8:1 / / rw - ext4 /dev/root rw", badParent},
		{"device without colon", "1 1 8 / / rw - ext4 /dev/root rw", badDevice},
		{"device empty major", "1 1 :1 / / rw - ext4 /dev/root rw", badDevice},
		{"device empty minor", "1 1 8: / / rw - ext4 /dev/root rw", badDevice},
		{"device extra colon", "1 1 8:1:0 / / rw - ext4 /dev/root rw", badDevice},
		{"signed major device", "1 1 +8:1 / / rw - ext4 /dev/root rw", badDevice},
		{"major device not numeric", "1 1 x:1 / / rw - ext4 /dev/root rw", badDevice},
		{"major device overflows", "1 1 4294967296:1 / / rw - ext4 /dev/root rw", badDevice},
		{"minor device overflows", "1 1 8:4294967296 / / rw - ext4 /dev/root rw", badDevice},
		{"minor device not numeric", "1 1 8:x / / rw - ext4 /dev/root rw", badDevice},
		{"relative mount point", "1 1 8:1 / relative rw - ext4 /dev/root rw", badPath},
		{"relative root", "1 1 8:1 relative / rw - ext4 /dev/root rw", badPath},
		{"mount point with trailing slash", "1 1 8:1 / /mnt/ rw - ext4 /dev/root rw", badPath},
		{"non-nsfs label root", "1 1 8:1 mnt:[1] / rw - ext4 /dev/root rw", badPath},
		{"unsupported escape", `1 1 8:1 /a\041b / rw - ext4 /dev/root rw`, unsupported},
		{"truncated escape one digit", `1 1 8:1 /a\0 / rw - ext4 /dev/root rw`, truncated},
		{"truncated escape backslash", `1 1 8:1 /a\ / rw - ext4 /dev/root rw`, truncated},
		{"nsfs path root", "2 1 0:4 / /run/ns rw - nsfs nsfs rw", badLabel},
		{"nsfs empty label", "2 1 0:4 mnt:[] /run/ns rw - nsfs nsfs rw", badLabel},
		{"nsfs non-digit label", "2 1 0:4 mnt:[abc] /run/ns rw - nsfs nsfs rw", badLabel},
		{"nsfs leading-zero label", "2 1 0:4 mnt:[01] /run/ns rw - nsfs nsfs rw", badLabel},
		{"nsfs unterminated label", "2 1 0:4 mnt:[1 /run/ns rw - nsfs nsfs rw", badLabel},
		{"nsfs label without opening bracket", "2 1 0:4 mnt:1] /run/ns rw - nsfs nsfs rw", badLabel},
		{"nsfs trailing label data", "2 1 0:4 mnt:[1]/tail /run/ns rw - nsfs nsfs rw", badLabel},
		{"nsfs unsupported kind", "2 1 0:4 mount:[1] /run/ns rw - nsfs nsfs rw", badLabel},
		{"nsfs child-view kind", "2 1 0:4 pid_for_children:[1] /run/ns rw - nsfs nsfs rw", badLabel},
		{"nsfs upper-case kind", "2 1 0:4 NET:[1] /run/ns rw - nsfs nsfs rw", badLabel},
		{"nsfs relative mount point", "2 1 0:4 mnt:[1] relative rw - nsfs nsfs rw", badPath},
		{"nsfs unclean mount point", "2 1 0:4 mnt:[1] /run/ns/ rw - nsfs nsfs rw", badPath},
	}
	for _, test := range cases {
		t.Run("SharedTrustRules "+test.name, func(t *testing.T) {
			SharedTrustRulesParseRefusal(t, test.line, test.want)
		})
	}
}

func FuzzSharedTrustRulesParseRecordRoundTrip(f *testing.F) {
	seeds := []string{
		"1 1 8:1 / / rw - ext4 /dev/root rw",
		`36 35 98:7 /a\040b\011c\012d\134e /mnt/c\134d rw,noatime master:1 - ext3 /dev/root rw,errors=continue`,
		`2 1 8:1 /a\040 /mnt/b\134 rw - ext4 /dev/root rw`,
		"42 36 0:4 net:[4026531833] /run/netns/x rw - nsfs nsfs rw",
		"42 36 0:4 mnt:[0] /run/ns/mnt rw - nsfs nsfs rw",
		"42 36 0:4 time:[808] /run/ns/time rw - nsfs nsfs rw",
		"4294967297 4294967296 4294967295:4294967295 / / rw - ext4 none rw",
		"",
		"36 35 98:7 / / rw - ext3 /dev/root",
		`1 1 8:1 /a\04 / rw - ext4 /dev/root rw`,
		`1 1 8:1 /a\999 / rw - ext4 /dev/root rw`,
		"36 35 98:7 / / rw - ext3 /dev/root rw\x00",
		"36 35 98:7 /a\x7fb / rw - ext3 /dev/root rw",
		"36 35 98:7 relative / rw - ext3 /dev/root rw",
		"2 1 0:4 mnt:[01] /run/ns rw - nsfs nsfs rw",
		"1 1 8 / / rw - ext4 /dev/root rw",
		"36 35 98:7 / / rw - ext3 /dev/root rw - ext4 x y",
		"43 36 98:7 /a//deleted /mnt/a rw - ext3 /dev/root rw",
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, line string) {
		record, err := ParseRecord(line)
		if err != nil {
			return
		}
		written := SharedTrustRulesFormatRecord(record)
		again, err := ParseRecord(written)
		if err != nil {
			t.Fatalf("formatted accepted line %q as %q, refused with %v", line, written, err)
		}
		if again != record {
			t.Fatalf("accepted %q, formatted %q, reparsed as %+v; want %+v", line, written, again, record)
		}
	})
}
