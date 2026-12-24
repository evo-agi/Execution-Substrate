package mountinfo

import "testing"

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

// The kernel writes a root like this once the source of a bind mount was
// removed. No folder has that path.
func TestParseRecordRefusesARemovedSource(t *testing.T) {
	const line = `43 36 98:7 /a//deleted /mnt/a rw - ext3 /dev/root rw`
	if got, err := ParseRecord(line); err == nil || got != (Record{}) {
		t.Fatalf("got %+v, %v, want a refusal", got, err)
	}
}
