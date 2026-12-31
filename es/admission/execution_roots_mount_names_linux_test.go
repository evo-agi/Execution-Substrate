//go:build linux

package admission

import (
	"strings"
	"testing"
)

// The table holds every mount of the host, also those that have nothing to do
// with ES. Whatever they and their sources are called, each one is a record,
// and it counts where it is mounted.
func TestLinuxMountInfoParserReadsEveryNameTheKernelWrites(t *testing.T) {
	const top = "1 1 8:1 / / rw - ext4 /dev/root rw\n"
	const mountPoint = "/srv/e\u00a0s/staging/x\u2003y\u0085z\r\x01\x7f\xff"
	for name, line := range map[string]string{
		"spaces of Unicode and control bytes in the mount point": "2 1 0:52 / " + mountPoint + " rw,nosuid - fuse.x host rw,user_id=1000\n",
		"spaces of Unicode and control bytes in the root":        "2 1 8:1 /a\u00a0b\r\x01 " + mountPoint + " rw - ext4 /dev/root rw\n",
		"spaces of Unicode in the source":                        "2 1 0:52 / " + mountPoint + " rw - fuse.x a\u00a0b\u2003c\u0085d rw,user_id=1000\n",
		"spaces of Unicode in the type":                          "2 1 0:52 / " + mountPoint + " rw - fuse.a\u00a0b host rw,user_id=1000\n",
		"control bytes in the source":                            "2 1 0:52 / " + mountPoint + " rw - fuse.x a\rb\x01\x7f rw,user_id=1000\n",
		"the source - ":                                          "2 1 0:52 / " + mountPoint + " rw shared:4 - fuse.x - rw,user_id=1000\n",
		"an empty source":                                        "2 1 0:52 / " + mountPoint + " rw - tmpfs  rw\n",
	} {
		t.Run(name, func(t *testing.T) {
			records, err := parseLinuxMountInfo([]byte(top + line + strings.Replace(top, "1 1 8:1 / /", "3 1 8:2 / /home", 1)))
			if err != nil || len(records) != 3 {
				t.Fatalf("records=%v err=%v", records, err)
			}
			if records[1].mountPoint != mountPoint || records[2].mountPoint != "/home" {
				t.Fatalf("mount points: %q and %q", records[1].mountPoint, records[2].mountPoint)
			}
			if !linuxHasDescendantMount("/srv/e\u00a0s/staging", records) || !linuxHasDescendantMount("/srv/e\u00a0s", records) {
				t.Fatal("the mount below an execution root was not seen")
			}
			if linuxHasDescendantMount("/srv/e/staging", records) || linuxHasDescendantMount("/srv/e", records) {
				t.Fatal("the mount was taken for one of a shorter path")
			}
		})
	}
}
