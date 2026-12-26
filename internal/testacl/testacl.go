// Package testacl gives a folder an access control list that new files inherit,
// and reads whether a file or folder has one, without the tools that a machine
// may lack. Only tests use it.
package testacl

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os/exec"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

// ShareNewFiles gives a folder an access control list that every file and
// folder made in it from now on inherits, and that lets others write them,
// whatever the umask is.
func ShareNewFiles(t testing.TB, folder string) {
	t.Helper()
	if runtime.GOOS == "darwin" {
		if output, err := exec.Command("/bin/chmod", "+a", "everyone allow read,write,file_inherit,directory_inherit", folder).CombinedOutput(); err != nil {
			t.Fatalf("give %s an access control list: %v %s", folder, err, output)
		}
		return
	}
	// The kernel's form of `setfacl -d -m u:1:rwx,m:rwx` (linux/posix_acl_xattr.h).
	const (
		version                              = 2
		userObj, user, groupObj, mask, other = 0x01, 0x02, 0x04, 0x10, 0x20 // the tags
		noID                                 = 0xffffffff
	)
	type entry struct {
		Tag, Perm uint16
		ID        uint32
	}
	var list bytes.Buffer
	for _, part := range []any{uint32(version), []entry{{userObj, 7, noID}, {user, 7, 1}, {groupObj, 7, noID}, {mask, 7, noID}, {other, 7, noID}}} {
		if err := binary.Write(&list, binary.LittleEndian, part); err != nil {
			t.Fatal(err)
		}
	}
	if err := unix.Setxattr(folder, "system.posix_acl_default", list.Bytes(), 0); err != nil {
		t.Fatalf("give %s an access control list: %v", folder, err)
	}
}

// Has reports whether a file or folder has an access control list, for
// itself or for what is made in it.
func Has(t testing.TB, path string) bool {
	t.Helper()
	if runtime.GOOS == "darwin" {
		output, err := exec.Command("/bin/ls", "-lde", path).Output()
		if err != nil {
			t.Fatalf("read the access control list of %s: %v", path, err)
		}
		return bytes.Count(output, []byte("\n")) > 1
	}
	for _, name := range []string{"system.posix_acl_access", "system.posix_acl_default"} {
		switch _, err := unix.Getxattr(path, name, nil); {
		case err == nil:
			return true
		case !errors.Is(err, unix.ENODATA):
			t.Fatalf("read the access control list of %s: %v", path, err)
		}
	}
	return false
}
