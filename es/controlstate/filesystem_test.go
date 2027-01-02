package controlstate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// RT4-1 of red-team 04 of ES #160. The lock that keeps one ES at a time
// (Open) holds only among the processes of one kernel, so the database is
// kept only on file systems local to the host: on Linux ext4, xfs, btrfs and
// tmpfs, by statfs's f_type, and on macOS APFS. Every other type is refused,
// named or not, network and shared ones and local ones not listed alike.
func TestOnlyLocalFileSystemsHoldTheInstallationDatabase(t *testing.T) {
	for _, test := range []struct {
		magic uint32
		want  fileSystem
	}{
		{0xef53, fileSystem{name: "ext4", allowed: true}},
		{0x58465342, fileSystem{name: "xfs", allowed: true}},
		{0x9123683e, fileSystem{name: "btrfs", allowed: true}},
		{0x01021994, fileSystem{name: "tmpfs", allowed: true}},
		{0x6969, fileSystem{name: "NFS"}},
		{0x517b, fileSystem{name: "SMB"}},
		{0xff534d42, fileSystem{name: "CIFS"}},
		{0xfe534d42, fileSystem{name: "SMB2"}},
		{0x65735546, fileSystem{name: "FUSE (sshfs, virtiofs or another user-space file system)"}},
		{0x01021997, fileSystem{name: "9p"}},
		{0x00c36400, fileSystem{name: "Ceph"}},
		{0x5346414f, fileSystem{name: "AFS"}},
		{0x794c7630, fileSystem{name: "overlay"}},
		{0x2fc12fc1, fileSystem{name: "ZFS"}},
		{0x858458f6, fileSystem{name: "ramfs"}},
		{0x73717368, fileSystem{name: "squashfs"}},
		{0x9fa0, fileSystem{name: "a file system of unknown type 0x9fa0"}},
		{0, fileSystem{name: "a file system of unknown type 0x0"}},
		{0xef54, fileSystem{name: "a file system of unknown type 0xef54"}},
	} {
		if got := linuxFileSystem(test.magic); got != test.want {
			t.Errorf("Linux f_type 0x%x: %+v, want %+v", test.magic, got, test.want)
		}
	}
	for _, test := range []struct {
		typeName string
		allowed  bool
	}{
		{"apfs", true},
		{"hfs", false},
		{"nfs", false},
		{"smbfs", false},
		{"macfuse", false},
		{"APFS", false},
		{"", false},
	} {
		if got := darwinFileSystem(test.typeName); got != (fileSystem{name: test.typeName, allowed: test.allowed}) {
			t.Errorf("macOS f_fstypename %q: %+v, want allowed %t", test.typeName, got, test.allowed)
		}
	}
}

// fakeFileSystems makes statFileSystem answer for the paths in fake, and
// read the real file system for every other path, until the test ends.
func fakeFileSystems(t *testing.T, fake map[string]fileSystem, fail map[string]error) *[]string {
	t.Helper()
	real := statFileSystem
	var asked []string
	statFileSystem = func(path string) (fileSystem, error) {
		asked = append(asked, path)
		if err, ok := fail[path]; ok {
			return fileSystem{}, err
		}
		if fileSystem, ok := fake[path]; ok {
			return fileSystem, nil
		}
		return real(path)
	}
	t.Cleanup(func() { statFileSystem = real })
	return &asked
}

func refusalOffLocal(path, fileSystem, action string) string {
	return "the installation database's folder or file is not safe to use: " + path + " is on " + fileSystem +
		"; ES keeps its installation database only on a file system local to its host, ext4, xfs, btrfs or tmpfs (APFS on macOS): " + action
}

// RT4-1. Init, Open and Restore refuse a state folder, the database file, or
// a file SQLite keeps beside it, on a file system that is not local, with one
// line that names the path, its file system and the next action, and change
// nothing: Init leaves no file, and the floor that Open and Restore refused
// is still the one stored.
func TestTheInstallationDatabaseIsRefusedOffALocalFileSystem(t *testing.T) {
	ctx := context.Background()
	nfs, fuse, ninep := linuxFileSystem(0x6969), linuxFileSystem(0x65735546), linuxFileSystem(0x01021997)
	const folderAction, fileAction = "put state.dir on one of them", "mount nothing over the files in state.dir"

	t.Run("init refuses a folder on NFS and makes no file", func(t *testing.T) {
		dir := newFolder(t)
		asked := fakeFileSystems(t, map[string]fileSystem{dir: nfs}, nil)
		_, _, err := Init(ctx, dir, 3)
		if !errors.Is(err, ErrUnsafe) || err.Error() != refusalOffLocal(dir, "NFS", folderAction) {
			t.Fatalf("init on NFS: %v", err)
		}
		if !reflect.DeepEqual(*asked, []string{dir}) {
			t.Fatalf("init read the file system of %q, want only the folder's", *asked)
		}
		requireAbsent(t, dir, "", "-journal", "-wal", "-shm")
	})

	for _, test := range []struct {
		name string
		// arrange may add a file beside the database; it returns the path
		// whose file system is faked, the name of that file system and the
		// refusal's next action.
		arrange func(t *testing.T, dir string) (string, fileSystem, string)
		want    string
	}{
		{name: "a folder on NFS", arrange: func(t *testing.T, dir string) (string, fileSystem, string) {
			return dir, nfs, folderAction
		}, want: "NFS"},
		{name: "a database file on FUSE in a local folder", arrange: func(t *testing.T, dir string) (string, fileSystem, string) {
			return filepath.Join(dir, FileName), fuse, fileAction
		}, want: "FUSE (sshfs, virtiofs or another user-space file system)"},
		{name: "a journal file on 9p in a local folder", arrange: func(t *testing.T, dir string) (string, fileSystem, string) {
			journal := filepath.Join(dir, FileName+"-journal")
			if err := os.WriteFile(journal, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			return journal, ninep, fileAction
		}, want: "9p"},
	} {
		t.Run("open and restore refuse "+test.name, func(t *testing.T) {
			dir := newFolder(t)
			initAt(t, dir, 3)
			store := openAt(t, dir)
			if _, err := store.RaiseFloor(ctx, FloorTrustSequence, 1, 5, digestOf(5)); err != nil {
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			path, faked, action := test.arrange(t, dir)
			fakeFileSystems(t, map[string]fileSystem{path: faked}, nil)
			want := refusalOffLocal(path, test.want, action)
			if store, err := Open(ctx, dir); store != nil || !errors.Is(err, ErrUnsafe) || err.Error() != want {
				t.Fatalf("open: %v, want %q", err, want)
			}
			if _, _, _, err := Restore(ctx, dir, 9, 0, [32]byte{}); !errors.Is(err, ErrUnsafe) || err.Error() != want {
				t.Fatalf("restore: %v, want %q", err, want)
			}
			statFileSystem = fileSystemOf
			_ = os.Remove(filepath.Join(dir, FileName+"-journal"))
			floor, installation := fileAlone(t, dir)
			if floor != (Floor{Value: 5, Digest: digestOf(5), DigestKnown: true, Revision: 2, Epoch: 1}) || installation.Epoch != 1 {
				t.Fatalf("after the refusals the database holds %+v in epoch %d", floor, installation.Epoch)
			}
		})
	}

	t.Run("a file system that cannot be read is refused as unavailable", func(t *testing.T) {
		dir := newFolder(t)
		fakeFileSystems(t, nil, map[string]error{dir: errors.New("statfs failed")})
		if _, _, err := Init(ctx, dir, 3); !errors.Is(err, ErrUnavailable) || err.Error() != "the installation database could not be read or written: read the file system of "+dir+": statfs failed" {
			t.Fatalf("init: %v", err)
		}
		requireAbsent(t, dir, "")
	})
}

// RT4-1. The check reads the real file system: by default statFileSystem
// is fileSystemOf; the folder this test makes is on a local file system of
// the test host; and a file system that is not one of them, /proc (procfs)
// on Linux and /dev (devfs) on macOS, is refused.
func TestTheFileSystemCheckReadsTheRealFileSystem(t *testing.T) {
	if reflect.ValueOf(statFileSystem).Pointer() != reflect.ValueOf(fileSystemOf).Pointer() {
		t.Fatal("statFileSystem is not fileSystemOf")
	}
	dir := newFolder(t)
	// The package builds only for Linux and macOS: fileSystemOf has no
	// other implementation.
	refused := map[string]string{"linux": "/proc", "darwin": "/dev"}[runtime.GOOS]
	if err := checkFileSystem(dir, "x"); err != nil {
		t.Fatalf("the test folder %s: %v", dir, err)
	}
	read, err := fileSystemOf(refused)
	if err != nil || read.allowed {
		t.Fatalf("%s reads as %+v (%v)", refused, read, err)
	}
	if err := checkFileSystem(refused, "x"); !errors.Is(err, ErrUnsafe) || !strings.HasSuffix(err.Error(), refused+" is on "+read.name+
		"; ES keeps its installation database only on a file system local to its host, ext4, xfs, btrfs or tmpfs (APFS on macOS): x") {
		t.Fatalf("%s, on %s: %v", refused, read.name, err)
	}
}

func TestCheckFileSystemOfAnUnreadablePathIsUnavailable(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	err := checkFileSystem(missing, "x")
	if !errors.Is(err, ErrUnavailable) || !strings.HasPrefix(err.Error(), "the installation database could not be read or written: read the file system of "+missing+": ") {
		t.Fatalf("checkFileSystem of a missing path: %v, want ErrUnavailable naming the path", err)
	}
}
