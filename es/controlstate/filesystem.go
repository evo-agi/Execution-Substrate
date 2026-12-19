package controlstate

import "fmt"

// fileSystem is what the operating system reports about the file system
// that holds a path: a name for messages, and whether this package allows
// the installation database on it.
type fileSystem struct {
	name    string
	allowed bool
}

// localFileSystems names the file systems the database may be on: local
// disks of the host ES runs on, and tmpfs, which a reboot empties (ES then
// finds no database and refuses to start). Each is served by the kernel of
// the processes that open it, so the database's lock, which keeps one ES at
// a time (Open), holds among all of them. Over NFS, SMB, sshfs, 9p, virtiofs
// or another folder shared between hosts, or between a VM and its host,
// another kernel's processes may open the same file without seeing that
// lock, and two ES processes could then each write a floor over the other's.
const localFileSystems = "ext4, xfs, btrfs or tmpfs (APFS on macOS)"

// linuxFileSystem names the file system of a Linux statfs f_type. Only the
// types of localFileSystems are allowed; any other, named or not, is
// refused, local ones such as ZFS among them, until it is added here.
func linuxFileSystem(magic uint32) fileSystem {
	switch magic {
	case 0xef53:
		return fileSystem{name: "ext4", allowed: true}
	case 0x58465342:
		return fileSystem{name: "xfs", allowed: true}
	case 0x9123683e:
		return fileSystem{name: "btrfs", allowed: true}
	case 0x01021994:
		return fileSystem{name: "tmpfs", allowed: true}
	}
	names := map[uint32]string{
		0x6969:     "NFS",
		0x517b:     "SMB",
		0xff534d42: "CIFS",
		0xfe534d42: "SMB2",
		0x65735546: "FUSE (sshfs, virtiofs or another user-space file system)",
		0x01021997: "9p",
		0x00c36400: "Ceph",
		0x5346414f: "AFS",
		0x794c7630: "overlay",
		0x2fc12fc1: "ZFS",
		0x858458f6: "ramfs",
		0x73717368: "squashfs",
	}
	if name, ok := names[magic]; ok {
		return fileSystem{name: name}
	}
	return fileSystem{name: fmt.Sprintf("a file system of unknown type 0x%x", magic)}
}

// darwinFileSystem names the file system of a macOS statfs f_fstypename.
// Only APFS is allowed.
func darwinFileSystem(typeName string) fileSystem {
	return fileSystem{name: typeName, allowed: typeName == "apfs"}
}

// statFileSystem reads the file system that holds path (fileSystemOf);
// tests replace it to stand for a file system the test host lacks.
var statFileSystem = fileSystemOf

// checkFileSystem refuses a path that is not on one of localFileSystems;
// action is the refusal's next action.
func checkFileSystem(path, action string) error {
	fileSystem, err := statFileSystem(path)
	if err != nil {
		return fmt.Errorf("%w: read the file system of %s: %v", ErrUnavailable, path, err)
	}
	if !fileSystem.allowed {
		return fmt.Errorf("%w: %s is on %s; ES keeps its installation database only on %s, file systems local to the host it runs on, since the lock that keeps one ES at a time holds only among one kernel's processes: %s", ErrUnsafe, path, fileSystem.name, localFileSystems, action)
	}
	return nil
}
