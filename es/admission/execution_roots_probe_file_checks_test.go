package admission

// Held on its own: the identity check the startup probe applies to each file
// it creates the way retention creates its files. In a whole probe, earlier
// checks refuse most file systems that would reach this one, and a file just
// created with O_EXCL cannot have a second link unless something links it in
// between, so the check is held here with crafted identities (audit 16 of pull
// request #20, mutants R9 and R13).

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRetainedResultFileIdentityErrorNamesEachCheck(t *testing.T) {
	owner := executionPlatformStateOwner{UID: 4242, GID: 4343}
	const device = uint64(77)
	good := custodyIdentity{Device: device, Inode: 9, Mode: unix.S_IFREG | 0o600, Links: 1, UID: owner.UID, GID: owner.GID}
	if err := retainedResultFileIdentityError(good, retainedResultBundleFileMode, owner, device); err != nil {
		t.Fatalf("refused a retained result file with the expected identity: %v", err)
	}
	for _, test := range []struct {
		name   string
		change func(*custodyIdentity)
		want   string
	}{
		{"a second link", func(identity *custodyIdentity) { identity.Links = 2 }, "retained result file has an invalid identity"},
		{"a directory", func(identity *custodyIdentity) { identity.Mode = unix.S_IFDIR | 0o600 }, "retained result file has an invalid identity"},
		{"a symbolic link", func(identity *custodyIdentity) { identity.Mode = unix.S_IFLNK | 0o600 }, "retained result file has an invalid identity"},
		{"another device", func(identity *custodyIdentity) { identity.Device = device + 1 }, "retained result files report another device than the results root"},
		{"another owning user", func(identity *custodyIdentity) { identity.UID = owner.UID + 1 }, "retained result file ownership is unavailable"},
		{"another group", func(identity *custodyIdentity) { identity.GID = owner.GID + 1 }, "retained result file ownership is unavailable"},
		{"another mode", func(identity *custodyIdentity) { identity.Mode = unix.S_IFREG | 0o640 }, "retained result file mode 0600 is unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			identity := good
			test.change(&identity)
			err := retainedResultFileIdentityError(identity, retainedResultBundleFileMode, owner, device)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("retained result file identity check = %v, want %q", err, test.want)
			}
		})
	}
}

func TestStagedFileProbeRefusesAPreExistingFileWithoutChangingIt(t *testing.T) {
	directory := filepath.Join(physicalTestTempDir(t), "staged")
	if err := os.Mkdir(directory, 0o750); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("file-%04o", uint32(stableStageFileMode))
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, []byte("keep"), 0o400); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	directoryFD, err := unix.Open(directory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	var directoryStat unix.Stat_t
	if err := unix.Fstat(directoryFD, &directoryStat); err != nil {
		_ = unix.Close(directoryFD)
		t.Fatal(err)
	}
	owner := executionPlatformStateOwner{UID: int(directoryStat.Uid), GID: int(directoryStat.Gid)}
	probeErr := probeStagedFile(directoryFD, stableStageFileMode, owner, uint64(directoryStat.Dev))
	closeErr := unix.Close(directoryFD)
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	if probeErr == nil {
		t.Fatal("pre-existing staged probe file was accepted")
	}
	t.Logf("pre-existing staged probe file refusal: %v", probeErr)
	if !errors.Is(probeErr, unix.EEXIST) {
		t.Fatalf("pre-existing staged probe file refusal = %v, want EEXIST", probeErr)
	}
	after, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) || before.Mode() != after.Mode() || string(content) != "keep" {
		t.Fatalf("pre-existing staged probe file changed: before=%v after=%v content=%q", before.Mode(), after.Mode(), content)
	}
}

func TestStagedFileProbeNamesDeviceAndOwnershipRefusals(t *testing.T) {
	t.Run("another device", func(t *testing.T) {
		directory := filepath.Join(physicalTestTempDir(t), "device")
		if err := os.Mkdir(directory, 0o750); err != nil {
			t.Fatal(err)
		}
		directoryFD, err := unix.Open(directory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		var directoryStat unix.Stat_t
		if err := unix.Fstat(directoryFD, &directoryStat); err != nil {
			_ = unix.Close(directoryFD)
			t.Fatal(err)
		}
		owner := executionPlatformStateOwner{UID: int(directoryStat.Uid), GID: int(directoryStat.Gid)}
		probeErr := probeStagedFile(directoryFD, stableStageFileMode, owner, uint64(directoryStat.Dev)+1)
		if closeErr := unix.Close(directoryFD); closeErr != nil {
			t.Fatal(closeErr)
		}
		if probeErr == nil {
			t.Fatal("staged file probe accepted another device")
		}
		t.Logf("staged file probe device refusal: %v", probeErr)
		if !strings.Contains(probeErr.Error(), "staged files report another device than the staging root") {
			t.Fatalf("staged file probe refused for another reason: %v", probeErr)
		}
	})
	t.Run("ownership change refused", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root may give a file any group")
		}
		directory := filepath.Join(physicalTestTempDir(t), "ownership")
		if err := os.Mkdir(directory, 0o750); err != nil {
			t.Fatal(err)
		}
		directoryFD, err := unix.Open(directory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		var directoryStat unix.Stat_t
		if err := unix.Fstat(directoryFD, &directoryStat); err != nil {
			_ = unix.Close(directoryFD)
			t.Fatal(err)
		}
		owner := executionPlatformStateOwner{UID: os.Getuid(), GID: testGroupIDOutsideProcessGroups(t)}
		probeErr := probeStagedFile(directoryFD, stableStageFileMode, owner, uint64(directoryStat.Dev))
		if closeErr := unix.Close(directoryFD); closeErr != nil {
			t.Fatal(closeErr)
		}
		if probeErr == nil {
			t.Fatal("staged file probe accepted a refused ownership change")
		}
		t.Logf("staged file probe ownership refusal: %v", probeErr)
		if !errors.Is(probeErr, unix.EPERM) {
			t.Fatalf("staged file probe ownership refusal = %v, want EPERM", probeErr)
		}
		if !strings.Contains(probeErr.Error(), "staged file ownership is unavailable") {
			t.Fatalf("staged file probe named another refusal: %v", probeErr)
		}
	})
}

func TestRetainedResultFileProbeRefusesPreexistingAndNamesRefusals(t *testing.T) {
	t.Run("pre-existing file", func(t *testing.T) {
		directory := filepath.Join(physicalTestTempDir(t), "pre-existing")
		if err := os.Mkdir(directory, 0o750); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(directory, "bundle")
		if err := os.WriteFile(path, []byte("keep"), 0o400); err != nil {
			t.Fatal(err)
		}
		before, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		directoryFD, err := unix.Open(directory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		var directoryStat unix.Stat_t
		if err := unix.Fstat(directoryFD, &directoryStat); err != nil {
			_ = unix.Close(directoryFD)
			t.Fatal(err)
		}
		owner := executionPlatformStateOwner{UID: int(directoryStat.Uid), GID: int(directoryStat.Gid)}
		probeFD, probeErr := probeRetainedResultFile(directoryFD, "bundle", retainedResultBundleFileMode, owner, uint64(directoryStat.Dev))
		if probeFD != -1 {
			_ = unix.Close(probeFD)
		}
		if closeErr := unix.Close(directoryFD); closeErr != nil {
			t.Fatal(closeErr)
		}
		if probeFD != -1 || probeErr == nil {
			t.Fatalf("pre-existing retained probe file was accepted: fd=%d err=%v", probeFD, probeErr)
		}
		t.Logf("pre-existing retained probe file refusal: %v", probeErr)
		if !errors.Is(probeErr, unix.EEXIST) {
			t.Fatalf("pre-existing retained probe file refusal = %v, want EEXIST", probeErr)
		}
		after, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !os.SameFile(before, after) || before.Mode() != after.Mode() || string(content) != "keep" {
			t.Fatalf("pre-existing retained probe file changed: before=%v after=%v content=%q", before.Mode(), after.Mode(), content)
		}
	})
	t.Run("another device", func(t *testing.T) {
		directory := filepath.Join(physicalTestTempDir(t), "device")
		if err := os.Mkdir(directory, 0o750); err != nil {
			t.Fatal(err)
		}
		directoryFD, err := unix.Open(directory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		var directoryStat unix.Stat_t
		if err := unix.Fstat(directoryFD, &directoryStat); err != nil {
			_ = unix.Close(directoryFD)
			t.Fatal(err)
		}
		owner := executionPlatformStateOwner{UID: int(directoryStat.Uid), GID: int(directoryStat.Gid)}
		probeFD, probeErr := probeRetainedResultFile(directoryFD, "bundle", retainedResultBundleFileMode, owner, uint64(directoryStat.Dev)+1)
		if probeFD != -1 {
			_ = unix.Close(probeFD)
		}
		if closeErr := unix.Close(directoryFD); closeErr != nil {
			t.Fatal(closeErr)
		}
		if probeFD != -1 || probeErr == nil {
			t.Fatalf("retained probe file accepted another device: fd=%d err=%v", probeFD, probeErr)
		}
		t.Logf("retained probe file device refusal: %v", probeErr)
		if !strings.Contains(probeErr.Error(), "retained result files report another device than the results root") {
			t.Fatalf("retained probe file refused for another reason: %v", probeErr)
		}
	})
	t.Run("ownership change refused", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root may give a file any group")
		}
		directory := filepath.Join(physicalTestTempDir(t), "ownership")
		if err := os.Mkdir(directory, 0o750); err != nil {
			t.Fatal(err)
		}
		directoryFD, err := unix.Open(directory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		var directoryStat unix.Stat_t
		if err := unix.Fstat(directoryFD, &directoryStat); err != nil {
			_ = unix.Close(directoryFD)
			t.Fatal(err)
		}
		owner := executionPlatformStateOwner{UID: os.Getuid(), GID: testGroupIDOutsideProcessGroups(t)}
		probeFD, probeErr := probeRetainedResultFile(directoryFD, "bundle", retainedResultBundleFileMode, owner, uint64(directoryStat.Dev))
		if probeFD != -1 {
			_ = unix.Close(probeFD)
		}
		if closeErr := unix.Close(directoryFD); closeErr != nil {
			t.Fatal(closeErr)
		}
		if probeFD != -1 || probeErr == nil {
			t.Fatalf("retained probe file accepted a refused ownership change: fd=%d err=%v", probeFD, probeErr)
		}
		t.Logf("retained probe file ownership refusal: %v", probeErr)
		if !errors.Is(probeErr, unix.EPERM) {
			t.Fatalf("retained probe file ownership refusal = %v, want EPERM", probeErr)
		}
		if !strings.Contains(probeErr.Error(), "retained result file ownership is unavailable") {
			t.Fatalf("retained probe file named another refusal: %v", probeErr)
		}
	})
	t.Run("successful file is writable", func(t *testing.T) {
		directory := filepath.Join(physicalTestTempDir(t), "success")
		if err := os.Mkdir(directory, 0o750); err != nil {
			t.Fatal(err)
		}
		directoryFD, err := unix.Open(directory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		var directoryStat unix.Stat_t
		if err := unix.Fstat(directoryFD, &directoryStat); err != nil {
			_ = unix.Close(directoryFD)
			t.Fatal(err)
		}
		owner := executionPlatformStateOwner{UID: int(directoryStat.Uid), GID: int(directoryStat.Gid)}
		probeFD, probeErr := probeRetainedResultFile(directoryFD, "bundle", retainedResultBundleFileMode, owner, uint64(directoryStat.Dev))
		if closeErr := unix.Close(directoryFD); closeErr != nil {
			if probeFD >= 0 {
				_ = unix.Close(probeFD)
			}
			t.Fatal(closeErr)
		}
		if probeErr != nil || probeFD < 0 {
			if probeFD >= 0 {
				_ = unix.Close(probeFD)
			}
			t.Fatalf("retained probe file creation = fd %d err %v, want open file", probeFD, probeErr)
		}
		if _, writeErr := unix.Write(probeFD, []byte("ok")); writeErr != nil {
			_ = unix.Close(probeFD)
			t.Fatalf("retained probe file is not writable: %v", writeErr)
		}
		if closeErr := unix.Close(probeFD); closeErr != nil {
			t.Fatal(closeErr)
		}
	})
	t.Run("refusal closes descriptor", func(t *testing.T) {
		directory := filepath.Join(physicalTestTempDir(t), "refusal")
		if err := os.Mkdir(directory, 0o750); err != nil {
			t.Fatal(err)
		}
		directoryFD, err := unix.Open(directory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		var directoryStat unix.Stat_t
		if err := unix.Fstat(directoryFD, &directoryStat); err != nil {
			_ = unix.Close(directoryFD)
			t.Fatal(err)
		}
		owner := executionPlatformStateOwner{UID: int(directoryStat.Uid), GID: int(directoryStat.Gid)}
		before := openCustodyTestDescriptorCount(t)
		for attempt := 0; attempt < 8; attempt++ {
			probeFD, probeErr := probeRetainedResultFile(
				directoryFD, fmt.Sprintf("bundle-%d", attempt),
				retainedResultBundleFileMode, owner, uint64(directoryStat.Dev)+1)
			if probeFD != -1 {
				_ = unix.Close(probeFD)
				_ = unix.Close(directoryFD)
				t.Fatal("refused retained probe file returned a descriptor")
			}
			if probeErr == nil {
				_ = unix.Close(directoryFD)
				t.Fatal("retained probe file accepted another device")
			}
			if attempt == 0 {
				t.Logf("retained probe file refusal: %v", probeErr)
				if !strings.Contains(probeErr.Error(), "retained result files report another device than the results root") {
					_ = unix.Close(directoryFD)
					t.Fatalf("retained probe file refused for another reason: %v", probeErr)
				}
			}
		}
		after := openCustodyTestDescriptorCount(t)
		if closeErr := unix.Close(directoryFD); closeErr != nil {
			t.Fatal(closeErr)
		}
		if after > before+2 {
			t.Fatalf("retained probe file refusals leaked descriptors: before=%d after=%d", before, after)
		}
	})
}
