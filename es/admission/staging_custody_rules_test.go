package admission

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func rulesMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func rulesRefuse(t *testing.T, err error, what string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s was accepted", what)
	}
	t.Logf("%s refused: %v", what, err)
}

func rulesOpenStagingTree(t *testing.T, stagingRootPath string, runID string) (*stagingTree, error) {
	t.Helper()
	parent, err := openQualifiedDirectory(stagingRootPath, false, 0)
	if err != nil {
		return nil, err
	}
	tree, err := openStagingTreeFromQualifiedRoot(parent, runID)
	if err != nil {
		_ = parent.close()
		return nil, err
	}
	return tree, nil
}

func TestStagingCustodyRulesQualifiedDirectoryClose(t *testing.T) {
	workspace := physicalTestTempDir(t)
	child := filepath.Join(workspace, "child")
	rulesMust(t, os.Mkdir(child, 0o700))
	qualified, err := openQualifiedDirectoryExact(child)
	rulesMust(t, err)
	parentFD := qualified.parentFD
	rulesMust(t, qualified.close())
	rulesMust(t, qualified.close())
	if _, err := unix.FcntlInt(uintptr(parentFD), unix.F_GETFD, 0); err == nil {
		t.Fatal("qualified directory close left its parent descriptor open")
	}
	second, err := openQualifiedDirectoryExact(child)
	rulesMust(t, err)
	rulesMust(t, unix.Close(second.fd))
	rulesRefuse(t, second.close(), "qualified directory with a failed descriptor close")
}

func TestStagingCustodyRulesStagingTreeVisibilityOpenAndDescriptors(t *testing.T) {
	if !inOwnProcess(t) {
		return
	}
	stagingRoot := physicalTestTempDir(t)
	runID := "run-0123456789abcdef"
	custody, _ := claimTestStagingCustody(t, stagingRoot, runID)
	rulesMust(t, custody.writeFile("payload/file", []byte("held"), stableStageFileMode))
	rulesMust(t, custody.close())
	tree, err := rulesOpenStagingTree(t, stagingRoot, runID)
	rulesMust(t, err)
	rootDirectory, err := tree.openDirectory("")
	rulesMust(t, err)
	rulesMust(t, unix.Close(rootDirectory))
	before := openProcessDescriptorCount(t)
	if _, err := tree.openDirectory("missing"); err == nil {
		t.Fatal("missing staging tree component was opened")
	}
	if after := openProcessDescriptorCount(t); after != before {
		t.Fatalf("failed staging tree directory open left %d descriptors, want %d", after, before)
	}
	rootPath := filepath.Join(stagingRoot, runID)
	displaced := filepath.Join(stagingRoot, "displaced")
	rulesMust(t, os.Rename(rootPath, displaced))
	rulesMust(t, os.Mkdir(rootPath, stableStageDirMode))
	rulesRefuse(t, tree.verifyVisible(), "staging tree with a replaced visible root")
	if _, err := tree.openDirectory("payload"); err == nil {
		t.Fatal("replaced staging tree root was opened through its held descriptor")
	}
	rulesMust(t, tree.close())
	if after := openProcessDescriptorCount(t); after != before-3 {
		t.Fatalf("staging tree close left %d descriptors, want %d", after, before-3)
	}
}

func TestStagingCustodyRulesTreeAndClaimRefuseEscapingRunID(t *testing.T) {
	workspace := physicalTestTempDir(t)
	stagingRoot := filepath.Join(workspace, "staging")
	rulesMust(t, os.Mkdir(stagingRoot, 0o700))
	rulesMust(t, os.Mkdir(filepath.Join(workspace, "escape"), 0o700))
	tree, err := rulesOpenStagingTree(t, stagingRoot, "../escape")
	if tree != nil {
		_ = tree.close()
	}
	if err == nil {
		t.Fatal("staging tree accepted a run id escaping the staging root")
	}
	t.Logf("staging tree escaping run id refusal: %v", err)
	if err.Error() != "run id is not a safe staging name" {
		t.Fatalf("staging tree refused escaping run id for another cause: %v", err)
	}
	owner := executionPlatformStateOwner{UID: os.Getuid(), GID: os.Getgid()}
	custody, claimErr := claimStagingCustody(stagingRoot, "../escape/new", owner)
	if custody != nil {
		_ = custody.close()
	}
	if claimErr == nil {
		t.Fatal("staging claim accepted a run id escaping the staging root")
	}
	t.Logf("staging claim escaping run id refusal: %v", claimErr)
	if claimErr.Error() != "run id is not a safe staging name" {
		t.Fatalf("staging claim refused escaping run id for another cause: %v", claimErr)
	}
	if entries, readErr := os.ReadDir(stagingRoot); readErr != nil || len(entries) != 0 {
		t.Fatalf("staging claim escaping run id changed the staging root: entries=%v err=%v", entries, readErr)
	}
	if _, statErr := os.Lstat(filepath.Join(workspace, "escape", "new")); !os.IsNotExist(statErr) {
		t.Fatalf("staging claim escaping run id created the escaped path: %v", statErr)
	}
}

func TestStagingCustodyRulesExactModesUnderRestrictiveProcessMask(t *testing.T) {
	if rerunTestUnderOwnerOnlyProcessMask(t) {
		return
	}
	custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), "run-0123456789abcdef")
	assertStagedExactMode(t, layout.stageRootDir, stableStageDirMode, true)
	for _, mode := range stagedDirectoryModes() {
		name := fmt.Sprintf("dir-%04o", uint32(mode))
		rulesMust(t, custody.ensureDirectory(name, mode))
		assertStagedExactMode(t, filepath.Join(layout.stageRootDir, name), mode, true)
	}
	for _, mode := range stagedFileModes() {
		name := fmt.Sprintf("file-%04o", uint32(mode))
		rulesMust(t, custody.writeFile(name, []byte("mode"), mode))
		assertStagedExactMode(t, filepath.Join(layout.stageRootDir, name), mode, false)
	}
}

func TestStagingCustodyRulesDirectoryOpenedUnderAnotherOwnerIsRefusedBeforeChange(t *testing.T) {
	custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), "run-0123456789abcdef")
	foreign := executionPlatformStateOwner{UID: 54321, GID: os.Getgid()}
	if foreign.UID == os.Getuid() {
		foreign.UID++
	}
	saved := custody.owner
	custody.owner = foreign
	_, _, err := custody.ensureChildDirectory(custody.rootFD, custody.expectedRoot, "foreign", "foreign", stableStageDirMode)
	custody.owner = saved
	rulesRefuse(t, err, "staging directory owned by another user")
	if errors.Is(err, unix.EPERM) {
		t.Fatalf("directory owner refusal came from a failed owner change: %v", err)
	}
	info, err := os.Lstat(filepath.Join(layout.stageRootDir, "foreign"))
	rulesMust(t, err)
	if info.Mode().Perm() != stableStageDirMode {
		t.Fatalf("refused directory mode = %04o, want %04o", info.Mode().Perm(), stableStageDirMode)
	}
	uid, gid, err := ownershipIDsFromInfo(info)
	rulesMust(t, err)
	if uid != os.Getuid() || gid != os.Getgid() {
		t.Fatalf("refused directory owner changed to %d:%d", uid, gid)
	}
}

func TestStagingCustodyRulesRegistrationRefusesHardLinkedFile(t *testing.T) {
	custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), "run-0123456789abcdef")
	leaf := filepath.Join(layout.stageRootDir, "linked")
	outside := filepath.Join(layout.stageRootDir, "linked-other")
	hookCalls := 0
	beforeStagingChildRegistrationStatForTest = func(relativePath string, _ int, directory bool) {
		if relativePath != "linked" || directory {
			return
		}
		hookCalls++
		if err := os.Link(leaf, outside); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { beforeStagingChildRegistrationStatForTest = nil })
	rulesRefuse(t, custody.writeFile("linked", []byte("linked"), stableStageFileMode), "hard-linked staging file registration")
	if hookCalls != 1 {
		t.Fatalf("hard-link hook ran %d times, want 1", hookCalls)
	}
	if _, registered := custody.expectedRoot.children["linked"]; registered {
		t.Fatal("hard-linked file entered the expected tree")
	}
}

func TestStagingCustodyRulesRevalidationRefusesReplacedEqualFileAndHardLink(t *testing.T) {
	for _, kind := range []string{"same-metadata", "hard-link"} {
		t.Run(kind, func(t *testing.T) {
			custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), "run-0123456789abcdef")
			rulesMust(t, custody.writeFile("payload/file", []byte("held"), stableStageFileMode))
			leaf := filepath.Join(layout.payloadStageDir, "file")
			if kind == "same-metadata" {
				before, err := os.Lstat(leaf)
				rulesMust(t, err)
				replacement := leaf + "-replacement"
				rulesMust(t, os.WriteFile(replacement, []byte("held"), stableStageFileMode))
				rulesMust(t, os.Chmod(replacement, stableStageFileMode))
				rulesMust(t, os.Rename(replacement, leaf))
				after, err := os.Lstat(leaf)
				rulesMust(t, err)
				if os.SameFile(before, after) {
					t.Fatal("same-metadata replacement is the same file")
				}
			} else {
				rulesMust(t, os.Link(leaf, filepath.Join(filepath.Dir(layout.stageRootDir), "outside-link")))
			}
			rulesRefuse(t, custody.revalidateBeforeHandoff(context.Background()), "replaced or hard-linked staged file")
		})
	}
}

func TestStagingCustodyRulesRevalidationRefusesSymlinkedRunRoot(t *testing.T) {
	custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), "run-0123456789abcdef")
	rulesMust(t, custody.writeFile("payload/file", []byte("held"), stableStageFileMode))
	displaced := layout.stageRootDir + "-displaced"
	rulesMust(t, os.Rename(layout.stageRootDir, displaced))
	rulesMust(t, os.Symlink(displaced, layout.stageRootDir))
	rulesRefuse(t, custody.revalidateBeforeHandoff(context.Background()), "symlink in place of the run root")
	rulesRefuse(t, custody.writeFile("payload/second", []byte("held"), stableStageFileMode), "write through a symlinked run root")
}

func TestStagingCustodyRulesOpenRegisteredDirectoryRefusesReplacedChild(t *testing.T) {
	custody, layout := claimTestStagingCustody(t, physicalTestTempDir(t), "run-0123456789abcdef")
	rulesMust(t, custody.writeFile("payload/file", []byte("held"), stableStageFileMode))
	changed := *custody
	changed.expectedRoot = newCustodyExpectedDirectory(custody.expectedRoot.identity)
	changed.expectedRoot.identity.Inode++
	if _, _, err := changed.openRegisteredDirectoryNode(""); err == nil {
		t.Fatal("openRegisteredDirectoryNode accepted a root descriptor differing from the expected root")
	}
	empty := *custody
	empty.expectedRoot = nil
	if _, _, err := empty.openRegisteredDirectoryNode(""); err == nil {
		t.Fatal("openRegisteredDirectoryNode accepted a missing expected tree")
	}
	payload := filepath.Join(layout.stageRootDir, "payload")
	rulesMust(t, os.Rename(payload, payload+"-moved"))
	rulesMust(t, os.Mkdir(payload, stableStageDirMode))
	if _, _, err := custody.openRegisteredDirectoryNode("payload"); err == nil {
		t.Fatal("openRegisteredDirectoryNode accepted a replaced registered directory")
	}
}

func TestStagingCustodyRulesQualifiedPathsAndCloseOnExec(t *testing.T) {
	workspace := physicalTestTempDir(t)
	child := filepath.Join(workspace, "child")
	rulesMust(t, os.Mkdir(child, 0o700))
	trimmed, err := openQualifiedDirectory(" "+child+" ", false, 0)
	rulesMust(t, err)
	rulesMust(t, trimmed.close())
	if relative, err := openQualifiedDirectory("usr", false, 0); err == nil {
		_ = relative.close()
		t.Fatal("relative qualified directory path was accepted")
	}
	rootFD, err := openAbsoluteDirectoryNoFollow("/")
	rulesMust(t, err)
	rootFlags, err := unix.FcntlInt(uintptr(rootFD), unix.F_GETFD, 0)
	rulesMust(t, err)
	rulesMust(t, unix.Close(rootFD))
	if rootFlags&unix.FD_CLOEXEC == 0 {
		t.Fatal("reopened filesystem root lacks FD_CLOEXEC")
	}
}

func TestStagingCustodyRulesReadDirectoryEntriesSortsAndReportsErrors(t *testing.T) {
	workspace := physicalTestTempDir(t)
	for _, name := range []string{"c", "a", "b"} {
		rulesMust(t, os.WriteFile(filepath.Join(workspace, name), []byte(name), 0o600))
	}
	dirFD, err := unix.Open(workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	rulesMust(t, err)
	entries, err := readDirectoryEntries(dirFD, 3)
	rulesMust(t, err)
	if _, err := readDirectoryEntries(dirFD, 2); !errors.Is(err, errResultTooLarge) {
		t.Fatalf("three entries with a limit of two: error = %v, want %v", err, errResultTooLarge)
	}
	rulesMust(t, unix.Close(dirFD))
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if got, want := strings.Join(names, ","), "a,b,c"; got != want {
		t.Fatalf("directory entry order = %q, want %q", got, want)
	}
	fileFD, err := unix.Open(filepath.Join(workspace, "a"), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	rulesMust(t, err)
	_, err = readDirectoryEntries(fileFD, 1)
	rulesMust(t, unix.Close(fileFD))
	rulesRefuse(t, err, "directory read from a regular file descriptor")
}

func TestStagingCustodyRulesTokenIsRandomHex(t *testing.T) {
	first, err := randomCustodyToken()
	rulesMust(t, err)
	second, err := randomCustodyToken()
	rulesMust(t, err)
	if len(first) != 32 {
		t.Fatalf("custody token length = %d, want 32", len(first))
	}
	if strings.Trim(first, "0123456789abcdef") != "" {
		t.Fatalf("custody token is not lowercase hex: %q", first)
	}
	if first == second {
		t.Fatal("two custody tokens were equal")
	}
}

func TestStagingCustodyRulesPlatformHelpersKeepCloseOnExecAndSnapshotFields(t *testing.T) {
	dir := physicalTestTempDir(t)
	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	rulesMust(t, err)
	defer func() {
		if err := unix.Close(dirFD); err != nil {
			t.Error(err)
		}
	}()
	opened, err := platformOpenAtNoFollow(dirFD, ".", unix.O_RDONLY|unix.O_DIRECTORY, 0, true)
	rulesMust(t, err)
	flags, err := unix.FcntlInt(uintptr(opened), unix.F_GETFD, 0)
	rulesMust(t, err)
	rulesMust(t, unix.Close(opened))
	if flags&unix.FD_CLOEXEC == 0 {
		t.Fatal("platformOpenAtNoFollow result lacks FD_CLOEXEC")
	}
	base := unix.Stat_t{
		Dev: 1, Ino: 2, Mode: unix.S_IFREG | 0o600, Nlink: 1, Size: 10,
		Mtim: unix.Timespec{Sec: 100, Nsec: 200},
		Ctim: unix.Timespec{Sec: 300, Nsec: 400},
	}
	if !platformStatSnapshotStable(base, base) {
		t.Fatal("identical snapshots were reported unstable")
	}
	changes := map[string]func(*unix.Stat_t){
		"device":     func(stat *unix.Stat_t) { stat.Dev++ },
		"inode":      func(stat *unix.Stat_t) { stat.Ino++ },
		"mode":       func(stat *unix.Stat_t) { stat.Mode++ },
		"links":      func(stat *unix.Stat_t) { stat.Nlink++ },
		"size":       func(stat *unix.Stat_t) { stat.Size++ },
		"mtime sec":  func(stat *unix.Stat_t) { stat.Mtim.Sec++ },
		"mtime nsec": func(stat *unix.Stat_t) { stat.Mtim.Nsec++ },
		"ctime sec":  func(stat *unix.Stat_t) { stat.Ctim.Sec++ },
		"ctime nsec": func(stat *unix.Stat_t) { stat.Ctim.Nsec++ },
	}
	for name, change := range changes {
		changed := base
		change(&changed)
		if platformStatSnapshotStable(base, changed) {
			t.Errorf("snapshot difference in %s was not detected", name)
		}
	}
}

func TestStagingCustodyRulesTreeWriterCloseReportsCloseFailure(t *testing.T) {
	custody, _ := claimTestStagingCustody(t, physicalTestTempDir(t), "run-0123456789abcdef")
	writer, err := custody.newTreeWriter("", stableStageDirMode)
	rulesMust(t, err)
	rulesMust(t, unix.Close(writer.path[0].fd))
	if err := writer.close(); err == nil {
		t.Fatal("tree writer close ignored a failed descriptor close")
	}
}

// openProcessDescriptorCount counts every open descriptor of the process, also
// those that belong to no staging root. openCustodyTestDescriptorCount counts
// only what one custody holds. It reads names only: os.ReadDir also looks at each
// entry, and macOS refuses that for a descriptor such as the one with which Go
// waits for the network.
func openProcessDescriptorCount(t *testing.T) int {
	t.Helper()
	directory, err := os.Open(descriptorInventoryDirectoryForTest())
	if err != nil {
		t.Fatal(err)
	}
	names, readErr := directory.Readdirnames(-1)
	closeErr := directory.Close()
	if readErr != nil || closeErr != nil {
		t.Fatalf("read descriptor inventory: read=%v close=%v", readErr, closeErr)
	}
	return len(names)
}

func TestStagingCustodyRulesDescriptorsAreReleasedOnSuccessAndRefusal(t *testing.T) {
	if !inOwnProcess(t) {
		return
	}
	beforeClaim := openProcessDescriptorCount(t)
	stagingRoot := physicalTestTempDir(t)
	custody, layout := claimTestStagingCustody(t, stagingRoot, "run-0123456789abcdef")
	baseline := openProcessDescriptorCount(t)
	rulesMust(t, custody.writeFile("payload/one", []byte("one"), stableStageFileMode))
	rulesMust(t, custody.writeFile("mounts/00/contents/two", []byte("two"), governedMountFileMode))
	rulesMust(t, custody.ensureDirectory("deep/a/b/c", stableStageDirMode))
	if after := openProcessDescriptorCount(t); after != baseline {
		t.Fatalf("materialization retained %d extra descriptors", after-baseline)
	}
	rulesMust(t, custody.revalidateBeforeHandoff(context.Background()))
	if after := openProcessDescriptorCount(t); after != baseline {
		t.Fatalf("handoff validation retained %d extra descriptors", after-baseline)
	}
	rulesMust(t, custody.close())
	if after := openProcessDescriptorCount(t); after != beforeClaim {
		t.Fatalf("custody close retained %d descriptors", after-beforeClaim)
	}
	source := filepath.Join(layout.stageRootDir, "source")
	rulesMust(t, os.WriteFile(source, []byte("1234"), 0o600))
	beforeCapture := openProcessDescriptorCount(t)
	for index := 0; index < 2; index++ {
		_, err := captureStableRegularFile(source, 4)
		rulesMust(t, err)
	}
	rulesMust(t, validateBoundedRegularFile(source, 4))
	if after := openProcessDescriptorCount(t); after != beforeCapture {
		t.Fatalf("capture and validation retained %d extra descriptors", after-beforeCapture)
	}
}

func TestStagingCustodyRulesCaptureRefusesRewriteLinkAndAcceptsReadOnlyPaths(t *testing.T) {
	workspace := physicalTestTempDir(t)
	path := filepath.Join(workspace, "material")
	rulesMust(t, os.WriteFile(path, []byte("1234"), 0o600))
	_, err := captureStableRegularFileWithHook(path, 4, func() {
		if err := os.WriteFile(path, []byte("5678"), 0o600); err != nil {
			t.Error(err)
		}
	})
	rulesRefuse(t, err, "source rewritten in place during capture")
	rulesMust(t, os.WriteFile(path, []byte("1234"), 0o600))
	displaced := filepath.Join(workspace, "material-displaced")
	_, err = captureStableRegularFileWithHook(path, 4, func() {
		if err := os.Rename(path, displaced); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(displaced, path); err != nil {
			t.Error(err)
		}
	})
	rulesRefuse(t, err, "source path replaced by a symbolic link during capture")
	rulesMust(t, os.Remove(path))
	rulesMust(t, os.Rename(displaced, path))
	rulesMust(t, os.Chmod(path, 0o400))
	payload, err := captureStableRegularFile(path, 4)
	if err != nil || string(payload) != "1234" {
		t.Fatalf("read-only source capture = %q, %v", payload, err)
	}
	rulesMust(t, validateBoundedRegularFile(path, 4))
	rulesMust(t, os.Chmod(path, 0o600))
	for _, padded := range []string{" " + path + " ", path + "/"} {
		payload, err := captureStableRegularFile(padded, 4)
		if err != nil || string(payload) != "1234" {
			t.Fatalf("source path %q capture = %q, %v", padded, payload, err)
		}
	}
	missing := filepath.Join(workspace, "missing", "material")
	if _, err := captureStableRegularFile(missing, 4); err == nil {
		t.Fatal("capture accepted a source under a missing parent")
	}
	if _, err := os.Lstat(filepath.Dir(missing)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("capture created a missing source parent: %v", err)
	}
}

type rulesBatchEntryReader struct {
	batches [][]os.DirEntry
	errs    []error
	index   int
	calls   int
}

func (reader *rulesBatchEntryReader) ReadDir(int) ([]os.DirEntry, error) {
	reader.calls++
	if reader.index >= len(reader.batches) {
		return nil, io.EOF
	}
	index := reader.index
	reader.index++
	return reader.batches[index], reader.errs[index]
}

func TestStagingCustodyRulesValidateExpectedDirectoryEntriesBatchesAndNames(t *testing.T) {
	for _, test := range []struct {
		name  string
		entry string
	}{
		{"dot", "."},
		{"dotdot", ".."},
		{"empty", ""},
		{"separator", "a/b"},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader := &rulesBatchEntryReader{
				batches: [][]os.DirEntry{scriptedDirectoryEntries(test.entry)},
				errs:    []error{io.EOF},
			}
			err := validateExpectedDirectoryEntries(reader, expectedFileChildren(test.entry), func(string, *custodyExpectedNode) error {
				return nil
			})
			rulesRefuse(t, err, "malformed child name")
		})
	}
	t.Run("wide batch", func(t *testing.T) {
		reader := &rulesBatchEntryReader{
			batches: [][]os.DirEntry{scriptedDirectoryEntries("alpha", "unexpected")},
			errs:    []error{nil},
		}
		validated := 0
		err := validateExpectedDirectoryEntries(reader, expectedFileChildren("alpha"), func(string, *custodyExpectedNode) error {
			validated++
			return nil
		})
		rulesRefuse(t, err, "over-wide directory enumeration batch")
		if validated != 0 {
			t.Fatalf("validated %d entries from an over-wide batch", validated)
		}
	})
	t.Run("no progress", func(t *testing.T) {
		reader := &rulesBatchEntryReader{
			batches: [][]os.DirEntry{nil, nil},
			errs:    []error{nil, io.EOF},
		}
		err := validateExpectedDirectoryEntries(reader, expectedFileChildren(), func(string, *custodyExpectedNode) error {
			return nil
		})
		rulesRefuse(t, err, "directory enumeration made no progress")
	})
	t.Run("nil expected child", func(t *testing.T) {
		custody := &stagingCustody{}
		_, err := custody.revalidateExpectedChildAt(-1, "name", nil)
		rulesRefuse(t, err, "nil expected child")
	})
}

func TestStagingCustodyRulesSameObjectModeAndOwnershipRules(t *testing.T) {
	base := custodyIdentity{Device: 7, Inode: 11, Mode: unix.S_IFREG | 0o640, Links: 1, UID: 501, GID: 20}
	if !sameCustodyObject(base, base) {
		t.Fatal("identical custody identity was not the same object")
	}
	for _, change := range []func(*custodyIdentity){
		func(identity *custodyIdentity) { identity.Device++ },
		func(identity *custodyIdentity) { identity.Mode = unix.S_IFDIR | 0o640 },
	} {
		changed := base
		change(&changed)
		if sameCustodyObject(base, changed) {
			t.Fatal("different custody object compared equal")
		}
	}
	incomplete := &custodyExpectedNode{identity: custodyIdentity{Mode: unix.S_IFDIR}}
	if incomplete.isDirectory() {
		t.Fatal("expected directory without a child map was treated as a directory")
	}
}

func TestStagingCustodyRulesExpectedIdentityRules(t *testing.T) {
	owner := executionPlatformStateOwner{UID: 501, GID: 20}
	expected := custodyIdentity{Device: 7, Inode: 11, Mode: unix.S_IFREG | 0o600, Links: 1, UID: owner.UID, GID: owner.GID}
	custody := &stagingCustody{rootIdentity: custodyIdentity{Device: 7}, owner: owner}
	if !custody.validExpectedIdentity(expected, expected) {
		t.Fatal("matching expected regular file was refused")
	}
	changedInode := expected
	changedInode.Inode++
	changedDevice := expected
	changedDevice.Device = 8
	changedGroup := expected
	changedGroup.GID++
	changedMode := expected
	changedMode.Mode = unix.S_IFREG | 0o640
	changedLinks := expected
	changedLinks.Links++
	for _, test := range []struct {
		name     string
		expected custodyIdentity
		observed custodyIdentity
	}{
		{"inode", expected, changedInode},
		{"root device", changedDevice, changedDevice},
		{"group", expected, changedGroup},
		{"mode", expected, changedMode},
		{"second link", expected, changedLinks},
	} {
		t.Run(test.name, func(t *testing.T) {
			if custody.validExpectedIdentity(test.expected, test.observed) {
				t.Fatalf("expected identity check accepted %s", test.name)
			}
		})
	}
	directory := custodyIdentity{Device: 7, Inode: 13, Mode: unix.S_IFDIR | 0o750, Links: 2, UID: owner.UID, GID: owner.GID}
	directory.Links = 0
	if custody.validExpectedIdentity(
		custodyIdentity{Device: 7, Inode: 13, Mode: unix.S_IFDIR | 0o750, Links: 2, UID: owner.UID, GID: owner.GID},
		directory) {
		t.Fatal("expected directory with zero links was accepted")
	}
}

func TestStagingCustodyRulesOperationalParentIdentity(t *testing.T) {
	owner := executionPlatformStateOwner{UID: 501, GID: 20}
	anchor := custodyIdentity{Device: 7, Inode: 11, Mode: unix.S_IFDIR | 0o750, Links: 2, UID: owner.UID, GID: owner.GID}
	if !operationalStageParentIdentityMatches(anchor, anchor, owner) {
		t.Fatal("matching operational stage parent was refused")
	}
	fileAnchor := anchor
	fileAnchor.Mode = unix.S_IFREG | 0o750
	groupWrite := anchor
	groupWrite.Mode = unix.S_IFDIR | 0o770
	otherWrite := anchor
	otherWrite.Mode = unix.S_IFDIR | 0o702
	otherOwner := anchor
	otherOwner.UID = owner.UID + 1
	otherGroup := anchor
	otherGroup.GID = owner.GID + 1
	for _, test := range []struct {
		name     string
		identity custodyIdentity
		anchor   custodyIdentity
		owner    executionPlatformStateOwner
	}{
		{"group write", groupWrite, groupWrite, owner},
		{"other write", otherWrite, otherWrite, owner},
		{"file type", fileAnchor, fileAnchor, owner},
		{"other owner", otherOwner, anchor, owner},
		{"other group", otherGroup, anchor, owner},
	} {
		t.Run(test.name, func(t *testing.T) {
			if operationalStageParentIdentityMatches(test.identity, test.anchor, test.owner) {
				t.Fatalf("operational stage parent identity accepted %s", test.name)
			}
		})
	}
}

func newRulesOperationalStage(t *testing.T, payload, support, vaultCA, bundle []byte) (*stagingCustody, resolvedExecutionMaterial, string) {
	t.Helper()
	root := physicalTestTempDir(t)
	runID := "run-0123456789abcdef"
	custody, layout := claimTestStagingCustody(t, root, runID)
	material := resolvedExecutionMaterial{payloadBytes: payload, runtimeSupportBytes: support}
	material.trust.vaultCACertBytes = vaultCA
	material.trust.workloadTLSBundleBytes = bundle
	rulesMust(t, custody.ensureDirectory("payload", stableStageDirMode))
	rulesMust(t, custody.writeFile("payload/artifact.tar.gz", payload, retainedResultBundleFileMode))
	rulesMust(t, custody.ensureDirectory("run/platform", stableStageDirMode))
	rulesMust(t, custody.ensureDirectory("run/result", stableStageDirMode))
	rulesMust(t, custody.writeFile("run/platform/es-runtime-support", support, stableStageExecFileMode))
	if len(vaultCA) > 0 && len(bundle) > 0 {
		rulesMust(t, custody.writeFile("run/platform/workload-vault-ca.pem", vaultCA, stableStageFileMode))
		rulesMust(t, custody.writeFile("run/platform/workload-ca-bundle.pem", bundle, stableStageFileMode))
	}
	return custody, material, layout.stageRootDir
}

func rulesMeasureOperationalStage(t *testing.T, custody *stagingCustody, material resolvedExecutionMaterial, run string, sync bool) []byte {
	t.Helper()
	out, err := measureOperationalStage(custody, material, [32]byte{1}, run, [32]byte{2}, [32]byte{3}, sync)
	rulesMust(t, err)
	return out
}

func TestStagingCustodyRulesOperationalStageMeasurement(t *testing.T) {
	t.Run("replay keeps recorded parent links", func(t *testing.T) {
		custody, material, stageRoot := newRulesOperationalStage(t, []byte("payload"), []byte("support"), nil, nil)
		first := rulesMeasureOperationalStage(t, custody, material, custody.runID, true)
		second := rulesMeasureOperationalStage(t, custody, material, custody.runID, false)
		if !bytes.Equal(first, second) {
			t.Fatal("replay measurement changed stage bytes")
		}
		rulesMust(t, os.Mkdir(filepath.Join(filepath.Dir(stageRoot), "sibling"), stableStageDirMode))
		third := rulesMeasureOperationalStage(t, custody, material, custody.runID, false)
		if !bytes.Equal(first, third) {
			t.Fatal("sibling staging directory changed replay stage bytes")
		}
	})
	t.Run("root change during final validation refused", func(t *testing.T) {
		custody, material, stageRoot := newRulesOperationalStage(t, []byte("payload"), []byte("support"), nil, nil)
		calls := 0
		beforeStagingHandoffValidationForTest = func(*stagingCustody) {
			calls++
			if calls != 2 {
				return
			}
			past := time.Unix(123, 0)
			if err := os.Chtimes(stageRoot, past, past); err != nil {
				t.Error(err)
			}
		}
		t.Cleanup(func() { beforeStagingHandoffValidationForTest = nil })
		_, err := measureOperationalStage(custody, material, [32]byte{1}, custody.runID, [32]byte{2}, [32]byte{3}, true)
		if !errors.Is(err, errPrivateReplayUnavailable) {
			t.Fatalf("root timestamp change during measurement = %v, want %v", err, errPrivateReplayUnavailable)
		}
		if calls != 2 {
			t.Fatalf("handoff validation hook ran %d times, want 2", calls)
		}
	})
	for _, test := range []struct {
		name  string
		check func(t *testing.T)
	}{
		{"wrong run", func(t *testing.T) {
			custody, material, _ := newRulesOperationalStage(t, []byte("payload"), []byte("support"), nil, nil)
			_, err := measureOperationalStage(custody, material, [32]byte{1}, "run-ffffffffffffffff", [32]byte{2}, [32]byte{3}, true)
			if !errors.Is(err, errPrivateReplayUnavailable) {
				t.Fatalf("wrong run measurement = %v, want %v", err, errPrivateReplayUnavailable)
			}
		}},
		{"shared parent change before first qualification refused", func(t *testing.T) {
			custody, material, stageRoot := newRulesOperationalStage(t, []byte("payload"), []byte("support"), nil, nil)
			stagingParent := filepath.Dir(stageRoot)
			info, err := os.Stat(stagingParent)
			rulesMust(t, err)
			originalMode := info.Mode().Perm()
			changedMode := (originalMode &^ 0o022) ^ 0o040
			calls := 0
			beforeStagingHandoffValidationForTest = func(*stagingCustody) {
				calls++
				if calls == 1 {
					if chmodErr := os.Chmod(stagingParent, changedMode); chmodErr != nil {
						t.Error(chmodErr)
					}
				}
				if calls == 2 {
					if chmodErr := os.Chmod(stagingParent, originalMode); chmodErr != nil {
						t.Error(chmodErr)
					}
				}
			}
			t.Cleanup(func() {
				beforeStagingHandoffValidationForTest = nil
				if chmodErr := os.Chmod(stagingParent, originalMode); chmodErr != nil {
					t.Errorf("restore staging parent mode: %v", chmodErr)
				}
			})
			_, err = measureOperationalStage(custody, material, [32]byte{1}, custody.runID, [32]byte{2}, [32]byte{3}, true)
			t.Logf("shared parent change before first qualification refusal: %v", err)
			if !errors.Is(err, errPrivateReplayUnavailable) {
				t.Fatalf("shared parent change before first qualification = %v, want %v", err, errPrivateReplayUnavailable)
			}
		}},
		{"shared parent change before final qualification refused", func(t *testing.T) {
			custody, material, stageRoot := newRulesOperationalStage(t, []byte("payload"), []byte("support"), nil, nil)
			stagingParent := filepath.Dir(stageRoot)
			info, err := os.Stat(stagingParent)
			rulesMust(t, err)
			originalMode := info.Mode().Perm()
			changedMode := (originalMode &^ 0o022) ^ 0o040
			calls := 0
			beforeStagingHandoffValidationForTest = func(*stagingCustody) {
				calls++
				if calls == 2 {
					if chmodErr := os.Chmod(stagingParent, changedMode); chmodErr != nil {
						t.Error(chmodErr)
					}
				}
			}
			t.Cleanup(func() {
				beforeStagingHandoffValidationForTest = nil
				if chmodErr := os.Chmod(stagingParent, originalMode); chmodErr != nil {
					t.Errorf("restore staging parent mode: %v", chmodErr)
				}
			})
			_, err = measureOperationalStage(custody, material, [32]byte{1}, custody.runID, [32]byte{2}, [32]byte{3}, true)
			t.Logf("shared parent change before final qualification refusal: %v", err)
			if !errors.Is(err, errPrivateReplayUnavailable) {
				t.Fatalf("shared parent change before final qualification = %v, want %v", err, errPrivateReplayUnavailable)
			}
		}},
		{"shared parent group write refused", func(t *testing.T) {
			custody, material, stageRoot := newRulesOperationalStage(t, []byte("payload"), []byte("support"), nil, nil)
			mode := os.FileMode(custody.parentIdentity.Mode&0o7777)&^0o002 | 0o020
			rulesMust(t, os.Chmod(filepath.Dir(stageRoot), mode))
			custody.parentIdentity.Mode = (custody.parentIdentity.Mode &^ 0o7777) | uint32(mode)
			_, err := measureOperationalStage(custody, material, [32]byte{1}, custody.runID, [32]byte{2}, [32]byte{3}, true)
			t.Logf("shared parent group write refusal: %v", err)
			if !errors.Is(err, errPrivateReplayUnavailable) {
				t.Fatalf("shared parent group write measurement = %v, want %v", err, errPrivateReplayUnavailable)
			}
		}},
		{"shared parent other write refused", func(t *testing.T) {
			custody, material, stageRoot := newRulesOperationalStage(t, []byte("payload"), []byte("support"), nil, nil)
			mode := os.FileMode(custody.parentIdentity.Mode&0o7777)&^0o020 | 0o002
			rulesMust(t, os.Chmod(filepath.Dir(stageRoot), mode))
			custody.parentIdentity.Mode = (custody.parentIdentity.Mode &^ 0o7777) | uint32(mode)
			_, err := measureOperationalStage(custody, material, [32]byte{1}, custody.runID, [32]byte{2}, [32]byte{3}, true)
			t.Logf("shared parent other write refusal: %v", err)
			if !errors.Is(err, errPrivateReplayUnavailable) {
				t.Fatalf("shared parent other write measurement = %v, want %v", err, errPrivateReplayUnavailable)
			}
		}},
		{"shared parent recorded mode change refused", func(t *testing.T) {
			custody, material, _ := newRulesOperationalStage(t, []byte("payload"), []byte("support"), nil, nil)
			mode := (os.FileMode(custody.parentIdentity.Mode&0o7777) &^ 0o022) ^ 0o040
			custody.parentIdentity.Mode = (custody.parentIdentity.Mode &^ 0o7777) | uint32(mode)
			_, err := measureOperationalStage(custody, material, [32]byte{1}, custody.runID, [32]byte{2}, [32]byte{3}, true)
			t.Logf("shared parent recorded mode refusal: %v", err)
			if !errors.Is(err, errPrivateReplayUnavailable) {
				t.Fatalf("shared parent recorded mode measurement = %v, want %v", err, errPrivateReplayUnavailable)
			}
		}},
		{"staging parent object differs from anchor refused", func(t *testing.T) {
			custody, material, _ := newRulesOperationalStage(t, []byte("payload"), []byte("support"), nil, nil)
			siblingPath := physicalTestTempDir(t)
			mode := os.FileMode(custody.parentIdentity.Mode & 0o7777)
			rulesMust(t, os.Chmod(siblingPath, mode))
			sibling, err := openQualifiedDirectoryExact(siblingPath)
			rulesMust(t, err)
			t.Cleanup(func() {
				if closeErr := sibling.close(); closeErr != nil {
					t.Errorf("close sibling staging parent: %v", closeErr)
				}
			})
			other := *custody
			other.stagingRoot = sibling
			_, err = measureOperationalStage(&other, material, [32]byte{1}, custody.runID, [32]byte{2}, [32]byte{3}, true)
			t.Logf("staging parent object refusal: %v", err)
			if !errors.Is(err, errPrivateReplayUnavailable) {
				t.Fatalf("staging parent object measurement = %v, want %v", err, errPrivateReplayUnavailable)
			}
		}},
		{"one trust half stages no trust file", func(t *testing.T) {
			custody, material, _ := newRulesOperationalStage(t, []byte("payload"), []byte("support"), []byte("vault"), nil)
			_ = rulesMeasureOperationalStage(t, custody, material, custody.runID, true)
		}},
		{"exact maximum bytes accepted", func(t *testing.T) {
			big := bytes.Repeat([]byte("a"), 262144)
			custody, material, _ := newRulesOperationalStage(t, big, big, big, big)
			_ = rulesMeasureOperationalStage(t, custody, material, custody.runID, true)
		}},
		{"content change refused", func(t *testing.T) {
			custody, material, stageRoot := newRulesOperationalStage(t, []byte("payload"), []byte("support"), nil, nil)
			tampered := bytes.Clone(material.payloadBytes)
			tampered[0] ^= 0xff
			path := filepath.Join(stageRoot, "payload", "artifact.tar.gz")
			rulesMust(t, os.WriteFile(path, tampered, retainedResultBundleFileMode))
			_, err := measureOperationalStage(custody, material, [32]byte{1}, custody.runID, [32]byte{2}, [32]byte{3}, true)
			if !errors.Is(err, errPrivateReplayUnavailable) {
				t.Fatalf("tampered stage measurement = %v, want %v", err, errPrivateReplayUnavailable)
			}
		}},
	} {
		t.Run(test.name, test.check)
	}
}

func TestStagingCustodyRulesOperationalStageEntryRefusesModeAndLeaks(t *testing.T) {
	if !inOwnProcess(t) {
		return
	}
	custody, _, stageRoot := newRulesOperationalStage(t, []byte("payload"), []byte("support"), nil, nil)
	before := openProcessDescriptorCount(t)
	entry := operationalStageEntry{path: "payload", directory: true, mode: 0o750}
	_, _, err := custody.operationalStageEntry(entry, true)
	rulesMust(t, err)
	if after := openProcessDescriptorCount(t); after != before {
		t.Fatalf("operational directory entry retained %d descriptors", after-before)
	}
	fileEntry := operationalStageEntry{path: "payload/artifact.tar.gz", mode: 0o600, bytes: []byte("payload")}
	_, _, err = custody.operationalStageEntry(fileEntry, true)
	rulesMust(t, err)
	if after := openProcessDescriptorCount(t); after != before {
		t.Fatalf("operational file entry retained %d descriptors", after-before)
	}
	rulesMust(t, os.Chmod(filepath.Join(stageRoot, "payload"), 0o700))
	_, _, err = custody.operationalStageEntry(entry, true)
	if !errors.Is(err, errPrivateReplayUnavailable) {
		t.Fatalf("operational directory entry mode error = %v", err)
	}
}

func TestWritablestateRulesAuthorityDirectoryAndMarker(t *testing.T) {
	workspace := physicalTestTempDir(t)
	owner := executionPlatformStateOwner{UID: os.Getuid(), GID: os.Getgid()}
	runID := "run-0123456789abcdef"
	ownExpect := ownershipNormalizationMarkerExpectations{RunID: runID, ExpectedUID: &owner.UID, ExpectedGID: &owner.GID}
	for _, test := range []struct {
		name     string
		mode     os.FileMode
		uidDelta int
		gidDelta int
		onlyUID  bool
	}{
		{"authority group write", 0o720, 0, 0, false},
		{"authority other write", 0o702, 0, 0, false},
		{"authority user mismatch", 0o700, 1, 0, false},
		{"authority group mismatch", 0o700, 0, 1, false},
		{"owner pair only uid", 0o700, 0, 0, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := filepath.Join(workspace, strings.ReplaceAll(test.name, " ", "-"))
			mkdirWithMode(t, dir, test.mode)
			expectations := ownershipNormalizationMarkerExpectations{RunID: runID}
			if test.onlyUID {
				writeOwnershipNormalizationMarker(t, dir, validOwnershipNormalizationMarker(runID), 0o600)
				expectations.ExpectedUID = &owner.UID
			} else if test.uidDelta != 0 || test.gidDelta != 0 {
				uid, gid := owner.UID+test.uidDelta, owner.GID+test.gidDelta
				expectations.ExpectedUID = &uid
				expectations.ExpectedGID = &gid
			}
			_, err := preflightOptionalOwnershipNormalizationMarker(dir, expectations)
			rulesRefuse(t, err, test.name)
		})
	}
	for _, test := range []struct {
		name string
		mode os.FileMode
	}{
		{"marker group write", 0o620},
		{"marker other write", 0o602},
		{"marker both write", 0o622},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := filepath.Join(workspace, "marker-"+strings.ReplaceAll(test.name, " ", "-"))
			rulesMust(t, os.Mkdir(dir, 0o700))
			payload, err := json.Marshal(validOwnershipNormalizationMarker(runID))
			rulesMust(t, err)
			path := filepath.Join(dir, ownershipNormalizationMarkerName)
			rulesMust(t, os.WriteFile(path, append(payload, '\n'), test.mode))
			rulesMust(t, os.Chmod(path, test.mode))
			rulesRefuse(t, func() error {
				_, err := preflightOptionalOwnershipNormalizationMarker(dir, ownExpect)
				return err
			}(), test.name)
		})
	}
	t.Run("authority descriptor is a regular file", func(t *testing.T) {
		path := filepath.Join(workspace, "authority-file")
		rulesMust(t, os.WriteFile(path, []byte("not a directory"), 0o600))
		file, err := os.Open(path)
		rulesMust(t, err)
		defer func() {
			if err := file.Close(); err != nil {
				t.Error(err)
			}
		}()
		_, _, err = loadValidatedOwnershipNormalizationMarkerAt(int(file.Fd()), ownershipNormalizationMarkerExpectations{RunID: runID})
		rulesRefuse(t, err, "regular file as marker authority directory")
		if errors.Is(err, unix.ENOTDIR) {
			t.Fatalf("regular file authority directory was refused only by a directory syscall: %v", err)
		}
	})
	t.Run("marker presence result", func(t *testing.T) {
		dir := filepath.Join(workspace, "presence")
		mkdirWithMode(t, dir, 0o700)
		present, err := preflightOptionalOwnershipNormalizationMarker(dir, ownershipNormalizationMarkerExpectations{RunID: runID})
		rulesMust(t, err)
		if present {
			t.Fatal("missing marker reported present")
		}
		writeOwnershipNormalizationMarker(t, dir, validOwnershipNormalizationMarker(runID), 0o600)
		present, err = preflightOptionalOwnershipNormalizationMarker(dir, ownershipNormalizationMarkerExpectations{RunID: runID})
		rulesMust(t, err)
		if !present {
			t.Fatal("present marker reported absent")
		}
	})
}

func TestWritablestateRulesMarkerOwnershipAndPaths(t *testing.T) {
	workspace := physicalTestTempDir(t)
	runID := "run-0123456789abcdef"
	owner := executionPlatformStateOwner{UID: os.Getuid(), GID: os.Getgid()}
	t.Run("marker group mismatch", func(t *testing.T) {
		groups, err := os.Getgroups()
		rulesMust(t, err)
		for _, group := range groups {
			if group == owner.GID {
				continue
			}
			dir := filepath.Join(workspace, "marker-group")
			mkdirWithMode(t, dir, 0o700)
			writeOwnershipNormalizationMarker(t, dir, validOwnershipNormalizationMarker(runID), 0o640)
			path := filepath.Join(dir, ownershipNormalizationMarkerName)
			rulesMust(t, os.Chown(path, -1, group))
			expectations := ownershipNormalizationMarkerExpectations{RunID: runID, ExpectedUID: &owner.UID, ExpectedGID: &owner.GID}
			rulesRefuse(t, func() error {
				_, err := preflightOptionalOwnershipNormalizationMarker(dir, expectations)
				return err
			}(), "marker with mismatched group")
			return
		}
		t.Skip("needs a supplementary group to change only the marker group")
	})
	t.Run("authority paths and missing directory", func(t *testing.T) {
		dir := filepath.Join(workspace, "mismatch")
		other := filepath.Join(workspace, "other")
		mkdirWithMode(t, dir, 0o700)
		mkdirWithMode(t, other, 0o700)
		writeOwnershipNormalizationMarker(t, dir, validOwnershipNormalizationMarker(runID), 0o600)
		markerPath := filepath.Join(dir, ownershipNormalizationMarkerName)
		_, _, _, err := loadValidatedOwnershipNormalizationMarker(markerPath, other, ownershipNormalizationMarkerExpectations{RunID: runID})
		rulesRefuse(t, err, "marker path under another authority directory")
		marker, _, _, err := loadValidatedOwnershipNormalizationMarker(markerPath, "", ownershipNormalizationMarkerExpectations{RunID: runID})
		if err != nil || marker == nil {
			t.Fatalf("marker without explicit authority directory = %v, %v", marker, err)
		}
		missing := filepath.Join(workspace, "missing", "platform")
		missingPath := filepath.Join(missing, ownershipNormalizationMarkerName)
		marker, payload, path, err := loadValidatedOwnershipNormalizationMarker(missingPath, missing, ownershipNormalizationMarkerExpectations{RunID: runID})
		if err != nil || marker != nil || payload != nil || path != missingPath {
			t.Fatalf("missing marker alpha result = %v, %q, %q, %v", marker, payload, path, err)
		}
		if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("loadValidatedOwnershipNormalizationMarker created a missing directory: %v", err)
		}
	})
}
